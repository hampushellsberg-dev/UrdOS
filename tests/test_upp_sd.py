#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# -----------------------------------------------------------------------------
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
# -----------------------------------------------------------------------------

"""UrdOS test: security domains and RFM instances through both routes, on a real package rewritten.

Usage: test_upp_sd.py <profile package with a security domain and RFM (DER)> <urdos-mkimage> <work directory>

The package is the GSMA test profile. tests/saip_edit.py takes out the CSIM and what belongs to it
and gives its DES keys the type AES (--des-as-aes; the card takes them as triple DES, which the DES
rows below put back), then pySim rewrites its PE-SecurityDomain or one of its PE-RFM (TCA v3.4.1
clauses 8.6 and 8.8) in one way per variant. Each variant goes to the card's own interpreter
(urdos-mkimage --package) and to the workstation path (tools/upp2prov.py, then urdos-mkimage): both
have to take it or both refuse it, and where both take it the two images have to be the same, line
by line of urdos-mkimage --list, the card's own seed aside. A refusal a row names (its fourth cell)
has to be the workstation path's reason: tools/upp2prov.py's, or with "mkimage: " urdos-mkimage's
(the crypto library's verdict on an RSA or ECC key, which the image tool asks as the card does). The
key versions and key types upp2prov.py takes are held to core/include/urdos/sd.h for every value
(key_lists). The package test (tests/test_package_install.py) holds the unchanged packages to the
same rule; this one reaches the rules those packages never use. Needs the Python that has pySim.
"""
from __future__ import annotations

import copy
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "tools"))

import saip_edit  # noqa: E402
import upp2prov  # noqa: E402
from pySim.esim.saip import ProfileElementSequence  # noqa: E402

TAKE, REFUSE = "take", "refuse"


def variant(der: bytes, change) -> bytes:
    """The package with change(sd, rfms) applied to the decoded security domain and RFM elements."""
    sequence = ProfileElementSequence.from_der(der)
    sd = next(pe for pe in sequence.pe_list if pe.type == "securityDomain")
    rfms = [pe for pe in sequence.pe_list if pe.type == "rfm"]
    decoded_sd = copy.deepcopy(dict(sd.decoded))
    decoded_rfms = [copy.deepcopy(dict(pe.decoded)) for pe in rfms]
    change(decoded_sd, decoded_rfms)
    sd.decoded = decoded_sd
    # pySim encodes the keys from its own objects, made at decoding: they are made again from the changed dict.
    sd._post_decode()
    for pe, decoded in zip(rfms, decoded_rfms):
        pe.decoded = decoded
    return sequence.to_der()


def key(sd: dict, version: int, ident: int) -> dict:
    return next(k for k in sd["keyList"] if k["keyVersionNumber"] == bytes([version]) and k["keyIdentifier"] == bytes([ident]))


def as_des(k: dict) -> dict:
    """The key with the type the package gave its key version 1, DES ('80')."""
    k["keyComponents"][0]["keyType"] = bytes.fromhex("80")
    return k


def single_des(k: dict, octets: int = 16) -> dict:
    """The key as DES with its first 8 octets alone, repeated to `octets`: single DES, however long."""
    as_des(k)["keyComponents"][0]["keyData"] = bytes(k["keyComponents"][0]["keyData"])[:8] * (octets // 8)
    return k


def at_version(k: dict, version: int) -> dict:
    moved = copy.deepcopy(k)
    moved["keyVersionNumber"] = bytes([version])
    return moved


def scp03_set(sd: dict, version: int) -> list[dict]:
    """Keys '01' to '03' of the AES SCP80 set '02', moved to an SCP03 version."""
    return [at_version(key(sd, 2, ident), version) for ident in (1, 2, 3)]


def set_instance(sd: dict, **members) -> None:
    instance = dict(sd["instance"])
    for name, value in members.items():
        if value is None:
            instance.pop(name, None)
        else:
            instance[name] = value
    sd["instance"] = instance


def drop(d: dict, name: str) -> None:
    d.pop(name, None)


# Keys at the records' versions (CIC v2.1 Tables 4-1 and 4-2), made from the AES SCP80 key '02' '01'.
P256_PRIVATE = bytes(range(1, 33))


def p256_public(scalar: bytes) -> bytes:
    """The uncompressed P-256 point of a scalar, by Python's cryptography (an implementation the card shares nothing with)."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
    private = ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP256R1())
    return private.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


P256_PUBLIC = p256_public(P256_PRIVATE)
# An odd number of 2048 bits: what the crypto library asks of a public modulus (mbedtls_rsa_check_pubkey), so a key here.
RSA_N = bytes([0xC3] * 255 + [0xC5])


def made_key(sd: dict, version: int, ident: int, components=None, access: int | None = None, counter: bytes | None = None) -> dict:
    """A key of `version` and `ident`: the AES key of set '02' or the components given as (type, data); keyAccess and
    keyCounterValue when given."""
    k = at_version(key(sd, 2, 1), version)
    k["keyIdentifier"] = bytes([ident])
    if components is not None:
        k["keyComponents"] = [{"keyType": bytes([kind]), "keyData": data, "macLength": 8} for kind, data in components]
    if access is not None:
        k["keyAccess"] = bytes([access])
    if counter is not None:
        k["keyCounterValue"] = counter
    return k


def add_keys(sd: dict, *keys: dict) -> None:
    sd["keyList"].extend(keys)


VARIANTS = [
    ("unchanged", TAKE, lambda sd, rfms: None),
    ("lifeCycleState absent", TAKE, lambda sd, rfms: set_instance(sd, lifeCycleState=None)),
    # "For the MNO-SD instance, no value shall be provided for the extraditeSecurityDomainAID parameter" (TCA v3.4.1
    # clause 8.7.3, pages 61 and 62): refused, but its own AID is taken (UX-97).
    ("an extradite AID that names no domain", REFUSE, lambda sd, rfms: set_instance(sd, extraditeSecurityDomainAID=bytes.fromhex("A000000151000001"))),
    ("the MNO-SD extradited to itself", TAKE, lambda sd, rfms: set_instance(sd, extraditeSecurityDomainAID=bytes(sd["instance"]["instanceAID"]))),
    ("an extradite AID of 4 octets", REFUSE, lambda sd, rfms: set_instance(sd, extraditeSecurityDomainAID=bytes.fromhex("A0000001"))),
    # Privileges of one octet are INSTALL [for install]'s too (GPCS v2.4 clause 11.5.2.3.2), extended
    # by Table 6-2's defaults; two octets are no coding. What a domain may hold, both routes alike.
    ("privileges of one octet", TAKE, lambda sd, rfms: set_instance(sd, applicationPrivileges=bytes.fromhex("82"))),
    ("privileges of two octets", REFUSE, lambda sd, rfms: set_instance(sd, applicationPrivileges=bytes.fromhex("82DC"))),
    ("the UICC Configuration MNO-SD of TCA v3.4.1 (page 133)", TAKE, lambda sd, rfms: set_instance(sd, applicationPrivileges=bytes.fromhex("82FC80"))),
    ("Card Lock", REFUSE, lambda sd, rfms: set_instance(sd, applicationPrivileges=bytes.fromhex("92DC00"))),
    ("Card Terminate", REFUSE, lambda sd, rfms: set_instance(sd, applicationPrivileges=bytes.fromhex("8ADC00"))),
    ("Final Application", REFUSE, lambda sd, rfms: set_instance(sd, applicationPrivileges=bytes.fromhex("82DE00"))),
    ("no Trusted Path", REFUSE, lambda sd, rfms: set_instance(sd, applicationPrivileges=bytes.fromhex("825C00"))),
    ("no Security Domain", REFUSE, lambda sd, rfms: set_instance(sd, applicationPrivileges=bytes.fromhex("02DC00"))),
    ("an RFU bit", REFUSE, lambda sd, rfms: set_instance(sd, applicationPrivileges=bytes.fromhex("82DC01"))),
    ("Token Verification without Authorized Management", REFUSE, lambda sd, rfms: set_instance(sd, applicationPrivileges=bytes.fromhex("82BC00"))),
    ("Delegated Management on the MNO-SD", REFUSE, lambda sd, rfms: set_instance(sd, applicationPrivileges=bytes.fromhex("A29C00"))),
    ("Contactless Activation, mandated", REFUSE, lambda sd, rfms: set_instance(sd, applicationPrivileges=bytes.fromhex("82DC20"))),
    ("Global Service and Ciphered Load File Data Block", TAKE, lambda sd, rfms: set_instance(sd, applicationPrivileges=bytes.fromhex("82DD40"))),
    ("the MNO-SD at the ISD-R's AID", REFUSE, lambda sd, rfms: set_instance(sd, instanceAID=bytes.fromhex("A0000005591010FFFFFFFF8900000100"))),
    ("the MNO-SD at the ECASD's AID", REFUSE, lambda sd, rfms: set_instance(sd, instanceAID=bytes.fromhex("A0000005591010FFFFFFFF8900000200"))),
    ("the MNO-SD at an ISD-P's AID", REFUSE, lambda sd, rfms: set_instance(sd, instanceAID=bytes.fromhex("A0000005591010FFFFFFFF8900001000"))),
    ("the MNO-SD at the TCA SSD's AID", TAKE, lambda sd, rfms: set_instance(sd, instanceAID=bytes.fromhex("A00000055910100102736456616C7565"))),
    ("a counter on the second key of a set", TAKE, lambda sd, rfms: key(sd, 2, 2).__setitem__("keyCounterValue", bytes.fromhex("0000000102"))),
    ("two counters for one set", REFUSE, lambda sd, rfms: (key(sd, 2, 1).__setitem__("keyCounterValue", bytes.fromhex("0000000001")),
                                                          key(sd, 2, 2).__setitem__("keyCounterValue", bytes.fromhex("0000000002")))),
    ("a counter of 4 octets", REFUSE, lambda sd, rfms: key(sd, 2, 1).__setitem__("keyCounterValue", bytes.fromhex("00000001"))),
    ("checksums of 4 octets for the AES KID", TAKE, lambda sd, rfms: key(sd, 2, 2)["keyComponents"][0].__setitem__("macLength", 4)),
    ("checksums of 6 octets for the AES KID", REFUSE, lambda sd, rfms: key(sd, 2, 2)["keyComponents"][0].__setitem__("macLength", 6)),
    # DES keys (TCA v3.4.1 clause 8.6.3): a DES key whose
    # 8-octet keys differ is triple DES and taken at an SCP80 version or as key '02' of the DAP set '11', its CC its block
    # (macLength read over); one of 8 octets is refused (bad-values), and one the card has no use for is left out by both (UX-97).
    ("the DES KIc of key version 1, as the package has it: triple DES of two keys", TAKE, lambda sd, rfms: as_des(key(sd, 1, 1))),
    ("key version 1 all DES, as the package has it", TAKE, lambda sd, rfms: [as_des(key(sd, 1, i)) for i in (1, 2, 3)]),
    ("a triple DES KID with checksums of 6 octets, its CC the block of 8", TAKE,
     lambda sd, rfms: as_des(key(sd, 1, 2))["keyComponents"][0].__setitem__("macLength", 6)),
    ("a single DES KIc of 16 octets, its two keys the same", TAKE, lambda sd, rfms: single_des(key(sd, 1, 1))),
    ("a single DES KID of 8 octets", REFUSE, lambda sd, rfms: single_des(key(sd, 1, 2), 8), "triple DES key of 8 bytes"),
    ("a DES key of 24 octets whose first and third keys are the same", TAKE,
     lambda sd, rfms: as_des(key(sd, 1, 3))["keyComponents"][0].__setitem__("keyData", bytes(range(16)) + bytes(range(8)))),
    ("a triple DES key '02' of the DAP set '11'", TAKE, lambda sd, rfms: add_keys(sd, as_des(made_key(sd, 0x11, 2)))),
    ("a triple DES key '01' of the DAP set '11'", TAKE, lambda sd, rfms: add_keys(sd, as_des(made_key(sd, 0x11, 1)))),
    ("a triple DES DAP Verification key '01' at '73'", TAKE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x73, 1, [(0x80, bytes(range(16)))]))),
    ("a single DES key of 16 octets at '73' '01'", TAKE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x73, 1, [(0x80, bytes(range(8)) * 2)]))),
    ("a triple DES key '02' at '73'", TAKE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x73, 2, [(0x80, bytes(range(16)))]))),
    ("a triple DES key of 24 octets at '73'", TAKE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x73, 1, [(0x80, bytes(range(24)))]))),
    ("a key of type '85'", REFUSE, lambda sd, rfms: key(sd, 2, 3)["keyComponents"][0].__setitem__("keyType", bytes.fromhex("85"))),
    ("an SCP03 key set at version '30'", TAKE, lambda sd, rfms: sd["keyList"].extend(scp03_set(sd, 0x30))),
    ("an SCP03 key set at version '3F', checksums of 6 octets on its key '02'", TAKE,
     lambda sd, rfms: (sd["keyList"].extend(scp03_set(sd, 0x3F)), key(sd, 0x3F, 2)["keyComponents"][0].__setitem__("macLength", 6))),
    ("a DES key at version '30'", TAKE, lambda sd, rfms: sd["keyList"].append(as_des(at_version(key(sd, 1, 1), 0x30)))),
    # SCP81's key versions '40' to '4F' are a key record's on both paths, the card's and the
    # workstation's; keyAccess and keyUsageQualifier ignored there (TCA v3.4.1 clause 8.6.3).
    ("key version '40', SCP81's", TAKE, lambda sd, rfms: sd["keyList"].append(at_version(key(sd, 2, 1), 0x40))),
    ("SCP81's '4F': the PSK TLS key '01' and its DEK '02', keyAccess '02' ignored", TAKE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x4F, 1, [(0x85, bytes(range(64)))], access=2), made_key(sd, 0x4F, 2, access=2))),
    ("keyAccess '05' at SCP81's '40', ignored", TAKE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x40, 1, access=5))),
    ("key identifier '7F' at '40'", TAKE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x40, 0x7F))),
    ("an ECC private key at SCP11's '18' (P-256, reference '00')", TAKE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x18, 1, [(0xB1, P256_PRIVATE), (0xF0, b"\x00")], access=1))),
    ("an AES key at SCP11's '1F'", TAKE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x1F, 1))),
    ("an ECC public key at '70' (the '18' key's public half), keyAccess '01'", TAKE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x70, 1, [(0xB0, P256_PUBLIC), (0xF0, b"\x00")], access=1))),
    ("AES keys at '73', '75' and '7F', keyAccess 'FF', '02' and none", TAKE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x73, 1, access=0xFF), made_key(sd, 0x75, 1, access=2), made_key(sd, 0x7F, 0x7F))),
    ("an RSA public key of 2048 bits at '73', two places of the store", TAKE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x73, 1, [(0xA1, RSA_N), (0xA0, bytes.fromhex("010001"))]))),
    ("two counters at '70', which a key record has none of", TAKE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x70, 1, counter=bytes.fromhex("0000000001")), made_key(sd, 0x70, 2, counter=bytes.fromhex("0000000002")))),
    ("an SCP03 key set at '31' with keyAccess '01'", TAKE, lambda sd, rfms: add_keys(sd, *[dict(k, keyAccess=b"\x01") for k in scp03_set(sd, 0x31)])),
    ("the DAP key set '11' with keyAccess 'FF'", TAKE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x11, 2, access=0xFF))),
    # Every edge of a range where no range follows: a key version the card keeps none of.
    ("key version '00'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x00, 1)), "in no range"),
    ("key version '20', SCP02's", REFUSE, lambda sd, rfms: sd["keyList"].append(at_version(key(sd, 2, 1), 0x20)), "in no range"),
    ("key version '10'", REFUSE, lambda sd, rfms: key(sd, 2, 3).__setitem__("keyVersionNumber", bytes.fromhex("10")), "in no range"),
    ("key version '12'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x12, 1)), "in no range"),
    ("key version '17'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x17, 1)), "in no range"),
    ("key version '2F'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x2F, 1)), "in no range"),
    ("key version '50'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x50, 1)), "in no range"),
    ("key version '6F'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x6F, 1)), "in no range"),
    ("key version '74', the CASD's", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x74, 1)), "in no range"),
    ("key version '80'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x80, 1)), "in no range"),
    # Key identifiers outside a range's rule: '01' to '03' of a key set, '01' to '7F' of a record (CIC v2.1 Table 4-1).
    ("key identifier '04' at SCP03's '30'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x30, 4)), "key identifier 04"),
    ("key identifier '00' at '70'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x70, 0)), "key identifier 00"),
    ("key identifier '80' at SCP81's '40'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x40, 0x80)), "key identifier 80"),
    ("key identifier '80' at SCP11's '18'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x18, 0x80)), "key identifier 80"),
    # The records' own rules (core/src/sd_key.c urdos_sd_key_check, urdos_sd_key_attributes_check, urdos_sd_record_keep).
    ("a PSK TLS key at '70'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x70, 1, [(0x85, bytes(16))])), "PSK TLS key of 16"),
    ("a PSK TLS key of 65 octets at '40'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x40, 1, [(0x85, bytes(65))])), "PSK TLS key of 65"),
    ("a PSK TLS key and an AES key as one key at '40'", REFUSE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x40, 1, [(0x85, bytes(16)), (0x88, bytes(16))])), "SCP81's key set holds"),
    ("an ECC private key at SCP81's '41'", REFUSE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x41, 1, [(0xB1, P256_PRIVATE), (0xF0, b"\x00")])), "SCP81's key set holds"),
    ("a DES key at '70'", TAKE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x70, 1, [(0x80, bytes(16))]))),
    ("an AES key of 8 octets at '75'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x75, 1, [(0x88, bytes(8))])), "AES key of 8 bytes"),
    ("an ECC public key without its reference at '70'", REFUSE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x70, 1, [(0xB0, P256_PUBLIC)])), "are no key of GPCS"),
    ("an ECC component twice at '70'", REFUSE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x70, 1, [(0xB0, P256_PUBLIC), (0xB0, P256_PUBLIC)])), "component type twice"),
    ("keyAccess '05' at '70'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x70, 1, access=5)), "keyAccess 05"),
    ("keyAccess '05' at SCP03's '30'", REFUSE, lambda sd, rfms: add_keys(sd, *[dict(k, keyAccess=b"\x05") for k in scp03_set(sd, 0x30)]), "keyAccess 05"),
    ("six components at '70'", REFUSE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x70, 1, [(t, b"\x01") for t in (0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5)])), "with 6 components"),
    ("an RSA modulus of 257 octets at '73'", REFUSE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x73, 1, [(0xA1, RSA_N + b"\xC5"), (0xA0, bytes.fromhex("010001"))])), "keyData of 257 bytes"),
    ("an RSA CRT key of 680 octets at '73'", REFUSE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x73, 1, [(t, bytes([0xC3] * 136)) for t in (0xA4, 0xA5, 0xA6, 0xA7, 0xA8)])), "a key record holds 660"),
    ("a key record twice at '70'", REFUSE, lambda sd, rfms: add_keys(sd, made_key(sd, 0x70, 1), made_key(sd, 0x70, 1)), "twice"),
    # The point is not on the curve: upp2prov.py reads the shape alone, the crypto library refuses the key on both paths.
    ("an ECC public key off the curve at '70'", REFUSE,
     lambda sd, rfms: add_keys(sd, made_key(sd, 0x70, 1, [(0xB0, P256_PUBLIC[:-1] + bytes([P256_PUBLIC[-1] ^ 1])), (0xF0, b"\x00")])),
     "mkimage: a key record the card's installer refuses ('6A 80'"),
    ("the DAP key set '11' beside '01'", TAKE, lambda sd, rfms: sd["keyList"].append(at_version(key(sd, 2, 2), 0x11))),
    ("two counters for the SCP03 set '31'", REFUSE, lambda sd, rfms: (sd["keyList"].extend(scp03_set(sd, 0x31)),
                                                                     key(sd, 0x31, 1).__setitem__("keyCounterValue", bytes.fromhex("0000000001")),
                                                                     key(sd, 0x31, 2).__setitem__("keyCounterValue", bytes.fromhex("0000000002")))),
    ("an AES key of 8 octets", REFUSE, lambda sd, rfms: key(sd, 2, 1)["keyComponents"][0].__setitem__("keyData", bytes(8))),
    ("a DES key of 24 octets: triple DES of three keys", TAKE, lambda sd, rfms: as_des(key(sd, 1, 1))["keyComponents"][0].__setitem__("keyData", bytes(range(24)))),
    ("an AES key of 24 octets at key version 1", TAKE, lambda sd, rfms: key(sd, 1, 1)["keyComponents"][0].__setitem__("keyData", bytes(range(24)))),
    ("a key twice", REFUSE, lambda sd, rfms: key(sd, 2, 3).__setitem__("keyIdentifier", bytes.fromhex("02"))),
    ("no keyList", TAKE, lambda sd, rfms: drop(sd, "keyList")),
    ("one TAR twice in a list", TAKE, lambda sd, rfms: rfms[0].__setitem__("tarList", [bytes.fromhex("B00120"), bytes.fromhex("B00120")])),
    ("four TARs", TAKE, lambda sd, rfms: rfms[0].__setitem__("tarList", [bytes.fromhex(f"B0012{i}") for i in range(4)])),
    ("a TAR another instance has", REFUSE, lambda sd, rfms: rfms[1].__setitem__("tarList", [bytes.fromhex("B00120")])),
    ("no tarList, the TAR in an AID of 16 octets", TAKE,
     lambda sd, rfms: (drop(rfms[0], "tarList"), rfms[0].__setitem__("instanceAID", bytes.fromhex("A0000005591010FFFFFFFF89B0012000")))),
    ("no tarList and an AID of 9 octets", TAKE, lambda sd, rfms: drop(rfms[0], "tarList")),
    ("the MNO-SD named", TAKE, lambda sd, rfms: rfms[0].__setitem__("securityDomainAID", bytes(sd["instance"]["instanceAID"]))),
    ("a security domain not there named", REFUSE, lambda sd, rfms: rfms[0].__setitem__("securityDomainAID", bytes.fromhex("A000000151000009"))),
    ("the UICC access mechanism", TAKE, lambda sd, rfms: rfms[0].__setitem__("uiccAccessDomain", bytes.fromhex("02010203"))),
    ("the UICC access mechanism with 2 octets", REFUSE, lambda sd, rfms: rfms[0].__setitem__("uiccAccessDomain", bytes.fromhex("020102"))),
    ("no access", TAKE, lambda sd, rfms: rfms[1].__setitem__("uiccAdminAccessDomain", bytes.fromhex("FF"))),
    ("an access domain parameter reserved for APDU access", REFUSE, lambda sd, rfms: rfms[0].__setitem__("uiccAccessDomain", bytes.fromhex("01"))),
    ("an ADF the profile does not make", REFUSE,
     lambda sd, rfms: rfms[1]["adfRFMAccess"].__setitem__("adfAID", bytes.fromhex("A0000000871009FF49FF0589"))),
    ("an RFM instance without its ADF", TAKE, lambda sd, rfms: drop(rfms[1], "adfRFMAccess")),
    # The Data Store (urdos/sd.h): sdPersoData's DGI '0070' and processData's STORE DATA, taken or refused alike.
    ("sdPersoData with the IIN", TAKE, lambda sd, rfms: sd.__setitem__("sdPersoData", [bytes.fromhex("0070084206010203040506")])),
    ("sdPersoData with an object the domain makes itself", REFUSE, lambda sd, rfms: sd.__setitem__("sdPersoData", [bytes.fromhex("007003C10100")])),
    ("sdPersoData of another DGI", REFUSE, lambda sd, rfms: sd.__setitem__("sdPersoData", [bytes.fromhex("8010024200")])),
    ("processData of BER-TLV", TAKE, lambda sd, rfms: set_instance(sd, processData=[bytes.fromhex("80E29000084506060504030201")])),
    ("processData that is no STORE DATA", REFUSE, lambda sd, rfms: set_instance(sd, processData=[bytes.fromhex("80CA0042024200")])),
    ("processData encrypted", REFUSE, lambda sd, rfms: set_instance(sd, processData=[bytes.fromhex("80E2F000024200")])),
]


def privilege_rules(check) -> None:
    """upp2prov.privileges_taken against what tests/test_pkg_sd.c holds the card's installer to, for the branch
    no GSMA package reaches (an element that is not mandated) and the kinds; the octets as the card stores them."""
    def taken(value: str, mno: bool, mandated: bool, before=()) -> int | None:
        try:
            return upp2prov.privileges_taken(bytes.fromhex(value), mno, mandated, list(before), [])
        except upp2prov.Refused:
            return None
    check("upp2prov: Delegated Management and the four the card lacks, not mandated: left out", taken("A08030", False, False) == 0x808000)
    check("upp2prov: the same, mandated: refused", taken("A08030", False, True) is None)
    check("upp2prov: Delegated Management on the MNO-SD: refused, mandated or not", taken("A09C00", True, False) is None)
    check("upp2prov: one octet for the MNO-SD", taken("82", True, True) == 0x82FC80)
    check("upp2prov: one octet for an SSD", taken("80", False, True) == 0x808000)
    check("upp2prov: CVM Management twice", taken("828000", False, True, [0x82DC00]) is None)
    check("upp2prov: Card Reset beside another domain's CVM", taken("848000", False, True, [0x82DC00]) == 0x848000)
    note: list[str] = []
    upp2prov.privileges_taken(bytes.fromhex("808020"), False, False, [], note)
    check("upp2prov: the left-out privilege is named", len(note) == 1 and "000020" in note[0], str(note))


def header_numbers(path: pathlib.Path) -> dict[str, int]:
    """The #define NAME 0x..u / ..u lines of a header."""
    numbers = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "#define" and parts[2].rstrip("u").rstrip("U"):
            try:
                numbers[parts[1]] = int(parts[2].rstrip("uU"), 0)
            except ValueError:
                pass
    return numbers


def key_lists(check) -> None:
    """upp2prov.KEY_VERSION_RANGES against the card's two lists, the key set versions (urdos_sd_keyset_version:
    SCP80, the DAP set, SCP03) and the record versions (urdos_sd_record_version: Table 4-2's but the CASD's,
    SCP11, SCP81), read from core/include/urdos/sd.h for every version '00' to 'FF'; the key types a record
    takes against URDOS_GP_KEY_TYPE_TABLE's USED rows; the sizes against the header's."""
    root = HERE.parent
    n = header_numbers(root / "core" / "include" / "urdos" / "sd.h")
    n.update(header_numbers(root / "core" / "include" / "urdos" / "scp81.h"))

    def within(v: int, first: str, last: str) -> bool:
        return n[first] <= v <= n[last]

    for v in range(256):
        card_set = within(v, "URDOS_SD_SCP80_FIRST", "URDOS_SD_SCP80_LAST") or v == n["URDOS_SD_DAP_VERSION"] or within(v, "URDOS_SD_SCP03_FIRST", "URDOS_SD_SCP03_LAST")
        card_record = ((within(v, "URDOS_SD_RECORD_FIRST", "URDOS_SD_RECORD_LAST") and v != n["URDOS_SD_RECORD_CASD"])
                       or within(v, "URDOS_SD_SCP11_FIRST", "URDOS_SD_SCP11_LAST") or within(v, "URDOS_SD_SCP81_FIRST", "URDOS_SD_SCP81_LAST"))
        row = upp2prov.key_version_range(v)
        ours = None if row is None else row[3]
        theirs = "set" if card_set else "record" if card_record else None
        check(f"upp2prov: key version {v:02X} is a {theirs or 'version the card keeps none of'} as on the card", ours == theirs, f"upp2prov: {ours}")
        if row is not None:
            check(f"upp2prov: key identifiers of version {v:02X}", row[4] == (3 if theirs == "set" else 0x7F), f"{row[4]:02X}")
    check("upp2prov: SCP80's versions", upp2prov.SCP80_VERSIONS == (n["URDOS_SD_SCP80_FIRST"], n["URDOS_SD_SCP80_LAST"]))
    check("upp2prov: SCP81's versions", upp2prov.SCP81_VERSIONS == (n["URDOS_SD_SCP81_FIRST"], n["URDOS_SD_SCP81_LAST"]))
    used = set()
    text = (root / "core" / "include" / "urdos" / "sd.h").read_text(encoding="utf-8")
    for line in text.splitlines():
        cells = line.strip().removeprefix("X(").split(",")
        if line.strip().startswith("X(0x") and len(cells) >= 4 and "URDOS_KEY_TYPE_USED" in cells[3]:
            first, last = int(cells[0].strip().rstrip("u"), 16), int(cells[1].strip().rstrip("u"), 16)
            used.update(range(first, last + 1))
    check("upp2prov: the key types a record takes are the card's USED rows of Table 11-16", set(upp2prov.RECORD_KEY_TYPES) == used,
          f"{sorted(set(upp2prov.RECORD_KEY_TYPES) ^ used)}")
    for ours, theirs in ((upp2prov.RECORD_COMPONENTS_MAX, "URDOS_SD_COMPONENTS_MAX"), (upp2prov.RECORD_COMPONENT_MAX, "URDOS_SD_COMPONENT_MAX"),
                         (upp2prov.RECORD_VALUES_MAX, "URDOS_SD_VALUES_MAX"), (upp2prov.PSK_MAX, "URDOS_SCP81_PSK_MAX")):
        check(f"upp2prov: {theirs}", ours == n[theirs], f"{ours} against {n[theirs]}")


def main() -> int:
    source, mkimage, work = pathlib.Path(sys.argv[1]), sys.argv[2], pathlib.Path(sys.argv[3])
    work.mkdir(parents=True, exist_ok=True)
    base = saip_edit.join(saip_edit.des_as_aes(saip_edit.without_os_files(saip_edit.without_csim(saip_edit.split(source.read_bytes())))))
    failures = checks = taken = refused = 0

    def check(what: str, ok: bool, detail: str = "") -> None:
        nonlocal failures, checks
        checks += 1
        if not ok:
            failures += 1
            print(f"FAILED: {what} {detail}")

    def listing(image: pathlib.Path) -> list[str]:
        out = subprocess.run([mkimage, "--list", str(image)], check=True, capture_output=True, text=True, timeout=60).stdout
        return sorted(line for line in out.splitlines() if not line.startswith("object kind=4 "))

    privilege_rules(check)
    key_lists(check)
    for number, (name, expected, change, *why) in enumerate(VARIANTS):
        try:
            der = variant(base, change)
        except Exception as error:  # pySim's encoder refusing a value is the variant failing to exist, not a verdict
            check(f"{name}: pySim writes the variant", False, repr(error))
            continue
        check(f"{name}: the variant is another package", (der != base) == (name != "unchanged"))
        package = work / f"variant-{number}.der"
        package.write_bytes(der)
        image = work / f"variant-{number}.card.img"
        image.unlink(missing_ok=True)
        card = subprocess.run([mkimage, "--package", str(package), str(image)], capture_output=True, text=True, timeout=60)
        statuses = [line for line in card.stderr.splitlines() if line.startswith("status ")]
        card_takes = card.returncode == 0 and statuses == ["status 0"]
        script = work / f"variant-{number}.prov"
        oracle = work / f"variant-{number}.oracle.img"
        oracle.unlink(missing_ok=True)
        try:
            lines = upp2prov.build(der).lines()
            reason = ""
        except upp2prov.Refused as refusal:
            lines, reason = None, str(refusal)
        if lines is not None:
            # The image tool is the workstation path's second half: a key the crypto library refuses is refused there.
            script.write_text("\n".join(lines) + "\n", encoding="ascii")
            built = subprocess.run([mkimage, str(script), str(oracle)], capture_output=True, text=True, timeout=60)
            if built.returncode != 0:
                lines, reason = None, "mkimage: " + built.stderr.strip()[-300:]
        check(f"{name}: the card {'takes' if card_takes else 'refuses'} it, as expected", card_takes == (expected == TAKE), f"{statuses}")
        check(f"{name}: the workstation path {'takes' if lines is not None else 'refuses'} it, as the card does",
              (lines is not None) == card_takes, reason)
        # Where the workstation path refuses: tools/upp2prov.py, unless the row names urdos-mkimage (UP-D1). A package
        # upp2prov.py takes and urdos-mkimage refuses is a failure of the first half otherwise, as before the image tool
        # counted in the verdict.
        at_mkimage = bool(why) and why[0].startswith("mkimage: ")
        if lines is None:
            check(f"{name}: the workstation path refuses it {'in urdos-mkimage' if at_mkimage else 'in tools/upp2prov.py'}",
                  reason.startswith("mkimage: ") == at_mkimage, reason[:300])
        if why:
            check(f"{name}: the workstation path refuses it for the reason the row names", why[0].removeprefix("mkimage: ") in reason, reason[:300])
        if not card_takes or lines is None:
            refused += 1
            continue
        ours, theirs = listing(image), listing(oracle)
        differ = sorted(set(ours) ^ set(theirs))
        check(f"{name}: the two images are the same", ours == theirs, (differ or ["-"])[0][:200])
        taken += 1
    print(f"security domains and RFM through both routes: {len(VARIANTS)} variants, {taken} taken by both and the same, "
          f"{refused} refused by both; {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
