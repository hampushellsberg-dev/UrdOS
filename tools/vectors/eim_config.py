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

"""UrdOS: the vectors of tests/test_eim_config.c (tests/vectors/eim_config.inc), written by a second implementation.

The octets are asn1tools', from the ASN.1 module of GSMA SGP.32 v1.3 compiled with the modules it imports from, as
tools/vectors/eim_codec.py loads them (its loader and its member check are used here): every request the test sends
and every response and eUICC Package Result it has to get back. What a step has to answer is written here from the
text (SGP.32 v1.3 clauses 3.5.1, 5.9.4, 5.9.5, 5.9.18, 2.11.1.1.1 and 2.11.2.1), and the configuration the card holds
after each step is kept by a model of its own, from which every GetEimConfigurationData answer is encoded.

A step is one of: a fresh card (the IPAd declared, the ISD-R selected), an ES10 request with the response and status
word owed, a signed eUICC Package of eCOs run through urdos_eco_execute with the EuiccPackageResult owed, and the
association token counter set or held to a value.

Usage:
    eim_config.py <pySim's esim/asn1/rsp folder> <SGP.32-v1.3.asn1> [tests/vectors/eim_config.inc]
    eim_config.py --check <the two inputs> tests/vectors/eim_config.inc     (exit 1 when the file is not what is written)
"""

from __future__ import annotations

import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import eim_codec as codec  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
import datetime  # noqa: E402

tlv = codec.tlv
content = codec.content

# ---- the test card (tests/support.h) and SGP.33-1 v1.2 Annex A ----

EID = bytes.fromhex("89049032858200000100000000000147")  # TEST_EID
CI_NIST = bytes([0xC1]) * 20  # TEST_CI_ID_NIST, the first of euiccCiPKIdListForSigning
CI_BRP = bytes([0xC2]) * 20  # TEST_CI_ID_BRP
CI_RANDOM = bytes(range(0x10, 0x24))  # no CI of the card (#CI_PKI_RANDOM)
TEST_EIM_ID1 = "testeim1"  # SGP.33-1 v1.2 Annex A (page 150)
TEST_EIM_ID2 = "testeim2"
TEST_EIM_ID129 = ("testeim1234567890abcdefghijklmnopqrstuvwxyz1234567890abcdefghijklmnopqrstuvwxyz"
                  "1234567890abcdefghijklmnopqrstuvwxyz1234567890abcd")
EIM_FQDN_NAME = "eimfqdn.example.com"
SIGNATURE = bytes((5 * i + 3) & 0xFF for i in range(64))  # eimSignature: not looked at by the eCOs
SIGN_EPR = bytes((3 * i + 1) & 0xFF for i in range(64))  # euiccSignEPR as the test puts it in
SEQ = 7

assert len(TEST_EIM_ID129) == 129

# ---- keys and certificates, made the same on every run ----


def p256_key(n: int):
    return ec.derive_private_key(n, ec.SECP256R1())


def spki(private) -> bytes:
    return private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def certificate(private, unit: str, ca: bool = False) -> bytes:
    """A self-signed certificate of C=XX, O=Test, OU=<unit>, CN=eim.example.test; the deterministic ECDSA of cryptography's ecdsa_deterministic."""
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "XX"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, unit),
        x509.NameAttribute(NameOID.COMMON_NAME, "eim.example.test"),
    ])
    when = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
               .serial_number(0x1234).not_valid_before(when).not_valid_after(when.replace(year=2036))
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(private.public_key()), critical=False))
    if ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    return builder.sign(private, hashes.SHA256(), ecdsa_deterministic=True).public_bytes(serialization.Encoding.DER)


def certificate_of(private, low: int, high: int) -> bytes:
    """A certificate whose content (the alternative's content, as urdos/eim_codec.h has it) is between low and high octets."""
    for n in range(1, 2000):
        made = certificate(private, "u" * n)
        if low <= len(content(made)) <= high:
            return made
    sys.exit(f"no certificate of {low} to {high} octets")


KEY_A = p256_key(0x5EED0001)
KEY_B = p256_key(0x5EED0002)
KEY_BRP = ec.derive_private_key(0x5EED0003, ec.BrainpoolP256R1())
PK_A = spki(KEY_A)
PK_B = spki(KEY_B)
PK_BRP = spki(KEY_BRP)
CERT_A = certificate(KEY_A, "eim")
CERT_CA = certificate(KEY_B, "ca", ca=True)
CERT_1000 = certificate_of(KEY_A, 990, 1000)  # one of the largest the card keeps whole beside another key
CERT_1024 = certificate_of(KEY_B, 1012, 1020)  # within URDOS_EIM_STORED_KEY_MAX, the alternative whole
CERT_OVER = certificate_of(KEY_B, 1021, 1040)  # beyond it
CERT_600 = certificate_of(KEY_A, 590, 600)

STORED_MAX = 2000  # URDOS_EIM_STORED_MAX
FIELD_MAX = {"fqdn": 255, "key": 1024, "tls": 1024, "proprietary": 128}


# ---- the model of what the card holds ----


def bits_of(mask: int) -> tuple[bytes, int]:
    """A BIT STRING of named bits with no trailing 0, as the codec writes it (urdos_der_out_bits_mask): bit n of the module is 1 << n of the mask."""
    if mask == 0:
        return (b"", 0)
    top = mask.bit_length()
    value = 0
    for n in range(top):
        if mask & (1 << n):
            value |= 0x80 >> (n % 8) << (8 * ((top - 1) // 8 - n // 8))
    return (value.to_bytes((top + 7) // 8, "big"), top)


def mask_of(bits: tuple[bytes, int]) -> int:
    octets, count = bits
    return sum(1 << n for n in range(count) if octets[n // 8] & (0x80 >> (n % 8)))


class Card:
    """The eIM configuration as the card keeps it: four slots, the token counter."""

    def __init__(self):
        self.slots: list[dict | None] = [None] * 4
        self.token = 0

    def stored(self, value: dict) -> dict:
        """An entry with the values the eUICC assigns (clauses 2.11.1.1.2, 5.9.4)."""
        entry = dict(value)
        entry.setdefault("eimIdType", 3)
        entry.setdefault("eimSupportedProtocol", (b"\x08", 5))
        entry["eimSupportedProtocol"] = bits_of(mask_of(entry["eimSupportedProtocol"]))
        entry.setdefault("euiccCiPKId", CI_NIST)
        entry.pop("associationToken", None)
        return entry

    def answer(self, entry: dict) -> dict:
        """As GetEimConfigurationData has it (clause 5.9.18): no counterValue; the token when one is configured."""
        out = {k: v for k, v in entry.items() if k not in ("counterValue", "token")}
        if "token" in entry:
            out["associationToken"] = entry["token"]
        return out

    def get_all(self) -> list[dict]:
        return [self.answer(s) for s in self.slots if s is not None]

    def find(self, eim_id: str) -> int:
        for i, s in enumerate(self.slots):
            if s is not None and s["eimId"] == eim_id:
                return i
        return -1

    def add(self, value: dict, slot: int) -> int | None:
        entry = self.stored(value)
        token = None
        if value.get("associationToken") == -1:
            self.token += 1
            token = self.token
            entry["token"] = token
        self.slots[slot] = entry
        return token


# ---- the steps ----

FRESH, ES10, ECO, TOKEN_SET, TOKEN_IS, CORRUPT, POWER = range(7)
PART = 1900  # octets of one string literal of the test (hexs refuses one beyond 2000)


def parts(data: bytes | None) -> str:
    if data is None:
        return "{ NULL }"
    pieces = [data[i : i + PART] for i in range(0, len(data), PART)] or [b""]
    if len(pieces) > 4:
        sys.exit(f"a vector of {len(data)} octets: more than four parts")
    return "{ " + ", ".join(codec.hexs(p) for p in pieces) + " }"


class Steps:
    def __init__(self, ref: codec.Reference):
        self.ref = ref
        self.rows: list[str] = []
        self.card = Card()
        self.names: list[str] = []

    def row(self, kind: int, name: str, request: bytes | None = None, response: bytes | None = None, sw: int = 0x9000, value: int = 0):
        self.rows.append(f'{{ {kind}, "{name}", {parts(request)}, {parts(response)}, 0x{sw:04X}u, {value}ul }}')

    def fresh(self, name: str):
        self.card = Card()
        self.row(FRESH, name)

    def power(self, name: str):
        self.row(POWER, name)

    def token_set(self, name: str, value: int):
        self.card.token = value
        self.row(TOKEN_SET, name, value=value)

    def token_is(self, name: str):
        self.row(TOKEN_IS, name, value=self.card.token)

    def corrupt(self, name: str):
        self.row(CORRUPT, name)

    def raw(self, name: str, request: bytes, sw: int, response: bytes | None = None):
        self.row(ES10, name, request, response, sw)

    # AddInitialEim (clause 5.9.4): `code` 0 stores the list in slots 0, 1, ... as the model has it.
    def add_initial(self, name: str, entries: list[dict], code: int = 0, request: bytes | None = None):
        if request is None:
            request = self.ref.encode("AddInitialEimRequest", {"eimConfigurationDataList": entries})
        if code:
            response = self.ref.encode("AddInitialEimResponse", ("addInitialEimError", code))
        else:
            added = []
            for i, e in enumerate(entries):
                token = self.card.add(e, i)
                added.append(("associationToken", token) if token is not None else ("addOk", None))
            response = self.ref.encode("AddInitialEimResponse", ("addInitialEimOk", added))
        self.row(ES10, name, request, response)

    # GetEimConfigurationData (clause 5.9.18): the model's entries, all or the one searched for.
    def get(self, name: str, search: str | None = None):
        request = self.ref.encode("GetEimConfigurationDataRequest", {} if search is None else {"searchCriteria": ("eimId", search)})
        if search is None:
            entries = self.card.get_all()
        else:
            i = self.card.find(search)
            entries = [] if i < 0 else [self.card.answer(self.card.slots[i])]
        response = self.ref.encode("GetEimConfigurationDataResponse", {"eimConfigurationDataList": entries})
        self.row(ES10, name, request, response)

    # eUICCMemoryReset with resetEimConfigData alone (clause 5.9.5).
    def reset(self, name: str):
        request = self.ref.encode("EuiccMemoryResetRequest", {"resetOptions": (b"\x04", 6)})
        had = any(s is not None for s in self.card.slots)
        response = self.ref.encode("EuiccMemoryResetResponse", {"resetResult": 1, "resetEimResult": 0 if had else 1})
        self.card.slots = [None] * 4
        self.row(ES10, name, request, response)

    # A signed eUICC Package of eCOs: what the test runs through urdos_eco_execute, with what each operation owes.
    def package(self, name: str, sender: str, counter: int, ecos: list[tuple], results: list, scratch: int = 512, transaction: bytes | None = None):
        signed = {"eimId": sender, "eidValue": EID, "counterValue": counter, "euiccPackage": ("ecoList", ecos)}
        if transaction is not None:
            signed["eimTransactionId"] = transaction
        request = self.ref.encode("EuiccPackageRequest", {"euiccPackageSigned": signed, "eimSignature": SIGNATURE})
        data = {"eimId": sender, "counterValue": counter, "seqNumber": SEQ, "euiccResult": results}
        if transaction is not None:
            data["eimTransactionId"] = transaction
        response = self.ref.encode("EuiccPackageResult", ("euiccPackageResultSigned", {"euiccPackageResultDataSigned": data, "euiccSignEPR": SIGN_EPR}))
        self.row(ECO, name, request, response, value=scratch)

    def counter(self, eim_id: str, value: int):
        """The model's counter of an eIM after a package (clause 5.9.1, set last)."""
        i = self.card.find(eim_id)
        if i >= 0:
            self.card.slots[i]["counterValue"] = value


def build(pysim_rsp: pathlib.Path, sgp32: pathlib.Path) -> str:
    spec, _parsed = codec.load(pysim_rsp, sgp32)
    ref = codec.Reference(spec)
    s = Steps(ref)

    def pk(octets: bytes):
        return ("eimPublicKey", spec.decode("SubjectPublicKeyInfo", octets))

    def cert(octets: bytes):
        return ("eimCertificate", spec.decode("Certificate", octets))

    def tls_pk(octets: bytes):
        return ("trustedEimPkTls", spec.decode("SubjectPublicKeyInfo", octets))

    def tls_cert(octets: bytes):
        return ("trustedCertificateTls", spec.decode("Certificate", octets))

    vendor = [{"vendorOid": "2.999.10", "vendorSpecificData": tlv("04", b"\xaa\xbb")}]
    vendor_big = [{"vendorOid": "2.999.10", "vendorSpecificData": tlv("04", b"\x55" * 125)}]
    assert len(content(ref.encode("VendorSpecificExtension", vendor_big))) > FIELD_MAX["proprietary"]

    # SGP.33-1 v1.2 Annex A (pages 147 to 149), with S_LOW_CNTR_VALUE 5 and #PK_S_EIMsign_ECDSA one of these keys.
    data1 = {"eimId": TEST_EIM_ID1, "eimFqdn": EIM_FQDN_NAME, "eimIdType": 3, "counterValue": 5, "eimPublicKeyData": pk(PK_A)}
    data2 = {"eimId": TEST_EIM_ID2, "eimFqdn": EIM_FQDN_NAME, "eimIdType": 3, "counterValue": 5, "eimPublicKeyData": pk(PK_B)}
    every = {
        "eimId": "1.3.6.1.4.1.32473.999.10.124",
        "eimFqdn": "eim.example.test",
        "eimIdType": 1,
        "counterValue": 8388607,
        "associationToken": -1,
        "eimPublicKeyData": cert(CERT_A),
        "trustedPublicKeyDataTls": tls_cert(CERT_CA),
        "eimSupportedProtocol": (b"\xf8", 5),
        "euiccCiPKId": CI_BRP,
        "indirectProfileDownload": None,
        "eSipaProprietaryProtocolInformation": vendor,
    }
    fqdn_id = {"eimId": "eim2.example.test", "eimIdType": 2, "counterValue": 0, "eimPublicKeyData": pk(PK_BRP),
               "trustedPublicKeyDataTls": tls_pk(PK_B), "eimSupportedProtocol": (b"\x20", 3)}
    plain = {"eimId": "eim3", "counterValue": 1, "eimPublicKeyData": pk(PK_A), "associationToken": -1}

    # ---- AddInitialEim, nominal (SGP.33-1 v1.2 4.2.25.2 #01), and the reading of what it stored ----
    s.fresh("an empty card: an empty list")
    s.get("GetEimConfigurationData of an empty card (4.2.30.2 #01)")
    s.get("a search on an empty card", TEST_EIM_ID1)
    s.add_initial("AddInitialEim of EIM_CONFIG_DATA1 (4.2.25.2 #01)", [data1])
    s.get("the entry with the values the card assigns (4.2.30.2 #02)")
    s.get("a search for it", TEST_EIM_ID1)
    s.get("a search for another", TEST_EIM_ID2)
    s.get("a search for an eimId the card cannot hold", "\u00e9" * 65)
    s.power("the entry survives a power cycle")
    s.get("the same after it")
    s.add_initial("a second AddInitialEim (4.2.25.2 #01 Error)", [data2], code=2)
    s.token_is("no token given")

    s.fresh("three entries with every member")
    s.add_initial("three entries, two tokens asked for", [every, fqdn_id, plain])
    s.get("three entries in their order")
    s.get("the second by its eimId", "eim2.example.test")
    s.token_is("two tokens given")
    s.reset("resetEimConfigData with eIMs: ok")
    s.get("nothing left")
    s.token_is("the token counter is kept")
    s.reset("resetEimConfigData again: nothingToDelete")
    s.add_initial("the same list again: tokens 3 and 4", [every, fqdn_id, plain])
    s.token_is("four tokens given")
    s.get("three entries again")

    # ---- the codes of clause 5.9.4, each, and their order over the list ----
    s.fresh("the codes")
    big = 2 ** 32
    s.add_initial("counterValueOutOfRange", [dict(data1, counterValue=big)], code=6)
    s.add_initial("insufficientMemory: five entries", [dict(plain, eimId=f"e{i}") for i in range(5)], code=1)
    s.add_initial("insufficientMemory: an FQDN of 256 octets", [dict(data1, eimFqdn="f" * 256)], code=1)
    s.add_initial("insufficientMemory: a certificate beyond 1024 octets", [dict(data1, eimPublicKeyData=cert(CERT_OVER))], code=1)
    s.add_initial("insufficientMemory: a proprietary member beyond 128 octets",
                  [dict(data1, eSipaProprietaryProtocolInformation=vendor_big)], code=1)
    s.add_initial("commandError: eimId of 129 characters (EIM_CONFIG_DATA2_EIM_ID_129_CHARACTERS)",
                  [{"eimId": TEST_EIM_ID129, "counterValue": 1, "eimPublicKeyData": pk(PK_A)}], code=7)
    s.add_initial("commandError: eimId empty (EIM_CONFIG_DATA_NO_EIM_ID)", [{"eimId": "", "counterValue": 1, "eimPublicKeyData": pk(PK_A)}], code=7)
    s.add_initial("commandError: eimId of 100 characters and 200 octets",
                  [{"eimId": "\u00e9" * 100, "counterValue": 1, "eimPublicKeyData": pk(PK_A)}], code=7)
    s.add_initial("commandError: no counterValue", [{"eimId": "e", "eimPublicKeyData": pk(PK_A)}], code=7)
    s.add_initial("commandError: no eimPublicKeyData", [{"eimId": "e", "counterValue": 1}], code=7)
    s.add_initial("commandError: an eimIdType the module does not name", [dict(data1, eimIdType=4)], code=7)
    s.add_initial("commandError: one eimId twice", [data1, dict(data1, eimPublicKeyData=pk(PK_B))], code=7)
    no_id = tlv("BF57", tlv("A0", tlv("30", tlv("83", b"\x01") + tlv("A5", tlv("A0", content(PK_A))))))
    s.add_initial("commandError: no eimId at all", [], code=7, request=no_id)
    s.add_initial("ciPKUnknown (4.2.25.2 #03, EIM_CONFIG_DATA2_ADD_UKNOWN_EUICC_CI_PKID)", [dict(data2, euiccCiPKId=CI_RANDOM)], code=3)
    s.add_initial("ciPKUnknown: the identifier cut short", [dict(data2, euiccCiPKId=CI_NIST[:19])], code=3)
    s.add_initial("invalidAssociationToken", [dict(data1, associationToken=5)], code=5)
    s.add_initial("invalidAssociationToken: 0", [dict(data1, associationToken=0)], code=5)
    s.add_initial("the order: counter before memory", [dict(data1, eimFqdn="f" * 256), dict(data2, counterValue=big)], code=6)
    s.add_initial("the order: memory before eimId", [{"eimId": "", "counterValue": 1, "eimPublicKeyData": pk(PK_A)},
                                                      dict(data2, eimFqdn="f" * 256)], code=1)
    s.add_initial("the order: eimId before the CI key", [dict(data2, euiccCiPKId=CI_RANDOM), dict(data1, eimIdType=9)], code=7)
    s.add_initial("the order: the CI key before the token", [dict(data1, associationToken=2), dict(data2, euiccCiPKId=CI_RANDOM)], code=3)
    s.get("nothing was stored by any of them")
    s.token_is("and no token given")
    s.add_initial("an empty list: nothing to store", [])
    s.get("still nothing")
    s.add_initial("the largest key the card keeps", [dict(data1, eimPublicKeyData=cert(CERT_1024))])
    s.get("answered whole")

    s.fresh("the token counter at its end")
    s.token_set("the counter at 0xFFFFFFFE", 0xFFFFFFFE)
    s.add_initial("two tokens asked for, one left: undefinedError", [dict(plain, eimId="a"), dict(plain, eimId="b")], code=127)
    s.add_initial("one token: the last one", [dict(plain, eimId="a")])
    s.get("with token 0xFFFFFFFF")
    s.token_is("the counter at its end")

    s.fresh("requests that are not the type")
    good = ref.encode("AddInitialEimRequest", {"eimConfigurationDataList": [data1]})
    s.raw("AddInitialEim cut by one octet", good[:-1], 0x6A80)
    s.raw("AddInitialEim with an octet behind it", good + b"\x00", 0x6A80)
    s.raw("AddInitialEim of no content", bytes.fromhex("BF5700"), 0x6A80)
    s.raw("AddInitialEim whose length claims more", bytes.fromhex("BF5705A0023000"), 0x6A80)
    s.raw("AddInitialEim whose entry is no SEQUENCE", bytes.fromhex("BF5704A0020400"), 0x6A80)
    s.raw("GetEimConfigurationData cut by one octet", bytes.fromhex("BF5505A003800165")[:-1], 0x6A80)
    s.raw("GetEimConfigurationData whose length claims more", bytes.fromhex("BF5505A0038002"), 0x6A80)
    s.raw("GetEimConfigurationData with an empty eimId", bytes.fromhex("BF5504A0028000"), 0x6A80)
    s.raw("GetEimConfigurationData with a member out of the CHOICE", bytes.fromhex("BF5505A003810165"), 0x6A80)
    s.get("nothing stored")

    # ---- GetEimConfigurationData longer than the response buffer: made again a window at a time ----
    s.fresh("four eIMs with large certificates")
    four = [{"eimId": f"eim{i}.example.test", "eimIdType": 2, "counterValue": i, "eimPublicKeyData": cert(CERT_600),
             "trustedPublicKeyDataTls": tls_cert(CERT_600)} for i in range(4)]
    s.add_initial("the first of them (a request holds one: URDOS_ISDR_REQUEST_MAX)", four[:1])
    s.add_initial("no more by AddInitialEim", four[1:2], code=2)
    s.package("addEim of the second", "eim0.example.test", 5, [("addEim", four[1])], [("addEimResult", ("addEimResultCode", 0))])
    s.card.add(four[1], 1)
    s.counter("eim0.example.test", 5)
    s.package("addEim of the third", "eim0.example.test", 6, [("addEim", four[2])], [("addEimResult", ("addEimResultCode", 0))])
    s.card.add(four[2], 2)
    s.counter("eim0.example.test", 6)
    s.package("addEim of the fourth", "eim1.example.test", 2, [("addEim", four[3])], [("addEimResult", ("addEimResultCode", 0))])
    s.card.add(four[3], 3)
    s.counter("eim1.example.test", 2)
    s.get("all four, some 5,000 octets")
    s.get("the third alone", "eim2.example.test")
    s.package("addEim of a fifth: insufficientMemory", "eim1.example.test", 3,
              [("addEim", {"eimId": "eim5", "counterValue": 1, "eimPublicKeyData": pk(PK_A)})],
              [("addEimResult", ("addEimResultCode", 1))])
    s.counter("eim1.example.test", 3)
    s.power("all four survive")
    s.get("all four again")

    # ---- the eCOs (clauses 3.5.1.1 to 3.5.1.4) ----
    s.fresh("the eCOs")
    s.add_initial("EIM_CONFIG_DATA1", [data1])
    s.package("listEim of one (LIST_EIM_RES_OK_1)", TEST_EIM_ID1, 6, [("listEim", {})],
              [("listEimResult", ("eimIdList", [{"eimId": TEST_EIM_ID1}]))])
    s.counter(TEST_EIM_ID1, 6)
    s.package("addEim of EIM_CONFIG_DATA2 (ADD_EIM_RES_OK_1)", TEST_EIM_ID1, 7, [("addEim", data2)], [("addEimResult", ("addEimResultCode", 0))])
    s.card.add(data2, 1)
    s.counter(TEST_EIM_ID1, 7)
    s.package("listEim of two (LIST_EIM_RESULT), with a transaction identifier (LIST_EIM_RES_OK_2)", TEST_EIM_ID2, 6, [("listEim", {})],
              [("listEimResult", ("eimIdList", [{"eimId": TEST_EIM_ID1}, {"eimId": TEST_EIM_ID2}]))], transaction=bytes(range(16)))
    s.counter(TEST_EIM_ID2, 6)
    s.get("both, each in its slot (4.2.30.2 #03)")
    s.package("addEim that exists (ADD_EIM_RES_ASSOCIATED_EIM_ALREADY_EXISTS)", TEST_EIM_ID1, 8, [("addEim", data2)],
              [("addEimResult", ("addEimResultCode", 2))])
    s.counter(TEST_EIM_ID1, 8)
    s.package("addEim with eimId of 129 characters (ADD_EIM_RES_ERR_COMMAND_ERROR)", TEST_EIM_ID1, 9,
              [("addEim", {"eimId": TEST_EIM_ID129, "counterValue": 1, "eimPublicKeyData": pk(PK_A)})], [("addEimResult", ("addEimResultCode", 7))])
    s.counter(TEST_EIM_ID1, 9)
    s.package("addEim with no counterValue: commandError", TEST_EIM_ID1, 10, [("addEim", {"eimId": "x", "eimPublicKeyData": pk(PK_A)})],
              [("addEimResult", ("addEimResultCode", 7))])
    s.counter(TEST_EIM_ID1, 10)
    s.package("addEim with no key: commandError", TEST_EIM_ID1, 11, [("addEim", {"eimId": "x", "counterValue": 1})],
              [("addEimResult", ("addEimResultCode", 7))])
    s.counter(TEST_EIM_ID1, 11)
    s.package("addEim counter out of range (ADD_EIM_RES_ERR_COUNTER_OUT_OF_RANGE)", TEST_EIM_ID1, 12,
              [("addEim", {"eimId": "x", "counterValue": big, "eimPublicKeyData": pk(PK_A)})], [("addEimResult", ("addEimResultCode", 6))])
    s.counter(TEST_EIM_ID1, 12)
    s.package("addEim with a token not -1: invalidAssociationToken", TEST_EIM_ID1, 13,
              [("addEim", {"eimId": "x", "counterValue": 1, "eimPublicKeyData": pk(PK_A), "associationToken": 7})],
              [("addEimResult", ("addEimResultCode", 5))])
    s.counter(TEST_EIM_ID1, 13)
    s.package("addEim with an unknown CI key (ADD_EIM_RES_ERR_CI_PK_UNKNOWN)", TEST_EIM_ID1, 14,
              [("addEim", {"eimId": "x", "counterValue": 1, "eimPublicKeyData": pk(PK_A), "euiccCiPKId": CI_RANDOM})],
              [("addEimResult", ("addEimResultCode", 3))])
    s.counter(TEST_EIM_ID1, 14)
    s.package("addEim beyond the card's room for a key: insufficientMemory", TEST_EIM_ID1, 15,
              [("addEim", {"eimId": "x", "counterValue": 1, "eimPublicKeyData": cert(CERT_OVER)})], [("addEimResult", ("addEimResultCode", 1))])
    s.counter(TEST_EIM_ID1, 15)
    s.package("the order: memory before the eimId", TEST_EIM_ID1, 16,
              [("addEim", {"eimId": "", "counterValue": 1, "eimPublicKeyData": cert(CERT_OVER)})], [("addEimResult", ("addEimResultCode", 1))])
    s.counter(TEST_EIM_ID1, 16)
    s.package("the order: the eimId before its being there", TEST_EIM_ID1, 17,
              [("addEim", {"eimId": TEST_EIM_ID2, "eimPublicKeyData": pk(PK_A)})], [("addEimResult", ("addEimResultCode", 7))])
    s.counter(TEST_EIM_ID1, 17)
    s.package("the order: being there before the counter", TEST_EIM_ID1, 18,
              [("addEim", {"eimId": TEST_EIM_ID2, "counterValue": big, "eimPublicKeyData": pk(PK_A)})],
              [("addEimResult", ("addEimResultCode", 2))])
    s.counter(TEST_EIM_ID1, 18)
    s.package("the order: the token before the CI key", TEST_EIM_ID1, 19,
              [("addEim", {"eimId": "x", "counterValue": 1, "eimPublicKeyData": pk(PK_A), "associationToken": 3, "euiccCiPKId": CI_RANDOM})],
              [("addEimResult", ("addEimResultCode", 5))])
    s.counter(TEST_EIM_ID1, 19)
    s.package("an error ends the package: the listEim behind it is not done", TEST_EIM_ID1, 20,
              [("addEim", data2), ("listEim", {})], [("addEimResult", ("addEimResultCode", 2))])
    s.counter(TEST_EIM_ID1, 20)
    third = {"eimId": "eim3", "counterValue": 100, "eimPublicKeyData": pk(PK_BRP), "associationToken": -1, "euiccCiPKId": CI_BRP}
    s.package("addEim with a token, then listEim", TEST_EIM_ID1, 21, [("addEim", third), ("listEim", {})],
              [("addEimResult", ("associationToken", 1)),
               ("listEimResult", ("eimIdList", [{"eimId": TEST_EIM_ID1}, {"eimId": TEST_EIM_ID2}, {"eimId": "eim3"}]))])
    s.card.add(third, 2)
    s.counter(TEST_EIM_ID1, 21)
    s.token_is("one token")
    s.get("three")

    # updateEim (clause 3.5.1.3): the codes in their order.
    s.package("updateEim of an eIM that is not there (UPDATE_EIM_RES_ERR_EIM_NOT_FOUND)", TEST_EIM_ID1, 22,
              [("updateEim", {"eimId": "nobody", "counterValue": 1})], [("updateEimResult", 1)])
    s.counter(TEST_EIM_ID1, 22)
    s.package("updateEim with a token (UPDATE_EIM_RES_ERR_COMMAND_ERROR)", TEST_EIM_ID1, 23,
              [("updateEim", {"eimId": TEST_EIM_ID2, "associationToken": -1})], [("updateEimResult", 7)])
    s.counter(TEST_EIM_ID1, 23)
    s.package("updateEim with nothing to change", TEST_EIM_ID1, 24, [("updateEim", {"eimId": TEST_EIM_ID2})], [("updateEimResult", 7)])
    s.counter(TEST_EIM_ID1, 24)
    s.package("updateEim with the proprietary member alone: nothing the clause lets change", TEST_EIM_ID1, 25,
              [("updateEim", {"eimId": TEST_EIM_ID2, "eSipaProprietaryProtocolInformation": vendor})], [("updateEimResult", 7)])
    s.counter(TEST_EIM_ID1, 25)
    s.package("updateEim to a counter beyond the card's (UPDATE_EIM_RES_ERR_COUNTER_OUT_OF_RANGE)", TEST_EIM_ID1, 26,
              [("updateEim", {"eimId": TEST_EIM_ID2, "counterValue": big})], [("updateEimResult", 6)])
    s.counter(TEST_EIM_ID1, 26)
    s.package("updateEim to a lower counter without a key (EIM_CONFIG_DATA1_UPDATE_LOWER_COUNTER)", TEST_EIM_ID1, 27,
              [("updateEim", {"eimId": TEST_EIM_ID2, "counterValue": 0})], [("updateEimResult", 7)])
    s.counter(TEST_EIM_ID1, 27)
    s.package("updateEim with an unknown CI key (UPDATE_EIM_RES_ERR_UNKNOWN_EUICC_CI_PKID)", TEST_EIM_ID1, 28,
              [("updateEim", {"eimId": TEST_EIM_ID2, "euiccCiPKId": CI_RANDOM})], [("updateEimResult", 3)])
    s.counter(TEST_EIM_ID1, 28)
    s.package("updateEim with an unnamed eimIdType: commandError", TEST_EIM_ID1, 29,
              [("updateEim", {"eimId": TEST_EIM_ID2, "eimIdType": 0})], [("updateEimResult", 7)])
    s.counter(TEST_EIM_ID1, 29)
    s.package("updateEim to an FQDN the card cannot hold: undefinedError", TEST_EIM_ID1, 30,
              [("updateEim", {"eimId": TEST_EIM_ID2, "eimFqdn": "f" * 256})], [("updateEimResult", 127)])
    s.counter(TEST_EIM_ID1, 30)
    s.package("the order: not found before a token", TEST_EIM_ID1, 31,
              [("updateEim", {"eimId": "nobody", "associationToken": -1})], [("updateEimResult", 1)])
    s.counter(TEST_EIM_ID1, 31)
    s.package("the order: a lower counter before the CI key", TEST_EIM_ID1, 32,
              [("updateEim", {"eimId": TEST_EIM_ID2, "counterValue": 1, "euiccCiPKId": CI_RANDOM})], [("updateEimResult", 7)])
    s.counter(TEST_EIM_ID1, 32)
    s.get("nothing changed")
    s.package("updateEim of the counter (EIM_CONFIG_DATA2_UPDATE_COUNTER, UPDATE_EIM_RES_OK_1)", TEST_EIM_ID1, 33,
              [("updateEim", {"eimId": TEST_EIM_ID2, "counterValue": 50})], [("updateEimResult", 0)])
    s.counter(TEST_EIM_ID2, 50)
    s.counter(TEST_EIM_ID1, 33)
    s.package("updateEim to a lower counter with a new key", TEST_EIM_ID1, 34,
              [("updateEim", {"eimId": TEST_EIM_ID2, "counterValue": 2, "eimPublicKeyData": cert(CERT_A)})], [("updateEimResult", 0)])
    i2 = s.card.find(TEST_EIM_ID2)
    s.card.slots[i2].update({"counterValue": 2, "eimPublicKeyData": cert(CERT_A)})
    s.counter(TEST_EIM_ID1, 34)
    changes = {"eimId": TEST_EIM_ID2, "eimFqdn": "other.example.test", "eimIdType": 1, "trustedPublicKeyDataTls": tls_cert(CERT_CA),
               "eimSupportedProtocol": (b"\x60", 3), "euiccCiPKId": CI_BRP, "indirectProfileDownload": None,
               "eSipaProprietaryProtocolInformation": vendor}
    s.package("updateEim of every other member", TEST_EIM_ID1, 35, [("updateEim", changes)], [("updateEimResult", 0)])
    s.card.slots[i2].update({k: v for k, v in changes.items() if k != "eimId"})
    s.card.slots[i2]["eimSupportedProtocol"] = bits_of(mask_of(changes["eimSupportedProtocol"]))
    s.counter(TEST_EIM_ID1, 35)
    s.get("the updated entry")
    s.package("updateEim of the key to a certificate of 1000 octets", TEST_EIM_ID1, 36,
              [("updateEim", {"eimId": TEST_EIM_ID2, "eimPublicKeyData": cert(CERT_1000)})], [("updateEimResult", 0)])
    s.card.slots[i2]["eimPublicKeyData"] = cert(CERT_1000)
    s.counter(TEST_EIM_ID1, 36)
    s.package("updateEim of the TLS key to one of 1000 too: beyond the entry's room, undefinedError", TEST_EIM_ID1, 37,
              [("updateEim", {"eimId": TEST_EIM_ID2, "trustedPublicKeyDataTls": tls_cert(CERT_1000)})], [("updateEimResult", 127)])
    s.counter(TEST_EIM_ID1, 37)
    s.get("as before")

    # deleteEim (clause 3.5.1.2).
    no_target = tlv("A9", b"")
    s.package("deleteEim of one that is not there (DELETE_EIM_RES_ERR_EIM_NOT_FOUND)", TEST_EIM_ID1, 38,
              [("deleteEim", {"eimId": "nobody"})], [("deleteEimResult", 1)])
    s.counter(TEST_EIM_ID1, 38)
    s.package("deleteEim of another (DELETE_EIM_RES_OK_1)", TEST_EIM_ID1, 39, [("deleteEim", {"eimId": "eim3"})], [("deleteEimResult", 0)])
    s.card.slots[s.card.find("eim3")] = None
    s.counter(TEST_EIM_ID1, 39)
    s.package("deleteEim of itself, then listEim: it is gone at once", TEST_EIM_ID2, 7,
              [("deleteEim", {"eimId": TEST_EIM_ID2}), ("listEim", {}), ("addEim", dict(plain, eimId="eim4", associationToken=-1))],
              [("deleteEimResult", 0), ("listEimResult", ("eimIdList", [{"eimId": TEST_EIM_ID1}])), ("addEimResult", ("associationToken", 2))])
    s.card.slots[i2] = None
    s.card.add(dict(plain, eimId="eim4", associationToken=-1), 2)
    s.get("testeim1 and eim4: the deleted eIM's slot was not given in its own package")
    s.package("deleteEim of eim4 and of testeim1, the sender, last: lastEimDeleted", TEST_EIM_ID1, 40,
              [("deleteEim", {"eimId": "eim4"}), ("deleteEim", {"eimId": TEST_EIM_ID1})], [("deleteEimResult", 0), ("deleteEimResult", 2)])
    s.card.slots = [None] * 4
    s.get("nothing left")
    s.add_initial("AddInitialEim is taken again (clause 5.13.9)", [dict(data1, associationToken=-1)])
    s.token_is("token 3")
    s.get("the new entry with its token")
    # A deleteEim without its eimId: hand-made, as asn1tools cannot leave the member out (DELETE_EIM_RES_ERR_COMMAND_ERROR).
    head = tlv("80", TEST_EIM_ID1.encode()) + tlv("5A", EID) + tlv("81", codec.integer(41))
    signed = tlv("30", head + tlv("A1", no_target))
    request = tlv("BF51", signed + tlv("5F37", SIGNATURE))
    response = ref.encode("EuiccPackageResult", ("euiccPackageResultSigned", {
        "euiccPackageResultDataSigned": {"eimId": TEST_EIM_ID1, "counterValue": 41, "seqNumber": SEQ, "euiccResult": [("deleteEimResult", 7)]},
        "euiccSignEPR": SIGN_EPR}))
    s.row(ECO, "deleteEim with no eimId (DELETE_EIM_RES_ERR_COMMAND_ERROR)", request, response, value=512)
    s.counter(TEST_EIM_ID1, 41)
    s.package("listEim with no room for its list: listEimError undefinedError", TEST_EIM_ID1, 42, [("listEim", {})],
              [("listEimResult", ("listEimError", 127))], scratch=8)
    s.counter(TEST_EIM_ID1, 42)
    s.token_set("the token counter at its end", 0xFFFFFFFF)
    s.package("addEim with the token counter at its end: undefinedError", TEST_EIM_ID1, 43,
              [("addEim", dict(plain, eimId="late"))], [("addEimResult", ("addEimResultCode", 127))])
    s.counter(TEST_EIM_ID1, 43)
    s.get("one entry")

    s.fresh("the last eIM deletes itself")
    s.add_initial("one eIM again", [data1])
    s.package("deleteEim of the only eIM, the sender: lastEimDeleted (DELETE_EIM_RES_ERR_LAST_EIM_DELETED)", TEST_EIM_ID1, 6,
              [("deleteEim", {"eimId": TEST_EIM_ID1}), ("listEim", {})], [("deleteEimResult", 2), ("listEimResult", ("eimIdList", []))])
    s.card.slots = [None] * 4
    s.get("no eIM is left")
    s.add_initial("and AddInitialEim is taken", [data2])

    # The steps the tests' churn and full-card cases run again and again (tests/test_eim_config.c).
    s.fresh("churn")
    s.add_initial("churn: EIM_CONFIG_DATA1", [data1])
    s.package("churn: addEim of EIM_CONFIG_DATA2", TEST_EIM_ID1, 6, [("addEim", data2)], [("addEimResult", ("addEimResultCode", 0))])
    s.card.add(data2, 1)
    s.package("churn: deleteEim of EIM_CONFIG_DATA2 by the other (DELETE_EIM_RES_OK_1)", TEST_EIM_ID1, 7,
              [("deleteEim", {"eimId": TEST_EIM_ID2})], [("deleteEimResult", 0)])
    s.card.slots[1] = None
    s.get("churn: one left")

    # The largest entry the card keeps, URDOS_EIM_STORED_MAX octets with every member at its longest head, answered
    # whole by a search whose request is too long to be kept for a response made again (URDOS_ISDR_AGAIN_MAX, 128).
    s.fresh("an entry of URDOS_EIM_STORED_MAX octets")
    long_id = "L" * 128
    long_fqdn = "f" * 255

    def vendor_of(n: int):
        for k in range(0, 200):
            v = [{"vendorOid": "2.999.10", "vendorSpecificData": tlv("04", b"\x33" * k)}]
            if len(content(ref.encode("VendorSpecificExtension", v))) == n:
                return v
        sys.exit(f"no VendorSpecificExtension of {n} octets")

    def cert_whole(n: int):
        """A certificate whose alternative is n octets whole ('A1 82' and two octets of length for n >= 260)."""
        made = certificate_of(KEY_A, n - 4, n - 4)
        assert len(content(made)) + 4 == n
        return made

    vendor_128 = vendor_of(128)
    rest = STORED_MAX - (128 + 255 + 20 + 128)
    for k_whole in range(900, 960):
        try:
            key_cert, tls_cert_bytes = cert_whole(k_whole), cert_whole(rest - k_whole)
            break
        except (AssertionError, SystemExit):
            continue
    else:
        sys.exit("no pair of certificates fills the entry exactly")
    largest = {"eimId": long_id, "eimFqdn": long_fqdn, "eimIdType": 1, "counterValue": 1, "associationToken": -1,
               "eimPublicKeyData": cert(key_cert), "eimSupportedProtocol": (b"\x80", 1), "indirectProfileDownload": None,
               "eSipaProprietaryProtocolInformation": vendor_128}
    s.token_set("a token of five octets to come", 0xF0000000)
    s.add_initial("the entry without its TLS key", [largest])
    s.package("updateEim to the TLS key that fills it to URDOS_EIM_STORED_MAX", long_id, 2,
              [("updateEim", {"eimId": long_id, "trustedPublicKeyDataTls": tls_cert(tls_cert_bytes)})], [("updateEimResult", 0)])
    s.card.slots[0]["trustedPublicKeyDataTls"] = tls_cert(tls_cert_bytes)
    s.counter(long_id, 2)
    s.get("answered whole by a search, 2048 octets", long_id)
    if len(ref.encode("GetEimConfigurationDataResponse", {"eimConfigurationDataList": [s.card.answer(s.card.slots[0])]})) != 2048:
        sys.exit("the largest entry is not answered in 2048 octets: URDOS_EIM_ANSWER_HEADS does not hold")
    over = certificate_of(KEY_A, rest - k_whole - 4 + 1, rest - k_whole - 4 + 8)  # a few octets beyond
    s.package("updateEim to a TLS key one octet longer: undefinedError", long_id, 3,
              [("updateEim", {"eimId": long_id, "trustedPublicKeyDataTls": tls_cert(over)})], [("updateEimResult", 127)])
    s.counter(long_id, 3)
    s.get("unchanged", long_id)

    # A directory that does not read: what the functions answer.
    s.fresh("a directory that does not read")
    s.add_initial("one eIM", [data1])
    s.corrupt("the directory written with another version")
    s.add_initial("AddInitialEim: there is something", [data2], code=2)
    s.raw("GetEimConfigurationData: no answer", ref.encode("GetEimConfigurationDataRequest", {}), 0x6F00)
    s.reset("resetEimConfigData removes it")
    s.get("empty again")

    lines = [
        C_HEADER + "/*",
        " * UrdOS tests: the vectors of tests/test_eim_config.c. Written by tools/vectors/eim_config.py; not edited by hand.",
        " *",
        " * The octets are asn1tools' own, from the ASN.1 module of GSMA SGP.32 v1.3 and the modules it imports (as",
        " * tools/vectors/eim_codec.py loads them), each read back and compared member for member. The codes each step owes",
        " * are the text's (SGP.32 v1.3 clauses 3.5.1, 5.9.4, 5.9.5, 5.9.18); the configuration after each step is a model's.",
        f" * {ref.count} values encoded and read back; {len(s.rows)} steps.",
        " */",
        "",
        "static const vec_step VEC_STEPS[] = {",
    ]
    lines.extend(f"    {r}," for r in s.rows)
    lines.append("};")
    lines.append(f"static const unsigned VEC_STEPS_COUNT = {len(s.rows)}u;")
    lines.append("")
    # The material of the tests' own cases (the power cuts).
    lines.append(f"static const char VEC_PK_A[] = {codec.hexs(PK_A)};")
    lines.append(f"static const char VEC_CERT_600[] = {codec.hexs(CERT_600)};")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    check = "--check" in argv
    args = [a for a in argv[1:] if a != "--check"]
    if len(args) not in (2, 3):
        sys.exit(__doc__)
    text = build(pathlib.Path(args[0]), pathlib.Path(args[1]))
    if len(args) == 2:
        sys.stdout.write(text)
        return 0
    target = pathlib.Path(args[2])
    if check:
        if not target.is_file() or target.read_text(encoding="utf-8") != text:
            print(f"{target} is not what this script writes")
            return 1
        print(f"{target}: as written")
        return 0
    target.write_text(text, encoding="utf-8")
    print(f"{target}: {len(text.splitlines())} lines")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
