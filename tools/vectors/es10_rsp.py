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

"""UrdOS: the reference vectors of the RSP session's ES10 codec (tests/vectors/es10_rsp.inc, read by tests/test_es10_rsp.c).

Every message of core/src/es10_rsp.c is encoded here by asn1tools from the ASN.1 module, decoded again and held to
the members that went in (asn1tools drops a key its schema does not define), and written out with where each member
lies in it: a second TLV reader (osmocom.tlv) finds the places, so the C decoder is held to offsets it did not
work out itself.

The module is pySim's esim/asn1/rsp/rsp.asn, the SGP.22 version 2 module, brought to the text of SGP.22 v2.7 where the
two differ (PATCHES below: each names its page and fails unless its old text occurs exactly once). A second copy of
it with one more member behind the last of each SEQUENCE and one more alternative in CtxParams1 encodes what a later
version may send (EXTENSIONS).

The bound profile packages are made by pySim's server side (pySim.esim.es8p.BoundProfilePackage) from the GSMA test
profile of TS.48 v7.1 and cut into STORE DATA commands as SGP.22 v2.7 clauses 2.5.5 and 5.7.6 have it; pySim opens
them again, as a card would, before they are written out. Every key here is made up from a text in this file.

Usage: es10_rsp.py [--library <converted specification library>] [tests/vectors/es10_rsp.inc]
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import os
import re
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)
import types

import asn1tools
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.x509.oid import NameOID
from osmocom.tlv import bertlv_encode_len, bertlv_encode_tag, bertlv_parse_len, bertlv_parse_tag_raw

import pySim.esim
from pySim.esim import bsp as pysim_bsp
from pySim.esim import es8p

LIBRARY = os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY"
PROFILE_FILE = "_assets/TS.48-v7.1/eSIM_GTP_SAIP2.3/TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV.rename2der"

# ---- the module -------------------------------------------------------------------------------------------------

# SGP.22 v2.7 clause 4.2 (page 126), as printed.
DEVICE_CAPABILITIES_V27 = """DeviceCapabilities ::= SEQUENCE { -- Highest fully supported release for each definition
    gsmSupportedRelease VersionType OPTIONAL,
    utranSupportedRelease VersionType OPTIONAL,
    cdma2000onexSupportedRelease VersionType OPTIONAL,
    cdma2000hrpdSupportedRelease VersionType OPTIONAL,
    cdma2000ehrpdSupportedRelease VersionType OPTIONAL,
    eutranEpcSupportedRelease VersionType OPTIONAL,
    contactlessSupportedRelease VersionType OPTIONAL,
    rspCrlSupportedVersion VersionType OPTIONAL,
    nrEpcSupportedRelease VersionType OPTIONAL,
    nr5gcSupportedRelease VersionType OPTIONAL,
    eutran5gcSupportedRelease VersionType OPTIONAL,
    lpaSvn VersionType OPTIONAL,
    catSupportedClasses CatSupportedClasses OPTIONAL,
    euiccFormFactorType EuiccFormFactorType OPTIONAL,
    deviceAdditionalFeatureSupport DeviceAdditionalFeatureSupport OPTIONAL
}

DeviceAdditionalFeatureSupport ::= SEQUENCE {
    naiSupport VersionType OPTIONAL,
    groupOfDeviceManufacturerOid OBJECT IDENTIFIER OPTIONAL
}

CatSupportedClasses ::= BIT STRING
EuiccFormFactorType ::= INTEGER
"""

# (where SGP.22 v2.7 has it, a pattern that occurs exactly once in pySim's module, what v2.7 prints)
PATCHES = [
    ("clause 2.4a.1.0 (page 36): Octet4, which pySim's module lacks",
     r"Octet8 ::= OCTET STRING \(SIZE\(8\)\)\n",
     "Octet4 ::= OCTET STRING (SIZE(4))\nOctet8 ::= OCTET STRING (SIZE(8))\n"),
    ("clause 4.2 (page 126): tac is Octet4 (pySim: Octet8)",
     r"    tac Octet8,\n",
     "    tac Octet4,\n"),
    ("clause 4.2 (page 126): the fifteen members of DeviceCapabilities and the three types behind them (pySim: nine)",
     r"DeviceCapabilities ::= SEQUENCE \{.*?\n\}\n",
     DEVICE_CAPABILITIES_V27),
    ("clause 5.7.14 (page 215): the seven values of CancelSessionReason (pySim: four)",
     r"CancelSessionReason ::= INTEGER \{endUserRejection\(0\), postponed\(1\), timeout\(2\), pprNotAllowed\(3\)\}\n",
     "CancelSessionReason ::= INTEGER {endUserRejection(0), postponed(1), timeout(2), pprNotAllowed(3), "
     "metadataMismatch(4), loadBppExecutionError(5), undefinedReason(127)}\n"),
]

# What a later version may add: (type, the member put behind its last). EXTENSIBILITY IMPLIED lets every one in.
EXTENSIONS = [
    ("AuthenticateServerRequest", "later [9] OCTET STRING OPTIONAL"),
    ("ServerSigned1", "later [9] OCTET STRING OPTIONAL"),
    ("CtxParams1", "ctxParamsForLater CtxParamsForCommonAuthentication"),
    ("CtxParamsForCommonAuthentication", "later OCTET STRING OPTIONAL"),
    ("DeviceInfo", "later OCTET STRING OPTIONAL"),
    ("DeviceCapabilities", "later OCTET STRING OPTIONAL"),
    ("DeviceAdditionalFeatureSupport", "later OCTET STRING OPTIONAL"),
    ("PrepareDownloadRequest", "later [9] OCTET STRING OPTIONAL"),
    ("SmdpSigned2", "later [9] OCTET STRING OPTIONAL"),
    ("CancelSessionRequest", "later OCTET STRING OPTIONAL"),
    ("InitialiseSecureChannelRequest", "later [9] OCTET STRING OPTIONAL"),
    ("ControlRefTemplate", "later [9] OCTET STRING OPTIONAL"),
    ("ConfigureISDPRequest", "later [9] OCTET STRING OPTIONAL"),
    ("ReplaceSessionKeysRequest", "later OCTET STRING OPTIONAL"),
]

# The enumerations, transcribed from the pages (the C side has its own transcription in urdos/es10_rsp.h).
AUTHENTICATE_ERRORS = [  # SGP.22 v2.7 clause 5.7.13, AuthenticateErrorCode (page 214)
    ("invalidCertificate", 1), ("invalidSignature", 2), ("unsupportedCurve", 3), ("noSessionContext", 4),
    ("invalidOid", 5), ("euiccChallengeMismatch", 6), ("ciPKUnknown", 7), ("undefinedError", 127)]
DOWNLOAD_ERRORS = [  # clause 5.7.5, DownloadErrorCode (page 202)
    ("invalidCertificate", 1), ("invalidSignature", 2), ("unsupportedCurve", 3), ("noSessionContext", 4),
    ("invalidTransactionId", 5), ("undefinedError", 127)]
CANCEL_REASONS = [  # clause 5.7.14, CancelSessionReason (page 215)
    ("endUserRejection", 0), ("postponed", 1), ("timeout", 2), ("pprNotAllowed", 3), ("metadataMismatch", 4),
    ("loadBppExecutionError", 5), ("undefinedReason", 127)]
CANCEL_ERRORS = [  # clause 5.7.14, cancelSessionResponseError (page 215)
    ("invalidTransactionId", 5), ("undefinedError", 127)]


def module_text() -> str:
    folder = os.path.join(os.path.dirname(pySim.esim.__file__), "asn1", "rsp")
    with open(os.path.join(folder, "rsp.asn"), encoding="utf-8") as handle:
        return handle.read()


def pkix_text() -> str:
    folder = os.path.join(os.path.dirname(pySim.esim.__file__), "asn1", "rsp")
    text = ""
    for name in ("PKIX1Explicit88.asn", "PKIX1Implicit88.asn"):
        with open(os.path.join(folder, name), encoding="utf-8") as handle:
            text += handle.read() + "\n"
    return text


def patched(text: str) -> str:
    for where, old, new in PATCHES:
        found = re.findall(old, text, flags=re.S)
        if len(found) != 1:
            raise SystemExit(f"patch '{where}': its old text occurs {len(found)} times in pySim's module, not once")
        text = re.sub(old, lambda _match, new=new: new, text, count=1, flags=re.S)
    return text


def extended(text: str) -> str:
    for name, member in EXTENSIONS:
        match = re.search(r"^" + name + r" ::= [^\n]*\{.*?\n\}", text, flags=re.S | re.M)
        if match is None:
            raise SystemExit(f"extension of {name}: the type is not in the module")
        # Without its comments: the comma goes behind the last member, not behind what is said about it.
        body = re.sub(r"/\*.*?\*/", "", re.sub(r"--[^\n]*", "", match.group(0)), flags=re.S)
        text = text[:match.start()] + body[:-2].rstrip() + ",\n    " + member + "\n}" + text[match.end():]
    return text


# ---- holding asn1tools to what went in ------------------------------------------------------------------------------

def same(put, got) -> bool:
    if isinstance(put, dict):
        return isinstance(got, dict) and set(put) == set(got) and all(same(put[k], got[k]) for k in put)
    if isinstance(put, (bytes, bytearray)):
        return isinstance(got, (bytes, bytearray)) and bytes(put) == bytes(got)
    if isinstance(put, (tuple, list)):
        return isinstance(got, (tuple, list)) and len(put) == len(got) and all(same(a, b) for a, b in zip(put, got))
    return put == got


def encode(module, name: str, value) -> bytes:
    der = module.encode(name, value)
    if not same(value, module.decode(name, der)):
        raise SystemExit(f"{name}: the encoding lost or changed a member: {value!r}")
    return bytes(der)


# ---- a second TLV reader -----------------------------------------------------------------------------------------

def tlvs(data: bytes, base: int = 0) -> list[tuple[int, int, int, int]]:
    """(raw tag, where it begins, octets of tag and length, octets of value) for each value of `data`."""
    out = []
    at = 0
    while at < len(data):
        tag, rest = bertlv_parse_tag_raw(data[at:])
        length, rest = bertlv_parse_len(rest)
        header = len(data) - at - len(rest)
        out.append((tag, base + at, header, length))
        at += header + length
    if at != len(data):
        raise ValueError("a value ends behind its container")
    return out


def locate(der: bytes, *path) -> tuple[int, int, int, int]:
    """The value at a path of raw tags; a step (tag, n) is the n-th value with that tag."""
    low, high = 0, len(der)
    found = None
    for step in path:
        tag, index = step if isinstance(step, tuple) else (step, 0)
        found = [item for item in tlvs(der[low:high], low) if item[0] == tag][index]
        low = found[1] + found[2]
        high = low + found[3]
    return found


def has(der: bytes, *path) -> bool:
    try:
        locate(der, *path)
    except IndexError:
        return False
    return True


def rebuilt(der: bytes, path: tuple, change) -> bytes:
    """`der` with the content of the value at `path` replaced by change(content); the lengths above it follow."""
    tag, at, header, length = locate(der, path[0])
    content = der[at + header:at + header + length]
    content = change(content) if len(path) == 1 else rebuilt(content, path[1:], change)
    return der[:at] + bertlv_encode_tag(tag) + bertlv_encode_len(len(content)) + content + der[at + header + length:]


def tlv(tag: int, value: bytes) -> bytes:
    return bertlv_encode_tag(tag) + bertlv_encode_len(len(value)) + value


# ---- the vectors, as the C test reads them ------------------------------------------------------------------------

FINE, BAD, UNKNOWN = 0, 1, 2


class Out:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.fields: list[str] = []
        self.count = 0

    def field(self, name: str) -> str:
        if name not in self.fields:
            self.fields.append(name)
        return name

    def octets(self, name: str, data: bytes) -> None:
        self.lines.append(f"static const uint8_t {name}[] = {{")
        if len(data) == 0:
            self.lines.append("    0x00 /* nothing: the length says so */")
        for at in range(0, len(data), 26):
            self.lines.append("    " + "".join(f"0x{octet:02X}," for octet in data[at:at + 26]))
        self.lines.append("};")

    def table(self, name: str, vectors: list) -> None:
        rows = []
        for label, der, facts, expect in vectors:
            self.count += 1
            base = f"{name}_{len(rows)}"
            self.octets(base, der)
            if facts:
                self.lines.append(f"static const es10_fact {base}_facts[] = {{")
                for fact in facts:
                    self.lines.append(f"    {{ ES10_F_{fact[0]}, {fact[1]}u, {fact[2]}u }},")
                self.lines.append("};")
            fact_ref = f"{base}_facts" if facts else "NULL"
            rows.append(f'    {{ "{label}", {base}, {len(der)}u, {fact_ref}, {len(facts)}u, {expect}u }},')
        self.lines.append(f"static const es10_vector {name}[] = {{")
        self.lines.extend(rows)
        self.lines.append("};")
        self.lines.append("")


OUT = Out()


def value(field: str, der: bytes, *path):
    _tag, at, header, length = locate(der, *path)
    return (OUT.field(field), at + header, length)


def whole(field: str, der: bytes, *path):
    _tag, at, header, length = locate(der, *path)
    return (OUT.field(field), at, header + length)


def number(field: str, n) -> tuple:
    return (OUT.field(field), int(n), 0)


# ---- keys, certificates, signatures: all made up here ----------------------------------------------------------

def key_of(text: str) -> ec.EllipticCurvePrivateKey:
    # 248 bits of the hash and one: a number the library takes as a private key of the curve.
    secret = int.from_bytes(hashlib.sha256(text.encode()).digest()[:31], "big") + 1
    return ec.derive_private_key(secret, ec.SECP256R1())


def point_of(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def sign(key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    """r and s, 32 octets each, as pySim's SM-DP+ puts them into '5F37'."""
    r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    key.public_key().verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def certificate(text: str, common_name: str, serial: int) -> bytes:
    key = key_of(text)
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test"), x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
               .serial_number(serial)
               .not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2036, 1, 1)))
    return builder.sign(key, hashes.SHA256(), ecdsa_deterministic=True).public_bytes(serialization.Encoding.DER)


TXID = bytes(range(0x10, 0x20))
TXID_SHORT = b"\x5A"
EUICC_CHALLENGE = bytes(range(0x20, 0x30))
SERVER_CHALLENGE = bytes(range(0x30, 0x40))
ADDRESS = "smdp.example.test"
CI_PKID = hashlib.sha1(b"UrdOS test CI").digest()
HASH_CC = hashlib.sha256(b"UrdOS test confirmation code").digest()
# Made up, no allocation: a TAC of four octets and an IMEI of eight whose last holds a digit and the filler 'F'.
TAC = bytes.fromhex("00000100")
IMEI = bytes.fromhex("000001001032540F")
# Under {2 999}, the arc of the example of ITU-T X.690 (02/2021) clause 8.19: its first subidentifier, 1079, takes two
# octets. 16384 is '81 80 00': an octet '80' that does not begin its subidentifier.
SMDP_OID = "2.999.10"
OTHER_OID = "2.999.16384.1"
MANUFACTURER_OID = "2.999.20.1"
EID = "89049032123451234512345678901235"  # the test EID of the test identities
HOST_ID = b"smdp.example.test"[:16]

KEY_AUTH = key_of("UrdOS test DPauth")
KEY_PB = key_of("UrdOS test DPpb")
KEY_EUICC = key_of("UrdOS test eUICC")
KEY_OT_EUICC = key_of("UrdOS test otSK.EUICC")
KEY_OT_SMDP = key_of("UrdOS test otSK.DP")
CERT_AUTH = certificate("UrdOS test DPauth", "auth.smdp.example.test", 0x1001)
CERT_PB = certificate("UrdOS test DPpb", "pb.smdp.example.test", 0x1002)
CERT_EUICC = certificate("UrdOS test eUICC", "euicc.example.test", 0x1003)
CERT_EUM = certificate("UrdOS test EUM", "eum.example.test", 0x1004)

# DeviceCapabilities: the twelve members that are a VersionType, by their tag number.
RELEASES = ["gsmSupportedRelease", "utranSupportedRelease", "cdma2000onexSupportedRelease", "cdma2000hrpdSupportedRelease",
            "cdma2000ehrpdSupportedRelease", "eutranEpcSupportedRelease", "contactlessSupportedRelease",
            "rspCrlSupportedVersion", "nrEpcSupportedRelease", "nr5gcSupportedRelease", "eutran5gcSupportedRelease", "lpaSvn"]

BF38, BF21, BF41, BF23, BF24, BF26, BF22, BF36 = 0xBF38, 0xBF21, 0xBF41, 0xBF23, 0xBF24, 0xBF26, 0xBF22, 0xBF36
SEQ, OCTETS, SIG, OTPK = 0x30, 0x04, 0x5F37, 0x5F49


# ---- AuthenticateServer (SGP.22 v2.7 clause 5.7.13) --------------------------------------------------------------

def ctx_params(*, matching, releases, cat=None, form=None, additional=None, imei=None, tac=TAC, later=()) -> tuple:
    capabilities = {RELEASES[n]: bytes([n + 1, 0, 0]) for n in releases}
    if cat is not None:
        capabilities["catSupportedClasses"] = cat
    if form is not None:
        capabilities["euiccFormFactorType"] = form
    if additional is not None:
        capabilities["deviceAdditionalFeatureSupport"] = dict(additional)
    if "capabilities" in later:
        capabilities["later"] = b"\xEE"
    if "additional" in later:
        capabilities["deviceAdditionalFeatureSupport"]["later"] = b"\xEE"
    info = {"tac": tac, "deviceCapabilities": capabilities}
    if imei is not None:
        info["imei"] = imei
    if "info" in later:
        info["later"] = b"\xEE"
    common = {"deviceInfo": info}
    if matching is not None:
        common["matchingId"] = matching
    if "common" in later:
        common["later"] = b"\xEE"
    return ("ctxParamsForLater" if "choice" in later else "ctxParamsForCommonAuthentication", common)


def server_signed1(*, txid=TXID, challenge=EUICC_CHALLENGE, address=ADDRESS, server_challenge=SERVER_CHALLENGE, later=()) -> dict:
    out = {"transactionId": txid, "euiccChallenge": challenge, "serverAddress": address, "serverChallenge": server_challenge}
    if "signed" in later:
        out["later"] = b"\xEE"
    return out


def authenticate_request(module, ctx: tuple, *, signed=None, later=(), pkid=CI_PKID) -> bytes:
    signed = signed if signed is not None else server_signed1(later=later)
    request = {
        "serverSigned1": signed,
        "serverSignature1": sign(KEY_AUTH, encode(module, "ServerSigned1", signed)),
        "euiccCiPKIdToBeUsed": pkid,
        "serverCertificate": module.decode("Certificate", CERT_AUTH),
        "ctxParams1": ctx,
    }
    if "request" in later:
        request["later"] = b"\xEE"
    return encode(module, "AuthenticateServerRequest", request)


def authenticate_request_facts(der: bytes, extended_request: bool, extended_device: bool) -> list:
    capabilities = (BF38, 0xA0, 0xA1, 0xA1)
    facts = [
        whole("AUTH_SIGNED1", der, BF38, SEQ),
        value("AUTH_TRANSACTION_ID", der, BF38, SEQ, 0x80),
        value("AUTH_EUICC_CHALLENGE", der, BF38, SEQ, 0x81),
        value("AUTH_SERVER_ADDRESS", der, BF38, SEQ, 0x83),
        value("AUTH_SERVER_CHALLENGE", der, BF38, SEQ, 0x84),
        value("AUTH_SIGNATURE1", der, BF38, SIG),
        value("AUTH_CI_PKID", der, BF38, OCTETS),
        whole("AUTH_CERTIFICATE", der, BF38, (SEQ, 1)),
        whole("AUTH_CTX_PARAMS1", der, BF38, 0xA0),
    ]
    if has(der, BF38, 0xA0, 0x80):
        facts.append(value("AUTH_MATCHING_ID", der, BF38, 0xA0, 0x80))
    facts.append(value("AUTH_TAC", der, BF38, 0xA0, 0xA1, 0x80))
    for n in range(len(RELEASES)):
        if has(der, *capabilities, 0x80 + n):
            _tag, at, header, length = locate(der, *capabilities, 0x80 + n)
            facts.append((OUT.field("AUTH_RELEASE"), at + header, (n << 8) | length))
    if has(der, *capabilities, 0x8C):
        _tag, at, header, length = locate(der, *capabilities, 0x8C)
        facts.append((OUT.field("AUTH_CAT_CLASSES"), at + header + 1, length - 1))
        facts.append(number("AUTH_CAT_UNUSED_BITS", der[at + header]))
    if has(der, *capabilities, 0x8D):
        facts.append(value("AUTH_FORM_FACTOR", der, *capabilities, 0x8D))
    if has(der, *capabilities, 0xAE):
        facts.append(number("AUTH_ADDITIONAL", 1))
        if has(der, *capabilities, 0xAE, 0x80):
            facts.append(value("AUTH_NAI_SUPPORT", der, *capabilities, 0xAE, 0x80))
        if has(der, *capabilities, 0xAE, 0x81):
            facts.append(value("AUTH_MANUFACTURER_OID", der, *capabilities, 0xAE, 0x81))
    if has(der, BF38, 0xA0, 0xA1, 0x82):
        facts.append(value("AUTH_IMEI", der, BF38, 0xA0, 0xA1, 0x82))
    facts.append(number("AUTH_EXTENDED", extended_request))
    facts.append(number("AUTH_DEVICE_EXTENDED", extended_device))
    return facts


def authenticate_requests(v27, ext) -> list:
    everything = dict(matching="ABCDEF-0123456789", releases=range(12), cat=(b"\xA5\x80", 9), form=3,
                      additional={"naiSupport": b"\x11\x00\x00", "groupOfDeviceManufacturerOid": MANUFACTURER_OID}, imei=IMEI)
    vectors = []

    def fine(label: str, der: bytes, extended_request=False, extended_device=False) -> None:
        vectors.append((label, der, authenticate_request_facts(der, extended_request, extended_device), FINE))

    fine("every member", authenticate_request(v27, ctx_params(**everything)))
    fine("no optional member", authenticate_request(v27, ctx_params(matching=None, releases=())))
    fine("an empty matchingId, one release, a transactionId of one octet",
         authenticate_request(v27, ctx_params(matching="", releases=(5,)), signed=server_signed1(txid=TXID_SHORT)))
    fine("releases 0, 7 and 11, a form factor of two octets, an empty additional support",
         authenticate_request(v27, ctx_params(matching=None, releases=(0, 7, 11), form=300, additional={})))
    fine("only naiSupport, a bit string with no bits, an empty address",
         authenticate_request(v27, ctx_params(matching=None, releases=(), cat=(b"", 0), additional={"naiSupport": b"\x12\x00\x00"}),
                              signed=server_signed1(address="")))
    fine("only the manufacturer's OID, a negative form factor, the IMEI",
         authenticate_request(v27, ctx_params(matching="M", releases=(), form=-129,
                                              additional={"groupOfDeviceManufacturerOid": MANUFACTURER_OID}, imei=IMEI)))
    # What a later version may add behind the last member of each SEQUENCE.
    for place, request_level in (("request", True), ("signed", True), ("common", True), ("info", False),
                                 ("capabilities", False), ("additional", False)):
        der = authenticate_request(ext, ctx_params(**everything, later=(place,)), later=(place,))
        fine(f"a member of a later version behind the last: {place}", der, request_level, not request_level)
    der = authenticate_request(ext, ctx_params(**everything, later=("choice",)))
    vectors.append(("an alternative of CtxParams1 of a later version", der, [], UNKNOWN))

    # What the module refuses: sizes (SIZE constraints of clause 2.4a.1.0 and 5.7.13), order, a member missing.
    good = authenticate_request(v27, ctx_params(**everything))

    def bad(label: str, der: bytes) -> None:
        vectors.append((label, der, [], BAD))

    bad("a transactionId of no octets", authenticate_request(v27, ctx_params(**everything), signed=server_signed1(txid=b"")))
    bad("a transactionId of 17 octets", authenticate_request(v27, ctx_params(**everything), signed=server_signed1(txid=bytes(17))))
    bad("an euiccChallenge of 15 octets", authenticate_request(v27, ctx_params(**everything), signed=server_signed1(challenge=bytes(15))))
    bad("a serverChallenge of 17 octets",
        authenticate_request(v27, ctx_params(**everything), signed=server_signed1(server_challenge=bytes(17))))
    bad("a tac of 3 octets", authenticate_request(v27, ctx_params(**{**everything, "tac": TAC[:3]})))
    bad("a tac of 8 octets, as pySim's module has it", authenticate_request(v27, ctx_params(**{**everything, "tac": TAC + TAC})))
    bad("an imei of 7 octets", authenticate_request(v27, ctx_params(**{**everything, "imei": IMEI[:7]})))
    bad("a release of 2 octets", rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1, 0x83), lambda content: content[:2]))
    bad("a naiSupport of 4 octets", rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1, 0xAE, 0x80), lambda content: content + b"\x00"))
    bad("serverChallenge before serverAddress", rebuilt(good, (BF38, SEQ), lambda c: swap(c, 2, 3)))
    bad("the certificate before the key identifier", rebuilt(good, (BF38,), lambda c: swap(c, 2, 3)))
    bad("no serverSignature1", rebuilt(good, (BF38,), lambda c: drop(c, 1)))
    bad("no ctxParams1", rebuilt(good, (BF38,), lambda c: drop(c, 4)))
    bad("a primitive [0] where ctxParams1 is due", rebuilt(good, (BF38,), lambda c: replace_tag(c, 4, 0x80)))
    bad("a primitive [1] where ctxParams1 is due", rebuilt(good, (BF38,), lambda c: replace_tag(c, 4, 0x81)))
    bad("a SET where ctxParams1 is due", rebuilt(good, (BF38,), lambda c: replace_tag(c, 4, 0x31)))
    bad("an application tag where ctxParams1 is due", rebuilt(good, (BF38,), lambda c: replace_tag(c, 4, 0x61)))
    # Each member of each SEQUENCE once more behind its last: a member twice, never one of a later version.
    for label, path in (("the request", (BF38,)), ("ServerSigned1", (BF38, SEQ)), ("CtxParamsForCommonAuthentication", (BF38, 0xA0)),
                        ("DeviceInfo", (BF38, 0xA0, 0xA1)), ("DeviceAdditionalFeatureSupport", (BF38, 0xA0, 0xA1, 0xA1, 0xAE))):
        for n in range(len(members(content_of(good, path)))):
            bad(f"{label}: member {n} once more behind the last", rebuilt(good, path, lambda c, n=n: c + members(c)[n]))
    bad("no deviceInfo", rebuilt(good, (BF38, 0xA0), lambda c: drop(c, 1)))
    bad("no tac", rebuilt(good, (BF38, 0xA0, 0xA1), lambda c: drop(c, 0)))
    bad("releases out of order", rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1), lambda c: swap(c, 3, 4)))
    bad("a release twice", rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1), lambda c: c + tlv(0x82, b"\x03\x00\x00")))
    bad("an unknown member between two known ones", rebuilt(good, (BF38, SEQ), lambda c: insert(c, 2, tlv(0x82, b"\x00"))))
    bad("an unknown member before the first", rebuilt(good, (BF38,), lambda c: tlv(0x99, b"\x00") + c))
    bad("a bit string with eight unused bits", rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1, 0x8C), lambda c: b"\x08\xA5\x00"))
    bad("a release's number under a constructed tag behind the last member",
        rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1), lambda c: c + tlv(0xA3, b"")))
    bad("the imei's number under a constructed tag behind the last member", rebuilt(good, (BF38, 0xA0, 0xA1), lambda c: c + tlv(0xA2, b"")))
    bad("a bit string with a set unused bit", rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1, 0x8C), lambda c: b"\x07\xA5\x81"))
    bad("a bit string of no octets", rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1, 0x8C), lambda c: b""))
    bad("a bit string of no bits that counts unused ones", rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1, 0x8C), lambda c: b"\x01"))
    bad("a form factor with a needless leading octet", rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1, 0x8D), lambda c: b"\x00\x03"))
    bad("a form factor of no octets", rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1, 0x8D), lambda c: b""))
    bad("an OID that ends inside a subidentifier", rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1, 0xAE, 0x81), lambda c: c[:-1] + b"\x81"))
    bad("an OID with a subidentifier that begins with '80'", rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1, 0xAE, 0x81), lambda c: b"\x80" + c))
    bad("an OID of no octets", rebuilt(good, (BF38, 0xA0, 0xA1, 0xA1, 0xAE, 0x81), lambda c: b""))
    bad("the request's tag on something else", b"\xBF\x21" + good[2:])
    bad("octets behind the request", good + b"\x00")
    bad("a certificate that is not a SEQUENCE", rebuilt(good, (BF38,), lambda c: replace_tag(c, 3, 0x31)))
    return vectors


def content_of(der: bytes, path: tuple) -> bytes:
    _tag, at, header, length = locate(der, *path)
    return der[at + header:at + header + length]


def members(content: bytes) -> list[bytes]:
    return [content[at:at + header + length] for _tag, at, header, length in tlvs(content)]


def swap(content: bytes, a: int, b: int) -> bytes:
    parts = members(content)
    parts[a], parts[b] = parts[b], parts[a]
    return b"".join(parts)


def drop(content: bytes, n: int) -> bytes:
    parts = members(content)
    del parts[n]
    return b"".join(parts)


def insert(content: bytes, n: int, item: bytes) -> bytes:
    parts = members(content)
    parts.insert(n, item)
    return b"".join(parts)


def replace_tag(content: bytes, n: int, tag: int) -> bytes:
    parts = members(content)
    _old, _at, header, length = tlvs(parts[n])[0]
    parts[n] = tlv(tag, parts[n][header:])
    return b"".join(parts)


EUICC_INFO2 = {  # the members pySim's module makes mandatory; the codec carries EUICCInfo2 as octets and reads none
    "profileVersion": b"\x02\x03\x01", "svn": b"\x02\x07\x00", "euiccFirmwareVer": b"\x00\x00\x01",
    "extCardResource": bytes.fromhex("8104000000008204000F00008304000010 00".replace(" ", "")),
    "uiccCapability": (b"\x4A\x00", 9), "rspCapability": (b"\x90", 4),
    "euiccCiPKIdListForVerification": [CI_PKID], "euiccCiPKIdListForSigning": [CI_PKID],
    "ppVersion": b"\x01\x00\x00", "sasAcreditationNumber": "TEST-SAS-0001",
}


def authenticate_responses(v27) -> tuple[list, list]:
    oks = []
    for label, txid, address, ctx in (
            ("every member", TXID, ADDRESS, ctx_params(matching="ABCDEF-0123456789", releases=range(12), imei=IMEI)),
            ("a transactionId of one octet, an empty address, no matchingId", TXID_SHORT, "", ctx_params(matching=None, releases=()))):
        signed = {"transactionId": txid, "serverAddress": address, "serverChallenge": SERVER_CHALLENGE,
                  "euiccInfo2": EUICC_INFO2, "ctxParams1": ctx}
        der = encode(v27, "AuthenticateServerResponse", ("authenticateResponseOk", {
            "euiccSigned1": signed,
            "euiccSignature1": sign(KEY_EUICC, encode(v27, "EuiccSigned1", signed)),
            "euiccCertificate": v27.decode("Certificate", CERT_EUICC),
            "eumCertificate": v27.decode("Certificate", CERT_EUM)}))
        ok = (BF38, 0xA0)
        oks.append((label, der, [
            value("AUTH_OK_TRANSACTION_ID", der, *ok, SEQ, 0x80),
            value("AUTH_OK_SERVER_ADDRESS", der, *ok, SEQ, 0x83),
            value("AUTH_OK_SERVER_CHALLENGE", der, *ok, SEQ, 0x84),
            whole("AUTH_OK_EUICC_INFO2", der, *ok, SEQ, BF22),
            whole("AUTH_OK_CTX_PARAMS1", der, *ok, SEQ, 0xA0),
            whole("AUTH_OK_EUICC_CERTIFICATE", der, *ok, (SEQ, 1)),
            whole("AUTH_OK_EUM_CERTIFICATE", der, *ok, (SEQ, 2)),
            value("AUTH_OK_SIGNATURE", der, *ok, SIG),
            whole("AUTH_OK_SIGNATURE_OBJECT", der, *ok, SIG),
            whole("AUTH_OK_SIGNED", der, *ok, SEQ),
        ], FINE))
    errors = []
    for name, code in AUTHENTICATE_ERRORS:
        for txid in (TXID, TXID_SHORT):
            der = encode(v27, "AuthenticateServerResponse",
                         ("authenticateResponseError", {"transactionId": txid, "authenticateErrorCode": code}))
            errors.append((name, der, [value("ERROR_TRANSACTION_ID", der, BF38, 0xA1, 0x80), number("ERROR_CODE", code)], FINE))
    return oks, errors


# ---- PrepareDownload (SGP.22 v2.7 clause 5.7.5) -------------------------------------------------------------------

def prepare_request(module, *, txid=TXID, cc=False, bpp_otpk=None, hash_cc=None, later=()) -> bytes:
    signed = {"transactionId": txid, "ccRequiredFlag": cc}
    if bpp_otpk is not None:
        signed["bppEuiccOtpk"] = bpp_otpk
    if "signed" in later:
        signed["later"] = b"\xEE"
    # smdpSignature2 is made over smdpSigned2 and the data object euiccSignature1 (clause 5.7.5); pySim's SM-DP+ does so.
    signature1 = tlv(SIG, sign(KEY_EUICC, b"UrdOS test euiccSigned1"))
    request = {"smdpSigned2": signed, "smdpSignature2": sign(KEY_PB, encode(module, "SmdpSigned2", signed) + signature1),
               "smdpCertificate": module.decode("Certificate", CERT_PB)}
    if hash_cc is not None:
        request["hashCc"] = hash_cc
    if "request" in later:
        request["later"] = b"\xEE"
    return encode(module, "PrepareDownloadRequest", request)


def prepare_request_facts(der: bytes, extended_request: bool) -> list:
    facts = [
        whole("PREPARE_SIGNED2", der, BF21, SEQ),
        value("PREPARE_TRANSACTION_ID", der, BF21, SEQ, 0x80),
        number("PREPARE_CC_REQUIRED", der[locate(der, BF21, SEQ, 0x01)[1] + 2] != 0),
    ]
    if has(der, BF21, SEQ, OTPK):
        facts.append(value("PREPARE_BPP_EUICC_OTPK", der, BF21, SEQ, OTPK))
    facts.append(value("PREPARE_SIGNATURE2", der, BF21, SIG))
    facts.append(whole("PREPARE_SIGNATURE2_OBJECT", der, BF21, SIG))
    if has(der, BF21, OCTETS):
        facts.append(value("PREPARE_HASH_CC", der, BF21, OCTETS))
    facts.append(whole("PREPARE_CERTIFICATE", der, BF21, (SEQ, 1)))
    facts.append(number("PREPARE_EXTENDED", extended_request))
    return facts


def prepare_requests(v27, ext) -> list:
    vectors = []

    def fine(label: str, der: bytes, extended_request=False) -> None:
        vectors.append((label, der, prepare_request_facts(der, extended_request), FINE))

    fine("no optional member", prepare_request(v27))
    fine("every member", prepare_request(v27, cc=True, bpp_otpk=point_of(KEY_OT_EUICC), hash_cc=HASH_CC))
    fine("the confirmation code required and no hashCc: the session's to refuse, a transactionId of one octet",
         prepare_request(v27, txid=TXID_SHORT, cc=True))
    fine("a key and no hashCc", prepare_request(v27, bpp_otpk=point_of(KEY_OT_EUICC)))
    fine("a member of a later version behind the last: request", prepare_request(ext, hash_cc=HASH_CC, later=("request",)), True)
    fine("a member of a later version behind the last: signed", prepare_request(ext, cc=True, later=("signed",)), True)

    good = prepare_request(v27, cc=True, bpp_otpk=point_of(KEY_OT_EUICC), hash_cc=HASH_CC)

    def bad(label: str, der: bytes) -> None:
        vectors.append((label, der, [], BAD))

    bad("a transactionId of no octets", prepare_request(v27, txid=b""))
    bad("a transactionId of 17 octets", prepare_request(v27, txid=bytes(17)))
    bad("a hashCc of 31 octets", prepare_request(v27, hash_cc=HASH_CC[:31]))
    bad("a hashCc of 33 octets", prepare_request(v27, hash_cc=HASH_CC + b"\x00"))
    bad("a BOOLEAN of '01' (DER has 'FF' for true)", rebuilt(good, (BF21, SEQ, 0x01), lambda c: b"\x01"))
    bad("a BOOLEAN of two octets", rebuilt(good, (BF21, SEQ, 0x01), lambda c: b"\xFF\xFF"))
    bad("a BOOLEAN of no octets", rebuilt(good, (BF21, SEQ, 0x01), lambda c: b""))
    bad("the key before the flag", rebuilt(good, (BF21, SEQ), lambda c: swap(c, 1, 2)))
    bad("hashCc before the signature", rebuilt(good, (BF21,), lambda c: swap(c, 1, 2)))
    bad("hashCc behind the certificate", rebuilt(good, (BF21,), lambda c: swap(c, 2, 3)))
    bad("no smdpSigned2", rebuilt(good, (BF21,), lambda c: drop(c, 0)))
    bad("no signature", rebuilt(good, (BF21,), lambda c: drop(c, 1)))
    bad("no certificate", rebuilt(good, (BF21,), lambda c: drop(c, 3)))
    bad("no flag", rebuilt(good, (BF21, SEQ), lambda c: drop(c, 1)))
    bad("the signature twice", rebuilt(good, (BF21,), lambda c: insert(c, 2, members(c)[1])))
    for label, path in (("the request", (BF21,)), ("SmdpSigned2", (BF21, SEQ))):
        for n in range(len(members(content_of(good, path)))):
            bad(f"{label}: member {n} once more behind the last", rebuilt(good, path, lambda c, n=n: c + members(c)[n]))
    bad("the transactionId behind the last member again", rebuilt(good, (BF21, SEQ), lambda c: c + members(c)[0]))
    bad("octets behind the request", good + b"\x00")
    return vectors


def prepare_responses(v27) -> tuple[list, list]:
    oks = []
    for label, txid, hash_cc in (("with hashCc", TXID, HASH_CC), ("without hashCc, a transactionId of one octet", TXID_SHORT, None)):
        signed = {"transactionId": txid, "euiccOtpk": point_of(KEY_OT_EUICC)}
        if hash_cc is not None:
            signed["hashCc"] = hash_cc
        # euiccSignature2 is made over euiccSigned2 and the data object smdpSignature2 (clause 5.7.5).
        signature2 = tlv(SIG, sign(KEY_PB, b"UrdOS test smdpSigned2"))
        der = encode(v27, "PrepareDownloadResponse", ("downloadResponseOk", {
            "euiccSigned2": signed, "euiccSignature2": sign(KEY_EUICC, encode(v27, "EUICCSigned2", signed) + signature2)}))
        ok = (BF21, 0xA0)
        facts = [value("PREPARE_OK_TRANSACTION_ID", der, *ok, SEQ, 0x80), value("PREPARE_OK_EUICC_OTPK", der, *ok, SEQ, OTPK),
                 whole("PREPARE_OK_EUICC_OTPK_OBJECT", der, *ok, SEQ, OTPK)]
        if hash_cc is not None:
            facts.append(value("PREPARE_OK_HASH_CC", der, *ok, SEQ, OCTETS))
        facts += [value("PREPARE_OK_SIGNATURE", der, *ok, SIG), whole("PREPARE_OK_SIGNATURE_OBJECT", der, *ok, SIG),
                  whole("PREPARE_OK_SIGNED", der, *ok, SEQ)]
        oks.append((label, der, facts, FINE))
    errors = []
    for name, code in DOWNLOAD_ERRORS:
        for txid in (TXID, TXID_SHORT):
            der = encode(v27, "PrepareDownloadResponse",
                         ("downloadResponseError", {"transactionId": txid, "downloadErrorCode": code}))
            errors.append((name, der, [value("ERROR_TRANSACTION_ID", der, BF21, 0xA1, 0x80), number("ERROR_CODE", code)], FINE))
    return oks, errors


# ---- CancelSession (SGP.22 v2.7 clause 5.7.14) ------------------------------------------------------------------

def cancel_requests(v27, ext) -> list:
    vectors = []
    defined = {code for _name, code in CANCEL_REASONS}

    def fine(label: str, der: bytes, reason: int, extended_request=False) -> None:
        facts = [value("CANCEL_TRANSACTION_ID", der, BF41, 0x80), number("CANCEL_REASON_DEFINED", reason in defined)]
        if reason in defined:
            facts.append(number("CANCEL_REASON", reason))
        facts.append(number("CANCEL_EXTENDED", extended_request))
        vectors.append((label, der, facts, FINE))

    for name, code in CANCEL_REASONS:
        fine(name, encode(v27, "CancelSessionRequest", {"transactionId": TXID, "reason": code}), code)
    fine("a transactionId of one octet", encode(v27, "CancelSessionRequest", {"transactionId": TXID_SHORT, "reason": 0}), 0)
    # A reason the type does not name is an INTEGER all the same: handed out as not defined, for the session to answer.
    for reason in (6, 126, 128, 255, 256, 0x7FFFFFFF, 0x80000000, 2 ** 64, -1, -128, -129):
        fine(f"a reason the type does not name: {reason}",
             encode(v27, "CancelSessionRequest", {"transactionId": TXID, "reason": reason}), reason)
    fine("a member of a later version behind the last",
         encode(ext, "CancelSessionRequest", {"transactionId": TXID, "reason": 5, "later": b"\xEE"}), 5, True)
    # By hand: no module here has such a member. A number that a member has, under another class, is another tag.
    fine("a member of a later version with the reason's number in application class",
         rebuilt(encode(v27, "CancelSessionRequest", {"transactionId": TXID, "reason": 5}), (BF41,), lambda c: c + tlv(0x41, b"\xEE")), 5, True)
    fine("a member of a later version with the transactionId's number in private class",
         rebuilt(encode(v27, "CancelSessionRequest", {"transactionId": TXID, "reason": 5}), (BF41,), lambda c: c + tlv(0xC0, b"")), 5, True)

    good = encode(v27, "CancelSessionRequest", {"transactionId": TXID, "reason": 5})

    def bad(label: str, der: bytes) -> None:
        vectors.append((label, der, [], BAD))

    bad("a transactionId of no octets", encode(v27, "CancelSessionRequest", {"transactionId": b"", "reason": 0}))
    bad("a transactionId of 17 octets", encode(v27, "CancelSessionRequest", {"transactionId": bytes(17), "reason": 0}))
    bad("the reason before the transactionId", rebuilt(good, (BF41,), lambda c: swap(c, 0, 1)))
    bad("no reason", rebuilt(good, (BF41,), lambda c: drop(c, 1)))
    bad("no transactionId", rebuilt(good, (BF41,), lambda c: drop(c, 0)))
    bad("nothing in it", rebuilt(good, (BF41,), lambda c: b""))
    bad("a reason of no octets", rebuilt(good, (BF41, 0x81), lambda c: b""))
    bad("a reason with a needless leading zero", rebuilt(good, (BF41, 0x81), lambda c: b"\x00\x05"))
    bad("a reason with a needless leading 'FF'", rebuilt(good, (BF41, 0x81), lambda c: b"\xFF\x85"))
    for n in range(2):
        bad(f"member {n} once more behind the last", rebuilt(good, (BF41,), lambda c, n=n: c + members(c)[n]))
    bad("the transactionId constructed", rebuilt(good, (BF41,), lambda c: replace_tag(c, 0, 0xA0)))
    bad("the transactionId's number under a constructed tag behind the last member", rebuilt(good, (BF41,), lambda c: c + tlv(0xA0, b"")))
    bad("the universal tags of an untagged module", tlv(BF41, tlv(0x04, TXID) + tlv(0x02, b"\x05")))
    bad("another request's tag", b"\xBF\x21" + good[2:])
    bad("a length in the long form that the short one holds", good[:2] + b"\x81" + good[2:])
    bad("octets behind the request", good + b"\x00")
    return vectors


def cancel_responses(v27) -> tuple[list, list]:
    oks = []
    for name, code in CANCEL_REASONS:
        for txid, oid in ((TXID, SMDP_OID), (TXID_SHORT, OTHER_OID)):
            signed = {"transactionId": txid, "smdpOid": oid, "reason": code}
            der = encode(v27, "CancelSessionResponse", ("cancelSessionResponseOk", {
                "euiccCancelSessionSigned": signed,
                "euiccCancelSessionSignature": sign(KEY_EUICC, encode(v27, "EuiccCancelSessionSigned", signed))}))
            ok = (BF41, 0xA0)
            oks.append((name, der, [
                value("CANCEL_OK_TRANSACTION_ID", der, *ok, SEQ, 0x80), value("CANCEL_OK_SMDP_OID", der, *ok, SEQ, 0x81),
                number("CANCEL_OK_REASON", code), value("CANCEL_OK_SIGNATURE", der, *ok, SIG),
                whole("CANCEL_OK_SIGNATURE_OBJECT", der, *ok, SIG), whole("CANCEL_OK_SIGNED", der, *ok, SEQ)], FINE))
    errors = []
    for name, code in CANCEL_ERRORS:
        der = encode(v27, "CancelSessionResponse", ("cancelSessionResponseError", code))
        errors.append((name, der, [number("ERROR_CODE", code)], FINE))
    return oks, errors


# ---- ES8+ (SGP.22 v2.7 clause 5.5) --------------------------------------------------------------------------------

def initialise_request(module, *, remote=1, txid=TXID, key_type=b"\x88", key_length=b"\x10", host=HOST_ID, later=()) -> tuple[bytes, bytes]:
    """The request, and what its smdpSign is made over (clause 5.5.1), by pySim's own function for it."""
    crt = {"keyType": key_type, "keyLen": key_length, "hostId": host}
    if "crt" in later:
        crt["later"] = b"\xEE"
    request = {"remoteOpId": remote, "transactionId": txid, "controlRefTemplate": crt, "smdpOtpk": point_of(KEY_OT_SMDP)}
    if 0 <= remote < 128 and len(key_type) == 1 and len(key_length) == 1 and not later:
        to_sign = es8p.gen_init_sec_chan_signed_part(request) + es8p.wrap_as_der_tlv(OTPK, point_of(KEY_OT_EUICC))
    else:  # pySim's function writes one octet for each of the three; where they are not that, the objects as encoded
        to_sign = None
    request["smdpSign"] = bytes(64)
    if "request" in later:
        request["later"] = b"\xEE"
    der = encode(module, "InitialiseSecureChannelRequest", request)
    if to_sign is None:
        _tag, first, _header, _length = locate(der, BF23, 0x82)
        _tag, last, header, length = locate(der, BF23, OTPK)
        to_sign = der[first:last + header + length] + tlv(OTPK, point_of(KEY_OT_EUICC))
    request["smdpSign"] = sign(KEY_PB, to_sign)
    return encode(module, "InitialiseSecureChannelRequest", request), to_sign


def initialise_requests(v27, ext) -> tuple[list, list]:
    vectors = []
    signed_inputs = []
    object_len = len(tlv(OTPK, point_of(KEY_OT_EUICC)))

    def fine(label: str, made: tuple[bytes, bytes], reason: int, extended_request=False) -> None:
        der, to_sign = made
        _tag, first, _header, _length = locate(der, BF23, 0x82)
        _tag, last, header, length = locate(der, BF23, OTPK)
        # The outside reference of clause 5.5.1: pySim signed these octets, and all but euiccOtpk's object stand in the request.
        if der[first:last + header + length] != to_sign[:-object_len]:
            raise SystemExit(f"{label}: what pySim signs is not a range of the request")
        crt = (BF23, 0xA6)
        facts = [
            value("INIT_TRANSACTION_ID", der, BF23, 0x80),
            number("INIT_KEY_TYPE", der[locate(der, *crt, 0x80)[1] + 2]),
            number("INIT_KEY_LENGTH", der[locate(der, *crt, 0x81)[1] + 2]),
            value("INIT_HOST_ID", der, *crt, 0x84),
            value("INIT_SMDP_OTPK", der, BF23, OTPK),
            value("INIT_SMDP_SIGN", der, BF23, SIG),
            (OUT.field("INIT_SIGNED_PART"), first, last + header + length - first),
            number("INIT_REASON", reason),
            number("INIT_EXTENDED", extended_request),
        ]
        vectors.append((label, der, facts, FINE))
        signed_inputs.append((label, to_sign, [], FINE))

    fine("as pySim's SM-DP+ makes it", initialise_request(v27), 0)
    fine("a transactionId and a host of one octet", initialise_request(v27, txid=TXID_SHORT, host=b"h"), 0)
    # Clause 5.5.1: "The eUICC SHALL return an error '05' for any other Remote operation type identifier value".
    for remote in (0, 2, 127, 128, 70000, -1):
        fine(f"a remote operation type of {remote}", initialise_request(v27, remote=remote), 5)
    # Clause 5.5.1: key type '88' and key length '10' are the values to verify; unsupportedCrtValues(4) of clause 2.5.6.
    fine("a key type of '80'", initialise_request(v27, key_type=b"\x80"), 4)
    fine("a key length of '20'", initialise_request(v27, key_length=b"\x20"), 4)
    fine("another remote operation type and another key type: the type is verified first",
         initialise_request(v27, remote=2, key_type=b"\x80"), 5)
    fine("a member of a later version behind the last: request", initialise_request(ext, later=("request",)), 0, True)
    fine("a member of a later version behind the last: crt", initialise_request(ext, later=("crt",)), 0, True)

    good, _signed = initialise_request(v27)

    def bad(label: str, der: bytes) -> None:
        vectors.append((label, der, [], BAD))

    bad("a transactionId of no octets", initialise_request(v27, txid=b"")[0])
    bad("a transactionId of 17 octets", initialise_request(v27, txid=bytes(17))[0])
    bad("a key type of two octets", initialise_request(v27, key_type=b"\x88\x88")[0])
    bad("a key length of no octets", initialise_request(v27, key_length=b"")[0])
    bad("a host of no octets", initialise_request(v27, host=b"")[0])
    bad("a host of 17 octets", initialise_request(v27, host=bytes(17))[0])
    bad("a remote operation type of no octets", rebuilt(good, (BF23, 0x82), lambda c: b""))
    bad("a remote operation type with a needless leading zero", rebuilt(good, (BF23, 0x82), lambda c: b"\x00\x01"))
    bad("the transactionId before the remote operation type", rebuilt(good, (BF23,), lambda c: swap(c, 0, 1)))
    bad("the key length before the key type", rebuilt(good, (BF23, 0xA6), lambda c: swap(c, 0, 1)))
    bad("the signature before the key", rebuilt(good, (BF23,), lambda c: swap(c, 3, 4)))
    bad("no control reference template", rebuilt(good, (BF23,), lambda c: drop(c, 2)))
    bad("no host", rebuilt(good, (BF23, 0xA6), lambda c: drop(c, 2)))
    bad("no signature", rebuilt(good, (BF23,), lambda c: drop(c, 4)))
    bad("no remote operation type", rebuilt(good, (BF23,), lambda c: drop(c, 0)))
    bad("the control reference template primitive", rebuilt(good, (BF23,), lambda c: replace_tag(c, 2, 0x86)))
    for label, path in (("the request", (BF23,)), ("ControlRefTemplate", (BF23, 0xA6))):
        for n in range(len(members(content_of(good, path)))):
            bad(f"{label}: member {n} once more behind the last", rebuilt(good, path, lambda c, n=n: c + members(c)[n]))
    bad("octets behind the request", good + b"\x00")
    return vectors, signed_inputs


def configure_requests(v27, ext) -> list:
    vectors = []

    def fine(label: str, der: bytes, reason=0, extended_request=False) -> None:
        facts = []
        if has(der, BF24, 0xB8):
            facts += [whole("CONFIGURE_DP_DATA", der, BF24, 0xB8), value("CONFIGURE_DP_OID", der, BF24, 0xB8, 0x80)]
        facts += [number("CONFIGURE_REASON", reason), number("CONFIGURE_EXTENDED", extended_request)]
        vectors.append((label, der, facts, FINE))

    plain = encode(v27, "ConfigureISDPRequest", {"dpProprietaryData": {"dpOid": SMDP_OID}})
    fine("no dpProprietaryData, as pySim's SM-DP+ makes it", encode(v27, "ConfigureISDPRequest", {}))
    fine("the SM-DP+'s OID", plain)
    fine("an OID with an octet '80' inside a subidentifier", encode(v27, "ConfigureISDPRequest", {"dpProprietaryData": {"dpOid": OTHER_OID}}))
    # Clause 5.5.2: "additional data objects defined by the SM-DP+ MAY follow": built by hand, the module has no member for them.
    fine("data objects of the SM-DP+ behind the OID", rebuilt(plain, (BF24, 0xB8), lambda c: c + tlv(0x81, b"\x01\x02") + tlv(0xA2, tlv(0x80, b""))))
    # "maximum size including tag and length field: 128 bytes", and beyond it incorrectInputValues(1).
    fine("128 octets with tag and length", rebuilt(plain, (BF24, 0xB8), lambda c: c + tlv(0x81, bytes(128 - 2 - len(c) - 2))))
    fine("129 octets with tag and length", rebuilt(plain, (BF24, 0xB8), lambda c: c + tlv(0x81, bytes(129 - 2 - len(c) - 2))), 1)
    fine("300 octets", rebuilt(plain, (BF24, 0xB8), lambda c: c + tlv(0x81, bytes(300))), 1)
    fine("a member of a later version behind the last",
         encode(ext, "ConfigureISDPRequest", {"dpProprietaryData": {"dpOid": SMDP_OID}, "later": b"\xEE"}), 0, True)
    fine("a member of a later version and no dpProprietaryData", encode(ext, "ConfigureISDPRequest", {"later": b"\xEE"}), 0, True)
    for _label, der, facts, _expect in vectors:
        _tag, _at, header, length = locate(der, BF24, 0xB8) if has(der, BF24, 0xB8) else (0, 0, 0, 0)
        if (header + length > 128) != (facts[-2][1] == 1):
            raise SystemExit("the 128 octets of dpProprietaryData are not where the vectors say")

    def bad(label: str, der: bytes) -> None:
        vectors.append((label, der, [], BAD))

    bad("dpProprietaryData with nothing in it", rebuilt(plain, (BF24, 0xB8), lambda c: b""))
    bad("dpProprietaryData without its OID first", rebuilt(plain, (BF24, 0xB8), lambda c: tlv(0x81, b"\x01") + c))
    bad("an OID of no octets", rebuilt(plain, (BF24, 0xB8, 0x80), lambda c: b""))
    bad("an OID that ends inside a subidentifier", rebuilt(plain, (BF24, 0xB8, 0x80), lambda c: c + b"\x81"))
    bad("what follows the OID is not a data object", rebuilt(plain, (BF24, 0xB8), lambda c: c + b"\x81"))
    bad("the second of what follows the OID is not a data object", rebuilt(plain, (BF24, 0xB8), lambda c: c + tlv(0x81, b"\x01") + b"\x82\x05\x00"))
    bad("dpProprietaryData twice", rebuilt(plain, (BF24,), lambda c: c + c))
    bad("dpProprietaryData's number under a primitive tag behind it", rebuilt(plain, (BF24,), lambda c: c + tlv(0x98, b"")))
    bad("dpProprietaryData primitive", rebuilt(plain, (BF24,), lambda c: replace_tag(c, 0, 0x98)))
    bad("the OID under its universal tag", rebuilt(plain, (BF24, 0xB8), lambda c: replace_tag(c, 0, 0x06)))
    bad("octets behind the request", plain + b"\x00")
    return vectors


def replace_requests(v27, ext) -> list:
    vectors = []
    mcv, enc, mac = bytes(range(0x40, 0x50)), bytes(range(0x50, 0x60)), bytes(range(0x60, 0x70))

    def fine(label: str, der: bytes, extended_request=False) -> None:
        vectors.append((label, der, [value("REPLACE_MAC_CHAINING_VALUE", der, BF26, 0x80), value("REPLACE_PPK_ENC", der, BF26, 0x81),
                                     value("REPLACE_PPK_CMAC", der, BF26, 0x82), number("REPLACE_EXTENDED", extended_request)], FINE))

    good = es8p.gen_replace_session_keys(enc, mac, mcv)
    if good != encode(v27, "ReplaceSessionKeysRequest", {"initialMacChainingValue": mcv, "ppkEnc": enc, "ppkCmac": mac}):
        raise SystemExit("pySim's ReplaceSessionKeysRequest is not the module's")
    fine("as pySim's SM-DP+ makes it", good)
    # The type bounds no length; the session holds them to the keys they replace (clause 5.5.4).
    fine("keys of 32 octets, a chaining value of none",
         encode(v27, "ReplaceSessionKeysRequest", {"initialMacChainingValue": b"", "ppkEnc": bytes(32), "ppkCmac": bytes(range(32))}))
    fine("a member of a later version behind the last",
         encode(ext, "ReplaceSessionKeysRequest", {"initialMacChainingValue": mcv, "ppkEnc": enc, "ppkCmac": mac, "later": b"\xEE"}), True)

    def bad(label: str, der: bytes) -> None:
        vectors.append((label, der, [], BAD))

    bad("ppkCmac before ppkEnc", rebuilt(good, (BF26,), lambda c: swap(c, 1, 2)))
    bad("no ppkCmac", rebuilt(good, (BF26,), lambda c: drop(c, 2)))
    bad("no chaining value", rebuilt(good, (BF26,), lambda c: drop(c, 0)))
    bad("ppkEnc twice", rebuilt(good, (BF26,), lambda c: insert(c, 2, members(c)[1])))
    for n in range(3):
        bad(f"member {n} once more behind the last", rebuilt(good, (BF26,), lambda c, n=n: c + members(c)[n]))
    bad("the universal tags of an untagged module", tlv(BF26, tlv(0x04, mcv) + tlv(0x04, enc) + tlv(0x04, mac)))
    bad("octets behind the request", good + b"\x00")
    return vectors


# ---- the bound profile package (SGP.22 v2.7 clauses 2.5.4, 2.5.5 and 5.7.6) ---------------------------------------

# The recogniser's names (urdos/es10_rsp.h).
NOTHING, PACKAGE, FIRST_87, SEQUENCE_88, SECOND_87, SEQUENCE_86 = range(6)
NO_SEGMENT, INITIALISE, CONFIGURE, METADATA, KEYS, PROFILE = range(6)
BLOCK = 255
SEGMENT_MAX = 1020  # clause 2.5.3


class Signer:
    """CERT.DPpb's key, as pySim's es8p asks for it; it keeps what it was asked to sign."""

    def __init__(self) -> None:
        self.signed: list[bytes] = []

    def ecdsa_sign(self, data: bytes) -> bytes:
        self.signed.append(bytes(data))
        return sign(KEY_PB, data)


def cap_segments() -> bool:
    """pySim cuts the plaintext of a segment at 1008 octets where clause 2.5.3 leaves 1007 (1020 with tag, length and
    MAC behind the padding): where its BspInstance knows no limit for encrypted segments, it is given one here."""
    probe = pysim_bsp.BspInstance(bytes(16), bytes(16), bytes(16))
    if len(probe.encrypt_and_mac(0x86, bytes(1008))[0]) <= SEGMENT_MAX:
        return False
    original = pysim_bsp.BspInstance.__init__

    def init(self, *args, **kwargs) -> None:
        original(self, *args, **kwargs)
        self.max_payload_size = 1007

    pysim_bsp.BspInstance.__init__ = init
    return True


def bound_package(upp_der: bytes, own_keys: bool) -> tuple[bytes, bytes]:
    """A package by pySim's server side, and what its smdpSign was made over."""
    shared = KEY_OT_SMDP.exchange(ec.ECDH(), KEY_OT_EUICC.public_key())
    session = types.SimpleNamespace(shared_secret=shared, host_id=HOST_ID, eid=EID, transactionId=TXID.hex(),
                                    smdp_otpk=point_of(KEY_OT_SMDP), euicc_otpk=point_of(KEY_OT_EUICC))
    metadata = es8p.ProfileMetadata(bytes.fromhex("98880000000000000010"), "Test", "UrdOS test profile")
    upp = es8p.UnprotectedProfilePackage.from_der(upp_der, metadata=metadata)
    if own_keys:
        keys = pysim_bsp.BspInstance(bytes(range(0x50, 0x60)), bytes(range(0x60, 0x70)), bytes(range(0x40, 0x50)))
        package = es8p.BoundProfilePackage.from_ppp(es8p.ProtectedProfilePackage.from_upp(upp, keys))
    else:
        package = es8p.BoundProfilePackage.from_upp(upp)
    signer = Signer()
    bpp = package.encode(session, signer)
    # pySim opens it again as the eUICC would: the package is one a card can load.
    if es8p.BoundProfilePackage().decode(KEY_OT_EUICC, EID, bpp) != upp_der:
        raise SystemExit("pySim does not get the profile back out of its own package")
    return bpp, signer.signed[0]


def synthetic_package(v27) -> bytes:
    """The structure of clause 2.5.4 with more than one TLV in every sequence, and one of each size class; the content
    of the segments is not a protected profile (the recogniser opens none)."""
    def filler(tag: int, n: int, seed: int) -> bytes:
        return tlv(tag, bytes((seed + i) & 0xFF for i in range(n)))

    request, _signed = initialise_request(v27)
    first = filler(0x87, 300, 1) + filler(0x87, 24, 2)
    second = filler(0x88, SEGMENT_MAX - 4, 3) + filler(0x88, 40, 4) + filler(0x88, 127, 5)
    third = filler(0x87, 72, 6) + filler(0x87, 251, 7)
    fourth = filler(0x86, SEGMENT_MAX - 4, 8) + filler(0x86, 128, 9) + filler(0x86, 8, 10) + filler(0x86, 253, 11)
    return tlv(BF36, request + tlv(0xA0, first) + tlv(0xA1, second) + tlv(0xA2, third) + tlv(0xA3, fourth))


def commands(bpp: bytes) -> list[tuple]:
    """The STORE DATA commands of a package (clause 2.5.5: the segments; clause 5.7.6: blocks of 255 octets, the last
    shorter), each with what the card is to make of it."""
    _tag, _at, bpp_header, bpp_length = locate(bpp, BF36)
    inside = tlvs(bpp[bpp_header:], bpp_header)
    if [item[0] for item in inside] not in ([BF23, 0xA0, 0xA1, 0xA2, 0xA3], [BF23, 0xA0, 0xA1, 0xA3]):
        raise SystemExit("the package is not the SEQUENCE of clause 2.5.4")
    # A segment: (where it begins, its octets, the header it begins with, what that promises, the kind of its TLV, where the TLV begins)
    segments = []
    request = inside[0]
    segments.append((0, bpp_header + request[2] + request[3], PACKAGE, bpp_length, INITIALISE, request))
    kinds = {0xA0: (FIRST_87, CONFIGURE, True), 0xA1: (SEQUENCE_88, METADATA, False), 0xA2: (SECOND_87, KEYS, True),
             0xA3: (SEQUENCE_86, PROFILE, False)}
    for tag, at, header, length in inside[1:]:
        sequence, kind, with_first = kinds[tag]
        parts = tlvs(bpp[at + header:at + header + length], at + header)
        if not parts:
            raise SystemExit("an empty sequence")
        if with_first:
            segments.append((at, header + parts[0][2] + parts[0][3], sequence, length, kind, parts[0]))
            parts = parts[1:]
        else:
            segments.append((at, header, sequence, length, NO_SEGMENT, None))
        for part in parts:
            segments.append((part[1], part[2] + part[3], NOTHING, 0, kind, part))
    out = []
    end = len(bpp)
    for begin, size, sequence, promised, kind, part in segments:
        for block, low in enumerate(range(0, size, BLOCK)):
            high = min(size, low + BLOCK)
            last = high == size
            step = {"at": begin + low, "len": high - low, "block": block, "last": last,
                    "header": sequence if block == 0 else NOTHING, "promised": promised if block == 0 else 0,
                    "segment": kind, "tag": 0, "piece_at": 0, "piece_len": 0, "tlv_at": 0, "whole": 0, "value_at": 0,
                    "ends": False, "package_ends": False}
            if part is not None:
                tag, at, header, length = part
                piece_low = max(begin + low, at)
                step.update(tag=tag, piece_at=piece_low - (begin + low), piece_len=begin + high - piece_low, tlv_at=piece_low - at,
                            whole=header + length, value_at=header, ends=last, package_ends=last and at + header + length == end)
            out.append(step)
    if sum(step["len"] for step in out) != len(bpp):
        raise SystemExit("the commands do not add up to the package")
    return out


def write_package(name: str, bpp: bytes) -> None:
    for tag, _at, header, length in [item for item in walk_segments(bpp)]:
        if header + length > SEGMENT_MAX:
            raise SystemExit(f"{name}: a '{tag:02X}' TLV of {header + length} octets, more than clause 2.5.3 lets a segment be")
    OUT.octets(name, bpp)
    OUT.lines.append(f"static const es10_bpp_step {name}_steps[] = {{")
    for step in commands(bpp):
        OUT.lines.append("    {{ {at}u, {len}u, {block}u, {last}, {header}u, {promised}u, {segment}u, 0x{tag:X}u, {piece_at}u, {piece_len}u, "
                         "{tlv_at}u, {whole}u, {value_at}u, {ends}, {package_ends} }},".format(
                             **{k: (str(v).lower() if isinstance(v, bool) else v) for k, v in step.items()}))
        OUT.count += 1
    OUT.lines.append("};")
    OUT.lines.append("")


def walk_segments(bpp: bytes) -> list:
    _tag, _at, bpp_header, _length = locate(bpp, BF36)
    out = []
    for tag, at, header, length in tlvs(bpp[bpp_header:], bpp_header)[1:]:
        out += tlvs(bpp[at + header:at + header + length], at + header)
    return out


# ---- the include file -------------------------------------------------------------------------------------------

HEAD = C_HEADER + """/*
 * UrdOS tests: the reference vectors of the RSP session's ES10 codec. Written by tools/vectors/es10_rsp.py from
 * pySim's ASN.1 module of SGP.22 version 2 (brought to v2.7: the script names where) with asn1tools, and from pySim's
 * own bound profile packages; not edited by hand.
 */
typedef struct es10_fact {
    uint8_t field; /* es10_field */
    uint32_t a;    /* octets: where they begin in the vector; a number: its value */
    uint32_t b;    /* octets: how many */
} es10_fact;

typedef struct es10_vector {
    const char *label;
    const uint8_t *der;
    uint32_t len;
    const es10_fact *facts;
    uint32_t count;
    uint8_t expect; /* 0 fine, 1 not DER or not the type, 2 a choice the card does not know */
} es10_vector;

typedef struct es10_bpp_step {
    uint32_t at; /* the command's data: where in the package, how many */
    uint32_t len;
    uint8_t block;
    bool last;
    uint8_t header; /* the header it begins with, and what that promises */
    uint32_t promised;
    uint8_t segment;
    uint32_t tag;
    uint32_t piece_at; /* the TLV's octets in this command: where in its data, how many */
    uint32_t piece_len;
    uint32_t tlv_at; /* where in the TLV they begin */
    uint32_t whole;
    uint32_t value_at;
    bool ends;
    bool package_ends;
} es10_bpp_step;

typedef struct es10_code {
    const char *name;
    uint32_t value;
} es10_code;
"""


def codes(name: str, rows: list) -> None:
    OUT.lines.append(f"static const es10_code {name}[] = {{")
    OUT.lines.extend(f'    {{ "{label}", {value}u }},' for label, value in rows)
    OUT.lines.append("};")
    OUT.lines.append("")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--library", default=LIBRARY)
    parser.add_argument("out", nargs="?", default=os.path.join(os.path.dirname(__file__), "..", "..", "tests", "vectors", "es10_rsp.inc"))
    arguments = parser.parse_args()

    text = patched(module_text())
    v27 = asn1tools.compile_string(text + "\n" + pkix_text(), "der")
    ext = asn1tools.compile_string(extended(text) + "\n" + pkix_text(), "der")
    for der in (CERT_AUTH, CERT_PB, CERT_EUICC, CERT_EUM):
        if encode(v27, "Certificate", v27.decode("Certificate", der)) != der:
            raise SystemExit("asn1tools does not write a certificate back as it read it")

    tables = []
    tables.append(("es10_authenticate_requests", authenticate_requests(v27, ext)))
    oks, errors = authenticate_responses(v27)
    tables += [("es10_authenticate_oks", oks), ("es10_authenticate_errors", errors)]
    tables.append(("es10_prepare_requests", prepare_requests(v27, ext)))
    oks, errors = prepare_responses(v27)
    tables += [("es10_prepare_oks", oks), ("es10_prepare_errors", errors)]
    tables.append(("es10_cancel_requests", cancel_requests(v27, ext)))
    oks, errors = cancel_responses(v27)
    tables += [("es10_cancel_oks", oks), ("es10_cancel_errors", errors)]
    requests, signed_inputs = initialise_requests(v27, ext)
    tables += [("es10_initialise_requests", requests), ("es10_initialise_signed", signed_inputs)]
    tables.append(("es10_configure_requests", configure_requests(v27, ext)))
    tables.append(("es10_replace_requests", replace_requests(v27, ext)))

    lines = [HEAD, "typedef enum es10_field {"]
    body = Out()
    body.fields = OUT.fields
    for name, vectors in tables:
        body.table(name, vectors)
    lines.extend(f"    ES10_F_{name}," for name in OUT.fields)
    lines.append("    ES10_F_COUNT")
    lines.append("} es10_field;")
    lines.append("")
    OUT.lines = lines + body.lines
    OUT.count = body.count

    codes("es10_authenticate_error_codes", AUTHENTICATE_ERRORS)
    codes("es10_download_error_codes", DOWNLOAD_ERRORS)
    codes("es10_cancel_reason_codes", CANCEL_REASONS)
    codes("es10_cancel_error_codes", CANCEL_ERRORS)

    OUT.octets("es10_euicc_otpk", point_of(KEY_OT_EUICC))
    OUT.lines.append("")
    capped = cap_segments()
    with open(os.path.join(arguments.library, PROFILE_FILE), "rb") as handle:
        profile = handle.read()
    # The elements of the profile from its first: enough for three segments, for the package with keys of its own.
    elements = tlvs(profile)
    short = profile[:next(at + header + length for _tag, at, header, length in elements if at + header + length > 2200)]
    plain, plain_signed = bound_package(profile, False)
    keyed, keyed_signed = bound_package(short, True)
    if plain_signed != keyed_signed or has(plain, BF36, 0xA2) or not has(keyed, BF36, 0xA2):
        raise SystemExit("the two packages are not the two shapes of clause 2.5.4")
    write_package("es10_bpp_plain", plain)
    write_package("es10_bpp_keyed", keyed)
    write_package("es10_bpp_synthetic", synthetic_package(v27))
    OUT.octets("es10_bpp_signed", plain_signed)

    with open(arguments.out, "w", encoding="utf-8") as handle:
        handle.write("\n".join(OUT.lines) + "\n")
    print(f"{arguments.out}: {OUT.count} vectors and commands; pySim's segment limit {'set to 1007 here' if capped else 'is its own'}; "
          f"packages of {len(plain)}, {len(keyed)} octets")


if __name__ == "__main__":
    sys.exit(main())
