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

"""UrdOS: the vectors of tests/test_eim_package.c (tests/vectors/eim_package.inc), written by a second implementation.

LoadEuiccPackage (GSMA SGP.32 v1.3 clause 5.9.1): every package is encoded by asn1tools on the SGP.32 v1.3 module with
the modules it imports (tools/vectors/eim_codec.py's `load`, which compiles them as the codec's own vectors do) and
signed here by the eIM with Python's cryptography: euiccPackageSigned and the associationToken data object behind it,
ECDSA with SHA-256, R || S (clause 2.11.1.1). Every answer the card owes is encoded here the same way, and a signed one
is signed with the card's SK.EUICC.ECDSA in deterministic ECDSA (cryptography's deterministic mode, as
tools/vectors/notify.py has it, and as urdos/rsp_pki.h makes it), so the C test compares the card's octets with these whole; each signature is
verified here before it is written, under CERT.EUICC.ECDSA's key for the identity of tests/data/euicc_identity and under
the stand-in key's public key for the tests' card (tests/support.c), whose certificates are stand-ins.

The card runs the real executors: the eIMs are configured by AddInitialEim (the request
written here as V_ADD_NS and by the C test the same way), so the association tokens are the
card's own (eim2's is 1, the first the card gives), listEim answers the three eIMs the card
holds, and listProfileInfo the profiles the tests give an icon (the tag list '5A' '94').

Two cards, one identity each:

  NS    the platform of tests/notify_support.c: SK.EUICC.ECDSA and CERT.EUICC.ECDSA of tests/data/euicc_identity on both
        curves, the CI records C1..C1 (NIST P-256) and C2..C2 (brainpoolP256r1), the tests' EID, profiles A (slot 0,
        enabled) and B (slot 1, disabled)
  CARD  the tests' card on a slice (tests/support.c): SK.EUICC.ECDSA '71' x 32 (P-256) and '72' x 32 (brainpoolP256r1)

The eIMs' keys are made here from fixed numbers, so every run writes the same octets.

Usage:
    eim_package.py <pySim's esim/asn1/rsp folder> <SGP.32-v1.3.asn1> [tests/vectors/eim_package.inc]
    eim_package.py --check <the two inputs> tests/vectors/eim_package.inc     (exit 1 when the file is not what is written)
"""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import os
import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.x509.oid import NameOID

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
# The test identity: URDOS_TEST_IDENTITY where it is set (a build makes it with tools/test_identity.py), else the tree's.
IDENTITY = pathlib.Path(os.environ.get("URDOS_TEST_IDENTITY") or ROOT / "tests" / "data" / "euicc_identity")

_spec = importlib.util.spec_from_file_location("urdos_eim_codec_vectors", HERE / "eim_codec.py")
codec = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(codec)
tlv, first, content = codec.tlv, codec.first, codec.content

# ---- the cards ----

EID = bytes.fromhex("89049032858200000100000000000147")  # TEST_EID of tests/support.h
OTHER_EID = bytes.fromhex("89049032858200000100000000000999")
CI_NIST = b"\xC1" * 20
CI_BRP = b"\xC2" * 20
ICCID_A = bytes.fromhex("98881032547698103254")  # tests/notify_support.c
ICCID_B = bytes.fromhex("98881032547698103264")
ICCID_NONE = bytes.fromhex("98881032547698103274")
ICCID_CARD_SECOND = bytes.fromhex("988802214365870931F1")  # TEST_ICCID_SECOND of tests/support.h
ICCID_CARD_FIRST = bytes.fromhex("988802214365870921F3")  # TEST_ICCID of tests/support.h, the image's enabled profile
DP_ADDRESS = "dp.example.test"
# listEim on the platform NS: the three eIMs of V_ADD_NS in their slots, each with eimIdType eimIdTypeFqdn (2).
LISTED = [{"eimId": name, "eimIdType": 2} for name in ("eim1.example.test", "eim2.example.test", "eim3.example.test")]
# The association token the card gives eim2, the first entry that asks for one (clause 2.11.1.1.1).
TOKEN2 = 1


def card_keys():
    keys = {}
    for curve, name in ((ec.SECP256R1(), "NIST"), (ec.BrainpoolP256R1(), "BRP")):
        key = serialization.load_pem_private_key((IDENTITY / f"SK_EUICC_SIG_{name}.pem").read_bytes(), None)
        certificate = x509.load_der_x509_certificate((IDENTITY / f"CERT_EUICC_SIG_{name}.der").read_bytes())
        assert certificate.public_key().public_numbers() == key.public_key().public_numbers(), name
        keys[("NS", name)] = (key, certificate.public_key())
        stand_in = ec.derive_private_key(int.from_bytes(bytes([0x71 if name == "NIST" else 0x72]) * 32, "big"), curve)
        keys[("CARD", name)] = (stand_in, stand_in.public_key())
    return keys


def fixed_key(label: str, curve) -> ec.EllipticCurvePrivateKey:
    order = {
        "secp256r1": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        "brainpoolP256r1": 0xA9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7,
    }[curve.name]
    number = int.from_bytes(hashlib.sha256(label.encode()).digest(), "big") % (order - 1) + 1
    return ec.derive_private_key(number, curve)


def raw_signature(key, message: bytes) -> bytes:
    """R || S, each of the order's length, as urdos/rsp_pki.h has a signature."""
    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_raw(public, message: bytes, signature: bytes) -> None:
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    public.verify(der, message, ec.ECDSA(hashes.SHA256()))


def token_object(token: int | None) -> bytes:
    """The associationToken data object, '84 01 00' when none is configured (clauses 2.11.1.1 and 2.11.2.1)."""
    return tlv("84", codec.integer(token if token is not None else 0))


class Out:
    def __init__(self):
        self.lines = [
            C_HEADER + "/* Written by tools/vectors/eim_package.py; do not edit. */",
        ]
        self.names = set()

    def blob(self, symbol: str, data: bytes, comment: str) -> None:
        assert symbol not in self.names, symbol
        self.names.add(symbol)
        self.lines.append(f"/* {comment} */")
        self.lines.append(f"static const uint8_t {symbol}[{max(len(data), 1)}] = {{")
        if not data:
            self.lines.append("    0x00, /* no octets */")
        for i in range(0, len(data), 20):
            self.lines.append("    " + " ".join(f"0x{b:02X}," for b in data[i : i + 20]))
        self.lines.append("};")
        self.lines.append(f"#define {symbol}_LEN {len(data)}u")

    def number(self, symbol: str, value: int, comment: str) -> None:
        assert symbol not in self.names, symbol
        self.names.add(symbol)
        self.lines.append(f"/* {comment} */")
        self.lines.append(f"#define {symbol} {value}u")

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def build(pysim_rsp: pathlib.Path, sgp32: pathlib.Path) -> str:
    spec, _parsed = codec.load(pysim_rsp, sgp32)
    ref = codec.Reference(spec)
    out = Out()
    keys = card_keys()

    # ---- the eIMs ----
    eim1 = fixed_key("eim1.example.test", ec.SECP256R1())
    eim2 = fixed_key("eim2.example.test", ec.BrainpoolP256R1())
    eim3 = fixed_key("eim3.example.test", ec.SECP256R1())
    eim9 = fixed_key("eim9.example.test", ec.SECP256R1())

    def spki(key) -> bytes:
        return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    name = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "XX"), x509.NameAttribute(NameOID.COMMON_NAME, "eim3.example.test")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(eim3.public_key())
        .serial_number(3)
        .not_valid_before(datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))
        .not_valid_after(datetime.datetime(2036, 1, 1, tzinfo=datetime.timezone.utc))
        .sign(eim3, hashes.SHA256(), ecdsa_deterministic=True)
        .public_bytes(serialization.Encoding.DER)
    )
    if bytes(spec.encode("Certificate", spec.decode("Certificate", certificate))) != certificate:
        sys.exit("the eIM's certificate does not come back from the PKIX module as it went in")
    # The stored key is the CONTENT of the PKIX value: the alternative's tag takes the SEQUENCE's place (urdos/eim_codec.h).
    out.blob("V_EIM1_KEY", content(spki(eim1)), "eim1.example.test: the content of its SubjectPublicKeyInfo, NIST P-256")
    out.blob("V_EIM2_KEY", content(spki(eim2)), "eim2.example.test: the content of its SubjectPublicKeyInfo, brainpoolP256r1")
    out.blob("V_EIM3_CERT", content(certificate), "eim3.example.test: the content of its Certificate, NIST P-256, self-signed")
    point = eim1.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    algorithm = content(spki(eim1))[: len(content(spki(eim1))) - 68]
    out.blob("V_EIM1_KEY_COMPRESSED", algorithm + tlv("03", b"\x00" + point), "eim1's key in the compressed form of RFC 5480 clause 2.2")
    if bytes(spec.encode("SubjectPublicKeyInfo", spec.decode("SubjectPublicKeyInfo", tlv("30", algorithm + tlv("03", b"\x00" + point))))) != tlv(
        "30", algorithm + tlv("03", b"\x00" + point)
    ):
        sys.exit("the compressed key is not a SubjectPublicKeyInfo of the PKIX module")

    # AddInitialEim of the platform NS (tests/test_eim_package.c writes the same request and holds it to this).
    def config(eim_id: str, key, kind: str, counter: int, ci: bytes | None, token: bool) -> dict:
        value = {"eimId": eim_id, "eimIdType": 2, "counterValue": counter,
                 "eimPublicKeyData": (kind, spec.decode("SubjectPublicKeyInfo" if kind == "eimPublicKey" else "Certificate", key))}
        if token:
            value["associationToken"] = -1
        if ci is not None:
            value["euiccCiPKId"] = ci
        return value

    entries = [config("eim1.example.test", spki(eim1), "eimPublicKey", 4, CI_NIST, False),
               config("eim2.example.test", spki(eim2), "eimPublicKey", 0, CI_BRP, True),
               config("eim3.example.test", certificate, "eimCertificate", 0, None, False)]
    out.blob("V_ADD_NS", ref.encode("AddInitialEimRequest", {"eimConfigurationDataList": entries}),
             "AddInitialEimRequest: eim1 (counter 4, CI C1), eim2 (a token asked for, CI C2), eim3 by its certificate")

    # ---- packages ----
    def package(
        symbol: str,
        eim_id: str,
        signer,
        counter: int,
        operations: list,
        eco: bool = False,
        token: int | None = None,
        eid: bytes = EID,
        transaction: bytes | None = None,
        raw_operations: bytes | None = None,
    ) -> bytes:
        signed = {"eimId": eim_id, "eidValue": eid, "counterValue": counter, "euiccPackage": ("ecoList" if eco else "psmoList", operations)}
        if transaction is not None:
            signed = {"eimId": eim_id, "eidValue": eid, "counterValue": counter, "eimTransactionId": transaction,
                      "euiccPackage": ("ecoList" if eco else "psmoList", operations)}
        tbs = ref.encode("EuiccPackageSigned", signed)
        if raw_operations is not None:
            # An operation asn1tools cannot write (one the module does not have): the list put together by hand behind the head.
            head, listed, rest = first(tbs)
            members = listed
            pieces = b""
            while members:
                tag, inner, members_rest = first(members)
                whole = members[: len(members) - len(members_rest)]
                if tag in (b"\xA0", b"\xA1"):
                    whole = tlv(tag.hex(), inner + raw_operations)
                pieces += whole
                members = members_rest
            tbs = tlv("30", pieces)
        signature = raw_signature(signer, tbs + token_object(token))
        request = tlv("BF51", tbs + tlv("5F37", signature))
        if raw_operations is None:
            whole = ref.encode("EuiccPackageRequest", {"euiccPackageSigned": signed, "eimSignature": signature})
            if whole != request:
                sys.exit(f"{symbol}: the request put together here is not the one asn1tools writes")
        out.blob(symbol, request, f"EuiccPackageRequest: {eim_id}, counter {counter}")
        return request

    def signed_result(symbol: str, card: str, curve: str, eim_id: str, counter: int, seq: int, results: list,
                      token: int | None = None, transaction: bytes | None = None) -> bytes:
        data = {"eimId": eim_id, "counterValue": counter, "seqNumber": seq, "euiccResult": results}
        if transaction is not None:
            data = {"eimId": eim_id, "counterValue": counter, "eimTransactionId": transaction, "seqNumber": seq, "euiccResult": results}
        tbs = ref.encode("EuiccPackageResultDataSigned", data)
        key, public = keys[(card, curve)]
        signature = raw_signature(key, tbs + token_object(token))
        verify_raw(public, tbs + token_object(token), signature)
        encoded = ref.encode("EuiccPackageResult", ("euiccPackageResultSigned", {"euiccPackageResultDataSigned": data, "euiccSignEPR": signature}))
        if tbs not in encoded:
            sys.exit(f"{symbol}: the signed data is not in the result as it stands alone")
        out.blob(symbol, encoded, f"EuiccPackageResult: euiccPackageResultSigned, seqNumber {seq}, signed on {curve} ({card})")
        return encoded

    def signed_error(symbol: str, card: str, curve: str, eim_id: str, counter: int, code: int, token: int | None = None,
                     transaction: bytes | None = None) -> bytes:
        data = {"eimId": eim_id, "counterValue": counter, "euiccPackageErrorCode": code}
        if transaction is not None:
            data = {"eimId": eim_id, "counterValue": counter, "eimTransactionId": transaction, "euiccPackageErrorCode": code}
        tbs = ref.encode("EuiccPackageErrorDataSigned", data)
        key, public = keys[(card, curve)]
        signature = raw_signature(key, tbs + token_object(token))
        verify_raw(public, tbs + token_object(token), signature)
        encoded = ref.encode("EuiccPackageResult", ("euiccPackageErrorSigned", {"euiccPackageErrorDataSigned": data, "euiccSignEPE": signature}))
        out.blob(symbol, encoded, f"EuiccPackageResult: euiccPackageErrorSigned, code {code}, signed on {curve} ({card})")
        return encoded

    def unsigned_error(symbol: str, eim_id: str, token: int | None = None, code: int | None = None, transaction: bytes | None = None) -> bytes:
        value = {"eimId": eim_id}
        if transaction is not None:
            value["eimTransactionId"] = transaction
        if token is not None:
            value["associationToken"] = token
        if code is not None:
            value["euiccPackageUnsignedErrorCode"] = code
        encoded = ref.encode("EuiccPackageResult", ("euiccPackageErrorUnsigned", value))
        out.blob(symbol, encoded, f"EuiccPackageResult: euiccPackageErrorUnsigned, code {code}")
        return encoded

    enable_b = ("enable", {"iccid": ICCID_B})
    enable_none = ("enable", {"iccid": ICCID_NONE})
    list_eim = ("listEim", {})
    tx = bytes.fromhex("0A0B0C0D")

    # NS: the nominal packages, one per form of the eIM's key and one per curve of the card's signature.
    package("V_P_ENABLE", "eim1.example.test", eim1, 5, [enable_b], transaction=tx)
    signed_result("V_R_ENABLE", "NS", "NIST", "eim1.example.test", 5, 1, [("enableResult", 0)], transaction=tx)
    package("V_P_LIST_EIM", "eim2.example.test", eim2, 1, [list_eim], eco=True, token=TOKEN2)
    signed_result("V_R_LIST_EIM", "NS", "BRP", "eim2.example.test", 1, 1, [("listEimResult", ("eimIdList", LISTED))], token=TOKEN2)
    package("V_P_DP", "eim3.example.test", eim3, 1, [("setDefaultDpAddress", {"defaultDpAddress": DP_ADDRESS})])
    signed_result("V_R_DP", "NS", "NIST", "eim3.example.test", 1, 1, [("setDefaultDpAddressResult", {"setDefaultDpAddressResult": 0})])
    # Sixteen operations, the most a package carries (URDOS_EIM_PACKAGE_OPERATIONS_MAX), and seventeen.
    # The sixteen are setDefaultDpAddress, whose results take no room of the run's (sixteen listEim of
    # three eIMs take more of it on a host of 64 bits than the 2,048 octets of isdr.results).
    dp = ("setDefaultDpAddress", {"defaultDpAddress": DP_ADDRESS})
    package("V_P_SIXTEEN", "eim2.example.test", eim2, 1, [dp] * 16, token=TOKEN2)
    signed_result("V_R_SIXTEEN", "NS", "BRP", "eim2.example.test", 1, 1, [("setDefaultDpAddressResult", {"setDefaultDpAddressResult": 0})] * 16,
                  token=TOKEN2)
    package("V_P_SEVENTEEN", "eim2.example.test", eim2, 1, [list_eim] * 17, eco=True, token=TOKEN2, transaction=tx)
    unsigned_error("V_E_SEVENTEEN", "eim2.example.test", token=TOKEN2, code=15, transaction=tx)

    # NS: the checks of clause 5.9.1 in their order.
    package("V_P_UNKNOWN_EIM", "nobody.example.test", eim1, 5, [enable_b], transaction=tx)
    unsigned_error("V_E_UNKNOWN_EIM", "nobody.example.test", transaction=tx)
    package("V_P_BAD_SIGNATURE", "eim1.example.test", eim2, 5, [enable_b])
    unsigned_error("V_E_BAD_SIGNATURE", "eim1.example.test")
    package("V_P_BAD_SIGNATURE_TOKEN", "eim2.example.test", eim1, 5, [list_eim], eco=True, token=TOKEN2)
    unsigned_error("V_E_BAD_SIGNATURE_TOKEN", "eim2.example.test", token=TOKEN2)
    # Signed without the token the eIM has: the signature does not verify.
    package("V_P_TOKEN_LEFT_OUT", "eim2.example.test", eim2, 5, [list_eim], eco=True)
    unsigned_error("V_E_TOKEN_LEFT_OUT", "eim2.example.test", token=TOKEN2)
    package("V_P_WRONG_EID", "eim1.example.test", eim1, 5, [enable_b], eid=OTHER_EID, transaction=tx)
    signed_error("V_E_WRONG_EID", "NS", "NIST", "eim1.example.test", 5, 3, transaction=tx)
    package("V_P_REPLAY", "eim1.example.test", eim1, 3, [enable_b])
    signed_error("V_E_REPLAY", "NS", "NIST", "eim1.example.test", 3, 4)
    package("V_P_SAME_COUNTER", "eim1.example.test", eim1, 4, [enable_b])
    signed_error("V_E_SAME_COUNTER", "NS", "NIST", "eim1.example.test", 4, 4)
    package("V_P_COUNTER_HIGH", "eim1.example.test", eim1, 1 << 32, [enable_b])
    # The package's own counter in the error (SGP.32 v1.3 clause 2.11.1.1: "the same eimId, eimTransactionId
    # and counterValue"); a negative one is replayError, never greater than the stored (clause 5.9.1).
    signed_error("V_E_COUNTER_HIGH", "NS", "NIST", "eim1.example.test", 1 << 32, 6)
    package("V_P_COUNTER_NEGATIVE", "eim1.example.test", eim1, -5, [enable_b])
    signed_error("V_E_COUNTER_NEGATIVE", "NS", "NIST", "eim1.example.test", -5, 4)
    package("V_P_COUNTER_LAST", "eim1.example.test", eim1, 0xFFFFFFFF, [enable_b])
    signed_result("V_R_COUNTER_LAST", "NS", "NIST", "eim1.example.test", 0xFFFFFFFF, 1, [("enableResult", 0)])
    signed_error("V_E_SEQ_SPENT", "NS", "NIST", "eim1.example.test", 5, 127, transaction=tx)
    # The same package with four results kept before it: its result takes number 5 and is returned without being kept.
    signed_result("V_R_ENABLE_SEQ5", "NS", "NIST", "eim1.example.test", 5, 5, [("enableResult", 0)], transaction=tx)
    # V_P_ENABLE where the configuration's key is not one the card verifies with, and where the card holds no key for it.
    unsigned_error("V_E_ENABLE_UNVERIFIED", "eim1.example.test", transaction=tx)
    unsigned_error("V_E_NO_SIGNING_KEY", "eim1.example.test", code=127, transaction=tx)
    # V_P_ENABLE signed for eim1 when it asked for a token as well (the first entry: token 1, eim2's then 2).
    package("V_P_ENABLE_TOKEN1", "eim1.example.test", eim1, 5, [enable_b], token=1, transaction=tx)
    signed_result("V_R_ENABLE_TOKEN1", "NS", "NIST", "eim1.example.test", 5, 1, [("enableResult", 0)], token=1, transaction=tx)

    # NS: the operations and their stops.
    unknown = tlv("BF7F", b"")  # a Psmo of no alternative of the module: unknownOrDamagedCommand
    package("V_P_UNKNOWN_PSMO", "eim1.example.test", eim1, 5, [], raw_operations=unknown)
    signed_result("V_R_UNKNOWN_PSMO", "NS", "NIST", "eim1.example.test", 5, 1, [("processingTerminated", 2)])
    package("V_P_ENABLE_THEN_UNKNOWN", "eim1.example.test", eim1, 5, [enable_b], raw_operations=unknown)
    signed_result("V_R_ENABLE_THEN_UNKNOWN", "NS", "NIST", "eim1.example.test", 5, 1, [("enableResult", 0), ("processingTerminated", 2)])
    package("V_P_STOP", "eim1.example.test", eim1, 5, [enable_none, enable_b])
    signed_result("V_R_STOP", "NS", "NIST", "eim1.example.test", 5, 1, [("enableResult", 1), ("processingTerminated", 127)])
    package("V_P_STOP_LAST", "eim1.example.test", eim1, 5, [enable_none])
    signed_result("V_R_STOP_LAST", "NS", "NIST", "eim1.example.test", 5, 1, [("enableResult", 1)])
    package("V_P_TWO_ENABLES", "eim1.example.test", eim1, 5, [enable_b, enable_b])
    signed_result("V_R_TWO_ENABLES", "NS", "NIST", "eim1.example.test", 5, 1, [("enableResult", 0), ("enableResult", 127)])
    package("V_P_EMPTY", "eim1.example.test", eim1, 5, [])
    signed_result("V_R_EMPTY", "NS", "NIST", "eim1.example.test", 5, 1, [])
    # An eCO the codec refuses with its own code: an associationToken that is not -1 in addEim, invalidAssociationToken.
    refused = ("addEim", {"eimId": "eim9.example.test", "counterValue": 0, "associationToken": 5,
                          "eimPublicKeyData": ("eimPublicKey", spec.decode("SubjectPublicKeyInfo", spki(eim9)))})
    package("V_P_REFUSED_ECO", "eim2.example.test", eim2, 1, [refused, list_eim], eco=True, token=TOKEN2)
    signed_result("V_R_REFUSED_ECO", "NS", "BRP", "eim2.example.test", 1, 1, [("addEimResult", ("addEimResultCode", 5)), ("processingTerminated", 127)], token=TOKEN2)

    # NS: listProfileInfo with the tag list iccid and icon ('5A' '94'), the tests giving profile A (slot 0) and B (slot 1)
    # icons of the sizes below; the list is in the slots' order (core/src/psmo.c, as GetProfilesInfo makes it: from the last
    # slot down into a writer that fills from its end).
    tags = bytes.fromhex("5A94")
    list_all = ("listProfileInfo", {"tagList": tags})
    list_a = ("listProfileInfo", {"searchCriteria": ("iccid", ICCID_A), "tagList": tags})

    def two(icon: int) -> list:
        return [{"iccid": ICCID_A, "icon": b"N" * icon, "fallbackAttribute": False}, {"iccid": ICCID_B, "icon": b"N" * icon, "fallbackAttribute": False}]

    package("V_P_LIST", "eim1.example.test", eim1, 5, [list_a])
    package("V_P_LIST_ALL", "eim1.example.test", eim1, 5, [list_all])
    # fallbackAttribute is DEFAULT FALSE: DER leaves it out of the octets, and the decoder hands it back.
    one = [{"iccid": ICCID_A, "icon": b"N" * 1000, "fallbackAttribute": False}]
    signed_result("V_R_LIST", "NS", "NIST", "eim1.example.test", 5, 1, [("listProfileInfoResult", ("profileInfoListOk", one))])
    out.number("V_LIST_FITS_ICON", 1000, "the icon's octets of profile A in V_R_LIST, and of both profiles for V_R_LIST_OVERFLOW")
    signed_result("V_R_LIST_OVERFLOW", "NS", "NIST", "eim1.example.test", 5, 1, [("processingTerminated", 1)])
    # The room kept for an operation still to come (core/src/eim_package.c, fits()): two ProfileInfo values whose result is
    # 1,516 to 1,524 octets. Alone it fits the bound of 1,536 with the room the heads may grow by (8) and a sequence number
    # of five octets (4 more); with an operation behind it, whose 9 octets are kept as well, it does not.
    icon = None
    for n in range(600, 1024):
        infos = two(n)
        size = len(ref.encode("EuiccPackageResultDataSigned", {"eimId": "eim1.example.test", "counterValue": 5, "seqNumber": 1,
                   "euiccResult": [("listProfileInfoResult", ("profileInfoListOk", infos))]}))
        whole = len(tlv("BF51", tlv("A0", tlv("30", b"\0" * (size - 4)) + tlv("5F37", b"\0" * 64))))
        if 1516 <= whole <= 1524:
            icon = n
            break
    if icon is None:
        sys.exit("no icon gives a result of 1,516 to 1,524 octets")
    out.number("V_RESERVE_ICON", icon, "the icon's octets of each of the two ProfileInfo values whose result is 1,516 to 1,524 octets")
    signed_result("V_R_LIST_RESERVE", "NS", "NIST", "eim1.example.test", 5, 1, [("listProfileInfoResult", ("profileInfoListOk", two(icon)))])
    package("V_P_LIST_THEN_ENABLE", "eim1.example.test", eim1, 5, [list_all, enable_b])
    signed_result("V_R_LIST_THEN_ENABLE", "NS", "NIST", "eim1.example.test", 5, 1, [("processingTerminated", 1)])

    # NS: a result made by urdos_eim_result_issue alone, as ProfileRollback makes its new one: eim2's curve and token.
    signed_result("V_R_ISSUE", "NS", "BRP", "eim2.example.test", 3, 1, [("rollbackResult", 0)], token=TOKEN2)

    # NS: the Rollback Mechanism through the package (clause 3.4.1 step 3) and ProfileRollback (clause 5.9.16): the new
    # result is the package's with rollbackResult behind its results, under the next number; the old one removed.
    rollback_b = ("enable", {"iccid": ICCID_B, "rollbackFlag": None})
    package("V_P_ENABLE_ROLLBACK", "eim1.example.test", eim1, 5, [dp, rollback_b], transaction=tx)
    signed_result("V_R_ENABLE_ROLLBACK", "NS", "NIST", "eim1.example.test", 5, 1,
                  [("setDefaultDpAddressResult", {"setDefaultDpAddressResult": 0}), ("enableResult", 0)], transaction=tx)
    again = signed_result("V_R_ROLLBACK_AGAIN", "NS", "NIST", "eim1.example.test", 5, 2,
                          [("setDefaultDpAddressResult", {"setDefaultDpAddressResult": 0}), ("enableResult", 0), ("rollbackResult", 0)], transaction=tx)
    rollback_ok = ref.encode("ProfileRollbackResponse", {"cmdResult": 0, "eUICCPackageResult": ref.decode("EuiccPackageResult", again)})
    if again not in rollback_ok:
        sys.exit("the new result is not whole inside ProfileRollbackResponse")
    out.blob("V_ROLLBACK_OK", rollback_ok, "ProfileRollbackResponse: ok, with V_R_ROLLBACK_AGAIN")
    out.blob("V_ROLLBACK_NOT_ALLOWED", ref.encode("ProfileRollbackResponse", {"cmdResult": 1}), "ProfileRollbackResponse: rollbackNotAllowed")
    out.blob("V_ROLLBACK_REQUEST", ref.encode("ProfileRollbackRequest", {"refreshFlag": True}), "ProfileRollbackRequest: refreshFlag TRUE")
    # Any package after it resets the grant (clause 5.9.1): eim2's listEim, counter 1 (V_P_LIST_EIM).

    # NS: an updateEim of the sender's own counter keeps the value it sets
    # (run.counter_set); of another eIM's, the sender's counter is the package's.
    package("V_P_UPDATE_OWN", "eim1.example.test", eim1, 5, [("updateEim", {"eimId": "eim1.example.test", "counterValue": 100})], eco=True)
    signed_result("V_R_UPDATE_OWN", "NS", "NIST", "eim1.example.test", 5, 1, [("updateEimResult", 0)])
    package("V_P_UPDATE_OTHER", "eim1.example.test", eim1, 5, [("updateEim", {"eimId": "eim2.example.test", "counterValue": 100})], eco=True)
    signed_result("V_R_UPDATE_OTHER", "NS", "NIST", "eim1.example.test", 5, 1, [("updateEimResult", 0)])

    # NS, the map of a package's buffers: a list, the RAT, a list again in one package, each content whole in the
    # signed result. The RAT is one rule, as tools/vectors/psmo.py writes it; the platform keeps the rules' octets.
    rat = ref.encode("RulesAuthorisationTable", [{"pprIds": (b"\x40", 2), "allowedOperators": [{"mccMnc": bytes.fromhex("00F110")}],
                                                   "pprFlags": (b"\x80", 1)}])
    rules = content(rat)
    out.blob("V_RAT_RULES", rules, "the Rules Authorisation Table's one rule, as the platform item RAT holds it")
    package("V_P_MAP", "eim1.example.test", eim1, 5, [list_all, ("getRAT", {}), list_a])
    signed_result("V_R_MAP", "NS", "NIST", "eim1.example.test", 5, 1,
                  [("listProfileInfoResult", ("profileInfoListOk", two(300))), ("getRATResult", ref.decode("RulesAuthorisationTable", rat)),
                   ("listProfileInfoResult", ("profileInfoListOk", [{"iccid": ICCID_A, "icon": b"N" * 300, "fallbackAttribute": False}]))])
    out.number("V_MAP_ICON", 300, "the icon's octets of profiles A and B in V_P_MAP")

    # CARD: the packages of the power cut and of the delivery, on the tests' card (stand-in identity, EID TEST_EID).
    package("V_C_PSMO", "eim1.example.test", eim1, 1,
            [("enable", {"iccid": ICCID_CARD_SECOND}), ("setDefaultDpAddress", {"defaultDpAddress": DP_ADDRESS})])
    signed_result("V_C_PSMO_RESULT", "CARD", "NIST", "eim1.example.test", 1, 1,
                  [("enableResult", 0), ("setDefaultDpAddressResult", {"setDefaultDpAddressResult": 0})])
    add9 = ("addEim", {"eimId": "eim9.example.test", "counterValue": 0, "eimPublicKeyData": ("eimPublicKey", spec.decode("SubjectPublicKeyInfo", spki(eim9)))})
    add8 = ("addEim", {"eimId": "eim8.example.test", "counterValue": 0, "eimPublicKeyData": ("eimPublicKey", spec.decode("SubjectPublicKeyInfo", spki(eim9)))})
    package("V_C_ECO", "eim1.example.test", eim1, 1, [add9, add8], eco=True)
    signed_result("V_C_ECO_RESULT", "CARD", "NIST", "eim1.example.test", 1, 1,
                  [("addEimResult", ("addEimResultCode", 0)), ("addEimResult", ("addEimResultCode", 0))])
    # The tests' card's second profile with an icon of 1000 octets (the test gives it), listed alone.
    package("V_C_LIST", "eim1.example.test", eim1, 1, [("listProfileInfo", {"searchCriteria": ("iccid", ICCID_CARD_SECOND), "tagList": tags})])
    signed_result("V_C_LIST_RESULT", "CARD", "NIST", "eim1.example.test", 1, 1,
                  [("listProfileInfoResult", ("profileInfoListOk", [{"iccid": ICCID_CARD_SECOND, "icon": b"N" * 1000, "fallbackAttribute": False}]))])
    # CARD, the map of a package's buffers for eCOs: each listEim's list stays whole while eIMs are added
    # and deleted behind it (eim9 and eim8 have no eimIdType, so EimIdInfo has none: clause 2.11.2.1).
    one_eim = {"eimId": "eim1.example.test", "eimIdType": 2}
    delete9 = ("deleteEim", {"eimId": "eim9.example.test"})
    package("V_C_ECO_MAP", "eim1.example.test", eim1, 1, [add9, list_eim, add8, list_eim, delete9, list_eim], eco=True)
    signed_result("V_C_ECO_MAP_RESULT", "CARD", "NIST", "eim1.example.test", 1, 1,
                  [("addEimResult", ("addEimResultCode", 0)), ("listEimResult", ("eimIdList", [one_eim, {"eimId": "eim9.example.test"}])),
                   ("addEimResult", ("addEimResultCode", 0)),
                   ("listEimResult", ("eimIdList", [one_eim, {"eimId": "eim9.example.test"}, {"eimId": "eim8.example.test"}])),
                   ("deleteEimResult", 0), ("listEimResult", ("eimIdList", [one_eim, {"eimId": "eim8.example.test"}]))])
    # The deletion of a disabled profile (mark "to be deleted", carried out after the command, clause 3.3.1 step 8b).
    package("V_C_DELETE", "eim1.example.test", eim1, 1, [("delete", {"iccid": ICCID_CARD_SECOND})])
    signed_result("V_C_DELETE_RESULT", "CARD", "NIST", "eim1.example.test", 1, 1, [("deleteResult", 0)])
    # The switch to the second profile and the first deleted with it ("to be disabled and deleted", clause 3.4.3 step 2e):
    # one REFRESH for the package, the deletion once it is performed (clause 3.3.1 steps 8a and 8b).
    package("V_C_SWITCH_DELETE", "eim1.example.test", eim1, 1, [("enable", {"iccid": ICCID_CARD_SECOND}), ("delete", {"iccid": ICCID_CARD_FIRST})])
    signed_result("V_C_SWITCH_DELETE_RESULT", "CARD", "NIST", "eim1.example.test", 1, 1, [("enableResult", 0), ("deleteResult", 0)])
    # The rollback granted on the tests' card (its basis kept in the package's transaction: the power cut and the refused
    # storage of tests/test_eim_package.c hold it whole with the package or not at all).
    package("V_C_ROLLBACK", "eim1.example.test", eim1, 1, [("enable", {"iccid": ICCID_CARD_SECOND, "rollbackFlag": None})])
    signed_result("V_C_ROLLBACK_RESULT", "CARD", "NIST", "eim1.example.test", 1, 1, [("enableResult", 0)])
    # On the real executors: enable, listProfileInfo (refused behind the enable, profileChangeOngoing),
    # delete (not run): processingTerminated undefinedError behind the list's error.
    package("V_C_ENABLE_LIST_DELETE", "eim1.example.test", eim1, 1,
            [("enable", {"iccid": ICCID_CARD_SECOND}), ("listProfileInfo", {"tagList": tags}), ("delete", {"iccid": ICCID_CARD_FIRST})])
    signed_result("V_C_ENABLE_LIST_DELETE_RESULT", "CARD", "NIST", "eim1.example.test", 1, 1,
                  [("enableResult", 0), ("listProfileInfoResult", ("profileInfoListError", 11)), ("processingTerminated", 127)])
    # The same with listProfileInfo after it: profileChangeOngoing, the deletion still marked (clause 5.13.4 via 2.11.1.1.3).
    package("V_C_DELETE_LIST", "eim1.example.test", eim1, 1, [("delete", {"iccid": ICCID_CARD_SECOND}), ("listProfileInfo", {"tagList": tags})])
    signed_result("V_C_DELETE_LIST_RESULT", "CARD", "NIST", "eim1.example.test", 1, 1,
                  [("deleteResult", 0), ("listProfileInfoResult", ("profileInfoListError", 11))])
    return out.text()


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
