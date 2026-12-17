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

"""UrdOS test: the SGP.33-1 v1.2 test cases of the RSP session on the card, sequence by sequence.

GetEUICCChallenge (4.2.12.2.1), GetEUICCInfo1 (4.2.13.2.1), GetEUICCInfo2_RSP_Integrated_eUICC (4.2.13.2.2),
AuthenticateServer with an S_SM-DP+ and an S_SM-DS on both curves and their error cases (4.2.18.2.1, .2, .4, .5, .6,
.8) and CancelSession (4.2.19.2.1, .2, .4). SGP.33-1 v1.2 clause 4.2 (page 25) takes the sequences from SGP.23 [8],
v1.14, with the S_LPAd playing the S_IPAd and TERMINAL_CAPABILITY_IPAd in place of TERMINAL_CAPABILITY_LPAd
(tests/sgp33_lib.py). Each case runs on a fresh copy of the card's image and returns, per sequence, what did not hold.

Expectations come from the documents and from cryptography computed here (the S_SM-DP+'s and the S_SM-DS's
signatures with the SGP.26 Variant O keys, the eUICC's signatures verified with the public key of its certificate),
never from the card's answers. A signature is checked over the octets the card sent, cut from its answer. The values
the simulated servers choose (transaction identifiers, challenges, the invalid ones) all come from RANDOM, so that a
run can be replayed.

A sequence whose expectations cannot apply to this card reports its reason prefixed "not applicable: " and is counted
NOT APPLICABLE, never HELD.

Usage: test_sgp33_auth.py <urdos-mkimage> <urdos-host> <work dir>
Skipped (77) where the SGP.26 certificates or pySim are not on the machine. The certificates are found at
$URDOS_SGP26_CERTS (else under the home directory, tests/sgp33_lib.py); the icon of #METADATA_OP_PROF1 (SGP.23 Annex H)
at $URDOS_SGP23_ICONS (else a stand-in, which never reaches the card in these cases).
"""
from __future__ import annotations

import os
import pathlib
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_lib  # noqa: E402

SKIP = 77
NA = "not applicable: "

# Every value the S_SM-DP+ and the S_SM-DS choose comes from here; a replay sets it to a seeded source.
RANDOM = os.urandom


def rand(n: int) -> bytes:
    return RANDOM(n)


# SGP.23 v1.14 Annex A.1 (pages 660 to 672).
TEST_DP_ADDRESS1 = "testsmdpplus1.example.com"                          # page 672
TEST_ROOT_DS_ADDRESS = "testrootsmds.example.com"                       # page 672
MATCHING_ID_1 = "04386-AGYFT-A74Y8-3F815"                               # page 665
EVENT_ID_1 = "07399-BGH7E-T8779"                                        # page 663
S_TAC = bytes.fromhex("00000000")                                       # page 671
S_IMEI = bytes.fromhex("0000000011111111")                              # page 671
S_EUICC_CHALLENGE = bytes.fromhex("01020304050607080102030405060708")   # page 668
S_SM_DP_OID = "2.999.10"                                                # page 671
S_SM_DS_OID = "2.999.15"                                                # page 671
HOST_ID = bytes.fromhex("47534D4120534D2D5858")                         # page 663, "GSMA SM-XX"
KEY_TYPE = 0x88                                                         # page 665
KEY_LENGTH = 0x10                                                       # page 665
REMOTE_OP_ID_INSTALL = 1                                                # page 666
ICCID_OP_PROF1 = bytes.fromhex("989209012143658709F5")                  # page 663
SP_NAME1 = "SP Name 1"                                                  # page 672
NAME_OP_PROF1 = "Operational Profile Name 1"                            # page 665
MCC_MNC1 = bytes.fromhex("92F918")                                      # page 665
# IUT setting (SGP.23 v1.14 Annex F, #IUT_RSP_VERSION; #RSP_SVN_H page 667): the card's ES10 functions are SGP.22 v2.7's.
IUT_RSP_VERSION = bytes([2, 7, 0])
# SGP.22 v2.7 clause 5.7.13 (page 214): AuthenticateErrorCode.
INVALID_CERTIFICATE, INVALID_SIGNATURE, UNSUPPORTED_CURVE, NO_SESSION_CONTEXT, INVALID_OID, EUICC_CHALLENGE_MISMATCH, \
    CI_PK_UNKNOWN = 1, 2, 3, 4, 5, 6, 7
# SGP.22 v2.7 clause 5.7.14 (page 215): CancelSessionReason, and cancelSessionResponseError invalidTransactionId.
END_USER_REJECTION, PPR_NOT_ALLOWED, METADATA_MISMATCH, LOAD_BPP_EXECUTION_ERROR, UNDEFINED_REASON = 0, 3, 4, 5, 127
INVALID_TRANSACTION_ID = 5
# SGP.22 v2.7 clause 5.7.5 (page 202): DownloadErrorCode noSessionContext.
DOWNLOAD_NO_SESSION_CONTEXT = 4
# The curves of SGP.33-1 v1.2 Annex A.2 (page 150): NIST P-256 and brainpoolP256r1; SGP.26 names them NIST and BRP.
CURVES = ("NIST", "BRP")
NOTES: list[str] = []


# --- BER-TLV, read here (not with the card's code) -------------------------------------------------------------------

def tlv(tag: int, value: bytes) -> bytes:
    """A DER TLV: the tag as its octets, the definite length, the value."""
    head = tag.to_bytes((tag.bit_length() + 7) // 8 or 1, "big")
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    else:
        body = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(body)]) + body
    return head + length + value


def split(data: bytes) -> list[tuple[int, bytes, bytes]]:
    """Every TLV of a concatenation, (tag, value, whole); ValueError where the octets are no BER-TLV or run over."""
    out = []
    i = 0
    while i < len(data):
        start = i
        tag = data[i]
        i += 1
        if tag & 0x1F == 0x1F:
            while True:
                if i >= len(data):
                    raise ValueError("a tag runs over the end")
                tag = (tag << 8) | data[i]
                i += 1
                if not data[i - 1] & 0x80:
                    break
        if i >= len(data):
            raise ValueError("no length")
        first = data[i]
        i += 1
        if first < 0x80:
            n = first
        elif first == 0x80 or first > 0x84:
            raise ValueError(f"length form {first:02X}")
        else:
            if i + (first & 0x7F) > len(data):
                raise ValueError("a length runs over the end")
            n = int.from_bytes(data[i:i + (first & 0x7F)], "big")
            i += first & 0x7F
        if i + n > len(data):
            raise ValueError("a value runs over the end")
        out.append((tag, data[i:i + n], data[start:i + n]))
        i += n
    return out


def one(data: bytes, tag: int) -> bytes:
    """The value of the one TLV the octets must be, with this tag; ValueError otherwise."""
    items = split(data)
    if len(items) != 1 or items[0][0] != tag:
        raise ValueError(f"not one TLV '{tag:X}': {[f'{t:X}' for t, _, _ in items]}")
    return items[0][1]


def walk(data: bytes) -> None:
    """A valid BER-TLV structure: every constructed TLV's value is itself TLVs, down to the primitives."""
    for tag, value, _ in split(data):
        first = tag.to_bytes((tag.bit_length() + 7) // 8 or 1, "big")[0]
        if first & 0x20:
            walk(value)


# --- keys, certificates, signatures --------------------------------------------------------------------------------

def sign(key, data: bytes) -> bytes:
    """ECDSA with SHA-256 as SGP.22 v2.7 clause 2.6.7.2 has it: R || S, 64 octets."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verifies(public, signature: bytes, data: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    if len(signature) != 64:
        return False
    try:
        public.verify(encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")), data,
                      ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def certificate_verifies(cert_der: bytes, issuer_public) -> bool:
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    cert = x509.load_der_x509_certificate(cert_der)
    try:
        issuer_public.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


class Material:
    """The test PKI of one curve: SGP.26 Variant O's CI, SM-DP+ (auth, pb) and SM-DS (auth) certificates and keys and
    EUM certificate (SGP.33-1 v1.2 Annex A.2, pages 150 and 151, names them), and the card's own eUICC certificate (an IUT
    setting: #CERT_EUICC_ECDSA of this card, which carries its EID)."""

    def __init__(self, identity: pathlib.Path, curve: str) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        v = sgp33_lib.VARIANT
        self.curve = curve
        self.ci = x509.load_der_x509_certificate((v / f"CI/CERT_CI_SIG_{curve}.der").read_bytes())
        self.ci_id = self.ci.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
        self.ci_key = serialization.load_pem_private_key((v / f"CI/SK_CI_SIG_{curve}.pem").read_bytes(), None)

        def pair(cert: str, key: str):
            return (v / cert).read_bytes(), serialization.load_pem_private_key((v / key).read_bytes(), None)

        self.dp_auth, self.dp_auth_key = pair(f"SM-DP+/SM_DPauth/CERT_S_SM_DPauth_VARO_SIG_{curve}.der", f"SM-DP+/SM_DPauth/SK_S_SM_DPauth_SIG_{curve}.pem")
        self.dp_pb, self.dp_pb_key = pair(f"SM-DP+/SM_DPpb/CERT_S_SM_DPpb_VARO_SIG_{curve}.der", f"SM-DP+/SM_DPpb/SK_S_SM_DPpb_SIG_{curve}.pem")
        self.ds_auth, self.ds_auth_key = pair(f"SM-DS/SM_DSauth/CERT_S_SM_DSauth_VARO_SIG_{curve}.der", f"SM-DS/SM_DSauth/SK_S_SM_DSauth_SIG_{curve}.pem")
        self.eum = (v / f"EUM/CERT_EUM_SIG_{curve}.der").read_bytes()
        self.euicc = (identity / f"cert_euicc_{curve.lower()}.der").read_bytes()
        self.euicc_public = x509.load_der_x509_certificate(self.euicc).public_key()
        self.eum_public = x509.load_der_x509_certificate(self.eum).public_key()
        # SGP.23 v1.14 Annex A.2 (pages 678 and 679): the SM-DP+ certificates carry #S_SM_DP+_OID, the SM-DS's #S_SM_DS_OID.
        for der, oid in ((self.dp_auth, S_SM_DP_OID), (self.dp_pb, S_SM_DP_OID), (self.ds_auth, S_SM_DS_OID)):
            names = x509.load_der_x509_certificate(der).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            if [n.dotted_string for n in names.get_values_for_type(x509.RegisteredID)] != [oid]:
                raise RuntimeError(f"an SGP.26 server certificate on {curve} does not carry the OID {oid}")


def materials(identity: pathlib.Path) -> dict[str, Material]:
    return {curve: Material(identity, curve) for curve in CURVES}


def curve_of(ci_id: bytes, mats: dict[str, Material]) -> str | None:
    """The curve of a CI key identifier, by the SGP.26 CI certificates' Subject Key Identifiers."""
    return next((c for c, m in mats.items() if m.ci_id == ci_id), None)


def invalid_signature_certificate(cert_der: bytes, ci_public) -> bytes:
    """#CERT_S_SM_DPauth_INV_SIGN / #CERT_S_SM_DSauth_INV_SIGN (SGP.23 v1.14 Annex A.2, pages 678 and 679): the valid
    certificate with a signature not made with SK_CI_ECDSA but of the same tag and length: the last octet of S changed,
    the TBS untouched. Held here to that: same length, same TBS, no longer verifies with PK_CI_ECDSA."""
    from cryptography import x509

    bad = cert_der[:-1] + bytes([cert_der[-1] ^ 0x01])
    good, forged = x509.load_der_x509_certificate(cert_der), x509.load_der_x509_certificate(bad)
    if len(bad) != len(cert_der) or forged.tbs_certificate_bytes != good.tbs_certificate_bytes or certificate_verifies(bad, ci_public) \
            or not certificate_verifies(cert_der, ci_public):
        raise RuntimeError("the forged certificate is not the valid one with an invalid signature alone")
    return bad


def other_curve_certificate(cert_der: bytes, mat: Material) -> bytes:
    """#CERT_S_SM_DPauth_INV_CURVE / #CERT_S_SM_DSauth_INV_CURVE (SGP.23 v1.14 Annex A.2, page 678): the valid
    certificate's subject, issuer, serial, validity and extensions (so its OID) with a public key on NIST P-384, a curve
    none of NIST P-256, brainpoolP256r1 and FRP256V1, signed with SK_CI_ECDSA. Held here to that: it verifies with
    PK_CI_ECDSA and differs from the valid one in the key alone."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    good = x509.load_der_x509_certificate(cert_der)
    key = ec.derive_private_key(int.from_bytes(rand(40), "big") % (2 ** 380) + 1, ec.SECP384R1())
    builder = x509.CertificateBuilder().subject_name(good.subject).issuer_name(good.issuer).serial_number(good.serial_number) \
        .not_valid_before(good.not_valid_before_utc).not_valid_after(good.not_valid_after_utc).public_key(key.public_key())
    for extension in good.extensions:
        if isinstance(extension.value, x509.SubjectKeyIdentifier):
            builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), extension.critical)
        else:
            builder = builder.add_extension(extension.value, extension.critical)
    made = builder.sign(mat.ci_key, hashes.SHA256())
    from cryptography.hazmat.primitives.serialization import Encoding

    der = made.public_bytes(Encoding.DER)
    same = [(e.oid, e.critical, e.value) for e in good.extensions if not isinstance(e.value, x509.SubjectKeyIdentifier)]
    kept = [(e.oid, e.critical, e.value) for e in made.extensions if not isinstance(e.value, x509.SubjectKeyIdentifier)]
    if not certificate_verifies(der, mat.ci.public_key()) or same != kept or made.subject != good.subject \
            or made.public_key().curve.name != "secp384r1":
        raise RuntimeError("the certificate on another curve is not the valid one with another key alone")
    return der


# --- the requests (SGP.23 v1.14 Annex D.3.1, pages 797 to 808) -------------------------------------------------------

def device_info(imei: bool) -> dict:
    """#S_DEVICE_INFO (page 667) or #S_DEVICE_INFO_IMEI (page 668). The page prints cdma2000onexSupportedRelease of the
    second as '01000'H, five digits, no VersionType: sent as '010000'H, as #S_DEVICE_INFO has it."""
    if imei:
        return {"tac": S_TAC, "deviceCapabilities": {
            "gsmSupportedRelease": bytes.fromhex("050000"), "utranSupportedRelease": bytes.fromhex("080000"),
            "cdma2000onexSupportedRelease": bytes.fromhex("010000"), "eutranSupportedRelease": bytes.fromhex("020000")}, "imei": S_IMEI}
    return {"tac": S_TAC, "deviceCapabilities": {
        "gsmSupportedRelease": bytes.fromhex("050000"), "utranSupportedRelease": bytes.fromhex("080000"),
        "cdma2000onexSupportedRelease": bytes.fromhex("010000"), "cdma2000hrpdSupportedRelease": bytes.fromhex("010000"),
        "cdma2000ehrpdSupportedRelease": bytes.fromhex("020000"), "eutranSupportedRelease": bytes.fromhex("020000"),
        "contactlessSupportedRelease": bytes.fromhex("090000"), "rspCrlSupportedVersion": IUT_RSP_VERSION}}


def ctx_params(matching: str | None, imei: bool) -> bytes:
    """#CTX_PARAMS1, _MATCH_ID, _IMEI, _EVENT_ID, _EVENT_ID_IMEI (pages 660 and 661), as octets."""
    from pySim.esim import rsp

    body = {"deviceInfo": device_info(imei)}
    if matching is not None:
        body = {"matchingId": matching, **body}
    return rsp.asn1.encode("CtxParams1", ("ctxParamsForCommonAuthentication", body))


CTX = {"CTX_PARAMS1": (None, False), "CTX_PARAMS1_MATCH_ID": (MATCHING_ID_1, False), "CTX_PARAMS1_IMEI": (None, True),
       "CTX_PARAMS1_EVENT_ID": (EVENT_ID_1, False), "CTX_PARAMS1_EVENT_ID_IMEI": (EVENT_ID_1, True)}


class Session:
    """What the simulated server chose for one AuthenticateServer, and what the eUICC answered."""

    def __init__(self) -> None:
        self.txid = b""
        self.server_challenge = b""
        self.euicc_challenge = b""
        self.address = ""
        self.ctx = b""
        self.euicc_signature1 = b""   # the data object '5F37' of the eUICC's answer, whole
        self.mat: Material | None = None


def authenticate_request(sess: Session, *, euicc_challenge: bytes, address: str, cert: bytes, key, ci_id: bytes, ctx: str,
                         signature: bytes | None = None, again: Session | None = None) -> bytes:
    """AuthenticateServerRequest ('BF38', SGP.22 v2.7 clause 5.7.13 page 213) in the form of #AUTHENTICATE_SMDP and its
    kin: serverSigned1 { <S_TRANSACTION_ID>, the challenge, the address, the server challenge } signed with the key of
    the certificate sent (<S_SMDP_SIGNATURE1> / <S_SMDS_SIGNATURE1>, SGP.23 v1.14 Annex B page 688), unless a
    signature is given; euiccCiPKIdToBeUsed; serverCertificate; ctxParams1. Built octet by octet. With `again` the
    <S_TRANSACTION_ID> and <S_SMDP_CHALLENGE> of that earlier session are sent again, else new ones are drawn."""
    from pySim.esim import rsp

    sess.txid = again.txid if again is not None else rand(16)
    sess.server_challenge = again.server_challenge if again is not None else rand(16)
    sess.euicc_challenge = euicc_challenge
    sess.address = address
    sess.ctx = ctx_params(*CTX[ctx])
    signed1 = rsp.asn1.encode("ServerSigned1", {"transactionId": sess.txid, "euiccChallenge": euicc_challenge,
                                                "serverAddress": address, "serverChallenge": sess.server_challenge})
    if signed1 != tlv(0x30, tlv(0x80, sess.txid) + tlv(0x81, euicc_challenge) + tlv(0x83, address.encode()) + tlv(0x84, sess.server_challenge)):
        raise RuntimeError("serverSigned1 is not encoded as SGP.22 v2.7 clause 5.7.13 has it")
    sig = signature if signature is not None else sign(key, signed1)
    return tlv(0xBF38, signed1 + tlv(0x5F37, sig) + tlv(0x04, ci_id) + cert + sess.ctx)


def check_authenticate_ok(step: str, data: bytes, sw: int, sess: Session, mat: Material) -> list[str]:
    """#R_AUTHENTICATE_SMDP and its kin (SGP.23 v1.14 Annex D.3.2, pages 814 to 816; #EUICC_SIGNED1 page 663):
    authenticateResponseOk { euiccSigned1 { transactionId <S_TRANSACTION_ID>, serverAddress, serverChallenge, euiccInfo2
    (present, a valid TLV structure), ctxParams1 as sent }, euiccSignature1 verified with #PK_EUICC_ECDSA over
    euiccSigned1 as sent, euiccCertificate #CERT_EUICC_ECDSA, eumCertificate #CERT_EUM_ECDSA }, SW '9000'."""
    from pySim.esim import rsp

    if sw != 0x9000:
        return [f"{step}: SW {sw:04X}, where the step has '9000'"]
    try:
        members = split(one(one(data, 0xBF38), 0xA0))
    except ValueError as error:
        return [f"{step}: {data.hex().upper()[:120]} is not authenticateResponseOk: {error}"]
    if [t for t, _, _ in members] != [0x30, 0x5F37, 0x30, 0x30]:
        return [f"{step}: authenticateResponseOk holds {[f'{t:X}' for t, _, _ in members]}, not euiccSigned1, euiccSignature1 and two certificates"]
    (_, signed_value, signed_whole), (_, signature, _), (_, _, euicc_cert), (_, _, eum_cert) = members
    sess.euicc_signature1 = members[1][2]
    problems = []
    try:
        inner = split(signed_value)
    except ValueError as error:
        return [f"{step}: euiccSigned1 does not read: {error}"]
    tags = [t for t, _, _ in inner]
    if tags[:4] != [0x80, 0x83, 0x84, 0xBF22] or len(inner) != 5:
        problems.append(f"{step}: euiccSigned1 holds {[f'{t:X}' for t in tags]}, not transactionId, serverAddress, serverChallenge, euiccInfo2, ctxParams1")
    else:
        if inner[0][1] != sess.txid:
            problems.append(f"{step}: euiccSigned1's transactionId {inner[0][1].hex().upper()} is not <S_TRANSACTION_ID> {sess.txid.hex().upper()}")
        if inner[1][1] != sess.address.encode():
            problems.append(f"{step}: euiccSigned1's serverAddress {inner[1][1]!r} is not {sess.address}")
        if inner[2][1] != sess.server_challenge:
            problems.append(f"{step}: euiccSigned1's serverChallenge is not the server challenge sent")
        try:
            walk(inner[3][1])
            rsp.asn1.decode("EUICCInfo2", inner[3][2])
        except Exception as error:  # noqa: BLE001  (any failure to read is the finding)
            problems.append(f"{step}: euiccInfo2 is no valid TLV structure of EUICCInfo2: {type(error).__name__}")
        if inner[4][2] != sess.ctx:
            problems.append(f"{step}: euiccSigned1's ctxParams1 {inner[4][2].hex().upper()[:60]} is not the request's {sess.ctx.hex().upper()[:60]}")
    if not verifies(mat.euicc_public, signature, signed_whole):
        problems.append(f"{step}: <EUICC_SIGNATURE1> does not verify with #PK_EUICC_ECDSA ({mat.curve}) over euiccSigned1")
    if euicc_cert != mat.euicc:
        problems.append(f"{step}: euiccCertificate is not the card's #CERT_EUICC_ECDSA on {mat.curve}")
    elif not certificate_verifies(euicc_cert, mat.eum_public):
        problems.append(f"{step}: euiccCertificate is not signed by the EUM of SGP.26 on {mat.curve}")
    if eum_cert != mat.eum:
        problems.append(f"{step}: eumCertificate is not SGP.26's #CERT_EUM_ECDSA on {mat.curve}")
    elif not certificate_verifies(eum_cert, mat.ci.public_key()):
        problems.append(f"{step}: eumCertificate does not chain to SGP.26's CI on {mat.curve}")
    return problems


def check_authenticate_error(step: str, data: bytes, sw: int, txid: bytes | None, codes: tuple[int, ...]) -> list[str]:
    """#R_AUTH_SERVER_INV_* and #R_AUTH_SERVER_NO_SESSION (SGP.23 v1.14 Annex D.3.2, page 815): authenticateResponseError
    { transactionId <S_TRANSACTION_ID>, authenticateErrorCode }, SW '9000'. With txid None the transactionId is any."""
    if sw != 0x9000:
        return [f"{step}: SW {sw:04X}, where the step has '9000'"]
    if txid is not None:
        wanted = [tlv(0xBF38, tlv(0xA1, tlv(0x80, txid) + tlv(0x02, bytes([c])))) for c in codes]
        return [] if data in wanted else [f"{step}: {data.hex().upper()}, not authenticateResponseError with the transactionId sent and code {codes}"]
    try:
        members = split(one(one(data, 0xBF38), 0xA1))
    except ValueError as error:
        return [f"{step}: {data.hex().upper()} is not authenticateResponseError: {error}"]
    if [t for t, _, _ in members] != [0x80, 0x02] or not 1 <= len(members[0][1]) <= 16 or members[1][1] not in [bytes([c]) for c in codes]:
        return [f"{step}: {data.hex().upper()}, not authenticateResponseError {{ transactionId, code {codes} }}"]
    return []


def check_info1(step: str, data: bytes, sw: int, mats: dict[str, Material]) -> tuple[list[str], dict]:
    """#R_EUICC_INFO1 (SGP.23 v1.14 Annex D.3.2 page 820; SGP.33-1 v1.2 Annex D.1.2 page 183): EUICCInfo1 { svn
    <ANY_SVN>, euiccCiPKIdListForVerification, euiccCiPKIdListForSigning }, SW '9000', nothing else in it. The lists are
    held to the eUICC's initial state, SGP.33-1 v1.2 Annex G.1.1 to G.1.3 (pages 191 and 192): the card has O_E_NIST and
    O_E_BRP (tests/conformance/sgp33_v1.2_card_options.tsv), so both curves' CI keys are configured for verification and
    signing, and the highest-priority signing CI is also in the verification list."""
    from pySim.esim import rsp

    if sw != 0x9000:
        return [f"{step}: SW {sw:04X}, where the step has '9000'"], {}
    try:
        members = split(one(data, 0xBF20))
        info = rsp.asn1.decode("EUICCInfo1", data)
    except Exception as error:  # noqa: BLE001
        return [f"{step}: {data.hex().upper()[:80]} is not EUICCInfo1: {type(error).__name__}"], {}
    problems = []
    if [t for t, _, _ in members] != [0x82, 0xA9, 0xAA] or rsp.asn1.encode("EUICCInfo1", info) != data:
        problems.append(f"{step}: EUICCInfo1 holds {[f'{t:X}' for t, _, _ in members]}, not svn, the two lists and nothing more")
    if len(info.get("svn", b"")) != 3:
        problems.append(f"{step}: svn {info.get('svn', b'').hex()} is no VersionType")
    verification, signing = info.get("euiccCiPKIdListForVerification", []), info.get("euiccCiPKIdListForSigning", [])
    for curve, mat in mats.items():
        if mat.ci_id not in verification or mat.ci_id not in signing:
            problems.append(f"{step}: the {curve} CI key {mat.ci_id.hex().upper()} is not in both lists")
    if not signing or signing[0] not in verification:
        problems.append(f"{step}: the highest-priority signing CI is not in the verification list")
    return problems, info


def get_info1(ipad, step: str, mats) -> tuple[list[str], dict]:
    from pySim.esim import rsp

    data, sw = ipad.store_data(rsp.asn1.encode("GetEuiccInfo1Request", {}))
    return check_info1(step, data, sw, mats)


def get_challenge(ipad, step: str) -> tuple[list[str], bytes]:
    """#GET_EUICC_CHALLENGE (page 801) answered #R_CHALLENGE (page 818): GetEuiccChallengeResponse { euiccChallenge,
    16 octets }, SW '9000', exactly."""
    data, sw = ipad.store_data(bytes.fromhex("BF2E00"))
    if sw != 0x9000:
        return [f"{step}: SW {sw:04X}, where the step has '9000'"], b""
    try:
        challenge = one(one(data, 0xBF2E), 0x80)
    except ValueError as error:
        return [f"{step}: {data.hex().upper()} is not GetEuiccChallengeResponse: {error}"], b""
    if len(challenge) != 16:
        return [f"{step}: euiccChallenge of {len(challenge)} octets, not 16"], b""
    return [], challenge


def lists_share(info: dict, mat: Material) -> list[str]:
    """"Verify if they contain at least one same GSMA CI Key ID based on <curve>": the curve's CI in both lists."""
    if mat.ci_id in info.get("euiccCiPKIdListForVerification", []) and mat.ci_id in info.get("euiccCiPKIdListForSigning", []):
        return []
    return [f"step 1: the lists hold no same CI key based on {mat.curve}"]


def highest(info: dict, mats) -> Material | None:
    """The CI key in highest priority from <EUICC_CI_PK_ID_LIST_FOR_SIGNING> (its first entry), as its SGP.26 material."""
    signing = info.get("euiccCiPKIdListForSigning", [])
    curve = curve_of(signing[0], mats) if signing else None
    return mats[curve] if curve else None


def opening(ipad) -> list[str]:
    return ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()


def authenticate(ipad, sess: Session, mat: Material, *, server: str = "dp", ctx: str = "CTX_PARAMS1", step: str = "step 4") -> list[str]:
    """MTD_STORE_DATA_SCRIPT(#AUTHENTICATE_SMDP / #AUTH_SMDP_* / #AUTHENTICATE_SMDS / #AUTH_SMDS_IMEI), nominal, held to
    its #R_ answer. The session's challenge must be set."""
    cert, key, address = (mat.dp_auth, mat.dp_auth_key, TEST_DP_ADDRESS1) if server == "dp" else (mat.ds_auth, mat.ds_auth_key, TEST_ROOT_DS_ADDRESS)
    request = authenticate_request(sess, euicc_challenge=sess.euicc_challenge, address=address, cert=cert, key=key, ci_id=mat.ci_id, ctx=ctx)
    sess.mat = mat
    data, sw = ipad.store_data_script(request)
    return check_authenticate_ok(step, data, sw, sess, mat)


def nominal_authentication(ipad, mats, curve: str, server: str, ctx: str) -> list[str]:
    """Steps 1 to 4 of every nominal AuthenticateServer sequence (SGP.23 v1.14 4.2.18.2.1, .2, .4 and .5)."""
    mat = mats[curve]
    problems = opening(ipad)
    found, info = get_info1(ipad, "step 1", mats)
    problems += found + (lists_share(info, mat) if info else [])
    found, challenge = get_challenge(ipad, "step 2")
    problems += found
    if not challenge:
        return problems
    sess = Session()
    sess.euicc_challenge = challenge
    return problems + authenticate(ipad, sess, mat, server=server, ctx=ctx)


def open_session(ipad, mats, mat: Material | None, label: str) -> tuple[list[str], Session | None]:
    """The common mutual authentication with the S_SM-DP+ the initial conditions name (SGP.23 v1.14 4.2.19.2.1, page
    191): IC1, IC2, #GET_EUICC_INFO1, #GET_EUICC_CHALLENGE, #AUTHENTICATE_SMDP with the same CI for signing and
    verification; mat None takes the highest-priority CI. Each answer is held to its #R_."""
    problems = opening(ipad)
    found, info = get_info1(ipad, f"{label} GetEUICCInfo1", mats)
    problems += found
    if mat is None:
        mat = highest(info, mats) if info else None
        if mat is None:
            return problems + [f"{label}: the highest-priority signing CI is no SGP.26 CI"], None
    found, challenge = get_challenge(ipad, f"{label} GetEUICCChallenge")
    problems += found
    if not challenge:
        return problems, None
    sess = Session()
    sess.euicc_challenge = challenge
    found = authenticate(ipad, sess, mat, step=f"{label} AuthenticateServer")
    return problems + found, (sess if not found else None)


# --- PrepareDownload, the BPP, CancelSession -------------------------------------------------------------------------

def prepare_download_request(sess: Session) -> tuple[bytes, bytes]:
    """#PREP_DOWNLOAD_NO_CC (SGP.23 v1.14 Annex D.3.1 page 808): smdpSigned2 { <S_TRANSACTION_ID>, ccRequiredFlag FALSE },
    smdpSignature2, smdpCertificate #CERT_S_SM_DPpb_ECDSA. <S_SM_DP+_SIGNATURE2> (Annex B page 687, whose list names
    smdpSignature2 where SGP.22 v2.7 clause 5.7.5 page 201 has smdpSigned2) is made as SGP.22 has it: over the data
    objects smdpSigned2 and euiccSignature1, concatenated. Returns the request and smdpSignature2."""
    from pySim.esim import rsp

    signed2 = rsp.asn1.encode("SmdpSigned2", {"transactionId": sess.txid, "ccRequiredFlag": False})
    if signed2 != tlv(0x30, tlv(0x80, sess.txid) + tlv(0x01, b"\x00")):
        raise RuntimeError("smdpSigned2 is not encoded as SGP.22 v2.7 clause 5.7.5 has it")
    signature2 = sign(sess.mat.dp_pb_key, signed2 + sess.euicc_signature1)
    return tlv(0xBF21, signed2 + tlv(0x5F37, signature2) + sess.mat.dp_pb), signature2


def prepare_download(ipad, sess: Session, step: str) -> tuple[list[str], bytes]:
    """MTD_STORE_DATA_SCRIPT(#PREP_DOWNLOAD_NO_CC) held to #R_PREP_DOWNLOAD_NO_CC (page 831): downloadResponseOk {
    euiccSigned2 { <S_TRANSACTION_ID>, euiccOtpk }, <EUICC_SIGNATURE2> } with the signature (Annex B page 683) verified
    over euiccSigned2 and smdpSignature2, and euiccOtpk a point of the curve of #CERT_S_SM_DPpb_ECDSA (SGP.22 v2.7
    clause 5.7.5 page 201). Returns the problems and <OTPK_EUICC_ECKA>."""
    from cryptography.hazmat.primitives.asymmetric import ec

    request, signature2 = prepare_download_request(sess)
    data, sw = ipad.store_data_script(request)
    if sw != 0x9000:
        return [f"{step}: SW {sw:04X}, where the step has '9000'"], b""
    try:
        members = split(one(one(data, 0xBF21), 0xA0))
        if [t for t, _, _ in members] != [0x30, 0x5F37]:
            raise ValueError(f"members {[f'{t:X}' for t, _, _ in members]}")
        inner = split(members[0][1])
        if [t for t, _, _ in inner] != [0x80, 0x5F49]:
            raise ValueError(f"euiccSigned2 holds {[f'{t:X}' for t, _, _ in inner]}")
    except ValueError as error:
        return [f"{step}: {data.hex().upper()[:80]} is not downloadResponseOk: {error}"], b""
    problems = []
    if inner[0][1] != sess.txid:
        problems.append(f"{step}: euiccSigned2's transactionId is not <S_TRANSACTION_ID>")
    otpk = inner[1][1]
    curve = ec.SECP256R1() if sess.mat.curve == "NIST" else ec.BrainpoolP256R1()
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(curve, otpk)
    except ValueError:
        problems.append(f"{step}: euiccOtpk {otpk.hex().upper()[:20]}... is no point of {sess.mat.curve}")
        otpk = b""
    if not verifies(sess.mat.euicc_public, members[1][1], members[0][2] + tlv(0x5F37, signature2)):
        problems.append(f"{step}: <EUICC_SIGNATURE2> does not verify with #PK_EUICC_ECDSA over euiccSigned2 and smdpSignature2")
    return problems, otpk


def metadata_op_prof1() -> bytes:
    """#METADATA_OP_PROF1 (SGP.23 v1.14 Annex D.1.1 page 733), the icon #ICON_OP_PROF1 (profile_O1.png of Annex H)."""
    from pySim.esim import rsp

    icons = os.environ.get("URDOS_SGP23_ICONS")
    path = pathlib.Path(icons) / "profile_O1.png" if icons else None
    if path is not None and path.exists():
        icon = path.read_bytes()
    else:
        icon = bytes.fromhex("89504E470D0A1A0A")
        if not any(note.startswith("#ICON_OP_PROF1") for note in NOTES):
            NOTES.append("#ICON_OP_PROF1 not found ($URDOS_SGP23_ICONS): a stand-in PNG signature in #METADATA_OP_PROF1, which no sequence here sends")
    return rsp.asn1.encode("StoreMetadataRequest", {
        "iccid": ICCID_OP_PROF1, "serviceProviderName": SP_NAME1, "profileName": NAME_OP_PROF1, "iconType": 1, "icon": icon,
        "profileClass": 2, "notificationConfigurationInfo": [{"profileManagementOperation": (b"\xF0", 4), "notificationAddress": TEST_DP_ADDRESS1}],
        "profileOwner": {"mccMnc": MCC_MNC1}})


# #UPP_OP_PROF1 (SGP.23 v1.14 Annex A.1 page 672: PROFILE_OPERATIONAL1 of Annex E) is not in the library; its segments
# (BPP_SEG_A3) never reach the card in these cases, so a stand-in fills sequenceOf86.
UPP_STAND_IN = tlv(0xA0, tlv(0x30, tlv(0x80, b"\x02") + tlv(0x81, b"\x03")))


def generate_bpp(sess: Session, otpk_euicc: bytes, eid: bytes) -> tuple[bytes, bytes]:
    """MTD_GENERATE_BPP(#S_INIT_SC_PROF1, #CONF_ISDP_PROF1, #METADATA_OP_PROF1, NO_PARAM, #UPP_OP_PROF1) (SGP.23 v1.14
    Annex C page 698), split: returns <BPP_SEG_INIT> and <BPP_SEG_A0> (Annex B page 682). <OTPK_S_SM_DP+_ECKA> and
    <OT_SK_S_SM_DP+_ECKA> are made here; the session keys come from the shared secret with <OTPK_EUICC_ECKA> and the
    SharedInfo #KEY_TYPE, #KEY_LENGTH, <L> #HOST_ID, <L> #EID1 (pySim's BSP, the server side's code); #S_INIT_SC_PROF1
    (page 746) is signed with #SK_S_SM_DPpb_ECDSA over remoteOpId, transactionId, controlRefTemplate, smdpOtpk and
    euiccOtpk (<S_SM_DP+_SIGN>, Annex B page 687). #EID1 is the card's EID (an IUT setting)."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from pySim.esim import rsp
    from pySim.esim.bsp import BspInstance

    curve = ec.SECP256R1() if sess.mat.curve == "NIST" else ec.BrainpoolP256R1()
    ot_sk = ec.derive_private_key(int.from_bytes(rand(31), "big") + 1, curve)
    otpk_dp = ot_sk.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    shs = ot_sk.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, otpk_euicc))
    bsp = BspInstance.from_kdf(shs, KEY_TYPE, KEY_LENGTH, HOST_ID, eid)
    signed = tlv(0x82, bytes([REMOTE_OP_ID_INSTALL])) + tlv(0x80, sess.txid) \
        + tlv(0xA6, tlv(0x80, bytes([KEY_TYPE])) + tlv(0x81, bytes([KEY_LENGTH])) + tlv(0x84, HOST_ID)) + tlv(0x5F49, otpk_dp)
    init = tlv(0xBF23, signed + tlv(0x5F37, sign(sess.mat.dp_pb_key, signed + tlv(0x5F49, otpk_euicc))))
    if rsp.asn1.decode("InitialiseSecureChannelRequest", init)["transactionId"] != sess.txid:
        raise RuntimeError("#S_INIT_SC_PROF1 does not read as InitialiseSecureChannelRequest")
    conf = rsp.asn1.encode("ConfigureISDPRequest", {"dpProprietaryData": {"dpOid": S_SM_DP_OID}})
    seq87 = bsp.encrypt_and_mac(0x87, conf)
    seq88 = bsp.mac_only(0x88, metadata_op_prof1())
    seq86 = bsp.encrypt_and_mac(0x86, UPP_STAND_IN)
    a0 = tlv(0xA0, b"".join(seq87))
    body = init + a0 + tlv(0xA1, b"".join(seq88)) + tlv(0xA3, b"".join(seq86))
    whole = tlv(0xBF36, body)
    seg_init = whole[:len(whole) - len(body)] + init
    seg_a0 = a0[:len(a0) - len(seq87[0]) - sum(len(s) for s in seq87[1:])] + seq87[0]
    return seg_init, seg_a0


def cancel_session(ipad, sess_txid: bytes, reason: int, step: str, sess: Session | None = None) -> list[str]:
    """MTD_STORE_DATA(#CANCEL_SESSION_*) (SGP.23 v1.14 Annex D.3.1 page 800) held to #R_CANCEL_SESSION_* (pages 816 to
    818): cancelSessionResponseOk { euiccCancelSessionSigned { <S_TRANSACTION_ID>, smdpOid #S_SM_DP+_OID, reason },
    <EUICC_CS_SIGNATURE> } with the signature verified with #PK_EUICC_ECDSA over euiccCancelSessionSigned (Annex B page
    683; SGP.22 v2.7 clause 5.7.14 page 216), SW '9000'. With sess None the answer is #R_CANCEL_SESSION_INV_TRANS_ID
    (page 816): cancelSessionResponseError invalidTransactionId."""
    from pySim.esim import rsp

    request = rsp.asn1.encode("CancelSessionRequest", {"transactionId": sess_txid, "reason": reason})
    if request != tlv(0xBF41, tlv(0x80, sess_txid) + tlv(0x81, bytes([reason]))):
        raise RuntimeError("CancelSessionRequest is not encoded as SGP.22 v2.7 clause 5.7.14 has it")
    data, sw = ipad.store_data(request)
    if sw != 0x9000:
        return [f"{step}: SW {sw:04X}, where the step has '9000'"]
    if sess is None:
        wanted = tlv(0xBF41, tlv(0x81, bytes([INVALID_TRANSACTION_ID])))
        return [] if data == wanted else [f"{step}: {data.hex().upper()}, not cancelSessionResponseError invalidTransactionId {wanted.hex().upper()}"]
    signed = rsp.asn1.encode("EuiccCancelSessionSigned", {"transactionId": sess.txid, "smdpOid": S_SM_DP_OID, "reason": reason})
    try:
        members = split(one(one(data, 0xBF41), 0xA0))
    except ValueError as error:
        return [f"{step}: {data.hex().upper()[:80]} is not cancelSessionResponseOk: {error}"]
    if [t for t, _, _ in members] != [0x30, 0x5F37]:
        return [f"{step}: cancelSessionResponseOk holds {[f'{t:X}' for t, _, _ in members]}"]
    problems = []
    if members[0][2] != signed:
        problems.append(f"{step}: euiccCancelSessionSigned {members[0][2].hex().upper()} is not {{ <S_TRANSACTION_ID>, {S_SM_DP_OID}, {reason} }} {signed.hex().upper()}")
    if not verifies(sess.mat.euicc_public, members[1][1], members[0][2]):
        problems.append(f"{step}: <EUICC_CS_SIGNATURE> does not verify with #PK_EUICC_ECDSA over euiccCancelSessionSigned")
    return problems


def verify_session_is_cancelled(ipad, sess: Session, label: str) -> list[str]:
    """PROC_VERIFY_SESSION_IS_CANCELLED (SGP.23 v1.14 Annex C page 721): #PREP_DOWNLOAD_NO_CC answered
    #R_PREP_DOWN_NO_SESSION (downloadResponseError noSessionContext, page 831) and #AUTHENTICATE_SMDP answered
    #R_AUTH_SERVER_NO_SESSION (page 815), SW '9000' each, the transactionId of the answers any. Both requests carry the
    cancelled session's <S_TRANSACTION_ID> (the procedure verifies "the RSP session identified by the TransactionID
    <S_TRANSACTION_ID>"), #AUTHENTICATE_SMDP also its <EUICC_CHALLENGE> and <S_SMDP_CHALLENGE>."""
    request, _ = prepare_download_request(sess)
    data, sw = ipad.store_data_script(request)
    problems = []
    try:
        members = split(one(one(data, 0xBF21), 0xA1)) if sw == 0x9000 else None
        if members is None:
            problems.append(f"{label} PROC_VERIFY_SESSION_IS_CANCELLED step 1: SW {sw:04X}, where the step has '9000'")
        elif [t for t, _, _ in members] != [0x80, 0x02] or members[1][1] != bytes([DOWNLOAD_NO_SESSION_CONTEXT]):
            problems.append(f"{label} PROC_VERIFY_SESSION_IS_CANCELLED step 1: {data.hex().upper()}, not downloadResponseError noSessionContext")
    except ValueError as error:
        problems.append(f"{label} PROC_VERIFY_SESSION_IS_CANCELLED step 1: {data.hex().upper()[:80]} is not downloadResponseError: {error}")
    mat = sess.mat
    request = authenticate_request(Session(), euicc_challenge=sess.euicc_challenge, address=TEST_DP_ADDRESS1, cert=mat.dp_auth,
                                   key=mat.dp_auth_key, ci_id=mat.ci_id, ctx="CTX_PARAMS1", again=sess)
    data, sw = ipad.store_data_script(request)
    problems += check_authenticate_error(f"{label} PROC_VERIFY_SESSION_IS_CANCELLED step 2", data, sw, None, (NO_SESSION_CONTEXT,))
    return problems


# --- the cases ---------------------------------------------------------------------------------------------------------

def case_4_2_12_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.GetEUICCChallenge (SGP.33-1 v1.2 4.2.12.2.1, page 40): sequence #01 of SGP.23 v1.14 4.2.12.2.1
    (page 111): IC1, IC2; two #GET_EUICC_CHALLENGE (page 801), each answered #R_CHALLENGE (page 818) and '9000', the
    second <EUICC_CHALLENGE> (Annex B page 683: 16 octets) different from the first. (SGP.23 v1.16 moved the second
    step into GetEUICCInfo1 #02.)"""
    problems = opening(ipad)
    found, first = get_challenge(ipad, "step 1")
    problems += found
    found, second = get_challenge(ipad, "step 2")
    problems += found
    if first and second and first == second:
        problems.append("step 2: <EUICC_CHALLENGE> is the one of step 1")
    return {"#01": problems}


def case_4_2_13_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.GetEUICCInfo1 (SGP.33-1 v1.2 4.2.13.2.1, page 40): sequences #01, #02 and #03 of SGP.23 v1.14
    4.2.13.2.1 (pages 112 and 113). SGP.33-1's #03, "GetEUICCInfo1 call after AuthenticateServer", points at SGP.23's #01;
    the sequence its title names, SGP.23's #03, is run. Definitions: #GET_EUICC_INFO1, #GET_EUICC_CHALLENGE (page 801),
    #AUTHENTICATE_SMDP (pages 799 and 800), #R_EUICC_INFO1 (page 820; SGP.33-1 v1.2 page 183), #R_CHALLENGE (page 818),
    #R_AUTHENTICATE_SMDP (page 816), #EUICC_SIGNED1 and #CTX_PARAMS1 (pages 660 and 663), #TEST_DP_ADDRESS1 (page 672)."""
    mats = materials(identity)
    out = {}
    problems = opening(ipad)
    problems += get_info1(ipad, "step 1", mats)[0]
    out["#01"] = problems
    problems = opening(ipad)
    problems += get_challenge(ipad, "step 1")[0]
    problems += get_info1(ipad, "step 2", mats)[0]
    out["#02"] = problems
    problems = opening(ipad)
    found, info = get_info1(ipad, "step 1", mats)
    problems += found
    signing, verification = info.get("euiccCiPKIdListForSigning", []), info.get("euiccCiPKIdListForVerification", [])
    if not set(signing) & set(verification):
        problems.append("step 1: the two lists share no CI key")
    found, challenge = get_challenge(ipad, "step 2")
    problems += found
    mat = highest(info, mats) if info else None
    if mat is None:
        problems.append("step 3: the highest-priority signing CI is no SGP.26 CI")
    elif challenge:
        sess = Session()
        sess.euicc_challenge = challenge
        problems += authenticate(ipad, sess, mat)
        problems += get_info1(ipad, "step 5", mats)[0]
    out["#03"] = problems
    return out


def case_4_2_13_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.GetEUICCInfo2_RSP_Integrated_eUICC (SGP.33-1 v1.2 4.2.13.2.2, page 40: "This test case is FFS"):
    sequence #01 of SGP.23 v1.14 4.2.13.2.6 (page 116), the one case of that name: #GET_EUICC_INFO2 (page 801) answered
    #R_EUICC_INFO2 (page 820), '9000', with treProperties isIntegrated '1' and isDiscrete '0' and treProductReference
    present and not empty. What any card owes is checked (the SW, EUICCInfo2 read whole); the TRE expectations belong to
    an integrated eUICC (option O_E_INTEGRATED, which this card answers N): where the card claims no integrated TRE they
    are reported not applicable."""
    from pySim.esim import rsp

    problems = opening(ipad)
    data, sw = ipad.store_data(bytes.fromhex("BF2200"))
    if sw != 0x9000:
        return {"#01": problems + [f"step 1: SW {sw:04X}, where the step has '9000'"]}
    try:
        walk(one(data, 0xBF22))
        info2 = rsp.asn1.decode("EUICCInfo2", data)
    except Exception as error:  # noqa: BLE001
        return {"#01": problems + [f"step 1: {data.hex().upper()[:80]} is not EUICCInfo2: {type(error).__name__}"]}
    tre = info2.get("treProperties")
    bits = int.from_bytes(tre[0], "big") >> (len(tre[0]) * 8 - tre[1]) if tre else 0
    width = tre[1] if tre else 0

    def bit(n: int) -> int:
        return (bits >> (width - 1 - n)) & 1 if n < width else 0

    if tre is None or not bit(1):
        state = "absent" if tre is None else f"isIntegrated '0' (isDiscrete '{bit(0)}')"
        return {"#01": problems + [f"{NA}step 1: treProperties {state}: the card is no integrated eUICC (O_E_INTEGRATED N), "
                                   "so isIntegrated '1', isDiscrete '0' and treProductReference are not owed"]}
    if bit(0):
        problems.append("step 1: treProperties has isDiscrete '1' beside isIntegrated '1'")
    if not info2.get("treProductReference"):
        problems.append("step 1: treProductReference absent or empty")
    return {"#01": problems}


def _authenticate_nominal(identity: pathlib.Path, ipad, curve: str, server: str, sequences: dict[str, str]) -> dict[str, list[str]]:
    mats = materials(identity)
    return {name: nominal_authentication(ipad, mats, curve, server, ctx) for name, ctx in sequences.items()}


SMDP_SEQUENCES = {"#01": "CTX_PARAMS1", "#02": "CTX_PARAMS1_MATCH_ID", "#03": "CTX_PARAMS1_IMEI"}
SMDS_SEQUENCES = {"#01": "CTX_PARAMS1_EVENT_ID", "#02": "CTX_PARAMS1_EVENT_ID_IMEI"}


def case_4_2_18_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.AuthenticateServer_SM-DP+_NIST (SGP.33-1 v1.2 4.2.18.2.1, page 54): sequences #01 (without
    MatchingID), #02 (with MatchingID) and #03 (with IMEI) of SGP.23 v1.14 4.2.18.2.1 (pages 170 to 173), on NIST P-256:
    step 1 #GET_EUICC_INFO1 with the NIST CI in both lists; step 2 #GET_EUICC_CHALLENGE; step 4 #AUTHENTICATE_SMDP /
    #AUTH_SMDP_MATCH_ID / #AUTH_SMDP_IMEI (pages 797 to 800) answered #R_AUTHENTICATE_SMDP / #R_AUTH_SMDP_MATCH_ID /
    #R_AUTH_SMDP_IMEI (pages 814 to 816), <EUICC_SIGNATURE1> verified with #PK_EUICC_ECDSA, transactionId and
    serverChallenge as sent. #CTX_PARAMS1, _MATCH_ID, _IMEI (pages 660, 661), #S_DEVICE_INFO and _IMEI (pages 667,
    668), #MATCHING_ID_1 (665), #S_TAC and #S_IMEI (671), #RSP_SVN_H the card's RSP version 2.7.0 (an IUT setting,
    page 667), #CERT_S_SM_DPauth_ECDSA (page 678)."""
    return _authenticate_nominal(identity, ipad, "NIST", "dp", SMDP_SEQUENCES)


def case_4_2_18_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.AuthenticateServer_SM-DP+_BRP (SGP.33-1 v1.2 4.2.18.2.2, pages 54 and 55): sequences #01, #02, #03
    of SGP.23 v1.14 4.2.18.2.2 (pages 173 to 177), as 4.2.18.2.1 on brainpoolP256r1; the same definitions."""
    return _authenticate_nominal(identity, ipad, "BRP", "dp", SMDP_SEQUENCES)


def case_4_2_18_2_5(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.AuthenticateServer_SM-DS_BRP (SGP.33-1 v1.2 4.2.18.2.5, page 56): sequences #01 (with EventID) and
    #02 (with IMEI and EventID) of SGP.23 v1.14 4.2.18.2.5 (pages 182 to 184) on brainpoolP256r1: #AUTHENTICATE_SMDS
    (page 800) / #AUTH_SMDS_IMEI (page 798) answered #R_AUTHENTICATE_SMDS / #R_AUTH_SMDS_IMEI (page 816);
    #CTX_PARAMS1_EVENT_ID and _EVENT_ID_IMEI (page 661), #EVENT_ID_1 (663), #TEST_ROOT_DS_ADDRESS (672),
    #CERT_S_SM_DSauth_ECDSA (679), <S_SMDS_SIGNATURE1> (688)."""
    return _authenticate_nominal(identity, ipad, "BRP", "ds", SMDS_SEQUENCES)


def case_4_2_18_2_6(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.AuthenticateServer_SM-DS_NIST (SGP.33-1 v1.2 4.2.18.2.6, page 56): sequences #01 and #02 of SGP.23
    v1.14 4.2.18.2.6 (pages 184 to 187) on NIST P-256; the definitions of 4.2.18.2.5."""
    return _authenticate_nominal(identity, ipad, "NIST", "ds", SMDS_SEQUENCES)


def _error_sequences(ipad, identity: pathlib.Path, server: str) -> dict[str, list[str]]:
    """The error cases of AuthenticateServer with the S_SM-DP+ (server "dp") or the S_SM-DS ("ds"): each sequence takes
    the CI in highest priority of the signing list, and its request carries one fault."""
    mats = materials(identity)
    dp = server == "dp"
    address = TEST_DP_ADDRESS1 if dp else TEST_ROOT_DS_ADDRESS
    ctx = "CTX_PARAMS1" if dp else "CTX_PARAMS1_EVENT_ID"
    out = {}

    def preamble(with_challenge: bool = True):
        problems = opening(ipad)
        found, info = get_info1(ipad, "step 1", mats)
        problems += found
        mat = highest(info, mats) if info else None
        if mat is None:
            return problems + ["step 3: the highest-priority signing CI is no SGP.26 CI"], None, None, info
        if not with_challenge:
            return problems, mat, None, info
        found, challenge = get_challenge(ipad, "step 2")
        return problems + found, mat, (challenge or None), info

    def run(name: str, make, codes: tuple[int, ...], with_challenge: bool = True, any_txid: bool = False) -> None:
        problems, mat, challenge, info = preamble(with_challenge)
        if mat is None or (with_challenge and challenge is None):
            out[name] = problems
            return
        sess = Session()
        request = make(sess, mat, challenge, info)
        data, sw = ipad.store_data_script(request)
        out[name] = problems + check_authenticate_error("step 4" if with_challenge else "step 3", data, sw, None if any_txid else sess.txid, codes)

    def cert(mat):
        return mat.dp_auth if dp else mat.ds_auth

    def key(mat):
        return mat.dp_auth_key if dp else mat.ds_auth_key

    # #01: #CERT_S_SM_DPauth_INV_SIGN / #CERT_S_SM_DSauth_INV_SIGN -> #R_AUTH_SERVER_INV_CERT.
    run("#01", lambda s, m, c, i: authenticate_request(s, euicc_challenge=c, address=address, ci_id=m.ci_id, ctx=ctx, key=key(m),
                                                       cert=invalid_signature_certificate(cert(m), m.ci.public_key())), (INVALID_CERTIFICATE,))
    # #02: <S_SMDP_SIGNATURE1> / <S_SMDS_SIGNATURE1> not made with the key, of a valid one's length -> #R_AUTH_SERVER_INV_SIGN.
    run("#02", lambda s, m, c, i: authenticate_request(s, euicc_challenge=c, address=address, ci_id=m.ci_id, ctx=ctx, key=key(m),
                                                       cert=cert(m), signature=rand(64)), (INVALID_SIGNATURE,))
    # #03: #CERT_S_SM_DPauth_INV_CURVE / #CERT_S_SM_DSauth_INV_CURVE with <RANDOM_SM_DP+_SIGN> / <RANDOM_SM_DS_SIGN> ->
    # #R_AUTH_SERVER_INV_CURV.
    run("#03", lambda s, m, c, i: authenticate_request(s, euicc_challenge=c, address=address, ci_id=m.ci_id, ctx=ctx, key=key(m),
                                                       cert=other_curve_certificate(cert(m), m), signature=rand(64)), (UNSUPPORTED_CURVE,))

    # #04: #S_EUICC_CHALLENGE, signed -> #R_AUTH_SERVER_INV_CHALLENGE.
    def mismatch(s, m, c, i):
        if c == S_EUICC_CHALLENGE:
            raise RuntimeError("the card's challenge is #S_EUICC_CHALLENGE: the sequence cannot make a mismatch")
        return authenticate_request(s, euicc_challenge=S_EUICC_CHALLENGE, address=address, ci_id=m.ci_id, ctx=ctx, key=key(m), cert=cert(m))
    run("#04", mismatch, (EUICC_CHALLENGE_MISMATCH,))

    # #05: euiccCiPKIdToBeUsed a random identifier not in the signing list (#CI_PKI_RANDOM's length, 20 octets), the
    # certificate of the CI in highest priority of the verification list -> #R_AUTH_SERVER_INV_CI.
    def unknown_ci(s, m, c, i):
        verification = i.get("euiccCiPKIdListForVerification", [])
        vm = mats.get(curve_of(verification[0], mats)) if verification else None
        vm = vm or m
        ci_id = rand(20)
        while ci_id in i.get("euiccCiPKIdListForSigning", []):
            ci_id = rand(20)
        return authenticate_request(s, euicc_challenge=c, address=address, ci_id=ci_id, ctx=ctx, key=key(vm), cert=cert(vm))
    run("#05", unknown_ci, (CI_PK_UNKNOWN,))
    if dp:
        # #06: #CERT_S_SM_DPpb_ECDSA in place of the auth certificate, serverSigned1 signed with its key ->
        # #R_AUTH_SERVER_INV_OID or #R_AUTH_SERVER_INV_CERT.
        run("#06", lambda s, m, c, i: authenticate_request(s, euicc_challenge=c, address=address, ci_id=m.ci_id, ctx=ctx,
                                                           key=m.dp_pb_key, cert=m.dp_pb), (INVALID_OID, INVALID_CERTIFICATE))
    # The last: no RSP session (IC1's reset has ended any): #GET_EUICC_INFO1, then #AUTH_SMDP_INV_CHALLENGE /
    # #AUTH_SMDS_INV_CHALLENGE -> #R_AUTH_SERVER_NO_SESSION, the transactionId any.
    run("#07" if dp else "#06", lambda s, m, c, i: authenticate_request(s, euicc_challenge=S_EUICC_CHALLENGE, address=address, ci_id=m.ci_id,
                                                                         ctx=ctx, key=key(m), cert=cert(m)),
        (NO_SESSION_CONTEXT,), with_challenge=False, any_txid=True)
    return out


def case_4_2_18_2_4(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.AuthenticateServer_SM-DP+_ErrorCases (SGP.33-1 v1.2 4.2.18.2.4, pages 55 and 56): sequences #01 to
    #07 of SGP.23 v1.14 4.2.18.2.4 (pages 177 to 182), each with the CI in highest priority of the signing list:
    #01 #AUTH_SMDP_INV_CERT (#CERT_S_SM_DPauth_INV_SIGN, page 678) -> #R_AUTH_SERVER_INV_CERT; #02 #AUTHENTICATE_SMDP with
    a signature not made with the key -> #R_AUTH_SERVER_INV_SIGN; #03 #AUTH_SMDP_INV_CURV (#CERT_S_SM_DPauth_INV_CURVE,
    <RANDOM_SM_DP+_SIGN> page 687) -> #R_AUTH_SERVER_INV_CURV; #04 #AUTH_SMDP_INV_CHALLENGE (#S_EUICC_CHALLENGE page
    668) -> #R_AUTH_SERVER_INV_CHALLENGE; #05 unknown euiccCiPKIdToBeUsed -> #R_AUTH_SERVER_INV_CI; #06 #AUTH_SMDP_INV_OID
    (#CERT_S_SM_DPpb_ECDSA) -> #R_AUTH_SERVER_INV_OID or #R_AUTH_SERVER_INV_CERT; #07 no RSP session ->
    #R_AUTH_SERVER_NO_SESSION. Requests pages 797 to 800, answers page 815; the transactionId echoed (Annex B page 689)."""
    return _error_sequences(ipad, identity, "dp")


def case_4_2_18_2_8(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.AuthenticateServer_SM-DS_ErrorCases (SGP.33-1 v1.2 4.2.18.2.8, page 57): sequences #01 to #06 of
    SGP.23 v1.14 4.2.18.2.8 (pages 187 to 191), as 4.2.18.2.4 with the S_SM-DS: #AUTH_SMDS_INV_CERT (#CERT_S_SM_DSauth_
    INV_SIGN page 679), #AUTHENTICATE_SMDS with an invalid signature, #AUTH_SMDS_INV_CURV (#CERT_S_SM_DSauth_INV_CURVE page
    678, <RANDOM_SM_DS_SIGN>), #AUTH_SMDS_INV_CHALLENGE, unknown CI, no RSP session (requests pages 798 to 800, answers
    page 815)."""
    return _error_sequences(ipad, identity, "ds")


def _cancel_sequences(ipad, identity: pathlib.Path, curve: str) -> dict[str, list[str]]:
    """Sequences #04 to #08 of SGP.23 v1.14 4.2.19.2.1 on one curve; SGP.33-1 v1.2 voids #01 to #03."""
    mats = materials(identity)
    mat = mats[curve]
    eid = (identity / "eid").read_bytes()
    out = {}

    def simple(name: str, reason: int) -> None:
        problems, sess = open_session(ipad, mats, mat, "initial condition")
        if sess is not None:
            problems += cancel_session(ipad, sess.txid, reason, "step 1", sess)
            problems += verify_session_is_cancelled(ipad, sess, "step 2")
        out[name] = problems

    def after_prepare(name: str, reason: int, init_first: bool) -> None:
        problems, sess = open_session(ipad, mats, mat, "initial condition")
        if sess is None:
            out[name] = problems
            return
        found, otpk = prepare_download(ipad, sess, "initial condition #PREP_DOWNLOAD_NO_CC")
        problems += found
        if not otpk:
            out[name] = problems
            return
        seg_init, seg_a0 = generate_bpp(sess, otpk, eid)
        if init_first:
            # IC1 to IC4: the BPP made and <BPP_SEG_INIT> sent, '9000' and no data for each STORE DATA.
            data, sw = ipad.store_data_script(seg_init)
            if sw != 0x9000 or data:
                problems.append(f"IC4: <BPP_SEG_INIT> answered {sw:04X} with {len(data)} octets, where the step has '9000' and no data")
            problems += cancel_session(ipad, sess.txid, reason, "step 1", sess)
            data, sw = ipad.store_data_script(seg_a0)
            if sw not in (0x6985, 0x6A88):
                problems.append(f"step 2: <BPP_SEG_A0> answered {sw:04X}, where the step has '6985' or '6A88'")
            problems += verify_session_is_cancelled(ipad, sess, "step 3")
        else:
            problems += cancel_session(ipad, sess.txid, reason, "step 1", sess)
            data, sw = ipad.store_data_script(seg_init)
            if sw not in (0x6985, 0x6A88):
                problems.append(f"step 5: <BPP_SEG_INIT> answered {sw:04X}, where the step has '6985' or '6A88'")
            problems += verify_session_is_cancelled(ipad, sess, "step 6")
        out[name] = problems

    simple("#04", PPR_NOT_ALLOWED)
    after_prepare("#05", METADATA_MISMATCH, False)
    after_prepare("#06", LOAD_BPP_EXECUTION_ERROR, False)
    after_prepare("#07", LOAD_BPP_EXECUTION_ERROR, True)
    simple("#08", UNDEFINED_REASON)
    return out


def case_4_2_19_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.CancelSessionNIST (SGP.33-1 v1.2 4.2.19.2.1, pages 58 and 59; #01 to #03 VOID): sequences #04 (PPR
    not allowed), #05 (Metadata Mismatch), #06 (BPP Parsing Error: SGP.33-1 points at #05, the sequence its title names,
    SGP.23's #06, is run), #07 (Load BPP Execution Error) and #08 (Undefined Reason) of SGP.23 v1.14 4.2.19.2.1 (pages 191
    to 196), on NIST P-256 after the initial conditions: #GET_EUICC_INFO1, #GET_EUICC_CHALLENGE, #AUTHENTICATE_SMDP, and
    for #05 to #07 #PREP_DOWNLOAD_NO_CC (page 808) answered #R_PREP_DOWNLOAD_NO_CC (page 831). #CANCEL_SESSION_PPR,
    _METADATA, _LOAD_BPP, _UNDEF (page 800) answered #R_CANCEL_SESSION_* (pages 816 to 818) with <EUICC_CS_SIGNATURE>
    verified and #S_SM_DP+_OID (page 671); MTD_GENERATE_BPP (Annex C page 698) with #S_INIT_SC_PROF1 (746),
    #CONF_ISDP_PROF1 (729), #METADATA_OP_PROF1 (733), #UPP_OP_PROF1 (672, a stand-in: never sent), split into
    <BPP_SEG_INIT> and <BPP_SEG_A0> (Annex B page 682), sent with MTD_STORE_DATA_SCRIPT (703); then
    PROC_VERIFY_SESSION_IS_CANCELLED (Annex C page 721)."""
    return _cancel_sequences(ipad, identity, "NIST")


def case_4_2_19_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.CancelSessionBRP (SGP.33-1 v1.2 4.2.19.2.2, pages 59 and 60; #01 to #03 VOID): sequences #04 to #08
    of SGP.23 v1.14 4.2.19.2.2 (pages 196 to 198): those of 4.2.19.2.1 with every key and certificate on brainpoolP256r1."""
    return _cancel_sequences(ipad, identity, "BRP")


def case_4_2_19_2_4(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.CancelSession_ErrorCase (SGP.33-1 v1.2 4.2.19.2.4, page 60): sequences #01 (no RSP session: IC1,
    IC2, #CANCEL_SESSION_INV_TRANS_ID with a random <INVALID_TRANSACTION_ID>, answered #R_CANCEL_SESSION_INV_TRANS_ID) and
    #02 (an RSP session with the same CI for signing and verification, the highest-priority one; #CANCEL_SESSION_INV_TRANS_ID
    with an <INVALID_TRANSACTION_ID> other than <S_TRANSACTION_ID>, then #PREP_DOWNLOAD_NO_CC answered
    #R_PREP_DOWNLOAD_NO_CC: the session was not discarded) of SGP.23 v1.14 4.2.19.2.4 (pages 198 and 199). Definitions:
    pages 800 (request), 816 (answer), 808 and 831 (PrepareDownload), Annex B page 684 (<INVALID_TRANSACTION_ID>)."""
    mats = materials(identity)
    out = {}
    problems = opening(ipad)
    problems += cancel_session(ipad, rand(16), END_USER_REJECTION, "step 1")
    out["#01"] = problems
    problems, sess = open_session(ipad, mats, None, "initial condition")
    if sess is not None:
        invalid = rand(16)
        while invalid == sess.txid:
            invalid = rand(16)
        problems += cancel_session(ipad, invalid, END_USER_REJECTION, "step 1")
        problems += prepare_download(ipad, sess, "step 2")[0]
    out["#02"] = problems
    return out


CASES = [case_4_2_12_2_1, case_4_2_13_2_1, case_4_2_13_2_2, case_4_2_18_2_1, case_4_2_18_2_2, case_4_2_18_2_4, case_4_2_18_2_5,
         case_4_2_18_2_6, case_4_2_18_2_8, case_4_2_19_2_1, case_4_2_19_2_2, case_4_2_19_2_4]


def outcome(problems: list[str]) -> str:
    if not problems:
        return "HELD"
    return "NOT APPLICABLE" if all(p.startswith(NA) for p in problems) else "FAILED"


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]).resolve()
    try:
        import pySim.esim.rsp  # noqa: F401

        flash, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable) as error:
        print(f"skipped: SGP.33-1 cases: {error}")
        return SKIP
    counts = {"HELD": 0, "FAILED": 0, "NOT APPLICABLE": 0}
    for case in CASES:
        copy = work / f"{case.__name__}.flash"
        shutil.copy(flash, copy)
        ipad = sgp33_lib.Ipad(host, copy)
        try:
            results = case(ipad, identity)
        finally:
            ipad.close()
        for sequence, problems in results.items():
            verdict = outcome(problems)
            counts[verdict] += 1
            if verdict != "HELD":
                print(f"{verdict} {case.__name__} {sequence}: {'; '.join(problems)}")
    for note in NOTES:
        print(f"note: {note}")
    print(f"SGP.33-1 v1.2 cases of the RSP session on the card: {len(CASES)} cases, {counts['HELD']} sequences held, "
          f"{counts['FAILED']} failed, {counts['NOT APPLICABLE']} not applicable")
    return 1 if counts["FAILED"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
