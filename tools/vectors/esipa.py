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

"""UrdOS: the vectors of tests/test_esipa.c (tests/vectors/esipa.inc), written by a second implementation.

ESipa as the IPAe calls it (GSMA SGP.32 v1.3 clauses 6.1, 6.1.1, 6.3.2.4, 6.3.2.6, 6.3.2.7; the structures of
clause 2.11): every message is encoded by asn1tools on the SGP.32 v1.3 module with the modules it imports (the
loader of tools/vectors/eim_codec.py) and read back; the eIM's packages are signed here by the eIM with Python's
cryptography and the card's results signed with the card's key in deterministic ECDSA, as
tools/vectors/eim_package.py does, so the C test compares the card's octets with these whole. The HTTP framing is
held to Python's http.client: every response of the table is read by it (a socket that hands it the octets), and
what it makes of it is written beside the verdict the card gives, with the decision that separates them where
they differ. Each request head is the text of clause 6.1.1, and is read back by http.client's own header parser.

The card is the tests' card on a slice (tests/support.c, the stand-in identity, EID TEST_EID) with eim1 of
tools/vectors/eim_package.py configured by V_ADD: its eimFqdn is the name the scripted terminal resolves (IPAE_HOST of
tests/data/ipae_vectors.inc), an association token is asked for (the card's first: 1), the trust of its TLS is a key of its
own (the stand-in TLS client of the tests reads no certificate; the IPAe's policy reads the entry).

Usage:
    esipa.py <pySim's esim/asn1/rsp folder> <SGP.32-v1.3.asn1> [tests/vectors/esipa.inc]
    esipa.py --check <the two inputs> tests/vectors/esipa.inc     (exit 1 when the file is not what is written)
"""

from __future__ import annotations

import http.client
import importlib.util
import io
import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("urdos_eim_package_vectors", HERE / "eim_package.py")
pkg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pkg)
codec = pkg.codec
tlv, content = codec.tlv, codec.content

EID = pkg.EID
HOST = "eim.example.test"  # IPAE_HOST of tests/data/ipae_vectors.inc
EIM_ID = "eim1.example.test"
TOKEN = 1
ICCID_SECOND = pkg.ICCID_CARD_SECOND
DP = "dp.example.test"


def spki(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class FakeSocket:
    def __init__(self, data: bytes):
        self.file = io.BytesIO(data)

    def makefile(self, *_args, **_kwargs):
        return self.file


def http_client_reading(raw: bytes):
    """What Python's http.client makes of a response to a POST: (status, body) or the name of what it raised."""
    response = http.client.HTTPResponse(FakeSocket(raw), method="POST")
    try:
        response.begin()
        body = response.read()
    except (http.client.HTTPException, ValueError) as error:
        return ("raises", type(error).__name__)
    return (response.status, body)


def head(body_len: int, port: int = 443) -> bytes:
    """The head of clause 6.1.1, its lines in the clause's order."""
    host = HOST if port == 443 else f"{HOST}:{port}"
    text = (f"POST /gsma/rsp2/asn1 HTTP/1.1\r\nHost: {host}\r\nUser-Agent: gsma-rsp-ipae\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\n"
            f"Content-Type: application/x-gsma-rsp-asn1\r\nContent-Length: {body_len}\r\n\r\n").encode()
    request_line, rest = text.split(b"\r\n", 1)
    assert request_line == b"POST /gsma/rsp2/asn1 HTTP/1.1"
    fields = http.client.parse_headers(io.BytesIO(rest))
    assert fields["Host"] == host and fields["User-Agent"] == "gsma-rsp-ipae" and fields["Content-Length"] == str(body_len)
    assert fields["Content-Type"] == "application/x-gsma-rsp-asn1" and fields["X-Admin-Protocol"] == "gsma/rsp/v1.3.0"
    return text


def response(body: bytes, status: str = "200 OK", extra: str = "") -> bytes:
    fields = "X-Admin-Protocol: gsma/rsp/v1.3.0\r\n"
    if body:
        fields += f"Content-Type: application/x-gsma-rsp-asn1\r\nContent-Length: {len(body)}\r\n"
    return f"HTTP/1.1 {status}\r\n{fields}{extra}\r\n".encode() + body


def build(pysim_rsp: pathlib.Path, sgp32: pathlib.Path) -> str:
    spec, _parsed = codec.load(pysim_rsp, sgp32)
    ref = codec.Reference(spec)
    out = pkg.Out()
    out.lines[0] = C_HEADER + "/* Written by tools/vectors/esipa.py; do not edit. */"
    keys = pkg.card_keys()
    card_key, card_public = keys[("CARD", "NIST")]
    eim1 = pkg.fixed_key("eim1.example.test", ec.SECP256R1())
    tls_key = pkg.fixed_key("eim-tls.example.test", ec.SECP256R1())

    def enc(type_name: str, value) -> bytes:
        data = ref.encode(type_name, value)
        if ref.encode(type_name, spec.decode(type_name, data)) != data:
            sys.exit(f"{type_name}: does not come back from the module as it went in")
        return data

    # ---- the card's eIM (AddInitialEim, clause 5.9.4) ----
    entry = {"eimId": EIM_ID, "eimFqdn": HOST, "eimIdType": 2, "counterValue": 0, "associationToken": -1,
             "eimPublicKeyData": ("eimPublicKey", spec.decode("SubjectPublicKeyInfo", spki(eim1))),
             "trustedPublicKeyDataTls": ("trustedEimPkTls", spec.decode("SubjectPublicKeyInfo", spki(tls_key))),
             "eimSupportedProtocol": (b"\x80", 1), "euiccCiPKId": pkg.CI_NIST}
    out.blob("V_ADD", enc("AddInitialEimRequest", {"eimConfigurationDataList": [entry]}),
             f"AddInitialEimRequest: {EIM_ID} at {HOST}, a token asked for, its TLS key, eimRetrieveHttps, CI C1")
    second = dict(entry, eimId="eim2.example.test", eimFqdn="192.0.2.4:8443", associationToken=-1)
    out.blob("V_ADD_TWO", enc("AddInitialEimRequest", {"eimConfigurationDataList": [entry, second]}),
             "AddInitialEimRequest: eim1 as V_ADD and eim2 at 192.0.2.4:8443 (RFC 5737), for the rotation over the entries")

    # ---- the messages ----
    out.blob("V_GET", enc("GetEimPackageRequest", {"eidValue": EID}), "GetEimPackageRequest: the card's EID (clause 6.3.2.6)")
    for name, value in (("NO_PACKAGE", 1), ("EID_NOT_FOUND", 2), ("INVALID_EID", 3), ("MISSING_EID", 4), ("UNDEFINED", 127), ("UNNAMED", 9)):
        out.blob(f"V_GOT_{name}", enc("GetEimPackageResponse", ("eimPackageError", value)), f"GetEimPackageResponse: eimPackageError {value}")

    def package(counter: int, operations: list, transaction: bytes | None = None, eid: bytes = EID) -> bytes:
        signed = {"eimId": EIM_ID, "eidValue": eid, "counterValue": counter, "euiccPackage": ("psmoList", operations)}
        if transaction is not None:
            signed = {"eimId": EIM_ID, "eidValue": eid, "counterValue": counter, "eimTransactionId": transaction,
                      "euiccPackage": ("psmoList", operations)}
        tbs = ref.encode("EuiccPackageSigned", signed)
        signature = pkg.raw_signature(eim1, tbs + pkg.token_object(TOKEN))
        return ref.encode("EuiccPackageRequest", {"euiccPackageSigned": signed, "eimSignature": signature})

    def signed_result(counter: int, seq: int, results: list, transaction: bytes | None = None) -> bytes:
        data = {"eimId": EIM_ID, "counterValue": counter, "seqNumber": seq, "euiccResult": results}
        if transaction is not None:
            data = {"eimId": EIM_ID, "counterValue": counter, "eimTransactionId": transaction, "seqNumber": seq, "euiccResult": results}
        tbs = ref.encode("EuiccPackageResultDataSigned", data)
        signature = pkg.raw_signature(card_key, tbs + pkg.token_object(TOKEN))
        pkg.verify_raw(card_public, tbs + pkg.token_object(TOKEN), signature)
        return ref.encode("EuiccPackageResult", ("euiccPackageResultSigned", {"euiccPackageResultDataSigned": data, "euiccSignEPR": signature}))

    def got_package(symbol: str, request: bytes, comment: str) -> None:
        out.blob(symbol, enc("GetEimPackageResponse", ("euiccPackageRequest", spec.decode("EuiccPackageRequest", request))), comment)

    def provide(symbol: str, alternative, comment: str) -> bytes:
        data = enc("ProvideEimPackageResult", {"eidValue": EID, "eimPackageResult": alternative})
        out.blob(symbol, data, comment)
        return data

    tx = bytes.fromhex("0A0B0C0D")
    # The default SM-DP+ address set: no profile changes, the result at once in the same session (clause 3.3.1 step 10).
    got_package("V_GOT_DP", package(1, [("setDefaultDpAddress", {"defaultDpAddress": DP})], tx),
                "GetEimPackageResponse: setDefaultDpAddress, counter 1, eimTransactionId 0A0B0C0D")
    dp_result = signed_result(1, 1, [("setDefaultDpAddressResult", {"setDefaultDpAddressResult": 0})], tx)
    provide("V_PROVIDE_DP", ("euiccPackageResult", spec.decode("EuiccPackageResult", dp_result)),
            "ProvideEimPackageResult: the signed result of V_GOT_DP, seq 1")
    # The enable: REFRESH and the switch before the result goes (steps 8a, 8b, 10); seq 1 on a fresh card.
    got_package("V_GOT_ENABLE", package(1, [("enable", {"iccid": ICCID_SECOND})]), "GetEimPackageResponse: enable the second profile, counter 1")
    enable_result = signed_result(1, 1, [("enableResult", 0)])
    provide("V_PROVIDE_ENABLE", ("euiccPackageResult", spec.decode("EuiccPackageResult", enable_result)),
            "ProvideEimPackageResult: the signed result of V_GOT_ENABLE, seq 1")
    # The enable with the rollback granted, and ProfileRollback's result: the same eimId and counter, the enable's
    # result and rollbackResult behind it, the next sequence number (clause 5.9.16).
    got_package("V_GOT_ENABLE_RB", package(1, [("enable", {"iccid": ICCID_SECOND, "rollbackFlag": None})]),
                "GetEimPackageResponse: enable the second profile with rollbackFlag, counter 1")
    for seq in (2, 3, 4, 5):
        rollback_result = signed_result(1, seq, [("enableResult", 0), ("rollbackResult", 0)])
        provide(f"V_PROVIDE_ROLLBACK_S{seq}", ("euiccPackageResult", spec.decode("EuiccPackageResult", rollback_result)),
                f"ProvideEimPackageResult: ProfileRollback's result after V_GOT_ENABLE_RB, seq {seq}")
    # A package for another eUICC: the signed error invalidEid, not kept (clause 2.11.2.1), at once.
    got_package("V_GOT_WRONG_EID", package(1, [("setDefaultDpAddress", {"defaultDpAddress": DP})], tx, eid=pkg.OTHER_EID),
                "GetEimPackageResponse: a package for another EID")
    data = {"eimId": EIM_ID, "counterValue": 1, "eimTransactionId": tx, "euiccPackageErrorCode": 3}
    tbs = ref.encode("EuiccPackageErrorDataSigned", data)
    signature = pkg.raw_signature(card_key, tbs + pkg.token_object(TOKEN))
    error = ref.encode("EuiccPackageResult", ("euiccPackageErrorSigned", {"euiccPackageErrorDataSigned": data, "euiccSignEPE": signature}))
    provide("V_PROVIDE_WRONG_EID", ("euiccPackageResult", spec.decode("EuiccPackageResult", error)),
            "ProvideEimPackageResult: euiccPackageErrorSigned invalidEid for V_GOT_WRONG_EID")
    # The IPA's data: the association token of the asking eIM and the IPA Capabilities (clause 2.11.1.2's SHALL).
    data_tx = bytes.fromhex("77")
    got = {"tagList": bytes.fromhex("84A8BF20A0"), "eimTransactionId": data_tx}
    out.blob("V_GOT_DATA", enc("GetEimPackageResponse", ("ipaEuiccDataRequest", got)),
             "GetEimPackageResponse: ipaEuiccDataRequest for '84', 'A8', 'BF20' and 'A0', eimTransactionId 77")
    # indirectRspServerCommunication (1), eimCtxParams1Generation (3), eimProfileMetadataVerification (4) of clause 4.1.
    capabilities = {"ipaFeatures": (b"\xD8", 5), "ipaSupportedProtocols": (b"\xF0", 4)}
    out.blob("V_CAPABILITIES", tlv("A8", content(enc("IpaCapabilities", capabilities))), "IpaCapabilities as ipaCapabilities [8] of IpaEuiccData")
    # euiccInfo1 too ('BF20', the card's GetEUICCInfo1: SGP.22 v2.7 svn 2.7.0 and the test card's two CIs, C1 and C2,
    # each list in the platform's order); no defaultSmdpAddress, which the request does not ask for.
    info1 = {"svn": bytes([2, 7, 0]), "euiccCiPKIdListForVerification": [pkg.CI_NIST, pkg.CI_BRP],
             "euiccCiPKIdListForSigning": [pkg.CI_NIST, pkg.CI_BRP]}
    out.blob("V_INFO1", enc("EUICCInfo1", info1), "EUICCInfo1 of the test card, as GetEUICCInfo1 answers it (the euiccInfo1 item)")
    provide("V_PROVIDE_DATA", ("ipaEuiccDataResponse", ("ipaEuiccData", {"euiccInfo1": info1, "associationToken": TOKEN, "eimTransactionId": data_tx,
                                                                         "ipaCapabilities": capabilities})),
            "ProvideEimPackageResult: IpaEuiccData with euiccInfo1, the token 1, eimTransactionId 77 and the IPA Capabilities")
    out.blob("V_GOT_DATA_BAD_TAGS", enc("GetEimPackageResponse", ("ipaEuiccDataRequest", {"tagList": bytes.fromhex("84BF")})),
             "GetEimPackageResponse: ipaEuiccDataRequest whose tagList ends in a cut tag")
    provide("V_PROVIDE_DATA_BAD_TAGS", ("ipaEuiccDataResponse", ("ipaEuiccDataResponseError", {"ipaEuiccDataErrorCode": 1})),
            "ProvideEimPackageResult: ipaEuiccDataResponseError incorrectTagList")
    # A profile download trigger the IPAe does not take (contactSmds, Event Retrieval, is not built): unknownPackage with
    # the trigger's eimTransactionId. The download's own triggers are tools/vectors/esipa_download.py's.
    out.blob("V_GOT_TRIGGER", enc("GetEimPackageResponse", ("profileDownloadTriggerRequest", {"profileDownloadData": ("contactSmds", {}),
                                                                                              "eimTransactionId": data_tx})),
             "GetEimPackageResponse: profileDownloadTriggerRequest contactSmds, eimTransactionId 77")
    provide("V_PROVIDE_UNKNOWN_TX", ("eimPackageResultResponseError", {"eimTransactionId": data_tx, "eimPackageResultErrorCode": 2}),
            "ProvideEimPackageResult: eimPackageResultResponseError unknownPackage, eimTransactionId 77")
    provide("V_PROVIDE_UNKNOWN", ("eimPackageResultResponseError", {"eimPackageResultErrorCode": 2}),
            "ProvideEimPackageResult: eimPackageResultResponseError unknownPackage")
    provide("V_PROVIDE_INVALID", ("eimPackageResultResponseError", {"eimPackageResultErrorCode": 1}),
            "ProvideEimPackageResult: eimPackageResultResponseError invalidPackageFormat")
    provide("V_PROVIDE_UNDEFINED", ("eimPackageResultResponseError", {"eimPackageResultErrorCode": 127}),
            "ProvideEimPackageResult: eimPackageResultResponseError undefinedError")
    # An alternative of a later version (hand-made: the module has none), and a known one that does not read.
    out.blob("V_GOT_LATER", tlv("BF4F", tlv("BF5F", tlv("80", b"\x01"))), "GetEimPackageResponse with an alternative 'BF5F' the module does not have")
    out.blob("V_GOT_DAMAGED", tlv("BF4F", tlv("BF52", tlv("83", b"\x77"))), "GetEimPackageResponse: ipaEuiccDataRequest without its tagList")
    # A package the card cannot read as one: '6A 80', invalidPackageFormat.
    out.blob("V_GOT_NOT_PACKAGE", tlv("BF4F", tlv("BF51", tlv("30", b""))), "GetEimPackageResponse: an EuiccPackageRequest that is none")

    # ProvideEimPackageResultResponse, each alternative, and the acknowledgements of clause 2.11.1.4.
    for symbol, value, comment in (("V_ACK_1", ("eimAcknowledgements", [1]), "eimAcknowledgements: 1"),
                                   ("V_ACK_1_2_9", ("eimAcknowledgements", [1, 2, 9]), "eimAcknowledgements: 1, 2, 9"),
                                   ("V_ACK_NONE", ("eimAcknowledgements", []), "eimAcknowledgements, empty"),
                                   ("V_ACK_OUT", ("eimAcknowledgements", [0, -1, 1 << 40, 2]), "eimAcknowledgements: 0, -1, 2^40, 2"),
                                   ("V_EMPTY", ("emptyResponse", {}), "emptyResponse"),
                                   ("V_PROVIDE_EID_NOT_FOUND", ("provideEimPackageResultError", 2), "provideEimPackageResultError eidNotFound"),
                                   ("V_PROVIDE_REFUSED_UNDEFINED", ("provideEimPackageResultError", 127), "provideEimPackageResultError undefinedError")):
        out.blob(symbol, enc("ProvideEimPackageResultResponse", value), f"ProvideEimPackageResultResponse: {comment}")
    for seq in (2, 3, 4, 5):
        out.blob(f"V_ACK_S{seq}", enc("ProvideEimPackageResultResponse", ("eimAcknowledgements", [seq])), f"eimAcknowledgements: {seq}")

    # HandleNotificationEsipa around a PendingNotification: a ProfileInstallationResult the module writes (the codec's case).
    pir = {"profileInstallationResultData": {"transactionId": b"\x01\x02\x03", "notificationMetadata": {"seqNumber": 7,
           "profileManagementOperation": (b"\x80", 1), "notificationAddress": DP},
           "finalResult": ("successResult", {"aid": bytes.fromhex("A0000005591010FFFFFFFF8900001100"), "simaResponse": bytes.fromhex("3007A00530038001 00".replace(" ", ""))})},
           "euiccSignPIR": b"\x55" * 64}
    notify = enc("HandleNotificationEsipa", ("pendingNotification", ("profileInstallationResult", pir)))
    pir_octets = content(content(notify))
    if not pir_octets.startswith(b"\xBF\x37"):
        sys.exit("HandleNotificationEsipa: the PendingNotification is not where clause 6.3.2.4 has it")
    out.blob("V_PIR", pir_octets, "a ProfileInstallationResult (SGP.22 v2.7 clause 5.7.10's PendingNotification alternative)")
    out.blob("V_NOTIFY_PIR", notify, "HandleNotificationEsipa: pendingNotification around V_PIR")

    # ---- HTTP ----
    for symbol, length, port in (("V_HEAD_100", 100, 443), ("V_HEAD_0", 0, 443), ("V_HEAD_PORT", 1234567, 8443)):
        out.blob(symbol, head(length, port), f"the head of a request of {length} octets, port {port} (clause 6.1.1)")

    body = enc("GetEimPackageResponse", ("eimPackageError", 1))
    # (name, octets, the card's verdict: 'take' or the refusal's error name, why where it and http.client differ)
    cases = [
        ("ok", response(body), "take", ""),
        ("ok_lf_only", response(body).replace(b"\r\n", b"\n"), "take", ""),
        ("reason_empty", response(body, "200 "), "take", ""),
        ("no_reason", response(body).replace(b"200 OK", b"200"), "take", "http.client takes a status line without the SP too"),
        ("http10", response(body).replace(b"HTTP/1.1", b"HTTP/1.0"), "take", ""),
        ("continue_first", b"HTTP/1.1 100 Continue\r\n\r\n" + response(body), "take", ""),
        ("two_interim", b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 102 Processing\r\nX-A: b\r\n\r\n" + response(body), "take", "the card passes over every 1xx but 101 (RFC 9112 clause 6.3 item 1, RFC 9110 clause 15.2), http.client 100 alone"),
        ("length_list", response(body).replace(f"Content-Length: {len(body)}".encode(), f"Content-Length: {len(body)}, {len(body)}".encode()), "take", "D8: a list of one value, RFC 9112 clause 6.3 item 5"),
        ("type_params", response(body).replace(b"asn1\r\n", b"asn1 ; charset=x\r\n"), "take", ""),
        ("type_case", response(body).replace(b"application/x-gsma-rsp-asn1", b"Application/X-GSMA-RSP-ASN1"), "take", ""),
        ("names_case", response(body).replace(b"Content-Length", b"CONTENT-length"), "take", ""),
        ("ows_value", response(body).replace(f"Content-Length: {len(body)}".encode(), f"Content-Length:   {len(body)}  ".encode()), "take", ""),
        ("folded_length", response(body).replace(f"Content-Length: {len(body)}".encode(), f"Content-Length:\r\n {len(body)}".encode()), "take", "RFC 9112 clause 5.2: the fold is replaced by SP"),
        ("unknown_fields", response(body, extra="Server: x\r\nX-Long: " + "y" * 300 + "\r\n"), "take", ""),
        ("no_content", b"HTTP/1.1 204 No Content\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\n\r\n", "take", ""),
        ("no_content_typed", b"HTTP/1.1 204 No Content\r\nContent-Type: text/plain\r\n\r\n", "take", "SGP.22 v2.7 clause 6.2: ignored when the body is empty"),
        ("not_found", b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nabc", "take", "the status is reported; its body is not read"),
        ("server_error", b"HTTP/1.1 500 Internal Server Error\r\n\r\n", "take", ""),
        ("redirect", b"HTTP/1.1 302 Found\r\nLocation: https://eim.example.test/x\r\n\r\n", "take", "reported, not followed"),
        ("close", response(body, extra="Connection: keep-alive, Close\r\n"), "take", ""),
        ("empty_200", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "take", ""),
        ("version_2", response(body).replace(b"HTTP/1.1", b"HTTP/2.0"), "VERSION", ""),
        ("version_lower", response(body).replace(b"HTTP/1.1", b"http/1.1"), "VERSION", "http.client reads the version case-insensitively; RFC 9112 clause 2.3 has it case-sensitive"),
        ("code_short", response(body).replace(b"200 OK", b"20 OK"), "STATUS_LINE", ""),
        ("code_letters", response(body).replace(b"200 OK", b"2x0 OK"), "STATUS_LINE", ""),
        ("code_99", response(body).replace(b"200 OK", b"099 OK"), "STATUS_LINE", ""),
        ("code_600", response(body).replace(b"200 OK", b"600 OK"), "STATUS_LINE", "D9: no class of RFC 9110 clause 15; http.client takes any three digits"),
        ("bare_cr", response(body).replace(b"200 OK\r\n", b"200 OK\rX\r\n"), "LINE_END", "RFC 9112 clause 2.2: a bare CR makes the element invalid; http.client takes it"),
        ("control_in_value", response(body).replace(b"gsma/rsp/v1.3.0", b"gsma\x01"), "LINE_END", "RFC 9110 clause 5.5: no control octet in a field value; http.client takes it"),
        ("space_before_colon", response(body).replace(b"Content-Length:", b"Content-Length :"), "FIELD", "RFC 9112 clause 5.1, refused by the card; http.client passes the field over"),
        ("no_name", response(body).replace(b"X-Admin-Protocol:", b":"), "FIELD", "RFC 9112 clause 5: a field name is a token; http.client takes it"),
        ("leading_space", response(body).replace(b"200 OK\r\n", b"200 OK\r\n X-A: b\r\n"), "LEADING_SPACE", "RFC 9112 clause 2.2: reject or consume; the card rejects, http.client consumes"),
        ("fields_too_long", response(body, extra="X-Long: " + "y" * 2100 + "\r\n"), "FIELDS_TOO_LONG", "D8: the card's bound; http.client's is 65536 per line"),
        ("switching", b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n", "SWITCHING", "nothing asked for an upgrade; http.client reports 101 as final"),
        ("length_letters", response(body).replace(f"Content-Length: {len(body)}".encode(), b"Content-Length: 1a"), "LENGTH", "RFC 9112 clause 6.3 item 5: an unrecoverable error; http.client reads to the end"),
        ("length_differ", response(body).replace(f"Content-Length: {len(body)}".encode(), f"Content-Length: {len(body)}, 9".encode()), "LENGTH", "RFC 9112 clause 6.3 item 5; http.client reads to the end"),
        ("length_twice", response(body, extra="Content-Length: 99\r\n"), "LENGTH", "RFC 9112 clause 6.3 item 5 (two fields are one list); http.client takes the first"),
        ("length_huge", response(body).replace(f"Content-Length: {len(body)}".encode(), b"Content-Length: 99999999999"), "LENGTH", ""),
        ("length_empty", response(body).replace(f"Content-Length: {len(body)}".encode(), b"Content-Length: "), "LENGTH", "RFC 9110 clause 8.6: 1*DIGIT; http.client reads to the end"),
        ("no_length", b"HTTP/1.1 200 OK\r\nContent-Type: application/x-gsma-rsp-asn1\r\n\r\n" + body, "NO_LENGTH", "D8: http.client reads to the connection's end"),
        ("chunked", b"HTTP/1.1 200 OK\r\nContent-Type: application/x-gsma-rsp-asn1\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n" + body + b"\r\n0\r\n\r\n", "TRANSFER_CODING", "D8: chunked is not taken"),
        ("too_long", b"HTTP/1.1 200 OK\r\nContent-Type: application/x-gsma-rsp-asn1\r\nContent-Length: 2049\r\n\r\n" + b"\x00" * 2049, "BODY_TOO_LONG", "the card's buffer, URDOS_ESIPA_BODY_MAX"),
        ("no_type", b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n" + body, "CONTENT_TYPE", "D8: SGP.22 v2.7 clause 6.2"),
        ("json_type", response(body).replace(b"application/x-gsma-rsp-asn1", b"application/json"), "CONTENT_TYPE", "the JSON binding, which the IPAe does not use"),
        ("type_prefix", response(body).replace(b"application/x-gsma-rsp-asn1", b"application/x-gsma-rsp-asn1x"), "CONTENT_TYPE", "another media type"),
    ]
    rows = []
    for name, raw, verdict, why in cases:
        reading = http_client_reading(raw)
        if verdict == "take" and reading[0] == "raises":
            sys.exit(f"{name}: http.client refuses what the card takes ({reading[1]})")
        if verdict != "take" and reading[0] != "raises" and not why:
            sys.exit(f"{name}: http.client takes what the card refuses, and no reason is written")
        card_status = 200 if name == "two_interim" else (reading[0] if verdict == "take" else 0)
        if verdict == "take" and card_status != reading[0] and not why:
            sys.exit(f"{name}: the card reads another status than http.client, and no reason is written")
        symbol = f"V_HTTP_{name.upper()}"
        out.blob(symbol, raw, f"HTTP response {name}: {why or 'read alike by the card and http.client'}")
        if isinstance(reading[0], int):
            out.blob(symbol + "_PY", reading[1], f"the body http.client read of {name}")
            python_status = reading[0]
        else:
            out.blob(symbol + "_PY", reading[1].encode(), f"what http.client raised for {name}")
            python_status = 0
        rows.append(f"    X({name}, {symbol}, {verdict}, {card_status}u, {python_status}u, {symbol}_PY)")
    out.lines.append("/* The responses: name, octets, the card's verdict, the status it reads, http.client's status (0: it raised) and its body (or what it raised). */")
    out.lines.append("#define ESIPA_HTTP_CASES(X) \\")
    out.lines.append(" \\\n".join(rows))
    out.lines.append("")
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
