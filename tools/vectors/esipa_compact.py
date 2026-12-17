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

"""UrdOS: the vectors of tests/test_esipa_compact.c (tests/vectors/esipa_compact.inc), written by a second implementation.

The compact forms of ESipa (GSMA SGP.32 v1.3 clauses 5.14.1 to 5.14.3, 5.14.7, 5.14.8; IPA Capability minimizeEsipaBytes):
each eUICC value is made with asn1tools on the SGP.32 v1.3 module (with pySim's SGP.22 modules, the loader of
tools/vectors/eim_codec.py), its compact form encoded by asn1tools from the decoded value as the clauses describe it, and
then restored the way the eIM restores it (from what an eIM holds: serverSigned1, euiccInfo2, ctxParams1, the
certificates, smdpSigned2, hashCc, the StoreMetadataRequest's notification data) and held to the original octets, so the
compact form is shown to lose nothing the eIM cannot put back. The CI Public Key Identifier in truncated form (clause
5.14.1) against an EUICCInfo1 of two identifiers.

Usage:
    esipa_compact.py <pySim's esim/asn1/rsp folder> <SGP.32-v1.3.asn1> [tests/vectors/esipa_compact.inc]
    esipa_compact.py --check <the two inputs> tests/vectors/esipa_compact.inc     (exit 1 when the file is not what is written)
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("urdos_eim_package_vectors", HERE / "eim_package.py")
pkg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pkg)

EID = pkg.EID
TID = bytes.fromhex("0102030405060708090A0B0C0D0E0F10")
CI1 = bytes.fromhex("F54172BDF98A95D65CBEB88A38A1C11D800A85C3")  # GSMA test CI (SGP.26)
CI2 = bytes.fromhex("C0BC70BA36929D43B467FF57570530E57AB8FCD8")
ISDP_AID = bytes.fromhex("A0000005591010FFFFFFFF8900001100")
SIMA_OK = bytes.fromhex("3007A00530038001 00".replace(" ", ""))
SIGNATURE = bytes(range(64))
OTPK = b"\x04" + bytes(range(1, 65))
HASH_CC = bytes(range(32, 64))
SMDP_OID = "2.999.10"
EXT_CARD = bytes.fromhex("810100820400012345830200A0")


def build(pysim_rsp: pathlib.Path, sgp32: pathlib.Path) -> str:
    spec, _parsed = pkg.codec.load(pysim_rsp, sgp32)
    types = spec.modules["SGP32Definitions"]
    rsp = spec.modules["RSPDefinitions"]
    pkix = spec.modules["PKIX1Explicit88"]
    out = pkg.Out()
    out.lines[0] = C_HEADER + "/* Written by tools/vectors/esipa_compact.py; do not edit. */"

    def enc(module, type_name: str, value) -> bytes:
        data = module[type_name].encode(value)
        if module[type_name].encode(module[type_name].decode(data)) != data:
            sys.exit(f"{type_name}: does not come back from the module as it went in")
        return data

    def dec(module, type_name: str, data: bytes):
        return module[type_name].decode(data)

    certificate = pkix["Certificate"].decode((pkg.IDENTITY / "CERT_EUICC_SIG_NIST.der").read_bytes())
    info2 = {
        "profileVersion": b"\x02\x01\x00", "svn": b"\x02\x02\x02", "euiccFirmwareVer": b"\x01\x00\x00", "extCardResource": EXT_CARD,
        "uiccCapability": (b"\xff\xff\x00", 19), "javacardVersion": b"\x03\x00\x05", "globalplatformVersion": b"\x02\x03\x01",
        "rspCapability": (b"\x70", 4), "euiccCiPKIdListForVerification": [CI1, CI2], "euiccCiPKIdListForSigning": [CI1, CI2],
        "ppVersion": b"\x00\x01\x00", "sasAcreditationNumber": "UR-OS-0001",
    }
    ctx = ("ctxParamsForCommonAuthentication", {"matchingId": "MATCH", "deviceInfo": {"tac": b"\x35\x29\x06\x11", "deviceCapabilities": {}}})
    signed1 = {"transactionId": TID, "serverAddress": "smdp.example.com", "serverChallenge": bytes(range(16)),
               "euiccInfo2": info2, "ctxParams1": ctx}

    # ---- clause 5.14.2: AuthenticateServerResponse ----
    auth = enc(types, "AuthenticateServerResponse", ("authenticateResponseOk", {
        "euiccSigned1": signed1, "euiccSignature1": SIGNATURE, "euiccCertificate": certificate, "eumCertificate": certificate}))
    got = dec(types, "AuthenticateServerResponse", auth)[1]
    compact_auth = enc(types, "AuthenticateServerResponse", ("compactAuthenticateResponseOk", {
        "signedData": ("compactEuiccSigned1", {"extCardResource": got["euiccSigned1"]["euiccInfo2"]["extCardResource"]}),
        "euiccSignature1": got["euiccSignature1"]}))
    # The eIM's restore: serverSigned1 (transactionId, serverAddress, serverChallenge), its copy of euiccInfo2 with the
    # non-static extCardResource put in, the ctxParams1 it sent, the certificates it holds.
    c = dec(types, "AuthenticateServerResponse", compact_auth)[1]
    eim_info2 = dict(info2, extCardResource=b"")
    eim_info2["extCardResource"] = c["signedData"][1]["extCardResource"]
    restored = enc(types, "AuthenticateServerResponse", ("authenticateResponseOk", {
        "euiccSigned1": {"transactionId": TID, "serverAddress": "smdp.example.com", "serverChallenge": bytes(range(16)),
                         "euiccInfo2": eim_info2, "ctxParams1": ctx},
        "euiccSignature1": c["euiccSignature1"], "euiccCertificate": certificate, "eumCertificate": certificate}))
    if restored != auth:
        sys.exit("compactAuthenticateResponseOk: the eIM's restore is not the eUICC's authenticateResponseOk")
    out.blob("C_AUTH_OK", auth, "AuthenticateServerResponse: authenticateResponseOk (euiccInfo2 of two CIs, both certificates)")
    out.blob("C_AUTH_COMPACT", compact_auth, "its compactAuthenticateResponseOk: compactEuiccSigned1 { extCardResource }, the signature")
    out.blob("C_AUTH_ERROR", enc(types, "AuthenticateServerResponse", ("authenticateResponseError", {
        "transactionId": TID, "authenticateErrorCode": 3})), "AuthenticateServerResponse: authenticateResponseError (no compact form)")

    # ---- clause 5.14.3: PrepareDownloadResponse ----
    for name, with_cc in (("CC", True), ("NO_CC", False)):
        signed2 = {"transactionId": TID, "euiccOtpk": OTPK}
        if with_cc:
            signed2["hashCc"] = HASH_CC
        prepare = enc(types, "PrepareDownloadResponse", ("downloadResponseOk", {"euiccSigned2": signed2, "euiccSignature2": SIGNATURE}))
        got = dec(types, "PrepareDownloadResponse", prepare)[1]
        out.blob(f"C_PREPARE_{name}", prepare, f"PrepareDownloadResponse: downloadResponseOk {'with' if with_cc else 'without'} hashCc")
        for eim_cc in ((True, False) if with_cc else (False,)):
            compact = {"euiccOtpk": got["euiccSigned2"]["euiccOtpk"]}
            if with_cc and not eim_cc:
                compact["hashCc"] = got["euiccSigned2"]["hashCc"]
            data = enc(types, "PrepareDownloadResponse", ("compactDownloadResponseOk", {"compactEuiccSigned2": compact,
                                                                                         "euiccSignature2": got["euiccSignature2"]}))
            c = dec(types, "PrepareDownloadResponse", data)[1]
            back = {"transactionId": TID, "euiccOtpk": c["compactEuiccSigned2"]["euiccOtpk"]}  # transactionId of smdpSigned2
            if with_cc:
                back["hashCc"] = HASH_CC if eim_cc else c["compactEuiccSigned2"]["hashCc"]
            if enc(types, "PrepareDownloadResponse", ("downloadResponseOk", {"euiccSigned2": back, "euiccSignature2": c["euiccSignature2"]})) != prepare:
                sys.exit("compactDownloadResponseOk: the eIM's restore is not the eUICC's downloadResponseOk")
            suffix = "_EIM_CC" if eim_cc else ""
            out.blob(f"C_PREPARE_{name}_COMPACT{suffix}", data,
                     f"its compactDownloadResponseOk{', hashCc given by the eIM (left out)' if eim_cc else ''}")
    out.blob("C_PREPARE_ERROR", enc(types, "PrepareDownloadResponse", ("downloadResponseError", {"transactionId": TID, "downloadErrorCode": 2})),
             "PrepareDownloadResponse: downloadResponseError (no compact form)")

    # ---- clause 5.14.8: CancelSessionResponse ----
    cancel = enc(types, "CancelSessionResponse", ("cancelSessionResponseOk", {
        "euiccCancelSessionSigned": {"transactionId": TID, "smdpOid": SMDP_OID, "reason": 4}, "euiccCancelSessionSignature": SIGNATURE}))
    got = dec(types, "CancelSessionResponse", cancel)[1]
    compact_cancel = enc(types, "CancelSessionResponse", ("compactCancelSessionResponseOk", {
        "compactEuiccCancelSessionSigned": {"reason": got["euiccCancelSessionSigned"]["reason"]},
        "euiccCancelSessionSignature": got["euiccCancelSessionSignature"]}))
    c = dec(types, "CancelSessionResponse", compact_cancel)[1]
    if enc(types, "CancelSessionResponse", ("cancelSessionResponseOk", {
            "euiccCancelSessionSigned": {"transactionId": TID, "smdpOid": SMDP_OID, "reason": c["compactEuiccCancelSessionSigned"]["reason"]},
            "euiccCancelSessionSignature": c["euiccCancelSessionSignature"]})) != cancel:
        sys.exit("compactCancelSessionResponseOk: the eIM's restore is not the eUICC's cancelSessionResponseOk")
    out.blob("C_CANCEL_OK", cancel, "CancelSessionResponse: cancelSessionResponseOk, reason metadataMismatch(4)")
    # CancelSessionRequestEsipa carries the alternative alone (under [1]): the compact alternative without the 'BF41'.
    out.blob("C_CANCEL_COMPACT", strip_head(compact_cancel),
             "its compactCancelSessionResponseOk, the alternative alone (as CancelSessionRequestEsipa carries it)")
    out.blob("C_CANCEL_ERROR", enc(types, "CancelSessionResponse", ("cancelSessionResponseError", 5)), "cancelSessionResponseError (no compact form)")

    # ---- clause 5.14.7: PendingNotification ----
    def pir(aid: bytes, sima: bytes, iccid: bool, error: bool, seq: int) -> bytes:
        metadata = {"seqNumber": seq, "profileManagementOperation": (b"\x80", 1), "notificationAddress": "smdp.example.com"}
        if iccid:
            metadata["iccid"] = bytes.fromhex("98001032547698103214")
        final = ("errorResult", {"bppCommandId": 3, "errorReason": 8}) if error else ("successResult", {"aid": aid, "simaResponse": sima})
        return enc(rsp, "ProfileInstallationResult", {"profileInstallationResultData": {
            "transactionId": TID, "notificationMetadata": metadata, "smdpOid": SMDP_OID, "finalResult": final}, "euiccSignPIR": SIGNATURE})

    def compact_pir(data: bytes) -> bytes:
        v = dec(rsp, "ProfileInstallationResult", data)
        d = v["profileInstallationResultData"]
        kind, result = d["finalResult"]
        if kind == "successResult":
            succ = {"compactAid": result["aid"][13:15]}
            if result["simaResponse"] != SIMA_OK:
                succ["simaResponse"] = result["simaResponse"]
            final = ("compactSuccessResult", succ)
        else:
            final = ("errorResult", result)
        body = {"transactionId": d["transactionId"], "seqNumber": d["notificationMetadata"]["seqNumber"],
                "iccidPresent": "iccid" in d["notificationMetadata"], "compactFinalResult": final}
        data = enc(types, "PendingNotification", ("compactProfileInstallationResult", {
            "compactProfileInstallationResultData": body, "euiccSignPIR": v["euiccSignPIR"]}))
        # The eIM's restore: the notification data of the StoreMetadataRequest and serverSigned1, the ISD-P AID's other octets.
        c = dec(types, "PendingNotification", data)[1]
        cd = c["compactProfileInstallationResultData"]
        metadata = {"seqNumber": cd["seqNumber"], "profileManagementOperation": (b"\x80", 1), "notificationAddress": "smdp.example.com"}
        if cd.get("iccidPresent", True):
            metadata["iccid"] = bytes.fromhex("98001032547698103214")
        kind, result = cd["compactFinalResult"]
        if kind == "compactSuccessResult":
            final = ("successResult", {"aid": ISDP_AID[:13] + result["compactAid"] + ISDP_AID[15:], "simaResponse": result.get("simaResponse", SIMA_OK)})
        else:
            final = ("errorResult", result)
        back = enc(rsp, "ProfileInstallationResult", {"profileInstallationResultData": {
            "transactionId": cd["transactionId"], "notificationMetadata": metadata, "smdpOid": SMDP_OID, "finalResult": final},
            "euiccSignPIR": c["euiccSignPIR"]})
        if back != enc(rsp, "ProfileInstallationResult", v):
            sys.exit("compactProfileInstallationResult: the eIM's restore is not the eUICC's ProfileInstallationResult")
        return data

    cases = (("PIR_OK", ISDP_AID, SIMA_OK, True, False, 7, "success, the default simaResponse, with the ICCID"),
             ("PIR_SIMA", ISDP_AID, bytes.fromhex("3008A006300480020101"), False, False, 300, "success, another simaResponse, without the ICCID, seqNumber 300"),
             ("PIR_ERROR", ISDP_AID, SIMA_OK, True, True, 9, "errorResult"))
    for name, aid, sima, iccid, error, seq, text in cases:
        data = pir(aid, sima, iccid, error, seq)
        out.blob(f"C_{name}", data, f"ProfileInstallationResult: {text}")
        out.blob(f"C_{name}_COMPACT", compact_pir(data), "its compactProfileInstallationResult (PendingNotification [0])")
    out.blob("C_PIR_SHORT_AID", pir(ISDP_AID[:15], SIMA_OK, True, False, 7, ), "ProfileInstallationResult: an AID of 15 octets (sent whole)")

    other = {"tbsOtherNotification": {"seqNumber": 11, "profileManagementOperation": (b"\x20", 3), "notificationAddress": "smdp.example.com",
                                      "iccid": bytes.fromhex("98001032547698103214")},
             "euiccNotificationSignature": SIGNATURE, "euiccCertificate": certificate, "eumCertificate": certificate}
    other_data = enc(rsp, "OtherSignedNotification", other)
    out.blob("C_OTHER", other_data, "OtherSignedNotification: a disable notification")
    for name, eid in (("_EID", EID), ("", None)):
        compact = {"tbsOtherNotification": other["tbsOtherNotification"], "euiccNotificationSignature": SIGNATURE}
        if eid is not None:
            compact["eidValue"] = eid
        data = enc(types, "PendingNotification", ("compactOtherSignedNotification", compact))
        c = dec(types, "PendingNotification", data)[1]
        if enc(rsp, "OtherSignedNotification", {"tbsOtherNotification": c["tbsOtherNotification"], "euiccNotificationSignature":
                                                c["euiccNotificationSignature"], "euiccCertificate": certificate, "eumCertificate": certificate}) != other_data:
            sys.exit("compactOtherSignedNotification: the eIM's restore is not the eUICC's OtherSignedNotification")
        out.blob(f"C_OTHER_COMPACT{name}", data, f"its compactOtherSignedNotification (PendingNotification [1]){' with the EID' if eid else ''}")
    out.blob("C_EID", EID, "the EID of the notifications")

    # ---- clause 5.14.1: euiccCiPKIdentifierToBeUsed in truncated form ----
    info1 = {"svn": b"\x02\x02\x02", "euiccCiPKIdListForVerification": [CI1, CI2], "euiccCiPKIdListForSigning": [CI1, CI2]}
    out.blob("C_INFO1_TWO", enc(rsp, "EUICCInfo1", info1), "EUICCInfo1: two CIs for signing")
    out.blob("C_INFO1_ONE", enc(rsp, "EUICCInfo1", dict(info1, euiccCiPKIdListForSigning=[CI2])), "EUICCInfo1: one CI for signing")
    out.blob("C_CI1", CI1, "the first CI Public Key Identifier")
    out.blob("C_CI2", CI2, "the second")
    return out.text()


def strip_head(data: bytes) -> bytes:
    """The content of a value whose tag is two octets ('BF41') and whose length is one."""
    at = 2
    if data[at] & 0x80:
        at += 1 + (data[at] & 0x7F)
    else:
        at += 1
    return data[at:]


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
