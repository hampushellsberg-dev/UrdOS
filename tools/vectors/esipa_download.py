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

"""UrdOS: the vectors of tests/test_esipa_download.c (tests/vectors/esipa_download.inc), written by a second implementation.

The IPAe's side of the indirect profile download (GSMA SGP.32 v1.3 clauses 3.2.3.2, 5.14 and 6.3.2.1 to 6.3.2.5):

- the code tables the card implements whole, read from the SGP.32 v1.3 ASN.1 module itself (asn1tools' parse of it, the
  loader of tools/vectors/eim_codec.py): the error codes of InitiateAuthentication, AuthenticateClient,
  GetBoundProfilePackage and CancelSession, profileDownloadErrorReason, the alternatives of ProfileDownloadData and the
  named bits of IpaCapabilities, each written as a row the C test holds the card's X-macro tables to;
- the triggers: GetEimPackageResponse with each alternative of ProfileDownloadData, encoded by asn1tools, the Activation
  Codes after the five examples of SGP.22 v2.7 clause 4.1 (Table 8, pages 124 and 125, with test names) and the ones
  that table makes invalid (hand-made where asn1tools refuses to write them), with the SM-DP+ Address each holds;
- bound profile packages cut as SGP.22 v2.7 clause 2.5.5 has it: GetBoundProfilePackageResponseEsipa around packages of
  the shape of clause 2.5.4 (Table 4: the sequences '87', '88', '87' (optional), '86', each TLV at most 1,020 octets),
  their segments listed here independently of the card's cutter, the error alternative with each code, and the faults
  the cutter has to refuse, each named;
- the octets the card owes in the scripted end-to-end test (tests/test_esipa_e2e.c's download scenarios): the
  ProfileDownloadTriggerResult by HandleNotification after an error of InitiateAuthentication, and the answers to
  the triggers the IPAe refuses.

Usage:
    esipa_download.py <pySim's esim/asn1/rsp folder> <SGP.32-v1.3.asn1> [tests/vectors/esipa_download.inc]
    esipa_download.py --check <the two inputs> tests/vectors/esipa_download.inc     (exit 1 when the file is not what is written)
"""

from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("urdos_eim_package_vectors", HERE / "eim_package.py")
pkg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pkg)
codec = pkg.codec
tlv = codec.tlv

EID = pkg.EID
EIM_TX = bytes.fromhex("A5A5")


def octets(label: str, n: int) -> bytes:
    """n octets of no meaning, the same at every run."""
    out = b""
    counter = 0
    while len(out) < n:
        out += hashlib.sha256(f"{label}/{counter}".encode()).digest()
        counter += 1
    return out[:n]


def member(parsed: dict, type_name: str, *path: str) -> dict:
    """A member of a type of the SGP.32 v1.3 module by the names on the way to it."""
    node = parsed["SGP32Definitions"]["types"][type_name]
    for name in path:
        node = [m for m in node["members"] if m is not None and m.get("name") == name][0]
    return node


def c_name(text: str) -> str:
    out = ""
    for i, ch in enumerate(text):
        if ch.isupper() and i > 0 and (not text[i - 1].isupper() or (i + 1 < len(text) and text[i + 1].islower())):
            out += "_"
        out += ch.upper()
    return out


def segments_of(package_value: dict) -> list[bytes]:
    """SGP.22 v2.7 clause 2.5.5, the list as the clause words it, from the parts the package is made of."""
    init, first87, seq88, second87, seq86 = (package_value[k] for k in ("init", "87a", "88", "87b", "86"))
    body = init + tlv("A0", b"".join(first87)) + tlv("A1", b"".join(seq88)) + (tlv("A2", b"".join(second87)) if second87 else b"") + \
        tlv("A3", b"".join(seq86))
    whole = tlv("BF36", body)
    head36 = whole[:len(whole) - len(body)]
    out = [head36 + init]
    a0 = tlv("A0", b"".join(first87))
    out.append(a0[:len(a0) - len(b"".join(first87))] + first87[0])
    out += first87[1:]
    a1 = tlv("A1", b"".join(seq88))
    out.append(a1[:len(a1) - len(b"".join(seq88))])
    out += seq88
    if second87:
        a2 = tlv("A2", b"".join(second87))
        out.append(a2[:len(a2) - len(b"".join(second87))] + second87[0])
        out += second87[1:]
    a3 = tlv("A3", b"".join(seq86))
    out.append(a3[:len(a3) - len(b"".join(seq86))])
    out += seq86
    assert b"".join(out) == whole
    return out, whole


INIT = {}


def package(label: str, keys: bool, sizes86: list[int], sizes88: list[int]) -> dict:
    # initialiseSecureChannelRequest as the module has it (SGP.22 v2.7 clause 5.5.1, encoded by asn1tools in build()); the
    # '87', '88' and '86' are OCTET STRINGs whose octets nothing here reads.
    return {"init": INIT["value"], "87a": [tlv("87", octets(label + "/conf", 26))],
            "88": [tlv("88", octets(f"{label}/meta{i}", n)) for i, n in enumerate(sizes88)],
            "87b": [tlv("87", octets(label + "/keys", 40))] if keys else [],
            "86": [tlv("86", octets(f"{label}/upp{i}", n)) for i, n in enumerate(sizes86)]}


def build(pysim_rsp: pathlib.Path, sgp32: pathlib.Path) -> str:
    spec, parsed = codec.load(pysim_rsp, sgp32)
    ref = codec.Reference(spec)
    out = pkg.Out()
    out.lines[0] = C_HEADER + "/* Written by tools/vectors/esipa_download.py; do not edit. */"

    def enc(type_name: str, value) -> bytes:
        data = ref.encode(type_name, value)
        if ref.encode(type_name, spec.decode(type_name, data)) != data:
            sys.exit(f"{type_name}: does not come back from the module as it went in")
        return data

    # ---- the tables, as the module has them ----
    tables = [
        ("ESIPA_DL_INITIATE_ROWS", member(parsed, "InitiateAuthenticationResponseEsipa", "initiateAuthenticationErrorEsipa")),
        ("ESIPA_DL_AUTHENTICATE_ROWS", member(parsed, "AuthenticateClientResponseEsipa", "authenticateClientErrorEsipa")),
        ("ESIPA_DL_BPP_ROWS", member(parsed, "GetBoundProfilePackageResponseEsipa", "getBoundProfilePackageErrorEsipa")),
        ("ESIPA_DL_CANCEL_ROWS", member(parsed, "CancelSessionResponseEsipa", "cancelSessionError")),
        ("ESIPA_DL_DOWNLOAD_ROWS", member(parsed, "ProfileDownloadTriggerResult", "profileDownloadTriggerResultData", "profileDownloadError",
                                          "profileDownloadErrorReason")),
    ]
    for symbol, node in tables:
        rows = [f"    X({c_name(name)}, {value})" for name, value in node["named-numbers"].items()]
        out.lines.append(f"/* {symbol}: the named numbers of the SGP.32 v1.3 module, in its order. */")
        out.lines.append(f"#define {symbol}(X) \\")
        out.lines.append(" \\\n".join(rows))
        out.lines.append("")
    for symbol, node in (("ESIPA_DL_FEATURE_ROWS", member(parsed, "IpaCapabilities", "ipaFeatures")),
                         ("ESIPA_DL_PROTOCOL_ROWS", member(parsed, "IpaCapabilities", "ipaSupportedProtocols"))):
        rows = [f"    X({value}u, {c_name(name)})" for name, value in node["named-bits"]]
        out.lines.append(f"/* {symbol}: the named bits of IpaCapabilities (clause 4.1), in the module's order. */")
        out.lines.append(f"#define {symbol}(X) \\")
        out.lines.append(" \\\n".join(rows))
        out.lines.append("")
    alternatives = parsed["SGP32Definitions"]["types"]["ProfileDownloadData"]["members"]
    rows = []
    for m in alternatives:
        if m is None:
            continue
        constructed = m["type"] == "SEQUENCE"
        rows.append(f"    X(0x{(0xA0 if constructed else 0x80) | m['tag']['number']:02X}u, {c_name(m['name'])})")
    out.lines.append("/* ESIPA_DL_TRIGGER_ROWS: the alternatives of ProfileDownloadData (clause 2.11.1.3) with the tag each has. */")
    out.lines.append("#define ESIPA_DL_TRIGGER_ROWS(X) \\")
    out.lines.append(" \\\n".join(rows))
    out.lines.append("")

    # IpaCapabilities of the built bits, as asn1tools writes them.
    features = (bytes([0xD8]), 5)
    protocols = (b"\xF0", 4)
    caps = enc("IpaCapabilities", {"ipaFeatures": features, "ipaSupportedProtocols": protocols})
    out.blob("D_CAPABILITIES", tlv("A8", caps[2:]), "IpaCapabilities: indirectRspServerCommunication, eimCtxParams1Generation, "
             "eimProfileMetadataVerification; ipaRetrieveHttps, ipaRetrieveCoaps, ipaInjectHttps, ipaInjectCoaps (as ipaCapabilities [8])")

    # IpaEuiccData with the items of the indirect download (clause 2.11.2.2): defaultSmdpAddress and euiccInfo1, beside the capabilities.
    info1 = {"svn": bytes([2, 7, 0]), "euiccCiPKIdListForVerification": [pkg.CI_NIST], "euiccCiPKIdListForSigning": [pkg.CI_NIST]}
    out.blob("D_DATA_INFO1", enc("EUICCInfo1", info1), "an EUICCInfo1 with one CI, as GetEUICCInfo1 would answer it")
    out.blob("D_DATA_TAGS", bytes.fromhex("81BF20A8"), "a tagList: defaultSmdpAddress, euiccInfo1, ipaCapabilities")
    out.blob("D_DATA_ITEMS", enc("IpaEuiccDataResponse", ("ipaEuiccData", {"defaultSmdpAddress": "dp.example.test", "euiccInfo1": info1,
                                                                          "ipaCapabilities": {"ipaFeatures": features, "ipaSupportedProtocols": protocols}})),
             "IpaEuiccDataResponse: defaultSmdpAddress dp.example.test, euiccInfo1, ipaCapabilities")
    out.blob("D_DATA_NO_DP", enc("IpaEuiccDataResponse", ("ipaEuiccData", {"euiccInfo1": info1,
                                                                          "ipaCapabilities": {"ipaFeatures": features, "ipaSupportedProtocols": protocols}})),
             "IpaEuiccDataResponse: the same with no default SM-DP+ address set (the item left out)")

    # deviceInfo 'A9' (clause 2.11.1.2; DeviceInfo of SGP.22 v2.7 clause 4.2): the TAC of the terminal's IMEI of the
    # tests (tests/ipae_reference.py's IMEI, 001011234567890: TAC 00101123), no capabilities. The TAC's octets are pySim's BCD.
    from pySim.utils import swap_nibbles

    tac = bytes.fromhex(swap_nibbles("00101123"))
    device_info = {"tac": tac, "deviceCapabilities": {}}
    out.blob("D_TAC", tac, "the TAC 00101123 in BCD, two digits an octet, the first in the low half (pySim's swap_nibbles)")
    out.blob("D_DATA_A9_TAGS", bytes.fromhex("A9A8"), "a tagList: deviceInfo, ipaCapabilities")
    out.blob("D_DATA_A9", enc("IpaEuiccDataResponse", ("ipaEuiccData", {"ipaCapabilities": {"ipaFeatures": features, "ipaSupportedProtocols": protocols},
                                                                       "deviceInfo": device_info})),
             "IpaEuiccDataResponse: ipaCapabilities and deviceInfo (the TAC, no capabilities)")
    out.blob("D_DATA_NO_A9", enc("IpaEuiccDataResponse", ("ipaEuiccData", {"ipaCapabilities": {"ipaFeatures": features, "ipaSupportedProtocols": protocols}})),
             "IpaEuiccDataResponse: the same without deviceInfo (no IMEI from the terminal)")
    got_a9 = {"tagList": bytes.fromhex("A9A8"), "eimTransactionId": EIM_TX}
    out.blob("D_GOT_A9", enc("GetEimPackageResponse", ("ipaEuiccDataRequest", got_a9)),
             "GetEimPackageResponse: ipaEuiccDataRequest for deviceInfo and ipaCapabilities, eimTransactionId A5A5")
    caps = {"ipaFeatures": features, "ipaSupportedProtocols": protocols}
    out.blob("D_PROVIDE_A9", enc("ProvideEimPackageResult", {"eidValue": EID, "eimPackageResult": ("ipaEuiccDataResponse", ("ipaEuiccData", {
        "eimTransactionId": EIM_TX, "ipaCapabilities": caps, "deviceInfo": device_info}))}),
             "ProvideEimPackageResult: IpaEuiccData with eimTransactionId, ipaCapabilities and deviceInfo")
    out.blob("D_PROVIDE_NO_A9", enc("ProvideEimPackageResult", {"eidValue": EID, "eimPackageResult": ("ipaEuiccDataResponse", ("ipaEuiccData", {
        "eimTransactionId": EIM_TX, "ipaCapabilities": caps}))}),
             "ProvideEimPackageResult: the same with no deviceInfo (the terminal gave no IMEI)")

    # ---- the triggers ----
    triggers = [
        ("D_TRIGGER_AC1", ("activationCode", "1$SMDP.EXAMPLE.TEST$04386-AGYFT-A74Y8-3F815"), "SMDP.EXAMPLE.TEST", "the first example of Table 8"),
        ("D_TRIGGER_AC2", ("activationCode", "1$SMDP.EXAMPLE.TEST$04386-AGYFT-A74Y8-3F815$$1"), "SMDP.EXAMPLE.TEST", "no OID, the CC flag"),
        ("D_TRIGGER_AC3", ("activationCode", "1$SMDP.EXAMPLE.TEST$04386-AGYFT-A74Y8-3F815$2.999.10$1"), "SMDP.EXAMPLE.TEST", "OID and CC flag"),
        ("D_TRIGGER_AC4", ("activationCode", "1$SMDP.EXAMPLE.TEST$04386-AGYFT-A74Y8-3F815$2.999.10"), "SMDP.EXAMPLE.TEST", "the OID alone"),
        ("D_TRIGGER_AC5", ("activationCode", "1$SMDP.EXAMPLE.TEST$$2.999.10"), "SMDP.EXAMPLE.TEST", "an empty AC_Token, the OID"),
        ("D_TRIGGER_AC6", ("activationCode", "1$dp.example.test$TOKEN$2.999.10$1$later$parameters"), "dp.example.test",
         "parameters behind Table 8's, which the Device ignores"),
        ("D_TRIGGER_DEFAULT", ("contactDefaultSmdp", None), None, "contactDefaultSmdp"),
        ("D_TRIGGER_SMDS", ("contactSmds", {"smdsAddress": "ds.example.test"}), None, "contactSmds with an address (not built)"),
    ]
    rows = []
    for symbol, data, address, comment in triggers:
        out.blob(symbol, enc("GetEimPackageResponse", ("profileDownloadTriggerRequest", {"profileDownloadData": data, "eimTransactionId": EIM_TX})),
                 f"GetEimPackageResponse: profileDownloadTriggerRequest, {comment}, eimTransactionId A5A5")
        kind = {"activationCode": "ACTIVATION_CODE", "contactDefaultSmdp": "CONTACT_DEFAULT_SMDP", "contactSmds": "CONTACT_SMDS"}[data[0]]
        rows.append((symbol, kind, address))
    out.blob("D_TRIGGER_EMPTY", enc("GetEimPackageResponse", ("profileDownloadTriggerRequest", {"eimTransactionId": EIM_TX})),
             "GetEimPackageResponse: an empty profileDownloadTriggerRequest (clause 3.2.3.2 step 3), eimTransactionId A5A5")
    rows.append(("D_TRIGGER_EMPTY", "EMPTY", None))
    # The Activation Codes Table 8 makes invalid, and what is no ProfileDownloadData: DAMAGED.
    bad = [
        ("D_TRIGGER_BAD_FORMAT", "2$SMDP.EXAMPLE.TEST$TOKEN", "an AC_Format other than 1"),
        ("D_TRIGGER_BAD_NO_ADDRESS", "1$$TOKEN", "no SM-DP+ Address"),
        ("D_TRIGGER_BAD_NO_TOKEN", "1$SMDP.EXAMPLE.TEST", "no delimiter before AC_Token"),
        ("D_TRIGGER_BAD_EMPTY", "", "an empty string"),
        ("D_TRIGGER_BAD_ONE", "1", "the format alone"),
        ("D_TRIGGER_BAD_NO_DELIMITER", "1SMDP.EXAMPLE.TEST$T", "no delimiter behind AC_Format"),
    ]
    for symbol, text, comment in bad:
        out.blob(symbol, enc("GetEimPackageResponse", ("profileDownloadTriggerRequest", {"profileDownloadData": ("activationCode", text),
                                                                                          "eimTransactionId": EIM_TX})),
                 f"GetEimPackageResponse: an Activation Code that is invalid, {comment}, eimTransactionId A5A5")
        rows.append((symbol, "DAMAGED", None))
    hand = [
        ("D_TRIGGER_BAD_UTF8", tlv("BF4F", tlv("BF54", tlv("A0", tlv("80", b"1$\xC0\xAF$T")))), "an activationCode that is no UTF-8"),
        ("D_TRIGGER_BAD_LONG", tlv("BF4F", tlv("BF54", tlv("A0", tlv("80", b"1$" + b"A" * 250 + b"$TOKEN")))), "256 characters (SIZE(0..255))"),
        ("D_TRIGGER_BAD_NULL", tlv("BF4F", tlv("BF54", tlv("A0", tlv("81", b"\x00")))), "contactDefaultSmdp that is no NULL"),
        ("D_TRIGGER_BAD_TAG", tlv("BF4F", tlv("BF54", tlv("A0", tlv("83", b"\x01")))), "an alternative ProfileDownloadData does not have"),
        ("D_TRIGGER_BAD_TWO", tlv("BF4F", tlv("BF54", tlv("A0", tlv("81", b"") + tlv("81", b"")))), "two alternatives in one"),
    ]
    for symbol, data, comment in hand:
        out.blob(symbol, data, f"GetEimPackageResponse (hand-made): {comment}")
        rows.append((symbol, "DAMAGED", None))
    out.lines.append("/* The triggers: the vector, the kind the card reads, the SM-DP+ Address an Activation Code holds (NULL: none). */")
    out.lines.append("#define ESIPA_DL_TRIGGER_CASES(X) \\")
    out.lines.append(" \\\n".join(f"    X({s}, URDOS_ESIPA_TRIGGER_{k}, {('\"' + a + '\"') if a else 'NULL'})" for s, k, a in rows))
    out.lines.append("")

    # ---- the packages and their segments ----
    tid = octets("smdp tid", 16)
    INIT["value"] = enc("InitialiseSecureChannelRequest", {
        "remoteOpId": 1, "transactionId": tid, "controlRefTemplate": {"keyType": b"\x88", "keyLen": b"\x10", "hostId": b"GSMA SM-XX"},
        "smdpOtpk": b"\x04" + octets("otpk", 64), "smdpSign": octets("sign", 64)})
    shapes = [
        ("D_BPP_A", package("A", True, [1016, 500, 1016, 3], [300, 100]), True, "with the second '87' and four '86' (two of 1,020 octets with tag and length), lengths in the long forms"),
        ("D_BPP_B", package("B", False, [1016], [200]), True, "without the second sequence of '87' (Table 4: optional)"),
        ("D_BPP_C", package("C", False, [100], [8]), False, "short TLVs, no transactionId in the answer"),
    ]
    rows = []
    for symbol, value, with_tid, comment in shapes:
        segments, whole = segments_of(value)
        members = (tlv("80", tid) if with_tid else b"") + whole
        response = tlv("BF3A", tlv("A0", members))
        spec.decode("GetBoundProfilePackageResponseEsipa", response)
        out.blob(symbol, response, f"GetBoundProfilePackageResponseEsipa: a package {comment}")
        flat = b"".join(segments)
        out.blob(symbol + "_SEGMENTS", flat, f"its segments of SGP.22 v2.7 clause 2.5.5, one behind the other")
        out.lines.append(f"static const uint16_t {symbol}_LENGTHS[] = {{ {', '.join(str(len(s)) + 'u' for s in segments)} }};")
        rows.append(symbol)
    out.lines.append("#define ESIPA_DL_PACKAGES(X) \\")
    out.lines.append(" \\\n".join(f"    X({s}, {s}_SEGMENTS, {s}_LENGTHS)" for s in rows))
    out.lines.append("")
    out.blob("D_BPP_TID", tid, "the TransactionID of the packages' answers")
    # An answer with a member of a later version behind the package (EXTENSIBILITY IMPLIED), and the error alternative.
    segments, whole = segments_of(package("D", False, [64], [8]))
    out.blob("D_BPP_LATER", tlv("BF3A", tlv("A0", tlv("80", tid) + whole + tlv("9F7F", b"\x01\x02"))),
             "GetBoundProfilePackageResponseEsipa: a package and a member '9F7F' behind it, passed over")
    out.blob("D_BPP_LATER_SEGMENTS", b"".join(segments), "its segments")
    out.lines.append(f"static const uint16_t D_BPP_LATER_LENGTHS[] = {{ {', '.join(str(len(s)) + 'u' for s in segments)} }};")
    errors = member(parsed, "GetBoundProfilePackageResponseEsipa", "getBoundProfilePackageErrorEsipa")["named-numbers"]
    rows = []
    for name, value in errors.items():
        symbol = f"D_BPP_ERROR_{c_name(name)}"
        out.blob(symbol, enc("GetBoundProfilePackageResponseEsipa", ("getBoundProfilePackageErrorEsipa", value)),
                 f"GetBoundProfilePackageResponseEsipa: getBoundProfilePackageErrorEsipa {name}")
        rows.append(f"    X({symbol}, {value})")
    out.lines.append("#define ESIPA_DL_BPP_ERROR_CASES(X) \\")
    out.lines.append(" \\\n".join(rows))
    out.lines.append("")
    # The faults the cutter refuses.
    small = package("E", False, [64], [8])
    segments, whole = segments_of(small)
    body = whole[len(whole) - len(segments[0]) + 0:]
    faults = [
        ("D_CUT_BAD_OUTER", tlv("BF3B", tlv("A0", whole)), "the answer of another function ('BF3B')"),
        ("D_CUT_BAD_CHOICE", tlv("BF3A", tlv("A1", whole)), "an alternative the type does not have ('A1')"),
        ("D_CUT_BAD_TWO", tlv("BF3A", tlv("81", b"\x01") + tlv("81", b"\x01")), "two alternatives"),
        ("D_CUT_BAD_ERROR", tlv("BF3A", tlv("81", b"\x00\x01")), "an INTEGER that is not DER"),
        ("D_CUT_BAD_ERROR_LONG", tlv("BF3A", tlv("81", b"\x01" * 9)), "an INTEGER of nine octets"),
        ("D_CUT_BAD_NO_PACKAGE", tlv("BF3A", tlv("A0", tlv("80", tid))), "no boundProfilePackage"),
        ("D_CUT_BAD_BEFORE", tlv("BF3A", tlv("A0", tlv("9F7F", b"\x01") + whole)), "a member nobody names before the package"),
        ("D_CUT_BAD_TID", tlv("BF3A", tlv("A0", tlv("80", b"") + whole)), "an empty transactionId (SIZE(1..16))"),
        ("D_CUT_BAD_TID_LONG", tlv("BF3A", tlv("A0", tlv("80", bytes(17)) + whole)), "a transactionId of 17 octets"),
        ("D_CUT_BAD_TID_TWICE", tlv("BF3A", tlv("A0", tlv("80", tid) + tlv("80", tid) + whole)), "transactionId twice"),
        ("D_CUT_BAD_MEMBER", tlv("BF3A", tlv("A0", tlv("BF36", tlv("BF23", b"\x01") + tlv("A0", tlv("87", b"\x01")) + tlv("30", b"\x01")))),
         "a member of the package that is none of its sequences"),
        ("D_CUT_BAD_OVER_SEQ", tlv("BF3A", tlv("A0", tlv("BF36", tlv("BF23", b"\x01") + bytes([0xA1, 0x05, 0x88, 0x01, 0x00])))),
         "a sequence longer than the package"),
        ("D_CUT_BAD_OVER_TLV", tlv("BF3A", tlv("A0", tlv("BF36", tlv("BF23", b"\x01") + tlv("A1", bytes([0x88, 0x05, 0x00]))))),
         "a TLV longer than its sequence"),
        ("D_CUT_BAD_BIG", tlv("BF3A", tlv("A0", tlv("BF36", tlv("BF23", b"\x01") + tlv("A3", tlv("86", bytes(1021)))))),
         "an '86' of 1,021 octets of value (clause 2.5.3: 1,020 with tag and length)"),
        ("D_CUT_BAD_FIRST_BIG", tlv("BF3A", tlv("A0", tlv("BF36", tlv("BF23", bytes(1100))))), "a first segment beyond 1,028 octets"),
        ("D_CUT_BAD_BEHIND", tlv("BF3A", tlv("A0", whole)) + b"\x00", "an octet behind the answer"),
        ("D_CUT_BAD_CHOICE_SHORT", bytes.fromhex("BF3A05A0028001"), "an alternative shorter than the answer's content"),
        ("D_CUT_BAD_HEAD", bytes.fromhex("BF3A8500000000"), "a length in five octets"),
        ("D_CUT_BAD_INDEFINITE", bytes.fromhex("BF3A80A0800000"), "the indefinite form"),
        ("D_CUT_BAD_OVER_ANSWER", bytes.fromhex("BF3A03A0058000"), "an alternative longer than the answer"),
    ]
    rows = []
    for symbol, data, comment in faults:
        out.blob(symbol, data, f"the cutter refuses: {comment}")
        rows.append(f"    X({symbol})")
    out.lines.append("#define ESIPA_DL_CUT_FAULTS(X) \\")
    out.lines.append(" \\\n".join(rows))
    out.lines.append("")

    # ---- the scripted end to end (tests/test_esipa_e2e.c) ----
    # eim1 as tools/vectors/esipa.py configures it (V_ADD), with indirectProfileDownload [9] (clause 2.11.1.1.1): the start
    # condition of the indirect download (clause 3.2.3.2: "The eIM indicated the support of indirectProfileDownload").
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    def spki(key) -> bytes:
        return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    eim1 = pkg.fixed_key("eim1.example.test", ec.SECP256R1())
    tls_key = pkg.fixed_key("eim-tls.example.test", ec.SECP256R1())
    entry = {"eimId": "eim1.example.test", "eimFqdn": "eim.example.test", "eimIdType": 2, "counterValue": 0, "associationToken": -1,
             "eimPublicKeyData": ("eimPublicKey", spec.decode("SubjectPublicKeyInfo", spki(eim1))),
             "trustedPublicKeyDataTls": ("trustedEimPkTls", spec.decode("SubjectPublicKeyInfo", spki(tls_key))),
             "eimSupportedProtocol": (b"\x80", 1), "euiccCiPKId": pkg.CI_NIST, "indirectProfileDownload": None}
    out.blob("D_ADD", enc("AddInitialEimRequest", {"eimConfigurationDataList": [entry]}),
             "AddInitialEimRequest: eim1 as V_ADD of tools/vectors/esipa.py, with indirectProfileDownload")
    initiate_error = enc("InitiateAuthenticationResponseEsipa", ("initiateAuthenticationErrorEsipa", 3))
    out.blob("D_INITIATE_ERROR", initiate_error, "InitiateAuthenticationResponseEsipa: ciPKIdNotSupported (3)")
    report = enc("HandleNotificationEsipa", ("provideEimPackageResult", {"eidValue": EID, "eimPackageResult": ("profileDownloadTriggerResult", {
        "eimTransactionId": EIM_TX, "profileDownloadTriggerResultData": ("profileDownloadError", {"profileDownloadErrorReason": 127,
                                                                                                 "errorResponse": initiate_error})})}))
    out.blob("D_REPORT_INITIATE", report, "HandleNotificationEsipa: ProfileDownloadTriggerResult profileDownloadError undefinedError, "
             "errorResponse the answer of InitiateAuthentication, eimTransactionId A5A5")
    report = enc("HandleNotificationEsipa", ("provideEimPackageResult", {"eidValue": EID, "eimPackageResult": ("profileDownloadTriggerResult", {
        "eimTransactionId": EIM_TX, "profileDownloadTriggerResultData": ("profileDownloadError", {"profileDownloadErrorReason": 127})})}))
    out.blob("D_REPORT_PLAIN", report, "HandleNotificationEsipa: ProfileDownloadTriggerResult undefinedError with no errorResponse, eimTransactionId A5A5")

    def provide(symbol: str, result, comment: str) -> None:
        out.blob(symbol, enc("ProvideEimPackageResult", {"eidValue": EID, "eimPackageResult": result}), comment)

    provide("D_PROVIDE_INVALID", ("eimPackageResultResponseError", {"eimTransactionId": EIM_TX, "eimPackageResultErrorCode": 1}),
            "ProvideEimPackageResult: eimPackageResultResponseError invalidPackageFormat, eimTransactionId A5A5")
    provide("D_PROVIDE_UNKNOWN", ("eimPackageResultResponseError", {"eimTransactionId": EIM_TX, "eimPackageResultErrorCode": 2}),
            "ProvideEimPackageResult: eimPackageResultResponseError unknownPackage, eimTransactionId A5A5")
    # An InitiateAuthenticationOkEsipa without ctxParams1 (which this IPAe does not make): the download stops, the result follows.
    ok = {"transactionId": tid, "serverSigned1": {"transactionId": tid, "euiccChallenge": bytes(16), "serverAddress": "SMDP.EXAMPLE.TEST",
                                                   "serverChallenge": bytes(16)},
          "serverSignature1": bytes(64), "euiccCiPKIdentifierToBeUsed": pkg.CI_NIST,
          "serverCertificate": spec.decode("Certificate", (pkg.IDENTITY / "CERT_EUICC_SIG_NIST.der").read_bytes())
          if (pkg.IDENTITY / "CERT_EUICC_SIG_NIST.der").exists() else None}
    if ok["serverCertificate"] is None:
        del ok["serverCertificate"]
    else:
        out.blob("D_INITIATE_NO_CTX", enc("InitiateAuthenticationResponseEsipa", ("initiateAuthenticationOkEsipa", ok)),
                 "InitiateAuthenticationResponseEsipa: initiateAuthenticationOkEsipa without ctxParams1")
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
