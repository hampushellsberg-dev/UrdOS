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

"""UrdOS: the vectors of tests/test_esipa_inject.c (tests/vectors/esipa_inject.inc), written by a second implementation.

eIM Package Injection (GSMA SGP.32 v1.3 clauses 3.1.1.2 and 5.14.4, ipaInjectHttps): the eIM is the HTTP client and calls
ESipa.TransferEimPackage on the IPA; the request body is one EsipaMessageFromEimToIpa (transferEimPackageRequest 'BF4E'),
the response body one EsipaMessageFromIpaToEim (transferEimPackageResponse 'BF4E'), clause 6.1.1. Every alternative of
TransferEimPackageRequest (4 of 4) and the alternatives of TransferEimPackageResponse the IPAe writes (the results wrapped,
eimPackageReceivedWithCid and eimPackageErrorWithCid with either correlationId and each EimPackageResultErrorCode, 3 of 3)
are encoded here with asn1tools on the SGP.32 v1.3 module (with pySim's SGP.22 modules, the loader of
tools/vectors/eim_codec.py) and decoded back.

Usage:
    esipa_inject.py <pySim's esim/asn1/rsp folder> <SGP.32-v1.3.asn1> [tests/vectors/esipa_inject.inc]
    esipa_inject.py --check <the two inputs> tests/vectors/esipa_inject.inc     (exit 1 when the file is not what is written)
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
SIGNATURE = bytes(range(64))
ERRORS = (("INVALID_PACKAGE_FORMAT", 1), ("UNKNOWN_PACKAGE", 2), ("UNDEFINED_ERROR", 127))


def build(pysim_rsp: pathlib.Path, sgp32: pathlib.Path) -> str:
    spec, _parsed = pkg.codec.load(pysim_rsp, sgp32)
    types = spec.modules["SGP32Definitions"]
    out = pkg.Out()
    out.lines[0] = C_HEADER + "/* Written by tools/vectors/esipa_inject.py; do not edit. */"

    def enc(type_name: str, value) -> bytes:
        data = types[type_name].encode(value)
        if types[type_name].encode(types[type_name].decode(data)) != data:
            sys.exit(f"{type_name}: does not come back from the module as it went in")
        return data

    def request(alternative: str, value) -> bytes:
        body = enc("EsipaMessageFromEimToIpa", ("transferEimPackageRequest", (alternative, value)))
        if body != enc("TransferEimPackageRequest", (alternative, value)):
            sys.exit("EsipaMessageFromEimToIpa is not the bare TransferEimPackageRequest")
        return body

    def response(alternative: str, value) -> bytes:
        body = enc("EsipaMessageFromIpaToEim", ("transferEimPackageResponse", (alternative, value)))
        if body != enc("TransferEimPackageResponse", (alternative, value)):
            sys.exit("EsipaMessageFromIpaToEim is not the bare TransferEimPackageResponse")
        return body

    # -- the requests: each alternative of TransferEimPackageRequest (clause 5.14.4 Table 18), 4 of 4
    signed = {"eimId": "eim.example", "eidValue": EID, "counterValue": 7, "eimTransactionId": TID,
              "euiccPackage": ("psmoList", [("listProfileInfo", {})])}
    package = {"euiccPackageSigned": signed, "eimSignature": SIGNATURE}
    out.blob("I_REQ_PACKAGE", request("euiccPackageRequest", package), "transferEimPackageRequest: euiccPackageRequest")
    out.blob("I_PACKAGE", types["EuiccPackageRequest"].encode(package), "  its EuiccPackageRequest whole")
    data = {"tagList": bytes.fromhex("80BF20"), "eimTransactionId": TID}
    out.blob("I_REQ_DATA", request("ipaEuiccDataRequest", data), "transferEimPackageRequest: ipaEuiccDataRequest (tagList 80 BF20)")
    out.blob("I_REQ_ACKS", request("eimAcknowledgements", [1, 2, 300]), "transferEimPackageRequest: eimAcknowledgements 1, 2, 300")
    out.blob("I_ACKS", types["EimAcknowledgements"].encode([1, 2, 300]), "  its EimAcknowledgements whole")
    out.blob("I_REQ_ACKS_EMPTY", request("eimAcknowledgements", []), "transferEimPackageRequest: eimAcknowledgements, none")
    trigger = {"profileDownloadData": ("activationCode", "1$smdp.example.com$MATCHING"), "eimTransactionId": TID}
    out.blob("I_REQ_TRIGGER", request("profileDownloadTriggerRequest", trigger), "transferEimPackageRequest: profileDownloadTriggerRequest")
    out.blob("I_REQ_TRIGGER_EMPTY", request("profileDownloadTriggerRequest", {}), "transferEimPackageRequest: an empty trigger")
    # Not a TransferEimPackageRequest: the GetEimPackageResponse of the same package ('BF4F'), and an alternative of a later
    # version inside 'BF4E' (EXTENSIBILITY IMPLIED, clause 6.3): unknownPackage (clause 5.14.4).
    out.blob("I_REQ_GET", types["GetEimPackageResponse"].encode(("euiccPackageRequest", package)), "a GetEimPackageResponse, not a request")
    out.blob("I_REQ_LATER", bytes.fromhex("BF4E05BF5F020500"), "'BF4E' around '[95]' of a later version")

    # -- the responses the IPAe writes (clause 5.14.4 Table 19)
    for name, alternative, value, comment in (
        ("I_RSP_RECEIVED_TID", "eimPackageReceivedWithCid", {"correlationId": ("eimTransactionId", TID)}, "eimPackageReceivedWithCid, eimTransactionId"),
        ("I_RSP_RECEIVED_EID", "eimPackageReceivedWithCid", {"correlationId": ("eidValue", EID)}, "eimPackageReceivedWithCid, the EID"),
    ):
        out.blob(name, response(alternative, value), "transferEimPackageResponse: " + comment)
    for symbol, code in ERRORS:
        out.number("I_ERROR_" + symbol, code, f"EimPackageResultErrorCode {symbol.lower()}")
        out.blob(f"I_RSP_ERROR_{symbol}_TID", response("eimPackageErrorWithCid", {"correlationId": ("eimTransactionId", TID),
                                                                                   "eimPackageError": code}),
                 f"transferEimPackageResponse: eimPackageErrorWithCid {code}, eimTransactionId")
        out.blob(f"I_RSP_ERROR_{symbol}_EID", response("eimPackageErrorWithCid", {"correlationId": ("eidValue", EID),
                                                                                   "eimPackageError": code}),
                 f"transferEimPackageResponse: eimPackageErrorWithCid {code}, the EID")
    # The table is the module's whole list of named numbers (read from the parsed module, not from asn1tools' coder).
    named = _parsed["SGP32Definitions"]["types"]["EimPackageResultErrorCode"]["named-numbers"]
    if sorted(named.values()) != sorted(code for _s, code in ERRORS):
        sys.exit(f"EimPackageResultErrorCode has {named}, the table {ERRORS}")
    out.number("I_ERRORS", len(ERRORS), "the named numbers of EimPackageResultErrorCode")
    # A result wrapped: the eUICC's EuiccPackageResult (an unsigned error, the shortest) and an IpaEuiccDataResponse.
    result = ("euiccPackageErrorUnsigned", {"eimId": "eim.example", "eimTransactionId": TID, "associationToken": 5})
    out.blob("I_RESULT", types["EuiccPackageResult"].encode(result), "an EuiccPackageResult (euiccPackageErrorUnsigned)")
    out.blob("I_RSP_RESULT", response("euiccPackageResult", result), "transferEimPackageResponse: that euiccPackageResult")
    data_response = ("ipaEuiccData", {"defaultSmdpAddress": "smdp.example.com"})
    out.blob("I_DATA", enc("IpaEuiccDataResponse", data_response), "an IpaEuiccDataResponse (defaultSmdpAddress)")
    out.blob("I_RSP_DATA", response("ipaEuiccDataResponse", data_response), "transferEimPackageResponse: that ipaEuiccDataResponse")
    out.blob("I_TID", TID, "the eimTransactionId of the vectors")
    out.blob("I_EID", EID, "the EID of the vectors")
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
