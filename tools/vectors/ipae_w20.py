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

"""UrdOS: the vectors of tests/test_ipae_w20.c (tests/vectors/ipae_w20.inc), written by a second implementation.

GetEimPackageRequest with notifyStateChange, stateChangeCause and rPLMN (GSMA SGP.32 v1.3 clause 5.14.5 Table 20,
clause 6.3.2.6), each value encoded by asn1tools on the SGP.32 v1.3 module with the modules it imports (the loader of
tools/vectors/eim_codec.py) and read back; StateChangeCause's named numbers are read from the module itself, so the C
test holds URDOS_IPAE_CAUSES to the module and not to a transcription of it.

Usage:
    ipae_w20.py <pySim's esim/asn1/rsp folder> <SGP.32-v1.3.asn1> [tests/vectors/ipae_w20.inc]
    ipae_w20.py --check <the two inputs> tests/vectors/ipae_w20.inc     (exit 1 when the file is not what is written)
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
codec = pkg.codec

EID = pkg.EID
PLMN = bytes([0x00, 0xF1, 0x10])  # MCC 001, MNC 01 as TS 24.008 clause 10.5.1.3 codes them


def build(pysim_rsp: pathlib.Path, sgp32: pathlib.Path) -> str:
    spec, parsed = codec.load(pysim_rsp, sgp32)
    out = pkg.Out()
    out.lines[0] = C_HEADER + "/* Written by tools/vectors/ipae_w20.py; do not edit. */"

    def enc(type_name: str, value) -> bytes:
        data = spec.encode(type_name, value)
        if spec.encode(type_name, spec.decode(type_name, data)) != data:
            sys.exit(f"{type_name}: does not come back from the module as it went in")
        return data

    causes = codec.named_numbers(parsed, "StateChangeCause")
    if not causes:
        sys.exit("StateChangeCause has no named numbers in the module")
    out.number("W20_CAUSES", len(causes), "StateChangeCause: the named numbers of the module")
    out.lines.append("static const struct { const char *name; unsigned value; } W20_CAUSE_ROWS[] = {")
    for name, value in causes:
        out.lines.append(f'    {{ "{name}", {value}u }},')
    out.lines.append("};")
    out.blob("W20_GET_PLAIN", enc("GetEimPackageRequest", {"eidValue": EID}), "GetEimPackageRequest: the EID alone")
    out.blob("W20_GET_PLMN", enc("GetEimPackageRequest", {"eidValue": EID, "rPLMN": PLMN}), "GetEimPackageRequest: the EID and rPLMN 001-01")
    for name, value in causes:
        out.blob(f"W20_GET_CAUSE_{value}", enc("GetEimPackageRequest", {"eidValue": EID, "notifyStateChange": None, "stateChangeCause": value}),
                 f"GetEimPackageRequest: notifyStateChange, stateChangeCause {name}({value})")
        out.blob(f"W20_GET_CAUSE_PLMN_{value}",
                 enc("GetEimPackageRequest", {"eidValue": EID, "notifyStateChange": None, "stateChangeCause": value, "rPLMN": PLMN}),
                 f"GetEimPackageRequest: notifyStateChange, stateChangeCause {name}({value}), rPLMN 001-01")
    out.blob("W20_PLMN", PLMN, "MCC 001, MNC 01 (TS 24.008 clause 10.5.1.3)")
    # tests/test_esipa_e2e.c's V_GOT_DATA ('84', 'A8', 'BF20', 'A0'; tools/vectors/esipa.py) answered with every item built:
    # the notificationsList too, empty on the tests' card (clause 2.11.1.2: "the IPA SHALL return the notificationsList ...
    # containing all Notifications stored in the eUICC"), the rest as V_PROVIDE_DATA has it.
    info1 = {"svn": bytes([2, 7, 0]), "euiccCiPKIdListForVerification": [pkg.CI_NIST, pkg.CI_BRP],
             "euiccCiPKIdListForSigning": [pkg.CI_NIST, pkg.CI_BRP]}
    capabilities = {"ipaFeatures": (b"\xD8", 5), "ipaSupportedProtocols": (b"\xF0", 4)}
    data = {"notificationsList": [], "euiccInfo1": info1, "associationToken": 1, "eimTransactionId": bytes.fromhex("77"),
            "ipaCapabilities": capabilities}
    out.blob("W20_PROVIDE_DATA", enc("ProvideEimPackageResult", {"eidValue": EID, "eimPackageResult": ("ipaEuiccDataResponse", ("ipaEuiccData", data))}),
             "ProvideEimPackageResult: V_PROVIDE_DATA with the empty notificationsList the request's 'A0' asks for")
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
