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

"""UrdOS: the vectors of tests/test_emergency.c (tests/vectors/emergency.inc), written by a second implementation.

The second implementation is asn1tools on the ASN.1 module of GSMA SGP.32 v1.3 with the modules it imports from (SGP.22
version 2 and PKIX, as pySim has them), loaded as tools/vectors/eim_codec.py loads them. Every value is encoded and
decoded again and compared with what went in (eim_codec.Reference).

What is written:
  - EnableEmergencyProfileRequest and DisableEmergencyProfileRequest (clauses 5.9.22, 5.9.23, 'BF5B' and 'BF5C') with
    refreshFlag FALSE and TRUE;
  - one response for every named number of enableEmergencyProfileResult and disableEmergencyProfileResult, in the
    module's order, so that the test holds every answer of the card to the module's octets and enumerates the rows;
  - the SGP.32 form of StoreMetadataRequest with ecallIndication TRUE (clause 5.5), and EuiccMemoryResetResponse with
    resetResult ecallActive (clause 5.9.5).

Usage:
    emergency.py <pySim's esim/asn1/rsp folder> <SGP.32-v1.3.asn1> [tests/vectors/emergency.inc]
    emergency.py --check <the two inputs> tests/vectors/emergency.inc     (exit 1 when the file is not what is written)
"""

from __future__ import annotations

import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import eim_codec  # noqa: E402  (the loader and the round trip: one home)

# The tests' card (tests/support.h): the image's profile in slot 0, enabled; the second profile in slot 2, disabled.
ICCID_1 = bytes.fromhex("988802214365870921F3")
ICCID_2 = bytes.fromhex("988802214365870931F1")
OID = "2.999.10.1"
ADDRESS = "smdp.example.test"

FUNCTIONS = [
    ("ENABLE", "EnableEmergencyProfileRequest", "EnableEmergencyProfileResponse", "enableEmergencyProfileResult"),
    ("DISABLE", "DisableEmergencyProfileRequest", "DisableEmergencyProfileResponse", "disableEmergencyProfileResult"),
]


def named_numbers(parsed, type_name: str, member: str) -> list[tuple[str, int]]:
    for m in parsed["SGP32Definitions"]["types"][type_name]["members"]:
        if m is not None and m["name"] == member:
            return [(name, int(value)) for name, value in m["named-numbers"].items()]
    sys.exit(f"{type_name}.{member} is not in the module")


def build(pysim_rsp: pathlib.Path, sgp32: pathlib.Path) -> str:
    spec, parsed = eim_codec.load(pysim_rsp, sgp32)
    ref = eim_codec.Reference(spec)
    hexs = eim_codec.hexs
    lines = [
        C_HEADER + "/*",
        " * UrdOS tests: the vectors of tests/test_emergency.c. Written by tools/vectors/emergency.py; not edited by hand.",
        " *",
        " * The octets are asn1tools' own, from the ASN.1 module of GSMA SGP.32 v1.3 and the modules it imports from (SGP.22",
        " * version 2 and PKIX, as pySim has them), each value decoded again and compared with what went in.",
        " */",
        "",
    ]

    def table(kind: str, name: str, rows: list[str]) -> None:
        lines.append(f"static const {kind} {name}[] = {{")
        lines.extend(f"    {row}," for row in rows)
        lines.append("};")
        lines.append(f"static const unsigned {name}_COUNT = {len(rows)}u;")
        lines.append("")

    requests = []
    for name, request, _response, _member in FUNCTIONS:
        for flag in (False, True):
            requests.append(f'{{ "{name}_{"REFRESH" if flag else "NOW"}", {hexs(ref.encode(request, {"refreshFlag": flag}))} }}')
    lines.append("typedef struct { const char *name; const char *hex; } vec_request;")
    table("vec_request", "VEC_REQUESTS", requests)

    answers = []
    for name, _request, response, member in FUNCTIONS:
        for code_name, value in named_numbers(parsed, response, member):
            answers.append(f'{{ "{name}", "{code_name}", {value}u, {hexs(ref.encode(response, {member: value}))} }}')
    lines.append("typedef struct { const char *set; const char *name; unsigned value; const char *hex; } vec_answer;")
    table("vec_answer", "VEC_ANSWERS", answers)

    # The other functions the tests send beside the two (the IPA's functions of clauses 5.9.15 to 5.9.17 and SGP.22 v2.7's
    # ES10c.EnableProfile), each request and the answers the tests expect, by name.
    others = [
        ("IMMEDIATE_NOW", ref.encode("ImmediateEnableRequest", {"refreshFlag": False})),
        ("ROLLBACK_NOW", ref.encode("ProfileRollbackRequest", {"refreshFlag": False})),
        ("CONFIGURE_ALL", ref.encode("ConfigureImmediateProfileEnablingRequest",
                                     {"immediateEnableFlag": None, "defaultSmdpOid": OID, "defaultSmdpAddress": ADDRESS})),
        ("ENABLE_ICCID_2", ref.encode("EnableProfileRequest", {"profileIdentifier": ("iccid", ICCID_2), "refreshFlag": False})),
        ("ENABLE_ICCID_1", ref.encode("EnableProfileRequest", {"profileIdentifier": ("iccid", ICCID_1), "refreshFlag": False})),
        ("DISABLE_ICCID_2", ref.encode("DisableProfileRequest", {"profileIdentifier": ("iccid", ICCID_2), "refreshFlag": False})),
    ]
    lines.append("static const vec_request VEC_OTHER_REQUESTS[] = {")
    lines.extend(f'    {{ "{name}", {hexs(octets)} }},' for name, octets in others)
    lines.append("};")
    lines.append(f"static const unsigned VEC_OTHER_REQUESTS_COUNT = {len(others)}u;")
    lines.append("")
    other_answers = [
        ("IMMEDIATE", "undefinedError", ref.encode("ImmediateEnableResponse", {"immediateEnableResult": 127})),
        ("IMMEDIATE", "ok", ref.encode("ImmediateEnableResponse", {"immediateEnableResult": 0})),
        ("CONFIGURE", "ok", ref.encode("ConfigureImmediateProfileEnablingResponse", {"configImmediateEnableResult": 0})),
        ("ENABLE_PROFILE", "ok", ref.encode("EnableProfileResponse", {"enableResult": 0})),
        ("ENABLE_PROFILE", "disallowedByPolicy", ref.encode("EnableProfileResponse", {"enableResult": 3})),
        ("ENABLE_PROFILE", "undefinedError", ref.encode("EnableProfileResponse", {"enableResult": 127})),
        ("DISABLE_PROFILE", "undefinedError", ref.encode("DisableProfileResponse", {"disableResult": 127})),
    ]
    lines.append("typedef struct { const char *set; const char *name; const char *hex; } vec_other;")
    lines.append("static const vec_other VEC_OTHER_ANSWERS[] = {")
    lines.extend(f'    {{ "{set_name}", "{name}", {hexs(octets)} }},' for set_name, name, octets in other_answers)
    lines.append("};")
    lines.append(f"static const unsigned VEC_OTHER_ANSWERS_COUNT = {len(other_answers)}u;")
    oid_object = ref.encode("ConfigureImmediateProfileEnablingRequest", {"defaultSmdpOid": OID})
    lines.append(f"static const char VEC_OID_CONTENT[] = {hexs(oid_object[5:])};")
    lines.append(f'static const char VEC_ADDRESS[] = "{ADDRESS}";')
    lines.append("")

    # resetResult ecallActive alone, the answer of an eUICCMemoryReset while the Emergency Profile is enabled.
    reset = ref.encode("EuiccMemoryResetResponse", {"resetResult": 104})
    reset_request = ref.encode("EuiccMemoryResetRequest", {"resetOptions": (b"\x80", 1)})
    lines.append(f"static const char VEC_RESET_REQUEST[] = {hexs(reset_request)};")
    lines.append(f"static const char VEC_RESET_ECALL_ACTIVE[] = {hexs(reset)};")
    lines.append("")
    lines.append(f"/* {ref.count} values encoded and read back. */")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    check = len(argv) == 5 and argv[1] == "--check"
    args = argv[2:] if check else argv[1:]
    if len(args) not in (2, 3) or (check and len(args) != 3):
        print(__doc__)
        return 2
    text = build(pathlib.Path(args[0]), pathlib.Path(args[1]))
    if check:
        if pathlib.Path(args[2]).read_text(encoding="utf-8") != text:
            print(f"{args[2]} is not what tools/vectors/emergency.py writes")
            return 1
        return 0
    if len(args) == 3:
        pathlib.Path(args[2]).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
