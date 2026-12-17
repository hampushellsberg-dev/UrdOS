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

"""UrdOS: the vectors of tests/test_psmo.c (tests/vectors/psmo.inc), written by a second implementation.

The second implementation is asn1tools on the ASN.1 module of GSMA SGP.32 v1.3 with the modules it imports from, loaded
as tools/vectors/eim_codec.py loads them (its `load`, which puts SGP.22 v2.7's ProfileInfoListRequest in place of
pySim's). Every value is encoded and decoded again and compared with what went in (eim_codec.Reference), because
asn1tools drops a member its module does not have without a word.

What is written:
  - the requests of the six IPA functions (clauses 5.9.15 to 5.9.17, 5.9.20, 5.9.21, 5.9.24) the tests send;
  - one response for every named number of each of their result types, so that the test holds every answer of the
    card to the module's octets;
  - the packages of the scenarios of tests/test_psmo.c (EuiccPackageRequest, psmoList, clause 2.11.1.1.3) and for
    each the EuiccPackageResultDataSigned the card owes (clause 2.11.2.1) under a fixed head (eimId "eim1",
    counterValue 1, seqNumber 7). Which result code a scenario owes is UrdOS's reading of clauses 3.4.1 to 3.4.7;
    the octets of it are asn1tools'. The eimSignature is 64 octets of '5A': no signature is checked by the PSMOs.

Usage:
    psmo.py <pySim's esim/asn1/rsp folder> <SGP.32-v1.3.asn1> [tests/vectors/psmo.inc]
    psmo.py --check <the two inputs> tests/vectors/psmo.inc     (exit 1 when the file is not what is written)
"""

from __future__ import annotations

import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import eim_codec  # noqa: E402  (the loader and the round trip of the codec's vectors: one home)

# The tests' card (tests/support.h): the image's profile in slot 0, enabled; the second profile in slot 2, disabled.
ICCID_1 = bytes.fromhex("988802214365870921F3")
ICCID_2 = bytes.fromhex("988802214365870931F1")
ICCID_NONE = bytes.fromhex("988802214365870991F9")
AID_1 = bytes.fromhex("A0000005591010FFFFFFFF8900001000")
AID_2 = bytes.fromhex("A0000005591010FFFFFFFF8900001200")
EID = bytes.fromhex("89049032858200000100000000000147")
OID = "2.999.10.1"
ADDRESS = "smdp.example.test"
HEAD = {"eimId": "eim1", "counterValue": 1, "seqNumber": 7}

# Every named number of the six result types, in the module's order: SET name of urdos/eim_codec.h, the type, the member.
ANSWERS = [
    ("IMMEDIATE_ENABLE", "ImmediateEnableResponse", "immediateEnableResult"),
    ("PROFILE_ROLLBACK", "ProfileRollbackResponse", "cmdResult"),
    ("IMMEDIATE_ENABLING", "ConfigureImmediateProfileEnablingResponse", "configImmediateEnableResult"),
    ("EXECUTE_FALLBACK", "ExecuteFallbackMechanismResponse", "executeFallbackMechanismResult"),
    ("RETURN_FROM_FALLBACK", "ReturnFromFallbackResponse", "returnFromFallbackResult"),
]


def named_numbers(parsed, type_name: str, member: str) -> list[tuple[str, int]]:
    """The named numbers of an INTEGER member of a SEQUENCE of the SGP.32 module, as the module lists them."""
    for m in parsed["SGP32Definitions"]["types"][type_name]["members"]:
        if m is not None and m["name"] == member:
            return [(name, int(value)) for name, value in m["named-numbers"].items()]
    sys.exit(f"{type_name}.{member} is not in the module")


def package(psmos: list) -> bytes:
    return {"euiccPackageSigned": {"eimId": "eim1", "eidValue": EID, "counterValue": 1, "euiccPackage": ("psmoList", psmos)},
            "eimSignature": b"\x5a" * 64}


def enable(iccid: bytes, rollback: bool = False):
    value = {"iccid": iccid}
    if rollback:
        value["rollbackFlag"] = None
    return ("enable", value)


def info(iccid: bytes, aid: bytes, state: int) -> dict:
    """A profile of the tests' image under the PSMO's default tags (clause 2.11.1.1.3): no metadata, operational."""
    # fallbackAttribute is DEFAULT FALSE: not encoded (X.690 clause 11.5), and named so that the round trip holds it.
    return {"iccid": iccid, "isdpAid": aid, "profileState": state, "profileClass": 2, "fallbackAttribute": False}


# (name, the PSMOs, the results the card owes). The C test sets the same card state up by the scenario's name.
SCENARIOS = [
    ("ENABLE_ROLLBACK", [enable(ICCID_2, True)], [("enableResult", 0)]),
    ("DISABLE_ENABLE", [("disable", {"iccid": ICCID_1}), enable(ICCID_2)], [("disableResult", 0), ("enableResult", 0)]),
    ("ENABLE_NOT_FOUND", [enable(ICCID_NONE)], [("enableResult", 1)]),
    ("ENABLE_NOT_DISABLED", [enable(ICCID_1)], [("enableResult", 2)]),
    ("ENABLE_TWICE", [enable(ICCID_2), enable(ICCID_2)], [("enableResult", 0), ("enableResult", 127)]),
    ("ENABLE_DISABLE", [enable(ICCID_2), ("disable", {"iccid": ICCID_1})], [("enableResult", 0), ("disableResult", 127)]),
    ("ENABLE_LIST", [enable(ICCID_2), ("listProfileInfo", {})], [("enableResult", 0), ("listProfileInfoResult", ("profileInfoListError", 11))]),
    ("DISABLE_NOT_FOUND", [("disable", {"iccid": ICCID_NONE})], [("disableResult", 1)]),
    ("DISABLE_NOT_ENABLED", [("disable", {"iccid": ICCID_2})], [("disableResult", 2)]),
    ("DELETE_DISABLED", [("delete", {"iccid": ICCID_2})], [("deleteResult", 0)]),
    ("DELETE_ENABLED", [("delete", {"iccid": ICCID_1})], [("deleteResult", 2)]),
    ("DELETE_NOT_FOUND", [("delete", {"iccid": ICCID_NONE})], [("deleteResult", 1)]),
    ("DISABLE_DELETE", [("disable", {"iccid": ICCID_1}), ("delete", {"iccid": ICCID_1})], [("disableResult", 0), ("deleteResult", 0)]),
    ("ROLLBACK_DELETE", [enable(ICCID_2, True), ("delete", {"iccid": ICCID_1})], [("enableResult", 0), ("deleteResult", 20)]),
    ("ENABLE_TO_BE_DELETED", [("delete", {"iccid": ICCID_2}), enable(ICCID_2)], [("deleteResult", 0), ("enableResult", 127)]),
    ("LIST_DEFAULT", [("listProfileInfo", {})],
     [("listProfileInfoResult", ("profileInfoListOk", [info(ICCID_1, AID_1, 1), info(ICCID_2, AID_2, 0)]))]),
    ("LIST_BY_ICCID", [("listProfileInfo", {"searchCriteria": ("iccid", ICCID_2)})],
     [("listProfileInfoResult", ("profileInfoListOk", [info(ICCID_2, AID_2, 0)]))]),
    ("LIST_BAD_TAG", [("listProfileInfo", {"tagList": bytes.fromhex("5A9F71")})], [("listProfileInfoResult", ("profileInfoListError", 1))]),
    ("GET_RAT", [("getRAT", {})], [("getRATResult", [])]),
    ("CONFIGURE", [("configureImmediateEnable", {"immediateEnableFlag": None, "defaultSmdpOid": OID, "defaultSmdpAddress": ADDRESS})],
     [("configureImmediateEnableResult", 0)]),
    ("SET_FALLBACK_NOT_ALLOWED", [("setFallbackAttribute", {"iccid": ICCID_2})], [("setFallbackAttributeResult", 2)]),
    ("SET_FALLBACK_NOT_FOUND", [("setFallbackAttribute", {"iccid": ICCID_NONE})], [("setFallbackAttributeResult", 1)]),
    ("UNSET_FALLBACK_NONE", [("unsetFallbackAttribute", {})], [("unsetFallbackAttributeResult", 2)]),
    ("SET_ADDRESS", [("setDefaultDpAddress", {"defaultDpAddress": ADDRESS})], [("setDefaultDpAddressResult", {"setDefaultDpAddressResult": 0})]),
    ("CONFIGURE_THEN_ADDRESS",
     [("configureImmediateEnable", {"immediateEnableFlag": None}), ("setDefaultDpAddress", {"defaultDpAddress": ADDRESS})],
     [("configureImmediateEnableResult", 0), ("setDefaultDpAddressResult", {"setDefaultDpAddressResult": 127})]),
]


def build(pysim_rsp: pathlib.Path, sgp32: pathlib.Path) -> str:
    spec, parsed = eim_codec.load(pysim_rsp, sgp32)
    ref = eim_codec.Reference(spec)
    hexs = eim_codec.hexs
    lines = [
        C_HEADER + "/*",
        " * UrdOS tests: the vectors of tests/test_psmo.c. Written by tools/vectors/psmo.py; not edited by hand.",
        " *",
        " * The octets are asn1tools' own, from the ASN.1 module of GSMA SGP.32 v1.3 and the modules it imports from (SGP.22",
        " * version 2 and PKIX, as pySim has them; ProfileInfoListRequest as SGP.22 v2.7 clause 5.7.15 has it), each value",
        " * decoded again and compared with what went in. Which code a scenario owes is UrdOS's reading of the clauses.",
        " */",
        "",
    ]

    def table(kind: str, name: str, rows: list[str]) -> None:
        lines.append(f"static const {kind} {name}[] = {{")
        lines.extend(f"    {row}," for row in rows)
        lines.append("};")
        lines.append(f"static const unsigned {name}_COUNT = {len(rows)}u;")
        lines.append("")

    # ---- the requests ----
    requests = []
    for name, type_name in (("IMMEDIATE", "ImmediateEnableRequest"), ("ROLLBACK", "ProfileRollbackRequest"),
                            ("EXECUTE", "ExecuteFallbackMechanismRequest"), ("RETURN", "ReturnFromFallbackRequest")):
        for flag in (False, True):
            requests.append(f'{{ "{name}_{"REFRESH" if flag else "NOW"}", {hexs(ref.encode(type_name, {"refreshFlag": flag}))} }}')
    long_oid = "1.3" + ".1" * (32 + 1 - 1)  # content: one octet for 1.3, one for each further arc: 33 octets
    if len(ref.encode("ConfigureImmediateProfileEnablingRequest", {"defaultSmdpOid": long_oid})) != 3 + 2 + 33:
        sys.exit("the long OID is not the length the test needs")
    for name, value in (("CONFIGURE_EMPTY", {}), ("CONFIGURE_FLAG", {"immediateEnableFlag": None}),
                        ("CONFIGURE_ALL", {"immediateEnableFlag": None, "defaultSmdpOid": OID, "defaultSmdpAddress": ADDRESS}),
                        ("CONFIGURE_ADDRESS", {"defaultSmdpAddress": ADDRESS}),
                        ("CONFIGURE_LONG_OID", {"immediateEnableFlag": None, "defaultSmdpOid": long_oid}),
                        ("CONFIGURE_LONG_ADDRESS", {"defaultSmdpAddress": "a" * 256})):
        requests.append(f'{{ "{name}", {hexs(ref.encode("ConfigureImmediateProfileEnablingRequest", value))} }}')
    requests.append(f'{{ "CONNECTIVITY", {hexs(ref.encode("GetConnectivityParametersRequest", {}))} }}')
    lines.append("typedef struct { const char *name; const char *hex; } vec_request;")
    table("vec_request", "VEC_REQUESTS", requests)
    # The content of the OID of CONFIGURE_ALL, as a CERT.DPauth.ECDSA would carry it (urdos_rsp_certificate.oid).
    oid_object = ref.encode("ConfigureImmediateProfileEnablingRequest", {"defaultSmdpOid": OID})
    lines.append(f"static const char VEC_OID_CONTENT[] = {hexs(oid_object[5:])};")
    lines.append(f'static const char VEC_ADDRESS[] = "{ADDRESS}";')
    lines.append("")

    # A Rules Authorisation Table of one rule (SGP.22 v2.7 clause 2.9.2): PPR1 for one operator of the test range, with
    # consent. The card keeps the rules one after the other (urdos/rat.h), the content of the SEQUENCE OF.
    rat = ref.encode("RulesAuthorisationTable", [{"pprIds": (b"\x40", 2), "allowedOperators": [{"mccMnc": bytes.fromhex("00F110")}],
                                                  "pprFlags": (b"\x80", 1)}])
    if rat[0] != 0x30 or rat[1] != len(rat) - 2:
        sys.exit("the table is not one short SEQUENCE OF")
    lines.append(f"static const char VEC_RAT[] = {hexs(rat[2:])};")
    lines.append("")

    # ---- every response ----
    answers = []
    for set_name, type_name, member in ANSWERS:
        for code_name, value in named_numbers(parsed, type_name, member):
            if set_name == "PROFILE_ROLLBACK" and value == 0:
                continue  # ok carries the package result: written by the scenario of the test, not alone
            answers.append(f'{{ "{set_name}", "{code_name}", {value}u, {hexs(ref.encode(type_name, {member: value}))} }}')
    for code_name, value in [(n, int(v)) for n, v in parsed["SGP32Definitions"]["types"]["ConnectivityParametersError"]["named-numbers"].items()]:
        answers.append(f'{{ "CONNECTIVITY", "{code_name}", {value}u, '
                       f'{hexs(ref.encode("GetConnectivityParametersResponse", ("connectivityParametersError", value)))} }}')
    lines.append("typedef struct { const char *set; const char *name; unsigned value; const char *hex; } vec_answer;")
    table("vec_answer", "VEC_ANSWERS", answers)

    # ---- the ISD-R's calls into psmo.c and eim_config.c: request and answer ----
    hooks = []
    for name, request_type, request, answer_type, answer in (
            ("SET_DP_SGP32_OK", "SetDefaultDpAddressRequest", {"defaultDpAddress": ADDRESS}, "SetDefaultDpAddressResponse", {"setDefaultDpAddressResult": 0}),
            ("SET_DP_SGP32_REFUSED", "SetDefaultDpAddressRequest", {"defaultDpAddress": ADDRESS}, "SetDefaultDpAddressResponse",
             {"setDefaultDpAddressResult": 127}),
            # resetImmediateEnableConfig alone: nothing deleted, the configuration reset (clause 5.9.5).
            ("RESET_IEC", "EuiccMemoryResetRequest", {"resetOptions": (b"\x02", 7)}, "EuiccMemoryResetResponse",
             {"resetResult": 1, "resetImmediateEnableConfigResult": 0}),
            # resetEimConfigData alone with an eIM configured.
            ("RESET_EIM", "EuiccMemoryResetRequest", {"resetOptions": (b"\x04", 6)}, "EuiccMemoryResetResponse", {"resetResult": 1, "resetEimResult": 0}),
            # deleteFieldLoadedTestProfiles with no test profile: nothing deleted, and the rollback's grant reset (page 130).
            ("RESET_TEST_PROFILES", "EuiccMemoryResetRequest", {"resetOptions": (b"\x40", 2)}, "EuiccMemoryResetResponse", {"resetResult": 1})):
        hooks.append(f'{{ "{name}", {hexs(ref.encode(request_type, request))}, {hexs(ref.encode(answer_type, answer))} }}')
    lines.append("typedef struct { const char *name; const char *request; const char *answer; } vec_hook;")
    table("vec_hook", "VEC_HOOKS", hooks)

    # ---- the scenarios ----
    rows = []
    for name, psmos, results in SCENARIOS:
        request = ref.encode("EuiccPackageRequest", package(psmos))
        data = ref.encode("EuiccPackageResultDataSigned", {**HEAD, "euiccResult": results})
        rows.append(f'{{ "{name}", {len(psmos)}u, {hexs(request)}, {hexs(data)} }}')
    lines.append("typedef struct { const char *name; unsigned operations; const char *package; const char *result; } vec_scenario;")
    table("vec_scenario", "VEC_SCENARIOS", rows)
    lines.append(f"/* {ref.count} values encoded and read back. */")
    return "\n".join(lines) + "\n"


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
        return 0 if target.read_text(encoding="utf-8") == text else 1
    target.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
