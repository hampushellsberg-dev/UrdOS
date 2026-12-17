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

"""UrdOS: the vectors of tests/test_enterprise.c and tests/test_e4e.c (tests/vectors/enterprise.inc, tests/vectors/e4e.inc),
written by a second implementation: asn1tools on pySim's SGP.22 v3 module (pySim/esim/asn1/rsp_v3/rsp.asn, with the PKIX
modules of its rsp folder and the PEDefinitions of its saip folder), each value encoded and decoded again and compared with
what went in.

What is written: EnterpriseConfiguration of SGP.22 v3.1 clause 2.4a.1.7 (each with what the card has to read of it: the
rules, their bits, the count, the OID's length), configurations asn1tools refuses or that break the type's bounds; every
alternative of E4ERequest (clause 5.11.3) and E4EResponse with each E4EResultCode and each resultData alternative the card
writes; and the values of E4EResultCode read from the module.

Usage:
    enterprise.py <pySim's esim/asn1 folder> <tests/vectors folder>
    enterprise.py --check <pySim's esim/asn1 folder> <tests/vectors folder>   (exit 1 when a file is not what is written)
"""

from __future__ import annotations

import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

OID_A = "1.3.6.1.4.1.32473.1"
OID_B = "1.3.6.1.4.1.32473.2"
# RFC 5612's enterprise number for documentation (32473): test identifiers only.
ICCID_1 = bytes.fromhex("988802214365870921F3")
ICCID_2 = bytes.fromhex("988802214365870931F1")
ASN1 = pathlib.Path(".")


def module_files(asn1: pathlib.Path) -> list[str]:
    files = [asn1 / "rsp_v3" / "rsp.asn", asn1 / "rsp" / "PKIX1Explicit88.asn", asn1 / "rsp" / "PKIX1Implicit88.asn"]
    files += sorted((asn1 / "saip").glob("*.asn"))
    return [str(f) for f in files]


def compiled(asn1: pathlib.Path):
    import asn1tools

    return asn1tools.compile_files(module_files(asn1), "der")


def result_codes(asn1: pathlib.Path) -> dict:
    """E4EResultCode's named numbers as the module text has them."""
    import asn1tools

    for module in asn1tools.parse_files(module_files(asn1)).values():
        if "E4EResultCode" in module["types"]:
            return dict(module["types"]["E4EResultCode"]["named-numbers"])
    sys.exit("E4EResultCode is not in the module")


def as_bd(octets: bytes) -> bytes:
    """EnterpriseConfiguration as StoreMetadataRequest and ProfileInfo carry it: [29], 'BD' (an implicit tag on the SEQUENCE)."""
    if octets[0] != 0x30:
        sys.exit("EnterpriseConfiguration is not a SEQUENCE")
    return b"\xBD" + octets[1:]


def round_trip(spec, name: str, value) -> bytes:
    octets = spec.encode(name, value)
    if spec.decode(name, octets) != value:
        sys.exit(f"{name}: {value} does not read back")
    return octets


def bits(mask: int) -> tuple[bytes, int]:
    """A BIT STRING with named bits as asn1tools takes it: no trailing zero bit (X.690 clause 11.2.2)."""
    count = mask.bit_length()
    value = 0
    for n in range(count):
        if mask & (1 << n):
            value |= 0x80 >> n
    return (bytes([value]) if count else b""), count


def enterprise(spec) -> str:
    rows = []
    configs = [
        ("PLAIN_A", OID_A, "Example Enterprise", None),
        ("PLAIN_B", OID_B, "Other Enterprise", None),
        ("RULES_A_NONE", OID_A, "Example Enterprise", (0, 2)),
        ("RULES_A_REFERENCE", OID_A, "Example Enterprise", (1, 0)),
        ("RULES_A_REFERENCE_ONE", OID_A, "Example Enterprise", (1, 1)),
        ("RULES_A_REFERENCE_ONLY", OID_A, "Example Enterprise", (1 | 4, 0)),
        ("RULES_A_REFERENCE_PRIORITY", OID_A, "Example Enterprise", (1 | 2, 5)),
        ("RULES_A_PRIORITY", OID_A, "E" * 64, (2, 70000)),
    ]
    for name, oid, text, rules in configs:
        value = {"enterpriseOid": oid, "enterpriseName": text}
        if rules is not None:
            value["enterpriseRules"] = {"enterpriseRuleBits": bits(rules[0]), "numberOfNonEnterpriseProfiles": rules[1]}
        octets = as_bd(round_trip(spec, "EnterpriseConfiguration", value))
        oid_len = len(spec.encode("EnterpriseConfiguration", {"enterpriseOid": oid, "enterpriseName": ""})) - 6
        rows.append((name, rules is not None, rules[0] if rules else 0, rules[1] if rules else 0, oid_len, octets))
    good = rows[0][5]
    refused = [
        ("", "nothing"),
        (good[:-1].hex(), "cut short"),
        ("BC" + good[1:].hex(), "another tag"),
        ("BD" + good[1:].hex() + "00", "an octet behind it"),
        (as_bd(round_trip(spec, "EnterpriseConfiguration", {"enterpriseOid": OID_A, "enterpriseName": "E" * 65})).hex(), "a name of 65 characters"),
        ("BD0A" + "8103" + "414243" + "8003" + "2A0304", "the members out of their order"),
        ("BD05" + "8103" + "414243", "no OID"),
        ("BD05" + "8003" + "2A0304", "no name"),
        ("BD07" + "8002" + "2A83" + "8101" + "41", "an OID whose last subidentifier is cut"),
        ("BD11" + "8003" + "2A0304" + "8101" + "41" + "A207" + "8002" + "0410" + "810100", "a fourth named bit"),
        ("BD11" + "8003" + "2A0304" + "8101" + "41" + "A207" + "8002" + "0780" + "8101FF", "a negative count"),
        ("BD10" + "8003" + "2A0304" + "8101" + "41" + "A206" + "8002" + "0780" + "8100", "a count of no octet"),
        ("BD0D" + "8003" + "2A0304" + "8101" + "41" + "A203" + "800207", "rules cut"),
        ("BD11" + "8003" + "2A0304" + "8101" + "41" + "A207" + "8002" + "0600" + "810100", "a trailing zero bit"),
        ("BD09" + "8003" + "2A0304" + "8102" + "C0AF", "a name that is no UTF-8"),
        ("BD0D" + "8003" + "2A0304" + "8101" + "41" + "A203" + "810100", "rules without their bits"),
        ("BD46" + "8041" + "2A" + "01" * 64 + "8101" + "41", "an OID of 65 octets"),
    ]
    marked = []
    for hexed, why in refused:
        raw = bytes.fromhex(hexed)
        try:
            spec.decode("EnterpriseConfiguration", (b"\x30" + raw[1:]) if raw[:1] == b"\xBD" else raw)
            accepted = True
        except Exception:
            accepted = False
        # The ones asn1tools reads break a bound it does not check (a SIZE, a rule of X.690) or the card's own: a rule bit
        # it does not know is a rule it cannot apply. Marked so in the vector.
        marked.append((hexed, why + (" (asn1tools reads it)" if accepted else "")))
    refused = marked
    lines = [
        C_HEADER + "/* UrdOS tests: the vectors of tests/test_enterprise.c. Written by tools/vectors/enterprise.py from pySim's SGP.22 v3 module; not edited by hand. */",
        "",
        "typedef struct { const char *name; bool has_rules; unsigned bits; unsigned long count; unsigned oid_len; const char *hex; } vec_enterprise;",
        "static const vec_enterprise VEC_ENTERPRISE[] = {",
    ]
    lines += [f'    {{ "{n}", {"true" if r else "false"}, {b}u, {c}ul, {o}u, "{x.hex().upper()}" }},' for n, r, b, c, o, x in rows]
    lines += ["};", f"static const unsigned VEC_ENTERPRISE_COUNT = {len(rows)}u;", ""]
    lines += ["typedef struct { const char *hex; const char *why; } vec_enterprise_refused;", "static const vec_enterprise_refused VEC_ENTERPRISE_REFUSED[] = {"]
    lines += [f'    {{ "{h.upper()}", "{w}" }},' for h, w in refused]
    lines += ["};", f"static const unsigned VEC_ENTERPRISE_REFUSED_COUNT = {len(refused)}u;", ""]
    return "\n".join(lines)


def e4e(spec) -> str:
    requests = [
        ("START_DOWNLOAD", 0, ("startDownload", {"activationCode": "1$smdp.example.test$MATCHING-1"})),
        ("START_DOWNLOAD_EMPTY", 0, ("startDownload", {"activationCode": ""})),
        ("CONFIRM_DOWNLOAD", 1, ("confirmDownload", {"enable": None, "confirmationCode": "1234", "pinCode": "5678"})),
        ("CONFIRM_DOWNLOAD_BARE", 1, ("confirmDownload", {})),
        ("LIST_PROFILES", 2, ("listProfiles", None)),
        ("ENABLE_PROFILE_2", 3, ("enableProfile", {"iccid": ICCID_2})),
        ("ENABLE_PROFILE_1", 3, ("enableProfile", {"iccid": ICCID_1})),
        ("ENABLE_PROFILE_NONE", 3, ("enableProfile", {"iccid": bytes.fromhex("98880221436587090000")})),
        ("DISABLE_PROFILE_1", 4, ("disableProfile", {"iccid": ICCID_1})),
        ("DISABLE_PROFILE_2", 4, ("disableProfile", {"iccid": ICCID_2})),
        ("DELETE_PROFILE_2", 5, ("deleteProfile", {"iccid": ICCID_2})),
        ("DELETE_PROFILE_1", 5, ("deleteProfile", {"iccid": ICCID_1, "pinCode": "1234"})),
        ("EUICC_MEM_RESET", 6, ("euiccMemReset", {})),
        ("EUICC_MEM_RESET_PIN", 6, ("euiccMemReset", {"pinCode": "12345678"})),
        ("CHANGE_CONFIRMATION_PIN", 7, ("changeConfirmationPin", "1234;5678")),
        ("SET_RPM_ALLOW", 8, ("setRpmAllow", True)),
        ("POLL_RPM_PACKAGE", 9, ("pollRpmPackage", {"iccid": ICCID_1})),
        ("POLL_RPM_PACKAGE_ALL", 9, ("pollRpmPackage", {})),
        ("CONFIRM_RPM_PACKAGE", 10, ("confirmRpmPackage", {})),
        ("CANCEL_SESSION", 11, ("cancelSession", None)),
    ]
    rows = [(name, number, round_trip(spec, "E4ERequest", value)) for name, number, value in requests]
    results = result_codes(ASN1)
    answers = []
    for value in sorted(results.values()):
        answers.append((value, 0xFF, round_trip(spec, "E4EResponse", {"resultCode": value})))
    names = ("Example Provider", "Example Profile")
    answers.append((0, 3, round_trip(spec, "E4EResponse", {"resultCode": 0, "resultData": ("listProfilesResponse", [])})))
    answers.append((0, 3, round_trip(spec, "E4EResponse", {"resultCode": 0, "resultData": ("listProfilesResponse", [
        {"iccid": ICCID_1, "profileState": 1, "serviceProviderName": names[0], "profileName": names[1]},
        {"iccid": ICCID_2, "profileState": 0, "serviceProviderName": "", "profileName": ""}])})))
    lines = [
        C_HEADER + "/* UrdOS tests: the vectors of tests/test_e4e.c. Written by tools/vectors/enterprise.py from pySim's SGP.22 v3 module; not edited by hand. */",
        "",
        "typedef struct { const char *name; unsigned function; const char *hex; } vec_e4e_request;",
        "static const vec_e4e_request VEC_E4E_REQUESTS[] = {",
    ]
    lines += [f'    {{ "{n}", {f}u, "{o.hex().upper()}" }},' for n, f, o in rows]
    lines += ["};", f"static const unsigned VEC_E4E_REQUESTS_COUNT = {len(rows)}u;", ""]
    lines += ["typedef struct { unsigned result; unsigned response; const char *hex; } vec_e4e_response;", "static const vec_e4e_response VEC_E4E_RESPONSES[] = {"]
    lines += [f'    {{ {r}u, {p}u, "{o.hex().upper()}" }},' for r, p, o in answers]
    lines += ["};", f"static const unsigned VEC_E4E_RESPONSES_COUNT = {len(answers)}u;", ""]
    lines += ["/* E4EResultCode as the module names it, in its order of values. */", "static const unsigned VEC_E4E_RESULT_CODES[] = {"]
    lines += ["    " + ", ".join(f"{v}u" for v in sorted(results.values())) + ","]
    lines += ["};", f"static const unsigned VEC_E4E_RESULT_CODES_COUNT = {len(results)}u;", ""]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    check = len(argv) == 4 and argv[1] == "--check"
    args = argv[2:] if check else argv[1:]
    if len(args) != 2:
        print(__doc__)
        return 2
    global ASN1
    ASN1 = pathlib.Path(args[0])
    spec = compiled(ASN1)
    folder = pathlib.Path(args[1])
    texts = {"enterprise.inc": enterprise(spec), "e4e.inc": e4e(spec)}
    if check:
        return 0 if all((folder / n).read_text(encoding="utf-8") == t for n, t in texts.items()) else 1
    for n, t in texts.items():
        (folder / n).write_text(t, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
