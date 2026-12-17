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

"""UrdOS: a TCA v3.4 test case's profile package (DER), built from the test suite's element files.

Each test case of the eUICC Profile Package Interoperability Test Specification v3.4 names its package as a list of
test elements (its clause 8.2.x.y.1, read into tools/data/tca_v3.4_elements.tsv by tools/tca_test_spec.py); the suite
ships each element as ASN.1 value notation, which neither pySim nor asn1tools reads. YggdraSIM's value-notation lexer
and parser (Tools/ProfilePackage/saip_asn1_value.py) read the text into values, and its schema-guided coercion holds
them to the module of the eUICC Profile Package technical specification (tools/data/PEDefinitions-3.4.1.asn, or
2.3.1 for a package of version 2), compiled by asn1tools as tools/saip_gen.py compiles it, and encoded with it. No pySim object is made: its
schema is older than v3.4.1 and its file model cannot hold every template (the first build of all 110). The
encoding is decoded again and each element's members compared with the source text's: a member the builder dropped
is an error, never a package, and so is a value of the source the package does not hold, or one of its
hexadecimal strings, looked for in the DER apart from the parser.

Usage: tca_build.py <case> <out.der> [<v2|v3>]   (v3 by default, v2 where the case has no list of version 3)
Run from the YggdraSIM checkout (or set URDOS_YGGDRASIM), with a scratch HOME.
"""
from __future__ import annotations

import collections
import os
import pathlib
import re
import sys

import asn1tools

URDOS = pathlib.Path(__file__).resolve().parent.parent
YGGDRASIM = pathlib.Path(os.environ.get("URDOS_YGGDRASIM", URDOS.parent / "YggdraSIM-dev"))
LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY", YGGDRASIM / "docs/tel-docs/converted"))
ELEMENTS = LIBRARY / "_assets/Profile_interoperability_test_specification_V3.4/ProfileElements_v3.4/ProfileElements_v3.4"
sys.path.insert(0, str(YGGDRASIM))
sys.path.insert(0, str(URDOS / "tools"))

from Tools.ProfilePackage import saip_asn1_value as notation  # noqa: E402
import saip_gen  # noqa: E402

COMPILE = {"v3": saip_gen.compiled, "v2": saip_gen.older_compiled}
# The suite's own module for the case its readme names ("shall be used for creating the DER code for Test Case 8.2.11.4"):
# the module of v3.4.1 with one member more in Fcp, unknownTag [PRIVATE 99]. Version 3 only: the case has a list of
# version 3, which is the one built.
SUITE_MODULE = {"8.2.11.4": LIBRARY / "_assets/Profile_interoperability_test_specification_V3.4/Specific_ASN1_definition_v3.4/"
                "Specific_ASN1_definition_v3.4/PEDefinitions V3.4.100_with_unknownTag.asn"}


def suite_compiled(case: str):
    text = SUITE_MODULE[case].read_text(encoding="ascii").replace("\r\n", "\n")
    # The file as shipped has no comma between linkPath and the member it adds, so it is no valid ASN.1.
    text, count = re.subn(r"(linkPath \[PRIVATE 7\] OCTET STRING \(SIZE \(0\.\.8\)\) OPTIONAL)(\s*/\* unknownTag)", r"\1,\2", text)
    if count != 1:
        raise BuildError(f"{case}: the suite's module: the member before unknownTag found {count} times")
    return saip_gen.asn1tools.compile_string(saip_gen.for_compiler(text), "der")
_compiled: dict = {}


class BuildError(Exception):
    pass


# The suite's spelling of a member, and the module's: the technical specification's module (v2.3.1 and v3.4.1 alike)
# names KeyObject's list "keyCompontents", the suite's elements "keyComponents"; and the suite writes PE-OPT-USIM's
# "ef-ial" in its elements of version 2 as well, which the module of v2.3.1 names "ef-iwl" ("This file was known as
# ef-iwl in Version 3.2 and earlier", the module of v3.4.1), the 74th member in both. A name never reaches the DER.
SPELLING = {"v3": {"keyComponents": "keyCompontents"}, "v2": {"keyComponents": "keyCompontents", "ef-ial": "ef-iwl"}}


def respelled(node, spelling: dict):
    if isinstance(node, dict):
        return type(node)((spelling.get(k, k), respelled(v, spelling)) for k, v in node.items())
    if isinstance(node, tuple) and len(node) == 2 and isinstance(node[0], str):
        return (spelling.get(node[0], node[0]), respelled(node[1], spelling))
    if isinstance(node, list):
        return [respelled(v, spelling) for v in node]
    return node


def element_list(case: str, version: str) -> tuple[str, list[list[str]]]:
    rows = [line.split("\t") for line in (URDOS / "tools/data/tca_v3.4_elements.tsv").read_text().splitlines() if line and not line.startswith("#")]
    for v in ([version] if version else ["v3", "v2"]):
        mine = [r for r in rows if r[0] == case and r[1] == v]
        if mine:
            return v, mine
    raise BuildError(f"{case}: no list of elements")


def source_members(text: str, spelling: dict) -> collections.Counter:
    """The member and alternative names the value notation gives ("name value" and "name : value")."""
    text = notation._strip_asn1_comments(text)
    text = re.sub(r"'[^']*'[HB]|\"[^\"]*\"", "'00'H", text)
    names = collections.Counter()
    for m in re.finditer(r"(?<![A-Za-z0-9-])([a-z][A-Za-z0-9-]*)(?![A-Za-z0-9-])(\s*:)?\s*(?=[{'\"0-9-]|NULL\b|TRUE\b|FALSE\b|[a-z][A-Za-z0-9-]*(?![A-Za-z0-9-])\s*[{'\"0-9:])", text):
        names[spelling.get(m.group(1), m.group(1))] += 1
    return names


def decoded_members(node, names: collections.Counter) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            names[key] += 1
            decoded_members(value, names)
    elif isinstance(node, tuple) and len(node) == 2 and isinstance(node[0], str):
        names[node[0]] += 1
        decoded_members(node[1], names)
    elif isinstance(node, list):
        for value in node:
            decoded_members(value, names)


def leaves(node, name: str, out: collections.Counter) -> None:
    """Every primitive value with the member it is in. The decoder adds a DEFAULT member left out of the DER, so a
    member the builder dropped can come back by name; its value, unless it was the default, does not."""
    if isinstance(node, dict):
        for key, value in node.items():
            leaves(value, key, out)
    elif isinstance(node, tuple) and len(node) == 2 and isinstance(node[0], str):
        leaves(node[1], node[0], out)
    elif isinstance(node, list):
        for value in node:
            leaves(value, name, out)
    elif isinstance(node, tuple):
        out[(name, "bits", bytes(node[0]).hex(), node[1])] += 1
    elif isinstance(node, (bytes, bytearray)):
        out[(name, bytes(node).hex())] += 1
    else:
        out[(name, repr(node))] += 1


PAGES = LIBRARY / "Profile_interoperability_test_specification_V3.4" / "pages"


def from_pages(clause: str, name: str) -> str:
    """An element the suite ships no file for, from its clause: the value assignment after the clause's heading, up to
    the brace that closes it, the page breaks (their markers and the page's number) left out."""
    lines: list[str] = []
    for page in sorted(PAGES.glob("page-*.md")):
        first = True
        for line in page.read_text(encoding="utf-8").splitlines():
            if line.startswith("# Page") or line.startswith("```"):
                continue
            if first and line.strip():
                first = False
                if re.fullmatch(r"\s*\d{1,3}\s*", line):
                    continue
            lines.append(line)
    heading = next((i for i, line in enumerate(lines) if re.match(rf"\s*{re.escape(clause)}\.?\s+{re.escape(name)}\s*$", line)), None)
    if heading is None:
        raise BuildError(f"no heading {clause} {name} in the test specification's pages")
    start = next((i for i in range(heading, min(heading + 40, len(lines))) if "ProfileElement ::=" in lines[i]), None)
    if start is None:
        raise BuildError(f"no value assignment under {clause} {name}")
    out, depth, opened = [], 0, False
    for line in lines[start:]:
        out.append(line)
        code = re.sub(r"--.*", "", line)
        depth += code.count("{") - code.count("}")
        opened = opened or "{" in code
        if opened and depth == 0:
            return "\n".join(out) + "\n"
    raise BuildError(f"the value under {clause} {name} does not close")


def identifications(case: str, version: str) -> dict[str, int]:
    """Each element of a case's list (by the name the list writes) -> the identification its header gives, from the
    source the package is built from: what a PEStatus step names an element by."""
    _, rows = element_list(case, version)
    out: dict[str, int] = {}
    for row in rows:
        text = from_pages(row[3], row[2]) if row[4] == "-" else (ELEMENTS / row[4]).read_text(encoding="utf-8")
        parser = notation._Parser(notation._Lexer(notation._strip_asn1_comments(text)).tokens(), notation._load_named_numbers())
        for _pe_type, value in parser.parse_profile_elements():
            for key, member in (value.items() if isinstance(value, dict) else []):
                if key.lower().endswith("header") and isinstance(member, dict) and "identification" in member:
                    out[row[2]] = member["identification"]
    return out


def build(case: str, version: str = "") -> tuple[bytes, str, int]:
    version, rows = element_list(case, version)
    texts = []
    for r in rows:
        # An element the suite does not ship is taken from the clause the list cites for it (tools/tca_test_spec.py).
        texts.append(from_pages(r[3], r[2]) if r[4] == "-" else (ELEMENTS / r[4]).read_text(encoding="utf-8", errors="strict"))
    text = "\n".join(texts)
    key = case if case in SUITE_MODULE and version == "v3" else version
    if key not in _compiled:
        _compiled[key] = suite_compiled(case) if key == case else COMPILE[version]()
    spec = _compiled[key]
    profile_element = spec.types["ProfileElement"]
    tokens = notation._Lexer(notation._strip_asn1_comments(text)).tokens()
    parsed = notation._Parser(tokens, notation._load_named_numbers()).parse_profile_elements()
    der = b""
    got = collections.Counter()
    want_leaves, got_leaves = collections.Counter(), collections.Counter()
    for pe_type, value in parsed:
        leaves(respelled(value, SPELLING[version]), pe_type, want_leaves)
        try:
            schema = profile_element._type.name_to_member[pe_type]
        except KeyError:
            raise BuildError(f"{case}: no ProfileElement {pe_type!r} in the module of version {version}") from None
        value = notation._coerce_parsed_value(schema, respelled(value, SPELLING[version]), path=f"ProfileElement.{pe_type}")
        one = spec.encode("ProfileElement", (pe_type, value))
        back = spec.decode("ProfileElement", one)
        got[back[0]] += 1
        decoded_members(back[1], got)
        leaves(back[1], back[0], got_leaves)
        der += one
    want = source_members(text, SPELLING[version])
    lost = {name: count - got.get(name, 0) for name, count in want.items() if count > got.get(name, 0)}
    if lost:
        raise BuildError(f"{case}: members of the source not in the package: {lost}")
    lost_values = [leaf for leaf, count in want_leaves.items() if count > got_leaves.get(leaf, 0)]
    if lost_values:
        raise BuildError(f"{case}: values of the source not in the package: {lost_values[:4]}")
    # Apart from the parser: every hexadecimal string of the source, as the text writes it, is in the DER.
    stripped = notation._strip_asn1_comments(text)
    absent = [h for h in (re.sub(r"\s+", "", m) for m in re.findall(r"'([0-9A-Fa-f\s]*)'H", stripped))
              if len(h) % 2 == 0 and bytes.fromhex(h) not in der]
    if absent:
        raise BuildError(f"{case}: hexadecimal strings of the source not in the package: {absent[:4]}")
    return der, version, len(parsed)


def main() -> int:
    case, out = sys.argv[1], pathlib.Path(sys.argv[2])
    try:
        der, version, count = build(case, sys.argv[3] if len(sys.argv) > 3 else "")
    except (BuildError, notation.SaipAsn1ValueError, asn1tools.Error) as error:
        print(f"NOT BUILT {error}")
        return 1
    out.write_bytes(der)
    version_used, rows = element_list(case, version)
    from_text = [r[2] for r in rows if r[4] == "-"]
    # The suite's files are what its cases run with; a clause's page is a second text that differs from them in places
    # (of 30 elements that have both, 9 gave the same DER: the headers in their M2M form, other identifications, an
    # older content), so a package with such an element says so.
    note = f"; from the clause's page, no file of the suite: {', '.join(from_text)}" if from_text else ""
    print(f"{case} ({version}): {count} elements, {len(der)} octets{note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
