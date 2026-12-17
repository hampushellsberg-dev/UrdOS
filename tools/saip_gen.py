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

"""UrdOS: the tables of the profile package format, from its own ASN.1 module.

The card's package interpreter (core/src/pkg_*.c) knows the format by tables: which tag is
which profile element, which member of the header is which, the services a header can ask for,
the status codes of an answer. None of them is typed by hand. This tool compiles the module
"PEDefinitions" of the TCA eUICC Profile Package specification v3.4.1 (clause 7.3: the module
is the text between the ASN1START and ASN1STOP markers of the document) and writes the tables
as a C include.

Usage:
  saip_gen.py write                write core/include/urdos/saip_schema.h and core/src/saip_templates.inc
  saip_gen.py check                say whether those two files are what would be written
  saip_gen.py module <pages dir of 3.4.1> <pages dir of 2.3.1> [--write-oids]
                                   hold the two module files and the list of template identifiers to the pages of the
                                   library (with --write-oids: write that list, tools/data/saip_template_oids.txt)

"check" also compares the module of version 2.3.1 (tools/data/PEDefinitions-2.3.1.asn) with that
of 3.4.1: a package of major version 2 is read by the tables of the newer module, so every
member the older module has must stand under the same tag in the newer one.

The second file holds the file system templates of Annex A; tools/saip_templates.py makes it
from the rows tools/saip_annex_a.py read out of the document.

The module file is tools/data/PEDefinitions-3.4.1.asn. "module" proves that its letters and
digits are, in order, exactly those of the marked text in the library's pages (the pages wrap
long lines, so the page text itself does not compile).

Needs asn1tools. Two constructs of the module are beyond its parser and one type is imported
from another module; each is replaced by text that cannot move a tag, and each replacement has
to apply exactly once (for_compiler).
"""
from __future__ import annotations

import pathlib
import re
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[0]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

import asn1tools

import saip_templates

HERE = pathlib.Path(__file__).resolve().parent
SCHEMA = HERE.parent / "core" / "include" / "urdos" / "saip_schema.h"
TEMPLATES = HERE.parent / "core" / "src" / "saip_templates.inc"
MODULE = HERE / "data" / "PEDefinitions-3.4.1.asn"
MODULE_2_3_1 = HERE / "data" / "PEDefinitions-2.3.1.asn"
# Members the newer module has given another name, by their full place; the tag has to be the same.
RENAMED = {"PE-OPT-USIM.ef-iwl": "PE-OPT-USIM.ef-ial", "PE-DF-5GS.ef-nsi": "PE-DF-5GS.ef-supinai",
           # A reserved alternative that the newer module gives a meaning.
           "ProfileElement.rfu1": "ProfileElement.ssimEapTLSParameters"}
SPEC = "TCA eUICC Profile Package v3.4.1"

# The alternatives of ProfileElement that create files from a template of Annex A.
TEMPLATE_ELEMENTS = ("mf", "cd", "telecom", "usim", "opt-usim", "isim", "opt-isim", "phonebook", "gsm-access", "csim",
                     "opt-csim", "eap", "df-5gs", "df-saip", "df-snpn", "df-5gprose", "iot", "opt-iot", "ssim")


class Mismatch(Exception):
    """The module is not what this tool was written for."""


def module_text() -> str:
    return MODULE.read_text(encoding="ascii")


def for_compiler(text: str) -> str:
    """The module as asn1tools parses it. No replacement touches a tag: tags of members depend on their place and form only."""
    replacements = (
        # A DEFAULT with a list of values on a SEQUENCE OF: no syntax for it in asn1tools.
        (r"(sqnInit SEQUENCE \(SIZE \(32\)\) OF OCTET STRING \(SIZE \(6\)\))\s+DEFAULT\s*\{.*?\}", r"\1 OPTIONAL", re.S),
        (r"(keyDerivationFunctions SEQUENCE OF OCTET STRING \(SIZE\(1\)\))\s+DEFAULT\s*\{'01'H\}", r"\1 OPTIONAL", 0),
        # Certificate comes from the PKIX module; here it only has to be what it is there, a SEQUENCE.
        (r"IMPORTS Certificate FROM PKIX1Explicit88 \{[^}]*\};", "", 0),
        (r"\nPEHeader ::= SEQUENCE \{", "\nCertificate ::= SEQUENCE { }\nPEHeader ::= SEQUENCE {", 0),
    )
    for pattern, replacement, flags in replacements:
        text, count = re.subn(pattern, replacement, text, flags=flags)
        if count != 1:
            raise Mismatch(f"replacement {pattern[:40]!r} applied {count} times")
    return text


def compiled():
    return asn1tools.compile_string(for_compiler(module_text()), "der")


def older_definitions() -> str:
    """The module of version 2.3.1 as its file has it, without the example profile that follows the definitions as values."""
    # The file as shipped has a few octets beyond ASCII (an ellipsis of a Windows code page) in what follows the definitions.
    text = MODULE_2_3_1.read_text(encoding="latin-1").replace("\r\n", "\n")
    values = re.search(r"\n/\*\s*Test Profile\s*\*/\s*\n[a-z][A-Za-z0-9-]* ProfileElement ::=", text)
    if values is None or not text.rstrip().endswith("END"):
        raise Mismatch("the module file of version 2.3.1 has no example values where they are expected")
    return text[:values.start()] + "\nEND\n"


def older_compiled():
    """The module of version 2.3.1, compiled."""
    text, count = re.subn(r"(sqnInit SEQUENCE \(SIZE \(32\)\) OF OCTET STRING \(SIZE \(6\)\))\s+DEFAULT\s*\{.*?\}", r"\1 OPTIONAL",
                          older_definitions(), flags=re.S)
    if count != 1:
        raise Mismatch(f"the module of version 2.3.1: the default of sqnInit in {count} places")
    return asn1tools.compile_string(text, "der")


def flat(codec_type, prefix: str, out: dict[str, str]) -> None:
    """Every member of a type by its place, with its tag: the type's own members and what they are made of."""
    members = getattr(codec_type, "root_members", None) or getattr(codec_type, "members", None) or []
    for member in members:
        key = f"{prefix}.{member.name}"
        tag = getattr(member, "tag", None)
        out[key] = tag.hex() if isinstance(tag, (bytes, bytearray)) else "none"
        flat(member, key, out)
    element = getattr(codec_type, "element_type", None)
    if element is not None:
        tag = getattr(element, "tag", None)
        out[f"{prefix}[]"] = tag.hex() if isinstance(tag, (bytes, bytearray)) else "none"
        flat(element, f"{prefix}[]", out)


def older_tags_hold() -> str:
    """Every member of the module of version 2.3.1 stands under the same tag in the module of version 3.4.1."""
    older_spec, newer_spec = older_compiled(), compiled()
    older: dict[str, str] = {}
    newer: dict[str, str] = {}
    for name, definition in older_spec.types.items():
        flat(definition.type, name, older)
    for name, definition in newer_spec.types.items():
        flat(definition.type, name, newer)
    wrong = []
    compared = 0
    for key, tag in older.items():
        there = key
        for was, now in RENAMED.items():
            if key == was or key.startswith(was + ".") or key.startswith(was + "["):
                there = now + key[len(was):]
        if key.split(".")[0] == "ProfileElement" and len(key.split(".")) > 2:
            # The same members once more, reached through the element; their own types are compared by name.
            continue
        compared += 1
        if newer.get(there) != tag:
            wrong.append(f"{key} ('{tag}' against '{newer.get(there)}')")
    if wrong:
        raise Mismatch(f"{len(wrong)} members of the module of version 2.3.1 are not under the same tag in 3.4.1: {', '.join(wrong[:5])}")
    return f"the {compared} members of the module of version 2.3.1, each by its place in its type, are under the same tags in 3.4.1 ({len(RENAMED)} of them renamed)"


def tag_of(member) -> tuple[int, int]:
    """(class and form bits of the first identifier octet, tag number) of a compiled member."""
    tag = member.tag
    if not isinstance(tag, (bytes, bytearray)) or not tag:
        raise Mismatch(f"{member.name}: no tag")
    first = tag[0]
    number = first & 0x1F
    if number == 0x1F:
        number = 0
        for octet in tag[1:]:
            number = (number << 7) | (octet & 0x7F)
    elif len(tag) != 1:
        raise Mismatch(f"{member.name}: tag {tag.hex()}")
    return first & 0xE0, number


def members_of(codec_type) -> list:
    members = getattr(codec_type, "root_members", None)
    if members is None:
        members = getattr(codec_type, "members", None)
    if members is None:
        raise Mismatch(f"{type(codec_type).__name__} has no members")
    additions = getattr(codec_type, "additions", None)
    if additions:
        raise Mismatch(f"{codec_type.name}: {len(additions)} extension additions, which this tool does not place")
    return list(members)


# A name of the module the card writes in its own terms, by its place: the service of
# context tag 11 of ServicesList (clause 8.2.1) and bit 14 of UICCCapability (clause 8.2.2),
# the applet runtime's, are APPLET_RT. The module file keeps the standard's identifier.
C_NAMES = {("ServicesList", 11): "APPLET_RT", ("UICCCapability", 14): "APPLET_RT"}


def c_name(name: str, place: tuple[str, int] | None = None) -> str:
    """A name of the module as a C identifier part: words parted where the module parts them, by a dash or by a capital."""
    if place in C_NAMES:
        return C_NAMES[place]
    return re.sub(r"[^A-Za-z0-9]", "_", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)).upper()


def elements(spec) -> list[tuple[str, int, int]]:
    """ProfileElement, whole: (name, class and form, number), in the order of the module (clause 8.1.3)."""
    rows = []
    for member in members_of(spec.types["ProfileElement"].type):
        form, number = tag_of(member)
        if form != 0xA0:
            raise Mismatch(f"element {member.name}: not a constructed context tag")
        rows.append((member.name, form, number))
    return rows


def element_headers(spec) -> None:
    """Every element but the profile header starts with a PEHeader under tag 'A0' (clause 8.1.3); the PE-Dummy placeholders have no member at all."""
    for member in members_of(spec.types["ProfileElement"].type):
        inner = members_of(member)
        if member.name == "header" or member.name.startswith("rfu"):
            continue
        first = inner[0]
        names = [m.name for m in members_of(first)]
        if tag_of(first) != (0xA0, 0) or names != ["mandated", "identification"]:
            raise Mismatch(f"element {member.name}: its first member is not a PEHeader under 'A0'")
        if member.name in TEMPLATE_ELEMENTS and (inner[1].name != "templateID" or tag_of(inner[1]) != (0x80, 1)):
            raise Mismatch(f"element {member.name}: its second member is not templateID under '81'")


def struct_members(spec, type_name: str) -> list[tuple[str, int, int, bool]]:
    rows = []
    for member in members_of(spec.types[type_name].type):
        form, number = tag_of(member)
        optional = bool(getattr(member, "optional", False)) or getattr(member, "default", None) is not None
        rows.append((member.name, form, number, optional))
    return rows


def named_numbers(text: str, type_name: str, kind: str) -> list[tuple[str, int]]:
    """The named numbers of an INTEGER or the named bits of a BIT STRING, from the module text."""
    match = re.search(rf"\b{re.escape(type_name)}\s*::=\s*{kind}\s*\{{(.*?)\n\}}", text, re.S)
    if match is None:
        match = re.search(rf"\b{re.escape(type_name)}\s+{kind}\s*\{{(.*?)\}}", text, re.S)
    if match is None:
        raise Mismatch(f"{type_name}: no {kind} with names")
    body = re.sub(r"/\*.*?\*/", " ", match.group(1), flags=re.S)
    body = re.sub(r"--[^\n]*", " ", body)
    rows = [(name, int(value)) for name, value in re.findall(r"([A-Za-z][A-Za-z0-9-]*)\s*\(\s*(\d+)\s*\)", body)]
    if not rows:
        raise Mismatch(f"{type_name}: no names")
    return rows


def annex_b(pages: pathlib.Path) -> list[tuple[str, int, int]]:
    """Annex B of the document, whole: every template identifier as (name, arc under template(2), version)."""
    text = "\n".join(page.read_text(encoding="utf-8") for page in sorted(pages.glob("page-*.md")))
    start = text.index("ANNEX B (Normative): List of OIDs", text.index("# Page 111"))
    end = text.index("ANNEX C (Informative)", start)
    body = text[start:end]
    # The table has three columns and the first, the ASN.1 notation, wraps: it is what a line has before its first wide gap.
    left = " ".join(match.group(1) for match in (re.match(r"\s*(\S+(?: \S+)*)", line) for line in body.splitlines()) if match)
    left = left.replace("- ", "-")
    rows = []
    for name, arc, version in re.findall(r"template\(2\)\s*([a-z0-9-]+)\s*\((\d+)\)\s*(?:version\s*\d+\s*\((\d+)\))?\s*\}", left):
        rows.append((name, int(arc), int(version) if version else 1))
    dotted = re.findall(r"\b2\.23\.143\.1\.2\.(\d+)(?:\.(\d+))?\b", body)
    if [(arc, version) for _name, arc, version in rows] != [(int(a), int(v) if v else 1) for a, v in dotted]:
        raise Mismatch(f"Annex B: {len(rows)} template identifiers in ASN.1 notation and {len(dotted)} in dot notation, or not the same ones")
    return rows


def table(lines: list[str], name: str, comment: str, rows: list[str]) -> None:
    lines.append(f"/* {comment} */")
    lines.append(f"#define {name}(X) \\")
    for index, row in enumerate(rows):
        lines.append(f"    {row}" + (" \\" if index + 1 < len(rows) else ""))
    lines.append("")


def render() -> tuple[str, str, str]:
    """(the schema header, the include with the templates, a line that says how much there is)."""
    text = module_text().replace("\r\n", "\n")
    spec = compiled()
    element_headers(spec)
    lines = [
        C_HEADER + f"/* Generated by tools/saip_gen.py from the module PEDefinitions of the {SPEC}. Do not edit. */",
        "#ifndef URDOS_SAIP_SCHEMA_H",
        "#define URDOS_SAIP_SCHEMA_H",
        "",
    ]
    table(lines, "URDOS_SAIP_ELEMENT_TABLE",
          "X(name, tag number): ProfileElement, whole (clause 8.1.3). Every alternative is a constructed context tag.",
          [f"X({c_name(name)}, {number}u)" for name, _form, number in elements(spec)])
    table(lines, "URDOS_SAIP_HEADER_TABLE",
          "X(name, class and form of the tag, tag number, optional): ProfileHeader, whole (clause 8.2.1).",
          [f"X({c_name(name)}, 0x{form:02X}u, {number}u, {'true' if optional else 'false'})"
           for name, form, number, optional in struct_members(spec, "ProfileHeader")])
    services = struct_members(spec, "ServicesList")
    if any(form != 0x80 or not optional for _name, form, _number, optional in services):
        raise Mismatch("ServicesList: a member that is not an optional primitive context tag")
    table(lines, "URDOS_SAIP_SERVICE_TABLE",
          "X(name, tag number): ServicesList, whole (clause 8.2.1). Every member is an optional NULL under a context tag.",
          [f"X({c_name(name, ('ServicesList', number))}, {number}u)" for name, _form, number, _optional in services])
    table(lines, "URDOS_SAIP_CAPABILITY_TABLE",
          "X(name, bit): UICCCapability, whole (clause 8.2.2).",
          [f"X({c_name(name, ('UICCCapability', bit))}, {bit}u)" for name, bit in named_numbers(text, "UICCCapability", "BIT STRING")])
    table(lines, "URDOS_SAIP_STATUS_TABLE",
          "X(name, value): the named values of PEStatus.status, whole (clause 8.11).",
          [f"X({c_name(name)}, {value}u)" for name, value in named_numbers(text, "status", "INTEGER")])
    for type_name, macro, what in (("PEHeader", "URDOS_SAIP_PE_HEADER_TABLE", "PEHeader (clause 8.1.3)"),
                                   ("Fcp", "URDOS_SAIP_FCP_TABLE", "Fcp (clause 8.3.2)"),
                                   ("ProprietaryInfo", "URDOS_SAIP_PROPRIETARY_TABLE", "ProprietaryInfo (clause 8.3.2)"),
                                   ("PINConfiguration", "URDOS_SAIP_PIN_TABLE", "PINConfiguration (clause 8.5.1)"),
                                   ("PUKConfiguration", "URDOS_SAIP_PUK_TABLE", "PUKConfiguration (clause 8.5.2)"),
                                   ("PE-AKAParameter", "URDOS_SAIP_AKA_TABLE", "PE-AKAParameter (clause 8.4.2)"),
                                   ("AlgoParameter", "URDOS_SAIP_ALGO_TABLE", "AlgoParameter (clause 8.4.2)"),
                                   ("MappingParameter", "URDOS_SAIP_MAPPING_TABLE", "MappingParameter (clause 8.4.2)"),
                                   ("PEStatus", "URDOS_SAIP_PE_STATUS_TABLE", "PEStatus (clause 8.11)"),
                                   ("EUICCResponse", "URDOS_SAIP_RESPONSE_TABLE", "EUICCResponse (clause 8.11)"),
                                   # What core/src/pkg_app.c reads of an instanceList.
                                   ("ApplicationInstance", "URDOS_SAIP_INSTANCE_TABLE", "ApplicationInstance (clause 8.7.3)"),
                                   ("ApplicationSystemParameters", "URDOS_SAIP_SYSTEM_PARAMETERS_TABLE",
                                    "ApplicationSystemParameters (clause 8.7.3)"),
                                   ("UICCApplicationParameters", "URDOS_SAIP_UICC_PARAMETERS_TABLE", "UICCApplicationParameters (clause 8.7.3)"),
                                   ("ControlReferenceTemplate", "URDOS_SAIP_CONTROL_REFERENCE_TABLE", "ControlReferenceTemplate (clause 8.7.3)")):
        table(lines, macro, f"X(name, class and form of the tag, tag number, optional): {what}, whole.",
              [f"X({c_name(name)}, 0x{form:02X}u, {number}u, {'true' if optional else 'false'})"
               for name, form, number, optional in struct_members(spec, type_name)])
    for type_name, macro, what in (("File", "URDOS_SAIP_FILE_TABLE", "the alternatives of an entry of File (clause 8.3.2)"),
                                   ("FileManagement", "URDOS_SAIP_FILE_MANAGEMENT_TABLE",
                                    "the alternatives of an entry of FileManagement (clause 8.3.5)")):
        choice = spec.types[type_name].type.element_type
        rows = []
        for member in members_of(choice):
            form, number = tag_of(member)
            rows.append(f"X({c_name(member.name)}, 0x{form:02X}u, {number}u)")
        table(lines, macro, f"X(name, class and form of the tag, tag number): {what}, whole.", rows)
    # The two choices that stand under an explicit tag: what the element is given as.
    for type_name, member_name, macro, what in (("PE-PINCodes", "pinCodes", "URDOS_SAIP_PIN_CODES_TABLE", "pinCodes of PE-PINCodes (clause 8.5.1)"),
                                                ("PE-AKAParameter", "algoConfiguration", "URDOS_SAIP_ALGO_CONFIGURATION_TABLE",
                                                 "algoConfiguration of PE-AKAParameter (clause 8.4.2)")):
        member = next(m for m in members_of(spec.types[type_name].type) if m.name == member_name)
        if type(member).__name__ != "ExplicitTag":
            raise Mismatch(f"{type_name}.{member_name}: not a choice under an explicit tag")
        rows = []
        for alternative in members_of(member.inner):
            form, number = tag_of(alternative)
            rows.append(f"X({c_name(alternative.name)}, 0x{form:02X}u, {number}u)")
        table(lines, macro, f"X(name, class and form of the tag, tag number): the alternatives of {what}, whole.", rows)
    for name, values, macro, what in (("PINKeyReferenceValue", None, "URDOS_SAIP_PIN_REFERENCE_TABLE", "PINKeyReferenceValue (clause 8.5.1)"),
                                      ("PUKKeyReferenceValue", None, "URDOS_SAIP_PUK_REFERENCE_TABLE", "PUKKeyReferenceValue (clause 8.5.2)")):
        table(lines, macro, f"X(name, value): the named values of {what}, whole.",
              [f"X({c_name(n)}, {v}u)" for n, v in named_numbers(text, name, "INTEGER")])
    table(lines, "URDOS_SAIP_ALGORITHM_TABLE", "X(name, value): the named values of AlgoParameter.algorithmID, whole (clause 8.4.2).",
          [f"X({c_name(n)}, {v}u)" for n, v in named_numbers(text, "algorithmID", "INTEGER")])
    identifiers = [(name, int(arc), int(version)) for name, arc, version in
                   (line.split() for line in (HERE / "data" / "saip_template_oids.txt").read_text(encoding="ascii").splitlines()
                    if line and not line.startswith("#"))]
    try:
        include, rows, files, octets = saip_templates.render(spec, sys.modules[__name__], identifiers, older_compiled())
    except saip_templates.Mismatch as mismatch:
        raise Mismatch(str(mismatch)) from mismatch
    table(lines, "URDOS_SAIP_TEMPLATE_TABLE",
          "X(name, arc under 2.23.143.1.2, version, in this build): the template identifiers of Annex B, whole. Version 1 has no "
          "version arc. A template the build lacks has its reason beside it (tools/saip_templates.py).",
          rows)
    lines.append("#endif")
    lines.append("")
    built = sum(1 for row in rows if row.endswith("true)"))
    return "\n".join(lines), include, f"{built} of {len(rows)} templates built, {files} files, {octets} octets of default values"


def skeleton(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", text)


def marked_text(pages: pathlib.Path, running_header: str = "Enabling trust in a connected future", footer: str = "") -> str:
    """The text between the ASN1START and ASN1STOP markers of the document, in page order, without the running header and footer."""
    inside = False
    kept: list[str] = []
    starts = stops = 0
    for page in sorted(pages.glob("page-*.md")):
        for raw in page.read_text(encoding="utf-8").splitlines():
            line = raw.rstrip()
            if line.startswith("# Page ") or line.strip() in ("```text", "```"):
                continue
            if re.match(rf"^{re.escape(running_header)}\s+\d*\s*$", line) or (footer and line.strip() == footer):
                continue
            if "-- ASN1START" in line:
                inside = True
                starts += 1
                continue
            if "-- ASN1STOP" in line:
                inside = False
                stops += 1
                continue
            if inside:
                kept.append(line)
    if starts != stops or starts == 0:
        raise Mismatch(f"{starts} start markers and {stops} stop markers")
    return "\n".join(kept)


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in ("write", "check", "module") or (sys.argv[1] != "module" and len(sys.argv) != 2) or \
            (sys.argv[1] == "module" and len(sys.argv) not in (4, 5)):
        print(__doc__)
        return 2
    try:
        if sys.argv[1] == "module":
            ours, theirs = skeleton(module_text()), skeleton(marked_text(pathlib.Path(sys.argv[2])))
            if ours != theirs:
                at = next((i for i, (a, b) in enumerate(zip(ours, theirs)) if a != b), min(len(ours), len(theirs)))
                print(f"the module file and the library's pages part at letter {at}: ...{ours[at - 30:at + 30]} against ...{theirs[at - 30:at + 30]}")
                return 1
            print(f"module file: {len(ours)} letters and digits, the same as between the markers of the library's pages")
            ours = skeleton(older_definitions())
            theirs = skeleton(marked_text(pathlib.Path(sys.argv[3]), "Securing connected and mobile services", "Security, Identity, Mobility"))
            if ours != theirs:
                at = next((i for i, (a, b) in enumerate(zip(ours, theirs)) if a != b), min(len(ours), len(theirs)))
                print(f"the module file of version 2.3.1 and the library's pages part at letter {at}: ...{ours[at - 30:at + 30]} against ...{theirs[at - 30:at + 30]}")
                return 1
            print(f"module file of version 2.3.1: {len(ours)} letters and digits of definitions, the same as between the markers of the library's pages")
            rows = annex_b(pathlib.Path(sys.argv[2]))
            listing = "# Annex B of the document, whole: name, arc under 2.23.143.1.2, version (1 = no version arc).\n" \
                      "# Written by tools/saip_gen.py from the library's pages; held to them by its 'module' check.\n" + \
                      "".join(f"{name} {arc} {version}\n" for name, arc, version in rows)
            kept = HERE / "data" / "saip_template_oids.txt"
            if len(sys.argv) > 4 and sys.argv[4] == "--write-oids":
                kept.write_text(listing, encoding="ascii")
            if not kept.is_file() or kept.read_text(encoding="ascii") != listing:
                print(f"{kept}: not the {len(rows)} template identifiers of Annex B in the library's pages")
                return 1
            print(f"template identifiers: {len(rows)}, the same as Annex B in the library's pages")
            return 0
        schema, templates, summary = render()
        summary += "; " + older_tags_hold()
        if sys.argv[1] == "write":
            SCHEMA.write_text(schema, encoding="utf-8")
            TEMPLATES.write_text(templates, encoding="utf-8")
            print(f"written: {summary}")
            return 0
        stale = [str(path.relative_to(HERE.parent)) for path, text in ((SCHEMA, schema), (TEMPLATES, templates))
                 if not path.is_file() or path.read_text(encoding="utf-8") != text]
        if stale:
            print(f"not what tools/saip_gen.py writes: {', '.join(stale)}; run it with 'write'")
            return 1
        print(f"as generated: {summary}")
        return 0
    except Mismatch as mismatch:
        print(f"saip_gen: {mismatch}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
