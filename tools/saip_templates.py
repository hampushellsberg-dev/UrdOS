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

"""UrdOS: the card's tables of the file system templates, from the tables of the document.

tools/saip_annex_a.py reads Annex A of the TCA eUICC Profile Package specification into
tools/data/saip_templates.tsv (version 3.4.1 of the document) and saip_templates_2.3.1.tsv
(version 2.3.1, which has the first versions of five templates that the newer document gives
only from their second version on). A template both documents define is taken from the newer
one, after a check that the two say the same. This module joins every file of a template with the member of
the element type that carries it (by name, in the order both have), works out where in the
template's tree the file stands, turns the "Default Value" cell into the pattern a card fills a
file with (ETSI TS 102 222 v17.1 clause 6.3.2.2.2), and writes the result as a C include.
tools/saip_gen.py calls it.

What is not built is said here, with the reason, and nowhere else: the card answers a template
that is not in its tables with template-not-supported.
"""
from __future__ import annotations

import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[0]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)
import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
ROWS = HERE / "data" / "saip_templates.tsv"
ROWS_2_3_1 = HERE / "data" / "saip_templates_2.3.1.tsv"

# The element type that carries each template.
ELEMENT_TYPES = {
    "mf": "PE-MF", "cd": "PE-CD", "telecom": "PE-TELECOM", "usim": "PE-USIM", "opt-usim": "PE-OPT-USIM", "phonebook": "PE-PHONEBOOK",
    "gsm-access": "PE-GSM-ACCESS", "df-5gs": "PE-DF-5GS", "df-saip": "PE-DF-SAIP", "df-snpn": "PE-DF-SNPN", "df-5gprose": "PE-DF-5GPROSE",
    "isim": "PE-ISIM", "opt-isim": "PE-OPT-ISIM", "csim": "PE-CSIM", "opt-csim": "PE-OPT-CSIM", "eap": "PE-EAP", "iot": "PE-IoT",
    "opt-iot": "PE-OPT-IoT", "ssim": "PE-SSIM",
}

# Templates of Annex B that the build does not have, and why.
NOT_BUILT = {
    ("csim", 1): "no CSIM application",
    ("opt-csim", 1): "no CSIM application",
    ("csim", 2): "no CSIM application",
    ("opt-csim", 2): "no CSIM application",
}

# Where the files of a template go that have no directory of the template above them.
PLACE_ROOT, PLACE_MF, PLACE_APPLICATION = "ROOT", "MF", "APPLICATION"
PLACES = {
    "mf": PLACE_ROOT, "cd": PLACE_MF, "telecom": PLACE_MF, "usim": PLACE_MF, "isim": PLACE_MF,
    "opt-usim": PLACE_APPLICATION, "opt-isim": PLACE_APPLICATION, "phonebook": PLACE_APPLICATION, "gsm-access": PLACE_APPLICATION,
    "df-5gs": PLACE_APPLICATION, "df-saip": PLACE_APPLICATION, "df-snpn": PLACE_APPLICATION, "df-5gprose": PLACE_APPLICATION,
    # C17: PE-EAP "shall come after creation of the ADF that supports the EAP feature" (clause 8.1.3, page
    # 19); PE-IoT makes the MF and the ADF USIM (clause 8.3.4.8.1, page 43); PE-OPT-IoT the files "under
    # the USIM ADF previously created"; PE-SSIM "shall come after the creation of the MF" (page 17).
    "eap": PLACE_APPLICATION, "iot": PLACE_ROOT, "opt-iot": PLACE_APPLICATION, "ssim": PLACE_MF,
}

# A template's own files at the MF level are those of the templates that make the MF (the MF template,
# and the IoT one: EF PL, EF ICCID, EF DIR, EF ARR and EF UMPC, Annex A clause 9.10.1, page 105).
MAKES_MF = ("mf", "iot")

KINDS = {"MF": "MF", "DF": "DF", "ADF": "ADF", "TR": "TRANSPARENT", "LF": "LINEAR_FIXED", "CY": "CYCLIC", "BER-TLV": "BER_TLV"}
# Names the module spells in a way of its own, and two files the module of version 3.4.1 has renamed: its member under
# tag 'BF49' of PE-OPT-USIM "was known as ef-iwl in Version 3.2 and earlier", and its member under tag 'AB' of PE-DF-5GS is
# ef-nsi in the module of version 2.3.1 (tools/saip_gen.py compares the tags of the two modules).
ALIASES = {"efacmmax": "efacmax", "efiwl": "efial", "efnsi": "efsupinai"}


class Mismatch(Exception):
    """The tables and the module do not fit together as this tool expects."""


def norm(name: str) -> str:
    name = re.sub(r"\(?[Ss]ee [Nn][Oo][Tt][Ee].*$", "", name.replace(" / ", " "))
    return re.sub(r"[^a-z0-9]", "", name.lower())


def read_rows(path: pathlib.Path, document: str) -> list[dict]:
    templates: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if parts[0] == "template":
            templates.append({"name": parts[1], "arc": int(parts[2]), "version": int(parts[3]), "default": parts[4] == "created-by-default",
                              "clause": parts[5], "page": parts[6], "document": document, "files": [], "notes": []})
        elif parts[0] == "file":
            keys = ("service", "fid", "name", "type", "records", "size", "arr", "sfi", "value", "required", "parameters", "since", "page")
            templates[-1]["files"].append(dict(zip(keys, (part if part != "-" else "" for part in parts[1:]))))
        elif parts[0] == "note" and templates:
            templates[-1]["notes"].append(parts[1])
    return templates


def what_counts(template: dict) -> list:
    """A template as the card reads it: without what is advice to a profile's creator, and without the wrapping of the page."""
    rows = []
    for file in template["files"]:
        value = re.sub(r"\s+", "", file["value"].replace(" / ", " ").replace("\u2026", "...").replace("..", "\u2026").replace("\u2026.", "\u2026"))
        rows.append((file["fid"].replace(" / ", " "), norm(file["name"]), file["type"].replace(" / ", "").replace(" ", ""),
                     re.sub(r"\s*\(?[Ss]ee.*$", "", file["records"].replace(" / ", " ")), re.sub(r"\s*\(?[Ss]ee.*$", "", file["size"].replace(" / ", " ")),
                     file["arr"], file["sfi"], value, file["required"].strip().upper()[:1]))
    return [template["default"], rows]


def all_templates() -> list[dict]:
    """The templates of both documents: the newer one's where both have one, which then have to say the same."""
    newer = read_rows(ROWS, "3.4.1")
    by_key = {(t["name"], t["version"]): t for t in newer}
    merged = list(newer)
    for template in read_rows(ROWS_2_3_1, "2.3.1"):
        key = (template["name"], template["version"])
        if key in by_key:
            if what_counts(template) != what_counts(by_key[key]):
                raise Mismatch(f"template {key[0]} {key[1]} is not the same in the two versions of the document")
        else:
            merged.append(template)
    return sorted(merged, key=lambda t: (t["arc"], t["version"]))


def number(cell: str, where: str) -> int | None:
    """A cell that holds a number, or says the profile gives it ('X'), or that there is none."""
    cell = re.sub(r"\(?\s*[Ss]ee.*$", "", cell.replace(" / ", " ")).strip()
    if cell in ("", "NA"):
        return 0
    if cell == "X":
        return None
    if not re.fullmatch(r"\d+", cell):
        raise Mismatch(f"{where}: {cell!r} is no number")
    return int(cell)


def pattern(cell: str, size: int | None, records: int | None, kind: str, where: str) -> tuple[str, bytes]:
    """The default content of a file as (kind, octets)."""
    cell = cell.replace(" / ", " ").strip()
    if cell == "":
        return "NONE", b""
    if cell == "No TLV":
        return "NO_TLV", b""
    if cell.startswith("eUICC Platform"):
        return "PLATFORM", b""
    if cell.startswith("Non-pattern"):
        # "Non-pattern content as per Note N" (Annex A clause 9.10.1, page 105): what the note
        # says is the card's to make (core/src/pkg_files.c), named here by the note's number.
        m = re.fullmatch(r"Non-pattern content as per Note (\d)", cell)
        if m is None:
            raise Mismatch(f"{where}: a default value given by a note, which this tool does not read: {cell!r}")
        return "NOTE", bytes([int(m.group(1))])
    repeat = cell.startswith("Repeat ")
    if repeat:
        cell = cell[len("Repeat "):]
    text = re.sub(r"\s+", "", cell.replace("…", "...").replace("..", "…").replace("….", "…"))
    parts = text.split("…")
    if any(not re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", part) for part in parts) or len(parts) > 2:
        raise Mismatch(f"{where}: a default value that does not read: {cell!r}")
    if len(parts) == 1:
        return ("REPEAT" if repeat else "FILL"), bytes.fromhex(parts[0])
    left, right = bytes.fromhex(parts[0]), bytes.fromhex(parts[1])
    if repeat or left[-1] != right[0]:
        raise Mismatch(f"{where}: a run in a default value that does not read: {cell!r}")
    if len(right) == 1:
        # Octets, then one octet to the end: a filling pattern as it stands.
        return "FILL", left
    # A run in the middle has a length only in a file of a known size.
    if kind not in ("TRANSPARENT", "LINEAR_FIXED", "CYCLIC") or not size:
        raise Mismatch(f"{where}: a run in the middle of the default value of a file without a size")
    run = size - (len(left) - 1) - (len(right) - 1)
    if run < 1:
        raise Mismatch(f"{where}: a default value longer than its file")
    return "FILL", left[:-1] + bytes([left[-1]]) * run + right[1:]


def high_update(notes: list[str], files: list[dict], where: str) -> set[int]:
    """The files a template names as having a high update activity, as indexes."""
    found: set[int] = set()
    for note in notes:
        match = re.search(r"[Ff]iles with high update activity(?: in this template are)?:\s*(.*?)\.?$", note) or \
            re.search(r"^The files (.*?) are High update activity files", note)
        if not match:
            continue
        listed = match.group(1).strip()
        if listed == "none":
            continue
        for name in re.split(r",\s*|\s+and\s+", listed):
            hits = [i for i, f in enumerate(files) if norm(f["name"]) == norm(name)]
            if not hits:
                raise Mismatch(f"{where}: {name!r} has a high update activity and is no file of the template")
            found.update(hits)
    return found


def members_of(spec, saip_gen, type_name: str) -> list[tuple[str, int, bool]]:
    rows = []
    for member in saip_gen.members_of(spec.types[type_name].type)[2:]:
        form, tag_number = saip_gen.tag_of(member)
        if form != 0xA0:
            raise Mismatch(f"{type_name}.{member.name}: a File member that is not a constructed context tag")
        rows.append((member.name, tag_number, bool(getattr(member, "optional", False))))
    return rows


def join(template: dict, members: list[tuple[str, int, bool]]) -> None:
    """Give every file of the template the tag number of the member that carries it: by name, in the order both have."""
    at = 0
    where = f"{template['name']} {template['version']}"
    for file in template["files"]:
        want = norm(file["name"])
        want = ALIASES.get(want, want)
        if template["name"] == "iot" and re.search(r"See\s*/?\s*Note 8", file["name"]):
            # "Note 8: This file is under the ADF USIM and is named ef-arr-usim in the ASN.1 code" (clause 9.10.1, page 106).
            want = "efarrusim"
        hit = next((i for i in range(at, len(members))
                    if norm(members[i][0]) == want or norm(members[i][0]) == "df" + want), None)
        if hit is None:
            raise Mismatch(f"{where}: no member for {file['name']!r} (from member {at} on)")
        file["member"], file["optional"] = members[hit][1], members[hit][2]
        at = hit + 1


def tree(template: dict) -> None:
    """Each file's directory, as the index of its row in the template or None for the template's place."""
    first_level: int | None = None
    second_level: int | None = None
    where = f"{template['name']} {template['version']}"
    for index, file in enumerate(template["files"]):
        kind = KINDS.get(file["type"].replace(" / ", "").replace(" ", ""))
        if kind is None:
            raise Mismatch(f"{where}: file type {file['type']!r}")
        file["kind"] = kind
        fid = file["fid"].split(" ")[0]
        if kind == "MF":
            if index != 0:
                raise Mismatch(f"{where}: an MF that is not the first file")
            file["parent"], first_level = None, None
            file["root"] = True
            continue
        if kind == "ADF":
            file["parent"], first_level, second_level = None, index, None
            # The temporary identifier of an ADF is the profile's, but for the IoT template's ADF USIM, whose '7FF1'
            # stands in the table with "See Note 4" (fileID is "conditional for IoT Minimal Profiles", clause 8.3.3).
            file["fid_value"] = int(fid, 16) if re.fullmatch(r"[0-9A-F]{4}", fid) else 0
            continue
        if kind == "DF" and fid == "" and "FID" in file["parameters"]:
            # DF EAP has no identifier of its own; the profile gives it ("Parameters: FID",
            # Annex A clause 9.8, page 103), and the template's EFs '4Fxx' stand beneath it.
            file["parent"], second_level = first_level, index
            file["fid_value"] = 0
            continue
        if not re.fullmatch(r"[0-9A-F]{4}", fid):
            raise Mismatch(f"{where}: file identifier {file['fid']!r}")
        file["fid_value"] = int(fid, 16)
        high = int(fid[:2], 16)
        if kind == "DF":
            if high == 0x7F:
                file["parent"], first_level, second_level = None, index, None
            elif high == 0x5F:
                file["parent"], second_level = first_level, index
            else:
                raise Mismatch(f"{where}: a directory {fid}")
            continue
        if high == 0x2F:
            if template["name"] not in MAKES_MF:
                raise Mismatch(f"{where}: {fid} outside the template of the MF")
            file["parent"] = 0
        elif high == 0x6F:
            file["parent"] = first_level
            second_level = None
        elif high == 0x4F:
            if second_level is None and first_level is not None:
                raise Mismatch(f"{where}: {fid} without a directory of the second level above it")
            file["parent"] = second_level
        else:
            raise Mismatch(f"{where}: an EF {fid}")
    template["files"][0].setdefault("fid_value", 0x3F00)


def phonebook(templates: list[dict]) -> None:
    """"The template for DF Phonebook at the USIM level is the same as the template for DF Phonebook at the DF Telecom level" (clause 9.5.3)."""
    target = next(t for t in templates if t["name"] == "phonebook")
    if target["files"]:
        raise Mismatch("the phonebook template has a table of its own now")
    parts = []
    for source in (t for t in templates if t["name"] == "telecom"):
        start = next(i for i, f in enumerate(source["files"]) if norm(f["name"]) == "dfphonebook")
        end = next((i for i in range(start + 1, len(source["files"])) if source["files"][i]["type"] == "DF"), len(source["files"]))
        # A name that wraps in one table and not in the other is the same name.
        parts.append([{k: (v.replace(" / ", " ") if k == "name" else v) for k, v in f.items() if k not in ("since", "page", "service")}
                      for f in source["files"][start:end]])
    if any(part != parts[0] for part in parts[1:]):
        raise Mismatch("DF Phonebook is not the same in the versions of the telecom template")
    target["files"] = [dict(f) for f in parts[0]]
    # "The same as the template for DF Phonebook at the DF Telecom level": so are the files of it with a high update activity.
    telecom = next(t for t in templates if t["name"] == "telecom")
    busy = high_update(telecom["notes"], telecom["files"], "telecom")
    names = [telecom["files"][i]["name"].replace(" / ", " ") for i in sorted(busy)
             if any(norm(telecom["files"][i]["name"]) == norm(f["name"]) and telecom["files"][i]["fid"] == f["fid"] for f in target["files"])]
    if names:
        target["notes"] = ["Files with high update activity in this template are: " + ", ".join(names) + "."]


def whole(templates: list[dict], spec, older_spec, saip_gen) -> None:
    """
    No row of a table was lost on the way from the page. Two checks, because a row that stands first on a page, with no
    rule above it, was lost once: a template has as many files as the element type that carries it has members, in the
    module of the document that defines it (version 2.3.1 for the templates read from it, version 3.4.1 for the newest
    version of each template); and a version of a template has every file of the version before it.
    """
    newest: dict[str, int] = {}
    for template in templates:
        if template["document"] == "3.4.1":
            newest[template["name"]] = max(newest.get(template["name"], 0), template["version"])
    by_key = {(t["name"], t["version"]): t for t in templates}
    for template in templates:
        name, version = template["name"], template["version"]
        if name == "phonebook":
            continue
        module = older_spec if template["document"] == "2.3.1" else (spec if version == newest[name] else None)
        if module is not None:
            members = len(saip_gen.members_of(module.types[ELEMENT_TYPES[name]].type)) - 2
            if members != len(template["files"]):
                raise Mismatch(f"template {name} {version}: {len(template['files'])} files in the table, {members} members in the module of "
                               f"version {template['document']}")
        before = by_key.get((name, version - 1))
        if before is not None:
            have = {(f["fid"].replace(" / ", " "), norm(f["name"])) for f in template["files"]}
            have |= {(fid, ALIASES.get(n, n)) for fid, n in have}
            gone = [f["name"] for f in before["files"]
                    if (f["fid"].replace(" / ", " "), ALIASES.get(norm(f["name"]), norm(f["name"]))) not in have]
            if gone:
                raise Mismatch(f"template {name} {version} lacks files its version {version - 1} has: {gone}")


def render(spec, saip_gen, identifiers: list[tuple[str, int, int]], older_spec) -> tuple[str, str]:
    """(the include with the tables, lines for the schema header that say which template is built)."""
    templates = all_templates()
    whole(templates, spec, older_spec, saip_gen)
    phonebook(templates)
    readable = {(t["name"], t["version"]) for t in templates}
    listed = {(name, version) for name, _arc, version in identifiers}
    if not readable <= listed:
        raise Mismatch(f"templates the document has and Annex B does not: {sorted(readable - listed)}")
    for key in listed - readable:
        if key not in NOT_BUILT:
            raise Mismatch(f"template {key} is in Annex B, has no table, and no reason why it is not built")
    built = [t for t in templates if (t["name"], t["version"]) not in NOT_BUILT]
    pool = bytearray()
    lines = [
        C_HEADER + "/* Generated by tools/saip_gen.py from tools/data/saip_templates.tsv and saip_templates_2.3.1.tsv: the file system",
        "   templates of Annex A of the TCA eUICC Profile Package specification, versions 3.4.1 and 2.3.1, as read from the",
        "   documents by tools/saip_annex_a.py. Do not edit. */",
        "",
        "static const template_file TEMPLATE_FILES[] = {",
    ]
    infos = []
    total = 0
    for template in built:
        where = f"{template['name']} {template['version']}"
        join(template, members_of(spec, saip_gen, ELEMENT_TYPES[template["name"]]))
        tree(template)
        busy = high_update(template["notes"], template["files"], where)
        lines.append(f"    /* {where}: clause {template['clause']}, {template['page']} of version {template['document']} of the document */")
        for index, file in enumerate(template["files"]):
            here = f"{where}, {file['name']}"
            kind = file["kind"]
            records = number(file["records"], here)
            size = number(file["size"], here)
            what, octets = pattern(file["value"], size, records, kind, here)
            note = None
            if what == "NOTE":
                # The note's number takes the place of the octets: the card makes the content (core/src/pkg_files.c).
                note, octets = octets[0], b""
            at = note if note is not None else (pool.find(octets) if octets else 0)
            if octets and at < 0:
                at = len(pool)
                pool += octets
            flags = []
            if file["required"].strip().upper().startswith("Y"):
                flags.append("TEMPLATE_CONTENT_REQUIRED")
            if index in busy:
                flags.append("TEMPLATE_HIGH_UPDATE")
            if records is None:
                flags.append("TEMPLATE_RECORDS_GIVEN")
            if size is None:
                flags.append("TEMPLATE_SIZE_GIVEN")
            if file.get("optional"):
                flags.append("TEMPLATE_MEMBER_OPTIONAL")
            if size is not None and size > 0xFFFF or (records or 0) > 254 or len(octets) > 255:
                raise Mismatch(f"{here}: a number too large for the table")
            parent = "TEMPLATE_PLACE" if file["parent"] is None else str(file["parent"])
            sfi = int(file["sfi"], 16) if file["sfi"] else 0
            arr = number(file["arr"], here)
            lines.append(f"    {{ {file['member']}, TEMPLATE_{kind}, {' | '.join(flags) if flags else '0'}, {parent}, 0x{file['fid_value']:04X}u, "
                         f"{size or 0}, {records or 0}, {arr}, 0x{sfi:02X}u, TEMPLATE_VALUE_{what}, {at}, {len(octets)} }}, /* {file['name'].replace(' / ', ' ')} */")
        infos.append(f"    {{ URDOS_SAIP_ELEMENT_{saip_gen.c_name(template['name'])}, {template['arc']}, {template['version']}, "
                     f"{'true' if template['default'] else 'false'}, TEMPLATE_IN_{PLACES[template['name']]}, {total}, "
                     f"{len(template['files'])} }}, /* {where} */")
        total += len(template["files"])
    lines.append("};")
    lines.append("")
    lines.append("static const template_info TEMPLATES[] = {")
    lines.extend(infos)
    lines.append("};")
    lines.append("")
    lines.append("/* The octets of the default values; a file's are a run of them. */")
    lines.append("static const uint8_t TEMPLATE_VALUES[] = {")
    for start in range(0, len(pool), 24):
        lines.append("    " + " ".join(f"0x{octet:02X}," for octet in pool[start:start + 24]))
    lines.append("};")
    lines.append("")
    built_keys = {(t["name"], t["version"]) for t in built}
    rows = []
    for name, arc, version in identifiers:
        reason = NOT_BUILT.get((name, version))
        if (name, version) in built_keys:
            rows.append(f"X({saip_gen.c_name(name)}, {arc}, {version}, true)")
        else:
            rows.append(f"X({saip_gen.c_name(name)}, {arc}, {version}, false) /* {reason} */")
    return "\n".join(lines), rows, total, len(pool)
