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

"""UrdOS tests: the file system templates the card has, held to pySim's.

Usage: test_templates_pysim.py [--all]

The card's tables come out of the two versions of the document by a reader that follows the
rules of each table (tools/saip_annex_a.py, tools/saip_templates.py). pySim has the same
templates typed in by hand (pySim.esim.saip.templates). Neither knows the other. For every
template both have, this script compares file by file: identifier, type, number of records,
size, access rule, SFI, the default value laid out at the default size, high update activity,
and the directory the file stands in.

A difference is not a failure of either by itself: each one is looked at on the page, and the
ones where the page sides with the card's tables are listed in KNOWN with the page that says
so. The script fails on a difference that is not in that list, and on an entry of the list
that no longer shows.

Ends with 77 (skipped) in a Python without pySim's profile package support.
"""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
import saip_gen  # noqa: E402
import saip_templates  # noqa: E402

# Differences looked at on the page: template, its versions, identifier, field, and what the pages say. "missing"
# is a file of the card's table that pySim has under another identifier, "extra" that other identifier.
LOOKED_AT = (
    ("telecom", (1, 2), ("4F22", "missing"), "EF MMSSMODE is '4F22': version 2.3.1 page 61, version 3.4.1 page 73"),
    ("telecom", (1, 2), ("4F21", "extra"), "EF MMSSMODE is '4F22': version 2.3.1 page 61, version 3.4.1 page 73"),
    ("opt-usim", (1, 2, 3), ("6FB4", "arr"), "EF VBSS has access rule 2: version 2.3.1 page 64, version 3.4.1 pages 79, 83 and 86"),
    ("opt-usim", (1,), ("6FC6", "size"), "EF OPL has records of 18 bytes in the first version: version 2.3.1 page 64; version 3.4.1 "
                                         "marks the row as changed in version 2 (page 79)"),
    ("opt-usim", (1, 2, 3), ("6FCC", "missing"), "EF EXT7 is '6FCC': version 2.3.1 page 64, version 3.4.1 pages 79, 83 and 86"),
    ("opt-usim", (1, 2, 3), ("6FCB", "extra"), "EF EXT7 is '6FCC': version 2.3.1 page 64, version 3.4.1 pages 79, 83 and 86"),
    ("opt-usim", (2, 3), ("6FFE", "missing"), "EF MuDMiDConfigData is '6FFE': version 3.4.1 pages 81, 84 and 88"),
    ("opt-usim", (2, 3), ("6FFD", "extra"), "EF MuDMiDConfigData is '6FFE': version 3.4.1 pages 81, 84 and 88"),
    ("opt-isim", (1,), ("6F47", "value"), "EF SMSR has the default FF...FF in the first version: version 2.3.1 page 70; version 3.4.1 "
                                          "marks the row as changed in version 2 (page 96)"),
    ("opt-isim", (2,), ("6FFE", "missing"), "EF MuDMiDConfigData is '6FFE': version 3.4.1 pages 96 and 97"),
    ("opt-isim", (2,), ("6FFA", "extra"), "EF MuDMiDConfigData is '6FFE': version 3.4.1 pages 96 and 97"),
    ("df-5gs", (1, 2, 3, 4), ("5FC0", "missing"), "DF 5GS is '5FC0': version 2.3.1 page 68, version 3.4.1 pages 90 and 91"),
    ("df-5gs", (1, 2, 3, 4), ("6FC0", "extra"), "DF 5GS is '5FC0': version 2.3.1 page 68, version 3.4.1 pages 90 and 91"),
    ("df-saip", (1,), ("5FD0", "missing"), "DF SAIP is '5FD0': version 2.3.1 page 69, version 3.4.1 page 93"),
    ("df-saip", (1,), ("6FD0", "extra"), "DF SAIP is '5FD0': version 2.3.1 page 69, version 3.4.1 page 93"),
    ("df-snpn", (1,), ("4F01", "sfi"), "EF PWS_SNPN has SFI '01': version 3.4.1 page 93"),
)
KNOWN: dict[tuple[str, int, str, str], str] = {(name, version, fid, field): note
                                               for name, versions, (fid, field), note in LOOKED_AT for version in versions}

TYPES = {"MF": "MF", "DF": "DF", "ADF": "ADF", "TR": "TR", "LF": "LF", "CY": "CY", "BER-TLV": "BT"}


def laid_out(kind: str, octets: bytes, length: int) -> bytes | None:
    """A default value over a file or record of a length, by the two kinds of pattern of TS 102 222 v17.1 clause 6.3.2.2.2."""
    if not length:
        return None
    if kind == "NONE":
        # A file without a default value is filled with 'FF' (clause 9.1 of the format, "Content Required").
        return b"\xff" * length
    if kind == "FILL":
        return (octets + octets[-1:] * length)[:length]
    if kind == "REPEAT":
        return (octets * (length // len(octets) + 1))[:length]
    return None


def main() -> int:
    try:
        from pySim.esim.saip import templates as theirs
    except Exception:
        print("skipped: this Python has no pySim with profile package support")
        return 77
    spec = saip_gen.compiled()
    ours = saip_templates.all_templates()
    saip_templates.phonebook(ours)
    compared = files = 0
    differences: list[tuple[tuple[str, int, str, str], str]] = []
    for template in ours:
        name, version = template["name"], template["version"]
        oid = f"2.23.143.1.2.{template['arc']}" + (f".{version}" if version != 1 else "")
        other = theirs.ProfileTemplateRegistry.get_by_oid(oid)
        # Only what the card has is compared: the tables of the templates it lacks are read and not laid out.
        if other is None or (name, version) in saip_templates.NOT_BUILT:
            continue
        compared += 1
        saip_templates.join(template, saip_templates.members_of(spec, saip_gen, saip_templates.ELEMENT_TYPES[name]))
        saip_templates.tree(template)
        busy = saip_templates.high_update(template["notes"], template["files"], f"{name} {version}")
        mine = template["files"]
        if bool(other.created_by_default) != template["default"]:
            differences.append(((name, version, "-", "kind"), f"created by default: {template['default']} here, {other.created_by_default} in pySim"))
        # pySim has a file for every identifier of a range, and names a file by the directories between it and the template's own.
        by_place: dict[tuple, object] = {}
        for file in other.files:
            # A DF whose FID the profile gives (DF EAP) is None in pySim and 0 in the card's table.
            by_place.setdefault((tuple(file.ppath), (file.fid or 0) if file.file_type != "ADF" else 0), file)
        matched = set()
        for index, file in enumerate(mine):
            where = f"{name} {version}, {file['name'].replace(' / ', ' ')}"
            fid = file["fid_value"] if file["kind"] != "ADF" else 0
            parent = file.get("parent")
            # The directories above the file, without the template's first directory.
            chain: tuple = ()
            if parent is not None and not (parent == 0 and mine[0]["kind"] in ("DF", "ADF", "MF")):
                chain = (mine[parent]["fid_value"],)
            them = by_place.get((chain, fid))
            if them is None and mine[0]["kind"] in ("DF", "ADF") and file is not mine[0]:
                # pySim counts the template's own directory among the directories above a file where the template hangs under another.
                them = by_place.get(((mine[0]["fid_value"],) + chain, fid))
            if them is None:
                differences.append(((name, version, f"{fid:04X}", "missing"), f"{where}: not in pySim's template under {[f'{c:04X}' for c in chain]}"))
                continue
            matched.add(id(them))
            files += 1
            key = f"{fid:04X}"
            kind = TYPES[file["type"].replace(" / ", "").replace(" ", "")]
            if kind != them.file_type:
                differences.append(((name, version, key, "type"), f"{where}: type {kind} here, {them.file_type} in pySim"))
                continue
            records = saip_templates.number(file["records"], where)
            size = saip_templates.number(file["size"], where)
            if kind in ("LF", "CY"):
                if (records or None) != (them.nb_rec or None):
                    differences.append(((name, version, key, "records"), f"{where}: {records} records here, {them.nb_rec} in pySim"))
                if (size or None) != (them.rec_len or None):
                    differences.append(((name, version, key, "size"), f"{where}: record of {size} here, {them.rec_len} in pySim"))
            elif kind in ("TR", "BT"):
                if (size or None) != (them.file_size or None):
                    differences.append(((name, version, key, "size"), f"{where}: size {size} here, {them.file_size} in pySim"))
            arr = saip_templates.number(file["arr"], where)
            if arr != them.arr:
                differences.append(((name, version, key, "arr"), f"{where}: access rule {arr} here, {them.arr} in pySim"))
            sfi = int(file["sfi"], 16) if file["sfi"] else None
            if sfi != them.sfi:
                differences.append(((name, version, key, "sfi"), f"{where}: SFI {sfi} here, {them.sfi} in pySim"))
            if kind in ("TR", "LF", "CY"):
                what, octets = saip_templates.pattern(file["value"], size, records, file["kind"], where)
                length = size or 20
                here = laid_out(what, octets, length)
                try:
                    there = bytes(them.expand_default_value_pattern(length)) if them.default_val else b"\xff" * length
                except Exception as error:  # a pattern pySim does not read
                    there = f"pySim: {error}".encode()
                if what == "REPEAT" and them.default_val and getattr(them, "default_val_repeat", False):
                    there = (bytes.fromhex(them.default_val) * (length // max(1, len(bytes.fromhex(them.default_val))) + 1))[:length]
                if what not in ("PLATFORM", "NOTE") and here != there:
                    differences.append(((name, version, key, "value"),
                                        f"{where}: default {here.hex() if here else None} here, {there.hex() if isinstance(there, bytes) else there} in pySim"))
                if (index in busy) != bool(them.high_update):
                    differences.append(((name, version, key, "update"), f"{where}: high update activity {index in busy} here, {them.high_update} in pySim"))
        # What pySim has and the card's table has not: a file that is no further identifier of a range.
        ranges = []
        for file in mine:
            parts = file["fid"].replace(" / ", " ").split()
            if len(parts) == 3 and parts[1] == "to":
                ranges.append((int(parts[0], 16), int(parts[2], 16)))
        for file in other.files:
            if id(file) not in matched and not any(low < (file.fid or 0) <= high for low, high in ranges):
                differences.append(((name, version, f"{(file.fid or 0):04X}", "extra"), f"{name} {version}: pySim has {file.name} ({(file.fid or 0):04X}) "
                                    f"under {[f'{c:04X}' for c in file.ppath]}, the card's table has not"))
    unexpected = [(key, text) for key, text in differences if key not in KNOWN]
    stale = [key for key in KNOWN if key not in {k for k, _t in differences}]
    for key, text in differences:
        if "--all" in sys.argv or key not in KNOWN:
            print(("known: " if key in KNOWN else f"DIFFERS {key}: ") + text[:150] + (f" [{KNOWN[key]}]" if key in KNOWN else ""))
    for key in stale:
        print(f"STALE: {key} is listed as a known difference and does not show")
    print(f"templates held to pySim's: {compared} of {len(ours)}, {files} files; {len(differences)} differences, "
          f"{len(differences) - len(unexpected)} of them looked at on the page, {len(unexpected)} not; {len(stale)} stale")
    return 1 if unexpected or stale else 0


if __name__ == "__main__":
    sys.exit(main())
