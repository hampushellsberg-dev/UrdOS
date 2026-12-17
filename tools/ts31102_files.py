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

"""UrdOS: the files of a USIM, as the tables of TS 31.102 v19.5 clause 4 give them.

TS 31.122 v18.6 clause 7.1 holds every EF of a card to "the tables for each EF in TS 31.102 [3],
clause 4": its identifier under its directory, its structure, its size or record length, its SFI
and its access conditions. This tool reads those tables out of the library's pages, every EF
heading of clause 4 (a lettered one, such as 4.2.104a, too), into tools/data/ts31102_files.tsv,
which tests/test_conf_31122.py holds a card to. Five EFs of the USIM are defined by reference to TS 31.103 ("For the structure, content
and coding of this file, see EF... in TS 31.103"): their tables are read from TS 31.103 v19 clause
4 by the same reader. Five headings of the TELECOM level have no table, and are rows of their own
with the words that say why. Annex H (normative), the list of SFI values, is read whole beside
clause 4: its 110 rows in twelve lists, one per directory, each held to the row of its EF.

A row: clause, name, directory (a path of file identifiers from the MF, the USIM as "ADF"),
identifier, structure (tr, lf, cy, bt), status (M, O or C), SFI (two hexadecimal digits, YY for
"an SFI, its value free", Optional for an SFI that may be there, - for none), size (the words of
the table), the access condition of each access mode, as the table writes it, and the SFI Annex H
assigns the EF (- for none).

Usage:
  ts31102_files.py write <TS 31.102 v19.5 pages> <TS 31.103 v19 pages>
  ts31102_files.py check <TS 31.102 v19.5 pages> <TS 31.103 v19 pages>
  ts31102_files.py self-test <TS 31.102 v19.5 pages> <TS 31.103 v19 pages>
write makes the table from the pages; check says whether the table in the tree is what they give,
whether every EF heading of clause 4 in the document's table of contents has a row of its own, and
where clause 4 and Annex H give an EF different SFIs (each such EF named in ANNEX_H_DIFFERS with
the reading taken).
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TABLE = ROOT / "tools" / "data" / "ts31102_files.tsv"
COLUMNS = ("clause", "name", "directory", "identifier", "structure", "status", "sfi", "size",
           "read", "update", "increase", "deactivate", "activate", "annex_h")
# What is no text of the document on the library's pages: the page markers, the code fences, the
# running header and footer, and the lines of the table of contents (dot leaders).
NOISE = re.compile(r"^(# Page \d+|```.*|\s*3GPP TS 31\.10[23] version 19\.\d\.0.*|\s*ETSI\s*|.*ETSI TS 131 10[23] V19\.\d\.0.*)$")
# A clause of clause 4, lettered too: TS 31.102 v19.5 page 126 has 4.2.104a, EF ePDGIdEm, between 4.2.104 and 4.2.105.
HEADING = re.compile(r"^\s*(4(?:\.\d+)+[a-z]?)\s+(\S.*?)\s*$")
MODE = re.compile(r"^\s*(READ|UPDATE|INCREASE|DEACTIVATE|ACTIVATE|DEACTIVE)\s+(.+?)\s*$")
# Misprints of the document, each read as what it plainly means (tests/conformance/NOTES.md).
MISPRINTS = {
    ("4.2.45", "DEACTIVE"): "DEACTIVATE",  # TS 31.102 v19.5 page 65, EF EXT4
}
STRUCTURES = {"transparent": "tr", "linear fixed": "lf", "cyclic": "cy", "ber-tlv": "bt"}
# The directory of each clause of EFs: the USIM's own EFs, its DFs (clause 4.3), the TELECOM
# level and its DFs (clause 4.6.0). The identifiers are read from those two lists and held to
# what is written here.
DIRECTORIES = {
    "4.2": ("ADF", None),
    "4.4.1": ("ADF/5F70", "DFSoLSA"), "4.4.2": ("ADF/5F3A", "DFPHONEBOOK"), "4.4.3": ("ADF/5F3B", "DFGSM-ACCESS"),
    "4.4.4": ("ADF/5F3C", "DFMexE"), "4.4.5": ("ADF/5F40", "DFWLAN"), "4.4.6": ("ADF/5F50", "DFHNB"),
    "4.4.8": ("ADF/5F90", "DFProSe"), "4.4.9": ("ADF/5FA0", "DFACDC"), "4.4.10": ("ADF/5FB0", "DFTV"),
    "4.4.11": ("ADF/5FC0", "DF5GS"), "4.4.12": ("ADF/5FE0", "DFSNPN"), "4.4.13": ("ADF/5FF0", "DF5G_ProSe"),
    "4.4.14": ("ADF/5FF1", "DF5MBSUECONFIG"),
    "4.5": ("7F10", None),
    "4.6.1": ("7F10/5F50", "DFGRAPHICS"), "4.6.2": ("7F10/5F3A", "DFPHONEBOOK"), "4.6.3": ("7F10/5F3B", "DFMULTIMEDIA"),
    "4.6.4": ("7F10/5F3D", "DFMCS"), "4.6.5": ("7F10/5F3E", "DFV2X"), "4.6.6": ("7F10/5F3F", "DFA2X"),
}


def document(pages: pathlib.Path) -> list[str]:
    lines = []
    for page in sorted(pages.glob("page-*.md")):
        for raw in page.read_text(encoding="utf-8").splitlines():
            if NOISE.match(raw) or "....." in raw:
                continue
            lines.append(raw.replace("\u2018", "'").replace("\u2019", "'").rstrip())
    return lines


def clause4(lines: list[str], first: str, last: str) -> list[str]:
    start = next(i for i, line in enumerate(lines) if re.match(r"^\s*4\s+" + first + r"\s*$", line))
    end = next(i for i, line in enumerate(lines) if i > start and re.match(r"^\s*5\s+" + last + r"\s*$", line))
    return lines[start:end]


def sections(body: list[str]) -> list[tuple[int, str, str]]:
    return [(i, m.group(1), m.group(2)) for i, line in enumerate(body) if (m := HEADING.match(line))]


def field(block: list[str], pattern: str) -> str | None:
    for line in block:
        m = re.search(pattern, line)
        if m:
            return m.group(1).strip()
    return None


def ef_tables(body: list[str]) -> list[dict[str, str]]:
    """Every EF heading of the clause, with the fields of its table (or the words that stand in for one)."""
    heads = sections(body)
    found = []
    for at, (i, number, title) in enumerate(heads):
        if not title.startswith("EF"):
            continue
        block = body[i + 1:heads[at + 1][0] if at + 1 < len(heads) else len(body)]
        row = {"clause": number, "name": title.split()[0]}
        ident = field(block, r"Identifier:\s*'([0-9A-Fa-fXx]{2}\s?[0-9A-Fa-fXx]{2})'")
        if ident is None:
            reference = field(block, r"[Ff]or the structure, content and coding of this file, see\s+(.+?)\.?\s*$")
            row["note"] = ("see " + reference) if reference else " ".join(line.strip() for line in block if line.strip())
            found.append(row)
            continue
        row["identifier"] = ident.replace(" ", "").upper()
        structure = field(block, r"Structure:\s*([A-Za-z -]+?)(?:\s{2,}|$)")
        row["structure"] = STRUCTURES[structure.lower()] if structure else ""
        status = field(block, r"\b(Mandatory|Optional|Conditional)\b")
        row["status"] = status[0] if status else ""
        # The colon with a space before it too: 4.4.5.1, EF Pseudo, page 167 writes "SFI : '01'".
        sfi = field(block, r"SFI\s*:\s*(.+?)(?:\s{2,}|$)")
        if sfi is None:
            row["sfi"] = "-"
        elif m := re.fullmatch(r"'\s*([0-9A-F]{2})\s*'?", sfi):
            row["sfi"] = m.group(1)
        elif sfi.startswith("'YY'") or sfi.startswith("'XX'"):
            row["sfi"] = "YY"
        else:
            row["sfi"] = sfi
        size = field(block, r"(?:File size|File Size|File length|File Length|Record length|Record Length|Record size|Record Size)\s*:\s*(.+?)(?:\s{2,}|Update activity|$)")
        row["size"] = size or ""
        at_access = next((j for j, line in enumerate(block) if "Access Conditions" in line), None)
        last = None
        for line in block[at_access + 1:at_access + 14] if at_access is not None else []:
            m = MODE.match(line)
            if m:
                mode = MISPRINTS.get((number, m.group(1)), m.group(1))
                if mode == "DEACTIVE":
                    raise SystemExit(f"{number}: 'DEACTIVE' where no misprint is noted")
                row[mode.lower()] = m.group(2)
                last = mode.lower()
            elif last and line.strip().startswith("("):
                row[last] += " " + line.strip()
            elif last and line.strip():
                break
        found.append(row)
    return found


def directory_lists(body: list[str]) -> dict[str, str]:
    """The DFs of clauses 4.3 and 4.6.0: each name with its identifier, as the two lists write them."""
    names = {}
    heads = sections(body)
    for number, prefix in (("4.3", "ADF/"), ("4.6.0", "7F10/")):
        i = next(j for j, n, t in heads if n == number)
        k = next(j for j, n, t in heads if j > i)
        for line in body[i:k]:
            m = re.match(r"^\s*-?\s*(DF\S+)\s+'([0-9A-F]{4})'", line)
            if m:
                names[prefix + m.group(1)] = m.group(2)
    return names


def directory_of(number: str, lists: dict[str, str]) -> str:
    for prefix in sorted(DIRECTORIES, key=len, reverse=True):
        if number.startswith(prefix + "."):
            path, name = DIRECTORIES[prefix]
            if name is not None:
                listed = lists.get(path.split("/")[0] + "/" + name)
                if listed != path.split("/")[-1]:
                    raise SystemExit(f"{number}: {name} is {listed} in the lists of clauses 4.3 and 4.6.0, not {path}")
            return path
    raise SystemExit(f"{number}: no directory for this clause")


def rows_of(ts31102: pathlib.Path, ts31103: pathlib.Path) -> list[dict[str, str]]:
    body = clause4(document(ts31102), "Contents of the Files", "Application protocol")
    lists = directory_lists(body)
    isim = {row["name"]: row for row in ef_tables(clause4(document(ts31103), "Files", r"Application protocol"))}
    rows = []
    for row in ef_tables(body):
        row["directory"] = directory_of(row["clause"], lists)
        note = row.pop("note", None)
        if note and note.startswith("see ") and "TS 31.103" in note:
            target = isim.get(row["name"])
            if target is None or "identifier" not in target:
                raise SystemExit(f"{row['clause']} {row['name']}: no table for it in TS 31.103 clause 4")
            row.update({k: v for k, v in target.items() if k not in ("clause", "name")})
            row["size"] = (row.get("size") or "") + f" (TS 31.103 v19 {target['clause']})"
        elif note:
            row["identifier"] = "-"
            row["size"] = "no table: " + note
        rows.append(row)
    sfis = annex_h(document(ts31102))
    for (directory, identifier), sfi in sfis.items():
        matches = [row for row in rows if row["directory"] == directory and row.get("identifier") == identifier]
        if len(matches) != 1:
            raise SystemExit(f"Annex H: {directory}/{identifier} '{sfi}' is the EF of {len(matches)} rows of clause 4, not one")
        matches[0]["annex_h"] = sfi
    for row in rows:
        row.setdefault("annex_h", "-")
    return rows


# Annex H (normative), pages 396 to 399: each list's directory, by the name the list gives it, and its rows as counted on
# the pages by hand (a second reading the parse is held to): 110 in all.
ANNEX_H = {
    "1": ("USIM ADF", "ADF", 30), "2": ("DF GSM-ACCESS", "ADF/5F3B", 2), "3": ("DF WLAN", "ADF/5F40", 11),
    "4": ("DF HNB", "ADF/5F50", 6), "5": ("DF ProSe", "ADF/5F90", 14), "6": ("DF ACDC", "ADF/5FA0", 1),
    "7": ("DF MCS", "7F10/5F3D", 2), "8": ("DF V2X", "7F10/5F3E", 4), "9": ("DF 5GS", "ADF/5FC0", 19),
    "10": ("DF 5G ProSe", "ADF/5FF0", 13), "11": ("DF SNPN", "ADF/5FE0", 2), "12": ("DF A2X", "7F10/5F3F", 6),
}
ANNEX_H_LIST = re.compile(r"^\s*H\.(\d+)\s+List of SFI Values at the (.+?) Level\s*$")
# A row: the file identifier (H.1 prints '6F7E without its closing quote), the SFI, the description.
ANNEX_H_ROW = re.compile(r"^\s*'([0-9A-F]{4})'?\s+'([0-9A-F]{2})'\s+\S")


def annex_h(lines: list[str]) -> dict[tuple[str, str], str]:
    """Annex H whole: (directory, identifier) to the SFI it assigns."""
    start = next(i for i, line in enumerate(lines) if re.match(r"^\s*Annex H \(normative\):\s*$", line))
    end = next(i for i, line in enumerate(lines) if i > start and re.match(r"^\s*Annex I \(", line))
    found: dict[tuple[str, str], str] = {}
    counts: dict[str, int] = {}
    current = None
    for line in lines[start:end]:
        if m := ANNEX_H_LIST.match(line):
            name, directory, _ = ANNEX_H.get(m.group(1), (None, None, 0))
            if name != m.group(2) or m.group(1) in counts:
                raise SystemExit(f"Annex H: H.{m.group(1)} is the list of {m.group(2)}, ANNEX_H has {name}")
            current = (m.group(1), directory)
            counts[m.group(1)] = 0
        elif (m := ANNEX_H_ROW.match(line)) and current:
            key = (current[1], m.group(1))
            if key in found:
                raise SystemExit(f"Annex H: {key[0]}/{key[1]} twice")
            found[key] = m.group(2)
            counts[current[0]] += 1
    for number, (name, _, rows) in ANNEX_H.items():
        if counts.get(number) != rows:
            raise SystemExit(f"Annex H: H.{number} ({name}) has {counts.get(number)} rows on the pages, {rows} counted by hand")
    return found


# Where Annex H and the EF's table in clause 4 give different SFIs, the reading taken (tests/test_conf_31122.py holds it):
# Annex H is normative and lists the values "assigned in the present document".
ANNEX_H_DIFFERS = {
    "ADF/6F39": "EF ACM, clause 4.2.9 'Optional'; Annex H.1 '1C' with its NOTE (\"When used the value '1C' shall be used\")",
    "7F10/5F3E/4F03": "EF V2XP_PC5, clause 4.6.5.4 'Optional'; Annex H.8 '06'",
    "7F10/5F3E/4F04": "EF V2XP_Uu, clause 4.6.5.5 'Optional'; Annex H.8 '07'",
    "ADF/5FC0/4F0B": "EF URSP, clause 4.4.11.12 'Optional'; Annex H.9 '0B'",
}


def differences(rows: list[dict[str, str]]) -> dict[str, str]:
    """The EFs whose SFI in clause 4 is not the one Annex H assigns, or that clause 4 gives an SFI Annex H does not list."""
    out = {}
    for row in rows:
        if row.get("identifier", "-") == "-":
            continue
        place = f"{row['directory']}/{row['identifier']}"
        if row["annex_h"] != row["sfi"] and (row["annex_h"] != "-" or re.fullmatch(r"[0-9A-F]{2}", row["sfi"])):
            out[place] = f"clause {row['clause']} {row['name']}: '{row['sfi']}', Annex H '{row['annex_h']}'"
    return out


def contents(pages: pathlib.Path) -> set[str]:
    """The EF headings of clause 4 in the document's table of contents (its pages before clause 1), lettered ones too."""
    found = set()
    for page in sorted(pages.glob("page-*.md")):
        text = page.read_text(encoding="utf-8")
        if re.search(r"^1\s+Scope\s*$", text, re.M):
            break
        found.update(m.group(1) for m in re.finditer(r"^\s*(4(?:\.\d+)+[a-z]?)\s+EF", text, re.M))
    return found


# The table is ASCII: the three other characters of its cells, written as ASCII.
ASCII = {"\u2265": ">=", "\u2264": "<=", "\u2026": "..."}


def ascii_of(text: str) -> str:
    for character, written in ASCII.items():
        text = text.replace(character, written)
    if any(ord(c) > 127 for c in text):
        raise SystemExit(f"a character the table does not write: {text!r}")
    return text


def lines_of(rows: list[dict[str, str]]) -> list[str]:
    out = ["# " + "\t".join(COLUMNS) + "\t# TS 31.102 v19.5 clause 4 (and TS 31.103 v19 clause 4 for five EFs), read by tools/ts31102_files.py"]
    for row in rows:
        out.append("\t".join(ascii_of(row.get(column, "") or "") for column in COLUMNS))
    return out


def second_reading(rows: list[dict[str, str]], listed: set[str]) -> list[str]:
    """The rows against the EF headings of the table of contents, and the differences with Annex H against ANNEX_H_DIFFERS."""
    problems = []
    clauses = [row["clause"] for row in rows]
    for clause in sorted(listed - set(clauses)):
        problems.append(f"clause {clause}: an EF heading of the table of contents with no row of its own")
    for clause in sorted(set(clauses) - listed):
        problems.append(f"clause {clause}: a row with no EF heading in the table of contents")
    if len(set(clauses)) != len(clauses):
        problems.append("a clause with two rows")
    differs = differences(rows)
    for place in sorted(set(differs) ^ set(ANNEX_H_DIFFERS)):
        problems.append(f"{place}: " + ("a difference of clause 4 and Annex H that ANNEX_H_DIFFERS does not name" if place in differs
                                       else "named in ANNEX_H_DIFFERS, and clause 4 and Annex H agree"))
    return problems


def self_test(ts31102: pathlib.Path, ts31103: pathlib.Path) -> int:
    """The second reading's checks on plants: a row lost, an SFI changed, an Annex H list read short; each refused."""
    rows = rows_of(ts31102, ts31103)
    listed = contents(ts31102)
    failed = []
    if second_reading(rows, listed):
        failed.append("the pages themselves")
    if not second_reading([r for r in rows if r["clause"] != "4.2.104a"], listed):
        failed.append("a row lost")
    changed = [dict(r, sfi="05") if r.get("identifier") == "4F41" else r for r in rows]
    if not second_reading(changed, listed):
        failed.append("an SFI that differs from Annex H")
    lines = document(ts31102)
    short = [line for line in lines if not re.match(r"^\s*'4F4B'\s+'0B'", line)]
    try:
        annex_h(short)
        failed.append("an Annex H list read short")
    except SystemExit:
        pass
    print(f"ts31102_files.py self-test: {4 - len(failed)} of 4 held" + ("" if not failed else "; not refused: " + ", ".join(failed)))
    return 1 if failed else 0


def main() -> int:
    if len(sys.argv) == 4 and sys.argv[1] == "self-test":
        return self_test(pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))
    if len(sys.argv) != 4 or sys.argv[1] not in ("write", "check"):
        print(__doc__)
        return 2
    rows = rows_of(pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))
    lines = lines_of(rows)
    text = "\n".join(lines) + "\n"
    assigned = sum(1 for row in rows if row["annex_h"] != "-")
    if sys.argv[1] == "write":
        TABLE.write_text(text, encoding="utf-8")
        print(f"{TABLE.relative_to(ROOT)}: {len(lines) - 1} EFs, {assigned} with Annex H's SFI")
        return 0
    problems = []
    held = TABLE.read_text(encoding="utf-8") if TABLE.exists() else ""
    if held != text:
        problems.append(f"{TABLE.relative_to(ROOT)} is not what the pages give")
    listed = contents(pathlib.Path(sys.argv[2]))
    differs = differences(rows)
    for place in sorted(differs):
        print(f"clause 4 and Annex H differ: {place}: {differs[place]}" + (f"; read as {ANNEX_H_DIFFERS[place]}" if place in ANNEX_H_DIFFERS else ""))
    problems += second_reading(rows, listed)
    for problem in problems:
        print("PROBLEM", problem)
    print(f"{TABLE.relative_to(ROOT)}: {len(lines) - 1} EFs, {len(listed)} EF headings in the contents, Annex H's {assigned} SFIs, "
          f"{len(differs)} where clause 4 differs" + ("" if problems else ", as read from the pages"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
