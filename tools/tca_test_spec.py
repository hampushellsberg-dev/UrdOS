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

"""UrdOS: the tables of the profile format's test specification (TCA, v3.4), read from the library.

The eUICC Profile Package Interoperability Test Specification v3.4 says which of its test cases
apply to a card by three tables: Table 1, its options (clause 6.1, pages 24 to 26); Table 2, the
status of each test case per version of the format (clause 6.2, pages 27 to 40), where a status
is M, O, N/A, X, O.i or a condition Ci (clause 6.3.3, page 47); and Table 3, the conditions
(pages 41 to 46). Each test case names the elements its packages are built from (its clause
8.2.x.y.1, a list for a package of version 2 and one for version 3), which the test suite ships as
ASN.1 value files. This tool reads all of it into tools/data/ and holds it to the pages again.

The Profile Header elements come in a Consumer and an M2M form; this card is built for SGP.22 and
SGP.32, for which clause 6.14.1 has the headers without connectivityParameters, the Consumer form.
An element a list names by a name that has no file is looked up by the clause the list cites for it.

Usage:
  tca_test_spec.py write <pages of the test specification> <its ProfileElements folder>
  tca_test_spec.py check <pages of the test specification> <its ProfileElements folder>
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "tools" / "data"
FILES = {
    "options": DATA / "tca_v3.4_options.tsv",
    "applicability": DATA / "tca_v3.4_applicability.tsv",
    "conditions": DATA / "tca_v3.4_conditions.tsv",
    "elements": DATA / "tca_v3.4_elements.tsv",
}
# The first character of Table 1's mnemonic column, per page: the layout of each page differs.
MNEMONIC_COLUMN = {24: 77, 25: 66, 26: 89}
COLUMNS = ("2.1", "2.2", "2.3.1", "3.1", "3.2", "3.x with O_PP_V2", "3.3.1", "3.4.1")
# Clause 6.3.3: the status notations of Table 2 ('NA' is how the table writes N/A).
CELL = re.compile(r"^(M|O|NA|N/A|X|O\.\d+|C\d{3})$")
# Where a fragment of a mnemonic cut at the column's edge starts a word of its own.
SPACED = re.compile(r"^(PE_|API\b)")


def lines_of(pages: pathlib.Path, number: int) -> list[str]:
    return (pages / f"page-{number:03d}.md").read_text(encoding="utf-8").splitlines()


def read_options(pages: pathlib.Path) -> list[tuple[int, str]]:
    """Table 1: (item, mnemonic) for every item 1 to 84; 'VOID' for a void one."""
    fragments: list[str] = []
    items: set[int] = set()
    void: set[int] = set()
    for number, column in MNEMONIC_COLUMN.items():
        for line in lines_of(pages, number):
            if "Table 1: Options" in line:
                break
            if line.lstrip().startswith(("Note1", "Note2", "Note3:", "Note4:", "Note5:")):
                continue
            m = re.match(r"^\s*(\d{1,2})(\s|$)", line[:column] + " ")
            if m and 1 <= int(m.group(1)) <= 84:
                items.add(int(m.group(1)))
                if re.match(r"^\s*\d{1,2}\s+VOID\b", line):
                    void.add(int(m.group(1)))
            right = line[column:].strip() if len(line) > column else ""
            if right and right not in ("Mnemonic", "VOID") and not right.isdigit():
                fragments.append(right)
    mnemonics: list[str] = []
    for fragment in fragments:
        if fragment.startswith("O_"):
            mnemonics.append(fragment)
        elif mnemonics:
            mnemonics[-1] += (" " if SPACED.match(fragment) and not mnemonics[-1].endswith("_") else "") + fragment
    if sorted(items) != list(range(1, 85)):
        raise ValueError(f"Table 1: items {sorted(set(range(1, 85)) - items)} not found")
    numbered = [item for item in range(1, 85) if item not in void]
    if len(numbered) != len(mnemonics):
        raise ValueError(f"Table 1: {len(numbered)} items that are not VOID and {len(mnemonics)} mnemonics")
    named = dict(zip(numbered, mnemonics))
    return [(item, named.get(item, "VOID")) for item in range(1, 85)]


def read_applicability(pages: pathlib.Path) -> dict[str, list[str]]:
    """Table 2: test case -> its 8 status cells, or no cells for a VOID row."""
    rows: dict[str, list[str]] = {}
    current = None
    for number in range(27, 41):
        for line in lines_of(pages, number):
            m = re.match(r"^\s*(8\.2\.\d+\.\d+)\s+(.*)$", line)
            words = line.split()
            if m:
                current = m.group(1)
                if current in rows:
                    raise ValueError(f"Table 2: {current} twice")
                rows[current] = []
                words = m.group(2).split()
            if current is None:
                continue
            cells = [w for w in words if CELL.match(w)]
            if cells:
                if rows[current]:
                    raise ValueError(f"Table 2: {current} has cells on two lines")
                rows[current] = cells
    for case, cells in rows.items():
        if len(cells) not in (0, len(COLUMNS)):
            raise ValueError(f"Table 2: {case} has {len(cells)} cells")
    return rows


def read_conditions(pages: pathlib.Path) -> dict[str, str]:
    """Table 3: condition -> its text, the lines of one joined; a table header a page break left is cut off."""
    found: dict[str, str] = {}
    current = None
    for number in range(41, 47):
        for line in lines_of(pages, number):
            if "Table 3" in line:
                current = None
                continue
            m = re.match(r"^\s*(C\d{3})\s+(.*)$", line)
            if m:
                current = m.group(1)
                found[current] = m.group(2).strip()
            elif current and re.match(r"^\s{10,}\S", line) and not line.strip().isdigit():
                found[current] += " " + line.strip()
    for key, text in found.items():
        # The column headings of the table, which a page break leaves at the end of a condition (C092).
        found[key] = re.split(r"\s+Conditional item\s+Condition\b", text)[0].strip()
    return found


def element_index(elements: pathlib.Path) -> dict[str, str]:
    """Element name -> its file, relative to the folder; the headers in their Consumer form."""
    index: dict[str, str] = {}
    for path in sorted(elements.rglob("*.asn1")):
        relative = path.relative_to(elements)
        if relative.parts[0] == "Profile-Header" and relative.parts[1] != "Consumer":
            continue
        if path.stem in index:
            raise ValueError(f"two files for {path.stem}: {index[path.stem]} and {relative}")
        index[path.stem] = str(relative)
    return index


def clause_names(pages: pathlib.Path) -> dict[str, str]:
    """Clause 6.14: the clause of each test element -> the element's name, from its heading."""
    names: dict[str, str] = {}
    for number in range(60, 337):
        for line in lines_of(pages, number):
            m = re.match(r"^\s*(6\.14(?:\.\d+)+)\.\s+([A-Za-z][A-Za-z0-9-]*[A-Za-z0-9])\s*$", line)
            if m:
                names.setdefault(m.group(1), m.group(2))
    return names


def read_titles(pages: pathlib.Path) -> dict[str, str]:
    """Clause 8.2: test case -> its title, the heading's lines joined up to the case's first subclause."""
    titles: dict[str, str] = {}
    current = None
    previous = ""
    for number in range(373, 662):
        for line in lines_of(pages, number):
            m = re.match(r"^\s*(8\.2\.\d+\.\d+)\.?\s+(\S.*)$", line)
            first = re.match(r"^\s*(8\.2\.\d+\.\d+)\.1\.?\s+Test execution", line)
            if m and not re.match(r"^\s*8\.2\.\d+\.\d+\.\d", line):
                current = m.group(1) if m.group(1) not in titles else None
                if current:
                    titles[current] = m.group(2).strip()
            elif first and first.group(1) not in titles:
                # A case whose heading the document prints without its number (8.2.5.4): the line above.
                titles[first.group(1)] = previous
                UNNUMBERED.add(first.group(1))
                current = None
            elif current and (re.match(r"^\s*8\.2\.\d+\.\d+\.\d", line) or "Profile Package" in line):
                current = None
            elif current and re.match(r"^\s{20,}\S", line) and not line.strip().isdigit():
                # The heading's own lines are indented as it is; a description after it starts at the margin.
                # A word the line break hyphenated ("PE-" / "SecurityDomain") is joined without a space.
                titles[current] += ("" if titles[current].endswith("-") else " ") + line.strip()
            if line.strip() and not line.strip().isdigit() and not line.startswith(("#", "```")):
                previous = line.strip()
    return {case: ascii_text(title.rstrip(". ")) for case, title in titles.items()}


# The test cases whose heading the document prints without its number, filled by read_titles.
UNNUMBERED: set[str] = set()


def ascii_text(text: str) -> str:
    """The document's typographic quotes and dashes in ASCII, as the tree's text is."""
    for wide, narrow in (("\u2018", "'"), ("\u2019", "'"), ("\u201c", '"'), ("\u201d", '"'), ("\u2013", "-"), ("\u2014", "-")):
        text = text.replace(wide, narrow)
    return re.sub(r"\s+", " ", text)


def read_elements(pages: pathlib.Path) -> list[tuple[str, str, str, str, str]]:
    """Clause 8.2: (test case, 'v2' or 'v3', element name as the list writes it, the clause it cites, a remark beside it)."""
    found: list[tuple[str, str, str, str, str]] = []
    current = None
    mode = None
    for number in range(373, 662):
        for line in lines_of(pages, number):
            m = re.match(r"^\s*(8\.2\.\d+\.\d+)\.?\s+(\S.*)$", line)
            first = re.match(r"^\s*(8\.2\.\d+\.\d+)\.1\.?\s+Test execution", line)
            if m and not re.match(r"^\s*8\.2\.\d+\.\d+\.\d", line):
                current, mode = m.group(1), None
                continue
            if first:
                # The lists that follow are this case's, also where its heading has no number (8.2.5.4).
                current, mode = first.group(1), None
                continue
            if current is None:
                continue
            if re.match(rf"^\s*{re.escape(current)}\.2\.?\s", line):
                mode = None
            elif "Profile Package v2" in line:
                mode = "v2"
            elif "Profile Package v3" in line:
                mode = "v3"
            elif mode:
                entry = re.match(r"^\s*([A-Za-z][A-Za-z0-9_\-]*[A-Za-z0-9])(\s+\([^)]*\))?\s+(6\.14[\d.]*\d)\s*$", line)
                # An element whose reference is no clause: 8.2.4.9 writes "PE-AKAParameters-8   0". It is kept with the
                # reference as written, found by its name, and the row says so; never dropped.
                odd = None if entry else re.match(r"^\s*((?:PE|Profile|MF|USIM|ISIM|CSIM|DF|ADF)[A-Za-z0-9_\-]*[A-Za-z0-9])\s{2,}(\S+)\s*$", line)
                if entry:
                    # A remark beside the name ("(See Note)": the module with unknown tags, clause 6.14) goes with it.
                    found.append((current, mode, entry.group(1), entry.group(3), (entry.group(2) or "").strip()))
                elif odd:
                    found.append((current, mode, odd.group(1), odd.group(2), f"(reference {odd.group(2)!r}, no clause)"))
                elif re.search(r"\b6\.14\.\d", line):
                    # A line of a list that cites an element and does not read as one: never dropped in silence.
                    raise ValueError(f"page {number}: {current} {mode}: a list line that is no element: {line.strip()!r}")
    return found


def resolved(elements: list[tuple[str, str, str, str, str]], index: dict[str, str], names: dict[str, str]) -> list[tuple[str, ...]]:
    """Each list entry with its file: by its name, else by the name of the clause it cites, else '-'."""
    rows = []
    for case, mode, name, clause, remark in elements:
        if name in index and remark.startswith("(reference"):
            defined = [c for c, n in names.items() if n == name]
            rows.append((case, mode, name, clause, index[name], f"by name; the list's {remark[1:-1]}" + (f"; clause {defined[0]} defines it" if defined else "")))
        elif name in index:
            rows.append((case, mode, name, clause, index[name], "by name" + (f"; the list adds {remark}" if remark else "")))
        elif names.get(clause) in index:
            rows.append((case, mode, name, clause, index[names[clause]], f"by clause {clause} ({names[clause]})"))
        elif clause in names:
            rows.append((case, mode, name, clause, "-", f"no file: clause {clause} defines {names[clause]}, which the suite does not ship"))
        else:
            rows.append((case, mode, name, clause, "-", f"no file, and no element of clause 6.14 under {clause}"))
    return rows


def tables(pages: pathlib.Path, folder: pathlib.Path) -> dict[str, list[str]]:
    """The four data files as lines."""
    options = read_options(pages)
    applicability = read_applicability(pages)
    titles = read_titles(pages)
    missing = sorted(set(applicability) - set(titles))
    if missing:
        raise ValueError(f"Table 2 rows without a heading in clause 8.2: {missing}")
    conditions = read_conditions(pages)
    elements = resolved(read_elements(pages), element_index(folder), clause_names(pages))
    return {
        "options": ["# TCA test specification v3.4 Table 1 (pages 24 to 26): item, mnemonic. Read by tools/tca_test_spec.py; not edited by hand."]
        + [f"{item}\t{mnemonic}" for item, mnemonic in options],
        "applicability": ["# TCA test specification v3.4 Table 2 (pages 27 to 40): test case, its title (its heading in clause 8.2), "
                          "then the status in each column: " + ", ".join(COLUMNS) + ". VOID for a void row. Read by tools/tca_test_spec.py."]
        + [f"{case}\t{titles[case]}\t" + ("\t".join(cells) if cells else "VOID") for case, cells in applicability.items()],
        "conditions": ["# TCA test specification v3.4 Table 3 (pages 41 to 46): condition, its text as the document writes it. Read by tools/tca_test_spec.py."]
        + [f"{key}\t{text}" for key, text in conditions.items()],
        "elements": ["# TCA test specification v3.4 clause 8.2: test case, package version, element as the list writes it, the clause it cites, "
                     "its file in ProfileElements_v3.4 (headers in their Consumer form), how the file was found. Read by tools/tca_test_spec.py."]
        + ["\t".join(row) for row in elements],
    }


def main() -> int:
    if len(sys.argv) != 4 or sys.argv[1] not in ("write", "check"):
        print(__doc__)
        return 2
    made = tables(pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))
    if sys.argv[1] == "write":
        for key, lines in made.items():
            FILES[key].write_text("\n".join(lines) + "\n", encoding="ascii")
        print(f"tools/data/tca_v3.4_*.tsv: {len(made['options']) - 1} options, {len(made['applicability']) - 1} test cases, "
              f"{len(made['conditions']) - 1} conditions, {len(made['elements']) - 1} list entries")
        return 0
    stale = [key for key, lines in made.items() if FILES[key].read_text(encoding="ascii") != "\n".join(lines) + "\n"]
    if stale:
        print(f"FAILED tools/data/tca_v3.4_{', '.join(stale)}.tsv: not what the pages give; run tools/tca_test_spec.py write and look at the difference")
        return 1
    print(f"tools/data/tca_v3.4_*.tsv: {len(made['applicability']) - 1} test cases, as read from the pages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
