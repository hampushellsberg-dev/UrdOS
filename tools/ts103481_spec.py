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

"""UrdOS: the applicability tables of the test specification of Remote APDU and Remote File Management (ETSI TS 103 481
v16.6), read from the library.

The specification says which of its test cases apply to a card by three tables of its clause 4.1: Table 4.1, its
options (page 17); Table 4.2 a), the status of each test case per release of the UICC, Rel-11 to Rel-16 (pages 18 to
23); and Table 4.2 b), the conditions those statuses name (page 23). A status is M, a condition C0nn, or FFS. This
tool reads the three into tools/data/ and holds them to the pages again; tests/test_ts103481_table.py derives each
case's applicability for the card from them and from the card's answers to the options.

In v16.6 every row of Table 4.2 a) has the same status in all six release columns: which column the card reads
changes nothing, and the tool refuses a row where they differ, so that a later version that splits them is not read
as one column.

Usage:
  ts103481_spec.py write <pages of TS 103 481 v16.6>
  ts103481_spec.py check <pages of TS 103 481 v16.6>
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "tools" / "data"
FILES = {
    "options": DATA / "ts103481_v16.6_options.tsv",
    "applicability": DATA / "ts103481_v16.6_applicability.tsv",
    "conditions": DATA / "ts103481_v16.6_conditions.tsv",
}
RELEASES = ("Rel-11", "Rel-12", "Rel-13", "Rel-14", "Rel-15", "Rel-16")
STATUS = re.compile(r"^(M|O|N/A|FFS|C\d{3})$")
ROW = re.compile(r"^\s*(\d+(?:\.\d+){2,})\s+(.*?)\s+(Rel-\d+)\s+((?:\S+\s+){5}\S+)\s*$")
ROW_START = re.compile(r"^\s*\d+(?:\.\d+){2,}\s")
OPTION = re.compile(r"^\s*(\d+)\s+(.*?)\s+(O|M)\s+(O_\S+)\s*$")
VOID = re.compile(r"^\s*(\d+)\s+Void\s*$")
OPTION_START = re.compile(r"^\s*(\d+)\s+\S")
CONDITION = re.compile(r"^\s*(C\d{3})\s+(.*)$")
HEADERS = {
    "options": "# TS 103 481 v16.6 Table 4.1 (page 17): item, mnemonic or Void, status, the option's text (item 20 is not "
               "on the page). Read by tools/ts103481_spec.py; not edited by hand.",
    "applicability": "# TS 103 481 v16.6 Table 4.2 a) (pages 18 to 23): clause, release, status (the same in the six "
                     "columns Rel-11 to Rel-16), title. Read by tools/ts103481_spec.py; not edited by hand.",
    "conditions": "# TS 103 481 v16.6 Table 4.2 b) (page 23): condition, its text as printed (lines joined). Read by "
                  "tools/ts103481_spec.py; not edited by hand.",
}


def page(pages: pathlib.Path, n: int) -> list[str]:
    """The lines of a page between its running header and its footer."""
    lines = (pages / f"page-{n:03d}.md").read_text(encoding="utf-8").splitlines()
    keep = []
    for line in lines:
        text = line.strip()
        if text.startswith("```") or text.startswith("# Page") or text == "ETSI" or text.startswith("Release 16"):
            continue
        keep.append(line)
    return keep


def read_options(pages: pathlib.Path) -> list[tuple[str, ...]]:
    lines = page(pages, 17)
    at = next(i for i, line in enumerate(lines) if "Table 4.1: Options" in line)
    rows: list[tuple[str, ...]] = []
    pending: list[str] = []
    for line in lines[at + 2:]:
        if not line.strip():
            continue
        m = VOID.match(line) or OPTION.match(line)
        if m and pending:
            raise SystemExit(f"Table 4.1: a row that does not read: {' '.join(pending)!r}")
        if m and m.re is VOID:
            rows.append((m.group(1), "Void", "-", ""))
            continue
        if m:
            rows.append((m.group(1), m.group(4), m.group(3), m.group(2)))
            continue
        if OPTION_START.match(line):
            if pending:
                raise SystemExit(f"Table 4.1: a row that does not read: {' '.join(pending)!r}")
            pending = [line.strip()]
            continue
        if pending:
            # A text cut over lines: the first line has the item and the text, a later one the status and the mnemonic.
            pending.append(line.strip())
            m = OPTION.match(" ".join(pending))
            if m:
                rows.append((m.group(1), m.group(4), m.group(3), m.group(2)))
                pending = []
        elif rows:
            item, mnemonic, status, text = rows[-1]
            if mnemonic == "Void":
                raise SystemExit(f"Table 4.1: text after a Void item: {line.strip()!r}")
            rows[-1] = (item, mnemonic, status, f"{text} {line.strip()}")
    if pending:
        raise SystemExit(f"Table 4.1: a row that does not read: {' '.join(pending)!r}")
    numbers = [int(r[0]) for r in rows]
    if numbers != sorted(numbers) or len(set(numbers)) != len(numbers):
        raise SystemExit(f"Table 4.1: items out of order or twice: {numbers}")
    return rows


def read_applicability(pages: pathlib.Path) -> list[tuple[str, ...]]:
    rows: list[list[str]] = []
    for n in range(18, 24):
        lines = page(pages, n)
        if n == 18:
            lines = lines[next(i for i, line in enumerate(lines) if "Table 4.2 a): Applicability of tests" in line) + 1:]
        if n == 23:
            lines = lines[:next(i for i, line in enumerate(lines) if "Table 4.2 b)" in line)]
        for line in lines:
            if not line.strip() or "Test case number and description" in line or line.strip().startswith("UICC"):
                continue
            m = ROW.match(line)
            if m:
                statuses = m.group(4).split()
                for status in statuses:
                    if not STATUS.match(status):
                        raise SystemExit(f"Table 4.2 a) {m.group(1)}: a status that is none of the notations: {status!r}")
                if len(set(statuses)) != 1:
                    raise SystemExit(f"Table 4.2 a) {m.group(1)}: the release columns differ ({statuses}); read them one by one")
                rows.append([m.group(1), m.group(3), statuses[0], m.group(2)])
            elif ROW_START.match(line):
                raise SystemExit(f"Table 4.2 a), page {n}: a row that does not read: {line.strip()!r}")
            elif rows:
                rows[-1][3] = f"{rows[-1][3]} {line.strip()}"
            else:
                raise SystemExit(f"Table 4.2 a), page {n}: text before the first row: {line.strip()!r}")
    clauses = [r[0] for r in rows]
    if len(set(clauses)) != len(clauses):
        raise SystemExit("Table 4.2 a): a clause twice")
    return [tuple(r) for r in rows]


def read_conditions(pages: pathlib.Path) -> list[tuple[str, ...]]:
    lines = page(pages, 23)
    at = next(i for i, line in enumerate(lines) if "Table 4.2 b)" in line)
    rows: list[list[str]] = []
    for line in lines[at + 1:]:
        text = line.strip()
        if not text or text.startswith("Conditional item"):
            continue
        m = CONDITION.match(line)
        if m:
            rows.append([m.group(1), m.group(2).strip()])
        elif rows:
            rows[-1][1] = f"{rows[-1][1]} {text}"
    numbers = [int(r[0][1:]) for r in rows]
    if numbers != list(range(1, len(rows) + 1)):
        raise SystemExit(f"Table 4.2 b): conditions not C001 to C{len(rows):03d} in order: {numbers}")
    return [tuple(r) for r in rows]


def render(name: str, rows: list[tuple[str, ...]]) -> str:
    return HEADERS[name] + "\n" + "".join("\t".join(r) + "\n" for r in rows)


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("write", "check"):
        print(__doc__)
        return 2
    pages = pathlib.Path(sys.argv[2])
    tables = {
        "options": read_options(pages),
        "applicability": read_applicability(pages),
        "conditions": read_conditions(pages),
    }
    bad = 0
    for name, rows in tables.items():
        text = render(name, rows)
        if sys.argv[1] == "write":
            FILES[name].write_text(text, encoding="utf-8")
        elif not FILES[name].exists() or FILES[name].read_text(encoding="utf-8") != text:
            print(f"FAILED {FILES[name].relative_to(ROOT)} is not what the pages give (ts103481_spec.py write, and read the difference)")
            bad += 1
    print(f"TS 103 481 v16.6: Table 4.1 {len(tables['options'])} items, Table 4.2 a) {len(tables['applicability'])} test cases, "
          f"Table 4.2 b) {len(tables['conditions'])} conditions")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
