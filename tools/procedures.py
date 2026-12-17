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

"""UrdOS: the procedure tables of design/procedures/, read and checked.

Each table is one procedure of GSMA SGP.32 v1.3, of the SGP.22 v2.7 clauses SGP.32 cites, or of the SGP.22 v3.1 features
the card carries beside them, read step by step from the library's pages: one row per step (a step that can fail with
several results has a row per result). The columns:

  step      the document's step number ("4a", "6 err 2", "-" for a rule of the clause that is no numbered step)
  actor     who carries the step out (eUICC, ISD-R, ISD-P, ECASD, IPAe for the card; IPAd, eIM, SM-DP+, ... for the others)
  receives  what the card receives at the step (the function and its input), "-" when it receives nothing
  checks    what the card checks there
  produces  what the card answers or keeps
  results   every result and status field at the step, field=name(value) for a field of a code table the tests hold
            to the code (tests/test_procedures.py FIELDS), free words for the rest
  page      pNNN or pNNN-pNNN of the document's converted pages
  verdict   card       the card carries the step out: `code` and `test` are given
            others     the card takes no part (the actor is not the card)
            row ID     the card does not carry it out (or only in part) and a row of design/coverage.tsv already holds it
                       (Ann, Cnn), or a row without a number in the sheet (P6:<range>:<n>, the n-th row of the range's rows.tsv)
            NEW Wn     the card does not carry it out and no row holds it: row Wn of design/procedures/new_rows.tsv
            excluded Xn  only an excluded feature (design/coverage.tsv X1 to X9) needs it
            reading    the card carries the step out as it reads the clause, against a test suite's expectation: `code`
                       and `test` given, one of them a sequence recorded FAILED with the reason (tests/test_procedures.py)
  code      file:line or file:first-last, each with the symbol the cited lines hold in parentheses; "; " between several
  test      tests/<file>.c:<function>, tests/<file>.py:<function>, or "sgp33 <Table 5 row> #NN[,#NN]" for sequences of
            SGP.33-1 v1.2 (SGP.23 v1.14's) recorded in tests/conformance/sgp33_v1.2_sequences.tsv; "; " between several

design/procedures/index.tsv lists every table with its document, version, clause, title and pages, and the SGP.33-1 Table 5
rows whose recorded sequences the table holds (tests/test_procedures.py: each of them cited by a row of the table).

Usage: procedures.py [--counts]   (from the tree's root or anywhere: the tree is this file's parent's parent)
Exit 0 when every table reads and every citation exists; 1 otherwise, each problem printed.
"""
from __future__ import annotations

import csv
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TABLES = ROOT / "design" / "procedures"
INDEX = TABLES / "index.tsv"
NEW_ROWS = TABLES / "new_rows.tsv"
SHEET = ROOT / "design" / "coverage.tsv"
COLUMNS = ("step", "actor", "receives", "checks", "produces", "results", "page", "verdict", "code", "test")
INDEX_COLUMNS = ("file", "document", "version", "clause", "title", "pages", "sgp33")
# The sheet's nine columns (design/coverage.tsv), the id first.
SHEET_COLUMNS = 9
CARD_ACTORS = ("eUICC", "ISD-R", "ISD-P", "ECASD", "IPAe", "LPAe", "MNO-SD", "eUICC (IPAe)")
VERDICT = re.compile(r"^(card|reading|others|row (A\d+|C\d+|P6:[A-Za-z0-9._-]+:\d+)|NEW (W\d+)|excluded (X\d+))$")
PAGE = re.compile(r"^p\d{3}(-p\d{3})?(, p\d{3}(-p\d{3})?)*$")
CODE = re.compile(r"^([A-Za-z0-9_./-]+):(\d+)(?:-(\d+))? \(([^()]+)\)$")
TEST_C = re.compile(r"^(tests/[A-Za-z0-9_]+\.c):([A-Za-z_][A-Za-z0-9_]*)$")
TEST_PY = re.compile(r"^(tests/[A-Za-z0-9_]+\.py):([A-Za-z_][A-Za-z0-9_]*)$")
TEST_SGP33 = re.compile(r"^sgp33 (\d+(?:\.\d+)+) (#\d+(?:,#\d+)*)$")


class Row:
    def __init__(self, table: str, line: int, cells: list[str]) -> None:
        self.table = table
        self.line = line
        self.cells = dict(zip(COLUMNS, cells))

    def __getitem__(self, key: str) -> str:
        return self.cells[key]

    def where(self) -> str:
        return f"{self.table}:{self.line} (step {self.cells.get('step', '?')})"

    def kind(self) -> str:
        return self.cells["verdict"].split(" ")[0]

    def code_refs(self) -> list[str]:
        return [] if self.cells["code"] == "-" else [c.strip() for c in self.cells["code"].split("; ")]

    def test_refs(self) -> list[str]:
        return [] if self.cells["test"] == "-" else [t.strip() for t in self.cells["test"].split("; ")]


def read_tsv(path: pathlib.Path) -> list[tuple[int, list[str]]]:
    """The lines that are not comments, with their line numbers; the first is the header."""
    out = []
    with path.open(newline="", encoding="ascii") as handle:
        for number, cells in enumerate(csv.reader(handle, delimiter="\t", quoting=csv.QUOTE_NONE), start=1):
            if cells and not cells[0].startswith("#"):
                out.append((number, cells))
    return out


def load_index(problems: list[str]) -> list[dict[str, str]]:
    lines = read_tsv(INDEX)
    if not lines or tuple(lines[0][1]) != INDEX_COLUMNS:
        problems.append(f"{INDEX.name}: the header is not {INDEX_COLUMNS}")
        return []
    entries = []
    for number, cells in lines[1:]:
        if len(cells) != len(INDEX_COLUMNS):
            problems.append(f"{INDEX.name}:{number}: {len(cells)} cells, not {len(INDEX_COLUMNS)}")
            continue
        entries.append(dict(zip(INDEX_COLUMNS, cells)))
    return entries


def load_tables(problems: list[str]) -> dict[str, list[Row]]:
    tables: dict[str, list[Row]] = {}
    for path in sorted(TABLES.glob("*.tsv")):
        if path in (INDEX, NEW_ROWS):
            continue
        try:
            lines = read_tsv(path)
        except UnicodeDecodeError as error:
            problems.append(f"{path.name}: not ASCII ({error})")
            continue
        if not lines or tuple(lines[0][1]) != COLUMNS:
            problems.append(f"{path.name}: the header is not {COLUMNS}")
            continue
        rows = []
        for number, cells in lines[1:]:
            if len(cells) != len(COLUMNS):
                problems.append(f"{path.name}:{number}: {len(cells)} cells, not {len(COLUMNS)}")
                continue
            if any(c.strip() == "" for c in cells):
                problems.append(f"{path.name}:{number}: an empty cell (write '-')")
            rows.append(Row(path.name, number, cells))
        if not rows:
            problems.append(f"{path.name}: no rows")
        tables[path.name] = rows
    return tables


def sheet_ids() -> set[str]:
    with SHEET.open(newline="") as handle:
        return {cells[0] for cells in csv.reader(handle, delimiter="\t") if cells}


def new_rows(problems: list[str]) -> dict[str, list[str]]:
    rows = {}
    for number, cells in read_tsv(NEW_ROWS)[1:]:
        if len(cells) != SHEET_COLUMNS:
            problems.append(f"{NEW_ROWS.name}:{number}: {len(cells)} cells, not the sheet's {SHEET_COLUMNS}")
            continue
        if not re.fullmatch(r"W\d+", cells[0]) or cells[0] in rows:
            problems.append(f"{NEW_ROWS.name}:{number}: id {cells[0]!r} is not a new W number")
            continue
        rows[cells[0]] = cells
    return rows


_LINES: dict[pathlib.Path, list[str]] = {}


def file_lines(path: pathlib.Path) -> list[str]:
    if path not in _LINES:
        _LINES[path] = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return _LINES[path]


def check_code(ref: str) -> str | None:
    """None when `path:line (symbol)` exists: the file, the lines, and the symbol on one of them."""
    m = CODE.match(ref)
    if not m:
        return f"code {ref!r} is not file:line (symbol)"
    path = ROOT / m.group(1)
    first = int(m.group(2))
    last = int(m.group(3) or first)
    if not path.is_file():
        return f"code {ref!r}: no file {m.group(1)}"
    lines = file_lines(path)
    if first < 1 or last < first or last > len(lines):
        return f"code {ref!r}: lines {first}-{last} not in {m.group(1)} ({len(lines)} lines)"
    if last - first > 60:
        return f"code {ref!r}: a range of more than 60 lines cites nothing"
    if not any(m.group(4) in line for line in lines[first - 1:last]):
        return f"code {ref!r}: {m.group(4)!r} is not on lines {first}-{last}"
    return None


def not_shipped(rel: str) -> bool:
    """True where the tree's ignore list leaves the file out of a release and the tree does not hold it (a release)."""
    ignore = ROOT / ".gitignore"
    if (ROOT / rel).exists() or not ignore.is_file() or not (ROOT / "tools/check_repo_hygiene.py").is_file():
        return False
    sys.path.insert(0, str(ROOT / "tools"))
    import check_repo_hygiene  # noqa: E402  its reading of the ignore list, as git reads it
    return check_repo_hygiene.IgnoreList(check_repo_hygiene.ignore_rules(ROOT)).ignored(rel)


def check_test(ref: str) -> str | None:
    """None when the test exists: a C function defined and called, a Python function defined, an SGP.33 citation's form."""
    for pattern, kind in ((TEST_C, "c"), (TEST_PY, "py")):
        m = pattern.match(ref)
        if not m:
            continue
        path = ROOT / m.group(1)
        if not path.is_file() and not_shipped(m.group(1)):
            return None     # a test the release leaves out (.gitignore): it is held where the tree keeps it
        if not path.is_file():
            return f"test {ref!r}: no file {m.group(1)}"
        text = path.read_text(encoding="utf-8", errors="replace")
        name = re.escape(m.group(2))
        if kind == "c":
            if not re.search(rf"^(static )?[a-z_ ]+\b{name}\(", text, re.M):
                return f"test {ref!r}: no function {m.group(2)} defined"
            main = (ROOT / "tests" / "test_main.c").read_text(encoding="utf-8", errors="replace")
            if len(re.findall(rf"\b{name}\b", text)) < 2 and not re.search(rf"\b{name}\b", main):
                return f"test {ref!r}: {m.group(2)} is defined and never run"
        elif not re.search(rf"^\s*def {name}\(", text, re.M):
            return f"test {ref!r}: no def {m.group(2)}"
        return None
    if TEST_SGP33.match(ref):
        return None
    return f"test {ref!r} is none of tests/<file>.c:<function>, tests/<file>.py:<function>, sgp33 <row> #NN"


def row_problems(row: Row, ids: set[str], added: dict[str, list[str]], cited_new: set[str]) -> list[str]:
    """What is wrong with one row: its verdict, its page, its code and test against its verdict, every citation."""
    problems: list[str] = []
    m = VERDICT.match(row["verdict"])
    if not m:
        return [f"{row.where()}: verdict {row['verdict']!r}"]
    if not PAGE.match(row["page"]):
        problems.append(f"{row.where()}: page {row['page']!r} is not pNNN or pNNN-pNNN")
    kind = row.kind()
    if kind in ("card", "reading"):
        if not row.code_refs() or not row.test_refs():
            problems.append(f"{row.where()}: the card carries the step out, and its code or its test is missing")
        if not any(row["actor"].startswith(a) for a in CARD_ACTORS):
            problems.append(f"{row.where()}: verdict card for the actor {row['actor']!r}")
    # A reading differs from a test suite's expectation: it names the suite's sequence, whose record says FAILED and why.
    if kind == "reading" and not any(TEST_SGP33.match(ref) for ref in row.test_refs()):
        problems.append(f"{row.where()}: a reading cites no recorded sequence (sgp33 <Table 5 row> #NN)")
    if kind == "others" and (row.code_refs() or row.test_refs()):
        problems.append(f"{row.where()}: the card takes no part, and code or a test is cited")
    if kind == "row" and not m.group(2).startswith("P6:") and m.group(2) not in ids:
        problems.append(f"{row.where()}: no row {m.group(2)} in design/coverage.tsv")
    if kind == "excluded" and m.group(4) not in ids:
        problems.append(f"{row.where()}: no exclusion {m.group(4)} in design/coverage.tsv")
    if kind == "NEW":
        cited_new.add(m.group(3))
        if m.group(3) not in added:
            problems.append(f"{row.where()}: {m.group(3)} is not in {NEW_ROWS.name}")
    for ref in row.code_refs():
        trouble = check_code(ref)
        if trouble:
            problems.append(f"{row.where()}: {trouble}")
    for ref in row.test_refs():
        trouble = check_test(ref)
        if trouble:
            problems.append(f"{row.where()}: {trouble}")
    return problems


def check(problems: list[str]) -> tuple[list[dict[str, str]], dict[str, list[Row]], dict[str, list[str]]]:
    index = load_index(problems)
    tables = load_tables(problems)
    added = new_rows(problems)
    ids = sheet_ids()
    listed = {e["file"] for e in index}
    for name in sorted(set(tables) - listed):
        problems.append(f"{name}: not in {INDEX.name}")
    for name in sorted(listed - set(tables)):
        problems.append(f"{INDEX.name}: {name} is not a table")
    cited_new: set[str] = set()
    for rows in tables.values():
        for row in rows:
            problems.extend(row_problems(row, ids, added, cited_new))
    for wid in sorted(set(added) - cited_new, key=lambda w: int(w[1:])):
        problems.append(f"{NEW_ROWS.name}: {wid} is cited by no table")
    return index, tables, added


def counts(tables: dict[str, list[Row]]) -> list[tuple[str, dict[str, int]]]:
    out = []
    for name, rows in sorted(tables.items()):
        tally = {k: 0 for k in ("rows", "card", "reading", "others", "row", "NEW", "excluded")}
        for row in rows:
            tally["rows"] += 1
            tally[row.kind()] = tally.get(row.kind(), 0) + 1
        out.append((name, tally))
    return out


def main() -> int:
    problems: list[str] = []
    _, tables, added = check(problems)
    for p in problems[:300]:
        print(p)
    if len(problems) > 300:
        print(f"... and {len(problems) - 300} more")
    totals = {k: 0 for k in ("rows", "card", "reading", "others", "row", "NEW", "excluded")}
    for name, tally in counts(tables):
        for k in totals:
            totals[k] += tally.get(k, 0)
        if "--counts" in sys.argv[1:]:
            print(f"{name}\t" + "\t".join(f"{k} {tally.get(k, 0)}" for k in totals))
    cites = sum(len(r.code_refs()) for rows in tables.values() for r in rows)
    print(f"procedures: {len(tables)} tables, {totals['rows']} rows (card {totals['card']}, reading {totals['reading']}, others {totals['others']}, "
          f"row {totals['row']}, NEW {totals['NEW']} in {len(added)} new rows, excluded {totals['excluded']}); "
          f"{cites} code citations; {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
