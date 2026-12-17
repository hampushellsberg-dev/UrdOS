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

"""Check a conformance table of UrdOS against the tests it names.

Usage: conformance.py <table.tsv> <tests directory>

A table has one row per test procedure of its document: of ETSI TS 102 230-2 V17.5 clause 6 (a
heading "Test procedure" under a test case; the table without a header line), of 3GPP TS
31.122 v18.6 Table B.1 (the table whose first line starts "# TS 31.122 v18.6"; a row's clause is
the test case and the number of its procedure, "7.3.3/2"), or of Table 2 of the TCA test
specification v3.4 (first line "# TCA test specification v3.4"; a row is a test case, "8.2.3.1").
The fields: clause, title, verdict, where. A verdict is one of

    transcribed     the procedure is a test, step by step; `where` names it
    part            some of its steps are a test, the rest is named in `where` after a semicolon
    not applicable  the document's own reason only: VOID, FFS, no procedure, an earlier release, or a
                    condition on a behaviour the card chose (a case for a card without what this one has)
    open: <rows>    a feature not built (row A110): the rows of design/coverage.tsv
                    that build it, "open: C1" or "open: A3, A4", none of them an exclusion; `where` says why
    excluded: <Xn>  only a feature the sheet excludes needs it: "excluded: X4", the X rows of the sheet
    board           it needs the electrical interface or the character layer of a board
    pending         it applies and needs a named part of the card (PARTS); `where` starts with the
                    parts, "RSP:" or "OTA, RSP:", and says why
    finding         (the SGP.33-1 table) a test performs it whole and a sequence of it is a recorded
                    finding, where the card follows the specification and the test sequence asks
                    otherwise; `where` names the test as for a transcribed row

`where` of a transcribed or part row starts with <file>:<function>[, <file>:<function> ...]; each
function has to exist in that file (a C test or a Python one). The numbers of procedures per clause
are those of the document. The header (the table's first line, a comment) states the counts as
counts_line() writes them, and they have to be the rows' own.

Imported by the generators of the tables (tests/test_tca_table.py, test_sgp33_table.py, test_ts103481_table.py and
the toolkit tables) for the sheet's rows and the labels: sheet(), option_row(), counts_line().
"""
from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

SHEET = Path(__file__).resolve().parent.parent / "design" / "coverage.tsv"
OPEN = re.compile(r"open: ([AC]\d+(?:, [AC]\d+)*)")
EXCLUDED = re.compile(r"excluded: (X\d+(?:, X\d+)*)")
PARTS = ("OTA", "applet runtime", "applet API", "security domains", "RSP", "eIM")  # what a pending row waits for, in this order

def sheet(path: Path = SHEET) -> dict[str, dict[str, str]]:
    """design/coverage.tsv by id: parent, document, feature (the column "the document / the feature"), status."""
    out: dict[str, dict[str, str]] = {}
    head, *lines = path.read_text(encoding="utf-8").splitlines()
    at = {name: head.split("\t").index(column) for name, column in
          (("parent", "parent"), ("document", "document"), ("feature", "the document / the feature"), ("status", "status"))}
    for line in lines:
        fields = line.split("\t")
        if len(fields) == len(head.split("\t")) and fields[0] != "NEW":
            out[fields[0]] = {name: fields[i] for name, i in at.items()}
    return out


def exclusion_of(rows: dict[str, dict[str, str]], row: str) -> str | None:
    """The X row a sheet row is (X4) or stands under (A1, parent X4); None for a feature to build."""
    if row.startswith("X"):
        return row
    parent = rows[row]["parent"]
    return parent if parent.startswith("X") else None


def option_row(rows: dict[str, dict[str, str]], document: str, mnemonic: str) -> str | None:
    """The sheet's row for an option of a test specification's option table answered N (A1 to A65 since pass 2)."""
    found = [key for key, row in rows.items() if document in row["document"] and row["feature"] == mnemonic]
    return found[0] if len(found) == 1 else None


def label_of(rows: dict[str, dict[str, str]], document: str, options: list[str]) -> tuple[str, str]:
    """The label of a case that does not apply only because the card answers N to all of `options` (each needed):
    "excluded: Xn" when one of them is excluded, else "open: <rows>"; and the words that say which row is which."""
    found = {option: option_row(rows, document, option) for option in options}
    missing = sorted(option for option, row in found.items() if row is None)
    if missing:
        raise ValueError(f"answered N with no row of design/coverage.tsv for {document}: {missing} (a NEW row)")
    excluded = sorted({x for row in found.values() if (x := exclusion_of(rows, row))}, key=lambda x: int(x[1:]))
    words = "; ".join(f"{option}: {row}" + (f" under {exclusion_of(rows, row)}" if exclusion_of(rows, row) else "")
                      for option, row in sorted(found.items()))
    if excluded:
        return "excluded: " + ", ".join(excluded), words
    return "open: " + ", ".join(sorted(set(found.values()), key=lambda r: (r[0], int(r[1:])))), words


def kind_of(verdict: str) -> str:
    """The verdict without the rows it names: "open: A3" is "open"."""
    return verdict.split(":")[0]


def counts_line(verdicts: list[str], noun: str = "rows") -> str:
    """The counts a table's header states: "<n> <noun>: a transcribed, b open, ...", the kinds in the order they first occur."""
    return f"{len(verdicts)} {noun}: " + counts_of(verdicts)


def counts_of(verdicts: list[str]) -> str:
    counted = Counter(kind_of(v) for v in verdicts)
    return ", ".join(f"{counted[k]} {k}" for k in dict.fromkeys(kind_of(v) for v in verdicts))

# Each document: the form of a clause, the test procedures per clause, what the summary calls it, how
# many parts of a clause name the group it is counted in, and the verdicts its table may give.
VERDICTS = ("transcribed", "part", "not applicable", "open", "excluded", "board")
DOCUMENTS = {
    # Counted from the headings of TS 102 230-2 v17.5 (95 test cases in all).
    "TS 102 230-2 v17.5": (r"6(\.\d+){1,7}", {"6.2": 2, "6.3": 12, "6.4": 13, "6.5": 25, "6.6": 27, "6.7": 12, "6.8": 2, "6.9": 55,
                                              "6.10": 1, "6.11": 1}, "TS 102 230-2 v17.5 clause 6", 2, VERDICTS),
    # Counted from Table B.1 of TS 31.122 v18.6 (13 test cases; 7.3.2.2 has no procedure and is one row).
    "TS 31.122 v18.6": (r"[78](\.\d+){1,3}/\d", {"7.1": 4, "7.2": 1, "7.3": 11, "8.1": 1, "8.2": 4, "8.3": 2, "8.4": 1},
                        "TS 31.122 v18.6 Table B.1", 2, VERDICTS),
    # Counted from Table 2 of the TCA test specification v3.4 (177 test cases; none under 8.2.10).
    "TCA test specification v3.4": (r"8\.2\.\d+\.\d+", {"8.2.1": 4, "8.2.2": 5, "8.2.3": 42, "8.2.4": 22, "8.2.5": 15, "8.2.6": 22,
                                                     "8.2.7": 21, "8.2.8": 4, "8.2.9": 3, "8.2.11": 15, "8.2.12": 15, "8.2.13": 9},
                                    "TCA test specification v3.4 Table 2", 3, VERDICTS + ("pending",)),
    # Counted from Table 5 of SGP.33-1 v1.2 (pages 9 to 13: 76 rows; a case given in parts by its sequences is
    # "<case>/<part>"; none under 4.2.14 and 4.2.17, VOID).
    "SGP.33-1 v1.2": (r"(4\.2\.\d+\.2\.\d+|7\.1)(/\d)?",
                      {"4.2.1": 1, "4.2.2": 1, "4.2.3": 1, "4.2.4": 1, "4.2.5": 2, "4.2.6": 1, "4.2.7": 1, "4.2.8": 1, "4.2.9": 1,
                       "4.2.10": 3, "4.2.11": 3, "4.2.12": 1, "4.2.13": 2, "4.2.15": 2, "4.2.16": 3, "4.2.18": 6, "4.2.19": 5,
                       "4.2.20": 3, "4.2.21": 1, "4.2.22": 1, "4.2.23": 1, "4.2.24": 2, "4.2.25": 2, "4.2.26": 2, "4.2.27": 2,
                       "4.2.28": 6, "4.2.29": 2, "4.2.30": 1, "4.2.31": 2, "4.2.32": 2, "4.2.33": 2, "4.2.34": 2, "4.2.35": 1,
                       "4.2.36": 2, "4.2.37": 2, "4.2.38": 2, "4.2.39": 2, "7.1": 1},
                      "SGP.33-1 v1.2 Table 5", 3, VERDICTS + ("pending", "finding")),
    # Counted by tools/cat_conformance.py in the cases' text of clause 27.22 (340 expected sequences of 186 cases, a row each,
    # and a row for each of the 8 cases with none); tests/test_cat_table.py derives the table (row A111).
    "ETSI TS 102 384 V17.0.0": (r"27\.22(\.\d+)+(/\d+\.\d+[A-Z]?)?",
                                {"27.22.1": 1, "27.22.2": 1, "27.22.3": 1, "27.22.4": 331, "27.22.7": 9, "27.22.9": 1, "27.22.10": 4},
                                "ETSI TS 102 384 V17.0.0 clause 27.22", 3, VERDICTS + ("finding",)),
    # The same for 3GPP TS 31.124 V18.7.0 (728 expected sequences of 362 cases, a row each, and a row for
    # each of the 44 cases with none: 772 rows).
    "3GPP TS 31.124 V18.7.0": (r"27\.22(\.\d+)+(/\d+\.\d+[A-Z]?)?",
                               {"27.22.1": 1, "27.22.2": 1, "27.22.3": 1, "27.22.4": 628, "27.22.5": 19, "27.22.6": 29, "27.22.7": 36,
                                "27.22.8": 16, "27.22.9": 1, "27.22.10": 7, "27.22.11": 7, "27.22.12": 5, "27.22.13": 7, "27.22.14": 12,
                                "27.22.15": 2},
                               "3GPP TS 31.124 V18.7.0 clause 27.22", 3, VERDICTS + ("finding",)),
    # Counted by tools/api_conformance.py in clause 5 (the test areas: a heading with its "Conformance requirement");
    # tests/test_api_table.py derives the tables (row A111); every area waits for the part that has its package.
    "ETSI TS 102 268 V7.3.0": (r"5(\.\d+){2,5}", {"5.1": 16, "5.2": 156, "5.3": 20, "5.4": 3, "5.5": 68},
                               "ETSI TS 102 268 V7.3.0 clause 5", 2, VERDICTS + ("pending",)),
    "3GPP TS 31.213 V19": (r"5(\.\d+){2,5}", {"5.2": 29, "5.3": 26, "5.4": 2}, "3GPP TS 31.213 V19 clause 5", 2, VERDICTS + ("pending",)),
}


def self_test() -> int:
    """The label checks against tables of their own made from tests/conformance/ts_31122.tsv: each has to be refused."""
    import tempfile

    root = Path(__file__).resolve().parent.parent
    text = (root / "tests" / "conformance" / "ts_31122.tsv").read_text(encoding="ascii")
    plants = {
        "an open row that is an exclusion": text.replace("\topen: C1\t", "\topen: A1\t", 1),
        "an open row the sheet does not have": text.replace("\topen: C1\t", "\topen: A999\t", 1),
        "an excluded row that is no X row": text.replace("\topen: C1\t", "\texcluded: C1\t", 1),
        "an open verdict naming no row": text.replace("\topen: C1\t", "\topen\t", 1),
        # The open count read from the header and moved by one, so the plant does not depend on how many are open.
        "a header with a stale count": re.sub(r" (\d+) open, ", lambda m: f" {int(m.group(1)) + 1} open, ", text, count=1),
        "a header without the counts": text.replace(" 24 test procedures: ", " ", 1),
    }
    failed = 0
    with tempfile.TemporaryDirectory() as scratch:
        for what, planted in plants.items():
            if planted == text:
                print(f"self-test: the plant of {what} changed nothing")
                failed += 1
                continue
            path = Path(scratch) / "table.tsv"
            path.write_text(planted, encoding="ascii")
            saved = sys.argv
            sys.argv = ["conformance.py", str(path), str(root / "tests")]
            try:
                import contextlib
                import io
                with contextlib.redirect_stdout(io.StringIO()):
                    refused = main() == 1
            finally:
                sys.argv = saved
            if not refused:
                print(f"self-test: {what} was not refused")
                failed += 1
    print(f"conformance.py self-test: {len(plants) - failed} of {len(plants)} plants refused")
    return 1 if failed else 0


def main() -> int:
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    table, tests = Path(sys.argv[1]), Path(sys.argv[2])
    text = table.read_text(encoding="ascii")
    document = next((name for name in DOCUMENTS if text.startswith("# " + name)), None)
    if document is None:
        print(f"{table}: its first line names none of {sorted(DOCUMENTS)}")
        return 1
    rows = sheet(tests.resolve().parent / "design" / "coverage.tsv")
    kinds: list[str] = []
    clause_form, procedures_of, label, depth, verdicts_of = DOCUMENTS[document]
    problems: list[str] = []
    procedures: Counter[str] = Counter()
    verdicts: Counter[str] = Counter()
    seen: set[str] = set()
    for number, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 4:
            problems.append(f"line {number}: {len(fields)} fields, not 4")
            continue
        clause, title, verdict, where = fields
        if not re.fullmatch(clause_form, clause) or clause in seen:
            problems.append(f"line {number}: clause '{clause}' is malformed or there twice")
            continue
        seen.add(clause)
        top = ".".join(clause.split("/")[0].split(".")[:depth])
        procedures[top] += 1
        if kind_of(verdict) not in verdicts_of or (kind_of(verdict) in ("open", "excluded") and ":" not in verdict) \
                or (":" in verdict and kind_of(verdict) not in ("open", "excluded")):
            problems.append(f"line {number}: verdict '{verdict}' is none of {verdicts_of}")
            continue
        if kind_of(verdict) == "open":
            named = OPEN.fullmatch(verdict)
            for row in (named.group(1).split(", ") if named else []):
                if row not in rows or exclusion_of(rows, row):
                    problems.append(f"line {number}: clause {clause} is open on {row}, which is no row of the sheet to build")
            if not named:
                problems.append(f"line {number}: '{verdict}' names no rows as \"open: A3, C1\"")
        if kind_of(verdict) == "excluded":
            named = EXCLUDED.fullmatch(verdict)
            for row in (named.group(1).split(", ") if named else []):
                if row not in rows:
                    problems.append(f"line {number}: clause {clause} is excluded by {row}, which is no X row of the sheet")
            if not named:
                problems.append(f"line {number}: '{verdict}' names no X rows as \"excluded: X4\"")
        kinds.append(verdict)
        verdict = kind_of(verdict)
        if verdict == "pending" and not (re.match(r"[^:]+: \S", where) and set(where.split(":")[0].split(", ")) <= set(PARTS)):
            problems.append(f"line {number}: clause {clause} is pending and does not start with the parts it needs (\"RSP: ...\")")
        verdicts[verdict] += 1
        if not title or not where:
            problems.append(f"line {number}: clause {clause} has no title or no word on where or why")
        if verdict in ("transcribed", "part", "finding"):
            named = where.split(";")[0]
            for item in named.split(","):
                item = item.strip()
                match = re.fullmatch(r"([a-z_0-9]+\.(?:c|py)):([a-z_0-9]+)", item)
                if not match:
                    problems.append(f"line {number}: '{item}' is not <file>:<function>")
                    continue
                source = tests / match.group(1)
                form = rf"^static void {match.group(2)}\(" if match.group(1).endswith(".c") else rf"^def {match.group(2)}\("
                if not source.is_file() or not re.search(form, source.read_text(encoding="utf-8"), re.M):
                    problems.append(f"line {number}: clause {clause} names {item}, and there is no such test")
            if verdict == "part" and ";" not in where:
                problems.append(f"line {number}: clause {clause} is transcribed in part and does not say what is left out")
    for top, expected in procedures_of.items():
        if procedures[top] != expected:
            problems.append(f"clause {top}: {procedures[top]} procedures in the table, the document has {expected}")
    if set(procedures) - set(procedures_of):
        problems.append(f"clauses the document does not have: {sorted(set(procedures) - set(procedures_of))}")
    header = text.splitlines()[0]
    if not re.search(rf"\b{len(kinds)} [a-z ]+: {re.escape(counts_of(kinds))}(?:[.;]|$)", header):
        problems.append(f"the header does not state the counts \"{counts_line(kinds)}\"")
    print(f"{label}: {sum(procedures.values())} test procedures; "
          + ", ".join(f"{verdicts[v]} {v}" for v in verdicts_of))
    for problem in problems:
        print("PROBLEM", problem)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
