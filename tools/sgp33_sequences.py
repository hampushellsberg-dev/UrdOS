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

"""UrdOS: the record of the SGP.33-1 v1.2 sequences held to the sequence lists of the document.

tests/conformance/sgp33_v1.2_sequences.tsv records the outcome of every sequence a test of the card runs (tests/
test_sgp33_record.py holds the card to it). This tool holds the record to the document: for every row of Table 5 that a
test performs (tests/conformance/sgp33_v1.2_verdicts.tsv, a where of <file>.py:<function>) or the record names, the
sequences the case's own section lists ("Test Sequence #NN" under "<clause>.2 Test Cases"), cut to the row's scope in
Table 5 (tools/data/sgp33_v1.2_applicability.tsv: all, all but #m and #n, #m), are the sequences the record holds for
that row, no more and no fewer; a sequence the document marks VOID ("Test Sequence #06 VOID") or FFS ("This test sequence is FFS") and a case
it marks FFS ("NOTE: This test case is FFS") is recorded NOT APPLICABLE in every module that records it.

A case's section is found by its name where the layout keeps it on one line (the name's last part is enough: "GetCerts",
".Enable"); where it does not, a run of sequences that starts again at a number no higher than the last begins the next
case of the clause in Table 5's order. A row whose case has no sequence list in the section fails, so that a section the
reading cannot divide is never taken as empty.

The record names the k-th of several Table 5 rows of one case as <case>.<k> (4.2.15.2.1.1, 4.2.15.2.1.2), as tests/
test_sgp33_record.py makes it from the test functions' names.

Usage: sgp33_sequences.py check <SGP.33-1-v1.2.md>  (the library's conversion; tools/check.sh gives
       $LIBRARY/SGP.33-1-v1.2/SGP.33-1-v1.2.md)
Exit status: 0 the record holds every sequence the documents list and no other, 1 not, 77 without the document.
"""
from __future__ import annotations

import collections
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
APPLICABILITY = ROOT / "tools" / "data" / "sgp33_v1.2_applicability.tsv"
VERDICTS = ROOT / "tests" / "conformance" / "sgp33_v1.2_verdicts.tsv"
RECORD = ROOT / "tests" / "conformance" / "sgp33_v1.2_sequences.tsv"
SKIP = 77
PAGE = re.compile(r"^## Page (\d+)")
SEQUENCE = re.compile(r"^\s*(?:Test\s+)?Sequence\s+#(\d+)")
# A clause heading ends a section; a line that cites a case ("4.2.25.2.1 TC_eUICC_ES10c.GetEID, where ...") does not.
HEADING = re.compile(r"^\d+\.\d+(?:\.\d+)*\s+(?!TC_)[A-Z]")


def tsv(path: pathlib.Path) -> list[list[str]]:
    return [line.split("\t") for line in path.read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]


def squeeze(text: str) -> str:
    return re.sub(r"\s+", "", text)


def scope_of(scope: str, listed: list[int]) -> set[int]:
    """Table 5's third column: 'all', 'all but #5 and #15', '#5 and #15', '#1'."""
    numbers = {int(n) for n in re.findall(r"#(\d+)", scope)}
    if scope == "all":
        return set(listed)
    if scope.startswith("all but"):
        return set(listed) - numbers
    return numbers


def sections(lines: list[str], cases: dict[str, list[tuple[str, str]]]) -> tuple[dict[str, list[tuple[int, str, int]]], set[str]]:
    """For each case of Table 5: the sequences its section lists, each (number, 'VOID', 'FFS' or '', page); and the cases
    the document marks FFS as a whole."""
    pages = []
    page = 0
    for line in lines:
        m = PAGE.match(line)
        if m:
            page = int(m.group(1))
        pages.append(page)
    found: dict[str, list[tuple[int, str, int]]] = collections.defaultdict(list)
    case_ffs: set[str] = set()
    for clause, named in cases.items():
        start = next((i for i, line in enumerate(lines) if re.match(rf"^{re.escape(clause)}\.2\s+Test Cases\s*$", line)), None)
        if start is None:
            continue
        end = next((i for i in range(start + 1, len(lines)) if HEADING.match(lines[i]) and not lines[i].startswith(clause + ".2")),
                   len(lines))
        order = list(dict.fromkeys(case for case, _ in named))
        current: str | None = None
        heading: str | None = None
        last = 0
        for i in range(start + 1, end):
            text = lines[i]
            short = squeeze(re.sub(r"^\s*\d+\s+(?=TC_)", "", text))
            if len(short) >= 6 and "Sequence" not in short:
                hits = [case for case, name in named
                        if squeeze(name).endswith(short) and ("TC_" in short or short.startswith(".") or " " not in text.strip())]
                if hits:
                    heading = hits[0]
                    continue
            m = SEQUENCE.match(text)
            if m:
                number = int(m.group(1))
                if heading is not None:
                    current, heading = heading, None
                elif current is None or number <= last:
                    k = order.index(current) + 1 if current in order else 0
                    current = order[k] if k < len(order) else f"{clause}.2 (a case past Table 5's)"
                last = number
                # The FFS note stands under its own heading, before the next sequence's.
                below = []
                for following in lines[i + 1:i + 4]:
                    if SEQUENCE.match(following):
                        break
                    below.append(following)
                after = " ".join(below)
                mark = "VOID" if "VOID" in text.upper() else ("FFS" if "test sequence is FFS" in after else "")
                found[current].append((number, mark, pages[i]))
            elif "test case is FFS" in text and (heading or current):
                case_ffs.add(heading or current)
    return found, case_ffs


def check(lines: list[str], applicability: list[list[str]], verdicts: list[list[str]], record: list[list[str]]) -> tuple[list[str], list[str]]:
    """The report's lines and the problems: every performed row's sequences in the document against the record."""
    cases: dict[str, list[tuple[str, str]]] = collections.defaultdict(list)
    for row in applicability:
        cases[".".join(row[0].split(".")[:3])].append((row[0], row[1]))
    found, case_ffs = sections(lines, cases)
    performed = {row[0] for row in verdicts if len(row) > 1 and ".py:" in row[1]}
    recorded: dict[str, dict[int, set[str]]] = collections.defaultdict(lambda: collections.defaultdict(set))
    for row in record:
        if len(row) < 4 or not row[2].startswith("#"):
            continue
        recorded[row[1]][int(row[2][1:])].add(row[3])
    parts = collections.Counter(row[0] for row in applicability)
    seen: collections.Counter[str] = collections.Counter()
    report: list[str] = []
    problems: list[str] = []
    held_keys: set[str] = set()
    for row in applicability:
        case, scope = row[0], row[2]
        seen[case] += 1
        label = case if parts[case] == 1 else f"{case}/{seen[case]}"
        key = case if parts[case] == 1 else f"{case}.{seen[case]}"
        if label not in performed and key not in recorded:
            continue
        held_keys.add(key)
        listed = found.get(case, [])
        got = recorded.get(key, {})
        if not listed and case not in case_ffs:
            problems.append(f"{label}: no sequence list found for the case in SGP.33-1 v1.2 (recorded {sorted(got)})")
            continue
        want = scope_of(scope, [n for n, _, _ in listed])
        marks = {n: (mark, page) for n, mark, page in listed if n in want and mark}
        if case in case_ffs:
            want = set(got)
            marks = {n: ("FFS (the case)", 0) for n in got}
        missing = sorted(want - set(got))
        extra = sorted(set(got) - want)
        if missing:
            problems.append(f"{label}: the document lists {['#%02d' % n for n in missing]} in the row's scope '{scope}', the record does not")
        if extra:
            problems.append(f"{label}: the record holds {['#%02d' % n for n in extra]}, which the document does not list in the scope '{scope}'")
        for n, (mark, page) in sorted(marks.items()):
            outcomes = got.get(n, set())
            if outcomes and outcomes != {"NOT APPLICABLE"}:
                where = f", page {page}" if page else ""
                problems.append(f"{label}: #{n:02d} is {mark} in the document{where}, recorded {sorted(outcomes)}")
        report.append(f"{label:16} scope '{scope}': the document {len(want)} ({len(marks)} VOID or FFS), recorded {len(got)}")
    for key in sorted(set(recorded) - held_keys):
        problems.append(f"{key}: recorded, but Table 5 has no such row")
    return report, problems


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "check":
        print(__doc__)
        return 2
    document = pathlib.Path(argv[1])
    if not document.is_file():
        print(f"skipped: SGP.33-1 v1.2 is not in the library at {document}")
        return SKIP
    report, problems = check(document.read_text(encoding="utf-8").splitlines(), tsv(APPLICABILITY), tsv(VERDICTS), tsv(RECORD))
    for line in report:
        print(line)
    for problem in problems:
        print("FAILED", problem)
    sequences = sum(int(line.split("recorded ")[-1]) for line in report)
    print(f"SGP.33-1 v1.2: {len(report)} rows of Table 5 performed or recorded, {sequences} recorded sequences, "
          + ("as the documents list them" if not problems else f"{len(problems)} not as the documents list them"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
