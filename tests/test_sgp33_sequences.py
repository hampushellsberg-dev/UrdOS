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

"""UrdOS tests: tools/sgp33_sequences.py, the record of the SGP.33-1 v1.2 sequences held to the document's lists.

A document of two clauses in the layout of the library's conversion stands in for SGP.33-1 v1.2: clause 4.2.40 names its
two cases on their own lines, clause 4.2.41 names neither (its second case begins where the numbers start again), and
clause 4.2.42 has a case the document marks FFS. Each check changes one thing in a record that holds, and asks for the
reason in the message.
"""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
import sgp33_sequences as seq  # noqa: E402

FAILED: list[str] = []
CHECKS = [0]

DOCUMENT = """## Page 70

```text
4.2.40 ES10b (IPA -- eUICC): Something
4.2.40.2   Test Cases
                TC_eUICC_ES10b.Something
Test Sequence #01 Nominal: first
2       S_IPAd -> eUICC     a step of the table, no heading
Test Sequence #02 VOID
Test Sequence #03 Nominal: third, the same as SGP.23 [8] defined in
4.2.13.2.1 TC_eUICC_ES10b.GetEUICCInfo1, where the S_LPAd plays the role of S_IPA.
                TC_eUICC_ES10b. Something_ErrorCases
Test Sequence #01 Error: one
Test Sequence #02 Error: two
This test sequence is FFS.
```

## Page 71

```text
4.2.41 ES10b (IPA -- eUICC): Other
4.2.41.2   Test Cases
                                   .Oth
Test Sequence #01 Nominal Case
Test Sequence #01 Error Case
Test Sequence #02 Error Case two
4.2.42 ES10b (IPA -- eUICC): Third
4.2.42.2   Test Cases
              TC_eUICC_ES10b.ThirdIntegrated
NOTE: This test case is FFS.
4.2.43 VOID
```
"""

APPLICABILITY = [
    ["4.2.40.2.1", "TC_eUICC_ES10b.Something", "all but #3", "eUICC", "M", "TE_eUICC"],
    ["4.2.40.2.1", "TC_eUICC_ES10b.Something", "#3", "eUICC", "M", "TE_eUICC"],
    ["4.2.40.2.2", "TC_eUICC_ES10b.Something_ErrorCases", "all", "eUICC", "M", "TE_eUICC"],
    ["4.2.41.2.1", "TC_eUICC_ES10b.Other", "all", "eUICC", "M", "TE_eUICC"],
    ["4.2.41.2.2", "TC_eUICC_ES10b.Other_ErrorCases", "all", "eUICC", "M", "TE_eUICC"],
    ["4.2.42.2.1", "TC_eUICC_ES10b.ThirdIntegrated", "all", "eUICC", "C3004", "TE_eUICC"],
]

VERDICTS = [
    ["4.2.40.2.1/1", "test_x.py:case_4_2_40_2_1_1; sequences"],
    ["4.2.40.2.1/2", "test_x.py:case_4_2_40_2_1_2; sequences"],
    ["4.2.40.2.2", "test_x.py:case_4_2_40_2_2; sequences"],
    ["4.2.41.2.1", "test_x.py:case_4_2_41_2_1; sequences"],
    ["4.2.41.2.2", "test_x.py:case_4_2_41_2_2; sequences"],
]


def record() -> list[list[str]]:
    return [
        ["test_x", "4.2.40.2.1.1", "#01", "HELD", ""],
        ["test_x", "4.2.40.2.1.1", "#02", "NOT APPLICABLE", "page 70: VOID"],
        ["test_x", "4.2.40.2.1.2", "#03", "HELD", ""],
        ["test_x", "4.2.40.2.2", "#01", "HELD", ""],
        ["test_x", "4.2.40.2.2", "#02", "NOT APPLICABLE", "page 70: FFS"],
        ["test_x", "4.2.41.2.1", "#01", "HELD", ""],
        ["test_x", "4.2.41.2.2", "#01", "FAILED", "a recorded finding"],
        ["test_x", "4.2.41.2.2", "#2", "HELD", ""],
        ["test_y", "4.2.42.2.1", "#01", "NOT APPLICABLE", "the case is FFS"],
    ]


def check(ok: bool, what: str) -> None:
    CHECKS[0] += 1
    if not ok:
        FAILED.append(what)


def problems(rows: list[list[str]], verdicts: list[list[str]] | None = None, document: str = DOCUMENT) -> list[str]:
    return seq.check(document.splitlines(), APPLICABILITY, VERDICTS if verdicts is None else verdicts, rows)[1]


def one(rows: list[list[str]], words: str, what: str, **kw) -> None:
    got = problems(rows, **kw)
    check(len(got) == 1 and words in got[0], f"{what}: {got!r}")


def main() -> int:
    lines = DOCUMENT.splitlines()
    cases: dict[str, list[tuple[str, str]]] = {}
    for row in APPLICABILITY:
        cases.setdefault(".".join(row[0].split(".")[:3]), []).append((row[0], row[1]))
    found, case_ffs = seq.sections(lines, cases)
    check([(n, m) for n, m, _ in found["4.2.40.2.1"]] == [(1, ""), (2, "VOID"), (3, "")],
          f"4.2.40.2.1 by its name, a step line and a cited case inside it: {found['4.2.40.2.1']}")
    check([(n, m) for n, m, _ in found["4.2.40.2.2"]] == [(1, ""), (2, "FFS")], f"a name cut by a space, FFS below: {found['4.2.40.2.2']}")
    check(found["4.2.40.2.1"][0][2] == 70, "the page of a sequence")
    check([n for n, _, _ in found["4.2.41.2.1"]] == [1] and [n for n, _, _ in found["4.2.41.2.2"]] == [1, 2],
          f"the second case of 4.2.41 where the numbers start again: {dict(found)}")
    check(case_ffs == {"4.2.42.2.1"} and "4.2.42.2.1" not in found, f"a case the document marks FFS: {case_ffs}")
    check(seq.scope_of("all but #5 and #15", list(range(1, 21))) == set(range(1, 21)) - {5, 15}, "all but two")
    check(seq.scope_of("#3", [1, 2, 3]) == {3} and seq.scope_of("all", [1, 4]) == {1, 4}, "a sequence alone, all")

    check(problems(record()) == [], f"the record that holds: {problems(record())!r}")
    report = seq.check(lines, APPLICABILITY, VERDICTS, record())[0]
    check(len(report) == 6, f"five performed rows and the recorded FFS case: {report!r}")
    # Each fault alone.
    one([r for r in record() if r[2] != "#03"], "lists ['#03'] in the row's scope '#3', the record does not", "a sequence not recorded")
    one(record() + [["test_x", "4.2.40.2.1.1", "#03", "HELD", ""]], "the record holds ['#03'], which the document does not list in the scope 'all but #3'",
        "a sequence recorded in the other part's scope")
    one(record() + [["test_x", "4.2.41.2.1", "#04", "HELD", ""]], "the record holds ['#04']", "a sequence the document does not have")
    one([r if r[2] != "#02" or r[1] != "4.2.40.2.1.1" else r[:3] + ["HELD", ""] for r in record()],
        "#02 is VOID in the document, page 70, recorded ['HELD']", "a VOID sequence recorded HELD")
    one([r if r[2] != "#02" or r[1] != "4.2.40.2.2" else r[:3] + ["WAITING", ""] for r in record()],
        "#02 is FFS in the document, page 70, recorded ['WAITING']", "an FFS sequence recorded WAITING")
    one(record() + [["test_z", "4.2.40.2.2", "#02", "HELD", ""]], "#02 is FFS in the document, page 70, recorded ['HELD', 'NOT APPLICABLE']",
        "an FFS sequence one module runs")
    one([r if r[1] != "4.2.42.2.1" else r[:3] + ["HELD", ""] for r in record()], "#01 is FFS (the case) in the document, recorded ['HELD']",
        "a sequence of an FFS case recorded HELD")
    one(record() + [["test_x", "4.2.44.2.1", "#01", "HELD", ""]], "4.2.44.2.1: recorded, but Table 5 has no such row", "a row Table 5 lacks")
    # A performed row whose case the reading finds no list for fails, never taken as empty.
    cut = DOCUMENT.replace("Test Sequence #01 Error Case\nTest Sequence #02 Error Case two\n", "")
    got = problems([r for r in record() if r[1] != "4.2.41.2.2"], document=cut)
    check(len(got) == 1 and "4.2.41.2.2: no sequence list found" in got[0], f"a performed case without a list: {got!r}")
    # A clause heading ends a section: a sequence under 4.2.42 is no sequence of 4.2.41's second case.
    later = DOCUMENT.replace("NOTE: This test case is FFS.", "NOTE: This test case is FFS.\nTest Sequence #01 Nominal")
    found_later, _ = seq.sections(later.splitlines(), cases)
    check([n for n, _, _ in found_later["4.2.41.2.2"]] == [1, 2] and [n for n, _, _ in found_later["4.2.42.2.1"]] == [1],
          f"the next clause ends the section: {dict(found_later)}")
    for f in FAILED:
        print(f"FAILED {f}")
    print(f"SGP.33-1 sequence lists: {CHECKS[0] - len(FAILED)} of {CHECKS[0]} checks held")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
