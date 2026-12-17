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

"""UrdOS: the test procedures of the profile format's test specification (TCA, v3.4), read from the library.

Each test case of the eUICC Profile Package Interoperability Test Specification v3.4 ends in a table "Test Procedure"
(its clause 8.2.x.y.3): one row per step, with the step's number, its direction (T to eUICC, eUICC to T, or both),
its description and the requirements it covers (a step that only repeats others has none: '-'; one the test tool makes alone: 'T'). This tool reads every such table of clause 8.2 into
tools/data/tca_v3.4_procedures.tsv: case, step, direction, description, with the requirement column left out and the
lines of a description joined as the page sets them (one line a row, the indentation kept as two spaces a level), so
that a step's wording can be matched and a case's checker built from it. "check" reads the pages again and compares.

Usage:
  tca_procedures.py write <pages of the test specification>
  tca_procedures.py check <pages of the test specification>
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "tools" / "data" / "tca_v3.4_procedures.tsv"
# Clause 8.2 runs from page 373 to the end of the test cases; the annexes after it have no "Test Procedure".
FIRST_PAGE = 373
CASE = re.compile(r"^\s*(8\.2\.\d+\.\d+)\.?\s+[A-Z]")
# A procedure's own heading is not always numbered for its case (8.2.7.21's reads "8.2.7.18.3", 8.2.11.1's
# "8.2.11.1.2", others lack the last full stop): the table belongs to the case whose heading came last.
PROCEDURE = re.compile(r"^\s*(8\.2\.\d+\.\d+)\.\d\.?\s+Test [Pp]rocedure")
HEADING = re.compile(r"^\s*8\.2\.\d+\.\d+\.\d+\.?\s+\S")
CHAPTER = re.compile(r"^\s*8\.2\.\d+\s+\S|^\s*8\.3\b|^\s*9\.?\s+ANNEX")
# A case's "Test execution" heading names it as well (8.2.5.4 has no heading of its own on its page).
EXECUTION = re.compile(r"^\s*(8\.2\.\d+\.\d+)\.1\.?\s+Test execution")
STEP = re.compile(r"^\s{0,6}(\d{1,2}[a-z]?)\s+(T\s*(?:→|->|↔|<->)\s*eUICC|eUICC\s*(?:→|->)\s*T)\s+(.*)$")
# A step without a direction ("Repeat steps 4-5 above"), taken only as the next step of its case.
BARE_STEP = re.compile(r"^\s{0,6}(\d{1,2})\s{3,}([A-Z].*)$")
TABLE_HEAD = re.compile(r"^\s*Step\s+Direction\s+Description")
# The requirement column, at the end of a line: usually two spaces or more after the text, once one (8.2.6.9 step 2),
# once cut after a full stop ("RQ8.1.6. 61", 8.2.6.16).
RQ = re.compile(r"\s+(?:RQ\d[\w.]*(?: \d+)?(?:\s*,\s*RQ\d[\w.]*)*)\s*$")
TOC = re.compile(r"\.{5,}")
PAGE_NUMBER = re.compile(r"^\s*\d{1,3}\s*$")
ARROWS = {"→": "->", "↔": "<->"}
# A reference key of the document's bibliography written in the card's own terms: the key of the
# virtual machine's document the test specification cites (v3.4 page 572, test case 8.2.7.10 step 5).
OWN_TERMS = ((re.compile(r"\[[A-Z]+ VM\]"), "[the virtual machine document]"),)


def page_lines(pages: pathlib.Path) -> list[str]:
    lines = []
    number = FIRST_PAGE
    while (pages / f"page-{number:03d}.md").exists():
        numbered = False
        for line in (pages / f"page-{number:03d}.md").read_text(encoding="utf-8").splitlines():
            if line.startswith("# Page") or line.startswith("```"):
                continue
            # The page's number is its first line with text; a digit alone further down is a description's (an
            # element name cut at its last hyphen: "...-Management-" over "1").
            if not numbered and line.strip():
                numbered = True
                if PAGE_NUMBER.match(line):
                    continue
            lines.append(line.rstrip())
        number += 1
    return lines


def ascii_of(text: str) -> str:
    for a, b in ARROWS.items():
        text = text.replace(a, b)
    text = text.replace("•", "-").replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"').replace("–", "-").replace("…", "...")
    text = text.replace(" ", " ")
    for key, own in OWN_TERMS:
        text = key.sub(own, text)
    return text


def read(pages: pathlib.Path) -> list[tuple[str, str, str, str]]:
    rows: list[tuple[str, str, str, str]] = []
    heading = None
    case = None
    in_table = False
    step = None
    # A line at the left margin after a blank line, while a step is open: the title of the next case when its "Test
    # execution" follows (8.2.5.4's heading has no number, page 507), so it is held back until that is known.
    held: list[str] = []
    blank = False
    for raw in page_lines(pages):
        line = ascii_of(raw)
        if EXECUTION.match(line):
            held = []
        elif held and line.strip():
            step[3].extend(held)
            held = []
        m = PROCEDURE.match(line)
        if m and heading is not None:
            case, in_table, step = heading, True, None
            continue
        e = EXECUTION.match(line)
        if e or CASE.match(line) and not HEADING.match(line) and not TOC.search(line):
            heading = (e or CASE.match(line)).group(1)
            in_table, case, step = False, None, None
            continue
        if in_table and CHAPTER.match(line):
            in_table, case, step = False, None, None
            continue
        if not line.strip():
            blank = True
            continue
        after_blank, blank = blank, False
        if not in_table or TABLE_HEAD.match(line):
            continue
        line = RQ.sub("", line)
        s = STEP.match(line)
        if s:
            step = [case, s.group(1), re.sub(r"\s+", " ", s.group(2)), [s.group(3).strip()]]
            rows.append(step)
            continue
        b = BARE_STEP.match(line)
        if b and step is not None and step[0] == case and int(b.group(1)) == int(re.match(r"\d+", step[1]).group()) + 1:
            step = [case, b.group(1), "-", [b.group(2).strip()]]
            rows.append(step)
            continue
        if step is None:
            continue
        text = line.strip()
        if not text or re.fullmatch(r"RQ[\w.]+", text):
            continue
        indent = len(line) - len(line.lstrip())
        if after_blank and indent == 0:
            held.append(text)
            continue
        step[3].append(" " * max(0, (indent - 20) // 4 * 2) + text)
    return [settled(c, n, d, texts) for c, n, d, texts in rows]


def settled(case: str, number: str, direction: str, texts: list[str]) -> tuple[str, str, str, str]:
    """A row without a direction where the page has one cut over two lines or set below the text, or names the test
    tool alone (a computation it makes: "T")."""
    if direction == "-":
        first = texts[0]
        if first.startswith("T<->e"):
            direction, texts = "T <-> eUICC", [first[5:].strip()] + [t for t in texts[1:] if t.strip() != "UICC"]
        elif re.match(r"T\s{2,}", first):
            direction, texts = "T", [first[1:].strip()] + texts[1:]
        else:
            alone = [t for t in texts[1:] if re.fullmatch(r"\s*(eUICC -> T|T -> eUICC|T <-> eUICC)\s*", t)]
            if len(alone) == 1:
                direction, texts = alone[0].strip(), [t for t in texts if t is not alone[0]]
    return case, number, direction, " | ".join(t for t in texts if t)


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("write", "check"):
        print(__doc__.strip().splitlines()[-2:])
        return 2
    rows = read(pathlib.Path(sys.argv[2]))
    text = "# case\tstep\tdirection\tdescription (TCA eUICC Profile Package Interoperability Test Specification v3.4, " \
           "clause 8.2.x.y.3; written by tools/tca_procedures.py)\n" + "".join("\t".join(r) + "\n" for r in rows)
    cases = len({r[0] for r in rows})
    if sys.argv[1] == "write":
        OUT.write_text(text)
        print(f"{len(rows)} steps of {cases} test cases written")
        return 0
    if OUT.read_text() != text:
        print(f"FAILED {OUT.name} differs from the pages")
        return 1
    # Counted apart from the reader: the procedure headings of the pages, one per case with a procedure.
    headings = sum(1 for line in page_lines(pathlib.Path(sys.argv[2]))
                   if re.match(r"^\s*8\.2\.\d+\.\d+\.\d\.?\s+test procedure", line, re.I))
    if headings != cases:
        print(f"FAILED {headings} procedure headings on the pages, {cases} cases read")
        return 1
    print(f"{len(rows)} steps of {cases} test cases as the pages have them")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
