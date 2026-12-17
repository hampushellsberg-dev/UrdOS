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

"""UrdOS: the test areas of the UICC and USIM API test specifications read into tables (design/coverage.tsv row A111).

ETSI TS 102 268 V7.3.0 (the UICC API: uicc.access, uicc.toolkit, uicc.access.fileadministration,
uicc.system and the behaviour of toolkit applets) and 3GPP TS 31.213 V19 (the USIM API: uicc.usim.access,
uicc.usim.toolkit, uicc.usim.gba_u) test a card through test applets that the card loads and installs. Their test
plan, clause 5, is a list of test areas, each a heading with "Conformance requirement", "Test area files", "Test
coverage" and "Test procedure" under it. This tool reads, from the library's pages, every test area: clause, title, the
group of clause 5 it is under (its package), and the number of its conformance requirements (CRRN) and of its test
cases (the rows of its test procedure's table, by their first column), into tools/data/<doc>_areas.tsv.

Usage:
  api_conformance.py write <doc> <pages>     doc: ts102268 or ts31213
  api_conformance.py check <doc> <pages>     the table in the tree against what the pages give
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "tools" / "data"
DOCS = {
    "ts102268": ("ETSI TS 102 268 V7.3.0", re.compile(r"^(# Page \d+|```.*|\s*Release 7\s+\d+\s+ETSI TS 102 268.*|\s*ETSI\s*)$")),
    "ts31213": ("3GPP TS 31.213 V19", re.compile(r"^(# Page \d+|```.*|\s*3GPP TS 31\.213 version.*|\s*ETSI\s*)$")),
}
HEADING = re.compile(r"^\s*(5(?:\.\d+)+)\s+(\S.*?)\s*$")


def areas(doc: str, pages: pathlib.Path) -> list[str]:
    noise = DOCS[doc][1]
    lines = [line for page in sorted(pages.glob("page-*.md")) for line in page.read_text(encoding="utf-8").splitlines()
             if not noise.match(line) and "....." not in line]
    heads = [(i, m.group(1), m.group(2)) for i, line in enumerate(lines) if (m := HEADING.match(line))]
    # A heading printed twice (the table of contents keeps lines without dot leaders): the text's is the last.
    last = {number: i for i, number, _ in heads}
    title = {number: text for i, number, text in heads if last[number] == i}
    out = []
    for n, (i, number, text) in enumerate(heads):
        if last[number] != i or not title.get(number + ".1", "").startswith("Conformance requirement"):
            continue
        end = next((j for j, other, _ in heads[n + 1:] if not other.startswith(number + ".")), len(lines))
        group = ".".join(number.split(".")[:2])
        crrn = len(set(re.findall(r"\bCRRN\s*(\d+)\b", "\n".join(lines[i:end]))))
        procedure = next((j for j, other, t in heads if other == number + ".4" and t.startswith("Test procedure")), None)
        cases = 0
        if procedure is not None:
            cases = len({m.group(1) for line in lines[procedure:end] if (m := re.match(r"^\s{0,6}(\d{1,2})\s{2,}\S", line))})
        out.append("\t".join((number, " ".join(text.split()), group, title.get(group, "-"), str(crrn), str(cases))))
    return out


def main() -> int:
    if len(sys.argv) != 4 or sys.argv[1] not in ("write", "check") or sys.argv[2] not in DOCS:
        print(__doc__)
        return 2
    doc = sys.argv[2]
    rows = areas(doc, pathlib.Path(sys.argv[3]))
    text = "\n".join(["# " + DOCS[doc][0] + " clause 5, read by tools/api_conformance.py: test area, title, group, its title, "
                      "conformance requirements (CRRN), test cases"] + rows) + "\n"
    path = DATA / f"{doc}_areas.tsv"
    if sys.argv[1] == "write":
        path.write_text(text.encode("ascii", "replace").decode("ascii"), encoding="ascii")
    elif not path.exists() or path.read_text(encoding="ascii") != text.encode("ascii", "replace").decode("ascii"):
        print(f"{path.relative_to(ROOT)} is not what the pages give")
        return 1
    print(f"{DOCS[doc][0]}: {len(rows)} test areas, {sum(int(r.split(chr(9))[5]) for r in rows)} test cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
