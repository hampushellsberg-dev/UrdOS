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

"""UrdOS test: the verdict of each test area of the UICC and USIM API test specifications for this card (row A111).

Usage: test_api_table.py [--write]

ETSI TS 102 268 V7.3.0 and 3GPP TS 31.213 V19 run their cases through test applets the card loads and installs, so no
case of theirs runs before the applet runtime does: from tools/data/<doc>_areas.tsv (tools/api_conformance.py) this
derives tests/conformance/<doc>.tsv, one row per test area, each "pending" with the part that has its package
(the applet runtime has uicc.access 1.2 and uicc.toolkit 1.9 with the toolkit framework; the other packages are the
rest of the applet API, design/coverage.tsv C26). The cases of uicc.access and the test areas of uicc.toolkit are
listed in tests/conformance/ts102268_access.tsv and ts102268_toolkit.tsv, which the rows name. The derived
tables have to be as they stand; --write writes them.
"""
from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import conformance  # noqa: E402

DATA = ROOT / "tools" / "data"
CONF = ROOT / "tests" / "conformance"
# Each group of clause 5: the part of the card its cases need, and why.
NEEDS = {
    ("ts102268", "5.1"): "applet runtime: uicc.access 1.2; the cases are listed in tests/conformance/ts102268_access.tsv",
    ("ts102268", "5.2"): "applet runtime: uicc.toolkit 1.9; the test areas are listed in tests/conformance/ts102268_toolkit.tsv",
    ("ts102268", "5.3"): "applet API: uicc.access.fileadministration (design/coverage.tsv C26)",
    ("ts102268", "5.4"): "applet API: uicc.system (design/coverage.tsv C26)",
    ("ts102268", "5.5"): "applet runtime: the CAT runtime environment, the toolkit framework; the test areas are listed in "
                         "tests/conformance/ts102268_toolkit.tsv",
    ("ts31213", "5.2"): "applet API: uicc.usim.toolkit (TS 31.130 v19.2; design/coverage.tsv C26)",
    ("ts31213", "5.3"): "applet API: the USAT framework of uicc.usim.toolkit (TS 31.130 v19.2)",
    ("ts31213", "5.4"): "applet API: uicc.usim.gba_u (TS 31.130 v19.2) and GBA (C12)",
}
DOCS = {"ts102268": ("ETSI TS 102 268 V7.3.0", "ts102268_v7.3"), "ts31213": ("3GPP TS 31.213 V19", "ts31213_v19")}


def main() -> int:
    problems: list[str] = []
    for doc, (title, name) in DOCS.items():
        rows = [line.split("\t") for line in (DATA / f"{doc}_areas.tsv").read_text(encoding="ascii").splitlines()
                if line and not line.startswith("#")]
        derived = []
        for clause, area, group, _group_title, crrn, cases in rows:
            needs = NEEDS.get((doc, group))
            if needs is None:
                problems.append(f"{name}: {clause}: no part for group {group}")
                continue
            derived.append(f"{clause}\t{area}\tpending\t{needs}; {cases} test cases, {crrn} conformance requirements")
        kinds = [line.split("\t")[2] for line in derived]
        head = (f"# {title} clause 5: one row per test area: clause, title, verdict, where. Derived by tests/test_api_table.py from "
                f"tools/data/{doc}_areas.tsv (tools/api_conformance.py); tools/conformance.py holds it. "
                + conformance.counts_line(kinds, "test areas") + ".")
        text = head + "\n" + "\n".join(derived) + "\n"
        path = CONF / f"{name}.tsv"
        if "--write" in sys.argv[1:]:
            path.write_text(text, encoding="ascii")
        elif not path.exists() or path.read_text(encoding="ascii") != text:
            problems.append(f"{path.relative_to(ROOT)} is not what the tables give (test_api_table.py --write)")
        print(f"{title}: {len(derived)} test areas, " + conformance.counts_of(kinds))
    for problem in problems:
        print("FAILED", problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
