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

"""UrdOS test: docs/entropy-source.md answers every documentation requirement of NIST SP 800-90B (January 2018).

The requirements, as the library numbers them: clause 3.2.1 items 1 to 7, 3.2.2 items 1 to 7, 3.2.3 items 1 to 5,
3.2.4 items 1 to 7 (library pages 26 to 29) and 4.3 items 1 to 9 (pages 31 to 33). Each needs a heading "### <clause>.<item>"
with an answer under it, in the document's order, and nothing else numbered under those clauses. The item counts are
read from the library's pages when it is on the machine, so that a miscount here is caught there.
Usage: test_entropy_doc.py [docs/entropy-source.md]
"""
from __future__ import annotations

import os
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY") / "NIST.SP.800-90B/pages"
ITEMS = {"3.2.1": 7, "3.2.2": 7, "3.2.3": 5, "3.2.4": 7, "4.3": 9}
# Where each clause's numbered list is in the library: its first page and the heading that follows it.
PAGES = {"3.2.1": (26, "3.2.2 Requirements"), "3.2.2": (26, "3.2.3 Requirements"), "3.2.3": (27, "3.2.4 Requirements"),
         "3.2.4": (28, "4 Health Tests"), "4.3": (31, "4.4 Approved")}


def library_items(clause: str) -> int | None:
    first, end = PAGES[clause]
    text = ""
    for page in range(first, first + 3):
        path = LIBRARY / f"page-{page:03d}.md"
        if not path.exists():
            return None
        text += re.sub(r"[ \t]+", " ", path.read_text(encoding="utf-8"))
    title = {"3.2.1": "3.2.1 Requirements on the Entropy Source", "3.2.2": "3.2.2 Requirements on the Noise Source",
             "3.2.3": "3.2.3 Requirements on the Conditioning Component", "3.2.4": "3.2.4 Requirements on Data Collection",
             "4.3": "4.3 Requirements for Health Tests"}[clause]
    start = text.find(title)
    stop = text.find(end, start + len(title)) if end != "\x0c" else -1
    body = text[start:stop if stop > 0 else None]
    numbers = [int(n) for n in re.findall(r"^ ?(\d)\. \S", body, flags=re.M)]
    count = 0
    for n in numbers:
        if n == count + 1:
            count = n
    return count


def main() -> int:
    doc = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "docs" / "entropy-source.md"
    text = doc.read_text(encoding="utf-8")
    failures = 0
    for clause, n in ITEMS.items():
        read = library_items(clause)
        if read is not None and read != n:
            print(f"FAILED clause {clause}: {read} items in the library, {n} here")
            failures += 1
    headings = re.findall(r"^### ((?:3\.2\.[1-4]|4\.3)\.\d+) ", text, flags=re.M)
    wanted = [f"{clause}.{i}" for clause, n in ITEMS.items() for i in range(1, n + 1)]
    if headings != wanted:
        missing = [h for h in wanted if h not in headings]
        extra = [h for h in headings if h not in wanted]
        print(f"FAILED the answers: missing {missing}, not asked {extra}, order {'kept' if not missing and not extra else 'n/a'}")
        failures += 1
    sections = re.split(r"^### ", text, flags=re.M)[1:]
    for section in sections:
        number, _, rest = section.partition(" ")
        body = rest.split("\n", 1)[1] if "\n" in rest else ""
        if len(body.split("\n#")[0].strip()) < 20:
            print(f"FAILED {number}: no answer under its heading")
            failures += 1
    print(f"the entropy source document: {len(headings)} numbered answers of {len(wanted)}, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
