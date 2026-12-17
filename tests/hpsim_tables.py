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

"""UrdOS test: the HPSIM's two tables in the code against 3GPP TS 31.104 v19.0.0, read from the library.

- core/include/urdos/hpsim.h URDOS_HPSIM_FILES against clause 4.2 (pages 10 and 11): each EF's identifier, structure,
  SFI, least size and its four access conditions, in the page's order, and Annex C.1's SFIs (page 21);
- tests/support.c AUTHENTICATE_HPSIM against clause 7.1.3.2 (page 17): the rows marked '*' for AUTHENTICATE, in the
  page's order ("XX" and "CX" any second byte; the NOTE takes SW2 '00' out of "67 XX" and "6F XX", which are rows of
  their own).

    hpsim_tables.py <library converted dir> <core/include/urdos/hpsim.h> <tests/support.c>
"""
from __future__ import annotations

import pathlib
import re
import sys
import spec_library  # noqa: E402  (tests/spec_library.py: the library and the packages, from the option or the environment)

SKIP = 77
STRUCTURES = {"Linear fixed": "URDOS_FILE_EF_LINEAR_FIXED", "transparent": "URDOS_FILE_EF_TRANSPARENT"}


def page(root: pathlib.Path, n: int) -> str:
    return (root / "ts_131104v19" / "pages" / f"page-{n:03d}.md").read_text(encoding="utf-8")


def files_of_pages(text: str) -> list[tuple]:
    rows = []
    for m in re.finditer(r"Identifier: '([0-9A-F]{4})'\s+Structure: (Linear fixed|transparent)\s+Mandatory\s+SFI: '([0-9A-F]{2})'\s+"
                         r"(?:Record Length: X bytes|File size: (\d+)(?:\+X)? bytes)\s+Update activity: low\s+Access Conditions:\s+"
                         r"READ\s+(\w+)\s+UPDATE\s+(\w+)\s+DEACTIVATE\s+(\w+)\s+ACTIVATE\s+(\w+)", text):
        fid, structure, sfi, size, *conditions = m.groups()
        rows.append((int(fid, 16), STRUCTURES[structure], int(sfi, 16), int(size or 0), *conditions))
    return rows


def files_of_header(text: str) -> list[tuple]:
    body = text[text.index("#define URDOS_HPSIM_FILES(X)"):]
    body = body[:body.index("\n\n")]
    rows = []
    for m in re.finditer(r"X\(0x([0-9A-F]{4})u, (\w+), (URDOS_FILE_EF_\w+), 0x([0-9A-F]{2})u, (\d+)u, URDOS_HPSIM_(\w+), "
                         r"URDOS_HPSIM_(\w+), URDOS_HPSIM_(\w+), URDOS_HPSIM_(\w+)\)", body):
        fid, _name, structure, sfi, size, *conditions = m.groups()
        rows.append((int(fid, 16), structure, int(sfi, 16), int(size), *conditions))
    return rows


def column(text: str) -> tuple[list[str], int]:
    body = text[text.index("7.1.3.2"):text.index("NOTE:")]
    rows = re.findall(r"^\s*([0-9A-F]{2}) ([0-9A-FCX]{2})(?:\s*[-–]\s*\(see note\))?\s*(\*)?\s*$", body, re.M)
    return [a + b for a, b, star in rows if star], len(rows)


def main() -> int:
    root = spec_library.library(sys.argv[1])
    if root is None:
        print(spec_library.NOT_SET)
        return SKIP
    if not (root / "ts_131104v19" / "pages" / "page-017.md").exists():
        print(f"skipped: {root}/ts_131104v19 is not there")
        return SKIP
    failures = 0
    on_pages = files_of_pages(page(root, 10) + page(root, 11))
    in_header = files_of_header(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
    annex = [(int(f, 16), int(s, 16)) for f, s in re.findall(r"'([0-9A-F]{4})'\s+'([0-9A-F]{2})'\s+\w", page(root, 21))]
    if len(on_pages) != 3 or on_pages != in_header:
        print("URDOS_HPSIM_FILES is not clause 4.2:", in_header, "against", on_pages, file=sys.stderr)
        failures += 1
    if annex != [(r[0], r[2]) for r in on_pages]:
        print("Annex C.1 and clause 4.2 differ:", annex, file=sys.stderr)
        failures += 1
    words, total = column(page(root, 17))
    source = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8")
    m = re.search(r'const char AUTHENTICATE_HPSIM\[\] = ((?:"[^"]*"\s*)+);', source)
    in_c = "".join(re.findall(r'"([^"]*)"', m.group(1))).split() if m else []
    if total != 38 or len(words) != 25 or in_c != words:
        print(f"AUTHENTICATE_HPSIM {in_c} is not the page's column {words} ({len(words)} of {total})", file=sys.stderr)
        failures += 1
    if failures:
        return 1
    print(f"TS 31.104 v19.0.0 clause 4.2: {len(on_pages)} EFs as hpsim.h has them, Annex C.1 the same SFIs; clause 7.1.3.2: "
          f"{len(words)} of {total} rows marked for AUTHENTICATE, as tests/support.c has them")
    return 0


if __name__ == "__main__":
    sys.exit(main())
