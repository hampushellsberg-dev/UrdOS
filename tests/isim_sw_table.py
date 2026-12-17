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

"""UrdOS test: tests/support.c's AUTHENTICATE_ISIM against 3GPP TS 31.103 v19 clause 7.1.3.2, read from the library.

The page's table lists 39 status words and marks with '*' those AUTHENTICATE may return; "XX" and "CX" stand for any
second byte, and the NOTE takes SW2 '00' out of "67 XX" and "6F XX". The C string has to be the marked rows, in the
page's order, with '67 00' and '6F 00' written beside their XX rows (both are marked rows of their own).

    isim_sw_table.py <library converted dir> <tests/support.c>
"""
from __future__ import annotations

import pathlib
import re
import sys
import spec_library  # noqa: E402  (tests/spec_library.py: the library and the packages, from the option or the environment)

SKIP = 77


def marked(page: str) -> tuple[list[str], int]:
    body = page[page.index("7.1.3.2"):page.index("NOTE:")]
    rows = re.findall(r"^\s*([0-9A-F]{2}) ([0-9A-FX]{2})(?:\s*[-–]\s*\(see note\))?\s*(\*)?\s*$", body, re.M)
    return [a + b for a, b, star in rows if star], len(rows)


def main() -> int:
    root = spec_library.library(sys.argv[1])
    if root is None:
        print(spec_library.NOT_SET)
        return SKIP
    page_file = root / "ts_131103v19" / "pages" / "page-051.md"
    if not page_file.exists():
        print(f"skipped: {page_file} is not there")
        return SKIP
    words, total = marked(page_file.read_text(encoding="utf-8"))
    source = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
    m = re.search(r'const char AUTHENTICATE_ISIM\[\] = ((?:"[^"]*"\s*)+);', source)
    if m is None:
        print("AUTHENTICATE_ISIM not found in", sys.argv[2], file=sys.stderr)
        return 1
    in_c = "".join(re.findall(r'"([^"]*)"', m.group(1))).split()
    if total != 39 or len(words) != 26:
        print(f"the page gives {total} rows, {len(words)} marked: not the table this test was written for", file=sys.stderr)
        return 1
    if in_c != words:
        print("AUTHENTICATE_ISIM is not the page's column:", in_c, "against", words, file=sys.stderr)
        return 1
    print(f"TS 31.103 v19 clause 7.1.3.2: {len(words)} of {total} rows marked for AUTHENTICATE, as tests/support.c has them")
    return 0


if __name__ == "__main__":
    sys.exit(main())
