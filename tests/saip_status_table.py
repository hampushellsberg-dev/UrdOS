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

"""UrdOS tests: the status table of the profile package format, held to the library's text.

Usage: saip_status_table.py <pages dir of the specification> <core/include/urdos/package.h>

The table of clause 8.11 (TCA eUICC Profile Package v3.4.1, page 68) says for every element
which status it may answer with and what follows. The library's text of that page has lost the
columns: a row is its cells from left to right with the empty ones gone. The table in
package.h was read from the page as printed, column by column. This script checks what can be
checked without the columns: for every row, the cells of package.h without the empty ones are
the cells of the library's text, in the same order; and no row of either is missing in the other.
"""
from __future__ import annotations

import pathlib
import re
import sys

# The rows as the page names them, and the element each is in package.h.
ROWS = {
    "Profile Header": "HEADER", "MF": "MF", "DF CD": "CD", "DF TELECOM": "TELECOM", "USIM": "USIM", "OPT USIM": "OPT_USIM",
    "DF GSM-ACCESS": "GSM_ACCESS", "DF PHONEBOOK": "PHONEBOOK", "DF 5GS": "DF_5GS", "DF SAIP": "DF_SAIP", "DF SNPN": "DF_SNPN",
    "DF 5G PROSE": "DF_5GPROSE", "IoT": "IOT", "OPT IoT": "OPT_IOT", "ISIM": "ISIM", "OPT ISIM": "OPT_ISIM", "CSIM": "CSIM",
    "OPT CSIM": "OPT_CSIM", "EAP": "EAP", "Generic File Management": "GENERIC_FILE_MANAGEMENT", "AKA Parameters": "AKA_PARAMETER",
    "CSIM Parameters": "CDMA_PARAMETER", "PIN Code": "PIN_CODES", "PUK Code": "PUK_CODES", "Security Domain": "SECURITY_DOMAIN",
    "Application": "APPLICATION", "RFM Parameters": "RFM", "Non Standardized": "NON_STANDARD", "End": "END",
}
CELLS = {"*": "*", "A": "A", "C": "C", "c": "C(1)", "2": "C2", "O": "O"}


def from_page(pages: pathlib.Path) -> dict[str, list[str]]:
    text = (pages / "page-068.md").read_text(encoding="utf-8")
    if "the following table identifies the possible status" not in text:
        raise SystemExit("page 68 of the library is not the page of the status table")
    rows: dict[str, list[str]] = {}
    for line in text.splitlines():
        match = re.match(r"^\s*(.+?)\s{2,}(\*(?:\s+(?:A|C2|C\(1\)|C|O))*)\s*$", line)
        if match and match.group(1).strip() in ROWS:
            rows[ROWS[match.group(1).strip()]] = match.group(2).split()
    return rows


def from_header(header: pathlib.Path) -> dict[str, list[str]]:
    text = header.read_text(encoding="utf-8")
    body = text[text.index("#define URDOS_SAIP_VERDICT_TABLE(X)"):]
    body = body[:body.index("\n\n")]
    rows = {}
    for name, cells in re.findall(r'X\(([A-Z0-9_]+),\s*"([^"]+)"\)', body):
        if len(cells) != 13:
            raise SystemExit(f"{name}: {len(cells)} cells, the table has 13 columns")
        rows[name] = [CELLS[cell] for cell in cells if cell != "-"]
    return rows


def main() -> int:
    page, ours = from_page(pathlib.Path(sys.argv[1])), from_header(pathlib.Path(sys.argv[2]))
    wrong = 0
    for name in sorted(set(page) | set(ours)):
        if page.get(name) != ours.get(name):
            wrong += 1
            print(f"{name}: the page has {page.get(name)}, package.h has {ours.get(name)}")
    if len(page) != len(ROWS):
        wrong += 1
        print(f"the page gave {len(page)} rows of {len(ROWS)}")
    print(f"status table: {len(ours)} rows, {sum(len(cells) for cells in ours.values())} cells that are not empty; {wrong} differ from the library's text")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
