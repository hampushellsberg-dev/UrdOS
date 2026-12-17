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

"""UrdOS: the code tables of the secured packets and of remote file management, read from the library.

TS 102 225 v19 Table 5 gives the response status codes of a secured packet, and TS 31.115 v19 clause 7 the meaning of
the two it reserves for 3GPP ('0B' and '0C'); TS 102 226 v19 clause 8.2.1.3.2.4.1 gives the MSL Parameter of a minimum
security level, clause 8.2.1.3.2.5.1 the Access Domain Parameter and Table 7.1 the commands of Remote File Management;
GP Card Specification v2.4 Table 11-16 the key types of a security domain's keys; TS 102 221 v18.4 Table 9.3 the key
references the Access Domain Data grants; TS 101 220 v19 Table D.1 the TARs of Remote File Management with their data
formats. This tool reads them from the library's pages into tools/data/ and holds the files to the pages again;
tests/test_ota.c, tests/test_sd.c and tests/test_rfm.c hold the card's own tables (core/include/urdos/ota.h, sd.h and
rfm.h) to the files through tests/ota_rows.inc, which the tool writes from them.

Usage:
  ota_tables.py write <library>     (the folder with ts_102225v19/, ts_131115v19/, ts_102226v19/, ts_102221v18.4/,
                                     ts_101220v19/ and GPC_CardSpecification_v2.4_PublicRelease/)
  ota_tables.py check <library>
  ota_tables.py inc                 (tests/ota_rows.inc from tools/data/)
  ota_tables.py check-inc
"""
from __future__ import annotations

import pathlib
import re
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[0]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "tools" / "data"
INC = ROOT / "tests" / "ota_rows.inc"
FILES = {
    "statuses": DATA / "ota_status_codes.tsv",
    "msl": DATA / "ota_msl_parameters.tsv",
    "access_domains": DATA / "rfm_access_domains.tsv",
    "key_types": DATA / "gp_key_types.tsv",
    "key_references": DATA / "uicc_key_references.tsv",
    "rfm_tars": DATA / "rfm_tars.tsv",
    "rfm_commands": DATA / "rfm_commands.tsv",
}
HEADERS = {
    "statuses": "# TS 102 225 v19 Table 5 with TS 31.115 v19 clause 7 for '0B' and '0C', read by tools/ota_tables.py: first code, last code, meaning, document.\n",
    "msl": "# TS 102 226 v19 clause 8.2.1.3.2.4.1, read by tools/ota_tables.py: first value, last value, name, support, length of its MSL Data.\n",
    "access_domains": "# TS 102 226 v19 clause 8.2.1.3.2.5.1, read by tools/ota_tables.py: first value, last value, name, support, length of its ADD.\n",
    "key_types": "# GP Card Specification v2.4 Table 11-16, read by tools/ota_tables.py: first value, last value, meaning.\n",
    "key_references": "# TS 102 221 v18.4 Table 9.3 (its key references; ALW and NEV are its two other rows), read by tools/ota_tables.py: first, last, name.\n",
    "rfm_tars": "# TS 101 220 v19 Annex D, Table D.1 (Remote File Management Applications), read by tools/ota_tables.py: first TAR, last TAR, application, data format.\n",
    "rfm_commands": "# TS 102 226 v19 Table 7.1, read by tools/ota_tables.py: command, support (M, O, C).\n",
}
TS102225 = "ts_102225v19"
TS31115 = "ts_131115v19"
TS102226 = "ts_102226v19"
GPCS = "GPC_CardSpecification_v2.4_PublicRelease"
TS102221 = "ts_102221v18.4"
TS101220 = "ts_101220v19"
CODE = r"'([0-9A-F]{2})'(?:\s+(?:to|–|-)\s+'([0-9A-F]{2})')?"


def page_text(pages: pathlib.Path, first: int, last: int) -> list[str]:
    out: list[str] = []
    for number in range(first, last + 1):
        for line in (pages / f"page-{number:03d}.md").read_text(encoding="utf-8").splitlines():
            if line.startswith(("# Page", "```")) or re.search(r"ETSI TS 1\d\d \d\d\d V\d", line) or line.strip() == "ETSI":
                continue
            out.append(line.rstrip())
    return out


def ascii_text(text: str) -> str:
    text = text.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')
    text = text.replace("–", "-").replace("—", "-").replace(" ", " ")
    if any(ord(c) > 126 for c in text):
        raise ValueError(f"a character outside ASCII in {text!r}")
    return " ".join(text.split())


def between(lines: list[str], start: str, stop: str) -> list[str]:
    a = next(i for i, line in enumerate(lines) if " ".join(line.split()).startswith(start))
    b = next(i for i, line in enumerate(lines) if i > a and " ".join(line.split()).startswith(stop))
    return lines[a + 1:b]


def coded(lines: list[str]) -> list[list[str]]:
    """Rows that start with a code or a range of codes; a line without one continues the row above."""
    rows: list[list[str]] = []
    for line in lines:
        m = re.match(r"^\s+" + CODE + r"\s+(\S.*)$", line)
        if m:
            rows.append([m.group(1), m.group(2) or m.group(1), m.group(3).strip()])
        elif rows and line.strip() and line.startswith(" "):
            rows[-1][2] += " " + line.strip()
    return rows


def read_statuses(library: pathlib.Path) -> list[tuple[str, str, str, str]]:
    """Table 5 (TS 102 225 v19 page 18), its two rows for 3GPP with their meaning from TS 31.115 v19 clause 7 (page 17)."""
    table = coded(between(page_text(library / TS102225 / "pages", 18, 19), "Table 5: Response status codes",
                          "6 Implementation for CAT_TP"))
    clause = {first: text for first, _, text in coded(between(page_text(library / TS31115 / "pages", 17, 17),
                                                               "7 Specific Response Status Codes", "8 Implementation for HTTP"))}
    rows = []
    for first, last, text in table:
        if text.startswith("Reserved for 3GPP"):
            rows.append((first, last, ascii_text(clause[first]), "TS 31.115 v19 clause 7"))
        else:
            rows.append((first, last, ascii_text(text), "TS 102 225 v19 Table 5"))
    return rows


def read_msl(library: pathlib.Path) -> list[tuple[str, str, str, str, str]]:
    """Clause 8.2.1.3.2.4.1 (TS 102 226 v19 page 28): value, name, support, length of the MSL Data."""
    rows = []
    for first, last, text in coded(between(page_text(library / TS102226 / "pages", 28, 28), "8.2.1.3.2.4.1 MSL Parameter",
                                           "8.2.1.3.2.4.2 Minimum SPI1")):
        m = re.match(r"^(.+?)\s{2,}(RFU|Optional|Mandatory)\s+(\S+)$", text)
        if m is None:
            raise ValueError(f"an MSL Parameter row that does not read: {text!r}")
        rows.append((first, last, ascii_text(m.group(1)), m.group(2), m.group(3)))
    return rows


def read_access_domains(library: pathlib.Path) -> list[tuple[str, str, str, str, str]]:
    """Clause 8.2.1.3.2.5.1 (TS 102 226 v19 page 29): value, name, support, length of the Access Domain Data."""
    rows = []
    for first, last, text in coded(between(page_text(library / TS102226 / "pages", 29, 29), "8.2.1.3.2.5.1 Access Domain Parameter",
                                           "The access rights granted")):
        m = re.match(r"^(.+?)\s{2,}(RFU|Optional|Mandatory|-)\s+(\S+)$", text)
        if m is None:
            raise ValueError(f"an Access Domain Parameter row that does not read: {text!r}")
        rows.append((first, last, ascii_text(m.group(1)), m.group(2), m.group(3)))
    return rows


def read_key_types(library: pathlib.Path) -> list[tuple[str, str, str]]:
    """Table 11-16 (GP Card Specification v2.4 pages 165 and 166), each page up to its copyright notice."""
    pages = library / GPCS / "pages"
    lines = between(page_text(pages, 165, 165), "Table 11-16: Key Type Coding", "Copyright")
    lines += between(page_text(pages, 166, 166), "Value Meaning", "Copyright")
    rows = []
    for first, last, text in coded([line for line in lines if line.strip() != "Value                Meaning"]):
        rows.append((first, last, ascii_text(text)))
    return rows


def read_key_references(library: pathlib.Path) -> list[tuple[str, str, str]]:
    """Table 9.3 (TS 102 221 v18.4 page 76): every row with a key reference, a range for an RFU one; ALW and NEV are counted."""
    lines = between(page_text(library / TS102221 / "pages", 76, 76), "Table 9.3: PIN mapping into key references", "NOTE:")
    row = re.compile(r"^\s+'(?:A4|XX)'\s+'06'\s+'83'\s+'01'\s+'([0-9A-F]{2})(?:-([0-9A-F]{2}))?'\s+'95'\s+'01'\s+'08'\s+(.+?)(?:\s{2,}\d)?\s*$")
    rows, edges = [], 0
    for line in lines:
        m = row.match(line)
        if m:
            rows.append((m.group(1), m.group(2) or m.group(1), ascii_text(m.group(3))))
        elif re.match(r"^\s+'(90|97)'\s+'00'", line):
            edges += 1
    if edges != 2 or len(rows) != 31:
        raise ValueError(f"Table 9.3 read as {len(rows)} key references and {edges} of ALW and NEV, not 31 and 2")
    return rows


def read_rfm_tars(library: pathlib.Path) -> list[tuple[str, str, str, str]]:
    """The Remote File Management rows of TS 101 220 v19 Table D.1 (Annex D, page 27): each range with its application and format."""
    lines = between(page_text(library / TS101220 / "pages", 27, 27), "Remote File Management Applications", "Payment Applications")
    token = re.compile(r"'?(B0 [0-9A-F]{2} [0-9A-F]{2})'?")
    rows: list[tuple[str, str, str, str]] = []
    application = data_format = ""
    for line in lines:
        name = re.match(r"^  (\S.*?)\s{2,}'", line)
        if name:
            application = ascii_text(name.group(1).replace(" (see note 2)", ""))
            data_format = "RFU" if application == "RFU" else ("compact" if "compact data format" in line else "expanded or automatic")
        tars = token.findall(line)
        if " to " in line and len(tars) == 2:
            rows.append((tars[0].replace(" ", ""), tars[1].replace(" ", ""), application, data_format))
        elif len(tars) == 1 and re.search(r"'B0 [0-9A-F]{2} [0-9A-F]{2}' and\b", line):
            rows.append((tars[0].replace(" ", ""), tars[0].replace(" ", ""), application, data_format))
    if len(rows) != 9:
        raise ValueError(f"the RFM TAR rows read as {len(rows)} ranges, not 9")
    return rows


def read_rfm_commands(library: pathlib.Path) -> list[tuple[str, str]]:
    """Table 7.1 (TS 102 226 v19 page 20): each command of Remote File Management and its support."""
    lines = between(page_text(library / TS102226 / "pages", 20, 20), "Table 7.1: Remote File Management commands",
                    "The SELECT command shall not include")
    rows = []
    for line in lines:
        m = re.match(r"^\s+([A-Z][A-Z ]+?)(?: \(see below\))?\s{2,}([MOC])\s*$", line)
        if m:
            rows.append((m.group(1), m.group(2)))
    if len(rows) != 19:
        raise ValueError(f"Table 7.1 read as {len(rows)} rows, not 19")
    return rows


def read_all(library: pathlib.Path) -> dict[str, list[tuple]]:
    return {"statuses": read_statuses(library), "msl": read_msl(library), "access_domains": read_access_domains(library),
            "key_types": read_key_types(library), "key_references": read_key_references(library),
            "rfm_tars": read_rfm_tars(library), "rfm_commands": read_rfm_commands(library)}


def tsv(rows: list[tuple]) -> str:
    return "".join("\t".join(str(cell) for cell in row) + "\n" for row in rows)


def counts(tables: dict[str, list[tuple]]) -> str:
    return ", ".join(f"{name} {len(rows)}" for name, rows in tables.items())


def write(library: pathlib.Path) -> int:
    tables = read_all(library)
    DATA.mkdir(parents=True, exist_ok=True)
    for name, rows in tables.items():
        FILES[name].write_text(HEADERS[name] + tsv(rows), encoding="utf-8")
    print(f"written: {counts(tables)}")
    return 0


def check(library: pathlib.Path) -> int:
    tables = read_all(library)
    bad = 0
    for name, rows in tables.items():
        if HEADERS[name] + tsv(rows) != FILES[name].read_text(encoding="utf-8"):
            print(f"{FILES[name].name}: differs from the pages")
            bad += 1
    if bad:
        return 1
    print(f"the secured packet and RFM tables are the library's: {counts(tables)}")
    return 0


def read_file(name: str) -> list[list[str]]:
    return [line.split("\t") for line in FILES[name].read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]


def c_string(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def inc_text() -> str:
    """The second transcription of the tables, as C rows for tests/test_ota.c."""
    out = [C_HEADER + "/* Written by tools/ota_tables.py inc from its files in tools/data/; do not edit. */\n"]
    out.append("#define OTA_STATUS_ROWS(X) \\\n")
    for first, last, text, document in read_file("statuses"):
        out.append(f"    X(0x{first}u, 0x{last}u, {c_string(text)}, {c_string(document)}) \\\n")
    out.append("\n#define OTA_MSL_PARAMETER_ROWS(X) \\\n")
    for first, last, name, support, length in read_file("msl"):
        out.append(f"    X(0x{first}u, 0x{last}u, {c_string(name)}, {c_string(support)}, {c_string(length)}) \\\n")
    out.append("\n#define OTA_ACCESS_DOMAIN_ROWS(X) \\\n")
    for first, last, name, support, length in read_file("access_domains"):
        out.append(f"    X(0x{first}u, 0x{last}u, {c_string(name)}, {c_string(support)}, {c_string(length)}) \\\n")
    out.append("\n#define OTA_KEY_TYPE_ROWS(X) \\\n")
    for first, last, meaning in read_file("key_types"):
        out.append(f"    X(0x{first}u, 0x{last}u, {c_string(meaning)}) \\\n")
    out.append("\n#define OTA_KEY_REFERENCE_ROWS(X) \\\n")
    for first, last, name in read_file("key_references"):
        out.append(f"    X(0x{first}u, 0x{last}u, {c_string(name)}) \\\n")
    out.append("\n#define OTA_RFM_COMMAND_ROWS(X) \\\n")
    for command, support in read_file("rfm_commands"):
        out.append(f"    X({c_string(command)}, {c_string(support)}) \\\n")
    out.append("\n#define OTA_RFM_TAR_ROWS(X) \\\n")
    for first, last, application, data_format in read_file("rfm_tars"):
        out.append(f"    X(0x{first}u, 0x{last}u, {c_string(application)}, {c_string(data_format)}) \\\n")
    out.append("\n")
    return "".join(out)


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] in ("write", "check"):
        library = pathlib.Path(sys.argv[2])
        return write(library) if sys.argv[1] == "write" else check(library)
    if len(sys.argv) == 2 and sys.argv[1] == "inc":
        INC.write_text(inc_text(), encoding="utf-8")
        print(f"written: {INC.relative_to(ROOT)}")
        return 0
    if len(sys.argv) == 2 and sys.argv[1] == "check-inc":
        if INC.read_text(encoding="utf-8") != inc_text():
            print(f"{INC.relative_to(ROOT)} is not what its files in tools/data/ give")
            return 1
        print(f"{INC.relative_to(ROOT)} is what its files in tools/data/ give")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
