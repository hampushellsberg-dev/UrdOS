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

"""UrdOS: the tables of the card application toolkit, read from the library.

TS 102 223 v18.3 gives the toolkit's codes in its clauses 8 and 9: the type of command
(clause 9.4), the general result (clause 8.12.0), the events (clause 8.25) and the device
identities (clause 8.7); its clause 10 gives the devices each command and envelope goes between, its
clause 6.8.0 the data objects a TERMINAL RESPONSE can carry, and its clause 8.6 the Command Qualifier of
each command (read for the ten the card issues). For BIP it gives the additional information of a BIP
error (clause 8.12.11), the bearer types (clause 8.52, with TS 31.111 v19.4 clause 8.52.0 for the values it
reserves for 3GPP), the coding of a Channel status (clause 8.56), the types of address (clause 8.58) and
the transport protocol types (clause 8.59); for a terminal problem the additional information of the general result
'20' (clause 8.12.2). TS 101 220 v19 Table 7.23 gives the tags of the COMPREHENSION-TLV data
objects. This tool reads each of them from the library's pages into tools/data/ and holds the
files to the pages again; tests/test_cat_tables.c holds the card's own tables to the files
through tests/cat_rows.inc, which the tool writes from them.

The TERMINAL PROFILE of clause 5.2 has rows that wrap over two or three lines and fields of
several bits, whose positions the library's text does not keep. Its rows come from YggdraSIM's
transcription (yggdrasim_common/terminal_profile.py, a module of the standard library only,
which its own tests hold to the same clauses), and this tool holds that transcription to the
pages by a census: every byte the pages define has a row there, and the words of every row are on
the page of its byte.

Usage:
  cat_tables.py write <library>     (the folder with ts_102223v18.3/ and ts_101220v19/)
  cat_tables.py check <library>
  cat_tables.py inc                 (tests/cat_rows.inc from tools/data/)
  cat_tables.py check-inc
"""
from __future__ import annotations

import os
import pathlib
import re
import runpy
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[0]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "tools" / "data"
INC = ROOT / "tests" / "cat_rows.inc"
FILES = {
    "commands": DATA / "cat_command_types.tsv",
    "results": DATA / "cat_general_results.tsv",
    "events": DATA / "cat_events.tsv",
    "devices": DATA / "cat_device_identities.tsv",
    "tags": DATA / "cat_ctlv_tags.tsv",
    "profile": DATA / "cat_terminal_profile.tsv",
    "combinations": DATA / "cat_device_combinations.tsv",
    "responses": DATA / "cat_response_objects.tsv",
    "qualifiers": DATA / "cat_qualifiers.tsv",
    "bip_errors": DATA / "cat_bip_errors.tsv",
    "terminal_problems": DATA / "cat_terminal_problems.tsv",
    "bearers": DATA / "cat_bearer_types.tsv",
    "channel_status": DATA / "cat_channel_status.tsv",
    "addresses": DATA / "cat_address_types.tsv",
    "transports": DATA / "cat_transport_types.tsv",
}
TS102223 = "ts_102223v18.3"
TS101220 = "ts_101220v19"
TS31111 = "ts_131111v19.4"
# YggdraSIM's transcription of the TERMINAL PROFILE, a module that imports nothing outside the standard library.
PROFILE_MODULE = pathlib.Path(
    os.environ.get("URDOS_TERMINAL_PROFILE_MODULE")
    or (os.environ.get("YGGDRASIM_CHECKOUT") or "/nonexistent/YGGDRASIM_CHECKOUT") + "/yggdrasim_common/terminal_profile.py"
)
HEX = r"'([0-9A-F]{2})'"
# Words the pages of clause 5.2 run together, each read as the words it is: byte 32 bit 2 is printed
# "Support of PROVIDE LOCALINFORMATION, H(e)NB IP address" (page 33), where bit 3 has "LOCAL INFORMATION".
PROFILE_PAGE_MISPRINTS = {"LOCALINFORMATION": "LOCAL INFORMATION"}


def lines_of(pages: pathlib.Path, number: int) -> list[str]:
    return (pages / f"page-{number:03d}.md").read_text(encoding="utf-8").splitlines()


def page_text(pages: pathlib.Path, first: int, last: int) -> list[str]:
    out: list[str] = []
    for number in range(first, last + 1):
        for line in lines_of(pages, number):
            if line.startswith(("# Page", "```")) or re.match(r"^Release \d+\s+\d+\s+ETSI", line) or line.strip() == "ETSI":
                continue
            out.append(line.rstrip())
    return out


def ascii_text(text: str) -> str:
    text = text.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    text = text.replace("\u2013", "-").replace("\u2014", "-").replace("\u2264", "<=").replace("\u00a0", " ")
    if any(ord(c) > 126 for c in text):
        raise ValueError(f"a character outside ASCII in {text!r}")
    return " ".join(text.split())


def read_command_types(library: pathlib.Path) -> list[tuple[str, str, str, str]]:
    """Clause 9.4 (pages 207 and 208): value, name, used for Type of Command, used for Next Action Indicator."""
    lines = page_text(library / TS102223 / "pages", 207, 208)
    start = next(i for i, line in enumerate(lines) if line.startswith("9.4 "))
    end = next(i for i, line in enumerate(lines) if re.match(r"^10\s+Allowed type", line))
    rows: list[list[str]] = []
    for line in lines[start:end]:
        m = re.match(r"^\s+('[0-9A-F]{2}'(?: to '[0-9A-F]{2}')?)\s*(.*)$", line)
        if m:
            value = m.group(1).replace("'", "").replace(" to ", "-")
            rest = m.group(2)
            cells = re.split(r"\s{2,}", rest.strip()) if rest.strip() else []
            name = ""
            marks: list[str] = []
            for cell in cells:
                if cell in ("X", "-", "not available", "not applicable"):
                    marks.append(cell)
                elif not marks:
                    name = (name + " " + cell).strip()
                else:
                    raise ValueError(f"clause 9.4: a cell {cell!r} after the marks in {line!r}")
            rows.append([value, name, *marks])
            continue
        if rows and line.strip() and not line.strip().startswith(("Value", "Indicator coding", "Command coding")) and "Used for" not in line:
            # A name that wraps, as "Reserved for 3GPP (GEOGRAPHICAL" / "LOCATION REQUEST)".
            if re.match(r"^\s{15,}\S", line) and not re.search(r"\s{2,}X\b", line):
                rows[-1][1] = (rows[-1][1] + " " + line.strip()).strip()
    out: list[tuple[str, str, str, str]] = []
    for row in rows:
        value, name, *marks = row
        if value == "00":
            # The first row of the table has no name and a dash in both columns.
            marks = marks or ["-", "-"]
        if name == "Void" and not marks:
            # A void value has neither column marked.
            marks = ["", ""]
        if len(marks) == 1:
            marks = [marks[0], "-"]
        if len(marks) != 2:
            raise ValueError(f"clause 9.4: row {value} has the marks {marks}")
        out.append((value, ascii_text(name), marks[0], marks[1]))
    return out


def read_results(library: pathlib.Path) -> list[tuple[str, str]]:
    """Clause 8.12.0 (pages 158 to 160): the general result values."""
    lines = page_text(library / TS102223 / "pages", 158, 160)
    start = next(i for i, line in enumerate(lines) if line.startswith("8.12.0"))
    end = next(i for i, line in enumerate(lines) if line.startswith("8.12.1"))
    rows: list[list[str]] = []
    for line in lines[start:end]:
        m = re.match(r"^\s+-\s+'([0-9A-F]{2})' = (.*)$", line)
        if m:
            rows.append([m.group(1), m.group(2).strip()])
            continue
        if rows and rows[-1][1] and not re.search(r"[;.]$", rows[-1][1]) and line.strip():
            rows[-1][1] += " " + line.strip()
    return [(value, ascii_text(text).rstrip(";.")) for value, text in rows]


def read_events(library: pathlib.Path) -> list[tuple[str, str]]:
    """Clause 8.25 (pages 168 and 169): the values of the event list."""
    lines = page_text(library / TS102223 / "pages", 168, 169)
    start = next(i for i, line in enumerate(lines) if line.startswith("8.25 "))
    end = next(i for i, line in enumerate(lines) if line.startswith("8.26 "))
    rows = []
    for line in lines[start:end]:
        # The library keeps the bullet of each value as a private-use character.
        m = re.match(r"^\s+(?:\uf0a7\s+)?'([0-9A-F]{2})' = (.*?)[;.]?$", line)
        if m:
            rows.append((m.group(1), ascii_text(m.group(2))))
    return rows


def read_device_identities(library: pathlib.Path) -> list[tuple[str, str, str]]:
    """Clause 8.7 (page 156): first and last value of each entry and its name."""
    lines = page_text(library / TS102223 / "pages", 156, 156)
    start = next(i for i, line in enumerate(lines) if line.startswith("8.7 "))
    rows: list[list[str]] = []
    for line in lines[start:]:
        m = re.match(r"^\s+(?:\uf0a7\s+)?'([0-9A-F]{2})'(?: to '([0-9A-F]{2})')? = (.*)$", line)
        if m:
            rows.append([m.group(1), m.group(2) or m.group(1), m.group(3).strip()])
            continue
        if line.strip().lstrip("\uf0a7 ").startswith("All other values are reserved"):
            break
        if rows and line.strip() and not re.search(r";$", rows[-1][2]):
            rows[-1][2] += " " + line.strip()
    return [(first, last, ascii_text(text).rstrip(";.")) for first, last, text in rows]


def read_tags(library: pathlib.Path) -> list[tuple[str, str, str, str, str]]:
    """TS 101 220 v19 Table 7.23 (pages 19 to 22): first and last tag value, CR forms, names, reassign."""
    lines = page_text(library / TS101220 / "pages", 19, 22)
    start = next(i for i, line in enumerate(lines) if line.strip() == "Table 7.23")
    end = next(i for i, line in enumerate(lines) if line.startswith("NOTE:") and i > start)
    rows: list[list[str]] = []
    pending_name = ""
    for line in lines[start + 1:end]:
        if line.startswith(("COMPREHENSION-", "        TLV tag", " (CR and Tag value)")):
            continue
        m = re.match(rf"^{HEX} or {HEX}\s+(.*?)\s+1\s+{HEX}\s*(Yes|No|NR)?\s*$", line)
        m_only = re.match(rf"^{HEX} only\s+(.*?)\s+1\s+{HEX}\s*(Yes|No|NR)?\s*$", line)
        m_rfu = re.match(rf"^\s+(RFU .*?)\s+{HEX} to {HEX}\s*$", line)
        if m:
            low, high, name, value, reassign = m.groups()
            if int(high, 16) != int(low, 16) | 0x80 or value != low:
                raise ValueError(f"Table 7.23: {line!r}")
            rows.append([low, low, f"{low}|{high}", name.strip(), reassign or ""])
        elif m_only:
            low, name, value, reassign = m_only.groups()
            rows.append([low, low, low, name.strip(), reassign or ""])
        elif m_rfu:
            name, first, last = m_rfu.groups()
            pending_name = name.strip()
            rows.append([first, last, "", pending_name, ""])
        elif line.strip():
            text = line.strip()
            last = rows[-1]
            # Every name in the table ends with "tag" (or "tag)", "tag 1)"): a line after a name that
            # does not yet goes on it, and a line after a whole name is a second data object of the
            # same tag value ("Tone tag", then "eCAT client profile tag").
            names = last[3].split(" | ")
            if not re.search(r"\btag(?: \d+)?\)*$", names[-1]):
                names[-1] = names[-1] + " " + text
            else:
                names.append(text)
            last[3] = " | ".join(names)
    return [(a, b, c, ascii_text(d.replace(" | ", "\x00")).replace("\x00", " | "), e) for a, b, c, d, e in rows]


def read_combinations(library: pathlib.Path) -> list[tuple[str, str, str]]:
    """Clause 10 (pages 208 and 209): each command, envelope or event with its source and destination device."""
    lines = page_text(library / TS102223 / "pages", 208, 209)
    start = next(i for i, line in enumerate(lines) if re.match(r"^10\s+Allowed type", line))
    end = next(i for i, line in enumerate(lines) if line.startswith("   NOTE:") and i > start)
    devices = r"(UICC|Terminal|Network|Display|Keypad|Channel x|Card reader x|eCAT client x|Earpiece \(see note\)|Terminal or)"
    rows: list[list[str]] = []
    group = ""
    for line in lines[start + 2:end]:
        if not line.strip() or "Command description" in line or line.startswith("Only certain"):
            continue
        m = re.match(rf"^\s+(-\s+)?(.*?)\s{{2,}}{devices}\s{{2,}}{devices}\s*$", line)
        if m:
            name = m.group(2).strip()
            if m.group(1):
                name = f"{group} - {name}"
            rows.append([name, m.group(3), m.group(4)])
            continue
        m_cont = re.match(r"^\s{40,}(eCAT client x)\s*$", line)
        if m_cont and rows and rows[-1][1] == "Terminal or":
            rows[-1][1] = "Terminal or eCAT client x"
            continue
        if re.match(r"^\s+\S", line) and not re.search(r"\s{2,}", line.strip()):
            # A heading row whose entries follow with a dash: EVENT DOWNLOAD, GET READER STATUS.
            group = line.strip()
            continue
        raise ValueError(f"clause 10: a line that does not read: {line!r}")
    return [(ascii_text(a), b, c) for a, b, c in rows]


TS31111 = "ts_131111v19.4"
# Where the name of a data object in a document's clause 8 and its name in Table 7.23 differ in more
# than case, " tag" and "Reserved for 3GPP (...)": the clause's title, and the name in Table 7.23.
RESPONSE_OBJECT_ALIASES = {
    "Device identities": "Device identity tag",
    "Other Address": "Other address (data destination address) tag",
    "Other address": "Other address (data destination address) tag",
    "E-UTRAN/Satellite E-UTRAN Primary Timing Advance": "Reserved for 3GPP (E-UTRAN/Satellite E-UTRAN Timing Advance tag)",
    "E-UTRAN/ Satellite E-UTRAN Inter-frequency Network": "Reserved for 3GPP (E-UTRAN/Satellite E-UTRAN Inter-frequency Network Measurement Results tag)",
    "Card reader status": "Card reader status tag",
    "DNS Server Address": "DNS server address tag",
    "Frames Information": "Frames Information tag",
    "Supported radio access technologies": "Supported Radio Access Technologies tag",
    "NG-RAN/Satellite NG-RAN Primary Timing Advance": "Reserved for 3GPP (NG-RAN/Satellite NG-RAN Primary Timing Advance Information tag)",
    "Slices information (served)": "Reserved for 3GPP (Slice information tag)",
}


# Data objects whose clause gives no tag of Table 7.23: their coding is that of 3GPP2 C.S0035-B, which
# is not in the library (TS 102 223 v18.3 clauses 8.69 and 8.81).
RESPONSE_OBJECTS_WITHOUT_TAG = {"ESN", "MEID"}


def clause_titles(pages: pathlib.Path, first: int, last: int) -> dict[str, str]:
    """The titles of the clauses 8.x of a document, by number."""
    titles: dict[str, str] = {}
    for line in page_text(pages, first, last):
        m = re.match(r"^(8\.\d+)\s+(\S.*?)\s*$", line)
        if m and not re.search(r"\.{5,}", line):
            titles.setdefault(m.group(1), " ".join(m.group(2).split()))
    return titles


def response_clauses(pages: pathlib.Path, first: int, last: int, marker: str) -> list[str]:
    """The clauses the table of a TERMINAL RESPONSE cites (clause 6.8.0 of either document), in order."""
    lines = page_text(pages, first, last)
    start = next(i for i, line in enumerate(lines) if line.startswith(marker))
    end = next(i for i, line in enumerate(lines) if i > start and re.match(r"^6\.8\.1\s", line))
    clauses: list[str] = []
    for line in lines[start + 1:end]:
        # The tables of an encapsulated command (eCAT) follow: the card takes them (core/src/ecat.c).
        for clause in re.findall(r"\b(8\.\d+)\b", line):
            if clause not in clauses:
                clauses.append(clause)
    return clauses


def tag_by_name(tags: list[tuple[str, str, str, str, str]], title: str) -> str:
    def norm(text: str) -> str:
        text = text.lower()
        text = re.sub(r"^reserved for 3gpp(?:/3gpp2)? \((.*)\)$", r"\1", text)
        text = re.sub(r"\s+tag$", "", text)
        return " ".join(text.replace("-", " ").split())

    wanted = RESPONSE_OBJECT_ALIASES.get(title, title)
    found = [first for first, _last, forms, names, _r in tags if forms
             for name in names.split(" | ") if norm(name) == norm(wanted)]
    if len(found) != 1:
        raise ValueError(f"the data object {title!r} has {len(found)} tags in Table 7.23")
    return found[0]


def read_response_objects(library: pathlib.Path) -> list[tuple[str, str, str, str]]:
    """The data objects a TERMINAL RESPONSE can carry: TS 102 223 v18.3 and TS 31.111 v19.4, clause 6.8.0.

    Each row: document, clause, title, tag of TS 101 220 v19 Table 7.23 (bits 1 to 7).
    """
    tags = read_tags(library)
    rows: list[tuple[str, str, str, str]] = []
    for document, pages, (first, last), titles_pages in (
        ("TS 102 223 v18.3", library / TS102223 / "pages", (101, 103), (148, 206)),
        ("TS 31.111 v19.4", library / TS31111 / "pages", (55, 57), (89, 160)),
    ):
        titles = clause_titles(pages, *titles_pages)
        for clause in response_clauses(pages, first, last, "6.8.0"):
            title = titles.get(clause)
            if title is None:
                raise ValueError(f"{document} clause {clause}: no title found")
            tag = "-" if title in RESPONSE_OBJECTS_WITHOUT_TAG else tag_by_name(tags, title)
            rows.append((document, clause, ascii_text(title), tag))
    return rows


# The Command Qualifier codings of clause 8.6 for the ten commands the card issues (SGP.32 v1.3 Annex A.2
# Table 30): the heading of each in the clause, as the page prints it.
QUALIFIER_HEADINGS = (
    ("REFRESH", "REFRESH:"),
    ("SET UP EVENT LIST", "SET UP EVENT LIST: this byte is RFU."),
    ("SEND SHORT MESSAGE", "SEND SHORT MESSAGE:"),
    ("PROVIDE LOCAL INFORMATION", "PROVIDE LOCAL INFORMATION:"),
    ("TIMER MANAGEMENT", "TIMER MANAGEMENT:"),
    ("OPEN CHANNEL", "OPEN CHANNEL for CS, packet data service, local and Default (network) bearer:"),
    ("CLOSE CHANNEL", "CLOSE CHANNEL for packet data service:"),
    ("RECEIVE DATA", "RECEIVE DATA: this byte is RFU."),
    ("SEND DATA", "SEND DATA:"),
    ("GET CHANNEL STATUS", "GET CHANNEL STATUS: this byte is RFU."),
)


def read_qualifiers(library: pathlib.Path) -> list[tuple[str, str, str, str]]:
    """Clause 8.6 (pages 150 to 156): command, field ('value' or the bits), coding, meaning."""
    lines = [line.replace("\uf0a7", " ") for line in page_text(library / TS102223 / "pages", 150, 156)]
    heading = re.compile(r"^\s+-\s+([A-Z][A-Z ()\-]+?)(?:\s+for\s+[^:]+|\s*\(if class[^)]*\))?:(.*)$")
    rows: list[tuple[str, str, str, str]] = []
    for command, printed in QUALIFIER_HEADINGS:
        found = [i for i, line in enumerate(lines) if line.strip() == "-     " + printed or line.strip().replace("  ", " ") == "- " + printed
                 or re.sub(r"\s+", " ", line.strip()) == "- " + printed]
        if len(found) != 1:
            raise ValueError(f"clause 8.6: the heading of {command} is {len(found)} times on the pages")
        start = found[0]
        if printed.endswith("this byte is RFU."):
            rows.append((command, "all", "-", "RFU"))
            continue
        block: list[str] = []
        for line in lines[start + 1:]:
            if heading.match(line) or re.match(r"^8\.7\s", line):
                break
            if line.strip():
                block.append(line.strip())
        field = ""
        pending: list[list[str]] = []
        for text in block:
            m_value = re.match(r"^'([0-9A-F]{2})'(?: to '([0-9A-F]{2})')? = (.*?)[;.]?$", text)
            m_bits = re.match(r"^bits? (\d)(?: to (\d))?:\s*(.*)$", text)
            m_code = re.match(r"^([01]{1,2}) = (.*?)[;.]?$", text)
            if m_value:
                value = m_value.group(1) + ("-" + m_value.group(2) if m_value.group(2) else "")
                pending.append([command, "value", value, m_value.group(3)])
            elif m_bits:
                field = m_bits.group(1) + ("-" + m_bits.group(2) if m_bits.group(2) else "")
                rest = m_bits.group(3)
                m_inline = re.match(r"^([01]{1,2}) = (.*?)[;.]?$", rest)
                if m_inline:
                    pending.append([command, "bits " + field, m_inline.group(1), m_inline.group(2)])
                elif re.match(r"^(=\s*)?(0\s+)?RFU\.?$", rest.strip()):
                    pending.append([command, "bits " + field, "-", "RFU"])
                else:
                    raise ValueError(f"clause 8.6, {command}: a bit field that does not read: {text!r}")
            elif m_code and field:
                pending.append([command, "bits " + field, m_code.group(1), m_code.group(2)])
            elif pending:
                pending[-1][3] = (pending[-1][3] + " " + text).rstrip(";.")
            else:
                raise ValueError(f"clause 8.6, {command}: a line that does not read: {text!r}")
        rows.extend((a, b, c, ascii_text(d).rstrip(";.")) for a, b, c, d in pending)
    return rows


def read_profile() -> list[tuple[int, int, int, str, str]]:
    """The TERMINAL PROFILE rows of YggdraSIM's transcription: byte, lowest bit, width, kind, name."""
    if not PROFILE_MODULE.is_file():
        raise FileNotFoundError(f"the transcription of the TERMINAL PROFILE is not at {PROFILE_MODULE}")
    module = runpy.run_path(str(PROFILE_MODULE), run_name="terminal_profile_transcription")
    rows = []
    for facility in module["FACILITIES"]:
        rows.append((facility.byte, facility.bit, facility.width, facility.kind, ascii_text(facility.name)))
    return rows


def census_profile(library: pathlib.Path, rows: list[tuple[int, int, int, str, str]]) -> list[str]:
    """Each byte of clause 5.2 has its eight bits covered once, and the words of each row are on its byte's text."""
    problems: list[str] = []
    lines = page_text(library / TS102223 / "pages", 27, 35)
    ordinals = ["First", "Second", "Third", "Fourth", "Fifth", "Sixth", "Seventh", "Eighth", "Ninth", "Tenth",
                "Eleventh", "Twelfth", "Thirteenth", "Fourteenth", "Fifteenth", "Sixteenth", "Seventeenth",
                "Eighteenth", "Nineteenth", "Twentieth"]
    tens = {"Twenty": 20, "Thirty": 30}
    units = {"first": 1, "second": 2, "third": 3, "fourth": 4, "fifth": 5, "sixth": 6, "seventh": 7,
             "eighth": 8, "ninth": 9}

    def byte_number(line: str) -> int | None:
        m = re.match(r"^(\w+)(?:[- ](\w+))? byte\b", line)
        if not m:
            return None
        first, second = m.group(1), m.group(2)
        if second is None:
            if first in ordinals:
                return ordinals.index(first) + 1
            if first == "Thirtieth":
                return 30
            return None
        if first in tens and second in units:
            return tens[first] + units[second]
        return None

    text_of: dict[int, str] = {}
    current = None
    for line in lines:
        number = byte_number(line.strip())
        if number is not None and line.startswith(line.strip()[:1]) and not line.startswith(" "):
            current = number
            text_of[current] = ""
            continue
        if line.startswith("Subsequent bytes"):
            current = None
        if current is not None:
            text = line.strip()
            for printed, meant in PROFILE_PAGE_MISPRINTS.items():
                text = text.replace(printed, meant)
            text_of[current] += " " + text
    if sorted(text_of) != list(range(1, 40)):
        problems.append(f"clause 5.2: the bytes read are {sorted(text_of)}")
    for byte in range(1, 40):
        covered = 0
        for row_byte, bit, width, _kind, _name in rows:
            if row_byte != byte:
                continue
            mask = ((1 << width) - 1) << (bit - 1)
            if covered & mask:
                problems.append(f"byte {byte}: bit {bit} covered twice")
            covered |= mask
        if covered != 0xFF:
            problems.append(f"byte {byte}: bits {covered:08b} covered, not all eight")
    def words(text: str) -> list[str]:
        return [w.lower() for w in re.findall(r"[A-Za-z0-9]+", text)]

    def significant(name: str) -> list[str]:
        return [w for w in words(name) if len(w) > 3 and w not in ("bit", "facility")]

    for byte, bit, width, kind, name in rows:
        page = words(text_of.get(byte, ""))
        missing = [w for w in significant(name) if w not in page]
        if missing and kind not in ("rfu",):
            problems.append(f"byte {byte} bit {bit}: {missing} of {name!r} not on the page")
    # The page lists a byte's bits from b1 up: the words of each row follow those of the row below it.
    for byte in range(1, 40):
        page = words(text_of.get(byte, ""))
        at = 0
        for row_byte, bit, _width, kind, name in sorted(r for r in rows if r[0] == byte):
            if kind == "rfu":
                continue
            want = significant(name)
            cursor = at
            for word in want:
                try:
                    cursor = page.index(word, cursor) + 1
                except ValueError:
                    problems.append(f"byte {byte} bit {bit}: {name!r} is not after the row below it on the page")
                    break
            else:
                at = cursor if want else at
    return problems


def coded_rows(lines: list[str], start: str, stop: str, assign: str = "=") -> list[tuple[str, str]]:
    """The rows "'XX' = meaning" between a line that starts with start and one that starts with stop, a row
    that wraps taken with its next lines (until one that ends in ';' or '.', or the next row)."""
    def words(line: str) -> str:
        return " ".join(line.split())

    a = next(i for i, line in enumerate(lines) if words(line).startswith(start.strip()))
    b = next(i for i, line in enumerate(lines) if i > a and words(line).startswith(stop))
    pattern = r"^\s+(?:[-\u2022\uf0a7]\s+)?'([0-9A-F]{2})'\s*" + re.escape(assign) + r"\s*(.*)$"
    rows: list[list[str]] = []
    for line in lines[a:b]:
        m = re.match(pattern, line)
        if m:
            rows.append([m.group(1), m.group(2).strip()])
            continue
        if rows and line.strip() and not re.search(r"[;.]$", rows[-1][1]) and not re.match(r"^\s+(?:[-\u2022\uf0a7]\s+)", line):
            rows[-1][1] += " " + line.strip()
    return [(value, ascii_text(text.replace("\u00ae", "")).rstrip(";.")) for value, text in rows]


def read_bip_errors(library: pathlib.Path) -> list[tuple[str, str]]:
    """Clause 8.12.11 (page 162): the additional information of the general result '3A'."""
    lines = page_text(library / TS102223 / "pages", 162, 163)
    return coded_rows(lines, "8.12.11 ", "For the general result \"Bearer Independent Protocol temporary error\"")


def read_terminal_problems(library: pathlib.Path) -> list[tuple[str, str]]:
    """Clause 8.12.2 (page 160): the additional information of the general result '20'."""
    lines = page_text(library / TS102223 / "pages", 160, 160)
    return coded_rows(lines, "8.12.2 ", "All other values shall be interpreted")


def read_bearers(library: pathlib.Path) -> list[tuple[str, str, str]]:
    """Clause 8.52 (page 178) with TS 31.111 v19.4 clause 8.52.0 (page 112), which names the values TS 102 223
    reserves for 3GPP: value, the meaning in TS 102 223, the meaning in TS 31.111 ('-' for none)."""
    ours = coded_rows(page_text(library / TS102223 / "pages", 178, 179), "8.52 ", "- All other values are reserved")
    lines = page_text(library / TS31111 / "pages", 112, 112)
    a = next(i for i, line in enumerate(lines) if "Bearer Type coding" in line)
    b = next(i for i, line in enumerate(lines) if i > a and "Bearer parameters coding" in line)
    named: dict[str, str] = {}
    last = ""
    for line in lines[a + 1:b]:
        m = re.match(r"^\s+'([0-9A-F]{2})'(?: and '([0-9A-F]{2})')? = (.*)$", line)
        if m:
            for value in (m.group(1), m.group(2)):
                if value:
                    named[value] = m.group(3).strip()
            last = m.group(1)
        elif last and line.strip():
            named[last] += " " + line.strip()
    return [(value, text, ascii_text(named[value]).rstrip(";.") if value in named else "-") for value, text in ours]


def read_channel_status(library: pathlib.Path) -> list[tuple[str, str, str]]:
    """Clause 8.56 (pages 179 and 180): the coding of byte 3 in each kind of channel ('byte 3', the kind, the
    bits and their meaning) and the values of byte 4 ('byte 4', the value, its meaning)."""
    lines = page_text(library / TS102223 / "pages", 179, 180)
    a = next(i for i, line in enumerate(lines) if line.startswith("8.56 "))
    b = next(i for i, line in enumerate(lines) if line.startswith("8.57 "))
    rows: list[list[str]] = []
    kind = ""
    for line in lines[a:b]:
        text = line.strip().lstrip("\uf0a7").strip()
        m = re.match(r"^For (.*):$", text)
        if m:
            kind = m.group(1)
            continue
        m = re.match(r"^bit (\d+(?: to \d+|, \d+)?):\s+(.*)$", text)
        if m:
            rows.append(["byte 3", kind or "all", m.group(1), m.group(2)])
            continue
        m = re.match(r"^'([0-9A-F]{2})' = (.*)$", text)
        if m:
            rows.append(["byte 4", "-", m.group(1), m.group(2)])
            continue
        m = re.match(r"^(\d\d|\d) = (.*)$", text)
        if (m or text.startswith("Channel identifier 0 means")) and rows and rows[-1][0] == "byte 3":
            rows[-1][3] += " " + text
    out = []
    for where, kind, bits, meaning in rows:
        out.append((where, ascii_text(kind), bits, ascii_text(meaning).rstrip(";.")))
    return out


def read_addresses(library: pathlib.Path) -> list[tuple[str, str]]:
    """Clause 8.58 (page 181): the types of address; 'others' are reserved."""
    return coded_rows(page_text(library / TS102223 / "pages", 181, 181), "8.58 ", "- 'others' = reserved")


def read_transports(library: pathlib.Path) -> list[tuple[str, str]]:
    """Clause 8.59 (page 181): the transport protocol types; all other values are reserved."""
    return coded_rows(page_text(library / TS102223 / "pages", 181, 182), "8.59 ", "- all other values are reserved", ":")


def read_all(library: pathlib.Path) -> dict[str, list[tuple]]:
    return {
        "commands": read_command_types(library),
        "results": read_results(library),
        "events": read_events(library),
        "devices": read_device_identities(library),
        "tags": read_tags(library),
        "combinations": read_combinations(library),
        "responses": read_response_objects(library),
        "qualifiers": read_qualifiers(library),
        "bip_errors": read_bip_errors(library),
        "terminal_problems": read_terminal_problems(library),
        "bearers": read_bearers(library),
        "channel_status": read_channel_status(library),
        "addresses": read_addresses(library),
        "transports": read_transports(library),
    }


def tsv(rows: list[tuple]) -> str:
    return "".join("\t".join(str(cell) for cell in row) + "\n" for row in rows)


HEADERS = {
    "commands": "# TS 102 223 v18.3 clause 9.4, read by tools/cat_tables.py: value, name, used for Type of Command coding, used for Next Action Indicator coding.\n",
    "results": "# TS 102 223 v18.3 clause 8.12.0, read by tools/cat_tables.py: general result, meaning.\n",
    "events": "# TS 102 223 v18.3 clause 8.25, read by tools/cat_tables.py: event, name.\n",
    "devices": "# TS 102 223 v18.3 clause 8.7, read by tools/cat_tables.py: first value, last value, device.\n",
    "tags": "# TS 101 220 v19 Table 7.23, read by tools/cat_tables.py: first and last tag value (bits 1 to 7), the tag bytes with and without CR, data objects, reassign.\n",
    "combinations": "# TS 102 223 v18.3 clause 10, read by tools/cat_tables.py: command, envelope or event, source device, destination device.\n",
    "responses": "# TS 102 223 v18.3 and TS 31.111 v19.4 clause 6.8.0 with TS 101 220 v19 Table 7.23, read by tools/cat_tables.py: document, clause, data object a TERMINAL RESPONSE can carry, its tag ('-': no tag in the library).\n",
    "qualifiers": "# TS 102 223 v18.3 clause 8.6, read by tools/cat_tables.py: the Command Qualifier of each command the card issues (SGP.32 v1.3 Annex A.2 Table 30): command, field ('value', the bits, or 'all'), coding, meaning.\n",
    "bip_errors": "# TS 102 223 v18.3 clause 8.12.11, read by tools/cat_tables.py: the additional information of the general result '3A' (any other value the UICC reads as '00'), its meaning.\n",
    "terminal_problems": "# TS 102 223 v18.3 clause 8.12.2, read by tools/cat_tables.py: the additional information of the general result '20' (any other value the UICC reads as '00'), its meaning.\n",
    "bearers": "# TS 102 223 v18.3 clause 8.52 with TS 31.111 v19.4 clause 8.52.0, read by tools/cat_tables.py: bearer type, its meaning in TS 102 223, in TS 31.111 ('-': none).\n",
    "channel_status": "# TS 102 223 v18.3 clause 8.56, read by tools/cat_tables.py: byte 3 (the kind of channel, its bits, their meaning) and byte 4 (its value, the meaning).\n",
    "addresses": "# TS 102 223 v18.3 clause 8.58, read by tools/cat_tables.py: type of address ('others' are reserved), its meaning.\n",
    "transports": "# TS 102 223 v18.3 clause 8.59, read by tools/cat_tables.py: transport protocol type (all other values are reserved), its meaning.\n",
    "profile": "# TS 102 223 v18.3 clause 5.2, from YggdraSIM's transcription and held to the pages of that clause by tools/cat_tables.py: byte, lowest bit, width, kind, facility (a bit the clause reserves for 3GPP is named by its parenthesis).\n",
}


def counts(tables: dict[str, list[tuple]]) -> str:
    return ", ".join(f"{name} {len(rows)}" for name, rows in tables.items())


def write(library: pathlib.Path) -> int:
    tables = read_all(library)
    tables["profile"] = read_profile()
    problems = census_profile(library, tables["profile"])
    if problems:
        print("\n".join(problems))
        return 1
    DATA.mkdir(parents=True, exist_ok=True)
    for name, rows in tables.items():
        FILES[name].write_text(HEADERS[name] + tsv(rows), encoding="utf-8")
    print(f"written: {counts(tables)}")
    return 0


def read_file(name: str) -> list[list[str]]:
    rows = []
    for line in FILES[name].read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line:
            continue
        rows.append(line.split("\t"))
    return rows


def check(library: pathlib.Path) -> int:
    tables = read_all(library)
    bad = 0
    for name, rows in tables.items():
        if tsv(rows) != FILES[name].read_text(encoding="utf-8").split("\n", 1)[1]:
            print(f"{FILES[name].name}: differs from the pages")
            bad += 1
    profile = [(int(a), int(b), int(c), d, e) for a, b, c, d, e in read_file("profile")]
    problems = census_profile(library, profile)
    if problems:
        print("\n".join(problems))
        bad += 1
    if PROFILE_MODULE.is_file() and [tuple(map(str, row)) for row in read_profile()] != [tuple(map(str, row)) for row in profile]:
        print(f"{FILES['profile'].name}: differs from the transcription at {PROFILE_MODULE}")
        bad += 1
    if bad:
        return 1
    tables["profile"] = profile
    print(f"the toolkit tables are the library's: {counts(tables)}")
    return 0


def c_string(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def inc_text() -> str:
    """The second transcription of the tables, as C rows for tests/test_cat_tables.c."""
    out = [C_HEADER + "/* Written by tools/cat_tables.py inc from tools/data/cat_*.tsv; do not edit. */\n"]
    out.append("#define CAT_COMMAND_ROWS(X) \\\n")
    for value, name, used, nai in read_file("commands"):
        first, _, last = value.partition("-")
        out.append(f"    X(0x{first}u, 0x{(last or first)}u, {c_string(name)}, {c_string(used)}, {c_string(nai)}) \\\n")
    out.append("\n#define CAT_RESULT_ROWS(X) \\\n")
    for value, text in read_file("results"):
        out.append(f"    X(0x{value}u, {c_string(text)}) \\\n")
    out.append("\n#define CAT_EVENT_ROWS(X) \\\n")
    for value, text in read_file("events"):
        out.append(f"    X(0x{value}u, {c_string(text)}) \\\n")
    out.append("\n#define CAT_DEVICE_ROWS(X) \\\n")
    for first, last, text in read_file("devices"):
        out.append(f"    X(0x{first}u, 0x{last}u, {c_string(text)}) \\\n")
    out.append("\n#define CAT_TAG_ROWS(X) \\\n")
    for first, last, forms, names, reassign in read_file("tags"):
        cr_only = 1 if forms == first else 0
        out.append(f"    X(0x{first}u, 0x{last}u, {cr_only}, {c_string(names)}, {c_string(reassign)}) \\\n")
    out.append("\n#define CAT_COMBINATION_ROWS(X) \\\n")
    for name, source, destination in read_file("combinations"):
        out.append(f"    X({c_string(name)}, {c_string(source)}, {c_string(destination)}) \\\n")
    out.append("\n#define CAT_RESPONSE_OBJECT_ROWS(X) \\\n")
    for document, clause, title, tag in read_file("responses"):
        value = "0x00u" if tag == "-" else f"0x{tag}u"
        out.append(f"    X({c_string(document)}, {c_string(clause)}, {c_string(title)}, {value}) \\\n")
    out.append("\n#define CAT_QUALIFIER_ROWS(X) \\\n")
    for command, field, coding, meaning in read_file("qualifiers"):
        out.append(f"    X({c_string(command)}, {c_string(field)}, {c_string(coding)}, {c_string(meaning)}) \\\n")
    out.append("\n#define CAT_BIP_ERROR_ROWS(X) \\\n")
    for value, text in read_file("bip_errors"):
        out.append(f"    X(0x{value}u, {c_string(text)}) \\\n")
    out.append("\n#define CAT_TERMINAL_PROBLEM_ROWS(X) \\\n")
    for value, text in read_file("terminal_problems"):
        out.append(f"    X(0x{value}u, {c_string(text)}) \\\n")
    out.append("\n#define CAT_BEARER_ROWS(X) \\\n")
    for value, text, gpp in read_file("bearers"):
        out.append(f"    X(0x{value}u, {c_string(text)}, {c_string(gpp)}) \\\n")
    out.append("\n#define CAT_CHANNEL_STATUS_ROWS(X) \\\n")
    for where, kind, bits, meaning in read_file("channel_status"):
        out.append(f"    X({c_string(where)}, {c_string(kind)}, {c_string(bits)}, {c_string(meaning)}) \\\n")
    out.append("\n#define CAT_ADDRESS_ROWS(X) \\\n")
    for value, text in read_file("addresses"):
        out.append(f"    X(0x{value}u, {c_string(text)}) \\\n")
    out.append("\n#define CAT_TRANSPORT_ROWS(X) \\\n")
    for value, text in read_file("transports"):
        out.append(f"    X(0x{value}u, {c_string(text)}) \\\n")
    out.append("\n#define CAT_PROFILE_ROWS(X) \\\n")
    for byte, bit, width, kind, name in read_file("profile"):
        out.append(f"    X({byte}u, {bit}u, {width}u, {c_string(kind)}, {c_string(name)}) \\\n")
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
            print(f"{INC.relative_to(ROOT)} is not what tools/data/cat_*.tsv give")
            return 1
        print(f"{INC.relative_to(ROOT)} is what tools/data/cat_*.tsv give")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
