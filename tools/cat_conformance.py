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

"""UrdOS: the toolkit conformance specifications read into tables (design/coverage.tsv row A111).

ETSI TS 102 384 v17.0.0 and 3GPP TS 31.124 v18.7.0 test the toolkit of a terminal: each test case of their clause 27.22
gives expected sequences, in which a UICC (the simulator of the test system) issues proactive commands with the codings
the document prints and the terminal answers with its TERMINAL RESPONSEs and ENVELOPEs, also printed. This card is that
UICC. The tool reads, from the library's pages:

  options        Table A.1, the terminal's options: item, option, status, mnemonic
  conditions     the conditions of the applicability table (TS 102 384 Table B.1c; TS 31.124 the list after Table B.1)
  applicability  Table B.1 (TS 102 384: B.1a and B.1b), one row per sequence it lists: item, clause, description, release,
                 sequence, and the statuses of its release columns and terminal profile column as printed
  cases          every test case of clause 27.22 (a heading with its "Definition and applicability"), its title
  sequences      every expected sequence of a case, each step: direction, the kind of message, the coding it names
  codings        every coding of a case (PROACTIVE COMMAND, TERMINAL RESPONSE, ENVELOPE with its number), as hex

into tools/data/<doc>_*.tsv, and tests/data/<doc>_sequences.inc, the sequences the card's toolkit runtime can play the
UICC side of (tests/test_conf_cat.c runs them). The applicability table and the sequences are two readings of the same
cases: check fails on a sequence of the one that the other lacks, unless the difference is named in that document's
DIFFERENCES with what the pages say.

Usage:
  cat_conformance.py write <doc> <pages>     doc: ts102384 or ts31124
  cat_conformance.py check <doc> <pages>     the tables in the tree against what the pages give
  cat_conformance.py self-test               the refusals of a coding the card cannot issue, on plants
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "tools" / "data"
INC = ROOT / "tests" / "data"

DOCS = {
    "ts102384": {
        "title": "ETSI TS 102 384 V17.0.0",
        # The applicability table in its parts, each from its caption to the next; the conditions after it.
        "applicability": [(r"^\s*Table B\.1a", r"^\s*Table B\.1b"), (r"^\s*Table B\.1b", r"^\s*Table B\.1c")],
        "conditions": (r"^\s*Table B\.1c", r"^\s*3\.8\s"),
        "noise": re.compile(r"^(# Page \d+|```.*|\s*Release 17\s+\d+\s+ETSI TS 102 384 V17\.0\.0.*|\s*ETSI\s*)$"),
        "terminal": ("Terminal",),
    },
    "ts31124": {
        "title": "3GPP TS 31.124 V18.7.0",
        # One table with the columns test, sequence, description, from Rel., up to Rel., applicability, terminal profile,
        # network dependency, support, additional parameter; read by applicability_31124.
        "applicability": [(r"^\s*Table B\.1: Applicability of tests", r"^\s*C\d{3}\s+(IF|Void|VOID|If)")],
        "conditions": (r"^\s*Table B\.1: Applicability of tests", r"^\s*(3\.5|3\.6|4)\s+\S"),
        "noise": re.compile(r"^(# Page \d+|```.*|\s*3GPP TS 31\.124 version 18\.7\.0 Release 18\s+\d+\s+ETSI TS 131 124 V18\.7\.0.*|\s*ETSI\s*)$"),
        "terminal": ("ME",),
    },
}
ACTORS = ("UICC", "Terminal", "ME", "USER", "User", "user", "SS", "NETWORK", "Network", "SIM2", "CLF", "USS", "E-USS/NB-SS",
          "E-USS", "NB-SS", "UTRAN", "GERAN", "E-UTRAN", "NG-SS", "NG-USS", "NR", "Server", "SERVER", "TCP", "UDP")
HEADING = re.compile(r"^\s*(27\.22(?:\.\d+[a-z]?)+)\s+(\S.*?)\s*$")
SEQUENCE = re.compile(r"^\s*Expected\s+Sequence\s+(\d+\.\d+[A-Z]?)\s*(\(.*)?$")
# The name of a coding: "PROACTIVE COMMAND: DISPLAY TEXT 1.1.1", "PROACTIVE UICC COMMAND: RUN AT COMMAND 1.1.1",
# "ENVELOPE 2.1.1: MENU SELECTION", "TERMINAL RESPONSE: PLAY TONE 1.1.1... 1.1.8, 1.1.15" (one coding for several),
# "PROACTIVE COMMAND: DISPLAY TEXT 1.2.1: same as 1.1.1".
CODING_NAME = re.compile(r"^\s{0,14}(PROACTIVE (?:UICC )?COMMAND|TERMINAL RESPONSE|ENVELOPE)\b\s*\d?\s*:?\s*(?!PENDING|SESSION)(.*\d+\.\d+\.\d+.*)$")
# Octets as printed; "xx" (or "XX") is a value the document leaves to the terminal ("Second: '10' +- 1 s").
HEX_LINE = re.compile(r"^\s*(?:BER-TLV:)?\s*((?:(?:[0-9A-F]{2}|xx|XX)\s+)*(?:[0-9A-F]{2}|xx|XX))\s*$")
STEP = re.compile(r"^\s{0,14}(\d{1,3}[a-z]?)\s+(\S.*)$")
REFERENCE = re.compile(r"\b(\d+\.\d+\.\d+[A-Z]?)\b")


# The tables are ASCII: the other characters of the pages, written as ASCII; any other is written as <U+XXXX>.
ASCII = {"\u2192": "->", "\u2190": "<-", "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u00a0": " ",
         "\u2013": "-", "\u2014": "-", "\u2026": "...", "\u2264": "<=", "\u2265": ">=", "\u00b0": " deg", "\u00d7": "x",
         "\u2022": "-", "\u00b4": "'", "\uf0b7": "-", "\u2011": "-", "\u2010": "-", "\u00b5": "u", "\u2212": "-", "\uf0e0": "->",
         "\uf0df": "<-"}


def ascii_of(text: str) -> str:
    for character, written in ASCII.items():
        text = text.replace(character, written)
    return "".join(c if ord(c) < 128 else f"<U+{ord(c):04X}>" for c in text)


def body(doc: str, pages: pathlib.Path) -> list[str]:
    """The document's lines from clause 1 on, without the running header and footer."""
    noise = DOCS[doc]["noise"]
    out: list[str] = []
    started = False
    for page in sorted(pages.glob("page-*.md")):
        for raw in page.read_text(encoding="utf-8").splitlines():
            # A note's mark after the octets of a coding ("02   Note 1", TS 31.124 page 796) is not one of them.
            line = re.sub(r"(\b[0-9A-F]{2})\s+Note\s*\d+\s*$", r"\1", ascii_of(raw).rstrip())
            if not started and re.match(r"^1\s+Scope\s*$", line):
                started = True
            if started and not noise.match(line):
                out.append(line)
    return out


def cases_of(lines: list[str]) -> list[tuple[int, str, str]]:
    """The test cases: a heading of clause 27.22 with a sub-heading "<it>.1 Definition and applicability"."""
    heads = [(i, m.group(1), m.group(2)) for i, line in enumerate(lines) if "....." not in line and (m := HEADING.match(line))]
    numbers = {n for _, n, _ in heads}
    defined = {n.rsplit(".", 1)[0] for _, n, t in heads if t.startswith("Definition and applicability") and n.endswith(".1")}
    out = []
    last = {number: i for i, number, _ in heads}
    for i, number, title in heads:
        # A heading printed twice (TS 31.124's table of contents has lines without dot leaders): the text's is the last.
        if number in defined and number + ".1" in numbers and last[number] == i:
            out.append((i, number, title))
    return out


def hex_after(lines: list[str], at: int, stop: int) -> tuple[str, int] | None:
    """The hex of the first "BER-TLV:" block after `at` and before `stop`, with the line after it; a note's mark after the
    octets ("02   Note 1", TS 31.124 page 796) is not part of them."""
    for i in range(at, stop):
        if "BER-TLV:" in lines[i]:
            m = HEX_LINE.match(lines[i].replace("BER-TLV:", " "))
            if not m:
                return None
            octets = m.group(1).split()
            j = i + 1
            while j < stop:
                if not lines[j].strip():
                    # A blank line inside the block: the hex goes on when the next text line is hex again.
                    k = j
                    while k < stop and not lines[k].strip():
                        k += 1
                    if k < stop and HEX_LINE.match(lines[k]) and "BER-TLV" not in lines[k] and not CODING_NAME.match(lines[k]):
                        j = k
                        continue
                    break
                m = HEX_LINE.match(lines[j])
                if not m or "BER-TLV" in lines[j]:
                    break
                octets += m.group(1).split()
                j += 1
            return " ".join(octets), j
    return None


def numbers_in(text: str) -> list[str]:
    """The coding numbers a name gives: each one, and "a... b" or "a to b" as the numbers between (the last part counts)."""
    out: list[str] = []
    for m in re.finditer(r"(\d+\.\d+\.)(\d+)([A-Z]?)(?:\s*(?:\.\.\.|to|-)\s*\1(\d+)\3)?", text):
        last = int(m.group(4)) if m.group(4) else int(m.group(2))
        out += [f"{m.group(1)}{k}{m.group(3)}" for k in range(int(m.group(2)), last + 1)]
    return out


def codings_of(lines: list[str], start: int, end: int) -> tuple[dict[tuple[str, str], str], list[str]]:
    """Every coding of a case: (kind, number) to hex; and the names read twice with different hex."""
    found: dict[tuple[str, str], str] = {}
    problems = []
    names = [(i, m) for i in range(start, end) if (m := CODING_NAME.match(lines[i])) and not STEP.match(lines[i])]
    aliases: list[tuple[str, list[str], str]] = []
    for n, (i, m) in enumerate(names):
        stop = names[n + 1][0] if n + 1 < len(names) else end
        kind = {"COMMAND": "command", "RESPONSE": "response", "ENVELOPE": "envelope"}[m.group(1).split()[-1]]
        rest = m.group(2)
        if "same as" in rest.lower():
            before, _, after = rest.lower().partition("same as")
            aliases.append((kind, numbers_in(before), (numbers_in(after) or ["-"])[0]))
            continue
        got = hex_after(lines, i + 1, stop)
        if got is None:
            continue
        for number in numbers_in(rest):
            key = (kind, number)
            if key in found and found[key] != got[0]:
                problems.append(f"{kind} {number} twice, with different codings")
                continue
            found[key] = got[0]
    for kind, numbers, target in aliases:
        for number in numbers:
            if (kind, target) in found:
                found.setdefault((kind, number), found[(kind, target)])
    return found, problems


def sequences_of(lines: list[str], start: int, end: int, terminal: tuple[str, ...]) -> list[dict]:
    """Each expected sequence of a case: its number, title and steps (number, from, to, kind, reference, text)."""
    heads = [(i, m) for i in range(start, end) if (m := SEQUENCE.match(lines[i]))]
    out = []
    for n, (i, m) in enumerate(heads):
        stop = heads[n + 1][0] if n + 1 < len(heads) else end
        title = (m.group(2) or "").strip()
        j = i + 1
        while title.count("(") > title.count(")") and j < min(stop, i + 4):
            title += " " + lines[j].strip()
            j += 1
        title = title[1:-1] if title.startswith("(") and title.endswith(")") else title.strip("()")
        header = next((k for k in range(i, min(stop, i + 8)) if re.match(r"^\s*Step\s+Direction", lines[k])), None)
        steps: list[dict] = []
        if header is None:
            out.append({"number": m.group(1), "title": title, "steps": steps, "header": False})
            continue
        comments = lines[header].find("Comments")
        k = header + 1
        while k < stop:
            line = lines[k]
            if CODING_NAME.match(line) or HEADING.match(line) or line.strip().startswith("Logically") \
                    or re.match(r"^\s*(PROACTIVE COMMAND|TERMINAL RESPONSE|ENVELOPE)\b", line) and not STEP.match(line):
                break
            s = STEP.match(line)
            if s:
                steps.append({"number": s.group(1), "lines": [line]})
            elif steps and line.strip():
                steps[-1]["lines"].append(line)
            k += 1
        for step in steps:
            step.update(read_step(step.pop("lines"), comments, terminal))
        out.append({"number": m.group(1), "title": title, "steps": steps, "header": True})
    return out


def cut(line: str, comments: int) -> str:
    """The line without its comments column: up to the gap of three spaces or more that ends nearest the header's
    "Comments" (within 14 columns before it and 6 after)."""
    if comments <= 0:
        return line
    gaps = [g for g in re.finditer(r" {3,}", line) if comments - 14 <= g.end() <= comments + 6 and g.end() < len(line)]
    if not gaps:
        return line
    best = min(gaps, key=lambda g: abs(g.end() - comments))
    return line[:best.start()]


def read_step(texts: list[str], comments: int, terminal: tuple[str, ...]) -> dict:
    """A step's direction, kind and the coding it names, from its lines (the message column before the comments)."""
    texts = [cut(t, comments) for t in texts]
    left = texts
    first = STEP.match(texts[0])
    # TS 31.124 glues the second party to the message on some pages ("UICCTERMINAL RESPONSE", "MEPROACTIVE COMMAND").
    rest = re.sub(r"\b(UICC|ME)(PROACTIVE|TERMINAL|FETCH|ENVELOPE)", r"\1 \2", first.group(2))
    texts = [texts[0]] + [re.sub(r"^(\s*)(UICC|ME)(PROACTIVE|TERMINAL|FETCH|ENVELOPE)", r"\1\2 \3", t) for t in texts[1:]]
    left = texts
    words = rest.replace("->", " -> ").split()
    actors = []
    while words and (words[0] in ACTORS or words[0] == "->") and len(actors) < 2:
        if words[0] != "->":
            actors.append(words[0])
        words.pop(0)
    joined = " ".join(" ".join(t.split()) for t in [" ".join(words)] + [t.strip() for t in left[1:]])
    if len(actors) < 2 and len(texts) > 1:
        # TS 31.124 breaks a direction over two lines ("UICC" above, "ME" below).
        more = texts[1].replace("->", " -> ").split()
        if more and more[0] in ACTORS:
            actors.append(more[0])
            joined = " ".join(more[1:]) + " " + " ".join(" ".join(t.split()) for t in left[2:])
    actors = [("terminal" if a in terminal else a.lower()) for a in actors] + ["?", "?"]
    source, target = actors[0], actors[1]
    text = " ".join(joined.split())
    upper = text.upper()
    if source == "terminal" and target == "?" and re.match(r"^(TERMINAL\s+RESPONSE|FETCH|(SEND\s+(THE\s+)?)?ENVELOPE)", upper):
        # TS 31.124 prints the UICC of "ME -> UICC" on a line of its own that the step's other lines do not show.
        target = "uicc"
    kind = "other"
    if "UICC" not in (source.upper(), target.upper()):
        kind = "outside"
    elif re.search(r"PROACTIVE\s+COMMAND\s+PENDING", upper):
        kind = "pending"
    elif re.search(r"SESSION\s+ENDED", upper):
        kind = "ended"
    elif upper.startswith("FETCH"):
        kind = "fetch"
    elif re.search(r"^(SEND\s+)?PROACTIVE\s+(UICC\s+)?COMMAND", upper):
        kind = "command"
    elif re.match(r"^TERMINAL\s+RESPONSE", upper):
        kind = "response"
    elif re.match(r"^TERMINAL\s+PROFILE", upper):
        kind = "profile"
    elif re.match(r"^(SEND\s+(THE\s+)?|AN\s+)?ENVELOPE", upper):
        kind = "envelope"
    elif source == "terminal" and re.match(r"^TERMINAL\s+POLLS\b", upper):
        # POLL INTERVAL and POLLING OFF: the terminal's STATUS at the interval; the card answers it.
        kind = "poll"
    elif source == "uicc" and re.match(r"^(SW1/SW2\s*|SW\s*[:=]?\s*)?'?9[0-9A-F]\s?([0-9A-F]{2}|XX)'?(\s|$)", upper):
        kind = "status"
    found = numbers_in(text)
    reference = re.match(r"(.+)", found[0]) if found else None
    return {"from": source, "to": target, "kind": kind, "reference": reference.group(1) if reference else "-", "text": text}


def options_of(lines: list[str]) -> list[str]:
    """Table A.1, the terminal's options: item, option (its lines joined), status, mnemonic."""
    start = next(i for i, line in enumerate(lines) if re.match(r"^\s*Table A\.1: Options\s*$", line))
    out: list[list[str]] = []
    for line in lines[start + 1:]:
        if re.match(r"^\s*(C\d{3}|3\.7|Table B\.1)", line):
            break
        m = re.match(r"^\s*(\d+)\s+(\S.*?)\s{2,}(M|O|C\d+|N/A)\s+(O_\S+)\s*$", line)
        void = re.match(r"^\s*(\d+)\s+Void\s*$", line)
        if m:
            out.append([m.group(1), m.group(2), m.group(3), m.group(4)])
        elif void:
            out.append([void.group(1), "Void", "-", "-"])
        elif out and line.strip() and not re.match(r"^\s*Item\s+Option", line):
            # A wrapped option, or a mnemonic printed over two lines ("O_Terminal_ServerMode_Confirm" / "_Param").
            parts = line.split()
            if parts[-1].startswith("_") and len(parts) >= 1:
                out[-1][3] += parts[-1]
                parts = parts[:-1]
            if parts:
                out[-1][1] += " " + " ".join(parts)
    return ["\t".join(row) for row in out]


def conditions_of(lines: list[str], first: str, last: str) -> list[str]:
    """The conditions after the applicability table: number (or range), its text as printed (lines joined)."""
    start = next(i for i, line in enumerate(lines) if re.match(first, line))
    out: list[list[str]] = []
    for line in lines[start + 1:]:
        if re.match(last, line):
            break
        m = re.match(r"^\s*(C\d{3}|O\.\d+)(?:\s+to)?\s+(\S.*?)\s*$", line)
        if m and not line.strip().startswith("C" + "001"):
            out.append([m.group(1), m.group(2)])
        elif out and line.strip() and re.match(r"^\s+(C\d{3})\s*$", line):
            out[-1][0] += " to " + line.split()[0]
        elif out and line.strip() and not re.search(r"Table B\.1c", line):
            out[-1][1] += " " + line.strip()
    return ["\t".join(row) for row in out]


def applicability_of(lines: list[str], first: str, last: str) -> list[str]:
    """Table B.1 (each part): item, clause, description, release, sequences, the status of each release column (by the
    column it is printed under, a cell's lines joined) and the terminal profile, as printed."""
    start = next(i for i, line in enumerate(lines) if re.match(first, line))
    end = next(i for i, line in enumerate(lines) if i > start and re.match(last, line))
    out: list[dict] = []
    columns: list[tuple[str, int]] = []
    item = clause = ""
    heading = False
    for line in lines[start:end]:
        if re.search(r"\bRel-\d+\s+Rel-\d+", line):
            columns = [(m.group(0), (m.start() + m.end()) // 2) for m in re.finditer(r"Rel-\d+|Terminal", line)]
            continue
        if not columns or re.match(r"^\s*(Item\s+Description|sequence\(s\)|Table B\.1)", line.strip()) or "sequence(s)" in line:
            continue
        m = re.match(r"^\s*(\d+)\s+(27\.22[\d.]*\d)\s*(.*)$", line) or re.match(r"^\s*(\d+)\s+\S.*?\s(27\.22[\d.]*\d)\s*$", line)
        if m:
            item, clause = m.group(1), m.group(2)
            heading = True
            continue
        release = re.search(r"\s(Rel-\d+|R99|Rel-99)\s", line + " ")
        first_status = min(c for _, c in columns) - 6
        if release and release.start() < first_status:
            heading = False
            row = {"item": item, "clause": clause, "description": line[:release.start()].strip(), "release": release.group(1),
                   "sequences": "", "cells": {name: "" for name, _ in columns}}
            tail = line[release.end():]
            offset = release.end()
            tokens = list(re.finditer(r"\S+", tail))
            statuses = [t for t in tokens if offset + t.start() >= first_status and STATUS.fullmatch(t.group(0))]
            releases = [name for name, _ in columns if name != "Terminal"]
            if len(statuses) == len(releases) and all(t.start() < u.start() for t, u in zip(statuses, statuses[1:])):
                # One status per release column, in order: the first line of a row is read by its order, the
                # columns' print positions drift from the header's.
                for name, t in zip(releases, statuses):
                    row["cells"][name] = t.group(0) + " "
                for t in tokens:
                    if offset + t.start() < first_status:
                        row["sequences"] += t.group(0) + " "
                    elif t not in statuses:
                        row["cells"]["Terminal"] += t.group(0) + " "
                out.append(row)
                continue
            for token in tokens:
                at = offset + (token.start() + token.end()) // 2
                if offset + token.start() < first_status:
                    row["sequences"] += token.group(0) + " "
                else:
                    name = min(columns, key=lambda c: abs(c[1] - at))[0]
                    row["cells"][name] += token.group(0) + " "
            out.append(row)
            continue
        if not out or not line.strip() or heading:
            continue
        for token in re.finditer(r"\S+", line):
            at = (token.start() + token.end()) // 2
            if token.start() < first_status - 30:
                out[-1]["description"] += " " + token.group(0)
            elif token.start() < first_status:
                out[-1]["sequences"] += token.group(0) + " "
            else:
                name = min(columns, key=lambda c: abs(c[1] - at))[0]
                out[-1]["cells"][name] += token.group(0) + " "
    rows = []
    for row in out:
        cells = " | ".join(f"{name} {' '.join(text.split()) or '-'}" for name, text in row["cells"].items())
        rows.append("\t".join((row["item"], row["clause"], " ".join(row["description"].split()), row["release"],
                               " ".join(row["sequences"].split()) or "-", cells)))
    return rows


STATUS = re.compile(r"M|O|N/A|X|C\d{3}|O\.\d+|-")


def applicability_31124(lines: list[str], first: str, last: str) -> list[str]:
    """TS 31.124 Table B.1: item (its row count), clause, description, release, sequence, the rest of the row as printed
    (applicability, terminal profile, network dependency, support), its lines joined."""
    start = next(i for i, line in enumerate(lines) if re.match(first, line))
    end = next(i for i, line in enumerate(lines) if i > start and re.match(last, line))
    out: list[list[str]] = []
    clause = ""
    for line in lines[start:end]:
        m = re.match(r"^\s{0,3}(27\.22[\d.]*\d)\s+(\S.*?)\s*$", line)
        if m:
            clause = m.group(1)
            continue
        r = re.match(r"^\s{4,16}(\d+\.\d+[A-Z]?|\d+)\s+(\S.*?)\s{2,}(R99|Rel-\d+)\s+(.*?)\s*$", line)
        if r and clause:
            out.append([str(len(out) + 1), clause, r.group(2), r.group(3), r.group(1), " ".join(r.group(4).split())])
        elif out and line.strip() and not re.search(r"Table B\.1|Applicability|sequence|Rel\.|note 2|Profile\s+Dependency", line):
            out[-1][5] += " " + " ".join(line.split())
    return ["\t".join(row) for row in out]


def listed(applicability: list[str]) -> set[tuple[str, str]]:
    """The (clause, sequence) pairs the applicability table names: "4.1, 4.2", "1.1 - 1.4" or "1.1 to 1.4"."""
    found = set()
    for row in applicability:
        clause, sequences = row.split("\t")[1], row.split("\t")[4]
        for m in re.finditer(r"(\d+)\.(\d+)([A-Z]?)(?:\s*(?:-|to)\s*\1\.(\d+)\3)?", sequences):
            last = int(m.group(4)) if m.group(4) else int(m.group(2))
            for k in range(int(m.group(2)), last + 1):
                found.add((clause, f"{m.group(1)}.{k}{m.group(3)}"))
    return found


def octets(text: str) -> bytes:
    """The octets of a coding, a value left to the terminal ("xx") sent as '00' (tests/conformance/NOTES.md)."""
    return bytes.fromhex(text.replace(" ", "").replace("xx", "00").replace("XX", "00"))


def issuable(command: bytes) -> str | None:
    """Why the card's proactive session cannot issue this coding as printed, or None: a 'D0' object of its exact length
    (one octet, or '81' and one), Command details '81 03' first, Device identities '82 02' from the UICC '81' second
    (core/src/proactive.c urdos_proactive_issue writes them so), at most 255 octets in all ('91 XX')."""
    if len(command) < 2 or command[0] != 0xD0:
        return "not a 'D0' object"
    at, length = (3, command[2]) if command[1] == 0x81 else (2, command[1])
    if command[1] > 0x81 or at + length != len(command):
        return f"its length {length} is not that of its {len(command) - at} octets"
    if len(command) > 255:
        return f"{len(command)} octets, more than '91 XX' announces"
    if command[at:at + 2] != b"\x81\x03" or command[at + 5:at + 8] != b"\x82\x02\x81":
        return "Command details and Device identities (from the UICC) are not its first two objects, with comprehension required"
    if command[1] == 0x81 and length < 0x80:
        return "a two-octet length below 128"
    return None


def program(sequence: dict, codings: dict[tuple[str, str], str], twice: set[tuple[str, str]]) -> tuple[list[dict], str | None]:
    """The operations that replay a sequence with the card as the UICC and the test as the terminal, or why it cannot:
    profile (the TERMINAL PROFILE of the initial conditions), arm (the test's application issues this command at its
    next turn), status (STATUS, for a command the UICC announces with no command of the terminal's in the sequence to
    answer), fetch (the command comes back as printed, its number the card's), response, envelope; each with the status
    the step after it gives: '91 XX' before a PROACTIVE COMMAND PENDING, '90 00' before PROACTIVE UICC SESSION ENDED."""
    ops: list[dict] = [{"op": "profile", "sw": 0x9000}]
    last = None
    pending = None
    for step in sequence["steps"]:
        kind, ref, where = step["kind"], step["reference"], f"step {step['number']}"
        if kind == "outside":
            continue
        if kind == "other":
            return [], f"{where}: \"{step['text'][:70]}\" is a step of the UICC's the replay does not play"
        if kind in ("command", "response", "envelope") or kind == "pending":
            want = "command" if kind in ("pending", "command") else kind
            if (want, ref) not in codings:
                return [], f"{where}: no coding of {want} {ref} in the case"
            if (want, ref) in twice and want == "command":
                return [], f"{where}: the case prints two codings of command {ref}"
        if kind == "pending":
            command = octets(codings[("command", ref)])
            why = issuable(command) if "x" not in codings[("command", ref)].lower() else "a value left open ('xx') in it"
            if why:
                return [], f"{where}: command {ref}: {why}"
            arm = {"op": "arm", "bytes": command, "ref": ref, "sw": 0}
            if last is not None:
                ops.insert(ops.index(last), arm)
                last["sw"] = 0x9100 | len(command)
            else:
                ops += [arm, {"op": "status", "sw": 0x9100 | len(command)}]
            last, pending = None, (ref, command)
        elif kind == "fetch":
            if pending is None:
                return [], f"{where}: a FETCH with no command pending"
            ops.append({"op": "fetch", "bytes": pending[1], "sw": 0x9000, "ref": pending[0]})
            fetched, pending = pending, None
        elif kind == "command":
            if ops[-1]["op"] != "fetch" or ops[-1]["ref"] != ref:
                return [], f"{where}: command {ref} is not the one fetched"
        elif kind in ("response", "envelope"):
            data = octets(codings[(kind, ref)])
            if kind == "response" and len(data) > 255 or kind == "envelope" and len(data) > 255:
                return [], f"{where}: {kind} {ref} of {len(data)} octets"
            # A response begins with its Command details, an envelope with its tag (TS 101 220 v19 Table 7.17): anything
            # else is not what the reader took it for.
            if kind == "response" and (len(data) < 5 or data[0] & 0x7F != 0x01) or kind == "envelope" and (len(data) < 2 or not 0xCF <= data[0] <= 0xE4):
                return [], f"{where}: what was read as {kind} {ref} ('{data[:4].hex(' ').upper()}') is not one"
            last = {"op": kind, "bytes": data, "sw": 0x9000, "ref": ref}
            ops.append(last)
        elif kind == "ended":
            if last is not None:
                last["sw"] = 0x9000
            last = None
        elif kind == "status":
            m = re.search(r"\b(9[0-9A-F])\s?([0-9A-F]{2})\b", step["text"].upper())
            if last is None or not m or m.group(1) == "91":
                continue
            last["sw"] = int(m.group(1) + m.group(2), 16)
            last = None
        elif kind == "poll":
            ops.append({"op": "status", "sw": 0x9000})
            last = None
        elif kind == "profile":
            last = {"op": "profile", "sw": 0x9000}
            ops.append(last)
    if pending is not None:
        return [], "a command left pending at the end"
    return ops, None


def general_of(response: bytes) -> int:
    """The general result of a TERMINAL RESPONSE ('83' or '03'), or -1."""
    at = 0
    while at + 2 <= len(response):
        tag, length = response[at], response[at + 1]
        if tag & 0x7F == 0x03 and length >= 1:
            return response[at + 2]
        at += 2 + length
    return -1


def tables(doc: str, pages: pathlib.Path) -> dict[str, list[str]]:
    """Every table this tool writes for the document, as lines."""
    lines = body(doc, pages)
    cases = cases_of(lines)
    out: dict[str, list[str]] = {"cases": [], "sequences": [], "codings": [], "inc": []}
    twice_all = 0
    # The codings of the earlier cases of the same command or event (27.22.4.8 for 27.22.4.8.5), which a case names too
    # ("ENVELOPE: MENU SELECTION 3.1.1" in SET UP MENU 27.22.4.8.5 is printed in 27.22.4.8.3).
    family: dict[str, dict[tuple[str, str], str]] = {}
    for n, (i, number, title) in enumerate(cases):
        end = cases[n + 1][0] if n + 1 < len(cases) else len(lines)
        own, problems = codings_of(lines, i, end)
        twice = {(p.split()[0], p.split()[1]) for p in problems}
        twice_all += len(twice)
        parent = ".".join(number.split(".")[:4])
        codings = {**family.get(parent, {}), **own}
        family[parent] = codings
        sequences = sequences_of(lines, i, end, DOCS[doc]["terminal"])
        out["cases"].append(f"{number}\t{title}\t{len(sequences)}\t{len(codings)}")
        for (kind, ref), hexes in sorted(own.items()):
            out["codings"].append(f"{number}\t{kind}\t{ref}\t{hexes}" + ("\ttwice" if (kind, ref) in twice else ""))
        for seq in sequences:
            ops, why = program(seq, codings, twice)
            steps = "; ".join(f"{st['number']} {st['from']}>{st['to']} {st['kind']} {st['reference']}" for st in seq["steps"])
            out["sequences"].append(f"{number}\t{seq['number']}\t{seq['title']}\t{why or 'played'}\t{steps or '-'}")
            if not why:
                out["inc"].append((number, seq["number"], ops))
    return out


def inc_text(doc: str, runs: list[tuple[str, str, list[dict]]]) -> str:
    """tests/data/<doc>_sequences.inc: the operations of every sequence the card plays, for tests/test_conf_cat.c."""
    head = [f"/* Generated by tools/cat_conformance.py from {DOCS[doc]['title']} clause 27.22 (not edited by hand): the expected",
            " * sequences the card plays the UICC side of, as operations of tests/test_conf_cat.c. */"]
    data, steps, seqs = [], [], []
    for number, seq, ops in runs:
        first = len(steps)
        for op in ops:
            name = "NULL"
            length = 0
            if "bytes" in op:
                name = f"{doc}_b{len(data)}"
                data.append(f"static const uint8_t {name}[] = {{ " + ", ".join(f"0x{b:02X}" for b in op["bytes"]) + " };")
                length = len(op["bytes"])
            general = general_of(op["bytes"]) if op["op"] == "response" else -1
            steps.append(f"    {{ CAT_OP_{op['op'].upper()}, 0x{op['sw']:04X}u, {name}, {length}u, {general} }},")
        seqs.append(f'    {{ "{number}", "{seq}", {first}u, {len(steps) - first}u }},')
    return "\n".join(head + data + [f"static const cat_op {doc}_ops[] = {{"] + steps + ["};",
                     f"static const cat_sequence {doc}_sequences[] = {{"] + seqs + ["};", ""])


def self_test() -> int:
    """issuable() and program() on codings of their own: what the card cannot issue is refused, '91 XX' is the length."""
    good = octets("D0 0D 81 03 01 21 80 82 02 81 02 8D 02 04 41")
    plants = {
        "another tag than 'D0'": octets("D1 0D 81 03 01 21 80 82 02 81 02 8D 02 04 41"),
        "a length that is not the octets'": octets("D0 0E 81 03 01 21 80 82 02 81 02 8D 02 04 41"),
        "Device identities first": octets("D0 0D 82 02 81 02 81 03 01 21 80 8D 02 04 41"),
        "Device identities from the terminal": octets("D0 0D 81 03 01 21 80 82 02 82 02 8D 02 04 41"),
        "257 octets": bytes([0xD0, 0x81, 0xFE]) + octets("81 03 01 21 80 82 02 81 02") + bytes([0x8D, 0x81, 0xF0]) + bytes(242),
    }
    failed = [what for what, command in plants.items() if issuable(command) is None]
    if issuable(good) is not None:
        failed.append("a command the card issues")
    sequence = {"steps": [{"number": "1", "kind": "pending", "reference": "1.1.1", "text": ""},
                          {"number": "2", "kind": "fetch", "reference": "-", "text": ""},
                          {"number": "3", "kind": "command", "reference": "1.1.1", "text": ""},
                          {"number": "4", "kind": "response", "reference": "1.1.1", "text": ""},
                          {"number": "5", "kind": "ended", "reference": "-", "text": ""}]}
    codings = {("command", "1.1.1"): "D0 0D 81 03 01 21 80 82 02 81 02 8D 02 04 41",
               ("response", "1.1.1"): "81 03 01 21 80 82 02 82 81 83 01 00"}
    ops, why = program(sequence, codings, set())
    if why or [o["op"] for o in ops] != ["profile", "arm", "status", "fetch", "response"] or ops[2]["sw"] != 0x910F or ops[4]["sw"] != 0x9000:
        failed.append("a sequence of one command")
    print(f"cat_conformance.py self-test: {len(plants) + 2 - len(failed)} of {len(plants) + 2} held"
          + ("" if not failed else "; wrong: " + ", ".join(failed)))
    return 1 if failed else 0


def main() -> int:
    if sys.argv[1:] == ["self-test"]:
        return self_test()
    if len(sys.argv) != 4 or sys.argv[1] not in ("write", "check", "dump") or sys.argv[2] not in DOCS:
        print(__doc__)
        return 2
    doc, pages = sys.argv[2], pathlib.Path(sys.argv[3])
    if sys.argv[1] in ("write", "check"):
        made = tables(doc, pages)
        files = {DATA / f"{doc}_cases.tsv": ["# " + DOCS[doc]["title"] + " clause 27.22, read by tools/cat_conformance.py: case, title, "
                                             "sequences, codings"] + made["cases"],
                 DATA / f"{doc}_sequences.tsv": ["# " + DOCS[doc]["title"] + " clause 27.22, read by tools/cat_conformance.py: case, "
                                                 "sequence, title, played or why not, steps (number from>to kind coding)"] + made["sequences"],
                 DATA / f"{doc}_codings.tsv": ["# " + DOCS[doc]["title"] + " clause 27.22, read by tools/cat_conformance.py: case, "
                                               "kind, number, hex (twice: the case prints another coding under the name)"] + made["codings"]}
        lines = body(doc, pages)
        options = options_of(lines)
        conditions = conditions_of(lines, *DOCS[doc]["conditions"])
        reader = applicability_31124 if doc == "ts31124" else applicability_of
        applicability = [row for first, last in DOCS[doc]["applicability"] for row in reader(lines, first, last)]
        files[DATA / f"{doc}_options.tsv"] = ["# " + DOCS[doc]["title"] + " Table A.1, read by tools/cat_conformance.py: item, option, "
                                              "status, mnemonic (the terminal's options)"] + options
        files[DATA / f"{doc}_conditions.tsv"] = ["# " + DOCS[doc]["title"] + " the conditions of the applicability table, read by "
                                                 "tools/cat_conformance.py: condition, its text as printed"] + conditions
        files[DATA / f"{doc}_applicability.tsv"] = ["# " + DOCS[doc]["title"] + " the applicability table, read by tools/cat_conformance.py: "
                                                    "item, clause, description, release, sequences, each column's status as printed"] + applicability
        # The second reading: the sequences the applicability table lists against those of the cases' text, by the table's
        # clause (a sequence number is the command's: 27.22.4.1's 1.1 is case 27.22.4.1.1's), an option letter (5.1A) as 5.1.
        listing = {(cl, re.sub("[A-Z]$", "", sq)) for cl, sq in listed(applicability)}
        tops = sorted({cl for cl, _ in listing}, key=len, reverse=True)
        bodied = set()
        for line in made["sequences"]:
            case, seq = line.split("\t")[:2]
            top = next((cl for cl in tops if case == cl or case.startswith(cl + ".")), case)
            bodied.add((top, re.sub("[A-Z]$", "", seq)))
        files[DATA / f"{doc}_differences.tsv"] = (["# " + DOCS[doc]["title"] + ": the sequences the applicability table and the cases' "
                                                   "text do not both have, as tools/cat_conformance.py reads them: clause, sequence, where it is"]
                                                  + [f"{cl}\t{sq}\tthe applicability table only" for cl, sq in sorted(listing - bodied)]
                                                  + [f"{cl}\t{sq}\tthe text only" for cl, sq in sorted(bodied - listing)])
        texts = {path: "\n".join(lines) + "\n" for path, lines in files.items()}
        texts[INC / f"{doc}_sequences.inc"] = inc_text(doc, made["inc"])
        bad = []
        for path, text in texts.items():
            if sys.argv[1] == "write":
                path.write_text(text, encoding="ascii")
            elif not path.exists() or path.read_text(encoding="ascii") != text:
                bad.append(str(path.relative_to(ROOT)))
        played = sum(1 for line in made["sequences"] if line.split("\t")[3] == "played")
        print(f"{DOCS[doc]['title']}: {len(options)} options, {len(conditions)} conditions, {len(applicability)} rows of the applicability "
              f"table naming {len(listing)} sequences; {len(made['cases'])} cases, {len(made['sequences'])} sequences in the text, "
              f"{len(listing ^ bodied)} not in both; {played} played by the card, {len(made['codings'])} codings"
              + ("" if not bad else "; not what the pages give: " + ", ".join(bad)))
        return 1 if bad else 0
    lines = body(doc, pages)
    cases = cases_of(lines)
    total = {"cases": 0, "sequences": 0, "steps": 0, "codings": 0}
    for n, (i, number, title) in enumerate(cases):
        end = cases[n + 1][0] if n + 1 < len(cases) else len(lines)
        codings, problems = codings_of(lines, i, end)
        sequences = sequences_of(lines, i, end, DOCS[doc]["terminal"])
        total["cases"] += 1
        total["sequences"] += len(sequences)
        total["steps"] += sum(len(s["steps"]) for s in sequences)
        total["codings"] += len(codings)
        if sys.argv[1] == "dump":
            print(number, title, len(sequences), len(codings), problems)
            for s in sequences:
                missing = [st["reference"] for st in s["steps"] if st["kind"] in ("command", "response", "envelope")
                           and (st["kind"], st["reference"]) not in codings]
                print("   ", s["number"], len(s["steps"]), "missing", missing)
    print(total)
    return 0


if __name__ == "__main__":
    sys.exit(main())
