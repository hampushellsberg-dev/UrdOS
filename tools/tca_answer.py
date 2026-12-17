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

"""UrdOS: the answer steps of the TCA v3.4 test cases, each read whole and held to the exchange of its command.

Forms read: "<command> [command] returns SW 'xx yy'"; "<command> command fails with SW error" and "GET IDENTITY command
returns an error SW." (any status word that is no normal ending of TS 102 221 v18.4 Table 10.7); "READ BINARY succeeds
(SW '90 00') with response data containing the content of <file> '<value>'"; "AUTHENTICATE command returns with: Data =
'<data>' SW = '<sw>'"; "AUTHENTICATE command fails with error SW '<sw>' -<name>" (the name held to the tables of
tools/tca_apdu.py), with "In this case, skip to step N"; "GET IDENTITY command returns with: <template>" (3GPP TS
31.102 v19.5 7.5.2.1: hex, "[name] n bytes" placeholders kept in ctx.store for the suci step, "(See Note)" leaving the
byte before it unchecked); "GET DATA command responds with Card Recognition Data / Security Domain Recognition Data
containing ... SCP80 with the protocol options '00'" (GlobalPlatform Card Specification v2.4 H.2 / H.3). "OR" between
two whole answers: either holds. A note the step carries or refers to ("See Note1") is read; the authCounterMax note
of 8.2.4.8 bounds the AUTHENTICATE at which the first '6F00' comes.

The expectation is the text's; the exchange is ctx.last, and only when it is the exchange of the step's own command.
"""
from __future__ import annotations

import pathlib
import re
import sys
from dataclasses import dataclass, field

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import tca_apdu as A  # noqa: E402
from tca_steps import Unread  # noqa: E402

COMMANDS = r"VERIFY PIN|CHANGE PIN|DISABLE PIN|ENABLE PIN|UNBLOCK PIN|READ BINARY|UPDATE BINARY"


@dataclass
class Answer:
    kind: str                       # "sw", "error", "content", "data", "fail", "identity", "recognition"
    command: str                    # the command the answer names (a key of tca_apdu.INS)
    sw: str = ""                    # '9000', '63C1', '6Fxx'
    data: bytes = b""
    name: str = ""                  # the remark after a status word, or the file a content is of
    skip: int | None = None
    template: A.Template | None = None
    what: str = ""                  # "Card Recognition Data" or "Security Domain Recognition Data"
    scp: int = 0
    option: int = 0
    refs: list[str] = field(default_factory=list)   # notes referred to: "Note1", "Note"


FORMS = (
    ("sw", re.compile(rf"(?P<cmd>{COMMANDS})(?: command)? returns SW '(?P<sw>[0-9A-F]{{2}} ?[0-9A-F]{{2}})'\.?")),
    ("error", re.compile(r"(?P<cmd>CHANGE PIN|DISABLE PIN) command fails with SW error\.?")),
    ("error", re.compile(r"(?P<cmd>GET IDENTITY) command returns an error SW\.")),
    ("content", re.compile(r"(?P<cmd>READ BINARY) succeeds \(SW '90 00'\) with response data containing the content of "
                           r"(?P<name>[A-Za-z0-9][A-Za-z0-9 ]*?) '(?P<value>[0-9A-F ]+)'")),
    ("data", re.compile(r"(?P<cmd>AUTHENTICATE) command returns with: Data = '(?P<value>[0-9A-F ]+)'\.? "
                        r"SW = '(?P<sw>[0-9A-F]{4})'\.?")),
    ("fail", re.compile(r"(?P<cmd>AUTHENTICATE) command fails with error SW '(?P<sw>[0-9A-F]{4}|[0-9A-F]{2}xx)'"
                        r"(?: -(?P<name>[A-Za-z][A-Za-z ,]*?))?\.?(?: In this case, skip to step (?P<skip>\d+)\.)?")),
    ("identity", re.compile(r"(?P<cmd>GET IDENTITY) command returns with: (?P<value>.+)")),
    ("recognition", re.compile(
        r"(?P<cmd>GET DATA) command responds with (?P<what>Card Recognition Data|Security Domain Recognition Data) "
        r"containing: - Secure Channel Protocol & Options supported by the ISD indicating support of "
        r"o SCP(?P<scp>80) with the protocol options '(?P<opt>[0-9A-F]{2})'")),
)
REF = re.compile(r"\s*\(?See (Note\d*)\)?\s*$")


def read_one(text: str) -> Answer:
    refs = []
    m = REF.search(text)
    # "(See Note)" inside a GET IDENTITY template frees a byte; only one at the very end is a reference.
    if m and not text.startswith("GET IDENTITY command returns with:"):
        refs.append(m.group(1))
        text = text[:m.start()]
    text = text.strip()
    for kind, pattern in FORMS:
        m = pattern.fullmatch(text)
        if m is None:
            continue
        g = m.groupdict()
        a = Answer(kind, g["cmd"], refs=refs)
        if g.get("sw"):
            a.sw = g["sw"].replace(" ", "")
        if kind == "content":
            a.data, a.name = A.hexval(g["value"]), g["name"]
        elif kind == "data":
            a.data = A.hexval(g["value"])
        elif kind == "fail":
            a.name = g.get("name") or ""
            if a.name and not A.remark_holds(a.sw, a.name):
                raise A.NoForm(f"'{a.sw}' -{a.name}: no table names it so")
            a.skip = int(g["skip"]) if g.get("skip") else None
        elif kind == "identity":
            a.template = A.read_template(g["value"])
            a.sw = A.sw_text(a.template.sw)
            if a.template.unchecked:
                a.refs.append("Note")
        elif kind == "recognition":
            a.what, a.scp, a.option = g["what"], int(g["scp"], 16), int(g["opt"], 16)
        return a
    raise A.NoForm(f"no form reads: {text[:120]}")


def parse(text: str) -> tuple[list[Answer], list[A.Note]]:
    """Every answer the step allows, and the notes its own text carries."""
    body, notes = A.split_notes(A.mended(text))
    alternatives = [part.strip() for part in re.split(r"\s+OR\s+", body)]
    return [read_one(part) for part in alternatives], notes


def claims(text: str) -> bool:
    try:
        parse(text)
    except A.NoForm:
        return False
    return True


def recognition_holds(a: Answer, data: bytes) -> list[str]:
    """GP Card Specification v2.4 Table H-1 / H-2 (Card Recognition Data) and H-3 / H-4 (Security Domain Recognition
    Data): '66' holding '73', whose first object is the OID {globalPlatform 1}; a '64' holding the OID of the SCP and
    its option, as one OID per '64' (format 1) or several in one (format 2). The note of 8.2.6.12: neither the order
    of the SCPs nor further SCPs are looked at."""
    outer = tlvs(data)
    if len(outer) != 1 or outer[0][0] != 0x66:
        return [f"not one '66' object: {data.hex().upper()}"]
    inner = tlvs(outer[0][1])
    if len(inner) != 1 or inner[0][0] != 0x73:
        return [f"'66' does not hold one '73': {outer[0][1].hex().upper()}"]
    objects = tlvs(inner[0][1])
    if not objects or objects[0] != (0x06, A.GP_CRD_OID):
        return [f"'73' does not start with the OID {{globalPlatform 1}}: {inner[0][1].hex().upper()}"]
    wanted = A.gp_scp_oids(a.scp, a.option)
    seen = []
    for tag, value in objects:
        if tag != 0x64:
            continue
        for t, oid in tlvs(value):
            seen.append(oid.hex().upper())
            if t == 0x06 and oid in wanted:
                return []
    return [f"no '64' names SCP{a.scp:02X} option '{a.option:02X}': the SCP OIDs are {seen or 'none'}"]


def tlvs(data: bytes) -> list[tuple[int, bytes]]:
    """One-octet tags, BER lengths (ISO/IEC 8825-1); a malformed object stops the list with a marker."""
    out, at = [], 0
    while at < len(data):
        if at + 2 > len(data):
            return out + [(-1, data[at:])]
        tag, n = data[at], data[at + 1]
        at += 2
        if n == 0x81 and at < len(data):
            n, at = data[at], at + 1
        elif n == 0x82 and at + 1 < len(data):
            n, at = int.from_bytes(data[at:at + 2], "big"), at + 2
        elif n >= 0x80:
            return out + [(-1, data[at - 2:])]
        if at + n > len(data):
            return out + [(-1, data[at - 2:])]
        out.append((tag, data[at:at + n]))
        at += n
    return out


def holds(ctx, step, a: Answer, apdu: bytes, data: bytes, sw: int) -> list[str]:
    cla, ins = A.INS[a.command]
    if len(apdu) < 2 or apdu[1] != ins:
        raise Unread(f"the answer is to {a.command}, the command sent was {apdu[:5].hex().upper()}")
    got = f"SW {A.sw_text(sw)}" + (f", data {data.hex().upper()}" if data else "")
    if a.kind == "sw":
        return [] if A.sw_matches(sw, a.sw) else [f"{got} where the step has SW '{a.sw}'"]
    if a.kind == "error":
        if A.normal_ending(sw):
            return [f"{got}, a normal ending (TS 102 221 Table 10.7), where the step has an error"]
        # Any error holds, so an error is the step's only when every command before it went through: a failed
        # SELECT or VERIFY PIN whose step states no outcome would otherwise make the expected error by itself.
        if ctx.store.get("unanswered"):
            return [f"{got}, but an earlier command of the case failed first ({'; '.join(ctx.store['unanswered'])}): "
                    "the error cannot be this command's"]
        return []
    if a.kind == "content":
        problems = [] if sw == 0x9000 else [f"{got} where the step has SW '9000'"]
        if data != a.data:
            problems.append(f"the content of {a.name} is {data.hex().upper()} where the step has {a.data.hex().upper()}")
        return problems
    if a.kind == "data":
        problems = []
        if data != a.data:
            problems.append(f"data {data.hex().upper() or '(none)'} where the step has {a.data.hex().upper()}")
        if not A.sw_matches(sw, a.sw):
            problems.append(f"SW {A.sw_text(sw)} where the step has '{a.sw}'")
        return problems
    if a.kind == "fail":
        if not A.sw_matches(sw, a.sw):
            return [f"{got} where the step has the error SW '{a.sw}'"]
        return []
    if a.kind == "identity":
        problems, values = A.match_template(a.template, data, sw)
        if not problems:
            ctx.store["identity"] = {"step": step.position, "form": a.template.form, "values": values}
        return problems
    if a.kind == "recognition":
        problems = [] if sw == 0x9000 else [f"{got} where the step has an answer"]
        return problems + (recognition_holds(a, data) if sw == 0x9000 else [])
    raise Unread(f"no check for {a.kind}")


def counter_note(ctx, step, answers: list[Answer], notes: list[A.Note]) -> A.Note | None:
    """The authCounterMax note the step carries or refers to, if any."""
    for note in notes:
        if note.kind == "counter":
            return note
    for a in answers:
        for label in a.refs:
            note = A.resolve(step, label)
            if note.kind == "counter":
                return note
    return None


def run(ctx, step) -> list[str]:
    try:
        answers, notes = parse(step.text)
    except A.NoForm as error:
        raise Unread(str(error))
    if A.skipping(ctx, step):
        return []
    for a in answers:
        for label in a.refs:
            note = A.resolve(step, label)
            if a.kind == "identity" and label == "Note" and note.kind != "unchecked byte":
                raise Unread("(See Note) refers to a note that does not free a byte")
    apdu, data, sw = A.answered(ctx, step)
    counter = counter_note(ctx, step, answers, notes)
    problems = []
    for k, a in enumerate(answers):
        lacks = holds(ctx, step, a, apdu, data, sw)
        if lacks:
            problems.append((f"answer {k + 1}: " if len(answers) > 1 else "") + "; ".join(lacks))
            continue
        extra = []
        if counter is not None and a.kind == "fail" and a.sw.upper() == "6F00" and "authenticate_first_6f00" not in ctx.store:
            ordinal = ctx.store.get("authenticate_count", 0)
            ctx.store["authenticate_first_6f00"] = ordinal
            if ordinal not in counter.allowed:
                extra.append(f"the first '6F00' came at AUTHENTICATE {ordinal}; {counter.label} accepts {counter.allowed}")
        if extra:
            problems.append("; ".join(extra))
            continue
        if a.skip is not None:
            ctx.store["skip_until"] = a.skip
            ctx.store["skip_from"] = step.position
        return []
    return [p + A.earlier(ctx) for p in problems]
