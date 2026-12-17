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

"""UrdOS: the command steps of the TCA v3.4 test cases, each read whole and sent as its APDU.

A step names a command in words and values ("Send VERIFY PIN pinAppl1", "Send AUTHENTICATE command with: P1 = '00'
P2 = '81' Data = '10 ... 10 ...'", "Select the USIM application", "Send GET DATA command to MNO-SD with P1 = '00' P2 =
'66'"); each form becomes the APDU its clause defines (tools/tca_apdu.py names the pages). A PIN named by its name has
its key reference from TS 102 221 v18.4 Table 9.3 through the format's PINKeyReferenceValue, and, when the step gives no
value, the value the package's PE-PINCodes sets. An application is selected by the AID of the package's ADF of its
application code (TS 101 220 v19.0 Table E.1), a security domain by the instanceAID of the element the case lists.

A command step states no outcome: it sends, leaves (apdu, data, sw) in ctx.last for its answer step, and holds. A
status word other than '9000' of a command whose case has no answer step for it is kept in ctx.store["unanswered"]
and quoted in a later failure. While an earlier answer said "skip to step N" (8.2.4.8), a step before N sends nothing.
"""
from __future__ import annotations

import pathlib
import re
import sys
from dataclasses import dataclass

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import tca_apdu as A  # noqa: E402
from tca_steps import Unread  # noqa: E402

HEXQ = r"'(?P<data>[0-9A-Fa-f ]+)'"
ORDINAL = r"(?P<ordinal>1st|2nd|3rd|[4-9]th|final)"
REMARKS = ("SQN is too old", "exceeds age limit", "within age limit", "within delta", "exceeds delta")


@dataclass
class Command:
    kind: str                    # a key of tca_apdu.INS, or "SELECT APPLICATION", "GET DATA"
    p1: int = 0
    p2: int = 0
    data: bytes = b""
    le: int | None = None
    pin: str = ""                # a PIN's name as the step writes it
    target: str = ""             # "USIM", "ISIM", "MNO-SD", "SSD"
    ordinal: str = ""            # "1st" ... "final" of an AUTHENTICATE
    sqn: bytes = b""
    service: int = 0             # UPDATE BINARY "to enable service N"
    note: str = ""               # "See Note1"


FORMS = (
    ("select", re.compile(r"Select the (?P<target>USIM|ISIM) application\.?")),
    ("verify", re.compile(r"Send VERIFY PIN (?P<pin>[A-Za-z0-9]+)\.?")),
    ("verify", re.compile(r"Send VERIFY PIN (?:command )?for (?P<pin>[A-Za-z0-9]+) with Data (?:= )?" + HEXQ)),
    ("pin", re.compile(r"Send (?P<cmd>CHANGE|DISABLE|UNBLOCK) PIN command for (?P<pin>[A-Za-z0-9]+) with Data = " + HEXQ)),
    # 8.2.5.14 step 7 (page 523): "Send ENABLE PIN for PINAppl1 with Data '31313131FFFFFFFF'".
    ("pin", re.compile(r"Send (?P<cmd>ENABLE) PIN for (?P<pin>[A-Za-z0-9]+) with Data " + HEXQ)),
    ("authenticate", re.compile(
        r"Send (?:" + ORDINAL + r" )?AUTHENTICATE command(?P<mode> in 2G mode)? with"
        r"(?: SQN '(?P<sqn>[0-9A-F ]+)'(?: \((?P<remark>[^)]*)\))?)?: P1 = '(?P<p1>[0-9A-F]{2})' P2 = '(?P<p2>[0-9A-F]{2})' "
        r"Data = " + HEXQ + r"\.?(?: (?P<note>See Note\d*))?")),
    ("identity", re.compile(r"Send GET IDENTITY command with: P1 = '(?P<p1>[0-9A-F]{2})' P2 = '(?P<p2>[0-9A-F]{2})' "
                            r"Le = '(?P<le>[0-9A-F]{2})'")),
    ("read", re.compile(r"Send READ BINARY with Length = (?:'(?P<q>[0-9A-F]{2})'|(?P<u>[0-9A-F]{2}))")),
    ("update", re.compile(r"Send UPDATE BINARY with Data " + HEXQ + r"(?: to enable service (?P<service>\d+)\.)?")),
    ("getdata", re.compile(r"Send GET DATA command to (?P<target>MNO-SD|SSD) with P1 = '(?P<p1>[0-9A-F]{2})' "
                           r"P2 = '(?P<p2>[0-9A-F]{2})'")),
)


def parse(text: str) -> Command:
    """The command a step's text names; NoForm when no form reads all of it."""
    text = A.mended(text.strip())
    for name, pattern in FORMS:
        m = pattern.fullmatch(text)
        if m is None:
            continue
        g = m.groupdict()
        if name == "select":
            return Command("SELECT APPLICATION", target=g["target"])
        if name == "verify":
            data = A.hexval(g["data"]) if g.get("data") else b""
            if data and len(data) != A.PIN_DATA["VERIFY PIN"]:
                raise A.NoForm(f"VERIFY PIN data of {len(data)} bytes, 11.1.9.3 has '08'")
            return Command("VERIFY PIN", pin=g["pin"], data=data)
        if name == "pin":
            kind = f"{g['cmd']} PIN"
            data = A.hexval(g["data"])
            if len(data) != A.PIN_DATA[kind]:
                raise A.NoForm(f"{kind} data of {len(data)} bytes, its clause has {A.PIN_DATA[kind]}")
            return Command(kind, pin=g["pin"], data=data)
        if name == "authenticate":
            remark = g.get("remark")
            if remark is not None and remark not in REMARKS:
                raise A.NoForm(f"remark not read: ({remark})")
            if remark is not None and g.get("sqn") is None:
                raise A.NoForm("a remark on an SQN the step does not give")
            sqn = A.hexval(g["sqn"]) if g.get("sqn") else b""
            if g.get("sqn") and len(sqn) != 6:
                raise A.NoForm(f"an SQN of {len(sqn)} bytes")
            c = Command("AUTHENTICATE", p1=int(g["p1"], 16), p2=int(g["p2"], 16), data=A.hexval(g["data"]),
                        ordinal=g.get("ordinal") or "", sqn=sqn, note=g.get("note") or "")
            check_authenticate(c, bool(g.get("mode")))
            return c
        if name == "identity":
            c = Command("GET IDENTITY", p1=int(g["p1"], 16), p2=int(g["p2"], 16), le=int(g["le"], 16))
            # 3GPP TS 31.102 v19.5 7.5.2: P1 '00'; P2 Table 7.5.2-1: '01' SUCI, '02' SUCI 5G NSWO, all other RFU.
            if c.p1 != 0 or c.p2 not in (0x01, 0x02):
                raise A.NoForm(f"GET IDENTITY P1 '{c.p1:02X}' P2 '{c.p2:02X}' is no coding of 7.5.2")
            return c
        if name == "read":
            return Command("READ BINARY", le=int(g.get("q") or g.get("u"), 16))
        if name == "update":
            data = A.hexval(g["data"])
            if not 1 <= len(data) <= 255:
                raise A.NoForm(f"UPDATE BINARY data of {len(data)} bytes")
            service = int(g["service"]) if g.get("service") else 0
            return Command("UPDATE BINARY", data=data, service=service)
        if name == "getdata":
            return Command("GET DATA", target=g["target"], p1=int(g["p1"], 16), p2=int(g["p2"], 16))
    raise A.NoForm(f"no form reads: {text[:120]}")


def check_authenticate(c: Command, in_2g_mode: bool) -> None:
    """3GPP TS 31.102 v19.5 7.1.2: P1 '00'; P2 Table 7.1.2-1 (b3 to b1 '000' GSM, '001' 3G/EPS/5G context); 7.1.2.1
    the data: L1 RAND, and in a 3G context L2 AUTN."""
    if c.p1 != 0:
        raise A.NoForm(f"AUTHENTICATE P1 '{c.p1:02X}'")
    context = c.p2 & 0x07
    if c.p2 & 0x78 or context not in (0, 1):
        raise A.NoForm(f"AUTHENTICATE P2 '{c.p2:02X}' is no GSM or 3G context of Table 7.1.2-1")
    if in_2g_mode != (context == 0):
        raise A.NoForm("'in 2G mode' and P2 disagree")
    d = c.data
    if not d or len(d) < 1 + d[0]:
        raise A.NoForm("AUTHENTICATE data has no RAND")
    rest = d[1 + d[0]:]
    if context == 0:
        if rest:
            raise A.NoForm("an AUTN in a GSM context")
        return
    if not rest or len(rest) != 1 + rest[0]:
        raise A.NoForm("AUTHENTICATE data in a 3G context is not L RAND L AUTN")
    if c.sqn and len(rest) - 1 < 6:
        raise A.NoForm("an SQN with no AUTN to carry it")


def claims(text: str) -> bool:
    try:
        parse(text)
    except A.NoForm:
        return False
    return True


def pin_reference(name: str) -> int:
    names = A.module_pin_names()
    found = [v for n, v in names.items() if n.lower() == name.lower()]
    if len(found) != 1:
        raise Unread(f"'{name}' is no named value of PINKeyReferenceValue")
    return found[0]


ORDINALS = {"1st": 1, "2nd": 2, "3rd": 3, "4th": 4, "5th": 5, "6th": 6, "7th": 7, "8th": 8, "9th": 9}


def apdus(ctx, step, c: Command) -> list[bytes]:
    """The APDUs of a command, in the order they are sent."""
    if c.kind == "SELECT APPLICATION":
        aid = A.application_aid(ctx, c.target)
        cla, ins = A.INS["SELECT"]
        # TS 102 221 v18.4 Tables 11.1 / 11.2: P1 '04' selection by DF name, P2 '04' return FCP template.
        return [bytes([cla, ins, 0x04, 0x04, len(aid)]) + aid + b"\x00"]
    if c.kind in A.PIN_DATA:
        reference = pin_reference(c.pin)
        data = c.data
        if not data:
            if reference >= 0x80:
                raise Unread(f"the value of the local PIN {c.pin} depends on its directory: the step gives none")
            data = A.global_pin_value(ctx, reference)
        cla, ins = A.INS[c.kind]
        # P1 '00' for each (11.1.9.3, 11.1.10.2, 11.1.13.3; 11.1.11.2 Table 11.16 '00' verification data present);
        # P2 Table 11.15: b8 specific reference data for a local PIN, b5 to b1 the key reference number.
        return [bytes([cla, ins, 0x00, reference, len(data)]) + data]
    if c.kind == "AUTHENTICATE":
        cla, ins = A.INS["AUTHENTICATE"]
        # EVEN INS case 4, Le '00' (TS 31.102 v19.5 7.1.2).
        return [bytes([cla, ins, c.p1, c.p2, len(c.data)]) + c.data + b"\x00"]
    if c.kind == "GET IDENTITY":
        cla, ins = A.INS["GET IDENTITY"]
        # 7.5.2.1: no command data in the SUCI contexts.
        return [bytes([cla, ins, c.p1, c.p2, c.le])]
    if c.kind == "READ BINARY":
        cla, ins = A.INS["READ BINARY"]
        # Table 11.10: P1 b8 '0' offset high part, P2 offset low: from the start of the current EF.
        return [bytes([cla, ins, 0x00, 0x00, c.le])]
    if c.kind == "UPDATE BINARY":
        if c.service:
            # TS 31.102 v19.5 4.2.8: one bit per service, service n in byte (n-1)/8 + 1, bit (n-1) mod 8 + 1.
            index, bit = (c.service - 1) // 8, (c.service - 1) % 8
            if index >= len(c.data) or not c.data[index] >> bit & 1:
                raise Unread(f"the data does not set service n{c.service}'s bit as the step says it does")
        cla, ins = A.INS["UPDATE BINARY"]
        return [bytes([cla, ins, 0x00, 0x00, len(c.data)]) + c.data]
    if c.kind == "GET DATA":
        aid = A.security_domain_aid(ctx, c.target)
        cla, ins = A.INS["GET DATA"]
        # GlobalPlatform Card Specification v2.4 Tables 11-79 to 11-81: SELECT '00' 'A4' P1 '04' by name, P2 '00'
        # first or only occurrence, Le '00'; Table 11-27 GET DATA CLA '80' INS 'CA', Le '00'.
        return [bytes([0x00, 0xA4, 0x04, 0x00, len(aid)]) + aid + b"\x00", bytes([cla, ins, c.p1, c.p2, 0x00])]
    raise Unread(f"no APDU for {c.kind}")


def answered_later(ctx, step) -> bool:
    """Whether an answer step of the case holds this command's exchange."""
    import tca_steps
    return any(s.command is not None and s.command.position == step.position
               for s in tca_steps.case_steps(ctx.case, ctx.package) if s.family == "answer")


def run(ctx, step) -> list[str]:
    try:
        c = parse(step.text)
    except A.NoForm as error:
        raise Unread(str(error))
    A.begin_command(ctx, step)
    if A.skipping(ctx, step):
        return []
    if c.note:
        A.resolve(step, c.note.replace("See ", ""))
    if c.kind == "AUTHENTICATE":
        count = ctx.store.get("authenticate_count", 0) + 1
        if c.ordinal and c.ordinal != "final" and ORDINALS[c.ordinal] != count:
            raise Unread(f"the {c.ordinal} AUTHENTICATE of the case, where {count - 1} were sent before it")
        ctx.store["authenticate_count"] = count
    sequence = apdus(ctx, step, c)
    for apdu in sequence[:-1]:
        data, sw = A.exchange(ctx, step, apdu)
        if sw != 0x9000:
            # The select of a security domain failed: its answer step is held to this exchange.
            ctx.store.setdefault("unanswered", []).append(f"step {step.number} {apdu[:5].hex().upper()}: {A.sw_text(sw)}")
            return []
    data, sw = A.exchange(ctx, step, sequence[-1])
    if sw != 0x9000 and not answered_later(ctx, step):
        ctx.store.setdefault("unanswered", []).append(f"step {step.number} {sequence[-1][:5].hex().upper()}: {A.sw_text(sw)}")
    return []
