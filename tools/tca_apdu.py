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

"""UrdOS: what the command, answer, suci, initialise and repeat handlers of the TCA v3.4 test cases share.

The tables a handler reads, each from its page, the reading of a step's text into a command or
into the answers it allows, the lookups in the package (a PIN's value, an application's AID, a
security domain's AID) and the bookkeeping of a run in ctx.store. Nothing here comes from the
card: a command is built from the text and the package, and an answer is held to the text.

Pages read (of the specification library):
  ETSI TS 102 221 v18.4: clause 10.1.1 Table 10.3 (page 79), clause 10.1.2 Table 10.5 (pages 80, 81), clause 10.2.1
    Tables 10.7 to 10.15 (pages 82 to 84), Table 9.3 (page 76), 11.1.1.2 Tables 11.1, 11.2 (page 88), 11.1.3 / 11.1.4
    READ / UPDATE BINARY (pages 100, 101), 11.1.9 VERIFY PIN Table 11.15 (pages 106, 107), 11.1.10 CHANGE PIN and
    11.1.11 DISABLE PIN Table 11.16 (pages 108, 109), 11.1.12 ENABLE PIN (page 110), 11.1.13 UNBLOCK PIN (pages 111, 112), 11.1.16 AUTHENTICATE
    (pages 113 to 115), 11.1.23 GET IDENTITY (page 137).
  3GPP TS 31.102 v19.5: 7.1.2 AUTHENTICATE Table 7.1.2-1 and 7.1.2.1 (pages 350 to 352), 7.3.1 (page 358), 7.5 GET
    IDENTITY Table 7.5.2-1 and 7.5.2.1 (pages 360 to 364), 4.2.8 EF UST coding (pages 36, 37).
  ETSI TS 101 220 v19.0: Annex E Table E.1 (page 29).
  GlobalPlatform Card Specification v2.4: 11.3 GET DATA Table 11-27 (page 175), 11.9 SELECT Tables 11-79 to 11-81
    (page 215), 10.7 (page 154), H.1.1 and H.2 / H.3 (pages 274 to 279).
  TCA eUICC Profile Package technical specification v3.4.1: authCounterMax (page 49); its ASN.1 module
    (tools/data/PEDefinitions-3.4.1.asn) for the names of PINKeyReferenceValue.
  TCA eUICC Profile Package Interoperability Test Specification v3.4: the steps, 6.14.10.4 (page 271), page 507.
"""
from __future__ import annotations

import pathlib
import re
import sys
from dataclasses import dataclass, field

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from tca_steps import Unread  # noqa: E402

MODULE = pathlib.Path(__file__).resolve().parent / "data" / "PEDefinitions-3.4.1.asn"


class NoForm(Exception):
    """The text is not one of the forms a handler reads (claims() answers False)."""


# ---------------------------------------------------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------------------------------------------------

# TS 102 221 v18.4 Table 9.3 (page 76), whole: key reference -> usage. RFU rows ('09', '12'-'1E', '89', '90'-'9E') are
# not assigned and so not named; ALW ('90') and NEV ('97') are CRT tags, not key references.
TABLE_9_3 = {
    0x01: "PIN Appl 1", 0x02: "PIN Appl 2", 0x03: "PIN Appl 3", 0x04: "PIN Appl 4",
    0x05: "PIN Appl 5", 0x06: "PIN Appl 6", 0x07: "PIN Appl 7", 0x08: "PIN Appl 8",
    0x0A: "ADM1", 0x0B: "ADM2", 0x0C: "ADM3", 0x0D: "ADM4", 0x0E: "ADM5",
    0x11: "PIN Universal PIN",
    0x81: "Second PIN Appl 1", 0x82: "Second PIN Appl 2", 0x83: "Second PIN Appl 3", 0x84: "Second PIN Appl 4",
    0x85: "Second PIN Appl 5", 0x86: "Second PIN Appl 6", 0x87: "Second PIN Appl 7", 0x88: "Second PIN Appl 8",
    0x8A: "ADM6", 0x8B: "ADM7", 0x8C: "ADM8", 0x8D: "ADM9", 0x8E: "ADM10",
}


def module_pin_names() -> dict[str, int]:
    """PINKeyReferenceValue's named values in the format's module, each held to Table 9.3 by its usage."""
    text = MODULE.read_text(encoding="ascii")
    block = re.search(r"PINKeyReferenceValue ::= INTEGER \{(.*?)\}", text, re.S).group(1)
    names = {n: int(v) for n, v in re.findall(r"([a-zA-Z][a-zA-Z0-9]*)\((\d+)\)", block)}
    for name, value in names.items():
        m = re.fullmatch(r"(pinAppl|secondPINAppl|adm)(\d+)", name)
        usage = {"pinAppl": "PIN Appl ", "secondPINAppl": "Second PIN Appl ", "adm": "ADM"}[m.group(1)] + m.group(2)
        if TABLE_9_3.get(value) != usage:
            raise Unread(f"the module's {name}({value}) is not {usage} of TS 102 221 Table 9.3")
    return names


# TS 102 221 v18.4 clause 10.2.1, Tables 10.7 to 10.15 (pages 82 to 84), whole; 'XX' rows as patterns.
SW_102221 = {
    "9000": "Normal ending of the command",
    "91XX": "Normal ending of the command, with extra information from the proactive UICC containing a command for the terminal",
    "92XX": "Normal ending of the command, with extra information concerning an ongoing data transfer session",
    "9300": "SIM Application Toolkit is busy",
    "6200": "No information given, state of non-volatile memory unchanged",
    "6281": "Part of returned data may be corrupted",
    "6282": "End of file/record reached before reading Le bytes or unsuccessful search",
    "6283": "Selected file invalidated",
    "6285": "Selected file in termination state",
    "62F1": "More data available",
    "62F2": "More data available and proactive command pending",
    "62F3": "Response data available",
    "63F1": "More data expected",
    "63F2": "More data expected and proactive command pending",
    "63CX": "Verification failed, X retries remaining",
    "6400": "No information given, state of non-volatile memory unchanged",
    "6500": "No information given, state of non-volatile memory changed",
    "6581": "Memory problem",
    "6700": "Wrong length",
    "67XX": "The interpretation of this status word is command dependent",
    "6B00": "Wrong parameter(s) P1-P2",
    "6D00": "Instruction code not supported or invalid",
    "6E00": "Class not supported",
    "6F00": "Technical problem, no precise diagnosis",
    "6FXX": "The interpretation of this status word is command dependent",
    "6800": "No information given",
    "6881": "Logical channel not supported",
    "6882": "Secure messaging not supported",
    "6900": "No information given",
    "6981": "Command incompatible with file structure",
    "6982": "Security status not satisfied",
    "6983": "Authentication/PIN method blocked",
    "6984": "Referenced data invalidated",
    "6985": "Conditions of use not satisfied",
    "6986": "Command not allowed (no EF selected)",
    "6989": "Command not allowed - secure channel - security not satisfied",
    "6A80": "Incorrect parameters in the data field",
    "6A81": "Function not supported",
    "6A82": "File not found",
    "6A83": "Record not found",
    "6A84": "Not enough memory space",
    "6A86": "Incorrect parameters P1 to P2",
    "6A87": "Lc inconsistent with P1 to P2",
    "6A88": "Referenced data not found",
    "9850": "INCREASE cannot be performed, max value reached",
    "9862": "Authentication error, application specific",
    "9863": "Security session or association expired",
    "9864": "Minimum UICC suspension time is too long",
}
# Table 10.7: normal processing. Any other status word is not a normal ending.
NORMAL = ("9000", "91XX", "92XX")
# 3GPP TS 31.102 v19.5 clause 7.3.1 (page 358), whole: the USIM's own meaning of these codes (Table 10.15's NOTE).
SW_31102 = {
    "9862": "Authentication error, incorrect MAC",
    "9864": "Authentication error, security context not supported",
    "9865": "Key freshness failure",
    "9866": "Authentication error, no memory space available",
    "9867": "Authentication error, no memory space available in EFMUK",
}
# TCA technical specification v3.4.1 page 49: "Once the actual number of Authenticate commands reaches the defined
# value [authCounterMax] the command should fail and return '6F00'h".
SW_TCA = {"6F00": "authCounterMax exceeded"}
# A remark may name the context the command was sent in (8.2.4.17: "GSM security context not supported").
REMARK_QUALIFIERS = {"GSM"}


def sw_text(sw: int) -> str:
    return f"{sw:04X}"


def sw_matches(sw: int, pattern: str) -> bool:
    """'9000', '63CX', '6Fxx': a hex digit for each X."""
    want = pattern.upper()
    got = sw_text(sw)
    return all(w in "X" or w == g for w, g in zip(want, got)) and len(want) == 4


def normal_ending(sw: int) -> bool:
    return any(sw_matches(sw, p) for p in NORMAL)


def remark_holds(sw: str, remark: str) -> bool:
    """The step's words after the status word name it as one of the tables does."""
    words = [w for w in re.split(r"[ ,]+", remark.strip().lower()) if w]
    for table in (SW_TCA, SW_31102, SW_102221):
        name = table.get(sw.upper())
        if name is None:
            continue
        want = [w for w in re.split(r"[ ,]+", name.lower()) if w]
        extra = [w for w in words if w not in want]
        if [w for w in words if w in want] == want and all(w.upper() in REMARK_QUALIFIERS for w in extra):
            return True
    return False


# TS 102 221 v18.4 Table 10.5 (pages 80, 81) and the class of each command (clause 10.1.1 Table 10.3: '0X' first
# interindustry, '8X' this document); GET DATA from GlobalPlatform Card Specification v2.4 Table 11-27 (page 175).
INS = {
    "SELECT": (0x00, 0xA4), "READ BINARY": (0x00, 0xB0), "UPDATE BINARY": (0x00, 0xD6),
    "VERIFY PIN": (0x00, 0x20), "CHANGE PIN": (0x00, 0x24), "DISABLE PIN": (0x00, 0x26), "ENABLE PIN": (0x00, 0x28),
    "UNBLOCK PIN": (0x00, 0x2C),
    "AUTHENTICATE": (0x00, 0x88), "TERMINAL CAPABILITY": (0x80, 0xAA), "TERMINAL PROFILE": (0x80, 0x10),
    "FETCH": (0x80, 0x12), "TERMINAL RESPONSE": (0x80, 0x14), "GET IDENTITY": (0x80, 0x78), "GET DATA": (0x80, 0xCA),
}
# The length of the data of each PIN command: 11.1.9.3 Lc '08', 11.1.10.2 '10', 11.1.11.2 '08', 11.1.12.2 '08',
# 11.1.13.3 '10'.
PIN_DATA = {"VERIFY PIN": 8, "CHANGE PIN": 16, "DISABLE PIN": 8, "ENABLE PIN": 8, "UNBLOCK PIN": 16}

# TS 101 220 v19.0 Annex E Table E.1 (page 29): RID 'A000000087' and the 3G application codes of the applications a
# step selects by name. "3GPP USIM" is '1002', and "3GPP USIM (non-IMSI SUPI Type)" '100B' is a USIM as well.
RID_3GPP = bytes.fromhex("A000000087")
APPLICATION_CODES = {"USIM": (0x1002, 0x100B), "ISIM": (0x1004,)}

# GlobalPlatform Card Specification v2.4 H.1.1 (page 274): the GlobalPlatform OID '2A864886FC6B'; {globalPlatform 1}
# '2A864886FC6B01' (H.2 Table H-1, the OID of Card Recognition Data); {globalPlatform 4 scp i} the SCP of a security
# domain (note 4, page 277), '80' the identifier of SCP80 (10.7, page 154). The test specification writes the OID of
# SCP80 option '00' as '06092A864886FC6B048000' (6.14.10.4 PE-SecurityDomain-MNO-SD-4, page 271): scp and i as one octet
# each. The BER form of the arc 128 ('8100') is taken as the same OID.
GP_OID = bytes.fromhex("2A864886FC6B")
GP_CRD_OID = GP_OID + b"\x01"


def gp_scp_oids(scp: int, option: int) -> tuple[bytes, ...]:
    raw = GP_OID + b"\x04" + bytes([scp, option])
    ber = GP_OID + b"\x04" + (bytes([0x80 | (scp >> 7), scp & 0x7F]) if scp >= 0x80 else bytes([scp])) + bytes([option])
    return (raw,) if raw == ber else (raw, ber)


# Two steps whose quotes the pages leave open: 8.2.4.8 step 19 (page 479) and 8.2.4.9 step 8 (page 481).
OPEN_QUOTES = {
    "SQN '000000005007: P1": "SQN '000000005007': P1",
    "Data = ' 10 9F7C8D021ACCF4DB213CCFF0C7F71A6A 10 5666690B8413 725C A9083CDB9EEA8D0D.":
        "Data = '10 9F7C8D021ACCF4DB213CCFF0C7F71A6A 10 5666690B8413 725C A9083CDB9EEA8D0D'.",
}


# A step whose quote the page leaves open at its end, as its whole text: 8.2.5.15 step 9 (page 524). The same words
# begin 8.2.5.13 step 13 (page 522), whose quote is closed, so no part of a text is mended for it.
OPEN_QUOTE_STEPS = {
    "Send VERIFY PIN for secondPINAppl1 with Data '31313131FFFFFFFF": "Send VERIFY PIN for secondPINAppl1 with Data '31313131FFFFFFFF'",
}


def mended(text: str) -> str:
    text = OPEN_QUOTE_STEPS.get(text.strip(), text)
    for wrong, right in OPEN_QUOTES.items():
        text = text.replace(wrong, right)
    return text


def hexval(text: str) -> bytes:
    """A value as the steps write it: hex digits in groups, a group may be cut anywhere ('...6B6 579...')."""
    digits = re.sub(r"\s+", "", text)
    if not re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", digits):
        raise NoForm(f"not a hex value: {text!r}")
    return bytes.fromhex(digits)


# ---------------------------------------------------------------------------------------------------------------------
# Notes
# ---------------------------------------------------------------------------------------------------------------------

@dataclass
class Note:
    label: str            # "Note1", "Note"
    kind: str             # "derived", "counter", "unchecked byte", "scp order"
    allowed: tuple = ()   # for "counter": the ordinals at which the first '6F00' is accepted


NOTE_FORMS = (
    (r"(Note\d*): the input and output of AUTHENTICATE command is derived from \[(?:MILENAGE|TUAK) TEST\]\.?", "derived"),
    (r"(Note\d*): it is expected that the AUTHENTICATE error '6F00'h will first be returned on the (\d+)th AUTHENTICATE, "
     r"but first returning it on the (\d+)th or (\d+)th AUTHENTICATE commands is also accepted\.", "counter"),
    (r"(Note\d*): the test tool shall not check the value of this byte\.?", "unchecked byte"),
    (r"(Note\d*): The order of the supported SCPs or the presence of additional supported SCPs shall not be checked\.?",
     "scp order"),
)


def read_note(text: str) -> Note:
    for pattern, kind in NOTE_FORMS:
        m = re.fullmatch(pattern, text.strip())
        if m:
            allowed = tuple(int(x) for x in m.groups()[1:]) if kind == "counter" else ()
            return Note(m.group(1), kind, allowed)
    raise NoForm(f"note not read: {text[:100]}")


NOTE_START = re.compile(r"\bNote\s*\d*\s*:")


def split_notes(text: str) -> tuple[str, list[Note]]:
    """The text before its first note, and the notes it carries, each read."""
    m = NOTE_START.search(text)
    if not m:
        return text.strip(), []
    body, rest = text[:m.start()].strip(), text[m.start():]
    starts = [n.start() for n in NOTE_START.finditer(rest)] + [len(rest)]
    return body, [read_note(rest[a:b]) for a, b in zip(starts, starts[1:])]


def resolve(step, label: str, kind: str | None = None) -> Note:
    """The note a step refers to ("See Note1"), from the case's notes; Unread when it is not there or does not read."""
    found = []
    for raw in step.notes:
        try:
            note = read_note(raw)
        except NoForm as error:
            raise Unread(str(error))
        if note.label == label:
            found.append(note)
    if len(found) != 1:
        raise Unread(f"the step refers to {label}, which the case has {len(found)} times")
    if kind is not None and found[0].kind != kind:
        raise Unread(f"{label} is a note of kind {found[0].kind}, not {kind}")
    return found[0]


# ---------------------------------------------------------------------------------------------------------------------
# The package
# ---------------------------------------------------------------------------------------------------------------------

def global_pin_value(ctx, reference: int) -> bytes:
    """A global PIN's value (key reference below '80'): its one entry in the package's PE-PINCodes."""
    values = []
    for pe in ctx.elements.pe_list:
        if pe.type != "pinCodes":
            continue
        codes = pe.decoded["pinCodes"]
        if codes[0] != "pinconfig":
            continue
        values += [bytes(c["pinValue"]) for c in codes[1] if int(c["keyReference"]) == reference]
    if len(values) != 1:
        raise Unread(f"the package sets the PIN '{reference:02X}' {len(values)} times")
    return values[0]


def adf_names(ctx) -> list[bytes]:
    """Every ADF's dfName in the package: generic file management (createFCP dfName) and templates (adf-* members)."""
    out = []
    for pe in ctx.elements.pe_list:
        decoded = pe.decoded
        if pe.type == "genericFileManagement":
            for group in decoded["fileManagementCMD"]:
                for name, value in group:
                    if name == "createFCP" and "dfName" in value:
                        out.append(bytes(value["dfName"]))
            continue
        if not isinstance(decoded, dict):
            continue
        for member, value in decoded.items():
            if member.startswith("adf-") and isinstance(value, list):
                for name, item in value:
                    if name == "fileDescriptor" and "dfName" in item:
                        out.append(bytes(item["dfName"]))
    return out


def application_aid(ctx, application: str) -> bytes:
    codes = APPLICATION_CODES[application]
    found = sorted({a for a in adf_names(ctx) if a[:5] == RID_3GPP and len(a) >= 7 and int.from_bytes(a[5:7], "big") in codes})
    if len(found) != 1:
        raise Unread(f"the package has {len(found)} ADFs of the {application} application codes {[f'{c:04X}' for c in codes]}")
    return found[0]


def security_domain_aid(ctx, kind: str) -> bytes:
    """The instanceAID of the element the case's list names "PE-SecurityDomain-<kind>-<n>"."""
    names = [n for n in ctx.identifications if re.fullmatch(rf"PE-SecurityDomain-{re.escape(kind)}-\d+", n)]
    if len(names) != 1:
        raise Unread(f"the case lists {len(names)} elements PE-SecurityDomain-{kind}-n")
    wanted = ctx.identifications[names[0]]
    aids = [bytes(pe.decoded["instance"]["instanceAID"]) for pe in ctx.elements.pe_list
            if pe.type == "securityDomain" and pe.identification == wanted]
    if len(aids) != 1:
        raise Unread(f"{names[0]} ({wanted}) is {len(aids)} security domains of the package")
    return aids[0]


# ---------------------------------------------------------------------------------------------------------------------
# A run
# ---------------------------------------------------------------------------------------------------------------------

def skipping(ctx, step) -> bool:
    """True while an answer said "skip to step N" and this step comes before N: it is not carried out."""
    until = ctx.store.get("skip_until")
    if until is None:
        return False
    try:
        number = int(step.number)
    except ValueError:
        raise Unread(f"step number {step.number!r} while skipping to {until}")
    if number < until and step.position > ctx.store.get("skip_from", 0):
        ctx.store.setdefault("skipped", []).append(f"{step.case} step {step.number}")
        return True
    ctx.store.pop("skip_until", None)
    return False


def begin_command(ctx, step) -> None:
    ctx.last = None
    ctx.store["last_step"] = None


def exchange(ctx, step, apdu: bytes) -> tuple[bytes, int]:
    data, sw = ctx.card.send(apdu)
    ctx.last = (apdu, data, sw)
    ctx.store["last_step"] = step.position
    return data, sw


def answered(ctx, step) -> tuple[bytes, bytes, int]:
    """The exchange of the command this answer is to; Unread when that command did not run."""
    if step.command is None:
        raise Unread("an answer with no command step before it")
    if ctx.last is None or ctx.store.get("last_step") != step.command.position:
        raise Unread(f"its command (step {step.command.number}) did not run")
    return ctx.last


def earlier(ctx) -> str:
    """The status words of earlier commands whose steps state no outcome, for a failure's message."""
    notes = ctx.store.get("unanswered", [])
    return f" (earlier: {'; '.join(notes[-3:])})" if notes else ""


# ---------------------------------------------------------------------------------------------------------------------
# GET IDENTITY templates (3GPP TS 31.102 v19.5 7.5.2.1: 'A1', its length per ISO/IEC 8825-1, the SUCI)
# ---------------------------------------------------------------------------------------------------------------------

@dataclass
class Template:
    pieces: list = field(default_factory=list)   # ("hex", bytes) | ("any", n, name) | ("free", 1)
    sw: int = 0x9000
    form: str = ""                                # "imsi" (byte 1 '01') or "nai" (byte 1 '11'): 7.5.2.1, page 363
    unchecked: bool = False


def read_template(text: str) -> Template:
    """'A1 35 01 32F401F0FF 01 01 [USIM Public] 32 bytes [Concealed SUPI] 5 bytes [MAC Tag] 8 bytes 9000'.

    The SUCI 5G NSWO cases (8.2.12.10 to 8.2.12.15) write hex in single quotes ('A1 4A', '01', '9 000' cut by
    a line) and the NAI's text in double quotes ("type0.rid0.schid0.userid...@5gc-nswo..."): a quoted text is
    its ASCII octets, and a SUCI value '01' with text is one in NAI format (TS 31.102 v19.5 7.5.2.2)."""
    text = re.sub(r"'([0-9A-Fa-f ]+)'", lambda m: " " + m.group(1).replace(" ", "") + " ", text)
    tokens = re.findall(r"\"[^\"]*\"|\[[^\]]+\] \d+ bytes|\(See Note\)|[0-9A-Fa-f]+|\S+", text)
    t = Template()
    run = ""
    texts = False
    for token in tokens:
        if token.startswith('"'):
            run += token[1:-1].encode("ascii").hex()
            texts = True
            continue
        m = re.fullmatch(r"\[([^\]]+)\] (\d+) bytes", token)
        if m or token == "(See Note)":
            if run:
                if len(run) % 2:
                    raise NoForm(f"odd hex digits before {token}: {run}")
                t.pieces.append(("hex", bytes.fromhex(run)))
                run = ""
            if m:
                t.pieces.append(("any", int(m.group(2)), m.group(1)))
            else:
                last = t.pieces[-1] if t.pieces else None
                if last is None or last[0] != "hex" or not last[1]:
                    raise NoForm("(See Note) after no byte")
                t.pieces[-1] = ("hex", last[1][:-1])
                t.pieces.append(("free", 1))
                t.unchecked = True
            continue
        if not re.fullmatch(r"[0-9A-Fa-f]+", token):
            raise NoForm(f"not read in the template: {token}")
        run += token
    if len(run) < 4 or len(run) % 2:
        raise NoForm("the template does not end in a status word")
    t.sw = int(run[-4:], 16)
    if run[:-4]:
        t.pieces.append(("hex", bytes.fromhex(run[:-4])))
    # 'A1' and its length, and the length the pieces add up to.
    first = t.pieces[0][1] if t.pieces and t.pieces[0][0] == "hex" else b""
    if len(first) < 2 or first[0] != 0xA1:
        raise NoForm("the template does not start with the SUCI tag 'A1'")
    if first[1] < 0x80:
        length, head = first[1], 2
    elif first[1] == 0x81 and len(first) >= 3:
        length, head = first[2], 3
    else:
        raise NoForm("a length of the template not read")
    total = sum(len(p[1]) if p[0] == "hex" else (p[1] if p[0] == "any" else 1) for p in t.pieces) - head
    if total != length:
        raise NoForm(f"the template's 'A1' length {length} is not the {total} bytes it lists")
    if len(first) <= head:
        raise NoForm("no SUPI format byte after the length")
    t.form = {0x01: "nai" if texts else "imsi", 0x11: "nai"}.get(first[head], "")
    if not t.form:
        raise NoForm(f"SUPI format '{first[head]:02X}' is no form of 7.5.2.1 read here")
    return t


def match_template(t: Template, data: bytes, sw: int) -> tuple[list[str], dict[str, bytes]]:
    problems, values = [], {}
    if sw != t.sw:
        problems.append(f"SW {sw_text(sw)} where the step has {sw_text(t.sw)}")
        if not data:
            return problems, values
    at = 0
    for piece in t.pieces:
        if piece[0] == "hex":
            got = data[at:at + len(piece[1])]
            if got != piece[1]:
                problems.append(f"at byte {at}: {got.hex().upper()} where the step has {piece[1].hex().upper()}")
                return problems, values
            at += len(piece[1])
        elif piece[0] == "any":
            got = data[at:at + piece[1]]
            if len(got) != piece[1]:
                problems.append(f"[{piece[2]}]: {len(got)} bytes where the step has {piece[1]}")
                return problems, values
            values[piece[2]] = got
            at += piece[1]
        else:
            if at >= len(data):
                problems.append("the answer ends before the byte the note leaves unchecked")
                return problems, values
            at += 1
    if at != len(data):
        problems.append(f"{len(data) - at} bytes after what the step lists: {data[at:].hex().upper()}")
    return problems, values
