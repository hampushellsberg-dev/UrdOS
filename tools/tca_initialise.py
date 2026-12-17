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

"""UrdOS: "Initialise eUICC according to 6.9" of the TCA v3.4 test cases (8.2.4.8 step 8), carried out.

Clause 6.9 of the test specification (pages 57 and 58): 1 RESET, 2 ATR, 3 SELECT MF, 4 "FCP template is present
SW='9000'", 5 [TERMINAL_CAPABILITY] and 6 its SW '9000' "only ... when support of that command is indicated in the FCP
of the MF" (Note 1), 7 [TERMINAL_PROFILE], 8 "Toolkit initialization": the proactive commands the eUICC may send after
it, each fetched and answered "successfully performed" (Note 2).

- RESET is ctx.card.reset(). The ATR of step 2 is not observable through tools/tca_card.py (reset() returns nothing):
  the procedure states no value for it, and step 3 shows the card came back.
- SELECT MF: TS 102 221 v18.4 Tables 11.1 / 11.2 (page 88), P1 '00' by file id, P2 '04' FCP template; the FCP is tag
  '62' (11.1.1.3). Support of TERMINAL CAPABILITY: proprietary information 'A5' (11.1.1.4.6.0, page 92), its supported
  system commands '87' b1 (11.1.1.4.6.8, page 95).
- [TERMINAL_CAPABILITY] for an eUICC of [GS SGP32]: CLA '80' INS 'AA' P1 '00' P2 '00', Data 'A9 05 81 00 84 01 01'
  (page 58); TS 102 221 v18.4 11.1.19 (pages 118, 119).
- [TERMINAL_PROFILE]: only the CAT facilities page 57 and 58 list, each at its byte and bit in ETSI TS 102 223 v18.3
  clause 5.2 (pages 27 to 32), whose tables give each byte's facilities from b1 to b8.
- Toolkit initialization: '9000', or '91XX' and FETCH ('80' '12', Le 'XX'), the proactive command 'D0' (TS 102 223
  v18.3 page 207) answered with TERMINAL RESPONSE (6.8, pages 101 to 103): its command details (8.6) as given, device
  identities (8.7, page 156) terminal '82' to UICC '81' with comprehension not required, result (8.12, page 158) '00'
  "Command performed successfully". Of the types of 9.4 (pages 207, 208) only those whose response needs nothing more
  are answered: MORE TIME '02', POLL INTERVAL '03' (with the duration (8.8, page 157) it asked for), POLLING OFF '04',
  SET UP EVENT LIST '05'. Any other command does not read (UNREAD): a successful response to it needs data this tool
  does not have (PROVIDE LOCAL INFORMATION's local information, a channel, a timer value). The tags are TS 101 220
  v19.0 Table 7.23 (page 19). Note 3 is for [GS RPT], not this eUICC.
"""
from __future__ import annotations

import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import tca_apdu as A  # noqa: E402
from tca_steps import Unread  # noqa: E402

FORM = re.compile(r"Initiali[sz]e eUICC according to 6\.9\.?")
TERMINAL_CAPABILITY_SGP32 = bytes.fromhex("A905810084 0101".replace(" ", ""))

# Page 57 and 58: the facilities, by TS 102 223 v18.3 clause 5.2 byte (1-based) and bit (b1 = 1).
FACILITIES = (
    (1, 1, "Profile download"),
    (1, 2, "SMS-PP data download"), (1, 5, "SMS-PP data download"),   # both bits carry this name in 5.2 (page 27)
    (1, 6, "Timer expiration"),
    (2, 1, "Command result"),
    (3, 6, "POLL INTERVAL"), (3, 7, "POLLING OFF"), (3, 8, "REFRESH"),
    (4, 2, "SEND SHORT MESSAGE with 3GPP-SMS-TPDU"), (4, 7, "PROVIDE LOCAL INFORMATION (MCC, MNC, LAC, Cell ID & IMEI)"),
    (4, 8, "PROVIDE LOCAL INFORMATION (NMR)"),
    (5, 1, "SET UP EVENT LIST"), (5, 3, "Event: Call connected"), (5, 4, "Event: Call disconnected"),
    (5, 5, "Event: Location status"),
    (6, 3, "Event: Data available"), (6, 4, "Event: Channel status"), (6, 5, "Event: Access Technology Change"),
    (8, 1, "TIMER MANAGEMENT (start, stop)"), (8, 3, "PROVIDE LOCAL INFORMATION (date, time and time zone)"),
    (9, 3, "PROVIDE LOCAL INFORMATION (NMR)"), (9, 8, "PROVIDE LOCAL INFORMATION (Access Technology)"),
    (12, 1, "OPEN CHANNEL"), (12, 2, "CLOSE CHANNEL"), (12, 3, "RECEIVE DATA"), (12, 4, "SEND DATA"),
    (12, 5, "GET CHANNEL STATUS"),
    (13, 2, "GPRS"), (13, 6, "Number of channels supported by terminal: 1 (b8 to b6 '001')"),
    (17, 1, "TCP, UICC in client mode, remote connection"), (17, 2, "UDP, UICC in client mode, remote connection"),
    (17, 7, "E-UTRAN"), (17, 8, "HSDPA"),
    (23, 7, "PROVIDE LOCAL INFORMATION (NMR(UTRAN/E-UTRAN))"),
    (25, 5, "Event: Network Rejection"),
)
ANSWERED = {0x02: "MORE TIME", 0x03: "POLL INTERVAL", 0x04: "POLLING OFF", 0x05: "SET UP EVENT LIST"}
FETCH_LIMIT = 16


def terminal_profile() -> bytes:
    out = bytearray(max(byte for byte, _, _ in FACILITIES))
    for byte, bit, _ in FACILITIES:
        out[byte - 1] |= 1 << (bit - 1)
    return bytes(out)


def claims(text: str) -> bool:
    return FORM.fullmatch(text.strip()) is not None


def objects(data: bytes) -> list[tuple[int, bytes]]:
    out, at = [], 0
    while at + 2 <= len(data):
        tag, n = data[at], data[at + 1]
        at += 2
        if n == 0x81 and at < len(data):
            n, at = data[at], at + 1
        if at + n > len(data):
            raise ValueError(f"an object over the end: {data.hex().upper()}")
        out.append((tag, data[at:at + n]))
        at += n
    if at != len(data):
        raise ValueError(f"a byte after the objects: {data.hex().upper()}")
    return out


def terminal_capability_supported(fcp: bytes) -> bool:
    outer = objects(fcp)
    inner = dict(objects(outer[0][1])) if outer and outer[0][0] == 0x62 else {}
    proprietary = dict(objects(inner[0xA5])) if 0xA5 in inner else {}
    commands = proprietary.get(0x87, b"")
    return bool(commands) and bool(commands[0] & 0x01)


def terminal_response(command: bytes) -> bytes:
    """The TERMINAL RESPONSE to one proactive command; Unread for a command this tool cannot answer successfully."""
    outer = objects(command)
    if len(outer) != 1 or outer[0][0] != 0xD0:
        raise Unread(f"FETCH did not return one proactive command 'D0': {command.hex().upper()}")
    items = objects(outer[0][1])
    details = [(t, v) for t, v in items if t & 0x7F == 0x01]
    if len(details) != 1 or len(details[0][1]) != 3:
        raise Unread(f"a proactive command without one command details object: {command.hex().upper()}")
    tag, value = details[0]
    kind = value[1]
    if kind not in ANSWERED:
        raise Unread(f"proactive command type '{kind:02X}' (TS 102 223 v18.3 9.4) has no successful response here")
    response = bytes([tag, 3]) + value + bytes([0x02, 0x02, 0x82, 0x81, 0x83, 0x01, 0x00])
    if kind == 0x03:
        duration = [v for t, v in items if t & 0x7F == 0x04]
        if len(duration) != 1 or len(duration[0]) != 2:
            raise Unread("POLL INTERVAL without one duration")
        response += bytes([0x04, 0x02]) + duration[0]
    return response


def atr_problems(atr: bytes) -> list[str]:
    """Clause 6.9 step 2, the ATR after the RESET: one that reads as ISO/IEC 7816-3 defines it (pyscard's reader of it,
    not the card's), with a correct check byte where it has one, and with the "T = 15 global interface parameters" that
    "shall be returned by the UICC" (TS 102 221 v18.4 clause 6.3.0, page 35)."""
    from smartcard.ATR import ATR

    if not atr:
        return ["no ATR after the RESET: 6.9 step 2"]
    try:
        reading = ATR(list(atr))
    except Exception as error:  # noqa: BLE001  (any refusal of the reader is an ATR that does not read)
        return [f"the ATR {atr.hex().upper()} does not read: {error}"]
    problems = []
    if reading.hasChecksum and not reading.checksumOK:
        problems.append(f"the ATR {atr.hex().upper()} has a wrong check byte TCK")
    if not reading.isT15Supported():
        problems.append(f"the ATR {atr.hex().upper()} indicates no T = 15 global interface parameters (TS 102 221 v18.4 clause 6.3.0)")
    return problems


def run(ctx, step) -> list[str]:
    if not claims(step.text):
        raise Unread(f"not read: {step.text}")
    A.begin_command(ctx, step)
    if A.skipping(ctx, step):
        return []
    card = ctx.card
    problems = []
    card.reset()
    problems += atr_problems(getattr(card, "atr", b""))
    data, sw = card.send(bytes.fromhex("00A40004023F0000"))
    if sw != 0x9000 or not data or data[0] != 0x62:
        return [f"SELECT MF answered SW {A.sw_text(sw)}, data {data.hex().upper() or 'none'}: 6.9 step 4 has an FCP template and '9000'"]
    try:
        supported = terminal_capability_supported(data)
    except ValueError as error:
        return [f"the FCP of the MF does not read: {error}"]
    if supported:
        cla, ins = A.INS["TERMINAL CAPABILITY"]
        _, sw = card.send(bytes([cla, ins, 0x00, 0x00, len(TERMINAL_CAPABILITY_SGP32)]) + TERMINAL_CAPABILITY_SGP32)
        if sw != 0x9000:
            problems.append(f"TERMINAL CAPABILITY answered {A.sw_text(sw)}: 6.9 step 6 has '9000'")
    profile = terminal_profile()
    cla, ins = A.INS["TERMINAL PROFILE"]
    _, sw = card.send(bytes([cla, ins, 0x00, 0x00, len(profile)]) + profile)
    for _ in range(FETCH_LIMIT):
        if sw == 0x9000:
            break
        if sw >> 8 != 0x91:
            problems.append(f"SW {A.sw_text(sw)} in the toolkit initialization, where '9000' or '91XX' is a normal ending")
            break
        cla, ins = A.INS["FETCH"]
        command, fsw = card.send(bytes([cla, ins, 0x00, 0x00, sw & 0xFF]))
        if fsw != 0x9000:
            problems.append(f"FETCH answered {A.sw_text(fsw)}")
            break
        response = terminal_response(command)
        cla, ins = A.INS["TERMINAL RESPONSE"]
        _, sw = card.send(bytes([cla, ins, 0x00, 0x00, len(response)]) + response)
    else:
        problems.append(f"still a proactive command pending after {FETCH_LIMIT} FETCH")
    # The card was reset: nothing selected before is selected now. Clause 6.9 is done for this card session, so the
    # SCP80 handler sends no TERMINAL PROFILE of its own before its first packet (tools/tca_scp80.py ensure_initialised).
    ctx.store.pop("identity", None)
    if not problems:
        ctx.store["terminal_profile"] = True
    return problems
