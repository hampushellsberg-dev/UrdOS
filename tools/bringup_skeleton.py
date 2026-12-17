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

"""UrdOS: the skeleton of a terminal's session with a card, from a SIM capture.

Usage: bringup_skeleton.py <capture> <skeleton out>
The capture is the text form the capturing tool wrote, that of tests/replay/echo_poll.trace: one
line a step (on, off, atr, or a command TPDU in hex) and after atr or a command the answer as '< hex'.

The skeleton is what tests/replay/replay.py plays against the card: per command the
instruction, its parameters, the file it names and the class of the status the recorded card
gave. Nothing else leaves the capture. Data fields are not copied: they hold what belongs to
the recorded card and its user (identities, location, keys in use, the application name of
that card, the terminal's own profile). Where a data field shapes the command, only its shape
is kept: a length, that a search string was all 'FF', or which objects a terminal capability
template holds and how long each is.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import NamedTuple

NAMES = {
    0xA4: "SELECT", 0xF2: "STATUS", 0xB0: "READ_BINARY", 0xD6: "UPDATE_BINARY", 0xB2: "READ_RECORD",
    0xDC: "UPDATE_RECORD", 0xA2: "SEARCH_RECORD", 0x20: "VERIFY_PIN", 0x2C: "UNBLOCK_PIN",
    0x88: "AUTHENTICATE", 0xAA: "TERMINAL_CAPABILITY", 0x10: "TERMINAL_PROFILE", 0xC2: "ENVELOPE",
    0x12: "FETCH", 0x14: "TERMINAL_RESPONSE", 0xC0: "GET_RESPONSE",
}
# The 3GPP USIM application: registered application provider and application code (TS 101 220).
USIM_PREFIX = bytes.fromhex("A0000000871002")


def status_class(sw: bytes) -> str:
    text = sw.hex().upper()
    if text == "9000" or text[:2] in ("91", "61"):
        return "ok"
    if text[:3] == "63C":
        return "63Cx"
    if text[:2] == "6C":
        return "6Cxx"
    return text


def fill_of(data: bytes) -> str:
    if data and all(b == 0xFF for b in data):
        return "FF"
    if data and all(b == 0x00 for b in data):
        return "00"
    if len(data) > 1 and data[0] == 0x00 and all(b == 0xFF for b in data[1:]):
        # A first byte of '00' before all 'FF': the free record of a file with a status byte.
        return "00FF"
    return "other"


def objects_of(data: bytes) -> str:
    """The shape of a terminal capability template (TS 102 221 clause 11.1.19.2.0): its objects as
    tag:length, and its own length byte where that is not the length of what follows. No value."""
    if len(data) < 2 or data[0] != 0xA9:
        return "objects=unreadable"
    at, found = 2, []
    while at < len(data):
        if at + 2 > len(data) or data[at + 1] > len(data) - at - 2:
            return "objects=unreadable"
        found.append(f"{data[at]:02X}:{data[at + 1]}")
        at += 2 + data[at + 1]
    shape = "objects=" + (",".join(found) or "none")
    if data[1] != len(data) - 2:
        shape += f" template={data[1]:02X}"
    return shape


class Record(NamedTuple):
    kind: str    # "atr", "apdu", or "incomplete": a command without its answer, or not of a T=0 TPDU's length
    body: bytes  # an APDU: the command TPDU and then the answer, its data and the status word


def read_capture(path: Path) -> list[Record]:
    """The records of a capture in its text form: each atr a reset, each command with its answer an APDU."""
    records: list[Record] = []
    command: bytes | None = None
    for number, raw in enumerate(path.read_text(encoding="ascii").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line in ("on", "off", "atr"):
            if command is not None:
                records.append(Record("incomplete", command))
                command = None
            if line == "atr":
                records.append(Record("atr", b""))
            continue
        try:
            data = bytes.fromhex(line[1:] if line.startswith("<") else line)
        except ValueError:
            raise SystemExit(f"{path}:{number}: neither a step nor an answer in hex") from None
        if line.startswith("<"):
            if command is not None:
                body = command + data
                # A T=0 TPDU: the header, its P3 bytes of data in one direction or the other, the status word.
                whole = len(body) >= 7 and (len(body) in (7, body[4] + 7) or (body[4] == 0 and len(body) == 263))
                records.append(Record("apdu" if whole else "incomplete", body))
            command = None
            continue
        if command is not None:
            records.append(Record("incomplete", command))
        command = data
    if command is not None:
        records.append(Record("incomplete", command))
    return records


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    records = read_capture(Path(sys.argv[1]))
    lines = ["urdos-bringup-skeleton 1",
             "# instruction, parameters, the file named, and the class of the recorded card's status.",
             "# No data field of the capture is in this file."]
    commands = 0
    for record in records:
        if record.kind == "atr":
            lines.append("reset")
            continue
        if record.kind != "apdu":
            lines.append("# a record that is no whole command was left out")
            continue
        body = record.body
        cla, ins, p1, p2, p3 = body[:5]
        name = NAMES.get(ins)
        data = body[5:-2]
        got = status_class(body[-2:])
        commands += 1
        if name is None:
            lines.append(f"OTHER ins={ins:02X} cla={cla:02X} -> {got}")
        elif name == "SELECT":
            returns = "fcp" if p2 & 0x9C == 0x04 else "none"
            if p1 == 0x04:
                which = "usim" if data.startswith(USIM_PREFIX) else "other"
                lines.append(f"SELECT aid={which} p2={p2:02X} {returns} -> {got}")
            elif p1 in (0x00, 0x08, 0x09):
                how = {0x00: "fid", 0x08: "path", 0x09: "relpath"}[p1]
                path = "/".join(data[i:i + 2].hex().upper() for i in range(0, len(data), 2))
                lines.append(f"SELECT {how}={path} p2={p2:02X} {returns} -> {got}")
            else:
                lines.append(f"SELECT p1={p1:02X} p2={p2:02X} len={len(data)} -> {got}")
        elif name in ("READ_BINARY", "UPDATE_BINARY"):
            where = f"sfi={p1 & 0x1F}" if p1 & 0x80 else "current"
            offset = p2 if p1 & 0x80 else (p1 << 8) | p2
            lines.append(f"{name} {where} offset={offset} len={p3} -> {got}")
        elif name in ("READ_RECORD", "UPDATE_RECORD"):
            where = f"sfi={p2 >> 3}" if p2 >> 3 else "current"
            lines.append(f"{name} {where} rec={p1} mode={p2 & 7} len={p3} -> {got}")
        elif name == "SEARCH_RECORD":
            where = f"sfi={p2 >> 3}" if p2 >> 3 else "current"
            lines.append(f"SEARCH_RECORD {where} rec={p1} mode={p2 & 7} len={len(data)} fill={fill_of(data)} -> {got}")
        elif name == "STATUS":
            lines.append(f"STATUS p1={p1:02X} p2={p2:02X} len={p3} -> {got}")
        elif name in ("VERIFY_PIN", "UNBLOCK_PIN"):
            lines.append(f"{name} ref={p2:02X} len={len(data)} -> {got}")
        elif name == "AUTHENTICATE":
            lines.append(f"AUTHENTICATE p2={p2:02X} len={len(data)} -> {got}")
        elif name == "ENVELOPE":
            tag = f"{data[0]:02X}" if data else "none"
            lines.append(f"ENVELOPE tag={tag} len={len(data)} -> {got}")
        elif name == "TERMINAL_CAPABILITY":
            lines.append(f"{name} len={p3} {objects_of(data)} -> {got}")
        else:
            lines.append(f"{name} len={p3} -> {got}")
    lines.append("end")
    Path(sys.argv[2]).write_text("\n".join(lines) + "\n", encoding="ascii")
    print(f"bringup_skeleton: {commands} commands, {sum(1 for line in lines if line == 'reset')} resets")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
