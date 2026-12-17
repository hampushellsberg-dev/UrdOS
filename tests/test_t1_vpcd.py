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

"""UrdOS test: T = 1, the LSIs and APDUs of extended length through the virtual reader, with pySim.

Plays the reader side of the vpcd protocol on a loopback port (every message a 16-bit big-endian length and that many
bytes; a one-byte message a control: 0 off, 1 on, 2 reset, 4 the ATR), and drives the card with pySim's own transport
layer (pySim.transport.LinkBaseTpdu) over it: with urdos-host --t1 as pySim's T = 1 (the APDU as it is, TS 102 221 v18.4
clause 7.3.2), and the same commands to urdos-host without it as pySim's T = 0 (its '61 XX' and '6C XX', clause 7.3.1).
pySim's parse_command_apdu (ISO/IEC 7816-3 clause 12) decides each command's case, and in strict mode refuses data
returned for a case 1 or 3 command. The ATR is read with pyscard's smartcard.ATR.

Usage: test_t1_vpcd.py <urdos-host> <urdos-mkimage> <directory of tests/data>
"""
from __future__ import annotations

import pathlib
import socket
import struct
import subprocess
import sys
import tempfile

try:
    from pySim.transport import LinkBaseTpdu
    from pySim.utils import b2h, h2b
    from smartcard.ATR import ATR
except ImportError:
    print("pySim or pyscard not found: skipped")
    sys.exit(77)

FAILURES: list[str] = []


def check(condition: bool, what: str) -> None:
    if not condition:
        FAILURES.append(what)
        print("FAILED", what)


def send(conn: socket.socket, payload: bytes) -> None:
    conn.sendall(struct.pack(">H", len(payload)) + payload)


def receive(conn: socket.socket) -> bytes:
    head = b""
    while len(head) < 2:
        part = conn.recv(2 - len(head))
        if not part:
            raise RuntimeError("the card closed the connection")
        head += part
    (length,) = struct.unpack(">H", head)
    body = b""
    while len(body) < length:
        part = conn.recv(length - len(body))
        if not part:
            raise RuntimeError("the card closed the connection inside a message")
        body += part
    return body


class VpcdLink(LinkBaseTpdu):
    """pySim's transport over the vpcd socket: send_tpdu is one message out and its answer back."""

    def __init__(self, conn: socket.socket, protocol: int):
        super().__init__()
        self.conn = conn
        self.set_tpdu_format(protocol)

    def __str__(self) -> str:
        return "vpcd"

    def send_tpdu(self, tpdu):
        send(self.conn, h2b(tpdu))
        answer = receive(self.conn)
        return b2h(answer[:-2]), b2h(answer[-2:])

    def wait_for_card(self, timeout=None, newcardonly=False):
        return None

    def connect(self):
        return None

    def get_atr(self):
        send(self.conn, b"\x04")
        return list(receive(self.conn))

    def disconnect(self):
        return None

    def _reset_card(self):
        send(self.conn, b"\x02")
        return 1


def card(binary: str, image: pathlib.Path, extra: list[str]) -> tuple[subprocess.Popen, socket.socket]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(20)
    port = listener.getsockname()[1]
    process = subprocess.Popen([binary, "--image", str(image), *extra, "--vpcd", f"127.0.0.1:{port}"])
    conn, _ = listener.accept()
    conn.settimeout(20)
    listener.close()
    send(conn, b"\x01")
    return process, conn


# The commands both ways: (APDU, what it is). Every case of Table 10.2 and the procedure bytes behind them.
COMMANDS = [
    ("00A40004023F0000", "case 4: SELECT MF with its FCP"),
    ("00A4000C022FE2", "case 3: SELECT EF.ICCID, no response asked"),
    ("00B0000000", "case 2: READ BINARY, Le '00' over a shorter file ('6C' over T = 0)"),
    ("00B000000A", "case 2: READ BINARY, Le the file's length"),
    ("00B0000004", "case 2: READ BINARY, Le shorter"),
    ("00A40004022FE200", "case 4: SELECT EF.ICCID with its FCP"),
    ("0020000108FFFFFFFFFFFFFFFF", "case 3: VERIFY, a PIN refused"),
    ("00200001", "case 1: VERIFY, the counter"),
    ("00B2010400", "case 2: READ RECORD of a transparent EF, refused"),
    ("8010000002FFFF", "case 3: TERMINAL PROFILE"),
    ("80F2000000", "case 2: STATUS"),
]


def main() -> int:
    binary, mkimage, data = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    scratch = tempfile.TemporaryDirectory(prefix="urdos-t1-")
    image = pathlib.Path(scratch.name) / "reference.img"
    subprocess.run([mkimage, str(data / "reference.prov"), str(image)], check=True, capture_output=True, timeout=30)

    # T = 0 at APDU level, the way it was: pySim's T = 0 transport layer gives the R-APDUs.
    p0, c0 = card(binary, image, [])
    t0 = VpcdLink(c0, 0)
    atr0 = ATR(t0.get_atr())
    check(atr0.isT0Supported() and not atr0.isT1Supported(), "the plain ATR offers T = 0 alone")
    t0_answers = [t0.send_apdu(apdu) for apdu, _ in COMMANDS]
    send(c0, b"\x00")
    c0.close()
    p0.wait(timeout=20)

    # T = 1 and the LSE base: the ATR read by pyscard.
    p1, c1 = card(binary, image, ["--t1", "--lsi"])
    t1 = VpcdLink(c1, 1)
    raw = t1.get_atr()
    atr1 = ATR(raw)
    check(atr1.isT0Supported() and atr1.isT1Supported(), "the ATR offers T = 0 and T = 1 (Annex D example 2)")
    check(atr1.checksumOK, "TCK closes the ATR")
    check(atr1.TA[0] == atr0.TA[0], "TA1 as the build's")
    # The first TA for T = 1 is the IFSC, 254 (TS 102 221 v18.4 clause 7.2.3.1.1); its TB CWI 0 to 5 (clause 7.2.3.1.2).
    check(atr1.TA[2] == 0xFE, f"IFSC 254 in TA3, not {atr1.TA[2]}")
    check(atr1.TB[2] is not None and (atr1.TB[2] & 0x0F) <= 5 and (atr1.TB[2] >> 4) <= 4, "TB3: BWI 0 to 4, CWI 0 to 5")
    check(atr1.TC[2] is None, "no TC for T = 1: LRC (clause 7.2.3.1.7)")
    # The first TB after T = 15 has b8 and b1: LSIs supported (Table 6.7).
    check(atr1.TB[3] is not None and (atr1.TB[3] & 0x81) == 0x81, "the first TB after T = 15 says LSIs are supported")
    check(atr1.getHistoricalBytes() == atr0.getHistoricalBytes(), "the historical bytes are the same")

    # Every command: the R-APDU over T = 1 is what pySim's T = 0 transport layer made of the T = 0 card's answers.
    t1_answers = [t1.send_apdu(apdu) for apdu, _ in COMMANDS]
    for (apdu, what), a0, a1 in zip(COMMANDS, t0_answers, t1_answers):
        check(a0 == a1, f"{what}: T = 0 {a0}, T = 1 {a1}")
        check(not a1[1].startswith("61") and not a1[1].startswith("6c"), f"{what}: no T = 0 procedure bytes over T = 1 ({a1[1]})")

    # MANAGE LSI (configure LSIs) as a case 4 command: '80 01 00' and, under T = 1, '81 01 01'.
    data, sw = t1.send_apdu("807C04000380010000")
    check((data, sw) == ("800100810101", "9000"), f"configure LSIs: {data} {sw}")
    data, sw = t1.send_apdu("807C04000380010000")
    check(sw == "6985", f"configure LSIs once in a card session: {sw}")
    data, sw = t1.send_apdu("807C010000")
    check(sw == "9000" and data[:2] == "80" and h2b(data[4:]) == bytes(raw), f"reset LSE 0: the ATR in its TLV, {data} {sw}")

    # Extended length (the applet runtime's extended form). pySim's parse_command_apdu reads a fifth octet '00' as a
    # short Lc of 256 and refuses the extended forms, so they go as T = 1 TPDUs (pySim's send_tpdu, the APDU as it is);
    # pySim is shown refusing them first. The card's commands are short: '67 00'.
    try:
        t1.send_apdu("00B00000" + "00000A")
        check(False, "pySim's APDU parser took an extended form")
    except ValueError:
        pass
    for apdu, case in [
        ("00B00000" + "00000A", 2),
        ("00D60000" + "000003" + "010203", 3),
        ("00A40004" + "000002" + "3F00" + "0000", 4),
        ("00D60000" + "0003E8" + "AA" * 1000, 3),
        ("00D60000" + "007FFF" + "55" * 32767 + "0000", 4),
    ]:
        data, sw = t1.send_tpdu(apdu)
        check((data, sw) == ("", "6700"), f"extended case {case}E of {len(apdu) // 2} octets: {data} {sw}")
    # One octet over the largest: refused by the reader's port, the card untouched.
    send(c1, h2b("00D60000" + "007FFF" + "55" * 32767 + "000000"))
    check(receive(c1) == b"\x67\x00", "a message over URDOS_EXT_COMMAND_MAX")
    # The card goes on as before.
    data, sw = t1.send_apdu("00A40004023F0000")
    check(sw == "9000" and data.startswith("62"), "after the extended commands the card answers")
    send(c1, b"\x00")
    c1.close()
    p1.wait(timeout=20)

    print(f"{len(COMMANDS)} commands both ways, 5 extended forms, {len(FAILURES)} failed")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
