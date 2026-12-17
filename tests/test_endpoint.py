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

"""UrdOS test: the workstation card through the virtual reader protocol.

Plays the reader side of the vpcd protocol on a loopback port: every message is a 16-bit
big-endian length and that many bytes; a one-byte message is a control (0 power off,
1 power on, 2 reset, 4 send the ATR).
Usage: test_endpoint.py <urdos-host> <urdos-mkimage> <directory of tests/data> [--through-link]

With --through-link the card is not in the process the reader talks to: a second urdos-host
plays the board (--serve-link) and the first one reaches it over the link of docs/usb-link.md
(--link). Every answer has to be the same. Then the board is reset in the middle of a session:
the reader loses the card at once, nothing is answered for it, and it comes back to the reader
once the board answers again.
"""
from __future__ import annotations

import pathlib
import signal
import socket
import struct
import subprocess
import sys
import tempfile

EXPECTED_ATR = bytes.fromhex("3B9795801FC68031E073F62117B9")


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


def main() -> int:
    binary, mkimage, data = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    through_link = sys.argv[4:] == ["--through-link"]
    scratch = tempfile.TemporaryDirectory(prefix="urdos-endpoint-")
    image = pathlib.Path(scratch.name) / "reference.img"
    subprocess.run([mkimage, str(data / "reference.prov"), str(image)], check=True, capture_output=True, timeout=30)
    alias = pathlib.Path(scratch.name) / "board"
    board = None

    def start_board() -> subprocess.Popen:
        """urdos-host playing the board, ready once it has named its terminal."""
        process = subprocess.Popen([binary, "--image", str(image), "--serve-link", str(alias)], stdout=subprocess.PIPE, text=True)
        line = process.stdout.readline() if process.stdout is not None else ""
        if not line.startswith("urdos-host: link on "):
            raise RuntimeError(f"the board did not start: {line!r}")
        return process

    if through_link:
        board = start_board()
    card_args = ["--link", str(alias)] if through_link else ["--image", str(image)]
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    card = subprocess.Popen([binary, *card_args, "--vpcd", f"127.0.0.1:{port}"])
    failures = []

    def expect(what: str, got: bytes, want: bytes) -> None:
        if got != want:
            failures.append(f"{what}: got {got.hex().upper()}, expected {want.hex().upper()}")

    try:
        listener.settimeout(10)
        conn, _ = listener.accept()
        conn.settimeout(10)
        with conn:
            # Before power on the card answers nothing to a command.
            send(conn, bytes.fromhex("00A4000C"))
            expect("command while off", receive(conn), b"")
            send(conn, b"\x01")
            send(conn, b"\x04")
            expect("ATR", receive(conn), EXPECTED_ATR)
            send(conn, bytes.fromhex("00A4000C023F00"))
            expect("SELECT MF", receive(conn), bytes.fromhex("9000"))
            send(conn, bytes.fromhex("00A4000C022FFF"))
            expect("SELECT of a file that is not there", receive(conn), bytes.fromhex("6A82"))
            send(conn, bytes.fromhex("00C0000000"))
            expect("GET RESPONSE with nothing to get", receive(conn), bytes.fromhex("6F00"))
            send(conn, bytes.fromhex("00A40004022FE2"))
            expect("SELECT with the FCP", receive(conn), bytes.fromhex("611D"))
            send(conn, bytes.fromhex("00C000001D"))
            expect("GET RESPONSE", receive(conn), bytes.fromhex("621B82024121830" "22FE28A01058B032F06038002000A" "8102002A" "880110" "9000"))  # S's '81' total file size (TS 102 221 v18.4 11.1.1.4.2)
            send(conn, bytes.fromhex("00B000000A"))
            expect("READ BINARY", receive(conn), bytes.fromhex("988802214365870921F39000"))
            send(conn, bytes.fromhex("80F2000000"))
            expect("STATUS asks to be repeated with the length it has", receive(conn), bytes.fromhex("6C35"))  # the MF's FCP with S's '81' and 'A5' objects
            send(conn, bytes.fromhex("00D6000001FF"))
            expect("UPDATE BINARY of a file with no UPDATE in its rule", receive(conn), bytes.fromhex("6982"))
            send(conn, bytes.fromhex("008800810100"))
            expect("AUTHENTICATE with no application active", receive(conn), bytes.fromhex("6985"))
            send(conn, bytes.fromhex("00FF000000"))
            expect("an instruction of no table", receive(conn), bytes.fromhex("6D00"))
            # Longer than any short APDU.
            send(conn, bytes(300))
            expect("over-long command", receive(conn), bytes.fromhex("6700"))
            send(conn, b"\x02")
            send(conn, b"\x04")
            expect("ATR after reset", receive(conn), EXPECTED_ATR)
            send(conn, bytes.fromhex("00B000000A"))
            expect("no current EF after reset", receive(conn), bytes.fromhex("6986"))
            send(conn, bytes.fromhex("00A4000C"))
            expect("SELECT after reset", receive(conn), bytes.fromhex("9000"))
            send(conn, b"\x00")
            send(conn, bytes.fromhex("00A4000C"))
            expect("command after power off", receive(conn), b"")
        card.wait(timeout=10)
        if card.returncode != 0:
            failures.append(f"urdos-host ended with {card.returncode}")

        # A card that stays with its reader: the reader goes away in the middle of a session, twice, and comes back.
        # (A PC/SC service started on demand ends when nobody uses it and takes its virtual reader along.)
        card = subprocess.Popen([binary, *card_args, "--vpcd", f"127.0.0.1:{port}", "--stay"])
        conn, _ = listener.accept()
        conn.settimeout(10)
        with conn:
            send(conn, b"\x01")
            send(conn, b"\x04")
            expect("ATR of the card that stays", receive(conn), EXPECTED_ATR)
            send(conn, bytes.fromhex("00A4000C022F05"))
            expect("SELECT EF.PL", receive(conn), bytes.fromhex("9000"))
            send(conn, bytes.fromhex("00D60000026465"))
            expect("UPDATE BINARY", receive(conn), bytes.fromhex("9000"))
        for visit in ("second", "third"):
            conn, _ = listener.accept()
            conn.settimeout(10)
            with conn:
                send(conn, b"\x04")
                expect(f"ATR at the {visit} reader, before power on", receive(conn), EXPECTED_ATR)
                # The first reader left without switching the card off; the card is off all the same.
                send(conn, bytes.fromhex("00B0000002"))
                expect(f"command before power on at the {visit} reader", receive(conn), b"")
                send(conn, b"\x01")
                send(conn, bytes.fromhex("00B0000002"))
                expect(f"nothing is selected at the {visit} reader", receive(conn), bytes.fromhex("6986"))
                send(conn, bytes.fromhex("00A4000C022F05"))
                expect(f"SELECT EF.PL at the {visit} reader", receive(conn), bytes.fromhex("9000"))
                send(conn, bytes.fromhex("00B0000002"))
                expect(f"what was written is there at the {visit} reader", receive(conn), bytes.fromhex("64659000"))
        if card.poll() is not None:
            failures.append(f"the card that stays ended by itself with {card.returncode}")
        # It ends when it is told to: while it waits for its reader's next message ...
        conn, _ = listener.accept()
        conn.settimeout(10)
        with conn:
            send(conn, b"\x04")
            expect("ATR at the fourth reader", receive(conn), EXPECTED_ATR)
            card.send_signal(signal.SIGTERM)
            try:
                card.wait(timeout=10)
            except subprocess.TimeoutExpired:
                failures.append("the card that stays did not end when stopped in front of a reader")
                card.kill()
                card.wait(timeout=10)
        if card.returncode != 0:
            failures.append(f"the card that stays ended with {card.returncode} when stopped in front of a reader")
        if through_link and board is not None:
            # The board is reset in the middle of a session: the reader loses the card at the next
            # command, which nobody answers, and the card comes back once the board answers again.
            # The image of this board is in its memory only, so what was written is gone with it.
            card = subprocess.Popen([binary, *card_args, "--vpcd", f"127.0.0.1:{port}", "--stay"])
            conn, _ = listener.accept()
            conn.settimeout(10)
            with conn:
                send(conn, b"\x01")
                send(conn, bytes.fromhex("00A4000C022F05"))
                expect("SELECT EF.PL before the board is reset", receive(conn), bytes.fromhex("9000"))
                board.send_signal(signal.SIGTERM)
                board.wait(timeout=10)
                send(conn, bytes.fromhex("00B0000002"))
                try:
                    failures.append(f"a command to a board that is gone was answered {receive(conn).hex().upper()}")
                except (RuntimeError, OSError):
                    pass
            board = start_board()
            conn, _ = listener.accept()
            conn.settimeout(10)
            with conn:
                send(conn, b"\x04")
                expect("ATR of the board after its reset, before power on", receive(conn), EXPECTED_ATR)
                send(conn, b"\x01")
                send(conn, bytes.fromhex("00B0000002"))
                expect("nothing is selected after the board's reset", receive(conn), bytes.fromhex("6986"))
                send(conn, bytes.fromhex("00A4000C022F05"))
                send(conn, bytes.fromhex("00B0000002"))
                receive(conn)
                expect("EF.PL as the image has it after the board's reset", receive(conn), bytes.fromhex("656E9000"))
            card.send_signal(signal.SIGTERM)
            try:
                card.wait(timeout=10)
            except subprocess.TimeoutExpired:
                failures.append("the card behind the link did not end when stopped")
                card.kill()
                card.wait(timeout=10)
            # The board stops answering without going away, a link that times out: the reader loses the card when the
            # time for the command is over, and once the board answers again the card comes back, off, as after any loss.
            card = subprocess.Popen([binary, *card_args, "--vpcd", f"127.0.0.1:{port}", "--stay"])
            conn, _ = listener.accept()
            conn.settimeout(15)
            with conn:
                send(conn, b"\x01")
                send(conn, bytes.fromhex("00A4000C022F05"))
                expect("SELECT EF.PL before the board stops answering", receive(conn), bytes.fromhex("9000"))
                board.send_signal(signal.SIGSTOP)
                send(conn, bytes.fromhex("00B0000002"))
                try:
                    failures.append(f"a command to a board that does not answer was answered {receive(conn).hex().upper()}")
                except (RuntimeError, OSError):
                    pass
                board.send_signal(signal.SIGCONT)
            conn, _ = listener.accept()
            conn.settimeout(10)
            with conn:
                send(conn, bytes.fromhex("00B0000002"))
                expect("a command before power on once the board answers again", receive(conn), b"")
                send(conn, b"\x01")
                send(conn, bytes.fromhex("00A4000C022F05"))
                expect("SELECT EF.PL once the board answers again", receive(conn), bytes.fromhex("9000"))
            card.send_signal(signal.SIGTERM)
            try:
                card.wait(timeout=10)
            except subprocess.TimeoutExpired:
                failures.append("the card behind the link did not end when stopped")
                card.kill()
                card.wait(timeout=10)
        # ... and while it waits for a reader that is not there.
        listener.close()
        card = subprocess.Popen([binary, *card_args, "--vpcd", f"127.0.0.1:{port}", "--stay"])
        try:
            card.wait(timeout=1.5)
            failures.append(f"the card that stays ended with {card.returncode} without a reader")
        except subprocess.TimeoutExpired:
            pass
        card.send_signal(signal.SIGTERM)
        try:
            card.wait(timeout=10)
        except subprocess.TimeoutExpired:
            failures.append("the card that stays did not end when stopped without a reader")
        if card.returncode != 0:
            failures.append(f"the card that stays ended with {card.returncode} when stopped without a reader")
        # Without the option a reader that is not there is an error at once.
        gone = subprocess.run([binary, *card_args, "--vpcd", f"127.0.0.1:{port}"], capture_output=True, text=True, timeout=10)
        if gone.returncode != 1 or "can not connect" not in gone.stderr:
            failures.append(f"no reader, no --stay: ended with {gone.returncode}: {gone.stderr.strip()}")
    finally:
        listener.close()
        if card.poll() is None:
            card.kill()
        if board is not None and board.poll() is None:
            board.send_signal(signal.SIGTERM)
            board.wait(timeout=10)
        scratch.cleanup()
    for line in failures:
        print("FAILED", line)
    print(f"endpoint{' through the link' if through_link else ''}: {len(failures)} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
