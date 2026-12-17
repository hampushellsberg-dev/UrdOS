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

"""UrdOS test: the host's end of the link of docs/usb-link.md, against a board that fails.

Usage: test_link.py <urdos-host> <urdos-mkimage> <directory of tests/data>

A board is played here on a pseudo terminal. It answers what it is asked until a chosen phase
of an exchange, and fails there: it stays silent, goes away before or in the middle of its
answer, answers with a check that does not match, with the sequence number of an earlier
request or with a type that is not the answer's. urdos-host --link --stdin is the host. Whatever
the board does, the host never answers for the card: the line whose card is lost gets '!link'
and the host ends with 3, or with 1 when no card answers the greeting. Then the same lines sent
to a card in the host's own process and through the link to the same image played by a second
urdos-host (--serve-link) have to get the same answers, line by line.
"""
from __future__ import annotations

import binascii
import os
import pathlib
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tty

HELLO, POWER_ON, POWER_OFF, RESET, APDU, ANSWER, ERROR = 0x01, 0x02, 0x03, 0x04, 0x05, 0x80, 0xFF
ATR = bytes.fromhex("3B9795801FC68031E073F62117B9")


def frame(kind: int, sequence: int, payload: bytes = b"") -> bytes:
    """The octets of a frame, with a check from Python's own CRC-16/CCITT-FALSE."""
    body = bytes([kind, sequence]) + len(payload).to_bytes(2, "big") + payload
    return b"\xA5" + body + binascii.crc_hqx(body, 0xFFFF).to_bytes(2, "big")


def hello(sequence: int, version: int = 1, atr: bytes = ATR) -> bytes:
    return frame(HELLO | ANSWER, sequence, bytes([version, len(atr)]) + atr + b"test board")


class Board(threading.Thread):
    """A board on a pseudo terminal. `script` takes each request (type, sequence, payload) and
    returns the octets to send back, "close" to go away, both as a pair, or None to stay silent."""

    def __init__(self, script, raw: bool = True) -> None:
        super().__init__(daemon=True)
        self.master, self.slave = os.openpty()
        if raw:
            tty.setraw(self.slave)
        self.path = os.ttyname(self.slave)
        self.script = script
        self.requests: list[tuple[int, int, bytes]] = []
        self.stop = False
        self.start()

    def run(self) -> None:
        buffer = b""
        while not self.stop:
            ready, _, _ = select.select([self.master], [], [], 0.05)
            if not ready:
                continue
            try:
                buffer += os.read(self.master, 4096)
            except OSError:
                return
            while True:
                start = buffer.find(b"\xA5")
                if start < 0 or len(buffer) < start + 5:
                    break
                length = int.from_bytes(buffer[start + 3:start + 5], "big")
                if len(buffer) < start + 7 + length:
                    break
                kind, sequence = buffer[start + 1], buffer[start + 2]
                payload = buffer[start + 5:start + 5 + length]
                buffer = buffer[start + 7 + length:]
                self.requests.append((kind, sequence, payload))
                reply = self.script(kind, sequence, payload)
                if isinstance(reply, tuple):
                    # Octets, then away.
                    os.write(self.master, reply[0])
                    reply = reply[1]
                if reply == "close":
                    self.close()
                    return
                if reply:
                    os.write(self.master, reply)

    def close(self) -> None:
        # The thread is stopped before its descriptors are closed: their numbers are the next board's.
        self.stop = True
        if threading.current_thread() is not self:
            self.join(timeout=5)
        for fd in (self.master, self.slave):
            try:
                os.close(fd)
            except OSError:
                pass


def run_host(host: str, device: str, lines: list[str], timeout: float = 30.0) -> subprocess.CompletedProcess:
    return subprocess.run([host, "--link", device, "--stdin"], input="\n".join(lines) + "\n", capture_output=True, text=True,
                          timeout=timeout)


def answering(fail_at: int, how):
    """A board that answers well until its request numbered fail_at (1 is HELLO), and there does `how`."""
    def script(kind: int, sequence: int, payload: bytes):
        script.count += 1
        if script.count == fail_at:
            return how(kind, sequence, payload)
        if kind == HELLO:
            return hello(sequence)
        if kind in (POWER_ON, RESET):
            return frame(kind | ANSWER, sequence, ATR)
        if kind == POWER_OFF:
            return frame(kind | ANSWER, sequence)
        return frame(APDU | ANSWER, sequence, bytes.fromhex("9000"))
    script.count = 0
    return script


def main() -> int:
    host, mkimage, data = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    failures: list[str] = []
    lines = ["on", "00A40004023F00"]

    def case(what: str, script, want_out: list[str], want_code: int, timeout: float = 30.0, within: float | None = None,
             raw: bool = True) -> None:
        board = Board(script, raw)
        started = time.monotonic()
        try:
            done = run_host(host, board.path, lines, timeout)
        finally:
            board.close()
        took = time.monotonic() - started
        out = done.stdout.split()
        if out != want_out or done.returncode != want_code:
            failures.append(f"{what}: answered {out} and ended with {done.returncode}; expected {want_out} and {want_code}"
                            f" ({done.stderr.strip()})")
        if within is not None and took > within:
            failures.append(f"{what}: the host took {took:.1f} s to see it, more than {within} s")

    # The greeting: no answer, another version, an ATR longer than the answer holds.
    case("a board that does not answer the greeting", lambda k, s, p: None, [], 1)
    case("a board of another version", lambda k, s, p: hello(s, version=2), [], 1)
    case("a greeting whose ATR is longer than any ATR", lambda k, s, p: frame(HELLO | ANSWER, s, bytes([1, 40]) + ATR), [], 1)
    case("a greeting whose ATR runs past its end", lambda k, s, p: frame(HELLO | ANSWER, s, bytes([1, 15]) + ATR[:5]), [], 1)
    # Lost in each phase of an exchange: before the answer, in the middle of it, after a broken one.
    # A board that goes away is seen at once, not after the time for an answer.
    case("the board goes away before it answers the power on", answering(2, lambda k, s, p: "close"), ["!link"], 3, within=3.0)
    case("the board goes away in the middle of its answer to a command",
         answering(3, lambda k, s, p: (frame(APDU | ANSWER, s, bytes.fromhex("9000"))[:4], "close")), ["!link"], 3, within=3.0)
    case("the board sends part of its answer and nothing more", answering(3, lambda k, s, p: frame(APDU | ANSWER, s, bytes.fromhex("9000"))[:4]),
         ["!link"], 3)
    started = time.monotonic()
    case("an answer whose check does not match, then nothing",
         answering(3, lambda k, s, p: frame(APDU | ANSWER, s, bytes.fromhex("9000"))[:-1] + b"\x00"), ["!link"], 3)
    if time.monotonic() - started < 4.5:
        failures.append("the host gave up on a broken answer before its time for a command was over")
    case("an answer of another type, then nothing",
         answering(3, lambda k, s, p: frame(POWER_ON | ANSWER, s, ATR)), ["!link"], 3)
    # An answer to an earlier request is passed over; the one with this request's number is taken.
    case("a late answer to an earlier request first",
         answering(3, lambda k, s, p: frame(APDU | ANSWER, (s - 1) & 0xFF, bytes.fromhex("6F00")) +
                   frame(APDU | ANSWER, s, bytes.fromhex("6128"))), ["6128"], 0)
    # A card that is off: no response APDU, as from a card in the host's own process.
    case("a card that is off", answering(3, lambda k, s, p: frame(ERROR, s, b"\x02")), [], 0)
    # A terminal left in its default mode (line editing, echo, translation of line ends): the host makes it raw itself.
    case("a terminal in its default mode", answering(0, lambda k, s, p: None), ["9000"], 0, raw=False)
    # Junk before an answer is passed over.
    case("junk before the answer", answering(3, lambda k, s, p: b"\x00\x5A\xFF" + frame(APDU | ANSWER, s, bytes.fromhex("9000"))),
         ["9000"], 0)

    # The same lines to a card in the host's own process and through the link to a second urdos-host.
    with tempfile.TemporaryDirectory(prefix="urdos-link-") as scratch:
        image = pathlib.Path(scratch) / "reference.img"
        subprocess.run([mkimage, str(data / "reference.prov"), str(image)], check=True, capture_output=True, timeout=30)
        alias = pathlib.Path(scratch) / "board"
        board = subprocess.Popen([host, "--image", str(image), "--serve-link", str(alias)], stdout=subprocess.PIPE, text=True)
        try:
            ready = board.stdout.readline() if board.stdout is not None else ""
            if not ready.startswith("urdos-host: link on "):
                failures.append(f"the board did not start: {ready!r}")
            commands = ["atr", "00A4000C", "on", "atr", "00A40004023F00", "00C0000000", "00A40004022FE2", "00C0000019",
                        "00B000000A", "80F2000000", "00D6000001FF", "00FF000000", "00" * 300, "0020000108", "reset", "atr",
                        "00B000000A", "00A4000C022F05", "00D60000026465", "00B0000002", "off", "00B0000002", "on",
                        "00A4000C022F05", "00B0000002"]
            local = subprocess.run([host, "--image", str(image), "--stdin"], input="\n".join(commands) + "\n", capture_output=True,
                                   text=True, timeout=30)
            linked = subprocess.run([host, "--link", str(alias), "--stdin"], input="\n".join(commands) + "\n", capture_output=True,
                                    text=True, timeout=30)
            if local.returncode != 0 or linked.returncode != 0 or local.stdout != linked.stdout or len(local.stdout.splitlines()) < 15:
                failures.append(f"the same lines: in the process {local.stdout.splitlines()} ({local.returncode}), "
                                f"through the link {linked.stdout.splitlines()} ({linked.returncode})")
            # A second host on the same board: the card is off until it powers it on, as a card in a new process is
            # (the last host left it on), and what was written is there, as on a card that stays in its reader.
            again = subprocess.run([host, "--link", str(alias), "--stdin"], input="on\n00A4000C022F05\n", capture_output=True,
                                   text=True, timeout=30)
            again = subprocess.run([host, "--link", str(alias), "--stdin"], input="00B0000002\non\n00A4000C022F05\n00B0000002\n",
                                   capture_output=True, text=True, timeout=30)
            if again.stdout.splitlines() != ["", "9000", "64659000"]:
                failures.append(f"a second host on the same board: {again.stdout.splitlines()}")
        finally:
            board.send_signal(signal.SIGTERM)
            board.wait(timeout=10)
        if board.returncode != 0 or alias.exists():
            failures.append(f"the board ended with {board.returncode}, its name {'left behind' if alias.exists() else 'removed'}")

    for line in failures:
        print("FAILED", line)
    print(f"link: {len(failures)} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
