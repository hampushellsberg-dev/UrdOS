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

"""UrdOS test: urdos-host --self-test (register page UX-92).

Usage: test_selftest_host.py <urdos-host> <urdos-mkimage> <directory of tests/data>

The card's self-test as urdos-host gives it: on the workstation's card in its own process, and through the link of
docs/usb-link.md to a second urdos-host that plays the board (--serve-link), where "last" reads the board's last report
again without a run. Then from a board played here on a pseudo terminal that answers SELF_TEST with a report of its own
making: a failed test is printed under its name and urdos-host ends with 1, a report it cannot read is no report (1), and
a board that says nothing is a lost link (3). The report's octets are written here from urdos/selftest.h's description,
not by the card's code.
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
import tty

HELLO, SELF_TEST, ANSWER = 0x01, 0x06, 0x80
ATR = bytes.fromhex("3B9795801FC68031E073F62117B9")
COUNT = 25


def frame(kind: int, sequence: int, payload: bytes = b"") -> bytes:
    body = bytes([kind, sequence]) + len(payload).to_bytes(2, "big") + payload
    return b"\xA5" + body + binascii.crc_hqx(body, 0xFFFF).to_bytes(2, "big")


def report(results: list[int], micros: int = 1000) -> bytes:
    """urdos_selftest_encode's octets: version 01, the count, the run's microseconds, then result and microseconds per test."""
    out = bytes([1, len(results)]) + (micros * len(results)).to_bytes(4, "big")
    for result in results:
        out += bytes([result]) + micros.to_bytes(4, "big")
    return out


class Board(threading.Thread):
    """A board on a pseudo terminal: HELLO answered, SELF_TEST answered with `reply` (None: silence)."""

    def __init__(self, reply: bytes | None) -> None:
        super().__init__(daemon=True)
        self.master, self.slave = os.openpty()
        tty.setraw(self.slave)
        self.path = os.ttyname(self.slave)
        self.reply = reply
        self.asked: list[bytes] = []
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
                if kind == HELLO:
                    os.write(self.master, frame(HELLO | ANSWER, sequence, bytes([1, len(ATR)]) + ATR + b"test board"))
                elif kind == SELF_TEST:
                    self.asked.append(payload)
                    if self.reply is not None:
                        os.write(self.master, frame(SELF_TEST | ANSWER, sequence, self.reply))

    def close(self) -> None:
        self.stop = True
        self.join(timeout=5)
        for fd in (self.master, self.slave):
            try:
                os.close(fd)
            except OSError:
                pass


def lines_of(done: subprocess.CompletedProcess) -> list[str]:
    return done.stdout.splitlines()


def main() -> int:
    host, mkimage, data = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    failures: list[str] = []
    env = dict(os.environ, URDOS_LINK_WAIT_FACTOR=os.environ.get("URDOS_LINK_WAIT_FACTOR", "1"))

    def whole(what: str, done: subprocess.CompletedProcess, passed: int, nothing: int) -> list[str]:
        """A report of every test: one line each and the summary, and the counts asked for."""
        out = lines_of(done)
        if done.returncode != 0 or len(out) != COUNT + 1:
            failures.append(f"{what}: ended with {done.returncode}, {len(out)} lines ({done.stderr.strip()})")
            return out
        summary = out[-1]
        if not summary.startswith(f"self-test: {passed} passed, 0 failed, 0 not looked at, {nothing} with nothing to test, 0 not run, in "):
            failures.append(f"{what}: summary {summary!r}")
        for i, line in enumerate(out[:-1]):
            if int(line.split()[0]) != i:
                failures.append(f"{what}: line {i} is {line!r}")
        return out

    with tempfile.TemporaryDirectory(prefix="urdos-selftest-") as scratch:
        image = pathlib.Path(scratch) / "reference.img"
        subprocess.run([mkimage, str(data / "reference.prov"), str(image)], check=True, capture_output=True, timeout=30)
        # The workstation's card: its entropy source is the operating system's, so every test has something to test.
        local = subprocess.run([host, "--image", str(image), "--self-test"], capture_output=True, text=True, timeout=120)
        names = [line.split("us", 1)[1].strip() for line in whole("the card in the process", local, COUNT, 0)[:-1]]
        if len(names) == COUNT and not names[17].startswith("ML-DSA-65") or len(set(names)) != len(names):
            failures.append(f"the tests' names: {names}")
        # With a file as its noise the card has no entropy source: that test has nothing to test.
        noise = pathlib.Path(scratch) / "noise"
        noise.write_bytes(bytes(range(32)))
        plain = subprocess.run([host, "--image", str(image), "--noise", str(noise), "--self-test"], capture_output=True, text=True, timeout=120)
        out = whole("the card with a noise file", plain, COUNT - 1, 1)
        if len(out) == COUNT + 1 and " none " not in out[23]:
            failures.append(f"the source of a card with a noise file: {out[23]!r}")
        # Wrong words after --self-test.
        wrong = subprocess.run([host, "--image", str(image), "--self-test", "first"], capture_output=True, text=True, timeout=30)
        if wrong.returncode != 2:
            failures.append(f"--self-test first ended with {wrong.returncode}")
        # Through the link to a second urdos-host playing the board.
        alias = pathlib.Path(scratch) / "board"
        board = subprocess.Popen([host, "--image", str(image), "--serve-link", str(alias)], stdout=subprocess.PIPE, text=True)
        try:
            ready = board.stdout.readline() if board.stdout is not None else ""
            if not ready.startswith("urdos-host: link on "):
                failures.append(f"the board did not start: {ready!r}")
            none_yet = subprocess.run([host, "--link", str(alias), "--self-test", "last"], capture_output=True, text=True, timeout=60, env=env)
            if none_yet.returncode != 0 or lines_of(none_yet) != ["self-test: no run yet"]:
                failures.append(f"the last report before a run: {lines_of(none_yet)} ({none_yet.returncode})")
            linked = subprocess.run([host, "--link", str(alias), "--self-test"], capture_output=True, text=True, timeout=120, env=env)
            out = whole("the card at the end of the link", linked, COUNT, 0)
            if [line.split("us", 1)[1] for line in out[:-1]] != [line.split("us", 1)[1] for line in lines_of(local)[:-1]]:
                failures.append("the link's report names other tests than the process's")
            last = subprocess.run([host, "--link", str(alias), "--self-test", "last"], capture_output=True, text=True, timeout=60, env=env)
            if last.returncode != 0 or lines_of(last) != out:
                failures.append(f"the last report is not the run's: {lines_of(last)} against {out}")
        finally:
            board.send_signal(signal.SIGTERM)
            board.wait(timeout=10)

    # Boards that answer with a report of their own.
    def board_case(what: str, reply: bytes | None, want_code: int, want_in: str, args: list[str] | None = None, asked: bytes = b"") -> None:
        board = Board(reply)
        try:
            done = subprocess.run([host, "--link", board.path, "--self-test", *(args or [])], capture_output=True, text=True, timeout=60, env=env)
        finally:
            board.close()
        if done.returncode != want_code or want_in not in done.stdout + done.stderr or board.asked != [asked]:
            failures.append(f"{what}: ended with {done.returncode}, asked {board.asked}, said {done.stdout + done.stderr!r}")

    results = [0] * COUNT
    results[19] = 1
    board_case("a board whose MILENAGE failed", report(results), 1, "FAIL")
    board_case("the same, its line", report(results), 1, "19 FAIL")
    board_case("the same, the summary", report(results), 1, f"self-test: {COUNT - 1} passed, 1 failed, 0 not looked at")
    results = [0] * COUNT
    results[17] = 2
    board_case("a board without memory for ML-DSA", report(results), 0, "17 not looked at")
    board_case("its last report asked for", report([0] * COUNT), 0, f"self-test: {COUNT} passed", ["last"], b"\x01")
    bad = bytearray(report([0] * COUNT))
    bad[0] = 2
    board_case("a report of another version", bytes(bad), 1, "no report")
    board_case("a report one octet short", report([0] * COUNT)[:-1], 1, "no report")
    board_case("a result no report has", report([5] + [0] * (COUNT - 1)), 1, "no report")
    board_case("a board that says nothing", None, 3, "the link is lost")

    for line in failures:
        print("FAILED", line)
    print(f"selftest host: {len(failures)} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
