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

"""UrdOS tests: a TERMINATED card on the workstation's model of the Pico 2 gives no ATR
("on the Pico 2 a terminated card starts no OS and gives no ATR at all, so nothing on it
can be talked to; the workstation build prints why it stopped"; register page UX-05).

Usage: test_board_silent.py <urdos-host> <urdos-mkimage> <directory of tests/data> <scratch folder>

urdos-host --flash <file> --serve-link plays the board (ports/host/link.c host_link_serve asks urdos_board_silent at its
start and after every answer, as ports/pico2/main.c does). First the living card: the board names its terminal, and a
second urdos-host reaches it over the link (--link ... --stdin) and gets its ATR and an answer to SELECT. Then the flash
file's life-cycle unit is marked (its first octet, as a power cut in the marker's program leaves it: anything but erased
reads TERMINATED, urdos/lifecycle.h) and the board is started again: it says why on stderr, names no terminal, ends with
4, and has wiped the store; the second urdos-host finds no card on the link. The reader-facing workstation card on the
same file (--stdin, no board) still answers its ATR and '6E 00' to every command, as UX-05 says.
"""
from __future__ import annotations

import pathlib
import re
import select
import shutil
import subprocess
import sys

FAILURES: list[str] = []
CHECKED = [0]


def check(ok: bool, what: str, detail: str = "") -> None:
    CHECKED[0] += 1
    if not ok:
        FAILURES.append(f"{what}{': ' + detail if detail else ''}")


def lc_offset(flash: pathlib.Path) -> tuple[int, int]:
    """The life-cycle unit's offset and size in a flash file: after the 64-octet header and the store (ports/host/flash.h)."""
    head = flash.read_bytes()[:64].decode("ascii")
    m = re.search(r"erase=(\d+) units=(\d+)", head)
    if m is None:
        raise RuntimeError(f"{flash}: no geometry in the header {head!r}")
    erase, units = int(m.group(1)), int(m.group(2))
    return 64 + erase * units, erase


def store_erased(flash: pathlib.Path) -> bool:
    data = flash.read_bytes()
    start, _ = lc_offset(flash)
    return all(b == 0xFF for b in data[64:start])


def board(host: str, flash: pathlib.Path, alias: pathlib.Path) -> subprocess.Popen:
    return subprocess.Popen([host, "--flash", str(flash), "--serve-link", str(alias)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True)


def first_line(p: subprocess.Popen, seconds: float) -> str:
    assert p.stdout is not None
    ready, _, _ = select.select([p.stdout], [], [], seconds)
    return p.stdout.readline() if ready else ""


def answers(text: str) -> list[str]:
    """urdos-host --stdin's answers, one a line, the spaces between octets taken out."""
    return [line.replace(" ", "").upper() for line in text.splitlines() if line.strip()]


def through_link(host: str, alias: pathlib.Path, lines: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([host, "--link", str(alias), "--stdin"], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=60)


def stop(p: subprocess.Popen) -> None:
    """Ended by its own process number (SIGTERM), never by name; 30 s at most."""
    if p.poll() is None:
        p.terminate()
    try:
        p.wait(timeout=30)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait(timeout=30)


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__)
        return 2
    host, mkimage, data, scratch = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4])
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(parents=True)
    flash = scratch / "card.flash"
    alias = scratch / "board"
    made = subprocess.run([mkimage, "--flash", "256:4096:383", str(data / "reference.prov"), str(flash)], capture_output=True, text=True,
                          timeout=120)
    if made.returncode != 0:
        print(f"FAILED the flash file: {made.stderr.strip()}")
        return 1
    faults = subprocess.run([mkimage, "--faults", str(flash)], capture_output=True, text=True, timeout=60)
    check(faults.stdout.startswith("life-cycle OPERATIONAL"), "a new flash file is OPERATIONAL", faults.stdout.strip())

    # The living card: the board names its terminal, and the card on it answers over the link.
    b = board(host, flash, alias)
    try:
        line = first_line(b, 30)
        check(line.startswith("urdos-host: link on "), "the living board names its terminal", repr(line))
        got = through_link(host, alias, ["atr", "on", "00A4000C023F00"])
        out = answers(got.stdout)
        check(got.returncode == 0 and len(out) == 2 and out[0].startswith("3B") and out[1] == "9000",
              "the living card answers its ATR and SELECT over the link", f"exit {got.returncode}, {got.stdout!r} {got.stderr.strip()!r}")
    finally:
        stop(b)
    check(not store_erased(flash), "the living card's store is not erased")

    # TERMINATED: the life-cycle unit's marker not erased (urdos/lifecycle.h: fail closed).
    at, size = lc_offset(flash)
    with open(flash, "r+b") as f:
        f.seek(at)
        check(f.read(size) == b"\xff" * size, "the life-cycle unit of a new flash file is erased")
        f.seek(at)
        f.write(b"\x00")
    faults = subprocess.run([mkimage, "--faults", str(flash)], capture_output=True, text=True, timeout=60)
    check(faults.stdout.startswith("life-cycle TERMINATED"), "the marked file reads TERMINATED", faults.stdout.strip())

    b = board(host, flash, alias)
    line = first_line(b, 30)
    try:
        b.wait(timeout=60)
    except subprocess.TimeoutExpired:
        stop(b)
    err = b.stderr.read() if b.stderr is not None else ""
    check(line == "", "the terminated board names no terminal", repr(line))
    check(b.returncode == 4, "the terminated board ends with 4", f"exit {b.returncode}")
    check("TERMINATED" in err and "no ATR" in err, "the terminated board says why it stopped", err.strip())
    check(not alias.exists(), "no link is named for a terminated board")
    check(store_erased(flash), "the wipe has run before the board went silent: the store erased whole")
    got = through_link(host, alias, ["atr", "on", "00A4000C023F00"])
    check(got.returncode != 0 and "no card answers" in got.stderr, "nothing on the link answers for a terminated card",
          f"exit {got.returncode}, {got.stderr.strip()!r}")

    # The reader-facing workstation card on the same file: its ATR and '6E 00' to every command (UX-05).
    got = subprocess.run([host, "--flash", str(flash), "--stdin"], input="atr\non\n00A4000C023F00\n80F2000000\n", capture_output=True,
                         text=True, timeout=60)
    out = answers(got.stdout)
    check(got.returncode == 0 and len(out) == 3 and out[0].startswith("3B") and out[1] == "6E00" and out[2] == "6E00",
          "the workstation card answers its ATR and '6E 00'", f"exit {got.returncode}, {got.stdout!r}")
    check("TERMINATED" in got.stderr, "the workstation card says the file holds a TERMINATED card", got.stderr.strip())

    for failure in FAILURES:
        print(f"FAILED {failure}")
    print(f"board silent: {CHECKED[0] - len(FAILURES)} of {CHECKED[0]} checks held")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
