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

"""UrdOS tests: a flash file's card reached the way the Pico
2 is reached (the jc suites once more through the link).

With URDOS_THROUGH_LINK set in the environment, a second urdos-host plays the board on the flash file (--serve-link,
the workstation's model of the Pico 2, which gives the card the same applet runtime as ports/pico2/main.c), and the
card's process reaches it over the link of docs/usb-link.md (--link). Without it the card is in the process itself.
Options of the card's own (--jc-every-native) go to whichever process holds the card. The board is stopped by its
own process handle (its number), never by name, and before anything opens the flash file again.
"""
from __future__ import annotations

import os
import pathlib
import select
import signal
import subprocess


def through_link() -> bool:
    return bool(os.environ.get("URDOS_THROUGH_LINK"))


def card_argv(host: str, flash: pathlib.Path, extra: list[str]) -> tuple[list[str], subprocess.Popen | None]:
    """The argv of the card's process up to its mode (--stdin follows), and the board's process or None."""
    if not through_link():
        return [host, "--flash", str(flash), *extra], None
    # A package's LOAD takes the card longer than the link's 5 s under a sanitizer: the waits four times as long
    # for these tests only (ports/host/link.c wait_factor); tests/test_link.py keeps the link's own timeouts.
    os.environ.setdefault("URDOS_LINK_WAIT_FACTOR", "4")
    alias = flash.parent / (flash.name + ".link")
    board = subprocess.Popen([host, "--flash", str(flash), *extra, "--serve-link", str(alias)], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True)
    assert board.stdout is not None
    ready, _, _ = select.select([board.stdout], [], [], 30)
    line = board.stdout.readline() if ready else ""
    if not line.startswith("urdos-host: link on "):
        stop(board)
        raise RuntimeError(f"the board did not start on {flash}: {line!r}")
    return [host, "--link", str(alias)], board


def stop(board: subprocess.Popen | None) -> None:
    """The board's process ended (SIGTERM to its number, then waited for, 30 s at most)."""
    if board is None:
        return
    if board.poll() is None:
        board.send_signal(signal.SIGTERM)
    try:
        board.wait(timeout=30)
    except subprocess.TimeoutExpired:
        board.kill()
        board.wait(timeout=30)
