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

"""UrdOS: a polling terminal's recorded BIP echo, played against the echo variant of the card.

Usage: echo_replay.py <urdos-host built with bip_echo> <image> <trace> [--verbose]

The trace (tests/replay/echo_poll.trace) is what a polling toolkit terminal sent the card and what the card
answered, in a whole echo through that terminal. This script sends the same steps again and
holds every answer to the recorded one, byte for byte: the card is deterministic for this exchange (the
same image, no random number in it), so any difference is a change of the card. And the echo has to
reach its verdict, all 64 bytes back and equal, as the host port reports it on stderr.

That terminal is not here: its answers are in the trace. A change of the card that makes the terminal
answer differently needs the trace recorded again (by a relay script outside the tree).
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

EQUAL = "the run's last verdict: 64 of 64 bytes back and equal"


def main() -> int:
    args = [arg for arg in sys.argv[1:] if arg != "--verbose"]
    verbose = "--verbose" in sys.argv[1:]
    if len(args) != 3:
        print(__doc__.strip().splitlines()[2])
        return 2
    host, image, trace = args
    steps = [line.strip() for line in Path(trace).read_text(encoding="ascii").splitlines()]
    steps = [line for line in steps if line and not line.startswith("#")]
    card = subprocess.Popen([host, "--image", image, "--stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, bufsize=1)
    exchanges = 0
    differ = 0
    at = 0
    while at < len(steps):
        step = steps[at]
        if step.startswith("<"):
            print(f"replay: line {at + 1} of the trace is an answer without its command")
            card.kill()
            return 1
        card.stdin.write(step + "\n")
        card.stdin.flush()
        at += 1
        if step in ("on", "off", "reset"):
            continue
        expected = steps[at][1:].strip() if at < len(steps) and steps[at].startswith("<") else None
        if expected is None:
            print(f"replay: no recorded answer for {step}")
            card.kill()
            return 1
        at += 1
        answer = card.stdout.readline().strip()
        exchanges += 1
        if answer != expected:
            differ += 1
            if differ <= 5:
                print(f"replay: {step}\n  recorded {expected}\n  now      {answer}")
        elif verbose:
            print(f"same: {step} -> {answer}")
    card.stdin.close()
    card.wait(timeout=30)
    report = card.stderr.read()
    verdict = EQUAL in report
    print(f"echo replay: {exchanges} exchanges, {differ} different; "
          f"{'the echo reached its verdict, equal' if verdict else 'the echo did NOT reach its verdict'}")
    if not verdict:
        print(report.strip().splitlines()[-1] if report.strip() else "no report from the card")
    return 0 if differ == 0 and verdict else 1


if __name__ == "__main__":
    sys.exit(main())
