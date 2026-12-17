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

"""UrdOS test: the parts of the fuzz run play the very scripts of the whole run (tests/fuzz_apdu.c --range, --list).

The meson tests run urdos-fuzz's COUNT scripts as parts side by side. This holds the parts to the whole: urdos-fuzz --list
over the whole run and over each part prints one line per script, RFM session and eUICC script with a digest of what it
plays; the parts' lines together are the whole run's, each once and in its place, and a range that is no part is refused.

Usage: test_fuzz_parts.py URDOS_FUZZ COUNT FROM_1 TO_1 [FROM_2 TO_2 ...]
"""
from __future__ import annotations

import subprocess
import sys


def listed(fuzz: str, count: int, first: int, last: int) -> list[str]:
    done = subprocess.run([fuzz, str(count), "--range", str(first), str(last), "--list"], capture_output=True, text=True,
                          timeout=600)
    if done.returncode != 0:
        raise SystemExit(f"FAILED urdos-fuzz --range {first} {last} --list: exit {done.returncode}: {done.stdout[-300:]}")
    return done.stdout.splitlines()


def main(argv: list[str]) -> int:
    fuzz, count = argv[1], int(argv[2])
    bounds = [int(x) for x in argv[3:]]
    parts = list(zip(bounds[0::2], bounds[1::2]))
    failures = 0
    whole = listed(fuzz, count, 0, count)
    kinds = {k: sum(1 for line in whole if line.startswith(k + " ")) for k in ("script", "rfm", "euicc")}
    expected = {"script": count, "rfm": count, "euicc": count // 16}
    if kinds != expected:
        print(f"FAILED the whole run lists {kinds}, not {expected}")
        failures += 1
    if [p for p in parts if p[0] >= p[1]] or parts[0][0] != 0 or parts[-1][1] != count or \
            any(a[1] != b[0] for a, b in zip(parts, parts[1:])):
        print(f"FAILED the parts {parts} do not cover 0 to {count} end to end")
        failures += 1
    joined: list[str] = []
    for first, last in parts:
        joined += listed(fuzz, count, first, last)
    # The scripts on two eSIM Ports of a build with the option mep, one per thirty-two (none without it).
    for kind in ("script", "rfm", "euicc", "mep"):
        mine = [line for line in joined if line.startswith(kind + " ")]
        theirs = [line for line in whole if line.startswith(kind + " ")]
        if mine != theirs:
            at = next((i for i, (a, b) in enumerate(zip(mine, theirs)) if a != b), min(len(mine), len(theirs)))
            print(f"FAILED the parts' {kind} lines differ from the whole run's at {at}: "
                  f"{mine[at] if at < len(mine) else 'none'} against {theirs[at] if at < len(theirs) else 'none'}")
            failures += 1
    # A range that is no part of a run is refused, and the refusal is the range's (not an unknown option).
    for first, last in ((8, 32), (32, 16), (0, count + 16)):
        done = subprocess.run([fuzz, str(count), "--range", str(first), str(last), "--list"], capture_output=True, text=True)
        if done.returncode != 2 or "is not a part of a run" not in done.stdout:
            print(f"FAILED --range {first} {last}: exit {done.returncode}, {done.stdout[-200:]!r}")
            failures += 1
    print(f"fuzz parts: {len(parts)} parts of {count} scripts, {len(whole)} lines, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
