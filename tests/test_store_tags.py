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

"""UrdOS test: every page of a workstation flash file held to the second implementation of the store's tag (design
row C25, tests/store_tag_reference.py).

Usage: test_store_tags.py <urdos-mkimage> <urdos-host> <directory of tests/data>
Builds tests/data/reference.prov on a flash file in the Pico 2's page and sector and in a page that is its own erase
unit, lets the workstation card write to it (PIN 2 verified, a record updated, a power cycle), then holds every page
of the file: blank, cut, or a page whose checksum and tag hold under the keys the second implementation derives from
the workstation's test key; the newest copy of logical page 0 deciphers to the platform's magic. A page changed with
its checksum made again is then refused by the card's start and counted (urdos-mkimage --faults prints the count).
"""
from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import store_tag_reference as ref  # noqa: E402

USIM = "A0000000871002FF49FF0589"


def main() -> int:
    mkimage, host, data = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    failures: list[str] = []

    def check(what: str, condition: bool, detail: str = "") -> None:
        if not condition:
            failures.append(f"{what} {detail}".strip())

    with tempfile.TemporaryDirectory(prefix="urdos-store-tags-") as scratch:
        work = pathlib.Path(scratch)
        for geometry in ("256:4096:16", "256:256:256"):
            flash = work / ("reference-" + geometry.replace(":", "-") + ".flash")
            made = subprocess.run([mkimage, "--flash", geometry, str(data / "reference.prov"), str(flash)], capture_output=True,
                                  text=True, timeout=60)
            check(f"the reference script builds on a flash file ({geometry})", made.returncode == 0, made.stderr)
            if made.returncode != 0:
                continue
            check(f"every page of the new file holds ({geometry})", ref.check_flash(str(flash)) == 0)
            lines = ["on", "00A4040C0C" + USIM, "0020008108" + "39393939FFFFFFFF", "00DC01DC05AAAAAAAAAA", "off", "on",
                     "00A4040C0C" + USIM, "00B201DC05", "off"]
            run = subprocess.run([host, "--flash", str(flash), "--stdin"], input="\n".join(lines) + "\n", capture_output=True,
                                 text=True, timeout=60)
            got = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
            check(f"the card writes on the file and reads it back ({geometry})", run.returncode == 0 and "AAAAAAAAAA9000" in got,
                  str(got) + run.stderr)
            check(f"every page of the file the card wrote holds ({geometry})", ref.check_flash(str(flash)) == 0)

            # A page changed by a writer of the flash, its checksum made again: the start counts it. The page is an old
            # copy, one whose logical page a newer page of a committed transaction holds, so that the card still starts.
            raw = bytearray(flash.read_bytes())
            size, body = 256, 64
            pages = []
            for ppn in range((len(raw) - body) // size):
                p = raw[body + ppn * size:body + (ppn + 1) * size]
                whole = ref.page_sum(bytes(p)) == bytes(p[ref.H_CRC:ref.HEADER])
                if p[0] in ref.KINDS and whole:
                    pages.append((ppn, p[0], int.from_bytes(p[2:4], "big"), int.from_bytes(p[4:8], "big"), int.from_bytes(p[8:12], "big")))
            commits = {txn for _, kind, _, txn, _ in pages if kind == 0xC0}
            old_copy = None
            for ppn, kind, lpn, txn, seq in pages:
                if kind == 0xC0 or (kind == 0xD1 and txn not in commits):
                    continue
                if any(l2 == lpn and s2 > seq and (k2 == 0xA7 or (k2 == 0xD1 and t2 in commits)) for _, k2, l2, t2, s2 in pages):
                    old_copy = ppn
                    break
            changed = old_copy is not None
            if changed:
                at = body + old_copy * size
                p = raw[at:at + size]
                p[ref.HEADER] ^= 0x01
                p[ref.H_CRC:ref.HEADER] = ref.page_sum(bytes(p))
                raw[at:at + size] = p
            check(f"a page to change was found ({geometry})", changed)
            flash.write_bytes(bytes(raw))
            check(f"the second implementation finds the changed page ({geometry})", ref.check_flash(str(flash)) == 1)
            before = subprocess.run([mkimage, "--faults", str(flash)], capture_output=True, text=True, timeout=60)
            run = subprocess.run([host, "--flash", str(flash), "--stdin"], input="on\noff\n", capture_output=True, text=True, timeout=60)
            after = subprocess.run([mkimage, "--faults", str(flash)], capture_output=True, text=True, timeout=60)
            check(f"the card starts on the changed file ({geometry})", run.returncode == 0, run.stderr)
            check(f"the start counts the changed page as a fault ({geometry})",
                  "faults 0" in before.stdout and "faults 1" in after.stdout, before.stdout + after.stdout + before.stderr + after.stderr)
    for failure in failures:
        print("FAILED:", failure, file=sys.stderr)
    print(f"store tags on flash files: {'failed' if failures else 'every page held'}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
