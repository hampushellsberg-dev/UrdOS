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

"""UrdOS vectors: a vector file whose script makes fresh keys on every run, held to the
script by verifying it instead of writing it again byte for byte (tools/vectors/check.py).

A script written for this prints each value with Vectors.out. With `--check <kept file>` it prints nothing: every value
that the script derives from the standards and from the kept keys is compared with the kept one, and every value that a
random key or a random salt made (a signature, a token) is taken from the kept file and verified with the kept public
key instead; Vectors.random_ok and Vectors.random_bad record that. The run fails when any comparison or verification
fails, or when the kept file and the script do not name the same values.
"""
from __future__ import annotations

import re
import sys


class Vectors:
    def __init__(self, argv: list[str]) -> None:
        self.kept: dict[str, bytes] | None = None
        self.failures: list[str] = []
        self.seen: set[str] = set()
        if len(argv) > 2 and argv[1] == "--check":
            text = open(argv[2], encoding="utf-8").read()
            self.kept = {m.group(1): bytes.fromhex(m.group(2)) for m in re.finditer(r'#define (\w+) "([0-9A-Fa-f]*)"', text)}
            del argv[1:3]

    @property
    def checking(self) -> bool:
        return self.kept is not None

    def comment(self, text: str) -> None:
        if self.kept is None:
            print(text)

    def out(self, name: str, value: bytes) -> None:
        self.seen.add(name)
        if self.kept is None:
            print(f'#define {name} "{value.hex().upper()}"')
        elif self.kept.get(name) != value:
            self.failures.append(f"{name}: not what the script makes")

    def get(self, name: str) -> bytes:
        """The kept value `name` (check mode): a public key, or the value a random signature is the tail of."""
        assert self.kept is not None
        if name not in self.kept:
            raise SystemExit(f"{name}: not in the kept file")
        return self.kept[name]

    def verified(self, name: str, ok: bool) -> None:
        if not ok:
            self.failures.append(f"{name}: does not verify")

    def finish(self) -> int:
        if self.kept is None:
            return 0
        for name in sorted(set(self.kept) ^ self.seen):
            self.failures.append(f"{name}: in only one of the kept file and the script")
        for line in self.failures:
            print(line, file=sys.stderr)
        print(f"{len(self.seen)} values, {len(self.failures)} failed")
        return 1 if self.failures else 0
