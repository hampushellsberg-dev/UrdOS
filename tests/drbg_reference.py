#!/usr/bin/env python3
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

"""HMAC_DRBG a second time, for the tests: NIST SP 800-90A r1 clause 10.1.2 on Python's own HMAC.

    drbg_reference.py                 the vectors tests/test_random.c includes, as a C initializer
    drbg_reference.py <file>          exit status 1 when <file> is not exactly those vectors
    drbg_reference.py --cavp <rsp>    hold this implementation to every SHA-256 set of NIST's file
                                      (first column entropy, then nonce, personalization string,
                                      two additional inputs, returned bits; "-" for none), as
                                      a probe script outside the tree prints them

The card instantiates the generator from seed material and asks it for bytes without additional
input; the custom vectors follow that use: a first request of 32 bytes (the next seed), then
requests of the lengths a command can ask for.
"""
from __future__ import annotations

import hashlib
import hmac
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)


class HmacDrbg:
    """Clause 10.1.2 with SHA-256: K and V of 32 bytes."""

    def __init__(self, seed_material: bytes) -> None:
        # 10.1.2.3: Key = 0x00 00...00, V = 0x01 01...01, (Key, V) = HMAC_DRBG_Update(seed_material, Key, V).
        self.key = bytes(32)
        self.v = b"\x01" * 32
        self._update(seed_material)

    def _mac(self, data: bytes) -> bytes:
        return hmac.new(self.key, data, hashlib.sha256).digest()

    def _update(self, provided: bytes) -> None:
        # 10.1.2.2: K = HMAC(K, V || 0x00 || provided_data); V = HMAC(K, V); and again with 0x01 if data was provided.
        self.key = self._mac(self.v + b"\x00" + provided)
        self.v = self._mac(self.v)
        if provided:
            self.key = self._mac(self.v + b"\x01" + provided)
            self.v = self._mac(self.v)

    def generate(self, length: int, additional: bytes = b"") -> bytes:
        # 10.1.2.5: update with the additional input if there is one, V = HMAC(Key, V) until enough, then update again.
        if additional:
            self._update(additional)
        out = b""
        while len(out) < length:
            self.v = self._mac(self.v)
            out += self.v
        self._update(additional)
        return out[:length]


def _self_check() -> None:
    # NIST CAVP, HMAC_DRBG, SHA-256, no reseed, COUNT = 0 of the first section (no personalization string, no additional input).
    drbg = HmacDrbg(bytes.fromhex("ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488" "659ba96c601dc69fc902940805ec0ca8"))
    drbg.generate(128)
    assert drbg.generate(128).hex().startswith("e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89d54fbb978a15b5c443c9ec21036d246")


def cavp(path: str) -> int:
    count = 0
    for line in open(path, encoding="ascii"):
        entropy, nonce, pers, first, second, returned = (bytes.fromhex(part) if part != "-" else b"" for part in line.split())
        drbg = HmacDrbg(entropy + nonce + pers)
        drbg.generate(len(returned), first)
        if drbg.generate(len(returned), second) != returned:
            print("differs from NIST's set:", line[:80], file=sys.stderr)
            return 1
        count += 1
    print(f"{count} sets of NIST's file reproduced")
    return 0


def custom_vectors() -> str:
    state = 0x452821E638D01377

    def rnd(n: int) -> bytes:
        nonlocal state
        out = bytearray()
        for _ in range(n):
            state = (state * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
            out.append(state >> 56)
        return bytes(out)

    lines = []
    # (bytes the port's source gives, the lengths asked for after the next seed was drawn)
    for noise_len, lengths in ((0, (8, 8, 1, 16)), (32, (8, 256, 3)), (16, (1, 1, 1, 255)), (0, (256, 256)), (7, (32, 33, 31))):
        seed, noise = rnd(32), rnd(noise_len)
        drbg = HmacDrbg(seed + noise)
        next_seed = drbg.generate(32)
        outputs = [drbg.generate(n) for n in lengths]
        lines.append(f'    {{ "{seed.hex()}", "{noise.hex()}", "{next_seed.hex()}", {len(lengths)}, {{ ' +
                     ", ".join(str(n) for n in lengths) + " }, {\n" + ",\n".join(f'        "{o.hex()}"' for o in outputs) + " } },")
    return C_HEADER + "/* Made by tests/drbg_reference.py: a stored seed, what the source gave, the next seed, then requests as a card makes them. */\n" + \
        "\n".join(lines) + "\n"


def main() -> int:
    _self_check()
    if len(sys.argv) > 2 and sys.argv[1] == "--cavp":
        return cavp(sys.argv[2])
    text = custom_vectors()
    if len(sys.argv) > 1:
        if open(sys.argv[1], encoding="utf-8").read() != text:
            print(f"{sys.argv[1]} is not what tests/drbg_reference.py makes", file=sys.stderr)
            return 1
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
