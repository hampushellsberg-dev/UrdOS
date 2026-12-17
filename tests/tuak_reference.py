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

"""Tuak a second time, for the tests: 3GPP TS 35.231 v19 clause 6 on bit strings.

The input IN and the output OUT are built here bit by bit as the clause writes them, with none
of the byte arithmetic of the card's code. The permutation is written out from Annex C of that
document and checked against Python's own SHA-3: SHA3-256 made from this permutation (FIPS 202
clause 6.1, a sponge of rate 1088 with the suffix "01") has to give hashlib's digests.

    tuak_reference.py             the vectors tests/test_tuak.c includes, as a C initializer
    tuak_reference.py <file>      exit status 1 when <file> is not exactly those vectors
"""
from __future__ import annotations

import hashlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

# "(t + 1)(t + 2)/2" of Annex C, by y then x.
ROTATION = [[0, 1, 62, 28, 27], [36, 44, 6, 55, 20], [3, 10, 43, 25, 39], [41, 45, 15, 21, 8], [18, 2, 61, 56, 14]]
MASK = (1 << 64) - 1


def _round_constants() -> list[int]:
    # rc[t] = (x^t mod x^8 + x^6 + x^5 + x^4 + 1) mod x; RC[ir] has rc[j + 7 ir] at bit 2^j - 1.
    out = []
    register = 1
    for _ in range(24):
        constant = 0
        for j in range(7):
            if register & 1:
                constant |= 1 << ((1 << j) - 1)
            register <<= 1
            if register & 0x100:
                register ^= 0x171
        out.append(constant)
    return out


RC = _round_constants()


def keccak_f(state: bytes) -> bytes:
    a = [[int.from_bytes(state[8 * (5 * y + x):8 * (5 * y + x) + 8], "little") for y in range(5)] for x in range(5)]

    def rot(v: int, n: int) -> int:
        return ((v << n) | (v >> (64 - n))) & MASK if n else v

    for rnd in range(24):
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rot(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = rot(a[x][y], ROTATION[y][x])
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & MASK & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= RC[rnd]
    return b"".join(a[x][y].to_bytes(8, "little") for y in range(5) for x in range(5))


def _sha3_256(message: bytes) -> bytes:
    rate = 136
    padded = bytearray(message) + b"\x06" + bytes((-len(message) - 2) % rate) + b"\x80" if (len(message) + 1) % rate else \
        bytearray(message) + b"\x86"
    state = bytes(200)
    for at in range(0, len(padded), rate):
        block = bytes(padded[at:at + rate]) + bytes(200 - rate)
        state = keccak_f(bytes(s ^ b for s, b in zip(state, block)))
    return state[:32]


def _bits(value: bytes) -> list[int]:
    """A value as the specification indexes it: bit 0 is the most significant bit of its first byte."""
    return [(byte >> (7 - i)) & 1 for byte in value for i in range(8)]


def _unbits(bits: list[int]) -> bytes:
    return bytes(sum(bit << (7 - i) for i, bit in enumerate(bits[at:at + 8])) for at in range(0, len(bits), 8))


def _permute(in_bits: list[int], iterations: int) -> list[int]:
    # IN[8j] is the least significant bit of byte j (TS 35.233 v19 clause 5.2).
    state = bytes(sum(in_bits[8 * j + i] << i for i in range(8)) for j in range(200))
    for _ in range(iterations):
        state = keccak_f(state)
    return [(state[j] >> i) & 1 for j in range(200) for i in range(8)]


ALGONAME = _bits(b"TUAK1.0")
CODE = {32: [0, 0, 0], 64: [0, 0, 1], 128: [0, 1, 0], 256: [1, 0, 0]}


def _input(top: bytes, instance: list[int], k: bytes, rand: bytes | None = None, amf: bytes | None = None, sqn: bytes | None = None) -> list[int]:
    bits = [0] * 1600
    t, kb = _bits(top), _bits(k)
    for i in range(256):
        bits[i] = t[255 - i]
    for i in range(8):
        bits[256 + i] = instance[7 - i]
    for i in range(56):
        bits[264 + i] = ALGONAME[55 - i]
    if rand is not None:
        r = _bits(rand)
        for i in range(128):
            bits[320 + i] = r[127 - i]
    if amf is not None and sqn is not None:
        a, s = _bits(amf), _bits(sqn)
        for i in range(16):
            bits[448 + i] = a[15 - i]
        for i in range(48):
            bits[464 + i] = s[47 - i]
    for i in range(len(kb)):
        bits[512 + i] = kb[len(kb) - 1 - i]
    for i in range(768, 773):
        bits[i] = 1
    bits[1087] = 1
    return bits


def _take(out: list[int], high: int, low: int) -> bytes:
    """X[0] .. X[n] = OUT[high] .. OUT[low]."""
    return _unbits([out[i] for i in range(high, low - 1, -1)])


def topc_from(k: bytes, top: bytes, iterations: int = 1) -> bytes:
    instance = [0] * 7 + [1 if len(k) == 32 else 0]
    return _take(_permute(_input(top, instance, k), iterations), 255, 0)


def tuak(k: bytes, topc: bytes, rand: bytes, sqn: bytes, amf: bytes, mac: int, res: int, ck: int, ik: int, iterations: int = 1) -> dict[str, bytes]:
    long_key = 1 if len(k) == 32 else 0
    out = {}
    for name, first in (("f1", 0), ("f1*", 1)):
        o = _permute(_input(topc, [first, 0] + CODE[mac] + [0, 0, long_key], k, rand, amf, sqn), iterations)
        out[name] = _take(o, mac - 1, 0)
    o = _permute(_input(topc, [0, 1] + CODE[res] + [1 if ck == 256 else 0, 1 if ik == 256 else 0, long_key], k, rand), iterations)
    out["f2"] = _take(o, res - 1, 0)
    out["f3"] = _take(o, 255 + ck, 256)
    out["f4"] = _take(o, 511 + ik, 512)
    out["f5"] = _take(o, 815, 768)
    o = _permute(_input(topc, [1, 1, 0, 0, 0, 0, 0, long_key], k, rand), iterations)
    out["f5*"] = _take(o, 815, 768)
    return out


def _self_check() -> None:
    state = 0x9E3779B97F4A7C15
    for length in (0, 1, 55, 135, 136, 137, 271, 272, 400):
        message = bytearray()
        for _ in range(length):
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK
            message.append(state >> 56)
        assert _sha3_256(bytes(message)) == hashlib.sha3_256(bytes(message)).digest(), length
    # 3GPP TS 35.233 v19 clause 6.3, test set 1.
    k = bytes.fromhex("abababababababababababababababab")
    topc = topc_from(k, bytes.fromhex("55" * 32))
    assert topc == bytes.fromhex("bd04d9530e87513c5d837ac2ad954623a8e2330c115305a73eb45d1f40cccbff")
    v = tuak(k, topc, bytes.fromhex("42" * 16), bytes.fromhex("111111111111"), bytes.fromhex("ffff"), 64, 32, 128, 128)
    assert v["f1"] == bytes.fromhex("f9a54e6aeaa8618d") and v["f2"] == bytes.fromhex("657acd64") and v["f5*"] == bytes.fromhex("e7af6b3d0e38")


def custom_vectors() -> str:
    """Every length of every value at least once, with one, two and three applications of the permutation.

    New shapes go to the end of the list: the values of a row depend on the rows before it.
    """
    state = 0x243F6A8885A308D3

    def rnd(n: int) -> bytes:
        nonlocal state
        out = bytearray()
        for _ in range(n):
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK
            out.append(state >> 56)
        return bytes(out)

    shapes = [(128, 64, 32, 128, 128, 1), (128, 128, 64, 256, 128, 1), (128, 256, 128, 128, 256, 2), (128, 64, 256, 256, 256, 3),
              (256, 64, 32, 128, 128, 1), (256, 128, 64, 128, 256, 2), (256, 256, 128, 256, 128, 1), (256, 256, 256, 256, 256, 3),
              (256, 64, 128, 256, 256, 1), (128, 128, 256, 128, 128, 2),
              # The lengths the command takes (3GPP TS 33.102 v19.1 clause 6.3.7), which tests/test_aka_tuak.c runs through AUTHENTICATE.
              (256, 64, 128, 128, 128, 2), (128, 64, 64, 128, 128, 3), (256, 64, 64, 128, 128, 1), (128, 64, 128, 128, 128, 1)]
    lines = []
    for key_bits, mac, res, ck, ik, iterations in shapes:
        k, topc, rand, sqn, amf = rnd(key_bits // 8), rnd(32), rnd(16), rnd(6), rnd(2)
        v = tuak(k, topc, rand, sqn, amf, mac, res, ck, ik, iterations)
        fields = [k.hex(), rand.hex(), sqn.hex(), amf.hex(), "", topc.hex(), v["f1"].hex(), v["f1*"].hex(), v["f2"].hex(), v["f3"].hex(),
                  v["f4"].hex(), v["f5"].hex(), v["f5*"].hex()]
        lines.append("    { " + ", ".join(f'"{f}"' for f in fields) + f", {key_bits}, {mac}, {ck}, {ik}, {res}, {iterations} }},")
    return C_HEADER + "/* Made by tests/tuak_reference.py: lengths in every combination it lists, answers of the second implementation. */\n" + \
        "\n".join(lines) + "\n"


def main() -> int:
    _self_check()
    text = custom_vectors()
    if len(sys.argv) > 1:
        if open(sys.argv[1], encoding="utf-8").read() != text:
            print(f"{sys.argv[1]} is not what tests/tuak_reference.py makes", file=sys.stderr)
            return 1
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
