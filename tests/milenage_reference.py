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

"""Milenage a second time, for the tests: 3GPP TS 35.206 v19 clause 4.1 on bit strings.

The block cipher is written out here from NIST FIPS 197 (update 1), so that nothing of this
file is shared with the card's code or its crypto library. Run as a script it checks itself
against two test sets of the cipher (3GPP TS 35.207 v19 clause 3.4 and TS 35.208 v19 clause
3.3.1), then prints the vectors with constants of its own choosing that tests/test_milenage.c
includes:

    milenage_reference.py             the vectors, as a C initializer
    milenage_reference.py <file>      exit status 1 when <file> is not exactly those vectors
"""
from __future__ import annotations

import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)


def _xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _mul(a: int, b: int) -> int:
    out = 0
    while b:
        if b & 1:
            out ^= a
        a = _xtime(a)
        b >>= 1
    return out


def _sbox() -> list[int]:
    # FIPS 197 clause 5.1.1: the multiplicative inverse in GF(2^8), then the affine transformation.
    box = []
    for x in range(256):
        inv = 0
        if x:
            inv = next(y for y in range(1, 256) if _mul(x, y) == 1)
        s = inv
        for shift in range(1, 5):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        box.append(s ^ 0x63)
    return box


SBOX = _sbox()


def aes128_encrypt(key: bytes, block: bytes) -> bytes:
    """FIPS 197 clause 5.1 (Cipher) with the key expansion of clause 5.2, for Nk = 4."""
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = [SBOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= rcon
            rcon = _xtime(rcon)
        words.append([a ^ b for a, b in zip(words[i - 4], temp)])
    state = [b ^ k for b, k in zip(block, sum(words[0:4], []))]
    for rnd in range(1, 11):
        state = [SBOX[b] for b in state]
        # ShiftRows: the state is column by column, byte r of column c at 4c + r.
        state = [state[(4 * ((c + r) % 4)) + r] for c in range(4) for r in range(4)]
        if rnd != 10:
            mixed = []
            for c in range(4):
                col = state[4 * c:4 * c + 4]
                mixed += [_mul(col[r], 2) ^ _mul(col[(r + 1) % 4], 3) ^ col[(r + 2) % 4] ^ col[(r + 3) % 4] for r in range(4)]
            state = mixed
        state = [b ^ k for b, k in zip(state, sum(words[4 * rnd:4 * rnd + 4], []))]
    return bytes(state)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _rot(x: bytes, r: int) -> bytes:
    """rot(x, r): y = x[r] || ... || x[127] || x[0] || ... || x[r-1], on the 128 bits as one number."""
    value = int.from_bytes(x, "big")
    r %= 128
    return (((value << r) | (value >> (128 - r))) & ((1 << 128) - 1)).to_bytes(16, "big")


DEFAULT_R = (64, 0, 32, 64, 96)
DEFAULT_C = tuple((1 << i >> 1).to_bytes(16, "big") for i in range(5))


def opc_from(k: bytes, op: bytes) -> bytes:
    return _xor(op, aes128_encrypt(k, op))


def milenage(k: bytes, opc: bytes, rand: bytes, sqn: bytes, amf: bytes, r=DEFAULT_R, c=DEFAULT_C) -> dict[str, bytes]:
    temp = aes128_encrypt(k, _xor(rand, opc))
    in1 = (sqn + amf) * 2
    out1 = _xor(aes128_encrypt(k, _xor(_xor(temp, _rot(_xor(in1, opc), r[0])), c[0])), opc)
    out = [_xor(aes128_encrypt(k, _xor(_rot(_xor(temp, opc), r[i]), c[i])), opc) for i in range(1, 5)]
    return {"f1": out1[:8], "f1*": out1[8:], "f2": out[0][8:], "f5": out[0][:6], "f3": out[1], "f4": out[2], "f5*": out[3][:6]}


def _self_check() -> None:
    # 3GPP TS 35.207 v19 clause 3.4, Test Set 2 of the cipher.
    assert aes128_encrypt(bytes.fromhex("0396eb317b6d1c36f19c1c84cd6ffd16"), bytes.fromhex("93cc3640c5d6a521d81235bd0882bf0a")) == \
        bytes.fromhex("009a9e0996561525f611667bbf79e226")
    # 3GPP TS 35.208 v19 clause 3.3.1, Set 1 of the cipher (given there in binary).
    assert aes128_encrypt(bytes.fromhex("465b5ce8b199b49faa5f0a2ee238a6bc"), bytes.fromhex("ee36f7cf037d37d3692f7f0399e7949a")) == \
        bytes.fromhex("9e2980c59739da67b136355e3cede6a2")
    assert DEFAULT_C[0] == bytes(16) and DEFAULT_C[1][-1] == 1 and DEFAULT_C[4][-1] == 8


def custom_vectors() -> str:
    """Twelve cases with constants a profile could bring: every rotation amount class, c of any shape."""
    state = 0x2B7E151628AED2A6

    def rnd(n: int) -> bytes:
        nonlocal state
        out = bytearray()
        for _ in range(n):
            state = (state * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
            out.append(state >> 56)
        return bytes(out)

    rotations = [(0, 1, 7, 8, 9), (127, 126, 120, 119, 65), (64, 0, 32, 64, 96), (5, 5, 5, 5, 5), (63, 33, 17, 3, 111),
                 (8, 16, 24, 40, 48), (1, 2, 3, 4, 6), (100, 101, 102, 103, 104), (31, 32, 33, 95, 97), (72, 80, 88, 104, 112),
                 (15, 16, 17, 47, 49), (127, 0, 127, 0, 64)]
    lines = []
    for r in rotations:
        k, opc, rand, sqn, amf = rnd(16), rnd(16), rnd(16), rnd(6), rnd(2)
        c = tuple(rnd(16) for _ in range(5))
        v = milenage(k, opc, rand, sqn, amf, r, c)
        fields = [k.hex(), opc.hex(), rand.hex(), sqn.hex(), amf.hex(), bytes(r).hex(), b"".join(c).hex(),
                  v["f1"].hex(), v["f1*"].hex(), v["f2"].hex(), v["f5"].hex(), v["f3"].hex(), v["f4"].hex(), v["f5*"].hex()]
        lines.append("    { " + ", ".join(f'"{f}"' for f in fields) + " },")
    return C_HEADER + "/* Made by tests/milenage_reference.py: constants of its own choosing, answers of the second implementation. */\n" + \
        "\n".join(lines) + "\n"


def main() -> int:
    _self_check()
    text = custom_vectors()
    if len(sys.argv) > 1:
        if open(sys.argv[1], encoding="utf-8").read() != text:
            print(f"{sys.argv[1]} is not what tests/milenage_reference.py makes", file=sys.stderr)
            return 1
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
