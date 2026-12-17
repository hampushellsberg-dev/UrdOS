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

"""UrdOS tests: a second implementation of the DEA and TDEA (NIST SP 800-67 Rev. 2), sharing no code with the
card's (core/src/crypto_des.c, the pinned library's des.c). Its tables are read by script from the library's pages
of SP 800-67 Rev. 2 (IP and IP-1 page 13, E page 15, S1 to S8 pages 21 and 22, P page 22, PC-1 and the left shifts
pages 25 and 26, PC-2 page 26), each checked for what it must be (a permutation, rows of 0 to 15) before it is
used. The modes built on it: ECB, CBC with the chaining value zero, the full triple DES MAC (ISO 9797-1 MAC
Algorithm 1, GPCS v2.4 clause B.1.2.1) and the Retail MAC (MAC Algorithm 3, clause B.1.2.2). tests/tdea_vectors.py
holds it to SP 800-20's known answers and to the venv's cryptography package and pycryptodome.
"""
from __future__ import annotations

import pathlib
import re


def _lines(library: pathlib.Path, first: int, last: int) -> list[str]:
    out: list[str] = []
    for n in range(first, last + 1):
        out += (library / "NIST.SP.800-67r2" / "pages" / f"page-{n:03d}.md").read_text().splitlines()
    return [line.strip() for line in out]


def _numbers_after(lines: list[str], marker, count: int, per_line: int | None = None) -> list[int]:
    """The integers of the all-number lines after the first line `marker` accepts, until `count` are read. A line of one
    number alone is a page number and skipped; with `per_line` only lines of that many numbers are taken."""
    at = next(i for i, line in enumerate(lines) if marker(line))
    got: list[int] = []
    for line in lines[at + 1:]:
        if len(got) >= count:
            break
        if not re.fullmatch(r"[0-9 ]+", line or "x"):
            continue
        values = [int(v) for v in line.split()]
        if len(values) <= 1 or (per_line is not None and len(values) != per_line):
            continue
        got += values
    assert len(got) == count, (count, len(got))
    return got


class Tables:
    def __init__(self, library: pathlib.Path):
        early = _lines(library, 13, 16)
        sboxes = _lines(library, 21, 22)
        late = _lines(library, 25, 26)
        self.ip = _numbers_after(early, lambda s: s == "IP", 64)
        self.ip_inv = _numbers_after(early, lambda s: s == "IP-1", 64)
        self.e = _numbers_after(early, lambda s: "E BIT-SELECTION" in s, 48)
        self.s = [_numbers_after(sboxes, lambda s, k=k: s == f"S{k}", 64) for k in range(1, 9)]
        self.p = _numbers_after(sboxes, lambda s: s.startswith("The primitive function P"), 32)
        self.pc1 = _numbers_after(late, lambda s: s == "PC-1", 56)
        shifts = _numbers_after(late, lambda s: "schedule of left shifts" in s, 32, per_line=2)
        assert shifts[0::2] == list(range(1, 17)), shifts
        self.shifts = shifts[1::2]
        self.pc2 = _numbers_after(late, lambda s: s == "PC-2", 48)
        # What each table must be (clauses 2.1 and 2.2, Appendix A).
        assert sorted(self.ip) == list(range(1, 65)) and sorted(self.ip_inv) == list(range(1, 65))
        assert all(self.ip_inv[self.ip[i] - 1] == i + 1 for i in range(64)), "IP-1 is the inverse of IP"
        assert sorted(set(self.e)) == list(range(1, 33)) and len(self.e) == 48
        assert all(sorted(box[16 * r:16 * r + 16]) == list(range(16)) for box in self.s for r in range(4))
        assert sorted(self.p) == list(range(1, 33))
        assert len(set(self.pc1)) == 56 and all(v % 8 != 0 for v in self.pc1), "PC-1 leaves the parity bits out"
        assert len(set(self.pc2)) == 48 and all(1 <= v <= 56 for v in self.pc2)
        assert sum(self.shifts) == 28


def _bits(data: bytes) -> list[int]:
    return [(data[i // 8] >> (7 - i % 8)) & 1 for i in range(8 * len(data))]


def _bytes(bits: list[int]) -> bytes:
    return bytes(sum(bits[8 * i + j] << (7 - j) for j in range(8)) for i in range(len(bits) // 8))


class Dea:
    """Clause 2: the DEA forward (F) and inverse (I) transformations of one 64-bit block under one 64-bit key."""

    def __init__(self, tables: Tables):
        self.t = tables

    def subkeys(self, key: bytes) -> list[list[int]]:
        k = _bits(key)
        cd = [k[v - 1] for v in self.t.pc1]
        c, d = cd[:28], cd[28:]
        out = []
        for n in range(16):
            s = self.t.shifts[n]
            c, d = c[s:] + c[:s], d[s:] + d[:s]
            out.append([(c + d)[v - 1] for v in self.t.pc2])
        return out

    def _f(self, r: list[int], k: list[int]) -> list[int]:
        x = [r[v - 1] ^ k[i] for i, v in enumerate(self.t.e)]
        out: list[int] = []
        for j in range(8):
            b = x[6 * j:6 * j + 6]
            row, col = 2 * b[0] + b[5], 8 * b[1] + 4 * b[2] + 2 * b[3] + b[4]
            v = self.t.s[j][16 * row + col]
            out += [(v >> (3 - i)) & 1 for i in range(4)]
        return [out[v - 1] for v in self.t.p]

    def block(self, key: bytes, data: bytes, inverse: bool = False) -> bytes:
        assert len(key) == 8 and len(data) == 8
        ks = self.subkeys(key)
        if inverse:
            ks = ks[::-1]
        b = _bits(data)
        b = [b[v - 1] for v in self.t.ip]
        left, right = b[:32], b[32:]
        for n in range(16):
            left, right = right, [a ^ c for a, c in zip(left, self._f(right, ks[n]))]
        pre = right + left
        return _bytes([pre[v - 1] for v in self.t.ip_inv])


class Tdea:
    """Clause 3.1, and the modes the card builds on it."""

    def __init__(self, library: pathlib.Path):
        self.dea = Dea(Tables(library))

    @staticmethod
    def _keys(key: bytes) -> tuple[bytes, bytes, bytes]:
        assert len(key) in (16, 24)
        return key[0:8], key[8:16], key[16:24] if len(key) == 24 else key[0:8]

    def forward(self, key: bytes, data: bytes) -> bytes:
        k1, k2, k3 = self._keys(key)
        return self.dea.block(k3, self.dea.block(k2, self.dea.block(k1, data), inverse=True))

    def inverse(self, key: bytes, data: bytes) -> bytes:
        k1, k2, k3 = self._keys(key)
        return self.dea.block(k1, self.dea.block(k2, self.dea.block(k3, data, inverse=True)), inverse=True)

    def ecb(self, key: bytes, data: bytes, decrypt: bool = False) -> bytes:
        assert len(data) % 8 == 0
        op = self.inverse if decrypt else self.forward
        return b"".join(op(key, data[i:i + 8]) for i in range(0, len(data), 8))

    def cbc(self, key: bytes, data: bytes, decrypt: bool = False) -> bytes:
        assert len(data) % 8 == 0
        chain, out = bytes(8), b""
        for i in range(0, len(data), 8):
            blk = data[i:i + 8]
            if decrypt:
                out += bytes(a ^ b for a, b in zip(self.inverse(key, blk), chain))
                chain = blk
            else:
                chain = self.forward(key, bytes(a ^ b for a, b in zip(blk, chain)))
                out += chain
        return out

    @staticmethod
    def pad(msg: bytes, method_80: bool) -> bytes:
        """GPCS v2.4 clause B.1.3 ('80', then '00's to a whole block), or TS 102 225 v18.0.0 clause 5.1.3.1 ('00's only
        where a block is not whole; an empty message is one block of '00's)."""
        if method_80:
            msg = msg + b"\x80"
        elif not msg:
            return bytes(8)
        return msg + bytes(-len(msg) % 8)

    def mac(self, key: bytes, msg: bytes, method_80: bool) -> bytes:
        return self.cbc(key, self.pad(msg, method_80))[-8:]

    def retail_mac(self, key: bytes, msg: bytes) -> bytes:
        assert len(key) == 16
        k1, k2 = key[:8], key[8:]
        chain = bytes(8)
        data = self.pad(msg, True)
        for i in range(0, len(data), 8):
            chain = self.dea.block(k1, bytes(a ^ b for a, b in zip(data[i:i + 8], chain)))
        return self.dea.block(k1, self.dea.block(k2, chain, inverse=True))

    def kcv(self, key: bytes) -> bytes:
        return self.forward(key, bytes(8))[:3]
