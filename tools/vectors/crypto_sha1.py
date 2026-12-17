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

"""UrdOS vectors: SHA-1, a hash kept open, HMAC over pieces and the PRF of RFC 4187 Appendix A
(core/src/crypto_sha1.c), from Python's hashlib and hmac, which share nothing with the card's crypto library.

The PRF (FIPS 186-2 change notice 1, Algorithm 1, without "mod q", as RFC 4187 Appendix A cites it) needs the SHA-1
compression function alone, G(t, c) of FIPS 186-2 Appendix 3.3, which hashlib does not give: it is written out here
from FIPS 180-4 section 6.1.2 and held first to hashlib on messages of one block (a message that pads to one block is
G of its padded block), so that what the PRF stands on is anchored to the outside implementation.

Usage: crypto_sha1.py              the vectors, as C initializers (tests/vectors/crypto_sha1.inc)
       crypto_sha1.py --check <f>  exit status 1 when <f> is not exactly those vectors
"""
from __future__ import annotations

import hashlib
import hmac
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

MASK = 0xFFFFFFFF
H0 = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK


def compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    """FIPS 180-4 section 6.1.2, steps 1 to 4, on one 512-bit block."""
    w = [int.from_bytes(block[4 * t:4 * t + 4], "big") for t in range(16)]
    for t in range(16, 80):
        w.append(_rotl(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1))
    a, b, c, d, e = state
    for t in range(80):
        if t < 20:
            f, k = (b & c) ^ (~b & d), 0x5A827999
        elif t < 40:
            f, k = b ^ c ^ d, 0x6ED9EBA1
        elif t < 60:
            f, k = (b & c) ^ (b & d) ^ (c & d), 0x8F1BBCDC
        else:
            f, k = b ^ c ^ d, 0xCA62C1D6
        temp = (_rotl(a, 5) + (f & MASK) + e + k + w[t]) & MASK
        a, b, c, d, e = temp, a, _rotl(b, 30), c, d
    return tuple((x + y) & MASK for x, y in zip(state, (a, b, c, d, e)))


def g_function(xval: bytes) -> bytes:
    """G(t, c): t the SHA-1 initial value, c = XVAL padded with zeros to 512 bits, no length appended."""
    return b"".join(x.to_bytes(4, "big") for x in compress(H0, xval + bytes(64 - len(xval))))


def self_check() -> None:
    """The compression against hashlib: SHA-1 of an m of at most 55 octets is G over m | 80 | zeros | length."""
    for m in (b"", b"abc", bytes(range(55))):
        padded = m + b"\x80" + bytes(55 - len(m)) + (8 * len(m)).to_bytes(8, "big")
        got = b"".join(x.to_bytes(4, "big") for x in compress(H0, padded))
        if got != hashlib.sha1(m).digest():
            raise SystemExit("the SHA-1 compression does not match hashlib")


def prf(xkey: bytes, length: int) -> bytes:
    """RFC 4187 Appendix A: b = 160, XSEED_j = 0; x_j = w_0 | w_1."""
    key = int.from_bytes(xkey, "big")
    out = b""
    while len(out) < length:
        w = g_function(key.to_bytes(20, "big"))
        key = (1 + key + int.from_bytes(w, "big")) % (1 << 160)
        out += w
    return out[:length]


def c_bytes(data: bytes) -> str:
    return "{ " + ", ".join(f"0x{b:02X}u" for b in data) + " }" if data else "{ 0 }"


def pattern(n: int, seed: int) -> bytes:
    return bytes((seed + 7 * i + (i >> 3)) & 0xFF for i in range(n))


def vectors() -> str:
    self_check()
    lines = [C_HEADER + "/* Written by tools/vectors/crypto_sha1.py from hashlib and hmac; do not edit. */"]
    # SHA-1 of messages around the padding's edges (55, 56, 63, 64, 65 octets) and over several blocks.
    lines.append("static const struct { uint16_t len; uint8_t seed; uint8_t digest[20]; } SHA1_CASES[] = {")
    for n, seed in ((0, 0), (3, 0x61), (55, 1), (56, 2), (63, 3), (64, 4), (65, 5), (119, 6), (128, 7), (1000, 8)):
        lines.append(f"    {{ {n}u, 0x{seed:02X}u, {c_bytes(hashlib.sha1(pattern(n, seed)).digest())} }},")
    lines.append("};")
    # The stream: SHA-1 and SHA-256 of a message added in pieces of the sizes given (the same message as one).
    lines.append("static const struct { uint8_t kind; uint16_t len; uint8_t seed; uint8_t digest[32]; } STREAM_CASES[] = {")
    for kind, n, seed in ((1, 0, 9), (1, 130, 10), (2, 0, 11), (2, 130, 12), (2, 300, 13)):
        h = hashlib.sha1 if kind == 1 else hashlib.sha256
        d = h(pattern(n, seed)).digest()
        lines.append(f"    {{ {kind}u, {n}u, 0x{seed:02X}u, {c_bytes(d + bytes(32 - len(d)))} }},")
    lines.append("};")
    # HMAC: keys of 0, 16, 20, 64, 65 and 131 octets; the text pattern(n) with `zeros` octets set to zero at `at`.
    lines.append("static const struct { uint8_t kind; uint8_t key_len; uint8_t key_seed; uint16_t len; uint8_t seed; uint16_t at; uint16_t zeros;"
                 " uint8_t mac[32]; } HMAC_CASES[] = {")
    for kind in (1, 2):
        for key_len, n, at, zeros in ((0, 0, 0, 0), (16, 40, 20, 16), (20, 100, 0, 0), (64, 64, 63, 1), (65, 3, 0, 3), (131, 200, 150, 50)):
            key = pattern(key_len, 0x30 + key_len)
            text = bytearray(pattern(n, 0x40 + n % 256))
            text[at:at + zeros] = bytes(zeros)
            mac = hmac.new(key, bytes(text), hashlib.sha1 if kind == 1 else hashlib.sha256).digest()
            lines.append(f"    {{ {kind}u, {key_len}u, 0x{0x30 + key_len:02X}u, {n}u, 0x{(0x40 + n % 256) & 0xFF:02X}u, {at}u, {zeros}u, "
                         f"{c_bytes(mac + bytes(32 - len(mac)))} }},")
    lines.append("};")
    # The PRF: 160 octets (K_encr, K_aut, MSK, EMSK of a full authentication, RFC 4187 clause 7) of three seed-keys.
    lines.append("static const struct { uint8_t xkey[20]; uint8_t out[160]; } PRF_CASES[] = {")
    for xkey in (bytes(20), bytes([0xFF] * 20), hashlib.sha1(b"0555444333222111" + pattern(32, 0x55)).digest()):
        lines.append(f"    {{ {c_bytes(xkey)}, {c_bytes(prf(xkey, 160))} }},")
    lines.append("};")
    return "\n".join(lines) + "\n"


def main() -> int:
    text = vectors()
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        with open(sys.argv[2], encoding="utf-8") as f:
            if f.read() != text:
                print("tests/vectors/crypto_sha1.inc is not what tools/vectors/crypto_sha1.py writes")
                return 1
        print("crypto_sha1.inc: as written")
        return 0
    if len(sys.argv) != 1:
        print(__doc__)
        return 2
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
