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

"""UrdOS test: FRP256V1, the third curve of SGP.22 v2.7 clause 2.6.7.1 (v3.1 clause 4.5.2.1.1), as a second
implementation that shares no code with the card's (core/src/rsp_pki.c reaches it through the crypto library's generic
short-Weierstrass code with a = -3).

The domain parameters are ANSSI's ("Avis relatif aux parametres de courbes elliptiques definis par l'Etat
francais", JORF n 0241 du 16 octobre 2011, SGP.23-2 v3.1 reference [9]). That publication is not in the
library: the values here are a transcription, and run as a script this file holds them to what makes them
one curve of prime order with this base point (p and n prime by Miller-Rabin with 64 bases, a = p - 3,
the discriminant not 0, G on the curve, n G the point at infinity, n in the Hasse interval of p and above
4 sqrt(p), so that the group of the curve is the group of G). A digit changed in any of p, b, Gx, Gy or n
fails at least one of these. This file does not compare the values with the publication itself.

Used by tools/vectors/rsp_v3.py and tools/vectors/rsp_pki.py for keys, points and signatures on the curve; its own
signatures are verified here against FIPS 186-5 clause 6.4.2 written out again, and its ECDH against the commutativity
of the multiplication.

Usage: frp256v1.py         (exit 0 when every property holds)
"""
from __future__ import annotations

import hashlib
import math
import random
import sys

P = 0xF1FD178C0B3AD58F10126DE8CE42435B3961ADBCABC8CA6DE8FCF353D86E9C03
A = 0xF1FD178C0B3AD58F10126DE8CE42435B3961ADBCABC8CA6DE8FCF353D86E9C00
B = 0xEE353FCA5428A9300D4ABA754A44C00FDFEC0C9AE4B1A1803075ED967B7BB73F
GX = 0xB6B3D4C356C139EB31183D4749D423958C27D2DCAF98B70164C97A2DD98F5CFF
GY = 0x6142E0F7C8B204911F9271F0F3ECEF8C2701C307E8E4C9E183115A1554062CFB
N = 0xF1FD178C0B3AD58F10126DE8CE42435B53DC67E140D2BF941FFDD459C6D655E1
G = (GX, GY)
# SGP.22 v2.7 clause 4.5.2.1.1: "iso(1) member-body(2) fr(250) type-org(1) 223 101 256 1".
OID = "1.2.250.1.223.101.256.1"


def probably_prime(m: int) -> bool:
    if m < 2:
        return False
    d, s = m - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    bases = random.Random(20111016)
    for _ in range(64):
        x = pow(bases.randrange(2, m - 1), d, m)
        if x in (1, m - 1):
            continue
        for _ in range(s - 1):
            x = x * x % m
            if x == m - 1:
                break
        else:
            return False
    return True


def on_curve(pt) -> bool:
    if pt is None:
        return False
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % P == 0:
        return None
    if p1 == p2:
        slope = (3 * p1[0] * p1[0] + A) * pow(2 * p1[1], -1, P) % P
    else:
        slope = (p2[1] - p1[1]) * pow(p2[0] - p1[0], -1, P) % P
    x = (slope * slope - p1[0] - p2[0]) % P
    return x, (slope * (p1[0] - x) - p1[1]) % P


def mul(k: int, pt):
    result = None
    while k:
        if k & 1:
            result = add(result, pt)
        pt = add(pt, pt)
        k >>= 1
    return result


def encode(pt, compressed: bool = False) -> bytes:
    """SEC 1 v2 section 2.3.3."""
    x = pt[0].to_bytes(32, "big")
    if compressed:
        return bytes([0x02 | (pt[1] & 1)]) + x
    return b"\x04" + x + pt[1].to_bytes(32, "big")


def decode(octets: bytes):
    """SEC 1 v2 section 2.3.4; p = 3 mod 4, so a square root is w^((p + 1) / 4)."""
    if len(octets) == 65 and octets[0] == 4:
        pt = (int.from_bytes(octets[1:33], "big"), int.from_bytes(octets[33:], "big"))
        return pt if on_curve(pt) else None
    if len(octets) == 33 and octets[0] in (2, 3):
        x = int.from_bytes(octets[1:], "big")
        if x >= P:
            return None
        w = (x * x * x + A * x + B) % P
        y = pow(w, (P + 1) // 4, P)
        if y * y % P != w:
            return None
        if (y & 1) != (octets[0] & 1):
            y = P - y
        return x, y
    return None


def private_key(label: str) -> int:
    """A key in 1 to n - 1 from a label, so that every run makes the same."""
    return int.from_bytes(hashlib.sha256(b"urdos frp256v1|" + label.encode()).digest(), "big") % (N - 1) + 1


def public_key(d: int) -> bytes:
    return encode(mul(d, G))


def sign(d: int, message: bytes, k: int) -> bytes:
    """FIPS 186-5 clause 6.4.1 with the secret number given; R || S of 32 octets each."""
    e = int.from_bytes(hashlib.sha256(message).digest(), "big")
    r = mul(k, G)[0] % N
    s = pow(k, -1, N) * (e + r * d) % N
    if r == 0 or s == 0:
        raise ValueError("choose another k")
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """FIPS 186-5 clause 6.4.2."""
    q = decode(public)
    if q is None or len(signature) != 64:
        return False
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    if not (1 <= r < N and 1 <= s < N):
        return False
    e = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, N)
    pt = add(mul(e * w % N, G), mul(r * w % N, q))
    return pt is not None and pt[0] % N == r


def shared_secret(d: int, public: bytes) -> bytes:
    """BSI TR-03111 v2.1 clause 4.3.1: the x coordinate of d Q."""
    return mul(d, decode(public))[0].to_bytes(32, "big")


def properties() -> list[str]:
    found = []
    if not probably_prime(P):
        found.append("p is not prime")
    if not probably_prime(N):
        found.append("n is not prime")
    if A != P - 3:
        found.append("a is not p - 3")
    if P % 4 != 3:
        found.append("p is not 3 modulo 4")
    if (4 * A ** 3 + 27 * B * B) % P == 0:
        found.append("the discriminant is 0: no elliptic curve")
    if not on_curve(G):
        found.append("G is not on the curve")
    if mul(N, G) is not None:
        found.append("n G is not the point at infinity")
    if abs(P + 1 - N) > 2 * math.isqrt(P) + 1:
        found.append("n is outside the Hasse interval")
    if N <= 4 * math.isqrt(P) + 4:
        found.append("n is not above 4 sqrt(p): the curve's group could be larger than G's")
    d1, d2 = private_key("one"), private_key("two")
    if shared_secret(d1, public_key(d2)) != shared_secret(d2, public_key(d1)):
        found.append("d1 (d2 G) is not d2 (d1 G)")
    message = b"urdos frp256v1 self test"
    signature = sign(d1, message, private_key("k"))
    if not verify(public_key(d1), message, signature):
        found.append("a signature made here does not verify")
    if verify(public_key(d1), message + b"!", signature):
        found.append("a signature verifies over other octets")
    if decode(encode(mul(d1, G), compressed=True)) != mul(d1, G):
        found.append("a compressed point does not decode to itself")
    return found


def main() -> int:
    found = properties()
    for line in found:
        print(f"FAILED {line}")
    print(f"FRP256V1: {14 - len(found)} of 14 properties hold")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
