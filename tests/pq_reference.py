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

"""UrdOS tests: a second implementation of ML-KEM (FIPS 203) and ML-DSA (FIPS 204), written from the two documents.

It shares no code with the card's (core/src/mlkem.c, core/src/mldsa.c) and is held to NIST's ACVP vectors and to
OpenSSL 3.5 by tests/test_pq_reference.py. Plain Python, no constant time: a reference for tests and for the test SIDF,
never a signer or decrypter of anything but test keys. Algorithm numbers are FIPS 203's and FIPS 204's (August 13, 2024).
"""
from __future__ import annotations

import hashlib


def shake128(data: bytes, n: int) -> bytes:
    return hashlib.shake_128(data).digest(n)


def shake256(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


def bits_le(data: bytes) -> list[int]:
    """BytesToBits (FIPS 203 Algorithm 4, FIPS 204 Algorithm 12): bit 8i + j is bit j of byte i."""
    return [(b >> j) & 1 for b in data for j in range(8)]


def bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        out[i // 8] |= bit << (i % 8)
    return bytes(out)


def bitrev(value: int, width: int) -> int:
    return int(format(value, f"0{width}b")[::-1], 2)


# ---------------------------------------------------------------------------------------------------------------- ML-KEM
KQ = 3329
KZETA = 17
KZETAS = [pow(KZETA, bitrev(i, 7), KQ) for i in range(128)]
KGAMMAS = [pow(KZETA, 2 * bitrev(i, 7) + 1, KQ) for i in range(128)]
# FIPS 203 clause 8, Table 2: k, eta1, eta2, du, dv.
MLKEM = {"ML-KEM-512": (2, 3, 2, 10, 4), "ML-KEM-768": (3, 2, 2, 10, 4), "ML-KEM-1024": (4, 2, 2, 11, 5)}


def k_encode(f: list[int], d: int) -> bytes:
    """ByteEncode_d (Algorithm 5)."""
    bits = []
    for a in f:
        bits.extend((a >> j) & 1 for j in range(d))
    return bits_to_bytes(bits)


def k_decode(data: bytes, d: int) -> list[int]:
    """ByteDecode_d (Algorithm 6): modulo q for d = 12, modulo 2^d otherwise."""
    bits = bits_le(data)
    m = KQ if d == 12 else 1 << d
    return [sum(bits[i * d + j] << j for j in range(d)) % m for i in range(256)]


def k_compress(x: int, d: int) -> int:
    """Compress_d (clause 4.2.1, equation 4.7): round((2^d / q) x) mod 2^d, in integers."""
    return ((x << d) * 2 + KQ) // (2 * KQ) % (1 << d)


def k_decompress(y: int, d: int) -> int:
    """Decompress_d (equation 4.8): round((q / 2^d) y)."""
    return (y * KQ * 2 + (1 << d)) // (2 << d)


def k_sample_ntt(seed: bytes) -> list[int]:
    """SampleNTT (Algorithm 7) over SHAKE128 of the 34 octets."""
    stream = shake128(seed, 3 * 1024)
    a, pos = [], 0
    while len(a) < 256:
        c0, c1, c2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = c0 + 256 * (c1 % 16)
        d2 = c1 // 16 + 16 * c2
        if d1 < KQ:
            a.append(d1)
        if d2 < KQ and len(a) < 256:
            a.append(d2)
    return a


def k_cbd(data: bytes, eta: int) -> list[int]:
    """SamplePolyCBD_eta (Algorithm 8)."""
    b = bits_le(data)
    return [(sum(b[2 * i * eta + j] for j in range(eta)) - sum(b[2 * i * eta + eta + j] for j in range(eta))) % KQ
            for i in range(256)]


def k_ntt(f: list[int]) -> list[int]:
    """NTT (Algorithm 9)."""
    f = list(f)
    i, length = 1, 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = KZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % KQ
                f[j + length] = (f[j] - t) % KQ
                f[j] = (f[j] + t) % KQ
        length //= 2
    return f


def k_intt(f: list[int]) -> list[int]:
    """NTT^-1 (Algorithm 10)."""
    f = list(f)
    i, length = 127, 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = KZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % KQ
                f[j + length] = zeta * (f[j + length] - t) % KQ
        length *= 2
    return [x * 3303 % KQ for x in f]


def k_mul(f: list[int], g: list[int]) -> list[int]:
    """MultiplyNTTs (Algorithm 11) with BaseCaseMultiply (Algorithm 12)."""
    h = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * KGAMMAS[i]) % KQ
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % KQ
    return h


def k_add(f: list[int], g: list[int]) -> list[int]:
    return [(a + b) % KQ for a, b in zip(f, g)]


def kpke_keygen(d: bytes, k: int, eta1: int) -> tuple[bytes, bytes]:
    """K-PKE.KeyGen (Algorithm 13)."""
    g = hashlib.sha3_512(d + bytes([k])).digest()
    rho, sigma = g[:32], g[32:]
    n = 0
    a = [[k_sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]
    s, e = [], []
    for _ in range(k):
        s.append(k_cbd(shake256(sigma + bytes([n]), 64 * eta1), eta1))
        n += 1
    for _ in range(k):
        e.append(k_cbd(shake256(sigma + bytes([n]), 64 * eta1), eta1))
        n += 1
    sh = [k_ntt(x) for x in s]
    eh = [k_ntt(x) for x in e]
    t = []
    for i in range(k):
        acc = eh[i]
        for j in range(k):
            acc = k_add(acc, k_mul(a[i][j], sh[j]))
        t.append(acc)
    ek = b"".join(k_encode(x, 12) for x in t) + rho
    dk = b"".join(k_encode(x, 12) for x in sh)
    return ek, dk


def kpke_encrypt(ek: bytes, m: bytes, r: bytes, k: int, eta1: int, eta2: int, du: int, dv: int) -> bytes:
    """K-PKE.Encrypt (Algorithm 14)."""
    t = [k_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(k)]
    rho = ek[384 * k:]
    a = [[k_sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]
    n = 0
    y, e1 = [], []
    for _ in range(k):
        y.append(k_cbd(shake256(r + bytes([n]), 64 * eta1), eta1))
        n += 1
    for _ in range(k):
        e1.append(k_cbd(shake256(r + bytes([n]), 64 * eta2), eta2))
        n += 1
    e2 = k_cbd(shake256(r + bytes([n]), 64 * eta2), eta2)
    yh = [k_ntt(x) for x in y]
    u = []
    for i in range(k):
        acc = [0] * 256
        for j in range(k):
            acc = k_add(acc, k_mul(a[j][i], yh[j]))
        u.append(k_add(k_intt(acc), e1[i]))
    mu = [k_decompress(b, 1) for b in k_decode(m, 1)]
    acc = [0] * 256
    for j in range(k):
        acc = k_add(acc, k_mul(t[j], yh[j]))
    v = k_add(k_add(k_intt(acc), e2), mu)
    c1 = b"".join(k_encode([k_compress(x, du) for x in ui], du) for ui in u)
    return c1 + k_encode([k_compress(x, dv) for x in v], dv)


def kpke_decrypt(dk: bytes, c: bytes, k: int, du: int, dv: int) -> bytes:
    """K-PKE.Decrypt (Algorithm 15)."""
    u = [[k_decompress(x, du) for x in k_decode(c[32 * du * i:32 * du * (i + 1)], du)] for i in range(k)]
    v = [k_decompress(x, dv) for x in k_decode(c[32 * du * k:], dv)]
    s = [k_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(k)]
    acc = [0] * 256
    for j in range(k):
        acc = k_add(acc, k_mul(s[j], k_ntt(u[j])))
    w = [(a - b) % KQ for a, b in zip(v, k_intt(acc))]
    return k_encode([k_compress(x, 1) for x in w], 1)


def mlkem_keygen(d: bytes, z: bytes, name: str = "ML-KEM-768") -> tuple[bytes, bytes]:
    """ML-KEM.KeyGen_internal (Algorithm 16): (ek, dk)."""
    k, eta1, _, _, _ = MLKEM[name]
    ek, dk_pke = kpke_keygen(d, k, eta1)
    return ek, dk_pke + ek + hashlib.sha3_256(ek).digest() + z


def mlkem_ek_valid(ek: bytes, name: str = "ML-KEM-768") -> bool:
    """The encapsulation key's checks of clause 7.2: its length (type check), then the modulus check."""
    k = MLKEM[name][0]
    if len(ek) != 384 * k + 32:
        return False
    return all(k_encode(k_decode(ek[384 * i:384 * (i + 1)], 12), 12) == ek[384 * i:384 * (i + 1)] for i in range(k))


def mlkem_dk_valid(dk: bytes, name: str = "ML-KEM-768") -> bool:
    """The decapsulation key's checks of clause 7.3: its length, and the hash check H(ek) against the octets it holds."""
    k = MLKEM[name][0]
    return len(dk) == 768 * k + 96 and hashlib.sha3_256(dk[384 * k:768 * k + 32]).digest() == dk[768 * k + 32:768 * k + 64]


def mlkem_encaps(ek: bytes, m: bytes, name: str = "ML-KEM-768") -> tuple[bytes, bytes]:
    """ML-KEM.Encaps_internal (Algorithm 17): (K, c)."""
    k, eta1, eta2, du, dv = MLKEM[name]
    g = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    return g[:32], kpke_encrypt(ek, m, g[32:], k, eta1, eta2, du, dv)


def mlkem_decaps(dk: bytes, c: bytes, name: str = "ML-KEM-768") -> bytes:
    """ML-KEM.Decaps_internal (Algorithm 18), the implicit rejection with it."""
    k, eta1, eta2, du, dv = MLKEM[name]
    dk_pke, ek = dk[:384 * k], dk[384 * k:768 * k + 32]
    h, z = dk[768 * k + 32:768 * k + 64], dk[768 * k + 64:]
    m2 = kpke_decrypt(dk_pke, c, k, du, dv)
    g = hashlib.sha3_512(m2 + h).digest()
    kbar = shake256(z + c, 32)
    return g[:32] if kpke_encrypt(ek, m2, g[32:], k, eta1, eta2, du, dv) == c else kbar


# ---------------------------------------------------------------------------------------------------------------- ML-DSA
DQ = 8380417
DZETA = 1753
DD = 13
DZETAS = [pow(DZETA, bitrev(i, 8), DQ) for i in range(256)]
# FIPS 204 clause 4, Table 1: tau, lambda, gamma1, gamma2, k, l, eta, beta, omega.
MLDSA = {
    "ML-DSA-44": (39, 128, 1 << 17, (DQ - 1) // 88, 4, 4, 2, 78, 80),
    "ML-DSA-65": (49, 192, 1 << 19, (DQ - 1) // 32, 6, 5, 4, 196, 55),
    "ML-DSA-87": (60, 256, 1 << 19, (DQ - 1) // 32, 8, 7, 2, 120, 75),
}


def d_sizes(name: str) -> tuple[int, int, int]:
    """Table 2: the public key, private key and signature in octets."""
    tau, lam, g1, g2, k, l, eta, beta, omega = MLDSA[name]
    eta_bits = 3 if eta == 2 else 4
    z_bits = 1 + (g1 - 1).bit_length()
    return 32 + 320 * k, 128 + 32 * eta_bits * (k + l) + 416 * k, lam // 4 + 32 * l * z_bits + omega + k


def mod_pm(r: int, alpha: int) -> int:
    """r mod+- alpha: the representative in (-alpha/2, alpha/2]."""
    r %= alpha
    return r - alpha if r > alpha // 2 else r


def d_ntt(w: list[int]) -> list[int]:
    """NTT (Algorithm 41)."""
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        for start in range(0, 256, 2 * length):
            m += 1
            z = DZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % DQ
                w[j + length] = (w[j] - t) % DQ
                w[j] = (w[j] + t) % DQ
        length //= 2
    return w


def d_intt(w: list[int]) -> list[int]:
    """NTT^-1 (Algorithm 42)."""
    w = list(w)
    m, length = 256, 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            m -= 1
            z = -DZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % DQ
                w[j + length] = z * (t - w[j + length]) % DQ
        length *= 2
    return [x * 8347681 % DQ for x in w]


def d_mul(a: list[int], b: list[int]) -> list[int]:
    return [x * y % DQ for x, y in zip(a, b)]


def d_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % DQ for x, y in zip(a, b)]


def d_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % DQ for x, y in zip(a, b)]


def simple_pack(w: list[int], b: int) -> bytes:
    """SimpleBitPack (Algorithm 16)."""
    n = b.bit_length()
    return bits_to_bytes([(c >> j) & 1 for c in w for j in range(n)])


def simple_unpack(v: bytes, b: int) -> list[int]:
    """SimpleBitUnpack (Algorithm 18)."""
    n = b.bit_length()
    bits = bits_le(v)
    return [sum(bits[i * n + j] << j for j in range(n)) for i in range(256)]


def pack(w: list[int], a: int, b: int) -> bytes:
    """BitPack (Algorithm 17): b - w_i in bitlen(a + b) bits."""
    n = (a + b).bit_length()
    return bits_to_bytes([((b - c) >> j) & 1 for c in w for j in range(n)])


def unpack(v: bytes, a: int, b: int) -> list[int]:
    """BitUnpack (Algorithm 19)."""
    n = (a + b).bit_length()
    bits = bits_le(v)
    return [b - sum(bits[i * n + j] << j for j in range(n)) for i in range(256)]


def hint_pack(h: list[list[int]], omega: int, k: int) -> bytes:
    """HintBitPack (Algorithm 20)."""
    y = bytearray(omega + k)
    index = 0
    for i in range(k):
        for j in range(256):
            if h[i][j]:
                y[index] = j
                index += 1
        y[omega + i] = index
    return bytes(y)


def hint_unpack(y: bytes, omega: int, k: int) -> list[list[int]] | None:
    """HintBitUnpack (Algorithm 21): None for a malformed hint."""
    h = [[0] * 256 for _ in range(k)]
    index = 0
    for i in range(k):
        if y[omega + i] < index or y[omega + i] > omega:
            return None
        first = index
        while index < y[omega + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    if any(y[i] for i in range(index, omega)):
        return None
    return h


def rej_ntt(seed: bytes) -> list[int]:
    """RejNTTPoly (Algorithm 30) with CoeffFromThreeBytes (Algorithm 14)."""
    stream = shake128(seed, 3 * 2048)
    a, pos = [], 0
    while len(a) < 256:
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2] & 0x7F
        pos += 3
        z = (b2 << 16) | (b1 << 8) | b0
        if z < DQ:
            a.append(z)
    return a


def rej_bounded(seed: bytes, eta: int) -> list[int]:
    """RejBoundedPoly (Algorithm 31) with CoeffFromHalfByte (Algorithm 15)."""
    stream = shake256(seed, 4096)
    a, pos = [], 0
    while len(a) < 256:
        z = stream[pos]
        pos += 1
        for b in (z & 15, z >> 4):
            if len(a) == 256:
                break
            if eta == 2 and b < 15:
                a.append(2 - b % 5)
            elif eta == 4 and b < 9:
                a.append(4 - b)
    return a


def expand_a(rho: bytes, k: int, l: int) -> list[list[list[int]]]:
    """ExpandA (Algorithm 32)."""
    return [[rej_ntt(rho + bytes([s, r])) for s in range(l)] for r in range(k)]


def sample_in_ball(seed: bytes, tau: int) -> list[int]:
    """SampleInBall (Algorithm 29)."""
    stream = shake256(seed, 8 + 4096)
    signs = int.from_bytes(stream[:8], "little")
    pos = 8
    c = [0] * 256
    for i in range(256 - tau, 256):
        while True:
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = 1 - 2 * ((signs >> (i + tau - 256)) & 1)
    return c


def decompose(r: int, g2: int) -> tuple[int, int]:
    """Decompose (Algorithm 36)."""
    rp = r % DQ
    r0 = mod_pm(rp, 2 * g2)
    if rp - r0 == DQ - 1:
        return 0, r0 - 1
    return (rp - r0) // (2 * g2), r0


def use_hint(h: int, r: int, g2: int) -> int:
    """UseHint (Algorithm 40)."""
    m = (DQ - 1) // (2 * g2)
    r1, r0 = decompose(r, g2)
    if h == 1 and r0 > 0:
        return (r1 + 1) % m
    if h == 1 and r0 <= 0:
        return (r1 - 1) % m
    return r1


def inf_norm(w: list[int]) -> int:
    return max(abs(mod_pm(c, DQ)) for c in w)


def mldsa_keygen(xi: bytes, name: str = "ML-DSA-65") -> tuple[bytes, bytes]:
    """ML-DSA.KeyGen_internal (Algorithm 6): (pk, sk)."""
    tau, lam, g1, g2, k, l, eta, beta, omega = MLDSA[name]
    seed = shake256(xi + bytes([k, l]), 128)
    rho, rho1, key = seed[:32], seed[32:96], seed[96:]
    a = expand_a(rho, k, l)
    s1 = [rej_bounded(rho1 + r.to_bytes(2, "little"), eta) for r in range(l)]
    s2 = [rej_bounded(rho1 + (r + l).to_bytes(2, "little"), eta) for r in range(k)]
    s1h = [d_ntt([c % DQ for c in p]) for p in s1]
    t1, t0 = [], []
    for i in range(k):
        acc = [0] * 256
        for j in range(l):
            acc = d_add(acc, d_mul(a[i][j], s1h[j]))
        t = d_add(d_intt(acc), [c % DQ for c in s2[i]])
        hi, lo = [], []
        for c in t:
            r0 = mod_pm(c, 1 << DD)
            hi.append((c - r0) >> DD)
            lo.append(r0)
        t1.append(hi)
        t0.append(lo)
    pk = rho + b"".join(simple_pack(p, (1 << 10) - 1) for p in t1)
    tr = shake256(pk, 64)
    sk = rho + key + tr + b"".join(pack(p, eta, eta) for p in s1) + b"".join(pack(p, eta, eta) for p in s2)
    sk += b"".join(pack(p, (1 << (DD - 1)) - 1, 1 << (DD - 1)) for p in t0)
    return pk, sk


def mldsa_sign_internal(sk: bytes, mp: bytes, rnd: bytes, name: str = "ML-DSA-65") -> bytes:
    """ML-DSA.Sign_internal (Algorithm 7); `mp` is M' (or mu's input with the external form already applied)."""
    tau, lam, g1, g2, k, l, eta, beta, omega = MLDSA[name]
    eb = 3 if eta == 2 else 4
    rho, key, tr = sk[:32], sk[32:64], sk[64:128]
    pos = 128
    s1 = [unpack(sk[pos + 32 * eb * i:pos + 32 * eb * (i + 1)], eta, eta) for i in range(l)]
    pos += 32 * eb * l
    s2 = [unpack(sk[pos + 32 * eb * i:pos + 32 * eb * (i + 1)], eta, eta) for i in range(k)]
    pos += 32 * eb * k
    t0 = [unpack(sk[pos + 416 * i:pos + 416 * (i + 1)], (1 << (DD - 1)) - 1, 1 << (DD - 1)) for i in range(k)]
    s1h = [d_ntt([c % DQ for c in p]) for p in s1]
    s2h = [d_ntt([c % DQ for c in p]) for p in s2]
    t0h = [d_ntt([c % DQ for c in p]) for p in t0]
    a = expand_a(rho, k, l)
    mu = shake256(tr + mp, 64)
    rhopp = shake256(key + rnd + mu, 64)
    zb = 1 + (g1 - 1).bit_length()
    kappa = 0
    while True:
        y = [unpack(shake256(rhopp + (kappa + r).to_bytes(2, "little"), 32 * zb), g1 - 1, g1) for r in range(l)]
        kappa += l
        yh = [d_ntt([c % DQ for c in p]) for p in y]
        w = []
        for i in range(k):
            acc = [0] * 256
            for j in range(l):
                acc = d_add(acc, d_mul(a[i][j], yh[j]))
            w.append(d_intt(acc))
        w1 = [[decompose(c, g2)[0] for c in p] for p in w]
        ct = shake256(mu + b"".join(simple_pack(p, (DQ - 1) // (2 * g2) - 1) for p in w1), lam // 4)
        ch = d_ntt([c % DQ for c in sample_in_ball(ct, tau)])
        cs1 = [d_intt(d_mul(ch, p)) for p in s1h]
        cs2 = [d_intt(d_mul(ch, p)) for p in s2h]
        z = [d_add([c % DQ for c in y[i]], cs1[i]) for i in range(l)]
        r = [d_sub(w[i], cs2[i]) for i in range(k)]
        if max(inf_norm(p) for p in z) >= g1 - beta:
            continue
        if max(abs(decompose(c, g2)[1]) for p in r for c in p) >= g2 - beta:
            continue
        ct0 = [d_intt(d_mul(ch, p)) for p in t0h]
        if max(inf_norm(p) for p in ct0) >= g2:
            continue
        h = []
        for i in range(k):
            row = []
            for j in range(256):
                rr = (r[i][j] + ct0[i][j]) % DQ
                row.append(int(decompose(rr, g2)[0] != decompose((rr - ct0[i][j]) % DQ, g2)[0]))
            h.append(row)
        if sum(map(sum, h)) > omega:
            continue
        zp = [[mod_pm(c, DQ) for c in p] for p in z]
        return ct + b"".join(pack(p, g1 - 1, g1) for p in zp) + hint_pack(h, omega, k)


def mldsa_verify_internal(pk: bytes, mp: bytes, sig: bytes, name: str = "ML-DSA-65") -> bool:
    """ML-DSA.Verify_internal (Algorithm 8)."""
    tau, lam, g1, g2, k, l, eta, beta, omega = MLDSA[name]
    pk_len, _, sig_len = d_sizes(name)
    if len(pk) != pk_len or len(sig) != sig_len:
        return False
    rho = pk[:32]
    t1 = [simple_unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], (1 << 10) - 1) for i in range(k)]
    zb = 1 + (g1 - 1).bit_length()
    ct = sig[:lam // 4]
    z = [unpack(sig[lam // 4 + 32 * zb * i:lam // 4 + 32 * zb * (i + 1)], g1 - 1, g1) for i in range(l)]
    h = hint_unpack(sig[lam // 4 + 32 * zb * l:], omega, k)
    if h is None:
        return False
    a = expand_a(rho, k, l)
    tr = shake256(pk, 64)
    mu = shake256(tr + mp, 64)
    ch = d_ntt([c % DQ for c in sample_in_ball(ct, tau)])
    zh = [d_ntt([c % DQ for c in p]) for p in z]
    w1 = []
    for i in range(k):
        acc = [0] * 256
        for j in range(l):
            acc = d_add(acc, d_mul(a[i][j], zh[j]))
        acc = d_sub(acc, d_mul(ch, d_ntt([(c << DD) % DQ for c in t1[i]])))
        w = d_intt(acc)
        w1.append([use_hint(h[i][j], w[j], g2) for j in range(256)])
    ct2 = shake256(mu + b"".join(simple_pack(p, (DQ - 1) // (2 * g2) - 1) for p in w1), lam // 4)
    return max(max(abs(c) for c in p) for p in z) < g1 - beta and ct == ct2


def external_message(message: bytes, ctx: bytes) -> bytes:
    """M' of ML-DSA.Sign and ML-DSA.Verify (Algorithms 2 and 3): 0, the context's length, the context, the message."""
    if len(ctx) > 255:
        raise ValueError("a context string of 255 octets at most")
    return bytes([0, len(ctx)]) + ctx + message


def mldsa_sign(sk: bytes, message: bytes, ctx: bytes = b"", rnd: bytes = bytes(32), name: str = "ML-DSA-65") -> bytes:
    """ML-DSA.Sign (Algorithm 2); rnd of zeroes is its deterministic variant."""
    return mldsa_sign_internal(sk, external_message(message, ctx), rnd, name)


def mldsa_verify(pk: bytes, message: bytes, sig: bytes, ctx: bytes = b"", name: str = "ML-DSA-65") -> bool:
    """ML-DSA.Verify (Algorithm 3)."""
    return len(ctx) <= 255 and mldsa_verify_internal(pk, external_message(message, ctx), sig, name)
