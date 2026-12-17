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
"""A test SIDF for the hybrid SUCI scheme 0xC, X25519 and ML-KEM-768 (urdos/suci_hybrid.h).

Written apart from the card's code: X25519, AES-256 in counter mode and HMAC-SHA-256 from Python's `cryptography` and
standard library, ML-KEM-768 from tests/pq_reference.py (FIPS 203, held to NIST's ACVP vectors and to OpenSSL by
tests/test_pq_reference.py), SHA3-256 and the X9.63 KDF from hashlib. It conceals as the card has to, and deconceals as a
home network's SIDF would: the X25519 secret with its private key, ML-KEM.Decaps with its decapsulation key, the tag
checked before anything is deciphered. Home network keys from fixed seeds: test keys, never an operator's.

    suci_sidf.py                  the vectors tests/test_suci_hybrid.c includes (tests/data/suci_hybrid.inc)
    suci_sidf.py <file>           exit status 1 when <file> is not exactly those vectors, or a SUCI does not deconceal
"""
from __future__ import annotations

import hashlib
import hmac
import os
import sys

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import drbg_reference  # noqa: E402
import pq_reference  # noqa: E402
import suci_reference  # noqa: E402

SCHEME = 0x0C
KEY_ID = 0x3C
X_PRIVATE = hashlib.sha256(b"URDOS test SIDF X25519").digest()
KEM_D = hashlib.sha256(b"URDOS test SIDF ML-KEM d").digest()
KEM_Z = hashlib.sha256(b"URDOS test SIDF ML-KEM z").digest()
HEADER = open(os.path.join(HERE, "pq_vectors.py"), encoding="utf-8").read()
LICENCE = HEADER[HEADER.index('HEADER = """') + 12:HEADER.index('"""', HEADER.index('HEADER = """') + 12)]


def home_network() -> tuple[bytes, bytes, bytes]:
    """(the Home Network Public Key of EF.SUCI_Calc_Info, 1216 octets; the X25519 private key; the ML-KEM dk)."""
    x_public = X25519PrivateKey.from_private_bytes(X_PRIVATE).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ek, dk = pq_reference.mlkem_keygen(KEM_D, KEM_Z, "ML-KEM-768")
    return x_public + ek, X_PRIVATE, dk


def x963(z: bytes, info: bytes, length: int) -> bytes:
    out = b""
    counter = 1
    while len(out) < length:
        out += hashlib.sha256(z + counter.to_bytes(4, "big") + info).digest()
        counter += 1
    return out[:length]


def keys_of(k: bytes, z_x: bytes, eph_public: bytes, hn_x: bytes, c: bytes, ek: bytes) -> bytes:
    """Z' = K || Z_X (SP 800-56C r2 clause 2), Annex C's X9.63 KDF with SharedInfo1 eph || hn || SHA3-256(c) || SHA3-256(ek)."""
    info = eph_public + hn_x + hashlib.sha3_256(c).digest() + hashlib.sha3_256(ek).digest()
    return x963(k + z_x, info, 80)


def ctr(keys: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(keys[:32]), modes.CTR(keys[32:48])).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def conceal(hn_key: bytes, eph_private: bytes, m: bytes, msin: bytes) -> bytes:
    hn_x, ek = hn_key[:32], hn_key[32:]
    eph = X25519PrivateKey.from_private_bytes(eph_private)
    eph_public = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    z_x = eph.exchange(X25519PublicKey.from_public_bytes(hn_x))
    k, c = pq_reference.mlkem_encaps(ek, m, "ML-KEM-768")
    keys = keys_of(k, z_x, eph_public, hn_x, c, ek)
    cipher = ctr(keys, msin)
    return eph_public + c + cipher + hmac.new(keys[48:], cipher, hashlib.sha256).digest()[:8]


def deconceal(output: bytes, x_private: bytes, dk: bytes) -> bytes | None:
    """The SIDF: the scheme input, or None when the tag does not hold."""
    if len(output) < 32 + 1088 + 1 + 8:
        return None
    eph_public, c, cipher, tag = output[:32], output[32:1120], output[1120:-8], output[-8:]
    ek = dk[1152:1152 + 1184]
    hn_x = X25519PrivateKey.from_private_bytes(x_private).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    z_x = X25519PrivateKey.from_private_bytes(x_private).exchange(X25519PublicKey.from_public_bytes(eph_public))
    k = pq_reference.mlkem_decaps(dk, c, "ML-KEM-768")
    keys = keys_of(k, z_x, eph_public, hn_x, c, ek)
    if not hmac.compare_digest(hmac.new(keys[48:], cipher, hashlib.sha256).digest()[:8], tag):
        return None
    return ctr(keys, cipher)


def first_suci(hn_key: bytes, seed: bytes = suci_reference.SEED) -> bytes:
    """The SUCI data object of a card's first GET IDENTITY under scheme 0xC: the generator's first 32 octets the next seed,
    then the ephemeral X25519 key, then ML-KEM's m (core/src/cmd_identity.c calculate_hybrid)."""
    drbg = drbg_reference.HmacDrbg(seed)
    drbg.generate(32)
    eph = drbg.generate(32)
    m = drbg.generate(32)
    value = b"\x01" + suci_reference.NETWORK + bytes.fromhex("F0FF") + bytes([SCHEME, KEY_ID]) + conceal(hn_key, eph, m, suci_reference.MSIN)
    return b"\xA1\x82" + len(value).to_bytes(2, "big") + value


def vectors() -> str:
    hn_key, x_private, dk = home_network()
    rows = []
    for n, msin in enumerate((suci_reference.MSIN, bytes.fromhex("10325476"), bytes.fromhex("F1"))):
        eph = hashlib.sha256(b"eph" + bytes([n])).digest()
        m = hashlib.sha256(b"m" + bytes([n])).digest()
        out = conceal(hn_key, eph, m, msin)
        assert deconceal(out, x_private, dk) == msin
        rows.append(f'    X("{eph.hex().upper()}", "{m.hex().upper()}", "{msin.hex().upper()}", \\\n      "{out.hex().upper()}")')
    suci = first_suci(hn_key)
    return (LICENCE + "\n/* Made by tests/suci_sidf.py: the hybrid SUCI scheme 0xC, test keys. */\n"
            f'#define SUCI_HYBRID_HN_KEY "{hn_key.hex().upper()}"\n'
            f"#define SUCI_HYBRID_KEY_ID 0x{KEY_ID:02X}u\n"
            "/* eph X25519 private key, ML-KEM's m, the scheme input, the scheme output. */\n"
            "#define SUCI_HYBRID_VECTORS(X) \\\n" + " \\\n".join(rows) + "\n"
            "/* The first SUCI of the test image's card (tests/support.h TEST_SEED), split at its first 256 octets. */\n"
            f'#define SUCI_HYBRID_FIRST_HEAD "{suci[:256].hex().upper()}"\n'
            f'#define SUCI_HYBRID_FIRST_REST "{suci[256:].hex().upper()}"\n')


def check(path: str) -> int:
    failures = 0
    with open(path, encoding="utf-8") as f:
        if f.read() != vectors():
            print(f"FAILED {path} is not tests/suci_sidf.py's vectors")
            failures += 1
    hn_key, x_private, dk = home_network()
    out = conceal(hn_key, bytes(range(32)), bytes(range(32, 64)), suci_reference.MSIN)
    # Every part of the output is held: the ephemeral key, the ciphertext of ML-KEM, the scheme's ciphertext, the tag.
    for at in (0, 31, 32, 600, 1119, 1120, len(out) - 1):
        bad = out[:at] + bytes([out[at] ^ 1]) + out[at + 1:]
        if deconceal(bad, x_private, dk) is not None:
            print(f"FAILED a change at {at} deconcealed")
            failures += 1
    # A SIDF that has one half alone learns nothing: another X25519 key, or another ML-KEM key, gives no MSIN.
    other_dk = pq_reference.mlkem_keygen(KEM_Z, KEM_D, "ML-KEM-768")[1]
    if deconceal(out, hashlib.sha256(b"other").digest(), dk) is not None or deconceal(out, x_private, other_dk) is not None:
        print("FAILED one half alone deconcealed")
        failures += 1
    suci = first_suci(hn_key)
    if deconceal(suci[12:], x_private, dk) != suci_reference.MSIN or len(suci) - 12 > 3000 + 5:
        print("FAILED the card's first SUCI")
        failures += 1
    print(f"suci sidf: {failures} failed")
    return 1 if failures else 0


def main() -> int:
    if len(sys.argv) > 1:
        return check(sys.argv[1])
    sys.stdout.write(vectors())
    return 0


if __name__ == "__main__":
    sys.exit(main())
