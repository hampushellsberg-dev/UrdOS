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

"""The ECIES protection schemes of 3GPP TS 33.501 v19.7 Annex C a second time, on the `cryptography` package.

Both sides: the UE's (clause C.3.2, to make vectors) and the home network's (clause C.3.3, to
read what the card made). The curves, the hash and the block cipher are the package's; the key
derivation (SEC 1 v2 section 3.6.1), the counter mode with its 32-bit increment (NIST SP
800-38A appendix B.1 with m = 32) and the truncated MAC are written out here.

    ecies_reference.py                       the vectors tests/test_ecies.c includes, as a C initializer
    ecies_reference.py <file>                exit status 1 when <file> is not exactly those vectors
    ecies_reference.py --annex <inc file>    hold both sides to the four sets of Annex C.4 in tests/data/ecies_ts33501.inc
"""
from __future__ import annotations

import hashlib
import hmac
import re
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PROFILE_A, PROFILE_B = 1, 2


def kdf(shared: bytes, shared_info: bytes, length: int) -> bytes:
    """ANSI-X9.63-KDF with SHA-256: K_i = Hash(Z || Counter || SharedInfo), Counter from 00000001."""
    out = b""
    counter = 1
    while len(out) < length:
        out += hashlib.sha256(shared + counter.to_bytes(4, "big") + shared_info).digest()
        counter += 1
    return out[:length]


def ctr(key: bytes, icb: bytes, data: bytes) -> bytes:
    """AES-128 in counter mode; the counter is the last 32 bits of the block and wraps within them."""
    ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    out = bytearray()
    head, count = icb[:12], int.from_bytes(icb[12:], "big")
    for at in range(0, len(data), 16):
        stream = ecb.update(head + count.to_bytes(4, "big"))
        out += bytes(a ^ b for a, b in zip(data[at:at + 16], stream))
        count = (count + 1) & 0xFFFFFFFF
    return bytes(out)


def seal(keys: bytes, plain: bytes) -> tuple[bytes, bytes]:
    """Keys are EK (16), ICB (16), MK (32): the ciphertext and the 8 most significant octets of HMAC-SHA-256 over it."""
    cipher = ctr(keys[:16], keys[16:32], plain)
    return cipher, hmac.new(keys[32:64], cipher, hashlib.sha256).digest()[:8]


def agree(profile: int, their_public: bytes, my_private: bytes) -> tuple[bytes, bytes]:
    """My public key as the scheme writes it, and the shared key."""
    if profile == PROFILE_A:
        mine = x25519.X25519PrivateKey.from_private_bytes(my_private)
        public = mine.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return public, mine.exchange(x25519.X25519PublicKey.from_public_bytes(their_public))
    mine = ec.derive_private_key(int.from_bytes(my_private, "big"), ec.SECP256R1())
    public = mine.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    return public, mine.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), their_public))


def conceal(profile: int, hn_public: bytes, eph_private: bytes, plain: bytes) -> dict[str, bytes]:
    eph_public, shared = agree(profile, hn_public, eph_private)
    keys = kdf(shared, eph_public, 64)
    cipher, tag = seal(keys, plain)
    return {"eph_public": eph_public, "shared": shared, "enc_key": keys[:16], "icb": keys[16:32], "mac_key": keys[32:], "cipher": cipher,
            "tag": tag, "output": eph_public + cipher + tag}


def deconceal(profile: int, hn_private: bytes, output: bytes) -> bytes | None:
    """The plaintext of a scheme output, or None when its MAC tag is not the one of its ciphertext."""
    key_len = 32 if profile == PROFILE_A else 33
    if len(output) < key_len + 8:
        return None
    eph_public, cipher, tag = output[:key_len], output[key_len:-8], output[-8:]
    _, shared = agree(profile, eph_public, hn_private)
    keys = kdf(shared, eph_public, 64)
    if not hmac.compare_digest(hmac.new(keys[32:64], cipher, hashlib.sha256).digest()[:8], tag):
        return None
    return ctr(keys[:16], keys[16:32], cipher)


def annex_sets(path: str) -> list[dict]:
    names = ("hn_private", "hn_public", "hn_public_other", "eph_private", "eph_public", "shared", "enc_key", "icb", "plain", "cipher", "mac_key", "tag")
    sets = []
    for line in open(path, encoding="ascii"):
        m = re.match(r"\s*\{\s*(\d),\s*(.*)\},\s*$", line)
        if m:
            values = re.findall(r'"([0-9a-f]*)"', m.group(2))
            sets.append({"profile": int(m.group(1)), **{name: bytes.fromhex(value) for name, value in zip(names, values)}})
    return sets


def annex(path: str) -> int:
    sets = annex_sets(path)
    for n, s in enumerate(sets, 1):
        forms = [s["hn_public"]] + ([s["hn_public_other"]] if s["hn_public_other"] else [])
        for hn_public in forms:
            got = conceal(s["profile"], hn_public, s["eph_private"], s["plain"])
            for name in ("eph_public", "shared", "enc_key", "mac_key", "cipher", "tag"):
                if got[name] != s[name]:
                    print(f"set {n}: {name} is {got[name].hex()}, the annex has {s[name].hex()}", file=sys.stderr)
                    return 1
            if s["icb"] and got["icb"] != s["icb"]:
                print(f"set {n}: the ICB differs", file=sys.stderr)
                return 1
        if deconceal(s["profile"], s["hn_private"], s["eph_public"] + s["cipher"] + s["tag"]) != s["plain"]:
            print(f"set {n}: the home network side does not get the plaintext back", file=sys.stderr)
            return 1
        spoiled = bytearray(s["eph_public"] + s["cipher"] + s["tag"])
        spoiled[len(s["eph_public"])] ^= 0x01
        if deconceal(s["profile"], s["hn_private"], bytes(spoiled)) is not None:
            print(f"set {n}: a changed ciphertext is taken", file=sys.stderr)
            return 1
    print(f"{len(sets)} sets of Annex C.4 reproduced on both sides")
    return 0 if len(sets) == 4 else 1


def custom_vectors() -> str:
    """Plaintexts of other lengths, and a counter that wraps: what the annex's sets do not reach."""
    state = 0x13198A2E03707344

    def rnd(n: int) -> bytes:
        nonlocal state
        out = bytearray()
        for _ in range(n):
            state = (state * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
            out.append(state >> 56)
        return bytes(out)

    lines = [C_HEADER + "/* Made by tests/ecies_reference.py. WHOLE: profile, home network private and public key, ephemeral private key, plaintext, scheme output. */"]
    for profile, length in ((1, 0), (1, 1), (1, 16), (1, 33), (2, 0), (2, 8), (2, 16), (2, 47)):
        while True:
            hn_private, eph_private = rnd(32), rnd(32)
            try:
                # The public key of the home network's private key; for P-256 a private key outside 1 to n - 1 is drawn again.
                hn_public, _ = agree(profile, _any_public(profile), hn_private)
                agree(profile, hn_public, eph_private)
                break
            except ValueError:
                continue
        plain = rnd(length)
        got = conceal(profile, hn_public, eph_private, plain)
        assert deconceal(profile, hn_private, got["output"]) == plain
        lines.append(f'WHOLE({profile}, "{hn_private.hex()}", "{hn_public.hex()}", "{eph_private.hex()}", "{plain.hex()}", "{got["output"].hex()}")')
    lines.append("/* SEAL: the symmetric part alone: EK, ICB and MK, plaintext, ciphertext, tag. The counter's 32 bits wrap in the second and the third. */")
    for icb_tail, length in ((b"\x00\x00\x00\x00", 40), (b"\xff\xff\xff\xff", 40), (b"\xff\xff\xff\xfe", 49), (b"\x7f\xff\xff\xff", 16)):
        keys = rnd(16) + rnd(12) + icb_tail + rnd(32)
        plain = rnd(length)
        cipher, tag = seal(keys, plain)
        lines.append(f'SEAL("{keys.hex()}", "{plain.hex()}", "{cipher.hex()}", "{tag.hex()}")')
    return "\n".join(lines) + "\n"


def _any_public(profile: int) -> bytes:
    if profile == PROFILE_A:
        return bytes.fromhex("0900000000000000000000000000000000000000000000000000000000000000")
    return ec.derive_private_key(1, ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)


def main() -> int:
    if len(sys.argv) > 2 and sys.argv[1] == "--annex":
        return annex(sys.argv[2])
    text = custom_vectors()
    if len(sys.argv) > 1:
        if open(sys.argv[1], encoding="utf-8").read() != text:
            print(f"{sys.argv[1]} is not what tests/ecies_reference.py makes", file=sys.stderr)
            return 1
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
