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

"""UrdOS vectors: the USAT Interpreter's PKI plug-ins P7, FP and AD (3GPP TS 31.113 v8.0.0 Annex D;
core/src/usat_plugin.c, the RSA operations of core/src/crypto_rsa.c), from Python's integers and the cryptography package,
which share nothing with the card's crypto library.

Two RSA keys (2048 and 1024 bits, e = 65537) in the CRT form the card keeps (p, q, q^-1 mod p, d mod (p - 1), d mod (q - 1)),
and for each: P7's signature over D.1.2.1's 91-octet buffer with a fixed nonce (RSASSA-PKCS1-v1_5 with SHA-1, RFC 8017
clause 8.2.1, by cryptography), FP's signature with T = DTBS (D.2.2.1: EMSA-PKCS1-v1_5 from step 3, RFC 8017 clause 9.2,
raised to d by pow()), and AD's plaintext of a ciphertext (D.3.2: RSADP, RFC 8017 clause 5.1.2, c = m^e mod n by pow()).
The keys are made once (cryptography's generator is not seeded): `write` makes new ones, `check` reads them from the file
and computes every other value again.

Usage: usat_plugins.py write <f>   new keys and their vectors, as C initializers (tests/vectors/usat_plugins.inc)
       usat_plugins.py check <f>   exit status 1 when the values in <f> are not those its keys give
"""
from __future__ import annotations

import hashlib
import re
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# D.1.2.1's buffer, 'xx' as '00', and where R and MD go ("B47 to B54", "B72 to B91").
P7_BUFFER = bytes.fromhex(
    "3159"
    "3018" "06092A864886F70D010903" "310B" "06092A864886F70D010701"
    "3018" "060A2A864886F70D01091903" "310A" "0408" + "00" * 8 +
    "3023" "06092A864886F70D010904" "3116" "0414" + "00" * 20)
NONCE_AT, DIGEST_AT = 46, 71
NONCE = bytes.fromhex("0102030405060708")
TTBS = b"Pay 100 to Example"
# A DigestInfo of SHA-1 as FP's DTBS would carry it (RFC 8017 clause 9.2, note 1: the SHA-1 prefix), over a fixed text.
DTBS = bytes.fromhex("3021300906052B0E03021A05000414") + hashlib.sha1(b"FP data to be signed").digest()


def p7_buffer(nonce: bytes, ttbs: bytes) -> bytes:
    b = bytearray(P7_BUFFER)
    b[NONCE_AT:NONCE_AT + 8] = nonce
    b[DIGEST_AT:DIGEST_AT + 20] = hashlib.sha1(ttbs).digest()
    return bytes(b)


def values(n: int, e: int, p: int, q: int) -> dict[str, bytes]:
    k = (n.bit_length() + 7) // 8
    half = k // 2
    d = pow(e, -1, (p - 1) * (q - 1))
    numbers = rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p), rsa.RSAPublicNumbers(e, n))
    key = numbers.private_key()
    m = p7_buffer(NONCE, TTBS)
    p7 = key.sign(m, padding.PKCS1v15(), hashes.SHA1())
    em = b"\x00\x01" + b"\xff" * (k - len(DTBS) - 3) + b"\x00" + DTBS
    fp = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
    assert pow(int.from_bytes(fp, "big"), e, n) == int.from_bytes(em, "big")
    plain = bytes([0x00]) + hashlib.sha256(b"AD plaintext").digest() * (k // 32)
    plain = plain[:k]
    cipher = pow(int.from_bytes(plain, "big"), e, n).to_bytes(k, "big")
    return {
        "n": n.to_bytes(k, "big"),
        "crt": b"".join(v.to_bytes(half, "big") for v in (p, q, pow(q, -1, p), d % (p - 1), d % (q - 1))),
        "p7_m": m,
        "p7_s": p7,
        "fp_s": fp,
        "ad_m": plain,
        "ad_c": cipher,
    }


def c_bytes(name: str, data: bytes) -> str:
    rows = [", ".join(f"0x{b:02X}u" for b in data[i:i + 16]) for i in range(0, len(data), 16)]
    return f"static const uint8_t {name}[{len(data)}] = {{\n    " + ",\n    ".join(rows) + ",\n};\n"


def render(keys: list[tuple[str, int, int, int, int]]) -> str:
    out = [C_HEADER + "/* tools/vectors/usat_plugins.py: the USAT Interpreter's PKI plug-ins against Python (TS 31.113 v8.0.0 Annex D). */\n"]
    out.append(c_bytes("vec_ttbs", TTBS))
    out.append(c_bytes("vec_nonce", NONCE))
    out.append(c_bytes("vec_dtbs", DTBS))
    for name, n, e, p, q in keys:
        v = values(n, e, p, q)
        out.append(f"/* key {name}: e = {e}, p = {p:#x}, q = {q:#x} */\n")
        for field in ("n", "crt", "p7_m", "p7_s", "fp_s", "ad_m", "ad_c"):
            out.append(c_bytes(f"vec_{name}_{field}", v[field]))
    return "".join(out)


def keys_from(text: str) -> list[tuple[str, int, int, int, int]]:
    found = []
    for name, e, p, q in re.findall(r"/\* key (\w+): e = (\d+), p = (0x[0-9a-f]+), q = (0x[0-9a-f]+) \*/", text):
        found.append((name, int(p, 16) * int(q, 16), int(e), int(p, 16), int(q, 16)))
    return found


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("write", "check"):
        print(__doc__)
        return 2
    path = sys.argv[2]
    if sys.argv[1] == "write":
        keys = []
        for name, bits in (("a", 2048), ("b", 1024)):
            numbers = rsa.generate_private_key(public_exponent=65537, key_size=bits).private_numbers()
            p, q = max(numbers.p, numbers.q), min(numbers.p, numbers.q)
            assert p.bit_length() == q.bit_length() == bits // 2
            keys.append((name, p * q, 65537, p, q))
        with open(path, "w", encoding="utf-8") as f:
            f.write(render(keys))
        return 0
    with open(path, encoding="utf-8") as f:
        text = f.read()
    keys = keys_from(text)
    if len(keys) != 2 or render(keys) != text:
        print(f"{path}: not the vectors its keys give")
        return 1
    print(f"{path}: {len(keys)} keys, every value as Python gives it")
    return 0


if __name__ == "__main__":
    sys.exit(main())
