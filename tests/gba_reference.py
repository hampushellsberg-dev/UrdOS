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

"""GBA_U a second time, for the tests: what the card answers AUTHENTICATE in the GBA context.

3GPP TS 33.220 v19.1 clause 5.3.2 and Annexes B and G, with the commands of TS 31.102 v19.5 clauses 7.1.1.4, 7.1.1.5,
7.1.2.3, 7.1.2.4 and TS 31.103 v19 clauses 7.1.1.2, 7.1.1.3: the BSF's side of the bootstrapping (MAC* = MAC XOR
Trunc(SHA-256(IK)), the 64 bits numbered [0] to [63]; AUTN* = SQN XOR AK || AMF || MAC*), the response "after flipping
the least significant bit" of RES, Ks = CK || IK, and the key derivation function of Annex B.2.0 and B.3:
HMAC-SHA-256(Ks, FC || P0 || L0 || P1 || L1 || P2 || L2 || P3 || L3) with FC 0x01, P0 "gba-me" or "gba-u", P1 RAND,
P2 the IMPI, P3 the NAF_Id, each Li two octets. Milenage is tests/milenage_reference.py's (its own AES of FIPS 197);
SHA-256 and HMAC are Python's hashlib and hmac, which share nothing with the card's crypto library, and they are held
here to the `cryptography` package's when it is installed. TS 33.220 has no test set of its own for the KDF.

    gba_reference.py             the vectors tests/test_auth_contexts.c includes, as a C initializer
    gba_reference.py <file>      exit status 1 when <file> is not exactly those vectors
"""
from __future__ import annotations

import hashlib
import hmac
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

import milenage_reference as M

# The keys of the tests' image (tests/naa_image.c): TS 35.208 v19 clause 4.3 test set 1 for the USIM, and the ISIM's own.
USIM_K, USIM_OPC = bytes.fromhex("465b5ce8b199b49faa5f0a2ee238a6bc"), bytes.fromhex("cd63cb71954a9f4e48a5994e37a02baf")
ISIM_K, ISIM_OPC = bytes.fromhex("fec86ba6eb707ed08905757b1bb44b8f"), bytes.fromhex("1006020f0a478bf6b699f15c062e42b3")
# EF IMPI of the tests' ISIM: "user@ims.example.test".
ISIM_IMPI = b"user@ims.example.test"


def kdf(ks: bytes, p0: bytes, rand: bytes, impi: bytes, naf_id: bytes) -> bytes:
    s = bytes([0x01])
    for p in (p0, rand, impi, naf_id):
        s += p + len(p).to_bytes(2, "big")
    return hmac.new(ks, s, hashlib.sha256).digest()


def bootstrap(k: bytes, opc: bytes, rand: bytes, sqn: bytes, amf: bytes) -> dict[str, bytes]:
    v = M.milenage(k, opc, rand, sqn, amf)
    mac_star = bytes(a ^ b for a, b in zip(v["f1"], hashlib.sha256(v["f4"]).digest()[:8]))
    autn_star = bytes(a ^ b for a, b in zip(sqn, v["f5"])) + amf + mac_star
    res = bytearray(v["f2"])
    res[-1] ^= 0x01
    return {"autn": autn_star, "res": bytes(res), "ck": v["f3"], "ik": v["f4"], "plain_autn": bytes(a ^ b for a, b in zip(sqn, v["f5"])) + amf + v["f1"]}


def _self_check() -> None:
    # B.3's own octets: "gba-me" is 0x67 0x62 0x61 0x2d 0x6d 0x65, "gba-u" 0x67 0x62 0x61 0x2d 0x75.
    assert b"gba-me" == bytes([0x67, 0x62, 0x61, 0x2D, 0x6D, 0x65]) and b"gba-u" == bytes([0x67, 0x62, 0x61, 0x2D, 0x75])
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives import hmac as chmac
    except ImportError:
        return
    key, msg = bytes(range(32)), bytes(range(200))
    h = chmac.HMAC(key, hashes.SHA256())
    h.update(msg)
    assert h.finalize() == hmac.new(key, msg, hashlib.sha256).digest()
    d = hashes.Hash(hashes.SHA256())
    d.update(msg)
    assert d.finalize() == hashlib.sha256(msg).digest()


def vectors() -> str:
    state = 0x6A09E667F3BCC908

    def rnd(n: int) -> bytes:
        nonlocal state
        out = bytearray()
        for _ in range(n):
            state = (state * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
            out.append(state >> 56)
        return bytes(out)

    # (application, SQN, AMF, NAF_Id, IMPI): the NAF_Id is the NAF's FQDN and a Ua security protocol identifier of five
    # octets (TS 33.220 v19.1 clause 5.3.2 step 9, Annex H); the SQNs grow from the zeros the image's array starts at.
    cases = [
        ("U", 0x40, "8000", b"naf1.example.test" + bytes.fromhex("0100000002"), b"user@ims.example.test"),
        ("U", 0x60, "0000", b"naf2.example.test" + bytes.fromhex("0100000100"), b"0010112345678@ims.mnc001.mcc001.3gppnetwork.org"),
        ("U", 0x81, "B9B9", b"n.example.test" + bytes.fromhex("01000000FF"), b"u@example.test"),
        ("I", 0x40, "8000", b"naf1.example.test" + bytes.fromhex("0100000002"), ISIM_IMPI),
        ("I", 0x7E1, "4E0C", b"bsf.naf.example.test" + bytes.fromhex("0000000000"), ISIM_IMPI),
    ]
    lines = []
    for app, sqn, amf, naf_id, impi in cases:
        k, opc = (USIM_K, USIM_OPC) if app == "U" else (ISIM_K, ISIM_OPC)
        rand = rnd(16)
        b = bootstrap(k, opc, rand, sqn.to_bytes(6, "big"), bytes.fromhex(amf))
        ks = b["ck"] + b["ik"]
        fields = [app, rand.hex(), b["autn"].hex(), b["plain_autn"].hex(), b["res"].hex(), b["ck"].hex(), b["ik"].hex(), naf_id.hex(),
                  impi.hex(), kdf(ks, b"gba-me", rand, impi, naf_id).hex(), kdf(ks, b"gba-u", rand, impi, naf_id).hex()]
        lines.append("    { " + ", ".join(f'"{f}"' for f in fields) + " },")
    return C_HEADER + "/* Made by tests/gba_reference.py: TS 33.220 v19.1 GBA_U by the second implementation (application, RAND, AUTN*, AUTN, RES, CK, IK, NAF_Id, IMPI, Ks_ext_NAF, Ks_int_NAF). */\n" + \
        "\n".join(lines) + "\n"


def main() -> int:
    _self_check()
    text = vectors()
    if len(sys.argv) > 1:
        if open(sys.argv[1], encoding="utf-8").read() != text:
            print(f"{sys.argv[1]} is not what tests/gba_reference.py makes", file=sys.stderr)
            return 1
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
