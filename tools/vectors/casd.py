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

"""UrdOS vectors (A101): GP Amendment A v1.2 scenario #3, the Key Agreement Model, as the
Application Provider computes it with Python's `cryptography`, which shares no code with the card.

Clause 3.5.4: ShS from ePK.AP.ECKA and SK.CASD.ECKA (TR-03111 ECKA-DH, the x coordinate), KeyData by the X9.63 KDF with
SHA-256 over SharedInfo (Table 3-28: key usage qualifier, key type, key length, the DR when asked, HostID-LV, IIN-LV,
CIN-LV when asked), KeyData assigned by Table 3-30 (one length: the receipt key, then S-ENC, S-MAC, DEK) or Table 3-31
(different lengths: a receipt key of 16, then each key), the receipt an AES CMAC (NIST SP 800-38B) over Table 3-32 ('A6'
as sent, '85' DR). The keys are fixed test scalars, so the file is made again byte for byte (tools/vectors/check.py).

Usage: casd.py <out.inc>
"""
from __future__ import annotations

import hashlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

from cryptography.hazmat.primitives import cmac, hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF

CURVES = {"P256": ec.SECP256R1(), "BRP256": ec.BrainpoolP256R1()}
# SK.CASD.ECKA of each curve and the AP's ephemeral scalars: fixed test values.
CASD_D = {"P256": 0x3A1B2C3D4E5F60718293A4B5C6D7E8F90112233445566778899AABBCCDDEEFF0,
          "BRP256": 0x2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F708192A3B4C5D6E7F80911}
AP_D = [0x1122334455667788990011223344556677889900AABBCCDDEEFF001122334455,
        0x0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A69788796A5B4C3D2E1F0,
        0x0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20,
        0x7E6D5C4B3A29180716253443526170819203A4B5C6D7E8F9A0B1C2D3E4F50617]
# The issuer domain's IIN and CIN (Data Store '42' and '45') the test card is given, and the HostID of case B.
IIN = bytes.fromhex("4D4E4F")
CIN = bytes.fromhex("0102")
HOST_ID = bytes.fromhex("ABCD")
# SK.CASD.CT of scenario #2.B: fixed test keys of 2048 and 1024 bits (their primes), and the OAEP seeds of the cipher texts.
RSA_PQ = {2048: (0xe5a5ac0631da8cacfb4bf39dd51942b3dcebc43f0e22f51d366505361ba0d81bd11c9521f15cfdd5b25e582da9ede368a3be14d89ba54b0227660a8592af7b06e29c4f977f540dc82b8167bb3db308ca1e69ddb5f07d7b524cf8a14e18a7ea6d9f66ab4cc6021b4cc9556176a83a01826c6bd6c299ffe22b3c8eac3d09448075,
                 0xbad8b57c47e724ac0c21fa3cc9ca783acf0196780ccc4717a705749e8d71e376f2c73dc9a4634325b20c135cb1c813c659e8fa3cde52e6411b72a3a24c65dcec37a95b1ed4f90da2493b3bca7a755425eb04198782fa47249169ebbcf24d371dd7de79434043bf4db34f60bc802d55baffc06af16ca1241a88fe8f64060207d9),
          1024: (0xe85f8bf333e9a8eee960af4c7c3a06779fe8eba6ab48f2b7c7e13eed08da78835e98d1cc1e62b2b7aae25bbfc8ead66b7306f2410ec36ca810fe4aee3fa97c55,
                 0xd7186d05314a628161121b7f32ab8dcfe007b00ce703bef1d2353869e6bba348f0fa0f382d8264ec705748571b161d3906eb68920607172a76afb6617f4c67c9)}
OAEP_SEED = bytes(range(0x20, 0x40))
# Scenario #4: the CA's key (PK.CA.ECDSA in the CASD), the AP's static and ephemeral keys, the target APSD's AID.
CA4_D = 0x5A5B5C5D5E5F606162636465666768696A6B6C6D6E6F707172737475767778
AP4_D = 0x4142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F
AP4_E = 0x3132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F
APSD_AID = bytes.fromhex("A000000151000001")


def tlv(tag: bytes, value: bytes) -> bytes:
    assert len(value) < 0x80
    return tag + bytes([len(value)]) + value


def point(key: ec.EllipticCurvePublicKey) -> bytes:
    n = key.public_numbers()
    return b"\x04" + n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")


def lv(v: bytes) -> bytes:
    return bytes([len(v)]) + v


def case(name: str, curve: str, ap: int, crt: bytes, keys: list[tuple[int, int, int]], by_b9: bool, ids: bool, dr: bytes | None) -> list[str]:
    casd = ec.derive_private_key(CASD_D[curve], CURVES[curve])
    eph = ec.derive_private_key(ap, CURVES[curve])
    shs = eph.exchange(ec.ECDH(), casd.public_key())
    qualifier, ktype, klen = (keys[0][0], keys[0][1], keys[0][2]) if by_b9 else (0x10, keys[0][1], keys[0][2])
    info = bytes([qualifier, ktype, klen]) + (dr or b"")
    if ids:
        info += lv(HOST_ID) + lv(IIN) + lv(CIN)
    receipt_len = 16 if by_b9 else keys[0][2]
    total = receipt_len + sum(k[2] for k in keys)
    key_data = X963KDF(algorithm=hashes.SHA256(), length=total, sharedinfo=info).derive(shs)
    c = cmac.CMAC(algorithms.AES(key_data[:receipt_len]))
    c.update(crt + (tlv(b"\x85", dr) if dr else b""))
    receipt = c.finalize()
    return [f'#define CASD_{name}_CRT "{crt.hex().upper()}"',
            f'#define CASD_{name}_EPK "{point(eph.public_key()).hex().upper()}"',
            f'#define CASD_{name}_RECEIPT "{receipt.hex().upper()}"',
            f'#define CASD_{name}_KEYS "{key_data[receipt_len:].hex().upper()}"']


def mgf1(seed: bytes, n: int) -> bytes:
    out = b""
    c = 0
    while len(out) < n:
        out += hashlib.sha256(seed + c.to_bytes(4, "big")).digest()
        c += 1
    return out[:n]


def oaep(key: rsa.RSAPrivateKey, message: bytes) -> bytes:
    """RSAES-OAEP of RFC 8017 clause 7.1.1 with SHA-256, MGF1 SHA-256, an empty label and a fixed seed (so the file is the
    same each run); held to the outside implementation by decrypting it with Python's cryptography."""
    pub = key.public_key().public_numbers()
    k = (pub.n.bit_length() + 7) // 8
    db = hashlib.sha256(b"").digest() + b"\x00" * (k - len(message) - 2 * 32 - 2) + b"\x01" + message
    masked_db = bytes(a ^ b for a, b in zip(db, mgf1(OAEP_SEED, k - 33)))
    masked_seed = bytes(a ^ b for a, b in zip(OAEP_SEED, mgf1(masked_db, 32)))
    em = b"\x00" + masked_seed + masked_db
    c = pow(int.from_bytes(em, "big"), pub.e, pub.n).to_bytes(k, "big")
    oaep_spec = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    assert key.decrypt(c, oaep_spec) == message
    return c


def rsa_key(bits: int) -> rsa.RSAPrivateKey:
    p, q = RSA_PQ[bits]
    e = 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    return rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p), rsa.RSAPublicNumbers(e, p * q)).private_key()


def crt_lines(name: str, key: rsa.RSAPrivateKey) -> list[str]:
    n = key.private_numbers()
    half = key.key_size // 16
    parts = [("P", n.p), ("Q", n.q), ("PQ", n.iqmp), ("DP", n.dmp1), ("DQ", n.dmq1)]
    return [f'#define CASD_{name}_{tag} "{v.to_bytes(half, "big").hex().upper()}"' for tag, v in parts]


def certificate4(ca: ec.EllipticCurvePrivateKey, ap_q: bytes, aid: bytes, a6: bytes, usage: bytes = b"\x00\x80", bad: bool = False,
                 reference: bytes = b"\x00", dd53: bool = False) -> bytes:
    """CERT.AP.ECKA (Tables 3-6, 3-7, 3-35): the signed TLVs, then '5F37' ECDSA SHA-256 in plain r || s (GPCS v2.4 B.4.3),
    deterministic (RFC 6979) so that the file is the same each run; verified again with the CA's public key."""
    body = (tlv(b"\x93", b"\x01") + tlv(b"\x42", b"CA1") + tlv(b"\x5F\x20", b"AP") + tlv(b"\x95", usage) + tlv(b"\x5F\x24", bytes.fromhex("20301231"))
            + tlv(b"\x45", b"\x01\x02") + (tlv(b"\x53", tlv(b"\x4F", aid) + a6) if dd53 else tlv(b"\x73", tlv(b"\x4F", aid) + a6))
            + tlv(b"\x7F\x49", tlv(b"\xB0", ap_q) + b"\xF0\x01" + reference))
    der = ca.sign(body, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    ca.public_key().verify(der, body, ec.ECDSA(hashes.SHA256()))
    r, s_ = utils.decode_dss_signature(der)
    sig = r.to_bytes(32, "big") + s_.to_bytes(32, "big")
    if bad:
        sig = sig[:5] + bytes([sig[5] ^ 0x01]) + sig[6:]
    whole = body + tlv(b"\x5F\x37", sig)
    return b"\x7F\x21" + (bytes([len(whole)]) if len(whole) < 0x80 else b"\x81" + bytes([len(whole)])) + whole


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    lines = [C_HEADER + "/* Written by tools/vectors/casd.py; do not edit. GP Amendment A v1.2 clause 3.5.4, Tables 3-17 to 3-33. */"]
    for curve in ("P256", "BRP256"):
        casd = ec.derive_private_key(CASD_D[curve], CURVES[curve])
        lines.append(f'#define CASD_SK_{curve} "{CASD_D[curve].to_bytes(32, "big").hex().upper()}"')
        lines.append(f'#define CASD_PK_{curve} "{point(casd.public_key()).hex().upper()}"')
    # A: Table 3-17, three AES-128 keys at '30', no parameters: the other keys deleted.
    a = tlv(b"\xA6", tlv(b"\x90", b"\x03\x00") + tlv(b"\x95", b"\x10") + tlv(b"\x80", b"\x88") + tlv(b"\x81", b"\x10") + tlv(b"\x83", b"\x30"))
    lines += case("A", "P256", AP_D[0], a, [(0x10, 0x88, 16)] * 3, False, False, None)
    # B: brainpoolP256r1, AES-256 at '31' with the IDs, the counter and the access '01'; existing keys kept.
    b = tlv(b"\xA6", tlv(b"\x90", b"\x03\x05") + tlv(b"\x95", b"\x10") + tlv(b"\x96", b"\x01") + tlv(b"\x80", b"\x88") + tlv(b"\x81", b"\x20")
            + tlv(b"\x83", b"\x31") + tlv(b"\x91", b"\x00\x00\x05") + tlv(b"\x84", HOST_ID))
    lines += case("B", "BRP256", AP_D[1], b, [(0x10, 0x88, 32)] * 3, False, True, None)
    # C: Table 3-18, keys of three lengths at '32' (KeyData by Table 3-31), existing keys kept.
    c = tlv(b"\xA6", tlv(b"\x90", b"\x03\x01") + tlv(b"\x83", b"\x32")
            + tlv(b"\xB9", tlv(b"\x95", b"\x34") + tlv(b"\x80", b"\x88") + tlv(b"\x81", b"\x18"))
            + tlv(b"\xB9", tlv(b"\x95", b"\x3C") + tlv(b"\x80", b"\x88") + tlv(b"\x81", b"\x10"))
            + tlv(b"\xB9", tlv(b"\x95", b"\xC8") + tlv(b"\x80", b"\x88") + tlv(b"\x81", b"\x20")))
    lines += case("C", "P256", AP_D[2], c, [(0x34, 0x88, 24), (0x3C, 0x88, 16), (0xC8, 0x88, 32)], True, False, None)
    # D: an SCP80 key set '02' (KIc, KID, KIK) of AES-128 with its five-octet counter, existing keys kept.
    d = tlv(b"\xA6", tlv(b"\x90", b"\x03\x01") + tlv(b"\x95", b"\x10") + tlv(b"\x80", b"\x88") + tlv(b"\x81", b"\x10") + tlv(b"\x83", b"\x02")
            + tlv(b"\x91", bytes.fromhex("0000000009")))
    lines += case("D", "P256", AP_D[3], d, [(0x10, 0x88, 16)] * 3, False, False, None)
    # G: case A with a DR that Python picks (Table 3-27: 16 octets): the test's own KDF loop is held to these values.
    g = tlv(b"\xA6", tlv(b"\x90", b"\x03\x02") + a[6:])
    lines += case("G", "P256", AP_D[0], g, [(0x10, 0x88, 16)] * 3, False, False, bytes(range(0xD0, 0xE0)))
    lines.append(f'#define CASD_G_DR "{bytes(range(0xD0, 0xE0)).hex().upper()}"')
    # E: scenario #2.B (clause 3.5.3), three AES-128 keys at '31' ciphered by PK.CASD.CT (Table 3-23: ENC, MAC, DEK).
    k2048 = rsa_key(2048)
    lines += crt_lines("CT2048", k2048)
    lines += crt_lines("CT1024", rsa_key(1024))
    e = tlv(b"\xA6", tlv(b"\x90", b"\x04") + tlv(b"\x95", b"\x10") + tlv(b"\x80", b"\x88") + tlv(b"\x81", b"\x10") + tlv(b"\x83", b"\x31"))
    keys = bytes(range(0x50, 0x80))
    lines.append(f'#define CASD_E_CRT "{e.hex().upper()}"')
    lines.append(f'#define CASD_E_KEYS "{keys.hex().upper()}"')
    lines.append(f'#define CASD_E_CIPHERED "{oaep(k2048, keys).hex().upper()}"')
    lines.append(f'#define CASD_E_CIPHERED_SHORT "{oaep(k2048, keys[:32]).hex().upper()}"')
    # F: scenario #4 (clause 3.5.5): ShSss = SK.AP.ECKA with PK.CASD.ECKA (P-256), the certificates, the AP's ephemeral key.
    curve = CURVES["P256"]
    ca = ec.derive_private_key(CA4_D, curve)
    ap = ec.derive_private_key(AP4_D, curve)
    eph = ec.derive_private_key(AP4_E, curve)
    casd = ec.derive_private_key(CASD_D["P256"], curve)
    f = tlv(b"\xA6", tlv(b"\x90", b"\x05\x00") + tlv(b"\x95", b"\x10") + tlv(b"\x80", b"\x88") + tlv(b"\x81", b"\x10") + tlv(b"\x83", b"\x30"))
    lines.append(f'#define CASD_CA4_Q "{point(ca.public_key()).hex().upper()}"')
    lines.append(f'#define CASD_AP4_ESK "{AP4_E.to_bytes(32, "big").hex().upper()}"')
    lines.append(f'#define CASD_AP4_EPK "{point(eph.public_key()).hex().upper()}"')
    lines.append(f'#define CASD_F_SHSS "{ap.exchange(ec.ECDH(), casd.public_key()).hex().upper()}"')
    lines.append(f'#define CASD_F_CRT "{f.hex().upper()}"')
    lines.append(f'#define CASD_F_AID "{APSD_AID.hex().upper()}"')
    # The card's side of #4 with a fixed stand-in for its one-time eSK.SD.ECKA: ePK.SD.ECKA, the receipt of Table 3-36 over
    # '4F', 'A6' and '7F49', KeyData from ShSss || ShSee and Table 3-28 (Tables 3-29, 3-30), so the test's AP side is held to Python.
    esd = ec.derive_private_key(0x2122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F40, curve)
    shss = ap.exchange(ec.ECDH(), casd.public_key())
    shsee = esd.exchange(ec.ECDH(), eph.public_key())
    kd = X963KDF(algorithm=hashes.SHA256(), length=64, sharedinfo=b"\x10\x88\x10").derive(shss + shsee)
    mac = cmac.CMAC(algorithms.AES(kd[:16]))
    mac.update(tlv(b"\x4F", APSD_AID) + f + b"\x7F\x49\x41" + point(esd.public_key()))
    lines.append(f'#define CASD_F_EPK_SD "{point(esd.public_key()).hex().upper()}"')
    lines.append(f'#define CASD_F_RECEIPT "{mac.finalize().hex().upper()}"')
    lines.append(f'#define CASD_F_KEYS "{kd[16:].hex().upper()}"')
    q = point(ap.public_key())
    certs = {
        "F_CERT": certificate4(ca, q, APSD_AID, f),
        "F_CERT_BAD": certificate4(ca, q, APSD_AID, f, bad=True),
        "F_CERT_OTHER_AID": certificate4(ca, q, bytes.fromhex("A000000151000000"), f),
        "F_CERT_USAGE": certificate4(ca, q, APSD_AID, f, usage=b"\x00\x82"),
        "F_CERT_SCENARIO3": certificate4(ca, q, APSD_AID, tlv(b"\xA6", tlv(b"\x90", b"\x03\x00") + f[6:])),
        "F_CERT_DR": certificate4(ca, q, APSD_AID, tlv(b"\xA6", tlv(b"\x90", b"\x05\x02") + f[6:])),
        "F_CERT_SCP80": certificate4(ca, q, APSD_AID, tlv(b"\xA6", f[2:-1] + b"\x02")),
        "F_CERT_31": certificate4(ca, q, APSD_AID, tlv(b"\xA6", f[2:-1] + b"\x31")),
        "F_CERT_BRAINPOOL": certificate4(ca, q, APSD_AID, f, reference=b"\x03"),
        "F_CERT_53": certificate4(ca, q, APSD_AID, f, dd53=True),
        "F_CERT_31_IDS": certificate4(ca, q, APSD_AID, tlv(b"\xA6", tlv(b"\x90", b"\x05\x04") + f[6:-3] + b"\x83\x01\x31" + tlv(b"\x84", HOST_ID))),
    }
    for name, cert in certs.items():
        lines.append(f'#define CASD_{name} "{cert.hex().upper()}"')
    lines.append(f'#define CASD_IIN "{IIN.hex().upper()}"')
    lines.append(f'#define CASD_CIN "{CIN.hex().upper()}"')
    with open(sys.argv[1], "w", encoding="utf-8") as out:
        out.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
