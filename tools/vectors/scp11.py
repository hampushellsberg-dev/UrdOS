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

"""UrdOS vectors (A102): SCP11a's CERT.OCE.ECKA that tests/test_scp11.c submits with PERFORM
SECURITY OPERATION, made and signed by Python's `cryptography`, which shares no code with the card.

GP Amendment F v1.2 Table 6-12 (the certificate: '93', '42', '5F20', '95', '5F24', optionally 'BF20',
'7F49' with 'B0' the point and 'F0' the Key Parameter Reference, '5F37' the signature) and Table 6-13 (the
signed data: the TLVs before '5F37' in that order); the signature ECDSA with SHA-256 on P-256 in the plain
r || s form of GPCS v2.4 B.4.3. The CA's key (PK.CA-KLOC.ECDSA) and the OCE's static key pair (SK.OCE.ECKA,
PK.OCE.ECKA) are test keys made at generation time. For SCP11c also certificates with 'BF20' (Table B-2).

Usage: scp11.py > tests/vectors/scp11.inc
       scp11.py --check tests/vectors/scp11.inc     (tools/vectors/kept.py: every value made again from the kept keys,
                                                    every signature verified with the kept PK.CA-KLOC.ECDSA)
"""
from __future__ import annotations

import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, utils  # noqa: E402

from kept import Vectors  # noqa: E402

V = Vectors(sys.argv)


def tlv(tag: bytes, value: bytes) -> bytes:
    assert len(value) < 0x80
    return tag + bytes([len(value)]) + value


def length(n: int) -> bytes:
    """A BER length in its shortest form (a certificate over 255 octets)."""
    return bytes([n]) if n < 0x80 else b"\x81" + bytes([n]) if n < 0x100 else b"\x82" + n.to_bytes(2, "big")


def point(key: ec.EllipticCurvePublicKey) -> bytes:
    n = key.public_numbers()
    return b"\x04" + n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")


def verifies(pub: ec.EllipticCurvePublicKey, sig: bytes, body: bytes) -> bool:
    try:
        pub.verify(utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), body, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def certificate(name: str, ca: ec.EllipticCurvePrivateKey | None, ca_pub: ec.EllipticCurvePublicKey, q: bytes, subject: bytes, usage: bytes,
                bf20: bytes | None, bad: bool, csn: bytes = b"\x01", discretionary: bytes | None = None) -> bytes:
    body = tlv(b"\x93", csn) + tlv(b"\x42", b"CA1") + tlv(b"\x5F\x20", subject) + tlv(b"\x95", usage) + tlv(b"\x5F\x24", bytes.fromhex("20301231"))
    if discretionary is not None:
        # Table 6-12's '73', discretionary data in BER-TLV, long enough that the certificate exceeds 255 octets.
        body += b"\x73" + length(len(discretionary)) + discretionary
    if bf20 is not None:
        body += tlv(b"\xBF\x20", bf20)
    body += tlv(b"\x7F\x49", tlv(b"\xB0", q) + b"\xF0\x01\x00")
    if ca is not None:
        r, s = utils.decode_dss_signature(ca.sign(body, ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        if bad:
            sig = sig[:10] + bytes([sig[10] ^ 0x01]) + sig[11:]
    else:
        # The kept certificate's signature: one that verifies, or for `bad` one that does not while its flipped octet does.
        sig = V.get(name)[-64:]
        good = sig[:10] + bytes([sig[10] ^ 0x01]) + sig[11:] if bad else sig
        V.verified(name, verifies(ca_pub, good, body) and (not bad or not verifies(ca_pub, sig, body)))
    value = body + b"\x5F\x37\x40" + sig
    return b"\x7F\x21" + (length(len(value)) if len(value) >= 0x80 else b"\x81" + bytes([len(value)])) + value


def main() -> int:
    if V.checking:
        ca = None
        ca_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), V.get("SCP11_CA_Q"))
        oce = ec.derive_private_key(int.from_bytes(V.get("SCP11_OCE_D"), "big"), ec.SECP256R1())
    else:
        ca = ec.generate_private_key(ec.SECP256R1())
        ca_pub = ca.public_key()
        oce = ec.generate_private_key(ec.SECP256R1())
    q = point(oce.public_key())
    V.comment(C_HEADER + "/* Written by tools/vectors/scp11.py; do not edit. GP Amendment F v1.2 Tables 6-12 and 6-13, GPCS v2.4 B.4.3. */")
    V.out("SCP11_CA_Q", point(ca_pub))
    V.out("SCP11_OCE_D", oce.private_numbers().private_value.to_bytes(32, "big"))
    V.out("SCP11_OCE_Q", q)
    V.out("SCP11_OWNER", b"\x4D\x4E\x4F")
    for name, subject, usage, bf20, bad in (
            ("SCP11_CERT_OWNER", b"\x4D\x4E\x4F", b"\x00\x80", None, False),
            ("SCP11_CERT_OTHER", b"\x99\x98", b"\x00\x80", None, False),
            ("SCP11_CERT_BAD", b"\x4D\x4E\x4F", b"\x00\x80", None, True),
            ("SCP11_CERT_USAGE_82", b"\x4D\x4E\x4F", b"\x82", None, False),
            ("SCP11_CERT_BF20", b"\x4D\x4E\x4F", b"\x00\x80", bytes.fromhex("C50180"), False),
            # GP5, SCP11c (Annex B, Table B-2): 'E3' { '8A', 'C5' }, 'EF' { '8B', '8C', '8D', '8E', '8F', and a tag the card ignores }.
            ("SCP11_CERT_C_ANY", b"\x99\x98", b"\x00\x80", AUTH, False),
            ("SCP11_CERT_C_OWNER", b"\x4D\x4E\x4F", b"\x00\x80", AUTH, False),
            ("SCP11_CERT_BF20_BAD", b"\x99\x98", b"\x00\x80", bytes.fromhex("E3038A0501"), False)):
        V.out(name, certificate(name, ca, ca_pub, q, subject, usage, bf20, bad))
    # GP5, a chain (clause 6.4.1): CERT.KA-KLOC.ECDSA ('82', CSN '02', its key the KA's) signed by the CA; CERT.OCE.ECKA
    # signed by the KA.
    if V.checking:
        ka = None
        ka_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), V.get("SCP11_KA_Q"))
    else:
        ka = ec.generate_private_key(ec.SECP256R1())
        ka_pub = ka.public_key()
    V.out("SCP11_KA_Q", point(ka_pub))
    V.out("SCP11_CERT_KA", certificate("SCP11_CERT_KA", ca, ca_pub, point(ka_pub), b"KA1", b"\x82", None, False, b"\x02"))
    V.out("SCP11_CERT_KA_BAD", certificate("SCP11_CERT_KA_BAD", ca, ca_pub, point(ka_pub), b"KA1", b"\x82", None, True, b"\x02"))
    V.out("SCP11_CERT_KA_BF20", certificate("SCP11_CERT_KA_BF20", ca, ca_pub, point(ka_pub), b"KA1", b"\x82", bytes.fromhex("C50180"), False, b"\x02"))
    V.out("SCP11_CERT_OCE_BY_KA", certificate("SCP11_CERT_OCE_BY_KA", ka, ka_pub, q, b"\x4D\x4E\x4F", b"\x00\x80", None, False))
    # A CERT.OCE.ECKA of the owner over 255 octets (Table 6-8, P1 b8: PERFORM SECURITY OPERATION in parts): a '73'
    # of three proprietary data objects of 60 octets each (no 'BF20': the certificate is SCP11a's, clause 6.5.2.3).
    V.out("SCP11_CERT_LONG", certificate("SCP11_CERT_LONG", ca, ca_pub, q, b"\x4D\x4E\x4F", b"\x00\x80", None, False,
                                         discretionary=b"".join(bytes([0xC0 + i, 60]) + bytes([0x30 + i]) * 60 for i in range(3))))
    return V.finish()


AUTH = bytes.fromhex("E30C8A05A000000151C503800000" "EF218B047F2100A68C0242458D0280508E07A00000015153508F05A000000152990100")

if __name__ == "__main__":
    sys.exit(main())
