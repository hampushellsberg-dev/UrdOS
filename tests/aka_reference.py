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

"""UrdOS tests: the USIM test algorithm a second time, as the text of 3GPP TS 34.108 v15.2 clause 8.1.2 has it.

The card's implementation (core/src/aka.c) works on bytes. This one works on the bit strings of the
specification: a value is an integer with its bit 0 on the left, and every slice is written with the
bit numbers the text uses. The two were written apart and are held against each other by the tests.
"""
from __future__ import annotations

AMF_RESYNCH = bytes.fromhex("FFFF")


def bits(value: bytes, first: int, last: int) -> int:
    """VALUE[bits first, ..., last], bit 0 being the most significant bit of the first byte."""
    width = len(value) * 8
    number = int.from_bytes(value, "big")
    return (number >> (width - 1 - last)) & ((1 << (last - first + 1)) - 1)


def to_bytes(number: int, bit_count: int) -> bytes:
    return number.to_bytes(bit_count // 8, "big")


def xdout_of(key: bytes, rand: bytes) -> bytes:
    """Step 1: XDOUT[bits 0..127] = K[bits 0..127] XOR RAND[bits 0..127]."""
    assert len(key) == 16 and len(rand) == 16
    return to_bytes(int.from_bytes(key, "big") ^ int.from_bytes(rand, "big"), 128)


def f2(xdout: bytes, n: int) -> bytes:
    """RES[bits 0..n] = XDOUT[bits 0..n]."""
    return to_bytes(bits(xdout, 0, n), n + 1)


def f3(xdout: bytes) -> bytes:
    """CK = XDOUT[bits 8,9,...,126,127,0,1,...,6,7]."""
    return to_bytes((bits(xdout, 8, 127) << 8) | bits(xdout, 0, 7), 128)


def f4(xdout: bytes) -> bytes:
    """IK = XDOUT[bits 16,17,...,126,127,0,1,...,14,15]."""
    return to_bytes((bits(xdout, 16, 127) << 16) | bits(xdout, 0, 15), 128)


def f5(xdout: bytes) -> bytes:
    """AK = XDOUT[bits 24,25,...,70,71]."""
    return to_bytes(bits(xdout, 24, 71), 48)


def f1(xdout: bytes, cdout: bytes) -> bytes:
    """XMAC = XDOUT[bits 0..63] XOR CDOUT[bits 0..63]."""
    return to_bytes(bits(xdout, 0, 63) ^ int.from_bytes(cdout, "big"), 64)


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def c2(res: bytes) -> bytes:
    """3GPP TS 33.102 v19.1 clause 6.8.1.2: SRES = XRES*1 xor XRES*2 xor XRES*3 xor XRES*4."""
    padded = res + bytes(16 - len(res))
    out = bytes(4)
    for part in range(4):
        out = xor(out, padded[4 * part:4 * part + 4])
    return out


def c3(ck: bytes, ik: bytes) -> bytes:
    """Kc = CK1 xor CK2 xor IK1 xor IK2."""
    return xor(xor(ck[:8], ck[8:]), xor(ik[:8], ik[8:]))


def network_autn(key: bytes, rand: bytes, sqn: bytes, amf: bytes) -> bytes:
    """Step 5, the side of the network: AUTN = SQN xor AK || AMF || MAC."""
    xdout = xdout_of(key, rand)
    mac = f1(xdout, sqn + amf)
    return xor(sqn, f5(xdout)) + amf + mac


def card(key: bytes, rand: bytes, autn: bytes, res_bits: int = 128) -> dict[str, bytes | str]:
    """What the test USIM does with a challenge (clauses 8.1.2.1 to 8.1.2.3)."""
    xdout = xdout_of(key, rand)
    ak = f5(xdout)
    sqn = xor(autn[:6], ak)
    amf, mac = autn[6:8], autn[8:16]
    if f1(xdout, sqn + amf) != mac:
        return {"result": "mac failure"}
    if amf == AMF_RESYNCH:
        mac_s = f1(xdout, sqn + bytes(2))
        return {"result": "sync failure", "auts": xor(sqn, ak) + mac_s}
    res, ck, ik = f2(xdout, res_bits - 1), f3(xdout), f4(xdout)
    return {"result": "accepted", "res": res, "ck": ck, "ik": ik, "kc": c3(ck, ik), "sres": c2(res)}


def gsm(key: bytes, rand: bytes, res_bits: int = 128) -> dict[str, bytes]:
    """RES, CK and IK of the challenge alone, then SRES and Kc by the conversion functions."""
    xdout = xdout_of(key, rand)
    res, ck, ik = f2(xdout, res_bits - 1), f3(xdout), f4(xdout)
    return {"sres": c2(res), "kc": c3(ck, ik)}
