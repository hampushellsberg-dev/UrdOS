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

"""MIKEY and the MBMS messages a second time, for the tests: IETF RFC 3830 with RFC 4563 as 3GPP TS 33.246
v19.0.0 clauses 6.4 and 6.5 use them, the MUK from GBA_U (TS 33.220 v19.1 Annex B.3), nothing of the card's code.

The PRF of RFC 3830 section 4.1.2 and the keys of section 4.1.4 on Python's hmac and hashlib (SHA-1); AES-CM of section
4.2.3 on the cryptography package's AES in CTR mode, IV = (S XOR (0x0000 || CSB ID || T)) || 0x0000 with T the COUNTER
padded to 64 bits (section 6.6); the MAC of section 5.2 over the message up to the MAC field; the MSK Verification
message of TS 33.246 clause 6.4.5.2 with its MAC over the message, IDi, IDr and the counter. Each primitive is held to a
published vector first (RFC 2202 for HMAC-SHA-1, NIST SP 800-38A F.5.1 for AES-128 in CTR mode, RFC 4231 for
HMAC-SHA-256). The messages are the steps tests/test_mbms.c runs, in its order; the MUKs are the Ks_int_NAF the card
derives in those steps (the first GBA vector of tests/data/gba_custom.inc, then the keys below).

    mbms_reference.py             the items tests/test_mbms.c includes, as a C initializer
    mbms_reference.py <file>      exit status 1 when <file> is not exactly those items
"""
from __future__ import annotations

import hashlib
import hmac
import pathlib
import re
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

sys.path.append(str(pathlib.Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

HERE = pathlib.Path(__file__).resolve().parent

# The identities of the tests: the BM-SC's FQDN (IDi, the NAF-ID without its Ua security protocol identifier) and the
# B-TIDs the ME writes into EF GBABP (IDr). TS 33.220 v19.1 Annex H.3: ( 0x01,0x00,0x00,0x00,0x03 ) and (..,0x04 ) for MBMS.
FQDN1, FQDN2, FQDN3 = b"bmsc.example.test", b"bmsc2.example.test", b"bmsc3.example.test"
UA_HTTP, UA_SIP = bytes.fromhex("0100000003"), bytes.fromhex("0100000004")
BTID1, BTID2 = b"b@t", b"b2@t"
# A Key Domain ID of MCC || MNC (TS 33.246 clause 6.3.2.1) for the test network 001 01.
KDID = bytes.fromhex("00F110")


def hmac_sha1(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha1).digest()


def prf(inkey: bytes, label: bytes, out_len: int) -> bytes:
    # RFC 3830 4.1.2: n = inkey_len / 256 rounded up, m = outkey_len / 160 rounded up, P(s_i, label, m) XORed.
    n = -(-len(inkey) // 32)
    m = -(-out_len // 20)
    out = bytes(20 * m)
    for i in range(n):
        s = inkey[32 * i:32 * (i + 1)]
        a = label
        p = b""
        for _ in range(m):
            a = hmac_sha1(s, a)
            p += hmac_sha1(s, a + label)
        out = bytes(x ^ y for x, y in zip(out, p))
    return out[:out_len]


def keys(psk: bytes, csb: int, rand: bytes) -> dict[str, bytes]:
    # RFC 3830 4.1.4: label = constant || 0xFF || csb_id || RAND; 128-bit encryption, 112-bit salt, 160-bit authentication.
    def label(constant: int) -> bytes:
        return constant.to_bytes(4, "big") + b"\xff" + csb.to_bytes(4, "big") + rand
    return {"encr": prf(psk, label(0x150533E1), 16), "salt": prf(psk, label(0x29B88916), 14), "auth": prf(psk, label(0x2D22AC75), 20)}


def aes_cm(k: dict[str, bytes], csb: int, ts: int, data: bytes) -> bytes:
    x = b"\x00\x00" + csb.to_bytes(4, "big") + ts.to_bytes(8, "big")
    iv = bytes(a ^ b for a, b in zip(k["salt"], x)) + b"\x00\x00"
    enc = Cipher(algorithms.AES(k["encr"]), modes.CTR(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def gba_u(ks: bytes, rand: bytes, impi: bytes, naf_id: bytes) -> bytes:
    # TS 33.220 v19.1 Annex B.2.0 and B.3: HMAC-SHA-256(Ks, 0x01 || "gba-u" || L0 || RAND || L1 || IMPI || L2 || NAF_Id || L3).
    s = b"\x01"
    for p in (b"gba-u", rand, impi, naf_id):
        s += p + len(p).to_bytes(2, "big")
    return hmac.new(ks, s, hashlib.sha256).digest()


def key_data(key: bytes, ktype: int, kv: int, salt: bytes = b"", vf: bytes = b"", vt: bytes = b"") -> bytes:
    # RFC 3830 6.13 and 6.14: Next payload (last), Type || KV, Key data len, Key data, {Salt len, Salt}, {VF len, VF, VT len, VT}.
    out = bytes([0, (ktype << 4) | kv]) + len(key).to_bytes(2, "big") + key
    if ktype in (1, 3):
        out += len(salt).to_bytes(2, "big") + salt
    if kv == 2:
        out += bytes([len(vf)]) + vf + bytes([len(vt)]) + vt
    return out


def message(k: dict[str, bytes] | None, csb: int, ts: int, ext: bytes, *, v: bool = False, rand: bytes | None = None,
            ids: tuple[bytes, bytes] | None = None, plain: bytes = b"", streaming: bool = False, extra: bytes | None = None,
            mac_alg: int = 1, encr_alg: int = 1, ts_type: int = 2) -> bytes:
    """A pre-shared key message of Figure 6.5 (rand and ids given) or 6.7, its KEMAC enciphered and MACed under k."""
    payloads: list[tuple[int, bytes]] = []
    if extra is not None:
        payloads.append((21, bytes([0]) + len(extra).to_bytes(2, "big") + extra))  # a Vendor ID extension, unknown to the MGV-F
    payloads.append((21, bytes([3]) + len(ext).to_bytes(2, "big") + ext))
    payloads.append((5, bytes([ts_type]) + (ts.to_bytes(4, "big") if ts_type == 2 else ts.to_bytes(8, "big"))))
    if rand is not None:
        payloads.append((11, bytes([len(rand)]) + rand))
    if ids is not None:
        for ident in ids:
            payloads.append((6, bytes([0]) + len(ident).to_bytes(2, "big") + ident))
    if streaming:
        # An SRTP policy (RFC 3830 6.10.1): its first parameter, the encryption algorithm AES-CM (1).
        params = bytes([0, 1, 1])
        payloads.append((10, bytes([1, 0]) + len(params).to_bytes(2, "big") + params))
    encr = aes_cm(k, csb, ts, plain) if (k is not None and encr_alg == 1) else plain
    payloads.append((1, bytes([encr_alg]) + len(encr).to_bytes(2, "big") + encr + bytes([mac_alg])))
    hdr = bytes([1, 0, payloads[0][0], (0x80 if v else 0), *csb.to_bytes(4, "big")])
    hdr += bytes([1, 0]) + bytes([0, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0]) if streaming else bytes([0, 1])
    out = hdr
    for i, (_, body) in enumerate(payloads):
        nxt = payloads[i + 1][0] if i + 1 < len(payloads) else 0
        out += bytes([nxt]) + body
    if mac_alg == 1:
        out += hmac_sha1(k["auth"], out)
    return out


def verification(k: dict[str, bytes], csb: int, ts: int, idi: bytes, idr: bytes) -> bytes:
    # TS 33.246 clause 6.4.5.2: HDR || T || IDr || V; the MAC over it, then IDi, IDr and the counter (RFC 3830 5.2).
    msg = bytes([1, 1, 5, 0, *csb.to_bytes(4, "big"), 0, 1])
    msg += bytes([6, 2]) + ts.to_bytes(4, "big")
    msg += bytes([9, 0]) + len(idr).to_bytes(2, "big") + idr
    msg += bytes([0, 1])
    return msg + hmac_sha1(k["auth"], msg + idi + idr + ts.to_bytes(4, "big"))


def ext(msk_id: int, mtk_id: int | None = None) -> bytes:
    # RFC 4563 section 4 with TS 33.246 Figures 6.4a and 6.4b: Key Domain ID, MSK ID, {MTK ID}.
    out = bytes([0, 3]) + KDID + bytes([1, 4]) + msk_id.to_bytes(4, "big")
    if mtk_id is not None:
        out += bytes([2, 2]) + mtk_id.to_bytes(2, "big")
    return out


def _self_check() -> None:
    # RFC 2202 test case 2 for HMAC-SHA-1 ("Jefe").
    assert hmac_sha1(b"Jefe", b"what do ya want for nothing?").hex() == "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    # NIST SP 800-38A F.5.1, CTR-AES128.Encrypt, the first block.
    enc = Cipher(algorithms.AES(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")),
                 modes.CTR(bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"))).encryptor()
    assert enc.update(bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")).hex() == "874d6191b620e3261bef6864990db6ce"
    # RFC 4231 test case 2 for HMAC-SHA-256.
    assert hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256).hexdigest() == \
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    # The PRF with one block of inkey and m = 1, written out by hand: HMAC(s, HMAC(s, label) || label).
    s, lab = bytes(range(32)), b"label"
    assert prf(s, lab, 20) == hmac_sha1(s, hmac_sha1(s, lab) + lab)
    # Two blocks of inkey: the two P XORed.
    s2 = bytes(range(40))
    p1 = hmac_sha1(s2[:32], hmac_sha1(s2[:32], lab) + lab)
    p2 = hmac_sha1(s2[32:], hmac_sha1(s2[32:], lab) + lab)
    assert prf(s2, lab, 20) == bytes(a ^ b for a, b in zip(p1, p2))


def items() -> list[tuple[str, bytes]]:
    # The first two USIM vectors of tests/data/gba_custom.inc (their SQNs grow, so one card takes both): the first
    # bootstrapping, then the second; the IMPI the ME gives is the first vector's both times.
    vectors = [re.findall(r'"([^"]*)"', line) for line in (HERE / "data" / "gba_custom.inc").read_text(encoding="utf-8").splitlines()
               if line.startswith('    { "U"')]
    assert len(vectors) >= 2
    rand1, ck1, ik1, impi = (bytes.fromhex(vectors[0][i]) for i in (1, 5, 6, 8))
    rand2, ck2, ik2 = (bytes.fromhex(vectors[1][i]) for i in (1, 5, 6))
    k1 = gba_u(ck1 + ik1, rand1, impi, FQDN1 + UA_HTTP)
    k2 = gba_u(ck2 + ik2, rand2, impi, FQDN1 + UA_HTTP)
    k3 = gba_u(ck2 + ik2, rand2, impi, FQDN2 + UA_SIP)
    k4 = gba_u(ck2 + ik2, rand2, impi, FQDN3 + UA_HTTP)
    r1, r2, r3, r4, r5 = (bytes([0xA0 + i] * 16) for i in range(5))
    m1, m2, m3, m4, m5 = (bytes([0x40 + i]) * 16 for i in range(5))
    t1, t2, t3 = bytes(range(0x60, 0x70)), bytes(range(0x70, 0x80)), bytes(range(0x80, 0x90))
    s1 = bytes(range(0x90, 0x9E))
    out: list[tuple[str, bytes]] = [("naf_id1", FQDN1 + UA_HTTP), ("naf_id2", FQDN2 + UA_SIP), ("naf_id3", FQDN3 + UA_HTTP), ("impi", impi),
                                   ("muk1", k1)]
    # The PRF alone (m = 2, the last 20 octets cut to 20) and the keys of the first message, for the functions under the command.
    out.append(("prf_out", prf(bytes(range(1, 21)), b"a label of the test", 40)))
    k = keys(k1, 0x11223344, bytes([0xA0] * 16))
    out.append(("keys1", k["encr"] + k["salt"] + k["auth"]))
    ids1 = (FQDN1, BTID1)
    kv = dict(vf=b"\x00\x01", vt=b"\x01\x00")

    def msk_msg(name: str, muk: bytes, csb: int, ts: int, msk_id: int, rand: bytes, key: bytes, ids: tuple[bytes, bytes], *, v: bool = False,
                vf: bytes = b"\x00\x01", vt: bytes = b"\x01\x00", **kw) -> dict[str, bytes]:
        k = keys(muk, csb, rand)
        plain = kw.pop("plain", None)
        if plain is None:
            plain = key_data(key, 0, 2, vf=vf, vt=vt)
        out.append((name, message(k, csb, ts, ext(msk_id), v=v, rand=rand, ids=ids, plain=plain, **kw)))
        if v:
            out.append((name + "_ver", verification(k, csb, ts, ids[0], ids[1])))
        return k

    def mtk_msg(name: str, msk: bytes, rand: bytes, csb: int, ts: int, msk_id: int, mtk_id: int, mtk: bytes, salt: bytes = b"") -> None:
        k = keys(msk, csb, rand)
        plain = key_data(mtk, 3 if salt else 0, 0, salt=salt)
        out.append((name, message(k, csb, ts, ext(msk_id, mtk_id), plain=plain)))
        out.append((name + "_out", mtk + salt))

    # Phase A: the MUK K1 (vector 1, B-TID "b@t", NAF_ID FQDN1 with the HTTP identifier).
    msk_msg("msk1", k1, 0x11223344, 1, 0x00010001, r1, m1, ids1, v=True)
    mtk_msg("mtk1", m1, r1, 0x55667788, 1, 0x00010001, 2, t1, s1)
    mtk_msg("mtk1_replay", m1, r1, 0x55667788, 1, 0x00010001, 3, t2)
    mtk_msg("mtk2", m1, r1, 0x55667788, 2, 0x00010001, 3, t2)
    # A fresh counter with an MTK ID not above SEQl: the SEQp freshness failure alone.
    mtk_msg("mtk_low", m1, r1, 0x55667788, 3, 0x00010001, 2, t1)
    mtk_msg("mtk_high", m1, r1, 0x55667788, 3, 0x00010001, 0x0101, t3)
    msk_msg("msk2", k1, 0x0BADCAFE, 2, 0x00010002, r2, m2, ids1, streaming=True, vf=b"\x00", vt=b"\xff")
    mtk_msg("mtk_m2", m2, r2, 0x01020304, 1, 0x00010002, 1, t3, s1)
    msk_msg("msk3", k1, 0x0BADCAFE, 3, 0x00010003, r3, m3, ids1)
    mtk_msg("mtk_m1_late", m1, r1, 0x55667788, 3, 0x00010001, 4, t3)
    out.append(("msk_pull", message(keys(k1, 0x77777777, r1), 0x77777777, 4, ext(0x00010000), rand=r1, ids=ids1)))
    msk_msg("msk_kv", k1, 0x12121212, 5, 0x00010003, r3, b"", ids1, plain=key_data(b"", 0, 2, vf=b"\x00\x05", vt=b"\x00\x04"))
    mtk_msg("mtk_m3", m3, r3, 0x13131313, 1, 0x00010003, 6, t1)
    msk_msg("msk_ext", k1, 0x14141414, 6, 0x00010004, r4, m4, ids1, extra=b"opaque to the MGV-F")
    mtk_msg("mtk_m4", m4, r4, 0x15151515, 1, 0x00010004, 2, t2)
    # The 2nd MSK ID of the record (the third MSK) sent again with its key: it becomes the 1st, valid again.
    msk_msg("msk_2nd", k1, 0x15161718, 7, 0x00010003, r3, m3, ids1)
    msk_msg("msk_bad", k1, 0x16161616, 7, 0x00010005, r5, m5, ids1)
    mtk_msg("mtk_m4_late", m4, r4, 0x15151515, 2, 0x00010004, 3, t2)
    # What the card cannot validate: the NULL MAC, AES-KW, an NTP timestamp (TS 33.246 6.4.5.1, Annex E).
    msk_msg("msk_nullmac", k1, 0x17171717, 8, 0x00010005, r5, m5, ids1, mac_alg=0)
    msk_msg("msk_aeskw", k1, 0x17171717, 8, 0x00010005, r5, m5, ids1, encr_alg=2)
    msk_msg("msk_ntp", k1, 0x17171717, 8, 0x00010005, r5, m5, ids1, ts_type=0)
    # Shapes: an MSK message with the Key Group 0, an MTK message given as an MSK update, an MSK with an SPI.
    msk_msg("msk_group0", k1, 0x18181818, 8, 0x00000005, r5, m5, ids1)
    msk_msg("msk_spi", k1, 0x18181818, 8, 0x00010005, r5, m5, ids1, plain=bytes([0, 0x01, 0, 16]) + m5 + bytes([1, 0xAA]))
    # A second Key Group fills EF MSK's two records; a third finds none empty ('98 66').
    # The 2nd MSK ID again, now with a TS of its own: back to the 1st with that TS.
    msk_msg("msk_back", k1, 0x1B1B1B1B, 8, 0x00010004, r4, m4, ids1)
    msk_msg("msk_g2", k1, 0x19191919, 9, 0x00020001, r1, m1, ids1)
    msk_msg("msk_g3", k1, 0x1A1A1A1A, 10, 0x00030001, r1, m1, ids1)
    # Phase B: the MUK K2 (the second bootstrapping, B-TID "b2@t"); a message under K1 is the last successfully used MUK's.
    msk_msg("msk_old", k1, 0x21212121, 7, 0x00010005, r5, m5, ids1)
    msk_msg("msk_stranger", k2, 0x22222222, 1, 0x00010005, r5, m5, (FQDN1, b"zz@t"))
    msk_msg("msk_new", k2, 0x23232323, 1, 0x00010005, r5, m5, (FQDN1, BTID2), v=True)
    # Phase C: two more Idi (the SIP identifier, then a third for the full EF MUK), then MUK Deletion.
    msk_msg("msk_idi2", k3, 0x31313131, 1, 0x00020001, r1, m1, (FQDN2, BTID2))
    msk_msg("msk_idi3", k4, 0x32323232, 1, 0x00020002, r1, m1, (FQDN3, BTID2))
    msk_msg("msk_new2", k2, 0x33333333, 2, 0x00010006, r5, m5, (FQDN1, BTID2))
    # A message of an MSK ID with no key at all: validated, its counter stored, EF MSK untouched.
    out.append(("msk_nokey", message(keys(k2, 0x34343434, r5), 0x34343434, 3, ext(0x00010006), rand=r5, ids=(FQDN1, BTID2))))
    return out


def text() -> str:
    lines = [f'    {{ "{name}", "{value.hex()}" }},' for name, value in items()]
    return (C_HEADER + "/* Made by tests/mbms_reference.py: MIKEY messages of TS 33.246 v19.0.0 and what the card answers to them (name, octets). */\n"
            + "\n".join(lines) + "\n")


def main() -> int:
    _self_check()
    made = text()
    if len(sys.argv) > 1:
        if open(sys.argv[1], encoding="utf-8").read() != made:
            print(f"{sys.argv[1]} is not what tests/mbms_reference.py makes", file=sys.stderr)
            return 1
        return 0
    sys.stdout.write(made)
    return 0


if __name__ == "__main__":
    sys.exit(main())
