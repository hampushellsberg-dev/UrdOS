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

"""UrdOS vectors: GP Amendment I v1.2 (SEMS), the Service Provider's side of a secured SEMS script, made by
Python's `cryptography` (ECDH, AES, the verification of every signature) and this file's own ECDSA with fixed
nonces (the signatures are verified by `cryptography` before they are written), none of it shared with the card.

What is made, after the clauses of the document:
- the CA-SEMS's keys (SK.CA-SEMS.ENC on brainpoolP256r1, PK.CA-SEMS.AUT on P-256), the CA-SEMS identifier and key
  identifier, CERT.CASD.ECDSA (Table 4-9, signed by a CA-KLCC key, clause 4.5.3) and SK.CASD.ECDSA;
- CERT.SP.AUT (Table 4-2): a root certificate signed with SK.CA-SEMS.AUT, a child signed with the root's SK.SP.AUT
  (clause 4.5.2.1), a 512-octet one, and the ones a card refuses, each for one rule of clause 6.2.5.1;
- the secured script of clause 4.6.1 and Figure 4-2: K from the ECDH of an ephemeral eSK.SP.ENC with PK.CA-SEMS.ENC and
  the KDF of clause 4.6.3.5 (the 128 most significant bits of SHA-256 over the shared secret), CT0 = E[K, K1],
  CTi = AES-CBC[Ki, Ki+1 || command i] (IV 0, the command's last block filled with filler octets), Hi = SHA-256(CTi ||
  Hi+1), the last Hn+1 a random array; the Authentication Frame '41' of Table 5-1 with the signature of Table 5-2.

Usage: sems.py <out.inc> | sems.py --check <kept.inc>
"""
from __future__ import annotations

import hashlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, utils  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402

# The two curves of clause 4.6.3.1 this card computes on: (p, a, b, Gx, Gy, n), from NIST SP 800-186 and RFC 5639.
P256 = (0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551)
BRP256 = (0xA9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377,
          0x7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9,
          0x26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6,
          0x8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262,
          0x547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997,
          0xA9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7)
CRYPTO = {id(P256): ec.SECP256R1(), id(BRP256): ec.BrainpoolP256R1()}

# Fixed test scalars.
CA_AUT_D = 0x1C2D3E4F5061728394A5B6C7D8E9FA0B1C2D3E4F5061728394A5B6C7D8E9FA0B   # SK.CA-SEMS.AUT, P-256
CA_ENC_D = 0x2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F708192A3B4C5D6E7F80912   # SK.CA-SEMS.ENC, brainpoolP256r1
OTHER_CA_D = 0x0D1E2F30415263748596A7B8C9DAEBFC0D1E2F30415263748596A7B8C9DAEBFC  # a CA-SEMS.AUT of another group
SP_ROOT_D = 0x3344556677889900AABBCCDDEEFF00112233445566778899AABBCCDDEEFF0011   # SK.SP.AUT of the root, brainpoolP256r1
SP_CHILD_D = 0x4455667788990011AABBCCDDEEFF00112233445566778899AABBCCDDEEFF0022  # SK.SP.AUT of the child, P-256 ('8F' '00')
CASD_D = 0x5566778899001122AABBCCDDEEFF00112233445566778899AABBCCDDEEFF0033      # SK.CASD.ECDSA, P-256
KLCC_D = 0x66778899001122BBAABBCCDDEEFF00112233445566778899AABBCCDDEEFF0044      # SK.CA-KLCC.ECDSA, P-256
SP_ENC_D = 0x778899001122CCBBAABBCCDDEEFF00112233445566778899AABBCCDDEEFF0055    # SK.SP.ENC.S4, P-256
EPH_D = 0x0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F21       # eSK.SP.ENC, brainpoolP256r1

CA_ID = bytes.fromhex("0A1B2C3D4E5F60718293A4B5C6D7E8F9")
KEY_ID = bytes.fromhex("1122334455667788")
ENC_ID = bytes.fromhex("A1A2A3A4A5A6A7A8B1B2B3B4B5B6B7B8C1C2C3C4C5C6C7C8")
ROOT_HOLDER = bytes.fromhex("5350000000000000000000000000AA01")
CHILD_HOLDER = bytes.fromhex("5350000000000000000000000000AA02")
SE_SERIAL = bytes.fromhex("89049032000000000000000000000001")
KLCC_ID = bytes.fromhex("4B4C4343")
SSD_AID = bytes.fromhex("A00000015153534401")
ISD_AID = bytes.fromhex("A000000151000000")


def inv(x: int, m: int) -> int:
    return pow(x, m - 2, m)


def add(c, p1, p2):
    p = c[0]
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % p == 0:
        return None
    if p1 == p2:
        lam = (3 * p1[0] * p1[0] + c[1]) * inv(2 * p1[1], p) % p
    else:
        lam = (p2[1] - p1[1]) * inv(p2[0] - p1[0], p) % p
    x = (lam * lam - p1[0] - p2[0]) % p
    return (x, (lam * (p1[0] - x) - p1[1]) % p)


def mul(c, k: int, pt=None):
    pt = (c[3], c[4]) if pt is None else pt
    r = None
    while k:
        if k & 1:
            r = add(c, r, pt)
        pt = add(c, pt, pt)
        k >>= 1
    return r


def point(c, d: int) -> bytes:
    x, y = mul(c, d)
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def check_point(c, d: int) -> None:
    """This file's point multiplication against `cryptography`'s."""
    n = ec.derive_private_key(d, CRYPTO[id(c)]).public_key().public_numbers()
    assert point(c, d) == b"\x04" + n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")


def sign(c, d: int, message: bytes, nonce_seed: int, want=None) -> tuple[int, int]:
    """ECDSA (GPCS v2.4 B.4.3: SHA-256 for 256 bits) with a nonce from a fixed seed, verified by `cryptography`."""
    e = int.from_bytes(hashlib.sha256(message).digest(), "big")
    k = nonce_seed
    while True:
        r = mul(c, k)[0] % c[5]
        s = inv(k, c[5]) * (e + r * d) % c[5]
        if r and s and (want is None or want(r, s)):
            break
        k += 1
    pub = ec.derive_private_key(d, CRYPTO[id(c)]).public_key()
    pub.verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
    return r, s


def rs(r: int, s: int) -> bytes:
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return b"\x81" + bytes([n])
    return b"\x82" + n.to_bytes(2, "big")


def tlv(tag: bytes, value: bytes) -> bytes:
    return tag + length(len(value)) + value


def signature_5_2(r: int, s: int) -> bytes:
    """Table 5-2: '30' with two '02' of 32 or 33 octets (33: a leading '00' before an octet of b8 set)."""
    def integer(v: int) -> bytes:
        b = v.to_bytes(32, "big")
        return tlv(b"\x02", (b"\x00" + b) if b[0] & 0x80 else b)
    return tlv(b"\x30", integer(r) + integer(s))


def permissions(rights=(0, 1, 2, 3), extra: bytes = b"") -> bytes:
    """'53' of Table 4-2: '48' (Table 4-4: AMSD, SD, ELF, Application) and what is given beside it."""
    return tlv(b"\x53", tlv(b"\x48", b"".join(v.to_bytes(2, "big") for v in rights)) + extra)


def cert(issuer_curve, issuer_d: int, ca_id: bytes, holder: bytes, subject_curve, subject_d: int, key_type: bytes | None,
         perms: bytes | None, seed: int, usage: bytes = b"\x82", serial: bytes = b"\x53" * 16, sign_it: bool = True,
         key_id: bytes = KEY_ID) -> bytes:
    """CERT.SP.AUT (Table 4-2), signed over Table 4-3: the members before '5F37' followed by '7F49'."""
    head = (tlv(b"\x93", serial) + tlv(b"\x42", ca_id) + tlv(b"\x5F\x20", holder) + tlv(b"\x95", usage) +
            tlv(b"\x5F\x25", bytes.fromhex("20260101")) + tlv(b"\x5F\x24", bytes.fromhex("20301231")) + tlv(b"\x45", key_id) +
            (perms or b""))
    pk = tlv(b"\x7F\x49", tlv(b"\x86", point(subject_curve, subject_d)) + (tlv(b"\x8F", key_type) if key_type is not None else b""))
    sig = rs(*sign(issuer_curve, issuer_d, head + pk, seed)) if sign_it else b"\x00" * 64
    return tlv(b"\x7F\x21", head + tlv(b"\x5F\x37", sig) + pk)


def casd_ecdsa() -> bytes:
    """CERT.CASD.ECDSA (Table 4-9), signed by SK.CA-KLCC.ECDSA over Table 4-10 (the members before '5F37', then '7F49')."""
    head = (tlv(b"\x93", SE_SERIAL) + tlv(b"\x42", KLCC_ID) + tlv(b"\x5F\x20", b"CASD") + tlv(b"\x95", b"\x82") +
            tlv(b"\x5F\x24", bytes.fromhex("20351231")) + tlv(b"\x45", b"\x00"))
    pk = tlv(b"\x7F\x49", tlv(b"\x86", point(P256, CASD_D)))
    return tlv(b"\x7F\x21", head + tlv(b"\x5F\x37", rs(*sign(P256, KLCC_D, head + pk, 0x1234))) + pk)


def aes_cbc(key: bytes, data: bytes, decrypt: bool = False) -> bytes:
    c = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16))
    op = c.decryptor() if decrypt else c.encryptor()
    return op.update(data) + op.finalize()


def kdf(shared: bytes) -> bytes:
    """Clause 4.6.3.5: the most significant 128 bits of SHA-256 over the shared secret."""
    return hashlib.sha256(shared).digest()[:16]


def ecdh(c, d: int, peer: bytes) -> bytes:
    """The x coordinate of d Q (SP 800-56A), by `cryptography`."""
    curve = CRYPTO[id(c)]
    priv = ec.derive_private_key(d, curve)
    return priv.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, peer))


def script(sp_curve, sp_d: int, commands: list[bytes], seed: int, filler: int, frame_form=None, extra_block: bool = False,
           ca_enc_d: int = CA_ENC_D) -> tuple[bytes, list[bytes], list[bytes]]:
    """Figure 4-2: the Authentication Frame '41' and the secured commands (each the data field of its PROCESS SCRIPT COMMAND)."""
    epk = point(BRP256, EPH_D)
    k = kdf(ecdh(BRP256, EPH_D, point(BRP256, ca_enc_d)))
    keys = [hashlib.sha256(bytes([seed, i])).digest()[:16] for i in range(len(commands) + 2)]  # K1 .. Kn+1
    cts = []
    for i, command in enumerate(commands):
        plain = keys[i + 1] + command
        pad = (-len(plain)) % 16 + (16 if extra_block else 0)
        plain += bytes((filler + j) & 0xFF for j in range(pad))
        cts.append(aes_cbc(keys[i], plain))
    tail = hashlib.sha256(bytes([seed, 0xEE])).digest()  # "a random 32-byte array"
    datas = []
    nxt = tail
    for ct in reversed(cts):
        datas.insert(0, ct + nxt)
        nxt = hashlib.sha256(ct + nxt).digest()
    h1 = nxt
    signed = epk + aes_cbc(k, keys[0]) + h1
    r, s = sign(sp_curve, sp_d, signed, 0x7700 + seed, frame_form)
    frame = tlv(b"\x41", signed + signature_5_2(r, s))
    return frame, datas, keys


def lines() -> list[str]:
    for c, d in ((P256, CA_AUT_D), (BRP256, CA_ENC_D), (BRP256, SP_ROOT_D), (P256, SP_CHILD_D), (P256, CASD_D), (BRP256, EPH_D)):
        check_point(c, d)
    out = [C_HEADER.rstrip("\n"), "/* Made by tools/vectors/sems.py: GP Amendment I v1.2, the SP's side of a secured SEMS script. */", ""]

    def define(name: str, value: bytes) -> None:
        out.append(f'#define SEMS_{name} "{value.hex().upper()}"')

    define("CA_ID", CA_ID)
    define("KEY_ID", KEY_ID)
    define("ENC_ID", ENC_ID)
    define("ENC_D", CA_ENC_D.to_bytes(32, "big"))
    define("AUT_Q", point(P256, CA_AUT_D))
    define("CASD_D", CASD_D.to_bytes(32, "big"))
    define("CASD_CERT", casd_ecdsa())
    define("KLCC_Q", point(P256, KLCC_D))
    define("SP_ENC_Q", point(P256, SP_ENC_D))
    define("SP_ENC_D", SP_ENC_D.to_bytes(32, "big"))
    define("SSD_AID", SSD_AID)
    define("ROOT_HOLDER", ROOT_HOLDER)
    define("CHILD_HOLDER", CHILD_HOLDER)

    rights_root = permissions((1, 2, 3, 4), tlv(b"\x4C", b"\x06"))
    rights_child = permissions((0, 1, 2, 2), tlv(b"\xC6", b"\x1E\x00\x00"))
    root = cert(P256, CA_AUT_D, CA_ID, ROOT_HOLDER, BRP256, SP_ROOT_D, None, rights_root, 0x100)
    child = cert(BRP256, SP_ROOT_D, ROOT_HOLDER, CHILD_HOLDER, P256, SP_CHILD_D, b"\x00", rights_child, 0x200)
    define("CERT_ROOT", root)
    define("CERT_CHILD", child)
    # A root without '53' and a child without '53': the chain of the two has none (page 35, "at least once in the chain").
    define("CERT_ROOT_NO53", cert(P256, CA_AUT_D, CA_ID, ROOT_HOLDER, BRP256, SP_ROOT_D, None, None, 0x300))
    define("CERT_CHILD_NO53", cert(BRP256, SP_ROOT_D, ROOT_HOLDER, CHILD_HOLDER, P256, SP_CHILD_D, b"\x00", None, 0x310))
    # 512 octets of value: '53' filled with ELF licences ('4B', 6..17 octets each) to the length; and one octet more.
    def value_len(c: bytes) -> int:
        return int.from_bytes(c[3:5], "big") if c[2] == 0x82 else c[3] if c[2] == 0x81 else c[2]

    def licence(i: int, size: int) -> bytes:  # a '4B' TLV of `size` octets (8 to 19)
        return tlv(b"\x4B", bytes([i]) + bytes([0xA0, 0, 0, 0, 0x51]) + bytes(range(size - 8)))

    for name, size in (("CERT_512", 512), ("CERT_513", 513)):
        extra = b""
        i = 0
        while True:
            now = value_len(cert(P256, CA_AUT_D, CA_ID, ROOT_HOLDER, BRP256, SP_ROOT_D, None, permissions(extra=extra), 0, sign_it=False))
            need = size - now
            if need == 0:
                break
            take = 19 if need >= 27 else (need if need >= 8 else None)
            if take is None:  # too little room for a licence: give the last one back and split what is left
                extra = extra[:-19]
                take = 19 - (8 - need)
            extra += licence(i, take)
            i += 1
        c = cert(P256, CA_AUT_D, CA_ID, ROOT_HOLDER, BRP256, SP_ROOT_D, None, permissions(extra=extra), 0x410)
        assert value_len(c) == size, (name, value_len(c))
        define(name, c)
    define("CERT_OTHER_CA", cert(P256, OTHER_CA_D, CA_ID, ROOT_HOLDER, BRP256, SP_ROOT_D, None, rights_root, 0x500))
    define("CERT_BAD_USAGE", cert(P256, CA_AUT_D, CA_ID, ROOT_HOLDER, BRP256, SP_ROOT_D, None, rights_root, 0x600, usage=b"\x42"))
    define("CERT_BAD_CA", cert(P256, CA_AUT_D, bytes(16), ROOT_HOLDER, BRP256, SP_ROOT_D, None, rights_root, 0x610))
    define("CERT_BAD_KEY_ID", cert(P256, CA_AUT_D, CA_ID, ROOT_HOLDER, BRP256, SP_ROOT_D, None, rights_root, 0x620, key_id=bytes(8)))
    define("CERT_BAD_CURVE", cert(P256, CA_AUT_D, CA_ID, ROOT_HOLDER, BRP256, SP_ROOT_D, b"\x04", rights_root, 0x630))
    define("CERT_BAD_53", cert(P256, CA_AUT_D, CA_ID, ROOT_HOLDER, BRP256, SP_ROOT_D, None, tlv(b"\x53", tlv(b"\x4C", b"\x02") + tlv(b"\xC6", b"\x1E\x87\x30") + tlv(b"\xC5", b"\xFF\xEF\xF0")), 0x640))
    # A child that grants more than its parent: "never refused for inconsistent permissions" (clause 4.5.2.1); the least holds.
    define("CERT_CHILD_WIDE", cert(BRP256, SP_ROOT_D, ROOT_HOLDER, CHILD_HOLDER, P256, SP_CHILD_D, b"\x00", permissions((9, 9, 9, 9)), 0x660))
    # A child whose '42' is not its parent's '5F20' (clause 4.5.2.1).
    define("CERT_CHILD_ORPHAN", cert(BRP256, SP_ROOT_D, CHILD_HOLDER, CHILD_HOLDER, P256, SP_CHILD_D, b"\x00", rights_child, 0x650))

    # The commands of the script (chapter 7): SEMS_GET_DATA of CERT.CASD.ECDSA, the rest of it, SEMS_PULL_KEY, a tag Table 7-2 lacks.
    pull = tlv(b"\x56", b"\x00" + b"\x30" + bytes([len(ISD_AID)]) + ISD_AID + bytes([len(SSD_AID)]) + SSD_AID + b"\x30\x88\x10" +
               b"\x41" + point(P256, SP_ENC_D))
    commands = [bytes.fromhex("5703027F21"), bytes.fromhex("5700"), pull, bytes.fromhex("5C00")]
    for i, command in enumerate(commands):
        define(f"CMD_{i + 1}", command)
    frame, datas, keys = script(P256, SP_CHILD_D, commands, 1, 0xA5, lambda r, s: r >> 255 == 0 and s >> 255 == 0 and r >> 248 and s >> 248)
    define("FRAME", frame)
    for i, d in enumerate(datas):
        define(f"SECURED_{i + 1}", d)
    out.append(f"#define SEMS_SECURED_COUNT {len(datas)}")
    # The same script under the root alone (its '53' the chain's), the signature's r and s of 33 octets each.
    frame2, datas2, _ = script(BRP256, SP_ROOT_D, commands[:2], 2, 0x00, lambda r, s: r >> 255 and s >> 255)
    define("FRAME_ROOT", frame2)
    define("FRAME_ROOT_IN_60", tlv(b"\x60", frame2))
    for i, d in enumerate(datas2):
        define(f"ROOT_SECURED_{i + 1}", d)
    # Commands to reach each refusal of the plaintext: 193 octets (clause 5.1.1), a TLV of a tag Table 7-2 lacks that claims
    # more than its block holds ('6F12' if it were read), a whole block of filler.
    bad = [bytes.fromhex("57") + length(190) + bytes(190), bytes.fromhex("5C0F"), bytes.fromhex("5703027F21")]
    for i, command in enumerate(bad):
        f, d, _ = script(BRP256, SP_ROOT_D, [command], 3 + i, 0x11, extra_block=(i == 2))
        define(f"BAD_FRAME_{i + 1}", f)
        define(f"BAD_SECURED_{i + 1}", d[0])
    out.extend(k41_lines(define))
    out.extend(k47_lines(define, rights_root))
    out.extend(k52_lines(define))
    return out


# The AIDs of the card the script of the virtual I/O meets (tests/test_sems_ccm.c makes it): the ISD-A, the test
# load file FX_OBJECTS of tests/rt_fixture.h (loaded by GlobalPlatform commands before the script), its module,
# which is the AID the script gives the instance; the SD's own load file and module (GPCS v2.4 clause 11.5.2.3.1).
K41_ISD_A = bytes.fromhex("F05572644F5349534441")
K41_ELF = bytes.fromhex("F05572644F535432")
K41_MODULE = K41_ELF + b"\x01"
K41_APP = K41_MODULE  # register() names the instance by its module's AID (the runtime's)
K41_SD_ELF = bytes.fromhex("A0000001515350")
K41_SD_MODULE = bytes.fromhex("A000000151535041")
K41_SSD = bytes.fromhex("A00000015153534402")


def lv(b: bytes) -> bytes:
    return bytes([len(b)]) + b


def k41_commands() -> list[tuple[bytes, str]]:
    """The script of the virtual I/O (Amd I clauses 4.7.1, 4.10, 7.3 to 7.10), each command with what the card answers.

    The answer is written as the PROCESS SCRIPT COMMAND's: 'R' and the hex of Table 6-7's '44' (the response data and
    the status word) when the SEMS command succeeds, '9000' or '6310' then being the APDU's own; 'S' and the bare status
    word of a command the SEMS Application refused itself (clause 6.2.6.2)."""
    get_42 = bytes.fromhex("80CA004200")
    # The install parameters: 'C9' empty, 'EF' with 'C8', the non-volatile memory quota (GPCS v2.4 Table 11-49).
    install_app = b"\x00\x0C" + lv(K41_ELF) + lv(K41_MODULE) + lv(K41_APP) + lv(b"\x00") + lv(bytes.fromhex("C900EF04C8020100")) + b"\x00"
    install_sd = b"\x00\x0C" + lv(K41_SD_ELF) + lv(K41_SD_MODULE) + lv(K41_SSD) + lv(b"\x80") + lv(b"\xC9\x00") + b"\x00"
    delete_app = b"\x00\x00\x00" + lv(b"\x4F" + lv(K41_APP))
    return [
        # SEMS_SELECT of the ISD-A, the domain the SEMS Application is associated with (clause 4.7.1.2): '9000'.
        (tlv(b"\x49", b"\x00\x00" + lv(K41_ISD_A)), "R9000"),
        # SEMS_APDU GET DATA '42' (the IIN, GPCS v2.4 Table 11-28): not there, the Target's '6A88' inside '44'.
        (tlv(b"\x4A", b"\x00" + get_42), "R6A88"),
        # SEMS_INSTALL_FOR_INSTALL of an applet from a preloaded ELF (no licence asked): INSTALL's '00' and '9000' in '44'.
        (tlv(b"\x53", install_app), "R009000"),
        # SEMS_SELECT of the applet: not selected on the virtual I/O (register page UD-10), Table 7-4 '6999'.
        (tlv(b"\x49", b"\x00\x00" + lv(K41_APP)), "S6999"),
        # A PERSO block of an Application that is present: parsed, not executed, '9000' each (clause 7.5.1).
        (tlv(b"\x4E", b"\x00" + lv(K41_APP)), "R9000"),
        (tlv(b"\x4A", b"\x00" + get_42), "R9000"),
        (tlv(b"\x4F", b""), "R9000"),
        # SEMS_DELETE without a Target selected (the applet's SEMS_SELECT dropped it): '6999' (clause 4.7.1.2).
        (tlv(b"\x54", delete_app), "S6999"),
        (tlv(b"\x49", b"\x00\x00" + lv(K41_ISD_A)), "R9000"),
        # SEMS_DELETE of the instance the script made: DELETE's '00' and '9000' in '44'; again, absent: '9000' (clause 7.10.1).
        (tlv(b"\x54", delete_app), "R009000"),
        (tlv(b"\x54", delete_app), "R9000"),
        # SEMS_APDU with a SELECT: '6985' (clause 7.4.2, Table 7-6).
        (tlv(b"\x4A", b"\x00" + bytes.fromhex("00A4040005") + K41_ISD_A[:5]), "S6985"),
        # SEMS_DELETE of an ELF no SEMS script loaded: '6985' (clause 7.10.2).
        (tlv(b"\x54", b"\x00\x00\x00" + lv(b"\x4F" + lv(K41_ELF))), "S6985"),
        # SEMS_INSTALL_FOR_INSTALL of an SSD: allowed by the chain; the
        # ISD-A makes it on the platform: INSTALL's '00' and '9000' in '44'.
        (tlv(b"\x53", install_sd), "R009000"),
    ]


def k41_lines(define) -> list[str]:
    out = []
    define("K41_ISD_A", K41_ISD_A)
    define("K41_ELF", K41_ELF)
    define("K41_MODULE", K41_MODULE)
    define("K41_APP", K41_APP)
    define("K41_SSD", K41_SSD)
    commands = k41_commands()
    frame, datas, _ = script(BRP256, SP_ROOT_D, [c for c, _ in commands], 0x41, 0x5A)
    define("K41_FRAME", frame)
    for i, (d, (c, want)) in enumerate(zip(datas, commands)):
        define(f"K41_SECURED_{i + 1}", d)
        define(f"K41_CMD_{i + 1}", c)
        out.append(f'#define SEMS_K41_WANT_{i + 1} "{want}"')
    out.append(f"#define SEMS_K41_COUNT {len(datas)}")
    return out


# The SEMS commands of keys, binding and the ELF Upgrade (Amd I clauses 7.12 to 7.14, 7.17 to 7.20). The CA-SEMS
# keys a SEMS_KEY_ROTATION puts in place of the ones above, on the same curves (Table 7-41 carries none).
NEW_CA_AUT_D = 0x2D3E4F5061728394A5B6C7D8E9FA0B1C2D3E4F5061728394A5B6C7D8E9FA0B1C  # P-256
NEW_CA_ENC_D = 0x3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F708192A3B4C5D6E7F8091A2B  # brainpoolP256r1
NEW_CA_ID = bytes.fromhex("1B2C3D4E5F60718293A4B5C6D7E8F90A")
NEW_KEY_ID = bytes.fromhex("2233445566778899")
NEW_ENC_ID = bytes.fromhex("D1D2D3D4D5D6D7D8E1E2E3E4E5E6E7E8F1F2F3F4F5F6F7F8")
WRONG_SERIAL = KLCC_ID + bytes.fromhex("89049032000000000000000000000002")
RSA_E = 65537


def is_prime(n: int) -> bool:
    """Miller-Rabin with the first 40 primes as bases (test keys, made once and kept in the vectors)."""
    small = [p for p in range(2, 200) if all(p % q for q in range(2, p))][:40]
    if n < 2:
        return False
    for p in small:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in small:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def prime_from(label: bytes, bits: int = 1024) -> int:
    """A prime of `bits` bits from a label: SHA-256 stretched, the top two bits and the low bit set, then upwards by 2."""
    raw = b"".join(hashlib.sha256(label + bytes([i])).digest() for i in range(bits // 256))
    x = int.from_bytes(raw, "big") | (3 << (bits - 2)) | 1
    while not (is_prime(x) and (x - 1) % RSA_E != 0):
        x += 2
    return x


def rsa_crt(label: bytes) -> dict[str, bytes]:
    """An RSA key of 2048 bits in the CRT form of GPCS v2.4 Table 11-77: p, q, q^-1 mod p, d mod (p-1), d mod (q-1); n."""
    p = prime_from(label + b"p")
    q = prime_from(label + b"q")
    if p < q:
        p, q = q, p
    d = pow(RSA_E, -1, (p - 1) * (q - 1))
    half = 128
    return {"P": p.to_bytes(half, "big"), "Q": q.to_bytes(half, "big"), "PQ": pow(q, -1, p).to_bytes(half, "big"),
            "DP": (d % (p - 1)).to_bytes(half, "big"), "DQ": (d % (q - 1)).to_bytes(half, "big"), "N": (p * q).to_bytes(256, "big")}


def k47_commands() -> list[tuple[bytes, str]]:
    """The first script (root certificate: '4C' b2, no '4D'), each command with what the card answers."""
    rotation = (b"\x00" + lv(NEW_CA_ENC_D.to_bytes(32, "big")) + lv(NEW_ENC_ID) + lv(point(P256, NEW_CA_AUT_D)) + lv(NEW_CA_ID) +
                lv(NEW_KEY_ID))
    begin_listed = b"\x00" + lv(K41_ELF) + b"\x02\x01\x00" + b"\x02" + b"\x01" + lv(K41_ELF)
    begin_higher = b"\x00" + lv(K41_ELF) + b"\x02\x7F\x00" + b"\x01" + b"\x00"
    return [
        # SEMS_BINDING_SE with the card's serial number ('42' || '93' of CERT.CASD.ECDSA), and without one.
        (tlv(b"\x58", lv(KLCC_ID + SE_SERIAL)), "R9000"),
        (tlv(b"\x58", b"\x00"), "R9000"),
        # SEMS_END_MANAGE_ELF_UPGRADE without SEMS_BEGIN_MANAGE_ELF_UPGRADE: Table 7-46 '6985'.
        (tlv(b"\x5F", b""), "S6985"),
        # SEMS_BEGIN_MANAGE_ELF_UPGRADE listing the preloaded ELF without a '4D' for it: Table 7-45 '6985'.
        (tlv(b"\x5E", begin_listed), "S6985"),
        # A higher version with an empty List: the block opens; and its end.
        (tlv(b"\x5E", begin_higher), "R9000"),
        (tlv(b"\x5F", b""), "R9000"),
        # SEMS_KEY_ROTATION of both keys with their identifiers (the root's '4C' has b2).
        (tlv(b"\x59", rotation), "R9000"),
        # SEMS_BINDING_SE with another serial number: the next command '6985' (clause 7.17.1).
        (tlv(b"\x58", lv(WRONG_SERIAL)), "R9000"),
        (bytes.fromhex("5703027F21"), "S6985"),
    ]


def k47_lines(define, rights_root: bytes) -> list[str]:
    out = []
    commands = k47_commands()
    frame, datas, _ = script(BRP256, SP_ROOT_D, [c for c, _ in commands], 0x47, 0x3C)
    define("K47_FRAME", frame)
    for i, (d, (c, want)) in enumerate(zip(datas, commands)):
        define(f"K47_SECURED_{i + 1}", d)
        define(f"K47_CMD_{i + 1}", c)
        out.append(f'#define SEMS_K47_WANT_{i + 1} "{want}"')
    out.append(f"#define SEMS_K47_COUNT {len(datas)}")
    # After the rotation: the root certificate signed with the new SK.CA-SEMS.AUT, and a script whose K is the new key's.
    define("K47_NEW_CERT_ROOT", cert(P256, NEW_CA_AUT_D, NEW_CA_ID, ROOT_HOLDER, BRP256, SP_ROOT_D, None, rights_root, 0x470,
                                     key_id=NEW_KEY_ID))
    nframe, ndatas, _ = script(BRP256, SP_ROOT_D, [tlv(b"\x58", b"\x00")], 0x48, 0x3D, ca_enc_d=NEW_CA_ENC_D)
    define("K47_NEW_FRAME", nframe)
    define("K47_NEW_SECURED_1", ndatas[0])
    define("K47_NEW_ENC_D", NEW_CA_ENC_D.to_bytes(32, "big"))
    define("K47_NEW_AUT_Q", point(P256, NEW_CA_AUT_D))
    define("K47_NEW_CA_ID", NEW_CA_ID)
    define("K47_NEW_KEY_ID", NEW_KEY_ID)
    define("K47_NEW_ENC_ID", NEW_ENC_ID)
    define("K47_SERIAL", KLCC_ID + SE_SERIAL)
    # A STORE DATA of two blocks through SEMS_APDU, each in its own PROCESS SCRIPT COMMAND, then GET DATA of what
    # the first block stored (GPCS v2.4 clause 11.11: P1 b5 b4 '10' BER-TLV, b8 the last block, P2 the block number).
    d8 = [
        (tlv(b"\x49", b"\x00\x00" + lv(K41_ISD_A)), "R9000"),
        (tlv(b"\x4A", b"\x00" + bytes.fromhex("80E21000") + lv(bytes.fromhex("42034D4E4F"))), "R9000"),
        (tlv(b"\x4A", b"\x00" + bytes.fromhex("80E29001") + lv(bytes.fromhex("45020102"))), "R9000"),
        (tlv(b"\x4A", b"\x00" + bytes.fromhex("80CA004200")), "R42034D4E4F9000"),
    ]
    dframe, ddatas, _ = script(BRP256, SP_ROOT_D, [c for c, _ in d8], 0x49, 0x3E)
    define("K47_D8_FRAME", dframe)
    for i, (d, (c, want)) in enumerate(zip(ddatas, d8)):
        define(f"K47_D8_SECURED_{i + 1}", d)
        define(f"K47_D8_CMD_{i + 1}", c)
        out.append(f'#define SEMS_K47_D8_WANT_{i + 1} "{want}"')
    out.append(f"#define SEMS_K47_D8_COUNT {len(ddatas)}")
    # SEMS_PULL_KEY_GP scenario #1: SK.CASD.AUT and the SP's PK.SP.ENC.S1 (its private part for the checks), 2048 bits each.
    for name, label in (("AUT", b"urdos k47 SK.CASD.AUT"), ("SP", b"urdos k47 PK.SP.ENC.S1")):
        for part, value in rsa_crt(label).items():
            define(f"K47_{name}_{part}", value)
    return out


# A script that makes Supplementary Security Domains under the ISD-A (Amd I clause 7.9) and puts keys into
# them by SEMS_STORE_KEY (clause 7.14) and SEMS_PULL_KEY_GP (clause 7.12, scenario #3 with the Host and
# Card ID of Amd A v1.2 Table 3-28, and scenario #1), then lists and deletes one (GPCS v2.4 clauses 11.4
# and 11.2 through SEMS_APDU and SEMS_DELETE). Each command's precondition is the command before it
# (Tables 7-30 and 7-33: SEMS_STORE_KEY after SEMS_INSTALL_FOR_INSTALL or SEMS_STORE_KEY, SEMS_PULL_KEY_GP
# after SEMS_INSTALL_FOR_INSTALL or SEMS_PULL_KEY_GP), so each domain is installed right before its keys.
K52_SSD_A = bytes.fromhex("A00000015153534421")
K52_SSD_B = bytes.fromhex("A00000015153534422")
K52_SSD_C = bytes.fromhex("A00000015153534423")
K52_KEYS = bytes(range(0x40, 0x70))  # three AES-128 keys, enc || MAC || DEK (Table 7-32)
K52_BASE = bytes(range(0x70, 0xA0))  # three AES-128 base keys, diversified by the card (clause 7.14.4)
K52_PARENT_KVN = b"\x30"  # "KVN of the parent SD": read for its form (the keys travel in clear, clause 7.14.3)
# Scenario #3 through SEMS_PULL_KEY_GP with b1 (keep) and b3 (Host and Card ID): Amd A v1.2 Table 3-17, '84' the HostID.
K52_CRT3 = (tlv(b"\xA6", tlv(b"\x90", b"\x03\x05") + tlv(b"\x95", b"\x10") + tlv(b"\x80", b"\x88") + tlv(b"\x81", b"\x10") +
                       tlv(b"\x83", b"\x30") + tlv(b"\x84", bytes.fromhex("ABCD"))))
K52_CRT1 = bytes.fromhex("A612" "900101" "95015C" "800180" "810110" "820101" "830101")
K52_CHUNK = 180  # octets of SEMS_PULL_KEY_GP data per command: the secured command holds at most 192 (clause 5.1.1)


def k52_install(ssd: bytes) -> bytes:
    """SEMS_INSTALL_FOR_INSTALL (Table 7-14) of a domain: [for install and make selectable], the SD load file and module."""
    return tlv(b"\x53", b"\x00\x0C" + lv(K41_SD_ELF) + lv(K41_SD_MODULE) + lv(ssd) + lv(b"\x80") + lv(b"\xC9\x00") + b"\x00")


def k52_store(ssd: bytes, mode: int, kvn: int, keys: bytes) -> bytes:
    """SEMS_STORE_KEY (Table 7-32): PUT KEY's P1 '00' (a new key set), P2 '81' (several keys from '01'), C-DATA."""
    c_data = bytes([kvn, 1, 0x88, len(keys)]) + keys
    return tlv(b"\x5B", b"\x00" + K52_PARENT_KVN + lv(K41_ISD_A) + bytes([mode]) + lv(ssd) + b"\x00\x81" + lv(c_data))


def k52_status(ssd: bytes) -> bytes:
    """SEMS_APDU of GET STATUS P1 '40' P2 '02' (GPCS v2.4 Table 11-33): '4F' the AID, '5C' the tags of Table 11-36 asked."""
    data = tlv(b"\x4F", ssd) + tlv(b"\x5C", bytes.fromhex("4F9F70C5CC"))
    return tlv(b"\x4A", b"\x00" + bytes.fromhex("80F24002") + lv(data))


def k52_entry(ssd: bytes, life_cycle: int) -> str:
    """The 'E3' of Table 11-36 for the domain: its AID, its life cycle, 'C5' '80' extended by Table 6-2 (Trusted Path), 'CC' the ISD-A."""
    e3 = tlv(b"\x4F", ssd) + b"\x9F\x70\x01" + bytes([life_cycle]) + tlv(b"\xC5", b"\x80\x80\x00") + tlv(b"\xCC", K41_ISD_A)
    return "R" + tlv(b"\xE3", e3).hex().upper() + "9000"


def k52_scenario3() -> tuple[bytes, bytes, bytes, bytes]:
    """The SP's side of scenario #3 by tools/vectors/casd.py (Python's cryptography): ePK.AP.ECKA, the receipt, the keys."""
    import casd  # tools/vectors/casd.py, beside this file
    got = {}
    for line in casd.case("K52", "P256", casd.AP_D[1], K52_CRT3, [(0x10, 0x88, 16)] * 3, False, True, None):
        name, value = line.split(" ")[1:3]
        got[name] = bytes.fromhex(value.strip('"'))
    return got["CASD_K52_EPK"], got["CASD_K52_RECEIPT"], got["CASD_K52_KEYS"], casd.IIN + casd.CIN


def k52_rsa_public() -> bytes:
    """'7F49' of Table 7-26 with the script's PK.SP.ENC.S1 (2048 bits): '81' the modulus, '82' the exponent."""
    sp = rsa_crt(b"urdos k47 PK.SP.ENC.S1")
    inner = b"\x81\x82\x01\x00" + sp["N"] + b"\x82\x03" + RSA_E.to_bytes(3, "big")
    return b"\x7F\x49\x82" + len(inner).to_bytes(2, "big") + inner


def k52_commands() -> list[tuple[bytes, str]]:
    """The second script (root certificate), each command with what the card answers ('X' a response of
    the Target with data and '9000' that tests/sems_reference.py checks itself: scenario #1's signature and RGK)."""
    epk, receipt, _, _ = k52_scenario3()
    gp3 = b"\x00\x01" + K52_PARENT_KVN + lv(K41_ISD_A) + lv(K52_SSD_B) + K52_CRT3 + b"\x7F\x49\x41" + epk
    gp1 = K52_PARENT_KVN + lv(K41_ISD_A) + lv(K52_SSD_C) + K52_CRT1 + k52_rsa_public()
    parts = [gp1[i:i + K52_CHUNK] for i in range(0, len(gp1), K52_CHUNK)]
    out = [
        (tlv(b"\x49", b"\x00\x00" + lv(K41_ISD_A)), "R9000"),
        # The ISD-A's IIN and CIN (Data Store '42', '45'), which Amd A Table 3-28 puts into scenario #3's SharedInfo with b3.
        (tlv(b"\x4A", b"\x00" + bytes.fromhex("80E21000") + lv(bytes.fromhex("42034D4E4F"))), "R9000"),
        (tlv(b"\x4A", b"\x00" + bytes.fromhex("80E29001") + lv(bytes.fromhex("45020102"))), "R9000"),
        # SSD A: made, a key set given and a key set diversified; listed PERSONALIZED ('0F', CIC v2.1 clause 3.3.2).
        (k52_install(K52_SSD_A), "R009000"),
        (k52_store(K52_SSD_A, 0x01, 0x30, K52_KEYS), "R9000"),
        (k52_store(K52_SSD_A, 0x02, 0x31, K52_BASE), "R9000"),
        (k52_status(K52_SSD_A), k52_entry(K52_SSD_A, 0x0F)),
        # SSD B: made, its key set by scenario #3: Table 7-29's '86', the receipt.
        (k52_install(K52_SSD_B), "R009000"),
        (tlv(b"\x5D", gp3), "R" + (b"\x86\x10" + receipt).hex().upper() + "9000"),
        # SSD A deleted (DELETE's '00'), its owner record with it: a GET STATUS of it is no longer the holder's ('6985',
        # Table 7-6 "Unauthorized APDU", clause 7.4.2).
        (tlv(b"\x54", b"\x00\x00\x00" + lv(b"\x4F" + lv(K52_SSD_A))), "R009000"),
        (k52_status(K52_SSD_A), "S6985"),
        # SSD C: made, its key by scenario #1 in parts (MORE, then LAST), the response in parts of 245 (clause 7.13).
        (k52_install(K52_SSD_C), "R009000"),
    ]
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        out.append((tlv(b"\x5D", b"\x00" + (b"\x01" if last else b"\x00") + part), "X" if last else "R9000"))
    out += [(tlv(b"\x5D", b""), "X"), (tlv(b"\x5D", b""), "X"),
            # SSD B PERSONALIZED by its key set; SSD C SELECTABLE ('07'): one triple DES key completes no SCP03 set.
            (k52_status(K52_SSD_B), k52_entry(K52_SSD_B, 0x0F)),
            (k52_status(K52_SSD_C), k52_entry(K52_SSD_C, 0x07))]
    return out


def k52_lines(define) -> list[str]:
    out = []
    commands = k52_commands()
    frame, datas, _ = script(BRP256, SP_ROOT_D, [c for c, _ in commands], 0x52, 0x2B)
    define("K52_FRAME", frame)
    for i, (d, (c, want)) in enumerate(zip(datas, commands)):
        define(f"K52_SECURED_{i + 1}", d)
        define(f"K52_CMD_{i + 1}", c)
        out.append(f'#define SEMS_K52_WANT_{i + 1} "{want}"')
    out.append(f"#define SEMS_K52_COUNT {len(datas)}")
    for name, value in (("SSD_A", K52_SSD_A), ("SSD_B", K52_SSD_B), ("SSD_C", K52_SSD_C), ("KEYS", K52_KEYS), ("BASE", K52_BASE),
                        ("CRT3", K52_CRT3)):
        define(f"K52_{name}", value)
    epk, receipt, keys, _ = k52_scenario3()
    define("K52_EPK", epk)
    define("K52_RECEIPT", receipt)
    define("K52_GP3_KEYS", keys)
    return out


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        kept = open(sys.argv[2], encoding="utf-8").read()
        made = "\n".join(lines()) + "\n"
        if kept != made:
            print("tests/vectors/sems.inc is not what tools/vectors/sems.py writes")
            return 1
        print("sems vectors: as written")
        return 0
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    with open(sys.argv[1], "w", encoding="utf-8") as f:
        f.write("\n".join(lines()) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
