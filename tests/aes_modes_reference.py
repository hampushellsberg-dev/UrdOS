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

"""UrdOS tests: a second implementation of the AES modes of the secured packet (TS
102 225 v19 clauses 5.1.2 and 5.1.3): CBC (NIST SP 800-38A clause 6.2) and CMAC (NIST
SP 800-38B clause 6), and of the store's pages: CTR (SP 800-38A clause 6.5), over an
AES of its own (FIPS 197 clauses 5.1, 5.2 and 5.3, keys of 128, 192 and 256 bits).

It holds itself to the documents' examples (SP 800-38A Appendix F.2 and F.5, RFC 4493 section 4, whose vectors are those of
NIST's examples page), and, where Python's `cryptography` is installed, to that library on cases of its own; then it
writes the vectors tests/test_aes_modes.c includes (tests/data/aes_modes_custom.inc), or holds that file to them.

Usage: aes_modes_reference.py [tests/data/aes_modes_custom.inc]
"""
from __future__ import annotations

import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)


def _xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _mul(a: int, b: int) -> int:
    out = 0
    while b:
        if b & 1:
            out ^= a
        a = _xtime(a)
        b >>= 1
    return out


def _sbox() -> list[int]:
    """FIPS 197 clause 5.1.1: the multiplicative inverse in GF(2^8), then the affine transformation."""
    box = []
    for x in range(256):
        inv = 0 if x == 0 else next(y for y in range(1, 256) if _mul(x, y) == 1)
        s = inv
        for shift in range(1, 5):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        box.append(s ^ 0x63)
    return box


SBOX = _sbox()
INV_SBOX = [SBOX.index(i) for i in range(256)]


def _expand(key: bytes) -> list[list[int]]:
    """FIPS 197 clause 5.2: the key schedule, Nk = 4, 6 or 8 words, Nr = Nk + 6 rounds."""
    nk = len(key) // 4
    if len(key) not in (16, 24, 32):
        raise ValueError("an AES key is 16, 24 or 32 bytes")
    nr = nk + 6
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = [SBOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            temp = [SBOX[b] for b in temp]
        words.append([a ^ b for a, b in zip(words[i - nk], temp)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(nr + 1)]


def _mix(col: list[int], m: tuple[int, int, int, int]) -> list[int]:
    return [_mul(col[0], m[(0 - r) % 4]) ^ _mul(col[1], m[(1 - r) % 4]) ^ _mul(col[2], m[(2 - r) % 4]) ^ _mul(col[3], m[(3 - r) % 4])
            for r in range(4)]


def aes_encrypt(key: bytes, block: bytes) -> bytes:
    """FIPS 197 clause 5.1, Cipher()."""
    rounds = _expand(key)
    s = [a ^ b for a, b in zip(block, rounds[0])]
    for r in range(1, len(rounds)):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if r != len(rounds) - 1:
            s = sum((_mix(s[4 * c:4 * c + 4], (2, 3, 1, 1)) for c in range(4)), [])
        s = [a ^ b for a, b in zip(s, rounds[r])]
    return bytes(s)


def aes_decrypt(key: bytes, block: bytes) -> bytes:
    """FIPS 197 clause 5.3, InvCipher()."""
    rounds = _expand(key)
    s = [a ^ b for a, b in zip(block, rounds[-1])]
    for r in range(len(rounds) - 2, -1, -1):
        s = [s[(i - 4 * (i % 4)) % 16] for i in range(16)]
        s = [INV_SBOX[b] for b in s]
        s = [a ^ b for a, b in zip(s, rounds[r])]
        if r != 0:
            s = sum((_mix(s[4 * c:4 * c + 4], (14, 11, 13, 9)) for c in range(4)), [])
    return bytes(s)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """SP 800-38A clause 6.2: whole blocks only."""
    out, prev = b"", iv
    for i in range(0, len(data), 16):
        prev = aes_encrypt(key, _xor(data[i:i + 16], prev))
        out += prev
    return out


def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    out, prev = b"", iv
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        out += _xor(aes_decrypt(key, block), prev)
        prev = block
    return out


def ctr(key: bytes, counter: bytes, data: bytes) -> bytes:
    """SP 800-38A clause 6.5: the input blocks from the standard incrementing function over the whole block
    (Appendix B.1), each output block XORed into the data; the last block may be partial. Its own inverse."""
    out = bytearray()
    value = int.from_bytes(counter, "big")
    for at in range(0, len(data), 16):
        stream = aes_encrypt(key, value.to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(data[at:at + 16], stream))
        value = (value + 1) % (1 << 128)
    return bytes(out)


def _shift(block: bytes) -> bytes:
    return ((int.from_bytes(block, "big") << 1) & ((1 << 128) - 1)).to_bytes(16, "big")


def cmac_subkeys(key: bytes) -> tuple[bytes, bytes]:
    """SP 800-38B clause 6.1, with R128 = 0^120 || 10000111."""
    l = aes_encrypt(key, bytes(16))
    k1 = _shift(l) if l[0] < 0x80 else _xor(_shift(l), bytes(15) + b"\x87")
    k2 = _shift(k1) if k1[0] < 0x80 else _xor(_shift(k1), bytes(15) + b"\x87")
    return k1, k2


def cmac(key: bytes, message: bytes, tlen: int = 16) -> bytes:
    """SP 800-38B clause 6.2, T = MSB_Tlen(C_n)."""
    k1, k2 = cmac_subkeys(key)
    n = max(1, -(-len(message) // 16))
    last = message[16 * (n - 1):]
    if len(last) == 16:
        last = _xor(last, k1)
    else:
        last = _xor(last + b"\x80" + bytes(15 - len(last)), k2)
    c = bytes(16)
    for i in range(n - 1):
        c = aes_encrypt(key, _xor(c, message[16 * i:16 * i + 16]))
    return aes_encrypt(key, _xor(c, last))[:tlen]


def _self_check() -> None:
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plain = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a" "ae2d8a571e03ac9c9eb76fac45af8e51"
                          "30c81c46a35ce411e5fbc1191a0a52ef" "f69f2445df4f9b17ad2b417be66c3710")
    # SP 800-38A Appendix F.2.1 to F.2.6: CBC-AES128, -AES192 and -AES256, Encrypt and Decrypt.
    for key, cipher in (
        ("2b7e151628aed2a6abf7158809cf4f3c",
         "7649abac8119b246cee98e9b12e9197d" "5086cb9b507219ee95db113a917678b2" "73bed6b8e3c1743b7116e69e22229516" "3ff1caa1681fac09120eca307586e1a7"),
        ("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
         "4f021db243bc633d7178183a9fa071e8" "b4d9ada9ad7dedf4e5e738763f69145a" "571b242012fb7ae07fa9baac3df102e0" "08b0e27988598881d920a9e64f5615cd"),
        ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
         "f58c4c04d6e5f1ba779eabfb5f7bfbd6" "9cfc4e967edb808d679f777bc6702c7d" "39f23369a9d9bacfa530e26304231461" "b2eb05e2c39be9fcda6c19078c6a9d1b"),
    ):
        k, c = bytes.fromhex(key), bytes.fromhex(cipher)
        assert cbc_encrypt(k, iv, plain) == c, key
        assert cbc_decrypt(k, iv, c) == plain, key
    # SP 800-38A Appendix F.5.1, F.5.3 and F.5.5: CTR-AES128, -AES192 and -AES256 (F.5.2, F.5.4, F.5.6 decrypt the same).
    counter = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    for key, cipher in (
        ("2b7e151628aed2a6abf7158809cf4f3c",
         "874d6191b620e3261bef6864990db6ce" "9806f66b7970fdff8617187bb9fffdff" "5ae4df3edbd5d35e5b4f09020db03eab" "1e031dda2fbe03d1792170a0f3009cee"),
        ("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
         "1abc932417521ca24f2b0459fe7e6e0b" "090339ec0aa6faefd5ccc2c6f4ce8e94" "1e36b26bd1ebc670d1bd1d665620abf7" "4f78a7f6d29809585a97daec58c6b050"),
        ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
         "601ec313775789a5b7a7f504bbf3d228" "f443e3ca4d62b59aca84e990cacaf5c5" "2b0930daa23de94ce87017ba2d84988d" "dfc9c58db67aada613c2dd08457941a6"),
    ):
        k, c = bytes.fromhex(key), bytes.fromhex(cipher)
        assert ctr(k, counter, plain) == c, key
        assert ctr(k, counter, c) == plain, key
    # RFC 4493 section 4: the subkeys and the four examples of AES-CMAC with AES-128.
    k = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    assert aes_encrypt(k, bytes(16)) == bytes.fromhex("7df76b0c1ab899b33e42f047b91b546f")
    assert cmac_subkeys(k) == (bytes.fromhex("fbeed618357133667c85e08f7236a8de"), bytes.fromhex("f7ddac306ae266ccf90bc11ee46d513b"))
    for length, tag in ((0, "bb1d6929e95937287fa37d129b756746"), (16, "070a16b46b4d4144f79bdd9dd04a287c"),
                        (40, "dfa66747de9ae63030ca32611497c827"), (64, "51f0bebf7e3b9d92fc49741779363cfe")):
        assert cmac(k, plain[:length]) == bytes.fromhex(tag), length


def _rng():
    state = 0x6BC1BEE22E409F96

    def rnd(n: int) -> bytes:
        nonlocal state
        out = bytearray()
        for _ in range(n):
            state = (state * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
            out.append(state >> 56)
        return bytes(out)

    return rnd


def _library_check() -> int:
    """The same cases on Python's `cryptography`, when it is installed: the number of cases held, 0 without it."""
    try:
        from cryptography.hazmat.primitives import cmac as lib_cmac
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        return 0
    rnd = _rng()
    held = 0
    for size in (16, 24, 32):
        for length in range(0, 97):
            key, data = rnd(size), rnd(length)
            mac = lib_cmac.CMAC(algorithms.AES(key))
            mac.update(data)
            assert cmac(key, data) == mac.finalize(), (size, length)
            if length % 16 == 0 and length > 0:
                enc = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()
                assert cbc_encrypt(key, bytes(16), data) == enc.update(data) + enc.finalize(), (size, length)
            counter = rnd(16)
            enc = Cipher(algorithms.AES(key), modes.CTR(counter)).encryptor()
            assert ctr(key, counter, data) == enc.update(data) + enc.finalize(), (size, length)
            held += 1
    return held


def custom_vectors() -> str:
    """CBC with the zero chaining value of TS 102 225 and CMAC, each key length, lengths around the block."""
    rnd = _rng()
    lines = [C_HEADER + "/* Made by tests/aes_modes_reference.py: keys and messages of its own choosing, answers of the second implementation. */",
             "/* CBC: key, plaintext, ciphertext (zero chaining value). */", "#define AES_CBC_VECTORS(X) \\"]
    for size in (16, 24, 32):
        for blocks in (1, 2, 3, 6):
            key, data = rnd(size), rnd(16 * blocks)
            lines.append(f'    X("{key.hex()}", "{data.hex()}", "{cbc_encrypt(key, bytes(16), data).hex()}") \\')
    lines += ["", "/* CMAC: key, message, the whole MAC of 16 octets (a checksum of TS 102 225 is its first 4 or 8). */",
              "#define AES_CMAC_VECTORS(X) \\"]
    for size in (16, 24, 32):
        for length in (0, 1, 15, 16, 17, 31, 32, 33, 47, 64, 100):
            key, data = rnd(size), rnd(length)
            lines.append(f'    X("{key.hex()}", "{data.hex()}", "{cmac(key, data).hex()}") \\')
    lines += ["", "/* CTR: key, initial counter block, data, the data ciphered (the store's pages). */",
              "#define AES_CTR_VECTORS(X) \\"]
    for size in (16, 24, 32):
        for length in (1, 16, 17, 240):
            key, counter, data = rnd(size), rnd(16), rnd(length)
            lines.append(f'    X("{key.hex()}", "{counter.hex()}", "{data.hex()}", "{ctr(key, counter, data).hex()}") \\')
    # A counter block that carries over every byte: '...FF FF' to '...00 00'.
    key, data = rnd(16), rnd(48)
    counter = bytes.fromhex("00000000000000000000000000fffffe")
    lines.append(f'    X("{key.hex()}", "{counter.hex()}", "{data.hex()}", "{ctr(key, counter, data).hex()}") \\')
    return "\n".join(lines) + "\n\n"


def main() -> int:
    _self_check()
    held = _library_check()
    text = custom_vectors()
    if len(sys.argv) > 1:
        if open(sys.argv[1], encoding="utf-8").read() != text:
            print(f"{sys.argv[1]} is not what tests/aes_modes_reference.py makes", file=sys.stderr)
            return 1
        print(f"AES modes: SP 800-38A F.2.1 to F.2.6, F.5.1, F.5.3, F.5.5 and RFC 4493 section 4 held; {held} cases held to Python's cryptography"
              if held else "AES modes: SP 800-38A F.2.1 to F.2.6, F.5.1, F.5.3, F.5.5 and RFC 4493 section 4 held; Python's cryptography not installed")
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
