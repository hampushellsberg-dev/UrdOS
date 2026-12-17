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

"""UrdOS tests: a second implementation of the store's page tag (design row
C25; core/src/store_cipher.c, core/include/urdos/store.h) and of the two
keys it and the cipher of the pages take from the one key the chip holds.

- The keys: NIST SP 800-108r1-upd1 clause 4.1, the KDF in counter mode, CMAC (SP 800-38B) as the PRF, h = 128, r = 32,
  L = 256: K(i) = CMAC(K_IN, [i]_32 || Label || 0x00 || Context || [L]_32), Label the ASCII of "UrdOS store", Context
  empty; K(1), the first 128 bits, is the tag's key and K(2) the cipher's (the order of the example on page 4 of the
  document: "the first 128 bits will be used as a key for a message authentication code and ... the second 128 bits
  will be used as an encryption key").
- The tag: CMAC (SP 800-38B clause 6.2) under K(1), Tlen = 64 (Appendix A.2: "at least 64"), over the format value
  (four octets), the physical page (two), the page's header before the tag (kind, id, logical page, transaction,
  running number: twelve) and the content as it is on the flash.
- The page: that header, the tag, then the checksum over the header with its tag and the content: since
  format version 3 (design row A403) CRC-64 of eight octets, the .xz format's (ECMA-182's polynomial
  reflected, start and final XOR all ones), big-endian; written here bit by bit and held to Python's
  lzma, whose .xz check is that CRC-64 (and to the check value 0x995DC9BBDF1939FA of "123456789").

CMAC and CTR are those of tests/aes_modes_reference.py, an AES of its own held to the documents' examples and to
Python's `cryptography`. Here the KDF is held to `cryptography`'s KBKDFCMAC (its counter mode, the counter before the
fixed input), the tag to `cryptography`'s CMAC, the page's checksum to lzma; then it writes the vectors
tests/test_store.c includes (tests/data/store_tag.inc), or holds that file to them. With --flash it holds every page
of a workstation flash file to itself: each page blank, or one a power cut left (its checksum does not hold), or one
whose checksum and tag hold; and the newest copy of logical page 0 deciphered under the cipher's key to the platform's
magic.

Usage: store_tag_reference.py [tests/data/store_tag.inc]
       store_tag_reference.py --flash <a flash file of urdos-mkimage --flash>   (every page held to this implementation)
"""
from __future__ import annotations

import lzma
import os
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aes_modes_reference import cmac, ctr  # noqa: E402

LABEL = b"UrdOS store"
KEY_MAC = 1
KEY_ENC = 2
TAG_LEN = 8
HEADER = 28
H_TAG = 12
H_CRC = 20
SUM = 8
CRC64_POLY = 0xC96C5795D7870F42
CRC64_CHECK = 0x995DC9BBDF1939FA
KINDS = (0xD1, 0xC0, 0xA7)

# The workstation's test key (ports/host/store_cipher.c): "UrdOS store test" in ASCII. Not a secret.
HOST_TEST_KEY = bytes.fromhex("73696d4f532073746f72652074657374")


def crc64(data: bytes) -> int:
    """CRC-64 of format version 3, bit by bit: ECMA-182's polynomial reflected, start value and final XOR all ones."""
    crc = (1 << 64) - 1
    for octet in data:
        crc ^= octet
        for _ in range(8):
            crc = (crc >> 1) ^ (CRC64_POLY if crc & 1 else 0)
    return crc ^ ((1 << 64) - 1)


def xz_crc64(data: bytes) -> int:
    """The CRC-64 the .xz format checks a block with (lzma.CHECK_CRC64): the eight octets before the index, little-endian."""
    if not data:
        raise ValueError("an empty stream has no block and no check")
    stream = lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64)
    index = (int.from_bytes(stream[-8:-4], "little") + 1) * 4  # the footer's Backward Size
    return int.from_bytes(stream[-12 - index - 8:-12 - index], "little")


def page_sum(page: bytes) -> bytes:
    """The checksum a page of version 3 carries: CRC-64 over its header before the checksum and its content."""
    return crc64(page[:H_CRC] + page[HEADER:]).to_bytes(SUM, "big")


def _crc64_check() -> int:
    """The CRC-64 held to its check value and to lzma's on lengths a page has and around them: the number of cases."""
    assert crc64(b"123456789") == CRC64_CHECK and xz_crc64(b"123456789") == CRC64_CHECK
    rnd = _rng()
    held = 1
    for length in (1, 2, 7, 8, 9, 15, 16, 17, 24, 36, 44, 228, 236, 255, 256, 300):
        for _ in range(4):
            data = rnd(length)
            assert crc64(data) == xz_crc64(data), data.hex()
            held += 1
    return held


def store_key(kdk: bytes, which: int) -> bytes:
    """SP 800-108r1 clause 4.1, step 4a for i = which: K(i) of L = 256."""
    if which not in (KEY_MAC, KEY_ENC):
        raise ValueError("two keys only")
    return cmac(kdk, which.to_bytes(4, "big") + LABEL + b"\x00" + (256).to_bytes(4, "big"))


def tag(kmac: bytes, fmt: int, ppn: int, header12: bytes, content: bytes) -> bytes:
    if len(header12) != H_TAG:
        raise ValueError("the header before the tag is twelve octets")
    return cmac(kmac, fmt.to_bytes(4, "big") + ppn.to_bytes(2, "big") + header12 + content, TAG_LEN)


def counter_block(fmt: int, seq: int, ppn: int, lpn: int) -> bytes:
    """core/src/store_cipher.c: the format value, the running number, the physical and the logical page, zeros."""
    return fmt.to_bytes(4, "big") + seq.to_bytes(4, "big") + ppn.to_bytes(2, "big") + lpn.to_bytes(2, "big") + bytes(4)


def _library_check() -> int:
    """The KDF on `cryptography`'s KBKDFCMAC and the tag on its CMAC: the number of cases held, 0 without the library."""
    try:
        from cryptography.hazmat.primitives import cmac as lib_cmac
        from cryptography.hazmat.primitives.ciphers import algorithms
        from cryptography.hazmat.primitives.kdf.kbkdf import KBKDFCMAC, CounterLocation, Mode
    except ImportError:
        return 0

    rnd = _rng()
    held = 0
    for size in (16, 32):
        for _ in range(24):
            kdk = rnd(size)
            kdf = KBKDFCMAC(algorithm=algorithms.AES, mode=Mode.CounterMode, length=32, rlen=4, llen=4,
                            location=CounterLocation.BeforeFixed, label=LABEL, context=b"", fixed=None)
            whole = kdf.derive(kdk)
            assert store_key(kdk, KEY_MAC) == whole[:16] and store_key(kdk, KEY_ENC) == whole[16:], kdk.hex()
            held += 1
    for length in (8, 16, 100, 232, 240):
        for _ in range(8):
            kmac, head, content = rnd(16), rnd(12), rnd(length)
            fmt, ppn = int.from_bytes(rnd(4), "big"), int.from_bytes(rnd(2), "big")
            mac = lib_cmac.CMAC(algorithms.AES(kmac))
            mac.update(fmt.to_bytes(4, "big") + ppn.to_bytes(2, "big") + head + content)
            assert tag(kmac, fmt, ppn, head, content) == mac.finalize()[:TAG_LEN]
            held += 1
    return held


def _rng():
    state = 0x53544F5245544147

    def rnd(n: int) -> bytes:
        nonlocal state
        out = bytearray()
        for _ in range(n):
            state = (state * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
            out.append(state >> 56)
        return bytes(out)

    return rnd


def vectors() -> str:
    rnd = _rng()
    lines = [C_HEADER + "/* Made by tests/store_tag_reference.py: keys and pages of its own choosing, answers of the second implementation. */",
             "/* The keys (SP 800-108r1 clause 4.1, CMAC as the PRF): the key the chip holds, which key (1 the tag's, 2 the cipher's), the key. */",
             "#define STORE_KEY_VECTORS(X) \\"]
    lines.append(f'    X("{HOST_TEST_KEY.hex()}", {KEY_MAC}u, "{store_key(HOST_TEST_KEY, KEY_MAC).hex()}") \\')
    lines.append(f'    X("{HOST_TEST_KEY.hex()}", {KEY_ENC}u, "{store_key(HOST_TEST_KEY, KEY_ENC).hex()}") \\')
    for size in (16, 24, 32):
        for which in (KEY_MAC, KEY_ENC):
            kdk = rnd(size)
            lines.append(f'    X("{kdk.hex()}", {which}u, "{store_key(kdk, which).hex()}") \\')
    lines += ["", "/* The tag: its key, the format value, the physical page, the twelve octets of the header before the tag, the content, the tag. */",
              "#define STORE_TAG_VECTORS(X) \\"]
    # The content lengths of the geometries: 8 (pages of 32), 16 (40), 232 (256); and the ones around a block.
    for length in (0, 8, 15, 16, 17, 104, 232):
        kmac, head, content = rnd(16), rnd(12), rnd(length)
        fmt, ppn = int.from_bytes(rnd(4), "big"), int.from_bytes(rnd(2), "big")
        lines.append(f'    X("{kmac.hex()}", 0x{fmt:08X}u, 0x{ppn:04X}u, "{head.hex()}", "{content.hex()}", "{tag(kmac, fmt, ppn, head, content).hex()}") \\')
    return "\n".join(lines) + "\n\n"


def check_flash(path: str) -> int:
    """Every page of a workstation flash file under the test key: blank, or its checksum and its tag hold."""
    with open(path, "rb") as f:
        head = f.read(64).decode("ascii")
        fields = dict(word.split("=") for word in head.split()[2:] if "=" in word)
        size = int(fields["page"])
        units = int(fields["units"])
        erase = int(fields["erase"])
        body = f.read(units * erase)
    if " clear" in head:
        print(f"{path}: a store in clear has no tags", file=sys.stderr)
        return 1
    if len(body) != units * erase:
        print(f"{path}: shorter than its header says", file=sys.stderr)
        return 1
    kmac = store_key(HOST_TEST_KEY, KEY_MAC)
    kenc = store_key(HOST_TEST_KEY, KEY_ENC)
    pages = len(body) // size
    counts = {"blank": 0, "tagged": 0, "torn": 0}
    first = None  # the newest page of logical page 0, which holds the platform's boot extent
    for ppn in range(pages):
        p = body[ppn * size:(ppn + 1) * size]
        if p == b"\xff" * size:
            counts["blank"] += 1
            continue
        content = p[HEADER:]
        if p[0] not in KINDS or page_sum(p) != p[H_CRC:HEADER]:
            counts["torn"] += 1
            continue
        if tag(kmac, 0, ppn, p[:H_TAG], content) != p[H_TAG:H_CRC]:
            print(f"{path}: page {ppn}: its checksum holds and its tag does not", file=sys.stderr)
            return 1
        counts["tagged"] += 1
        lpn, seq = int.from_bytes(p[2:4], "big"), int.from_bytes(p[8:12], "big")
        if p[0] != 0xC0 and lpn == 0 and (first is None or seq > first[1]):
            first = (ppn, seq, content)
    if counts["tagged"] == 0 or first is None:
        print(f"{path}: no page with a tag, or none of logical page 0", file=sys.stderr)
        return 1
    # The cipher under the other key of the same derivation: logical page 0 begins with the platform's magic (core/src/platform.c).
    plain = ctr(kenc, counter_block(0, first[1], first[0], 0), first[2])
    if plain[:7] != b"URDOSPL":
        print(f"{path}: logical page 0 does not decipher to the platform's magic: {plain[:8].hex()}", file=sys.stderr)
        return 1
    print(f"store tags: {path}: {counts['tagged']} pages, each tag held by the second implementation; {counts['blank']} blank, "
          f"{counts['torn']} with a checksum that does not hold; logical page 0 deciphers to the platform's magic")
    return 0


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--flash":
        return check_flash(sys.argv[2])
    held = _library_check()
    sums = _crc64_check()
    # SP 800-108r1 clause 4.1 step 2: n = 2 iterations of an r = 32 bit counter, far below 2^r - 1.
    text = vectors()
    if len(sys.argv) > 1:
        if open(sys.argv[1], encoding="utf-8").read() != text:
            print(f"{sys.argv[1]} is not what tests/store_tag_reference.py makes", file=sys.stderr)
            return 1
        print(f"store tags: the KDF held to cryptography's KBKDFCMAC and the tag to its CMAC, {held} cases; the page's CRC-64 to lzma's, "
              f"{sums} cases; {sys.argv[1]} is what this makes"
              if held else f"store tags: Python's cryptography not installed; the page's CRC-64 held to lzma's, {sums} cases; {sys.argv[1]} is what this makes")
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
