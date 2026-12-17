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

"""UrdOS: FIPS 197 (upd1) Appendix A's three key expansions and Appendix B's cipher example, read from the library's
pages, as tests/data/aes_fips197.inc for tests/test_mask.c (the masked AES of core/src/crypto_mask.c, whose round
keys unmasked are held to every word w[i] of Appendix A, and whose cipher to Appendix B). The words are checked here
against a key expansion written from clause 5.2 and Python's own arithmetic, which shares nothing with the card.

Usage: aes_fips197_vectors.py <library> <tests/data/aes_fips197.inc>          exit status 1 when the file differs
       aes_fips197_vectors.py --write <library> <tests/data/aes_fips197.inc>
"""
from __future__ import annotations

import pathlib
import re
import sys
import spec_library  # noqa: E402  (tests/spec_library.py: the library and the packages, from the option or the environment)


def pages(library: pathlib.Path, first: int, last: int) -> list[str]:
    lines: list[str] = []
    for n in range(first, last + 1):
        lines += (library / "NIST.FIPS.197-upd1" / "pages" / f"page-{n:03d}.md").read_text().splitlines()
    return lines


def expansions(library: pathlib.Path) -> list[tuple[bytes, list[str]]]:
    lines = pages(library, 37, 41)
    out = []
    for name, nk in (("A.1", 4), ("A.2", 6), ("A.3", 8)):
        at = next(i for i, line in enumerate(lines) if line.strip().startswith(name))
        k_at = next(i for i in range(at, len(lines)) if lines[i].strip().startswith("Key ="))
        hexed = lines[k_at].split("=", 1)[1]
        for line in lines[k_at + 1:]:
            if not re.fullmatch(r"\s*([0-9a-f]{2}\s*)+", line):
                break
            hexed += line
        key = bytes.fromhex(hexed.replace(" ", ""))
        assert len(key) == 4 * nk, name
        words = [key[4 * i:4 * i + 4].hex() for i in range(nk)]
        total = 4 * (nk + 7)
        for line in lines[at:]:
            m = re.match(r"^\s*(\d+)\s+[0-9a-f]{8}\b.*\s([0-9a-f]{8})\s*$", line)
            if m and int(m.group(1)) == len(words):
                words.append(m.group(2))
            if len(words) == total:
                break
        assert len(words) == total, (name, len(words))
        out.append((key, words))
    return out


def cipher_example(library: pathlib.Path) -> tuple[bytes, bytes, bytes]:
    lines = pages(library, 42, 44)
    text = "\n".join(lines)
    inp = bytes.fromhex(re.search(r"Input\s+=\s+([0-9a-f ]+)", text).group(1).replace(" ", ""))
    key = bytes.fromhex(re.search(r"Key\s+=\s+([0-9a-f ]+)", text).group(1).replace(" ", ""))
    # The output is the last state of the figure, a matrix of four rows beside the word "output", read by columns.
    at = max(i for i, line in enumerate(lines) if line.strip() == "output")
    rows = [line.split() for line in lines[at - 6:at + 6] if re.fullmatch(r"\s*([0-9a-f]{2} ){3}[0-9a-f]{2}\s*", line)]
    assert len(rows) == 4, rows
    out = bytes(int(rows[r][c], 16) for c in range(4) for r in range(4))
    return inp, key, out


SBOX = []


def sbox():
    if not SBOX:
        def mul(a, b):
            r = 0
            while b:
                if b & 1:
                    r ^= a
                a = ((a << 1) ^ 0x11B) if a & 0x80 else (a << 1)
                b >>= 1
            return r
        for x in range(256):
            inv = next((y for y in range(1, 256) if mul(x, y) == 1), 0)
            b = inv
            SBOX.append(b ^ ((b << 1 | b >> 7) & 0xFF) ^ ((b << 2 | b >> 6) & 0xFF) ^ ((b << 3 | b >> 5) & 0xFF) ^ ((b << 4 | b >> 4) & 0xFF) ^ 0x63)
    return SBOX


def expand(key: bytes) -> list[str]:
    """Clause 5.2, KeyExpansion()."""
    nk = len(key) // 4
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nk + 7)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [sbox()[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = ((rcon << 1) ^ 0x11B) if rcon & 0x80 else rcon << 1
        elif nk > 6 and i % nk == 4:
            t = [sbox()[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [bytes(x).hex() for x in w]


def render(library: pathlib.Path) -> str:
    text = "/* NIST FIPS 197 (upd1) Appendix A.1 to A.3: key, then every w[i]; Appendix B: input, key, output. Read from the document by script (tests/aes_fips197_vectors.py). */\n"
    for key, words in expansions(library):
        assert expand(key) == words, key.hex()
        text += f'    {{ "{key.hex()}",\n      "{"".join(words)}" }},\n'
    inp, key, out = cipher_example(library)
    assert expand(key) == expansions(library)[0][1]
    text += f'#define FIPS197_B_INPUT "{inp.hex()}"\n#define FIPS197_B_KEY "{key.hex()}"\n#define FIPS197_B_OUTPUT "{out.hex()}"\n'
    return text


def main(argv: list[str]) -> int:
    write = len(argv) > 1 and argv[1] == "--write"
    args = argv[2:] if write else argv[1:]
    library, target = spec_library.library(args[0]), pathlib.Path(args[1])
    if library is None:
        print(spec_library.NOT_SET)
        return 77
    if not (library / "NIST.FIPS.197-upd1").is_dir():
        print(f"SKIP: no library at {library}")
        return 77
    text = render(library)
    if write:
        target.write_text(text)
        return 0
    if target.read_text() != text:
        print(f"FAIL: {target} is not what this script writes")
        return 1
    print("ok: FIPS 197 Appendix A and B as the library has them, the expansion held to clause 5.2 written out here")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
