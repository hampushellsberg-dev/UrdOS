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
"""UrdOS: NIST SP 800-38A Appendix F.2's six CBC examples (F.2.1 to F.2.6: AES-128, -192 and -256, each encrypted and
decrypted), read from the library's pages, as tests/data/aes_cbc_sp800_38a.inc for tests/test_mask_users.c (the
masked CBC of core/src/crypto_mask.c in both directions, and its inverse cipher block by block). Each encryption
example is checked here against its decryption example, and both against the `cryptography` package when it is there.

Usage: aes_sp800_38a_vectors.py <library> <tests/data/aes_cbc_sp800_38a.inc>          exit status 1 when the file differs
       aes_sp800_38a_vectors.py --write <library> <tests/data/aes_cbc_sp800_38a.inc>
"""
from __future__ import annotations

import pathlib
import re
import sys
import spec_library  # noqa: E402  (tests/spec_library.py: the library and the packages, from the option or the environment)


def section(lines: list[str], name: str) -> dict[str, object]:
    at = next(i for i, line in enumerate(lines) if line.strip().startswith(name))
    found: dict[str, object] = {"Plaintext": [], "Ciphertext": []}
    last = ""
    for line in lines[at + 1:]:
        if re.match(r"^\s*F\.\d", line):
            break
        # A key longer than one line (AES-256) goes on in a line of hex alone, past the page's break.
        if last == "Key" and re.fullmatch(r"\s*[0-9a-f]{32}\s*", line):
            found["Key"] = str(found["Key"]) + line.strip()
            continue
        m = re.match(r"^\s*(Key|IV|Plaintext|Ciphertext|Input Block|Output Block|Block #\d)\s*([0-9a-f]*)\s*$", line)
        if not m:
            continue
        last = m.group(1)
        if last not in ("Key", "IV", "Plaintext", "Ciphertext"):
            continue
        if m.group(1) in ("Key", "IV"):
            found.setdefault(m.group(1), m.group(2))
        else:
            found[m.group(1)].append(m.group(2))
    return found


def examples(library: pathlib.Path) -> list[tuple[str, str, str, str]]:
    lines: list[str] = []
    for n in (34, 35, 36):
        lines += (library / "NIST.SP.800-38A" / "pages" / f"page-{n:03d}.md").read_text().splitlines()
    out = []
    for enc, dec, bits in (("F.2.1", "F.2.2", 128), ("F.2.3", "F.2.4", 192), ("F.2.5", "F.2.6", 256)):
        e, d = section(lines, enc), section(lines, dec)
        assert len(e["Key"]) == bits // 4 and e["Key"] == d["Key"] and e["IV"] == d["IV"], enc
        assert len(e["Plaintext"]) == 4 and e["Plaintext"] == d["Plaintext"] and e["Ciphertext"] == d["Ciphertext"], enc
        out.append((e["Key"], e["IV"], "".join(e["Plaintext"]), "".join(e["Ciphertext"])))
    return out


def outside(key: str, iv: str, plain: str, cipher: str) -> None:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        return
    c = Cipher(algorithms.AES(bytes.fromhex(key)), modes.CBC(bytes.fromhex(iv))).encryptor()
    assert (c.update(bytes.fromhex(plain)) + c.finalize()).hex() == cipher, key


def render(library: pathlib.Path) -> str:
    text = "/* NIST SP 800-38A Appendix F.2.1 to F.2.6: key, IV, four plaintext blocks, four ciphertext blocks. Read from the document by script (tests/aes_sp800_38a_vectors.py). */\n"
    for key, iv, plain, cipher in examples(library):
        outside(key, iv, plain, cipher)
        text += f'    {{ "{key}", "{iv}",\n      "{plain}",\n      "{cipher}" }},\n'
    return text


def main(argv: list[str]) -> int:
    write = len(argv) > 1 and argv[1] == "--write"
    args = argv[2:] if write else argv[1:]
    library, target = spec_library.library(args[0]), pathlib.Path(args[1])
    if library is None:
        print(spec_library.NOT_SET)
        return 77
    if not (library / "NIST.SP.800-38A").is_dir():
        print(f"SKIP: no library at {library}")
        return 77
    text = render(library)
    if write:
        target.write_text(text)
        return 0
    if target.read_text() != text:
        print(f"FAIL: {target} is not what this script writes")
        return 1
    print(f"OK: {target}, the six CBC examples of SP 800-38A Appendix F.2")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
