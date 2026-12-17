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

"""UrdOS tests: the test sets of triple DES, read from the library
by script, as tests/data/tdea_vectors.inc for tests/test_tdea.c.

- NIST SP 800-20 (1999) Appendix A, pages 274 to 287 of the library's copy: Table A.1 (the Variable Plaintext Known Answer
  Test, 64 rounds), Table A.2 (Variable Key, 56), Table A.3 (Permutation Operation, 32) and Table A.4 (Substitution Table,
  19), "used with single DES. They will work with the triple DES Validation Modes that are backwards compatible with their
  single counterparts" (TECB and TCBC: KEY1 = KEY2 = KEY3, IV zero). The decryption tests of the same document (the
  Variable Ciphertext, Initial Permutation, Variable Key and Permutation and Substitution tests for decryption) take the
  same values the other way.
- NIST SP 800-67 Rev. 2 clause 3.3.2, pages 19 and 20: the 4 weak keys, the 6 pairs of semi-weak keys and the 48 possibly
  weak keys. Its Appendix B gives no examples of its own (it points to a web page), so it has no known answers to read.
- Vectors with keys that differ (2TDEA and 3TDEA), which SP 800-20's tables cannot give (with one key thrice a wrong
  order of the three DEA stages or of the keys goes unseen): made by tests/tdea_reference.py, the second implementation,
  and each held to the venv's cryptography package (TripleDES of its decrepit module) and to pycryptodome (DES and DES3).

Every row of every table is checked against tests/tdea_reference.py, and the counts against the document's.

Usage: tdea_vectors.py <library> <tests/data/tdea_vectors.inc>          exit status 1 when the file differs
       tdea_vectors.py --write <library> <tests/data/tdea_vectors.inc>
"""
from __future__ import annotations

import hashlib
import pathlib
import re
import sys
import warnings
import spec_library  # noqa: E402  (tests/spec_library.py: the library and the packages, from the option or the environment)

sys.path.append(str(pathlib.Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402

from tdea_reference import Tdea  # noqa: E402

HEX8 = r"((?:[0-9A-Fa-f]{2} ){7}[0-9A-Fa-f]{2})"


def sp800_20_lines(library: pathlib.Path, first: int, last: int) -> list[str]:
    out: list[str] = []
    for n in range(first, last + 1):
        out += (library / "NIST.SP.800-20" / "pages" / f"page-{n:03d}.md").read_text().splitlines()
    return out


def table(lines: list[str], title: str, end: str | None, columns: int, count: int) -> list[tuple[bytes, ...]]:
    """The rows "ROUND hex8 hex8 [hex8]" between the line with `title` and the one with `end`, rounds 0 to count - 1."""
    at = next(i for i, line in enumerate(lines) if title in line)
    stop = next((i for i in range(at + 1, len(lines)) if end is not None and end in lines[i]), len(lines))
    rows: list[tuple[bytes, ...]] = []
    pattern = re.compile(r"^\s*(\d+)\s+" + r"\s+".join([HEX8] * columns) + r"\s*$")
    for line in lines[at:stop]:
        m = pattern.match(line)
        if m:
            assert int(m.group(1)) == len(rows), (title, m.group(1), len(rows))
            rows.append(tuple(bytes.fromhex(m.group(k + 2).replace(" ", "")) for k in range(columns)))
    assert len(rows) == count, (title, len(rows), count)
    return rows


def sp800_67_keys(library: pathlib.Path) -> tuple[list[bytes], list[tuple[bytes, bytes]], list[bytes]]:
    text = ""
    for n in (19, 20):
        text += (library / "NIST.SP.800-67r2" / "pages" / f"page-{n:03d}.md").read_text()
    weak_part = text[text.index("Keys that are"):text.index("Note that the weak keys")]
    weak = [bytes.fromhex(a + b) for a, b in re.findall(r"([0-9A-F]{8}) ([0-9A-F]{8})", weak_part)]
    semi_part = text[text.index("semi-weak keys are"):text.index("There are also 48")]
    semi = [(bytes.fromhex(a), bytes.fromhex(b)) for a, b in re.findall(r"([0-9A-F]{16}) and ([0-9A-F]{16})", semi_part)]
    possibly_part = text[text.index("possibly weak keys and should be avoided"):text.index("3.4 Usage Guidance")]
    possibly = [bytes.fromhex(k) for k in re.findall(r"\b([0-9A-F]{16})\b", possibly_part)]
    assert len(weak) == 4 and len(semi) == 6 and len(possibly) == 48, (len(weak), len(semi), len(possibly))
    assert len(set(possibly)) == 48
    return weak, semi, possibly


def draw(label: str, n: int) -> bytes:
    """Octets that do not come from the card's random source: SHA-256 of a label, counted."""
    out = b""
    k = 0
    while len(out) < n:
        out += hashlib.sha256(f"{label}/{k}".encode()).digest()
        k += 1
    return out[:n]


def outside():
    """The two outside implementations: cryptography's TripleDES (decrepit) in ECB and CBC, pycryptodome's DES."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        from cryptography.hazmat.primitives.ciphers import Cipher, modes
    from Cryptodome.Cipher import DES

    def c_ecb(key: bytes, data: bytes, decrypt: bool = False) -> bytes:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            c = Cipher(TripleDES(key), modes.ECB())
        op = c.decryptor() if decrypt else c.encryptor()
        return op.update(data) + op.finalize()

    def c_cbc(key: bytes, data: bytes, decrypt: bool = False) -> bytes:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            c = Cipher(TripleDES(key), modes.CBC(bytes(8)))
        op = c.decryptor() if decrypt else c.encryptor()
        return op.update(data) + op.finalize()

    def d_retail(key: bytes, padded: bytes) -> bytes:
        k1, k2 = DES.new(key[:8], DES.MODE_ECB), DES.new(key[8:], DES.MODE_ECB)
        last = DES.new(key[:8], DES.MODE_CBC, bytes(8)).encrypt(padded)[-8:]
        return k1.encrypt(k2.decrypt(last))

    return c_ecb, c_cbc, d_retail


def render(library: pathlib.Path) -> str:
    ref = Tdea(library)
    c_ecb, c_cbc, d_retail = outside()
    lines = sp800_20_lines(library, 274, 287)
    a1 = table(lines, "Table A.1 Resulting", "Table A.2", 2, 64)
    a2 = table(lines, "Table A.2 Resulting", "Table A.3", 2, 56)
    a3 = table(lines, "Table A.3 Values", "Table A.4", 2, 32)
    a4 = table(lines, "Table A.4 Values", None, 3, 19)
    one = bytes([1] * 8)
    kats = [(one, p, c) for p, c in a1] + [(k, bytes(8), c) for k, c in a2] + [(k, bytes(8), c) for k, c in a3] + list(a4)
    for key, plain, cipher in kats:
        bundle = key * 3
        assert ref.forward(bundle, plain) == cipher and ref.inverse(bundle, cipher) == plain, key.hex()
        assert c_ecb(bundle, plain) == cipher, key.hex()
    weak, semi, possibly = sp800_67_keys(library)
    probe = draw("probe", 8)
    for k in weak:
        assert ref.dea.block(k, ref.dea.block(k, probe)) == probe, k.hex()
        assert len({bytes(s) for s in ref.dea.subkeys(k)}) == 1, k.hex()
    for a, b in semi:
        assert ref.dea.block(b, ref.dea.block(a, probe)) == probe, (a.hex(), b.hex())
    for k in possibly:
        assert len({bytes(s) for s in ref.dea.subkeys(k)}) == 4, k.hex()

    text = C_HEADER + "/* Generated by tests/tdea_vectors.py from the library's NIST SP 800-20 and SP 800-67 Rev. 2: do not edit. */\n"
    text += f"/* SP 800-20 Tables A.1 ({len(a1)}), A.2 ({len(a2)}), A.3 ({len(a3)}), A.4 ({len(a4)}): KEY1 = KEY2 = KEY3, plaintext, ciphertext. */\n"
    text += "#define TDEA_SP800_20(X) \\\n" + "".join(
        f'    X("{k.hex()}", "{p.hex()}", "{c.hex()}") \\\n' for k, p, c in kats) + "\n"
    text += "/* SP 800-67 Rev. 2 clause 3.3.2: the weak keys, the semi-weak pairs and the possibly weak keys. */\n"
    text += "#define TDEA_WEAK_KEYS(X) \\\n" + "".join(f'    X("{k.hex()}") \\\n' for k in weak) + "\n"
    text += "#define TDEA_SEMI_WEAK_PAIRS(X) \\\n" + "".join(f'    X("{a.hex()}", "{b.hex()}") \\\n' for a, b in semi) + "\n"
    text += "#define TDEA_POSSIBLY_WEAK_KEYS(X) \\\n" + "".join(f'    X("{k.hex()}") \\\n' for k in possibly) + "\n"
    text += f'#define TDEA_PROBE "{probe.hex()}"\n'
    text += f"#define TDEA_SP800_20_COUNT {len(kats)}u\n#define TDEA_WEAK_COUNT {len(weak)}u\n#define TDEA_SEMI_WEAK_COUNT {len(semi)}u\n#define TDEA_POSSIBLY_WEAK_COUNT {len(possibly)}u\n\n"

    # Keys that differ: 2TDEA and 3TDEA, with the three DEA stages and the keys in their places.
    rows_ecb, rows_cbc, rows_mac, rows_retail, rows_kcv = [], [], [], [], []
    for n, klen in enumerate((16, 24, 16, 24, 24)):
        key = draw(f"key{n}", klen)
        data = draw(f"data{n}", 8 * (n + 1))
        e = ref.ecb(key, data)
        assert e == c_ecb(key, data) and ref.ecb(key, e, True) == data == c_ecb(key, e, True)
        rows_ecb.append((key, data, e))
        c = ref.cbc(key, data)
        assert c == c_cbc(key, data) and ref.cbc(key, c, True) == data == c_cbc(key, c, True)
        rows_cbc.append((key, data, c))
        kcv = ref.kcv(key)
        assert kcv == c_ecb(key, bytes(8))[:3]
        rows_kcv.append((key, kcv))
    for n, mlen in enumerate((0, 1, 7, 8, 9, 15, 16, 21, 40)):
        for klen in (16, 24):
            key = draw(f"mac{n}/{klen}", klen)
            msg = draw(f"msg{n}", mlen)
            for method_80 in (False, True):
                mac = ref.mac(key, msg, method_80)
                assert mac == c_cbc(key, ref.pad(msg, method_80))[-8:]
                rows_mac.append((key, int(method_80), msg, mac))
        key = draw(f"retail{n}", 16)
        msg = draw(f"rmsg{n}", mlen)
        mac = ref.retail_mac(key, msg)
        assert mac == d_retail(key, ref.pad(msg, True))
        rows_retail.append((key, msg, mac))
    text += "/* Keys that differ (tests/tdea_reference.py, held to cryptography and pycryptodome): key, data, ECB, then CBC. */\n"
    text += "#define TDEA_ECB(X) \\\n" + "".join(f'    X("{k.hex()}", "{d.hex()}", "{o.hex()}") \\\n' for k, d, o in rows_ecb) + "\n"
    text += "#define TDEA_CBC(X) \\\n" + "".join(f'    X("{k.hex()}", "{d.hex()}", "{o.hex()}") \\\n' for k, d, o in rows_cbc) + "\n"
    text += "/* The full triple DES MAC: key, padding ('80' 1, '00' 0), message, MAC. */\n"
    text += "#define TDEA_MAC(X) \\\n" + "".join(f'    X("{k.hex()}", {p}, "{m.hex()}", "{o.hex()}") \\\n' for k, p, m, o in rows_mac) + "\n"
    text += "/* The Retail MAC of GPCS v2.4 clause B.1.2.2: key, message, MAC. */\n"
    text += "#define TDEA_RETAIL(X) \\\n" + "".join(f'    X("{k.hex()}", "{m.hex()}", "{o.hex()}") \\\n' for k, m, o in rows_retail) + "\n"
    # The DAPs. A54, the Load File Data Block Signature of a DES key (GPCS v2.4 section C.3): the Retail MAC over a
    # hash of SHA-256, SHA-384 or SHA-512 (Table C-3). A55 and A57, the Toolkit parameters and Access Domain DAPs
    # of TS 102 226 v12.0.0 clauses 8.2.1.3.2.2.3 and 8.2.1.3.2.5.3: the full triple DES MAC with '80' padding.
    import hashlib
    rows_dap = []
    for n, name in enumerate(("sha256", "sha384", "sha512")):
        key = draw(f"dap{n}", 16)
        lfdbh = hashlib.new(name, draw(f"lfdb{n}", 100 + n)).digest()
        mac = ref.retail_mac(key, lfdbh)
        assert mac == d_retail(key, ref.pad(lfdbh, True))
        rows_dap.append((key, lfdbh, mac))
    text += "/* The DES Load File Data Block Signature (GPCS v2.4 section C.3): key, hash, signature. */\n"
    text += "#define TDEA_DAP_LOAD(X) \\\n" + "".join(f'    X("{k.hex()}", "{m.hex()}", "{o.hex()}") \\\n' for k, m, o in rows_dap) + "\n"
    text += "/* The Key Check Value of GPCS v2.4 clause B.8. */\n"
    text += "#define TDEA_KCV(X) \\\n" + "".join(f'    X("{k.hex()}", "{o.hex()}") \\\n' for k, o in rows_kcv) + "\n"
    return text


def main(argv: list[str]) -> int:
    write = len(argv) > 1 and argv[1] == "--write"
    args = argv[2:] if write else argv[1:]
    library, target = spec_library.library(args[0]), pathlib.Path(args[1])
    if library is None:
        print(spec_library.NOT_SET)
        return 77
    if not (library / "NIST.SP.800-20").is_dir() or not (library / "NIST.SP.800-67r2").is_dir():
        print(f"SKIP: no library at {library}")
        return 77
    text = render(library)
    if write:
        target.write_text(text)
        print(f"wrote {target}")
        return 0
    if target.read_text() != text:
        print(f"FAIL: {target} is not what this script writes")
        return 1
    print("tdea vectors: SP 800-20 A.1 to A.4 (171 rows), SP 800-67 Rev. 2's 58 keys, and the vectors with keys that differ hold")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
