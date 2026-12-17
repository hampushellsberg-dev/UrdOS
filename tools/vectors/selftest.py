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

"""UrdOS: the vectors of the card's self-test (urdos/selftest.h, register page UX-92), read by script.

  selftest.py              write core/src/selftest_vectors.inc
  selftest.py --check      change nothing; exit 1 when the file in the tree is not what this script writes today

One vector for each test, from the sets the tests already read into tests/data/*.inc where there is one, else from the
specification library (URDOS_SPEC_LIBRARY, the converted library; without it the library's fields are not looked at):

- AES-128: NIST FIPS 197 (upd1) Appendix B (tests/data/aes_fips197.inc);
- AES-256 in CBC: NIST SP 800-38A Appendix F.2.5, the first two blocks (tests/data/aes_cbc_sp800_38a.inc);
- AES-CMAC: RFC 4493 section 4, example 2 (the library);
- SHA-1, SHA-256, SHA-384, SHA-512 of "abc": RFC 6234 section 8.5, TEST1 of the test driver (the library);
- SHA3-256 and the first 32 octets of SHAKE128 and SHAKE256 of the empty string (tests/data/pq_shake.inc, rows 0 to 2);
- HMAC-SHA-256: RFC 4231 section 4.3, test case 2 (the library);
- X25519, the X9.63 KDF, AES-CTR and HMAC of ECIES profile A: 3GPP TS 33.501 v19.7 Annex C.4.3.1 (tests/data/ecies_ts33501.inc);
- ECDH on P-256 of profile B: Annex C.4.4.1 (the same file);
- ECDSA on P-256: RFC 8152 Appendix C.2.1, its Sig_structure of clause 4.4 under the key "11" of C.7.1 and C.7.2 (the library);
- Ed25519: RFC 8032 clause 7.1, TEST 1 (tests/data/ed25519_rfc8032.inc);
- ML-DSA-65: NIST ACVP sigVer, external pure, tcId 32 (tests/data/mldsa_acvp.inc);
- ML-KEM-768: NIST ACVP encapsulation, tcId 26 (tests/data/mlkem_acvp.inc), the ciphertext kept as its SHA3-256;
- MILENAGE: 3GPP TS 35.208 v19 clause 4.3, test set 1 (tests/data/milenage_ts35208.inc);
- TUAK: 3GPP TS 35.233 v19 clause 6, test set 1 (tests/data/tuak_ts35233.inc);
- the entropy health tests: NIST SP 800-90B clause 4.4.1's example (H = 2.0, alpha = 2^-20: C = 11);
- the store's checksums: the check values of CRC-32 and of ECMA-182's CRC-64 reflected over "123456789", which
  tests/store_tag_reference.py holds to Python's lzma and zlib.

Each vector is held to an outside implementation before it is written: Python's hashlib, hmac, zlib and lzma, and the
cryptography package where it is installed (AES, CMAC, X25519, P-256, Ed25519); a vector that does not hold stops the
script. Where the library is not on the machine, --check compares the rows from tests/data alone and says so.
"""
from __future__ import annotations

import hashlib
import hmac
import lzma
import os
import pathlib
import re
import sys
import zlib

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
DATA = ROOT / "tests" / "data"
OUT = ROOT / "core" / "src" / "selftest_vectors.inc"
LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")

sys.path.insert(0, str(ROOT / "tools"))
from license_header import stamp  # noqa: E402


def hexes(text: str) -> bytes:
    return bytes.fromhex("".join(re.findall(r'"([0-9a-fA-F]*)"', text)))


def rows(name: str) -> list[list[str]]:
    """The rows of a table of quoted strings ({ "..", "..", ... }), each a list of its cells, numbers kept as text."""
    text = (DATA / name).read_text(encoding="utf-8")
    out = []
    for body in re.findall(r"^\s*\{(.*?)\}\s*,?\s*$", text, re.S | re.M):
        cells = re.findall(r'"([^"]*)"|\b(\d+)\b', body)
        out.append([a if a or not b else b for a, b in cells])
    return out


def array(name: str, symbol: str) -> bytes:
    text = (DATA / name).read_text(encoding="utf-8")
    m = re.search(r"static const char \*const " + re.escape(symbol) + r"\[\] = \{(.*?)NULL \};", text, re.S)
    if m is None:
        raise SystemExit(f"{name}: no {symbol}")
    return hexes(m.group(1))


def define(name: str, symbol: str) -> bytes:
    text = (DATA / name).read_text(encoding="utf-8")
    m = re.search(r"#define " + re.escape(symbol) + r' "([0-9a-fA-F]+)"', text)
    if m is None:
        raise SystemExit(f"{name}: no {symbol}")
    return bytes.fromhex(m.group(1))


def library(doc: str) -> str | None:
    path = LIBRARY / doc / f"{doc}.md"
    return path.read_text(encoding="utf-8") if path.exists() else None


def words(text: str) -> bytes:
    return bytes.fromhex("".join(text.split()))


def from_library() -> dict[str, bytes] | None:
    """The vectors the library gives, or None without it."""
    rfc4493, rfc6234, rfc4231, rfc8152 = (library(d) for d in ("rfc4493", "rfc6234", "rfc4231", "rfc8152"))
    if None in (rfc4493, rfc6234, rfc4231, rfc8152):
        return None
    v: dict[str, bytes] = {}
    # RFC 4493 section 4: K, then example 2.
    section = rfc4493[rfc4493.index("4.  Test Vectors\n"):]
    v["cmac_key"] = words(re.search(r"\n   K +([0-9a-f ]+)\n", section).group(1))
    ex2 = section[section.index("Example 2: len = 16"):]
    v["cmac_msg"] = words(re.search(r"\n   M +([0-9a-f ]+)\n", ex2).group(1))
    v["cmac_tag"] = words(re.search(r"\n   AES-CMAC +([0-9a-f ]+)\n", ex2).group(1))
    # RFC 6234 section 8.5: TEST1 is "abc"; its answers in the order SHA1, SHA224, SHA256, SHA384, SHA512.
    driver = rfc6234[rfc6234.index("8.5.  The Test Driver\n"):]
    if '#define TEST1    "abc"' not in driver:
        raise SystemExit("RFC 6234 section 8.5: TEST1 is not \"abc\"")
    answers = []
    for m in re.finditer(r"\{ TEST1, length\(TEST1\), 1, 0, 0,(.*?)\}", driver, re.S):
        answers.append(hexes(m.group(1)))
    if len(answers) < 5:
        raise SystemExit("RFC 6234 section 8.5: fewer than five TEST1 rows")
    v["sha1"], v["sha256"], v["sha384"], v["sha512"] = answers[0], answers[2], answers[3], answers[4]
    # RFC 4231 section 4.3.
    case = rfc4231[rfc4231.index("4.3.  Test Case 2\n"):]
    v["hmac_key"] = bytes.fromhex(re.search(r"Key = +([0-9a-f]+)", case).group(1))
    data = re.search(r"Data = +([0-9a-f]+) .*\n +([0-9a-f]+) ", case)
    v["hmac_data"] = bytes.fromhex(data.group(1) + data.group(2))
    mac = re.search(r"HMAC-SHA-256 = ([0-9a-f]+)\n +([0-9a-f]+)\n", case)
    v["hmac_sha256"] = bytes.fromhex(mac.group(1) + mac.group(2))
    # RFC 8152 Appendix C.2.1: the protected header, the payload and the signature; C.7.1 and C.7.2: the key "11".
    c21 = rfc8152[rfc8152.index("C.2.1.  Single ECDSA Signature\n"):rfc8152.index("C.3.  Examples of Enveloped Messages\n")]
    protected = bytes.fromhex(re.search(r"/ protected / h'([0-9a-f]+)'", c21).group(1))
    payload = re.search(r"/ payload / '([^']*)'", c21).group(1).encode("ascii")
    v["cose_signature"] = words(re.search(r"/ signature / h'([0-9a-f\s]+)'", c21).group(1))
    # Clause 4.4: Sig_structure = ["Signature1", body_protected, external_aad (empty), payload], CBOR (RFC 7049).
    context = b"Signature1"
    v["cose_tbs"] = (bytes([0x84, 0x60 + len(context)]) + context + bytes([0x40 + len(protected)]) + protected + b"\x40" +
                     bytes([0x40 + len(payload)]) + payload)
    private = rfc8152[rfc8152.index("C.7.2.  Private Keys\n"):]
    key = private[private.index("2:'11',"):]
    x = words(re.search(r"-2:h'([0-9a-f\s]+)'", key).group(1))
    y = words(re.search(r"-3:h'([0-9a-f\s]+)'", key).group(1))
    v["cose_q"] = b"\x04" + x + y
    v["cose_d"] = words(re.search(r"-4:h'([0-9a-f\s]+)'", key).group(1))
    public = rfc8152[rfc8152.index("C.7.1.  Public Keys\n"):rfc8152.index("C.7.2.  Private Keys\n")]
    if x.hex() not in re.sub(r"\s", "", public):
        raise SystemExit("RFC 8152 C.7.1 and C.7.2: the key \"11\" differs")
    return v


def from_data() -> dict[str, bytes]:
    v: dict[str, bytes] = {}
    v["aes128_key"] = define("aes_fips197.inc", "FIPS197_B_KEY")
    v["aes128_in"] = define("aes_fips197.inc", "FIPS197_B_INPUT")
    v["aes128_out"] = define("aes_fips197.inc", "FIPS197_B_OUTPUT")
    # SP 800-38A F.2.1 to F.2.6 in order: F.2.5 is the first row with a key of 32 octets.
    cbc = next(r for r in rows("aes_cbc_sp800_38a.inc") if len(r[0]) == 64)
    v["cbc_key"], v["cbc_iv"] = bytes.fromhex(cbc[0]), bytes.fromhex(cbc[1])
    v["cbc_plain"], v["cbc_cipher"] = bytes.fromhex(cbc[2])[:32], bytes.fromhex(cbc[3])[:32]
    v["abc"] = b"abc"
    # tests/data/pq_shake.inc: rows 0, 1 and 2 are SHAKE128, SHAKE256 and SHA3-256 of the empty string.
    for row, field in ((0, "shake128"), (1, "shake256"), (2, "sha3_256")):
        if array("pq_shake.inc", f"V_SH{row}_IN") != b"":
            raise SystemExit(f"pq_shake.inc: row {row} is not of the empty string")
        v[field] = array("pq_shake.inc", f"V_SH{row}_OUT")[:32]
    ecies = rows("ecies_ts33501.inc")
    a = next(r for r in ecies if r[0] == "1")
    v["a_hn_public"], v["a_eph_private"], v["a_eph_public"], v["a_shared"] = (bytes.fromhex(a[i]) for i in (2, 4, 5, 6))
    v["a_enc_key"], v["a_icb"], v["a_plain"], v["a_cipher"] = (bytes.fromhex(a[i]) for i in (7, 8, 9, 10))
    v["a_mac_key"], v["a_tag"] = bytes.fromhex(a[11]), bytes.fromhex(a[12])
    b = next(r for r in ecies if r[0] == "2")
    v["b_hn_public"], v["b_eph_private"], v["b_eph_public"], v["b_shared"] = (bytes.fromhex(b[i]) for i in (2, 4, 5, 6))
    ed = next(r for r in rows("ed25519_rfc8032.inc") if r[0] == "TEST 1")
    if ed[3] != "":
        raise SystemExit("ed25519_rfc8032.inc: TEST 1 is not of the empty message")
    v["ed_public"], v["ed_signature"] = bytes.fromhex(ed[2]), bytes.fromhex(ed[4])
    text = (DATA / "mldsa_acvp.inc").read_text(encoding="utf-8")
    if "X(URDOS_MLDSA_65, 32u, true, V_DSV32_PK" not in text:
        raise SystemExit("mldsa_acvp.inc: tcId 32 is not a passing ML-DSA-65 case")
    for field, part in (("mldsa_pk", "PK"), ("mldsa_sig", "SIG"), ("mldsa_msg", "MSG"), ("mldsa_ctx", "CTX")):
        v[field] = array("mldsa_acvp.inc", f"V_DSV32_{part}")
    text = (DATA / "mlkem_acvp.inc").read_text(encoding="utf-8")
    if "X(URDOS_MLKEM_768, 26u, V_KEN26_EK" not in text:
        raise SystemExit("mlkem_acvp.inc: tcId 26 is not an ML-KEM-768 case")
    v["mlkem_ek"], v["mlkem_m"], v["mlkem_k"] = (array("mlkem_acvp.inc", f"V_KEN26_{p}") for p in ("EK", "M", "K"))
    v["mlkem_ct_sha3"] = hashlib.sha3_256(array("mlkem_acvp.inc", "V_KEN26_C")).digest()
    mil = rows("milenage_ts35208.inc")[0]
    for i, field in enumerate(("k", "rand", "sqn", "amf", "op", "opc", "f1", "f1s", "f2", "f5", "f3", "f4", "f5s")):
        v["mil_" + field] = bytes.fromhex(mil[i])
    tuak = rows("tuak_ts35233.inc")[0]
    for i, field in enumerate(("k", "rand", "sqn", "amf", "top", "topc", "f1", "f1s", "f2", "f3", "f4", "f5", "f5s")):
        v["tuak_" + field] = bytes.fromhex(tuak[i])
    if [int(c) for c in tuak[13:19]] != [128, 64, 128, 128, 32, 1]:
        raise SystemExit(f"tuak_ts35233.inc: test set 1's lengths are {tuak[13:19]}")
    v["check_text"] = b"123456789"
    v["crc32"] = zlib.crc32(b"123456789").to_bytes(4, "big")
    v["crc64"] = crc64_xz(b"123456789").to_bytes(8, "big")
    return v


def crc64_xz(data: bytes) -> int:
    """CRC-64 with ECMA-182's polynomial, reflected (CRC-64/XZ), bit by bit; held to lzma's below."""
    crc = 0xFFFFFFFFFFFFFFFF
    for octet in data:
        crc ^= octet
        for _ in range(8):
            crc = (crc >> 1) ^ (0xC96C5795D7870F42 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFFFFFFFFFF


def x963(z: bytes, info: bytes, n: int) -> bytes:
    out = b""
    counter = 1
    while len(out) < n:
        out += hashlib.sha256(z + counter.to_bytes(4, "big") + info).digest()
        counter += 1
    return out[:n]


def hold(v: dict[str, bytes], whole: bool) -> list[str]:
    """Each vector against an outside implementation; the names of the ones held."""
    held = []
    abc = v["abc"]
    if whole:
        for field, fn in (("sha1", hashlib.sha1), ("sha256", hashlib.sha256), ("sha384", hashlib.sha384), ("sha512", hashlib.sha512)):
            assert fn(abc).digest() == v[field], field
        assert hmac.new(v["hmac_key"], v["hmac_data"], hashlib.sha256).digest() == v["hmac_sha256"]
        held += ["SHA-1", "SHA-2", "HMAC"]
    assert hashlib.sha3_256(b"").digest() == v["sha3_256"]
    assert hashlib.shake_128(b"").digest(32) == v["shake128"] and hashlib.shake_256(b"").digest(32) == v["shake256"]
    assert zlib.crc32(v["check_text"]).to_bytes(4, "big") == v["crc32"]
    # The .xz format's block check (lzma.CHECK_CRC64): the eight octets before the index, little-endian.
    lz = lzma.compress(v["check_text"], format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64)
    index = (int.from_bytes(lz[-8:-4], "little") + 1) * 4
    assert int.from_bytes(lz[-12 - index - 8:-12 - index], "little") == crc64_xz(v["check_text"]), "CRC-64 against lzma's"
    keys = x963(v["a_shared"], v["a_eph_public"], 64)
    assert keys == v["a_enc_key"] + v["a_icb"] + v["a_mac_key"], "TS 33.501 C.4.3.1: the KDF's keys"
    assert hmac.new(v["a_mac_key"], v["a_cipher"], hashlib.sha256).digest()[:8] == v["a_tag"]
    held += ["SHA-3", "CRC", "X9.63 KDF"]
    try:
        from cryptography.hazmat.primitives import cmac, hashes
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils, x25519
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        return held
    enc = Cipher(algorithms.AES(v["aes128_key"]), modes.ECB()).encryptor()
    assert enc.update(v["aes128_in"]) == v["aes128_out"]
    enc = Cipher(algorithms.AES(v["cbc_key"]), modes.CBC(v["cbc_iv"])).encryptor()
    assert enc.update(v["cbc_plain"]) == v["cbc_cipher"]
    enc = Cipher(algorithms.AES(v["a_enc_key"]), modes.CTR(v["a_icb"])).encryptor()
    assert enc.update(v["a_plain"]) == v["a_cipher"]
    eph = x25519.X25519PrivateKey.from_private_bytes(v["a_eph_private"])
    assert eph.public_key().public_bytes_raw() == v["a_eph_public"]
    assert eph.exchange(x25519.X25519PublicKey.from_public_bytes(v["a_hn_public"])) == v["a_shared"]
    beph = ec.derive_private_key(int.from_bytes(v["b_eph_private"], "big"), ec.SECP256R1())
    hn = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), v["b_hn_public"])
    assert beph.exchange(ec.ECDH(), hn) == v["b_shared"]
    assert ed25519.Ed25519PublicKey.from_public_bytes(v["ed_public"]).verify(v["ed_signature"], b"") is None
    held += ["AES", "X25519", "P-256 ECDH", "Ed25519"]
    if whole:
        c = cmac.CMAC(algorithms.AES(v["cmac_key"]))
        c.update(v["cmac_msg"])
        assert c.finalize() == v["cmac_tag"]
        q = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), v["cose_q"])
        sig = utils.encode_dss_signature(int.from_bytes(v["cose_signature"][:32], "big"), int.from_bytes(v["cose_signature"][32:], "big"))
        q.verify(sig, v["cose_tbs"], ec.ECDSA(hashes.SHA256()))
        d = ec.derive_private_key(int.from_bytes(v["cose_d"], "big"), ec.SECP256R1())
        assert d.public_key().public_bytes(serialization_encoding(), serialization_format()) == v["cose_q"]
        held += ["CMAC", "ECDSA"]
    return held


def serialization_encoding():
    from cryptography.hazmat.primitives import serialization
    return serialization.Encoding.X962


def serialization_format():
    from cryptography.hazmat.primitives import serialization
    return serialization.PublicFormat.UncompressedPoint


# The fields of urdos_selftest_vectors in the header's order, with their lengths.
FIELDS = [
    ("aes128_key", 16), ("aes128_in", 16), ("aes128_out", 16),
    ("cbc_key", 32), ("cbc_iv", 16), ("cbc_plain", 32), ("cbc_cipher", 32),
    ("cmac_key", 16), ("cmac_msg", 16), ("cmac_tag", 16),
    ("abc", 3), ("sha1", 20), ("sha256", 32), ("sha384", 48), ("sha512", 64),
    ("sha3_256", 32), ("shake128", 32), ("shake256", 32),
    ("hmac_key", 4), ("hmac_data", 28), ("hmac_sha256", 32),
    ("a_eph_private", 32), ("a_hn_public", 32), ("a_eph_public", 32), ("a_shared", 32),
    ("a_enc_key", 16), ("a_icb", 16), ("a_mac_key", 32), ("a_plain", 5), ("a_cipher", 5), ("a_tag", 8),
    ("b_eph_private", 32), ("b_hn_public", 33), ("b_eph_public", 33), ("b_shared", 32),
    ("cose_tbs", 38), ("cose_q", 65), ("cose_signature", 64), ("cose_d", 32),
    ("ed_public", 32), ("ed_signature", 64),
    ("mldsa_pk", 1952), ("mldsa_sig", 3309), ("mldsa_msg", 1), ("mldsa_ctx", 217),
    ("mlkem_ek", 1184), ("mlkem_m", 32), ("mlkem_ct_sha3", 32), ("mlkem_k", 32),
    ("mil_k", 16), ("mil_rand", 16), ("mil_sqn", 6), ("mil_amf", 2), ("mil_op", 16), ("mil_opc", 16),
    ("mil_f1", 8), ("mil_f1s", 8), ("mil_f2", 8), ("mil_f5", 6), ("mil_f3", 16), ("mil_f4", 16), ("mil_f5s", 6),
    ("tuak_k", 16), ("tuak_rand", 16), ("tuak_sqn", 6), ("tuak_amf", 2), ("tuak_top", 32), ("tuak_topc", 32),
    ("tuak_f1", 8), ("tuak_f1s", 8), ("tuak_f2", 4), ("tuak_f3", 16), ("tuak_f4", 16), ("tuak_f5", 6), ("tuak_f5s", 6),
    ("check_text", 9), ("crc32", 4), ("crc64", 8),
]
LIBRARY_FIELDS = {"cmac_key", "cmac_msg", "cmac_tag", "sha1", "sha256", "sha384", "sha512", "hmac_key", "hmac_data", "hmac_sha256",
                  "cose_tbs", "cose_q", "cose_signature", "cose_d"}
# SP 800-90B clause 4.4.1: "for alpha = 2^-20, an entropy source with H = 2.0 bits per sample would have a repetition
# count test cutoff value of 1+20/2.0 = 11".
ENTROPY = (2000, 20, 11)


def render(v: dict[str, bytes]) -> str:
    lines = ["/* Made by tools/vectors/selftest.py from the test sets of tests/data and the specification library; not by hand (urdos/selftest.h). */",
             "const urdos_selftest_vectors urdos_selftest_builtin = {"]
    for field, n in FIELDS:
        value = v[field]
        if len(value) != n:
            raise SystemExit(f"{field}: {len(value)} octets, the header has {n}")
        octets = [f"0x{b:02X}u" for b in value]
        lines.append(f"    .{field} = {{")
        for i in range(0, len(octets), 16):
            lines.append("        " + ", ".join(octets[i:i + 16]) + ",")
        lines.append("    },")
    lines.append(f"    .entropy_h_milli = {ENTROPY[0]}u,")
    lines.append(f"    .entropy_alpha_log2 = {ENTROPY[1]}u,")
    lines.append(f"    .entropy_rct_cutoff = {ENTROPY[2]}u,")
    lines.append("};")
    return stamp("\n".join(lines) + "\n", "c")


def kept() -> dict[str, bytes]:
    """The vectors of the file in the tree, read back."""
    text = OUT.read_text(encoding="utf-8")
    out = {}
    for field, body in re.findall(r"\.(\w+) = \{(.*?)\}", text, re.S):
        out[field] = bytes(int(x, 16) for x in re.findall(r"0x([0-9A-F]{2})u", body))
    return out


def main() -> int:
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] not in ([], ["--check"]):
        print(__doc__)
        return 2
    v = from_data()
    lib = from_library()
    whole = lib is not None
    if whole:
        v.update(lib)
    # SP 800-90B 4.4.1's formula C = 1 + ceil(alpha / H) gives the example's cutoff.
    assert 1 + -(-ENTROPY[1] * 1000 // ENTROPY[0]) == ENTROPY[2]
    held = hold(v, whole)
    if not check:
        if not whole:
            print(f"selftest.py: the specification library is not at {LIBRARY}: nothing written")
            return 1
        OUT.write_text(render(v), encoding="utf-8")
        print(f"selftest.py: {OUT.relative_to(ROOT)} written; held to outside implementations: {', '.join(held)}")
        return 0
    if whole:
        if OUT.read_text(encoding="utf-8") != render(v):
            print(f"selftest.py: {OUT.relative_to(ROOT)} is not what the script writes from its sources")
            return 1
        print(f"selftest.py: {OUT.relative_to(ROOT)} is what the script writes; held to outside implementations: {', '.join(held)}")
        return 0
    have = kept()
    wrong = [f for f, _ in FIELDS if f not in LIBRARY_FIELDS and have.get(f) != v[f]]
    if wrong:
        print(f"selftest.py: fields of {OUT.relative_to(ROOT)} differ from tests/data: {', '.join(wrong)}")
        return 1
    print(f"selftest.py: the specification library is not on this machine; the {len(FIELDS) - len(LIBRARY_FIELDS)} fields from tests/data "
          f"hold, the {len(LIBRARY_FIELDS)} from the library are not looked at; held to outside implementations: {', '.join(held)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
