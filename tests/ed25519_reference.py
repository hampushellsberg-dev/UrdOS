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

"""UrdOS: a second implementation of Ed25519 verification (RFC 8032 clause 5.1) for core/src/crypto_ed25519.c.

It shares no code with the card's: it is RFC 8032's own Python illustration (clause 6, pages 21 to 23 of the library),
transcribed, with one change the card makes too: verify checks the cofactored group equation of clause 5.1.7 step 3,
[8][S]B = [8]R + [8][k]A', where the illustration checks the cofactorless one. It is held to an outside implementation,
the `cryptography` package (OpenSSL's Ed25519): the same public keys, the same signatures (Ed25519 is deterministic),
and the same verdicts on every signature both treat alike.

What it reads and writes:
  tests/data/ed25519_rfc8032.inc  the five vectors of RFC 8032 clause 7.1, read from the library's pages 24 to 27
  tests/data/ed25519_rfc8410.inc  RFC 8410 clause 10.1's public key and clause 10.2's certificate, from pages 11 to 13
  tests/data/ed25519_custom.inc   signatures made here and their mutations (clause 5.1.3's three decoding failures,
                                  S >= L, flipped bits, small-order keys), each with the reference's verdict, and
                                  certificates of an Ed25519 CA made with `cryptography`

Usage: ed25519_reference.py <library> <tests/data>          exit status 1 when a file is not what this script writes
       ed25519_reference.py --write <library> <tests/data>  writes them
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import pathlib
import re
import sys
import spec_library  # noqa: E402  (tests/spec_library.py: the library and the packages, from the option or the environment)

sys.path.append(str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

# ---- RFC 8032 clause 6, transcribed ----


def sha512(s: bytes) -> bytes:
    return hashlib.sha512(s).digest()


p = 2**255 - 19


def modp_inv(x: int) -> int:
    return pow(x, p - 2, p)


d = -121665 * modp_inv(121666) % p
q = 2**252 + 27742317777372353535851937790883648493


def sha512_modq(s: bytes) -> int:
    return int.from_bytes(sha512(s), "little") % q


def point_add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % p, (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C, D = 2 * P[3] * Q[3] * d % p, 2 * P[2] * Q[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F, G * H, F * G, E * H)


def point_mul(s: int, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = point_add(Q, P)
        P = point_add(P, P)
        s >>= 1
    return Q


def point_equal(P, Q) -> bool:
    if (P[0] * Q[2] - Q[0] * P[2]) % p != 0:
        return False
    return (P[1] * Q[2] - Q[1] * P[2]) % p == 0


modp_sqrt_m1 = pow(2, (p - 1) // 4, p)


def recover_x(y: int, sign: int):
    if y >= p:
        return None
    # The illustration leaves x2 unreduced, so that y = p - 1 (x2 = 0 modulo p) with the sign bit set passes its
    # "x2 == 0" test as nonzero and decodes to x = 0, which clause 5.1.3 step 4 refuses: reduced here, as the clause has it.
    x2 = (y * y - 1) * modp_inv(d * y * y + 1) % p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * modp_sqrt_m1 % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


g_y = 4 * modp_inv(5) % p
g_x = recover_x(g_y, 0)
G = (g_x, g_y, 1, g_x * g_y % p)


def point_compress(P) -> bytes:
    zinv = modp_inv(P[2])
    x = P[0] * zinv % p
    y = P[1] * zinv % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def point_decompress(s: bytes):
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % p)


def secret_expand(secret: bytes):
    h = sha512(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return (a, h[32:])


def secret_to_public(secret: bytes) -> bytes:
    a, _ = secret_expand(secret)
    return point_compress(point_mul(a, G))


def sign(secret: bytes, msg: bytes) -> bytes:
    a, prefix = secret_expand(secret)
    A = point_compress(point_mul(a, G))
    r = sha512_modq(prefix + msg)
    Rs = point_compress(point_mul(r, G))
    h = sha512_modq(Rs + A + msg)
    s = (r + h * a) % q
    return Rs + int.to_bytes(s, 32, "little")


def verify(public: bytes, msg: bytes, signature: bytes) -> bool:
    """Clause 5.1.7 with the cofactored equation of step 3 (the card's choice; the illustration checks [S]B = R + [k]A')."""
    A = point_decompress(public)
    if not A:
        return False
    Rs = signature[:32]
    R = point_decompress(Rs)
    if not R:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= q:
        return False
    h = int.from_bytes(sha512(Rs + public + msg), "little")
    left = point_mul(8, point_mul(s, G))
    right = point_mul(8, point_add(R, point_mul(h, A)))
    return point_equal(left, right)


# ---- the library's text ----

def page_text(library: pathlib.Path, doc: str, first: int, last: int) -> list[str]:
    """The lines of the pages, without the page frames (the code fence, the running header and footer)."""
    lines = []
    for n in range(first, last + 1):
        for line in (library / doc / "pages" / f"page-{n:03d}.md").read_text().splitlines():
            if line.startswith("# Page") or line.startswith("```") or line.startswith("RFC 8") or line.startswith("Josefsson &"):
                continue
            lines.append(line)
    return lines


def rfc8032_vectors(library: pathlib.Path) -> list[tuple[str, bytes, bytes, bytes, bytes]]:
    lines = page_text(library, "rfc8032", 24, 27)
    start = next(i for i, line in enumerate(lines) if line.strip().startswith("7.1."))
    end = next(i for i, line in enumerate(lines) if line.strip().startswith("7.2."))
    vectors = []
    name = None
    field = None
    fields: dict[str, str] = {}
    lengths: dict[str, int] = {}
    for line in lines[start:end] + ["-----END"]:
        text = line.strip()
        if text.startswith("-----"):
            if name is not None:
                vectors.append((name, bytes.fromhex(fields["SECRET KEY"]), bytes.fromhex(fields["PUBLIC KEY"]),
                                bytes.fromhex(fields["MESSAGE"]), bytes.fromhex(fields["SIGNATURE"])))
                assert len(vectors[-1][3]) == lengths["MESSAGE"], name
            name = text[5:].strip() or None
            field, fields = None, {}
            continue
        label = re.fullmatch(r"(ALGORITHM|SECRET KEY|PUBLIC KEY|MESSAGE|SIGNATURE)( \(length (\d+) bytes?\))?:", text)
        if label:
            field = label.group(1)
            fields[field] = ""
            if label.group(3) is not None:
                lengths[field] = int(label.group(3))
            continue
        if field is not None and field != "ALGORITHM" and re.fullmatch(r"[0-9a-f]+", text):
            fields[field] += text
    for v in vectors:
        assert (len(v[1]), len(v[2]), len(v[4])) == (32, 32, 64), v[0]
    assert [len(v[3]) for v in vectors] == [0, 1, 2, 1023, 64], [len(v[3]) for v in vectors]
    return vectors


def pem_after(lines: list[str], marker: str) -> bytes:
    at = next(i for i, line in enumerate(lines) if line.strip() == f"-----BEGIN {marker}-----")
    body = []
    for line in lines[at + 1:]:
        if line.strip() == f"-----END {marker}-----":
            break
        body.append(line.strip())
    return base64.b64decode("".join(body))


def rfc8410_examples(library: pathlib.Path) -> tuple[bytes, bytes]:
    lines = page_text(library, "rfc8410", 11, 13)
    spki = pem_after(lines, "PUBLIC KEY")
    certificate = pem_after(lines, "CERTIFICATE")
    assert len(spki) == 44 and spki[:12] == bytes.fromhex("302a300506032b6570032100"), spki.hex()
    assert len(certificate) == 304, len(certificate)
    return spki, certificate


# ---- the custom cases ----

def secret_of(n: int) -> bytes:
    return hashlib.sha256(b"urdos k39 ed25519 " + str(n).encode()).digest()


def enc_point(x: int, y: int) -> bytes:
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def custom_cases():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from cryptography.exceptions import InvalidSignature

    def outside_verify(public: bytes, msg: bytes, signature: bytes) -> bool:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(signature, msg)
            return True
        except (InvalidSignature, ValueError):
            return False

    cases = []
    for n in range(8):
        secret = secret_of(n)
        msg = hashlib.sha512(str(n).encode()).digest() * (n % 4) + bytes(range(n * 7 % 50))
        public = secret_to_public(secret)
        signature = sign(secret, msg)
        outside = Ed25519PrivateKey.from_private_bytes(secret)
        assert outside.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == public
        assert outside.sign(msg) == signature
        assert verify(public, msg, signature) and outside_verify(public, msg, signature)
        cases.append((f"made {n}, message of {len(msg)}", public, msg, signature, True))
        # A flipped bit in R, A, S and M: refused by both.
        for what, at in (("R", 3), ("A", 64 + 17), ("S", 32 + 5), ("M", 128)):
            pub, sig, m = bytearray(public), bytearray(signature), bytearray(msg)
            if what == "R":
                sig[at] ^= 0x10
            elif what == "A":
                pub[at - 64] ^= 0x01
            elif what == "S":
                sig[at] ^= 0x01
            elif m:
                m[len(m) // 2] ^= 0x80
            else:
                continue
            mine = verify(bytes(pub), bytes(m), bytes(sig))
            assert mine == outside_verify(bytes(pub), bytes(m), bytes(sig)) == False, (n, what)
            cases.append((f"made {n}, a bit of {what} flipped", bytes(pub), bytes(m), bytes(sig), mine))
    secret = secret_of(100)
    msg = b"urdos k39"
    public = secret_to_public(secret)
    signature = sign(secret, msg)
    R, S = signature[:32], int.from_bytes(signature[32:], "little")
    # Clause 5.1.7 step 1: S in 0 <= S < L.
    for label, s in (("S = L", q), ("S = L + 1", q + 1), ("S + L", S + q), ("S = 2^256 - 1", 2**256 - 1)):
        cases.append((label, public, msg, R + int.to_bytes(s, 32, "little"), verify(public, msg, R + int.to_bytes(s, 32, "little"))))
    # Clause 5.1.3 step 1: y >= p; step 3: no square root; step 4: x = 0 with x_0 = 1.
    nonsquare = next(y for y in range(2, 100) if recover_x(y, 0) is None)
    bad_points = (("y = p", int.to_bytes(p, 32, "little")), ("y = p + 1", int.to_bytes(p + 1, 32, "little")),
                  ("y = 2^255 - 1", int.to_bytes(2**255 - 1, 32, "little")), (f"y = {nonsquare}, no square root", int.to_bytes(nonsquare, 32, "little")),
                  ("y = 1, x = 0 with the sign bit", int.to_bytes(1 | (1 << 255), 32, "little")),
                  ("y = p - 1, x = 0 with the sign bit", int.to_bytes((p - 1) | (1 << 255), 32, "little")))
    for label, enc in bad_points:
        assert point_decompress(enc) is None, label
        cases.append((f"R: {label}", public, msg, enc + signature[32:], verify(public, msg, enc + signature[32:])))
        cases.append((f"A: {label}", enc, msg, signature, verify(enc, msg, signature)))
    # Points of small order. The neutral point as A with R the neutral point and S = 0 holds the cofactored equation for
    # any message (RFC 8032 has no rule against such a key); A plus the point of order 2, (0, -1), keeps every signature
    # of A under the cofactored equation and loses it under the cofactorless one when k is odd.
    neutral = enc_point(0, 1)
    cases.append(("A and R the neutral point, S = 0", neutral, msg, neutral + bytes(32), verify(neutral, msg, neutral + bytes(32))))
    # The same degenerate signature with each refusal of step 1 standing alone between it and acceptance: a check left
    # out turns the verdict.
    order2_signed = int.to_bytes((p - 1) | (1 << 255), 32, "little")
    for label, key, sig in (("S = L, A and R neutral", neutral, neutral + int.to_bytes(q, 32, "little")),
                            ("A: y = p + 1 (the neutral point unreduced), R neutral, S = 0", int.to_bytes(p + 1, 32, "little"), neutral + bytes(32)),
                            ("R: y = p + 1, A neutral, S = 0", neutral, int.to_bytes(p + 1, 32, "little") + bytes(32)),
                            ("A: x = 0 with the sign bit (y = 1), R neutral, S = 0", int.to_bytes(1 | (1 << 255), 32, "little"), neutral + bytes(32)),
                            ("A: x = 0 with the sign bit (y = p - 1), R neutral, S = 0", order2_signed, neutral + bytes(32)),
                            ("R: x = 0 with the sign bit (y = 1), A neutral, S = 0", neutral, int.to_bytes(1 | (1 << 255), 32, "little") + bytes(32))):
        assert not verify(key, msg, sig), label
        cases.append((label, key, msg, sig, False))
    Apt = point_decompress(public)
    x, y = Apt[0], Apt[1]
    twisted = enc_point((p - x) % p, (p - y) % p)
    a, _ = secret_expand(secret)
    r = sha512_modq(b"urdos k39 nonce")
    Rt = point_compress(point_mul(r, G))
    for n in range(64):
        m = msg + bytes([n])
        h = sha512_modq(Rt + twisted + m)
        sig = Rt + int.to_bytes((r + h * a) % q, 32, "little")
        cofactorless = point_equal(point_mul(int.from_bytes(sig[32:], "little"), G), point_add(point_decompress(Rt), point_mul(h, point_decompress(twisted))))
        if verify(twisted, m, sig) and not cofactorless:
            cases.append(("A plus the point of order 2: the cofactored equation holds, the cofactorless one not", twisted, m, sig, True))
            break
    else:
        raise AssertionError("no message told the two equations apart")
    return cases


def certificates():
    """An Ed25519 CA, self-signed, and three leaves under it, made by the outside implementation (deterministic)."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import NameOID

    ca_key = Ed25519PrivateKey.from_private_bytes(secret_of(200))
    leaf_key = Ed25519PrivateKey.from_private_bytes(secret_of(201))
    when = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    later = datetime.datetime(2036, 1, 1, tzinfo=datetime.timezone.utc)

    def name(cn: str):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def usage(**bits):
        flags = dict(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
                     key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False)
        flags.update(bits)
        return x509.KeyUsage(**flags)

    def build(subject, key, ca: bool, ku, serial: int):
        b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name("UrdOS test CA example.test"))
             .public_key(key.public_key()).serial_number(serial).not_valid_before(when).not_valid_after(later)
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        if ku is not None:
            b = b.add_extension(ku, critical=True)
        return b.sign(ca_key, None).public_bytes(serialization.Encoding.DER)

    ca_public = ca_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    out = [
        ("ca", build("UrdOS test CA example.test", ca_key, True, usage(key_cert_sign=True, crl_sign=True), 1), ca_public, "OK", True),
        ("leaf, digitalSignature", build("leaf.example.test", leaf_key, False, usage(digital_signature=True), 2), ca_public, "OK", True),
        ("leaf, no keyUsage", build("leaf.example.test", leaf_key, False, None, 3), ca_public, "OK", True),
        ("leaf, keyEncipherment alone", build("leaf.example.test", leaf_key, False, usage(key_encipherment=True), 4), ca_public, "KEY_USAGE", True),
        ("ca, keyCertSign alone", build("UrdOS test CA example.test", ca_key, True, usage(key_cert_sign=True), 5), ca_public, "OK", True),
    ]
    for label, der, key, _, _ in out:
        assert verify(key, x509.load_der_x509_certificate(der).tbs_certificate_bytes, x509.load_der_x509_certificate(der).signature), label
    return out


def c_bytes(b: bytes) -> str:
    return '"' + b.hex() + '"'


def render(library: pathlib.Path) -> dict[str, str]:
    vectors = rfc8032_vectors(library)
    for name, secret, public, msg, signature in vectors:
        assert secret_to_public(secret) == public and sign(secret, msg) == signature and verify(public, msg, signature), name
    rfc8032 = "/* IETF RFC 8032 (January 2017) clause 7.1, the five Ed25519 vectors: name, secret, public, message, signature. Read from the document by script (tests/ed25519_reference.py). */\n"
    for name, secret, public, msg, signature in vectors:
        rfc8032 += f'    {{ "{name}", {c_bytes(secret)}, {c_bytes(public)},\n      {c_bytes(msg)},\n      {c_bytes(signature)} }},\n'
    spki, certificate = rfc8410_examples(library)
    rfc8410 = ("/* IETF RFC 8410 (August 2018) clause 10.1's public key (SubjectPublicKeyInfo) and clause 10.2's certificate, DER. "
               "Read from the document by script (tests/ed25519_reference.py). */\n")
    rfc8410 += f"static const char rfc8410_spki[] = {c_bytes(spki)};\nstatic const char rfc8410_certificate[] =\n"
    hexed = certificate.hex()
    rfc8410 += "".join(f'    "{hexed[i:i + 96]}"\n' for i in range(0, len(hexed), 96)) + "    ;\n"
    custom = C_HEADER + "/* UrdOS: Ed25519 cases made by tests/ed25519_reference.py: label, public, message, signature, the reference's verdict. */\n"
    for label, public, msg, signature, verdict in custom_cases():
        custom += f'    {{ "{label}", {c_bytes(public)}, {c_bytes(msg)},\n      {c_bytes(signature)}, {"true" if verdict else "false"} }},\n'
    certs = C_HEADER + "/* UrdOS: Ed25519 certificates made with the cryptography package: label, DER, the issuer's key, the reading, signed by it. */\n"
    for label, der, key, result, signed in certificates():
        certs += f'    {{ "{label}", {c_bytes(der)}, {c_bytes(key)}, URDOS_ED25519_CERT_{result}, {"true" if signed else "false"} }},\n'
    return {"ed25519_rfc8032.inc": rfc8032, "ed25519_rfc8410.inc": rfc8410, "ed25519_custom.inc": custom, "ed25519_certificates.inc": certs}


def main(argv: list[str]) -> int:
    write = len(argv) > 1 and argv[1] == "--write"
    args = argv[2:] if write else argv[1:]
    if len(args) != 2:
        print(__doc__)
        return 2
    library, data = spec_library.library(args[0]), pathlib.Path(args[1])
    if library is None:
        print(spec_library.NOT_SET)
        return 77
    if not (library / "rfc8032").is_dir():
        print(f"SKIP: no library at {library}")
        return 77
    try:
        import cryptography  # noqa: F401  (the outside implementation)
    except ImportError:
        print("SKIP: no cryptography package")
        return 77
    files = render(library)
    status = 0
    for name, text in files.items():
        if write:
            (data / name).write_text(text)
            print(f"wrote {data / name}")
        elif (data / name).read_text() != text:
            print(f"FAIL: {data / name} is not what this script writes")
            status = 1
    if status == 0 and not write:
        print("ok: the reference agrees with RFC 8032's vectors and with the cryptography package; the files are its own")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
