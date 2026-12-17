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

"""Certificates for the review's tests of core/src/tls_policy.c, made with `cryptography`.

Writes a header of byte arrays PRB_* (tests/vectors/tls_policy_review.inc for tests/test_tls_policy_review.c; the
review's own probe program read the same header as probe_fixtures.inc) and, for each chain, what `openssl verify`
says of it (a comment and a constant), so that the policy is compared with a verifier nobody here wrote. The keys are
made in each run and never written; the dates are constants.

    python -I tools/vectors/tls_policy_review.py tests/vectors/tls_policy_review.inc <tmp folder>

(Taken, where it was probe/gen.py and files/tools/tls_policy_review_fixtures.py,
with this docstring changed for the paths of the tree.)
"""
from __future__ import annotations

import datetime
import subprocess
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 7, 1, 12, 0, 0, tzinfo=UTC)
NOT_BEFORE = datetime.datetime(2026, 1, 1, tzinfo=UTC)
NOT_AFTER = datetime.datetime(2036, 1, 1, tzinfo=UTC)
HOST = "eim.example.test"


def tlv(tag: int, value: bytes) -> bytes:
    if len(value) < 0x80:
        return bytes([tag, len(value)]) + value
    size = (len(value).bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + len(value).to_bytes(size, "big") + value


def parts(value: bytes) -> list[tuple[int, bytes]]:
    out = []
    at = 0
    while at < len(value):
        tag = value[at]
        first = value[at + 1]
        at += 2
        if first < 0x80:
            size = first
        else:
            size = int.from_bytes(value[at:at + (first & 0x7F)], "big")
            at += first & 0x7F
        out.append((tag, value[at:at + size]))
        at += size
    assert at == len(value)
    return out


def resign(tbs: bytes, signer) -> bytes:
    fields = parts(parts(tbs)[0][1])
    algorithm = next(value for tag, value in fields[1:4] if tag == 0x30)
    signature = signer.sign(tbs, ec.ECDSA(hashes.SHA256()))
    return tlv(0x30, tbs + tlv(0x30, algorithm) + tlv(0x03, b"\x00" + signature))


def tbs_of(der: bytes) -> bytes:
    (_, certificate), = parts(der)
    tag, value = parts(certificate)[0]
    return tlv(tag, value)


def name(cn: str, string_type=None) -> x509.Name:
    if string_type is None:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn, string_type)])


def ca_cert(subject: x509.Name, key, issuer: x509.Name, issuer_key, *, usage_cert_sign=True, extra=(), path_length=None):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
         .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=not usage_cert_sign, content_commitment=False, key_encipherment=False,
                                      data_encipherment=False, key_agreement=False, key_cert_sign=usage_cert_sign,
                                      crl_sign=usage_cert_sign, encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
    for extension, critical in extra:
        b = b.add_extension(extension, critical)
    return b.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def leaf_cert(issuer: x509.Name, issuer_key, *, cn=HOST, san=(HOST,), key=None, extra=()):
    key = key or ec.generate_private_key(ec.SECP256R1())
    b = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(issuer).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
         .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                      data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                                      encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in san]), critical=False)
    for extension, critical in extra:
        b = b.add_extension(extension, critical)
    return b.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER), key


def spki(public_key, compressed=False) -> bytes:
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if not compressed:
        return der
    (_, body), = parts(der)
    algorithm, key = parts(body)
    point = key[1][1:]
    assert point[0] == 0x04 and len(point) == 65
    return tlv(0x30, tlv(0x30, algorithm[1]) + tlv(0x03, b"\x00" + bytes([0x02 | (point[64] & 1)]) + point[1:33]))


def openssl_verify(tmp: Path, chain: list[bytes], anchor: bytes, host: str | None = None, more: tuple[str, ...] = ()) -> tuple[bool, str]:
    tmp.mkdir(parents=True, exist_ok=True)

    def pem(path: Path, ders: list[bytes]) -> None:
        path.write_bytes(b"".join(x509.load_der_x509_certificate(d).public_bytes(serialization.Encoding.PEM) for d in ders))

    pem(tmp / "anchor.pem", [anchor])
    pem(tmp / "leaf.pem", [chain[0]])
    command = ["openssl", "verify", "-partial_chain", "-attime", str(int(NOW.timestamp())), "-no-CApath", "-no-CAstore",
               "-CAfile", str(tmp / "anchor.pem")]
    if len(chain) > 1:
        pem(tmp / "untrusted.pem", chain[1:])
        command += ["-untrusted", str(tmp / "untrusted.pem")]
    if host:
        command += ["-verify_hostname", host]
    command += list(more)
    command.append(str(tmp / "leaf.pem"))
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    # The scratch folder's path left out, so that the verdict names the file alone.
    said = (done.stdout + done.stderr).replace(str(tmp) + "/", "").strip().splitlines()
    return done.returncode == 0, "; ".join(line.strip() for line in said if "error" in line or line.endswith("OK"))[:160]


def main() -> int:
    out_path, tmp = Path(sys.argv[1]), Path(sys.argv[2])
    c: dict[str, bytes] = {}
    said: dict[str, tuple[bool, str]] = {}

    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = name("Probe Root CA")
    c["root"] = ca_cert(root_name, root_key, root_name, root_key)
    c["leaf"], leaf_key = leaf_cert(root_name, root_key)
    said["leaf"] = openssl_verify(tmp, [c["leaf"]], c["root"], HOST)

    # P3: a SAN whose one entry is [2] in the constructed form ('A2') naming another host, the CN naming this host.
    plain, _ = leaf_cert(root_name, root_key, cn=HOST, san=("other.example.test",))
    tbs = tbs_of(plain)
    marker = bytes([0x82, len(b"other.example.test")]) + b"other.example.test"
    assert tbs.count(marker) == 1
    c["leaf_san_constructed"] = resign(tbs.replace(marker, bytes([0xA2]) + marker[1:]), root_key)
    c["leaf_san_other"] = plain
    said["leaf_san_constructed"] = openssl_verify(tmp, [c["leaf_san_constructed"]], c["root"], HOST)
    said["leaf_san_other"] = openssl_verify(tmp, [plain], c["root"], HOST)

    # P10: an intermediate CA with name constraints that do not permit the leaf's name, critical FALSE.
    inter_key = ec.generate_private_key(ec.SECP256R1())
    inter_name = name("Probe Constrained CA")
    constraints = x509.NameConstraints(permitted_subtrees=[x509.DNSName("allowed.example.test")], excluded_subtrees=None)
    c["inter_nc_plain"] = ca_cert(inter_name, inter_key, root_name, root_key, extra=[(constraints, False)])
    c["leaf_under_nc"], _ = leaf_cert(inter_name, inter_key)
    said["nc_plain"] = openssl_verify(tmp, [c["leaf_under_nc"], c["inter_nc_plain"]], c["root"], HOST)
    excluded = x509.NameConstraints(permitted_subtrees=None, excluded_subtrees=[x509.DNSName("example.test")])
    c["inter_nc_excluded"] = ca_cert(inter_name, inter_key, root_name, root_key, extra=[(excluded, False)])
    said["nc_excluded"] = openssl_verify(tmp, [c["leaf_under_nc"], c["inter_nc_excluded"]], c["root"], HOST)

    # P1: an entry with cA TRUE whose key usage has no keyCertSign.
    odd_key = ec.generate_private_key(ec.SECP256R1())
    odd_name = name("Probe CA Without CertSign")
    c["root_no_certsign"] = ca_cert(odd_name, odd_key, odd_name, odd_key, usage_cert_sign=False)
    c["leaf_under_no_certsign"], _ = leaf_cert(odd_name, odd_key)
    said["no_certsign"] = openssl_verify(tmp, [c["leaf_under_no_certsign"]], c["root_no_certsign"], HOST)

    # P5: one key, as an uncompressed and as a compressed point: the certificate with the first, the pin with either.
    c["leaf_spki"] = spki(leaf_key.public_key())
    c["leaf_spki_compressed"] = spki(leaf_key.public_key(), compressed=True)

    # P4: wildcards the test rows do not have.
    for key, san in (("wild_tld", "*.test"), ("wild_alabel", "xn--*.example.test"), ("wild_bare", "*")):
        try:
            c[key], _ = leaf_cert(root_name, root_key, cn="Probe", san=(san,))
        except ValueError:
            # `cryptography` refuses some names: write the name over one of the same length.
            stand_in = "z" * len(san)
            made, _ = leaf_cert(root_name, root_key, cn="Probe", san=(stand_in,))
            tbs = tbs_of(made)
            assert tbs.count(stand_in.encode()) == 1
            c[key] = resign(tbs.replace(stand_in.encode(), san.encode()), root_key)
    said["wild_tld"] = openssl_verify(tmp, [c["wild_tld"]], c["root"], "eim.test")
    said["wild_alabel"] = openssl_verify(tmp, [c["wild_alabel"]], c["root"], "xn--bcher-kva.example.test")
    said["wild_bare"] = openssl_verify(tmp, [c["wild_bare"]], c["root"], "localhost")

    # P-policies: a critical certificate policies extension whose policy carries a qualifier of a kind nobody defines
    # (RFC 5280 clause 4.2.1.4: "MUST be able to interpret this extension (including the optional qualifier), or MUST
    # reject the certificate").
    qualifier = tlv(0x30, tlv(0x06, bytes.fromhex("883701")) + tlv(0x0C, b"probe"))           # { 2 999 1 }, a UTF8String
    policy = tlv(0x30, tlv(0x06, bytes.fromhex("883702")) + tlv(0x30, qualifier))             # { 2 999 2 }
    policies = x509.UnrecognizedExtension(ObjectIdentifier("2.5.29.32"), tlv(0x30, policy))
    c["leaf_policy_qualifier"], _ = leaf_cert(root_name, root_key, extra=[(policies, True)])
    said["leaf_policy_qualifier"] = openssl_verify(tmp, [c["leaf_policy_qualifier"]], c["root"], HOST)

    # P-names: the issuer's name written as a PrintableString in the leaf, as a UTF8String in the CA's subject
    # (RFC 5280 clause 7.1 compares them as equal).
    printable = name("Probe Root CA", x509.name._ASN1Type.PrintableString)
    c["leaf_issuer_printable"], _ = leaf_cert(printable, root_key)
    said["leaf_issuer_printable"] = openssl_verify(tmp, [c["leaf_issuer_printable"]], c["root"], HOST)

    # P-policy-constraints: an intermediate with requireExplicitPolicy 0, critical FALSE, and no policies anywhere
    # (RFC 5280 clause 6.1.3 (f): explicit_policy 0 and no valid policy fails the path).
    pc_key = ec.generate_private_key(ec.SECP256R1())
    pc_name = name("Probe Policy CA")
    c["inter_pc_plain"] = ca_cert(pc_name, pc_key, root_name, root_key,
                                  extra=[(x509.PolicyConstraints(require_explicit_policy=0, inhibit_policy_mapping=None), False)])
    c["leaf_under_pc"], _ = leaf_cert(pc_name, pc_key)
    said["pc_plain"] = openssl_verify(tmp, [c["leaf_under_pc"], c["inter_pc_plain"]], c["root"], HOST)
    # OpenSSL processes certificate policies only when asked to.
    said["pc_plain_policy_check"] = openssl_verify(tmp, [c["leaf_under_pc"], c["inter_pc_plain"]], c["root"], HOST, ("-policy_check",))

    # P-anchor: an intermediate CA on P-256 as the entry, itself signed by a P-384 root with ecdsa-with-SHA384. Nobody
    # verifies the entry's own signature (RFC 5280 clause 6.1: the anchor is an input), so the path below it is P-256
    # and SHA-256 throughout.
    big_key = ec.generate_private_key(ec.SECP384R1())
    big_name = name("Probe P-384 Root CA")
    sub_key = ec.generate_private_key(ec.SECP256R1())
    sub_name = name("Probe Issuing CA")
    c["inter_under_p384"] = (x509.CertificateBuilder().subject_name(sub_name).issuer_name(big_name).public_key(sub_key.public_key())
                             .serial_number(x509.random_serial_number()).not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
                             .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                             .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                                          data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                                          encipher_only=False, decipher_only=False), critical=True)
                             .add_extension(x509.SubjectKeyIdentifier.from_public_key(sub_key.public_key()), critical=False)
                             .sign(big_key, hashes.SHA384()).public_bytes(serialization.Encoding.DER))
    c["leaf_under_issuing"], _ = leaf_cert(sub_name, sub_key)
    said["anchor_under_p384"] = openssl_verify(tmp, [c["leaf_under_issuing"]], c["inter_under_p384"], HOST)

    # Rows for three faults the author's suite does not notice (review section 3: R53, R34, R22).
    c["wild_tail"], _ = leaf_cert(root_name, root_key, cn="Probe", san=("*o.example.test",))
    said["wild_tail"] = openssl_verify(tmp, [c["wild_tail"]], c["root"], "fox.example.test")
    ku_key = ec.generate_private_key(ec.SECP256R1())
    c["leaf_ku_nonrepudiation"] = (
        x509.CertificateBuilder().subject_name(name(HOST)).issuer_name(root_name).public_key(ku_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=True, key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False),
                       critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .sign(root_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
    cn_key = ec.generate_private_key(ec.SECP256R1())
    # The last CN is a BMPString whose sixteen octets are the letters of the host (eight characters of two octets).
    two_cn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Probe"),
                        x509.NameAttribute(NameOID.COMMON_NAME, HOST.encode("ascii").decode("utf-16-be"), x509.name._ASN1Type.BMPString)])
    c["leaf_two_cn_bmp_last"] = (
        x509.CertificateBuilder().subject_name(two_cn).issuer_name(root_name).public_key(cn_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
        .sign(root_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))

    # A self-signed server certificate as `openssl req -x509` makes one by default: cA TRUE, no key usage.
    self_key = ec.generate_private_key(ec.SECP256R1())
    self_name = name(HOST)
    c["self_signed_ca_true"] = (x509.CertificateBuilder().subject_name(self_name).issuer_name(self_name).public_key(self_key.public_key())
                                .serial_number(x509.random_serial_number()).not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
                                .add_extension(x509.SubjectKeyIdentifier.from_public_key(self_key.public_key()), critical=False)
                                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                                .sign(self_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
    # The same key in a second certificate that the first one "issues": what a CA entry lets through and a pin does not.
    c["leaf_under_self_signed"], _ = leaf_cert(self_name, self_key, cn="other.example.test", san=("other.example.test",))

    lines = [C_HEADER + "/* Review H: made by tls_policy_review_fixtures.py; do not edit. OpenSSL's verdict on each chain is beside it. */\n",
             f"#define PRB_NOW INT64_C({int(NOW.timestamp())})\n", f'#define PRB_HOST "{HOST}"\n']
    for key, der in c.items():
        lines.append(f"static const uint8_t PRB_{key.upper()}[{len(der)}] = {{\n")
        for at in range(0, len(der), 24):
            lines.append("    " + " ".join(f"0x{b:02X}," for b in der[at:at + 24]) + "\n")
        lines.append("};\n")
    for key, (valid, text) in said.items():
        lines.append(f"/* OpenSSL on {key}: {text} */\n#define PRB_OPENSSL_{key.upper()} {int(valid)}\n")
    out_path.write_text("".join(lines), encoding="utf-8")
    for key, (valid, text) in said.items():
        print(f"{key}: OpenSSL {'valid' if valid else 'NOT valid'} ({text})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
