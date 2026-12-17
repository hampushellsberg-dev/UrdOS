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

"""The test PKI of the TLS certificate policy (core/src/tls_policy.c), made with `cryptography`.

A small PKI under names of example.test with every leaf and chain the tests of tests/test_tls_policy.c need, written as
a C header of byte arrays (tests/vectors/tls_policy.inc), and two outside opinions on it:

  - OpenSSL on path validation: every case that holds no rule of the policy's own is given to `openssl verify` at the
    time the tests use (`-attime`, never the clock), with `-partial_chain` because the anchor may be an intermediate
    CA and `-purpose sslserver` because the leaf is a TLS server's; once more with `-x509_strict`, kept as a second
    column. What it said is a column of the header, and the C test holds the card's verdict to it. A case with a rule of
    the policy's own is asked as well and what OpenSSL said is kept beside the reason, for the report.
  - OpenSSL on the name: `openssl verify -verify_hostname` for the leaf shapes, the second
    opinion on the rfc2818 column where its rules and RFC 2818 clause 3.1 say the same.

The SGP.26 test certificates of the eIM's TLS server and their CI (Variant O, both curves) are read from the YggdraSIM
workspace and embedded as they are: public material of a public test PKI.

The keys are made in each run and never written anywhere, so two runs give two headers that mean the same; the header
is made once and kept. The dates are constants, so a header made on another day has the same dates.

    tools/vectors/tls_policy.py make tests/vectors/tls_policy.inc [--sgp26 <folder>] [--tmp <folder>]
    tools/vectors/tls_policy.py check tests/vectors/tls_policy.inc [--tmp <folder>]

`make` writes the header and runs OpenSSL on the way; `check` asks OpenSSL again about a header as kept, both columns.
Run with the Python that has `cryptography` (URDOS_PYSIM_PYTHON, run with -I). `--tmp` is where the PEM files for
OpenSSL go (default: build/tmp under the tree, never the system's temporary folder). URDOS_SGP26_CERTS names the
folder of the SGP.26 test certificates when it is not where this machine has it.
"""
from __future__ import annotations

import base64
import datetime
import os
import re
import subprocess
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

ROOT = Path(__file__).resolve().parent.parent.parent
SGP26 = Path(os.environ.get("URDOS_SGP26_CERTS") or "/nonexistent/URDOS_SGP26_CERTS") / "Valid Test Cases/Variant O"

UTC = datetime.timezone.utc
# The time the tests give the policy: inside every period below that is meant to hold, and inside the SGP.26 leaves'.
NOW = datetime.datetime(2026, 7, 1, 12, 0, 0, tzinfo=UTC)
NOT_BEFORE = datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
NOT_AFTER = datetime.datetime(2036, 1, 1, 0, 0, 0, tzinfo=UTC)

HOST = "eim.example.test"
OTHER = "other.example.test"
EIM_ID = "2.999.10"                      # the entry's eimId when it is an OID (the example arc)
PRODUCT = "Example eIM Server"
UNKNOWN_EXTENSION = ObjectIdentifier("2.999.1.77")


def epoch(when: datetime.datetime) -> int:
    return int(when.timestamp())


# ---- DER, as much as patching a certificate takes ----
def tlv(tag: int, value: bytes) -> bytes:
    if len(value) < 0x80:
        return bytes([tag, len(value)]) + value
    size = (len(value).bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + len(value).to_bytes(size, "big") + value


def parts(value: bytes) -> list[tuple[int, bytes]]:
    """The TLVs of a constructed value: tag and content of each."""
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


def join(items: list[tuple[int, bytes]]) -> bytes:
    return b"".join(tlv(tag, value) for tag, value in items)


def resign(tbs_items: list[tuple[int, bytes]], signer, digest=None) -> bytes:
    """A certificate of these TBSCertificate fields, signed again; the outer algorithm is the inner one."""
    tbs = tlv(0x30, join(tbs_items))
    algorithm = next(value for tag, value in tbs_items[1:4] if tag == 0x30)   # after serial, before issuer
    signature = signer.sign(tbs, ec.ECDSA(digest or hashes.SHA256()))
    return tlv(0x30, tbs + tlv(0x30, algorithm) + tlv(0x03, b"\x00" + signature))


def tbs_items(der: bytes) -> list[tuple[int, bytes]]:
    (_, certificate), = parts(der)
    return parts(parts(certificate)[0][1])


def as_version_1(der: bytes, signer) -> bytes:
    """Without the version field and without extensions: an X.509 version 1 certificate."""
    return resign([item for item in tbs_items(der) if item[0] not in (0xA0, 0xA3)], signer)


def with_key_algorithm(der: bytes, signer, oid: bytes) -> bytes:
    """The same key under another algorithm identifier in its SubjectPublicKeyInfo."""
    items = tbs_items(der)
    at = next(i for i, (tag, value) in enumerate(items) if tag == 0x30 and value[:1] == b"\x30" and b"\x03\x42\x00\x04" in value)
    algorithm, key = parts(items[at][1])
    named = parts(algorithm[1])
    items[at] = (0x30, join([(0x30, join([(0x06, oid)] + named[1:])), key]))
    return resign(items, signer)


def with_compressed_key(der: bytes, signer) -> bytes:
    """The same key as a compressed point (SEC 1: '02' or '03' by the parity of y, then x)."""
    items = tbs_items(der)
    at = next(i for i, (tag, value) in enumerate(items) if tag == 0x30 and value[:1] == b"\x30" and b"\x03\x42\x00\x04" in value)
    algorithm, key = parts(items[at][1])
    point = key[1][1:]
    assert point[0] == 0x04 and len(point) == 65
    items[at] = (0x30, join([algorithm, (0x03, b"\x00" + bytes([0x02 | (point[64] & 1)]) + point[1:33])]))
    return resign(items, signer)


def with_version(der: bytes, signer, number: int) -> bytes:
    """Another number in the version field (2 is version 3)."""
    items = tbs_items(der)
    assert items[0][0] == 0xA0
    items[0] = (0xA0, tlv(0x02, bytes([number])))
    return resign(items, signer)


def with_explicit_false(der: bytes, signer, oid: bytes) -> bytes:
    """The extension of this identifier with its critical field written out as FALSE (which DER leaves out)."""
    items = tbs_items(der)
    assert items[-1][0] == 0xA3
    (_, sequence), = parts(items[-1][1])
    extensions = parts(sequence)
    at = next(i for i, (_, value) in enumerate(extensions) if parts(value)[0] == (0x06, oid))
    fields = parts(extensions[at][1])
    assert len(fields) == 2
    extensions[at] = (0x30, join([fields[0], (0x01, b"\x00"), fields[1]]))
    items[-1] = (0xA3, tlv(0x30, join(extensions)))
    return resign(items, signer)


def with_san_entries(der: bytes, signer, entries: list[bytes]) -> bytes:
    """The same certificate with its subjectAltName holding exactly these GeneralName encodings, signed again."""
    items = tbs_items(der)
    at = next(i for i, (tag, _) in enumerate(items) if tag == 0xA3)
    (_, extensions), = parts(items[at][1])
    rebuilt = []
    for _, extension in parts(extensions):
        fields = parts(extension)
        if fields[0] == (0x06, bytes.fromhex("551D11")):
            fields[-1] = (0x04, tlv(0x30, b"".join(entries)))
        rebuilt.append((0x30, join(fields)))
    items[at] = (0xA3, tlv(0x30, join(rebuilt)))
    return resign(items, signer)


def flipped(der: bytes, at: int) -> bytes:
    return der[:at] + bytes([der[at] ^ 0x01]) + der[at + 1:]


# ---- the PKI ----
def name(common: str | None, *more: x509.NameAttribute) -> x509.Name:
    attributes = [x509.NameAttribute(NameOID.COUNTRY_NAME, "XX")]
    attributes += list(more)
    if common is not None:
        attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, common))
    return x509.Name(attributes)


def p256():
    return ec.generate_private_key(ec.SECP256R1())


SERIAL = [0x1000]


def make(subject: x509.Name, key, issuer: x509.Name, signer, *, ca: int | bool | None = None, usage: str | None = "leaf",
         usage_critical: bool = True, purposes: list | None = None, purposes_critical: bool = True, san: list | None = None,
         san_critical: bool = False, extra: list | None = None, not_before=NOT_BEFORE, not_after=NOT_AFTER,
         digest=None, critical_identifier: str | None = None) -> bytes:
    """One certificate. `ca`: None for no basicConstraints, False for cA FALSE, True for a CA, a number for a CA with that path length."""
    public = key if not hasattr(key, "public_key") else key.public_key()
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public)
               .serial_number(SERIAL[0]).not_valid_before(not_before).not_valid_after(not_after))
    SERIAL[0] += 1
    # The key identifiers SGP.32 v1.3 clauses 2.6.4.4 and 2.11.1.1.1 ask for; OpenSSL tells a self-issued certificate
    # from a self-signed one by them.
    builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=critical_identifier == "subject")
    builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),
                                    critical=critical_identifier == "authority")
    if ca is not None:
        is_ca = ca is not False
        length = ca if (is_ca and ca is not True) else None
        builder = builder.add_extension(x509.BasicConstraints(ca=is_ca, path_length=length), critical=True)
    bits = {"leaf": {"digital_signature"}, "ca": {"key_cert_sign", "crl_sign"}, "agreement": {"key_agreement"},
            "certsign": {"key_cert_sign"}, "both": {"digital_signature", "key_agreement"}, "nonrep": {"content_commitment"},
            "ca_no_certsign": {"crl_sign", "digital_signature"}}
    if usage is not None:
        on = bits[usage]
        builder = builder.add_extension(x509.KeyUsage(
            digital_signature="digital_signature" in on, content_commitment="content_commitment" in on, key_encipherment=False,
            data_encipherment=False, key_agreement="key_agreement" in on, key_cert_sign="key_cert_sign" in on,
            crl_sign="crl_sign" in on, encipher_only=False, decipher_only=False), critical=usage_critical)
    if purposes:
        builder = builder.add_extension(x509.ExtendedKeyUsage(purposes), critical=purposes_critical)
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=san_critical)
    for extension, critical in extra or []:
        builder = builder.add_extension(extension, critical=critical)
    algorithm = None if isinstance(signer, ed25519.Ed25519PrivateKey) else (digest or hashes.SHA256())
    return builder.sign(signer, algorithm).public_bytes(serialization.Encoding.DER)


SERVER = [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]   # SGP.32 v1.3 clause 2.6.4.4, Table 5


def spki(key) -> bytes:
    public = key if not hasattr(key, "public_key") else key.public_key()
    return public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def build() -> tuple[dict[str, bytes], list[dict], list[dict], dict[str, int]]:
    """The certificates by name, the path cases, the leaf shapes, and the times."""
    c: dict[str, bytes] = {}
    dns = x509.DNSName
    rid = x509.RegisteredID(ObjectIdentifier(EIM_ID))

    def ca_cert(common, key, issuer, signer, **more):
        more.setdefault("ca", True)
        more.setdefault("usage", "ca")
        return make(name(common), key, issuer, signer, **more)

    def leaf_cert(issuer, signer, key=None, common=HOST, **more):
        more.setdefault("purposes", SERVER)
        more.setdefault("san", [dns(HOST), rid])
        return make(name(common), key or p256(), issuer, signer, **more)

    # The root, an intermediate CA that may have no CA below it, and the plain leaf under each.
    root_key, inter_key, leaf_key = p256(), p256(), p256()
    root_name, inter_name = name("Test Root CA"), name("Test Issuing CA")
    c["root"] = ca_cert("Test Root CA", root_key, root_name, root_key)
    c["inter"] = ca_cert("Test Issuing CA", inter_key, root_name, root_key, ca=0)
    c["leaf"] = leaf_cert(root_name, root_key, leaf_key)
    c["leaf_i"] = leaf_cert(inter_name, inter_key)
    c["leaf_spki"] = spki(leaf_key)

    # Other roots: another name, and the root's own name over another key.
    other_key, twin_key = p256(), p256()
    c["other_root"] = ca_cert("Other Root CA", other_key, name("Other Root CA"), other_key)
    c["twin_root"] = ca_cert("Test Root CA", twin_key, root_name, twin_key)
    c["leaf_other"] = leaf_cert(name("Other Root CA"), other_key)
    c["leaf_twin"] = leaf_cert(root_name, twin_key)

    # brainpoolP256r1 all the way, and the two curves mixed.
    bp_root_key, bp_inter_key, bp_leaf_key = (ec.generate_private_key(ec.BrainpoolP256R1()) for _ in range(3))
    bp_root_name, bp_inter_name = name("Test Root CA BP"), name("Test Issuing CA BP")
    c["bp_root"] = ca_cert("Test Root CA BP", bp_root_key, bp_root_name, bp_root_key)
    c["bp_inter"] = ca_cert("Test Issuing CA BP", bp_inter_key, bp_root_name, bp_root_key, ca=0)
    c["bp_leaf"] = leaf_cert(bp_inter_name, bp_inter_key, bp_leaf_key)
    c["bp_leaf_spki"] = spki(bp_leaf_key)
    c["leaf_under_bp"] = leaf_cert(bp_root_name, bp_root_key)
    c["bp_leaf_under_root"] = leaf_cert(root_name, root_key, ec.generate_private_key(ec.BrainpoolP256R1()))

    # The pins. The same key in another certificate, another key, a leaf nobody but itself signed.
    c["leaf_again"] = leaf_cert(root_name, root_key, leaf_key)
    self_key = p256()
    c["leaf_self"] = leaf_cert(name(HOST), self_key, self_key)
    c["leaf_self_spki"] = spki(self_key)
    # A CA certificate that could be a server's as well (no key usage), for the leaf that is the anchor itself.
    plain_key = p256()
    c["root_plain"] = make(name(HOST), plain_key, name(HOST), plain_key, ca=True, usage=None, san=[dns(HOST)])
    c["inter_plain"] = make(name(HOST), p256(), root_name, root_key, ca=True, usage=None, san=[dns(HOST)])

    # Key usage and extended key usage, present, absent and wrong.
    c["leaf_ku_absent"] = leaf_cert(root_name, root_key, usage=None)
    c["leaf_ku_agreement"] = leaf_cert(root_name, root_key, usage="agreement")
    c["leaf_ku_certsign"] = leaf_cert(root_name, root_key, usage="certsign")
    c["leaf_ku_both"] = leaf_cert(root_name, root_key, usage="both", usage_critical=False)
    c["leaf_eku_absent"] = leaf_cert(root_name, root_key, purposes=[])
    c["leaf_eku_server"] = leaf_cert(root_name, root_key, purposes=[ExtendedKeyUsageOID.SERVER_AUTH], purposes_critical=False)
    c["leaf_eku_client"] = leaf_cert(root_name, root_key, purposes=[ExtendedKeyUsageOID.CLIENT_AUTH])
    c["leaf_eku_any"] = leaf_cert(root_name, root_key, purposes=[ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE], purposes_critical=False)
    c["leaf_eku_last"] = leaf_cert(root_name, root_key, purposes=[ExtendedKeyUsageOID.CODE_SIGNING, ExtendedKeyUsageOID.CLIENT_AUTH,
                                                                 ExtendedKeyUsageOID.SERVER_AUTH])

    # Extensions. Unknown ones, and the ones RFC 5280 clause 4.2 has an application recognize, critical.
    unknown = x509.UnrecognizedExtension(UNKNOWN_EXTENSION, b"\x05\x00")
    policies = x509.CertificatePolicies([x509.PolicyInformation(ObjectIdentifier("2.999.2.1"), None)])
    constraints = x509.NameConstraints(permitted_subtrees=[dns("example.test")], excluded_subtrees=None)
    c["leaf_unknown_critical"] = leaf_cert(root_name, root_key, extra=[(unknown, True)])
    c["leaf_unknown_plain"] = leaf_cert(root_name, root_key, extra=[(unknown, False)])
    c["leaf_policies_critical"] = leaf_cert(root_name, root_key, extra=[(policies, True)])
    c["leaf_any_policy_critical"] = leaf_cert(root_name, root_key, extra=[
        (x509.CertificatePolicies([x509.PolicyInformation(ObjectIdentifier("2.5.29.32.0"), None)]), True)])
    c["leaf_name_constraints_critical"] = leaf_cert(root_name, root_key, extra=[(constraints, True)])
    c["leaf_name_constraints_plain"] = leaf_cert(root_name, root_key, extra=[(constraints, False)])
    c["leaf_policy_constraints_critical"] = leaf_cert(root_name, root_key, extra=[
        (x509.PolicyConstraints(require_explicit_policy=None, inhibit_policy_mapping=0), True)])
    c["leaf_inhibit_any_critical"] = leaf_cert(root_name, root_key, extra=[(x509.InhibitAnyPolicy(1), True)])
    c["leaf_san_critical"] = leaf_cert(root_name, root_key, san_critical=True)
    c["leaf_bc_critical"] = leaf_cert(root_name, root_key, ca=False)
    # Extensions the library reads for itself and the policy has no use for: the two key identifiers, and the Netscape
    # certificate type ({ 2 16 840 1 113730 1 1 }, as the library's oid.h has it; a bit string, here "SSL server").
    netscape = x509.UnrecognizedExtension(ObjectIdentifier("2.16.840.1.113730.1.1"), bytes.fromhex("03020640"))
    c["leaf_ski_critical"] = leaf_cert(root_name, root_key, critical_identifier="subject")
    c["leaf_aki_critical"] = leaf_cert(root_name, root_key, critical_identifier="authority")
    c["leaf_netscape_critical"] = leaf_cert(root_name, root_key, extra=[(netscape, True)])
    c["leaf_netscape_plain"] = leaf_cert(root_name, root_key, extra=[(netscape, False)])
    # Critical extensions whose identifiers look like one the policy processes: another arc before the 32 of certificate
    # policies, and one arc more after it.
    c["leaf_lookalike_arc"] = leaf_cert(root_name, root_key, extra=[(x509.UnrecognizedExtension(ObjectIdentifier("2.999.32"), b"\x05\x00"), True)])
    c["leaf_lookalike_longer"] = leaf_cert(root_name, root_key, extra=[(x509.UnrecognizedExtension(ObjectIdentifier("2.5.29.32.5"), b"\x05\x00"), True)])
    # The unknown extension with "critical FALSE" written out: not DER, and not critical.
    c["leaf_unknown_false"] = with_explicit_false(c["leaf_unknown_plain"], root_key, bytes.fromhex("88370" "14D"))
    nc_key = p256()
    c["inter_name_constraints"] = ca_cert("Test Constrained CA", nc_key, root_name, root_key, extra=[(constraints, True)])
    c["leaf_constrained"] = leaf_cert(name("Test Constrained CA"), nc_key)
    strange_key = p256()
    c["root_strange"] = ca_cert("Test Strange Root CA", strange_key, name("Test Strange Root CA"), strange_key, extra=[(unknown, True)])
    c["leaf_strange"] = leaf_cert(name("Test Strange Root CA"), strange_key)
    pol_key = p256()
    c["inter_policies"] = ca_cert("Test Policy CA", pol_key, root_name, root_key, extra=[(policies, True)])
    c["leaf_policy_ca"] = leaf_cert(name("Test Policy CA"), pol_key)

    # Algorithms. Another hash, other keys, other curves, at the leaf and above it.
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    p384_key = ec.generate_private_key(ec.SECP384R1())
    c["leaf_sha384"] = leaf_cert(root_name, root_key, digest=hashes.SHA384())
    c["leaf_rsa_key"] = leaf_cert(root_name, root_key, rsa_key)
    c["leaf_p384_key"] = leaf_cert(root_name, root_key, ec.generate_private_key(ec.SECP384R1()))
    c["leaf_x25519_key"] = leaf_cert(root_name, root_key, x25519.X25519PrivateKey.generate())
    c["leaf_ed25519_key"] = leaf_cert(root_name, root_key, ed25519.Ed25519PrivateKey.generate())
    # id-ecDH (RFC 5480 clause 2.1.2: { 1 3 132 1 12 }): the same point as a key for key agreement only.
    c["leaf_ecdh_key"] = with_key_algorithm(leaf_cert(root_name, root_key), root_key, bytes.fromhex("2B8104010C"))
    c["leaf_compressed_key"] = with_compressed_key(leaf_cert(root_name, root_key), root_key)
    c["leaf_v4"] = with_version(leaf_cert(root_name, root_key), root_key, 3)
    c["rsa_root"] = make(name("Test RSA Root CA"), rsa_key, name("Test RSA Root CA"), rsa_key, ca=True, usage="ca")
    c["leaf_rsa_signed"] = leaf_cert(name("Test RSA Root CA"), rsa_key)
    c["p384_root"] = ca_cert("Test P-384 Root CA", p384_key, name("Test P-384 Root CA"), p384_key)
    c["leaf_p384_signed"] = leaf_cert(name("Test P-384 Root CA"), p384_key)
    c["inter_p384"] = ca_cert("Test P-384 Issuing CA", p384_key, root_name, root_key)
    c["leaf_under_p384"] = leaf_cert(name("Test P-384 Issuing CA"), p384_key)
    sha384_key = p256()
    c["inter_sha384"] = ca_cert("Test SHA-384 Issuing CA", sha384_key, root_name, root_key, digest=hashes.SHA384())
    c["leaf_under_sha384"] = leaf_cert(name("Test SHA-384 Issuing CA"), sha384_key)
    c["leaf_v1"] = as_version_1(leaf_cert(root_name, root_key), root_key)

    # Validity. The periods are the tests' own, around NOW.
    expired = datetime.datetime(2026, 3, 1, 0, 0, 0, tzinfo=UTC)
    c["leaf_expired"] = leaf_cert(root_name, root_key, leaf_key, not_before=datetime.datetime(2025, 1, 1, tzinfo=UTC), not_after=expired)
    c["leaf_future"] = leaf_cert(root_name, root_key, not_before=datetime.datetime(2027, 1, 1, tzinfo=UTC))
    old_key = p256()
    c["inter_expired"] = ca_cert("Test Expired CA", old_key, root_name, root_key, not_before=datetime.datetime(2025, 1, 1, tzinfo=UTC),
                                 not_after=expired)
    c["leaf_under_expired"] = leaf_cert(name("Test Expired CA"), old_key)
    gone_key = p256()
    c["root_expired"] = ca_cert("Test Expired Root CA", gone_key, name("Test Expired Root CA"), gone_key,
                                not_before=datetime.datetime(2025, 1, 1, tzinfo=UTC), not_after=expired)
    c["leaf_expired_root"] = leaf_cert(name("Test Expired Root CA"), gone_key)
    # The two encodings of a date (RFC 5280 clause 4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050), the first
    # and last UTCTime years, a leap day, and the date that stands for no end.
    leap = datetime.datetime(2028, 2, 29, 23, 59, 59, tzinfo=UTC)
    first = datetime.datetime(1950, 1, 1, 0, 0, 0, tzinfo=UTC)
    last_utc = datetime.datetime(2049, 12, 31, 23, 59, 59, tzinfo=UTC)
    forever = datetime.datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC)
    c["leaf_leap"] = leaf_cert(root_name, root_key, not_after=leap)
    c["leaf_utc"] = leaf_cert(root_name, root_key, not_before=first, not_after=last_utc)
    c["leaf_forever"] = leaf_cert(root_name, root_key, not_before=datetime.datetime(2050, 1, 1, tzinfo=UTC), not_after=forever)
    # A year that divides by 100 and has no leap day, to one that divides by 400 and has it.
    century = datetime.datetime(2100, 3, 1, 0, 0, 0, tzinfo=UTC)
    leap_century = datetime.datetime(2400, 2, 29, 23, 59, 59, tzinfo=UTC)
    c["leaf_century"] = leaf_cert(root_name, root_key, not_before=century, not_after=leap_century)

    # RFC 5280 clause 6.1.4 (k) to (n): what stands above a leaf has to be a CA, and within the path lengths.
    def under(key_name, common, **more):
        key = p256()
        c[key_name] = ca_cert(common, key, root_name, root_key, **more)
        return name(common), key

    n, k = under("inter_no_bc", "Test No Constraints CA", ca=None)
    c["leaf_no_bc"] = leaf_cert(n, k)
    n, k = under("inter_not_ca", "Test Not A CA", ca=False)
    c["leaf_not_ca"] = leaf_cert(n, k)
    n, k = under("inter_no_certsign", "Test No CertSign CA", usage="leaf")
    c["leaf_no_certsign"] = leaf_cert(n, k)
    n, k = under("inter_no_ku", "Test No Usage CA", usage=None)
    c["leaf_no_ku"] = leaf_cert(n, k)
    v1_key = p256()
    c["inter_v1"] = as_version_1(ca_cert("Test Version 1 CA", v1_key, root_name, root_key), root_key)
    c["leaf_under_v1"] = leaf_cert(name("Test Version 1 CA"), v1_key)
    # Four CAs in a row, each with room for the ones below it: m1 over m2 over m3 over m4.
    m_keys = [p256() for _ in range(4)]
    m_names = [name(f"Test Chain CA {i + 1}") for i in range(4)]
    c["m1"] = make(m_names[0], m_keys[0], root_name, root_key, ca=3, usage="ca")
    c["m2"] = make(m_names[1], m_keys[1], m_names[0], m_keys[0], ca=2, usage="ca")
    c["m3"] = make(m_names[2], m_keys[2], m_names[1], m_keys[1], ca=1, usage="ca")
    c["m4"] = make(m_names[3], m_keys[3], m_names[2], m_keys[2], ca=0, usage="ca")
    c["leaf_m3"] = leaf_cert(m_names[2], m_keys[2])
    c["leaf_m4"] = leaf_cert(m_names[3], m_keys[3])
    # A path length of one over two CAs without one: q1 over q2 over q3.
    q_keys = [p256() for _ in range(3)]
    q_names = [name(f"Test Length CA {i + 1}") for i in range(3)]
    c["q1"] = make(q_names[0], q_keys[0], root_name, root_key, ca=1, usage="ca")
    c["q2"] = make(q_names[1], q_keys[1], q_names[0], q_keys[0], ca=True, usage="ca")
    c["q3"] = make(q_names[2], q_keys[2], q_names[1], q_keys[1], ca=True, usage="ca")
    c["leaf_q2"] = leaf_cert(q_names[1], q_keys[1])
    c["leaf_q3"] = leaf_cert(q_names[2], q_keys[2])
    # A CA under the intermediate that may have none below it.
    sub_key = p256()
    c["inter_sub"] = make(name("Test Sub CA"), sub_key, inter_name, inter_key, ca=True, usage="ca")
    c["leaf_sub"] = leaf_cert(name("Test Sub CA"), sub_key)
    # A self-issued certificate of that intermediate (its name over a new key, clause 6.1): not counted by a path length.
    roll_key = p256()
    c["inter_roll"] = make(inter_name, roll_key, inter_name, inter_key, ca=0, usage="ca")
    c["leaf_roll"] = leaf_cert(inter_name, roll_key)

    # Certificates that are not what they say: a signature and a body with one bit changed, octets after the end, an
    # outer length that claims one octet more than there is.
    good = c["leaf"]
    c["leaf_bad_signature"] = flipped(good, len(good) - 5)
    serial = tlv(0x02, tbs_items(good)[1][1])
    c["leaf_tampered"] = flipped(good, good.index(serial) + len(serial) - 1)
    c["leaf_trailing"] = good + b"\x00"
    assert good[1] == 0x82
    c["leaf_overclaim"] = good[:2] + (int.from_bytes(good[2:4], "big") + 1).to_bytes(2, "big") + good[4:]
    c["inter_bad_signature"] = flipped(c["inter"], len(c["inter"]) - 5)
    # Below a good intermediate CA: a leaf whose signature has one bit changed, and one that another key signed in its name.
    c["leaf_i_bad_signature"] = flipped(c["leaf_i"], len(c["leaf_i"]) - 5)
    c["leaf_i_forged"] = leaf_cert(inter_name, p256())
    # An extension nobody knows, not critical, in a certificate whose outer signature algorithm is not its inner one
    # (ecdsa-with-SHA256, RFC 5758 clause 3.2, with its last arc changed): what is wrong with it is not the extension.
    odd = c["leaf_unknown_plain"]
    c["leaf_unknown_plain_outer"] = flipped(odd, odd.rindex(bytes.fromhex("2A8648CE3D040302")) + 7)

    # Review D1: the three constraint extensions in a CA certificate, not critical. RFC 5280 clause 4.2: a recognized
    # extension "MUST be processed"; the policy does not process them, so it refuses the CA, whatever they say.
    def constrained_ca(key_name: str, common: str, extension, critical: bool = False, anchor: bool = False):
        key = p256()
        if anchor:
            c[key_name] = ca_cert(common, key, name(common), key, extra=[(extension, critical)])
        else:
            c[key_name] = ca_cert(common, key, root_name, root_key, extra=[(extension, critical)])
        c["leaf_under_" + key_name] = leaf_cert(name(common), key)

    constrained_ca("inter_nc_other", "Test NC Other CA", x509.NameConstraints(permitted_subtrees=[dns(OTHER)], excluded_subtrees=None))
    constrained_ca("inter_nc_permits", "Test NC Permits CA", x509.NameConstraints(permitted_subtrees=[dns("example.test")], excluded_subtrees=None))
    constrained_ca("inter_nc_excludes", "Test NC Excludes CA", x509.NameConstraints(permitted_subtrees=None, excluded_subtrees=[dns("example.test")]))
    constrained_ca("inter_pc_plain", "Test PC CA", x509.PolicyConstraints(require_explicit_policy=0, inhibit_policy_mapping=None))
    constrained_ca("inter_inhibit_plain", "Test Inhibit CA", x509.InhibitAnyPolicy(0))
    constrained_ca("root_nc_plain", "Test NC Root CA", x509.NameConstraints(permitted_subtrees=[dns("example.test")], excluded_subtrees=None),
                   anchor=True)
    constrained_ca("root_nc_critical", "Test NC Critical Root CA",
                   x509.NameConstraints(permitted_subtrees=[dns("example.test")], excluded_subtrees=None), critical=True, anchor=True)
    constrained_ca("root_pc_plain", "Test PC Root CA", x509.PolicyConstraints(require_explicit_policy=0, inhibit_policy_mapping=None), anchor=True)

    # Review D2: a GeneralName that DER has only in the primitive form, written constructed (X.690 clause 10.2): the
    # dNSName alone naming another host, and each of the five beside a dNSName of the host. And the two alternatives
    # that are constructed by their type (otherName, directoryName), which are no fault.
    base = leaf_cert(root_name, root_key)
    other = OTHER.encode("ascii")
    c["leaf_san_constructed"] = with_san_entries(base, root_key, [tlv(0xA2, tlv(0x16, other))])
    for number, inner in ((1, tlv(0x16, b"eim@example.test")), (2, tlv(0x16, other)), (6, tlv(0x16, b"https://eim.example.test/")),
                          (7, tlv(0x04, bytes([192, 0, 2, 4]))), (8, tlv(0x06, bytes.fromhex("8837")))):
        c[f"leaf_san_constructed_{number}"] = with_san_entries(base, root_key, [tlv(0x82, HOST.encode("ascii")), tlv(0xA0 | number, inner)])
    c["leaf_san_constructed_types"] = leaf_cert(root_name, root_key, san=[
        dns(HOST), x509.OtherName(ObjectIdentifier("2.999.4.1"), bytes.fromhex("0C03616263")), x509.DirectoryName(name("Test Directory Name"))])

    # Review G1: an issuing CA on P-256 that a P-384 root signed with SHA-384, as the entry; the path below is P-256 and SHA-256.
    issuing_key = p256()
    c["inter_under_p384"] = ca_cert("Test Issuing CA under P-384", issuing_key, name("Test P-384 Root CA"), p384_key, digest=hashes.SHA384())
    c["leaf_under_issuing"] = leaf_cert(name("Test Issuing CA under P-384"), issuing_key)

    # Review G3: a leaf whose key usage is nonRepudiation alone; a CA whose key usage lacks keyCertSign, as the entry.
    c["leaf_ku_nonrepudiation"] = leaf_cert(root_name, root_key, usage="nonrep")
    no_sign_key = p256()
    c["root_no_certsign"] = ca_cert("Test No CertSign Root CA", no_sign_key, name("Test No CertSign Root CA"), no_sign_key, usage="ca_no_certsign")
    c["leaf_under_root_no_certsign"] = leaf_cert(name("Test No CertSign Root CA"), no_sign_key)

    # The signature's own encoding (ECDSA-Sig-Value, RFC 5480 Appendix A; DER, X.690 clause 8.3.2 for the INTEGERs):
    # good ones whose r needs the pad of a zero octet and whose r is shorter than the order, and bad ones made of a
    # good signature: a zero octet r does not need, r negative (the pad dropped), a third INTEGER, no INTEGER at all, r
    # of 33 octets of magnitude.
    def with_signature_value(der: bytes, value: bytes) -> bytes:
        (_, certificate), = parts(der)
        tbs, algorithm, _bits = parts(certificate)
        return tlv(0x30, tlv(tbs[0], tbs[1]) + tlv(algorithm[0], algorithm[1]) + tlv(0x03, b"\x00" + value))

    def signature_of(der: bytes) -> tuple[int, int]:
        (_, certificate), = parts(der)
        bits = parts(certificate)[2][1]
        return decode_dss_signature(bits[1:])

    def leaf_where(condition) -> bytes:
        for _ in range(4096):
            candidate = leaf_cert(root_name, root_key, leaf_key)
            if condition(*signature_of(candidate)):
                return candidate
        raise SystemExit("no signature of that shape in 4096 tries")

    c["sig_r_high"] = leaf_where(lambda r, s: r.bit_length() == 256)
    c["sig_r_short"] = leaf_where(lambda r, s: r.bit_length() <= 248)
    low = leaf_where(lambda r, s: r.bit_length() <= 255 and r.bit_length() > 248)
    r, s = signature_of(low)
    def integer(value: bytes) -> bytes:
        return tlv(0x02, value)
    r_octets = r.to_bytes((r.bit_length() + 7) // 8, "big")
    s_octets = s.to_bytes((s.bit_length() + 8) // 8, "big")
    c["sig_leading_zero"] = with_signature_value(low, tlv(0x30, integer(b"\x00" + r_octets) + integer(s_octets)))
    high = c["sig_r_high"]
    rh, sh = signature_of(high)
    c["sig_negative"] = with_signature_value(high, tlv(0x30, integer(rh.to_bytes(32, "big")) + integer(sh.to_bytes((sh.bit_length() + 8) // 8, "big"))))
    c["sig_third_integer"] = with_signature_value(low, tlv(0x30, integer(r_octets) + integer(s_octets) + integer(b"\x01")))
    c["sig_empty"] = with_signature_value(low, tlv(0x30, b""))
    c["sig_long_r"] = with_signature_value(low, tlv(0x30, integer(b"\x01" + r.to_bytes(32, "big")) + integer(s_octets)))

    # ---- the leaf shapes, all under the root ----
    shapes: list[dict] = []

    def shape(key_name: str, what: str, common, san, *, raw_subject: x509.Name | None = None, host: str = HOST, openssl: bool = True):
        subject = raw_subject if raw_subject is not None else name(common)
        c[key_name] = make(subject, p256(), root_name, root_key, purposes=SERVER, san=san)
        shapes.append({"name": key_name, "what": what, "host": host, "ask": openssl})

    shape("shape_id_san_host", "CN the eimId, SAN the host", EIM_ID, [dns(HOST), rid])
    shape("shape_id_no_san", "CN the eimId, no SAN", EIM_ID, None)
    shape("shape_id_san_other", "CN the eimId, SAN another host", EIM_ID, [dns(OTHER)])
    shape("shape_host_san_host", "CN the host, SAN the host and the eIM's OID (the SGP.26 shape)", HOST, [dns(HOST), rid])
    shape("shape_host_no_san", "CN the host, no SAN", HOST, None)
    shape("shape_host_san_other", "CN the host, SAN another host", HOST, [dns(OTHER)])
    shape("shape_host_san_oid", "CN the host, SAN without a dNSName", HOST, [rid])
    shape("shape_product_san_host", "CN a product name, SAN the host", PRODUCT, [dns(HOST)])
    shape("shape_product_no_san", "CN a product name, no SAN", PRODUCT, None)
    shape("shape_product_san_two", "CN a product name, SAN another host and the host", PRODUCT, [dns(OTHER), dns(HOST)])
    shape("shape_other_no_san", "CN another host, no SAN", OTHER, None)
    shape("shape_none_san_host", "no CN, SAN the host", None, [dns(HOST)])
    shape("shape_wild_no_san", "CN a wildcard that matches the host, no SAN", "*.example.test", None)
    shape("shape_product_san_wild", "CN a product name, SAN a wildcard that matches the host", PRODUCT, [dns("*.example.test")])
    shape("shape_upper", "CN and SAN the host in capitals", HOST.upper(), [dns(HOST.upper())])
    shape("shape_two_cn_host_last", "CN a product name, then CN the host; no SAN", None, None,
          raw_subject=name(None, x509.NameAttribute(NameOID.COMMON_NAME, PRODUCT), x509.NameAttribute(NameOID.COMMON_NAME, HOST)),
          openssl=False)
    shape("shape_two_cn_host_first", "CN the host, then CN a product name; no SAN", None, None,
          raw_subject=name(None, x509.NameAttribute(NameOID.COMMON_NAME, HOST), x509.NameAttribute(NameOID.COMMON_NAME, PRODUCT)),
          openssl=False)
    shape("shape_cn_nul", "CN the host, a NUL and more; no SAN", HOST + "\x00.example.test", None)
    shape("shape_san_nul", "CN a product name, SAN the host, a NUL and more", PRODUCT, [dns(HOST + "\x00.example.test")])
    printable = x509.NameAttribute(NameOID.COMMON_NAME, HOST, x509.name._ASN1Type.PrintableString)
    ia5 = x509.NameAttribute(NameOID.COMMON_NAME, HOST, x509.name._ASN1Type.IA5String)
    bmp = x509.NameAttribute(NameOID.COMMON_NAME, HOST, x509.name._ASN1Type.BMPString)
    shape("shape_cn_printable", "CN the host as a PrintableString, no SAN", None, None, raw_subject=name(None, printable))
    shape("shape_cn_ia5", "CN the host as an IA5String, no SAN", None, None, raw_subject=name(None, ia5))
    shape("shape_cn_bmp", "CN the host as a BMPString, no SAN", None, None, raw_subject=name(None, bmp), openssl=False)
    teletex = x509.NameAttribute(NameOID.COMMON_NAME, HOST, x509.name._ASN1Type.T61String)
    shape("shape_cn_teletex", "CN the host as a TeletexString, no SAN", None, None, raw_subject=name(None, teletex), openssl=False)
    # Review G3: a readable CN, then the last one as a BMPString: the most specific CN is one the policy does not read.
    shape("shape_two_cn_bmp_last", "CN the host, then CN the host as a BMPString; no SAN", None, None,
          raw_subject=name(None, x509.NameAttribute(NameOID.COMMON_NAME, HOST), bmp), openssl=False)

    # Names at the lengths the policy takes: an eimId of 128 octets (SGP.32 v1.3 clause 4.3) in the CN and one more, a host of 255.
    for length in (128, 129):
        long_cn = x509.NameAttribute(NameOID.COMMON_NAME, "a" * length, _validate=False)
        c[f"leaf_cn_{length}"] = make(name(None, long_cn), p256(), root_name, root_key, purposes=SERVER, san=None)
    c["leaf_san_255"] = make(name(PRODUCT), p256(), root_name, root_key, purposes=SERVER, san=[dns(".".join(["a" * 63] * 4))])

    # Leaves that make the library allocate more or less before it gets to the key: names of two to six attributes
    # (nobody but the leaf signed them: they are for a pin), twelve dNSNames, eight purposes with serverAuth the last.
    for count in range(2, 7):
        units = [x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"Unit {i}") for i in range(count - 2)]
        key = p256()
        c[f"leaf_rdn_{count}"] = make(name(HOST, *units), key, name(HOST, *units), key, purposes=SERVER, san=[dns(HOST)])
    c["leaf_san_many"] = leaf_cert(root_name, root_key, san=[dns(HOST)] + [dns(f"alias{i}.example.test") for i in range(11)])
    c["leaf_eku_many"] = leaf_cert(root_name, root_key, purposes=[
        ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.CODE_SIGNING, ExtendedKeyUsageOID.EMAIL_PROTECTION,
        ExtendedKeyUsageOID.TIME_STAMPING, ExtendedKeyUsageOID.OCSP_SIGNING, ObjectIdentifier("2.999.3.1"),
        ObjectIdentifier("2.999.3.2"), ExtendedKeyUsageOID.SERVER_AUTH])

    # RFC 2818 clause 3.1 on wildcards, its own four examples under names of example.test, and what it leaves open.
    wild: list[dict] = []

    patterns: dict[str, str] = {}

    def wildcard(pattern: str, host: str, matches: bool, why: str, openssl: bool = True):
        if pattern not in patterns:
            patterns[pattern] = f"wild_{len(patterns) + 1}"
            c[patterns[pattern]] = make(name(PRODUCT), p256(), root_name, root_key, purposes=SERVER, san=[dns(pattern)])
        wild.append({"cert": patterns[pattern], "pattern": pattern, "host": host, "matches": matches, "why": why, "ask": openssl})

    wildcard("*.a.example.test", "foo.a.example.test", True, "RFC 2818: *.a.com matches foo.a.com")
    wildcard("*.a.example.test", "bar.foo.a.example.test", False, "RFC 2818: but not bar.foo.a.com")
    wildcard("f*.example.test", "foo.example.test", True, "RFC 2818: f*.com matches foo.com")
    wildcard("f*.example.test", "bar.example.test", False, "RFC 2818: but not bar.com")
    wildcard("*.a.example.test", "a.example.test", False, "a whole-label wildcard stands for one character at least")
    wildcard("*.a.example.test", "FOO.A.Example.Test", True, "letters without regard to case")
    wildcard("f*.example.test", "f.example.test", True, "a fragment wildcard may stand for no character")
    wildcard("*o.example.test", "foo.example.test", True, "a fragment at the end of a label")
    wildcard("*o.example.test", "o.example.test", True, "a fragment wildcard may stand for no character")
    wildcard("*o.example.test", "fox.example.test", False, "what follows the asterisk ends the label (review R53)")
    wildcard("f*o.example.test", "foo.example.test", False, "an asterisk between two fragments is no wildcard")
    wildcard("f*o.example.test", "fo.example.test", False, "an asterisk between two fragments is no wildcard")
    wildcard("f*o.example.test", "fxo.other.test", False, "the other labels are compared whole")
    wildcard("eim.*.test", "eim.example.test", False, "a wildcard only in the first label")
    wildcard("*.*.test", "eim.example.test", False, "one asterisk in a name")
    wildcard("f**.example.test", "foo.example.test", False, "one asterisk in a name")
    wildcard("*", "eim", False, "a wildcard has two dots after it")
    wildcard("*", "localhost", False, "a wildcard has two dots after it")
    wildcard("*.test", "eim.test", False, "a wildcard has two dots after it: never a name under one label")
    wildcard("*", "eim.example.test", False, "a wildcard never stands for a dot")
    wildcard("xn--*.example.test", "xn--abc.example.test", False, "no wildcard in an A-label")
    wildcard("*.example.test", "xn--abc.example.test", True, "a whole-label wildcard stands for an A-label")
    wildcard("x*.example.test", "xn--abc.example.test", False, "a fragment wildcard does not cut an A-label")
    wildcard("*-a.example.test", "b-a.example.test", True, "a fragment with a hyphen")
    wildcard("a*.example.test", "a-b.example.test", True, "a hyphen in what the wildcard stands for")
    wildcard("a*.example.test", "a_b.example.test", False, "the wildcard stands for letters, digits and hyphens only")
    wildcard("-*.example.test", "-a.example.test", False, "a label that begins with a hyphen: no wildcard, and no such host")
    wildcard("*.EXAMPLE.test", "eim.example.TEST", True, "the fixed labels without regard to case")
    wildcard("*.example.test", "192.0.2.4", False, "an address is no name")
    wildcard("192.0.2.4", "192.0.2.4", False, "RFC 2818: an address needs an iPAddress entry, which is not built", openssl=False)
    wildcard("eim.example.test.", "eim.example.test", False, "a trailing dot is a label of its own")
    wildcard("eim.example.test", "eim.example.test.", False, "a trailing dot is a label of its own", openssl=False)
    wildcard("eim.example.test", "eim.example.tes", False, "one character short")
    wildcard("eim.example.test", "eim.example.testt", False, "one character long")
    wildcard("eim.example.test", "xeim.example.test", False, "one character before")
    wildcard("eim.example.test", "eim.example.tesx", False, "the last character another")
    wildcard("eim.example.test", "fim.example.test", False, "the first character another")
    wildcard("ZONE.example.test", "zone.example.test", True, "letters without regard to case, the last of the alphabet")
    wildcard("azAZ.example.test", "AZaz.example.test", True, "letters without regard to case, both ways")
    wildcard("x@y.example.test", "x`y.example.test", False, "only letters have a case: the character before A")
    wildcard("x[y.example.test", "x{y.example.test", False, "only letters have a case: the character after Z")
    wildcard("*.example.test", "*.example.test", False, "a host with an asterisk is no name to connect to", openssl=False)
    wildcard("2001:db8::1", "2001:db8::1", False, "RFC 2818: an address needs an iPAddress entry, which is not built", openssl=False)

    # ---- the path cases ----
    cases: list[dict] = []

    def case(case_name: str, chain: list[str], anchor: str, *, own: str | None = None, time: bool = True):
        """`own`: the rule of the policy's own in this case, for which OpenSSL is asked but not followed."""
        cases.append({"name": case_name, "chain": chain, "anchor": anchor, "own": own, "time": time})

    case("leaf_root", ["leaf"], "root")
    case("leaf_root_sent", ["leaf", "root"], "root")
    case("leaf_inter", ["leaf_i", "inter"], "root")
    case("leaf_inter_root_sent", ["leaf_i", "inter", "root"], "root")
    case("leaf_inter_missing", ["leaf_i"], "root")
    case("anchor_inter", ["leaf_i", "inter"], "inter")
    case("anchor_inter_alone", ["leaf_i"], "inter")
    case("anchor_inter_root_sent", ["leaf_i", "inter", "root"], "inter")
    case("extra_after_path", ["leaf", "other_root"], "root")
    case("extra_after_inter", ["leaf_i", "inter", "other_root"], "root")
    case("order_broken", ["leaf_i", "other_root", "inter"], "root",
         own="RFC 5246 clause 7.4.2: each certificate certifies the one before it; OpenSSL sorts what it is given")
    case("order_root_first", ["leaf_i", "root", "inter"], "root",
         own="RFC 5246 clause 7.4.2: each certificate certifies the one before it; OpenSSL sorts what it is given")
    case("other_root", ["leaf_other"], "root")
    case("other_root_sent", ["leaf_other", "other_root"], "root")
    case("twin_root", ["leaf_twin"], "root")
    case("twin_root_sent", ["leaf_twin", "twin_root"], "root")
    case("bad_signature", ["leaf_bad_signature"], "root")
    case("tampered", ["leaf_tampered"], "root")
    case("inter_bad_signature", ["leaf_i", "inter_bad_signature"], "root")
    case("bad_signature_under_inter", ["leaf_i_bad_signature", "inter"], "root")
    case("forged_under_inter", ["leaf_i_forged", "inter"], "root")
    case("forged_under_inter_anchor", ["leaf_i_forged"], "inter")
    case("bp_chain", ["bp_leaf", "bp_inter"], "bp_root")
    case("bp_chain_root_sent", ["bp_leaf", "bp_inter", "bp_root"], "bp_root")
    case("p256_under_bp", ["leaf_under_bp"], "bp_root")
    case("bp_under_p256", ["bp_leaf_under_root"], "root")
    case("leaf_is_anchor", ["root_plain"], "root_plain")
    case("leaf_is_inter_anchor", ["inter_plain"], "inter_plain",
         own="the policy: a path from the leaf to the anchor, and this certificate is not signed by its own key; OpenSSL takes any certificate it is told to trust")
    # 7.3 on the path
    case("unknown_critical", ["leaf_unknown_critical"], "root")
    case("unknown_plain", ["leaf_unknown_plain"], "root")
    case("policies_critical", ["leaf_policies_critical"], "root")
    case("any_policy_critical", ["leaf_any_policy_critical"], "root")
    case("name_constraints_critical", ["leaf_name_constraints_critical"], "root",
         own="RFC 5280 clause 4.2: name constraints are not processed, so a critical one is refused; OpenSSL processes them")
    case("name_constraints_plain", ["leaf_name_constraints_plain"], "root")
    case("policy_constraints_critical", ["leaf_policy_constraints_critical"], "root",
         own="RFC 5280 clause 4.2: policy constraints are not processed, so a critical one is refused; OpenSSL processes them")
    case("inhibit_any_critical", ["leaf_inhibit_any_critical"], "root",
         own="RFC 5280 clause 4.2: inhibit anyPolicy is not processed, so a critical one is refused; OpenSSL processes it")
    case("ski_critical", ["leaf_ski_critical"], "root")
    case("aki_critical", ["leaf_aki_critical"], "root")
    case("netscape_critical", ["leaf_netscape_critical"], "root",
         own="RFC 5280 clause 4.2: the policy has no use for a Netscape certificate type, so a critical one is refused; OpenSSL reads it")
    case("netscape_plain", ["leaf_netscape_plain"], "root")
    case("lookalike_arc", ["leaf_lookalike_arc"], "root")
    case("lookalike_longer", ["leaf_lookalike_longer"], "root")
    case("unknown_false", ["leaf_unknown_false"], "root")
    case("san_critical", ["leaf_san_critical"], "root")
    case("bc_critical", ["leaf_bc_critical"], "root")
    case("inter_name_constraints", ["leaf_constrained", "inter_name_constraints"], "root",
         own="RFC 5280 clause 4.2: name constraints are not processed, so a critical one is refused; OpenSSL processes them")
    case("inter_policies", ["leaf_policy_ca", "inter_policies"], "root")
    case("anchor_unknown_critical", ["leaf_strange"], "root_strange")
    case("sha384", ["leaf_sha384"], "root",
         own="the policy: ECDSA with SHA-256 is the one signature algorithm; OpenSSL has no such limit")
    case("rsa_key", ["leaf_rsa_key"], "root", own="the policy: the leaf's key is on one of the two curves; OpenSSL has no such limit")
    case("p384_key", ["leaf_p384_key"], "root", own="the policy: the leaf's key is on one of the two curves; OpenSSL has no such limit")
    case("x25519_key", ["leaf_x25519_key"], "root", own="the policy: the leaf's key is on one of the two curves; OpenSSL has no such limit")
    case("ed25519_key", ["leaf_ed25519_key"], "root", own="the policy: the leaf's key is on one of the two curves; OpenSSL has no such limit")
    case("ecdh_key", ["leaf_ecdh_key"], "root", own="the policy: an ECDSA key (id-ecPublicKey); OpenSSL has no such limit")
    case("compressed_key", ["leaf_compressed_key"], "root")
    case("leaf_v4", ["leaf_v4"], "root", own="RFC 5246 clause 7.4.2: the certificate type MUST be X.509v3; OpenSSL passes a version number it does not know")
    case("rsa_signed", ["leaf_rsa_signed"], "root")
    case("p384_signed", ["leaf_p384_signed"], "root")
    case("rsa_anchor", ["leaf_rsa_signed"], "rsa_root", own="the policy: no RSA; OpenSSL has it")
    case("p384_anchor", ["leaf_p384_signed"], "p384_root", own="the policy: the two curves; OpenSSL has others")
    case("rsa_anchor_other_leaf", ["leaf"], "rsa_root")
    case("inter_p384", ["leaf_under_p384", "inter_p384"], "root", own="the policy: the two curves; OpenSSL has others")
    case("inter_sha384", ["leaf_under_sha384", "inter_sha384"], "root",
         own="the policy: ECDSA with SHA-256 is the one signature algorithm; OpenSSL has no such limit")
    case("leaf_v1", ["leaf_v1"], "root", own="RFC 5246 clause 7.4.2: the certificate type MUST be X.509v3; OpenSSL takes a version 1 leaf")
    case("expired", ["leaf_expired"], "root")
    case("future", ["leaf_future"], "root")
    case("inter_expired", ["leaf_under_expired", "inter_expired"], "root")
    case("root_expired", ["leaf_expired_root"], "root_expired",
         own="RFC 5280 clause 6.1: the anchor is not a certificate of the path and its dates are not held against the entry")
    case("no_time_expired", ["leaf_expired"], "root", time=False)
    case("no_time_inter_expired", ["leaf_under_expired", "inter_expired"], "root", time=False)
    # 6.1.4 (k) to (n)
    case("inter_no_bc", ["leaf_no_bc", "inter_no_bc"], "root")
    case("inter_not_ca", ["leaf_not_ca", "inter_not_ca"], "root")
    case("inter_no_certsign", ["leaf_no_certsign", "inter_no_certsign"], "root")
    case("inter_no_ku", ["leaf_no_ku", "inter_no_ku"], "root")
    case("inter_v1", ["leaf_under_v1", "inter_v1"], "root")
    case("anchor_not_ca", ["leaf_no_bc"], "inter_no_bc",
         own="SGP.32 v1.3 clause 2.11.1.1.1: a CA certificate SHALL carry cA TRUE; OpenSSL takes keyCertSign without basicConstraints in a trusted certificate")
    case("anchor_no_certsign", ["leaf_no_certsign"], "inter_no_certsign")
    case("anchor_is_leaf", ["leaf"], "leaf", own="the policy: under a CA anchor the entry is a CA's certificate; OpenSSL takes any certificate it is told to trust")
    case("path_three", ["leaf_m3", "m3", "m2", "m1"], "root")
    case("path_three_anchor_m1", ["leaf_m3", "m3", "m2"], "m1")
    case("path_length_exceeded", ["leaf_sub", "inter_sub", "inter"], "root")
    case("path_length_anchor", ["leaf_sub", "inter_sub"], "inter")
    case("path_length_one_used", ["leaf_q2", "q2", "q1"], "root")
    case("path_length_one_exceeded", ["leaf_q3", "q3", "q2", "q1"], "root")
    case("path_length_one_anchor", ["leaf_q3", "q3", "q2"], "q1")
    case("path_self_issued", ["leaf_roll", "inter_roll", "inter"], "root")
    case("path_too_long", ["leaf_m4", "m4", "m3", "m2", "m1"], "root",
         own="a decision: at most four certificates of the message go into a path; OpenSSL has a longer limit")
    case("malformed_trailing", ["leaf_trailing"], "root",
         own="RFC 5246 clause 7.4.2: a certificate is exactly its octets; OpenSSL reads a certificate out of the file and passes over what follows")
    case("malformed_overclaim", ["leaf_overclaim"], "root")
    # The signature's encoding (the reader of core/src/tls_policy.c, signature_octets).
    for n in ("sig_r_high", "sig_r_short", "sig_leading_zero", "sig_negative", "sig_third_integer", "sig_empty", "sig_long_r"):
        case(n, [n], "root")
    # Review D1: the constraint extensions, not critical, in a CA of the path and in the anchor.
    case("nc_plain_other", ["leaf_under_inter_nc_other", "inter_nc_other"], "root")
    case("nc_plain_permits", ["leaf_under_inter_nc_permits", "inter_nc_permits"], "root",
         own="RFC 5280 clause 4.2: name constraints are recognized and not processed, so a CA with them is refused; OpenSSL processes them")
    case("nc_plain_excludes", ["leaf_under_inter_nc_excludes", "inter_nc_excludes"], "root")
    case("pc_plain", ["leaf_under_inter_pc_plain", "inter_pc_plain"], "root",
         own="RFC 5280 clause 4.2: policy constraints are recognized and not processed, so a CA with them is refused; "
             "OpenSSL processes policies only with -policy_check")
    case("inhibit_plain", ["leaf_under_inter_inhibit_plain", "inter_inhibit_plain"], "root",
         own="RFC 5280 clause 4.2: inhibit anyPolicy is recognized and not processed, so a CA with it is refused; OpenSSL processes it")
    case("anchor_nc_plain", ["leaf_under_root_nc_plain"], "root_nc_plain",
         own="RFC 5280 clause 4.2: an entry with name constraints is refused; OpenSSL applies them")
    case("anchor_nc_critical", ["leaf_under_root_nc_critical"], "root_nc_critical",
         own="RFC 5280 clause 4.2: an entry with name constraints is refused; OpenSSL applies them")
    case("anchor_pc_plain", ["leaf_under_root_pc_plain"], "root_pc_plain",
         own="RFC 5280 clause 4.2: an entry with policy constraints is refused; OpenSSL processes policies only with -policy_check")
    # Review D2: GeneralNames in a constructed form DER does not have.
    SAN_DER = ("X.690 clause 10.2: DER has no constructed form of these, so the certificate is refused; OpenSSL decodes BER and reads it (asked with -verify_hostname, it takes a constructed dNSName for a dNSName)")
    case("san_constructed", ["leaf_san_constructed"], "root", own=SAN_DER)
    case("san_constructed_1", ["leaf_san_constructed_1"], "root", own=SAN_DER)
    case("san_constructed_2", ["leaf_san_constructed_2"], "root", own=SAN_DER)
    case("san_constructed_6", ["leaf_san_constructed_6"], "root", own=SAN_DER)
    case("san_constructed_7", ["leaf_san_constructed_7"], "root", own=SAN_DER)
    case("san_constructed_8", ["leaf_san_constructed_8"], "root")
    case("san_constructed_types", ["leaf_san_constructed_types"], "root")
    # Review G1: an entry the build cannot read because of its own signature algorithm.
    case("anchor_under_p384", ["leaf_under_issuing"], "inter_under_p384",
         own="the entry's own signature is ecdsa-with-SHA384 and is not judged (RFC 5280 clause 6.1)")
    case("anchor_under_p384_sent", ["leaf_under_issuing", "inter_under_p384"], "p384_root", own="the policy: the two curves; OpenSSL has others")
    # Key usage and extended key usage, held to OpenSSL's sslserver purpose.
    case("ku_absent", ["leaf_ku_absent"], "root")
    case("ku_both", ["leaf_ku_both"], "root")
    case("ku_agreement", ["leaf_ku_agreement"], "root",
         own="RFC 5246 clause 7.4.2: an ECDHE_ECDSA key MUST be allowed to sign; OpenSSL's sslserver purpose takes keyAgreement")
    case("ku_certsign", ["leaf_ku_certsign"], "root")
    case("ku_nonrepudiation", ["leaf_ku_nonrepudiation"], "root")
    case("eku_absent", ["leaf_eku_absent"], "root")
    case("eku_server", ["leaf_eku_server"], "root")
    case("eku_last", ["leaf_eku_last"], "root")
    case("eku_any", ["leaf_eku_any"], "root")
    case("eku_client", ["leaf_eku_client"], "root")
    case("anchor_root_no_certsign", ["leaf_under_root_no_certsign"], "root_no_certsign")

    times = {
        "NOW": epoch(NOW),
        "NOT_BEFORE": epoch(NOT_BEFORE),
        "NOT_AFTER": epoch(NOT_AFTER),
        "EXPIRED_FROM": epoch(datetime.datetime(2025, 1, 1, tzinfo=UTC)),
        "EXPIRED_AT": epoch(expired),
        "FUTURE_FROM": epoch(datetime.datetime(2027, 1, 1, tzinfo=UTC)),
        "LEAP_END": epoch(leap),
        "UTC_FIRST": epoch(first),
        "UTC_LAST": epoch(last_utc),
        "GENERALIZED_FIRST": epoch(datetime.datetime(2050, 1, 1, tzinfo=UTC)),
        "FOREVER": epoch(forever),
        "CENTURY_FROM": epoch(century),
        "CENTURY_UNTIL": epoch(leap_century),
    }
    return c, cases, shapes + [{"wild": wild}], times


# ---- OpenSSL ----
def pem(der: bytes) -> bytes:
    """The octets as they are between the PEM lines: OpenSSL reads them itself, or says that it cannot."""
    text = base64.b64encode(der).decode("ascii")
    lines = [text[at:at + 64] for at in range(0, len(text), 64)]
    return ("-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n").encode("ascii")


def openssl_verify(tmp: Path, chain: list[bytes], anchor: bytes, at: int | None, host: str | None = None, strict: bool = False) -> tuple[bool, str]:
    """`openssl verify` of a leaf with the rest of the message as untrusted certificates and the anchor as the one trusted,
    for the purpose of a TLS server; `strict` adds -x509_strict."""
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / "anchor.pem").write_bytes(pem(anchor))
    (tmp / "leaf.pem").write_bytes(pem(chain[0]))
    (tmp / "rest.pem").write_bytes(b"".join(pem(der) for der in chain[1:]))
    command = ["openssl", "verify", "-partial_chain", "-purpose", "sslserver", "-trusted", str(tmp / "anchor.pem")]
    if strict:
        command.append("-x509_strict")
    command += ["-attime", str(at)] if at is not None else ["-no_check_time"]
    if len(chain) > 1:
        command += ["-untrusted", str(tmp / "rest.pem")]
    if host is not None:
        command += ["-verify_hostname", host]
    done = subprocess.run(command + [str(tmp / "leaf.pem")], capture_output=True, text=True, check=False)
    lines = [line.strip() for line in (done.stdout + done.stderr).splitlines() if line.strip()]
    said = " ".join(line for line in lines if line.startswith("error ") and "verification failed" not in line)
    if done.returncode != 0 and not said:
        said = (lines[0] if lines else "failed").replace(str(tmp) + "/", "")[:100]
    return done.returncode == 0, said or "OK"


def ask_openssl(tmp: Path, c: dict[str, bytes], cases: list[dict], shapes: list[dict]) -> None:
    wild = shapes[-1]["wild"]
    for case in cases:
        valid, said = openssl_verify(tmp, [c[n] for n in case["chain"]], c[case["anchor"]], epoch(NOW) if case["time"] else None)
        case["openssl"], case["said"] = int(valid), said
        valid, said = openssl_verify(tmp, [c[n] for n in case["chain"]], c[case["anchor"]], epoch(NOW) if case["time"] else None, strict=True)
        case["strict"], case["said_strict"] = int(valid), said
    for row in shapes[:-1]:
        valid, said = openssl_verify(tmp, [c[row["name"]]], c["root"], epoch(NOW), row["host"])
        row["openssl"], row["said"] = int(valid), said
    for row in wild:
        valid, said = openssl_verify(tmp, [c[row["cert"]]], c["root"], epoch(NOW), row["host"])
        row["openssl"], row["said"] = int(valid), said


# ---- the header ----
def c_array(key_name: str, der: bytes) -> str:
    lines = [f"static const uint8_t TLSFX_{key_name.upper()}[{len(der)}] = {{"]
    for at in range(0, len(der), 24):
        lines.append("    " + " ".join(f"0x{b:02X}," for b in der[at:at + 24]))
    lines.append("};")
    return "\n".join(lines) + "\n"


def c_string(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def header(c: dict[str, bytes], cases: list[dict], shapes: list[dict], times: dict[str, int], sgp26: dict[str, bytes]) -> str:
    wild = shapes[-1]["wild"]
    out = [C_HEADER + "/*\n * Made by tools/vectors/tls_policy.py (its docstring says how, and how to ask OpenSSL again about this file as kept).\n"
           " * The keys of this PKI were made for this file and written nowhere. Not edited by hand.\n */\n"]
    for key, value in times.items():
        out.append(f"#define TLSFX_{key} INT64_C({value})\n")
    out.append(f"#define TLSFX_HOST {c_string(HOST)}\n#define TLSFX_OTHER_HOST {c_string(OTHER)}\n#define TLSFX_EIM_ID {c_string(EIM_ID)}\n")
    out.append("\n/* The SGP.26 test certificates of an eIM's TLS server and of their CI, Variant O, as the workspace has them. */\n")
    for key, value in sgp26.items():
        out.append(c_array(key, value))
    out.append("\n/* The test PKI. */\n")
    for key, value in c.items():
        out.append(c_array(key, value))
    out.append("\n/*\n * The path cases: the Certificate message, the anchor, whether the time is given, and what OpenSSL said of the path:\n"
               " * 1 valid, 0 not valid (-partial_chain -purpose sslserver -attime; the second column with -x509_strict as well). `own` is\n"
               " * 1 where the case holds a rule of the policy's own, for which OpenSSL is not followed.\n */\n")
    out.append("#define TLSFX_CHAIN_MAX 5\n")
    out.append("typedef struct {\n    const char *name;\n    struct {\n        const uint8_t *der;\n        size_t len;\n    } chain[TLSFX_CHAIN_MAX];\n"
               "    unsigned chain_len;\n    const uint8_t *anchor;\n    size_t anchor_len;\n    int time;\n    int openssl;\n    int openssl_strict;\n"
               "    int own;\n} tlsfx_case;\n")
    out.append("enum {\n" + "".join(f"    TLSFX_CASE_{case['name'].upper()},\n" for case in cases) + "    TLSFX_CASES\n};\n")
    out.append("static const tlsfx_case TLSFX_CASE[TLSFX_CASES] = {\n")
    for case in cases:
        chain = ", ".join(f"{{ TLSFX_{n.upper()}, sizeof(TLSFX_{n.upper()}) }}" for n in case["chain"])
        anchor = case["anchor"].upper()
        why = f" own: {case['own']};" if case["own"] else ""
        strict = "" if case["said_strict"] == case["said"] else f"; with -x509_strict: {case['said_strict']}"
        out.append(f"    /*{why} OpenSSL: {case['said']}{strict} */\n")
        out.append(f"    {{ {c_string(case['name'])}, {{ {chain} }}, {len(case['chain'])}, TLSFX_{anchor}, sizeof(TLSFX_{anchor}), "
                   f"{int(case['time'])}, {case['openssl']}, {case['strict']}, {int(bool(case['own']))} }},\n")
    out.append("};\n")
    out.append("\n/*\n * The leaf shapes of the policy, all under TLSFX_ROOT, and what OpenSSL said of each against TLSFX_HOST\n"
               " * (-verify_hostname): 1 the name matches, 0 it does not. `ask` is 0 where its rules are not those of RFC 2818 clause 3.1.\n */\n")
    out.append("typedef struct {\n    const char *name;\n    const char *what;\n    const uint8_t *der;\n    size_t len;\n    int openssl;\n    int ask;\n} tlsfx_shape;\n")
    out.append("enum {\n" + "".join(f"    TLSFX_{row['name'].upper()}_ROW,\n" for row in shapes[:-1]) + "    TLSFX_SHAPES\n};\n")
    out.append("static const tlsfx_shape TLSFX_SHAPE[TLSFX_SHAPES] = {\n")
    for row in shapes[:-1]:
        n = row["name"].upper()
        out.append(f"    /* OpenSSL: {row['said']} */\n")
        out.append(f"    {{ {c_string(row['name'])}, {c_string(row['what'])}, TLSFX_{n}, sizeof(TLSFX_{n}), {row['openssl']}, {int(row['ask'])} }},\n")
    out.append("};\n")
    out.append("\n/*\n * RFC 2818 clause 3.1 on wildcards: a leaf whose only dNSName is `pattern`, the host, whether it matches, and what\n"
               " * OpenSSL said (`ask` 0 where the row is a decision of ours or its rules differ).\n */\n")
    out.append("typedef struct {\n    const char *pattern;\n    const char *host;\n    const uint8_t *der;\n    size_t len;\n    int matches;\n"
               "    const char *why;\n    int openssl;\n    int ask;\n} tlsfx_wildcard;\n")
    out.append("static const tlsfx_wildcard TLSFX_WILDCARD[] = {\n")
    for row in wild:
        n = row["cert"].upper()
        out.append(f"    /* OpenSSL: {row['said']} */\n")
        out.append(f"    {{ {c_string(row['pattern'])}, {c_string(row['host'])}, TLSFX_{n}, sizeof(TLSFX_{n}), {int(row['matches'])}, "
                   f"{c_string(row['why'])}, {row['openssl']}, {int(row['ask'])} }},\n")
    out.append("};\n")
    return "".join(out)


def read_sgp26(folder: Path) -> dict[str, bytes]:
    out = {}
    for key, path in (("sgp26_leaf_nist", "EIM_tls-dptls/CERT_S_EIM_TLS_NIST.der"), ("sgp26_leaf_brp", "EIM_tls-dptls/CERT_S_EIM_TLS_BRP.der"),
                      ("sgp26_ci_nist", "CI/CERT_CI_SIG_NIST.der"), ("sgp26_ci_brp", "CI/CERT_CI_SIG_BRP.der")):
        out[key] = (folder / path).read_bytes()
    for curve in ("nist", "brp"):
        leaf = x509.load_der_x509_certificate(out[f"sgp26_leaf_{curve}"])
        key = spki(leaf.public_key())
        assert key in out[f"sgp26_leaf_{curve}"]
        out[f"sgp26_leaf_{curve}_spki"] = key
    return out


def sgp26_times(sgp26: dict[str, bytes]) -> dict[str, int]:
    leaf = x509.load_der_x509_certificate(sgp26["sgp26_leaf_nist"])
    other = x509.load_der_x509_certificate(sgp26["sgp26_leaf_brp"])
    return {"SGP26_NIST_FROM": epoch(leaf.not_valid_before_utc), "SGP26_NIST_UNTIL": epoch(leaf.not_valid_after_utc),
            "SGP26_BRP_FROM": epoch(other.not_valid_before_utc), "SGP26_BRP_UNTIL": epoch(other.not_valid_after_utc)}


# ---- a header as kept: OpenSSL asked again ----
def check(path: Path, tmp: Path) -> int:
    text = path.read_text(encoding="utf-8")
    arrays = {m.group(1): bytes(int(b, 16) for b in re.findall(r"0x([0-9A-F]{2}),", m.group(2)))
              for m in re.finditer(r"static const uint8_t (TLSFX_\w+)\[\d+\] = \{(.*?)\};", text, re.S)}
    now = int(re.search(r"#define TLSFX_NOW INT64_C\((-?\d+)\)", text).group(1))
    rows = re.findall(r'\{ "(\w+)", \{ (.*?) \}, (\d+), (TLSFX_\w+), sizeof\(\w+\), (\d), (-?\d), (-?\d), (\d) \},', text)
    wrong = 0
    for case_name, chain, count, anchor, time, recorded, recorded_strict, _own in rows:
        names = re.findall(r"\{ (TLSFX_\w+), sizeof", chain)
        assert len(names) == int(count)
        for strict, kept in ((False, recorded), (True, recorded_strict)):
            valid, said = openssl_verify(tmp, [arrays[n] for n in names], arrays[anchor], now if time == "1" else None, strict=strict)
            if int(valid) != int(kept):
                wrong += 1
                print(f"{case_name}{' (strict)' if strict else ''}: the header says OpenSSL {kept}, OpenSSL says {int(valid)} ({said})")
    names = re.findall(r'\{ "(shape_\w+)", ".*?", (TLSFX_\w+), sizeof\(\w+\), (-?\d), (\d) \},', text)
    host = re.search(r'#define TLSFX_HOST "(.*?)"', text).group(1)
    for shape_name, array, recorded, _ask in names:
        valid, said = openssl_verify(tmp, [arrays[array]], arrays["TLSFX_ROOT"], now, host)
        if int(valid) != int(recorded):
            wrong += 1
            print(f"{shape_name}: the header says OpenSSL {recorded}, OpenSSL says {int(valid)} ({said})")
    wild = re.findall(r'\{ "([^"]*)", "([^"]*)", (TLSFX_WILD_\d+), sizeof\(\w+\), (\d), ".*?", (-?\d), (\d) \},', text)
    for pattern, wild_host, array, _matches, recorded, _ask in wild:
        valid, said = openssl_verify(tmp, [arrays[array]], arrays["TLSFX_ROOT"], now, wild_host)
        if int(valid) != int(recorded):
            wrong += 1
            print(f"{pattern} against {wild_host}: the header says OpenSSL {recorded}, OpenSSL says {int(valid)} ({said})")
    print(f"{path.name}: {len(rows)} path cases, {len(names)} leaf shapes and {len(wild)} wildcard rows asked of OpenSSL again, {wrong} differ")
    return 1 if wrong else 0


def main() -> int:
    arguments = sys.argv[1:]
    options = {"--sgp26": str(SGP26), "--tmp": str(ROOT / "build" / "tmp" / "tls_policy_fixtures")}
    for option in list(options):
        if option in arguments:
            at = arguments.index(option)
            options[option] = arguments[at + 1]
            del arguments[at:at + 2]
    if len(arguments) != 2 or arguments[0] not in ("make", "check"):
        print(__doc__, file=sys.stderr)
        return 2
    tmp = Path(options["--tmp"])
    if arguments[0] == "check":
        return check(Path(arguments[1]), tmp)
    sgp26 = read_sgp26(Path(options["--sgp26"]))
    c, cases, shapes, times = build()
    times.update(sgp26_times(sgp26))
    ask_openssl(tmp, c, cases, shapes)
    Path(arguments[1]).write_text(header(c, cases, shapes, times, sgp26), encoding="utf-8")
    asked = [case for case in cases if not case["own"]]
    print(f"{arguments[1]}: {len(c)} certificates and keys, {len(cases)} path cases ({len(asked)} held to OpenSSL: "
          f"{sum(case['openssl'] == 1 for case in asked)} valid, {sum(case['openssl'] == 0 for case in asked)} not valid), "
          f"{len(shapes) - 1} leaf shapes, {len(shapes[-1]['wild'])} wildcard rows")
    for case in cases:
        if case["own"]:
            print(f"  own rule: {case['name']}: OpenSSL said {case['said']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
