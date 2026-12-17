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

"""Vectors for tests/test_rsp_pki.c: the RSP certificates and signatures of core/src/rsp_pki.c.

Usage:
    rsp_pki.py make tests/vectors/rsp_pki.inc     writes the include file
    rsp_pki.py check tests/vectors/rsp_pki.inc    makes it again and says whether the kept file is the same

It needs Python's cryptography from version 43 on (deterministic signatures) and the openssl command (the orders of the
curves, a point on brainpoolP192r1, one verification). URDOS_SGP26_CERTS and URDOS_TEST_IDENTITY name the two folders
it reads when they are not where this machine has them.

What is in the file, and where each part comes from:

- The SGP.26 test certificates, as they ship (SGP.26 v3.0.2, Variant O: the chain of SGP.22 version 2, a CI and the
  certificates it issued; and Variants A, B and C, the chains of version 3, which a card of version 2.7 refuses).
  What the card has to take out of a certificate is read with Python's cryptography.
- The two kinds of invalid certificate SGP.26 v1.5 clause 4.2 defines and this machine has no files of, made the way
  the clause makes them: the valid certificate with octets of its signature replaced, and a certificate for a key on
  a 192-bit curve signed with the SGP.26 CI key.
- Certificates under a test CI made here, each wrong in one way, with the verdict the card has to give.
- Signatures made by cryptography under SGP.26 keys, for the card to verify, and the ones that must not verify.
- Deterministic signatures (FIPS 186-5 clause 6.3.2) under the card's test keys: cryptography's deterministic mode,
  and for each one r computed again here from Appendix A.3.3 with Python's hmac. RFC 6979 is not in the library, so
  its Appendix A.2.5 is not used.

Nothing is random: keys made here come from SHA-256 of a label, and every signature is deterministic, so the file is
the same on every run.
"""
import hashlib
import hmac
import os
import subprocess
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import frp256v1  # noqa: E402  FRP256V1 by the second implementation (A94)

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

# The SGP.26 files ("Valid Test Cases" below it) and the card's test identity (CERT_EUICC_SIG_*.der, SK_EUICC_SIG_*.pem).
SGP26 = Path(os.environ.get("URDOS_SGP26_CERTS") or "/nonexistent/URDOS_SGP26_CERTS")
IDENTITY = Path(os.environ.get("URDOS_TEST_IDENTITY") or "/nonexistent/URDOS_TEST_IDENTITY")
VALID = SGP26 / "Valid Test Cases"

P256 = ec.SECP256R1()
BRP = ec.BrainpoolP256R1()
CURVE_NAME = {"secp256r1": "URDOS_RSP_CURVE_P256", "brainpoolP256r1": "URDOS_RSP_CURVE_BRAINPOOL_P256R1"}
OPENSSL_NAME = {"secp256r1": "prime256v1", "brainpoolP256r1": "brainpoolP256r1"}
ROLE_ARC = {"CI": 0, "EUICC": 1, "EUM": 2, "DP_TLS": 3, "DP_AUTH": 4, "DP_PB": 5, "DS_TLS": 6, "DS_AUTH": 7}
VERIFIED_ROLES = ("DP_AUTH", "DP_PB", "DS_AUTH")
ID_RSP_ROLE = "2.23.146.1.2.1"


# ---- DER, by ITU-T X.690 (02/2021) clauses 8.1.2, 8.1.3, 8.3, 8.6 and 8.19 ----

def tlv(tag, content):
    tag = bytes([tag]) if isinstance(tag, int) else bytes(tag)
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        octets = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(octets)]) + octets
    return tag + length + bytes(content)


def seq(*members):
    return tlv(0x30, b"".join(members))


def integer(value):
    n = max(1, (value.bit_length() + 8) // 8)
    return tlv(0x02, value.to_bytes(n, "big"))


def oid_content(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    subs = [arcs[0] * 40 + arcs[1]] + arcs[2:]
    out = bytearray()
    for sub in subs:
        groups = [sub & 0x7F]
        sub >>= 7
        while sub:
            groups.append(0x80 | (sub & 0x7F))
            sub >>= 7
        out += bytes(reversed(groups))
    return bytes(out)


def oid(dotted):
    return tlv(0x06, oid_content(dotted))


def octets(content):
    return tlv(0x04, content)


def bits(content, unused=0):
    return tlv(0x03, bytes([unused]) + content)


def boolean(value):
    return tlv(0x01, b"\xFF" if value else b"\x00")


def utf8(text):
    return tlv(0x0C, text.encode())


def utctime(text):
    return tlv(0x17, text.encode())


def name(*attributes):
    """A Name of one attribute per RDN: (dotted OID, text)."""
    return seq(*[tlv(0x31, seq(oid(a), utf8(v))) for a, v in attributes])


# ---- keys ----

def scalar(label, bits_):
    """A private key from a label: SHA-256 in counter mode, cut below the order's length, never zero."""
    stream = b""
    counter = 0
    while len(stream) * 8 < bits_:
        stream += hashlib.sha256(b"urdos rsp_pki vectors|" + label.encode() + bytes([counter])).digest()
        counter += 1
    return (int.from_bytes(stream, "big") >> (len(stream) * 8 - bits_)) | 1


def key(label, curve=P256):
    return ec.derive_private_key(scalar(label, curve.key_size - 2), curve)


def point(public):
    return public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def spki(public):
    return public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def sha1_id(public_point):
    """RFC 5280 clause 4.2.1.2 method (1): SHA-1 of the subjectPublicKey bits."""
    return hashlib.sha1(public_point).digest()


def order(curve):
    """The order of the base point, as OpenSSL prints it for the named curve."""
    out = subprocess.run(["openssl", "ecparam", "-name", OPENSSL_NAME[curve.name], "-param_enc", "explicit", "-text", "-noout"],
                         check=True, capture_output=True, text=True).stdout
    lines = out.split("Order:")[1].split("Cofactor")[0]
    return int("".join(lines.split()).replace(":", ""), 16)


ORDER = {}


def load_private(path):
    return serialization.load_pem_private_key(Path(path).read_bytes(), None)


def sign_der(private, message, digest=None):
    return private.sign(message, ec.ECDSA(digest or hashes.SHA256(), deterministic_signing=True))


def raw_signature(der):
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


# ---- FIPS 186-5 Appendix A.3.3, for the cross-check of r ----

def secret_number(d, digest, n):
    """The per-message secret number, and how many candidates were not in 1 to n - 1 before it."""
    seed = d.to_bytes(32, "big") + (int.from_bytes(digest, "big") % n).to_bytes(32, "big")   # steps 1.1 to 1.3
    k_ = b"\x00" * 32                                                                           # 1.4
    v = b"\x01" * 32                                                                            # 1.5
    k_ = hmac.new(k_, v + b"\x00" + seed, hashlib.sha256).digest()                              # 1.6
    v = hmac.new(k_, v, hashlib.sha256).digest()                                                # 1.7
    k_ = hmac.new(k_, v + b"\x01" + seed, hashlib.sha256).digest()                              # 1.8
    v = hmac.new(k_, v, hashlib.sha256).digest()                                                # 1.9
    refused = 0
    while True:
        v = hmac.new(k_, v, hashlib.sha256).digest()                                            # 4.2 (nlen is 256: one output)
        k = int.from_bytes(v, "big")                                                            # 4.3
        if 0 < k < n:                                                                           # 4.4
            return k, refused
        refused += 1
        k_ = hmac.new(k_, v + b"\x00", hashlib.sha256).digest()                                 # 4.5
        v = hmac.new(k_, v, hashlib.sha256).digest()                                            # 4.6


def r_of(k, curve, n):
    """Clause 6.4.1 steps 5 to 8: the x coordinate of [k]G, modulo n. The point is computed by cryptography."""
    return ec.derive_private_key(k, curve).public_key().public_numbers().x % n


# ---- certificates made here ----

ECDSA_SHA256 = seq(oid("1.2.840.10045.4.3.2"))
CE = "2.5.29."


def ext(arc, critical, value, explicit_false=False):
    members = [oid(CE + str(arc) if isinstance(arc, int) else arc)]
    if critical:
        members.append(boolean(True))
    elif explicit_false:
        members.append(boolean(False))
    members.append(octets(value))
    return seq(*members)


def crl_points(host):
    """RFC 5280 clause 4.2.1.13: two DistributionPoints, each a fullName of one URI."""
    def one(uri):
        return seq(tlv(0xA0, tlv(0xA0, tlv(0x86, uri.encode()))))
    return seq(one("http://%s/CRL-1.crl" % host), one("http://%s/CRL-2.crl" % host))


class Shape:
    """A certificate of an RSP server as SGP.22 v2.7 Table 13 has it; a case changes members before it is built."""

    def __init__(self, ci, subject_key, role="DP_AUTH"):
        self.ci = ci
        self.signer = ci.private
        self.version = 2
        self.serial = 0x0100
        self.issuer = ci.subject
        self.subject = name(("2.5.4.10", "RSP Test"), ("2.5.4.3", "Test SM-DP+ example.test"))
        self.not_before = "250101000000Z"
        self.not_after = "450101000000Z"
        self.spki = spki(subject_key.public_key())
        self.tbs_algorithm = ECDSA_SHA256
        self.algorithm = ECDSA_SHA256
        self.digest = None
        own = sha1_id(point(subject_key.public_key()))
        self.extensions = [
            ("aki", ext(35, False, seq(tlv(0x80, ci.key_id)))),
            ("ski", ext(14, False, octets(own))),
            ("san", ext(17, False, seq(tlv(0x88, oid_content("2.999.10"))))),
            ("ku", ext(15, True, bits(b"\x80", 7))),
            ("cp", ext(32, True, seq(seq(oid(ID_RSP_ROLE + "." + str(ROLE_ARC[role])))))),
            ("crl", ext(31, False, crl_points("ci.example.test"))),
        ]
        self.after_signing = None
        self.trailing = b""

    def replace(self, which, extension):
        self.extensions = [(n, extension if n == which else e) for n, e in self.extensions]
        return self

    def drop(self, which):
        self.extensions = [(n, e) for n, e in self.extensions if n != which]
        return self

    def add(self, which, extension):
        self.extensions.append((which, extension))
        return self

    def tbs(self):
        members = []
        if self.version is not None:
            members.append(tlv(0xA0, integer(self.version)))
        members += [integer(self.serial), self.tbs_algorithm, self.issuer, seq(utctime(self.not_before), utctime(self.not_after)),
                    self.subject, self.spki]
        if self.extensions is not None:
            members.append(tlv(0xA3, seq(*[e for _, e in self.extensions])))
        return seq(*members)

    def der(self):
        tbs = self.tbs()
        signature = sign_der(self.signer, tbs, self.digest)
        if self.after_signing:
            tbs, signature = self.after_signing(tbs, signature)
        return seq(tbs, self.algorithm, bits(signature)) + self.trailing


class TestCi:
    def __init__(self, label, curve):
        self.private = key(label, curve)
        self.curve = curve
        self.point = point(self.private.public_key())
        self.key_id = sha1_id(self.point)
        self.subject = name(("2.5.4.10", "RSP Test"), ("2.5.4.3", "Test CI example.test " + label))

    def certificate(self):
        """CERT.CI.ECDSA as SGP.22 v2.7 Table 10 has it, self-signed: what cryptography and OpenSSL verify the others under."""
        extensions = [
            ext(14, False, octets(self.key_id)),
            ext(19, True, seq(boolean(True))),
            ext(32, True, seq(seq(oid(ID_RSP_ROLE + ".0")))),
            ext(15, True, bits(b"\x06", 1)),
            ext(17, False, seq(tlv(0x88, oid_content("2.999.1")))),
        ]
        tbs = seq(tlv(0xA0, integer(2)), integer(1), ECDSA_SHA256, self.subject, seq(utctime("250101000000Z"), utctime("450101000000Z")),
                  self.subject, spki(self.private.public_key()), tlv(0xA3, seq(*extensions)))
        return seq(tbs, ECDSA_SHA256, bits(sign_der(self.private, tbs)))


def fake_rsa_spki():
    """An rsaEncryption key that is none: 2048 bits from a hash, odd. The card stops at the algorithm."""
    modulus = b""
    for i in range(8):
        modulus += hashlib.sha256(b"urdos rsp_pki vectors|rsa" + bytes([i])).digest()
    modulus = bytes([modulus[0] | 0x80]) + modulus[1:-1] + bytes([modulus[-1] | 1])
    public = seq(integer(int.from_bytes(modulus, "big")), integer(65537))
    return seq(seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, b"")), bits(public))


def openssl_public_point(dotted_curve, private_scalar, size):
    """The public point of a private key on a curve cryptography has not: OpenSSL computes it from an ECPrivateKey (RFC 5915)."""
    sk = seq(integer(1), octets(private_scalar.to_bytes(size, "big")), tlv(0xA0, oid(dotted_curve)))
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "sk.der"
        path.write_bytes(sk)
        out = subprocess.run(["openssl", "ec", "-inform", "der", "-in", str(path), "-pubout", "-outform", "der"], check=True,
                             capture_output=True).stdout
    return out  # a SubjectPublicKeyInfo


def replace_tail(signature_der, count, label):
    """SGP.26 v1.5 clause 4.2.1.1: "Few bytes of the generated signatures ... have been manually changed": the last `count` octets of s."""
    stream = hashlib.sha256(b"urdos rsp_pki vectors|" + label.encode()).digest()
    tail = bytes(a if a != b else a ^ 0x5A for a, b in zip(stream[:count], signature_der[-count:]))
    return signature_der[:-count] + tail


def with_signature(der, change):
    """The certificate `der` with its signature BIT STRING's content (after the unused-bits octet) passed through `change`."""
    certificate = x509.load_der_x509_certificate(der)
    tbs = certificate.tbs_certificate_bytes
    return seq(tbs, ECDSA_SHA256, bits(change(certificate.signature)))


# ---- output ----

class Out:
    def __init__(self):
        self.lines = []
        self.blobs = {}

    def blob(self, symbol, data):
        if symbol in self.blobs:
            assert self.blobs[symbol] == data, symbol
            return symbol
        self.blobs[symbol] = data
        self.lines.append("static const uint8_t %s[] = {" % symbol)
        if not data:
            self.lines.append("    0x00 /* no octets: the length beside it is 0 */")
        for i in range(0, len(data), 20):
            self.lines.append("    " + " ".join("0x%02X," % b for b in data[i:i + 20]))
        self.lines.append("};")
        return symbol

    def text(self, line=""):
        self.lines.append(line)


def c_name(text):
    return "".join(ch if ch.isalnum() else "_" for ch in text).upper()


def build():
    out = Out()
    summary = []
    for curve in (P256, BRP):
        ORDER[curve.name] = order(curve)

    out.text(C_HEADER + "/*")
    out.text(" * Generated by tools/vectors/rsp_pki.py: do not edit. Vectors of tests/test_rsp_pki.c (see the script for the source of each).")
    out.text(" */")

    # ---- the CI keys the card of the tests holds ----
    sgp26_ci = {}
    trusted = []
    for tag, curve in (("NIST", P256), ("BRP", BRP)):
        certificate = x509.load_der_x509_certificate((VALID / "Variant O" / "CI" / ("CERT_CI_SIG_%s.der" % tag)).read_bytes())
        key_id = certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
        sgp26_ci[tag] = (certificate, key_id)
        trusted.append(("SGP26_CI_" + tag, curve, key_id, point(certificate.public_key())))
    test_ci = {"NIST": TestCi("ci nist", P256), "BRP": TestCi("ci brp", BRP)}
    for tag in ("NIST", "BRP"):
        trusted.append(("TEST_CI_" + tag, test_ci[tag].curve, test_ci[tag].key_id, test_ci[tag].point))
    index_of = {n: i for i, (n, _, _, _) in enumerate(trusted)}
    out.text()
    out.text("/* The CI public keys held: SGP.26 Variant O for both curves, and the test CI of this script for both. */")
    for n, curve, key_id, pt in trusted:
        out.blob("V_%s_ID" % n, key_id)
    out.text("static const urdos_rsp_ci_key V_TRUSTED[] = {")
    for n, curve, key_id, pt in trusted:
        out.text("    { V_%s_ID, %d, { %s, { %s } } }," % (n, len(key_id), CURVE_NAME[curve.name], " ".join("0x%02X," % b for b in pt)))
    out.text("};")

    certificates = []   # (name, der, role asked, verdict, ci index or -1, expectations or None, note)

    def expect(der):
        """What the card takes out of a certificate, read by cryptography."""
        certificate = x509.load_der_x509_certificate(der)
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        ids = san.get_values_for_type(x509.RegisteredID)
        assert len(ids) == 1
        return {
            "curve": CURVE_NAME[certificate.public_key().curve.name],
            "point": point(certificate.public_key()),
            "oid": oid_content(ids[0].dotted_string),
            "ski": certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest,
            "aki": certificate.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier,
        }

    def add(label, der, role, verdict, ci=None, note="", like=None):
        """`like`: a certificate with the same key, OID and identifiers that cryptography reads, for one it does not (an encoding that is not DER)."""
        expectations = None
        if verdict == "OK":
            try:
                expectations = expect(der)
            except (ValueError, x509.DuplicateExtension):
                assert like is not None, label
                expectations = expect(like)
        certificates.append((label, der, role, verdict, index_of[ci] if ci else -1, expectations, note))

    # ---- SGP.26 as it ships ----
    def policy_of(der):
        certificate = x509.load_der_x509_certificate(der)
        try:
            policies = certificate.extensions.get_extension_for_class(x509.CertificatePolicies)
        except x509.ExtensionNotFound:
            return None, None
        return [p.policy_identifier.dotted_string for p in policies.value], policies.critical

    variant_o = [
        ("DP_AUTH", "SM-DP+/SM_DPauth/CERT_S_SM_DPauth_VARO_SIG_%s.der"),
        ("DP_AUTH", "SM-DP+/SM_DPauth/CERT_S_SM_DP2auth_VARO_SIG_%s.der"),
        ("DP_PB", "SM-DP+/SM_DPpb/CERT_S_SM_DPpb_VARO_SIG_%s.der"),
        ("DP_PB", "SM-DP+/SM_DPpb/CERT_S_SM_DP2pb_VARO_SIG_%s.der"),
        ("DS_AUTH", "SM-DS/SM_DSauth/CERT_S_SM_DSauth_VARO_SIG_%s.der"),
    ]
    count_valid = 0
    for tag in ("NIST", "BRP"):
        for role, pattern in variant_o:
            path = VALID / "Variant O" / (pattern % tag)
            der = path.read_bytes()
            policies, critical = policy_of(der)
            assert policies == [ID_RSP_ROLE + "." + str(ROLE_ARC[role])] and critical, path
            # cryptography's own check of issuer name and signature under the SGP.26 CI certificate
            x509.load_der_x509_certificate(der).verify_directly_issued_by(sgp26_ci[tag][0])
            label = "SGP26_" + c_name(path.stem.replace("CERT_S_SM_", "").replace("_VARO_SIG", ""))
            for asked in VERIFIED_ROLES:
                if asked == role:
                    add(label, der, asked, "OK", "SGP26_CI_" + tag, "SGP.26 Variant O, as it ships")
                    count_valid += 1
                else:
                    add(label, der, asked, "ROLE", note="SGP.26 Variant O, asked as another role")
    summary.append("SGP.26 Variant O server certificates accepted in their own role: %d (each also asked as the two other roles)" % count_valid)

    # The certificates of the other five roles of Annex H: each is refused, and the first reason on the card's list is the verdict.
    others = [
        ("CI", "CI/CERT_CI_SIG_%s.der", "EXTENSION_MISSING", "CERT.CI.ECDSA: no authority key identifier (Table 10)"),
        ("EUM", "EUM/CERT_EUM_SIG_%s.der", "CRITICAL_UNKNOWN", "CERT.EUM.ECDSA: critical name constraints (Table 12)"),
        ("EUICC", "eUICC/CERT_EUICC_SIG_%s.der", "EXTENSION_MISSING", "CERT.EUICC.ECDSA: no subject alternative name (Table 11)"),
        ("DP_TLS", "SM-DP+/SM_DPtls/CERT_S_SM_DP_VARO_TLS_%s.der", "CRITICALITY", "CERT.DP.TLS: its policies are not critical (Table 14)"),
        ("DS_TLS", "SM-DS/SM_DStls/CERT_S_SM_DS_VARO_TLS_%s.der", "CRITICALITY", "CERT.DS.TLS: its policies are not critical (Table 16)"),
    ]
    for tag in ("NIST", "BRP"):
        for role, pattern, verdict, note in others:
            der = (VALID / "Variant O" / (pattern % tag)).read_bytes()
            policies, _ = policy_of(der)
            assert policies == [ID_RSP_ROLE + "." + str(ROLE_ARC[role])], (role, policies)
            for asked in VERIFIED_ROLES:
                add("SGP26_%s_%s" % (role, tag), der, asked, verdict, note=note)
    summary.append("SGP.26 Variant O certificates of the five roles an eUICC does not verify: %d, both curves" % len(others))

    # Variants A, B and C: the chains of SGP.22 version 3. Their policies are not the OIDs of v2.7 Annex H.
    count_v3 = 0
    for path in sorted((VALID / "Variants A_B_C").glob("Variant */SM-D*/SM_D*/CERT_S_SM_D*_SIG_*.der")):
        if "auth" not in path.name and "pb" not in path.name:
            continue
        der = path.read_bytes()
        policies, _ = policy_of(der)
        v2 = [ID_RSP_ROLE + "." + str(ROLE_ARC[r]) for r in VERIFIED_ROLES]
        assert policies and not any(p in v2 for p in policies), (path, policies)
        role = "DS_AUTH" if "DSauth" in path.name else ("DP_PB" if "pb" in path.name else "DP_AUTH")
        add("SGP26_" + c_name(path.stem.replace("CERT_S_SM_", "").replace("_SIG", "")), der, role, "ROLE",
            note="SGP.26 Variant %s (SGP.22 version 3): policies %s" % (path.parts[-4][-1], " ".join(policies)))
        count_v3 += 1
    summary.append("SGP.26 Variants A, B, C server certificates (version 3 chains), each refused: %d" % count_v3)

    # ---- SGP.26 v1.5 clause 4.2: the invalid cases, made as the clause makes them ----
    for tag, count in (("NIST", 10), ("BRP", 8)):
        for role, pattern in (("DP_AUTH", "SM-DP+/SM_DPauth/CERT_S_SM_DPauth_VARO_SIG_%s.der"), ("DP_PB", "SM-DP+/SM_DPpb/CERT_S_SM_DPpb_VARO_SIG_%s.der"),
                              ("DS_AUTH", "SM-DS/SM_DSauth/CERT_S_SM_DSauth_VARO_SIG_%s.der")):
            good = (VALID / "Variant O" / (pattern % tag)).read_bytes()
            bad = with_signature(good, lambda s, c=count, l=role + tag: replace_tail(s, c, l))
            assert bad != good and len(bad) == len(good)
            try:
                x509.load_der_x509_certificate(bad).verify_directly_issued_by(sgp26_ci[tag][0])
                raise AssertionError("an altered signature verified")
            except InvalidSignature:
                pass
            add("SGP26_%s_INV_SIGN_%s" % (role, tag), bad, role, "SIGNATURE",
                note="SGP.26 v1.5 clause 4.2: %d octets of the signature replaced" % count)
    summary.append("SGP.26 v1.5 invalid signature (INV_SIGN) made here: DPauth, DPpb, DSauth, both curves")
    ci_private = {tag: load_private(VALID / "Variant O" / "CI" / ("SK_CI_SIG_%s.pem" % tag)) for tag in ("NIST", "BRP")}

    class Sgp26Ci:
        def __init__(self, tag):
            self.private = ci_private[tag]
            self.key_id = sgp26_ci[tag][1]
            self.subject = sgp26_ci[tag][0].subject.public_bytes()
    for tag, curve_label, make_spki in (
            ("NIST", "NIST192", lambda: spki(ec.derive_private_key(scalar("inv curve nist", 190), ec.SECP192R1()).public_key())),
            ("BRP", "BRP192", lambda: openssl_public_point("1.3.36.3.3.2.8.1.1.3", scalar("inv curve brp", 190), 24))):
        for role in VERIFIED_ROLES:
            shape = Shape(Sgp26Ci(tag), key("placeholder"), role)
            shape.spki = make_spki()
            shape.serial = 900     # SGP.26 v1.5 Table 30
            add("SGP26_%s_INV_CURVE_%s" % (role, curve_label), shape.der(), role, "UNSUPPORTED_CURVE",
                note="SGP.26 v1.5 clause 4.2: a key on a 192-bit curve, signed with the SGP.26 CI key")
    summary.append("SGP.26 v1.5 invalid curve (INV_CURVE) made here: P-192 and brainpoolP192r1, three roles each")

    # ---- under the test CI: each wrong in one way ----
    def case(label, verdict, change=None, role="DP_AUTH", asked=None, tag="NIST", note="", subject_curve=None, ci_expected=True):
        ci = test_ci[tag]
        subject = key("server " + label, subject_curve or ci.curve)
        unchanged = Shape(ci, subject, role).der()
        shape = Shape(ci, subject, role)
        if change:
            shape = change(shape) or shape
        der = shape.der()
        add("T_" + c_name(label), der, asked or role, verdict, ("TEST_CI_" + tag) if verdict == "OK" else None, note, like=unchanged)
        return der

    other_key = key("not the ci")
    role_oid = lambda r: seq(seq(oid(ID_RSP_ROLE + "." + str(ROLE_ARC[r]))))
    good = {}
    for tag in ("NIST", "BRP"):
        for role in VERIFIED_ROLES:
            good[(tag, role)] = case("good %s %s" % (role, tag), "OK", role=role, tag=tag, note="the certificate every case below changes one thing of")
            for asked in VERIFIED_ROLES:
                if asked != role:
                    case("good %s %s" % (role, tag), "ROLE", role=role, asked=asked, tag=tag, note="asked as another role")
    # The certificates under the test CI are what other tools take them for.
    for tag in ("NIST", "BRP"):
        ci_certificate = x509.load_der_x509_certificate(test_ci[tag].certificate())
        for role in VERIFIED_ROLES:
            certificate = x509.load_der_x509_certificate(good[(tag, role)])
            certificate.verify_directly_issued_by(ci_certificate)
            policies = certificate.extensions.get_extension_for_class(x509.CertificatePolicies)
            assert [p.policy_identifier.dotted_string for p in policies.value] == [ID_RSP_ROLE + "." + str(ROLE_ARC[role])] and policies.critical
            usage = certificate.extensions.get_extension_for_class(x509.KeyUsage)
            assert usage.critical and usage.value.digital_signature and not usage.value.key_cert_sign and not usage.value.content_commitment
        with tempfile.TemporaryDirectory() as folder:
            ca = Path(folder) / "ci.pem"
            leaf = Path(folder) / "leaf.pem"
            ca.write_bytes(ci_certificate.public_bytes(serialization.Encoding.PEM))
            leaf.write_bytes(x509.load_der_x509_certificate(good[(tag, "DP_AUTH")]).public_bytes(serialization.Encoding.PEM))
            verdict = subprocess.run(["openssl", "verify", "-CAfile", str(ca), str(leaf)], capture_output=True, text=True)
            assert verdict.returncode == 0, verdict.stderr

    # criticality of the five extensions of the profile (Table 13)
    case("key usage not critical", "CRITICALITY", lambda s: s.replace("ku", ext(15, False, bits(b"\x80", 7))))
    case("policies not critical", "CRITICALITY", lambda s: s.replace("cp", ext(32, False, role_oid("DP_AUTH"))))
    case("authority key id critical", "CRITICALITY", lambda s: s.replace("aki", ext(35, True, seq(tlv(0x80, s.ci.key_id)))))
    case("subject key id critical", "CRITICALITY", lambda s: s.replace("ski", ext(14, True, octets(b"\x11" * 20))))
    case("alternative name critical", "CRITICALITY", lambda s: s.replace("san", ext(17, True, seq(tlv(0x88, oid_content("2.999.10"))))))
    case("key usage critical FALSE written out", "CRITICALITY", lambda s: s.replace("ku", ext(15, False, bits(b"\x80", 7), explicit_false=True)),
         note="critical FALSE encoded (not DER, X.690 clause 11.5): read as not critical")
    case("crl points critical FALSE written out", "OK", lambda s: s.replace("crl", ext(31, False, crl_points("ci.example.test"), explicit_false=True)),
         note="critical FALSE encoded on an extension that is not critical anyway")
    # an extension of the profile that is not there
    for which, label in (("aki", "authority key id"), ("ski", "subject key id"), ("ku", "key usage"), ("cp", "policies"), ("san", "alternative name")):
        case("no " + label, "EXTENSION_MISSING", lambda s, w=which: s.drop(w))
    case("no crl points", "OK", lambda s: s.drop("crl"), note="the sixth extension of Table 13 is not processed: neither asked for nor refused")
    case("no crl points BRP", "OK", lambda s: s.drop("crl"), tag="BRP")

    def no_extensions(s):
        s.extensions = None
    case("no extensions at all", "EXTENSION_MISSING", no_extensions)
    case("subject key id empty", "EXTENSION_MISSING", lambda s: s.replace("ski", ext(14, False, octets(b""))))
    # critical extensions that are not processed
    case("unknown extension critical", "CRITICAL_UNKNOWN", lambda s: s.add("x", ext("2.999.77", True, octets(b"\x01"))))
    case("unknown extension not critical", "OK", lambda s: s.add("x", ext("2.999.77", False, octets(b"\x01"))))
    case("crl points critical", "CRITICAL_UNKNOWN", lambda s: s.replace("crl", ext(31, True, crl_points("ci.example.test"))))
    constraint = seq(tlv(0xA0, seq(tlv(0xA4, name(("2.5.4.10", "RSP Test"))))))
    case("name constraints critical", "CRITICAL_UNKNOWN", lambda s: s.add("nc", ext(30, True, constraint)),
         note="RFC 5280 clause 4.2.1.10: the extension CERT.EUM.ECDSA has; no server certificate has it")
    case("name constraints not critical", "OK", lambda s: s.add("nc", ext(30, False, constraint)))
    eku = seq(oid("1.3.6.1.5.5.7.3.1"))
    case("extended key usage critical", "CRITICAL_UNKNOWN", lambda s: s.add("eku", ext(37, True, eku)))
    case("extended key usage not critical", "OK", lambda s: s.add("eku", ext(37, False, eku)))
    # key usage (RFC 5280 clause 4.2.1.3: bit 0 digitalSignature, 1 nonRepudiation, 4 keyAgreement, 5 keyCertSign, 6 cRLSign)
    case("key usage keyCertSign", "KEY_USAGE", lambda s: s.replace("ku", ext(15, True, bits(b"\x04", 2))))
    case("key usage digitalSignature and keyCertSign", "KEY_USAGE", lambda s: s.replace("ku", ext(15, True, bits(b"\x84", 2))))
    case("key usage digitalSignature and nonRepudiation", "KEY_USAGE", lambda s: s.replace("ku", ext(15, True, bits(b"\xC0", 6))))
    case("key usage keyAgreement", "KEY_USAGE", lambda s: s.replace("ku", ext(15, True, bits(b"\x08", 3))))
    case("key usage digitalSignature and decipherOnly", "KEY_USAGE", lambda s: s.replace("ku", ext(15, True, bits(b"\x80\x80", 7))))
    case("key usage no bit", "KEY_USAGE", lambda s: s.replace("ku", ext(15, True, bits(b"", 0))))
    case("key usage with trailing zero bits", "OK", lambda s: s.replace("ku", ext(15, True, bits(b"\x80\x00", 0))),
         note="digitalSignature with zero bits after it (not DER, X.690 clause 11.2.2): the same value")
    # basic constraints
    case("basic constraints cA", "CA", lambda s: s.add("bc", ext(19, True, seq(boolean(True)))))
    case("basic constraints cA and a path length", "CA", lambda s: s.add("bc", ext(19, True, seq(boolean(True), integer(0)))))
    case("basic constraints a path length alone", "CA", lambda s: s.add("bc", ext(19, True, seq(integer(0)))))
    case("basic constraints cA not critical", "CA", lambda s: s.add("bc", ext(19, False, seq(boolean(True)))))
    case("basic constraints empty critical", "OK", lambda s: s.add("bc", ext(19, True, seq())), note="an end entity that says so")
    case("basic constraints empty not critical", "OK", lambda s: s.add("bc", ext(19, False, seq())))
    # the role
    for wrong in ("CI", "EUICC", "EUM", "DP_TLS", "DS_TLS"):
        case("policy " + wrong, "ROLE", lambda s, w=wrong: s.replace("cp", ext(32, True, role_oid(w))))
    case("policy anyPolicy", "ROLE", lambda s: s.replace("cp", ext(32, True, seq(seq(oid("2.5.29.32.0"))))))
    case("policy of another arc", "ROLE", lambda s: s.replace("cp", ext(32, True, seq(seq(oid("2.999.4"))))))
    case("policy one arc longer", "ROLE", lambda s: s.replace("cp", ext(32, True, seq(seq(oid(ID_RSP_ROLE + ".4.1"))))))
    case("policy one arc shorter", "ROLE", lambda s: s.replace("cp", ext(32, True, seq(seq(oid(ID_RSP_ROLE))))))
    two = seq(seq(oid(ID_RSP_ROLE + ".4")), seq(oid(ID_RSP_ROLE + ".5")))
    case("policies auth and binding", "ROLE", lambda s: s.replace("cp", ext(32, True, two)))
    case("policies binding and auth", "ROLE", lambda s: s.replace("cp", ext(32, True, seq(seq(oid(ID_RSP_ROLE + ".5")), seq(oid(ID_RSP_ROLE + ".4"))))))
    case("policies auth and another", "ROLE", lambda s: s.replace("cp", ext(32, True, seq(seq(oid(ID_RSP_ROLE + ".4")), seq(oid("2.999.4"))))))
    qualified = seq(seq(oid(ID_RSP_ROLE + ".4"), seq(seq(oid("1.3.6.1.5.5.7.2.1"), tlv(0x16, b"http://ci.example.test/cps")))))
    case("policy with a qualifier", "ROLE", lambda s: s.replace("cp", ext(32, True, qualified)),
         note="RFC 5280 clause 4.2.1.4: a critical extension is interpreted with its qualifiers, or the certificate rejected")
    # the OID of the entity
    case("alternative name without registeredID", "ENTITY_OID", lambda s: s.replace("san", ext(17, False, seq(tlv(0x82, b"smdp.example.test")))))
    case("alternative name with two registeredIDs", "ENTITY_OID",
         lambda s: s.replace("san", ext(17, False, seq(tlv(0x88, oid_content("2.999.10")), tlv(0x88, oid_content("2.999.11"))))))
    case("alternative name with a host and a registeredID", "OK",
         lambda s: s.replace("san", ext(17, False, seq(tlv(0x82, b"smdp.example.test"), tlv(0x88, oid_content("2.999.10"))))))
    assert len(oid_content("2.999." + ".".join(["16383"] * 15))) == 32
    case("registeredID of 32 octets", "OK", lambda s: s.replace("san", ext(17, False, seq(tlv(0x88, oid_content("2.999." + ".".join(["16383"] * 15)))))))
    assert len(oid_content("2.999." + ".".join(["16383"] * 15) + ".1")) == 33
    case("registeredID of 33 octets", "ENTITY_OID",
         lambda s: s.replace("san", ext(17, False, seq(tlv(0x88, oid_content("2.999." + ".".join(["16383"] * 15) + ".1"))))))
    case("registeredID of no octets", "ENTITY_OID", lambda s: s.replace("san", ext(17, False, seq(tlv(0x88, b"")))))
    # the CI
    case("authority key id of no key held", "CI_UNKNOWN", lambda s: s.replace("aki", ext(35, False, seq(tlv(0x80, b"\x5A" * 20)))))
    case("authority key id one octet short", "CI_UNKNOWN", lambda s: s.replace("aki", ext(35, False, seq(tlv(0x80, s.ci.key_id[:-1])))))
    case("authority key id one octet long", "CI_UNKNOWN", lambda s: s.replace("aki", ext(35, False, seq(tlv(0x80, s.ci.key_id + b"\x00")))))
    case("authority key id of 33 octets", "CI_UNKNOWN", lambda s: s.replace("aki", ext(35, False, seq(tlv(0x80, b"\x5A" * 33)))))
    by_name = seq(tlv(0xA1, tlv(0xA4, name(("2.5.4.3", "Test CI example.test")))), tlv(0x82, b"\x01"))
    case("authority key id by issuer and serial", "CI_UNKNOWN", lambda s: s.replace("aki", ext(35, False, by_name)),
         note="RFC 5280 clause 4.2.1.1: no keyIdentifier, so no CI key is named")
    case("authority key id empty", "CI_UNKNOWN", lambda s: s.replace("aki", ext(35, False, seq(tlv(0x80, b"")))))

    # a chain with a CA between (the certificates of SGP.22 version 3): the leaf names the CA in between, which the card does not hold
    class Between:
        def __init__(self):
            self.private = key("sub ca")
            self.curve = P256
            self.key_id = sha1_id(point(self.private.public_key()))
            self.subject = name(("2.5.4.10", "RSP Test"), ("2.5.4.3", "Test Sub CA example.test"))
    between = Between()
    shape = Shape(between, key("server under sub ca"))
    add("T_UNDER_A_CA_BETWEEN", shape.der(), "DP_AUTH", "CI_UNKNOWN", note="issued by a CA under the CI (a path of two): its authority key identifier names a key the card does not hold")

    # the curve
    case("brainpool key under the NIST CI", "CURVE_MISMATCH", subject_curve=BRP,
         note="SGP.22 v2.7 clause 4.5.2: all certificates of a chain on the same curve")
    case("NIST key under the brainpool CI", "CURVE_MISMATCH", tag="BRP", subject_curve=P256)

    def other_curve(curve, bits_):
        def change(s):
            s.spki = spki(ec.derive_private_key(scalar("other curve " + curve.name, bits_), curve).public_key())
        return change
    case("key on P-384", "UNSUPPORTED_CURVE", other_curve(ec.SECP384R1(), 380))
    case("key on P-192", "UNSUPPORTED_CURVE", other_curve(ec.SECP192R1(), 190))
    case("key on secp256k1", "UNSUPPORTED_CURVE", other_curve(ec.SECP256K1(), 250))
    case("key on brainpoolP384r1", "UNSUPPORTED_CURVE", other_curve(ec.BrainpoolP384R1(), 380))

    def curve25519(s):
        # RFC 8410 is not in the library; cryptography writes the SubjectPublicKeyInfo of an X25519 key. The build has
        # that curve for the concealed subscription identifier (core/crypto/urdos_mbedtls_config.h), and it is no curve of RSP.
        from cryptography.hazmat.primitives.asymmetric import x25519
        private = x25519.X25519PrivateKey.from_private_bytes(hashlib.sha256(b"urdos rsp_pki vectors|x25519").digest())
        s.spki = spki(private.public_key())
    case("key on Curve25519", "UNSUPPORTED_CURVE", curve25519, note="a curve the build has, for another use: not one the card verifies on")

    def frp(s):
        # SGP.22 v2.7 clause 4.5.2.1.1: FRP256V1 is "iso(1) member-body(2) fr(250) type-org(1) 223 101 256 1". The
        # point is one of P-256, not of FRP256V1: the card has the curve (A94) and finds the point is not on it.
        s.spki = seq(seq(oid("1.2.840.10045.2.1"), oid("1.2.250.1.223.101.256.1")), bits(point(key("frp").public_key())))
    case("key on FRP256V1", "MALFORMED", frp, note="a point of P-256 under the name of FRP256V1: no point of the curve (A94)")

    def frp_real(s):
        # A key of FRP256V1 made by tests/frp256v1.py, which shares no code with the card: a key of the curve, under a
        # CI on NIST P-256 (clause 4.5.2: "all certificates of a certificate chain SHALL point to the same curve").
        s.spki = seq(seq(oid("1.2.840.10045.2.1"), oid(frp256v1.OID)), bits(frp256v1.public_key(frp256v1.private_key("rsp_pki frp key"))))
    case("FRP256V1 key under the NIST CI", "CURVE_MISMATCH", frp_real, note="FRP256V1 is built (A94); the chain mixes curves")

    def rsa(s):
        s.spki = fake_rsa_spki()
    case("RSA key", "ALGORITHM", rsa)

    def ecdh_key(s):
        # RFC 5480 clause 2.1.2: id-ecDH { iso(1) identified-organization(3) certicom(132) schemes(1) ecdh(12) }
        inner = serialization.load_der_public_key(s.spki)
        s.spki = seq(seq(oid("1.3.132.1.12"), oid("1.2.840.10045.3.1.7")), bits(point(inner)))
    case("id-ecDH key", "ALGORITHM", ecdh_key)

    def compressed(s):
        inner = serialization.load_der_public_key(s.spki)
        pt = inner.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
        s.spki = seq(seq(oid("1.2.840.10045.2.1"), oid("1.2.840.10045.3.1.7")), bits(pt))
    case("compressed public key", "OK", compressed, note="RFC 5480 clause 2.2: the compressed form; the card keeps the key uncompressed")

    def compressed_brp(s):
        inner = serialization.load_der_public_key(s.spki)
        pt = inner.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
        s.spki = seq(seq(oid("1.2.840.10045.2.1"), oid("1.3.36.3.3.2.8.1.1.7")), bits(pt))
    case("compressed public key BRP", "OK", compressed_brp, tag="BRP")

    def off_curve(s):
        pt = bytearray(point(serialization.load_der_public_key(s.spki)))
        pt[-1] ^= 0x01
        s.spki = seq(seq(oid("1.2.840.10045.2.1"), oid("1.2.840.10045.3.1.7")), bits(bytes(pt)))
    case("public key not on the curve", "MALFORMED", off_curve)

    # the algorithm of the signature
    def sha384(s):
        s.tbs_algorithm = s.algorithm = seq(oid("1.2.840.10045.4.3.3"))
        s.digest = hashes.SHA384()
    case("signed with ecdsa-with-SHA384", "ALGORITHM", sha384)

    def null_parameters(s):
        s.tbs_algorithm = s.algorithm = seq(oid("1.2.840.10045.4.3.2"), tlv(0x05, b""))
    case("ecdsa-with-SHA256 with NULL parameters", "ALGORITHM", null_parameters,
         note="clause 4.5.2.1.1: the parameters SHALL be omitted")

    def algorithms_differ(s):
        s.algorithm = seq(oid("1.2.840.10045.4.3.3"))
    case("signature algorithm differs from the tbs", "MALFORMED", algorithms_differ)

    # the version
    def version(n):
        def change(s):
            s.version = n
        return change

    def version1(s):
        s.version = None
        s.extensions = None
    case("version 1", "VERSION", version1)

    def version2(s):
        s.version = 1
        s.extensions = None
    case("version 2", "VERSION", version2)
    case("version 4", "VERSION", version(3))

    # the signature
    def signed_by_another(s):
        s.signer = other_key
    case("signed by another key", "SIGNATURE", signed_by_another, note="its authority key identifier names the CI, which did not sign it")
    case("signed by another key BRP", "SIGNATURE", lambda s: setattr(s, "signer", key("not the ci brp", BRP)), tag="BRP")

    def serial_changed(s):
        def after(tbs, signature):
            at = tbs.index(integer(0x0100))
            return tbs[:at] + integer(0x0101) + tbs[at + 4:], signature
        s.after_signing = after
    case("serial number changed after signing", "SIGNATURE", serial_changed)

    def sig(change):
        def wrap(s):
            s.after_signing = lambda tbs, signature: (tbs, change(signature))
        return wrap
    n256 = ORDER["secp256r1"]

    def rs(r, s_):
        return seq(integer(r), integer(s_))

    def rs_of(signature):
        return decode_dss_signature(signature)
    case("signature r zero", "SIGNATURE", sig(lambda x: rs(0, rs_of(x)[1])))
    case("signature s zero", "SIGNATURE", sig(lambda x: rs(rs_of(x)[0], 0)))
    case("signature r the order", "SIGNATURE", sig(lambda x: rs(n256, rs_of(x)[1])))
    case("signature s the order", "SIGNATURE", sig(lambda x: rs(rs_of(x)[0], n256)))
    case("signature r plus the order", "SIGNATURE", sig(lambda x: rs(rs_of(x)[0] + n256, rs_of(x)[1])),
         note="r + n is the same number modulo n, and no r of a signature (FIPS 186-5 clause 6.4.2 step 1)")
    case("signature s the other root", "OK", sig(lambda x: rs(rs_of(x)[0], n256 - rs_of(x)[1])),
         note="(r, n - s) verifies where (r, s) does: ECDSA has it so, and no clause asks for the smaller s")
    case("signature r negative", "SIGNATURE", sig(lambda x: seq(tlv(0x02, b"\x80" + b"\x00" * 31), integer(rs_of(x)[1]))))
    case("signature r of 33 octets", "SIGNATURE", sig(lambda x: seq(tlv(0x02, b"\x01" + b"\x00" * 32), integer(rs_of(x)[1]))))
    case("signature with a third integer", "SIGNATURE", sig(lambda x: seq(integer(rs_of(x)[0]), integer(rs_of(x)[1]), integer(1))))
    case("signature of one integer", "SIGNATURE", sig(lambda x: seq(integer(rs_of(x)[0]))))
    case("signature as R and S, not DER", "SIGNATURE", sig(lambda x: raw_signature(x)),
         note="the form of clause 2.6.7.2 is for the signatures of RSP, not for the one in a certificate")
    case("signature empty", "SIGNATURE", sig(lambda x: b""))
    case("signature with padded integers", "OK", sig(lambda x: seq(tlv(0x02, b"\x00\x00" + rs_of(x)[0].to_bytes(32, "big")),
                                                                    tlv(0x02, b"\x00\x00" + rs_of(x)[1].to_bytes(32, "big")))),
         note="integers with leading zero octets (not DER, X.690 clause 8.3.2): the same numbers")

    # the validity is not looked at
    def expired(s):
        s.not_before = "200101000000Z"
        s.not_after = "210101000000Z"
    case("expired", "OK", expired, note="clause 4.5.2.2: the eUICC has no reliable time; the validity is not checked")

    def not_yet(s):
        s.not_before = "490101000000Z"
        s.not_after = "491231235959Z"
    case("not yet valid", "OK", not_yet)
    # a subject key identifier that is not the hash of the key
    case("subject key id not of the key", "OK", lambda s: s.replace("ski", ext(14, False, octets(b"\x77" * 20))),
         note="RFC 5280 clause 4.2.1.2 allows any unique value; the card has nothing to hold it against")
    case("subject key id of 8 octets", "OK", lambda s: s.replace("ski", ext(14, False, octets(b"\x47" * 8))), note="RFC 5280 clause 4.2.1.2 method (2)")
    case("subject key id of 32 octets", "OK", lambda s: s.replace("ski", ext(14, False, octets(b"\x32" * 32))))
    case("subject key id of 33 octets", "MALFORMED", lambda s: s.replace("ski", ext(14, False, octets(b"\x33" * 33))),
         note="longer than the card keeps a key identifier")
    # what does not read
    case("an extension twice", "MALFORMED", lambda s: s.add("ku", ext(15, True, bits(b"\x80", 7))))
    case("an unknown extension twice", "OK", lambda s: s.add("x", ext("2.999.77", False, octets(b"\x01"))).add("x", ext("2.999.77", False, octets(b"\x02"))),
         note="RFC 5280 clause 4.2 forbids it; only the extensions that are processed are held to it")

    def trailing(s):
        s.trailing = b"\x00"
    case("an octet after the certificate", "MALFORMED", trailing)
    case("key usage not a bit string", "MALFORMED", lambda s: s.replace("ku", ext(15, True, octets(b"\x80"))))
    case("policies empty", "MALFORMED", lambda s: s.replace("cp", ext(32, True, seq())))
    case("policies not a sequence", "MALFORMED", lambda s: s.replace("cp", ext(32, True, oid(ID_RSP_ROLE + ".4"))))
    case("basic constraints of another type", "MALFORMED", lambda s: s.add("bc", ext(19, False, seq(octets(b"\x01")))))
    case("long form length where the short does", "MALFORMED",
         lambda s: s.replace("ski", seq(oid(CE + "14"), tlv(0x04, b"")[:1] + b"\x81\x16" + octets(b"\x11" * 20))),
         note="a length in the long form that the short form holds (not DER, X.690 clause 10.1)")
    summary.append("certificates under the test CI of this script: %d" % sum(1 for c in certificates if c[0].startswith("T_")))

    # A certificate that asks more of the card's arena than it has: the library keeps a block for every alternative name.
    many = Shape(test_ci["NIST"], key("server many names"))
    many.replace("san", ext(17, False, seq(*([tlv(0x82, b"h%03d.example.test" % i) for i in range(600)] + [tlv(0x88, oid_content("2.999.10"))]))))
    many_names = many.der()
    x509.load_der_x509_certificate(many_names).verify_directly_issued_by(x509.load_der_x509_certificate(test_ci["NIST"].certificate()))
    out.text()
    out.text("/* Under the test CI, right in everything, with 600 host names beside its registeredID: more blocks than the arena has room for. */")
    out.blob("V_C_T_MANY_ALTERNATIVE_NAMES", many_names)
    summary.append("one certificate with 600 alternative names (%d octets)" % len(many_names))

    # ---- the certificate table ----
    out.text()
    out.text("/* Certificates: the role asked for, the verdict, and for an accepted one what the card has to take out of it. */")
    for label, der, role, verdict, ci, expectations, note in certificates:
        out.blob("V_C_" + label, der)
        if expectations:
            out.blob("V_C_%s_OID" % label, expectations["oid"])
            out.blob("V_C_%s_SKI" % label, expectations["ski"])
            out.blob("V_C_%s_AKI" % label, expectations["aki"])
            out.blob("V_C_%s_KEY" % label, expectations["point"])
    out.text("static const rsp_vector_certificate V_CERTIFICATES[] = {")
    for label, der, role, verdict, ci, expectations, note in certificates:
        if expectations:
            wants = "%s, V_C_%s_KEY, V_C_%s_OID, %d, V_C_%s_SKI, %d, V_C_%s_AKI, %d" % (
                expectations["curve"], label, label, len(expectations["oid"]), label, len(expectations["ski"]), label, len(expectations["aki"]))
        else:
            wants = "URDOS_RSP_CURVE_NONE, NULL, NULL, 0, NULL, 0, NULL, 0"
        out.text("    { \"%s as %s\", V_C_%s, sizeof(V_C_%s), URDOS_RSP_ROLE_%s, URDOS_RSP_%s, %d, %s }, /* %s */" % (
            label, role, label, label, role, verdict, ci, wants, note))
    out.text("};")
    out.text("/* The certificate the tests cut and change: SGP.26 CERT.DPauth.ECDSA on NIST P-256, and its place in the table. */")
    first = [i for i, c in enumerate(certificates) if c[0] == "SGP26_DPAUTH_NIST" and c[3] == "OK"][0]
    out.text("#define V_DPAUTH_NIST %d" % first)
    first = [i for i, c in enumerate(certificates) if c[0] == "SGP26_DPAUTH_BRP" and c[3] == "OK"][0]
    out.text("#define V_DPAUTH_BRP %d" % first)
    first = [i for i, c in enumerate(certificates) if c[0] == "SGP26_DPPB_NIST" and c[3] == "OK"][0]
    out.text("#define V_DPPB_NIST %d" % first)
    first = [i for i, c in enumerate(certificates) if c[0] == "SGP26_DPPB_BRP" and c[3] == "OK"][0]
    out.text("#define V_DPPB_BRP %d" % first)
    first = [i for i, c in enumerate(certificates) if c[0] == "SGP26_DP2PB_NIST" and c[3] == "OK"][0]
    out.text("#define V_DP2PB_NIST %d" % first)
    first = [i for i, c in enumerate(certificates) if c[0] == "SGP26_DSAUTH_NIST" and c[3] == "OK"][0]
    out.text("#define V_DSAUTH_NIST %d" % first)

    # ---- the OID octets of the eight roles, by this script's encoder (which cryptography reads back above) ----
    out.text()
    out.text("/* SGP.22 v2.7 Annex H: the contents octets of the eight role OIDs. */")
    out.text("static const uint8_t V_ROLE_OID[8][7] = {")
    for role, arc in sorted(ROLE_ARC.items(), key=lambda kv: kv[1]):
        content = oid_content(ID_RSP_ROLE + "." + str(arc))
        assert len(content) == 7
        assert x509.ObjectIdentifier(ID_RSP_ROLE + "." + str(arc)).dotted_string
        out.text("    { %s }, /* id-rspRole %d: %s */" % (" ".join("0x%02X," % b for b in content), arc, role))
    out.text("};")

    # ---- signatures to verify ----
    signatures = []     # (name, curve name, point, message, more, signature, verdict, note)
    transaction = bytes(range(0x10, 0x20))
    server_signed1 = seq(tlv(0x80, transaction), tlv(0x81, bytes(range(0x20, 0x30))), tlv(0x83, b"smdp.example.test"), tlv(0x84, bytes(range(0x30, 0x40))))
    smdp_signed2 = seq(tlv(0x80, transaction), boolean(False))
    for tag, curve in (("NIST", P256), ("BRP", BRP)):
        n = ORDER[curve.name]
        auth = load_private(VALID / "Variant O" / "SM-DP+" / "SM_DPauth" / ("SK_S_SM_DPauth_SIG_%s.pem" % tag))
        binding = load_private(VALID / "Variant O" / "SM-DP+" / "SM_DPpb" / ("SK_S_SM_DPpb_SIG_%s.pem" % tag))
        certificate = x509.load_der_x509_certificate((VALID / "Variant O" / "SM-DP+" / "SM_DPauth" / ("CERT_S_SM_DPauth_VARO_SIG_%s.der" % tag)).read_bytes())
        assert point(certificate.public_key()) == point(auth.public_key())
        pa = point(auth.public_key())
        pb = point(binding.public_key())
        s1 = raw_signature(sign_der(auth, server_signed1))
        r1 = int.from_bytes(s1[:32], "big")
        z1 = int.from_bytes(s1[32:], "big")
        euicc_signature1 = bytes(tlv([0x5F, 0x37], hashlib.sha256(b"urdos rsp_pki vectors|euiccSignature1" + tag.encode()).digest() * 2))
        s2 = raw_signature(sign_der(binding, smdp_signed2 + euicc_signature1))
        cn = CURVE_NAME[curve.name]
        signatures += [
            ("serverSignature1 %s" % tag, cn, pa, server_signed1, b"", s1, "OK", "by SK.DPauth.ECDSA of SGP.26, made by cryptography"),
            ("serverSignature1 %s in two pieces" % tag, cn, pa, server_signed1[:7], server_signed1[7:], s1, "OK", "the same octets handed in as two runs"),
            ("serverSignature1 %s all in the second piece" % tag, cn, pa, b"", server_signed1, s1, "OK", ""),
            ("smdpSignature2 %s" % tag, cn, pb, smdp_signed2, euicc_signature1, s2, "OK", "by SK.DPpb.ECDSA over smdpSigned2 and euiccSignature1 (clause 5.7.5)"),
            ("smdpSignature2 %s without the second piece" % tag, cn, pb, smdp_signed2, b"", s2, "SIGNATURE", ""),
            ("smdpSignature2 %s pieces swapped" % tag, cn, pb, euicc_signature1, smdp_signed2, s2, "SIGNATURE", ""),
            ("smdpSignature2 %s under the other key" % tag, cn, pa, smdp_signed2, euicc_signature1, s2, "SIGNATURE", "verified with PK.DPauth instead of PK.DPpb"),
            ("serverSignature1 %s other root" % tag, cn, pa, server_signed1, b"", s1[:32] + (n - z1).to_bytes(32, "big"), "OK", "(r, n - s)"),
            ("serverSignature1 %s r zero" % tag, cn, pa, server_signed1, b"", bytes(32) + s1[32:], "SIGNATURE", ""),
            ("serverSignature1 %s s zero" % tag, cn, pa, server_signed1, b"", s1[:32] + bytes(32), "SIGNATURE", ""),
            ("serverSignature1 %s r the order" % tag, cn, pa, server_signed1, b"", n.to_bytes(32, "big") + s1[32:], "SIGNATURE", ""),
            ("serverSignature1 %s s the order" % tag, cn, pa, server_signed1, b"", s1[:32] + n.to_bytes(32, "big"), "SIGNATURE", ""),
            ("serverSignature1 %s r all ones" % tag, cn, pa, server_signed1, b"", b"\xFF" * 32 + s1[32:], "SIGNATURE", ""),
            ("serverSignature1 %s r and s swapped" % tag, cn, pa, server_signed1, b"", s1[32:] + s1[:32], "SIGNATURE", ""),
            ("serverSignature1 %s message one octet short" % tag, cn, pa, server_signed1[:-1], b"", s1, "SIGNATURE", ""),
            ("serverSignature1 %s message one octet long" % tag, cn, pa, server_signed1 + b"\x00", b"", s1, "SIGNATURE", ""),
            ("serverSignature1 %s of 63 octets" % tag, cn, pa, server_signed1, b"", s1[:-1], "SIGNATURE", "clause 2.6.7.2: a fixed length"),
            ("serverSignature1 %s of 65 octets" % tag, cn, pa, server_signed1, b"", s1 + b"\x00", "SIGNATURE", ""),
            ("serverSignature1 %s as DER" % tag, cn, pa, server_signed1, b"", sign_der(auth, server_signed1), "SIGNATURE",
             "the Ecdsa-Sig-Value a certificate has: not the form of clause 2.6.7.2"),
            ("serverSignature1 %s of no octets" % tag, cn, pa, server_signed1, b"", b"", "SIGNATURE", ""),
        ]
        if r1 + n < 2 ** 256:
            signatures.append(("serverSignature1 %s r plus the order" % tag, cn, pa, server_signed1, b"", (r1 + n).to_bytes(32, "big") + s1[32:],
                               "SIGNATURE", "r + n fits 32 octets here: the same number modulo n, and refused"))
        other = CURVE_NAME[(BRP if curve is P256 else P256).name]
        signatures.append(("serverSignature1 %s key taken for the other curve" % tag, other, pa, server_signed1, b"", s1, "BAD_KEY",
                           "a point of one curve is none of the other"))
        off = bytearray(pa)
        off[40] ^= 0x04
        signatures.append(("serverSignature1 %s key not on the curve" % tag, cn, bytes(off), server_signed1, b"", s1, "BAD_KEY", ""))
        compressed_form = bytes([0x02 | (pa[64] & 1)]) + pa[1:33] + bytes(32)
        signatures.append(("serverSignature1 %s key in compressed form" % tag, cn, compressed_form, server_signed1, b"", s1, "BAD_KEY",
                           "a key the card holds is uncompressed"))
        signatures.append(("serverSignature1 %s key the point at infinity" % tag, cn, bytes(65), server_signed1, b"", s1, "BAD_KEY", ""))
        for label, message in (("of no octets", b""), ("of one octet", b"\x00"), ("of 1000 octets", bytes(i & 0xFF for i in range(1000)))):
            made = raw_signature(sign_der(auth, message))
            signatures.append(("a message %s %s" % (label, tag), cn, pa, message, b"", made, "OK", ""))
        # every signature that has to verify does so under cryptography as well, and the others do not
    for label, cn, pt, message, more, signature, verdict, note in signatures:
        curve = P256 if cn == "URDOS_RSP_CURVE_P256" else BRP
        try:
            public = ec.EllipticCurvePublicKey.from_encoded_point(curve, pt)
        except ValueError:
            assert verdict == "BAD_KEY", label
            continue
        if verdict == "BAD_KEY":
            continue        # the compressed form, which cryptography reads and the card does not hold
        ok = False
        if len(signature) == 64:
            r, s_ = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
            try:
                public.verify(rs(r, s_), message + more, ec.ECDSA(hashes.SHA256()))
                ok = True
            except (InvalidSignature, ValueError):
                ok = False
        assert ok == (verdict == "OK"), label
    out.text()
    out.text("/* Signatures of an RSP server: R || S (SGP.22 v2.7 clause 2.6.7.2), made by cryptography under the SGP.26 keys. */")
    for i, (label, cn, pt, message, more, signature, verdict, note) in enumerate(signatures):
        out.blob("V_S%d_KEY" % i, pt)
        out.blob("V_S%d_MESSAGE" % i, message)
        out.blob("V_S%d_MORE" % i, more)
        out.blob("V_S%d_SIGNATURE" % i, signature)
    out.text("static const rsp_vector_signature V_SIGNATURES[] = {")
    for i, (label, cn, pt, message, more, signature, verdict, note) in enumerate(signatures):
        out.text("    { \"%s\", %s, V_S%d_KEY, V_S%d_MESSAGE, %d, V_S%d_MORE, %d, V_S%d_SIGNATURE, %d, URDOS_RSP_%s }, /* %s */" % (
            label, cn, i, i, len(message), i, len(more), i, len(signature), verdict, note))
    out.text("};")
    summary.append("signatures to verify: %d (%d that verify)" % (len(signatures), sum(1 for s in signatures if s[6] == "OK")))

    # ---- the card's own signatures ----
    signs = []      # (name, curve name, private, public point, message, more, signature, note)
    euicc_signed1 = seq(tlv(0x80, transaction), tlv(0x83, b"smdp.example.test"), tlv(0x84, bytes(range(0x30, 0x40))))
    card_keys = [
        ("the card's test key", IDENTITY / "SK_EUICC_SIG_%s.pem", IDENTITY / "CERT_EUICC_SIG_%s.der"),
        ("SK.EUICC.ECDSA of SGP.26", VALID / "Variant O" / "eUICC" / "SK_EUICC_SIG_%s.pem", VALID / "Variant O" / "eUICC" / "CERT_EUICC_SIG_%s.der"),
    ]
    identity_certificates = []
    for tag, curve in (("NIST", P256), ("BRP", BRP)):
        n = ORDER[curve.name]
        cn = CURVE_NAME[curve.name]
        for who, sk_pattern, cert_pattern in card_keys:
            private = load_private(str(sk_pattern) % tag)
            certificate = x509.load_der_x509_certificate(Path(str(cert_pattern) % tag).read_bytes())
            assert point(certificate.public_key()) == point(private.public_key()), who
            if "test key" in who:
                identity_certificates.append((tag, certificate.public_bytes(serialization.Encoding.DER)))
            d = private.private_numbers().private_value
            messages = [("euiccSigned1", euicc_signed1, b""), ("no octets", b"", b""), ("one octet", b"\x00", b""),
                        ("euiccSigned2 and smdpSignature2", seq(tlv(0x80, transaction), tlv([0x5F, 0x49], point(key("otpk").public_key()))),
                         bytes(tlv([0x5F, 0x37], bytes(range(64))))),
                        ("1000 octets", bytes((i * 7) & 0xFF for i in range(1000)), b"")]
            # messages picked for what Appendix A.3.3 does with them: a hash not below the order, and a first candidate that is refused
            wanted = {"hash not below the order": lambda h, refused: h >= n, "first candidate refused": lambda h, refused: refused == 1,
                      "two candidates refused": lambda h, refused: refused >= 2}
            found = {}
            if curve is BRP:
                i = 0
                while len(found) < len(wanted) and i < 5000:
                    message = b"urdos sample %d" % i
                    digest = hashlib.sha256(message).digest()
                    _, refused = secret_number(d, digest, n)
                    for label, test in wanted.items():
                        if label not in found and test(int.from_bytes(digest, "big"), refused):
                            found[label] = message
                    i += 1
                assert len(found) == len(wanted), found
                messages += [(label, message, b"") for label, message in found.items()]
            for label, message, more in messages:
                digest = hashlib.sha256(message + more).digest()
                signature = raw_signature(sign_der(private, message + more))
                k, refused = secret_number(d, digest, n)
                assert r_of(k, curve, n) == int.from_bytes(signature[:32], "big"), (who, label)
                private.public_key().verify(rs(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")), message + more,
                                            ec.ECDSA(hashes.SHA256()))
                note = "hash %s the order, %d candidate(s) refused" % ("not below" if int.from_bytes(digest, "big") >= n else "below", refused)
                signs.append(("%s, %s, %s" % (who, tag, label), cn, d.to_bytes(32, "big"), point(private.public_key()), message, more, signature, note))
        # the ends of the interval of a private key
        for label, d in (("private key 1", 1), ("private key n - 1", n - 1)):
            private = ec.derive_private_key(d, curve)
            signature = raw_signature(sign_der(private, euicc_signed1))
            k, refused = secret_number(d, hashlib.sha256(euicc_signed1).digest(), n)
            assert r_of(k, curve, n) == int.from_bytes(signature[:32], "big"), label
            signs.append(("%s, %s" % (label, tag), cn, d.to_bytes(32, "big"), point(private.public_key()), euicc_signed1, b"", signature, "an end of the interval"))
    out.text()
    out.text("/*")
    out.text(" * The card's signatures: deterministic ECDSA (FIPS 186-5 clause 6.3.2) as cryptography %s makes it, with r computed" % __import__("cryptography").__version__)
    out.text(" * again by the script from Appendix A.3.3. The keys are test keys: the card's own of the identity tool and SGP.26's.")
    out.text(" */")
    for i, (label, cn, private, pt, message, more, signature, note) in enumerate(signs):
        out.blob("V_G%d_PRIVATE" % i, private)
        out.blob("V_G%d_PUBLIC" % i, pt)
        out.blob("V_G%d_MESSAGE" % i, message)
        out.blob("V_G%d_MORE" % i, more)
        out.blob("V_G%d_SIGNATURE" % i, signature)
    out.text("static const rsp_vector_sign V_SIGNS[] = {")
    for i, (label, cn, private, pt, message, more, signature, note) in enumerate(signs):
        out.text("    { \"%s\", %s, V_G%d_PRIVATE, V_G%d_PUBLIC, V_G%d_MESSAGE, %d, V_G%d_MORE, %d, V_G%d_SIGNATURE }, /* %s */" % (
            label, cn, i, i, i, len(message), i, len(more), i, note))
    out.text("};")
    summary.append("deterministic signatures: %d" % len(signs))
    out.text()
    out.text("/* The orders of the two curves (OpenSSL's), for the private keys that are none: 0, n and n + 1. */")
    out.blob("V_ORDER_P256", ORDER["secp256r1"].to_bytes(32, "big"))
    out.blob("V_ORDER_BRAINPOOL_P256R1", ORDER["brainpoolP256r1"].to_bytes(32, "big"))
    out.text()
    out.text("/* The card's own test certificates of the identity tool (CERT.EUICC.ECDSA under the SGP.26 EUM), as octets. */")
    for tag, der in identity_certificates:
        out.blob("V_CERT_EUICC_%s" % tag, der)
    out.text()
    return "\n".join(out.lines) + "\n", summary


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("make", "check"):
        sys.exit(__doc__)
    text, summary = build()
    path = Path(sys.argv[2])
    if sys.argv[1] == "make":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        print("\n".join(summary))
        print("written: %s (%d octets)" % (path, len(text)))
    else:
        same = path.read_text() == text
        print("the kept file is %s" % ("what the script writes" if same else "NOT what the script writes"))
        sys.exit(0 if same else 1)


if __name__ == "__main__":
    main()
