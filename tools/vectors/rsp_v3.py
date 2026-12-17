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

"""Vectors for tests/test_rsp_v3.c: SGP.22 v3.1 beside v2.7 on the card (A94, A95, A97, C18).

Usage:
    rsp_v3.py make tests/vectors/rsp_v3.inc     writes the include file
    rsp_v3.py check tests/vectors/rsp_v3.inc    makes it again and says whether the kept file is the same

Where each part comes from, never from the card's code:
- FRP256V1: tests/frp256v1.py, a second implementation held to the curve's properties (A94); the card's deterministic
  signature computed again with FIPS 186-5 Appendix A.3.3 (tools/vectors/rsp_pki.py's secret_number).
- The chains: the SGP.26 v3.0.2 test certificates of Variants O, A, B and C as they ship, what the card keeps of each
  read with Python's cryptography; chains wrong in one way made with cryptography under the SGP.26 keys.
- The CRLs: made with cryptography's CertificateRevocationListBuilder under the SGP.26 keys of the issuers of the
  Variant C chain, as SGP.22 v3.1 Table 17 has them.
- The ES10 messages of v3.1: encoded and decoded with pySim's SGP.22 v3.1 module (pySim/esim/asn1/rsp_v3).
- LoadCRL of v2.7: CRLs of v2.7 Tables 17 and 18 written field by field and signed under the SGP.26 CI
  keys, the good ones read and verified by cryptography; the requests through pySim's SGP.22 v2 module; the answers
  with asn1tools from the library's text of clause 5.7.12 (pySim's differs there; pySim held to them where it agrees).
Nothing is random: keys from SHA-256 of labels, signatures deterministic or with secret numbers from labels.
"""
from __future__ import annotations

import datetime
import hashlib
import os
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[2] / "tests"))
sys.path.insert(0, str(HERE.parent))
import frp256v1  # noqa: E402
from rsp_pki import secret_number  # noqa: E402

SGP26 = Path(os.environ.get("URDOS_SGP26_CERTS") or "/nonexistent/URDOS_SGP26_CERTS") / "Valid Test Cases"
ABC = SGP26 / "Variants A_B_C"
VO = SGP26 / "Variant O"
CURVES = {"NIST": ec.SECP256R1(), "BRP": ec.BrainpoolP256R1()}
CURVE_C = {"NIST": "URDOS_RSP_CURVE_P256", "BRP": "URDOS_RSP_CURVE_BRAINPOOL_P256R1"}


def der(path: Path) -> bytes:
    return path.read_bytes()


def cert(path: Path) -> x509.Certificate:
    return x509.load_der_x509_certificate(der(path))


def key(path: Path):
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def point(public) -> bytes:
    return public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def ski(c: x509.Certificate) -> bytes:
    return c.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest


def oid_content(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray()
    for arc in [arcs[0] * 40 + arcs[1]] + arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out += bytes(reversed(chunk))
    return bytes(out)


def registered_oid(c: x509.Certificate) -> bytes:
    names = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return oid_content([n for n in names if isinstance(n, x509.RegisteredID)][0].value.dotted_string)


class Out:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.names: set[str] = set()

    def blob(self, name: str, data: bytes) -> str:
        if name in self.names:
            return name
        self.names.add(name)
        body = ", ".join(f"0x{b:02X}" for b in data) or "0x00"
        self.lines.append(f"static const uint8_t {name}[] = {{ {body} }};")
        return name

    def text(self, line: str = "") -> None:
        self.lines.append(line)


def c_name(text: str) -> str:
    return "".join(ch if ch.isalnum() else "_" for ch in text).upper()


# ---- FRP256V1 (A94) ----

def frp(out: Out) -> None:
    f = frp256v1
    d = f.private_key("rsp_v3 card key")
    peer = f.private_key("rsp_v3 peer key")
    public = f.public_key(d)
    out.blob("V3_FRP_PRIVATE", d.to_bytes(32, "big"))
    out.blob("V3_FRP_PUBLIC", public)
    out.blob("V3_FRP_PEER_PUBLIC", f.public_key(peer))
    out.blob("V3_FRP_SHARED", f.shared_secret(d, f.public_key(peer)))
    out.blob("V3_FRP_G", f.encode(f.G))
    out.blob("V3_FRP_N", f.N.to_bytes(32, "big"))
    # The card's deterministic signature (rsp_pki.c, FIPS 186-5 clause 6.3.2): the secret number of Appendix A.3.3.
    message = b"urdos rsp_v3: a message the card signs on FRP256V1"
    digest = hashlib.sha256(message).digest()
    k, _refused = secret_number(d, digest, f.N)
    expected = f.sign(d, message, k)
    assert f.verify(public, message, expected)
    out.blob("V3_FRP_SIGN_MESSAGE", message)
    out.blob("V3_FRP_SIGN_EXPECTED", expected)
    # Signatures for the card to verify: one that holds, and each way it does not.
    rows = []
    good = f.sign(d, message, f.private_key("rsp_v3 k 1"))
    rows.append(("made by frp256v1.py", public, message, good, "URDOS_RSP_OK"))
    rows.append(("another message", public, message + b"!", good, "URDOS_RSP_SIGNATURE"))
    rows.append(("s changed", public, message, good[:63] + bytes([good[63] ^ 1]), "URDOS_RSP_SIGNATURE"))
    rows.append(("r of zero", public, message, bytes(32) + good[32:], "URDOS_RSP_SIGNATURE"))
    rows.append(("s the order", public, message, good[:32] + f.N.to_bytes(32, "big"), "URDOS_RSP_SIGNATURE"))
    off = bytearray(public)
    off[64] ^= 1
    rows.append(("a key off the curve", bytes(off), message, good, "URDOS_RSP_BAD_KEY"))
    body = []
    for i, (label, pub, msg, sig, verdict) in enumerate(rows):
        kn, mn, sn = out.blob(f"V3_FRP_V{i}_KEY", pub), out.blob(f"V3_FRP_V{i}_MSG", msg), out.blob(f"V3_FRP_V{i}_SIG", sig)
        body.append(f'    {{ "{label}", {kn}, {mn}, {len(msg)}u, {sn}, {verdict} }},')
    out.text("static const struct { const char *name; const uint8_t *key; const uint8_t *message; size_t message_len; const uint8_t *signature; "
             "urdos_rsp_verdict verdict; } V3_FRP_VERIFY[] = {")
    out.lines.extend(body)
    out.text("};")
    # A CI on FRP256V1 and a CERT.DPauth of Variant O under it, both made here (DER by hand, signed by frp256v1.py).
    ci_d = f.private_key("rsp_v3 frp ci")
    ci_pub = f.public_key(ci_d)
    ci_id = hashlib.sha1(ci_pub).digest()
    leaf_d = f.private_key("rsp_v3 frp dpauth")
    for compressed in (False, True):
        leaf_point = f.encode(f.mul(leaf_d, f.G), compressed=compressed)
        tbs = frp_tbs(ci_id, leaf_point, hashlib.sha1(f.public_key(leaf_d)).digest())
        sig = f.sign(ci_d, tbs, f.private_key("rsp_v3 frp cert k " + str(compressed)))
        r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        signature = tlv(0x03, b"\x00" + tlv(0x30, integer(r) + integer(s)))
        whole = tlv(0x30, tbs + tlv(0x30, ECDSA_SHA256) + signature)
        out.blob("V3_FRP_DPAUTH_COMPRESSED" if compressed else "V3_FRP_DPAUTH", whole)
    out.blob("V3_FRP_CI_ID", ci_id)
    out.blob("V3_FRP_CI_PUBLIC", ci_pub)
    out.blob("V3_FRP_DPAUTH_KEY", f.public_key(leaf_d))
    out.blob("V3_FRP_DPAUTH_OID", oid_content("2.999.19"))


def tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    head = bytes([tag]) if tag < 0x100 else tag.to_bytes(2, "big")
    if n < 0x80:
        return head + bytes([n]) + content
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return head + bytes([0x80 | len(body)]) + body + content


def integer(value: int) -> bytes:
    body = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big")
    return tlv(0x02, body)


ECDSA_SHA256 = tlv(0x06, oid_content("1.2.840.10045.4.3.2"))


def frp_tbs(ci_id: bytes, leaf_point: bytes, leaf_id: bytes) -> bytes:
    def name(cn: str) -> bytes:
        return tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x06, oid_content("2.5.4.10")) + tlv(0x0C, b"RSP Test"))) +
                   tlv(0x31, tlv(0x30, tlv(0x06, oid_content("2.5.4.3")) + tlv(0x0C, cn.encode()))))

    def ext(arc: int, critical: bool, value: bytes) -> bytes:
        return tlv(0x30, tlv(0x06, oid_content(f"2.5.29.{arc}")) + (tlv(0x01, b"\xFF") if critical else b"") + tlv(0x04, value))

    spki = tlv(0x30, tlv(0x30, tlv(0x06, oid_content("1.2.840.10045.2.1")) + tlv(0x06, oid_content(frp256v1.OID))) + tlv(0x03, b"\x00" + leaf_point))
    extensions = (ext(35, False, tlv(0x30, tlv(0x80, ci_id))) + ext(14, False, tlv(0x04, leaf_id)) + ext(15, True, tlv(0x03, b"\x07\x80")) +
                  ext(32, True, tlv(0x30, tlv(0x30, tlv(0x06, oid_content("2.23.146.1.2.1.4"))))) +
                  ext(17, False, tlv(0x30, tlv(0x88, oid_content("2.999.19")))))
    return tlv(0x30, tlv(0xA0, integer(2)) + integer(0x1919) + tlv(0x30, ECDSA_SHA256) + name("FRP256V1 test CI") +
               tlv(0x30, tlv(0x17, b"250101000000Z") + tlv(0x17, b"450101000000Z")) + name("FRP256V1 test SM-DP+") + spki +
               tlv(0xA3, tlv(0x30, extensions)))


# ---- the chains (A95) ----

ROLE_OID = {"DP_AUTH": "2.23.146.1.2.1.0.0.1.1", "DP_PB": "2.23.146.1.2.1.0.0.1.2", "DS_AUTH": "2.23.146.1.2.1.0.0.2.1",
            "DP_SUBCA": "2.23.146.1.2.1.0.0.1", "DS_SUBCA": "2.23.146.1.2.1.0.0.2", "CI_SUBCA": "2.23.146.1.2.1.0.0",
            "DP_AUTH_V2": "2.23.146.1.2.1.4"}


def files(curve: str) -> dict:
    a, c = ABC / "Variant A", ABC / "Variant C"
    return {
        "ci": cert(ABC / f"CI/CERT_CI_SIG_{curve}.der"), "ci_key": key(ABC / f"CI/SK_CI_SIG_{curve}.pem"),
        "cisub": der(ABC / f"CI_subCA/CERT_CISubCA_SIG_{curve}.der"), "cisub_key": key(ABC / f"CI_subCA/SK_CISubCA_SIG_{curve}.pem"),
        "a_dpsub": der(a / f"SM-DP+/SM_DPSubCA/CERT_SM_DPSubCA_VARA_SIG_{curve}.der"),
        "a_dsub": der(a / f"SM-DS/SM_DSSubCA/CERT_SM_DSSubCA_VARA_SIG_{curve}.der"),
        "c_dpsub": der(c / f"SM-DP+/SM_DPSubCA/CERT_SM_DPSubCA_VARC_SIG_{curve}.der"),
        "c_dpsub_key": key(c / f"SM-DP+/SM_DPSubCA/SK_SM_DPSubCA_SIG_{curve}.pem"),
        "c_dsub": der(c / f"SM-DS/SM_DSSubCA/CERT_SM_DSSubCA_VARC_SIG_{curve}.der"),
        "auth": {v: der(ABC / f"Variant {v}/SM-DP+/SM_DPauth/CERT_S_SM_DPauth_VAR{v}_SIG_{curve}.der") for v in "ABC"},
        "pb": {v: der(ABC / f"Variant {v}/SM-DP+/SM_DPpb/CERT_S_SM_DPpb_VAR{v}_SIG_{curve}.der") for v in "ABC"},
        "ds": {v: der(ABC / f"Variant {v}/SM-DS/SM_DSauth/CERT_S_SM_DSauth_VAR{v}_SIG_{curve}.der") for v in "ABC"},
        "o_ci": cert(VO / f"CI/CERT_CI_SIG_{curve}.der"),
        "o_auth": der(VO / f"SM-DP+/SM_DPauth/CERT_S_SM_DPauth_VARO_SIG_{curve}.der"),
    }


def trusted(out: Out) -> list:
    """The CI keys of the vectors: Variants A, B and C's CI on each curve (0, 1), then Variant O's (2, 3)."""
    rows = [(files(curve)[which], curve) for which in ("ci", "o_ci") for curve in ("NIST", "BRP")]
    for i, (c, _curve) in enumerate(rows):
        out.blob(f"V3_TRUSTED_{i}_ID", ski(c))
    out.text("static const urdos_rsp_ci_key V3_TRUSTED[] = {")
    for i, (c, curve) in enumerate(rows):
        pt = ", ".join(f"0x{b:02X}" for b in point(c.public_key()))
        out.text(f"    {{ V3_TRUSTED_{i}_ID, 20u, {{ {CURVE_C[curve]}, {{ {pt} }} }} }},")
    out.text("};")
    return [ski(c) for c, _ in rows]


def build_cert(subject, issuer, public, signer, aki, ku, bc, policy, policy_critical, san_oid, serial=0x7001, ski_value=None):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public).serial_number(serial)
         .not_valid_before(datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc))
         .not_valid_after(datetime.datetime(2040, 1, 1, tzinfo=datetime.timezone.utc))
         .add_extension(x509.AuthorityKeyIdentifier(aki, None, None), critical=False)
         .add_extension(x509.SubjectKeyIdentifier(ski_value) if ski_value else x509.SubjectKeyIdentifier.from_public_key(public), critical=False))
    if ku is not None:
        b = b.add_extension(ku, critical=True)
    if bc is not None:
        b = b.add_extension(bc, critical=True)
    b = b.add_extension(x509.CertificatePolicies([x509.PolicyInformation(ObjectIdentifier(policy), None)]), critical=policy_critical)
    b = b.add_extension(x509.SubjectAlternativeName([x509.RegisteredID(ObjectIdentifier(san_oid))]), critical=False)
    return b.sign(signer, hashes.SHA256(), ecdsa_deterministic=True).public_bytes(serialization.Encoding.DER)


def usage(digital=False, cert_sign=True, crl_sign=True):
    return x509.KeyUsage(digital, False, False, False, False, cert_sign, crl_sign, False, False)


def ec_key(label: str, curve=ec.SECP256R1()):
    return ec.derive_private_key(int.from_bytes(hashlib.sha256(b"urdos rsp_v3|" + label.encode()).digest(), "big") % (2 ** 255) + 1, curve)


def chains(out: Out, trusted_ids: list) -> None:
    rows = []

    def add(label, leaf, others, role, verdict, link="URDOS_RSP_LINK_NONE", variant=None, ci=-1):
        expected_key = expected_oid = None
        if verdict == "URDOS_RSP_OK":
            c = x509.load_der_x509_certificate(leaf)
            expected_key, expected_oid = point(c.public_key()), registered_oid(c)
        rows.append((label, leaf, others, role, verdict, link, variant or "URDOS_RSP_VARIANT_O", ci, expected_key, expected_oid))

    for curve, base in (("NIST", 0), ("BRP", 1)):
        f = files(curve)
        for v in "ABC":
            sub_dp = f["a_dpsub"] if v == "A" else f["c_dpsub"]
            sub_ds = f["a_dsub"] if v == "A" else f["c_dsub"]
            others_dp = [sub_dp] if v == "A" else [f["cisub"]] if v == "B" else [sub_dp, f["cisub"]]
            others_ds = [sub_ds] if v == "A" else [f["cisub"]] if v == "B" else [sub_ds, f["cisub"]]
            var = f"URDOS_RSP_VARIANT_{v}"
            add(f"{curve} Variant {v} CERT.DPauth", f["auth"][v], others_dp, "DP_AUTH", "URDOS_RSP_OK", variant=var, ci=base)
            add(f"{curve} Variant {v} CERT.DPpb", f["pb"][v], others_dp, "DP_PB", "URDOS_RSP_OK", variant=var, ci=base)
            add(f"{curve} Variant {v} CERT.DSauth", f["ds"][v], others_ds, "DS_AUTH", "URDOS_RSP_OK", variant=var, ci=base)
        add(f"{curve} Variant C, the list upside down", f["auth"]["C"], [f["cisub"], f["c_dpsub"]], "DP_AUTH", "URDOS_RSP_OK", variant="URDOS_RSP_VARIANT_C", ci=base)
        add(f"{curve} Variant O CERT.DPauth", f["o_auth"], [], "DP_AUTH", "URDOS_RSP_OK", ci=2 + base)
        add(f"{curve} Variant O with a SubCA beside", f["o_auth"], [f["cisub"]], "DP_AUTH", "URDOS_RSP_MALFORMED", "URDOS_RSP_LINK_OTHERS")
        # Without otherCertsInChain the leaf is held to Variant O, whose policies are v2.7's: its v3 policy is the first that is wrong.
        add(f"{curve} Variant A without its SubCA", f["auth"]["A"], [], "DP_AUTH", "URDOS_RSP_ROLE")
        add(f"{curve} Variant C without the CI SubCA", f["auth"]["C"], [f["c_dpsub"]], "DP_AUTH", "URDOS_RSP_CI_UNKNOWN", "URDOS_RSP_LINK_SUBCA")
        add(f"{curve} Variant C with three others", f["auth"]["C"], [f["c_dpsub"], f["cisub"], f["cisub"]], "DP_AUTH", "URDOS_RSP_MALFORMED", "URDOS_RSP_LINK_OTHERS")
        add(f"{curve} Variant A with the CI SubCA beside", f["auth"]["A"], [f["a_dpsub"], f["cisub"]], "DP_AUTH", "URDOS_RSP_MALFORMED", "URDOS_RSP_LINK_OTHERS")
        add(f"{curve} Variant A CERT.DPauth asked as CERT.DPpb", f["auth"]["A"], [f["a_dpsub"]], "DP_PB", "URDOS_RSP_ROLE")
        add(f"{curve} Variant A CERT.DPauth asked as CERT.DSauth", f["auth"]["A"], [f["a_dpsub"]], "DS_AUTH", "URDOS_RSP_ROLE", "URDOS_RSP_LINK_SUBCA")
    # Made here under the SGP.26 NIST keys, each wrong in one way (SGP.22 v3.1 Tables 10a, 12b, 13).
    f = files("NIST")
    cisub = x509.load_der_x509_certificate(f["cisub"])
    sub_key = ec_key("dp subca")
    leaf_key = ec_key("dp auth leaf")
    sub_name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RSP Test"), x509.NameAttribute(NameOID.COMMON_NAME, "Test DP SubCA example.test")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RSP Test"), x509.NameAttribute(NameOID.COMMON_NAME, "Test SM-DP+ example.test")])
    sub_ski = x509.SubjectKeyIdentifier.from_public_key(sub_key.public_key()).digest

    def sub(ku=usage(), bc=x509.BasicConstraints(True, 0), policy=ROLE_OID["DP_SUBCA"], critical=False, name=sub_name, public=None):
        return build_cert(name, cisub.subject, public or sub_key.public_key(), f["cisub_key"], ski(cisub), ku, bc, policy, critical, "2.999.10")

    def leaf(policy=ROLE_OID["DP_AUTH"], issuer=sub_name, name=leaf_name):
        return build_cert(name, issuer, leaf_key.public_key(), sub_key, sub_ski, usage(True, False, False), None, policy, True, "2.999.11")

    good_leaf = leaf()
    add("made: Variant C, under a DP SubCA made here", good_leaf, [sub(), f["cisub"]], "DP_AUTH", "URDOS_RSP_OK", variant="URDOS_RSP_VARIANT_C", ci=0)
    add("made: a DP SubCA without cRLSign (Table 12b: conditional)", good_leaf, [sub(ku=usage(crl_sign=False)), f["cisub"]], "DP_AUTH", "URDOS_RSP_OK",
        variant="URDOS_RSP_VARIANT_C", ci=0)
    add("made: a DP SubCA with digitalSignature", good_leaf, [sub(ku=usage(digital=True)), f["cisub"]], "DP_AUTH", "URDOS_RSP_KEY_USAGE", "URDOS_RSP_LINK_SUBCA")
    add("made: a DP SubCA without keyCertSign", good_leaf, [sub(ku=usage(cert_sign=False)), f["cisub"]], "DP_AUTH", "URDOS_RSP_KEY_USAGE", "URDOS_RSP_LINK_SUBCA")
    add("made: a DP SubCA that is no CA", good_leaf, [sub(bc=x509.BasicConstraints(False, None)), f["cisub"]], "DP_AUTH", "URDOS_RSP_CA", "URDOS_RSP_LINK_SUBCA")
    add("made: a DP SubCA with a path length of 1", good_leaf, [sub(bc=x509.BasicConstraints(True, 1)), f["cisub"]], "DP_AUTH", "URDOS_RSP_CA", "URDOS_RSP_LINK_SUBCA")
    add("made: a DP SubCA without a path length", good_leaf, [sub(bc=x509.BasicConstraints(True, None)), f["cisub"]], "DP_AUTH", "URDOS_RSP_CA", "URDOS_RSP_LINK_SUBCA")
    add("made: a DP SubCA with critical policies", good_leaf, [sub(critical=True), f["cisub"]], "DP_AUTH", "URDOS_RSP_CRITICALITY", "URDOS_RSP_LINK_SUBCA")
    add("made: a DP SubCA without basic constraints", good_leaf, [sub(bc=None), f["cisub"]], "DP_AUTH", "URDOS_RSP_EXTENSION_MISSING", "URDOS_RSP_LINK_SUBCA")
    add("made: a SubCA of the SM-DS above CERT.DPauth", good_leaf, [sub(policy=ROLE_OID["DS_SUBCA"]), f["cisub"]], "DP_AUTH", "URDOS_RSP_ROLE", "URDOS_RSP_LINK_SUBCA")
    add("made: the v2 policy on a leaf under a SubCA", leaf(policy=ROLE_OID["DP_AUTH_V2"]), [sub(), f["cisub"]], "DP_AUTH", "URDOS_RSP_ROLE")
    add("made: the leaf's issuer is not the SubCA's subject", leaf(issuer=leaf_name), [sub(), f["cisub"]], "DP_AUTH", "URDOS_RSP_MALFORMED", "URDOS_RSP_LINK_NAME")
    # A343: Table 13, the subject "SHALL include at least 'organization' and 'commonName' attributes".
    add("made: a leaf whose subject has no commonName", leaf(name=x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RSP Test")])),
        [sub(), f["cisub"]], "DP_AUTH", "URDOS_RSP_MALFORMED")
    add("made: a leaf whose subject has no organization",
        leaf(name=x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "SE"), x509.NameAttribute(NameOID.COMMON_NAME, "Test SM-DP+ example.test")])),
        [sub(), f["cisub"]], "DP_AUTH", "URDOS_RSP_MALFORMED")
    add("made: a leaf whose subject has both in one RDN and more", leaf(name=x509.Name([
        x509.RelativeDistinguishedName([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RSP Test"),
                                        x509.NameAttribute(NameOID.COMMON_NAME, "Test SM-DP+ example.test")]),
        x509.RelativeDistinguishedName([x509.NameAttribute(NameOID.COUNTRY_NAME, "SE")])])),
        [sub(), f["cisub"]], "DP_AUTH", "URDOS_RSP_OK", variant="URDOS_RSP_VARIANT_C", ci=0)
    # A CI SubCA below a certificate that says it is a DP SubCA, made with the CI's own name and key identifier: Figure 30a has no such order.
    ci = f["ci"]
    above = build_cert(ci.subject, ci.subject, ec_key("above").public_key(), ec_key("above"), b"\x01" * 20, usage(), x509.BasicConstraints(True, 0),
                       ROLE_OID["DP_SUBCA"], False, "2.999.12", ski_value=ski(ci))
    add("made: a CI SubCA under a DP SubCA", f["auth"]["B"], [f["cisub"], above], "DP_AUTH", "URDOS_RSP_MALFORMED", "URDOS_RSP_LINK_ORDER")
    # CISubCA without cRLSign: Table 10a has it always. Made under the CI's key with the SGP.26 CI SubCA's name and key.
    cisub_no_crl = build_cert(cisub.subject, ci.subject, cisub.public_key(), f["ci_key"], ski(ci), usage(crl_sign=False), x509.BasicConstraints(True, None),
                              ROLE_OID["CI_SUBCA"], True, "2.999.1", ski_value=ski(cisub))
    add("made: a CI SubCA without cRLSign", f["auth"]["B"], [cisub_no_crl], "DP_AUTH", "URDOS_RSP_KEY_USAGE", "URDOS_RSP_LINK_SUBCA")
    cisub_path = build_cert(cisub.subject, ci.subject, cisub.public_key(), f["ci_key"], ski(ci), usage(), x509.BasicConstraints(True, 1),
                            ROLE_OID["CI_SUBCA"], True, "2.999.1", ski_value=ski(cisub))
    add("made: a CI SubCA with a path length", f["auth"]["B"], [cisub_path], "DP_AUTH", "URDOS_RSP_CA", "URDOS_RSP_LINK_SUBCA")
    cisub_ok = build_cert(cisub.subject, ci.subject, cisub.public_key(), f["ci_key"], ski(ci), usage(), x509.BasicConstraints(True, None),
                          ROLE_OID["CI_SUBCA"], True, "2.999.1", ski_value=ski(cisub))
    add("made: the CI SubCA made again as Table 10a has it", f["auth"]["B"], [cisub_ok], "DP_AUTH", "URDOS_RSP_OK", variant="URDOS_RSP_VARIANT_B", ci=0)

    out.text("typedef struct { const char *name; const uint8_t *leaf; size_t leaf_len; const uint8_t *other[3]; size_t other_len[3]; size_t others; "
             "urdos_rsp_role role; urdos_rsp_verdict verdict; uint8_t link; uint8_t variant; int ci; const uint8_t *key; const uint8_t *oid; size_t oid_len; } v3_chain;")
    body = []
    for i, (label, lf, others, role, verdict, link, variant, ci_index, k, o) in enumerate(rows):
        ln = out.blob(f"V3_CH{i}_LEAF", lf)
        names = [out.blob(f"V3_CH{i}_O{j}", d) for j, d in enumerate(others)]
        pad = names + ["NULL"] * (3 - len(names))
        lens = [f"sizeof({n})" for n in names] + ["0u"] * (3 - len(names))
        kn = out.blob(f"V3_CH{i}_KEY", k) if k else "NULL"
        on = out.blob(f"V3_CH{i}_OID", o) if o else "NULL"
        body.append(f'    {{ "{label}", {ln}, sizeof({ln}), {{ {", ".join(pad)} }}, {{ {", ".join(lens)} }}, {len(others)}u, URDOS_RSP_ROLE_{role}, {verdict}, '
                    f'{link}, {variant}, {ci_index}, {kn}, {on}, {len(o) if o else 0}u }},')
    out.text("static const v3_chain V3_CHAINS[] = {")
    out.lines.extend(body)
    out.text("};")


# ---- the CRLs (C18) ----

def utc(y, m, d):
    return datetime.datetime(y, m, d, tzinfo=datetime.timezone.utc)


def number(when: datetime.datetime) -> int:
    return int(when.strftime("%Y%m%d%H%M%S"))


def make_crl(issuer_name, issuer_key, aki, uri, this_update, next_update, revoked=(), only_user=False, only_ca=False, delta=False, signer=None):
    b = (x509.CertificateRevocationListBuilder().issuer_name(issuer_name).last_update(this_update).next_update(next_update)
         .add_extension(x509.AuthorityKeyIdentifier(aki, None, None), critical=True).add_extension(x509.CRLNumber(1), critical=False)
         .add_extension(x509.IssuingDistributionPoint(full_name=[x509.UniformResourceIdentifier(uri)], relative_name=None,
                                                      only_contains_user_certs=only_user, only_contains_ca_certs=only_ca, only_some_reasons=None,
                                                      indirect_crl=False, only_contains_attribute_certs=False), critical=True))
    if delta:
        b = b.add_extension(x509.DeltaCRLIndicator(1), critical=True)
    for serial in revoked:
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(this_update).build())
    return b.sign(signer or issuer_key, hashes.SHA256(), ecdsa_deterministic=True).public_bytes(serialization.Encoding.DER)


def crls(out: Out) -> None:
    f = files("NIST")
    leaf, dpsub, cisub, ci = (x509.load_der_x509_certificate(d) for d in (f["auth"]["C"], f["c_dpsub"], f["cisub"])), None, None, f["ci"]
    leaf, dpsub, cisub = [x509.load_der_x509_certificate(d) for d in (f["auth"]["C"], f["c_dpsub"], f["cisub"])]
    chain = [f["auth"]["C"], f["c_dpsub"], f["cisub"]]

    def uri(c, n=1):
        points = c.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        return [p.full_name[0].value for p in points][n - 1]

    t_ci, t_sub, t_leaf, nxt = utc(2025, 6, 1), utc(2025, 7, 1), utc(2025, 8, 1), utc(2026, 12, 31)

    def c_leaf(**kw):
        return make_crl(dpsub.subject, f["c_dpsub_key"], ski(dpsub), kw.pop("uri", uri(leaf)), kw.pop("this", t_leaf), kw.pop("next", nxt), **kw)

    def c_dpsub(**kw):
        return make_crl(cisub.subject, f["cisub_key"], ski(cisub), kw.pop("uri", uri(dpsub)), kw.pop("this", t_sub), kw.pop("next", nxt), **kw)

    def c_cisub(**kw):
        return make_crl(ci.subject, f["ci_key"], ski(ci), kw.pop("uri", uri(cisub)), kw.pop("this", t_ci), kw.pop("next", nxt), **kw)

    good = [c_leaf(), c_dpsub(), c_cisub()]
    ltr_good = number(t_sub)
    rows = [
        ("three CRLs, each in scope", good, 0, "OK", ltr_good, True),
        ("three CRLs in another order", [good[2], good[0], good[1]], 0, "OK", ltr_good, True),
        ("a lower time reference above the CRLs' already", good, 20250901000000, "OK", 20250901000000, False),
        ("the leaf revoked", [c_leaf(revoked=[leaf.serial_number]), good[1], good[2]], 0, "REVOKED_CERT", ltr_good, True),
        ("the DP SubCA revoked", [good[0], c_dpsub(revoked=[1, dpsub.serial_number]), good[2]], 0, "REVOKED_CERT", ltr_good, True),
        ("the CI SubCA revoked", [good[0], good[1], c_cisub(revoked=[cisub.serial_number])], 0, "REVOKED_CERT", ltr_good, True),
        ("other serials revoked", [c_leaf(revoked=[leaf.serial_number + 1, 7]), good[1], good[2]], 0, "OK", ltr_good, True),
        ("no CRL of the leaf", good[1:], 0, "MISSING_CRL", ltr_good, True),
        ("no CRL at all", [], 0, "MISSING_CRL", 0, False),
        ("the leaf's CRL of another distribution point", [c_leaf(uri="http://smdp.test.example.com/CRL-9.crl"), good[1], good[2]], 0, "MISSING_CRL", ltr_good, True),
        ("the leaf's CRL of the second distribution point", [c_leaf(uri=uri(leaf, 2)), good[1], good[2]], 0, "OK", ltr_good, True),
        ("the leaf's CRL signed with another key", [c_leaf(signer=f["cisub_key"]), good[1], good[2]], 0, "INVALID_CRL_SIGNATURE", 0, False),
        ("a CRL whose key nobody has", [make_crl(dpsub.subject, f["c_dpsub_key"], b"\x5A" * 20, uri(leaf), t_leaf, nxt), good[1], good[2]], 0,
         "INVALID_CRL_SIGNATURE", 0, False),
        ("a lower time reference beyond every window", good, 20300101000000, "INVALID_CERT_OR_CRL_TIME", 20300101000000, False),
        ("the CI's CRL expired before the leaf was issued", [good[0], good[1], c_cisub(this=utc(2023, 1, 1), next=utc(2024, 1, 1))], 0,
         "INVALID_CERT_OR_CRL_TIME", ltr_good, True),
        ("the leaf's CRL only for CA certificates", [c_leaf(only_ca=True), good[1], good[2]], 0, "INVALID_CERT_OR_CRL_CONFIGURATION", ltr_good, True),
        ("the CI's CRL only for user certificates", [good[0], good[1], c_cisub(only_user=True)], 0, "INVALID_CERT_OR_CRL_CONFIGURATION", ltr_good, True),
        ("the leaf's CRL a delta CRL", [c_leaf(delta=True), good[1], good[2]], 0, "INVALID_CERT_OR_CRL_CONFIGURATION", ltr_good, True),
    ]
    out.text("typedef struct { const char *name; const uint8_t *crl[3]; size_t crl_len[3]; size_t crls; uint64_t ltr; urdos_crl_result result; "
             "uint64_t ltr_after; bool raised; } v3_crl_case;")
    for i, d in enumerate(chain):
        out.blob(f"V3_CRL_CHAIN_{i}", d)
    body = []
    for i, (label, lists, ltr, result, after, raised) in enumerate(rows):
        names = [out.blob(f"V3_CRL{i}_{j}", d) for j, d in enumerate(lists)]
        pad = names + ["NULL"] * (3 - len(names))
        lens = [f"sizeof({n})" for n in names] + ["0u"] * (3 - len(names))
        body.append(f'    {{ "{label}", {{ {", ".join(pad)} }}, {{ {", ".join(lens)} }}, {len(lists)}u, {ltr}u, URDOS_CRL_{result}, {after}u, {"true" if raised else "false"} }},')
    out.text("static const v3_crl_case V3_CRLS[] = {")
    out.lines.extend(body)
    out.text("};")
    # The window of the Variant C chain with the three good CRLs: TWL the leaf CRL's thisUpdate, TWH the CRLs' nextUpdate.
    out.text(f"#define V3_CRL_WINDOW_LOW {number(t_leaf)}u")
    out.text(f"#define V3_CRL_WINDOW_HIGH {number(nxt)}u")


def times(out: Out) -> None:
    rows = [(tlv(0x17, b"491231235959Z"), True, 20491231235959), (tlv(0x17, b"500101000000Z"), True, 19500101000000),
            (tlv(0x18, b"20500101000000Z"), True, 20500101000000), (tlv(0x18, b"99991231235959Z"), True, 99991231235959),
            (tlv(0x17, b"491231235959"), False, 0), (tlv(0x17, b"4912312359Z"), False, 0), (tlv(0x17, b"491331235959Z"), False, 0),
            (tlv(0x17, b"491200235959Z"), False, 0), (tlv(0x17, b"491231245959Z"), False, 0), (tlv(0x18, b"20500101000000.5Z"), False, 0),
            (tlv(0x18, b"2050010100000Z"), False, 0), (tlv(0x17, b"49123123595AZ"), False, 0), (tlv(0x04, b"491231235959Z"), False, 0),
            (b"", False, 0), (b"\x17", False, 0), (b"\x17\x0D49", False, 0), (tlv(0x17, b"491231235959Z") + b"\x00", False, 0)]
    body = []
    for i, (d, ok, value) in enumerate(rows):
        n = out.blob(f"V3_TIME{i}", d)
        body.append(f"    {{ {n}, {len(d)}u, {'true' if ok else 'false'}, {value}u }},")
    out.text("static const struct { const uint8_t *der; size_t len; bool ok; uint64_t value; } V3_TIMES[] = {")
    out.lines.extend(body)
    out.text("};")


def es10(out: Out) -> None:
    from pySim.esim import rsp
    v3 = rsp.asn1_v3()
    v2 = rsp.asn1
    f = files("NIST")
    txid = bytes(range(1, 17))
    signed1 = {"transactionId": txid, "euiccChallenge": b"\x11" * 16, "serverAddress": "smdp.example.test", "serverChallenge": b"\x22" * 16}
    device = {"tac": b"\x35\x29\x06\x11", "deviceCapabilities": {}}
    common = ("ctxParamsForCommonAuthentication", {"matchingId": "MATCHING-1", "deviceInfo": device})

    def certificate(d):
        return v3.decode("Certificate", d)

    def crl_value(d):
        return v3.decode("CertificateList", d)

    good = [make_crl(x509.load_der_x509_certificate(f["c_dpsub"]).subject, f["c_dpsub_key"], ski(x509.load_der_x509_certificate(f["c_dpsub"])),
                     "http://smdp.test.example.com/CRL-1.crl", utc(2025, 8, 1), utc(2026, 12, 31))]
    rows = []

    def add(label, data, status, facts):
        rows.append((label, data, status, facts))

    req = {"serverSigned1": dict(signed1, sessionContext={"serverSvn": b"\x03\x01\x00", "crlStaplingV3Used": True},
                                  serverRspCapability=(b"\x80", 1)),
           "serverSignature1": b"\x33" * 64, "euiccCiPKIdToBeUsed": b"\x44" * 20, "serverCertificate": certificate(f["auth"]["C"]),
           "ctxParams1": common, "otherCertsInChain": [certificate(f["c_dpsub"]), certificate(f["cisub"])], "crlList": [crl_value(c) for c in good]}
    add("v3.1 with stapling, a chain of Variant C and a CRL", v3.encode("AuthenticateServerRequest", req), "FINE",
        dict(v3=1, stapling=1, capability=1, others=2, crls=1, ctx=0, txid=16, ci=20, ci3=0))
    req2 = {"serverSigned1": dict(signed1, sessionContext={"serverSvn": b"\x03\x01\x00", "crlStaplingV3Used": False, "euiccCiPKIdToBeUsedV3": b"\x55" * 20}),
            "serverSignature1": b"\x33" * 64, "serverCertificate": certificate(f["auth"]["A"]),
            "ctxParams1": ("ctxParamsForDeviceChange", {"iccid": bytes.fromhex("98001032547698103214"), "deviceInfo": device}),
            "otherCertsInChain": [certificate(f["a_dpsub"])]}
    add("v3.1 without euiccCiPKIdToBeUsed, for a Device Change", v3.encode("AuthenticateServerRequest", req2), "FINE",
        dict(v3=1, stapling=0, capability=0, others=1, crls=0, ctx=1, txid=16, ci=-1, ci3=20))
    req3 = {"serverSigned1": signed1, "serverSignature1": b"\x33" * 64, "euiccCiPKIdToBeUsed": b"\x44" * 20, "serverCertificate": certificate(f["o_auth"]),
            "ctxParams1": ("ctxParamsForPushServiceRegistration", {"selectedPushService": "2.999.5", "pushToken": "token"})}
    add("v3.1 for a Push Service registration", v3.encode("AuthenticateServerRequest", req3), "FINE",
        dict(v3=1, stapling=0, capability=0, others=0, crls=0, ctx=3, txid=16, ci=20, ci3=0))
    req4 = {"serverSigned1": signed1, "serverSignature1": b"\x33" * 64, "euiccCiPKIdToBeUsed": b"\x44" * 20, "serverCertificate": certificate(f["o_auth"]),
            "ctxParams1": ("ctxParamsForCommonAuthentication", {"matchingId": "MATCHING-1", "deviceInfo": device})}
    v2_der = v2.encode("AuthenticateServerRequest", req4)
    add("v2.7 as it is", v2_der, "FINE", dict(v3=0, stapling=0, capability=0, others=0, crls=0, ctx=0, txid=16, ci=20, ci3=0))
    # A transactionId of 17 octets in a request of v3.1: the type has it 1 to 16; the card answers transactionIdError.
    whole = v3.encode("AuthenticateServerRequest", req)
    members = split(content_of(whole, 2))
    signed_members = split(content_of(members[0], 1))
    signed_members[0] = tlv(0x80, txid + b"\x17")
    members[0] = tlv(0x30, b"".join(signed_members))
    long_txid = tlv(0xBF38, b"".join(members))
    add("v3.1 with a transactionId of 17 octets", long_txid, "FINE", dict(v3=1, stapling=1, capability=1, others=2, crls=1, ctx=0, txid=0, ci=20, ci3=0))
    three = v3.encode("AuthenticateServerRequest", dict(req, otherCertsInChain=[certificate(f["c_dpsub"]), certificate(f["cisub"]), certificate(f["cisub"])]))
    add("three certificates in otherCertsInChain", three, "BAD", {})
    five = v3.encode("AuthenticateServerRequest", dict(req, crlList=[crl_value(good[0])] * 5))
    add("five CRLs", five, "BAD", {})
    add("nothing", b"", "BAD", {})
    add("one octet", b"\xBF", "BAD", {})
    add("a cut header", v2_der[:3], "BAD", {})
    add("a length beyond the octets", v2_der[:-1], "BAD", {})
    out.text("typedef struct { const char *name; const uint8_t *der; size_t len; urdos_es10_status status; int v3; int stapling; uint32_t capability; "
             "int others; int crls; int ctx; int txid; int ci; int ci3; } v3_authenticate;")
    body = []
    for i, (label, d, status, facts) in enumerate(rows):
        n = out.blob(f"V3_AUTH{i}", d)
        g = lambda k: facts.get(k, 0)  # noqa: E731
        body.append(f'    {{ "{label}", {n}, sizeof({n}), URDOS_ES10_{status}, {g("v3")}, {g("stapling")}, {g("capability")}u, {g("others")}, {g("crls")}, '
                    f'{g("ctx")}, {g("txid")}, {facts.get("ci", 0)}, {g("ci3")} }},')
    out.text("static const v3_authenticate V3_AUTHENTICATE[] = {")
    out.lines.extend(body)
    out.text("};")

    # The five functions' requests, by pySim's v3.1 module.
    sig = b"\x66" * 64
    signed = [
        (0x45, "VerifySmdsResponseRequest", {"smdsSigned2": {"transactionId": txid, "requestSpecificData": ("eventList", {"eventEntries": [
            {"eventId": "EV1", "rspServerAddress": "smdp.example.test", "eventType": 1}]})}, "smdsSignature2": sig}, {}),
        (0x4D, "PrepareDeviceChangeRequest", {"smdpSigned4": {"transactionId": txid, "ccRequiredFlag": True}, "smdpSignature4": sig, "hashCc": b"\x77" * 32},
         dict(cc=1, hash=1)),
        (0x4B, "VerifyDeviceChangeRequest", {"smdpSigned5": {"transactionId": txid, "deviceChangeResponse": ("deviceChangeData", {
            "iccid": bytes.fromhex("98001032547698103214"), "activationCodeForDc": "1$smdp.example.test$DC", "deleteOldProfile": None,
            "deleteNotificationForDcSupport": None, "notificationAddress": "smdp.example.test"})}, "smdpSignature5": sig},
         dict(delete=1, dn=1, address=17)),
        (0x4B, "VerifyDeviceChangeRequest", {"smdpSigned5": {"transactionId": txid, "deviceChangeResponse": ("encryptedDeviceChangeData", {
            "controlRefTemplate": {"keyType": b"\x88", "keyLen": b"\x10", "hostId": b"\x01"}, "eacSmdpOtpk": b"\x04" + b"\x01" * 64,
            "sequenceOf87": [b"\x01\x02"]})}, "smdpSignature5": sig}, dict(encrypted=1)),
        (0x60, "VerifySmdpResponseRequest", {"smdpSigned6": {"transactionId": txid, "requestSpecificData": ("retryData", {"retryDelay": 5, "dcSessionId": b"\x09"})},
                                             "smdpSignature6": sig}, {}),
        (0x62, "VerifyProfileRecoveryRequest", {"smdpSigned4": {"transactionId": txid, "ccRequiredFlag": False, "activationCodeForProfileRecovery": "1$x$y"},
                                                "smdpSignature4": sig}, {}),
    ]
    out.text("typedef struct { const char *name; uint32_t tag; const uint8_t *der; size_t len; int cc; int hash; int encrypted; int delete_old; int dn; int address; } v3_signed;")
    body = []
    for i, (tag, typ, value, facts) in enumerate(signed):
        d = v3.encode(typ, value)
        n = out.blob(f"V3_SIGNED{i}", d)
        g = lambda k: facts.get(k, 0)  # noqa: E731
        body.append(f'    {{ "{typ}", 0x{tag:02X}u, {n}, sizeof({n}), {g("cc")}, {g("hash")}, {g("encrypted")}, {g("delete")}, {g("dn")}, {g("address")} }},')
    out.text("static const v3_signed V3_SIGNED[] = {")
    out.lines.extend(body)
    out.text("};")
    # The answers, as pySim's v3.1 module writes them.
    answers = [
        ("V3_ANSWER_SMDS_OK", v3.encode("VerifySmdsResponseResponse", ("verifySmdsResponseOk", None))),
        ("V3_ANSWER_SMDS_5", v3.encode("VerifySmdsResponseResponse", ("verifySmdsResponseError", 5))),
        ("V3_ANSWER_SMDP_OK", v3.encode("VerifySmdpResponseResponse", ("verifySmdpResponseOk", None))),
        ("V3_ANSWER_SMDP_2", v3.encode("VerifySmdpResponseResponse", ("verifySmdpResponseError", 2))),
        ("V3_ANSWER_RECOVERY_OK", v3.encode("VerifyProfileRecoveryResponse", ("verifyProfileRecoveryOk", None))),
        ("V3_ANSWER_RECOVERY_4", v3.encode("VerifyProfileRecoveryResponse", ("verifyProfileRecoveryError", 4))),
        ("V3_ANSWER_DC_8", v3.encode("VerifyDeviceChangeResponse", ("verifyDeviceChangeError", 8))),
        ("V3_ANSWER_DC_OK", v3.encode("VerifyDeviceChangeResponse", ("verifyDeviceChangeOk", signed[2][2]["smdpSigned5"]["deviceChangeResponse"][1]))),
        ("V3_ANSWER_PDC_5", v3.encode("PrepareDeviceChangeResponse", ("prepareDeviceChangeResponseError", {"transactionId": txid, "downloadErrorCode": 5}))),
        ("V3_ANSWER_ALERT_METADATA", v3.encode("AlertData", ("metadataUpdateEnabledProfile", {"iccid": bytes.fromhex("98001032547698103214"), "tagList": b"\x91\x92"}))),
        ("V3_ANSWER_ALERT_METADATA_NO_ICCID", v3.encode("AlertData", ("metadataUpdateEnabledProfile", {"tagList": b"\x99"}))),
        ("V3_ANSWER_ALERT_POLLING", v3.encode("AlertData", ("pendingOperationAlert", ("pollingAddress", None)))),
        ("V3_ANSWER_ALERT_ROOT", v3.encode("AlertData", ("pendingOperationAlert", ("rootSmds", None)))),
        ("V3_ANSWER_ALERT_DEFAULT", v3.encode("AlertData", ("pendingOperationAlert", ("defaultSmdp", None)))),
        ("V3_ANSWER_ALERT_EXPLICIT", v3.encode("AlertData", ("pendingOperationAlert", ("explicitAddress", "smds.example.test")))),
        ("V3_ANSWER_AUTH_ERROR_14", v3.encode("AuthenticateServerResponse", ("authenticateResponseError", {"transactionId": txid, "authenticateErrorCode": 14}))),
        ("V3_TXID", txid),
    ]
    for name, d in answers:
        out.blob(name, d)
    # PrepareDeviceChangeResponseOk with a signature of zeros, as the card's first step writes it.
    ok = v3.encode("PrepareDeviceChangeResponse", ("prepareDeviceChangeResponseOk", {"euiccSigned3": {"transactionId": txid, "hashCc": b"\x77" * 32},
                                                                                       "euiccSignature3": bytes(64)}))
    out.blob("V3_ANSWER_PDC_OK_ZEROS", ok)
    out.blob("V3_EUICC_SIGNED3", v3.encode("EUICCSigned3", {"transactionId": txid, "hashCc": b"\x77" * 32}))
    metadata = v3.encode("NotificationMetadata", {"seqNumber": 7, "profileManagementOperation": (b"\x10", 4), "notificationAddress": "smdp.example.test",
                                                  "iccid": bytes.fromhex("98001032547698103214")})
    out.blob("V3_DN_METADATA", metadata)
    out.blob("V3_DN_SIGNATURE", tlv(0x5F37, b"\x88" * 64))
    out.blob("V3_DN_WHOLE", v3.encode("DeleteNotificationForDc", {"notificationMetadata": v3.decode("NotificationMetadata", metadata),
                                                                   "euiccNotificationSignature": b"\x88" * 64}))


def read_length(d: bytes, at: int):
    first = d[at]
    if first < 0x80:
        return first, at + 1
    n = first & 0x7F
    return int.from_bytes(d[at + 1:at + 1 + n], "big"), at + 1 + n


def content_of(d: bytes, tag_len: int) -> bytes:
    n, at = read_length(d, tag_len)
    return d[at:at + n]


def split(d: bytes) -> list:
    """The TLVs one after the other, whole (tags of one or two octets)."""
    items, at = [], 0
    while at < len(d):
        tag_len = 2 if d[at] & 0x1F == 0x1F else 1
        n, body = read_length(d, at + tag_len)
        items.append(d[at:body + n])
        at = body + n
    return items


def session(out: Out) -> None:
    """What tests/test_rsp_v3.c's sessions on the card take: SGP.26 certificates and the private keys that sign as their servers."""
    f = files("NIST")
    a = ABC / "Variant A"

    def scalar(path):
        return key(path).private_numbers().private_value.to_bytes(32, "big")

    def record(c):
        return bytes([1, 20]) + ski(c) + point(c.public_key())

    out.blob("V3_S_CI_RECORDS", record(f["ci"]) + record(f["o_ci"]))
    out.blob("V3_S_DPAUTH", f["auth"]["A"])
    out.blob("V3_S_DPAUTH_SK", scalar(a / "SM-DP+/SM_DPauth/SK_S_SM_DPauth_SIG_NIST.pem"))
    out.blob("V3_S_DPSUB", f["a_dpsub"])
    out.blob("V3_S_DPPB", f["pb"]["A"])
    out.blob("V3_S_DPPB_SK", scalar(a / "SM-DP+/SM_DPpb/SK_S_SM_DPpb_SIG_NIST.pem"))
    out.blob("V3_S_DPPB_C", f["pb"]["C"])
    out.blob("V3_S_DSAUTH", f["ds"]["A"])
    out.blob("V3_S_DSAUTH_SK", scalar(a / "SM-DS/SM_DSauth/SK_S_SM_DSauth_SIG_NIST.pem"))
    out.blob("V3_S_DSSUB", f["a_dsub"])
    out.blob("V3_S_CISUB", f["cisub"])
    o = VO / "SM-DP+"
    out.blob("V3_S_O_DPAUTH", f["o_auth"])
    out.blob("V3_S_O_DPAUTH_SK", scalar(o / "SM_DPauth/SK_S_SM_DPauth_SIG_NIST.pem"))
    out.blob("V3_S_O_DPPB", der(o / "SM_DPpb/CERT_S_SM_DPpb_VARO_SIG_NIST.der"))
    out.blob("V3_S_O_DPPB_SK", scalar(o / "SM_DPpb/SK_S_SM_DPpb_SIG_NIST.pem"))
    o_auth = x509.load_der_x509_certificate(f["o_auth"])
    points = o_auth.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    out.blob("V3_S_O_CRL", make_crl(f["o_ci"].subject, key(VO / "CI/SK_CI_SIG_NIST.pem"), ski(f["o_ci"]), points[0].full_name[0].value,
                                    utc(2025, 9, 1), utc(2026, 12, 31)))
    out.text(f"#define V3_S_O_CRL_THIS_UPDATE {number(utc(2025, 9, 1))}u")
    out.blob("V3_S_CI_ID", ski(f["ci"]))
    out.blob("V3_S_O_CI_ID", ski(f["o_ci"]))


# ---- LoadCRL of SGP.22 v2.7 (C18 on the SGP.22 route; E1b) ----

# SGP.22 v2.7 page 212 (clause 5.7.12) as the library has it: the answers are written with this, under the module's
# AUTOMATIC TAGS (page 271). pySim's rsp.asn differs here (missingParts a SEQUENCE OF SEQUENCE { number }, no
# fresherCrlAlreadyLoaded and baseCrlMissing): it is held to the octets where the two agree, and the difference is kept
# as a fact in the include file.
LOAD_CRL_V27 = """LoadCrlV27 DEFINITIONS AUTOMATIC TAGS ::= BEGIN
LoadCRLResponse ::= [53] CHOICE {
loadCRLResponseOk LoadCRLResponseOk,
loadCRLResponseError LoadCRLResponseError
}
LoadCRLResponseOk ::= SEQUENCE {
   missingParts SEQUENCE OF INTEGER OPTIONAL
}
LoadCRLResponseError ::= INTEGER {invalidSignature(1), invalidCRLFormat(2),
notEnoughMemorySpace(3), verificationKeyNotFound(4), fresherCrlAlreadyLoaded(5),
baseCrlMissing(6), undefinedError(127)}
END
"""
LOAD_CRL_ERRORS = {"invalidSignature": 1, "invalidCRLFormat": 2, "notEnoughMemorySpace": 3, "verificationKeyNotFound": 4,
                   "fresherCrlAlreadyLoaded": 5, "baseCrlMissing": 6, "undefinedError": 127}
# SGP.22 v2.7 clause 2.4a.1.0 (page 36) and clause 4.6.2: id-rspExt { 2 23 146 1 2 0 } 1, 2, 3.
EXP_DATE, TOTAL_PARTIAL, PARTIAL = "2.23.146.1.2.0.1", "2.23.146.1.2.0.2", "2.23.146.1.2.0.3"


def gtime(when: datetime.datetime) -> bytes:
    """RFC 5280 clause 4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050."""
    if when.year < 2050:
        return tlv(0x17, when.strftime("%y%m%d%H%M%SZ").encode())
    return tlv(0x18, when.strftime("%Y%m%d%H%M%SZ").encode())


def ext27(oid: str, critical: bool, value: bytes) -> bytes:
    return tlv(0x30, tlv(0x06, oid_content(oid)) + (tlv(0x01, b"\xFF") if critical else b"") + tlv(0x04, value))


def entry27(serial: int, expires=None, reason=1, exp_critical=True, other_critical=False):
    extensions = b""
    if reason is not None:
        extensions += ext27("2.5.29.21", False, tlv(0x0A, bytes([reason])))
    if expires is not None:
        extensions += ext27(EXP_DATE, exp_critical, gtime(expires))
    if other_critical:
        extensions += ext27("2.999.27", True, tlv(0x05, b""))
    return tlv(0x30, integer(serial) + gtime(utc(2025, 3, 1)) + tlv(0x30, extensions))


def crl27(ci, signer, number, this, nxt=None, entries=(), total=None, part=None, base=None, aki_critical=False, number_critical=False,
          idp="full", version=1, inner_alg=None, extra=b"", aki=None, freshest=False, delta_critical=True, with_number=True):
    """A CRL of SGP.22 v2.7 Table 17 by hand (every field reachable), signed with ECDSA-SHA256 deterministically (RFC 6979)."""
    uri = tlv(0x86, b"http://ci.example.test/CRL-A.crl")
    exts = ext27("2.5.29.35", aki_critical, tlv(0x30, tlv(0x80, aki if aki is not None else ski(ci))))
    if with_number:
        exts += ext27("2.5.29.20", number_critical, integer(number))
    if idp == "full":
        exts += ext27("2.5.29.28", True, tlv(0x30, tlv(0xA0, tlv(0xA0, uri))))
    elif idp == "not critical":
        exts += ext27("2.5.29.28", False, tlv(0x30, tlv(0xA0, tlv(0xA0, uri))))
    elif idp == "only CA":
        exts += ext27("2.5.29.28", True, tlv(0x30, tlv(0xA0, tlv(0xA0, uri)) + tlv(0x82, b"\xFF")))
    elif idp == "no point":
        exts += ext27("2.5.29.28", True, tlv(0x30, b""))
    if total is not None:
        exts += ext27(TOTAL_PARTIAL, False, integer(total))
    if part is not None:
        exts += ext27(PARTIAL, False, integer(part))
    if base is not None:
        exts += ext27("2.5.29.27", delta_critical, integer(base))
    if freshest:
        exts += ext27("2.5.29.46", False, tlv(0x30, tlv(0x30, tlv(0xA0, tlv(0xA0, uri)))))
    exts += extra
    tbs = tlv(0x30, integer(version) + tlv(0x30, inner_alg or ECDSA_SHA256) + ci.subject.public_bytes() + gtime(this) +
              (gtime(nxt) if nxt is not None else b"") + (tlv(0x30, b"".join(entries)) if entries else b"") + tlv(0xA0, tlv(0x30, exts)))
    signature = signer.sign(tbs, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    return tlv(0x30, tbs + tlv(0x30, ECDSA_SHA256) + tlv(0x03, b"\x00" + signature))


def load_crl(out: Out) -> None:
    """The ES10b.LoadCRL sequence on the card of test_sessions (CI keys: Variants A, B, C's NIST CI, then Variant O's)."""
    import asn1tools
    from pySim.esim import rsp
    f = files("NIST")
    o_ci, o_key = f["o_ci"], key(VO / "CI/SK_CI_SIG_NIST.pem")
    abc_ci, abc_key = f["ci"], f["ci_key"]
    o_auth = x509.load_der_x509_certificate(f["o_auth"])
    o_pb = x509.load_der_x509_certificate(der(VO / "SM-DP+/SM_DPpb/CERT_S_SM_DPpb_VARO_SIG_NIST.der"))
    # The v2 sessions after the rows meet the time reference of 2026-02-01: both certificates have to outlive it.
    assert o_auth.not_valid_after_utc > utc(2026, 2, 1) and o_pb.not_valid_after_utc > utc(2026, 2, 1)
    spec = asn1tools.compile_string(LOAD_CRL_V27, "der")
    t1, t2, nxt = utc(2025, 9, 1), utc(2025, 10, 1), utc(2026, 12, 31)
    far = utc(2049, 1, 1)
    stray = ec.derive_private_key(int.from_bytes(hashlib.sha256(b"E1b LoadCRL stray CI").digest(), "big") % (2**255), ec.SECP256R1())

    def o(number, **kw):
        return crl27(o_ci, o_key, number, kw.pop("this", t1), kw.pop("nxt", nxt), **kw)

    def answer(result, missing=()):
        if result == "ok":
            value = ("loadCRLResponseOk", {"missingParts": list(missing)} if missing else {})
        else:
            value = ("loadCRLResponseError", LOAD_CRL_ERRORS[result])
        return spec.encode("LoadCRLResponse", value)

    # Each row: what it is, the CRL, the answer the clause gives, what the card's record says of the two serials after it
    # (the Variant O CERT.DPauth and CERT.DPpb: 1 revoked, 0 not), the time reference after it.
    pb_entry = entry27(o_pb.serial_number, far)
    auth_entry = entry27(o_auth.serial_number, far)
    rows = [
        ("a CI the card does not hold", crl27(o_ci, stray, 5, t1, nxt, aki=b"\x5A" * 20), "verificationKeyNotFound", 0, 0, 0),
        ("signed with another key than its CI's", crl27(o_ci, abc_key, 5, t1, nxt), "invalidSignature", 0, 0, 0),
        ("no Authority Key Identifier names a key", crl27(o_ci, o_key, 5, t1, nxt, aki=b""), "verificationKeyNotFound", 0, 0, 0),
        ("version 1", o(5, version=0), "invalidCRLFormat", 0, 0, 0),
        ("another signature algorithm inside", o(5, inner_alg=tlv(0x06, oid_content("1.2.840.10045.4.3.3"))), "invalidCRLFormat", 0, 0, 0),
        ("no nextUpdate", o(5, nxt=None), "invalidCRLFormat", 0, 0, 0),
        ("the Authority Key Identifier critical", o(5, aki_critical=True), "invalidCRLFormat", 0, 0, 0),
        ("no CRL number", o(5, with_number=False), "invalidCRLFormat", 0, 0, 0),
        ("the CRL number critical", o(5, number_critical=True), "invalidCRLFormat", 0, 0, 0),
        ("no issuing distribution point", o(5, idp="none"), "invalidCRLFormat", 0, 0, 0),
        ("the issuing distribution point not critical", o(5, idp="not critical"), "invalidCRLFormat", 0, 0, 0),
        ("the issuing distribution point only for CA certificates", o(5, idp="only CA"), "invalidCRLFormat", 0, 0, 0),
        ("the issuing distribution point without its point", o(5, idp="no point"), "invalidCRLFormat", 0, 0, 0),
        ("a total of parts without its part", o(5, total=3), "invalidCRLFormat", 0, 0, 0),
        ("a part without its total", o(5, part=1), "invalidCRLFormat", 0, 0, 0),
        ("part 4 of 3", o(5, total=3, part=4), "invalidCRLFormat", 0, 0, 0),
        ("a critical extension of nobody's", o(5, extra=ext27("2.999.17", True, tlv(0x05, b""))), "invalidCRLFormat", 0, 0, 0),
        ("an entry without its reason", o(5, entries=[entry27(77, far, reason=None)]), "invalidCRLFormat", 0, 0, 0),
        ("an entry without its expiration date, not segmented", o(5, entries=[entry27(77, None)]), "invalidCRLFormat", 0, 0, 0),
        ("an entry's expiration date not critical", o(5, entries=[entry27(77, far, exp_critical=False)]), "invalidCRLFormat", 0, 0, 0),
        ("an entry with a critical extension of nobody's", o(5, entries=[entry27(77, far, other_critical=True)]), "invalidCRLFormat", 0, 0, 0),
        ("removeFromCRL in a complete CRL", o(5, entries=[entry27(77, far, reason=8)]), "invalidCRLFormat", 0, 0, 0),
        ("a delta CRL whose indicator is not critical", o(5, base=4, delta_critical=False), "invalidCRLFormat", 0, 0, 0),
        ("a delta CRL with freshestCRL", o(5, base=4, freshest=True), "invalidCRLFormat", 0, 0, 0),
        ("an entry for serial number 0", o(5, entries=[entry27(0, far)]), "invalidCRLFormat", 0, 0, 0),
        ("part 1 of 33, more parts than the card counts", o(5, total=33, part=1), "notEnoughMemorySpace", 0, 0, 0),
        ("a delta CRL before any complete one", o(5, base=4), "baseCrlMissing", 0, 0, 0),
        ("CRL 5, complete: the Variant O CERT.DPauth revoked", o(5, entries=[auth_entry, entry27(77, far)]), "ok", 1, 0, number(t1)),
        ("CRL 5 again", o(5, entries=[auth_entry]), "ok", 1, 0, number(t1)),
        ("CRL 4 after it", o(4, this=t2), "fresherCrlAlreadyLoaded", 1, 0, number(t1)),
        ("a delta CRL on a base not processed", o(6, base=7), "baseCrlMissing", 1, 0, number(t1)),
        ("delta CRL 6 on 5: removeFromCRL for the CERT.DPauth, the CERT.DPpb revoked",
         o(6, this=t2, base=5, entries=[entry27(o_auth.serial_number, far, reason=8), pb_entry]), "ok", 0, 1, number(t2)),
        ("CRL 8, part 2 of 3", o(8, this=t2, total=3, part=2, entries=[entry27(201, None)]), "ok", 0, 1, number(t2), (1, 3)),
        ("CRL 8, part 2 of 3 again", o(8, this=t2, total=3, part=2), "ok", 0, 1, number(t2), (1, 3)),
        ("delta CRL 9 on 8, which is not whole", o(9, this=t2, base=8), "baseCrlMissing", 0, 1, number(t2)),
        ("CRL 8, part 1 of 3", o(8, this=t2, total=3, part=1, entries=[entry27(202, far)]), "ok", 0, 1, number(t2), (3,)),
        ("CRL 8, part 3 of 3", o(8, this=t2, total=3, part=3, entries=[entry27(203, utc(2026, 1, 1))]), "ok", 0, 1, number(t2)),
        ("delta CRL 9 on 8", o(9, this=t2, base=8, entries=[entry27(204, far)]), "ok", 0, 1, number(t2)),
        ("delta CRL 10 on 9, which was a delta CRL", o(10, this=t2, base=9), "baseCrlMissing", 0, 1, number(t2)),
        ("CRL 10, complete, one entry more than the card keeps: step 1 stands, steps 3 and 4 do not",
         o(10, this=utc(2025, 11, 1), entries=[entry27(300 + i, far) for i in range(17)]), "notEnoughMemorySpace", 0, 1, number(utc(2025, 11, 1))),
        ("CRL 10, thisUpdate after entry 203 expired: it goes (step 2)", o(10, this=utc(2026, 2, 1), entries=[pb_entry]), "ok", 0, 1,
         number(utc(2026, 2, 1))),
        ("the other CI's CRL 1, its own numbers", crl27(abc_ci, abc_key, 1, t2, nxt, entries=[entry27(o_auth.serial_number, far)]), "ok", 0, 1,
         number(utc(2026, 2, 1))),
    ]
    # Each reason of RFC 5280 clause 5.3.1 in a complete CRL of the other CI (numbers 2 to 13): 7 is not used, 8 a delta's only.
    for i, reason in enumerate(list(range(0, 11)) + [11]):
        rows.append((f"reason {reason}", crl27(abc_ci, abc_key, 2 + i, t2, nxt, entries=[entry27(400 + i, far, reason=reason)]),
                     "invalidCRLFormat" if reason in (7, 8, 11) else "ok", 0, 1, number(utc(2026, 2, 1))))
    out.text("typedef struct { const char *name; const uint8_t *request; size_t request_len; const uint8_t *answer; size_t answer_len; "
             "int auth_revoked; int pb_revoked; uint64_t ltr; } v27_load_crl;")
    body = []
    for i, row in enumerate(rows):
        label, crl, result, auth_revoked, pb_revoked, ltr = row[:6]
        missing = row[6] if len(row) > 6 else ()
        # The request through pySim's SGP.22 v2 module (the crl under [0], AUTOMATIC TAGS), and by hand: the same octets.
        request = rsp.asn1.encode("LoadCRLRequest", {"crl": rsp.asn1.decode("CertificateList", crl)})
        assert request == tlv(0xBF35, tlv(0xA0, crl[2 + (crl[1] & 0x7F if crl[1] & 0x80 else 0):])), label
        # A well-formed one read by an outside reader: cryptography, its signature under the CI's key.
        if result == "ok":
            parsed = x509.load_der_x509_crl(crl)
            named = parsed.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
            ci_public = (abc_ci if named == ski(abc_ci) else o_ci).public_key()
            assert parsed.is_signature_valid(ci_public), label
        a = answer(result, missing)
        # pySim's module where it agrees with the text: the errors it names, and an answer without missingParts.
        if (result in ("ok",) and not missing) or result in ("invalidSignature", "invalidCRLFormat", "notEnoughMemorySpace",
                                                              "verificationKeyNotFound", "undefinedError"):
            assert rsp.asn1.encode("LoadCRLResponse", rsp.asn1.decode("LoadCRLResponse", a)) == a, label
        r = out.blob(f"V27_LOAD_CRL{i}_REQUEST", request)
        w = out.blob(f"V27_LOAD_CRL{i}_ANSWER", a)
        body.append(f'    {{ "{label}", {r}, sizeof({r}), {w}, sizeof({w}), {auth_revoked}, {pb_revoked}, {ltr}u }},')
    out.text("static const v27_load_crl V27_LOAD_CRLS[] = {")
    out.lines.extend(body)
    out.text("};")
    # The difference from pySim's module: its missingParts reads the text's answer as something else, or not at all.
    with_missing = answer("ok", (1, 3))
    try:
        theirs = rsp.asn1.decode("LoadCRLResponse", with_missing)
        out.text(f"/* pySim's LoadCRLResponse reads the clause's missingParts {{1, 3}} as {theirs!r}. */")
    except Exception as error:  # asn1tools raises its own DecodeError family
        out.text(f"/* pySim's LoadCRLResponse does not read the clause's missingParts {{1, 3}}: {type(error).__name__}. */")
    # A fresh card: a CRL that revokes neither certificate (a download goes through), then one whose thisUpdate is a day
    # past the CERT.DPauth's notAfter (clause 4.6.3: that certificate "SHALL be considered has expired").
    after = o_auth.not_valid_after_utc + datetime.timedelta(days=1)
    other = o(1, entries=[entry27(77, far)])
    expired = o(2, this=after, nxt=after + datetime.timedelta(days=365))
    for name, crl in (("V27_OTHER_CRL", other), ("V27_EXPIRY_CRL", expired)):
        request = rsp.asn1.encode("LoadCRLRequest", {"crl": rsp.asn1.decode("CertificateList", crl)})
        assert x509.load_der_x509_crl(crl).is_signature_valid(o_ci.public_key())
        out.blob(f"{name}_REQUEST", request)
    out.blob("V27_OK_ANSWER", answer("ok"))
    out.text(f"#define V27_EXPIRY_TIME {number(after)}u")
    out.blob("V27_O_AUTH_SERIAL", integer(o_auth.serial_number)[2:])
    out.blob("V27_O_PB_SERIAL", integer(o_pb.serial_number)[2:])


def build() -> str:
    out = Out()
    out.text(C_HEADER + "/* tests/vectors/rsp_v3.inc: written by tools/vectors/rsp_v3.py; do not edit. */")
    frp(out)
    ids = trusted(out)
    chains(out, ids)
    crls(out)
    times(out)
    es10(out)
    session(out)
    load_crl(out)
    return "\n".join(out.lines) + "\n"


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("make", "check"):
        print(__doc__)
        return 2
    text = build()
    path = Path(sys.argv[2])
    if sys.argv[1] == "make":
        path.write_text(text)
        print(f"written: {path} ({len(text)} octets)")
        return 0
    same = path.exists() and path.read_text() == text
    print("the kept file is what the script writes" if same else "FAILED the kept file is not what the script writes")
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main())
