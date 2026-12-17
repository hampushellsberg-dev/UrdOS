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

"""The Local eIM's leaf matrix for tests/test_tls_policy_matrix.c: the TLS setups and leaf variants a workstation eIM serves
an IPA, rebuilt here with `cryptography`, each held to OpenSSL.

The policy is tested against the Local eIM's leaf matrix (TLS-SETUP, tls_results). That matrix is made
by the workstation's eIM (SCP11/eim_local/engine/tls_setup.py: TlsSetup, LeafVariant, _issue,
build_setup, issue_leaf; cert_spec.py for a leaf whose subject and extensions are given as text). Its
service is not started for this: the knobs are read from that source and the certificates made the same
way here, under names of example.test, with constant dates around the time the test gives the policy:

  - the setup: chain (self, root, intermediate), trust (leaf, leaf_key, root, intermediate, none), curve (p256, p384,
    brainpoolp256r1, ed25519; the signature SHA-384 on p384, else SHA-256, ed25519 its own), san (the host, none,
    another), validity (valid, expired, not_yet_valid), ski, ca_basic_constraints, server_auth, send (leaf, chain,
    full), registered_id (auto, on, off), cn (auto, host, eim_id); `keep` and `layout` need reference certificates
    and are left out;
  - a leaf variant: the same options per leaf and the leaf's key on another curve than its CA's;
  - a leaf given as text: subject attributes of other string types, extensions critical or not, by name or as DER.

Each row is asked of OpenSSL as the entry would have it trusted: `openssl verify -partial_chain -purpose sslserver
-attime <time>` with the anchor as the one trusted certificate (the CA, or the leaf itself for trust=leaf), the rest
of what is sent as untrusted, and `-verify_hostname` under a CA; once more with `-x509_strict`. OpenSSL has no verdict
for a pinned key: there the reference is OpenSSL on the leaf as its own anchor (what the policy asks of the leaf) and
cryptography's SubjectPublicKeyInfo of the leaf's key, octet for octet. trust=none has none: SGP.32 v1.3 clause
2.6.3.2 ("TLS with server authentication SHALL be used") is the row.

`rule` names the rule of the policy's own where it is not OpenSSL's (rule_of, by the knobs that made the row): the C test
holds every other row to OpenSSL and each such row to the verdict it writes for that rule. The names of the rules are
the C test's (TLSMX_RULE_*), defined there.

    tools/vectors/tls_policy_matrix.py <out.inc> [--tmp <folder>]

Run with the Python that has `cryptography`; the keys are made in each run and written nowhere, the dates are constants.
"""
from __future__ import annotations

import base64
import datetime
import subprocess
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)
from dataclasses import dataclass, field, replace
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

ROOT = Path(__file__).resolve().parent.parent.parent
UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 7, 1, 12, 0, 0, tzinfo=UTC)
HOST = "eim1.example.test"
OTHER = "eim2.example.test"
EIM_ID = "2.999.10"
DAYS = 3650                      # tls_setup.py _CERTIFICATE_DAYS
ORGANISATION = "Test Organisation"


@dataclass
class Setup:
    """The knobs of tls_setup.TlsSetup and LeafVariant that shape a certificate, with their defaults there."""
    chain: str = "intermediate"
    trust: str = "root"
    curve: str = "p256"
    leaf_curve: str = ""          # LeafVariant.curve: the leaf's own, under the setup's CA
    san: str = ""                 # "" the host, "none", or another name
    validity: str = "valid"
    ski: bool = True
    ca_basic_constraints: bool = True
    server_auth: bool = True
    send: str = "chain"
    registered_id: str = "auto"
    cn: str = "auto"
    eim_id_type: int = 1          # 1: the eimId is an OID (only then does a registeredID carry it), 2: an FQDN
    spec: str = ""                # a leaf given as text: one of TEXT_LEAVES
    has_time: bool = True
    note: str = ""
    rule: str = ""


def new_key(curve: str):
    if curve == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    return ec.generate_private_key({"p256": ec.SECP256R1(), "p384": ec.SECP384R1(), "brainpoolp256r1": ec.BrainpoolP256R1()}[curve])


def subject(common_name: str | None, cn_type=None) -> x509.Name:
    # tls_setup._subject: C, O, CN (the CN cut at 64 characters); a test organisation in place of the product's name.
    attributes = [x509.NameAttribute(NameOID.COUNTRY_NAME, "XX"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANISATION)]
    if common_name is not None:
        if cn_type is None:
            attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name[:64]))
        else:
            attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name[:64], cn_type))
    return x509.Name(attributes)


def sign(builder: x509.CertificateBuilder, key, curve: str) -> x509.Certificate:
    # tls_setup._sign: ed25519 its own; SHA-384 on p384; SHA-256 otherwise.
    if curve == "ed25519":
        return builder.sign(key, None)
    return builder.sign(key, hashes.SHA384() if curve == "p384" else hashes.SHA256())


def window(validity: str) -> tuple[datetime.datetime, datetime.datetime]:
    # tls_setup._leaf_window, around NOW.
    if validity == "expired":
        return NOW - datetime.timedelta(days=730), NOW - datetime.timedelta(days=1)
    if validity == "not_yet_valid":
        return NOW + datetime.timedelta(days=365), NOW + datetime.timedelta(days=365 + DAYS)
    return NOW - datetime.timedelta(minutes=5), NOW + datetime.timedelta(days=DAYS)


SERIAL = [0x2000]


def base_builder(name: x509.Name, key, issuer: x509.Name, span) -> x509.CertificateBuilder:
    SERIAL[0] += 1
    return (x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
            .serial_number(SERIAL[0]).not_valid_before(span[0]).not_valid_after(span[1]))


def issue_ca(s: Setup, key, name: x509.Name, issuer_key, issuer: x509.Name, curve: str) -> x509.Certificate:
    """tls_setup._issue with ca=True: the key identifiers, basicConstraints cA (critical), keyCertSign and cRLSign (critical)."""
    builder = base_builder(name, key, issuer, (NOW - datetime.timedelta(minutes=5), NOW + datetime.timedelta(days=DAYS)))
    if s.ski:
        builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        if issuer_key is not key:
            builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    if s.ca_basic_constraints:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    builder = builder.add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                                  data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                                  encipher_only=False, decipher_only=False), critical=True)
    return sign(builder, issuer_key, curve)


def leaf_name(s: Setup) -> str:
    # TlsSetup.leaf_name: san none means the setup's FQDN; another san names the leaf.
    if s.san in ("", "none"):
        return HOST
    return s.san


def leaf_subject(s: Setup) -> x509.Name:
    # tls_setup._leaf_subject without a layout: cn=eim_id puts the eimId in the CN, anything else the leaf's name.
    if s.cn == "eim_id":
        return subject(EIM_ID)
    return subject(leaf_name(s))


def issue_leaf(s: Setup, key, issuer_key, issuer: x509.Name, curve: str) -> x509.Certificate:
    """tls_setup._issue with ca=False and no text: key identifiers, SAN, serverAuth (not critical), key usage (critical)."""
    name = leaf_subject(s)
    builder = base_builder(name, key, issuer if issuer is not None else name, window(s.validity))
    if s.ski:
        builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        if issuer_key is not key:
            builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    names: list[x509.GeneralName] = [] if s.san == "none" else [x509.DNSName(leaf_name(s))]
    # build_setup: the registeredID carries the eimId when it is an OID and registered_id is not off; _issue adds it on "on".
    if s.registered_id == "on" and s.eim_id_type == 1:
        names.append(x509.RegisteredID(ObjectIdentifier(EIM_ID)))
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    if s.server_auth:
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    leaf_curve = s.leaf_curve or s.curve
    builder = builder.add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                                  data_encipherment=False, key_agreement=leaf_curve != "ed25519", key_cert_sign=False,
                                                  crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
    return sign(builder, issuer_key, curve)


def ku(**on) -> x509.KeyUsage:
    bits = dict(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False,
                key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False)
    bits.update(on)
    return x509.KeyUsage(**bits)


# A leaf given as text (cert_spec.py: a subject of `rdn` lines with string types, one line per extension by its RFC 5280
# name or as `<oid> = DER:<hex>`, in certificate order, each critical or not). (subject, extensions) per name.
UNKNOWN = ObjectIdentifier("2.999.1.77")
TEXT_LEAVES = {
    "cn_printable": ([("cn", HOST, _ASN1Type.PrintableString)], "plain"),
    "cn_ia5": ([("cn", HOST, _ASN1Type.IA5String)], "plain"),
    "cn_bmp_no_san": ([("cn", HOST, _ASN1Type.BMPString)], "no_san"),
    "cn_teletex_no_san": ([("cn", HOST, _ASN1Type.T61String)], "no_san"),
    "no_cn": ([], "plain"),
    "two_cn": ([("cn", "Example eIM", None), ("cn", HOST, None)], "no_san"),
    "unknown_critical": (None, "unknown_critical"),
    "unknown_plain": (None, "unknown_plain"),
    "nc_critical": (None, "nc_critical"),
    "nc_plain": (None, "nc_plain"),
    "ku_agreement": (None, "ku_agreement"),
    "ku_nonrepudiation": (None, "ku_nonrepudiation"),
    "ku_not_critical": (None, "ku_not_critical"),
    "eku_client": (None, "eku_client"),
    "eku_any": (None, "eku_any"),
    "eku_table5": (None, "eku_table5"),
    "san_rid_only": (None, "san_rid_only"),
    "san_wildcard": (None, "san_wildcard"),
    "san_upper": (None, "san_upper"),
    "bc_ca_true": (None, "bc_ca_true"),
    "policies_critical": (None, "policies_critical"),
    "crldp_aia": (None, "crldp_aia"),
    "no_aki_no_ski": (None, "no_aki_no_ski"),
}


def issue_text_leaf(s: Setup, key, issuer_key, issuer: x509.Name, curve: str) -> x509.Certificate:
    rdns, shape = TEXT_LEAVES[s.spec]
    if rdns is None:
        name = subject(HOST)
    else:
        attributes = [x509.NameAttribute(NameOID.COUNTRY_NAME, "XX")]
        for _, value, kind in rdns:
            attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, value, kind) if kind else x509.NameAttribute(NameOID.COMMON_NAME, value))
        name = x509.Name(attributes)
    builder = base_builder(name, key, issuer, window(s.validity))
    if shape != "no_aki_no_ski":
        builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    san = {"no_san": None, "san_rid_only": [x509.RegisteredID(ObjectIdentifier(EIM_ID))], "san_wildcard": [x509.DNSName("*.example.test")],
           "san_upper": [x509.DNSName(HOST.upper())]}.get(shape, [x509.DNSName(HOST)])
    if san is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    eku = {"eku_client": [ExtendedKeyUsageOID.CLIENT_AUTH], "eku_any": [ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE],
           "eku_table5": [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]}.get(shape, [ExtendedKeyUsageOID.SERVER_AUTH])
    builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=shape == "eku_table5")
    usage = {"ku_agreement": ku(key_agreement=True), "ku_nonrepudiation": ku(content_commitment=True)}.get(shape, ku(digital_signature=True))
    builder = builder.add_extension(usage, critical=shape != "ku_not_critical")
    extra = {
        "unknown_critical": (x509.UnrecognizedExtension(UNKNOWN, b"\x05\x00"), True),
        "unknown_plain": (x509.UnrecognizedExtension(UNKNOWN, b"\x05\x00"), False),
        "nc_critical": (x509.NameConstraints(permitted_subtrees=[x509.DNSName("example.test")], excluded_subtrees=None), True),
        "nc_plain": (x509.NameConstraints(permitted_subtrees=[x509.DNSName("example.test")], excluded_subtrees=None), False),
        "bc_ca_true": (x509.BasicConstraints(ca=True, path_length=None), True),
        "policies_critical": (x509.CertificatePolicies([x509.PolicyInformation(ObjectIdentifier("2.999.2.1"), None)]), True),
    }.get(shape)
    if extra is not None:
        builder = builder.add_extension(extra[0], critical=extra[1])
    if shape == "crldp_aia":
        builder = builder.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            [x509.UniformResourceIdentifier("http://crl.example.test/ca.crl")], None, None, None)]), critical=False)
        builder = builder.add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
            x509.oid.AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier("http://ocsp.example.test"))]), critical=False)
    return sign(builder, issuer_key, curve)


def der(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.DER)


def spki(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def build(s: Setup) -> dict:
    """The setup's chain as build_setup / issue_leaf make it, what is sent, and the entry for its trust."""
    leaf_curve = s.leaf_curve or s.curve
    leaf_key = new_key(leaf_curve)
    members: dict[str, x509.Certificate] = {}
    if s.chain == "self":
        name = leaf_subject(s)
        leaf = issue_text_leaf(s, leaf_key, leaf_key, name, leaf_curve) if s.spec else issue_leaf(s, leaf_key, leaf_key, None, leaf_curve)
    else:
        root_key = new_key(s.curve)
        root_name = subject("Test Root CA")
        members["root"] = issue_ca(s, root_key, root_name, root_key, root_name, s.curve)
        issuer_key, issuer_name = root_key, root_name
        if s.chain == "intermediate":
            inter_key = new_key(s.curve)
            inter_name = subject("Test Intermediate CA")
            members["intermediate"] = issue_ca(s, inter_key, inter_name, root_key, root_name, s.curve)
            issuer_key, issuer_name = inter_key, inter_name
        leaf = (issue_text_leaf(s, leaf_key, issuer_key, issuer_name, s.curve) if s.spec
                else issue_leaf(s, leaf_key, issuer_key, issuer_name, s.curve))
    sent = [der(leaf)]
    # tls_setup.issue_leaf: "full" sends every member, "chain" the intermediate only.
    for role in ("intermediate", "root"):
        if role in members and (s.send == "full" or (s.send == "chain" and role == "intermediate")):
            sent.append(der(members[role]))
    anchor = b""
    if s.trust == "leaf":
        anchor = der(leaf)
    elif s.trust == "leaf_key":
        anchor = spki(leaf_key)
    elif s.trust in ("root", "intermediate"):
        anchor = der(members[s.trust])
    return {"sent": sent, "anchor": anchor, "leaf": der(leaf)}


# ---- OpenSSL ----
def pem(data: bytes) -> bytes:
    text = base64.b64encode(data).decode("ascii")
    return ("-----BEGIN CERTIFICATE-----\n" + "\n".join(text[i:i + 64] for i in range(0, len(text), 64)) + "\n-----END CERTIFICATE-----\n").encode()


def openssl(tmp: Path, sent: list[bytes], anchor: bytes, host: str | None, at: int | None, strict: bool) -> tuple[int, str]:
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / "anchor.pem").write_bytes(pem(anchor))
    (tmp / "leaf.pem").write_bytes(pem(sent[0]))
    (tmp / "rest.pem").write_bytes(b"".join(pem(d) for d in sent[1:]))
    command = ["openssl", "verify", "-partial_chain", "-purpose", "sslserver", "-trusted", str(tmp / "anchor.pem")]
    command += ["-attime", str(at)] if at is not None else ["-no_check_time"]
    if strict:
        command.append("-x509_strict")
    if len(sent) > 1:
        command += ["-untrusted", str(tmp / "rest.pem")]
    if host is not None:
        command += ["-verify_hostname", host]
    done = subprocess.run(command + [str(tmp / "leaf.pem")], capture_output=True, text=True, check=False)
    lines = [line.strip() for line in (done.stdout + done.stderr).splitlines() if line.strip()]
    said = " ".join(line for line in lines if line.startswith("error ") and "verification failed" not in line)
    if done.returncode != 0 and not said:
        said = (lines[0] if lines else "failed").replace(str(tmp) + "/", "")[:100]
    return int(done.returncode == 0), (said or "OK")


def reference(tmp: Path, s: Setup, made: dict) -> tuple[int, int, str, str]:
    """OpenSSL's verdict on the row as the entry trusts (two columns), and what it said. -1: no OpenSSL verdict."""
    at = int(NOW.timestamp()) if s.has_time else None
    if s.trust == "none":
        return -1, -1, "no trust: SGP.32 v1.3 clause 2.6.3.2", ""
    if s.trust in ("leaf", "leaf_key"):
        # The leaf as its own anchor: what OpenSSL asks of a trusted leaf; no name (off under a pin).
        one, said = openssl(tmp, [made["leaf"]], made["leaf"], None, at, False)
        two, said_strict = openssl(tmp, [made["leaf"]], made["leaf"], None, at, True)
        if s.trust == "leaf_key":
            # The pin itself: cryptography's SubjectPublicKeyInfo of the leaf's key is the entry, octet for octet.
            same = made["anchor"] in made["leaf"]
            one, two = one & int(same), two & int(same)
            said = f"key pin {'equal' if same else 'differs'}; leaf: {said}"
        return one, two, said, said_strict
    one, said = openssl(tmp, made["sent"], made["anchor"], HOST, at, False)
    two, said_strict = openssl(tmp, made["sent"], made["anchor"], HOST, at, True)
    return one, two, said, said_strict


# ---- the rows ----
def rows() -> list[Setup]:
    out: list[Setup] = []
    trusts = {"self": ["leaf", "leaf_key", "none"], "root": ["leaf", "leaf_key", "root", "none"],
              "intermediate": ["leaf", "leaf_key", "root", "intermediate", "none"]}
    for chain, allowed in trusts.items():
        for trust in allowed:
            for send in (["leaf"] if chain == "self" else ["leaf", "chain", "full"]):
                out.append(Setup(chain=chain, trust=trust, send=send, note="chain x trust x send"))
    for curve in ("p256", "p384", "brainpoolp256r1", "ed25519"):
        for chain, trust in (("self", "leaf"), ("root", "leaf_key"), ("root", "root"), ("intermediate", "root"), ("intermediate", "intermediate")):
            out.append(Setup(chain=chain, trust=trust, curve=curve, note="curve"))
    for leaf_curve, curve in (("p256", "brainpoolp256r1"), ("brainpoolp256r1", "p256"), ("p384", "p256"), ("ed25519", "p256")):
        out.append(Setup(curve=curve, leaf_curve=leaf_curve, note="leaf variant: the leaf's key on another curve"))
    for san in ("", "none", OTHER):
        for cn in ("auto", "host", "eim_id"):
            out.append(Setup(san=san, cn=cn, note="san x cn"))
            out.append(Setup(chain="self", trust="leaf", san=san, cn=cn, note="san x cn under a pin"))
    for registered_id in ("auto", "on", "off"):
        for eim_id_type in (1, 2):
            out.append(Setup(registered_id=registered_id, eim_id_type=eim_id_type, note="registered_id x eimIdType"))
    for validity in ("valid", "expired", "not_yet_valid"):
        for chain, trust in (("intermediate", "root"), ("intermediate", "intermediate"), ("self", "leaf"), ("root", "leaf_key")):
            out.append(Setup(chain=chain, trust=trust, validity=validity, note="validity"))
    for validity in ("expired", "not_yet_valid"):
        out.append(Setup(validity=validity, has_time=False, note="validity, no time from the terminal"))
    for chain in ("root", "intermediate"):
        out.append(Setup(chain=chain, ski=False, note="ski off"))
    for chain, trust in (("root", "root"), ("intermediate", "root"), ("intermediate", "intermediate")):
        out.append(Setup(chain=chain, trust=trust, ca_basic_constraints=False, note="CA without basicConstraints"))
    for trust in ("root", "intermediate"):
        out.append(Setup(trust=trust, server_auth=False, note="no serverAuth"))
    out.append(Setup(chain="self", trust="leaf", server_auth=False, note="no serverAuth under a pin"))
    for spec in TEXT_LEAVES:
        out.append(Setup(spec=spec, note="leaf as text: " + spec))
    return out


def rule_of(s: Setup) -> str:
    """The rule of the policy's own that decides the row where OpenSSL does not, by the knobs that made it."""
    if s.trust == "none":
        return "NO_TRUST"
    if s.curve in ("p384", "ed25519"):
        return "CURVE_ENTRY"
    if s.leaf_curve in ("p384", "ed25519"):
        return "CURVE_LEAF"
    if not s.ca_basic_constraints and (s.chain == "root" or s.trust == "intermediate"):
        return "CA_ENTRY_WITHOUT_CA"
    return {"cn_bmp_no_san": "CN_TYPE", "cn_teletex_no_san": "CN_TYPE", "nc_critical": "UNPROCESSED",
            "ku_agreement": "KU_SIGN"}.get(s.spec, "NONE")


def c_string(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def describe(s: Setup) -> str:
    fields = []
    for key, default in Setup().__dict__.items():
        value = getattr(s, key)
        if key in ("note", "rule") or value == default:
            continue
        fields.append(f"{key}={value}")
    return " ".join(fields) or "the defaults"


def main() -> int:
    arguments = sys.argv[1:]
    tmp = ROOT / "build" / "tmp" / "tls_policy_matrix"
    if "--tmp" in arguments:
        at = arguments.index("--tmp")
        tmp = Path(arguments[at + 1])
        del arguments[at:at + 2]
    if len(arguments) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    out = [C_HEADER + "/*\n * Made by tools/vectors/tls_policy_matrix.py (its docstring says how). The Local eIM's TLS setups and leaf variants,\n"
           " * rebuilt with cryptography; `openssl` and `openssl_strict` are OpenSSL's verdicts as the entry trusts (1 valid,\n"
           " * 0 not, -1 no verdict). Not edited by hand.\n */\n",
           f"#define TLSMX_NOW INT64_C({int(NOW.timestamp())})\n#define TLSMX_HOST {c_string(HOST)}\n#define TLSMX_EIM_ID {c_string(EIM_ID)}\n"]
    table = []
    every = rows()
    for number, s in enumerate(every):
        made = build(s)
        one, two, said, said_strict = reference(tmp, s, made)
        names = []
        for k, data in enumerate(made["sent"]):
            names.append(f"TLSMX_{number}_{k}")
            out.append(f"static const uint8_t TLSMX_{number}_{k}[{len(data)}] = {{" + ",".join(f"0x{b:02X}" for b in data) + "};\n")
        if made["anchor"]:
            out.append(f"static const uint8_t TLSMX_{number}_A[{len(made['anchor'])}] = {{" + ",".join(f"0x{b:02X}" for b in made["anchor"]) + "};\n")
        anchor = f"TLSMX_{number}_A, sizeof(TLSMX_{number}_A)" if made["anchor"] else "NULL, 0u"
        chain = ", ".join(f"{{ {n}, sizeof({n}) }}" for n in names)
        trust = {"leaf": "URDOS_TLS_TRUST_CERTIFICATE", "leaf_key": "URDOS_TLS_TRUST_PUBLIC_KEY", "root": "URDOS_TLS_TRUST_CA",
                 "intermediate": "URDOS_TLS_TRUST_CA", "none": "URDOS_TLS_TRUST_NOTHING"}[s.trust]
        strict_said = "" if said_strict in ("", said) else f"; with -x509_strict: {said_strict}"
        table.append(f"    /* {s.note}: {describe(s)}; OpenSSL: {said}{strict_said} */\n"
                     f"    {{ {c_string(describe(s))}, {c_string(s.spec or s.note)}, {trust}, {anchor}, {{ {chain} }}, {len(names)}, "
                     f"{int(s.has_time)}, {int(s.eim_id_type)}, {one}, {two}, TLSMX_RULE_{rule_of(s)} }},\n")
    out.append("typedef struct {\n    const char *setup;\n    const char *what;\n    uint8_t trust;\n    const uint8_t *anchor;\n    size_t anchor_len;\n"
               "    struct {\n        const uint8_t *der;\n        size_t len;\n    } sent[3];\n    unsigned sent_len;\n    int has_time;\n"
               "    int eim_id_type;\n    int openssl;\n    int openssl_strict;\n    unsigned rule;\n} tlsmx_row;\n")
    out.append("static const tlsmx_row TLSMX_ROWS[] = {\n" + "".join(table) + "};\n")
    Path(arguments[0]).write_text("".join(out), encoding="utf-8")
    print(f"{arguments[0]}: {len(every)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
