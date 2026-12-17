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

"""The fixtures of the TLS policy's CI-key anchor (URDOS_TLS_TRUST_CI_KEYS, core/src/tls_policy.c path_ci).

An RSP server's TLS certificate (CERT.DP.TLS, CERT.DS.TLS: SGP.22 v2.7 clause 4.5.2.1.0.5 Table 14 and 4.5.2.1.0.7) chains
to a GSMA CI that the card holds as a public key with the subject key identifier of its certificate (platform item
CI_KEYS, one record of curve, identifier and point per CI). This script writes tests/vectors/tls_policy_ci.inc:

  - the SGP.26 Variant O test certificates as the workspace has them: CERT.DP.TLS on NIST P-256 and brainpoolP256r1,
    CERT.DS.TLS on NIST P-256, and the CI keys of CERT.CI.ECDSA on both curves (identifier and uncompressed point, read
    from the CI certificates); public material of a public test PKI;
  - a test PKI made with `cryptography` under names of example.test, with constant dates: a CI on each curve (its key
    and identifier; the CI certificate only for OpenSSL), leaves of every shape the C test needs, an intermediate CA;
  - OpenSSL's opinion of each case (`openssl verify -CAfile <the CI certificate> -untrusted <the rest> -purpose sslserver
    -attime <the test's time> -verify_hostname <host>`), a column of the header: the C test holds the card's verdict to
    it wherever the case holds no rule of the policy's own (the rows of SGP.22 v2.7 clause 4.5.2.2 for the role, the
    key identifiers the path is built with), and writes the expected verdict itself everywhere.

The keys are made in each run and written nowhere; the header is made once and kept.

    tools/vectors/tls_policy_ci.py make tests/vectors/tls_policy_ci.inc [--tmp <folder>]
    tools/vectors/tls_policy_ci.py check tests/vectors/tls_policy_ci.inc [--tmp <folder>]

`check` reads the SGP.26 files again and compares them with the header, and asks OpenSSL again about every case as kept.
Run with the Python that has `cryptography` (URDOS_PYSIM_PYTHON, run with -I).
"""
from __future__ import annotations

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
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

ROOT = Path(__file__).resolve().parent.parent.parent
SGP26 = Path(os.environ.get("URDOS_SGP26_CERTS") or "/nonexistent/URDOS_SGP26_CERTS") / "Valid Test Cases/Variant O"

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 7, 1, 12, 0, 0, tzinfo=UTC)
NOT_BEFORE = datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
NOT_AFTER = datetime.datetime(2036, 1, 1, 0, 0, 0, tzinfo=UTC)
EXPIRED_AT = datetime.datetime(2026, 3, 1, 0, 0, 0, tzinfo=UTC)
HOST = "smdp.example.test"
DS_HOST = "smds.example.test"
WILD = "*.example.test"
DP_OID = ObjectIdentifier("2.999.10")
# SGP.22 v2.7 Annex H: id-rspRole-dp-tls 2.23.146.1.2.1.3, id-rspRole-ds-tls 2.23.146.1.2.1.6, id-rspRole-dp-auth .4.
ROLE_DP_TLS = ObjectIdentifier("2.23.146.1.2.1.3")
ROLE_DS_TLS = ObjectIdentifier("2.23.146.1.2.1.6")
ROLE_DP_AUTH = ObjectIdentifier("2.23.146.1.2.1.4")
SERVER_CLIENT = [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]


def epoch(when: datetime.datetime) -> int:
    return int(when.timestamp())


def name(common: str, organization: str = "Example RSP") -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "XX"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
                      x509.NameAttribute(NameOID.COMMON_NAME, common)])


SERIAL = [0x2000]


def usage(**on) -> x509.KeyUsage:
    names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement", "key_cert_sign",
             "crl_sign")
    return x509.KeyUsage(**{n: on.get(n, False) for n in names}, encipher_only=False, decipher_only=False)


def make(subject: x509.Name, key, issuer: x509.Name, signer, *, ski: bytes | None | bool = True, aki: bytes | None | bool = True,
         ca: bool = False, ku: x509.KeyUsage | None | bool = True, eku: list | None = SERVER_CLIENT, policies: list | None = None,
         san: list | None = None, not_after=NOT_AFTER) -> bytes:
    """One certificate. ski/aki True: from the keys; bytes: that identifier; None: none. ku True: digitalSignature (a CA: keyCertSign)."""
    public = key.public_key()
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public)
               .serial_number(SERIAL[0]).not_valid_before(NOT_BEFORE).not_valid_after(not_after))
    SERIAL[0] += 1
    if ski is True:
        builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
    elif ski is not None:
        builder = builder.add_extension(x509.SubjectKeyIdentifier(ski), critical=False)
    if aki is True:
        builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False)
    elif aki is not None:
        builder = builder.add_extension(x509.AuthorityKeyIdentifier(aki, None, None), critical=False)
    if ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    if ku is True:
        ku = usage(key_cert_sign=True, crl_sign=True) if ca else usage(digital_signature=True)
    if ku is not None and ku is not False:
        builder = builder.add_extension(ku, critical=True)
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=True)
    if policies:
        builder = builder.add_extension(x509.CertificatePolicies([x509.PolicyInformation(p, None) for p in policies]), critical=False)
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return builder.sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def point(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def ski_of(der: bytes) -> bytes:
    return x509.load_der_x509_certificate(der).extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest


def build() -> tuple[dict[str, bytes], list[dict]]:
    """The test PKI (certificates and the CIs' keys) and the cases: chain, CI, role, host, time, OpenSSL's question."""
    c: dict[str, bytes] = {}
    ci = ec.generate_private_key(ec.SECP256R1())
    ci_bp = ec.generate_private_key(ec.BrainpoolP256R1())
    other = ec.generate_private_key(ec.SECP256R1())
    ci_name, ci_bp_name = name("Example Test CI", "Example CI"), name("Example Test CI BP", "Example CI")
    c["ci_cert"] = make(ci_name, ci, ci_name, ci, aki=None, ca=True, eku=None)
    c["ci_bp_cert"] = make(ci_bp_name, ci_bp, ci_bp_name, ci_bp, aki=None, ca=True, eku=None)
    c["ci_id"] = ski_of(c["ci_cert"])
    c["ci_point"] = point(ci)
    c["ci_bp_id"] = ski_of(c["ci_bp_cert"])
    c["ci_bp_point"] = point(ci_bp)

    def dp(key=None, signer=ci, issuer=ci_name, common=HOST, **more):
        more.setdefault("san", [x509.DNSName(HOST), x509.RegisteredID(DP_OID)])
        more.setdefault("policies", [ROLE_DP_TLS])
        return make(name(common), key or ec.generate_private_key(ec.SECP256R1()), issuer, signer, **more)

    c["dp"] = dp()
    c["dp_no_policies"] = dp(policies=None)
    c["dp_wildcard"] = dp(san=[x509.DNSName(WILD), x509.RegisteredID(DP_OID)])
    c["ds"] = dp(common=DS_HOST, san=[x509.DNSName(DS_HOST), x509.RegisteredID(DP_OID)], policies=[ROLE_DS_TLS])
    c["dp_auth_policy"] = dp(policies=[ROLE_DP_AUTH])
    c["dp_two_policies"] = dp(policies=[ROLE_DP_AUTH, ROLE_DP_TLS])
    c["dp_no_aki"] = dp(aki=None)
    c["dp_aki_other"] = dp(aki=bytes(range(1, 21)))
    c["dp_forged"] = dp(signer=other, aki=c["ci_id"])                    # the CI's identifier, another key's signature
    c["dp_no_ku"] = dp(ku=None)
    c["dp_ku_agreement"] = dp(ku=usage(key_agreement=True))
    c["dp_no_eku"] = dp(eku=None)
    c["dp_eku_server"] = dp(eku=[ExtendedKeyUsageOID.SERVER_AUTH])
    c["dp_eku_extra"] = dp(eku=SERVER_CLIENT + [ExtendedKeyUsageOID.CODE_SIGNING])
    c["dp_expired"] = dp(not_after=EXPIRED_AT)
    c["dp_bp"] = dp(key=ec.generate_private_key(ec.BrainpoolP256R1()), signer=ci_bp, issuer=ci_bp_name)
    # An intermediate CA under the CI (a SubCA of later versions): the leaf's AKI names the SubCA's SKI.
    sub = ec.generate_private_key(ec.SECP256R1())
    sub_name = name("Example SubCA", "Example CI")
    c["sub"] = make(sub_name, sub, ci_name, ci, ca=True, eku=None)
    c["sub_leaf"] = dp(signer=sub, issuer=sub_name)
    c["sub_wrong_ski"] = make(sub_name, sub, ci_name, ci, ca=True, eku=None, ski=bytes(range(30, 50)))
    c["sub_not_ca"] = make(sub_name, sub, ci_name, ci, ca=False, ku=usage(key_cert_sign=True), eku=None)

    ok, unknown, bad, usage_, name_, expired = "OK", "UNKNOWN_CA", "BAD", "USAGE", "NAME", "EXPIRED"
    cases = [
        # name, chain, CI ("nist" / "bp"), role, host, time, expected, own (a rule of the policy's own: OpenSSL not followed)
        dict(name="dp", chain=["dp"], ci="nist", role="DP", host=HOST, expect=ok, own=False),
        dict(name="dp_with_ci_sent", chain=["dp", "ci_cert"], ci="nist", role="DP", host=HOST, expect=ok, own=False),
        dict(name="dp_no_policies", chain=["dp_no_policies"], ci="nist", role="DP", host=HOST, expect=ok, own=False),
        dict(name="dp_wildcard", chain=["dp_wildcard"], ci="nist", role="DP", host=HOST, expect=ok, own=False),
        dict(name="dp_other_host", chain=["dp"], ci="nist", role="DP", host="other.example.test", expect=name_, own=False),
        dict(name="dp_as_ds", chain=["dp"], ci="nist", role="DS", host=HOST, expect=usage_, own=True),
        dict(name="ds", chain=["ds"], ci="nist", role="DS", host=DS_HOST, expect=ok, own=False),
        dict(name="ds_as_dp", chain=["ds"], ci="nist", role="DP", host=DS_HOST, expect=usage_, own=True),
        dict(name="dp_auth_policy", chain=["dp_auth_policy"], ci="nist", role="DP", host=HOST, expect=usage_, own=True),
        dict(name="dp_two_policies", chain=["dp_two_policies"], ci="nist", role="DP", host=HOST, expect=ok, own=False),
        dict(name="dp_no_aki", chain=["dp_no_aki"], ci="nist", role="DP", host=HOST, expect=unknown, own=True),
        dict(name="dp_aki_other", chain=["dp_aki_other"], ci="nist", role="DP", host=HOST, expect=unknown, own=True),
        dict(name="dp_forged", chain=["dp_forged"], ci="nist", role="DP", host=HOST, expect=bad, own=False),
        dict(name="dp_no_ku", chain=["dp_no_ku"], ci="nist", role="DP", host=HOST, expect=usage_, own=True),
        dict(name="dp_ku_agreement", chain=["dp_ku_agreement"], ci="nist", role="DP", host=HOST, expect=usage_, own=True),
        dict(name="dp_no_eku", chain=["dp_no_eku"], ci="nist", role="DP", host=HOST, expect=usage_, own=True),
        dict(name="dp_eku_server", chain=["dp_eku_server"], ci="nist", role="DP", host=HOST, expect=usage_, own=True),
        dict(name="dp_eku_extra", chain=["dp_eku_extra"], ci="nist", role="DP", host=HOST, expect=usage_, own=True),
        dict(name="dp_expired", chain=["dp_expired"], ci="nist", role="DP", host=HOST, expect=expired, own=False),
        dict(name="dp_bp", chain=["dp_bp"], ci="bp", role="DP", host=HOST, expect=ok, own=False),
        dict(name="dp_bp_under_nist", chain=["dp_bp"], ci="nist", role="DP", host=HOST, expect=unknown, own=False),
        dict(name="dp_under_both", chain=["dp"], ci="both", role="DP", host=HOST, expect=ok, own=False),
        dict(name="sub_leaf", chain=["sub_leaf", "sub"], ci="nist", role="DP", host=HOST, expect=ok, own=False),
        dict(name="sub_leaf_alone", chain=["sub_leaf"], ci="nist", role="DP", host=HOST, expect=unknown, own=False),
        dict(name="sub_wrong_ski", chain=["sub_leaf", "sub_wrong_ski"], ci="nist", role="DP", host=HOST, expect=unknown, own=True),
        dict(name="sub_not_ca", chain=["sub_leaf", "sub_not_ca"], ci="nist", role="DP", host=HOST, expect=usage_, own=False),
    ]
    return c, cases


def pem(der: bytes) -> bytes:
    return x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM)


def openssl_verify(tmp: Path, chain: list[bytes], anchors: list[bytes], host: str, at: int) -> int:
    """1: OpenSSL takes the leaf for `host` under the anchors at `at`; 0: it does not."""
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / "anchor.pem").write_bytes(b"".join(pem(a) for a in anchors))
    (tmp / "leaf.pem").write_bytes(pem(chain[0]))
    command = ["openssl", "verify", "-CAfile", str(tmp / "anchor.pem"), "-purpose", "sslserver", "-attime", str(at),
               "-verify_hostname", host]
    if len(chain) > 1:
        (tmp / "untrusted.pem").write_bytes(b"".join(pem(d) for d in chain[1:]))
        command += ["-untrusted", str(tmp / "untrusted.pem")]
    command.append(str(tmp / "leaf.pem"))
    done = subprocess.run(command, capture_output=True, text=True)
    return 1 if done.returncode == 0 else 0


def anchors_of(c: dict[str, bytes], which: str) -> list[bytes]:
    return {"nist": [c["ci_cert"]], "bp": [c["ci_bp_cert"]], "both": [c["ci_cert"], c["ci_bp_cert"]]}[which]


def ask_openssl(tmp: Path, c: dict[str, bytes], cases: list[dict]) -> None:
    for case in cases:
        case["openssl"] = openssl_verify(tmp, [c[k] for k in case["chain"]], anchors_of(c, case["ci"]), case["host"], epoch(NOW))


def read_sgp26(folder: Path) -> dict[str, bytes]:
    out = {}
    for key, path in (("sgp26_dp_nist", "SM-DP+/SM_DPtls/CERT_S_SM_DP_VARO_TLS_NIST.der"),
                      ("sgp26_dp_brp", "SM-DP+/SM_DPtls/CERT_S_SM_DP_VARO_TLS_BRP.der"),
                      ("sgp26_ds_nist", "SM-DS/SM_DStls/CERT_S_SM_DS_VARO_TLS_NIST.der"),
                      ("sgp26_ci_nist_cert", "CI/CERT_CI_SIG_NIST.der"), ("sgp26_ci_brp_cert", "CI/CERT_CI_SIG_BRP.der")):
        out[key] = (folder / path).read_bytes()
    for curve in ("nist", "brp"):
        ci = x509.load_der_x509_certificate(out[f"sgp26_ci_{curve}_cert"])
        out[f"sgp26_ci_{curve}_id"] = ski_of(out[f"sgp26_ci_{curve}_cert"])
        out[f"sgp26_ci_{curve}_point"] = ci.public_key().public_bytes(serialization.Encoding.X962,
                                                                     serialization.PublicFormat.UncompressedPoint)
    return out


def host_of(der: bytes) -> str:
    return x509.load_der_x509_certificate(der).extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)[0]


def c_array(key: str, data: bytes) -> str:
    lines = [f"CIFX_KEEP static const uint8_t CIFX_{key.upper()}[{len(data)}] = {{"]
    for at in range(0, len(data), 24):
        lines.append("    " + " ".join(f"0x{b:02X}," for b in data[at:at + 24]))
    lines.append("};")
    return "\n".join(lines) + "\n"


def header(c: dict[str, bytes], cases: list[dict], sgp26: dict[str, bytes]) -> str:
    dp = x509.load_der_x509_certificate(sgp26["sgp26_dp_nist"])
    out = [C_HEADER + "/*\n * Made by tools/vectors/tls_policy_ci.py (its docstring says how, and how to ask OpenSSL again about this file as kept).\n"
           " * The keys of the test PKI were made for this file and written nowhere. Not edited by hand.\n */\n",
           "/* Two tests include this file and each reads a part of it (-Wunused-const-variable). */\n"
           "#if defined(__GNUC__)\n#define CIFX_KEEP __attribute__((unused))\n#else\n#define CIFX_KEEP\n#endif\n"]
    times = {"NOW": epoch(NOW), "EXPIRED_AT": epoch(EXPIRED_AT), "SGP26_FROM": epoch(dp.not_valid_before_utc),
             "SGP26_UNTIL": epoch(dp.not_valid_after_utc)}
    for key, value in times.items():
        out.append(f"#define CIFX_{key} INT64_C({value})\n")
    out.append(f'#define CIFX_HOST "{HOST}"\n#define CIFX_DS_HOST "{DS_HOST}"\n')
    for key in ("sgp26_dp_nist", "sgp26_dp_brp", "sgp26_ds_nist"):
        out.append(f'#define CIFX_{key.upper()}_HOST "{host_of(sgp26[key])}"\n')
    out.append("\n/* The SGP.26 Variant O certificates and CI keys, as the workspace has them. */\n")
    for key, value in sgp26.items():
        out.append(c_array(key, value))
    out.append("\n/* The test PKI. */\n")
    for key, value in c.items():
        out.append(c_array(key, value))
    out.append("\n#define CIFX_CHAIN_MAX 2\ntypedef struct {\n    const char *name;\n    struct {\n        const uint8_t *der;\n"
               "        size_t len;\n    } chain[CIFX_CHAIN_MAX];\n    size_t chain_len;\n    const char *ci;\n    const char *role;\n"
               "    const char *host;\n    const char *expect;\n    int own;\n    int openssl;\n} cifx_case;\n")
    out.append("/* name, chain, the CI key(s), role, host, the verdict written here by hand, own rule, what OpenSSL said (1 valid). */\n")
    out.append("CIFX_KEEP static const cifx_case CIFX_CASES[] = {\n")
    for case in cases:
        chain = ", ".join(f"{{ CIFX_{k.upper()}, sizeof(CIFX_{k.upper()}) }}" for k in case["chain"])
        out.append(f'    {{ "{case["name"]}", {{ {chain} }}, {len(case["chain"])}u, "{case["ci"]}", "{case["role"]}", "{case["host"]}", '
                   f'"{case["expect"]}", {int(case["own"])}, {case["openssl"]} }},\n')
    out.append("};\n")
    return "".join(out)


def arrays_of(text: str) -> dict[str, bytes]:
    out = {}
    for match in re.finditer(r"static const uint8_t CIFX_([A-Z0-9_]+)\[\d+\] = \{([^}]*)\};", text):
        out[match.group(1).lower()] = bytes(int(v, 16) for v in re.findall(r"0x([0-9A-F]{2})", match.group(2)))
    return out


def check(path: Path, tmp: Path) -> int:
    text = path.read_text(encoding="utf-8")
    arrays = arrays_of(text)
    problems = 0
    for key, value in read_sgp26(SGP26).items():
        if arrays.get(key) != value:
            print(f"{path}: {key} differs from the workspace's SGP.26 files", file=sys.stderr)
            problems += 1
    for match in re.finditer(r'\{ "([a-z_]+)", \{ ([^}]*\}(?:, \{[^}]*\})*) \}, (\d)u, "([a-z]+)", "([A-Z]+)", "([^"]+)", "([A-Z_]+)", (\d), (\d) \}',
                             text):
        case_name, chain_text, _n, ci, _role, host, _expect, _own, said = match.groups()
        chain = [arrays[k.lower()] for k in re.findall(r"CIFX_([A-Z0-9_]+), sizeof", chain_text)]
        anchors = {"nist": [arrays["ci_cert"]], "bp": [arrays["ci_bp_cert"]], "both": [arrays["ci_cert"], arrays["ci_bp_cert"]]}[ci]
        now = openssl_verify(tmp, chain, anchors, host, int(re.search(r"#define CIFX_NOW INT64_C\((\d+)\)", text).group(1)))
        if now != int(said):
            print(f"{path}: {case_name}: OpenSSL now says {now}, the header {said}", file=sys.stderr)
            problems += 1
    print(f"{path}: {'as written' if problems == 0 else f'{problems} problems'}")
    return 1 if problems else 0


def main() -> int:
    arguments = sys.argv[1:]
    tmp = ROOT / "build" / "tmp" / "tls_policy_ci"
    if "--tmp" in arguments:
        at = arguments.index("--tmp")
        tmp = Path(arguments[at + 1])
        del arguments[at:at + 2]
    if len(arguments) != 2 or arguments[0] not in ("make", "check"):
        print(__doc__, file=sys.stderr)
        return 2
    if arguments[0] == "check":
        return check(Path(arguments[1]), tmp)
    sgp26 = read_sgp26(SGP26)
    c, cases = build()
    ask_openssl(tmp, c, cases)
    Path(arguments[1]).write_text(header(c, cases, sgp26), encoding="utf-8")
    print(f"{arguments[1]}: {len(cases)} cases, OpenSSL valid in {sum(c['openssl'] for c in cases)}")
    for case in cases:
        print(f"  {case['name']}: expect {case['expect']}, own {int(case['own'])}, OpenSSL {case['openssl']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
