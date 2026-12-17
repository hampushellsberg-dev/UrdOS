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

"""The CRL cases of the TLS certificate policy (core/src/tls_policy.c revocation(); SGP.32 v1.3 clause 2.7.3, A107).

A small PKI under names of example.test (a root CA, two intermediate CAs, leaves) and the CRLs of its CAs, made with
`cryptography`, written as a C header of byte arrays (tests/vectors/tls_crl.inc) with one outside opinion per case:
OpenSSL's `openssl verify -crl_check_all` at the time the tests use (`-attime`, never the clock). What OpenSSL said is a
column of the header; tests/test_tls_crl.c holds the card's verdict to it where the case holds no rule of the policy's
own (`own` says which rule otherwise), and writes what it expects itself.

The certificates are made by tools/vectors/tls_policy.py's make() (the same shapes as the policy's other cases). The
keys are made in each run and written nowhere: the header is made once and kept; `check` asks OpenSSL again about the
header as kept.

    tools/vectors/tls_crl.py make tests/vectors/tls_crl.inc [--tmp <folder>]
    tools/vectors/tls_crl.py check tests/vectors/tls_crl.inc [--tmp <folder>]

Run with the Python that has `cryptography` (URDOS_PYSIM_PYTHON, run with -I). `--tmp` is where the PEM files for
OpenSSL go (default: build/tmp under the tree).
"""
from __future__ import annotations

import base64
import datetime
import importlib.util
import re
import subprocess
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ObjectIdentifier

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
_spec = importlib.util.spec_from_file_location("urdos_tls_policy_vectors", HERE / "tls_policy.py")
fx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fx)

UTC = datetime.timezone.utc
NOW = fx.NOW
# A CRL is current from thisUpdate through nextUpdate (RFC 5280 clauses 5.1.2.4 and 5.1.2.5).
ISSUED = datetime.datetime(2026, 6, 1, 0, 0, 0, tzinfo=UTC)
DUE = datetime.datetime(2026, 8, 1, 0, 0, 0, tzinfo=UTC)
STALE_ISSUED = datetime.datetime(2026, 3, 1, 0, 0, 0, tzinfo=UTC)
STALE_DUE = datetime.datetime(2026, 4, 1, 0, 0, 0, tzinfo=UTC)
FUTURE_ISSUED = datetime.datetime(2026, 9, 1, 0, 0, 0, tzinfo=UTC)
FUTURE_DUE = datetime.datetime(2026, 10, 1, 0, 0, 0, tzinfo=UTC)
REVOKED_AT = datetime.datetime(2026, 5, 15, 0, 0, 0, tzinfo=UTC)
UNKNOWN_EXTENSION = ObjectIdentifier("2.999.1.78")
# More entries than a CRL of this PKI would hold, for the arena's figure.
MANY = 40


def crl(issuer: x509.Name, signer, serials: list[int], *, issued=ISSUED, due=DUE, digest=None, critical=False, reason=None) -> bytes:
    builder = x509.CertificateRevocationListBuilder().issuer_name(issuer).last_update(issued).next_update(due)
    # RFC 5280 clause 5.1: the CRL number and the authority key identifier in every CRL.
    builder = builder.add_extension(x509.CRLNumber(7), critical=False)
    builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False)
    if critical:
        builder = builder.add_extension(x509.UnrecognizedExtension(UNKNOWN_EXTENSION, b"\x05\x00"), critical=True)
    for serial in serials:
        entry = x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(REVOKED_AT)
        if reason is not None:
            entry = entry.add_extension(x509.CRLReason(reason), critical=False)
        builder = builder.add_revoked_certificate(entry.build())
    return builder.sign(signer, digest or hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def serial_of(der: bytes) -> int:
    return x509.load_der_x509_certificate(der).serial_number


def build() -> tuple[dict[str, bytes], list[dict]]:
    c: dict[str, bytes] = {}
    root_key, inter_key, plain_key, other_key = fx.p256(), fx.p256(), fx.p256(), fx.p256()
    root_name = fx.name("Example CRL Root")
    inter_name = fx.name("Example CRL Intermediate")
    plain_name = fx.name("Example CRL Intermediate without cRLSign")
    host = [x509.DNSName(fx.HOST)]
    c["root"] = fx.make(root_name, root_key, root_name, root_key, ca=True, usage="ca")
    c["inter"] = fx.make(inter_name, inter_key, root_name, root_key, ca=0, usage="ca")
    # keyCertSign only: it may issue certificates and not CRLs (RFC 5280 clause 6.3.3 (f)).
    c["inter_plain"] = fx.make(plain_name, plain_key, root_name, root_key, ca=0, usage="certsign")
    leaf_key = fx.p256()
    c["leaf"] = fx.make(fx.name(fx.HOST), leaf_key, inter_name, inter_key, ca=False, purposes=fx.SERVER, san=host)
    c["leaf_revoked"] = fx.make(fx.name(fx.HOST), fx.p256(), inter_name, inter_key, ca=False, purposes=fx.SERVER, san=host)
    c["leaf_plain"] = fx.make(fx.name(fx.HOST), fx.p256(), plain_name, plain_key, ca=False, purposes=fx.SERVER, san=host)
    c["leaf_root"] = fx.make(fx.name(fx.HOST), fx.p256(), root_name, root_key, ca=False, purposes=fx.SERVER, san=host)
    revoked = serial_of(c["leaf_revoked"])
    inter = serial_of(c["inter"])
    unrelated = [0x7F0000 + i for i in range(3)]

    c["crl_root"] = crl(root_name, root_key, unrelated)
    c["crl_root_inter"] = crl(root_name, root_key, unrelated + [inter])
    # The serial number of a leaf of the intermediate, in the root's CRL: another issuer's, so no revocation of it.
    c["crl_root_leaf_serial"] = crl(root_name, root_key, [revoked])
    c["crl_root_leaf_root"] = crl(root_name, root_key, [serial_of(c["leaf_root"])])
    c["crl_inter"] = crl(inter_name, inter_key, unrelated)
    c["crl_inter_leaf"] = crl(inter_name, inter_key, unrelated + [revoked])
    # certificateHold: SGP.32 v1.3 clause 2.7.3, "the 'Hold' state is not considered": revoked all the same.
    c["crl_inter_hold"] = crl(inter_name, inter_key, [revoked], reason=x509.ReasonFlags.certificate_hold)
    c["crl_inter_other_key"] = crl(inter_name, other_key, [revoked])
    c["crl_inter_stale_leaf"] = crl(inter_name, inter_key, [revoked], issued=STALE_ISSUED, due=STALE_DUE)
    c["crl_inter_stale"] = crl(inter_name, inter_key, unrelated, issued=STALE_ISSUED, due=STALE_DUE)
    c["crl_inter_future"] = crl(inter_name, inter_key, unrelated, issued=FUTURE_ISSUED, due=FUTURE_DUE)
    c["crl_inter_critical"] = crl(inter_name, inter_key, [revoked], critical=True)
    c["crl_inter_sha384"] = crl(inter_name, inter_key, [revoked], digest=hashes.SHA384())
    c["crl_inter_many"] = crl(inter_name, inter_key, [0x7E0000 + i for i in range(MANY - 1)] + [revoked])
    c["crl_plain_leaf"] = crl(plain_name, plain_key, [serial_of(c["leaf_plain"])])
    c["crl_plain"] = crl(plain_name, plain_key, unrelated)

    def case(name, chain, anchor, crls, time=True, own=""):
        return {"name": name, "chain": chain, "anchor": anchor, "crls": crls, "time": time, "own": own}

    two = ["leaf", "inter"]
    revoked_two = ["leaf_revoked", "inter"]
    cases = [
        case("good", two, "root", ["crl_root", "crl_inter"]),
        case("leaf_revoked", revoked_two, "root", ["crl_root", "crl_inter_leaf"]),
        case("leaf_not_listed", two, "root", ["crl_root", "crl_inter_leaf"]),
        case("inter_revoked", two, "root", ["crl_root_inter", "crl_inter"]),
        case("both_revoked", revoked_two, "root", ["crl_inter_leaf", "crl_root_inter"]),
        case("both_revoked_other_order", revoked_two, "root", ["crl_root_inter", "crl_inter_leaf"]),
        case("order", revoked_two, "root", ["crl_inter_leaf", "crl_root"]),
        case("hold", revoked_two, "root", ["crl_root", "crl_inter_hold"]),
        case("many", revoked_two, "root", ["crl_root", "crl_inter_many"]),
        case("leaf_root_revoked", ["leaf_root"], "root", ["crl_root_leaf_root"]),
        case("other_issuers_serial", revoked_two, "root", ["crl_root_leaf_serial", "crl_inter"]),
        case("inter_crl_missing", two, "root", ["crl_root"], own="no CRL of an issuer: undetermined, accepted"),
        case("root_crl_missing", two, "root", ["crl_inter"], own="no CRL of an issuer: undetermined, accepted"),
        case("no_crls", two, "root", [], own="no CRLs: revocation not checked"),
        case("other_key", revoked_two, "root", ["crl_root", "crl_inter_other_key"],
             own="a CRL the issuer's key did not sign says nothing (6.3.3 (g))"),
        case("stale_listed", revoked_two, "root", ["crl_root", "crl_inter_stale_leaf"],
             own="a CRL out of date still revokes what it lists"),
        case("stale_not_listed", two, "root", ["crl_root", "crl_inter_stale"], own="out of date: undetermined, accepted"),
        case("future", two, "root", ["crl_root", "crl_inter_future"], own="not yet issued: undetermined, accepted"),
        case("no_time_listed", revoked_two, "root", ["crl_root", "crl_inter_leaf"], time=False,
             own="no time: a listed certificate is revoked all the same"),
        case("no_time_not_listed", two, "root", ["crl_root", "crl_inter"], time=False, own="no time: undetermined, accepted"),
        case("critical", revoked_two, "root", ["crl_root", "crl_inter_critical"],
             own="the library reads no CRL with a critical extension it does not know: no CRL of the issuer"),
        case("sha384", revoked_two, "root", ["crl_root", "crl_inter_sha384"],
             own="ECDSA with SHA-256 only, as for certificates"),
        case("no_crl_sign", ["leaf_plain", "inter_plain"], "root", ["crl_root", "crl_plain_leaf"],
             own="the issuer has no cRLSign: its CRL is not used (6.3.3 (f))"),
        case("no_crl_sign_good", ["leaf_plain", "inter_plain"], "root", ["crl_root", "crl_plain"],
             own="the issuer has no cRLSign: its CRL is not used (6.3.3 (f))"),
        case("anchor_inter_revoked", ["leaf_revoked"], "inter", ["crl_inter_leaf"]),
        case("anchor_inter_good", ["leaf"], "inter", ["crl_inter"],
             own="the anchor is the entry's trust, not a certificate of the path: held to no CRL (RFC 5280 clause 6.1.1 (d))"),
    ]
    return c, cases


def pem(der: bytes, kind: str) -> bytes:
    text = base64.b64encode(der).decode("ascii")
    lines = [text[at:at + 64] for at in range(0, len(text), 64)]
    return (f"-----BEGIN {kind}-----\n" + "\n".join(lines) + f"\n-----END {kind}-----\n").encode("ascii")


def openssl_verify(tmp: Path, c: dict[str, bytes], case: dict) -> tuple[bool, str]:
    """`openssl verify -crl_check_all` of the case: the anchor trusted (-partial_chain), the rest untrusted, the CRLs."""
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / "anchor.pem").write_bytes(pem(c[case["anchor"]], "CERTIFICATE"))
    (tmp / "leaf.pem").write_bytes(pem(c[case["chain"][0]], "CERTIFICATE"))
    (tmp / "rest.pem").write_bytes(b"".join(pem(c[n], "CERTIFICATE") for n in case["chain"][1:]))
    (tmp / "crls.pem").write_bytes(b"".join(pem(c[n], "X509 CRL") for n in case["crls"]))
    command = ["openssl", "verify", "-partial_chain", "-purpose", "sslserver", "-trusted", str(tmp / "anchor.pem"), "-crl_check_all"]
    command += ["-attime", str(fx.epoch(NOW))] if case["time"] else ["-no_check_time"]
    if case["crls"]:
        command += ["-CRLfile", str(tmp / "crls.pem")]
    if len(case["chain"]) > 1:
        command += ["-untrusted", str(tmp / "rest.pem")]
    done = subprocess.run(command + [str(tmp / "leaf.pem")], capture_output=True, text=True, check=False)
    lines = [line.strip() for line in (done.stdout + done.stderr).splitlines() if line.strip()]
    said = " ".join(re.sub(r"^error \d+ at (\d+) depth lookup: ", r"depth \1: ", line) for line in lines
                    if line.startswith("error ") and "verification failed" not in line)
    if done.returncode != 0 and not said:
        said = (lines[0] if lines else "failed").replace(str(tmp) + "/", "")[:100]
    return done.returncode == 0, said or "OK"


def c_array(key: str, der: bytes) -> str:
    lines = [f"static const uint8_t TLSCRL_{key.upper()}[{len(der)}] = {{"]
    for at in range(0, len(der), 24):
        lines.append("    " + " ".join(f"0x{b:02X}," for b in der[at:at + 24]))
    lines.append("};")
    return "\n".join(lines) + "\n"


def c_string(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def header(c: dict[str, bytes], cases: list[dict]) -> str:
    out = [C_HEADER + "/*\n * Made by tools/vectors/tls_crl.py (its docstring says how, and how to ask OpenSSL again about this file as kept).\n"
           " * The keys of this PKI were made for this file and written nowhere. Not edited by hand.\n */\n",
           f"#define TLSCRL_NOW INT64_C({fx.epoch(NOW)})\n#define TLSCRL_HOST {c_string(fx.HOST)}\n#define TLSCRL_MANY {MANY}u\n\n"]
    for key, value in c.items():
        out.append(c_array(key, value))
    for case in cases:
        # The CRLs of a case as the platform item holds them: one after another.
        out.append(f"static const uint8_t TLSCRL_CRLS_{case['name'].upper()}[] = {{ ")
        joined = b"".join(c[n] for n in case["crls"])
        out.append((" ".join(f"0x{b:02X}," for b in joined) if joined else "0x00") + " };\n")
    out.append("\n/*\n * The cases: the Certificate message, the anchor, the CRLs (their octets, and how many), whether the time is given,\n"
               " * and what `openssl verify -crl_check_all` said: 1 valid, 0 not valid, `revoked` 1 when it said the certificate\n"
               " * was revoked. `own` is 1 where the case holds a rule of the policy's own, for which OpenSSL is not followed.\n */\n")
    out.append("#define TLSCRL_CHAIN_MAX 3\n")
    out.append("typedef struct {\n    const char *name;\n    struct {\n        const uint8_t *der;\n        size_t len;\n    } chain[TLSCRL_CHAIN_MAX];\n"
               "    unsigned chain_len;\n    const uint8_t *anchor;\n    size_t anchor_len;\n    const uint8_t *crls;\n    size_t crls_len;\n"
               "    unsigned crl_count;\n    int time;\n    int openssl;\n    int revoked;\n    int own;\n} tlscrl_case;\n")
    out.append("enum {\n" + "".join(f"    TLSCRL_CASE_{case['name'].upper()},\n" for case in cases) + "    TLSCRL_CASES\n};\n")
    out.append("static const tlscrl_case TLSCRL_CASE[TLSCRL_CASES] = {\n")
    for case in cases:
        chain = ", ".join(f"{{ TLSCRL_{n.upper()}, sizeof(TLSCRL_{n.upper()}) }}" for n in case["chain"])
        anchor = case["anchor"].upper()
        crls_len = sum(len(c[n]) for n in case["crls"])
        why = f" own: {case['own']};" if case["own"] else ""
        out.append(f"    /*{why} OpenSSL: {case['said']} */\n")
        out.append(f"    {{ {c_string(case['name'])}, {{ {chain} }}, {len(case['chain'])}, TLSCRL_{anchor}, sizeof(TLSCRL_{anchor}), "
                   f"TLSCRL_CRLS_{case['name'].upper()}, {crls_len}u, {len(case['crls'])}u, {int(case['time'])}, {case['openssl']}, "
                   f"{case['revoked']}, {int(bool(case['own']))} }},\n")
    out.append("};\n")
    return "".join(out)


def ask(tmp: Path, c: dict[str, bytes], cases: list[dict]) -> None:
    for case in cases:
        valid, said = openssl_verify(tmp, c, case)
        case["openssl"] = int(valid)
        case["revoked"] = int("revoked" in said)
        case["said"] = said


def read_header(path: Path) -> tuple[dict[str, bytes], list[dict]]:
    """The certificates, CRLs and cases of a header as kept, for `check`."""
    text = path.read_text(encoding="utf-8")
    c = {}
    for m in re.finditer(r"static const uint8_t TLSCRL_([A-Z0-9_]+)\[\d+\] = \{\n(.*?)\n\};", text, re.S):
        c[m.group(1).lower()] = bytes(int(x, 16) for x in re.findall(r"0x([0-9A-F]{2})", m.group(2)))
    cases = []
    rows = re.findall(r"/\*(?: own: (.*?);)? OpenSSL: (.*?) \*/\n    \{ \"(\w+)\", \{ (.*?) \}, \d+, TLSCRL_(\w+), sizeof\(TLSCRL_\w+\), "
                      r"TLSCRL_CRLS_\w+, \d+u, \d+u, (\d), (\d), (\d), (\d) \}", text)
    _, built = build_names()
    for own, said, name, chain, anchor, time, openssl, revoked, _own in rows:
        crls = built[name]
        cases.append({"name": name, "chain": [n.lower() for n in re.findall(r"\{ TLSCRL_(\w+), sizeof", chain)],
                      "anchor": anchor.lower(), "crls": crls, "time": time == "1", "own": own, "kept": (int(openssl), int(revoked), said)})
    return c, cases


def build_names() -> tuple[None, dict[str, list[str]]]:
    """The CRL names of each case, from the source of build() (no keys made): the header keeps only their octets."""
    source = (HERE / "tls_crl.py").read_text(encoding="utf-8")
    names = {}
    for m in re.finditer(r'case\("(\w+)", (\w+|\[[^\]]*\]), "(\w+)", \[([^\]]*)\]', source):
        names[m.group(1)] = re.findall(r'"(\w+)"', m.group(4))
    return None, names


def check(path: Path, tmp: Path) -> int:
    c, cases = read_header(path)
    problems = 0
    for case in cases:
        valid, said = openssl_verify(tmp, c, case)
        now = (int(valid), int("revoked" in said))
        if now != case["kept"][:2]:
            print(f"{case['name']}: OpenSSL now says {said}, the header {case['kept'][2]}")
            problems += 1
    print(f"{path}: {len(cases)} CRL cases asked of OpenSSL again, {problems} differ")
    return 1 if problems or not cases else 0


def main() -> int:
    arguments = sys.argv[1:]
    tmp = ROOT / "build" / "tmp" / "tls_crl"
    if "--tmp" in arguments:
        at = arguments.index("--tmp")
        tmp = Path(arguments[at + 1])
        del arguments[at:at + 2]
    if len(arguments) != 2 or arguments[0] not in ("make", "check"):
        print(__doc__, file=sys.stderr)
        return 2
    if arguments[0] == "check":
        return check(Path(arguments[1]), tmp)
    c, cases = build()
    ask(tmp, c, cases)
    Path(arguments[1]).write_text(header(c, cases), encoding="utf-8")
    held = [case for case in cases if not case["own"]]
    print(f"{arguments[1]}: {len(c)} certificates and CRLs, {len(cases)} cases ({len(held)} held to OpenSSL: "
          f"{sum(case['revoked'] for case in held)} revoked, {sum(case['openssl'] for case in held)} valid)")
    for case in cases:
        print(f"  {case['name']}: OpenSSL said {case['said']}" + (f" (own: {case['own']})" if case["own"] else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
