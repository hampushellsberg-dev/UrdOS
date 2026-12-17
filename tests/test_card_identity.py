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

"""UrdOS test: the identity born on the card, end to end (register page UX-93).

Usage: test_card_identity.py <urdos-mkimage> <urdos-host> <scratch folder>

A test PKI is made here, at each run, with the `cryptography` package (OpenSSL): a CI on each curve and
an EUM under each, whose name constraints hold the SGP.26 test range's IIN for the EID (test
identifiers only: no GSMA key or certificate is read or written). urdos-build makes a workstation image
of `identity.form = "card"`: the EID, the EUM and CI certificates and the ECASD's EUM key set, no eUICC
key and no eUICC certificate. Then, through urdos-build's card-request and card-install on urdos-host:

  - the card's request on each curve is read and its signature verified by OpenSSL, a second implementation that
    shares no code with the card's: PKCS#10 (RFC 2986), the EID in the subject's serialNumber, the curve's key;
  - asked again (by the command line, --json), the request is over the same key;
  - the test EUM certifies each request's key as SGP.22 v3.1 Table 11 has CERT.EUICC.SIG, held to
    tools/euicc_identity.py's check; a certificate of another key and one of another EID are refused, and the
    card stays in its personalisation state;
  - the two certificates go back in one sequence; GetCerts hands them out on each curve; a request after it is refused.
"""
from __future__ import annotations

import datetime
import json
import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
TREE = HERE.parent
sys.path.insert(0, str(TREE / "tools"))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

import euicc_identity  # noqa: E402
from urdos_build import api  # noqa: E402

ISD_R = "A0000005591010FFFFFFFF8900000100"
CURVES = {"nist": ec.SECP256R1, "brp": ec.BrainpoolP256R1}
# UrdOS's own test keys of the ECASD's EUM key set: ENC, MAC, DEK, AES-128.
ECASD_TEST_KEYS = {"enc": "E0E1E2E3E4E5E6E7E8E9EAEBECEDEEEF", "mac": "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF", "dek": "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF"}
# An OID under the example arc { 2 999 } (ITU-T X.660), the CIs' registeredID.
TEST_CI_OID = x509.ObjectIdentifier("2.999.244.3")
NOT_BEFORE = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2049, 12, 31, 23, 59, 59, tzinfo=datetime.timezone.utc)

failures = 0
checks = 0


def check(cond: bool, what: str, detail: str = "") -> None:
    global failures, checks
    checks += 1
    if not cond:
        failures += 1
        if failures <= 200:
            print(f"FAILED {what}" + (f": {str(detail)[:400]}" if detail else ""))


def name(organization: str, common: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization), x509.NameAttribute(NameOID.COMMON_NAME, common)])


def test_pki(curve: str) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate, ec.EllipticCurvePrivateKey, x509.Certificate]:
    """A test CI and a test EUM under it on `curve`, made now; the EUM's name constraints hold the test range's IIN."""
    ci_key = ec.generate_private_key(CURVES[curve]())
    ci_name = name("UrdOS Test CI", f"UrdOS test CI {curve}")
    ci = (x509.CertificateBuilder().subject_name(ci_name).issuer_name(ci_name).public_key(ci_key.public_key())
          .serial_number(0x2440 + len(curve)).not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ci_key.public_key()), critical=False)
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.SubjectAlternativeName([x509.RegisteredID(TEST_CI_OID)]), critical=False)
          .sign(ci_key, hashes.SHA256()))
    eum_key = ec.generate_private_key(CURVES[curve]())
    permitted = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "UrdOS Test EUM"),
                           x509.NameAttribute(NameOID.SERIAL_NUMBER, euicc_identity.EUM_IIN)])
    eum = (x509.CertificateBuilder().subject_name(name("UrdOS Test EUM", f"UrdOS test EUM {curve}")).issuer_name(ci_name)
           .public_key(eum_key.public_key()).serial_number(0x2450 + len(curve)).not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
           .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ci_key.public_key()), critical=False)
           .add_extension(x509.SubjectKeyIdentifier.from_public_key(eum_key.public_key()), critical=False)
           .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
           .add_extension(x509.KeyUsage(False, False, False, False, False, True, False, False, False), critical=True)
           .add_extension(x509.NameConstraints([x509.DirectoryName(permitted)], None), critical=True)
           .sign(ci_key, hashes.SHA256()))
    return ci_key, ci, eum_key, eum


def certify(csr: x509.CertificateSigningRequest, eum: x509.Certificate, eum_key: ec.EllipticCurvePrivateKey, eid: str,
            key: ec.EllipticCurvePublicKey | None = None) -> x509.Certificate:
    """CERT.EUICC.SIG of the request's key (or `key`) as SGP.22 v3.1 Table 11 has it, Variant O, under the test EUM."""
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "UrdOS Test EUM"), x509.NameAttribute(NameOID.SERIAL_NUMBER, eid),
                         x509.NameAttribute(NameOID.COMMON_NAME, "UrdOS test eUICC")])
    public = key or csr.public_key()
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(eum.subject).public_key(public)  # type: ignore[arg-type]
            .serial_number(int(eid, 16)).not_valid_before(NOT_BEFORE).not_valid_after(euicc_identity.NOT_AFTER)
            .add_extension(x509.AuthorityKeyIdentifier(eum.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest, None, None),
                           critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)  # type: ignore[arg-type]
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.CertificatePolicies([x509.PolicyInformation(euicc_identity.RSP_ROLE_EUICC, None)]), critical=True)
            .sign(eum_key, hashes.SHA256()))


def write(path: pathlib.Path, data: bytes) -> pathlib.Path:
    path.write_bytes(data)
    return path


def der_head(tag: bytes, length: int) -> bytes:
    if length < 0x80:
        return tag + bytes([length])
    if length < 0x100:
        return tag + b"\x81" + bytes([length])
    return tag + b"\x82" + length.to_bytes(2, "big")


def get_certs(host: pathlib.Path, store: pathlib.Path, ski: bytes, length: int) -> tuple[str, str]:
    """ES10b GetCerts (SGP.32 v1.3 clause 5.9.10) for the CI key `ski`, through an IPAd's session as tests/test_euicc_image.py
    opens one; the response's `length` octets reassembled from GET RESPONSE in pieces of 256, and the last status word."""
    request = "BF56" + f"{len(ski) + 2:02X}" + "80" + f"{len(ski):02X}" + ski.hex().upper()
    lines = ["on", "80AA000008A906830107840101", "00A4040010" + ISD_R, "00C0000027", "80E29100" + f"{len(request) // 2:02X}" + request]
    left = length
    while left > 0:
        lines.append("00C00000" + f"{min(left, 256) % 256:02X}")
        left -= min(left, 256)
    lines.append("off")
    run = subprocess.run([str(host), "--flash", str(store), "--stdin"], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=120)
    answers = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
    got = ""
    last = ""
    for a in answers[3:]:
        got += a[:-4]
        last = a[-4:]
        if not last.startswith("61"):
            break
    return got, last


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, host, scratch = (pathlib.Path(a).resolve() for a in sys.argv[1:])
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True)
    pki = {curve: test_pki(curve) for curve in CURVES}
    for curve, (_ci_key, ci, _eum_key, eum) in pki.items():
        write(scratch / f"ci_{curve}.der", ci.public_bytes(serialization.Encoding.DER))
        write(scratch / f"eum_{curve}.der", eum.public_bytes(serialization.Encoding.DER))
    write(scratch / "firmware.payload", bytes((i * 7 + 1) & 0xFF for i in range(5000)))
    config = {
        "format": 1,
        "board": {"target": "workstation"},
        "os": {"version": "1.0.0", "sgp22": "2.7.0", "rollback": 1, "impact": "temporary", "reboots": 1, "payload": "firmware.payload",
               "keys": {"operational": "os-operational.pem", "operational_index": 0, "root": "os-root.pem", "root_index": 1, "make": True}},
        "identity": {"form": "card", "number": 244, "ci": ["ci_nist.der", "ci_brp.der"],
                     "nist": {"eum_cert": "eum_nist.der"}, "brp": {"eum_cert": "eum_brp.der"},
                     "ecasd": {"key_version": "30", **ECASD_TEST_KEYS}},
        "isd_r": {"default_smdp_address": "smdp.example.test", "root_smds_address": "smds.example.test"},
        "profile": {"script": str(TREE / "tests/data/reference.prov")},
    }
    # The configuration's refusals of the form: no ECASD key set, an EUM key or an eUICC certificate beside the EUM certificate.
    for edit, where in ((lambda c: c["identity"].pop("ecasd"), "identity.ecasd"),
                        (lambda c: c["identity"]["nist"].__setitem__("eum_key", "eum_nist.der"), "identity.nist.eum_key"),
                        (lambda c: c["identity"]["brp"].__setitem__("euicc_cert", "eum_brp.der"), "identity.brp.euicc_cert"),
                        (lambda c: c["identity"]["ecasd"].__setitem__("dek", "00" * 24), "identity.ecasd"),
                        (lambda c: c["identity"]["ecasd"].__setitem__("key_version", "40"), "identity.ecasd.key_version")):
        bad = json.loads(json.dumps(config))
        edit(bad)
        result = api.check(bad, base=scratch)
        check(not result["ok"] and any(r["where"] == where for r in result["refusals"]), f"urdos-build refuses {where} of form card",
              json.dumps(result["refusals"]))
    result = api.build(config, scratch / "out", base=scratch, mkimage=mkimage)
    check(result["ok"], "urdos-build makes the image of form card", json.dumps(result.get("refusals") or result.get("error")))
    if not result["ok"]:
        print(f"the identity born on the card: {checks} checks, {failures} failed")
        return 1
    store = scratch / "out/store.flash"
    eid = euicc_identity.EUM_IIN + euicc_identity.PLATFORM + euicc_identity.ADDITIONAL + f"{244:012d}"
    eid += euicc_identity.check_digits(eid)
    manifest = result["manifest"]
    check(f"EID {eid}" in manifest and any("none in the image" in line for line in manifest) and not any("cert_euicc" in line for line in manifest),
          "the manifest: the EID, no eUICC certificate, the key pairs the card's to make", "\n".join(manifest))
    # The requests, verified by OpenSSL.
    requests: dict[str, x509.CertificateSigningRequest] = {}
    for curve in CURVES:
        out = scratch / f"request_{curve}.der"
        answer = api.card_request(store, config, curve, out, host=host, base=scratch)
        check(answer["ok"], f"card-request on {curve}", json.dumps(answer))
        if not answer["ok"]:
            continue
        csr = x509.load_der_x509_csr(out.read_bytes())
        requests[curve] = csr
        key = csr.public_key()
        check(csr.is_signature_valid, f"OpenSSL verifies the {curve} request's signature with its own key")
        try:
            key.verify(csr.signature, csr.tbs_certrequest_bytes, ec.ECDSA(hashes.SHA256()))  # type: ignore[union-attr,call-arg]
            verified = True
        except Exception:  # noqa: BLE001 - any failure is the same answer
            verified = False
        check(verified, f"the {curve} request's signature over its CertificationRequestInfo, ecdsa-with-SHA256 (RFC 5758 clause 3.2)")
        check(isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == CURVES[curve]().name, f"the {curve} request's key is on {curve}")
        check(csr.signature_algorithm_oid == x509.SignatureAlgorithmOID.ECDSA_WITH_SHA256, f"the {curve} request is signed ecdsa-with-SHA256")
        serial = csr.subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
        check(len(csr.subject) == 1 and len(serial) == 1 and serial[0].value == eid and serial[0]._type.name == "PrintableString",
              f"the {curve} request's subject is the EID as a PrintableString serialNumber (SGP.22 v3.1 Table 11)", csr.subject.rfc4514_string())
        check(len(csr.attributes) == 0 and csr.public_bytes(serialization.Encoding.DER) == out.read_bytes(),
              f"the {curve} request has no attributes and reads back octet for octet")
    if len(requests) != 2:
        print(f"the identity born on the card: {checks} checks, {failures} failed")
        return 1
    points = {c: r.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint) for c, r in requests.items()}
    check(points["nist"] != points["brp"], "a key pair of its own on each curve")
    # Asked again, through the command line with --json: the same key (nothing new is made before the certificate).
    again = scratch / "request_nist_again.der"
    run = subprocess.run([sys.executable, str(TREE / "tools/urdos_build.py"), "--json", "card-request", str(store), "--config",
                          str(write_config(scratch, config)), "--curve", "nist", "--out", str(again), "--host", str(host)],
                         capture_output=True, text=True, timeout=300)
    line = json.loads(run.stdout.splitlines()[0]) if run.stdout.strip() else {}
    check(run.returncode == 0 and line.get("ok") and line.get("command") == "card-request", "card-request on the command line, --json",
          run.stdout + run.stderr)
    if again.exists():
        csr = x509.load_der_x509_csr(again.read_bytes())
        check(csr.is_signature_valid and csr.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint) == points["nist"],
              "the request asked again is over the same key")
        check(line.get("public_key_sha256") == __import__("hashlib").sha256(points["nist"]).hexdigest().upper(), "its answer names the key's hash")
    # The certificates: Table 11, held to tools/euicc_identity.py's check.
    certs = {}
    for curve, csr in requests.items():
        _ci_key, _ci, eum_key, eum = pki[curve]
        cert = certify(csr, eum, eum_key, eid)
        check(euicc_identity.problems(cert, eum) == [], f"the {curve} certificate holds SGP.22 Table 11", str(euicc_identity.problems(cert, eum)))
        certs[curve] = write(scratch / f"cert_{curve}.der", cert.public_bytes(serialization.Encoding.DER))
    # Refused: a certificate of another key, one of another EID, one signed by a key that is no EUM's; the card stays personalising.
    stranger = ec.generate_private_key(ec.SECP256R1())
    other_eid = euicc_identity.EUM_IIN + euicc_identity.PLATFORM + euicc_identity.ADDITIONAL + f"{245:012d}"
    other_eid += euicc_identity.check_digits(other_eid)
    _ci_key, _ci, eum_key, eum = pki["nist"]
    for cert, what in ((certify(requests["nist"], eum, eum_key, eid, stranger.public_key()), "of another key"),
                       (certify(requests["nist"], eum, eum_key, other_eid), "of another EID"),
                       (certify(requests["nist"], eum, stranger, eid), "signed by a key that is no EUM's")):
        path = write(scratch / "refused.der", cert.public_bytes(serialization.Encoding.DER))
        answer = api.card_install(store, config, [path], host=host, base=scratch)
        check(not answer["ok"] and answer["exit"] == api.EXIT_REFUSED and "6A80" in json.dumps(answer), f"a certificate {what} is refused '6A80'",
              json.dumps(answer))
    answer = api.card_request(store, config, "nist", scratch / "request_nist_after_refusals.der", host=host, base=scratch)
    check(answer["ok"] and answer.get("public_key_sha256") == __import__("hashlib").sha256(points["nist"]).hexdigest().upper(),
          "after the refusals the card still makes requests, over the same key", json.dumps(answer))
    # Both certificates back in one sequence.
    answer = api.card_install(store, config, [certs["nist"], certs["brp"]], host=host, base=scratch)
    check(answer["ok"] and answer.get("curves") == ["nist", "brp"], "card-install takes both certificates", json.dumps(answer))
    for curve in CURVES:
        _ci_key, ci, _eum_key, eum = pki[curve]
        ski = ci.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
        euicc = certs[curve].read_bytes()
        eum_der = eum.public_bytes(serialization.Encoding.DER)
        inner = b"\xA5" + eum_der[1:] + b"\xA6" + euicc[1:]
        want = der_head(b"\xBF\x56", len(der_head(b"\xA0", len(inner)) + inner)) + der_head(b"\xA0", len(inner)) + inner
        got, last = get_certs(host, store, ski, len(want))
        check(got == want.hex().upper() and last == "9000", f"GetCerts hands out the {curve} chain: the EUM's and the certificate of the card's key",
              f"{last} {got[:80]}")
    answer = api.card_request(store, config, "brp", scratch / "request_after.der", host=host, base=scratch)
    check(not answer["ok"] and "6985" in json.dumps(answer) and not (scratch / "request_after.der").exists(),
          "once personalised: no request more ('6985')", json.dumps(answer))
    answer = api.card_install(store, config, [certs["nist"]], host=host, base=scratch)
    check(answer["ok"], "the same certificate again: the renewal's path, no change of key", json.dumps(answer))
    # A configuration of another form drives nothing.
    other = json.loads(json.dumps(config))
    other["identity"]["form"] = "import"
    answer = api.card_request(store, other, "nist", scratch / "request_import.der", host=host, base=scratch)
    check(not answer["ok"] and any(r["where"] == "identity.form" or r["where"].startswith("identity.") for r in answer["refusals"]),
          "card-request refuses a configuration that is not of form card", json.dumps(answer))
    print(f"the identity born on the card: {checks} checks, {failures} failed")
    shutil.rmtree(scratch, ignore_errors=True)
    return 1 if failures else 0


def write_config(scratch: pathlib.Path, config: dict) -> pathlib.Path:
    """The configuration as a TOML file in the scratch folder (relative paths from it), through urdos-build's own writer."""
    from urdos_build import tomlw

    path = scratch / "card.toml"
    path.write_text(tomlw.dumps(config))
    return path


if __name__ == "__main__":
    raise SystemExit(main())
