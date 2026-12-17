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

"""UrdOS: the test identity of the eUICC: an EID of its own and its certificate under a test EUM.

The card does not use the EID of the SGP.26 test eUICC certificate: two eUICCs with one EID share a record
and a replay counter in an eIM. It gets an EID in the range of the SGP.26 test EUM and a certificate
signed with that EUM's test key, made as SGP.22 v2.7 clause 4.5.2.1.0.2 (Table 11) has CERT.EUICC.ECDSA:

- version 3; the serial number unique under the EUM (the EID's digits read as a hexadecimal number, as the SGP.26 test
  certificate has it); ecdsa-with-SHA256;
- issuer: the subject of the EUM certificate, octet for octet;
- subject: organization as the EUM's, serialNumber the EID as a decimal PrintableString whose digits 1 to 8 are an IIN
  of the EUM certificate's name constraints; country and common name beside them, as the SGP.26 test certificate;
- extensions: authority key identifier (the key identifier alone), subject key identifier, key usage digitalSignature
  (critical), certificate policies id-rspRole-euicc (critical).

The EID (SGP.02 v4.2 clause 2.2.2): digits 1 to 8 the EUM's (89 049 032 for the SGP.26 test EUM), 9 to 13 platform and
OS, 14 to 18 additional issuer information, 19 to 30 the individual identification number, 31 and 32 the check digits:
with them set to 00 the 32 digits are a decimal number N, and the check digits are 98 - (N mod 97).
UrdOS's own (a choice of the project, no standard's): platform '85820' (the character codes of U and R, then 0),
additional information '00001' (the first identity format), the individual number from the command line.

Test material only: the EUM key is the SGP.26 test key, the key made here is written beside the certificate and is no
secret worth more than the test PKI it hangs on. Nothing here is for a card outside a laboratory.

(A95) also the chains of SGP.22 v3.1 clause 4.5.2 (its eUICC Certificate chains, Figure 30): Variant O as above,
and Variants Ov3, A, B and C, whose CERT.EUICC.SIG carries id-rspRole-euicc { id-rspRole 0 0 0 0 0 } (v3.1 clause
2.4a.1.0, Table 11) and is issued by the EUM (Ov3, B) or by an EUM SubCA under it (A, C); its EID starts with one
of the EINs of the EUM certificate's id-rsp-extension-permitted-eins { 2 23 146 1 2 2 0 } ("The EUM SHALL add this
extension for Variants other than O", Table 12), and its organization is one of the name constraints' (Note 2 of
Table 12: the serialNumber restriction is Variant O's alone). And `ci-info`, the record SGP.22 v2.7 clause 2.4.2
has the card keep beside each PK.CI ("Certificate serial number ... GSMA CI OID"): the platform item CI_INFO.

Usage:
  euicc_identity.py eid [--number N]                         print the EID for individual number N (default 1)
  euicc_identity.py make --eum-cert F --eum-key F --out DIR [--number N] [--curve nist|brp]
                         [--variant O|Ov3|A|B|C [--subca-cert F --subca-key F]]
  euicc_identity.py check --eum-cert F --cert F [--variant V --subca-cert F]   hold a certificate to Table 11 and to its EUM
  euicc_identity.py ci-info --ci-cert F                      the CI's serial number, OID and subject hash as the card's record (hex)
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import os
import pathlib
import sys

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID, ObjectIdentifier

EUM_IIN = "89049032"          # SGP.26 v3.0.2 clause 3.2.1: the test EUM's range
PLATFORM = "85820"            # digits 9 to 13, UrdOS's own
ADDITIONAL = "00001"          # digits 14 to 18
RSP_ROLE_EUICC = ObjectIdentifier("2.23.146.1.2.1.1")  # SGP.22 v2.7 Annex H, id-rspRole-euicc (v3.1: id-rspRole-euicc-v2)
RSP_ROLE_EUICC_V3 = ObjectIdentifier("2.23.146.1.2.1.0.0.0.0.0")  # SGP.22 v3.1 clause 2.4a.1.0, id-rspRole-euicc
PERMITTED_EINS = ObjectIdentifier("2.23.146.1.2.2.0")  # SGP.22 v3.1 clause 2.4a.1.0, id-rsp-extension-permitted-eins
VARIANTS = ("O", "Ov3", "A", "B", "C")
CI_INFO_RECORD = 54  # serial number: length and 20 octets; CI OID: length and 32 octets (contents octets)
CURVES = {"nist": ec.SECP256R1, "brp": ec.BrainpoolP256R1}
# RFC 5280 clause 4.1.2.5: a certificate with no well-defined expiration date carries 99991231235959Z.
NOT_AFTER = datetime.datetime(9999, 12, 31, 23, 59, 59, tzinfo=datetime.timezone.utc)


def check_digits(digits30: str) -> str:
    """The two check digits for the first 30 digits of an EID (SGP.02 v4.2 clause 2.2.2)."""
    if len(digits30) != 30 or not digits30.isdigit():
        raise ValueError("an EID has 30 digits before its check digits")
    return f"{98 - int(digits30 + '00') % 97:02d}"


def eid_is_sound(eid: str) -> bool:
    """32 digits whose check digits hold: the whole number is 1 modulo 97 (SGP.02 v4.2 Annex J)."""
    return len(eid) == 32 and eid.isdigit() and int(eid) % 97 == 1


def make_eid(number: int) -> str:
    if not 0 <= number < 10**12:
        raise ValueError("the individual identification number has twelve digits")
    body = f"{EUM_IIN}{PLATFORM}{ADDITIONAL}{number:012d}"
    return body + check_digits(body)


def load_certificate(path: pathlib.Path) -> x509.Certificate:
    data = path.read_bytes()
    return x509.load_pem_x509_certificate(data) if data.lstrip().startswith(b"-----") else x509.load_der_x509_certificate(data)


def permitted(eum: x509.Certificate) -> list[tuple[str, str]]:
    """The (organization, IIN) pairs of the EUM certificate's name constraints (SGP.22 v2.7 clause 4.5.2.1.0.3)."""
    try:
        constraints = eum.extensions.get_extension_for_class(x509.NameConstraints).value
    except x509.ExtensionNotFound:
        return []
    pairs = []
    for subtree in constraints.permitted_subtrees or []:
        if isinstance(subtree, x509.DirectoryName):
            organization = subtree.value.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
            serial = subtree.value.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
            pairs.append((str(organization[0].value) if organization else "", str(serial[0].value) if serial else ""))
    return pairs


def permitted_eins(eum: x509.Certificate) -> list[str]:
    """PermittedEins ::= SEQUENCE OF PrintableString (SGP.22 v3.1 clause 2.4a.1.0), read by hand: cryptography does not know it."""
    try:
        der = eum.extensions.get_extension_for_oid(PERMITTED_EINS).value.value
    except x509.ExtensionNotFound:
        return []
    if not der or der[0] != 0x30:
        return []
    at, end, eins = 2, 2 + der[1], []
    while at < end and der[at] == 0x13:
        n = der[at + 1]
        eins.append(der[at + 2:at + 2 + n].decode("ascii"))
        at += 2 + n
    return eins


def problems(cert: x509.Certificate, eum: x509.Certificate, variant: str = "O", issuer: x509.Certificate | None = None) -> list[str]:
    """What keeps *cert* from being a CERT.EUICC of *eum* in the variant (Table 11, and the checks of clause 4.5.2.2);
    *issuer* is the EUM SubCA for Variants A and C, the EUM itself otherwise."""
    if variant != "O":
        return problems_v3(cert, eum, issuer or eum)
    found: list[str] = []
    if cert.version != x509.Version.v3:
        found.append("version is not 3")
    if cert.signature_algorithm_oid.dotted_string != "1.2.840.10045.4.3.2":
        found.append("signature algorithm is not ecdsa-with-SHA256")
    if cert.issuer.public_bytes() != eum.subject.public_bytes():
        found.append("issuer is not the EUM certificate's subject, octet for octet")
    try:
        cert.verify_directly_issued_by(eum)
    except (InvalidSignature, ValueError, TypeError) as error:
        found.append(f"the signature does not verify under the EUM key ({type(error).__name__})")
    organizations = [str(a.value) for a in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)]
    serials = cert.subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
    eum_organizations = [str(a.value) for a in eum.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)]
    if len(organizations) != 1 or organizations != eum_organizations:
        found.append("the subject's organization is not the EUM's")
    if len(serials) != 1:
        found.append("the subject has not exactly one serialNumber")
    else:
        eid = str(serials[0].value)
        if not eid_is_sound(eid):
            found.append("the serialNumber is no EID with sound check digits")
        pairs = permitted(eum)
        if pairs and not any((not org or org in organizations) and (not iin or eid.startswith(iin)) for org, iin in pairs):
            found.append("the EID is outside the EUM certificate's name constraints")
    expected = {ExtensionOID.AUTHORITY_KEY_IDENTIFIER: False, ExtensionOID.SUBJECT_KEY_IDENTIFIER: False,
                ExtensionOID.KEY_USAGE: True, ExtensionOID.CERTIFICATE_POLICIES: True}
    have = {e.oid: e.critical for e in cert.extensions}
    if have != expected:
        found.append("the extensions are not the four of Table 11 with their criticality")
        return found
    aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    eum_ski = eum.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    if aki.key_identifier != eum_ski or aki.authority_cert_issuer is not None or aki.authority_cert_serial_number is not None:
        found.append("the authority key identifier is not the EUM's key identifier alone")
    ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    if ski != x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest:
        found.append("the subject key identifier is not that of the certificate's key")
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    others = (usage.content_commitment, usage.key_encipherment, usage.data_encipherment, usage.key_agreement,
              usage.key_cert_sign, usage.crl_sign)
    if not usage.digital_signature or any(others):
        found.append("key usage is not digitalSignature alone")
    policies = [p.policy_identifier for p in cert.extensions.get_extension_for_class(x509.CertificatePolicies).value]
    if policies != [RSP_ROLE_EUICC]:
        found.append("the certificate policy is not id-rspRole-euicc alone")
    if not isinstance(cert.public_key(), ec.EllipticCurvePublicKey) or cert.public_key().curve.name != eum.public_key().curve.name:
        found.append("the key is not on the EUM key's curve")
    return found


def problems_v3(cert: x509.Certificate, eum: x509.Certificate, issuer: x509.Certificate) -> list[str]:
    """SGP.22 v3.1 Table 11 for a chain other than Variant O."""
    found: list[str] = []
    if cert.version != x509.Version.v3 or cert.signature_algorithm_oid.dotted_string != "1.2.840.10045.4.3.2":
        found.append("not version 3 with ecdsa-with-SHA256")
    if cert.issuer.public_bytes() != issuer.subject.public_bytes():
        found.append("issuer is not the issuing certificate's subject, octet for octet")
    try:
        cert.verify_directly_issued_by(issuer)
    except (InvalidSignature, ValueError, TypeError) as error:
        found.append(f"the signature does not verify under the issuer's key ({type(error).__name__})")
    organizations = [str(a.value) for a in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)]
    allowed = [org for org, _iin in permitted(eum) if org]
    if len(organizations) != 1 or (allowed and organizations[0] not in allowed):
        found.append("the organization is not one of the EUM certificate's name constraints")
    serials = cert.subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
    eins = permitted_eins(eum)
    if len(serials) != 1 or not eid_is_sound(str(serials[0].value)):
        found.append("the serialNumber is no EID with sound check digits")
    elif not eins or not any(str(serials[0].value).startswith(ein) for ein in eins):
        found.append("the EID starts with none of the EUM certificate's permitted EINs")
    have = {e.oid: e.critical for e in cert.extensions}
    expected = {ExtensionOID.AUTHORITY_KEY_IDENTIFIER: False, ExtensionOID.SUBJECT_KEY_IDENTIFIER: False,
                ExtensionOID.KEY_USAGE: True, ExtensionOID.CERTIFICATE_POLICIES: True}
    if have != expected:
        found.append("the extensions are not the four of Table 11 with their criticality")
        return found
    aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
    if aki != issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest:
        found.append("the authority key identifier is not the issuer's key identifier")
    policies = [pol.policy_identifier for pol in cert.extensions.get_extension_for_class(x509.CertificatePolicies).value]
    if policies != [RSP_ROLE_EUICC_V3]:
        found.append("the certificate policy is not id-rspRole-euicc of v3.1 alone")
    return found


def subject_octets(cert: x509.Certificate) -> bytes:
    """The subject Name of a certificate as its octets have it, tag and length (RFC 5280 clause 4.1: the sixth member of
    tbsCertificate after version, serialNumber, signature, issuer and validity), not as a library would encode it again."""
    tbs = cert.tbs_certificate_bytes

    def item(data: bytes, at: int) -> tuple[int, int, int]:
        """(start of the value, its length, the end) of the DER item at `at`."""
        length = data[at + 1]
        head = 2
        if length & 0x80:
            count = length & 0x7F
            length = int.from_bytes(data[at + 2:at + 2 + count], "big")
            head += count
        return at + head, length, at + head + length

    value, _, _ = item(tbs, 0)
    at = value
    if tbs[at] == 0xA0:
        at = item(tbs, at)[2]
    for _ in range(4):  # serialNumber, signature, issuer, validity
        at = item(tbs, at)[2]
    return tbs[at:item(tbs, at)[2]]


def ci_info(ci: x509.Certificate) -> bytes:
    """The card's record of SGP.22 v2.7 clause 2.4.2 for a CI (core/include/urdos/ci_info.h, 86 octets): its certificate's
    serial number and the CI OID, each with its length and zeroes after, and SHA-256 of the certificate's subject."""
    serial = ci.serial_number.to_bytes(max(1, (ci.serial_number.bit_length() + 8) // 8), "big")
    names = ci.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    oids = [n.value.dotted_string for n in names if isinstance(n, x509.RegisteredID)]
    if len(serial) > 20 or len(oids) != 1:
        raise ValueError("the CI certificate's serial number is longer than 20 octets, or it has not one registeredID")
    arcs = [int(a) for a in oids[0].split(".")]
    content = bytearray()
    for arc in [arcs[0] * 40 + arcs[1]] + arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        content += bytes(reversed(chunk))
    if len(content) > 32:
        raise ValueError("the CI OID is longer than 32 octets")
    return (bytes([len(serial)]) + serial.ljust(20, b"\x00") + bytes([len(content)]) + bytes(content).ljust(32, b"\x00") +
            hashlib.sha256(subject_octets(ci)).digest())


def make(eum: x509.Certificate, eum_key: ec.EllipticCurvePrivateKey, eid: str, curve: str, variant: str = "O",
         issuer: x509.Certificate | None = None, key: ec.EllipticCurvePrivateKey | None = None,
         not_before: datetime.datetime | None = None) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """The key pair and CERT.EUICC.ECDSA. A key and a start of validity given (tools/test_identity.py, which makes the
    test identity again at build time) give a certificate whose to-be-signed part is the same on every run, and it is
    then signed deterministically (FIPS 186-5 clause 6.3.2), so the whole certificate is too."""
    issuer = issuer or eum
    if eum_key.public_key().public_numbers() != issuer.public_key().public_numbers():
        raise ValueError("the key is not the key of the issuing certificate")
    if eum.public_key().curve.name != CURVES[curve]().name:
        raise ValueError("the EUM certificate is on another curve than the one asked for")
    given = key is not None
    if key is None:
        key = ec.generate_private_key(CURVES[curve]())
    elif key.curve.name != CURVES[curve]().name:
        raise ValueError("the key given is on another curve than the one asked for")
    country = eum.subject.get_attributes_for_oid(NameOID.COUNTRY_NAME)
    organization = eum.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0]
    subject = x509.Name(([x509.NameAttribute(NameOID.COUNTRY_NAME, str(country[0].value))] if country else []) + [
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, str(organization.value)),
        x509.NameAttribute(NameOID.SERIAL_NUMBER, eid),
        x509.NameAttribute(NameOID.COMMON_NAME, "UrdOS test eUICC"),
    ])
    now = not_before or datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) - datetime.timedelta(minutes=5)
    eum_ski = issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    builder = (x509.CertificateBuilder()
               .subject_name(subject).issuer_name(issuer.subject).public_key(key.public_key())
               .serial_number(int(eid, 16)).not_valid_before(now).not_valid_after(NOT_AFTER)
               .add_extension(x509.AuthorityKeyIdentifier(eum_ski, None, None), critical=False)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
               .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
               .add_extension(x509.CertificatePolicies([x509.PolicyInformation(RSP_ROLE_EUICC if variant == "O" else RSP_ROLE_EUICC_V3, None)]),
                              critical=True))
    cert = builder.sign(eum_key, hashes.SHA256(), ecdsa_deterministic=True) if given else builder.sign(eum_key, hashes.SHA256())
    return key, cert


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="verb", required=True)
    p = sub.add_parser("eid")
    p.add_argument("--number", type=int, default=1)
    p = sub.add_parser("make")
    p.add_argument("--eum-cert", type=pathlib.Path, required=True)
    p.add_argument("--eum-key", type=pathlib.Path, required=True)
    p.add_argument("--out", type=pathlib.Path, required=True)
    p.add_argument("--number", type=int, default=1)
    p.add_argument("--curve", choices=sorted(CURVES), default="nist")
    p.add_argument("--variant", choices=VARIANTS, default="O")
    p.add_argument("--subca-cert", type=pathlib.Path)
    p.add_argument("--subca-key", type=pathlib.Path)
    p = sub.add_parser("check")
    p.add_argument("--eum-cert", type=pathlib.Path, required=True)
    p.add_argument("--cert", type=pathlib.Path, required=True)
    p.add_argument("--variant", choices=VARIANTS, default="O")
    p.add_argument("--subca-cert", type=pathlib.Path)
    p = sub.add_parser("ci-info")
    p.add_argument("--ci-cert", type=pathlib.Path, required=True)
    args = parser.parse_args()
    if args.verb == "ci-info":
        print(ci_info(load_certificate(args.ci_cert)).hex().upper())
        return 0
    if args.verb == "eid":
        print(make_eid(args.number))
        return 0
    eum = load_certificate(args.eum_cert)
    subca = load_certificate(args.subca_cert) if args.subca_cert else None
    if args.variant in ("A", "C") and subca is None:
        print("FAILED Variants A and C have the eUICC certificate issued by an EUM SubCA: --subca-cert")
        return 1
    if args.verb == "check":
        found = problems(load_certificate(args.cert), eum, args.variant, subca)
        for line in found:
            print(f"FAILED {line}")
        print(f"CERT.EUICC.ECDSA against Table 11 and its EUM: {len(found)} problems")
        return 1 if found else 0
    eid = make_eid(args.number)
    if args.variant != "O" and not any(eid.startswith(ein) for ein in permitted_eins(eum)):
        print("FAILED the EID starts with none of the EUM certificate's permitted EINs")
        return 1
    if args.variant == "O" and not any((not iin or eid.startswith(iin)) for _org, iin in permitted(eum)) and permitted(eum):
        print("FAILED the EID is outside the EUM certificate's name constraints")
        return 1
    signer_path = args.subca_key if args.variant in ("A", "C") else args.eum_key
    if signer_path is None:
        print("FAILED the EUM SubCA's key: --subca-key")
        return 1
    eum_key = serialization.load_pem_private_key(signer_path.read_bytes(), password=None)
    key, cert = make(eum, eum_key, eid, args.curve, args.variant, subca if args.variant in ("A", "C") else None)
    found = problems(cert, eum, args.variant, subca if args.variant in ("A", "C") else None)
    if found:
        for line in found:
            print(f"FAILED {line}")
        return 1
    args.out.mkdir(parents=True, exist_ok=True)
    stem = f"{args.curve.upper()}" if args.variant == "O" else f"VAR{args.variant.upper()}_{args.curve.upper()}"
    cert_path = args.out / f"CERT_EUICC_SIG_{stem}.der"
    key_path = args.out / f"SK_EUICC_SIG_{stem}.pem"
    for path in (cert_path, key_path):
        if path.exists():
            print(f"FAILED {path} exists; an identity is made once and never written over")
            return 1
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    print(f"EID {eid}; certificate {cert_path.name} ({len(cert.public_bytes(serialization.Encoding.DER))} octets), key {key_path.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
