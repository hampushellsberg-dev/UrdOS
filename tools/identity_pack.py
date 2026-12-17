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

"""UrdOS: the eUICC's identity as the image tool takes it: a folder of plain files, one per item of the platform.

The identity tool (tools/euicc_identity.py) makes the card's key pairs and certificates under a test EUM; this turns
them, with the EUM's and the CI's certificates, into what `urdos-mkimage --flash ... <identity folder>` writes into the
platform's file system (core/include/urdos/platform.h, URDOS_PLATFORM_ITEMS):

  eid                   16 octets: the EID of the certificates' subject (SGP.02 v4.2 clause 2.2.2), two digits an octet
  cert_euicc_nist.der   CERT.EUICC.ECDSA on NIST P-256          cert_euicc_brp.der   on brainpoolP256r1
  cert_eum_nist.der     CERT.EUM.ECDSA                           cert_eum_brp.der
  sk_euicc_nist         SK.EUICC.ECDSA, 32 octets                sk_euicc_brp
  ci_keys               one record of 87 octets per CI certificate: curve (1 NIST P-256, 2 brainpoolP256r1), the length
                        of the subject key identifier, 20 octets of it, the public key as '04' X Y
  ci_info               format '01', then for each CI key in ci_keys's order 86 octets (core/include/urdos/ci_info.h): its
                        certificate's serial number and CI OID with their lengths, and SHA-256 of its subject (SGP.22
                        v2.7 clause 2.4.2: "Certificate serial number ... GSMA CI OID"; RFC 5280 clause 6.1.3 (a)(4))
  root_ds_address       the Root SM-DS address, an FQDN (SGP.22 v2.7 clauses 2.4.9 and 5.7.3; v3.1 clause 5.7.3: "A
                        removable eUICC SHALL have at least one Root SM-DS address configured"): --root-ds is required
  ecasd_keys            with --ecasd-keys: the ECASD's EUM key set for key and certificate renewal (SGP.22 v2.7 clause
                        2.4.2; core/include/urdos/ecasd.h): '01', the key version (--ecasd-kvn, '30' by default), the key
                        length, then Key-ENC, Key-MAC and Key-DEK, AES of 16, 24 or 32 octets each; without it the
                        ECASD has no key set and nothing of the identity is renewed on the card
  rat                   with --rat: the Rules Authorisation Table the EUM sets (SGP.22 v2.7 clause 2.9.2), its
                        ProfilePolicyAuthorisationRules in DER one after the other, 512 octets at most;
                        the image tool refuses one the card does not read (core/include/urdos/rat.h).
                        Without --rat no file is written and the image tool gives the card SGP.33-1
                        v1.2 Annex G.1.4's table (PPR1 and PPR2 for every operator, with End User
                        consent); --rat "" writes an empty table, where every PPR is forbidden
  isd_a_keys            with --isd-a-keys: the ISD-A's SCP03 key set, key version '30', keys '01' to '03' (ENC, MAC,
                        DEK), AES of 16 octets each, 48 octets; without it the card has no ISD-A
  sas                   with --sas: the EUM's SAS accreditation number, UTF-8, 64 octets at most (SGP.22 v2.7 clause
                        5.7.8: EUICCInfo2's sasAcreditationNumber,
                        SIZE(0..64)); without it the card answers it empty
  fault_limit           with --fault-limit: the count of detected countermeasure faults at which the card terminates
                        and wipes itself, two octets big-endian, 0 to 65534,
                        or 65535 for never; without it the card's default, 10
  isd_a_aid             with --isd-a-aid: the ISD-A's AID, 5 to 16 octets; without it the image tool's default, an
                        unregistered proprietary AID (ISO/IEC 7816-5 category 'F')

Test material only: the private keys are written in the clear, as the identity tool wrote them.

Usage:
  identity_pack.py --euicc <folder of the identity tool> --eum-nist <der> --eum-brp <der> --ci <der> [--ci <der> ...] --out <folder>
                   --root-ds <FQDN> [--ecasd-keys <hex> [--ecasd-kvn <hex>]] [--rat <hex>] [--sas <text>] [--isd-a-keys <hex>] [--isd-a-aid <hex>]
                   [--fault-limit <count>]
"""
from __future__ import annotations

import argparse
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import euicc_identity  # noqa: E402

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

CURVES = {"secp256r1": 1, "brainpoolP256r1": 2}


def eid_of(cert: x509.Certificate) -> str:
    serial = cert.subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
    if len(serial) != 1 or len(serial[0].value) != 32 or not serial[0].value.isdigit():
        raise ValueError("the certificate's subject has no serialNumber of 32 digits")
    return serial[0].value


def ci_record(cert: x509.Certificate) -> bytes:
    key = cert.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name not in CURVES:
        raise ValueError("a CI certificate on a curve the card does not have")
    ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    if len(ski) > 20:
        raise ValueError("a subject key identifier of more than 20 octets")
    point = key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return bytes([CURVES[key.curve.name], len(ski)]) + ski.ljust(20, b"\x00") + point


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--euicc", type=pathlib.Path, required=True)
    parser.add_argument("--eum-nist", type=pathlib.Path, required=True)
    parser.add_argument("--eum-brp", type=pathlib.Path, required=True)
    parser.add_argument("--ci", type=pathlib.Path, action="append", required=True)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    # The Root SM-DS address the eUICC is made with (SGP.22 v2.7 clauses 2.4.9 and 5.7.3): an FQDN.
    parser.add_argument("--root-ds", required=True)
    # The ECASD's EUM key set (A322): Key-ENC, Key-MAC, Key-DEK in hex, and its key version. Test keys only.
    parser.add_argument("--ecasd-keys", default=None)
    parser.add_argument("--ecasd-kvn", default="30")
    # The RAT (SGP.22 v2.7 clause 2.9.2): the content of RulesAuthorisationTable in hex.
    parser.add_argument("--rat", default=None)
    # The ISD-A: its SCP03 key set (48 octets) and its AID, in hex. Test keys only.
    parser.add_argument("--isd-a-keys", default=None)
    # The EUM's SAS accreditation number (SGP.22 v2.7 clause 5.7.8), as EUICCInfo2 carries it.
    parser.add_argument("--sas", default=None)
    parser.add_argument("--fault-limit", type=int, default=None)
    parser.add_argument("--isd-a-aid", default=None)
    args = parser.parse_args()

    out: dict[str, bytes] = {}
    eids = set()
    for curve, name in (("NIST", "nist"), ("BRP", "brp")):
        der = (args.euicc / f"CERT_EUICC_SIG_{curve}.der").read_bytes()
        cert = x509.load_der_x509_certificate(der)
        eids.add(eid_of(cert))
        key = serialization.load_pem_private_key((args.euicc / f"SK_EUICC_SIG_{curve}.pem").read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or key.public_key().public_numbers() != cert.public_key().public_numbers():
            print(f"FAILED the private key of {curve} is not the certificate's", file=sys.stderr)
            return 1
        out[f"cert_euicc_{name}.der"] = der
        out[f"sk_euicc_{name}"] = key.private_numbers().private_value.to_bytes(32, "big")
        eum = (args.eum_nist if name == "nist" else args.eum_brp).read_bytes()
        eum_cert = x509.load_der_x509_certificate(eum)
        try:
            eum_cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        except Exception:  # noqa: BLE001 - any failure of the verification is the same answer here
            print(f"FAILED the eUICC certificate of {curve} is not signed by the EUM certificate given for it", file=sys.stderr)
            return 1
        out[f"cert_eum_{name}.der"] = eum
    if len(eids) != 1:
        print("FAILED the two eUICC certificates name different EIDs", file=sys.stderr)
        return 1
    out["eid"] = bytes.fromhex(eids.pop())
    cis = [x509.load_der_x509_certificate(path.read_bytes()) for path in args.ci]
    if len(cis) > 4:
        print(f"FAILED {len(cis)} CI certificates: the card keeps four CI keys", file=sys.stderr)
        return 1
    try:
        out["ci_keys"] = b"".join(ci_record(cert) for cert in cis)
        out["ci_info"] = bytes([1]) + b"".join(euicc_identity.ci_info(cert) for cert in cis)
    except (ValueError, x509.ExtensionNotFound) as error:
        print(f"FAILED a CI certificate: {error}", file=sys.stderr)
        return 1
    if args.ecasd_keys is not None:
        try:
            keys = bytes.fromhex(args.ecasd_keys)
            kvn = bytes.fromhex(args.ecasd_kvn)
        except ValueError:
            print("FAILED the ECASD's key set or key version is no hex", file=sys.stderr)
            return 1
        if len(kvn) != 1 or not 0x30 <= kvn[0] <= 0x3F or len(keys) not in (48, 72, 96):
            print(f"FAILED the ECASD's key set: a key version '30' to '3F' and three AES keys of 16, 24 or 32 octets (48, 72 or 96 in all),"
                  f" not {args.ecasd_kvn} with {len(keys)} octets", file=sys.stderr)
            return 1
        out["ecasd_keys"] = bytes([1, kvn[0], len(keys) // 3]) + keys
    if len(args.root_ds) > 255 or not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*", args.root_ds):
        print(f"FAILED the Root SM-DS address {args.root_ds!r} is no FQDN of at most 255 characters", file=sys.stderr)
        return 1
    out["root_ds_address"] = args.root_ds.encode("ascii")
    if args.rat is not None:
        try:
            rat = bytes.fromhex(args.rat)
        except ValueError:
            print("FAILED the RAT is no hex", file=sys.stderr)
            return 1
        if len(rat) > 512:
            print(f"FAILED the RAT has {len(rat)} octets, the card keeps 512", file=sys.stderr)
            return 1
        out["rat"] = rat
    if args.sas is not None:
        sas = args.sas.encode("utf-8")
        if len(args.sas) > 64 or len(sas) > 64:
            print(f"FAILED the SAS accreditation number has {len(args.sas)} characters in {len(sas)} octets: 64 of each at most", file=sys.stderr)
            return 1
        if sas:
            out["sas"] = sas
    if args.fault_limit is not None:
        if not 0 <= args.fault_limit <= 0xFFFF:
            print(f"FAILED the fault limit {args.fault_limit} is not 0 to 65535", file=sys.stderr)
            return 1
        out["fault_limit"] = args.fault_limit.to_bytes(2, "big")
    for name, value, sizes in (("isd_a_keys", args.isd_a_keys, (48,)), ("isd_a_aid", args.isd_a_aid, range(5, 17))):
        if value is None:
            continue
        try:
            octets = bytes.fromhex(value)
        except ValueError:
            print(f"FAILED the {name} is no hex", file=sys.stderr)
            return 1
        if len(octets) not in sizes:
            print(f"FAILED the {name} has {len(octets)} octets", file=sys.stderr)
            return 1
        out[name] = octets
    args.out.mkdir(parents=True, exist_ok=True)
    for name, data in out.items():
        (args.out / name).write_bytes(data)
    print(f"identity for EID {out['eid'].hex().upper()}: {len(out)} files in {args.out}, {len(out['ci_keys']) // 87} CI keys")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
