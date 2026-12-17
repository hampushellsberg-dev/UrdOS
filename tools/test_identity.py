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

"""UrdOS: the card's test identity, made again at build time from the SGP.26 test certificates.

The test identity (CERT.EUICC.ECDSA and SK.EUICC.ECDSA on both curves, tools/euicc_identity.py) is a key pair UrdOS
made for its own tests and a certificate signed with the SGP.26 test EUM's key. The certificate is made from SGP.26 test
material and is not part of the source; the key pair is UrdOS's own and is kept here, so that the vectors written under
it (tests/vectors/eim_package.inc, metadata.inc and the others signed with SK.EUICC.ECDSA) hold for the identity made
again. With the SGP.26 Variant O EUM certificate and key (SGP.26 v3.0.2, "Valid Test Cases/Variant O/EUM"), this writes
the four files of the identity folder: the to-be-signed part of each certificate is fixed (the key, the EID of
individual number 1, the start of validity below) and its signature is deterministic (FIPS 186-5 clause 6.3.2), so
every run writes the same files.

TEST KEYS: the two private keys below are test keys UrdOS invented for its conformance tests, published with the
source on purpose. They sign nothing outside a test; no card, server or certificate outside the tests trusts them.

Usage:
  test_identity.py make --sgp26 <SGP.26 certificates> --out DIR    write the identity folder (DIR must not hold one)
  test_identity.py check --sgp26 <SGP.26 certificates> --kept DIR  the identity made here against a kept one: the same
                                                                   keys and to-be-signed parts, signatures that verify
Exit 0: done (make) or the same (check); 1: a difference or a refusal; 2: usage, or the SGP.26 files are missing.
"""
from __future__ import annotations

import argparse
import datetime
import os
import pathlib
import shutil
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import euicc_identity  # noqa: E402

# TEST KEYS (see the module's docstring): SK.EUICC.ECDSA of the test identity, the private value as 32 octets.
SK_EUICC_NIST = "0E4DB4AC6B3691679921D98E40F2D70558E88A746E7DB2BCA478E601D47A8C0D"
SK_EUICC_BRP = "21C78FAB0D557C348B214783CA5CED28611BDAF8E5570384B075D139556212BB"
TEST_KEYS = {"nist": SK_EUICC_NIST, "brp": SK_EUICC_BRP}
NUMBER = 1                                       # the EID's individual identification number
NOT_BEFORE = datetime.datetime(2026, 11, 26, 15, 11, 7, tzinfo=datetime.timezone.utc)
EUM = pathlib.PurePosixPath("Valid Test Cases/Variant O/EUM")


def made(sgp26: pathlib.Path) -> dict[str, tuple[ec.EllipticCurvePrivateKey, x509.Certificate]]:
    out = {}
    eid = euicc_identity.make_eid(NUMBER)
    for curve, value in TEST_KEYS.items():
        eum = euicc_identity.load_certificate(sgp26 / EUM / f"CERT_EUM_SIG_{curve.upper()}.der")
        eum_key = serialization.load_pem_private_key((sgp26 / EUM / f"SK_EUM_SIG_{curve.upper()}.pem").read_bytes(), None)
        key = ec.derive_private_key(int(value, 16), euicc_identity.CURVES[curve]())
        key, cert = euicc_identity.make(eum, eum_key, eid, curve, key=key, not_before=NOT_BEFORE)
        found = euicc_identity.problems(cert, eum)
        if found:
            raise ValueError(f"{curve}: " + "; ".join(found))
        out[curve] = (key, cert)
    return out


ROOT = pathlib.Path(__file__).resolve().parent.parent
FILES = ("CERT_EUICC_SIG_NIST.der", "SK_EUICC_SIG_NIST.pem", "CERT_EUICC_SIG_BRP.der", "SK_EUICC_SIG_BRP.pem")


def folder() -> pathlib.Path:
    """The identity folder the tests use: the tree's tests/data/euicc_identity where it is whole (the machine that made
    the identity keeps it there, untracked); else build/test-identity, made once from URDOS_SGP26_CERTS. FileNotFoundError
    names what is missing when neither can be had (the tests that call this have asked for the SGP.26 files before)."""
    kept = ROOT / "tests" / "data" / "euicc_identity"
    if all((kept / name).is_file() for name in FILES):
        return kept
    out = ROOT / "build" / "test-identity"
    if all((out / name).is_file() for name in FILES):
        return out
    sgp26 = pathlib.Path(os.environ.get("URDOS_SGP26_CERTS") or "/nonexistent/URDOS_SGP26_CERTS")
    gone = missing(sgp26)
    if gone:
        raise FileNotFoundError("the test identity: no tests/data/euicc_identity, and the SGP.26 test EUM to make it from "
                                "is not on this machine (URDOS_SGP26_CERTS): " + ", ".join(gone))
    (ROOT / "build").mkdir(exist_ok=True)
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="test-identity-", dir=ROOT / "build"))
    try:
        write(made(sgp26), scratch)
        try:
            os.rename(scratch, out)       # another test made it meanwhile: the same files, keep that one
        except OSError:
            pass
    finally:
        if scratch.exists():
            shutil.rmtree(scratch, ignore_errors=True)
    return out


def write(identity: dict[str, tuple[ec.EllipticCurvePrivateKey, x509.Certificate]], out: pathlib.Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for curve, (key, cert) in identity.items():
        cert_path = out / f"CERT_EUICC_SIG_{curve.upper()}.der"
        key_path = out / f"SK_EUICC_SIG_{curve.upper()}.pem"
        if cert_path.exists() or key_path.exists():
            raise FileExistsError(f"{out} already holds an identity; not written over")
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))


def missing(sgp26: pathlib.Path) -> list[str]:
    return [str(sgp26 / EUM / f"{kind}_EUM_SIG_{curve}.{ext}") for curve in ("NIST", "BRP")
            for kind, ext in (("CERT", "der"), ("SK", "pem")) if not (sgp26 / EUM / f"{kind}_EUM_SIG_{curve}.{ext}").is_file()]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("verb", choices=("make", "check"))
    ap.add_argument("--sgp26", type=pathlib.Path, required=True)
    ap.add_argument("--out", type=pathlib.Path)
    ap.add_argument("--kept", type=pathlib.Path)
    args = ap.parse_args(argv)
    gone = missing(args.sgp26)
    if gone:
        print("the SGP.26 test EUM is not on this machine: " + ", ".join(gone))
        return 2
    identity = made(args.sgp26)
    if args.verb == "make":
        if args.out is None:
            print("make needs --out")
            return 2
        try:
            write(identity, args.out)
        except FileExistsError as err:
            print(err)
            return 1
        print(f"test identity written to {args.out} (EID {euicc_identity.make_eid(NUMBER)}, both curves)")
        return 0
    if args.kept is None:
        print("check needs --kept")
        return 2
    bad = 0
    for curve, (key, cert) in identity.items():
        kept_cert = euicc_identity.load_certificate(args.kept / f"CERT_EUICC_SIG_{curve.upper()}.der")
        kept_key = serialization.load_pem_private_key((args.kept / f"SK_EUICC_SIG_{curve.upper()}.pem").read_bytes(), None)
        same_key = kept_key.private_numbers().private_value == key.private_numbers().private_value
        same_tbs = kept_cert.tbs_certificate_bytes == cert.tbs_certificate_bytes
        eum = euicc_identity.load_certificate(args.sgp26 / EUM / f"CERT_EUM_SIG_{curve.upper()}.der")
        verifies = True
        for c in (kept_cert, cert):
            try:
                eum.public_key().verify(c.signature, c.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
            except Exception:
                verifies = False
        print(f"{curve}: key {'same' if same_key else 'DIFFERENT'}, to-be-signed part {'same' if same_tbs else 'DIFFERENT'}, "
              f"signatures {'verify' if verifies else 'DO NOT VERIFY'}")
        bad += not (same_key and same_tbs and verifies)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
