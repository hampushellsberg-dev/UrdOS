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

"""UrdOS: the vector files that hold SGP.26 test material, made at build time.

The SGP.26 test certificates and keys are GSMA's and are not part of UrdOS's source, and neither is anything made from
them: the test identity's certificates (signed with the SGP.26 test EUM's key) and the vector files below, which carry
SGP.26 certificates, signatures under SGP.26 keys or the identity's certificates. The tree keeps them only on the
machine that made them (.gitignore). A build without them makes them here, into its own folder, from the SGP.26 test
certificates (URDOS_SGP26_CERTS), pySim's checkout (URDOS_PYSIM_CHECKOUT) and the specification library
(URDOS_SPEC_LIBRARY); the C tests then include them from that folder (meson.build adds it to their include path).
Where one of these is missing, the tests that need the files are skipped and the build says which input was missing.

Usage:
  sgp26_vectors.py names                 the files, one per line (meson.build reads this list)
  sgp26_vectors.py make OUT              write OUT/euicc_identity/ (tools/test_identity.py) and OUT/vectors/<file>
  sgp26_vectors.py missing               the inputs that are not on this machine, one per line (none: nothing printed)
Exit 0: made (or nothing missing); 1: a generator failed (its last lines are printed); 2: an input is missing.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SGP26 = pathlib.Path(os.environ.get("URDOS_SGP26_CERTS") or "/nonexistent/URDOS_SGP26_CERTS")
PYSIM = pathlib.Path(os.environ.get("URDOS_PYSIM_CHECKOUT") or "/nonexistent/URDOS_PYSIM_CHECKOUT")
LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
RSP = PYSIM / "pySim/esim/asn1/rsp"
MODULE = LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"

# The files of tests/vectors/ this script makes; tls_policy_entry.inc is made from tls_policy.inc, whose test PKI is new
# on every run, so the two are made together.
NAMES = ("rsp_pki.inc", "rsp_v3.inc", "notify_profiles.inc", "notify.inc", "es10_info.inc", "esipa_compact.inc",
         "esipa_download.inc", "tls_policy.inc", "tls_policy_entry.inc", "tls_policy_ci.inc")


def missing() -> list[str]:
    out = []
    for name, path in (("URDOS_SGP26_CERTS (the SGP.26 test certificates)", SGP26 / "Valid Test Cases/Variant O/EUM"),
                       ("URDOS_PYSIM_CHECKOUT (pySim's checkout)", RSP / "rsp.asn"),
                       ("URDOS_SPEC_LIBRARY (the specification library)", MODULE),
                       ("URDOS_SPEC_LIBRARY (the specification library)", LIBRARY / "SGP.22-v2.7")):
        if not path.exists() and name not in out:
            out.append(name)
    for module in ("cryptography", "asn1tools"):
        try:
            __import__(module)
        except ImportError:
            out.append(f"Python's {module} for {sys.executable}")
    if shutil.which("openssl") is None:
        out.append("the openssl command")
    return out


def make(out: pathlib.Path) -> int:
    vectors = out / "vectors"
    identity = out / "euicc_identity"
    for path in (vectors, identity):
        if path.exists():
            shutil.rmtree(path)
    vectors.mkdir(parents=True)
    python = sys.executable
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="sgp26-", dir=out))
    (scratch / "home").mkdir()
    (scratch / "runtime").mkdir()
    env = dict(os.environ, PCSCLITE_CSOCK_NAME="/nonexistent/pcscd.comm", HOME=str(scratch / "home"),
               YGGDRASIM_RUNTIME_ROOT=str(scratch / "runtime"), PYTHONDONTWRITEBYTECODE="1", URDOS_SPEC_LIBRARY=str(LIBRARY),
               URDOS_PYSIM=str(RSP), URDOS_SGP26_CERTS=str(SGP26), URDOS_TEST_IDENTITY=str(identity))
    v = vectors
    runs = [
        ("the test identity", [python, str(ROOT / "tools/test_identity.py"), "make", "--sgp26", str(SGP26), "--out", str(identity)]),
        ("rsp_pki.inc", [python, str(HERE / "rsp_pki.py"), "make", str(v / "rsp_pki.inc")]),
        ("rsp_v3.inc", [python, str(HERE / "rsp_v3.py"), "make", str(v / "rsp_v3.inc")]),
        ("notify_profiles.inc, notify.inc", [python, str(HERE / "notify.py"), "--out-dir", str(scratch)]),
        ("es10_info.inc", [python, str(HERE / "es10_info.py"), "write", str(PYSIM), str(LIBRARY), str(SGP26), str(v / "es10_info.inc")]),
        ("esipa_compact.inc", [python, str(HERE / "esipa_compact.py"), str(RSP), str(MODULE), str(v / "esipa_compact.inc")]),
        ("esipa_download.inc", [python, str(HERE / "esipa_download.py"), str(RSP), str(MODULE), str(v / "esipa_download.inc")]),
        ("tls_policy.inc", [python, str(HERE / "tls_policy.py"), "make", str(v / "tls_policy.inc"), "--tmp", str(scratch / "tls_policy")]),
        ("tls_policy_entry.inc", [python, str(HERE / "tls_policy_entry.py"), str(RSP), str(MODULE), str(v / "tls_policy.inc"),
                                  str(v / "tls_policy_entry.inc")]),
        ("tls_policy_ci.inc", [python, str(HERE / "tls_policy_ci.py"), "make", str(v / "tls_policy_ci.inc"), "--tmp",
                               str(scratch / "tls_policy_ci")]),
    ]
    try:
        for what, command in runs:
            run = subprocess.run(command, cwd=scratch, env=env, capture_output=True, text=True)
            if run.returncode != 0:
                print(f"sgp26_vectors: {what} was not made (exit {run.returncode}):")
                print("\n".join("   " + line[:200] for line in (run.stdout + run.stderr).strip().splitlines()[-6:]))
                return 1
            if what.startswith("notify_profiles"):
                for name in ("notify_profiles.inc", "notify.inc"):
                    shutil.copyfile(scratch / name, v / name)
        absent = [name for name in NAMES if not (v / name).is_file()]
        if absent:
            print("sgp26_vectors: not written: " + ", ".join(absent))
            return 1
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    print(f"sgp26_vectors: the test identity and {len(NAMES)} vector files made in {out}")
    return 0


def main(argv: list[str]) -> int:
    if argv == ["names"]:
        print("\n".join(NAMES))
        return 0
    if argv == ["missing"]:
        gone = missing()
        if gone:
            print("\n".join(gone))
        return 2 if gone else 0
    if len(argv) == 2 and argv[0] == "make":
        gone = missing()
        if gone:
            print("sgp26_vectors: not on this machine: " + "; ".join(gone))
            return 2
        return make(pathlib.Path(argv[1]).resolve())
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
