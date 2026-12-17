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

"""UrdOS: the kept vector files against the scripts that write them.

Each file under tests/vectors/ that a script of this folder writes is made again and compared: a vector file that is
not what its script writes from the standards' modules today is a test against nothing. The scripts run with no card
reader in reach and with a home and a runtime root of their own (a scratch folder), so that nothing of the
workstation's state is read or written.

What has to be on the machine: a pySim checkout (its rsp.asn and its SM-DP+ side), the converted specification
library (SGP.22 v2.7, SGP.32 v1.3 with its ASN.1 module, TS.48), the SGP.26 test certificates. Where one is missing
the check says which, and is skipped.

Usage: check.py <scratch folder>     (URDOS_PYSIM_CHECKOUT, URDOS_SPEC_LIBRARY, URDOS_SGP26_CERTS name the three)
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
VECTORS = ROOT / "tests" / "vectors"
PYSIM = pathlib.Path(os.environ.get("URDOS_PYSIM_CHECKOUT") or "/nonexistent/URDOS_PYSIM_CHECKOUT")
LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
SGP26 = pathlib.Path(os.environ.get("URDOS_SGP26_CERTS") or "/nonexistent/URDOS_SGP26_CERTS")
# The vector files that hold SGP.26 test material are kept only on the machine that made them (tools/vectors/sgp26_vectors.py
# makes them at build time elsewhere); where one is absent its row is skipped and says so.
SGP26_MADE = ("rsp_pki.inc", "rsp_v3.inc", "notify_profiles.inc", "notify.inc", "es10_info.inc", "esipa_compact.inc",
              "esipa_download.inc", "tls_policy.inc", "tls_policy_entry.inc", "tls_policy_ci.inc")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    scratch = pathlib.Path(sys.argv[1]).resolve()
    (scratch / "home").mkdir(parents=True, exist_ok=True)
    (scratch / "runtime").mkdir(parents=True, exist_ok=True)
    missing = [str(path) for path in (PYSIM / "pySim/esim/asn1/rsp/rsp.asn", LIBRARY / "SGP.22-v2.7", LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1",
                                      SGP26 / "Valid Test Cases/Variant O") if not path.exists()]
    if missing:
        print("skipped: the vector files are not held to their scripts; not on this machine: " + ", ".join(missing))
        return 0
    rsp = PYSIM / "pySim/esim/asn1/rsp"
    sys.path.insert(0, str(ROOT / "tools"))
    import test_identity  # noqa: E402  the tree's identity, else one made from the SGP.26 test EUM
    IDENTITY = test_identity.folder()
    env = dict(os.environ, PCSCLITE_CSOCK_NAME="/nonexistent/pcscd.comm", HOME=str(scratch / "home"), YGGDRASIM_RUNTIME_ROOT=str(scratch / "runtime"),
               PYTHONDONTWRITEBYTECODE="1", URDOS_SPEC_LIBRARY=str(LIBRARY), URDOS_PYSIM=str(rsp), URDOS_SGP26_CERTS=str(SGP26),
               URDOS_TEST_IDENTITY=str(IDENTITY))
    python = sys.executable
    # (the kept file, the command; None for a script that compares by itself, else the file it writes for the comparison)
    runs = [
        ("es10_info.inc", [python, str(HERE / "es10_info.py"), "check", str(PYSIM), str(LIBRARY), str(SGP26)], None),
        ("es10_profile.inc", [python, str(HERE / "es10_profile.py"), "--out", str(scratch / "es10_profile.inc")], scratch / "es10_profile.inc"),
        ("es10_rsp.inc", [python, str(HERE / "es10_rsp.py"), "--library", str(LIBRARY), str(scratch / "es10_rsp.inc")], scratch / "es10_rsp.inc"),
        ("eim_codec.inc", [python, str(HERE / "eim_codec.py"), "--check", str(rsp), str(LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"),
                           str(VECTORS / "eim_codec.inc")], None),
        # The eIM configuration and the eCOs, LoadEuiccPackage, the PSMOs and the IPA's own functions.
        ("eim_config.inc", [python, str(HERE / "eim_config.py"), "--check", str(rsp), str(LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"),
                            str(VECTORS / "eim_config.inc")], None),
        ("eim_package.inc", [python, str(HERE / "eim_package.py"), "--check", str(rsp), str(LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"),
                             str(VECTORS / "eim_package.inc")], None),
        ("psmo.inc", [python, str(HERE / "psmo.py"), "--check", str(rsp), str(LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"),
                      str(VECTORS / "psmo.inc")], None),
        # ESipa's messages, the eIM's packages and the card's results, and the HTTP responses read by http.client.
        ("esipa.inc", [python, str(HERE / "esipa.py"), "--check", str(rsp), str(LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"),
                       str(VECTORS / "esipa.inc")], None),
        # The UrdOS alternatives through ESipa, signed by eim1, the card's results.
        ("urdos_ext_esipa.inc", [python, str(HERE / "urdos_ext_esipa.py"), "--check", str(rsp), str(LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"),
                                 str(VECTORS / "urdos_ext_esipa.inc")], None),
        # The indirect download's tables from the module, its triggers, packages cut as SGP.22 v2.7 clause 2.5.5 has it.
        ("esipa_download.inc", [python, str(HERE / "esipa_download.py"), "--check", str(rsp), str(LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"),
                                str(VECTORS / "esipa_download.inc")], None),
        # The wrong packages and the card's answers to them, written by tests/negative_reference.py.
        ("negative.inc", [python, str(ROOT / "tests/negative_reference.py"), "--check", str(rsp),
                          str(LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"), str(VECTORS / "negative.inc")], None),
        ("bsp.inc", [python, str(HERE / "bsp.py"), "--check", "--pysim", str(PYSIM), str(VECTORS / "bsp.inc")], None),
        ("rsp_pki.inc", [python, str(HERE / "rsp_pki.py"), "check", str(VECTORS / "rsp_pki.inc")], None),
        # Fresh keys on every run, so held by verification (tools/vectors/kept.py): every value made again
        # from the kept keys, every signature and token verified with the kept public key.
        ("scp11.inc", [python, str(HERE / "scp11.py"), "--check", str(VECTORS / "scp11.inc")], None),
        # A101: GP Amendment A v1.2 scenario #3 from fixed test scalars, written again byte for byte.
        ("casd.inc", [python, str(HERE / "casd.py"), str(scratch / "casd.inc")], scratch / "casd.inc"),
        # GP Amendment I v1.2, the Service Provider's side of a SEMS script, written again byte for byte.
        ("sems.inc", [python, str(HERE / "sems.py"), "--check", str(VECTORS / "sems.inc")], None),
        # RSA CRT keys of sd_keys.inc and usat_plugins.inc with a component changed, by Python's integers.
        ("rsa_crt_fault.inc", [python, str(HERE / "rsa_crt_fault.py"), "--out", str(scratch / "rsa_crt_fault.inc")], scratch / "rsa_crt_fault.inc"),
        # One script writes the three files of the metadata and notification tests
        ("notify_profiles.inc", [python, str(HERE / "notify.py"), "--out-dir", str(scratch)], scratch / "notify_profiles.inc"),
        ("metadata.inc", [python, str(HERE / "notify.py"), "--out-dir", str(scratch)], scratch / "metadata.inc"),
        ("notify.inc", [python, str(HERE / "notify.py"), "--out-dir", str(scratch)], scratch / "notify.inc"),
        # The commands of a profile's security domains, assignments P, T and U.
        ("sd_cmd.inc", [python, str(HERE / "sd_cmd.py"), str(scratch / "sd_cmd.inc")], scratch / "sd_cmd.inc"),
        ("sd_status.inc", [python, str(HERE / "sd_status.py"), str(scratch / "sd_status.inc")], scratch / "sd_status.inc"),
        ("sd_metadata.inc", [python, str(HERE / "sd_metadata.py"), "--out", str(scratch / "sd_metadata.inc")], scratch / "sd_metadata.inc"),
        # The TLS policy's path cases, leaf shapes and wildcard rows asked of OpenSSL again (their keys are made per run,
        # so the file cannot be written again byte for byte), and the stored trust entries, which are deterministic.
        ("tls_policy.inc", [python, str(HERE / "tls_policy.py"), "check", str(VECTORS / "tls_policy.inc"), "--tmp", str(scratch / "tls_policy")], None),
        ("tls_policy_entry.inc", [python, str(HERE / "tls_policy_entry.py"), str(rsp), str(LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"),
                                  str(VECTORS / "tls_policy.inc"), str(scratch / "tls_policy_entry.inc")], scratch / "tls_policy_entry.inc"),
        # The IPAe's terminal answers, DNS messages and SGP.32 v1.3 types, written by tests/ipae_reference.py
        # from pySim, dnspython, datetime and asn1tools on the standard's module; it compares itself.
        ("ipae_vectors.inc (tests/data)", [python, str(ROOT / "tests" / "ipae_reference.py"), "--check", str(ROOT / "tests" / "data" / "ipae_vectors.inc")],
         None),
        # 11, 15, 19, 24, as I wrote them: the IPAe's state changes and GetEimPackage's members, the CRLs
        # asked of OpenSSL again, the compact forms of ESipa, ESipa.TransferEimPackage, the CI-key policy.
        ("ipae_w20.inc", [python, str(HERE / "ipae_w20.py"), "--check", str(rsp), str(LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"),
                          str(VECTORS / "ipae_w20.inc")], None),
        ("tls_crl.inc", [python, str(HERE / "tls_crl.py"), "check", str(VECTORS / "tls_crl.inc")], None),
        ("esipa_compact.inc", [python, str(HERE / "esipa_compact.py"), "--check", str(rsp), str(LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"),
                               str(VECTORS / "esipa_compact.inc")], None),
        ("esipa_inject.inc", [python, str(HERE / "esipa_inject.py"), "--check", str(rsp), str(LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"),
                              str(VECTORS / "esipa_inject.inc")], None),
        ("tls_policy_ci.inc", [python, str(HERE / "tls_policy_ci.py"), "check", str(VECTORS / "tls_policy_ci.inc")], None),
        # MEP's tables, SGP.22 v3.1's EnterpriseConfiguration and E4E's requests and responses,
        # written by asn1tools on pySim's v3 module; each script compares by itself.
        ("mep.inc", [python, str(HERE / "mep.py"), "--check", str(PYSIM / "pySim/esim/asn1"), str(VECTORS / "mep.inc")], None),
        ("enterprise.inc, e4e.inc", [python, str(HERE / "enterprise.py"), "--check", str(PYSIM / "pySim/esim/asn1"), str(VECTORS)], None),
    ]
    # The scripted TLS server's flights recorded again through the client of the host build
    # (tools/vectors/tls_flights.py check, deterministic on both sides): only where that build's probe is there.
    probe = ROOT / "build" / "host" / "urdos-tls-probe"
    if probe.exists():
        runs.append(("tls_flights.inc", [python, str(HERE / "tls_flights.py"), "check", str(probe), str(VECTORS / "tls_flights.inc")], None))
    else:
        print(f"tls_flights.inc: skipped, no {probe} (the host build makes it)")
    failed = 0
    for name, command, written in runs:
        if name in SGP26_MADE and not (VECTORS / name).exists():
            print(f"{name}: skipped, not kept in this tree (SGP.26 test material; tools/vectors/sgp26_vectors.py makes it at build time)")
            continue
        if name == "tls_policy_entry.inc" and not (VECTORS / "tls_policy.inc").exists():
            print(f"{name}: skipped, tls_policy.inc is not kept in this tree")
            continue
        if written is not None and written.exists():
            written.unlink()
        run = subprocess.run(command, cwd=scratch, env=env, capture_output=True, text=True)
        same = run.returncode == 0 and (written is None or (written.exists() and written.read_bytes() == (VECTORS / name).read_bytes()))
        print(f"{name}: {'what its script writes' if same else 'NOT what its script writes'}")
        if not same:
            failed += 1
            tail = (run.stdout + run.stderr).strip().splitlines()[-4:]
            print("\n".join("   " + line[:200] for line in tail))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
