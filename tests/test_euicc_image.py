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

"""UrdOS tests: the eUICC on a flash image: an identity packed and written by the image tool, and the ISD-R's answers.

Usage: test_euicc_image.py <urdos-mkimage> <urdos-host> <work folder>

The card's test identity (tests/data/euicc_identity, made by tools/euicc_identity.py) is packed with the SGP.26 EUM and
CI certificates (tools/identity_pack.py), a flash image of the reference profile is made with it, and the workstation
card on that image is asked what a terminal asks an eUICC first: its capabilities are declared, the ISD-R is selected,
and GetEID, GetEUICCInfo1, the configured addresses and GetCerts are sent in STORE DATA. Every answer is held to the
identity's own files. A default SM-DP+ address that is set is there in a second run of the card on the same file.

Skipped, with a line that says so, where the SGP.26 certificates are not on the machine (URDOS_SGP26_CERTS names them).
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))  # tools/test_identity.py: the test identity's folder
SGP26 = pathlib.Path(os.environ.get("URDOS_SGP26_CERTS") or "/nonexistent/URDOS_SGP26_CERTS")
ISD_R = "A0000005591010FFFFFFFF8900000100"
ECASD = "A0000005591010FFFFFFFF8900000200"
ROOT_DS = b"rootsmds.example.test"


def der_head(tag: bytes, length: int) -> bytes:
    if length < 0x80:
        return tag + bytes([length])
    octets = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return tag + bytes([0x80 | len(octets)]) + octets


def main() -> int:
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    variant = SGP26 / "Valid Test Cases" / "Variant O"
    if not variant.exists():
        print(f"skipped: the eUICC on an image; the SGP.26 certificates are not at {SGP26}")
        return 0
    work.mkdir(parents=True, exist_ok=True)
    failures = 0

    def check(what: str, condition: bool, detail: str = "") -> None:
        nonlocal failures
        if not condition:
            failures += 1
            print(f"FAILED {what} {detail}")

    identity = work / "identity"
    packed = subprocess.run([sys.executable, str(ROOT / "tools/identity_pack.py"), "--euicc", str(__import__("test_identity").folder()),
                             "--eum-nist", str(variant / "EUM/CERT_EUM_SIG_NIST.der"), "--eum-brp", str(variant / "EUM/CERT_EUM_SIG_BRP.der"),
                             "--ci", str(variant / "CI/CERT_CI_SIG_NIST.der"), "--ci", str(variant / "CI/CERT_CI_SIG_BRP.der"), "--out", str(identity), "--root-ds", "rootsmds.example.test"],
                            capture_output=True, text=True)
    check("the identity is packed", packed.returncode == 0, packed.stdout + packed.stderr)
    if failures:
        return 1
    eid = (identity / "eid").read_bytes()
    ci = (identity / "ci_keys").read_bytes()
    # A321, A344: CI_INFO beside the CI keys, one record per key in their order, each its certificate's.
    sys.path.insert(0, str(ROOT / "tools"))
    import euicc_identity  # noqa: E402
    from cryptography import x509  # noqa: E402
    info = (identity / "ci_info").read_bytes()
    want_info = b"\x01" + b"".join(euicc_identity.ci_info(x509.load_der_x509_certificate((variant / f"CI/CERT_CI_SIG_{c}.der").read_bytes()))
                                     for c in ("NIST", "BRP"))
    check("ci_info has one record of 86 octets per CI key, each its certificate's", info == want_info and len(info) == 1 + 2 * 86,
          f"{len(info)} octets")
    for k in range(2):
        cert = x509.load_der_x509_certificate((variant / f"CI/CERT_CI_SIG_{('NIST', 'BRP')[k]}.der").read_bytes())
        record = info[1 + 86 * k:1 + 86 * (k + 1)]
        serial = cert.serial_number.to_bytes(record[0], "big")
        check(f"CI record {k}: the serial number, left-aligned", record[1:1 + record[0]] == serial and not any(record[1 + record[0]:21]))
        check(f"CI record {k}: the subject's hash is of the certificate's own subject octets",
              record[54:86] == __import__("hashlib").sha256(cert.subject.public_bytes()).digest())
    # A349: no identity without the Root SM-DS address, from the pack or from the image tool.
    bare = subprocess.run([sys.executable, str(ROOT / "tools/identity_pack.py"), "--euicc", str(__import__("test_identity").folder()),
                           "--eum-nist", str(variant / "EUM/CERT_EUM_SIG_NIST.der"), "--eum-brp", str(variant / "EUM/CERT_EUM_SIG_BRP.der"),
                           "--ci", str(variant / "CI/CERT_CI_SIG_NIST.der"), "--out", str(work / "bare")], capture_output=True, text=True)
    check("identity_pack.py refuses an identity without --root-ds", bare.returncode != 0 and "--root-ds" in bare.stderr, bare.stderr[-200:])
    # A322: the ECASD's EUM key set packed, refused when it is not one.
    keyed = work / "keyed"
    ecasd_keys = "".join(f"{0x40 + i:02X}" for i in range(48))
    pack = [sys.executable, str(ROOT / "tools/identity_pack.py"), "--euicc", str(__import__("test_identity").folder()),
            "--eum-nist", str(variant / "EUM/CERT_EUM_SIG_NIST.der"), "--eum-brp", str(variant / "EUM/CERT_EUM_SIG_BRP.der"),
            "--ci", str(variant / "CI/CERT_CI_SIG_NIST.der"), "--ci", str(variant / "CI/CERT_CI_SIG_BRP.der"), "--root-ds", "rootsmds.example.test"]
    made = subprocess.run(pack + ["--out", str(keyed), "--ecasd-keys", ecasd_keys, "--ecasd-kvn", "31"], capture_output=True, text=True)
    check("an identity with the ECASD's key set is packed", made.returncode == 0 and (keyed / "ecasd_keys").read_bytes() ==
          bytes([1, 0x31, 16]) + bytes.fromhex(ecasd_keys), made.stderr)
    for bad in (["--ecasd-keys", ecasd_keys[:-2]], ["--ecasd-keys", ecasd_keys, "--ecasd-kvn", "40"]):
        refused = subprocess.run(pack + ["--out", str(work / "refused")] + bad, capture_output=True, text=True)
        check(f"identity_pack.py refuses an ECASD key set {bad[1:]}", refused.returncode != 0 and "ECASD" in refused.stderr, refused.stderr[-200:])
    ids = [ci[i + 2:i + 2 + ci[i + 1]] for i in range(0, len(ci), 87)]

    def run(lines: list[str], flash: pathlib.Path) -> list[str]:
        out = subprocess.run([host, "--flash", str(flash), "--stdin"], input="\n".join(["on"] + lines + ["off"]) + "\n", capture_output=True,
                             text=True, timeout=60)
        return [line.strip().replace(" ", "").upper() for line in out.stdout.splitlines() if line.strip()]

    def store_data(request: str) -> str:
        return "80E29100" + f"{len(request) // 2:02X}" + request

    for geometry in ("256:256:320", "256:4096:64"):
        flash = work / ("card-" + geometry.replace(":", "-") + ".flash")
        if flash.exists():
            flash.unlink()
        made = subprocess.run([mkimage, "--flash", geometry, str(ROOT / "tests/data/reference.prov"), str(flash), str(identity)],
                              capture_output=True, text=True, timeout=60)
        check(f"an image with an identity is made ({geometry})", made.returncode == 0, made.stderr)
        if made.returncode != 0:
            continue
        for curve, name in ((None, "nist"), (1, "brp")):
            eum = (identity / f"cert_eum_{name}.der").read_bytes()
            euicc = (identity / f"cert_euicc_{name}.der").read_bytes()
            # GetCertsResponse (SGP.32 v1.3 clause 5.9.10): 'BF56' { certs 'A0' { eumCertificate 'A5', euiccCertificate 'A6' } },
            # each certificate with the tag of its member in the place of its SEQUENCE's.
            inner = b"\xA5" + eum[1:] + b"\xA6" + euicc[1:]
            certs = der_head(b"\xBF\x56", len(der_head(b"\xA0", len(inner)) + inner)) + der_head(b"\xA0", len(inner)) + inner
            request = "BF5600" if curve is None else "BF5616" + "8014" + ids[curve].hex().upper()
            pieces = []
            left = len(certs)
            while left > 0:
                take = min(left, 256)
                pieces.append("00C00000" + f"{take % 256:02X}")
                left -= take
            answers = run(["80AA000008A906830107840101", "00A4040010" + ISD_R, "00C0000027", store_data("BF3E035C015A"), "00C0000015",
                           store_data("BF2000"), "00C0000064", store_data("BF3C00"), "00C000001A", store_data(request)] + pieces, flash)
            # 'E1' euiccConfiguration (SGP.32 v1.3 clause 3.8.4): ipaeSupported
            # and enabledProfile, '06 C0'; the IPAe is in the default build.
            want_fci = "6F25" + "8410" + ISD_R + "A504" + "9F6501FF" + "E005" + "8203020700" + "E104" + "800206C0" + "9000"
            check(f"TERMINAL CAPABILITY is taken ({geometry}, {name})", answers[0:1] == ["9000"], str(answers[0:1]))
            check(f"the ISD-R is selected with its File Control Information ({geometry}, {name})", answers[1:3] == ["6127", want_fci], str(answers[1:3]))
            check(f"GetEID gives the identity's EID ({geometry}, {name})", answers[3:5] == ["6115", "BF3E125A10" + eid.hex().upper() + "9000"],
                  str(answers[3:5]))
            listed = "".join("0414" + i.hex().upper() for i in ids)
            check(f"GetEUICCInfo1 names the CI keys of the identity ({geometry}, {name})",
                  answers[5:7] == ["6164", "BF2061" + "8203020700" + "A92C" + listed + "AA2C" + listed + "9000"], str(answers[5:7]))
            check(f"no default SM-DP+ address at first, the Root SM-DS's ({geometry}, {name})",
                  answers[7:9] == ["611A", "BF3C178115" + ROOT_DS.hex().upper() + "9000"], str(answers[7:9]))
            got = "".join(a[:-4] for a in answers[10:])
            check(f"GetCerts hands out the EUM's and the eUICC's certificate whole ({geometry}, {name})",
                  answers[9:10] == ["6100"] and got == certs.hex().upper() and answers[-1].endswith("9000") and len(answers) == 10 + len(pieces),
                  f"{len(got) // 2} octets for {len(certs)}")
        # What a function writes is in the flash file: the address set in one run of the card is there in the next.
        address = "smdp.example.test".encode()
        set_request = "BF3F" + f"{len(address) + 2:02X}" + "80" + f"{len(address):02X}" + address.hex().upper()
        first = run(["80AA000008A906830107840101", "00A4040010" + ISD_R, store_data(set_request), "00C0000006"], flash)
        check(f"SetDefaultDpAddress is answered ok ({geometry})", first[2:4] == ["6106", "BF3F038001009000"], str(first[2:4]))
        again = run(["80AA000008A906830107840101", "00A4040010" + ISD_R, store_data("BF3C00"), f"00C00000{len(address) + 7 + len(ROOT_DS):02X}"], flash)
        want = ("BF3C" + f"{len(address) + 4 + len(ROOT_DS):02X}" + "80" + f"{len(address):02X}" + address.hex().upper() + "81" +
                f"{len(ROOT_DS):02X}" + ROOT_DS.hex().upper() + "9000")
        check(f"the address is there in the next run of the card ({geometry})", again[3:4] == [want], str(again[2:4]))
        # The card's seed is the platform's (the script's seed line went there): random numbers in each run, and the
        # next run starts from the seed this one left, so its first challenge is another.
        one = run(["0084000010", "0084000010"], flash)
        two = run(["0084000010"], flash)
        check(f"the card makes random numbers, and other ones in its next run ({geometry})",
              len(one) == 2 and len(two) == 1 and all(len(a) == 36 and a.endswith("9000") for a in one + two) and len(set(one + two)) == 3,
              str(one + two))
    # The image tool makes the ECASD's record from ecasd_keys (its version '31' alone opens a session), and refuses
    # an identity without the Root SM-DS address, a CI_INFO of another count and an ECASD key set that is none.
    import shutil  # noqa: E402
    flash = work / "keyed.flash"
    if flash.exists():
        flash.unlink()
    made = subprocess.run([mkimage, "--flash", "256:4096:64", str(ROOT / "tests/data/reference.prov"), str(flash), str(keyed)],
                          capture_output=True, text=True, timeout=60)
    check("an image with the ECASD's key set is made", made.returncode == 0, made.stderr)
    if made.returncode == 0:
        answers = run(["80AA000008A906830107840101", "00A4040010" + ECASD + "00", "8050300008" + "0102030405060708",
                       "8050310008" + "0102030405060708"], flash)
        check("the ECASD's key set '31' opens a session and no other", answers[2:3] == ["6A88"] and answers[3:4] != [] and
              answers[3].startswith("61"), str(answers))
    for what, change, reason in (("no root_ds_address", lambda d: (d / "root_ds_address").unlink(), "no root_ds_address"),
                                 ("a ci_info of one record for two CI keys",
                                  lambda d: (d / "ci_info").write_bytes((d / "ci_info").read_bytes()[:87]), "ci_info is not format"),
                                 ("an ecasd_keys of version '40'",
                                  lambda d: (d / "ecasd_keys").write_bytes(bytes([1, 0x40, 16]) + bytes(48)), "ecasd_keys is no EUM key set")):
        folder = work / "changed"
        if folder.exists():
            shutil.rmtree(folder)
        shutil.copytree(keyed, folder)
        change(folder)
        if flash.exists():
            flash.unlink()
        refused = subprocess.run([mkimage, "--flash", "256:4096:64", str(ROOT / "tests/data/reference.prov"), str(flash), str(folder)],
                                 capture_output=True, text=True, timeout=60)
        check(f"urdos-mkimage refuses an identity with {what}, for that reason", refused.returncode != 0 and reason in refused.stderr,
              refused.stderr[-200:])
    if failures == 0:
        print(f"the eUICC on an image: an identity for EID {eid.hex().upper()} on 2 geometries; the ISD-R selected, GetEID, GetEUICCInfo1, "
              "the configured addresses and GetCerts on both curves held to the identity's files; a set address kept in the file; "
              "random numbers from the platform's seed; CI_INFO packed and taken, the Root SM-DS address required, the ECASD's key set "
              "packed and made into its record")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
