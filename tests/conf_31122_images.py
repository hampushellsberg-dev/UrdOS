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

"""UrdOS test: TS 31.122 v18.6 on the card with a profile, on images this test makes itself.

Usage: conf_31122_images.py <urdos-host> <urdos-mkimage> <tools/upp2prov.py> <TS.48 folder> <work directory>

The meson form of the profile procedures of tests/test_conf_31122.py, so that the fault runner, which
runs meson's tests, runs them too. It makes the images tools/check.sh makes for that test: the GSMA test
profile without and with BER-TLV files, each without the files of GBA and MBMS the card does not have
(tests/saip_edit.py --without-os-files: its optional ISIM is mandated), through tools/upp2prov.py (pySim)
and urdos-mkimage, and the first again with its SUPI a NAI (tests/nai_profile.py); then it runs the test
on them with tools/data/ts31102_files.tsv and tests/conformance/ts31122_profile_differences.tsv. Without
the packages, or without pySim, it counts as skipped (meson's 77).
"""
from __future__ import annotations

import pathlib
import subprocess
import sys
import spec_library  # noqa: E402  (tests/spec_library.py: the library and the packages, from the option or the environment)

SKIP = 77
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
PACKAGES = {
    "ts48": "TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV_NoRAMRFM.rename2der",
    "ts48-bertlv": "TS48 V7.0 eSIM_GTP_SAIP2.3_BERTLV_SUCI_NoRAMRFM.rename2der",
}
# The network specific identifier the NAI image carries: the one of tools/check.sh (RFC 2606 domain).
NAI = "user17@example.com"


def step(command: list[str]) -> bool:
    done = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if done.returncode != 0:
        print(f"FAILED {pathlib.Path(command[1] if command[0] == sys.executable else command[0]).name}: {done.stdout}{done.stderr}")
    return done.returncode == 0


def main() -> int:
    host, mkimage, upp2prov, given, work = sys.argv[1:6]
    folder = spec_library.ts48(given)
    if folder is None:
        print(spec_library.NOT_SET)
        return SKIP
    packages = {name: folder / file for name, file in PACKAGES.items()}
    if not all(path.is_file() for path in packages.values()):
        print("skipped: the GSMA test profile packages are not in the specification library")
        return SKIP
    try:
        import pySim.esim.saip  # noqa: F401
    except ImportError:
        print("skipped: making the images needs pySim")
        return SKIP
    out = pathlib.Path(work)
    out.mkdir(parents=True, exist_ok=True)
    images: list[str] = []
    sys.path.insert(0, str(HERE))
    import saip_edit

    for name, package in packages.items():
        prov, image = out / f"{name}.prov", out / f"{name}.img"
        edited = out / f"{name}-edited.der"
        edited.write_bytes(saip_edit.join(saip_edit.without_os_files(saip_edit.split(package.read_bytes()))))
        package = edited
        if not (step([sys.executable, upp2prov, str(package), str(prov)]) and step([mkimage, str(prov), str(image)])):
            return 1
        images += [str(image), str(prov)]
    nai_prov, nai_image = out / "ts48-nsi.prov", out / "ts48-nsi.img"
    if not (step([sys.executable, str(HERE / "nai_profile.py"), str(out / "ts48.prov"), str(nai_prov), "80", NAI])
            and step([mkimage, str(nai_prov), str(nai_image)])):
        return 1
    done = subprocess.run([sys.executable, str(HERE / "test_conf_31122.py"), host, str(ROOT / "tools" / "data" / "ts31102_files.tsv"),
                           str(ROOT / "tests" / "conformance" / "ts31122_profile_differences.tsv"), *images,
                           "--nai", str(nai_image), str(nai_prov)], timeout=600)
    return done.returncode


if __name__ == "__main__":
    raise SystemExit(main())
