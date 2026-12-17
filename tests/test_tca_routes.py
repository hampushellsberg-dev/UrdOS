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

"""UrdOS test: packages of the TCA v3.4 test cases through both routes to a card, the same image.

The card's route is its own interpreter (urdos-mkimage --package); the workstation's is tools/upp2prov.py (pySim)
and urdos-mkimage. Of the packages of the test cases that apply now, both make the same image for the ones named here:
every file with its attributes and content, every PIN, key and security domain, all but the card's own random seed
(object kind 4). They hold, among others, the MF, the DFs and the ADF made by PE-GenericFileManagement (8.2.3.1: the
MF is the root, its EF ARR '2F06', the ADF the AKA parameters' application, as TCA v3.4.1 clauses 8.3.2, 8.3.5 and
8.4.1 have it) and the DAP key set '11' (8.2.6.15 and 8.2.6.16 are not here: the workstation route stops at their
linked template file). The others are the workstation route's limits (pySim's file model, linked template files, the
elements it names and leaves out), which are not counted here.

The packages are built at test time from the test suite in the specification library by tools/tca_build.py, which
needs the YggdraSIM checkout; without it, the library or pySim, the test says so and counts as skipped (77).

Usage: test_tca_routes.py <urdos-mkimage> <tools/upp2prov.py> <work dir>
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

SKIP = 77
ROOT = pathlib.Path(__file__).resolve().parent.parent
YGGDRASIM = pathlib.Path(os.environ.get("URDOS_YGGDRASIM", ROOT.parent / "YggdraSIM-dev"))
SAME = ("8.2.2.5 8.2.3.1 8.2.3.20 8.2.3.24 8.2.3.39 8.2.4.1 8.2.4.10 8.2.4.11 8.2.4.12 8.2.4.2 8.2.4.3 8.2.4.4 8.2.4.6 "
        "8.2.4.8 8.2.4.9 8.2.5.1 8.2.5.2 8.2.5.3 8.2.5.4 8.2.5.6 8.2.5.7 8.2.5.8 8.2.6.1 8.2.6.13 8.2.6.17 8.2.6.2 8.2.6.4 "
        "8.2.6.8 8.2.6.9 8.2.8.1 8.2.8.2 8.2.8.3 8.2.8.4 8.2.9.3 8.2.3.20-v2").split()


def listing(mkimage: str, image: pathlib.Path) -> list[str]:
    out = subprocess.run([mkimage, "--list", str(image)], capture_output=True, text=True).stdout
    return sorted(line for line in out.splitlines() if not line.startswith("object kind=4 "))


def main() -> int:
    # Resolved before the test moves into the YggdraSIM checkout: tools/check.sh gives them relative to the tree.
    mkimage = str(pathlib.Path(sys.argv[1]).resolve())
    upp2prov = str(pathlib.Path(sys.argv[2]).resolve())
    work = pathlib.Path(sys.argv[3]).resolve()
    if not (YGGDRASIM / "Tools" / "ProfilePackage" / "saip_asn1_value.py").exists():
        print(f"skipped: building the TCA packages needs the YggdraSIM checkout ({YGGDRASIM})")
        return SKIP
    try:
        import pySim.esim.saip  # noqa: F401
    except ImportError:
        print("skipped: the workstation route needs pySim")
        return SKIP
    sys.path.insert(0, str(ROOT / "tools"))
    os.chdir(YGGDRASIM)
    import tca_build

    if not tca_build.ELEMENTS.exists():
        print("skipped: the TCA test suite is not in the specification library")
        return SKIP
    work.mkdir(parents=True, exist_ok=True)
    failures = 0
    for name in SAME:
        case, version = (name[:-3], "v2") if name.endswith("-v2") else (name, "v3")
        der, _, _ = tca_build.build(case, version)
        package = work / f"{name}.der"
        package.write_bytes(der)
        card, prov, workstation = work / f"{name}.card.img", work / f"{name}.prov", work / f"{name}.ws.img"
        for image in (card, workstation):
            image.unlink(missing_ok=True)
        made = subprocess.run([mkimage, "--package", str(package), str(card)], capture_output=True, text=True)
        converted = subprocess.run([sys.executable, upp2prov, str(package), str(prov)], capture_output=True, text=True)
        if converted.returncode == 0:
            converted = subprocess.run([mkimage, str(prov), str(workstation)], capture_output=True, text=True)
        if made.returncode != 0 or converted.returncode != 0 or not card.exists() or not workstation.exists():
            print(f"FAILED {name}: the card {made.returncode}, the workstation {converted.returncode}: {converted.stderr.strip()[-160:]}")
            failures += 1
            continue
        a, b = listing(mkimage, card), listing(mkimage, workstation)
        if a != b:
            print(f"FAILED {name}: the images differ: {sorted(set(a) - set(b))[:1]} against {sorted(set(b) - set(a))[:1]}")
            failures += 1
    print(f"TCA packages through both routes: {len(SAME) - failures} of {len(SAME)} the same image")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
