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

"""UrdOS test: LoadEuiccPackage through urdos-host, as SGP.33-1 v1.2 clause 4.2.24 drives it.

On a card image with the packed test identity (tests/sgp33_lib.card_image), through tools/tca_card.py's
OfflineCard: PROC_EUICC_INITIALIZATION_SEQUENCE and PROC_OPEN_LOGICAL_CHANNEL_AND_SELECT_ISDR, then the error
case the card can be held to with no eIM configured by AddInitialEim: Test Sequence #01, "eimID is unknown"
(page 73), answered euiccPackageErrorUnsigned with the eimId alone (MTD_EUICC_PKG_ERROR_UNSIGNED, page 166), for
a package in one block and for one in two; a request that is no package; the gate of SGP.32 v1.3 clause 3.8.2
under a declaration without the IPAd. The packages are tools/vectors/eim_package.py's (asn1tools on the SGP.32
v1.3 module), read from tests/vectors/eim_package.inc; each answer is decoded with asn1tools on the same module
and compared member for member. The nominal sequences and #02 to #07 need an eIM configured by AddInitialEim.

Usage: test_sgp33_eim_package.py <urdos-mkimage> <urdos-host> <work dir>
Skipped (77) where the SGP.26 certificates or the SGP.32 v1.3 module are not on the machine.
"""
from __future__ import annotations

import os
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools"))

import sgp33_lib  # noqa: E402

LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
SGP32 = LIBRARY / "_assets" / "SGP.32-v1.3" / "SGP.32-v1.3.asn1"
PYSIM = pathlib.Path(os.environ.get("URDOS_PYSIM") or "/nonexistent/URDOS_PYSIM")


def vectors() -> dict[str, bytes]:
    text = (ROOT / "tests" / "vectors" / "eim_package.inc").read_text(encoding="utf-8")
    found = {}
    for name, body in re.findall(r"static const uint8_t (V_\w+)\[\d+\] = \{(.*?)\};", text, re.S):
        found[name] = bytes(int(h, 16) for h in re.findall(r"0x([0-9A-F]{2})", body))
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        sys.exit(__doc__)
    mkimage, host, work = argv[1], argv[2], pathlib.Path(argv[3])
    if not SGP32.is_file() or not PYSIM.is_dir():
        print(f"skipped: the SGP.32 v1.3 module or pySim's module is not at {SGP32}, {PYSIM}")
        return 77
    import importlib.util

    spec_file = importlib.util.spec_from_file_location("urdos_eim_codec_vectors", ROOT / "tools" / "vectors" / "eim_codec.py")
    codec = importlib.util.module_from_spec(spec_file)
    spec_file.loader.exec_module(codec)
    spec, _parsed = codec.load(PYSIM, SGP32)
    ref = codec.Reference(spec)
    v = vectors()
    try:
        flash, _identity = sgp33_lib.card_image(mkimage, work)
    except sgp33_lib.Unavailable as why:
        print(f"skipped: {why}")
        return 77
    problems: list[str] = []
    held = 0

    ipad = sgp33_lib.Ipad(host, flash)
    try:
        problems += ipad.initialization_sequence()
        problems += ipad.open_channel_and_select_isdr()
        # #01 as the page has it: an eimId the card has no configuration for.
        cases = [
            ("V_P_UNKNOWN_EIM", ipad.store_data, {"eimId": "nobody.example.test", "eimTransactionId": bytes.fromhex("0A0B0C0D")}),
            ("V_P_ENABLE", ipad.store_data, {"eimId": "eim1.example.test", "eimTransactionId": bytes.fromhex("0A0B0C0D")}),
            # 353 octets: two blocks (sgp33_lib's MTD_STORE_DATA_SCRIPT).
            ("V_C_ECO", ipad.store_data_script, {"eimId": "eim1.example.test"}),
        ]
        for name, send, want in cases:
            data, sw = send(v[name])
            if sw != 0x9000:
                problems.append(f"{name}: answered {sw:04X}")
                continue
            got = ref.decode("EuiccPackageResult", data)
            if got != ("euiccPackageErrorUnsigned", want):
                problems.append(f"{name}: answered {got}, not euiccPackageErrorUnsigned {want}")
                continue
            if name == "V_P_UNKNOWN_EIM" and data != v["V_E_UNKNOWN_EIM"]:
                problems.append(f"{name}: not the octets of V_E_UNKNOWN_EIM")
                continue
            held += 1
        # A request that is not the type: '6A 80' (SGP.22 v2.7 clause 5.7.2).
        _, sw = ipad.store_data(bytes.fromhex("BF5100"))
        if sw != 0x6A80:
            problems.append(f"an empty EuiccPackageRequest answered {sw:04X}")
        else:
            held += 1
    finally:
        ipad.close()

    # Without the IPAd declared: LoadEuiccPackage is not opened (SGP.32 v1.3 clause 3.8.2), '69 85'.
    ipad = sgp33_lib.Ipad(host, flash)
    try:
        ipad.card.reset()
        _, sw = ipad.card.send(bytes.fromhex("80AA000005A903830107"))
        problems += [] if sw == 0x9000 else [f"TERMINAL CAPABILITY with an LPAd answered {sw:04X}"]
        problems += ipad.open_channel_and_select_isdr()
        _, sw = ipad.store_data(v["V_P_UNKNOWN_EIM"])
        if sw != 0x6985:
            problems.append(f"under an LPAd alone, LoadEuiccPackage answered {sw:04X}")
        else:
            held += 1
    finally:
        ipad.close()

    for problem in problems:
        print("FAILED", problem)
    print(f"LoadEuiccPackage through urdos-host: {held} of 5 held")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
