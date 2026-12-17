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

"""UrdOS test: the EUM's SAS accreditation number in EUICCInfo2 (SGP.22 v2.7 clause 5.7.8, page 206:
"sasAcreditationNumber SHALL contain the accreditation number obtained by the EUM"; UTF8String (SIZE(0..64))).

Cards from the image tool, each asked GetEUICCInfo2 ('BF22') and its answer read with the SGP.32 v1.3 module
(pySim's SGP.22 module, `pySim.esim.rsp.asn1`, an outside reading): an identity without `--sas` answers it empty; an ASCII number, one
of 64 characters and one with characters beyond ASCII are answered as given. Refused before any card is made: a number
of 65 characters (the identity tool), and a file `sas` that is no UTF-8 (the image tool, which writes no card then).

Usage: test_sas_number.py <urdos-mkimage> <urdos-host> <work dir>   (exit 77 when the SGP.26 certificates or pySim are absent)
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_lib  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent


def sas_of(asn1, host: str, flash: pathlib.Path) -> str:
    ipad = sgp33_lib.Ipad(host, flash)
    try:
        problems = ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
        if problems:
            raise RuntimeError(f"the card is not reached: {problems}")
        data, sw = ipad.store_data(bytes.fromhex("BF2200"))
    finally:
        ipad.close()
    if sw != 0x9000:
        raise RuntimeError(f"GetEUICCInfo2 answered {sw:04X}")
    return asn1.decode("EUICCInfo2", data)["sasAcreditationNumber"]


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]).resolve()
    problems: list[str] = []
    try:
        try:
            from pySim.esim import rsp
        except ImportError as err:
            raise sgp33_lib.Unavailable(f"pySim: {err}") from err
        asn1 = rsp.asn1
        cases = [("no number", None, ""), ("an ASCII number", "XX-TEST-0001", "XX-TEST-0001"),
                 ("64 characters", "S" * 64, "S" * 64), ("characters beyond ASCII", "SAS-ÅÄÖ-1", "SAS-ÅÄÖ-1")]
        for i, (name, sas, expected) in enumerate(cases):
            flash, _ = sgp33_lib.card_image(mkimage, work / f"card{i}", sas=sas)
            got = sas_of(asn1, host, flash)
            if got != expected:
                problems.append(f"{name}: sasAcreditationNumber {got!r}, not {expected!r}")
        # Refused: 65 characters by the identity tool; a file that is no UTF-8 by the image tool.
        try:
            sgp33_lib.card_image(mkimage, work / "card-long", sas="S" * 65)
            problems.append("a number of 65 characters was packed")
        except RuntimeError:
            pass
        _, identity = sgp33_lib.card_image(mkimage, work / "card-bad")
        (identity / "sas").write_bytes(b"\xff\xfe")
        bad = work / "card-bad" / "bad.flash"
        bad.unlink(missing_ok=True)
        made = subprocess.run([mkimage, "--flash", "256:4096:64", str(ROOT / "tests/data/reference.prov"), str(bad), str(identity)],
                              capture_output=True, text=True, timeout=60)
        if made.returncode == 0:
            problems.append("the image tool made a card of a sas file that is no UTF-8")
    except sgp33_lib.Unavailable as err:
        print(f"skipped: the SAS accreditation number: {err}")
        return 77
    for line in problems:
        print(f"FAILED {line}")
    print(f"the SAS accreditation number: {len(cases)} cards, 2 refusals, {len(problems)} not as expected")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
