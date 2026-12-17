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

"""UrdOS test: SGP.33-1 v1.2 test cases on the card, sequence by sequence.

Each case is a function case_<clause> that runs its sequences on a fresh copy of the card's image (tests/sgp33_lib.py)
and returns, per sequence, what did not hold; tests/conformance/sgp33_v1.2_verdicts.tsv names the function for its row
of Table 5. Requests are encoded and answers decoded with pySim's module of SGP.22 (pySim.esim.rsp), never the card's
code.

Usage: test_sgp33_cases.py <urdos-mkimage> <urdos-host> <work dir>
Skipped (77) where the SGP.26 certificates or pySim are not on the machine.
"""
from __future__ import annotations

import pathlib
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_lib  # noqa: E402

SKIP = 77


def case_4_2_21_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.GetEID: sequences #01 and #02 of SGP.23 v1.14 4.2.25.2.1 TC_eUICC_ES10c.GetEID (pages 285 and 286),
    as SGP.33-1 v1.2 clause 4.2.21 has them; #GET_EID and #GET_EID_INVALID of SGP.23 v1.14 Annex D.3.1 (page 801)."""
    from pySim.esim import rsp

    eid = (identity / "eid").read_bytes()
    out = {}
    # #01 Nominal: GetEuiccDataResponse { eidValue #EID1 }, SW '9000'.
    problems = ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
    data, sw = ipad.store_data(rsp.asn1.encode("GetEuiccDataRequest", {"tagList": bytes.fromhex("5A")}))
    if sw != 0x9000:
        problems.append(f"step 1: SW {sw:04X}")
    else:
        response = rsp.asn1.decode("GetEuiccDataResponse", data)
        if response.get("eidValue") != eid or rsp.asn1.encode("GetEuiccDataResponse", response) != data:
            problems.append(f"step 1: {data.hex().upper()}, not GetEuiccDataResponse with the card's EID {eid.hex().upper()} alone")
    out["#01"] = problems
    # #02 Error: tagList '6B': no response data and an SW other than '9000'.
    problems = ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
    data, sw = ipad.store_data(rsp.asn1.encode("GetEuiccDataRequest", {"tagList": bytes.fromhex("6B")}))
    if sw == 0x9000 or data:
        problems.append(f"step 1: SW {sw:04X} with {len(data)} octets, where the sequence has no data and an SW other than '9000'")
    out["#02"] = problems
    return out


CASES = [case_4_2_21_2_1]


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]).resolve()
    try:
        import pySim.esim.rsp  # noqa: F401

        flash, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable) as error:
        print(f"skipped: SGP.33-1 cases: {error}")
        return SKIP
    held = failed = 0
    for case in CASES:
        copy = work / f"{case.__name__}.flash"
        shutil.copy(flash, copy)
        ipad = sgp33_lib.Ipad(host, copy)
        try:
            results = case(ipad, identity)
        finally:
            ipad.close()
        for sequence, problems in results.items():
            if problems:
                failed += 1
                print(f"FAILED {case.__name__} {sequence}: {'; '.join(problems)}")
            else:
                held += 1
    print(f"SGP.33-1 v1.2 cases on the card: {len(CASES)} cases, {held} sequences held, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
