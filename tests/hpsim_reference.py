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

"""UrdOS tests: the challenges of the HPSIM's AUTHENTICATE, made by the second Milenage beside this file.

3GPP TS 31.104 v19.0.0 clause 7.1.1: AUTN = SQN xor AK || AMF || MAC with AK = f5K(RAND) and MAC = f1K(SQN || RAND ||
AMF); an accepted challenge answers RES = f2K(RAND), CK = f3K(RAND), IK = f4K(RAND); a number already used answers AUTS =
Conc(SQN_MS) || MAC-S, Conc(SQN_MS) = SQN_MS xor f5*K(RAND), MAC-S = f1*K(SQN_MS || RAND || AMF), the AMF of MAC-S the
dummy of zeros of TS 33.102 (clause 6.3.3), which the page's "where:" list leaves unsaid. K and OPc are test set 1 of
TS 35.208 v19 clause 4.3 (tests/support.h TEST_MILENAGE_K, TEST_MILENAGE_OPC), the key tests/test_hpsim.c gives the HPSIM.

    hpsim_reference.py [tests/data/hpsim_custom.inc]   prints the file, or checks it is what this makes
"""
from __future__ import annotations

import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import milenage_reference as mil  # noqa: E402

K = bytes.fromhex("465b5ce8b199b49faa5f0a2ee238a6bc")
OPC = bytes.fromhex("cd63cb71954a9f4e48a5994e37a02baf")
AMF = bytes.fromhex("8000")
AMF_RESYNC = bytes(2)


def case(rand: bytes, sqn: bytes, sqn_ms: bytes) -> list[str]:
    """RAND, AUTN for SQN, RES, CK, IK, and the AUTS the card answers holding SQN_MS."""
    v = mil.milenage(K, OPC, rand, sqn, AMF)
    autn = mil._xor(sqn, v["f5"]) + AMF + v["f1"]
    ms = mil.milenage(K, OPC, rand, sqn_ms, AMF_RESYNC)
    auts = mil._xor(sqn_ms, ms["f5*"]) + ms["f1*"]
    return [rand.hex(), autn.hex(), v["f2"].hex(), v["f3"].hex(), v["f4"].hex(), auts.hex()]


def text() -> str:
    # TS 35.208 v19 test set 1 itself: f1 '4a9ffac354dfafb3', f2 'a54211d5e3ba50bf', f5 'aa689c648370'.
    v = mil.milenage(K, OPC, bytes.fromhex("23553cbe9637a89d218ae64dae47bf35"), bytes.fromhex("ff9bb4d0b607"), bytes.fromhex("b9b9"))
    assert v["f1"].hex() == "4a9ffac354dfafb3" and v["f2"].hex() == "a54211d5e3ba50bf" and v["f5"].hex() == "aa689c648370"
    # SEQ 1 with IND 1 (TS 33.102 Annex C, IND of 5 bits), then SEQ 2 with IND 2. The AUTS is the answer to the same
    # challenge sent again once it was taken: SQN_MS is then its own number, the highest the card accepted.
    first, second = bytes.fromhex("000000000021"), bytes.fromhex("000000000042")
    rows = [case(bytes.fromhex("5A17C3E90B44D2F18E6037AC91F5B20D"), first, first),
            case(bytes.fromhex("0F1E2D3C4B5A69788796A5B4C3D2E1F0"), second, second)]
    return (C_HEADER + "/* Made by tests/hpsim_reference.py: RAND, AUTN, RES, CK, IK, and the AUTS of the same challenge sent again. */\n" +
            "\n".join("    { " + ", ".join(f'"{x}"' for x in r) + " }," for r in rows) + "\n")


def main() -> int:
    made = text()
    if len(sys.argv) > 1:
        if pathlib.Path(sys.argv[1]).read_text(encoding="utf-8") != made:
            print(f"{sys.argv[1]} is not what tests/hpsim_reference.py makes", file=sys.stderr)
            return 1
        print("tests/data/hpsim_custom.inc is what tests/hpsim_reference.py makes")
        return 0
    sys.stdout.write(made)
    return 0


if __name__ == "__main__":
    sys.exit(main())
