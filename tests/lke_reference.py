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

"""Local Key Establishment a second time, for the tests: 3GPP TS 33.110 v19 clause 4.5.2 steps 11 to 13 and Annex A.

Ks_local = HMAC-SHA-256(Ks_int_NAF, S), S = FC || P0 || L0 || ... || P6 || L6 (TS 33.220 v19.1 Annex B.2.0, each Li
two octets) with FC 0x01, P0 B-TID, P1 Terminal_ID, P2 ICCID, P3 Terminal_appli_ID, P4 UICC_appli_ID, P5 RANDx, P6 the
Counter Limit; the terminal's MAC = HMAC-SHA-256(Ks_local, NAF_ID || Terminal_ID || ICCID || Term_appli_ID ||
UICC_appli_ID || RANDx || Counter Limit) and the UICC's = HMAC-SHA-256(Ks_local, "verification successful"), both
truncated to 16 octets. Python's hmac and hashlib, nothing of the card's code. The Ks_int_NAF keys and NAF_IDs are
those of tests/data/gba_custom.inc (tests/gba_reference.py), which tests/test_lke.c derives on the card first; the
B-TID is the one that test writes into EF GBABP ("b@t"), the ICCID the image's EF ICCID.

    lke_reference.py             the cases tests/test_lke.c includes, as a C initializer
    lke_reference.py <file>      exit status 1 when <file> is not exactly those cases
"""
from __future__ import annotations

import hashlib
import hmac
import pathlib
import re
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

HERE = pathlib.Path(__file__).resolve().parent
B_TID = b"b@t"
ICCID = bytes.fromhex("98881000000000000010")


def kdf(key: bytes, fc: int, parts: list[bytes]) -> bytes:
    s = bytes([fc]) + b"".join(p + len(p).to_bytes(2, "big") for p in parts)
    return hmac.new(key, s, hashlib.sha256).digest()


def lke(ks_int: bytes, naf_id: bytes, terminal_id: bytes, term_appli: bytes, uicc_appli: bytes, randx: bytes, counter_limit: bytes) -> dict[str, bytes]:
    ks_local = kdf(ks_int, 0x01, [B_TID, terminal_id, ICCID, term_appli, uicc_appli, randx, counter_limit])
    request = hmac.new(ks_local, naf_id + terminal_id + ICCID + term_appli + uicc_appli + randx + counter_limit, hashlib.sha256).digest()[:16]
    response = hmac.new(ks_local, b"verification successful", hashlib.sha256).digest()[:16]
    return {"ks_local": ks_local, "request": request, "response": response}


def _self_check() -> None:
    # The KDF's string of TS 33.220 Annex B.2.0 for two parameters, written out by hand: FC, P0, L0, P1, L1.
    assert kdf(b"k", 0x01, [b"ab", b""]) == hmac.new(b"k", b"\x01ab\x00\x02\x00\x00", hashlib.sha256).digest()
    # RFC 4231 test case 2 for HMAC-SHA-256 ("Jefe"), so hmac and hashlib are the ones the RFC describes.
    assert hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256).hexdigest() == \
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


def cases() -> str:
    vectors = []
    for line in (HERE / "data" / "gba_custom.inc").read_text(encoding="utf-8").splitlines():
        if line.startswith("    {"):
            vectors.append(re.findall(r'"([^"]*)"', line))
    lines = []
    # Each GBA vector with two terminals' requests: one per application, one per platform ("platform" both sides, clause 4.5.2 step 5).
    for i, v in enumerate(vectors):
        naf_id, ks_int = bytes.fromhex(v[7]), bytes.fromhex(v[10])
        shapes = [
            (bytes.fromhex("3536373839303132"), b"org.example.test.app", b"uicc-app-1", bytes.fromhex("0102030405060708090A0B0C0D0E0F10"),
             bytes(range(0x20, 0x30))),
            (bytes.fromhex("01"), b"platform", b"platform", bytes.fromhex("A5"), bytes(range(0xF0, 0x100))),
        ]
        for terminal_id, term_appli, uicc_appli, randx, counter_limit in shapes:
            r = lke(ks_int, naf_id, terminal_id, term_appli, uicc_appli, randx, counter_limit)
            fields = [terminal_id, term_appli, uicc_appli, randx, counter_limit, r["request"], r["response"], r["ks_local"]]
            lines.append(f"    {{ {i}, " + ", ".join(f'"{f.hex()}"' for f in fields) + " },")
    return (C_HEADER + "/* Made by tests/lke_reference.py: GBA vector, Terminal_ID, Terminal_appli_ID, UICC_appli_ID, RANDx, Counter Limit, "
            "request MAC, response MAC, Ks_local. */\n" + "\n".join(lines) + "\n")


def main() -> int:
    _self_check()
    text = cases()
    if len(sys.argv) > 1:
        if open(sys.argv[1], encoding="utf-8").read() != text:
            print(f"{sys.argv[1]} is not what tests/lke_reference.py makes", file=sys.stderr)
            return 1
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
