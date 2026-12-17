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

"""UrdOS test: the Rules Authorisation Table a card is made with (SGP.22 v2.7
clause 2.9.2: "The OEM or EUM is responsible for setting the content of the RAT").

Three cards from the image tool, each read with GetRAT (SGP.32 v1.3 clause 5.9.13, 'BF43'): an identity without the file
`rat` gets SGP.33-1 v1.2 Annex G.1.4's table, octet for octet as pySim's module encodes it (sgp33_lib.pprs_allowed_rat);
an empty file gives a table with no rule (every PPR forbidden, clause 2.9.2.1); a table given is the one the card keeps.

Usage: test_rat_default.py <urdos-mkimage> <urdos-host> <work dir>   (exit 77 when the SGP.26 certificates are absent)
"""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_lib  # noqa: E402


def table_of(host: str, flash: pathlib.Path) -> bytes:
    """The RAT the card answers GetRAT with: the content of rat [0] of the GetRatResponse."""
    from osmocom.tlv import bertlv_parse_len, bertlv_parse_tag

    ipad = sgp33_lib.Ipad(host, flash)
    try:
        problems = ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
        if problems:
            raise RuntimeError(f"the card is not reached: {problems}")
        data, sw = ipad.store_data(bytes.fromhex("BF4300"))
    finally:
        ipad.close()
    if sw != 0x9000 or data[:2] != b"\xbf\x43":
        raise RuntimeError(f"GetRAT answered {data.hex().upper()} {sw:04X}")
    _, rest = bertlv_parse_tag(data)
    _, inner = bertlv_parse_len(rest)
    if inner[:1] != b"\xa0":
        raise RuntimeError(f"GetRatResponse without rat: {data.hex().upper()}")
    _, rest = bertlv_parse_tag(inner)
    length, table = bertlv_parse_len(rest)
    return table[:length]


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]).resolve()
    try:
        pprs = sgp33_lib.pprs_allowed_rat()
        own = pprs + pprs
        cases = [("no file", False, pprs), ("an empty file", b"", b""), ("a table of two rules", own, own)]
        problems = []
        for i, (name, rat, expected) in enumerate(cases):
            flash, _ = sgp33_lib.card_image(mkimage, work / f"card{i}", rat=rat)
            got = table_of(host, flash)
            if got != expected:
                problems.append(f"{name}: GetRAT gave {got.hex().upper()}, not {expected.hex().upper()}")
    except sgp33_lib.Unavailable as err:
        print(f"skipped: the RAT a card is made with: {err}")
        return 77
    for line in problems:
        print(f"FAILED {line}")
    print(f"the RAT a card is made with: {len(cases)} cards, {len(problems)} not as expected")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
