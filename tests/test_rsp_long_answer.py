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

"""UrdOS test: a response longer than the ISD-R's buffer, handed out by GET RESPONSE.

Three profiles with their icons (PROFILE_OPERATIONAL1 to 3 of SGP.23 v1.14 Annex E, installed through the card's own
functions by tests/sgp33_download.py) make a GetProfilesInfo answer with every member over 2,048 octets. Read raw, command
by command: STORE DATA answers '61 xx' (ISO/IEC 7816-4 chaining, SGP.22 v2.7 clause 5.7.2), every GET RESPONSE a piece
and '61 xx' until the last, the pieces together one ProfileInfoListResponse whose three icons are the annex's files
(decoded with the tree's SGP.22 v2.7 module, never compared with the card's own octets); over 2,048 octets in pieces of
at most 256 is 9 GET RESPONSE or more. Then the rest is dropped: after the first piece, a STATUS command (P2 '0C', "No
data returned", TS 102 221 v18.4 clause 11.1.2.2 Table 11.9, page 100: '90 00' and no data), or a GET RESPONSE on the
basic channel (no response waits there: '6F 00'), leaves nothing for a GET RESPONSE to hand out (clause 12.1.1.1, page
147: "Otherwise, the response is lost"), and that GET RESPONSE out of step answers "technical problem, no precise
diagnosis" ("If the sequence is not respected, the selected application shall send the status information 'technical
problem, no precise diagnosis' as a reaction to the GET RESPONSE"): '6F 00', no data.

Usage: test_rsp_long_answer.py <urdos-mkimage> <urdos-host> <work dir>
Skipped (77) where the SGP.26 certificates or pySim are not on the machine.
"""
from __future__ import annotations

import pathlib
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
SKIP = 77
# GetProfilesInfo with every member of SGP.22 v2.7 clause 5.7.15 that a profile of the annex has: '5C' tagList.
TAGS = bytes.fromhex("5A4F9F70909192939495B6B7B899")


def request() -> bytes:
    return bytes.fromhex("BF2D") + bytes([len(TAGS) + 2]) + bytes([0x5C, len(TAGS)]) + TAGS


def store_data(ipad, data: bytes) -> tuple[bytes, int]:
    return ipad.card._raw(bytes([ipad.cla(0x80), 0xE2, 0x91, 0x00, len(data)]) + data + b"\x00")


def get_response(ipad, length: int, channel: int | None = None) -> tuple[bytes, int]:
    cla = ipad.cla(0x00) if channel is None else channel
    return ipad.card._raw(bytes([cla, 0xC0, 0x00, 0x00, length & 0xFF]))


def read_long(ipad) -> tuple[bytes, list[str]]:
    data, sw = store_data(ipad, request())
    whole, pieces = data, 0
    while sw >> 8 == 0x61:
        more, sw = get_response(ipad, sw & 0xFF)
        whole += more
        pieces += 1
    problems = [] if sw == 0x9000 else [f"the last GET RESPONSE answered {sw:04X}"]
    return whole, problems + ([] if pieces >= 9 else [f"{pieces} GET RESPONSE, not the 9 or more of an answer over 2,048 octets"])


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]).resolve()
    try:
        import pySim.esim.rsp  # noqa: F401
        import sgp33_lib

        flash, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable) as error:
        print(f"skipped: a long response: {error}")
        return SKIP
    import sgp33_download as dl

    icons = {1: dl.icon("profile_O1.png"), 2: dl.icon("profile_O2.png"), 3: dl.icon("profile_O3.png")}
    copy = work / "long.flash"
    shutil.copy(flash, copy)
    ipad = sgp33_lib.Ipad(host, copy)
    problems: list[str] = []
    try:
        problems += dl.common_initial_state(ipad)
        for n in (1, 2, 3):
            _, more = dl.install(ipad, identity, n, f"long/{n}")
            problems += more
        if not problems:
            problems += ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
            whole, more = read_long(ipad)
            problems += more
            if len(whole) <= 2048:
                problems.append(f"the answer is {len(whole)} octets, not over 2,048")
            kind, infos = dl.v27().decode("ProfileInfoListResponse", whole)
            got_icons = sorted(i.get("icon", b"") for i in infos) if kind == "profileInfoListOk" else []
            if kind != "profileInfoListOk" or len(infos) != 3 or got_icons != sorted(icons.values()):
                problems.append(f"the pieces together are {kind} with {len(infos) if kind == 'profileInfoListOk' else 0} ProfileInfo, "
                                "not the three profiles with the annex's icons")
            # The rest is lost after another command, and after a GET RESPONSE on another channel; what those answer is
            # checked (STATUS with no data: '90 00'; the basic channel has no response waiting: '6F 00'), and so is the
            # GET RESPONSE out of step that follows them: '6F 00' (TS 102 221 v18.4 clause 12.1.1.1, page 147).
            for name, between, between_sw in (
                    ("STATUS", lambda: ipad.card._raw(bytes([ipad.cla(0x80), 0xF2, 0x00, 0x0C, 0x00])), 0x9000),
                    ("GET RESPONSE on the basic channel", lambda: get_response(ipad, 0, channel=0x00), 0x6F00)):
                data, sw = store_data(ipad, request())
                if sw >> 8 != 0x61:
                    problems.append(f"{name}: the request answered {sw:04X}")
                    continue
                data, sw = get_response(ipad, sw & 0xFF)
                if sw >> 8 != 0x61:
                    problems.append(f"{name}: the first GET RESPONSE answered {sw:04X}, not '61 xx'")
                    continue
                data, sw = between()
                if data or sw != between_sw:
                    problems.append(f"{name}: answered {len(data)} octets with {sw:04X}, not none with {between_sw:04X}")
                data, sw = get_response(ipad, 0)
                if data or sw != 0x6F00:
                    problems.append(f"{name}: after it, GET RESPONSE answered {len(data)} octets with {sw:04X}, not none with '6F 00'"
                                    " (the rest dropped, the GET RESPONSE out of step)")
    except Exception as error:  # noqa: BLE001  (a test fault or a card answer nothing reads)
        problems.append(f"{type(error).__name__}: {error}")
    finally:
        ipad.close()
    for problem in problems:
        print(f"FAILED {problem}")
    print(f"a long response: {'held' if not problems else 'not held'} (three profiles with icons, pieces, the rest dropped)")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
