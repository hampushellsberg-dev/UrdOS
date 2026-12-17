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

"""UrdOS test: the IPAe in an image, in the default build:
the default urdos-host, against one built with -Dipae=false.

On the same card image (tests/sgp33_lib.py's, the reference profile with the packed test identity), through urdos-host
--stdin: TERMINAL CAPABILITY declaring an IPAd (SGP.32 v1.3 clause 3.8.2 Table 6, tag '84' b1), SELECT ISD-R, whose
answer's 'E1' template is decoded by asn1tools on the SGP.32 v1.3 module (ISDRProprietaryApplicationTemplateIoT), and
IpaeActivationRequest ('BF42', clause 3.8.4) asking for activateIpae, its answer decoded the same way. The build with
the IPAe says ipaeSupported and answers ok, and the next status word announces the IPAe's first command ('91 XX'); the
build without it says no ipaeSupported and answers notSupported. With a terminal that sends no TERMINAL CAPABILITY (so
declares no IPAd), the default card owns the toolkit session: its answer to TERMINAL PROFILE is already '91 XX', and
the command FETCH brings is the IPAe's SET UP EVENT LIST (TS 102 223 v18.3 clause 6.4.16), with no STATUS before it;
the build without the IPAe answers that TERMINAL PROFILE '90 00'.

The BIP agent is in every default build, and in the build without the IPAe too, so TERMINAL PROFILE is
answered '91 XX' in every session here: the runtime's one SET UP EVENT LIST, the union of what the active
applications ask (core/src/toolkit.c events_asked): Data available '09', Channel status '0A' and Local
connection '0D' for the BIP agent and SCP81, and Location status '03' and Network Rejection '12' as well
when the IPAe is active. A terminal that declares an IPAd has the IPAe inactive until IpaeActivationRequest;
the activation changes the set, and a second list, the whole union, follows it (clause 6.4.16).

Usage: test_ipae_image.py <urdos-mkimage> <the default urdos-host> <urdos-host built with -Dipae=false> <work dir>
        (exit 77: skipped, the SGP.26 certificates or the library are not on this machine; URDOS_SGP26_CERTS,
        URDOS_SPEC_LIBRARY and URDOS_PYSIM name them, as tools/vectors/check.py sets them)
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))

import sgp33_lib  # noqa: E402
import tca_card  # noqa: E402

ISD_R = bytes.fromhex("A0000005591010FFFFFFFF8900000100")
CAPABILITY_IPAD = bytes.fromhex("80AA000005A903840101")
# TEST_MAXIMAL_PROFILE of tests/support.h.
PROFILE = bytes.fromhex("8010000027FFFFFFFFFFFF1FFFFF03FEFFFF9FFFEFFFFF00000FFFFF0FFF03003F7FFFFFBFFF7F3FFF0F0001")
LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
PYSIM_RSP = pathlib.Path(os.environ.get("URDOS_PYSIM") or "/nonexistent/URDOS_PYSIM")


def spec():
    vec = importlib.util.spec_from_file_location("urdos_eim_codec_vectors", ROOT / "tools/vectors/eim_codec.py")
    codec = importlib.util.module_from_spec(vec)
    vec.loader.exec_module(codec)
    module = LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"
    rsp = PYSIM_RSP
    if not module.exists() or not rsp.exists():
        raise sgp33_lib.Unavailable("the SGP.32 v1.3 module or pySim's rsp folder")
    compiled, _parsed = codec.load(rsp, module)
    return compiled


def e1_of(select_answer: bytes) -> bytes:
    """The 'E1' template among the SELECT answer's FCI (urdos's ISD-R puts it in the proprietary data 'A5')."""
    at = select_answer.find(b"\xE1")
    while at >= 0:
        length = select_answer[at + 1]
        if at + 2 + length <= len(select_answer):
            return select_answer[at:at + 2 + length]
        at = select_answer.find(b"\xE1", at + 1)
    return b""


BIP_EVENTS = [0x09, 0x0A, 0x0D]
ALL_EVENTS = [0x03, 0x09, 0x0A, 0x0D, 0x12]


def event_list(card, sw: int, problems: list[str], want: list[int], what: str) -> int:
    """The SET UP EVENT LIST the status announces: fetched, its Event list held to `want`, answered performed (TS 102 223
    v18.3 clauses 6.6.16 and 8.25); the status of the TERMINAL RESPONSE."""
    if sw >> 8 != 0x91:
        problems.append(f"{what}: {sw:04X}, no SET UP EVENT LIST announced")
        return sw
    command, sw_fetch = card._raw(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]))
    at = 3 if len(command) > 1 and command[1] == 0x81 else 2
    if sw_fetch != 0x9000 or len(command) < at + 5 or command[0] != 0xD0 or command[at + 3] != 0x05:
        problems.append(f"{what}: the command is {command.hex()} {sw_fetch:04X}, no SET UP EVENT LIST")
        return sw_fetch
    # Command details (5), Device identities (4), then the Event list ('99' or '19').
    rest = command[at + 9:]
    events = list(rest[2:2 + rest[1]]) if len(rest) >= 2 and rest[0] & 0x7F == 0x19 else None
    if events != want:
        problems.append(f"{what}: the Event list is {events}, not {want}")
    number = command[at + 2]
    response = bytes([0x81, 0x03, number, 0x05, 0x00, 0x82, 0x02, 0x82, 0x81, 0x83, 0x01, 0x00])
    _data, sw_tr = card._raw(bytes([0x80, 0x14, 0x00, 0x00, len(response)]) + response)
    return sw_tr


def session(host: str, flash: pathlib.Path, asn1, problems: list[str], with_ipae: bool) -> None:
    card = tca_card.OfflineCard(host, str(flash))
    try:
        _data, sw = card.send(CAPABILITY_IPAD)
        _data, sw2 = card._raw(PROFILE)
        # The BIP agent's events, the IPAe inactive (an IPAd declared): one list, '90 00' after it.
        sw2 = event_list(card, sw2, problems, BIP_EVENTS, f"TERMINAL PROFILE with an IPAd, the {'default' if with_ipae else 'no-IPAe'} build")
        answer, sw3 = card.send(bytes([0x00, 0xA4, 0x04, 0x00, len(ISD_R)]) + ISD_R + b"\x00")
        if (sw, sw2, sw3) != (0x9000, 0x9000, 0x9000):
            problems.append(f"bring-up answered {sw:04X} {sw2:04X} {sw3:04X}")
            return
        template = e1_of(answer)
        decoded = asn1.decode("ISDRProprietaryApplicationTemplateIoT", template) if template else None
        bits = decoded["euiccConfiguration"] if decoded else (b"", 0)
        supported = bits[1] > 0 and (bits[0][0] & 0x80) != 0
        if supported != with_ipae:
            problems.append(f"ipaeSupported {supported} in the 'E1' {template.hex()} of the {'default' if with_ipae else 'no-IPAe'} build")
        request = asn1.encode("IpaeActivationRequest", {"ipaeOption": (b"\x80", 1)})
        raw, sw = card._raw(bytes([0x80, 0xE2, 0x91, 0x00, len(request)]) + request)
        if sw >> 8 == 0x61:
            raw, sw_get = card._raw(bytes([0x00, 0xC0, 0x00, 0x00, sw & 0xFF]))
        else:
            sw_get = sw
        result = asn1.decode("IpaeActivationResponse", raw)["ipaeActivationResult"] if raw else None
        if result != (0 if with_ipae else 1):
            problems.append(f"IpaeActivationResponse {raw.hex()} ({result}) in the {'default' if with_ipae else 'no-IPAe'} build")
        if with_ipae and sw_get >> 8 != 0x91:
            problems.append(f"no proactive command announced after the activation: {sw_get:04X}")
        elif with_ipae:
            # The IPAe active: the set changed, and the new list is the whole union.
            event_list(card, sw_get, problems, ALL_EVENTS, "after the activation")
        if not with_ipae and sw_get != 0x9000:
            problems.append(f"the default build announces {sw_get:04X} after the refused activation")
    finally:
        card.close()


def owned(host: str, flash: pathlib.Path, problems: list[str], with_ipae: bool) -> None:
    """No TERMINAL CAPABILITY, then TERMINAL PROFILE: the card's own first command follows at once."""
    card = tca_card.OfflineCard(host, str(flash))
    try:
        _data, sw = card._raw(PROFILE)
        if not with_ipae:
            # The BIP agent's list in the build without the IPAe too, and nothing after it.
            sw = event_list(card, sw, problems, BIP_EVENTS, "TERMINAL PROFILE, the build without the IPAe")
            if sw != 0x9000:
                problems.append(f"the build without the IPAe answers the TERMINAL RESPONSE {sw:04X}")
            return
        if sw >> 8 != 0x91:
            problems.append(f"the default build answers TERMINAL PROFILE {sw:04X}, no proactive command of its own")
            return
        command, sw_fetch = card._raw(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]))
        # 'D0' L, then Command details '81 03' number, type, qualifier (TS 102 223 v18.3 clauses 6.6 and 8.6).
        at = 3 if len(command) > 1 and command[1] == 0x81 else 2
        if sw_fetch != 0x9000 or len(command) < at + 5 or command[0] != 0xD0 or command[at] & 0x7F != 0x01 or command[at + 3] != 0x05:
            problems.append(f"the first proactive command after TERMINAL PROFILE is {command.hex()} {sw_fetch:04X}, no SET UP EVENT LIST")
            return
        rest = command[at + 9:]
        events = list(rest[2:2 + rest[1]]) if len(rest) >= 2 and rest[0] & 0x7F == 0x19 else None
        if events != ALL_EVENTS:
            problems.append(f"the IPAe active from TERMINAL PROFILE: the one Event list is {events}, not the union {ALL_EVENTS}")
    finally:
        card.close()


def main(argv: list[str]) -> int:
    if len(argv) != 5:
        print(__doc__)
        return 2
    # The default build has the IPAe; the other is built without it.
    mkimage, ipae_host, default_host, work = argv[1], argv[2], argv[3], pathlib.Path(argv[4])
    try:
        flash, _identity = sgp33_lib.card_image(mkimage, work)
        asn1 = spec()
    except sgp33_lib.Unavailable as missing:
        print(f"skipped: {missing}")
        return 77
    problems: list[str] = []
    session(ipae_host, flash, asn1, problems, True)
    flash, _identity = sgp33_lib.card_image(mkimage, work)
    session(default_host, flash, asn1, problems, False)
    flash, _identity = sgp33_lib.card_image(mkimage, work)
    owned(ipae_host, flash, problems, True)
    flash, _identity = sgp33_lib.card_image(mkimage, work)
    owned(default_host, flash, problems, False)
    for problem in problems:
        print("PROBLEM", problem)
    print(f"the IPAe in an image: 2 builds, 4 sessions, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
