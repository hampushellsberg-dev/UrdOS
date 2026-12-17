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

"""UrdOS: the methods and procedures of the SGP.33-1 v1.2 test cases, for tests/test_sgp33_cases.py.

SGP.33-1 v1.2 clause 4.2 (page 25): where a sequence is SGP.23's, the S_LPAd plays the S_IPAd and TERMINAL_CAPABILITY_LPAd
is replaced by TERMINAL_CAPABILITY_IPAd, also inside PROC_EUICC_INITIALIZATION_SEQUENCE. SGP.33-1 cites SGP.23 v1.14 [8],
which these are read from (its Annexes A, C and D).

The card is the workstation card (urdos-host --flash --stdin) on a flash image of the reference profile with the test
identity packed with the SGP.26 EUM and CI certificates, as tests/test_euicc_image.py makes it. The test eUICC's EID
of SGP.23 v1.14 Annex A (#EID1) is an IUT setting: a sequence that names it is held to the card's own EID.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import tca_card  # noqa: E402

SGP26 = pathlib.Path(os.environ.get("URDOS_SGP26_CERTS") or "/nonexistent/URDOS_SGP26_CERTS")
VARIANT = SGP26 / "Valid Test Cases" / "Variant O"
# The Root SM-DS address the eUICC is made with in the test specification's initial state (SGP.33-1 v1.2 Annex G.1.1;
# #TEST_ROOT_DS_ADDRESS of SGP.23 v1.14 Annex A, page 672): an IUT setting.
TEST_ROOT_DS_ADDRESS = "testrootsmds.example.com"


def pprs_allowed_rat() -> bytes:
    """The RAT of SGP.33-1 v1.2 Annex G.1.4 (page 192), "Only one PPAR authorizing PPR1 and PPR2 for all MNOs with End User
    consent required i.e. #PPRS_ALLOWED": SGP.23 v1.14 Annex D.3.2 (page 811) has it as { pprIds { ppr1, ppr2 },
    allowedOperators { { mccMnc 'EEEEEE'H, gid1 ''H, gid2 ''H } }, pprFlags { consentRequired } }. Encoded by pySim's
    module, the content of rat [0] of a GetRatResponse: the table as the card stores it."""
    from osmocom.tlv import bertlv_parse_len, bertlv_parse_tag
    from pySim.esim import rsp

    whole = rsp.asn1.encode("GetRatResponse", {"rat": [{"pprIds": (b"\x60", 3),
                                                        "allowedOperators": [{"mccMnc": b"\xee\xee\xee", "gid1": b"", "gid2": b""}],
                                                        "pprFlags": (b"\x80", 1)}]})
    _, rest = bertlv_parse_tag(whole)
    _, inner = bertlv_parse_len(rest)
    _, rest = bertlv_parse_tag(inner)
    length, table = bertlv_parse_len(rest)
    if whole[:2] != b"\xbf\x43" or inner[:1] != b"\xa0" or len(table) != length:
        raise RuntimeError(f"GetRatResponse {whole.hex().upper()} is not the shape the test expects")
    return table
# SGP.23 v1.14 Annex A (page 664): ISD_R_AID.
ISD_R_AID = bytes.fromhex("A0000005591010FFFFFFFF8900000100")
# SGP.33-1 v1.2 Annex D.2 (page 184): SELECT_MF, TERMINAL_CAPABILITY_IPAd, TERMINAL_PROFILE, MANAGE_CHANNEL_OPEN, each
# as the annex writes it.
SELECT_MF = bytes.fromhex("00A40004023F0000")
TERMINAL_CAPABILITY_IPAD = bytes.fromhex("80AA000007A90581008401 01".replace(" ", ""))
TERMINAL_PROFILE = bytes.fromhex("8010000020" + "FFFFFFFF7F9D00DFBF00001FE2000000C7EB0000000168005000000000000200")
MANAGE_CHANNEL_OPEN = bytes.fromhex("0070000001")


def first_inner(tlv: bytes) -> bytes:
    """The first TLV inside a constructed BER-TLV, whole (tag, length and value), for the octets a signature covers."""
    from osmocom.tlv import bertlv_parse_tag, bertlv_parse_len

    _, rest = bertlv_parse_tag(tlv)
    _, value = bertlv_parse_len(rest)
    _, after_tag = bertlv_parse_tag(value)
    length, after_len = bertlv_parse_len(after_tag)
    head = len(value) - len(after_len)
    return value[:head + length]


class Unavailable(Exception):
    """What a case needs is not on this machine (the SGP.26 certificates): the run says so and counts as skipped."""


def card_image(mkimage: str, work: pathlib.Path, rat: bytes | None | bool = None, sas: str | None = None) -> tuple[pathlib.Path, pathlib.Path]:
    """A flash image of the reference profile with the packed test identity; the flash file and the identity folder. The
    card's RAT is SGP.33-1 v1.2 Annex G.1.4's (#PPRS_ALLOWED) unless `rat` gives another table's octets (b"": a card made
    with an empty one, whose table has no rule; False: an identity without the file, for the image tool's default); a RAT
    the card does not read is refused by the image tool (RuntimeError). `sas`: the EUM's SAS accreditation number."""
    if not VARIANT.exists():
        raise Unavailable(f"the SGP.26 certificates are not at {SGP26}")
    work.mkdir(parents=True, exist_ok=True)
    identity = work / "identity"
    packed = subprocess.run([sys.executable, str(ROOT / "tools/identity_pack.py"), "--euicc", str(__import__("test_identity").folder()),
                             "--eum-nist", str(VARIANT / "EUM/CERT_EUM_SIG_NIST.der"), "--eum-brp", str(VARIANT / "EUM/CERT_EUM_SIG_BRP.der"),
                             "--ci", str(VARIANT / "CI/CERT_CI_SIG_NIST.der"), "--ci", str(VARIANT / "CI/CERT_CI_SIG_BRP.der"),
                             "--out", str(identity), "--root-ds", TEST_ROOT_DS_ADDRESS]
                            + ([] if rat is False else ["--rat", (pprs_allowed_rat() if rat is None else rat).hex()])
                            + ([] if sas is None else ["--sas", sas]),
                            capture_output=True, text=True)
    if packed.returncode != 0:
        raise RuntimeError(f"the identity is not packed: {packed.stdout}{packed.stderr}")
    flash = work / "card.flash"
    flash.unlink(missing_ok=True)
    made = subprocess.run([mkimage, "--flash", "256:4096:64", str(ROOT / "tests/data/reference.prov"), str(flash), str(identity)],
                          capture_output=True, text=True, timeout=60)
    if made.returncode != 0:
        raise RuntimeError(f"no image: {made.stderr}")
    return flash, identity


class Ipad:
    """S_IPAd against the card: the procedures and methods of SGP.33-1 v1.2 and SGP.23 v1.14 Annex C."""

    def __init__(self, host: str, flash: pathlib.Path) -> None:
        self.card = tca_card.OfflineCard(host, str(flash))
        self.channel = 0

    def close(self) -> None:
        self.card.close()

    def initialization_sequence(self) -> list[str]:
        """PROC_EUICC_INITIALIZATION_SEQUENCE (SGP.33-1 v1.2 Annex C.2, page 173): RESET and an ATR; SELECT_MF, an FCP template
        and '9000'; TERMINAL_CAPABILITY_IPAd, '9000'; TERMINAL_PROFILE, the toolkit initialisation, then '9000'."""
        import tca_initialise

        problems = []
        self.card.reset()
        self.channel = 0
        if not self.card.atr:
            problems.append("IC1 step 1: no ATR")
        data, sw = self.card.send(SELECT_MF)
        if sw != 0x9000 or not data or data[0] != 0x62:
            problems.append(f"IC1 step 2: SELECT_MF answered {sw:04X} {data.hex().upper()}")
        _, sw = self.card.send(TERMINAL_CAPABILITY_IPAD)
        if sw != 0x9000:
            problems.append(f"IC1 step 3: TERMINAL_CAPABILITY_IPAd answered {sw:04X}")
        _, sw = self.card.send(TERMINAL_PROFILE)
        for _ in range(16):
            if sw >> 8 != 0x91:
                break
            command, fsw = self.card.send(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]))
            if fsw != 0x9000:
                problems.append(f"IC1 step 4: FETCH answered {fsw:04X}")
                break
            response = tca_initialise.terminal_response(command)
            _, sw = self.card.send(bytes([0x80, 0x14, 0x00, 0x00, len(response)]) + response)
        if sw != 0x9000:
            problems.append(f"IC1 step 4: the toolkit initialisation ended with {sw:04X}")
        return problems

    def open_channel_and_select_isdr(self) -> list[str]:
        """PROC_OPEN_LOGICAL_CHANNEL_AND_SELECT_ISDR: MANAGE_CHANNEL_OPEN, its channel number; MTD_SELECT(#ISD_R_AID), '9000'."""
        data, sw = self.card.send(MANAGE_CHANNEL_OPEN)
        if sw != 0x9000 or len(data) != 1:
            return [f"IC2 step 1: MANAGE_CHANNEL_OPEN answered {sw:04X} {data.hex().upper()}"]
        self.channel = data[0]
        _, sw = self.select(ISD_R_AID)
        return [] if sw == 0x9000 else [f"IC2 step 2: MTD_SELECT(#ISD_R_AID) answered {sw:04X}"]

    def cla(self, base: int) -> int:
        """The class byte on the channel: '0x' / '8x' for channels 0 to 3, '4x' / 'Cx' (with the channel less four) above."""
        if self.channel < 4:
            return base | self.channel
        return (base | 0x40) | (self.channel - 4)

    def select(self, aid: bytes) -> tuple[bytes, int]:
        """MTD_SELECT: CLA '0x' or '4x', INS 'A4', P1 '04', P2 '00', the AID, Le '00'."""
        return self.card.send(bytes([self.cla(0x00), 0xA4, 0x04, 0x00, len(aid)]) + aid + b"\x00")

    def store_data(self, data: bytes) -> tuple[bytes, int]:
        """MTD_STORE_DATA: CLA '8x' or 'Cx', INS 'E2', P1 '91', P2 '00', the data, Le '00' (Case 4)."""
        return self.card.send(bytes([self.cla(0x80), 0xE2, 0x91, 0x00, len(data)]) + data + b"\x00")

    def store_data_script(self, data: bytes) -> tuple[bytes, int]:
        """MTD_STORE_DATA_SCRIPT (SGP.23 v1.14 Annex C, page 703), Case 4: blocks of 255 octets, P1 '11' for an intermediate
        one and '91' for the last, P2 the block number from 0, Le '00'; an intermediate block answered otherwise than
        '9000' ends the script with its answer. The last block's answer is the function's."""
        blocks = [data[i:i + 255] for i in range(0, len(data), 255)] or [b""]
        for number, block in enumerate(blocks):
            p1 = 0x91 if number == len(blocks) - 1 else 0x11
            answer, sw = self.card.send(bytes([self.cla(0x80), 0xE2, p1, number, len(block)]) + block + b"\x00")
            if p1 == 0x11 and sw != 0x9000:
                return answer, sw
        return answer, sw
