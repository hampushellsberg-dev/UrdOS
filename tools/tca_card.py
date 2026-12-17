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

"""UrdOS: the card a TCA v3.4 test case's steps are carried out on, one interface for every handler.

A handler sends commands and resets the card; nothing else. The operations of the test specification's own clauses
that need the ISD-R and a server, loading by RSP (clause 6.10), enabling (6.11), disabling (6.12), deleting (6.13) and
listing the profiles, are the RSP runner's: an offline card (urdos-host on standard input, with an image urdos-mkimage
--package made or the flash of a card an RSP load wrote) raises NotOffline for them, so that a step that needs one is
never passed over in a development run. The verdict of a case is the run on the flash of an RSP load.

send() does what the transport layer of a terminal does with procedure bytes (ETSI TS 102 221 v18.4 clause 7.3.1.1.5.0):
'61xx', a GET RESPONSE with P3 'xx'; '6Cxx' to a case 2 command, its header again with P3 'xx'; it returns the data and
the last status word. exchanges holds every command and answer so far, for a report.
"""
from __future__ import annotations

import subprocess


class NotOffline(Exception):
    """An operation of the RSP runner, asked of an offline card."""


class Card:
    def send(self, apdu: bytes) -> tuple[bytes, int]:
        raise NotImplementedError

    def reset(self) -> None:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError

    # The RSP runner's (clauses 6.10 to 6.13).
    def enable(self, aid: bytes | None = None) -> None:
        raise NotOffline("enabling a profile (clause 6.11) is the RSP runner's")

    def disable(self, aid: bytes | None = None) -> None:
        raise NotOffline("disabling a profile (clause 6.12) is the RSP runner's")

    def delete(self, aid: bytes | None = None) -> None:
        raise NotOffline("deleting a profile (clause 6.13) is the RSP runner's")

    def profiles(self) -> list[dict]:
        raise NotOffline("the list of profiles is the RSP runner's")


class OfflineCard(Card):
    """urdos-host --image <file> or --flash <file>, on its standard input."""

    def __init__(self, host: str, card_file: str) -> None:
        kind = "--image" if card_file.endswith(".img") else "--flash"
        self.process = subprocess.Popen([host, kind, card_file, "--stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, text=True)
        self.exchanges: list[tuple[bytes, bytes, int]] = []
        self.atr = b""
        self._line("on", answer=False)
        self._read_atr()

    def _line(self, line: str, answer: bool = True) -> str:
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        if not answer:
            return ""
        out = self.process.stdout.readline()
        if not out:
            raise RuntimeError(f"urdos-host ended at {line}")
        return out.strip().replace(" ", "")

    def _raw(self, apdu: bytes) -> tuple[bytes, int]:
        out = bytes.fromhex(self._line(apdu.hex()))
        if len(out) < 2:
            raise RuntimeError(f"no status word for {apdu.hex()}")
        data, sw = out[:-2], int.from_bytes(out[-2:], "big")
        self.exchanges.append((apdu, data, sw))
        return data, sw

    def send(self, apdu: bytes) -> tuple[bytes, int]:
        data, sw = self._raw(apdu)
        if sw >> 8 == 0x6C and len(apdu) == 5:
            data, sw = self._raw(apdu[:4] + bytes([sw & 0xFF]))
        collected = data
        while sw >> 8 == 0x61:
            more, sw = self._raw(bytes([apdu[0] & 0x03, 0xC0, 0x00, 0x00, sw & 0xFF]))
            collected += more
        return collected, sw

    def _read_atr(self) -> None:
        # urdos-host --stdin answers "atr" with the ATR of the last power-up.
        self.atr = bytes.fromhex(self._line("atr"))

    def reset(self) -> None:
        self._line("off", answer=False)
        self._line("on", answer=False)
        self._read_atr()

    def close(self) -> None:
        if self.process.stdin is not None:
            self.process.stdin.close()
        self.process.wait(timeout=60)


class FlashCard(OfflineCard):
    """The flash of a card an RSP load wrote, with the profile operations of SGP.22 v2.7's ES10c (clauses 5.7.15
    to 5.7.18), the standard procedures the test specification's clauses 6.11 to 6.13 name for an eUICC of SGP.22
    and SGP.32: STORE DATA to the ISD-R (Tables 47 and 48, page 198: CLA of the channel, INS 'E2', P1 '91' the
    last block of BER-TLV data with a response, P2 the block number, Le '00') on a logical channel, after a
    TERMINAL CAPABILITY that declares the local profile management of '83' b1 (SGP.22 v2.7 clause 3.4.2) beside
    the IPAd of '84' b1 (SGP.32 v1.3 clause 3.8.2), as the terminal of the card's own gate does. The requests are
    encoded and the answers decoded with pySim's module of SGP.22 (pySim.esim.rsp), never the card's code."""

    ISDR = bytes.fromhex("A0000005591010FFFFFFFF8900000100")
    TERMINAL_CAPABILITY = bytes.fromhex("80AA000008A906830107840101")

    def __init__(self, host: str, card_file: str) -> None:
        super().__init__(host, card_file)
        self.channel: int | None = None

    def reset(self) -> None:
        super().reset()
        self.channel = None

    def _es10(self, name: str, value) -> dict:
        from pySim.esim import rsp

        if self.channel is None:
            _, sw = self.send(self.TERMINAL_CAPABILITY)
            if sw != 0x9000:
                raise RuntimeError(f"TERMINAL CAPABILITY answered {sw:04X}")
            data, sw = self.send(bytes.fromhex("0070000001"))
            if sw != 0x9000 or len(data) != 1:
                raise RuntimeError(f"MANAGE CHANNEL answered {sw:04X}")
            self.channel = data[0]
            _, sw = self.send(bytes([self.channel, 0xA4, 0x04, 0x00, len(self.ISDR)]) + self.ISDR + b"\x00")
            if sw != 0x9000:
                raise RuntimeError(f"SELECT of the ISD-R answered {sw:04X}")
        request = rsp.asn1.encode(name, value)
        response_name = name.replace("Request", "Response")
        data, sw = self.send(bytes([0x80 | self.channel, 0xE2, 0x91, 0x00, len(request)]) + request + b"\x00")
        if sw != 0x9000:
            raise RuntimeError(f"{name} answered {sw:04X}")
        return rsp.asn1.decode(response_name, data)

    def enable(self, aid: bytes) -> None:
        result = self._es10("EnableProfileRequest", {"profileIdentifier": ("isdpAid", aid), "refreshFlag": False})["enableResult"]
        if result != "ok" and result != 0:
            raise RuntimeError(f"EnableProfile: {result}")

    def disable(self, aid: bytes) -> None:
        result = self._es10("DisableProfileRequest", {"profileIdentifier": ("isdpAid", aid), "refreshFlag": False})["disableResult"]
        if result != "ok" and result != 0:
            raise RuntimeError(f"DisableProfile: {result}")

    def delete(self, aid: bytes) -> None:
        result = self._es10("DeleteProfileRequest", ("isdpAid", aid))["deleteResult"]
        if result != "ok" and result != 0:
            raise RuntimeError(f"DeleteProfile: {result}")

    def profiles(self) -> list[dict]:
        kind, value = self._es10("ProfileInfoListRequest", {})
        if kind != "profileInfoListOk":
            raise RuntimeError(f"GetProfilesInfo: {kind} {value}")
        return list(value)

