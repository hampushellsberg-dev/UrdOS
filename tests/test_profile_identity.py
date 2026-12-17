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

"""UrdOS test: the concealed identity of a card built from a profile package.

Usage: test_profile_identity.py <urdos-host> <image, flash file or link:<device>> <provisioning script of the image>

Reads from the script what the USIM of the image holds (EF.UST, EF.IMSI, EF.AD,
EF.Routing_Indicator, EF.SUCI_Calc_Info_USIM), works out with code of its own what GET IDENTITY
has to answer (3GPP TS 31.102 v19.5 clause 7.5, TS 24.501 v19.7 Figure 9.11.3.4.3), and asks
the card. EF.UST is read from the card first: it has to be what tests/service_literals.py says
the card leaves of the profile's own, and that table is the one the card's answers follow. A
profile that configures the null scheme has one right answer; for a profile that conceals, the
identity is read back with nothing here, so such a profile is reported and the comparison is
left to tests/test_image.py, which has the home network's private keys.
"""
from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import service_literals  # noqa: E402

USIM_NAME = "A0000000871002"


def files_of(script: str) -> tuple[str, str, dict[str, bytes]]:
    """The path and the name of the USIM's ADF, and the content of each transparent EF of the script by path."""
    adf = None
    name = ""
    content: dict[str, bytes] = {}
    for line in script.splitlines():
        m = re.match(r"adf\s+(\w{4})\s+name=(\w+)", line)
        if m and m.group(2).startswith(USIM_NAME) and adf is None:
            adf = "3F00/" + m.group(1)
            name = m.group(2)
        m = re.match(r"ef\s+(\w{4})\s+in=(\S+)\s+type=tr\s+size=(\d+).*?(?:\sdata=(\w+))?\s*$", line)
        if m:
            data = bytes.fromhex(m.group(4) or "")
            content[m.group(2) + "/" + m.group(1)] = data + b"\xFF" * (int(m.group(3)) - len(data))
    if adf is None:
        raise SystemExit("the script has no USIM")
    return adf, name, content


def service(ust: bytes, number: int) -> bool:
    at = (number - 1) // 8
    return at < len(ust) and bool(ust[at] & (1 << ((number - 1) % 8)))


def expected_null_scheme(imsi_file: bytes, ad: bytes, routing: bytes) -> bytes:
    """The SUCI data object under the null scheme, from the three files."""
    length = imsi_file[0]
    nibbles = "".join(f"{b & 0x0F:X}{b >> 4:X}" for b in imsi_file[1:1 + length])
    digits = nibbles[1:].rstrip("F")
    mnc_len = ad[3] & 0x0F
    mcc, mnc, msin = digits[:3], digits[3:3 + mnc_len], digits[3 + mnc_len:]
    network = bytes([int(mcc[1] + mcc[0], 16), int((mnc[2] if mnc_len == 3 else "F") + mcc[2], 16), int(mnc[1] + mnc[0], 16)])
    padded = msin + ("F" if len(msin) % 2 else "")
    output = bytes(int(padded[i + 1] + padded[i], 16) for i in range(0, len(padded), 2))
    value = b"\x01" + network + routing[:2] + b"\x00\x00" + output
    return b"\xA1" + bytes([len(value)]) + value


def nai_identity(host: str, card: list[str], adf: str, name: str, content: dict[str, bytes], ust: bytes) -> int:
    """A SUPI in the form of a NAI (service 130): under the null scheme the SUCI is the NAI of TS 23.003 v19.7 clause 28.7.3
    (28.15.5 and 28.16.5: "rid0.schid0" for a Global Cable or Line Identifier) after byte 1 (TS 31.102 v19.5 clause 7.5.2.1)."""
    nai_file = content.get(adf + "/5FC0/4F09", b"")
    kinds = {0x80: (1, 0x11), 0x81: (2, 0x31), 0x82: (3, 0x21)}
    if len(nai_file) < 2 or nai_file[0] not in kinds:
        print("identity: service 130 without a SUPI in EF.SUPI_NAI; nothing to compare")
        return 0
    length, at = (nai_file[1], 2) if nai_file[1] < 0x80 else (nai_file[2], 3)
    username, _, realm = nai_file[at:at + length].partition(b"@")
    supi_type, first = kinds[nai_file[0]]
    routing = "0"
    if supi_type == 1:
        info = content.get(adf + "/5FD0/4F01", b"")
        schemes = info[2:2 + info[1]] if len(info) >= 2 and info[0] == 0xA0 else b""
        if not schemes or schemes[0] != 0:
            print("identity: the profile's NAI is concealed by a scheme; only the null scheme has one right answer here")
            return 0
        digits = content[adf + "/5FC0/4F0A"][:2].hex()
        routing = "".join(digits[i + 1] + digits[i] for i in (0, 2)).split("f")[0].split("F")[0] or "0"
    text = f"type{supi_type}.rid{routing}.schid0.userid".encode() + username + b"@" + realm
    value = bytes([first]) + text
    expected = b"\xA1" + (bytes([len(value)]) if len(value) < 0x80 else b"\x81" + bytes([len(value)])) + value
    lines = ["on", f"00A4040C{len(name) // 2:02X}{name}", f"80780001{len(expected) & 0xFF:02X}", "off"]
    done = subprocess.run([host, *card, "--stdin"], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=60)
    answers = [line.strip().replace(" ", "").upper() for line in done.stdout.splitlines() if line.strip()]
    wanted = ["9000", expected.hex().upper() + "9000"]
    if answers != wanted:
        print(f"FAILED identity:\n   got      {answers}\n   expected {wanted}")
        print(f"   urdos-host exit {done.returncode}, stderr: {done.stderr.strip()[-2000:] or '(none)'}")
        return 1
    print(f"identity: GET IDENTITY on the profile's USIM gives {text.decode('utf-8', 'replace')} (null scheme), as its files say")
    return 0


def main() -> int:
    host, image, script_path = sys.argv[1:4]
    adf, name, content = files_of(open(script_path, encoding="ascii").read())
    ust = content.get(adf + "/6F38", b"")
    if not (service(ust, 124) and service(ust, 125)):
        print("identity: the profile's USIM does not compute its identity (services 124 and 125); nothing to compare")
        return 0
    # link:<device>: the card on a board at the end of the link of docs/usb-link.md.
    card = ["--link", image[len("link:"):]] if image.startswith("link:") else ["--flash" if image.endswith(".flash") else "--image", image]
    if image.startswith("link:"):
        # As tests/board_link.py: every wait on the link four times as long (ports/host/link.c).
        # Under a load of 49 the identity through the link got no answer at factor 1.
        os.environ.setdefault("URDOS_LINK_WAIT_FACTOR", "4")
    if service(ust, 130):
        return nai_identity(host, card, adf, name, content, ust)
    info = content.get(adf + "/5FD0/4F01", b"")
    schemes = info[2:2 + info[1]] if len(info) >= 2 and info[0] == 0xA0 else b""
    supported = [(schemes[i], schemes[i + 1]) for i in range(0, len(schemes) - 1, 2) if schemes[i] in (0, 1, 2)]
    held = service_literals.UST.get(ust.hex().upper())
    if held is None:
        print(f"FAILED identity: tests/service_literals.py has nothing for the profile's EF.UST {ust.hex().upper()}")
        return 1
    lines = ["on", f"00A4040C{len(name) // 2:02X}{name}", "00A4000C026F38", f"00B00000{len(ust):02X}", "8078000100", "", "8078000200", "off"]
    if not supported or supported[0][0] != 0:
        print(f"identity: the profile selects protection scheme {supported[0][0] if supported else 'none'}; only the null scheme has one right answer here")
        return 0
    expected = expected_null_scheme(content[adf + "/6F07"], content[adf + "/6FAD"], content[adf + "/5FC0/4F0A"])
    lines[5] = f"80780001{len(expected):02X}"
    done = subprocess.run([host, *card, "--stdin"], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=60)
    answers = [line.strip().replace(" ", "").upper() for line in done.stdout.splitlines() if line.strip()]
    nswo = "6A81" if service(bytes.fromhex(held), 142) else "6985"
    wanted = ["9000", "9000", held + "9000", f"6C{len(expected):02X}", expected.hex().upper() + "9000", nswo]
    if answers != wanted:
        print(f"FAILED identity:\n   got      {answers}\n   expected {wanted}")
        print(f"   urdos-host exit {done.returncode}, stderr: {done.stderr.strip()[-2000:] or '(none)'}")
        return 1
    print(f"identity: EF.UST on the card is {held}; GET IDENTITY on the profile's USIM gives {expected.hex().upper()} (null scheme), as its files say")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
