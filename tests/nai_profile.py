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

"""The provisioning script of a profile with its SUPI made a NAI, for tests/test_profile_identity.py.

Usage: nai_profile.py <provisioning script> <out> <tag> <NAI>

Service 130 ("Support for SUPI of type NSI or GLI or GCI") is set in the USIM's EF.UST (TS 31.102
v19.5 clause 4.2.8: byte 17, b2), and EF.SUPI_NAI ('4F09', SFI '09', transparent, clause
4.4.11.10) in DF.5GS holds one TLV: <tag> '80' for a network specific identifier, '81' for a
Global Line Identifier, '82' for a Global Cable Identifier, and the NAI as its value. The profile of
TS.48 has neither, so without this the NAI form of the identity test runs on no image. With service
130 the USIM has no EF.IMSI (clause 4.2.2: "this file shall not be available") and the length of
the MNC in EF.AD is 0 (clause 4.2.18), which TS 31.122 v18.6 clause 7.1 procedure 4 checks
The script loses its EF.IMSI and the MNC length of its EF.AD.
"""
import sys

USIM = "3F00/7FD0"
DF_5GS = USIM + "/5FC0"


def main() -> int:
    source, out, tag, nai = sys.argv[1], sys.argv[2], int(sys.argv[3], 16), sys.argv[4].encode("utf-8")
    if tag not in (0x80, 0x81, 0x82) or len(nai) > 253:
        print("nai_profile.py: the tag is '80', '81' or '82' and the NAI at most 253 octets (RFC 7542 clause 2.3)", file=sys.stderr)
        return 2
    length = bytes([len(nai)]) if len(nai) < 0x80 else b"\x81" + bytes([len(nai)])
    value = (bytes([tag]) + length + nai).hex().upper()
    lines = open(source, encoding="ascii").read().splitlines()
    ust = [i for i, line in enumerate(lines) if line.split()[:2] == ["ef", "6F38"] and f" in={USIM} " in line]
    routing = [i for i, line in enumerate(lines) if line.split()[:2] == ["ef", "4F0A"] and f" in={DF_5GS} " in line]
    imsi = [i for i, line in enumerate(lines) if line.split()[:2] == ["ef", "6F07"] and f" in={USIM} " in line]
    admin = [i for i, line in enumerate(lines) if line.split()[:2] == ["ef", "6FAD"] and f" in={USIM} " in line]
    if len(ust) != 1 or len(routing) != 1 or any(line.split()[:2] == ["ef", "4F09"] and f" in={DF_5GS} " in line for line in lines):
        print("nai_profile.py: the script has not one EF.UST and one EF.Routing_Indicator in the USIM, or has an EF.SUPI_NAI", file=sys.stderr)
        return 1
    if len(imsi) != 1 or len(admin) != 1:
        print("nai_profile.py: the script has not one EF.IMSI and one EF.AD in the USIM", file=sys.stderr)
        return 1
    head, data = lines[admin[0]].split(" data=")
    ad = bytearray(bytes.fromhex(data))
    if len(ad) < 4:
        print("nai_profile.py: EF.AD is too short for the length of the MNC (byte 4)", file=sys.stderr)
        return 1
    # Clause 4.2.18, byte 4: b4 to b1 are the length of the MNC, 0 with service 130; b8 to b5 are RFU and kept.
    ad[3] &= 0xF0
    lines[admin[0]] = f"{head} data={ad.hex().upper()}"
    head, data = lines[ust[0]].split(" data=")
    table = bytearray(bytes.fromhex(data))
    if len(table) < 17:
        print("nai_profile.py: EF.UST is too short for service 130", file=sys.stderr)
        return 1
    table[16] |= 0x02
    lines[ust[0]] = f"{head} data={table.hex().upper()}"
    lines.insert(routing[0] + 1, f"ef   4F09 in={DF_5GS} type=tr size={len(value) // 2} sfi=9 arr=6F06:04 lcs=05 special=00 shareable=1 data={value}")
    # Clause 4.2.2: EF.IMSI "shall not be available" (before the routing line, so its index has not moved).
    if imsi[0] > routing[0]:
        raise SystemExit("nai_profile.py: EF.IMSI after EF.Routing_Indicator in the script")
    del lines[imsi[0]]
    with open(out, "w", encoding="ascii") as handle:
        handle.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
