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

"""UrdOS tests: the service tables of the GSMA test profile copies, as the card leaves them.

Written out by hand, not derived from tools/data/uicc_services.tsv: the profile's own EF.UST or
EF.IST (the provisioning script's content) to what the card holds after an installation, with
the services cleared whose functions this build lacks. The 22
copies of the profile in the library that the card installs have eight tables of their own for
the USIM and two for the ISIM.
"""
from __future__ import annotations

# Service 99 (URI support by UICC) waits for the toolkit, 64 and 65 (VGCS and VBS
# security) for that context of AUTHENTICATE: cleared. 28 (data download via
# SMS-PP) is kept, and so is 29 (data download via SMS-CB), which has a function of
# its own on the card (core/src/ota.c): byte 4 is the profile's '1D' (25, 27, 28,
# 29). 119 (V2X), 132 (URSP) and 134 (MuD and MiD configuration data) are BER-TLV
# files, which the card has: kept, as 129 and 133 and the services of byte 16 are.
UST = {
    "9EFFBF1DFF3E008341031001040000": "9EFFBF1DFF3E000340031001000000",
    "9EFFBF1DFF3E0083410310010400003E11": "9EFFBF1DFF3E0003400310010000003E11",
    "9EFFBF1DFF3E0083410310010400006E01": "9EFFBF1DFF3E0003400310010000006E01",
    "9EFFBF1DFF3E0083410310010400007E11": "9EFFBF1DFF3E0003400310010000007E11",
    "9EFFBF1DFF3E0083410310010400406E01": "9EFFBF1DFF3E0003400310010000406E01",
    "9EFFBF1DFF3E0083410310010400406E09": "9EFFBF1DFF3E0003400310010000406E09",
    "9EFFBF1DFF3E0083410310010400403E39": "9EFFBF1DFF3E0003400310010000403E39",
    "9EFFBF1DFF3E0083410310010400407E39": "9EFFBF1DFF3E0003400310010000407E39",
}
# Service 1 (P-CSCF address) is files only; service 21 (MuD and MiD configuration data) is a
# BER-TLV file, kept: the ISIM's tables stay.
IST = {
    "01000000000000": "01000000000000",
    "01001000000000": "01001000000000",
}
