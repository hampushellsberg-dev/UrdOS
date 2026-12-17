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

"""UrdOS: a provisioning script from an unprotected profile package.

Usage: upp2prov.py <package.der> <script out>

The card's own package interpreter comes later. Until then this tool does its work on the
workstation: it reads a profile package (TCA v3.4.1 clause 8) with pySim, which knows the
file system templates of the format, and writes the files, PINs and PUKs as the text
script ports/host/provision.c reads. Run it with a Python that has pySim's SAIP support.

It refuses what it cannot carry over exactly: a file whose type, size, access rule or life cycle does
not resolve, a BER-TLV structure EF with another coding than DER, a pattern or an offset, a linked
directory, shared PIN codes, an authentication algorithm the card does not have. The objects of a
BER-TLV EF go to the script as they come; ports/host/provision.c holds them to TS 102 221 clause
11.3.0 as the card's own installation does. The security domains with their keys and the RFM instances
(TCA v3.4.1 clauses 8.6 and 8.8) go to the script under the rules the card's interpreter applies,
written here a second time from the clauses: what the card refuses this tool refuses. A PE-Application
(clause 8.7) whose instance is an access rule application of GPD_SPE_013 v1.1.0.10 (SEAC) becomes an
`ara` line and the rules its processData stores `ararule` lines; any other application is named in the
report. Profile elements that are none of these are named in its report and left out of the script.
"""
from __future__ import annotations

import secrets
import sys
from dataclasses import dataclass, field
from pathlib import Path

from pySim import ts_102_222
from pySim.esim.saip import ProfileElementSequence

DATA = Path(__file__).resolve().parent / "data"
FEATURES = Path(__file__).resolve().parent.parent / "core" / "include" / "urdos" / "features.h"


# A domain's Data Store, written a second time from GPCS v2.4 clauses 11.1.12 and 11.11.2.3 (urdos/sd.h): DGI '0070'
# alone, BER-TLV objects of one or two octets of tag, not the domain's own objects nor those of features the card lacks.
STORE_REFUSED = {0xD3, 0x2F00, 0xFF21, 0xC2, 0xC1, 0xCF, 0xE0, 0xE1, 0xD5}
STORE_NOT_SUPPORTED = {0x4F, 0x85}


def check_tlvs(data: bytes) -> None:
    at = 0
    while at < len(data):
        start = at
        at += 1
        if data[start] & 0x1F == 0x1F:
            if at >= len(data) or data[at] & 0x80:
                raise Refused("securityDomain: a Data Store object with a tag of more than two octets")
            at += 1
        tag = int.from_bytes(data[start:at], "big")
        if at >= len(data):
            raise Refused("securityDomain: a Data Store object cut")
        length = data[at]
        at += 1
        if length & 0x80:
            count = length & 0x7F
            if count not in (1, 2) or at + count > len(data):
                raise Refused("securityDomain: a Data Store object whose length does not read")
            length = int.from_bytes(data[at:at + count], "big")
            at += count
        if at + length > len(data):
            raise Refused("securityDomain: a Data Store object runs past its data")
        if tag in STORE_REFUSED:
            raise Refused(f"securityDomain: object {tag:02X}, which the domain makes itself")
        if tag in STORE_NOT_SUPPORTED:
            raise Refused(f"securityDomain: object {tag:02X}, of a feature the card does not have")
        at += length


def check_dgis(data: bytes) -> None:
    at = 0
    if not data:
        raise Refused("securityDomain: an empty sdPersoData record")
    while at < len(data):
        if len(data) - at < 3:
            raise Refused("securityDomain: a DGI cut")
        dgi = int.from_bytes(data[at:at + 2], "big")
        length = data[at + 2]
        at += 3
        if length == 0xFF:
            if len(data) - at < 2:
                raise Refused("securityDomain: a DGI cut")
            length = int.from_bytes(data[at:at + 2], "big")
            at += 2
        if length > len(data) - at:
            raise Refused("securityDomain: a DGI runs past its data")
        if dgi != 0x0070:
            raise Refused(f"securityDomain: DGI {dgi:04X}; the card takes '0070' alone")
        check_tlvs(data[at:at + length])
        at += length


def process_command(command: bytes) -> tuple[str, bytes]:
    """A STORE DATA command of processData: its data field and whether it is DGIs or BER-TLV (GPCS v2.4 clause 11.11.2.1)."""
    if len(command) < 5 or not command[0] & 0x80 or command[1] != 0xE2:
        raise Refused(f"securityDomain: processData {command[:5].hex().upper()} is no STORE DATA, the one the domain processes")
    lc = command[4]
    if lc == 0 or len(command) not in (5 + lc, 6 + lc):
        raise Refused("securityDomain: processData whose Lc is not its data field")
    form = (command[2] >> 3) & 0x03
    if command[2] & 0x60 or form not in (1, 2):
        raise Refused(f"securityDomain: processData with P1 {command[2]:02X} (encrypted, or not DGI nor BER-TLV)")
    data = command[5:5 + lc]
    (check_dgis if form == 1 else check_tlvs)(data)
    return ("dgis" if form == 1 else "tlvs"), data


# PERSONALIZED of a domain (GPCS v2.4 Table 11-5).
PERSONALIZED = b"\x0f"


def toolkit_tars(field_) -> tuple[bytes, list[bytes]]:
    """The MSL and TARs of a UICC Toolkit Application specific parameters field, written a second time from TS 102 226 v19
    clause 8.2.1.3.2.2.1: priority, timers, text length, m menu entries of two octets, channels, MSL, TARs, services."""
    if field_ is None:
        return b"", []
    p = bytes(field_)
    if len(p) < 4 or 4 + 2 * p[3] + 2 > len(p):
        raise Refused("securityDomain: toolkit parameters that end before their MSL")
    at = 4 + 2 * p[3] + 1
    msl_len = p[at]
    at += 1
    if msl_len > len(p) - at - 1:
        raise Refused("securityDomain: toolkit parameters whose MSL runs past them")
    msl = p[at:at + msl_len]
    if msl and (msl[0] != 0x01 or len(msl) != 2):
        raise Refused(f"securityDomain: MSL {msl.hex().upper()}; the card takes Minimum SPI1 ('01' and one octet) alone")
    at += msl_len
    tar_len = p[at]
    at += 1
    if tar_len % 3 or tar_len > len(p) - at:
        raise Refused("securityDomain: toolkit parameters whose TARs do not read")
    if tar_len > 12:
        raise Refused("securityDomain: more than four TARs")
    return msl, [p[at + i:at + i + 3] for i in range(0, tar_len, 3)]


# The access rule applications of SEAC (GPD_SPE_013 v1.1.0.10). Clause 2.1 (page 18): the ARA-M's Executable
# Load File 'A00000015141434C', its Executable Module and Application 'A00000015141434C00'. SEAC gives an
# ARA-C no AID of its own; an instance of the ARA's load file with another instance AID is taken for one.
ARA_ELF_AID = bytes.fromhex("A00000015141434C")
ARA_M_AID = bytes.fromhex("A00000015141434C00")
# GPCS v2.4 Table 11-4 (page 158): an application's INSTALLED '03' and SELECTABLE '07', b8 LOCKED; urdos_ara_create takes those.
ARA_LIFE_CYCLES = (0x03, 0x07)
# SEAC Table 5-1 (page 50): STORE DATA's P1, b8 the last block, b5 b4 '10' BER-TLV, b1 a case 4 command; b7 b6 b3 b2 are 0.
ARA_P1_LAST, ARA_P1_STRUCTURE, ARA_P1_BER_TLV, ARA_P1_CASE_4, ARA_P1_OTHER = 0x80, 0x18, 0x10, 0x01, 0x66
ARA_STORE = 0xF0  # Table 5-2: Command-Store-REF-AR-DO, its value one REF-AR-DO ('E2')
ARA_BLOCK = 0xE7  # Table 6-13: Block-DO
ARA_RULE_MAX = 512  # urdos/ara.h URDOS_ARA_RULE_MAX


def ara_rule(command: bytes) -> bytes:
    """The REF-AR-DO a processData string of an ARA stores: one STORE DATA (SEAC clause 5.1, Table 5-1) carrying
    one whole Command-Store-REF-AR-DO (Table 5-2). The other command types of Table 5-1 have no line of the script,
    and a rule that runs over several commands or in Block-DOs is not carried over: both refused, never dropped."""
    where = f"application: processData {command[:5].hex().upper()}"
    if len(command) < 5 or command[0] & 0xFC != 0x80 or command[1] != 0xE2:
        raise Refused(f"{where}: no STORE DATA of CLA '80' (SEAC Table 5-1: \"Only CLA '80' is applicable\" with SCP80 and SCP81)")
    lc, p1 = command[4], command[2]
    if lc == 0 or len(command) not in (lc + 5, lc + 6):
        raise Refused(f"{where}: an Lc that is not its data field")
    if p1 & ARA_P1_STRUCTURE != ARA_P1_BER_TLV or p1 & ARA_P1_OTHER:
        raise Refused(f"{where}: P1 {p1:02X}, not BER-TLV (Table 5-1)")
    data = command[5:5 + lc]
    if data[0] == ARA_BLOCK:
        raise Refused(f"{where}: a rule in Block-DOs (Table 6-13), which this tool does not join")
    if data[0] != ARA_STORE:
        raise Refused(f"{where}: Command_Type '{data[0]:02X}'; of Table 5-1 only Command-Store-REF-AR-DO 'F0' has a line of the script")
    if p1 & ARA_P1_CASE_4:
        raise Refused(f"{where}: P1 {p1:02X} with b1 set, which Table 5-1 gives the commands that answer")
    if not p1 & ARA_P1_LAST:
        raise Refused(f"{where}: not the last block (P1 {p1:02X}): a rule over several commands is not carried over")
    at = 1
    n = data[at]
    at += 1
    if n == 0x81 and len(data) > at:
        n, at = data[at], at + 1
    elif n == 0x82 and len(data) > at + 1:
        n, at = int.from_bytes(data[at:at + 2], "big"), at + 2
    elif n >= 0x80:
        raise Refused(f"{where}: a length of Command-Store-REF-AR-DO that does not read")
    if n > ARA_RULE_MAX:
        raise Refused(f"{where}: a rule of {n} bytes, the card keeps {ARA_RULE_MAX} (Table 5-15 '6A 84')")
    rule = data[at:]
    if len(rule) != n:
        raise Refused(f"{where}: Command-Store-REF-AR-DO of {n} bytes with {len(rule)} in the command")
    if len(rule) < 2 or rule[0] != 0xE2:
        raise Refused(f"{where}: Command-Store-REF-AR-DO without a REF-AR-DO ('E2', Table 6-6)")
    return rule


def store_line(index: int, written: tuple[str, bytes]) -> str:
    return f"store sd={index} {written[0]}={written[1].hex().upper()}"


def feature(name: str) -> bool:
    """A switch of the card's build (urdos/features.h), read as the card's compiler reads it."""
    import re

    m = re.search(rf"^#define {name} ([01])\b", FEATURES.read_text(encoding="utf-8"), re.M)
    if m is None:
        raise SystemExit(f"upp2prov: {name} not found in {FEATURES}")
    return m.group(1) == "1"


# The files of the optional USIM and ISIM templates that need the operating system: skipped on a card without
# the service, as the card's interpreter does (TCA v3.4.1 clauses 9.5.2 and 9.6.2; core/src/pkg_files.c).
OS_FILES = {
    "opt-usim": {"ef-gbabp": "GBA", "ef-gbanl": "GBA", "ef-nafkca": "GBA", "ef-msk": "MBMS", "ef-muk": "MBMS"},
    "opt-isim": {"ef-gbabp": "GBA", "ef-gbanl": "GBA", "ef-nafkca": "GBA"},
}
MF = 0x3F00
# TCA v3.4.1 clause 8.3.2, securityAttributesReferenced: a record number alone means EF.ARR '2F06'
# for ADFs, the MF and the files directly under the MF, and '6F06' for any other file.
ARR_UNDER_MF = 0x2F06
ARR_ELSEWHERE = 0x6F06
NOT_FILES = ("header", "end")
# Profile elements that create no file. Any other element this tool does not carry over is taken
# for one that does, so that the PIN codes after it are not put into the wrong directory.
ELEMENTS_WITHOUT_FILES = ("akaParameter", "cdmaParameter", "securityDomain", "rfm", "application", "nonStandard",
                          "ssim-eaptls")
# Template elements that create a network access application: the authentication parameters that
# follow belong to it (TCA v3.4.1 clause 8.4.2: "used once after the creation of a NAA").
NAA_ELEMENTS = ("usim", "isim")
# The algorithmID values of AlgoParameter (TCA v3.4.1 clause 8.4.2).
MILENAGE = 1
TUAK = 2
USIM_TEST_ALGORITHM = 3
# The key types of GP Card Specification v2.4 Table 11-16 the card takes in a key set: AES, and DES ('80') as triple
# DES at an SCP80 key version or as key '02' of the DAP set '11' (core/src/pkg_sd.c key_ends, core/src/sd_key.c
# urdos_sd_des_key_allowed); a key record's are RECORD_KEY_TYPES below. Every other row of the table is refused as
# the card refuses it (TCA v3.4.1 clause 8.6.3: feature-not-supported, the installation aborted).
KEY_TYPES_TAKEN = {0x88: "AES", 0x80: "triple DES"}
KEY_LENGTHS = {0x88: (16, 24, 32), 0x80: (16, 24)}


def tdea_bundle_valid(key: bytes) -> bool:
    """NIST SP 800-67 Rev. 2 clause 3.1: the keys of a bundle differ (their parity bits not counted), all three of a
    bundle of 24 octets; one of 16 is K1, K2 and K1 again (core/src/crypto_des.c urdos_tdea_bundle_valid)."""
    parts = [bytes(b & 0xFE for b in key[at:at + 8]) for at in range(0, len(key), 8)]
    return len(parts) in (2, 3) and len(set(parts)) == len(parts)
AES_KID_MAC_LENGTHS = (4, 8)
# The key versions of a profile's KeyObject the card keeps, one list for both install paths, the card's
# (core/include/urdos/sd.h urdos_sd_keyset_version and urdos_sd_record_version; tests/test_upp_sd.py holds
# this list to that header for every version): first, last, protocol, kind, highest key identifier, source.
#   set:    an AES key of one component into the version's key set (core/src/pkg_sd.c key_ends), identifiers '01' to '03';
#   record: a key of one to five components of the Table 11-16 types the card uses, a key record (pkg_sd.c record_ends,
#           core/src/sd_key.c urdos_sd_record_profile), identifiers '01' to '7F'.
# Every other version ('00', '10', '12' to '17', '20' to '2F', '50' to '6F', '74', '80' up) is feature-not-supported.
KEY_VERSION_RANGES = (
    (0x01, 0x0F, "SCP80", "set", 0x03, "TS 102 225 v19 Annex A.1; CIC v2.1 Table 4-1"),
    (0x11, 0x11, "the DAP key set", "set", 0x03, "TS 102 226 v19 clause 8.2.1.3.2.2.3"),
    (0x18, 0x1F, "SCP11", "record", 0x7F, "CIC v2.1 Table 4-1; GP Amendment F v1.2 clause 5.1"),
    (0x30, 0x3F, "SCP03", "set", 0x03, "CIC v2.1 Table 4-1"),
    (0x40, 0x4F, "SCP81", "record", 0x7F, "CIC v2.1 Table 4-1; GP Amendment B v1.2 clause 3.3.2"),
    (0x70, 0x73, "Table 4-2", "record", 0x7F, "CIC v2.1 Table 4-2; UICC Configuration v2.0 page 29"),
    (0x75, 0x7F, "Table 4-2", "record", 0x7F, "CIC v2.1 Table 4-2 ('74' the CASD's, Amendment A v1.2, refused)"),
)
SCP80_VERSIONS = (0x01, 0x0F)
SCP81_VERSIONS = (0x40, 0x4F)
# The Table 11-16 types a key record takes (core/include/urdos/sd.h URDOS_GP_KEY_TYPE_TABLE's USED rows), and
# the shapes urdos_sd_key_check takes them in: the PSK TLS key at SCP81's versions alone (GP Amendment B v1.2
# clause 3.9), of at most URDOS_SCP81_PSK_MAX octets; an AES key; RSA public, private and CRT; ECC public or
# private with its reference; a triple DES key of 16 octets as the DAP Verification key '01' of version '73'
# alone (core/src/sd_key.c urdos_sd_des_key_allowed, core/src/dap.h URDOS_KVN_DAP and URDOS_KID_MECHANISM).
RECORD_KEY_TYPES = {0x80: "triple DES", 0x85: "PSK TLS", 0x88: "AES", 0xA0: "RSA e", 0xA1: "RSA N", 0xA2: "RSA private N", 0xA3: "RSA d",
                    0xA4: "RSA P", 0xA5: "RSA Q", 0xA6: "RSA PQ", 0xA7: "RSA DP1", 0xA8: "RSA DQ1", 0xB0: "ECC public",
                    0xB1: "ECC private", 0xF0: "ECC key parameters reference"}
RECORD_DAP_VERSION, RECORD_DAP_KEY = 0x73, 0x01
RECORD_SHAPES = ({0x80}, {0x85}, {0x88}, {0xA1, 0xA0}, {0xA1, 0xA3}, {0xA2, 0xA3}, {0xA4, 0xA5, 0xA6, 0xA7, 0xA8}, {0xB0, 0xF0}, {0xB1, 0xF0})
RECORD_COMPONENTS_MAX = 5
RECORD_COMPONENT_MAX = 256
RECORD_VALUES_MAX = 660
PSK_MAX = 64
# Table 11-19 (GPCS v2.4): '00', '01', '02' and 'FF'; the RFU and proprietary values are refused (bad-values).
KEY_ACCESS_TAKEN = (0x00, 0x01, 0x02, 0xFF)


def key_version_range(version: int):
    """The row of KEY_VERSION_RANGES a key version is in, or None."""
    return next((row for row in KEY_VERSION_RANGES if row[0] <= version <= row[1]), None)
SD_MAX = 16
RFM_MAX = 16
RFM_TARS = 4
# The issuer domain's TARs, TS 101 220 v19 Table D.1: '00 00 00' (compact) and 'B2 01 00' (expanded). A TAR "already
# assigned on the card" (TS 102 226 v19 clause 8.2.1.3.2.7) is one of these, a domain's TAR Value or an RFM instance's.
ISSUER_TARS = (bytes.fromhex("000000"), bytes.fromhex("B20100"))

# The privileges of a security domain, the workstation route's copy of core/include/urdos/privilege.h and its rules
#: GPCS v2.4 Tables 11-7 to 11-9 by name, the three octets read as one number.
PRIV = {name: 1 << (23 - n) for n, name in enumerate((
    "security domain", "dap verification", "delegated management", "card lock", "card terminate", "card reset", "cvm management",
    "mandated dap verification", "trusted path", "authorized management", "token verification", "global delete", "global lock",
    "global registry", "final application", "global service", "receipt generation", "ciphered load file data block",
    "contactless activation", "contactless self-activation", "privacy trusted", "self-removal"))}
PRIV_RFU = 0x000003
# Table 6-1, Table 11-7, UICC Configuration v2.0 clause 3.1.1 and CIC v2.1 clause 5.8.4.4: what each needs besides itself.
PRIV_NEEDS = {
    "dap verification": ("security domain",), "delegated management": ("security domain",), "authorized management": ("security domain",),
    "self-removal": ("security domain",), "mandated dap verification": ("security domain", "dap verification"),
    "token verification": ("security domain", "authorized management"), "receipt generation": ("security domain", "authorized management"),
    "global delete": ("security domain",), "global lock": ("security domain",), "ciphered load file data block": ("security domain",),
}
PRIV_FORBIDDEN = ("card lock", "card terminate", "final application")  # SGP.02 v4.2 Annex C: "SHALL NOT be assigned"
PRIV_NOT_SUPPORTED = ("delegated management", "contactless activation", "contactless self-activation", "privacy trusted", "self-removal")
# SGP.02 v4.3 Table 233, the MNO-SD's column: ticks required (with the "**" ones of a card that
# claims the UICC Configuration), black cells refused; "***" Token Verification and Receipt Generation when a domain of
# the profile keeps Delegated Management.
PRIV_MNO_SD_REQUIRED = ("authorized management", "cvm management", "global delete", "global lock", "global registry")
PRIV_MNO_SD_BLACK = ("delegated management", "contactless activation", "contactless self-activation")
PRIV_UNIQUE = ("card reset", "cvm management", "mandated dap verification", "contactless activation")  # "unique within a Profile"
# GPCS v2.4 Table 6-2: the defaults of bytes 2 and 3 for one octet; the MNO-SD's without Final Application.
PRIV_DEFAULT_ISD = ("trusted path", "authorized management", "token verification", "global delete", "global lock", "global registry",
                    "receipt generation")
PRIV_DEFAULT_SSD = ("trusted path",)
# SGP.02 v4.2 Annex H: the eUICC's own AIDs, the ISD-R's, the ECASD's and the ISD-Ps' (urdos_domain_aid_reserved).
EUICC_PIX_HEAD = bytes.fromhex("A0000005591010FFFFFFFF89")


def aid_reserved(aid: bytes) -> bool:
    # The resident ARA's load file and module, the OS ARA-M's AID (core/src/domain.c).
    if aid in (ARA_ELF_AID, ARA_M_AID):
        return True
    if len(aid) != 16 or aid[:12] != EUICC_PIX_HEAD or aid[15] != 0:
        return False
    code = int.from_bytes(aid[12:15], "big")
    return code in (1, 2) or 0x0D <= code <= 0xFFFF


def mask(*names: str) -> int:
    value = 0
    for name in names:
        value |= PRIV[name]
    return value


def privileges_taken(value: bytes, mno_sd: bool, mandated: bool, before: list[int], skipped: list[str] | None = None) -> int:
    """The privileges as the card stores them, or Refused as the card refuses them (core/src/pkg_sd.c); a privilege the
    card does not support, in an element that is not mandated, is left out and named in `skipped` (the card's warning)."""
    if len(value) == 1:
        value = value + (mask(*(PRIV_DEFAULT_ISD if mno_sd else PRIV_DEFAULT_SSD))).to_bytes(2, "big")
    v = int.from_bytes(value, "big")
    if v & PRIV_RFU:
        raise Refused("securityDomain: an RFU bit of its privileges")
    if v & mask("security domain", "trusted path") != mask("security domain", "trusted path"):
        raise Refused("securityDomain: privileges without Security Domain or Trusted Path (UICC Configuration v2.0 Table 3-2)")
    if mno_sd and v & mask(*PRIV_MNO_SD_REQUIRED) != mask(*PRIV_MNO_SD_REQUIRED):
        raise Refused("securityDomain: an MNO-SD without a privilege SGP.02 v4.3 Table 233 ticks")
    for name, needs in PRIV_NEEDS.items():
        if v & PRIV[name] and v & mask(*needs) != mask(*needs):
            raise Refused(f"securityDomain: {name} without {', '.join(needs)}")
    if v & PRIV["delegated management"] and v & mask("authorized management", "token verification", "receipt generation"):
        raise Refused("securityDomain: Delegated Management beside a privilege GPCS v2.4 clause 6.6.2 excludes")
    if v & mask(*PRIV_FORBIDDEN) or (mno_sd and v & mask(*PRIV_MNO_SD_BLACK)):
        raise Refused("securityDomain: a privilege SGP.02 v4.2 Annex C does not assign on an eUICC")
    lacking = v & mask(*PRIV_NOT_SUPPORTED)
    if lacking:
        if mandated:
            raise Refused("securityDomain: a privilege the card does not support, in a mandated element (feature-not-supported)")
        v &= ~lacking
        if skipped is not None:
            skipped.append(f"securityDomain privileges {lacking:06X} (feature-not-supported on this card)")
    if any(v & other & mask(*PRIV_UNIQUE) for other in before):
        raise Refused("securityDomain: a privilege unique within a profile held twice (SGP.02 v4.2 Annex C)")
    tv_rg = mask("token verification", "receipt generation")
    if before and v & PRIV["delegated management"] and before[0] & tv_rg != tv_rg:
        raise Refused("securityDomain: Delegated Management in a profile whose MNO-SD lacks Token Verification and Receipt Generation (SGP.02 v4.3 Table 233)")
    return v


def table(name: str) -> list[list[str]]:
    rows = [line.split("\t") for line in (DATA / name).read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]
    if not rows:
        raise SystemExit(f"upp2prov: {name} has no rows")
    return rows


def row_of(rows: list[list[str]], value: int) -> list[str]:
    return next(row for row in rows if int(row[0], 16) <= value <= int(row[1], 16))


KEY_TYPE_ROWS = table("gp_key_types.tsv")
ACCESS_DOMAIN_ROWS = table("rfm_access_domains.tsv")


class Refused(Exception):
    """The package holds something this tool does not carry over exactly."""


@dataclass
class Entry:
    path: tuple[int, ...]            # from the MF; an ADF by its temporary identifier
    kind: str                        # mf, df, adf, tr, lf, cy, bt, dflink (a DF link, TCA v3.4.1 clause 8.3.5)
    lcs: int = 0x05
    arr_fid: int = 0
    arr_record: int = 0
    shareable: bool = True
    pins: bytes = b""
    name: bytes = b""
    sfi: str = "none"                # fid, none, or a number
    special: int = 0
    size: int = 0                    # bt: the reserved file size
    max_size: int = 0                # bt: the maximum file size, 0 for none
    record_length: int = 0
    records: int = 0
    body: bytearray = field(default_factory=bytearray)
    link: tuple[int, ...] | None = None
    source: str = ""

    @property
    def fid(self) -> int:
        return self.path[-1]

    @property
    def parent(self) -> tuple[int, ...]:
        return self.path[:-1]


def path_text(path: tuple[int, ...]) -> str:
    return "/".join(f"{fid:04X}" for fid in path)


def arr_of(value: bytes | None, parent_is_mf: bool, is_adf_or_mf: bool, where: str) -> tuple[int, int]:
    if not value:
        raise Refused(f"{where}: no access rule reference")
    if len(value) == 1:
        return (ARR_UNDER_MF if (parent_is_mf or is_adf_or_mf) else ARR_ELSEWHERE), value[0]
    if len(value) == 3:
        return int.from_bytes(value[:2], "big"), value[2]
    raise Refused(f"{where}: an access rule reference of {len(value)} bytes (references by security environment are not supported)")


def sfi_of(fcp: dict, template_sfi: int | None, from_template: bool, where: str) -> str:
    """TCA v3.4.1 clause 8.3.2, shortEFID."""
    raw = fcp.get("shortEFID")
    if raw is None:
        if from_template:
            return "none" if template_sfi is None else str(template_sfi)
        return "fid"
    if len(raw) == 0:
        return "none"
    if raw[0] & 0x07 or not 1 <= raw[0] >> 3 <= 30:
        raise Refused(f"{where}: shortEFID {raw.hex()} is no SFI in bits b8 to b4")
    return str(raw[0] >> 3)


def ber_sizes(fcp: dict, where: str) -> tuple[int, int]:
    """The reserved and the maximum file size of a BER-TLV EF (TCA v3.4.1 clause 8.3.2: efFileSize is
    the reserved file size of TS 102 222; maximumFileSize is optional, and fileDetails '01', DER, when
    absent). pySim keeps one size for such a file, so the Fcp is read here as it is."""
    info = fcp.get("proprietaryEFInfo") or {}
    reserved = int.from_bytes(fcp.get("efFileSize") or b"", "big")
    raw = info.get("maximumFileSize")
    maximum = 0
    if raw is not None:
        raw = bytes(raw) if not isinstance(raw, int) else raw.to_bytes(max(1, (raw.bit_length() + 7) // 8), "big")
        # "Shall be encoded on the minimum number of octets possible (i.e. no leading bytes set to '00' are allowed)"
        if not raw or raw[0] == 0:
            raise Refused(f"{where}: maximumFileSize {raw.hex()} has a leading octet '00' or none")
        maximum = int.from_bytes(raw, "big")
    details = info.get("fileDetails")
    if details is not None and bytes(details) != b"\x01":
        raise Refused(f"{where}: fileDetails {bytes(details).hex()}; the card keeps DER coding only")
    if info.get("fillPattern") or info.get("repeatPattern"):
        raise Refused(f"{where}: a pattern for a BER-TLV EF, which TS 102 222 v17.1 clause 6.3 does not apply")
    if maximum and maximum < reserved:
        raise Refused(f"{where}: a maximum file size {maximum} below the reserved {reserved}")
    if not reserved and not maximum:
        raise Refused(f"{where}: a BER-TLV EF with neither a reserved nor a maximum file size")
    return reserved, maximum


def special_of(fcp: dict, high_update: bool) -> int:
    info = fcp.get("proprietaryEFInfo") or {}
    raw = info.get("specialFileInformation")
    if raw is not None:
        return raw[0]
    return 0x80 if high_update else 0x00


class Builder:
    def __init__(self) -> None:
        self.entries: dict[tuple[int, ...], Entry] = {}
        self.order: list[tuple[int, ...]] = []
        self.secrets: list[str] = []
        self.skipped: list[str] = []
        # The directory the next local PIN belongs to: the first ADF or DF of the element before it
        # (TCA v3.4.1 clause 8.5.1). None after an element whose files were not carried over.
        self.pin_context: tuple[int, ...] | None = (MF,)
        self.puk_refs: set[int] = set()
        # The application the next authentication parameters belong to, and the ones that have theirs.
        self.naa: tuple[int, ...] | None = None
        self.with_aka: set[tuple[int, ...]] = set()
        self.auth_max: bytes | None = None
        # The security domains made so far by their AIDs (the first is the MNO-SD), their lines, the TARs taken.
        self.domains: list[bytes] = []
        self.domain_tars: list[bytes] = []
        self.domain_states: list[bytes] = []
        self.domain_privileges: list[int] = []
        self.domain_lines: list[str] = []
        self.rfm_count = 0
        self.tars: set[bytes] = set()
        # The access rule applications made (their AIDs). The
        # OS ARA-M reads the ARF always: no line says so. when
        # the profile has the PKCS#15 application in EF DIR).
        self.aras: list[bytes] = []
        # The IoT Minimal Profile's ADF USIM, once PE-IoT made it, and whether codes came before PE-IoT.
        self.iot_usim: tuple[int, ...] | None = None
        self.mf_early = False

    def canonical(self, path: tuple[int, ...]) -> tuple[int, ...]:
        """A path with every DF link on it replaced by the DF it names: what lies beneath a link is the named DF's
        (TCA v3.4.1 clause 8.3.5; core/src/fs.c urdos_fs_children_of). A path that names a link itself ends at the DF."""
        out: tuple[int, ...] = ()
        for fid in path:
            out = out + (fid,)
            entry = self.entries.get(out)
            if entry is not None and entry.kind == "dflink" and entry.link is not None:
                out = entry.link
        return out

    def add(self, entry: Entry) -> None:
        if entry.path in self.entries:
            raise Refused(f"{path_text(entry.path)}: created twice ({self.entries[entry.path].source} and {entry.source})")
        if entry.kind != "mf":
            parent = self.entries.get(entry.parent)
            if parent is None or parent.kind not in ("mf", "df", "adf"):
                raise Refused(f"{path_text(entry.path)}: its directory does not exist")
        self.entries[entry.path] = entry
        self.order.append(entry.path)

    # ---- template elements, through pySim's File objects ----
    def template_element(self, pe) -> None:
        first_directory: tuple[int, ...] | None = None
        lacking = {"GBA": not feature("URDOS_HAS_AKA_GBA"), "MBMS": not feature("URDOS_HAS_AKA_MBMS")}
        for pe_name, f in pe.files.items():
            tuples = pe.decoded.get(pe_name) or []
            if any(key == "doNotCreate" for key, _ in tuples):
                continue
            service = OS_FILES.get(pe.type, {}).get(pe_name)
            if service is not None and lacking[service]:
                # mandated is a NULL: pySim gives it as None, so its presence is the key.
                if pe.header and "mandated" in pe.header:
                    raise Refused(f"{pe.type}/{pe_name}: a file of {service} in a mandated element, on a card without {service}")
                self.skipped.append(f"{pe.type}/{pe_name} (no {service} on this card)")
                continue
            where = f"{pe.type}/{pe_name}"
            if getattr(f, "_implicit_template_path", False):
                raise Refused(f"{where}: a directory on the template's path that the package does not create")
            fcp = {}
            for key, value in tuples:
                if key == "fileDescriptor":
                    fcp = dict(value)
            if fcp.get("linkPath"):
                raise Refused(f"{where}: a linked template file")
            node = f.node
            if node is None:
                raise Refused(f"{where}: pySim gave the file no place in the tree")
            path = tuple(node.fid_path)
            if any(fid is None for fid in path):
                raise Refused(f"{where}: a file without an identifier")
            kind = {"MF": "mf", "DF": "df", "ADF": "adf", "TR": "tr", "LF": "lf", "CY": "cy", "BT": "bt"}.get(f.file_type)
            if kind is None:
                raise Refused(f"{where}: file type {f.file_type!r} is not supported")
            entry = Entry(path=path, kind=kind, source=where)
            entry.lcs = f.lcsi[0] if f.lcsi else 0x05
            entry.shareable = bool(f.shareable)
            entry.arr_fid, entry.arr_record = arr_of(f.arr, len(path) == 2, kind in ("mf", "adf"), where)
            if kind in ("mf", "df", "adf"):
                if not f.pstdo:
                    raise Refused(f"{where}: a directory without pinStatusTemplateDO")
                entry.pins = bytes(f.pstdo)
                if kind == "adf":
                    if not f.df_name:
                        raise Refused(f"{where}: an ADF without a DF name")
                    entry.name = bytes(f.df_name)
                if first_directory is None and kind != "mf":
                    first_directory = path
                if kind == "mf":
                    first_directory = path
            else:
                template = f.template
                entry.sfi = sfi_of(fcp, template.sfi if template else None, template is not None, where)
                entry.special = special_of(fcp, bool(f.high_update))
                if kind == "bt":
                    # Its objects, one after the other as fillFileContent brings them; "fillFileOffset shall not be used".
                    entry.size, entry.max_size = ber_sizes(fcp, where)
                    if any(key == "fillFileOffset" for key, _ in tuples):
                        raise Refused(f"{where}: fillFileOffset in a BER-TLV EF")
                    body = b"".join(bytes(value) for key, value in tuples if key == "fillFileContent")
                    if len(body) > max(entry.size, entry.max_size):
                        raise Refused(f"{where}: {len(body)} bytes of objects for a file of {max(entry.size, entry.max_size)}")
                    entry.body = bytearray(body)
                    self.add(entry)
                    continue
                if kind == "tr":
                    entry.size = int(f.file_size or 0)
                else:
                    entry.record_length = int(f.rec_len or 0)
                    entry.records = int(f.nb_rec or 0)
                    entry.size = entry.record_length * entry.records
                if entry.size <= 0:
                    raise Refused(f"{where}: its size does not resolve")
                body = f.body
                if body is None:
                    raise Refused(f"{where}: no content and no doNotCreate")
                if len(body) > entry.size:
                    raise Refused(f"{where}: {len(body)} bytes of content for a file of {entry.size}")
                entry.body = bytearray(body)
            self.add(entry)
        if first_directory is not None:
            self.pin_context = first_directory
        if pe.type in NAA_ELEMENTS:
            if first_directory is None or self.entries[first_directory].kind != "adf":
                raise Refused(f"{pe.type}: the element creates no application")
            self.naa = first_directory

    # ---- PE-EAP, clause 8.3.4.7 and Annex A 9.8 ----
    def eap_element(self, value: dict) -> None:
        """DF EAP under the last application made ("after creation of the ADF that supports the EAP feature"), its FID
        and PIN status template the profile's ("Parameters: FID, pinStatusTemplateDO"), its files as the template has
        them with the element's changes (Figure 2 of clause 8.3.3): a member the element leaves out is not made (a "Not
        Created by default" template), a size the template leaves to the profile ('X') is the element's."""
        rows = eap_template()
        adfs = [path for path in self.order if self.entries[path].kind == "adf"]
        if not adfs:
            raise Refused("eap: before any application")
        adf = adfs[-1]
        for member in EAP_MANDATORY:
            if member not in value:
                raise Refused(f"eap: no {member}")
        df_path: tuple[int, ...] | None = None
        for member, row in zip(EAP_MEMBERS, rows):
            if member not in value:
                continue
            where = f"eap/{member}"
            tuples = value[member] or []
            if any(key == "doNotCreate" for key, _ in tuples):
                continue
            fcp: dict = {}
            for key, part in tuples:
                if key == "fileDescriptor":
                    fcp = dict(part)
            if row["kind"] == "DF":
                fid = fcp.get("fileID")
                if not fid or len(fid) != 2:
                    raise Refused(f"{where}: DF EAP without its fileID")
                if not fcp.get("pinStatusTemplateDO"):
                    raise Refused(f"{where}: DF EAP without pinStatusTemplateDO")
                entry = Entry(path=adf + (int.from_bytes(fid, "big"),), kind="df", source=where)
                entry.pins = bytes(fcp["pinStatusTemplateDO"])
                entry.arr_fid, entry.arr_record = arr_of(fcp.get("securityAttributesReferenced") or bytes([int(row["arr"])]), False, False, where)
                entry.lcs = (fcp.get("lcsi") or b"\x05")[0]
                self.add(entry)
                df_path = entry.path
                continue
            if df_path is None:
                raise Refused(f"{where}: a file of DF EAP without the DF")
            fid = fcp.get("fileID") or row["fid_value"].to_bytes(2, "big")
            entry = Entry(path=df_path + (int.from_bytes(fid, "big"),), kind="tr", source=where)
            entry.arr_fid, entry.arr_record = arr_of(fcp.get("securityAttributesReferenced") or bytes([int(row["arr"])]), False, False, where)
            entry.lcs = (fcp.get("lcsi") or b"\x05")[0]
            entry.sfi = sfi_of(fcp, None, True, where)
            entry.special = special_of(fcp, row["high"])
            size = fcp.get("efFileSize")
            entry.size = int.from_bytes(size, "big") if size else (row["size_value"] or 0)
            if entry.size <= 0:
                raise Refused(f"{where}: its size does not resolve (the template leaves it to the profile)")
            # The default content (TS 102 222 v17.1 clause 6.3.2.2.2's filling pattern: its last octet to the end), else 'FF'.
            kind, pattern = row["pattern"]
            if kind == "FILL" and pattern:
                body = bytearray(pattern[:entry.size]) + bytearray(pattern[-1:] * max(0, entry.size - len(pattern)))
            elif kind == "NONE":
                body = bytearray(b"\xFF" * entry.size)
            else:
                raise Refused(f"{where}: a default value of kind {kind}")
            pointer = 0
            for key, part in tuples:
                if key == "fillFileOffset":
                    pointer += int(part)
                elif key == "fillFileContent":
                    part = bytes(part)
                    if pointer + len(part) > entry.size:
                        raise Refused(f"{where}: content past the end of the file")
                    body[pointer:pointer + len(part)] = part
                    pointer += len(part)
            entry.body = body
            self.add(entry)

    # ---- PE-IoT and PE-OPT-IoT, the IoT Minimal Profile: clauses 7.5 and 8.3.4.8, Annex A 9.10 ----
    def iot_element(self, kind: str, value: dict, pix: bytes, iccid: bytes) -> None:
        """The files of the template of Annex A 9.10.1 (PE-IoT: the MF and the ADF USIM, created by default) or 9.10.2
        (PE-OPT-IoT: under the ADF USIM, only what the element names), each row with the element's changes (Figure 2 of
        clause 8.3.3), and the defaults of the notes the table gives to the card (core/src/pkg_files.c makes the same):
        the PIN status templates '010A' and '01810A' (notes 1 and 2), the ADF USIM's AID of RID 'A000000087' and the
        header's PIX and its FID '7FF1' (note 4), EF ICCID the header's ICCID swapped (note 3), EF DIR's one record with the
        AID (note 4), EF ARR '2F06' the eight rules of 9.10.3 (note 7), the ADF's EF ARR a link to '2F06' unless an empty
        linkPath makes it a file of its own (note 5), EF UMPC the platform's (ports/host/provision.c settles it)."""
        rows = table_template(kind)
        made_by_default = kind == "iot"
        where_of = {i: None for i in range(len(rows))}
        first_directory: tuple[int, ...] | None = None
        if kind == "opt-iot":
            if self.iot_usim is None:
                raise Refused("opt-iot: before PE-IoT (its files are under the ADF USIM PE-IoT made)")
        elif (MF,) in self.entries:
            raise Refused("iot: the MF was made before PE-IoT (an IoT Minimal Profile has no PE-MF, clause 7.5)")
        for index, row in enumerate(rows):
            member = row["member_name"]
            where = f"{kind}/{member}"
            if member not in value and not made_by_default:
                continue
            tuples = value.get(member) or []
            # doNotCreate "has no effect for the creation of files in the MF" (clause 8.3.2, page 27): PE-IoT's MF, its
            # EFs '2Fxx' and the ADF USIM beside them are made whatever it says, as the card has it (core/src/pkg_files.c).
            in_mf = kind == "iot" and (row["kind"] in ("MF", "ADF") or row["parent"] == 0)
            if any(key == "doNotCreate" for key, _ in tuples) and not in_mf:
                continue
            tuples = [(key, part) for key, part in tuples if key != "doNotCreate"]
            fcp: dict = {}
            for key, part in tuples:
                if key == "fileDescriptor":
                    fcp = dict(part)
            # Fcp has lcsi DEFAULT '05' (clause 8.3.2, page 26): DER leaves it out and the decoder puts it back, so an
            # lcsi of '05' changes nothing (D6 below). specialFileInformation DEFAULT '00' is kept as read: with
            # proprietaryEFInfo present it is the value the card takes too (part 5, EF Keys with a fill pattern).
            if fcp.get("lcsi") is not None and bytes(fcp["lcsi"]) == b"\x05":
                del fcp["lcsi"]
            size_given = fcp.get("efFileSize")
            if size_given is not None and (len(size_given) == 0 or bytes(size_given)[0] == 0):
                # "Shall be encoded on the minimum number of octets possible (i.e. no leading bytes set
                # to '00' are allowed)" (TCA v3.4.1 clause 8.3.2, page 27); the card answers bad-values.
                raise Refused(f"{where}: efFileSize {bytes(size_given).hex().upper()} has a leading octet '00' or none")
            unread = set(fcp) - IOT_FCP_TAKEN
            if unread:
                raise Refused(f"{where}: {', '.join(sorted(unread))} in its fileDescriptor, which this tool does not carry over")
            parent_index = row["parent"]
            if row["kind"] == "MF":
                parent: tuple[int, ...] = ()
            elif parent_index is None:
                parent = self.iot_usim if kind == "opt-iot" else (MF,)
            else:
                parent = where_of[parent_index]
                if parent is None:
                    raise Refused(f"{where}: its directory was not made")
            arr = fcp.get("securityAttributesReferenced") or bytes([int(row["arr"])])
            lcs = (fcp.get("lcsi") or b"\x05")[0]
            if row["kind"] in ("MF", "ADF", "DF"):
                if row["kind"] == "MF":
                    path, entry_kind, pins = (MF,), "mf", IOT_PINS_DIRECTORY
                    if self.mf_early:
                        # The codes before PE-IoT were made in the MF of the template's first row ("right after the
                        # Profile header", clause 8.5.1): what the profile would change of it comes too late (the card:
                        # bad-values; its pinStatusTemplateDO alone is passed over).
                        if set(fcp) - {"pinStatusTemplateDO"}:
                            raise Refused(f"{where}: {', '.join(sorted(set(fcp) - {'pinStatusTemplateDO'}))} for the MF the codes before PE-IoT were made in")
                        fcp = {}
                elif row["kind"] == "ADF":
                    fid = fcp.get("fileID") or IOT_ADF.to_bytes(2, "big")
                    path, entry_kind, pins = (MF, int.from_bytes(fid, "big")), "adf", IOT_PINS_USIM
                else:
                    fid = fcp.get("fileID") or row["fid_value"].to_bytes(2, "big")
                    path, entry_kind, pins = parent + (int.from_bytes(fid, "big"),), "df", IOT_PINS_DIRECTORY
                entry = Entry(path=path, kind=entry_kind, source=where)
                entry.pins = bytes(fcp.get("pinStatusTemplateDO") or pins)
                entry.arr_fid, entry.arr_record = arr_of(arr, len(path) == 2, entry_kind in ("mf", "adf"), where)
                entry.lcs = lcs
                if entry_kind == "adf":
                    entry.name = bytes(fcp.get("dfName") or (IOT_RID + pix))
                    self.iot_usim = path
                self.add(entry)
                where_of[index] = path
                if first_directory is None:
                    first_directory = path
                continue
            fid = int.from_bytes(fcp.get("fileID") or row["fid_value"].to_bytes(2, "big"), "big")
            path = parent + (fid,)
            note = row["pattern"][1][0] if row["pattern"][0] == "NOTE" else None
            if kind == "iot" and fid == IOT_ARR_IN_ADF and fcp.get("linkPath") is None:
                # "By default, eUICC sets a linkPath to '2F06'" (note 5).
                entry = Entry(path=path, kind="lf", source=where, link=(MF, IOT_ARR_AT_MF))
                entry.arr_fid, entry.arr_record = arr_of(arr, False, False, where)
                entry.lcs = lcs
                entry.sfi = sfi_of(fcp, int(row["sfi"], 16) if row["sfi"] else None, True, where)
                self.add(entry)
                continue
            if fcp.get("linkPath"):
                raise Refused(f"{where}: a linked template file")
            entry_kind = {"TRANSPARENT": "tr", "LINEAR_FIXED": "lf", "CYCLIC": "cy", "BER_TLV": "bt"}[row["kind"]]
            entry = Entry(path=path, kind=entry_kind, source=where)
            entry.arr_fid, entry.arr_record = arr_of(arr, len(path) == 2, False, where)
            entry.lcs = lcs
            entry.sfi = sfi_of(fcp, int(row["sfi"], 16) if row["sfi"] else None, True, where)
            entry.special = special_of(fcp, bool(row["high"]))
            size = fcp.get("efFileSize")
            descriptor = fcp.get("fileDescriptor")
            if entry_kind == "bt":
                if size is not None or fcp.get("proprietaryEFInfo"):
                    entry.size, entry.max_size = ber_sizes(fcp, where)
                else:
                    entry.size = row["size_value"] or 0
                if any(key == "fillFileOffset" for key, _ in tuples):
                    raise Refused(f"{where}: fillFileOffset in a BER-TLV EF")
                entry.body = bytearray(b"".join(bytes(part) for key, part in tuples if key == "fillFileContent"))
                if entry.size <= 0 or len(entry.body) > max(entry.size, entry.max_size):
                    raise Refused(f"{where}: the size does not resolve or the objects do not fit")
                self.add(entry)
                continue
            if entry_kind == "tr":
                entry.size = int.from_bytes(size, "big") if size else (row["size_value"] or 0)
                unit = entry.size
            else:
                # The file descriptor's record length, two octets after the descriptor byte and the coding byte (TS 102 221
                # clause 11.1.1.4.3; TCA v3.4.1 9.10.3.2's '42210025': records of 37).
                entry.record_length = (int.from_bytes(bytes(descriptor[2:4]), "big") if descriptor and len(descriptor) >= 4
                                       else row["size_value"]) or 0
                if note == IOT_NOTE_DIR and not entry.record_length:
                    entry.record_length = 4 + len(IOT_RID) + len(pix)
                records = row["records_value"] or 1
                entry.records = (int.from_bytes(size, "big") // entry.record_length) if size and entry.record_length else records
                entry.size = entry.record_length * entry.records
                unit = entry.record_length
            if row["pattern"][0] == "PLATFORM":
                # "eUICC Platform dependant": room for what the card says of itself, written when the script ends.
                entry.size = max(entry.size, row["size_value"] or 0)
                unit = entry.size
            if entry.size <= 0:
                raise Refused(f"{where}: its size does not resolve (the template leaves it to the profile)")
            pattern_kind, pattern = row["pattern"]
            proprietary = fcp.get("proprietaryEFInfo") or {}
            if proprietary.get("fillPattern") is not None:
                pattern_kind, pattern = "FILL", bytes(proprietary["fillPattern"])
            elif proprietary.get("repeatPattern") is not None:
                pattern_kind, pattern = "REPEAT", bytes(proprietary["repeatPattern"])
            body = bytearray(b"\xFF" * entry.size)
            if pattern_kind in ("FILL", "REPEAT") and pattern:
                for at in range(entry.size):
                    position = at % unit
                    body[at] = pattern[min(position, len(pattern) - 1)] if pattern_kind == "FILL" else pattern[position % len(pattern)]
            elif pattern_kind == "NOTE":
                body = bytearray(iot_note(note, entry, pix, iccid))
            pointer = 0
            for key, part in tuples:
                if key == "fillFileOffset":
                    pointer += int(part)
                elif key == "fillFileContent":
                    part = bytes(part)
                    if pointer + len(part) > entry.size:
                        raise Refused(f"{where}: content past the end of the file")
                    body[pointer:pointer + len(part)] = part
                    pointer += len(part)
            entry.body = body
            self.add(entry)
        if kind == "iot":
            if self.iot_usim is None:
                raise Refused("iot: no ADF USIM")
            # "Exceptionally, for IoT Minimal Profile, the "PIN Context" after the use of PE IoT shall be set to ADF USIM
            # instead of the MF" (clause 8.5.1); its authentication parameters are the ADF USIM's.
            self.pin_context = self.iot_usim
            self.naa = self.iot_usim
        elif first_directory is not None:
            self.pin_context = first_directory

    def iot_codes(self) -> None:
        """Clause 8.5.1 (page 53): the IoT Minimal Profile's codes the package does not give: PIN1 '31313131FFFFFFFF',
        pinAttributes 6, '33'; the ADF USIM's local PIN1 the same with pinAttributes 7; "if ADM1 is not explicitly included
        in the Profile Package, it shall be created automatically by the eUICC using a random value and set in blocked
        state" (here the workstation's random, which the card's own installation draws from its generator)."""
        given = set()
        for line in self.secrets:
            parts = line.split()
            if parts[0] == "pin":
                given.add((int(parts[1], 16), parts[2]))
        mf, usim = f"in={path_text((MF,))}", f"in={path_text(self.iot_usim)}"
        if (0x01, mf) not in given:
            self.secrets.append(f"pin  01 {mf} enabled=0 change=1 statechange=1 max=3 left=3 puk=none value={IOT_PIN1}")
        if (0x81, usim) not in given:
            self.secrets.append(f"pin  81 {usim} enabled=1 change=1 statechange=1 max=3 left=3 puk=none value={IOT_PIN1}")
        if (0x0A, mf) not in given:
            self.secrets.append(f"pin  0A {mf} enabled=1 change=0 statechange=0 max=3 left=0 puk=none "
                                f"value={secrets.token_bytes(8).hex().upper()}")

    # ---- authentication parameters, clause 8.4.2 ----
    def aka_element(self, pe) -> None:
        choice, value = pe.decoded["algoConfiguration"]
        if self.naa is None:
            self.skipped.append("akaParameter (its application was not carried over)")
            return
        if self.naa in self.with_aka:
            raise Refused(f"akaParameter: a second set for the application at {path_text(self.naa)}")
        if choice == "mappingParameter":
            self.mapping_element(pe, value)
            return
        if choice != "algoParameter":
            raise Refused(f"akaParameter: algoConfiguration {choice}")
        algorithm = int(value["algorithmID"])
        options = bytes(value["algorithmOptions"])
        key = bytes(value["key"])
        if "authCounterMax" in value and value["authCounterMax"] is not None:
            if self.auth_max is not None:
                raise Refused("akaParameter: authCounterMax is given a second time; a profile has one")
            self.auth_max = bytes(value["authCounterMax"])
            self.secrets.append(f"authmax max={self.auth_max.hex().upper()}")
        if pe.decoded.get("ssimParameters") is not None:
            raise Refused("akaParameter: parameters of an SSIM (ssimParameters) are not supported")
        if algorithm == MILENAGE:
            # TCA v3.4.1 clause 8.4.2: what the element leaves out has the default of its definition.
            opc = bytes(value["opc"])
            rotation = bytes(value.get("rotationConstants") or bytes.fromhex("4000204060"))
            xoring = bytes(value.get("xoringConstants") or b"".join((1 << i >> 1).to_bytes(16, "big") for i in range(5)))
            sqn_options = bytes(pe.decoded.get("sqnOptions") or b"\x02")
            delta = bytes(pe.decoded.get("sqnDelta") or bytes.fromhex("000010000000"))
            age = bytes(pe.decoded.get("sqnAgeLimit") or bytes.fromhex("000010000000"))
            numbers = pe.decoded.get("sqnInit")
            if len(options) != 1 or len(key) != 16 or len(opc) != 16 or len(rotation) != 5 or len(xoring) != 80 or \
                    len(sqn_options) != 1 or len(delta) != 6 or len(age) != 6:
                raise Refused("akaParameter: for Milenage a key and an OPc of 16 bytes and constants of the sizes of its definition")
            line = (f"aka  in={path_text(self.naa)} algorithm={algorithm} options={options[0]:02X} key={key.hex().upper()} "
                    f"opc={opc.hex().upper()} r={rotation.hex().upper()} c={xoring.hex().upper()} "
                    f"sqn_options={sqn_options.hex().upper()} delta={delta.hex().upper()} age={age.hex().upper()}")
            if numbers is not None:
                numbers = [bytes(n) for n in numbers]
                if len(numbers) != 32 or any(len(n) != 6 for n in numbers):
                    raise Refused("akaParameter: sqnInit is 32 numbers of 6 bytes")
                line += " sqn_init=" + b"".join(numbers).hex().upper()
            self.with_aka.add(self.naa)
            self.secrets.append(line)
            return
        if algorithm == TUAK:
            # "rotationConstants only apply for Milenage; ignored in case of TUAK", and so for xoringConstants.
            topc = bytes(value["opc"])
            applications = value.get("numberOfKeccak")
            applications = 1 if applications is None else int(applications)
            sqn_options = bytes(pe.decoded.get("sqnOptions") or b"\x02")
            delta = bytes(pe.decoded.get("sqnDelta") or bytes.fromhex("000010000000"))
            age = bytes(pe.decoded.get("sqnAgeLimit") or bytes.fromhex("000010000000"))
            numbers = pe.decoded.get("sqnInit")
            if len(options) != 1 or len(key) not in (16, 32) or len(topc) != 32 or not 0 <= applications <= 255 or \
                    len(sqn_options) != 1 or len(delta) != 6 or len(age) != 6:
                raise Refused("akaParameter: for Tuak a key of 16 or 32 bytes, a TOPc of 32 bytes and a number of applications of one byte")
            # 3GPP TS 35.231 clause 5.1 with TS 33.102 clause 6.3.7: the card runs Tuak with MACs of 64 bits, CK and
            # IK of 128 bits and a RES of 128 bits at most. Said here, where the element is known; the card refuses too.
            if options[0] & 0x80 or (options[0] >> 3) & 0x07 != 0 or options[0] & 0x40 or (options[0] & 0x07) > 2:
                raise Refused(f"akaParameter: Tuak with algorithmOptions {options[0]:02X}; the card runs MACs of 64 bits, CK and IK of "
                              "128 bits and a RES of 32, 64 or 128 bits (options 00, 01 or 02)")
            if applications < 1:
                raise Refused("akaParameter: Tuak with numberOfKeccak 0")
            line = (f"aka  in={path_text(self.naa)} algorithm={algorithm} options={options[0]:02X} key={key.hex().upper()} "
                    f"opc={topc.hex().upper()} keccak={applications:02X} "
                    f"sqn_options={sqn_options.hex().upper()} delta={delta.hex().upper()} age={age.hex().upper()}")
            if numbers is not None:
                numbers = [bytes(n) for n in numbers]
                if len(numbers) != 32 or any(len(n) != 6 for n in numbers):
                    raise Refused("akaParameter: sqnInit is 32 numbers of 6 bytes")
                line += " sqn_init=" + b"".join(numbers).hex().upper()
            self.with_aka.add(self.naa)
            self.secrets.append(line)
            return
        if algorithm != USIM_TEST_ALGORITHM:
            raise Refused(f"akaParameter: algorithmID {algorithm}; the format names Milenage (1), Tuak (2) and the USIM test algorithm (3)")
        if len(options) != 1 or (options[0] & 0x07) > 2 or len(key) != 16:
            raise Refused("akaParameter: for the USIM test algorithm a key of 16 bytes and a RES of 32, 64 or 128 bits")
        self.with_aka.add(self.naa)
        self.secrets.append(f"aka  in={path_text(self.naa)} algorithm={algorithm} options={options[0]:02X} key={key.hex().upper()}")

    def mapping_element(self, pe, value) -> None:
        """Parameters mapped from another application: the source by its path, and what the options do not share."""
        options = bytes(value["mappingOptions"])
        aid = bytes(value["mappingSource"])
        if pe.decoded.get("ssimParameters") is not None:
            raise Refused("akaParameter: parameters of an SSIM (ssimParameters) are not supported")
        if len(options) != 1 or options[0] & 0xF8:  # b1 is read over, as the card reads it (UX-97)
            raise Refused(f"akaParameter: mappingOptions {options.hex().upper()}; b3 and b2 say what is shared, b8 to b4 are RFU")
        source = next((path for path in self.order if self.entries[path].kind == "adf" and bytes(self.entries[path].name) == aid), None)
        if source is None:
            raise Refused(f"akaParameter: mappingSource {aid.hex().upper()} is no application created before this element; "
                          "the source of a mapping has to be there before it can be referenced")
        if source == self.naa:
            raise Refused("akaParameter: an application mapped from itself")
        if source not in self.with_aka:
            # "The source of the mapping shall be provided before it can be referenced."
            raise Refused(f"akaParameter: the source of the mapping, {path_text(source)}, has no parameters before it can be referenced")
        line = f"aka  in={path_text(self.naa)} map={path_text(source)} options={options[0] & 0x06:02X}"
        code = options[0] & 0x06
        # "When the mappingOptions indicates that the parameters are shared these should not be provided in the PE.
        # If they are present, they shall be ignored": pySim hands the defaults back as if present, so what the
        # options share is dropped here, and the script format refuses it.
        if code == 0x00:
            sqn_options = bytes(pe.decoded.get("sqnOptions") or b"\x02")
            delta = bytes(pe.decoded.get("sqnDelta") or bytes.fromhex("000010000000"))
            age = bytes(pe.decoded.get("sqnAgeLimit") or bytes.fromhex("000010000000"))
            if len(sqn_options) != 1 or len(delta) != 6 or len(age) != 6:
                raise Refused("akaParameter: sqnOptions is one byte, sqnDelta and sqnAgeLimit are six")
            line += f" sqn_options={sqn_options.hex().upper()} delta={delta.hex().upper()} age={age.hex().upper()}"
        numbers = pe.decoded.get("sqnInit")
        if code in (0x00, 0x04) and numbers is not None:
            numbers = [bytes(n) for n in numbers]
            if len(numbers) != 32 or any(len(n) != 6 for n in numbers):
                raise Refused("akaParameter: sqnInit is 32 numbers of 6 bytes")
            line += " sqn_init=" + b"".join(numbers).hex().upper()
        self.with_aka.add(self.naa)
        self.secrets.append(line)

    # ---- generic file management, clause 8.3.5 ----
    def generic_element(self, pe, number: int) -> None:
        current: tuple[int, ...] = (MF,)
        current_ef: Entry | None = None
        pointer = 0
        first_directory: tuple[int, ...] | None = None
        count = 0
        for commands in pe.decoded["fileManagementCMD"]:
            for key, value in commands:
                where = f"genericFileManagement {number}, operation {count + 1}"
                count += 1
                if key == "filePath":
                    current = self.canonical((MF,) + tuple(int.from_bytes(value[i:i + 2], "big") for i in range(0, len(value), 2)))
                    target = self.entries.get(current)
                    if len(value) % 2 or target is None or target.kind not in ("mf", "df", "adf"):
                        raise Refused(f"{where}: filePath {value.hex()} is no directory of this package")
                    current_ef = None
                elif key == "createFCP":
                    entry = self.create(dict(value), current, where)
                    self.add(entry)
                    if entry.kind == "dflink":
                        # Selected as any DF is; what is made beneath it is made beneath the DF it names.
                        current = entry.link
                        current_ef = None
                    elif entry.kind in ("mf", "df", "adf"):
                        current = entry.path
                        current_ef = None
                        if first_directory is None and entry.kind != "mf":
                            first_directory = entry.path
                        # An ADF made here is the application the AKA parameters after its files belong to, as on
                        # the card (TCA v3.4.1 clause 8.4.1; core/src/pkg_files.c).
                        if entry.kind == "adf":
                            self.naa = entry.path
                    else:
                        current_ef = entry if entry.link is None else None
                        pointer = 0
                elif key in ("fillFileOffset", "fillFileContent"):
                    if current_ef is None:
                        raise Refused(f"{where}: content with no EF to put it in")
                    if key == "fillFileOffset":
                        if current_ef.kind == "bt":
                            raise Refused(f"{where}: fillFileOffset in a BER-TLV EF")
                        pointer += int(value)
                    else:
                        if pointer + len(value) > max(current_ef.size, current_ef.max_size):
                            raise Refused(f"{where}: content past the end of {path_text(current_ef.path)}")
                        if len(current_ef.body) < pointer + len(value):
                            current_ef.body.extend(b"\xFF" * (pointer + len(value) - len(current_ef.body)))
                        current_ef.body[pointer:pointer + len(value)] = value
                        pointer += len(value)
                else:
                    raise Refused(f"{where}: operation {key!r} is not known")
        if first_directory is not None:
            self.pin_context = first_directory

    def df_link(self, entry: Entry, fcp: dict, link: bytes, where: str) -> Entry:
        """A DF link made by generic file management (TCA v3.4.1 clause 8.3.5, "Create DF Link", page 46): linkPath M,
        dfName and pinStatusTemplateDO F; the named DF's file descriptor (its shareable bit) and PIN status template apply,
        the Fcp's fileDescriptor is ignored: the line names the DF and carries neither, the card takes both from it
        (ports/host/provision.c op_dflink). It names a DF made before it, never the MF or an ADF (core/src/pkg_files.c
        generic_df_link answers the same package the same way)."""
        if fcp.get("dfName") or entry.path == (MF,):
            raise Refused(f"{where}: a DF link with a dfName, or the MF made a link")
        if fcp.get("pinStatusTemplateDO") is not None:
            raise Refused(f"{where}: a DF link with a pinStatusTemplateDO, which clause 8.3.5 forbids")
        target = self.canonical((MF,) + tuple(int.from_bytes(link[i:i + 2], "big") for i in range(0, len(link), 2)))
        found = self.entries.get(target)
        if len(link) % 2 or found is None or found.kind != "df":
            raise Refused(f"{where}: linkPath {link.hex()} is no DF of this package")
        # No cycle: not the directory the link stands in or one above it (core/src/fs.c urdos_fs_create).
        if entry.parent[:len(target)] == target:
            raise Refused(f"{where}: linkPath {link.hex()} names the directory the link stands in or one above it")
        entry.kind = "dflink"
        entry.link = target
        entry.arr_fid, entry.arr_record = arr_of(fcp.get("securityAttributesReferenced"), len(entry.path) == 2, False, where)
        return entry

    def create(self, fcp: dict, current: tuple[int, ...], where: str) -> Entry:
        descriptor = fcp.get("fileDescriptor")
        fid = fcp.get("fileID")
        if not descriptor or not fid:
            raise Refused(f"{where}: createFCP without fileDescriptor or fileID")
        fid_value = int.from_bytes(fid, "big")
        byte = descriptor[0]
        if byte & 0x80:
            raise Refused(f"{where}: file descriptor byte {byte:02X} is reserved")
        is_directory = byte & 0x38 == 0x38 and byte & 0x07 == 0
        name = fcp.get("dfName") or b""
        # The MF made by generic file management is the root, not a file in the current DF (TCA v3.4 test case 8.2.3.1).
        if fid_value == MF:
            path = (MF,)
        else:
            path = (MF, fid_value) if name else current + (fid_value,)
        entry = Entry(path=path, kind="df", source=where)
        entry.lcs = (fcp.get("lcsi") or b"\x05")[0]
        entry.shareable = bool(byte & 0x40)
        link = fcp.get("linkPath")
        if is_directory:
            if link:
                return self.df_link(entry, fcp, link, where)
            entry.kind = "adf" if name else ("mf" if fid_value == MF else "df")
            entry.name = bytes(name)
            if not fcp.get("pinStatusTemplateDO"):
                raise Refused(f"{where}: a directory without pinStatusTemplateDO")
            entry.pins = bytes(fcp["pinStatusTemplateDO"])
            # The EF ARR implied for "ADFs, the MF and files directly under the MF" is '2F06' (clause 8.3.2).
            entry.arr_fid, entry.arr_record = arr_of(fcp.get("securityAttributesReferenced"), len(entry.path) == 2, bool(name) or fid_value == MF, where)
            return entry
        structure = {0x01: "tr", 0x02: "lf", 0x06: "cy"}.get(byte & 0x07)
        if byte & 0x3F == 0x39:
            # '39' / '79': the BER-TLV structure of TS 102 221 Table 11.5.
            structure = "bt"
        elif byte & 0x38 or structure is None:
            raise Refused(f"{where}: file descriptor byte {byte:02X} is not a transparent, linear fixed, cyclic or BER-TLV EF")
        entry.kind = structure
        entry.arr_fid, entry.arr_record = arr_of(fcp.get("securityAttributesReferenced"), len(entry.path) == 2, False, where)
        entry.sfi = sfi_of(fcp, None, False, where)
        if link:
            target = self.canonical((MF,) + tuple(int.from_bytes(link[i:i + 2], "big") for i in range(0, len(link), 2)))
            found = self.entries.get(target)
            if len(link) % 2 or found is None or found.kind not in ("tr", "lf", "cy", "bt"):
                raise Refused(f"{where}: linkPath {link.hex()} is no EF of this package")
            if fcp.get("efFileSize") or fcp.get("proprietaryEFInfo"):
                raise Refused(f"{where}: a link with efFileSize or proprietaryEFInfo, which clause 8.3.5 forbids")
            entry.link = found.link or found.path
            entry.kind = found.kind
            return entry
        info = fcp.get("proprietaryEFInfo") or {}
        entry.special = special_of(fcp, False)
        if structure == "bt":
            if len(descriptor) != 2:
                raise Refused(f"{where}: a BER-TLV EF with a record length")
            entry.size, entry.max_size = ber_sizes(fcp, where)
            return entry
        size = int.from_bytes(fcp.get("efFileSize") or b"", "big")
        if structure == "tr":
            entry.size = size
        else:
            if len(descriptor) < 4:
                raise Refused(f"{where}: a record file without a record length")
            entry.record_length = int.from_bytes(descriptor[2:4], "big")
            if entry.record_length == 0 or size % entry.record_length:
                raise Refused(f"{where}: efFileSize {size} is no whole number of {entry.record_length}-byte records")
            entry.records = size // entry.record_length
            entry.size = size
        if entry.size <= 0:
            raise Refused(f"{where}: its size does not resolve")
        pattern = info.get("fillPattern") or info.get("repeatPattern")
        if pattern:
            # TS 102 222 defines both patterns record by record for a record file.
            unit = entry.record_length if structure != "tr" else entry.size
            one = ts_102_222.expand_pattern(pattern, "repeatPattern" in info, unit)[:unit]
            entry.body = bytearray(one * (entry.size // unit))
        return entry

    # ---- PIN and PUK codes, clause 8.5 ----
    def pin_element(self, pe) -> None:
        choice, value = pe.decoded["pinCodes"]
        if choice != "pinconfig":
            # "PIN can be either defined in the current context or shared with another DF/ADF" (clause 8.5.1, filePath,
            # "coding according to section 8.3.5"): the PIN context uses the local PINs of that directory.
            value = bytes(value)
            named = (MF,) + tuple(int.from_bytes(value[i:i + 2], "big") for i in range(0, len(value), 2))
            # Through a DF link on the way, not to one: a link has no PINs of its own (core/src/fs.c urdos_fs_share_pins).
            source = self.canonical(named[:-1]) + named[-1:]
            found = self.entries.get(source)
            context = self.pin_context
            if context is None or self.entries.get(context) is None or self.entries[context].kind not in ("df", "adf"):
                raise Refused("pinCodes: filePath for a PIN context that is no DF or ADF of this package")
            if len(value) % 2 or found is None or found.kind not in ("df", "adf") or source == context:
                raise Refused(f"pinCodes: filePath {value.hex()} is no other DF or ADF of this package")
            self.secrets.append(f"pinshare in={path_text(context)} from={path_text(source)}")
            return
        for pin in value:
            ref = int(pin["keyReference"])
            is_local = bool(ref & 0x80)
            context = self.pin_context if is_local else (MF,)
            if context is None:
                self.skipped.append(f"pinCodes {ref:02X} (its directory was not carried over)")
                continue
            if is_local and context == (MF,):
                raise Refused(f"pinCodes: local key reference {ref:02X} in the context of the MF")
            attributes = int(pin.get("pinAttributes", 7))
            if attributes & 0xF8:
                raise Refused(f"pinCodes: pinAttributes {attributes:02X} uses reserved bits")
            tries = int(pin.get("maxNumOfAttemps-retryNumLeft", 51))
            puk = pin.get("unblockingPINReference")
            puk_ref = None if puk is None else int(puk)
            if puk_ref is not None and puk_ref not in self.puk_refs:
                raise Refused(f"pinCodes: PIN {ref:02X} names PUK {puk_ref:02X}, which no pukCodes element defined")
            self.secrets.append(
                f"pin  {ref:02X} in={path_text(context)} enabled={attributes & 1} change={(attributes >> 1) & 1} "
                f"statechange={(attributes >> 2) & 1} max={tries >> 4} left={tries & 0x0F} "
                f"puk={'none' if puk_ref is None else format(puk_ref, '02X')} value={bytes(pin['pinValue']).hex().upper()}")

    def puk_element(self, pe) -> None:
        for puk in pe.decoded["pukCodes"]:
            ref = int(puk["keyReference"])
            tries = int(puk.get("maxNumOfAttemps-retryNumLeft", 170))
            self.puk_refs.add(ref)
            self.secrets.append(f"puk  {ref:02X} in={path_text((MF,))} max={tries >> 4} left={tries & 0x0F} "
                                f"value={bytes(puk['pukValue']).hex().upper()}")

    # ---- security domains and RFM, clauses 8.6 and 8.8 ----
    @staticmethod
    def octets(value, low: int, high: int, what: str) -> bytes:
        value = bytes(value)
        if not low <= len(value) <= high:
            raise Refused(f"{what} of {len(value)} bytes, the module allows {low} to {high}")
        return value

    def sd_element(self, pe) -> None:
        instance = pe.decoded.get("instance")
        if instance is None:
            raise Refused("securityDomain: no instance")
        for member in ("applicationLoadPackageAID", "classAID", "instanceAID", "applicationPrivileges", "applicationSpecificParametersC9"):
            if member not in instance:
                raise Refused(f"securityDomain: its instance has no {member}")
        for member in ("applicationLoadPackageAID", "classAID", "extraditeSecurityDomainAID"):
            if member in instance:
                self.octets(instance[member], 5, 16, f"securityDomain: {member}")
        aid = self.octets(instance["instanceAID"], 5, 16, "securityDomain: instanceAID")
        privileges = self.octets(instance["applicationPrivileges"], 1, 3, "securityDomain: applicationPrivileges")
        if len(privileges) == 2:
            raise Refused("securityDomain: applicationPrivileges of 2 bytes, INSTALL [for install] takes 1 or 3")
        lcs = self.octets(instance.get("lifeCycleState", b"\x07"), 1, 1, "securityDomain: lifeCycleState")
        if len(self.domains) >= SD_MAX:
            raise Refused(f"securityDomain: more than {SD_MAX}")
        if aid in self.domains:
            raise Refused(f"securityDomain: {aid.hex().upper()} a second time")
        if aid_reserved(aid):
            raise Refused(f"securityDomain: {aid.hex().upper()}, an AID of the eUICC's own domains (SGP.02 v4.2 Annex H) or of its ARA")
        index = len(self.domains)
        privileges = privileges_taken(privileges, index == 0, bool(pe.header and "mandated" in pe.header), self.domain_privileges,
                                      self.skipped)
        self.domain_privileges.append(privileges)
        privileges = privileges.to_bytes(3, "big")
        # The domain it is associated with: its extradite AID, itself, or the MNO-SD without one (urdos/sd.h); none on
        # the MNO-SD, and only a PERSONALIZED one (TCA v3.4.1 clause 8.7.3, pages 61 and 62).
        extradite = bytes(instance.get("extraditeSecurityDomainAID", b""))
        if index == 0 and extradite not in (b"", aid):  # its own AID says what is so without it (UX-97)
            raise Refused("securityDomain: the MNO-SD with an extradite AID that is not its own")
        if not extradite:
            associated = 0
        elif extradite == aid:
            associated = index
        elif extradite in self.domains:
            associated = self.domains.index(extradite)
        else:
            raise Refused(f"securityDomain: extradited to {extradite.hex().upper()}, no domain made before it")
        if index and (lcs if associated == index else self.domain_states[associated]) != PERSONALIZED:
            raise Refused("securityDomain: associated with a domain that is not PERSONALIZED")
        msl, tars = toolkit_tars((instance.get("applicationParameters") or {}).get("uiccToolkitApplicationSpecificParametersField"))
        for k, tar in enumerate(tars):
            # The issuer domain's TARs are the MNO-SD's own, so they are refused for any other domain only.
            if tar in self.domain_tars or tar in self.tars or (index and tar in ISSUER_TARS) or tar in tars[:k]:
                raise Refused(f"securityDomain: TAR {tar.hex().upper()}, already assigned on the card (TS 102 226 v19 clause 8.2.1.3.2.7)")
        self.domain_tars.extend(tars)
        self.domains.append(aid)
        self.domain_states.append(lcs)
        extra = f" assoc={associated}" if associated else ""
        extra += f" msl={msl.hex().upper()}" if msl else ""
        extra += f" tars={b''.join(tars).hex().upper()}" if tars else ""
        self.domain_lines.append(f"sd   index={index} aid={aid.hex().upper()} privileges={privileges.hex().upper()} lcs={lcs.hex().upper()}{extra}")
        # processData (TCA v3.4.1 clause 8.7.3): its STORE DATA commands into the domain's Data Store, as the card does at
        # the instance's end; sdPersoData (clause 8.6.4) after the keys.
        for command in instance.get("processData") or []:
            self.domain_lines.append(store_line(index, process_command(bytes(command))))
        self.domain_keys(pe, index)
        for record in pe.decoded.get("sdPersoData") or []:
            record = bytes(record)
            check_dgis(record)
            self.domain_lines.append(f"store sd={index} dgis={record.hex().upper()}")

    def domain_keys(self, pe, index: int) -> None:
        keys = pe.decoded.get("keyList")
        if keys is None:
            return
        if not keys:
            raise Refused("securityDomain: an empty keyList")
        seen: set[tuple[int, int]] = set()
        counters: dict[int, bytes] = {}
        for key in keys:
            for member in ("keyUsageQualifier", "keyIdentifier", "keyVersionNumber"):
                if member not in key:
                    raise Refused(f"securityDomain: a key without {member}")
            self.octets(key["keyUsageQualifier"], 1, 2, "securityDomain: keyUsageQualifier")
            self.octets(key.get("keyAccess", b"\x00"), 1, 1, "securityDomain: keyAccess")
            ident = self.octets(key["keyIdentifier"], 1, 1, "securityDomain: keyIdentifier")[0]
            version = self.octets(key["keyVersionNumber"], 1, 1, "securityDomain: keyVersionNumber")[0]
            try:
                components = key["keyComponents"]
            except KeyError:
                raise Refused("securityDomain: pySim gave a key no keyComponents") from None
            if not components:
                raise Refused("securityDomain: a key with no component")
            # UX-97: a DES key of 16 or 24 octets the card has no use for is left out (core/src/pkg_sd.c key_ends, sd_key.c).
            des = bytes(components[0]["keyData"]) if len(components) == 1 and bytes(components[0]["keyType"]) in (b"\x80", b"\x82", b"\x83", b"\x84") else b""
            if len(des) in (16, 24) and not (bytes(components[0]["keyType"]) == b"\x80" and tdea_bundle_valid(des) and (
                    (SCP80_VERSIONS[0] <= version <= SCP80_VERSIONS[1] and 1 <= ident <= 3) or (version, ident) == (0x11, 2) or
                    (version, ident, len(des)) == (RECORD_DAP_VERSION, RECORD_DAP_KEY, 16))):
                print(f"upp2prov: key {ident:02X} of version {version:02X}, a DES key the card has no use for, is left out", file=sys.stderr)
                continue
            row = key_version_range(version)
            if row is None:
                raise Refused(f"securityDomain: key {ident:02X} of version {version:02X}: a key version in no range the card keeps "
                              "(SCP80 '01'-'0F', '11', SCP11 '18'-'1F', SCP03 '30'-'3F', SCP81 '40'-'4F', '70'-'7F' but '74'; "
                              "CIC v2.1 Tables 4-1 and 4-2)")
            first, last, protocol, kind_of_range, highest, _source = row
            if not 1 <= ident <= highest:
                raise Refused(f"securityDomain: key identifier {ident:02X} of version {version:02X}; {protocol}'s are '01' to '{highest:02X}'")
            if (version, ident) in seen:
                raise Refused(f"securityDomain: key {ident:02X} of version {version:02X} twice")
            seen.add((version, ident))
            if kind_of_range == "record":
                self.domain_record(key, index, version, ident, components)
                continue
            # A key set's key: AES of one component (core/src/pkg_sd.c key_ends).
            if len(components) != 1:
                raise Refused(f"securityDomain: key {ident:02X} of version {version:02X} with {len(components)} components; "
                              f"a key of {protocol}'s key set is of one component")
            scp03 = protocol == "SCP03"
            component = components[0]
            kind = bytes(component["keyType"])
            if len(kind) != 1 or kind[0] not in KEY_TYPES_TAKEN:
                meaning = row_of(KEY_TYPE_ROWS, kind[-1])[2] if kind else "none"
                raise Refused(f"securityDomain: key type {kind.hex().upper()} ({meaning}) is not supported")
            data = self.octets(component["keyData"], 1, 32, "securityDomain: keyData")
            mac = int(component.get("macLength", 8))
            if len(data) not in KEY_LENGTHS[kind[0]]:
                raise Refused(f"securityDomain: a {KEY_TYPES_TAKEN[kind[0]]} key of {len(data)} bytes")
            if kind[0] == 0x80:
                # A triple DES key of an SCP80 set, or key '02' of the DAP set '11'. The CC of a triple DES KID is its block.
                mac = 0
            if kind[0] == 0x88 and ident == 2 and not scp03 and mac not in AES_KID_MAC_LENGTHS:
                raise Refused(f"securityDomain: an AES KID key with checksums of {mac} bytes")
            # keyAccess (TCA v3.4.1 clause 8.6.3, DEFAULT '00'): ignored with SCP80's keys, kept with the others'; '00' is
            # the default, which DER does not encode, so a key with it has none given.
            access = bytes(key.get("keyAccess", b"\x00"))[0]
            text = ""
            if access and not SCP80_VERSIONS[0] <= version <= SCP80_VERSIONS[1]:
                if access not in KEY_ACCESS_TAKEN:
                    raise Refused(f"securityDomain: keyAccess {access:02X} of key {ident:02X} of version {version:02X} is no value of GPCS v2.4 Table 11-19")
                text = f" access={access:02X}"
            counter = key.get("keyCounterValue")
            if counter is not None:
                counter = self.octets(counter, 5, 5, "securityDomain: keyCounterValue")
                if counters.setdefault(version, counter) != counter:
                    raise Refused(f"securityDomain: two counters for key version {version:02X}")
                text += f" counter={counter.hex().upper()}"
            self.domain_lines.append(f"key  sd={index} version={version:02X} id={ident:02X} type={kind.hex().upper()} mac={mac:02X} "
                                     f"data={data.hex().upper()}{text}")

    def domain_record(self, key, index: int, version: int, ident: int, components) -> None:
        """A key of a record's version (KEY_VERSION_RANGES), as the card's installer keeps it (core/src/pkg_sd.c record_ends):
        its components in order, keyUsageQualifier and keyAccess with it but at SCP81's versions (TCA v3.4.1 clause 8.6.3:
        "shall be ignored by the eUICC when the KeyObject transports such keys": the default access and no usage, which the
        image tool applies); macLength and keyCounterValue read over.
        Whether an RSA or ECC key's values are a key (and its curve one the card knows) is the crypto library's to judge,
        through urdos-mkimage (urdos_sd_record_profile), as the card's installer judges it."""
        what = f"securityDomain: key {ident:02X} of version {version:02X}"
        if not 1 <= len(components) <= RECORD_COMPONENTS_MAX:
            raise Refused(f"{what} with {len(components)} components, a key record has 1 to {RECORD_COMPONENTS_MAX}")
        types, values = [], []
        for component in components:
            kind = bytes(component["keyType"])
            if len(kind) != 1 or kind[0] not in RECORD_KEY_TYPES:
                meaning = row_of(KEY_TYPE_ROWS, kind[-1])[2] if kind else "none"
                raise Refused(f"{what}: key type {kind.hex().upper()} ({meaning}) is not supported")
            types.append(kind[0])
            values.append(self.octets(component["keyData"], 1, RECORD_COMPONENT_MAX, f"{what}: keyData"))
        if sum(len(v) for v in values) > RECORD_VALUES_MAX:
            raise Refused(f"{what}: its components of {sum(len(v) for v in values)} bytes, a key record holds {RECORD_VALUES_MAX}")
        if len(set(types)) != len(types):
            raise Refused(f"{what}: a component type twice (TCA v3.4.1 clause 8.6.3: \"specified only once per key\")")
        scp81 = SCP81_VERSIONS[0] <= version <= SCP81_VERSIONS[1]
        if types == [0x85] and not (scp81 and len(values[0]) <= PSK_MAX):
            raise Refused(f"{what}: a PSK TLS key of {len(values[0])} bytes, which the card keeps at SCP81's versions alone, of at most {PSK_MAX}")
        if scp81 and types not in ([0x85], [0x88]):
            raise Refused(f"{what}: SCP81's key set holds the PSK TLS key and AES keys alone (GP Amendment B v1.2 clause 3.3.2)")
        if set(types) not in RECORD_SHAPES:
            raise Refused(f"{what}: the components {','.join(f'{t:02X}' for t in types)} are no key of GPCS v2.4 clause 11.8.2.3")
        if types == [0x88] and len(values[0]) not in KEY_LENGTHS[0x88]:
            raise Refused(f"{what}: an AES key of {len(values[0])} bytes")
        if types == [0x80] and not (version == RECORD_DAP_VERSION and ident == RECORD_DAP_KEY and len(values[0]) == 16
                                    and tdea_bundle_valid(values[0])):
            raise Refused(f"{what}: key type 80 (triple DES) is a key record's as the DAP Verification key "
                          f"{RECORD_DAP_KEY:02X} of version {RECORD_DAP_VERSION:02X} alone, two different keys in 16 bytes")
        if {0xA4, 0xA5, 0xA6, 0xA7, 0xA8} == set(types) and len({len(v) for v in values}) != 1:
            raise Refused(f"{what}: the components of an RSA CRT key of different lengths")
        # The usage's octets go with the record at SCP81's versions too: the card keeps them there with length 0
        # (urdos_sd_record_profile, as record_ends), so the two images are the same (UP-D2).
        text = f" usage={bytes(key['keyUsageQualifier']).hex().upper()}"
        if not scp81:
            access = bytes(key.get("keyAccess", b"\x00"))[0]
            if access not in KEY_ACCESS_TAKEN:
                raise Refused(f"{what}: keyAccess {access:02X} is no value of GPCS v2.4 Table 11-19")
            text += f" access={access:02X}" if access else ""
        if key.get("keyCounterValue") is not None:
            self.octets(key["keyCounterValue"], 5, 5, "securityDomain: keyCounterValue")
        self.domain_lines.append(f"key  sd={index} version={version:02X} id={ident:02X} type={','.join(f'{t:02X}' for t in types)} "
                                 f"data={','.join(v.hex().upper() for v in values)}{text}")

    @staticmethod
    def access_domain(value, what: str) -> str:
        value = bytes(value)
        if not value:
            raise Refused(f"rfm: an empty {what}")
        _first, _last, name, support, length = row_of(ACCESS_DOMAIN_ROWS, value[0])
        if support != "Mandatory":
            raise Refused(f"rfm: {what} {value.hex().upper()} ({name}) is not supported")
        if len(value) != 1 + int(length):
            raise Refused(f"rfm: {what} {value.hex().upper()} with {len(value) - 1} bytes of data, {name} has {length}")
        return value.hex().upper()

    def rfm_element(self, pe) -> None:
        d = pe.decoded
        for member in ("instanceAID", "minimumSecurityLevel", "uiccAccessDomain", "uiccAdminAccessDomain"):
            if member not in d:
                raise Refused(f"rfm: no {member}")
        if not self.domains:
            raise Refused("rfm: before any security domain")
        aid = self.octets(d["instanceAID"], 5, 16, "rfm: instanceAID")
        sd = 0
        if "securityDomainAID" in d:
            sd_aid = self.octets(d["securityDomainAID"], 5, 16, "rfm: securityDomainAID")
            if sd_aid not in self.domains:
                raise Refused(f"rfm: securityDomainAID {sd_aid.hex().upper()} is no security domain made before")
            sd = self.domains.index(sd_aid)
        msl = self.octets(d["minimumSecurityLevel"], 1, 1, "rfm: minimumSecurityLevel")
        if "tarList" in d:
            tars = [self.octets(tar, 3, 3, "rfm: a TAR") for tar in d["tarList"]]
            if not tars:
                raise Refused("rfm: an empty tarList")
        else:
            # Bytes 13 to 15 of instanceAID; a shorter AID names no TAR (clause 8.8).
            tars = [aid[12:15]] if len(aid) >= 15 else []
        if len(tars) > RFM_TARS:
            raise Refused(f"rfm: {len(tars)} TARs, the card keeps {RFM_TARS}")
        # A TAR another instance has is refused; one list naming a TAR twice still names one instance, and is taken as the card takes it.
        for tar in tars:
            if tar in self.tars or tar in self.domain_tars or tar in ISSUER_TARS:
                raise Refused(f"rfm: TAR {tar.hex().upper()}, already assigned on the card (TS 102 226 v19 clause 8.2.1.3.2.7)")
        line = (f"rfm  index={self.rfm_count} aid={aid.hex().upper()} sd={sd} tars={','.join(t.hex().upper() for t in tars) or 'none'} "
                f"msl={msl.hex().upper()} uicc={self.access_domain(d['uiccAccessDomain'], 'uiccAccessDomain')} "
                f"admin={self.access_domain(d['uiccAdminAccessDomain'], 'uiccAdminAccessDomain')}")
        adf = d.get("adfRFMAccess")
        if adf is not None:
            adf_aid = self.octets(adf["adfAID"], 5, 16, "rfm: adfAID")
            if not any(e.kind == "adf" and e.name == adf_aid for e in self.entries.values()):
                raise Refused(f"rfm: adfAID {adf_aid.hex().upper()} names no ADF made before")
            line += (f" adf={adf_aid.hex().upper()} adfaccess={self.access_domain(adf['adfAccessDomain'], 'adfAccessDomain')} "
                     f"adfadmin={self.access_domain(adf['adfAdminAccessDomain'], 'adfAdminAccessDomain')}")
        if self.rfm_count >= RFM_MAX:
            raise Refused(f"rfm: more than {RFM_MAX}")
        self.tars.update(tars)
        self.rfm_count += 1
        self.domain_lines.append(line)

    def application_element(self, pe) -> None:
        """PE-Application (TCA v3.4.1 clause 8.7, pages 59 to 62): each ApplicationInstance that is an access rule
        application of SEAC to an `ara` line, as urdos_ara_create takes it, and the rules of its processData to
        `ararule` lines; any other instance, and a load block, are named in the report as the element was before."""
        d = pe.decoded
        block = d.get("loadBlock")
        if block is not None and bytes(block.get("loadPackageAID", b"")) == ARA_ELF_AID:
            raise Refused("application: a load block of the ARA's load file A00000015141434C; the card's ARA-M and ARA-C are its own")
        others = block is not None
        for instance in d.get("instanceList") or []:
            aid = self.octets(instance["instanceAID"], 5, 16, "application: instanceAID")
            package = bytes(instance.get("applicationLoadPackageAID", b""))
            # An instance of the resident load file; the module's AID makes the profile's ARA-M instance,
            # any other AID an ARA-C. The ARA-M's AID is the OS ARA-M's and no other application's.
            if package != ARA_ELF_AID:
                if aid == ARA_M_AID:
                    raise Refused(f"application: the instance AID {aid.hex().upper()} is the OS ARA-M's (SEAC clause 2.1), "
                                  f"under the load file {package.hex().upper()}")
                others = True
                continue
            if bytes(instance.get("classAID", b"")) != ARA_M_AID:
                raise Refused(f"application: an instance of the ARA's load file with classAID {bytes(instance.get('classAID', b'')).hex().upper()}, "
                              f"not its module {ARA_M_AID.hex().upper()} (CIC v2.1 clause 5.8.4.2, '6A88')")
            self.ara_instance(instance, aid, "m" if aid == ARA_M_AID else "c")
        if others:
            self.skipped.append("application")

    def ara_instance(self, instance: dict, aid: bytes, kind: str) -> None:
        what = f"application: the ARA-{kind.upper()} {aid.hex().upper()}"
        if not self.domains:
            raise Refused(f"{what} before any security domain (clause 8.7.1: \"after the security domain to which the application instance is associated\")")
        # An AID once; the ARA-M's AID is fixed, so this is also SEAC page 19's "The ARA-M application is unique".
        if aid in self.aras:
            raise Refused(f"{what} a second time")
        if aid in self.domains:
            raise Refused(f"{what}: the AID of a security domain of the profile")
        # The MNO-SD by default, else the domain extraditeSecurityDomainAID names (clause 8.7.3, page 61).
        extradite = bytes(instance.get("extraditeSecurityDomainAID", b""))
        sd = (self.domains.index(extradite) if extradite in self.domains else -1) if extradite else 0
        if sd < 0:
            raise Refused(f"{what}: extradited to {extradite.hex().upper()}, no domain made before it")
        # Clause 8.7.3 (page 61): "An application (or SD) shall only be associated to an SD in Life Cycle State PERSONALIZED".
        if self.domain_states[sd] != PERSONALIZED:
            raise Refused(f"{what}: associated with a domain that is not PERSONALIZED (clause 8.7.3)")
        privileges = self.octets(instance["applicationPrivileges"], 1, 3, f"{what}: applicationPrivileges")
        if len(privileges) == 2:
            raise Refused(f"{what}: applicationPrivileges of 2 bytes, INSTALL [for install] takes 1 or 3")
        # GPCS v2.4 Table 6-2: a privilege of one octet is byte 1, bytes 2 and 3 zero for an application.
        privileges = privileges + bytes(3 - len(privileges))
        v = int.from_bytes(privileges, "big")
        if v & PRIV["security domain"]:
            raise Refused(f"{what}: the Security Domain privilege; an ARA is an application, not a domain")
        # As urdos_privileges_check takes an application's: no RFU bit, none reserved for domains,
        # none SGP.02 Annex C forbids, none the card lacks; and no Card Reset for an ARA.
        if v & PRIV_RFU or v & mask(*PRIV_NEEDS, *PRIV_FORBIDDEN, *PRIV_NOT_SUPPORTED, "card reset"):
            raise Refused(f"{what}: applicationPrivileges {privileges.hex().upper()}, which the card's ARA does not take")
        lcs = self.octets(instance.get("lifeCycleState", b"\x07"), 1, 1, f"{what}: lifeCycleState")[0]
        if lcs & 0x7F not in ARA_LIFE_CYCLES:
            raise Refused(f"{what}: lifeCycleState {lcs:02X}; the card's ARA takes INSTALLED or SELECTABLE, LOCKED or not")
        if instance.get("applicationParameters") or instance.get("controlReferenceTemplate"):
            raise Refused(f"{what}: toolkit or access parameters, or a control reference template, which the card's ARA has no place for")
        if (instance.get("systemSpecificParameters") or {}).get("implicitSelectionParameter"):
            raise Refused(f"{what}: an implicit selection parameter, which the card's ARA has no place for")
        self.aras.append(aid)
        self.domain_lines.append(f"ara  kind={kind} aid={aid.hex().upper()} sd={sd} lc={lcs:02X} privileges={privileges.hex().upper()}")
        for command in instance.get("processData") or []:
            self.domain_lines.append(f"ararule aid={aid.hex().upper()} rule={ara_rule(bytes(command)).hex().upper()}")

    # ---- output ----
    def lines(self) -> list[str]:
        out = ["urdos-provision 1"]
        for path in self.order:
            e = self.entries[path]
            common = f"arr={e.arr_fid:04X}:{e.arr_record:02X} lcs={e.lcs:02X}"
            if e.kind == "mf":
                out.append(f"mf   {common} pins={e.pins.hex().upper()} shareable={int(e.shareable)}")
            elif e.kind == "df":
                out.append(f"df   {e.fid:04X} in={path_text(e.parent)} {common} pins={e.pins.hex().upper()} shareable={int(e.shareable)}")
            elif e.kind == "adf":
                out.append(f"adf  {e.fid:04X} name={e.name.hex().upper()} {common} pins={e.pins.hex().upper()} shareable={int(e.shareable)}")
            elif e.kind == "dflink":
                out.append(f"dflink {e.fid:04X} in={path_text(e.parent)} to={path_text(e.link)} {common}")
            elif e.link is not None:
                out.append(f"link {e.fid:04X} in={path_text(e.parent)} to={path_text(e.link)} sfi={e.sfi} {common}")
            else:
                if e.kind == "bt":
                    shape = f"type=bt size={e.size}" + (f" max={e.max_size}" if e.max_size else "")
                elif e.kind == "tr":
                    shape = f"type=tr size={e.size}"
                else:
                    shape = f"type={e.kind} reclen={e.record_length} records={e.records}"
                data = f" data={bytes(e.body).hex().upper()}" if e.body else ""
                out.append(f"ef   {e.fid:04X} in={path_text(e.parent)} {shape} sfi={e.sfi} {common} special={e.special:02X} "
                           f"shareable={int(e.shareable)}{data}")
        out.extend(self.secrets)
        out.extend(self.domain_lines)
        # The card's seed for its random numbers. It is the card's and no part of a profile: an image is a card
        # with its profile, and this tool is where that card gets what a factory would give it.
        out.append(f"seed value={secrets.token_bytes(32).hex().upper()}")
        out.append("end")
        return out


# T's NEW row of the workstation path: PE-EAP's members in the order of its type (TCA v3.4.1 clause
# 8.3.4.7, page 42), each one file of the template of Annex A 9.8 (page 103) in the same order.
EAP_MEMBERS = ("df-eap", "ef-eapkeys", "ef-eapstatus", "ef-puid", "ef-ps", "ef-curid", "ef-reid", "ef-realm")
EAP_MANDATORY = ("df-eap", "ef-eapstatus")
# The ProfileElement tags of the elements pySim's tree of files cannot take (its EAP template has no file type for
# ef-reid; its module has no PE-SSIM): read here on their own. 'BB' is eap [27], 'BF22' ssim [34] (the v3.4.1 module).
OWN_TAGS = {bytes.fromhex("BB"): "eap", bytes.fromhex("BF22"): "ssim"}
# PE-IoT [32] 'BF20' and PE-OPT-IoT [33] 'BF21' are read here too, with the v3.4.1 module, whose member names
# tools/saip_templates.py joins to the rows of Annex A 9.10 (pySim's IoT templates lack the notes' defaults).
OWN_TAGS.update({bytes.fromhex("BF20"): "iot", bytes.fromhex("BF21"): "opt-iot"})


def split_elements(der: bytes) -> list[bytes]:
    """The top-level elements of a package, each its whole TLV (DER: definite lengths)."""
    out, at = [], 0
    while at < len(der):
        start = at
        at += 1
        if der[start] & 0x1F == 0x1F:
            while at < len(der) and der[at] & 0x80:
                at += 1
            at += 1
        if at >= len(der):
            raise Refused("the package ends inside an element's tag")
        first = der[at]
        at += 1
        if first & 0x80:
            count = first & 0x7F
            if count == 0 or count > 4 or at + count > len(der):
                raise Refused("an element's length does not read")
            length = int.from_bytes(der[at:at + count], "big")
            at += count
        else:
            length = first
        if at + length > len(der):
            raise Refused("an element runs past the package")
        at += length
        out.append(der[start:at])
    return out


def eap_template() -> list[dict]:
    """The rows of the EAP template (tools/saip_templates.py, the document's own table), each with its kind and place."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import saip_templates

    template = next(t for t in saip_templates.all_templates() if t["name"] == "eap")
    saip_templates.tree(template)
    high = saip_templates.high_update(template["notes"], template["files"], "eap")
    for index, file in enumerate(template["files"]):
        file["high"] = index in high
        file["size_value"] = saip_templates.number(file["size"], "eap")
        file["pattern"] = saip_templates.pattern(file["value"], file["size_value"], None, file["kind"], "eap")
    return template["files"]


# T's NEW row of the workstation path: the IoT Minimal Profile, written a second time from TCA v3.4.1
# Annex A 9.10 (pages 105 to 108) as core/src/pkg_files.c and pkg_secrets.c have it on the card.
IOT_RID = bytes.fromhex("A000000087")
IOT_PINS_DIRECTORY = bytes.fromhex("010A")      # note 1 (the MF; DF 5GS and DF SAIP of 9.10.2)
IOT_PINS_USIM = bytes.fromhex("01810A")         # note 2 (the ADF USIM)
IOT_ADF = 0x7FF1                                # note 4: the ADF USIM's temporary FID unless the profile gives one
IOT_ARR_AT_MF, IOT_ARR_IN_ADF = 0x2F06, 0x6F06
IOT_NOTE_ICCID, IOT_NOTE_DIR, IOT_NOTE_ARR = 3, 4, 7
IOT_PIN1 = "31313131FFFFFFFF"
# Clause 9.10.3 (pages 107 and 108): EF ARR '2F06''s records, one rule each, "truncated or padded with "FF...FF" as
# required according to the number of records and record size".
IOT_RULES = (
    "8001019000 800102A406830101950108 800158A40683010A950108",    # 1: READ ALWAYS, UPDATE PIN1, the rest ADM1
    "800101A406830101950108 80015AA40683010A950108",               # 2: READ PIN1, the rest ADM1
    "80015BA40683010A950108",                                      # 3: ADM1
    "800103A406830101950108 800158A40683010A950108",               # 4: READ and UPDATE PIN1
    "8001019000 80015AA40683010A950108",                           # 5: READ ALWAYS, the rest ADM1
    "8001019000 800118A40683010A950108 8001429700",                # 6: READ ALWAYS, ACTIVATE/DEACTIVATE ADM1, NEVER
    "80015EA40683010A950108",                                      # 7: the MF's, ADF's and DFs' rule
    "800101A406830101950108 800102A406830181950108 800158A40683010A950108",  # 8: UPDATE the local PIN1
)
# The Fcp members PE-IoT and PE-OPT-IoT's files are carried over with (TCA v3.4.1 clause 8.3.2).
IOT_FCP_TAKEN = {"fileDescriptor", "fileID", "dfName", "lcsi", "securityAttributesReferenced", "efFileSize",
                 "pinStatusTemplateDO", "shortEFID", "proprietaryEFInfo", "linkPath"}


def iot_note(note: int | None, entry: Entry, pix: bytes, iccid: bytes) -> bytes:
    """The content a note of Annex A 9.10.1 gives a file of `entry`'s shape, over its 'FF'."""
    body = bytearray(b"\xFF" * entry.size)
    if note == IOT_NOTE_ICCID:
        # The header's ICCID is "non-swapped as per ITU E.118"; EF ICCID has each octet's digits swapped (TS 102 221 v18.4 13.2).
        swapped = bytes(((b << 4) & 0xF0) | (b >> 4) for b in iccid)
        body[:min(len(swapped), entry.size)] = swapped[:entry.size]
    elif note == IOT_NOTE_DIR:
        aid = IOT_RID + pix
        record = bytes([0x61, 2 + len(aid), 0x4F, len(aid)]) + aid
        body[:min(len(record), entry.record_length)] = record[:entry.record_length]
    elif note == IOT_NOTE_ARR:
        for i in range(min(entry.records, len(IOT_RULES))):
            rule = bytes.fromhex(IOT_RULES[i].replace(" ", ""))[:entry.record_length]
            at = i * entry.record_length
            body[at:at + len(rule)] = rule
    else:
        raise Refused(f"a default value by note {note}, which this tool does not read")
    return bytes(body)


def table_template(name: str) -> list[dict]:
    """The rows of a template of tools/saip_templates.py (the document's own table), each with the member of the v3.4.1
    module that carries it (tools/saip_gen.py), its high update flag, its sizes and its default value."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import saip_gen
    import saip_templates

    template = next(t for t in saip_templates.all_templates() if t["name"] == name)
    saip_templates.tree(template)
    members = saip_templates.members_of(saip_gen.compiled(), saip_gen, saip_templates.ELEMENT_TYPES[name])
    saip_templates.join(template, members)
    names = {tag: member for member, tag, _optional in members}
    high = saip_templates.high_update(template["notes"], template["files"], name)
    for index, file in enumerate(template["files"]):
        file["member_name"] = names[file["member"]]
        file["high"] = index in high
        file["size_value"] = saip_templates.number(file["size"], name)
        file["records_value"] = saip_templates.number(file["records"], name)
        file["pattern"] = saip_templates.pattern(file["value"], file["size_value"], file["records_value"], file["kind"], name)
    return template["files"]


def build(der: bytes) -> Builder:
    pieces = split_elements(der)
    own = [(i, OWN_TAGS[piece[:2] if piece[0] & 0x1F == 0x1F else piece[:1]]) for i, piece in enumerate(pieces)
           if (piece[:2] if piece[0] & 0x1F == 0x1F else piece[:1]) in OWN_TAGS]
    if any(kind == "ssim" for _i, kind in own):
        # PE-SSIM's object (the SSIM's EAP-AKA' parameters of ssimParameters) has no line of the provisioning script.
        raise Refused("ssim: an SSIM is installed by the card's own interpreter only (no provisioning line for its EAP-AKA' parameters)")
    own_at = {i for i, _kind in own}
    sequence = ProfileElementSequence.from_der(b"".join(piece for i, piece in enumerate(pieces) if i not in own_at))
    builder = Builder()
    generic = 0
    pysim = iter(sequence.pe_list)
    ordered: list = []
    kinds = dict(own)
    for i, piece in enumerate(pieces):
        if i in own_at and kinds[i] == "eap":
            from pySim.esim import saip

            ordered.append(("eap", saip.asn1.decode("ProfileElement", piece)[1]))
        elif i in own_at:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            import saip_gen

            ordered.append((kinds[i], saip_gen.compiled().decode("ProfileElement", piece)[1]))
        else:
            ordered.append(next(pysim))
    # The header (clause 8.2.1): iotOptions makes the profile an IoT Minimal Profile (clause 7.5), its PIX 7 to 11 octets.
    header = next((pe for pe in ordered if not isinstance(pe, tuple) and pe.type == "header"), None)
    options = (header.decoded.get("iotOptions") if header is not None else None) or None
    pix = bytes(options["pix"]) if options is not None else b""
    iccid = bytes(header.decoded.get("iccid") or b"") if header is not None else b""
    iot = options is not None
    if iot and not 7 <= len(pix) <= 11:
        raise Refused(f"header: iotOptions with a PIX of {len(pix)} octets (7 to 11)")
    for pe in ordered:
        if isinstance(pe, tuple) and pe[0] in ("iot", "opt-iot"):
            # PE-IoT and PE-OPT-IoT in an IoT Minimal Profile only, and no PE-MF in one (clauses 7.4 and 7.5), as the card has it.
            if not iot:
                raise Refused(f"{pe[0]}: in a Full Profile (the header has no iotOptions)")
            builder.iot_element(pe[0], pe[1], pix, iccid)
            continue
        if isinstance(pe, tuple):
            builder.eap_element(pe[1])
            continue
        if iot and pe.type == "mf":
            raise Refused("mf: PE-MF in an IoT Minimal Profile (clause 7.5: the file system is defined by PE-IoT)")
        if pe.type == "genericFileManagement":
            generic += 1
            builder.generic_element(pe, generic)
        elif hasattr(pe, "files"):
            builder.template_element(pe)
        elif pe.type in ("pinCodes", "pukCodes"):
            if iot and (MF,) not in builder.entries:
                builder.mf_early = True
            if pe.type == "pinCodes":
                builder.pin_element(pe)
            else:
                builder.puk_element(pe)
        elif pe.type == "akaParameter":
            builder.aka_element(pe)
        elif pe.type == "securityDomain":
            builder.sd_element(pe)
        elif pe.type == "rfm":
            builder.rfm_element(pe)
        elif pe.type == "application":
            builder.application_element(pe)
        elif pe.type not in NOT_FILES:
            builder.skipped.append(pe.type)
            if pe.type not in ELEMENTS_WITHOUT_FILES:
                builder.pin_context = None
                builder.naa = None
    if iot and builder.iot_usim is None:
        raise Refused("header: iotOptions without PE-IoT (\"The file system shall be defined using, at least, the PE-IoT\", clause 7.5)")
    if (MF,) not in builder.entries:
        raise Refused("the package creates no MF")
    if iot:
        builder.iot_codes()
    return builder


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    try:
        builder = build(Path(sys.argv[1]).read_bytes())
    except Refused as refusal:
        print(f"upp2prov: refused: {refusal}", file=sys.stderr)
        return 1
    Path(sys.argv[2]).write_text("\n".join(builder.lines()) + "\n", encoding="ascii")
    kinds: dict[str, int] = {}
    for entry in builder.entries.values():
        key = "link" if entry.link is not None else entry.kind
        kinds[key] = kinds.get(key, 0) + 1
    keys = sum(1 for line in builder.secrets if line.startswith("aka "))
    limits = sum(1 for line in builder.secrets if line.startswith("authmax "))
    domains = sum(1 for line in builder.domain_lines if line.startswith("sd "))
    domain_keys = sum(1 for line in builder.domain_lines if line.startswith("key "))
    print("upp2prov: " + ", ".join(f"{count} {kind}" for kind, count in sorted(kinds.items())) +
          f", {len(builder.secrets) - keys - limits} PINs and PUKs, {keys} authentication keys, "
          f"{domains} security domains with {domain_keys} keys, {builder.rfm_count} RFM instances, "
          f"{len(builder.aras)} access rule applications with {sum(1 for line in builder.domain_lines if line.startswith('ararule '))} rules")
    if builder.skipped:
        print("upp2prov: profile elements not carried over: " + ", ".join(builder.skipped))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
