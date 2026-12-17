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

"""UrdOS tests: copies of a profile package without what the card does not have.

Usage: saip_edit.py <package.der> <out.der> [--without-csim] [--without-os-files] [--without-domain] [--des-as-aes] [--with-ber-tlv-file] [--name-templates <arc>.<version> ...]

A copy is made at test time from a package of the specification library and is never kept in
the tree. The edits work on the DER itself (tags and lengths), not through a decoder, so that
what the card is given owes nothing to another reader of the format:

  --without-csim     takes out the CSIM and what belongs to it: the elements csim, opt-csim and
                     cdmaParameter, the PIN codes that stand behind the CSIM's files, the RFM
                     element of the CSIM's ADF, and from the profile header the service csim and
                     the two templates of the CSIM.
  --without-os-files takes out of the optional USIM and ISIM templates the files of GBA and
                     MBMS that this build does not have (urdos/features.h): a card without them
                     skips them, and aborts when the element is mandated (TCA v3.4.1 clauses
                     9.5.2 and 9.6.2), which every GSMA test profile's optional ISIM is.
  --without-domain   takes out the security domain element and the RFM elements.
  --des-as-aes       gives every key of the security domain elements that the package has as DES
                     (key type '80') the type AES ('88'), its value and
                     everything else as they are. The GSMA test profiles
                     give the SCP80 keys of their RAM / RFM variants as
                     DES; the card takes them as triple DES, and the tests
                     that load the same keys as AES use this copy. A key of
                     a length AES does not have is refused here, never cut.
  --with-ber-tlv-file  puts a generic file management element before the end element that makes,
                     under the MF, a BER-TLV EF '2FF5' with a reserved size of 32 octets, a maximum
                     of 64 and two objects in two pieces of content: what the GSMA test profiles'
                     own BER-TLV files (empty, no maximum) leave untried.

Tag numbers are those of the format's module (ProfileElement, ProfileHeader, ServicesList) as
tools/saip_gen.py reads them.
"""
from __future__ import annotations

import pathlib
import sys

HEADER, PIN_CODES, CDMA_PARAMETER, SECURITY_DOMAIN, RFM, CSIM, OPT_CSIM = 0xA0, 0xA2, 0xA5, 0xA6, 0xA7, 0xB9, 0xBA
GENERIC_FILE_MANAGEMENT, END = 0xA1, 0xAA
SERVICES, TEMPLATES = 0xA5, 0xA6
SERVICE_CSIM = 0x83
CSIM_TEMPLATES = (bytes.fromhex("67810F01020A"), bytes.fromhex("67810F01020B"))


OPT_USIM, OPT_ISIM = 0xB4, 0xB6
# The members of PE-OPT-USIM and PE-OPT-ISIM (automatic tags) that are files of GBA or MBMS.
OS_FILES = {OPT_USIM: {55: "GBA", 56: "MBMS", 57: "MBMS", 59: "GBA", 62: "GBA"}, OPT_ISIM: {7: "GBA", 8: "GBA", 9: "GBA"}}
FEATURES = pathlib.Path(__file__).resolve().parent.parent / "core" / "include" / "urdos" / "features.h"


def length(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    octets = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(octets)]) + octets


def split(data: bytes) -> list[tuple[bytes, bytes]]:
    """The values that stand side by side in data, as (tag octets, content)."""
    found, at = [], 0
    while at < len(data):
        start = at
        at += 1
        if data[start] & 0x1F == 0x1F:
            while data[at] & 0x80:
                at += 1
            at += 1
        tag = data[start:at]
        size = data[at]
        at += 1
        if size > 0x80:
            count = size & 0x7F
            size = int.from_bytes(data[at:at + count], "big")
            at += count
        found.append((tag, data[at:at + size]))
        at += size
        if at > len(data):
            raise ValueError("a value runs past the end")
    return found


def join(parts: list[tuple[bytes, bytes]]) -> bytes:
    return b"".join(tag + length(len(content)) + content for tag, content in parts)


def rfm_adf(content: bytes) -> bytes | None:
    """The adfAID of a PE-RFM (TCA v3.4.1 clause 8.8: adfRFMAccess, automatic tags), None without one."""
    for member_tag, member in split(content):
        if member_tag == b"\x30":
            for inner_tag, inner in split(member):
                if inner_tag == b"\x80":
                    return inner
    return None


def without_csim(elements: list[tuple[bytes, bytes]], keep_its_rfm: bool = False) -> list[tuple[bytes, bytes]]:
    """The CSIM and what belongs to it: its files, its PIN codes, its CDMA parameters, the RFM instance of its ADF.

    keep_its_rfm leaves that RFM instance in, naming an ADF the package no longer makes.
    """
    dropped = b"".join(content for tag, content in elements if len(tag) == 1 and tag[0] in (CSIM, OPT_CSIM))
    kept = []
    behind_csim = False
    for tag, content in elements:
        first = tag[0] if len(tag) == 1 else None
        if first == HEADER and not kept:
            members = []
            for member_tag, member in split(content):
                if member_tag[0] == SERVICES:
                    member = join([(t, c) for t, c in split(member) if t != bytes([SERVICE_CSIM])])
                elif member_tag[0] == TEMPLATES:
                    member = join([(t, c) for t, c in split(member) if c not in CSIM_TEMPLATES])
                members.append((member_tag, member))
            kept.append((tag, join(members)))
            continue
        if first in (CSIM, OPT_CSIM):
            behind_csim = True
            continue
        if first == CDMA_PARAMETER:
            continue
        if first == RFM and not keep_its_rfm:
            adf = rfm_adf(content)
            if adf is not None and adf in dropped:
                continue
        if first == PIN_CODES and behind_csim:
            # The PIN codes of the CSIM: they stand behind its files and go to the directory those files made.
            behind_csim = False
            continue
        if first is not None and first >= 0xB0 or len(tag) > 1 or first == 0xA1:
            # Another element that makes files: PIN codes after it are its own.
            behind_csim = False
        kept.append((tag, content))
    return kept


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + length(len(value)) + value


def number_of(content: bytes) -> int | None:
    """The identification in an element's header (its 'A0', member '81'), or None."""
    for tag, value in split(content):
        if tag == bytes([HEADER]):
            for inner_tag, inner in split(value):
                if inner_tag == b"\x81":
                    return int.from_bytes(inner, "big")
    return None


def with_ber_tlv_file(elements: list[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    """
    A generic file management element (TCA v3.4.1 clause 8.3.5) before the end element, numbered one
    above every element there: filePath of the MF, then a shareable BER-TLV EF '2FF5' with record 1 of
    EF.ARR, efFileSize 32 and maximumFileSize 64 (clause 8.3.2, the File type), then the objects
    '81 03 0A0B0C' and '83 01 0D' in two fillFileContent.
    """
    number = max(n for n in (number_of(content) for _, content in elements) if n is not None) + 1
    header = tlv(HEADER, tlv(0x81, number.to_bytes(2 if number > 0x7F else 1, "big")))
    fcp = tlv(0x62, bytes.fromhex("82027921 83022FF5 8B0101 800120") + tlv(0xA5, bytes.fromhex("860140")))
    command = tlv(0x30, bytes.fromhex("8000") + fcp + tlv(0x81, bytes.fromhex("81030A0B0C")) + tlv(0x81, bytes.fromhex("83010D")))
    end = next(i for i, (tag, _) in enumerate(elements) if tag == bytes([END]))
    return elements[:end] + [(bytes([GENERIC_FILE_MANAGEMENT]), header + tlv(0xA1, command))] + elements[end:]


def lacking() -> set[str]:
    """The services of OS_FILES this build does not have, by its switches."""
    import re

    text = FEATURES.read_text(encoding="utf-8")
    out = set()
    for service, switch in (("GBA", "URDOS_HAS_AKA_GBA"), ("MBMS", "URDOS_HAS_AKA_MBMS")):
        m = re.search(rf"^#define {switch} ([01])\b", text, re.M)
        if m is None:
            raise SystemExit(f"saip_edit: {switch} not found in {FEATURES}")
        if m.group(1) == "0":
            out.add(service)
    return out


def member_number(tag: bytes) -> int | None:
    """The number of a context-specific tag, one or two octets."""
    if len(tag) == 1 and tag[0] & 0xC0 == 0x80 and tag[0] & 0x1F != 0x1F:
        return tag[0] & 0x1F
    if len(tag) == 2 and tag[0] & 0xC0 == 0x80 and tag[0] & 0x1F == 0x1F and tag[1] < 0x80:
        return tag[1]
    return None


def without_os_files(elements: list[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    """The files of GBA and MBMS this build lacks, out of the optional USIM and ISIM templates."""
    gone = lacking()
    kept = []
    for tag, content in elements:
        files = OS_FILES.get(tag[0]) if len(tag) == 1 else None
        if files:
            content = join([(t, c) for t, c in split(content) if files.get(member_number(t)) not in gone])
        kept.append((tag, content))
    return kept


def without_domain(elements: list[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    return [(tag, content) for tag, content in elements if not (len(tag) == 1 and tag[0] in (SECURITY_DOMAIN, RFM))]


DES_TYPE, AES_TYPE = 0x80, 0x88


def des_as_aes_in(content: bytes) -> tuple[bytes, int]:
    """The TLVs of `content` with every KeyComponent (a SEQUENCE whose first member is keyType [0] and whose second is
    keyData [6], TCA v3.4.1 clause 8.6.3) of type DES given type AES; and how many were. Constructed values are walked
    whole, so no octet is matched outside a KeyComponent's own keyType."""
    out, changed = [], 0
    for tag, value in split(content):
        if tag[0] & 0x20:
            members = split(value)
            if (tag == b"\x30" and len(members) >= 2 and members[0][0] == b"\x80" and members[0][1] == bytes([DES_TYPE])
                    and members[1][0] == b"\x86"):
                if len(members[1][1]) not in (16, 24, 32):
                    raise ValueError(f"a DES key of {len(members[1][1])} octets has no AES length")
                members[0] = (b"\x80", bytes([AES_TYPE]))
                value, changed = join(members), changed + 1
            else:
                value, more = des_as_aes_in(value)
                changed += more
        out.append((tag, value))
    return join(out), changed


def des_as_single_des_in(content: bytes, octets: int) -> tuple[bytes, int]:
    """The TLVs of `content` with the keyData of every KeyComponent of type DES made single DES: its first eight octets,
    given `octets` long by repeating them (8, 16 or 24); and how many were. Walked as des_as_aes_in walks."""
    out, changed = [], 0
    for tag, value in split(content):
        if tag[0] & 0x20:
            members = split(value)
            if (tag == b"\x30" and len(members) >= 2 and members[0][0] == b"\x80" and members[0][1] == bytes([DES_TYPE])
                    and members[1][0] == b"\x86"):
                members[1] = (b"\x86", members[1][1][:8] * (octets // 8))
                value, changed = join(members), changed + 1
            else:
                value, more = des_as_single_des_in(value, octets)
                changed += more
        out.append((tag, value))
    return join(out), changed


def des_as_single_des(elements: list[tuple[bytes, bytes]], octets: int = 16) -> list[tuple[bytes, bytes]]:
    """The security domain elements with their DES keys made single DES (a key of 8 octets, or one whose 8-octet keys are
    all the same): refused at 8 octets, left out by the card at 16 and 24 (UX-97)."""
    kept = []
    for tag, content in elements:
        if len(tag) == 1 and tag[0] == SECURITY_DOMAIN:
            content, _ = des_as_single_des_in(content, octets)
        kept.append((tag, content))
    return kept


def des_as_aes(elements: list[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    """The security domain elements with their DES keys given the type AES (--des-as-aes)."""
    kept = []
    for tag, content in elements:
        if len(tag) == 1 and tag[0] == SECURITY_DOMAIN:
            content, _ = des_as_aes_in(content)
        kept.append((tag, content))
    return kept


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    elements = split(pathlib.Path(sys.argv[1]).read_bytes())
    before = len(elements)
    if "--without-csim" in sys.argv[3:]:
        elements = without_csim(elements)
    if "--without-os-files" in sys.argv[3:]:
        elements = without_os_files(elements)
    if "--without-domain" in sys.argv[3:]:
        elements = without_domain(elements)
    if "--des-as-aes" in sys.argv[3:]:
        elements = des_as_aes(elements)
    if "--with-ber-tlv-file" in sys.argv[3:]:
        elements = with_ber_tlv_file(elements)
    pathlib.Path(sys.argv[2]).write_bytes(join(elements))
    print(f"{sys.argv[2]}: {len(elements)} of {before} elements")
    return 0


if __name__ == "__main__":
    sys.exit(main())
