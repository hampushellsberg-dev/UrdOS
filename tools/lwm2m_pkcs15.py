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

"""UrdOS: the files of the LwM2M Bootstrap data on the card (OMA-TS-LightweightM2M_Core-V1_2_2-20240613-A Appendix G,
pages 142 to 146; V1.0.2 Appendix G, pages 129 to 133), written for an image: the record of EF DIR, EF ODF, EF
DODF-bootstrap and EF LwM2M_Bootstrap.

Every length is computed (DER, X.690 clause 8.1.3), never copied
from the pages' examples, which disagree with themselves:
- G.3.1's EF DIR example "61 22 / 4F 0C ... / 50 08 42 4F 4F 54 53 54 52 41 50 / 51 04 3F 00 7F 50" (both releases)
  has a label of nine octets under '08' and contents of 31 octets under '22': this tool writes '61 1F' and '50 09';
- V1.0.2's DODF example wraps the OID twice; V1.2.2's, "A1 25 30 00 30 11 0C 0F ... A1 0E 30 0C 06 04 67 2B 09 01 30 04
  04 02 64 32", is what this tool writes for the same values (its --check holds it);
- G.1 names '6030' the DODF's default where G.3.2 and G.3.3 name '6430': '6430' is written. The
structures are PKCS #15 v1.1's, the document the appendix is "based on" (in the library): DIRRecord
clause 5.4.1 (page 11), Path clause 6.1.5 (page 22), CommonDataObjectAttributes clause 6.1.15 (page
28), PKCS15Objects clause 6.2 (page 29), DataType and OidDO clause 6.7.1 (page 42), Annex A (pages
54 to 67). tests/test_pkcs15_asn1.py decodes what this tool writes under that ASN.1 with asn1tools.

Usage: lwm2m_pkcs15.py --check     the examples held (tests/test_lwm2m_pkcs15.py decodes what it writes)
"""
from __future__ import annotations

import sys

PKCS15_AID = bytes.fromhex("A000000063504B43532D3135")  # Core V1.2.2 G.2.1 step 1
LWM2M_BOOTSTRAP_OID = (2, 23, 43, 9, 1)  # G.3.3: {joint-iso-itu-t(2) international-organizations(23) oma(43) oma-lwm2m(9) lwm2m_bootstrap(1)}
ODF_FID, DODF_FID, BOOTSTRAP_FID = 0x5031, 0x6430, 0x6432  # G.3.2, G.3.3 (and the example's path)
BOOTSTRAP_MAX = 32 * 1024  # G.3.4: "This file size is limited to 32KB"


def length(n: int) -> bytes:
    """X.690 clause 8.1.3: the definite form, short below 128, else the octets of the length after '8x'."""
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + length(len(value)) + value


def oid(arcs: tuple[int, ...]) -> bytes:
    """X.690 clause 8.19: the first two arcs as 40 x + y, then each arc in base 128."""
    out = bytearray()
    for arc in [arcs[0] * 40 + arcs[1], *arcs[2:]]:
        septets = [arc & 0x7F]
        arc >>= 7
        while arc:
            septets.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out += bytes(reversed(septets))
    return tlv(0x06, bytes(out))


def path(fids: bytes) -> bytes:
    """G.3.3: Path ::= SEQUENCE { path OCTET STRING, index ..., length [0] ... }, index and length both absent."""
    return tlv(0x30, tlv(0x04, fids))


def dir_record(path_octets: bytes, label: str | None = "BOOTSTRAP", ddo: bytes | None = None, aid: bytes = PKCS15_AID) -> bytes:
    """G.3.1: DIRecord ::= [APPLICATION 1] SEQUENCE { aid [APPLICATION 15], label [APPLICATION 16] UTF8String OPTIONAL,
    path [APPLICATION 17], ddo [APPLICATION 19] OPTIONAL }: '61' { '4F', '50', '51', '73' }.

    `ddo` is the content of '73' as PKCS #15 v1.1 clause 5.4.1 has it, and nothing else: DDO
    ::= SEQUENCE { oid, odfPath Path OPTIONAL, tokenInfoPath [0] Path OPTIONAL, unusedPath [1]
    Path OPTIONAL }, its odfPath the ODF's. G.3.1's comment, "OID & associated DODF path", is
    read as that oid and odfPath (row A600; register page UX-39): where LwM2M says less or
    other than PKCS #15, PKCS #15 decides. No LwM2M file this module makes carries a DDO."""
    body = tlv(0x4F, aid)
    if label is not None:
        body += tlv(0x50, label.encode("utf-8"))
    body += tlv(0x51, path_octets)
    if ddo is not None:
        body += tlv(0x73, ddo)
    return tlv(0x61, body)


def odf(dodf_fid: int = DODF_FID) -> bytes:
    """G.3.2: the record describing the DODF, "A7 06 30 04 04 02 64 30" in the example: '[7]' and a Path."""
    return tlv(0xA7, path(dodf_fid.to_bytes(2, "big")))


def dodf(bootstrap_fid: int = BOOTSTRAP_FID, application_name: str | None = "LwM2M Bootstrap",
         application_oid: tuple[int, ...] | None = None) -> bytes:
    """G.3.3: the oidDO entry, PKCS15Object {CommonDataObjectAttributes, NULL, OidDO}: '[1]' { common object attributes
    (empty), the common data object attributes (applicationName, applicationOID, informative), '[1]' OidDO { id, value
    Path } }. G.3.3 lets both be omitted; PKCS #15 v1.1 clause 6.1.15 (page 28) does not ("WITH COMPONENTS {...,
    applicationName PRESENT} | WITH COMPONENTS {..., applicationOID PRESENT}"), and the file is a PKCS #15 file: one of
    the two is required."""
    if application_name is None and application_oid is None:
        raise ValueError("CommonDataObjectAttributes needs applicationName or applicationOID (PKCS #15 v1.1 clause 6.1.15)")
    common_data = tlv(0x0C, application_name.encode("utf-8")) if application_name is not None else b""
    common_data += oid(application_oid) if application_oid is not None else b""
    oid_do = tlv(0x30, oid(LWM2M_BOOTSTRAP_OID) + path(bootstrap_fid.to_bytes(2, "big")))
    return tlv(0xA1, tlv(0x30, b"") + tlv(0x30, common_data) + tlv(0xA1, oid_do))


def object_version(version: tuple[int, int]) -> bytes:
    """G.3.4: IMPLICIT_VERSION '00' for 1.0 ("or the Object is defined in the LwM2M Enabler"), else MAJOR MINOR."""
    major, minor = version
    if (major, minor) == (1, 0):
        return b"\x00"
    if not 1 <= major <= 0xFF or not 0 <= minor <= 0xFF:
        raise ValueError(f"version {major}.{minor}")
    return bytes([major, minor])


def bootstrap_data(objects: list[tuple[int, tuple[int, int], bytes]]) -> bytes:
    """G.3.4: <number of objects> <size> then each <lwm2m_object_ID> <object_version> <length_of_object> <instances>,
    the instances in the TLV data format (Core V1.2.2 clause 7.5.5), big endian HWORDs."""
    collection = b"".join(
        object_id.to_bytes(2, "big") + object_version(version) + len(instances).to_bytes(2, "big") + instances
        for object_id, version, instances in objects
    )
    out = len(objects).to_bytes(2, "big") + len(collection).to_bytes(2, "big") + collection
    if len(objects) > 0xFFFF or len(collection) > 0xFFFF or len(out) > BOOTSTRAP_MAX:
        raise ValueError("more than EF LwM2M_Bootstrap holds")
    return out


# Core V1.2.2 pages 144 and 145: the examples as printed.
ODF_EXAMPLE = bytes.fromhex("A7 06 30 04 04 02 64 30")
DODF_EXAMPLE = bytes.fromhex(
    "A1 25 30 00 30 11 0C 0F 4C 77 4D 32 4D 20 42 6F 6F 74 73 74 72 61 70 A1 0E 30 0C 06 04 67 2B 09 01 30 04 04 02 64 32")
DIR_EXAMPLE_AS_PRINTED = bytes.fromhex(
    "61 22 4F 0C A0 00 00 00 63 50 4B 43 53 2D 31 35 50 08 42 4F 4F 54 53 54 52 41 50 51 04 3F 00 7F 50")
DIR_EXAMPLE_CORRECTED = bytes.fromhex(
    "61 1F 4F 0C A0 00 00 00 63 50 4B 43 53 2D 31 35 50 09 42 4F 4F 54 53 54 52 41 50 51 04 3F 00 7F 50")


def check() -> int:
    assert odf() == ODF_EXAMPLE, "G.3.2's example"
    assert dodf() == DODF_EXAMPLE, "G.3.3's example (V1.2.2)"
    assert dir_record(bytes.fromhex("3F007F50")) == DIR_EXAMPLE_CORRECTED, "G.3.1's example, corrected"
    assert DIR_EXAMPLE_AS_PRINTED != DIR_EXAMPLE_CORRECTED and len(DIR_EXAMPLE_AS_PRINTED) - 2 == 0x1F, "the printed one"
    assert oid(LWM2M_BOOTSTRAP_OID) == bytes.fromhex("06 04 67 2B 09 01"), "G.3.3: (HEX DER) 06 04 67 2B 09 01"
    assert object_version((1, 0)) == b"\x00" and object_version((2, 5)) == b"\x02\x05", "G.3.4 '%x0205 means version 2.5'"
    print("LwM2M PKCS#15 files: G.3.2 and G.3.3 examples rebuilt, G.3.1 example corrected ('61 1F', '50 09')")
    return 0


def main(argv: list[str]) -> int:
    if argv[1:2] == ["--check"]:
        return check()
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
