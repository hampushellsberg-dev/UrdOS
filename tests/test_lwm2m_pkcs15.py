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

"""UrdOS tests: the PKCS#15 files of the LwM2M Bootstrap data (tools/lwm2m_pkcs15.py) decoded by asn1tools, which shares
no code with the tool, on a module written from OMA-TS-LightweightM2M_Core-V1_2_2-20240613-A Appendix G's own text
(pages 143 to 146): G.3.1's DIRecord as printed there, G.3.3's Path as printed there, and the oidDO entry
"PKCS15Object {CommonDataObjectAttributes, NULL, OidDO}" with the tags of the examples ('A1' the entry, '30' its common
object and common data object attributes, 'A1' its type attributes; G.3.2's '[7]' for the ODF's record). Where the
appendix's text and PKCS #15 v1.1 differ, the module takes PKCS #15's: the ddo is a DDO (clause 5.4.1, page 11), a
constructed '73', and CommonDataObjectAttributes carries applicationName or applicationOID, one of them present (clause
6.1.15, page 28). tests/test_pkcs15_asn1.py decodes the same files under PKCS #15's whole ASN.1. Then the decoder is
called with nothing, one octet, a cut header and an over-claiming length, and the bootstrap data's header and versions
are read back by hand.

Exit 77 when asn1tools is not installed (meson's skip).
"""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import lwm2m_pkcs15 as tool  # noqa: E402

try:
    import asn1tools
except ImportError:
    print("asn1tools is not installed")
    raise SystemExit(77)

MODULE = """
LwM2M-Bootstrap-Files DEFINITIONS IMPLICIT TAGS ::= BEGIN
-- G.3.1
DIRecord ::= [APPLICATION 1] SEQUENCE {
    aid   [APPLICATION 15] OCTET STRING,
    label [APPLICATION 16] UTF8String OPTIONAL,
    path  [APPLICATION 17] OCTET STRING,
    ddo   [APPLICATION 19] DDO OPTIONAL
}
-- PKCS #15 v1.1 clause 5.4.1 (page 11)
DDO ::= SEQUENCE { oid OBJECT IDENTIFIER, odfPath Path OPTIONAL, tokenInfoPath [0] Path OPTIONAL, unusedPath [1] Path OPTIONAL }
-- G.3.3
Path ::= SEQUENCE {
    path   OCTET STRING,
    index  INTEGER (0..65535) OPTIONAL,
    length [0] INTEGER (0..65535) OPTIONAL
}
-- G.3.2: the ODF's record of the DODF, as its example tags it ('A7' around the Path's '30')
ODFRecord ::= CHOICE { dataObjects [7] EXPLICIT Path }
-- G.3.3: the DODF's oidDO entry, PKCS15Object {CommonDataObjectAttributes, NULL, OidDO}, as its example tags it
-- ('A1' in place of the entry's '30', 'A1' around the OidDO's '30')
DODFRecord ::= CHOICE { oidDO [1] OidDOObject }
OidDOObject ::= SEQUENCE {
    commonObjectAttributes SEQUENCE { },
    classAttributes        CommonDataObjectAttributes,
    typeAttributes         [1] EXPLICIT OidDO
}
-- PKCS #15 v1.1 clause 6.1.15 (page 28): one of the two present, checked by hand below
CommonDataObjectAttributes ::= SEQUENCE { applicationName UTF8String OPTIONAL, applicationOID OBJECT IDENTIFIER OPTIONAL }
OidDO ::= SEQUENCE { id OBJECT IDENTIFIER, value Path }
END
"""


def main() -> int:
    spec = asn1tools.compile_string(MODULE, "der")
    failures = 0

    def check(cond: bool, what: str) -> None:
        nonlocal failures
        if not cond:
            failures += 1
            print("FAILED", what)

    record = spec.decode("DIRecord", tool.dir_record(bytes.fromhex("3F007F50")))
    check(record["aid"] == tool.PKCS15_AID and record["label"] == "BOOTSTRAP" and record["path"] == bytes.fromhex("3F007F50"), "DIRecord")
    check(spec.encode("DIRecord", record) == tool.DIR_EXAMPLE_CORRECTED, "DIRecord re-encoded is the corrected example")
    try:
        spec.decode("DIRecord", tool.DIR_EXAMPLE_AS_PRINTED)
        check(False, "the printed EF DIR example does not decode")
    except Exception:
        pass
    odf = spec.decode("ODFRecord", tool.odf())
    check(odf == ("dataObjects", {"path": bytes.fromhex("6430")}), "ODF record")
    for octets in (tool.dodf(), tool.DODF_EXAMPLE):
        kind, entry = spec.decode("DODFRecord", octets)
        check(kind == "oidDO" and entry["classAttributes"].get("applicationName") == "LwM2M Bootstrap", "DODF name")
        check(entry["typeAttributes"]["id"] == "2.23.43.9.1" and entry["typeAttributes"]["value"]["path"] == bytes.fromhex("6432"), "DODF OidDO")
    check(spec.encode("DODFRecord", spec.decode("DODFRecord", tool.DODF_EXAMPLE)) == tool.DODF_EXAMPLE, "DODF round trip")
    # Clause 6.1.15: no entry without applicationName and applicationOID; with the OID alone it is written and read back.
    try:
        tool.dodf(application_name=None)
        check(False, "dodf(application_name=None) refused")
    except ValueError:
        pass
    kind, entry = spec.decode("DODFRecord", tool.dodf(application_name=None, application_oid=tool.LWM2M_BOOTSTRAP_OID))
    check(entry["classAttributes"] == {"applicationOID": "2.23.43.9.1"}, "DODF with applicationOID alone")
    # A DDO in the EF DIR record (clause 5.4.1): '73' around the DDO's contents, read back as a DDO.
    ddo = {"oid": "2.23.43.9", "odfPath": {"path": bytes.fromhex("5031")}}
    record = spec.decode("DIRecord", tool.dir_record(bytes.fromhex("3F007F50"), ddo=spec.encode("DDO", ddo)[2:]))
    check(record.get("ddo") == ddo, "DIRecord with a DDO")
    # The decoder's boundaries: nothing, one octet, a cut header, an over-claiming length.
    for bad in (b"", b"\xA1", b"\xA1\x82\x01", tool.dodf()[:-1], bytes([0xA1, 0x7F]) + tool.dodf()[2:]):
        try:
            spec.decode("DODFRecord", bad)
            check(False, f"refused: {bad.hex()}")
        except Exception:
            pass
    # G.3.4 by hand: the count, the size, then per object its ID, version and length.
    data = tool.bootstrap_data([(0, (1, 0), b"\x08\x00\x03\xC1\x01\x05"), (1, (1, 1), b"\xC1\x00\x2A"), (3, (2, 5), b"")])
    check(data[:2] == b"\x00\x03" and int.from_bytes(data[2:4], "big") == len(data) - 4, "bootstrap header")
    at, seen = 4, []
    while at < len(data):
        object_id = int.from_bytes(data[at:at + 2], "big")
        version = (1, 0) if data[at + 2] == 0 else (data[at + 2], data[at + 3])
        at += 3 if data[at + 2] == 0 else 4
        n = int.from_bytes(data[at:at + 2], "big")
        seen.append((object_id, version, data[at + 2:at + 2 + n]))
        at += 2 + n
    check(seen == [(0, (1, 0), b"\x08\x00\x03\xC1\x01\x05"), (1, (1, 1), b"\xC1\x00\x2A"), (3, (2, 5), b"")], "bootstrap objects")
    for bad_version in ((0, 1), (256, 0), (1, 256)):
        try:
            tool.object_version(bad_version)
            check(False, f"version {bad_version} refused")
        except ValueError:
            pass
    check(tool.check() == 0, "the tool's own check")
    print(f"LwM2M PKCS#15 files decoded by asn1tools: {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
