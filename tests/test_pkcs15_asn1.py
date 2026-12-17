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

"""UrdOS tests: every PKCS#15 file the tools write, and the Access
Rule Files of SEAC's Annex C, decoded under PKCS #15 v1.1's own ASN.1.

The module below is PKCS #15 v1.1 Annex A (pages 54 to 67) as far as these files reach it, with URL as Technical
Corrigendum 1 clause 4 replaces it (TC1 page 2), and SEAC's chapter 7 structures (GPD_SPE_013 v1.1.0.10 clauses 7.1.4 to
7.1.6, pages 77 to 81). It is decoded by asn1tools, which shares no code with tools/lwm2m_pkcs15.py, tools/seac_arf.py or
core/src/ara_arf.c; the printed examples of SEAC's Annex C (pages 90 to 103) are read from the library by this file's own
reader, not by the tool's. Only what the tools write is taken from them.

The parameterized types PKCS15Object {...}, DataObject {...}, PathOrObjects {...} and ObjectValue {...} are written out
by hand. Annex A is a module of IMPLICIT TAGS; a tag is still explicit where the tagged type is an untagged CHOICE, an
untagged open type or a dummy reference (ITU-T X.680 (02/2021) clause 31.2.7 c), page 67; X.683 clause 8.3). That gives
[7] EXPLICIT DataObjects (a CHOICE), the [1] and [2] alternatives of ObjectValue, [0] and [1] of PKCS15Object (dummy
references), and in SEAC's module aid [0] EXPLICIT (written so in clause 7.1.5), apduAccessRule [0] and nfcAccessRule [1]
(CHOICEs). Stand-ins where no file here reaches: EnvelopedData and PKCS15-OPAQUE.&Type as OCTET STRING, the DEFAULT of
DigestInfoWithDefault as OPTIONAL. What asn1tools does not enforce is checked by hand: CommonDataObjectAttributes' WITH
COMPONENTS (PKCS #15 clause 6.1.15, page 28: applicationName or applicationOID present), Path's (clause 6.1.5, page 22:
index and length both present or both absent) and DeviceAppID's SIZE (20|32) by the DODF that references it (SEAC
clause 7.1.6, page 81).

Usage: test_pkcs15_asn1.py     (exit 77 without asn1tools or without the library's SEAC pages)
"""
from __future__ import annotations

import os
import pathlib
import re
import sys

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))

import lwm2m_pkcs15 as lw  # noqa: E402
import seac_arf as seac  # noqa: E402

try:
    import asn1tools
except ImportError:
    print("asn1tools is not installed")
    raise SystemExit(77)

LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
SEAC_PAGES = LIBRARY / "GPD_SE_Access_Control_v1.1.0.10_PublicRvw/pages"

MODULE = r'''
P15 DEFINITIONS IMPLICIT TAGS ::= BEGIN
-- PKCS #15 v1.1 Annex A, page 55: Identifier, Label; page 56: Path, ObjectValue, PathOrObjects, CommonObjectAttributes
Identifier ::= OCTET STRING (SIZE (0..255))
Label ::= UTF8String (SIZE (0..255))
Path ::= SEQUENCE { path OCTET STRING, index INTEGER (0..65535) OPTIONAL, length [0] INTEGER (0..65535) OPTIONAL }
AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters NULL OPTIONAL }
DigestInfoWithDefault ::= SEQUENCE { digestAlg AlgorithmIdentifier OPTIONAL, digest OCTET STRING (SIZE (8..128)) }
-- TC1 clause 4 (TC1 page 2)
URL ::= CHOICE { url CHOICE { printable PrintableString, ia5 IA5String }, urlWithDigest [3] SEQUENCE { url IA5String, digest DigestInfoWithDefault } }
ReferencedValue ::= CHOICE { path Path, url URL }
ObjectValue ::= CHOICE { indirect ReferencedValue, direct [0] EXPLICIT OCTET STRING, indirect-protected [1] EXPLICIT ReferencedValue, direct-protected [2] EXPLICIT OCTET STRING }
-- page 57
CommonObjectFlags ::= BIT STRING { private (0), modifiable (1) }
AccessMode ::= BIT STRING { read (0), update (1), execute (2) }
SecurityCondition ::= CHOICE { authId Identifier, not [0] EXPLICIT SecurityCondition, and [1] SEQUENCE SIZE (2..255) OF SecurityCondition, or [2] SEQUENCE SIZE (2..255) OF SecurityCondition, ... }
AccessControlRule ::= SEQUENCE { accessMode AccessMode, securityCondition SecurityCondition, ... }
CommonObjectAttributes ::= SEQUENCE { label Label OPTIONAL, flags CommonObjectFlags OPTIONAL, authId Identifier OPTIONAL, ..., userConsent INTEGER (1..15) OPTIONAL, accessControlRules SEQUENCE SIZE (1..MAX) OF AccessControlRule OPTIONAL }
-- page 58 (its WITH COMPONENTS checked by hand)
CommonDataObjectAttributes ::= SEQUENCE { applicationName Label OPTIONAL, applicationOID OBJECT IDENTIFIER OPTIONAL, ... }
-- pages 62 and 63: OidDO, DataType, DataObject {..} = PKCS15Object {CommonDataObjectAttributes, NULL, ..}
OidDO ::= SEQUENCE { id OBJECT IDENTIFIER, value ObjectValue }
DataObjectOid ::= SEQUENCE { commonObjectAttributes CommonObjectAttributes, classAttributes CommonDataObjectAttributes, subClassAttributes [0] EXPLICIT NULL OPTIONAL, typeAttributes [1] EXPLICIT OidDO }
DataObjectOpaque ::= SEQUENCE { commonObjectAttributes CommonObjectAttributes, classAttributes CommonDataObjectAttributes, subClassAttributes [0] EXPLICIT NULL OPTIONAL, typeAttributes [1] EXPLICIT ObjectValue }
DataType ::= CHOICE { opaqueDO DataObjectOpaque, externalIDO [0] DataObjectOpaque, oidDO [1] DataObjectOid, ... }
-- page 56 PathOrObjects {DataType}; pages 58 and 59 PKCS15Objects (the others' objects as OCTET STRING)
DataObjects ::= CHOICE { path Path, objects [0] SEQUENCE OF DataType, ..., indirect-protected [1] EXPLICIT ReferencedValue, direct-protected [2] EXPLICIT OCTET STRING }
OtherObjects ::= CHOICE { path Path, objects [0] SEQUENCE OF OCTET STRING }
PKCS15Objects ::= CHOICE { privateKeys [0] EXPLICIT OtherObjects, publicKeys [1] EXPLICIT OtherObjects, trustedPublicKeys [2] EXPLICIT OtherObjects, secretKeys [3] EXPLICIT OtherObjects, certificates [4] EXPLICIT OtherObjects, trustedCertificates [5] EXPLICIT OtherObjects, usefulCertificates [6] EXPLICIT OtherObjects, dataObjects [7] EXPLICIT DataObjects, authObjects [8] EXPLICIT OtherObjects, ... }
-- page 67
DDO ::= SEQUENCE { oid OBJECT IDENTIFIER, odfPath Path OPTIONAL, tokenInfoPath [0] Path OPTIONAL, unusedPath [1] Path OPTIONAL, ... }
DIRRecord ::= [APPLICATION 1] SEQUENCE { aid [APPLICATION 15] OCTET STRING, label [APPLICATION 16] UTF8String OPTIONAL, path [APPLICATION 17] OCTET STRING, ddo [APPLICATION 19] DDO OPTIONAL }
-- SEAC clauses 7.1.4 to 7.1.6 (pages 77 to 81); DeviceAppID SIZE (20|32) by hand; clause 7.2's "apduFilters [1]APDUFilter"
-- (page 84) is taken as clause 7.1.6's SEQUENCE OF (page 81), as Annex C.3 codes it (page 98)
AccessControlMainFile ::= SEQUENCE { refreshTag OCTET STRING (SIZE (8)), rulesFile Path }
Target ::= CHOICE { aid [0] EXPLICIT OCTET STRING, default [1] NULL, others [2] NULL }
Rule ::= SEQUENCE { target Target, conditionsFile Path }
Condition ::= SEQUENCE { deviceAppID OCTET STRING OPTIONAL, accessRules [0] AccessRules OPTIONAL }
AccessRules ::= SEQUENCE OF AccessRule
AccessRule ::= CHOICE { apduAccessRule [0] EXPLICIT APDUAccessRule, nfcAccessRule [1] EXPLICIT NFCAccessRule }
APDUAccessRule ::= CHOICE { apduPermission [0] BOOLEAN, apduFilters [1] APDUFilters }
APDUFilters ::= SEQUENCE OF OCTET STRING (SIZE (8))
NFCAccessRule ::= CHOICE { nfcPermission [0] BOOLEAN }
END
'''

OID_DODF = {"1.2.840.114283.200.1.1": 20, "1.2.840.114283.200.1.2": 32}  # SEAC clause 7.1.3 (page 76), 7.1.6 (page 81)
# The DIR record of tests/test_ara.c's test of DDO.odfPath (test_arf_ddo): aid, label "P15", path 3F00/7F50, ddo { oid
# 1.3.6.1.4.1.32473.1 (RFC 5612's enterprise number for documentation), odfPath '5155' } (PKCS #15 clause 5.4.1, page
# 11). The same octets are in that test.
DIR_WITH_DDO = bytes.fromhex("612C" "4F0CA000000063504B43532D3135" "5003503135" "51043F007F50" "7311" "06092B0601040181FD5901" "300404025155")
# The Path with index and length of tests/test_ara.c's test of a segment (test_arf_ddo): '4310', index 10, length 14.
PATH_SEGMENT = bytes.fromhex("300A040243100201 0A80010E".replace(" ", ""))

failures = 0


def check(cond: bool, what: str) -> None:
    global failures
    if not cond:
        failures += 1
        print("FAILED", what)


def decode(spec, typ: str, data: bytes):
    try:
        return spec.decode(typ, data, check_constraints=True)
    except Exception as e:  # noqa: BLE001 (asn1tools raises several kinds)
        return e


def ok(r) -> bool:
    return not isinstance(r, Exception)


def common_data_ok(ca: dict) -> bool:
    """PKCS #15 clause 6.1.15: WITH COMPONENTS {..., applicationName PRESENT} | {..., applicationOID PRESENT}."""
    return "applicationName" in ca or "applicationOID" in ca


def path_ok(p: dict) -> bool:
    """Clause 6.1.5: index and length both present or both absent."""
    return ("index" in p) == ("length" in p)


def elements(data: bytes) -> list[bytes]:
    """A file's top-level TLVs; 'FF' only as padding to the end (SEAC clause 7.1.1)."""
    out, i = [], 0
    while i < len(data):
        if data[i] == 0xFF:
            if set(data[i:]) != {0xFF}:
                raise ValueError("padding that is not only 'FF'")
            break
        if i + 2 > len(data):
            raise ValueError("a header past the file")
        n, j = data[i + 1], i + 2
        if n & 0x80:
            k = n & 0x7F
            n, j = int.from_bytes(data[j:j + k], "big"), j + k
        if j + n > len(data):
            raise ValueError(f"a length past the file at {i}")
        out.append(data[i:j + n])
        i = j + n
    return out


def annex_c(pages: pathlib.Path) -> dict[str, dict[str, bytes]]:
    """Pages 90 to 103: each "binary coding" block under its example and the path its heading gives ("(empty file)": empty).
    The line numbers the converter keeps at the left are dropped first."""
    out: dict[str, dict[str, bytes]] = {}
    example = path = None
    block: bytearray | None = None
    for number in range(90, 104):
        for raw in (pages / f"page-{number:03d}.md").read_text(encoding="utf-8").splitlines():
            line = re.sub(r"^\s*\d+(\s+|$)", "", raw).strip()
            if block is not None:
                if re.fullmatch(r"[0-9A-F]{2}(?: +[0-9A-F]{2})*", line):
                    block += bytes.fromhex(line)
                    continue
                if line == "(empty file)":
                    out[example][path] = b""
                    block = None
                    continue
                if not line or not re.match(r"[A-Za-z]", line) or "Copyright" in line or "Public Review" in line or \
                        line.startswith(("Secure Element Access Control", "This document", "restriction", "GlobalPlatform", "with the License")):
                    continue
                if block:
                    out[example][path] = bytes(block)
                block = None
            m = re.match(r"C\.(\d) +\w+ Example", line)
            if m:
                example = "C." + m.group(1)
                out[example] = {}
                continue
            m = re.match(r"(?:EF DIR|ODF|DODF(?:\(\d\))?|EF AC\w+(?:\(\d\))?)\s*:\s*(3F00/[0-9A-F/]+)", line)
            if m:
                path = m.group(1)
                continue
            if line.lower().startswith("binary coding"):
                block = bytearray()
    if block:
        out[example][path] = bytes(block)
    return out


def walk(spec, label: str, files: dict[str, bytes], bad: list[str]) -> int:
    """EF DIR -> ODF -> DODF(s) -> ACMF -> ACRF -> ACCF, each file decoded and each Path followed below 3F00/7F50 (SEAC
    clause 7.1: paths relative to the PKCS#15 directory). Returns the number of files decoded; a file that does not decode
    goes to `bad` as "<label> <fid>"."""
    count = 0

    def fid(p: dict) -> str:
        check(path_ok(p) and len(p["path"]) == 2, f"{label}: a Path of one file identifier, index and length absent")
        return p["path"].hex().upper()

    d = decode(spec, "DIRRecord", files["3F00/2F00"])
    check(ok(d) and d["aid"] == bytes.fromhex("A000000063504B43532D3135") and d["path"] == bytes.fromhex("3F007F50"), f"{label}: EF DIR record")
    count += 1
    odf = [decode(spec, "PKCS15Objects", e) for e in elements(files["3F00/7F50/5031"])]
    check(all(ok(o) and o[0] == "dataObjects" and o[1][0] == "path" for o in odf), f"{label}: ODF")
    count += 1
    for _kind, (_choice, dodf_path) in odf:
        dodf = fid(dodf_path)
        entries = [decode(spec, "DataType", e) for e in elements(files["3F00/7F50/" + dodf])]
        count += len(entries)
        check(all(ok(e) and e[0] == "oidDO" and common_data_ok(e[1]["classAttributes"]) for e in entries), f"{label}: DODF {dodf}")
        for _k, entry in entries:
            oid, value = entry["typeAttributes"]["id"], entry["typeAttributes"]["value"]
            check(oid in OID_DODF and value[0] == "indirect" and value[1][0] == "path", f"{label}: DODF {dodf} oidDO")
            acmf_fid = fid(value[1][1])
            acmf = [decode(spec, "AccessControlMainFile", x) for x in elements(files["3F00/7F50/" + acmf_fid])]
            count += 1
            check(len(acmf) == 1 and ok(acmf[0]), f"{label}: ACMF {acmf_fid}")
            acrf_fid = fid(acmf[0]["rulesFile"])
            rules = [decode(spec, "Rule", x) for x in elements(files["3F00/7F50/" + acrf_fid])]
            count += 1
            check(all(ok(r) for r in rules), f"{label}: ACRF {acrf_fid}")
            for r in rules:
                accf = fid(r["conditionsFile"])
                try:
                    conditions = [decode(spec, "Condition", x) for x in elements(files["3F00/7F50/" + accf])]
                except ValueError:
                    conditions = [ValueError("does not split into elements")]
                count += 1
                fine = all(ok(c) for c in conditions) and all(len(c.get("deviceAppID", b"\0" * OID_DODF[oid])) == OID_DODF[oid] for c in conditions)
                fine = fine and all(len({a[0] for a in c.get("accessRules", [])}) == len(c.get("accessRules", [])) for c in conditions)
                if not fine:
                    bad.append(f"{label} {accf}")
    return count


def main() -> int:
    if not SEAC_PAGES.is_dir():
        print(f"the library's SEAC pages are not at {SEAC_PAGES}")
        return 77
    spec = asn1tools.compile_string(MODULE, "der")

    # ---- A. the decoder itself: the two tags X.680 31.2.7 c) makes explicit are what the examples encode ----
    implicit_type = asn1tools.compile_string(MODULE.replace("typeAttributes [1] EXPLICIT OidDO", "typeAttributes [1] OidDO"), "der")
    check(ok(decode(spec, "DataType", lw.DODF_EXAMPLE)), "LwM2M V1.2.2 G.3.3's DODF example decodes")
    check(not ok(decode(implicit_type, "DataType", lw.DODF_EXAMPLE)), "with typeAttributes [1] implicit the example does not decode")
    implicit_rules = asn1tools.compile_string(MODULE.replace("[0] EXPLICIT APDUAccessRule", "[0] IMPLICIT APDUAccessRule"), "der")
    filters = seac.condition(b"\x22" * 20, apdu=[bytes.fromhex("80F20000FFFFFFFF")])
    check(ok(decode(spec, "Condition", filters)) and not ok(decode(implicit_rules, "Condition", filters)), "apduAccessRule [0] explicit (a CHOICE)")

    # ---- B. LwM2M Core V1.2.2 Appendix G (tools/lwm2m_pkcs15.py) ----
    r = decode(spec, "DIRRecord", lw.dir_record(bytes.fromhex("3F007F50")))
    check(ok(r) and r["aid"] == lw.PKCS15_AID and r.get("label") == "BOOTSTRAP" and "ddo" not in r, "EF DIR record (tool)")
    check(ok(r) and spec.encode("DIRRecord", r) == lw.DIR_EXAMPLE_CORRECTED, "EF DIR record re-encoded: the corrected example")
    check(not ok(decode(spec, "DIRRecord", lw.DIR_EXAMPLE_AS_PRINTED)), "EF DIR example as printed ('61 22', '50 08') does not decode")
    check(decode(spec, "PKCS15Objects", lw.odf()) == ("dataObjects", ("path", {"path": bytes.fromhex("6430")})), "ODF record (tool)")
    check(lw.odf() == lw.ODF_EXAMPLE, "ODF record == G.3.2's example")
    r = decode(spec, "DataType", lw.dodf())
    check(ok(r) and r[0] == "oidDO" and r[1]["classAttributes"] == {"applicationName": "LwM2M Bootstrap"} and common_data_ok(r[1]["classAttributes"]),
          "DODF entry (tool): applicationName")
    check(ok(r) and r[1]["typeAttributes"]["id"] == "2.23.43.9.1" and r[1]["typeAttributes"]["value"] == ("indirect", ("path", {"path": bytes.fromhex("6432")})),
          "DODF entry: OidDO 2.23.43.9.1, indirect Path '6432'")
    check(lw.dodf() == lw.DODF_EXAMPLE, "DODF entry == G.3.3's V1.2.2 example")
    # V1.0.2 page 132's example wraps the OID TLV twice: it decodes, but to another OID.
    v102 = bytes.fromhex("A1273000301 10C0F4C774D324D20426F6F747374726170A110300E06060604672B0901300404026432".replace(" ", ""))
    r = decode(spec, "DataType", v102)
    check(ok(r) and r[1]["typeAttributes"]["id"] != "2.23.43.9.1", "V1.0.2's DODF example decodes to another OID")
    # Clause 6.1.15 asks for applicationName or applicationOID; the tool refuses neither, and writes the OID when given.
    try:
        lw.dodf(application_name=None)
        check(False, "dodf(application_name=None) without an applicationOID is refused (clause 6.1.15)")
    except ValueError:
        pass
    for name, app_oid in ((None, lw.LWM2M_BOOTSTRAP_OID), ("LwM2M Bootstrap", lw.LWM2M_BOOTSTRAP_OID)):
        r = decode(spec, "DataType", lw.dodf(application_name=name, application_oid=app_oid))
        want = {"applicationOID": "2.23.43.9.1"} if name is None else {"applicationName": name, "applicationOID": "2.23.43.9.1"}
        check(ok(r) and r[1]["classAttributes"] == want and common_data_ok(r[1]["classAttributes"]), f"dodf({name!r}, applicationOID): {want}")
    # dir_record(ddo=...) takes the DDO's contents and tags them '73' (DDO is a constructed [APPLICATION 19]): asn1tools'
    # own encoding of the record with a DDO is what the tool writes from the contents of asn1tools' DDO.
    ddo = {"oid": "2.23.43.9", "odfPath": {"path": bytes.fromhex("5031")}}
    whole = spec.encode("DIRRecord", {"aid": lw.PKCS15_AID, "label": "BOOTSTRAP", "path": bytes.fromhex("3F007F50"), "ddo": ddo})
    contents = spec.encode("DDO", ddo)[2:]
    check(lw.dir_record(bytes.fromhex("3F007F50"), ddo=contents) == whole, "dir_record(ddo=<DDO's contents>) == asn1tools' DIRRecord")
    check(not ok(decode(spec, "DIRRecord", lw.dir_record(bytes.fromhex("3F007F50"), ddo=spec.encode("DDO", ddo)))),
          "dir_record(ddo=<a DDO with its own '30'>) does not decode")
    # The record tests/test_ara.c puts in EF DIR to move the ODF.
    r = decode(spec, "DIRRecord", DIR_WITH_DDO)
    check(ok(r) and r["ddo"] == {"oid": "1.3.6.1.4.1.32473.1", "odfPath": {"path": bytes.fromhex("5155")}}, "tests/test_ara.c's EF DIR record with a DDO")

    # ---- C. SEAC Annex C as printed (this file's reader) ----
    printed = annex_c(SEAC_PAGES)
    check(sorted(printed) == ["C.1", "C.2", "C.3", "C.4"], "four examples in Annex C")
    check(printed == seac.read_annex_c(SEAC_PAGES), "this reader and tools/seac_arf.py's read the same octets")
    bad: list[str] = []
    total = sum(walk(spec, "printed " + name, files, bad) for name, files in printed.items())
    # C.4's DODF(2) conditions print '30 16' / '30 35' around a 32-octet DeviceAppID (SEAC A535): exactly these three.
    check(bad == ["printed C.4 4390", "printed C.4 4391", "printed C.4 4392"], f"the printed ACCFs that do not decode: {bad}")
    check(total >= 45, f"{total} files of Annex C decoded")

    # ---- D. what tools/seac_arf.py writes: the four examples and the Table 7-4 set ----
    built = seac.examples()
    built["T.74"] = seac.defaults()
    bad = []
    total = sum(walk(spec, "writer " + name, files, bad) for name, files in built.items())
    check(bad == [] and total >= 56, f"tools/seac_arf.py's files decode ({total}), none refused: {bad}")
    for name, files in built.items():
        for where, octets in files.items():
            if where.endswith(("/5207", "/5217")):
                for e in elements(octets):
                    check(common_data_ok(decode(spec, "DataType", e)[1]["classAttributes"]), f"{name} {where}: clause 6.1.15")

    # ---- E. Path with index and length (clause 6.1.5; F7) ----
    for index, size in ((0, 0), (127, 1), (128, 255), (255, 256), (32768, 65535), (65535, 65535)):
        r = decode(spec, "Path", seac.path(b"\x43\x10", index, size))
        check(ok(r) and r.get("index") == index and r.get("length") == size and path_ok(r), f"Path index={index} length={size}")
    for index, size in ((65536, 1), (1, 65536), (-1, 1), (1, -1)):
        try:
            seac.path(b"\x43\x10", index, size)
            check(False, f"seac_arf.path(index={index}, length={size}) refused (INTEGER (0..65535))")
        except ValueError:
            pass
    for index, size in ((5, None), (None, 5)):
        try:
            seac.path(b"\x43\x10", index, size)
            check(False, f"seac_arf.path(index={index}, length={size}) refused (both or neither)")
        except ValueError:
            pass
    r = decode(spec, "Path", PATH_SEGMENT)
    check(ok(r) and r == {"path": bytes.fromhex("4310"), "index": 10, "length": 14} and PATH_SEGMENT == seac.path(b"\x43\x10", 10, 14),
          "tests/test_ara.c's Path of a segment")
    lone = decode(spec, "Path", bytes.fromhex("3007040243100201 0A".replace(" ", "")))
    check(ok(lone) and not path_ok(lone), "a Path with index alone decodes under asn1tools and fails clause 6.1.5's constraint by hand")

    # ---- F. the decoder's boundaries ----
    for broken in (b"", b"\xA1", b"\xA1\x82\x01", lw.dodf()[:-1], bytes([0xA1, 0x7F]) + lw.dodf()[2:]):
        check(not ok(decode(spec, "DataType", broken)), f"refused: {broken.hex()}")

    print(f"PKCS#15 files under PKCS #15 v1.1's ASN.1: {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
