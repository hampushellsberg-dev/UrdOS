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

"""UrdOS: the Access Rule Files of GlobalPlatform Secure Element Access Control (GPD_SPE_013 v1.1.0.10, "SEAC",
chapter 7, pages 75 to 85), written for an image, and the examples of its Annex C (pages 90 to 103) read from the
library's copy by script.

What it writes: the record of EF DIR that references the PKCS#15 directory ('61' with '4F', '50', '51', Annex C's
"DIRRecord"), the ODF's DODF entries ('A7' and a Path), the DODF's oidDO entry ('A1' {common object attributes, common
data object attributes, '[1]' OidDO {OID, Path}}, clause 7.1.3), the ACMF (clause 7.1.4: refreshTag and the ACRF's
Path), the ACRF (clause 7.1.5: Rules, a Target and the ACCF's Path) and the ACCF (clause 7.1.6: Conditions). Every
length is computed (X.690 clause 8.1.3), never copied.

Annex C's own examples disagree with themselves in one place: C.4's DODF(2) conditions (page 102 and 103) print '30 16'
and '30 35' around a 32-octet DeviceAppID, the lengths of the 20-octet DODF(1) ones; '30 22' and '30 41' are what their
contents are. The tool writes the corrected ones and its --check holds both, "as printed" and "corrected" (as
tools/lwm2m_pkcs15.py does with the LwM2M appendix). Clause 7.2 (page 84) prints "apduFilters [1]APDUFilter" where clause
7.1.6 (page 80) and Annex C.3 (page 98) have the SEQUENCE OF: the tool writes the SEQUENCE OF.

Usage: seac_arf.py --check [<pages folder>]       the examples rebuilt and held to the library's copy
       seac_arf.py --inc <out> [<pages folder>]   the examples as C arrays for tests/test_ara.c (tests/data/seac_arf.inc)
       seac_arf.py --compare <inc> [<pages folder>] that file against what --inc makes (77 without the library)
       seac_arf.py --script <C.n|T.74> [<pages folder>] urdos-mkimage lines for an example's files below DF '7F50'
                                                  and an EF DIR with its record, for an image (ports/host/provision.c)
"""
from __future__ import annotations

import os
import pathlib
import re
import sys

# The library as tests/sgp33_eim.py finds it: the environment variable URDOS_SPEC_LIBRARY.
LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
PAGES = LIBRARY / "GPD_SE_Access_Control_v1.1.0.10_PublicRvw/pages"
PKCS15_AID = bytes.fromhex("A000000063504B43532D3135")  # clause 7.1.2, Step 1
OID_DODF1 = bytes.fromhex("2A864886FC6B81480101")  # clause 7.1.3: {1 2 840 114283 200 1 1}, Annex C.1's "HEX encoding"
OID_DODF2 = bytes.fromhex("2A864886FC6B81480102")  # clause 7.1.3: {... 1 2}, Annex C.4 page 102


def length(n: int) -> bytes:
    """X.690 clause 8.1.3: the definite form, short below 128, else the octets of the length after '8x'."""
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + length(len(value)) + value


def path(fids: bytes, index: int | None = None, size: int | None = None) -> bytes:
    """Clause 7.1.3: Path ::= SEQUENCE { path OCTET STRING, index INTEGER (0..65535) OPTIONAL, length [0] INTEGER
    (0..65535) OPTIONAL }, both or neither (PKCS #15 v1.1 clause 6.1.5, page 22: the offset and the length of a segment of
    a transparent file)."""
    body = tlv(0x04, fids)
    if (index is None) != (size is None):
        raise ValueError("index and length are both present or both absent")
    if index is not None and not (0 <= index <= 0xFFFF and 0 <= size <= 0xFFFF):
        raise ValueError(f"index {index} and length {size}: INTEGER (0..65535)")
    if index is not None:
        body += tlv(0x02, index.to_bytes(max(1, (index.bit_length() + 8) // 8), "big"))
        body += tlv(0x80, size.to_bytes(max(1, (size.bit_length() + 8) // 8), "big"))
    return tlv(0x30, body)


def dir_record(df_path: bytes, label: str = "PROVISIONING") -> bytes:
    """Annex C.1 (page 91): DIRRecord ::= [APPLICATION 1] SEQUENCE { aid, label, path, ddo OPTIONAL }."""
    return tlv(0x61, tlv(0x4F, PKCS15_AID) + tlv(0x50, label.encode("utf-8")) + tlv(0x51, df_path))


def odf(dodf_fids: list[bytes]) -> bytes:
    """The ODF's DODF entries, '[7]' and a Path each (Annex C.1 page 91: "A7 06 30 04 04 02 52 07"); DODF(1) first (page 76)."""
    return b"".join(tlv(0xA7, path(f)) for f in dodf_fids)


def dodf(acmf_fid: bytes, version: int = 1, name: str = "GP SE Acc Ctl") -> bytes:
    """Clause 7.1.3: the oidDO entry, PKCS15Object {CommonDataObjectAttributes, NULL, oidDO}, as Annex C.1 tags it."""
    oid = OID_DODF1 if version == 1 else OID_DODF2
    return tlv(0xA1, tlv(0x30, b"") + tlv(0x30, tlv(0x0C, name.encode("utf-8"))) + tlv(0xA1, tlv(0x30, tlv(0x06, oid) + path(acmf_fid))))


def acmf(refresh_tag: bytes, acrf_fid: bytes) -> bytes:
    """Clause 7.1.4: AccessControlMainFile ::= SEQUENCE { refreshTag OCTET STRING (SIZE(8)), rulesFile Path }."""
    if len(refresh_tag) != 8:
        raise ValueError("a refresh tag is eight octets")
    return tlv(0x30, tlv(0x04, refresh_tag) + path(acrf_fid))


def target(aid: bytes | str) -> bytes:
    """Clause 7.1.5: Target ::= CHOICE { aid [0] EXPLICIT AID, default [1] NULL, others [2] NULL }."""
    if aid == "default":
        return bytes([0x81, 0x00])
    if aid == "others":
        return bytes([0x82, 0x00])
    return tlv(0xA0, tlv(0x04, aid))


def acrf(rules: list[tuple[bytes | str, bytes]]) -> bytes:
    """Clause 7.1.5: Rule ::= SEQUENCE { target Target, conditionsFile Path }, one after the other."""
    return b"".join(tlv(0x30, target(t) + path(f)) for t, f in rules)


def condition(device_app_id: bytes | None = None, apdu: bool | list[bytes] | None = None, nfc: bool | None = None,
              rules: bool = False) -> bytes:
    """Clause 7.1.6: Condition ::= SEQUENCE { deviceAppID OPTIONAL, accessRules [0] AccessRules OPTIONAL }; AccessRules
    a SEQUENCE OF AccessRule, apduAccessRule [0] (apduPermission [0] BOOLEAN | apduFilters [1] SEQUENCE OF OCTET STRING
    (SIZE(8))), nfcAccessRule [1] (nfcPermission [0] BOOLEAN). `rules`: AccessRules present even when empty."""
    body = tlv(0x04, device_app_id) if device_app_id is not None else b""
    access = b""
    if apdu is not None:
        if isinstance(apdu, bool):
            access += tlv(0xA0, tlv(0x80, b"\xFF" if apdu else b"\x00"))
        else:
            if not apdu or any(len(f) != 8 for f in apdu):
                raise ValueError("APDU filters are eight octets each, one at least")
            access += tlv(0xA0, tlv(0xA1, b"".join(tlv(0x04, f) for f in apdu)))
    if nfc is not None:
        access += tlv(0xA1, tlv(0x80, b"\xFF" if nfc else b"\x00"))
    if access or rules:
        body += tlv(0xA0, access)
    return tlv(0x30, body)


# ---- Annex C read from the library ----

HEADING = re.compile(r"^\s*\d+\s+(EF DIR|ODF|DODF(?:\(\d\))?|EF AC[A-Za-z]+\d?(?:\(\d\))?)\s*:\s*(3F00/[0-9A-F/]+)")
EXAMPLE = re.compile(r"^\s*\d+\s+C\.(\d)\s+\w+ Example")


def read_annex_c(pages: pathlib.Path = PAGES) -> dict[str, dict[str, bytes]]:
    """Every "binary coding:" block of pages 90 to 103 under its example and the file's path ('(empty file)' is empty)."""
    out: dict[str, dict[str, bytes]] = {}
    example = None
    heading = None
    collecting = False
    octets = bytearray()
    for number in range(90, 104):
        for raw in (pages / f"page-{number:03d}.md").read_text(encoding="utf-8").splitlines():
            line = re.sub(r"^\s*\d+\s*", "", raw).strip() if re.match(r"^\s*\d+(\s|$)", raw) else raw.strip()
            if collecting:
                if line == "(empty file)":
                    out[example][heading] = b""
                    collecting = False
                    continue
                if re.fullmatch(r"([0-9A-F]{2}\s*)+", line):
                    octets += bytes.fromhex(line)
                    continue
                # Blank lines and the page's own frame (its footer, the converter's markup) go on to the next page.
                if line == "" or line.startswith(("```", "# Page", "Copyright")) or any(
                        w in line for w in ("GlobalPlatform", "Secure Element Access Control", "Public Review", "This document", "restriction.",
                                            "License")):
                    continue
                if octets:
                    out[example][heading] = bytes(octets)
                collecting = False
            m = EXAMPLE.match(raw)
            if m:
                example = "C." + m.group(1)
                out[example] = {}
                continue
            m = HEADING.match(raw)
            if m:
                heading = m.group(2)
                continue
            if line.lower().startswith("binary coding"):
                collecting = True
                octets = bytearray()
    if collecting and octets:
        out[example][heading] = bytes(octets)
    return out


# ---- the four examples as the tool writes them, from their descriptions ----

H = {n: bytes([n * 0x11]) * 20 for n in range(4)}  # "Hash1 has the value 111..." (page 92), 20 octets under DODF(1)
H2 = {n: bytes([n * 0x11]) * 32 for n in range(4)}  # "Hash2-1 has the value 111..." (page 102), 32 octets under DODF(2)
TAG = bytes(range(1, 9))  # "Refresh tag value is 01 02 03 04 05 06 07 08"
FILTERS = [bytes.fromhex("80F20000FFFFFFFF"), bytes.fromhex("80CA0000FFFF0000")]  # page 98
AID = {n: bytes.fromhex("A00000015100") [:5] + bytes([n]) for n in range(1, 6)}  # "AIDs are all in the form of A0 00 00 01 51 xx"


def examples() -> dict[str, dict[str, bytes]]:
    common = {"3F00/2F00": dir_record(bytes.fromhex("3F007F50")), "3F00/7F50/4200": acmf(TAG, bytes.fromhex("4300"))}
    c1 = dict(common)
    c1["3F00/7F50/5031"] = odf([bytes.fromhex("5207")])
    c1["3F00/7F50/5207"] = dodf(bytes.fromhex("4200"))
    c1["3F00/7F50/4300"] = acrf([(AID[1], bytes.fromhex("4310")), (AID[2], bytes.fromhex("4311")), (AID[3], bytes.fromhex("4311")),
                                 ("others", bytes.fromhex("4312"))])
    c1["3F00/7F50/4310"] = b""
    c1["3F00/7F50/4311"] = condition(H[1])
    c1["3F00/7F50/4312"] = condition()
    c2 = dict(common)
    c2["3F00/7F50/5031"] = c1["3F00/7F50/5031"]
    c2["3F00/7F50/5207"] = c1["3F00/7F50/5207"]
    c2["3F00/7F50/4300"] = acrf([(AID[1], bytes.fromhex("4310")), (AID[2], bytes.fromhex("4311")), (AID[3], bytes.fromhex("4312")),
                                 (AID[4], bytes.fromhex("4313")), (AID[5], bytes.fromhex("4313")), ("others", bytes.fromhex("4313"))])
    c2["3F00/7F50/4310"] = condition()
    c2["3F00/7F50/4311"] = condition(H[1])
    c2["3F00/7F50/4312"] = condition(H[1]) + condition(H[2]) + condition(H[3])
    c2["3F00/7F50/4313"] = b""
    c3 = dict(common)
    c3["3F00/7F50/5031"] = c1["3F00/7F50/5031"]
    c3["3F00/7F50/5207"] = c1["3F00/7F50/5207"]
    c3["3F00/7F50/4300"] = acrf([("default", bytes.fromhex("4380")), (AID[1], bytes.fromhex("4381")), (AID[2], bytes.fromhex("4382")),
                                 (AID[3], bytes.fromhex("4383"))])
    c3["3F00/7F50/4380"] = condition(H[0])
    c3["3F00/7F50/4381"] = condition(H[1])
    c3["3F00/7F50/4382"] = condition(H[2], apdu=FILTERS, nfc=False)
    c3["3F00/7F50/4383"] = condition()
    c4 = dict(c3)
    c4["3F00/7F50/5031"] = odf([bytes.fromhex("5207"), bytes.fromhex("5217")])
    c4["3F00/7F50/5217"] = dodf(bytes.fromhex("4210"), version=2)
    c4["3F00/7F50/4210"] = acmf(TAG, bytes.fromhex("4310"))
    c4["3F00/7F50/4310"] = acrf([("default", bytes.fromhex("4390")), (AID[1], bytes.fromhex("4391")), (AID[2], bytes.fromhex("4392")),
                                 (AID[3], bytes.fromhex("4393"))])
    c4["3F00/7F50/4390"] = condition(H2[0])
    c4["3F00/7F50/4391"] = condition(H2[1])
    c4["3F00/7F50/4392"] = condition(H2[2], apdu=FILTERS, nfc=False)
    c4["3F00/7F50/4393"] = condition()
    return {"C.1": c1, "C.2": c2, "C.3": c3, "C.4": c4}


# Table 7-4 (page 83) and Annex G Table G-2: one ACCF for each way a Condition's AccessRules can be partly given, a target
# each (AIDs A0 00 00 01 51 7x), made by this tool and not by the annex, which has only "none given" and "both given".
T74 = [
    ("empty", condition(H[1], rules=True)),              # AccessRules present but empty: APDU and NFC ALWAYS
    ("nfc", condition(H[1], nfc=True)),                  # NFC alone: APDU NEVER (v1.1 or newer), NFC as given
    ("apdu always", condition(H[1], apdu=True)),          # APDU ALWAYS alone: NFC ALWAYS
    ("apdu never", condition(H[1], apdu=False)),          # APDU NEVER alone: NFC NEVER
    ("filters", condition(H[1], apdu=FILTERS)),           # filters alone: NFC ALWAYS
    ("both", condition(H[1], apdu=False, nfc=True)),     # both given: as given
]


def defaults() -> dict[str, bytes]:
    files = {"3F00/2F00": dir_record(bytes.fromhex("3F007F50")), "3F00/7F50/4200": acmf(TAG, bytes.fromhex("4300")),
             "3F00/7F50/5031": odf([bytes.fromhex("5207")]), "3F00/7F50/5207": dodf(bytes.fromhex("4200"))}
    rules = []
    for i, (_, cond) in enumerate(T74):
        fid = bytes([0x43, 0x70 + i])
        rules.append((bytes.fromhex("A000000151") + bytes([0x70 + i]), fid))
        files["3F00/7F50/" + fid.hex().upper()] = cond
    files["3F00/7F50/4300"] = acrf(rules)
    return files


# Page 102 and 103: the lengths C.4's DODF(2) conditions print, and the ones their contents have.
AS_PRINTED_FIXES = {"3F00/7F50/4390": (0x16, 0x22), "3F00/7F50/4391": (0x16, 0x22), "3F00/7F50/4392": (0x35, 0x41)}


def check(pages: pathlib.Path = PAGES) -> int:
    printed = read_annex_c(pages)
    built = examples()
    for name, files in built.items():
        assert set(printed[name]) == set(files), f"{name}: the files of the annex {sorted(printed[name])}"
        for where, octets in files.items():
            as_printed = printed[name][where]
            if name == "C.4" and where in AS_PRINTED_FIXES:
                wrong, right = AS_PRINTED_FIXES[where]
                assert as_printed[1] == wrong and octets[1] == right, f"{name} {where}: '30 {wrong:02X}' printed, '30 {right:02X}' written"
                assert as_printed[0] == 0x30 and as_printed[2:] == octets[2:], f"{name} {where}: only the length differs"
            else:
                assert as_printed == octets, f"{name} {where}: {as_printed.hex()} printed, {octets.hex()} written"
    count = sum(len(f) for f in built.values())
    print(f"SEAC Annex C: {count} files of four examples rebuilt, C.4's three DODF(2) conditions corrected ('30 22', '30 41')")
    return 0


HEADER = '/* SPDX-License-Identifier: GPL-3.0-or-later\n * -----------------------------------------------------------------------------\n * This program is free software: you can redistribute it and/or modify\n * it under the terms of the GNU General Public License as published by\n * the Free Software Foundation, either version 3 of the License, or\n * (at your option) any later version.\n *\n * This program is distributed in the hope that it will be useful,\n * but WITHOUT ANY WARRANTY; without even the implied warranty of\n * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the\n * GNU General Public License for more details.\n *\n * You should have received a copy of the GNU General Public License\n * along with this program. If not, see <https://www.gnu.org/licenses/>.\n *\n * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.\n * -------------------------------------------------------------------------- */'


def c_name(where: str) -> str:
    return where.replace("/", "_")


def inc_text(pages: pathlib.Path = PAGES) -> str:
    """The examples as the library prints them, read by script, C.4's three lengths corrected (check() holds both)."""
    check(pages)
    built = examples()
    lines = [HEADER, "/* Generated by tools/seac_arf.py --inc from GPD_SPE_013 v1.1.0.10 Annex C (pages 90 to 103) and Table 7-4 (page 83); do not edit. */"]
    built = dict(built)
    built["T.74"] = defaults()
    for name, files in built.items():
        tag = name.replace(".", "")
        lines.append(f"static const struct {{ uint16_t fid; uint16_t len; const uint8_t *data; }} SEAC_{tag}[] = {{")
        for where, octets in files.items():
            if where == "3F00/2F00":
                continue
            data = ", ".join(f"0x{b:02X}u" for b in octets) if octets else ""
            lines.append(f"    {{ 0x{where[-4:]}u, {len(octets)}u, (const uint8_t[]){{ {data or '0x00u'} }} }},")
        lines.append("};")
        lines.append(f"#define SEAC_{tag}_COUNT (sizeof(SEAC_{tag}) / sizeof(SEAC_{tag}[0]))")
    record = examples()["C.1"]["3F00/2F00"]
    lines.append("/* Annex C.1 (page 91): the record of EF DIR that references DF PKCS-15 '7F50'. */")
    lines.append("static const uint8_t SEAC_DIR_RECORD[] = { " + ", ".join(f"0x{b:02X}u" for b in record) + " };")
    return "\n".join(lines) + "\n"


def inc(out: pathlib.Path, pages: pathlib.Path = PAGES) -> int:
    out.write_text(inc_text(pages), encoding="utf-8")
    return 0


def compare(have: pathlib.Path, pages: pathlib.Path = PAGES) -> int:
    """tests/data/seac_arf.inc against what --inc makes now: the vectors of tests/test_ara.c have not drifted."""
    if not pages.is_dir():
        print(f"the library's copy is not at {pages}: not looked at", file=sys.stderr)
        return 77
    same = have.read_text(encoding="utf-8") == inc_text(pages)
    print("tests/data/seac_arf.inc is what --inc makes" if same else "tests/data/seac_arf.inc differs from what --inc makes")
    return 0 if same else 1


def script_lines(files: dict[str, bytes], dir_records: list[bytes] = (), adf: bool = False) -> list[str]:
    """urdos-mkimage lines (ports/host/provision.c): EF DIR with the records given and the PKCS#15 one after them, records
    of 36 octets padded with 'FF'; DF PKCS-15 '7F50' under the MF and the files in it. Record 2 of the MF's EF ARR in
    tests/data/reference.prov: READ always, UPDATE with ADM1, so an RFM instance updates them (TS 102 226 clause 6). An
    empty ACCF is a file of two padding octets 'FF' (clause 7.1.1). `adf`: the PKCS#15 directory an ADF named by its AID
    (clause 7.1.2 Step 1, "select the PKCS#15 application by its AID") with an EF ARR '6F06' of its own (the two records
    of the MF's above; TS 102 221 v18.4 clause 9.2.7 looks for it in the ADF), and no EF DIR line (the image keeps its own)."""
    records = [*dir_records, files["3F00/2F00"]]
    if any(len(r) > 36 for r in records):
        raise ValueError("an EF DIR record over 36 octets")
    data = b"".join(r + b"\xFF" * (36 - len(r)) for r in records)
    arr = "6F06:02" if adf else "2F06:02"
    if adf:
        lines = [f"adf  7F50 name={PKCS15_AID.hex().upper()} arr=2F06:01 lcs=05 pins=010A0B shareable=1",
                 "ef   6F06 in=3F00/7F50 type=lf reclen=16 records=2 sfi=fid arr=6F06:01 lcs=05 special=00 shareable=1 "
                 "data=8001019000FFFFFFFFFFFFFFFFFFFFFF8001019000800102A40683010A950108"]
    else:
        lines = [f"ef   2F00 in=3F00 type=lf reclen=36 records={len(records)} sfi=30 arr=2F06:02 lcs=05 special=40 shareable=1 "
                 f"data={data.hex().upper()}", "df   7F50 in=3F00 arr=2F06:01 lcs=05 pins=010A0B shareable=1"]
    for where, octets in files.items():
        if where == "3F00/2F00":
            continue
        body = octets if octets else b"\xFF\xFF"
        lines.append(f"ef   {where[-4:]} in=3F00/7F50 type=tr size={len(body)} sfi=none arr={arr} lcs=05 special=00 shareable=1 "
                     f"data={body.hex().upper()}")
    return lines


def script(name: str, pages: pathlib.Path = PAGES) -> int:
    """The lines of an example ("C.1" to "C.4", or "T.74"), its EF DIR in place of the image's own."""
    check(pages)
    files = defaults() if name == "T.74" else examples()[name]
    print("\n".join(script_lines(files)))
    return 0


def main(argv: list[str]) -> int:
    if len(argv) >= 3 and argv[1] == "--compare":
        return compare(pathlib.Path(argv[2]), pathlib.Path(argv[3]) if len(argv) > 3 else PAGES)
    if len(argv) >= 2 and argv[1] == "--check":
        return check(pathlib.Path(argv[2]) if len(argv) > 2 else PAGES)
    if len(argv) >= 3 and argv[1] == "--inc":
        return inc(pathlib.Path(argv[2]), pathlib.Path(argv[3]) if len(argv) > 3 else PAGES)
    if len(argv) >= 3 and argv[1] == "--script":
        return script(argv[2], pathlib.Path(argv[3]) if len(argv) > 3 else PAGES)
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
