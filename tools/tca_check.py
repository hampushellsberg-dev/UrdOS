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

"""UrdOS: the file system steps of a TCA v3.4 test case, checked on the card the profile was loaded into.

The eUICC Profile Package Interoperability Test Specification v3.4 checks a loaded and enabled profile by its files:
"Select all files ... and verify their FCPs", "Read all files ... and verify their content" (e.g. test case 8.2.3.1,
steps 4 to 13), by the rules of its clause 6.6.4 (the tags of an FCP, 6.6.4.1 to 6.6.4.8) and 6.6.5 (the content,
the PIN verified first, 6.6.5.3). This tool derives what each file has to be from the package alone: the package is
decoded with the format's module (tools/saip_gen.py compiles it, asn1tools decodes; pySim's reader is not used, as it
cannot hold every template), and the commands of PE-GenericFileManagement are carried out here as the TCA eUICC Profile
Package technical specification v3.4.1 clause 8.3.5 defines them (the current DF, the current EF and its fill
pointer; files created in the current DF, a DF or ADF selected when created; filePath "select by path from MF", an
ADF by its temporary file ID), with the FCP members of its clause 8.3.2 (the ARR's FID implied by the context, the
SFI calculated from the FID when none is given, the fill and repeat patterns of ETSI TS 102 222 v17.1 clause 6.3,
page 15). It shares no code with the card. Then it selects and reads every file through urdos-host's standard input.

Elements made from templates (clauses 8.3.1 to 8.3.4 and Annex A of the technical specification) are derived by
derive(): each row of the template, as pySim's tables (pySim.esim.saip.templates, typed in by hand, independent of the
card's tables) have it with the corrections the pages make (CORRECTIONS), or as read from the page where pySim has no
table (PAGE_TEMPLATES, PAGE_EXTENSIONS), overridden by the element's File member as Figure 2 of clause 8.3.2 and clause
8.3.3 say. An element whose template has no table is named in the result as not checked.

Usage: tca_check.py <package.der> <urdos-host> <flash file, or card image *.img> [--skip <path>[,<path>...]]
       tca_check.py --self-test
       (--skip leaves a file's content unread, as steps that say "except EF UMPC" or "except the EF UST" do; a path
       is from the MF, '3F00/2FE2', or in an ADF, 'ADF/6F38', the ADF of any name)
--self-test carries out clause 8.3.5's own example of fillFileOffset and fillFileContent and holds the result to it.
Exit status: 0 when every file is as the package says, 1 when one is not, 2 when the tool cannot check.
"""
from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass, field

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
import saip_gen  # noqa: E402


class Element:
    """A profile element as the module decodes it: its type (the alternative of ProfileElement), its value, its header's
    identification, and whether a template carries it (templateID, clause 8.3.4)."""

    def __init__(self, pe_type: str, decoded: dict) -> None:
        self.type = pe_type
        self.decoded = decoded
        self.identification = next((v["identification"] for k, v in decoded.items()
                                    if k.lower().endswith("header") and isinstance(v, dict) and "identification" in v), None)
        self.template = isinstance(decoded, dict) and "templateID" in decoded


class Package:
    def __init__(self, der: bytes) -> None:
        spec = saip_gen.compiled()
        self.pe_list = []
        at = 0
        while at < len(der):
            # One element: its tag (one or two octets), its length, its value.
            start = at
            at += 1
            if der[start] & 0x1F == 0x1F:
                while der[at] & 0x80:
                    at += 1
                at += 1
            size = der[at]
            at += 1
            if size & 0x80:
                count = size & 0x7F
                size = int.from_bytes(der[at:at + count], "big")
                at += count
            at += size
            pe_type, value = spec.decode("ProfileElement", der[start:at])
            self.pe_list.append(Element(pe_type, value))

MF = 0x3F00
# The EF ARR implied by the context (clause 8.3.2, securityAttributesReferenced): '2F06' for ADFs, the MF and every
# file directly under the MF; '6F06' for any other file.
ARR_MF, ARR_OTHER = 0x2F06, 0x6F06
# TS 102 221 v18.4 Table 9.3: key references of administrative keys, which clause 6.6.4.6 leaves unchecked.
ADMIN_KEYS = set(range(0x0A, 0x0F)) | set(range(0x8A, 0x8F))
EF_UMPC = 0x2F08


@dataclass
class Model:
    """A file as the package makes it."""

    path: tuple            # FIDs from the MF; an ADF and what is in it: ("ADF", aid, fid, ...)
    kind: str              # "MF", "DF", "ADF", "TR", "LF", "CY", "BT"
    fid: int
    descriptor: bytes = b""
    size: int = 0
    record_length: int = 0
    sfi: bytes | None = None   # None: not given (calculated from the FID); b"": given empty, no SFI
    lcsi: int = 0x05
    security: bytes = b""
    pins: list = field(default_factory=list)
    dfname: bytes = b""
    content: bytearray = field(default_factory=bytearray)
    link: tuple | None = None
    element: str = ""
    ident: object = None       # the identification of the element that made the file
    template: bool = False     # made from a template (TCA v3.4.1 clause 8.3.4, Annex A)
    descriptor_given: bool = True   # a template file: whether the element gave a fileDescriptor
    name: str = ""             # a template file's name in the template's table ("EF.IMSI")
    prop: dict | None = None   # proprietaryEFInfo as the element gave it
    content_given: bool = False   # a BER-TLV file: fillFileContent was given


@dataclass
class Derived:
    """What a package makes: its files, the files of its templates that shall not be there (test specification clause
    6.6.4.4: doNotCreate, and the files of a "Not created by default" template the element does not list), the PINs
    of each ADF, and the elements not derived."""

    files: dict = field(default_factory=dict)
    absent: dict = field(default_factory=dict)      # path -> (identification of the element, reason)
    unchecked: list = field(default_factory=list)
    not_derived: dict = field(default_factory=dict)  # identification of an element -> why (some or all of its files)
    adf_pins: dict = field(default_factory=dict)     # ADF path -> [(key reference, value)]
    global_pins: list = field(default_factory=list)  # [(key reference, value)]


def kind_of(descriptor: bytes) -> str:
    """TS 102 221 v18.4 Table 11.5: b6 to b4 '111' a DF ('38') or, with b1, a BER-TLV EF ('39'); else b3 to b1 the structure."""
    d = descriptor[0]
    if d & 0x38 == 0x38:
        return "BT" if d & 0x07 == 0x01 else "DF"
    return {1: "TR", 2: "LF", 6: "CY"}.get(d & 0x07, "TR")


def initial(size: int, record_length: int, prop: dict | None) -> bytearray:
    """The content before fillFileContent: 'FF', or a fill or repeat pattern (TS 102 222 v17.1, tags 'C1', 'C2')."""
    unit = record_length if record_length else size
    count = size // unit if unit else 0
    fill = (prop or {}).get("fillPattern")
    repeat = (prop or {}).get("repeatPattern")
    one = bytearray(b"\xff" * unit)
    if fill:
        fill = bytes(fill)
        for i in range(unit):
            one[i] = fill[i] if i < len(fill) - 1 else fill[-1]
    elif repeat:
        repeat = bytes(repeat)
        for i in range(unit):
            one[i] = repeat[i % len(repeat)]
    return bytearray(bytes(one) * count) if record_length else one


# The 3GPP application codes of an ADF's AID: ETSI TS 101 220 v19.0.0 Annex E, Table E.1 (page 29): RID 'A000000087';
# a USIM is '1002' 3GPP USIM, '1008' USIM-INI, '1009' USIM-RN and '100B' 3GPP USIM (non-IMSI SUPI Type) (TS 31.102 v19.5
# Annexes L and N), '1004' the 3GPP ISIM; the card reads the table the same way (core/src/services.c).
RID_3GPP = bytes.fromhex("A000000087")
APP_CODES = {bytes.fromhex(code): "usim" for code in ("1002", "1008", "1009", "100B")} | {bytes.fromhex("1004"): "isim"}


def adf_kind(aid: bytes) -> str | None:
    return APP_CODES.get(aid[5:7]) if aid[:5] == RID_3GPP else None


# Where pySim's tables (pySim.esim.saip.templates, typed in by hand) and the pages differ, the page
# decides. These rows are the differences tests/test_templates_pysim.py lists (LOOKED_AT), read again on
# the page: template class, the row's name in pySim, the field and the page's value, and the page. TCA
#   eUICC Profile Package technical specification v3.4.1 is "v3.4.1", its predecessor v2.3.1 "v2.3.1" (the
#   first version of every template is the one v2.3.1 defines, Annex A clause 9.1 "Version", page 70).
CORRECTIONS = (
    ("FilesTelecom", "EF.MMSSMODE", "fid", 0x4F22, "v2.3.1 clause 9.4, page 61: EF MMSSMODE '4F22'"),
    ("FilesTelecomV2", "EF.MMSSMODE", "fid", 0x4F22, "v3.4.1 clause 9.4.2 version 2, page 73: EF MMSSMODE '4F22'"),
    ("FilesUsimOptional", "EF.VBSS", "arr", 2, "v3.4.1 clause 9.5.2, page 79: EF VBSS access rule 2"),
    ("FilesUsimOptionalV2", "EF.VBSS", "arr", 2, "v3.4.1 clause 9.5.2.2, page 83: EF VBSS access rule 2"),
    ("FilesUsimOptionalV3", "EF.VBSS", "arr", 2, "v3.4.1 clause 9.5.2.3, page 86: EF VBSS access rule 2"),
    ("FilesUsimOptional", "EF.EXT7", "fid", 0x6FCC, "v3.4.1 clause 9.5.2, page 79: EF EXT7 '6FCC'"),
    ("FilesUsimOptionalV2", "EF.EXT7", "fid", 0x6FCC, "v3.4.1 clause 9.5.2.2, page 83: EF EXT7 '6FCC'"),
    ("FilesUsimOptionalV3", "EF.EXT7", "fid", 0x6FCC, "v3.4.1 clause 9.5.2.3, page 86: EF EXT7 '6FCC'"),
    ("FilesUsimOptional", "EF.OPL", "rec_len", 18, "v2.3.1 clause 9.5.2, page 64: EF OPL records of 18 bytes"),
    ("FilesUsimOptionalV2", "EF.MudMidCfgdata", "fid", 0x6FFE, "v3.4.1 clause 9.5.2.2, page 81: EF MuDMiDConfigData '6FFE'"),
    ("FilesUsimOptionalV3", "EF.MudMidCfgdata", "fid", 0x6FFE, "v3.4.1 clause 9.5.2.3, page 84: EF MuDMiDConfigData '6FFE'"),
    ("FilesIsimOptional", "EF.SMSR", "default_val", "FF...FF", "v2.3.1 clause 9.6.2, page 70: EF SMSR default FF...FF"),
    ("FilesIsimOptionalv2", "EF.MudMidCfgData", "fid", 0x6FFE, "v3.4.1 clause 9.6.2 version 2, page 97: EF MuDMiDConfigData '6FFE'"),
    ("FilesUsimDf5GS", "DF.5GS", "fid", 0x5FC0, "v3.4.1 clause 9.5.11, page 90: DF 5GS '5FC0'"),
    ("FilesUsimDf5GSv2", "DF.5GS", "fid", 0x5FC0, "v3.4.1 clause 9.5.11, page 90: DF 5GS '5FC0'"),
    ("FilesUsimDf5GSv3", "DF.5GS", "fid", 0x5FC0, "v3.4.1 clause 9.5.11, page 91: DF 5GS '5FC0'"),
    ("FilesUsimDf5GSv4", "DF.5GS", "fid", 0x5FC0, "v3.4.1 clause 9.5.11, page 91: DF 5GS '5FC0'"),
    ("FilesUsimDfSaip", "DF.SAIP", "fid", 0x5FD0, "v3.4.1 clause 9.5.12, page 93: DF SAIP '5FD0'"),
    ("FilesDfSnpn", "EF.PWS_SNPN", "sfi", 0x01, "v3.4.1 clause 9.5.13.2 version 1, page 93: EF PWS_SNPN SFI '01'"),
)

# pySim names a row's member after the file (pe_name); where the element's member in the module has another name, the
# member is the module's: template class, pySim's row name, the member, and the pages (the member in the ASN.1 of
# clause 8.3.4, the row in Annex A).
ALIASES = (
    ("FilesTelecomV2", "EF.ICE_GRRAPHICS", "ef-ice-graphics", "v3.4.1 page 32 ef-ice-graphics; page 72 EF ICE GRAPHICS '4F21'"),
    ("FilesTelecomV2", "EF.MCSCONFIG", "ef-mcs-config", "v3.4.1 page 32 ef-mcs-config; page 73 EF MCSCONFIG '4F02'"),
    ("FilesTelecomV2", "EF.V2XP_Uu", "ef-v2xp-Uu", "v3.4.1 page 32 ef-v2xp-Uu; page 73 EF V2XP_Uu '4F04'"),
    ("FilesUsimOptional", "EF.IWL", "ef-ial", "v3.4.1 page 35: ef-ial 'was known as ef-iwl'; page 80 EF IAL '6FF0'"),
    ("FilesUsimOptionalV2", "EF.IWL", "ef-ial", "v3.4.1 page 35: ef-ial 'was known as ef-iwl'; page 80 EF IAL '6FF0'"),
    ("FilesUsimOptionalV3", "EF.IWL", "ef-ial", "v3.4.1 page 35: ef-ial 'was known as ef-iwl'; page 80 EF IAL '6FF0'"),
    ("FilesUsimOptionalV2", "EF.ACMmax", "ef-acmax", "v3.4.1 page 34 ef-acmax; EF ACMmax '6F37'"),
    ("FilesUsimOptionalV3", "EF.ACMmax", "ef-acmax", "v3.4.1 page 34 ef-acmax; EF ACMmax '6F37'"),
    ("FilesUsimOptionalV2", "EF.EPDGIDEMSEL", "ef-epdgselectionem", "v3.4.1 page 35 ef-epdgselectionem; page 81 EF ePDGSelectionEm '6FF6'"),
    ("FilesUsimOptionalV3", "EF.EPDGIDEMSEL", "ef-epdgselectionem", "v3.4.1 page 35 ef-epdgselectionem; page 81 EF ePDGSelectionEm '6FF6'"),
    ("FilesUsimOptionalV2", "EF.3GPPPSDOSLIST", "ef-3gpppsdataoffservicelist", "v3.4.1 page 35; page 81 '6FFA'"),
    ("FilesUsimOptionalV3", "EF.3GPPPSDOSLIST", "ef-3gpppsdataoffservicelist", "v3.4.1 page 35; page 81 '6FFA'"),
    ("FilesUsimOptionalV2", "EF.MudMidCfgdata", "ef-mudmidconfigdata", "v3.4.1 page 35; page 81 EF MUDMIDConfigData '6FFE'"),
    ("FilesUsimOptionalV3", "EF.MudMidCfgdata", "ef-mudmidconfigdata", "v3.4.1 page 35; page 84 EF MuDMiDConfigData '6FFE'"),
    ("FilesUsimDf5GSv2", "EF.SUPI_NAI", "ef-supinai", "the member of versions 1, 3 and 4 in pySim; EF SUPI_NAI '4F09'"),
    ("FilesIsimOptionalv2", "EF.MudMidCfgData", "ef-mudmidconfigdata", "v3.4.1 page 97 EF MuDMiDConfigData '6FFE'"),
)


class TemplateTableError(Exception):
    """A correction or a member name of this file that names no row of pySim's table: the table is not the one read."""


@dataclass
class Row:
    """One row of a template's table: pySim's, with the page's corrections."""

    fid: int | None
    name: str
    kind: str
    nb_rec: int | None
    rec_len: int | None
    size: int | None
    arr: int
    sfi: int | None
    default_val: str | None
    repeat: bool
    member: str            # the element's member that carries it
    ppath: tuple
    source: str = "pySim"


@dataclass
class Template:
    oid: str
    name: str
    created_by_default: bool
    rows: list
    container: str         # "root" (the first row is the MF or an ADF), "MF", "usim", "isim"
    source: str = "pySim"


def _rows_from_pysim(tpl) -> list:
    out = []
    fixes = {(name, field_): value for cls, name, field_, value, _page in CORRECTIONS if cls == tpl.__name__}
    aliases = {name: member for cls, name, member, _page in ALIASES if cls == tpl.__name__}
    names = {f.name for f in tpl.files}
    missing = [n for n, _f in fixes if n not in names] + [n for n in aliases if n not in names]
    if missing:
        raise TemplateTableError(f"{tpl.__name__}: no row named {missing} in pySim's table")
    for f in tpl.files:
        kind = {"BT": "BT"}.get(f.file_type, f.file_type)
        row = Row(fid=f.fid, name=f.name, kind=kind, nb_rec=getattr(f, "nb_rec", None),
                  rec_len=getattr(f, "rec_len", None), size=getattr(f, "file_size", None), arr=f.arr, sfi=f.sfi,
                  default_val=f.default_val, repeat=bool(f.default_val_repeat), member=aliases.get(f.name, f.pe_name),
                  ppath=tuple(f.ppath))
        for (name, field_), value in fixes.items():
            if name == f.name:
                setattr(row, field_, value)
                row.source = "pySim, corrected by the page"
        out.append(row)
    return out


# Templates pySim lacks, read from the page of TCA v3.4.1 Annex A: (OID, name, created by default,
# container, rows as (fid, name, kind, nb_rec, rec_len or size, arr, sfi, default, member)). The member names are the
# element's (clause 8.3.4.4.7 and 8.3.4.4.8) and are held to the compiled module by derive().
PAGE_TEMPLATES = {
    # Clause 9.5.13.2 Version 2 (page 93): DF SNPN; EF PWS_SNPN TR size 01 rule 10 SFI 01; EF NID LF size X rule 10 SFI 02.
    "2.23.143.1.2.15.2": ("df-snpn version 2 (v3.4.1 page 93)", False, "usim", [
        (0x5FE0, "DF.SNPN", "DF", None, None, 14, None, None, "df-df-snpn"),
        (0x4F01, "EF.PWS_SNPN", "TR", None, 1, 10, 0x01, None, "ef-pws-snpn"),
        (0x4F02, "EF.NID", "LF", None, 6, 10, 0x02, None, "ef-nid"),
    ]),
    # Clause 9.5.14.3 Version 2 (pages 94 and 95): DF 5G ProSe and its EFs, all TR, rule 2, SFI as listed.
    "2.23.143.1.2.16.2": ("df-5gprose version 2 (v3.4.1 pages 94, 95)", False, "usim", [
        (0x5FF0, "DF.5G_ProSe", "DF", None, None, 14, None, None, "df-df-5g-prose"),
        (0x4F01, "EF.5G_PROSE_ST", "TR", None, 1, 2, 0x01, None, "ef-5g-prose-st"),
        (0x4F02, "EF.5G_PROSE_DD", "TR", None, 26, 2, 0x02, None, "ef-5g-prose-dd"),
        (0x4F03, "EF.5G_PROSE_DC", "TR", None, 12, 2, 0x03, None, "ef-5g-prose-dc"),
        (0x4F04, "EF.5G_PROSE_U2NRU", "TR", None, 32, 2, 0x04, None, "ef-5g-prose-u2nru"),
        (0x4F05, "EF.5G_PROSE_RU", "TR", None, 29, 2, 0x05, None, "ef-5g-prose-ru"),
        (0x4F06, "EF.5G_PROSE_UIR", "TR", None, 32, 2, 0x06, None, "ef-5g-prose-uir"),
        (0x4F07, "EF.5G_PROSE_U2URU", "TR", None, 46, 2, 0x07, None, "ef-5g-prose-u2uru"),
        (0x4F08, "EF.5G_PROSE_EU", "TR", None, 46, 2, 0x08, None, "ef-5g-prose-eu"),
    ]),
}


# Later versions pySim lacks, as the version before them in pySim's table and the rows the page marks with the new
# version in its "Version" column (Annex A clause 9.1, page 70: "the version of the template for which a parameter has
# been modified or added"): (the OID, the OID of the version before it, the page, the rows added).
PAGE_EXTENSIONS = {
    # Clause 9.4.2 Version 3 (pages 74 to 76): DF A2X and its EFs, version 3; all TR, size X, rule 2.
    "2.23.143.1.2.3.3": ("2.23.143.1.2.3.2", "telecom version 3 (v3.4.1 pages 74 to 76)", [
        (0x5F3F, "DF.A2X", "DF", None, None, 14, None, None, "df-a2x", ()),
        (0x4F01, "EF.AST", "TR", None, None, 2, 0x01, None, "ef-ast", (0x5F3F,)),
        (0x4F02, "EF.A2X_CONFIG", "TR", None, None, 2, 0x02, None, "ef-a2x-config", (0x5F3F,)),
        (0x4F03, "EF.A2XP_PC5", "TR", None, None, 2, 0x03, None, "ef-a2xp-pc5", (0x5F3F,)),
        (0x4F04, "EF.A2X_DDAAP_PC5", "TR", None, None, 2, 0x04, None, "ef-a2x-ddaap-pc5", (0x5F3F,)),
        (0x4F05, "EF.A2X_DC2P_PC5", "TR", None, None, 2, 0x05, None, "ef-a2x-dc2p-pc5", (0x5F3F,)),
        (0x4F06, "EF.A2XP_Uu", "TR", None, None, 2, 0x06, None, "ef-a2xp-Uu", (0x5F3F,)),
    ]),
    # Clause 9.5.2.4 Version 4 (pages 85 to 88): EF OCST TR size X rule 2; EF AC_GBAUAPI LF X X rule 3; EF IMSDCI TR 1
    # rule 2; no SFI listed.
    "2.23.143.1.2.5.4": ("2.23.143.1.2.5.3", "opt-usim version 4 (v3.4.1 pages 85 to 88)", [
        (0x6F02, "EF.OCST", "TR", None, None, 2, None, None, "ef-ocst", ()),
        (0x6F0A, "EF.AC_GBAUAPI", "LF", None, None, 3, None, None, "ef-ac-gbauapi", ()),
        (0x6F0B, "EF.IMSDCI", "TR", None, 1, 2, None, None, "ef-imsdci", ()),
    ]),
}


def _page_row(fid, rname, kind, nb, size, arr, sfi, default_val, member, ppath, source) -> Row:
    rec = kind in ("LF", "CY")
    return Row(fid=fid, name=rname, kind=kind, nb_rec=nb, rec_len=size if rec else None, size=None if rec else size, arr=arr,
               sfi=sfi, default_val=default_val, repeat=False, member=member, ppath=ppath, source=source)


def template_of(oid: str) -> Template | None:
    """The template of an OID: pySim's table with the page's corrections, a table read from the page, or None."""
    if oid in PAGE_EXTENSIONS:
        before, name, rows = PAGE_EXTENSIONS[oid]
        base = template_of(before)
        if base is None:
            return None
        added = [_page_row(*r, source=name) for r in rows]
        return Template(oid, name, base.created_by_default, list(base.rows) + added, base.container, source=name)
    if oid in PAGE_TEMPLATES:
        name, default, container, rows = PAGE_TEMPLATES[oid]
        out = []
        for fid, rname, kind, nb, size, arr, sfi, default_val, member in rows:
            rec = kind in ("LF", "CY")
            out.append(Row(fid=fid, name=rname, kind=kind, nb_rec=nb, rec_len=size if rec else None,
                           size=None if rec else size, arr=arr, sfi=sfi, default_val=default_val, repeat=False,
                           member=member, ppath=(), source=name))
        return Template(oid, name, default, out, container, source=name)
    try:
        from pySim.esim.saip import templates as theirs
    except Exception:  # no pySim with profile package support: templates are not derived
        return None
    tpl = theirs.ProfileTemplateRegistry.get_by_oid(oid)
    if tpl is None:
        return None
    first = tpl.files[0].file_type
    base = str(getattr(tpl, "base_path", "") or "")
    if first in ("MF", "ADF"):
        container = "root"
    elif "ADF.USIM" in base:
        container = "usim"
    elif "ADF.ISIM" in base:
        container = "isim"
    else:
        container = "MF"
    return Template(oid, tpl.__name__, bool(tpl.created_by_default), _rows_from_pysim(tpl), container)


def default_content(row: Row, size: int, record_length: int) -> bytearray:
    """The default content of a template file at its size (TCA v3.4.1 Annex A clause 9.1, page 69): "Default Value: Fill
    pattern ... unless it is specified as repeat pattern or non-pattern content"; a value written with '...' is the octets
    before it, the last of them repeated, and the octets after it; without '...' it is non-pattern content, "truncated or
    padded with FF...FF" per record or file; no value, 'FF' (clause 9.1, "Content Required"). A record file gets the value
    per record."""
    unit = record_length if record_length else size

    def one(length: int) -> bytes:
        value = row.default_val
        if not value:
            return b"\xff" * length
        if row.repeat:
            octets = bytes.fromhex(value)
            return (octets * (length // len(octets) + 1))[:length]
        if "..." in value:
            head, tail = value.split("...")
            head, tail = bytes.fromhex(head), bytes.fromhex(tail)
            pad = length - len(head) - len(tail)
            return (head + tail)[:length] if pad <= 0 else head + head[-1:] * pad + tail
        octets = bytes.fromhex(value)
        return (octets + b"\xff" * length)[:length]

    if record_length:
        return bytearray(one(unit) * (size // unit if unit else 0))
    return bytearray(one(size))


def _fids(path: bytes) -> list:
    return [int.from_bytes(path[i:i + 2], "big") for i in range(0, len(path), 2)]


# The IoT Minimal Profile (TCA eUICC Profile Package technical specification v3.4.1): the templates of Annex A clause
# 9.10.1 (page 105, "Created by default", OID iot(17)) and 9.10.2 (page 106, "Not created by default", opt-iot(18)) leave
# part of their files to notes (pages 105 to 107): "Note 1: The default value of pinStatusTemplateDO is '010A'" (the MF;
# DF 5GS and DF SAIP of opt-iot), "Note 2: ... '01810A'" (the ADF USIM), "Note 3: The default content of this file is the
# value provided in Profile Header PE (correctly formatted)" (EF ICCID; the header's iccid is "encoded non-swapped as
# per ITU E.118", clause 8.2 page 20), "Note 4: The default AID shall be set by concatenating the default RID
# ('A000000087') with the PIX supplied in the Profile header ... The default content and the length of the EF DIR shall
# be set accordingly" (the ADF USIM and EF DIR; the header's iotOptions pix, clause 8.2 page 23), "Note 5: By default,
# eUICC sets a linkPath to '2F06'" (EF ARR '6F06' under the ADF), "Note 7: The default content of this file is described
# in 9.10.3" (EF ARR '2F06'). Clause 9.10.3 (pages 107 and 108): one record per access rule, by its number, "truncated
# or padded with "FF...FF" as required according to the number of records and record size".
IOT_OID, OPT_IOT_OID = "2.23.143.1.2.17", "2.23.143.1.2.18"
IOT_RID = bytes.fromhex("A000000087")
IOT_FID_DF_5GS, IOT_FID_DF_SAIP = 0x5FC0, 0x5FD0
IOT_ARR_RULES = (
    "8001019000" "800102A406830101950108" "800158A40683010A950108",   # 1: READ ALWAYS, UPDATE PIN 1, the rest ADM 1
    "800101A406830101950108" "80015AA40683010A950108",               # 2: READ PIN 1, the rest ADM 1
    "80015BA40683010A950108",                                         # 3: ADM 1
    "800103A406830101950108" "800158A40683010A950108",               # 4: READ and UPDATE PIN 1
    "8001019000" "80015AA40683010A950108",                           # 5: READ ALWAYS, the rest ADM 1
    "8001019000" "800118A40683010A950108" "8001429700",              # 6: READ ALWAYS, UPDATE and DELETE NEVER
    "80015EA40683010A950108",                                         # 7: the MF, ADF and DF rule (page 108)
    "800101A406830101950108" "800102A406830181950108" "800158A40683010A950108",  # 8: UPDATE PIN 2, the local PIN1
)


def derive(pes) -> Derived:
    """Every file the package's file system elements make, in the order of the package: generic file management by
    clause 8.3.5, and templates by clauses 8.3.1 to 8.3.4 and Annex A of the TCA eUICC Profile Package technical
    specification v3.4.1."""
    d = Derived()
    files = d.files
    by_temporary: dict = {}
    last_adf: dict = {}       # "usim" / "isim" / "any" -> the path of the ADF made last
    module = None
    header: dict = {}
    for pe in pes.pe_list:
        if pe.type == "header":
            header = dict(pe.decoded)
            continue
        if pe.type == "pinCodes":
            codes = pe.decoded["pinCodes"]
            if codes[0] == "pinconfig":
                for c in codes[1]:
                    ref, value = int(c["keyReference"]), bytes(c["pinValue"])
                    # TS 102 221 v18.4 Table 9.3 (page 76): '81' to '88' are level 2, valid only in their ADF / DF.
                    if ref >= 0x80 and "any" in last_adf:
                        d.adf_pins.setdefault(last_adf["any"], []).append((ref, value))
                    else:
                        d.global_pins.append((ref, value))
            continue
        if pe.type == "genericFileManagement":
            _generic(pe, files, by_temporary, last_adf)
            continue
        if not pe.template:
            continue
        tpl = template_of(pe.decoded["templateID"])
        if tpl is None:
            d.unchecked.append(f"{pe.type} {pe.identification}")
            d.not_derived[pe.identification] = f"template {pe.decoded['templateID']}: no table (pySim has none, none read from the page)"
            continue
        if module is None:
            module = saip_gen.compiled()
        _template(pe, tpl, module, d, by_temporary, last_adf, header)
    return d


def _generic(pe, files, by_temporary, last_adf) -> None:
    current_df: tuple = (MF,)
    current_ef: Model | None = None
    pointer = 0
    for group in pe.decoded["fileManagementCMD"]:
        for name, value in group:
            if name == "filePath":
                fids = _fids(bytes(value))
                if fids and fids[0] in by_temporary:
                    current_df = by_temporary[fids[0]] + tuple(fids[1:])
                else:
                    current_df = (MF,) + tuple(fids)
                current_ef = None
            elif name == "createFCP":
                fcp = value
                descriptor = bytes(fcp.get("fileDescriptor", b""))
                fid = int.from_bytes(bytes(fcp["fileID"]), "big")
                link = bytes(fcp["linkPath"]) if "linkPath" in fcp else None
                if fid == MF:
                    path, kind = (MF,), "MF"
                elif "dfName" in fcp:
                    path, kind = ("ADF", bytes(fcp["dfName"])), "ADF"
                    by_temporary[fid] = path
                    last_adf["any"] = path
                    if adf_kind(path[1]):
                        last_adf[adf_kind(path[1])] = path
                else:
                    path = current_df + (fid,)
                    kind = kind_of(descriptor) if descriptor else "TR"
                m = Model(path=path, kind=kind, fid=fid, descriptor=descriptor, element=f"{pe.type} {pe.identification}",
                          ident=pe.identification)
                m.lcsi = bytes(fcp["lcsi"])[0] if "lcsi" in fcp else 0x05
                m.security = bytes(fcp.get("securityAttributesReferenced", b""))
                if "pinStatusTemplateDO" in fcp:
                    m.pins = list(bytes(fcp["pinStatusTemplateDO"]))
                if "dfName" in fcp:
                    m.dfname = bytes(fcp["dfName"])
                if "shortEFID" in fcp:
                    m.sfi = bytes(fcp["shortEFID"])
                m.prop = dict(fcp["proprietaryEFInfo"]) if "proprietaryEFInfo" in fcp else None
                if link is not None:
                    lfids = _fids(link)
                    target = (by_temporary[lfids[0]] + tuple(lfids[1:])) if lfids and lfids[0] in by_temporary else (MF,) + tuple(lfids)
                    source = files.get(target)
                    # A link to a link names the first file (core/src/fs.c, as tools/upp2prov.py reads it).
                    if source is not None and source.link is not None and source.kind == "DF":
                        target, source = source.link, files.get(source.link)
                    m.link = target
                    if source is not None and kind not in ("DF", "ADF", "MF"):
                        m.kind, m.descriptor, m.size, m.record_length = source.kind, source.descriptor, source.size, source.record_length
                        m.content = source.content
                    elif source is not None and kind == "DF":
                        # A DF link (clause 8.3.5, "Create DF Link", page 46): "the settings of the source file for
                        # fileDescriptor, ... pinStatusTemplateDO ... shall be applied ... and the fileDescriptor from the
                        # Fcp shall be ignored"; what is made beneath it is made in the DF it names.
                        m.descriptor, m.pins = source.descriptor, list(source.pins)
                elif m.kind in ("TR", "LF", "CY", "BT"):
                    m.size = int.from_bytes(bytes(fcp.get("efFileSize", b"\x00")), "big")
                    if m.kind in ("LF", "CY") and len(descriptor) >= 4:
                        m.record_length = int.from_bytes(descriptor[2:4], "big")
                    m.content = initial(m.size, m.record_length, m.prop) if m.kind != "BT" else bytearray()
                files[path] = m
                if kind in ("MF", "DF", "ADF"):
                    current_df, current_ef = (m.link if m.link is not None else path), None
                else:
                    current_ef, pointer = m, 0
            elif name == "fillFileOffset":
                pointer += int(value)
            elif name == "fillFileContent":
                data = bytes(value)
                if current_ef is not None:
                    current_ef.content[pointer:pointer + len(data)] = data
                    current_ef.content_given = True
                pointer += len(data)


def _iot_note_content(row: Row, m: Model, header: dict, aid: bytes) -> None:
    """The default content Notes 3, 4 and 7 of Annex A clause 9.10.1 give a file of the IoT template (see IOT_OID)."""
    if row.member == "ef-iccid" and "iccid" in header:
        swapped = bytes(((b << 4) | (b >> 4)) & 0xFF for b in bytes(header["iccid"]))
        m.content[:m.size] = (swapped + b"\xff" * m.size)[:m.size]
    elif row.member == "ef-dir" and aid and m.record_length:
        record = bytes([0x61, 2 + len(aid), 0x4F, len(aid)]) + aid
        one = (record + b"\xff" * m.record_length)[:m.record_length]
        m.content[:m.record_length] = one
    elif row.member == "ef-arr" and m.record_length:
        for i, rule in enumerate(IOT_ARR_RULES[:m.size // m.record_length]):
            octets = bytes.fromhex(rule)
            m.content[i * m.record_length:(i + 1) * m.record_length] = (octets + b"\xff" * m.record_length)[:m.record_length]


def element_members(module, pe_type: str) -> list:
    """The members of the element's type in the compiled module, in order (the type ProfileElement names pe_type)."""
    for member in module.types["ProfileElement"].type.members:
        if member.name == pe_type:
            inner = member
            while not hasattr(inner, "root_members") and hasattr(inner, "inner"):
                inner = inner.inner
            return [m.name for m in inner.root_members]
    raise KeyError(pe_type)


def _template(pe, tpl: Template, module, d: Derived, by_temporary, last_adf, header: dict | None = None) -> None:
    """One element made from a template: each row's file by the element's File member, processed as Figure 2 of
    clause 8.3.2 (page 29) has it; a "Created by default" template makes the rows the element does not list, a "Not
    created by default" one only those it lists (clause 8.3.1, page 25)."""
    ident = pe.identification
    tag = f"{pe.type} {ident}"
    members = [m for m in element_members(module, pe.type) if not m.endswith("header") and m != "templateID"]
    by_member: dict = {}
    for row in tpl.rows:
        by_member.setdefault(row.member, row)
    unknown = [m for m in members if m not in by_member]
    given_unknown = [m for m in unknown if m in pe.decoded]
    if given_unknown:
        d.not_derived[ident] = f"{tpl.name}: members {given_unknown} have no row in the template's table"
    rows_without_member = [r.member for r in tpl.rows if r.member not in members]
    if rows_without_member and tpl.created_by_default:
        d.not_derived[ident] = f"{tpl.name}: rows {sorted(set(rows_without_member))} name no member of {pe.type}"
    if tpl.container == "root":
        container = None
    elif tpl.container == "MF":
        container = (MF,)
    else:
        container = last_adf.get(tpl.container)
        if container is None:
            d.not_derived[ident] = f"{tpl.name}: no {tpl.container.upper()} ADF made before the element"
            return
    local: dict = {}     # a DF / ADF / MF row's FID in the table -> the path it was made at
    first = tpl.rows[0]
    base_is_dir = first.kind in ("MF", "DF", "ADF")
    seen_members = set()

    def parent_of(row: Row) -> tuple | None:
        if row.ppath:
            if row.ppath[0] in local:
                return local[row.ppath[0]] + tuple(row.ppath[1:])
            start = local.get(first.fid) if base_is_dir else container
            return None if start is None else start + tuple(row.ppath)
        if base_is_dir and row is not first:
            return local.get(first.fid) if row.kind != "ADF" else ()
        return container if container is not None else ()

    iot_pix = bytes(((header or {}).get("iotOptions") or {}).get("pix", b""))
    iot_aid = IOT_RID + iot_pix if iot_pix else b""

    def create(row: Row, fcp: dict, fid: int | None, parent: tuple) -> Model | None:
        if tpl.oid == IOT_OID and row.kind == "ADF" and iot_aid:
            # Note 4: the default AID; the FID the table lists ('7FF1') when the element gives none (clause 8.3.3 Note 4,
            # page 30: fileID and dfName "conditional for IoT Minimal Profiles").
            fcp = dict(fcp)
            fcp.setdefault("dfName", iot_aid)
            fid = row.fid if fid is None else fid
        if row.kind == "MF":
            path = (MF,)
            fid = MF
        elif row.kind == "ADF":
            if "dfName" not in fcp or fid is None:
                d.not_derived[ident] = f"{tpl.name}: {row.name} without dfName or temporary file ID"
                return None
            path = ("ADF", bytes(fcp["dfName"]))
            by_temporary[fid] = path
            last_adf["any"] = path
            kind = "usim" if "USIM" in row.name.upper() else ("isim" if "ISIM" in row.name.upper() else adf_kind(path[1]))
            if kind:
                last_adf[kind] = path
        else:
            path = parent + (fid,)
        m = Model(path=path, kind=row.kind, fid=fid, element=tag, ident=ident, template=True, name=row.name)
        if row.kind in ("MF", "DF", "ADF"):
            local[row.fid] = path
        m.lcsi = bytes(fcp["lcsi"])[0] if "lcsi" in fcp else 0x05
        m.security = bytes(fcp["securityAttributesReferenced"]) if "securityAttributesReferenced" in fcp else bytes([row.arr])
        if "pinStatusTemplateDO" in fcp:
            m.pins = list(bytes(fcp["pinStatusTemplateDO"]))
        elif tpl.oid == IOT_OID and row.kind in ("MF", "ADF"):
            m.pins = [0x01, 0x0A] if row.kind == "MF" else [0x01, 0x81, 0x0A]     # Notes 1 and 2
        elif tpl.oid == OPT_IOT_OID and row.kind == "DF" and row.fid in (IOT_FID_DF_5GS, IOT_FID_DF_SAIP):
            m.pins = [0x01, 0x0A]                                               # Note 1 of 9.10.2
        if "dfName" in fcp:
            m.dfname = bytes(fcp["dfName"])
        if row.kind in ("TR", "LF", "CY", "BT"):
            given = bytes(fcp["fileDescriptor"]) if "fileDescriptor" in fcp else b""
            m.descriptor, m.descriptor_given = given, bool(given)
            # SFI (clause 8.3.2, shortEFID): not provided, "SFI is set according to Annex A"; Annex A clause 9.1:
            # "If no value is listed in the template, the SFI shall be set as not supported".
            if "shortEFID" in fcp:
                m.sfi = bytes(fcp["shortEFID"])
            else:
                m.sfi = bytes([row.sfi << 3]) if row.sfi is not None else b""
            m.prop = dict(fcp["proprietaryEFInfo"]) if "proprietaryEFInfo" in fcp else None
            link = bytes(fcp["linkPath"]) if "linkPath" in fcp else b""
            if not link and tpl.oid == IOT_OID and row.member == "ef-arr-usim":
                link = bytes.fromhex("2F06")     # Note 5
            if link:
                lfids = _fids(link)
                target = (by_temporary[lfids[0]] + tuple(lfids[1:])) if lfids[0] in by_temporary else (MF,) + tuple(lfids)
                m.link = target
                source = d.files.get(target)
                if source is not None:
                    # Clause 8.3.3 Note 1 (page 30): "the settings of the source file for fileDescriptor, efFileSize and
                    # proprietaryEFInfo shall be applied".
                    m.kind, m.descriptor, m.size, m.record_length = source.kind, source.descriptor, source.size, source.record_length
                    m.descriptor_given = True
                    m.content = source.content
                    m.prop = source.prop
                d.files[path] = m
                return m
            if row.kind in ("LF", "CY"):
                m.record_length = int.from_bytes(given[2:4], "big") if len(given) >= 4 else (row.rec_len or 0)
                if not m.record_length and tpl.oid == IOT_OID and row.member == "ef-dir" and iot_aid:
                    m.record_length = 4 + len(iot_aid)     # Note 4: '61' L '4F' L and the AID
            if "efFileSize" in fcp:
                m.size = int.from_bytes(bytes(fcp["efFileSize"]), "big")
            elif row.kind in ("LF", "CY"):
                m.size = (row.nb_rec or 0) * m.record_length
            else:
                m.size = row.size or 0
            if row.kind == "BT":
                m.content = bytearray()
            elif m.prop and (m.prop.get("fillPattern") or m.prop.get("repeatPattern")):
                # Clause 8.3.3 (page 30): a pattern in the Fcp "shall overwrite the default content completely".
                m.content = initial(m.size, m.record_length, m.prop)
            else:
                m.content = default_content(row, m.size, m.record_length)
                if tpl.oid == IOT_OID:
                    _iot_note_content(row, m, header or {}, iot_aid)
        d.files[path] = m
        return m

    for index, row in enumerate(tpl.rows):
        # A range of FIDs is one member: its first row is the one the member makes (Annex A clause 9.1, "FID").
        first_of_member = by_member.get(row.member) is row
        if row.member in members and not first_of_member:
            if row.member not in pe.decoded:
                parent = parent_of(row)
                if parent is not None and not tpl.created_by_default:
                    d.absent.setdefault(parent + (row.fid,), (ident, f"{row.name} '{row.fid:04X}' of a range the element does not list"))
            continue
        if row.member not in members:
            continue
        seen_members.add(row.member)
        value = pe.decoded.get(row.member)
        parent = parent_of(row)
        if parent is None and row.kind not in ("MF", "ADF"):
            d.not_derived[ident] = f"{tpl.name}: the directory of {row.name} was not made"
            continue
        in_mf = (parent == (MF,)) or row.kind == "MF"
        if value is None:
            if tpl.created_by_default:
                if row.kind == "ADF" and not (tpl.oid == IOT_OID and iot_aid):
                    d.not_derived[ident] = f"{tpl.name}: {row.name} not given"
                    continue
                create(row, {}, row.fid, parent)
            elif row.kind != "ADF" and row.fid is not None:
                d.absent.setdefault(parent + (row.fid,) if row.kind != "MF" else (MF,),
                                    (ident, f"{row.name} '{row.fid:04X}' of a \"Not created by default\" template, not listed"))
            continue
        fid = row.fid
        last = None
        offset = 0
        if not value:
            create(row, {}, fid, parent)
            continue
        for position, (name, item) in enumerate(value):
            if name == "doNotCreate":
                if position == 0 and tpl.created_by_default and not in_mf:
                    d.absent.setdefault(parent + (fid,), (ident, f"{row.name} '{fid:04X}' tagged doNotCreate"))
                    break
                if position == 0 and in_mf:
                    # Clause 8.3.2, File (page 27): doNotCreate "has no effect for the creation of files in the MF".
                    last = create(row, {}, fid, parent)
                    fid = (fid or 0) + 1
                    continue
                d.not_derived[ident] = f"{tpl.name}: {row.name} doNotCreate where Figure 2 does not allow it"
                break
            if name == "fileDescriptor":
                if "fileID" in item:
                    fid = int.from_bytes(bytes(item["fileID"]), "big")
                last = create(row, dict(item), fid, parent)
                offset = 0
                fid = (fid or 0) + 1
            elif name in ("fillFileOffset", "fillFileContent"):
                if last is None:
                    last = create(row, {}, fid, parent)
                    fid = (fid or 0) + 1
                    offset = 0
                if last is None:
                    break
                if name == "fillFileOffset":
                    offset += int(item)
                else:
                    data = bytes(item)
                    last.content[offset:offset + len(data)] = data
                    last.content_given = True
                    offset += len(data)


def walk(pes) -> tuple[dict, list[str]]:
    """Every file the package's file system elements make; and the elements not derived."""
    d = derive(pes)
    return d.files, d.unchecked


class Card:
    """urdos-host on its standard input: one command a line, '61 XX' fetched with GET RESPONSE."""

    def __init__(self, host: str, flash: str) -> None:
        # A card image (urdos-mkimage --package) or a card's flash (after a load by RSP).
        kind = "--image" if flash.endswith(".img") else "--flash"
        self.p = subprocess.Popen([host, kind, flash, "--stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.p.stdin.write("on\n")
        self.p.stdin.flush()

    def send(self, apdu: bytes) -> tuple[bytes, int]:
        self.p.stdin.write(apdu.hex() + "\n")
        self.p.stdin.flush()
        out = bytes.fromhex(self.p.stdout.readline().strip())
        data, sw = out[:-2], int.from_bytes(out[-2:], "big")
        if sw >> 8 == 0x61:
            return self.send(bytes([0x00, 0xC0, 0x00, 0x00, sw & 0xFF]))
        if sw >> 8 == 0x6C:
            return self.send(apdu[:4] + bytes([sw & 0xFF]))
        return data, sw

    def close(self) -> None:
        self.p.stdin.close()
        self.p.wait(timeout=30)


def tlv(data: bytes) -> dict:
    out = {}
    i = 0
    while i + 2 <= len(data):
        tag, n = data[i], data[i + 1]
        out[tag] = data[i + 2:i + 2 + n]
        i += 2 + n
    return out


def select(card: Card, m: Model) -> tuple[bytes, int]:
    """SELECT with the FCP returned: an ADF by its name, a file in it from the ADF, any other by path from the MF."""
    if m.path[0] == "ADF":
        data, sw = card.send(bytes([0x00, 0xA4, 0x04, 0x04, len(m.path[1])]) + m.path[1] + b"\x00")
        for fid in m.path[2:]:
            if sw != 0x9000:
                break
            data, sw = card.send(bytes([0x00, 0xA4, 0x00, 0x04, 0x02]) + fid.to_bytes(2, "big") + b"\x00")
        return data, sw
    if m.path == (MF,):
        return card.send(bytes.fromhex("00A40004023F0000"))
    body = b"".join(f.to_bytes(2, "big") for f in m.path[1:])
    return card.send(bytes([0x00, 0xA4, 0x08, 0x04, len(body)]) + body + b"\x00")


def check_fcp(m: Model, fcp: dict, parent_is_mf: bool) -> list[str]:
    """Clause 6.6.4: the tags of the FCP against what the package gave."""
    problems = []
    name = "/".join(f"{x:04X}" if isinstance(x, int) else ("ADF" if x == "ADF" else x.hex().upper()) for x in m.path)
    got82 = fcp.get(0x82, b"")
    # Every octet of the descriptor the package gives; a record file's count of records follows from its size.
    if m.descriptor and got82[:len(m.descriptor)] != m.descriptor:
        problems.append(f"{name}: '82' {got82.hex()} where the package has {m.descriptor.hex()}")
    if m.template and not m.descriptor_given:
        problems += template_descriptor(name, m, got82)
    if m.kind in ("LF", "CY") and m.record_length and (len(got82) < 4 or int.from_bytes(got82[2:4], "big") != m.record_length):
        problems.append(f"{name}: record length in '82' {got82.hex()}, the package {m.record_length}")
    if m.kind in ("LF", "CY") and m.record_length and len(got82) >= 5 and got82[4] != m.size // m.record_length:
        problems.append(f"{name}: number of records in '82' {got82.hex()}, the package {m.size // m.record_length}")
    # Clause 6.6.4: '83' "for the card it is mandatory to return for MF and DF, it is optional for ADF"; an EF's too.
    if m.kind != "ADF" and (fcp.get(0x83) is None or int.from_bytes(fcp[0x83], "big") != m.fid):
        problems.append(f"{name}: '83' {fcp.get(0x83, b'').hex() or 'absent'} where the FID is {m.fid:04X}")
    if m.kind == "ADF" and 0x83 in fcp and int.from_bytes(fcp[0x83], "big") != m.fid:
        problems.append(f"{name}: '83' {fcp[0x83].hex()} where the temporary FID is {m.fid:04X}")
    if m.kind == "ADF" and fcp.get(0x84, b"") != m.dfname:
        problems.append(f"{name}: '84' {fcp.get(0x84, b'').hex()} where the dfName is {m.dfname.hex()}")
    if m.kind in ("TR", "LF", "CY") and int.from_bytes(fcp.get(0x80, b"\x00"), "big") != m.size:
        problems.append(f"{name}: '80' {fcp.get(0x80, b'').hex()} where efFileSize is {m.size}")
    if m.kind == "BT":
        problems += ber_tlv_fcp(name, m, fcp)
    if fcp.get(0x8A, b"") != bytes([m.lcsi]):
        problems.append(f"{name}: '8A' {fcp.get(0x8A, b'').hex()} where lcsi is {m.lcsi:02X}")
    expected8b = m.security if len(m.security) == 3 else (ARR_MF if parent_is_mf else ARR_OTHER).to_bytes(2, "big") + m.security
    if fcp.get(0x8B, b"") != expected8b:
        problems.append(f"{name}: '8B' {fcp.get(0x8B, b'').hex()} where {expected8b.hex()} follows")
    if m.kind in ("TR", "LF", "CY", "BT"):
        # Clause 6.6.4.2: III for a file made by generic file management; I (version 2.2 or later) and II for a template
        # file, whose SFI derive() writes as given: the one listed in Annex A, or none ("not supported").
        sfi = fcp.get(0x88)
        if m.sfi == b"":
            if sfi != b"":
                problems.append(f"{name}: '88' {sfi!r} where the package gives no SFI")
        elif m.sfi is not None:
            want = m.sfi[0] >> 3
            if not (sfi is not None and len(sfi) == 1 and sfi[0] >> 3 == want) and not (sfi is None and want == (m.fid & 0x1F)):
                problems.append(f"{name}: '88' {sfi!r} where shortEFID is {m.sfi.hex()}")
        elif sfi is not None and len(sfi) == 1 and sfi[0] >> 3 != (m.fid & 0x1F):
            problems.append(f"{name}: '88' {sfi.hex()} where the FID gives {(m.fid & 0x1F):02X}")
    if m.kind in ("MF", "DF", "ADF") and m.pins:
        c6 = fcp.get(0xC6, b"")
        refs = set()
        i = 0
        while i + 2 <= len(c6):
            if c6[i] == 0x83 and c6[i + 1] == 1:
                refs.add(c6[i + 2])
            i += 2 + c6[i + 1]
        missing = [r for r in m.pins if r not in ADMIN_KEYS and r not in refs]
        if missing:
            problems.append(f"{name}: 'C6' lacks key references {[f'{r:02X}' for r in missing]}")
    return problems


# TS 102 221 v18.4 Table 11.5 (page 91), the file descriptor byte: b8 0; b7 1 a shareable file; b6 to b4 '000' a working
# EF, '001' an internal EF, '111' with b3 to b1 '000' a DF or ADF and with '001' a BER-TLV EF; b3 to b1 '001'
# transparent, '010' linear fixed, '110' cyclic.
STRUCTURE = {"TR": 0x01, "LF": 0x02, "CY": 0x06}
SHAREABLE = 0x40


def template_descriptor(name: str, m: Model, got82: bytes) -> list[str]:
    """Test specification clause 6.6.4.5 (pages 54, 55), a template file without fileDescriptor: working and internal EF
    both accepted; for version 2.3 or later the file accessibility checked against Annex A clause 9.1 (page 70): "All the
    files defined in the templates shall have, by default, shareable/not-shareable bit in the file descriptor set to
    'shareable'"."""
    if not got82:
        return [f"{name}: no '82'"]
    b = got82[0]
    if b & 0x80:
        return [f"{name}: '82' {got82.hex()}, b8 set"]
    problems = []
    if not b & SHAREABLE:
        problems.append(f"{name}: '82' {got82.hex()} not shareable, where Annex A clause 9.1 has every template file shareable")
    kind = (b >> 3) & 0x07
    if m.kind in ("MF", "DF", "ADF"):
        ok = kind == 0x07 and b & 0x07 == 0x00
    elif m.kind == "BT":
        ok = kind == 0x07 and b & 0x07 == 0x01
    else:
        ok = kind in (0x00, 0x01) and b & 0x07 == STRUCTURE[m.kind]
    if not ok:
        problems.append(f"{name}: '82' {got82.hex()} is no {m.kind} by TS 102 221 Table 11.5")
    return problems


def ber_tlv_fcp(name: str, m: Model, fcp: dict) -> list[str]:
    """A BER-TLV file: '80' the length of its content (clause 6.6.4.8, page 55); 'A5', when returned, with '83' present,
    '84' the fileDetails, '85' efFileSize and '86' the maximumFileSize the package configures (clause 6.6.4.1, page 53,
    implementations of version 3.1 or later; fileDetails "01" when not given, technical specification clause 8.3.2,
    page 28)."""
    problems = []
    if int.from_bytes(fcp.get(0x80, b"\x00"), "big") != len(m.content):
        problems.append(f"{name}: '80' {fcp.get(0x80, b'').hex()} where the content is {len(m.content)} bytes")
    if 0xA5 in fcp:
        a5 = tlv(fcp[0xA5])
        details = bytes((m.prop or {}).get("fileDetails", b"\x01"))
        if 0x83 not in a5:
            problems.append(f"{name}: 'A5' without '83'")
        if a5.get(0x84) != details:
            problems.append(f"{name}: 'A5' '84' {a5.get(0x84, b'').hex() or 'absent'} where fileDetails is {details.hex()}")
        if 0x85 not in a5 or int.from_bytes(a5[0x85], "big") != m.size:
            problems.append(f"{name}: 'A5' '85' {a5.get(0x85, b'').hex() or 'absent'} where efFileSize is {m.size}")
        maximum = (m.prop or {}).get("maximumFileSize")
        if maximum is not None and (0x86 not in a5 or int.from_bytes(a5[0x86], "big") != int.from_bytes(bytes(maximum), "big")):
            problems.append(f"{name}: 'A5' '86' {a5.get(0x86, b'').hex() or 'absent'} where maximumFileSize is {bytes(maximum).hex()}")
    return problems


def read(card: Card, m: Model) -> tuple[bytes, int]:
    if m.kind == "TR":
        out = b""
        while len(out) < m.size:
            n = min(255, m.size - len(out))
            data, sw = card.send(bytes([0x00, 0xB0, len(out) >> 8, len(out) & 0xFF, n]))
            if sw != 0x9000:
                return out, sw
            out += data
        return out, 0x9000
    out = b""
    for r in range(1, m.size // m.record_length + 1):
        data, sw = card.send(bytes([0x00, 0xB2, r, 0x04, m.record_length]))
        if sw != 0x9000:
            return out, sw
        out += data
    return out, 0x9000


def pins_of(pes) -> list[tuple[int, bytes, bool]]:
    """Every PIN the package sets: its key reference, value, and whether it is a global one (an MF's)."""
    out = []
    for pe in pes.pe_list:
        if pe.type != "pinCodes":
            continue
        codes = pe.decoded["pinCodes"]
        if codes[0] != "pinconfig":
            continue
        for c in codes[1]:
            ref = int(c["keyReference"])
            out.append((ref, bytes(c["pinValue"]), ref < 0x80))
    return out


def main() -> int:
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    package, host, flash = sys.argv[1], sys.argv[2], sys.argv[3]
    skips = []
    if "--skip" in sys.argv:
        for spec in sys.argv[sys.argv.index("--skip") + 1].split(","):
            parts = spec.split("/")
            if parts[0] == "ADF":
                skips.append(("ADF", tuple(int(x, 16) for x in parts[1:])))
            else:
                skips.append(("MF", tuple(int(x, 16) for x in parts)))

    def skipped(m: Model) -> bool:
        for root, fids in skips:
            if root == "ADF" and m.path[0] == "ADF" and tuple(m.path[2:]) == fids:
                return True
            if root == "MF" and m.path == fids:
                return True
        return False
    pes = Package(open(package, "rb").read())
    files, unchecked = walk(pes)
    pins = pins_of(pes)
    card = Card(host, flash)
    problems = []
    checked = read_count = 0
    # The PINs a reading needs (clause 6.6.5.3): the global ones from the MF.
    card.send(bytes.fromhex("00A40004023F0000"))
    for ref, value, is_global in pins:
        if is_global:
            card.send(bytes([0x00, 0x20, 0x00, ref, len(value)]) + value)
    for path, m in files.items():
        data, sw = select(card, m)
        name = "/".join(f"{x:04X}" if isinstance(x, int) else ("ADF" if x == "ADF" else x.hex().upper()) for x in m.path)
        if sw != 0x9000:
            problems.append(f"{name}: SELECT answered {sw:04X}")
            continue
        checked += 1
        if m.kind == "ADF":
            for ref, value, is_global in pins:
                if not is_global:
                    card.send(bytes([0x00, 0x20, 0x00, ref, len(value)]) + value)
        outer = tlv(data)
        fcp = tlv(outer.get(0x62, b""))
        parent_is_mf = m.kind in ("MF", "ADF") or (m.path[0] == MF and len(m.path) == 2)
        if m.fid != EF_UMPC:
            problems += check_fcp(m, fcp, parent_is_mf)
        if m.kind in ("TR", "LF", "CY") and not skipped(m) and m.fid != EF_UMPC:
            if m.link is not None and m.size == 0:
                problems.append(f"{name}: a link to {m.link}, a file the package does not make before it")
                continue
            if m.size == 0 or (m.kind != "TR" and m.record_length == 0):
                problems.append(f"{name}: its size did not follow from the package")
                continue
            got, sw = read(card, m)
            read_count += 1
            if sw != 0x9000:
                problems.append(f"{name}: READ answered {sw:04X}")
            elif got != bytes(m.content[:m.size]):
                problems.append(f"{name}: content {got.hex()[:64]} where the package gives {bytes(m.content).hex()[:64]}")
    card.close()
    for p in problems:
        print("FAILED", p)
    print(f"TCA file check: {checked} of {len(files)} files selected and their FCP checked, {read_count} read, "
          f"{len(problems)} problems; not derived here: {', '.join(unchecked) if unchecked else 'none'}")
    # A case with elements this tool does not derive is not checked whole: no pass for it.
    return 1 if problems else (2 if unchecked else 0)


def self_test() -> int:
    """TCA v3.4.1 clause 8.3.5 (page 45): "LF file with 100 records and 20 bytes per record: "fillFileOffset": 20 sets
    "fillFilePointer" to beginning of record 2 (Byte 21) "fillFileContent": 00 updates byte 21 ... "fillFileOffset": 24
    sets "fillFilePointer" pointer to beginning of record 3 byte 6 (Byte 46) "fillFileContent":
    00112233445566778899AABBCCDDEEFF updates byte 46 to 61"."""

    class Element:
        type = "genericFileManagement"
        identification = 1
        files = None
        decoded = {"fileManagementCMD": [[
            ("filePath", b""),
            ("createFCP", {"fileDescriptor": bytes.fromhex("42210014"), "fileID": bytes.fromhex("6F01"), "efFileSize": (2000).to_bytes(2, "big")}),
            ("fillFileOffset", 20), ("fillFileContent", b"\x00"),
            ("fillFileOffset", 24), ("fillFileContent", bytes.fromhex("00112233445566778899AABBCCDDEEFF")),
        ]]}

    class Sequence:
        pe_list = [Element()]

    files, _ = walk(Sequence())
    m = files[(MF, 0x6F01)]
    want = bytearray(b"\xff" * 2000)
    want[20] = 0x00
    want[45:61] = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    ok = m.kind == "LF" and m.record_length == 20 and m.size == 2000 and bytes(m.content) == bytes(want)
    print(f"clause 8.3.5's example: {'as the clause has it' if ok else 'FAILED: not as the clause has it'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
