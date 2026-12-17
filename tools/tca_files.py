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

"""UrdOS: the file steps of the TCA v3.4 test cases, read whole and carried out on the card.

The steps select and read the files a loaded profile has and hold them to the package (eUICC Profile Package
Interoperability Test Specification v3.4, clause 6.6.4 for the FCP, pages 52 to 55, and clause 6.6.5 for the content,
page 55): "Select all files in <directory> and verify their FCPs", "Read all files in <directory> [except ...] and
verify their content", one file by its name or path, a file that shall not exist, the service table's bits. What each
file has to be is derived from the package alone, by tools/tca_check.py `derive` (generic file management by clause
8.3.5, templates by clauses 8.3.1 to 8.3.4 and Annex A of the technical specification v3.4.1, pySim's tables with the
page's corrections), never from the card's answer.

Directories. A name the steps use is a place (TS 102 221 v18.4 clause 8.6 page 66: DF TELECOM '7F10', DF CD '7F11'; TS
31.102 v19.5 clause 4.3 page 136: under ADF USIM DF PHONEBOOK '5F3A', DF GSM-ACCESS '5F3B', DF 5GS '5FC0', DF SAIP
'5FD0', DF SNPN '5FE0', DF 5G_ProSe '5FF0'; ADF USIM and ADF ISIM by the 3GPP application code of their AID, TS 101 220
v19.0 Annex E Table E.1 page 29) or, where no place tells them apart, the element that makes the files: OPT USIM, OPT
ISIM and OPT IoT are the files of the optional USIM / ISIM / IoT template's element (they stand in the same ADF as the
mandatory ones), DF CUSTOM the files of the DF-CUSTOM-by-Generic-File-Management element of the case's list. "All files
in MF" is the MF and the EFs directly in it (the cases test DF CD, DF TELECOM and the ADFs in steps of their own); "all
files in" a DF or ADF is its whole subtree, without the files another step of the same case names. "DF LINK (fileID
'xxxx')" is a DF link under the MF (clause 8.3.5, "Create DF Link"): its own FCP carries the named DF's descriptor and
PIN status template, and "all files in" it are the named DF's files, selected and read by paths through the link.

The PINs a reading needs (clause 6.6.5.3) are verified from the package's PE-PINCodes, each local PIN in the ADF it
follows; a step that verifies PINs resets the card before and after it, so that no step after it inherits the security
state. A step that selects one file ("Select ef X from Y") sends the SELECT and nothing else, and leaves the file
current for the command steps after it.
"""
from __future__ import annotations

import dataclasses
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import tca_check  # noqa: E402
import tca_steps  # noqa: E402
from tca_steps import Unread  # noqa: E402

MF = tca_check.MF
# TS 102 221 v18.4 clause 8.6 (page 66): '7F10' DF TELECOM, '7F11' DF CD.
DF_TELECOM, DF_CD = 0x7F10, 0x7F11
# TS 31.102 v19.5 clause 4.3 (page 136): DFs at the USIM ADF level.
USIM_DFS = {"PHONEBOOK": 0x5F3A, "GSM ACCESS": 0x5F3B, "5GS": 0x5FC0, "SAIP": 0x5FD0, "SNPN": 0x5FE0, "5G PROSE": 0x5FF0}
# TS 31.102 v19.5 clause 4.6.0 (page 276): DFs at the TELECOM level.
TELECOM_DFS = {"GRAPHICS": 0x5F50, "PHONEBOOK": 0x5F3A, "MULTIMEDIA": 0x5F3B, "MMSS": 0x5F3C}
# TS 31.102 v19.5 clause 4.2.8 (page 33): EF UST '6F38'; TS 31.103 v19 clause 4.2.7 (page 16): EF IST '6F07';
# TS 102 221 v18.4 Table 13.8 (page 155): EF UMPC '2F08' at the MF.
EF_UST, EF_IST, EF_UMPC = 0x6F38, 0x6F07, 0x2F08
# TS 102 221 v18.4 Table 10.14 (page 84): '6A82' file not found.
SW_NOT_FOUND = 0x6A82
# TCA technical specification v2.3.1 clause 9.5.1 (page 63): EF EPSLOCI's default, 'FFFFFFFFFFFFFFFFFFFFFFFF'
# 'FFFFFF000001' (18 bytes), the value step 4 of 8.2.3.19 names ("Section 9.5.1 of [SA PP TS] v2.3").
EPSLOCI_DEFAULT_2_3 = bytes.fromhex("FFFFFFFFFFFFFFFFFFFFFFFF" "FFFFFF000001")

# A PE a step names that the case's list (clause 8.2) does not have: the element of the list the step means.
MISNAMED = {("8.2.3.38", "v3", "PE-OPT-USIM-by-Template-8-v34"): "PE-OPT-USIM-by-Template-10-v4"}

DIR = r"(MF|DF CD|DF CUSTOM|DF TELECOM|ADF USIM|OPT USIM|OPT IoT|ADF ISIM|OPT ISIM|DF GSM ACCESS|DF Phonebook|DF 5GS|DF SNPN|DF 5G PROSE|DF SAIP)"
PE_NAME = r"(PE-[A-Za-z0-9-]+?)"
EF_LIST = r"((?:EF [A-Z0-9_]+)(?:(?:, | and )EF [A-Z0-9_]+)*)"


# ----------------------------------------------------------------------------------------------------------------- forms

def _only(text: str, package: str) -> tuple[list[str], str]:
    """The "Only those files shall be present which are explicitly included in <PE>" sentences, the one for the package's
    version chosen; and the text left."""
    named = []
    pattern = re.compile(r"\s*When Profile Package v(\d) is installed:? [Oo]nly those files shall be present which are explicitly "
                         r"included in " + PE_NAME + r"(?:\.|(?= When)|$)")
    while True:
        m = pattern.match(text)
        if not m:
            break
        if f"v{m.group(1)}" == package:
            named.append(m.group(2))
        text = text[m.end():]
    m = re.match(r"\s*Only those files shall be present which are explicitly included in " + PE_NAME + r"(?:\.|(?= EF)|$)", text)
    if m:
        named.append(m.group(1))
        text = text[m.end():]
    return named, text


def _not_present(text: str) -> tuple[list[str], str]:
    m = re.match(r"\s*" + EF_LIST + r" shall not be present\.?", text)
    if not m:
        return [], text
    return re.findall(r"EF ([A-Z0-9_]+)", m.group(1)), text[m.end():]


def parse(text: str, package: str = "v3") -> dict | None:
    """The step read whole: a dict of what it asks, or None when a sentence is left over."""
    t = text.strip()
    # Select all files in <dir> and verify their FCPs [Only those ...] [EF ... shall not be present]
    m = re.match(r"Select all files in (?:" + DIR + r" )?and verify their FCPs\.?", t)
    if m:
        rest = t[m.end():]
        only, rest = _only(rest, package)
        absent, rest = _not_present(rest)
        if rest.strip():
            return None
        return {"form": "select-all", "dir": m.group(1), "only": only, "absent": absent}
    m = re.match(r"Read all files in " + DIR + r"(?: except (?:the )?EF (UMPC|UST|IST))? and verify (?:their|the) content\.?", t)
    if m:
        rest = t[m.end():]
        absent, rest = _not_present(rest)
        if rest.strip():
            return None
        return {"form": "read-all", "dir": m.group(1), "except": m.group(2), "absent": absent}
    m = re.fullmatch(r"Select EF (GID1) and EF (GID2) from (OPT USIM) and verify their FCPs\.?", t)
    if m:
        return {"form": "select-named", "names": [m.group(1), m.group(2)], "dir": m.group(3)}
    m = re.fullmatch(r"Read EF (GID1) and EF (GID2) in (OPT USIM) and verify that EF \1 and EF \2 are created with content \"([0-9A-F]+)\"", t)
    if m:
        return {"form": "read-named", "names": [m.group(1), m.group(2)], "dir": m.group(3), "content": bytes.fromhex(m.group(4))}
    m = re.fullmatch(r"Select the three instances of EF ICON in DF CD and verify their FCPs\. The file ID of the 2nd instance of EF ICON "
                     r"shall be set to \"([0-9A-F]{4})\" The file ID of the 3rd instance of EF ICON shall be set to \"([0-9A-F]{4})\"", t)
    if m:
        return {"form": "icons", "check": "fcp", "fids": [int(m.group(1), 16), int(m.group(2), 16)]}
    m = re.fullmatch(r"Read the three instances of EF ICON in DF CD and verify their content\.", t)
    if m:
        return {"form": "icons", "check": "content", "fids": None}
    m = re.fullmatch(r"Select (DF LINK|DF GSM ACCESS) \(fileID '([0-9A-F]{4})'\),?(?: as defined in ([A-Za-z0-9-]+))? and verify that it does not "
                     r"exist e\.g\. SW '6A82'\.", t)
    if m:
        return {"form": "missing", "name": m.group(1), "fid": int(m.group(2), 16), "element": m.group(3)}
    m = re.fullmatch(r"Select and read ef-epsloci in ADF USIM and verify that the content is the same as the default value defined in "
                     r"Section 9\.5\.1 of \[SA PP TS\] v2\.3", t)
    if m:
        return {"form": "epsloci"}
    m = re.fullmatch(r"(Select and read|Select|Read) the file ((?:[0-9A-F]{4}/)*[0-9A-F]{4}) and verify that its (content|FCP) is the same as "
                     r"defined in ([A-Za-z0-9-]+)", t)
    if m:
        verb = m.group(1)
        if (verb == "Read" and m.group(3) != "content") or (verb == "Select" and m.group(3) != "FCP"):
            return None
        return {"form": "path", "path": m.group(2), "check": m.group(3), "element": m.group(4)}
    m = re.fullmatch(r"(Select and read|Read) the file ((?:[0-9A-F]{4}/)*[0-9A-F]{4}) and verify that its content is the same as the file "
                     r"((?:[0-9A-F]{4}/)*[0-9A-F]{4}) has", t)
    if m:
        return {"form": "same", "path": m.group(2), "other": m.group(3), "check": "content"}
    m = re.fullmatch(r"Select the file ((?:[0-9A-F]{4}/)*[0-9A-F]{4}) and verify that its fileDescriptor, and efFileSize is the same as the file "
                     r"((?:[0-9A-F]{4}/)*[0-9A-F]{4}) has", t)
    if m:
        return {"form": "same", "path": m.group(1), "other": m.group(2), "check": "descriptor"}
    # A DF link (TCA v3.4 test cases 8.2.3.9 steps 6 to 8 and 8.2.3.40 step 4; technical specification v3.4.1 clause
    # 8.3.5, "Create DF Link", page 46): the link itself, the files of the DF it names seen through it, its descriptor.
    m = re.fullmatch(r"Select DF LINK \(fileID '([0-9A-F]{4})'\) and verify its FCP, as defined in ([A-Za-z0-9-]+)\.?", t)
    if m:
        return {"form": "link", "fid": int(m.group(1), 16), "element": m.group(2)}
    m = re.fullmatch(r"(Select|Read) all files in DF LINK \(fileID '([0-9A-F]{4})'\)(?: as defined in the ([A-Za-z0-9-]+))? and verify their "
                     r"(FCP|content)\.?", t)
    if m:
        if (m.group(1) == "Select") != (m.group(4) == "FCP"):
            return None
        return {"form": "link-files", "fid": int(m.group(2), 16), "element": m.group(3), "check": m.group(4)}
    m = re.fullmatch(r"Select DF LINK \(fileID '([0-9A-F]{4})'\) and verify that its fileDescriptor is the same as defined for DF "
                     r"'([0-9A-F]{4})'\.?", t)
    if m:
        return {"form": "link-descriptor", "fid": int(m.group(1), 16), "other": int(m.group(2), 16)}
    if re.fullmatch(r"Select EF UMPC from MF\.", t):
        return {"form": "select-one", "where": "mf", "name": "UMPC", "fid": EF_UMPC}
    m = re.fullmatch(r"Read EF UMPC in MF and verify the second byte of content as 'FF\"", t)
    if m:
        return {"form": "umpc"}
    m = re.fullmatch(r"Select EF UST from the ADF USIM and ensure that service no (\d+) and service no (\d+) are not available\.", t)
    if m:
        return {"form": "services", "services": [int(m.group(1)), int(m.group(2))]}
    # 8.2.11.6 and 8.2.11.9 step 4 name one service ("service no 69 is not available").
    m = re.fullmatch(r"Select EF UST from the ADF USIM and ensure that service no (\d+) is not available\.", t)
    if m:
        return {"form": "services", "services": [int(m.group(1))]}
    # One file: "Select ef-ust (File ID '6F38')." and "Select ef <name> [(File ID 'xxxx')] from the <place>".
    m = re.fullmatch(r"Select ef[- ]?([a-z0-9]+)(?: \(File ID '([0-9A-F]{4})'\))?(?: from (?:the )?(.+?))?\.?", t)
    if m:
        where = m.group(3)
        place = _place(where) if where is not None else ("current",)
        if place is None:
            return None
        if where is None and m.group(2) is None:
            return None
        return {"form": "select-one", "where": place, "name": m.group(1).upper(), "fid": int(m.group(2), 16) if m.group(2) else None}
    return None


def _place(where: str) -> tuple | None:
    """The place of "from the df mmss in df telecom", "from the Custom ADF (File ID '7FA1')", "from ADF USIM"."""
    w = re.sub(r"\s+", " ", where.strip())
    m = re.fullmatch(r"(?i)custom adf \(file id '([0-9A-F]{4})'\)", w)
    if m:
        return ("adf-temporary", int(m.group(1), 16))
    if re.fullmatch(r"(?i)adf usim", w):
        return ("usim",)
    if re.fullmatch(r"(?i)df cd", w):
        return ("mf", DF_CD)
    if re.fullmatch(r"(?i)df telecom", w):
        return ("mf", DF_TELECOM)
    m = re.fullmatch(r"(?i)df (graphics|phonebook|multimedia|mmss) in df telecom", w)
    if m:
        return ("mf", DF_TELECOM, TELECOM_DFS[m.group(1).upper()])
    return None


def claims(text: str) -> bool:
    try:
        return parse(text, "v3") is not None and parse(text, "v2") is not None
    except Unread:
        return False


# ------------------------------------------------------------------------------------------------------------ the model

def model(ctx) -> dict:
    """The package's files (tools/tca_check.py derive), kept for the case; with the elements the case's PEStatus step
    says the eUICC refuses, and the names of the case's list by identification."""
    cached = ctx.store.get("files.model")
    if cached is not None:
        return cached
    derived = tca_check.derive(ctx.elements)
    names = {v: k for k, v in ctx.identifications.items()}
    refused, partial = set(), set()
    steps = tca_steps.case_steps(ctx.case, ctx.package)
    for s in steps:
        if s.family != "pestatus" or re.match(r"\s*eUICC respon(?:ds|se) with PEStatus containing status ok \(0\)", s.text, re.I):
            continue
        # An element named in an answer other than ok: refused whole, unless the answer gives additional-information
        # (a warning: the element is installed without what that information names, and the step after says what).
        for name in re.findall(r"identification (?:of |o )(?:PE[- ]?)?([A-Za-z0-9-]+)", s.text):
            for candidate in (name, "PE-" + name):
                if candidate in ctx.identifications:
                    ident = ctx.identifications[candidate]
                    if re.search(r"additional-information field set", s.text) and not re.search(r"no additional-information", s.text):
                        partial.add(ident)
                    else:
                        refused.add(ident)
    other_steps = [s for s in steps if s.family == "files"]
    cached = {"derived": derived, "names": names, "refused": refused, "partial": partial, "steps": other_steps}
    ctx.store["files.model"] = cached
    return cached


def _name(path: tuple) -> str:
    return "/".join(f"{x:04X}" if isinstance(x, int) else ("ADF" if x == "ADF" else x.hex().upper()) for x in path)


def _usim_adfs(files: dict, kind: str = "usim") -> list:
    return [p for p, m in files.items() if m.kind == "ADF" and tca_check.adf_kind(p[1]) == kind]


def _element_matches(name: str, directory: str) -> bool:
    pattern = {"OPT USIM": r"^(PE-)?OPT-USIM", "OPT ISIM": r"^(PE-)?OPT-ISIM", "OPT IoT": r"^(PE-)?OPT-IoT",
               "DF CUSTOM": r"^DF-CUSTOM"}[directory]
    return re.match(pattern, name) is not None


def _location(directory: str, files: dict) -> list:
    """The paths a directory name stands at."""
    if directory == "MF":
        return [(MF,)]
    if directory == "DF CD":
        return [(MF, DF_CD)]
    if directory == "DF TELECOM":
        return [(MF, DF_TELECOM)]
    if directory == "ADF USIM":
        return _usim_adfs(files, "usim")
    if directory == "ADF ISIM":
        return _usim_adfs(files, "isim")
    key = directory[3:].upper()
    if key in USIM_DFS:
        return [adf + (USIM_DFS[key],) for adf in _usim_adfs(files, "usim")]
    raise Unread(f"no place for '{directory}'")


def _in(path: tuple, prefix: tuple) -> bool:
    return path[:len(prefix)] == prefix


def members(ctx, directory: str, this_step) -> tuple[list, list]:
    """The files of a directory name as the package makes them, and the paths of its template files that shall not be
    there (clause 6.6.4.4)."""
    mo = model(ctx)
    files, names = mo["derived"].files, mo["names"]
    skip = mo["refused"]
    if directory in ("OPT USIM", "OPT ISIM", "OPT IoT", "DF CUSTOM"):
        idents = {i for i, n in names.items() if _element_matches(n, directory)}
        if not idents:
            raise Unread(f"no element of the case's list is '{directory}'")
        chosen = [m for m in files.values() if m.ident in idents and m.ident not in skip]
        absent = [p for p, (i, _r) in mo["derived"].absent.items() if i in idents and p not in files]
        return chosen, absent
    places = _location(directory, files)
    # What another step of the case names is that step's.
    others_elements, others_places = set(), []
    for s in mo["steps"]:
        if s is this_step:
            continue
        f = parse(s.text, ctx.package)
        if not f or "dir" not in f or f["dir"] == directory or f["dir"] is None:
            continue
        if f["dir"] in ("OPT USIM", "OPT ISIM", "OPT IoT", "DF CUSTOM"):
            others_elements |= {i for i, n in names.items() if _element_matches(n, f["dir"])}
        else:
            others_places += [p for p in _location(f["dir"], files) if not any(p == q for q in places)]
    chosen = []
    for p, m in files.items():
        if m.ident in skip or m.ident in others_elements:
            continue
        if any(_in(p, q) and len(q) > 1 for q in others_places if any(_in(q, r) for r in places)):
            continue
        for q in places:
            if directory == "MF":
                if p == (MF,) or (len(p) == 2 and p[0] == MF and m.kind not in ("DF", "ADF")):
                    chosen.append(m)
            elif _in(p, q):
                chosen.append(m)
    absent = []
    for p, (i, _r) in mo["derived"].absent.items():
        if p in files or i in skip or i in others_elements:
            continue
        if any(_in(p, q) for q in places) and not (directory == "MF" and len(p) > 2):
            absent.append(p)
    return chosen, absent


# ------------------------------------------------------------------------------------------------------------- the card

def _select(ctx, m) -> tuple[bytes, int]:
    return tca_check.select(ctx.card, m)


def _select_path(ctx, path: tuple) -> tuple[bytes, int]:
    """SELECT with the FCP: under an ADF its AID, then each FID; under the MF by path from the MF."""
    m = tca_check.Model(path=path, kind="ADF" if path[0] == "ADF" and len(path) == 2 else "TR", fid=0)
    return tca_check.select(ctx.card, m)


def _fcp(data: bytes) -> dict:
    return tca_check.tlv(tca_check.tlv(data).get(0x62, b""))


def _parent_is_mf(m) -> bool:
    return m.kind in ("MF", "ADF") or (m.path[0] == MF and len(m.path) == 2)


def _verify_pins(ctx, mo, adf: tuple | None) -> None:
    """Clause 6.6.5.3: the PINs a reading needs, from the package: the global ones at the MF, an ADF's local ones in it.
    A PIN the card refuses once is not presented again in the case (its retry counter is the card's)."""
    failed = ctx.store.setdefault("files.pin_refused", set())
    d = mo["derived"]
    if adf is None:
        ctx.card.send(bytes.fromhex("00A40004023F0000"))
        pins = d.global_pins
    else:
        ctx.card.send(bytes([0x00, 0xA4, 0x04, 0x04, len(adf[1])]) + adf[1] + b"\x00")
        pins = d.adf_pins.get(adf, [])
    for ref, value in pins:
        key = (adf, ref)
        if key in failed:
            continue
        _data, sw = ctx.card.send(bytes([0x00, 0x20, 0x00, ref, len(value)]) + value)
        if sw >> 8 == 0x63 or sw == 0x6983:
            failed.add(key)


def ber_tags(data: bytes) -> list[bytes]:
    out, i = [], 0
    while i < len(data):
        start = i
        i += 1
        if data[start] & 0x1F == 0x1F:
            while i < len(data) and data[i] & 0x80:
                i += 1
            i += 1
        out.append(data[start:i])
    return out


def _read(ctx, m) -> tuple[bytes, int]:
    return tca_check.read(ctx.card, m)


def check_files(ctx, mo, chosen: list, fcp: bool, content: bool, skip_content: set) -> list[str]:
    """Each file: selected, its FCP held to the package (clause 6.6.4), its content read and held to the package (clause
    6.6.5) after the PINs it needs."""
    problems = []
    ordered = sorted(chosen, key=lambda m: (0 if m.path[0] == MF else 1, str(m.path[1]) if m.path[0] == "ADF" else "", len(m.path), m.path[1:] if m.path[0] == MF else m.path[2:]))
    nd = mo["derived"].not_derived
    blocked = [nd[m.ident] for m in ordered if m.ident in nd]
    if blocked:
        raise Unread(f"files not derived: {sorted(set(blocked))[:3]}")
    if content:
        _verify_pins(ctx, mo, None)
    current_adf = None
    for m in ordered:
        name = _name(m.path)
        adf = m.path[:2] if m.path[0] == "ADF" else None
        if content and adf is not None and adf != current_adf:
            _verify_pins(ctx, mo, adf)
            current_adf = adf
        data, sw = _select(ctx, m)
        if sw != 0x9000:
            problems.append(f"{name}: SELECT answered {sw:04X}, where the package makes the file ({m.element})")
            continue
        umpc = m.path == (MF, EF_UMPC)
        if fcp and not umpc:
            # Clause 6.6.4.7: for EF UMPC only the presence of the file.
            problems += tca_check.check_fcp(m, _fcp(data), _parent_is_mf(m))
        if content and m.kind in ("TR", "LF", "CY", "BT") and not umpc and m.path not in skip_content:
            problems += _check_content(ctx, m, name)
    return problems


def ber_objects(data: bytes) -> list[tuple[bytes, bytes]]:
    """The BER-TLV objects of a file's content, (tag, the whole object), in order (ISO/IEC 8825-1 tags and lengths)."""
    out, i = [], 0
    while i < len(data):
        start = i
        i += 1
        if data[start] & 0x1F == 0x1F:
            while i < len(data) and data[i] & 0x80:
                i += 1
            i += 1
        tag = data[start:i]
        if i >= len(data):
            raise Unread(f"BER-TLV content cut after tag {tag.hex()}")
        n = data[i]
        i += 1
        if n & 0x80:
            count = n & 0x7F
            n = int.from_bytes(data[i:i + count], "big")
            i += count
        i += n
        if i > len(data):
            raise Unread(f"BER-TLV object {tag.hex()} longer than the content")
        out.append((tag, data[start:i]))
    return out


def _retrieve(ctx, data_field: bytes) -> tuple[bytes, int]:
    """RETRIEVE DATA (TS 102 221 v18.4 clause 11.3.1, pages 144 and 145): CLA '80', INS 'CB', P1 '00', P2 '80' first
    block of the current EF, data the tag; '62F1' / '62F2' more data, fetched with P2 '00' next block."""
    data, sw = ctx.card.send(bytes([0x80, 0xCB, 0x00, 0x80, len(data_field)]) + data_field + b"\x00")
    collected = data
    rounds = 0
    while sw in (0x62F1, 0x62F2) and rounds < 64:
        more, sw = ctx.card.send(bytes([0x80, 0xCB, 0x00, 0x00, 0x00]))
        collected += more
        rounds += 1
    return collected, sw


def _check_content(ctx, m, name: str) -> list[str]:
    if m.kind == "BT":
        # Clause 6.6.5.2 (page 55): a BER-TLV file without content answers RETRIEVE DATA with tag '5C' (the list of the
        # tags allocated, clause 11.3.1.2) with an empty tag list; one with content, each object the package gives.
        objects = ber_objects(bytes(m.content))
        data, sw = _retrieve(ctx, b"\x5c")
        want = b"".join(tag for tag, _o in objects)
        if sw != 0x9000:
            return [f"{name}: RETRIEVE DATA of the tag list answered {sw:04X}"]
        got = data[2:] if data[:1] == b"\x5c" and len(data) >= 2 and data[1] == len(data) - 2 else None
        if got is None or sorted(ber_tags(got)) != sorted(ber_tags(want)):
            return [f"{name}: RETRIEVE DATA of the tag list answered {data.hex()}, where the package's tags are {want.hex() or 'none'}"]
        problems = []
        for tag, whole in objects:
            got, sw = _retrieve(ctx, tag)
            if sw != 0x9000 or got != whole:
                problems.append(f"{name}: RETRIEVE DATA {tag.hex()} answered {got.hex()[:64]} {sw:04X}, where the package gives {whole.hex()[:64]}")
        return problems
    if m.link is not None and m.size == 0:
        return [f"{name}: a link to {_name(m.link)}, a file the package does not make before it"]
    if m.size == 0 or (m.kind != "TR" and m.record_length == 0):
        raise Unread(f"{name}: its size does not follow from the package")
    got, sw = _read(ctx, m)
    if sw != 0x9000:
        return [f"{name}: READ answered {sw:04X}"]
    want = bytes(m.content[:m.size])
    if got != want:
        at = next((i for i in range(min(len(got), len(want))) if got[i] != want[i]), min(len(got), len(want)))
        return [f"{name}: content differs at byte {at}: {got[at:at + 16].hex()} where the package gives {want[at:at + 16].hex()}"]
    return []


def check_absent(ctx, paths: list, why: str) -> list[str]:
    problems = []
    for p in sorted(paths, key=lambda p: (str(p[1]) if p[0] == "ADF" else "", len(p))):
        if p[0] == "ADF":
            _d, sw = ctx.card.send(bytes([0x00, 0xA4, 0x04, 0x04, len(p[1])]) + p[1] + b"\x00")
            if sw != 0x9000:
                continue
            for fid in p[2:]:
                _d, sw = ctx.card.send(bytes([0x00, 0xA4, 0x00, 0x04, 0x02]) + fid.to_bytes(2, "big") + b"\x00")
                if sw != 0x9000:
                    break
        else:
            _d, sw = _select_path(ctx, p)
        if sw == 0x9000:
            problems.append(f"{_name(p)}: present, where {why}")
    return problems


def _names_to_paths(mo, chosen_places: list, names: list[str], files_scope: list) -> list:
    """EF names of a "shall not be present" sentence: the template rows of that name in the directory's elements."""
    out = []
    d = mo["derived"]
    for n in names:
        found = [m.path for m in files_scope if m.name.replace(".", " ").upper() == f"EF {n}"]
        if not found:
            found = [p for p, (i, r) in d.absent.items() if r.upper().startswith(f"EF.{n} ")]
        if not found:
            raise Unread(f"EF {n}: no template row of that name in the package's elements")
        out += found
    return out


# --------------------------------------------------------------------------------------------------------------- run

def run(ctx, step) -> list[str]:
    form = parse(step.text, ctx.package)
    if form is None:
        raise Unread(f"files step not read: {step.text[:120]}")
    mo = model(ctx)
    kind = form["form"]
    if kind == "select-one":
        return _select_one(ctx, mo, form)
    ctx.card.reset()
    try:
        return _run(ctx, mo, form, step)
    finally:
        ctx.card.reset()


def _run(ctx, mo, form: dict, step) -> list[str]:
    kind = form["form"]
    files = mo["derived"].files
    if kind in ("select-all", "read-all"):
        directory = form["dir"]
        if directory is None:
            # 8.2.3.3 step 4 (page 391) names no directory; the step after it reads MF, as in every other case.
            nxt = [s for s in mo["steps"] if s.position == step.position + 1]
            if not nxt or not re.match(r"Read all files in MF\b", nxt[0].text):
                raise Unread("'Select all files in and verify their FCPs' names no directory")
            directory = "MF"
        for pe in form.get("only", []):
            if pe not in ctx.identifications:
                # 8.2.3.38 step 8 (v3) names PE-OPT-USIM-by-Template-8-v34 where the case's list has
                # PE-OPT-USIM-by-Template-10-v4: the one element of that template in the list is taken.
                if (ctx.case, ctx.package, pe) not in MISNAMED or MISNAMED[(ctx.case, ctx.package, pe)] not in ctx.identifications:
                    raise Unread(f"{pe} is not in the case's list")
        chosen, absent = members(ctx, directory, step)
        if not chosen:
            raise Unread(f"no file of '{directory}' in the package")
        named_absent = _names_to_paths(mo, [], form.get("absent", []), chosen) if form.get("absent") else []
        chosen = [m for m in chosen if m.path not in named_absent]
        if kind == "select-all":
            problems = check_files(ctx, mo, chosen, fcp=True, content=False, skip_content=set())
            problems += check_absent(ctx, absent, "clause 6.6.4.4 says it shall not be created")
        else:
            skip = set()
            if form["except"]:
                fid = {"UMPC": EF_UMPC, "UST": EF_UST, "IST": EF_IST}[form["except"]]
                skip = {m.path for m in chosen if m.fid == fid and (m.path[0] == MF if fid == EF_UMPC else m.path[0] == "ADF")}
            problems = check_files(ctx, mo, chosen, fcp=False, content=True, skip_content=skip)
        problems += check_absent(ctx, named_absent, "the step says it shall not be present")
        return problems
    if kind in ("select-named", "read-named"):
        chosen, _absent = members(ctx, form["dir"], step)
        picked = []
        for n in form["names"]:
            found = [m for m in chosen if m.name.upper() == f"EF.{n}"]
            if len(found) != 1:
                raise Unread(f"EF {n}: {len(found)} files of that name in {form['dir']}")
            picked += found
        if kind == "select-named":
            return check_files(ctx, mo, picked, fcp=True, content=False, skip_content=set())
        problems = []
        _verify_pins(ctx, mo, None)
        for m in picked:
            adf = m.path[:2] if m.path[0] == "ADF" else None
            if adf:
                _verify_pins(ctx, mo, adf)
            _d, sw = _select(ctx, m)
            if sw != 0x9000:
                problems.append(f"{_name(m.path)}: SELECT answered {sw:04X}")
                continue
            got, sw = _read(ctx, m)
            if sw != 0x9000 or got != form["content"]:
                problems.append(f"{_name(m.path)}: READ answered {got.hex()} {sw:04X}, where the step says {form['content'].hex()}")
        return problems
    if kind == "icons":
        icons = [m for m in files.values() if m.path[:2] == (MF, DF_CD) and m.name == "EF.ICON" and m.ident not in mo["refused"]]
        icons.sort(key=lambda m: list(files.values()).index(m))
        if len(icons) != 3:
            raise Unread(f"the package makes {len(icons)} EF ICON in DF CD, the step three")
        if form["fids"] is not None and [m.fid for m in icons[1:]] != form["fids"]:
            raise Unread(f"the package's EF ICON FIDs {[hex(m.fid) for m in icons]} are not the step's {form['fids']}")
        return check_files(ctx, mo, icons, fcp=form["check"] == "fcp", content=form["check"] == "content", skip_content=set())
    if kind == "missing":
        if form["name"] == "DF GSM ACCESS":
            if form["fid"] != USIM_DFS["GSM ACCESS"]:
                raise Unread("DF GSM ACCESS with another FID")
            paths = [adf + (form["fid"],) for adf in _usim_adfs(files)]
        else:
            if form["element"] not in ctx.identifications:
                raise Unread(f"{form['element']} is not in the case's list")
            ident = ctx.identifications[form["element"]]
            paths = [m.path for m in files.values() if m.ident == ident and m.fid == form["fid"] and m.kind == "DF"]
        if not paths:
            raise Unread(f"{form['name']} '{form['fid']:04X}': not made by the package's elements")
        problems = []
        for p in paths:
            if p[0] == "ADF":
                _d, sw = ctx.card.send(bytes([0x00, 0xA4, 0x04, 0x04, len(p[1])]) + p[1] + b"\x00")
                if sw != 0x9000:
                    problems.append(f"{_name(p[:2])}: SELECT answered {sw:04X}")
                    continue
                _d, sw = ctx.card.send(bytes([0x00, 0xA4, 0x00, 0x04, 0x02]) + p[2].to_bytes(2, "big") + b"\x00")
            else:
                _d, sw = _select_path(ctx, p)
            if sw != SW_NOT_FOUND:
                problems.append(f"{_name(p)}: SELECT answered {sw:04X}, where the step says it does not exist ('6A82' file not found)")
        return problems
    if kind == "epsloci":
        found = [m for m in files.values() if m.path[0] == "ADF" and tca_check.adf_kind(m.path[1]) == "usim" and m.fid == 0x6FE3]
        if len(found) != 1:
            raise Unread(f"{len(found)} EF EPSLOCI in ADF USIM")
        m = found[0]
        _verify_pins(ctx, mo, None)
        _verify_pins(ctx, mo, m.path[:2])
        _d, sw = _select(ctx, m)
        if sw != 0x9000:
            return [f"{_name(m.path)}: SELECT answered {sw:04X}"]
        probe = tca_check.Model(path=m.path, kind="TR", fid=m.fid, size=len(EPSLOCI_DEFAULT_2_3))
        got, sw = _read(ctx, probe)
        if sw != 0x9000 or got != EPSLOCI_DEFAULT_2_3:
            return [f"{_name(m.path)}: READ answered {got.hex()} {sw:04X}, where the default of v2.3.1 clause 9.5.1 is {EPSLOCI_DEFAULT_2_3.hex()}"]
        return []
    if kind in ("path", "same"):
        return _path_steps(ctx, mo, form)
    if kind in ("link", "link-files", "link-descriptor"):
        return _link_steps(ctx, mo, form)
    if kind == "umpc":
        _verify_pins(ctx, mo, None)
        data, sw = ctx.card.send(bytes.fromhex("00A40804022F0800"))
        if sw != 0x9000:
            return [f"3F00/2F08: SELECT answered {sw:04X}"]
        fcp = _fcp(data)
        size = int.from_bytes(fcp.get(0x80, b"\x00"), "big")
        if size < 2:
            return [f"3F00/2F08: file size {size}, no second byte"]
        got, sw = ctx.card.send(bytes([0x00, 0xB0, 0x00, 0x00, size]))
        if sw != 0x9000 or len(got) < 2 or got[1] != 0xFF:
            return [f"3F00/2F08: READ answered {got.hex()} {sw:04X}, where the second byte is 'FF'"]
        return []
    if kind == "services":
        adfs = _usim_adfs(files)
        if len(adfs) != 1:
            raise Unread(f"{len(adfs)} USIM ADFs")
        _verify_pins(ctx, mo, None)
        _verify_pins(ctx, mo, adfs[0])
        data, sw = _select_path(ctx, adfs[0] + (EF_UST,))
        if sw != 0x9000:
            return [f"EF UST: SELECT answered {sw:04X}"]
        size = int.from_bytes(_fcp(data).get(0x80, b"\x00"), "big")
        got, sw = ctx.card.send(bytes([0x00, 0xB0, 0x00, 0x00, size]))
        if sw != 0x9000:
            return [f"EF UST: READ answered {sw:04X}"]
        problems = []
        # TS 31.102 v19.5 clause 4.2.8 (page 36): one bit a service, the first byte b1 to b8 services 1 to 8, and on;
        # bit = 0: service not available.
        for n in form["services"]:
            byte, bit = (n - 1) // 8, (n - 1) % 8
            if byte >= len(got):
                continue
            if got[byte] >> bit & 1:
                problems.append(f"EF UST {got.hex()}: service {n} available (byte {byte + 1} b{bit + 1}), where the step says not")
        return problems
    raise Unread(f"form {kind} has no procedure")


def _path_of(text_path: str) -> tuple:
    fids = tuple(int(x, 16) for x in text_path.split("/"))
    return fids if fids[0] == MF else (MF,) + fids


def _find(mo, text_path: str, ident=None):
    """A file of the package by the path the step writes ("7FA0/2FA1", from the MF) or by its FID alone ("6FA2")."""
    files = mo["derived"].files
    fids = text_path.split("/")
    if len(fids) == 1:
        found = [m for m in files.values() if m.fid == int(fids[0], 16) and (ident is None or m.ident == ident)]
        if len(found) != 1:
            raise Unread(f"'{text_path}': {len(found)} files of the package with that FID")
        return found[0]
    path = _path_of(text_path)
    if path not in files:
        raise Unread(f"'{text_path}': the package makes no file there")
    return files[path]


def _path_steps(ctx, mo, form: dict) -> list[str]:
    if form["form"] == "path":
        if form["element"] not in ctx.identifications:
            raise Unread(f"{form['element']} is not in the case's list")
        ident = ctx.identifications[form["element"]]
        m = _find(mo, form["path"], ident)
        if m.ident != ident and not (m.link is not None):
            raise Unread(f"'{form['path']}' is made by {mo['names'].get(m.ident)}, not {form['element']}")
        return check_files(ctx, mo, [m], fcp=form["check"] == "FCP", content=form["check"] == "content", skip_content=set())
    m = _find(mo, form["path"])
    other = _find(mo, form["other"])
    if form["check"] == "content":
        # The model's own: the content the package gives the other file; and the card's other file read the same way.
        problems = check_files(ctx, mo, [m], fcp=False, content=True, skip_content=set())
        if bytes(m.content[:m.size]) != bytes(other.content[:other.size]):
            problems.append(f"{_name(m.path)}: the package gives it other content than {_name(other.path)}")
        problems += check_files(ctx, mo, [other], fcp=False, content=True, skip_content=set())
        return problems
    problems = []
    data, sw = _select(ctx, other)
    if sw != 0x9000:
        return [f"{_name(other.path)}: SELECT answered {sw:04X}"]
    theirs = _fcp(data)
    data, sw = _select(ctx, m)
    if sw != 0x9000:
        return [f"{_name(m.path)}: SELECT answered {sw:04X}"]
    mine = _fcp(data)
    want82 = other.descriptor
    for tag, label in ((0x82, "fileDescriptor"), (0x80, "efFileSize")):
        if mine.get(tag) != theirs.get(tag):
            problems.append(f"{_name(m.path)}: '{tag:02X}' {mine.get(tag, b'').hex()} where {_name(other.path)} has {theirs.get(tag, b'').hex()} ({label})")
    if want82 and theirs.get(0x82, b"")[:len(want82)] != want82:
        problems.append(f"{_name(other.path)}: '82' {theirs.get(0x82, b'').hex()} where the package has {want82.hex()}")
    if int.from_bytes(theirs.get(0x80, b"\x00"), "big") != other.size:
        problems.append(f"{_name(other.path)}: '80' {theirs.get(0x80, b'').hex()} where the package has {other.size}")
    return problems


def _link_steps(ctx, mo, form: dict) -> list[str]:
    """A DF link under the MF: its FCP as the package gives it (the named DF's descriptor and PIN status template, its
    own identifier, access rule and life cycle), the files of the DF it names selected and read through it, or its
    descriptor against the named DF's on the card and in the package."""
    files = mo["derived"].files
    link = files.get((MF, form["fid"]))
    if link is None or link.link is None or link.kind != "DF":
        raise Unread(f"'{form['fid']:04X}': the package makes no DF link under the MF")
    if form["form"] == "link":
        if form["element"] not in ctx.identifications or link.ident != ctx.identifications[form["element"]]:
            raise Unread(f"'{form['fid']:04X}' is not made by {form['element']}")
        return check_files(ctx, mo, [link], fcp=True, content=False, skip_content=set())
    if form["form"] == "link-descriptor":
        other = files.get((MF, form["other"]))
        if other is None or link.link != other.path:
            raise Unread(f"the link '{form['fid']:04X}' does not name DF '{form['other']:04X}'")
        problems = []
        theirs, sw = _select(ctx, other)
        if sw != 0x9000:
            return [f"{_name(other.path)}: SELECT answered {sw:04X}"]
        mine, sw = _select(ctx, link)
        if sw != 0x9000:
            return [f"{_name(link.path)}: SELECT answered {sw:04X}"]
        got, want = _fcp(mine).get(0x82, b""), _fcp(theirs).get(0x82, b"")
        if got != want:
            problems.append(f"{_name(link.path)}: '82' {got.hex()} where DF {form['other']:04X} has {want.hex()}")
        if other.descriptor and got[:len(other.descriptor)] != other.descriptor:
            problems.append(f"{_name(link.path)}: '82' {got.hex()} where the package gives DF {form['other']:04X} {other.descriptor.hex()}")
        return problems
    ident = None
    if form["element"] is not None:
        if form["element"] not in ctx.identifications:
            raise Unread(f"{form['element']} is not in the case's list")
        ident = ctx.identifications[form["element"]]
    target = link.link
    seen = [dataclasses.replace(m, path=link.path + p[len(target):]) for p, m in files.items()
            if _in(p, target) and p != target and (ident is None or m.ident == ident) and m.ident not in mo["refused"]]
    if not seen:
        raise Unread(f"no file of the package in the DF the link '{form['fid']:04X}' names")
    return check_files(ctx, mo, seen, fcp=form["check"] == "FCP", content=form["check"] == "content", skip_content=set())


def _select_one(ctx, mo, form: dict) -> list[str]:
    """One SELECT, the file left current; the exchange in ctx.last. The step states no outcome but the selection itself:
    the file the package makes is to be selected."""
    files = mo["derived"].files
    where, fid, name = form["where"], form["fid"], form["name"]
    if where == "mf":
        apdu = bytes.fromhex("00A4080402") + fid.to_bytes(2, "big") + b"\x00"
        target = (MF, fid)
    elif where == ("current",):
        if ctx.last is None:
            raise Unread("the step selects in the current DF, which a command step before it sets; none has been carried out")
        apdu = bytes([0x00, 0xA4, 0x00, 0x04, 0x02]) + fid.to_bytes(2, "big") + b"\x00"
        target = None
    else:
        if where[0] == "mf":
            directory = (MF,) + where[1:]
        elif where[0] == "usim":
            adfs = _usim_adfs(files)
            if len(adfs) != 1:
                raise Unread(f"{len(adfs)} USIM ADFs")
            directory = adfs[0]
        else:
            adfs = [m.path for m in files.values() if m.kind == "ADF" and m.fid == where[1]]
            if len(adfs) != 1:
                raise Unread(f"no ADF of temporary file ID '{where[1]:04X}' in the package")
            directory = adfs[0]
        if fid is None:
            found = [m for p, m in files.items() if p[:-1] == directory and m.name.replace("_", "").upper() == f"EF.{name}"]
            if len(found) != 1:
                raise Unread(f"ef {name.lower()}: {len(found)} files of that name in {_name(directory)}")
            fid = found[0].fid
        target = directory + (fid,)
        if target not in files:
            raise Unread(f"{_name(target)}: the package makes no such file")
        if directory[0] == "ADF":
            data, sw = ctx.card.send(bytes([0x00, 0xA4, 0x04, 0x04, len(directory[1])]) + directory[1] + b"\x00")
            if sw != 0x9000:
                ctx.last = (bytes([0x00, 0xA4, 0x04, 0x04]), data, sw)
                return [f"{_name(directory)}: SELECT answered {sw:04X}"]
            path = directory[2:] + (fid,)
            for f in path[:-1]:
                ctx.card.send(bytes([0x00, 0xA4, 0x00, 0x04, 0x02]) + f.to_bytes(2, "big") + b"\x00")
            apdu = bytes([0x00, 0xA4, 0x00, 0x04, 0x02]) + fid.to_bytes(2, "big") + b"\x00"
        else:
            body = b"".join(f.to_bytes(2, "big") for f in target[1:])
            apdu = bytes([0x00, 0xA4, 0x08, 0x04, len(body)]) + body + b"\x00"
    data, sw = ctx.card.send(apdu)
    ctx.last = (apdu, data, sw)
    if target is not None and target not in files and where != "mf":
        raise Unread(f"{_name(target)}: the package makes no such file")
    if sw != 0x9000:
        return [f"{name}: SELECT answered {sw:04X}, where the package makes the file"]
    return []
