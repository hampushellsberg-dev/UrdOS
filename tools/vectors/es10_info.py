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

"""UrdOS: the reference vectors of the ES10 information and configuration codec (core/src/es10_info.c).

Every vector is encoded by asn1tools from an ASN.1 module, decoded again and its members compared with what was put in
(asn1tools leaves out, without a word, a member its module does not define), and written with its input into
tests/vectors/es10_info.inc, which tests/test_es10_info.c holds the C codec to octet for octet.

The modules: pySim's rsp.asn (the SGP.22 version 2 module) with the types of this codec replaced by their text in
SGP.22 v2.7 (V27 below, each held to the page it was read from), and the ASN.1 module of SGP.32 v1.3. Where pySim's
module differs from SGP.22 v2.7 the page wins; the differences are printed by "differences".

Usage:
  es10_info.py write <pysim checkout> <library> <SGP.26 certificates> [<out.inc>]   (default tests/vectors/es10_info.inc)
  es10_info.py check <pysim checkout> <library> <SGP.26 certificates>
  es10_info.py differences <pysim checkout> <library> <SGP.26 certificates>

<library> is the folder with SGP.22-v2.7/, SGP.32-v1.3/ and _assets/; <SGP.26 certificates> the folder of the SGP.26
test certificate bundle that holds "Valid Test Cases/Variant O" (the EUM's and the eUICC's certificate for GetCerts).
"""
from __future__ import annotations

import itertools
import pathlib
import re
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

import asn1tools

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
INC = ROOT / "tests" / "vectors" / "es10_info.inc"

SGP22 = "URDOS_ES10_SGP22"
SGP32 = "URDOS_ES10_SGP32"

# The types of this codec as SGP.22 v2.7 prints them: name -> (pages, text). Comments are left out; the member names,
# tags and numbers are held to the pages by transcription_holds().
V27: dict[str, tuple[tuple[int, ...], str]] = {
    "PprIds": ((36,), """PprIds ::= BIT STRING {
    pprUpdateControl(0),
    ppr1(1),
    ppr2(2)
}"""),
    "OperatorID": ((36,), """OperatorID ::= SEQUENCE {
    mccMnc OCTET STRING (SIZE(3)),
    gid1 OCTET STRING OPTIONAL,
    gid2 OCTET STRING OPTIONAL
}"""),
    "EuiccConfiguredAddressesRequest": ((199,), """EuiccConfiguredAddressesRequest ::= [60] SEQUENCE {
}"""),
    "EuiccConfiguredAddressesResponse": ((199,), """EuiccConfiguredAddressesResponse ::= [60] SEQUENCE {
    defaultDpAddress UTF8String OPTIONAL,
    rootDsAddress UTF8String
}"""),
    "SetDefaultDpAddressRequest": ((200,), """SetDefaultDpAddressRequest ::= [63] SEQUENCE {
    defaultDpAddress UTF8String
}"""),
    "SetDefaultDpAddressResponse": ((200,), """SetDefaultDpAddressResponse ::= [63] SEQUENCE {
    setDefaultDpAddressResult INTEGER { ok (0), undefinedError (127)}
}"""),
    "GetEuiccChallengeRequest": ((203,), """GetEuiccChallengeRequest ::= [46] SEQUENCE {
}"""),
    "GetEuiccChallengeResponse": ((203,), """GetEuiccChallengeResponse ::= [46] SEQUENCE {
    euiccChallenge Octet16
}"""),
    "GetEuiccInfo1Request": ((204,), """GetEuiccInfo1Request ::= [32] SEQUENCE {
}"""),
    "GetEuiccInfo2Request": ((204,), """GetEuiccInfo2Request ::= [34] SEQUENCE {
}"""),
    "EUICCInfo1": ((204,), """EUICCInfo1 ::= [32] SEQUENCE {
    svn [2] VersionType,
    euiccCiPKIdListForVerification [9] SEQUENCE OF SubjectKeyIdentifier,
    euiccCiPKIdListForSigning [10] SEQUENCE OF SubjectKeyIdentifier
}"""),
    "EUICCInfo2": ((204, 205), """EUICCInfo2 ::= [34] SEQUENCE {
    profileVersion [1] VersionType,
    svn [2] VersionType,
    euiccFirmwareVer [3] VersionType,
    extCardResource [4] OCTET STRING,
    uiccCapability [5] UICCCapability,
    ts102241Version [6] VersionType OPTIONAL,
    globalplatformVersion [7] VersionType OPTIONAL,
    rspCapability [8] RspCapability,
    euiccCiPKIdListForVerification [9] SEQUENCE OF SubjectKeyIdentifier,
    euiccCiPKIdListForSigning [10] SEQUENCE OF SubjectKeyIdentifier,
    euiccCategory [11] INTEGER {
        other(0),
        basicEuicc(1),
        mediumEuicc(2),
        contactlessEuicc(3)
    } OPTIONAL,
    forbiddenProfilePolicyRules [25] PprIds OPTIONAL,
    ppVersion VersionType,
    sasAcreditationNumber UTF8String (SIZE(0..64)),
    certificationDataObject [12] CertificationDataObject OPTIONAL,
    treProperties [13] BIT STRING {
        isDiscrete(0),
        isIntegrated(1),
        usesRemoteMemory(2)
    } OPTIONAL,
    treProductReference [14] UTF8String OPTIONAL,
    additionalEuiccProfilePackageVersions [15] SEQUENCE OF VersionType OPTIONAL,
    lpaMode [16] LpaMode OPTIONAL,
    euiccCiPKIdListForSigningV3 [17] SEQUENCE OF SubjectKeyIdentifier OPTIONAL,
    additionalEuiccInfo [18] OCTET STRING (SIZE(0..32)) OPTIONAL,
    highestSvn [19] VersionType OPTIONAL,
    iotSpecificInfo [20] IoTSpecificInfo OPTIONAL,
    euiccMinimumSecurityLevel [21] OCTET STRING (SIZE (1)) OPTIONAL
}"""),
    "RspCapability": ((205,), """RspCapability ::= BIT STRING {
    additionalProfile(0),
    crlSupport(1),
    rpmSupport(2),
    testProfileSupport (3),
    deviceInfoExtensibilitySupport (4),
    serviceSpecificDataSupport (5),
    osUpdateSupport (19),
    iotSpecificMetadataSupport (26),
    mslCheckSupport (27),
    rspServerTestProfileAllowlistCheckSupport (28)
}"""),
    "CertificationDataObject": ((205,), """CertificationDataObject ::= SEQUENCE {
    platformLabel UTF8String,
    discoveryBaseURL UTF8String
}"""),
    "LpaMode": ((205,), """LpaMode ::= INTEGER"""),
    "IoTSpecificInfo": ((205,), """IoTSpecificInfo ::= SEQUENCE {
}"""),
    "LoadCRLResponse": ((212,), """LoadCRLResponse ::= [53] CHOICE {
loadCRLResponseOk LoadCRLResponseOk,
loadCRLResponseError LoadCRLResponseError
}"""),
    "LoadCRLResponseOk": ((212,), """LoadCRLResponseOk ::= SEQUENCE {
    missingParts SEQUENCE OF INTEGER OPTIONAL
}"""),
    "LoadCRLResponseError": ((212,), """LoadCRLResponseError ::= INTEGER {invalidSignature(1), invalidCRLFormat(2),
notEnoughMemorySpace(3), verificationKeyNotFound(4), fresherCrlAlreadyLoaded(5),
baseCrlMissing(6), undefinedError(127)}"""),
    "EuiccMemoryResetRequest": ((225,), """EuiccMemoryResetRequest ::= [52] SEQUENCE {
    resetOptions [2] BIT STRING {
        deleteOperationalProfiles(0),
        deleteFieldLoadedTestProfiles(1),
        resetDefaultSmdpAddress(2)}
}"""),
    "EuiccMemoryResetResponse": ((226,), """EuiccMemoryResetResponse ::= [52] SEQUENCE {
    resetResult INTEGER {ok(0), nothingToDelete(1), catBusy(5), undefinedError(127)}
}"""),
    "GetEuiccDataRequest": ((226,), """GetEuiccDataRequest ::= [62] SEQUENCE {
    tagList [APPLICATION 28] Octet1
}"""),
    "GetEuiccDataResponse": ((226,), """GetEuiccDataResponse ::= [62] SEQUENCE {
    eidValue [APPLICATION 26] Octet16
}"""),
    "GetRatRequest": ((227,), """GetRatRequest ::= [67] SEQUENCE {
}"""),
    "GetRatResponse": ((227,), """GetRatResponse ::= [67] SEQUENCE {
    rat RulesAuthorisationTable
}"""),
    "RulesAuthorisationTable": ((228,), """RulesAuthorisationTable ::= SEQUENCE OF ProfilePolicyAuthorisationRule"""),
    "ProfilePolicyAuthorisationRule": ((228,), """ProfilePolicyAuthorisationRule ::= SEQUENCE {
    pprIds PprIds,
    allowedOperators SEQUENCE OF OperatorID,
    pprFlags BIT STRING {consentRequired(0)}
}"""),
}
# What the page spells otherwise than the type name pySim's module has (the alias OperatorId is pySim's own line).
V27_PAGE_NAMES = {"OperatorID": "OperatorId"}

# The types of this codec in the module of SGP.32 v1.3, with the pages its text was read on.
V32_PAGES: dict[str, tuple[int, ...]] = {
    "EUICCInfo2": (125, 126),
    "IoTSpecificInfo": (126,),
    "IpaMode": (126,),
    "EuiccMemoryResetRequest": (131,),
    "EuiccMemoryResetResponse": (131, 132),
    "GetCertsRequest": (133,),
    "GetCertsResponse": (133,),
    "SetDefaultDpAddressRequest": (152,),
    "SetDefaultDpAddressResponse": (152,),
}

TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9-]*|\d+|::=|[\[\]{}(),]")


def page_text(library: pathlib.Path, document: str, pages: tuple[int, ...]) -> str:
    return "\n".join((library / document / "pages" / f"page-{page:03d}.md").read_text(encoding="utf-8") for page in pages)


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return "\n".join(line.split("--")[0] for line in text.splitlines())


def type_text(module: str, name: str) -> tuple[int, int]:
    """Where the assignment of `name` begins and ends in a module's text."""
    match = re.search(rf"^{re.escape(name)}\s*::=", module, flags=re.M)
    if match is None:
        raise SystemExit(f"type {name} is not in the module")
    following = re.compile(r"^[A-Za-z][A-Za-z0-9-]*\s*(?:::=|[A-Z ]+::=)", flags=re.M).search(module, match.end())
    end = following.start() if following is not None else len(module)
    return match.start(), end


def transcription_holds(text: str, page: str, what: str) -> None:
    """Every name, tag and number of `text` is on the page, in the same order."""
    wanted = TOKEN.findall(text)
    have = TOKEN.findall(page)
    at = 0
    for token in wanted:
        try:
            at = have.index(token, at) + 1
        except ValueError:
            raise SystemExit(f"{what}: '{token}' is not on the page where the type's text has it") from None


def named_numbers(text: str, member: str) -> list[tuple[str, int]]:
    """The names and numbers in the braces behind `member` in a type's text: an INTEGER's values or a BIT STRING's bits."""
    match = re.search(rf"\b{re.escape(member)}\b[^{{}},]*\{{([^{{}}]*)\}}", strip_comments(text))
    if match is None:
        raise SystemExit(f"no named numbers behind {member}")
    return [(name, int(number)) for name, number in re.findall(r"([A-Za-z][A-Za-z0-9-]*)\s*\(\s*(\d+)\s*\)", match.group(1))]


def modules(pysim: pathlib.Path, library: pathlib.Path) -> tuple[asn1tools.compiler.Specification, list[str], dict[str, str]]:
    folder = pysim / "pySim" / "esim" / "asn1" / "rsp"
    rsp = (folder / "rsp.asn").read_text(encoding="utf-8")
    sgp32 = (library / "_assets" / "SGP.32-v1.3" / "SGP.32-v1.3.asn1").read_text(encoding="utf-8")
    differences: list[str] = []
    for name, (pages, text) in V27.items():
        page = page_text(library, "SGP.22-v2.7", pages)
        on_page = text
        for ours, theirs in V27_PAGE_NAMES.items():
            on_page = on_page.replace(ours, theirs)
        transcription_holds(on_page, page, f"SGP.22 v2.7 {name} (pages {pages})")
        start, end = type_text(rsp, name)
        theirs = TOKEN.findall(strip_comments(rsp[start:end]))
        if theirs != TOKEN.findall(text):
            ours = TOKEN.findall(text)
            only_theirs = [t for t in theirs if t not in ours]
            only_ours = [t for t in ours if t not in theirs]
            differences.append(f"{name}: pySim's module has {' '.join(only_theirs) or 'nothing'} that SGP.22 v2.7 page "
                               f"{pages[0]} has not; the page has {' '.join(only_ours) or 'nothing'} that pySim's has not"
                               + ("" if only_theirs or only_ours else " (the same tokens in another order or number)"))
        rsp = rsp[:start] + text + "\n\n" + rsp[end:]
    texts32: dict[str, str] = {}
    for name, pages in V32_PAGES.items():
        start, end = type_text(sgp32, name)
        texts32[name] = sgp32[start:end]
        transcription_holds(strip_comments(sgp32[start:end]), page_text(library, "SGP.32-v1.3", pages), f"SGP.32 v1.3 {name} (pages {pages})")
    texts = [rsp, (folder / "PKIX1Explicit88.asn").read_text(encoding="utf-8"), (folder / "PKIX1Implicit88.asn").read_text(encoding="utf-8"), sgp32]
    return asn1tools.compile_string("\n".join(texts), "der"), differences, texts32


def same(put_in: object, came_out: object) -> bool:
    """The decoded value has the members that were put in, each with its value, and no other."""
    if isinstance(put_in, dict):
        return isinstance(came_out, dict) and set(put_in) == set(came_out) and all(same(put_in[k], came_out[k]) for k in put_in)
    if isinstance(put_in, list):
        return isinstance(came_out, list) and len(put_in) == len(came_out) and all(same(a, b) for a, b in zip(put_in, came_out))
    if isinstance(put_in, tuple):
        return isinstance(came_out, tuple) and len(put_in) == len(came_out) and all(same(a, b) for a, b in zip(put_in, came_out))
    if isinstance(put_in, (bytes, bytearray)):
        return isinstance(came_out, (bytes, bytearray)) and bytes(put_in) == bytes(came_out)
    return put_in == came_out


class Reference:
    def __init__(self, compiled: asn1tools.compiler.Specification) -> None:
        self.rsp = compiled.modules["RSPDefinitions"]
        self.sgp32 = compiled.modules["SGP32Definitions"]

    def encode(self, form: str, name: str, value: object) -> bytes:
        """`value` as the form's module encodes it, after the check that nothing of it was dropped."""
        module = self.sgp32 if form == SGP32 and name in self.sgp32 else self.rsp
        encoded = bytes(module[name].encode(value))
        if not same(value, module[name].decode(encoded)):
            raise SystemExit(f"{name}: the module dropped or changed a member of {value!r}")
        return encoded

    def decode(self, form: str, name: str, data: bytes) -> object:
        module = self.sgp32 if form == SGP32 and name in self.sgp32 else self.rsp
        return module[name].decode(data)


def minimal(octets: bytes, count: int) -> tuple[bytes, int]:
    """A named-bit string as DER wants it handed to asn1tools, which does not remove trailing 0 bits itself
    (ITU-T X.690 (02/2021) clause 11.2.2): the bits up to the last 1."""
    while count > 0 and not octets[(count - 1) // 8] & (0x80 >> ((count - 1) % 8)):
        count -= 1
    used = (count + 7) // 8
    head = bytearray(octets[:used])
    if used:
        head[-1] &= (0xFF << (used * 8 - count)) & 0xFF
    return bytes(head), count


def hexa(data: bytes) -> str:
    return '"' + data.hex().upper() + '"'


def tlv(tag: bytes, value: bytes) -> bytes:
    """A hand-built value for the cases the module cannot make; lengths below 128 only."""
    if len(value) > 127:
        raise SystemExit("a hand-built value of more than 127 octets")
    return tag + bytes([len(value)]) + value


class Writer:
    """The include file: data arrays first, then the rows."""

    def __init__(self) -> None:
        self.data: list[str] = []
        self.sections: list[str] = []
        self.count = 0

    def octets(self, data: bytes) -> str:
        """A named array of these octets; NULL for none."""
        if len(data) == 0:
            return "NULL"
        name = f"es10_d{self.count}"
        self.count += 1
        if len(data) <= 24:
            body = " " + ", ".join(f"0x{b:02X}" for b in data) + " "
        else:
            lines = [", ".join(f"0x{b:02X}" for b in data[at:at + 24]) for at in range(0, len(data), 24)]
            body = "\n    " + ",\n    ".join(lines) + "\n"
        self.data.append(f"static const uint8_t {name}[] = {{{body}}};")
        return name

    def span(self, data: bytes) -> str:
        return f"{{ {self.octets(data)}, {len(data)}u }}"

    def bits(self, octets: bytes, count: int) -> str:
        return f"{{ {self.octets(octets)}, {count}u }}"

    def spans(self, values: list[bytes]) -> tuple[str, int]:
        if not values:
            return "NULL", 0
        name = f"es10_l{self.count}"
        self.count += 1
        rows = ", ".join(self.span(v) for v in values)
        self.data.append(f"static const urdos_es10_octets {name}[] = {{ {rows} }};")
        return name, len(values)

    def declare(self, text: str) -> None:
        self.data.append(text)

    def section(self, comment: str, macro: str, rows: list[str]) -> None:
        lines = [f"/* {comment} */", f"#define {macro}(X) \\"]
        lines += [f"    {row} \\" for row in rows]
        lines[-1] = lines[-1][:-2]
        self.sections.append("\n".join(lines))

    def text(self) -> str:
        head = C_HEADER + ("/* Generated by tools/vectors/es10_info.py from pySim's rsp.asn with the types of SGP.22 v2.7 put in, and from the\n"
                " * ASN.1 module of SGP.32 v1.3; every vector was encoded by asn1tools, decoded again and its members compared. Do not edit. */\n")
        return head + "\n".join(self.data) + "\n\n" + "\n\n".join(self.sections) + "\n"


def version(text: str) -> bytes:
    return bytes(int(part) for part in text.split("."))


def c_version(data: bytes) -> str:
    return "{ " + ", ".join(f"0x{b:02X}" for b in data) + " }"


def info2_cases() -> list[tuple[str, str, dict[str, object]]]:
    """(name, form, the members in the caller's terms). Bit strings are (octets, count) as a caller hands them in, with
    trailing 0 bits; texts are str; an absent member is not in the dict."""
    key_a = bytes(range(0x10, 0x24))
    key_b = bytes(range(0xA0, 0xB4))
    base: dict[str, object] = {
        "profileVersion": version("2.3.1"),
        "svn": version("2.7.0"),
        "euiccFirmwareVer": version("1.0.0"),
        "extCardResource": bytes.fromhex("81010082040007A1208302125C"),
        "uiccCapability": (bytes.fromhex("4AC000"), 24),
        "rspCapability": (bytes.fromhex("90000000"), 29),
        "euiccCiPKIdListForVerification": [key_a, key_b],
        "euiccCiPKIdListForSigning": [key_a],
        "ppVersion": version("255.255.255"),
        "sasAcreditationNumber": "TEST-SAS-0001",
    }
    optional22: dict[str, object] = {
        "ts102241Version": version("15.1.0"),
        "globalplatformVersion": version("2.3.1"),
        "euiccCategory": 1,
        "forbiddenProfilePolicyRules": (bytes.fromhex("60"), 8),
        "certificationDataObject": {"platformLabel": "1.2.840.1234567/myPlatformLabel", "discoveryBaseURL": "https://dloa.example.test"},
        "treProperties": (bytes.fromhex("80"), 3),
        "treProductReference": "1.2.840.1234567/tre",
        "additionalEuiccProfilePackageVersions": [version("3.3.1"), version("3.4.1")],
        "mode": 0,
        "euiccCiPKIdListForSigningV3": [key_b, key_a],
        "additionalEuiccInfo": bytes.fromhex("0102030405"),
        "highestSvn": version("3.1.0"),
        "iotSpecificInfo": {},
        "euiccMinimumSecurityLevel": bytes.fromhex("80"),
    }
    iot_full = {"iotVersion": [version("1.2.0"), version("1.3.0")], "ecallSupported": None, "fallbackSupported": None,
                "fallbackAllowedUpdateSupported": None}
    optional32 = dict(optional22, mode=1, iotSpecificInfo=iot_full)
    cases: list[tuple[str, str, dict[str, object]]] = []
    for form, tail, optional in ((SGP22, "22", optional22), (SGP32, "32", optional32)):
        cases.append((f"minimal_{tail}", form, dict(base)))
        cases.append((f"full_{tail}", form, dict(base, **optional)))
        for name, value in optional.items():
            cases.append((f"only_{name}_{tail}", form, dict(base, **{name: value})))
    # The members of iotSpecificInfo one at a time (SGP.32), each list empty, each string empty and at its bound.
    cases.append(("iot_versions_only_32", SGP32, dict(base, iotSpecificInfo={"iotVersion": [version("1.3.0")]})))
    for flag in ("ecallSupported", "fallbackSupported", "fallbackAllowedUpdateSupported"):
        cases.append((f"iot_{flag}_32", SGP32, dict(base, iotSpecificInfo={"iotVersion": [version("1.3.0")], flag: None})))
    # The card's own iotSpecificInfo (core/src/isdr.c), version 1.3.0 and the three
    # flags, the octets tests/test_isdr.c's INFO2_IOT holds the card's answer to.
    cases.append(("iot_card_32", SGP32, dict(base, iotSpecificInfo={"iotVersion": [version("1.3.0")], "ecallSupported": None,
                                                                     "fallbackSupported": None, "fallbackAllowedUpdateSupported": None})))
    cases.append(("lpa_mode_large_22", SGP22, dict(base, mode=0x12345678)))
    cases.append(("lpa_mode_128_22", SGP22, dict(base, mode=128)))
    empties = dict(base, extCardResource=b"", uiccCapability=(b"\x00\x00", 16), rspCapability=(b"", 0),
                   euiccCiPKIdListForVerification=[], euiccCiPKIdListForSigning=[], sasAcreditationNumber="",
                   forbiddenProfilePolicyRules=(b"\x00", 3), treProperties=(b"\x00", 3), treProductReference="",
                   certificationDataObject={"platformLabel": "", "discoveryBaseURL": ""},
                   additionalEuiccProfilePackageVersions=[], euiccCiPKIdListForSigningV3=[], additionalEuiccInfo=b"")
    cases.append(("empties_22", SGP22, empties))
    cases.append(("empties_32", SGP32, empties))
    # 64 characters, of one to four octets each: the bound counts characters.
    sas = ("A\u00e9\u20ac\U0001F600" * 16)
    cases.append(("bounds_22", SGP22, dict(base, sasAcreditationNumber=sas, additionalEuiccInfo=bytes(range(32)),
                                           rspCapability=(bytes.fromhex("FC001023 08".replace(" ", "")), 40),
                                           uiccCapability=(bytes.fromhex("FFFFE0"), 19))))
    return cases


def info2_value(form: str, case: dict[str, object]) -> dict[str, object]:
    """The case as asn1tools takes it."""
    value: dict[str, object] = {}
    for name, member in case.items():
        if name == "mode":
            value["ipaMode" if form == SGP32 else "lpaMode"] = member
        elif isinstance(member, tuple):
            value[name] = minimal(*member)
        else:
            value[name] = member
    return value


def info2_struct(writer: Writer, name: str, form: str, case: dict[str, object]) -> str:
    """The case as the C codec takes it: a urdos_es10_euicc_info2."""
    def text(value: object) -> str:
        assert isinstance(value, str)
        return writer.span(value.encode("utf-8"))

    def keys(member: str) -> tuple[str, int]:
        values = case.get(member, [])
        assert isinstance(values, list)
        return writer.spans(values)

    def versions(values: object) -> tuple[str, int]:
        assert isinstance(values, list)
        return writer.octets(b"".join(values)), len(values)

    fields: list[str] = []
    for member, field in (("profileVersion", "profile_version"), ("svn", "svn"), ("euiccFirmwareVer", "firmware_version"), ("ppVersion", "pp_version")):
        fields.append(f".{field} = {c_version(case[member])}")  # type: ignore[arg-type]
    fields.append(f".ext_card_resource = {writer.span(case['extCardResource'])}")  # type: ignore[arg-type]
    fields.append(f".uicc_capability = {writer.bits(*case['uiccCapability'])}")  # type: ignore[misc]
    fields.append(f".rsp_capability = {writer.bits(*case['rspCapability'])}")  # type: ignore[misc]
    for member, field in (("euiccCiPKIdListForVerification", "ci_pkid_verification"), ("euiccCiPKIdListForSigning", "ci_pkid_signing")):
        array, count = keys(member)
        fields.append(f".{field} = {array}, .{field}_count = {count}u")
    fields.append(f".sas_accreditation_number = {text(case['sasAcreditationNumber'])}")
    for member, field in (("ts102241Version", "ts102241_version"), ("globalplatformVersion", "globalplatform_version"), ("highestSvn", "highest_svn")):
        if member in case:
            fields.append(f".has_{field} = true, .{field} = {c_version(case[member])}")  # type: ignore[arg-type]
    if "euiccCategory" in case:
        fields.append(f".has_category = true, .category = (urdos_es10_euicc_category){case['euiccCategory']}")
    if "forbiddenProfilePolicyRules" in case:
        fields.append(f".has_forbidden_pprs = true, .forbidden_pprs = {writer.bits(*case['forbiddenProfilePolicyRules'])}")  # type: ignore[misc]
    if "certificationDataObject" in case:
        data = case["certificationDataObject"]
        assert isinstance(data, dict)
        fields.append(f".has_certification_data = true, .platform_label = {text(data['platformLabel'])}, "
                      f".discovery_base_url = {text(data['discoveryBaseURL'])}")
    if "treProperties" in case:
        fields.append(f".has_tre_properties = true, .tre_properties = {writer.bits(*case['treProperties'])}")  # type: ignore[misc]
    if "treProductReference" in case:
        fields.append(f".has_tre_product_reference = true, .tre_product_reference = {text(case['treProductReference'])}")
    if "additionalEuiccProfilePackageVersions" in case:
        array, count = versions(case["additionalEuiccProfilePackageVersions"])
        fields.append(f".has_additional_profile_versions = true, .additional_profile_versions = {array}, .additional_profile_versions_count = {count}u")
    if "mode" in case:
        fields.append(f".has_ipa_mode = true, .ipa_mode = {case['mode']}u")
    if "euiccCiPKIdListForSigningV3" in case:
        array, count = keys("euiccCiPKIdListForSigningV3")
        fields.append(f".has_ci_pkid_signing_v3 = true, .ci_pkid_signing_v3 = {array}, .ci_pkid_signing_v3_count = {count}u")
    if "additionalEuiccInfo" in case:
        fields.append(f".has_additional_euicc_info = true, .additional_euicc_info = {writer.span(case['additionalEuiccInfo'])}")  # type: ignore[arg-type]
    if "iotSpecificInfo" in case:
        iot = case["iotSpecificInfo"]
        assert isinstance(iot, dict)
        fields.append(".has_iot_specific_info = true")
        if form == SGP32:
            array, count = versions(iot["iotVersion"])
            fields.append(f".iot_versions = {array}, .iot_versions_count = {count}u")
            for member, field in (("ecallSupported", "ecall_supported"), ("fallbackSupported", "fallback_supported"),
                                  ("fallbackAllowedUpdateSupported", "fallback_allowed_update_supported")):
                if member in iot:
                    fields.append(f".{field} = true")
    if "euiccMinimumSecurityLevel" in case:
        fields.append(f".has_minimum_security_level = true, .minimum_security_level = 0x{case['euiccMinimumSecurityLevel'][0]:02X}u")  # type: ignore[index]
    struct = f"es10_info2_{name}"
    writer.declare(f"static const urdos_es10_euicc_info2 {struct} = {{ " + ", ".join(fields) + " };")
    return struct


def rat_cases() -> list[tuple[str, list[dict[str, object]]]]:
    """Rules in the caller's terms: bit strings as (octets, count), an absent gid not in the dict."""
    anyone = {"mccMnc": bytes.fromhex("EEEEEE"), "gid1": b"", "gid2": b""}
    return [
        ("empty", []),
        ("one", [{"pprIds": (b"\x40", 8), "allowedOperators": [anyone], "pprFlags": (b"\x80", 8)}]),
        ("three", [
            {"pprIds": (b"\x40", 3), "allowedOperators": [{"mccMnc": bytes.fromhex("00F110")}, {"mccMnc": bytes.fromhex("00F110"), "gid1": bytes.fromhex("0102")}],
             "pprFlags": (b"\x00", 1)},
            {"pprIds": (b"\x20", 3), "allowedOperators": [{"mccMnc": bytes.fromhex("99F999"), "gid2": bytes.fromhex("AABBCC")},
                                                         {"mccMnc": bytes.fromhex("00F110"), "gid1": b"", "gid2": bytes.fromhex("05")}],
             "pprFlags": (b"\x80", 1)},
            {"pprIds": (b"\x60", 3), "allowedOperators": [], "pprFlags": (b"", 0)},
        ]),
    ]


def rat_value(rules: list[dict[str, object]]) -> dict[str, object]:
    return {"rat": [{"pprIds": minimal(*rule["pprIds"]), "allowedOperators": rule["allowedOperators"],  # type: ignore[misc]
                     "pprFlags": minimal(*rule["pprFlags"])} for rule in rules]}  # type: ignore[misc]


def rat_struct(writer: Writer, name: str, rules: list[dict[str, object]]) -> tuple[str, int]:
    if not rules:
        return "NULL", 0
    rows = []
    for number, rule in enumerate(rules):
        operators = rule["allowedOperators"]
        assert isinstance(operators, list)
        if operators:
            array = f"es10_rat_{name}_operators{number}"
            entries = []
            for operator in operators:
                gids = []
                for gid in ("gid1", "gid2"):
                    gids.append(f"true, {writer.span(operator[gid])}" if gid in operator else "false, { NULL, 0u }")
                entries.append(f"{{ {c_version(operator['mccMnc'])}, {gids[0]}, {gids[1]} }}")
            writer.declare(f"static const urdos_es10_operator {array}[] = {{ " + ", ".join(entries) + " };")
        else:
            array = "NULL"
        rows.append(f"{{ {writer.bits(*rule['pprIds'])}, {array}, {len(operators)}u, {writer.bits(*rule['pprFlags'])} }}")  # type: ignore[misc]
    struct = f"es10_rat_{name}"
    writer.declare(f"static const urdos_es10_rat_rule {struct}[] = {{ " + ", ".join(rows) + " };")
    return struct, len(rules)


def module_request_tags(pysim: pathlib.Path, library: pathlib.Path) -> list[str]:
    """Every type of the two modules that has a tag of its own: the reference of the function table's tags."""
    rows = []
    for document, path in ((22, pysim / "pySim" / "esim" / "asn1" / "rsp" / "rsp.asn"), (32, library / "_assets" / "SGP.32-v1.3" / "SGP.32-v1.3.asn1")):
        for name, number in re.findall(r"^([A-Za-z][A-Za-z0-9-]*)\s*::=\s*\[(\d+)\]", path.read_text(encoding="utf-8"), flags=re.M):
            rows.append(f'X({document}, "{name}", {number}u)')
    return rows


def document_functions(library: pathlib.Path) -> list[str]:
    """Every "Function (ES10x)" heading of SGP.22 v2.7 clause 5.7 and of SGP.32 v1.3 clauses 5.8 and 5.9."""
    rows = []
    heading = re.compile(r"^\s*(5\.[789]\.\d+)\s+Function \((ES10[abc])\): (\S+)\s*$", flags=re.M)
    for document, folder, first, last in ((22, "SGP.22-v2.7", 197, 228), (32, "SGP.32-v1.3", 123, 152)):
        found = heading.findall(page_text(library, folder, tuple(range(first, last + 1))))
        rows += [f'X({document}, "{clause}", "{interface}", "{name}")' for clause, interface, name in found]
    return rows


def build(pysim: pathlib.Path, library: pathlib.Path, certificates: pathlib.Path) -> tuple[str, list[str]]:
    compiled, differences, texts32 = modules(pysim, library)
    ref = Reference(compiled)
    writer = Writer()
    notes: list[str] = list(differences)

    # The named numbers and bits of the two documents' types: what the vectors below walk, and the reference of the
    # codec's own tables. X(document, member, name, number).
    named: dict[tuple[str, str], list[tuple[str, int]]] = {}
    for form, texts in ((SGP22, {name: text for name, (_, text) in V27.items()}), (SGP32, texts32)):
        for type_name, member in (("SetDefaultDpAddressResponse", "setDefaultDpAddressResult"), ("EuiccMemoryResetResponse", "resetResult"),
                                  ("EuiccMemoryResetResponse", "resetEimResult"), ("EuiccMemoryResetResponse", "resetImmediateEnableConfigResult"),
                                  ("GetCertsResponse", "getCertsError"), ("EUICCInfo2", "euiccCategory"), ("IpaMode", "IpaMode"),
                                  ("EuiccMemoryResetRequest", "resetOptions")):
            if type_name in texts and re.search(rf"\b{member}\b[^{{}},]*\{{", strip_comments(texts[type_name])):
                named[(form, member)] = named_numbers(texts[type_name], member)
    writer.section("The named numbers and bits of the types, read from their text: X(form, member, name, number).", "ES10_MODULE_NAMED",
                   [f'X({form}, "{member}", "{name}", {number}u)' for (form, member), values in named.items() for name, number in values])

    def numbers(form: str, member: str) -> list[int]:
        return [number for _, number in named[(form, member)]]

    # ---- requests ----
    no_member = [("configured_addresses", "EuiccConfiguredAddressesRequest"), ("euicc_info1", "GetEuiccInfo1Request"),
                 ("euicc_info2", "GetEuiccInfo2Request"), ("euicc_challenge", "GetEuiccChallengeRequest"), ("rat", "GetRatRequest")]
    rows = []
    extended = []
    honours_extensions = True
    for function, name in no_member:
        encoded = ref.encode(SGP22, name, {})
        rows.append(f"X({function}, {hexa(encoded)})")
        # The same request as a later version might send it: a member this version does not know, behind the others.
        later = encoded[:2] + bytes([5]) + bytes.fromhex("9F7F020102")
        try:
            if ref.decode(SGP22, name, later) != {}:
                raise SystemExit(f"{name}: the module read a member out of an unknown one")
        except asn1tools.DecodeError:
            honours_extensions = False
        extended.append(f"X({function}, {hexa(later)})")
    notes.append("asn1tools " + ("passes over" if honours_extensions else "REFUSES") + " an unknown member behind the last one (EXTENSIBILITY IMPLIED)")
    writer.section("The requests with no member, by asn1tools: X(function, request).", "ES10_NO_MEMBER_REQUESTS", rows)
    writer.section("The same with a member no version of this card knows behind them ('9F7F'), built by hand: X(function, request).",
                   "ES10_NO_MEMBER_REQUESTS_LATER", extended)

    rows = []
    for form in (SGP22, SGP32):
        for address in ("smdp.example.test", "", "sm-dp-plus.example.test:8443", "d\u00e9faut.example.test", "x" * 200):
            encoded = ref.encode(form, "SetDefaultDpAddressRequest", {"defaultDpAddress": address})
            rows.append(f"X({form}, {hexa(encoded)}, {hexa(address.encode('utf-8'))})")
    writer.section("SetDefaultDpAddressRequest: X(form, request, the address).", "ES10_SET_DEFAULT_DP_ADDRESS_REQUESTS", rows)

    writer.section("GetEuiccDataRequest with the one tag list the type's comment allows: X(request).", "ES10_EID_REQUESTS",
                   [f"X({hexa(ref.encode(SGP22, 'GetEuiccDataRequest', {'tagList': bytes([0x5A])}))})"])
    rows = []
    for tag_list in (0x00, 0x5B, 0x6B, 0x4F, 0xFF):
        rows.append(f"X({hexa(ref.encode(SGP22, 'GetEuiccDataRequest', {'tagList': bytes([tag_list])}))})")
    writer.section("GetEuiccDataRequest with another tag list of one octet ('6B' is SGP.23 v1.16's GET_EID_INVALID): X(request).",
                   "ES10_EID_REQUESTS_OTHER_TAG", rows)

    rows = []
    for form in (SGP22, SGP32):
        if numbers(form, "resetOptions") != list(range(len(numbers(form, "resetOptions")))):
            raise SystemExit("the bits of resetOptions are not 0, 1, 2, ...")
        bits = len(numbers(form, "resetOptions"))
        for options in range(1 << bits):
            octet = 0
            for bit in range(bits):
                if options & (1 << bit):
                    octet |= 0x80 >> bit
            encoded = ref.encode(form, "EuiccMemoryResetRequest", {"resetOptions": minimal(bytes([octet]), bits)})
            rows.append(f"X({form}, {hexa(encoded)}, 0x{options:02X}u)")
    writer.section("EuiccMemoryResetRequest, every set of the form's options: X(form, request, the options with bit n as 1 << n).",
                   "ES10_MEMORY_RESET_REQUESTS", rows)
    # What YggdraSIM's console sends before AddInitialEim (resetEimConfigData and resetImmediateEnableConfig).
    console = bytes.fromhex("BF640482020106")
    if ref.encode(SGP32, "EuiccMemoryResetRequest", {"resetOptions": minimal(b"\x06", 7)}) != console:
        raise SystemExit("the console's memory reset is not what the module encodes")

    rows = []
    for key in (None, bytes(range(0x10, 0x24)), b"", bytes(range(32))):
        value = {} if key is None else {"euiccCiPKId": key}
        rows.append(f"X({hexa(ref.encode(SGP32, 'GetCertsRequest', value))}, {'false' if key is None else 'true'}, {hexa(key or b'')})")
    writer.section("GetCertsRequest: X(request, euiccCiPKId is there, euiccCiPKId).", "ES10_CERTS_REQUESTS", rows)

    # ---- responses ----
    rows = []
    for default, root in ((None, "smds.example.test"), ("smdp.example.test", "smds.example.test"), ("", ""), (None, ""),
                          ("d\u00e9faut.example.test", "x" * 130)):
        value = {"rootDsAddress": root} if default is None else {"defaultDpAddress": default, "rootDsAddress": root}
        encoded = ref.encode(SGP22, "EuiccConfiguredAddressesResponse", value)
        rows.append(f"X({'false' if default is None else 'true'}, {hexa((default or '').encode('utf-8'))}, {hexa(root.encode('utf-8'))}, {hexa(encoded)})")
    writer.section("EuiccConfiguredAddressesResponse: X(defaultDpAddress is there, defaultDpAddress, rootDsAddress, response).",
                   "ES10_CONFIGURED_ADDRESSES_RESPONSES", rows)

    rows = []
    for form in (SGP22, SGP32):
        for result in numbers(form, "setDefaultDpAddressResult"):
            rows.append(f"X({form}, {result}u, {hexa(ref.encode(form, 'SetDefaultDpAddressResponse', {'setDefaultDpAddressResult': result}))})")
    writer.section("SetDefaultDpAddressResponse, every result: X(form, result, response).", "ES10_SET_DEFAULT_DP_ADDRESS_RESPONSES", rows)

    rows = []
    key_a = bytes(range(0x10, 0x24))
    key_b = bytes(range(0xA0, 0xB4))
    for number, (verification, signing) in enumerate((([key_a], [key_a]), ([key_a, key_b], [key_b, key_a]), ([], []), ([key_b], []), ([b"\x01"], [bytes(32)]))):
        value = {"svn": version("2.7.0"), "euiccCiPKIdListForVerification": verification, "euiccCiPKIdListForSigning": signing}
        encoded = ref.encode(SGP22, "EUICCInfo1", value)
        v_array, v_count = writer.spans(verification)
        s_array, s_count = writer.spans(signing)
        writer.declare(f"static const urdos_es10_euicc_info1 es10_info1_{number} = {{ {c_version(version('2.7.0'))}, {v_array}, {v_count}u, {s_array}, {s_count}u }};")
        rows.append(f"X(&es10_info1_{number}, {hexa(encoded)})")
    writer.section("EUICCInfo1: X(the input, response).", "ES10_EUICC_INFO1_RESPONSES", rows)

    rows = []
    cases = info2_cases()
    for form, tail in ((SGP22, "22"), (SGP32, "32")):
        for value in numbers(form, "euiccCategory"):
            cases.append((f"category_{value}_{tail}", form, dict(cases[0][2], euiccCategory=value)))
    for value in numbers(SGP32, "IpaMode"):
        cases.append((f"ipa_mode_{value}_32", SGP32, dict(cases[0][2], mode=value)))
    for name, form, case in cases:
        encoded = ref.encode(form, "EUICCInfo2", info2_value(form, case))
        rows.append(f"X({name}, {form}, &{info2_struct(writer, name, form, case)}, {hexa(encoded)})")
    writer.section("EUICCInfo2: X(name, form, the input, response).", "ES10_EUICC_INFO2_RESPONSES", rows)

    rows = []
    for value in (bytes(range(16)), bytes(16), bytes([0xFF] * 16)):
        rows.append(f"X({hexa(value)}, {hexa(ref.encode(SGP22, 'GetEuiccChallengeResponse', {'euiccChallenge': value}))})")
    writer.section("GetEuiccChallengeResponse: X(challenge, response).", "ES10_EUICC_CHALLENGE_RESPONSES", rows)
    rows = []
    for value in (bytes.fromhex("89049032123451234512345678901235"), bytes(16)):
        rows.append(f"X({hexa(value)}, {hexa(ref.encode(SGP22, 'GetEuiccDataResponse', {'eidValue': value}))})")
    writer.section("GetEuiccDataResponse: X(EID, response).", "ES10_EID_RESPONSES", rows)

    rows = []
    for name, rules in rat_cases():
        encoded = ref.encode(SGP22, "GetRatResponse", rat_value(rules))
        array, count = rat_struct(writer, name, rules)
        rows.append(f"X({name}, {array}, {count}u, {hexa(encoded)})")
    writer.section("GetRatResponse: X(name, the rules, their number, response).", "ES10_RAT_RESPONSES", rows)

    rows = []
    for form in (SGP22, SGP32):
        for result in numbers(form, "resetResult"):
            rows.append(f"X({form}, {result}u, false, 0u, false, 0u, {hexa(ref.encode(form, 'EuiccMemoryResetResponse', {'resetResult': result}))})")
    eims = numbers(SGP32, "resetEimResult")
    iecs = numbers(SGP32, "resetImmediateEnableConfigResult")
    for eim in eims:
        value = {"resetResult": 0, "resetEimResult": eim}
        rows.append(f"X({SGP32}, 0u, true, {eim}u, false, 0u, {hexa(ref.encode(SGP32, 'EuiccMemoryResetResponse', value))})")
    for iec in iecs:
        value = {"resetResult": 1, "resetImmediateEnableConfigResult": iec}
        rows.append(f"X({SGP32}, 1u, false, 0u, true, {iec}u, {hexa(ref.encode(SGP32, 'EuiccMemoryResetResponse', value))})")
    for eim, iec in itertools.product(eims, iecs):
        value = {"resetResult": 0, "resetEimResult": eim, "resetImmediateEnableConfigResult": iec}
        rows.append(f"X({SGP32}, 0u, true, {eim}u, true, {iec}u, {hexa(ref.encode(SGP32, 'EuiccMemoryResetResponse', value))})")
    writer.section("EuiccMemoryResetResponse, every value of each result: X(form, resetResult, resetEimResult is there, its value, "
                   "resetImmediateEnableConfigResult is there, its value, response).", "ES10_MEMORY_RESET_RESPONSES", rows)

    rows = []
    for error in numbers(SGP32, "getCertsError"):
        rows.append(f"X({error}u, {hexa(ref.encode(SGP32, 'GetCertsResponse', ('getCertsError', error)))})")
    writer.section("GetCertsResponse, every getCertsError: X(error, response).", "ES10_CERTS_ERROR_RESPONSES", rows)

    variant = certificates / "Valid Test Cases" / "Variant O"
    eum = (variant / "EUM" / "CERT_EUM_SIG_NIST.der").read_bytes()
    euicc = (variant / "eUICC" / "CERT_EUICC_SIG_NIST.der").read_bytes()
    pkix = compiled.modules["PKIX1Explicit88"]["Certificate"]
    certs = bytes(compiled.modules["SGP32Definitions"]["GetCertsResponse"].encode(
        ("certs", {"eumCertificate": pkix.decode(eum), "euiccCertificate": pkix.decode(euicc)})))
    # asn1tools made the response from the decoded certificates; the certificates' own octets have to be in it.
    for tag, certificate in ((0xA5, eum), (0xA6, euicc)):
        if bytes(pkix.encode(pkix.decode(certificate))) != certificate or bytes([tag]) + certificate[1:] not in certs:
            raise SystemExit("GetCertsResponse does not hold the certificate's own octets")
    writer.declare(f"static const urdos_es10_octets es10_certificate_eum = {writer.span(eum)};")
    writer.declare(f"static const urdos_es10_octets es10_certificate_euicc = {writer.span(euicc)};")
    writer.declare(f"static const urdos_es10_octets es10_certs_response = {writer.span(certs)};")

    # ---- the function table ----
    writer.section("Every type of the two modules with a tag of its own: X(document, type, tag number).", "ES10_MODULE_TAGS",
                   module_request_tags(pysim, library))
    writer.section("Every \"Function (ES10x)\" heading of SGP.22 v2.7 clause 5.7 and SGP.32 v1.3 clauses 5.8 and 5.9: X(document, clause, interface, name).",
                   "ES10_DOCUMENT_FUNCTIONS", document_functions(library))
    return writer.text(), notes


def main(arguments: list[str]) -> int:
    if not (len(arguments) == 4 or (len(arguments) == 5 and arguments[0] == "write")) or \
            arguments[0] not in ("write", "check", "differences"):
        print(__doc__)
        return 2
    target = pathlib.Path(arguments[4]) if len(arguments) == 5 else INC
    text, notes = build(pathlib.Path(arguments[1]), pathlib.Path(arguments[2]), pathlib.Path(arguments[3]))
    if arguments[0] == "differences":
        print("\n".join(notes))
        return 0
    if arguments[0] == "write":
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        print(f"{target}: {text.count('X(') - text.count('(X)')} rows")
        return 0
    if not INC.exists() or INC.read_text(encoding="utf-8") != text:
        print(f"{INC} is not what the modules give")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
