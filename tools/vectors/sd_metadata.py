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

"""The reference vectors of tests/test_sd_metadata.c (ES6 UpdateMetadata), written to tests/vectors/sd_metadata.inc.

Two compiled modules encode every value, each with asn1tools in DER:

  pysim   pySim's rsp.asn, the RSPDefinitions of SGP.22 version 2: UpdateMetadataRequest with the five members it has
          (serviceProviderName, profileName, iconType, icon, profilePolicyRules), ProfileInfoListRequest and
          ProfileInfoListResponse
  sgp32   the ASN.1 module of SGP.32 v1.3 (it imports the rest from pySim's rsp.asn): UpdateMetadataRequest of its
          clause 5.4.2 with all seven members (serviceSpecificDataStoredInEuicc and fallbackAllowed besides those five),
          StoreMetadataRequest of its clause 5.5

Every value is decoded again and its members compared with what went in (asn1tools drops a key its schema does not
have). A request both modules have is encoded by both and the octets held to be the same.

Where pySim's module is not the text of SGP.22 v2.7 (clause 5.4.1, page 175): it lacks serviceSpecificDataStoredInEuicc
'BF22' and reserved103 '9F67' (SGP.32 v1.3 names it fallbackAllowed), which the sgp32 module has; its PprIds names a
ppr3(3) that v2.7 clause 2.4a.1.1 (page 36) does not have, and no vector here sets it. The empty iconType of the icon's
deletion ('93 00') is no INTEGER of DER (the NOTE of clause 5.4.1), so no module writes it: that request is made here by
hand from the clause.

The requests are those of SGP.23 v1.16 Annex D.5.1 (pages 845, 846), which SGP.33-1 v1.2 clause 4.2.2 (pages 26 to 28)
names for its eleven sequences, and the profile is #METADATA_WITH_PPRS_AND_ICON (page 751), its responses those of pages
827 to 829 (#GET_NEW_METADATA: page 808). The test identifiers stand in for the specification's: the ICCID of the
tests' image, MCC 001 MNC 01; the icons of its Annex H are files the library does not have, so two made-up octet strings
of the lengths below stand in for profile_O1.png and ICON_JPG.jpg (the second one long enough to take three blocks of
STORE DATA).

Usage: sd_metadata.py [--out FILE]
The library and pySim are found under the home directory, or by URDOS_SPEC_LIBRARY and URDOS_PYSIM.
"""
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)
import argparse
import os

import asn1tools

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
LIBRARY = os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY"
PYSIM = os.environ.get("URDOS_PYSIM") or "/nonexistent/URDOS_PYSIM"
SGP32 = os.path.join(LIBRARY, "_assets", "SGP.32-v1.3", "SGP.32-v1.3.asn1")


class Module:
    """A type by its name in the first of the modules that has it: SGP.32's own before the one it imports from."""

    def __init__(self, compiled, order):
        self.compiled = compiled
        self.order = order

    def type(self, name):
        for module in self.order:
            if name in self.compiled.modules[module]:
                return self.compiled.modules[module][name]
        raise KeyError(name)

    def members(self, name):
        """The member names of a SEQUENCE type as the module compiled them."""
        return [m.name for m in self.type(name).type.root_members]


def compile_modules():
    pkix = [os.path.join(PYSIM, "PKIX1Explicit88.asn"), os.path.join(PYSIM, "PKIX1Implicit88.asn")]
    rsp = os.path.join(PYSIM, "rsp.asn")
    return {
        "pysim": Module(asn1tools.compile_files([rsp] + pkix, "der"), ["RSPDefinitions", "PKIX1Explicit88"]),
        "sgp32": Module(asn1tools.compile_files([SGP32, rsp] + pkix, "der"), ["SGP32Definitions", "RSPDefinitions", "PKIX1Explicit88"]),
    }


DEFAULTS = {"profileClass", "fallbackAttribute"}


def same(put, got, where):
    """What was decoded has every member that was put in, with its value, and nothing else but a DEFAULT."""
    if isinstance(put, dict):
        assert isinstance(got, dict), where
        for key in put:
            assert key in got, "%s: asn1tools dropped '%s'" % (where, key)
            same(put[key], got[key], where + "." + key)
        for key in got:
            assert key in put or key in DEFAULTS, "%s: '%s' came back and was never put in" % (where, key)
    elif isinstance(put, list):
        assert isinstance(got, list) and len(put) == len(got), where
        for i, (a, b) in enumerate(zip(put, got)):
            same(a, b, "%s[%d]" % (where, i))
    elif isinstance(put, tuple) and len(put) == 2 and isinstance(put[0], str):
        assert isinstance(got, tuple) and got[0] == put[0], "%s: alternative %r came back as %r" % (where, put[0], got)
        same(put[1], got[1], where + "." + put[0])
    else:
        if isinstance(put, (bytes, bytearray)):
            got = bytes(got)
        assert put == got, "%s: %r came back as %r" % (where, put, got)


class Out:
    def __init__(self, modules):
        self.modules = modules
        self.lines = []
        self.names = set()

    def encode(self, module, name, value):
        octets = bytes(self.modules[module].type(name).encode(value))
        same(value, self.modules[module].type(name).decode(octets), "%s by %s" % (name, module))
        return octets

    def blob(self, symbol, data, comment):
        assert symbol not in self.names, symbol
        self.names.add(symbol)
        self.lines.append("/* %s */" % comment)
        self.lines.append("static const uint8_t %s[%d] = {" % (symbol, max(len(data), 1)))
        if not data:
            self.lines.append("    0x00, /* no octets */")
        for i in range(0, len(data), 20):
            self.lines.append("    " + " ".join("0x%02X," % b for b in data[i:i + 20]))
        self.lines.append("};")
        self.lines.append("#define %s_LEN %du" % (symbol, len(data)))


def bits(*named):
    """A PprIds value as asn1tools takes a named BIT STRING: the bits set, the length up to the last."""
    if not named:
        return (b"", 0)
    length = max(named) + 1
    value = 0
    for n in named:
        value |= 1 << (8 * ((length + 7) // 8) - 1 - n)
    return (value.to_bytes((length + 7) // 8, "big"), length)


UPDATE_CONTROL, PPR1, PPR2 = 0, 1, 2
JPG, PNG = 0, 1
# The ICCID of the tests' image (tests/support.h TEST_ICCID), as its EF.ICCID has it.
ICCID = bytes.fromhex("9888022143658709" "21F3")
MCC_MNC = bytes.fromhex("00F110")
SP_NAME1 = "SP Name 1"
SP_NAME2 = "SP Name 2"
NAME_OP_PROF1 = "Operational Profile Name 1"
NAME_OP_PROF2 = "Operational Profile Name 2"
# Stand-ins for the icon files of SGP.23 v1.16 Annex H: a PNG signature and a JPEG SOI marker before made-up octets.
ICON_OP_PROF1 = bytes.fromhex("89504E470D0A1A0A") + bytes((i * 13 + 5) & 0xFF for i in range(292))
ICON_JPG = bytes.fromhex("FFD8FFE0") + bytes((i * 7 + 11) & 0xFF for i in range(596))
# VendorSpecificExtension: vendorSpecificData [1] is an open type, and its tag explicit (ITU-T X.680 (02/2021) clause
# 31.2.7 c); asn1tools writes what it is handed there, so the '[1]' around the value is handed in (as notify.py does).
VENDOR = [{"vendorOid": "2.999.10", "vendorSpecificData": bytes.fromhex("A1050403010203")}]
# One entry of 128 octets of content and more: beyond what the card keeps (urdos/metadata.h, URDOS_METADATA_SERVICE_DATA_MAX).
VENDOR_LONG = [{"vendorOid": "2.999.10", "vendorSpecificData": bytes.fromhex("A1817F04817C") + bytes(range(124))}]

# SGP.23 v1.16 Annex D.5.1 (pages 845, 846), with the stand-ins above.
REQUESTS = [
    ("V_REMOVE_PPR1", "REMOVE_PPR1", {"profilePolicyRules": bits(PPR2)}),
    ("V_UPD_ICON_REM_PPR2", "UPD_ICON_REM_PPR2", {"iconType": JPG, "icon": ICON_JPG, "profilePolicyRules": bits(PPR1)}),
    ("V_UPD_NAMES_REM_PPRS", "UPD_NAMES_REM_PPRS", {"serviceProviderName": SP_NAME2, "profileName": NAME_OP_PROF2, "profilePolicyRules": bits()}),
    ("V_REMOVE_NAMES_PPRS", "REMOVE_NAMES_PPRS", {"serviceProviderName": "", "profileName": "", "profilePolicyRules": bits()}),
    ("V_UPD_PPR_CONTROL", "UPD_PPR_CONTROL", {"serviceProviderName": SP_NAME2, "profileName": NAME_OP_PROF2, "iconType": JPG, "icon": ICON_JPG,
                                              "profilePolicyRules": bits(UPDATE_CONTROL, PPR1)}),
    ("V_UPD_NO_METADATA", "UPD_NO_METADATA", {}),
    ("V_UPD_ICON_NO_TYPE", "UPD_ICON_NO_TYPE", {"serviceProviderName": SP_NAME2, "profileName": NAME_OP_PROF2, "icon": ICON_JPG,
                                                "profilePolicyRules": bits()}),
    ("V_UPD_ICON_TYPE_ONLY", "UPD_ICON_TYPE_ONLY", {"serviceProviderName": SP_NAME2, "profileName": NAME_OP_PROF2, "iconType": JPG,
                                                    "profilePolicyRules": bits()}),
    # Beside SGP.23's: each member of pySim's five alone, and the whole of them.
    ("V_UPD_PROVIDER", "serviceProviderName alone", {"serviceProviderName": SP_NAME2}),
    ("V_UPD_NAME", "profileName alone", {"profileName": NAME_OP_PROF2}),
    ("V_UPD_ICON_PNG", "iconType png and a short icon", {"iconType": PNG, "icon": bytes.fromhex("89504E47")}),
    ("V_UPD_PPR_NONE_UNSET", "profilePolicyRules {ppr1, ppr2}: nothing unset", {"profilePolicyRules": bits(PPR1, PPR2)}),
    ("V_UPD_ALL_FIVE", "all five members of pySim's module", {"serviceProviderName": SP_NAME2, "profileName": NAME_OP_PROF2, "iconType": PNG,
                                                             "icon": ICON_OP_PROF1, "profilePolicyRules": bits(PPR2)}),
]

# SGP.32 v1.3 clause 5.4.2 adds these, which pySim's module does not have.
REQUESTS_SGP32 = [
    ("V_UPD_SERVICE_DATA", "serviceSpecificDataStoredInEuicc alone", {"serviceSpecificDataStoredInEuicc": VENDOR}),
    ("V_UPD_SERVICE_DATA_EMPTY", "serviceSpecificDataStoredInEuicc with no entry: its deletion", {"serviceSpecificDataStoredInEuicc": []}),
    ("V_UPD_SERVICE_DATA_LONG", "serviceSpecificDataStoredInEuicc beyond what the card keeps", {"serviceSpecificDataStoredInEuicc": VENDOR_LONG}),
    ("V_UPD_FALLBACK_TRUE", "fallbackAllowed TRUE", {"fallbackAllowed": True}),
    ("V_UPD_FALLBACK_FALSE", "fallbackAllowed FALSE", {"fallbackAllowed": False}),
    ("V_UPD_ALL_SEVEN", "all seven members of SGP.32 v1.3 clause 5.4.2", {"serviceProviderName": SP_NAME1, "profileName": NAME_OP_PROF1,
                                                                         "iconType": PNG, "icon": ICON_OP_PROF1, "profilePolicyRules": bits(PPR1),
                                                                         "serviceSpecificDataStoredInEuicc": VENDOR, "fallbackAllowed": True}),
]

# What GetProfilesInfo answers after each sequence (SGP.23 v1.16 pages 827 to 829), as a list of one ProfileInfo.
RESPONSES = [
    ("V_R_GET_UPDATE_N1", "R_GET_UPDATE_N1", {"serviceProviderName": SP_NAME1, "profileName": NAME_OP_PROF1, "iconType": PNG, "icon": ICON_OP_PROF1,
                                              "profilePolicyRules": bits(PPR2)}),
    ("V_R_GET_UPDATE_N2", "R_GET_UPDATE_N2", {"serviceProviderName": SP_NAME1, "profileName": NAME_OP_PROF1, "iconType": JPG, "icon": ICON_JPG,
                                              "profilePolicyRules": bits(PPR1)}),
    ("V_R_GET_UPDATE_N3", "R_GET_UPDATE_N3", {"serviceProviderName": SP_NAME2, "profileName": NAME_OP_PROF2, "iconType": PNG, "icon": ICON_OP_PROF1}),
    ("V_R_GET_UPDATE_N4", "R_GET_UPDATE_N4", {"iconType": PNG, "icon": ICON_OP_PROF1}),
    ("V_R_GET_UPDATE_N6", "R_GET_UPDATE_N6", {"serviceProviderName": SP_NAME2, "profileName": NAME_OP_PROF2, "iconType": PNG, "icon": ICON_OP_PROF1}),
    ("V_R_METADATA_UNCHANGED", "R_METADATA_UNCHANGED", {"serviceProviderName": SP_NAME1, "profileName": NAME_OP_PROF1, "iconType": PNG,
                                                        "icon": ICON_OP_PROF1, "profilePolicyRules": bits(PPR1, PPR2)}),
    # Not SGP.23's: after the icon's deletion (the clause's case that sequence 5 leaves for further study), and after all five.
    ("V_R_ICON_DELETED", "the profile after the icon and its type were deleted", {"serviceProviderName": SP_NAME1, "profileName": NAME_OP_PROF1,
                                                                                  "profilePolicyRules": bits(PPR1, PPR2)}),
    ("V_R_ALL_FIVE", "the profile after V_UPD_ALL_FIVE", {"serviceProviderName": SP_NAME2, "profileName": NAME_OP_PROF2, "iconType": PNG,
                                                         "icon": ICON_OP_PROF1, "profilePolicyRules": bits(PPR2)}),
]

# The three of SGP.23 where it says "profilePolicyRules SHALL not be present": the same with the empty PprIds as well.
WITH_EMPTY_RULES = ["V_R_GET_UPDATE_N3", "V_R_GET_UPDATE_N4", "V_R_GET_UPDATE_N6"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=os.path.join(ROOT, "tests", "vectors", "sd_metadata.inc"))
    args = parser.parse_args()
    modules = compile_modules()
    out = Out(modules)

    # The member sets the two modules compiled, against the pages: five in pySim's, seven in SGP.32 v1.3's.
    assert modules["pysim"].members("UpdateMetadataRequest") == ["serviceProviderName", "profileName", "iconType", "icon", "profilePolicyRules"]
    assert modules["sgp32"].members("UpdateMetadataRequest") == ["serviceProviderName", "profileName", "iconType", "icon", "profilePolicyRules",
                                                                 "serviceSpecificDataStoredInEuicc", "fallbackAllowed"]

    store = {"iccid": ICCID, "serviceProviderName": SP_NAME1, "profileName": NAME_OP_PROF1, "iconType": PNG, "icon": ICON_OP_PROF1,
             "profileOwner": {"mccMnc": MCC_MNC}, "profilePolicyRules": bits(PPR1, PPR2)}
    out.blob("V_METADATA_WITH_PPRS_AND_ICON", out.encode("sgp32", "StoreMetadataRequest", store),
             "StoreMetadataRequest by sgp32: #METADATA_WITH_PPRS_AND_ICON of SGP.23 v1.16 page 751")

    for symbol, name, value in REQUESTS:
        octets = out.encode("pysim", "UpdateMetadataRequest", value)
        assert out.encode("sgp32", "UpdateMetadataRequest", value) == octets, name
        out.blob(symbol, octets, "UpdateMetadataRequest by pysim and by sgp32 (the same octets): %s" % name)
    for symbol, name, value in REQUESTS_SGP32:
        out.blob(symbol, out.encode("sgp32", "UpdateMetadataRequest", value), "UpdateMetadataRequest by sgp32: %s" % name)

    # SGP.22 v2.7 clause 5.4.1: "both present and contain empty values (i.e. TLV objects with length zero)", by hand.
    out.blob("V_DELETE_ICON", bytes.fromhex("BF2A04" "9300" "9400"), "UpdateMetadataRequest by hand: iconType and icon empty, the icon's deletion")

    get = {"searchCriteria": ("iccid", ICCID), "tagList": bytes.fromhex("9192939499")}
    out.blob("V_GET_NEW_METADATA", out.encode("pysim", "ProfileInfoListRequest", get), "ProfileInfoListRequest by pysim: #GET_NEW_METADATA of page 808")
    for symbol, name, info in RESPONSES:
        out.blob(symbol, out.encode("pysim", "ProfileInfoListResponse", ("profileInfoListOk", [info])), "ProfileInfoListResponse by pysim: %s" % name)
        if symbol in WITH_EMPTY_RULES:
            with_rules = dict(info)
            with_rules["profilePolicyRules"] = bits()
            out.blob(symbol + "_EMPTY_RULES", out.encode("pysim", "ProfileInfoListResponse", ("profileInfoListOk", [with_rules])),
                     "ProfileInfoListResponse by pysim: %s with profilePolicyRules {}, the PprIds of no rule" % name)

    header = [C_HEADER + "/*", " * Generated by tools/vectors/sd_metadata.py with asn1tools %s; do not edit." % asn1tools.__version__,
              " * Each value encoded in DER by the module its comment names, decoded again and its members compared.", " */"]
    with open(args.out, "w", encoding="utf-8") as f:
        f.write("\n".join(header + out.lines) + "\n")


if __name__ == "__main__":
    main()
