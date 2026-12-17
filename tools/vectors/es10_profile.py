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

"""The reference vectors of tests/test_es10_profile.c, written to tests/vectors/es10_profile.inc.

Three compiled modules encode every value, each with asn1tools in DER:

  pysim   pySim's rsp.asn, the RSPDefinitions of SGP.22 version 2
  v27     tools/vectors/es10_profile_v27.asn, the types of this codec as SGP.22 v2.7 Annex H has them
  sgp32   the ASN.1 module of SGP.32 v1.3 (it imports the rest from pySim's rsp.asn)

A value is encoded by every module that has the type with the same members, the encodings have to be the same octets,
and each is decoded again and its members compared with what went in (asn1tools drops a key its schema does not have).
Where pySim's module is not the text of v2.7 the vector is v27's alone, and v27 is held to the pages of Annex H here.

Tables that the C code transcribes are read a second time from the pages by this script and written out as data: Table
4a (the ticks by their column), Table 4b, every enumeration, the members of ProfileInfo.

Usage: es10_profile.py [--out tests/vectors/es10_profile.inc] [--report file] [--check-module file]
The library and pySim are found under the home directory, or by URDOS_SPEC_LIBRARY and URDOS_PYSIM.
"""
import argparse
import datetime
import os
import re
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

import asn1tools

HERE = os.path.dirname(os.path.abspath(__file__))
LIBRARY = os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY"
PYSIM = os.environ.get("URDOS_PYSIM") or "/nonexistent/URDOS_PYSIM"
V27 = os.path.join(HERE, "es10_profile_v27.asn")
SGP32 = os.path.join(LIBRARY, "_assets", "SGP.32-v1.3", "SGP.32-v1.3.asn1")

NOTES = []


def note(text):
    NOTES.append(text)


# ---------------------------------------------------------------------------------------------------------------------
# The v2.7 module against the pages of Annex H
# ---------------------------------------------------------------------------------------------------------------------

TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9-]*|\d+|::=|\.\.|[{}()\[\],]")
KEYWORDS = {"OPTIONAL", "DEFAULT", "SEQUENCE", "CHOICE", "INTEGER", "BOOLEAN", "OCTET", "STRING", "BIT", "UTF8String",
            "OF", "NULL", "OBJECT", "IDENTIFIER", "APPLICATION", "PRIVATE", "SIZE", "TRUE", "FALSE"}


def page_text(document, first, last):
    lines = []
    for page in range(first, last + 1):
        path = os.path.join(LIBRARY, document, "pages", "page-%03d.md" % page)
        for line in open(path, encoding="utf-8").read().split("\n"):
            stripped = line.strip()
            if stripped.startswith(("# Page", "```", "GSM Association", "Official Document", "V2.", "V3.", "V1.")):
                continue
            lines.append(line)
    return lines


def strip_comments(lines):
    text = "\n".join(re.sub(r"--.*$", "", line) for line in lines)
    return re.sub(r"/\*.*?\*/", " ", text, flags=re.S)


def definitions(lines):
    """Type name -> the lines of its definition, up to the next definition or the end of the ASN.1 block."""
    found = {}
    name = None
    for line in lines:
        start = re.match(r"^([A-Z][A-Za-z0-9-]*) ::=", line)
        if start:
            name = start.group(1)
            found.setdefault(name, [])
        elif re.match(r"^\s*-- ASN1STOP", line) or line.strip() == "END" or re.match(r"^[a-z][A-Za-z0-9-]*\s+[A-Z][A-Za-z ]*::=", line):
            # The end of the block, of the module, or a value assignment (the OIDs of the module).
            name = None
        if name is not None:
            found[name].append(line)
    return found


def check_module_against_pages(module=None):
    """Every type of the v2.7 module, token for token, inside the text Annex H has for it; and nothing of ASN.1 left over."""
    mine = definitions(open(module or V27, encoding="utf-8").read().split("\n"))
    annex = definitions(page_text("SGP.22-v2.7", 271, 283))
    type_names = set(annex) | set(mine)
    problems = []
    checked = 0
    for name, lines in mine.items():
        if name not in annex:
            problems.append("%s: not in Annex H" % name)
            continue
        my_tokens = TOKEN.findall(strip_comments(lines))
        page_tokens = TOKEN.findall(strip_comments(annex[name]))
        if name == "VendorSpecificExtension":
            # The one place the module is not the page's text: no information object classes in asn1tools.
            joined = " ".join(page_tokens)
            assert "OPENTYPE typeId" in joined and "OPENTYPE Type" in joined, joined
            page_tokens = TOKEN.findall(" ".join(page_tokens).replace("OPENTYPE typeId", "OBJECT IDENTIFIER").replace("OPENTYPE Type", "ANY"))
        left = []
        at = 0
        for token in page_tokens:
            if at < len(my_tokens) and token == my_tokens[at]:
                at += 1
            else:
                left.append(token)
        if at != len(my_tokens):
            problems.append("%s: the module's '%s' (token %d) is not on the page in its place" % (name, my_tokens[at], at))
            continue
        # What the page has beyond the module's tokens is the tail of wrapped comments: no keyword, no type, no value.
        for i, token in enumerate(left):
            if token in KEYWORDS or (token in type_names and token != name):
                problems.append("%s: the page has '%s' and the module does not" % (name, token))
            if re.match(r"^[a-z]", token) and left[i + 1:i + 4] and left[i + 1] == "(" and left[i + 2].isdigit() and left[i + 3:i + 4] == [")"]:
                problems.append("%s: the page has the value %s(%s) and the module does not" % (name, token, left[i + 2]))
        checked += 1
    if problems:
        raise SystemExit("es10_profile_v27.asn is not Annex H of SGP.22 v2.7:\n  " + "\n  ".join(problems))
    note("es10_profile_v27.asn: %d types held to SGP.22 v2.7 Annex H (pages 271 to 283), token for token" % checked)
    return mine


def enumeration(lines, member=None):
    """The named numbers of the INTEGER a definition (or one member of it) has."""
    text = strip_comments(lines)
    if member is not None:
        text = text[text.index(member):]
    body = re.search(r"INTEGER\s*\{([^}]*)\}", text, flags=re.S).group(1)
    return [(name, int(value)) for name, value in re.findall(r"([A-Za-z][A-Za-z0-9-]*)\s*\(\s*(\d+)\s*\)", body)]


# ---------------------------------------------------------------------------------------------------------------------
# Tables 4a and 4b from the page
# ---------------------------------------------------------------------------------------------------------------------

def is_tick(character):
    """The tick of the tables is a glyph of the private use area (U+E005 in v2.5 and v2.7, U+F050 in v3.1)."""
    return 0xE000 <= ord(character) <= 0xF8FF


def table_4a(document, pages):
    """ErrorReason value -> the columns (0 to 4) with a tick, by where the ticks stand in the page's text.

    The columns of a page are where its rows with five ticks have them. A name too long for its cell is broken over two
    lines, with the ticks on the second line (v2.7) or on the first (v2.5, v3.1).
    """
    rows = {}
    for page in pages:
        path = os.path.join(LIBRARY, document, "pages", "page-%03d.md" % page)
        lines = open(path, encoding="utf-8").read().split("\n")
        ticks_of = [[i for i, c in enumerate(line) if is_tick(c)] for line in lines]
        columns = next((ticks for ticks in ticks_of if len(ticks) == 5), None)
        if columns is None:
            continue
        before = ""     # the first part of a name, on a line with no tick
        waiting = None  # the ticks of a row whose name ends on the next line
        for line, ticks in zip(lines, ticks_of):
            name = "".join(" " if is_tick(c) else c for c in line).strip()
            if "Table 4a" in line:
                break
            whole = None
            if ticks:
                if re.search(r"\(\d+\)$", before + name):
                    whole, found = before + name, ticks
                else:
                    waiting = (name, ticks)
                before = ""
            elif waiting is not None:
                whole, found = waiting[0] + name, waiting[1]
                waiting = None
            elif re.match(r"^[a-zA-Z]+(\(\d*)?$", name):
                before = name
            else:
                before = ""
            if whole is not None:
                value = int(re.search(r"\((\d+)\)$", whole).group(1))
                rows[value] = sorted(min(range(5), key=lambda c: abs(columns[c] - t)) for t in found)
    return rows


def table_4b(document, page):
    path = os.path.join(LIBRARY, document, "pages", "page-%03d.md" % page)
    rows = []
    inside = False
    for line in open(path, encoding="utf-8").read().split("\n"):
        if "Error status in PEStatus" in line:
            inside = True
            continue
        if "Table 4b" in line:
            break
        if not inside:
            continue
        named = re.match(r"^\s*([a-z-]+)\((\d+)\)\s+\w+\((\d+)\)\s*$", line)
        other = re.match(r"^\s*Other status codes except \(0\)\s+\w+\((\d+)\)\s*$", line)
        if named:
            rows.append((int(named.group(2)), int(named.group(3))))
        elif other:
            rows.append((None, int(other.group(1))))
    return rows


# ---------------------------------------------------------------------------------------------------------------------
# The compiled modules, and a vector
# ---------------------------------------------------------------------------------------------------------------------

class Module:
    """A type by its name in the first of the modules that has it: SGP.32's own before the one it imports from."""

    def __init__(self, compiled, order):
        self.compiled = compiled
        self.order = order

    def type(self, type_name):
        for module in self.order:
            if type_name in self.compiled.modules[module]:
                return self.compiled.modules[module][type_name]
        raise KeyError(type_name)

    def encode(self, type_name, value):
        return self.type(type_name).encode(value)

    def decode(self, type_name, octets):
        return self.type(type_name).decode(octets)


def compile_modules():
    pkix = [os.path.join(PYSIM, "PKIX1Explicit88.asn"), os.path.join(PYSIM, "PKIX1Implicit88.asn")]
    rsp = os.path.join(PYSIM, "rsp.asn")
    return {
        "pysim": Module(asn1tools.compile_files([rsp] + pkix, "der"), ["RSPDefinitions", "PKIX1Explicit88"]),
        "v27": Module(asn1tools.compile_files([V27] + pkix, "der"), ["RSPDefinitionsV27", "PKIX1Explicit88"]),
        "sgp32": Module(asn1tools.compile_files([SGP32, rsp] + pkix, "der"), ["SGP32Definitions", "RSPDefinitions", "PKIX1Explicit88"]),
    }


# Members asn1tools fills in when they are absent: the DEFAULTs of the types here.
DEFAULTS = {"profileClass", "fallbackAttribute", "version"}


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


class Vectors:
    def __init__(self, codecs):
        self.codecs = codecs
        self.single = []  # (name, octets, comment)
        self.tables = []  # (name, comment, [(a, b, c, vector name)])
        self.data = []    # (name, comment, [tuple of integers])

    def encode(self, type_name, value, codecs):
        octets = None
        for codec in codecs:
            encoded = bytes(self.codecs[codec].encode(type_name, value))
            same(value, self.codecs[codec].decode(type_name, encoded), "%s by %s" % (type_name, codec))
            assert octets is None or octets == encoded, "%s: %s and %s differ: %s / %s" % (type_name, codecs[0], codec, octets.hex(), encoded.hex())
            octets = encoded
        return octets

    def add(self, name, type_name, value, codecs, expect=None):
        octets = self.encode(type_name, value, codecs)
        if expect is not None:
            assert octets == bytes.fromhex(expect.replace(" ", "")), "%s: %s is not %s" % (name, octets.hex(), expect)
        self.single.append((name, octets, "%s by %s" % (type_name, ", ".join(codecs))))
        return octets

    def raw(self, name, octets, comment):
        self.single.append((name, bytes(octets), comment))

    def table(self, name, comment, rows):
        self.tables.append((name, comment, rows))

    def numbers(self, name, comment, rows):
        self.data.append((name, comment, rows))

    def write(self, path):
        out = [C_HEADER + "/*",
               " * Generated by tools/vectors/es10_profile.py with asn1tools %s; do not edit." % asn1tools.__version__,
               " * Each vector: the value encoded in DER by the modules its comment names, decoded again and its members compared.",
               " */",
               "typedef struct {",
               "    uint32_t a;",
               "    uint32_t b;",
               "    uint32_t c;",
               "    const uint8_t *data;",
               "    size_t len;",
               "} es10_vector_row;",
               ""]
        for name, octets, comment in self.single:
            out.append("/* %s */" % comment)
            out.append("static const uint8_t %s[%d] = {" % (name, len(octets)))
            for i in range(0, len(octets), 20):
                out.append("    " + " ".join("0x%02X," % b for b in octets[i:i + 20]))
            out.append("};")
        for name, comment, rows in self.tables:
            out.append("")
            out.append("/* %s */" % comment)
            out.append("static const es10_vector_row %s[%d] = {" % (name, len(rows)))
            for a, b, c, vector in rows:
                out.append("    { %du, %du, %du, %s, sizeof(%s) }," % (a, b, c, vector, vector))
            out.append("};")
        for name, comment, rows in self.data:
            width = len(rows[0])
            out.append("")
            out.append("/* %s */" % comment)
            out.append("static const uint32_t %s[%d][%d] = {" % (name, len(rows), width))
            for row in rows:
                out.append("    { " + ", ".join("%du" % v for v in row) + " },")
            out.append("};")
        open(path, "w", encoding="utf-8").write("\n".join(out) + "\n")


def bits(*named):
    """A BIT STRING with named bits as DER has it: no trailing zero bit (ITU-T X.690 clause 11.2.2)."""
    if not named:
        return (b"", 0)
    count = max(named) + 1
    octets = bytearray((count + 7) // 8)
    for bit in named:
        octets[bit // 8] |= 0x80 >> (bit % 8)
    return (bytes(octets), count)


# ---------------------------------------------------------------------------------------------------------------------
# The values. Test identifiers only: ICCID 8988..., MCC/MNC 001/01, names under example.test, OIDs under {2 999}.
# ---------------------------------------------------------------------------------------------------------------------

ICCID = bytes.fromhex("98881032547698103254")
ICCID2 = bytes.fromhex("98881032547698103264")
# The ISD-P AID of the example in SGP.22 v2.7 clause 5.7.15.
AID = bytes.fromhex("A0000005591010FFFFFFFF8900001000")
OID = "2.999.10"
ADDRESS = "smdp.example.test"
MCC_MNC = bytes.fromhex("00F110")
SIGNATURE = bytes((i * 7 + 1) & 0xFF for i in range(64))
SIMA_OK = bytes.fromhex("3007A0053003800100")
TRANSACTION = bytes.fromhex("0102030405060708090A0B0C0D0E0F10")

NOTIFICATIONS = [
    {"profileManagementOperation": bits(0), "notificationAddress": ADDRESS},
    {"profileManagementOperation": bits(1, 2, 3), "notificationAddress": "notify.example.test"},
]
OWNER = {"mccMnc": MCC_MNC, "gid1": bytes.fromhex("0A0B"), "gid2": bytes.fromhex("0C")}


def open_type(value):
    """vendorSpecificData [1] OPENTYPE.&Type by hand: a tag on an open type is explicit (ITU-T X.680 clause 31.2.7 c),
    and asn1tools, which is given ANY in its place, writes the value with no tag at all."""
    assert len(value) < 128
    return bytes([0xA1, len(value)]) + value


VENDOR = [{"vendorOid": "2.999.1", "vendorSpecificData": open_type(bytes.fromhex("0C0461626364"))},
          {"vendorOid": "2.999.2.3", "vendorSpecificData": open_type(bytes.fromhex("3003020105"))}]
VENDOR_NOT_STORED = [{"vendorOid": "2.999.7", "vendorSpecificData": open_type(bytes.fromhex("0500"))}]
ICON = bytes((i * 3) & 0xFF for i in range(300))

# ProfileInfo with every member, in the order of the type. fallbackAttribute TRUE: FALSE is the DEFAULT and is not encoded.
PROFILE_FULL = [
    ("iccid", ICCID),
    ("isdpAid", AID),
    ("profileState", 1),
    ("profileNickname", "Work"),
    ("serviceProviderName", "Provider"),
    ("profileName", "Profile one"),
    ("iconType", 1),
    ("icon", ICON),
    ("profileClass", 2),
    ("notificationConfigurationInfo", NOTIFICATIONS),
    ("profileOwner", OWNER),
    ("dpProprietaryData", {"dpOid": OID}),
    ("profilePolicyRules", bits(1, 2)),
    ("serviceSpecificDataStoredInEuicc", VENDOR),
    ("ecallIndication", False),
    ("fallbackAttribute", True),
    ("fallbackAllowed", True),
    ("iotSpecificProfileInfo", {}),
]
SGP22_DEFAULT = ["iccid", "isdpAid", "profileState", "profileNickname", "serviceProviderName", "profileName", "iconType", "icon", "profileClass"]
PSMO_DEFAULT = ["iccid", "isdpAid", "profileState", "serviceProviderName", "profileName", "profileClass", "ecallIndication",
                "fallbackAttribute", "fallbackAllowed"]


def name(rdn):
    return ("rdnSequence", [[{"type": "2.5.4.3", "value": b"\x0c" + bytes([len(rdn)]) + rdn.encode()}]])


def certificate(subject, issuer, serial):
    """A Certificate of the PKIX module with nothing true in it: the codec writes certificates through, as they are."""
    algorithm = {"algorithm": "1.2.840.10045.4.3.2"}
    return {
        "tbsCertificate": {
            "version": 2,
            "serialNumber": serial,
            "signature": algorithm,
            "issuer": name(issuer),
            "validity": {"notBefore": ("utcTime", datetime.datetime(2026, 1, 1)), "notAfter": ("utcTime", datetime.datetime(2036, 1, 1))},
            "subject": name(subject),
            "subjectPublicKeyInfo": {
                "algorithm": {"algorithm": "1.2.840.10045.2.1", "parameters": bytes.fromhex("06082A8648CE3D030107")},
                "subjectPublicKey": (bytes([4]) + bytes(range(64)), 520),
            },
        },
        "signatureAlgorithm": algorithm,
        "signature": (bytes(range(100, 170)), 560),
    }


def build(v, module_types):
    ALL = ["pysim", "v27"]
    EVERY = ["pysim", "v27", "sgp32"]

    # ---- EnableProfile, DisableProfile, DeleteProfile: the requests are the same in pySim's module and in v2.7 ----
    v.add("V_ENABLE_REQ_ICCID_REFRESH", "EnableProfileRequest", {"profileIdentifier": ("iccid", ICCID), "refreshFlag": True}, ALL)
    v.add("V_ENABLE_REQ_AID", "EnableProfileRequest", {"profileIdentifier": ("isdpAid", AID), "refreshFlag": False}, ALL)
    v.add("V_ENABLE_REQ_AID_1", "EnableProfileRequest", {"profileIdentifier": ("isdpAid", b"\xA0"), "refreshFlag": True}, ALL)
    v.add("V_DISABLE_REQ_ICCID", "DisableProfileRequest", {"profileIdentifier": ("iccid", ICCID), "refreshFlag": False}, ALL)
    v.add("V_DISABLE_REQ_AID_REFRESH", "DisableProfileRequest", {"profileIdentifier": ("isdpAid", AID), "refreshFlag": True}, ALL)
    v.add("V_DELETE_REQ_ICCID", "DeleteProfileRequest", ("iccid", ICCID), ALL)
    v.add("V_DELETE_REQ_AID", "DeleteProfileRequest", ("isdpAid", AID), ALL)
    # What the unmodified console sent in the trace, from the same modules.
    traced = bytes.fromhex("98001032547698103214")
    v.add("V_TRACE_ENABLE", "EnableProfileRequest", {"profileIdentifier": ("iccid", traced), "refreshFlag": False}, ALL,
          "BF3111A00C5A0A98001032547698103214810100")
    v.add("V_TRACE_DISABLE", "DisableProfileRequest", {"profileIdentifier": ("iccid", traced), "refreshFlag": False}, ALL,
          "BF3211A00C5A0A98001032547698103214810100")
    v.add("V_TRACE_DELETE", "DeleteProfileRequest", ("iccid", traced), ALL, "BF330C5A0A98001032547698103214")

    def results(table, type_name, member, wrap, numbers, codecs):
        rows = []
        for value in numbers:
            vector = "%s_%d" % (table, value)
            v.add(vector, type_name, wrap(member, value), codecs)
            rows.append((value, 0, 0, vector))
        v.table(table, "%s: a vector for every value of %s" % (type_name, member), rows)

    record = lambda member, value: {member: value}
    choice = lambda member, value: (member, value)

    enable = enumeration(module_types["EnableProfileResponse"])
    disable = enumeration(module_types["DisableProfileResponse"])
    delete = enumeration(module_types["DeleteProfileResponse"])
    nickname = enumeration(module_types["SetNicknameResponse"])
    remove = enumeration(module_types["NotificationSentResponse"])
    results("V_ENABLE_RSP", "EnableProfileResponse", "enableResult", record, [n for _, n in enable], ALL)
    results("V_DISABLE_RSP", "DisableProfileResponse", "disableResult", record, [n for _, n in disable], ALL)
    results("V_DELETE_RSP", "DeleteProfileResponse", "deleteResult", record, [n for _, n in delete], ALL)
    results("V_NICKNAME_RSP", "SetNicknameResponse", "setNicknameResult", record, [n for _, n in nickname], ALL)
    results("V_REMOVE_RSP", "NotificationSentResponse", "deleteNotificationStatus", record, [n for _, n in remove], ALL)
    v.numbers("V_ENUM_ENABLE", "enableResult of SGP.22 v2.7 clause 5.7.16, from the module", [(n,) for _, n in enable])
    v.numbers("V_ENUM_DISABLE", "disableResult of SGP.22 v2.7 clause 5.7.17, from the module", [(n,) for _, n in disable])
    v.numbers("V_ENUM_DELETE", "deleteResult of SGP.22 v2.7 clause 5.7.18, from the module", [(n,) for _, n in delete])
    v.numbers("V_ENUM_NICKNAME", "setNicknameResult of SGP.22 v2.7 clause 5.7.21, from the module", [(n,) for _, n in nickname])
    v.numbers("V_ENUM_REMOVE", "deleteNotificationStatus of SGP.22 v2.7 clause 5.7.11, from the module", [(n,) for _, n in remove])

    # ---- SetNickname ----
    v.add("V_NICKNAME_REQ", "SetNicknameRequest", {"iccid": ICCID, "profileNickname": "Work"}, ALL)
    v.add("V_NICKNAME_REQ_EMPTY", "SetNicknameRequest", {"iccid": ICCID, "profileNickname": ""}, ALL)
    # 64 characters of four octets each: the largest value of the type, 256 octets.
    v.add("V_NICKNAME_REQ_64", "SetNicknameRequest", {"iccid": ICCID, "profileNickname": "\U0001F600" * 64}, ALL)
    v.add("V_NICKNAME_REQ_MIXED", "SetNicknameRequest", {"iccid": ICCID, "profileNickname": "a\u00e9\u20ac\U00010348"}, ALL)

    # ---- ListNotification (SGP.22 only) ----
    v.add("V_LIST_REQ_ALL", "ListNotificationRequest", {}, ALL, "BF2800")
    v.add("V_LIST_REQ_INSTALL", "ListNotificationRequest", {"profileManagementOperation": bits(0)}, ALL)
    v.add("V_LIST_REQ_ENABLE_DELETE", "ListNotificationRequest", {"profileManagementOperation": bits(1, 3)}, ALL)
    v.add("V_LIST_REQ_EVERY", "ListNotificationRequest", {"profileManagementOperation": bits(0, 1, 2, 3)}, ALL)
    v.add("V_LIST_REQ_NO_EVENT", "ListNotificationRequest", {"profileManagementOperation": bits()}, ALL)
    v.add("V_LIST_REQ_BIT_9", "ListNotificationRequest", {"profileManagementOperation": bits(2, 9)}, ALL)

    # ---- NotificationMetadata ----
    rows = []
    for seq, event, with_iccid in [(0, 0, True), (127, 1, True), (128, 2, True), (0xFFFFFFFF, 3, True), (5, 0, False), (300, 3, False)]:
        value = {"seqNumber": seq, "profileManagementOperation": bits(event), "notificationAddress": ADDRESS}
        if with_iccid:
            value["iccid"] = ICCID
        vector = "V_METADATA_%d_%d_%d" % (seq, event, int(with_iccid))
        v.add(vector, "NotificationMetadata", value, ALL)
        rows.append((seq, event, int(with_iccid), vector))
    v.table("V_METADATA", "NotificationMetadata: sequence number, event, with the ICCID", rows)
    metadata_enable = {"seqNumber": 127, "profileManagementOperation": bits(1), "notificationAddress": ADDRESS, "iccid": ICCID}
    metadata_delete = {"seqNumber": 300, "profileManagementOperation": bits(3), "notificationAddress": ADDRESS}
    # What the card must never have stored: two events, no event, an event no document names, a sequence number of 2^32.
    for label, value in [("TWO_EVENTS", dict(metadata_enable, profileManagementOperation=bits(1, 2))),
                         ("NO_EVENT", dict(metadata_enable, profileManagementOperation=bits())),
                         ("EVENT_4", dict(metadata_enable, profileManagementOperation=bits(4))),
                         ("SEQ_2_32", dict(metadata_enable, seqNumber=2 ** 32)),
                         ("SEQ_NEGATIVE", dict(metadata_enable, seqNumber=-1))]:
        v.add("V_METADATA_BAD_" + label, "NotificationMetadata", value, ALL)

    v.add("V_LIST_RSP_EMPTY", "ListNotificationResponse", ("notificationMetadataList", []), ALL)
    v.add("V_LIST_RSP_TWO", "ListNotificationResponse", ("notificationMetadataList", [metadata_enable, metadata_delete]), ALL)
    listing = enumeration(module_types["ListNotificationResponse"])
    results("V_LIST_ERROR", "ListNotificationResponse", "listNotificationsResultError", choice, [n for _, n in listing], ALL)
    v.numbers("V_ENUM_LIST_ERROR", "listNotificationsResultError of SGP.22 v2.7 clause 5.7.9, from the module", [(n,) for _, n in listing])

    # ---- RetrieveNotificationsList ----
    v.add("V_RETRIEVE_REQ_ALL", "RetrieveNotificationsListRequest", {}, EVERY, "BF2B00")
    v.add("V_RETRIEVE_REQ_SEQ", "RetrieveNotificationsListRequest", {"searchCriteria": ("seqNumber", 4)}, EVERY, "BF2B05A003800104")
    v.add("V_RETRIEVE_REQ_SEQ_MAX", "RetrieveNotificationsListRequest", {"searchCriteria": ("seqNumber", 0xFFFFFFFF)}, EVERY)
    v.add("V_RETRIEVE_REQ_SEQ_2_32", "RetrieveNotificationsListRequest", {"searchCriteria": ("seqNumber", 2 ** 32)}, EVERY)
    v.add("V_RETRIEVE_REQ_SEQ_NEGATIVE", "RetrieveNotificationsListRequest", {"searchCriteria": ("seqNumber", -1)}, EVERY)
    v.add("V_RETRIEVE_REQ_EVENTS", "RetrieveNotificationsListRequest", {"searchCriteria": ("profileManagementOperation", bits(0, 2))}, EVERY)
    v.add("V_RETRIEVE_REQ_PACKAGE_RESULTS", "RetrieveNotificationsListRequest", {"searchCriteria": ("euiccPackageResults", None)}, ["sgp32"])

    # ---- RemoveNotificationFromList ----
    v.add("V_REMOVE_REQ", "NotificationSentRequest", {"seqNumber": 3}, ALL, "BF3003800103")
    v.add("V_REMOVE_REQ_0", "NotificationSentRequest", {"seqNumber": 0}, ALL)
    v.add("V_REMOVE_REQ_MAX", "NotificationSentRequest", {"seqNumber": 0xFFFFFFFF}, ALL)
    v.add("V_REMOVE_REQ_NEGATIVE", "NotificationSentRequest", {"seqNumber": -5}, ALL)
    v.add("V_REMOVE_REQ_2_32", "NotificationSentRequest", {"seqNumber": 2 ** 32}, ALL)

    # ---- ProfileInstallationResult ----
    install = {"seqNumber": 9, "profileManagementOperation": bits(0), "notificationAddress": ADDRESS, "iccid": ICCID}
    install_no_iccid = {"seqNumber": 10, "profileManagementOperation": bits(0), "notificationAddress": ADDRESS}

    def result_data(final, metadata=install, transaction=TRANSACTION):
        return {"transactionId": transaction, "notificationMetadata": metadata, "smdpOid": OID, "finalResult": final}

    success = result_data(("successResult", {"aid": AID, "simaResponse": SIMA_OK}))
    v.add("V_PIR_DATA_SUCCESS", "ProfileInstallationResultData", success, ALL)
    v.add("V_PIR_DATA_SUCCESS_AID_5", "ProfileInstallationResultData",
          result_data(("successResult", {"aid": AID[:5], "simaResponse": b""}), transaction=b"\x01"), ALL)
    v.add("V_PIR_SUCCESS", "ProfileInstallationResult", {"profileInstallationResultData": success, "euiccSignPIR": SIGNATURE}, EVERY)
    reasons = enumeration(module_types["ErrorReason"])
    commands = enumeration(module_types["BppCommandId"])
    matrix = table_4a("SGP.22-v2.7", [43, 44])
    assert sorted(matrix) == sorted(n for _, n in reasons), "Table 4a and ErrorReason do not name the same values"
    # The columns of Table 4a in the order of the page, and the BppCommandId of each (storeMetadata2 has no column: Store Metadata's).
    column_of = {0: 0, 1: 1, 2: 2, 3: 2, 4: 3, 5: 4}
    rows = []
    for _, command in commands:
        for _, reason in reasons:
            if column_of[command] not in matrix[reason]:
                continue
            # Every authorised cell of the table once; with the SIMA response where the profile elements were reached.
            value = {"bppCommandId": command, "errorReason": reason}
            with_sima = command == 5 and reason in (10, 12)
            if with_sima:
                value["simaResponse"] = bytes.fromhex("3007A1053003800103")
            metadata = install_no_iccid if command == 0 else install
            vector = "V_PIR_DATA_ERROR_%d_%d" % (command, reason)
            v.add(vector, "ProfileInstallationResultData", result_data(("errorResult", value), metadata), ALL)
            rows.append((command, reason, int(with_sima) | (0 if command == 0 else 2), vector))
    v.table("V_PIR_DATA_ERROR",
            "ProfileInstallationResultData: bppCommandId, errorReason, 1 = with simaResponse | 2 = with the ICCID; every cell of Table 4a", rows)
    v.numbers("V_TABLE_4A", "SGP.22 v2.7 Table 4a from the page: ErrorReason, then a tick or none for each of its five columns",
              [(reason,) + tuple(int(c in matrix[reason]) for c in range(5)) for _, reason in reasons])
    v.numbers("V_ENUM_BPP_COMMAND", "BppCommandId of SGP.22 v2.7 clause 2.5.6, from the module", [(n,) for _, n in commands])
    rows_4b = table_4b("SGP.22-v2.7", 44)
    assert len(rows_4b) == 12 and rows_4b[-1][0] is None, rows_4b
    v.numbers("V_TABLE_4B", "SGP.22 v2.7 Table 4b from the page: PEStatus, ErrorReason; the last row is 'Other status codes except (0)'",
              [(0xFFFFFFFF if status is None else status, reason) for status, reason in rows_4b])
    for other in ("SGP.22-v2.5", "SGP.22-v3.1"):
        for pages in ([36, 37], [53]):
            try:
                second = table_4a(other, pages)
            except OSError:
                continue
            shared = sorted(set(second) & set(matrix))
            if len(shared) >= 10:
                differing = [r for r in shared if second[r] != matrix[r]]
                note("Table 4a: the %d rows %s also has (pages %s) have the same ticks as v2.7's%s" %
                     (len(shared), other, pages, "" if not differing else " EXCEPT %s" % differing))
                break

    # ---- the lists of pending notifications ----
    euicc = certificate("Test eUICC", "Test EUM", 0x0200000000000001)
    eum = certificate("Test EUM", "Test CI", 0x12345678)
    v.add("V_CERT_EUICC", "Certificate", euicc, ALL)
    v.add("V_CERT_EUM", "Certificate", eum, ALL)
    v.raw("V_SIGNATURE", SIGNATURE, "a signature's 64 octets, not a signature of anything")
    other_signed = {"tbsOtherNotification": metadata_enable, "euiccNotificationSignature": SIGNATURE, "euiccCertificate": euicc, "eumCertificate": eum}
    v.add("V_OTHER_SIGNED", "OtherSignedNotification", other_signed, ALL)
    pir = {"profileInstallationResultData": success, "euiccSignPIR": SIGNATURE}
    v.add("V_RETRIEVE_RSP_EMPTY", "RetrieveNotificationsListResponse", ("notificationList", []), EVERY, "BF2B02A000")
    v.add("V_RETRIEVE_RSP_TWO", "RetrieveNotificationsListResponse",
          ("notificationList", [("profileInstallationResult", pir), ("otherSignedNotification", other_signed)]), EVERY)
    retrieving = enumeration(module_types["RetrieveNotificationsListResponse"])
    results("V_RETRIEVE_ERROR", "RetrieveNotificationsListResponse", "notificationsListResultError", choice, [n for _, n in retrieving], EVERY)
    v.numbers("V_ENUM_RETRIEVE_ERROR", "notificationsListResultError of SGP.22 v2.7 clause 5.7.10, from the module", [(n,) for _, n in retrieving])
    package_result = ("euiccPackageErrorUnsigned", {"eimId": "eim.example.test", "associationToken": 2})
    package_result_2 = ("euiccPackageErrorUnsigned", {"eimId": "eim2.example.test"})
    v.add("V_PACKAGE_RESULT", "EuiccPackageResult", package_result, ["sgp32"])
    v.add("V_PACKAGE_RESULT_2", "EuiccPackageResult", package_result_2, ["sgp32"])
    v.add("V_RETRIEVE_RSP_PACKAGE_RESULTS", "RetrieveNotificationsListResponse", ("euiccPackageResultList", [package_result, package_result_2]), ["sgp32"])
    v.add("V_RETRIEVE_RSP_PACKAGE_RESULTS_EMPTY", "RetrieveNotificationsListResponse", ("euiccPackageResultList", []), ["sgp32"])

    # ---- GetProfilesInfo ----
    NEW = ["v27", "sgp32"]  # ProfileInfo as v2.7 and SGP.32 v1.3 have it; pySim's is the older one
    v.add("V_PROFILES_REQ_ALL", "ProfileInfoListRequest", {}, ALL, "BF2D00")
    v.add("V_PROFILES_REQ_TAGS", "ProfileInfoListRequest", {"tagList": bytes.fromhex("5A9F70")}, ALL, "BF2D055C035A9F70")
    example = v.add("V_PROFILES_REQ_AID", "ProfileInfoListRequest", {"searchCriteria": ("isdpAid", AID), "tagList": bytes.fromhex("5A4F9F70")}, ALL)
    printed = "BF2D19A0124F10A0000005591010FFFFFFFF89000010005C035A4F9F70"
    if example.hex().upper() != printed:
        note("SGP.22 v2.7 clause 5.7.15, second example: the page prints %s (lengths '19' and '5C 03' over a tag list of four octets); "
             "the modules encode %s" % (printed, example.hex().upper()))
    v.add("V_PROFILES_REQ_ICCID", "ProfileInfoListRequest", {"searchCriteria": ("iccid", ICCID)}, ALL)
    v.add("V_PROFILES_REQ_CLASS_TEST", "ProfileInfoListRequest", {"searchCriteria": ("profileClass", 0), "tagList": bytes.fromhex("5A")}, ALL)
    v.add("V_PROFILES_REQ_CLASS_7", "ProfileInfoListRequest", {"searchCriteria": ("profileClass", 7)}, ALL)
    v.add("V_PROFILES_REQ_CLASS_NEGATIVE", "ProfileInfoListRequest", {"searchCriteria": ("profileClass", -1)}, ALL)
    v.add("V_PROFILES_REQ_NO_TAGS", "ProfileInfoListRequest", {"tagList": b""}, ALL)
    v.add("V_PROFILES_REQ_EVERY_TAG", "ProfileInfoListRequest",
          {"tagList": bytes.fromhex("5A4F9F7090919293949 5B6B7B899BF229F7B9F269F67BF64".replace(" ", ""))}, ALL)
    v.add("V_PROFILES_REQ_UNKNOWN_TAG", "ProfileInfoListRequest", {"tagList": bytes.fromhex("5A9F71")}, ALL)
    v.add("V_PROFILES_REQ_CUT_TAG", "ProfileInfoListRequest", {"tagList": bytes.fromhex("5A9F")}, ALL)
    v.add("V_PROFILES_REQ_IOT_ONLY", "ProfileInfoListRequest", {"iotSpecificTagList": bytes.fromhex("80")}, ["v27"])
    v.add("V_PROFILES_REQ_BOTH_LISTS", "ProfileInfoListRequest",
          {"searchCriteria": ("iccid", ICCID), "tagList": bytes.fromhex("5A"), "iotSpecificTagList": bytes.fromhex("8081")}, ["v27"])
    v.add("V_TRACE_PROFILES", "ProfileInfoListRequest", {"tagList": bytes.fromhex("5A4F9F7090919295999F269F679F7B")}, ALL,
          "BF2D115C0F5A4F9F7090919295999F269F679F7B")

    full = dict(PROFILE_FULL)
    members = [member for member, _ in PROFILE_FULL]
    v.add("V_PROFILES_RSP_EMPTY", "ProfileInfoListResponse", ("profileInfoListOk", []), EVERY, "BF2D02A000")
    v.add("V_PROFILES_RSP_NOTHING", "ProfileInfoListResponse", ("profileInfoListOk", [{}]), EVERY)
    v.add("V_PROFILES_RSP_FULL", "ProfileInfoListResponse", ("profileInfoListOk", [full]), NEW)
    rows = []
    for index, member in enumerate(members):
        vector = "V_PROFILES_RSP_ONLY_%d" % index
        v.add(vector, "ProfileInfoListResponse", ("profileInfoListOk", [{member: full[member]}]), NEW)
        rows.append((index, 0, 0, vector))
    v.table("V_PROFILES_RSP_ONLY", "ProfileInfoListResponse: one ProfileInfo with one member, for each member in the order of the type", rows)
    v.add("V_PROFILES_RSP_DEFAULT", "ProfileInfoListResponse", ("profileInfoListOk", [{m: full[m] for m in SGP22_DEFAULT}]), NEW)
    v.add("V_PROFILES_RSP_DEFAULT_PSMO", "ProfileInfoListResponse", ("profileInfoListOk", [{m: full[m] for m in PSMO_DEFAULT}]), NEW)
    second = {"iccid": ICCID2, "isdpAid": AID[:15] + b"\x01", "profileState": 0, "profileNickname": "", "serviceProviderName": "",
              "profileName": "\u00e9" * 64, "profileClass": 0, "ecallIndication": True, "fallbackAllowed": False}
    # No rule set, no profilePolicyRules (SGP.22 v2.7 clause 5.5.3: it "SHALL not be present for a Profile that has no PPR set").
    v.add("V_PROFILES_RSP_TWO", "ProfileInfoListResponse", ("profileInfoListOk", [full, second]), NEW)
    # The members pySim's older ProfileInfo has too, without its profileClass (a DEFAULT there): the same octets from all three.
    v.add("V_PROFILES_RSP_OLD", "ProfileInfoListResponse",
          ("profileInfoListOk", [{m: full[m] for m in ("iccid", "isdpAid", "profileState", "profileNickname", "serviceProviderName", "profileName",
                                                       "iconType", "icon", "notificationConfigurationInfo", "profileOwner", "dpProprietaryData",
                                                       "profilePolicyRules")}]), EVERY)
    errors_22 = enumeration(module_types["ProfileInfoListError"])
    sgp32_types = definitions(open(SGP32, encoding="utf-8").read().split("\n"))
    errors_32 = enumeration(sgp32_types["ProfileInfoListError"])
    rows = []
    for value in sorted(set(n for _, n in errors_22) | set(n for _, n in errors_32)):
        codecs = (["v27", "pysim"] if value in [n for _, n in errors_22] else []) + (["sgp32"] if value in [n for _, n in errors_32] else [])
        vector = "V_PROFILES_ERROR_%d" % value
        v.add(vector, "ProfileInfoListResponse", ("profileInfoListError", value), codecs)
        rows.append((value, int("v27" in codecs), int("sgp32" in codecs), vector))
    v.table("V_PROFILES_ERROR", "ProfileInfoListResponse: every ProfileInfoListError; b: named by SGP.22 v2.7, c: named by SGP.32 v1.3", rows)

    # The members of ProfileInfo from the modules: class (0 universal, 1 application, 2 context, 3 private), number, constructed.
    def members_of(lines):
        body = strip_comments(lines)
        found = []
        for member, tag in re.findall(r"^\s*([a-z][A-Za-z0-9]*)\s+(\[[A-Z ]*\d+\]|Iccid)", body, flags=re.M):
            if member == "iccid":
                found.append((1, 26))
                continue
            klass = 1 if "APPLICATION" in tag else 3 if "PRIVATE" in tag else 2
            found.append((klass, int(re.search(r"\d+", tag).group(0))))
        return found

    members_22 = members_of(module_types["ProfileInfo"])
    members_32 = members_of(sgp32_types["ProfileInfo"])
    assert members_22 == members_32 and len(members_22) == len(members) == 18, (members_22, members_32)
    note("ProfileInfo: SGP.22 v2.7 Annex H and the SGP.32 v1.3 module have the same %d members with the same tags" % len(members_22))
    v.numbers("V_PROFILE_MEMBERS", "ProfileInfo from the modules: tag class (1 application, 2 context), tag number, in the default set of "
              "SGP.22 v2.7 clause 5.7.15, in that of SGP.32 v1.3 clause 2.11.1.1.3",
              [(klass, number, int(member in SGP22_DEFAULT), int(member in PSMO_DEFAULT)) for (klass, number), member in zip(members_22, members)])

    # ---- OperatorId, as a profile keeps it ----
    v.add("V_OWNER_FULL", "OperatorId", OWNER, ALL)
    v.add("V_OWNER_MCC_MNC", "OperatorId", {"mccMnc": MCC_MNC}, ALL)
    v.add("V_OWNER_GID2", "OperatorId", {"mccMnc": MCC_MNC, "gid2": b""}, ALL)

    # ---- StoreMetadataRequest ----
    minimal = {"iccid": ICCID, "serviceProviderName": "Provider", "profileName": "Profile one"}
    v.add("V_STORE_MIN", "StoreMetadataRequest", minimal, EVERY)
    everything = dict(minimal, iconType=0, icon=ICON, profileClass=0, notificationConfigurationInfo=NOTIFICATIONS, profileOwner=OWNER,
                      profilePolicyRules=bits(1, 2), serviceSpecificDataStoredInEuicc=VENDOR, serviceSpecificDataNotStoredInEuicc=VENDOR_NOT_STORED,
                      ecallIndication=False, fallbackAllowed=True, iotSpecificMetadata={})
    v.add("V_STORE_FULL", "StoreMetadataRequest", everything, NEW)
    optional = [("iconType", {"iconType": 1}), ("icon", {"iconType": 0, "icon": b""}), ("profileClass", {"profileClass": 1}),
                ("notificationConfigurationInfo", {"notificationConfigurationInfo": []}), ("profileOwner", {"profileOwner": {"mccMnc": MCC_MNC}}),
                ("profilePolicyRules", {"profileOwner": OWNER, "profilePolicyRules": bits(0)}),
                ("serviceSpecificDataStoredInEuicc", {"serviceSpecificDataStoredInEuicc": []}),
                ("serviceSpecificDataNotStoredInEuicc", {"serviceSpecificDataNotStoredInEuicc": VENDOR}), ("ecallIndication", {"ecallIndication": True}),
                ("fallbackAllowed", {"fallbackAllowed": False}), ("iotSpecificMetadata", {"iotSpecificMetadata": {}})]
    rows = []
    for index, (member, extra) in enumerate(optional):
        vector = "V_STORE_WITH_%d" % index
        v.add(vector, "StoreMetadataRequest", dict(minimal, **extra), NEW)
        rows.append((index, 0, 0, vector))
    v.table("V_STORE_WITH",
            "StoreMetadataRequest: the three mandatory members and one optional member, for each optional member in the order of the type", rows)
    # A profileClass equal to its DEFAULT, written all the same: not DER (asn1tools writes it when it is given).
    v.add("V_STORE_CLASS_WRITTEN_DEFAULT", "StoreMetadataRequest", dict(minimal, profileClass=2), NEW)
    # The rules of SGP.22 v2.7 clause 5.5.3 and SGP.32 v1.3 clause 5.5 that the request alone decides.
    v.add("V_STORE_CLASS_3", "StoreMetadataRequest", dict(minimal, profileClass=3), NEW)
    v.add("V_STORE_PPR_NO_OWNER", "StoreMetadataRequest", dict(minimal, profilePolicyRules=bits(1)), NEW)
    v.add("V_STORE_PPR_UNNAMED", "StoreMetadataRequest", dict(minimal, profileOwner=OWNER, profilePolicyRules=bits(1, 3)), NEW)
    v.add("V_STORE_ICON_NO_TYPE", "StoreMetadataRequest", dict(minimal, icon=b"\x01\x02"), NEW)
    v.add("V_STORE_ICON_TYPE_2", "StoreMetadataRequest", dict(minimal, iconType=2), NEW)
    v.add("V_STORE_ECALL_FALLBACK", "StoreMetadataRequest", dict(minimal, ecallIndication=True, fallbackAllowed=True), NEW)
    v.add("V_STORE_ECALL_NO_FALLBACK", "StoreMetadataRequest", dict(minimal, ecallIndication=True, fallbackAllowed=False), NEW)
    # The bounds of the strings and of the icon: the largest values, and one past each (asn1tools does not hold an encoder to a SIZE).
    v.add("V_STORE_LARGEST", "StoreMetadataRequest",
          dict(minimal, serviceProviderName="\U0001F600" * 32, profileName="\U0001F600" * 64, iconType=1, icon=bytes(1024)), NEW)
    v.add("V_STORE_PROVIDER_33", "StoreMetadataRequest", dict(minimal, serviceProviderName="p" * 33), NEW)
    v.add("V_STORE_NAME_65", "StoreMetadataRequest", dict(minimal, profileName="n" * 65), NEW)
    v.add("V_STORE_ICON_1025", "StoreMetadataRequest", dict(minimal, iconType=1, icon=bytes(1025)), NEW)
    # The StoreMetadataRequest of the Local SM-DP+ shell's download in the trace: the content of
    # its '88' segment without the MAC. Its profileClass is written although it is the DEFAULT.
    test_profile = "GSMA Generic eUICC Test Profile"
    v.add("V_TRACE_STORE", "StoreMetadataRequest",
          {"iccid": traced, "serviceProviderName": test_profile, "profileName": test_profile, "profileClass": 2,
           "notificationConfigurationInfo": [{"profileManagementOperation": bits(event), "notificationAddress": "rsp.example.com"} for event in (1, 2, 3)]},
          NEW,
          "BF2581985A0A98001032547698103214911F47534D412047656E6572696320655549434320546573742050726F66696C65"
          "921F47534D412047656E6572696320655549434320546573742050726F66696C65950102B645"
          "301580020640810F7273702E6578616D706C652E636F6D301580020520810F7273702E6578616D706C652E636F6D"
          "301580020410810F7273702E6578616D706C652E636F6D")
    # What pySim's module on this machine has beyond v2.7 behind the last member: a member the card does not name.
    v.add("V_STORE_LATER_MEMBER", "StoreMetadataRequest", dict(minimal, estimatedProfileSize=70000), ["pysim"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=os.path.join(HERE, "..", "..", "tests", "vectors", "es10_profile.inc"))
    parser.add_argument("--report", default=None)
    parser.add_argument("--check-module", default=None, help="hold this copy of the v2.7 module to Annex H and do nothing else")
    arguments = parser.parse_args()
    if arguments.check_module:
        check_module_against_pages(arguments.check_module)
        sys.stdout.write("\n".join(NOTES) + "\n")
        return

    module_types = check_module_against_pages()
    vectors = Vectors(compile_modules())
    build(vectors, module_types)
    vectors.write(arguments.out)
    count = len(vectors.single)
    note("%d vectors, %d tables of vectors, %d tables of numbers written to %s" %
         (count, len(vectors.tables), len(vectors.data), os.path.relpath(arguments.out, os.path.join(HERE, "..", ".."))))
    text = "\n".join(NOTES) + "\n"
    sys.stdout.write(text)
    if arguments.report:
        open(arguments.report, "w", encoding="utf-8").write(text)


if __name__ == "__main__":
    main()
