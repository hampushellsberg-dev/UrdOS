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

"""UrdOS: the service tables of the USIM and the ISIM, and the bits the card clears in them.

The profile package format has the eUICC change EF.UST at installation: "The content of
UST file shall be modified by the eUICC during profile installation according to the
functionality supported by the eUICC platform i.e. in the case where a service is not
supported (and not indicated as required) the related bit(s) will be set to zero" (the
ASN.1 module of TCA eUICC Profile Package v3.4.1 at ef-ust of PE-USIM, the same words
at ef-ist of PE-ISIM, and in v2.3.1). "Indicated as required" is "mandatory" in the
header's eUICC-Mandatory-services (clause 8.3.5, at createFCP): the card refuses a
header that names a service it lacks, so a profile it installs needs only the clearing.

The lists are read from the library: TS 31.102 v19.5 §4.2.8 (EF.UST) and TS 31.103 v19 §4.2.7 (EF.IST),
and the USIM's ProSe service tables, TS 31.102 v19.5 §4.4.8.11 (EF PST) and §4.4.13.2 (EF 5G_PROSE_ST),
whose usage information reporting the card settles as it settles EF UST. Every service has one verdict:
  code      the card has the code the service needs; the bit stays
  function  the service needs the card function named beside it: the bit is cleared while that
            function's switch (URDOS_HAS_* in core/include/urdos/features.h) is 0
  storage   files and data the terminal uses; the card needs nothing beyond its file system

Usage:
  uicc_services.py write <TS 31.102 v19.5 pages> <TS 31.103 v19 pages>
  uicc_services.py check <TS 31.102 v19.5 pages> <TS 31.103 v19 pages>
  uicc_services.py check-generated
write makes tools/data/uicc_services.tsv and core/src/uicc_services.inc from the pages; check
says whether both are what the pages give; check-generated holds the C and the switches of
features.h to the table, without the library.
"""
from __future__ import annotations

import pathlib
import re
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[0]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

ROOT = pathlib.Path(__file__).resolve().parent.parent
TABLE = ROOT / "tools" / "data" / "uicc_services.tsv"
GENERATED = ROOT / "core" / "src" / "uicc_services.inc"
FEATURES_H = ROOT / "core" / "include" / "urdos" / "features.h"
SOURCES = {"UST": "TS 31.102 v19.5 §4.2.8", "IST": "TS 31.103 v19 §4.2.7", "PST": "TS 31.102 v19.5 §4.4.8.11",
           "5GPST": "TS 31.102 v19.5 §4.4.13.2"}
# The pages each list is on, in the library's numbering of the two documents (PST and 5GPST are TS 31.102's).
PAGES = {"UST": (34, 36), "IST": (17, 19), "PST": (194, 194), "5GPST": (231, 231)}
TABLES = ("UST", "IST", "PST", "5GPST")
# The tables' names in C, and where each is: the ADF's own EF, or an EF of a DF of the USIM (EF PST '4F10' of DF
# ProSe '5F90', EF 5G_PROSE_ST '4F01' of DF 5G_ProSe '5FF0'; TS 31.102 v19.5 clauses 4.4.8.11, 4.4.13.2, Annex G).
C_NAMES = {"UST": "ust", "IST": "ist", "PST": "pst", "5GPST": "prose5g_st"}
# The functions a cleared bit waits for; each is a switch URDOS_HAS_<NAME> of features.h.
FUNCTIONS = ("toolkit", "usat-pairing", "ber-tlv", "aka-gba", "aka-lke", "aka-mbms", "aka-vgcs", "aka-http", "bcast",
             "nai", "suci-nswo", "network-id", "sms-pp-download", "prose-uir", "sms-cb-download", "ncp-ip")

# The USIM's services that need code the card has.
USIM_CODE = {
    27: "GSM Access: AUTHENTICATE gives Kc in the 3G security context when the service is available (TS 31.102 v19.5 §7.1.2.1)",
    38: "GSM security context: the GSM context of AUTHENTICATE (TS 31.102 v19.5 §7.1.1.2)",
    124: "Subscription identifier privacy support: EF SUCI_Calc_Info and the concealed identity (TS 31.102 v19.5 §7.5)",
    125: "SUCI calculation by the USIM: GET IDENTITY (TS 31.102 v19.5 §7.5)",
}
# The USIM's services that need a card function: the function, and why.
USIM_FUNCTION = {
    28: ("sms-pp-download", "Data download via SMS-PP: an ENVELOPE of TS 31.111 v19.4 with the secured packet of TS 31.115 v19"),
    29: ("sms-cb-download", "Data download via SMS-CB: ENVELOPE (CELL BROADCAST DOWNLOAD) of TS 31.111 v19.4 §7.1.2.2 with the "
                            "Command Packet of TS 31.115 v19 §5"),
    30: ("toolkit", "Call Control by USIM: an ENVELOPE of TS 31.111 v19.4"),
    31: ("toolkit", "MO-SMS Control by USIM: an ENVELOPE of TS 31.111 v19.4"),
    32: ("toolkit", "RUN AT COMMAND: a proactive command of TS 31.111 v19.4"),
    54: ("toolkit", "Call control on GPRS by USIM: TS 31.111 v19.4"),
    64: ("aka-vgcs", "VGCS security: the VGCS/VBS context of AUTHENTICATE (TS 31.102 v19.5 §7.1.1.3)"),
    65: ("aka-vgcs", "VBS security: the VGCS/VBS context of AUTHENTICATE (TS 31.102 v19.5 §7.1.1.3)"),
    67: ("ber-tlv", "Multimedia Messages Storage: EF MML and EF MMDF are BER-TLV files (TS 31.102 v19.5 §4.6.3)"),
    68: ("aka-gba", "GBA: the GBA contexts of AUTHENTICATE (TS 31.102 v19.5 §7.1.1.4, §7.1.1.5)"),
    69: ("aka-mbms", "MBMS security: the MBMS contexts of AUTHENTICATE (TS 31.102 v19.5 §7.1.1.6 to §7.1.1.10)"),
    70: ("toolkit", "Data download via USSD and USSD application mode (TS 31.102 v19.5 §5.4.6)"),
    72: ("toolkit", "Additional TERMINAL PROFILE after UICC activation (TS 31.102 v19.5 §5.4.7): a profile is taken at any time "
                    "and begins a new CAT session, not the procedure of TS 102 223 v18.3 §5.1"),
    75: ("bcast", "OMA BCAST Smart Card Profile: a command of its own, INS '1B' (TS 31.102 v19.5)"),
    76: ("aka-lke", "GBA-based Local Key Establishment: the contexts of TS 31.102 v19.5 §7.1.1.11 and §7.1.1.12, with the odd instruction"),
    77: ("toolkit", "Terminal Applications (TS 31.102 v19.5 §5.4.8)"),
    80: ("ncp-ip", "Connectivity Parameters for USIM IP connections: EF NCP-IP (TS 31.102 v19.5 §4.2.90), read by the BIP agent for "
                   "a PUSH's TCP connection (TS 31.116 v19 §7.2)"),
    87: ("toolkit", "Call control on EPS PDN connection by USIM (TS 31.102 v19.5 §5.4.9)"),
    93: ("toolkit", "Communication Control for IMS by USIM (TS 31.102 v19.5 §5.4.10)"),
    94: ("toolkit", "Extended Terminal Applications (TS 31.102 v19.5 §5.4.12)"),
    95: ("toolkit", "Support of UICC access to IMS: the procedures and command of TS 31.111 (TS 31.102 v19.5 §5.3.42)"),
    99: ("toolkit", "URI support by UICC: the IMS URI data objects of the toolkit envelopes (TS 31.111 v19.4 §7.5.1A.2)"),
    102: ("usat-pairing", "USAT Application Pairing (TS 31.102 v19.5 §5.4.13): PROVIDE LOCAL INFORMATION and TS 33.187"),
    103: ("toolkit", "Media Type support: a data object of call control (TS 31.111 v19.4)"),
    104: ("toolkit", "IMS call disconnection cause: a data object of event download (TS 31.111 v19.4 §8.133)"),
    105: ("toolkit", "URI support for MO SHORT MESSAGE CONTROL (TS 31.111 v19.4)"),
    109: ("ber-tlv", "Mission Critical Services: EF MCS_CONFIG is a BER-TLV file (TS 31.102 v19.5 §4.6.4.2)"),
    113: ("toolkit", "URI support for SMS-PP DOWNLOAD (TS 31.111 v19.4)"),
    115: ("ber-tlv", "IMS configuration data: EF IMSConfigData (TS 31.102 v19.5 §4.2.107) is a BER-TLV file (TS 31.103 v19 §4.2.18)"),
    119: ("ber-tlv", "V2X: EF V2X_CONFIG is a BER-TLV file (TS 31.102 v19.5 §4.6.5.3)"),
    120: ("ber-tlv", "XCAP Configuration Data: EF XCAPConfigData (TS 31.102 v19.5 §4.2.111) is a BER-TLV file (TS 31.103 v19 §4.2.19)"),
    128: ("toolkit", "Call control on PDU Session by USIM (TS 31.102 v19.5 §5.4.14)"),
    130: ("nai", "SUPI of type NSI, GLI or GCI: GET IDENTITY for a SUPI in the form of a NAI (TS 31.102 v19.5 §7.5.2.1, TS 23.003 v19.7 §28.7.3)"),
    132: ("ber-tlv", "URSP: EF URSP is a BER-TLV file (TS 31.102 v19.5 §4.4.11.12)"),
    134: ("ber-tlv", "MuD and MiD configuration data: EF MuDMiDConfigData (TS 31.102 v19.5 §4.2.113) is a BER-TLV file (TS 31.103 v19 §4.2.21)"),
    142: ("suci-nswo", "5G NSWO support: the terminal then asks GET IDENTITY for the SUCI 5G NSWO context (TS 31.102 v19.5 §7.5.2.2)"),
    146: ("network-id", "Network Identifier for SNPN: the NID is then part of a SUCI NAI (TS 31.102 v19.5 §7.5.2.1); in an NSI's realm "
                        "it stays as the profile wrote it"),
}
# The ISIM's services that need a card function.
ISIM_FUNCTION = {
    2: ("aka-gba", "GBA: the GBA contexts of the ISIM's AUTHENTICATE"),
    3: ("aka-http", "HTTP Digest: the HTTP Digest context of the ISIM's AUTHENTICATE"),
    4: ("aka-lke", "GBA-based Local Key Establishment: the contexts with the odd instruction"),
    8: ("sms-pp-download", "Support for SM-over-IP including data download via SMS-PP: the ENVELOPE (SMS-PP DOWNLOAD) of TS 31.111 "
                           "v19.4 §7.1.1.2 with the secured packet of TS 31.115 v19, as UST 28"),
    9: ("toolkit", "Communication Control for IMS by ISIM (TS 31.111 v19.4)"),
    10: ("toolkit", "Support of UICC access to IMS: the procedures and command of TS 31.111 (TS 31.103 v19 §5.3.3)"),
    11: ("toolkit", "URI support by UICC: the IMS URI data objects of the toolkit envelopes (TS 31.111 v19.4 §7.5.1A.2)"),
    12: ("toolkit", "Media Type support: a data object of call control (TS 31.111 v19.4)"),
    13: ("toolkit", "IMS call disconnection cause: a data object of event download (TS 31.111 v19.4 §8.133)"),
    14: ("toolkit", "URI support for MO SHORT MESSAGE CONTROL (TS 31.111 v19.4)"),
    15: ("ber-tlv", "Mission Critical Services: EF MCS_CONFIG is a BER-TLV file (TS 31.102 v19.5 §4.6.4.2)"),
    16: ("toolkit", "URI support for SMS-PP DOWNLOAD (TS 31.111 v19.4)"),
    18: ("ber-tlv", "IMS configuration data: EF IMSConfigData is a BER-TLV file (TS 31.103 v19 §4.2.18)"),
    19: ("ber-tlv", "XCAP Configuration Data: EF XCAPConfigData is a BER-TLV file (TS 31.103 v19 §4.2.19)"),
    21: ("ber-tlv", "MuD and MiD configuration data: EF MuDMiDConfigData is a BER-TLV file (TS 31.103 v19 §4.2.21)"),
}
# The ProSe service tables' services that need a card function (TS 31.102 v19.5).
PST_FUNCTION = {
    9: ("prose-uir", "UICC ProSe Direct Communication usage information reporting: ENVELOPE (ProSe Report) and the BIP upload "
                     "(TS 31.111 v19.4 §7.12)"),
}
PROSE5G_FUNCTION = {
    8: ("prose-uir", "UICC 5G ProSe direct communication usage information reporting: ENVELOPE (5G ProSe Report) and the BIP "
                     "upload (TS 31.111 v19.4 §7.13)"),
}
# Storage services whose reason is more than "files and data the terminal uses".
STORAGE_NOTES = {
    6: "Barred Dialling Numbers: files the terminal uses; cleared with service 30, Call Control by USIM, on which it "
       "relies (TS 31.102 v19.5 §4.2.44, page 64)",
    26: "RFU",
    33: "shall be set to '1' (TS 31.102 v19.5 §4.2.8): left as the profile has it",
    50: "Reserved and shall be ignored",
    98: "RFU",
    101: "ProSe: the files of DF ProSe; usage information reporting is service 9 of its EF PST, the rows PST below",
    117: "3GPP PS Data Off: EF 3GPPPSDATAOFF, read by the terminal (TS 31.111 v19.4 Annex S)",
    139: "5G ProSe: the files of DF 5G ProSe; usage information reporting is service 8 of its EF 5G_PROSE_ST, the rows 5GPST below",
}
# "Service n°46 and Service n°129 can only be declared available if service n°45 is declared
# available"; "Service n°125 shall only be taken into account if Service n°124 is declared
# available"; "When Service n°123 is declared available then Service n°133 shall also be declared
# available" (TS 31.102 v19.5 §4.2.8); "As the BDN service relies on the Call Control feature, BDN shall only be
# available if Call Control is available" (§4.2.44, page 64: service 6 on service 30). A service cleared takes with it
# every service that needs it: where the service needed waits for a function, the one that needs it gets a rule of the
# same function in the generated list.
REQUIRES = {"UST": {6: 30, 46: 45, 129: 45, 125: 124, 123: 133},
            # "If service n°9 is 'available', then service n°8 shall also be 'available'. If service n°10 is 'available', then
            # service n°1 shall also be 'available'" (§4.4.8.11, page 194); "If service n°8 is 'available', then service n°5
            # shall also be 'available'" (§4.4.13.2, page 231).
            "PST": {9: 8, 10: 1}, "5GPST": {8: 5}}
STORAGE = "files and data the terminal uses"
HEADER = "\t".join(("# table", "service", "name", "verdict", "function", "reason", "source"))


def services(pages: pathlib.Path, first: int, last: int) -> list[tuple[int, str, int]]:
    """Every "Service n°N name" of the list on the pages, a name that wraps joined with its lines."""
    service = re.compile(r"^\s*(?:Contents:\s*)?Service n[°º]\s*(\d+)\s*:?\s*(.*)$")
    stop = re.compile(r"^\s*(Coding|Note|NOTE|The EF shall contain|Byte|b8|\d+(\.\d+)+\s+[A-Z]|- |Access Conditions|Identifier:)")
    found: list[list] = []
    open_row: list | None = None
    for number in range(first, last + 1):
        for raw in (pages / f"page-{number:03d}.md").read_text(encoding="utf-8").splitlines():
            line = re.sub(r"\s+", " ", raw).strip()
            match = service.match(line)
            if match:
                open_row = [int(match.group(1)), match.group(2).strip(), number]
                found.append(open_row)
                continue
            if open_row is None or not line or line.startswith(("#", "```", "Release ", "ETSI")) or re.match(r"3GPP TS \S+ version", line):
                continue
            if stop.match(line):
                # The list ends where the clause goes on with its other parts.
                return [(row[0], row[1], row[2]) for row in found]
            if len(line) < 80:
                open_row[1] = (open_row[1] + " " + line).strip()
    return [(row[0], row[1], row[2]) for row in found]


def verdict_of(table: str, number: int) -> tuple[str, str, str]:
    """The verdict, function and reason of one service."""
    if table == "UST" and number in USIM_CODE:
        return "code", "-", USIM_CODE[number]
    functions = {"UST": USIM_FUNCTION, "IST": ISIM_FUNCTION, "PST": PST_FUNCTION, "5GPST": PROSE5G_FUNCTION}[table]
    if number in functions:
        function, reason = functions[number]
        return "function", function, reason
    if table == "UST" and number in STORAGE_NOTES:
        return "storage", "-", STORAGE_NOTES[number]
    return "storage", "-", STORAGE


def table_lines(ust_pages: pathlib.Path, ist_pages: pathlib.Path) -> list[str]:
    lines = []
    for table, pages in (("UST", ust_pages), ("IST", ist_pages), ("PST", ust_pages), ("5GPST", ust_pages)):
        found = services(pages, *PAGES[table])
        numbers = [row[0] for row in found]
        if numbers != list(range(1, len(found) + 1)):
            raise SystemExit(f"{table}: the services on the pages are not 1 to {len(found)} without a gap")
        known = set(numbers)
        given = {"UST": set(USIM_CODE) | set(USIM_FUNCTION) | set(STORAGE_NOTES), "IST": set(ISIM_FUNCTION), "PST": set(PST_FUNCTION),
                 "5GPST": set(PROSE5G_FUNCTION)}[table]
        if given - known:
            raise SystemExit(f"{table}: verdicts for services the pages do not have: {sorted(given - known)}")
        for number, name, page in found:
            verdict, function, reason = verdict_of(table, number)
            lines.append("\t".join((table, str(number), name, verdict, function, reason, f"{SOURCES[table]}, page {page}")))
    return lines


def read_table() -> list[list[str]]:
    return [line.split("\t") for line in TABLE.read_text(encoding="utf-8").splitlines()[1:]]


def switches() -> dict[str, bool]:
    """The switches of features.h by function name: whether this build has the function."""
    found = {}
    for line in FEATURES_H.read_text(encoding="utf-8").splitlines():
        words = line.split()
        if len(words) >= 3 and words[0] == "#define" and words[1].startswith("URDOS_HAS_"):
            found[words[1][len("URDOS_HAS_"):].lower().replace("_", "-")] = words[2] != "0"
    return found


def problems(rows: list[list[str]]) -> list[str]:
    """What the table breaks: an unknown function, a broken dependency, a verdict not in this file."""
    out = []
    have = switches()
    cleared = {(table, service) for table in TABLES for service, function, _ in rules(rows, table)
               if not have.get(function, False)}
    for row in rows:
        if row[3] not in ("code", "function", "storage"):
            out.append(f"{row[0]} {row[1]}: verdict {row[3]}")
        if row[3] == "function" and row[4] not in FUNCTIONS:
            out.append(f"{row[0]} {row[1]}: function {row[4]} is not one of {FUNCTIONS}")
        if verdict_of(row[0], int(row[1]))[:2] != (row[3], row[4]):
            out.append(f"{row[0]} {row[1]}: the table says {row[3]} {row[4]}, this file {verdict_of(row[0], int(row[1]))[:2]}")
    # A service cleared in this build takes with it every service that needs it.
    for table, pairs in REQUIRES.items():
        for service, needed in pairs.items():
            if (table, needed) in cleared and (table, service) not in cleared:
                out.append(f"{table} {service} needs {needed}, which this build clears, and is not cleared with it")
    return out


def ascii_comment(text: str) -> str:
    text = text.replace("\u00a7", "clause ").replace("–", "-").replace("—", "-").replace("’", "'").replace("“", '"').replace("”", '"')
    text = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in text)
    return text.replace("*/", "* /")[:72]


def rules(rows: list[list[str]], table: str) -> list[tuple[int, str, str]]:
    """(service, function, comment) of every rule of a table, in the order of the services: a service that waits for a
    function, and a service that needs one that does (REQUIRES), under the function of the one it needs."""
    function_of = {int(row[1]): row[4] for row in rows if row[0] == table and row[3] == "function"}
    out = []
    for row in rows:
        if row[0] != table:
            continue
        number = int(row[1])
        if row[3] == "function":
            out.append((number, row[4], row[2]))
        needed = REQUIRES.get(table, {}).get(number)
        if needed in function_of and function_of[needed] != function_of.get(number):
            out.append((number, function_of[needed], f"{row[2]}: needs service {needed}"))
    return out


def generated(rows: list[list[str]]) -> str:
    out = [C_HEADER + "/* Generated by tools/uicc_services.py from tools/data/uicc_services.tsv: do not edit. */",
           "/* The services of EF.UST and EF.IST that wait for a card function. */"]
    for table in TABLES:
        mine = [row for row in rows if row[0] == table]
        out.append(f"#define URDOS_{C_NAMES[table].upper()}_SERVICES {len(mine)}u /* {ascii_comment(SOURCES[table])} */")
        out.append(f"static const urdos_service_rule {C_NAMES[table]}_rules[] = {{")
        for number, function, comment in rules(rows, table):
            flag = "URDOS_FUNCTION_" + function.upper().replace("-", "_")
            out.append(f"    {{ {number}u, {flag} }}, /* {ascii_comment(comment)} */")
        out.append("};")
    return "\n".join(out) + "\n"


def switch_problems(rows: list[list[str]]) -> list[str]:
    """Each function the table names has its switch and its bit in features.h."""
    text = FEATURES_H.read_text(encoding="utf-8")
    out = []
    for function in sorted({row[4] for row in rows if row[3] == "function"}):
        name = function.upper().replace("-", "_")
        for symbol in (f"URDOS_HAS_{name}", f"URDOS_FUNCTION_{name}"):
            if not re.search(rf"^#define {symbol}\b", text, re.M):
                out.append(f"{FEATURES_H.name} has no {symbol}")
    return out


def summary(rows: list[list[str]]) -> str:
    counts: dict[str, int] = {}
    for row in rows:
        counts[f"{row[0]} {row[3]}"] = counts.get(f"{row[0]} {row[3]}", 0) + 1
    return ", ".join(f"{key} {value}" for key, value in sorted(counts.items()))


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "check-generated":
        rows = read_table()
        found = problems(rows) + switch_problems(rows)
        if GENERATED.read_text(encoding="utf-8") != generated(rows):
            found.append(f"{GENERATED.name} is not what {TABLE.name} gives: run tools/uicc_services.py write")
        for line in found:
            print("uicc_services:", line)
        if not found:
            print(f"uicc_services: the C and the switches as the table gives them ({summary(rows)})")
        return 1 if found else 0
    if len(sys.argv) != 4 or sys.argv[1] not in ("write", "check"):
        print(__doc__)
        return 2
    lines = table_lines(pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))
    rows = [line.split("\t") for line in lines]
    found = problems(rows) + switch_problems(rows)
    if found:
        for line in found:
            print("uicc_services:", line)
        return 1
    text = HEADER + "\n" + "\n".join(lines) + "\n"
    code = generated(rows)
    if sys.argv[1] == "write":
        TABLE.write_text(text, encoding="utf-8")
        GENERATED.write_text(code, encoding="utf-8")
        print(f"uicc_services: written, {summary(rows)}")
        return 0
    stale = [path.name for path, want in ((TABLE, text), (GENERATED, code)) if not path.is_file() or path.read_text(encoding="utf-8") != want]
    if stale:
        print(f"uicc_services: not what the pages give: {', '.join(stale)}; run tools/uicc_services.py write")
        return 1
    print(f"uicc_services: as the pages give them, {summary(rows)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
