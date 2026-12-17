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

"""UrdOS tests: urdos-build (tools/urdos_build.py, tools/urdos_build/).

Usage: test_urdos_build.py <urdos-mkimage> <urdos-host> <scratch folder>   (exit 77 without the SGP.26 test certificates)

The tool carries no EUM, CI or OS key: the tests point it at the SGP.26 test files where they lie
($URDOS_SGP26_CERTS or YggdraSIM's Workspace) and make the OS keys in the scratch folder. Every refusal
of a bad value is held to the place it names and its clause; a whole build of docs/urdos-build.example.toml
is held octet for octet to what the card's own tool lists of the store (urdos-mkimage --platform) and to
os_image.py's check; the board file is made and read back IN MEMORY only: no .uf2, .bin or .hex file is
written anywhere by this test, which the test itself holds at its end by walking the scratch folder.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
TREE = HERE.parent
sys.path.insert(0, str(TREE / "tools"))

from urdos_build import board, build as buildmod, keys as keymod, orders, plan as planmod  # noqa: E402
from urdos_build.config import Checker, Refused  # noqa: E402
import os_image  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
import uf2  # noqa: E402

SGP26 = pathlib.Path(os.environ.get("URDOS_SGP26_CERTS") or "/nonexistent/URDOS_SGP26_CERTS") / "Valid Test Cases" / "Variant O"
failures = 0
checks = 0


def check(cond: bool, what: str, detail: str = "") -> None:
    global failures, checks
    checks += 1
    if not cond:
        failures += 1
        if failures <= 200:
            print(f"FAILED {what}" + (f": {detail[:400]}" if detail else ""))


def elf(segments: list[tuple[int, bytes]]) -> bytes:
    """A 32-bit little-endian ELF with a PT_LOAD for each (load address, octets), as tests/test_uf2.py makes them."""
    n = len(segments)
    head = bytearray(52)
    head[:6] = b"\x7fELF\x01\x01"
    struct.pack_into("<I", head, 28, 52)
    struct.pack_into("<HH", head, 42, 32, n)
    body, table, at = b"", b"", 52 + 32 * n
    for address, data in segments:
        table += struct.pack("<IIIIIIII", 1, at + len(body), address, address, len(data), len(data), 5, 4)
        body += data
    return bytes(head) + table + body


class Fixture:
    def __init__(self, scratch: pathlib.Path, mkimage: pathlib.Path):
        self.dir = scratch
        self.mkimage = mkimage
        self.operational = keymod.make(scratch / "os-operational.pem")
        self.root = keymod.make(scratch / "os-root.pem")
        # A boot code whose read-only data holds the operational key's point, as ports/pico2/osboot_keys.h lays it out.
        (scratch / "osboot.elf").write_bytes(elf([(0x10000000, b"\xB0" * 0x100 + b"\x01\x00\x00\x00" + keymod.point(self.operational) + bytes(3))]))
        (scratch / "firmware.payload").write_bytes(bytes((i * 7 + 1) & 0xFF for i in range(5000)))
        (scratch / "seed.raw").write_bytes(bytes(range(1, 33)))
        text = (TREE / "docs/urdos-build.example.toml").read_text()
        for a, b in {"PLACEHOLDER/CERT_EUM_SIG_NIST.der": SGP26 / "EUM/CERT_EUM_SIG_NIST.der",
                     "PLACEHOLDER/SK_EUM_SIG_NIST.pem": SGP26 / "EUM/SK_EUM_SIG_NIST.pem",
                     "PLACEHOLDER/CERT_CI_SIG_NIST.der": SGP26 / "CI/CERT_CI_SIG_NIST.der",
                     "PLACEHOLDER/profile.prov": TREE / "tests/data/reference.prov"}.items():
            text = text.replace(a, str(b))
        self.text = text.replace("PLACEHOLDER/", f"{scratch}/")
        self.config = tomllib.loads(self.text)
        # The example leaves [hpsim] out (the default, one registration and no repeat);
        # the fixture sets it, so that the whole build carries platform item '706C'.
        self.config["hpsim"] = {"poll_interval": 86400}

    def write(self, name: str, config: dict) -> pathlib.Path:
        path = self.dir / name
        path.write_text(to_toml(config))
        return path


def to_toml(value: dict, prefix: str = "") -> str:
    """Enough of TOML to write the configurations back (tables, arrays of tables, inline values)."""
    def inline(v):
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return str(v)
        if isinstance(v, str):
            return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
        if isinstance(v, list):
            return "[" + ", ".join(inline(x) for x in v) + "]"
        if isinstance(v, dict):
            return "{ " + ", ".join(f"{k} = {inline(x)}" for k, x in v.items()) + " }"
        raise TypeError(v)
    lines, subs = [], []
    for k, v in value.items():
        if isinstance(v, dict):
            subs.append(f"\n[{prefix}{k}]\n" + to_toml(v, f"{prefix}{k}."))
        elif isinstance(v, list) and v and all(isinstance(x, dict) for x in v) and k in ("rat", "keys"):
            for x in v:
                subs.append(f"\n[[{prefix}{k}]]\n" + to_toml(x, f"{prefix}{k}."))
        else:
            lines.append(f"{k} = {inline(v)}")
    return "\n".join(lines) + "\n" + "".join(subs)


def plan_of(fx: Fixture, config: dict) -> tuple[planmod.Plan, Checker]:
    c = Checker(base=fx.dir)
    return planmod.read(config, c), c


# ---- every refusal, with the place it names and its clause ----

def set_at(config: dict, path: str, value) -> dict:
    out = copy.deepcopy(config)
    node = out
    parts = path.split(".")
    for part in parts[:-1]:
        node = node[int(part)] if part.isdigit() else node.setdefault(part, {})
    last = parts[-1]
    if value is DELETE:
        del node[int(last) if last.isdigit() else last]
    elif last.isdigit():
        node[int(last)] = value
    else:
        node[last] = value
    return out


DELETE = object()
AES = "000102030405060708090A0B0C0D0E0F"
# (what, path, value, where the refusal names, a piece of its clause, kind)
REFUSALS = [
    ("an unknown top-level key", "colour", "blue", "colour", "configuration format", "refused"),
    ("format 2", "format", 2, "format", "urdos-build.md", "refused"),
    ("a target that is no board", "board.target", "pico1", "board.target", "TARGETS", "refused"),
    ("a version of four numbers", "os.version", "1.0.0.0", "os.version", "osupdate.h", "refused"),
    ("a version past 255", "os.version", "1.256.0", "os.version", "osupdate.h", "refused"),
    ("a rollback below 0", "os.rollback", -1, "os.rollback", "octets 24 to 27", "refused"),
    ("an impact SGP.21 lacks", "os.impact", "total", "os.impact", "Table 40, INFOOS4", "refused"),
    ("256 reboots", "os.reboots", 256, "os.reboots", "INFOOS5", "refused"),
    ("a payload that is not there", "os.payload", "nothing.payload", "os.payload", "the user's build", "refused"),
    ("no boot code for the board", "os.boot_elf", DELETE, "os.boot_elf", "uf2.py", "refused"),
    ("no operational key", "os.keys.operational", DELETE, "os.keys.operational", "UX-06 and UX-11", "refused"),
    ("a key index of 4", "os.keys.operational_index", 4, "os.keys.operational_index", "URDOS_OSU_KEYS_MAX", "refused"),
    ("the root at the operational key's index", "os.keys.root_index", 0, "os.keys.root_index", "UX-11", "refused"),
    ("a boot key of 64 octets", "os.keys.boot_keys", ["04" + "00" * 63], "os.keys.boot_keys[0]", "SEC 1", "refused"),
    ("five boot keys", "os.keys.boot_keys", ["04" + "00" * 64] * 5, "os.keys.boot_keys", "URDOS_OSU_KEYS_MAX", "refused"),
    ("an identity form of neither", "identity.form", "borrow", "identity.form", "UX-10", "refused"),
    ("an individual number of 13 digits", "identity.number", 10**12, "identity.number", "SGP.02 v4.2 clause 2.2.2", "refused"),
    ("an EID given to a made identity", "identity.eid", "89049032858200000100000000000147", "identity.eid", "clause 4.5.2.1.0.3", "refused"),
    ("an IIN of 7 digits", "identity.iin", "8904903", "identity.iin", "clause 4.5.2.1.0.3", "refused"),
    ("no curve", "identity.nist", DELETE, "identity", "UX-10: the EUM certificate and key", "refused"),
    ("no EUM certificate (it is given per image)", "identity.nist.eum_cert", DELETE, "identity.nist.eum_cert", "UX-10: the EUM certificate and key", "refused"),
    ("no EUM key", "identity.nist.eum_key", DELETE, "identity.nist.eum_key", "UX-10: the EUM certificate and key", "refused"),
    ("no CI", "identity.ci", [], "identity.ci", "clause 2.4.2", "refused"),
    ("five CIs", "identity.ci", ["x"] * 5, "identity.ci", "four at most", "refused"),
    ("the ISD-R's AID", "isd_r.aid", "A0000005591010FFFFFFFF8900000100", "isd_r.aid", "clause 2.4.3", "refused"),
    ("the ISD-R's privileges", "isd_r.privileges", "82DC00", "isd_r.privileges", "clause 2.4.3", "refused"),
    ("the ISD-R's life cycle", "isd_r.life_cycle", "0F", "isd_r.life_cycle", "UX-10", "refused"),
    ("the ISD-R's install parameters", "isd_r.install_parameters", "C900", "isd_r.install_parameters", "clause 2.4.3", "refused"),
    ("a default SM-DP+ address of one label", "isd_r.default_smdp_address", "localhost", "isd_r.default_smdp_address", "clauses 5.7.3 and 5.7.4", "refused"),
    ("a default SM-DP+ address with a space", "isd_r.default_smdp_address", "smdp .example.test", "isd_r.default_smdp_address", "5.7.4", "refused"),
    ("a label of 64 octets", "isd_r.root_smds_address", "a" * 64 + ".example.test", "isd_r.root_smds_address", "not OPTIONAL", "refused"),
    ("no root SM-DS address", "isd_r.root_smds_address", DELETE, "isd_r.root_smds_address", "not OPTIONAL", "refused"),
    ("an SAS number of 65 characters", "isd_r.sas_accreditation_number", "S" * 65, "isd_r.sas_accreditation_number", "SIZE(0..64)", "refused"),
    ("an SAS number of 33 characters in 66 octets", "isd_r.sas_accreditation_number", "é" * 33, "isd_r.sas_accreditation_number", "SIZE(0..64)", "refused"),
    # Register page UD-34: one octet past the platform
    # item's 64, in 33 characters; a number that is no text.
    ("an SAS number of 33 characters in 65 octets", "isd_r.sas_accreditation_number", "é" * 32 + "S", "isd_r.sas_accreditation_number", "SIZE(0..64)", "refused"),
    ("an SAS number that is no text", "isd_r.sas_accreditation_number", 1234, "isd_r.sas_accreditation_number", "SIZE(0..64)", "refused"),
    ("a lower time reference with a month 13", "isd_r.lower_time_reference", "20261301000000", "isd_r.lower_time_reference", "clause 4.6.3.1", "refused"),
    ("a fault limit of 65536", "isd_r.fault_limit", 65536, "isd_r.fault_limit", "UX-05", "refused"),
    ("a port of 65536", "isd_r.eim_inject_port", 65536, "isd_r.eim_inject_port", "clause 3.1.1.2", "refused"),
    # The HPSIM's poll interval, four octets of seconds; a key the section has not.
    ("an HPSIM poll interval of 2**32 s", "hpsim.poll_interval", 2**32, "hpsim.poll_interval", "clause 8.5", "refused"),
    ("an HPSIM poll interval of -1 s", "hpsim.poll_interval", -1, "hpsim.poll_interval", "clause 8.5", "refused"),
    ("an HPSIM key the section has not", "hpsim.repeat", True, "hpsim.repeat", "urdos-build's configuration format", "refused"),
    ("a Key-DEK policy of maybe", "isd_r.key_dek_policy", "maybe", "isd_r.key_dek_policy", "Amendment D v1.1.2 clause 6.1", "refused"),
    ("a PPR the RAT has not", "isd_r.rat.0.pprs", ["ppr3"], "isd_r.rat[0].pprs", "clause 2.4a.1.1", "refused"),
    ("a PPR twice", "isd_r.rat.0.pprs", ["ppr1", "ppr1"], "isd_r.rat[0].pprs", "clause 2.4a.1.1", "refused"),
    ("a PPAR with no operator", "isd_r.rat.0.operators", [], "isd_r.rat[0].operators", "clause 2.9.2.1", "refused"),
    ("an mccMnc with a digit 'A'", "isd_r.rat.0.operators", [{"mcc_mnc": "A2F810"}], "isd_r.rat[0].operators[0].mcc_mnc", "clause 2.4a.1.2", "refused"),
    ("an mccMnc of 2 octets", "isd_r.rat.0.operators", [{"mcc_mnc": "2F81"}], "isd_r.rat[0].operators[0].mcc_mnc", "SIZE(3)", "refused"),
    ("a gid1 of odd digits", "isd_r.rat.0.operators", [{"mcc_mnc": "EEEEEE", "gid1": "ABC"}], "isd_r.rat[0].operators[0].gid1", "clause 2.4a.1.2", "refused"),
    ("consent not given", "isd_r.rat.0.consent_required", "yes", "isd_r.rat[0].consent_required", "Table 5", "refused"),
    # isd_r.eim built (tools/urdos_build/ipae.py); the IPAe's settings are the section [ipae].
    ("an eIM without its counter", "isd_r.eim", [{"eim_id": "eim.example.test"}], "isd_r.eim[0].counter_value", "clause 5.9.4", "refused"),
    ("an eIM id of 129 octets", "isd_r.eim", [{"eim_id": "e" * 129, "counter_value": 1}], "isd_r.eim[0].eim_id", "clause 4.3", "refused"),
    ("an eIM counter beyond the card's", "isd_r.eim", [{"eim_id": "eim.example.test", "counter_value": 8388608}],
     "isd_r.eim[0].counter_value", "clause 5.9.4", "refused"),
    ("no eIM in the list", "isd_r.eim", [], "isd_r.eim", "clause 5.9.4", "refused"),
    ("the IPAe's settings under isd_r", "isd_r.ipae", {"poll_seconds": 3600}, "isd_r.ipae", "[ipae]", "refused"),
    ("a poll of 0 seconds", "ipae.poll_seconds", 0, "ipae.poll_seconds", "clause 6.4.21", "refused"),
    ("a first attempt after 24 h and a second", "ipae.first_seconds", 86401, "ipae.first_seconds", "clause 6.4.21", "refused"),
    ("a retry above the poll interval", "ipae.retry_seconds", 7200, "ipae.retry_seconds", "never beyond the poll interval", "refused"),
    ("a lost poll above the poll interval", "ipae.lost_poll_seconds", 3601, "ipae.lost_poll_seconds", "UX-21: the poll while the network is lost", "refused"),
    ("256 attempts before the rollback", "ipae.loss_attempts", 256, "ipae.loss_attempts", "0 to 255", "refused"),
    ("a flag of yes", "ipae.mcc_poll", "yes", "ipae.mcc_poll", "UX-21 and UX-22", "refused"),
    ("a setting the card has not", "ipae.interval", 3600, "ipae.interval", "site-docs/configuration/urdos-build.md", "refused"),
    ("a MEP mode (not built)", "isd_r.mep_mode", "A1", "isd_r.mep_mode", "MEP mode", "not built"),
    ("notification handling (not built)", "isd_r.notifications", {"retain": True}, "isd_r.notifications", "clause 3.5", "not built"),
    ("an ISD-R key set (not built)", "isd_r.keys", [{"key_version": "30", "key_identifier": "01", "components": [{"type": "88", "data": AES}]}],
     "isd_r.keys", "UX-12", "not built"),
    ("an ISD-R key set of SCP11", "isd_r.keys", [{"key_version": "18", "key_identifier": "01", "components": [{"type": "88", "data": AES}]}],
     "isd_r.keys[0].key_version", "UX-12", "refused"),
    # A432: a fifth ISD-A key set, a third ISD-R key set.
    ("a fifth ISD-A key set", "isd_a.keys", [{"key_version": f"{0x30 + v:02X}", "key_identifier": "01", "components": [{"type": "88", "data": AES}]}
                                             for v in range(5)], "isd_a.keys", "URDOS_OSU_ISDA_SETS_MAX", "refused"),
    ("a third ISD-R key set", "isd_r.keys", [{"key_version": f"{0x30 + v:02X}", "key_identifier": "01", "components": [{"type": "88", "data": AES}]}
                                             for v in range(3)], "isd_r.keys", "URDOS_OSU_ISDR_SETS_MAX", "refused"),
    ("an ISD-A AID of 4 octets", "isd_a.aid", "F0557264", "isd_a.aid", "ISO/IEC 7816-5", "refused"),
    ("the ISD-R's AID for the ISD-A", "isd_a.aid", "A0000005591010FFFFFFFF8900000100", "isd_a.aid", "Annex H", "refused"),
    ("ISD-A privileges without Security Domain", "isd_a.privileges", "00C000", "isd_a.privileges", "Table 11-7", "refused"),
    ("ISD-A privileges of 2 octets", "isd_a.privileges", "80C0", "isd_a.privileges", "Tables 11-7 to 11-9", "refused"),
    ("an ISD-A life cycle INSTALLED", "isd_a.life_cycle", "installed", "isd_a.life_cycle", "Table 11-5", "refused"),
    ("ISD-A install parameters (not built)", "isd_a.install_parameters", "C900", "isd_a.install_parameters", "clause 11.5.2.3", "not built"),
    ("a key version in no range", "isd_a.keys.0.key_version", "60", "isd_a.keys[0].key_version", "Tables 4-1 and 4-2", "refused"),
    ("a key version '74'", "isd_a.keys.0.key_version", "74", "isd_a.keys[0].key_version", "Tables 4-1 and 4-2", "refused"),
    ("key identifier '04' of SCP03", "isd_a.keys.0.key_identifier", "04", "isd_a.keys[0].key_identifier", "Tables 4-1 and 4-2", "refused"),
    ("a key given twice", "isd_a.keys.1.key_identifier", "01", "isd_a.keys[1]", "listed only once", "refused"),
    ("keyAccess '03' (RFU)", "isd_a.keys.0.key_access", "03", "isd_a.keys[0].key_access", "Table 11-19", "refused"),
    ("keyAccess '20' (proprietary)", "isd_a.keys.0.key_access", "20", "isd_a.keys[0].key_access", "Table 11-19", "refused"),
    ("keyAccess on an SCP80 key", "isd_a.keys.3.key_access", "01", "isd_a.keys[3].key_access", "ignored for SCP80 and SCP81", "refused"),
    ("keyUsageQualifier on an SCP80 key", "isd_a.keys.3.key_usage_qualifier", "38", "isd_a.keys[3].key_usage_qualifier", "ignored for SCP80 and SCP81", "refused"),
    ("a keyUsageQualifier of 3 octets", "isd_a.keys.0.key_usage_qualifier", "383800", "isd_a.keys[0].key_usage_qualifier", "Tables 11-17 and 11-18", "refused"),
    ("a counter on an SCP03 key (not built)", "isd_a.keys.0.counter", "0000000000", "isd_a.keys[0].counter", "keyCounterValue", "not built"),
    ("a counter of 4 octets", "isd_a.keys.4.counter", "00000000", "isd_a.keys[4].counter", "CNTR", "refused"),
    ("a DES key", "isd_a.keys.0.components", [{"type": "80", "data": AES}], "isd_a.keys[0].components[0].type", "Table 11-16", "refused"),
    ("a private-use key type", "isd_a.keys.0.components", [{"type": "10", "data": AES}], "isd_a.keys[0].components[0].type", "Table 11-16", "refused"),
    ("an AES key of 20 octets", "isd_a.keys.0.components", [{"type": "88", "data": "00" * 20}], "isd_a.keys[0].components[0].data", "16, 24 or 32", "refused"),
    ("a PSK in an SCP03 set", "isd_a.keys.0.components", [{"type": "85", "data": AES}], "isd_a.keys[0].components[0].type", "Table 6-1", "refused"),
    ("two components of an SCP03 key", "isd_a.keys.0.components", [{"type": "88", "data": AES}, {"type": "B0", "data": "04"}],
     "isd_a.keys[0].components", "clause 8.6.3", "refused"),
    ("one key type twice in a record", "isd_a.keys.0", {"key_version": "70", "key_identifier": "01",
                                                        "components": [{"type": "88", "data": AES}, {"type": "88", "data": AES}]},
     "isd_a.keys[0].components[1].type", "each keyComponent once", "refused"),
    ("a macLength of 6", "isd_a.keys.4.components", [{"type": "88", "data": AES, "mac_length": 6}], "isd_a.keys[4].components[0].mac_length", "clause 5.1.3.1", "refused"),
    ("a macLength on an SCP03 key", "isd_a.keys.0.components", [{"type": "88", "data": AES, "mac_length": 8}], "isd_a.keys[0].components[0].mac_length", "macLength ignored", "refused"),
    ("a macLength on the SCP80 KIc", "isd_a.keys.3.components", [{"type": "88", "data": AES, "mac_length": 8}],
     "isd_a.keys[3].components[0].mac_length", "macLength ignored", "refused"),
    ("a profile slot count of 0", "store.profile_slots", 0, "store.profile_slots", "UX-10", "refused"),
    # urdos-mkimage's range, 2 to 64 (ports/host/slot.h): one slot is the default file system's alone.
    ("a profile slot count of 1", "store.profile_slots", 1, "store.profile_slots", "UX-10", "refused"),
    ("a profile slot count of 65", "store.profile_slots", 65, "store.profile_slots", "UX-10", "refused"),
    ("no components", "isd_a.keys.0.components", [], "isd_a.keys[0].components", "clause 8.6.3", "refused"),
    ("a misspelt key field", "isd_a.keys.0.key_acess", "01", "isd_a.keys[0].key_acess", "configuration format", "refused"),
    ("both a package and a script", "profile.package", "x.der", "profile", "mkimage.c", "refused"),
    ("a seed of one octet repeated", "store.seed_file", "SAME", "store.seed_file", "op_seed", "refused"),
    # The optional toolkit applications are build options, off in the Pico 2's release firmware.
    ("the USAT Interpreter on the Pico 2's release firmware", "board.applications", ["usat_interpreter"], "board.applications[0]",
     "UX-66", "not built"),
    ("the SCWS local server on the Pico 2's release firmware", "board.applications", ["scws_local"], "board.applications[0]",
     "UX-66", "not built"),
    ("the eCAT client on the Pico 2's release firmware", "board.applications", ["ecat"], "board.applications[0]", "UX-66",
     "not built"),
    ("an application that is no option", "board.applications", ["browser"], "board.applications[0]", "UX-66", "refused"),
    ("an application named twice", "board.applications", ["ecat", "ecat"], "board.applications[1]", "UX-66", "refused"),
    ("applications that are no list", "board.applications", "ecat", "board.applications", "UX-66", "refused"),
]


def test_refusals(fx: Fixture) -> None:
    # A432: the builder's limits are the header's, read from it.
    header = (pathlib.Path(__file__).resolve().parent.parent / "core/include/urdos/osupdate.h").read_text()
    for name, value in (("URDOS_OSU_ISDA_SETS_MAX", planmod.ISDA_SETS_MAX), ("URDOS_OSU_ISDR_SETS_MAX", planmod.ISDR_SETS_MAX)):
        found = [line.split()[2] for line in header.splitlines() if line.startswith(f"#define {name} ")]
        check(found == [f"{value}u"], f"the builder's {name} is the header's", f"{found} for {value}")
    _plan, c = plan_of(fx, fx.config)
    check(not c.refusals, "the example (its placeholders filled) is taken whole", "; ".join(str(r) for r in c.refusals))
    (fx.dir / "same.raw").write_bytes(b"\x07" * 32)
    for what, path, value, where, clause, kind in REFUSALS:
        if value == "SAME":
            value = str(fx.dir / "same.raw")
        _plan, c = plan_of(fx, set_at(fx.config, path, value))
        hit = [r for r in c.refusals if r.where == where and clause in r.clause and r.kind == kind]
        check(bool(hit), f"refused: {what} ({where}, {clause}, {kind})", "; ".join(str(r) for r in c.refusals) or "taken")


def test_rat_encoding(fx: Fixture) -> list[bytes]:
    """The RAT in DER (urdos/rat.h reads it): named bit strings without trailing zero bits (X.690 clause 11.2.2) and lengths
    past 127 in the long form, held to octets worked out by hand and to pySim's module (a second encoder); returns them for
    test_wiring, which hands each to the card's own check (urdos_rat_valid, strict DER, through urdos-mkimage)."""
    long_gid = "AB" * 127
    made = []
    for what, rat, want in (
            ("ppr1 alone, no consent", [{"pprs": ["ppr1"], "consent_required": False, "operators": [{"mcc_mnc": "EEEEEE"}]}],
             "3010" "80020640" "A107" "30058003EEEEEE" "820100"),
            ("ppr2 alone, consent", [{"pprs": ["ppr2"], "consent_required": True, "operators": [{"mcc_mnc": "21F354", "gid1": ""}]}],
             "3013" "80020520" "A109" "30078003" "21F354" "8100" "82020780"),
            ("a gid1 of 127 octets", [{"pprs": ["ppr1", "ppr2"], "consent_required": True, "operators": [{"mcc_mnc": "21F354", "gid1": long_gid}]}],
             "308194" "80020560" "A18189" "308186" "800321F354" "817F" + long_gid + "82020780"),
            ("no PPAR: every PPR forbidden", [], "")):
        plan, c = plan_of(fx, set_at(fx.config, "isd_r.rat", rat))
        check(not c.refusals and plan.isd_r.get("rat") == bytes.fromhex(want), f"the RAT's DER: {what}",
              (plan.isd_r.get("rat") or b"").hex().upper() + " " + "; ".join(str(r) for r in c.refusals))
        if rat:
            made.append(bytes.fromhex(want))
            check(pysim_rat(rat) == bytes.fromhex(want), f"the RAT's DER as pySim encodes it: {what}", pysim_rat(rat).hex().upper())
    return made


def pysim_rat(rat: list[dict]) -> bytes:
    """The table as pySim's SGP.22 module encodes it (the content of rat [0] of a GetRatResponse, as tests/sgp33_lib.py),
    the named bits given at their least length as X.690 clause 11.2.2 asks."""
    from osmocom.tlv import bertlv_parse_len, bertlv_parse_tag
    from pySim.esim import rsp

    rules = []
    for r in rat:
        bits = (0x40 if "ppr1" in r["pprs"] else 0) | (0x20 if "ppr2" in r["pprs"] else 0)
        ops = []
        for o in r["operators"]:
            op = {"mccMnc": bytes.fromhex(o["mcc_mnc"])}
            for name in ("gid1", "gid2"):
                if name in o:
                    op[name] = bytes.fromhex(o[name])
            ops.append(op)
        rules.append({"pprIds": (bytes([bits]), 3 if bits & 0x20 else 2), "allowedOperators": ops,
                      "pprFlags": (b"\x80", 1) if r["consent_required"] else (b"", 0)})
    whole = rsp.asn1.encode("GetRatResponse", {"rat": rules})
    _, rest = bertlv_parse_tag(whole)
    _, inner = bertlv_parse_len(rest)
    _, rest = bertlv_parse_tag(inner)
    length, table = bertlv_parse_len(rest)
    return bytes(table[:length])


def test_wiring(fx: Fixture, rats: list[bytes]) -> None:
    """The branches wired into ports/host/provision.c and slot.c for the ISD-A, driven by hand-written scripts."""
    plan, c = plan_of(fx, fx.config)
    folder = identity_folder(fx, plan)
    body = (TREE / "tests/data/reference.prov").read_text().splitlines()
    body = [line for line in body if line.strip() and line.strip() != "end"]
    key = f"version=30 id=01 type=88 mac=08 data={AES}"

    def make(name: str, extra: list[str], files: dict[str, bytes] | None = None, flash: bool = True) -> tuple[int, str]:
        idir = fx.dir / f"id-{name}"
        idir.mkdir(mode=0o700)
        for fname, value in {**folder, "isd_a_aid": bytes.fromhex(planmod.ISD_A_DEFAULT_AID), **(files or {})}.items():
            (idir / fname).write_bytes(value)
        script = fx.dir / f"{name}.prov"
        script.write_text("\n".join(body + extra + ["end"]) + "\n")
        args = ["--flash", planmod.layout.PICO2.geometry, str(script), str(fx.dir / f"{name}.flash"), str(idir)] if flash else [str(script), str(fx.dir / f"{name}.img")]
        done = subprocess.run([str(fx.mkimage)] + args, capture_output=True, text=True, timeout=300)
        return done.returncode, done.stderr
    rc, err = make("owner", [f"key owner=foo sd=0 {key}"])
    check(rc != 0 and "the only owner of a key or store line is isda" in err, "a key line of another owner is refused", err[-300:])
    rc, err = make("sd1", [f"key owner=isda sd=1 {key}"])
    check(rc != 0 and "the ISD-A is sd=0" in err, "an ISD-A key line at sd=1 is refused", err[-300:])
    rc, err = make("noflash", [f"key owner=isda sd=0 {key}"], flash=False)
    check(rc != 0 and "made only with --flash" in err, "an ISD-A key line without a platform is refused, not skipped", err[-300:])
    rc, err = make("priv2", [], {"isd_a_privileges": b"\x80\xC0"})
    check(rc != 0 and "isd_a_privileges is not three octets" in err, "isd_a_privileges of two octets is refused", err[-300:])
    rc, err = make("lcs03", [], {"isd_a_lcs": b"\x03"})
    check(rc != 0 and "isd_a_lcs is not SELECTABLE" in err, "an ISD-A life cycle INSTALLED is refused", err[-300:])
    rc, err = make("lcs07", [], {"isd_a_lcs": b"\x07"})
    check(rc == 0, "an ISD-A life cycle SELECTABLE is taken", err[-300:])
    # The ISD-A's lines take no room of the profile's: 12 key lines of four
    # sets. Four key sets are what a factory reset keeps of the ISD-A
    # (urdos/osupdate.h URDOS_OSU_ISDA_SETS_MAX); a fifth is refused, not cut.
    many = [f"key owner=isda sd=0 version={v:02X} id={i:02X} type=88 mac=08 data={AES}" for v in range(0x30, 0x34) for i in (1, 2, 3)]
    rc, err = make("many", many)
    check(rc == 0, "12 ISD-A key lines are the platform's, not counted as the profile's objects", err[-300:])
    five = many + [f"key owner=isda sd=0 version=34 id={i:02X} type=88 mac=08 data={AES}" for i in (1, 2, 3)]
    rc, err = make("five", five)
    check(rc != 0 and "more key sets than a factory reset keeps" in err, "a fifth ISD-A key set is refused, not cut", err[-300:])
    # Each RAT the tool encodes passes the card's own strict check; the encoding before (trailing zero bits kept) did not.
    for n, rat in enumerate(rats):
        rc, err = make(f"rat{n}", [], {"rat": rat})
        check(rc == 0, f"the card takes RAT {n} as the tool encodes it", err[-300:])
    # An optional application this build of urdos-mkimage carries is taken (meson passes the build's options as
    # URDOS_BUILD_APPLICATIONS; the three when it is not set), one it does not carry refused with its option, one
    # of another name refused. urdos-mkimage-bare beside it is the build without any of the three (meson.build).
    carried = os.environ.get("URDOS_BUILD_APPLICATIONS", ",".join(planmod.APPLICATIONS)).split(",")
    bare = fx.mkimage.with_name("urdos-mkimage-bare")
    for name, what in planmod.APPLICATIONS.items():
        rc, err = make(f"app-{name}", [f"application {name}"])
        if name in carried:
            check(rc == 0, f"urdos-mkimage takes 'application {name}' in a build with it", err[-300:])
        else:
            check(rc != 0 and f"this build does not carry {what} (meson option {name} off" in err,
                  f"urdos-mkimage refuses 'application {name}' in a build without it", err[-300:])
    rc, err = make("app-none", ["application browser"])
    check(rc != 0 and "no optional application of that name" in err, "urdos-mkimage refuses an application that is no option", err[-300:])
    rc, err = make("app-bare", ["application"])
    check(rc != 0 and "the application is missing" in err, "urdos-mkimage refuses an application line without its name", err[-300:])
    work, c = plan_of(fx, set_at(set_at(fx.config, "board.target", "workstation"), "board.applications", ["usat_interpreter", "ecat"]))
    check(work.applications == ["usat_interpreter", "ecat"] and not [r for r in c.refusals if r.where.startswith("board.applications")],
          "the workstation's plan takes the applications its urdos-mkimage holds", "; ".join(str(r) for r in c.refusals))
    # A workstation build hands them to urdos-mkimage, and the refusal of one built without them is the build's.
    check(bare.is_file(), "urdos-mkimage-bare is built beside urdos-mkimage (meson.build)", str(bare))
    config = set_at(set_at(fx.config, "board.target", "workstation"), "board.applications", ["ecat"])
    del config["os"]["boot_elf"]
    try:
        buildmod.build(fx.write("apps.toml", config), fx.dir / "apps", mkimage=bare, want_board=False)
        check(False, "a workstation build of an application its urdos-mkimage lacks is refused")
    except (Refused, OSError) as error:
        check(isinstance(error, Refused) and any(r.where == "store" and "does not carry the eCAT client" in r.what for r in error.refusals),
              "a workstation build of an application its urdos-mkimage lacks is refused", str(error))
    try:
        buildmod.build(fx.write("noapps.toml", set_at(config, "board.applications", [])), fx.dir / "noapps", mkimage=bare, want_board=False)
        check((fx.dir / "noapps/store.flash").is_file(), "and one that asks for none is built by it")
    except (Refused, OSError) as error:
        check(False, "and one that asks for none is built by it", str(error))
    rc, err = make("ratold", [], {"rat": bytes.fromhex("3011" "80020640" "A107" "30058003EEEEEE" "82020700")})
    check(rc != 0 and "no Rules Authorisation Table the card reads" in err, "the card refuses a RAT whose pprFlags keep trailing zero bits", err[-300:])


def identity_folder(fx: Fixture, plan: planmod.Plan) -> dict[str, bytes]:
    from urdos_build import identity
    c = Checker(base=fx.dir)
    # A349: with the plan's Root SM-DS address, which urdos-mkimage asks of an eUICC's identity.
    return {**identity.folder(c, plan), **{k: v for k, v in plan.isd_r.items() if k == "root_ds_address"}}


def platform_items(mkimage: pathlib.Path, store: pathlib.Path) -> dict[str, bytes]:
    done = subprocess.run([str(mkimage), "--platform", str(store)], capture_output=True, text=True, timeout=120)
    items = {}
    for line in done.stdout.splitlines():
        if line.startswith("file 3F00/") and " data=" in line:
            items[line.split()[1][5:]] = bytes.fromhex(line.rsplit(" data=", 1)[1])
    return items


def apdus(host: pathlib.Path, store: pathlib.Path, lines: list[str], t1: bool = False) -> list[str]:
    """APDUs to the card of a store image through urdos-host --stdin; T=1 for a case 4 command T=0 cannot tell apart."""
    run = subprocess.run([str(host), "--flash", str(store)] + (["--t1"] if t1 else []) + ["--stdin"], input="\n".join(["on"] + lines + ["off"]) + "\n",
                         capture_output=True, text=True, timeout=120)
    return [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]


def ber_items(data: bytes) -> list[tuple[int, bytes]] | None:
    """The BER items of `data` one after another, as (tag with its leading octets, value); None when they do not read."""
    items, at = [], 0
    while at < len(data):
        start = at
        at += 1
        if data[start] & 0x1F == 0x1F:
            while at < len(data) and data[at] & 0x80:
                at += 1
            at += 1
        if at >= len(data):
            return None
        tag = int.from_bytes(data[start:at], "big")
        n = data[at]
        at += 1
        if n & 0x80:
            size = n & 0x7F
            n = int.from_bytes(data[at:at + size], "big")
            at += size
        if at + n > len(data):
            return None
        items.append((tag, data[at:at + n]))
        at += n
    return items


def sas_answered(host: pathlib.Path, store: pathlib.Path) -> str | None:
    """EUICCInfo2's sasAcreditationNumber (UTF8String, '0C', SGP.22 v2.7 clause 5.7.8) as the card of `store` answers
    GetEUICCInfo2 under T=1 to a terminal that declares an IPAd (the gate of SGP.32 v1.3 clause 3.8.2); None when the card
    does not answer it."""
    lines = ["80AA000005A903840101", "00A4040010A0000005591010FFFFFFFF8900000100", "80E29100" "03" "BF2200" "00"]
    got = apdus(host, store, lines, t1=True)
    answer = next((g for g in got if g.startswith("BF22")), "")
    if answer[-4:-2] == "61":
        got = apdus(host, store, lines + ["00C00000" + answer[-2:]], t1=True)
        first_part = next((g for g in got if g.startswith("BF22")), "")
        rest = got[got.index(first_part) + 1] if first_part and got.index(first_part) + 1 < len(got) else ""
        answer = first_part[:-4] + rest
    if not answer.endswith("9000"):
        return None
    outer = ber_items(bytes.fromhex(answer[:-4]))
    if not outer or outer[0][0] != 0xBF22:
        return None
    members = ber_items(outer[0][1]) or []
    numbers = [value for tag, value in members if tag == 0x0C]
    return numbers[0].decode("utf-8", "replace") if len(numbers) == 1 else None


def test_sas_key(fx: Fixture, host: pathlib.Path) -> None:
    """Register page UD-34: isd_r.sas_accreditation_number. Without it, or empty, the image
    carries no file `sas` (platform item '700F') and the card answers the number empty; 64
    characters, and 64 octets in 32 characters, are taken and written in UTF-8 as given.
    The refusals are rows of REFUSALS; the whole build holds the number the card answers."""
    for what, value, want in (("absent", None, None), ("empty", "", None), ("64 characters", "S" * 64, b"S" * 64),
                              ("32 characters in 64 octets", "é" * 32, ("é" * 32).encode("utf-8"))):
        config = copy.deepcopy(fx.config)
        if value is None:
            config["isd_r"].pop("sas_accreditation_number", None)
        else:
            config["isd_r"]["sas_accreditation_number"] = value
        plan, c = plan_of(fx, config)
        check(not c.refusals, f"an SAS number {what} is taken", "; ".join(str(r) for r in c.refusals))
        check(plan.isd_r.get("sas") == want, f"an SAS number {what}: the identity's file sas is {want!r}", repr(plan.isd_r.get("sas")))
    # The card made of the default plan's identity, through urdos-mkimage as urdos-build calls it: the number is empty.
    config = copy.deepcopy(fx.config)
    config["isd_r"].pop("sas_accreditation_number", None)
    plan, _ = plan_of(fx, config)
    folder = fx.dir / "id-sas-default"
    folder.mkdir(mode=0o700)
    for name, octets in {**identity_folder(fx, plan), **plan.isd_r}.items():
        (folder / name).write_bytes(octets)
    script = fx.dir / "sas-default.prov"
    script.write_text((TREE / "tests/data/reference.prov").read_text())
    store = fx.dir / "sas-default.flash"
    done = subprocess.run([str(fx.mkimage), "--flash", planmod.layout.PICO2.geometry, str(script), str(store), str(folder)],
                          capture_output=True, text=True, timeout=300)
    check(done.returncode == 0, "a card made without an SAS number", done.stderr[-300:])
    items = platform_items(fx.mkimage, store) if done.returncode == 0 else {}
    check("700F" not in items, "and platform item '700F' is not written", (items.get("700F") or b"").hex())
    if done.returncode == 0:
        check(sas_answered(host, store) == "", "and GetEUICCInfo2 answers sasAcreditationNumber empty", repr(sas_answered(host, store)))


def test_whole_build(fx: Fixture, host: pathlib.Path) -> None:
    # 12 profile slots, not the default 16, so that the store shows the count reached urdos-mkimage (--slots).
    config = copy.deepcopy(fx.config)
    config.setdefault("store", {})["profile_slots"] = 12
    # An SAS number of 64 characters, the most the member takes, which the card answers whole.
    config["isd_r"]["sas_accreditation_number"] = "TEST-SAS-" + "0123456789" * 5 + "ABCDE"
    config_path = fx.write("whole.toml", config)
    out = fx.dir / "whole"
    try:
        result = buildmod.build(config_path, out, mkimage=fx.mkimage)
    except Refused as error:
        check(False, "the example builds", str(error))
        return
    check(set(p.name for p in out.iterdir()) == {"store.flash", "os-image.urdos", "boot-keys.h", "manifest.txt"},
          "the outputs: store, image, boot keys, manifest (the board file is the command line's to write)", str(sorted(p.name for p in out.iterdir())))
    store = (out / "store.flash").read_bytes()
    image = (out / "os-image.urdos").read_bytes()
    check(stat.S_IMODE((out / "store.flash").stat().st_mode) == 0o600, "the store image is 0600 (it holds the eUICC's keys)")
    for name in ("os-operational.pem", "os-root.pem"):
        check(stat.S_IMODE((fx.dir / name).stat().st_mode) == 0o600, f"{name} is 0600")
    # The store, octet for octet against what the card's own tool lists of it.
    lay = planmod.layout.PICO2
    check(len(store) == lay.store_image_len and store.startswith(b"urdos-flash "), "the store image is of the board's layout: 383 sectors and the unit",
          str(len(store)))
    items = platform_items(fx.mkimage, out / "store.flash")
    shape = subprocess.run([str(fx.mkimage), "--platform", str(out / "store.flash")], capture_output=True, text=True, timeout=120).stdout
    check(" slots 12 " in shape and "profile slots: 12" in result.manifest,
          "store.profile_slots reaches the store (urdos-mkimage --slots) and the manifest", [ln for ln in shape.splitlines() if "slots" in ln])
    cfg = config["isd_r"]
    want = {"7007": cfg["default_smdp_address"].encode(), "7009": cfg["default_smdp_address"].encode(),
            "700A": cfg["root_smds_address"].encode(), "700F": cfg["sas_accreditation_number"].encode(),
            "7011": cfg["fault_limit"].to_bytes(2, "big"), "7017": int(cfg["lower_time_reference"]).to_bytes(8, "big"),
            "7050": b"\x01", "700B": bytes.fromhex("301580020560A10B30098003EEEEEE8100820082020780"),
            # The HPSIM's poll interval, platform item '706C'.
            "706C": fx.config["hpsim"]["poll_interval"].to_bytes(4, "big"),
            "7004": (SGP26 / "EUM/CERT_EUM_SIG_NIST.der").read_bytes()}
    for fid, value in want.items():
        check(items.get(fid) == value, f"platform item {fid} holds the configuration's octets", (items.get(fid) or b"").hex())
    # UD-34: the number the build is given is the one GetEUICCInfo2 answers, all 64 characters of it.
    got = sas_answered(host, out / "store.flash")
    check(got == cfg["sas_accreditation_number"], "GetEUICCInfo2 answers the configured sasAcreditationNumber", repr(got))
    eid = items.get("7001", b"").hex().upper()
    check(eid.startswith("89049032") and int(eid) % 97 == 1, "the EID is in the EUM's IIN with sound check digits", eid)
    from cryptography import x509
    check("7002" in items, "the platform holds CERT.EUICC.ECDSA of NIST P-256")
    if "7002" in items:
        cert = x509.load_der_x509_certificate(items["7002"])
        check(str(cert.subject.get_attributes_for_oid(x509.oid.NameOID.SERIAL_NUMBER)[0].value) == eid, "CERT.EUICC names the EID the platform holds")
    # The image, against os_image.py's check and the configuration.
    publics = [keymod.point(fx.operational), b"", b"", b""]
    check(os_image.verify(image, publics, os_image.TARGETS["pico2"], 1, lay.capacity) == "OK", "the image passes os_image.py's check at floor 1")
    check(os_image.verify(image, publics, os_image.TARGETS["pico2"], 2, lay.capacity) == "ROLLBACK", "and not at floor 2")
    f = os_image.parse(image)
    check((f["version"], f["rollback"], f["iin"], f["flags"]) == ("1.0.0", 1, "89049032", 0), "the image's fields are the configuration's", str(f))
    check(image[os_image.HEADER_LEN:] == (fx.dir / "firmware.payload").read_bytes(), "the image's payload is the user's, whole")
    # The board file, in memory: read back, slot 0 the image, the store at 0x10280000, the unit at 0x103FF000 erased.
    data = result.board or b""
    octets: dict[int, int] = {}
    for n in range(len(data) // 512):
        b = data[n * 512:(n + 1) * 512]
        at = int.from_bytes(b[12:16], "little")
        for i in range(256):
            octets[at + i] = b[32 + i]
    check(not uf2.read_back(data, octets), "the board file reads back block by block")
    def span(at: int, n: int) -> bytes | None:
        """The board file's octets from `at`, or None when one of them is not in it."""
        if any((at + i) not in octets for i in range(n)):
            return None
        return bytes(octets[at + i] for i in range(n))
    check(span(0x10010000, 128) == image[:128], "slot 0 starts with the image's header")
    check(span(0x10011000, len(image) - 128) == image[128:], "the payload at the slot's second sector")
    check(span(0x10280000, lay.store_size) == store[64:64 + lay.store_size], "the store octet for octet at 0x10280000")
    check(span(0x103FF000, 4096) == b"\xff" * 4096, "the life-cycle unit, the flash's last sector, erased")
    check(span(0x10148000, lay.slot_size) == b"\xff" * lay.slot_size, "slot 1 erased whole")
    check(not any(0x10000000 + 0x400000 <= a for a in octets), "nothing past the 4 MB")
    # No secret in what is shown: the OS keys' scalars, the ISD-A's key values, the eUICC scalar (it is in the store alone).
    shown = "\n".join(result.manifest) + (out / "manifest.txt").read_text() + (out / "boot-keys.h").read_text()
    secrets = [keymod.scalar(fx.operational).hex(), keymod.scalar(fx.root).hex()]
    secrets += [comp["data"] for k in fx.config["isd_a"]["keys"] for comp in k["components"]]
    for s in secrets:
        check(s.upper() not in shown.upper() and bytes.fromhex(s) not in image, "no key value in the manifest, boot-keys.h or the image", s[:8])
    # The ISD-A's keys put by the card's own code with their keyAccess: GET DATA 'E0' of the
    # ISD-A answers each key's '96' Key Access when it was given at loading (GPCS v2.4 page 180).
    aid = fx.config["isd_a"]["aid"]
    select = f"00A40400{len(aid) // 2:02X}{aid}"
    got = apdus(host, out / "store.flash", [select, "80CA00E000"])
    if len(got) == 2 and got[1].startswith("6C"):  # T=0: the exact length asked again (ISO/IEC 7816-3 clause 10.3.4)
        got = apdus(host, out / "store.flash", [select, "80CA00E0" + got[1][2:4]])
    e0 = next((g for g in got if g.startswith("E0")), "")
    check(e0.endswith("9000") and "C0" in e0, "GET DATA 'E0' of the ISD-A answers its key information", " ".join(got))
    check(all(f"C004{k:02X}30881" in e0 for k in (1, 2, 3)) and all(f"C004{k:02X}01881" in e0 for k in (1, 2)),
          "the ISD-A holds the SCP03 set '30' and the SCP80 set '01', AES each", e0)
    # 'E1' (GPCS v2.4 clause 11.3.3.1.2, page 180): a key's 'B7' holds '96' Key Access when it was given at loading.
    for kid, want in ((1, "960101"), (2, "960101"), (3, "960101")):
        e1 = f"80CA00E106D001{kid:02X}D2013000"
        got = apdus(host, out / "store.flash", [select, e1], t1=True)
        check(len(got) == 2 and got[1].endswith("9000") and want in got[1], f"keyAccess '01' of key {kid:02X} of '30' survives into the card",
              " ".join(got))
    e1 = "80CA00E106D00101D2010100"
    got = apdus(host, out / "store.flash", [select, e1], t1=True)
    check(len(got) == 2 and got[1].endswith("9000") and "9601" not in got[1], "an SCP80 key carries no keyAccess", " ".join(got))
    check(not list(pathlib.Path(tempfile.gettempdir()).glob("urdos-build-*")), "the working folder with the keys is gone")


def test_reproducible(fx: Fixture) -> None:
    """The same keys, the user's own eUICC identity and a seed file make the same octets."""
    config = copy.deepcopy(fx.config)
    config["identity"] = {"form": "import", "ci": config["identity"]["ci"],
                          "nist": {"eum_cert": str(SGP26 / "EUM/CERT_EUM_SIG_NIST.der"),
                                   "euicc_cert": str(SGP26 / "eUICC/CERT_EUICC_SIG_NIST.der"),
                                   "euicc_key": str(SGP26 / "eUICC/SK_EUICC_SIG_NIST.pem")}}
    config["store"] = {"seed_file": str(fx.dir / "seed.raw")}
    path = fx.write("again.toml", config)
    made = []
    for n in (1, 2):
        try:
            buildmod.build(path, fx.dir / f"again{n}", mkimage=fx.mkimage, want_board=False)
            made.append({p.name: p.read_bytes() for p in (fx.dir / f"again{n}").iterdir()})
        except Refused as error:
            check(False, "an imported identity builds", str(error))
            return
    for name in made[0]:
        check(made[0][name] == made[1].get(name), f"{name} is the same octets in two builds")
    # A dry run reads and checks everything and writes nothing.
    result = buildmod.build(path, fx.dir / "dry", mkimage=fx.mkimage, dry_run=True)
    check(not (fx.dir / "dry").exists() and "dry run: nothing written" in result.manifest, "a dry run writes nothing")
    # The imported key is held to its certificate.
    config["identity"]["nist"]["euicc_key"] = str(SGP26 / "EUM/SK_EUM_SIG_NIST.pem")
    try:
        buildmod.build(fx.write("wrongkey.toml", config), fx.dir / "wrongkey", mkimage=fx.mkimage, dry_run=True)
        check(False, "an imported eUICC key that is not the certificate's is refused")
    except Refused as error:
        check(any(r.where == "identity.nist.euicc_key" for r in error.refusals), "an imported eUICC key that is not the certificate's is refused",
              str(error))


def test_board_refusals(fx: Fixture) -> None:
    lay = planmod.layout.PICO2
    (fx.dir / "otherboot.elf").write_bytes(elf([(0x10000000, b"\xB0" * 0x200)]))
    config = set_at(fx.config, "os.boot_elf", str(fx.dir / "otherboot.elf"))
    try:
        buildmod.build(fx.write("otherboot.toml", config), fx.dir / "otherboot", mkimage=fx.mkimage)
        check(False, "a build whose boot code lacks the operational key is refused")
    except Refused as error:
        check(any(r.where == "os.boot_elf" for r in error.refusals), "a build whose boot code lacks the operational key is refused", str(error))
    check(not (fx.dir / "otherboot").exists() or not any((fx.dir / "otherboot").iterdir()), "and leaves nothing behind")
    other = keymod.make(fx.dir / "stranger.pem")
    payload = b"\x5A" * 1000
    img = orders.image(other, "first", payload, target=2, key_index=0, impact=1, reboots=1, sgp22=bytes([2, 7, 0]),
                       version=bytes([1, 0, 0]), iin=bytes.fromhex("89049032"), rollback=1)
    boot = elf([(0x10000000, keymod.point(fx.operational))])
    store = b"urdos-flash ".ljust(64, b" ") + bytes(lay.store_size) + b"\xff" * 4096
    try:
        board.board_octets(lay, boot, img, store, keymod.point(other))
        check(False, "a board file whose boot code does not hold the signing key is refused")
    except board.BoardRefused as error:
        check("does not hold the operational key" in str(error), "a board file whose boot code does not hold the signing key is refused", str(error))
    try:
        board.board_octets(lay, elf([(0x10000000, keymod.point(other))]), img, store[:-1], keymod.point(other))
        check(False, "a store image of another length is refused")
    except board.BoardRefused as error:
        check("store image" in str(error), "a store image of another length is refused", str(error))
    try:
        board.board_octets(planmod.layout.WORKSTATION, boot, img, store, keymod.point(other))
        check(False, "no board file for the workstation")
    except board.BoardRefused as error:
        check("Pico 2's" in str(error), "no board file for the workstation", str(error))


def test_orders(fx: Fixture) -> None:
    key = fx.operational
    common = dict(target=2, key_index=0, sgp22=bytes([2, 7, 0]), iin=bytes.fromhex("89049032"))
    payload = b"\x11" * 3000
    first = orders.image(key, "first", payload, impact=1, reboots=1, version=bytes([1, 0, 0]), rollback=3, **common)
    publics = [keymod.point(key)]
    cap = planmod.layout.PICO2.capacity
    check(os_image.verify(first, publics, 2, 3, cap) == "OK", "a first image passes")
    check(first == orders.image(key, "first", payload, impact=1, reboots=1, version=bytes([1, 0, 0]), rollback=3, **common),
          "a signature is deterministic (RFC 6979): the same octets twice")
    retain = orders.image(key, "update-retain", payload, impact=1, reboots=1, version=bytes([1, 1, 0]), rollback=4, **common)
    check(os_image.parse(retain)["flags"] == os_image.FLAG_RETAIN and os_image.verify(retain, publics, 2, 3, cap) == "OK",
          "an update with retain-profiles carries RETAIN")
    plain = orders.image(key, "update", payload, impact=1, reboots=1, version=bytes([1, 1, 0]), rollback=4, **common)
    check(os_image.parse(plain)["flags"] == 0, "an update without it carries no flag (a factory reset)")
    reflash = orders.image(key, "reflash", payload, impact=1, reboots=1, version=bytes([1, 0, 0]), rollback=3, running=first, **common)
    check(os_image.verify(reflash, publics, 2, 3, cap) == "OK", "a reflash at the running version passes at the floor (equal admitted)")
    for kind, version, rollback, why in (("reflash", bytes([1, 0, 1]), 3, "another version"), ("reflash", bytes([1, 0, 0]), 4, "another rollback")):
        try:
            orders.image(key, kind, payload, impact=1, reboots=1, version=version, rollback=rollback, running=first, **common)
            check(False, f"a reflash with {why} is refused")
        except orders.OrderRefused as error:
            check("keeps the running image's" in str(error), f"a reflash with {why} is refused", str(error))
    eid = bytes.fromhex("89049032858200000100000000000147")
    order = orders.delete(key, eid=eid, running=first, installs=1, rollback=3, **common)
    check(os_image.verify(order, publics, 2, 3, cap) == "OK", "a deletion order passes")
    check(order[os_image.HEADER_LEN:] == eid + os_image.identity(first) + (1).to_bytes(4, "big"), "it names the EID, the running image and the installation")
    check(any("deletes on EID" in line for line in orders.describe(order)), "inspect names what a deletion deletes")
    # The terminate and the rotation in the format of docs/os-orders.md.
    end = orders.terminate(key, eid=eid, running=first, installs=1, rollback=3, **common)
    check(os_image.verify(end, publics, 2, 3, cap) == "OK" and os_image.parse(end)["flags"] == os_image.FLAG_TERMINATE,
          "a terminate order passes, under its own flag")
    check(end[os_image.HEADER_LEN:] == order[os_image.HEADER_LEN:] and end == orders.terminate(key, eid=eid, running=first, installs=1, rollback=3, **common),
          "a terminate names what a deletion names, deterministically")
    check(any(line.startswith("kind: terminate order") for line in orders.describe(end)) and any("terminates on EID" in line for line in orders.describe(end)),
          "inspect names a terminate and what it ends")
    root = fx.root
    two = [keymod.point(key), keymod.point(root)]
    new_key = ec.generate_private_key(ec.SECP256R1())
    turn = orders.rotate(root, eid=eid, running=first, installs=1, rotation=1, new_point=keymod.point(new_key),
                         **dict(common, key_index=1), rollback=3)
    check(os_image.verify(turn, two, 2, 3, cap, 0x02) == "OK", "a rotation signed by the root at index 1 passes a boot code with that root")
    check(os_image.verify(turn, two, 2, 3, cap, 0x00) == "ROOT", "a boot code of one tier refuses it (ROOT)")
    check(turn[os_image.HEADER_LEN + 52:os_image.HEADER_LEN + 56] == (1).to_bytes(4, "big") and turn[os_image.HEADER_LEN + 56:] == keymod.point(new_key),
          "it carries the rotation number and the new operational key's point")
    check(any(keymod.fingerprint(new_key) in line for line in orders.describe(turn)) and any("kind: key rotation order" in line for line in orders.describe(turn)),
          "inspect names a rotation and the new key's fingerprint")
    by_op = orders.rotate(key, eid=eid, running=first, installs=1, rotation=1, new_point=keymod.point(new_key), rollback=3, **common)
    check(os_image.verify(by_op, two, 2, 3, cap, 0x02) == "ROOT", "a rotation signed by the operational key is refused (ROOT)")
    for why, kwargs, words in (("index 4", dict(common, key_index=4), "never by index 4"),
                               ("the root as the new key", dict(common, key_index=1), "root key cannot be made")):
        try:
            orders.rotate(root, eid=eid, running=first, installs=1, rotation=1,
                          new_point=keymod.point(root) if "root" in why else keymod.point(new_key), rollback=3, **kwargs)
            check(False, f"a rotation with {why} is refused")
        except orders.OrderRefused as error:
            check(words in str(error), f"a rotation with {why} is refused", str(error))
    try:
        orders.rotate(root, eid=eid, running=first, installs=1, rotation=1, new_point=b"\x04" + bytes(64), rollback=3, **dict(common, key_index=1))
        check(False, "a rotation to a point off the curve is refused")
    except orders.OrderRefused as error:
        check(True, "a rotation to a point off the curve is refused", str(error))
    for kind in orders.ORDER_KINDS:
        try:
            orders.image(key, kind, payload, impact=2, reboots=1, version=bytes(3), rollback=3, **common)
            check(False, f"{kind} is no image")
        except orders.OrderRefused as error:
            check("is an order" in str(error), f"{kind} is no image: orders.{kind} makes it", str(error))
    header = keymod.boot_keys_header(two, 1)
    check("#define OSBOOT_ROOT_KEYS 0x02u" in header and "#define OSBOOT_ROOT_KEYS 0x00u" in keymod.boot_keys_header(two),
          "boot-keys.h names the root's index as OSBOOT_ROOT_KEYS (one tier without a root)")
    try:
        keymod.boot_keys_header([keymod.point(key)], 2)
        check(False, "a root index that holds no key is refused")
    except keymod.KeyProblem as error:
        check("holds no key" in str(error), "a root index that holds no key is refused", str(error))


def test_hybrid(fx: Fixture) -> None:
    """The orders and the first image signed with ECDSA and ML-DSA both (format 2), held to os_image.verify
    with the boot code's ML-DSA halves; the plan's keys and the header the boot code is built with."""
    import hashlib
    try:
        for name, set_value, seed in (("op", 2, 1), ("root", 2, 2), ("new", 2, 3)):
            (fx.dir / f"ml-{name}.pem").write_bytes(os_image.ml_keygen(set_value, hashlib.sha256(b"URDOS test ML-DSA key %d" % seed).digest()))
    except ValueError as error:
        print(f"hybrid: skipped, no ML-DSA in this OpenSSL ({error})")
        return
    ml = {n: os_image.ml_public(str(fx.dir / f"ml-{n}.pem")) for n in ("op", "root", "new")}
    pq = [(ml["op"][0], hashlib.sha256(ml["op"][1]).digest()), (ml["root"][0], hashlib.sha256(ml["root"][1]).digest())]
    key, root = fx.operational, fx.root
    two = [keymod.point(key), keymod.point(root)]
    common = dict(target=2, key_index=0, sgp22=bytes([2, 7, 0]), iin=bytes.fromhex("89049032"))
    cap = planmod.layout.PICO2.capacity
    payload = b"\x11" * 3000
    first = orders.image(key, "first", payload, impact=1, reboots=1, version=bytes([1, 0, 0]), rollback=3, ml_key=str(fx.dir / "ml-op.pem"), **common)
    check(os_image.verify(first, two, 2, 3, cap, 0x02, pq) == "OK" and first[8] == os_image.FORMAT_HYBRID,
          "a first image of format 2 passes a hybrid boot code")
    check(os_image.verify(first, two, 2, 3, cap, 0x02) == "FORMAT", "and a boot code of ECDSA alone refuses it (FORMAT)")
    check(any("ML-DSA-65" in line for line in orders.describe(first)), "inspect names format 2's ML-DSA set")
    plain = orders.image(key, "first", payload, impact=1, reboots=1, version=bytes([1, 0, 0]), rollback=3, **common)
    check(os_image.verify(plain, two, 2, 3, cap, 0x02, pq) == "FORMAT", "an image of format 1 is refused by a hybrid boot code")
    eid = bytes.fromhex("89049032858200000100000000000147")
    for name, maker in (("delete", orders.delete), ("terminate", orders.terminate)):
        order = maker(key, eid=eid, running=first, installs=1, rollback=3, ml_key=str(fx.dir / "ml-op.pem"), **common)
        check(os_image.verify(order, two, 2, 3, cap, 0x02, pq) == "OK", f"a {name} order of format 2 passes")
        other = maker(key, eid=eid, running=first, installs=1, rollback=3, ml_key=str(fx.dir / "ml-root.pem"), **common)
        check(os_image.verify(other, two, 2, 3, cap, 0x02, pq) == "PQ", f"a {name} order with another key's ML-DSA half is PQ")
    turn = orders.rotate(root, eid=eid, running=first, installs=1, rotation=1, new_point=keymod.point(ec.generate_private_key(ec.SECP256R1())),
                         rollback=3, ml_key=str(fx.dir / "ml-root.pem"), new_ml=ml["new"], **dict(common, key_index=1))
    check(os_image.verify(turn, two, 2, 3, cap, 0x02, pq) == "OK" and len(turn) == os_image.HEADER_LEN + os_image.ROTATE_HYBRID_LEN + 1 + len(ml["root"][1]) + 3309,
          "a rotation of format 2 (154 octets, then the trailer) passes")
    check(turn[os_image.HEADER_LEN + 121] == ml["new"][0] and turn[os_image.HEADER_LEN + 122:os_image.HEADER_LEN + 154] == hashlib.sha256(ml["new"][1]).digest(),
          "it names the new key's ML-DSA set and the SHA-256 of its public key")
    try:
        orders.rotate(root, eid=eid, running=first, installs=1, rotation=1, new_point=keymod.point(key), rollback=3,
                      ml_key=str(fx.dir / "ml-root.pem"), **dict(common, key_index=1))
        check(False, "a hybrid rotation without the new key's ML-DSA half is refused")
    except orders.OrderRefused as error:
        check("a rotation of format 2 has the root's ML-DSA key" in str(error), "a hybrid rotation without the new key's ML-DSA half is refused", str(error))
    # The API's orders (the command line's and the GUI's way in) take the ML-DSA key files too.
    from urdos_build import api
    (fx.dir / "hybrid-first.urdos").write_bytes(first)
    done = api.order("terminate", key=fx.dir / "os-operational.pem", running=fx.dir / "hybrid-first.urdos", out=fx.dir / "hybrid-end.urdos",
                     rollback=3, eid=eid.hex(), installs=1, ml_key=fx.dir / "ml-op.pem")
    end = (fx.dir / "hybrid-end.urdos").read_bytes() if done.get("ok") else b""
    check(bool(done.get("ok")) and os_image.verify(end, two, 2, 3, cap, 0x02, pq) == "OK", "api.order makes a terminate of format 2", str(done))
    keymod.make(fx.dir / "os-new.pem")
    done = api.order("rotate", key=fx.dir / "os-root.pem", key_index=1, running=fx.dir / "hybrid-first.urdos", out=fx.dir / "hybrid-turn.urdos",
                     rollback=3, eid=eid.hex(), installs=1, rotation=2, new_key=fx.dir / "os-new.pem", ml_key=fx.dir / "ml-root.pem",
                     new_ml_key=fx.dir / "ml-new.pem")
    turn2 = (fx.dir / "hybrid-turn.urdos").read_bytes() if done.get("ok") else b""
    check(bool(done.get("ok")) and os_image.verify(turn2, two, 2, 3, cap, 0x02, pq) == "OK"
          and turn2[os_image.HEADER_LEN + 122:os_image.HEADER_LEN + 154] == hashlib.sha256(ml["new"][1]).digest(),
          "api.order makes a rotation of format 2 naming the new key's ML-DSA half", str(done))
    header = keymod.boot_keys_pq_header([ml["op"], ml["root"]], 1)
    check("OSBOOT_PQ_KEYS[URDOS_OSU_KEYS_MAX]" in header and "OSBOOT_ROOT_ML_PUBLIC[1952]" in header
          and ", ".join(f"0x{b:02X}u" for b in hashlib.sha256(ml["op"][1]).digest()[:16]) in header,
          "boot-keys-pq.h holds the halves' sets and hashes and the root's ML-DSA key")
    try:
        keymod.boot_keys_pq_header([ml["op"]], 1)
        check(False, "a root index without an ML-DSA key is refused")
    except keymod.KeyProblem as error:
        check("holds no ML-DSA key" in str(error), "a root index without an ML-DSA key is refused", str(error))
    # The plan: both tiers' ML-DSA files or neither; a workstation build writes format 2 and boot-keys-pq.h.
    config = set_at(fx.config, "os.keys.operational_ml", str(fx.dir / "ml-op.pem"))
    try:
        buildmod.build(fx.write("half.toml", config), fx.dir / "half", mkimage=fx.mkimage, dry_run=True)
        check(False, "an operational ML-DSA key without the root's is refused")
    except Refused as error:
        check(any(r.where == "os.keys.operational_ml" and "go together" in r.what for r in error.refusals),
              "an operational ML-DSA key without the root's is refused", str(error))
    config = set_at(set_at(config, "os.keys.root_ml", str(fx.dir / "ml-root.pem")), "board.target", "workstation")
    del config["os"]["boot_elf"]
    try:
        buildmod.build(fx.write("hybrid.toml", config), fx.dir / "hybrid", mkimage=fx.mkimage, want_board=False)
        image = (fx.dir / "hybrid/os-image.urdos").read_bytes()
        check(image[8] == os_image.FORMAT_HYBRID and os_image.verify(image, two, 1, 1, planmod.layout.WORKSTATION.capacity, 0x02, pq) == "OK",
              "a hybrid build's image is of format 2 and passes")
        check((fx.dir / "hybrid/boot-keys-pq.h").read_text() == keymod.boot_keys_pq_header([ml["op"], ml["root"]], 1),
              "and its boot-keys-pq.h is the header of both tiers' halves")
    except (Refused, OSError) as error:
        check(False, "a hybrid workstation build", str(error))


def test_hybrid_surfaces(fx: Fixture) -> None:
    """The ML-DSA key files through the example plan, the command line (boot-keys, order), the GUI's
    backend, and a Pico 2 build's check that the boot ELF holds the ML-DSA halves (board.board_octets)."""
    import hashlib
    from urdos_build import gui
    if not (fx.dir / "ml-op.pem").is_file():
        print("hybrid surfaces: skipped, no ML-DSA in this OpenSSL")
        return
    ml = {n: os_image.ml_public(str(fx.dir / f"ml-{n}.pem")) for n in ("op", "root")}
    tool = [sys.executable, str(TREE / "tools/urdos_build.py")]
    # The example plan names both ML-DSA files (commented: a hybrid build is the owner's choice); taken in, they are read.
    text = (TREE / "docs/urdos-build.example.toml").read_text()
    lines = [line for line in text.splitlines() if line.startswith("# operational_ml = ") or line.startswith("# root_ml = ")]
    check(len(lines) == 2, "the example plan has the operational and the root ML-DSA key files", str(lines))
    hybrid_text = fx.text
    for line in lines:
        hybrid_text = hybrid_text.replace(line.replace("PLACEHOLDER/", f"{fx.dir}/"), line[2:].replace("PLACEHOLDER/", f"{fx.dir}/"))
    config = tomllib.loads(hybrid_text)
    check(config["os"]["keys"].get("operational_ml") == f"{fx.dir}/os-operational-ml.pem" and config["os"]["keys"].get("root_ml") == f"{fx.dir}/os-root-ml.pem",
          "uncommented, the example's lines are os.keys.operational_ml and root_ml", str(config["os"]["keys"]))
    plan, c = plan_of(fx, config)
    check(sorted(r.where for r in c.refusals if r.where.endswith("_ml")) == ["os.keys.operational_ml", "os.keys.root_ml"],
          "and the plan reads both (absent files refused by name)", str(c.refusals))
    (fx.dir / "os-operational-ml.pem").write_bytes((fx.dir / "ml-op.pem").read_bytes())
    (fx.dir / "os-root-ml.pem").write_bytes((fx.dir / "ml-root.pem").read_bytes())
    plan, c = plan_of(fx, config)
    check(not c.refusals and plan.os_keys["operational"]["ml"] == ml["op"] and plan.os_keys["root"]["ml"] == ml["root"],
          "with the files there the plan holds both tiers' ML-DSA halves", str(c.refusals))
    # boot-keys on the command line: boot-keys-pq.h beside boot-keys.h, the octets a build writes (test_hybrid's build).
    k = fx.config["os"]["keys"]
    done = subprocess.run(tool + ["boot-keys", "--operational", k["operational"], "--root", k["root"], "--out", str(fx.dir / "pq-bk.h"),
                                  "--operational-ml", str(fx.dir / "ml-op.pem"), "--root-ml", str(fx.dir / "ml-root.pem")],
                          capture_output=True, text=True, timeout=120)
    built = fx.dir / "hybrid/boot-keys-pq.h"
    check(done.returncode == 0 and (fx.dir / "pq-bk-pq.h").is_file() and "ML-DSA halves written" in done.stdout,
          "boot-keys --operational-ml --root-ml writes boot-keys-pq.h beside boot-keys.h", done.stdout + done.stderr[-300:])
    check(built.is_file() and (fx.dir / "pq-bk-pq.h").read_bytes() == built.read_bytes(),
          "the same octets as a hybrid build's boot-keys-pq.h")
    check((fx.dir / "pq-bk.h").read_text() == keymod.boot_keys_header([keymod.point(fx.operational), keymod.point(fx.root)], 1),
          "and boot-keys.h as without them")
    for why, extra, words in (("the operational ML-DSA file alone", ["--operational-ml", str(fx.dir / "ml-op.pem")], "go together"),
                              ("the root's alone", ["--root-ml", str(fx.dir / "ml-root.pem")], "go together"),
                              ("a file that holds no ML-DSA key", ["--operational-ml", k["operational"], "--root-ml", str(fx.dir / "ml-root.pem")], "no ML-DSA")):
        out = fx.dir / f"pq-refused-{len(extra)}-{abs(hash(why)) % 1000}.h"
        done = subprocess.run(tool + ["--json", "boot-keys", "--operational", k["operational"], "--root", k["root"], "--out", str(out)] + extra,
                              capture_output=True, text=True, timeout=120)
        answer = json.loads(done.stdout.splitlines()[-1]) if done.stdout.strip() else {}
        check(done.returncode == 1 and any(words in r["what"] for r in answer.get("refusals", [])) and not out.exists()
              and not out.with_name(out.stem + "-pq.h").exists(), f"boot-keys with {why} is refused and writes nothing", done.stdout[-300:])
    (fx.dir / "pq-there-pq.h").write_text("kept\n")
    done = subprocess.run(tool + ["--json", "boot-keys", "--operational", k["operational"], "--root", k["root"], "--out", str(fx.dir / "pq-there.h"),
                                  "--operational-ml", str(fx.dir / "ml-op.pem"), "--root-ml", str(fx.dir / "ml-root.pem")],
                          capture_output=True, text=True, timeout=120)
    check(done.returncode == 1 and "exists: written once" in done.stdout and not (fx.dir / "pq-there.h").exists()
          and (fx.dir / "pq-there-pq.h").read_text() == "kept\n", "boot-keys never writes over a boot-keys-pq.h, and writes no boot-keys.h then",
          done.stdout[-300:])
    done = subprocess.run(tool + ["--json", "boot-keys", "--operational", k["operational"], "--out", str(fx.dir / "pq-one.h"),
                                  "--root-ml", str(fx.dir / "ml-root.pem")], capture_output=True, text=True, timeout=120)
    check(done.returncode == 1 and "name the root key too" in done.stdout and not (fx.dir / "pq-one.h").exists(),
          "boot-keys with a root ML-DSA file and no root is refused", done.stdout[-300:])
    # order on the command line: --ml-key makes format 2; --new-ml-key names the rotation's new ML-DSA key.
    first = orders.image(fx.operational, "first", b"\x11" * 3000, target=2, key_index=0, impact=1, reboots=1, sgp22=bytes([2, 7, 0]),
                         version=bytes([1, 0, 0]), iin=bytes.fromhex("89049032"), rollback=3, ml_key=str(fx.dir / "ml-op.pem"))
    (fx.dir / "cli-first.urdos").write_bytes(first)
    pq = [(ml["op"][0], hashlib.sha256(ml["op"][1]).digest()), (ml["root"][0], hashlib.sha256(ml["root"][1]).digest())]
    two = [keymod.point(fx.operational), keymod.point(fx.root)]
    cap = planmod.layout.PICO2.capacity
    eid = "89049032858200000100000000000147"
    for kind in ("delete", "terminate"):
        done = subprocess.run(tool + ["order", kind, "--key", k["operational"], "--running", str(fx.dir / "cli-first.urdos"), "--rollback", "3",
                                      "--eid", eid, "--installs", "1", "--out", str(fx.dir / f"cli-{kind}.urdos"), "--ml-key", str(fx.dir / "ml-op.pem")],
                              capture_output=True, text=True, timeout=120)
        made = (fx.dir / f"cli-{kind}.urdos").read_bytes() if done.returncode == 0 else b""
        check(done.returncode == 0 and made[8:9] == bytes([os_image.FORMAT_HYBRID]) and os_image.verify(made, two, 2, 3, cap, 0x02, pq) == "OK",
              f"order {kind} --ml-key: format 2, both halves pass", done.stderr[-300:])
    keymod.make(fx.dir / "cli-new.pem")
    (fx.dir / "cli-new-ml.pem").write_bytes(os_image.ml_keygen(2, hashlib.sha256(b"URDOS test ML-DSA key 4").digest()))
    new_ml = os_image.ml_public(str(fx.dir / "cli-new-ml.pem"))
    done = subprocess.run(tool + ["order", "rotate", "--key", k["root"], "--key-index", "1", "--running", str(fx.dir / "cli-first.urdos"),
                                  "--rollback", "3", "--eid", eid, "--installs", "1", "--rotation", "1", "--new-key", str(fx.dir / "cli-new.pem"),
                                  "--out", str(fx.dir / "cli-rotate.urdos"), "--ml-key", str(fx.dir / "ml-root.pem"),
                                  "--new-ml-key", str(fx.dir / "cli-new-ml.pem")], capture_output=True, text=True, timeout=120)
    made = (fx.dir / "cli-rotate.urdos").read_bytes() if done.returncode == 0 else b""
    check(done.returncode == 0 and os_image.verify(made, two, 2, 3, cap, 0x02, pq) == "OK"
          and made[os_image.HEADER_LEN + 121] == new_ml[0] and made[os_image.HEADER_LEN + 122:os_image.HEADER_LEN + 154] == hashlib.sha256(new_ml[1]).digest(),
          "order rotate --ml-key --new-ml-key: format 2 naming the new key's ML-DSA half", done.stderr[-300:])
    done = subprocess.run(tool + ["order", "rotate", "--key", k["root"], "--key-index", "1", "--running", str(fx.dir / "cli-first.urdos"),
                                  "--rollback", "3", "--eid", eid, "--installs", "1", "--rotation", "1", "--new-key", str(fx.dir / "cli-new.pem"),
                                  "--out", str(fx.dir / "cli-rotate-half.urdos"), "--ml-key", str(fx.dir / "ml-root.pem")],
                          capture_output=True, text=True, timeout=120)
    check(done.returncode == 1 and "a rotation of format 2 has the root's ML-DSA key" in done.stderr and not (fx.dir / "cli-rotate-half.urdos").exists(),
          "order rotate --ml-key without --new-ml-key is refused", done.stderr[-300:])
    # The GUI's backend: the configuration's text carries the ML-DSA files (its check and build go through the same core).
    state = gui.State("t", None, fx.mkimage)
    half = set_at(fx.config, "os.keys.operational_ml", str(fx.dir / "ml-op.pem"))
    answer = gui.handle(state, "/api/check", {"text": to_toml(half)})
    check(any(r["where"] == "os.keys.operational_ml" and "go together" in r["what"] for r in answer.get("refusals", [])),
          "the GUI's check refuses an operational ML-DSA file without the root's", str(answer.get("refusals"))[:300])
    ws = set_at(set_at(set_at(fx.config, "os.keys.operational_ml", str(fx.dir / "ml-op.pem")), "os.keys.root_ml", str(fx.dir / "ml-root.pem")),
                "board.target", "workstation")
    del ws["os"]["boot_elf"]
    answer = gui.handle(state, "/api/build", {"text": to_toml(ws), "out": str(fx.dir / "gui-hybrid"), "path": str(fx.dir / "gui.toml")})
    check(bool(answer.get("ok")) and (fx.dir / "gui-hybrid/boot-keys-pq.h").read_bytes() == built.read_bytes()
          and (fx.dir / "gui-hybrid/os-image.urdos").read_bytes()[8] == os_image.FORMAT_HYBRID,
          "the GUI's build of a hybrid plan: format 2 and boot-keys-pq.h", str(answer)[:300])
    # A Pico 2 build: the boot ELF holds the point and the ML-DSA halves (urdos_osu_pq_key: set, SHA-256 of the key), and with
    # a root its ML-DSA key whole; one that lacks any of them is refused before anything is written, and by board_octets.
    lay = planmod.layout.PICO2
    def half_of(m):
        return bytes([m[0]]) + hashlib.sha256(m[1]).digest()
    rodata = b"\xB0" * 0x100 + b"\x01\x00\x00\x00" + keymod.point(fx.operational) + bytes(3)
    full = rodata + half_of(ml["op"]) + half_of(ml["root"]) + ml["root"][1]
    (fx.dir / "osboot-hybrid.elf").write_bytes(elf([(0x10000000, full)]))
    image = orders.image(fx.operational, "first", b"\x5A" * 1000, target=2, key_index=0, impact=1, reboots=1, sgp22=bytes([2, 7, 0]),
                         version=bytes([1, 0, 0]), iin=bytes.fromhex("89049032"), rollback=1, ml_key=str(fx.dir / "ml-op.pem"))
    store = b"urdos-flash ".ljust(64, b" ") + bytes(lay.store_size) + b"\xff" * 4096
    try:
        blocks, _ = board.board_octets(lay, elf([(0x10000000, full)]), image, store, keymod.point(fx.operational), ml["op"], ml["root"])
        check(len(blocks) % 512 == 0 and len(blocks) > 0, "board_octets takes a format-2 image with a hybrid boot ELF")
    except board.BoardRefused as error:
        check(False, "board_octets takes a format-2 image with a hybrid boot ELF", str(error))
    for why, data, words in (("no ML-DSA half at all", rodata, "operational key's ML-DSA set and hash"),
                             ("the root's ML-DSA key missing", rodata + half_of(ml["op"]) + half_of(ml["root"]), "root key's ML-DSA public key"),
                             ("the root's ML-DSA half missing", rodata + half_of(ml["op"]) + ml["root"][1], "root key's ML-DSA set and hash"),
                             ("another key's half", rodata + half_of(ml["root"]) + half_of(ml["root"]) + ml["root"][1], "operational key's ML-DSA")):
        try:
            board.board_octets(lay, elf([(0x10000000, data)]), image, store, keymod.point(fx.operational), ml["op"], ml["root"])
            check(False, f"board_octets refuses a boot ELF with {why}")
        except board.BoardRefused as error:
            check(words in str(error), f"board_octets refuses a boot ELF with {why}", str(error))
    try:
        board.board_octets(lay, elf([(0x10000000, full)]), image, store, keymod.point(fx.operational))
        check(False, "a format-2 image named without its ML-DSA half is refused (os_image.verify: FORMAT)")
    except board.BoardRefused as error:
        check("does not pass" in str(error), "a format-2 image named without its ML-DSA half is refused (os_image.verify: FORMAT)", str(error))
    pico = set_at(set_at(fx.config, "os.keys.operational_ml", str(fx.dir / "ml-op.pem")), "os.keys.root_ml", str(fx.dir / "ml-root.pem"))
    try:
        buildmod.build(fx.write("pico-hybrid-plain.toml", pico), fx.dir / "pico-hybrid-plain", mkimage=fx.mkimage)
        check(False, "a Pico 2 hybrid build whose boot ELF holds no ML-DSA half is refused")
    except Refused as error:
        check(any(r.where == "os.boot_elf" and "ML-DSA" in r.what for r in error.refusals),
              "a Pico 2 hybrid build whose boot ELF holds no ML-DSA half is refused", str(error))
    check(not (fx.dir / "pico-hybrid-plain").exists() or not any((fx.dir / "pico-hybrid-plain").iterdir()), "and writes nothing")
    pico = set_at(pico, "os.boot_elf", str(fx.dir / "osboot-hybrid.elf"))
    try:
        result = buildmod.build(fx.write("pico-hybrid.toml", pico), fx.dir / "pico-hybrid", mkimage=fx.mkimage)
        check(result.board is not None and (fx.dir / "pico-hybrid/boot-keys-pq.h").is_file()
              and (fx.dir / "pico-hybrid/os-image.urdos").read_bytes()[8] == os_image.FORMAT_HYBRID,
              "a Pico 2 hybrid build with a hybrid boot ELF: format 2, boot-keys-pq.h, the board file's octets in memory")
    except Refused as error:
        check(False, "a Pico 2 hybrid build with a hybrid boot ELF", str(error))


def test_command_line(fx: Fixture) -> None:
    tool = [sys.executable, str(TREE / "tools/urdos_build.py")]
    done = subprocess.run(tool + ["check", str(TREE / "docs/urdos-build.example.toml")], capture_output=True, text=True, timeout=120)
    check(done.returncode == 1 and "names no file" in done.stdout, "check on the example's placeholders refuses its files", done.stdout[-300:])
    done = subprocess.run(tool + ["check", str(fx.write("cli.toml", fx.config))], capture_output=True, text=True, timeout=120)
    check(done.returncode == 0 and "0 refusals" in done.stdout, "check on the filled example: no refusal", done.stdout[-300:])
    done = subprocess.run(tool + ["keygen", str(fx.dir / "cli-key.pem")], capture_output=True, text=True, timeout=60)
    key = keymod.load(fx.dir / "cli-key.pem", "secp256r1")
    check(done.returncode == 0 and keymod.scalar(key).hex().upper() not in done.stdout.upper() and keymod.point(key).hex().upper() in done.stdout,
          "keygen prints the public point and never the key")
    check(stat.S_IMODE((fx.dir / "cli-key.pem").stat().st_mode) == 0o600, "keygen's file is 0600")
    done = subprocess.run(tool + ["keygen", str(fx.dir / "cli-key.pem")], capture_output=True, text=True, timeout=60)
    check(done.returncode != 0, "keygen never writes over a key")
    # The workstation's build through the command line: no board file, the region urdos-host --firmware takes.
    config = copy.deepcopy(fx.config)
    config["board"]["target"] = "workstation"
    del config["os"]["boot_elf"]
    done = subprocess.run(tool + ["build", str(fx.write("ws.toml", config)), "--out", str(fx.dir / "ws"), "--mkimage", str(fx.mkimage)],
                          capture_output=True, text=True, timeout=600)
    names = sorted(p.name for p in (fx.dir / "ws").iterdir()) if (fx.dir / "ws").is_dir() else []
    check(done.returncode == 0 and names == ["boot-keys.h", "firmware.region", "manifest.txt", "os-image.urdos", "store.flash"],
          "a workstation build: store, image, region, boot keys, manifest", done.stderr[-400:] + str(names))
    if "firmware.region" in names:
        region = (fx.dir / "ws/firmware.region").read_bytes()
        image = (fx.dir / "ws/os-image.urdos").read_bytes()
        check(len(region) == 0x148000 + 0x138000 and region[0x10000:0x10080] == image[:128] and region[0x11000:0x11000 + len(image) - 128] == image[128:],
              "the region holds the image in slot 0 at the layout's places")
    done = subprocess.run(tool + ["inspect", str(fx.dir / "ws/os-image.urdos")], capture_output=True, text=True, timeout=60)
    check("OS version: 1.0.0" in done.stdout and "target: workstation" in done.stdout, "inspect shows an image", done.stdout)
    done = subprocess.run(tool + ["build", str(fx.write("ws.toml", config)), "--out", str(fx.dir / "ws"), "--mkimage", str(fx.mkimage)],
                          capture_output=True, text=True, timeout=600)
    check(done.returncode == 1 and "is not empty" in done.stderr, "a build never writes into a folder that holds files", done.stderr[-300:])
    # boot-keys: the header the boot code is built with, before any build, the same octets as a build's.
    k = fx.config["os"]["keys"]
    done = subprocess.run(tool + ["boot-keys", "--operational", k["operational"], "--root", k["root"], "--out", str(fx.dir / "bk.h")],
                          capture_output=True, text=True, timeout=60)
    check(done.returncode == 0 and (fx.dir / "bk.h").read_bytes() == (fx.dir / "ws/boot-keys.h").read_bytes(),
          "boot-keys writes the build's boot-keys.h octet for octet", done.stderr[-300:])
    # On the Pico 2 a key the boot code does not hold yet is refused, not made.
    config = set_at(set_at(fx.config, "os.keys.operational", str(fx.dir / "absent-op.pem")), "os.keys.make", True)
    try:
        buildmod.build(fx.write("absent.toml", config), fx.dir / "absent", mkimage=fx.mkimage)
        check(False, "a Pico 2 build refuses to make its operational key")
    except Refused as error:
        check(any(r.where == "os.keys.operational" and "keygen" in r.what for r in error.refusals), "a Pico 2 build refuses to make its operational key", str(error))
    check(not (fx.dir / "absent-op.pem").exists(), "and makes no key file")
    # A build that fails after its first file leaves nothing behind.
    real = board.board_octets
    def failing(*args, **kwargs):
        raise board.BoardRefused("planted: the board file fails after the store and the image are written")
    board.board_octets = failing
    try:
        buildmod.build(fx.write("late.toml", fx.config), fx.dir / "late", mkimage=fx.mkimage)
        check(False, "a late failure is a refusal")
    except Refused as error:
        check("planted" in str(error), "a late failure is a refusal", str(error))
    finally:
        board.board_octets = real
    left = sorted(p.name for p in (fx.dir / "late").iterdir()) if (fx.dir / "late").is_dir() else []
    check(left == [], "a build that fails after writing leaves its folder empty", str(left))


# ---- [ipae] and isd_r.eim ----

def test_ipae_build(fx: Fixture, host: pathlib.Path) -> None:
    """[ipae] as the record the card decodes, and isd_r.eim as AddInitialEim makes it, read back from the card value by value."""
    from cryptography.hazmat.primitives import serialization
    from cryptography import x509
    from urdos_build import ipae as ipae_mod
    import importlib.util
    import pySim.esim
    # The record: the example's [ipae] over the defaults, octet for octet.
    c = Checker(base=fx.dir)
    record = ipae_mod.read_ipae(c, {"poll_seconds": 7200, "retry_seconds": 90, "loss_attempts": 0, "mcc_poll": False})
    want = bytes([1]) + (30).to_bytes(3, "big") + (7200).to_bytes(3, "big") + (90).to_bytes(3, "big") + (30).to_bytes(3, "big")
    want += (60).to_bytes(3, "big") + bytes([5, 0, 0x03])
    check(record == want and not c.refusals, "[ipae]: the record of urdos/ipae_settings.h, the defaults for what is left out", (record or b"").hex())
    check(ipae_mod.read_ipae(Checker(base=fx.dir), {}) == bytes.fromhex("0100001E000E1000003C00001E00003C050507"),
          "[ipae] empty: the card's defaults (30, 3600, 60, 30, 60 seconds; 5 and 5 attempts; every flag)")
    # Two eIM keys made here for the test alone (nothing published is needed: the card stores a public key).
    sign = ec.generate_private_key(ec.SECP256R1()).public_key()
    tls = ec.generate_private_key(ec.SECP256R1()).public_key()
    for name, key in (("eim-sign.pem", sign), ("eim-tls.der", tls)):
        enc = serialization.Encoding.PEM if name.endswith(".pem") else serialization.Encoding.DER
        (fx.dir / name).write_bytes(key.public_bytes(enc, serialization.PublicFormat.SubjectPublicKeyInfo))
    ci = x509.load_der_x509_certificate((SGP26 / "CI/CERT_CI_SIG_NIST.der").read_bytes())
    ski = ci.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    eims = [{"eim_id": "eim1.example.test", "eim_fqdn": "eim1.example.test", "eim_id_type": "fqdn", "counter_value": 5,
             "association_token": True, "public_key": str(fx.dir / "eim-sign.pem"), "tls_trust": str(fx.dir / "eim-tls.der"),
             "protocols": ["retrieve_https", "inject_https"], "euicc_ci_pkid": ski.hex().upper(), "indirect_profile_download": True},
            {"eim_id": "eim2.example.test", "counter_value": 0, "public_key": str(fx.dir / "eim-sign.pem"), "ipae_polls": False}]
    c = Checker(base=fx.dir)
    der = ipae_mod.read_eim(c, eims, [ci])
    check(der is not None and not c.refusals, "isd_r.eim: two eIMs taken", "; ".join(str(r) for r in c.refusals))
    found = importlib.util.spec_from_file_location("urdos_build_eim_codec", TREE / "tools" / "vectors" / "eim_codec.py")
    eim_codec = importlib.util.module_from_spec(found)
    found.loader.exec_module(eim_codec)
    sgp32 = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY") / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"
    # asn1tools reads the SGP.32 module from the specification library; without it
    # this part is not looked at, so that a copy without the library runs the rest.
    if sgp32.is_file():
        spec, _ = eim_codec.load(pathlib.Path(pySim.esim.__file__).resolve().parent / "asn1" / "rsp", sgp32)
        kinds = spec.modules["SGP32Definitions"]
        decoded = kinds["AddInitialEimRequest"].decode(der or b"")["eimConfigurationDataList"]
        first = decoded[0]
        check(first["eimId"] == "eim1.example.test" and first["eimFqdn"] == "eim1.example.test" and first["eimIdType"] == 2
              and first["counterValue"] == 5 and first["associationToken"] == -1 and first["euiccCiPKId"] == ski
              and "indirectProfileDownload" in first, "asn1tools reads the first eIM's values as configured", str(first)[:300])
        point = sign.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        check(first["eimPublicKeyData"][0] == "eimPublicKey" and first["eimPublicKeyData"][1]["subjectPublicKey"][0] == point,
              "eimPublicKeyData is the SubjectPublicKeyInfo alternative, the signing key's point", str(first["eimPublicKeyData"])[:80])
        point = tls.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        check(first["trustedPublicKeyDataTls"][0] == "trustedEimPkTls" and first["trustedPublicKeyDataTls"][1]["subjectPublicKey"][0] == point,
              "trustedPublicKeyDataTls is the key alternative, the TLS key's point", str(first["trustedPublicKeyDataTls"])[:80])
        check(first["eimSupportedProtocol"][0][:1] == bytes([0xA0]), "eimSupportedProtocol: retrieveHttps and injectHttps (bits 0 and 2)",
              str(first["eimSupportedProtocol"]))
        check(kinds["AddInitialEimRequest"].encode({"eimConfigurationDataList": decoded}) == der,
              "asn1tools writes the same octets back (the builder's DER is canonical)")
        check(decoded[1]["eimId"] == "eim2.example.test" and "eimFqdn" not in decoded[1], "the second eIM, by an IPAd, without an FQDN")
    else:
        print(f"not looked at: asn1tools' reading of the eIM configuration (no SGP.32 module at {sgp32})")
    # Refused: an eIM the IPAe is to poll without what it needs; a CI the identity has not.
    c = Checker(base=fx.dir)
    ipae_mod.read_eim(c, [dict(eims[1], ipae_polls=True)], [ci])
    check(any(r.where == "isd_r.eim[0]" and "cannot poll" in r.what for r in c.refusals), "an eIM the IPAe cannot poll is refused")
    c = Checker(base=fx.dir)
    ipae_mod.read_eim(c, [dict(eims[0], euicc_ci_pkid="00" * 20)], [ci])
    check(any(r.where == "isd_r.eim[0].euicc_ci_pkid" for r in c.refusals), "a CI key the identity has not is refused")
    # The whole build: '7069' holds the record, and the card answers GetEimConfigurationData with each value configured.
    config = copy.deepcopy(fx.config)
    config["ipae"] = {"poll_seconds": 7200, "retry_seconds": 90, "loss_attempts": 0, "mcc_poll": False}
    config["isd_r"]["eim"] = eims
    out = fx.dir / "ipae-build"
    try:
        buildmod.build(fx.write("ipae.toml", config), out, mkimage=fx.mkimage)
    except Refused as error:
        check(False, "the build with [ipae] and isd_r.eim", str(error))
        return
    items = platform_items(fx.mkimage, out / "store.flash")
    check(items.get("7069") == want, "platform item '7069' (IPAE_SETTINGS_INITIAL) holds the record", (items.get("7069") or b"").hex())
    check("7068" not in items, "and '7068' (set by a signed command) is not written by the builder")
    # GetEimConfigurationData is an IPAd's (SGP.32 v1.3 clause 3.8.2): the terminal declares one first ('84' b1). Under
    # T=1 the STORE DATA carries Le, a case 4 command; without it the card answers '90 00' alone.
    # Two eIMs answer more than Le '00' allows (256 octets): the card gives '61 XX', and GET RESPONSE with Le 'XX' the rest.
    # The function reads only, so the same exchange is run again with that GET RESPONSE behind it.
    lines = ["80AA000005A903840101", "00A4040010A0000005591010FFFFFFFF8900000100", "80E29100" "03" "BF5500" "00"]
    got = apdus(host, out / "store.flash", lines, t1=True)
    answer = next((g for g in got if g.startswith("BF55")), "")
    if answer[-4:-2] == "61":
        got = apdus(host, out / "store.flash", lines + ["00C00000" + answer[-2:]], t1=True)
        first_part = next((g for g in got if g.startswith("BF55")), "")
        rest = got[got.index(first_part) + 1] if first_part and got.index(first_part) + 1 < len(got) else ""
        answer = first_part[:-4] + rest
    check(answer.endswith("9000"), "GetEimConfigurationData answers", " ".join(got))
    if answer.endswith("9000") and not sgp32.is_file():
        print("not looked at: asn1tools' reading of GetEimConfigurationData's answer (no SGP.32 module in the library)")
    elif answer.endswith("9000"):
        listed = kinds["GetEimConfigurationDataResponse"].decode(bytes.fromhex(answer[:-4]))["eimConfigurationDataList"]
        check(len(listed) == 2, "both eIMs are on the card", str(len(listed)))
        one = next((e for e in listed if e["eimId"] == "eim1.example.test"), {})
        for name, value in (("eimFqdn", "eim1.example.test"), ("eimIdType", 2), ("euiccCiPKId", ski),
                            ("eimSupportedProtocol", first["eimSupportedProtocol"]), ("indirectProfileDownload", None)):
            check(name in one and one[name] == value, f"the card holds {name} as configured", str(one.get(name)))
        for name in ("eimPublicKeyData", "trustedPublicKeyDataTls"):
            check(one.get(name) == first[name], f"the card holds {name} as configured", str(one.get(name))[:80])
        check(isinstance(one.get("associationToken"), int) and one["associationToken"] >= 1,
              "the card assigned an association token (clause 5.9.4: requested by -1)", str(one.get("associationToken")))
        check("counterValue" not in one, "counterValue is not answered (clause 5.9.18)")


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, host, scratch = (pathlib.Path(a).resolve() for a in sys.argv[1:4])
    if not (SGP26 / "EUM/CERT_EUM_SIG_NIST.der").is_file():
        print(f"skipped: urdos-build; the SGP.26 test certificates are not at {SGP26}")
        return 77
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(parents=True)
    os.environ["TMPDIR"] = str(scratch)
    tempfile.tempdir = str(scratch)
    fx = Fixture(scratch, mkimage)
    test_refusals(fx)
    test_sas_key(fx, host)
    test_whole_build(fx, host)
    test_reproducible(fx)
    test_board_refusals(fx)
    test_wiring(fx, test_rat_encoding(fx))
    test_orders(fx)
    test_hybrid(fx)
    test_hybrid_surfaces(fx)
    test_command_line(fx)
    test_ipae_build(fx, host)
    written = [p for p in scratch.rglob("*") if p.suffix.lower() in (".uf2", ".bin", ".hex")]
    check(not written, "no .uf2, .bin or .hex file written anywhere by this test", str(written))
    print(f"urdos-build: {checks} checks, {failures} failed ({len(REFUSALS)} refusals by clause)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
