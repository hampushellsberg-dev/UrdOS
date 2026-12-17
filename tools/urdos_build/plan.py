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

"""urdos-build: a configuration read whole into a plan, every value held to its clause (tools/urdos_build/config.py).

The sections and their clauses are documented for users in site-docs/configuration/urdos-build.md; the example is
docs/urdos-build.example.toml. Nothing here writes a file: the plan is what build.py turns into the outputs.
"""
from __future__ import annotations

import datetime
import pathlib
import re
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import ipae as ipae_mod
from . import keys as keymod
from . import layout
from .config import (FORMAT, Checker, boolean, choice, fqdn, hex_octets, integer, known_keys)

# ---- clauses, each read whole from the library (Method) ----
C_ISDR_KEYS = "register page UX-12: ISD-R key sets, an UrdOS extension beyond SGP.22 and SGP.32"
C_ISDR = "SGP.22 v2.7 clause 2.4.3: installed and personalised by the EUM, associated with itself"
C_ADDRESSES = "SGP.22 v2.7 clause 5.7.3: both addresses coded as FQDN"
C_DEFAULT_DP = "SGP.22 v2.7 clauses 5.7.3 and 5.7.4"
C_ROOT_DS = "SGP.22 v2.7 clause 5.7.3: rootDsAddress is not OPTIONAL"
C_SAS = "SGP.22 v2.7 clause 5.7.8: sasAcreditationNumber UTF8String (SIZE(0..64))"
C_RAT = "SGP.22 v2.7 clause 2.9.2.1, Table 5"
C_PPR = "SGP.22 v2.7 clause 2.4a.1.1: PprIds ppr1(1), ppr2(2)"
C_OPERATOR = "SGP.22 v2.7 clause 2.4a.1.2: OperatorId mccMnc OCTET STRING (SIZE(3)); clause 2.9.2.1: a nibble 'E' is a wildcard"
C_LTR = "SGP.22 v3.1 clause 4.6.3.1: an initial value set during production"
C_FAULTS = "register page UX-05: 0 to 65534 detected faults, 65535 never"
C_INJECT = "SGP.32 v1.3 clause 3.1.1.2: the port is implementation specific; 0 is none (core/src/ipae.c)"
C_HPSIM_POLL = ("3GPP TS 31.104 v19 clause 8.5: TIMER MANAGEMENT \"with appropriate value\"; register page UX-29: "
                "seconds, 0 or absent one registration and no repeat (core/src/hpsim.c)")
C_DEK = "GP Amendment D v1.1.2 clause 6.1: the card issuer may require the recommendation to be enforced"
C_KVN = "GP CIC v2.1 Tables 4-1 and 4-2"
C_KTYPE = "GPCS v2.3.1 clause 11.1.8, Table 11-16"
C_KUQ = "GPCS v2.3.1 clause 11.1.9, Tables 11-17 and 11-18"
C_KACCESS = "GPCS v2.3.1 clause 11.1.10, Table 11-19"
C_AES = "GPCS v2.3.1 Table 11-16: AES keys of 16, 24 or 32 octets"
C_SD_LCS = "GPCS v2.3.1 clause 11.1.1, Table 11-5"
C_AID = "ISO/IEC 7816-5 via GPCS v2.3.1: an AID of 5 to 16 octets; SGP.02 v4.2 Annex H: none of the eUICC's own"
C_EID = "SGP.02 v4.2 clause 2.2.2; SGP.22 v2.7 clause 4.5.2.1.0.3: digits 1 to 8 within the EUM certificate's name constraints"
C_CI = "SGP.22 v2.7 clause 2.4.2: the eUICC holds PK.CI of each CI it trusts; urdos/platform.h CI_KEYS: four at most"
C_EUM = "register page UX-10: the EUM certificate and key are the user's files, per image"
C_CARD = ("register page UX-93: the card makes its own key pair under the ECASD's EUM key set; "
          "SGP.22 v3.1 clause 2.4.2: a GlobalPlatform mechanism of AES-128 at least for keys of 256 bits")
C_OSKEY = "register pages UX-06 and UX-11: images and orders signed with NIST P-256 (urdos/osupdate.h)"
C_TPCS = "TCA eUICC Profile Package v3.4.1 clause 8.6.3 (PE-SecurityDomain keyList)"
# A432: the key sets a factory reset puts back, as core/include/urdos/osupdate.h counts them (URDOS_OSU_ISDA_SETS_MAX,
# URDOS_OSU_ISDR_SETS_MAX; tests/test_urdos_build.py holds the two to the header): urdos-mkimage refuses an image with
# more (urdos_osu_isda_keep, urdos_osu_isdr_keep), and the builder refuses the plan first.
ISDA_SETS_MAX = 4
ISDR_SETS_MAX = 2
C_SETS = "register page UX-07: the factory's key sets in the carry, URDOS_OSU_ISDA_SETS_MAX and URDOS_OSU_ISDR_SETS_MAX"


def keyset_version(version: int) -> bool:
    """A version core/src/sd.c urdos_sd_keyset_version keeps as a key set: SCP80 '01' to '0F', the DAP's '11', SCP03 '30' to '3F'."""
    return 0x01 <= version <= 0x0F or version == 0x11 or 0x30 <= version <= 0x3F


def sets_refused(c: Checker, where: str, keys: list, most: int, domain: str) -> None:
    versions = sorted({k.version for k in keys if keyset_version(k.version)})
    if len(versions) > most:
        c.refuse(where, f"{len(versions)} key sets ({', '.join(f'{v:02X}' for v in versions)}): the {domain} keeps {most} through a "
                 "factory reset, and the image tool refuses more", C_SETS)
C_NOT_BUILT = "not built on this card"
C_IGNORED = "TCA eUICC Profile Package v3.4.1 clause 8.6.3: keyAccess and keyUsageQualifier ignored for SCP80 and SCP81 keys"

TARGETS = ("pico2", "workstation")
# The optional toolkit applications, by the names of their build options (meson_options.txt; the Pico 2's
# CMake URDOS_SCWS_LOCAL, URDOS_USAT_INTERPRETER, URDOS_ECAT), off in the release. [board] applications names
# those the card is made for: the Pico 2's release firmware carries none of them, and the workstation's
# urdos-mkimage refuses one its build does not carry (its script line `application`, ports/host/provision.c).
APPLICATIONS = {"scws_local": "the SCWS local server", "usat_interpreter": "the USAT Interpreter", "ecat": "the eCAT client"}
C_APPLICATIONS = "register page UX-66: a build option, off in the release"

# urdos/sd.h URDOS_SD_VALUES_MAX: the octets of a key record's components (tests/test_urdos_build_surfaces.py holds it there).
SD_VALUES_MAX = 660
IMPACTS = {"none": 0, "temporary": 1, "permanent": 2}
CURVE_NAMES = {"nist": "secp256r1", "brp": "brainpoolP256r1"}
SD_LIFE_CYCLES = {"selectable": 0x07, "personalized": 0x0F}
KEY_ACCESS = {0x00, 0x01, 0x02, 0xFF}


@dataclass
class KeyComponent:
    type: int
    data: bytes
    mac_length: int | None


@dataclass
class DomainKey:
    version: int
    identifier: int
    components: list[KeyComponent]
    usage: bytes | None
    access: int | None
    counter: bytes | None


@dataclass
class Plan:
    target: str = "pico2"
    layout: layout.Layout = layout.PICO2
    os: dict[str, Any] = field(default_factory=dict)
    os_keys: dict[str, Any] = field(default_factory=dict)
    identity: dict[str, Any] = field(default_factory=dict)
    ci: list[x509.Certificate] = field(default_factory=list)
    isd_r: dict[str, bytes] = field(default_factory=dict)      # identity-folder files the ISD-R's values become
    isd_a: dict[str, bytes] = field(default_factory=dict)      # identity-folder files of the ISD-A
    isd_a_keys: list[DomainKey] = field(default_factory=list)  # the ISD-A's key lines (owner=isda)
    isd_r_keys: list[DomainKey] = field(default_factory=list)  # the ISD-R's (owner=isdr, an extension)
    profile: dict[str, Any] = field(default_factory=dict)
    hpsim: dict[str, bytes] = field(default_factory=dict)      # identity-folder files of the HPSIM
    seed: bytes | None = None
    profile_slots: int = 16
    applications: list[str] = field(default_factory=list)      # optional toolkit applications asked for
    shown: list[str] = field(default_factory=list)             # what inspect prints: never a key value


# ---- [os] ----

def version_text(c: Checker, where: str, value: Any) -> bytes | None:
    if not isinstance(value, str) or not re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}", value) or any(int(p) > 255 for p in value.split(".")):
        c.refuse(where, "is no version of three numbers 0 to 255", "urdos/osupdate.h: major, minor, revision, an octet each")
        return None
    return bytes(int(p) for p in value.split("."))


def read_os(c: Checker, plan: Plan, table: Any) -> None:
    t = known_keys(c, "os", table, {"version", "sgp22", "rollback", "impact", "reboots", "payload", "boot_elf", "keys"})
    o: dict[str, Any] = {}
    o["version"] = version_text(c, "os.version", t.get("version"))
    o["sgp22"] = version_text(c, "os.sgp22", t.get("sgp22", "2.7.0"))
    # A rollback floor in every signed image; the boot code refuses one below its floor.
    o["rollback"] = integer(c, "os.rollback", t.get("rollback"), 0, 0xFFFFFFFF, "register page UX-07; urdos/osupdate.h octets 24 to 27")
    o["impact"] = choice(c, "os.impact", t.get("impact", "temporary"), IMPACTS, "SGP.21 v3.1 clause 4.15.1 Table 40, INFOOS4")
    o["reboots"] = integer(c, "os.reboots", t.get("reboots", 1), 0, 255, "SGP.21 v3.1 clause 4.15.1 Table 40, INFOOS5")
    o["payload"] = c.path("os.payload", t.get("payload"), "urdos/osupdate.h: the firmware as it lies in a slot, the user's build")
    if o["payload"] is not None:
        size = o["payload"].stat().st_size
        if size == 0 or size > plan.layout.capacity:
            c.refuse("os.payload", f"is {size} octets, not 1 to {plan.layout.capacity}", "register page UX-06: a slot's payload")
    if plan.target == "pico2":
        o["boot_elf"] = c.path("os.boot_elf", t.get("boot_elf"), "tools/uf2.py --os-update: the boot code's ELF, the user's build")
    elif "boot_elf" in t:
        c.refuse("os.boot_elf", "is for the board's file; the workstation's region has no boot code", "ports/host/osu_host.h")
    plan.os = o
    read_os_keys(c, plan, t.get("keys", {}))


def read_os_keys(c: Checker, plan: Plan, table: Any) -> None:
    """The two key tiers: the root key (offline: rotations and recovery) and the operational key it
    authorises (the rest). Each a PEM file given, or made by the tool at that path when `make` is true."""
    t = known_keys(c, "os.keys", table, {"operational", "operational_passphrase_file", "operational_index", "root",
                                         "root_passphrase_file", "root_index", "make", "boot_keys", "operational_ml", "root_ml"})
    k: dict[str, Any] = {"make": boolean(c, "os.keys.make", t.get("make", False), C_OSKEY)}
    for tier in ("operational", "root"):
        value = t.get(tier)
        if value is None:
            if tier == "operational":
                c.refuse("os.keys.operational", "is missing: every image and order is signed", C_OSKEY)
            continue
        if not isinstance(value, str) or not value:
            c.refuse(f"os.keys.{tier}", "is no file name", C_OSKEY)
            continue
        p = pathlib.Path(value).expanduser()
        p = p if p.is_absolute() else c.base / p
        secret_file = t.get(f"{tier}_passphrase_file")
        secret = c.path(f"os.keys.{tier}_passphrase_file", secret_file, "site-docs/configuration/urdos-build.md [os.keys]") if secret_file is not None else None
        k[tier] = {"path": p, "passphrase_file": secret, "index": integer(c, f"os.keys.{tier}_index", t.get(f"{tier}_index", 0 if tier == "operational" else 1),
                                                                             0, 3, "urdos/osupdate.h URDOS_OSU_KEYS_MAX")}
        if not p.is_file() and not k["make"]:
            c.refuse(f"os.keys.{tier}", f"names no file ({p}); set make = true to have the tool make it", C_OSKEY)
        elif p.is_file():
            try:
                key = keymod.load(p, "secp256r1", keymod.passphrase(secret))
                k[tier]["point"] = keymod.point(key)
            except (keymod.KeyProblem, OSError) as error:
                c.refuse(f"os.keys.{tier}", str(error), C_OSKEY)
    # An ML-DSA key file beside each tier's (os_image.py ml-keygen --test): images and
    # orders of format 2, signed with ECDSA and ML-DSA both; every tier has one or none has.
    for tier in ("operational", "root"):
        value = t.get(f"{tier}_ml")
        if value is None or tier not in k:
            continue
        p = pathlib.Path(str(value)).expanduser()
        p = p if p.is_absolute() else c.base / p
        if not p.is_file():
            c.refuse(f"os.keys.{tier}_ml", f"names no file ({p}): make it with `os_image.py ml-keygen --test`", "register page UX-13")
            continue
        try:
            from . import orders as ordersmod
            k[tier]["ml_path"] = p
            k[tier]["ml"] = ordersmod.os_image.ml_public(str(p))
        except ValueError as error:
            c.refuse(f"os.keys.{tier}_ml", str(error), "register page UX-13")
    if len({("ml_path" in k[tier]) for tier in ("operational", "root") if tier in k}) > 1:
        c.refuse("os.keys.operational_ml", "and root_ml go together: a hybrid boot code holds both tiers' ML-DSA halves",
                 "register page UX-13")
    if "root" in k and "operational" in k and k["root"].get("index") == k["operational"].get("index"):
        c.refuse("os.keys.root_index", "is the operational key's index: the two tiers are two keys of the boot code",
                 "register page UX-11")
    points = t.get("boot_keys")
    if points is not None:
        if not isinstance(points, list) or not 1 <= len(points) <= 4:
            c.refuse("os.keys.boot_keys", "is no list of one to four public points", "urdos/osupdate.h URDOS_OSU_KEYS_MAX")
        else:
            k["boot_keys"] = [hex_octets(c, f"os.keys.boot_keys[{i}]", p, (65,), "SEC 1: an uncompressed NIST P-256 point, '04' X Y")
                              for i, p in enumerate(points)]
    plan.os_keys = k


# ---- [identity] and the CIs ----

def read_identity(c: Checker, plan: Plan, table: Any) -> None:
    t = known_keys(c, "identity", table, {"form", "number", "iin", "nist", "brp", "ci", "eid", "ecasd"})
    form = choice(c, "identity.form", t.get("form", "make"), ("make", "import", "card"),
                  "register page UX-10: a chain the tool signs with the user's EUM key, or the user's own; register page UX-93: "
                  "the card's own key pair, certified after the build")
    ident: dict[str, Any] = {"form": form, "curves": {}}
    # The ECASD's EUM key set (core/include/urdos/ecasd.h): SCP03, a key version '30' to '3F', ENC, MAC and DEK of one length.
    if "ecasd" in t:
        e = known_keys(c, "identity.ecasd", t["ecasd"], {"key_version", "enc", "mac", "dek"})
        kvn = hex_octets(c, "identity.ecasd.key_version", e.get("key_version", "30"), (1,), C_KVN)
        if kvn is not None and not 0x30 <= kvn[0] <= 0x3F:
            c.refuse("identity.ecasd.key_version", "is not '30' to '3F' (SCP03)", C_KVN)
            kvn = None
        keys = [hex_octets(c, f"identity.ecasd.{name}", e.get(name), (16, 24, 32), C_AES) for name in ("enc", "mac", "dek")]
        if all(k is not None for k in keys) and len({len(k) for k in keys}) != 1:  # type: ignore[arg-type]
            c.refuse("identity.ecasd", "has keys of different lengths: one SCP03 key set", C_AES)
        elif kvn is not None and all(k is not None for k in keys):
            ident["ecasd_keys"] = bytes([1, kvn[0], len(keys[0])]) + b"".join(keys)  # type: ignore[arg-type,operator]
    elif form == "card":
        c.refuse("identity.ecasd", "is required with form = \"card\": the card makes its key pair in a session of the ECASD's key set", C_CARD)
    if form in ("make", "card"):
        ident["number"] = integer(c, "identity.number", t.get("number"), 0, 10**12 - 1, "SGP.02 v4.2 clause 2.2.2: digits 19 to 30")
        if "eid" in t:
            c.refuse("identity.eid", "is made from the EUM's IIN and identity.number", C_EID)
        if "iin" in t and (not isinstance(t["iin"], str) or not re.fullmatch(r"\d{8}", t["iin"])):
            c.refuse("identity.iin", "is not 8 digits", C_EID)
        ident["iin"] = t.get("iin")
    else:
        for name in ("number", "iin", "eid"):
            if name in t:
                c.refuse(f"identity.{name}", "is the imported certificates' own", C_EID)
    allowed = ({"eum_cert", "eum_key", "eum_key_passphrase_file"} if form == "make" else {"eum_cert"} if form == "card"
               else {"eum_cert", "euicc_cert", "euicc_key", "euicc_key_passphrase_file"})
    for curve in ("nist", "brp"):
        if curve not in t:
            continue
        sub = known_keys(c, f"identity.{curve}", t[curve], allowed)
        files = {name: c.path(f"identity.{curve}.{name}", sub.get(name), C_EUM) for name in sorted(allowed - {"eum_key_passphrase_file", "euicc_key_passphrase_file"})}
        if form != "card":
            secret_name = "eum_key_passphrase_file" if form == "make" else "euicc_key_passphrase_file"
            files[secret_name] = c.path(f"identity.{curve}.{secret_name}", sub[secret_name]) if secret_name in sub else None
        ident["curves"][curve] = files
    if form is not None and not ident["curves"]:
        c.refuse("identity", "names no curve: [identity.nist] or [identity.brp] with the EUM certificate"
                 + (" and key" if form == "make" else "" if form == "card" else " and the eUICC's certificate and key"), C_EUM)
    plan.identity = ident
    ci = t.get("ci")
    if not isinstance(ci, list) or not 1 <= len(ci) <= 4:
        c.refuse("identity.ci", "is no list of one to four CI certificate files", C_CI)
    else:
        for i, value in enumerate(ci):
            p = c.path(f"identity.ci[{i}]", value, C_CI)
            if p is not None:
                try:
                    plan.ci.append(load_certificate(p))
                except ValueError:
                    c.refuse(f"identity.ci[{i}]", "is no X.509 certificate", C_CI)


def load_certificate(path: pathlib.Path) -> x509.Certificate:
    data = path.read_bytes()
    return x509.load_pem_x509_certificate(data) if data.lstrip().startswith(b"-----") else x509.load_der_x509_certificate(data)


# ---- [isd_r] ----

# ports/host/slot.c ISD_A_DEFAULT_AID: an unregistered proprietary AID (ISO/IEC 7816-5 category 'F').
ISD_A_DEFAULT_AID = "F05572644F5349534441"
# SGP.02 v4.2 clause 2.2.3 and Annex H: the eUICC's own domains, 'A0 00 00 05 59 10 10 FF FF FF FF 89' then a code and '00'.
EUICC_AID_HEAD = bytes.fromhex("A0000005591010FFFFFFFF89")
ISDR_FIXED = ("aid", "privileges", "life_cycle", "install_parameters", "sd_parameters", "associated")


def read_isd_r(c: Checker, plan: Plan, table: Any, isdr_keys_card_pending: bool = False) -> None:
    t = known_keys(c, "isd_r", table, {"default_smdp_address", "root_smds_address", "sas_accreditation_number", "rat",
                                       "lower_time_reference", "fault_limit", "eim_inject_port", "eim_tls_crls",
                                       "key_dek_policy", "keys", "eim", "ipae", "mep_mode", "notifications"} | set(ISDR_FIXED))
    files: dict[str, bytes] = {}
    for name in ISDR_FIXED:
        if name in t:
            c.refuse(f"isd_r.{name}", "is fixed by the specification and not configurable (only the ISD-R's key sets are)",
                     C_ISDR + "; register page UX-10")
    if "default_smdp_address" in t:
        value = fqdn(c, "isd_r.default_smdp_address", t["default_smdp_address"], C_DEFAULT_DP)
        if value is not None:
            files["default_dp_address"] = value.encode("ascii")
    value = fqdn(c, "isd_r.root_smds_address", t.get("root_smds_address"), C_ROOT_DS)
    if value is not None:
        files["root_ds_address"] = value.encode("ascii")
    if "sas_accreditation_number" in t:
        sas = t["sas_accreditation_number"]
        if not isinstance(sas, str) or len(sas) > 64 or len(sas.encode("utf-8")) > 64:
            c.refuse("isd_r.sas_accreditation_number", "is no text of at most 64 characters in 64 octets", C_SAS)
        elif sas:
            files["sas"] = sas.encode("utf-8")
    if "rat" in t:
        rat = read_rat(c, t["rat"])
        if rat is not None:
            files["rat"] = rat
    if "lower_time_reference" in t:
        ltr = t["lower_time_reference"]
        try:
            when = datetime.datetime.strptime(ltr, "%Y%m%d%H%M%S") if isinstance(ltr, str) and len(ltr) == 14 else None
        except ValueError:
            when = None
        if when is None:
            c.refuse("isd_r.lower_time_reference", "is no time YYYYMMDDHHMMSS", C_LTR)
        else:
            files["lower_time_reference"] = int(ltr).to_bytes(8, "big")
    if "fault_limit" in t:
        limit = integer(c, "isd_r.fault_limit", t["fault_limit"], 0, 65535, C_FAULTS)
        if limit is not None:
            files["fault_limit"] = limit.to_bytes(2, "big")
    if "eim_inject_port" in t:
        port = integer(c, "isd_r.eim_inject_port", t["eim_inject_port"], 0, 65535, C_INJECT)
        if port:
            files["eim_inject_port"] = port.to_bytes(2, "big")
    if "eim_tls_crls" in t:
        crls = b""
        for i, value in enumerate(t["eim_tls_crls"] if isinstance(t["eim_tls_crls"], list) else [None]):
            p = c.path(f"isd_r.eim_tls_crls[{i}]", value, "SGP.32 v1.3 clause 2.7.3; RFC 5280 clause 5.1")
            if p is None:
                continue
            try:
                data = p.read_bytes()
                crl = x509.load_pem_x509_crl(data) if data.lstrip().startswith(b"-----") else x509.load_der_x509_crl(data)
                crls += crl.public_bytes(serialization.Encoding.DER)
            except ValueError:
                c.refuse(f"isd_r.eim_tls_crls[{i}]", "is no CertificateList", "RFC 5280 clause 5.1")
        if len(crls) > 1024:
            c.refuse("isd_r.eim_tls_crls", f"are {len(crls)} octets together, the card keeps 1024", "urdos/platform.h EIM_TLS_CRL")
        elif crls:
            files["eim_tls_crl.der"] = crls
    if "key_dek_policy" in t:
        policy = choice(c, "isd_r.key_dek_policy", t["key_dek_policy"], {"enforced": 1, "not enforced": 0}, C_DEK)
        if policy == 1:
            files["key_dek_policy"] = b"\x01"
    # Values the specifications leave to the issuer that this card has no place for yet: refused as not built,
    # never dropped. The initial eIM configuration, made by AddInitialEim's own code (tools/urdos_build/ipae.py).
    if "eim" in t:
        made = ipae_mod.read_eim(c, t["eim"], plan.ci)
        if made is not None:
            files["eim_initial.der"] = made
    if "ipae" in t:
        c.refuse("isd_r.ipae", "is the section [ipae] at the top", "docs/urdos-build.md [ipae]")
    for name, clause in (("mep_mode", "register page UX-10: the MEP mode is this card's build's"),
                         ("notifications", "SGP.22 v2.7 clause 3.5, Notifications")):
        if name in t:
            c.refuse(f"isd_r.{name}", "has no place in the image on this card yet", clause, kind="not built")
    if "keys" in t:
        # Key sets of the ISD-R, an UrdOS extension beyond SGP.22 and SGP.32 (which give the ISD-R none),
        # selected per image by this section; SCP80, SCP81 and SCP03 sets in PE-SecurityDomain's fields.
        plan.isd_r_keys = read_domain_keys(c, "isd_r.keys", t["keys"])
        sets_refused(c, "isd_r.keys", plan.isd_r_keys, ISDR_SETS_MAX, "ISD-R")
        for i, k in enumerate(plan.isd_r_keys):
            if not (0x01 <= k.version <= 0x0F or 0x30 <= k.version <= 0x3F or 0x40 <= k.version <= 0x4F):
                c.refuse(f"isd_r.keys[{i}].key_version", f"'{k.version:02X}' is no SCP80, SCP81 or SCP03 key version: the ISD-R "
                         "extension takes those sets alone", C_ISDR_KEYS)
            # urdos-mkimage's isdr_line_refused takes no keyUsageQualifier on any key of the ISD-R;
            # the builder refuses it first, so that a checked plan is one the image tool takes.
            if k.usage is not None:
                c.refuse(f"isd_r.keys[{i}].key_usage_qualifier", "a key of the ISD-R carries no keyUsageQualifier", C_ISDR_KEYS)
        if not isdr_keys_card_pending:
            c.refuse("isd_r.keys", "the image tool stores them and the builder does not yet read them back "
                     "from the card; build with the flag --isdr-keys-card-pending to accept that",
                     C_ISDR_KEYS, kind="not built")
    plan.isd_r = files


def read_rat(c: Checker, value: Any) -> bytes | None:
    """The RAT as a list of PPARs: { pprs = ["ppr1", "ppr2"], operators = [{ mcc_mnc = "EEEEEE", gid1 = "", gid2 = "" }],
    consent_required = true }, encoded as SGP.22 v2.7's ProfilePolicyAuthorisationRule one after the other (urdos/rat.h);
    an empty list forbids every PPR (clause 2.9.2.2)."""
    if not isinstance(value, list):
        c.refuse("isd_r.rat", "is no list of PPARs", C_RAT)
        return None
    out = b""
    for i, ppar in enumerate(value):
        where = f"isd_r.rat[{i}]"
        t = known_keys(c, where, ppar, {"pprs", "operators", "consent_required"})
        pprs = t.get("pprs")
        bits = 0
        if not isinstance(pprs, list) or not pprs or any(p not in ("ppr1", "ppr2") for p in pprs) or len(set(pprs)) != len(pprs):
            c.refuse(f"{where}.pprs", "is no list of ppr1 and ppr2, each once", C_PPR)
        else:
            for p in pprs:
                bits |= 0x40 if p == "ppr1" else 0x20
        operators = t.get("operators")
        ops = b""
        if not isinstance(operators, list) or not operators:
            c.refuse(f"{where}.operators", "is no list of one or more OperatorIds", C_RAT)
        else:
            for j, op in enumerate(operators):
                ow = f"{where}.operators[{j}]"
                o = known_keys(c, ow, op, {"mcc_mnc", "gid1", "gid2"})
                mcc = o.get("mcc_mnc")
                if not isinstance(mcc, str) or not re.fullmatch(r"[0-9A-Fa-f]{6}", mcc) or any(ch not in "0123456789EeFf" for ch in mcc):
                    c.refuse(f"{ow}.mcc_mnc", "is not 3 octets of BCD digits, 'E' (wildcard) or 'F' (filler)", C_OPERATOR)
                    continue
                body = b"\x80\x03" + bytes.fromhex(mcc)
                for tag, name in ((0x81, "gid1"), (0x82, "gid2")):
                    if name in o:
                        g = hex_octets(c, f"{ow}.{name}", o[name], range(0, 128), C_OPERATOR + "; an empty value is a wildcard")
                        if g is not None:
                            body += bytes([tag]) + der_len(len(g)) + g
                ops += b"\x30" + der_len(len(body)) + body
        consent = boolean(c, f"{where}.consent_required", t.get("consent_required"), C_RAT)
        flags = b"\x82" + named_bits(0x80 if consent else 0)
        body = b"\x80" + named_bits(bits) + b"\xA1" + der_len(len(ops)) + ops + flags
        out += b"\x30" + der_len(len(body)) + body
    if len(out) > 512:
        c.refuse("isd_r.rat", f"encodes to {len(out)} octets, the card keeps 512", "urdos/platform.h RAT, urdos/rat.h")
        return None
    return out


def named_bits(octet: int) -> bytes:
    """A one-octet named BIT STRING's length and contents in DER: trailing 0 bits removed (X.690 clause 11.2.2), so no
    bit set is '01 00' (pprFlags without consentRequired), ppr1 alone '02 06 40', ppr1 and ppr2 '02 05 60'."""
    if octet == 0:
        return b"\x01\x00"
    unused = (octet & -octet).bit_length() - 1
    return bytes([2, unused, octet])


def der_len(n: int) -> bytes:
    return bytes([n]) if n < 0x80 else (bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF]))


# ---- domain key sets, as PE-SecurityDomain gives them ----

def read_domain_keys(c: Checker, where: str, value: Any) -> list[DomainKey]:
    """[[<domain>.keys]] as PE-SecurityDomain's KeyObject (TCA v3.4.1 clause 8.6.3): key_version, key_identifier,
    key_usage_qualifier, key_access, counter, [[...components]] with type, data, mac_length; held to the key versions and
    identifiers of CIC v2.1 Tables 4-1 and 4-2, the key types of Table 11-16 and the access of Table 11-19."""
    out: list[DomainKey] = []
    if not isinstance(value, list):
        c.refuse(where, "is no list of keys", C_TPCS)
        return out
    seen: set[tuple[int, int]] = set()
    for i, key in enumerate(value):
        w = f"{where}[{i}]"
        t = known_keys(c, w, key, {"key_version", "key_identifier", "key_usage_qualifier", "key_access", "counter", "components"})
        kvn = hex_octets(c, f"{w}.key_version", t.get("key_version"), (1,), C_KVN)
        kid = hex_octets(c, f"{w}.key_identifier", t.get("key_identifier"), (1,), C_KVN)
        if kvn is None or kid is None:
            continue
        v, k = kvn[0], kid[0]
        if (v, k) in seen:
            c.refuse(w, f"key {k:02X} of version {v:02X} is given twice", C_TPCS + ": each key listed only once")
        seen.add((v, k))
        ranges = ((0x01, 0x0F, 1, 3, "SCP80"), (0x18, 0x1F, 1, 0x7F, "SCP11"), (0x30, 0x3F, 1, 3, "SCP03"),
                  (0x40, 0x4F, 1, 0x7F, "SCP81"), (0x70, 0x71, 1, 1, "token or receipt"), (0x73, 0x73, 1, 1, "DAP"),
                  (0x75, 0x75, 1, 1, "ciphered load file"), (0x11, 0x11, 1, 3, "DAP of TS 102 226"))
        kind = next((r for r in ranges if r[0] <= v <= r[1]), None)
        if kind is None:
            c.refuse(f"{w}.key_version", f"'{v:02X}' is in no range of the key versions this card keeps (SCP80 '01'-'0F', "
                     "SCP11 '18'-'1F', SCP03 '30'-'3F', SCP81 '40'-'4F', '70', '71', '73', '75', '11')", C_KVN)
            continue
        if not kind[2] <= k <= kind[3]:
            c.refuse(f"{w}.key_identifier", f"'{k:02X}' is not '{kind[2]:02X}' to '{kind[3]:02X}' for {kind[4]}", C_KVN)
        usage = None
        if "key_usage_qualifier" in t:
            usage = hex_octets(c, f"{w}.key_usage_qualifier", t["key_usage_qualifier"], (1, 2), C_KUQ)
            if usage is not None and kind[4] in ("SCP80", "SCP81"):
                c.refuse(f"{w}.key_usage_qualifier", f"is ignored for {kind[4]}'s keys, which the card keeps without it", C_IGNORED)
                usage = None
        access = None
        if "key_access" in t:
            a = hex_octets(c, f"{w}.key_access", t["key_access"], (1,), C_KACCESS)
            if a is not None:
                if a[0] not in KEY_ACCESS:
                    c.refuse(f"{w}.key_access", f"'{a[0]:02X}' is RFU or proprietary: '00', '01', '02' or 'FF'", C_KACCESS)
                elif kind[4] in ("SCP80", "SCP81"):
                    c.refuse(f"{w}.key_access", f"is ignored for {kind[4]}'s keys, which the card keeps without it", C_IGNORED)
                else:
                    access = a[0]
        counter = None
        if "counter" in t:
            counter = hex_octets(c, f"{w}.counter", t["counter"], (5,), "TS 102 225 v19 clause 5.1: CNTR, 5 octets")
            if counter is not None and kind[4] != "SCP80":
                c.refuse(f"{w}.counter", "this card keeps a set's initial counter for SCP80 alone; SCP02's and SCP03's start at "
                         "their default", "TCA eUICC Profile Package v3.4.1 clause 8.6.3: keyCounterValue, its NOTE", kind="not built")
        comps: list[KeyComponent] = []
        parts = t.get("components")
        if not isinstance(parts, list) or not parts:
            c.refuse(f"{w}.components", "is no list of one or more components", C_TPCS)
            continue
        for j, part in enumerate(parts):
            pw = f"{w}.components[{j}]"
            p = known_keys(c, pw, part, {"type", "data", "mac_length"})
            ktype = hex_octets(c, f"{pw}.type", p.get("type"), (1,), C_KTYPE)
            # A key's components are kept in URDOS_SD_VALUES_MAX (660) octets of its record (urdos/sd.h);
            # urdos-mkimage refuses more, so the builder holds a component and their sum to the same room.
            data = hex_octets(c, f"{pw}.data", p.get("data"), range(1, SD_VALUES_MAX + 1), C_KTYPE)
            mac = None
            if "mac_length" in p:
                mac = integer(c, f"{pw}.mac_length", p["mac_length"], 4, 8, "TS 102 225 v19 clause 5.1.3.1: a checksum of 32 or 64 bits")
                if mac not in (None, 4, 8):
                    c.refuse(f"{pw}.mac_length", "is not 4 or 8", "TS 102 225 v19 clause 5.1.3.1")
                elif not (kind[4] == "SCP80" and k == 2):
                    c.refuse(f"{pw}.mac_length", "is an AES KID key's alone (SCP80, key '02')",
                             "TCA eUICC Profile Package v3.4.1 clause 8.6.3: macLength ignored for other key types")
            if ktype is None or data is None:
                continue
            if ktype[0] == 0x80 or 0x81 <= ktype[0] <= 0x84 or ktype[0] in (0x90, 0x91):
                c.refuse(f"{pw}.type", f"'{ktype[0]:02X}' is DES (deprecated) or reserved for historical reasons", C_KTYPE)
            elif ktype[0] < 0x80:
                c.refuse(f"{pw}.type", f"'{ktype[0]:02X}' is reserved for private use", C_KTYPE)
            elif ktype[0] == 0x88 and len(data) not in (16, 24, 32):
                c.refuse(f"{pw}.data", f"is {len(data)} octets, not an AES key of 16, 24 or 32", C_AES)
            if kind[4] in ("SCP03", "SCP80") and ktype[0] != 0x88:
                c.refuse(f"{pw}.type", f"'{ktype[0]:02X}' is not AES, the only type of {kind[4]}'s key sets on this card",
                         "GP Amendment D v1.1.2 Table 6-1; core/src/pkg_sd.c key_ends", kind="refused")
            if any(x.type == ktype[0] for x in comps):
                c.refuse(f"{pw}.type", f"'{ktype[0]:02X}' is given twice in one key", C_TPCS + ": each keyComponent once per key")
            comps.append(KeyComponent(ktype[0], data, mac))
        if sum(len(x.data) for x in comps) > SD_VALUES_MAX:
            c.refuse(f"{w}.components", f"are {sum(len(x.data) for x in comps)} octets together, the card keeps a key's "
                     f"components in {SD_VALUES_MAX}", "urdos/sd.h URDOS_SD_VALUES_MAX")
        if kind[4] in ("SCP03", "SCP80", "DAP of TS 102 226") and len(comps) != 1:
            c.refuse(f"{w}.components", f"has {len(comps)} components: a key of {kind[4]} is one", C_TPCS)
        out.append(DomainKey(v, k, comps, usage, access, counter))
    return out


# ---- [isd_a] ----

def read_isd_a(c: Checker, plan: Plan, table: Any) -> None:
    """The ISD-A, this card's own domain, set as any security domain is: its AID, privileges, life cycle
    and key sets as a PE-SecurityDomain sets them; what the card's own checks refuse fails the build."""
    t = known_keys(c, "isd_a", table, {"aid", "privileges", "life_cycle", "keys", "install_parameters", "sd_parameters"})
    files: dict[str, bytes] = {}
    aid = hex_octets(c, "isd_a.aid", t.get("aid", ISD_A_DEFAULT_AID), range(5, 17), C_AID)
    if aid is not None:
        if len(aid) == 16 and aid[:12] == EUICC_AID_HEAD:
            c.refuse("isd_a.aid", "is one of the eUICC's own domains' AIDs", C_AID)
        files["isd_a_aid"] = aid
    if "privileges" in t:
        p = hex_octets(c, "isd_a.privileges", t["privileges"], (3,), "GPCS v2.3.1 clause 11.1.2, Tables 11-7 to 11-9")
        if p is not None:
            if not p[0] & 0x80:
                c.refuse("isd_a.privileges", "lacks Security Domain (byte 1 b8)", "GPCS v2.3.1 Table 11-7")
            files["isd_a_privileges"] = p
    if "life_cycle" in t:
        lcs = choice(c, "isd_a.life_cycle", t["life_cycle"], SD_LIFE_CYCLES, C_SD_LCS)
        if lcs is not None:
            files["isd_a_lcs"] = bytes([lcs])
    for name in ("install_parameters", "sd_parameters"):
        if name in t:
            c.refuse(f"isd_a.{name}", "has no place in the image on this card yet",
                     "GPCS v2.3.1 clause 11.5.2.3; TCA eUICC Profile Package v3.4.1 clause 8.6.3", kind="not built")
    plan.isd_a_keys = read_domain_keys(c, "isd_a.keys", t.get("keys", []))
    sets_refused(c, "isd_a.keys", plan.isd_a_keys, ISDA_SETS_MAX, "ISD-A")
    plan.isd_a = files


# ---- [profile] and [store] ----

def read_profile(c: Checker, plan: Plan, table: Any) -> None:
    """Use case 5: the profile the card starts with, enabled, from a profile package (through
    tools/upp2prov.py and pySim) or from a provisioning script; the card's platform needs one in its slot 0."""
    t = known_keys(c, "profile", table, {"package", "script"})
    if ("package" in t) == ("script" in t):
        c.refuse("profile", "names neither or both of package and script", "ports/host/mkimage.c: a card is made with its profile")
        return
    name = "package" if "package" in t else "script"
    plan.profile = {name: c.path(f"profile.{name}", t[name])}


def read_store(c: Checker, plan: Plan, table: Any) -> None:
    t = known_keys(c, "store", table, {"seed_file", "profile_slots"})
    # The platform's profile slot count per image, default 16, passed to urdos-mkimage --slots. 2 to 64,
    # urdos-mkimage's range (ports/host/slot.h HOST_PLATFORM_SLOTS_MAX): the default file system takes
    # the last slot, so one slot is no room for a profile, and the store's header would take up to 255
    # but no image of more than 64 is made or tested (tests/test_store_fill.py refuses 1 and 65).
    plan.profile_slots = integer(c, "store.profile_slots", t.get("profile_slots", 16), 2, 64, "register page UX-10") or 16
    if "seed_file" in t:
        p = c.path("store.seed_file", t["seed_file"], "urdos/random.h: the card's seed, 32 octets")
        if p is not None:
            seed = p.read_bytes()
            if len(seed) != 32 or len(set(seed)) == 1:
                c.refuse("store.seed_file", "is not 32 octets of which not all are the same", "ports/host/provision.c op_seed")
            else:
                plan.seed = seed


# ---- [board] applications ----

def read_applications(c: Checker, plan: Plan, value: Any) -> None:
    """The optional toolkit applications the card is made for. Each is named once and is one of APPLICATIONS;
    the Pico 2's release firmware carries none (not built), the workstation's are held by urdos-mkimage."""
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        c.refuse("board.applications", "is no list of names", C_APPLICATIONS)
        return
    for i, name in enumerate(value):
        where = f"board.applications[{i}]"
        if name not in APPLICATIONS:
            c.refuse(where, f"{name!r} is none of {', '.join(sorted(APPLICATIONS))}", C_APPLICATIONS)
        elif name in value[:i]:
            c.refuse(where, f"{name!r} is named twice", C_APPLICATIONS)
        elif plan.target == "pico2":
            c.refuse(where, f"the Pico 2's release firmware does not carry {APPLICATIONS[name]}", C_APPLICATIONS, "not built")
        else:
            plan.applications.append(name)


# ---- [hpsim] ----

def read_hpsim(c: Checker, plan: Plan, table: Any) -> None:
    """The HPSIM's poll interval (TS 31.104 clause 8.5), a platform item of its own ('706C',
    HPSIM_POLL_INTERVAL), set in the image; absent, one registration and no repeat."""
    t = known_keys(c, "hpsim", table, {"poll_interval"})
    if "poll_interval" in t:
        seconds = integer(c, "hpsim.poll_interval", t["poll_interval"], 0, 0xFFFFFFFF, C_HPSIM_POLL)
        if seconds is not None:
            plan.hpsim["hpsim_poll_interval"] = seconds.to_bytes(4, "big")


def read(config: dict[str, Any], c: Checker, *, isdr_keys_card_pending: bool = False) -> Plan:
    """The configuration read whole; `isdr_keys_card_pending` accepts [[isd_r.keys]] (urdos-mkimage
    stores them in the ISD-R's record; the flag stays until the builder reads them back)."""
    plan = Plan()
    known_keys(c, "", config, {"format", "board", "os", "identity", "isd_r", "isd_a", "profile", "store", "ipae", "hpsim"})
    if config.get("format") != FORMAT:
        c.refuse("format", f"is not {FORMAT}", "site-docs/configuration/urdos-build.md")
    board = known_keys(c, "board", config.get("board", {}), {"target", "applications"})
    plan.target = choice(c, "board.target", board.get("target", "pico2"), TARGETS, "tools/os_image.py TARGETS") or "pico2"
    plan.layout = layout.LAYOUTS[plan.target]
    read_applications(c, plan, board.get("applications", []))
    read_os(c, plan, config.get("os", {}))
    read_identity(c, plan, config.get("identity", {}))
    read_isd_r(c, plan, config.get("isd_r", {}), isdr_keys_card_pending)
    # The IPAe's settings as the card is made with them (tools/urdos_build/ipae.py).
    if "ipae" in config:
        settings = ipae_mod.read_ipae(c, config["ipae"])
        if settings is not None:
            plan.isd_r["ipae_settings"] = settings
    if "isd_a" in config:
        read_isd_a(c, plan, config["isd_a"])
    read_profile(c, plan, config.get("profile", {}))
    read_store(c, plan, config.get("store", {}))
    if "hpsim" in config:
        read_hpsim(c, plan, config["hpsim"])
    return plan
