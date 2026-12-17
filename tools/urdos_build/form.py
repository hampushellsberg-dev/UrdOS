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

"""urdos-build: the fields the window shows for a configuration, under the names the standards give them.

Each section of the window is a list of fields, each with the place in the configuration it fills, its kind, its label and
what to write there. The label is the name the value has where it is specified (SGP.32 v1.3 EimConfigurationData, SGP.22 v2.7
clauses 2.4a.1 and 5.7, TCA eUICC Profile Package KeyObject, SGP.21 v3.1 Table 40, GPCS); a setting of UrdOS's own has a plain one. Nothing here judges a value: what the window is told about a value comes from plan.py and ipae.py, and
the choices, the ranges and the defaults that those name are taken from them. tests/test_urdos_build_form.py holds the
fields to the keys plan.py and ipae.py take, table by table, and each default shown to the plan a configuration without
the key gives.

The kinds: text, number, secret (a text the window covers), flag (true or false), choice (one of a few), set (a list of
some of a few), file, files (a list), texts (a list), group (a table of fields) and list (a list of tables). A field may
have: `default`, what the card has when the key is left out; `hint`, an example; `when`, the fields and values it is for;
`unless`, a field that takes its place. A field that has a value in the file is always shown.
"""
from __future__ import annotations

from typing import Any

from . import ipae, plan

NEW = """format = 1

[board]
target = "workstation"

[os]
version = "1.0.0"
rollback = 1

[os.keys]
make = true

[identity]
form = "make"
number = 1

[identity.nist]

[isd_r]

[profile]
"""

# Keys the reader names only to refuse them, with the reason: no field.
NO_FIELD = {
    "format": "always 1, written by the window",
    "identity.eid": "always refused: made from the EUM's IIN and the number",
    "isd_r.ipae": "refused: the section [ipae] has them",
    "isd_r.mep_mode": "not built on this card",
    "isd_r.notifications": "not built on this card",
    "isd_r.keys[].key_usage_qualifier": "always refused: a key of the ISD-R carries none",
    "isd_a.install_parameters": "not built on this card",
    "isd_a.sd_parameters": "not built on this card",
    **{f"isd_r.{name}": "fixed by the specification" for name in plan.ISDR_FIXED},
}


def field(key: str, kind: str, label: str, help: str = "", **more: Any) -> dict[str, Any]:  # noqa: A002
    return {"key": key, "kind": kind, "label": label, "help": help, **more}


def options(*pairs: tuple[str, str]) -> list[dict[str, str]]:
    return [{"value": value, "label": label} for value, label in pairs]


def key_list(where: str, label: str, help: str, usage: bool) -> dict[str, Any]:  # noqa: A002
    def key(version: str, number: str, access: bool = False, mac: bool = False) -> dict[str, Any]:
        part: dict[str, Any] = {"type": "88", "data": ""}
        if mac:
            part["mac_length"] = 8
        return {"key_version": version, "key_identifier": number, **({"key_access": "01"} if access else {}), "components": [part]}

    advanced = [field("key_usage_qualifier", "text", "keyUsageQualifier", "1 or 2 octets in hex (GPCS Tables 11-17 and 11-18). Not for SCP80 and SCP81 keys.", hint="18")] if usage else []
    return field(where, "list", label, help, item="Key", title=["key_version", "key_identifier"], presets=[
        {"label": "Add SCP03 key set", "items": [key("30", n, access=True) for n in ("01", "02", "03")], "free": {"key": "key_version", "last": 0x3F}},
        {"label": "Add SCP80 key set", "items": [key("01", "01"), key("01", "02", mac=True)], "free": {"key": "key_version", "last": 0x0F}},
        {"label": "Add key", "items": [{"key_version": "", "key_identifier": "", "components": [{"type": "88", "data": ""}]}]},
    ], fields=[
        field("key_version", "text", "keyVersionNumber", "SCP80: 01 to 0F. SCP03: 30 to 3F. SCP81: 40 to 4F.", hint="30"),
        field("key_identifier", "text", "keyIdentifier", "SCP03: 01 Key-ENC, 02 Key-MAC, 03 Key-DEK. SCP80: 01 KIc, 02 KID.", hint="01"),
        field("components", "list", "keyComponents", "", item="keyComponent", title=["type"], plain=True,
              presets=[{"label": "Add keyComponent", "items": [{"type": "88", "data": ""}]}], fields=[
                  field("type", "text", "keyType", "88: AES. 85: Pre-Shared Key for TLS (GPCS Table 11-16).", hint="88"),
                  field("data", "secret", "keyData", "In hex. AES: 16, 24 or 32 octets.", hint="32, 48 or 64 hex digits"),
                  field("mac_length", "number", "macLength", "4 or 8 octets, for an SCP80 KID only."),
              ]),
        field("key_access", "choice", "keyAccess", "GPCS Table 11-19. Not for SCP80 and SCP81 keys.", options=options(
            ("00", "00: Security Domain and any associated Application"), ("01", "01: Security Domain only"),
            ("02", "02: associated Applications only"), ("FF", "FF: not available"))),
        *advanced,
        field("counter", "text", "keyCounterValue", "CNTR, 5 octets in hex, for SCP80 only.", hint="0000000000"),
    ])


def curve(name: str, label: str) -> dict[str, Any]:
    make, own, card = {"identity.form": ["make"]}, {"identity.form": ["import"]}, {"identity.form": ["make", "import", "card"]}
    return field(f"identity.{name}", "group", label, "", optional=True, fields=[
        field("eum_cert", "file", "CERT.EUM.ECDSA", "PEM or DER.", when=card),
        field("eum_key", "file", "SK.EUM.ECDSA", "Signs CERT.EUICC.ECDSA.", when=make),
        field("eum_key_passphrase_file", "file", "SK.EUM.ECDSA passphrase file", "Only for an encrypted key.", when=make),
        field("euicc_cert", "file", "CERT.EUICC.ECDSA", "PEM or DER.", when=own),
        field("euicc_key", "file", "SK.EUICC.ECDSA", when=own),
        field("euicc_key_passphrase_file", "file", "SK.EUICC.ECDSA passphrase file", "Only for an encrypted key.", when=own),
    ])


IPAE_WORDS = {
    "poll_seconds": ("Poll interval", "Seconds between two ESipa polls."),
    "first_seconds": ("First poll", "Seconds after the CAT session starts."),
    "retry_seconds": ("Retry interval", "Seconds after a failed poll, doubled per failure up to the poll interval."),
    "wait_seconds": ("Data wait timeout", "Seconds to wait for data on the BIP channel."),
    "lost_poll_seconds": ("Poll interval without service", "Seconds, in limited service or no service."),
    "rollback_after": ("Profile Rollback after", "Failed polls in a row while a rollback is granted. 0: never."),
    "loss_attempts": ("Network loss after", "Failed attempts without service before the Profile Rollback or the Fallback Mechanism. 0: never."),
    "loss_rollback": ("Profile Rollback on network loss", "When a rollback is granted."),
    "loss_fallback": ("Fallback Mechanism on network loss", "Else, when the Fallback Mechanism is allowed."),
    "mcc_poll": ("Poll on MCC change", "A mobile country code not seen last starts a poll."),
}


def ipae_fields() -> list[dict[str, Any]]:
    numbers = {key: field(f"ipae.{key}", "number", *IPAE_WORDS[key], default=default) for key, _, _, _, default in ipae.SECONDS + ipae.COUNTS}
    flags = {key: field(f"ipae.{key}", "flag", *IPAE_WORDS[key], default=bool(ipae.defaults()["flags"] & bit)) for key, bit in ipae.FLAGS}
    found = {**numbers, **flags}
    return [found[key] for key in IPAE_WORDS] + [f for key, f in found.items() if key not in IPAE_WORDS]


def sections() -> list[dict[str, Any]]:
    pico, station = {"board.target": ["pico2"]}, {"board.target": ["workstation"]}
    return [
        {"id": "card", "title": "Target and Profile", "note": "The platform the image is for and the Profile that is enabled in it.", "fields": [
            field("board.target", "choice", "Target", default="pico2", options=options(
                ("pico2", "Raspberry Pi Pico 2"), ("workstation", "Workstation (urdos-host)"))),
            field("profile.package", "file", "Profile Package", "TCA eUICC Profile Package in DER. Or a provisioning script.", unless="profile.script"),
            field("profile.script", "file", "Provisioning script", "For urdos-mkimage. Or a Profile Package.", unless="profile.package"),
            field("store.profile_slots", "number", "Profile slots", "2 to 64.", default=16),
            field("store.seed_file", "file", "DRBG seed file", "32 octets, for a reproducible image. Without it the seed is drawn at random."),
            field("board.applications", "set", "Toolkit applications", "urdos-mkimage has to be built with each one.", when=station,
                  options=options(*((name, words[:1].upper() + words[1:] if not words.startswith("the ") else words[4:])
                                    for name, words in plan.APPLICATIONS.items()))),
        ]},
        {"id": "os", "title": "eUICC OS", "note": "The OS image to sign and its eUICC OS Update information (SGP.21 v3.1 Table 40).", "fields": [
            field("os.version", "text", "euiccFirmwareVer", "Major, minor and revision.", hint="1.0.0"),
            field("os.payload", "file", "OS payload", "The firmware as it lies in a slot, from your build."),
            field("os.boot_elf", "file", "Boot code", "ELF, built with the boot-keys.h of the OS signing keys.", when=pico),
            field("os.rollback", "number", "Rollback version", "The boot code refuses an image below it.", hint="1"),
            field("os.impact", "choice", "Impact on the eUICC services (INFOOS4)", default="temporary", options=options(
                ("none", "None"), ("temporary", "Temporary"), ("permanent", "Permanent"))),
            field("os.reboots", "number", "Reboots needed (INFOOS5)", "0 to 255.", default=1),
            field("os.sgp22", "text", "SGP.22 version (INFOOS3)", "Supported after the eUICC OS Update.", default="2.7.0"),
        ]},
        {"id": "oskeys", "title": "OS signing keys", "note": "ECDSA on NIST P-256, and ML-DSA beside it for a hybrid boot code.", "fields": [
            field("os.keys.operational", "file", "Operational key", "Private key, PEM. Signs OS images and orders."),
            field("os.keys.operational_passphrase_file", "file", "Operational key passphrase file", "Only for an encrypted key."),
            field("os.keys.root", "file", "Root key", "Private key, PEM. Signs key rotations and recovery; kept offline."),
            field("os.keys.root_passphrase_file", "file", "Root key passphrase file", "Only for an encrypted key."),
            field("os.keys.make", "flag", "Generate missing keys", "Workstation only. For the Pico 2, run keygen first.", default=False),
            field("os.keys.operational_index", "number", "Operational key index", "0 to 3, in the boot code's key table.", default=0),
            field("os.keys.root_index", "number", "Root key index", "0 to 3, not the operational key's.", default=1),
            field("os.keys.boot_keys", "texts", "Boot code public keys", "1 to 4 uncompressed P-256 points in hex (04 X Y).", hint="04..."),
            field("os.keys.operational_ml", "file", "Operational ML-DSA key", "Hybrid boot code only, with the root ML-DSA key."),
            field("os.keys.root_ml", "file", "Root ML-DSA key", "Hybrid boot code only, with the operational ML-DSA key."),
        ]},
        {"id": "identity", "title": "EID and certificates", "note": "The EID and the ECASD's keys and certificates (SGP.22 v2.7 clause 2.4.2). Test material unless you are an EUM.", "fields": [
            field("identity.form", "choice", "SK.EUICC.ECDSA and CERT.EUICC.ECDSA", default="make", options=options(
                ("make", "Generated, signed with SK.EUM.ECDSA"), ("import", "Imported"),
                ("card", "Key pair generated on the card (PKCS#10)"))),
            field("identity.number", "number", "Individual identification number", "EID digits 19 to 30 (SGP.02 v4.2 clause 2.2.2).",
                  when={"identity.form": ["make", "card"]}, hint="1"),
            field("identity.iin", "text", "IIN", "EID digits 1 to 8. Needed when the name constraints of CERT.EUM.ECDSA permit several.", when={"identity.form": ["make", "card"]}),
            field("identity.ci", "files", "CERT.CI.ECDSA", "1 to 4 certificates; the eUICC keeps PK.CI.ECDSA of each."),
            curve("nist", "NIST P-256"),
            curve("brp", "Brainpool P-256"),
            field("identity.ecasd", "group", "ECASD key set", "SCP03. Required when the key pair is generated on the card.", optional=True, fields=[
                field("key_version", "text", "keyVersionNumber", "30 to 3F.", default="30"),
                field("enc", "secret", "Key-ENC", "AES in hex, 16, 24 or 32 octets; the three of one length."),
                field("mac", "secret", "Key-MAC"),
                field("dek", "secret", "Key-DEK"),
            ]),
        ]},
        {"id": "servers", "title": "SM-DP+ and SM-DS", "note": "EuiccConfiguredAddresses (SGP.22 v2.7 clause 5.7.3) and the SAS accreditation.", "fields": [
            field("isd_r.default_smdp_address", "text", "defaultDpAddress", "Default SM-DP+ address, an FQDN.", hint="smdp.example.test"),
            field("isd_r.root_smds_address", "text", "rootDsAddress", "Root SM-DS address, an FQDN.", hint="smds.example.test"),
            field("isd_r.sas_accreditation_number", "text", "sasAcreditationNumber", "As SGP.22 spells it, in EUICCInfo2. Up to 64 characters."),
        ]},
        {"id": "rules", "title": "Rules Authorisation Table", "note": "RAT (SGP.22 v2.7 clause 2.9.2): the operators allowed to use each Profile Policy Rule.", "fields": [
            field("isd_r.rat", "list", "Profile Policy Authorisation Rules", "In order. Without a RAT, the default of SGP.33-1 v1.2 Annex G.1.4.", item="PPAR", title=["pprs"],
                  empty="Set an empty RAT", empty_note="Empty RAT: every PPR is forbidden (SGP.22 v2.7 clause 2.9.2.2).", presets=[
                      {"label": "Add PPAR for all PPRs and operators", "items": [{"pprs": ["ppr1", "ppr2"], "consent_required": True,
                                                                      "operators": [{"mcc_mnc": "EEEEEE", "gid1": "", "gid2": ""}]}]},
                      {"label": "Add PPAR", "items": [{"pprs": ["ppr1"], "consent_required": True, "operators": [{"mcc_mnc": ""}]}]}],
                  fields=[
                      field("pprs", "set", "pprIds", options=options(("ppr1", "ppr1: disabling not allowed"), ("ppr2", "ppr2: deletion not allowed"))),
                      field("consent_required", "flag", "consentRequired", "End User consent (pprFlags)."),
                      field("operators", "list", "allowedOperators", "", item="OperatorId", title=["mcc_mnc"], plain=True,
                            presets=[{"label": "Add OperatorId", "items": [{"mcc_mnc": ""}]}], fields=[
                                field("mcc_mnc", "text", "mccMnc", "3 octets coded as in TS 24.008. E is a wildcard digit.", hint="EEEEEE"),
                                field("gid1", "text", "gid1", "EF GID1 in hex.", wildcard="Wildcard"),
                                field("gid2", "text", "gid2", "EF GID2 in hex.", wildcard="Wildcard"),
                            ]),
                  ]),
        ]},
        {"id": "eim", "title": "eIM configuration", "note": "Initial EimConfigurationData (SGP.32 v1.3 clause 2.11.1.1.1), added with AddInitialEim.", "fields": [
            field("isd_r.eim", "list", "eimConfigurationDataList", "", item="eIM", title=["eim_id"],
                  presets=[{"label": "Add eIM", "items": [{"eim_id": "", "eim_id_type": "fqdn", "counter_value": 0, "protocols": ["retrieve_https"]}]}], fields=[
                      field("eim_id", "text", "eimId", "1 to 128 octets.", hint="eim.example.test"),
                      field("eim_id_type", "choice", "eimIdType", options=options(
                          ("oid", "eimIdTypeOid"), ("fqdn", "eimIdTypeFqdn"), ("proprietary", "eimIdTypeProprietary"))),
                      field("eim_fqdn", "text", "eimFqdn", "FQDN of the eIM or the intermediate server.", hint="eim.example.test"),
                      field("public_key", "file", "eimPublicKeyData", "eimPublicKey or eimCertificate, PEM or DER."),
                      field("tls_trust", "file", "trustedPublicKeyDataTls", "trustedEimPkTls or trustedCertificateTls, PEM or DER."),
                      field("protocols", "set", "eimSupportedProtocol", options=options(
                          ("retrieve_https", "eimRetrieveHttps"), ("retrieve_coaps", "eimRetrieveCoaps"), ("inject_https", "eimInjectHttps"),
                          ("inject_coaps", "eimInjectCoaps"), ("proprietary", "eimProprietary"))),
                      field("counter_value", "number", "counterValue", "Initial value, 0 to 8388607.", hint="0"),
                      field("ipae_polls", "flag", "Polled by the IPAe", "No for an eIM that an IPAd reaches.", default=True),
                      field("indirect_profile_download", "flag", "indirectProfileDownload", "Indirect Profile download with the eimSupportedProtocol above.", default=False),
                      field("association_token", "flag", "associationToken", "Yes: the eUICC assigns one.", default=False),
                      field("euicc_ci_pkid", "text", "euiccCiPKId", "SubjectKeyIdentifier of a CERT.CI.ECDSA, in hex."),
                  ]),
            field("isd_r.eim_inject_port", "number", "eIM inject port", "For eimInjectHttps and eimInjectCoaps. 0: none.", default=0),
            field("isd_r.eim_tls_crls", "files", "CRLs for ESipa TLS", "CertificateList files, 1024 octets together."),
        ]},
        {"id": "ipae", "title": "IPAe", "note": "The IPA in the eUICC: when it polls the eIM over ESipa.", "fields": ipae_fields()},
        {"id": "isda", "title": "Security Domains", "note": "The ISD-A and the key sets, as PE-SecurityDomain gives them.", "fields": [
            field("isd_a", "group", "ISD-A", "", optional=True, fields=[
                field("aid", "text", "AID", "5 to 16 octets in hex.", default=plan.ISD_A_DEFAULT_AID),
                field("privileges", "text", "Privileges", "3 octets in hex (GPCS clause 11.1.2).", hint="80C000"),
                field("life_cycle", "choice", "Life Cycle State", options=options(("selectable", "SELECTABLE"), ("personalized", "PERSONALIZED")), default="personalized"),
                key_list("keys", "keyList", f"Up to {plan.ISDA_SETS_MAX} key sets.", True),
            ]),
            key_list("isd_r.keys", "ISD-R keyList (UrdOS extension UX-12)", f"SGP.22 and SGP.32 give the ISD-R no key set. Up to {plan.ISDR_SETS_MAX} key sets; "
                     "allow them beside Check.", False),
        ]},
        {"id": "more", "title": "ISD-R and HPSIM", "note": "Values the specifications leave to the EUM or the issuer.", "fields": [
            field("isd_r.fault_limit", "number", "Fault limit", "Detected faults before the card goes to TERMINATED and wipes itself. 65535: never.", default=10),
            field("isd_r.lower_time_reference", "text", "Lower time reference (LTR)", "YYYYMMDDHHMMSS (SGP.22 v3.1 clause 4.6.3.1).", hint="20261201000000"),
            field("isd_r.key_dek_policy", "choice", "Key-DEK policy", "A key is wrapped by a Key-DEK of at least its strength (GP Amendment D clause 6.1).", options=options(
                ("enforced", "Enforced"), ("not enforced", "Not enforced")), default="not enforced"),
            field("hpsim.poll_interval", "number", "HPSIM poll interval", "Seconds (TS 31.104 clause 8.5). 0: one registration and no repeat.", default=0),
        ]},
    ]


def places(fields: list[dict[str, Any]] | None = None, base: str = "") -> dict[str, dict[str, Any]]:
    """Every field by its place, `[]` for an item of a list."""
    out: dict[str, dict[str, Any]] = {}
    for f in fields if fields is not None else [f for s in sections() for f in s["fields"]]:
        place = base + f["key"]
        out[place] = f
        if "fields" in f:
            out.update(places(f["fields"], place + ("[]." if f["kind"] == "list" else ".")))
    return out


def files(data: Any, fields: list[dict[str, Any]] | None = None, base: str = "") -> list[tuple[str, str]]:
    """Every file a configuration names: its place and the path as written."""
    out: list[tuple[str, str]] = []
    for f in fields if fields is not None else [f for s in sections() for f in s["fields"]]:
        value, place = data, base + f["key"]
        for part in f["key"].split("."):
            value = value.get(part) if isinstance(value, dict) else None
        if f["kind"] == "file" and isinstance(value, str):
            out.append((place, value))
        elif f["kind"] == "files" and isinstance(value, list):
            out += [(f"{place}[{i}]", v) for i, v in enumerate(value) if isinstance(v, str)]
        elif f["kind"] == "list" and isinstance(value, list):
            for i, item in enumerate(value):
                out += files(item, f["fields"], f"{place}[{i}].")
        elif "fields" in f and f["kind"] != "list":
            out += files(value, f["fields"], place + ".")
    return out
