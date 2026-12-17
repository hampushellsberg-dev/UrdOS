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

"""urdos-build: the [ipae] section and the isd_r.eim key.

[ipae] is the IPAe's settings as the card is made with them (platform item IPAE_SETTINGS_INITIAL, urdos/ipae_settings.h):
each key in its range, the defaults where a key is left out, written as the record of 19 octets the card reads (identity
file `ipae_settings`; urdos-mkimage checks it with the card's own decoder). isd_r.eim is the initial eIM configuration:
a list of eIMs, each written as SGP.32 v1.3's EimConfigurationData (clause 2.11.1.1, page 30) in one AddInitialEimRequest
'BF57' (clause 5.9.4) (identity file `eim_initial.der`), which urdos-mkimage makes on the card with AddInitialEim's own
checks and writes (core/src/eim_config.c urdos_eim_add_initial_made). The encoding is held to asn1tools on the SGP.32
module by tests/test_urdos_build_ipae.py.
"""
from __future__ import annotations

import pathlib
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .config import Checker, boolean, fqdn, hex_octets, integer, known_keys

C_TIMER = "TS 102 223 v18.3 clause 6.4.21: a timer of 1 second to 24 hours; SGP.32 v1.3 names no interval"
C_RETRY = "urdos/ipae_settings.h: the wait after a failure is never beyond the poll interval"
C_LOST = "register page UX-21: the poll while the network is lost is the short one, not above the poll interval"
C_COUNT = "urdos/ipae_settings.h: 0 to 255 attempts, 0 never"
C_FLAG = "register pages UX-21 and UX-22"
C_EIM = "SGP.32 v1.3 clause 5.9.4 (AddInitialEim) and clause 2.11.1.1 (EimConfigurationData)"
C_EIM_ID = "SGP.32 v1.3 clause 4.3: eimId UTF8String (SIZE(1..128))"
C_COUNTER = "SGP.32 v1.3 clause 5.9.4: counterValue present in each entry; the card holds a counter of 0 to 8388607"
C_KEY = "SGP.32 v1.3 clause 5.9.4: eimPublicKeyData present in each entry (a SubjectPublicKeyInfo or a Certificate)"
C_CI_ID = "SGP.32 v1.3 clause 5.9.4: euiccCiPKId names a CI key the eUICC has"
C_POLLS = "core/src/ipae.c: the IPAe reaches an eIM by its eimFqdn over a retrieve protocol, with trustedPublicKeyDataTls"

# key, the setting's number in urdos/ipae_settings.h's table, low, high, default
SECONDS = (("first_seconds", 0, 1, 86400, 30), ("poll_seconds", 1, 1, 86400, 3600), ("retry_seconds", 2, 1, 86400, 60),
           ("wait_seconds", 3, 1, 86400, 30), ("lost_poll_seconds", 4, 1, 86400, 60))
COUNTS = (("rollback_after", 5, 0, 255, 5), ("loss_attempts", 6, 0, 255, 5))
FLAGS = (("loss_rollback", 0x01), ("loss_fallback", 0x02), ("mcc_poll", 0x04))
VERSION = 1
PROTOCOLS = {"retrieve_https": 0, "retrieve_coaps": 1, "inject_https": 2, "inject_coaps": 3, "proprietary": 4}
ID_TYPES = {"oid": 1, "fqdn": 2, "proprietary": 3}
COUNTER_MAX = 8388607


def settings_record(values: dict[str, int]) -> bytes:
    """The record of urdos/ipae_settings.h: version, five 3-octet second counts big-endian, two counts, the flags."""
    out = bytes([VERSION])
    for key, _, _, _, _ in SECONDS:
        out += values[key].to_bytes(3, "big")
    for key, _, _, _, _ in COUNTS:
        out += bytes([values[key]])
    return out + bytes([values["flags"]])


def defaults() -> dict[str, int]:
    values = {key: default for key, _, _, _, default in SECONDS + COUNTS}
    values["flags"] = 0x07
    return values


def read_ipae(c: Checker, table: Any) -> bytes | None:
    """[ipae]: each key in its range, the defaults for the rest; None when the section is not there or refused."""
    t = known_keys(c, "ipae", table, {k for k, *_ in SECONDS + COUNTS} | {k for k, _ in FLAGS})
    values = defaults()
    fine = True
    for key, _, low, high, _ in SECONDS + COUNTS:
        if key in t:
            got = integer(c, f"ipae.{key}", t[key], low, high, C_TIMER if high == 86400 else C_COUNT)
            fine = fine and got is not None
            if got is not None:
                values[key] = got
    for key, bit in FLAGS:
        if key in t:
            got = boolean(c, f"ipae.{key}", t[key], C_FLAG)
            fine = fine and got is not None
            if got is not None:
                values["flags"] = (values["flags"] | bit) if got else (values["flags"] & ~bit)
    if values["retry_seconds"] > values["poll_seconds"]:
        c.refuse("ipae.retry_seconds", f"{values['retry_seconds']} is above poll_seconds {values['poll_seconds']}", C_RETRY)
        fine = False
    if values["lost_poll_seconds"] > values["poll_seconds"]:
        c.refuse("ipae.lost_poll_seconds", f"{values['lost_poll_seconds']} is above poll_seconds {values['poll_seconds']}", C_LOST)
        fine = False
    return settings_record(values) if fine else None


# ---- DER, as much as EimConfigurationData takes ----

def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, content: bytes) -> bytes:
    head = tag.to_bytes((tag.bit_length() + 7) // 8 or 1, "big")
    return head + der_len(len(content)) + content


def der_integer(value: int) -> bytes:
    """The content of a DER INTEGER: two's complement, the fewest octets (X.690 clause 8.3)."""
    length = 1
    while True:
        try:
            return value.to_bytes(length, "big", signed=True)
        except OverflowError:
            length += 1


def named_bits(bits: set[int]) -> bytes:
    """A BIT STRING with named bits, trailing zero bits left out (X.690 clause 11.2.2)."""
    if not bits:
        return b"\x00"
    count = max(bits) + 1
    octets = bytearray((count + 7) // 8)
    for b in bits:
        octets[b // 8] |= 0x80 >> (b % 8)
    return bytes([len(octets) * 8 - count]) + bytes(octets)


def key_data(c: Checker, where: str, path: pathlib.Path | None, clause: str) -> tuple[int, bytes] | None:
    """A SubjectPublicKeyInfo (alternative 0) or a Certificate (alternative 1), PEM or DER, as DER."""
    if path is None:
        return None
    data = path.read_bytes()
    pem = data.lstrip().startswith(b"-----")
    try:
        cert = x509.load_pem_x509_certificate(data) if pem else x509.load_der_x509_certificate(data)
        return 1, cert.public_bytes(serialization.Encoding.DER)
    except ValueError:
        pass
    try:
        key = serialization.load_pem_public_key(data) if pem else serialization.load_der_public_key(data)
        return 0, key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    except ValueError:
        c.refuse(where, "is no SubjectPublicKeyInfo and no Certificate", clause)
        return None


def ci_ids(cis: list[x509.Certificate]) -> list[bytes]:
    out = []
    for cert in cis:
        try:
            out.append(cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest)
        except x509.ExtensionNotFound:
            continue
    return out


def read_entry(c: Checker, where: str, value: Any, cis: list[x509.Certificate]) -> bytes | None:
    t = known_keys(c, where, value, {"eim_id", "eim_fqdn", "eim_id_type", "counter_value", "association_token", "public_key",
                                     "tls_trust", "protocols", "euicc_ci_pkid", "indirect_profile_download", "ipae_polls"})
    eim_id = t.get("eim_id")
    if not isinstance(eim_id, str) or not 1 <= len(eim_id.encode("utf-8")) <= 128:
        c.refuse(f"{where}.eim_id", "is no text of 1 to 128 octets", C_EIM_ID)
        return None
    content = tlv(0x80, eim_id.encode("utf-8"))
    name = fqdn(c, f"{where}.eim_fqdn", t["eim_fqdn"], C_EIM) if "eim_fqdn" in t else None
    if name is not None:
        content += tlv(0x81, name.encode("ascii"))
    if "eim_id_type" in t:
        kind = t["eim_id_type"]
        if kind not in ID_TYPES:
            c.refuse(f"{where}.eim_id_type", f"is not one of {', '.join(ID_TYPES)}", "SGP.32 v1.3 EimIdType")
            return None
        content += tlv(0x82, der_integer(ID_TYPES[kind]))
    if "counter_value" not in t:
        c.refuse(f"{where}.counter_value", "is missing", C_COUNTER)
        return None
    counter = integer(c, f"{where}.counter_value", t["counter_value"], 0, COUNTER_MAX, C_COUNTER)
    if counter is None:
        return None
    content += tlv(0x83, der_integer(counter))
    if "association_token" in t and boolean(c, f"{where}.association_token", t["association_token"], C_EIM):
        # "associationToken ... set to -1" asks the eUICC for one (clause 5.9.4).
        content += tlv(0x84, der_integer(-1))
    if "public_key" not in t:
        c.refuse(f"{where}.public_key", "is missing", C_KEY)
        return None
    key = key_data(c, f"{where}.public_key", c.path(f"{where}.public_key", t["public_key"], C_KEY), C_KEY)
    if key is None:
        return None
    # eimPublicKeyData [5] CHOICE: a tagged CHOICE is explicit, its alternative under its own automatic tag (X.680 clause 31.2.7).
    content += tlv(0xA5, reencode(key[0], key[1]))
    tls = None
    if "tls_trust" in t:
        tls = key_data(c, f"{where}.tls_trust", c.path(f"{where}.tls_trust", t["tls_trust"], C_EIM), C_EIM)
        if tls is None:
            return None
        content += tlv(0xA6, reencode(tls[0], tls[1]))
    protocols: set[int] = set()
    if "protocols" in t:
        if not isinstance(t["protocols"], list) or any(p not in PROTOCOLS for p in t["protocols"]):
            c.refuse(f"{where}.protocols", f"is no list of {', '.join(PROTOCOLS)}", "SGP.32 v1.3 EimSupportedProtocol")
            return None
        protocols = {PROTOCOLS[p] for p in t["protocols"]}
        content += tlv(0x87, named_bits(protocols))
    if "euicc_ci_pkid" in t:
        ci = hex_octets(c, f"{where}.euicc_ci_pkid", t["euicc_ci_pkid"], range(1, 65), C_CI_ID)
        if ci is None:
            return None
        if cis and ci not in ci_ids(cis):
            c.refuse(f"{where}.euicc_ci_pkid", "names no CI of [identity]", C_CI_ID)
            return None
        content += tlv(0x88, ci)
    if t.get("indirect_profile_download") is True:
        content += tlv(0x89, b"")
    polls = t.get("ipae_polls", True)
    if polls is not True and polls is not False:
        c.refuse(f"{where}.ipae_polls", "is not true or false", C_POLLS)
        return None
    if polls and (name is None or tls is None or not protocols & {0, 1}):
        c.refuse(where, "is an eIM the IPAe cannot poll: it needs eim_fqdn, tls_trust and retrieve_https or retrieve_coaps "
                 "(set ipae_polls = false for an eIM an IPAd reaches)", C_POLLS)
        return None
    return tlv(0x30, content)


def reencode(alternative: int, der: bytes) -> bytes:
    """A CHOICE of SubjectPublicKeyInfo [0] and Certificate [1] under AUTOMATIC TAGS: the SEQUENCE's tag '30' becomes the
    alternative's context tag, constructed (X.680 clause 31.2.7: the tag is implicit, as the alternatives are no CHOICE)."""
    if der[0] != 0x30:
        raise ValueError("no SEQUENCE")
    return bytes([0xA0 | alternative]) + der[1:]


def read_eim(c: Checker, value: Any, cis: list[x509.Certificate]) -> bytes | None:
    """isd_r.eim: a list of eIM tables, as one AddInitialEimRequest 'BF57' { eimConfigurationDataList [0] }."""
    if not isinstance(value, list) or not value:
        c.refuse("isd_r.eim", "is no list of eIMs", C_EIM)
        return None
    entries = b""
    fine = True
    for i, entry in enumerate(value):
        got = read_entry(c, f"isd_r.eim[{i}]", entry, cis)
        fine = fine and got is not None
        entries += got or b""
    return tlv(0xBF57, tlv(0xA0, entries)) if fine else None
