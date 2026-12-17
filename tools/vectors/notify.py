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

"""The reference vectors of tests/test_metadata.c and tests/test_notify.c, written to three files: tests/vectors/notify_profiles.inc
(the identity and the two profiles' metadata, for tests/notify_support.c, which makes the platform both tests use),
tests/vectors/metadata.inc and tests/vectors/notify.inc. Three, because a vector file is included by one test file and
an unused constant is an error there.

Two compiled modules encode every value, each with asn1tools in DER:

  pysim   pySim's rsp.asn, the RSPDefinitions of SGP.22 version 2: the notifications, SetNickname, ConfigureISDP
  sgp32   the ASN.1 module of SGP.32 v1.3 (it imports the rest from pySim's rsp.asn): StoreMetadataRequest of its
          clause 5.5 and ProfileInfo of its clause 4.4, which have members pySim's module does not; the
          euiccPackageResults criterion and list of its clause 5.9.11

Every value is decoded again and its members compared with what went in (asn1tools drops a key its schema does not
have). Where pySim's module is not the text of SGP.22 v2.7 for a type used here, it is said below; none of the
vectors depends on the difference.

The card's side is the identity of tests/data/euicc_identity (CERT.EUICC.ECDSA and SK.EUICC.ECDSA of both curves, made
by the identity tool under the SGP.26 test EUM) and CERT.EUM.ECDSA of SGP.26 Variant O. Each OtherSignedNotification
is made here as the card is to make it (SGP.22 v2.7 clause 5.7.10): the NotificationMetadata in DER, signed with
deterministic ECDSA (FIPS 186-5 clause 6.3.2, cryptography's deterministic mode, as tools/vectors/rsp_pki.py), the two
certificates; so the C test compares the card's octets with these whole.

What the tests do, in this order, is what this script assumes (the sequence numbers follow it): profile A in slot 0 on
NIST P-256 with the configuration below; install, enable, disable, delete generated for it; profile B in slot 1 on
brainpoolP256r1, enable generated.

Usage: notify.py [--out-dir tests/vectors]
The library, pySim and the certificates are found under the home directory, or by URDOS_SPEC_LIBRARY, URDOS_PYSIM,
URDOS_SGP26_CERTS and URDOS_TEST_IDENTITY.
"""
import argparse
import os
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

import asn1tools
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
LIBRARY = os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY"
PYSIM = os.environ.get("URDOS_PYSIM") or "/nonexistent/URDOS_PYSIM"
SGP26 = os.environ.get("URDOS_SGP26_CERTS") or "/nonexistent/URDOS_SGP26_CERTS"
IDENTITY = os.environ.get("URDOS_TEST_IDENTITY", os.path.join(ROOT, "tests", "data", "euicc_identity"))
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

    def number(self, symbol, value, comment):
        self.lines.append("/* %s */" % comment)
        self.lines.append("#define %s %du" % (symbol, value))


def bits(*named):
    """A NotificationEvent or PprIds value as asn1tools takes a named BIT STRING: the bits set, the length up to the last."""
    if not named:
        return (b"", 0)
    length = max(named) + 1
    value = 0
    for n in named:
        value |= 1 << (8 * ((length + 7) // 8) - 1 - n)
    return (value.to_bytes((length + 7) // 8, "big"), length)


INSTALL, ENABLE, DISABLE, DELETE = 0, 1, 2, 3
ICCID_A = bytes.fromhex("98881032547698103254")
ICCID_B = bytes.fromhex("98881032547698103264")
ICCID_NONE = bytes.fromhex("98881032547698103274")
AID_SLOT0 = bytes.fromhex("A0000005591010FFFFFFFF8900001000")
CONFIG_A = [
    ([INSTALL], "install.example.test"),
    ([ENABLE], "a.example.test"),
    ([ENABLE], "b.example.test"),
    ([ENABLE, DISABLE], "both.example.test"),
    ([DISABLE], "a.example.test"),
    ([DELETE], "delete.example.test"),
]
CONFIG_B = [([ENABLE], "brp.example.test")]


def configuration(entries):
    return [{"profileManagementOperation": bits(*events), "notificationAddress": address} for events, address in entries]


def load_identity(curve):
    key = serialization.load_pem_private_key(open(os.path.join(IDENTITY, "SK_EUICC_SIG_%s.pem" % curve), "rb").read(), None)
    euicc = open(os.path.join(IDENTITY, "CERT_EUICC_SIG_%s.der" % curve), "rb").read()
    eum = open(os.path.join(SGP26, "Valid Test Cases", "Variant O", "EUM", "CERT_EUM_SIG_%s.der" % curve), "rb").read()
    return key, euicc, eum


def raw_signature(key, message):
    """R || S of the order's length (BSI TR-03111 v2.1 clause 5.2.1, as urdos/rsp_pki.h has it)."""
    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default=os.path.join(ROOT, "tests", "vectors"))
    args = parser.parse_args()
    modules = compile_modules()
    out = Out(modules)
    meta = Out(modules)
    common = Out(modules)
    cert_type = modules["pysim"].type("Certificate")

    # ---- the identity ----
    identity = {}
    for curve in ("NIST", "BRP"):
        key, euicc, eum = load_identity(curve)
        for which, octets in (("EUICC", euicc), ("EUM", eum)):
            assert bytes(cert_type.encode(cert_type.decode(octets))) == octets, "CERT.%s %s is not DER as the module writes it" % (which, curve)
        identity[curve] = (key, euicc, eum)
        common.blob("V_SK_" + curve, key.private_numbers().private_value.to_bytes(32, "big"), "SK.EUICC.ECDSA, %s, tests/data/euicc_identity" % curve)
        out.blob("V_PK_" + curve, key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint),
                 "PK.EUICC.ECDSA, %s: '04' X Y" % curve)
        common.blob("V_CERT_EUICC_" + curve, euicc, "CERT.EUICC.ECDSA, %s, tests/data/euicc_identity" % curve)
        common.blob("V_CERT_EUM_" + curve, eum, "CERT.EUM.ECDSA, %s, SGP.26 Variant O" % curve)

    # ---- the metadata ----
    icon = bytes((i * 7 + 3) & 0xFF for i in range(1024))
    # vendorSpecificData [1] OPENTYPE.&Type: a tag on an untagged open type is explicit (ITU-T X.680 (02/2021) clause
    # 31.2.7 c), and asn1tools, which pySim's module gives ANY in its place, writes the value with no tag at all; so the
    # value is handed to it with its '[1]' around it, built here from the clause.
    vendor = [{"vendorOid": "2.999.10", "vendorSpecificData": bytes.fromhex("A1050403010203")}]
    store_a = {
        "iccid": ICCID_A,
        "serviceProviderName": "Example Provider",
        "profileName": "Profile A of the tests",
        "iconType": 1,
        "icon": icon,
        "profileClass": 1,
        "notificationConfigurationInfo": configuration(CONFIG_A),
        "profileOwner": {"mccMnc": bytes.fromhex("00F110"), "gid1": bytes.fromhex("AB01"), "gid2": bytes.fromhex("CD02")},
        "profilePolicyRules": bits(1),
        "serviceSpecificDataStoredInEuicc": vendor,
        "serviceSpecificDataNotStoredInEuicc": vendor,
        "ecallIndication": False,
        "fallbackAllowed": True,
        "iotSpecificMetadata": {},
    }
    common.blob("V_STORE_A", meta.encode("sgp32", "StoreMetadataRequest", store_a),
             "StoreMetadataRequest of profile A by sgp32 (SGP.32 v1.3 clause 5.5): every member, the icon at its 1,024 octets")
    store_b = {"iccid": ICCID_B, "serviceProviderName": "", "profileName": "", "notificationConfigurationInfo": configuration(CONFIG_B)}
    common.blob("V_STORE_B", meta.encode("sgp32", "StoreMetadataRequest", store_b),
             "StoreMetadataRequest of profile B by sgp32: the two strings empty, one configuration entry, class by its DEFAULT")
    dp = {"dpOid": "2.999.10.1"}
    configure = meta.encode("pysim", "ConfigureISDPRequest", {"dpProprietaryData": dp})
    # 'BF24' L 'B8' L content: the content of dpProprietaryData, which the card keeps from ConfigureISDP (SGP.22 v2.7 clause 5.5.2).
    assert configure[0:2] == b"\xBF\x24" and configure[3] == 0xB8 and configure[4] == len(configure) - 5
    common.blob("V_DP_DATA", configure[5:], "the content of dpProprietaryData of ConfigureISDPRequest by pysim")

    nickname = "Work phone"
    info_a = {
        "iccid": ICCID_A,
        "isdpAid": AID_SLOT0,
        "profileState": 1,
        "profileNickname": nickname,
        "serviceProviderName": store_a["serviceProviderName"],
        "profileName": store_a["profileName"],
        "iconType": 1,
        "icon": icon,
        "profileClass": 1,
        "notificationConfigurationInfo": configuration(CONFIG_A),
        "profileOwner": store_a["profileOwner"],
        "dpProprietaryData": dp,
        "profilePolicyRules": bits(1),
        "serviceSpecificDataStoredInEuicc": vendor,
        "ecallIndication": False,
        "fallbackAttribute": True,
        "fallbackAllowed": True,
        "iotSpecificProfileInfo": {},
    }
    meta.blob("V_INFO_A", meta.encode("sgp32", "ProfileInfo", info_a),
             "ProfileInfo of profile A by sgp32 (SGP.32 v1.3 clause 4.4): all 18 members, after SetNickname and the fallback attribute set")
    info_b = {"iccid": ICCID_B, "serviceProviderName": "", "profileName": "", "profileClass": 2,
              "notificationConfigurationInfo": configuration(CONFIG_B)}
    meta.blob("V_INFO_B", meta.encode("sgp32", "ProfileInfo", info_b),
             "ProfileInfo of profile B by sgp32: ICCID, the two empty strings, class (written: the card writes what its registry has), configuration")

    # ---- SetNickname (SGP.22 v2.7 clause 5.7.21) ----
    longest = "\U0001F600" * 64
    for symbol, iccid, text, comment in (("V_NICK_SET", ICCID_A, nickname, "a nickname"),
                                         ("V_NICK_LONGEST", ICCID_A, longest, "64 characters of four octets each: 256 octets"),
                                         ("V_NICK_EMPTY", ICCID_A, "", "none: the nickname removed"),
                                         ("V_NICK_UNKNOWN", ICCID_NONE, nickname, "an ICCID no profile has")):
        meta.blob(symbol, meta.encode("pysim", "SetNicknameRequest", {"iccid": iccid, "profileNickname": text}), "SetNicknameRequest by pysim: " + comment)
    # 65 characters: the SIZE(0..64) of the type is not checked by the encoder, so the module writes it as it is.
    too_long = bytes(modules["pysim"].type("SetNicknameRequest").encode({"iccid": ICCID_A, "profileNickname": "x" * 65}))
    meta.blob("V_NICK_TOO_LONG", too_long, "SetNicknameRequest by pysim with 65 characters, beyond SIZE(0..64)")
    meta.blob("V_INFO_NICK_LONGEST", meta.encode("sgp32", "ProfileInfo", {"profileNickname": longest}), "ProfileInfo of the nickname alone by sgp32")
    for symbol, value in (("V_NICK_OK", 0), ("V_NICK_NOT_FOUND", 1), ("V_NICK_UNDEFINED", 127)):
        meta.blob(symbol, meta.encode("pysim", "SetNicknameResponse", {"setNicknameResult": value}), "SetNicknameResponse by pysim: %d" % value)

    # ---- the notifications, in the order the tests make them ----
    made = []  # (seq, event, address, iccid, curve)
    seq = 0
    for event in (INSTALL, ENABLE, DISABLE, DELETE):
        for events, address in CONFIG_A:
            if event in events:
                seq += 1
                made.append((seq, event, address, ICCID_A, "NIST"))
    for events, address in CONFIG_B:
        if ENABLE in events:
            seq += 1
            made.append((seq, ENABLE, address, ICCID_B, "BRP"))
    metadata = {}
    signed = {}
    for seq, event, address, iccid, curve in made:
        md = {"seqNumber": seq, "profileManagementOperation": bits(event), "notificationAddress": address, "iccid": iccid}
        md_octets = out.encode("pysim", "NotificationMetadata", md)
        key, euicc, eum = identity[curve]
        signature = raw_signature(key, md_octets)
        osn = {"tbsOtherNotification": md, "euiccNotificationSignature": signature,
               "euiccCertificate": cert_type.decode(euicc), "eumCertificate": cert_type.decode(eum)}
        osn_octets = bytes(modules["pysim"].type("OtherSignedNotification").encode(osn))
        assert osn_octets.find(md_octets) > 0 and osn_octets.endswith(euicc + eum), "OtherSignedNotification %d" % seq
        metadata[seq] = (md, md_octets)
        signed[seq] = (osn, osn_octets)
        out.blob("V_METADATA_%d" % seq, md_octets, "NotificationMetadata %d by pysim: event %d, %s, %s" % (seq, event, address, curve))
        out.blob("V_SIGNATURE_%d" % seq, signature, "its signature, R || S, deterministic, SK.EUICC.ECDSA %s" % curve)
        out.blob("V_SIGNED_%d" % seq, osn_octets, "OtherSignedNotification %d by pysim" % seq)
    out.number("V_NOTIFICATIONS", len(made), "how many the tests make")

    # The PIR place: a ProfileInstallationResult of the next number, its signature a stand-in (this module makes no result).
    pir_seq = len(made) + 1
    pir_md = {"seqNumber": pir_seq, "profileManagementOperation": bits(INSTALL), "notificationAddress": "install.example.test", "iccid": ICCID_A}
    pir_md_octets = out.encode("pysim", "NotificationMetadata", pir_md)
    pir = {"profileInstallationResultData": {"transactionId": bytes.fromhex("0102030405060708"), "notificationMetadata": pir_md,
                                             "smdpOid": "2.999.10", "finalResult": ("successResult", {"aid": AID_SLOT0, "simaResponse": bytes.fromhex("300380 0100".replace(" ", ""))})},
           "euiccSignPIR": bytes([0x5A] * 64)}
    pir_octets = out.encode("pysim", "ProfileInstallationResult", pir)
    out.blob("V_PIR_METADATA", pir_md_octets, "NotificationMetadata %d of the stand-in result by pysim" % pir_seq)
    out.blob("V_PIR", pir_octets, "ProfileInstallationResult %d by pysim, its signature a stand-in of 64 octets '5A'" % pir_seq)
    out.number("V_PIR_SEQ", pir_seq, "its number")

    # ---- the requests the C tests send ----
    requests = (
        ("V_LIST_REQ_ALL", "pysim", "ListNotificationRequest", {}),
        ("V_LIST_REQ_ENABLE", "pysim", "ListNotificationRequest", {"profileManagementOperation": bits(ENABLE)}),
        ("V_LIST_REQ_INSTALL", "pysim", "ListNotificationRequest", {"profileManagementOperation": bits(INSTALL)}),
        ("V_LIST_REQ_NONE", "pysim", "ListNotificationRequest", {"profileManagementOperation": bits()}),
        ("V_RET_REQ_ALL", "pysim", "RetrieveNotificationsListRequest", {}),
        ("V_RET_REQ_SEQ99", "pysim", "RetrieveNotificationsListRequest", {"searchCriteria": ("seqNumber", 99)}),
        ("V_RET_REQ_SEQ_PIR", "pysim", "RetrieveNotificationsListRequest", {"searchCriteria": ("seqNumber", pir_seq)}),
        ("V_RET_REQ_SEQ_BIG", "pysim", "RetrieveNotificationsListRequest", {"searchCriteria": ("seqNumber", 1 << 40)}),
        ("V_RET_REQ_DELETE", "pysim", "RetrieveNotificationsListRequest", {"searchCriteria": ("profileManagementOperation", bits(DELETE))}),
        ("V_RET_REQ_PACKAGES", "sgp32", "RetrieveNotificationsListRequest", {"searchCriteria": ("euiccPackageResults", None)}),
        ("V_REM_REQ_1", "pysim", "NotificationSentRequest", {"seqNumber": 1}),
        ("V_REM_REQ_3", "pysim", "NotificationSentRequest", {"seqNumber": 3}),
        ("V_REM_REQ_99", "pysim", "NotificationSentRequest", {"seqNumber": 99}),
        ("V_REM_REQ_BIG", "pysim", "NotificationSentRequest", {"seqNumber": 1 << 40}),
    )
    requests += tuple(("V_RET_REQ_SEQ_%d" % m[0], "pysim", "RetrieveNotificationsListRequest", {"searchCriteria": ("seqNumber", m[0])}) for m in made)
    for symbol, module, name, value in requests:
        out.blob(symbol, out.encode(module, name, value), "%s by %s" % (name, module))

    # ---- the answers ----
    def retrieve(symbol, seqs, comment, results=()):
        value = ("notificationList", [("otherSignedNotification", signed[s][0]) for s in seqs] + [("profileInstallationResult", r) for r in results])
        octets = bytes(modules["pysim"].type("RetrieveNotificationsListResponse").encode(value))
        decoded = modules["pysim"].type("RetrieveNotificationsListResponse").decode(octets)
        assert decoded[0] == "notificationList" and len(decoded[1]) == len(seqs) + len(results)
        assert b"".join(signed[s][1] for s in seqs) in octets or not seqs
        out.blob(symbol, octets, "RetrieveNotificationsListResponse by pysim: " + comment)

    def listed(symbol, seqs, comment, extra=()):
        mds = [metadata[s][0] for s in seqs] + list(extra)
        out.blob(symbol, out.encode("pysim", "ListNotificationResponse", ("notificationMetadataList", mds)), "ListNotificationResponse by pysim: " + comment)

    every = [m[0] for m in made]
    listed("V_LIST_ALL", every, "every notification, the lowest number first")
    listed("V_LIST_ENABLE", [m[0] for m in made if m[1] == ENABLE], "those of the enable event")
    listed("V_LIST_NONE", [], "a filter that names no event: the empty list")
    listed("V_LIST_INSTALL_WITH_PIR", [m[0] for m in made if m[1] == INSTALL], "the install event, the result's metadata too", [pir_md])
    # Every one, the lowest number first: the list whole, which the card hands out in pieces when it is long (core/src/isdr.c).
    retrieve("V_RET_ALL", every, "every notification: %s" % every)
    # tests/test_notify.c keeps the stand-in result (the next number) and removes 1 and then 3 before it asks for all again.
    retrieve("V_RET_ALL_AFTER_1", [s for s in every if s not in (1, 3)], "after 1 and 3 are removed, the result last", results=(pir,))
    for n in every:
        retrieve("V_RET_SEQ_%d" % n, [n], "number %d" % n)
    retrieve("V_RET_DELETE", [m[0] for m in made if m[1] == DELETE], "the delete event")
    retrieve("V_RET_EMPTY", [], "nothing matches")
    out.blob("V_RET_PIR", bytes(modules["pysim"].type("RetrieveNotificationsListResponse").encode(
        ("notificationList", [("profileInstallationResult", pir)]))), "RetrieveNotificationsListResponse by pysim: the stand-in result")
    out.blob("V_RET_PACKAGES", out.encode("sgp32", "RetrieveNotificationsListResponse", ("euiccPackageResultList", [])),
             "RetrieveNotificationsListResponse by sgp32: no eUICC Package Result")
    out.blob("V_RET_ERROR", out.encode("pysim", "RetrieveNotificationsListResponse", ("notificationsListResultError", 127)),
             "RetrieveNotificationsListResponse by pysim: undefinedError")
    for symbol, value in (("V_REM_OK", 0), ("V_REM_NOTHING", 1), ("V_REM_UNDEFINED", 127)):
        out.blob(symbol, out.encode("pysim", "NotificationSentResponse", {"deleteNotificationStatus": value}), "NotificationSentResponse by pysim: %d" % value)

    head = [C_HEADER + "/*", " * Generated by tools/vectors/notify.py with asn1tools %s and cryptography %s; do not edit." %
            (asn1tools.__version__, __import__("cryptography").__version__),
            " * Each value encoded in DER by the module its comment names, decoded again and its members compared.", " */"]
    for name, part in (("notify_profiles.inc", common), ("metadata.inc", meta), ("notify.inc", out)):
        with open(os.path.join(args.out_dir, name), "w", encoding="utf-8") as f:
            f.write("\n".join(head + part.lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
