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

"""UrdOS: the vectors of tests/test_negative_ipae.c (tests/vectors/negative.inc), written by a second implementation.

The eIM's packages that are wrong, and the packages of the behaviours that test rules out, as the IPAe gets them from
GetEimPackage (GSMA SGP.32 v1.3 clause 6.3.2.6), with the ProvideEimPackageResult each owes (clause 6.3.2.7). Every
message is encoded by asn1tools on the SGP.32 v1.3 module with the modules it imports (the loader of
tools/vectors/eim_codec.py) and read back; the eIM signs with Python's cryptography, the card's results and errors are
signed with the card's key in deterministic ECDSA (tools/vectors/eim_package.py's), so the C test compares the card's
octets with these whole. The card, its eIM and the names are those of tools/vectors/esipa.py (eim1 with the token 1,
V_ADD), whose vectors the C test uses beside these.

Usage:
    negative_reference.py <pySim's esim/asn1/rsp folder> <SGP.32-v1.3.asn1> [tests/vectors/negative.inc]
    negative_reference.py --check <the two inputs> tests/vectors/negative.inc     (exit 1 when the file is not what is written)
"""

from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

from cryptography.hazmat.primitives.asymmetric import ec

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _load(name: str, path: pathlib.Path):
    found = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(found)
    found.loader.exec_module(module)
    return module


pkg = _load("urdos_negative_eim_package", ROOT / "tools" / "vectors" / "eim_package.py")
esipa = _load("urdos_negative_esipa", ROOT / "tools" / "vectors" / "esipa.py")
codec = pkg.codec

EID = esipa.EID
EIM_ID = esipa.EIM_ID
TOKEN = esipa.TOKEN
TX = bytes.fromhex("0A0B0C0D")  # the eimTransactionId of tools/vectors/esipa.py's V_GOT_DP
TX_N = bytes.fromhex("5151")
# deleteEim [9] whose length claims one octet more than the list holds.
DAMAGED_ECO = bytes.fromhex("A9038000")
# The highest sequence number a result of the fallback scenario may take: the Notifications of the switch come first.
SEQ_MAX = 12


def build(pysim_rsp: pathlib.Path, sgp32: pathlib.Path) -> str:
    spec, _parsed = codec.load(pysim_rsp, sgp32)
    ref = codec.Reference(spec)
    out = pkg.Out()
    out.lines[0] = C_HEADER + "/* Written by tests/negative_reference.py; do not edit. */"
    card_key, card_public = pkg.card_keys()[("CARD", "NIST")]
    eim1 = pkg.fixed_key("eim1.example.test", ec.SECP256R1())
    tls_key = pkg.fixed_key("eim-tls.example.test", ec.SECP256R1())
    eim3 = pkg.fixed_key("eim3.example.test", ec.SECP256R1())

    def enc(type_name: str, value) -> bytes:
        data = ref.encode(type_name, value)
        if ref.encode(type_name, spec.decode(type_name, data)) != data:
            sys.exit(f"{type_name}: does not come back from the module as it went in")
        return data

    def spki(key):
        return spec.decode("SubjectPublicKeyInfo", esipa.spki(key))

    def tbs_of(counter: int, euicc_package: tuple, tx: bytes | None = None, eim_id: str = EIM_ID) -> tuple[dict, bytes]:
        signed = {"eimId": eim_id, "eidValue": EID, "counterValue": counter}
        if tx is not None:
            signed["eimTransactionId"] = tx
        signed["euiccPackage"] = euicc_package
        return signed, ref.encode("EuiccPackageSigned", signed)

    def package(counter: int, euicc_package: tuple, tx: bytes | None = None, eim_id: str = EIM_ID, signature: bytes | None = None) -> bytes:
        signed, tbs = tbs_of(counter, euicc_package, tx, eim_id)
        if signature is None:
            signature = pkg.raw_signature(eim1, tbs + pkg.token_object(TOKEN))
        return enc("EuiccPackageRequest", {"euiccPackageSigned": signed, "eimSignature": signature})

    def card_signed(kind: str, data: dict) -> bytes:
        type_name, member, sign = {"result": ("EuiccPackageResultDataSigned", "euiccPackageResultSigned", "euiccSignEPR"),
                                   "error": ("EuiccPackageErrorDataSigned", "euiccPackageErrorSigned", "euiccSignEPE")}[kind]
        tbs = ref.encode(type_name, data)
        signature = pkg.raw_signature(card_key, tbs + pkg.token_object(TOKEN))
        pkg.verify_raw(card_public, tbs + pkg.token_object(TOKEN), signature)
        data_member = "euiccPackageResultDataSigned" if kind == "result" else "euiccPackageErrorDataSigned"
        return enc("EuiccPackageResult", (member, {data_member: data, sign: signature}))

    def result(counter: int, seq: int, results: list, tx: bytes | None = None) -> bytes:
        data = {"eimId": EIM_ID, "counterValue": counter}
        if tx is not None:
            data["eimTransactionId"] = tx
        data["seqNumber"] = seq
        data["euiccResult"] = results
        return card_signed("result", data)

    def got(symbol: str, request: bytes, comment: str) -> None:
        out.blob(symbol, enc("GetEimPackageResponse", ("euiccPackageRequest", spec.decode("EuiccPackageRequest", request))), comment)

    def provide(symbol: str, answer: bytes, comment: str) -> None:
        out.blob(symbol, enc("ProvideEimPackageResult", {"eidValue": EID, "eimPackageResult": ("euiccPackageResult", spec.decode("EuiccPackageResult", answer))}),
                 comment)

    dp2 = ("psmoList", [("setDefaultDpAddress", {"defaultDpAddress": "dp2.example.test"})])

    # ---- the wrong packages (clause 5.9.1, pages 123 and 124) ----
    random_signature = hashlib.sha256(b"a random eimSignature").digest() * 2
    got("N_GOT_BAD_SIGNATURE", package(5, dp2, TX_N, signature=random_signature),
        "GetEimPackageResponse: setDefaultDpAddress dp2.example.test, counter 5, eimTransactionId 5151, 64 random octets as eimSignature")
    provide("N_PROVIDE_BAD_SIGNATURE", enc("EuiccPackageResult", ("euiccPackageErrorUnsigned", {"eimId": EIM_ID, "eimTransactionId": TX_N, "associationToken": TOKEN})),
            "ProvideEimPackageResult: euiccPackageErrorUnsigned with the eimId, the eimTransactionId and the token 1 configured for eim1")
    got("N_GOT_UNKNOWN_EIM", package(5, dp2, TX_N, eim_id="eim9.example.test"),
        "GetEimPackageResponse: the same package from eim9.example.test, which the card does not know, signed by eim1's key")
    provide("N_PROVIDE_UNKNOWN_EIM", enc("EuiccPackageResult", ("euiccPackageErrorUnsigned", {"eimId": "eim9.example.test", "eimTransactionId": TX_N})),
            "ProvideEimPackageResult: euiccPackageErrorUnsigned with eim9's eimId and the eimTransactionId, no token (none is configured for eim9)")
    provide("N_PROVIDE_DP_REPLAY", card_signed("error", {"eimId": EIM_ID, "counterValue": 1, "eimTransactionId": TX, "euiccPackageErrorCode": 4}),
            "ProvideEimPackageResult: euiccPackageErrorSigned replayError for esipa.inc's V_GOT_DP sent again")
    # A package whose list holds listEim and then an item that runs past the list: listEim's result, processingTerminated.
    signed, tbs = tbs_of(1, ("ecoList", []), TX)
    body = codec.content(tbs)
    if body[-2:] != b"\xA1\x00":
        sys.exit("the empty ecoList is not the last member of euiccPackageSigned")
    with_list = codec.content(ref.encode("EuiccPackageSigned", dict(signed, euiccPackage=("ecoList", [("listEim", {})]))))
    if with_list[:-4] != body[:-2] or with_list[-4:-2] != b"\xA1\x02":
        sys.exit("the ecoList with listEim is not the empty one's place")
    listed = codec.content(with_list[-4:])
    tbs = codec.tlv("30", body[:-2] + codec.tlv("A1", listed + DAMAGED_ECO))
    damaged = codec.tlv("BF51", tbs + codec.tlv("5F37", pkg.raw_signature(eim1, tbs + pkg.token_object(TOKEN))))
    out.blob("N_GOT_DAMAGED_ITEM", codec.tlv("BF4F", damaged),
             "GetEimPackageResponse: a signed package, counter 1, whose ecoList holds listEim and an item that runs past the list")
    provide("N_PROVIDE_DAMAGED_ITEM", result(1, 1, [("listEimResult", ("eimIdList", [{"eimId": EIM_ID, "eimIdType": 2}])), ("processingTerminated", 2)], TX),
            "ProvideEimPackageResult: listEim's result, then processingTerminated unknownOrDamagedCommand, seq 1")

    # ---- an enable after setFallbackAttribute, and a delete while the Fallback Profile is enabled by that enable ----
    first, second = pkg.ICCID_CARD_FIRST, pkg.ICCID_CARD_SECOND
    got("N_GOT_SET_FALLBACK", package(1, ("psmoList", [("setFallbackAttribute", {"iccid": second})])),
        "GetEimPackageResponse: setFallbackAttribute of the second profile, counter 1")
    provide("N_PROVIDE_SET_FALLBACK", result(1, 1, [("setFallbackAttributeResult", 0)]), "ProvideEimPackageResult: setFallbackAttributeResult ok, seq 1")
    got("N_GOT_ENABLE_FALLBACK", package(2, ("psmoList", [("enable", {"iccid": second})])),
        "GetEimPackageResponse: enable the second profile (the Fallback Profile), counter 2, no rollbackFlag")
    provide("N_PROVIDE_ENABLE_FALLBACK", result(2, 2, [("enableResult", 0)]), "ProvideEimPackageResult: enableResult ok, seq 2")
    got("N_GOT_DELETE_FIRST", package(3, ("psmoList", [("delete", {"iccid": first})])),
        "GetEimPackageResponse: delete the first profile, disabled, counter 3")
    for seq in range(3, SEQ_MAX + 1):
        provide(f"N_PROVIDE_DELETE_FIRST_S{seq}", result(3, seq, [("deleteResult", 0)]), f"ProvideEimPackageResult: deleteResult ok, seq {seq}")
    for seq in range(1, SEQ_MAX + 1):
        out.blob(f"N_ACK_S{seq}", enc("ProvideEimPackageResultResponse", ("eimAcknowledgements", [seq])), f"eimAcknowledgements: {seq}")

    # ---- eIM configuration changed by eCOs: the polls go on ----
    entry3 = {"eimId": "eim3.example.test", "counterValue": 0, "eimPublicKeyData": ("eimPublicKey", spki(eim3))}
    got("N_GOT_ADD_EIM3", package(1, ("ecoList", [("addEim", entry3)])), "GetEimPackageResponse: addEim of eim3 (no eimFqdn, so no target), counter 1")
    provide("N_PROVIDE_ADD_EIM3", result(1, 1, [("addEimResult", ("addEimResultCode", 0))]), "ProvideEimPackageResult: addEimResult ok, seq 1")
    got("N_GOT_DELETE_EIM3", package(2, ("ecoList", [("deleteEim", {"eimId": "eim3.example.test"})])), "GetEimPackageResponse: deleteEim of eim3, counter 2")
    provide("N_PROVIDE_DELETE_EIM3", result(2, 2, [("deleteEimResult", 0)]), "ProvideEimPackageResult: deleteEimResult ok, seq 2")

    # ---- a download trigger with nothing in it (clause 2.11.1.3: both members OPTIONAL) ----
    out.blob("N_GOT_TRIGGER_EMPTY", enc("GetEimPackageResponse", ("profileDownloadTriggerRequest", {})),
             "GetEimPackageResponse: profileDownloadTriggerRequest with neither member")

    # ---- an eIM whose eimId is an OID, with no eimFqdn (clause 4.3; AddInitialEim, clause 5.9.4) ----
    oid_entry = {"eimId": "2.999.1", "eimIdType": 1, "counterValue": 0, "associationToken": -1,
                 "eimPublicKeyData": ("eimPublicKey", spki(eim1)), "trustedPublicKeyDataTls": ("trustedEimPkTls", spki(tls_key)),
                 "eimSupportedProtocol": (b"\x80", 1), "euiccCiPKId": pkg.CI_NIST}
    out.blob("N_ADD_OID", enc("AddInitialEimRequest", {"eimConfigurationDataList": [oid_entry]}),
             "AddInitialEimRequest: eimId 2.999.1 (eimIdTypeOid, under the example arc of ITU-T X.660), no eimFqdn")
    return out.text()


def main(argv: list[str]) -> int:
    check = "--check" in argv
    args = [a for a in argv[1:] if a != "--check"]
    if len(args) not in (2, 3):
        sys.exit(__doc__)
    text = build(pathlib.Path(args[0]), pathlib.Path(args[1]))
    if len(args) == 2:
        sys.stdout.write(text)
        return 0
    target = pathlib.Path(args[2])
    if check:
        if not target.is_file() or target.read_text(encoding="utf-8") != text:
            print(f"{target} is not what this script writes")
            return 1
        print(f"{target}: as written")
        return 0
    target.write_text(text, encoding="utf-8")
    print(f"{target}: {len(text.splitlines())} lines")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
