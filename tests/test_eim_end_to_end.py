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

"""UrdOS test: an eIM's package end to end through urdos-host.

The workstation card on a flash image of the reference profile with the packed test identity (tests/sgp33_lib.py
card_image), driven as tests/sgp33_lib.py's S_IPAd drives it, PROFILE_OPERATIONAL1 installed by the simulated SM-DP+ of
tests/sgp33_download.py. Then, with an eIM key made here (P-256, Python's cryptography) and every request and expected
value encoded and decoded by asn1tools on the SGP.32 v1.3 module with the modules it imports (tools/vectors/eim_codec.py
`load`):

  AddInitialEim 'BF57'           the eIM with a token asked for: addInitialEimOk with the card's token (clause 5.9.4)
  GetEimConfigurationData 'BF55' the eIM as added (clause 5.9.18)
  LoadEuiccPackage 'BF51'        an enable of PROFILE_OPERATIONAL1 with rollbackFlag, signed by the eIM over
                                 euiccPackageSigned and the associationToken data object (clause 2.11.1.1): the signed
                                 result, its signature verified with the public key of the card's CERT.EUICC.ECDSA from
                                 GetCerts, that certificate verified under the CERT.EUM.ECDSA beside it (clauses 5.9.1,
                                 2.11.2.1, 5.9.10); the REFRESH after it, the switch at the reset (clause 3.3.1)
  RetrieveNotificationsList      the kept result, octet for octet (clause 5.9.11)
  the same package again         euiccPackageErrorSigned replayError, signed: the counter moved (clause 5.9.1)
  ProfileRollback 'BF58'         ok with the new result: the same eimId, counterValue and eimTransactionId, the results
                                 and rollbackResult behind them, a sequence number not used, signed; the old result gone
                                 (clause 5.9.16)
  the next counter               a listEim package taken, its result signed
  ImmediateEnable 'BF5A'         right after the download: immediateEnableNotAvailable, the download's session context
                                 being there (clause 5.9.15)

Usage: test_eim_end_to_end.py <urdos-mkimage> <urdos-host> <work dir>
Exit 77 (skipped) without asn1tools, pySim's module, the SGP.32 v1.3 module or the SGP.26 certificates.
"""
from __future__ import annotations

import hashlib
import os
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "tools" / "vectors"))

LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
PYSIM = pathlib.Path(os.environ.get("URDOS_PYSIM_CHECKOUT") or "/nonexistent/URDOS_PYSIM_CHECKOUT") / "pySim/esim/asn1/rsp"
SGP32 = LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"
EIM_ID = "eim.example.test"
TRANSACTION = bytes.fromhex("0102030405060708")
# RetrieveNotificationsList with searchCriteria euiccPackageResults [2] NULL (SGP.32 v1.3 clause 5.9.11).
RETRIEVE_RESULTS = bytes.fromhex("BF2B04A0028200")


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__)
        return 2
    try:
        import eim_codec
        import sgp33_download
        import sgp33_lib
        import tca_initialise
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
    except ImportError as missing:
        print(f"skipped: {missing}")
        return 77
    if not PYSIM.exists() or not SGP32.exists():
        print("skipped: pySim's module or the SGP.32 v1.3 module is not on this machine")
        return 77
    spec, _parsed = eim_codec.load(PYSIM, SGP32)
    ref = eim_codec.Reference(spec)
    tlv = eim_codec.tlv
    mkimage, host, work = argv[1], argv[2], pathlib.Path(argv[3])
    try:
        flash, identity = sgp33_lib.card_image(mkimage, work)
    except sgp33_lib.Unavailable as why:
        print(f"skipped: {why}")
        return 77

    problems: list[str] = []
    steps = 0
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    eim_key = ec.derive_private_key(int.from_bytes(hashlib.sha256(EIM_ID.encode()).digest(), "big") % (order - 1) + 1, ec.SECP256R1())
    spki = eim_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def raw_signature(message: bytes) -> bytes:
        r, s = decode_dss_signature(eim_key.sign(message, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def verifies(public, message: bytes, signature: bytes) -> bool:
        der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
        try:
            public.verify(der, message, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        return True

    def token_object(token: int) -> bytes:
        """The associationToken data object behind the signed data (clauses 2.11.1.1 and 2.11.2.1)."""
        return tlv("84", eim_codec.integer(token))

    def package(counter: int, operations: list, eco: bool = False) -> bytes:
        signed = {"eimId": EIM_ID, "eidValue": eid, "counterValue": counter, "eimTransactionId": TRANSACTION,
                  "euiccPackage": ("ecoList" if eco else "psmoList", operations)}
        tbs = ref.encode("EuiccPackageSigned", signed)
        return ref.encode("EuiccPackageRequest", {"euiccPackageSigned": signed, "eimSignature": raw_signature(tbs + token_object(token))})

    def signed_data(result: bytes) -> bytes:
        """euiccPackageResultDataSigned or euiccPackageErrorDataSigned as the card sent it: what its signature covers."""
        return sgp33_lib.first_inner(sgp33_lib.first_inner(result))

    def check_signed(result: bytes, what: str):
        value = ref.decode("EuiccPackageResult", result)
        kind, body = value
        if kind not in ("euiccPackageResultSigned", "euiccPackageErrorSigned"):
            problems.append(f"{what}: {kind}, not a signed answer")
            return None
        signature = body["euiccSignEPR" if kind == "euiccPackageResultSigned" else "euiccSignEPE"]
        if not verifies(card_public, signed_data(result) + token_object(token), signature):
            problems.append(f"{what}: the card's signature does not verify under CERT.EUICC.ECDSA")
            return None
        return value

    def drain(sw: int, step: str) -> int:
        """Proactive commands after an answer: each fetched and answered "performed"; the REFRESHes counted."""
        nonlocal refreshes
        for _ in range(8):
            if sw >> 8 != 0x91:
                return sw
            command, fsw = ipad.card.send(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]))
            if fsw != 0x9000:
                problems.append(f"{step}: FETCH answered {fsw:04X}")
                return fsw
            if len(command) > 6 and command[5] == 0x01:
                # REFRESH: "command performed successfully" (TS 102 223 v18.3 clause 6.8: command details, device
                # identities terminal to UICC, result '00'), as tests/test_rfm.c answers a proactive command.
                refreshes += 1
                response = bytes([0x81, 0x03, command[4], command[5], command[6], 0x82, 0x02, 0x82, 0x81, 0x83, 0x01, 0x00])
            else:
                response = tca_initialise.terminal_response(command)
            _, sw = ipad.card.send(bytes([0x80, 0x14, 0x00, 0x00, len(response)]) + response)
        return sw

    def profile_state(iccid: bytes):
        data, sw = ipad.store_data(ref.encode("ProfileInfoListRequest", {"searchCriteria": ("iccid", iccid), "tagList": bytes.fromhex("5A9F70")}))
        if sw != 0x9000:
            return None
        listed = ref.decode("ProfileInfoListResponse", data)
        return listed[1][0].get("profileState") if listed[0] == "profileInfoListOk" and listed[1] else None

    refreshes = 0
    ipad = sgp33_lib.Ipad(host, flash)
    try:
        problems += ipad.initialization_sequence()
        problems += ipad.open_channel_and_select_isdr()
        _aid, more = sgp33_download.install(ipad, identity, 1, seed="g7m end to end")
        problems += more
        if problems:
            raise RuntimeError("the card is not ready")
        # Right after the download the session context of clause 5.9.15 is there (the end of the installation records
        # it, core/src/rsp_session.c), immediate enabling is not activated: immediateEnableNotAvailable, not noSessionContext.
        data, sw = ipad.store_data(ref.encode("ImmediateEnableRequest", {"refreshFlag": False}))
        if sw != 0x9000 or ref.decode("ImmediateEnableResponse", data) != {"immediateEnableResult": 1}:
            problems.append(f"ImmediateEnable after the download answered {sw:04X} {data.hex().upper()}")
        else:
            steps += 1
        data, sw = ipad.store_data(bytes.fromhex("BF3E035C015A"))
        eid = ref.decode("GetEuiccDataResponse", data)["eidValue"] if sw == 0x9000 else b""
        if len(eid) != 16:
            raise RuntimeError(f"GetEID answered {sw:04X}")

        # The card's certificates (clause 5.9.10): the result is verified with CERT.EUICC.ECDSA, which the EUM signed.
        data, sw = ipad.store_data(bytes.fromhex("BF5600"))
        kind, certs = ref.decode("GetCertsResponse", data) if sw == 0x9000 else ("none", {})
        if kind != "certs":
            raise RuntimeError(f"GetCerts answered {sw:04X} {kind}")
        eum = x509.load_der_x509_certificate(ref.encode("Certificate", certs["eumCertificate"]))
        euicc = x509.load_der_x509_certificate(ref.encode("Certificate", certs["euiccCertificate"]))
        euicc.verify_directly_issued_by(eum)
        card_public = euicc.public_key()
        steps += 1

        # AddInitialEim (clause 5.9.4): one eIM with a token asked for; the card gives its first, 1.
        entry = {"eimId": EIM_ID, "eimIdType": 2, "counterValue": 0, "associationToken": -1,
                 "eimPublicKeyData": ("eimPublicKey", spec.decode("SubjectPublicKeyInfo", spki))}
        data, sw = ipad.store_data(ref.encode("AddInitialEimRequest", {"eimConfigurationDataList": [entry]}))
        added = ref.decode("AddInitialEimResponse", data) if sw == 0x9000 else None
        if added != ("addInitialEimOk", [("associationToken", 1)]):
            raise RuntimeError(f"AddInitialEim answered {sw:04X} {added}")
        token = 1
        steps += 1
        data, sw = ipad.store_data(ref.encode("GetEimConfigurationDataRequest", {}))
        listed = ref.decode("GetEimConfigurationDataResponse", data) if sw == 0x9000 else {}
        configured = listed.get("eimConfigurationDataList", [])
        if len(configured) != 1 or configured[0].get("eimId") != EIM_ID or configured[0].get("associationToken") != 1:
            problems.append(f"GetEimConfigurationData answered {sw:04X} {listed}")
        else:
            steps += 1

        # The package: an enable with rollbackFlag, counter 1.
        enable = package(1, [("enable", {"iccid": sgp33_download.ICCID_OP_PROF1, "rollbackFlag": None})])
        data, sw = ipad.store_data_script(enable)
        first = data
        value = check_signed(data, "the enable's result") if sw >> 8 in (0x90, 0x91) else None
        if value is None or sw >> 8 not in (0x90, 0x91):
            raise RuntimeError(f"LoadEuiccPackage answered {sw:04X}")
        body = value[1]["euiccPackageResultDataSigned"]
        if (body["eimId"], body["counterValue"], body.get("eimTransactionId"), body["euiccResult"]) != (EIM_ID, 1, TRANSACTION, [("enableResult", 0)]):
            problems.append(f"the enable's result holds {body}")
        first_seq = body["seqNumber"]
        steps += 1
        sw = drain(sw, "the enable's REFRESH")
        if refreshes != 1:
            problems.append(f"{refreshes} REFRESH commands after the enable, not one")
        # "UICC Reset" mode (the terminal profile offers no "eUICC Profile State Change"): the device resets the card.
        problems += ipad.initialization_sequence()
        problems += ipad.open_channel_and_select_isdr()
        if profile_state(sgp33_download.ICCID_OP_PROF1) != 1:
            problems.append("PROFILE_OPERATIONAL1 is not enabled after the reset")
        else:
            steps += 1

        # The kept result, octet for octet (clause 5.9.11).
        data, sw = ipad.store_data(RETRIEVE_RESULTS)
        if sw != 0x9000 or first not in data:
            problems.append(f"RetrieveNotificationsList answered {sw:04X} without the enable's result")
        else:
            steps += 1

        # The same package again: the counter moved, replayError, signed (clause 5.9.1).
        data, sw = ipad.store_data_script(enable)
        value = check_signed(data, "the replay")
        if value is None or value[0] != "euiccPackageErrorSigned" or value[1]["euiccPackageErrorDataSigned"]["euiccPackageErrorCode"] != 4:
            problems.append(f"the same package again answered {sw:04X} {value}")
        else:
            steps += 1

        # ProfileRollback (clause 5.9.16) without the refresh flag: at once.
        data, sw = ipad.store_data(ref.encode("ProfileRollbackRequest", {"refreshFlag": False}))
        answer = ref.decode("ProfileRollbackResponse", data) if sw >> 8 in (0x90, 0x91) else {}
        again = ref.encode("EuiccPackageResult", answer["eUICCPackageResult"]) if answer.get("cmdResult") == 0 else b""
        value = check_signed(again, "ProfileRollback's result") if again else None
        if value is None:
            problems.append(f"ProfileRollback answered {sw:04X} {answer}")
        else:
            body = value[1]["euiccPackageResultDataSigned"]
            if (body["eimId"], body["counterValue"], body.get("eimTransactionId"), body["euiccResult"]) != (
                    EIM_ID, 1, TRANSACTION, [("enableResult", 0), ("rollbackResult", 0)]) or body["seqNumber"] <= first_seq:
                problems.append(f"ProfileRollback's result holds {body}")
            else:
                steps += 1
        sw = drain(sw, "ProfileRollback")
        if profile_state(sgp33_download.ICCID_OP_PROF1) != 0:
            problems.append("PROFILE_OPERATIONAL1 is not disabled after ProfileRollback")
        data, sw = ipad.store_data(RETRIEVE_RESULTS)
        if sw != 0x9000 or first in data or again not in data:
            problems.append("RetrieveNotificationsList after ProfileRollback: the old result is there or the new one is not")
        else:
            steps += 1

        # The next counter: an eCO package taken (the rollback's grant is gone with it).
        data, sw = ipad.store_data_script(package(2, [("listEim", {})], eco=True))
        value = check_signed(data, "the listEim result")
        if value is None or value[1]["euiccPackageResultDataSigned"]["euiccResult"] != [("listEimResult", ("eimIdList", [{"eimId": EIM_ID, "eimIdType": 2}]))]:
            problems.append(f"the listEim package answered {sw:04X} {value}")
        else:
            steps += 1
    except RuntimeError as stop:
        problems.append(str(stop))
    finally:
        ipad.close()

    for problem in problems:
        print("FAILED", problem)
    print(f"an eIM's package end to end through urdos-host: {steps} of 11 steps held, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
