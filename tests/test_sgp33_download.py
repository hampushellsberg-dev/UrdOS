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

"""UrdOS test: the SGP.33-1 v1.2 download cases on the card: ES8+ (4.2.3 to 4.2.7),
PrepareDownload (4.2.10) and LoadBoundProfilePackage (4.2.11), sequence by sequence.

Each case is a function case_<clause> in the form of tests/test_sgp33_cases.py, run on a fresh copy of the card's
image, returning per sequence what did not hold. The sequences are SGP.23 v1.14's (SGP.33-1 v1.2 cites it as [8]), the
S_LPAd played by the S_IPAd (SGP.33-1 v1.2 clause 4.2, page 25); the S_SM-DP+ is tests/sgp33_download.py. Every
sequence starts from SGP.33-1 v1.2 Annex G.1.1's common initial state, made with the card's own functions
(sgp33_download.common_initial_state). A problem that begins "INITIAL STATE:" is an initial condition the card cannot
be given (Annex G.1.4's RAT); the sequence is run all the same.

Usage: test_sgp33_download.py <urdos-mkimage> <urdos-host> <work dir> [--record <file>] [--replay <file> [--flip <n>:<offset>]]
        [--only <case>] [--probe-conf-empty]
  --record   keep every card exchange of the run (JSON) for --replay;
  --replay   answer from a recorded run instead of the card (a check of the test: --flip changes one octet of the n-th
             recorded answer's data, counted from 0, at the offset);
  --probe-conf-empty  #CONF_ISDP_PROF1 sent as #CONF_ISDP_EMPTY: not a verdict, a look behind the card's defect R-1
             (dpProprietaryData refused at StoreMetadata) at what the sequences meet after it.
Skipped (77) where the SGP.26 certificates, SGP.23 Annex H's icons or pySim are not on the machine.
"""
from __future__ import annotations

import json
import pathlib
import shutil
import sys
import traceback

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_download as dl  # noqa: E402
import sgp33_lib  # noqa: E402

SKIP = 77


# ---- the shared parts of the sequences ------------------------------------------------------------------------

def start(ipad, identity, seed: str, curve: str = "NIST", prepare: bool = True, rat: bool = False):
    """The general initial conditions of the ES8+ and LoadBoundProfilePackage cases: the common initial state, the
    communication initialised with the ISD-R selected, the Common Mutual Authentication (#GET_EUICC_INFO1,
    #GET_EUICC_CHALLENGE, #AUTHENTICATE_SMDP, the same CI for signing and verification) and, with prepare,
    #PREP_DOWNLOAD_NO_CC answered #R_PREP_DOWNLOAD_NO_CC. With rat, Annex G.1.4's #PPRS_ALLOWED is required."""
    problems = dl.common_initial_state(ipad)
    if rat and not dl.rat_allows_pprs(ipad):
        problems.append("INITIAL STATE: SGP.33-1 v1.2 Annex G.1.4's RAT (#PPRS_ALLOWED) is not on the card (GetRAT: no PPAR), "
                        "so every PPR is forbidden (SGP.22 v2.7 clause 2.9.2.1)")
    smdp = dl.Smdp(ipad, identity, curve, seed=seed)
    problems += smdp.mutual_authentication()
    if prepare:
        data, sw = smdp.prepare_download("NO_CC")
        problems += smdp.check_prepare_ok(data, sw, "IC #PREP_DOWNLOAD_NO_CC")
    return smdp, problems


def segments(smdp, bpp, names: list[str], steps: list[str]) -> list[str]:
    """MTD_STORE_DATA_SCRIPT of each named segment array, each "SW=0x9000 without response data for all STORE DATA
    commands"; the first that does not hold ends it."""
    for name, step in zip(names, steps):
        problems = dl.expect_no_data(smdp.script(getattr(bpp, name)), f"{step} <BPP_SEG_{name[4:].upper()}>")
        if problems:
            return problems
    return []


def pir_last(smdp, bpp, name: str, step: str, final: tuple, iccid=dl.ANY, txid: bool = True) -> tuple[list[str], dict]:
    """A script whose intermediate STORE DATA commands are answered '9000' alone and whose last one '9000' with the Profile
    Installation Result, held to `final`; the euiccSignPIR verified with #PK_EUICC_ECDSA."""
    pir, problems = dl.expect_data_last(smdp.script(getattr(bpp, name)), f"{step} <BPP_SEG_{name[4:].upper()}>")
    if problems:
        return problems, {}
    return smdp.check_pir(pir, step, final, iccid=iccid, txid=txid)


def pir_one(smdp, bpp, name: str, step: str, final: tuple, iccid=dl.ANY, txid: bool = True) -> tuple[list[str], dict]:
    """"SW=0x9000 with the response data ... for one of the STORE DATA commands"."""
    pir, problems = dl.expect_data_one(smdp.script(getattr(bpp, name)), f"{step} <BPP_SEG_{name[4:].upper()}>")
    if problems:
        return problems, {}
    return smdp.check_pir(pir, step, final, iccid=iccid, txid=txid)


def no_profile(smdp, iccid: bytes, step: str) -> list[str]:
    """MTD_STORE_DATA(MTD_GET_PROFILE_INFO(<iccid>, NO_PARAM)): profileInfoListOk :{}, SW '9000'."""
    data, sw = smdp.profile_info(iccid)
    return dl.empty_list(data, sw, f"{step} MTD_GET_PROFILE_INFO({iccid.hex().upper()})")


def installed(smdp, iccid: bytes, aid: bytes, step: str) -> list[str]:
    """profileInfoListOk :{ { ..., iccid <iccid>, isdpAid <ISD_P_AID>, profileState disabled, ... } }, SW '9000'."""
    data, sw = smdp.profile_info(iccid)
    info, _, problems = dl.one_profile(data, sw, f"{step} MTD_GET_PROFILE_INFO")
    if problems:
        return problems
    if info.get("iccid") != iccid or info.get("isdpAid") != aid or info.get("profileState") != 0:
        return [f"{step}: ProfileInfo {info.get('iccid', b'').hex().upper()} {info.get('isdpAid', b'').hex().upper()} "
                f"state {info.get('profileState')}, not {iccid.hex().upper()}, the PIR's <ISD_P_AID> and disabled"]
    return []


def exact_list(data: bytes, sw: int, expected: list[dict], step: str) -> list[str]:
    """A ProfileInfoListResponse equal, octet for octet, to the annex's value encoded in DER (tree's SGP.22 v2.7 module)."""
    want = dl.v27().encode("ProfileInfoListResponse", ("profileInfoListOk", expected))
    if sw != 0x9000 or data != want:
        return [f"{step}: SW {sw:04X} {data[:40].hex().upper()}..., not {want[:40].hex().upper()}..."]
    return []


def run(sequences: dict) -> dict[str, list[str]]:
    """Each sequence on its own; an exception is the sequence's problem, never the case's end."""
    out = {}
    for name, sequence in sequences.items():
        try:
            out[name] = sequence()
        except Exception as error:  # noqa: BLE001  (a test fault or a card that answers what nothing reads)
            out[name] = [f"exception {type(error).__name__}: {error} at {traceback.extract_tb(error.__traceback__)[-1].lineno}"]
    return out


# ---- 4.2.3 ES8+.InitialiseSecureChannel ------------------------------------------------------------------------

def case_4_2_3_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES8+.InitialiseSecureChannel: sequences #01 to #05 of SGP.23 v1.14 4.2.3.2.1 (pages 59 to 62), as SGP.33-1
    v1.2 clause 4.2.3 (pages 28 and 29) has them. Definitions: #S_INIT_SC_PROF1 and #INIT_SC_INVALID_* (Annex D.1.1, pages
    731 and 746), #R_PIR_INVALID_* (Annex D.3.2, pages 828 and 829), MTD_GENERATE_BPP (Annex C, page 698),
    MTD_STORE_DATA_SCRIPT (page 703), <S_SM_DP+_SIGN> (Annex B, page 687), #KEY_TYPE / #KEY_LENGTH / #HOST_ID /
    #INVALID_KEY_TYPE / #INVALID_REMOTE_OP_ID (Annex A.1, pages 663 to 665)."""
    def error_case(name: str, init: str, reason: str, txid: bool = True):
        def sequence() -> list[str]:
            smdp, problems = start(ipad, identity, f"4.2.3.2.1/{name}")
            if problems:
                return problems
            bpp = smdp.generate_bpp(init_sc=init)
            more, _ = pir_last(smdp, bpp, "seg_init", "step 1", ("error", "initialiseSecureChannel", (reason,)), iccid=dl.ABSENT, txid=txid)
            return more
        return sequence

    def seq05() -> list[str]:
        smdp, problems = start(ipad, identity, "4.2.3.2.1/#05")
        if problems:
            return problems
        bpp = smdp.generate_bpp()
        problems = segments(smdp, bpp, ["seg_init", "seg_a0"], ["IC4", "IC5"])
        if problems:
            return problems
        # "SW=0x6A88 or 0x6985 or SW=0x9000 with a ProfileInstallationResult containing an ErrorResult"
        answers, _ = dl.answers_of(smdp.script(bpp.seg_init))
        _, data, sw = answers[-1]
        if sw in (0x6A88, 0x6985) and not data:
            return []
        if sw == 0x9000 and data:
            try:
                result = dl.rsp().decode("ProfileInstallationResult", data)
            except Exception:  # noqa: BLE001
                return [f"step 1: {data[:24].hex().upper()} is not a ProfileInstallationResult"]
            if result["profileInstallationResultData"]["finalResult"][0] == "errorResult":
                return []
        return [f"step 1: SW {sw:04X} with {data[:24].hex().upper()}, not '6A88', '6985' or a Profile Installation Result with an ErrorResult"]

    return run({"#01": error_case("#01", "INVALID_OP_ID", "unsupportedRemoteOperationType"),
                "#02": error_case("#02", "INVALID_SIGN", "invalidSignature"),
                "#03": error_case("#03", "INVALID_TRANS_ID", "invalidTransactionId", txid=False),
                "#04": error_case("#04", "INVALID_CRT", "unsupportedCrtValues"),
                "#05": seq05})


# ---- 4.2.4 ES8+.ConfigureISDP --------------------------------------------------------------------------------

def case_4_2_4_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES8+.ConfigureISDP: sequences #01 to #03 of SGP.23 v1.14 4.2.4.2.1 (pages 62 to 64), as SGP.33-1 v1.2 clause
    4.2.4 (page 29) has them. Definitions: #CONF_ISDP_EMPTY, #CONF_ISDP_MAX_LENGTH, #CONF_ISDP_SIZE_EXCEEDED (Annex D.1.1,
    pages 729 and 730), #ADDITIONAL_SMDP_DATA_* (Annex A.1, page 660), #GET_CONF_OP_PROF1 (D.3.1, page 801),
    #R_CONF_OP_PROF1 (D.3.2, page 818), #R_PIR_OK and #R_PIR_INVALID_DATA (pages 830 and 828)."""
    def nominal(name: str, conf: str):
        def sequence() -> list[str]:
            smdp, problems = start(ipad, identity, f"4.2.4.2.1/{name}")
            if problems:
                return problems
            bpp = smdp.generate_bpp(conf=conf)
            problems = segments(smdp, bpp, ["seg_init", "seg_a0", "seg_a1"], ["IC4", "step 1", "step 2"])
            if problems:
                return problems
            problems, info = pir_last(smdp, bpp, "seg_a3", "step 3", ("success",), iccid=dl.ICCID_OP_PROF1)
            if problems:
                return problems
            data, sw = smdp.profile_info(dl.ICCID_OP_PROF1, bytes.fromhex("4FB8"))
            if conf == "EMPTY":
                # { isdpAid <ISD_P_AID> -- dpProprietaryData SHALL not be present }
                return exact_list(data, sw, [{"isdpAid": info["aid"]}], "step 4 #GET_CONF_OP_PROF1")
            # #R_CONF_OP_PROF1: isdpAid and the dpProprietaryData of the request, octet for octet.
            sent = dl.inner(dl.conf_isdp(conf))
            want = dl.tlv(0xBF2D, dl.tlv(0xA0, dl.tlv(0xE3, dl.tlv(0x4F, info["aid"]) + sent)))
            if sw != 0x9000 or data != want:
                return [f"step 4 #GET_CONF_OP_PROF1: SW {sw:04X} {data.hex().upper()}, not #R_CONF_OP_PROF1 {want.hex().upper()}"]
            return []
        return sequence

    def seq03() -> list[str]:
        smdp, problems = start(ipad, identity, "4.2.4.2.1/#03")
        if problems:
            return problems
        bpp = smdp.generate_bpp(conf="SIZE_EXCEEDED")
        problems = segments(smdp, bpp, ["seg_init"], ["IC4"])
        if problems:
            return problems
        more, _ = pir_last(smdp, bpp, "seg_a0", "step 1", ("error", "configureISDP", ("incorrectInputValues",)), iccid=dl.ABSENT)
        return more

    return run({"#01": nominal("#01", "EMPTY"), "#02": nominal("#02", "MAX_LENGTH"), "#03": seq03})


# ---- 4.2.5 ES8+.StoreMetadata ------------------------------------------------------------------------------------

def case_4_2_5_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES8+.StoreMetadata: sequences #01 to #05 and #07 to #10 of SGP.23 v1.14 4.2.5.2.1 (pages 65 to 76), as SGP.33-1
    v1.2 clause 4.2.5 (pages 30 and 31) lists them (#06 VOID there). #10 is v1.14's "Icon Type is set but icon is not"
    (VOID in v1.16). Definitions: #FULL_METADATA (D.1.1, page 730), #METADATA_WITH_JPG / _NO_CLASS / _WITH_PPR2 /
    _WITH_PPR1_PPR2 / _PPR_NO_OWNER / _WILDCARD / _WITHOUT_ICON / _OP_PROF1 (pages 731 to 745), #GET_METADATA_OP_PROF1 and
    #GET_PPR_OP_PROF1 (D.3.1, pages 801 and 802), #R_GET_METADATA_OP_PROF1 (D.3.2, page 823), #R_PIR_OK,
    #R_PIR_ICCID_ALREADY_EXIST, #R_PIR_METADATA_INVALID (pages 827 to 830), #ICON_OP_PROF1 / #ICON_JPG (Annex A.1, page
    664, the files of Annex H), #MCC_MNC1 / #MCC_MNC_WILDCARD (page 665)."""
    def download(name: str, kind: str, rat: bool):
        smdp, problems = start(ipad, identity, f"4.2.5.2.1/{name}", rat=rat)
        hard = [p for p in problems if not p.startswith("INITIAL STATE")]
        if hard:
            return smdp, problems, None, {}
        bpp = smdp.generate_bpp(meta=dl.metadata(kind))
        more = segments(smdp, bpp, ["seg_init", "seg_a0", "seg_a1"], ["IC4", "IC5", "step 1"])
        if more:
            return smdp, problems + more, None, {}
        more, info = pir_last(smdp, bpp, "seg_a3", "step 2", ("success",), iccid=dl.ICCID_OP_PROF1)
        return smdp, problems + more, bpp, info

    def seq01() -> list[str]:
        smdp, problems, bpp, info = download("#01", "FULL", rat=True)
        if bpp is None or len(problems) > sum(p.startswith("INITIAL STATE") for p in problems):
            return problems
        data, sw = smdp.profile_info(dl.ICCID_OP_PROF1, bytes.fromhex("5A9192939495B6B799"))
        value = dl.metadata_value("FULL")
        want = {k: value[k] for k in ("iccid", "serviceProviderName", "profileName", "iconType", "icon", "profileClass",
                                      "notificationConfigurationInfo", "profileOwner", "profilePolicyRules")}
        return problems + exact_list(data, sw, [want], "step 3 #GET_METADATA_OP_PROF1")

    def seq02() -> list[str]:
        smdp, problems, bpp, info = download("#02", "WITH_JPG", rat=False)
        if bpp is None:
            return problems
        data, sw = smdp.profile_info(dl.ICCID_OP_PROF1)
        found, _, more = dl.one_profile(data, sw, "step 3")
        if more:
            return more
        if found.get("iccid") != dl.ICCID_OP_PROF1 or found.get("iconType") != 0 or found.get("icon") != dl.icon("ICON_JPG.jpg"):
            return [f"step 3: iccid {found.get('iccid', b'').hex().upper()}, iconType {found.get('iconType')}, "
                    f"icon of {len(found.get('icon', b''))} octets: not #ICCID_OP_PROF1, jpg and #ICON_JPG"]
        return []

    def seq03() -> list[str]:
        smdp, problems, bpp, info = download("#03", "NO_CLASS", rat=False)
        if bpp is None:
            return problems
        data, sw = smdp.profile_info(dl.ICCID_OP_PROF1)
        found, _, more = dl.one_profile(data, sw, "step 3")
        if more:
            return more
        if found.get("iccid") != dl.ICCID_OP_PROF1 or found.get("profileClass") != 2:
            return [f"step 3: iccid {found.get('iccid', b'').hex().upper()} profileClass {found.get('profileClass')}, not operational"]
        return []

    def with_pprs(name: str, kind: str, rules):
        def sequence() -> list[str]:
            smdp, problems, bpp, info = download(name, kind, rat=True)
            if bpp is None:
                return problems
            data, sw = smdp.profile_info(dl.ICCID_OP_PROF1, bytes.fromhex("5A99"))
            return problems + exact_list(data, sw, [{"iccid": dl.ICCID_OP_PROF1, "profilePolicyRules": rules}], "step 3 #GET_PPR_OP_PROF1")
        return sequence

    def seq07() -> list[str]:
        # Initial conditions: PROFILE_OPERATIONAL1 installed and Disabled (built with a download of its own: its
        # ConfigureISDP is not the sequence's, as the condition names none); then IC1 to IC6.
        problems = dl.common_initial_state(ipad)
        first = dl.Smdp(ipad, identity, "NIST", seed="4.2.5.2.1/#07/installed")
        problems += first.mutual_authentication("initial condition")
        data, sw = first.prepare_download("NO_CC")
        problems += first.check_prepare_ok(data, sw, "initial condition #PREP_DOWNLOAD_NO_CC")
        if problems:
            return problems
        bpp = first.generate_bpp(conf="EMPTY")
        problems = segments(first, bpp, ["seg_init", "seg_a0", "seg_a1"], ["initial condition"] * 3)
        if problems:
            return problems
        problems, info = pir_last(first, bpp, "seg_a3", "initial condition (PROFILE_OPERATIONAL1 installed)", ("success",), iccid=dl.ICCID_OP_PROF1)
        if problems:
            return problems
        problems = installed(first, dl.ICCID_OP_PROF1, info["aid"], "initial condition (PROFILE_OPERATIONAL1 Disabled)")
        if problems:
            return problems
        smdp = dl.Smdp(ipad, identity, "NIST", seed="4.2.5.2.1/#07")
        problems = smdp.mutual_authentication("IC1")
        data, sw = smdp.prepare_download("NO_CC")
        problems += smdp.check_prepare_ok(data, sw, "IC1 #PREP_DOWNLOAD_NO_CC")
        if problems:
            return problems
        bpp = smdp.generate_bpp()
        problems = segments(smdp, bpp, ["seg_init", "seg_a0"], ["IC5", "IC6"])
        if problems:
            return problems
        more, _ = pir_last(smdp, bpp, "seg_a1", "step 1", ("error", "storeMetadata", ("installFailedDueToIccidAlreadyExistsOnEuicc",)),
                           iccid=dl.ICCID_OP_PROF1)
        return more

    def invalid(name: str, kind: str, reasons: tuple):
        def sequence() -> list[str]:
            smdp, problems = start(ipad, identity, f"4.2.5.2.1/{name}")
            if problems:
                return problems
            bpp = smdp.generate_bpp(meta=dl.metadata(kind))
            problems = segments(smdp, bpp, ["seg_init", "seg_a0"], ["IC4", "IC5"])
            if problems:
                return problems
            more, _ = pir_last(smdp, bpp, "seg_a1", "step 1", ("error", "storeMetadata", reasons))
            return more
        return sequence

    return run({"#01": seq01, "#02": seq02, "#03": seq03,
                "#04": with_pprs("#04", "WITH_PPR2", dl.PPR2),
                "#05": with_pprs("#05", "WITH_PPR1_PPR2", dl.PPR1_PPR2),
                "#07": seq07,
                # #R_PIR_METADATA_INVALID: scp03tStructureError OR incorrectInputValues; the NOTEs: pprNotAllowed or
                # installFailedDueToUnknownError (#08), pprNotAllowed (#09) MAY be returned.
                "#08": invalid("#08", "PPR_NO_OWNER", ("scp03tStructureError", "incorrectInputValues", "pprNotAllowed", "installFailedDueToUnknownError")),
                "#09": invalid("#09", "WILDCARD", ("scp03tStructureError", "incorrectInputValues", "pprNotAllowed")),
                "#10": invalid("#10", "WITHOUT_ICON", ("scp03tStructureError", "incorrectInputValues"))})


# ---- 4.2.6 ES8+.ReplaceSessionKeys ---------------------------------------------------------------------------------

def case_4_2_6_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES8+.ReplaceSessionKeys: sequence #01 of SGP.23 v1.14 4.2.6.2.1 (pages 80 and 81), as SGP.33-1 v1.2 clause
    4.2.6 (pages 31 and 32) has it: #REPLACE_S_KEYS_REQ_INV_SIZE (D.1.1, page 745; #PPK_*_INV_SIZE, Annex A.1, page 666),
    the UPP protected with the session keys (the sequence's MTD_GENERATE_BPP overriding), #R_PIR_PPK_INV (page 830)."""
    def seq01() -> list[str]:
        smdp, problems = start(ipad, identity, "4.2.6.2.1/#01")
        if problems:
            return problems
        bpp = smdp.generate_bpp(ppk="INV_SIZE")
        problems = segments(smdp, bpp, ["seg_init", "seg_a0", "seg_a1"], ["IC4", "IC5", "IC6"])
        if problems:
            return problems
        more, _ = pir_last(smdp, bpp, "seg_a2", "step 1", ("error", "replaceSessionKeys", ("incorrectInputValues", "scp03tStructureError",
                                                                                         "scp03tSecurityError")))
        return more

    return run({"#01": seq01})


# ---- 4.2.7 ES8+.LoadProfileElements ------------------------------------------------------------------------------

def case_4_2_7_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES8+.LoadProfileElements: sequences #01 to #10 of SGP.23 v1.14 4.2.7.2.1 (pages 82 to 91), as SGP.33-1 v1.2
    clause 4.2.7 (pages 32 and 33) lists them. Definitions: #METADATA_ICCID_MISMATCH / _MCCMNC_MISMATCH / _OP_PROF9 /
    _OP1_GID1GID2_PRESENT / _OP9_GID1GID2_MISSING (D.1.1, pages 731 to 742), #REPLACE_S_KEYS_REQ (page 745, <PPK_ENC>,
    <PPK_MAC>, <PPK_INIT_MAC>: Annex B, page 686), #GET_PROFILES_OWNERS (D.3.1, page 803), #R_PIR_DATA_MISMATCH,
    #R_PIR_SECU_INVALID, #R_PIR_OK, #R_PIR_OK_PROF9 (D.3.2, pages 822 to 831), PROFILE_OPERATIONAL1, 2 and 9 (Annex E,
    pages 868 to 872), #ICCID_OP_PROF2 / #GID1 / #GID2 / #MCC_MNC9 (Annex A.1, pages 663 to 665)."""
    mismatch = ("error", "loadProfileElements", ("installFailedDueToDataMismatch",))
    security = ("error", "loadProfileElements", ("incorrectInputValues", "scp03tStructureError", "scp03tSecurityError"))
    # #05 (a wrong S-ENC): the plaintext carries no check of the key, so garbage that
    # ends in a valid padding (GP Card Spec v2.4 B.2.3) reaches the interpreter and
    # is a PE error, installFailedDueToPEProcessingError (SGP.22 v2.7 Table 4b, page
    # 44): 12 of 1500 runs, each exactly a run whose first segment's padding passed.
    wrong_enc = ("error", "loadProfileElements", security[2] + ("installFailedDueToPEProcessingError",))

    def data_mismatch(name: str, kind: str, number: int, rat: bool, gone: list[bytes]):
        def sequence() -> list[str]:
            smdp, problems = start(ipad, identity, f"4.2.7.2.1/{name}", rat=rat)
            if [p for p in problems if not p.startswith("INITIAL STATE")]:
                return problems
            bpp = smdp.generate_bpp(meta=dl.metadata(kind), upp_der=dl.upp(number))
            more = segments(smdp, bpp, ["seg_init", "seg_a0", "seg_a1"], ["IC4", "IC5", "IC6"])
            if more:
                return problems + more
            more, _ = pir_one(smdp, bpp, "seg_a3", "step 1", mismatch)
            if more:
                return problems + more
            for step, iccid in enumerate(gone, start=2):
                more += no_profile(smdp, iccid, f"step {step}")
            return problems + more
        return sequence

    def keys(name: str, override: str):
        def sequence() -> list[str]:
            smdp, problems = start(ipad, identity, f"4.2.7.2.1/{name}")
            if problems:
                return problems
            bpp = smdp.generate_bpp(ppk="REQ", override=override)
            problems = segments(smdp, bpp, ["seg_init", "seg_a0", "seg_a1", "seg_a2"], ["IC4", "IC5", "IC6", "IC7"])
            if problems:
                return problems
            problems, _ = pir_one(smdp, bpp, "seg_a3", "step 1", wrong_enc if override == "S_ENC" else security)
            return problems + no_profile(smdp, dl.ICCID_OP_PROF1, "step 2")
        return sequence

    def seq06() -> list[str]:
        smdp, problems = start(ipad, identity, "4.2.7.2.1/#06")
        if problems:
            return problems
        bpp = smdp.generate_bpp()
        problems = segments(smdp, bpp, ["seg_init", "seg_a0", "seg_a1"], ["IC4", "IC5", "IC6"])
        if problems:
            return problems
        # Step 1: every STORE DATA of <BPP_SEG_A3> but the last, each '9000' alone; step 2 (the reset) before the last.
        problems = dl.expect_no_data(smdp.script(bpp.seg_a3, stop_before_last=True), "step 1 <BPP_SEG_A3>")
        if problems:
            return problems
        problems = [f"step 2: {p}" for p in ipad.initialization_sequence()] + [f"step 3: {p}" for p in ipad.open_channel_and_select_isdr()]
        return problems + no_profile(smdp, dl.ICCID_OP_PROF1, "step 4")

    def seq07() -> list[str]:
        smdp, problems = start(ipad, identity, "4.2.7.2.1/#07")
        if problems:
            return problems
        # #UPP_OP_PROF1 overriding: the iccid of the ProfileHeader element #ICCID_OP_PROF2.
        bpp = smdp.generate_bpp(upp_der=dl.upp(1, header_iccid=dl.ICCID_OP_PROF2))
        problems = segments(smdp, bpp, ["seg_init", "seg_a0", "seg_a1"], ["IC4", "IC5", "IC6"])
        if problems:
            return problems
        problems, info = pir_last(smdp, bpp, "seg_a3", "step 1", ("success",), iccid=dl.ICCID_OP_PROF1)
        if problems:
            return problems
        return installed(smdp, dl.ICCID_OP_PROF1, info["aid"], "step 2")

    def seq08() -> list[str]:
        smdp, problems = start(ipad, identity, "4.2.7.2.1/#08", rat=True)
        if [p for p in problems if not p.startswith("INITIAL STATE")]:
            return problems
        bpp = smdp.generate_bpp(meta=dl.metadata("OP_PROF9"), upp_der=dl.upp(9))
        more = segments(smdp, bpp, ["seg_init", "seg_a0", "seg_a1"], ["IC4", "IC5", "IC6"])
        if more:
            return problems + more
        more, info = pir_last(smdp, bpp, "seg_a3", "step 1", ("success",), iccid=dl.ICCID_OP_PROF9)
        if more:
            return problems + more
        data, sw = smdp.send(dl.rsp().encode("ProfileInfoListRequest", {"tagList": bytes.fromhex("B7")}))
        return problems + exact_list(data, sw, [{"profileOwner": {"mccMnc": dl.MCC_MNC9, "gid1": dl.GID1, "gid2": dl.GID2}}],
                                     "step 2 #GET_PROFILES_OWNERS")

    return run({"#01": data_mismatch("#01", "ICCID_MISMATCH", 1, False, [dl.ICCID_OP_PROF1, dl.ICCID_OP_PROF2]),
                "#02": data_mismatch("#02", "MCCMNC_MISMATCH", 1, True, [dl.ICCID_OP_PROF1]),
                "#03": keys("#03", "S_MAC_CHAIN"), "#04": keys("#04", "S_MAC"), "#05": keys("#05", "S_ENC"),
                "#06": seq06, "#07": seq07, "#08": seq08,
                "#09": data_mismatch("#09", "OP1_GID1GID2_PRESENT", 1, True, [dl.ICCID_OP_PROF1]),
                "#10": data_mismatch("#10", "OP9_GID1GID2_MISSING", 9, False, [dl.ICCID_OP_PROF9])})


# ---- 4.2.10 ES10b.PrepareDownload --------------------------------------------------------------------------------

def prepare_nominal(ipad, identity, curve: str, case: str) -> dict[str, list[str]]:
    """Sequences #01 to #03 of TC_eUICC_ES10b.PrepareDownloadNIST (SGP.23 v1.14 4.2.10.2.1, pages 95 to 97); BRP the same
    with every key and certificate on brainpoolP256r1 (4.2.10.2.2, page 97)."""
    def sequence(name: str, kind: str):
        def body() -> list[str]:
            smdp, problems = start(ipad, identity, f"{case}/{name}", curve=curve, prepare=False)
            if problems:
                return problems
            data, sw = smdp.prepare_download(kind)
            problems = smdp.check_prepare_ok(data, sw, f"step 1 #PREP_DOWNLOAD_{kind}", cc=kind != "NO_CC")
            if kind == "RETRY_CC" and smdp.euicc_otpk == smdp.sent_bpp_otpk:
                problems.append("step 1: the <OTPK_EUICC_ECKA> in euiccSigned2 is the one of #PREP_DOWNLOAD_RETRY_CC")
            return problems
        return body

    return run({"#01": sequence("#01", "NO_CC"), "#02": sequence("#02", "WITH_CC"), "#03": sequence("#03", "RETRY_CC")})


def case_4_2_10_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.PrepareDownloadNIST: sequences #01 to #03 of SGP.23 v1.14 4.2.10.2.1 (pages 95 to 97), as SGP.33-1 v1.2
    clause 4.2.10 (page 35) has them; the NIST CI, #CERT_S_SM_DPauth_ECDSA and #CERT_S_SM_DPpb_ECDSA of SGP.26 Variant O.
    Definitions: #PREP_DOWNLOAD_NO_CC / _WITH_CC / _RETRY_CC (D.3.1, page 808), #R_PREP_DOWNLOAD_NO_CC / _WITH_CC
    (D.3.2, pages 831 and 832), <EUICC_SIGNATURE2> and <S_SM_DP+_SIGNATURE2> (Annex B, pages 683 and 687),
    MTD_GENERATE_HASHED_CC (Annex C, page 699), #CONFIRMATION_CODE1 (Annex A.1, page 660)."""
    return prepare_nominal(ipad, identity, "NIST", "4.2.10.2.1")


def case_4_2_10_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.PrepareDownloadBRP: sequences #01 to #03 of SGP.23 v1.14 4.2.10.2.2 (page 97: #01 to #03 of
    4.2.10.2.1 with all keys and certificates on brainpoolP256r1), as SGP.33-1 v1.2 clause 4.2.10 (pages 35 and 36) has
    them; the BRP CI and certificates of SGP.26 Variant O. Definitions as case_4_2_10_2_1."""
    return prepare_nominal(ipad, identity, "BRP", "4.2.10.2.2")


def case_4_2_10_2_4(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.PrepareDownloadErrorCases: sequences #01 to #08 of SGP.23 v1.14 4.2.10.2.4 (pages 97 to 101), as SGP.33-1
    v1.2 clause 4.2.10 (pages 36 and 37) has them, on the NIST CI. Definitions: #PREP_DOWNLOAD_INVALID_CC / _INV_CERT /
    _CERT_SMDP2 / _INV_SIGN / _INV_TRANS_ID / _NO_AUTH / _INV_OID, #PREP_DOWN_INV_CURVE (D.3.1, pages 805 to 808),
    #R_PREP_DOWNLOAD_INV_CERT / _INV_SIGN, #R_PREP_DOWN_INV_TRANS_ID / _NO_SESSION / _INV_CURVE (D.3.2, page 831),
    #CERT_S_SM_DPpb_INV_SIGN / _INV_CURVE / #CERT_S_SM_DP2pb_ECDSA (Annex A.2, page 678), <RANDOM_SM_DP+_SIGN> (Annex B,
    page 687)."""
    def error(name: str, kind: str, code: str, check_txid: bool = True):
        def body() -> list[str]:
            smdp, problems = start(ipad, identity, f"4.2.10.2.4/{name}", prepare=False)
            if problems:
                return problems
            data, sw = smdp.prepare_download(kind)
            return smdp.check_prepare_error(data, sw, f"step 1 #PREP_DOWNLOAD_{kind}", code, check_txid)
        return body

    def seq01() -> list[str]:
        smdp, problems = start(ipad, identity, "4.2.10.2.4/#01", prepare=False)
        if problems:
            return problems
        data, sw = smdp.prepare_download("INVALID_CC")
        # "SW different from 0x9000 without response data or SW=0x9000 with a response data containing a downloadResponseError"
        if sw != 0x9000 and not data:
            return []
        if sw == 0x9000:
            try:
                if dl.rsp().decode("PrepareDownloadResponse", data)[0] == "downloadResponseError":
                    return []
            except Exception:  # noqa: BLE001
                pass
        return [f"step 1: SW {sw:04X} with {data[:24].hex().upper()}, not an error SW alone or a downloadResponseError"]

    def seq06() -> list[str]:
        problems = dl.common_initial_state(ipad)
        problems += [f"IC1: {p}" for p in ipad.initialization_sequence()] + [f"IC2: {p}" for p in ipad.open_channel_and_select_isdr()]
        smdp = dl.Smdp(ipad, identity, "NIST", seed="4.2.10.2.4/#06")
        data, sw = smdp.send(dl.rsp().encode("GetEuiccInfo1Request", {}))
        try:
            info1 = dl.rsp().decode("EUICCInfo1", data)
        except Exception:  # noqa: BLE001
            info1 = {}
        # "Extract the highest priority CI from <EUICC_CI_PK_ID_LIST_FOR_VERIFICATION> and choose #CERT_S_SM_DPpb_ECDSA
        # according to this CI curve."
        listed = info1.get("euiccCiPKIdListForVerification", [])
        if sw != 0x9000 or not listed:
            return problems + [f"IC3 #GET_EUICC_INFO1: SW {sw:04X}, no CI for verification"]
        curve = {dl.Pki("NIST").ci_id: "NIST", dl.Pki("BRP").ci_id: "BRP"}.get(listed[0])
        if curve is None:
            return problems + [f"IC3: the highest priority CI {listed[0].hex().upper()} is neither SGP.26 Variant O CI"]
        if curve != "NIST":
            smdp = dl.Smdp(ipad, identity, curve, seed="4.2.10.2.4/#06")
        if problems:
            return problems
        data, sw = smdp.prepare_download("NO_AUTH")
        return smdp.check_prepare_error(data, sw, "step 1 #PREP_DOWNLOAD_NO_AUTH", "noSessionContext", check_txid=False)

    return run({"#01": seq01,
                "#02": error("#02", "INV_CERT", "invalidCertificate"),
                "#03": error("#03", "CERT_SMDP2", "invalidCertificate"),
                "#04": error("#04", "INV_SIGN", "invalidSignature"),
                "#05": error("#05", "INV_TRANS_ID", "invalidTransactionId", check_txid=False),
                "#06": seq06,
                "#07": error("#07", "INV_CURVE", "unsupportedCurve"),
                "#08": error("#08", "INV_OID", "invalidCertificate")})


# ---- 4.2.11 ES10b.LoadBoundProfilePackage ------------------------------------------------------------------------

def load_nominal(ipad, identity, curve: str, case: str) -> dict[str, list[str]]:
    """Sequences #01 and #02 of TC_eUICC_ES10b.LoadBoundProfilePackageNIST (SGP.23 v1.14 4.2.11.2.1, pages 101 to 108); BRP
    the same on brainpoolP256r1 (4.2.11.2.2, page 108)."""
    def body(name: str, ppk):
        def sequence() -> list[str]:
            smdp, problems = start(ipad, identity, f"{case}/{name}", curve=curve)
            if problems:
                return problems
            bpp = smdp.generate_bpp(ppk=ppk)
            names = ["seg_init", "seg_a0", "seg_a1"] + (["seg_a2"] if ppk else [])
            problems = segments(smdp, bpp, names, [f"step {n}" for n in range(1, len(names) + 1)])
            if problems:
                return problems
            step = len(names) + 1
            problems, info = pir_last(smdp, bpp, "seg_a3", f"step {step}", ("success",), iccid=dl.ICCID_OP_PROF1)
            if problems:
                return problems
            return installed(smdp, dl.ICCID_OP_PROF1, info["aid"], f"step {step + 1}")
        return sequence

    return run({"#01": body("#01", None), "#02": body("#02", "REQ")})


def case_4_2_11_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.LoadBoundProfilePackageNIST: sequences #01 and #02 of SGP.23 v1.14 4.2.11.2.1 (pages 101 to 108), as
    SGP.33-1 v1.2 clause 4.2.11 (pages 37 and 38) has them, on the NIST keys. Definitions: MTD_GENERATE_BPP (Annex C, page
    698), #S_INIT_SC_PROF1, #CONF_ISDP_PROF1, #METADATA_OP_PROF1, #REPLACE_S_KEYS_REQ (D.1.1, pages 729 to 746), #UPP_OP_PROF1
    (Annex E GENERIC_PROFILE_STRUCTURE and PROFILE_OPERATIONAL1, pages 858 to 868), #R_PIR_OK (D.3.2, page 830), #SIMA_RESULT_OK (Annex A.1, page 671),
    <ISD_P_AID> (Annex B, page 684)."""
    return load_nominal(ipad, identity, "NIST", "4.2.11.2.1")


def case_4_2_11_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.LoadBoundProfilePackageBRP: sequences #01 and #02 of SGP.23 v1.14 4.2.11.2.2 (page 108: those of
    4.2.11.2.1 with every key and certificate on brainpoolP256r1), as SGP.33-1 v1.2 clause 4.2.11 (page 38) has them.
    Definitions as case_4_2_11_2_1."""
    return load_nominal(ipad, identity, "BRP", "4.2.11.2.2")


def case_4_2_11_2_4(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.LoadBoundProfilePackage_ErrorCases: sequence #01 of SGP.23 v1.14 4.2.11.2.4 (pages 109 and 110) and
    sequence #02 as SGP.33-1 v1.2 clause 4.2.11 writes it out (pages 38 and 39, #RETRIEVE_NOTIF_ALL in its step 4 where
    SGP.23 has #LIST_NOTIF_ALL). Definitions: #UNKNOWN_BPP_SEGMENT (Annex A.1, page 672), #GET_EUICC_CHALLENGE /
    #R_CHALLENGE (D.3.1 page 801, D.3.2 page 818), #RETRIEVE_NOTIF_ALL / #R_RETRIEVE_NOTIF_NONE (D.3.1 page 805, D.3.2 page 834),
    #R_PIR_OK (page 830)."""
    def seq01() -> list[str]:
        smdp, problems = start(ipad, identity, "4.2.11.2.4/#01")
        if problems:
            return problems
        bpp = smdp.generate_bpp()
        problems = segments(smdp, bpp, ["seg_init", "seg_a0"], ["IC4", "IC5"])
        if problems:
            return problems
        problems = dl.expect_sw(smdp.script([dl.UNKNOWN_BPP_SEGMENT]), "step 1 #UNKNOWN_BPP_SEGMENT", (0x6A88,))
        problems += segments(smdp, bpp, ["seg_a1"], ["step 2"])
        if problems:
            return problems
        problems, info = pir_last(smdp, bpp, "seg_a3", "step 3", ("success",), iccid=dl.ICCID_OP_PROF1)
        if problems:
            return problems
        return installed(smdp, dl.ICCID_OP_PROF1, info["aid"], "step 4")

    def seq02() -> list[str]:
        smdp, problems = start(ipad, identity, "4.2.11.2.4/#02")
        if problems:
            return problems
        bpp = smdp.generate_bpp()
        problems = segments(smdp, bpp, ["seg_init", "seg_a0", "seg_a1"], ["IC4", "IC5", "IC6"])
        if problems:
            return problems
        _, problems = smdp.get_challenge("step 1 #GET_EUICC_CHALLENGE")
        problems += dl.expect_sw(smdp.script(bpp.seg_a3), "step 2 <BPP_SEG_A3>", (0x6A88, 0x6985))
        problems += no_profile(smdp, dl.ICCID_OP_PROF1, "step 3")
        module = dl.rsp()
        data, sw = smdp.send(module.encode("RetrieveNotificationsListRequest", {"searchCriteria": ("profileManagementOperation", dl.ALL_EVENTS)}))
        if sw != 0x9000 or data != bytes.fromhex("BF2B02A000"):
            problems.append(f"step 4 #RETRIEVE_NOTIF_ALL: SW {sw:04X} {data[:24].hex().upper()}, not #R_RETRIEVE_NOTIF_NONE")
        return problems

    return run({"#01": seq01, "#02": seq02})


CASES = [case_4_2_3_2_1, case_4_2_4_2_1, case_4_2_5_2_1, case_4_2_6_2_1, case_4_2_7_2_1, case_4_2_10_2_1, case_4_2_10_2_2,
         case_4_2_10_2_4, case_4_2_11_2_1, case_4_2_11_2_2, case_4_2_11_2_4]


# ---- recording and replaying the card ------------------------------------------------------------------------------

class RecordingCard:
    """The card, every power-up and command kept (urdos-host's own exchanges, the GET RESPONSE ones among them)."""

    def __init__(self, card) -> None:
        self.card = card
        self.events: list[list] = [["reset", card.atr.hex()]]
        original = card._raw

        def raw(apdu: bytes) -> tuple[bytes, int]:
            data, sw = original(apdu)
            self.events.append(["apdu", apdu.hex(), data.hex(), sw])
            return data, sw

        card._raw = raw
        self.atr = card.atr

    def send(self, apdu: bytes):
        return self.card.send(apdu)

    def reset(self) -> None:
        self.card.reset()
        self.atr = self.card.atr
        self.events.append(["reset", self.card.atr.hex()])

    def close(self) -> None:
        self.card.close()


class ReplayCard:
    """Recorded answers in their order. strict: each command has to be the recorded one (the test's choices repeat)."""

    def __init__(self, events: list[list], strict: bool) -> None:
        self.events = list(events)
        self.strict = strict
        self.at = 0
        self.atr = b""
        self.reset()

    def _next(self, kind: str) -> list:
        if self.at >= len(self.events) or self.events[self.at][0] != kind:
            raise RuntimeError(f"replay: {kind} where the record has {self.events[self.at][0] if self.at < len(self.events) else 'nothing'} (event {self.at})")
        event = self.events[self.at]
        self.at += 1
        return event

    def _raw(self, apdu: bytes) -> tuple[bytes, int]:
        event = self._next("apdu")
        if self.strict and bytes.fromhex(event[1]) != apdu:
            raise RuntimeError(f"replay: command {apdu.hex()[:40]} where the record has {event[1][:40]} (event {self.at - 1})")
        return bytes.fromhex(event[2]), event[3]

    def send(self, apdu: bytes) -> tuple[bytes, int]:
        data, sw = self._raw(apdu)
        if sw >> 8 == 0x6C and len(apdu) == 5:
            data, sw = self._raw(apdu[:4] + bytes([sw & 0xFF]))
        collected = data
        while sw >> 8 == 0x61:
            more, sw = self._raw(bytes([apdu[0] & 0x03, 0xC0, 0x00, 0x00, sw & 0xFF]))
            collected += more
        return collected, sw

    def reset(self) -> None:
        self.atr = bytes.fromhex(self._next("reset")[1])

    def close(self) -> None:
        pass


def replay_ipad(events: list[list], strict: bool):
    ipad = object.__new__(sgp33_lib.Ipad)
    ipad.card = ReplayCard(events, strict)
    ipad.channel = 0
    return ipad


def main() -> int:
    args = sys.argv[1:]
    if len(args) < 3:
        print(__doc__)
        return 2
    mkimage, host, work = args[0], args[1], pathlib.Path(args[2]).resolve()
    options = args[3:]

    def option(name: str):
        return options[options.index(name) + 1] if name in options else None

    record, replay, flip, only = option("--record"), option("--replay"), option("--flip"), option("--only")
    if "--probe-conf-empty" in options:
        dl.PROBE_CONF_EMPTY = True
    try:
        import pySim.esim.rsp  # noqa: F401

        flash, identity = sgp33_lib.card_image(mkimage, work)
        dl.icon("profile_O1.png")
        dl.icon("ICON_JPG.jpg")
    except (ImportError, sgp33_lib.Unavailable) as error:
        print(f"skipped: SGP.33-1 download cases: {error}")
        return SKIP
    recorded = json.loads(pathlib.Path(replay).read_text()) if replay else {}
    kept = {}
    held = failed = 0
    for case in CASES:
        if only and case.__name__ != only:
            continue
        if replay:
            events = recorded[case.__name__]
            if flip:
                number, offset = (int(x) for x in flip.split(":"))
                answers = [e for e in events if e[0] == "apdu" and e[2]]
                data = bytearray.fromhex(answers[number][2])
                data[offset % len(data)] ^= 0x01
                answers[number][2] = data.hex()
            ipad = replay_ipad(events, strict=not flip)
        else:
            copy = work / f"{case.__name__}.flash"
            shutil.copy(flash, copy)
            ipad = sgp33_lib.Ipad(host, copy)
            if record:
                ipad.card = RecordingCard(ipad.card)
        try:
            results = case(ipad, identity)
        finally:
            ipad.close()
        if record and not replay:
            kept[case.__name__] = ipad.card.events
        for sequence, problems in results.items():
            if problems:
                failed += 1
                print(f"FAILED {case.__name__} {sequence}: {'; '.join(problems)}")
            else:
                held += 1
                print(f"held {case.__name__} {sequence}")
    if record:
        pathlib.Path(record).write_text(json.dumps(kept))
    label = "PROBE (#CONF_ISDP_EMPTY for #CONF_ISDP_PROF1, not a verdict): " if dl.PROBE_CONF_EMPTY else ""
    print(f"{label}SGP.33-1 v1.2 download cases on the card: {len([c for c in CASES if not only or c.__name__ == only])} cases, "
          f"{held} sequences held, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
