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

"""UrdOS test: the last SGP.33-1 v1.2 rows of G7 on the card, sequence by sequence: GetCerts (4.2.26.2.1 and .2),
ImmediateEnable (4.2.27.2.1 and .2), ProfileRollback (4.2.28.2.1/1, 4.2.28.2.2/1, /2 and /3) and
ConfigureImmediateProfileEnabling (4.2.29.2.1 and .2).

Each case is a function case_<clause> in the form of tests/test_sgp33_cases.py, taking (ipad, identity) and returning
{sequence: [problems]}; a case Table 5 gives in parts is case_<clause>_<part>. Every sequence runs on a fresh copy of
the card's image (tests/sgp33_eim.py's run) and builds its initial conditions through the card's own functions: the
common initial state of Annex G.1.1 (page 191; tests/test_sgp33_isdr.py's emptied), the eIM configurations of Annex A
by AddInitialEim, the profiles of SGP.23 v1.14 Annex E by the default downloading process of clause 2.2.3.2 (page 19),
an Enabled profile by an eUICC Package (clause 2.2.3.3, pages 19 and 20; tests/sgp33_eim.py's prepare), immediate
Profile enabling by ES10b.ConfigureImmediateProfileEnabling (SGP.32 v1.3 clause 5.9.17, page 140). Requests and
expected answers are encoded with the SGP.32 v1.3 module of the specification library (tests/sgp33_eim.py's codec),
never read from the card; signed answers are verified with #PK_EUICC_ECDSA (tests/sgp33_eim.py's Session.check).

Three rows of Table 5 at G7 have no test here, because the body of SGP.33-1 v1.2 voids them: 4.2.16.2.2
(TC_eUICC_ES10b.eUICCPackageResultsList; page 54: "4.2.16.2.2 VOID") and 4.2.19.2.5 / 4.2.19.2.6 (the CancelSession
cases of the indirect download; page 60: "4.2.19.2.5 VOID", "4.2.19.2.6 VOID"). tests/test_sgp33_table.py lists them
as not applicable.

Usage: test_sgp33_g75.py <urdos-mkimage> <urdos-host> <work dir> [--record <file>] [--replay <file>
       [--flip <case> <sequence> <answer> <offset>]] [--only <case>]
  as tests/test_sgp33_esep.py has them.
Skipped (77) where the SGP.26 certificates, pySim, the SGP.32 v1.3 module or SGP.23 Annex H's icons are not on the
machine.
"""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_download as dl  # noqa: E402
import sgp33_eim as E  # noqa: E402
import test_sgp33_isdr as isdr  # noqa: E402

# ---- SGP.33-1 v1.2 Annex A.1 (pages 147 and 150) -----------------------------------------------------------------

# S_SM_DP+_OID1 and S_SM_DP+_OID2 (page 150); they are SGP.26 Variant O's SM-DP+ and SM-DP+2 OIDs (registeredID of
# CERT_S_SM_DPauth / CERT_S_SM_DP2auth), which tests/sgp33_download.py checks on the certificates it loads.
S_SM_DP_OID1 = "2.999.10"
S_SM_DP_OID2 = "2.999.12"
# SMDP_ADDRESS1 (page 150), the octets as the annex writes them. The document's own constant: no test of this card
# resolves or contacts it; it is the FQDN compared with the S_SM-DP+'s serverAddress (SGP.32 v1.3 clause 2.9.2, page 28).
SMDP_ADDRESS1 = bytes.fromhex("73 6D 64 70 33 33 2E 67 73 6D 61 2E 63 6F 6D".replace(" ", "")).decode("ascii")
# IMMEDIATE_ENABLE_FLAG NULL (page 147).
IMMEDIATE_ENABLE_FLAG = None
# #PPRS_ALLOWED (SGP.23 v1.14 Annex D.3.2 page 811): the RAT of Annex G.1.4 (page 192) the card is made with.
PPRS_ALLOWED = {"pprIds": (b"\x60", 3), "allowedOperators": [{"mccMnc": b"\xee\xee\xee", "gid1": b"", "gid2": b""}],
                "pprFlags": (b"\x80", 1)}

# ---- the answers of Annex D.1.2 (pages 175, 178 and 181) ----------------------------------------------------------

# ImmediateEnableResponse immediateEnableResult (page 178; SGP.32 v1.3 clause 5.9.15, page 137).
IMMEDIATE_ENABLE_RESULT_OK = 0
IMMEDIATE_ENABLE_RESULT_IMMEDIATE_ENABLE_NOT_AVAILABLE = 1
IMMEDIATE_ENABLE_RESULT_NO_SESSION_CONTEXT = 4
# ConfigureImmediateProfileEnablingResponse configImmediateEnableResult (page 175; SGP.32 v1.3 clause 5.9.17, page 141).
CONFIG_IMMEDIATE_ENABLE_RES_OK = 0
CONFIG_IMMEDIATE_ENABLE_RES_ASSOCIATED_EIM_ALREADY_EXISTS = 2
# ProfileRollbackResponse cmdResult (page 181; SGP.32 v1.3 clause 5.9.16, page 139).
PROFILE_ROLLBACK_RES_OK = 0
PROFILE_ROLLBACK_RES_ROLLBACK_NOT_ALLOWED = 1
PROFILE_ROLLBACK_RES_CATBUSY = 5


# ---- the methods ---------------------------------------------------------------------------------------------------

def configure_immediate(flag: bool, oid: str, address: str) -> bytes:
    """MTD_CONFIGURE_IMMEDIATE_PROFILE_ENABLING (Annex C.1 pages 155 and 156): "immediateEnableFlag NULL" when the flag is
    given, smdpOid paramSmdpOid, smdpAddress paramSmdpAddress. The method calls the members smdpOid and smdpAddress
    (the names of the PSMO configureImmediateEnable); the ES10b function the steps send is
    ConfigureImmediateProfileEnablingRequest ('BF59', SGP.32 v1.3 clause 5.9.17, page 140), whose members are
    defaultSmdpOid and defaultSmdpAddress: the method's values go there."""
    value = {"immediateEnableFlag": IMMEDIATE_ENABLE_FLAG} if flag else {}
    value.update({"defaultSmdpOid": oid, "defaultSmdpAddress": address})
    return E.codec().encode("ConfigureImmediateProfileEnablingRequest", value)


def immediate_enable() -> bytes:
    """MTD_IMMEDIATE_ENABLE (Annex C.1 page 156): ImmediateEnableRequest { refreshFlag TRUE } ('BF5A')."""
    return E.codec().encode("ImmediateEnableRequest", {"refreshFlag": True})


def rollback_request(refresh: bool) -> bytes:
    """MTD_PROFILE_ROLLBACK_REQUEST(paramRefreshFlag) (Annex C.1 page 170): ProfileRollbackRequest { refreshFlag } ('BF58')."""
    return E.codec().encode("ProfileRollbackRequest", {"refreshFlag": refresh})


def enable_with_rollback(iccid: bytes) -> tuple:
    """The enable PSMO of MTD_EUICC_PACKAGE_REQUEST_ENABLE with paramRollbackFlag given (Annex C.1 pages 163 to 165,
    "rollbackFlag paramRollbackFlag"; the steps pass TRUE). rollbackFlag is NULL OPTIONAL in SGP.32 v1.3's Psmo
    (clause 2.11.1.1.3, page 34): TRUE is the flag present."""
    return ("enable", {"iccid": iccid, "rollbackFlag": None})


def answer(step: str, name: str, data: bytes, sw: int, want: bytes, sw_rule: str = "9000") -> list[str]:
    """The answer is the DER of the expected value, with the SW the step names ('9000' or '91XX')."""
    problems = []
    if sw_rule == "91XX":
        if sw >> 8 != 0x91:
            problems.append(f"{step}: SW {sw:04X}, not '91XX'")
    elif sw != 0x9000:
        problems.append(f"{step}: SW {sw:04X}, not '9000'")
    if data != want:
        problems.append(f"{step}: {data.hex().upper() or 'no data'}, not {name} {want.hex().upper()}")
    return problems


def install_from(ipad, identity: pathlib.Path, seed: str, step: str, address: str, oid: str = S_SM_DP_OID1) -> tuple[bytes, list[str]]:
    """"Install PROFILE_OPERATIONAL1 with OID value set to <oid> and address value set to <address>": the default
    downloading process of clause 2.2.3.2 (page 19; #METADATA_OP_PROF1, #CONF_ISDP_EMPTY, #PREP_DOWNLOAD_NO_CC, the CI
    first in euiccCiPKIdListForSigning, which is SGP.26's NIST one on this card), from an S_SM-DP+ whose CERT.DPauth
    carries <oid> (#S_SM_DP+_OID1: SGP.26's SM-DP+, OID2: its SM-DP+2, tests/sgp33_download.py's second_smdp) and whose
    serverSigned1 serverAddress is <address> (SGP.32 v1.3 clause 2.9.2 page 28: "the OID and FQDN of the SM-DP+ from
    where the Profile is downloaded"). Answered "Profile successfully downloaded (i.e. ProfileInstallationResult
    contains a SuccessResult)": the PIR held by Smdp.check_pir (its notificationAddress <address>, its smdpOid <oid>).
    Nothing is sent after the last segment, so the next ES10 function sees the LoadBoundProfilePackage before it
    (SGP.32 v1.3 clause 5.9.15, page 136). The <ISD_P_AID1> and what did not hold."""
    if oid == S_SM_DP_OID1:
        smdp = dl.Smdp(ipad, identity, "NIST", seed=seed, address=address)
    else:
        smdp = dl.second_smdp(ipad, identity, "NIST", seed=seed)
        smdp.address = address
    problems = smdp.mutual_authentication(f"{step} (PROFILE_OPERATIONAL1)")
    if problems:
        return b"", problems
    data, sw = smdp.prepare_download("NO_CC")
    problems = smdp.check_prepare_ok(data, sw, f"{step} (PROFILE_OPERATIONAL1) #PREP_DOWNLOAD_NO_CC")
    if problems:
        return b"", problems
    bpp = smdp.generate_bpp(conf="EMPTY", meta=dl.metadata("OP_PROF1"), upp_der=dl.upp(1))
    for name in ("seg_init", "seg_a0", "seg_a1"):
        problems = dl.expect_no_data(smdp.script(getattr(bpp, name)), f"{step} (PROFILE_OPERATIONAL1) <BPP_SEG_{name[4:].upper()}>")
        if problems:
            return b"", problems
    pir, problems = dl.expect_data_last(smdp.script(bpp.seg_a3), f"{step} (PROFILE_OPERATIONAL1) <BPP_SEG_A3>")
    if problems:
        return b"", problems
    # The PIR's notificationAddress is the serverAddress of ES10b.AuthenticateServer (SGP.22 v2.7 clause 2.5.6, page 42),
    # which check_pir holds to smdp.address; its smdpOid is checked here against <oid>, check_pir's own check being for
    # #S_SM_DP+_OID.
    problems, info = smdp.check_pir(pir, f"{step} (PROFILE_OPERATIONAL1) PIR", ("success",), iccid=dl.ICCID_OP_PROF1)
    problems = [p for p in problems if " smdpOid " not in p]
    try:
        got_oid = dl.rsp().decode("ProfileInstallationResult", pir)["profileInstallationResultData"].get("smdpOid")
    except Exception:  # noqa: BLE001  (check_pir has said the PIR does not read)
        got_oid = None
    if got_oid != oid:
        problems.append(f"{step} (PROFILE_OPERATIONAL1) PIR: smdpOid {got_oid}, not {oid}")
    return (info.get("aid", b"") if not problems else b""), problems


def profile_info_by_aid(step: str, ipad, aid: bytes, name: str, number: int, state: int) -> list[str]:
    """MTD_STORE_DATA(MTD_GET_PROFILE_INFO(NO_PARAM, <ISD_P_AIDn>)) (Annex C.1 page 170) answered profileInfoListOk
    { #PROFILE_INFOn } (page 179) or { #PROFILE_INFO2_ENABLED } (page 181) with '9000' (test_sgp33_isdr.py's
    profile_info and listed)."""
    data, sw = ipad.store_data(isdr.info_request(searchCriteria=("isdpAid", aid)))
    return isdr.listed(f"{step} MTD_GET_PROFILE_INFO(NO_PARAM, <ISD_P_AID{number}>)", name, data, sw,
                       [isdr.profile_info(number, aid, state)])


def immediate_ready(ipad, identity: pathlib.Path, seed: str, activated: bool, eim: bool = False) -> tuple[E.Session, list[str]]:
    """The initial conditions of the ImmediateEnable and ConfigureImmediateProfileEnabling sequences, before IC1: the
    common initial state (emptied), IC1 and IC2, <EUICC_CI_PK_ID_TO_BE_USED> from #R_EUICC_INFO1; "Immediate Profile
    Enabling is activated" (or "not activated") and "The configured OID is set to S_SM_DP+_OID1 and the SMDP_ADDRESS is
    set to SMDP_ADDRESS1" by ES10b.ConfigureImmediateProfileEnabling (MTD_CONFIGURE_IMMEDIATE_PROFILE_ENABLING with or
    without IMMEDIATE_ENABLE_FLAG), answered #CONFIG_IMMEDIATE_ENABLE_RES_OK; with eim, #EIM_CONFIG_DATA1 by
    AddInitialEim after it (SGP.32 v1.3 clause 5.9.17 page 140: the function is refused once an eIM is configured)."""
    session = E.Session(ipad, identity, seed)
    problems = isdr.emptied(ipad)
    problems += E.ic(ipad)
    data, sw = ipad.store_data(bytes.fromhex("BF2000"))
    session.ci = isdr.info1_first_signing("#R_EUICC_INFO1", data, sw, problems) or b""
    data, sw = ipad.store_data(configure_immediate(activated, S_SM_DP_OID1, SMDP_ADDRESS1))
    problems += answer("ConfigureImmediateProfileEnabling", "#CONFIG_IMMEDIATE_ENABLE_RES_OK", data, sw,
                       E.codec().encode("ConfigureImmediateProfileEnablingResponse", {"configImmediateEnableResult": CONFIG_IMMEDIATE_ENABLE_RES_OK}))
    if eim:
        entries = [E.config("EIM_CONFIG_DATA1", ci=session.ci)]
        data, sw = session.send(E.codec().encode("AddInitialEimRequest", {"eimConfigurationDataList": entries}), script=True)
        problems += isdr.exact("AddInitialEim", "addInitialEimOk", data, sw,
                               E.codec().encode("AddInitialEimResponse", ("addInitialEimOk", [("addOk", None)])))
    return session, [f"initial condition: {p}" for p in problems]


def immediate_enable_steps(ipad, at: int, aid: bytes, want: int) -> list[str]:
    """MTD_STORE_DATA(MTD_IMMEDIATE_ENABLE()) answered ImmediateEnableResponse { want }: for ok with '91XX', then FETCH
    REFRESH "UICC Reset" (TS 102 223 v18.3 clause 8.6 page 150, qualifier '04'; the TERMINAL_PROFILE of Annex D.2.1 page
    184 offers no "eUICC Profile State Change"), IC1 and IC2 again, MTD_GET_PROFILE_INFO(NO_PARAM, <ISD_P_AID1>) answered
    #PROFILE_INFO1 (Enabled, page 179), [SELECT_ICCID] '9000' and [READ_BINARY] <L>='0A' #ICCID_OP_PROF1; otherwise with
    '9000' and nothing after it."""
    names = {IMMEDIATE_ENABLE_RESULT_OK: "#IMMEDIATE_ENABLE_RESULT_OK",
             IMMEDIATE_ENABLE_RESULT_IMMEDIATE_ENABLE_NOT_AVAILABLE: "#IMMEDIATE_ENABLE_RESULT_IMMEDIATE_ENABLE_NOT_AVAILABLE",
             IMMEDIATE_ENABLE_RESULT_NO_SESSION_CONTEXT: "#IMMEDIATE_ENABLE_RESULT_NO_SESSION_CONTEXT"}
    data, sw = ipad.store_data(immediate_enable())
    want_octets = E.codec().encode("ImmediateEnableResponse", {"immediateEnableResult": want})
    if want != IMMEDIATE_ENABLE_RESULT_OK:
        return answer(f"step {at} MTD_IMMEDIATE_ENABLE()", names[want], data, sw, want_octets)
    problems = answer(f"step {at} MTD_IMMEDIATE_ENABLE()", names[want], data, sw, want_octets, "91XX")
    problems += E.fetch_refresh(f"step {at + 1} FETCH", ipad, sw, E.REFRESH_UICC_RESET)[1]
    problems += [f"step {at + 2}: {p}" for p in E.ic(ipad)]
    problems += profile_info_by_aid(f"step {at + 3}", ipad, aid, "#PROFILE_INFO1", 1, 1)
    problems += E.select_iccid_read(f"steps {at + 4} and {at + 5}", ipad, 0x9000, dl.ICCID_OP_PROF1)
    return problems


# ---- 4.2.26 GetCerts -----------------------------------------------------------------------------------------------

def ci_lists(step: str, data: bytes) -> list[str]:
    """<EUICC_CI_PK_ID_LIST_FOR_VERIFICATION> and <EUICC_CI_PK_ID_LIST_FOR_SIGNING> of #R_EUICC_INFO1 (SGP.33-1 v1.2
    page 183): SGP.23 v1.14 Annex B (page 683) has each "a CI Public Key Identifier ... from the list of possible CI
    Public Key Identifier", the CIs of the SGP.26 bundle (test_sgp33_isdr.py's all_sgp26_ci_ids); neither list empty."""
    from pySim.esim import rsp

    try:
        info1 = rsp.asn1.decode("EUICCInfo1", data)
    except Exception:  # noqa: BLE001  (info1_first_signing has said the answer does not read)
        return []
    known = isdr.all_sgp26_ci_ids()
    problems = []
    for name in ("euiccCiPKIdListForVerification", "euiccCiPKIdListForSigning"):
        entries = info1.get(name) or []
        strange = [e.hex().upper() for e in entries if e not in known]
        if not entries or strange:
            problems.append(f"{step}: {name} {'is empty' if not entries else 'holds ' + ', '.join(strange) + ', none of the SGP.26 CIs'}")
    return problems


def _get_certs(ipad, identity, seed: str, with_id: bool) -> list[str]:
    session, problems = E.prepare(ipad, identity, seed, configs=("EIM_CONFIG_DATA1",))
    if problems:
        return problems
    problems += E.ic(ipad)
    data, sw = ipad.store_data(bytes.fromhex("BF2000"))
    pk_ci_sig = isdr.info1_first_signing("step 1 #GET_EUICC_INFO1", data, sw, problems)
    if pk_ci_sig is None:
        return problems
    problems += ci_lists("step 1 #R_EUICC_INFO1", data)
    request = E.codec().encode("GetCertsRequest", {"euiccCiPKId": pk_ci_sig} if with_id else {})
    data, sw = ipad.store_data(request)
    return problems + isdr.certs_checks("step 2 MTD_GET_CERTS_REQUEST", data, sw, isdr.ci_curves()[pk_ci_sig], identity)


def case_4_2_26_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.GetCerts: SGP.33-1 v1.2 clause 4.2.26.2 (row 4.2.26.2.1) (pages 77 to 79), #01 euiccCiPKId not set and
    #02 with euiccCiPKId set, the function of SGP.32 v1.3 clause 5.9.10 ('BF56', page 133). General initial condition:
    S_eIM with #EIM_CONFIG_DATA1 configured (Annex A page 147, by AddInitialEim: tests/sgp33_eim.py's prepare). Step 1
    MTD_STORE_DATA(#GET_EUICC_INFO1) (Annex D.1.1 page 174) answered #R_EUICC_INFO1 (page 183; each CI of both
    lists an SGP.26 one, ci_lists), its first euiccCiPKIdListForSigning entry recorded as <PK_CI_SIG>; step 2
    MTD_GET_CERTS_REQUEST(NO_PARAM / <PK_CI_SIG>) (Annex C.1 page 169) answered '9000' with #GET_CERTS_RES_OK (page
    178: certs { #CERT_EUM_SIG, #CERT_EUICC_SIG }), PK_EUM_SIG on the curve of <PK_CI_SIG>, PK_EUICC_SIG on the curve of
    PK_EUM_SIG (tests/test_sgp33_isdr.py's certs_checks; the names of Annex A.2 page 150)."""
    return E.run(ipad, {
        "#01": lambda: _get_certs(ipad, identity, "4.2.26.2.1 #01", with_id=False),
        "#02": lambda: _get_certs(ipad, identity, "4.2.26.2.1 #02", with_id=True),
    })


def _get_certs_unknown(ipad, identity) -> list[str]:
    problems = isdr.emptied(ipad)
    problems += E.ic(ipad)
    random_ci = E.Draws("4.2.26.2.2 #01").ci_pki_random()
    data, sw = ipad.store_data(E.codec().encode("GetCertsRequest", {"euiccCiPKId": random_ci}))
    return problems + answer("step 1 MTD_GET_CERTS_REQUEST(#CI_PKI_RANDOM)", "#GET_CERTS_ERR_UNKNOWN_CI", data, sw,
                             E.codec().encode("GetCertsResponse", ("getCertsError", 1)))


def case_4_2_26_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.GetCerts_ErrorCases: SGP.33-1 v1.2 clause 4.2.26.2 (row 4.2.26.2.2) (page 79), #01 Invalid CI PKid,
    no initial condition of its own (the common initial state of Annex G.1.1, page 191). Step 1
    MTD_GET_CERTS_REQUEST(#CI_PKI_RANDOM) (Annex C.1 page 169; #CI_PKI_RANDOM of Annex B page 152, a 20-octet identifier
    that is none of SGP.26's CIs, drawn from the sequence's seed) answered '9000' with #GET_CERTS_ERR_UNKNOWN_CI (page
    178: getCertsError invalidCiPKId, 1 in SGP.32 v1.3 clause 5.9.10 page 133)."""
    return E.run(ipad, {"#01": lambda: _get_certs_unknown(ipad, identity)})


# ---- 4.2.27 ImmediateEnable ------------------------------------------------------------------------------------------

def _immediate_nominal(ipad, identity) -> list[str]:
    seed = "4.2.27.2.1 #01"
    _, problems = immediate_ready(ipad, identity, seed, activated=True)
    if problems:
        return problems
    problems = E.ic(ipad)
    aid, more = install_from(ipad, identity, f"{seed}/PROFILE_OPERATIONAL1", "step 1", SMDP_ADDRESS1)
    if more:
        return problems + more
    return problems + immediate_enable_steps(ipad, 2, aid, IMMEDIATE_ENABLE_RESULT_OK)


def case_4_2_27_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.ImmediateEnable: SGP.33-1 v1.2 clause 4.2.27.2 (row 4.2.27.2.1) (pages 79 and 80), #01 Nominal Case.
    Initial conditions: Immediate Profile Enabling is activated, the configured OID S_SM_DP+_OID1 and SMDP_ADDRESS
    SMDP_ADDRESS1 (Annex A page 150), made by ES10b.ConfigureImmediateProfileEnabling (immediate_ready). Step 1 Install
    PROFILE_OPERATIONAL1 with OID S_SM_DP+_OID1 and address SMDP_ADDRESS1, a successResult (install_from); step 2
    MTD_STORE_DATA(MTD_IMMEDIATE_ENABLE()) (Annex C.1 page 156) answered #IMMEDIATE_ENABLE_RESULT_OK (page 178) with
    '91XX'; step 3 FETCH REFRESH "UICC Reset"; step 4 IC1 and IC2; step 5 MTD_GET_PROFILE_INFO(NO_PARAM, <ISD_P_AID1>)
    answered #PROFILE_INFO1 (page 179); steps 6 and 7 [SELECT_ICCID] '9000', [READ_BINARY] <L>='0A' #ICCID_OP_PROF1
    (Annex D.2.1 page 184; SGP.23 v1.14 Annex A page 663)."""
    return E.run(ipad, {"#01": lambda: _immediate_nominal(ipad, identity)})


def _no_session_context(ipad, identity) -> list[str]:
    seed = "4.2.27.2.2 #01"
    session, problems = immediate_ready(ipad, identity, seed, activated=True, eim=True)
    if problems:
        return problems
    problems = E.ic(ipad)
    _, more = install_from(ipad, identity, f"{seed}/PROFILE_OPERATIONAL1", "step 1", SMDP_ADDRESS1)
    if more:
        return problems + more
    data, sw = session.send(E.package(session.eid, E.S_COUNTER_VALUE, E.psmos(("getRAT", {}))))
    problems += session.check("step 2 MTD_EUICC_PACKAGE_GET_RAT (getRATResult { #PPRS_ALLOWED })", data, sw, "9000", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("getRATResult", [PPRS_ALLOWED])]))
    data, sw = ipad.store_data(immediate_enable())
    return problems + answer("step 3 MTD_IMMEDIATE_ENABLE()", "#IMMEDIATE_ENABLE_RESULT_NO_SESSION_CONTEXT", data, sw,
                             E.codec().encode("ImmediateEnableResponse", {"immediateEnableResult": IMMEDIATE_ENABLE_RESULT_NO_SESSION_CONTEXT}))


def _not_available(ipad, identity) -> list[str]:
    seed = "4.2.27.2.2 #02"
    _, problems = immediate_ready(ipad, identity, seed, activated=False)
    if problems:
        return problems
    problems = E.ic(ipad)
    aid, more = install_from(ipad, identity, f"{seed}/PROFILE_OPERATIONAL1", "step 1", SMDP_ADDRESS1)
    if more:
        return problems + more
    return problems + immediate_enable_steps(ipad, 2, aid, IMMEDIATE_ENABLE_RESULT_IMMEDIATE_ENABLE_NOT_AVAILABLE)


def case_4_2_27_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.ImmediateEnable_ErrorCases: SGP.33-1 v1.2 clause 4.2.27.2 (row 4.2.27.2.2) (pages 80 to 82). #01 No
    Session Context: activated, S_SM_DP+_OID1 / SMDP_ADDRESS1 configured; step 1 the install from them; step 2
    MTD_EUICC_PACKAGE_GET_RAT(#TEST_EIM_ID1, #EID1, <S_COUNTER_VALUE>, <S_EIM_SIGNATURE>) (Annex C.1 page 157) answered
    '9000' euiccPackageResultSigned { #TEST_EIM_ID1, <S_COUNTER_VALUE>, getRATResult { #PPRS_ALLOWED } }, signed; step 3
    MTD_IMMEDIATE_ENABLE() answered #IMMEDIATE_ENABLE_RESULT_NO_SESSION_CONTEXT (page 178) with '9000'. The package
    needs #TEST_EIM_ID1 configured, which the initial conditions do not name: #EIM_CONFIG_DATA1 by AddInitialEim, after
    the configuration of immediate enabling (immediate_ready). #02 Immediate-Enable is Not Available: not activated,
    S_SM_DP+_OID1 / SMDP_ADDRESS1 configured; the install; MTD_IMMEDIATE_ENABLE() answered
    #IMMEDIATE_ENABLE_RESULT_IMMEDIATE_ENABLE_NOT_AVAILABLE with '9000'."""
    return E.run(ipad, {"#01": lambda: _no_session_context(ipad, identity), "#02": lambda: _not_available(ipad, identity)})


# ---- 4.2.28 ProfileRollback ------------------------------------------------------------------------------------------

def _rollback_ready(ipad, identity, seed: str) -> tuple[E.Session, list[str]]:
    """The general initial conditions of 4.2.28.2 (page 82): PROFILE_OPERATIONAL1 and 2 installed, PROFILE_OPERATIONAL1
    Enabled; the steps send packages from #TEST_EIM_ID1, so #EIM_CONFIG_DATA1 is configured (tests/sgp33_eim.py's
    prepare: the enable by an eUICC Package of clause 2.2.3.3, its result and the Notifications removed)."""
    return E.prepare(ipad, identity, seed, installs=(1, 2), configs=("EIM_CONFIG_DATA1",), enabled=1)


def _enable2_with_rollback(ipad, session) -> list[str]:
    """Steps 1 to 4 of every ProfileRollback sequence that enables first: MTD_EUICC_PACKAGE_REQUEST_ENABLE(TEST_EIM_ID1,
    EID1, S_COUNTER_VALUE, NO_PARAM, ICCID_OP_PROF2, TRUE, S_EIM_SIGNATURE) answered #ENABLE_RES_OK_1 (page 177) with
    '91XX', euiccSignEPR verified; FETCH REFRESH "UICC Reset"; IC1 and IC2; MTD_GET_PROFILE_INFO(NO_PARAM, <ISD_P_AID2>)
    answered #PROFILE_INFO2_ENABLED (page 181)."""
    data, sw = session.send(E.package(session.eid, E.S_COUNTER_VALUE, E.psmos(enable_with_rollback(dl.ICCID_OP_PROF2))))
    problems = session.check("step 1 (#ENABLE_RES_OK_1)", data, sw, "91XX", "result",
                             E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("enableResult", 0)]))
    problems += E.fetch_refresh("step 2 FETCH", ipad, sw, E.REFRESH_UICC_RESET)[1]
    problems += [f"step 3: {p}" for p in E.ic(ipad)]
    problems += profile_info_by_aid("step 4", ipad, session.aids[2], "#PROFILE_INFO2_ENABLED", 2, 1)
    return problems


def check_rollback_ok(step: str, session, data: bytes, sw: int, sw_rule: str) -> list[str]:
    """#PROFILE_ROLLBACK_RES_OK (page 181): ProfileRollbackResponse { cmdResult 0, eUICCPackageResult
    euiccPackageResultSigned { euiccPackageResultDataSigned { eimId #TEST_EIM_ID1, counterValue S_COUNTER_VALUE,
    seqNumber, euiccResult { enableResult 0, rollbackResult 0 } }, euiccSignEPR } } (SGP.32 v1.3 clause 5.9.16 pages 139
    and 140: the eimId and counterValue of the previous package's result, a new seqNumber, its PSMO results followed by
    the RollbackProfileResult). The answer the DER of that value with the card's seqNumber and signature; euiccSignEPR
    verified with #PK_EUICC_ECDSA over the card's own euiccPackageResultDataSigned and '84 01 00' (clause 2.11.2.1, as
    tests/sgp33_eim.py's Session.check); the seqNumber above every one the card used before."""
    c = E.codec()
    problems = []
    if sw_rule == "91XX":
        if sw >> 8 != 0x91:
            problems.append(f"{step}: SW {sw:04X}, not '91XX'")
    elif sw != 0x9000:
        problems.append(f"{step}: SW {sw:04X}, not '9000'")
    try:
        members = isdr.tlvs(isdr.one_tlv(data, 0xBF58) or b"")
        result = next((value for tag, value, _ in members if tag == 0xBF51), b"")
        signed_parts = isdr.tlvs(isdr.one_tlv(result, 0xA0) or b"")
    except ValueError:
        signed_parts = []
    if [t for t, _, _ in signed_parts] != [0x30, 0x5F37]:
        return problems + [f"{step}: {data[:40].hex().upper()} ({len(data)} octets) is not ProfileRollbackResponse with an eUICCPackageResult "
                           "euiccPackageResultSigned { data, euiccSignEPR }"]
    signed_whole, signature = signed_parts[0][2], signed_parts[1][1]
    try:
        got = c.decode("EuiccPackageResultDataSigned", signed_whole)
    except Exception:  # noqa: BLE001
        return problems + [f"{step}: {signed_whole[:40].hex().upper()} does not read as EuiccPackageResultDataSigned"]
    number = got.get("seqNumber", -1)
    want_signed = {"eimId": E.TEST_EIM_ID1, "counterValue": E.S_COUNTER_VALUE, "seqNumber": number,
                   "euiccResult": [("enableResult", 0), ("rollbackResult", 0)]}
    want = c.encode("ProfileRollbackResponse", {"cmdResult": PROFILE_ROLLBACK_RES_OK, "eUICCPackageResult": (
        "euiccPackageResultSigned", {"euiccPackageResultDataSigned": want_signed, "euiccSignEPR": signature})})
    if data != want:
        problems.append(f"{step}: euiccPackageResultDataSigned {E._describe(got)} ({len(data)} octets in all), not #PROFILE_ROLLBACK_RES_OK's "
                        f"{E._describe(want_signed)} (octets {data.hex().upper()[:120]}, not {want.hex().upper()[:120]})")
    if not dl.verifies(session.key(), signature, signed_whole + E.TOKEN_ZERO):
        problems.append(f"{step}: euiccSignEPR does not verify with #PK_EUICC_ECDSA over euiccPackageResultDataSigned and '84 01 00'")
    if number <= session.highest:
        problems.append(f"{step}: seqNumber {number}, not above {session.highest}, the highest the card used before")
    session.highest = max(session.highest, number)
    return problems


def results_after_rollback(step: str, session, rollback_answer: bytes) -> list[str]:
    """Beyond the sequence's steps, after its last one: SGP.32 v1.3 clause 5.9.16 (pages 138 and 139) has the eUICC
    "Generate a new eUICC Package Result including an additional ProfileRollbackResult ... and remove the previous
    eUICC Package Result (which is now obsolete)". RetrieveNotificationsList with searchCriteria euiccPackageResults
    (clause 5.9.11, page 134) lists exactly one eUICC Package Result, the one in the rollback's answer, octet for octet."""
    c = E.codec()
    data, sw = session.ipad.store_data(c.encode("RetrieveNotificationsListRequest", {"searchCriteria": ("euiccPackageResults", None)}))
    try:
        listed = [whole for _, _, whole in isdr.tlvs(isdr.one_tlv(isdr.one_tlv(data, 0xBF2B) or b"", 0xA2) or b"")]
        parts = isdr.tlvs(isdr.one_tlv(rollback_answer, 0xBF58) or b"")
        inner = next(value for tag, value, _ in parts if tag == 0xBF51)
    except (ValueError, StopIteration):
        return [f"{step}: RetrieveNotificationsList (eUICC Package Results) answered {sw:04X} {data[:24].hex().upper()}"]
    want = dl.tlv(0xBF51, inner)
    if sw != 0x9000 or listed != [want]:
        return [f"{step}: {len(listed)} eUICC Package Results listed ({', '.join(x[:12].hex().upper() for x in listed)}), not the rollback's "
                f"one alone (SGP.32 v1.3 clause 5.9.16: the previous result removed)"]
    return []


def _rollback_nominal(ipad, identity, number: str, refresh: bool) -> list[str]:
    session, problems = _rollback_ready(ipad, identity, f"4.2.28.2.1 {number}")
    if problems:
        return problems
    problems += E.ic(ipad)
    problems += _enable2_with_rollback(ipad, session)
    data, sw = ipad.store_data(rollback_request(refresh))
    problems += check_rollback_ok(f"step 5 MTD_PROFILE_ROLLBACK_REQUEST({'TRUE' if refresh else 'FALSE'}) (#PROFILE_ROLLBACK_RES_OK)",
                                  session, data, sw, "91XX" if refresh else "9000")
    rollback_answer = data
    at = 6
    if refresh:
        problems += E.fetch_refresh("step 6 FETCH", ipad, sw, E.REFRESH_UICC_RESET)[1]
        problems += [f"step 7: {p}" for p in E.ic(ipad)]
        at = 8
    problems += profile_info_by_aid(f"step {at}", ipad, session.aids[1], "#PROFILE_INFO1", 1, 1)
    problems += E.select_iccid_read(f"steps {at + 1} and {at + 2}", ipad, 0x9000, dl.ICCID_OP_PROF1)
    return problems + results_after_rollback("after the last step", session, rollback_answer)


def case_4_2_28_2_1_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.ProfileRollback, sequences #1 and #2 (Table 5 row 4.2.28.2.1/1, "all but #3, #4, #5 and #6", C3004):
    SGP.33-1 v1.2 clause 4.2.28.2 (row 4.2.28.2.1) (pages 82 to 84). General initial conditions (page 82):
    PROFILE_OPERATIONAL1 and 2 installed, PROFILE_OPERATIONAL1 Enabled (_rollback_ready). Steps 1 to 4
    (_enable2_with_rollback): the enable of PROFILE_OPERATIONAL2 with rollbackFlag (MTD_EUICC_PACKAGE_REQUEST_ENABLE,
    Annex C.1 pages 163 to 165), #ENABLE_RES_OK_1 (page 177) with '91XX', REFRESH "UICC Reset", IC1 and IC2,
    #PROFILE_INFO2_ENABLED (page 181). #1: step 5 MTD_PROFILE_ROLLBACK_REQUEST(TRUE) (page 170) answered
    #PROFILE_ROLLBACK_RES_OK (page 181) with '91XX'; step 6 FETCH REFRESH "UICC Reset"; step 7 IC1 and IC2. #2: step 5
    MTD_PROFILE_ROLLBACK_REQUEST(FALSE) answered #PROFILE_ROLLBACK_RES_OK with '9000'. Then MTD_GET_PROFILE_INFO(NO_PARAM,
    <ISD_P_AID1>) answered #PROFILE_INFO1 (page 179), [SELECT_ICCID] '9000', [READ_BINARY] <L>='0A' #ICCID_OP_PROF1. After
    the last step the eUICC Package Results are read (results_after_rollback, SGP.32 v1.3 clause 5.9.16)."""
    return E.run(ipad, {
        "#1": lambda: _rollback_nominal(ipad, identity, "#1", refresh=True),
        "#2": lambda: _rollback_nominal(ipad, identity, "#2", refresh=False),
    })


def _rollback_not_allowed(ipad, identity) -> list[str]:
    session, problems = _rollback_ready(ipad, identity, "4.2.28.2.2 #1")
    if problems:
        return problems
    problems += E.ic(ipad)
    data, sw = ipad.store_data(rollback_request(False))
    problems += answer("step 1 MTD_PROFILE_ROLLBACK_REQUEST(FALSE)", "#PROFILE_ROLLBACK_RES_ROLLBACK_NOT_ALLOWED", data, sw,
                       E.codec().encode("ProfileRollbackResponse", {"cmdResult": PROFILE_ROLLBACK_RES_ROLLBACK_NOT_ALLOWED}))
    problems += profile_info_by_aid("step 2", ipad, session.aids[1], "#PROFILE_INFO1", 1, 1)
    return problems + E.select_iccid_read("steps 3 and 4", ipad, 0x9000, dl.ICCID_OP_PROF1)


def case_4_2_28_2_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.ProfileRollback_ErrorCases, sequences #1 and #2 (Table 5 row 4.2.28.2.2/1, "all but #3 and #4",
    C3004): SGP.33-1 v1.2 clause 4.2.28.2 (row 4.2.28.2.2) (pages 88 and 89), under the general initial conditions of
    page 82. #1 Roll Back is not allowed: step 1 MTD_PROFILE_ROLLBACK_REQUEST(FALSE) answered
    #PROFILE_ROLLBACK_RES_ROLLBACK_NOT_ALLOWED (page 181: cmdResult 1) with '9000' (PROFILE_OPERATIONAL1 was enabled by a
    package without rollbackFlag, so no rollback was granted); step 2 MTD_GET_PROFILE_INFO(NO_PARAM, <ISD_P_AID1>)
    answered #PROFILE_INFO1 (page 179); steps 3 and 4 [SELECT_ICCID] '9000', [READ_BINARY] <L>='0A' #ICCID_OP_PROF1. #2
    VOID (page 89)."""
    return E.run(ipad, {
        "#1": lambda: _rollback_not_allowed(ipad, identity),
        "#2": "SGP.33-1 v1.2 page 89: Test Sequence #2 Error: VOID",
    })


def _rollback_cat_busy(ipad, identity, number: str, refresh: bool) -> list[str]:
    session, problems = _rollback_ready(ipad, identity, f"4.2.28.2.2 {number}")
    if problems:
        return problems
    problems += E.ic(ipad)
    problems += _enable2_with_rollback(ipad, session)
    data, sw = ipad.card.send(isdr.sms_pp([isdr.GET_MNO_SD], 1))
    if sw >> 8 == 0x91:
        # Step 6 onwards would run here; this card refuses the packet below, so no test of them has run on it yet.
        data, sw6 = ipad.store_data(rollback_request(refresh))
        want = E.codec().encode("ProfileRollbackResponse", {"cmdResult": PROFILE_ROLLBACK_RES_CATBUSY})
        problems += answer(f"step 6 MTD_PROFILE_ROLLBACK_REQUEST({'TRUE' if refresh else 'FALSE'})", "#PROFILE_ROLLBACK_RES_CATBUSY",
                           data, sw6, want, "91XX")
        return problems + ["steps 7 to 11 not transcribed: step 5 was answered '91XX', a proactive session the test did not expect from a "
                           "card that refuses triple DES; transcribe them before this sequence is judged"]
    return problems + [f"step 5 MTD_SEND_SMS_PP([GET_MNO_SD]) protects the command packet with triple DES (KID '15', SGP.33-1 v1.2 Annex "
                       f"C.1 page 171); measured: the card answered {sw:04X} {data.hex().upper() or 'with no data'}, not '91XX', so no "
                       "proactive session is open for steps 6 to 11. The card takes AES alone (TS 102 "
                       "225 v19 clause 5.1.3.1 keeps triple DES for pre Release 18) and discards the packet with no Response Packet"]


def case_4_2_28_2_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.ProfileRollback_ErrorCases, sequence #3 (Table 5 row 4.2.28.2.2/2, C3000: catBusy with refreshFlag
    set, which the card answers O_E_CATBUSY_EN_DIS_REFRESH Y): SGP.33-1 v1.2 clause 4.2.28.2 (row 4.2.28.2.2) (pages 89 and
    90). Steps 1 to 4 as 4.2.28.2.1; step 5 MTD_SEND_SMS_PP([GET_MNO_SD]) (Annex C.1 page 171; GET_MNO_SD of Annex D.2.1
    page 184; tests/test_sgp33_isdr.py's sms_pp, the same envelope as SGP.23 v1.14's method with test identifiers for
    its numbers) to the MNO-SD of the Enabled PROFILE_OPERATIONAL2, '91XX'; step 6 MTD_PROFILE_ROLLBACK_REQUEST(TRUE)
    answered #PROFILE_ROLLBACK_RES_CATBUSY (page 181: cmdResult 5) with '91XX'; steps 7 to 11 the PoR, TERMINAL
    RESPONSE '9000', #PROFILE_INFO2_ENABLED, [SELECT_ICCID], [READ_BINARY] #ICCID_OP_PROF2. The method protects the
    packet with triple DES (KID '15'), which this card does not take: the sequence is sent as written and its outcome
    is recorded as the finding of 4.2.20.2.2/1 #01."""
    return E.run(ipad, {"#3": lambda: _rollback_cat_busy(ipad, identity, "#3", refresh=True)})


def case_4_2_28_2_2_3(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.ProfileRollback_ErrorCases, sequence #4 (Table 5 row 4.2.28.2.2/3, C3002: catBusy with refreshFlag
    not set, which the card answers O_E_CATBUSY_EN_DIS_NOREFRESH Y): SGP.33-1 v1.2 clause 4.2.28.2 (row 4.2.28.2.2)
    (pages 90 and 91), as #3 with MTD_PROFILE_ROLLBACK_REQUEST(FALSE) at step 6. The same triple DES packet at step 5."""
    return E.run(ipad, {"#4": lambda: _rollback_cat_busy(ipad, identity, "#4", refresh=False)})


# ---- 4.2.29 ConfigureImmediateProfileEnabling -------------------------------------------------------------------------

def _configure_nominal(ipad, identity, number: str) -> list[str]:
    seed = f"4.2.29.2.1 {number}"
    # #01 and #03: "Immediate Profile Enabling is not activated" (the common initial state); #02: activated.
    activated = number == "#02"
    problems = isdr.emptied(ipad)
    problems += [f"initial condition: {p}" for p in E.ic(ipad)]
    if activated:
        data, sw = ipad.store_data(configure_immediate(True, S_SM_DP_OID1, SMDP_ADDRESS1))
        problems += answer("initial condition ConfigureImmediateProfileEnabling", "#CONFIG_IMMEDIATE_ENABLE_RES_OK", data, sw,
                           E.codec().encode("ConfigureImmediateProfileEnablingResponse", {"configImmediateEnableResult": CONFIG_IMMEDIATE_ENABLE_RES_OK}))
    if problems:
        return problems
    problems = E.ic(ipad)
    data, sw = ipad.store_data(configure_immediate(number != "#02", S_SM_DP_OID1, SMDP_ADDRESS1))
    problems += answer(f"step 1 MTD_CONFIGURE_IMMEDIATE_PROFILE_ENABLING({'NO_PARAM' if number == '#02' else 'IMMEDIATE_ENABLE_FLAG'}, "
                       "S_SM_DP+_OID1, SMDP_ADDRESS1)", "#CONFIG_IMMEDIATE_ENABLE_RES_OK", data, sw,
                       E.codec().encode("ConfigureImmediateProfileEnablingResponse", {"configImmediateEnableResult": CONFIG_IMMEDIATE_ENABLE_RES_OK}))
    oid = S_SM_DP_OID2 if number == "#03" else S_SM_DP_OID1
    aid, more = install_from(ipad, identity, f"{seed}/PROFILE_OPERATIONAL1", "step 2", SMDP_ADDRESS1, oid)
    if more:
        return problems + more
    want = IMMEDIATE_ENABLE_RESULT_OK if number == "#01" else IMMEDIATE_ENABLE_RESULT_IMMEDIATE_ENABLE_NOT_AVAILABLE
    return problems + immediate_enable_steps(ipad, 3, aid, want)


def case_4_2_29_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.ConfigureImmediateProfileEnabling: SGP.33-1 v1.2 clause 4.2.29.2 (row 4.2.29.2.1) (pages 91 to 94).
    #01 activate: not activated; step 1 MTD_CONFIGURE_IMMEDIATE_PROFILE_ENABLING(IMMEDIATE_ENABLE_FLAG, S_SM_DP+_OID1,
    SMDP_ADDRESS1) (Annex C.1 pages 155 and 156) answered #CONFIG_IMMEDIATE_ENABLE_RES_OK (page 175) with '9000'; step
    2 the install from S_SM_DP+_OID1 / SMDP_ADDRESS1; step 3 MTD_IMMEDIATE_ENABLE() #IMMEDIATE_ENABLE_RESULT_OK with
    '91XX'; steps 4 to 8 REFRESH "UICC Reset", IC1 and IC2, #PROFILE_INFO1, [SELECT_ICCID], [READ_BINARY]
    #ICCID_OP_PROF1. #02 deactivate: activated (by the same function in the initial conditions); step 1 with NO_PARAM
    for the flag, '9000' ok; the install; MTD_IMMEDIATE_ENABLE() answered
    #IMMEDIATE_ENABLE_RESULT_IMMEDIATE_ENABLE_NOT_AVAILABLE with '9000'. #03 fail the check of the SM-DP+: not
    activated; step 1 as #01; step 2 the install from an S_SM-DP+ whose OID is S_SM_DP+_OID2 with address SMDP_ADDRESS1;
    MTD_IMMEDIATE_ENABLE() answered #IMMEDIATE_ENABLE_RESULT_IMMEDIATE_ENABLE_NOT_AVAILABLE with '9000'. Annex A page
    147 (IMMEDIATE_ENABLE_FLAG) and 150 (S_SM_DP+_OID1, S_SM_DP+_OID2, SMDP_ADDRESS1)."""
    return E.run(ipad, {number: (lambda n=number: _configure_nominal(ipad, identity, n)) for number in ("#01", "#02", "#03")})


def _configure_eim_exists(ipad, identity) -> list[str]:
    _, problems = E.prepare(ipad, identity, "4.2.29.2.2 #01", configs=("EIM_CONFIG_DATA1",))
    if problems:
        return problems
    problems += E.ic(ipad)
    data, sw = ipad.store_data(configure_immediate(True, S_SM_DP_OID1, SMDP_ADDRESS1))
    return problems + answer("step 1 MTD_CONFIGURE_IMMEDIATE_PROFILE_ENABLING(IMMEDIATE_ENABLE_FLAG, S_SM_DP+_OID1, SMDP_ADDRESS1)",
                             "#CONFIG_IMMEDIATE_ENABLE_RES_ASSOCIATED_EIM_ALREADY_EXISTS", data, sw,
                             E.codec().encode("ConfigureImmediateProfileEnablingResponse",
                                              {"configImmediateEnableResult": CONFIG_IMMEDIATE_ENABLE_RES_ASSOCIATED_EIM_ALREADY_EXISTS}))


def case_4_2_29_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.ConfigureImmediateProfileEnabling_ErrorCases: SGP.33-1 v1.2 clause 4.2.29.2 (row 4.2.29.2.2) (page
    94). #01 Immediate Enable Associated EIM Already Exists: S_eIM with #EIM_CONFIG_DATA1 configured (AddInitialEim); step
    1 MTD_CONFIGURE_IMMEDIATE_PROFILE_ENABLING(IMMEDIATE_ENABLE_FLAG, S_SM_DP+_OID1, SMDP_ADDRESS1) answered
    #CONFIG_IMMEDIATE_ENABLE_RES_ASSOCIATED_EIM_ALREADY_EXISTS (page 175: configImmediateEnableResult 2) with '9000'. #02
    Insufficient Memory: "not defned in this version of the specification" (page 94)."""
    return E.run(ipad, {
        "#01": lambda: _configure_eim_exists(ipad, identity),
        "#02": "SGP.33-1 v1.2 page 94: Test Sequence #02 Error: Insufficient Memory, 'not defned in this version of the specification'",
    })


CASES = [case_4_2_26_2_1, case_4_2_26_2_2, case_4_2_27_2_1, case_4_2_27_2_2, case_4_2_28_2_1_1, case_4_2_28_2_2_1,
         case_4_2_28_2_2_2, case_4_2_28_2_2_3, case_4_2_29_2_1, case_4_2_29_2_2]


if __name__ == "__main__":
    raise SystemExit(E.main(CASES, "SGP.33-1 v1.2 eIM cases on the card", __doc__))
