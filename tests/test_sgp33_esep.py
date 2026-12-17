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

"""UrdOS test: the SGP.33-1 v1.2 ESep cases on the card, sequence by sequence: eUICC Packages with a single PSMO,
Enable (4.2.31.2.1 and .2), Disable (4.2.32.2.1 and .2), Delete (4.2.33.2.1 and .2), ListProfileInfo (4.2.34.2.1 and
.2) and GetRat (4.2.35.2.1).

Each case is a function case_<clause> in the form of tests/test_sgp33_cases.py, taking (ipad, identity) and returning
{sequence: [problems]}; every sequence runs on a fresh copy of the card's image and builds its initial conditions
through the card's own functions (tests/sgp33_eim.py's prepare: the profiles of SGP.23 v1.14 Annex E by download, the
eIM configuration of SGP.33-1 v1.2 Annex A by AddInitialEim, an Enabled profile by an eUICC Package as clause 2.2.3.3
asks). The S_eIM, the packages and the checks of the answers are tests/sgp33_eim.py's: requests and expected values
encoded with the SGP.32 v1.3 module of the specification library, never read from the card. A sequence the document
leaves without a test (VOID) is returned "not applicable: " with its page.

Usage: test_sgp33_esep.py <urdos-mkimage> <urdos-host> <work dir> [--record <file>] [--replay <file>
       [--flip <case> <sequence> <answer> <offset>]] [--only <case>]
  --record keeps every exchange per sequence; --replay feeds them back (strict: each command as recorded); --flip
  changes one octet of one recorded answer of one sequence, which that sequence has to report.
Skipped (77) where the SGP.26 certificates, pySim, the SGP.32 v1.3 module or SGP.23 Annex H's icons are not on the
machine.
"""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_eim as eim  # noqa: E402
import test_sgp33_isdr as isdr  # noqa: E402

E = eim


# ---- the shared shape of a PSMO sequence ---------------------------------------------------------------------------

def _transaction(session, present: bool):
    return session.draws.transaction_id() if present else None


def _after_refresh(ipad, sw: int, state_change: bool, problems: list[str]) -> int:
    """Steps 2 and 3 after a package answered '91XX': FETCH, REFRESH "UICC Reset" and IC1 / IC2 again; or (#04 of
    Enable, #03 of Disable) REFRESH "eUICC Profile State Change", TERMINAL RESPONSE '9000', IC1 steps 2 to 4, IC2. The
    number of the step after them."""
    if state_change:
        command, more = E.fetch_refresh("step 2 FETCH", ipad, sw, E.REFRESH_STATE_CHANGE)
        problems += more
        _, tsw = ipad.card.send(E.terminal_response_performed(command))
        problems += isdr.sw_problem("step 3 TERMINAL RESPONSE", tsw)
        problems += [f"step 4: {p}" for p in E.init_state_changed(ipad, reset=False)]
        problems += [f"step 5: {p}" for p in ipad.open_channel_and_select_isdr()]
        return 6
    problems += E.fetch_refresh("step 2 FETCH", ipad, sw, E.REFRESH_UICC_RESET)[1]
    problems += [f"step 3: {p}" for p in E.ic(ipad)]
    return 4


def _start(ipad, state_change: bool) -> list[str]:
    """IC1 (PROC_EUICC_INITIALIZATION_SEQUENCE, or _eUICCProfileStateChanged) and IC2."""
    return E.init_state_changed(ipad) + ipad.open_channel_and_select_isdr() if state_change else E.ic(ipad)


# ---- 4.2.31 Enable --------------------------------------------------------------------------------------------------

def _enable_nominal(ipad, identity, seed: str, with_transaction: bool, state_change: bool) -> list[str]:
    """Enable #01, #02 (UICC Reset) or #04 (eUICC Profile State Change) of SGP.33-1 v1.2 clause 4.2.31.2 (row 4.2.31.2.1)."""
    session, problems = E.prepare(ipad, identity, seed, installs=(1,), configs=("EIM_CONFIG_DATA1",))
    if problems:
        return problems
    problems += _start(ipad, state_change)
    transaction = _transaction(session, with_transaction)
    data, sw = session.send(E.package(session.eid, E.S_COUNTER_VALUE, E.psmos(E.enable(E.ICCID_OP_PROF1)), transaction=transaction))
    name = "#ENABLE_RES_OK_2" if with_transaction else "#ENABLE_RES_OK_1"
    problems += session.check(f"step 1 ({name})", data, sw, "91XX", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("enableResult", 0)], transaction))
    at = _after_refresh(ipad, sw, state_change, problems)
    problems += E.profile_by_aid(f"step {at}", session, "#PROFILE_INFO1", [isdr.profile_info(1, session.aids[1], 1)])
    problems += E.select_iccid_read(f"steps {at + 1} and {at + 2}", ipad, 0x9000, E.ICCID_OP_PROF1)
    return problems


def case_4_2_31_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.Enable: SGP.33-1 v1.2 clause 4.2.31.2 (row 4.2.31.2.1) (pages 96 to 100), its own sequences #01, #02 and #04 (#03
    VOID, page 99). General initial conditions: PROFILE_OPERATIONAL1 installed (SGP.23 v1.14 Annex E page 868, by the
    default downloading process of clause 2.2.3.2, page 19), #EIM_CONFIG_DATA1 configured (Annex A page 147, by
    AddInitialEim); PROFILE_OPERATIONAL1 Disabled. Step 1 MTD_STORE_DATA(MTD_EUICC_PACKAGE_REQUEST_ENABLE(#TEST_EIM_ID1,
    #EID1, <S_COUNTER_VALUE>, [<S_EIM_TRANSACTION_ID>], #ICCID_OP_PROF1, NO_PARAM, <S_EIM_SIGNATURE>)) (Annex C.1 pages 163
    to 165) answered #ENABLE_RES_OK_1 / _2 (Annex D.1.2 page 177) with '91XX', euiccSignEPR verified with
    #PK_EUICC_ECDSA; FETCH: REFRESH "UICC Reset" (#04: "eUICC Profile State Change" after IC1 with
    [TERMINAL_PROFILE_eUICCProfileStateChanged], Annex C.2 pages 173 and 174, Annex D.2.1 page 184; TERMINAL RESPONSE
    '9000'; IC1 steps 2 to 4 and IC2); MTD_GET_PROFILE_INFO(NO_PARAM, <ISD_P_AID1>) (page 170) answered #PROFILE_INFO1
    (page 179); [SELECT_ICCID] '9000' and [READ_BINARY] <L>='0A' answered #ICCID_OP_PROF1 (SGP.23 v1.14 Annex A page
    663). Annex A: #TEST_EIM_ID1 (page 150), #EIM_CONFIG_DATA1 (page 147), #EIM_PUBLIC_KEY_DATA_PK and #EIM_FQDN_NAME
    (page 149); Annex B (pages 152 and 153): <S_COUNTER_VALUE>, <S_EIM_TRANSACTION_ID>, <S_EIM_SIGNATURE>,
    <EUICC_SIGN_EPR>, <ISD_P_AID1>."""
    return E.run(ipad, {
        "#01": lambda: _enable_nominal(ipad, identity, "4.2.31.2.1 #01", with_transaction=False, state_change=False),
        "#02": lambda: _enable_nominal(ipad, identity, "4.2.31.2.1 #02", with_transaction=True, state_change=False),
        "#03": "SGP.33-1 v1.2 page 99: Test Sequence #03 Nominal Case: VOID",
        "#04": lambda: _enable_nominal(ipad, identity, "4.2.31.2.1 #04", with_transaction=False, state_change=True),
    })


def _replayed(session, step: str, request: bytes) -> list[str]:
    """"Resend the same command as in step 1, so the counter is also the same": #PACKAGE_RES_ERROR_CODE_REPLAY_ERROR
    (Annex D.1.2 page 179: euiccPackageErrorDataSigned { eimId, counterValue, euiccPackageErrorCode 4 }), SW '9000',
    euiccSignEPE verified with #PK_EUICC_ECDSA."""
    data, sw = session.send(request)
    return session.check(f"{step} (#PACKAGE_RES_ERROR_CODE_REPLAY_ERROR)", data, sw, "9000", "error",
                         E.error(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, 4))


def _enable_error(ipad, identity, seed: str, number: str) -> list[str]:
    enabled = 1 if number == "#03" else None
    session, problems = E.prepare(ipad, identity, seed, installs=(1,), configs=("EIM_CONFIG_DATA1",), enabled=enabled)
    if problems:
        return problems
    problems += E.ic(ipad)
    target = E.ICCID_OP_PROFX if number == "#02" else E.ICCID_OP_PROF1
    request = E.package(session.eid, E.S_COUNTER_VALUE, E.psmos(E.enable(target)))
    data, sw = session.send(request)
    if number == "#01":
        problems += session.check("step 1 (#ENABLE_RES_OK_1)", data, sw, "91XX", "result",
                                  E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("enableResult", 0)]))
        _after_refresh(ipad, sw, False, problems)
        problems += E.select_iccid_read("steps 4 and 5", ipad, 0x9000, E.ICCID_OP_PROF1)
        problems += _replayed(session, "step 6", request)
        return problems
    code, name, info, state = ((1, "#ENABLE_RES_PROFILE_ICCID_NOT_FOUND", "#PROFILE_INFO1_DISABLED", 0) if number == "#02"
                               else (2, "#ENABLE_RES_PROFILE_NOT_IN_DISABLED_STATE", "#PROFILE_INFO1", 1))
    problems += session.check(f"step 1 ({name})", data, sw, "9000", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("enableResult", code)]))
    problems += E.profile_by_aid("step 2", session, info, [isdr.profile_info(1, session.aids[1], state)])
    return problems


def case_4_2_31_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.Enable_ErrorCases: SGP.33-1 v1.2 clause 4.2.31.2 (row 4.2.31.2.2) (pages 100 to 103), its own sequences #01 to #03
    (#04 VOID, page 103), under the general initial conditions of 4.2.31.2.1 (page 97: PROFILE_OPERATIONAL1 installed,
    #EIM_CONFIG_DATA1 configured). #01: PROFILE_OPERATIONAL1 Disabled; #ENABLE_RES_OK_1 with '91XX', REFRESH "UICC Reset",
    IC1 and IC2, [SELECT_ICCID] '9000', [READ_BINARY] #ICCID_OP_PROF1, then the same package again answered
    #PACKAGE_RES_ERROR_CODE_REPLAY_ERROR (page 179) with '9000'. #02: the package for #ICCID_OP_PROFX (SGP.23 v1.14 Annex A
    page 664, not loaded) answered #ENABLE_RES_PROFILE_ICCID_NOT_FOUND (page 177) with '9000', then
    MTD_GET_PROFILE_INFO(NO_PARAM, <ISD_P_AID1>) answered #PROFILE_INFO1_DISABLED (page 180). #03: PROFILE_OPERATIONAL1
    Enabled (by an eUICC Package, clause 2.2.3.3 pages 19 and 20); #ENABLE_RES_PROFILE_NOT_IN_DISABLED_STATE (pages 177
    and 178) with '9000', then #PROFILE_INFO1 (page 179). Methods: MTD_EUICC_PACKAGE_REQUEST_ENABLE (pages 163 to 165),
    MTD_GET_PROFILE_INFO (page 170); signatures as 4.2.31.2.1."""
    return E.run(ipad, {
        "#01": lambda: _enable_error(ipad, identity, "4.2.31.2.2 #01", "#01"),
        "#02": lambda: _enable_error(ipad, identity, "4.2.31.2.2 #02", "#02"),
        "#03": lambda: _enable_error(ipad, identity, "4.2.31.2.2 #03", "#03"),
        "#04": "SGP.33-1 v1.2 page 103: Test Sequence #04 Error: VOID",
    })


# ---- 4.2.32 Disable -------------------------------------------------------------------------------------------------

def _disable_nominal(ipad, identity, seed: str, with_transaction: bool, state_change: bool) -> list[str]:
    session, problems = E.prepare(ipad, identity, seed, installs=(1,), configs=("EIM_CONFIG_DATA1",), enabled=1)
    if problems:
        return problems
    problems += _start(ipad, state_change)
    transaction = _transaction(session, with_transaction)
    data, sw = session.send(E.package(session.eid, E.S_COUNTER_VALUE, E.psmos(E.disable(E.ICCID_OP_PROF1)), transaction=transaction))
    name = "#DISABLE_RES_OK_2" if with_transaction else "#DISABLE_RES_OK_1"
    problems += session.check(f"step 1 ({name})", data, sw, "91XX", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("disableResult", 0)], transaction))
    at = _after_refresh(ipad, sw, state_change, problems)
    problems += E.profile_by_aid(f"step {at}", session, "#PROFILE_INFO1_DISABLED", [isdr.profile_info(1, session.aids[1], 0)])
    problems += E.select_iccid_read(f"step {at + 1}", ipad, 0x6A82, None)
    return problems


def case_4_2_32_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.Disable: SGP.33-1 v1.2 clause 4.2.32.2 (row 4.2.32.2.1) (pages 103 to 106), its own sequences #01 to #03. General
    initial conditions: PROFILE_OPERATIONAL1 installed, #EIM_CONFIG_DATA1 configured; PROFILE_OPERATIONAL1 Enabled (by an
    eUICC Package, clause 2.2.3.3 pages 19 and 20). Step 1 MTD_EUICC_PACKAGE_REQUEST_DISABLE(#TEST_EIM_ID1, #EID1,
    <S_COUNTER_VALUE>, [<S_EIM_TRANSACTION_ID>], #ICCID_OP_PROF1, <S_EIM_SIGNATURE>) (Annex C.1 pages 154 and 155)
    answered #DISABLE_RES_OK_1 (#01) or #DISABLE_RES_OK_2 (#02, #03) (Annex D.1.2 page 176) with '91XX', euiccSignEPR
    verified; REFRESH "UICC Reset" and IC1 / IC2 (#03: IC1 with [TERMINAL_PROFILE_eUICCProfileStateChanged], REFRESH
    "eUICC Profile State change", TERMINAL RESPONSE '9000', IC1 steps 2 to 4, IC2); MTD_GET_PROFILE_INFO(NO_PARAM,
    <ISD_P_AID1>) answered #PROFILE_INFO1_DISABLED (page 180); [SELECT_ICCID] '6A82' (page 184; Annex G.1.1 page 191: the
    default file system has no EF ICCID)."""
    return E.run(ipad, {
        "#01": lambda: _disable_nominal(ipad, identity, "4.2.32.2.1 #01", with_transaction=False, state_change=False),
        "#02": lambda: _disable_nominal(ipad, identity, "4.2.32.2.1 #02", with_transaction=True, state_change=False),
        "#03": lambda: _disable_nominal(ipad, identity, "4.2.32.2.1 #03", with_transaction=True, state_change=True),
    })


def _disable_error(ipad, identity, seed: str, number: str) -> list[str]:
    enabled = None if number == "#03" else 1
    session, problems = E.prepare(ipad, identity, seed, installs=(1,), configs=("EIM_CONFIG_DATA1",), enabled=enabled)
    if problems:
        return problems
    problems += E.ic(ipad)
    target = E.ICCID_OP_PROFX if number == "#02" else E.ICCID_OP_PROF1
    request = E.package(session.eid, E.S_COUNTER_VALUE, E.psmos(E.disable(target)))
    data, sw = session.send(request)
    if number == "#01":
        problems += session.check("step 1 (#DISABLE_RES_OK_1)", data, sw, "91XX", "result",
                                  E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("disableResult", 0)]))
        _after_refresh(ipad, sw, False, problems)
        problems += E.select_iccid_read("step 4", ipad, 0x6A82, None)
        problems += _replayed(session, "step 5", request)
        return problems
    code, name, info, state = ((1, "#DISABLE_RES_PROFILE_ICCID_NOT_FOUND", "#PROFILE_INFO1", 1) if number == "#02"
                               else (2, "#DISABLE_RES_PROFILE_NOT_IN_ENABLED_STATE", "#PROFILE_INFO1_DISABLED", 0))
    problems += session.check(f"step 1 ({name})", data, sw, "9000", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("disableResult", code)]))
    problems += E.profile_by_aid("step 2", session, info, [isdr.profile_info(1, session.aids[1], state)])
    return problems


def case_4_2_32_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.Disable_ErrorCases: SGP.33-1 v1.2 clause 4.2.32.2 (row 4.2.32.2.2) (pages 106 to 108), its own sequences #01 to #03,
    under 4.2.32.2.1's general initial conditions (page 103). #01: PROFILE_OPERATIONAL1 Enabled; #DISABLE_RES_OK_1 with
    '91XX', REFRESH "UICC Reset", IC1 and IC2, [SELECT_ICCID] '6A82', the same package again answered
    #PACKAGE_RES_ERROR_CODE_REPLAY_ERROR (page 179) with '9000'. #02: Enabled; the package for #ICCID_OP_PROFX answered
    #DISABLE_RES_PROFILE_ICCID_NOT_FOUND (page 177) with '9000', then #PROFILE_INFO1 (page 179). #03: Disabled;
    #DISABLE_RES_PROFILE_NOT_IN_ENABLED_STATE (page 177) with '9000', then #PROFILE_INFO1_DISABLED (page 180)."""
    return E.run(ipad, {
        "#01": lambda: _disable_error(ipad, identity, "4.2.32.2.2 #01", "#01"),
        "#02": lambda: _disable_error(ipad, identity, "4.2.32.2.2 #02", "#02"),
        "#03": lambda: _disable_error(ipad, identity, "4.2.32.2.2 #03", "#03"),
    })


# ---- 4.2.33 Delete --------------------------------------------------------------------------------------------------

def _delete_nominal(ipad, identity, seed: str, with_transaction: bool) -> list[str]:
    session, problems = E.prepare(ipad, identity, seed, installs=(1,), configs=("EIM_CONFIG_DATA1",))
    if problems:
        return problems
    problems += E.ic(ipad)
    transaction = _transaction(session, with_transaction)
    data, sw = session.send(E.package(session.eid, E.S_COUNTER_VALUE, E.psmos(E.delete(E.ICCID_OP_PROF1)), transaction=transaction))
    name = "#DELETE_RES_OK_2" if with_transaction else "#DELETE_RES_OK_1"
    problems += session.check(f"step 1 ({name})", data, sw, "9000", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("deleteResult", 0)], transaction))
    data, sw = ipad.store_data(isdr.info_request(searchCriteria=("isdpAid", session.aids[1])))
    problems += isdr.profiles_empty("step 2 MTD_GET_PROFILE_INFO(NO_PARAM, <ISD_P_AID1>)", data, sw)
    return problems


def case_4_2_33_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.Delete: SGP.33-1 v1.2 clause 4.2.33.2 (row 4.2.33.2.1) (pages 109 and 110), its own sequences #01 and #02. General
    initial conditions: PROFILE_OPERATIONAL1 installed, #EIM_CONFIG_DATA1 configured; PROFILE_OPERATIONAL1 Disabled. Step
    1 MTD_EUICC_PACKAGE_REQUEST_DELETE(#TEST_EIM_ID1, #EID1, <S_COUNTER_VALUE>, [<S_EIM_TRANSACTION_ID>], #ICCID_OP_PROF1,
    <S_EIM_SIGNATURE>) (Annex C.1 pages 165 and 166) answered #DELETE_RES_OK_1 / _2 (Annex D.1.2 page 176) with '9000',
    euiccSignEPR verified with #PK_EUICC_ECDSA; step 2 MTD_GET_PROFILE_INFO(NO_PARAM, <ISD_P_AID1>) answered
    profileInfoListOk {} with '9000'."""
    return E.run(ipad, {
        "#01": lambda: _delete_nominal(ipad, identity, "4.2.33.2.1 #01", with_transaction=False),
        "#02": lambda: _delete_nominal(ipad, identity, "4.2.33.2.1 #02", with_transaction=True),
    })


def _delete_error(ipad, identity, seed: str, number: str) -> list[str]:
    session, problems = E.prepare(ipad, identity, seed, installs=(1, 2), configs=("EIM_CONFIG_DATA1",), enabled=2)
    if problems:
        return problems
    problems += E.ic(ipad)
    target, code, name = ((E.ICCID_OP_PROFX, 1, "#DELETE_PROFILE_ICCID_NOT_FOUND") if number == "#01"
                          else (E.ICCID_OP_PROF2, 2, "#DELETE_PROFILE_ICCID_NOT_IN_DISABLE_STATE"))
    data, sw = session.send(E.package(session.eid, E.S_COUNTER_VALUE, E.psmos(E.delete(target))))
    problems += session.check(f"step 1 ({name})", data, sw, "9000", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("deleteResult", code)]))
    data, sw = ipad.store_data(isdr.info_request())
    problems += isdr.listed("step 2 #GET_PROFILES_INFO_ALL", "{#PROFILE_INFO1_DISABLED, #PROFILE_INFO2_ENABLED}", data, sw,
                            [isdr.profile_info(1, session.aids[1], 0), isdr.profile_info(2, session.aids[2], 1)])
    return problems


def case_4_2_33_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.Delete_ErrorCases: SGP.33-1 v1.2 clause 4.2.33.2 (row 4.2.33.2.2) (pages 111 and 112), its own sequences #01 and
    #02. General initial conditions (page 111): PROFILE_OPERATIONAL1 and PROFILE_OPERATIONAL2 installed (SGP.23 v1.14
    Annex E pages 868 and 869), #EIM_CONFIG_DATA1 configured; PROFILE_OPERATIONAL1 Disabled, PROFILE_OPERATIONAL2 Enabled
    (by an eUICC Package). #01: the package for #ICCID_OP_PROFX answered #DELETE_PROFILE_ICCID_NOT_FOUND (page 175) with
    '9000'; #02: for #ICCID_OP_PROF2 answered #DELETE_PROFILE_ICCID_NOT_IN_DISABLE_STATE (pages 175 and 176) with '9000';
    step 2 of each #GET_PROFILES_INFO_ALL (page 174) answered {#PROFILE_INFO1_DISABLED, #PROFILE_INFO2_ENABLED} (pages 180
    and 181) in any order (clause 2.2.3.4, page 20)."""
    return E.run(ipad, {
        "#01": lambda: _delete_error(ipad, identity, "4.2.33.2.2 #01", "#01"),
        "#02": lambda: _delete_error(ipad, identity, "4.2.33.2.2 #02", "#02"),
    })


# ---- 4.2.34 ListProfileInfo -----------------------------------------------------------------------------------------

def _list_nominal(ipad, identity, seed: str, request: dict, numbers: tuple, tag_list: bool) -> list[str]:
    session, problems = E.prepare(ipad, identity, seed, installs=(1, 2, 3), configs=("EIM_CONFIG_DATA1_WITH_CiPKId",), enabled=1)
    if problems:
        return problems
    problems += E.ic(ipad)
    data, sw = session.send(E.package(session.eid, E.S_COUNTER_VALUE, E.psmos(("listProfileInfo", request))))
    if tag_list:
        expected = [{"isdpAid": session.aids[n], "profileName": isdr.PROFILE_NAME[n]} for n in numbers]
        choose = E.choose_profiles(expected, "isdpAid", optional=False)
        name = "#PROFILE_INFO_TAG_LIST"
    else:
        expected = [E.list_profile(n, session.aids[n], 1 if n == 1 else 0) for n in numbers]
        choose = E.choose_profiles(expected, "iccid", optional=True)
        name = "{" + ", ".join(f"#PROFILE_INFO{n}_LISTPROFILE" for n in numbers) + "}"
    problems += session.check(f"step 1 ({name})", data, sw, "9000", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("listProfileInfoResult", ("profileInfoListOk", expected))]),
                              choose=choose)
    return problems


def case_4_2_34_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.ListProfileInfo: SGP.33-1 v1.2 clause 4.2.34.2 (row 4.2.34.2.1) (pages 113 to 116), its own sequences #01 to #05.
    General initial conditions (page 113): PROFILE_OPERATIONAL1, 2 and 3 installed (SGP.23 v1.14 Annex E pages 868 and
    869), PROFILE_OPERATIONAL1 Enabled (by an eUICC Package), #EIM_CONFIG_DATA1_WITH_CiPKId configured (Annex A page 147)
    with <EUICC_CI_PK_ID_TO_BE_USED> the first CI of euiccCiPKIdListForSigning of #R_EUICC_INFO1 (page 183). Step 1
    MTD_EUICC_PACKAGE_REQUEST_LIST_PRO_FILE_INFO (Annex C.1 pages 160 to 162) with no parameter (#01), <ISD_P_AID1> (#02),
    #ICCID_OP_PROF2 (#03), profileClass operational (#04), #TAGS_AID_PROFILENAME (#05, Annex A page 150), answered with
    '9000' euiccPackageResultSigned { eimId, counterValue, seqNumber, euiccResult { listProfileInfoResult :
    profileInfoListOk : { #PROFILE_INFOn_LISTPROFILE ... } } } (#PROFILE_INFO1_LISTPROFILE to 3, Annex D.1.2 pages 180 and
    181), #05 { #PROFILE_INFO_TAG_LIST } (page 182), euiccSignEPR verified with #PK_EUICC_ECDSA. The ProfileInfo are SGP.32
    v1.3's (clause 4.4) by the default tag list of clause 2.11.1.1.3 (page 35); their order is not checked (clause 2.2.3.4,
    page 20)."""
    return E.run(ipad, {
        "#01": lambda: _list_nominal(ipad, identity, "4.2.34.2.1 #01", {}, (1, 2, 3), False),
        "#02": lambda: _list_nominal_aid(ipad, identity),
        "#03": lambda: _list_nominal(ipad, identity, "4.2.34.2.1 #03", {"searchCriteria": ("iccid", E.ICCID_OP_PROF2)}, (2,), False),
        "#04": lambda: _list_nominal(ipad, identity, "4.2.34.2.1 #04", {"searchCriteria": ("profileClass", 2)}, (1, 2, 3), False),
        "#05": lambda: _list_nominal(ipad, identity, "4.2.34.2.1 #05", {"tagList": E.TAGS_AID_PROFILENAME}, (1, 2, 3), True),
    })


def _list_nominal_aid(ipad, identity) -> list[str]:
    """#02: the search by <ISD_P_AID1>, dynamic content known only once the profile is installed: the request is made
    after prepare(), as _list_nominal makes the others."""
    session, problems = E.prepare(ipad, identity, "4.2.34.2.1 #02", installs=(1, 2, 3), configs=("EIM_CONFIG_DATA1_WITH_CiPKId",), enabled=1)
    if problems:
        return problems
    problems += E.ic(ipad)
    data, sw = session.send(E.package(session.eid, E.S_COUNTER_VALUE,
                                      E.psmos(("listProfileInfo", {"searchCriteria": ("isdpAid", session.aids[1])}))))
    expected = [E.list_profile(1, session.aids[1], 1)]
    problems += session.check("step 1 ({#PROFILE_INFO1_LISTPROFILE})", data, sw, "9000", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("listProfileInfoResult", ("profileInfoListOk", expected))]),
                              choose=E.choose_profiles(expected, "iccid", optional=True))
    return problems


def _list_change_ongoing(ipad, identity) -> list[str]:
    session, problems = E.prepare(ipad, identity, "4.2.34.2.2 #02", installs=(1, 2), configs=("EIM_CONFIG_DATA1_WITH_CiPKId",), enabled=1)
    if problems:
        return problems
    problems += E.ic(ipad)
    data, sw = session.send(E.package(session.eid, E.S_COUNTER_VALUE,
                                      E.psmos(E.enable(E.ICCID_OP_PROF2), ("listProfileInfo", {"searchCriteria": ("iccid", E.ICCID_OP_PROF2)}))))
    problems += session.check("step 1", data, sw, "91XX", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("enableResult", 0), ("listProfileInfoResult", ("profileInfoListError", 11))]))
    _after_refresh(ipad, sw, False, problems)
    problems += E.select_iccid_read("steps 4 and 5", ipad, 0x9000, E.ICCID_OP_PROF2)
    return problems


def case_4_2_34_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.ListProfileInfo_ErrorCases: SGP.33-1 v1.2 clause 4.2.34.2 (row 4.2.34.2.2) (pages 117 and 118), #02 (#01 VOID, page
    117). General initial conditions: PROFILE_OPERATIONAL1 and 2 installed, PROFILE_OPERATIONAL1 Enabled,
    #EIM_CONFIG_DATA1_WITH_CiPKId configured. Step 1 MTD LIST_PROFILE_INFO CHANGE_ONGOING_ERROR (Annex C.1 page 162:
    psmoList { enable { #ICCID_OP_PROF2 }, listProfileInfo { searchCriteria iccid #ICCID_OP_PROF2 } }) answered with
    '91XX' euiccResult { enableResult 0, listProfileInfoResult profileInfoListError 11 } (SGP.32 v1.3 clause 2.11.1.1.3,
    page 35: profileChangeOngoing), signed; FETCH REFRESH "UICC Reset"; IC1 and IC2; [SELECT_ICCID] '9000';
    [READ_BINARY] <L>='0A' answered #ICCID_OP_PROF2 (SGP.23 v1.14 Annex A page 663)."""
    return E.run(ipad, {
        "#01": "SGP.33-1 v1.2 page 117: Test Sequence #01 Error: VOID",
        "#02": lambda: _list_change_ongoing(ipad, identity),
    })


# ---- 4.2.35 GetRat --------------------------------------------------------------------------------------------------

def _get_rat(ipad, identity) -> list[str]:
    session, problems = E.prepare(ipad, identity, "4.2.35.2.1 #01", configs=("EIM_CONFIG_DATA1_WITH_CiPKId",))
    if problems:
        return problems
    problems += E.ic(ipad)
    data, sw = session.send(E.package(session.eid, E.S_COUNTER_VALUE, E.psmos(("getRAT", {}))))
    # #PPRS_ALLOWED (SGP.23 v1.14 Annex D.3.2 page 811): pprIds { ppr1, ppr2 }, allowedOperators { { mccMnc 'EEEEEE'H,
    # gid1 ''H, gid2 ''H } }, pprFlags { consentRequired }.
    rule = {"pprIds": (b"\x60", 3), "allowedOperators": [{"mccMnc": b"\xee\xee\xee", "gid1": b"", "gid2": b""}], "pprFlags": (b"\x80", 1)}
    problems += session.check("step 1 (getRATResult { #PPRS_ALLOWED })", data, sw, "9000", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("getRATResult", [rule])]))
    return problems


def case_4_2_35_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.GetRat: SGP.33-1 v1.2 clause 4.2.35.2 (row 4.2.35.2.1) (pages 118 and 119), #01. Initial conditions: the RAT of
    Annex G.1.4 (page 192, #PPRS_ALLOWED; sgp33_lib.card_image makes the card with it), #EIM_CONFIG_DATA1_WITH_CiPKId
    configured. Step 1 MTD_EUICC_PACKAGE_GET_RAT(#TEST_EIM_ID1, #EID1, <S_COUNTER_VALUE>, <S_EIM_SIGNATURE>) (Annex C.1
    page 157) answered with '9000' euiccPackageResultSigned { eimId #TEST_EIM_ID1, counterValue <S_COUNTER_VALUE>,
    seqNumber, euiccResult { getRATResult { #PPRS_ALLOWED } } }, euiccSignEPR verified with #PK_EUICC_ECDSA."""
    return E.run(ipad, {"#01": lambda: _get_rat(ipad, identity)})


CASES = [case_4_2_31_2_1, case_4_2_31_2_2, case_4_2_32_2_1, case_4_2_32_2_2, case_4_2_33_2_1, case_4_2_33_2_2,
         case_4_2_34_2_1, case_4_2_34_2_2, case_4_2_35_2_1]


if __name__ == "__main__":
    raise SystemExit(E.main(CASES, "SGP.33-1 v1.2 ESep cases on the card", __doc__))
