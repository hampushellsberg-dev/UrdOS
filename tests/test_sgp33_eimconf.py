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

"""UrdOS test: the SGP.33-1 v1.2 eIM configuration cases on the card, sequence by sequence: the ESep eCOs AddEim
(4.2.36.2.1 and .2), UpdateEim (4.2.37.2.1 and .2), DeleteEim (4.2.38.2.1 and .2) and ListEim (4.2.39.2.1), and the ES10b
functions LoadEuiccPackage's error cases (4.2.24.2.2), AddInitialEim (4.2.25.2.1 and .2) and GetEimConfigurationData
(4.2.30.2.1).

The form, the initial conditions and the checks are tests/test_sgp33_esep.py's (tests/sgp33_eim.py): one function per
row of Table 5, every sequence on a fresh copy of the card's image, the eIM configurations of SGP.33-1 v1.2 Annex A
put on the card by AddInitialEim (SGP.32 v1.3 clause 5.9.4, which takes a list: two of them in one call where an
initial condition names two), every expected value encoded from the documents with the SGP.32 v1.3 module. A sequence
the document leaves without a test (VOID, "not defined for this version", "cannot be tested") is returned "not
applicable: " with its page.

Usage: test_sgp33_eimconf.py <urdos-mkimage> <urdos-host> <work dir> [--record <file>] [--replay <file>
       [--flip <case> <sequence> <answer> <offset>]] [--only <case>]
Skipped (77) where the SGP.26 certificates, pySim, the SGP.32 v1.3 module or SGP.23 Annex H's icons are not on the
machine.
"""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_eim as E  # noqa: E402

WITH_CI1 = "EIM_CONFIG_DATA1_WITH_CiPKId"
WITH_CI2 = "EIM_CONFIG_DATA2_WITH_CiPKId"


def _eco(ipad, identity, seed: str, configs: tuple, item: tuple, result: tuple, name: str, with_transaction: bool = False,
         script: bool = False) -> list[str]:
    """One eCO package from #TEST_EIM_ID1 with <S_COUNTER_VALUE> (and <S_EIM_TRANSACTION_ID>) after the configurations,
    answered with '9000' euiccPackageResultSigned { eimId, counterValue, [eimTransactionId,] seqNumber, euiccResult {
    result } }, euiccSignEPR verified with #PK_EUICC_ECDSA."""
    session, problems = E.prepare(ipad, identity, seed, configs=configs)
    if problems:
        return problems
    problems += E.ic(ipad)
    transaction = session.draws.transaction_id() if with_transaction else None
    data, sw = session.send(E.package(session.eid, E.S_COUNTER_VALUE, E.ecos(item(session) if callable(item) else item),
                                      transaction=transaction), script=script)
    problems += session.check(f"step 1 ({name})", data, sw, "9000", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [result], transaction))
    return problems


def _config(name: str):
    """The eCO's EimConfigurationData of Annex A, made once the session knows <EUICC_CI_PK_ID_TO_BE_USED> and its draws."""
    return lambda session: E.config(name, ci=session.ci, random_ci=session.draws.ci_pki_random())


def _add(name: str):
    return lambda session: ("addEim", _config(name)(session))


def _update(name: str):
    return lambda session: ("updateEim", _config(name)(session))


# ---- 4.2.36 AddEim --------------------------------------------------------------------------------------------------

def case_4_2_36_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.AddEIM: SGP.33-1 v1.2 clause 4.2.36.2 (row 4.2.36.2.1) (pages 119 and 120), #01 and #02. General initial condition:
    #EIM_CONFIG_DATA1_WITH_CiPKId configured (Annex A page 147) with <EUICC_CI_PK_ID_TO_BE_USED> the first CI of
    euiccCiPKIdListForSigning of #R_EUICC_INFO1 (page 183). Step 1 MTD_EUICC_PACKAGE_REQUEST_ADD_EIM(#TEST_EIM_ID1, #EID1,
    <S_COUNTER_VALUE>, [<S_EIM_TRANSACTION_ID>], #EIM_CONFIG_DATA2, <S_EIM_SIGNATURE>) (Annex C.1 pages 156 and 157;
    #EIM_CONFIG_DATA2 page 148) answered #ADD_EIM_RES_OK_1 / _2 (Annex D.3.1 page 186: addEimResult addEimResultCode 0)
    with '9000', euiccSignEPR verified with #PK_EUICC_ECDSA."""
    ok = ("addEimResult", ("addEimResultCode", 0))
    return E.run(ipad, {
        "#01": lambda: _eco(ipad, identity, "4.2.36.2.1 #01", (WITH_CI1,), _add("EIM_CONFIG_DATA2"), ok, "#ADD_EIM_RES_OK_1"),
        "#02": lambda: _eco(ipad, identity, "4.2.36.2.1 #02", (WITH_CI1,), _add("EIM_CONFIG_DATA2"), ok, "#ADD_EIM_RES_OK_2",
                            with_transaction=True),
    })


def case_4_2_36_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.AddEIM_ErrorCases: SGP.33-1 v1.2 clause 4.2.36.2 (row 4.2.36.2.2) (pages 120 to 122). General initial condition
    "#EIM_CONFIG_WITH_CiPKId" (page 120), read as #EIM_CONFIG_DATA1_WITH_CiPKId (Annex A has no other name of the kind).
    #02 MTD_STORE_DATA_SCRIPT of the package with #EIM_CONFIG_DATA2_ADD_UKNOWN_EUICC_CI_PKID (page 149, #CI_PKI_RANDOM of
    Annex B page 152) answered #ADD_EIM_RES_ERR_CI_PK_UNKNOWN (page 185: addEimResultCode 3); #05 #EIM_CONFIG_DATA_NO_EIM_ID
    (page 147) and #06 #EIM_CONFIG_DATA2_EIM_ID_129_CHARACTERS (page 149, #TEST_EIM_ID129 page 150) answered
    #ADD_EIM_RES_ERR_COMMAND_ERROR (page 185: 7); #07 #EIM_CONFIG_DATA1 answered #ADD_EIM_RES_ASSOCIATED_EIM_ALREADY_EXISTS
    (page 185: 2); each with '9000', signed. #01 and #03 are "not defined for this version" (page 121), #04 VOID."""
    def error(code: int):
        return ("addEimResult", ("addEimResultCode", code))

    return E.run(ipad, {
        "#01": "SGP.33-1 v1.2 page 121: Test Sequence #01 Error: Insufficient Memory, 'not defined for this version of the specification'",
        "#02": lambda: _eco(ipad, identity, "4.2.36.2.2 #02", (WITH_CI1,), _add("EIM_CONFIG_DATA2_ADD_UKNOWN_EUICC_CI_PKID"), error(3),
                            "#ADD_EIM_RES_ERR_CI_PK_UNKNOWN", script=True),
        "#03": "SGP.33-1 v1.2 page 121: Test Sequence #03 Error: invalid Association Token, 'not defined for this version of the specification'",
        "#04": "SGP.33-1 v1.2 page 121: Test Sequence #04 Error: VOID",
        "#05": lambda: _eco(ipad, identity, "4.2.36.2.2 #05", (WITH_CI1,), _add("EIM_CONFIG_DATA_NO_EIM_ID"), error(7),
                            "#ADD_EIM_RES_ERR_COMMAND_ERROR"),
        "#06": lambda: _eco(ipad, identity, "4.2.36.2.2 #06", (WITH_CI1,), _add("EIM_CONFIG_DATA2_EIM_ID_129_CHARACTERS"), error(7),
                            "#ADD_EIM_RES_ERR_COMMAND_ERROR"),
        "#07": lambda: _eco(ipad, identity, "4.2.36.2.2 #07", (WITH_CI1,), _add("EIM_CONFIG_DATA1"), error(2),
                            "#ADD_EIM_RES_ASSOCIATED_EIM_ALREADY_EXISTS"),
    })


# ---- 4.2.37 UpdateEim -----------------------------------------------------------------------------------------------

def case_4_2_37_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.UpdateEIM: SGP.33-1 v1.2 clause 4.2.37.2 (row 4.2.37.2.1) (pages 123 and 124), #01 and #02. General initial
    condition: #EIM_CONFIG_DATA1_WITH_CiPKId configured. Step 1 MTD_EUICC_PACKAGE_REQUEST_UPDATE_EIM(#TEST_EIM_ID1, #EID1,
    <S_COUNTER_VALUE>, [<S_EIM_TRANSACTION_ID>], #EIM_CONFIG_DATA1_UPDATE_COUNTER, <S_EIM_SIGNATURE>) (Annex C.1 pages 162
    and 163; #EIM_CONFIG_DATA1_UPDATE_COUNTER page 147: counterValue <S_COUNTER_VALUE>+1) answered #UPDATE_EIM_RES_OK_1 /
    _2 (Annex D.3.1 pages 188 and 189: updateEimResult 0) with '9000', signed."""
    ok = ("updateEimResult", 0)
    return E.run(ipad, {
        "#01": lambda: _eco(ipad, identity, "4.2.37.2.1 #01", (WITH_CI1,), _update("EIM_CONFIG_DATA1_UPDATE_COUNTER"), ok, "#UPDATE_EIM_RES_OK_1"),
        "#02": lambda: _eco(ipad, identity, "4.2.37.2.1 #02", (WITH_CI1,), _update("EIM_CONFIG_DATA1_UPDATE_COUNTER"), ok, "#UPDATE_EIM_RES_OK_2",
                            with_transaction=True),
    })


def case_4_2_37_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.UpdateEIM_ErrorCases: SGP.33-1 v1.2 clause 4.2.37.2 (row 4.2.37.2.2) (pages 124 to 126), #01, #02 and #04 (#03
    VOID, page 125), under #EIM_CONFIG_DATA1_WITH_CiPKId. #01 #EIM_CONFIG_DATA2_UPDATE_COUNTER (page 149) answered
    #UPDATE_EIM_RES_ERR_EIM_NOT_FOUND (page 188: updateEimResult 1); #02 #EIM_CONFIG_DATA1_UPDATE_UKNOWN_EUICC_CI_PKID
    (page 148, #CI_PKI_RANDOM) answered #UPDATE_EIM_RES_ERR_UNKNOWN_EUICC_CI_PKID (page 188: 3); #04
    #EIM_CONFIG_DATA1_UPDATE_LOWER_COUNTER (page 148: counterValue 0) answered #UPDATE_EIM_RES_ERR_COMMAND_ERROR (page 188:
    7); each with '9000', signed."""
    return E.run(ipad, {
        "#01": lambda: _eco(ipad, identity, "4.2.37.2.2 #01", (WITH_CI1,), _update("EIM_CONFIG_DATA2_UPDATE_COUNTER"), ("updateEimResult", 1),
                            "#UPDATE_EIM_RES_ERR_EIM_NOT_FOUND"),
        "#02": lambda: _eco(ipad, identity, "4.2.37.2.2 #02", (WITH_CI1,), _update("EIM_CONFIG_DATA1_UPDATE_UKNOWN_EUICC_CI_PKID"),
                            ("updateEimResult", 3), "#UPDATE_EIM_RES_ERR_UNKNOWN_EUICC_CI_PKID"),
        "#03": "SGP.33-1 v1.2 page 125: Test Sequence #03 Error: VOID",
        "#04": lambda: _eco(ipad, identity, "4.2.37.2.2 #04", (WITH_CI1,), _update("EIM_CONFIG_DATA1_UPDATE_LOWER_COUNTER"),
                            ("updateEimResult", 7), "#UPDATE_EIM_RES_ERR_COMMAND_ERROR"),
    })


# ---- 4.2.38 DeleteEim -----------------------------------------------------------------------------------------------

def _delete_eim_no_target(ipad, identity) -> list[str]:
    """#03 of 4.2.38.2.2: MTD_EUICC_PACKAGE_REQUEST_DELETE_EIM without paramTargetEIMId: "deleteEim NULL" (Annex C.1 page
    159), which the type (SGP.32 v1.3 clause 2.11.1.1.2 page 33: deleteEim [9] SEQUENCE { eimId [0] UTF8String }) cannot
    hold; written as deleteEim with its SEQUENCE empty ('A9 00'), the eimId "not provided"."""
    session, problems = E.prepare(ipad, identity, "4.2.38.2.2 #03", configs=(WITH_CI1,))
    if problems:
        return problems
    problems += E.ic(ipad)
    data, sw = session.send(E.raw_package(session.eid, E.S_COUNTER_VALUE, "ecoList", bytes.fromhex("A900")))
    problems += session.check("step 1 (#DELETE_EIM_RES_ERR_COMMAND_ERROR)", data, sw, "9000", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("deleteEimResult", 7)]))
    return problems


def case_4_2_38_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.DeleteEIM: SGP.33-1 v1.2 clause 4.2.38.2 (row 4.2.38.2.1) (pages 126 and 127), #01 and #02. General initial
    conditions: #EIM_CONFIG_DATA1_WITH_CiPKId and #EIM_CONFIG_DATA2_WITH_CiPKId configured (pages 147 and 148). Step 1
    MTD_EUICC_PACKAGE_REQUEST_DELETE_EIM(#TEST_EIM_ID1, #EID1, <S_COUNTER_VALUE>, [<S_EIM_TRANSACTION_ID>], #TEST_EIM_ID2,
    <S_EIM_SIGNATURE>) (Annex C.1 pages 158 and 159) answered #DELETE_EIM_RES_OK_1 / _2 (Annex D.3.1 page 187:
    deleteEimResult 0) with '9000', signed."""
    target = ("deleteEim", {"eimId": E.TEST_EIM_ID2})
    return E.run(ipad, {
        "#01": lambda: _eco(ipad, identity, "4.2.38.2.1 #01", (WITH_CI1, WITH_CI2), target, ("deleteEimResult", 0), "#DELETE_EIM_RES_OK_1"),
        "#02": lambda: _eco(ipad, identity, "4.2.38.2.1 #02", (WITH_CI1, WITH_CI2), target, ("deleteEimResult", 0), "#DELETE_EIM_RES_OK_2",
                            with_transaction=True),
    })


def case_4_2_38_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.DeleteEIM_ErrorCases: SGP.33-1 v1.2 clause 4.2.38.2 (row 4.2.38.2.2) (pages 127 to 129), #01 to #03, under
    #EIM_CONFIG_DATA1_WITH_CiPKId alone. #01 the target #TEST_EIM_ID2 answered #DELETE_EIM_RES_ERR_EIM_NOT_FOUND (page 186:
    deleteEimResult 1); #02 the target #TEST_EIM_ID1 answered #DELETE_EIM_RES_ERR_LAST_EIM_DELETED (page 187: 2); #03 no
    target answered #DELETE_EIM_RES_ERR_COMMAND_ERROR (page 186: 7); each with '9000', signed."""
    return E.run(ipad, {
        "#01": lambda: _eco(ipad, identity, "4.2.38.2.2 #01", (WITH_CI1,), ("deleteEim", {"eimId": E.TEST_EIM_ID2}), ("deleteEimResult", 1),
                            "#DELETE_EIM_RES_ERR_EIM_NOT_FOUND"),
        "#02": lambda: _eco(ipad, identity, "4.2.38.2.2 #02", (WITH_CI1,), ("deleteEim", {"eimId": E.TEST_EIM_ID1}), ("deleteEimResult", 2),
                            "#DELETE_EIM_RES_ERR_LAST_EIM_DELETED"),
        "#03": lambda: _delete_eim_no_target(ipad, identity),
    })


# ---- 4.2.39 ListEim -------------------------------------------------------------------------------------------------

def case_4_2_39_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ESep.ListEIM: SGP.33-1 v1.2 clause 4.2.39.2 (row 4.2.39.2.1) (pages 129 and 130), #01 and #02. General initial
    conditions: #EIM_CONFIG_DATA1_WITH_CiPKId and #EIM_CONFIG_DATA2_WITH_CiPKId configured. Step 1
    MTD_EUICC_PACKAGE_REQUEST_LIST_EIM(#TEST_EIM_ID1, #EID1, <S_COUNTER_VALUE>, [<S_EIM_TRANSACTION_ID>], <S_EIM_SIGNATURE>)
    (Annex C.1 pages 159 and 160) answered #LIST_EIM_RES_OK_1 / _2 (Annex D.3.1 page 187: listEim { #LIST_EIM_RESULT },
    Annex A page 149: { {eimId #TEST_EIM_ID1}, {eimId #TEST_EIM_ID2} }, no eimIdType for a proprietary one, SGP.32 v1.3
    clause 2.11.2.1 page 42) with '9000', signed; the order of eimIdList is checked (clause 2.2.3.4, page 20, exempts it
    not)."""
    listed = ("listEimResult", ("eimIdList", [{"eimId": E.TEST_EIM_ID1}, {"eimId": E.TEST_EIM_ID2}]))
    return E.run(ipad, {
        "#01": lambda: _eco(ipad, identity, "4.2.39.2.1 #01", (WITH_CI1, WITH_CI2), ("listEim", {}), listed, "#LIST_EIM_RES_OK_1"),
        "#02": lambda: _eco(ipad, identity, "4.2.39.2.1 #02", (WITH_CI1, WITH_CI2), ("listEim", {}), listed, "#LIST_EIM_RES_OK_2",
                            with_transaction=True),
    })


# ---- 4.2.24 LoadEuiccPackage error cases ----------------------------------------------------------------------------

def _load_error(ipad, identity, number: str) -> list[str]:
    session, problems = E.prepare(ipad, identity, f"4.2.24.2.2 {number}", configs=(WITH_CI1,))
    if problems:
        return problems
    problems += E.ic(ipad)
    update = E.ecos(("updateEim", E.config("EIM_CONFIG_DATA1_UPDATE_COUNTER")))
    if number == "#01":
        data, sw = session.send(E.package(session.eid, E.S_COUNTER_VALUE, update, eim_id=E.TEST_EIM_ID2))
        return problems + session.check_unsigned("step 1 MTD_EUICC_PKG_ERROR_UNSIGNED(#TEST_EIM_ID2)", data, sw, E.TEST_EIM_ID2)
    if number == "#02":
        data, sw = session.send(E.package(session.eid, E.S_COUNTER_VALUE, update, signature=session.draws.sign_random()))
        return problems + session.check_unsigned("step 1 MTD_EUICC_PKG_ERROR_UNSIGNED(#TEST_EIM_ID1)", data, sw, E.TEST_EIM_ID1)
    if number == "#03":
        data, sw = session.send(E.package(E.EID2, E.S_COUNTER_VALUE, update))
        return problems + session.check("step 1 MTD_EUICC_PKG_ERROR_SIGNED(#LOAD_EUICC_PKG_ERR_EID)", data, sw, "9000", "error",
                                        E.error(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, 3))
    if number == "#04":
        data, sw = session.send(E.package(session.eid, E.S_LOW_CNTR_VALUE, update))
        return problems + session.check("step 1 MTD_EUICC_PKG_ERROR_SIGNED_2(#LOAD_EUICC_PKG_ERR_LOW_CNTR)", data, sw, "9000", "error",
                                        E.error(E.TEST_EIM_ID1, E.S_LOW_CNTR_VALUE, 4))
    kind = "ecoList" if number == "#06" else "psmoList"
    data, sw = session.send(E.raw_package(session.eid, E.S_COUNTER_VALUE, kind, E.UNKNOWN_TLV))
    return problems + session.check("step 1 MTD_EUICC_PKG_TERMINATED(#LOAD_EUICC_PKG_ERR_UNKNOWN_CMD)", data, sw, "9000", "result",
                                    E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [("processingTerminated", 2)]))


def case_4_2_24_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.LoadEUICCPackage_ErrorCases: SGP.33-1 v1.2 clause 4.2.24.2 (row 4.2.24.2.2) (pages 72 to 75), #01 to #04, #06 and #07
    (#05 "not defined for this version", page 74). General initial condition: #EIM_CONFIG_DATA1_WITH_CiPKId configured
    (counterValue 1). The packages are MTD_EUICC_PACKAGE_REQUEST_UPDATE_EIM (Annex C.1 pages 162 and 163) with
    #EIM_CONFIG_DATA1_UPDATE_COUNTER (page 147): #01 from #TEST_EIM_ID2 (not configured) answered
    MTD_EUICC_PKG_ERROR_UNSIGNED(#TEST_EIM_ID2) (page 166); #02 with #S_EIM_SIGN_RANDOM (Annex B page 152) answered
    MTD_EUICC_PKG_ERROR_UNSIGNED(#TEST_EIM_ID1); #03 for #EID2 (SGP.23 v1.14 Annex A page 662; the page's
    "S_EIM_SIGN_SIGNATURE" read as <S_EIM_SIGNATURE>) answered MTD_EUICC_PKG_ERROR_SIGNED(#LOAD_EUICC_PKG_ERR_EID) (pages 168
    and 169, page 179: invalidEid 3); #04 with <S_LOW_CNTR_VALUE> answered MTD_EUICC_PKG_ERROR_SIGNED_2
    (#LOAD_EUICC_PKG_ERR_LOW_CNTR) (page 155: replayError 4, counterValue <S_LOW_CNTR_VALUE>); #06
    MTD_EUICC_PKG_REQUEST_INVALID_ECO and #07 MTD_EUICC_PKG_REQUEST_INVALID_PSMO (pages 167 and 168) with #UNKNOWN_TLV (page
    150; #07's "EID" read as #EID1) answered MTD_EUICC_PKG_TERMINATED(#LOAD_EUICC_PKG_ERR_UNKNOWN_CMD) (page 169:
    processingTerminated unknownOrDamagedCommand 2, SGP.32 v1.3 clause 5.9.1 page 124). Each '9000'; a signed one verified
    with #PK_EUICC_ECDSA."""
    return E.run(ipad, {
        "#01": lambda: _load_error(ipad, identity, "#01"),
        "#02": lambda: _load_error(ipad, identity, "#02"),
        "#03": lambda: _load_error(ipad, identity, "#03"),
        "#04": lambda: _load_error(ipad, identity, "#04"),
        "#05": ("SGP.33-1 v1.2 page 74: Test Sequence #05 Error: PSMO invalid due to the size limit of the response data, "
                "'not defined for this version of the specification'"),
        "#06": lambda: _load_error(ipad, identity, "#06"),
        "#07": lambda: _load_error(ipad, identity, "#07"),
    })


# ---- 4.2.25 AddInitialEim -------------------------------------------------------------------------------------------

def _add_initial(session, step: str, names: tuple, want: tuple, label: str) -> list[str]:
    """MTD_STORE_DATA_SCRIPT(MTD_ADD_INITIAL_EIM_SINGLE(<the configuration>)) (Annex C.1 page 154) answered with '9000' the
    AddInitialEimResponse of Annex D.1.2 (page 175), the DER of exactly that."""
    entries = [E.config(name, ci=session.ci, random_ci=session.draws.ci_pki_random()) for name in names]
    data, sw = session.send(E.codec().encode("AddInitialEimRequest", {"eimConfigurationDataList": entries}), script=True)
    return E.isdr.exact(step, label, data, sw, E.codec().encode("AddInitialEimResponse", want))


def _no_eim(step: str, session) -> list[str]:
    """"The eUICC does not contain any eIM Configuration Data": GetEimConfigurationData answered an empty list."""
    data, sw = session.ipad.store_data(bytes.fromhex("BF5500"))
    return E.eim_list(step, data, sw, [], "#EIM_CONFIG_DATA_LIST_EMPTY")


def _initial(ipad, identity, number: str) -> list[str]:
    seed = f"4.2.25.2.{'1' if number == 'nominal' else '2'} {number}"
    session, problems = E.prepare(ipad, identity, seed)
    problems += [f"initial condition: {p}" for p in _no_eim("GetEimConfigurationData", session)]
    if problems:
        return problems
    problems += E.ic(ipad)
    ok = ("addInitialEimOk", [("addOk", None)])
    if number in ("nominal", "#01"):
        problems += _add_initial(session, "step 1", ("EIM_CONFIG_DATA1",), ok, "#ADD_INITIAL_EIM_RES_OK")
    if number == "#01":
        problems += _add_initial(session, "step 2", ("EIM_CONFIG_DATA2",), ("addInitialEimError", 2), "#ADD_INITIAL_EIM_ERR_EIM_ALREADY_EXISTS")
    if number == "#03":
        problems += _add_initial(session, "step 1", ("EIM_CONFIG_DATA2_ADD_UKNOWN_EUICC_CI_PKID",), ("addInitialEimError", 3),
                                 "#ADD_INITIAL_EIM_ERR_UNKNOWN_CI")
    return problems


def case_4_2_25_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.AddInitialEim: SGP.33-1 v1.2 clause 4.2.25.2 (page 76), Test Sequence #01 Nominal Case. General
    initial condition: no eIM Configuration Data (read back by GetEimConfigurationData before IC1). Step 1
    MTD_STORE_DATA_SCRIPT(MTD_ADD_INITIAL_EIM_SINGLE(#EIM_CONFIG_DATA1)) (Annex C.1 page 154; Annex A page 147) answered
    #ADD_INITIAL_EIM_RES_OK (Annex D.1.2 page 175: addInitialEimOk { addOk }) with '9000'."""
    return E.run(ipad, {"#01": lambda: _initial(ipad, identity, "nominal")})


def case_4_2_25_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.AddInitialEim_ErrorCases: SGP.33-1 v1.2 clause 4.2.25.2 (pages 76 and 77), #01 and #03 (#02 "cannot
    be tested", #04 VOID, #05 "not defined in this version", page 77). General initial condition: no eIM Configuration
    Data. #01: #EIM_CONFIG_DATA1 answered #ADD_INITIAL_EIM_RES_OK, then #EIM_CONFIG_DATA2 (page 148) answered
    #ADD_INITIAL_EIM_ERR_EIM_ALREADY_EXISTS (page 175: addInitialEimError associatedEimAlreadyExists 2); #03:
    #EIM_CONFIG_DATA2_ADD_UKNOWN_EUICC_CI_PKID (page 149, #CI_PKI_RANDOM) answered #ADD_INITIAL_EIM_ERR_UNKNOWN_CI (page
    175: ciPKUnknown 3); each by MTD_STORE_DATA_SCRIPT with '9000'."""
    return E.run(ipad, {
        "#01": lambda: _initial(ipad, identity, "#01"),
        "#02": "SGP.33-1 v1.2 page 77: Test Sequence #02 Error: Insufficient Memory, 'This error cannot be tested'",
        "#03": lambda: _initial(ipad, identity, "#03"),
        "#04": "SGP.33-1 v1.2 page 77: Test Sequence #04 Error: VOID",
        "#05": "SGP.33-1 v1.2 page 77: Test Sequence #05 Error: Invalid Association Token, 'not defined in this version of the specification'",
    })


# ---- 4.2.30 GetEimConfigurationData ---------------------------------------------------------------------------------

def _get_eim(ipad, identity, number: str) -> list[str]:
    configs = {"#01": (), "#02": (WITH_CI1,), "#03": (WITH_CI1, WITH_CI2)}[number]
    session, problems = E.prepare(ipad, identity, f"4.2.30.2.1 {number}", configs=configs)
    if problems:
        return problems
    problems += E.ic(ipad)
    data, sw = session.send(E.codec().encode("GetEimConfigurationDataRequest", {}))
    expected = [E.get_eim_entry(eim_id, session.ci, with_key=True) for eim_id in (E.TEST_EIM_ID1, E.TEST_EIM_ID2)[:len(configs)]]
    name = {"#01": "#EIM_CONFIG_DATA_LIST_EMPTY", "#02": "#EIM_CONFIG_DATA_LIST1_GET_EIM",
            "#03": "{#EIM_CONFIG_DATA_LIST1_GET_EIM, #EIM_CONFIG_DATA_LIST2_GET_EIM} in either order"}[number]
    return problems + E.eim_list("step 1 MTD_GET_EIM", data, sw, expected, name)


def case_4_2_30_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.GetEimConfigurationData: SGP.33-1 v1.2 clause 4.2.30.2 (row 4.2.30.2.1) (pages 95 and 96), #01 to #03. #01 no eIM
    Configuration Data: MTD_STORE_DATA(MTD_GET_EIM()) (Annex C.1 page 169) answered { #EIM_CONFIG_DATA_LIST_EMPTY } (page
    178) with '9000'; #02 #EIM_CONFIG_DATA1_WITH_CiPKId configured: { #EIM_CONFIG_DATA_LIST1_GET_EIM } (page 147); #03 also
    #EIM_CONFIG_DATA2_WITH_CiPKId: { #EIM_CONFIG_DATA_LIST1_GET_EIM, #EIM_CONFIG_DATA_LIST2_GET_EIM } or the other order
    (page 148). <EUICC_CI_PK_ID_TO_BE_USED> the first CI of euiccCiPKIdListForSigning of #R_EUICC_INFO1 (page 183)."""
    return E.run(ipad, {number: (lambda number=number: _get_eim(ipad, identity, number)) for number in ("#01", "#02", "#03")})


CASES = [case_4_2_36_2_1, case_4_2_36_2_2, case_4_2_37_2_1, case_4_2_37_2_2, case_4_2_38_2_1, case_4_2_38_2_2, case_4_2_39_2_1,
         case_4_2_24_2_2, case_4_2_25_2_1, case_4_2_25_2_2, case_4_2_30_2_1]


if __name__ == "__main__":
    raise SystemExit(E.main(CASES, "SGP.33-1 v1.2 eIM configuration cases on the card", __doc__))
