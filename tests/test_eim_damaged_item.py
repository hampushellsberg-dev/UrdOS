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

"""UrdOS test: an eUICC Package whose list holds an item that is no whole value, on the card through urdos-host.

SGP.32 v1.3 clause 5.9.1 (page 124) puts the signature, EID and counter checks first and then executes the PSMOs or eCOs
sequentially; "if a PSMO or an eCO in the eUICC Package is unknown or unsupported, or the command data cannot be
interpreted, the error code SHALL be unknownOrDamagedCommand", in processingTerminated, in the signed eUICC Package
Result. An item whose length runs past its list is such command data: the envelope reads, so the answer is signed, the
items before it are executed, and the counter is taken. SGP.33-1 v1.2 covers an unknown TLV (4.2.24.2.2 #06 and #07)
and not this form; the checks are tests/sgp33_eim.py's (the octets of the answer, its signature with #PK_EUICC_ECDSA).

A damaged item last, with the result at its bounds (case_damaged_item_at_bound): the damaged item counts as an operation
(its processingTerminated is one result), so 16 items and a damaged one exceed the card's 16 operations ("If the
euiccPackageRequest size exceeds the eUICC capacity, the eUICC SHOULD return an unsigned eUICC Package error result
(euiccPackageErrorUnsigned) containing the eimId received in the euiccPackageSigned and the sizeOverflow error code",
clause 5.9.1, page 123; the counter not taken), and 15 and a damaged one are run. And the room the card keeps for the
results still to come (core/src/eim_package.c fits(): 9 octets for each operation behind the one just run and 8 for the
heads' growth, within the 1,536 octets of a result) is kept for the damaged item's processingTerminated too: a listEim
whose result, written at the largest sequence number with 64 octets of signature, is 1,519 octets fits with the damaged
item behind it; one of 1,520 is resultSizeOverflow in its place (page 124 has resultSizeOverflow for a 'List Profile
Info' whose euiccResultData the eUICC "cannot generate ... due to the size limit of the response data"; the card gives
it to listEim and getRAT too, core/src/eim_package.c lists()).

Usage: test_eim_damaged_item.py <urdos-mkimage> <urdos-host> <work dir> [--only <case>]
"""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_eim as E  # noqa: E402

WITH_CI1 = "EIM_CONFIG_DATA1_WITH_CiPKId"
TERMINATED = ("processingTerminated", 2)
# deleteEim [9] (SGP.32 v1.3 module, Eco) whose length claims one octet more than the list holds.
DAMAGED_ECO = bytes.fromhex("A9038000")
# Half a tag in a psmoList.
DAMAGED_PSMO = bytes.fromhex("BF")
# listEim [11] SEQUENCE {} (the same module).
LIST_EIM = bytes.fromhex("AB00")


def _send(ipad, identity, seed: str, kind: str, items: bytes, results: list, again: bool = False) -> list[str]:
    session, problems = E.prepare(ipad, identity, seed, configs=(WITH_CI1,))
    if problems:
        return problems
    data, sw = session.send(E.raw_package(session.eid, E.S_COUNTER_VALUE, kind, items))
    problems += session.check("step 1 the signed result", data, sw, "9000", "result",
                              E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, results))
    if again:
        # The counter was taken: the same counter again is a replay (clause 5.9.1, page 124).
        data, sw = session.send(E.raw_package(session.eid, E.S_COUNTER_VALUE, kind, items))
        problems += session.check("step 2 the same counter again", data, sw, "9000", "error",
                                  E.error(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, 4))
    return problems


def case_damaged_item(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """#01 an eCO alone that runs past its list; #02 half a tag alone in a psmoList; #03 listEim, then the damaged eCO:
    listEim's result, then processingTerminated; #04 #01 sent twice: the second a replayError."""
    listed = ("listEimResult", ("eimIdList", [{"eimId": E.TEST_EIM_ID1}]))
    return E.run(ipad, {
        "#01": lambda: _send(ipad, identity, "damaged #01", "ecoList", DAMAGED_ECO, [TERMINATED]),
        "#02": lambda: _send(ipad, identity, "damaged #02", "psmoList", DAMAGED_PSMO, [TERMINATED]),
        "#03": lambda: _send(ipad, identity, "damaged #03", "ecoList", LIST_EIM + DAMAGED_ECO, [listed, TERMINATED]),
        "#04": lambda: _send(ipad, identity, "damaged #04", "ecoList", DAMAGED_ECO, [TERMINATED], again=True),
    })


# The card's bounds the at-bound sequences are written to: URDOS_EIM_PACKAGE_OPERATIONS_MAX (core/include/urdos/eim.h);
# URDOS_EIM_PACKAGE_RESULT_MAX, URDOS_EIM_SMALL_RESULT_MAX and URDOS_EIM_RESULT_HEADS_GROWTH (core/src/eim_package.h).
OPERATIONS_MAX = 16
RESULT_MAX = 1536
ROOM_PER_OPERATION = 9
HEADS_GROWTH = 8
SIZE_OVERFLOW = 15  # EuiccPackageUnsignedErrorCode sizeOverflow (SGP.32 v1.3 module)
RESULT_SIZE_OVERFLOW = ("processingTerminated", 1)
# Three eIMs beside testeim1 whose eimIds (106 octets each, under the module's 128) make four listEim results the size the
# room test needs; the eimTransactionId's length moves the result by one octet.
LONG_IDS = tuple(f"testeim{n}." + "x" * (106 - len(f"testeim{n}.")) for n in (3, 4, 5))
LISTS = 4


def _long_config(eim_id: str, ci: bytes) -> dict:
    """#EIM_CONFIG_DATA1_WITH_CiPKId with another eimId."""
    return {**E.config(WITH_CI1, ci=ci), "eimId": eim_id}


def _trial_length(transaction: bytes, results: list) -> int:
    """The length fits() measures: the signed result with these results at the largest sequence number and 64 octets of
    signature."""
    value = {**E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, results, transaction), "seqNumber": 0xFFFFFFFF}
    return len(E.codec().encode("EuiccPackageResult", ("euiccPackageResultSigned", {"euiccPackageResultDataSigned": value,
                                                                                      "euiccSignEPR": bytes(64)})))


def _listed(ids: tuple) -> tuple:
    return ("listEimResult", ("eimIdList", [{"eimId": i} for i in ids]))


def _operations(ipad, identity, seed: str, lists: int) -> list[str]:
    """#05 and #06: `lists` listEim and the damaged eCO; over the card's operations: unsigned sizeOverflow, and the same
    counter then taken by a package that is run (nothing was written)."""
    items = LIST_EIM * lists + DAMAGED_ECO
    session, problems = E.prepare(ipad, identity, seed, configs=(WITH_CI1,))
    if problems:
        return problems
    data, sw = session.send(E.raw_package(session.eid, E.S_COUNTER_VALUE, "ecoList", items))
    if lists + 1 > OPERATIONS_MAX:
        want = E.codec().encode("EuiccPackageResult", ("euiccPackageErrorUnsigned", {"eimId": E.TEST_EIM_ID1,
                                                                                     "euiccPackageUnsignedErrorCode": SIZE_OVERFLOW}))
        problems += E.isdr.exact("step 1 the package", "euiccPackageErrorUnsigned with sizeOverflow", data, sw, want)
        data, sw = session.send(E.raw_package(session.eid, E.S_COUNTER_VALUE, "ecoList", LIST_EIM))
        problems += session.check("step 2 the same counter, one listEim", data, sw, "9000", "result",
                                  E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [_listed((E.TEST_EIM_ID1,))]))
        return problems
    return problems + session.check("step 1 the signed result", data, sw, "9000", "result",
                                    E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, [_listed((E.TEST_EIM_ID1,))] * lists + [TERMINATED]))


def _room(ipad, identity, seed: str, transaction: bytes, fits: bool) -> list[str]:
    """#07 and #08: four eIMs, four listEim and the damaged eCO, the fourth listEim's trial 1,519 or 1,520 octets."""
    ids = (E.TEST_EIM_ID1,) + LONG_IDS
    want_len = RESULT_MAX - ROOM_PER_OPERATION - HEADS_GROWTH + (0 if fits else 1)
    got_len = _trial_length(transaction, [_listed(ids)] * LISTS)
    if got_len != want_len:
        return [f"the premise: the fourth listEim's result measures {got_len} octets, not {want_len}"]
    session, problems = E.prepare(ipad, identity, seed)
    if problems:
        return problems
    entries = [_long_config(i, session.ci) for i in ids]
    data, sw = session.send(E.codec().encode("AddInitialEimRequest", {"eimConfigurationDataList": entries}), script=True)
    want = E.codec().encode("AddInitialEimResponse", ("addInitialEimOk", [("addOk", None)] * len(entries)))
    problems += E.isdr.exact("initial condition AddInitialEim of four eIMs", "addInitialEimOk", data, sw, want)
    if problems:
        return problems
    data, sw = session.send(E.raw_package(session.eid, E.S_COUNTER_VALUE, "ecoList", LIST_EIM * LISTS + DAMAGED_ECO,
                                          transaction=transaction))
    results = [_listed(ids)] * LISTS + [TERMINATED] if fits else [_listed(ids)] * (LISTS - 1) + [RESULT_SIZE_OVERFLOW]
    return problems + session.check("step 1 the signed result", data, sw, "9000", "result",
                                    E.result(E.TEST_EIM_ID1, E.S_COUNTER_VALUE, results, transaction))


def case_damaged_item_at_bound(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """#05 16 listEim and the damaged eCO: unsigned sizeOverflow, the counter not taken; #06 15 listEim and the damaged
    eCO: 15 listEim results and processingTerminated; #07 four listEim, the fourth's result 1,519 octets, and the damaged
    eCO: all four and processingTerminated unknownOrDamagedCommand; #08 the same at 1,520 octets: three, and
    resultSizeOverflow in the fourth's place (the room for the damaged item's processingTerminated kept)."""
    return E.run(ipad, {
        "#05": lambda: _operations(ipad, identity, "damaged #05", OPERATIONS_MAX),
        "#06": lambda: _operations(ipad, identity, "damaged #06", OPERATIONS_MAX - 1),
        "#07": lambda: _room(ipad, identity, "damaged #07", bytes(range(1, 14)), fits=True),
        "#08": lambda: _room(ipad, identity, "damaged #08", bytes(range(1, 15)), fits=False),
    })


CASES = [case_damaged_item, case_damaged_item_at_bound]


if __name__ == "__main__":
    raise SystemExit(E.main(CASES, "an eUICC Package with a damaged item on the card", __doc__))
