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

"""UrdOS test: the SGP.33-1 v1.2 sequences whose initial conditions enable, disable
or delete a profile, run again with those operations as eUICC Packages from an eIM.

The first form of these sequences (tests/test_sgp33_notify.py and tests/test_sgp33_isdr.py) enables, disables and
deletes by ES10c under a TERMINAL CAPABILITY that declares the LPAd beside the IPAd, as SGP.23 v1.14 clause 2.2.3.2
(page 38) has it. SGP.33-1 v1.2 clause 2.2.3.3 (pages 19 and 20) has these operations as eUICC Packages: "The Enable
Command and the Disable Command included within a eUICC Package SHALL contain ... ICCID of the Profile", the REFRESH in
"UICC Reset" mode, "The Delete command included within a eUICC Package SHALL contain ... ICCID of the Profile to
Delete", and "During the test initial condition procedures, if necessary, a eIM can be added to the eUICC to allow the
sending of PSMO commands. In this case the eIM added SHALL then be removed at the end of the initial conditions
procedure." This module runs the same sequences, the same steps and the same expectations, with that form of the
initial conditions (IcEim): #EIM_CONFIG_DATA1 (Annex A page 147) added by AddInitialEim before the first operation,
each operation one PSMO package of tests/sgp33_eim.py (MTD_EUICC_PACKAGE_REQUEST_ENABLE / _DISABLE / _DELETE, Annex C.1
pages 154, 163 to 166) with its signed result checked, the REFRESH in UICC Reset mode fetched and IC1 / IC2 run again,
and at the end of the initial conditions the eIM deleted by its own deleteEim eCO (answered lastEimDeleted, SGP.32 v1.3
clause 3.5.1.2 pages 89 and 90: "If the target Associated eIM to be deleted is the last available Associated eIM ... SHALL
return lastEimDeleted") and every eUICC Package Result removed (Annex G.1.1 page 191: "The eUICC's eUICC Package Result
List is empty").

Rows and sequences run again (the others of these rows enable, disable and delete nothing in their initial conditions):
4.2.15.2.1/1 (RetrieveNotificationsList) and 4.2.16.2.1/1 (RemoveNotificationFromList): the sequences whose initial
conditions name Enable, Disable or Delete; 4.2.20.2.1 (eUICCMemoryReset) #02; 4.2.22.2.1 (GetRAT) #02, whose step 3
deletes a profile; 4.2.23.2.1 (GetProfilesInfo) #01 to #25 (#07 VOID), under the general initial condition
"PROFILE_OPERATIONAL1 Enabled". The ES10c form stays as it is in its module; both are recorded.

Usage: test_sgp33_rerun294.py <urdos-mkimage> <urdos-host> <work dir> [--record <file>] [--replay <file>
       [--flip <case> <answer> <offset>]] [--only <case>]
  --record keeps every exchange of a case; --replay feeds them back (strict: each command as recorded); --flip changes
  one octet of one recorded answer of one case, which that case has to report.
Skipped (77) where the SGP.26 certificates, pySim, the SGP.32 v1.3 module or SGP.23 Annex H's icons are not on the
machine.
"""
from __future__ import annotations

import json
import pathlib
import shutil
import sys
import traceback
from collections import Counter

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_download as dl  # noqa: E402
import sgp33_eim as E  # noqa: E402
import sgp33_lib  # noqa: E402
import test_sgp33_download as tdl  # noqa: E402
import test_sgp33_isdr as isdr  # noqa: E402
import test_sgp33_notify as notify  # noqa: E402

SKIP = 77
OPERATION_RESULT = {"enable": "enableResult", "disable": "disableResult", "delete": "deleteResult"}


class IcEim:
    """The eIM an initial condition adds to send PSMOs and removes at its end (SGP.33-1 v1.2 clause 2.2.3.3, page 20), on
    the S_IPAd session that is open: tests/sgp33_eim.py's Session for the packages and the checks of their answers."""

    # What remove() saw the card leave out of its eUICC Package Result List, for main() to print.
    unkept: list[str] = []

    def __init__(self, ipad, identity: pathlib.Path, seed: str) -> None:
        self.ipad = ipad
        self.session = E.Session(ipad, identity, seed)
        self.added = False

    @staticmethod
    def _numbers(items) -> list:
        return [value["euiccPackageResultDataSigned"]["seqNumber"] for choice, value in items
                if choice == "euiccPackageResultSigned"] if isinstance(items, list) else []

    def add(self, label: str) -> list[str]:
        """<EUICC_CI_PK_ID_TO_BE_USED> from #R_EUICC_INFO1, then AddInitialEim(#EIM_CONFIG_DATA1) answered addInitialEimOk
        (SGP.32 v1.3 clause 5.9.4)."""
        problems: list[str] = []
        data, sw = self.ipad.store_data(bytes.fromhex("BF2000"))
        self.session.ci = isdr.info1_first_signing(f"{label} #R_EUICC_INFO1", data, sw, problems) or b""
        entries = [E.config("EIM_CONFIG_DATA1", ci=self.session.ci)]
        data, sw = self.session.send(E.codec().encode("AddInitialEimRequest", {"eimConfigurationDataList": entries}), script=True)
        problems += isdr.exact(f"{label} AddInitialEim(#EIM_CONFIG_DATA1)", "addInitialEimOk", data, sw,
                               E.codec().encode("AddInitialEimResponse", ("addInitialEimOk", [("addOk", None)])))
        self.added = True
        return problems

    def psmo(self, label: str, operation: str, iccid: bytes) -> list[str]:
        """One package with the PSMO (clause 2.2.3.3: the ICCID alone), the next counter value; answered with the signed
        result ok ('91XX' for enable and disable, whose REFRESH in UICC Reset mode is then fetched; '9000' for delete).
        The caller runs IC1 and IC2 again."""
        if not self.added:
            problems = self.add(label)
            if problems:
                return problems
        session = self.session
        counter = session.next_counter
        session.next_counter += 1
        item = {"enable": E.enable, "disable": E.disable, "delete": E.delete}[operation](iccid)
        data, sw = session.send(E.package(session.eid, counter, E.psmos(item)))
        refresh = operation != "delete"
        problems = session.check(f"{label} {operation} by an eUICC Package", data, sw, "91XX" if refresh else "9000", "result",
                                 E.result(E.TEST_EIM_ID1, counter, [(OPERATION_RESULT[operation], 0)]))
        if refresh:
            problems += E.fetch_refresh(f"{label} {operation} REFRESH", self.ipad, sw, E.REFRESH_UICC_RESET)[1]
        return problems

    def remove(self, label: str) -> tuple[int, list[str]]:
        """The end of the initial conditions: the eIM removed by its own deleteEim eCO (Annex C.1 page 159,
        MTD_EUICC_PACKAGE_REQUEST_DELETE_EIM with paramTargetEIMId #TEST_EIM_ID1), answered '9000' with
        #DELETE_EIM_RES_ERR_LAST_EIM_DELETED's result (Annex D.3.1 page 187: deleteEimResult 2, the eIM being the last
        one); then every eUICC Package Result listed by RetrieveNotificationsList (searchCriteria euiccPackageResults,
        SGP.32 v1.3 clause 5.9.11 page 134), held octet for octet to the signed results the card answered, removed by
        RemoveNotificationFromList (clause 5.9.12 page 135, deleteNotificationStatus ok) and the list then empty. The
        highest sequence number removed, and what did not hold."""
        if not self.added:
            return 0, []
        session = self.session
        counter = session.next_counter
        session.next_counter += 1
        data, sw = session.send(E.package(session.eid, counter, E.ecos(("deleteEim", {"eimId": E.TEST_EIM_ID1}))))
        problems = session.check(f"{label} deleteEim(#TEST_EIM_ID1) (lastEimDeleted)", data, sw, "9000", "result",
                                 E.result(E.TEST_EIM_ID1, counter, [("deleteEimResult", 2)]))
        c = E.codec()
        request = c.encode("RetrieveNotificationsListRequest", {"searchCriteria": ("euiccPackageResults", None)})
        data, sw = self.ipad.store_data(request)
        try:
            listed = [whole for _, _, whole in isdr.tlvs(isdr.one_tlv(isdr.one_tlv(data, 0xBF2B) or b"", 0xA2) or b"")]
            kind, items = c.decode("RetrieveNotificationsListResponse", data)
        except Exception:  # noqa: BLE001  (an answer that does not read)
            return session.highest, problems + [f"{label}: RetrieveNotificationsList (eUICC Package Results) answered {sw:04X} "
                                                f"{data[:24].hex().upper()}"]
        # Each listed result is one the card answered, octet for octet. One the card answered and does not list is not
        # a problem of the initial condition, whose end state is an empty list; it is noted (IcEim.unkept) for the
        # report: SGP.32 v1.3 clause 2.11.2.1 (page 40) has the eUICC delete the oldest stored results and
        # Notifications to make room, and return a result unstored only when deleting all of them is not enough.
        if sw != 0x9000 or kind != "euiccPackageResultList" or Counter(listed) - Counter(session.kept):
            problems.append(f"{label}: RetrieveNotificationsList listed {len(listed)} eUICC Package Results ({sw:04X}), not each one "
                            f"of the {len(session.kept)} signed ones the card answered, octet for octet")
        elif len(listed) != len(session.kept):
            IcEim.unkept.append(f"{label}: {len(session.kept) - len(listed)} of the {len(session.kept)} signed eUICC Package Results "
                                f"the card answered not listed (seqNumbers listed: {self._numbers(items)})")
        for choice, value in items if isinstance(items, list) else []:
            number = value["euiccPackageResultDataSigned"]["seqNumber"] if choice == "euiccPackageResultSigned" else None
            if number is None:
                problems.append(f"{label}: a listed eUICC Package Result {choice} carries no sequence number")
                continue
            session.highest = max(session.highest, number)
            answer, rsw = self.ipad.store_data(c.encode("NotificationSentRequest", {"seqNumber": number}))
            if rsw != 0x9000 or answer != c.encode("NotificationSentResponse", {"deleteNotificationStatus": 0}):
                problems.append(f"{label}: RemoveNotificationFromList({number}) answered {rsw:04X} {answer.hex().upper()}")
        data, sw = self.ipad.store_data(request)
        if sw != 0x9000 or data != c.encode("RetrieveNotificationsListResponse", ("euiccPackageResultList", [])):
            problems.append(f"{label}: the eUICC Package Result List is not empty: {sw:04X} {data[:24].hex().upper()}")
        session.kept = []
        self.added = False
        return session.highest, problems


# ---- 4.2.15.2.1/1 and 4.2.16.2.1/1, the notification cases --------------------------------------------------------------

class PackageSequence(notify.Sequence):
    """tests/test_sgp33_notify.py's Sequence with "Enable / Disable / Delete PROFILE_OPERATIONAL1" as eUICC Packages
    (IcEim) on the S_IPAd session instead of ES10c in a session of their own; the eIM removed and the eUICC Package
    Results removed once the last initial condition has run."""

    def lpm(self, label: str, operation: str, number: int) -> list[str]:
        iccid = dl.ICCID_OP_PROF1 if number == 1 else dl.ICCID_OP_PROF2
        if self.eim is None:
            self.eim = IcEim(self.ipad, self.identity, f"{self.seed}/eim")
        problems = self.eim.psmo(label, operation, iccid)
        self.made.append({"enable": "EN", "disable": "DI", "delete": "DE"}[operation] + str(number))
        return problems

    def conditions(self, conditions: list) -> list[str]:
        self.eim = None
        problems = super().conditions(conditions)
        if self.eim is not None:
            _, more = self.eim.remove("end of the initial conditions")
            problems += more
        return problems


def uses_lpm(number: int) -> bool:
    return any(condition[0] != "install" for condition in notify.CONDITIONS[number])


def run_notify_sequence(ipad, identity: pathlib.Path, seed: str, conditions: list, steps: list) -> list[str]:
    """tests/test_sgp33_notify.py's run_sequence with PackageSequence."""
    problems = dl.common_initial_state(ipad)
    problems += ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
    if problems:
        return problems
    sequence = PackageSequence(ipad, identity, seed)
    problems = sequence.conditions(conditions)
    return problems + sequence.steps(steps)


def _notify(ipad, identity, case: str, number: int, conditions: list, steps: list):
    def body() -> list[str]:
        return run_notify_sequence(ipad, identity, f"{case}/#{number:02d}/packages", conditions, steps)
    return body


def retrieve_numbers() -> list[int]:
    """RetrieveNotificationsList, every sequence of row 4.2.15.2.1/1 (all but #05 and #15) whose initial conditions
    enable, disable or delete: #n and #n+10 share the conditions of #n (tests/test_sgp33_notify.py's CONDITIONS)."""
    return [n for n in range(1, 21) if n not in (5, 10, 15, 20) and uses_lpm(n if n <= 9 else n - 10)]


def remove_numbers() -> list[int]:
    return [n for n in (1, 2, 3, 4, 6, 7, 8, 9) if uses_lpm(n)]


def case_4_2_15_2_1_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.RetrieveNotificationsList (row 4.2.15.2.1/1) with its initial conditions as eUICC
    Packages: SGP.33-1 v1.2 clause 4.2.15.2 (pages 41 to 47), the sequences of tests/test_sgp33_notify.py's
    case_4_2_15_2_1_1 whose conditions name Enable, Disable or Delete (#02 to #04, #06 to #09, #12 to #14, #16
    to #19), the same steps and expectations; clause 2.2.3.3 (pages 19 and 20) for the operations (IcEim)."""
    out = {}
    for n in retrieve_numbers():
        if n <= 9:
            body = _notify(ipad, identity, "4.2.15.2.1", n, notify.CONDITIONS[n], notify.retrieve_by_seq_steps(n))
        else:
            body = _notify(ipad, identity, "4.2.15.2.1", n, notify.CONDITIONS[n - 10], notify.type_steps(n))
        out[f"#{n:02d}"] = body
    return tdl.run(out)


def case_4_2_16_2_1_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.RemoveNotificationFromList (row 4.2.16.2.1/1) with its initial conditions as eUICC
    Packages: SGP.33-1 v1.2 clause 4.2.16.2 (pages 48 to 53), the sequences of tests/test_sgp33_notify.py's
    case_4_2_16_2_1_1 whose conditions name Enable, Disable or Delete (#02 to #04, #06 to #09), the same
    steps and expectations; clause 2.2.3.3 (pages 19 and 20) for the operations (IcEim)."""
    return tdl.run({f"#{n:02d}": _notify(ipad, identity, "4.2.16.2.1", n, notify.CONDITIONS[n], notify.remove_steps(n))
                    for n in remove_numbers()})


# ---- 4.2.20.2.1 and 4.2.23.2.1, the ISD-R cases built by test_sgp33_isdr.py's built() --------------------------------

class Builder:
    """tests/test_sgp33_isdr.py's built() with "Enable PROFILE_OPERATIONALn" as an eUICC Package (IcEim) instead of
    EnableProfile by ES10c: the Common Initial State (emptied), IC1 and IC2, each profile installed by download
    (sgp33_download.install), the enable by a package, REFRESH in UICC Reset mode, IC1 and IC2 again, the eIM and the
    eUICC Package Results removed; then SetNickname / SetDefaultDpAddress as built() sends them (a session of its own),
    the Pending Notifications List emptied (built()'s clear), the states read back. Its signature is built()'s: the
    seeds of the calls that enabled are kept, so the case knows which sequences ran with a package."""

    def __init__(self) -> None:
        self.enabled_seeds: list[str] = []

    def __call__(self, ipad, identity: pathlib.Path, seed: str, installs: list[tuple[int, str]], enable: int | None = None,
                 nickname: tuple[int, str] | None = None, default_dp: str | None = None, clear: bool = True):
        from pySim.esim import rsp

        problems = isdr.emptied(ipad)
        problems += [f"setup: {p}" for p in ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()]
        aids: dict[int, bytes] = {}
        for number, conf in installs:
            aid, more = dl.install(ipad, identity, number, f"{seed}/PROFILE_OPERATIONAL{number}", conf=conf, step="setup")
            if more:
                return aids, 0, problems + more
            aids[number] = aid
        removed = 0
        if enable is not None:
            self.enabled_seeds.append(seed)
            eim = IcEim(ipad, identity, f"{seed}/eim")
            problems += eim.psmo("setup", "enable", isdr.ICCID[enable])
            problems += [f"setup (IC1 and IC2 again): {p}" for p in ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()]
            removed, more = eim.remove("setup, the end of the initial conditions")
            problems += more
        requests: list[tuple[str, bytes, bytes | None]] = []
        if nickname is not None:
            requests.append((f"SetNickname(PROFILE_OPERATIONAL{nickname[0]})",
                             rsp.asn1.encode("SetNicknameRequest", {"iccid": isdr.ICCID[nickname[0]], "profileNickname": nickname[1]}),
                             rsp.asn1.encode("SetNicknameResponse", {"setNicknameResult": 0})))
        if default_dp is not None:
            requests += isdr.setup_default_dp(default_dp)
        if requests:
            problems += isdr.setup(ipad, requests)
        highest = 0
        if clear:
            highest, more = isdr.cleared(ipad)
            problems += more
        data, sw = ipad.store_data(isdr.info_request(tagList=bytes.fromhex("5A9F70")))
        problems += [f"setup: {p}" for p in isdr.listed("the states built", "the profiles installed", data, sw,
                                                        [{"iccid": isdr.ICCID[n], "profileState": 1 if n == enable else 0} for n, _ in installs])]
        return aids, max(highest, removed), problems


def with_builder(case, ipad, identity: pathlib.Path) -> tuple[dict[str, list[str]], list[str]]:
    """The case of tests/test_sgp33_isdr.py run with Builder in the place of its built(), restored afterwards whatever
    happens (the record runs every module in one process); the results and the seeds that enabled by a package."""
    original = isdr.built
    builder = Builder()
    isdr.built = builder
    try:
        results = case(ipad, identity)
    finally:
        isdr.built = original
    if isdr.built is not original:
        raise RuntimeError("test_sgp33_isdr.built was not restored")
    return results, builder.enabled_seeds


def case_4_2_20_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.eUICCMemoryReset (row 4.2.20.2.1), #02 Reset All Operational Profiles with PROFILE_OPERATIONAL1
    Enabled, its initial condition's enable as an eUICC Package: SGP.33-1 v1.2 clause 4.2.20.2 (pages 60 to 62),
    tests/test_sgp33_isdr.py's case_4_2_20_2_1 run whole with Builder; the sequences whose initial conditions enable
    nothing (#01, #03) are left out of the answer, their initial conditions being the same in both forms."""
    results, seeds = with_builder(isdr.case_4_2_20_2_1, ipad, identity)
    wanted = {seed.rsplit("/", 1)[1] for seed in seeds}
    if wanted != {"#02"}:
        return {"(the case)": [f"the sequences that enabled by a package are {sorted(wanted)}, not #02 alone"]}
    return {name: problems for name, problems in results.items() if name in wanted}


def case_4_2_23_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.GetProfilesInfo (row 4.2.23.2.1), every sequence under the general initial conditions
    (PROFILE_OPERATIONAL1, 2 and 3 installed, PROFILE_OPERATIONAL1 Enabled), the enable as an eUICC Package: SGP.33-1
    v1.2 clause 4.2.23.2 (pages 65 to 72), tests/test_sgp33_isdr.py's case_4_2_23_2_1 run whole with Builder. #26 ("No
    Profile is loaded", which overrides the general initial condition) is left out of the answer; #07 is VOID."""
    results, seeds = with_builder(isdr.case_4_2_23_2_1, ipad, identity)
    if seeds != ["4.2.23.2.1"]:
        return {"(the case)": [f"the general initial condition was built {len(seeds)} times with a package ({seeds}), not once"]}
    return {name: problems for name, problems in results.items() if name != "#26"}


# ---- 4.2.22.2.1 #02, a step that deletes --------------------------------------------------------------------------

def case_4_2_22_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.GetRAT (row 4.2.22.2.1), #02 With additional PPARs of SGP.23 v1.14 4.2.27.2.1 (pages 290 and 291),
    as tests/test_sgp33_isdr.py's case_4_2_22_2_1 runs it (a card made with Annex G.1.5's RAT, emptied; step 1
    #R_RAT_WITH_OTHER_RULES; step 2 PROFILE_OPERATIONAL4 installed; step 4 PROFILE_OPERATIONAL3 installed), with step
    3's "PROFILE_OPERATIONAL4 deleted" as an eUICC Package (SGP.33-1 v1.2 clause 2.2.3.3, page 20: the Delete command with
    the ICCID): #EIM_CONFIG_DATA1 added for it and removed after it with its eUICC Package Results (IcEim), as the
    clause has it for an initial condition, then GetProfilesInfo(#ICCID_OP_PROF4) answered profileInfoListOk {}. Step 3
    is a step, not an initial condition: the eIM is added and removed around it alone."""
    from pySim.esim import rsp

    def seq02() -> list[str]:
        other, new_identity = isdr.rat_card(ipad, identity, isdr.rat_table(isdr.rat_with_other_rules()))
        try:
            problems = isdr.emptied(other)
            if problems:
                return problems
            problems = other.initialization_sequence() + other.open_channel_and_select_isdr()
            data, sw = other.store_data(rsp.asn1.encode("GetRatRequest", {}))
            problems += isdr.exact("step 1", "#R_RAT_WITH_OTHER_RULES", data, sw,
                                   rsp.asn1.encode("GetRatResponse", {"rat": isdr.rat_with_other_rules()}))
            _, more = dl.install(other, new_identity, 4, "4.2.22.2.1/#02/PROFILE_OPERATIONAL4", step="step 2")
            problems += more
            if more:
                return problems
            eim = IcEim(other, new_identity, "4.2.22.2.1/#02/eim")
            problems += eim.psmo("step 3", "delete", isdr.ICCID[4])
            _, more = eim.remove("step 3, the eIM added for it removed")
            problems += more
            data, sw = other.store_data(isdr.info_request(searchCriteria=("iccid", isdr.ICCID[4])))
            problems += isdr.exact("step 3 GetProfilesInfo (PROFILE_OPERATIONAL4 gone)", "profileInfoListOk {}", data, sw,
                                   rsp.asn1.encode("ProfileInfoListResponse", ("profileInfoListOk", [])))
            problems += [f"step 4: {p}" for p in other.initialization_sequence() + other.open_channel_and_select_isdr()]
            _, more = dl.install(other, new_identity, 3, "4.2.22.2.1/#02/PROFILE_OPERATIONAL3", step="step 4")
            return problems + more
        finally:
            other.close()

    return isdr.run_sequences({"#02": seq02})


CASES = [case_4_2_15_2_1_1, case_4_2_16_2_1_1, case_4_2_20_2_1, case_4_2_22_2_1, case_4_2_23_2_1]


# ---- the record and the replay ---------------------------------------------------------------------------------------

class RecordingCard(tdl.RecordingCard):
    """tests/test_sgp33_download.py's recording card with what tests/test_sgp33_isdr.py asks of a card that is not the
    plain one: fresh() (the case's flash as it came), keep() / back() (a state kept and given back) and with_rat() (a
    second card made with another RAT, recorded into the same events)."""

    def __init__(self, card, mkimage: str, events: list | None = None) -> None:
        super().__init__(card)
        if events is not None:
            self.events = events
            self.events.append(["reset", card.atr.hex()])
        self.mkimage = mkimage
        self.host, _, self.file = card.process.args[:3]
        self.pristine = pathlib.Path(self.file).read_bytes()

    def _restart(self, octets: bytes, kind: str, close: bool = True) -> None:
        import tca_card

        if close:
            self.card.close()
        pathlib.Path(self.file).write_bytes(octets)
        card = tca_card.OfflineCard(self.host, self.file)
        original = card._raw

        def raw(apdu: bytes) -> tuple[bytes, int]:
            data, sw = original(apdu)
            self.events.append(["apdu", apdu.hex(), data.hex(), sw])
            return data, sw

        card._raw = raw
        self.card = card
        self.atr = card.atr
        self.events.append([kind, card.atr.hex()])

    def fresh(self) -> None:
        self._restart(self.pristine, "fresh")

    def keep(self) -> bytes:
        self.card.close()
        octets = pathlib.Path(self.file).read_bytes()
        self._restart(octets, "keep", close=False)
        return octets

    def back(self, octets: bytes) -> None:
        self._restart(octets, "back")

    def with_rat(self, table: bytes):
        import tca_card

        work = pathlib.Path(self.file).parent / "rat-g.1.5"
        flash, new_identity = sgp33_lib.card_image(self.mkimage, work, rat=table)
        copy = work / "card-rat.flash"
        shutil.copy(flash, copy)
        self.events.append(["with_rat"])
        return RecordingCard(tca_card.OfflineCard(self.host, str(copy)), self.mkimage, self.events), new_identity


class ReplayCard(tdl.ReplayCard):
    """The recorded answers of a case fed back, with the recording card's fresh / keep / back / with_rat in their place."""

    def __init__(self, events: list, strict: bool, mkimage: str, work: pathlib.Path, outer: ReplayCard | None = None) -> None:
        self.mkimage = mkimage
        self.work = work
        if outer is None:
            super().__init__(events, strict)
            return
        # A second card in the same record: it shares the cursor of the first.
        self.shared = outer
        self.atr = bytes.fromhex(outer._next("reset")[1])

    def _cursor(self) -> ReplayCard:
        return getattr(self, "shared", self)

    def _next(self, kind: str) -> list:
        cursor = self._cursor()
        if cursor is not self:
            return cursor._next(kind)
        return super()._next(kind)

    def _raw(self, apdu: bytes) -> tuple[bytes, int]:
        cursor = self._cursor()
        if cursor is not self:
            return cursor._raw(apdu)
        return super()._raw(apdu)

    def fresh(self) -> None:
        self.atr = bytes.fromhex(self._next("fresh")[1])

    def keep(self) -> bytes:
        self.atr = bytes.fromhex(self._next("keep")[1])
        return b""

    def back(self, octets: bytes) -> None:
        self.atr = bytes.fromhex(self._next("back")[1])

    def with_rat(self, table: bytes):
        self._next("with_rat")
        _, new_identity = sgp33_lib.card_image(self.mkimage, self.work / "rat-g.1.5", rat=table)
        return ReplayCard([], False, self.mkimage, self.work, outer=self._cursor()), new_identity

    def close(self) -> None:
        pass


def _ipad_on(card) -> sgp33_lib.Ipad:
    ipad = object.__new__(sgp33_lib.Ipad)
    ipad.card = card
    ipad.channel = 0
    return ipad


def main() -> int:
    args = sys.argv[1:]
    if len(args) < 3:
        print(__doc__)
        return 2
    mkimage, host, work = args[0], args[1], pathlib.Path(args[2]).resolve()
    options = args[3:]

    def option(name: str, count: int = 1):
        if name not in options:
            return None
        at = options.index(name)
        return options[at + 1] if count == 1 else options[at + 1:at + 1 + count]

    record, replay, only, flip = option("--record"), option("--replay"), option("--only"), option("--flip", 3)
    try:
        import pySim.esim.rsp  # noqa: F401

        E.prepared()
        isdr.sgp32()
        for number in (1, 2, 3, 4):
            isdr.icon_of(number)
        flash, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable, E.Unavailable, isdr.Unavailable) as error:
        print(f"skipped: the reruns with eUICC Packages: {error}")
        return SKIP
    recorded = json.loads(pathlib.Path(replay).read_text()) if replay else {}
    kept = {}
    counts = {"HELD": 0, "NOT APPLICABLE": 0, "WAITING": 0, "FAILED": 0}
    for case in CASES:
        if only and case.__name__ != only:
            continue
        copy = work / f"{case.__name__}.flash"
        shutil.copy(flash, copy)
        if replay:
            events = recorded[case.__name__]
            flipped = flip is not None and flip[0] == case.__name__
            if flipped:
                answers = [e for e in events if e[0] == "apdu" and e[2]]
                data = bytearray.fromhex(answers[int(flip[1])][2])
                data[int(flip[2]) % len(data)] ^= 0x01
                answers[int(flip[1])][2] = data.hex()
            ipad = _ipad_on(ReplayCard(events, not flipped, mkimage, work))
        else:
            ipad = sgp33_lib.Ipad(host, copy)
            if record:
                ipad.card = RecordingCard(ipad.card, mkimage)
        try:
            results = case(ipad, identity)
        except Exception as error:  # noqa: BLE001  (a replay that runs out, or a test fault: the case's sequences fail)
            results = {"(the case)": [f"exception {type(error).__name__}: {error} at line {traceback.extract_tb(error.__traceback__)[-1].lineno}"]}
        finally:
            ipad.close()
        if record and not replay:
            kept[case.__name__] = ipad.card.events
        for sequence, problems in results.items():
            kind = E.verdict(problems)
            counts[kind] += 1
            print(f"{kind} {case.__name__} {sequence}" + (f": {'; '.join(problems)}" if kind != "HELD" else ""))
    if record:
        pathlib.Path(record).write_text(json.dumps(kept))
    for line in IcEim.unkept:
        print(f"observed {line}")
    print("the reruns with eUICC Packages: " + ", ".join(f"{v} {k.lower()}" for k, v in counts.items()))
    return 1 if counts["FAILED"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
