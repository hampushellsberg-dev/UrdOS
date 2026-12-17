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

"""UrdOS test: behaviours measured on other eUICCs that UrdOS must not show, on the card through urdos-host (IPAd route).

Each case names the behaviour it rules out and the clause it breaks, read from the specification library:

  case_eid             GetEID without its tagList answered with success and a body that holds no EID. SGP.22 v2.7
                       clause 5.7.20 (page 226): the tagList is '5C 01 5A', "In case the provided tagList is invalid or
                       unsupported, the eUICC SHALL return an error status word".
  case_delete_eim      a deleteEim executed whose result is not kept. SGP.32 v1.3 clause 2.11.2.1 (page 39): a signed
                       result "SHALL be kept by the eUICC ... until explicitly deleted by the IPA"; clause 3.5.1.2 (page
                       90): the last eIM deleted, "lastEimDeleted" in the result and the eUICC open to an Unsigned eCO.
  case_card_data       placeholder values in the card's own data: SGP.22 v2.7 clause 5.7.3 (page 199) rootDsAddress
                       "as an FQDN", the one the card was made with; clause 5.7.8 (page 206)
                       sasAcreditationNumber "the accreditation number obtained by the EUM", which
                       a card made without one does not have, so the empty string of SIZE(0..64)
                       (page 204) and no padding (a card made with one: tests/test_sas_number.py).
  case_eim_id_types    an FQDN-typed eimId refused by AddInitialEim, or taken by one of AddInitialEim and addEim and not
                       the other. SGP.32 v1.3 clause 5.9.4 (pages 127 and 128): commandError only for an eimId missing
                       or too long; eimIdType and eimFqdn optional; clause 4.3 (page 108) an eimIdTypeFqdn eimId "SHALL
                       be encoded as a FQDN".
  case_profile_tags    a listProfileInfo refused because its tagList names every member of SGP.32 v1.3 clause 4.4
                       (page 108): the card is a v1.3 card and knows each of them (clause 2.11.1.1.3, page 35:
                       listProfileInfo "coded and processed as defined in section 5.9.14").

Requests and expected answers are asn1tools' on the SGP.32 v1.3 module and pySim's SGP.22 module; packages are signed by
tests/test_negative_packages.py's signer and their results verified with the image's CERT.EUICC.ECDSA.

Usage: test_negative_card.py <urdos-mkimage> <urdos-host> <work dir> [--record <file>] [--replay <file>
       [--flip <case> <sequence> <answer> <offset>]] [--only <case>]
Exit 77 (skipped) without pySim, asn1tools, the SGP.32 v1.3 module or the SGP.26 certificates.
"""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_eim as E  # noqa: E402
import sgp33_lib  # noqa: E402
import test_negative_packages as N  # noqa: E402

WITH_CI1 = N.WITH_CI1
# The members of ProfileInfo, SGP.32 v1.3 clause 4.4 (page 108), by their tags in the module's order.
PROFILE_INFO_TAGS = ("5A", "4F", "9F70", "90", "91", "92", "93", "94", "95", "B6", "B7", "B8", "99", "BF22", "9F7B", "9F26", "9F67", "BF64")
FQDN = "eim.example.test"
# An OID under the example arc 2.999 (ITU-T X.660), for an eimIdTypeOid entry.
OID_ID = "2.999.1"


def error_sw(step: str, data: bytes, sw: int) -> list[str]:
    """An error status word: neither '90 00' nor '91 XX', and no data with it."""
    if sw == 0x9000 or sw >> 8 == 0x91 or data:
        return [f"{step}: {sw:04X} {data.hex().upper()}, not an error status word without data"]
    return []


def case_eid(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """GetEID (SGP.22 v2.7 clause 5.7.20): with '5C 01 5A' the card's EID; without a tagList, with another tag, with two
    tags in the one-octet tagList: an error status word and no body that could be read as an EID."""
    def sequence(request: str, eid: bool) -> list[str]:
        session, problems = E.prepare(ipad, identity, "neg card eid")
        problems += E.ic(ipad)
        if problems:
            return problems
        data, sw = ipad.store_data(bytes.fromhex(request))
        if not eid:
            return error_sw(f"GetEID {request}", data, sw)
        from pySim.esim import rsp

        return E.isdr.exact(f"GetEID {request}", "GetEuiccDataResponse with the card's EID", data, sw,
                            rsp.asn1.encode("GetEuiccDataResponse", {"eidValue": session.eid}))

    return E.run(ipad, {
        "the tagList '5A'": lambda: sequence("BF3E035C015A", True),
        "no tagList": lambda: sequence("BF3E00", False),
        "another tag": lambda: sequence("BF3E035C0150", False),
        "two tags": lambda: sequence("BF3E045C025A5A", False),
    })


def case_delete_eim(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """#01 the last eIM deletes itself: deleteEimResult lastEimDeleted (2) in a result signed for it, kept, listed the same
    after a reset, the eIM list empty, AddInitialEim taken again (the Unsigned eCO, page 90), the result still listed and
    then removed by its number. #02 one eIM of two deletes the other: ok (0), kept over a reset."""
    def last() -> list[str]:
        session, token, problems, seq = N.start(ipad, identity, "neg card del 01")
        if problems:
            return problems
        data, sw = session.send(N.package(session, 3, E.ecos(("deleteEim", {"eimId": E.TEST_EIM_ID1})), tx=N.TX))
        problems += N.signed("deleteEim of the last eIM", session, data, sw, "result", N.result_value(3, seq + 1, [("deleteEimResult", 2)], N.TX), None)
        before = N.kept_results(session)
        if data not in before:
            problems.append(f"the deleteEim result is not among the {len(before)} kept")
        ipad.card.reset()
        ipad.channel = 0
        problems += [f"after a reset: {p}" for p in E.ic(ipad)]
        if N.kept_results(session) != before:
            problems.append("the kept results differ after a reset")
        problems += E.eim_list("GetEimConfigurationData", *session.ipad.store_data(N.GET_EIM_CONFIG), [], "an empty list")
        entry = E.config("EIM_CONFIG_DATA2_WITH_CiPKId", ci=session.ci)
        answer, sw = session.send(E.codec().encode("AddInitialEimRequest", {"eimConfigurationDataList": [entry]}), script=True)
        problems += E.isdr.exact("AddInitialEim after the last eIM went", "addInitialEimOk", answer, sw,
                                 E.codec().encode("AddInitialEimResponse", ("addInitialEimOk", [("addOk", None)])))
        if N.kept_results(session) != before:
            problems.append("the kept results differ after AddInitialEim")
        reply, sw = session.ipad.store_data(E.codec().encode("NotificationSentRequest", {"seqNumber": seq + 1}))
        if sw != 0x9000 or reply != E.codec().encode("NotificationSentResponse", {"deleteNotificationStatus": 0}):
            problems.append(f"RemoveNotificationFromList({seq + 1}): {sw:04X} {reply.hex().upper()}")
        return problems

    def other() -> list[str]:
        session, problems = E.prepare(ipad, identity, "neg card del 02", configs=(WITH_CI1, "EIM_CONFIG_DATA2_WITH_CiPKId"))
        problems += E.ic(ipad)
        if problems:
            return problems
        data, sw = session.send(N.package(session, 2, E.ecos(("deleteEim", {"eimId": E.TEST_EIM_ID2}))))
        seq = N.seq_of(data)
        problems += N.signed("deleteEim of the other eIM", session, data, sw, "result", N.result_value(2, seq, [("deleteEimResult", 0)]), None)
        ipad.card.reset()
        ipad.channel = 0
        problems += [f"after a reset: {p}" for p in E.ic(ipad)]
        if N.kept_results(session).count(data) != 1:
            problems.append("the deleteEim result is not kept once over the reset")
        return problems

    return E.run(ipad, {"#01 the last eIM": last, "#02 another eIM": other})


def case_card_data(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """GetEuiccConfiguredAddresses: exactly the Root SM-DS address the image was made with (#TEST_ROOT_DS_ADDRESS, an IUT
    setting) and no default SM-DP+ address, none being set; EUICCInfo2's sasAcreditationNumber the empty string."""
    def addresses() -> list[str]:
        from pySim.esim import rsp

        session, problems = E.prepare(ipad, identity, "neg card addr")
        problems += E.ic(ipad)
        data, sw = ipad.store_data(bytes.fromhex("BF3C00"))
        return problems + E.isdr.exact("GetEuiccConfiguredAddresses", "the Root SM-DS address of the image", data, sw,
                                       rsp.asn1.encode("EuiccConfiguredAddressesResponse", {"rootDsAddress": sgp33_lib.TEST_ROOT_DS_ADDRESS}))

    def sas() -> list[str]:
        session, problems = E.prepare(ipad, identity, "neg card sas")
        problems += E.ic(ipad)
        data, sw = ipad.store_data(bytes.fromhex("BF2200"))
        try:
            number = E.codec().decode("EUICCInfo2", data)["sasAcreditationNumber"]
        except Exception as error:  # noqa: BLE001
            return problems + [f"EUICCInfo2 {sw:04X}: {error}"]
        return problems + ([] if number == "" else [f"sasAcreditationNumber {number!r}, not empty"])

    return E.run(ipad, {"the Root SM-DS address": addresses, "the SAS accreditation number": sas})


def case_eim_id_types(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """eimIdTypeFqdn (2) and eimIdTypeOid (1) (SGP.32 v1.3 clause 4.3): #01 AddInitialEim of an FQDN-typed entry with its
    eimFqdn; #02 without eimFqdn; #03 an OID-typed entry; each addInitialEimOk and read back with its eimIdType by
    GetEimConfigurationData. #04 addEim of the FQDN-typed entry from #EIM_CONFIG_DATA1: addEimResult ok, and listEim
    gives it with eimIdType 2 and #TEST_EIM_ID1 (eimIdTypeProprietary) without one (EimIdInfo, page 42: "present in case
    of eimIdTypeOid and eimIdTypeFqdn")."""
    def initial(entry: dict) -> list[str]:
        session, problems = E.prepare(ipad, identity, f"neg card id {entry['eimId']}")
        problems += E.ic(ipad)
        if problems:
            return problems
        entry = dict(entry, counterValue=1, eimPublicKeyData=E.pk_data(), euiccCiPKId=session.ci)
        data, sw = session.send(E.codec().encode("AddInitialEimRequest", {"eimConfigurationDataList": [entry]}), script=True)
        problems += E.isdr.exact("AddInitialEim", "addInitialEimOk", data, sw, E.codec().encode("AddInitialEimResponse", ("addInitialEimOk", [("addOk", None)])))
        data, sw = session.ipad.store_data(N.GET_EIM_CONFIG)
        try:
            got = E.codec().decode("GetEimConfigurationDataResponse", data)["eimConfigurationDataList"]
        except Exception:  # noqa: BLE001
            return problems + [f"GetEimConfigurationData {sw:04X} {data.hex().upper()[:40]}"]
        # The entry as given, with the eimSupportedProtocol the eUICC assigns (clause 5.9.4, page 128: only the
        # eimProprietary bit) and no counterValue (clause 5.9.18, page 141).
        want = {k: entry[k] for k in ("eimId", "eimFqdn", "eimIdType", "eimPublicKeyData") if k in entry}
        want["eimSupportedProtocol"] = (b"\x08", 5)
        want["euiccCiPKId"] = session.ci
        if got != [want]:
            problems.append(f"GetEimConfigurationData gave {got}, not [{want}]")
        problems += E.eim_list("GetEimConfigurationData", data, sw, [want], "the entry as given")
        return problems

    def by_eco() -> list[str]:
        session, token, problems, seq = N.start(ipad, identity, "neg card id eco")
        if problems:
            return problems
        entry = {"eimId": FQDN, "eimFqdn": FQDN, "eimIdType": 2, "counterValue": 1, "eimPublicKeyData": E.pk_data()}
        data, sw = session.send(N.package(session, 3, E.ecos(("addEim", entry))))
        problems += N.signed("addEim of the FQDN-typed entry", session, data, sw, "result",
                             N.result_value(3, seq + 1, [("addEimResult", ("addEimResultCode", 0))]), None)
        data, sw = session.send(N.package(session, 4, N.LIST_EIM))
        listed = [("listEimResult", ("eimIdList", [{"eimId": E.TEST_EIM_ID1}, {"eimId": FQDN, "eimIdType": 2}]))]
        problems += N.signed("listEim", session, data, sw, "result", N.result_value(4, seq + 2, listed), None)
        return problems

    return E.run(ipad, {
        "#01 FQDN with eimFqdn": lambda: initial({"eimId": FQDN, "eimFqdn": FQDN, "eimIdType": 2}),
        "#02 FQDN without eimFqdn": lambda: initial({"eimId": FQDN, "eimIdType": 2}),
        "#03 OID": lambda: initial({"eimId": OID_ID, "eimIdType": 1}),
        "#04 FQDN by addEim": by_eco,
    })


def case_profile_tags(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """PROFILE_OPERATIONAL1 installed (SGP.23 v1.14 Annex E, tests/sgp33_download.py): a listProfileInfo PSMO whose tagList
    names the 18 members of clause 4.4 is answered profileInfoListOk with that one profile, no profileInfoListError; the
    same tagList through ES10b GetProfilesInfo (SGP.32 v1.3 clause 5.9.14) likewise."""
    tags = bytes.fromhex("".join(PROFILE_INFO_TAGS))

    def sequence() -> list[str]:
        session, problems = E.prepare(ipad, identity, "neg card tags", installs=(1,), configs=(WITH_CI1,))
        problems += E.ic(ipad)
        if problems:
            return problems
        data, sw = session.send(N.package(session, 2, E.psmos(("listProfileInfo", {"tagList": tags}))))
        value = N.decoded(data)
        try:
            listed = value[1]["euiccPackageResultDataSigned"]["euiccResult"][0][1]
        except (TypeError, KeyError, IndexError):
            listed = None
        if sw != 0x9000 or listed is None or listed[0] != "profileInfoListOk" or len(listed[1]) != 1 \
                or listed[1][0].get("iccid") != E.ICCID_OP_PROF1:
            problems.append(f"listProfileInfo with the 18 tags: {sw:04X} {str(value)[:200]}")
        else:
            # The result as the card made it, its signature held (the ProfileInfo's members are the card's metadata).
            got = value[1]["euiccPackageResultDataSigned"]
            problems += N.signed("listProfileInfo's result", session, data, sw, "result", got, None)
            if got["counterValue"] != 2 or got["eimId"] != E.TEST_EIM_ID1 or got["seqNumber"] <= session.highest:
                problems.append(f"listProfileInfo's result: {got['eimId']} {got['counterValue']} {got['seqNumber']}")
        data, sw = ipad.store_data(E.codec().encode("ProfileInfoListRequest", {"tagList": tags}))
        try:
            kind, items = E.codec().decode("ProfileInfoListResponse", data)
        except Exception:  # noqa: BLE001
            kind, items = None, []
        if sw != 0x9000 or kind != "profileInfoListOk" or len(items) != 1:
            problems.append(f"GetProfilesInfo with the 18 tags: {sw:04X} {data.hex().upper()[:60]}")
        elif listed is not None and list(items) != list(listed[1]):
            # The same tagList over the same card: the PSMO and the IPA's function give the same ProfileInfo.
            problems.append(f"GetProfilesInfo gave {items}, the listProfileInfo PSMO {listed[1]}")
        return problems

    return E.run(ipad, {"the 18 tags of clause 4.4": sequence})


CASES = [case_eid, case_delete_eim, case_card_data, case_eim_id_types, case_profile_tags]


if __name__ == "__main__":
    raise SystemExit(N.main(CASES, {}, "behaviours of other eUICCs, on the card"))
