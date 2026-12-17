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

"""UrdOS test: the SGP.33-1 v1.2 cases of the ISD-R's other functions on the card, sequence by sequence.

ATR and ISD-R selection (4.2.1.2.1), GetEuiccConfiguredAddresses (4.2.8.2.1), SetDefaultDPAddress (4.2.9.2.1),
eUICCMemoryReset (4.2.20.2.1 and the two parts of 4.2.20.2.2), GetRAT (4.2.22.2.1), GetProfilesInfo (4.2.23.2.1) and
GetCerts (4.2.26.2.1, 4.2.26.2.2), in the form of tests/test_sgp33_cases.py: one function per row of Table 5, taking
(ipad, identity) and returning {sequence: [problems]}. SGP.23 is read as v1.14 (SGP.33-1's reference [8]).

A problem that starts with WAITING names what the sequence needs and the card or this image cannot give yet (a G7
function, an algorithm the card does not offer); the steps that can run still run, and any other problem fails the
sequence. Requests are encoded and answers decoded with pySim's module of SGP.22 (pySim.esim.rsp) and, for the types
of SGP.32 v1.3, with the module of SGP.32 v1.3 from the specification library compiled with pySim's; the expected
octets are built from the documents, the SGP.26 certificates and the image's own provisioning script, never from the
card's answer.

A state an initial condition asks for is built through the card's own functions before IC1, in a session of its own
that declares the local profile management of '83' beside the IPAd of '84' (the functions of ES10c answer '69 85'
under TERMINAL_CAPABILITY_IPAd alone): DisableProfile and DeleteProfile (SGP.22 v2.7 clauses 5.7.17 and 5.7.18), and
SetDefaultDpAddress (SGP.32 v1.3 clause 5.9.25) for a Default SM-DP+ Address, EnableProfile and SetNickname (clauses
5.7.16 and 5.7.21), RetrieveNotificationsList and RemoveNotificationFromList (clauses 5.7.10 and 5.7.11). The profiles of
SGP.23 v1.14 Annex E (PROFILE_OPERATIONAL1 to 4) are installed by download, with the S_SM-DP+ of tests/sgp33_download.py
(sgp33_download.install), before IC1; GetRAT #02 runs on a card made with Annex G.1.5's RAT (sgp33_lib.card_image).

Usage: test_sgp33_isdr.py <urdos-mkimage> <urdos-host> <work dir>
Skipped (77) where the SGP.26 certificates, pySim, the SGP.32 v1.3 module (URDOS_SPEC_LIBRARY) or SGP.23 Annex H's
icons are not on the machine.
"""
from __future__ import annotations

import functools
import os
import pathlib
import shutil
import sys
import warnings

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_download as dl  # noqa: E402
import sgp33_lib  # noqa: E402

SKIP = 77
WAIT = "WAITING: "
LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
SGP32_MODULE = LIBRARY / "_assets" / "SGP.32-v1.3" / "SGP.32-v1.3.asn1"

# SGP.23 v1.14 Annex A (page 672): #TEST_DP_ADDRESS1, #TEST_DP_ADDRESS2, #TEST_ROOT_DS_ADDRESS.
TEST_DP_ADDRESS1 = "testsmdpplus1.example.com"
TEST_DP_ADDRESS2 = "testsmdpplus2.example.com"
TEST_ROOT_DS_ADDRESS = "testrootsmds.example.com"
# The terminal of a state's setup: TERMINAL CAPABILITY with '83' (local profile management, SGP.22 v2.7 clause 3.4.2)
# and '84' (IPAd, SGP.32 v1.3 clause 3.8.2), as tools/tca_card.py's FlashCard sends it.
SETUP_TERMINAL_CAPABILITY = bytes.fromhex("80AA000008A906830107840101")
FETCH = 0x12


class Unavailable(Exception):
    """The SGP.32 v1.3 module is not where URDOS_SPEC_LIBRARY points."""


@functools.lru_cache(maxsize=1)
def sgp32():
    """SGP32Definitions of SGP.32 v1.3 (the library's _assets copy), compiled with pySim's rsp.asn and PKIX modules it
    imports from; pySim's own module lacks the SGP.32 types (GetCerts 'BF56', eUICCMemoryReset 'BF64',
    SetDefaultDpAddress 'BF65')."""
    import asn1tools
    import pySim.esim

    if not SGP32_MODULE.exists():
        raise Unavailable(f"the SGP.32 v1.3 module is not at {SGP32_MODULE}")
    folder = pathlib.Path(pySim.esim.__file__).resolve().parent / "asn1" / "rsp"
    compiled = asn1tools.compile_files([str(SGP32_MODULE), str(folder / "rsp.asn"), str(folder / "PKIX1Explicit88.asn"),
                                        str(folder / "PKIX1Implicit88.asn")], "der")
    return compiled.modules["SGP32Definitions"]


def fresh_card(ipad) -> None:
    """The card as the case got it, for each sequence of a case that changes the card's state: the octets of the case's
    flash copy are kept on the ipad at the first call and written back at each later one, the card started again on
    them. A card with a fresh() of its own (a replaying card) does that instead."""
    if hasattr(ipad.card, "fresh"):
        ipad.card.fresh()
        ipad.channel = 0
        return
    import tca_card

    host, _, card_file = ipad.card.process.args[:3]
    ipad.card.close()
    if not hasattr(ipad, "pristine_flash"):
        ipad.pristine_flash = pathlib.Path(card_file).read_bytes()
    else:
        pathlib.Path(card_file).write_bytes(ipad.pristine_flash)
    ipad.card = tca_card.OfflineCard(host, card_file)
    ipad.channel = 0


def tlvs(data: bytes) -> list[tuple[int, bytes, bytes]]:
    """The BER-TLVs one after another in data: (tag, value, whole TLV). ValueError for a TLV that runs past the end."""
    from osmocom.tlv import bertlv_parse_len, bertlv_parse_tag_raw

    out = []
    rest = data
    while rest:
        try:
            tag, after_tag = bertlv_parse_tag_raw(rest)
            length, after_len = bertlv_parse_len(after_tag)
        except (IndexError, ValueError) as error:
            raise ValueError(f"no TLV at {rest.hex().upper()}") from error
        if length > len(after_len):
            raise ValueError(f"a TLV of {length} octets in {len(after_len)}")
        head = len(rest) - len(after_len)
        out.append((tag, after_len[:length], rest[:head + length]))
        rest = after_len[length:]
    return out


def one_tlv(data: bytes, tag: int) -> bytes | None:
    """The value of data when data is exactly one TLV of that tag, else None."""
    try:
        found = tlvs(data)
    except ValueError:
        return None
    return found[0][1] if len(found) == 1 and found[0][0] == tag else None


def sw_problem(step: str, sw: int, want: int = 0x9000) -> list[str]:
    return [] if sw == want else [f"{step}: SW {sw:04X}, not {want:04X}"]


def exact(step: str, name: str, data: bytes, sw: int, want: bytes) -> list[str]:
    """The answer is the DER of the expected value and the SW '9000'."""
    problems = sw_problem(step, sw)
    if data != want:
        problems.append(f"{step}: {data.hex().upper()}, not {name} {want.hex().upper()}")
    return problems


def setup(ipad, requests: list[tuple[str, bytes, bytes | None]]) -> list[str]:
    """A state built through the card's own functions: a session of its own (RESET, SELECT MF, TERMINAL CAPABILITY with
    '83' and '84', a logical channel, the ISD-R), then each request by STORE DATA, its answer held to the one given
    (None: any answer with '9000'). IC1 of the sequence resets the card after it."""
    problems = []
    ipad.card.reset()
    ipad.channel = 0
    _, sw = ipad.card.send(sgp33_lib.SELECT_MF)
    problems += sw_problem("setup: SELECT_MF", sw)
    _, sw = ipad.card.send(SETUP_TERMINAL_CAPABILITY)
    problems += sw_problem("setup: TERMINAL CAPABILITY", sw)
    problems += [f"setup: {p}" for p in ipad.open_channel_and_select_isdr()]
    for name, request, want in requests:
        data, sw = ipad.store_data(request)
        if sw != 0x9000 or (want is not None and data != want):
            problems.append(f"setup: {name} answered {data.hex().upper()} {sw:04X}")
    return problems


def profile_aids(ipad) -> list[bytes]:
    """The ISD-P AIDs the card lists (dynamic content <ISD_P_AID>, SGP.23 v1.14 Annex B page 684), on the channel open."""
    from pySim.esim import rsp

    data, sw = ipad.store_data(rsp.asn1.encode("ProfileInfoListRequest", {"tagList": bytes.fromhex("4F")}))
    kind, value = rsp.asn1.decode("ProfileInfoListResponse", data) if sw == 0x9000 else ("", [])
    return [p["isdpAid"] for p in value if "isdpAid" in p] if kind == "profileInfoListOk" else []


def setup_requests_disable(aid: bytes) -> list[tuple[str, bytes, bytes | None]]:
    """DisableProfile of an ISD-P without REFRESH (SGP.22 v2.7 clause 5.7.17), answered disableResult ok."""
    from pySim.esim import rsp

    return [("DisableProfile", rsp.asn1.encode("DisableProfileRequest", {"profileIdentifier": ("isdpAid", aid), "refreshFlag": False}),
             rsp.asn1.encode("DisableProfileResponse", {"disableResult": 0}))]


def setup_requests_delete(aid: bytes) -> list[tuple[str, bytes, bytes | None]]:
    """DeleteProfile of a disabled ISD-P (SGP.22 v2.7 clause 5.7.18), answered deleteResult ok."""
    from pySim.esim import rsp

    return [("DeleteProfile", rsp.asn1.encode("DeleteProfileRequest", ("isdpAid", aid)), rsp.asn1.encode("DeleteProfileResponse", {"deleteResult": 0}))]


def emptied(ipad, extra: list[tuple[str, bytes, bytes | None]] | None = None) -> list[str]:
    """The Common Initial State of SGP.33-1 v1.2 Annex G.1.1 (page 191), "The eUICC does not contain any Profile",
    which the image does not give: its one profile disabled and deleted (the ISD-P AIDs read first, dynamic content),
    the extra requests after, and the card checked empty by GetProfilesInfo, in one setup session before IC1."""
    from pySim.esim import rsp

    ipad.initialization_sequence()
    ipad.open_channel_and_select_isdr()
    aids = profile_aids(ipad)
    problems = [] if len(aids) == 1 else [f"setup: the image lists {len(aids)} profiles, not one"]
    requests = []
    for aid in aids:
        requests += setup_requests_disable(aid) + setup_requests_delete(aid)
    requests += list(extra or []) + [("GetProfilesInfo (none left)", rsp.asn1.encode("ProfileInfoListRequest", {}),
                                      rsp.asn1.encode("ProfileInfoListResponse", ("profileInfoListOk", [])))]
    return problems + setup(ipad, requests)


def set_default_dp(address: str) -> bytes:
    """SetDefaultDpAddressRequest with the tag of SGP.32 v1.3 clause 5.9.25 ('BF65')."""
    return sgp32()["SetDefaultDpAddressRequest"].encode({"defaultDpAddress": address})


def r_sd_dp_a_ok() -> bytes:
    """#R_ES10a_SD_DP_A_OK (SGP.23 v1.14 page 820): setDefaultDpAddressResult ok, with SGP.32's tag."""
    return sgp32()["SetDefaultDpAddressResponse"].encode({"setDefaultDpAddressResult": 0})


def setup_default_dp(address: str) -> list[tuple[str, bytes, bytes | None]]:
    return [(f"SetDefaultDpAddress({address})", set_default_dp(address), r_sd_dp_a_ok())]


def retrieve_notif_all() -> bytes:
    """#RETRIEVE_NOTIF_ALL (SGP.23 v1.14 page 805): searchCriteria profileManagementOperation, all four events."""
    from pySim.esim import rsp

    return rsp.asn1.encode("RetrieveNotificationsListRequest", {"searchCriteria": ("profileManagementOperation", (b"\xF0", 4))})


def r_retrieve_notif_none() -> bytes:
    """#R_RETRIEVE_NOTIF_NONE (SGP.23 v1.14 page 834): notificationList {}."""
    from pySim.esim import rsp

    return rsp.asn1.encode("RetrieveNotificationsListResponse", ("notificationList", []))


def memory_reset(bits: bytes, count: int) -> bytes:
    """EuiccMemoryResetRequest with the tag of SGP.32 v1.3 clause 5.9.5 ('BF64'), resetOptions as given."""
    return sgp32()["EuiccMemoryResetRequest"].encode({"resetOptions": (bits, count)})


def memory_reset_response(result: int) -> bytes:
    """EuiccMemoryResetResponse ('BF64') with resetResult alone: ok(0), nothingToDelete(1) (SGP.32 v1.3 clause 5.9.5)."""
    return sgp32()["EuiccMemoryResetResponse"].encode({"resetResult": result})


# SGP.23 v1.14 page 801: #EUICC_MEMORY_RESET_OP_PRO resetOptions { deleteOperationalProfiles } (bit 0) and
# #EUICC_MEMORY_RESET_DEF_SMDPADDRESS { resetDefaultSmdpAddress } (bit 2), DER with the trailing zero bits taken off.
OP_PRO = (b"\x80", 1)
DEF_SMDPADDRESS = (b"\x20", 3)


def addresses(step: str, data: bytes, sw: int, default_dp: str | None) -> list[str]:
    """#R_ES10a_GECA_DS (default_dp None) or #R_ES10a_GECA_DS_DP_1 / _2 (SGP.23 v1.14 page 819): the DER of
    EuiccConfiguredAddressesResponse with rootDsAddress #TEST_ROOT_DS_ADDRESS, and defaultDpAddress as given or absent;
    each member that differs is a problem of its own."""
    from pySim.esim import rsp

    want_value = {"rootDsAddress": TEST_ROOT_DS_ADDRESS}
    if default_dp is not None:
        want_value["defaultDpAddress"] = default_dp
    want = rsp.asn1.encode("EuiccConfiguredAddressesResponse", want_value)
    problems = sw_problem(step, sw)
    if data == want:
        return problems
    try:
        got = rsp.asn1.decode("EuiccConfiguredAddressesResponse", data)
    except Exception:  # noqa: BLE001  (whatever asn1tools raises for octets that are not the type)
        return problems + [f"{step}: {data.hex().upper()} is no EuiccConfiguredAddressesResponse"]
    if got.get("defaultDpAddress") != default_dp:
        problems.append(f"{step}: defaultDpAddress {got.get('defaultDpAddress')!r}, not {default_dp!r}")
    if got.get("rootDsAddress") != TEST_ROOT_DS_ADDRESS:
        problems.append(f"{step}: rootDsAddress {got.get('rootDsAddress')!r}, not #TEST_ROOT_DS_ADDRESS {TEST_ROOT_DS_ADDRESS!r}")
    if len(problems) == len(sw_problem(step, sw)):
        problems.append(f"{step}: {data.hex().upper()} is not the DER {want.hex().upper()}")
    return problems


def global_tb(atr: bytes) -> int | None:
    """The first TBi (i > 2) after T = 15 of an ATR (ISO/IEC 7816-3 interface bytes; TS 102 221 v18.4 clause 6.3.3), or
    None when there is none. ValueError for interface bytes that run past the ATR."""
    if len(atr) < 2:
        raise ValueError("no T0")
    y = atr[1] >> 4
    pos = 2
    i = 1
    after_t15 = False
    while True:
        present = []
        for bit in (1, 2, 4, 8):
            if y & bit:
                if pos >= len(atr):
                    raise ValueError(f"interface bytes past the end of {atr.hex().upper()}")
                present.append(atr[pos])
                pos += 1
            else:
                present.append(None)
        _, tb, _, td = present
        if after_t15 and i > 2 and tb is not None:
            return tb
        if td is None:
            return None
        if td & 0x0F == 15:
            after_t15 = True
        y = td >> 4
        i += 1


def case_4_2_1_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ATR_And_ISDR_Selection, sequence #01 (SGP.33-1 v1.2 clause 4.2.1.2, pages 25 and 26, its own
    sequence). RESET: the first TBi (i > 2) after T = 15 has b2 = 1 (TS 102 221 v18.4 clause 6.3.3, Table 6.7:
    b8 and b2, "eUICC- related functions supported"); SELECT_MF, TERMINAL_CAPABILITY_IPAd, TERMINAL_PROFILE
    (Annex D.2, page 184), MANAGE_CHANNEL_OPEN; MTD_SELECT(#ISD_R_AID) (SGP.23 v1.14 Annex A page 664, Annex C
    page 702): an FCI '6F' with '84' #ISD_R_AID, 'A5' <PROPRIETARY_DATA> (SGP.23 v1.14 Annex B page 686) and
    #R_ISDR_SELECTION_IPAS (SGP.33-1 v1.2 Annex D.1.2, page 183): ISDRProprietaryApplicationTemplateIoT 'E1'
    with euiccConfiguration <ANY_2BIT> (Annex B, page 152; in DER, with its trailing 0 bits taken off, 0 to 2
    bits long), after the objects of GlobalPlatform (SGP.32 v1.3 clause 3.8.4, page 99). SGP.32 v1.3 clause
    3.8.4 gives the two bits their meaning, held too: ipaeSupported 1 (the card's option O_E_IPAe is Y,
    tests/conformance/sgp33_v1.2_card_options.tsv: the IPAe is in every default build) and enabledProfile 0
    (no Profile: the Common Initial State of Annex G.1.1, page 191, built by emptied())."""
    fresh_card(ipad)
    problems = emptied(ipad)
    # Steps 1 to 4: RESET (an ATR), SELECT_MF, TERMINAL_CAPABILITY_IPAd, TERMINAL_PROFILE: the library's IC1.
    problems += [p.replace("IC1 ", "") for p in ipad.initialization_sequence()]
    try:
        tb = global_tb(ipad.card.atr)
    except ValueError as error:
        tb = None
        problems.append(f"step 1: ATR {ipad.card.atr.hex().upper()}: {error}")
    if tb is None:
        problems.append(f"step 1: ATR {ipad.card.atr.hex().upper()} has no TBi (i > 2) after T = 15")
    elif tb & 0x82 != 0x82:
        problems.append(f"step 1: the first TBi (i > 2) after T = 15 is {tb:02X}, without b8 and b2 (Table 6.7)")
    # Step 5: MANAGE_CHANNEL_OPEN, <CHANNEL_NUMBER> from the response data (SGP.23 v1.14 Annex B page 682).
    data, sw = ipad.card.send(sgp33_lib.MANAGE_CHANNEL_OPEN)
    if sw != 0x9000 or len(data) != 1 or not 1 <= data[0] <= 19:
        problems.append(f"step 5: MANAGE_CHANNEL_OPEN answered {data.hex().upper()} {sw:04X}")
        return {"#01": problems}
    ipad.channel = data[0]
    # Step 6: MTD_SELECT(#ISD_R_AID).
    data, sw = ipad.select(sgp33_lib.ISD_R_AID)
    problems += sw_problem("step 6", sw)
    fci = one_tlv(data, 0x6F)
    if fci is None:
        problems.append(f"step 6: {data.hex().upper()} is not one FCI template '6F'")
        return {"#01": problems}
    try:
        inner = tlvs(fci)
    except ValueError as error:
        problems.append(f"step 6: the FCI's content: {error}")
        return {"#01": problems}
    tags = [t for t, _, _ in inner]
    if not inner or inner[0][0] != 0x84 or inner[0][1] != sgp33_lib.ISD_R_AID:
        problems.append(f"step 6: the FCI does not start with '84' #ISD_R_AID: {fci.hex().upper()}")
    if 0xA5 not in tags or tags.index(0xA5) != 1:
        problems.append(f"step 6: no 'A5' <PROPRIETARY_DATA> after '84' in {fci.hex().upper()}")
    if tags.count(0xE1) != 1:
        problems.append(f"step 6: {tags.count(0xE1)} 'E1' templates in the FCI, not one #R_ISDR_SELECTION_IPAS")
    else:
        where = tags.index(0xE1)
        if 0xA5 in tags and where < tags.index(0xA5):
            problems.append("step 6: 'E1' is before the objects of GlobalPlatform")
        whole = inner[where][2]
        iot = sgp32()["ISDRProprietaryApplicationTemplateIoT"]
        try:
            value = iot.decode(whole)
        except Exception:  # noqa: BLE001
            value = None
        if value is None or iot.encode(value) != whole:
            problems.append(f"step 6: {whole.hex().upper()} is not the DER of ISDRProprietaryApplicationTemplateIoT")
        else:
            # <ANY_2BIT>, as DER has it: the trailing 0 bits are taken off (X.690 (02/2021) clause 11.2.2, SGP.32 v1.3
            # clause 2.1.3 NOTE 2), so a value of the two named bits is 0, 1 or 2 bits long.
            bits, count = value["euiccConfiguration"]
            first = bits[0] if bits else 0
            if count > 2:
                problems.append(f"step 6: euiccConfiguration of {count} bits, not <ANY_2BIT>")
            elif first & 0xC0 != 0x80:
                problems.append(f"step 6: euiccConfiguration {first >> 6:02b}: not ipaeSupported 1 and enabledProfile 0 (SGP.32 v1.3 clause 3.8.4)")
    return {"#01": problems}


def case_4_2_8_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10a.GetEuiccConfiguredAddresses (SGP.33-1 v1.2 clause 4.2.8.2, pages 33 and 34): sequences #01 Only Root
    SM-DS Address and #02 Root SM-DS and Default SM-DP+ Addresses of SGP.23 v1.14 4.2.8.2.1 (pages 91 and 92), the S_IPAd
    in the S_LPAd's place. #GET_EUICC_CONFIGURED_ADDRESSES (SGP.23 v1.14 page 801), #R_ES10a_GECA_DS and
    #R_ES10a_GECA_DS_DP_1 (page 819) with #TEST_ROOT_DS_ADDRESS and #TEST_DP_ADDRESS1 (Annex A page 672); the eUICC is
    configured with #TEST_ROOT_DS_ADDRESS and without a Default SM-DP+ address (SGP.33-1 v1.2 Annex G.1.1, page 191).
    #02's initial condition is set by SetDefaultDpAddress ('BF65'); the card is emptied first (emptied())."""
    from pySim.esim import rsp

    request = rsp.asn1.encode("EuiccConfiguredAddressesRequest", {})
    out = {}
    fresh_card(ipad)
    problems = emptied(ipad)
    problems += ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
    data, sw = ipad.store_data(request)
    out["#01"] = problems + addresses("step 1", data, sw, None)
    fresh_card(ipad)
    problems = emptied(ipad, setup_default_dp(TEST_DP_ADDRESS1))
    problems += ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
    data, sw = ipad.store_data(request)
    out["#02"] = problems + addresses("step 1", data, sw, TEST_DP_ADDRESS1)
    return out


def case_4_2_9_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10a.SetDefaultDPAddress (SGP.33-1 v1.2 clause 4.2.9.2, page 34): sequences #01 to #04 of SGP.23 v1.14
    4.2.9.2.1 (pages 92 to 94), the S_IPAd in the S_LPAd's place, the function with the tag of SGP.32 v1.3 clause
    5.9.25 ('BF65'). #SET_EUICC_CONFIGURED_ADDRESS_1 / _2 / _EMPTY (SGP.23 v1.14 page 808), #R_ES10a_SD_DP_A_OK
    (page 820), then #GET_EUICC_CONFIGURED_ADDRESSES (page 801) answered #R_ES10a_GECA_DS_DP_1, _DP_2 or _DS
    (page 819). The initial condition of #02 and #03 (#TEST_DP_ADDRESS1 provisioned) is set with the function under
    test itself, in a session before IC1, on the card emptied of its profile (emptied())."""
    from pySim.esim import rsp

    get = rsp.asn1.encode("EuiccConfiguredAddressesRequest", {})
    sequences = {"#01": (None, TEST_DP_ADDRESS1, TEST_DP_ADDRESS1), "#02": (TEST_DP_ADDRESS1, TEST_DP_ADDRESS2, TEST_DP_ADDRESS2),
                 "#03": (TEST_DP_ADDRESS1, "", None), "#04": (None, "", None)}
    out = {}
    for sequence, (initial, address, after) in sequences.items():
        fresh_card(ipad)
        problems = emptied(ipad, setup_default_dp(initial) if initial is not None else None)
        problems += ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
        data, sw = ipad.store_data(set_default_dp(address))
        problems += exact("step 1", "#R_ES10a_SD_DP_A_OK", data, sw, r_sd_dp_a_ok())
        data, sw = ipad.store_data(get)
        out[sequence] = problems + addresses("step 2", data, sw, after)
    return out


def ext_free_nv(step: str, data: bytes, sw: int, problems: list[str]) -> int | None:
    """Free non-volatile memory, tag '82' of <EXT_CARD_RESOURCE> (SGP.23 v1.14 Annex B page 684: TS 102 226's Extended
    Card Resource Information) in extCardResource '84' of EUICCInfo2 'BF22' (SGP.22 v2.7 clause 5.7.8)."""
    if sw != 0x9000:
        problems.append(f"{step}: GetEUICCInfo2 SW {sw:04X}")
        return None
    info2 = one_tlv(data, 0xBF22)
    try:
        resource = next(v for t, v, _ in tlvs(info2 or b"") if t == 0x84)
        free = next(v for t, v, _ in tlvs(resource) if t == 0x82)
    except (StopIteration, ValueError):
        problems.append(f"{step}: no free non-volatile memory '82' in <EXT_CARD_RESOURCE> of {data.hex().upper()}")
        return None
    return int.from_bytes(free, "big")


def refresh_uicc_reset(step: str, ipad, sw: int) -> list[str]:
    """FETCH 'XX' after '91XX': a REFRESH command with the qualifier "UICC Reset" (TS 102 223 v18.3 clause 8.6 Command
    details: type '01' REFRESH of clause 9.4, qualifier '04' UICC Reset; device identities UICC to terminal)."""
    if sw >> 8 != 0x91:
        return [f"{step}: no FETCH: the command before answered {sw:04X}, not '91XX'"]
    command, fsw = ipad.card.send(bytes([0x80, FETCH, 0x00, 0x00, sw & 0xFF]))
    problems = sw_problem(step, fsw)
    body = one_tlv(command, 0xD0)
    if body is None or len(command) != sw & 0xFF:
        return problems + [f"{step}: FETCH gave {command.hex().upper()}, not one proactive command of {sw & 0xFF} octets"]
    try:
        objects = {t & 0x7F: v for t, v, _ in tlvs(body)}
    except ValueError as error:
        return problems + [f"{step}: the proactive command: {error}"]
    details = objects.get(0x01, b"")
    if len(details) != 3 or details[1] != 0x01 or details[2] != 0x04:
        problems.append(f"{step}: command details {details.hex().upper()}, not REFRESH ('01') with UICC Reset ('04')")
    if objects.get(0x02) != bytes.fromhex("8182"):
        problems.append(f"{step}: device identities {objects.get(0x02, b'').hex().upper()}, not UICC to terminal '8182'")
    return problems


def profiles_empty(step: str, data: bytes, sw: int) -> list[str]:
    """ProfileInfoListResponse ::= profileInfoListOk: {} (SGP.22 v2.7 clause 5.7.15)."""
    from pySim.esim import rsp

    return exact(step, "profileInfoListOk {}", data, sw, rsp.asn1.encode("ProfileInfoListResponse", ("profileInfoListOk", [])))


def default_rat() -> bytes:
    """#R_DEFAULT_RAT (SGP.23 v1.14 page 818): rat { #PPRS_ALLOWED } (page 811): pprIds {ppr1, ppr2}, allowedOperators
    {{mccMnc 'EEEEEE', gid1 '', gid2 ''}}, pprFlags {consentRequired}; the RAT of SGP.33-1 v1.2 Annex G.1.4 (page 192)."""
    from pySim.esim import rsp

    return rsp.asn1.encode("GetRatResponse", {"rat": [{"pprIds": (b"\x60", 3),
                                                        "allowedOperators": [{"mccMnc": bytes.fromhex("EEEEEE"), "gid1": b"", "gid2": b""}],
                                                        "pprFlags": (b"\x80", 1)}]})


# ---- the profiles of SGP.23 v1.14 Annex E installed by download, and what the annexes expect of them ---------------------

ICCID = {1: dl.ICCID_OP_PROF1, 2: dl.ICCID_OP_PROF2, 3: dl.ICCID_OP_PROF3, 4: dl.ICCID_OP_PROF4}
# SGP.23 v1.14 Annex A (pages 664 to 672): #SP_NAMEn, #NAME_OP_PROFn, #ICON_OP_PROFn (Annex H's profile_On.png),
# #NICKNAME3 (page 666), #OWNER_OP_PROF1 / _2 (page 666).
SP_NAME = {1: "SP Name 1", 2: "SP Name 2", 3: "SP Name 3", 4: "SP Name 4"}
PROFILE_NAME = {n: f"Operational Profile Name {n}" for n in (1, 2, 3, 4)}
NICKNAME3 = "Nickname 3"
OWNER = {1: {"mccMnc": dl.MCC_MNC1}, 2: {"mccMnc": dl.MCC_MNC2}}
# NotificationEvent (SGP.22 v2.7 clause 5.5.3, page 181): notificationDisable(2), notificationDelete(3), DER without trailing 0 bits.
EVENT_DISABLE = (b"\x20", 3)
EVENT_DELETE = (b"\x10", 4)


def icon_of(number: int) -> bytes:
    return dl.icon(f"profile_O{number}.png")


def profile_info(number: int, aid: bytes, state: int, nickname: str | None = None) -> dict:
    """#PROFILE_INFOn and its _DISABLED / _ENABLED forms (SGP.33-1 v1.2 Annex D.1.2 pages 179 to 181; SGP.23 v1.14 Annex
    D.3.2 pages 811 and 812): iccid, isdpAid <ISD_P_AIDn>, profileState, [profileNickname,] serviceProviderName,
    profileName, iconType png, icon, profileClass operational: the default tag list of SGP.22 v2.7 clause 5.7.15
    (pages 216 and 217, the tags marked (*)) over the profile's #METADATA_OP_PROFn."""
    info = {"iccid": ICCID[number], "isdpAid": aid, "profileState": state}
    if nickname is not None:
        info["profileNickname"] = nickname
    info.update({"serviceProviderName": SP_NAME[number], "profileName": PROFILE_NAME[number], "iconType": 1, "icon": icon_of(number),
                 "profileClass": 2})
    return info


def info_text(item: bytes) -> str:
    """A ProfileInfo for a problem's text: its members by name (the tree's SGP.22 v2.7 module), long values cut."""
    try:
        value = dl.v27().decode("ProfileInfo", item)
    except Exception:  # noqa: BLE001  (octets that are not the type: shown raw)
        return item[:24].hex().upper()
    out = []
    for key, member in value.items():
        if isinstance(member, bytes):
            member = member.hex().upper() if len(member) <= 20 else f"{len(member)} octets"
        out.append(f"{key} {member}")
    return "{" + ", ".join(out) + "}"


def listed(step: str, name: str, data: bytes, sw: int, expected: list[dict]) -> list[str]:
    """response ProfileInfoListResponse ::= profileInfoListOk : { the expected ProfileInfo } with SW '9000': each
    ProfileInfo the DER of the annex's value (tree's SGP.22 v2.7 module), in any order: SGP.33-1 v1.2 clause 2.2.3.4
    (page 20) has the order of a SEQUENCE OF checked "except for the particular responses: profileInfoListOk of
    ProfileInfoListResponse", and SGP.22 v2.7 clause 5.7.15 gives the list none."""
    from collections import Counter

    module = dl.v27()
    problems = sw_problem(step, sw)
    want = module.encode("ProfileInfoListResponse", ("profileInfoListOk", expected))
    if data == want:
        return problems
    items_want = [module.encode("ProfileInfo", e) for e in expected]
    outer = one_tlv(data, 0xBF2D)
    body = one_tlv(outer, 0xA0) if outer is not None else None
    try:
        got = tlvs(body) if body is not None else None
    except ValueError:
        got = None
    if got is None or any(t != 0xE3 for t, _, _ in got):
        return problems + [f"{step}: {data[:24].hex().upper()} ({len(data)} octets) is not profileInfoListOk, not {name}"]
    items_got = [whole for _, _, whole in got]
    if data != dl.tlv(0xBF2D, dl.tlv(0xA0, b"".join(items_got))):
        problems.append(f"{step}: the lengths of 'BF2D' and 'A0' are not DER")
    if Counter(items_got) == Counter(items_want):
        return problems
    missing = [info_text(i) for i in items_want if i not in items_got]
    extra = [info_text(i) for i in items_got if i not in items_want]
    return problems + [f"{step}: {len(items_got)} ProfileInfo, {len(items_want)} in {name}; expected, not answered: {missing}; "
                       f"answered, not expected: {extra}"]


def info_request(**request) -> bytes:
    """ProfileInfoListRequest (SGP.22 v2.7 clause 5.7.15) as the annex writes it, encoded with the tree's v2.7 module."""
    return dl.v27().encode("ProfileInfoListRequest", request)


def cleared(ipad, step: str = "setup") -> tuple[int, list[str]]:
    """No Notification is stored in the eUICC's Pending Notifications List: every pending one retrieved
    (RetrieveNotificationsList, SGP.22 v2.7 clause 5.7.10) and removed (RemoveNotificationFromList, clause 5.7.11,
    answered deleteNotificationStatus ok), the list then read empty (#R_RETRIEVE_NOTIF_NONE). On the channel open. The
    highest sequence number removed (a Notification made after has a higher one, SGP.22 v2.7 clause 3.5, page 114)."""
    from pySim.esim import rsp

    problems = []
    highest = 0
    data, sw = ipad.store_data(rsp.asn1.encode("RetrieveNotificationsListRequest", {}))
    try:
        kind, items = rsp.asn1.decode("RetrieveNotificationsListResponse", data)
    except Exception:  # noqa: BLE001
        return 0, [f"{step}: RetrieveNotificationsList answered {sw:04X} {data[:24].hex().upper()}"]
    if sw != 0x9000 or kind != "notificationList":
        return 0, [f"{step}: RetrieveNotificationsList answered {sw:04X} {kind}"]
    for choice, value in items:
        if choice == "profileInstallationResult":
            number = value["profileInstallationResultData"]["notificationMetadata"]["seqNumber"]
        else:
            number = value["tbsOtherNotification"]["seqNumber"]
        highest = max(highest, number)
        answer, sw = ipad.store_data(rsp.asn1.encode("NotificationSentRequest", {"seqNumber": number}))
        if sw != 0x9000 or answer != rsp.asn1.encode("NotificationSentResponse", {"deleteNotificationStatus": 0}):
            problems.append(f"{step}: RemoveNotificationFromList({number}) answered {sw:04X} {answer.hex().upper()}")
    data, sw = ipad.store_data(retrieve_notif_all())
    if sw != 0x9000 or data != r_retrieve_notif_none():
        problems.append(f"{step}: the Pending Notifications List is not empty after the removal: {sw:04X} {data[:24].hex().upper()}")
    return highest, problems


def built(ipad, identity: pathlib.Path, seed: str, installs: list[tuple[int, str]], enable: int | None = None,
          nickname: tuple[int, str] | None = None, default_dp: str | None = None, clear: bool = True) -> tuple[dict[int, bytes], int, list[str]]:
    """An initial state built through the card's own functions before IC1: the Common Initial State (emptied()), then
    each PROFILE_OPERATIONALn installed by download (sgp33_download.install: the S_SM-DP+ with the NIST keys,
    #CONF_ISDP_<conf>, #METADATA_OP_PROFn), then in a session of its own
    EnableProfile without REFRESH (clause 5.7.16), SetNickname (clause 5.7.21), SetDefaultDpAddress (SGP.32 v1.3 clause
    5.9.25), with clear the Pending Notifications List emptied (cleared()), and the states read back (ICCID and state of
    each profile, the enabled one Enabled, the others Disabled, as the initial conditions name them). The <ISD_P_AIDn> of each Profile
    Installation Result (SGP.23 v1.14 Annex B, page 684: dynamic content), the highest sequence number removed, and
    what did not hold."""
    from pySim.esim import rsp

    problems = emptied(ipad)
    problems += [f"setup: {p}" for p in ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()]
    aids: dict[int, bytes] = {}
    for number, conf in installs:
        aid, more = dl.install(ipad, identity, number, f"{seed}/PROFILE_OPERATIONAL{number}", conf=conf, step="setup")
        if more:
            return aids, 0, problems + more
        aids[number] = aid
    requests: list[tuple[str, bytes, bytes | None]] = []
    if enable is not None:
        requests.append((f"EnableProfile(PROFILE_OPERATIONAL{enable})",
                         rsp.asn1.encode("EnableProfileRequest", {"profileIdentifier": ("isdpAid", aids[enable]), "refreshFlag": False}),
                         rsp.asn1.encode("EnableProfileResponse", {"enableResult": 0})))
    if nickname is not None:
        requests.append((f"SetNickname(PROFILE_OPERATIONAL{nickname[0]})",
                         rsp.asn1.encode("SetNicknameRequest", {"iccid": ICCID[nickname[0]], "profileNickname": nickname[1]}),
                         rsp.asn1.encode("SetNicknameResponse", {"setNicknameResult": 0})))
    if default_dp is not None:
        requests += setup_default_dp(default_dp)
    problems += setup(ipad, requests)
    highest = 0
    if clear:
        highest, more = cleared(ipad)
        problems += more
    data, sw = ipad.store_data(info_request(tagList=bytes.fromhex("5A9F70")))
    problems += [f"setup: {p}" for p in listed("the states built", "the profiles installed", data, sw,
                                               [{"iccid": ICCID[n], "profileState": 1 if n == enable else 0} for n, _ in installs])]
    return aids, highest, problems


def kept(ipad) -> bytes | None:
    """The card's flash as it is now, to start each sequence of a case from one built state (back()). A card with a
    keep() of its own (a recording or replaying card) does that instead."""
    if hasattr(ipad.card, "keep"):
        return ipad.card.keep()
    import tca_card

    host, _, card_file = ipad.card.process.args[:3]
    ipad.card.close()
    octets = pathlib.Path(card_file).read_bytes()
    ipad.card = tca_card.OfflineCard(host, card_file)
    ipad.channel = 0
    return octets


def back(ipad, octets: bytes | None) -> None:
    """The card started again on the flash kept()."""
    if hasattr(ipad.card, "back"):
        ipad.card.back(octets)
        ipad.channel = 0
        return
    import tca_card

    host, _, card_file = ipad.card.process.args[:3]
    ipad.card.close()
    pathlib.Path(card_file).write_bytes(octets)
    ipad.card = tca_card.OfflineCard(host, card_file)
    ipad.channel = 0


def run_sequences(sequences: dict) -> dict[str, list[str]]:
    """Each sequence on its own: an exception is that sequence's problem (a FAILED one), never the case's end."""
    import traceback

    out = {}
    for name, sequence in sequences.items():
        try:
            out[name] = sequence()
        except Exception as error:  # noqa: BLE001  (a test fault or a card answer nothing reads)
            out[name] = [f"exception {type(error).__name__}: {error} at line {traceback.extract_tb(error.__traceback__)[-1].lineno}"]
    return out


def notifications(step: str, data: bytes, sw: int, identity: pathlib.Path, after: int, required: list[tuple],
                  optional: list[tuple] = ()) -> list[str]:
    """resp RetrieveNotificationsListResponse ::= notificationList : { otherSignedNotification ... } with SW '9000'
    (#R_RETRIEVE_NOTIF_DE1, SGP.23 v1.14 Annex D.3.2 page 834), any order (SGP.22 v2.7 clause 5.7.10, page 209): each
    required (event, ICCID) once, each optional one at most once, nothing else. Each one: tbsOtherNotification the DER
    of NotificationMetadata { seqNumber, profileManagementOperation {event}, notificationAddress #TEST_DP_ADDRESS1,
    iccid } (#NOTIF_METADATA_DELETE1 / _DISABLE1, page 809) as the card sent it, its seqNumber above every one removed
    before (SGP.22 v2.7 clause 3.5: "incremented"), <TBS_EUICC_NOTIF_SIG> (Annex B page 691) verified with PK.EUICC.ECDSA
    over those octets, euiccCertificate #CERT_EUICC_ECDSA and eumCertificate #CERT_EUM_ECDSA (Annex A.2, pages 673 and
    674): the NIST pair of the card, the credentials of the euiccCiPKIdToBeUsed of the download (SGP.22 v2.7 clause
    5.7.10, page 210)."""
    from cryptography import x509

    module = dl.v27()
    problems = sw_problem(step, sw)
    body = one_tlv(one_tlv(data, 0xBF2B) or b"", 0xA0)
    try:
        items = tlvs(body) if body is not None else None
    except ValueError:
        items = None
    if items is None:
        return problems + [f"{step}: {data[:24].hex().upper()} is not a notificationList"]
    if data != dl.tlv(0xBF2B, dl.tlv(0xA0, b"".join(whole for _, _, whole in items))):
        problems.append(f"{step}: the lengths of 'BF2B' and 'A0' are not DER")
    cert_euicc = (identity / "cert_euicc_nist.der").read_bytes()
    cert_eum = (identity / "cert_eum_nist.der").read_bytes()
    key = x509.load_der_x509_certificate(cert_euicc).public_key()
    names = {EVENT_DELETE: "Delete", EVENT_DISABLE: "Disable"}
    found: list[tuple] = []
    numbers: list[int] = []
    for tag, value, item in items:
        if tag != 0x30:
            problems.append(f"{step}: a pending {'Profile Installation Result' if tag == 0xBF37 else hex(tag)} where only otherSignedNotification is expected")
            continue
        try:
            parts = tlvs(value)
        except ValueError:
            problems.append(f"{step}: an otherSignedNotification that does not read")
            continue
        if [t for t, _, _ in parts] != [0xBF2F, 0x5F37, 0x30, 0x30]:
            problems.append(f"{step}: otherSignedNotification holds {[hex(t) for t, _, _ in parts]}, not tbsOtherNotification, "
                            "euiccNotificationSignature and two certificates")
            continue
        if item != dl.tlv(0x30, b"".join(whole for _, _, whole in parts)):
            problems.append(f"{step}: the length of an otherSignedNotification is not DER")
        tbs = parts[0][2]
        try:
            meta = module.decode("NotificationMetadata", tbs)
        except Exception:  # noqa: BLE001
            problems.append(f"{step}: tbsOtherNotification {tbs.hex().upper()} is no NotificationMetadata")
            continue
        event = meta.get("profileManagementOperation")
        iccid = meta.get("iccid")
        seq = meta.get("seqNumber")
        label = f"{names.get(event, event)} Notification of {iccid.hex().upper() if iccid else '(no iccid)'}"
        want_tbs = module.encode("NotificationMetadata", {"seqNumber": seq if isinstance(seq, int) else 0, "profileManagementOperation": event,
                                                           "notificationAddress": TEST_DP_ADDRESS1, "iccid": iccid or b""})
        if event not in names or tbs != want_tbs:
            problems.append(f"{step}: {label}: tbsOtherNotification {tbs.hex().upper()} is not "
                            f"{{seqNumber, profileManagementOperation, notificationAddress #TEST_DP_ADDRESS1, iccid}}")
        if not isinstance(seq, int) or seq <= after or seq in numbers:
            problems.append(f"{step}: {label}: seqNumber {seq}, not a new one above {after}")
        numbers.append(seq)
        if not dl.verifies(key, parts[1][1], tbs):
            problems.append(f"{step}: {label}: <TBS_EUICC_NOTIF_SIG> does not verify with PK.EUICC.ECDSA (NIST) over tbsOtherNotification")
        if parts[2][2] != cert_euicc or parts[3][2] != cert_eum:
            problems.append(f"{step}: {label}: the certificates are not the card's NIST #CERT_EUICC_ECDSA and #CERT_EUM_ECDSA")
        found.append((event, iccid))
    for wanted in required:
        if found.count(wanted) != 1:
            problems.append(f"{step}: {found.count(wanted)} {names[wanted[0]]} Notifications of {wanted[1].hex().upper()}, not one")
    for wanted in optional:
        if found.count(wanted) > 1:
            problems.append(f"{step}: {found.count(wanted)} {names[wanted[0]]} Notifications of {wanted[1].hex().upper()}, at most one")
    for item in found:
        if item not in list(required) + list(optional):
            problems.append(f"{step}: a {names.get(item[0], item[0])} Notification of {item[1].hex().upper() if item[1] else '(no iccid)'} not expected")
    return problems


# ---- 4.2.20 eUICCMemoryReset --------------------------------------------------------------------------------------

def case_4_2_20_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.eUICCMemoryReset (SGP.33-1 v1.2 clause 4.2.20.2, pages 60 to 62): sequences #01 Reset All
    Operational Profiles and #02 Reset Field Loaded Test Profiles (SGP.33-1's own), #03 Reset the Default SM-DP+ Address
    only (SGP.23 v1.14 4.2.24.2.1 #03, pages 280 and 281); #04 and #05 are FFS. The function is SGP.32 v1.3 clause 5.9.5
    ('BF64'). General initial conditions: PROFILE_OPERATIONAL1 installed and the Default SM-DP+ Address #TEST_DP_ADDRESS1
    set; each sequence's state is built by built(): the card emptied of the image's profile without the function under
    test, PROFILE_OPERATIONAL1 (and 3) installed by download (SGP.23 v1.14 Annex E pages 868 and 869, #METADATA_OP_PROF1
    page 733, #METADATA_OP_PROF3 page 737), EnableProfile / SetNickname / SetDefaultDpAddress, the Notifications removed
    where "No Notification is stored". Definitions: #GET_EUICC_INFO2, #EUICC_MEMORY_RESET_OP_PRO,
    #EUICC_MEMORY_RESET_DEF_SMDPADDRESS, #GET_EUICC_CONFIGURED_ADDRESSES (SGP.23 v1.14 page 801), #GET_PROFILES_INFO_ALL
    (page 802), #GET_RAT (page 803), #RETRIEVE_NOTIF_ALL (page 805), #NOTIF_METADATA_DELETE1 / _DISABLE1 (page 809),
    #PPRS_ALLOWED (page 811), #PROFILE_INFO1_DISABLED and #PROFILE_INFO3 (pages 811 and 812, with #NICKNAME3: the
    sequence is SGP.23's), #R_DEFAULT_RAT (page 818), #R_ES10a_GECA_DS / _DP_1 (page 819), #R_EUICC_MEMORY_RESET_OK
    (page 820), #R_RETRIEVE_NOTIF_DE1 (page 834), <FREE_MEM_OP_PROF_INSTALLED>, <FREE_MEMORY_NO_PROFILE> (Annex B page
    684), <TBS_EUICC_NOTIF_SIG> (page 691)."""
    from pySim.esim import rsp

    info2 = rsp.asn1.encode("GetEuiccInfo2Request", {})
    get_addresses = rsp.asn1.encode("EuiccConfiguredAddressesRequest", {})
    all_profiles = rsp.asn1.encode("ProfileInfoListRequest", {})
    delete1 = (EVENT_DELETE, ICCID[1])

    def seq01() -> list[str]:
        # PROFILE_OPERATIONAL1 Disabled, PROFILE_OPERATIONAL3 installed and Disabled, no Notification pending.
        fresh_card(ipad)
        _, after, problems = built(ipad, identity, "4.2.20.2.1/#01", [(1, "PROF1"), (3, "PROF1")], default_dp=TEST_DP_ADDRESS1)
        if problems:
            return problems
        problems = ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
        data, sw = ipad.store_data(info2)
        before = ext_free_nv("step 1", data, sw, problems)
        data, sw = ipad.store_data(memory_reset(*OP_PRO))
        problems += exact("step 2", "#R_EUICC_MEMORY_RESET_OK", data, sw, memory_reset_response(0))
        data, sw = ipad.store_data(all_profiles)
        problems += profiles_empty("step 3", data, sw)
        data, sw = ipad.store_data(retrieve_notif_all())
        # PROFILE_OPERATIONAL3 has no notification configuration (#METADATA_OP_PROF3): PROFILE_OPERATIONAL1's Delete alone.
        problems += notifications("step 4 #R_RETRIEVE_NOTIF_DE1", data, sw, identity, after, [delete1])
        data, sw = ipad.store_data(info2)
        later = ext_free_nv("step 5", data, sw, problems)
        if before is not None and later is not None and not before < later:
            problems.append(f"step 5: <FREE_MEM_OP_PROF_INSTALLED> {before} is not lower than <FREE_MEMORY_NO_PROFILE> {later}")
        data, sw = ipad.store_data(get_addresses)
        return problems + addresses("step 6", data, sw, TEST_DP_ADDRESS1)

    def seq02() -> list[str]:
        # PROFILE_OPERATIONAL1 Enabled, no Notification pending.
        fresh_card(ipad)
        _, after, problems = built(ipad, identity, "4.2.20.2.1/#02", [(1, "PROF1")], enable=1, default_dp=TEST_DP_ADDRESS1)
        if problems:
            return problems
        problems = ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
        data, sw = ipad.store_data(memory_reset(*OP_PRO))
        if data != memory_reset_response(0) or sw >> 8 != 0x91:
            problems.append(f"step 1: {data.hex().upper()} {sw:04X}, not #R_EUICC_MEMORY_RESET_OK {memory_reset_response(0).hex().upper()} with '91XX'")
        problems += refresh_uicc_reset("step 2", ipad, sw)
        problems += [f"step 3: {p}" for p in ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()]
        data, sw = ipad.store_data(retrieve_notif_all())
        # "NOTE: A Disable Notification for PROFILE_OPERATIONAL1 MAY be also present in the response."
        problems += notifications("step 4 #R_RETRIEVE_NOTIF_DE1", data, sw, identity, after, [delete1], [(EVENT_DISABLE, ICCID[1])])
        data, sw = ipad.store_data(rsp.asn1.encode("GetRatRequest", {}))
        problems += exact("step 5", "#R_DEFAULT_RAT", data, sw, default_rat())
        data, sw = ipad.store_data(all_profiles)
        return problems + profiles_empty("step 6", data, sw)

    def seq03() -> list[str]:
        # PROFILE_OPERATIONAL1 Disabled, PROFILE_OPERATIONAL3 installed, Disabled, with the Nickname #NICKNAME3.
        fresh_card(ipad)
        aids, _, problems = built(ipad, identity, "4.2.20.2.1/#03", [(1, "PROF1"), (3, "PROF1")], nickname=(3, NICKNAME3),
                                  default_dp=TEST_DP_ADDRESS1, clear=False)
        if problems:
            return problems
        problems = ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
        data, sw = ipad.store_data(memory_reset(*DEF_SMDPADDRESS))
        problems += sw_problem("step 1", sw)
        if data not in (memory_reset_response(0), memory_reset_response(1)):
            problems.append(f"step 1: {data.hex().upper()}, neither resetResult nothingToDelete nor ok")
        data, sw = ipad.store_data(all_profiles)
        problems += listed("step 2", "{#PROFILE_INFO1_DISABLED, #PROFILE_INFO3}", data, sw,
                           [profile_info(1, aids[1], 0), profile_info(3, aids[3], 0, NICKNAME3)])
        data, sw = ipad.store_data(get_addresses)
        return problems + addresses("step 3", data, sw, None)

    return run_sequences({"#01": seq01, "#02": seq02, "#03": seq03})


# ---- MTD_SEND_SMS_PP (SGP.23 v1.14 Annex C pages 702 and 703) ------------------------------------------------------

# SGP.23 v1.14 Annex D.4 (page 837): GET_MNO_SD, GET STATUS of the ISD with the AID '4F 00'.
GET_MNO_SD = bytes.fromhex("80F28002024F0000")
# Annex A (page 665): #MNO_SCP80_AUTH_KEY; Annex B (page 685): <MNO_SCP80_COUNTER>, initially 1.
MNO_SCP80_AUTH_KEY = bytes.fromhex("112233445566778899AABBCCDDEEFF10")
MNO_SD_TAR = bytes.fromhex("B20100")
# The method's Address and TP-Originating-Address octets name numbers; the test identifiers of tests/ota_reference.py
# (fictional NANP numbers) are taken for them: test identifiers only; the card reads neither for an SMS-PP download.
SMS_ADDRESS = bytes.fromhex("9151551099")
SMS_ORIGINATING = bytes.fromhex("08915155" "1000")


def des3_checksum(key: bytes, data: bytes) -> bytes:
    """The cryptographic checksum of TS 102 225 v18 clause 5.1.3.1 (page 15): triple DES in outer-CBC mode with two keys,
    initial chaining value zero, padding '00' octets that are not sent; the last block of the CBC. Held to pySim's
    OtaAlgoAuthDES3 (pySim.ota) on the first use."""
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    from cryptography.hazmat.primitives.ciphers import Cipher, modes

    padded = data + bytes(-len(data) % 8)
    encryptor = Cipher(TripleDES(key), modes.CBC(bytes(8))).encryptor()
    return (encryptor.update(padded) + encryptor.finalize())[-8:]


def sms_pp(apdus: list[bytes], counter: int) -> bytes:
    """MTD_SEND_SMS_PP(paramApdusList): ENVELOPE (SMS-PP download) 'D1' with device identities '83 81', an address, the
    SMS-DELIVER TPDU (PID '7F', DCS 'F6', UDH '02 70 00'), the command packet: CPL, CHL, SPI '12 21' (CC, counter higher,
    PoR by SMS-SUBMIT), KIc '00', KID '15' (triple DES, key set 1), TAR 'B2 01 00', <MNO_SCP80_COUNTER>, PCNTR '00', the
    CC over CPL to the end of the data (TS 31.115 v19 clause 4.2, page 10: "the Length of the Command Packet and the Length
    of the Command Header shall be included") and the expanded script 'AA' { '22' <APDU> ... } (SGP.23 v1.14 page 703).
    The TPDU and the envelope are those of tests/ota_reference.py's deliver_tpdu and envelope (comprehension flags clear),
    but for the SMS TPDU tag, '0B' as the method writes it."""
    from osmocom.tlv import bertlv_encode_len

    script = b"".join(b"\x22" + bertlv_encode_len(len(a)) + a for a in apdus)
    script = b"\xAA" + bertlv_encode_len(len(script)) + script
    header = bytes.fromhex("1221") + b"\x00" + b"\x15" + MNO_SD_TAR + counter.to_bytes(5, "big") + b"\x00"
    chl = len(header) + 8
    cpl = 1 + chl + len(script)
    lengths = cpl.to_bytes(2, "big") + bytes([chl])
    cc = des3_checksum(MNO_SCP80_AUTH_KEY, lengths + header + script)
    from pySim.ota import OtaKeyset

    if OtaKeyset("triple_des_cbc2", 1, MNO_SCP80_AUTH_KEY, "triple_des_cbc2", 1, MNO_SCP80_AUTH_KEY).auth.sign(lengths + header + script) != cc:
        raise RuntimeError("the triple DES checksum is not pySim's")
    user_data = bytes.fromhex("027000") + lengths + header + cc + script
    tpdu = (b"\x44" + SMS_ORIGINATING[:1] + SMS_ORIGINATING[1:] + b"\x7F\xF6" + bytes.fromhex("71301241557440") + bytes([len(user_data)]) + user_data)
    body = bytes.fromhex("02028381") + b"\x06" + bytes([len(SMS_ADDRESS)]) + SMS_ADDRESS + b"\x0B" + bertlv_encode_len(len(tpdu)) + tpdu
    envelope = b"\xD1" + bertlv_encode_len(len(body)) + body
    if len(user_data) > 140:
        raise RuntimeError(f"a command packet of {len(user_data)} octets needs concatenation")
    return bytes([0x80, 0xC2, 0x00, 0x00, len(envelope)]) + envelope


def case_4_2_20_2_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.eUICCMemoryReset_ErrorCases, sequence #01 (catBusy supported, C3007; SGP.33-1 v1.2 clause
    4.2.20.2, page 63): SGP.23 v1.14 4.2.24.2.2 #01 (page 284). Initial conditions built by built(): PROFILE_OPERATIONAL1
    installed and Enabled, PROFILE_OPERATIONAL2 installed and Disabled (Annex E pages 868 and 869). IC3
    MTD_SEND_SMS_PP([GET_MNO_SD]) (Annex C pages 702 and 703, sms_pp(); GET_MNO_SD of Annex D.4 page 837) to the MNO-SD of
    PROFILE_OPERATIONAL1 with #MNO_SCP80_AUTH_KEY: '91XX'; IC4 no FETCH; step 1 #EUICC_MEMORY_RESET_OP_PRO answered
    resetResult catBusy (SGP.32 v1.3 clause 5.9.5: catBusy(5)) with '9000' or '91XX'; step 2 FETCH: the PoR by SMS with
    response status '00' PoR OK; step 3 TERMINAL RESPONSE '9000'; step 4 #GET_PROFILES_INFO_ALL answered {#PROFILE_INFO1,
    #PROFILE_INFO2} (SGP.23 v1.14 pages 811 and 812).

    The command packet is protected with triple DES (KID '15'), which this card does not offer: TS 102 225 v19 clause
    5.1.3.1 (page 15) keeps the coding "reserved for backwards compatibility with pre Release 18", and the card's choice
    173 takes AES alone (core/src/ota.c). The sequence is sent as the pages write it; what the card answers to IC3 is
    named in the WAITING problem, and the steps after it are not judged."""
    def seq01() -> list[str]:
        fresh_card(ipad)
        aids, _, problems = built(ipad, identity, "4.2.20.2.2/#01", [(1, "PROF1"), (2, "PROF1")], enable=1)
        if problems:
            return problems
        problems = ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
        data, sw = ipad.card.send(sms_pp([GET_MNO_SD], 1))
        if sw >> 8 == 0x91:
            # IC4: no FETCH. Step 1.
            answer, sw1 = ipad.store_data(memory_reset(*OP_PRO))
            want = sgp32()["EuiccMemoryResetResponse"].encode({"resetResult": 5})
            if answer != want or not (sw1 == 0x9000 or sw1 >> 8 == 0x91):
                problems.append(f"step 1: {answer.hex().upper()} {sw1:04X}, not resetResult catBusy {want.hex().upper()} with '9000' or '91XX'")
            return problems + [f"steps 2 to 4 not transcribed: IC3 was answered {sw:04X}, a proactive session the test did not expect from "
                               "a card that refuses triple DES (core/src/ota.c); transcribe steps 2 to 4 before this sequence is judged"]
        # Not WAITING: SGP.23 v1.14's MTD_SEND_SMS_PP (Annex C, page 702) protects with triple DES, which this
        # card never takes ("AES only"); tests/conformance/sgp33_v1.2_sequences.tsv records it as a finding.
        return problems + [f"IC3 MTD_SEND_SMS_PP([GET_MNO_SD]) protects the command packet with triple DES (KID '15'); measured: the card "
                           f"answered {sw:04X} {data.hex().upper() or 'with no data'}, not '91XX', so no proactive session is open for steps 1 "
                           "to 4. Read in the code: core/src/ota.c takes AES alone (TS 102 225 v19 clause 5.1.3.1 keeps triple DES "
                           "for pre Release 18) and discards the packet with no Response Packet (TS 31.115 v19 clause 4.2). The '9000' alone "
                           "does not say which check refused it"]

    return run_sequences({"#01": seq01})


def case_4_2_20_2_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.eUICCMemoryReset_ErrorCases, sequences other than #01 (SGP.33-1 v1.2 clause 4.2.20.2, page 63):
    #02 Error: Nothing to delete, SGP.23 v1.14 4.2.24.2.2 #02 (pages 284 and 285), with the tag of SGP.32 v1.3 clause
    5.9.5 ('BF64'): #EUICC_MEMORY_RESET_OP_PRO (page 801) answered resetResult nothingToDelete, SW '9000'. #03 to #05
    are FFS. The initial condition (no Profile loaded) is built by DisableProfile and DeleteProfile of the image's
    profile, and checked by GetProfilesInfo before IC1."""
    fresh_card(ipad)
    problems = emptied(ipad)
    problems += ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
    data, sw = ipad.store_data(memory_reset(*OP_PRO))
    return {"#02": problems + exact("step 1", "resetResult nothingToDelete", data, sw, memory_reset_response(1))}


# ---- 4.2.22 GetRAT ---------------------------------------------------------------------------------------------------

def ppar(ids: tuple, operators: list[dict], flags: tuple) -> dict:
    return {"pprIds": ids, "allowedOperators": operators, "pprFlags": flags}


def rat_with_other_rules() -> list[dict]:
    """#R_RAT_WITH_OTHER_RULES (SGP.23 v1.14 page 832): rat { #PPR1_WITH_OWNER_GID, #PPR1_WITHOUT_GID,
    #PPR2_WITHOUT_CONSENT, #PPRS_ALLOWED } (page 811), the table of SGP.33-1 v1.2 Annex G.1.5 (page 192), in that order.
    PprIds and PprFlags (SGP.22 v2.7 clause 2.9.2): ppr1(1), ppr2(2), consentRequired(0), DER without trailing 0 bits."""
    return [ppar((b"\x40", 2), [{"mccMnc": dl.MCC_MNC2, "gid1": dl.GID1, "gid2": dl.GID2}], (b"\x80", 1)),
            ppar((b"\x40", 2), [{"mccMnc": dl.MCC_MNC4}], (b"\x80", 1)),
            ppar((b"\x20", 3), [{"mccMnc": bytes.fromhex("92EEEE"), "gid1": b"", "gid2": b""}], (b"", 0)),
            ppar((b"\x60", 3), [{"mccMnc": bytes.fromhex("EEEEEE"), "gid1": b"", "gid2": b""}], (b"\x80", 1))]


def rat_table(rules: list[dict]) -> bytes:
    """The RAT as the card is made with it (sgp33_lib.card_image's rat): the content of rat [0] of a GetRatResponse."""
    from osmocom.tlv import bertlv_parse_len, bertlv_parse_tag
    from pySim.esim import rsp

    whole = rsp.asn1.encode("GetRatResponse", {"rat": rules})
    _, rest = bertlv_parse_tag(whole)
    _, inner = bertlv_parse_len(rest)
    _, rest = bertlv_parse_tag(inner)
    length, table = bertlv_parse_len(rest)
    if inner[:1] != b"\xa0" or len(table) != length:
        raise RuntimeError(f"GetRatResponse {whole.hex().upper()} is not the shape the test expects")
    return table


def rat_card(ipad, identity: pathlib.Path, table: bytes):
    """A card of its own made with another RAT (SGP.33-1 v1.2 Annex G.1.5): the image tool beside the host
    (sgp33_lib.card_image in a folder of its own next to the case's identity), and an S_IPAd on it. A card with a
    with_rat() of its own (a recording or replaying card) gives it instead. The S_IPAd, the new card's identity."""
    if hasattr(ipad.card, "with_rat"):
        card, new_identity = ipad.card.with_rat(table)
    else:
        import tca_card

        host = ipad.card.process.args[0]
        work = identity.parent / "rat-g.1.5"
        flash, new_identity = sgp33_lib.card_image(str(pathlib.Path(host).with_name("urdos-mkimage")), work, rat=table)
        copy = work / "card-rat.flash"
        shutil.copy(flash, copy)
        card = tca_card.OfflineCard(host, str(copy))
    other = sgp33_lib.Ipad.__new__(sgp33_lib.Ipad)
    other.card = card
    other.channel = 0
    return other, new_identity


def case_4_2_22_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.GetRAT (SGP.33-1 v1.2 clause 4.2.22.2, page 64): sequences #01 Get Default RAT and #02 With
    additional PPARs of SGP.23 v1.14 4.2.27.2.1 (pages 290 and 291). #GET_RAT (page 803), #R_DEFAULT_RAT (page 818) with
    #PPRS_ALLOWED (page 811): the RAT of SGP.33-1 v1.2 Annex G.1.4 (page 192); #01 on the card emptied of its profile
    (Annex G.1.1, emptied()). #02 on a card made with Annex G.1.5's RAT (rat_card()), emptied ("There is no Profile
    installed"): step 1 #R_RAT_WITH_OTHER_RULES "with exact same structure and order" (page 832); step 2 PROFILE_OPERATIONAL4
    installed (#METADATA_OP_PROF4, page 738: ppr1, owner #MCC_MNC4: #PPR1_WITHOUT_GID's), a successResult; step 3
    PROFILE_OPERATIONAL4 deleted (DeleteProfile of SGP.22 v2.7 clause 5.7.18 in a session that declares '83', answered
    deleteResult ok, then no Profile left: under TERMINAL_CAPABILITY_IPAd alone ES10c answers '69 85', and the step names
    the deletion of one Profile, not an eUICC Memory Reset); step 4 PROFILE_OPERATIONAL3 installed (#METADATA_OP_PROF3,
    page 737: ppr2, owner #MCC_MNC2: #PPR2_WITHOUT_CONSENT's), a successResult."""
    from pySim.esim import rsp

    def seq01() -> list[str]:
        fresh_card(ipad)
        problems = emptied(ipad)
        problems += ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
        data, sw = ipad.store_data(rsp.asn1.encode("GetRatRequest", {}))
        return problems + exact("step 1", "#R_DEFAULT_RAT", data, sw, default_rat())

    def seq02() -> list[str]:
        other, new_identity = rat_card(ipad, identity, rat_table(rat_with_other_rules()))
        try:
            problems = emptied(other)
            if problems:
                return problems
            problems = other.initialization_sequence() + other.open_channel_and_select_isdr()
            data, sw = other.store_data(rsp.asn1.encode("GetRatRequest", {}))
            problems += exact("step 1", "#R_RAT_WITH_OTHER_RULES", data, sw, rsp.asn1.encode("GetRatResponse", {"rat": rat_with_other_rules()}))
            aid4, more = dl.install(other, new_identity, 4, "4.2.22.2.1/#02/PROFILE_OPERATIONAL4", step="step 2")
            problems += more
            if more:
                return problems
            problems += setup(other, setup_requests_delete(aid4) + [
                ("GetProfilesInfo (PROFILE_OPERATIONAL4 gone)", info_request(searchCriteria=("iccid", ICCID[4])),
                 rsp.asn1.encode("ProfileInfoListResponse", ("profileInfoListOk", [])))])
            problems = [p.replace("setup:", "step 3:") for p in problems]
            problems += [f"step 4: {p}" for p in other.initialization_sequence() + other.open_channel_and_select_isdr()]
            _, more = dl.install(other, new_identity, 3, "4.2.22.2.1/#02/PROFILE_OPERATIONAL3", step="step 4")
            return problems + more
        finally:
            other.close()

    return run_sequences({"#01": seq01, "#02": seq02})


# ---- 4.2.23 GetProfilesInfo ------------------------------------------------------------------------------------------

def case_4_2_23_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.GetProfilesInfo (SGP.33-1 v1.2 clause 4.2.23.2, pages 65 to 72, its own sequences; #07 VOID).
    General initial conditions, built once by built() and given back to each sequence (kept() / back()):
    PROFILE_OPERATIONAL1, 2 and 3 installed by download (SGP.23 v1.14 Annex E pages 868 and 869; #METADATA_OP_PROF1 page
    733, _PROF2 page 735, _PROF3 page 737), PROFILE_OPERATIONAL1 Enabled. PROFILE_OPERATIONAL1 is downloaded with
    #CONF_ISDP_PROF1 (#12's condition: dpProprietaryData #SMDP_PROP_DATA1, page 836), 2 and 3 with #CONF_ISDP_EMPTY, so that
    #12's other entries are known (no dpProprietaryData). #26: no Profile (emptied()).

    Requests: #GET_PROFILES_INFO_ALL, _TAGLIST2 and _OPTAGLIST2 of SGP.33-1 v1.2 Annex D.1.1 (page 174); the others as
    SGP.23 v1.14 Annex D.3.1 defines them (pages 802 and 803); MTD_GET_PROFILE_INFO (SGP.33-1 v1.2 Annex C.1 page 170).
    Responses: #PROFILE_INFO1 to 3 and #PROFILES_INFO_TAGLIST2 of SGP.33-1 v1.2 Annex D.1.2 (pages 179 to 182: no
    Nickname, the case sets none), the others of SGP.23 v1.14 Annex D.3.2 (pages 812 to 814): #OWNER_OP_PROF1 / _2 (Annex
    A page 666), the icons of Annex H. <ISD_P_AID1> to 3 are dynamic content (Annex B page 684), each from its Profile
    Installation Result. #ICCID_OP_PROF1 and 3 are Annex A's (page 663)."""
    import traceback

    out: dict[str, list[str]] = {}
    try:
        fresh_card(ipad)
        aids, _, problems = built(ipad, identity, "4.2.23.2.1", [(1, "PROF1"), (2, "EMPTY"), (3, "EMPTY")], enable=1)
        ready = not problems
        state = kept(ipad) if ready else None
    except Exception as error:  # noqa: BLE001  (a test fault or a card answer nothing reads: each sequence's setup problem)
        aids, ready, state = {}, False, None
        problems = [f"exception {type(error).__name__}: {error} at line {traceback.extract_tb(error.__traceback__)[-1].lineno}"]
    a = aids
    operational = ("profileClass", 2)

    def pi(n: int) -> dict:
        return profile_info(n, a[n], 1 if n == 1 else 0)

    def states(*members) -> list[dict]:
        return [{m: v(n) for m, v in members} for n in (1, 2, 3)]

    state_of = ("profileState", lambda n: 1 if n == 1 else 0)
    icon_pair = [("iconType", lambda n: 1), ("icon", icon_of)]
    sequences = {
        "#01": ("#GET_PROFILES_INFO_ALL", info_request(), "{#PROFILE_INFO1, #PROFILE_INFO2, #PROFILE_INFO3}", lambda: [pi(1), pi(2), pi(3)]),
        "#02": ("MTD_GET_PROFILE_INFO(#ICCID_OP_PROF1, NO_PARAM)", info_request(searchCriteria=("iccid", ICCID[1])), "{#PROFILE_INFO1}",
                lambda: [pi(1)]),
        "#03": ("MTD_GET_PROFILE_INFO(NO_PARAM, <ISD_P_AID1>)", None, "{#PROFILE_INFO1}", lambda: [pi(1)]),
        "#04": ("#GET_PROFILES_INFO_PROFCLASS", info_request(searchCriteria=operational), "{#PROFILE_INFO1, #PROFILE_INFO2, #PROFILE_INFO3}",
                lambda: [pi(1), pi(2), pi(3)]),
        "#05": ("#GET_PROFILES_INFO_TAGLIST_ICCID", info_request(tagList=bytes.fromhex("5A")), "#PROFILES_INFO_TAGLIST_ICCID",
                lambda: states(("iccid", ICCID.get))),
        "#06": ("#GET_PROFILES_INFO_TAGLIST_ISDPAID", info_request(tagList=bytes.fromhex("4F")), "#PROFILES_INFO_TAGLIST_ISDPAID",
                lambda: states(("isdpAid", a.get))),
        "#08": ("#GET_PROFILES_INFO_TAGLIST_SP_NAME", info_request(tagList=bytes.fromhex("91")), "#PROFILES_INFO_TAGLIST_SP_NAME",
                lambda: states(("serviceProviderName", SP_NAME.get))),
        "#09": ("#GET_PROFILES_INFO_TAGLIST_PROFILE_NAME", info_request(tagList=bytes.fromhex("92")), "#PROFILES_INFO_TAGLIST_PROFILE_NAME",
                lambda: states(("profileName", PROFILE_NAME.get))),
        "#10": ("#GET_PROFILES_INFO_TAGLIST_ICON", info_request(tagList=bytes.fromhex("94")), "#PROFILES_INFO_TAGLIST_ICON",
                lambda: states(("icon", icon_of))),
        # #PROFILES_INFO_TAGLIST_PROFILE_OWNER: #OWNER_OP_PROF1, #OWNER_OP_PROF2 and #OWNER_OP_PROF2 (#METADATA_OP_PROF3's owner).
        "#11": ("#GET_PROFILES_INFO_TAGLIST_PROFILE_OWNER", info_request(tagList=bytes.fromhex("B7")), "#PROFILES_INFO_TAGLIST_PROFILE_OWNER",
                lambda: states(("profileOwner", lambda n: OWNER[1 if n == 1 else 2]))),
        # "... #PROFILES_INFO_TAGLIST_SMDP_PROP_DATA ...": PROFILE_OPERATIONAL1's {dpProprietaryData #SMDP_PROP_DATA1}; the two
        # profiles downloaded with #CONF_ISDP_EMPTY have none, so their ProfileInfo is empty (SGP.22 v2.7 clause 5.7.15:
        # "the data object SHALL simply be omitted").
        "#12": ("#GET_PROFILES_INFO_TAGLIST_SMDP_PROP_DATA", info_request(tagList=bytes.fromhex("B8")), "{#PROFILES_INFO_TAGLIST_SMDP_PROP_DATA, {}, {}}",
                lambda: [{"dpProprietaryData": {"dpOid": dl.S_SM_DP_OID}}, {}, {}]),
        "#13": ("#GET_PROFILES_INFO_TAGLIST1", info_request(tagList=bytes.fromhex("5A9F70")), "#PROFILES_INFO_TAGLIST1",
                lambda: states(("iccid", ICCID.get), state_of)),
        "#14": ("#GET_PROFILES_INFO_TAGLIST2 (SGP.33-1)", info_request(tagList=bytes.fromhex("9F70")), "#PROFILES_INFO_TAGLIST2 (SGP.33-1)",
                lambda: states(state_of)),
        "#15": ("#GET_PROFILES_INFO_TAGLIST3", info_request(tagList=bytes.fromhex("9493")), "#PROFILES_INFO_TAGLIST3", lambda: states(*icon_pair)),
        "#16": ("#GET_PROFILES_INFO_TAGLIST4", info_request(tagList=bytes.fromhex("949F70")), "#PROFILES_INFO_TAGLIST4",
                lambda: states(state_of, ("icon", icon_of))),
        "#17": ("#GET_PROFILES_INFO_OPTAGLIST1", info_request(searchCriteria=operational, tagList=bytes.fromhex("5A9F70")), "#PROFILES_INFO_TAGLIST1",
                lambda: states(("iccid", ICCID.get), state_of)),
        "#18": ("#GET_PROFILES_INFO_OPTAGLIST2 (SGP.33-1)", info_request(searchCriteria=operational, tagList=bytes.fromhex("9F70")),
                "#PROFILES_INFO_TAGLIST2 (SGP.33-1)", lambda: states(state_of)),
        "#19": ("#GET_PROFILES_INFO_OPTAGLIST3", info_request(searchCriteria=operational, tagList=bytes.fromhex("9493")), "#PROFILES_INFO_TAGLIST3",
                lambda: states(*icon_pair)),
        "#20": ("#GET_PROFILES_INFO_OPTAGLIST4", info_request(searchCriteria=operational, tagList=bytes.fromhex("949F70")), "#PROFILES_INFO_TAGLIST4",
                lambda: states(state_of, ("icon", icon_of))),
        "#21": ("#GET_PROFILES_INFO_ICCID_TAGLIST1", info_request(searchCriteria=("iccid", ICCID[1]), tagList=bytes.fromhex("9F70")),
                "#PROFILES_INFO_ICCID_TAGLIST1", lambda: [{"profileState": 1}]),
        "#22": ("#GET_PROFILES_INFO_ICCID_TAGLIST2", info_request(searchCriteria=("iccid", ICCID[1]), tagList=bytes.fromhex("93")),
                "#PROFILES_INFO_ICCID_TAGLIST2", lambda: [{"iconType": 1}]),
        "#23": ("#GET_PROFILES_INFO_ICCID_TAGLIST3", info_request(searchCriteria=("iccid", ICCID[1]), tagList=bytes.fromhex("95")),
                "#PROFILES_INFO_ICCID_TAGLIST3", lambda: [{"profileClass": 2}]),
        # notificationConfigurationInfo from #METADATA_OP_PROF1: all four events to #TEST_DP_ADDRESS1.
        "#24": ("#GET_PROFILES_INFO_ICCID_TAGLIST4", info_request(searchCriteria=("iccid", ICCID[1]), tagList=bytes.fromhex("B6")),
                "#PROFILES_INFO_ICCID_TAGLIST4", lambda: [{"notificationConfigurationInfo": [{"profileManagementOperation": dl.ALL_EVENTS,
                                                                                               "notificationAddress": TEST_DP_ADDRESS1}]}]),
        # profilePolicyRules from #METADATA_OP_PROF3: { ppr2 }.
        "#25": ("#GET_PROFILES_INFO_ICCID_TAGLIST5", info_request(searchCriteria=("iccid", ICCID[3]), tagList=bytes.fromhex("99")),
                "#PROFILES_INFO_ICCID_TAGLIST5", lambda: [{"profilePolicyRules": dl.PPR2}]),
    }

    def general(name: str, request: bytes | None, answer: str, expected):
        def sequence() -> list[str]:
            if not ready:
                return [f"setup: {p}" for p in problems]
            back(ipad, state)
            more = ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
            data, sw = ipad.store_data(request if request is not None else info_request(searchCriteria=("isdpAid", a[1])))
            return more + listed(f"step 1 {name}", answer, data, sw, expected())
        return sequence

    def seq26() -> list[str]:
        # "No Profile is loaded on the eUICC (this condition overrides the general initial condition)".
        fresh_card(ipad)
        more = emptied(ipad)
        more += ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
        data, sw = ipad.store_data(info_request())
        return more + profiles_empty("step 1", data, sw)

    runs = {sequence: general(*spec) for sequence, spec in sequences.items()}
    runs["#26"] = seq26
    out.update(run_sequences(runs))
    return dict(sorted(out.items()))


def ci_curves() -> dict[bytes, str]:
    """The subject key identifier of each SGP.26 Variant O CI certificate (#CERT_CI_ECDSA, SGP.33-1 v1.2 Annex A.2,
    page 150) and its curve."""
    from cryptography import x509

    out = {}
    for curve in ("NIST", "BRP"):
        ci = x509.load_der_x509_certificate((sgp33_lib.VARIANT / f"CI/CERT_CI_SIG_{curve}.der").read_bytes())
        out[ci.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest] = curve
    return out


def all_sgp26_ci_ids() -> set[bytes]:
    """The subject key identifiers of every CI certificate of the SGP.26 bundle (every variant, sub-CAs included)."""
    from cryptography import x509

    ids = set()
    for path in sgp33_lib.SGP26.rglob("*.der"):
        if "CI" not in path.name:
            continue
        try:
            with warnings.catch_warnings():
                # Some certificates of the bundle carry a serial number RFC 5280 disallows; their key identifier stands.
                warnings.simplefilter("ignore")
                cert = x509.load_der_x509_certificate(path.read_bytes())
            ids.add(cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest)
        except (ValueError, x509.ExtensionNotFound):
            continue
    return ids


def implicit(tag: int, certificate: bytes) -> bytes:
    """A Certificate under an implicit context tag: the SEQUENCE '30' replaced by the tag, length and value kept
    (SGP.32 v1.3's module is AUTOMATIC TAGS; [5] and [6] of GetCertsResponse are implicit)."""
    return bytes([tag]) + certificate[1:]


def certs_response(eum: bytes, euicc: bytes) -> bytes:
    """GetCertsResponse ::= [86] CHOICE { certs SEQUENCE { eumCertificate [5], euiccCertificate [6] } }: 'BF56', the
    choice's alternative [0] 'A0', 'A5' and 'A6' (SGP.32 v1.3 clause 5.9.10, page 133), built from the module's text."""
    from osmocom.tlv import bertlv_encode_len

    body = implicit(0xA5, eum) + implicit(0xA6, euicc)
    certs = b"\xA0" + bertlv_encode_len(len(body)) + body
    return b"\xBF\x56" + bertlv_encode_len(len(certs)) + certs


def certs_checks(step: str, data: bytes, sw: int, curve: str, identity: pathlib.Path) -> list[str]:
    """#GET_CERTS_RES_OK (SGP.33-1 v1.2 Annex D.1.2, page 178): certs { eumCertificate #CERT_EUM_SIG, euiccCertificate
    #CERT_EUICC_SIG } of the CI's curve, the octets exactly; then the two Verify lines of the step: PK_EUM_SIG on the
    curve of <PK_CI_SIG>, PK_EUICC_SIG on the curve of PK_EUM_SIG; and the chain, each certificate's signature verified
    with its issuer's key (EUM with #PK_CI_ECDSA, eUICC with PK_EUM_SIG). #CERT_EUM_SIG is SGP.26's
    CERT_EUM_SIG_<curve>; #CERT_EUICC_SIG is the card's own certificate of that curve, as its identity was packed (an
    IUT setting)."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec

    names = {"NIST": "secp256r1", "BRP": "brainpoolP256r1"}
    eum_file = (sgp33_lib.VARIANT / f"EUM/CERT_EUM_SIG_{curve}.der").read_bytes()
    euicc_file = (identity / f"cert_euicc_{curve.lower()}.der").read_bytes()
    problems = sw_problem(step, sw)
    want = certs_response(eum_file, euicc_file)
    if data != want:
        problems.append(f"{step}: the answer is not #GET_CERTS_RES_OK with CERT_EUM_SIG_{curve} and the card's CERT_EUICC_SIG_{curve} "
                        f"({len(data)} octets, {len(want)} expected)")
    # The certificates as the card sent them, by TLV walk, for the curves and the signatures.
    try:
        choice = one_tlv(one_tlv(data, 0xBF56) or b"", 0xA0)
        parts = tlvs(choice) if choice is not None else []
    except ValueError:
        parts = []
    if [t for t, _, _ in parts] != [0xA5, 0xA6]:
        return problems + [f"{step}: no certs {{'A5', 'A6'}} in {data[:16].hex().upper()}..."]
    try:
        eum = x509.load_der_x509_certificate(b"\x30" + parts[0][2][1:])
        euicc = x509.load_der_x509_certificate(b"\x30" + parts[1][2][1:])
        ci = x509.load_der_x509_certificate((sgp33_lib.VARIANT / f"CI/CERT_CI_SIG_{curve}.der").read_bytes())
    except ValueError as error:
        return problems + [f"{step}: a certificate does not parse: {error}"]
    eum_curve = getattr(eum.public_key(), "curve", None)
    euicc_curve = getattr(euicc.public_key(), "curve", None)
    if eum_curve is None or eum_curve.name != names[curve]:
        problems.append(f"{step}: PK_EUM_SIG is not on the curve of <PK_CI_SIG> ({names[curve]})")
    if euicc_curve is None or eum_curve is None or euicc_curve.name != eum_curve.name:
        problems.append(f"{step}: PK_EUICC_SIG is not on the curve of PK_EUM_SIG")
    for subject, issuer, what in ((eum, ci, "CERT_EUM_SIG by PK_CI_ECDSA"), (euicc, eum, "CERT_EUICC_SIG by PK_EUM_SIG")):
        try:
            issuer.public_key().verify(subject.signature, subject.tbs_certificate_bytes, ec.ECDSA(subject.signature_hash_algorithm))
        except Exception as error:  # noqa: BLE001  (an invalid signature or key, whatever the library raises)
            problems.append(f"{step}: the signature of {what} does not verify: {type(error).__name__}")
    return problems


def info1_first_signing(step: str, data: bytes, sw: int, problems: list[str]) -> bytes | None:
    """#R_EUICC_INFO1 (SGP.33-1 v1.2 Annex D.1.2, page 183): EUICCInfo1 { svn, euiccCiPKIdListForVerification,
    euiccCiPKIdListForSigning }, the DER of those three alone; the first entry of the signing list as <PK_CI_SIG>. It
    has to be an SGP.26 CI, so that its curve is known."""
    from pySim.esim import rsp

    problems += sw_problem(step, sw)
    try:
        info1 = rsp.asn1.decode("EUICCInfo1", data)
    except Exception:  # noqa: BLE001
        problems.append(f"{step}: {data.hex().upper()} is no EUICCInfo1")
        return None
    if set(info1) != {"svn", "euiccCiPKIdListForVerification", "euiccCiPKIdListForSigning"} or rsp.asn1.encode("EUICCInfo1", info1) != data:
        problems.append(f"{step}: {data.hex().upper()} is not #R_EUICC_INFO1 (svn and the two lists, DER)")
    signing = info1.get("euiccCiPKIdListForSigning") or []
    if not signing:
        problems.append(f"{step}: euiccCiPKIdListForSigning is empty")
        return None
    if signing[0] not in ci_curves():
        problems.append(f"{step}: <PK_CI_SIG> {signing[0].hex().upper()} is no SGP.26 Variant O CI")
        return None
    return signing[0]


EIM_WAITING = (f"{WAIT}general initial condition: S_eIM with #EIM_CONFIG_DATA1 configured (SGP.33-1 v1.2 Annex A page 147) needs "
               "AddInitialEim, which this function does not send; the steps ran without it")


def case_4_2_26_2_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.GetCertificates (SGP.33-1 v1.2 clause 4.2.26.2, pages 77 and 78): #01 euiccCiPKId not set and
    #02 with euiccCiPKId set (<PK_CI_SIG>), the function of SGP.32 v1.3 clause 5.9.10 ('BF56'). #GET_EUICC_INFO1
    (Annex D.1.1, page 174), #R_EUICC_INFO1 (page 183), MTD_GET_CERTS_REQUEST (Annex C.1, page 169), #GET_CERTS_RES_OK
    (page 178), #CERT_EUM_SIG / #CERT_EUICC_SIG as in Annex A.2 (page 150). General initial condition (an eIM
    configured) waits for AddInitialEim; the card is emptied of its profile first (Annex G.1.1, emptied())."""
    out = {}
    for sequence, with_id in (("#01", False), ("#02", True)):
        fresh_card(ipad)
        problems = emptied(ipad)
        problems += ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
        data, sw = ipad.store_data(_info1_request())
        pk_ci_sig = info1_first_signing("step 1", data, sw, problems)
        if pk_ci_sig is None:
            out[sequence] = problems + [EIM_WAITING]
            continue
        request = sgp32()["GetCertsRequest"].encode({"euiccCiPKId": pk_ci_sig} if with_id else {})
        data, sw = ipad.store_data(request)
        out[sequence] = problems + certs_checks("step 2", data, sw, ci_curves()[pk_ci_sig], identity) + [EIM_WAITING]
    return out


def _info1_request() -> bytes:
    from pySim.esim import rsp

    return rsp.asn1.encode("GetEuiccInfo1Request", {})


def case_4_2_26_2_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.GetCertificates_ErrorCases, #01 Invalid CI PKid (SGP.33-1 v1.2 clause 4.2.26.2, page 79):
    MTD_GET_CERTS_REQUEST(#CI_PKI_RANDOM) (Annex C.1 page 169; #CI_PKI_RANDOM of Annex B page 152: a random subject key
    identifier of the length of SGP.26's, different from every CI of SGP.26) answered #GET_CERTS_ERR_UNKNOWN_CI
    (page 178): getCertsError invalidCiPKId (1, SGP.32 v1.3 clause 5.9.10), SW '9000'. General initial condition as in
    case_4_2_26_2_1."""
    known = all_sgp26_ci_ids()
    random_id = os.urandom(20)
    while random_id in known:
        random_id = os.urandom(20)
    fresh_card(ipad)
    problems = emptied(ipad)
    problems += ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
    data, sw = ipad.store_data(sgp32()["GetCertsRequest"].encode({"euiccCiPKId": random_id}))
    want = sgp32()["GetCertsResponse"].encode(("getCertsError", 1))
    return {"#01": problems + exact("step 1", "#GET_CERTS_ERR_UNKNOWN_CI", data, sw, want) + [EIM_WAITING]}


# GetCertificates (4.2.26.2.1 and .2) with its general initial condition, an S_eIM configured, is tests/test_sgp33_g75.py's
# with the card's AddInitialEim; case_4_2_26_2_1 and case_4_2_26_2_2 above are kept for their helpers.
CASES = [case_4_2_1_2_1, case_4_2_8_2_1, case_4_2_9_2_1, case_4_2_20_2_1, case_4_2_20_2_2_1, case_4_2_20_2_2_2, case_4_2_22_2_1,
         case_4_2_23_2_1]


def verdict(problems: list[str]) -> str:
    """FAILED for any problem but a WAITING one; WAITING when only those; HELD with none."""
    if any(not p.startswith(WAIT) for p in problems):
        return "FAILED"
    return "WAITING" if problems else "HELD"


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]).resolve()
    try:
        import pySim.esim.rsp  # noqa: F401

        sgp32()
        for number in (1, 2, 3, 4):
            icon_of(number)
        flash, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable, Unavailable) as error:
        print(f"skipped: SGP.33-1 cases of the ISD-R: {error}")
        return SKIP
    counts = {"HELD": 0, "FAILED": 0, "WAITING": 0}
    for case in CASES:
        copy = work / f"{case.__name__}.flash"
        shutil.copy(flash, copy)
        ipad = sgp33_lib.Ipad(host, copy)
        try:
            results = case(ipad, identity)
        finally:
            ipad.close()
        for sequence, problems in results.items():
            kind = verdict(problems)
            counts[kind] += 1
            if kind != "HELD":
                print(f"{kind} {case.__name__} {sequence}: {'; '.join(problems)}")
    print(f"SGP.33-1 v1.2 cases of the ISD-R on the card: {len(CASES)} cases, {counts['HELD']} sequences held, {counts['FAILED']} failed, "
          f"{counts['WAITING']} waiting")
    return 1 if counts["FAILED"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
