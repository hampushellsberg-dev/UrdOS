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

"""UrdOS test: the SGP.33-1 v1.2 notification cases on the card, sequence by sequence: RetrieveNotificationsList
(4.2.15.2.1, in its two parts of Table 5) and RemoveNotificationFromList (4.2.16.2.1, in its two parts).

Each case is a function case_<clause>_<part> in the form of tests/test_sgp33_cases.py, run on a fresh copy of the card's
image, returning per sequence what did not hold. SGP.33-1 v1.2 writes sequences #01 to #10 of both cases out itself
(pages 41 to 46 and 48 to 53) and takes #11 to #20 of RetrieveNotificationsList from SGP.23 v1.14 4.2.15.2.1 (pages 143 to
163), the S_LPAd played by the S_IPAd (SGP.33-1 v1.2 clause 4.2, page 25). Every sequence starts from SGP.33-1 v1.2 Annex
G.1.1's common initial state (sgp33_download.common_initial_state) and builds the notifications its initial conditions
name through the card's own functions:

- "Install PROFILE_OPERATIONAL<n>": the default downloading process of SGP.33-1 v1.2 clause 2.2.3.2 (page 19): the CI
  first in euiccCiPKIdListForSigning (an IUT setting; NIST P-256 on this card), #PREP_DOWNLOAD_NO_CC, #S_INIT_SC_PROF1, #CONF_ISDP_EMPTY,
  no ReplaceSessionKeys; the S_SM-DP+ is tests/sgp33_download.py's (sgp33_download.second_smdp for PROFILE_OPERATIONAL2),
  the metadata #METADATA_OP_PROF1 or the sequence's #METADATA_OP_PROF<n>_NO_INSTALL.
- "Enable / Disable / Delete PROFILE_OPERATIONAL1": SGP.33-1 v1.2 clause 2.2.3.3 (pages 19 and 20) has these as eUICC
  Packages; this test uses ES10c as SGP.23 v1.14 clause 2.2.3.2 (page 38) has them, MTD_ENABLE_PROFILE /
  MTD_DISABLE_PROFILE (ICCID, refreshFlag TRUE, the REFRESH in UICC Reset mode fetched) and MTD_DELETE_PROFILE (Annex C,
  pages 695 to 697), in a session of their own whose TERMINAL CAPABILITY declares the local profile management of '83'
  beside the IPAd of '84' (ES10c answers '69 85' under TERMINAL_CAPABILITY_IPAd alone). The steps of the sequence then
  run after IC1 and IC2 again, under TERMINAL_CAPABILITY_IPAd alone.
- "Remove the Notification": the pending list read (#RETRIEVE_NOTIF_ALL, held to what the initial conditions made so
  far) and MTD_REMOVE_NOTIF of each one the condition names, answered #R_REMOVE_NOTIF_OK.

Each Notification the card returns is held to its value of SGP.23 v1.14 Annex D.3.2 on the card's own octets: an
OtherSignedNotification's tbsOtherNotification equals the DER of #NOTIF_METADATA_<x> (pages 809 and 810) with the
card's seqNumber, its euiccNotificationSignature verifies with #PK_EUICC_ECDSA over that TLV as sent
(<TBS_EUICC_NOTIF_SIG>, Annex B page 691), its certificates are #CERT_EUICC_ECDSA and #CERT_EUM_ECDSA of the download's
curve (SGP.22 v2.7 clause 5.7.10, page 210); a ProfileInstallationResult's profileInstallationResultData equals the DER
of the annex value (pages 833 to 836: <S_TRANSACTION_ID>, #NOTIF_METADATA_INSTALL<n>_PIR, #S_SM_DP+_OID or _OID2,
successResult with <ISD_P_AID> and #SIMA_RESULT_OK) and its euiccSignPIR verifies over that TLV as sent. A list is
compared as a set with its count (SGP.33-1 v1.2 clause 2.2.3.4, page 20: the order of notificationList is not checked).
The sequence numbers are held to SGP.22 v2.7 clause 3.5 (page 114: one counter, incremented for every new
Notification): each above every Notification made before it, removed ones included, the PIR below the install
OtherSignedNotification (SGP.23 v1.14 clause 4.2.15.2, page 136), the PIR's the one the BPP's last segment answered.

Usage: test_sgp33_notify.py <urdos-mkimage> <urdos-host> <work dir> [--record <file>] [--replay <file> [--flip <n>:<offset>]]
        [--only <case>]
  --record / --replay / --flip as tests/test_sgp33_download.py has them (a replay with --flip checks the test).
Skipped (77) where the SGP.26 certificates, SGP.23 Annex H's icons or pySim are not on the machine.
"""
from __future__ import annotations

import json
import pathlib
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_download as dl  # noqa: E402
import sgp33_lib  # noqa: E402
import test_sgp33_download as tdl  # noqa: E402

SKIP = 77
# TERMINAL CAPABILITY of a session that runs ES10c: '83' (local profile management, SGP.22 v2.7 clause 3.4.2) and '84'
# (IPAd, SGP.32 v1.3 clause 3.8.2), as tests/test_sgp33_isdr.py's setup sends it.
LPM_TERMINAL_CAPABILITY = bytes.fromhex("80AA000008A906830107840101")
FETCH = 0x12

# NotificationEvent (SGP.22 v2.7 clause 5.5.3, page 181): notificationInstall(0), notificationEnable(1),
# notificationDisable(2), notificationDelete(3); a named bit list in DER, trailing zero bits dropped (bits, bit count).
INSTALL, ENABLE, DISABLE, DELETE = (b"\x80", 1), (b"\x40", 2), (b"\x20", 3), (b"\x10", 4)

# The requests of SGP.23 v1.14 Annex D.3.1 (pages 805 to 807): #RETRIEVE_NOTIF_<x>'s searchCriteria
# profileManagementOperation; OMITTED has no searchCriteria, NONE the empty bit string.
REQUESTS = {
    "RETRIEVE_NOTIF_ALL": (b"\xF0", 4),
    "RETRIEVE_NOTIF_OMITTED": None,
    "RETRIEVE_NOTIF_NONE": (b"", 0),
    "RETRIEVE_NOTIF_INSTALL": INSTALL,
    "RETRIEVE_NOTIF_ENABLE": ENABLE,
    "RETRIEVE_NOTIF_DISABLE": DISABLE,
    "RETRIEVE_NOTIF_DELETE": DELETE,
    "RETRIEVE_NOTIF_INSTALL_ENABLE": (b"\xC0", 2),
    "RETRIEVE_NOTIF_DISABLE_DELETE": (b"\x30", 4),
    "RETRIEVE_NOTIF_DISABLE_ENABLE": (b"\x60", 3),
    "RETRIEVE_NOTIF_INSTALL_ENABLE_DISABLE": (b"\xE0", 3),
}

# The Notifications of SGP.23 v1.14 Annex D.3.2 (#NOTIF_METADATA_<x>, pages 809 and 810; the PIRs' smdpOid pages 833
# and 834): kind, profileManagementOperation, notificationAddress, iccid, the profile (1 or 2).
NOTIFICATIONS = {
    "IN1_PIR": ("pir", INSTALL, dl.TEST_DP_ADDRESS1, dl.ICCID_OP_PROF1, 1),
    "IN1": ("other", INSTALL, dl.TEST_DP_ADDRESS1, dl.ICCID_OP_PROF1, 1),
    "EN1": ("other", ENABLE, dl.TEST_DP_ADDRESS1, dl.ICCID_OP_PROF1, 1),
    "DI1": ("other", DISABLE, dl.TEST_DP_ADDRESS1, dl.ICCID_OP_PROF1, 1),
    "DE1": ("other", DELETE, dl.TEST_DP_ADDRESS1, dl.ICCID_OP_PROF1, 1),
    "IN2_PIR": ("pir", INSTALL, dl.TEST_DP_ADDRESS2, dl.ICCID_OP_PROF2, 2),
}
SMDP_OID = {1: dl.S_SM_DP_OID, 2: dl.S_SM_DP_OID2}
# The annex's name of each one's NotificationMetadata.
METADATA_NAME = {"IN1_PIR": "INSTALL1_PIR", "IN1": "INSTALL1", "EN1": "ENABLE1", "DI1": "DISABLE1", "DE1": "DELETE1",
                 "IN2_PIR": "INSTALL2_PIR"}

# The responses of SGP.23 v1.14 Annex D.3.2 (pages 832 to 836): the Notifications each #R_RETRIEVE_NOTIF_<x> lists.
RESPONSES = {
    "R_RETRIEVE_NOTIF_IN1_IN1_PIR": ("IN1_PIR", "IN1"),
    "R_RETRIEVE_NOTIF_IN1_PIR": ("IN1_PIR",),
    "R_RETRIEVE_NOTIF_IN1": ("IN1",),
    "R_RETRIEVE_NOTIF_EN1": ("EN1",),
    "R_RETRIEVE_NOTIF_IN2_PIR": ("IN2_PIR",),
    "R_RETRIEVE_NOTIF_DI1": ("DI1",),
    "R_RETRIEVE_NOTIF_DE1": ("DE1",),
    "R_RETRIEVE_NOTIF_NONE": (),
    "R_RETRIEVE_NOTIF_IN1_PIR_EN1": ("IN1_PIR", "EN1"),
    "R_RETRIEVE_NOTIF_IN1_PIR_IN2_PIR": ("IN1_PIR", "IN2_PIR"),
    "R_RETRIEVE_NOTIF_DI1_DE1": ("DI1", "DE1"),
    "R_RETRIEVE_NOTIF_IN1_EN1": ("IN1", "EN1"),
    "R_RETRIEVE_NOTIF_EN1_IN2_PIR": ("IN2_PIR", "EN1"),
}
# #R_REMOVE_NOTIF_OK and #R_REMOVE_NOTIF_NOTHING_TO_DELETE (page 832): NotificationSentResponse deleteNotificationStatus.
REMOVE_STATUS = {"R_REMOVE_NOTIF_OK": 0, "R_REMOVE_NOTIF_NOTHING_TO_DELETE": 1}

# ---- the sequences, as the documents write them --------------------------------------------------------------------
# Initial conditions after IC1 and IC2: ("install", <profile>, <metadata: "OP_PROF1" or "NO_INSTALL">, <Notifications
# removed>), ("enable" / "disable" / "delete", 1, <Notifications removed>). Steps: ("retrieve", <label>, <request: a
# #RETRIEVE_NOTIF_<x> name or ("seq", <Notification>, <added>)>, <#R_RETRIEVE_NOTIF_<x>>) and ("remove", <label>,
# <Notification>, <added>, <#R_REMOVE_NOTIF_<x>>).

FULL = "OP_PROF1"
NO_INSTALL = "NO_INSTALL"


def _install1(remove=()):
    return ("install", 1, FULL, tuple(remove))


def _install1_no(remove=()):
    return ("install", 1, NO_INSTALL, tuple(remove))


IC_IN1_ALL_REMOVED = _install1(("IN1_PIR", "IN1"))
IC_EN1_REMOVED = ("enable", 1, ("EN1",))
IC_EN1_KEPT = ("enable", 1, ())
IC_DI1_REMOVED = ("disable", 1, ("DI1",))
IC_DI1_KEPT = ("disable", 1, ())
IC_DE1_KEPT = ("delete", 1, ())
IC_IN2_KEPT = ("install", 2, NO_INSTALL, ())

# The initial conditions of each sequence: the same in RetrieveNotificationsList #n, #n+10 (SGP.23 v1.14) and
# RemoveNotificationFromList #n (SGP.33-1 v1.2), for n of 1 to 9; #10 of both cases and #20 have their own.
CONDITIONS = {
    1: [_install1()],
    2: [IC_IN1_ALL_REMOVED, IC_EN1_KEPT],
    3: [IC_IN1_ALL_REMOVED, IC_EN1_REMOVED, IC_DI1_KEPT],
    4: [IC_IN1_ALL_REMOVED, IC_EN1_REMOVED, IC_DI1_REMOVED, IC_DE1_KEPT],
    5: [_install1_no(), IC_IN2_KEPT],
    6: [_install1_no(), IC_EN1_KEPT],
    7: [IC_IN1_ALL_REMOVED, IC_EN1_REMOVED, IC_DI1_KEPT, IC_DE1_KEPT],
    8: [_install1(("IN1_PIR",)), IC_EN1_KEPT],
    9: [IC_IN1_ALL_REMOVED, IC_EN1_KEPT, IC_IN2_KEPT],
    10: [_install1_no()],
    20: [],
}
# The list each initial state holds (the #R_RETRIEVE_NOTIF_<x> of the sequences' first step).
STATE_LIST = {1: "R_RETRIEVE_NOTIF_IN1_IN1_PIR", 2: "R_RETRIEVE_NOTIF_EN1", 3: "R_RETRIEVE_NOTIF_DI1", 4: "R_RETRIEVE_NOTIF_DE1",
              5: "R_RETRIEVE_NOTIF_IN1_PIR_IN2_PIR", 6: "R_RETRIEVE_NOTIF_IN1_PIR_EN1", 7: "R_RETRIEVE_NOTIF_DI1_DE1",
              8: "R_RETRIEVE_NOTIF_IN1_EN1", 9: "R_RETRIEVE_NOTIF_EN1_IN2_PIR", 10: "R_RETRIEVE_NOTIF_IN1_PIR", 20: "R_RETRIEVE_NOTIF_NONE"}

ALL = "RETRIEVE_NOTIF_ALL"


def _by_seq(*pairs):
    """Steps 1, 2, ...: MTD_RETRIEVE_NOTIF_SEQ_NUM(<NOTIF_SEQ_NO_<x>>) answered #R_RETRIEVE_NOTIF_<x>."""
    return [("retrieve", str(n), ("seq", name, 0), response) for n, (name, response) in enumerate(pairs, start=1)]


# RetrieveNotificationsList #01 to #10: SGP.33-1 v1.2 pages 41 to 46 (the IC step that reads the whole list is the
# sequence's IC4 to IC7).
RETRIEVE_BY_SEQ = {
    1: ("IC4", [("IN1", "R_RETRIEVE_NOTIF_IN1"), ("IN1_PIR", "R_RETRIEVE_NOTIF_IN1_PIR")]),
    2: ("IC5", [("EN1", "R_RETRIEVE_NOTIF_EN1")]),
    3: ("IC6", [("DI1", "R_RETRIEVE_NOTIF_DI1")]),
    4: ("IC7", [("DE1", "R_RETRIEVE_NOTIF_DE1")]),
    5: ("IC5", [("IN1_PIR", "R_RETRIEVE_NOTIF_IN1_PIR"), ("IN2_PIR", "R_RETRIEVE_NOTIF_IN2_PIR")]),
    6: ("IC5", [("IN1_PIR", "R_RETRIEVE_NOTIF_IN1_PIR"), ("EN1", "R_RETRIEVE_NOTIF_EN1")]),
    7: ("IC7", [("DI1", "R_RETRIEVE_NOTIF_DI1"), ("DE1", "R_RETRIEVE_NOTIF_DE1")]),
    8: ("IC5", [("IN1", "R_RETRIEVE_NOTIF_IN1"), ("EN1", "R_RETRIEVE_NOTIF_EN1")]),
    9: ("IC6", [("IN2_PIR", "R_RETRIEVE_NOTIF_IN2_PIR"), ("EN1", "R_RETRIEVE_NOTIF_EN1")]),
}


def retrieve_by_seq_steps(n: int) -> list:
    label, pairs = RETRIEVE_BY_SEQ[n]
    return [("retrieve", label, ALL, STATE_LIST[n])] + _by_seq(*pairs)


RETRIEVE_10 = [("retrieve", "IC4", ALL, "R_RETRIEVE_NOTIF_IN1_PIR"),
               ("retrieve", "1", ("seq", "IN1_PIR", 0), "R_RETRIEVE_NOTIF_IN1_PIR"),
               ("retrieve", "2", ("seq", "IN1_PIR", 1), "R_RETRIEVE_NOTIF_NONE")]

# RetrieveNotificationsList #11 to #20 (SGP.23 v1.14 pages 143 to 163): eleven requests by Notification Type, each
# sequence's column of #R_RETRIEVE_NOTIF_<x> as the pages write it, in the order of TYPE_REQUESTS.
TYPE_REQUESTS = ("RETRIEVE_NOTIF_ALL", "RETRIEVE_NOTIF_OMITTED", "RETRIEVE_NOTIF_NONE", "RETRIEVE_NOTIF_INSTALL",
                 "RETRIEVE_NOTIF_ENABLE", "RETRIEVE_NOTIF_DISABLE", "RETRIEVE_NOTIF_DELETE", "RETRIEVE_NOTIF_INSTALL_ENABLE",
                 "RETRIEVE_NOTIF_DISABLE_DELETE", "RETRIEVE_NOTIF_DISABLE_ENABLE", "RETRIEVE_NOTIF_INSTALL_ENABLE_DISABLE")
N = "R_RETRIEVE_NOTIF_NONE"
TYPE_ANSWERS = {
    11: ["IN1_IN1_PIR", "IN1_IN1_PIR", N, "IN1_IN1_PIR", N, N, N, "IN1_IN1_PIR", N, N, "IN1_IN1_PIR"],
    12: ["EN1", "EN1", N, N, "EN1", N, N, "EN1", N, "EN1", "EN1"],
    13: ["DI1", "DI1", N, N, N, "DI1", N, N, "DI1", "DI1", "DI1"],
    14: ["DE1", "DE1", N, N, N, N, "DE1", N, "DE1", N, N],
    15: ["IN1_PIR_IN2_PIR", "IN1_PIR_IN2_PIR", N, "IN1_PIR_IN2_PIR", N, N, N, "IN1_PIR_IN2_PIR", N, N, "IN1_PIR_IN2_PIR"],
    16: ["IN1_PIR_EN1", "IN1_PIR_EN1", N, "IN1_PIR", "EN1", N, N, "IN1_PIR_EN1", N, "EN1", "IN1_PIR_EN1"],
    17: ["DI1_DE1", "DI1_DE1", N, N, N, "DI1", "DE1", N, "DI1_DE1", "DI1", "DI1"],
    18: ["IN1_EN1", "IN1_EN1", N, "IN1", "EN1", N, N, "IN1_EN1", N, "EN1", "IN1_EN1"],
    19: ["EN1_IN2_PIR", "EN1_IN2_PIR", N, "IN2_PIR", "EN1", N, N, "EN1_IN2_PIR", N, "EN1", "EN1_IN2_PIR"],
    20: [N] * 11,
}


def type_steps(n: int) -> list:
    return [("retrieve", str(k), request, answer if answer.startswith("R_") else f"R_RETRIEVE_NOTIF_{answer}")
            for k, (request, answer) in enumerate(zip(TYPE_REQUESTS, TYPE_ANSWERS[n]), start=1)]


def _remove_pairs(*names):
    """Steps 1 to 4: MTD_REMOVE_NOTIF(<x>) answered #R_REMOVE_NOTIF_OK, MTD_RETRIEVE_NOTIF_SEQ_NUM(<x>) answered
    #R_RETRIEVE_NOTIF_NONE, for each Notification in turn."""
    steps = []
    for name in names:
        k = len(steps)
        steps += [("remove", str(k + 1), name, 0, "R_REMOVE_NOTIF_OK"), ("retrieve", str(k + 2), ("seq", name, 0), N)]
    return steps


# RemoveNotificationFromList #01 to #10: SGP.33-1 v1.2 pages 48 to 53. #09 step 2 prints
# <NOTIF_SEQ_NO_IN2>, a Notification the sequence does not make
# (#METADATA_OP_PROF2_NO_INSTALL): read as <NOTIF_SEQ_NO_IN2_PIR>, the one step 1 removed.
REMOVE = {
    1: ("IC4", ["IN1", "IN1_PIR"]),
    2: ("IC5", ["EN1"]),
    3: ("IC6", ["DI1"]),
    4: ("IC7", ["DE1"]),
    5: ("IC5", ["IN1_PIR", "IN2_PIR"]),
    6: ("IC5", ["IN1_PIR", "EN1"]),
    7: ("IC7", ["DI1", "DE1"]),
    8: ("IC5", ["IN1", "EN1"]),
    9: ("IC6", ["IN2_PIR", "EN1"]),
}


def remove_steps(n: int) -> list:
    label, names = REMOVE[n]
    return [("retrieve", label, ALL, STATE_LIST[n])] + _remove_pairs(*names)


REMOVE_10 = [("retrieve", "IC4", ALL, "R_RETRIEVE_NOTIF_IN1_PIR"),
             ("retrieve", "1", ("seq", "IN1_PIR", 0), "R_RETRIEVE_NOTIF_IN1_PIR"),
             ("remove", "2", "IN1_PIR", 1, "R_REMOVE_NOTIF_NOTHING_TO_DELETE"),
             ("retrieve", "3", ("seq", "IN1_PIR", 0), "R_RETRIEVE_NOTIF_IN1_PIR"),
             ("remove", "4", "IN1_PIR", 0, "R_REMOVE_NOTIF_OK"),
             ("retrieve", "5", ("seq", "IN1_PIR", 0), N),
             ("remove", "6", "IN1_PIR", 0, "R_REMOVE_NOTIF_NOTHING_TO_DELETE"),
             ("retrieve", "7", ("seq", "IN1_PIR", 0), N),
             ("remove", "8", "IN1_PIR", 1, "R_REMOVE_NOTIF_NOTHING_TO_DELETE"),
             ("retrieve", "9", ("seq", "IN1_PIR", 1), N)]


# ---- encoding ----------------------------------------------------------------------------------------------------

def retrieve_request(request) -> bytes:
    """#RETRIEVE_NOTIF_<x> (pages 805 to 807) or MTD_RETRIEVE_NOTIF_SEQ_NUM(seq) (Annex C page 701), pySim's module."""
    if isinstance(request, int):
        return dl.rsp().encode("RetrieveNotificationsListRequest", {"searchCriteria": ("seqNumber", request)})
    criteria = REQUESTS[request]
    if criteria is None:
        return dl.rsp().encode("RetrieveNotificationsListRequest", {})
    return dl.rsp().encode("RetrieveNotificationsListRequest", {"searchCriteria": ("profileManagementOperation", criteria)})


def remove_request(seq: int) -> bytes:
    """MTD_REMOVE_NOTIF(seq) (Annex C page 701): NotificationSentRequest { seqNumber }."""
    return dl.rsp().encode("NotificationSentRequest", {"seqNumber": seq})


def notification_metadata(name: str, seq: int) -> bytes:
    """#NOTIF_METADATA_<x> (pages 809 and 810) with its seqNumber, in DER."""
    _, operation, address, iccid, _ = NOTIFICATIONS[name]
    return dl.rsp().encode("NotificationMetadata", {"seqNumber": seq, "profileManagementOperation": operation,
                                                    "notificationAddress": address, "iccid": iccid})


# ---- one sequence ------------------------------------------------------------------------------------------------

class Sequence:
    """The state of one sequence: the Notifications made so far in their order, each one's seqNumber once known, and the
    data of each download its PIR is held to (<S_TRANSACTION_ID>, <ISD_P_AID>, the PIR's seqNumber)."""

    def __init__(self, ipad, identity: pathlib.Path, seed: str) -> None:
        self.ipad = ipad
        self.identity = identity
        self.seed = seed
        self.made: list[str] = []
        self.seq: dict[str, int] = {}
        self.downloads: dict[int, dict] = {}
        self.curve = ""

    def choose_curve(self, label: str) -> list[str]:
        """SGP.33-1 v1.2 clause 2.2.3.2 (page 19): "The highest priority CI in euiccCiPKIdListForSigning SHALL be used",
        the first of the list (SGP.22 v2.7 clause 5.7.8, page 206); its curve is the download's, and the curve of every
        Notification of the profile (clause 5.7.10, page 210: "credentials related to the euiccCiPKIdToBeUsed"). The
        card's #CERT_EUICC_ECDSA and #CERT_EUM_ECDSA of that curve and #PK_EUICC_ECDSA of the certificate (IUT settings)."""
        from cryptography import x509

        data, sw = self.ipad.store_data(dl.rsp().encode("GetEuiccInfo1Request", {}))
        try:
            first = dl.rsp().decode("EUICCInfo1", data)["euiccCiPKIdListForSigning"][0]
        except Exception:  # noqa: BLE001  (an answer that does not read, or an empty list)
            return [f"{label} #GET_EUICC_INFO1: {data[:24].hex().upper()} {sw:04X} names no CI for signing"]
        curves = {dl.Pki(curve).ci_id: curve for curve in ("NIST", "BRP")}
        if sw != 0x9000 or first not in curves:
            return [f"{label} #GET_EUICC_INFO1: the first CI for signing {first.hex().upper()} is none of SGP.26's ({sw:04X})"]
        self.curve = curves[first]
        tag = "nist" if self.curve == "NIST" else "brp"
        self.euicc_cert = (self.identity / f"cert_euicc_{tag}.der").read_bytes()
        self.eum_cert = (self.identity / f"cert_eum_{tag}.der").read_bytes()
        self.euicc_key = x509.load_der_x509_certificate(self.euicc_cert).public_key()
        return []

    # ---- the initial conditions ----------------------------------------------------------------------------------

    def install(self, label: str, number: int, meta: str) -> list[str]:
        """Install PROFILE_OPERATIONAL<number> by SGP.33-1 v1.2 clause 2.2.3.2 (page 19), on the IPAd session open."""
        if not self.curve:
            problems = self.choose_curve(label)
            if problems:
                return problems
        smdp = (dl.Smdp(self.ipad, self.identity, self.curve, seed=f"{self.seed}/IN{number}") if number == 1
                else dl.second_smdp(self.ipad, self.identity, self.curve, seed=f"{self.seed}/IN{number}"))
        problems = smdp.mutual_authentication(label)
        if problems:
            return problems
        data, sw = smdp.prepare_download("NO_CC")
        problems = smdp.check_prepare_ok(data, sw, f"{label} #PREP_DOWNLOAD_NO_CC")
        if problems:
            return problems
        metadata = dl.metadata("OP_PROF1") if meta == FULL else dl.metadata_no_install(number)
        bpp = smdp.generate_bpp(conf="EMPTY", meta=metadata, upp_der=dl.upp(1) if number == 1 else dl.upp_op2())
        problems = tdl.segments(smdp, bpp, ["seg_init", "seg_a0", "seg_a1"], [label] * 3)
        if problems:
            return problems
        pir, problems = dl.expect_data_last(smdp.script(bpp.seg_a3), f"{label} <BPP_SEG_A3>")
        if problems:
            return problems
        name = f"IN{number}_PIR"
        self.downloads[number] = {"transactionId": smdp.transaction_id, "aid": None}
        problems = self.check_entry(f"{label} the Profile Installation Result", name, pir)
        self.made.append(name)
        if meta == FULL:
            self.made.append(f"IN{number}")
        return problems

    def lpm(self, label: str, operation: str, number: int) -> list[str]:
        """MTD_ENABLE_PROFILE / MTD_DISABLE_PROFILE (#ICCID_OP_PROF<n>, refreshFlag TRUE) or MTD_DELETE_PROFILE
        (#ICCID_OP_PROF<n>) by ES10c (SGP.22 v2.7 clauses 5.7.16 to 5.7.18), in a session whose TERMINAL CAPABILITY has
        '83' and '84'; answered ok, the enable and disable with the REFRESH in UICC Reset mode pending."""
        from pySim.esim import rsp

        iccid = dl.ICCID_OP_PROF1 if number == 1 else dl.ICCID_OP_PROF2
        problems = [f"{label}: {p}" for p in self.lpm_session()]
        if operation == "enable":
            request = rsp.asn1.encode("EnableProfileRequest", {"profileIdentifier": ("iccid", iccid), "refreshFlag": True})
            want = rsp.asn1.encode("EnableProfileResponse", {"enableResult": 0})
        elif operation == "disable":
            request = rsp.asn1.encode("DisableProfileRequest", {"profileIdentifier": ("iccid", iccid), "refreshFlag": True})
            want = rsp.asn1.encode("DisableProfileResponse", {"disableResult": 0})
        else:
            request = rsp.asn1.encode("DeleteProfileRequest", ("iccid", iccid))
            want = rsp.asn1.encode("DeleteProfileResponse", {"deleteResult": 0})
        data, sw = self.ipad.store_data(request)
        if data != want:
            problems.append(f"{label} {operation}: {data.hex().upper()} {sw:04X}, not {want.hex().upper()}")
        if operation == "delete":
            if sw != 0x9000:
                problems.append(f"{label} delete: SW {sw:04X}, not 9000")
        else:
            problems += refresh_uicc_reset(f"{label} {operation}", self.ipad, sw)
        self.made.append({"enable": "EN", "disable": "DI", "delete": "DE"}[operation] + str(number))
        return problems

    def lpm_session(self) -> list[str]:
        """PROC_EUICC_INITIALIZATION_SEQUENCE with LPM_TERMINAL_CAPABILITY in place of TERMINAL_CAPABILITY_IPAd, then
        PROC_OPEN_LOGICAL_CHANNEL_AND_SELECT_ISDR (as sgp33_lib.Ipad has them)."""
        import tca_initialise

        ipad = self.ipad
        problems = []
        ipad.card.reset()
        ipad.channel = 0
        _, sw = ipad.card.send(sgp33_lib.SELECT_MF)
        if sw != 0x9000:
            problems.append(f"SELECT_MF answered {sw:04X}")
        _, sw = ipad.card.send(LPM_TERMINAL_CAPABILITY)
        if sw != 0x9000:
            problems.append(f"TERMINAL CAPABILITY ('83', '84') answered {sw:04X}")
        _, sw = ipad.card.send(sgp33_lib.TERMINAL_PROFILE)
        for _ in range(16):
            if sw >> 8 != 0x91:
                break
            command, fsw = ipad.card.send(bytes([0x80, FETCH, 0x00, 0x00, sw & 0xFF]))
            if fsw != 0x9000:
                problems.append(f"FETCH answered {fsw:04X}")
                break
            response = tca_initialise.terminal_response(command)
            _, sw = ipad.card.send(bytes([0x80, 0x14, 0x00, 0x00, len(response)]) + response)
        if sw != 0x9000:
            problems.append(f"the toolkit initialisation ended with {sw:04X}")
        return problems + ipad.open_channel_and_select_isdr()

    def remove_in_condition(self, label: str, names: tuple) -> list[str]:
        """"Remove the Notification(s)": #RETRIEVE_NOTIF_ALL held to every Notification made and not yet removed, then
        MTD_REMOVE_NOTIF of each named one, #R_REMOVE_NOTIF_OK."""
        pending = [n for n in self.made if n not in self.removed]
        data, sw = self.ipad.store_data(retrieve_request(ALL))
        problems = self.check_list(f"{label} #RETRIEVE_NOTIF_ALL", data, sw, pending)
        for name in names:
            problems += self.remove(f"{label} MTD_REMOVE_NOTIF(<NOTIF_SEQ_NO_{name}>)", name, 0, "R_REMOVE_NOTIF_OK")
            self.removed.add(name)
        return problems

    def remove(self, step: str, name: str, added: int, response: str) -> list[str]:
        if name not in self.seq:
            return [f"{step}: <NOTIF_SEQ_NO_{name}> was never read"]
        data, sw = self.ipad.store_data(remove_request(self.seq[name] + added))
        want = dl.rsp().encode("NotificationSentResponse", {"deleteNotificationStatus": REMOVE_STATUS[response]})
        if sw != 0x9000 or data != want:
            return [f"{step}: {data.hex().upper()} {sw:04X}, not #{response} {want.hex().upper()} 9000"]
        return []

    def conditions(self, conditions: list) -> list[str]:
        """The initial conditions after IC1 and IC2, numbered IC3 on; after an ES10c session, IC1 and IC2 again (the reset
        its REFRESH asks for), so that the next condition and the steps run under TERMINAL_CAPABILITY_IPAd alone. A condition that does not hold is a problem
        of the sequence, and the rest still runs (what it finds is named as well)."""
        self.removed: set[str] = set()
        problems = []
        for number, condition in enumerate(conditions, start=3):
            label = f"IC{number}"
            if condition[0] == "install":
                problems += self.install(label, condition[1], condition[2])
            else:
                problems += self.lpm(label, condition[0], condition[1])
                # The terminal's reset the REFRESH in UICC Reset mode asks for, and the IPAd session again.
                problems += [f"{label} (IC1 and IC2 again): {p}" for p in
                             self.ipad.initialization_sequence() + self.ipad.open_channel_and_select_isdr()]
            if condition[-1]:
                problems += self.remove_in_condition(label, condition[-1])
        return problems

    # ---- the checks ------------------------------------------------------------------------------------------------

    def check_entry(self, step: str, name: str, octets: bytes) -> list[str]:
        """One PendingNotification as the card sent it, held to its value of Annex D.3.2 with the card's seqNumber; the
        seqNumber noted for the name (the one already noted, if any, has to be the same)."""
        kind, operation, address, iccid, number = NOTIFICATIONS[name]
        try:
            parts = dl.children(dl.inner(octets))
            tags = [t for t, _ in parts]
        except (ValueError, IndexError):
            return [f"{step}: {octets[:24].hex().upper()} does not read as one TLV"]
        if kind == "pir":
            if octets[:2] != b"\xBF\x37" or tags != [0xBF27, 0x5F37]:
                return [f"{step}: {octets[:24].hex().upper()} is not a ProfileInstallationResult (profileInstallationResultData and euiccSignPIR)"]
            signed, signature = parts[0][1], dl.inner(parts[1][1])
            try:
                data = dl.rsp().decode("ProfileInstallationResultData", signed)
                seq = data["notificationMetadata"]["seqNumber"]
                aid = data["finalResult"][1]["aid"]
            except Exception as error:  # noqa: BLE001  (octets that do not read as the type)
                return [f"{step}: the profileInstallationResultData does not read ({type(error).__name__})"]
            download = self.downloads.get(number)
            if download is None:
                return [f"{step}: a PIR of PROFILE_OPERATIONAL{number}, which the sequence did not download"]
            if download["aid"] is None:
                if not (len(aid) == 16 and dl.ISD_P_AID_LOW <= aid <= dl.ISD_P_AID_HIGH and aid[15] == 0):
                    return [f"{step}: <ISD_P_AID> {aid.hex().upper()} not in the range of Annex B (page 684)"]
                download["aid"] = aid
            from pySim.esim import saip

            want = dl.rsp().encode("ProfileInstallationResultData", {
                "transactionId": download["transactionId"],
                "notificationMetadata": {"seqNumber": seq, "profileManagementOperation": operation, "notificationAddress": address,
                                         "iccid": iccid},
                "smdpOid": SMDP_OID[number],
                "finalResult": ("successResult", {"aid": download["aid"], "simaResponse": saip.asn1.encode("EUICCResponse", dl.SIMA_RESULT_OK)})})
            problems = []
            if signed != want:
                problems.append(f"{step}: profileInstallationResultData {signed.hex().upper()}, not #NOTIF_METADATA_{METADATA_NAME[name]}'s "
                                f"{want.hex().upper()}")
            if not dl.verifies(self.euicc_key, signature, signed):
                problems.append(f"{step}: <EUICC_SIGN_PIR> does not verify with #PK_EUICC_ECDSA over profileInstallationResultData")
        else:
            if octets[:1] != b"\x30" or tags != [0xBF2F, 0x5F37, 0x30, 0x30]:
                return [f"{step}: {octets[:24].hex().upper()} is not an OtherSignedNotification (tbsOtherNotification, "
                        f"euiccNotificationSignature, euiccCertificate, eumCertificate)"]
            signed, signature = parts[0][1], dl.inner(parts[1][1])
            try:
                seq = dl.rsp().decode("NotificationMetadata", signed)["seqNumber"]
            except Exception as error:  # noqa: BLE001
                return [f"{step}: tbsOtherNotification does not read ({type(error).__name__})"]
            want = notification_metadata(name, seq)
            problems = []
            if signed != want:
                problems.append(f"{step}: tbsOtherNotification {signed.hex().upper()}, not #NOTIF_METADATA_{METADATA_NAME[name]}'s "
                                f"{want.hex().upper()}")
            if not dl.verifies(self.euicc_key, signature, signed):
                problems.append(f"{step}: <TBS_EUICC_NOTIF_SIG> does not verify with #PK_EUICC_ECDSA over tbsOtherNotification")
            if parts[2][1] != self.euicc_cert or parts[3][1] != self.eum_cert:
                problems.append(f"{step}: the certificates are not #CERT_EUICC_ECDSA and #CERT_EUM_ECDSA of the download's curve ({self.curve})")
        if name in self.seq and self.seq[name] != seq:
            problems.append(f"{step}: seqNumber {seq}, where <NOTIF_SEQ_NO_{name}> is {self.seq[name]}")
        self.seq.setdefault(name, seq)
        return problems

    def identify(self, entry: bytes) -> tuple:
        """What an entry of the card's list says it is: (kind, operation, address, iccid), for finding its name."""
        from pySim.esim import rsp

        if entry[:2] == b"\xBF\x37":
            data = rsp.asn1.decode("ProfileInstallationResult", entry)["profileInstallationResultData"]
            meta = data["notificationMetadata"]
            kind = "pir"
        else:
            meta = rsp.asn1.decode("PendingNotification", entry)[1]["tbsOtherNotification"]
            kind = "other"
        return (kind, meta.get("profileManagementOperation"), meta.get("notificationAddress"), meta.get("iccid"))

    def check_list(self, step: str, data: bytes, sw: int, names) -> list[str]:
        """A RetrieveNotificationsListResponse notificationList holding exactly the named Notifications, in any order,
        each held by check_entry; then the order of the seqNumbers."""
        if sw != 0x9000:
            return [f"{step}: SW {sw:04X}, not 9000"]
        try:
            outer = dl.inner(data)
            if data[:2] != b"\xBF\x2B" or outer[:1] != b"\xA0":
                raise ValueError("not notificationList")
            entries = [whole for _, whole in dl.children(dl.inner(outer))]
            if dl.children(outer)[0][1] != outer:
                raise ValueError("more than notificationList")
        except (ValueError, IndexError) as error:
            return [f"{step}: {data[:24].hex().upper()} is not a RetrieveNotificationsListResponse notificationList ({error})"]
        names = list(names)
        problems = []
        if len(entries) != len(names):
            problems.append(f"{step}: {len(entries)} Notifications, not the {len(names)} ({', '.join(names) or 'none'}) of the expected list")
        left = list(names)
        for entry in entries:
            try:
                found = self.identify(entry)
            except Exception as error:  # noqa: BLE001
                problems.append(f"{step}: an entry {entry[:16].hex().upper()} does not read ({type(error).__name__})")
                continue
            match = [n for n in left if NOTIFICATIONS[n][:4] == found]
            if len(match) != 1:
                problems.append(f"{step}: an entry {found[0]} {found[1]} {found[2]} {found[3].hex().upper() if found[3] else None} "
                                f"that none of {', '.join(left) or 'nothing'} is")
                continue
            left.remove(match[0])
            problems += self.check_entry(f"{step} {match[0]}", match[0], entry)
        if left and len(entries) == len(names):
            problems.append(f"{step}: {', '.join(left)} not in the list")
        elif left:
            problems.append(f"{step}: missing {', '.join(left)}")
        return problems + self.check_order(step)

    def check_order(self, step: str) -> list[str]:
        """SGP.22 v2.7 clause 3.5 (page 114): the seqNumbers in the order the Notifications were made, each above every
        one before it; the PIR below the install OtherSignedNotification of the same download."""
        known = [(name, self.seq[name]) for name in self.made if name in self.seq]
        for (first, a), (second, b) in zip(known, known[1:]):
            if not a < b:
                return [f"{step}: <NOTIF_SEQ_NO_{second}> {b} is not above <NOTIF_SEQ_NO_{first}> {a}, made before it"]
        return []

    # ---- the steps -------------------------------------------------------------------------------------------------

    def steps(self, steps: list) -> list[str]:
        problems = []
        for step in steps:
            if step[0] == "retrieve":
                _, label, request, response = step
                if isinstance(request, tuple):
                    _, name, added = request
                    if name not in self.seq:
                        problems.append(f"step {label}: <NOTIF_SEQ_NO_{name}> was never read")
                        continue
                    title = f"step {label} MTD_RETRIEVE_NOTIF_SEQ_NUM(<NOTIF_SEQ_NO_{name}>{' + ' + str(added) if added else ''})"
                    command = retrieve_request(self.seq[name] + added)
                else:
                    title = f"{'step ' if label[0].isdigit() else ''}{label} #{request}"
                    command = retrieve_request(request)
                data, sw = self.ipad.store_data(command)
                problems += self.check_list(f"{title} #{response}", data, sw, RESPONSES[response])
            else:
                _, label, name, added, response = step
                problems += self.remove(f"step {label} MTD_REMOVE_NOTIF(<NOTIF_SEQ_NO_{name}>{' + ' + str(added) if added else ''})",
                                        name, added, response)
        return problems


def refresh_uicc_reset(step: str, ipad, sw: int) -> list[str]:
    """'91XX' after the command, and FETCH: a REFRESH in "UICC Reset" mode (TS 102 223 v18.3 clause 8.6 command details:
    type '01' REFRESH, qualifier '04' UICC Reset; device identities UICC to terminal '8182'). The terminal resets the card
    after it (the next session's RESET), so no TERMINAL RESPONSE is sent."""
    if sw >> 8 != 0x91:
        return [f"{step}: SW {sw:04X}, not '91XX' with the REFRESH pending"]
    command, fsw = ipad.card.send(bytes([0x80, FETCH, 0x00, 0x00, sw & 0xFF]))
    problems = [] if fsw == 0x9000 else [f"{step}: FETCH answered {fsw:04X}"]
    try:
        body = dl.inner(command) if command[:1] == b"\xD0" else None
        objects = {t & 0x7F: dl.inner(whole) for t, whole in dl.children(body)} if body is not None else {}
    except (ValueError, IndexError):
        objects = {}
    details = objects.get(0x01, b"")
    if len(details) != 3 or details[1] != 0x01 or details[2] != 0x04 or objects.get(0x02) != bytes.fromhex("8182"):
        problems.append(f"{step}: FETCH gave {command.hex().upper()}, not a REFRESH in UICC Reset mode from the UICC to the terminal")
    return problems


def run_sequence(ipad, identity: pathlib.Path, seed: str, conditions: list, steps: list) -> list[str]:
    """The common initial state (SGP.33-1 v1.2 Annex G.1.1, page 191), IC1 and IC2, the initial conditions, the steps."""
    problems = dl.common_initial_state(ipad)
    problems += ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
    if problems:
        return problems
    sequence = Sequence(ipad, identity, seed)
    # An initial condition that does not hold fails the sequence; its steps still run, for what else they find.
    problems = sequence.conditions(conditions)
    return problems + sequence.steps(steps)


def _sequence(ipad, identity, case: str, number: int, conditions: list, steps: list):
    def body() -> list[str]:
        return run_sequence(ipad, identity, f"{case}/#{number:02d}", conditions, steps)
    return body


def retrieve_sequence(ipad, identity, number: int):
    """RetrieveNotificationsList #<number>: #01 to #10 by sequence number (SGP.33-1 v1.2), #11 to #20 by type (SGP.23 v1.14)."""
    case = "4.2.15.2.1"
    if number == 10:
        return _sequence(ipad, identity, case, 10, CONDITIONS[10], RETRIEVE_10)
    if number <= 9:
        return _sequence(ipad, identity, case, number, CONDITIONS[number], retrieve_by_seq_steps(number))
    return _sequence(ipad, identity, case, number, CONDITIONS[20 if number == 20 else number - 10], type_steps(number))


def remove_sequence(ipad, identity, number: int):
    case = "4.2.16.2.1"
    return _sequence(ipad, identity, case, number, CONDITIONS[number], REMOVE_10 if number == 10 else remove_steps(number))


# ---- the cases -----------------------------------------------------------------------------------------------------

def case_4_2_15_2_1_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.RetrieveNotificationsList, every sequence but #05 and #15 (SGP.33-1 v1.2 Table 5, page 10; SGP.23
    gives M): #01 to #04 and #06 to #10 as SGP.33-1 v1.2 clause 4.2.15.2 writes them (pages 41 to 46), #11 to #14 and #16
    to #20 of SGP.23 v1.14 4.2.15.2.1 (pages 143 to 163) as SGP.33-1 names them (pages 46 and 47). Definitions of SGP.23
    v1.14: #RETRIEVE_NOTIF_<x> (Annex D.3.1, pages 805 to 807), #R_RETRIEVE_NOTIF_<x> (D.3.2, pages 832 to 836),
    #NOTIF_METADATA_<x> (pages 809 and 810), #METADATA_OP_PROF1 (D.1.1, page 733) and #METADATA_OP_PROF1_NO_INSTALL
    (page 736), the download's defaults of SGP.33-1 v1.2 clause 2.2.3.2 (#GET_EUICC_INFO1 page 801, #PREP_DOWNLOAD_NO_CC
    page 808, #S_INIT_SC_PROF1 page 746, #CONF_ISDP_EMPTY page 729), MTD_STORE_DATA (Annex C, page 703),
    MTD_RETRIEVE_NOTIF_SEQ_NUM (page 701), MTD_ENABLE_PROFILE / MTD_DISABLE_PROFILE / MTD_DELETE_PROFILE (pages 695 to
    697), <NOTIF_SEQ_NO_<x>> (Annex B, page 685), <ISD_P_AID> (page 684), <TBS_EUICC_NOTIF_SIG> (page 691),
    #TEST_DP_ADDRESS1 (Annex A, page 672), #ICCID_OP_PROF1 (page 663), #S_SM_DP+_OID and #SIMA_RESULT_OK (page 671),
    PROFILE_OPERATIONAL1 (Annex E, page 868)."""
    numbers = [n for n in range(1, 21) if n not in (5, 15)]
    return tdl.run({f"#{n:02d}": retrieve_sequence(ipad, identity, n) for n in numbers})


def case_4_2_15_2_1_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.RetrieveNotificationsList, sequences #05 and #15 (SGP.33-1 v1.2 Table 5, page 10; SGP.23 gives C025,
    two PIRs held, which the card answers O_E_2_PIR Y): #05 as SGP.33-1 v1.2 page 43 writes it, #15 of SGP.23 v1.14
    4.2.15.2.1 (pages 151 to 153). PROFILE_OPERATIONAL2 (Annex E, pages 868 and 869) with #METADATA_OP_PROF2_NO_INSTALL
    (page 736) from the second S_SM-DP+ (#CERT_S_SM_DP2auth_ECDSA, #TEST_DP_ADDRESS2 (Annex A, page 672),
    #CERT_S_SM_DP2pb_ECDSA: sgp33_download.second_smdp), #S_SM_DP+_OID2 (page 671), #ICCID_OP_PROF2 (page 663); the
    rest as case_4_2_15_2_1_1."""
    return tdl.run({f"#{n:02d}": retrieve_sequence(ipad, identity, n) for n in (5, 15)})


def case_4_2_16_2_1_1(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.RemoveNotificationFromList, every sequence but #05 (SGP.33-1 v1.2 Table 5, page 10; C3004 gives M):
    #01 to #04 and #06 to #10 as SGP.33-1 v1.2 clause 4.2.16.2 writes them (pages 48 to 53). Definitions: MTD_REMOVE_NOTIF
    (SGP.33-1 v1.2 Annex C, page 170; SGP.23 v1.14 Annex C page 701), #R_REMOVE_NOTIF_OK and
    #R_REMOVE_NOTIF_NOTHING_TO_DELETE (SGP.23 v1.14 D.3.2, page 832); the rest as case_4_2_15_2_1_1."""
    return tdl.run({f"#{n:02d}": remove_sequence(ipad, identity, n) for n in (1, 2, 3, 4, 6, 7, 8, 9, 10)})


def case_4_2_16_2_1_2(ipad, identity: pathlib.Path) -> dict[str, list[str]]:
    """TC_eUICC_ES10b.RemoveNotificationFromList, sequence #05 (SGP.33-1 v1.2 Table 5, page 10; C3005 gives M), as SGP.33-1
    v1.2 pages 49 and 50 write it; PROFILE_OPERATIONAL2 as case_4_2_15_2_1_2, the rest as case_4_2_16_2_1_1."""
    return tdl.run({"#05": remove_sequence(ipad, identity, 5)})


CASES = [case_4_2_15_2_1_1, case_4_2_15_2_1_2, case_4_2_16_2_1_1, case_4_2_16_2_1_2]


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
    try:
        import pySim.esim.rsp  # noqa: F401

        flash, identity = sgp33_lib.card_image(mkimage, work)
        dl.icon("profile_O1.png")
        dl.icon("profile_O2.png")
    except (ImportError, sgp33_lib.Unavailable) as error:
        print(f"skipped: SGP.33-1 notification cases: {error}")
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
            ipad = tdl.replay_ipad(events, strict=not flip)
        else:
            copy = work / f"{case.__name__}.flash"
            shutil.copy(flash, copy)
            ipad = sgp33_lib.Ipad(host, copy)
            if record:
                ipad.card = tdl.RecordingCard(ipad.card)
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
    print(f"SGP.33-1 v1.2 notification cases on the card: {len([c for c in CASES if not only or c.__name__ == only])} cases, "
          f"{held} sequences held, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
