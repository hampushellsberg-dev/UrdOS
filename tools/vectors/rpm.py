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

"""UrdOS: the vectors of tests/test_rpm.c, encoded by pySim's SGP.22 v3.1 module (pySim/esim/asn1/rsp_v3, Annex H).

Run with the pyscard venv's Python; prints C defines of hex text. smdpSigned3 alone is encoded here: the
test signs it on the card's side with a key of its own (the session it forges holds the public key)."""
import glob
import os
import sys

import asn1tools

ESIM = os.path.join(os.path.dirname(__import__("pySim").__file__), "esim", "asn1")
MODULE = asn1tools.compile_files([os.path.join(ESIM, "rsp_v3", "rsp.asn"), os.path.join(ESIM, "rsp", "PKIX1Explicit88.asn"),
                                  os.path.join(ESIM, "rsp", "PKIX1Implicit88.asn")] + glob.glob(os.path.join(ESIM, "saip", "*.asn")), codec="der")
ICCID_1 = bytes.fromhex("988802214365870921F3")
ICCID_2 = bytes.fromhex("988802214365870931F1")
TXID = bytes.fromhex("A1A2A3A4A5A6A7A8")
DP_OID = "2.999.10"
OWNER_OID = "2.999.11"


def cmd(details, go_on=False):
    c = {"rpmCommandDetails": details}
    if go_on:
        c["continueOnFailure"] = None
    return c


def signed3(commands, txid=TXID):
    return MODULE.encode("SmdpSigned3", {"transactionId": txid, "rpmPackage": commands})


def out(name, data):
    print(f'#define {name} "{data.hex().upper()}"')


out("V_OID", MODULE.encode("RpmConfiguration", {"managingDpList": [{"managingDpOid": DP_OID}], "profileOwnerOid": DP_OID})[6:9])
out("V_CONFIG_ALL", MODULE.encode("RpmConfiguration", {"managingDpList": [{"managingDpOid": DP_OID, "rpmType": (b"\xf8", 5), "tagList": b"\x91\x92"}],
                                                       "pollingAddress": "dp.example.test", "profileOwnerOid": OWNER_OID}))
out("V_CONFIG_ENABLE_ONLY", MODULE.encode("RpmConfiguration", {"managingDpList": [{"managingDpOid": DP_OID, "rpmType": (b"\x80", 1)}],
                                                               "profileOwnerOid": OWNER_OID}))
out("V_CONFIG_OTHER_DP", MODULE.encode("RpmConfiguration", {"managingDpList": [{"managingDpOid": "2.999.12", "rpmType": (b"\xf8", 5)}],
                                                            "profileOwnerOid": OWNER_OID}))
out("V_CONFIG_OTHER_CI", MODULE.encode("RpmConfiguration", {"managingDpList": [{"managingDpOid": DP_OID, "rpmType": (b"\xf8", 5)}],
                                                            "allowedCiPKId": b"\xc9" * 20, "profileOwnerOid": OWNER_OID}))
out("V_S3_ENABLE_2", signed3([cmd(("enable", {"iccid": ICCID_2}))]))
out("V_S3_DISABLE_1_ENABLE_2", signed3([cmd(("disable", {"iccid": ICCID_1})), cmd(("enable", {"iccid": ICCID_2}))]))
out("V_S3_ENABLE_ENABLE", signed3([cmd(("enable", {"iccid": ICCID_2}), True), cmd(("enable", {"iccid": ICCID_2}))]))
out("V_S3_DELETE_2", signed3([cmd(("delete", {"iccid": ICCID_2}))]))
out("V_S3_LIST_1", signed3([cmd(("listProfileInfo", {"searchCriteria": ("iccid", ICCID_1), "tagList": b"\x5a"}))]))
out("V_S3_LIST_OWNER", signed3([cmd(("listProfileInfo", {"searchCriteria": ("profileOwnerOid", OWNER_OID), "tagList": b"\x5a"}))]))
out("V_S3_UPDATE_1", signed3([cmd(("updateMetadata", {"iccid": ICCID_1, "updateMetadataRequest": {"serviceProviderName": "x"}}))]))
out("V_S3_UPDATE_1_ICON", signed3([cmd(("updateMetadata", {"iccid": ICCID_1, "updateMetadataRequest": {"iconType": 0, "icon": b"\x01"}}))]))
out("V_S3_PCMP_THEN_LIST", signed3([cmd(("contactPcmp", {"iccid": ICCID_1}), True),
                                    cmd(("listProfileInfo", {"searchCriteria": ("iccid", ICCID_1)}))]))
out("V_S3_UNKNOWN_FIRST", signed3([cmd(("enable", {"iccid": ICCID_2}))]).replace(bytes.fromhex("A10C5A0A"), bytes.fromhex("A70C5A0A")))
out("V_S3_OTHER_TXID", signed3([cmd(("enable", {"iccid": ICCID_2}))], txid=b"\x01\x02"))
out("V_TXID", TXID)
# The results the card makes, member by member, as the module encodes them (the card's signature aside).
r = lambda iccid, data: MODULE.encode("RpmCommandResult", {"iccid": iccid, "rpmCommandResultData": data}) if iccid else \
    MODULE.encode("RpmCommandResult", {"rpmCommandResultData": data})
out("V_R_ENABLE_OK_2", r(ICCID_2, ("enableResult", {"enableResult": 0})))
out("V_R_ENABLE_NOT_FOUND_2", r(ICCID_2, ("enableResult", {"enableResult": 1})))
out("V_R_DISABLE_OK_1", r(ICCID_1, ("disableResult", {"disableResult": 0})))
out("V_R_DELETE_OK_2", r(ICCID_2, ("deleteResult", {"deleteResult": 0})))
out("V_R_REFRESH_EXCEEDED", r(None, ("rpmProcessingTerminated", 4)))
out("V_R_UNKNOWN", r(None, ("rpmProcessingTerminated", 2)))
out("V_R_AFTER_PCMP", r(None, ("rpmProcessingTerminated", 5)))
out("V_R_UPDATE_OK_1", r(ICCID_1, ("updateMetadataResult", 0)))
out("V_R_UPDATE_ERROR_1", r(ICCID_1, ("updateMetadataResult", 7)))
out("V_R_LIST_1", r(None, ("listProfileInfoResult", ("profileInfoListOk", [{"iccid": ICCID_1}]))))
out("V_R_LIST_EMPTY", r(None, ("listProfileInfoResult", ("profileInfoListOk", []))))
out("V_NOT_SIGNED", MODULE.encode("LoadRpmPackageResult", ("loadRpmPackageResultNotSigned", {"transactionId": TXID, "loadRpmPackageErrorCodeNotSigned": 4})))
