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

"""UrdOS test: the eIM configuration on the workstation card through urdos-host.

The sequences of SGP.33-1 v1.2 that AddInitialEim and GetEimConfigurationData can run without an eUICC
Package (4.2.25.2 #01, #01 Error, #03; 4.2.30.2 #01, #02, #03), and eUICCMemoryReset with resetEimConfigData
(SGP.32 v1.3 clause 5.9.5) with the association token counter kept (clause 2.11.1.1.1), on the flash image
of tests/sgp33_lib.py (the reference profile, the SGP.26 test identity), with tools/tca_card.py's
OfflineCard: the card is urdos-host on its standard input, nothing else. The two eIMs of 4.2.30.2 #03 are
configured by one AddInitialEim of both, which clause 5.9.4 allows; the sequences that need an eUICC Package
are not run here. Requests are encoded and answers held to asn1tools on the ASN.1 module of SGP.32 v1.3 (the
specification library's copy) compiled with pySim's SGP.22 and PKIX modules; the expected octets are built
from SGP.33-1 v1.2 Annex A and the card's own GetEUICCInfo1, never from the answer under test.

Usage: test_eim_config_host.py <urdos-mkimage> <urdos-host> <work dir>
Skipped (77) without the SGP.26 certificates, pySim or the SGP.32 v1.3 module.
"""
from __future__ import annotations

import functools
import os
import pathlib
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_lib  # noqa: E402

SKIP = 77
LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
SGP32_MODULE = LIBRARY / "_assets" / "SGP.32-v1.3" / "SGP.32-v1.3.asn1"
# SGP.33-1 v1.2 Annex A (pages 147 to 150).
TEST_EIM_ID1 = "testeim1"
TEST_EIM_ID2 = "testeim2"
EIM_FQDN_NAME = "eimfqdn.example.com"
S_LOW_CNTR_VALUE = 5
CI_PKI_RANDOM = bytes(range(0x10, 0x24))
# #PK_S_EIMsign_ECDSA: an eIM key of the test's own (a P-256 SubjectPublicKeyInfo of tools/vectors/eim_codec.py).
PK_S_EIMSIGN = bytes.fromhex(
    "3059301306072A8648CE3D020106082A8648CE3D0301070342000441F648F9333C0CA0C05EA11237154BCE9A72D43ED115278050F2E932D5"
    "39197C9FC9EAFBF8087BEAB64B8F619C90EE75747454C7BC96270617D7BE575AE28AC3"
)


class Unavailable(Exception):
    pass


@functools.lru_cache(maxsize=1)
def sgp32():
    import asn1tools
    import pySim.esim

    if not SGP32_MODULE.exists():
        raise Unavailable(f"the SGP.32 v1.3 module is not at {SGP32_MODULE}")
    folder = pathlib.Path(pySim.esim.__file__).resolve().parent / "asn1" / "rsp"
    compiled = asn1tools.compile_files([str(SGP32_MODULE), str(folder / "rsp.asn"), str(folder / "PKIX1Explicit88.asn"),
                                        str(folder / "PKIX1Implicit88.asn")], "der")
    return compiled


def kind(name: str):
    """The type by its name: SGP.32's own, else the imported module's (SubjectPublicKeyInfo is PKIX's)."""
    return sgp32().modules["SGP32Definitions"].get(name) or sgp32().types[name]


def encode(name: str, value) -> bytes:
    return bytes(kind(name).encode(value))


def first_signing_id(ipad) -> bytes:
    """<EUICC_CI_PK_ID_TO_BE_USED>: the first of euiccCiPKIdListForSigning of the card's GetEUICCInfo1 ('BF20', 'AA')."""
    from pySim.esim import rsp

    data, sw = ipad.store_data(bytes.fromhex("BF2000"))
    if sw != 0x9000:
        raise RuntimeError(f"GetEUICCInfo1 answered {sw:04X}")
    return bytes(rsp.asn1.decode("EUICCInfo1", data)["euiccCiPKIdListForSigning"][0])


def data(eim_id: str, ci: bytes | None = None) -> dict:
    """EIM_CONFIG_DATA1 / 2 (Annex A, pages 147, 148), WITH_CiPKId when `ci` is given."""
    value = {"eimId": eim_id, "eimFqdn": EIM_FQDN_NAME, "eimIdType": 3, "counterValue": 1 if ci else S_LOW_CNTR_VALUE,
             "eimPublicKeyData": ("eimPublicKey", kind("SubjectPublicKeyInfo").decode(PK_S_EIMSIGN))}
    if ci is not None:
        value["euiccCiPKId"] = ci
    return value


def got(eim_id: str, ci: bytes) -> dict:
    """EIM_CONFIG_DATA_LIST1_GET_EIM / LIST2 (Annex A): the entry as the card answers it, with the key it may give."""
    return {"eimId": eim_id, "eimFqdn": EIM_FQDN_NAME, "eimIdType": 3,
            "eimPublicKeyData": ("eimPublicKey", kind("SubjectPublicKeyInfo").decode(PK_S_EIMSIGN)),
            "eimSupportedProtocol": (b"\x08", 5), "euiccCiPKId": ci}


def begin(ipad) -> list[str]:
    return ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()


def answered(ipad, problems: list[str], step: str, request: bytes, response: bytes) -> None:
    out, sw = ipad.store_data_script(request)
    if sw != 0x9000 or out != response:
        problems.append(f"{step}: answered {sw:04X} {out.hex().upper()}, owed {response.hex().upper()}")


def case_add_initial(ipad, identity) -> dict[str, list[str]]:
    """4.2.25.2: #01 Nominal, #01 Error associatedEimAlreadyExists (on the card #01 left), #03 ciPKUnknown on a fresh one."""
    del identity
    results = {}
    problems = begin(ipad)
    ok = encode("AddInitialEimResponse", ("addInitialEimOk", [("addOk", None)]))
    answered(ipad, problems, "#01 step 1", encode("AddInitialEimRequest", {"eimConfigurationDataList": [data(TEST_EIM_ID1)]}), ok)
    results["4.2.25.2 #01"] = problems
    problems = []
    answered(ipad, problems, "#01 Error step 2", encode("AddInitialEimRequest", {"eimConfigurationDataList": [data(TEST_EIM_ID2)]}),
             encode("AddInitialEimResponse", ("addInitialEimError", 2)))
    results["4.2.25.2 #01 Error"] = problems
    return results


def case_unknown_ci(ipad, identity) -> dict[str, list[str]]:
    del identity
    problems = begin(ipad)
    answered(ipad, problems, "#03 step 1", encode("AddInitialEimRequest", {"eimConfigurationDataList": [data(TEST_EIM_ID2, CI_PKI_RANDOM)]}),
             encode("AddInitialEimResponse", ("addInitialEimError", 3)))
    return {"4.2.25.2 #03": problems}


def case_get(ipad, identity) -> dict[str, list[str]]:
    """4.2.30.2 #01 on the fresh card; #02 after EIM_CONFIG_DATA1_WITH_CiPKId; #03 on a card with both eIMs."""
    del identity
    results = {}
    problems = begin(ipad)
    get = encode("GetEimConfigurationDataRequest", {})
    answered(ipad, problems, "#01 step 1", get, encode("GetEimConfigurationDataResponse", {"eimConfigurationDataList": []}))
    results["4.2.30.2 #01"] = problems
    ci = first_signing_id(ipad)
    problems = []
    answered(ipad, problems, "#02 initial condition", encode("AddInitialEimRequest", {"eimConfigurationDataList": [data(TEST_EIM_ID1, ci)]}),
             encode("AddInitialEimResponse", ("addInitialEimOk", [("addOk", None)])))
    problems += begin(ipad)
    answered(ipad, problems, "#02 step 1", get, encode("GetEimConfigurationDataResponse", {"eimConfigurationDataList": [got(TEST_EIM_ID1, ci)]}))
    results["4.2.30.2 #02"] = problems
    return results


def case_get_two(ipad, identity) -> dict[str, list[str]]:
    del identity
    problems = begin(ipad)
    ci = first_signing_id(ipad)
    both = [data(TEST_EIM_ID1, ci), data(TEST_EIM_ID2, ci)]
    answered(ipad, problems, "#03 initial condition", encode("AddInitialEimRequest", {"eimConfigurationDataList": both}),
             encode("AddInitialEimResponse", ("addInitialEimOk", [("addOk", None), ("addOk", None)])))
    problems += begin(ipad)
    out, sw = ipad.store_data_script(encode("GetEimConfigurationDataRequest", {}))
    one = encode("GetEimConfigurationDataResponse", {"eimConfigurationDataList": [got(TEST_EIM_ID1, ci), got(TEST_EIM_ID2, ci)]})
    other = encode("GetEimConfigurationDataResponse", {"eimConfigurationDataList": [got(TEST_EIM_ID2, ci), got(TEST_EIM_ID1, ci)]})
    if sw != 0x9000 or out not in (one, other):
        problems.append(f"#03 step 1: answered {sw:04X} {out.hex().upper()}")
    return {"4.2.30.2 #03": problems}


def case_reset(ipad, identity) -> dict[str, list[str]]:
    """eUICCMemoryReset with resetEimConfigData (clause 5.9.5): ok with eIMs, nothingToDelete without; the token kept."""
    del identity
    problems = begin(ipad)
    asked = dict(data(TEST_EIM_ID1), associationToken=-1)
    answered(ipad, problems, "a token asked for", encode("AddInitialEimRequest", {"eimConfigurationDataList": [asked]}),
             encode("AddInitialEimResponse", ("addInitialEimOk", [("associationToken", 1)])))
    reset = encode("EuiccMemoryResetRequest", {"resetOptions": (b"\x04", 6)})
    answered(ipad, problems, "the reset", reset, encode("EuiccMemoryResetResponse", {"resetResult": 1, "resetEimResult": 0}))
    answered(ipad, problems, "the reset again", reset, encode("EuiccMemoryResetResponse", {"resetResult": 1, "resetEimResult": 1}))
    ipad.card.reset()
    problems += begin(ipad)
    answered(ipad, problems, "a token again after a reset of the card", encode("AddInitialEimRequest", {"eimConfigurationDataList": [asked]}),
             encode("AddInitialEimResponse", ("addInitialEimOk", [("associationToken", 2)])))
    return {"5.9.5 resetEimConfigData": problems}


CASES = [case_add_initial, case_unknown_ci, case_get, case_get_two, case_reset]


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]).resolve()
    try:
        import pySim.esim.rsp  # noqa: F401

        sgp32()
        flash, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable, Unavailable) as error:
        print(f"skipped: the eIM configuration through urdos-host: {error}")
        return SKIP
    held = failed = 0
    for case in CASES:
        copy = work / f"{case.__name__}.flash"
        shutil.copy(flash, copy)
        ipad = sgp33_lib.Ipad(host, copy)
        try:
            results = case(ipad, identity)
        finally:
            ipad.close()
        for sequence, problems in results.items():
            if problems:
                failed += 1
                print(f"FAILED {case.__name__} {sequence}: {'; '.join(problems)}")
            else:
                held += 1
    print(f"the eIM configuration through urdos-host: {len(CASES)} cases, {held} sequences held, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
