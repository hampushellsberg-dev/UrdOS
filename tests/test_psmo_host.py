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

"""UrdOS test: the IPA's own functions of SGP.32 v1.3 (core/src/psmo.c) through urdos-host.

The workstation card on a flash image of the reference profile with the test identity (tests/sgp33_lib.py card_image),
driven as tests/sgp33_lib.py's S_IPAd drives it: PROC_EUICC_INITIALIZATION_SEQUENCE with TERMINAL_CAPABILITY_IPAd, a
logical channel with the ISD-R, STORE DATA. Each request is written and each answer expected by asn1tools on the ASN.1
module of SGP.32 v1.3 with the modules it imports (tools/vectors/eim_codec.py `load`), never taken from the card:

  GetConnectivityParameters 'BF5F'          parametersNotAvailable (clause 5.9.24)
  ImmediateEnable 'BF5A'                    noSessionContext: no download before it (clause 5.9.15)
  ProfileRollback 'BF58'                    rollbackNotAllowed: no package granted it (clause 5.9.16)
  ExecuteFallbackMechanism 'BF5D'           fallbackNotAvailable: no profile has the attribute (clause 5.9.20)
  ReturnFromFallback 'BF5E'                 fallbackNotAvailable (clause 5.9.21)
  ConfigureImmediateProfileEnabling 'BF59'  ok, with the address then the default SM-DP+ address of
                                            GetEuiccConfiguredAddresses (clause 3.4.5 step 4, NOTE); insufficientMemory
                                            for an OID beyond what the card keeps; both kept by the flash file into the
                                            next run of the card
  each request cut                          '6A 80'

Usage: test_psmo_host.py <urdos-mkimage> <urdos-host> <work dir>
Exit 77 (skipped) without asn1tools, pySim's module or the SGP.26 certificates.
"""
from __future__ import annotations

import os
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "tools" / "vectors"))

LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
PYSIM = pathlib.Path(os.environ.get("URDOS_PYSIM_CHECKOUT") or "/nonexistent/URDOS_PYSIM_CHECKOUT") / "pySim/esim/asn1/rsp"
SGP32 = LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"
ADDRESS = "smdp.example.test"


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__)
        return 2
    try:
        import eim_codec
        import sgp33_lib
    except ImportError as missing:
        print(f"skipped: {missing}")
        return 77
    if not PYSIM.exists() or not SGP32.exists():
        print("skipped: pySim's module or the SGP.32 v1.3 module is not on this machine")
        return 77
    spec, _parsed = eim_codec.load(PYSIM, SGP32)
    ref = eim_codec.Reference(spec)
    mkimage, host, work = argv[1], argv[2], pathlib.Path(argv[3])
    try:
        flash, _identity = sgp33_lib.card_image(mkimage, work)
    except sgp33_lib.Unavailable as why:
        print(f"skipped: {why}")
        return 77

    problems: list[str] = []
    checks = 0

    def expect(what: str, got: tuple[bytes, int], data: bytes, sw: int = 0x9000) -> None:
        nonlocal checks
        checks += 1
        if got != (data, sw):
            problems.append(f"{what}: {got[0].hex().upper()} {got[1]:04X}, expected {data.hex().upper()} {sw:04X}")

    def session() -> sgp33_lib.Ipad:
        ipad = sgp33_lib.Ipad(host, flash)
        problems.extend(ipad.initialization_sequence())
        problems.extend(ipad.open_channel_and_select_isdr())
        return ipad

    def answer(type_name: str, member: str, value: int) -> bytes:
        return ref.encode(type_name, {member: value})

    long_oid = "1.3" + ".1" * 32
    configure_all = ref.encode("ConfigureImmediateProfileEnablingRequest",
                               {"immediateEnableFlag": None, "defaultSmdpOid": "2.999.10.1", "defaultSmdpAddress": ADDRESS})
    configured = ref.encode("EuiccConfiguredAddressesResponse", {"defaultDpAddress": ADDRESS, "rootDsAddress": sgp33_lib.TEST_ROOT_DS_ADDRESS})
    addresses_request = ref.encode("EuiccConfiguredAddressesRequest", {})

    ipad = session()
    try:
        expect("GetConnectivityParameters", ipad.store_data(ref.encode("GetConnectivityParametersRequest", {})),
               ref.encode("GetConnectivityParametersResponse", ("connectivityParametersError", 1)))
        for flag in (False, True):
            expect(f"ImmediateEnable refreshFlag {flag}", ipad.store_data(ref.encode("ImmediateEnableRequest", {"refreshFlag": flag})),
                   answer("ImmediateEnableResponse", "immediateEnableResult", 4))
            expect(f"ProfileRollback refreshFlag {flag}", ipad.store_data(ref.encode("ProfileRollbackRequest", {"refreshFlag": flag})),
                   answer("ProfileRollbackResponse", "cmdResult", 1))
            expect(f"ExecuteFallbackMechanism refreshFlag {flag}",
                   ipad.store_data(ref.encode("ExecuteFallbackMechanismRequest", {"refreshFlag": flag})),
                   answer("ExecuteFallbackMechanismResponse", "executeFallbackMechanismResult", 6))
            expect(f"ReturnFromFallback refreshFlag {flag}", ipad.store_data(ref.encode("ReturnFromFallbackRequest", {"refreshFlag": flag})),
                   answer("ReturnFromFallbackResponse", "returnFromFallbackResult", 6))
        expect("ConfigureImmediateProfileEnabling, an OID of 33 octets",
               ipad.store_data(ref.encode("ConfigureImmediateProfileEnablingRequest", {"immediateEnableFlag": None, "defaultSmdpOid": long_oid})),
               answer("ConfigureImmediateProfileEnablingResponse", "configImmediateEnableResult", 1))
        expect("ConfigureImmediateProfileEnabling", ipad.store_data(configure_all),
               answer("ConfigureImmediateProfileEnablingResponse", "configImmediateEnableResult", 0))
        expect("GetEuiccConfiguredAddresses after it", ipad.store_data(addresses_request), configured)
        # Each request cut after its tag, and with a length one more than is there: '6A 80' (SGP.22 v2.7 clause 5.7.2).
        for name, request in (("BF5A", ref.encode("ImmediateEnableRequest", {"refreshFlag": False})),
                              ("BF58", ref.encode("ProfileRollbackRequest", {"refreshFlag": False})),
                              ("BF59", configure_all), ("BF5D", ref.encode("ExecuteFallbackMechanismRequest", {"refreshFlag": True})),
                              ("BF5E", ref.encode("ReturnFromFallbackRequest", {"refreshFlag": True})),
                              ("BF5F", ref.encode("GetConnectivityParametersRequest", {}))):
            expect(f"{name} cut", ipad.store_data(request[:2] + bytes([request[2] + 1]) + request[3:]), b"", 0x6A80)
            expect(f"{name} with nothing behind its tag", ipad.store_data(request[:2]), b"", 0x6A80)
    finally:
        ipad.close()

    # The next run of the card on the same flash file: the configuration kept, still no session context.
    ipad = session()
    try:
        expect("GetEuiccConfiguredAddresses in the next run", ipad.store_data(addresses_request), configured)
        expect("ImmediateEnable in the next run", ipad.store_data(ref.encode("ImmediateEnableRequest", {"refreshFlag": False})),
               answer("ImmediateEnableResponse", "immediateEnableResult", 4))
        expect("ConfigureImmediateProfileEnabling, nothing in it: deactivated",
               ipad.store_data(ref.encode("ConfigureImmediateProfileEnablingRequest", {})),
               answer("ConfigureImmediateProfileEnablingResponse", "configImmediateEnableResult", 0))
    finally:
        ipad.close()

    for problem in problems:
        print(f"FAILED {problem}")
    print(f"the IPA's functions through urdos-host: {checks} answers held to asn1tools, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
