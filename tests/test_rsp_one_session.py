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

"""UrdOS test: one RSP session at a time beside the active IPAe, end to end.

urdos-host of the default build (the IPAe in it) on the card image of tests/sgp33_lib.py, driven through urdos-host
--stdin by the device, the eIM and the SM-DP+ of tests/test_ipae_download.py (all Python, none of them the card's
code), with a terminal beside them that runs RSP sessions of its own through STORE DATA to the ISD-R (the S_IPAd of
tests/sgp33_download.py, which plays an LPAd or an IPAd by what the terminal declared in TERMINAL CAPABILITY).

The rule: whichever of the terminal's RSP session and the IPAe's began first runs to its end, and the card holds the other
until it has. A terminal's command cannot wait inside the card: its function is answered '69 85' (Conditions of use not
satisfied, SGP.22 v2.7 clauses 3.1.5 and 5.7.2) and the IPAe's session goes on as it was. The IPAe's poll that falls due
in the terminal's session starts nothing, and the turn after the terminal's session ended starts it.

Cases:
- lpad-idle: a Device with an LPAd alone ('83' LPDd, no '84'; the IPAe active, SGP.32 v1.3 clause 3.8.4), eim1 configured in
  an earlier card session that declared the IPAd: the IPAe polls and gets no package, then the LPAd downloads
  PROFILE_OPERATIONAL1 whole (a Profile Installation Result with success, verified with CERT.EUICC.ECDSA).
- lpad-held: the IPAe's indirect download is under way (after its AuthenticateServer); the LPAd's GetEUICCChallenge,
  CancelSession and a first segment of a package are answered '69 85'; the IPAe's download installs whole (its result to
  the eIM by HandleNotification), and then the LPAd downloads PROFILE_OPERATIONAL2 whole.
- poll-during-lpad: the LPAd's download is under way (after PrepareDownload); the IPAe's timer expires and a Location status
  comes: no proactive command; the package's segments go on, and the last one's answer announces the IPAe's command: the
  poll runs after, with no new trigger.
- ipad-held: lpad-held with an IPAd that activated the IPAe by IpaeActivationRequest
  (the terminal's session, whoever drives it).

Usage: test_rsp_one_session.py <urdos-mkimage> <urdos-host> <work dir> [case ...]
        (exit 77: skipped, the SGP.26 certificates, the library or a Python module are not on this machine)
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))

import sgp33_lib  # noqa: E402

SKIP = 77
CAPABILITY_LPAD = bytes.fromhex("80AA000005A903830102")  # '83' b2 LPDd alone (SGP.22 v2.7 clause 3.4.2, Table 7), no '84'
CONFLICT = 0x6985


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CASES = {
    "lpad-idle": {"lpad": True, "trigger": None},
    "lpad-held": {"lpad": True, "trigger": "empty"},
    "poll-during-lpad": {"lpad": True, "trigger": None, "poll_during": True},
    "ipad-held": {"lpad": False, "trigger": "empty"},
}


def settle(device, card) -> None:
    """The device's turn after the terminal's commands: a command the card issued in one of their turns is announced by the
    next status that can carry it ('91 XX' only on a normal ending, TS 102 221 v18.4 clause 7.4.2.2), so a STATUS of the
    terminal asks for it before the device goes on."""
    _d, sw = card._raw(bytes([0x80, 0xF2, 0x00, 0x00, 0x00]))
    if sw >> 8 in (0x91, 0x90):
        device.sw = sw


def card_up(tid, case, mkimage, host, work, asn1, ref, seed):
    """The card with eim1 configured, the device and the eIM; the terminal as the case declares it, its ISD-R selected."""
    sgp33_download = tid.sgp33_download
    flash, identity = sgp33_lib.card_image(mkimage, work)
    ipad = sgp33_lib.Ipad(host, flash)
    card = ipad.card
    problems: list[str] = []
    smdp = sgp33_download.Smdp(ipad, identity, curve="NIST", seed=f"one session {seed}")
    tls_files, tls_spki = tid.tls_material(work)
    for label, apdu in (("TERMINAL CAPABILITY", tid.CAPABILITY_IPAD), ("TERMINAL PROFILE", tid.PROFILE)):
        _d, sw = card.send(apdu)
        if label == "TERMINAL PROFILE" and sw >> 8 == 0x91:
            sw = tid.os_event_list(card, ref, sw)
        if sw != 0x9000:
            raise RuntimeError(f"{label} answered {sw:04X}")
    problems += ipad.open_channel_and_select_isdr()
    _d, sw = ipad.store_data_script(tid.add_initial_eim(asn1, tls_spki, smdp.pki.ci_id, True))
    if sw != 0x9000:
        raise RuntimeError(f"AddInitialEim answered {sw:04X}")
    trigger = {"eimTransactionId": tid.EIM_TX} if case["trigger"] == "empty" else None
    eim = tid.Eim(asn1, tid.sgp33_download.rsp(), smdp, tls_files, trigger, problems, {})
    eim.imei = ref.IMEI
    device = tid.Device(card, ref, eim, [])
    if case["lpad"]:
        # A new card session whose terminal declares an LPAd alone: eim1 stays on the platform, the IPAe is active.
        card.reset()
        _d, sw = card.send(CAPABILITY_LPAD)
        if sw != 0x9000:
            raise RuntimeError(f"TERMINAL CAPABILITY (LPAd) answered {sw:04X}")
        problems += ipad.open_channel_and_select_isdr()
        _d, sw = card.send(tid.PROFILE)
        device.sw = tid.os_event_list(card, ref, sw) if sw >> 8 == 0x91 else sw
    else:
        activation = asn1.encode("IpaeActivationRequest", {"ipaeOption": (b"\x80", 1)})
        _raw, sw = card._raw(bytes([ipad.cla(0x80), 0xE2, 0x91, 0x00, len(activation)]) + activation)
        if sw >> 8 == 0x61:
            _raw, sw = card._raw(bytes([ipad.cla(0x00), 0xC0, 0x00, 0x00, sw & 0xFF]))
        device.sw = sw
    return ipad, card, identity, smdp, eim, device, problems


def ipae_download_judged(name, eim) -> list[str]:
    """The IPAe's indirect download whole, as tests/test_ipae_download.py's judge holds an installing case: the exchanges of
    clause 3.2.3.2 in order, the result by HandleNotification, the session ended with GetEimPackage."""
    wanted = ["getEimPackageRequest", "initiateAuthenticationRequestEsipa", "authenticateClientRequestEsipa",
              "getBoundProfilePackageRequestEsipa", "handleNotificationEsipa"]
    problems = []
    if eim.log[:len(wanted)] != wanted:
        problems.append(f"{name}: the IPAe's exchanges were {eim.log}")
    if eim.pir is None:
        problems.append(f"{name}: no Profile Installation Result of the IPAe's download by HandleNotification")
    if eim.log[-1:] != ["getEimPackageRequest"]:
        problems.append(f"{name}: the IPAe's session did not end with GetEimPackage: {eim.log}")
    return problems


def run_case(name, case, tid, mkimage, host, work, asn1, ref) -> list[str]:
    sgp33_download = tid.sgp33_download
    module = sgp33_download.rsp()
    ipad, card, identity, smdp, eim, device, problems = card_up(tid, case, mkimage, host, work, asn1, ref, name)
    try:
        if case["trigger"] is None and not case.get("poll_during"):
            device.run()
            if eim.log != ["getEimPackageRequest"] or not eim.done:
                problems.append(f"{name}: the IPAe's poll was {eim.log}")
            polls = len(eim.log)
            _aid, more = sgp33_download.install(ipad, identity, 1, seed=f"{name} lpad", step=f"{name}: the LPAd's download")
            problems += more
            if len(eim.log) != polls:
                problems.append(f"{name}: the eIM was reached during the LPAd's download: {eim.log}")
            return problems

        if case["trigger"] == "empty":
            # The IPAe's download up to its PrepareDownload: its RSP session is open in the card, and a segment would be the
            # package loader's.
            steps = 0
            while "getBoundProfilePackageRequestEsipa" not in eim.log and steps < 20000 and device.step():
                steps += 1
            if "getBoundProfilePackageRequestEsipa" not in eim.log:
                return problems + [f"{name}: the IPAe's download did not reach GetBoundProfilePackage: {eim.log}"]
            tries = (("GetEUICCChallenge", module.encode("GetEuiccChallengeRequest", {})),
                     ("CancelSession", module.encode("CancelSessionRequest", {"transactionId": bytes(16), "reason": 0})),
                     ("a first segment of a package", bytes.fromhex("BF3600")))
            for label, request in tries:
                data, sw = ipad.store_data(request)
                if sw != CONFLICT or data:
                    problems.append(f"{name}: the terminal's {label} in the IPAe's session answered {sw:04X} {data.hex()[:32]}")
            settle(device, card)
            device.run()
            problems += ipae_download_judged(name, eim)
            # The IPAe's session over: the terminal's download is taken whole.
            _aid, more = sgp33_download.install(ipad, identity, 2, seed=f"{name} after", step=f"{name}: the terminal's download after")
            return problems + more

        # poll-during-lpad: the IPAe's first poll, then the LPAd's session; the timer expires inside it.
        device.run()
        if eim.log != ["getEimPackageRequest"]:
            return problems + [f"{name}: the IPAe's first poll was {eim.log}"]
        lpad = sgp33_download.Smdp(ipad, identity, "NIST", seed=f"{name} lpad")
        problems += lpad.mutual_authentication(f"{name}: the LPAd's authentication")
        data, sw = lpad.prepare_download("NO_CC")
        problems += lpad.check_prepare_ok(data, sw, f"{name}: the LPAd's PrepareDownload")
        if problems:
            return problems
        if 1 not in device.timers:
            return problems + [f"{name}: the IPAe's poll timer is not running ({device.timers})"]
        device.timers.pop(1)
        for envelope in ("ENV_TIMER_1", "ENV_LOCATION_NORMAL"):
            device.envelope(device.envelopes[envelope])
            if device.sw != 0x9000:
                problems.append(f"{name}: {envelope} in the LPAd's session answered {device.sw:04X}: the IPAe was not held")
        bpp = lpad.generate_bpp(conf="PROF1", meta=sgp33_download.metadata("OP_PROF1"), upp_der=sgp33_download.upp(1))
        for part in ("seg_init", "seg_a0", "seg_a1"):
            problems += sgp33_download.expect_no_data(lpad.script(getattr(bpp, part)), f"{name}: the LPAd's {part}")
        answers, _total = sgp33_download.answers_of(lpad.script(bpp.seg_a3))
        if not answers or not answers[-1][1]:
            return problems + [f"{name}: no Profile Installation Result for the LPAd's package"]
        pir, last_sw = answers[-1][1], answers[-1][2]
        more, _info = lpad.check_pir(pir, f"{name}: the LPAd's PIR", ("success",), iccid=sgp33_download.ICCID_OP_PROF1)
        problems += more
        if len(eim.log) != 1:
            problems.append(f"{name}: the eIM was reached during the LPAd's session: {eim.log}")
        # The LPAd's session ended with the result: the IPAe's poll that waited starts in the turn after, unasked.
        if last_sw >> 8 != 0x91:
            problems.append(f"{name}: the last segment's answer {last_sw:04X} announces no command of the IPAe")
        # The poll delivers what the card made meanwhile, the LPAd's result among it (SGP.32 v1.3 clause 3.7): the eIM holds
        # it to the LPAd's SM-DP+ session.
        device.sw = last_sw
        eim.done = False
        eim.smdp = lpad
        device.run()
        if eim.log[1:2] not in (["getEimPackageRequest"], ["handleNotificationEsipa"]) or eim.log[-1:] != ["getEimPackageRequest"]:
            problems.append(f"{name}: after the LPAd's session the eIM saw {eim.log}")
        return problems
    finally:
        card.close()


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print(__doc__)
        return 2
    mkimage, host, work = argv[1], argv[2], pathlib.Path(argv[3])
    names = argv[4:] or list(CASES)
    try:
        tid = load("urdos_test_ipae_download", ROOT / "tests/test_ipae_download.py")
        import sgp33_download as module  # noqa: PLC0415
        tid.sgp33_download = module
        codec = load("urdos_eim_codec_vectors", ROOT / "tools/vectors/eim_codec.py")
        sgp32 = tid.LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"
        if not sgp32.exists() or not tid.PYSIM_RSP.exists():
            raise sgp33_lib.Unavailable("the SGP.32 v1.3 module or pySim's rsp folder")
        asn1, _parsed = codec.load(tid.PYSIM_RSP, sgp32)
        ref = load("urdos_ipae_reference", ROOT / "tests/ipae_reference.py")
    except (sgp33_lib.Unavailable, ImportError) as missing:
        print(f"skipped: {missing}")
        return SKIP
    work.mkdir(parents=True, exist_ok=True)
    total = 0
    for name in names:
        with tempfile.TemporaryDirectory(dir=work) as scratch:
            try:
                problems = run_case(name, CASES[name], tid, mkimage, host, pathlib.Path(scratch), asn1, ref)
            except sgp33_lib.Unavailable as missing:
                print(f"skipped: {missing}")
                return SKIP
        for problem in problems:
            print("PROBLEM", problem)
        print(f"{name}: {'held' if not problems else 'FAILED'}")
        total += len(problems)
    print(f"one RSP session at a time beside the IPAe: {len(names)} cases, {total} problems")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
