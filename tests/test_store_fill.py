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

"""UrdOS test: how many copies of the GSMA TS.48 test
profile the Pico 2's store takes.

The card on a flash file of the Pico 2's store (256:4096:383, ports/pico2/board.h PICO2_STORE_SIZE; urdos-host formats
it with as many logical pages as the board's firmware does), its identity packed as tests/sgp33_lib.py packs it.
Copies of TS.48 v7.0 (NoBERTLV_NoRAMRFM, the copy tests/data/download/load.log loaded: saip_edit.py --without-csim
--without-os-files --des-as-aes), each with an ICCID of its own (8988..., the ten octets of the header's and
EF.ICCID's one replaced, nothing else), are downloaded by the S_SM-DP+ of tests/sgp33_download.py one after the other,
the card's own rules deciding the room: each download a new session (Common Mutual Authentication, PrepareDownload,
the bound profile package), its Profile Installation Result read, the pending Notifications sent and removed after it
so that their places are no limit. The image has SLOTS profile slots (urdos-mkimage --slots; the default is 16 and the
platform's room, a quarter of the store's pages, holds about 24 copies), so that the store and not the registry ends
the loop: at the first download the card refuses, or at COPIES_MAX. The count is printed with what ended it, and has
to be the store's room: fewer copies than the slots, the refusal installFailedDueToInsufficientMemoryForProfile, and
the free memory EUICCInfo2 names after the last copy less than two copies' average; at least COPIES_MIN. The profiles
installed are then each listed by GetProfilesInfo, and the refused one is not there. The slot count's parameter is
checked on the way: --platform names 16 slots for an image made without it and SLOTS with it, and 1 and 65 refused.

Usage: test_store_fill.py <urdos-mkimage> <urdos-host> <work dir> <TS.48 package>
Skipped (77) where the SGP.26 certificates, pySim or the package are not on the machine.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
SKIP = 77
GEOMETRY = "256:4096:383"
COPIES_MIN = 8
COPIES_MAX = 64
SLOTS = 32
SLOTS_DEFAULT = 16


FREE_PREFIX = bytes.fromhex("840F8101008204")  # extCardResource: '82' the free non-volatile memory (core/src/isdr.c)


def free_memory(ipad) -> int:
    """GetEUICCInfo2's free non-volatile memory, in octets (tests/test_rsp_test_profile.py reads it the same way)."""
    data, sw = ipad.store_data(bytes.fromhex("BF2200"))
    at = data.find(FREE_PREFIX)
    if sw != 0x9000 or at < 0:
        raise RuntimeError(f"GetEUICCInfo2: {sw:04X} without extCardResource")
    return int.from_bytes(data[at + len(FREE_PREFIX):at + len(FREE_PREFIX) + 4], "big")


def swapped(octets: bytes) -> bytes:
    """EF.ICCID's (and the metadata's) form of the header's ICCID: each octet's nibbles swapped."""
    return bytes(((b & 0x0F) << 4) | (b >> 4) for b in octets)


def package_iccid(der: bytes) -> bytes:
    """The ten octets of the ProfileHeader's iccid ([3], '83 0A'), in the first element."""
    import saip_edit

    header = saip_edit.split(der)[0]
    content = header[1]
    at = content.find(b"\x83\x0a")
    if header[0][:1] != b"\xa0" or at < 0:
        raise RuntimeError("the package's first element is no ProfileHeader with an ICCID")
    return content[at + 2:at + 12]


def clear_notifications(ipad, dl) -> list[str]:
    module = dl.rsp()
    for _ in range(8):
        data, sw = ipad.store_data(module.encode("RetrieveNotificationsListRequest", {}))
        kind, items = module.decode("RetrieveNotificationsListResponse", data)
        if kind != "notificationList" or not items:
            return []
        for choice, value in items:
            if choice == "profileInstallationResult":
                number = value["profileInstallationResultData"]["notificationMetadata"]["seqNumber"]
            else:
                number = value["tbsOtherNotification"]["seqNumber"]
            ipad.store_data(module.encode("NotificationSentRequest", {"seqNumber": number}))
    return ["the pending Notifications are not removed in 8 rounds"]


def download(ipad, identity, number: int, iccid: bytes, upp: bytes, first: bool) -> tuple[bool, list[str]]:
    """One download; (installed, what the card said when it was not, or the test's problems)."""
    import sgp33_download as dl
    import test_sgp33_download as t

    if first:
        smdp, problems = t.start(ipad, identity, f"fill/{number}")
    else:
        smdp = dl.Smdp(ipad, identity, "NIST", seed=f"fill/{number}")
        problems = smdp.mutual_authentication(f"copy {number}")
        if not problems:
            data, sw = smdp.prepare_download("NO_CC")
            problems = smdp.check_prepare_ok(data, sw, f"copy {number} PrepareDownload")
    if problems:
        return False, problems
    # #METADATA_OP_PROF1 without its profileOwner: the copies' IMSI is TS.48's (001 01), not that operator's.
    value = {k: v for k, v in dl.metadata_value("OP_PROF1").items() if k != "profileOwner"}
    meta = dl.v27().encode("StoreMetadataRequest", {**value, "iccid": iccid})
    bpp = smdp.generate_bpp(meta=meta, upp_der=upp)
    for name in ("seg_init", "seg_a0", "seg_a1", "seg_a2", "seg_a3"):
        if not getattr(bpp, name, None):
            continue
        answers, _ = dl.answers_of(smdp.script(getattr(bpp, name)))
        _, data, sw = answers[-1]
        if sw != 0x9000 or (data and name != "seg_a3"):
            # The card ended the download early: its Profile Installation Result says why.
            if data:
                problems, _ = smdp.check_pir(data, f"copy {number}", ("success",), iccid=iccid)
                return False, problems or [f"copy {number}: a result before the last segment"]
            return False, [f"copy {number}: {name} answered {sw:04X}"]
        if name == "seg_a3":
            problems, _ = smdp.check_pir(data, f"copy {number}", ("success",), iccid=iccid)
            return not problems, problems
    return False, [f"copy {number}: no Profile Installation Result"]


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__)
        return 2
    mkimage, host, work, package = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]).resolve(), pathlib.Path(sys.argv[4])
    if not package.exists():
        print(f"skipped: no TS.48 package at {package}")
        return SKIP
    try:
        import pySim.esim.saip  # noqa: F401
        import sgp33_lib

        _, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable) as error:
        print(f"skipped: the store's fill: {error}")
        return SKIP
    import sgp33_download as dl

    edited = work / "ts48-fill.der"
    made = subprocess.run([sys.executable, str(HERE / "saip_edit.py"), str(package), str(edited), "--without-csim", "--without-os-files",
                           "--des-as-aes"], capture_output=True, text=True, timeout=120)
    if made.returncode != 0:
        print(f"FAILED: saip_edit.py: {made.stdout}{made.stderr}")
        return 1
    base = edited.read_bytes()
    # The package's header writes the ICCID's digits in order, EF.ICCID with each octet's nibbles swapped: once each.
    old = package_iccid(base)
    if base.count(old) != 1 or base.count(swapped(old)) != 1:
        print(f"FAILED: the package's ICCID {old.hex().upper()} is {base.count(old)} times in it and {base.count(swapped(old))} times "
              "swapped, not once in the header and once in EF.ICCID")
        return 1
    script = str(sgp33_lib.ROOT / "tests/data/reference.prov")
    failures: list[str] = []
    # The slot count's parameter: the default, the value given, and two refused.
    for slots, want in ((None, SLOTS_DEFAULT), ("1", None), ("65", None), (str(SLOTS), SLOTS)):
        flash = work / "fill.flash"
        flash.unlink(missing_ok=True)
        made = subprocess.run([mkimage] + (["--slots", slots] if slots else []) + ["--flash", GEOMETRY, script, str(flash), str(identity)],
                              capture_output=True, text=True, timeout=120)
        if want is None:
            if made.returncode != 2:
                failures.append(f"urdos-mkimage --slots {slots}: exit {made.returncode}, not 2 (refused)")
            continue
        if made.returncode != 0:
            print(f"FAILED: no image on {GEOMETRY} with --slots {slots}: {made.stderr}")
            return 1
        shown = subprocess.run([mkimage, "--platform", str(flash)], capture_output=True, text=True, timeout=120).stdout
        if f" slots {want} " not in shown:
            failures.append(f"urdos-mkimage --slots {slots}: --platform does not name {want} slots: {shown[:300]}")
    installed: list[bytes] = []
    ended = f"the test's bound of {COPIES_MAX} copies"
    ipad = sgp33_lib.Ipad(host, flash)
    free: list[int] = []
    try:
        for number in range(COPIES_MAX):
            # The metadata names EF.ICCID's value (SGP.22 v2.7 clause 5.5.5: installFailedDueToDataMismatch otherwise).
            digits = bytes.fromhex(f"898821{number:014d}")
            iccid = swapped(digits)
            upp = base.replace(old, digits).replace(swapped(old), iccid)
            ok, said = download(ipad, identity, number, iccid, upp, first=(number == 0))
            failures += clear_notifications(ipad, dl)
            free.append(free_memory(ipad))
            if not ok:
                ended = f"copy {number + 1} refused: " + "; ".join(said)[:600]
                refused = iccid
                break
            installed.append(iccid)
        else:
            refused = None
        for iccid in installed:
            data, sw = dl.Smdp(ipad, identity, "NIST", seed="fill/list").profile_info(iccid)
            _, _, problems = dl.one_profile(data, sw, f"GetProfilesInfo {iccid.hex().upper()}")
            failures += problems
        if refused is not None:
            data, sw = dl.Smdp(ipad, identity, "NIST", seed="fill/list").profile_info(refused)
            failures += dl.empty_list(data, sw, f"GetProfilesInfo of the refused copy {refused.hex().upper()}")
    except Exception as error:  # noqa: BLE001  (a test fault or a card answer nothing reads)
        failures.append(f"{type(error).__name__}: {error}")
    finally:
        ipad.close()
    print(f"the Pico 2's store ({GEOMETRY}) took {len(installed)} copies of TS.48 v7.0 (NoBERTLV_NoRAMRFM, edited as load.log's); "
          f"ended by {ended}")
    # The store's room: the free memory EUICCInfo2 names after each copy, what one copy took on average, and the copies
    # that room holds; the count has to be that room, reached before the slots.
    room = len(installed)
    if len(installed) >= 2 and len(free) >= len(installed):
        each = (free[0] - free[len(installed) - 1]) / (len(installed) - 1)
        room = len(installed) + (int(free[len(installed) - 1] // each) if each > 0 else 0)
        print(f"free non-volatile memory after the first copy {free[0]}, after the last {free[len(installed) - 1]}: "
              f"{each:.0f} octets a copy, room for {room} copies in all")
    print(f"the store's room: {len(installed)} copies of TS.48 on {GEOMETRY} ({SLOTS} slots)")
    if len(installed) < COPIES_MIN:
        failures.append(f"{len(installed)} copies, fewer than {COPIES_MIN}")
    # The store's end: installFailedDueToInsufficientMemoryForProfile(10), the PEStatus not-enough-memory's (SGP.22 v2.7
    # clause 2.5.6, Table 4b), before the slots, and the free memory after the last copy less than two copies' average
    # (job36: 40,136 octets left, 26,158 a copy on average, and the next copy refused).
    if room > len(installed) + 1 or len(installed) >= SLOTS - 1 or "'errorReason': 10" not in ended:
        failures.append(f"the loop was not ended by the store's room: {len(installed)} copies, room for {room}, ended by {ended[:200]}")
    for line in failures[:200]:
        print(f"FAILED: {line}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
