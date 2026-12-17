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

"""UrdOS test: the keys of a Test Profile at installation (SGP.22 v2.7 clauses 5.5.5 and 2.4.5.3, page 29).

Clause 5.5.5: "If the Profile is a Test Profile, the eUICC SHALL: Check if the key(s) for network authentication follow
the requirements defined in section 2.4.5.3", where a key complies when it is "(1) All bits except the lowest 32 bits
set to zero", "(2) '00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F'" (the Test USIM's default K, TS 34.108 v15.2
clause 8.2), or "(3) Any arbitrary value, if the network authentication algorithm is the Test Algorithm ... or the IMSI
value complies with the Test USIM IMSI defined in Section 8.3.2.2 of 3GPP TS 34.108" ('09 10 10' and the last three
digits in the ranges of page 1027). "On any error during the processing of a Profile Element or the failure on any of
the above verifications, the Profile installation SHALL be stopped and the ISD-P and all the related Profile Components
SHALL be deleted": the result is loadProfileElements with testProfileInstallFailedDueToInvalidNaaKey (14, Table 4a), no
profile is left, also after a power cycle, and once the result is removed the card holds what a fresh card holds after
a download refused at StoreMetadata, before any of the profile was installed: EUICCInfo2 the same, and the platform's
store (urdos-mkimage --platform) the same files with the same content, objects, slot records and pages of profiles. The
one difference the clause leaves is where entries lie in the platform file system's node table: a download that got as
far as the profile's table and metadata files had those in node slots when its result's notifications file was made, so
that file's entry lies higher than in the control (the freed slots are taken by the next file), and a table's unit
keeps the page its first write took (urdos/platform.h: "every other unit takes a page at its first write"). So
EUICCInfo2's free memory may be lower than the control's by exactly the pages of the platform's tables that the
control's store has none for, every one of them below the file system's content (with the tagged store's 232-octet
unit, the notifications file '7300' is node 13, octets 448 to 479, which reach unit 2; in the control it is node 12).

No SGP.23 v1.14 sequence holds the card to this; the downloads are tests/sgp33_download.py's S_SM-DP+ with
PROFILE_OPERATIONAL1 (SGP.23 v1.14 Annex E) and #METADATA_OP_PROF1's names with profileClass test (0), the key, the
algorithm and EF IMSI changed per sequence. Expectations come from the clauses, never from the card.

Usage: test_rsp_test_profile.py <urdos-mkimage> <urdos-host> <work dir>
Skipped (77) where the SGP.26 certificates or pySim are not on the machine.
"""
from __future__ import annotations

import copy
import pathlib
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
SKIP = 77

ARBITRARY_KEY = bytes.fromhex("A5C3F00F5AA55AA5C3F00F5A11223344")
LOW_32_KEY = bytes(12) + bytes.fromhex("12345678")
# TS 34.108 v15.2 clause 8.3.2.2: '09 10 10', then digits; IMSI 001010000000100 ends in 100, inside "063 to 125".
TEST_USIM_IMSI = bytes.fromhex("080910100000001000")
# The same beginning, ending in 789, which no range of the clause holds.
NOT_TEST_USIM_IMSI = bytes.fromhex("080910100000007098")


def elements(key: bytes, algorithm: int, imsi: bytes | None):
    """PROFILE_OPERATIONAL1 with its akaParameter's algorithm and key, and EF IMSI, as a sequence asks. Tuak (2) takes a
    TOPc of 32 octets and algorithmOptions '01' (a 256-bit key) or '00' (128-bit), as tests/test_upp_aka.py installs them."""
    import sgp33_download as dl

    out = []
    for name, value in copy.deepcopy(dl.profile_elements(1)):
        if name == "akaParameter":
            value["algoConfiguration"][1]["algorithmID"] = algorithm
            value["algoConfiguration"][1]["key"] = key
            if algorithm == 2:
                value["algoConfiguration"][1]["opc"] = bytes(range(32))
                value["algoConfiguration"][1]["algorithmOptions"] = b"\x01" if len(key) == 32 else b"\x00"
        if imsi is not None and isinstance(value, dict) and "ef-imsi" in value:
            value["ef-imsi"] = [("fillFileContent", imsi)]
        out.append((name, value))
    return out


def package(key: bytes, algorithm: int = 1, imsi: bytes | None = None) -> bytes:
    from pySim.esim import saip

    der = b""
    for element in elements(key, algorithm, imsi):
        der += saip.asn1.encode("ProfileElement", element)
    return der


def test_metadata() -> bytes:
    """#METADATA_OP_PROF1's iccid and names, profileClass test (SGP.22 v2.7 clause 5.5.3: "test(0)")."""
    import sgp33_download as dl

    value = {"iccid": dl.ICCID_OP_PROF1, "serviceProviderName": dl.SP_NAME1, "profileName": dl.NAME_OP_PROF1, "profileClass": 0}
    der = dl.v27().encode("StoreMetadataRequest", value)
    if dl.v27().decode("StoreMetadataRequest", der).get("profileClass") != 0:
        raise RuntimeError("profileClass test lost in the encoding")
    return der


FREE_PREFIX = bytes.fromhex("840F8101008204")  # extCardResource: '81' applications, '82' free non-volatile memory (core/src/isdr.c)


def free_memory(info2: bytes) -> int:
    """The free non-volatile memory of an EUICCInfo2 answer, in octets."""
    at = info2.find(FREE_PREFIX)
    if at < 0 or info2.find(FREE_PREFIX, at + 1) >= 0:
        raise RuntimeError(f"no single extCardResource in {info2.hex().upper()}")
    return int.from_bytes(info2[at + len(FREE_PREFIX):at + len(FREE_PREFIX) + 4], "big")


def without_free(info2: bytes) -> bytes:
    """The answer with its free memory's four octets set to zero: everything else is compared octet for octet."""
    at = info2.find(FREE_PREFIX) + len(FREE_PREFIX)
    return info2[:at] + bytes(4) + info2[at + 4:]


def platform(mkimage: str, flash: pathlib.Path) -> dict:
    """What urdos-mkimage --platform prints of a flash file, read into the parts the comparison takes."""
    import subprocess

    out = subprocess.run([mkimage, "--platform", str(flash)], capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        raise RuntimeError(f"urdos-mkimage --platform {flash.name}: {out.stderr.strip()}")
    held: dict = {"files": [], "objects": [], "slots": [], "units": set()}
    for line in out.stdout.splitlines():
        words = line.replace(",", "").split()
        if line.startswith("unit "):
            held["unit"], held["room"] = int(words[1]), int(words[9])
        elif line.startswith("platform fs:"):
            held["data_start"] = int(words[words.index("data_start") + 1])
            held["fs_room"] = int(words[words.index("room") + 1])
        elif line.startswith("platform slice units with a page:"):
            held["units"] = {int(w) for w in line.split(":")[1].split()}
        elif line.startswith("pages:"):
            held["pages"] = dict(zip(words[1::2], (int(w) for w in words[2::2])))
        elif line.startswith("slot "):
            held["slots"].append(line)
        elif line.startswith(("file ", "pin ", "puk ")):
            held["files"].append(line)
        elif line.startswith("object "):
            # The card's seed for its random numbers (kind 4 under the MF) changes with every use: its place, not its value.
            held["objects"].append(line.split(" data=")[0] if line.startswith("object kind=4 variant=00 ") else line)
    return held


def store_difference(mkimage: str, flash: pathlib.Path, control_flash: pathlib.Path, free: int, control_free: int) -> list[str]:
    """
    Step 7, after the power-off: the store of the card after the refused download against the control's. The same files
    with the same content, PINs, objects, slot records, profile and ISD-A pages and live content of the platform's file
    system; the platform's slice may have a page for more units than the control's, each of them a unit of the tables
    (below the content), and EUICCInfo2's free memory is lower by exactly those pages.
    """
    have, want = platform(mkimage, flash), platform(mkimage, control_flash)
    problems = []
    for part in ("files", "objects", "slots"):
        if have[part] != want[part]:
            extra = [line[:120] for line in have[part] if line not in want[part]]
            gone = [line[:120] for line in want[part] if line not in have[part]]
            problems.append(f"step 7: the platform's {part} differ from the control's: kept {extra}, missing {gone}")
    for owner in ("profile", "isd-a"):
        if have["pages"].get(owner) != want["pages"].get(owner):
            problems.append(f"step 7: {have['pages'].get(owner)} {owner} pages where the control has {want['pages'].get(owner)}")
    if have["fs_room"] != want["fs_room"]:
        problems.append(f"step 7: the platform's file system has room {have['fs_room']} where the control's has {want['fs_room']}")
    more = have["units"] - want["units"]
    if want["units"] - have["units"]:
        problems.append(f"step 7: units {sorted(want['units'] - have['units'])} of the platform have no page where the control's have one")
    beyond = [u for u in sorted(more) if (u + 1) * have["unit"] > have["data_start"]]
    if beyond:
        problems.append(f"step 7: units {beyond} of the platform's slice hold content the control's store has no page for")
    if free != control_free - len(more) * have["unit"] or have["room"] * have["unit"] != free:
        problems.append(f"step 7: free memory {free} where the control's {control_free} less {len(more)} table pages of {have['unit']} "
                        f"octets is {control_free - len(more) * have['unit']} (the store's room: {have['room']} pages)")
    return problems


def one(ipad, identity, seed: str, upp: bytes, accepted: bool, control: bytes = b"") -> list[str]:
    import sgp33_download as dl
    import test_sgp33_download as t

    smdp, problems = t.start(ipad, identity, seed)
    if problems:
        return problems
    bpp = smdp.generate_bpp(meta=test_metadata(), upp_der=upp)
    problems = t.segments(smdp, bpp, ["seg_init", "seg_a0", "seg_a1"], ["IC4", "IC5", "IC6"])
    if problems:
        return problems
    if accepted:
        pir, problems = dl.expect_data_last(smdp.script(bpp.seg_a3), "step 1 <BPP_SEG_A3>")
        if problems:
            return problems
        more, _ = smdp.check_pir(pir, "step 1", ("success",), iccid=dl.ICCID_OP_PROF1)
        return more
    problems, info = t.pir_one(smdp, bpp, "seg_a3", "step 1", ("error", "loadProfileElements", ("testProfileInstallFailedDueToInvalidNaaKey",)))
    if problems:
        return problems
    problems += t.no_profile(smdp, dl.ICCID_OP_PROF1, "step 2")
    problems += [f"step 3: {p}" for p in ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()]
    problems += t.no_profile(smdp, dl.ICCID_OP_PROF1, "step 4 (after the power cycle)")
    # The Profile Installation Result is kept until the LPA removes it (SGP.22 v2.7 clause 2.5.6, clause 5.7.11): removed
    # by its seqNumber, the card has the room it had before the download.
    removed, sw = ipad.store_data(dl.rsp().encode("NotificationSentRequest", {"seqNumber": info.get("seqNumber", -1)}))
    if sw != 0x9000 or dl.rsp().decode("NotificationSentResponse", removed).get("deleteNotificationStatus") != 0:
        problems.append(f"step 5: RemoveNotificationFromList of the result answered {sw:04X} {removed.hex().upper()}")
    after, sw = ipad.store_data(bytes.fromhex("BF2200"))
    if sw != 0x9000 or without_free(after) != without_free(control):
        problems.append(f"step 6: GetEUICCInfo2 {after.hex().upper()} after the refused download, not the {control.hex().upper()} of the "
                        "same card after a download refused at StoreMetadata (the ISD-P and its components deleted, their room with them)")
    elif free_memory(after) != free_memory(control):
        # The free memory is held to the store's pages after the power-off (store_difference).
        problems.append(f"free:{free_memory(after)}")
    return problems


def early_refusal(ipad, identity) -> tuple[bytes, list[str]]:
    """The control: on a fresh card, a download refused at StoreMetadata (profileClass 3, which SGP.22 v2.7 clause 5.5.3 does
    not name: unsupportedProfileClass), its result removed; EUICCInfo2 then. The card keeps its notifications in a file
    made at the first one and never removed (core/include/urdos/notify.h), so the room a refused download leaves is held
    to this, not to the room before it."""
    import sgp33_download as dl
    import test_sgp33_download as t

    smdp, problems = t.start(ipad, identity, "test-profile/control")
    if problems:
        return b"", problems
    value = {"iccid": dl.ICCID_OP_PROF1, "serviceProviderName": dl.SP_NAME1, "profileName": dl.NAME_OP_PROF1, "profileClass": 3}
    bpp = smdp.generate_bpp(meta=dl.v27().encode("StoreMetadataRequest", value), upp_der=package(bytes.fromhex("000102030405060708090A0B0C0D0E0F")))
    problems = t.segments(smdp, bpp, ["seg_init", "seg_a0"], ["IC4", "IC5"])
    if problems:
        return b"", problems
    pir, problems = dl.expect_data_last(smdp.script(bpp.seg_a1), "control <BPP_SEG_A1>")
    if problems:
        return b"", problems
    problems, info = smdp.check_pir(pir, "control", ("error", "storeMetadata", ("unsupportedProfileClass",)))
    if problems:
        return b"", problems
    ipad.store_data(dl.rsp().encode("NotificationSentRequest", {"seqNumber": info.get("seqNumber", -1)}))
    data, sw = ipad.store_data(bytes.fromhex("BF2200"))
    return data, ([] if sw == 0x9000 else [f"control GetEUICCInfo2: SW {sw:04X}"])


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]).resolve()
    try:
        import pySim.esim.saip  # noqa: F401
        import sgp33_lib

        flash, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable) as error:
        print(f"skipped: the keys of a Test Profile: {error}")
        return SKIP
    default_k = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    sequences = {
        "(2) the default K of the Test USIM, Milenage": (package(default_k), True),
        "(1) all bits but the lowest 32 zero, Milenage": (package(LOW_32_KEY), True),
        "(3) an arbitrary key with the Test Algorithm": (package(ARBITRARY_KEY, algorithm=3), True),
        "(3) an arbitrary key with the Test USIM IMSI": (package(ARBITRARY_KEY, imsi=TEST_USIM_IMSI), True),
        "an arbitrary key, IMSI 00101 ending outside the ranges": (package(ARBITRARY_KEY, imsi=NOT_TEST_USIM_IMSI), False),
        "an arbitrary key, PROFILE_OPERATIONAL1's IMSI": (package(ARBITRARY_KEY), False),
        # Condition (1) is bitwise, so it holds for a 256-bit Tuak key as for a 128-bit one.
        "(1) a 256-bit Tuak key, all bits but the lowest 32 zero": (package(bytes(28) + bytes.fromhex("12345678"), algorithm=2), True),
        "an arbitrary 256-bit Tuak key, PROFILE_OPERATIONAL1's IMSI": (package(ARBITRARY_KEY * 2, algorithm=2), False),
    }
    held = failed = 0
    shutil.copy(flash, work / "test-profile-control.flash")
    ipad = sgp33_lib.Ipad(host, work / "test-profile-control.flash")
    try:
        control, problems = early_refusal(ipad, identity)
    finally:
        ipad.close()
    if problems:
        print(f"FAILED the control: {'; '.join(problems)}")
        return 1
    for number, (name, (upp, accepted)) in enumerate(sequences.items()):
        copy_flash = work / f"test-profile-{number}.flash"
        shutil.copy(flash, copy_flash)
        ipad = sgp33_lib.Ipad(host, copy_flash)
        try:
            problems = one(ipad, identity, f"test-profile/{number}", upp, accepted, control)
        except Exception as error:  # noqa: BLE001  (a test fault or a card answer nothing reads)
            problems = [f"{type(error).__name__}: {error}"]
        finally:
            ipad.close()
        # Step 6 leaves the free memory, when it differs, as "free:<octets>" for step 7, which holds it to the store's pages.
        frees = [int(p[5:]) for p in problems if p.startswith("free:")]
        problems = [p for p in problems if not p.startswith("free:")]
        if not accepted and not problems:
            free = frees[0] if frees else free_memory(control)
            try:
                problems = store_difference(mkimage, copy_flash, work / "test-profile-control.flash", free, free_memory(control))
            except Exception as error:  # noqa: BLE001
                problems = [f"step 7: {type(error).__name__}: {error}"]
        if problems:
            failed += 1
            print(f"FAILED {name}: {'; '.join(problems)}")
        else:
            held += 1
    print(f"the keys of a Test Profile: {held} of {len(sequences)} downloads as clause 2.4.5.3 has them, {failed} not")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
