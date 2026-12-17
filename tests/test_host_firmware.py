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

"""UrdOS tests: urdos-host --firmware, the eUICC OS Update's
region beside the store.

Usage: test_host_firmware.py <urdos-mkimage> <urdos-host> <directory of tests/data> <scratch folder>

The Pico 2's store (256:4096:383) from the reference script, and a region file of the Pico 2's layout
(ports/host/osu_host.h) with an image of tools/os_image.py in slot 0, signed with the tests' first private scalar
('0511A7E57' then 1, a TEST KEY, tests/test_osupdate.c) for the workstation. The card starts with --firmware: the boot
code installs the image (nothing installed before), the OS update application answers its status, and the record holds
across a second start. Then the refusals: a region of another size, a region where no image passes, --firmware without
--flash. Without --firmware the application is not there. No board, no UF2 file: files in the scratch folder only.

With a fifth argument, urdos-host-hybrid (ports/host/osu_host.c built with OSBOOT_HYBRID, the Pico 2's test
keys with their ML-DSA halves, ports/pico2/osboot_keys_pq.h): an image of format 2 signed with ECDSA and
ML-DSA both, the ML-DSA test key of index 0 from tests/pq_boot_keys.py's seed (TEST KEY), installed by the
hybrid boot code; refused by it with either half wrong or in format 1, and refused by the boot code of ECDSA
alone; then an update of format 2 through the OS update application's STORE DATA and the start after it.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "tools"))

REGION = 0x148000 + 0x138000  # ports/host/osu_host.h HOST_OSU_REGION_SIZE
SLOT_0 = 0x10000
PAYLOAD_AT = 0x1000
RECORDS = (0xC000, 0xD000)
OSU_AID = "F05552444F532D4F5355"
TEST_PRIVATE = 0x00511A7E57000000000000000000000000000000000000000000000000000001

failures = 0
checks = 0


def check(cond: bool, what: str, detail: str = "") -> None:
    global failures, checks
    checks += 1
    if not cond:
        failures += 1
        if failures <= 200:
            print(f"FAILED: {what} {detail[:400]}")


def tlvs(value: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    at = 0
    while at + 2 <= len(value) and len(out) < 64:
        tag, n = value[at], value[at + 1]
        out[tag] = value[at + 2:at + 2 + n]
        at += 2 + n
    return out


SGP26 = pathlib.Path(os.environ.get("URDOS_SGP26_CERTS") or "/nonexistent/URDOS_SGP26_CERTS") / "Valid Test Cases" / "Variant O"
USIM = "A0000000871002FF49FF0589"


def update(mkimage: str, host: str, data: pathlib.Path, scratch: pathlib.Path, key, os_image, ml_key: str | None = None) -> None:
    """An update loaded through the OS update application, then the next start: the factory reset it owes before
    the card answers, the trial confirmed; with RETAIN no reset. The card needs an EID whose IIN the image names
    (core/src/osupdate_load.c finish): the reference script with the test identity of tests/data/euicc_identity."""
    if not (SGP26 / "EUM/CERT_EUM_SIG_NIST.der").is_file():
        print("host firmware: the update part skipped (no SGP.26 test certificates on this machine)")
        return
    identity = scratch / "identity"
    made = subprocess.run([sys.executable, str(pathlib.Path(HERE).parent / "tools/identity_pack.py"), "--euicc", str(__import__("test_identity").folder()),
                           "--eum-nist", str(SGP26 / "EUM/CERT_EUM_SIG_NIST.der"), "--eum-brp", str(SGP26 / "EUM/CERT_EUM_SIG_BRP.der"),
                           "--ci", str(SGP26 / "CI/CERT_CI_SIG_NIST.der"), "--ci", str(SGP26 / "CI/CERT_CI_SIG_BRP.der"), "--out", str(identity), "--root-ds", "rootsmds.example.test",
                           "--rat", ""], capture_output=True, text=True, timeout=120)
    check(made.returncode == 0, "the test identity", made.stderr)
    if made.returncode != 0:
        return
    payload = bytes((i * 13) & 0xFF for i in range(3000))
    common = dict(target=os_image.TARGETS["workstation"], key_index=0, impact=1, reboots=1, sgp22=bytes([2, 7, 0]),
                  iin=bytes.fromhex("89049032"))
    first = os_image.make(key, payload, flags=0, version=bytes([1, 2, 3]), rollback=1, ml_key=ml_key, **common)
    tag = "-hybrid" if ml_key else ""
    for retain in (False, True):
        what = ("with RETAIN" if retain else "without RETAIN") + (", format 2" if ml_key else "")
        flash = scratch / f"update{tag}-{int(retain)}.flash"
        made = subprocess.run([mkimage, "--flash", "256:4096:383", str(data / "reference.prov"), str(flash), str(identity)],
                              capture_output=True, text=True, timeout=120)
        check(made.returncode == 0, f"the card with an identity ({what})", made.stderr)
        if made.returncode != 0:
            continue
        region = bytearray(b"\xff" * REGION)
        region[SLOT_0:SLOT_0 + os_image.HEADER_LEN] = first[:os_image.HEADER_LEN]
        region[SLOT_0 + PAYLOAD_AT:SLOT_0 + PAYLOAD_AT + len(first) - os_image.HEADER_LEN] = first[os_image.HEADER_LEN:]
        firmware = scratch / f"update{tag}-{int(retain)}.bin"
        firmware.write_bytes(bytes(region))
        second = os_image.make(key, payload[::-1], flags=os_image.FLAG_RETAIN if retain else 0, version=bytes([1, 2, 4]),
                               rollback=2, ml_key=ml_key, **common)
        blocks = [second[i:i + 240] for i in range(0, len(second), 240)]
        lines = ["on", "00A4040C0C" + USIM, "00A404000A" + OSU_AID]
        for n, block in enumerate(blocks):
            lines.append(f"80E2{0x80 if n == len(blocks) - 1 else 0:02X}{n:02X}{len(block):02X}" + block.hex().upper())
        lines += ["80CAFF70AD", "off"]
        args = [host, "--flash", str(flash), "--firmware", str(firmware), "--stdin"]
        run = subprocess.run(args, input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=120)
        got = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
        check(run.returncode == 0 and len(got) == len(lines) - 2 and got[0] == "9000", f"the profile there before ({what})", str(got[:2]))
        check(len(got) == len(lines) - 2 and all(a == "9000" for a in got[2:-1]), f"the image's {len(blocks)} blocks taken ({what})",
              str(got[2:-1]) + run.stderr)
        st = tlvs(bytes.fromhex(got[-1][8:-4])) if got and got[-1].startswith("FF70") and got[-1].endswith("9000") else None
        check(st is not None and st.get(0x88) == b"\x00" and st.get(0x80) == b"\x01", f"the load's verdict OK, the image armed: PENDING ({what})",
              got[-1] if got else "")
        # The next start: the boot code starts the update on trial, the host runs the reset it owes before the card answers.
        lines = ["on", "00A4040C0C" + USIM, "00A404000A" + OSU_AID, "80CAFF70AD", "off"]
        run = subprocess.run(args, input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=120)
        got = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
        check(run.returncode == 0 and len(got) == 3, f"the start after the update ({what})", str(got) + run.stderr)
        if len(got) != 3:
            continue
        if retain:
            check(got[0] == "9000", "RETAIN: the profile kept", got[0])
        else:
            check(got[0] != "9000", "without RETAIN: the factory reset at the start took the profile away", got[0])
        st = tlvs(bytes.fromhex(got[2][8:-4])) if got[2].startswith("FF70") and got[2].endswith("9000") else None
        check(st is not None and st.get(0x83) == bytes([1, 2, 4]) and st.get(0x84) == bytes([1, 2, 3]),
              f"the new image runs, the one before kept as such ({what})", got[2])
        check(st is not None and st.get(0x8C) == b"\x00" and st.get(0x80) == b"\x00", f"IDLE, no factory reset owed after the start ({what})",
              got[2])
        check(st is not None and st.get(0x85) == (2).to_bytes(4, "big") and st.get(0x86) == (2).to_bytes(4, "big"),
              f"the start confirmed: the floor at the image's rollback version ({what})", got[2])


def ml_seed(index: int) -> bytes:
    """tests/pq_boot_keys.py's seed of the boot code's ML-DSA test key `index` (ports/pico2/osboot_keys_pq.h)."""
    xi = bytearray(32)
    xi[:21] = b"URDOS test ML-DSA key"
    xi[31] = index
    return bytes(xi)


def hybrid(mkimage: str, host: str, hybrid_host: str, data: pathlib.Path, scratch: pathlib.Path, key, os_image) -> None:
    """The host's boot code of format 2 (urdos-host-hybrid) and the card's loader with format 2."""
    try:
        for index in (0, 1):
            (scratch / f"ml-{index}.pem").write_bytes(os_image.ml_keygen(2, ml_seed(index)))
    except ValueError as error:
        print(f"host firmware: the hybrid part skipped ({error})")
        return
    flash = scratch / "hybrid.flash"
    made = subprocess.run([mkimage, "--flash", "256:4096:383", str(data / "reference.prov"), str(flash)], capture_output=True,
                          text=True, timeout=120)
    check(made.returncode == 0, "the reference script on the Pico 2's store (hybrid)", made.stderr)
    payload = bytes((i * 11 + 5) & 0xFF for i in range(3000))
    fields = dict(target=os_image.TARGETS["workstation"], key_index=0, flags=0, impact=1, reboots=1, sgp22=bytes([2, 7, 0]),
                  version=bytes([1, 2, 3]), iin=bytes.fromhex("89049032"), rollback=1)

    def region_of(image: bytes, name: str) -> pathlib.Path:
        region = bytearray(b"\xff" * REGION)
        region[SLOT_0:SLOT_0 + os_image.HEADER_LEN] = image[:os_image.HEADER_LEN]
        region[SLOT_0 + PAYLOAD_AT:SLOT_0 + PAYLOAD_AT + len(image) - os_image.HEADER_LEN] = image[os_image.HEADER_LEN:]
        path = scratch / name
        path.write_bytes(bytes(region))
        return path

    def start(which: str, firmware: pathlib.Path) -> tuple[subprocess.CompletedProcess, list[str]]:
        lines = ["on", "00A404000A" + OSU_AID, "80CAFF7000", "off"]
        run = subprocess.run([which, "--flash", str(flash), "--firmware", str(firmware), "--stdin"], input="\n".join(lines) + "\n",
                             capture_output=True, text=True, timeout=120)
        return run, [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]

    image = os_image.make(key, payload, ml_key=str(scratch / "ml-0.pem"), **fields)
    check(image[8] == os_image.FORMAT_HYBRID and len(image) == os_image.HEADER_LEN + len(payload) + 1 + 1952 + 3309,
          "an image of format 2: the header, the payload, the trailer of ML-DSA-65")
    good = region_of(image, "hybrid-region.bin")
    run, got = start(hybrid_host, good)
    if len(got) >= 2 and got[1].startswith("6C"):
        lines = ["on", "00A404000A" + OSU_AID, "80CAFF70" + got[1][2:4], "off"]
        run = subprocess.run([hybrid_host, "--flash", str(flash), "--firmware", str(good), "--stdin"], input="\n".join(lines) + "\n",
                             capture_output=True, text=True, timeout=120)
        got = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
    st = tlvs(bytes.fromhex(got[1][8:-4])) if len(got) >= 2 and got[1].startswith("FF70") and got[1].endswith("9000") else None
    check(run.returncode == 0 and st is not None and st.get(0x83) == bytes([1, 2, 3]) and st.get(0x8D) == (1).to_bytes(4, "big"),
          "the hybrid boot code installs an image of format 2", run.stderr + str(got))
    if st is not None:
        bound = st.get(0x8E)
        point = os_image.public_point(key)
        _, public = os_image.ml_public(str(scratch / "ml-0.pem"))
        check(bound == os_image.key_identity(point, 2, public),
              "the installation is bound to key 0's both halves: SHA-256(point || set || SHA-256(ML-DSA key))", repr(bound))
    run, got = start(host, good)
    check(run.returncode == 1 and "nothing runs" in run.stderr, "the boot code of ECDSA alone refuses format 2 (no downgrade)", run.stderr)
    plain = os_image.make(key, payload, **fields)
    run, got = start(hybrid_host, region_of(plain, "hybrid-plain.bin"))
    check(run.returncode == 1 and "nothing runs" in run.stderr, "the hybrid boot code refuses format 1", run.stderr)
    for name, change in (("its ML-DSA signature changed", lambda b: b.__setitem__(len(b) - 1, b[-1] ^ 0x01)),
                         ("its ECDSA signature changed", lambda b: b.__setitem__(70, b[70] ^ 0x01)),
                         ("its trailer's set changed", lambda b: b.__setitem__(os_image.HEADER_LEN + len(payload), 1))):
        bad = bytearray(image)
        change(bad)
        run, got = start(hybrid_host, region_of(bytes(bad), "hybrid-bad.bin"))
        check(run.returncode == 1 and "nothing runs" in run.stderr, f"the hybrid boot code refuses an image with {name}", run.stderr)
    other = os_image.make(key, payload, ml_key=str(scratch / "ml-1.pem"), **fields)
    run, got = start(hybrid_host, region_of(other, "hybrid-other.bin"))
    check(run.returncode == 1 and "nothing runs" in run.stderr, "the hybrid boot code refuses key 1's ML-DSA half at index 0", run.stderr)
    update(mkimage, hybrid_host, data, scratch, key, os_image, ml_key=str(scratch / "ml-0.pem"))


def main() -> int:
    try:
        import os_image
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError as error:
        print(f"host firmware: skipped ({error})")
        return 77
    mkimage, host, data, scratch = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4])
    hybrid_host = sys.argv[5] if len(sys.argv) > 5 else None
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(parents=True)
    flash = scratch / "reference-2mb.flash"
    made = subprocess.run([mkimage, "--flash", "256:4096:383", str(data / "reference.prov"), str(flash)], capture_output=True,
                          text=True, timeout=120)
    check(made.returncode == 0, "the reference script on the Pico 2's store", made.stderr)
    if made.returncode != 0:
        return 1
    key = ec.derive_private_key(TEST_PRIVATE, ec.SECP256R1())
    payload = bytes((i * 13) & 0xFF for i in range(3000))
    image = os_image.make(key, payload, target=os_image.TARGETS["workstation"], key_index=0, flags=0, impact=1, reboots=1,
                          sgp22=bytes([2, 7, 0]), version=bytes([1, 2, 3]), iin=bytes.fromhex("89049032"), rollback=1)
    region = bytearray(b"\xff" * REGION)
    region[SLOT_0:SLOT_0 + os_image.HEADER_LEN] = image[:os_image.HEADER_LEN]
    region[SLOT_0 + PAYLOAD_AT:SLOT_0 + PAYLOAD_AT + len(payload)] = payload
    firmware = scratch / "region.bin"
    firmware.write_bytes(bytes(region))

    def session(args: list[str], le: str = "00") -> tuple[subprocess.CompletedProcess, list[str]]:
        # P2 '00': the application takes the first or only occurrence alone (core/src/osupdate_load.c urdos_osu_select).
        lines = ["on", "00A404000A" + OSU_AID, "80CAFF70" + le, "off"]
        run = subprocess.run([host, *args, "--stdin"], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=120)
        return run, [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]

    def status(args: list[str]) -> tuple[subprocess.CompletedProcess, dict[int, bytes] | None]:
        run, got = session(args)
        # One line of standard output for each command ("on" and "off" print none): the SELECT's, then GET DATA's.
        if len(got) >= 2 and got[1].startswith("6C"):
            run, got = session(args, got[1][2:4])
        if len(got) < 2 or not got[1].endswith("9000") or not got[1].startswith("FF70"):
            return run, None
        return run, tlvs(bytes.fromhex(got[1][8:-4]))

    with_fw = ["--flash", str(flash), "--firmware", str(firmware)]
    run, st = status(with_fw)
    check(run.returncode == 0 and st is not None, "the status of the OS update application with --firmware", run.stdout + run.stderr)
    first = session(with_fw)[1]
    check(len(first) >= 1 and (first[0].startswith("61") or first[0] == "9000"), "the application selected with --firmware", str(first))
    after = firmware.read_bytes()
    check(any(b != 0xFF for b in after[RECORDS[0]:RECORDS[1] + 0x1000]), "the boot code wrote its record into the region")
    if st is not None:
        check(st.get(0x83) == bytes([1, 2, 3]), "the record names the image's version", repr(st.get(0x83)))
        check(st.get(0x89, b"\x00") != b"\x00" and st.get(0x8D) == (1).to_bytes(4, "big"), "an OS installed, installation 1",
              repr(st))
        check(st.get(0x8C) == b"\x00", "no factory reset owed after a first install", repr(st.get(0x8C)))
    run, again = status(with_fw)
    check(run.returncode == 0 and again is not None and st is not None and again.get(0x8D) == st.get(0x8D)
          and again.get(0x8E) == st.get(0x8E), "a second start keeps the record: the same installation and binding",
          run.stderr)
    check(firmware.read_bytes()[SLOT_0:SLOT_0 + os_image.HEADER_LEN] == image[:os_image.HEADER_LEN], "slot 0 left as written")

    # Without --firmware: as before, the application is not there.
    run, got = session(["--flash", str(flash)])
    check(run.returncode == 0 and len(got) >= 1 and not got[0].startswith("61") and got[0] != "9000",
          "no OS update application without --firmware", str(got))

    # The refusals: each names its reason and starts no card.
    short = scratch / "short.bin"
    short.write_bytes(bytes(region[:REGION - 4096]))
    run, got = session(["--flash", str(flash), "--firmware", str(short)])
    check(run.returncode == 1 and "no firmware region" in run.stderr and not got, "a region of another size", run.stderr)
    erased = scratch / "erased.bin"
    erased.write_bytes(b"\xff" * REGION)
    run, got = session(["--flash", str(flash), "--firmware", str(erased)])
    check(run.returncode == 1 and "nothing runs" in run.stderr and not got, "a region where no image passes", run.stderr)
    other = bytearray(region)
    other[SLOT_0 + PAYLOAD_AT] ^= 0x01
    tampered = scratch / "tampered.bin"
    tampered.write_bytes(bytes(other))
    run, got = session(["--flash", str(flash), "--firmware", str(tampered)])
    check(run.returncode == 1 and "nothing runs" in run.stderr, "an image whose payload does not match its hash", run.stderr)
    pico = os_image.make(key, payload, target=os_image.TARGETS["pico2"], key_index=0, flags=0, impact=1, reboots=1,
                         sgp22=bytes([2, 7, 0]), version=bytes([1, 2, 3]), iin=bytes.fromhex("89049032"), rollback=1)
    other = bytearray(region)
    other[SLOT_0:SLOT_0 + os_image.HEADER_LEN] = pico[:os_image.HEADER_LEN]
    board = scratch / "board.bin"
    board.write_bytes(bytes(other))
    run, got = session(["--flash", str(flash), "--firmware", str(board)])
    check(run.returncode == 1 and "nothing runs" in run.stderr, "an image signed for the Pico 2", run.stderr)
    run = subprocess.run([host, "--image", str(flash), "--firmware", str(firmware), "--stdin"], input="off\n", capture_output=True,
                         text=True, timeout=60)
    check(run.returncode == 2 and "usage" in run.stderr, "--firmware with --image", run.stderr)

    update(mkimage, host, data, scratch, key, os_image)
    if hybrid_host is not None:
        hybrid(mkimage, host, hybrid_host, data, scratch, key, os_image)
    print(f"host firmware: {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
