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

"""UrdOS test: secured packets to the RFM instances of the GSMA test profile, installed by the card's own interpreter.

Usage: test_upp_rfm.py <profile package with a security domain and RFM (DER)> <urdos-mkimage> <urdos-host> <work directory>

The package's copy without the CSIM and what belongs to it (tests/saip_edit.py), its DES keys given the
type AES (saip_edit.py --des-as-aes, from when the card refused a profile with a DES key), is installed
by the card itself (urdos-mkimage --package): the MNO-SD with its key sets, and the RFM instances 'B0
01 20' (the UICC's file system), 'B0 01 40' and 'B0 01 41' (the USIM's and the ISIM's). Then:

  1. The two envelopes YggdraSIM's OTA shell built (tests/data/ota_shell_ts48.txt: AES, key version 2, TAR 'B0 01 20',
     a SELECT of EF ICCID and a READ BINARY, once compact and once expanded) are answered with the Proof of Receipt by
     SEND SHORT MESSAGE that tests/ota_reference.py, the second implementation of the sending entity, builds for them.
  2. One counter per security domain and key version (TS 102 225 v19 Annex A.1): after the counter 1 to 'B0 01 20', a
     counter 1 to 'B0 01 40' is low ('02'), and 2 runs its script on the USIM.
  3. Key version 1, whose keys the profile gives as DES of 16 octets with two different keys: triple DES,
     so the package as it is is installed, and a packet under key version 1 with KIc and KID '15' (triple
     DES of two keys in outer-CBC mode, TS 102 225 v18.0.0 clauses 5.1.2 and 5.1.3.1) updates a file. A
     copy whose DES keys are single DES (both keys the same) is installed without them (UX-97): a packet
     under those keys and one with no security change nothing, and one under key version 2 updates the
     file. In the AES copy the same values are AES, and a packet under key version 1 updates the file too.
  4. The instance's minimum security level ('02', a cryptographic checksum): a packet under a redundancy check alone
     changes nothing; one under a checksum does.
  5. An Immediate Action (TS 102 226 v19 clause 5.2.1.2): REFRESH, mode '04' (UICC reset; the card issues every
     mode the terminal's profile offers), then SELECT MF: the card issues the REFRESH first, as the first
     command of its card session, and the Proof of Receipt by SEND SHORT MESSAGE after it, as the second.
  6. A script too long for one SM (TS 31.115 v19 clause 4.3): split once by YggdraSIM's OTA shell
     (SCP80/builder.py, which writes the CPI into every segment) and once by tests/ota_reference.py; each time the card
     waits for the last segment and answers its Proof of Receipt by SEND SHORT MESSAGE as the reference builds it.
  7. A Proof of Receipt too long for one SM (TS 31.115 v19 clauses 4.1 and 4.5): 200 octets of DF.GRAPHICS' EF '4F01'
     read in the compact format; the card sends it over two SMS-SUBMITs as the reference builds them, and pySim
     (pySim.sms SMS_SUBMIT and ConcatenatedSmsReassembler, TS 23.040 v19 clause 9.2.3.24) puts the card's own TPDUs
     back together.
  8. CREATE FILE, RESIZE FILE and DELETE FILE: TS 103 481 v16.6 6.4.1.9 through 'B0 01 20' and 6.4.2.9 through 'B0 01 40',
     the MF and the USIM's ADF in the place of DFTEST and DFTESTB, which the profile does not have.
The Proofs of Receipt by SEND SHORT MESSAGE are also read by the OTA shell's own reader (SCP80/transport.py decode_por),
a third implementation; the test fails, and does not skip, when YggdraSIM's checkout is not there.

Needs the Python that has pySim (for tests/saip_edit.py's caller, the package test, and nothing here beyond it).
"""
from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ota_reference as ref  # noqa: E402
import saip_edit  # noqa: E402

# YggdraSIM's OTA shell, read from its checkout with PC/SC cut off: its builder and its reader, nothing that opens a reader.
YGGDRASIM = pathlib.Path(os.environ.get("YGGDRASIM_CHECKOUT") or "/nonexistent/YGGDRASIM_CHECKOUT")
os.environ["PCSCLITE_CSOCK_NAME"] = "/nonexistent/pcscd.comm"
if not (YGGDRASIM / "SCP80" / "builder.py").is_file():
    raise SystemExit(f"FAILED: YggdraSIM's OTA shell is not at {YGGDRASIM} (YGGDRASIM_CHECKOUT names the checkout)")
sys.path.insert(1, str(YGGDRASIM))
from SCP80.builder import OtaPacketBuilder  # noqa: E402
from SCP80.transport import Transport  # noqa: E402
from pySim.sms import SMS_SUBMIT, ConcatenatedSmsReassembler  # noqa: E402


class ShellConfig(dict):
    """The four settings the OTA shell's builder reads when it wraps segments."""

    def get(self, key, default=None):
        return dict.get(self, key, default)

# The TS.48 profile's key versions: 2 is AES, its keys '01' and '02' 000102...0F, checksums of 8 octets; 1 is DES with the
# same values, AES in the copy the card is given.
TS48_KEY = bytes(range(16))
PROFILE = "8010000004FFFFFFFF"  # a TERMINAL PROFILE that offers SEND SHORT MESSAGE (byte 4 bit 2)
SHELL_ADDRESS = bytes.fromhex("8001")  # the Address of the shell's envelope
SHELL_OA = bytes.fromhex("05811250F3")  # its TP-OA
SPI1_CC_CIPHER_HIGHER, SPI2_POR_SUBMIT = 0x16, 0x21
TERMINAL_RESPONSE = "801400000C810301130082028281830100"


def listing_value(mkimage: str, image: pathlib.Path, path: str) -> bytes:
    out = subprocess.run([mkimage, "--list", str(image)], check=True, capture_output=True, text=True, timeout=60).stdout
    for line in out.splitlines():
        words = line.split()
        if words[:1] == ["file"] and words[1].startswith(path):
            return bytes.fromhex(next(w[5:] for w in words if w.startswith("data=")))
    raise SystemExit(f"{path} is not in the image")


def answers(host: str, image: pathlib.Path, apdus: list[str]) -> list[str]:
    done = subprocess.run([host, "--image", str(image), "--stdin"], input="\n".join(["on", *apdus, "off"]) + "\n",
                          capture_output=True, text=True, timeout=60)
    return [line.strip().replace(" ", "").upper() for line in done.stdout.splitlines() if line.strip()][-len(apdus):]


def por(tar: bytes, cntr: bytes, status: int, data: bytes, *, address: bytes = SHELL_ADDRESS, oa: bytes = SHELL_OA,
        number: int = 1) -> str:
    """The SEND SHORT MESSAGE that carries the Proof of Receipt, as the second implementation builds it; the card numbers
    its proactive commands one after the other, each its own in a card session (TS 102 223 v18.3 clause 6.5.1)."""
    response = ref.response_packet(SPI2_POR_SUBMIT, 0x22, 0x22, tar, cntr, status, data)
    return ref.send_short_message(number, response, address=address, oa=oa, pid=0x7F, dcs=0xF6).hex().upper()


def sms_tpdu(command: bytes) -> bytes:
    """The SMS TPDU of a SEND SHORT MESSAGE (TS 102 223 v18.3 clause 6.6.9): the value of its COMPREHENSION-TLV '0B'."""
    def length(at: int) -> tuple[int, int]:
        return (command[at + 1], at + 2) if command[at] == 0x81 else (command[at], at + 1)

    n, at = length(1)
    end = at + n
    while at < end:
        tag = command[at]
        n, start = length(at + 1)
        if tag & 0x7F == 0x0B:
            return command[start:start + n]
        at = start + n
    raise ValueError("no SMS TPDU")


def packet(tar: bytes, cntr: int, message: bytes, *, spi1: int = SPI1_CC_CIPHER_HIGHER, spi2: int = SPI2_POR_SUBMIT,
           kic: int = 0x22, kid: int = 0x22) -> str:
    """An envelope of the second implementation, to the reference's own Service Centre and originator."""
    ud = bytes([0x02, 0x70, 0x00]) + ref.command_packet(spi1, spi2, kic, kid, tar, cntr.to_bytes(5, "big"), message)
    return ref.envelope(ref.deliver_tpdu(ud)).hex().upper()


def main() -> int:
    source, mkimage, host, work = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], pathlib.Path(sys.argv[4])
    work.mkdir(parents=True, exist_ok=True)
    failures = checks = 0

    def check(what: str, ok: bool, detail: str = "") -> None:
        nonlocal failures, checks
        checks += 1
        if not ok:
            failures += 1
            print(f"FAILED: {what} {detail}")

    as_given = work / "des.der"
    as_given.write_bytes(saip_edit.join(saip_edit.without_os_files(saip_edit.without_csim(saip_edit.split(source.read_bytes())))))
    copy = work / "copy.der"
    copy.write_bytes(saip_edit.join(saip_edit.des_as_aes(saip_edit.split(as_given.read_bytes()))))
    tdea_image = work / "des.img"
    tdea_made = subprocess.run([mkimage, "--package", str(as_given), str(tdea_image)], capture_output=True, text=True, timeout=60)
    single = work / "single.der"
    single.write_bytes(saip_edit.join(saip_edit.des_as_single_des(saip_edit.split(as_given.read_bytes()))))
    weak = subprocess.run([mkimage, "--package", str(single), str(work / "single.img")], capture_output=True, text=True, timeout=60)
    installed = work / "installed.img"
    made = subprocess.run([mkimage, "--package", str(copy), str(installed)], capture_output=True, text=True, timeout=60)
    if made.returncode != 0:
        print(f"FAILED: the card does not install the copy: {made.stderr.strip()[-300:]}")
        return 1
    iccid = listing_value(mkimage, installed, "3F00/2FE2")
    out = subprocess.run([mkimage, "--list", str(installed)], check=True, capture_output=True, text=True, timeout=60).stdout
    imsi = next(bytes.fromhex(w[5:]) for line in out.splitlines() for w in line.split()
                if line.startswith("file 3F00/ADF:A0000000871002") and line.split()[1].endswith("/6F07") and w.startswith("data="))
    ref.KEYS[2] = (TS48_KEY, TS48_KEY, 8)
    ref.KEYS[1] = (TS48_KEY, TS48_KEY, 8)
    fixtures = dict(line.split() for line in (HERE / "data" / "ota_shell_ts48.txt").read_text(encoding="ascii").splitlines()
                    if line and not line.startswith("#"))
    tar_uicc, tar_usim = bytes.fromhex("B00120"), bytes.fromhex("B00140")
    one = (1).to_bytes(5, "big")

    def fresh(name: str) -> pathlib.Path:
        image = work / f"{name}.img"
        shutil.copyfile(installed, image)
        return image

    # 1. The shell's two envelopes.
    for name, data in (("COMPACT", bytes([2, 0x90, 0x00]) + iccid),
                       ("EXPANDED", bytes.fromhex("AB11800102230C") + iccid + bytes.fromhex("9000"))):
        want = por(tar_uicc, one, 0x00, data)
        got = answers(host, fresh(name.lower()), [PROFILE, fixtures[name], f"80120000{len(want) // 2:02X}"])
        check(f"the shell's {name.lower()} envelope is taken", got[:2] == ["9000", f"91{len(want) // 2:02X}"], str(got))
        check(f"the shell's {name.lower()} envelope gets its Proof of Receipt", got[2:] == [want + "9000"], f"\n   got  {got[2:]}\n   want {want}9000")
        # The shell's reader reads the additional data as the compact format only (an expanded answer's 'AB' comes out as
        # a count of 171): its status and the response data are held to it, the count for the compact answer only.
        read = Transport.decode_por(bytes.fromhex(got[2][:-4])) if got[2:] and len(got[2]) > 4 else {}
        check(f"the OTA shell's reader takes the {name.lower()} PoR", read.get("valid") is True and read.get("status_code") == "00"
              and read.get("response_data") == data.hex().upper() and (name != "COMPACT" or read.get("command_count") == 2), str(read))

    # 2. A counter per TAR (core/src/ota_counter.c): the counter 1 the
    # UICC's TAR took is not low on the USIM's TAR of the same domain
    # and key version, and that TAR's own counter goes on from there.
    script = bytes.fromhex("AA10 2207 00A4000C026F07 2205 00B00000") + bytes([len(imsi)])
    answer = bytes([0xAB, 7 + len(imsi), 0x80, 0x01, 0x02, 0x23, 2 + len(imsi)]) + imsi + bytes.fromhex("9000")
    own = por(tar_usim, one, 0x00, answer, address=ref.SC, oa=ref.OA, number=2)
    taken = por(tar_usim, (2).to_bytes(5, "big"), 0x00, answer, address=ref.SC, oa=ref.OA, number=3)
    first = por(tar_uicc, one, 0x00, bytes([2, 0x90, 0x00]) + iccid)
    got = answers(host, fresh("counter"), [PROFILE, fixtures["COMPACT"], f"80120000{len(first) // 2:02X}", TERMINAL_RESPONSE,
                                           packet(tar_usim, 1, script), f"80120000{len(own) // 2:02X}", TERMINAL_RESPONSE,
                                           packet(tar_usim, 2, script), f"80120000{len(taken) // 2:02X}"])
    check("a counter taken on one TAR is not low on another TAR of the domain", got[5:6] == [own + "9000"],
          f"\n   got  {got[5:6]}\n   want {own}9000")
    check("the next counter there runs the script on the USIM", got[8:] == [taken + "9000"], f"\n   got  {got[8:]}\n   want {taken}9000")

    # 3. Key version 1: DES in the profile, two different keys, so triple DES: the package as it is is installed,
    # and a packet under KIc and KID '15' without a Proof of Receipt updates EF '2F05'. The second implementation's
    # triple DES versions are swapped to key version 1 for that packet alone (version 2's AES keys have the same
    # values). A copy with single DES keys is installed without them; the AES copy takes a packet under version 1.
    check("the package with its DES key version 1, triple DES, is installed", tdea_made.returncode == 0, tdea_made.stderr.strip()[-200:])
    check("its copy with single DES keys is installed, without them", weak.returncode == 0, weak.stderr.strip()[-200:])
    update = bytes.fromhex("00A4000C022F05 00D6000002 7C7C")
    tdea_versions, ref.TDEA_VERSIONS = ref.TDEA_VERSIONS, {1}
    try:
        tdea_packet = packet(tar_uicc, 1, update, spi2=0x00, kic=0x15, kid=0x15)
        ref.KEYS[1] = (TS48_KEY[:8] * 2, TS48_KEY[:8] * 2, 8)
        weak_packet = packet(tar_uicc, 1, update, spi2=0x00, kic=0x15, kid=0x15)
    finally:
        ref.TDEA_VERSIONS = tdea_versions
        ref.KEYS[1] = (TS48_KEY, TS48_KEY, 8)
    if weak.returncode == 0:
        got = answers(host, work / "single.img", [PROFILE, weak_packet, "00A4000C022F05", "00B0000002",
                                                  packet(tar_uicc, 1, update, spi1=0x00, spi2=0x00, kic=0x00, kid=0x00), "00A4000C022F05", "00B0000002",
                                                  packet(tar_uicc, 1, update, spi2=0x00), "00A4000C022F05", "00B0000002"])
        check("there a packet under the key that was left out changes nothing", got[2] == "9000" and got[3][-4:] == "9000" and got[3] != "7C7C9000", str(got))
        check("there a packet with no security changes nothing", got[6] == got[3], str(got))
        check("there a packet under key version 2 updates EF '2F05'", got[9] == "7C7C9000", str(got))
    if tdea_made.returncode == 0:
        tdea_copy = work / "tdea.img"
        shutil.copyfile(tdea_image, tdea_copy)
        got = answers(host, tdea_copy, [PROFILE, tdea_packet, "00A4000C022F05", "00B0000002"])
        check("a packet under key version 1, triple DES as the package has it, updates EF '2F05'", got[1] == "9000" and got[3] == "7C7C9000", str(got))
    update = bytes.fromhex("00A4000C022F05 00D6000002 7B7B")
    got = answers(host, fresh("des"), [PROFILE, packet(tar_uicc, 1, update, spi2=0x00, kic=0x12, kid=0x12), "00A4000C022F05", "00B0000002"])
    check("a packet under key version 1, AES in the copy, updates EF '2F05'", got[1] == "9000" and got[3] == "7B7B9000", str(got))

    # 4. The minimum security level '02' asks for a checksum: a redundancy check alone does nothing; a checksum does.
    update = bytes.fromhex("00A4000C022F05 00D6000002 7A7A")
    got = answers(host, fresh("msl"), [PROFILE, packet(tar_uicc, 0, update, spi1=0x01, spi2=0x00, kic=0x00, kid=0x01),
                                       "00A4000C022F05", "00B0000002",
                                       packet(tar_uicc, 1, update, spi2=0x00), "00A4000C022F05", "00B0000002"])
    check("under the instance's minimum level, nothing is updated", got[1] == "9000" and got[3] != "7A7A9000", str(got))
    check("at the level, the update is there", got[4] == "9000" and got[6] == "7A7A9000", str(got))

    # 5. An Immediate Action: REFRESH (UICC reset), then SELECT MF; the REFRESH, then the PoR.
    script = bytes.fromhex("AA14 8109 8103010104 82028182 2207 00A4000C023F00")
    refresh = "D009810301010482028182"
    sms = por(tar_uicc, one, 0x00, bytes.fromhex("AB07 800102 23029000"), address=ref.SC, oa=ref.OA, number=2)
    got = answers(host, fresh("action"), [PROFILE, packet(tar_uicc, 1, script), "801200000B", "801400000C 8103010104 82028281 830100".replace(" ", ""),
                                          f"80120000{len(sms) // 2:02X}"])
    check("the REFRESH of the script is announced first", got[1:2] == ["910B"], str(got))
    check("the REFRESH is the card session's first command", got[2:3] == [refresh + "9000"], str(got[2:3]))
    check("the Proof of Receipt comes after it, as the second", got[3:] == [f"91{len(sms) // 2:02X}", sms + "9000"],
          f"\n   got  {got[3:]}\n   want 91{len(sms) // 2:02X}, {sms}9000")

    # 6. A script over two SMs: 22 SELECTs and a READ BINARY of EF ICCID, its PoR by SMS-SUBMIT.
    long_script = bytes.fromhex("00A4000C022FE2" * 22 + "00B000000A")
    block = ref.command_packet(SPI1_CC_CIPHER_HIGHER, SPI2_POR_SUBMIT, 0x22, 0x22, tar_uicc, one, long_script)
    answer = bytes([23, 0x90, 0x00]) + iccid
    shell = OtaPacketBuilder(ShellConfig(pid="7F", dcs="F6", sender="83", cla="80"))
    budget = 140 - shell.CONCAT_UDH_LEN
    fragments = [block[at:at + budget] for at in range(0, len(block), budget)]
    by_shell = [shell._wrap_sms_tpdu(shell._build_concat_sms_tpdu(f, 0x2A, len(fragments), n)[0]) for n, f in enumerate(fragments, start=1)]
    by_reference = [e.hex().upper() for e in ref.concatenated(block, 0x2B)]
    for name, segments, address, oa in (("the OTA shell", by_shell, SHELL_ADDRESS, SHELL_OA), ("the reference", by_reference, ref.SC, ref.OA)):
        sms = por(tar_uicc, one, 0x00, answer, address=address, oa=oa)
        got = answers(host, fresh("long"), [PROFILE, *segments, f"80120000{len(sms) // 2:02X}"])
        check(f"{name}'s segments: '90 00' until the last one", got[1:len(segments)] == ["9000"] * (len(segments) - 1), str(got))
        check(f"{name}'s segments: the PoR announced after the last", got[len(segments)] == f"91{len(sms) // 2:02X}", str(got))
        check(f"{name}'s segments: the PoR as the reference builds it", got[-1:] == [sms + "9000"], f"\n   got  {got[-1:]}\n   want {sms}9000")
        read = Transport.decode_por(bytes.fromhex(sms))
        check(f"{name}'s segments: the OTA shell's reader takes the PoR", read.get("valid") is True and read.get("status_code") == "00"
              and read.get("command_count") == 23 and read.get("command_sw") == "9000", str(read))

    # 7. A PoR over two SMs: SELECT DF.TELECOM, DF.GRAPHICS, EF '4F01' and READ BINARY of 200 octets, compact.
    graphics = listing_value(mkimage, installed, "3F00/7F10/5F50/4F01")[:200]
    check("EF '4F01' of the copy holds 200 octets", len(graphics) == 200, str(len(graphics)))
    script = bytes.fromhex("00A4000C027F10 00A4000C025F50 00A4000C024F01 00B00000C8")
    answer = bytes([4, 0x90, 0x00]) + graphics
    response = ref.response_packet(SPI2_POR_SUBMIT, 0x22, 0x22, tar_uicc, one, 0x00, answer)
    uds = ref.submit_uds(response, one[-1])
    sms = [ref.send_short_message(n, ud, address=ref.SC, oa=ref.OA, pid=0x7F, dcs=0xF6).hex().upper() for n, ud in enumerate(uds, start=1)]
    check("the PoR takes two SMs", len(response) > 140 and len(sms) == 2, str(len(response)))
    got = answers(host, fresh("concatenated"), [PROFILE, packet(tar_uicc, 1, script), f"80120000{len(sms[0]) // 2:02X}",
                                                 "801400000C810301130082028281830100", f"80120000{len(sms[1]) // 2:02X}",
                                                 "801400000C810302130082028281830100"])
    check("the first SM announced, as the reference builds it", got[1:3] == [f"91{len(sms[0]) // 2:02X}", sms[0] + "9000"],
          f"\n   got  {got[1:3]}\n   want {sms[0]}9000")
    check("the second announced by the first's TERMINAL RESPONSE, as the reference builds it",
          got[3:5] == [f"91{len(sms[1]) // 2:02X}", sms[1] + "9000"], f"\n   got  {got[3:5]}\n   want {sms[1]}9000")
    check("nothing after the second", got[5:] == ["9000"], str(got[5:]))
    reassembler = ConcatenatedSmsReassembler()
    whole = None
    for line in got[2:3] + got[4:5]:
        tpdu = sms_tpdu(bytes.fromhex(line[:-4]))
        whole = reassembler.add(SMS_SUBMIT.from_bytes(tpdu).tp_ud)
    check("pySim puts the card's two TPDUs back together as one Response Packet", whole == response,
          f"\n   got  {whole.hex() if whole else whole}\n   want {response.hex()}")
    read = Transport.decode_por(whole or b"")
    check("the OTA shell's reader takes what pySim put together", read.get("valid") is True and read.get("status_code") == "00"
          and read.get("command_count") == 4 and read.get("response_data") == answer.hex().upper(), str(read))

    # 8. TS 103 481 v16.6 6.4.1.9 through 'B0 01 20' and 6.4.2.9 through 'B0 01 40', the profile's own instances, whose
    #    access and administrative access domains are '00', full access: the MF and the USIM's ADF in the place of
    #    DFTEST and DFTESTB, which the GSMA test profile does not have; EFCREATED '6F0A' in the MF and '6F1B' in the USIM,
    #    file identifiers the trees do not have ('6F09' is the USIM's EF KeysPS), the USIM's the one whose short file
    #    identifier from its last five bits (27) no file there has, since Annex D's template carries no '88' and a
    #    second file of one SFI is refused; its rule a record of the EF.ARR there with READ always and the rest under
    #    ADM1 (record 2 of the MF's '2F06', record 8 of the USIM's '6F06'); the commands as Annex D codes them, with Lc
    #    '15' for the template of 21 octets. Five packets in one card session, counters 1 to 5.
    create = "00E0000015 6213 82024121 8302{fid} 8A0105 8B03{arr} 800105"
    for case, tar, select, arr, fid in (("6.4.1.9", tar_uicc, "00A4000C023F00", "2F0602", "6F0A"),
                                        ("6.4.2.9", tar_usim, "00A4000C027FFF", "6F0608", "6F1B")):
        steps = [
            (f"{select} {create.format(arr=arr, fid=fid)}", "02 9000"),
            (f"{select} 00A4000C02{fid} 00B0000000", "03 9000 FFFFFFFFFF"),
            (f"{select} 80D4000009 6207 8302{fid} 800103 00A4000C02{fid} 00B0000000", "04 9000 FFFFFF"),
            (f"{select} 00E4000002 {fid}", "02 9000"),
            (f"{select} 00A4000C02{fid}", "02 6A82"),
        ]
        apdus = [PROFILE]
        wants = []
        for k, (script, data) in enumerate(steps, start=1):
            want = por(tar, k.to_bytes(5, "big"), 0x00, bytes.fromhex(data.replace(" ", "")), address=ref.SC, oa=ref.OA, number=k)
            apdus += [packet(tar, k, bytes.fromhex(script.replace(" ", ""))), f"80120000{len(want) // 2:02X}", TERMINAL_RESPONSE]
            wants.append(want)
        got = answers(host, fresh("case-" + case.replace(".", "-")), apdus)
        for k, want in enumerate(wants):
            at = 2 + 3 * k
            seen = got[at] if at < len(got) else None
            check(f"{case} step {k + 1} through the profile's instance", seen == want + "9000", f"\n   got  {seen}\n   want {want}9000")

    print(f"RFM through secured packets on the TS.48 copy: {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
