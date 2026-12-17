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
"""UrdOS test: two profiles made from TS.48, enabled at once, one on each eSIM Port (register page UX-95).

The image tool makes the card on the Pico 2's flash geometry from the TS.48 script tools/check.sh writes (urdos-mkimage
--flash), and a second profile from a copy of that script with test identifiers of its own and a key of its own
(urdos-mkimage --add): the ICCID 8988..., the IMSI 001 01 ..., another K for the USIM's test algorithm, no seed (the
platform has the card's). urdos-host --mep is the card of two eSIM Ports on standard input: MANAGE LSI (configure LSIs)
agrees MEP-B with two ports (SGP.22 v3.1 clause 3.4.1.1, Table 6d), the ISD-R of port 1 enables the second profile there
(clause 5.7.16), and then on each port:

  - EF.ICCID and the USIM's EF.IMSI are the port's profile's;
  - AUTHENTICATE answers a challenge made with the port's profile's key, the result held to a second implementation of
    the test algorithm (tests/aka_reference.py, 3GPP TS 34.108 v15.2 clause 8.1.2), and the other profile's challenge
    is a MAC failure ('98 62');
  - the card started again in a new process keeps both;
  - the second profile disabled on port 1, port 0 still authenticates and port 1 has no USIM.

Usage: test_mep_two_profiles.py URDOS_MKIMAGE URDOS_HOST SCRATCH_DIR TS48_PROV
Exit 77 when the host is a build without the option mep.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import aka_reference  # noqa: E402

ISD_R = "A0000005591010FFFFFFFF8900000100"
USIM = "A0000000871002FF49FF0589"
GEOMETRY = "256:4096:383"
# The second profile's identifiers: an ICCID of the test range 8988 and an IMSI of MCC 001, MNC 01.
ICCID_2_DIGITS = "8988021100000000002"
IMSI_2_DIGITS = "001010000000002"
KEY_2 = bytes.fromhex("F0E1D2C3B4A5968778695A4B3C2D1E0F")
RAND = bytes.fromhex("23553CBE9637A89D218AE64DAE47BF35")
SQN = bytes.fromhex("000000000021")
AMF = bytes.fromhex("8000")

failures: list[str] = []


def check(what: str, ok: bool, detail: str = "") -> None:
    if not ok:
        failures.append(f"{what}: {detail}")
        print(f"FAILED {what}: {detail}")


def bcd_swapped(digits: str, length: int) -> bytes:
    """Digits two to an octet, the first in the low half (TS 102 221 v18.4 clause 13.2), filled with 'F'."""
    digits = digits + "F" * (2 * length - len(digits))
    return bytes(int(digits[i + 1] + digits[i], 16) for i in range(0, 2 * length, 2))


def imsi_octets(digits: str) -> bytes:
    """EF.IMSI (TS 31.102 v19.5 clause 4.2.2): the length, then the digits after the parity nibble of an odd count."""
    nibbles = ["9" if len(digits) % 2 else "1"] + list(digits)
    if len(nibbles) % 2:
        nibbles.append("F")
    body = bytes(int(nibbles[i + 1] + nibbles[i], 16) for i in range(0, len(nibbles), 2))
    return bytes([len(body)]) + body


def second_script(first: str) -> tuple[str, bytes]:
    """The TS.48 script with the second profile's ICCID, IMSI and key, and without the card's seed; its first key."""
    lines = []
    key_1 = None
    iccid = bcd_swapped(ICCID_2_DIGITS, 10).hex().upper()
    imsi = imsi_octets(IMSI_2_DIGITS).hex().upper()
    for line in first.splitlines():
        words = line.split()
        if words and words[0] == "seed":
            continue
        if words[:2] == ["ef", "2FE2"] and "in=3F00" in words:
            line = " ".join(w if not w.startswith("data=") else "data=" + iccid for w in words)
        elif words[:2] == ["ef", "6F07"] and "in=3F00/7FD0" in words:
            line = " ".join(w if not w.startswith("data=") else "data=" + imsi for w in words)
        elif words and words[0] == "aka":
            for w in words:
                if w.startswith("key=") and key_1 is None:
                    key_1 = bytes.fromhex(w[4:])
            line = " ".join(w if not w.startswith("key=") else "key=" + KEY_2.hex().upper() for w in words)
        lines.append(line)
    assert key_1 is not None, "the TS.48 script has no aka line"
    return "\n".join(lines) + "\n", key_1


class Host:
    """urdos-host --flash <file> --mep --stdin: one card session, the LSE base over two eSIM Ports."""

    def __init__(self, host: str, flash: pathlib.Path) -> None:
        self.process = subprocess.Popen([host, "--flash", str(flash), "--mep", "--stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, text=True)
        self.port = 0
        self.line("on", answer=False)

    def line(self, text: str, answer: bool = True) -> str:
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.write(text + "\n")
        self.process.stdin.flush()
        if not answer:
            return ""
        out = self.process.stdout.readline()
        if not out:
            raise RuntimeError(f"urdos-host ended at {text}")
        return out.strip().replace(" ", "")

    def raw(self, hex_apdu: str) -> tuple[bytes, int]:
        out = bytes.fromhex(self.line(hex_apdu.replace(" ", "")))
        return out[:-2], int.from_bytes(out[-2:], "big")

    def send(self, hex_apdu: str) -> tuple[bytes, int]:
        data, sw = self.raw(hex_apdu)
        cla = int(hex_apdu[:2], 16) & 0x03
        while sw >> 8 == 0x61:
            more, sw = self.raw(f"{cla:02X}C00000{sw & 0xFF:02X}")
            data += more
        return data, sw

    def configure(self) -> bool:
        """MANAGE LSI (configure LSIs): the highest LSI 1, MEP-B then MEP-A1 asked, two eSIM Ports."""
        data, sw = self.send("807C04000A" "800101" "90020301" "910102")
        self.port = 0
        return sw == 0x9000 and data.hex().upper() == "800101" "90020303" "910102"

    def on_port(self, port: int) -> None:
        if port != self.port:
            _data, sw = self.raw(f"807C00{port:02X}")
            check(f"MANAGE LSI (select LSI {port})", sw == 0x9000, f"{sw:04X}")
            self.port = port

    def close(self) -> None:
        assert self.process.stdin is not None
        self.process.stdin.close()
        self.process.wait(timeout=120)


def ready(card: Host, port: int) -> None:
    """An LPAd declared (SGP.22 v2.7 clause 3.4.2), the ISD-R on channel 1."""
    card.on_port(port)
    _d, sw1 = card.send("80AA000005A903830107")
    data, sw2 = card.send("0070000001")
    _d, sw3 = card.send("01A4040010" + ISD_R)
    check(f"port {port} ready", (sw1, sw2, sw3) == (0x9000, 0x9000, 0x9000) and data == b"\x01", f"{sw1:04X} {sw2:04X} {sw3:04X} {data.hex()}")


def es10(card: Host, port: int, request_hex: str) -> bytes:
    card.on_port(port)
    request = bytes.fromhex(request_hex)
    data, sw = card.send(f"81E29100{len(request):02X}" + request.hex())
    check(f"STORE DATA {request_hex[:4]} on port {port}", sw in (0x9000,) or sw >> 8 == 0x91, f"{sw:04X}")
    return data


def read_ef(card: Host, port: int, path: list[str], length: int) -> bytes:
    card.on_port(port)
    for fid in path:
        if len(fid) > 4:
            _d, sw = card.send(f"00A4040C{len(fid) // 2:02X}{fid}")
        else:
            _d, sw = card.send(f"00A4000C02{fid}")
        if sw != 0x9000:
            return b""
    data, sw = card.send(f"00B00000{length:02X}")
    return data if sw == 0x9000 else b""


def authenticate(card: Host, port: int, key: bytes) -> tuple[bool, str]:
    """AUTHENTICATE in the 3G context on the port's USIM with a challenge of `key`, held to the reference."""
    card.on_port(port)
    _d, sw = card.send("00A4040C0C" + USIM)
    if sw != 0x9000:
        return False, f"SELECT USIM {sw:04X}"
    autn = aka_reference.network_autn(key, RAND, SQN, AMF)
    data, sw = card.send("0088008122" + "10" + RAND.hex() + "10" + autn.hex())
    if sw == 0x9862:
        return False, "9862"
    if sw != 0x9000 or not data or data[0] != 0xDB:
        return False, f"{sw:04X} {data.hex()}"
    res = data[2:2 + data[1]]
    at = 2 + data[1]
    ck = data[at + 1:at + 1 + data[at]]
    at += 1 + data[at]
    ik = data[at + 1:at + 1 + data[at]]
    want = aka_reference.card(key, RAND, autn, 8 * len(res))
    ok = want["result"] == "accepted" and (res, ck, ik) == (want["res"], want["ck"], want["ik"])
    return ok, f"RES {res.hex()} CK {ck.hex()} IK {ik.hex()}"


def enable(iccid: bytes) -> str:
    return "BF3111A00C5A0A" + iccid.hex().upper() + "810100"


def disable(iccid: bytes) -> str:
    return "BF3211A00C5A0A" + iccid.hex().upper() + "810100"


def main(argv: list[str]) -> int:
    if len(argv) != 5:
        print(__doc__)
        return 2
    mkimage, host, scratch, prov = argv[1], argv[2], pathlib.Path(argv[3]), pathlib.Path(argv[4])
    scratch.mkdir(parents=True, exist_ok=True)
    first = prov.read_text()
    second, key_1 = second_script(first)
    second_prov = scratch / "second.prov"
    second_prov.write_text(second)
    flash = scratch / "mep.flash"
    made = subprocess.run([mkimage, "--flash", GEOMETRY, str(prov), str(flash)], capture_output=True, text=True)
    check("urdos-mkimage --flash", made.returncode == 0, made.stderr[-300:])
    added = subprocess.run([mkimage, "--add", str(flash), str(second_prov)], capture_output=True, text=True)
    check("urdos-mkimage --add", added.returncode == 0, (added.stdout + added.stderr)[-300:])
    if failures:
        return 1
    iccid_1 = bytes.fromhex(next(w[5:] for line in first.splitlines() if line.startswith("ef   2FE2 in=3F00 ")
                                 for w in line.split() if w.startswith("data=")))
    iccid_2 = bcd_swapped(ICCID_2_DIGITS, 10)
    imsi_1 = bytes.fromhex(next(w[5:] for line in first.splitlines() if line.startswith("ef   6F07 in=3F00/7FD0 ")
                                for w in line.split() if w.startswith("data=")))
    imsi_2 = imsi_octets(IMSI_2_DIGITS)

    probe = subprocess.run([host, "--flash", str(flash), "--mep", "--stdin"], input="", capture_output=True, text=True)
    if "needs --flash and a build with the meson option mep" in probe.stderr:
        print("skipped: urdos-host is a build without the option mep")
        return 77

    card = Host(host, flash)
    try:
        check("MANAGE LSI agrees MEP-B and two eSIM Ports", card.configure())
        ready(card, 0)
        ready(card, 1)
        answer = es10(card, 1, enable(iccid_2))
        check("EnableProfile of the second profile on port 1", answer.hex().upper() == "BF3103800100", answer.hex())
        for port, iccid, imsi, key, other in ((0, iccid_1, imsi_1, key_1, KEY_2), (1, iccid_2, imsi_2, KEY_2, key_1)):
            got = read_ef(card, port, ["3F00", "2FE2"], 10)
            check(f"EF.ICCID on port {port}", got == iccid, got.hex())
            got = read_ef(card, port, [USIM, "6F07"], 9)
            check(f"EF.IMSI on port {port}", got == imsi, got.hex())
            ok, detail = authenticate(card, port, key)
            check(f"AUTHENTICATE on port {port} with its profile's key", ok, detail)
            ok, detail = authenticate(card, port, other)
            check(f"AUTHENTICATE on port {port} with the other profile's key: a MAC failure", not ok and detail == "9862", detail)
    finally:
        card.close()

    # A new process, a new card session: both still enabled, each on its port.
    card = Host(host, flash)
    try:
        check("MANAGE LSI after the start", card.configure())
        for port, iccid, key in ((0, iccid_1, key_1), (1, iccid_2, KEY_2)):
            got = read_ef(card, port, ["3F00", "2FE2"], 10)
            check(f"EF.ICCID on port {port} after the start", got == iccid, got.hex())
            ok, detail = authenticate(card, port, key)
            check(f"AUTHENTICATE on port {port} after the start", ok, detail)
        ready(card, 1)
        answer = es10(card, 1, disable(iccid_2))
        check("DisableProfile of the second profile on port 1", answer.hex().upper() == "BF3203800100", answer.hex())
        ok, detail = authenticate(card, 0, key_1)
        check("AUTHENTICATE on port 0 with port 1's profile disabled", ok, detail)
        card.on_port(1)
        _d, sw = card.send("00A4040C0C" + USIM)
        check("port 1 without an Enabled Profile has no USIM", sw == 0x6A82, f"{sw:04X}")
    finally:
        card.close()

    print(f"MEP with two TS.48 profiles: {'FAILED' if failures else 'passed'}, {len(failures)} failures; AUTHENTICATE on each port with its "
          f"own key, the other's a MAC failure, both kept across a start, one disabled while the other stays")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
