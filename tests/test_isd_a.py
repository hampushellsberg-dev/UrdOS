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

"""UrdOS test: the ISD-A on the eUICC (the security domain beside the ISD-R and the ECASD,
outside every ISD-P, with keys and a secure channel of its own), pySim's SCP03 as the host.

Usage: test_isd_a.py <urdos-mkimage> <urdos-host> <work directory>   (exit 77 when the SGP.26 certificates are absent)

Two eUICC images of the test identity, the profile of tests/test_domain_scp03.py (an MNO-SD with SCP03 key sets '30' to
'32' and two supplementary domains) enabled on both: one with the ISD-A's key set in the identity (tools/identity_pack.py
--isd-a-keys), one without. What is checked:

  - SELECT of the ISD-A by its AID and by a part of it, with its FCI; none on the card made without its keys;
  - an SCP03 session at every level pySim asks for (Amendment D v1.1.2 Table 7-6): pySim checks the card cryptogram and
    every R-MAC; the key information '30 03 60' and the diversification data, the AID's last two octets and the EID's
    last eight (CIC v2.1 clause 3.2.5.1: the chip's unique data; the ISD-A is no profile's);
  - GET STATUS (GPCS v2.4 clause 11.4): P1 '40' the ISD-A alone, its life cycle '0F', privileges '80 C0 00', associated
    with itself; P1 '80' '6A 86' (clause 11.4.2.1: only the ISD or a domain with Global Registry); '20' and '10' '6A 88'
    (the image has no loadfile line: the ISD-A's registry is empty, the runtime's own tests list a full one);
  - GET DATA 'E0' (its key set) and 'CF' (the diversification data); PUT KEY of a key set '31', then a session with it;
  - SET STATUS: itself and a profile's domain '6A 88', P1 '80' '69 85'; INSTALL, LOAD
    and DELETE are its own: DELETE of the ISD-A's own AID '69 85' (CIC v2.1 page 41; a
    domain deletes itself only by Self-Removal, which the platform's ISD-A does not do);
  - isolation both ways: the MNO-SD's GET STATUS does not list the ISD-A, the ISD-A's lists no domain of the profile, and
    the MNO-SD's keys do not open a session of the ISD-A;
  - one SCP03 session of the ISD-A and one of the MNO-SD at the same time, on two channels;
  - the ISD-A's key sets after a reset and after an eUICCMemoryReset that deletes the profile: selectable with no
    profile, its key set '31' still opens a session.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sgp33_lib  # noqa: E402
import test_domain_scp03 as d  # noqa: E402
from pySim.global_platform import ADF_SD, GpCardKeyset, compute_kcv  # noqa: E402
from pySim.global_platform.scp import SCP03  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
# The image tool's default (ports/host/slot.c): 'F0' "UrdOS" "ISDA", an unregistered proprietary AID (ISO/IEC 7816-5).
ISD_A = "F05572644F5349534441"
ISD_R = "A0000005591010FFFFFFFF8900000100"
ECASD = "A0000005591010FFFFFFFF8900000200"
# Test keys of the ISD-A's key set '30' (AES-128): ENC, MAC, DEK.
ISD_A_KEYS = [bytes((0xC1 + 0x10 * k + j) & 0xFF for j in range(16)) for k in range(3)]


class Card:
    """urdos-host on a flash file and the standard input; '61 XX' fetched with GET RESPONSE on the same channel."""

    def __init__(self, host: str, flash: pathlib.Path) -> None:
        self.p = subprocess.Popen([host, "--flash", str(flash), "--stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  text=True)
        self.power("on")

    def line(self, text: str) -> str:
        assert self.p.stdin is not None and self.p.stdout is not None
        self.p.stdin.write(text + "\n")
        self.p.stdin.flush()
        return self.p.stdout.readline().strip().replace(" ", "").upper()

    def send(self, apdu: bytes) -> tuple[bytes, bytes]:
        out = bytes.fromhex(self.line(apdu.hex()))
        data, sw = out[:-2], out[-2:]
        if sw[0] == 0x61:
            channel = apdu[0] & 0x03 if apdu[0] & 0x40 == 0 else 0
            out = bytes.fromhex(self.line(bytes([channel, 0xC0, 0x00, 0x00, sw[1]]).hex()))
            data, sw = out[:-2], out[-2:]
        return data, sw

    def power(self, what: str) -> None:
        assert self.p.stdin is not None
        self.p.stdin.write(what + "\n")
        self.p.stdin.flush()

    def close(self) -> None:
        assert self.p.stdin is not None
        self.p.stdin.close()
        self.p.wait(timeout=30)


def image(mkimage: str, work: pathlib.Path, with_isd_a: bool) -> tuple[pathlib.Path, bytes]:
    """An eUICC image of the test profile and identity; the flash file and the EID."""
    if not sgp33_lib.VARIANT.exists():
        raise sgp33_lib.Unavailable(f"the SGP.26 certificates are not at {sgp33_lib.SGP26}")
    work.mkdir(parents=True, exist_ok=True)
    identity = work / "identity"
    v = sgp33_lib.VARIANT
    args = [sys.executable, str(ROOT / "tools/identity_pack.py"), "--euicc", str(__import__("test_identity").folder()),
            "--eum-nist", str(v / "EUM/CERT_EUM_SIG_NIST.der"), "--eum-brp", str(v / "EUM/CERT_EUM_SIG_BRP.der"),
            "--ci", str(v / "CI/CERT_CI_SIG_NIST.der"), "--ci", str(v / "CI/CERT_CI_SIG_BRP.der"), "--out", str(identity), "--root-ds", "rootsmds.example.test"]
    if with_isd_a:
        # A322: and the ECASD's EUM key set, so that SET STATUS meets its record on the platform below.
        args += ["--isd-a-keys", b"".join(ISD_A_KEYS).hex(), "--ecasd-keys", bytes(range(0x50, 0x80)).hex()]
    packed = subprocess.run(args, capture_output=True, text=True)
    if packed.returncode != 0:
        raise RuntimeError(f"the identity is not packed: {packed.stdout}{packed.stderr}")
    script = work / "domains.prov"
    script.write_text(d.provisioning(), encoding="ascii")
    flash = work / "card.flash"
    flash.unlink(missing_ok=True)
    made = subprocess.run([mkimage, "--flash", "256:4096:64", str(script), str(flash), str(identity)], capture_output=True, text=True,
                          timeout=60)
    if made.returncode != 0:
        raise RuntimeError(f"no image: {made.stderr}")
    return flash, (identity / "eid").read_bytes()


def tlvs(data: bytes) -> list[tuple[int, bytes]]:
    """BER-TLV items one after the other: (tag as its octets read as a number, value)."""
    from osmocom.tlv import bertlv_parse_len

    out = []
    while data:
        tag_len = 1
        if data[0] & 0x1F == 0x1F:
            tag_len = 2
            while data[tag_len - 1] & 0x80:
                tag_len += 1
        tag = int.from_bytes(data[:tag_len], "big")
        length, rest = bertlv_parse_len(data[tag_len:])
        out.append((tag, rest[:length]))
        data = rest[length:]
    return out


def entries(listing: bytes) -> list[dict[int, bytes]]:
    """GET STATUS's 'E3' entries (GPCS v2.4 Table 11-36), each its objects by tag ('4F', '9F70', 'C5', 'CC', ...)."""
    out = []
    for tag, value in tlvs(listing):
        if tag != 0xE3:
            raise ValueError(f"no 'E3' entry: {tag:X}")
        out.append(dict(tlvs(value)))
    return out


def main() -> int:
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    try:
        flash, eid = image(mkimage, work / "with", True)
        plain_flash, _ = image(mkimage, work / "without", False)
    except sgp33_lib.Unavailable as err:
        print(f"skipped: the ISD-A: {err}")
        return 77
    failures = checks = 0

    def check(what: str, ok: bool, detail: str = "") -> None:
        nonlocal failures, checks
        checks += 1
        if not ok:
            failures += 1
            print(f"FAILED: {what} {detail}")

    card = Card(host, flash)

    def select(aid: str, channel: int = 0) -> tuple[bytes, bytes]:
        name = bytes.fromhex(aid)
        return card.send(bytes([channel, 0xA4, 0x04, 0x00, len(name)]) + name + b"\x00")

    def session(kvn: int, keyset: tuple[bytes, bytes, bytes], level: int, channel: int = 0, quiet: bool = False) -> SCP03 | None:
        scp = SCP03(card_keys=GpCardKeyset(kvn, *keyset))
        apdu = bytearray(scp.gen_init_update_apdu(os.urandom(8)))
        apdu[0] |= channel
        data, sw = card.send(bytes(apdu))
        if sw != b"\x90\x00":
            if not quiet:
                check(f"INITIALIZE UPDATE of the ISD-A's key set {kvn:02X}", False, sw.hex())
            return None
        try:
            scp.parse_init_update_resp(data)
        except Exception as error:  # pySim raises when the card cryptogram is not the one it computes
            if not quiet:
                check(f"the card cryptogram of key set {kvn:02X}", False, repr(error))
            return None
        check(f"key information of key set {kvn:02X}: version, SCP03, i '60'", data[10:13] == bytes([kvn, 0x03, 0x60]), data[10:13].hex())
        if not quiet and keyset is not None and kvn in (0x30, 0x31) and channel == 0:
            check("diversification data: the AID's last two octets and the EID's last eight",
                  data[:10] == bytes.fromhex(ISD_A[-4:]) + eid[-8:], data[:10].hex())
        ext = bytearray(scp.gen_ext_auth_apdu(level))
        ext[0] |= channel
        _, sw = card.send(bytes(ext))
        check(f"EXTERNAL AUTHENTICATE at level {level:02X} with key set {kvn:02X}", sw == b"\x90\x00", sw.hex())
        return scp

    def exchange(scp: SCP03, plain: bytes, channel: int = 0) -> tuple[bytes, bytes]:
        apdu = bytearray(scp.wrap_cmd_apdu(plain))
        apdu[0] |= channel
        data, sw = card.send(bytes(apdu))
        return d.unwrap(scp, sw, data), sw

    # Selection.
    fci, sw = select(ISD_A)
    check("SELECT of the ISD-A by its AID: '90 00' and an FCI naming it", sw == b"\x90\x00" and bytes.fromhex(ISD_A) in fci, f"{sw.hex()} {fci.hex()}")
    _, sw = select(ISD_A[:10])
    check("SELECT of the ISD-A by the first five octets of its AID", sw == b"\x90\x00", sw.hex())
    # Sessions at every level.
    keys30 = tuple(ISD_A_KEYS)
    for level in d.LEVELS:
        check("the ISD-A selected", select(ISD_A)[1] == b"\x90\x00")
        scp = session(0x30, keys30, level)
        if scp is None:
            continue
        info, sw = exchange(scp, bytes.fromhex("80CA00E000"))
        check(f"GET DATA 'E0' at level {level:02X}: the key set '30'", sw == b"\x90\x00" and bytes([0xC0, 0x04, 0x01, 0x30, 0x88, 16]) in info,
              f"{sw.hex()} {info.hex()}")
    # Registry, data, refused rows, PUT KEY: at level '33'.
    check("the ISD-A selected", select(ISD_A)[1] == b"\x90\x00")
    scp = session(0x30, keys30, 0x33)
    new = [bytes((0xB0 + 0x10 * k + j) & 0xFF for j in range(16)) for k in range(3)]
    if scp is not None:
        listing, sw = exchange(scp, bytes.fromhex("80F24002024F0000"))
        ok = sw == b"\x90\x00"
        found = entries(listing) if ok else []
        check("GET STATUS '40' of the ISD-A: one entry, the ISD-A", ok and len(found) == 1 and found[0].get(0x4F) == bytes.fromhex(ISD_A),
              f"{sw.hex()} {listing.hex()}")
        if found:
            check("its life cycle PERSONALIZED and privileges '80 C0 00'",
                  found[0].get(0x9F70) == b"\x0F" and found[0].get(0xC5) == bytes.fromhex("80C000"), str(found[0]))
        # GPCS v2.4 Table 11-35: a tag list ('5C') asks for 'CC', the associated domain, beside the others.
        listed, sw = exchange(scp, bytes.fromhex("80F24002094F005C054F9F70C5CC00"))
        named = entries(listed) if sw == b"\x90\x00" else []
        check("GET STATUS with a tag list: the ISD-A associated with itself ('CC')",
              len(named) == 1 and named[0].get(0xCC) == bytes.fromhex(ISD_A), f"{sw.hex()} {listed.hex()}")
        for aid in (d.MNO_SD, d.SSD_1, d.SSD_2):
            check(f"the ISD-A's GET STATUS does not list the profile's {aid}", bytes.fromhex(aid) not in listing, listing.hex())
        _, sw = exchange(scp, bytes.fromhex("80F28002024F0000"))
        check("GET STATUS '80' of the ISD-A: '6A 86' (no ISD, no Global Registry)", sw == b"\x6A\x86", sw.hex())
        for p1 in ("20", "10"):
            _, sw = exchange(scp, bytes.fromhex(f"80F2{p1}02024F0000"))
            check(f"GET STATUS '{p1}' of the ISD-A: '6A 88' (its registry of loaded packages is empty)", sw == b"\x6A\x88", sw.hex())
        kdd, sw = exchange(scp, bytes.fromhex("80CA00CF00"))
        check("GET DATA 'CF': the diversification data", sw == b"\x90\x00" and kdd.endswith(bytes.fromhex(ISD_A[-4:]) + eid[-8:]), f"{sw.hex()} {kdd.hex()}")
        # SET STATUS is the ISD-A's (GPCS v2.4 Table 11-1): itself is no target and a profile's domain is not reached
        # ('6A 88'), the card's own life cycle '69 85' as at every domain (tests/test_casd.c locks the CASD).
        _, sw = exchange(scp, bytes.fromhex("80F0400F0A" + ISD_A))
        check("SET STATUS to the ISD-A itself: '6A 88'", sw == b"\x6A\x88", sw.hex())
        # A322: nor the ECASD's record beside it on the platform (core/src/sd_status.c), whose key set is the EUM's.
        _, sw = exchange(scp, bytes.fromhex("80F0400F10" + ECASD))
        check("SET STATUS from the ISD-A to the ECASD: '6A 88'", sw == b"\x6A\x88", sw.hex())
        _, sw = exchange(scp, bytes.fromhex("80F0408008" + d.SSD_1))
        check("SET STATUS from the ISD-A to a profile's domain: '6A 88'", sw == b"\x6A\x88", sw.hex())
        _, sw = exchange(scp, bytes.fromhex("80F0807F0100"))
        check("SET STATUS P1 '80' at the ISD-A: '69 85'", sw == b"\x69\x85", sw.hex())
        # STORE DATA is the ISD-A's own, processed by the domain itself (GPCS v2.4
        # Table 11-1, pages 156-157: "Support required" for a domain with Authorized Management,
        # which the ISD-A holds; clause 11.11.1): a BER-TLV object into its Data Store, '90 00'.
        _, sw = exchange(scp, bytes.fromhex("80E2910003BF2500"))
        check("STORE DATA to the ISD-A: '90 00', the domain's own (GPCS v2.4 Table 11-1)", sw == b"\x90\x00", sw.hex())
        # INSTALL and LOAD are the ISD-A's, into its own package area; INSTALL [for personalization] is not one of
        # its roles ('6A 86'), and a LOAD with no INSTALL [for load] before it is '69 85' (CIC v2.1 clause 5.9.2).
        for name, plain, want in (("INSTALL [for personalization]", "80E6200010" + "00000A" + ISD_A + "000000", b"\x6A\x86"),
                                  ("LOAD with no INSTALL [for load]", "80E8800003C40100", b"\x69\x85"),
                                  # DELETE is the ISD-A's; its own AID is refused (CIC v2.1 page 41, sd_delete.c delete_domain).
                                  ("DELETE of the ISD-A itself", "80E400000C4F0A" + ISD_A, b"\x69\x85")):
            _, sw = exchange(scp, bytes.fromhex(plain))
            check(f"{name} to the ISD-A: '{want.hex().upper()}'", sw == want, sw.hex())
        body = ADF_SD.AddlShellCommands.build_put_key_data(0x31, [{"key_type": "aes", "clear_key": k, "kcv": compute_kcv("aes", k)} for k in new], scp)
        answer, sw = exchange(scp, bytes([0x80, 0xD8, 0x00, 0x81, len(body)]) + body + b"\x00")
        check("PUT KEY of a new key set '31': '90 00', its version and the check values",
              sw == b"\x90\x00" and answer == bytes([0x31]) + b"".join(compute_kcv("aes", k) for k in new), f"{sw.hex()} {answer.hex()}")
    check("the ISD-A selected", select(ISD_A)[1] == b"\x90\x00")
    check("a session with the key set PUT KEY made", session(0x31, tuple(new), 0x01) is not None)
    # The MNO-SD's keys open no session of the ISD-A.
    check("the ISD-A selected", select(ISD_A)[1] == b"\x90\x00")
    check("the MNO-SD's key set '30' opens no session of the ISD-A", session(0x30, d.keys(0x30), 0x01, quiet=True) is None)
    # The profile's side: the MNO-SD's registry does not list the ISD-A.
    check("the MNO-SD selected", select(d.MNO_SD)[1] == b"\x90\x00")
    mno = SCP03(card_keys=GpCardKeyset(0x30, *d.keys(0x30)))
    data, sw = card.send(mno.gen_init_update_apdu(os.urandom(8)))
    mno.parse_init_update_resp(data)
    check("EXTERNAL AUTHENTICATE of the MNO-SD", card.send(mno.gen_ext_auth_apdu(0x01))[1] == b"\x90\x00")
    listing, sw = card.send(mno.wrap_cmd_apdu(bytes.fromhex("80F24002024F0000")))
    listing = d.unwrap(mno, sw, listing)
    check("the MNO-SD's GET STATUS '40': '90 00', its supplementary domains and not the ISD-A",
          sw == b"\x90\x00" and bytes.fromhex(d.SSD_1) in listing and bytes.fromhex(ISD_A) not in listing, f"{sw.hex()} {listing.hex()}")
    # Two sessions at once: the MNO-SD's on channel 0 stays, the ISD-A's opens on channel 1.
    data, sw = card.send(bytes.fromhex("0070000001"))
    check("MANAGE CHANNEL opens channel 1", sw == b"\x90\x00" and data == b"\x01", f"{sw.hex()} {data.hex()}")
    check("the ISD-A selected on channel 1", select(ISD_A, 1)[1] == b"\x90\x00")
    check("an ISD-A session on channel 1 beside the MNO-SD's", session(0x30, keys30, 0x01, channel=1) is not None)
    listing, sw = card.send(mno.wrap_cmd_apdu(bytes.fromhex("80F24002024F0000")))
    check("the MNO-SD's session on channel 0 goes on", sw == b"\x90\x00", sw.hex())
    # A reset, then an eUICCMemoryReset that deletes the profile: the ISD-A and its key sets stay.
    card.power("reset")
    check("after a reset: the ISD-A selected", select(ISD_A)[1] == b"\x90\x00")
    check("after a reset: its key set '31'", session(0x31, tuple(new), 0x01) is not None)
    # SGP.32 v1.3 clause 5.9.5 (pages 129 to 131), the IPAd's eUICCMemoryReset: EuiccMemoryResetRequest [100] 'BF64',
    # resetOptions [2] with deleteOperationalProfiles(0) and deleteFieldLoadedTestProfiles(1); the response's first
    # member resetResult [0] ok(0). Sent by the S_IPAd of the SGP.33-1 tests (its initialisation sequence and a logical
    # channel), on the same flash file; SGP.22's 'BF34' is the LUI's, which an IPAd declaration does not open.
    card.close()
    ipad = sgp33_lib.Ipad(host, flash)
    try:
        problems = ipad.initialization_sequence() + ipad.open_channel_and_select_isdr()
        check("the S_IPAd reaches the ISD-R", not problems, str(problems))
        data, sw = ipad.store_data(bytes.fromhex("BF6404820206C0"))
        # '91 XX': the REFRESH owed for the Enabled Profile it deleted (SGP.22 v2.7 clause 5.7.19, as core/src/isdr.c cites it).
        check("eUICCMemoryReset: resetResult ok (0)", (sw == 0x9000 or sw >> 8 == 0x91) and data[:2] == b"\xbf\x64" and data[3:6] == bytes.fromhex("800100"),
              f"{sw:04X} {data.hex()}")
    finally:
        ipad.close()
    card = Card(host, flash)
    _, sw = select(d.MNO_SD)
    _, none = select("F0FFFFFFFFFFFFFFFFFF")
    check("the profile is gone: its MNO-SD answered as an AID no application has", sw != b"\x90\x00" and sw == none, f"{sw.hex()} {none.hex()}")
    check("with no profile: the ISD-A selected", select(ISD_A)[1] == b"\x90\x00")
    scp = session(0x31, tuple(new), 0x03)
    check("with no profile: its key set '31' opens a session", scp is not None)
    if scp is not None:
        info, sw = exchange(scp, bytes.fromhex("80CA00E000"))
        check("with no profile: GET DATA 'E0' names both key sets",
              sw == b"\x90\x00" and bytes([0xC0, 0x04, 0x01, 0x30, 0x88, 16]) in info and bytes([0xC0, 0x04, 0x01, 0x31, 0x88, 16]) in info,
              f"{sw.hex()} {info.hex()}")
        _, sw = exchange(scp, bytes.fromhex("80F28002024F0000"))
        check("with no profile: GET STATUS '80' of the ISD-A still '6A 86' (it is reached as the ISD-A)", sw == b"\x6A\x86", sw.hex())
        # PUT KEY with no profile: written on the platform's file system, kept through a power cycle.
        third = [bytes((0x31 + 0x0B * k + j) & 0xFF for j in range(16)) for k in range(3)]
        body = ADF_SD.AddlShellCommands.build_put_key_data(0x32, [{"key_type": "aes", "clear_key": k, "kcv": compute_kcv("aes", k)} for k in third], scp)
        answer, sw = exchange(scp, bytes([0x80, 0xD8, 0x00, 0x81, len(body)]) + body + b"\x00")
        check("with no profile: PUT KEY of a key set '32'", sw == b"\x90\x00" and answer[:1] == b"\x32", f"{sw.hex()} {answer.hex()}")
        card.power("off")
        card.power("on")
        check("after a power cycle: the ISD-A selected", select(ISD_A)[1] == b"\x90\x00")
        check("after a power cycle: the key set '32' PUT KEY wrote with no profile", session(0x32, tuple(third), 0x01) is not None)
    # The ECASD's renewal in the image tool's platform shape (ports/host/slot.c shape_for) on this card with
    # no profile and three ISD-A key sets: a staged sequence of 1,590 octets (ECASD_STAGE near its most) and
    # a key pair made on each curve (two pending key objects) find their room; nothing is refused '6A 84'.
    ecasd_keys = bytes(range(0x50, 0x80))
    check("the ECASD selected", select(ECASD)[1] == b"\x90\x00")
    ecasd = session(0x30, (ecasd_keys[:16], ecasd_keys[16:32], ecasd_keys[32:]), 0x01, quiet=True)
    check("the ECASD's EUM key set '30' opens a session at C-MAC", ecasd is not None)
    if ecasd is not None:
        for block in range(6):
            _, sw = exchange(ecasd, bytes([0x80, 0xE2, 0x08, block, 240]) + bytes(240))
            check(f"STORE DATA block {block} staged in the platform's shape", sw == b"\x90\x00", sw.hex())
        _, sw = exchange(ecasd, bytes([0x80, 0xE2, 0x88, 6, 150]) + bytes(150))
        check("the last block: 1,590 octets staged, then refused as no DGI the ECASD knows ('6A 80'), not for room", sw == b"\x6A\x80", sw.hex())
        for curve in (1, 2):
            point, sw = exchange(ecasd, bytes([0x80, 0xE2, 0x88, 0, 4, 0x0F, 0x40, 0x01, curve, 0x00]))
            check(f"KEY_GENERATE on curve {curve}: the key pair pending in the platform's shape", sw == b"\x90\x00" and point[:3] == bytes.fromhex("7F4946"),
                  f"{sw.hex()} {point[:4].hex()}")
    card.close()
    # The card made without the ISD-A's keys has no ISD-A.
    card = Card(host, plain_flash)
    _, sw = select(ISD_A)
    _, none = select("F0FFFFFFFFFFFFFFFFFF")
    check("a card made without the ISD-A's keys: no ISD-A (its AID answered as one no application has)",
          sw != b"\x90\x00" and sw == none, f"{sw.hex()} {none.hex()}")
    card.close()
    print(f"the ISD-A: {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
