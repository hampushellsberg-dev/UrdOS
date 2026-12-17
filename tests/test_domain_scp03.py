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

"""UrdOS test: SCP03 sessions with a profile's security domains on the workstation card, pySim as the host.

Usage: test_domain_scp03.py <urdos-mkimage> <urdos-host> <work directory>

The card is urdos-host on tests/data/reference.prov with an MNO-SD added that holds three SCP03 key sets ('30', '31'
and '32': AES keys of 16, 24 and 32 octets, CIC v2.1 Table 4-1) and an SCP80 one, and two supplementary domains with
no keys. The off-card side is pySim's `pySim.global_platform.scp.SCP03`, which shares no code with the card: it checks
the card cryptogram of every INITIALIZE UPDATE and the R-MAC of every protected response. What is checked:

  - a session for every key set and every security level pySim can ask for (Amendment D v1.1.2 Table 7-6), with a
    command of the file system inside it, its response protected by the level;
  - INITIALIZE UPDATE's refusals (CIC v2.1 clause 5.7.2): P1 above '6F', a key version of SCP80 or of no key set,
    P2, Lc, a class with secure messaging; the key information and diversification data of its response;
  - the session's ends (GPCS v2.4 clause 10.2.3): a new selection, the channel closed, a reset; a command with a
    wrong C-MAC aborts it until the next INITIALIZE UPDATE;
  - one session per domain and two on the card (UICC Configuration v2.0 clause 3.1.2), a supplementary domain without
    keys using the MNO-SD's (CIC v2.1 clause 5.7.2), and no session where no domain is selected.

Needs the Python that has pySim.
"""
from __future__ import annotations

import logging
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

try:
    import pySim.log  # noqa: E402
    from pySim.global_platform import ADF_SD, GpCardKeyset, compute_kcv  # noqa: E402
    from pySim.global_platform.scp import SCP03  # noqa: E402
except ImportError as missing:  # pySim not in this Python: skipped, and named
    print(f"skipped: test_domain_scp03: {missing}")
    sys.exit(77)

pySim.log.PySimLogger.setup(lambda *a, **k: None)
pySim.log.PySimLogger.set_level(logging.WARNING)

MNO_SD = "A000000151000000"
SSD_1 = "A000000151000001"
SSD_2 = "A000000151000002"
LENGTHS = {0x30: 16, 0x31: 24, 0x32: 32}
# The levels pySim asks for (Table 7-6): C-MAC; C-MAC and C-DECRYPTION; with R-MAC; with R-ENCRYPTION.
LEVELS = (0x01, 0x03, 0x11, 0x13, 0x33)
R_ENC = 0x20


def keys(kvn: int) -> tuple[bytes, bytes, bytes]:
    n = LENGTHS[kvn]
    return (bytes((0x40 + kvn + j) & 0xFF for j in range(n)), bytes((0x50 + kvn + j) & 0xFF for j in range(n)),
            bytes((0x60 + kvn + j) & 0xFF for j in range(n)))


def provisioning() -> str:
    base = (ROOT / "tests/data/reference.prov").read_text(encoding="ascii").splitlines()
    # The domains go in before the seed and the end, which close the script.
    tail = [line for line in base if line.startswith("seed ") or line == "end"]
    lines = [line for line in base if line not in tail]
    lines += [f"sd   index=0 aid={MNO_SD} privileges=82DC00 lcs=0F",
              "key  sd=0 version=02 id=01 type=88 mac=08 data=000102030405060708090A0B0C0D0E0F"]
    for kvn in LENGTHS:
        for ident, value in enumerate(keys(kvn), start=1):
            lines.append(f"key  sd=0 version={kvn:02X} id={ident:02X} type=88 mac=08 data={value.hex().upper()}")
    lines.append(f"sd   index=1 aid={SSD_1} privileges=808000 lcs=07")
    lines.append(f"sd   index=2 aid={SSD_2} privileges=808000 lcs=07")
    return "\n".join(lines + tail) + "\n"


class Card:
    """urdos-host on the standard input, one command a line; '61 XX' fetched with GET RESPONSE on the same channel."""

    def __init__(self, host: str, image: pathlib.Path) -> None:
        self.p = subprocess.Popen([host, "--image", str(image), "--stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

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
        """'on', 'off' or 'reset': urdos-host answers these with nothing."""
        assert self.p.stdin is not None
        self.p.stdin.write(what + "\n")
        self.p.stdin.flush()

    def reset(self) -> None:
        self.power("reset")

    def close(self) -> None:
        assert self.p.stdin is not None
        self.p.stdin.close()
        self.p.wait(timeout=30)


def unwrap(scp: SCP03, sw: bytes, data: bytes) -> bytes:
    """pySim's unwrap_rsp_apdu, but for a ciphered session's response without data, which it cannot take (clause 6.2.7
    has no encryption there): the R-MAC alone, checked with pySim's own R-MAC."""
    if scp.security_level & R_ENC and len(data) == 8 and (sw == b"\x90\x00" or sw[0] in (0x62, 0x63)):
        if data != scp.sk.calc_rmac(sw)[:8]:
            raise ValueError("R-MAC of a response without data does not match")
        return b""
    return scp.unwrap_rsp_apdu(sw, data)


def host(kvn: int) -> SCP03:
    enc, mac, dek = keys(kvn)
    return SCP03(card_keys=GpCardKeyset(kvn, enc, mac, dek))


def main() -> int:
    mkimage, urdos_host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    work.mkdir(parents=True, exist_ok=True)
    script = work / "domains.prov"
    script.write_text(provisioning(), encoding="ascii")
    image = work / "domains.img"
    image.unlink(missing_ok=True)
    made = subprocess.run([mkimage, str(script), str(image)], capture_output=True, text=True, timeout=60)
    if made.returncode != 0:
        print(f"FAILED the image is not made: {made.stderr.strip()}")
        return 1
    failures = checks = 0

    def check(what: str, ok: bool, detail: str = "") -> None:
        nonlocal failures, checks
        checks += 1
        if not ok:
            failures += 1
            print(f"FAILED: {what} {detail}")

    card = Card(urdos_host, image)
    card.power("on")
    select = lambda aid, cla=0x00: card.send(bytes([cla, 0xA4, 0x04, 0x00, len(bytes.fromhex(aid))]) + bytes.fromhex(aid))  # noqa: E731

    def open_session(kvn: int, level: int, p1: int | None = None) -> SCP03 | None:
        scp = host(kvn)
        apdu = bytearray(scp.gen_init_update_apdu(os.urandom(8)))
        if p1 is not None:
            apdu[2] = p1
        data, sw = card.send(bytes(apdu))
        if sw != b"\x90\x00":
            check(f"INITIALIZE UPDATE of key set {kvn:02X}", False, sw.hex())
            return None
        try:
            scp.parse_init_update_resp(data)
        except Exception as error:  # pySim raises when the card cryptogram is not the one it computes
            check(f"the card cryptogram of key set {kvn:02X}", False, repr(error))
            return None
        check(f"key information of key set {kvn:02X}: version, SCP03, i '60'", data[10:13] == bytes([kvn, 0x03, 0x60]), data[10:13].hex())
        check("diversification data: the AID's last two octets and the last eight of EF.ICCID", data[:10] == bytes.fromhex("000002214365870921F3"),
              data[:10].hex())
        _, sw = card.send(scp.gen_ext_auth_apdu(level))
        check(f"EXTERNAL AUTHENTICATE at level {level:02X} with key set {kvn:02X}", sw == b"\x90\x00", sw.hex())
        return scp

    # A session for every key set and level, a command of the file system inside: SELECT of the MF with its FCP.
    check("the MNO-SD is selected", select(MNO_SD)[1] == b"\x90\x00")
    for kvn in LENGTHS:
        for level in LEVELS:
            scp = open_session(kvn, level)
            if scp is None:
                continue
            # STATUS (TS 102 221 v18.4 clause 11.1.2) in its proprietary class: the FCP of the MF, and P2 '0C' none.
            for plain, wants_data in ((bytes.fromhex("80F2000000"), True), (bytes.fromhex("80F2000C00"), False)):
                data, sw = card.send(scp.wrap_cmd_apdu(plain))
                try:
                    clear = unwrap(scp, sw, data)
                    check(f"{plain.hex()} in session {kvn:02X}/{level:02X}: '90 00'", sw == b"\x90\x00", sw.hex())
                    check(f"{plain.hex()} in session {kvn:02X}/{level:02X}: the FCP{'' if wants_data else ' absent'}",
                          (len(clear) > 0 and clear[0] == 0x62) if wants_data else clear == b"", clear.hex())
                except Exception as error:
                    check(f"{plain.hex()} in session {kvn:02X}/{level:02X}: pySim takes the response", False, f"{sw.hex()} {data.hex()} {error!r}")
    # P1 '00': the Default Key Set, the lowest complete version.
    scp = open_session(0x30, 0x01, p1=0x00)
    check("P1 '00' opens a session with key set '30'", scp is not None)

    # INITIALIZE UPDATE's refusals.
    for what, apdu, wanted in (
        ("P1 above '6F'", "8050700008" + "00" * 8, "6A86"),
        ("an SCP80 key version", "8050020008" + "00" * 8, "6A88"),
        ("a key version of no key set", "8050330008" + "00" * 8, "6A88"),
        ("P2 not '00'", "8050300108" + "00" * 8, "6A86"),
        ("a host challenge of 7 octets", "8050300007" + "00" * 7, "6700"),
        ("a class with secure messaging", "8450300008" + "00" * 8, "6882"),
        ("EXTERNAL AUTHENTICATE with no INITIALIZE UPDATE before it", "8482010010" + "00" * 16, "6985"),
    ):
        check(f"INITIALIZE UPDATE refused: {what}", card.send(bytes.fromhex(apdu))[1].hex().upper() == wanted)

    # A wrong C-MAC aborts the session: that command and the next are '69 82' until INITIALIZE UPDATE.
    scp = open_session(0x30, 0x01)
    if scp is not None:
        wrapped = bytearray(scp.wrap_cmd_apdu(bytes.fromhex("80F2000C00")))
        wrapped[4 + wrapped[4]] ^= 0x01  # the last octet of the C-MAC, before Le
        check("a wrong C-MAC: '69 82'", card.send(bytes(wrapped))[1] == b"\x69\x82")
        check("then a command of the interindustry class, which pySim leaves unprotected: '69 82'",
              card.send(bytes.fromhex("00A4000C023F00"))[1] == b"\x69\x82")
        check("a new session after it", open_session(0x30, 0x01) is not None)
        # At C-MAC a command without one is refused, whatever its class says (Amendment D clause 5.6).
        check("a command without its C-MAC inside the session: '69 82'", card.send(bytes.fromhex("80CA006600"))[1] == b"\x69\x82")

    # The ends: a new selection, then the wrapped command is one of secure messaging with no session: '68 82'.
    for what, end in (("a new selection of the domain", lambda: select(MNO_SD)), ("a reset", lambda: (card.reset(), select(MNO_SD)))):
        scp = open_session(0x30, 0x01)
        if scp is None:
            continue
        end()
        check(f"the session ended by {what}", card.send(scp.wrap_cmd_apdu(bytes.fromhex("80F2000C00")))[1] == b"\x68\x82")

    # A session the card ended by itself frees its domain: a wrong host cryptogram on channel 0, then the same domain on
    # channel 1 (CIC v2.1 clause 5.4.2: terminated "whatever the reason").
    card.reset()
    check("channel 1 opened for the freed domain", card.send(bytes.fromhex("0070000001")) == (b"\x01", b"\x90\x00"))
    check("the MNO-SD on channel 0, before the wrong cryptogram", select(MNO_SD)[1] == b"\x90\x00")
    scp = host(0x30)
    data, sw = card.send(scp.gen_init_update_apdu(os.urandom(8)))
    if sw == b"\x90\x00":
        scp.parse_init_update_resp(data)
        wrong = bytearray(scp.gen_ext_auth_apdu(0x01))
        wrong[5] ^= 0x01
        check("a wrong host cryptogram: refused", card.send(bytes(wrong))[1] in (b"\x63\x00", b"\x69\x82"))
    check("the MNO-SD on channel 1", select(MNO_SD, 0x01)[1] == b"\x90\x00")
    check("a session of the MNO-SD on channel 1 after the refusal on channel 0",
          card.send(bytes.fromhex("8150300008" + "44" * 8))[1] == b"\x90\x00")
    card.send(bytes.fromhex("0070800100"))

    # CIC v2.1 clause 5.4.2.1 page 43, UICC Configuration v2.0 clause 5.3: the card is SECURED, so level
    # '00' (AUTHENTICATED, nothing protected) is refused: "this parameter shall indicate a security level
    # of C_MAC or higher ... If not, a response of '6985' shall be returned", and the session ends with it.
    card.reset()
    check("the MNO-SD for level '00'", select(MNO_SD)[1] == b"\x90\x00")
    plain = card.line("80F2000000")
    scp = host(0x30)
    data, sw = card.send(scp.gen_init_update_apdu(os.urandom(8)))
    if sw == b"\x90\x00":
        scp.parse_init_update_resp(data)
        # pySim sends this EXTERNAL AUTHENTICATE without the C-MAC clause 6.2.3 mandates: built with pySim's own C-MAC.
        scp.security_level = 0x00
        mac = scp.sk.calc_cmac(bytes([0x84, 0x82, 0x00, 0x00, 0x10]) + scp.host_cryptogram)
        check("EXTERNAL AUTHENTICATE at level '00' in SECURED: '69 85'",
              card.send(bytes([0x84, 0x82, 0x00, 0x00, 0x10]) + scp.host_cryptogram + mac[:8])[1] == b"\x69\x85")
        check("a plain STATUS after the refusal answered as with no session", card.line("80F2000000") == plain, plain)

    # One session per domain, two on the card; a supplementary domain without keys uses the MNO-SD's.
    card.reset()
    check("channel 1 opened", card.send(bytes.fromhex("0070000001")) == (b"\x01", b"\x90\x00"))
    check("channel 2 opened", card.send(bytes.fromhex("0070000001")) == (b"\x02", b"\x90\x00"))
    check("the MNO-SD on channel 0", select(MNO_SD)[1] == b"\x90\x00")
    check("the MNO-SD's session on channel 0", open_session(0x30, 0x01) is not None)
    check("the MNO-SD on channel 1", select(MNO_SD, 0x01)[1] == b"\x90\x00")
    check("no second session of the MNO-SD, on channel 1: '69 85'", card.send(bytes.fromhex("8150300008" + "11" * 8))[1] == b"\x69\x85")
    check("the first supplementary domain on channel 1", select(SSD_1, 0x01)[1] == b"\x90\x00")
    data, sw = card.send(bytes.fromhex("8150300008" + "22" * 8))
    check("a session of the supplementary domain with the MNO-SD's key set '30'", sw == b"\x90\x00" and data[10:13] == b"\x30\x03\x60", sw.hex())
    scp = host(0x30)
    scp.host_challenge = bytes.fromhex("22" * 8)
    try:
        scp.parse_init_update_resp(data)
        check("its card cryptogram is the MNO-SD key set's", True)
    except Exception as error:
        check("its card cryptogram is the MNO-SD key set's", False, repr(error))
    check("the second supplementary domain on channel 2", select(SSD_2, 0x02)[1] == b"\x90\x00")
    check("no third session on the card: '69 85'", card.send(bytes.fromhex("8250300008" + "33" * 8))[1] == b"\x69\x85")
    check("channel 1 closed", card.send(bytes.fromhex("0070800100"))[1] == b"\x90\x00")
    check("its session is gone: a third domain has room", card.send(bytes.fromhex("8250300008" + "33" * 8))[1] == b"\x90\x00")

    # No domain selected: INITIALIZE UPDATE is no instruction there, and a class with secure messaging is '68 82'.
    check("the USIM selected by name on channel 0", card.send(bytes.fromhex("00A4040C0CA0000000871002FF49FF0589"))[1] == b"\x90\x00")
    check("INITIALIZE UPDATE with no domain selected: '6D 00'", card.send(bytes.fromhex("8050300008" + "00" * 8))[1] == b"\x6D\x00")
    check("secure messaging with no domain selected: '68 82'", card.send(bytes.fromhex("04A4000C0A3F00" + "00" * 8))[1] == b"\x68\x82")
    # The domain's commands inside a session at level '33' (assignments P and T): GET DATA, GET STATUS, PUT KEY, SET STATUS.
    # Last, since the card keeps what PUT KEY and SET STATUS write for the rest of the process.
    card.reset()
    check("the MNO-SD for its commands", select(MNO_SD)[1] == b"\x90\x00")
    scp = open_session(0x30, 0x33)
    if scp is not None:
        def exchange(plain: bytes) -> tuple[bytes, bytes]:
            data, sw = card.send(scp.wrap_cmd_apdu(plain))
            return unwrap(scp, sw, data), sw
        info, sw = exchange(bytes.fromhex("80CA00E000"))
        # GPCS v2.4 Table 11-28: 'E0' with a 'C0' per key: identifier, version, type and length; the three SCP03 sets.
        check("GET DATA 'E0': the Key Information Template", sw == b"\x90\x00" and info[:1] == b"\xE0", f"{sw.hex()} {info.hex()}")
        for kvn in LENGTHS:
            check(f"GET DATA 'E0' names key set {kvn:02X}", bytes([0xC0, 0x04, 0x01, kvn, 0x88, LENGTHS[kvn]]) in info, info.hex())
        # The terminal's STATUS poll, plain, inside the session: answered, and the session goes on.
        check("a plain STATUS poll in a session at level '33'", card.send(bytes.fromhex("80F2000C00"))[1] == b"\x90\x00")
        again, sw = exchange(bytes.fromhex("80CA00E000"))
        check("the session after the poll", sw == b"\x90\x00" and again == info, sw.hex())
        listing, sw = exchange(bytes.fromhex("80F24002024F0000"))
        check("GET STATUS of the domains: '90 00'", sw == b"\x90\x00", sw.hex())
        for aid in (SSD_1, SSD_2):
            check(f"GET STATUS lists {aid}", bytes.fromhex("4F08" + aid) in listing, listing.hex())
        check("GET STATUS does not list the MNO-SD under P1 '40'", bytes.fromhex("4F08" + MNO_SD) not in listing, listing.hex())
        new = [bytes((0xA0 + 0x10 * k + j) & 0xFF for j in range(16)) for k in range(3)]
        body = ADF_SD.AddlShellCommands.build_put_key_data(0x33, [{"key_type": "aes", "clear_key": k, "kcv": compute_kcv("aes", k)} for k in new], scp)
        answer, sw = exchange(bytes([0x80, 0xD8, 0x00, 0x81, len(body)]) + body + b"\x00")
        check("PUT KEY of a new key set '33': '90 00', its version and the check values",
              sw == b"\x90\x00" and answer == bytes([0x33]) + b"".join(compute_kcv("aes", k) for k in new), f"{sw.hex()} {answer.hex()}")
        locked, sw = exchange(bytes.fromhex("80F0408308" + SSD_2))
        check("SET STATUS locks the second supplementary domain", sw == b"\x90\x00", sw.hex())
        check("a LOCKED domain is no longer selectable", select(SSD_2, 0x00)[1] == b"\x6A\x82")
        # The new key set opens a session of its own: the keys PUT KEY wrote are the ones pySim sent.
        check("the MNO-SD again", select(MNO_SD)[1] == b"\x90\x00")
        fresh = SCP03(card_keys=GpCardKeyset(0x33, new[0], new[1], new[2]))
        data, sw = card.send(fresh.gen_init_update_apdu(os.urandom(8)))
        try:
            fresh.parse_init_update_resp(data)
            ok = sw == b"\x90\x00" and card.send(fresh.gen_ext_auth_apdu(0x01))[1] == b"\x90\x00"
        except Exception as error:
            ok = False
            sw = repr(error).encode()
        check("a session with the key set PUT KEY made", ok, str(sw))

    # GlobalPlatform command chaining (GPCS v2.4 clause 11.1.5.1, pages 163 and 164) under SCP03: "Security
    # shall be applied to the command data before segmenting it into several commands"; the C-MAC "computed over the
    # non-segmented command and ... appended only at the end of the last command", its length "coded on 3 bytes with
    # values from '00 01 00' to '00 FF FF'" above 255; the data field ciphered whole. pySim's SCP03 wraps one short
    # APDU at a time (it asserts Lc <= 256), so the non-segmented command is put together here from pySim's own session
    # primitives (its pad80, its S-ENC with its counter ICV, its CMAC with its MAC chaining value), cut into parts with
    # P1 b8 and sent; pySim then checks the response (R-MAC, R-ENCRYPTION) and the next command's C-MAC goes on from
    # the chaining value the chain left. PUT KEY of a 2048-bit RSA public key (Table 11-75), 267 octets, at each level.
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_keys
    from pySim.global_platform.scp import pad80

    def chain_wrap(scp: SCP03, ins: int, p1: int, p2: int, data: bytes) -> bytes:
        if scp.do_cenc and data:
            data = scp.sk._encrypt(pad80(data, 16))
        elif scp.do_cenc:
            scp.sk.block_nr += 1
        whole = len(data) + 8
        lc = bytes([whole]) if whole <= 255 else b"\x00" + whole.to_bytes(2, "big")
        return data + scp.sk.calc_cmac(bytes([0x84, ins, p1, p2]) + lc + data)[:8]

    rsa_n = rsa_keys.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_numbers().n.to_bytes(256, "big")
    # One key '73' made at the first level and replaced at the next ones (P1 its version, GPCS v2.4 clause 11.8.2.3.3): the
    # image's room holds one 2048-bit key record beside the key sets.
    for level, version, p1 in ((0x01, 0x73, 0x00), (0x03, 0x73, 0x73), (0x13, 0x73, 0x73), (0x33, 0x73, 0x73)):
        card.reset()
        check("the MNO-SD for a chain", select(MNO_SD)[1] == b"\x90\x00")
        scp = open_session(0x30, level)
        if scp is None:
            continue
        body = bytes([version, 0xA1, 0x82, 0x01, 0x00]) + rsa_n + bytes([0xA0, 0x03, 0x01, 0x00, 0x01, 0x00])
        wire = chain_wrap(scp, 0xD8, p1, 0x02, body)
        parts = [wire[at:at + 200] for at in range(0, len(wire), 200)]
        quiet = True
        for part in parts[:-1]:
            data, sw = card.send(bytes([0x84, 0xD8, 0x80 | p1, 0x02, len(part)]) + part)
            quiet = quiet and sw == b"\x90\x00" and data == b""
        check(f"level {level:02X}: each part but the last '90 00' with no data and no R-MAC", quiet)
        data, sw = card.send(bytes([0x84, 0xD8, p1, 0x02, len(parts[-1])]) + parts[-1])
        try:
            clear = unwrap(scp, sw, data)
        except Exception as error:
            clear = repr(error).encode()
        check(f"level {level:02X}: PUT KEY of {len(body)} octets in {len(parts)} parts, its response verified by pySim",
              sw == b"\x90\x00" and clear == bytes([version]), f"{sw.hex()} {clear.hex()}")
        info, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex("80CA00E000")))
        try:
            info = unwrap(scp, sw, info)
        except Exception as error:
            info = repr(error).encode()
        check(f"level {level:02X}: the next command on the chaining value the chain left, 'E0' names key '{version:02X}'",
              sw == b"\x90\x00" and any(info[i] == 0xC0 and info[i + 2:i + 4] == bytes([0x02, version]) for i in range(len(info) - 3)),
              f"{sw.hex()} {info.hex()}")

    card.close()

    # A listing longer than one response (GPCS v2.4 clause 11.4.3.2: '63 10', then P2 '03' for the next part), at level
    # '33': fifteen supplementary domains of 16-octet AIDs. Each part's R-MAC is over its own status, '63 10' included,
    # which pySim has to verify (Amendment D v1.1.2 clause 6.2.5).
    many = work / "many.prov"
    base = (ROOT / "tests/data/reference.prov").read_text(encoding="ascii").splitlines()
    tail = [line for line in base if line.startswith("seed ") or line == "end"]
    lines = [line for line in base if line not in tail] + [f"sd   index=0 aid={MNO_SD} privileges=82DC00 lcs=0F"]
    for ident, value in enumerate(keys(0x30), start=1):
        lines.append(f"key  sd=0 version=30 id={ident:02X} type=88 mac=08 data={value.hex().upper()}")
    aids = [f"A0000001510000{index:02X}" + "0102030405060708" for index in range(1, 16)]
    for index, aid in enumerate(aids, start=1):
        lines.append(f"sd   index={index} aid={aid} privileges=808000 lcs=07")
    many.write_text("\n".join(lines + tail) + "\n", encoding="ascii")
    image = work / "many.img"
    image.unlink(missing_ok=True)
    made = subprocess.run([mkimage, str(many), str(image)], capture_output=True, text=True, timeout=60)
    check("the image of fifteen supplementary domains is made", made.returncode == 0, made.stderr.strip())
    # The image tool takes only what the card's installer takes: a supplementary domain
    # without Trusted Path ('80 00 00') is refused, as the installer refuses it.
    refused = work / "no-trusted-path.prov"
    refused.write_text("\n".join([line.replace("privileges=808000", "privileges=800000") for line in lines] + tail) + "\n", encoding="ascii")
    (work / "no-trusted-path.img").unlink(missing_ok=True)
    made_refused = subprocess.run([mkimage, str(refused), str(work / "no-trusted-path.img")], capture_output=True, text=True, timeout=60)
    check("the image tool refuses a supplementary domain without Trusted Path", made_refused.returncode != 0 and "privileges 800000" in made_refused.stderr,
          made_refused.stderr.strip()[-160:])
    if made.returncode == 0:
        card = Card(urdos_host, image)
        card.power("on")
        check("its MNO-SD", select(MNO_SD)[1] == b"\x90\x00")
        scp = open_session(0x30, 0x33)
        seen = []
        parts = 0
        p2 = 0x02
        while scp is not None and parts < 8:
            data, sw = card.send(scp.wrap_cmd_apdu(bytes([0x80, 0xF2, 0x40, p2, 0x02, 0x4F, 0x00, 0x00])))
            try:
                clear = unwrap(scp, sw, data)
            except Exception as error:
                check(f"part {parts + 1} of the listing: pySim takes its R-MAC", False, f"{sw.hex()} {error!r}")
                break
            parts += 1
            seen += [aid for aid in aids if bytes.fromhex("4F10" + aid) in clear]
            if sw != b"\x63\x10":
                check("the listing's last part ends '90 00'", sw == b"\x90\x00", sw.hex())
                break
            p2 = 0x03
        check(f"the fifteen domains listed once each, in {parts} parts", sorted(seen) == sorted(aids) and parts > 1, f"{len(seen)} {parts}")
        # A next part is asked for right after '63 10' or not at all (GPCS v2.4 clause 11.4.2.2): another command of the
        # domain between them, or a new selection, ends the listing.
        if scp is not None:
            data, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex("80F24002024F0000")))
            check("a listing begun again", sw == b"\x63\x10", sw.hex())
            unwrap(scp, sw, data)
            data, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex("80CA00E000")))
            unwrap(scp, sw, data)
            data, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex("80F24003024F0000")))
            check("the next part after another command is refused", sw not in (b"\x90\x00", b"\x63\x10"), sw.hex())
        card.close()
    print(f"SCP03 sessions with the profile's security domains, pySim as the host: {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
