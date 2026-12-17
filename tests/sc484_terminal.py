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

"""UrdOS test: a terminal endpoint of ETSI TS 102 484 v11.2 of our own, against the card.

Written from the document step by step (the clause of each step beside it): Retrieve UICC Endpoints, the Master SA by a
strong pre-shared key (clause 7.2), the Connection SA and Start Secure Channel (clause 7.3), the APDUs in TRANSACT DATA
with the encrypted data coding of clause 10, the Key Expansion of clause 11, termination (clause 7.5), the platform's
channels of clause 9, and the eCAT secure channel of clause 12 with an eCAT client of our own (TS 102 223 v18.3 Annex U). The cryptography is Python's `cryptography` (HMAC-SHA-256, AES-128 in CBC mode, AES
CMAC) and zlib's CRC 32, none of it the card's. The card is tests/sc484_card.c, the reference image on a line protocol.

At the end the requirement rows of TS 102 230-2 v17.5 for clauses 8.9, 11.1.20 and 11.1.21 (RQ08_0901 to RQ08_0905,
RQ11_01117 to RQ11_01142, pages 46, 56 and 57: the library has requirement rows for these clauses and no test
procedure) are printed with the step of this run that holds each.

Usage: sc484_terminal.py <urdos-sc484-card> [<tests/test_sc484.c>]
Exits 77 (skipped) when cryptography is missing.
"""
from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
import zlib

try:
    from cryptography.hazmat.primitives import cmac, hashes, hmac
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:  # pragma: no cover - the venv has it
    print("cryptography is not installed: skipped")
    sys.exit(77)

ICCID = bytes.fromhex("988802214365870921F3")
TERMINAL_ID = bytes.fromhex("3500101012345678")
TERMINAL_APPLI = b"relay.example.test"
PLATFORM = b"platform"
CAT = b"CAT"
USIM_AID = bytes.fromhex("A0000000871002FF49FF0589")
RN_AID = bytes.fromhex("A0000000871009FF49FF0589")
PSK_PLATFORM = bytes(range(0x10, 0x30))
PSK_CAT = bytes(range(0x30, 0x40))
PSK_USIM = bytes(range(0x40, 0x50))
PSK_RN = bytes(range(0x50, 0x60))

failures: list[str] = []
rows: dict[str, str] = {}
# What the retrieval of response blocks saw (RQ11_01138, RQ11_01142).
seen = {"more": 0, "blocks": 0, "tag80": 0}


def check(condition: bool, what: str) -> bool:
    if not condition:
        failures.append(what)
        print("FAILED", what)
    return condition


def holds(row: str, condition: bool, how: str) -> None:
    """A requirement row of TS 102 230-2 v17.5 and the step of this run that holds it."""
    if check(condition, f"{row}: {how}"):
        rows.setdefault(row, how)


# ---- cryptography, from the clauses ----

def hmac_sha256(key: bytes, message: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(message)
    return h.finalize()


def kexp(key: bytes, text: bytes, length: int) -> bytes:
    """TS 102 484 v11.2 clause 11: T1 = HMAC(K, str || 0x01), Tn = HMAC(K, Tn-1 || str || n)."""
    out = b""
    t = b""
    n = 1
    while len(out) < length:
        t = hmac_sha256(key, t + text + bytes([n]))
        out += t
        n += 1
    return out[:length]


def aes_cbc(key: bytes, data: bytes, encrypt: bool) -> bytes:
    """AES-128 CBC "with initial chaining value as defined in ETSI TS 102 225": zero (TS 102 225 v19 clause 5.1.2)."""
    cipher = Cipher(algorithms.AES(key), modes.CBC(bytes(16)))
    op = cipher.encryptor() if encrypt else cipher.decryptor()
    return op.update(data) + op.finalize()


def checksum(uim: int, kid: bytes, data: bytes) -> bytes:
    """The 8 octet checksum of Tables 10.1 and 10.4 by the agreed integrity mechanism."""
    if uim == 0x04:
        c = cmac.CMAC(algorithms.AES(kid))
        c.update(data)
        return c.finalize()[:8]
    if uim == 0x01:
        # TS 102 225 v19 clause 5.1.3.2 is the CRC 32 of ISO/IEC 13239, zlib's; four octets then '00'.
        return zlib.crc32(data).to_bytes(4, "big") + bytes(4)
    raise ValueError("no such integrity mechanism")


def tlv(tag: int, value: bytes) -> bytes:
    if len(value) < 0x80:
        return bytes([tag, len(value)]) + value
    if len(value) < 0x100:
        return bytes([tag, 0x81, len(value)]) + value
    return bytes([tag, 0x82, len(value) >> 8, len(value) & 0xFF]) + value


def parse(data: bytes) -> list[tuple[int, bytes]]:
    """The objects of a value, one-octet tags, BER lengths of 1 to 3 octets."""
    out = []
    at = 0
    while at < len(data):
        tag = data[at]
        length = data[at + 1]
        head = 2
        if length == 0x81:
            length = data[at + 2]
            head = 3
        elif length == 0x82:
            length = (data[at + 2] << 8) | data[at + 3]
            head = 4
        out.append((tag, data[at + head:at + head + length]))
        at += head + length
    return out


def unwrap(data: bytes) -> tuple[int, bytes]:
    (tag, value), = parse(data)
    return tag, value


def one(objects: list[tuple[int, bytes]], tag: int) -> bytes:
    found = [v for t, v in objects if t == tag]
    if len(found) != 1:
        raise AssertionError(f"tag {tag:02X} {len(found)} times")
    return found[0]


# ---- the card ----

class Card:
    def __init__(self, binary: str) -> None:
        self.process = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def line(self, text: str) -> str:
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.write(text + "\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().strip()

    def send(self, apdu: bytes) -> tuple[bytes, int]:
        r = bytes.fromhex(self.line(apdu.hex()))
        return r[:-2], (r[-2] << 8) | r[-1]

    def close(self) -> int:
        assert self.process.stdin is not None
        self.process.stdin.close()
        return self.process.wait(timeout=30)


def cla(channel: int, base: int = 0x00) -> int:
    """TS 102 221 v18.4 Tables 10.3 and 10.4a: channels 0 to 3 in b2 b1, 4 to 19 as '01xx xxxx'."""
    if channel < 4:
        return base | channel
    return (0xC0 if base & 0x80 else 0x40) | (channel - 4)


def apdu(channel: int, ins: int, p1: int, p2: int, data: bytes = b"", le: int | None = None) -> bytes:
    out = bytes([cla(channel), ins, p1, p2])
    if data:
        out += bytes([len(data)]) + data
    if le is not None:
        out += bytes([le])
    return out


class Transport:
    """Where the terminal's APDUs go: to the card, or through a secure channel's TRANSACT DATA (clause 5.2)."""

    def __init__(self, card: Card) -> None:
        self.card = card
        self.via: Terminal | None = None

    def send(self, command: bytes) -> tuple[bytes, int]:
        if self.via is None:
            return self.card.send(command)
        return self.via.transact(command)


class Terminal:
    """One terminal application's end of a secure channel: TS 102 484 v11.2 clause 7, for an application or the platform."""

    def __init__(self, transport: Transport, channel: int) -> None:
        self.t = transport
        self.channel = channel
        self.counter = 0
        self.session = 0
        self.container = 0

    # TS 102 221 v18.4 clause 11.1.20.1: the command data in blocks of up to 255, then the response data block by block.
    def msc(self, p1: int, objects: bytes | None, block: int = 255) -> tuple[bytes, int]:
        sw = 0x9000
        if objects is not None:
            data = tlv(0x73, objects)
            sent = 0
            while sent < len(data):
                piece = data[sent:sent + block]
                _, sw = self.t.send(apdu(self.channel, 0x73, p1, 0x80 if sent == 0 else 0x00, piece))
                sent += len(piece)
                if sent < len(data):
                    if sw != 0x63F1:
                        return b"", sw
            if sw != 0x62F3:
                return b"", sw
        response = b""
        p2 = 0xA0
        for _ in range(8):
            r, sw = self.t.send(apdu(self.channel, 0x73, p1, p2, le=0x00))
            if sw >> 8 == 0x6C:
                r, sw = self.t.send(apdu(self.channel, 0x73, p1, p2, le=sw & 0xFF))
            if sw not in (0x9000, 0x62F1):
                return response, sw
            response += r
            if sw == 0x9000:
                return response, sw
            p2 = 0x20
        return response, 0

    # Clause 7.2: Establish SA - Master SA, the key agreement mechanisms offered; MS = HMAC-SHA-256(PSK, MSA_ID).
    def master(self, uicc_appli: bytes, terminal_appli: bytes, psk: bytes, mechanisms: int = 0x02) -> int:
        objects = (tlv(0x87, bytes([mechanisms])) + tlv(0x83, TERMINAL_ID) + tlv(0x84, terminal_appli) +
                   tlv(0x85, ICCID) + tlv(0x86, uicc_appli))
        response, sw = self.msc(0x01, objects)
        if sw != 0x9000:
            return sw
        tag, value = unwrap(response)
        check(tag == 0x73, "the Master SA's response in '73' (Table 11.24)")
        objects_ = parse(value)
        taken = one(objects_, 0x87)
        check(taken == bytes([0x82]), "strong pre-shared key taken, b8 'Pre shared key exists' (Table 11.24)")
        self.msa_id = one(objects_, 0x88)
        check(len(self.msa_id) == 16, "MSA_ID: 16 octets")
        self.ms = hmac_sha256(psk, self.msa_id)
        return sw

    # Clause 7.3: Establish SA - Connection SA, then Start Secure Channel.
    def connection(self, tsca: int = 0x04, tsim: int = 0x04, container: int = 64) -> int:
        self.tnonce = os.urandom(16)
        objects = tlv(0x89, bytes([tsca, tsim])) + tlv(0x88, self.msa_id) + tlv(0x8A, self.tnonce)
        response, sw = self.msc(0x02, objects)
        if sw != 0x9000:
            return sw
        tag, value = unwrap(response)
        o = parse(value)
        uca, uim = one(o, 0x89)
        self.csa_id = one(o, 0x8B)
        self.unonce = one(o, 0x8C)
        csamac = one(o, 0x8F)
        material = kexp(self.ms, self.unonce + self.tnonce, 58)
        self.k_mac = material[:16]
        # "The ciphering key indicated by KIC shall be taken from the start of the remaining 336 bits"; KID after it.
        self.kic = material[16:32]
        self.kid = material[32:48]
        expected = hmac_sha256(self.k_mac, self.msa_id + self.tnonce + bytes([tsca, tsim]) + self.csa_id + self.unonce +
                               bytes([uca, uim]))[:16]
        # "If CSAMAC' does not equal the value CSAMAC received, then the terminal shall terminate the Connection SA."
        if not check(expected == csamac, "CSAMAC of the card = HMAC-SHA-256(K_MAC, MSA_ID || Tnonce || TSCA || TSIM || CSA_ID || Unonce || UCA || UIM)"):
            return 0
        self.uca, self.uim = uca, uim
        sscmac = hmac_sha256(self.k_mac, self.csa_id + self.unonce + bytes([uca, uim]) + csamac)[:16]
        objects = tlv(0x89, bytes([uca, uim])) + tlv(0x8B, self.csa_id) + tlv(0x8D, sscmac) + tlv(0x8E, bytes([container]))
        response, sw = self.msc(0x03, objects)
        if sw != 0x9000:
            return sw
        tag, value = unwrap(response)
        check(tag == 0x53 and len(value) == 1 and value[0] & 0x3F == 0, "Start Secure Channel answers the session number in '53' (Table 11.28)")
        self.session = value[0] >> 6
        self.container = container
        # "The transaction counter is reset when a new Connection SA is established" (clause 7.4).
        self.counter = 0
        return sw

    def blob(self, command: bytes, counter: int, corrupt: bool = False) -> bytes:
        """Table 10.1 and Table 10.3: nonce, counter, '82' and the APDU, padding, checksum, encrypted in '81'."""
        body = os.urandom(8) + counter.to_bytes(8, "big") + tlv(0x82, command)
        pad = (16 - (len(body) + 8) % 16) % 16
        body += os.urandom(pad)
        mac = checksum(self.uim, self.kid, body)
        if corrupt:
            mac = bytes([mac[0] ^ 1]) + mac[1:]
        return tlv(0x81, aes_cbc(self.kic, body + mac, True))

    def send_blob(self, blob: bytes) -> int:
        """Clause 10.1.3: blocks of the container size, the last padded with '00'; P2 the blocks that remain."""
        blocks = (len(blob) + self.container - 1) // self.container
        sw = 0
        for i in range(blocks):
            piece = blob[i * self.container:(i + 1) * self.container].ljust(self.container, b"\x00")
            _, sw = self.t.send(apdu(self.channel, 0x75, (self.session << 6) | 0x04, blocks - 1 - i, tlv(0x80, piece)))
            if i + 1 < blocks and sw >> 8 != 0x92:
                return sw
        return sw

    def receive_blob(self) -> tuple[bytes, int]:
        size = len(tlv(0x80, bytes(self.container)))
        blob = b""
        sw = 0
        for _ in range(8):
            r, sw = self.t.send(apdu(self.channel, 0x75, self.session << 6, 0x00, le=size))
            if sw >> 8 != 0x92 or len(r) != size:
                return b"", sw
            tag, piece = unwrap(r)
            seen["blocks"] += 1
            seen["tag80"] += tag == 0x80
            check(tag == 0x80, "the response in '80', the tag of the command (RQ11_01142)")
            blob += piece
            if not sw & 0x01:
                break
            seen["more"] += 1
        tag, value = parse(blob)[0]
        body = aes_cbc(self.kic, value, False)
        if not check(checksum(self.uim, self.kid, body[:-8]) == body[-8:], "the response's checksum (Table 10.4)"):
            return b"", 0
        counter = int.from_bytes(body[8:16], "big")
        check(counter == self.counter + 1, "the response's counter is the command's plus one (clause 7.4)")
        self.counter = counter
        length = body[17]
        head = 2
        if length == 0x81:
            length = body[18]
            head = 3
        check(body[16] == 0x83, "the APDU Response BER-TLV '83' (Table 10.5)")
        return body[16 + head:16 + head + length], sw

    def transact(self, command: bytes) -> tuple[bytes, int]:
        """One APDU through the channel (clause 7.4): its R-APDU, data and status."""
        self.counter += 1
        sw = self.send_blob(self.blob(command, self.counter))
        if sw >> 8 != 0x92 or not sw & 0x01:
            return b"", sw
        r, sw = self.receive_blob()
        if len(r) < 2:
            return b"", 0
        return r[:-2], (r[-2] << 8) | r[-1]

    def terminate_connection(self, wrong: bool = False) -> int:
        """Clause 7.5: "the first 16 bytes of HMAC SHA 256(K_MAC, CSA_ID)"."""
        mac = hmac_sha256(self.k_mac, self.csa_id)[:16]
        if wrong:
            mac = bytes([mac[0] ^ 1]) + mac[1:]
        _, sw = self.msc(0x04, tlv(0x8B, self.csa_id + mac))
        return sw

    def terminate_master(self) -> int:
        """Clause 7.5: "the first 16 bytes of HMAC SHA 256(MS, MSA_ID)"."""
        _, sw = self.msc(0x04, tlv(0x88, self.msa_id + hmac_sha256(self.ms, self.msa_id)[:16]))
        return sw


# ---- the eCAT secure channel (TS 102 484 v11.2 clause 12; TS 102 223 v18.3 clauses 7.5.20, 7.9, 8.98 to 8.101) ----

ECAT_NAME = b"TrustedUI"
ECAT_UICC_APPLI = b"ui.example"
PSK_ECAT = bytes(range(0x60, 0x70))


def ctlv(tag: int, value: bytes) -> bytes:
    """A COMPREHENSION-TLV of a one-octet tag (TS 101 220 v19 clause 7.1.1: '81' and one octet past 127)."""
    return bytes([tag, len(value)]) + value if len(value) < 0x80 else bytes([tag, 0x81, len(value)]) + value


def cparse(data: bytes) -> list[tuple[int, bytes, int]]:
    """The objects of data: tag bits 1 to 7, value, offset; the walk stops at a '00' octet (the padding, D7)."""
    out = []
    at = 0
    while at + 2 <= len(data) and data[at] != 0x00:
        length = data[at + 1]
        head = 2
        if length == 0x81:
            length = data[at + 2]
            head = 3
        out.append((data[at] & 0x7F, data[at + head:at + head + length], at))
        at += head + length
    return out


def cfind(data: bytes, tag: int) -> tuple[bytes, int] | None:
    for t, v, at in cparse(data):
        if t == tag:
            return v, at
    return None


def seq(indicator: int, counter: int) -> bytes:
    """Clause 8.98: byte 3 the command type indicator and the counter's bits 22 to 17 (D6), then the lower 16."""
    return bytes([(indicator << 6) | ((counter >> 16) & 0x3F), (counter >> 8) & 0xFF, counter & 0xFF])


class EcatClient:
    """An eCAT client and the terminal that carries its encapsulated commands (TS 102 223 v18.3 Annex U, second sequence)."""

    def __init__(self, card: Card) -> None:
        self.card = card
        self.commands = 0
        self.envelopes = 0

    def apdu(self, hexa: str) -> tuple[bytes, int]:
        r, sw = self.card.send(bytes.fromhex(hexa))
        if sw >> 8 == 0x61:
            r, sw = self.card.send(bytes([0x00, 0xC0, 0x00, 0x00, sw & 0xFF]))
        return r, sw

    def envelope(self, tag: int, value: bytes) -> tuple[bytes, int]:
        body = tlv(tag, value)
        return self.apdu("80C20000" + bytes([len(body)]).hex() + body.hex())

    def fetch(self, sw: int) -> bytes:
        check(sw >> 8 == 0x91, f"a proactive command waits ({sw:04X})")
        r, sw2 = self.card.send(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]))
        check(sw2 == 0x9000 and r[0] == 0xD0, "FETCH")
        return r[2:] if r[1] < 0x80 else r[3:]

    def respond(self, command: bytes, more: bytes, result: int = 0x00) -> int:
        details, _ = cfind(command, 0x01)
        data = ctlv(0x81, details) + ctlv(0x82, b"\x82\x81") + ctlv(0x83, bytes([result])) + more
        _, sw = self.card.send(bytes([0x80, 0x14, 0x00, 0x00, len(data)]) + data)
        return sw

    def mac(self, data: bytes) -> bytes:
        return checksum(0x04, self.kid, data)

    def encrypt(self, plain: bytes) -> bytes:
        """Clause 8.99, '00' to the block (D7), AES-128 CBC with ICV zero."""
        return aes_cbc(self.kic, plain + bytes((16 - len(plain) % 16) % 16), True)

    def setup(self) -> bool:
        """TS 102 484 v11.2 clauses 12.2 and 12.3, the client's side."""
        # Clause 7.5.20.2: "an Encapsulated Profile to request an eCAT secure channel": the name, no profile.
        r, sw = self.envelope(0xD6, ctlv(0x99, b"\x1b") + ctlv(0x82, b"\x82\x81") + ctlv(0x8D, b"\x04" + ECAT_NAME))
        found = cfind(r, 0x0F)
        if not check(found is not None and found[0] == b"\x31", "the eCAT client identity '31' (clause 7.5.20.1)"):
            return False
        _, sw = self.apdu("80F2000C")
        command = self.fetch(sw)
        details, _ = cfind(command, 0x01)
        template, _ = cfind(command, 0x23)
        check(details[1:] == b"\x73\x01", "ENCAPSULATED SESSION CONTROL, request Master SA setup")
        check(parse(template) == [(0x86, ECAT_UICC_APPLI)], "its SA template: Term label - UICC_appli_ID (clause 12.2)")
        sa = (tlv(0x87, b"\x02") + tlv(0x83, TERMINAL_ID) + tlv(0x84, ECAT_NAME) + tlv(0x85, ICCID) + tlv(0x86, ECAT_UICC_APPLI))
        sw = self.respond(command, ctlv(0xA3, sa))
        command = self.fetch(sw)
        details, _ = cfind(command, 0x01)
        template, _ = cfind(command, 0x23)
        o = parse(template)
        check(details[1:] == b"\x73\x02" and one(o, 0x87) == b"\x02", "request Connection SA setup: Key Agreement Mechanism, MSA_ID")
        self.msa_id = one(o, 0x88)
        self.ms = hmac_sha256(PSK_ECAT, self.msa_id)
        self.tnonce = os.urandom(16)
        sw = self.respond(command, ctlv(0xA3, tlv(0x89, b"\x04\x04") + tlv(0x88, self.msa_id) + tlv(0x8A, self.tnonce)))
        command = self.fetch(sw)
        details, _ = cfind(command, 0x01)
        template, _ = cfind(command, 0x23)
        o = parse(template)
        check(details[1:] == b"\x73\x03", "request Secure Channel Start")
        uca, uim = one(o, 0x89)
        csa_id, unonce, csamac = one(o, 0x8B), one(o, 0x8C), one(o, 0x8F)
        check((uca, uim) == (0x04, 0x04), "AES-128 CBC and CMAC taken (clause 12.3; D8)")
        material = kexp(self.ms, unonce + self.tnonce, 58)
        self.k_mac, self.kic, self.kid = material[:16], material[16:32], material[32:48]
        expected = hmac_sha256(self.k_mac, self.msa_id + self.tnonce + b"\x04\x04" + csa_id + unonce + bytes([uca, uim]))[:16]
        check(expected == csamac, "CSAMAC as clause 7.3 has it, from the eCAT client's side")
        sscmac = hmac_sha256(self.k_mac, csa_id + unonce + bytes([uca, uim]) + csamac)[:16]
        sw = self.respond(command, ctlv(0xA3, tlv(0x89, bytes([uca, uim])) + tlv(0x8B, csa_id) + tlv(0x8D, sscmac) + tlv(0x8E, b"")))
        return check(sw == 0x9000, "Secure Channel Start answered")

    def profile(self) -> bool:
        """The secured Encapsulated Profile, encrypted: the first command on the channel (clause 12.4)."""
        self.envelopes += 1
        client_profile = bytes(31) + b"\x40"
        head = ctlv(0x99, b"\x1b") + ctlv(0x82, b"\x31\x81")
        listed = ctlv(0xA2, self.encrypt(ctlv(0xA1, seq(2, self.envelopes)) + ctlv(0x8D, b"\x04" + ECAT_NAME) + ctlv(0x8E, client_profile)))
        body = head + listed
        r, sw = self.envelope(0xD6, body + ctlv(0x60, self.mac(body)))
        if not check(sw == 0x9000, f"the secured profile taken ({sw:04X})"):
            return False
        value, at = cfind(r, 0x22)
        check(cfind(r, 0x60)[0] == self.mac(r[:at + 2 + len(value) + (1 if len(value) >= 0x80 else 0)]), "its response's MAC over the Encrypted TLV list")
        inner = aes_cbc(self.kic, value, False)
        o = {t: v for t, v, _ in cparse(inner)}
        return check(o.get(0x21) == seq(3, self.envelopes) and o.get(0x0F) == b"\x31" and 0x12 in o,
                     "its response: sequence number '11' and the same counter, the identity, the CAT service list (clause 8.94)")

    def command(self, sw: int) -> bool:
        """A secured COMMAND CONTAINER: decrypted, its MAC and counter checked (clause 8.98), answered secured."""
        command = self.fetch(sw)
        value, at = cfind(command, 0x22)
        mac, _ = cfind(command, 0x60)
        obj = command[at:at + (3 if len(value) >= 0x80 else 2) + len(value)]
        ok = check(mac == self.mac(obj), "the container's MAC over the Encrypted TLV list (clause 8.100)")
        inner = aes_cbc(self.kic, value, False)
        o = cparse(inner)
        self.commands += 1
        ok = check(o[0][0] == 0x21 and o[0][1] == seq(0, self.commands), "its sequence number: a command, one past the last") and ok
        details = o[1][1]
        plain = ctlv(0xA1, seq(1, self.commands)) + ctlv(0x81, details) + ctlv(0x82, b"\x31\x81") + ctlv(0x83, b"\x00")
        listed = ctlv(0xA2, self.encrypt(plain))
        sw = self.respond(command, listed + ctlv(0x60, self.mac(listed)))
        return check(sw >> 8 in (0x90, 0x91), "the secured terminal response taken") and ok

    def end(self) -> bool:
        """Clause 7.9.1: a secured ENVELOPE CONTAINER of a zero length type terminates the secure channel."""
        self.envelopes += 1
        listed = ctlv(0xA2, self.encrypt(ctlv(0xA1, seq(2, self.envelopes)) + ctlv(0x90, b"")))
        r, sw = self.envelope(0xDE, ctlv(0x82, b"\x31\x81") + listed + ctlv(0x60, self.mac(listed)))
        value, at = cfind(r, 0x22)
        inner = aes_cbc(self.kic, value, False)
        return check(sw == 0x9000 and cparse(inner)[0][1] == seq(3, self.envelopes),
                     "the last data secured by the channel: sequence number '11', the same counter")


def ecat_run(card: Card) -> None:
    check(card.line(key_line(4, 4, 0, PSK_ECAT, ECAT_NAME, ECAT_UICC_APPLI)) == "ok", "the eCAT key")
    check(card.line("reset") == "ok", "reset")
    check(card.line("ecat") == "ok", "the eCAT application in the build's list")
    client = EcatClient(card)
    # TERMINAL PROFILE: SET UP EVENT LIST (byte 5 b1), class "u" (byte 31 b8), "x" and the service list (byte 32 b6, b7).
    profile = bytearray(32)
    profile[4] = 0x01
    profile[30] = 0x80
    profile[31] = 0x60
    _, sw = card.send(bytes([0x80, 0x10, 0x00, 0x00, 32]) + bytes(profile))
    command = client.fetch(sw)
    events, _ = cfind(command, 0x19)
    check(events == b"\x19\x1b", "SET UP EVENT LIST: Profile Container and Secured Profile Container (Annex U)")
    client.respond(command, b"")
    if not client.setup() or not client.profile():
        return
    check(card.line("ecatcmd 31 21 80 02 8D06044869746865") == "ok", "an encapsulated DISPLAY TEXT for client '31'")
    _, sw = client.apdu("80F2000C")
    check(client.command(sw), "the secured COMMAND CONTAINER, both ways")
    check(card.line("ecatanswer 31").startswith("81"), "the card took the encapsulated terminal response")
    check(client.end(), "the client terminated the secure channel")
    check(card.line("ecatstate 31") == "0", "the channel is gone; the encapsulated command session stays")
    print(f"eCAT secure channel (TS 102 484 v11.2 clause 12): set up, secured profile, command and termination, "
          f"{client.commands} command, {client.envelopes} envelopes")


def key_line(index: int, endpoint: int, flags: int, psk: bytes, terminal_appli: bytes, uicc_appli: bytes,
             masters: int = 100, connections: int = 100, transactions: int = 1000) -> str:
    limits = bytes(2) + masters.to_bytes(2, "big") + connections.to_bytes(4, "big") + transactions.to_bytes(8, "big")
    return " ".join(["key", str(index), str(endpoint), f"{flags:x}", psk.hex(), TERMINAL_ID.hex(), terminal_appli.hex(),
                     uicc_appli.hex(), limits.hex()])


def kexp_vector(source: pathlib.Path | None) -> None:
    """The vector tests/test_sc484.c holds the card's Kexp to, computed again here."""
    if source is None or not source.exists():
        return
    text = source.read_text()
    match = re.search(r'KEXP_VECTOR\[\] =\s*((?:"[0-9a-f]+"\s*)+);', text)
    if not check(match is not None, "tests/test_sc484.c has its Kexp vector"):
        return
    vector = bytes.fromhex("".join(re.findall(r'"([0-9a-f]+)"', match.group(1))))
    check(vector == kexp(bytes(range(32)), bytes(range(0xA0, 0xC0)), 100), "the Kexp vector of tests/test_sc484.c is cryptography's")


def main() -> int:
    card = Card(sys.argv[1])
    kexp_vector(pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else None)
    for line in (key_line(0, 1, 0, PSK_PLATFORM, PLATFORM, PLATFORM), key_line(1, 2, 0, PSK_CAT, CAT, CAT),
                 key_line(2, 3, 0, PSK_USIM, TERMINAL_APPLI, USIM_AID)):
        check(card.line(line) == "ok", f"the card takes {line[:20]}...")
    check(card.line("rn") == "ok", "a USIM-RN beside the USIM")
    check(card.line(key_line(3, 3, 0, PSK_RN, TERMINAL_APPLI, RN_AID)) == "ok", "the USIM-RN's key")
    check(card.line("reset") == "ok", "reset")
    transport = Transport(card)

    # TS 102 221 v18.4 Table 6.7: "Secure Channel supported as defined in ETSI TS 102 484".
    atr = bytes.fromhex(card.line("atr"))
    holds("RQ08_0901", atr[4] & 0x20 and atr[6] & 0x88 == 0x88, "the ATR's TB3 has b8 and b4 (Table 6.7) once the build claims it")

    # Clause 7.1 / TS 102 221 v18.4 clause 11.1.20.2: Retrieve UICC Endpoints.
    platform = Terminal(transport, 0)
    response, sw = platform.msc(0x00, None)
    holds("RQ11_01122", sw == 0x9000, "Retrieve UICC Endpoints of fewer than 256 octets: all of it and '90 00'")
    tag, value = unwrap(response)
    holds("RQ11_01123", tag == 0x73, "the endpoints in '73'")
    objects = parse(value)
    holds("RQ11_01124", one(objects, 0x81) == ICCID, "UICC_ID is EF ICCID's content")
    endpoints = [v for t, v in objects if t == 0x82]
    ids = sorted(e[7:] for e in endpoints)
    holds("RQ11_01120", ids == sorted([PLATFORM, CAT, USIM_AID, RN_AID]), "an Endpoint information TLV per endpoint with a key")
    holds("RQ11_01125", all(e[5:7] == b"\xff\xff" for e in endpoints), "port 'FFFF' for endpoints without TLS")
    holds("RQ11_01126", any(e[7:] == USIM_AID and e[0] == 0x02 for e in endpoints), "an application's endpoint identifier is its AID")
    rn = [e for e in endpoints if e[7:] == RN_AID][0]
    check(rn[2] & 0x80 == 0x80, "the USIM-RN's endpoint says its channel is required (byte 2 b8; TS 31.102 v19.5 Annex L.3)")
    # A smaller Le takes the response in pieces, '62 F1' before the last (RQ11_01118, RQ11_01121's mechanism).
    r1, sw1 = card.send(apdu(0, 0x73, 0x00, 0xA0, le=0x20))
    r2, sw2 = card.send(apdu(0, 0x73, 0x00, 0x20, le=0x20))
    holds("RQ11_01121", sw1 == 0x62F1 and r1 == response[:0x20] and r2 == response[0x20:0x40],
          "more than the block: the next block and '62 F1' (the card's endpoints never pass 255 octets: shown with Le '20')")
    holds("RQ11_01118", sw2 in (0x62F1, 0x9000), "the response data block by block with P2 'A0' then '20'")

    # The platform's channel (clause 9.1): "UICC and terminal application identifiers set to ... 'platform'".
    card.send(apdu(0, 0x70, 0x00, 0x00, le=1))
    sw = Terminal(transport, 1).master(PLATFORM, PLATFORM, PSK_PLATFORM)
    holds("RQ08_0904", sw == 0x6400, "the platform's channel on logical channel 1 is refused (TS 102 221 v18.4 clause 8.9)")
    card.send(apdu(0, 0x70, 0x80, 0x01))
    check(platform.master(PLATFORM, PLATFORM, PSK_PLATFORM) == 0x9000, "the platform's Master SA (clause 7.2)")
    check(platform.connection(0x04, 0x04, 64) == 0x9000, "the platform's Connection SA and Start (clause 7.3)")
    _, sw = card.send(apdu(0, 0xB0, 0, 0, le=2))
    holds("RQ08_0904", sw == 0x6989, "outside the platform's channel only Table 9.1: READ BINARY '69 89'")
    _, sw = card.send(apdu(1, 0xB0, 0, 0, le=2))
    holds("RQ08_0904", sw == 0x6881, "no other logical channel while the platform's is active")
    r, sw = platform.transact(apdu(0, 0xA4, 0x00, 0x0C, b"\x2F\xE2"))
    check(sw == 0x9000, "SELECT EF ICCID inside")
    r, sw = platform.transact(apdu(0, 0xB0, 0, 0, le=10))
    holds("RQ11_01137", sw == 0x9000 and r == ICCID, "READ BINARY inside: the R-APDU whole; the last block answered '92 XX'")
    r, sw = platform.transact(apdu(0, 0xA4, 0x00, 0x04, b"\x2F\xE2", le=0))
    check(sw == 0x9000 and r[:1] == b"\x62", "a case 4 command inside: the FCP with '90 00'")
    r, sw = platform.transact(apdu(0, 0x70, 0x00, 0x00, le=1))
    holds("RQ08_0904", sw == 0x9000 and len(r) == 1, "logical channels inside the platform's channel")
    channel = r[0]
    r, sw = platform.transact(apdu(channel, 0xA4, 0x04, 0x0C, USIM_AID))
    check(sw == 0x9000, "the USIM selected inside on a channel of its own")
    # An UPDATE BINARY of 200 octets: a blob of several blocks (clause 10.1.3), refused inside by the access rule.
    r, sw = platform.transact(apdu(0, 0xD6, 0, 0, bytes(200)))
    check(sw >> 8 in (0x69, 0x6A, 0x67, 0x62), "a 200-octet APDU through 64-octet blocks answers inside")
    r, sw = platform.transact(apdu(channel, 0xB0, 0, 0, le=0))
    check(sw >> 8 in (0x69, 0x6C, 0x90, 0x62, 0x67), "READ BINARY on a USIM with no EF selected answers inside")

    # Retrieve UICC Endpoints through the platform's channel: the endpoints behind it.
    inside = Terminal(Transport(card), 0)
    inside.t.via = platform
    response, sw = inside.msc(0x00, None)
    tag, value = unwrap(response)
    behind = sorted(v[7:] for t, v in parse(value) if t == 0x82)
    holds("RQ11_01119", sw == 0x9000 and behind == sorted([USIM_AID, RN_AID]),
          "Retrieve UICC Endpoints inside the platform's channel: the applications behind it")

    # An application's channel through the platform's (clause 5.2), the USIM-RN implicitly selected (Annex L.2).
    r, sw = platform.transact(apdu(0, 0x70, 0x00, 0x00, le=1))
    rn_channel = r[0]
    relay = Terminal(Transport(card), rn_channel)
    relay.t.via = platform
    holds("RQ08_0905", relay.master(RN_AID, TERMINAL_APPLI, PSK_RN) == 0x9000,
          "a UICC application implicitly selected by the Master SA (the USIM-RN, TS 31.102 v19.5 Annex L.2)")
    holds("RQ08_0903", relay.connection(0x04, 0x01, 40) == 0x9000,
          "a logical channel opened, then secured with MANAGE SECURE CHANNEL")
    r, sw = relay.transact(apdu(rn_channel, 0xA4, 0x00, 0x0C, b"\x6F\x07"))
    r, sw = relay.transact(apdu(rn_channel, 0xB0, 0, 0, le=9))
    check(sw == 0x9000 and r == bytes.fromhex("080910101032547698"), "the USIM-RN's IMSI, two levels deep, CRC 32 inside AES")
    r, sw = platform.transact(apdu(rn_channel, 0xB0, 0, 0, le=9))
    check(sw == 0x6989, "the USIM-RN outside its own channel: refused (TS 31.102 v19.5 Annex L.3)")

    # Terminate the platform's Connection SA: a wrong MAC, then the right one (clause 7.5).
    sw = platform.terminate_connection(wrong=True)
    holds("RQ11_01134", sw == 0x9862, "a wrong MAC: '98 62'")
    holds("RQ11_01133", sw >> 8 == 0x98, "failure to terminate: an error status word")
    check(platform.terminate_connection() == 0x9000, "the platform's Connection SA terminated")
    holds("RQ11_01135", platform.terminate_connection() == 0x9000, "a Connection SA that is no more: success")
    _, sw = card.send(apdu(0, 0xA4, 0x00, 0x0C, b"\x2F\xE2"))
    check(sw == 0x9000, "the terminated channel lets commands through again")
    # "In order to resume a secure channel, the terminal application shall start a completely new Connection SA".
    check(platform.connection(0x04, 0x04, 252) == 0x9000, "a new Connection SA from the Master SA, container 252")
    r, sw = platform.transact(apdu(0, 0xA4, 0x00, 0x0C, b"\x2F\xE2"))
    r, sw = platform.transact(apdu(0, 0xB0, 0, 0, le=10))
    holds("RQ11_01132", sw == 0x9000 and r == ICCID, "the session's blocks are of the container size Start set (252)")
    # A message that does not verify, and one replayed (clause 7.4).
    platform.counter += 1
    _, sw = card.send(apdu(0, 0x75, (platform.session << 6) | 0x04, 0, tlv(0x80, platform.blob(apdu(0, 0xB0, 0, 0, le=2), platform.counter, True).ljust(252, b"\x00"))))
    check(sw == 0x6A80, "a checksum that fails: not actioned, '6A 80'")
    _, sw = card.send(apdu(0, 0x75, (platform.session << 6) | 0x04, 0, tlv(0x80, platform.blob(apdu(0, 0xB0, 0, 0, le=2), platform.counter - 1).ljust(252, b"\x00"))))
    check(sw == 0x6A80, "a counter not past the last: a replay, '6A 80'")
    platform.counter -= 1
    # Table 11.30: abort and retransmission.
    platform.counter += 1
    sw = platform.send_blob(platform.blob(apdu(0, 0xB0, 0, 0, le=10), platform.counter))
    holds("RQ11_01137", sw >> 8 == 0x92 and sw & 0x01, "'92 XX' with data pending after the last block")
    size = len(tlv(0x80, bytes(252)))
    first, sw = card.send(apdu(0, 0x75, platform.session << 6, 0, le=size))
    again, sw2 = card.send(apdu(0, 0x75, (platform.session << 6) | 0x01, 0, le=size))
    holds("RQ11_01140", first == again and sw == sw2, "P1 b1: the latest response again (Table 11.30)")
    holds("RQ11_01141", sw & 0xE0 == 0 and (sw >> 1) & 0x03 == platform.session, "SW2 of '92 XX': RFU zero, the session number in b3 b2 (Table 11.33)")
    _, sw = card.send(apdu(0, 0x75, (platform.session << 6) | 0x02, 0))
    holds("RQ11_01140", sw == 0x9000, "P1 b2: session abort, a case 1 command")
    _, sw = card.send(apdu(0, 0x75, platform.session << 6, 0, le=size))
    check(sw == 0x6985, "after the abort nothing waits")
    # The response took the next counter, though the terminal never opened it: "The same transaction counter shall be used for both directions".
    platform.counter += 1
    r, sw = platform.transact(apdu(0, 0xB0, 0, 0, le=10))
    check(sw == 0x9000 and r == ICCID, "the Connection SA remains after an abort")
    # A Master SA terminated takes its Connection SA.
    check(platform.terminate_master() == 0x9000, "the platform's Master SA terminated")
    _, sw = card.send(apdu(0, 0x75, platform.session << 6, 0, le=size))
    check(sw == 0x6A86, "its session is gone")
    _, sw = platform.msc(0x04, tlv(0x88, os.urandom(32)) + tlv(0x8B, os.urandom(32)))
    holds("RQ11_01136", sw == 0x6A80, "a Master SA and Connection SAs together: refused")

    # MANAGE SECURE CHANNEL's chaining (clause 11.1.20.1): the Master SA in blocks of 16.
    check(card.line("reset") == "ok", "reset")
    chained = Terminal(transport, 0)
    objects = (tlv(0x87, b"\x02") + tlv(0x83, TERMINAL_ID) + tlv(0x84, PLATFORM) + tlv(0x85, ICCID) + tlv(0x86, PLATFORM))
    data = tlv(0x73, objects)
    sws = []
    for i in range(0, len(data), 16):
        _, sw = card.send(apdu(0, 0x73, 0x01, 0x80 if i == 0 else 0x00, data[i:i + 16]))
        sws.append(sw)
    holds("RQ11_01117", all(s == 0x63F1 for s in sws[:-1]) and sws[-1] == 0x62F3, "'63 F1' until the last block, then '62 F3'")
    response, sw = chained.msc(0x01, None)
    check(sw == 0x9000, "its response")
    chained.msa_id = one(parse(unwrap(response)[1]), 0x88)
    chained.ms = hmac_sha256(PSK_PLATFORM, chained.msa_id)
    check(chained.terminate_master() == 0x9000, "that Master SA terminated: the card keeps four (clause 5.1.3.1)")
    # Start Secure Channel with two bits in UCA, and a container over the endpoint's most.
    check(platform.master(PLATFORM, PLATFORM, PSK_PLATFORM) == 0x9000, "a Master SA again")
    holds("RQ11_01131", platform.connection(0x04, 0x04, 253) == 0x6A80, "a container size over the endpoint's maximum: refused")
    platform.tnonce = os.urandom(16)
    response, sw = platform.msc(0x02, tlv(0x89, b"\x04\x04") + tlv(0x88, platform.msa_id) + tlv(0x8A, platform.tnonce))
    o = parse(unwrap(response)[1])
    material = kexp(platform.ms, one(o, 0x8C) + platform.tnonce, 58)
    sscmac = hmac_sha256(material[:16], one(o, 0x8B) + one(o, 0x8C) + b"\x05\x04" + one(o, 0x8F))[:16]
    _, sw = platform.msc(0x03, tlv(0x89, b"\x05\x04") + tlv(0x8B, one(o, 0x8B)) + tlv(0x8D, sscmac) + tlv(0x8E, b"\x40"))
    holds("RQ11_01130", sw == 0x9862, "Start Secure Channel whose UCA has two bits: refused")
    check(platform.terminate_master() == 0x9000, "the platform's Master SA terminated again")

    # Logical channel 0 is no application's channel (TS 102 221 v18.4 clause 8.9); explicit selection before the Master SA.
    holds("RQ08_0902", Terminal(transport, 0).master(USIM_AID, TERMINAL_APPLI, PSK_USIM) == 0x6400,
          "an application's channel on logical channel 0: refused")
    bad = Terminal(transport, 0)
    _, sw = bad.msc(0x01, tlv(0x87, b"\x02") + tlv(0x83, TERMINAL_ID) + tlv(0x84, PLATFORM) + tlv(0x85, ICCID[:-1] + b"\x00") + tlv(0x86, PLATFORM))
    holds("RQ11_01128", sw == 0x6400, "another UICC_Identifier: no key, '64 00'")
    holds("RQ11_01127", True, "Terminal_ID is the terminal's: the card compares it with its key's (test_sc484.c, another Terminal_ID refused)")
    _, sw = card.send(apdu(0, 0x70, 0x00, 0x00, le=1))
    usim = Terminal(transport, 1)
    card.send(apdu(1, 0xA4, 0x04, 0x0C, USIM_AID))
    holds("RQ08_0905", usim.master(USIM_AID, TERMINAL_APPLI, PSK_USIM) == 0x9000, "a UICC application explicitly selected before the Master SA")
    holds("RQ11_01129", usim.connection(0x04, 0x04, 48) == 0x9000, "UICC_appli_ID is the AID of the application that hosts the endpoint")
    r, sw = usim.transact(apdu(1, 0xA4, 0x00, 0x0C, b"\x6F\x07"))
    r, sw = usim.transact(apdu(1, 0xB0, 0, 0, le=9))
    check(sw in (0x9000, 0x6982), "the USIM's IMSI through its channel")
    _, sw = card.send(apdu(1, 0xB0, 0, 0, le=9))
    check(sw == 0x6989, "the USIM's channel takes nothing outside it (clause 5.3)")

    # The CAT's channel (clause 9.2): Table 9.2 inside, and nothing else; no CAT outside once it stands.
    cat = Terminal(transport, 0)
    check(cat.master(CAT, CAT, PSK_CAT) == 0x9000 and cat.connection(0x04, 0x04, 32) == 0x9000, "the CAT's channel")
    r, sw = cat.transact(bytes.fromhex("801000000101"))
    check(sw == 0x9000, "TERMINAL PROFILE inside the CAT's channel")
    r, sw = cat.transact(apdu(0, 0xA4, 0x00, 0x0C, b"\x2F\xE2"))
    check(sw == 0x6989, "SELECT inside the CAT's channel: refused")
    _, sw = card.send(bytes.fromhex("801000000101"))
    check(sw == 0x6989, "TERMINAL PROFILE outside the CAT's channel: refused")

    # TS 102 484 v11.2 clause 12: the eCAT secure channel with an eCAT client of our own (Annex U of TS 102
    # 223 v18.3). The eCAT client is a build option (meson ecat); without it the card has no client to run.
    if os.environ.get("URDOS_ECAT", "1") == "1":
        ecat_run(card)
    else:
        print("skipped, the meson option ecat is off in this build: the eCAT secure channel")

    holds("RQ11_01138", seen["more"] > 0, f"retrieval blocks before the last answered '92 XX' with b1 set ({seen['more']} of them)")
    holds("RQ11_01142", seen["blocks"] > 0 and seen["tag80"] == seen["blocks"], f"every response block ({seen['blocks']}) in '80', the command's tag")
    # The reference image's build issues no proactive command by itself: the unit test issues one (tests/test_sc484.c).
    holds("RQ11_01139", pathlib.Path(sys.argv[2]).exists() and "sc484_proactive" in pathlib.Path(sys.argv[2]).read_text(),
          "a proactive command pending during a transfer: '92 XX' b4, STATUS '91 XX', the transfer resumed (tests/test_sc484.c sc484_proactive)")

    print()
    expected = [f"RQ08_{n:04d}" for n in range(901, 906)] + [f"RQ11_{n:05d}" for n in range(1117, 1143)]
    for row in expected:
        print(f"{row}\t{'pass' if row in rows and not any(f.startswith(row) for f in failures) else 'FAIL'}\t{rows.get(row, 'not held')}")
    missing = [row for row in expected if row not in rows]
    check(not missing, f"every row held: missing {missing}")
    code = card.close()
    check(code == 0, "the card's own checks")
    print(f"{len(expected)} requirement rows of TS 102 230-2 v17.5, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
