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

"""UrdOS tests: a Remote Administration Server of GP Amendment M v1.0 (SCP82) that is not the card's, for tests/scp82_probe.c.

DTLS is written here on Python's cryptography (AES-CBC) and hmac, sharing nothing with the card's crypto library: a DTLS
1.2 server (RFC 6347) with the cookie exchange of clause 4.2.1, the PSK key exchange of RFC 4279 clause 2, the two suites
of GP Amendment B v1.2 Table 3-2 for TLS 1.2 that Amendment M clause 3.3 applies to DTLS 1.2 (TLS_PSK_WITH_AES_128_CBC_SHA256
and TLS_PSK_WITH_NULL_SHA256, RFC 5487 clause 3.2), the extended master secret of RFC 7627 when the client offers it,
and the maximum fragment length of RFC 6066 clause 4 echoed. The PSK and identity are PE-SecurityDomain-MNO-SD-12's (TCA
test specification v3.4 clause 6.14.10.12). CoAP (RFC 7252 clause 3) is read and written by a codec of this file, and
every request is held to Amendment M clause 3.4: POST, Confirmable, Uri-Host the '8A' of the parameters, Uri-Path and
Uri-Query the URI ('AC' first, Location-Path and Location-Query after), SCP82-Params (option 2055) with '80' the Agent ID
in every request, '82' 03 after an RFM string, '83' only when not ok, no body in the first request, the response
string in the next. Block-wise transfers are RFC 7959's (Block2 for a long command string, Block1 with the Request-Tag
of RFC 9175 for a long response string).

Runs (each a probe against a fresh server):
  nominal    a RAM string (GET DATA '66' of the MNO-SD), then an RFM string targeted at the image's RFM instance by its
             AID with the content type '02', then the last 2.04; AES_128_CBC_SHA256 agreed.
  null       the same with the NULL suite only.
  blocks     a command string of 310 octets in Block2, then a response string of over 900 octets in Block1 (over 600 in a
             build without the applet runtime, URDOS_APPLET_RUNTIME=0, whose GET DATA '66' answers 63 octets: UD-24).
  lost       the first ClientHello and the first CoAP request dropped: the card sends both again (TIMER MANAGEMENT).
  wrong_psk  the card with another PSK: the handshake fails, no CoAP request, no string, not DONE.
  openssl    OpenSSL's s_server -dtls1_2 with the PSK alone: the card's handshake and first request against a second
             implementation (skipped when no openssl is found).

Usage: scp82_ras.py <urdos-scp82-probe>    (exit 0: every run as expected; 77: no cryptography)
"""
from __future__ import annotations

import hashlib
import hmac
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:  # pragma: no cover
    Cipher = None

PSK = bytes.fromhex("F0C0FAAC0EF1364A3E5EB4229CF797A3752CD0C8277844576B3E05D505A03F21")
IDENTITY = b"PSKID1"
AGENT = b"//se-id/eid/00636856000000000000000000000777;//aa-id/aid/A000000018/434D08090A0B0C000000"
DTLS12 = 0xFEFD
DTLS10 = 0xFEFF
CT_CCS, CT_ALERT, CT_HS, CT_APP = 20, 21, 22, 23
HT_CH, HT_SH, HT_HVR, HT_SHD, HT_CKE, HT_FIN = 1, 2, 3, 14, 16, 20
EXT_MFL, EXT_EMS, EXT_RENEGO = 0x0001, 0x0017, 0xFF01
SCSV = 0x00FF
CBC, NULL = 0x00AE, 0x00B0
# RFC 5487 clause 3.2: MAC HMAC-SHA256 (32), key 16 for AES-128 (0 for NULL), record IV 16 for CBC.
SUITES = {CBC: (32, 16), NULL: (32, 0)}

RAM_GET_DATA = bytes.fromhex("AA07220580CA006600")
RFM_SELECT_MF = bytes.fromhex("AA09220700A4000C023F00")


class Failure(Exception):
    pass


def u8(v):
    return bytes([v])


def u16(v):
    return v.to_bytes(2, "big")


def u24(v):
    return v.to_bytes(3, "big")


def u48(v):
    return v.to_bytes(6, "big")


def vec(n, data):
    return len(data).to_bytes(n, "big") + data


def prf(secret, label, seed, n):
    """RFC 5246 clause 5: P_SHA256."""
    out, a = b"", label + seed
    while len(out) < n:
        a = hmac.new(secret, a, hashlib.sha256).digest()
        out += hmac.new(secret, a + label + seed, hashlib.sha256).digest()
    return out[:n]


class Reader:
    def __init__(self, data):
        self.d, self.at = data, 0

    def take(self, n):
        if self.at + n > len(self.d):
            raise ValueError("short")
        v = self.d[self.at:self.at + n]
        self.at += n
        return v

    def int(self, n):
        return int.from_bytes(self.take(n), "big")

    def vec(self, n):
        return self.take(self.int(n))

    def left(self):
        return len(self.d) - self.at


def records_of(datagram):
    """RFC 6347 clause 4.1: the records of one datagram; a short one ends the list (clause 4.1.2.7: dropped)."""
    out, at = [], 0
    while len(datagram) - at >= 13:
        kind, version, epoch = datagram[at], *struct.unpack(">HH", datagram[at + 1:at + 5])
        seq = int.from_bytes(datagram[at + 5:at + 11], "big")
        n = int.from_bytes(datagram[at + 11:at + 13], "big")
        body = datagram[at + 13:at + 13 + n]
        if len(body) != n:
            break
        out.append((kind, version, epoch, seq, body))
        at += 13 + n
    return out


# ---- CoAP (RFC 7252 clause 3), this file's own ---------------------------------------------------------------------

def coap_decode(m):
    if len(m) < 4 or m[0] >> 6 != 1 or m[0] & 15 > 8:
        raise Failure("not a CoAP message: %s" % m.hex())
    tkl = m[0] & 15
    msg = {"type": (m[0] >> 4) & 3, "code": m[1], "mid": (m[2] << 8) | m[3], "token": m[4:4 + tkl], "options": [],
           "payload": b""}
    at, number = 4 + tkl, 0
    while at < len(m):
        if m[at] == 0xFF:
            msg["payload"] = m[at + 1:]
            if not msg["payload"]:
                raise Failure("a payload marker with no payload")
            break
        d, ln = m[at] >> 4, m[at] & 15
        at += 1
        for which in (0, 1):
            v = d if which == 0 else ln
            if v == 13:
                v = 13 + m[at]
                at += 1
            elif v == 14:
                v = 269 + ((m[at] << 8) | m[at + 1])
                at += 2
            elif v == 15:
                raise Failure("option nibble 15")
            if which == 0:
                d = v
            else:
                ln = v
        number += d
        msg["options"].append((number, m[at:at + ln]))
        at += ln
    return msg


def opt(msg, number):
    return [v for n, v in msg["options"] if n == number]


def ext_nibble(v):
    if v < 13:
        return v, b""
    if v < 269:
        return 13, u8(v - 13)
    return 14, u16(v - 269)


def coap_encode(kind, code, mid, token, options, payload=b""):
    out = bytes([0x40 | (kind << 4) | len(token), code]) + u16(mid) + token
    prev = 0
    for number, value in sorted(options, key=lambda o: o[0]):
        dn, dx = ext_nibble(number - prev)
        ln, lx = ext_nibble(len(value))
        out += u8((dn << 4) | ln) + dx + lx + value
        prev = number
    if payload:
        out += b"\xff" + payload
    return out


def uint_bytes(v):
    return v.to_bytes((v.bit_length() + 7) // 8, "big") if v else b""


def tlvs(data):
    out, at = [], 0
    while at < len(data):
        tag, n = data[at], data[at + 1]
        at += 2
        if n == 0x81:
            n = data[at]
            at += 1
        out.append((tag, data[at:at + n]))
        at += n
    return out


def tlv(tag, value):
    return u8(tag) + (b"\x81" if len(value) >= 0x80 else b"") + u8(len(value)) + value


# ---- the DTLS server ------------------------------------------------------------------------------------------------

class Server:
    """One association with one client on a UDP socket; `program` is the list of CoAP responses of the run."""

    def __init__(self, sock, suites, program, drop_hellos=0, drop_requests=0):
        self.sock, self.suites, self.program = sock, suites, program
        self.drop_hellos, self.drop_requests = drop_hellos, drop_requests
        self.secret = os.urandom(32)
        self.peer = None
        self.epoch_out = 0
        self.seq_out = {0: 0, 1: 0}
        self.seen = {0: set(), 1: set()}
        self.next_receive_seq = 0
        self.msg_seq_out = 0
        self.transcript = b""
        self.state = "hello"
        self.keys = None
        self.last_flight = []
        self.suite = None
        self.mfl = None
        self.ems = False
        self.hellos = 0
        self.cookies = 0
        self.flights_again = 0
        self.closed = False
        self.alert = None
        self.problems = []
        self.requests = []      # whole requests, after their Block1 blocks
        self.messages = 0
        self.repeats = 0
        self.answered = 0
        self.cache = {}         # Message ID: the response sent (RFC 7252 clause 4.5, a duplicate answered alike)
        self.body = b""
        self.block1s = 0
        self.block2s = 0
        self.tags = 0
        self.done = False

    # ---- records

    def protect(self, kind, body):
        """RFC 5246 clause 6.2.3.1 and 6.2.3.2 with RFC 6347 clause 4.1.2.1: MAC over epoch||seq, then CBC with an explicit IV."""
        seq = self.seq_out[1]
        mac = hmac.new(self.keys["server_mac"], u16(1) + u48(seq) + u8(kind) + u16(DTLS12) + u16(len(body)) + body,
                       hashlib.sha256).digest()
        if self.suite == NULL:
            return body + mac
        plain = body + mac
        pad = 16 - (len(plain) + 1) % 16
        plain += bytes([pad]) * (pad + 1)
        iv = os.urandom(16)
        enc = Cipher(algorithms.AES(self.keys["server_key"]), modes.CBC(iv)).encryptor()
        return iv + enc.update(plain) + enc.finalize()

    def unprotect(self, kind, epoch, seq, body):
        if self.suite == NULL:
            if len(body) < 32:
                return None
            content, mac = body[:-32], body[-32:]
        else:
            if len(body) < 48 or len(body) % 16:
                return None
            dec = Cipher(algorithms.AES(self.keys["client_key"]), modes.CBC(body[:16])).decryptor()
            plain = dec.update(body[16:]) + dec.finalize()
            pad = plain[-1]
            if pad + 1 + 32 > len(plain) or plain[-pad - 1:] != bytes([pad]) * (pad + 1):
                return None
            content, mac = plain[:-pad - 1 - 32], plain[-pad - 1 - 32:-pad - 1]
        want = hmac.new(self.keys["client_mac"], u16(epoch) + u48(seq) + u8(kind) + u16(DTLS12) + u16(len(content)) + content,
                        hashlib.sha256).digest()
        return content if hmac.compare_digest(mac, want) else None

    def record(self, kind, body, epoch=None):
        epoch = self.epoch_out if epoch is None else epoch
        seq = self.seq_out[epoch]
        if epoch == 1:
            body = self.protect(kind, body)
        self.seq_out[epoch] = seq + 1
        return u8(kind) + u16(DTLS12) + u16(epoch) + u48(seq) + u16(len(body)) + body

    def send(self, datagram):
        if self.mfl is not None and len(datagram) > self.mfl + 13 + 16 + 32 + 16 + 16:
            self.problems.append("a datagram of %d past the fragment agreed" % len(datagram))
        self.sock.sendto(datagram, self.peer)

    def handshake(self, kind, body, seq):
        whole = u8(kind) + u24(len(body)) + u16(seq) + u24(0) + u24(len(body)) + body
        return whole

    # ---- the handshake

    def cookie_for(self, ch):
        return hmac.new(self.secret, repr(self.peer).encode() + ch["random"], hashlib.sha256).digest()[:16]

    def on_client_hello(self, rec_seq, msg_seq, body, whole):
        r = Reader(body)
        ch = {"version": r.int(2), "random": r.take(32), "session_id": r.vec(1), "cookie": r.vec(1)}
        raw_suites = r.vec(2)
        ch["suites"] = [int.from_bytes(raw_suites[i:i + 2], "big") for i in range(0, len(raw_suites), 2)]
        r.vec(1)
        ext = {}
        if r.left():
            e = Reader(r.vec(2))
            while e.left():
                t = e.int(2)
                ext[t] = e.vec(2)
        self.hellos += 1
        if self.drop_hellos > 0:
            self.drop_hellos -= 1
            return
        if ch["version"] != DTLS12:
            self.problems.append("ClientHello version %04x" % ch["version"])
        if not ch["cookie"] or not hmac.compare_digest(ch["cookie"], self.cookie_for(ch)):
            # RFC 6347 clause 4.2.1: HelloVerifyRequest, the record sequence number and message_seq the ClientHello's.
            self.cookies += 1
            hvr = u16(DTLS10) + vec(1, self.cookie_for(ch))
            self.seq_out[0] = rec_seq
            self.send(self.record(CT_HS, self.handshake(HT_HVR, hvr, msg_seq), 0))
            return
        if self.state != "hello":
            if self.state == "flight4":
                self.resend()
            return
        # RFC 4279 clause 2 and Amendment B Table 3-2: a PSK suite the card offers, in this server's order.
        suite = next((s for s in self.suites if s in ch["suites"]), None)
        if suite is None:
            self.send(self.record(CT_ALERT, b"\x02\x28", 0))
            self.problems.append("no common suite: %s" % ch["suites"])
            self.closed = True
            return
        self.suite = suite
        self.offered = ch["suites"]
        self.client_random = ch["random"]
        self.server_random = os.urandom(32)
        out = b""
        if EXT_RENEGO in ext or SCSV in ch["suites"]:
            out += u16(EXT_RENEGO) + vec(2, b"\x00")
        self.ems = EXT_EMS in ext
        if self.ems:
            out += u16(EXT_EMS) + vec(2, b"")
        if EXT_MFL in ext:
            # RFC 6066 clause 4: the value asked echoed; Amendment M clause 3.3, "negotiated down to 512 bytes".
            out += u16(EXT_MFL) + vec(2, ext[EXT_MFL])
            self.mfl = 512 << (ext[EXT_MFL][0] - 1)
        self.ext = ext
        self.transcript = whole
        self.msg_seq_out = msg_seq
        self.next_receive_seq = msg_seq + 1
        self.seq_out[0] = rec_seq
        sh = u16(DTLS12) + self.server_random + vec(1, os.urandom(32)) + u16(suite) + b"\x00" + vec(2, out)
        m1 = self.handshake(HT_SH, sh, self.msg_seq_out)
        m2 = self.handshake(HT_SHD, b"", self.msg_seq_out + 1)
        self.msg_seq_out += 2
        self.transcript += m1 + m2
        self.state = "flight4"
        self.flight([self.record(CT_HS, m1, 0) + self.record(CT_HS, m2, 0)])

    def flight(self, datagrams):
        self.last_flight = datagrams
        for d in datagrams:
            self.send(d)

    def resend(self):
        """RFC 6347 clause 4.2.4: the peer's last flight came again; ours went missing."""
        self.flights_again += 1
        for d in self.last_flight:
            self.send(d)

    def derive(self, identity):
        if identity != IDENTITY:
            self.problems.append("PSK identity %r" % identity)
        # RFC 4279 clause 2: uint16 N, N zeros, uint16 N, the PSK.
        pms = vec(2, bytes(len(PSK))) + vec(2, PSK)
        if self.ems:
            # RFC 7627 clause 4: the session hash up to and including the ClientKeyExchange.
            master = prf(pms, b"extended master secret", hashlib.sha256(self.transcript).digest(), 48)
        else:
            master = prf(pms, b"master secret", self.client_random + self.server_random, 48)
        mac_len, key_len = SUITES[self.suite]
        block = prf(master, b"key expansion", self.server_random + self.client_random, 2 * mac_len + 2 * key_len)
        self.keys = {"master": master, "client_mac": block[:mac_len], "server_mac": block[mac_len:2 * mac_len],
                     "client_key": block[2 * mac_len:2 * mac_len + key_len],
                     "server_key": block[2 * mac_len + key_len:2 * mac_len + 2 * key_len]}

    def on_handshake(self, epoch, kind, msg_seq, body, whole):
        if kind == HT_CKE and self.state == "flight4":
            self.transcript += whole
            self.derive(Reader(body).vec(2))
            self.state = "cke"
            return
        if kind == HT_FIN and self.state == "ccs" and epoch == 1:
            want = prf(self.keys["master"], b"client finished", hashlib.sha256(self.transcript).digest(), 12)
            if not hmac.compare_digest(body, want):
                self.problems.append("client Finished does not verify")
                self.send(self.record(CT_ALERT, b"\x02\x33", 1))
                self.closed = True
                return
            self.transcript += whole
            fin = prf(self.keys["master"], b"server finished", hashlib.sha256(self.transcript).digest(), 12)
            ccs = self.record(CT_CCS, b"\x01", 0)
            self.epoch_out = 1
            self.fin_message = self.handshake(HT_FIN, fin, self.msg_seq_out)
            self.msg_seq_out += 1
            self.state = "open"
            self.flight([ccs + self.record(CT_HS, self.fin_message, 1)])
            return
        self.problems.append("handshake message %d in state %s" % (kind, self.state))

    def handshake_records(self, epoch, rec_seq, data):
        r = Reader(data)
        while r.left() >= 12:
            kind, length, msg_seq, off, flen = r.int(1), r.int(3), r.int(2), r.int(3), r.int(3)
            frag = r.take(flen)
            if off != 0 or flen != length:
                self.problems.append("a handshake message in fragments (the card's MTU holds each whole)")
                continue
            whole = self.handshake(kind, frag, msg_seq)
            if kind == HT_CH:
                self.on_client_hello(rec_seq, msg_seq, frag, whole)
                continue
            if msg_seq < self.next_receive_seq:
                # Clause 4.2.4: the client's flight again; at the open state its Finished means ours was lost.
                if self.state in ("flight4", "open") and kind in (HT_CKE, HT_FIN):
                    if kind == HT_FIN or self.state == "flight4":
                        self.resend()
                continue
            self.next_receive_seq = msg_seq + 1
            self.on_handshake(epoch, kind, msg_seq, frag, whole)

    # ---- CoAP, the RAS

    def check_request(self, q, number):
        """Amendment M clause 3.4 for the request of place `number` (0 the first)."""
        if q["type"] != 0 or q["code"] != 0x02:
            raise Failure("request %d: type %d code %02X, not a Confirmable POST" % (number, q["type"], q["code"]))
        if opt(q, 3) != [b"localhost"]:
            raise Failure("request %d: Uri-Host %r" % (number, opt(q, 3)))
        if opt(q, 7):
            raise Failure("request %d: Uri-Port (Annex A has none)" % number)
        params = opt(q, 2055)
        if len(params) != 1:
            raise Failure("request %d: %d SCP82-Params options" % (number, len(params)))
        got = tlvs(params[0])
        if not got or got[0] != (0x80, AGENT):
            raise Failure("request %d: SCP82-Params %s, not '80' the Agent ID first" % (number, params[0].hex()))
        return dict(got)

    def answer(self, q, plan, block):
        options = [(8, s) for s in plan.get("path", [])] + [(20, s) for s in plan.get("query", [])]
        if "params" in plan:
            options.append((2055, plan["params"]))
        payload = plan.get("payload", b"")
        if len(payload) > 256 or block:
            first = block * 256
            part = payload[first:first + 256]
            more = first + len(part) < len(payload)
            options.append((23, uint_bytes((block << 4) | (8 if more else 0) | 4)))
            payload = part
        return coap_encode(2, plan.get("code", 0x44), q["mid"], q["token"], options, payload)

    def on_coap(self, data):
        q = coap_decode(data)
        self.messages += 1
        if q["mid"] in self.cache:
            # RFC 7252 clause 4.5: a duplicate Confirmable message, answered as the first was.
            self.repeats += 1
            return self.cache[q["mid"]]
        if self.drop_requests > 0:
            self.drop_requests -= 1
            self.cache_skip = q["mid"]
            return None
        reply = self.coap_reply(q)
        if reply is not None:
            self.cache[q["mid"]] = reply
        return reply

    def coap_reply(self, q):
        block1 = opt(q, 27)
        block2 = opt(q, 23)
        if opt(q, 292):
            self.tags += 1
        if block1:
            v = int.from_bytes(block1[0], "big")
            self.block1s += 1
            if v >> 4 == 0:
                self.body = b""
            self.body += q["payload"]
            if v & 8:
                # RFC 7959 clause 2.9.1: 2.31 Continue, the block taken.
                return coap_encode(2, 0x5F, q["mid"], q["token"], [(27, block1[0])])
            q = dict(q, payload=self.body)
        elif block2 and int.from_bytes(block2[0], "big") >> 4:
            self.block2s += 1
            return self.answer(q, self.program[self.answered - 1], int.from_bytes(block2[0], "big") >> 4)
        number = len(self.requests)
        self.requests.append(q)
        got = self.check_request(q, number)
        if number == 0 and q["payload"]:
            raise Failure("a body in the first request")
        if number > 0 and not q["payload"] and 0x83 not in got:
            raise Failure("request %d: no response string" % number)
        want_content = self.program[number - 1].get("expect_content") if number > 0 else None
        if got.get(0x82) != want_content:
            raise Failure("request %d: SCP82-Content-Type %r, not %r" % (number, got.get(0x82), want_content))
        if 0x83 in got:
            raise Failure("request %d: SCP82-Status %s" % (number, got[0x83].hex()))
        if number > 0:
            expect = self.program[number - 1]
            if opt(q, 11) != expect.get("path", []) or opt(q, 15) != expect.get("query", []):
                raise Failure("request %d: URI %r?%r, not the last response's Location" % (number, opt(q, 11), opt(q, 15)))
            if q["payload"][:1] != b"\xab" or q["payload"][-2:] != b"\x90\x00":
                raise Failure("request %d: response string %s" % (number, q["payload"].hex()))
        else:
            if opt(q, 11) != [b"ram", b"admin"] or opt(q, 15) != [b"cmd=first"]:
                raise Failure("first request: URI %r?%r, not MNO-SD-12's 'AC'" % (opt(q, 11), opt(q, 15)))
        if number >= len(self.program):
            raise Failure("a request after the last response")
        self.answered = number + 1
        if self.answered == len(self.program):
            self.done = True
        return self.answer(q, self.program[number], 0)

    def datagram(self, data, peer):
        if self.peer is None:
            self.peer = peer
        for kind, version, epoch, seq, body in records_of(data):
            if epoch not in (0, 1) or seq in self.seen[epoch]:
                if kind == CT_APP and epoch == 1 and seq in self.seen[1]:
                    continue
                if kind == CT_HS and epoch == 0:
                    # A retransmitted record of the handshake has a new sequence number; this one is a duplicate.
                    continue
                continue
            if epoch == 1:
                if self.keys is None:
                    continue
                body = self.unprotect(kind, epoch, seq, body)
                if body is None:
                    if self.state == "ccs":
                        # A Finished that does not decipher: another PSK (RFC 5246 clause 7.2.2, bad_record_mac).
                        self.problems.append("a record of epoch 1 that does not decipher")
                        self.send(self.record(CT_ALERT, b"\x02\x14", 0))
                        self.closed = True
                    continue
            self.seen[epoch].add(seq)
            if kind == CT_HS:
                try:
                    self.handshake_records(epoch, seq, body)
                except ValueError as e:
                    self.problems.append("handshake not read: %s" % e)
            elif kind == CT_CCS:
                if self.state == "cke":
                    self.state = "ccs"
            elif kind == CT_ALERT:
                self.alert = body
                if body == b"\x01\x00" and self.state == "open":
                    self.send(self.record(CT_ALERT, b"\x01\x00", 1))
                self.closed = True
            elif kind == CT_APP:
                if self.state != "open":
                    self.problems.append("application data before the handshake ended")
                    continue
                reply = self.on_coap(body)
                if reply is not None:
                    self.send(self.record(CT_APP, reply, 1))

    def serve(self, timeout=20.0):
        self.sock.settimeout(timeout)
        while not self.closed:
            try:
                data, peer = self.sock.recvfrom(65535)
            except socket.timeout:
                return
            try:
                self.datagram(data, peer)
            except Failure as e:
                self.problems.append(str(e))
                self.closed = True


def program_nominal(rfm_aid):
    return [
        {"path": [b"ram", b"admin"], "query": [b"cmd=2"], "params": b"", "payload": RAM_GET_DATA},
        {"path": [b"rfm"], "query": [b"cmd=3"], "params": tlv(0x81, rfm_aid) + tlv(0x82, b"\x02"), "payload": RFM_SELECT_MF,
         "expect_content": b"\x03"},
        {},
    ]


def program_blocks(rfm_aid):
    long_rfm = b"\xaa\x82\x01\x32" + bytes.fromhex("220700A4000C023F00") * 34
    # Ten GET DATA '66' of 94 octets each: a response string of 967 octets, whole in the card's room, in Block1 (65 octets
    # each and 677 in all without the applet runtime).
    long_ram = b"\xaa\x46" + bytes.fromhex("220580CA006600") * 10
    return [
        {"path": [b"b"], "query": [b"cmd=2"], "params": tlv(0x81, rfm_aid) + tlv(0x82, b"\x02"), "payload": long_rfm,
         "expect_content": b"\x03"},
        {"path": [b"b"], "query": [b"cmd=3"], "payload": long_ram},
        {},
    ]


def probe(path, port, psk=None):
    args = [path, str(port), "8100"] + ([psk.hex()] if psk is not None else [])
    p = subprocess.run(args, capture_output=True, text=True, timeout=300)
    fields = dict(kv.split("=", 1) for kv in p.stdout.split() if "=" in kv)
    return p.returncode, fields, (p.stdout + p.stderr).strip()


def run_ours(path, name, rfm_aid, suites, program, psk=None, drop_hellos=0, drop_requests=0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    server = Server(sock, suites, program, drop_hellos, drop_requests)
    t = threading.Thread(target=server.serve, daemon=True)
    t.start()
    rc, fields, text = probe(path, sock.getsockname()[1], psk)
    t.join(timeout=30)
    sock.close()
    return rc, fields, text, server


def run_openssl(path, openssl):
    """OpenSSL's s_server, DTLS 1.2 with the PSK alone: the handshake and the card's first CoAP request, printed by -quiet."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = subprocess.Popen([openssl, "s_server", "-dtls1_2", "-accept", "127.0.0.1:%d" % port, "-nocert", "-psk", PSK.hex(),
                               "-psk_identity", IDENTITY.decode(), "-cipher", "PSK-AES128-CBC-SHA256:@SECLEVEL=0", "-quiet",
                               "-naccept", "1"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.PIPE)
    time.sleep(0.5)
    try:
        rc, fields, text = probe(path, port)
    finally:
        try:
            out, err = server.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            server.terminate()
            out, err = server.communicate(timeout=10)
    return rc, fields, text, out, err


def main(argv):
    if Cipher is None:
        print("scp82_ras: no cryptography in this Python")
        return 77
    path = argv[0]
    rfm_aid = bytes.fromhex(subprocess.run([path, "aid"], capture_output=True, text=True, timeout=60).stdout.strip())
    if not 5 <= len(rfm_aid) <= 16:
        print("scp82_ras: the probe gives no AID of the RFM instance")
        return 1
    failures = 0
    runs = [
        ("nominal", (CBC, NULL), program_nominal(rfm_aid), None, 0, 0),
        ("null", (NULL,), program_nominal(rfm_aid), None, 0, 0),
        ("blocks", (CBC,), program_blocks(rfm_aid), None, 0, 0),
        ("lost", (CBC,), program_nominal(rfm_aid), None, 1, 1),
        ("wrong_psk", (CBC,), program_nominal(rfm_aid), bytes(32), 0, 0),
    ]
    for name, suites, program, psk, drop_hellos, drop_requests in runs:
        rc, fields, text, s = run_ours(path, name, rfm_aid, suites, program, psk, drop_hellos, drop_requests)
        if psk is not None:
            # No CoAP request, no string; the session's end not DONE (a fatal alert: SECURITY; silence: the connection).
            ok = rc == 1 and fields.get("strings") == "0" and not s.requests and fields.get("end") in ("2", "4")
        else:
            ok = rc == 0 and s.done and not s.problems and fields.get("end") == "1" and \
                fields.get("strings") == str(len(program) - 1) and fields.get("suite") == "%04X" % suites[0]
            # The RAS IP and port of MNO-SD-12's '84' (127.0.0.1:8001), whatever the loopback port of the run.
            ok = ok and fields.get("address") == "217F000001" and fields.get("port") == "8001"
            ok = ok and s.mfl == 512
            if name == "blocks":
                longer = 900 if os.environ.get("URDOS_APPLET_RUNTIME", "1") != "0" else 600
                ok = ok and s.block2s == 1 and s.block1s >= 2 and s.tags == s.block1s and len(s.body) > longer
            if name == "lost":
                ok = ok and s.hellos >= 3 and s.repeats + (s.messages - len(s.requests)) >= 1
        print("scp82 live %-9s %s probe=[%s] server: suite=%s mfl=%s ems=%s hellos=%d cookies=%d requests=%d messages=%d "
              "repeats=%d block1=%d block2=%d tags=%d alert=%s problems=%s" %
              (name, "ok" if ok else "FAILED", text, "%04X" % s.suite if s.suite else None, s.mfl, s.ems, s.hellos, s.cookies,
               len(s.requests), s.messages, s.repeats, s.block1s, s.block2s, s.tags, s.alert.hex() if s.alert else None,
               s.problems))
        if not ok:
            failures += 1
    openssl = shutil.which("openssl")
    if openssl is None:
        print("scp82 live openssl   skipped (no openssl)")
    else:
        rc, fields, text, out, err = run_openssl(path, openssl)
        # The first request as s_server prints it: Uri-Host, the path and query of 'AC', the Agent ID in SCP82-Params.
        ok = b"localhost" in out and b"ram" in out and b"admin" in out and b"cmd=first" in out and AGENT in out
        print("scp82 live openssl   %s probe=[%s] s_server out=%d octets err=%s" %
              ("ok" if ok else "FAILED", text, len(out), err.decode(errors="replace").strip()[:300]))
        if not ok:
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
