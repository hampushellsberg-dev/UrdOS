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

"""A DTLS 1.2 server written from RFC 6347 with the cryptography package and the standard library, for the IPAe's
DTLS client (core/src/tls_client.c, urdos_tls_peer.datagram; SGP.32 v1.3 clause 3.1.2.2). It is not the card's code
and shares none of it: each step below cites the clause it follows, and a test can bend one step (a lost flight,
reordered or doubled datagrams, a second cookie, small fragments, a Connection ID) to see the client keep to the RFC.

  RFC 6347 4.1      the record: type, version {254,253}, epoch, sequence_number (48 bits), length
  RFC 6347 4.1.2.6  replay: a record of a sequence number already seen is dropped
  RFC 6347 4.1.2.7  an invalid record is dropped silently
  RFC 6347 4.2.1    HelloVerifyRequest: version {254,255}, cookie = HMAC(secret, address, ClientHello's parameters), the
                    record sequence number of the ClientHello; the first ClientHello and the HelloVerifyRequest are not
                    in the Finished hash
  RFC 6347 4.2.2    the handshake header: msg_type, length, message_seq, fragment_offset, fragment_length
  RFC 6347 4.2.3    fragments: a message cut to the MTU; the client's reassembled
  RFC 6347 4.2.4    a flight sent again when the peer's last flight comes again
  RFC 6347 4.2.6    the Finished hash over each message as a single fragment
  RFC 5246 5, 7.4.9 the PRF and the Finished; RFC 7627 the extended master secret; RFC 5289 / RFC 5288 the AEAD (salt 4,
                    explicit nonce 8: the 64-bit epoch and sequence number); RFC 8422 5.4 the ServerKeyExchange
  RFC 9146 3-5      connection_id: the server's CID in the ServerHello, the client's records of type tls12_cid(25) with the
                    DTLSInnerPlaintext and the additional data of clause 5.3
  RFC 5246 7.3      the abbreviated handshake of a session kept: ServerHello with the client's session ID, then
                    ChangeCipherSpec and Finished, the client's ChangeCipherSpec and Finished last; F.1.4 the keys from the
                    kept master secret ("key expansion" over the new randoms)
  RFC 5077 3.1-3.4  the SessionTicket extension (35): an empty one in the ServerHello for a ticket to come, the
                    NewSessionTicket (type 4: lifetime hint, opaque ticket) after the client's Finished and in the Finished
                    hash, a ticket presented taken with the session ID the client sent echoed (3.4)
  RFC 7627 5.3      the abbreviated ServerHello carries extended_master_secret as the kept session had it
"""
from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: F401  (kept for readers)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools" / "vectors"))
import tls_flights  # noqa: E402  (the deterministic PKI and RFC 5246's PRF)

CT_CCS, CT_ALERT, CT_HS, CT_APP, CT_CID = 20, 21, 22, 23, 25
HT_CH, HT_SH, HT_HVR, HT_CERT, HT_SKE, HT_SHD, HT_CKE, HT_FIN = 1, 2, 3, 11, 12, 14, 16, 20
HT_NST = 4  # NewSessionTicket (RFC 5077 3.3)
DTLS12, DTLS10 = 0xFEFD, 0xFEFF
EXT_MFL, EXT_POINTS, EXT_EMS, EXT_CID, EXT_RENEGO = 1, 11, 23, 54, 0xFF01
EXT_TICKET = 35  # SessionTicket (RFC 5077 3.2)
SCSV = 0x00FF
SUITES = {0xC02B: (16, hashlib.sha256), 0xC02C: (32, hashlib.sha384)}


def u8(v):
    return bytes([v])


def u16(v):
    return struct.pack(">H", v)


def u24(v):
    return struct.pack(">I", v)[1:]


def u48(v):
    return struct.pack(">Q", v)[2:]


def vec(n, data):
    return len(data).to_bytes(n, "big") + data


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


def records_of(datagram, cid_len):
    """RFC 6347 4.1 and RFC 9146 4: the records of one datagram; a short one ends the list (4.1.2.7: dropped)."""
    out, at = [], 0
    while len(datagram) - at >= 13:
        kind = datagram[at]
        version, epoch = struct.unpack(">HH", datagram[at + 1:at + 5])
        seq = int.from_bytes(datagram[at + 5:at + 11], "big")
        cid = b""
        head = 11
        if kind == CT_CID:
            cid = datagram[at + 11:at + 11 + cid_len]
            head += cid_len
        if len(datagram) - at < head + 2:
            break
        n = int.from_bytes(datagram[at + head:at + head + 2], "big")
        body = datagram[at + head + 2:at + head + 2 + n]
        if len(body) != n:
            break
        out.append({"type": kind, "version": version, "epoch": epoch, "seq": seq, "cid": cid, "body": body,
                    "raw": datagram[at:at + head + 2 + n]})
        at += head + 2 + n
    return out


class DtlsServer:
    """One association with one client on a UDP socket. `opts` bends the steps a test asks for."""

    def __init__(self, sock: socket.socket, pki, tag="p256", suites=(0xC02B, 0xC02C), **opts):
        self.sock, self.pki, self.tag = sock, pki, tag
        self.suites = suites
        self.o = dict(cookie=True, mtu=1200, cid=b"", ems=True, mfl=True, drop_flights=(), reorder=False, duplicate=False,
                      garbage=False, second_cookie=False, alert_after_hello=None, fragment=None, app=None,
                      corrupt_finished=False, forged=False, mute=False,
                      # Resumption. `cache` a dict of session ID -> session shared by the servers of a test (None: no
                      # session ID is kept, the ServerHello's is random); `tickets` the same of ticket -> session (None:
                      # no ticket issued nor taken); `resume` False refuses every session offered; `ticket_len` the
                      # opaque ticket's length; `flip_ems` sends the abbreviated ServerHello's extended_master_secret
                      # the other way round (RFC 7627 5.3); `resume_finished_wrong` breaks the abbreviated Finished.
                      cache=None, tickets=None, resume=True, ticket_len=128, flip_ems=False, resume_finished_wrong=False)
        self.o.update(opts)
        self.secret = os.urandom(32)
        self.log: list[str] = []
        self.problems: list[str] = []
        self.peer = None
        self.reset()

    def reset(self):
        self.epoch_out = 0
        self.seq_out = {0: 0, 1: 0}
        self.seen = {0: set(), 1: set()}
        self.next_receive_seq = 0
        self.msg_seq_out = 0
        self.fragments: dict[int, dict] = {}
        self.transcript = b""
        self.last_flight: list[bytes] = []
        self.flights_sent = 0
        self.cookies_sent = 0
        self.peer_resent = 0
        self.cid_records = 0
        self.state = "hello"
        self.keys = None
        self.client_epoch1 = False
        self.open = False
        self.closed = False
        self.alert = None
        self.app_in: list[bytes] = []
        self.cid_agreed = b""
        self.ext_seen: list[int] = []
        self.resumed = False
        self.hello_sizes: list[int] = []  # Each ClientHello's record as it came (13 octets of header)
        self.offered_session = b""
        self.offered_ticket = b""
        self.ticket_issued = b""

    # ---- the record layer ----------------------------------------------------------------------------------------

    def protect(self, kind, body):
        """RFC 5246 6.2.3.3 with RFC 6347 4.1: nonce = salt || explicit (epoch || seq); AAD = epoch||seq || type || version || length."""
        key, salt = self.keys["server_key"], self.keys["server_iv"]
        seq = self.seq_out[1]
        explicit = u16(1) + u48(seq)
        aad = explicit + u8(kind) + u16(DTLS12) + u16(len(body))
        return explicit + AESGCM(key).encrypt(salt + explicit, body, aad)

    def record(self, kind, body, epoch=None):
        epoch = self.epoch_out if epoch is None else epoch
        seq = self.seq_out[epoch]
        if epoch == 1:
            body = self.protect(kind, body)
        rec = u8(kind) + u16(DTLS12) + u16(epoch) + u48(seq) + u16(len(body)) + body
        self.seq_out[epoch] = seq + 1
        return rec

    def unprotect(self, rec):
        key, salt = self.keys["client_key"], self.keys["client_iv"]
        body = rec["body"]
        if len(body) < 8 + 16:
            return None
        explicit, ct = body[:8], body[8:]
        if explicit != u16(rec["epoch"]) + u48(rec["seq"]):
            self.problems.append("explicit nonce is not epoch||sequence_number (mbedtls's choice; RFC 5288 3 leaves it open)")
        if rec["type"] == CT_CID:
            # RFC 9146 5.3: the additional data of a CID record.
            aad = (b"\xff" * 8 + u8(CT_CID) + u8(len(rec["cid"])) + u8(CT_CID) + u16(rec["version"]) + u16(rec["epoch"]) +
                   u48(rec["seq"]) + rec["cid"] + u16(len(ct) - 16))
        else:
            aad = u16(rec["epoch"]) + u48(rec["seq"]) + u8(rec["type"]) + u16(rec["version"]) + u16(len(ct) - 16)
        try:
            plain = AESGCM(key).decrypt(salt + explicit, ct, aad)
        except Exception:
            return None
        if rec["type"] == CT_CID:
            # RFC 9146 4: DTLSInnerPlaintext = content || real_type || zeros.
            stripped = plain.rstrip(b"\x00")
            if not stripped:
                return None
            return stripped[-1], stripped[:-1]
        return rec["type"], plain

    def send(self, datagram):
        if self.peer is not None:
            self.sock.sendto(datagram, self.peer)

    # ---- handshake messages ---------------------------------------------------------------------------------------

    def message(self, kind, body, seq=None, transcript=True):
        """RFC 6347 4.2.2: one message as a single fragment; RFC 6347 4.2.6: hashed as such."""
        if seq is None:
            seq = self.msg_seq_out
            self.msg_seq_out += 1
        whole = u8(kind) + u24(len(body)) + u16(seq) + u24(0) + u24(len(body)) + body
        if transcript:
            self.transcript += whole
        return kind, body, seq

    def flight_datagrams(self, messages, tail=()):
        """RFC 6347 4.2.3: messages cut into fragments that fit the MTU, records packed into datagrams of the MTU."""
        mtu = self.o["mtu"]
        frag_max = self.o["fragment"] or (mtu - 13 - 12)
        records = []
        for kind, body, seq in messages:
            off = 0
            while True:
                part = body[off:off + frag_max]
                hs = u8(kind) + u24(len(body)) + u16(seq) + u24(off) + u24(len(part)) + part
                records.append((CT_HS, hs, None))
                off += len(part)
                if off >= len(body):
                    break
        records += list(tail)
        datagrams, cur = [], b""
        for kind, body, epoch in records:
            rec = self.record(kind, body, epoch)
            if cur and len(cur) + len(rec) > mtu:
                datagrams.append(cur)
                cur = b""
            cur += rec
        if cur:
            datagrams.append(cur)
        return datagrams

    def send_flight(self, datagrams):
        self.last_flight = datagrams
        self.flights_sent += 1
        if self.flights_sent in self.o["drop_flights"] or self.o["mute"]:
            self.log.append("flight %d dropped" % self.flights_sent)
            return
        out = list(reversed(datagrams)) if self.o["reorder"] else datagrams
        if self.o["garbage"]:
            # RFC 6347 4.1.2.7, "invalid records (e.g., invalid formatting, length, MAC, etc.) SHOULD be silently
            # discarded": a record of an unknown content type, one whose length runs past its datagram, one of another
            # version, and one of epoch 1 before any key; each in a datagram of its own before the flight.
            self.send(u8(99) + u16(DTLS12) + u16(0) + u48(900) + u16(4) + b"\x00" * 4)
            self.send(u8(CT_HS) + u16(DTLS12) + u16(0) + u48(901) + u16(200) + os.urandom(10))
            self.send(u8(CT_HS) + u16(0x0303) + u16(0) + u48(902) + u16(4) + b"\x00" * 4)
            self.send(u8(CT_APP) + u16(DTLS12) + u16(1) + u48(903) + u16(40) + os.urandom(40))
        for d in out:
            self.send(d)
            if self.o["duplicate"]:
                self.send(d)

    def resend_last(self):
        """RFC 6347 4.2.4: the peer's last flight came again: ours went missing; sent again with new record numbers."""
        self.peer_resent += 1
        if self.o["mute"]:
            self.log.append("flight not sent again (mute)")
            return
        self.log.append("flight sent again")
        again = []
        for d in self.last_flight:
            out = b""
            for rec in records_of(d, 0):
                epoch = rec["epoch"]
                body = rec["body"]
                if epoch == 1:
                    # Re-protect under a new sequence number: the inner was kept beside.
                    kind, plain = self.keep[rec["seq"]]
                    out += self.record(kind, plain, 1)
                else:
                    out += self.record(rec["type"], body, 0)
            again.append(out)
        self.last_flight = again
        for d in again:
            self.send(d)

    # ---- the steps --------------------------------------------------------------------------------------------------

    def cookie_for(self, ch):
        params = ch["version"] + ch["random"] + vec(1, ch["session_id"]) + vec(2, ch["suites"]) + vec(1, ch["compression"])
        return hmac.new(self.secret, repr(self.peer).encode() + params + u8(self.cookies_sent), hashlib.sha256).digest()[:16]

    def parse_client_hello(self, body):
        r = Reader(body)
        ch = {"version": r.take(2), "random": r.take(32), "session_id": r.vec(1), "cookie": r.vec(1)}
        ch["suites"] = r.vec(2)
        ch["compression"] = r.vec(1)
        ch["ext"] = {}
        if r.left():
            e = Reader(r.vec(2))
            while e.left():
                t = e.int(2)
                ch["ext"][t] = e.vec(2)
                self.ext_seen.append(t)
        if r.left():
            raise ValueError("bytes after the extensions")
        return ch

    def on_client_hello(self, rec_seq, msg_seq, body, whole):
        ch = self.parse_client_hello(body)
        if ch["version"] != u16(DTLS12):
            self.problems.append("ClientHello version %s" % ch["version"].hex())
        if ch["cookie"] and self.first_hello is not None:
            # RFC 6347 4.2.1: "the client MUST use the same parameter values (version, random, session_id,
            # cipher_suites, compression_method) as it did in the original ClientHello".
            for k in ("version", "random", "session_id", "suites", "compression"):
                if self.first_hello[k] != ch[k]:
                    self.problems.append("ClientHello after the cookie changed %s (RFC 6347 4.2.1 MUST)" % k)
        if self.first_hello is None:
            self.first_hello = ch
        if self.o["cookie"]:
            want = self.cookie_for(ch) if self.cookies_sent else None
            fresh = want is not None and hmac.compare_digest(ch["cookie"], want)
            if not fresh or (self.o["second_cookie"] and self.cookies_sent == 1):
                # RFC 6347 4.2.1: HelloVerifyRequest, version DTLS 1.0, "the record sequence number in the ClientHello
                # as the record sequence number in the HelloVerifyRequest"; stateless, so its message_seq the ClientHello's.
                if ch["cookie"] and not fresh and not self.o["second_cookie"]:
                    self.problems.append("a ClientHello with a cookie that is not ours")
                self.cookies_sent += 1
                cookie = self.cookie_for(ch)
                hvr = u16(DTLS10) + vec(1, cookie)
                hs = u8(HT_HVR) + u24(len(hvr)) + u16(msg_seq) + u24(0) + u24(len(hvr)) + hvr
                self.seq_out[0] = rec_seq
                self.send(self.record(CT_HS, hs, 0))
                self.log.append("HelloVerifyRequest %d" % self.cookies_sent)
                return
            self.log.append("cookie verified")
        self.msg_seq_out = msg_seq
        self.accepted_seq = msg_seq
        self.transcript = whole
        self.ch = ch
        offered = [int.from_bytes(ch["suites"][i:i + 2], "big") for i in range(0, len(ch["suites"]), 2)]
        self.offered = offered
        suite = next((s for s in self.suites if s in offered), None)
        if suite is None:
            self.send(self.record(CT_ALERT, b"\x02\x28", 0))
            self.problems.append("no common suite: %s" % offered)
            self.closed = True
            return
        self.suite = suite
        if self.o["alert_after_hello"] is not None:
            self.send(self.record(CT_ALERT, bytes([2, self.o["alert_after_hello"]]), 0))
            self.closed = True
            return
        # RFC 6347 4.2.1: "the server MUST use the record sequence number in the ClientHello as the record sequence
        # number in its initial ServerHello".
        self.seq_out[0] = rec_seq
        self.server_random = os.urandom(32)
        # A session offered by its ticket (RFC 5077 3.4: "If a ticket is presented by the client, the server MUST NOT
        # attempt to use the Session ID in the ClientHello for stateful session resumption") or by its ID (RFC 5246 7.3).
        self.offered_session = ch["session_id"]
        self.offered_ticket = ch["ext"].get(EXT_TICKET, b"")
        kept = None
        if self.offered_ticket:
            kept = (self.o["tickets"] or {}).get(self.offered_ticket)
        elif self.offered_session and self.o["cache"] is not None:
            kept = self.o["cache"].get(self.offered_session)
        if kept is not None and self.o["resume"] and kept["suite"] in offered:
            self.resume_with(ch, kept, msg_seq)
            return
        ext = b""
        if EXT_RENEGO in ch["ext"] or SCSV in offered:
            ext += u16(EXT_RENEGO) + vec(2, b"\x00")
        self.ems = self.o["ems"] and EXT_EMS in ch["ext"]
        if self.ems:
            ext += u16(EXT_EMS) + vec(2, b"")
        if EXT_POINTS in ch["ext"]:
            ext += u16(EXT_POINTS) + vec(2, b"\x01\x00")
        if self.o["mfl"] and EXT_MFL in ch["ext"]:
            ext += u16(EXT_MFL) + vec(2, ch["ext"][EXT_MFL])
            self.mfl = 512 << ch["ext"][EXT_MFL][0]
        else:
            self.mfl = 16384
        if self.o["cid"] and EXT_CID in ch["ext"]:
            # RFC 9146 3: the CID the server wishes the client to use when sending to it.
            self.cid_agreed = self.o["cid"]
            if ch["ext"][EXT_CID] != b"\x00":
                self.problems.append("client CID %s" % ch["ext"][EXT_CID].hex())
            ext += u16(EXT_CID) + vec(2, vec(1, self.cid_agreed))
        # RFC 5077 3.2: an empty SessionTicket extension when a ticket will come; RFC 5077 3.4: "If
        # a server is planning on issuing a session ticket to a client that does not present one, it
        # SHOULD include an empty Session ID in the ServerHello" (unless it keeps a cache as well).
        self.will_ticket = self.o["tickets"] is not None and EXT_TICKET in ch["ext"]
        if self.will_ticket:
            ext += u16(EXT_TICKET) + vec(2, b"")
        self.session_id = b"" if self.will_ticket and self.o["cache"] is None else os.urandom(32)
        sh = u16(DTLS12) + self.server_random + vec(1, self.session_id) + u16(suite) + b"\x00" + vec(2, ext)
        leaf = self.pki[self.tag]["leaf"].public_bytes(serialization.Encoding.DER)
        sub = self.pki[self.tag]["sub"].public_bytes(serialization.Encoding.DER)
        cert = vec(3, vec(3, leaf) + vec(3, sub))
        self.ephemeral = ec.generate_private_key(ec.SECP256R1())
        point = self.ephemeral.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        params = u8(3) + u16(23) + vec(1, point)
        sig = self.pki[self.tag]["leaf_key"].sign(ch["random"] + self.server_random + params, ec.ECDSA(hashes.SHA256()))
        ske = params + u8(4) + u8(3) + vec(2, sig)
        msgs = [self.message(HT_SH, sh), self.message(HT_CERT, cert), self.message(HT_SKE, ske), self.message(HT_SHD, b"")]
        self.state = "flight2"
        self.next_receive_seq = msg_seq + 1
        self.send_flight(self.flight_datagrams(msgs))

    def resume_with(self, ch, kept, msg_seq):
        """The abbreviated handshake (RFC 5246 7.3, Figure 2; RFC 6347 4.2.4 its flights): ServerHello with the
        client's session ID, [NewSessionTicket,] ChangeCipherSpec, Finished; the keys from the kept master secret."""
        self.suite = kept["suite"]
        digest = SUITES[self.suite][1]
        keylen = SUITES[self.suite][0]
        ext = b""
        if EXT_RENEGO in ch["ext"] or SCSV in self.offered:
            ext += u16(EXT_RENEGO) + vec(2, b"\x00")
        # RFC 7627 5.3: as the original session had it (bent by flip_ems).
        self.ems = kept["ems"] != self.o["flip_ems"]
        if self.ems:
            ext += u16(EXT_EMS) + vec(2, b"")
        if self.o["mfl"] and EXT_MFL in ch["ext"]:
            ext += u16(EXT_MFL) + vec(2, ch["ext"][EXT_MFL])
        if self.o["cid"] and EXT_CID in ch["ext"]:
            self.cid_agreed = self.o["cid"]
            ext += u16(EXT_CID) + vec(2, vec(1, self.cid_agreed))
        self.will_ticket = self.o["tickets"] is not None and EXT_TICKET in ch["ext"]
        if self.will_ticket:
            ext += u16(EXT_TICKET) + vec(2, b"")
        self.session_id = ch["session_id"]
        sh = u16(DTLS12) + self.server_random + vec(1, self.session_id) + u16(self.suite) + b"\x00" + vec(2, ext)
        msgs = [self.message(HT_SH, sh)]
        if self.will_ticket:
            self.ticket_issued = os.urandom(self.o["ticket_len"])
            self.o["tickets"][self.ticket_issued] = kept
            msgs.append(self.message(HT_NST, struct.pack(">I", 7200) + vec(2, self.ticket_issued)))
        master = kept["master"]
        block = tls_flights.prf(digest, master, b"key expansion", self.server_random + self.ch["random"], 2 * keylen + 8)
        self.keys = {"client_key": block[:keylen], "server_key": block[keylen:2 * keylen],
                     "client_iv": block[2 * keylen:2 * keylen + 4], "server_iv": block[2 * keylen + 4:2 * keylen + 8],
                     "master": master}
        sfin = tls_flights.prf(digest, master, b"server finished", digest(self.transcript).digest(), 12)
        if self.o["resume_finished_wrong"]:
            sfin = bytes([sfin[0] ^ 1]) + sfin[1:]
        fin_msg = self.message(HT_FIN, sfin)
        fin = u8(HT_FIN) + u24(12) + u16(fin_msg[2]) + u24(0) + u24(12) + sfin
        self.next_receive_seq = msg_seq + 1
        self.log.append("abbreviated handshake (%s)" % ("ticket" if self.offered_ticket else "session ID"))
        datagrams = self.flight_datagrams(msgs)
        ccs = self.record(CT_CCS, b"\x01", 0)
        self.keep = {self.seq_out[1]: (CT_HS, fin)}
        finrec = self.record(CT_HS, fin, 1)
        self.epoch_out = 1
        self.state = "rwait"
        self.send_flight(datagrams[:-1] + [datagrams[-1] + ccs + finrec] if datagrams else [ccs + finrec])

    def derive(self, cke_point):
        digest = SUITES[self.suite][1]
        keylen = SUITES[self.suite][0]
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), cke_point)
        pms = self.ephemeral.exchange(ec.ECDH(), pub)
        if self.ems:
            # RFC 7627 4: master = PRF(pms, "extended master secret", session_hash).
            master = tls_flights.prf(digest, pms, b"extended master secret", digest(self.transcript).digest(), 48)
        else:
            master = tls_flights.prf(digest, pms, b"master secret", self.ch["random"] + self.server_random, 48)
        block = tls_flights.prf(digest, master, b"key expansion", self.server_random + self.ch["random"], 2 * keylen + 8)
        self.keys = {"client_key": block[:keylen], "server_key": block[keylen:2 * keylen],
                     "client_iv": block[2 * keylen:2 * keylen + 4], "server_iv": block[2 * keylen + 4:2 * keylen + 8],
                     "master": master}

    def on_handshake_message(self, rec, kind, msg_seq, body, whole):
        digest = SUITES.get(getattr(self, "suite", 0xC02B), SUITES[0xC02B])[1]
        if kind == HT_CKE and self.state == "flight2":
            point = Reader(body).vec(1)
            self.transcript += whole
            self.derive(point)
            self.state = "cke"
            return
        if kind == HT_FIN and self.state == "ccs":
            want = tls_flights.prf(digest, self.keys["master"], b"client finished", digest(self.transcript).digest(), 12)
            if not hmac.compare_digest(body, want):
                self.problems.append("client Finished does not verify")
                self.send(self.record(CT_ALERT, b"\x02\x33", 1))
                self.closed = True
                return
            self.transcript += whole
            # The session kept (RFC 5246 7.3) and its ticket (RFC 5077 3.3: the
            # NewSessionTicket before the ChangeCipherSpec, in the Finished hash).
            kept = {"master": self.keys["master"], "suite": self.suite, "ems": self.ems}
            if self.o["cache"] is not None and self.session_id:
                self.o["cache"][self.session_id] = kept
            nst = b""
            if self.will_ticket:
                self.ticket_issued = os.urandom(self.o["ticket_len"])
                self.o["tickets"][self.ticket_issued] = kept
                body = struct.pack(">I", 7200) + vec(2, self.ticket_issued)
                nst = u8(HT_NST) + u24(len(body)) + u16(self.msg_seq_out) + u24(0) + u24(len(body)) + body
                self.msg_seq_out += 1
                self.transcript += nst
            sfin = tls_flights.prf(digest, self.keys["master"], b"server finished", digest(self.transcript).digest(), 12)
            if self.o["corrupt_finished"]:
                sfin = bytes([sfin[0] ^ 1]) + sfin[1:]
            fin = u8(HT_FIN) + u24(12) + u16(self.msg_seq_out) + u24(0) + u24(12) + sfin
            self.msg_seq_out += 1
            self.epoch_out = 0
            nstrec = self.record(CT_HS, nst, 0) if nst else b""
            ccs = self.record(CT_CCS, b"\x01", 0)
            self.keep = {self.seq_out[1]: (CT_HS, fin)}
            finrec = self.record(CT_HS, fin, 1)
            self.state = "open"
            self.open = True
            self.epoch_out = 1
            self.send_flight([nstrec + ccs + finrec])
            return
        if kind == HT_FIN and self.state == "rccs":
            # RFC 5246 7.3: the client's Finished of the abbreviated handshake, over every message before it.
            want = tls_flights.prf(digest, self.keys["master"], b"client finished", digest(self.transcript).digest(), 12)
            if not hmac.compare_digest(body, want):
                self.problems.append("client Finished of the abbreviated handshake does not verify")
                self.send(self.record(CT_ALERT, b"\x02\x33", 1))
                self.closed = True
                return
            self.transcript += whole
            self.state = "open"
            self.open = True
            self.resumed = True
            return
        if kind == HT_FIN and self.state == "open":
            # The client's last flight again: our Finished was lost (RFC 6347 4.2.4).
            self.resend_last()
            return
        self.problems.append("handshake message %d in state %s" % (kind, self.state))

    def handshake_records(self, rec, data):
        """RFC 6347 4.2.2 and 4.2.3: messages of a record, fragments buffered until whole, in message_seq order."""
        r = Reader(data)
        while r.left() >= 12:
            kind, length, msg_seq, off, flen = r.int(1), r.int(3), r.int(2), r.int(3), r.int(3)
            frag = r.take(flen)
            if kind == HT_CH:
                # Stateless until the cookie is good (4.2.1): every ClientHello is read; the one of flight 2 again
                # means flight 2 was lost (4.2.4).
                if off != 0 or flen != length:
                    self.problems.append("a ClientHello in fragments")
                    continue
                if self.state in ("flight2", "rwait"):
                    if msg_seq == self.accepted_seq:
                        self.resend_last()
                    continue
                if self.state != "hello":
                    continue
                whole = u8(kind) + u24(length) + u16(msg_seq) + u24(0) + u24(length) + frag
                self.hello_sizes.append(len(whole) + 13 + len(self.cid_agreed))
                self.next_receive_seq = msg_seq + 1
                self.on_client_hello(rec["seq"], msg_seq, frag, whole)
                continue
            if kind == HT_FIN and self.state == "open":
                self.on_handshake_message(rec, kind, msg_seq, b"", b"")
                continue
            if msg_seq < self.next_receive_seq:
                continue  # 4.2.2: "If the sequence number is less than next_receive_seq, the message MUST be discarded."
            f = self.fragments.setdefault(msg_seq, {"kind": kind, "length": length, "data": bytearray(length), "have": set()})
            f["data"][off:off + flen] = frag
            f["have"].update(range(off, off + flen))
            while self.next_receive_seq in self.fragments:
                s = self.next_receive_seq
                g = self.fragments[s]
                if len(g["have"]) != g["length"]:
                    break
                del self.fragments[s]
                body = bytes(g["data"])
                whole = u8(g["kind"]) + u24(len(body)) + u16(s) + u24(0) + u24(len(body)) + body
                self.next_receive_seq = s + 1
                self.on_handshake_message(rec, g["kind"], s, body, whole)

    def datagram(self, data, peer):
        if self.peer is None:
            self.peer = peer
        for rec in records_of(data, len(self.cid_agreed)):
            if rec["version"] != DTLS12 and not (rec["type"] == CT_HS and rec["epoch"] == 0):
                self.problems.append("record version %04x" % rec["version"])
            if rec["epoch"] not in (0, 1) or rec["seq"] in self.seen[rec["epoch"]]:
                continue  # RFC 6347 4.1.2.6: a replay is dropped
            self.seen[rec["epoch"]].add(rec["seq"])
            kind, body = rec["type"], rec["body"]
            if rec["epoch"] == 1:
                if self.keys is None:
                    continue
                if kind == CT_CID:
                    self.cid_records += 1
                if self.cid_agreed and kind != CT_CID:
                    self.problems.append("a protected record without the CID agreed (RFC 9146 3 MUST)")
                if kind == CT_CID and rec["cid"] != self.cid_agreed:
                    continue
                got = self.unprotect(rec)
                if got is None:
                    self.log.append("record dropped (no MAC)")
                    continue
                kind, body = got
            elif kind == CT_CID:
                continue
            if kind == CT_HS:
                try:
                    self.handshake_records(rec, body)
                except ValueError as e:
                    self.problems.append("handshake not read: %s" % e)
            elif kind == CT_CCS:
                if body != b"\x01":
                    self.problems.append("ChangeCipherSpec %s" % body.hex())
                if self.state == "cke":
                    self.state = "ccs"
                elif self.state == "rwait":
                    self.state = "rccs"
            elif kind == CT_ALERT:
                self.alert = body
                self.log.append("alert %s" % body.hex())
                if body[:1] == b"\x02" or body == b"\x01\x00":
                    if body == b"\x01\x00" and self.open:
                        self.send(self.record(CT_ALERT, b"\x01\x00", 1))
                    self.closed = True
            elif kind == CT_APP:
                if not self.open:
                    self.problems.append("application data before the handshake ended")
                    continue
                self.app_in.append(body)
                if self.o["forged"]:
                    # A record of epoch 1 whose tag is wrong (RFC 6347 4.1.2.7: dropped; 4.1.2.6: the window unchanged).
                    seq = self.seq_out[1]
                    self.seq_out[1] = seq + 1
                    self.send(u8(CT_APP) + u16(DTLS12) + u16(1) + u48(seq) + u16(8 + 20 + 16) + u16(1) + u48(seq) +
                              os.urandom(36))
                if self.o["app"] is not None:
                    for answer in self.o["app"](self, body):
                        self.send(self.record(CT_APP, answer, 1))

    first_hello = None

    def serve(self, timeout=10.0, until=None):
        """Datagrams until the association closes, `until(self)` holds, or nothing comes for `timeout` seconds."""
        self.sock.settimeout(timeout)
        while not self.closed and not (until and until(self)):
            try:
                data, peer = self.sock.recvfrom(65535)
            except socket.timeout:
                self.log.append("idle")
                return
            self.datagram(data, peer)


def make_socket():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    return s


if __name__ == "__main__":
    print(__doc__)
