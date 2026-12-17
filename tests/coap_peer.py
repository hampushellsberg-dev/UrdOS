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

"""A CoAP server for ESipa over CoAP (SGP.32 v1.3 clause 6.2), written from RFC 7252, RFC
7959 and RFC 9175 with the standard library alone, behind tests/dtls_peer.py: each
application record of the DTLS session is one message (RFC 7252 9.1). It holds every request
of the IPAe's CoAP client (core/src/coap.c) to the documents and answers as a test asks:

  RFC 7252 3, 3.1   the header (Ver 1, TKL 0-8), options in order with their delta and length forms, the payload marker
  RFC 7252 4.2      a Confirmable request acknowledged; 4.5 a duplicate (same Message ID) answered with the same response
  RFC 7252 5.2      a piggybacked response, or (separate=True) an empty ACK, then a Confirmable response whose ACK is awaited
  SGP.32 6.2        POST; Uri-Path gsma / rsp2 / asn1, no Uri-Query; Uri-Host for a name; Uri-Port when not 5684;
                    X-Admin-Protocol 2056 = 01 03 00 once; no Content-Format (SHOULD) and if present 42; block-wise with
                    Request-Tag on every message of the operation
  RFC 7959 2.3-2.5  Block1 collected with 2.31 Continue (optionally asking a smaller size), the final response with Block2
                    of the size the client asked or smaller, the Block2 phase without payload
  RFC 9175 2.3      (echo=True) a request without the server's fresh Echo gets 4.01 with an Echo; one with it is processed
"""
from __future__ import annotations

import os
import struct

URI_HOST, URI_PORT, URI_PATH, CONTENT_FORMAT, BLOCK2, BLOCK1, SIZE2, SIZE1, ECHO, REQUEST_TAG, X_ADMIN = \
    3, 7, 11, 12, 23, 27, 28, 60, 252, 292, 2056
KNOWN = {URI_HOST, URI_PORT, URI_PATH, CONTENT_FORMAT, BLOCK2, BLOCK1, SIZE1, ECHO, REQUEST_TAG, X_ADMIN}
CON, NON, ACK, RST = 0, 1, 2, 3


def code(c, dd):
    return (c << 5) | dd


def parse(data: bytes):
    """RFC 7252 3 and 3.1; raises ValueError on a message format error."""
    if len(data) < 4 or data[0] >> 6 != 1:
        raise ValueError("not CoAP")
    t, tkl = (data[0] >> 4) & 3, data[0] & 15
    if tkl > 8:
        raise ValueError("TKL")
    c, mid = data[1], struct.unpack(">H", data[2:4])[0]
    token = data[4:4 + tkl]
    if len(token) != tkl:
        raise ValueError("token")
    at, number, options, payload = 4 + tkl, 0, [], b""
    while at < len(data):
        b = data[at]
        at += 1
        if b == 0xFF:
            payload = data[at:]
            if not payload:
                raise ValueError("marker without payload")
            break
        d, ln = b >> 4, b & 15
        if d == 15 or ln == 15:
            raise ValueError("nibble 15")
        for which in ("d", "l"):
            v = d if which == "d" else ln
            if v == 13:
                v = 13 + data[at]
                at += 1
            elif v == 14:
                v = 269 + struct.unpack(">H", data[at:at + 2])[0]
                at += 2
            if which == "d":
                d = v
            else:
                ln = v
        number += d
        value = data[at:at + ln]
        if len(value) != ln:
            raise ValueError("option past the end")
        at += ln
        options.append((number, value))
    return {"type": t, "code": c, "mid": mid, "token": token, "options": options, "payload": payload}


def uint(v: int) -> bytes:
    n = (v.bit_length() + 7) // 8
    return v.to_bytes(n, "big") if n else b""


def encode(t, c, mid, token, options, payload=b""):
    out = bytes([0x40 | (t << 4) | len(token), c]) + struct.pack(">H", mid) + token
    prev = 0
    for number, value in sorted(options, key=lambda o: o[0]):
        d, ln = number - prev, len(value)
        prev = number

        def nib(v):
            if v < 13:
                return v, b""
            if v < 269:
                return 13, bytes([v - 13])
            return 14, struct.pack(">H", v - 269)
        dn, de = nib(d)
        lnn, le = nib(ln)
        out += bytes([(dn << 4) | lnn]) + de + le + value
    if payload:
        out += b"\xff" + payload
    return out


def block(value: bytes):
    v = int.from_bytes(value, "big")
    return v >> 4, bool(v & 8), v & 7


class CoapServer:
    """The application of a DtlsServer: called with each record's octets, returns the records to send back."""

    def __init__(self, handler, host="eim.example.test", port=None, echo=False, separate=False, block1_szx=None,
                 block2_szx=6, drop_first=0, lose_ack=False):
        self.handler, self.host, self.port = handler, host, port
        self.echo, self.separate, self.block1_szx, self.block2_szx = echo, separate, block1_szx, block2_szx
        self.drop_first, self.lose_ack = drop_first, lose_ack
        self.problems: list[str] = []
        self.log: list[str] = []
        self.seen: dict[int, list[bytes]] = {}
        self.echo_value = os.urandom(8)
        self.echo_ok = False
        self.body = b""
        self.tag = None
        self.response = None
        self.response_tag = None
        self.next_mid = 0x5000
        self.requests = 0
        self.dropped = 0
        self.exchanges = 0
        self.con_out = None
        self.acks_in = 0

    def problem(self, text):
        self.problems.append(text)

    def check_request(self, m):
        opts = m["options"]
        names = [n for n, _ in opts]
        path = [v for n, v in opts if n == URI_PATH]
        if m["type"] != CON or m["code"] != code(0, 2):
            self.problem("not a Confirmable POST: %d %d" % (m["type"], m["code"]))
        if path != [b"gsma", b"rsp2", b"asn1"]:
            self.problem("Uri-Path %s (SGP.32 6.1.1 /gsma/rsp2/asn1)" % path)
        hosts = [v for n, v in opts if n == URI_HOST]
        if hosts != [self.host.encode()]:
            self.problem("Uri-Host %s" % hosts)
        ports = [int.from_bytes(v, "big") for n, v in opts if n == URI_PORT]
        if ports != ([self.port] if self.port not in (None, 5684) else []):
            self.problem("Uri-Port %s for port %s (SGP.32 6.2: only for a nonstandard port)" % (ports, self.port))
        admin = [v for n, v in opts if n == X_ADMIN]
        if admin != [b"\x01\x03\x00"]:
            self.problem("X-Admin-Protocol %s (SGP.32 6.2: 2056 = 01 03 00, once)" % admin)
        if CONTENT_FORMAT in names:
            self.problem("Content-Format sent (SGP.32 6.2: SHOULD be omitted)")
        if 15 in names:
            self.problem("Uri-Query (SGP.32 6.2: not used)")
        for n in names:
            if n not in KNOWN:
                self.problem("an option the binding has not: %d" % n)
        for n in (BLOCK1, BLOCK2, ECHO, X_ADMIN, URI_HOST, URI_PORT):
            if names.count(n) > 1:
                self.problem("option %d repeated" % n)

    def reply(self, m, c, options=(), payload=b""):
        """Piggybacked in the ACK, or (separate) an empty ACK and a Confirmable response."""
        if self.separate:
            self.next_mid += 1
            self.con_out = encode(CON, c, self.next_mid, m["token"], list(options), payload)
            out = [encode(ACK, 0, m["mid"], b"", []), self.con_out]
            if self.lose_ack and self.exchanges == 0:
                out = [self.con_out]
            return out
        return [encode(ACK, c, m["mid"], m["token"], list(options), payload)]

    def __call__(self, dtls, data):
        try:
            m = parse(data)
        except ValueError as e:
            self.problem("a message format error from the client: %s" % e)
            return []
        if m["type"] == ACK and m["code"] == 0:
            self.acks_in += 1
            return []
        if m["type"] == RST:
            self.problem("a Reset from the client")
            return []
        if m["mid"] in self.seen:
            # RFC 7252 4.5: a duplicate Confirmable answered as before.
            self.log.append("duplicate %04x" % m["mid"])
            return self.seen[m["mid"]]
        if self.dropped < self.drop_first:
            self.dropped += 1
            self.log.append("request %04x dropped" % m["mid"])
            return []
        self.requests += 1
        self.check_request(m)
        out = self.handle(m)
        self.seen[m["mid"]] = out
        return out

    def handle(self, m):
        opts = dict()
        for n, v in m["options"]:
            opts.setdefault(n, v)
        if self.echo and not self.echo_ok:
            if opts.get(ECHO) != self.echo_value:
                self.log.append("4.01 with Echo")
                return self.reply(m, code(4, 1), [(ECHO, self.echo_value)])
            self.echo_ok = True
        tag = opts.get(REQUEST_TAG)
        if BLOCK2 in opts and block(opts[BLOCK2])[0] > 0:
            # RFC 7959 2.4: a later block of the response; RFC 9175 3.4: the Request-Tag of the Block1 phase kept.
            num, _, szx = block(opts[BLOCK2])
            if m["payload"]:
                self.problem("payload in a Block2 request (RFC 7959 Figure 10)")
            if tag != self.response_tag:
                self.problem("Block2 request without the Request-Tag of its operation (RFC 9175 3.4)")
            if self.response is None:
                return self.reply(m, code(4, 8))
            return self.block2(m, num, szx)
        if BLOCK1 in opts:
            num, more, szx = block(opts[BLOCK1])
            size = 1 << (szx + 4)
            if tag is None:
                self.problem("Block1 without Request-Tag (SGP.32 6.2 SHALL)")
            if num == 0:
                self.body, self.tag = b"", tag
            elif tag != self.tag:
                self.problem("Request-Tag changed within the operation")
            if num * size != len(self.body):
                self.problem("Block1 %d of %d out of sequence at %d" % (num, size, len(self.body)))
                return self.reply(m, code(4, 8))
            if more and len(m["payload"]) != size:
                self.problem("Block1 with M and %d octets for %d" % (len(m["payload"]), size))
            self.body += m["payload"]
            if more:
                answer_szx = szx if self.block1_szx is None else min(szx, self.block1_szx)
                return self.reply(m, code(2, 31), [(BLOCK1, uint((num << 4) | 8 | answer_szx))])
            control = [(BLOCK1, uint((num << 4) | szx))]
        else:
            self.body, self.tag = m["payload"], tag
            control = []
        # The request is whole: the ESipa answer; Block2 when it does not fit the size asked (RFC 7959 2.4).
        self.exchanges += 1
        status, self.response = self.handler(self.body)
        self.response_tag = self.tag
        asked = block(opts[BLOCK2])[2] if BLOCK2 in opts else 6
        szx = min(asked, self.block2_szx)
        if len(self.response) > (1 << (szx + 4)):
            return self.block2(m, 0, szx, control, status)
        return self.reply(m, status, control, self.response)

    def block2(self, m, num, szx, control=(), status=code(2, 4)):
        size = 1 << (szx + 4)
        part = self.response[num * size:(num + 1) * size]
        more = (num + 1) * size < len(self.response)
        opts = list(control) + [(BLOCK2, uint((num << 4) | (8 if more else 0) | szx))]
        if num == 0:
            opts.append((SIZE2, uint(len(self.response))))
        return self.reply(m, status, opts, part)
