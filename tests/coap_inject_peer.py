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

"""The injecting eIM's CoAP client (A404 ipaInjectCoaps; SGP.32 v1.3 clauses 3.1.1.2, 5.14.4, 6.2), written from RFC 7252,
RFC 7959 and RFC 9175 on tests/coap_peer.py's message codec (Python, none of it the card's): the application of a
tests/dtls_peer.py server on the association the IPAe opened as the DTLS client. Once the handshake is done it sends its
requests one after the other, each a POST to /gsma/rsp2/asn1 with X-Admin-Protocol 01 03 00 and a TransferEimPackageRequest
(or what a case puts in its place), and holds every message of the IPAe's CoAP server to the documents:

  RFC 7252 3, 4.2, 5.2   the header; a piggybacked response in an ACK of the request's Message ID, or an empty ACK and a
                         Confirmable response with the request's token, acknowledged here
  SGP.32 6.2             X-Admin-Protocol 2056 = 01 03 00 on every response; Content-Format absent or 42
  RFC 9175 2.3           a 4.01 with an Echo: the request again with that Echo
  RFC 7959 2.3-2.5, 3.3  Block1 with a Request-Tag on every block, 2.31 Continue taken at the size it asks; Block2 phases
                         without payload until M is clear; Size2 on the first block
"""
from __future__ import annotations

import os

import coap_peer
from coap_peer import ACK, BLOCK1, BLOCK2, CON, CONTENT_FORMAT, ECHO, NON, REQUEST_TAG, RST, SIZE2, URI_HOST, URI_PATH, X_ADMIN, code

ADMIN = bytes([0x01, 0x03, 0x00])


class CoapClient:
    """Called with each record's octets (dtls_peer's app), returns the records to send. `requests`: (method code, body)."""

    def __init__(self, requests: list[tuple[int, bytes]], host: str, block1_szx: int | None = None, block2_szx: int | None = None):
        self.requests = list(requests)
        self.host = host
        self.block1_szx, self.block2_szx = block1_szx, block2_szx
        self.problems: list[str] = []
        self.log: list[str] = []
        self.responses: list[tuple[int, bytes]] = []  # (code, whole body) per request
        self.mid = int.from_bytes(os.urandom(2), "big")
        self.echo = None
        self.index = -1
        self.started = False
        self.separate = 0
        self.echoes = 0
        self.blocks_out = 0
        self.blocks_in = 0
        self.lowered = False
        self.seen_con: dict[int, bytes] = {}
        self.hints: dict[int, tuple] = {}  # a refusal's Block1 (RFC 7959 2.9.3) by the request's index
        self.prepare = None  # index -> (method, body), for a request written once the earlier responses are in

    @property
    def done(self) -> bool:
        return self.started and self.index >= len(self.requests)

    def problem(self, text: str) -> None:
        self.problems.append(text)

    # ---- the requests ----------------------------------------------------------------------------------------------

    def next_mid(self) -> int:
        self.mid = (self.mid + 1) & 0xFFFF
        return self.mid

    def start(self) -> list[bytes]:
        """The first request, once the DTLS handshake is done."""
        self.started = True
        return self.begin_next()

    def begin_next(self) -> list[bytes]:
        self.index += 1
        if self.index >= len(self.requests):
            return []
        self.token = os.urandom(4)
        self.tag = os.urandom(2)
        item = self.requests[self.index]
        if item is None and self.prepare is not None:
            item = self.prepare(self.index)
        self.method, self.body = item
        self.szx = self.block1_szx
        self.sent = 0
        self.got = b""
        self.size2 = None
        return [self.request()]

    def request(self, block2: int | None = None) -> bytes:
        """The operation's next message: its whole body, or the next Block1 block, or (block2) the Block2 block asked."""
        options = [(URI_HOST, self.host.encode()), (URI_PATH, b"gsma"), (URI_PATH, b"rsp2"), (URI_PATH, b"asn1"), (X_ADMIN, ADMIN)]
        if self.echo is not None:
            options.append((ECHO, self.echo))
        payload = b""
        if block2 is not None:
            options.append((BLOCK2, coap_peer.uint((block2 << 4) | self.szx2)))
        elif self.szx is not None and len(self.body) > (16 << self.szx):
            size = 16 << self.szx
            num = self.sent // size
            payload = self.body[self.sent:self.sent + size]
            more = self.sent + len(payload) < len(self.body)
            options += [(BLOCK1, coap_peer.uint((num << 4) | (8 if more else 0) | self.szx)), (REQUEST_TAG, self.tag)]
            self.blocks_out += 1
        else:
            payload = self.body
        if block2 is None and self.block2_szx is not None:
            options.append((BLOCK2, coap_peer.uint(self.block2_szx)))
        self.last = coap_peer.encode(CON, self.method, self.next_mid(), self.token, options, payload)
        self.last_payload = len(payload)
        return self.last

    # ---- what the IPAe's server sends ------------------------------------------------------------------------------

    def __call__(self, dtls, data: bytes) -> list[bytes]:
        try:
            m = coap_peer.parse(data)
        except ValueError as error:
            self.problem(f"a message of the IPA not CoAP: {error}: {data.hex()}")
            return []
        out = []
        if m["type"] == RST:
            self.problem(f"a Reset from the IPA for Message ID {m['mid']:04X}")
            return []
        if m["type"] == CON:
            # A separate response (RFC 7252 5.2.2): acknowledged with an empty ACK; again if it comes again (4.5).
            out.append(coap_peer.encode(ACK, 0, m["mid"], b"", []))
            if m["mid"] in self.seen_con:
                return out
            self.seen_con[m["mid"]] = data
            self.separate += 1
        elif m["type"] == ACK and m["code"] == 0:
            if m["mid"] != self.mid:
                self.problem(f"an empty ACK of Message ID {m['mid']:04X}, the request's is {self.mid:04X}")
            self.log.append("empty ACK")
            return []
        elif m["type"] == ACK:
            if m["mid"] != self.mid:
                self.problem(f"a piggybacked response of Message ID {m['mid']:04X}, the request's is {self.mid:04X}")
                return []
        elif m["type"] == NON:
            self.problem("a Non-confirmable response to a Confirmable request")
        if m["code"] >> 5 not in (2, 4, 5):
            self.problem(f"a message of code {m['code'] >> 5}.{m['code'] & 31:02d} from the IPA")
            return out
        if m["token"] != self.token:
            self.problem(f"a response with token {m['token'].hex()}, the request's is {self.token.hex()}")
            return out
        opts = {}
        for number, value in m["options"]:
            opts.setdefault(number, []).append(value)
        if opts.get(X_ADMIN) != [ADMIN]:
            self.problem(f"X-Admin-Protocol {opts.get(X_ADMIN)} (SGP.32 v1.3 clause 6.2: 01 03 00, once)")
        if CONTENT_FORMAT in opts and opts[CONTENT_FORMAT] != [coap_peer.uint(42)]:
            self.problem(f"Content-Format {opts[CONTENT_FORMAT]}")
        c = m["code"]
        if c == code(4, 1) and ECHO in opts:
            # RFC 9175 2.3: the request again with the server's Echo, the operation from its start.
            self.echo = opts[ECHO][0]
            self.echoes += 1
            self.sent = 0
            out.append(self.request())
            return out
        if c == code(2, 31):
            if BLOCK1 not in opts:
                self.problem("2.31 Continue without Block1")
                return out
            num, more, szx = coap_peer.block(opts[BLOCK1][0])
            if not more or num != self.sent // (16 << self.szx):
                self.problem(f"2.31 with Block1 {num}/{more}/{szx} for block {self.sent // (16 << self.szx)}")
            self.sent += self.last_payload
            if szx < self.szx:
                # RFC 7959 2.5: the size the server asks from the next block on.
                self.lowered = True
                self.szx = szx
            out.append(self.request())
            return out
        if BLOCK1 in opts and self.szx is not None and len(self.body) > (16 << self.szx):
            num, more, _szx = coap_peer.block(opts[BLOCK1][0])
            if more:
                self.problem("the final response's Block1 with M set (RFC 7959 2.3)")
        if BLOCK2 in opts:
            num, more, szx = coap_peer.block(opts[BLOCK2][0])
            if num == 0:
                self.size2 = int.from_bytes(opts[SIZE2][0], "big") if SIZE2 in opts else None
                if self.size2 is None:
                    self.problem("the first Block2 block without Size2")
            if num * (16 << szx) != len(self.got):
                self.problem(f"Block2 {num} of size {16 << szx} after {len(self.got)} octets")
            self.got += m["payload"]
            self.blocks_in += 1
            if more:
                if len(m["payload"]) != 16 << szx:
                    self.problem(f"a Block2 block with M of {len(m['payload'])} octets")
                self.szx2 = szx
                out.append(self.request(block2=num + 1))
                return out
            if self.size2 is not None and self.size2 != len(self.got):
                self.problem(f"Size2 {self.size2}, {len(self.got)} octets came")
        else:
            self.got += m["payload"]
        if BLOCK1 in opts and c >> 5 == 4:
            self.hints[len(self.responses)] = coap_peer.block(opts[BLOCK1][0])
        self.responses.append((c, self.got))
        self.log.append(f"{c >> 5}.{c & 31:02d} {len(self.got)}")
        out += self.begin_next()
        return out
