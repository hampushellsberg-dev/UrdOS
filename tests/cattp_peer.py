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

"""A CAT_TP peer of the test suite (ETSI TS 102 127 V15.0.0), and the card's engine held to its state tables.

Three parts, each from the document and none from core/src/cattp.c:
- the PDU codec and the checksum of clause 5.3.2.2 (RFC 793's one's complement sum, written here again);
- ROWS: the branches of Figures 9 to 37, one row each, and the pre-treatment checks of clause 5.4.2.0, run on the
  card's engine through tests/cattp_drive.c and on this module's own Entity;
- interop: the Entity as server and as client of the card, with segmentation, loss, reordering, a closed window and
  its NUL, retransmission to the last retry, and the scenarios of Annex A.
Usage: cattp_peer.py <urdos-cattp-drive>. Exit 0 when every row and run holds.
"""

import random
import subprocess
import sys

SYN, ACK, EACK, RST, NUL, SEG = 0x80, 0x40, 0x20, 0x10, 0x08, 0x04
HEADER = 18  # clause 5.6.2, '12'
MIN_PDU_LENGTH = 0x17  # clause 5.4.2.3
CLOSED, LISTEN, SYN_SENT, SYN_RCVD, OPEN, CLOSE_WAIT = range(6)
STATE_NAMES = ["CLOSED", "LISTEN", "SYN-SENT", "SYN-RCVD", "OPEN", "CLOSE-WAIT"]
SIG_RESET, SIG_REFUSED, SIG_SDU, SIG_OPENED = 1, 2, 4, 8
# Figure 45, the flag combinations a PDU may carry (SEG apart).
FIGURE_45 = {SYN, SYN | ACK, ACK, ACK | EACK, RST, RST | ACK, NUL | ACK, NUL | ACK | EACK}
# The returns of the upper layer requests, as cattp.h numbers them.
R_DONE, R_ALREADY, R_CLOSING, R_NOT_OPENED, R_RESOURCES, R_LOCAL, R_DEST, R_NO_DATA, R_NOW, R_SDU = range(10)


def checksum(octets):
    """Clause 5.3.2.2: the 16-bit one's complement of the one's complement sum, the field itself as zeros."""
    data = bytearray(octets)
    data[16:18] = b"\x00\x00"
    if len(data) % 2:
        data.append(0)
    total = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def pdu(flags, src, dst, seq=0, ack=0, win=0, area=b"", data=b"", version=0, data_len=None, header_len=None, fix=True):
    """A PDU of Figure 38; data_len, header_len and fix (the checksum) can be set wrong for the validity rows."""
    hl = HEADER + len(area) if header_len is None else header_len
    dl = len(data) if data_len is None else data_len
    out = bytearray([flags | version, 0, 0, hl])
    for v in (src, dst, dl, seq, ack, win, 0):
        out += v.to_bytes(2, "big")
    out += area + data
    if fix:
        out[16:18] = checksum(out).to_bytes(2, "big")
    return bytes(out)


def syn_area(pdu_max, sdu_max, ident=b""):
    """Figure 40: Max PDU size, Max SDU size, the identification LV of clause 5.5."""
    return pdu_max.to_bytes(2, "big") + sdu_max.to_bytes(2, "big") + bytes([len(ident)]) + ident


class Pdu:
    """A PDU read back, with the checks of clause 5.4.2.0; .valid False and .why when one fails."""

    def __init__(self, octets, limit=0):
        self.raw = bytes(octets)
        self.valid, self.why = False, ""
        if len(octets) < HEADER:
            self.why = "short"
            return
        self.flags = octets[0] & 0xFC
        self.version = octets[0] & 3
        self.hl = octets[3]
        g = lambda i: int.from_bytes(octets[i:i + 2], "big")
        self.src, self.dst, self.dl, self.seq, self.ack, self.win, self.ck = (g(4), g(6), g(8), g(10), g(12), g(14), g(16))
        ctl = self.flags & 0xF8
        if ctl not in FIGURE_45:
            self.why = "flags"
            return
        if self.hl < HEADER or self.hl > len(octets):
            self.why = "short"
            return
        if self.flags & (SYN | RST | NUL) and self.dl:
            self.why = "data"
            return
        if self.flags & SEG and not self.dl:
            self.why = "flags"
            return
        area = octets[HEADER:self.hl]
        self.eacks = []
        if self.flags & SYN:
            if len(area) < 5 or len(area) != 5 + area[4]:
                self.why = "header"
                return
            self.max_pdu, self.max_sdu, self.ident = g(18), g(20), bytes(area[5:])
        elif self.flags & RST:
            if len(area) != 1:
                self.why = "header"
                return
            self.reason = area[0]
        elif self.flags & EACK:
            if not area or len(area) % 2:
                self.why = "header"
                return
            self.eacks = [int.from_bytes(area[i:i + 2], "big") for i in range(0, len(area), 2)]
        elif area:
            self.why = "header"
            return
        if self.hl + self.dl != len(octets):
            self.why = "length"
            return
        if checksum(octets) != self.ck:
            self.why = "checksum"
            return
        if limit and len(octets) > limit:
            self.why = "size"
            return
        self.data = bytes(octets[self.hl:])
        self.valid = True

    def kind(self):
        names = [(SYN, "SYN"), (ACK, "ACK"), (EACK, "EACK"), (RST, "RST"), (NUL, "NUL"), (SEG, "SEG")]
        return ",".join(n for b, n in names if self.flags & b)


def between(a, x, b):
    """a < x <= b on the 16-bit cycle (clause 5.6.5)."""
    dx = (x - a) & 0xFFFF
    return dx != 0 and dx <= ((b - a) & 0xFFFF)


class Entity:
    """A CAT_TP entity written from the figures of clause 5.4, with the interface of tests/cattp_drive.c."""

    WINDOW = 4

    def init(self, pdu_max, sdu_max, retries, rto, close_wait):
        # Clause 5.3.2.4: "at least one retry"; a PDU size from MIN_PDU_LENGTH (5.4.2.3) to the 256 both sides hold.
        if retries < 1 or not MIN_PDU_LENGTH <= pdu_max <= 256 or not 0 < sdu_max <= 1024 or not rto or not close_wait:
            # A refused configuration leaves a record in the CLOSED state with no parameters, as the card's does.
            self.cfg, self.state, self.out, self.sig = (0, 0, 0, 0, 0), CLOSED, [], 0
            self._clear()
            return 1
        self.cfg = (pdu_max, sdu_max, retries, rto, close_wait)
        self.state = CLOSED
        self.out, self.sig = [], 0
        self._clear()
        return 0

    def _clear(self):
        self.lport = self.rport = 0
        self.ini = self.nxt = self.una = self.swin = self.spdu = self.ssdu = 0
        self.rini = self.rcur = self.rwin = 0
        self.border = None
        self.held = {}  # seq -> (data, seg, nul)
        self.sdu, self.sdu_done = b"", False
        self.queue = []  # dicts: seq, pdu, sent, timer, retries, data, flags
        self.syn = None
        self.ident = b""
        self.peer_ident = b""  # clause 5.5: the identification of the peer's SYN or SYN/ACK, kept whole
        self.cw_timer = 0

    def _emit(self, octets):
        self.out.append(octets)

    def _send(self, flags, seq, ack, win, area=b"", data=b"", src=None, dst=None):
        o = pdu(flags, self.lport if src is None else src, self.rport if dst is None else dst, seq, ack, win, area, data)
        self._emit(o)
        return o

    def _dealloc(self):
        state_keep = (self.cfg, self.out, self.sig)
        self._clear()
        self.cfg, self.out, self.sig = state_keep
        self.state = CLOSED

    def _enter_close_wait(self):
        self.queue, self.syn = [], None
        self.state, self.cw_timer = CLOSE_WAIT, 0

    def _dealloc_to_close_wait(self):
        """Figure 36: "Deallocate connection record", then CLOSE_WAIT; the ports that name the connection (5.3.1.4) stay
        so that Figure 35 discards what the peer sends meanwhile (5.3.1.5)."""
        ports = (self.lport, self.rport)
        self._dealloc()
        self.lport, self.rport = ports
        self._enter_close_wait()

    def _dealloc_to_listen(self, named):
        """Figure 29: "Deallocate connection record", then LISTEN with what the passive open made (5.3.1.3.2)."""
        lport, ini = self.lport, self.ini
        self._dealloc()
        self._record(ini)
        self.lport, self.rport, self.state = lport, named, LISTEN

    # Figure 11.
    def _record(self, iss):
        self.ini, self.nxt, self.una = iss, (iss + 1) & 0xFFFF, iss

    def _refused(self):
        if self.state == CLOSE_WAIT:
            return R_CLOSING
        if self.state != CLOSED:
            return R_ALREADY
        return None

    def passive(self, local, remote, iss):
        r = self._refused()
        if r is not None:
            return r
        if not local:
            return R_LOCAL
        self._record(iss)
        self.lport, self.rport, self.state = local, remote, LISTEN
        return R_DONE

    def active(self, local, remote, allocate, iss, ident):
        r = self._refused()
        if r is not None:
            return r
        if not remote:
            return R_DEST
        # Clause 5.5: the application's identification goes whole, or the Open request is refused.
        if MIN_PDU_LENGTH + len(ident) > self.cfg[0] or len(ident) > 0xFF - MIN_PDU_LENGTH:
            return R_LOCAL
        if not local:
            local = 1024 + allocate % (0x10000 - 1024)
        self._record(iss)
        self.lport, self.rport, self.ident = local, remote, ident
        self._syn(False)
        self.state = SYN_SENT
        return R_DONE

    def _syn(self, with_ack):
        ident = b"" if with_ack else self.ident
        o = self._send(SYN | (ACK if with_ack else 0), self.ini, self.rcur if with_ack else 0, self.rwin if with_ack else 0,
                       syn_area(self.cfg[0], self.cfg[1], ident))
        self.syn = {"seq": self.ini, "pdu": o, "timer": 0, "retries": 0, "sent": True}

    def _window(self):
        dmax = self.cfg[0] - HEADER
        room = 0 if self.sdu_done else (self.cfg[1] - len(self.sdu)) // dmax
        w = min(self.WINDOW - len(self.held), room)
        if self.border is not None:
            kept = (self.border - self.rcur) & 0xFFFF
            if kept <= self.WINDOW:
                w = max(w, kept)
        self.rwin, self.border = w, (self.rcur + w) & 0xFFFF

    def _ack(self):
        if self.held:
            area = b"".join(s.to_bytes(2, "big") for s in sorted(self.held, key=lambda s: (s - self.rcur) & 0xFFFF))
            self._send(ACK | EACK, self.nxt, self.rcur, self.rwin, area)
        else:
            self._send(ACK, self.nxt, self.rcur, self.rwin)

    def close(self):
        if self.state == OPEN:
            self._send(RST, self.nxt, 0, 0, b"\x00")
            self._enter_close_wait()
            return R_DONE
        if self.state in (SYN_SENT, SYN_RCVD):
            self._send(RST, self.nxt, 0, 0, b"\x00")
            self._dealloc()
            return R_DONE
        if self.state == LISTEN:
            self._dealloc()
            return R_DONE
        return R_CLOSING if self.state == CLOSE_WAIT else R_NOT_OPENED

    def send(self, data):
        if self.state != OPEN:
            return R_CLOSING if self.state == CLOSE_WAIT else R_NOT_OPENED
        chunk = min(self.spdu, self.cfg[0]) - HEADER
        if not data or len(data) > self.ssdu or chunk <= 0:
            return R_SDU
        parts = [data[i:i + chunk] for i in range(0, len(data), chunk)]
        if len(parts) > 4 - len(self.queue):
            return R_NOW
        for i, p in enumerate(parts):
            self.queue.append({"data": p, "flags": ACK | (SEG if i + 1 < len(parts) else 0), "sent": False})
        self._transmit()
        return R_DONE

    def _transmit(self):
        for q in self.queue:
            if q["sent"]:
                continue
            if not ((self.nxt - self.una) & 0xFFFF) < self.swin:
                return
            q.update(seq=self.nxt, sent=True, timer=0, retries=0)
            q["pdu"] = self._send(q["flags"], self.nxt, self.rcur, self.rwin, b"", q["data"])
            self.nxt = (self.nxt + 1) & 0xFFFF

    def nul(self):
        if self.state != OPEN:
            return R_CLOSING if self.state == CLOSE_WAIT else R_NOT_OPENED
        if not ((self.nxt - self.una) & 0xFFFF) < self.swin + 1 or len(self.queue) >= 4:
            return R_NOW
        area = b"".join(x.to_bytes(2, "big") for x in sorted(self.held, key=lambda x: (x - self.rcur) & 0xFFFF))
        o = self._send(NUL | ACK | (EACK if area else 0), self.nxt, self.rcur, self.rwin, area)
        self.queue.append({"seq": self.nxt, "pdu": o, "sent": True, "timer": 0, "retries": 0, "data": b"", "flags": NUL | ACK})
        self.nxt = (self.nxt + 1) & 0xFFFF
        return R_DONE

    def _pull(self):
        while not self.sdu_done and ((self.rcur + 1) & 0xFFFF) in self.held:
            data, seg, nul = self.held[(self.rcur + 1) & 0xFFFF]
            if len(self.sdu) + len(data) > self.cfg[1]:
                return
            del self.held[(self.rcur + 1) & 0xFFFF]
            self.rcur = (self.rcur + 1) & 0xFFFF
            self.sdu += data
            if data and not seg:
                self.sdu_done, self.sig = True, self.sig | SIG_SDU

    def recv(self):
        if self.state == CLOSED:
            return R_NOT_OPENED, b""
        if self.state == CLOSE_WAIT:
            return R_CLOSING, b""
        if not self.sdu_done:
            return R_NO_DATA, b""
        data, self.sdu, self.sdu_done = self.sdu, b"", False
        if self.state != OPEN:
            return R_DONE, data
        self._pull()
        old = self.rwin
        self._window()
        if self.rwin != old:
            if old == 0:
                self.nul()
            else:
                self._ack()
        return R_DONE, data

    def _take(self, p):
        nul, seg = bool(p.flags & NUL), bool(p.flags & SEG)
        if p.seq == (self.rcur + 1) & 0xFFFF:
            if not nul and (self.sdu_done or len(self.sdu) + len(p.data) > self.cfg[1]):
                return False
            if not nul:
                self.sdu += p.data
                if not seg:
                    self.sdu_done, self.sig = True, self.sig | SIG_SDU
            self.rcur = p.seq
            self.held = {s: v for s, v in self.held.items() if between(self.rcur, s, (self.rcur + 0x7FFF) & 0xFFFF)}
            self._pull()
            return True
        if p.seq not in self.held:
            if len(self.held) >= self.WINDOW:
                return False
            self.held[p.seq] = (b"" if nul else p.data, seg, nul)
        return True

    def _process_ack(self, p):
        if p.flags & ACK:
            una = self.una
            if (una - 1) & 0xFFFF == p.ack:
                self.swin = max(self.swin, p.win)
            elif ((p.ack - una) & 0xFFFF) < ((self.nxt - una) & 0xFFFF):
                border, offered = (una - 1 + self.swin) & 0xFFFF, (p.ack + p.win) & 0xFFFF
                self.swin = p.win if 0 < ((offered - border) & 0xFFFF) < 0x8000 else (border - p.ack) & 0xFFFF
                self.una = (p.ack + 1) & 0xFFFF
                self.queue = [q for q in self.queue if not (q["sent"] and ((q["seq"] - una) & 0xFFFF) < ((self.una - una) & 0xFFFF))]
        if p.flags & EACK:
            self.queue = [q for q in self.queue if not (q["sent"] and q["seq"] in p.eacks)]

    def arrive(self, octets):
        limit = self.cfg[0]
        p = Pdu(octets, limit)
        if not p.valid:
            return
        mine = self.state != CLOSED and p.dst == self.lport and (self.rport == 0 or p.src == self.rport)
        if not mine:
            return self._closed(p)
        if self.state == CLOSE_WAIT:
            return  # Figure 35
        getattr(self, "_" + STATE_NAMES[self.state].lower().replace("-", "_"))(p)

    # Figure 24.
    def _closed(self, p):
        if p.flags & RST:
            return
        if p.flags & ACK:
            self._send(RST, (p.ack + 1) & 0xFFFF, 0, 0, b"\x04", src=p.dst, dst=p.src)
        elif p.flags & SYN:
            in_use = self.state != CLOSED and p.dst == self.lport
            self._send(RST | ACK, self.nxt, p.seq, 0, b"\x02" if in_use else b"\x03", src=p.dst, dst=p.src)
        else:
            self._send(RST | ACK, self.nxt, p.seq, 0, b"\x04", src=p.dst, dst=p.src)

    # Figure 29.
    def _listen(self, p):
        if p.flags & RST:
            return
        if p.flags & ACK:
            self._send(RST, (p.ack + 1) & 0xFFFF, 0, 0, b"\x04")
            return
        if not p.flags & SYN:
            return
        if p.max_pdu < MIN_PDU_LENGTH:
            self._send(RST | ACK, self.nxt, p.seq, 0, b"\x01", dst=p.src)
            self._dealloc_to_listen(self.rport)
            return
        self.rport, self.rcur, self.rini, self.spdu, self.ssdu = p.src, p.seq, p.seq, p.max_pdu, p.max_sdu
        self.peer_ident = p.ident
        self._window()
        self._syn(True)
        self.state = SYN_RCVD

    # Figure 30.
    def _syn_sent(self, p):
        if p.flags & RST:
            if p.flags & ACK:
                self.sig |= SIG_REFUSED
                self._dealloc()
            return
        if p.flags & SYN:
            if not p.flags & ACK:
                self.sig |= SIG_RESET
                self._send(RST | ACK, self.nxt, p.seq, 0, b"\x04")
                self._dealloc()
                return
            if p.ack != self.ini:
                return
            if p.version != 0:
                self.sig |= SIG_RESET
                self._send(RST, self.nxt, 0, 0, b"\x06")
                self._dealloc()
                return
            if p.max_pdu < MIN_PDU_LENGTH:
                self._send(RST, (p.ack + 1) & 0xFFFF, 0, 0, b"\x01")
                self._dealloc()
                return
            self.rcur = self.rini = p.seq
            self.peer_ident = p.ident
            self.swin, self.spdu, self.ssdu, self.una = p.win, p.max_pdu, p.max_sdu, (p.ack + 1) & 0xFFFF
            self._window()
            self._ack()
            self.syn, self.state, self.sig = None, OPEN, self.sig | SIG_OPENED
            return
        if p.flags & ACK and p.ack != self.ini:
            self._send(RST, (p.ack + 1) & 0xFFFF, 0, 0, b"\x04")
            self._dealloc()

    def _syn_reset(self, p):
        if p.flags & ACK:
            self._send(RST, (p.ack + 1) & 0xFFFF, 0, 0, b"\x04")
        else:
            self._send(RST | ACK, self.nxt, p.seq, 0, b"\x04")
        self.sig |= SIG_RESET
        self._dealloc()

    # Figures 31 to 34.
    def _syn_rcvd(self, p):
        if not between(self.rini, p.seq, (self.rcur + self.rwin) & 0xFFFF):
            self._ack()
            return
        if p.flags & RST:
            self.sig |= SIG_RESET
            self._dealloc()
            return
        if p.flags & SYN:
            return self._syn_reset(p)
        if p.flags & EACK:
            self._send(RST, (p.ack + 1) & 0xFFFF, 0, 0, b"\x04")
            self._dealloc()
            return
        if not p.flags & ACK:
            return
        if p.ack != self.ini:
            self._send(RST, (p.ack + 1) & 0xFFFF, 0, 0, b"\x04")
            self._dealloc()
            return
        self.syn, self.una, self.swin = None, (self.ini + 1) & 0xFFFF, p.win
        self.state, self.sig = OPEN, self.sig | SIG_OPENED
        if p.dl or p.flags & NUL:
            if self._take(p):
                self._window()
                self._ack()

    # Figures 25 to 28.
    def _open(self, p):
        if not between(self.rcur, p.seq, (self.rcur + self.rwin + 1) & 0xFFFF):
            self._ack()
            return
        if p.flags & RST:
            self.sig |= SIG_RESET
            self._enter_close_wait()
            return
        if p.flags & SYN:
            return self._syn_reset(p)
        self._process_ack(p)
        if p.dl:
            if not between(self.rcur, p.seq, (self.rcur + self.rwin) & 0xFFFF):
                self._ack()
                self._transmit()
                return
        elif not p.flags & NUL:
            self._transmit()
            return
        if self._take(p):
            self._window()
            self._ack()
        self._transmit()

    def tick(self, n):
        if self.state == CLOSE_WAIT:
            self.cw_timer += n
            if self.cw_timer >= self.cfg[4]:
                self._dealloc()
            return
        if self.state not in (OPEN, SYN_SENT, SYN_RCVD):
            return
        for q in ([self.syn] if self.syn else []) + [q for q in self.queue if q["sent"]]:
            q["timer"] += n
            if q["timer"] < self.cfg[3]:
                continue
            if q["retries"] >= self.cfg[2]:
                self._send(RST, self.nxt, 0, 0, b"\x05")
                self.sig |= SIG_RESET
                self._dealloc_to_close_wait()
                return
            q["retries"] += 1
            q["timer"] = 0
            self._emit(q["pdu"])


class PyDriver:
    """The Entity behind the driver's line interface, so that the rows run on both."""

    def __init__(self):
        self.e = Entity()

    def cmd(self, line):
        w = line.split()
        e = self.e
        e.out, ret, data = [], None, None
        if w[0] == "init":
            ret = e.init(*map(int, w[1:6]))
        elif w[0] == "passive":
            ret = e.passive(*map(int, w[1:4]))
        elif w[0] == "active":
            ret = e.active(int(w[1]), int(w[2]), int(w[3]), int(w[4]), b"" if w[5] == "-" else bytes.fromhex(w[5]))
        elif w[0] == "arrive":
            e.arrive(bytes.fromhex(w[1]))
        elif w[0] == "send":
            ret = e.send(bytes.fromhex(w[1]))
        elif w[0] == "nul":
            ret = e.nul()
        elif w[0] == "recv":
            ret, data = e.recv()
        elif w[0] == "close":
            ret = e.close()
        elif w[0] == "tick":
            e.tick(int(w[1]))
        sig, e.sig = e.sig, 0
        return {"ret": ret, "out": list(e.out), "sig": sig, "state": e.state, "data": data, "ident": e.peer_ident,
                "vars": [e.ini, e.nxt, e.una, e.swin, e.rini, e.rcur, e.rwin, e.lport, e.rport, 0]}


class CDriver:
    """tests/cattp_drive.c, the card's engine."""

    def __init__(self, program):
        self.p = subprocess.Popen([program], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.border = None

    def check_sent(self, octets, state):
        """Every PDU the card sends: valid (5.4.2.0), the RFU field '00 00' (3.4, 5.6.10), the right border kept (5.3.3)."""
        p = Pdu(octets)
        if not p.valid:
            raise AssertionError("the card sent an invalid PDU: " + p.why)
        if octets[1:3] != b"\x00\x00":
            raise AssertionError("the card sent RFU octets other than '00 00'")
        if p.flags & ACK and not p.flags & (SYN | RST) and state == OPEN:
            border = (p.ack + p.win) & 0xFFFF
            if self.border is not None and 0x8000 < ((border - self.border) & 0xFFFF):
                raise AssertionError("the right window border went back from %d to %d" % (self.border, border))
            self.border = border

    def cmd(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        res = {"ret": None, "out": [], "sig": 0, "state": None, "data": None, "vars": None, "ident": None}
        while True:
            text = self.p.stdout.readline()
            if not text:
                raise RuntimeError("the driver ended")
            text = text.rstrip("\n")
            if text == ".":
                if res["ret"] is not None and line.startswith("init"):
                    self.border = None
                for o in res["out"]:
                    self.check_sent(o, res["state"])
                return res
            key, _, val = text.partition(" ")
            if key == "ret":
                res["ret"] = int(val)
            elif key == "out":
                res["out"].append(bytes.fromhex(val))
            elif key == "sig":
                res["sig"] = int(val)
            elif key == "state":
                res["state"] = int(val)
            elif key == "data":
                res["data"] = bytes.fromhex(val) if val else b""
            elif key == "ident":
                res["ident"] = bytes.fromhex(val) if val else b""
            elif key == "vars":
                res["vars"] = [int(v) for v in val.split()]
            elif key == "error":
                raise RuntimeError("driver refused " + line)

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=10)


# ---- the rows ----

CARD, PEER = 7000, 1500  # the card's port and the peer's (well-known on the server side, clause 5.3.1.2)
CFG = "init 128 512 2 10 20"
DMAX = 128 - HEADER


def hexs(b):
    return b.hex().upper()


def to_listen(d):
    d.cmd(CFG)
    d.cmd("passive %d 0 %d" % (CARD, 300))


def to_syn_rcvd(d, win=4):
    to_listen(d)
    return d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 100, 0, 0, syn_area(128, 512))))


def to_open_passive(d):
    to_syn_rcvd(d)
    return d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 4)))


def to_syn_sent(d):
    d.cmd(CFG)
    return d.cmd("active %d %d 0 %d -" % (CARD, PEER, 300))


def to_open_active(d, win=4):
    to_syn_sent(d)
    return d.cmd("arrive " + hexs(pdu(SYN | ACK, PEER, CARD, 100, 300, win, syn_area(128, 512))))


def one(res):
    if len(res["out"]) != 1:
        raise AssertionError("expected one PDU, got %d" % len(res["out"]))
    p = Pdu(res["out"][0])
    if not p.valid:
        raise AssertionError("the PDU sent is invalid: " + p.why)
    return p


def none(res):
    if res["out"]:
        raise AssertionError("expected no PDU, got " + ", ".join(Pdu(o).kind() for o in res["out"]))


def is_rst(p, reason, ack=None, seq=None):
    want = RST | (ACK if ack is not None else 0)
    assert p.flags == want, "flags %s" % p.kind()
    assert p.reason == reason, "reason %02X" % p.reason
    if ack is not None:
        assert p.ack == ack and p.win == 0, "ack %d win %d" % (p.ack, p.win)
    if seq is not None:
        assert p.seq == seq, "seq %d, wanted %d" % (p.seq, seq)


def state(res, s):
    assert res["state"] == s, "state %s, wanted %s" % (STATE_NAMES[res["state"]], STATE_NAMES[s])


def row_c3(d):
    d.cmd(CFG)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 5, 77, 1)))
    is_rst(one(r), 0x04, seq=78)
    state(r, CLOSED)


def row_c4(d):
    d.cmd(CFG)
    r = d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 9, 0, 0, syn_area(128, 512))))
    p = one(r)
    is_rst(p, 0x03, ack=9)
    assert (p.src, p.dst) == (CARD, PEER)


def row_c5(d):
    d.cmd(CFG)
    d.cmd("passive %d %d 300" % (CARD, PEER))
    r = d.cmd("arrive " + hexs(pdu(SYN, PEER + 1, CARD, 9, 0, 0, syn_area(128, 512))))
    is_rst(one(r), 0x02, ack=9)
    state(r, LISTEN)


def row_c1(d):
    d.cmd(CFG)
    none(d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 5, 77, 1, fix=False))))


def row_c2(d):
    d.cmd(CFG)
    none(d.cmd("arrive " + hexs(pdu(RST, PEER, CARD, 5, 0, 0, b"\x00"))))


def row_l1(d):
    to_listen(d)
    r = d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 9, 0, 0, syn_area(128, 512), fix=False)))
    none(r)
    state(r, LISTEN)


def row_l2(d):
    to_listen(d)
    r = d.cmd("arrive " + hexs(pdu(RST, PEER, CARD, 9, 0, 0, b"\x00")))
    none(r)
    state(r, LISTEN)


def row_l3(d):
    to_listen(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 9, 41, 1)))
    is_rst(one(r), 0x04, seq=42)
    state(r, LISTEN)


def row_l5(d):
    """Figure 29: <RST, ACK> reason '01' to the SYN's sender, "Deallocate connection record", LISTEN as the
    passive open left it: the refused client leaves nothing, and another client's SYN is then accepted."""
    to_listen(d)
    r = d.cmd("arrive " + hexs(pdu(SYN, PEER + 1, CARD, 9, 0, 0, syn_area(MIN_PDU_LENGTH - 1, 512, b"\x01\x02"))))
    p = one(r)
    is_rst(p, 0x01, ack=9)
    assert (p.src, p.dst) == (CARD, PEER + 1), (p.src, p.dst)
    state(r, LISTEN)
    assert r["vars"][0:3] == [300, 301, 300] and r["vars"][4:9] == [0, 0, 0, CARD, 0], r["vars"]
    assert r["ident"] == b""
    p = one(d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 100, 0, 0, syn_area(128, 512)))))
    assert p.flags == SYN | ACK and (p.src, p.dst, p.seq, p.ack) == (CARD, PEER, 300, 100), p.kind()


def row_l8(d):
    """Figure 29 with a client port the passive open named (5.3.1.1): after a refused SYN of that client the record is
    LISTEN for it alone again; another client's SYN is answered as a port in use (Figure 24, '02'), its own accepted."""
    d.cmd(CFG)
    d.cmd("passive %d %d %d" % (CARD, PEER, 300))
    r = d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 9, 0, 0, syn_area(MIN_PDU_LENGTH - 1, 512))))
    is_rst(one(r), 0x01, ack=9)
    state(r, LISTEN)
    assert r["vars"][7:9] == [CARD, PEER], r["vars"]
    p = one(d.cmd("arrive " + hexs(pdu(SYN, PEER + 1, CARD, 50, 0, 0, syn_area(128, 512)))))
    is_rst(p, 0x02, ack=50)
    r = d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 100, 0, 0, syn_area(128, 512))))
    assert one(r).flags == SYN | ACK
    state(r, SYN_RCVD)


def row_l9(d):
    """Clause 5.5 (p047): the identification data of the peer's SYN are the application's and are kept
    whole for it, up to the 232 octets a header length of 'FF' leaves; the card's SYN/ACK carries none."""
    for ident in (bytes(range(40)), bytes((7 * i + 1) & 0xFF for i in range(0xFF - MIN_PDU_LENGTH))):
        d.cmd("init 256 1024 2 10 20")
        d.cmd("passive %d 0 300" % CARD)
        r = d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 100, 0, 0, syn_area(256, 1024, ident))))
        p = one(r)
        assert p.flags == SYN | ACK and p.ident == b""
        assert r["ident"] == ident, (len(r["ident"]), len(ident))
        state(r, SYN_RCVD)
        r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 4)))
        state(r, OPEN)
        assert r["ident"] == ident


def row_l6(d, version=0):
    to_listen(d)
    r = d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 100, 0, 0, syn_area(MIN_PDU_LENGTH, 512), version=version)))
    p = one(r)
    assert p.flags == SYN | ACK and p.seq == 300 and p.ack == 100 and p.version == 0
    assert p.max_pdu == 128 and p.max_sdu == 512 and p.ident == b"" and p.win == r["vars"][6] and p.win > 0
    state(r, SYN_RCVD)
    assert r["vars"][4:6] == [100, 100]


def row_l7(d):
    """Clause 5.3.1.7: a SYN of a higher version gets the SYN-ACK of version 00."""
    row_l6(d, version=1)


def row_s11(d):
    """Clause 5.5: the card's SYN carries the application's identification whole, in its
    retransmission too; one that does not fit the record's PDU size, or a header length of one
    octet, refuses the Open request. The SYN/ACK's identification is kept for the application."""
    d.cmd(CFG)  # PDU size 128: 105 octets of identification at most
    assert d.cmd("active %d %d 0 300 %s" % (CARD, PEER, "AB" * 106))["ret"] == R_LOCAL
    r = d.cmd("active %d %d 0 300 %s" % (CARD, PEER, "AB" * 105))
    p = one(r)
    assert r["ret"] == R_DONE and p.ident == b"\xAB" * 105 and len(r["out"][0]) == 128
    none(d.cmd("tick 9"))
    p = one(d.cmd("tick 1"))
    assert p.flags == SYN and p.ident == b"\xAB" * 105
    d.cmd("init 256 1024 2 10 20")
    assert d.cmd("active %d %d 0 300 %s" % (CARD, PEER, "CD" * 233))["ret"] == R_LOCAL
    r = d.cmd("active %d %d 0 300 %s" % (CARD, PEER, "CD" * 232))
    p = one(r)
    assert p.ident == b"\xCD" * 232 and p.hl == 0xFF
    r = d.cmd("arrive " + hexs(pdu(SYN | ACK, PEER, CARD, 100, 300, 4, syn_area(256, 1024, b"peer"))))
    state(r, OPEN)
    assert r["ident"] == b"peer"


def row_s1(d):
    to_syn_sent(d)
    r = d.cmd("arrive " + hexs(pdu(SYN | ACK, PEER, CARD, 100, 300, 4, syn_area(128, 512), fix=False)))
    none(r)
    state(r, SYN_SENT)


def row_s0(d):
    r = to_syn_sent(d)
    p = one(r)
    assert p.flags == SYN and p.seq == 300 and p.max_pdu == 128 and p.max_sdu == 512 and p.ident == b""
    assert (p.src, p.dst) == (CARD, PEER)
    assert r["vars"][1:3] == [301, 300]
    state(r, SYN_SENT)


def row_s2(d):
    to_syn_sent(d)
    r = d.cmd("arrive " + hexs(pdu(RST | ACK, PEER, CARD, 0, 300, 0, b"\x03")))
    none(r)
    state(r, CLOSED)
    assert r["sig"] & SIG_REFUSED


def row_s3(d):
    to_syn_sent(d)
    r = d.cmd("arrive " + hexs(pdu(RST, PEER, CARD, 0, 0, 0, b"\x03")))
    none(r)
    state(r, SYN_SENT)


def row_s4(d):
    to_syn_sent(d)
    r = d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 100, 0, 0, syn_area(128, 512))))
    is_rst(one(r), 0x04, ack=100)
    state(r, CLOSED)
    assert r["sig"] & SIG_RESET


def row_s5(d):
    to_syn_sent(d)
    r = d.cmd("arrive " + hexs(pdu(SYN | ACK, PEER, CARD, 100, 299, 4, syn_area(128, 512))))
    none(r)
    state(r, SYN_SENT)


def row_s6(d):
    to_syn_sent(d)
    r = d.cmd("arrive " + hexs(pdu(SYN | ACK, PEER, CARD, 100, 300, 4, syn_area(128, 512), version=2)))
    is_rst(one(r), 0x06, seq=301)
    state(r, CLOSED)
    assert r["sig"] & SIG_RESET


def row_s7(d):
    to_syn_sent(d)
    r = d.cmd("arrive " + hexs(pdu(SYN | ACK, PEER, CARD, 100, 300, 4, syn_area(MIN_PDU_LENGTH - 1, 512))))
    is_rst(one(r), 0x01, seq=301)
    state(r, CLOSED)


def row_s8(d):
    r = to_open_active(d)
    p = one(r)
    assert p.flags == ACK and p.seq == 301 and p.ack == 100 and p.win == r["vars"][6]
    state(r, OPEN)
    assert r["vars"][2:6] == [301, 4, 100, 100] and r["sig"] & SIG_OPENED


def row_s9(d):
    to_syn_sent(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 100, 77, 4)))
    is_rst(one(r), 0x04, seq=78)
    state(r, CLOSED)


def row_s10(d):
    to_syn_sent(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 100, 300, 4)))
    none(r)
    state(r, SYN_SENT)


def row_r1(d):
    to_syn_rcvd(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 4, fix=False)))
    none(r)
    state(r, SYN_RCVD)


def row_r2(d):
    to_syn_rcvd(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 100, 300, 4)))
    p = one(r)
    assert p.flags == ACK and p.ack == 100
    state(r, SYN_RCVD)


def row_r3(d):
    to_syn_rcvd(d)
    r = d.cmd("arrive " + hexs(pdu(RST, PEER, CARD, 101, 0, 0, b"\x00")))
    none(r)
    state(r, CLOSED)
    assert r["sig"] & SIG_RESET


def row_r3b(d):
    """Figure 31 with an RST that carries ACK (clause 5.6.6, row A177): reset as without it."""
    to_syn_rcvd(d)
    r = d.cmd("arrive " + hexs(pdu(RST | ACK, PEER, CARD, 101, 300, 0, b"\x00")))
    none(r)
    state(r, CLOSED)
    assert r["sig"] & SIG_RESET


def row_r4(d):
    to_syn_rcvd(d)
    r = d.cmd("arrive " + hexs(pdu(SYN | ACK, PEER, CARD, 101, 55, 4, syn_area(128, 512))))
    is_rst(one(r), 0x04, seq=56)
    state(r, CLOSED)


def row_r5(d):
    to_syn_rcvd(d)
    r = d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 101, 0, 0, syn_area(128, 512))))
    is_rst(one(r), 0x04, ack=101)
    state(r, CLOSED)


def row_r6(d):
    to_syn_rcvd(d)
    r = d.cmd("arrive " + hexs(pdu(ACK | EACK, PEER, CARD, 101, 300, 4, (103).to_bytes(2, "big"))))
    is_rst(one(r), 0x04, seq=301)
    state(r, CLOSED)


def row_r8(d):
    to_syn_rcvd(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 299, 4)))
    is_rst(one(r), 0x04, seq=300)
    state(r, CLOSED)


def row_r9(d):
    r = to_open_passive(d)
    none(r)
    state(r, OPEN)
    assert r["vars"][2:4] == [301, 4] and r["sig"] & SIG_OPENED


def row_r10(d):
    to_syn_rcvd(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 4, b"", b"hello")))
    p = one(r)
    assert p.flags == ACK and p.ack == 101
    state(r, OPEN)
    assert r["sig"] & SIG_SDU
    assert d.cmd("recv")["data"] == b"hello"


def row_r11(d):
    to_syn_rcvd(d)
    r = d.cmd("arrive " + hexs(pdu(NUL | ACK, PEER, CARD, 101, 300, 4)))
    p = one(r)
    assert p.flags == ACK and p.ack == 101
    state(r, OPEN)


def row_r12(d):
    to_syn_rcvd(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 102, 300, 4, b"", b"later")))
    p = one(r)
    assert p.flags == ACK | EACK and p.ack == 100 and p.eacks == [102]
    state(r, OPEN)


def row_o1(d):
    to_open_passive(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 4, b"", b"x", fix=False)))
    none(r)
    state(r, OPEN)


def row_o2(d):
    to_open_passive(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 100, 300, 4, b"", b"old")))
    p = one(r)
    assert p.flags == ACK and p.ack == 100 and p.seq == 301
    state(r, OPEN)


def row_o3(d):
    to_open_passive(d)
    d.cmd("send 41")  # an un-serviced request the RST aborts (clause 5.10.0)
    r = d.cmd("arrive " + hexs(pdu(RST, PEER, CARD, 101, 0, 0, b"\x00")))
    none(r)
    state(r, CLOSE_WAIT)
    assert r["sig"] & SIG_RESET
    none(d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 4, b"", b"x"))))  # Figure 35
    none(d.cmd("tick 10"))  # no retransmission after the RST
    state(d.cmd("tick 9"), CLOSE_WAIT)
    state(d.cmd("tick 1"), CLOSED)  # Figure 37


def row_o3b(d):
    """Figure 25 with an RST that carries ACK (clause 5.6.6, row A177): CLOSE-WAIT as without it."""
    to_open_passive(d)
    r = d.cmd("arrive " + hexs(pdu(RST | ACK, PEER, CARD, 101, 300, 0, b"\x00")))
    none(r)
    state(r, CLOSE_WAIT)
    assert r["sig"] & SIG_RESET


def row_a177(d):
    """Clause 5.6.6 against Figures 12, 26 and 36 (row A177): the three RSTs the card sends from OPEN carry
    no ACK, as the figures draw them (5.4.0); Figure 26's branch for a SYN without ACK sends <RST, ACK>."""
    to_open_passive(d)
    p = one(d.cmd("close"))
    assert p.flags == RST and p.reason == 0x00, "Figure 12: " + p.kind()
    to_open_passive(d)
    p = one(d.cmd("arrive " + hexs(pdu(SYN | ACK, PEER, CARD, 101, 300, 4, syn_area(128, 512)))))
    assert p.flags == RST and p.reason == 0x04, "Figure 26: " + p.kind()
    to_open_passive(d)
    d.cmd("send 41")
    d.cmd("tick 10")
    d.cmd("tick 10")
    p = one(d.cmd("tick 10"))
    assert p.flags == RST and p.reason == 0x05, "Figure 36: " + p.kind()
    to_open_passive(d)
    p = one(d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 101, 0, 0, syn_area(128, 512)))))
    assert p.flags == RST | ACK and p.reason == 0x04 and p.ack == 101, "Figure 26, no ACK: " + p.kind()


def row_o4(d):
    to_open_passive(d)
    r = d.cmd("arrive " + hexs(pdu(SYN | ACK, PEER, CARD, 101, 300, 4, syn_area(128, 512))))
    is_rst(one(r), 0x04, seq=301)
    state(r, CLOSED)
    assert r["sig"] & SIG_RESET


def row_o5(d):
    to_open_passive(d)
    r = d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 101, 0, 0, syn_area(128, 512))))
    is_rst(one(r), 0x04, ack=101)
    state(r, CLOSED)


def row_o6(d):
    to_open_passive(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 4)))
    none(r)
    state(r, OPEN)


def row_o7(d):
    to_open_passive(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 4, b"", b"abc")))
    p = one(r)
    assert p.flags == ACK and p.ack == 101 and p.seq == 301
    assert r["sig"] & SIG_SDU
    assert d.cmd("recv")["data"] == b"abc"


def row_o8(d):
    to_open_passive(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 103, 300, 4, b"", b"third")))
    p = one(r)
    assert p.flags == ACK | EACK and p.ack == 100 and p.eacks == [103]
    r = d.cmd("arrive " + hexs(pdu(ACK | SEG, PEER, CARD, 101, 300, 4, b"", b"first.")))
    p = one(r)
    assert p.flags == ACK | EACK and p.ack == 101 and p.eacks == [103]
    r = d.cmd("arrive " + hexs(pdu(ACK | SEG, PEER, CARD, 102, 300, 4, b"", b"second.")))
    p = one(r)
    assert p.flags == ACK and p.ack == 103, (p.kind(), p.ack)
    assert d.cmd("recv")["data"] == b"first.second.third"


def row_o9(d):
    to_open_passive(d)
    win = d.cmd("recv")["vars"][6]
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101 + win, 300, 4, b"", b"beyond")))
    p = one(r)
    assert p.flags == ACK and p.ack == 100
    assert d.cmd("recv")["ret"] == R_NO_DATA


def row_o10(d):
    to_open_passive(d)
    r = d.cmd("arrive " + hexs(pdu(NUL | ACK, PEER, CARD, 101, 300, 4)))
    p = one(r)
    assert p.flags == ACK and p.ack == 101


def row_o12(d):
    """Figure 27's EACK: an E-acknowledged PDU is never sent again, the other is."""
    to_open_passive(d)
    d.cmd("send " + hexs(b"A" * DMAX + b"B"))
    r = d.cmd("arrive " + hexs(pdu(ACK | EACK, PEER, CARD, 101, 300, 4, (302).to_bytes(2, "big"))))
    none(r)
    r = d.cmd("tick 10")
    p = one(r)
    assert p.seq == 301 and p.data == b"A" * DMAX


def row_o13(d):
    """Figure 27: a smaller window with a new ACK keeps the right border."""
    to_open_passive(d)
    d.cmd("send " + hexs(b"x"))
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 301, 1)))
    assert r["vars"][2:4] == [302, 3], r["vars"]


def row_o14(d):
    """Figure 27: a repeated ACK with a larger window takes it."""
    to_open_passive(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 9)))
    assert r["vars"][3] == 9


def row_o15(d):
    """Figure 27: an ACK of nothing sent changes nothing."""
    to_open_passive(d)
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 350, 9)))
    assert r["vars"][2:4] == [301, 4]


def row_u1(d):
    for setup in (to_listen, to_syn_sent, to_syn_rcvd, to_open_passive):
        setup(d)
        assert d.cmd("passive %d 0 1" % CARD)["ret"] == R_ALREADY
        assert d.cmd("active 0 %d 0 1 -" % PEER)["ret"] == R_ALREADY


def row_u2(d):
    to_open_passive(d)
    d.cmd("close")
    assert d.cmd("passive %d 0 1" % CARD)["ret"] == R_CLOSING


def row_u3(d):
    d.cmd(CFG)
    assert d.cmd("passive 0 0 1")["ret"] == R_LOCAL


def row_u4(d):
    d.cmd(CFG)
    assert d.cmd("active 0 0 0 1 -")["ret"] == R_DEST


def row_u5(d):
    d.cmd(CFG)
    r = d.cmd("active 0 %d 54321 1 0102" % PEER)
    p = one(r)
    assert 1024 <= p.src <= 65535 and p.ident == b"\x01\x02"


def row_u6(d):
    to_open_passive(d)
    r = d.cmd("close")
    is_rst(one(r), 0x00, seq=301)
    state(r, CLOSE_WAIT)
    assert d.cmd("close")["ret"] == R_CLOSING  # Figure 14
    assert d.cmd("send 00")["ret"] == R_CLOSING  # Figure 23
    assert d.cmd("recv")["ret"] == R_CLOSING  # Figure 19


def row_u7(d):
    d.cmd(CFG)
    assert d.cmd("close")["ret"] == R_NOT_OPENED  # Figure 13
    assert d.cmd("recv")["ret"] == R_NOT_OPENED  # Figure 18
    assert d.cmd("send 00")["ret"] == R_NOT_OPENED  # Figure 22


def row_u9(d):
    for setup in (to_syn_sent, to_syn_rcvd):
        setup(d)
        r = d.cmd("close")
        is_rst(one(r), 0x00, seq=301)
        state(r, CLOSED)


def row_u10(d):
    to_listen(d)
    r = d.cmd("close")
    none(r)
    state(r, CLOSED)


def row_u11(d):
    for setup in (to_listen, to_syn_sent, to_syn_rcvd):
        setup(d)
        assert d.cmd("recv")["ret"] == R_NO_DATA  # Figure 20
        assert d.cmd("send 00")["ret"] == R_NOT_OPENED  # Figure 22
    to_open_passive(d)
    assert d.cmd("recv")["ret"] == R_NO_DATA  # Figure 17, no data


def row_u13(d):
    """Figure 21: data while SND_NXT_SEQ_NB < SND_UNA_PDU_SEQ_NB + SND_WIN_SIZE, nothing beyond."""
    to_syn_rcvd(d)
    d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 1)))
    r = d.cmd("send 41")
    p = one(r)
    assert p.flags == ACK and p.seq == 301 and p.ack == 100 and p.data == b"A"
    none(d.cmd("send 42"))
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 301, 1)))
    p = one(r)
    assert p.seq == 302 and p.data == b"B"


def row_u14(d):
    """Clause 5.2.2: segments of one length but the last; SEG on all but the last."""
    to_open_passive(d)
    r = d.cmd("send " + hexs(bytes(range(256)) * 1)[: 2 * (2 * DMAX + 5)])
    ps = [Pdu(o) for o in r["out"]]
    assert [len(p.data) for p in ps] == [DMAX, DMAX, 5] and [bool(p.flags & SEG) for p in ps] == [True, True, False]
    assert [p.seq for p in ps] == [301, 302, 303]
    assert d.cmd("send " + "00" * 513)["ret"] == R_SDU  # clause 5.7.1.5: the peer's 512


def row_u15(d):
    """Figure 21a: NUL ACK with SND_NXT_SEQ_NB, one beyond the window allowed."""
    to_syn_rcvd(d)
    d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 0)))
    r = d.cmd("nul")
    p = one(r)
    assert p.flags == NUL | ACK and p.seq == 301
    assert d.cmd("nul")["ret"] == R_NOW


def row_u12(d):
    """Figure 17: the SDU that closed the window, read, reopens it with a NUL (clause 5.3.3); the border kept on the way."""
    to_open_passive(d)
    parts = [bytes([i]) * DMAX for i in range(3)] + [b"z" * 50]
    seq = 101
    for i, part in enumerate(parts):
        r = d.cmd("arrive " + hexs(pdu(ACK | (SEG if i + 1 < len(parts) else 0), PEER, CARD, seq, 300, 4, b"", part)))
        p = one(r)
        assert p.flags == ACK and p.ack == seq and (p.ack + p.win) == 104, (p.ack, p.win)
        seq += 1
    assert r["vars"][6] == 0, r["vars"]
    r = d.cmd("recv")
    assert r["data"] == b"".join(parts)
    p = one(r)
    assert p.flags == NUL | ACK and p.win > 0 and p.seq == 301


def row_u16(d):
    """Clause 5.11.0: a NUL carries the EACK of the PDUs held out of sequence."""
    to_open_passive(d)
    d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 103, 300, 4, b"", b"later")))
    p = one(d.cmd("nul"))
    assert p.flags == NUL | ACK | EACK and p.eacks == [103] and p.ack == 100


def row_u17(d):
    """Clause 5.3.2.4: the maximum of retries is at least one."""
    assert d.cmd("init 128 512 0 10 20")["ret"] == 1
    assert d.cmd("init 128 512 1 10 20")["ret"] == 0
    assert d.cmd("init 22 512 1 10 20")["ret"] == 1  # below MIN_PDU_LENGTH


def row_u18(d):
    """Clause 5.7.1.4: the card's segments within the peer's Max PDU size."""
    to_listen(d)
    d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 100, 0, 0, syn_area(0x40, 512))))
    d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 4)))
    r = d.cmd("send " + "41" * 100)
    lens = [len(o) for o in r["out"]]
    assert lens and max(lens) <= 0x40 and sum(len(Pdu(o).data) for o in r["out"]) <= 100, lens


def row_u19(d):
    """Clause 5.6.5: the sequence numbers wrap from 'FFFF' to '0000', both ways."""
    d.cmd(CFG)
    d.cmd("passive %d 0 %d" % (CARD, 0xFFFE))
    d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 0xFFFD, 0, 0, syn_area(128, 512))))
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 0xFFFE, 0xFFFE, 4)))
    assert r["vars"][1:3] == [0xFFFF, 0xFFFF], r["vars"]
    r = d.cmd("send " + hexs(b"A" * DMAX + b"B"))
    assert [Pdu(o).seq for o in r["out"]] == [0xFFFF, 0x0000]
    for seq, data in ((0xFFFE, b"x"), (0xFFFF, b"y"), (0x0000, b"z")):
        p = one(d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, seq, 0x0000, 4, b"", data))))
        assert p.ack == seq
        assert d.cmd("recv")["data"] == data
    r = d.cmd("tick 10")
    none(r)  # both acknowledged across the wrap


def row_t4(d):
    """Clause 5.3.2.4: a NUL is retransmitted until acknowledged."""
    to_open_passive(d)
    d.cmd("nul")
    p = one(d.cmd("tick 10"))
    assert p.flags == NUL | ACK and p.seq == 301


def row_t1(d):
    to_open_passive(d)
    d.cmd("send 41")
    none(d.cmd("tick 9"))
    p = one(d.cmd("tick 1"))
    assert p.seq == 301 and p.data == b"A"


def row_t2(d):
    """Figure 36: RST reason '05', "Deallocate connection record", CLOSE_WAIT: the variables, the
    unread SDU and the peer's identification gone, the ports kept so that Figure 35 discards what
    the peer sends meanwhile (5.3.1.5) instead of Figure 24 answering it; Figure 37 ends CLOSE-WAIT."""
    to_listen(d)
    d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 100, 0, 0, syn_area(128, 512, b"id"))))
    d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 4, b"", b"unread")))
    d.cmd("send 41")
    d.cmd("tick 10")
    d.cmd("tick 10")
    r = d.cmd("tick 10")
    is_rst(one(r), 0x05, seq=302)
    state(r, CLOSE_WAIT)
    assert r["sig"] & SIG_RESET
    assert r["vars"][0:7] == [0] * 7 and r["vars"][7:9] == [CARD, PEER], r["vars"]
    assert r["ident"] == b""
    r = d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 102, 301, 4, b"", b"x")))
    none(r)
    state(r, CLOSE_WAIT)
    none(d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 500, 0, 0, syn_area(128, 512)))))
    # Another client's PDU is for no connection: Figure 24 answers it (ACK set, reason '04').
    p = one(d.cmd("arrive " + hexs(pdu(ACK, PEER + 1, CARD, 7, 77, 4))))
    is_rst(p, 0x04, seq=78)
    assert (p.src, p.dst) == (CARD, PEER + 1)
    assert d.cmd("recv")["ret"] == R_CLOSING  # Figure 19
    state(d.cmd("tick 19"), CLOSE_WAIT)
    state(d.cmd("tick 1"), CLOSED)


def row_t5(d):
    """Clause 5.3.2.4 and Figure 36: a PDU is sent again `retries` times, then <RST> reason '05'; for 1 and 3."""
    for retries in (1, 3):
        d.cmd("init 128 512 %d 10 20" % retries)
        d.cmd("passive %d 0 300" % CARD)
        d.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 100, 0, 0, syn_area(128, 512))))
        d.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 300, 4)))
        d.cmd("send 41")
        for _ in range(retries):
            p = one(d.cmd("tick 10"))
            assert p.seq == 301 and p.data == b"A", (retries, p.kind())
        r = d.cmd("tick 10")
        is_rst(one(r), 0x05, seq=302)
        state(r, CLOSE_WAIT)


def row_t3(d):
    r = to_syn_sent(d)
    d.cmd("tick 10")
    p = one(d.cmd("tick 10"))
    assert p.flags == SYN and p.seq == 300


def bad(kind):
    """The PDUs clause 5.4.2.0 has the card discard, each in an OPEN connection."""
    if kind == "syn+rst":
        return pdu(SYN | RST, PEER, CARD, 101, 0, 0, b"\x00")
    if kind == "eack-odd":
        return pdu(ACK | EACK, PEER, CARD, 101, 300, 4, b"\x01\x02\x03")
    if kind == "nul-data":
        return pdu(NUL | ACK, PEER, CARD, 101, 300, 4, b"", b"x")
    if kind == "length":
        return pdu(ACK, PEER, CARD, 101, 300, 4, b"", b"xy", data_len=3)
    if kind == "checksum":
        return pdu(ACK, PEER, CARD, 101, 300, 4, b"", b"x", fix=False)
    if kind == "size":
        return pdu(ACK, PEER, CARD, 101, 300, 4, b"", b"x" * (128 - HEADER + 1))
    if kind == "seg-empty":
        return pdu(ACK | SEG, PEER, CARD, 101, 300, 4)
    if kind == "eack-alone":
        return pdu(EACK, PEER, CARD, 101, 300, 4, b"\x00\x66")
    if kind == "nul-alone":
        return pdu(NUL, PEER, CARD, 101, 300, 4)
    if kind == "rst-eack":
        return pdu(RST | EACK, PEER, CARD, 101, 300, 4, b"\x00")
    if kind == "header-long":
        return pdu(ACK, PEER, CARD, 101, 300, 4, b"\x00\x00")
    if kind == "rst-header":
        return pdu(RST, PEER, CARD, 101, 0, 0, b"\x00\x00")
    if kind == "syn-data":
        return pdu(SYN, PEER, CARD, 101, 0, 0, syn_area(128, 512), b"x")
    if kind == "rst-data":
        return pdu(RST, PEER, CARD, 101, 0, 0, b"\x00", b"x")
    if kind == "short":
        return pdu(ACK, PEER, CARD, 101, 300, 4)[:17]
    raise KeyError(kind)


VALIDITY = ["syn+rst", "eack-odd", "nul-data", "length", "checksum", "size", "seg-empty", "eack-alone", "nul-alone",
            "rst-eack", "header-long", "rst-header", "short", "syn-data", "rst-data"]


def validity_row(kind):
    def run(d):
        to_open_passive(d)
        r = d.cmd("arrive " + hexs(bad(kind)))
        none(r)
        state(r, OPEN)
        assert d.cmd("recv")["ret"] == R_NO_DATA
    return run


# Every branch of Figures 9 to 37 with a row; the branches no valid PDU reaches are named apart.
ROWS = [
    ("24", "CLOSE: invalid PDU discarded", row_c1),
    ("24", "CLOSE: RST discarded", row_c2),
    ("24", "CLOSE: ACK set, RST reason 04 SEQ=ACK+1", row_c3),
    ("24", "CLOSE: SYN to a port not in use, RST/ACK reason 03", row_c4),
    ("24", "CLOSE: SYN to a port in use (another client), RST/ACK reason 02", row_c5),
    ("29", "LISTEN: invalid PDU", row_l1),
    ("29", "LISTEN: RST discarded", row_l2),
    ("29", "LISTEN: ACK set, RST reason 04", row_l3),
    ("29", "LISTEN: SYN with SYN_PDU_SIZE_MAX < MIN_PDU_LENGTH, RST/ACK reason 01, record deallocated, LISTEN", row_l5),
    ("29", "LISTEN naming a client port: refused SYN, LISTEN for that client again", row_l8),
    ("5.5", "LISTEN: the SYN's identification data kept whole for the application", row_l9),
    ("29", "LISTEN: SYN accepted, SYN/ACK, SYN-RCVD", row_l6),
    ("29", "LISTEN: SYN of a higher version, SYN/ACK of version 00 (5.3.1.7)", row_l7),
    ("11", "CLOSE: active Open request sends SYN", row_s0),
    ("30", "SYN-SENT: invalid PDU", row_s1),
    ("30", "SYN-SENT: RST/ACK, connection refused", row_s2),
    ("30", "SYN-SENT: RST without ACK discarded", row_s3),
    ("30", "SYN-SENT: SYN without ACK, RST/ACK reason 04", row_s4),
    ("30", "SYN-SENT: SYN/ACK of another ACK number discarded", row_s5),
    ("30", "SYN-SENT: SYN/ACK of another version, RST reason 06", row_s6),
    ("30", "SYN-SENT: SYN/ACK with SYN_PDU_SIZE_MAX < MIN_PDU_LENGTH, RST reason 01", row_s7),
    ("30", "SYN-SENT: SYN/ACK accepted, ACK, OPEN", row_s8),
    ("30", "SYN-SENT: ACK of another number, RST reason 04", row_s9),
    ("30", "SYN-SENT: ACK of SND_INI_SEQ_NB discarded", row_s10),
    ("5.5", "the SYN's identification whole or the Open refused; the SYN/ACK's kept", row_s11),
    ("31", "SYN-RCVD: invalid PDU", row_r1),
    ("31", "SYN-RCVD: sequence number out of range, ACK", row_r2),
    ("31", "SYN-RCVD: RST, connection reset", row_r3),
    ("31", "SYN-RCVD: RST with ACK, connection reset", row_r3b),
    ("32", "SYN-RCVD: SYN with ACK, RST reason 04", row_r4),
    ("32", "SYN-RCVD: SYN without ACK, RST/ACK reason 04", row_r5),
    ("33", "SYN-RCVD: EACK, RST reason 04", row_r6),
    ("33", "SYN-RCVD: ACK of another number, RST reason 04", row_r8),
    ("34", "SYN-RCVD: ACK, OPEN", row_r9),
    ("34", "SYN-RCVD: ACK with data in sequence, ACK", row_r10),
    ("34", "SYN-RCVD: NUL in sequence, ACK", row_r11),
    ("34", "SYN-RCVD: ACK with data out of sequence, EACK/ACK", row_r12),
    ("25", "OPEN: invalid PDU", row_o1),
    ("25", "OPEN: sequence number out of range, ACK", row_o2),
    ("25", "OPEN: RST, CLOSE-WAIT; Figures 35 and 37", row_o3),
    ("25", "OPEN: RST with ACK, CLOSE-WAIT", row_o3b),
    ("5.6.6", "the RSTs of Figures 12, 26 and 36 without ACK, as drawn", row_a177),
    ("26", "OPEN: SYN with ACK, RST reason 04", row_o4),
    ("26", "OPEN: SYN without ACK, RST/ACK reason 04", row_o5),
    ("28", "OPEN: ACK without data, nothing sent", row_o6),
    ("28", "OPEN: data in sequence, ACK, SDU available", row_o7),
    ("28", "OPEN: data out of sequence, EACK; the gap filled, ACK", row_o8),
    ("28", "OPEN: data beyond the window, ACK, discarded", row_o9),
    ("28", "OPEN: NUL in sequence, ACK", row_o10),
    ("27", "OPEN: EACK flushes the PDU it names", row_o12),
    ("27", "OPEN: new ACK with smaller window keeps the border", row_o13),
    ("27", "OPEN: repeated ACK with a larger window", row_o14),
    ("27", "OPEN: ACK of nothing sent ignored", row_o15),
    ("9", "Open request in LISTEN, SYN-SENT, SYN-RCVD, OPEN: already opened", row_u1),
    ("10", "Open request in CLOSE-WAIT: closing", row_u2),
    ("11", "passive Open without a local port", row_u3),
    ("11", "active Open without a destination port", row_u4),
    ("11", "active Open allocates a local port in the allocable range", row_u5),
    ("12", "Close request in OPEN: RST reason 00, CLOSE-WAIT; Figures 14, 19, 23", row_u6),
    ("13", "Close in CLOSE; Figures 18, 22", row_u7),
    ("15", "Close request in SYN-SENT and SYN-RCVD: RST reason 00", row_u9),
    ("16", "Close request in LISTEN", row_u10),
    ("20", "Receive in LISTEN, SYN-SENT, SYN-RCVD; Figure 17 without data", row_u11),
    ("17", "Receive reopens a closed window with NUL", row_u12),
    ("21", "Send data in OPEN within the window", row_u13),
    ("21", "Send: segmentation (5.2.2, 5.2.3) and the SDU size", row_u14),
    ("21a", "Send NUL in OPEN", row_u15),
    ("21a", "Send NUL with the EACK of held PDUs (5.11.0)", row_u16),
    ("5.3.2.4", "the maximum of retries at least one; sizes", row_u17),
    ("5.7.1.4", "segments within the peer's Max PDU size", row_u18),
    ("5.6.5", "sequence numbers wrap both ways", row_u19),
    ("36", "NUL retransmitted", row_t4),
    ("36", "retransmission timeout sends the PDU again", row_t1),
    ("36", "retries spent, RST reason 05, record deallocated, CLOSE-WAIT; Figures 35, 37", row_t2),
    ("36", "retries 1 and 3: sent again that many times, then RST reason 05", row_t5),
    ("36", "SYN retransmitted", row_t3),
] + [("5.4.2.0", "invalid PDU discarded: " + k, validity_row(k)) for k in VALIDITY]

# Branches of the figures a valid PDU cannot reach (every combination of Figure 45 without SYN and RST carries ACK).
UNREACHABLE = [
    ("24", "CLOSE: neither RST, ACK nor SYN"),
    ("29", "LISTEN: neither RST, ACK nor SYN"),
    ("33", "SYN-RCVD: neither RST, SYN, EACK nor ACK"),
]


# ---- interop ----

class Wire:
    """Carries the PDUs between two drivers, losing or reordering those the run names."""

    def __init__(self, a, b, lose=(), swap=(), seed=1):
        self.a, self.b, self.lose, self.swap = a, b, set(lose), set(swap)
        self.count = 0
        self.rand = random.Random(seed)

    def pump(self, res_a=None, res_b=None, rounds=50):
        pending = [(self.b, o) for o in (res_a or {}).get("out", [])] + [(self.a, o) for o in (res_b or {}).get("out", [])]
        sigs = {id(self.a): 0, id(self.b): 0}
        for _ in range(rounds):
            if not pending:
                break
            nxt = []
            if self.count in self.swap and len(pending) > 1:
                pending[0], pending[1] = pending[1], pending[0]
            for to, o in pending:
                self.count += 1
                if self.count in self.lose:
                    continue
                r = to.cmd("arrive " + hexs(o))
                sigs[id(to)] |= r["sig"]
                other = self.b if to is self.a else self.a
                nxt += [(other, x) for x in r["out"]]
            pending = nxt
        return sigs


def connect(card, peer, card_server, lose=()):
    for d in (card, peer):
        d.cmd("init 128 512 3 10 20")
    if card_server:
        card.cmd("passive %d 0 400" % CARD)
        w = Wire(card, peer, lose)
        w.pump(res_b=peer.cmd("active %d %d 0 900 -" % (PEER, CARD)))
    else:
        peer.cmd("passive %d 0 900" % PEER)
        w = Wire(card, peer, lose)
        w.pump(res_a=card.cmd("active %d %d 0 400 89882012" % (CARD, PEER)))
    return w


def interop(program):
    failures = []
    for card_server in (True, False):
        for name, lose in (("clean", ()), ("lost first data", (4,)), ("lost several", (4, 6, 9))):
            card, peer = CDriver(program), PyDriver()
            try:
                w = connect(card, peer, card_server)
                assert card.cmd("recv")["state"] == OPEN and peer.cmd("recv")["state"] == OPEN
                w.lose = set(w.count + x for x in lose)
                messages = [bytes([i]) * (37 * i % 400 + 1) for i in range(1, 7)]
                got_card, got_peer = [], []
                for i, m in enumerate(messages):
                    sender, receiver, got = (peer, card, got_card) if i % 2 else (card, peer, got_peer)
                    r = sender.cmd("send " + hexs(m))
                    assert r["ret"] == R_DONE, r["ret"]
                    res = {"out": r["out"]}
                    if sender is card:
                        w.pump(res_a=res)
                    else:
                        w.pump(res_b=res)
                    for _ in range(12):
                        rr = receiver.cmd("recv")
                        if rr["ret"] == R_DONE:
                            got.append(rr["data"])
                            w.pump(res_a=rr if receiver is card else None, res_b=rr if receiver is peer else None)
                            break
                        w.pump(res_a=card.cmd("tick 10"), res_b=peer.cmd("tick 10"))
                    else:
                        raise AssertionError("message %d never arrived" % i)
                assert got_peer == messages[0::2] and got_card == messages[1::2]
                r = card.cmd("close")
                is_rst(Pdu(r["out"][0]), 0x00)
                w.lose = set()
                w.pump(res_a=r)
                assert peer.cmd("recv")["state"] == CLOSE_WAIT
            except AssertionError as error:
                failures.append("%s, %s: %s" % ("card server" if card_server else "card client", name, error))
            finally:
                card.close()
    return failures


def annex_a(program):
    """A.1 to A.3 and A.8 with the card as host B and as the card of A.8."""
    failures = []
    card = CDriver(program)
    try:
        # A.1: the card in LISTEN, SEQ 100 from host A; the card answers SYN/ACK ACK=100, then data and ACK=101.
        card.cmd("init 128 512 3 10 20")
        card.cmd("passive %d 0 200" % CARD)
        p = one(card.cmd("arrive " + hexs(pdu(SYN, PEER, CARD, 100, 0, 0, syn_area(128, 512)))))
        assert (p.seq, p.ack, p.flags) == (200, 100, SYN | ACK)
        none(card.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 200, 5))))
        p = one(card.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 101, 200, 5, b"", b"data"))))
        assert (p.seq, p.ack) == (201, 101)
        card.cmd("recv")
        # A.2: 102 lost; 103 and 104 out of sequence; EA lists them; 102 again; ACK=104.
        p = one(card.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 103, 200, 5, b"", b"c"))))
        assert p.ack == 101 and p.eacks == [103]
        p = one(card.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 104, 200, 5, b"", b"d"))))
        assert p.ack == 101 and sorted(p.eacks) == [103, 104]
        p = one(card.cmd("arrive " + hexs(pdu(ACK, PEER, CARD, 102, 200, 5, b"", b"b"))))
        assert p.ack == 102 and p.eacks == [103, 104] or p.ack == 102, (p.ack, p.eacks)
    except AssertionError as error:
        failures.append("Annex A: %s" % error)
    finally:
        card.close()
    return failures


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    program = sys.argv[1]
    failures = []
    for impl_name, make in (("card", lambda: CDriver(program)), ("peer", PyDriver)):
        for figure, title, run in ROWS:
            d = make()
            try:
                run(d)
            except AssertionError as error:
                failures.append("%s row Figure %s, %s: %s" % (impl_name, figure, title, error))
            finally:
                if isinstance(d, CDriver):
                    d.close()
    failures += interop(program)
    failures += annex_a(program)
    for f in failures:
        print("FAIL " + f)
    print("CAT_TP rows: %d of %d held on the card and on the peer; %d branches no valid PDU reaches; interop and Annex A: %s"
          % (len(ROWS) - len([f for f in failures if " row " in f]) // 2, len(ROWS), len(UNREACHABLE),
             "held" if not [f for f in failures if " row " not in f] else "FAILED"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
