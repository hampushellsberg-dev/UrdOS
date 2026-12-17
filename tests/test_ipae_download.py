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

"""UrdOS test: the indirect profile download through the IPAe, end to end (GSMA SGP.32 v1.3 clause 3.2.3.2).

urdos-host built with the meson option ipae, on the card image of tests/sgp33_lib.py (the reference profile and the packed
test identity with the SGP.26 Variant O EUM and CI), is driven through urdos-host --stdin by a device of this file and the
servers behind it, all of them Python and none of them the card's code:

- the device answers the card's proactive commands (TS 102 223 v18.3: SET UP EVENT LIST, TIMER MANAGEMENT, PROVIDE
  LOCAL INFORMATION, OPEN, CLOSE, SEND and RECEIVE DATA), with the TERMINAL RESPONSEs and ENVELOPEs pySim's CAT
  module wrote for the IPAe's tests (tests/ipae_reference.py), lets time pass to the timers the card started (no
  STATUS), and carries the card's channels: UDP to a DNS server (dnspython's answers) and TCP to the eIM;
- the eIM is a TLS server of Python's ssl (TLS 1.2, the suites of SGP.32 v1.3 clause 2.6.3.2, the test PKI of
  tools/vectors/tls_flights.py) with an HTTP reader of http.client and the ESipa of clauses 6.1.1 and 6.3, every message
  read and written by asn1tools on the SGP.32 v1.3 module (the loader of tools/vectors/eim_codec.py);
- the SM-DP+ behind it is tests/sgp33_download.py's (the S_SM-DP+ of SGP.23 v1.14 with the SGP.26 keys, pySim's BSP for
  the bound profile package), its side of ES9+ called in process by the eIM.

Each case triggers one download by a profileDownloadTriggerRequest from ESipa.GetEimPackage and holds the card to the
clauses: every request decoded as its type, the card's signatures (euiccSignature1, euiccSignature2, the Profile
Installation Result's, the CancelSession's) verified with CERT.EUICC.ECDSA of the image, the Profile Installation Result
delivered by ESipa.HandleNotification (step 23) and removed on its 204, the profile there afterwards (GetProfilesInfo
through the ISD-R), the cancellations of clause 3.2.3.3 and the ProfileDownloadTriggerResult of clause 2.11.2.3 where no
result was made.

Usage: test_ipae_download.py <urdos-mkimage> <urdos-host built with -Dipae=true> <work dir> [case ...]
        (exit 77: skipped, the SGP.26 certificates, the library or a Python module are not on this machine)
"""

from __future__ import annotations

import hashlib
import http.client
import importlib.util
import io
import os
import pathlib
import ssl
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))

import sgp33_lib  # noqa: E402

SKIP = 77
LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
PYSIM_RSP = pathlib.Path(os.environ.get("URDOS_PYSIM") or "/nonexistent/URDOS_PYSIM")
ISD_R = bytes.fromhex("A0000005591010FFFFFFFF8900000100")
CAPABILITY_IPAD = bytes.fromhex("80AA000005A903840101")
# TEST_MAXIMAL_PROFILE of tests/support.h.
PROFILE = bytes.fromhex("8010000027FFFFFFFFFFFF1FFFFF03FEFFFF9FFFEFFFFF00000FFFFF0FFF03003F7FFFFFBFFF7F3FFF0F0001")
HOST = "eim.example.test"
EIM_ID = "eim1.example.test"
EIM_ADDRESS = bytes([192, 0, 2, 4])
DP_ADDRESS = "testsmdpplus1.example.com"  # #TEST_DP_ADDRESS1 of SGP.23 v1.14 Annex A.1, as tests/sgp33_download.py has it
MATCHING_ID = "AB12-CD34"
EIM_TX = bytes.fromhex("A5A5")


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def tlv(tag: int, value: bytes) -> bytes:
    t = tag.to_bytes((tag.bit_length() + 7) // 8, "big")
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = bytes([0x81, n])
    elif n < 0x10000:
        length = bytes([0x82]) + n.to_bytes(2, "big")
    else:
        length = bytes([0x83]) + n.to_bytes(3, "big")
    return t + length + value


def read_tlv(data: bytes, at: int = 0) -> tuple[int, int, int, int]:
    """(tag, start of value, length, end) of the BER-TLV at `at`."""
    tag = data[at]
    i = at + 1
    if tag & 0x1F == 0x1F:
        while True:
            tag = (tag << 8) | data[i]
            i += 1
            if data[i - 1] & 0x80 == 0:
                break
    first = data[i]
    i += 1
    if first < 0x80:
        length = first
    else:
        k = first & 0x7F
        length = int.from_bytes(data[i:i + k], "big")
        i += k
    return tag, i, length, i + length


def children(value: bytes) -> list[tuple[int, bytes]]:
    out, at = [], 0
    while at < len(value):
        tag, start, length, end = read_tlv(value, at)
        out.append((tag, value[at:end]))
        at = end
    return out


def inner(whole: bytes) -> bytes:
    _tag, start, length, end = read_tlv(whole)
    return whole[start:end]


# ---- the device: proactive commands, envelopes, channels ----------------------------------------------------------

def comprehension(data: bytes) -> dict[int, bytes]:
    """The COMPREHENSION-TLVs of a proactive command's content, by tag without the CR flag (TS 102 223 v18.3 clause 8)."""
    out, at = {}, 0
    while at < len(data):
        tag = data[at] & 0x7F
        n = data[at + 1]
        at += 2
        if n == 0x81:
            n = data[at]
            at += 1
        out.setdefault(tag, data[at:at + n])
        at += n
    return out


class Channel:
    def __init__(self, protocol: str, address: bytes, port: int) -> None:
        self.protocol, self.address, self.port = protocol, address, port
        self.rx = b""
        self.told = False


class Device:
    """The IoT Device's terminal (no IPAd): it answers the card and carries its channels to the servers."""

    def __init__(self, card, ref, eim, log) -> None:
        self.card, self.ref, self.eim, self.log = card, ref, eim, log
        self.responses = dict(ref.responses())
        self.envelopes = dict(ref.envelopes())
        self.timers: dict[int, int] = {}
        self.now = 0
        self.channels: dict[int, Channel] = {}
        self.commands: list[int] = []
        self.sw = 0x9000
        self.drop_after = None
        self.imei_refused = False
        self.imei_asked = 0
        self.receives_in_package = 0
        self.dropped = False
        self.pending_drop = False
        self.ipad = None  # link-drop-busy: the device's own channel to the ISD-R, until the link drops
        self.busy = None
        self.chain_open = False

    def tr(self, name: str, number: int, extra: bytes = b"") -> bytes:
        data = bytearray(self.responses[name])
        data[2] = number
        return bytes(data) + extra

    def respond(self, data: bytes) -> None:
        _out, self.sw = self.card._raw(bytes([0x80, 0x14, 0x00, 0x00, len(data)]) + data)

    def envelope(self, data: bytes) -> None:
        _out, self.sw = self.card._raw(bytes([0x80, 0xC2, 0x00, 0x00, len(data)]) + data)

    def fetch(self) -> None:
        command, sw = self.card._raw(bytes([0x80, 0x12, 0x00, 0x00, self.sw & 0xFF]))
        if sw != 0x9000 or not command or command[0] != 0xD0:
            raise RuntimeError(f"FETCH answered {sw:04X} {command.hex()}")
        _tag, start, length, _end = read_tlv(command)
        objects = comprehension(command[start:start + length])
        number, kind, qualifier = objects[0x01][0], objects[0x01][1], objects[0x01][2]
        self.commands.append(kind)
        if kind == 0x05:  # SET UP EVENT LIST
            self.respond(self.tr("TR_SET_UP_EVENT_LIST", number))
            self.pending_location = True
        elif kind == 0x27:  # TIMER MANAGEMENT
            ident = objects[0x24][0]
            if qualifier == 0:
                v = objects[0x25]
                semi = lambda b: (b & 0x0F) * 10 + (b >> 4)
                self.timers[ident] = self.now + semi(v[0]) * 3600 + semi(v[1]) * 60 + semi(v[2])
            else:
                self.timers.pop(ident, None)
            self.respond(self.tr("TR_TIMER_START" if ident == 1 else "TR_TIMER_START_2", number)[:-1] + bytes([ident]))
        elif kind == 0x26 and qualifier == 0x01:  # PROVIDE LOCAL INFORMATION, IMEI
            self.imei_asked += 1
            if self.imei_refused:
                # Result '30', "Command beyond terminal's capabilities" (TS 102 223 v18.3 clause 8.12), no IMEI object.
                self.respond(self.tr("TR_PLI_IMEI", number)[:11] + bytes([0x30]))
            else:
                self.respond(self.tr("TR_PLI_IMEI", number))
        elif kind == 0x26 and qualifier == 0x00:  # PROVIDE LOCAL INFORMATION, location
            self.respond(self.tr("TR_PLI_LOCATION", number))
        elif kind == 0x26:  # PROVIDE LOCAL INFORMATION, date, time and time zone
            self.respond(self.tr("TR_PLI_DATE_TIME", number))
        elif kind == 0x40:  # OPEN CHANNEL
            if qualifier & 0x08:
                self.respond(self.tr("TR_OPEN_DNS_REQUEST", number))
                return
            transport = objects[0x3C]
            protocol = "udp" if transport[0] == 0x01 else "tcp"
            self.channels[1] = Channel(protocol, objects[0x3E][1:], int.from_bytes(transport[1:3], "big"))
            self.respond(self.tr("TR_OPEN_CHANNEL", number))
        elif kind == 0x41:  # CLOSE CHANNEL
            channel = self.channels.pop(1, None)
            if channel is not None and channel.protocol == "tcp":
                self.eim.closed()
                self.dropped = False
            self.respond(self.tr("TR_CLOSE_CHANNEL", number))
            if self.chain_open:
                # The chain ended: GetEuiccInfo1 'BF20', its second octet and length.
                self.chain_open = False
                _d, sw = self.card._raw(bytes([self.busy.cla(0x80), 0xE2, 0x91, 0x01, 0x02, 0x20, 0x00]))
                if sw >> 8 not in (0x61, 0x90, 0x91):
                    raise RuntimeError(f"the chain's end answered {sw:04X}")
                if sw >> 8 == 0x61:
                    _d, sw = self.card._raw(bytes([self.busy.cla(0x00), 0xC0, 0x00, 0x00, sw & 0xFF]))
                self.sw = sw
        elif kind == 0x43:  # SEND DATA
            channel = self.channels[1]
            data = objects[0x36]
            if channel.protocol == "udp":
                channel.rx += self.dns(data)
            elif not self.dropped:
                channel.rx += self.eim.received(data)
                if getattr(self.eim, "drop_now", False):
                    self.eim.drop_now = False
                    channel.rx = b""
                    self.dropped = True
                    self.pending_drop = True
            self.respond(self.tr("TR_SEND_DATA", number))
        elif kind == 0x42:  # RECEIVE DATA
            channel = self.channels[1]
            want = objects[0x37][0]
            part, channel.rx = channel.rx[:want], channel.rx[want:]
            channel.told = False
            head = self.tr("TR_RECEIVE_HEAD", number)
            self.respond(head + tlv(0xB6, part) + bytes([0xB7, 0x01, min(len(channel.rx), 0xFF)]))
            if channel.protocol == "tcp" and self.drop_after is not None and getattr(self.eim, "bpp", None) is not None:
                self.receives_in_package += 1
                if self.receives_in_package == self.drop_after:
                    # The link drops in the middle of the package (TS 102 223 v18.3 clause 7.5.11, Channel status '05').
                    channel.rx = b""
                    self.dropped = True
                    self.pending_drop = True
        else:
            raise RuntimeError(f"a proactive command of type {kind:02X} the device does not carry: {command.hex()}")

    def dns(self, query: bytes) -> bytes:
        import dns.message

        q = dns.message.from_wire(query)
        if str(q.question[0].name) == "eim2.example.test.":
            answer = dns.message.make_response(q)
            answer.answer.append(dns.rrset.from_text("eim2.example.test.", 300, "IN", "A", "192.0.2.4"))
            return answer.to_wire()
        return self.ref.response(q.id, [(HOST + ".", "A", "192.0.2.4")])

    def step(self) -> bool:
        """One exchange: a FETCH when the card has a command, else an event, else time to the next timer. False: nothing."""
        if self.sw >> 8 == 0x91:
            self.fetch()
            return True
        if self.pending_drop:
            self.pending_drop = False
            if self.ipad is not None:
                _d, sw = self.card._raw(bytes([self.ipad.cla(0x80), 0xE2, 0x11, 0x00, 0x01, 0xBF]))
                if sw not in (0x9000,) and sw >> 8 != 0x91:
                    raise RuntimeError(f"the chain's first block answered {sw:04X}")
                self.chain_open = True
                self.busy, self.ipad = self.ipad, None
            self.envelope(self.envelopes["ENV_CHANNEL_DROPPED_1"])
            return True
        if getattr(self, "pending_location", False):
            self.pending_location = False
            self.envelope(self.envelopes["ENV_LOCATION_NORMAL"])
            return True
        for number, channel in self.channels.items():
            if channel.rx and not channel.told:
                channel.told = True
                env = bytearray(self.envelopes["ENV_DATA_AVAILABLE_1"])
                env[-1] = min(len(channel.rx), 0xFF)
                self.envelope(bytes(env))
                return True
        if self.timers:
            ident, due = min(self.timers.items(), key=lambda kv: kv[1])
            if ident == 1 and self.eim.done:
                return False
            self.now = max(self.now, due)
            del self.timers[ident]
            self.envelope(self.envelopes["ENV_TIMER_1" if ident == 1 else "ENV_TIMER_2"])
            return True
        return False

    def run(self, most: int = 20000) -> int:
        n = 0
        while n < most and self.step():
            n += 1
        return n


# ---- the eIM: TLS, HTTP, ESipa ---------------------------------------------------------------------------------------

class Eim:
    """The eIM of the case: one trigger to hand out, the SM-DP+ behind it, every request held to its clause."""

    def __init__(self, asn1, rsp, smdp, tls_files, trigger, problems: list[str], script: dict) -> None:
        self.asn1, self.rsp, self.smdp, self.trigger, self.problems, self.script = asn1, rsp, smdp, trigger, problems, script
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = self.context.maximum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(tls_files[0], tls_files[1])
        self.context.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384")
        self.tls = None
        self.stream = b""
        self.log: list[str] = []
        self.done = False
        self.served_trigger = False
        self.pir = None
        self.prefetched, self.held, self.compact_notes, self.ctx = False, None, 0, None
        self.imei = ""  # the device's IMEI (digits), whose TAC an IPA's own ctxParams1 carries (r7)
        self.pdtr = None
        self.cancel = None
        self.cancels = 0
        self.host, self.hosts = "", []  # the Host of each request of the log
        self.drop_now = False
        self.notifications: list[bytes] = []
        # A handshake the IPAe refused (a fatal alert of the client); a problem unless the case expects one.
        self.tls_errors: list[str] = []

    def closed(self) -> None:
        self.tls = None
        self.stream = b""

    def received(self, data: bytes) -> bytes:
        if self.tls is None:
            self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            self.tls = self.context.wrap_bio(self.incoming, self.outgoing, server_side=True)
            self.handshaken = False
        self.incoming.write(data)
        try:
            if not self.handshaken:
                self.tls.do_handshake()
                self.handshaken = True
            while True:
                try:
                    chunk = self.tls.read(16384)
                except ssl.SSLWantReadError:
                    break
                if not chunk:
                    break
                self.stream += chunk
                self.serve()
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLZeroReturnError:
            try:
                self.tls.unwrap()
            except ssl.SSLError:
                pass
        except ssl.SSLError as error:
            self.tls_errors.append(str(error.reason))
        return self.outgoing.read()

    def serve(self) -> None:
        while True:
            end = self.stream.find(b"\r\n\r\n")
            if end < 0:
                return
            head = self.stream[:end + 4]
            fields = http.client.parse_headers(io.BytesIO(head.split(b"\r\n", 1)[1]))
            length = int(fields["Content-Length"])
            if len(self.stream) < end + 4 + length:
                return
            body = self.stream[end + 4:end + 4 + length]
            self.stream = self.stream[end + 4 + length:]
            if not head.startswith(b"POST /gsma/rsp2/asn1 HTTP/1.1\r\n") or fields["User-Agent"] != "gsma-rsp-ipae":
                self.problems.append(f"a request head that is not clause 6.1.1's: {head!r}")
            self.host = fields["Host"].split(":")[0]
            status, answer = self.esipa(body)
            if status == 204:
                text = b"HTTP/1.1 204 No Content\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\n\r\n"
            elif status != 200:
                text = f"HTTP/1.1 {status} Refused\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\nContent-Length: 0\r\n\r\n".encode()
            else:
                text = (f"HTTP/1.1 200 OK\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\nContent-Type: application/x-gsma-rsp-asn1\r\n"
                        f"Content-Length: {len(answer)}\r\n\r\n").encode() + answer
            self.tls.write(text)

    def encode(self, kind: str, value) -> bytes:
        return self.asn1.encode("EsipaMessageFromEimToIpa", (kind, value))

    def esipa(self, body: bytes) -> tuple[int, bytes]:
        try:
            kind, value = self.asn1.decode("EsipaMessageFromIpaToEim", body)
        except Exception as error:  # noqa: BLE001  (the card's octets do not read as the type)
            self.problems.append(f"a request that is no EsipaMessageFromIpaToEim: {body[:24].hex()} ({error})")
            return 200, b""
        if self.asn1.encode("EsipaMessageFromIpaToEim", (kind, value)) != body:
            self.problems.append(f"{kind}: not DER as asn1tools writes it")
        self.log.append(kind)
        self.hosts.append(self.host)
        handler = getattr(self, "on_" + kind, None)
        if handler is None:
            self.problems.append(f"a request the eIM does not take: {kind}")
            return 200, b""
        return handler(value, body)

    # -- ESipa.GetEimPackage (clause 6.3.2.6)
    def on_getEimPackageRequest(self, value, body):
        if value.get("eidValue") != self.smdp.eid:
            self.problems.append("GetEimPackageRequest: not the card's EID")
        if self.script.get("compact") and not self.prefetched:
            # A74: what an eIM holds before it can restore compact forms (clause 2.11.1.2: an IPA with minimizeEsipaBytes
            # "SHALL support providing euiccInfo1, euiccInfo2, eumCertificate, and euiccCertificate").
            self.prefetched = True
            return 200, self.encode("getEimPackageResponse", ("ipaEuiccDataRequest", {"tagList": bytes.fromhex("BF22A5A6"),
                                                                                      "eimTransactionId": EIM_TX}))
        if "data_tags" in self.script and not self.served_trigger:
            # An IpaEuiccDataRequest (clause 2.11.1.2) for the items the case names.
            self.served_trigger = True
            return 200, self.encode("getEimPackageResponse", ("ipaEuiccDataRequest", {"tagList": self.script["data_tags"],
                                                                                      "eimTransactionId": EIM_TX}))
        if self.trigger is not None and not self.served_trigger:
            self.served_trigger = True
            return 200, self.encode("getEimPackageResponse", ("profileDownloadTriggerRequest", self.trigger))
        # link-drop-other: the run goes on until the first eIM has been asked again too.
        self.done = not self.script.get("other") or self.cancel is not None
        return 200, self.encode("getEimPackageResponse", ("eimPackageError", 1))

    # -- ESipa.InitiateAuthentication (clauses 5.14.1, 6.3.2.1), and ES9+'.InitiateAuthentication of the SM-DP+
    def on_initiateAuthenticationRequestEsipa(self, value, body):
        smdp = self.smdp
        self.initiate = value
        expected = self.script.get("expect_address")
        if value.get("smdpAddress") != expected:
            self.problems.append(f"InitiateAuthentication: smdpAddress {value.get('smdpAddress')!r}, not {expected!r}")
        if value.get("eimTransactionId") != self.trigger.get("eimTransactionId"):
            self.problems.append("InitiateAuthentication: not the trigger's eimTransactionId (clause 5.14.1)")
        info1 = value.get("euiccInfo1")
        if self.script.get("compact"):
            # "An IPA with IPA Capability minimizeEsipaBytes SHOULD NOT send euiccInfo1 and smdpAddress" (clause 5.14.1).
            if info1 is not None or "smdpAddress" in value:
                self.problems.append("InitiateAuthentication: euiccInfo1 or smdpAddress from an IPA with minimizeEsipaBytes")
        elif info1 is None or smdp.pki.ci_id not in info1.get("euiccCiPKIdListForSigning", []):
            self.problems.append(f"InitiateAuthentication: euiccInfo1 {info1} without the CI")
        if "initiate_error" in self.script:
            return 200, self.encode("initiateAuthenticationResponseEsipa", ("initiateAuthenticationErrorEsipa", self.script["initiate_error"]))
        smdp.transaction_id = smdp.random(16)
        address = self.script.get("server_address", DP_ADDRESS)
        signed1 = {"transactionId": smdp.transaction_id, "euiccChallenge": value["euiccChallenge"], "serverAddress": address,
                   "serverChallenge": smdp.random(16)}
        self.signed1 = signed1
        ctx = ("ctxParamsForCommonAuthentication", {"matchingId": MATCHING_ID, "deviceInfo": {"tac": bytes(4), "deviceCapabilities": {}}})
        signature = sgp33_download.sign(smdp.pki.dpauth_key, self.rsp.encode("ServerSigned1", signed1))
        ok = {"transactionId": smdp.transaction_id, "serverSigned1": signed1, "serverSignature1": signature,
              "euiccCiPKIdentifierToBeUsed": smdp.pki.ci_id, "serverCertificate": self.rsp.decode("Certificate", smdp.pki.dpauth)}
        if self.script.get("compact"):
            # No transactionId, the CI identifier in truncated form (clause 5.14.1; two leading octets locate it here).
            del ok["transactionId"]
            ok["euiccCiPKIdentifierToBeUsed"] = smdp.pki.ci_id[:2]
        self.ctx = ctx
        if self.script.get("own"):
            # An IPA without eimCtxParams1Generation builds ctxParams1 itself; "matchingId SHALL be provided
            # to the IPA if IPA generates ctxParams1 and the matchingId is available to the eIM but not
            # available to the IPA" (clause 5.14.1, NOTE 3): here when the trigger had no Activation Code.
            self.ctx = None
            if "profileDownloadData" not in self.trigger and not self.script.get("no_matching_id"):
                ok["matchingId"] = MATCHING_ID
        elif not self.script.get("no_ctx"):
            ok["ctxParams1"] = ctx
        return 200, self.encode("initiateAuthenticationResponseEsipa", ("initiateAuthenticationOkEsipa", ok))

    # -- ESipa.AuthenticateClient (clauses 5.14.3, 6.3.2.2)
    def on_authenticateClientRequestEsipa(self, value, body):
        smdp = self.smdp
        if value.get("transactionId") != smdp.transaction_id:
            self.problems.append("AuthenticateClient: not the SM-DP+'s TransactionID")
        kind, ok = value["authenticateServerResponse"]
        if self.script.get("compact"):
            value, body, kind, ok = self.restore_authenticate(value, kind, ok)
        response = [whole for tag, whole in children(inner(body)) if tag == 0xBF38][0]
        if kind != "authenticateResponseOk":
            self.problems.append(f"AuthenticateClient: {kind}")
            return 200, self.encode("authenticateClientResponseEsipa", ("authenticateClientErrorEsipa", 127))
        signed_octets = sgp33_lib.first_inner(sgp33_lib.first_inner(response))
        if not sgp33_download.verifies(smdp.euicc_key, ok["euiccSignature1"], signed_octets):
            self.problems.append("AuthenticateClient: euiccSignature1 does not verify with CERT.EUICC.ECDSA")
        e1 = ok["euiccSigned1"]
        if self.script.get("own"):
            # The IPA's own ctxParams1 (clause 3.2.3.1 step 5, SGP.22 v2.7 clause 5.7.13): the MatchingID (the AC_Token, or the
            # eIM's matchingId; none without either) and the deviceInfo the IPA gives as IPA data item 'A9'.
            from pySim.utils import swap_nibbles

            want = {"deviceInfo": {"tac": bytes.fromhex(swap_nibbles(self.imei[:8])), "deviceCapabilities": {}}}
            if not self.script.get("no_matching_id"):
                want["matchingId"] = MATCHING_ID
            if e1.get("serverChallenge") != self.signed1["serverChallenge"] or e1.get("ctxParams1") != ("ctxParamsForCommonAuthentication", want):
                self.problems.append(f"AuthenticateClient: euiccSigned1's ctxParams1 {e1.get('ctxParams1')} is not the IPA's {want}")
        elif e1.get("serverChallenge") != self.signed1["serverChallenge"] or e1.get("ctxParams1", (None,))[1].get("matchingId") != MATCHING_ID:
            self.problems.append("AuthenticateClient: euiccSigned1 does not hold the serverChallenge and the eIM's ctxParams1")
        smdp.euicc_signature1 = ok["euiccSignature1"]
        if "authenticate_error" in self.script:
            return 200, self.encode("authenticateClientResponseEsipa", ("authenticateClientErrorEsipa", self.script["authenticate_error"]))
        if self.script.get("ok_ds"):
            # An SM-DS's answer (clause 6.3.2.2), which this download did not ask for (D8).
            self.answer_sent = self.encode("authenticateClientResponseEsipa", ("authenticateClientOkDSEsipa", {"transactionId": smdp.transaction_id}))
            return 200, self.answer_sent
        if "authenticate_body" in self.script:
            return 200, self.script["authenticate_body"]
        cc = bool(self.script.get("with_cc"))
        signed2 = {"transactionId": smdp.transaction_id, "ccRequiredFlag": cc}
        signed2_der = self.rsp.encode("SmdpSigned2", signed2)
        smdp.smdp_signature2_tlv = tlv(0x5F37, sgp33_download.sign(smdp.pki.dppb_key, signed2_der + tlv(0x5F37, smdp.euicc_signature1)))
        ok2 = {"transactionId": smdp.transaction_id, "smdpSigned2": signed2, "smdpSignature2": inner(smdp.smdp_signature2_tlv),
               "smdpCertificate": self.rsp.decode("Certificate", smdp.pki.dppb)}
        if cc:
            # hashCc, the eIM's (clause 5.14.3: "MAY be provided if a confirmation code is requested ... and available to the eIM").
            ok2["hashCc"] = smdp.hashed_cc()
        answer = self.encode("authenticateClientResponseEsipa", ("authenticateClientOkDPEsipa", ok2))
        if self.script.get("with_metadata") or (self.script.get("own") and not self.script.get("no_metadata")):
            # profileMetaData [37], which the eIM should not send to this IPA (eimProfileMetadataVerification): passed over.
            # Put in behind transactionId as octets (the compiled set has two StoreMetadataRequest types and names neither).
            # To an IPA that verifies it (r7, "the eIM SHALL provide the Profile Metadata to IPA", clause 3.2.3.2 step 15):
            # the script's kind of #METADATA_ (SGP.23 Annex D.1.1).
            members = children(inner(inner(answer)))
            content = members[0][1] + sgp33_download.metadata(self.script.get("metadata", "OP_PROF1")) + b"".join(w for _t, w in members[1:])
            answer = tlv(0xBF3B, tlv(0xA0, content))
            self.asn1.decode("EsipaMessageFromEimToIpa", answer)
        return 200, answer

    # -- ESipa.GetBoundProfilePackage (clauses 5.14.2, 6.3.2.3)
    def on_getBoundProfilePackageRequestEsipa(self, value, body):
        smdp = self.smdp
        if value.get("transactionId") != smdp.transaction_id:
            self.problems.append("GetBoundProfilePackage: not the SM-DP+'s TransactionID")
        kind, ok = value["prepareDownloadResponse"]
        if self.script.get("compact"):
            if kind != "compactDownloadResponseOk":
                self.problems.append(f"GetBoundProfilePackage: {kind} from an IPA with minimizeEsipaBytes")
            else:
                # The eIM's restore (clause 5.14.2): the transactionId of smdpSigned2, the hashCc it gave.
                signed2 = {"transactionId": smdp.transaction_id, "euiccOtpk": ok["compactEuiccSigned2"]["euiccOtpk"]}
                if "hashCc" in ok["compactEuiccSigned2"]:
                    if self.script.get("with_cc"):
                        self.problems.append("GetBoundProfilePackage: hashCc sent back though the eIM gave it")
                    signed2["hashCc"] = ok["compactEuiccSigned2"]["hashCc"]
                elif self.script.get("with_cc"):
                    signed2["hashCc"] = smdp.hashed_cc()
                kind, ok = "downloadResponseOk", {"euiccSigned2": signed2, "euiccSignature2": ok["euiccSignature2"]}
                value = dict(value, prepareDownloadResponse=(kind, ok))
                body = self.asn1.encode("EsipaMessageFromIpaToEim", ("getBoundProfilePackageRequestEsipa", value))
        response = [whole for tag, whole in children(inner(body)) if tag == 0xBF21][0]
        if kind != "downloadResponseOk":
            self.problems.append(f"GetBoundProfilePackage: {kind} {ok}")
            return 200, self.encode("getBoundProfilePackageResponseEsipa", ("getBoundProfilePackageErrorEsipa", 127))
        signed = sgp33_lib.first_inner(sgp33_lib.first_inner(response))
        if not sgp33_download.verifies(smdp.euicc_key, ok["euiccSignature2"], signed + smdp.smdp_signature2_tlv):
            self.problems.append("GetBoundProfilePackage: euiccSignature2 does not verify over euiccSigned2 and smdpSignature2")
        smdp.euicc_otpk = ok["euiccSigned2"]["euiccOtpk"]
        if self.script.get("with_cc") and ok["euiccSigned2"].get("hashCc") != smdp.hashed_cc():
            self.problems.append("GetBoundProfilePackage: euiccSigned2 without the hashCc the eIM gave")
        if "bpp_error" in self.script:
            return 200, self.encode("getBoundProfilePackageResponseEsipa", ("getBoundProfilePackageErrorEsipa", self.script["bpp_error"]))
        bpp = smdp.generate_bpp(init_sc=self.script.get("init_sc", "PROF1"), meta=sgp33_download.metadata("OP_PROF1"), upp_der=sgp33_download.upp(1))
        whole = bpp.whole
        if self.script.get("wrong_first"):
            # 'BF23' made 'BF24': the segment is not the one due (SGP.22 v2.7 clause 5.7.6: '6A 88'), and no result is made.
            at = whole.index(b"\xBF\x23")
            whole = whole[:at + 1] + b"\x24" + whole[at + 2:]
        if self.script.get("break_mac"):
            # The last '86' segment's MAC changed: the card ends the session with an error result (clause 2.5.6).
            whole = whole[:-1] + bytes([whole[-1] ^ 0x01])
        self.bpp = whole
        tid = bytes(b ^ 0xFF for b in smdp.transaction_id) if self.script.get("wrong_tid") else smdp.transaction_id
        answer = tlv(0xBF3A, tlv(0xA0, tlv(0x80, tid) + whole))
        if not self.script.get("wrong_first"):
            # The answer is the module's type (a package made wrong on purpose is not).
            self.asn1.decode("EsipaMessageFromEimToIpa", answer)
        return 200, answer

    # -- ESipa.HandleNotification (clauses 5.14.7, 6.3.2.4)
    def on_handleNotificationEsipa(self, value, body):
        kind, item = value
        if kind == "pendingNotification":
            nkind, note = item
            whole = inner(inner(body))
            if nkind == "compactProfileInstallationResult":
                nkind, whole = "profileInstallationResult", self.restore_pir(note)
                self.compact_notes += 1
            if nkind == "profileInstallationResult":
                problems, info = self.smdp.check_pir(whole, "PIR", self.script.get("pir", ("success",)), iccid=sgp33_download.ANY)
                self.problems.extend(problems)
                self.pir = (whole, info)
            self.notifications.append(whole)
            return 204, b""
        if kind == "provideEimPackageResult":
            self.pdtr = item
            return 204, b""
        self.problems.append(f"HandleNotification {kind}")
        return 204, b""

    # -- ESipa.CancelSession (clauses 5.14.8, 6.3.2.5)
    def on_cancelSessionRequestEsipa(self, value, body):
        self.cancels += 1
        if self.cancels <= self.script.get("cancel_drops", 0):
            self.drop_now = True
            return 200, b""
        if "cancel_status" in self.script:
            return self.script["cancel_status"], b""
        kind, ok = value["cancelSessionResponse"]
        if kind == "compactCancelSessionResponseOk":
            # Clause 5.14.8: the reason is kept; the eIM restores the transactionId and smdpOid (not checked here: the
            # signature is held over the whole form by tools/vectors/esipa_compact.py's restore).
            self.compact_notes += 1
            kind, ok = "cancelSessionResponseOk", {"euiccCancelSessionSigned": {"reason": ok["compactEuiccCancelSessionSigned"].get("reason")}}
            value = dict(value, cancelSessionResponse=(kind, ok))
            self.cancel = value
            return 200, self.encode("cancelSessionResponseEsipa", ("cancelSessionOk", {}))
        self.cancel = value
        if kind != "cancelSessionResponseOk":
            self.problems.append(f"CancelSession: {kind}")
        else:
            signed = sgp33_lib.first_inner(inner([w for t, w in children(inner(body)) if t == 0xA1][0]))
            if not sgp33_download.verifies(self.smdp.euicc_key, ok["euiccCancelSessionSignature"], signed):
                self.problems.append("CancelSession: euiccCancelSessionSignature does not verify with CERT.EUICC.ECDSA")
        if "cancel_error" in self.script:
            return 200, self.encode("cancelSessionResponseEsipa", ("cancelSessionError", self.script["cancel_error"]))
        return 200, self.encode("cancelSessionResponseEsipa", ("cancelSessionOk", {}))

    def restore_authenticate(self, value, kind, ok):
        """compactAuthenticateResponseOk restored the way clause 5.14.3 has the eIM do it: serverSigned1, euiccInfo2 (its
        own copy, the extCardResource put in), the ctxParams1 it sent, the certificates it holds."""
        if kind != "compactAuthenticateResponseOk":
            self.problems.append(f"AuthenticateClient: {kind} from an IPA with minimizeEsipaBytes")
            return value, self.asn1.encode("EsipaMessageFromIpaToEim", ("authenticateClientRequestEsipa", value)), kind, ok
        self.compact_notes += 1
        signed_kind, compact = ok["signedData"]
        # An IPA that builds ctxParams1 itself (eimCtxParams1Generation clear) puts it into compactEuiccSigned1,
        # since the eIM has no copy to restore (clause 5.14.3); one that takes the eIM's leaves it out.
        own = bool(self.script.get("own"))
        if signed_kind != "compactEuiccSigned1" or ("ctxParams1" in compact) != own or "euiccCertificate" in ok or "eumCertificate" in ok:
            self.problems.append(f"AuthenticateClient: not the compact form this IPAe sends: {signed_kind} {sorted(compact)} {sorted(ok)}")
        info2 = dict(self.held["euiccInfo2"], extCardResource=compact["extCardResource"])
        ctx = compact["ctxParams1"] if own and "ctxParams1" in compact else self.ctx
        e1 = {"transactionId": self.smdp.transaction_id, "serverAddress": self.signed1["serverAddress"],
              "serverChallenge": self.signed1["serverChallenge"], "euiccInfo2": info2, "ctxParams1": ctx}
        ok = {"euiccSigned1": e1, "euiccSignature1": ok["euiccSignature1"], "euiccCertificate": self.held["euiccCertificate"],
              "eumCertificate": self.held["eumCertificate"]}
        value = dict(value, authenticateServerResponse=("authenticateResponseOk", ok))
        return value, self.asn1.encode("EsipaMessageFromIpaToEim", ("authenticateClientRequestEsipa", value)), "authenticateResponseOk", ok

    def restore_pir(self, note) -> bytes:
        """compactProfileInstallationResult restored (clause 5.14.7): the notification data of the StoreMetadataRequest, the
        SM-DP+'s OID, the ISD-P AID's other octets (SGP.02's 'A0000005591010FFFFFFFF8900' xx xx '00')."""
        d = note["compactProfileInstallationResultData"]
        metadata = {"seqNumber": d["seqNumber"], "profileManagementOperation": (b"\x80", 1),
                    "notificationAddress": sgp33_download.TEST_DP_ADDRESS1}
        if d.get("iccidPresent", True):
            metadata["iccid"] = sgp33_download.ICCID_OP_PROF1
        fkind, result = d["compactFinalResult"]
        if fkind == "compactSuccessResult":
            sima = result.get("simaResponse", bytes.fromhex("3007A0053003800100"))
            final = ("successResult", {"aid": bytes.fromhex("A0000005591010FFFFFFFF8900") + result["compactAid"] + b"\x00",
                                       "simaResponse": sima})
        else:
            final = ("errorResult", result)
        return self.rsp.encode("ProfileInstallationResult", {"profileInstallationResultData": {
            "transactionId": d["transactionId"], "notificationMetadata": metadata, "smdpOid": sgp33_download.S_SM_DP_OID,
            "finalResult": final}, "euiccSignPIR": note["euiccSignPIR"]})

    def on_provideEimPackageResult(self, value, body):
        if self.script.get("compact") and self.held is None:
            self.held = find_members(value, ("euiccInfo2", "euiccCertificate", "eumCertificate"))
            return 200, self.encode("provideEimPackageResultResponse", ("emptyResponse", {}))
        self.provided = value
        return 200, self.encode("provideEimPackageResultResponse", ("emptyResponse", {}))


# ---- a case -----------------------------------------------------------------------------------------------------------

CASES = {
    # Option (a), the IPA parses the Activation Code (clause 3.2.3.2 step 4): the whole download, its result by step 23.
    "activation-code": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}"), "eimTransactionId": EIM_TX},
                        "expect_address": DP_ADDRESS, "installs": True},
    # Option (c), the default SM-DP+ (clause 3.2.3.2, Start Conditions), set by SetDefaultDpAddress before.
    "default-smdp": {"trigger": {"profileDownloadData": ("contactDefaultSmdp", None)}, "default_dp": DP_ADDRESS, "expect_address": DP_ADDRESS,
                     "installs": True},
    # The empty trigger (clause 3.2.3.2 step 3): no smdpAddress, the eIM knows it.
    "empty": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "installs": True},
    # Errors: InitiateAuthentication (no session to cancel), AuthenticateClient pprNotAllowed and another (clause 3.2.3.3),
    # GetBoundProfilePackage metadataMismatch, a package the card refuses mid-way (a result with an error), and a
    # serverAddress that is not the one the IPA named (SGP.22 v2.7 clause 3.1.2 step 10).
    "initiate-error": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}"), "eimTransactionId": EIM_TX},
                       "expect_address": DP_ADDRESS, "initiate_error": 3, "result": "error"},
    "ppr-not-allowed": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "authenticate_error": 50, "result": "error",
                        "cancel": 3},
    "authenticate-error": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "authenticate_error": 8, "result": "error",
                           "cancel_undefined": True},
    "metadata-mismatch": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "bpp_error": 50, "result": "error", "cancel": 4},
    "broken-mac": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "break_mac": True,
                   "pir": ("error", "loadProfileElements", ("scp03tSecurityError",))},
    # A package the card refuses with a status and no result (step 20: "otherwise, the cancel session procedure ... with
    # cancel session reason loadBppExecutionError").
    "load-refused": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "wrong_first": True, "result": "error", "cancel": 5,
                     "error_is_cancel": True},
    # The link lost in the middle of the package: the same cancellation, sent first in the next session (the ISD-P given up).
    "link-drop": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "drop_after": 5, "result": "error", "cancel": 5,
                  "error_is_cancel": True, "owed": 1, "again": True},
    # Before any octet of the package was read: nothing was being installed, so nothing is sent.
    "link-drop-early": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "drop_after": 1, "lost": True, "again": True},
    # The link lost under the cancellation too, at its second sending and at the first one of "load-refused": sent again.
    "link-drop-twice": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "drop_after": 5, "cancel_drops": 1,
                        "result": "error", "cancel": 5, "error_is_cancel": True, "owed": 2, "again": True},
    "load-refused-drop": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "wrong_first": True, "cancel_drops": 1,
                          "result": "error", "cancel": 5, "error_is_cancel": True, "owed": 1},
    # An eIM that never answers it: URDOS_ESIPA_CANCEL_TRIES sessions (3), then GetEimPackage as ever.
    "link-drop-mute": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "drop_after": 5, "cancel_drops": 99,
                       "gives_up": 3, "again": True},
    # An eIM that answers it with a status that is not 200: answered, so not sent again.
    "link-drop-status": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "drop_after": 5, "cancel_status": 500,
                         "gives_up": 1, "again": True},
    # The device in the middle of a command chain to the ISD-R when the link goes: its buffer is left alone, nothing is kept.
    "link-drop-busy": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "drop_after": 5, "busy": True, "lost": True,
                       "again": True},
    # A second eIM, whose session comes next: it hears nothing of the first one's cancellation, which goes in the first's.
    "link-drop-other": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "drop_after": 5, "result": "error", "cancel": 5,
                        "error_is_cancel": True, "other": True},
    "compact-link-drop": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "drop_after": 5, "result": "error",
                          "cancel": 5, "error_is_cancel": True, "owed": 1, "compact": True, "named": True},
    # An SM-DS's answer to AuthenticateClient; an error of GetBoundProfilePackage that is not metadataMismatch, an
    # answer naming another TransactionID, and answers to AuthenticateClient that are none (proof item 2): each cancels with
    # undefinedReason, no ESipa.CancelSession, then the result. cancelSessionError: the result follows all the same.
    "ok-ds": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "ok_ds": True, "result": "error", "cancel_undefined": True},
    "bpp-error": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "bpp_error": 95, "result": "error", "cancel_undefined": True},
    "wrong-tid": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "wrong_tid": True, "result": "error", "cancel_undefined": True},
    "cancel-error": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "bpp_error": 50, "result": "error", "cancel": 4,
                     "cancel_error": 2},
    "auth-empty": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "authenticate_body": b"", "result": "error"},
    "auth-one": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "authenticate_body": b"\xBF", "result": "error"},
    "auth-cut": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "authenticate_body": b"\xBF\x3B\x82\x01", "result": "error"},
    "auth-over": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "authenticate_body": b"\xBF\x3B\x05\xA0\x10\x30\x01\x01",
                  "result": "error"},
    # A Confirmation Code the eIM hashed (ccRequiredFlag, hashCc), and profileMetaData the eIM should not have sent: installs.
    "with-cc": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "with_cc": True, "with_metadata": True, "installs": True},
    # An error result at the first segment (smdpSign wrong): the rest of the package is read and passed over, the result goes.
    "early-error": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "init_sc": "INVALID_SIGN",
                    "pir": ("error", "initialiseSecureChannel", ("invalidSignature",))},
    "server-address": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}"), "eimTransactionId": EIM_TX},
                       "expect_address": DP_ADDRESS, "server_address": "other.example.com", "result": "error"},
    "no-ctx-params": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "no_ctx": True, "result": "error"},
    # An eIM whose configuration lacks indirectProfileDownload (the start condition of clause 3.2.3.2): with
    # the direct download declared (directRspServerCommunication) the IPA runs clause 3.2.3.1 itself; this
    # test has no SM-DP+ (its DNS answers for the eIM's name only, so the SM-DP+'s gets no address): the
    # SM-DP+'s part fails, and the ProfileDownloadTriggerResult goes to the eIM with profileDownloadError
    # undefinedError (clause 2.11.2.3; the cases with an SM-DP+ are tests/test_ipae_direct.py's).
    "no-indirect": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}"), "eimTransactionId": EIM_TX},
                    "no_indirect": True, "direct_route": True, "tls_errors_ok": True},
    # The IPA data item deviceInfo 'A9' from the device's IMEI; none when the device refuses PROVIDE LOCAL INFORMATION
    # (IMEI); a profile without the facility closes the IPAe (its location information is the same bit).
    "device-info": {"trigger": None, "data_tags": bytes.fromhex("A9A8")},
    "device-info-refused": {"trigger": None, "data_tags": bytes.fromhex("A9A8"), "imei_refused": True},
    "device-info-no-facility": {"trigger": None, "no_pli": True},
    # A trigger whose Activation Code is no Activation Code (clause 3.2.3.2 step 4): invalidPackageFormat. A74,
    # run only when named, against a build declaring minimizeEsipaBytes (-DURDOS_ESIPA_MINIMIZE=true): the eIM
    # gets euiccInfo2 and the certificates first, then the download with every compact form restored by it.
    "compact": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "installs": True, "compact": True, "named": True},
    "compact-cc": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "with_cc": True, "installs": True, "compact": True,
                   "named": True},
    "compact-metadata-mismatch": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "bpp_error": 50, "result": "error",
                                  "cancel": 4, "compact": True, "named": True},
    # Run only when named, against a build of the IPAe that verifies the Profile Metadata and builds
    # ctxParams1 itself (-DURDOS_ESIPA_IPA_CHECKS=true): the eIM sends no ctxParams1 and does send
    # profileMetaData. Both options at once (-DURDOS_ESIPA_MINIMIZE=true -DURDOS_ESIPA_IPA_CHECKS=true): the
    # compact forms with the IPA's own ctxParams1 in compactEuiccSigned1, and its own Profile Metadata check.
    "compact-own": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "installs": True, "compact": True, "own": True,
                    "named": True},
    # The compact IPA "SHOULD NOT send euiccInfo1 and smdpAddress" (clause 5.14.1) even with an Activation Code: the eIM sent it.
    "compact-own-ac": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}"), "eimTransactionId": EIM_TX},
                       "expect_address": None, "installs": True, "compact": True, "own": True, "named": True},
    "compact-own-ppr2": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "compact": True, "own": True,
                         "metadata": "WITH_PPR2", "rat": b"", "result": "error", "cancel": 3, "error_is_cancel": True,
                         "named": True},
    "own": {"trigger": {"profileDownloadData": ("activationCode", f"1${DP_ADDRESS}${MATCHING_ID}"), "eimTransactionId": EIM_TX},
            "expect_address": DP_ADDRESS, "installs": True, "own": True, "named": True},
    "own-matching-id": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "installs": True, "own": True, "named": True},
    "own-no-matching-id": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "installs": True, "own": True,
                           "no_matching_id": True, "named": True},
    # PPR2 with no RAT on the card that allows it (SGP.22 v2.7 clause 3.1.3 step 8), a wildcard owner, no owner, PPR1 and
    # PPR2: pprNotAllowed by the IPA (clause 3.2.3.3), no PrepareDownload.
    "own-ppr2": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "own": True, "metadata": "WITH_PPR2", "rat": b"",
                 "result": "error", "cancel": 3, "error_is_cancel": True, "named": True},
    # PPR2 that the card's RAT (SGP.33-1 v1.2 Annex G.1.4: PPR1 and PPR2 for all MNOs) allows: verified, installed.
    "own-ppr2-allowed": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "own": True, "metadata": "WITH_PPR2",
                         "installs": True, "named": True},
    "own-wildcard": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "own": True, "metadata": "WILDCARD",
                     "result": "error", "cancel": 3, "error_is_cancel": True, "named": True},
    "own-no-owner": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "own": True, "metadata": "PPR_NO_OWNER",
                     "result": "error", "cancel": 3, "error_is_cancel": True, "named": True},
    "own-ppr1-ppr2": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "own": True, "metadata": "WITH_PPR1_PPR2",
                      "result": "error", "cancel": 3, "error_is_cancel": True, "named": True},
    # No profileMetaData from the eIM: nothing to verify, undefinedReason (D20).
    "own-no-metadata": {"trigger": {"eimTransactionId": EIM_TX}, "expect_address": None, "own": True, "no_metadata": True,
                        "result": "error", "cancel_undefined": True, "named": True},
    "bad-activation-code": {"trigger": {"profileDownloadData": ("activationCode", "2$x$y"), "eimTransactionId": EIM_TX}, "invalid": True},
}


def find_members(value, names):
    """The first value of each name anywhere in a decoded value (dicts, CHOICE tuples, lists)."""
    found = {}

    def walk(v):
        if isinstance(v, dict):
            for k, x in v.items():
                if k in names and k not in found:
                    found[k] = x
                walk(x)
        elif isinstance(v, (tuple, list)):
            for x in v:
                walk(x)
    walk(value)
    return found


def tls_material(work: pathlib.Path):
    flights = load("urdos_tls_flights", ROOT / "tools/vectors/tls_flights.py")
    from cryptography.hazmat.primitives import serialization

    pki = flights.make_pki()["p256"]
    chain = work / "eim_chain.pem"
    key = work / "eim_key.pem"
    chain.write_bytes(pki["leaf"].public_bytes(serialization.Encoding.PEM) + pki["sub"].public_bytes(serialization.Encoding.PEM))
    key.write_bytes(pki["leaf_key"].private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    spki = pki["leaf_key"].public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return (str(chain), str(key)), spki


def add_initial_eim(asn1, tls_spki: bytes, ci_id: bytes, indirect: bool = True, two: bool = False) -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    signing = ec.derive_private_key(int.from_bytes(hashlib.sha256(b"eim1 signing").digest(), "big") % (2**255) + 1, ec.SECP256R1())
    spki = signing.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    entry = {"eimId": EIM_ID, "eimFqdn": HOST, "eimIdType": 2, "counterValue": 0, "associationToken": -1,
             "eimPublicKeyData": ("eimPublicKey", asn1.decode("SubjectPublicKeyInfo", spki)),
             "trustedPublicKeyDataTls": ("trustedEimPkTls", asn1.decode("SubjectPublicKeyInfo", tls_spki)),
             "eimSupportedProtocol": (b"\x80", 1), "euiccCiPKId": ci_id}
    if indirect:
        # The start condition of clause 3.2.3.2: "The eIM indicated the support of indirectProfileDownload".
        entry["indirectProfileDownload"] = None
    entries = [entry]
    if two:
        entries.append(dict(entry, eimId="eim2.example.test", eimFqdn="eim2.example.test"))
    return asn1.encode("AddInitialEimRequest", {"eimConfigurationDataList": entries})


def os_event_list(card, ref, sw: int) -> int:
    """The card's own SET UP EVENT LIST after TERMINAL PROFILE (with an IPAd declared, Data available,
    Channel status and Data Connection Status Change): fetched and answered as performed. The status after."""
    command, fetched = card._raw(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]))
    if fetched != 0x9000 or len(command) < 8 or command[0] != 0xD0 or command[5] != 0x05:
        return fetched if fetched != 0x9000 else 0x6F00
    data = bytearray(dict(ref.responses())["TR_SET_UP_EVENT_LIST"])
    data[2] = command[4]
    _out, after = card._raw(bytes([0x80, 0x14, 0x00, 0x00, len(data)]) + bytes(data))
    return after


def run_case(name: str, case: dict, mkimage: str, host: str, work: pathlib.Path, asn1, rsp, ref) -> list[str]:
    problems: list[str] = []
    # A case's own RAT: b"" a card whose table has no rule; else SGP.33-1 Annex G.1.4's (PPR1, PPR2 for all).
    flash, identity = sgp33_lib.card_image(mkimage, work, **({"rat": case["rat"]} if "rat" in case else {}))
    ipad = sgp33_lib.Ipad(host, flash)
    card = ipad.card
    try:
        smdp = sgp33_download.Smdp(ipad, identity, curve="NIST", seed=f"ipae {name}")
        tls_files, tls_spki = tls_material(work)
        profile = PROFILE
        if case.get("no_pli"):
            # A terminal profile without byte 4 bit 7, "PROVIDE LOCAL INFORMATION (MCC, MNC, LAC, Cell ID & IMEI)"
            # (TS 102 223 v18.3 clause 5.2): the 5-octet header, then byte 4 (the profile's 4th octet) without its bit 7.
            raw = bytearray(PROFILE)
            raw[5 + 3] &= 0xBF
            profile = bytes(raw)
        for label, apdu in (("TERMINAL CAPABILITY", CAPABILITY_IPAD), ("TERMINAL PROFILE", profile)):
            _d, sw = card.send(apdu)
            if label == "TERMINAL PROFILE" and sw >> 8 == 0x91:
                sw = os_event_list(card, ref, sw)
            if sw != 0x9000:
                return [f"{label} answered {sw:04X}"]
        problems += ipad.open_channel_and_select_isdr()
        _d, sw = ipad.store_data_script(add_initial_eim(asn1, tls_spki, smdp.pki.ci_id, not case.get("no_indirect"),
                                                        **({"two": True} if case.get("other") else {})))
        if sw != 0x9000:
            return problems + [f"AddInitialEim answered {sw:04X}"]
        if "default_dp" in case:
            # SetDefaultDpAddressRequest ::= [101] SEQUENCE { defaultDpAddress UTF8String } (SGP.32 v1.3 clause 5.9.25; the
            # module's AUTOMATIC TAGS make the member [0]); the compiled set has pySim's SGP.22 type of the same name.
            request = tlv(0xBF65, tlv(0x80, case["default_dp"].encode()))
            _d, sw = ipad.store_data_script(request)
            if sw != 0x9000:
                return problems + [f"SetDefaultDpAddress answered {sw:04X}"]
        eim = Eim(asn1, rsp, smdp, tls_files, case["trigger"], problems, case)
        eim.imei = ref.IMEI
        device = Device(card, ref, eim, [])
        device.drop_after = case.get("drop_after")
        device.imei_refused = bool(case.get("imei_refused"))
        device.ipad = ipad if case.get("busy") else None
        activation = asn1.encode("IpaeActivationRequest", {"ipaeOption": (b"\x80", 1)})
        raw, sw = card._raw(bytes([ipad.cla(0x80), 0xE2, 0x91, 0x00, len(activation)]) + activation)
        if sw >> 8 == 0x61:
            raw, sw = card._raw(bytes([ipad.cla(0x00), 0xC0, 0x00, 0x00, sw & 0xFF]))
        device.sw = sw
        steps = device.run()
        if "data_tags" in case or case.get("no_pli"):
            problems += judge_data(name, case, eim, device, asn1, smdp, ref)
            return problems
        if case.get("again"):
            # The trigger again after the drop: the next attempt (the IPAe's timer) runs it whole on the same card.
            problems += judge(name, case, eim, ipad, asn1, rsp, smdp)
            eim.served_trigger, eim.done, eim.bpp, eim.pir = False, False, None, None
            eim.pdtr, eim.cancel = None, None
            eim.log.append("--")
            device.drop_after = None
            device.dropped = False
            steps += device.run()
            again = dict(case, lost=False, installs=True, gives_up=0)
            log = eim.log[eim.log.index("--") + 1:]
            eim.log = log
            problems += judge(name + " again", again, eim, ipad, asn1, rsp, smdp)
            return problems
        problems += judge(name, case, eim, ipad, asn1, rsp, smdp)
        if os.environ.get("URDOS_IPAE_DOWNLOAD_VERBOSE"):
            print(f"  {name}: {steps} steps, {len(card.exchanges)} APDUs, ESipa {eim.log}")
    finally:
        card.close()
    return problems


def judge_data(name, case, eim, device, asn1, smdp, ref) -> list[str]:
    """the IPA data the card gave for the case's tagList, read by asn1tools: 'A9' (deviceInfo, SGP.22 v2.7 clause 4.2)
    with the TAC of the device's IMEI and no capabilities, or no 'A9' where the device gave no IMEI."""
    from pySim.utils import swap_nibbles

    problems = []
    if case.get("no_pli"):
        # The IPAe needs the facility for its location information too (SGP.32 v1.3 Annex A.2): closed, nothing asked.
        if eim.log or device.imei_asked:
            problems.append(f"{name}: the IPAe went on without the facility ({eim.log}, {device.imei_asked} IMEI asked)")
        return problems
    provided = getattr(eim, "provided", None)
    if provided is None:
        return [f"{name}: no ProvideEimPackageResult ({eim.log})"]
    kind, response = provided["eimPackageResult"]
    if kind != "ipaEuiccDataResponse" or response[0] != "ipaEuiccData":
        return [f"{name}: {kind} {response}"]
    data = response[1]
    if data.get("eimTransactionId") != EIM_TX:
        problems.append(f"{name}: the IpaEuiccData without the request's eimTransactionId")
    if device.imei_asked != 1:
        problems.append(f"{name}: the IMEI asked {device.imei_asked} times in one CAT session")
    if case.get("imei_refused"):
        if "deviceInfo" in data:
            problems.append(f"{name}: deviceInfo {data['deviceInfo']} without an IMEI from the device")
    else:
        info = data.get("deviceInfo")
        want = bytes.fromhex(swap_nibbles(ref.IMEI[:8]))
        if info is None or info.get("tac") != want or info.get("deviceCapabilities") != {} or "imei" in info:
            problems.append(f"{name}: deviceInfo {info}, not the TAC {want.hex().upper()} with no capabilities")
    if "ipaCapabilities" not in data:
        problems.append(f"{name}: no ipaCapabilities")
    else:
        bits, n = data["ipaCapabilities"]["ipaFeatures"]
        # Page 38: eimCtxParams1Generation (bit 3) is declared, and deviceInfo is what it obliges.
        if not (n > 3 and bits[0] & 0x10):
            problems.append(f"{name}: ipaFeatures {bits.hex()} {n} without eimCtxParams1Generation")
    return problems


def nothing_left(name, ipad, rsp) -> list[str]:
    """The profile of a cut package is not there, and no record was made of it."""
    problems = []
    data, sw = ipad.store_data_script(rsp.encode("ProfileInfoListRequest", {"searchCriteria": ("iccid", sgp33_download.ICCID_OP_PROF1)}))
    kind, profiles = rsp.decode("ProfileInfoListResponse", data) if sw == 0x9000 else (None, None)
    if kind != "profileInfoListOk" or profiles:
        problems.append(f"{name}: the profile of the cut package is there: {kind} {profiles}")
    data, sw = ipad.store_data_script(rsp.encode("RetrieveNotificationsListRequest", {}))
    kind, value = rsp.decode("RetrieveNotificationsListResponse", data) if sw == 0x9000 else (None, None)
    if kind == "notificationList" and value:
        problems.append(f"{name}: {len(value)} records after a download that made no result")
    return problems


def judge(name, case, eim, ipad, asn1, rsp, smdp) -> list[str]:
    problems = []
    log = eim.log
    if eim.tls_errors and not case.get("tls_errors_ok"):
        problems.append(f"{name}: handshakes failed at the eIM: {eim.tls_errors}")
    if case.get("direct_route"):
        result = eim.pdtr and eim.pdtr.get("eimPackageResult")
        data = result[1].get("profileDownloadTriggerResultData") if result and result[0] == "profileDownloadTriggerResult" else None
        if getattr(eim, "provided", None) is not None or data is None or data[0] != "profileDownloadError" or \
                data[1].get("profileDownloadErrorReason") != 127 or result[1].get("eimTransactionId") != EIM_TX:
            problems.append(f"{name}: not the direct route's ProfileDownloadTriggerResult: {eim.pdtr}, provided {getattr(eim, 'provided', None)}")
        return problems
    if case.get("invalid"):
        provided = getattr(eim, "provided", None)
        result = provided and provided["eimPackageResult"]
        if not result or result[0] != "eimPackageResultResponseError" or result[1].get("eimPackageResultErrorCode") != case.get("code", 1) or \
                result[1].get("eimTransactionId") != EIM_TX:
            problems.append(f"{name}: no eimPackageResultResponseError invalidPackageFormat with the eimTransactionId: {provided}")
        return problems
    if case.get("installs"):
        wanted = ["getEimPackageRequest", "initiateAuthenticationRequestEsipa", "authenticateClientRequestEsipa",
                  "getBoundProfilePackageRequestEsipa", "handleNotificationEsipa"]
        if case.get("compact"):
            # The prefetch of euiccInfo2 and the certificates first; AuthenticateServer's answer and the result compact.
            wanted = ["getEimPackageRequest", "provideEimPackageResult"] + wanted
            if eim.compact_notes < 2 or eim.held is None or len(eim.held) != 3:
                problems.append(f"{name}: {eim.compact_notes} compact forms restored, held {sorted(eim.held or {})}")
        if log[:len(wanted)] != wanted:
            problems.append(f"{name}: the exchanges were {log}")
        if eim.pir is None:
            problems.append(f"{name}: no Profile Installation Result by HandleNotification")
        if eim.pdtr is not None:
            problems.append(f"{name}: a ProfileDownloadTriggerResult where step 23 sends the result alone")
        if log[-1:] != ["getEimPackageRequest"]:
            problems.append(f"{name}: the session did not end with GetEimPackage: {log}")
        # The profile is there (ES10c.GetProfilesInfo through the ISD-R on the device's channel).
        data, sw = ipad.store_data_script(rsp.encode("ProfileInfoListRequest", {"searchCriteria": ("iccid", sgp33_download.ICCID_OP_PROF1)}))
        try:
            kind, profiles = rsp.decode("ProfileInfoListResponse", data)
        except Exception:  # noqa: BLE001
            kind, profiles = None, []
        if sw != 0x9000 or kind != "profileInfoListOk" or len(profiles) != 1:
            problems.append(f"{name}: GetProfilesInfo after the download answered {sw:04X} {data.hex()[:40]}")
        # The result and the install Notification were removed on their 204 (clause 3.2.3.2 step 23).
        data, sw = ipad.store_data_script(rsp.encode("RetrieveNotificationsListRequest", {}))
        kind, value = rsp.decode("RetrieveNotificationsListResponse", data) if sw == 0x9000 else (None, None)
        if kind == "notificationList" and value:
            problems.append(f"{name}: {len(value)} records left after their delivery")
        return problems
    if case.get("other"):
        after = list(zip(eim.hosts, log))[log.index("getBoundProfilePackageRequestEsipa") + 1:]
        want = [("eim2.example.test", "getEimPackageRequest"), (HOST, "cancelSessionRequestEsipa"), (HOST, "handleNotificationEsipa"),
                (HOST, "getEimPackageRequest")]
        if after != want:
            problems.append(f"{name}: after the drop {after}, not {want}")
    if case.get("owed"):
        # Every session between the drop and the answer had the cancellation as its one request; then the result.
        at = log.index("getBoundProfilePackageRequestEsipa")
        want = ["cancelSessionRequestEsipa"] * case["owed"] + ["handleNotificationEsipa", "getEimPackageRequest"]
        if case.get("wrong_first"):
            want = ["cancelSessionRequestEsipa"] + want
        if log[at + 1:] != want:
            problems.append(f"{name}: after the drop {log[at + 1:]}, not {want}")
    if case.get("gives_up"):
        at = log.index("getBoundProfilePackageRequestEsipa")
        want = ["cancelSessionRequestEsipa"] * case["gives_up"] + ["getEimPackageRequest"]
        if log[at + 1:] != want or eim.pir is not None or eim.pdtr is not None:
            problems.append(f"{name}: after the drop {log[at + 1:]}, not {want}")
        return problems + nothing_left(name, ipad, rsp)
    if case.get("lost"):
        # Nothing reaches the eIM after the drop; the next attempt asks for a package again and gets none. The profile is not
        # there (its ISD-P went with the session), and no result was made.
        if eim.pir is not None or eim.pdtr is not None or eim.cancel is not None:
            problems.append(f"{name}: something was delivered after the link dropped ({log})")
        if "getBoundProfilePackageRequestEsipa" not in log or log[-1:] != ["getEimPackageRequest"]:
            problems.append(f"{name}: the exchanges were {log}")
        return problems + nothing_left(name, ipad, rsp)
    if "pir" in case:
        if eim.pir is None:
            problems.append(f"{name}: no Profile Installation Result with the error by HandleNotification ({log})")
        if eim.pdtr is not None:
            problems.append(f"{name}: a ProfileDownloadTriggerResult beside the result")
        return problems
    # A download that ends without a result: the cancellation as clause 3.2.3.3 has it, then the ProfileDownloadTriggerResult.
    if case.get("compact") and eim.compact_notes < 2:
        problems.append(f"{name}: {eim.compact_notes} compact forms restored (AuthenticateClient and CancelSession expected)")
    if "cancel" in case:
        if eim.cancel is None:
            problems.append(f"{name}: no ESipa.CancelSession ({log})")
        else:
            kind, ok = eim.cancel["cancelSessionResponse"]
            reason = ok.get("euiccCancelSessionSigned", {}).get("reason") if kind == "cancelSessionResponseOk" else None
            if reason != case["cancel"]:
                problems.append(f"{name}: CancelSession with reason {reason}, not {case['cancel']}")
    elif eim.cancel is not None:
        problems.append(f"{name}: an ESipa.CancelSession where the clause has none ({log})")
    if eim.pdtr is None:
        problems.append(f"{name}: no ProfileDownloadTriggerResult ({log})")
    else:
        if eim.pdtr.get("eidValue") != smdp.eid:
            problems.append(f"{name}: the ProfileDownloadTriggerResult without the EID")
        kind, result = eim.pdtr["eimPackageResult"]
        data = result.get("profileDownloadTriggerResultData", (None, {})) if kind == "profileDownloadTriggerResult" else (None, {})
        if kind != "profileDownloadTriggerResult" or data[0] != "profileDownloadError" or data[1].get("profileDownloadErrorReason") != 127:
            problems.append(f"{name}: {kind} {result}")
        if result.get("eimTransactionId") != case["trigger"].get("eimTransactionId"):
            problems.append(f"{name}: the result's eimTransactionId is not the trigger's (clause 2.11.2.3)")
        error_response = data[1].get("errorResponse") if data[0] == "profileDownloadError" else None
        if case.get("error_is_cancel"):
            # "contain the CancelSessionRequest information element ... for ES10b.CancelSession" (clause 2.11.2.3).
            try:
                request = rsp.decode("CancelSessionRequest", error_response or b"")
            except Exception:  # noqa: BLE001
                request = None
            if not request or request.get("reason") != case["cancel"] or request.get("transactionId") != smdp.transaction_id:
                problems.append(f"{name}: errorResponse {error_response!r} is not the CancelSessionRequest of the cancellation")
        elif case.get("cancel") and error_response is not None:
            # The eIM's error answer, as it came (EsipaMessageFromEimToIpa).
            try:
                asn1.decode("EsipaMessageFromEimToIpa", error_response)
            except Exception:  # noqa: BLE001
                problems.append(f"{name}: errorResponse {error_response.hex()} is no answer of the eIM")
    if eim.pir is not None:
        problems.append(f"{name}: a Profile Installation Result where none was made")
    if case.get("owed"):
        problems += nothing_left(name, ipad, rsp)
    if log[-1:] != ["getEimPackageRequest"]:
        problems.append(f"{name}: the session did not end with GetEimPackage: {log}")
    return problems


def main(argv: list[str]) -> int:
    global sgp33_download
    if len(argv) < 4:
        print(__doc__)
        return 2
    mkimage, host, work = argv[1], argv[2], pathlib.Path(argv[3])
    names = argv[4:] or [n for n in CASES if not CASES[n].get("named")]
    try:
        import sgp33_download as module  # noqa: PLC0415
        sgp33_download = module
        codec = load("urdos_eim_codec_vectors", ROOT / "tools/vectors/eim_codec.py")
        sgp32 = LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"
        if not sgp32.exists() or not PYSIM_RSP.exists():
            raise sgp33_lib.Unavailable("the SGP.32 v1.3 module or pySim's rsp folder")
        asn1, _parsed = codec.load(PYSIM_RSP, sgp32)
        rsp = sgp33_download.rsp()
        ref = load("urdos_ipae_reference", ROOT / "tests/ipae_reference.py")
    except (sgp33_lib.Unavailable, ImportError) as missing:
        print(f"skipped: {missing}")
        return SKIP
    work.mkdir(parents=True, exist_ok=True)
    total = 0
    for name in names:
        with tempfile.TemporaryDirectory(dir=work) as scratch:
            try:
                problems = run_case(name, CASES[name], mkimage, host, pathlib.Path(scratch), asn1, rsp, ref)
            except sgp33_lib.Unavailable as missing:
                print(f"skipped: {missing}")
                return SKIP
        for problem in problems:
            print("PROBLEM", problem)
        print(f"{name}: {'held' if not problems else 'FAILED'}")
        total += len(problems)
    print(f"the indirect download through the IPAe: {len(names)} cases, {total} problems")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
