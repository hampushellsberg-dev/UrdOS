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

"""UrdOS test: the listening IPAe, eIM Package Injection end to end (GSMA SGP.32 v1.3 clauses
3.1.1.2, 5.14.4, 6.1.1; ETSI TS 102 223 v18.3 clauses 6.4.27.5, 6.4.28, 7.5.11, 8.56).

urdos-host built with the meson option ipae, on the card image of tests/sgp33_lib.py made again with platform
item EIM_INJECT_PORT ('7019', the identity file eim_inject_port), is driven by a device that carries a
channel in UICC Server Mode beside the IPAe's client channels (Python, none of it the card's code):

- OPEN CHANNEL related to UICC Server Mode (transport level '03', its port and buffer size held) is answered with a channel
  in "TCP in LISTEN state" (clause 6.4.27.5); a scripted connection to that port is the Channel status event "TCP in
  ESTABLISHED state" (clause 7.5.11); CLOSE CHANNEL with qualifier '01' puts the channel back to LISTEN (clause 6.4.28);
- the injecting eIM (Injector below) is the TLS SERVER on that connection, the IPAe the client (clause 3.1.2.1:
  "only the eIM is authenticated by the IPA"): Python's ssl, TLS 1.2, the eIM's certificate of
  tests/test_ipae_download.py; once the handshake is done it sends one HTTP POST of clause 6.1.1 whose body is a
  TransferEimPackageRequest written by asn1tools on the SGP.32 v1.3 module, and reads the IPA's response
  (status, X-Admin-Protocol, Content-Type, Content-Length; the body by asn1tools as TransferEimPackageResponse);
- the retrieval eIM of tests/test_ipae_download.py for the CAT session's first attempt (after which the IPAe listens),
  with no package to hand out; the eUICC Package signed with the SGP.26 Variant O eIM key (tests/sgp33_eim.py).

Usage: test_ipae_inject.py <urdos-mkimage> <urdos-host built with -Dipae=true> <work dir> [case ...]
        (exit 77: skipped, the SGP.26 certificates, the library or a Python module are not on this machine)
"""

from __future__ import annotations

import http.client
import importlib.util
import io
import pathlib
import ssl
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))

import sgp33_lib  # noqa: E402

SKIP = 77
PORT = 4080
TX = bytes.fromhex("1A2B3C")


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dl = load("urdos_test_ipae_download", ROOT / "tests/test_ipae_download.py")

# Each case: the platform item (None: no port), how the terminal answers the server-mode OPEN CHANNEL, and the scripted
# connections, each a list of what the eIM does on it; `expect` is held per connection.
CASES = {
    # No port: no OPEN CHANNEL in UICC Server Mode at all (D19: "absent, no listening").
    "no-port": {"port": None, "connections": []},
    # The terminal cannot listen ("Port not available", clause 8.12.11 '10'): no listening, nothing else
    # changes: one more poll runs after the refusal and the listening is not asked again in the CAT session.
    "port-refused": {"port": PORT, "open": "refused", "connections": [], "more_polls": 1},
    # IpaEuiccDataRequest injected: the IPA data in TransferEimPackageResponse, the same eimTransactionId (clause 2.11.2.2).
    "inject-data": {"port": PORT, "connections": [{"send": "data", "expect": "ipaEuiccDataResponse"}]},
    # An eUICC Package (getRAT) injected: the signed result; then EimAcknowledgements of its seqNumber: eimPackageReceivedWithCid
    # with the EID; then the eUICC Package Results asked for: the acknowledged one is gone (clause 5.14.4).
    "inject-package-ack": {"port": PORT, "connections": [{"send": "package", "expect": "euiccPackageResult"},
                                                         {"send": "acks", "expect": "eimPackageReceivedWithCid"},
                                                         {"send": "results", "expect": "ipaEuiccDataResponse"}]},
    # A body that is no TransferEimPackageRequest: eimPackageErrorWithCid unknownPackage.
    "inject-unknown": {"port": PORT, "connections": [{"send": "not-transfer", "expect": "eimPackageErrorWithCid"}]},
    # A request of another method: 405 with Allow, and the connection closed (D23).
    "inject-refused": {"port": PORT, "connections": [{"send": "get", "expect": 405}]},
    # The eIM's certificate of another key: the IPAe refuses the handshake; the channel goes back to LISTEN and the next
    # connection, with the right certificate, is served.
    "inject-wrong-cert": {"port": PORT, "connections": [{"send": "data", "cert": "other", "expect": "refused"},
                                                        {"send": "data", "expect": "ipaEuiccDataResponse"}]},
    # The client goes away before it sends anything (the Channel status "TCP in LISTEN state" in the session): the session
    # ends as a dropped link, the channel listens again, the next connection is served.
    "inject-drop": {"port": PORT, "connections": [{"send": "data", "drop": True, "expect": "dropped"},
                                                  {"send": "data", "expect": "ipaEuiccDataResponse"}]},
    # The terminal falls to "TCP in CLOSED state" (clause 6.4.27.5, no resources): the IPAe closes the channel.
    "listen-closed": {"port": PORT, "closed_event": True, "connections": []},
    # A LISTEN report while nothing runs starts no session; the reserved state '11' of clause 8.56 inside a session ends
    # nothing: the session is served.
    "reserved-state": {"port": PORT, "reserved_event": True, "connections": [{"send": "data", "expect": "ipaEuiccDataResponse"}]},
    # An injected ProfileDownloadTriggerRequest of an eIM with indirectProfileDownload:
    # its ESipa.InitiateAuthentication would go over the retrieval's connection (clause
    # 5.14.4): not built, eimPackageErrorWithCid undefinedError with the eimTransactionId.
    "inject-trigger-indirect": {"port": PORT, "connections": [{"send": "trigger", "expect": "eimPackageErrorWithCid"}]},
    # The same of an eIM without it: the direct download (clause 3.2.3.1), "the IPA SHALL return the
    # eimPackageReceivedWithCid structure" with the eimTransactionId; the SM-DP+ part follows (this test has no SM-DP+: its
    # DNS answers for the eIM's name only) and the ProfileDownloadTriggerResult reaches the retrieval eIM.
    "inject-trigger-direct": {"port": PORT, "no_indirect": True, "connections": [{"send": "trigger", "expect": "eimPackageReceivedWithCid"}]},
    # ---- the defensive branches: an injected eUICC Package that enables a profile: the ISD-R's
    # REFRESH ends the injected session with no response (the terminal closes the channel, TS 102 223
    # v18.3 clause 6.4.27.5 page 67); the result is kept for the eIM: the next CAT session listens
    # again and an injected IpaEuiccDataRequest for 'A2' gets it (SGP.32 v1.3 clause 2.11.2.1).
    "inject-switch": {"port": PORT, "install": True,
                      "connections": [{"send": "enable", "expect": "no-response"},
                                      {"send": "results", "kept": True, "expect": "ipaEuiccDataResponse"}]},
    # The OPEN CHANNEL answered with "TCP in CLOSED state" (clause 6.4.27.5 wants LISTEN): the IPAe closes the channel.
    "open-closed": {"port": PORT, "open_state": "CLOSED", "connections": []},
    # Answered with "TCP in ESTABLISHED state", a client already there: its session is served at once.
    "open-established": {"port": PORT, "open_state": "ESTABLISHED", "connections": [{"send": "data", "expect": "ipaEuiccDataResponse"}]},
    # The IPAe closed for the CAT session while it listens (a TIMER MANAGEMENT answered '30' "Command beyond terminal's
    # capabilities", clause 8.12): the listening channel is closed whole (CLOSE CHANNEL '00').
    "shut-listening": {"port": PORT, "refuse": "timer", "more_polls": 1, "connections": []},
    # The same with the retrieval's channel open (its SEND DATA answered '30'): that channel is closed, then the listening one.
    "shut-with-channel": {"port": PORT, "refuse": "send1", "more_polls": 1, "connections": []},
    # The terminal answers the injected session's SEND DATA with '3A' '02' "Channel closed" (clause 8.12.11): the listening
    # channel is gone with it; when the IPAe shuts later, it closes no channel the terminal said is gone.
    "inject-gone": {"port": PORT, "refuse": "timer", "more_polls": 1, "connections": [{"send": "data", "gone": True, "expect": "gone"}]},
    # No eIM takes injection (eimSupportedProtocol eimRetrieveHttps alone): nothing is listened for.
    "no-inject-eim": {"port": PORT, "protocols": (b"\x80", 1), "connections": []},
    # A terminal without "TCP, UICC in server mode" (TS 102 223 v18.3 clause 5.2 byte 17 bit 3): nothing is listened for.
    "no-server-mode": {"port": PORT, "no_server_mode": True, "connections": []},
}


def add_initial_eim(asn1, eim, tls_spki: bytes, ci_id: bytes, protocols: tuple, indirect: bool = True) -> bytes:
    """The eIM of tests/test_ipae_download.py with the SGP.26 eIM signing key (tests/sgp33_eim.py) and eimSupportedProtocol
    as the case has it (bit 0 eimRetrieveHttps, bit 2 eimInjectHttps, SGP.32 v1.3 clause 2.11.1.1.1)."""
    # No associationToken: the package's signature covers '84 01 00' then (SGP.32 v1.3 clause 2.11.1.1, tests/sgp33_eim.py).
    entry = {"eimId": dl.EIM_ID, "eimFqdn": dl.HOST, "eimIdType": 2, "counterValue": 0,
             "eimPublicKeyData": eim.pk_data(),
             "trustedPublicKeyDataTls": ("trustedEimPkTls", asn1.decode("SubjectPublicKeyInfo", tls_spki)),
             "eimSupportedProtocol": protocols, "euiccCiPKId": ci_id}
    if indirect:
        entry["indirectProfileDownload"] = None
    return asn1.encode("AddInitialEimRequest", {"eimConfigurationDataList": [entry]})


class Injector:
    """The injecting eIM on one accepted connection: TLS server, then one POST, then the IPA's response read."""

    def __init__(self, tls_files, request: bytes, problems: list[str], hold: bool = False) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = self.context.maximum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(tls_files[0], tls_files[1])
        self.context.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384")
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = self.context.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.request, self.problems, self.hold = request, problems, hold
        self.handshaken = self.sent = self.closed_by_ipa = False
        self.tls_error = None
        self.stream = b""
        self.response = None  # (status, fields, body)

    def received(self, data: bytes) -> bytes:
        self.incoming.write(data)
        try:
            if not self.handshaken:
                self.tls.do_handshake()
                self.handshaken = True
            if not self.sent and not self.hold:
                self.sent = True
                if self.request:
                    self.tls.write(self.request)
            while True:
                try:
                    chunk = self.tls.read(16384)
                except ssl.SSLWantReadError:
                    break
                if not chunk:
                    # An SSLObject reads the peer's close_notify as the end, b"" (RFC 5246 clause 7.2.1): answered with ours.
                    self.closed_by_ipa = True
                    try:
                        self.tls.unwrap()
                    except ssl.SSLError:
                        pass
                    break
                self.stream += chunk
                self.parse()
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLZeroReturnError:
            self.closed_by_ipa = True
            try:
                self.tls.unwrap()
            except ssl.SSLError:
                pass
        except ssl.SSLError as error:
            self.tls_error = str(error)
        return self.outgoing.read()

    def release(self) -> bytes:
        """The held request now (the case's event came first)."""
        self.hold, self.sent = False, True
        self.tls.write(self.request)
        return self.outgoing.read()

    def parse(self) -> None:
        end = self.stream.find(b"\r\n\r\n")
        if end < 0 or self.response is not None:
            return
        head = self.stream[:end + 4]
        status_line, rest = head.split(b"\r\n", 1)
        fields = http.client.parse_headers(io.BytesIO(rest))
        length = int(fields.get("Content-Length", "0"))
        if len(self.stream) < end + 4 + length:
            return
        self.response = (int(status_line.split(b" ")[1]), fields, self.stream[end + 4:end + 4 + length], status_line)


class InjectDevice(dl.Device):
    """tests/test_ipae_download.py's terminal with its channels routed by Device identities and a channel in UICC Server
    Mode: the connections of the case come one after the other, each when the listening channel is in LISTEN."""

    def __init__(self, card, ref, eim, case, make_injector, problems: list[str]) -> None:
        super().__init__(card, ref, eim, [])
        self.case, self.make_injector, self.problems = case, make_injector, problems
        self.trace: list[str] = []
        self.listen = None          # the listening channel's number
        self.listen_state = None    # "LISTEN", "ESTABLISHED", "CLOSED"
        self.injector = None
        self.pending: list[dict] = list(case["connections"])
        self.done: list[tuple[dict, Injector]] = []
        self.closed_sent = False
        self.reserved_sent = False
        self.listen_sent = False
        # REFRESH, the case's refusals, more polls, and a bound on the polls of a run.
        self.profile = dl.PROFILE
        self.refreshes = 0
        self.refreshed = False
        self.refused = False
        self.listened = False
        self.more_polls = case.get("more_polls", 0)
        self.polls = 0

    def channel_status(self, number: int, state: str) -> bytes:
        # Clause 8.56 byte 3: bits 1 to 3 the channel, bits 7 and 8 the TCP state of UICC Server Mode (00 CLOSED, 01 LISTEN,
        # 10 ESTABLISHED); byte 4 '00' "No further info".
        bits = {"CLOSED": 0x00, "LISTEN": 0x40, "ESTABLISHED": 0x80}[state]
        return bytes([bits | number, 0x00])

    def envelope_status(self, number: int, state: str) -> bytes:
        ref = self.ref
        return ref.enc(ref.cat.EventDownload, {"event_download": [{"event_list": ["channel_status"]}, ref.di("terminal", "uicc"),
                                                                  {"channel_status": self.channel_status(number, state)}]})

    def tr_open_server(self, number: int, refused: bool, state: str = "LISTEN") -> bytes:
        ref = self.ref
        if refused:
            # Clause 8.12: general result '3A' (Bearer Independent Protocol error), additional information '10' "Port not
            # available (applicable for OPEN CHANNEL related to UICC Server Mode)" (clause 8.12.11); built by hand: Command
            # details '81', Device identities '82' (terminal to UICC), Result '83'.
            return bytes([0x81, 0x03, number, 0x40, 0x00, 0x82, 0x02, 0x82, 0x81, 0x83, 0x02, 0x3A, 0x10])
        return ref.enc(ref.cat.TerminalResponse, [ref.cd(number, "open_channel", 0), ref.di("terminal", "uicc"), ref.ok_result(),
                                                  {"channel_status": self.channel_status(2, state)}, {"buffer_size": ref.BUFFER}])

    def refuse(self, number: int, kind: int, qualifier: int, general: int, additional: bytes = b"") -> None:
        """A TERMINAL RESPONSE by hand (clause 6.8): Command details, Device identities (terminal to UICC), Result."""
        self.respond(bytes([0x81, 0x03, number, kind, qualifier, 0x82, 0x02, 0x82, 0x81, 0x83, 1 + len(additional), general]) + additional)

    def fetch(self) -> None:
        command, sw = self.card._raw(bytes([0x80, 0x12, 0x00, 0x00, self.sw & 0xFF]))
        if sw != 0x9000 or not command or command[0] != 0xD0:
            raise RuntimeError(f"FETCH answered {sw:04X} {command.hex()}")
        _tag, start, length, _end = dl.read_tlv(command)
        objects = dl.comprehension(command[start:start + length])
        number, kind, qualifier = objects[0x01][0], objects[0x01][1], objects[0x01][2]
        destination = objects[0x02][1]
        self.commands.append(kind)
        if kind == 0x01:
            # REFRESH performed (Result '00'); the terminal's profile follows (a new CAT session).
            self.trace.append(f"refresh {qualifier:02X}")
            self.refreshes += 1
            self.refreshed = True
            self.refuse(number, kind, qualifier, 0x00)
            return
        if (self.case.get("refuse") == "timer" and kind == 0x27 and qualifier == 0 and objects.get(0x24, b"\x00")[:1] == b"\x01"
                and self.listened and self.injector is None and not self.refused):
            # The next poll's TIMER MANAGEMENT after the listening began: '30' Command beyond terminal's capabilities.
            self.refused = True
            self.trace.append("refused timer")
            self.refuse(number, kind, qualifier, 0x30)
            return
        if (self.case.get("refuse") == "send1" and kind == 0x43 and destination == 0x21 and self.listened and self.injector is None
                and not self.refused):
            self.refused = True
            self.trace.append("refused send1")
            self.refuse(number, kind, qualifier, 0x30)
            return
        if kind == 0x41 and destination == 0x21:
            self.trace.append("chan1 close")
        if kind == 0x40 and objects.get(0x3C, b"\x00")[0] == 0x03:
            # OPEN CHANNEL related to UICC Server Mode (clause 6.6.27.5): Buffer size and the transport level, no bearer, no
            # address; the qualifier "RFU".
            transport = objects[0x3C]
            port = int.from_bytes(transport[1:3], "big")
            self.trace.append(f"listen {port}")
            if set(objects) != {0x01, 0x02, 0x39, 0x3C} or qualifier != 0 or port != self.case["port"] or objects[0x39] != b"\x05\x78":
                self.problems.append(f"OPEN CHANNEL in UICC Server Mode not as clause 6.6.27.5 has it: {command.hex()}")
            if self.case.get("open") == "refused":
                self.respond(self.tr_open_server(number, True))
                return
            self.listened = True
            state = self.case.get("open_state", "LISTEN")
            self.listen, self.listen_state = 2, state
            if state == "ESTABLISHED":
                # A client already connected when the terminal answers.
                self.current = self.pending.pop(0)
                self.injector = self.make_injector(self.current)
                self.channels[2] = dl.Channel("tcp-server", b"", self.case["port"])
                self.trace.append("connect-at-open")
            self.respond(self.tr_open_server(number, False, state))
            return
        if kind in (0x41, 0x42, 0x43) and destination == 0x22:
            self.server_command(number, kind, qualifier, objects)
            return
        # Channel 1 and every other command: tests/test_ipae_download.py's terminal, the command already fetched.
        self.replay(command, number, kind, qualifier, objects)

    def replay(self, command, number, kind, qualifier, objects) -> None:
        saved = self.card._raw

        def once(apdu, _saved=saved):
            self.card._raw = _saved
            return command, 0x9000

        self.card._raw = once
        self.commands.pop()
        super().fetch()

    def server_command(self, number: int, kind: int, qualifier: int, objects: dict) -> None:
        ref = self.ref
        if kind == 0x41:  # CLOSE CHANNEL
            self.trace.append(f"close {qualifier:02X}")
            if self.injector is not None:
                self.finish_connection()
            if qualifier == 0x01:
                self.listen_state = "LISTEN"
            else:
                self.listen, self.listen_state = None, None
            self.respond(ref.enc(ref.cat.TerminalResponse, [ref.cd(number, "close_channel", qualifier), ref.di("terminal", "uicc"),
                                                            ref.ok_result()]))
        elif kind == 0x43 and self.injector is not None and self.current.get("gone"):
            # '3A' Bearer Independent Protocol error, '02' Channel closed (clause
            # 8.12.11): the channel is gone; the connection with it, no response.
            self.trace.append("gone")
            self.finish_connection()
            self.listen, self.listen_state = None, None
            self.refuse(number, kind, qualifier, 0x3A, b"\x02")
        elif kind == 0x43:  # SEND DATA
            data = objects[0x36]
            channel = self.channels[2]
            if self.injector is not None and self.listen_state == "ESTABLISHED":
                channel.rx += self.injector.received(data)
            self.respond(self.tr("TR_SEND_DATA", number))
        else:  # RECEIVE DATA
            channel = self.channels[2]
            want = objects[0x37][0]
            part, channel.rx = channel.rx[:want], channel.rx[want:]
            channel.told = False
            head = self.tr("TR_RECEIVE_HEAD", number)
            self.respond(head + dl.tlv(0xB6, part) + bytes([0xB7, 0x01, min(len(channel.rx), 0xFF)]))

    def finish_connection(self) -> None:
        self.done.append((self.current, self.injector))
        self.injector = None
        self.channels.pop(2, None)

    def connect(self) -> None:
        self.current = self.pending.pop(0)
        self.injector = self.make_injector(self.current)
        self.channels[2] = dl.Channel("tcp-server", b"", self.case["port"])
        self.listen_state = "ESTABLISHED"
        self.trace.append("connect")
        self.envelope(self.envelope_status(2, "ESTABLISHED"))

    def step(self) -> bool:
        if self.refreshed and self.sw >> 8 != 0x91:
            # After the REFRESH the terminal closed every channel (TS 102 223 v18.3 clause 6.4.27.5, page 67:
            # "The terminal shall close the channel if ... a REFRESH with "eUICC Profile State Change" mode is
            # executed successfully"), the connection with it; its TERMINAL PROFILE again, a new CAT session.
            self.refreshed = False
            if self.injector is not None:
                self.finish_connection()
            self.listen, self.listen_state = None, None
            self.channels.clear()
            self.timers.clear()
            self.eim.closed()
            self.trace.append("profile")
            _d, self.sw = self.card.send(self.profile)
            return True
        if self.sw >> 8 == 0x91:
            self.fetch()
            return True
        if getattr(self, "pending_location", False):
            self.pending_location = False
            self.envelope(self.envelopes["ENV_LOCATION_NORMAL"])
            return True
        for number, channel in self.channels.items():
            if channel.rx and not channel.told:
                channel.told = True
                status = 0x81 if number == 1 else 0x82
                env = self.ref.enc(self.ref.cat.EventDownload, {"event_download": [
                    {"event_list": ["data_available"]}, self.ref.di("terminal", "uicc"),
                    {"channel_status": bytes([status, 0x00])}, {"channel_data_length": min(len(channel.rx), 0xFF)}]})
                self.envelope(env)
                return True
        # The client goes away after the handshake (the case's drop): "TCP in LISTEN state" while the session runs.
        if self.injector is not None and self.current.get("drop") and self.injector.handshaken and self.listen_state == "ESTABLISHED":
            self.trace.append("drop")
            self.listen_state = "LISTEN"
            self.finish_connection()
            self.envelope(self.envelope_status(2, "LISTEN"))
            return True
        if self.listen is not None and self.listen_state == "LISTEN" and self.case.get("closed_event") and not self.closed_sent:
            self.closed_sent = True
            self.listen_state = "CLOSED"
            self.envelope(self.envelope_status(2, "CLOSED"))
            return True
        if (self.listen is not None and self.listen_state == "LISTEN" and self.case.get("reserved_event") and not self.listen_sent
                and 1 not in self.channels and self.injector is None):
            # "TCP in LISTEN state" while nothing runs (clause 7.5.11.1 reports a transition to it): no session follows.
            self.listen_sent = True
            self.trace.append("report-listen")
            self.envelope(self.envelope_status(2, "LISTEN"))
            return True
        if (self.injector is not None and self.case.get("reserved_event") and self.injector.handshaken and self.injector.hold
                and not self.reserved_sent):
            # Clause 8.56 byte 3 bits 7 and 8 '11': "reserved", in the session; the IPAe changes nothing for it. Then the
            # eIM's request, held until now.
            self.reserved_sent = True
            self.trace.append("reserved")
            self.channels[2].rx += self.injector.release()
            self.envelope(self.ref.enc(self.ref.cat.EventDownload, {"event_download": [
                {"event_list": ["channel_status"]}, self.ref.di("terminal", "uicc"), {"channel_status": bytes([0xC2, 0x00])}]}))
            return True
        if (self.listen is not None and self.listen_state == "LISTEN" and self.injector is None and self.pending
                and 1 not in self.channels):
            self.connect()
            return True
        if self.timers:
            ident, due = min(self.timers.items(), key=lambda kv: kv[1])
            if ident == 1 and self.eim.done and not self.pending and self.injector is None:
                if self.more_polls <= 0:
                    return False
                # One more poll the case asks for.
                self.more_polls -= 1
                self.eim.done = False
            if ident == 1:
                # A bounded run: a connection the IPAe never serves ends the run after a dozen polls.
                self.polls += 1
                if self.polls > 12:
                    self.trace.append("poll bound")
                    return False
            self.now = max(self.now, due)
            del self.timers[ident]
            self.trace.append(f"timer{ident}")
            self.envelope(self.envelopes["ENV_TIMER_1" if ident == 1 else "ENV_TIMER_2"])
            return True
        return False


def request_of(asn1, eimmod, smdp, send: str, seq: list[int]) -> bytes:
    """The eIM's HTTP request (SGP.32 v1.3 clause 6.1.1) for the connection: POST /gsma/rsp2/asn1 with the fields of the
    binding and a TransferEimPackageRequest ('BF4E'), or what the case puts in its place."""
    if send == "get":
        return (f"GET /gsma/rsp2/asn1 HTTP/1.1\r\nHost: {dl.HOST}\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\n\r\n").encode()
    if send == "data":
        body = asn1.encode("TransferEimPackageRequest", ("ipaEuiccDataRequest", {"tagList": bytes.fromhex("A8BF20"), "eimTransactionId": TX}))
    elif send == "results":
        body = asn1.encode("TransferEimPackageRequest", ("ipaEuiccDataRequest", {"tagList": bytes.fromhex("A2")}))
    elif send == "package":
        package = eimmod.package(smdp.eid, 1, eimmod.psmos(("getRAT", {})), eim_id=dl.EIM_ID, transaction=TX)
        body = dl.tlv(0xBF4E, package)
    elif send == "trigger":
        body = asn1.encode("TransferEimPackageRequest", ("profileDownloadTriggerRequest", {
            "profileDownloadData": ("activationCode", f"1${dl.DP_ADDRESS}${dl.MATCHING_ID}"), "eimTransactionId": TX}))
    elif send == "enable":
        # An eUICC Package enabling PROFILE_OPERATIONAL1, installed before.
        package = eimmod.package(smdp.eid, 1, eimmod.psmos(eimmod.enable(dl.sgp33_download.ICCID_OP_PROF1)), eim_id=dl.EIM_ID,
                                 transaction=TX)
        body = dl.tlv(0xBF4E, package)
    elif send == "acks":
        body = asn1.encode("TransferEimPackageRequest", ("eimAcknowledgements", list(seq)))
    elif send == "not-transfer":
        body = asn1.encode("GetEimPackageResponse", ("eimPackageError", 1))
    else:
        raise ValueError(send)
    head = (f"POST /gsma/rsp2/asn1 HTTP/1.1\r\nHost: {dl.HOST}\r\nUser-Agent: gsma-rsp-eim\r\nX-Admin-Protocol: gsma/rsp/v1.3.0\r\n"
            f"Content-Type: application/x-gsma-rsp-asn1\r\nContent-Length: {len(body)}\r\n\r\n").encode()
    return head + body


def other_tls_material(work: pathlib.Path):
    """A certificate for the eIM's name with another key than the entry's trustedEimPkTls (the IPAe must refuse it)."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dl.HOST)])
    utc = datetime.timezone.utc
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(7)
            .not_valid_before(datetime.datetime(2026, 1, 1, tzinfo=utc)).not_valid_after(datetime.datetime(2036, 1, 1, tzinfo=utc))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(dl.HOST)]), critical=False).sign(key, hashes.SHA256()))
    chain, key_file = work / "other.pem", work / "other_key.pem"
    chain.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(chain), str(key_file)


def run_case(name: str, case: dict, mkimage: str, host: str, work: pathlib.Path, asn1, rsp, ref, eimmod) -> list[str]:
    problems: list[str] = []
    flash, identity = sgp33_lib.card_image(mkimage, work)
    if case["port"] is not None:
        # The port as the identity's file eim_inject_port (ports/host/slot.c), the image made again with it.
        (identity / "eim_inject_port").write_bytes(case["port"].to_bytes(2, "big"))
        flash.unlink()
        made = subprocess.run([mkimage, "--flash", "256:4096:64", str(ROOT / "tests/data/reference.prov"), str(flash), str(identity)],
                              capture_output=True, text=True, timeout=60)
        if made.returncode != 0:
            return [f"no image with the port: {made.stderr}"]
    ipad = sgp33_lib.Ipad(host, flash)
    card = ipad.card
    try:
        smdp = dl.sgp33_download.Smdp(ipad, identity, curve="NIST", seed=f"ipae inject {name}")
        tls_files, tls_spki = dl.tls_material(work)
        other = other_tls_material(work)
        profile = dl.PROFILE
        if case.get("no_server_mode"):
            # The 5-octet header, then byte 17 (the profile's 17th octet) without its bit 3.
            raw = bytearray(dl.PROFILE)
            raw[5 + 16] &= 0xFB
            profile = bytes(raw)
        for label, apdu in (("TERMINAL CAPABILITY", dl.CAPABILITY_IPAD), ("TERMINAL PROFILE", profile)):
            _d, sw = card.send(apdu)
            if label == "TERMINAL PROFILE" and sw >> 8 == 0x91:
                sw = dl.os_event_list(card, ref, sw)
            if sw != 0x9000:
                return [f"{label} answered {sw:04X}"]
        problems += ipad.open_channel_and_select_isdr()
        if case.get("install"):
            # PROFILE_OPERATIONAL1 installed by the test's own IPAd, its Notifications removed.
            _aid, more = dl.sgp33_download.install(ipad, identity, 1, f"ipae inject {name}", conf="EMPTY", step="inject-switch")
            problems += more
            problems += eimmod.cleared("inject-switch", eimmod.Session(ipad, identity, f"ipae inject {name}"))
            if problems:
                return problems
        # eimRetrieveHttps and eimInjectHttps: BIT STRING bits 0 and 2 ('A0', 3 bits).
        _d, sw = ipad.store_data_script(add_initial_eim(asn1, eimmod, tls_spki, smdp.pki.ci_id, case.get("protocols", (b"\xA0", 3)),
                                                         not case.get("no_indirect")))
        if sw != 0x9000:
            return problems + [f"AddInitialEim answered {sw:04X}"]
        eim = dl.Eim(asn1, rsp, smdp, tls_files, None, problems, {})
        eim.imei = ref.IMEI
        def make_injector(connection: dict) -> Injector:
            # The acknowledgement names the sequence number of the result an earlier connection of the case got.
            seq = [n for c, i in device.done if c["send"] == "package" for n in package_seq(asn1, i)]
            # A client that goes away (the case's drop) sends nothing after the handshake.
            return Injector(other if connection.get("cert") == "other" else tls_files,
                            b"" if connection.get("drop") else request_of(asn1, eimmod, smdp, connection["send"], seq), problems,
                            hold=bool(case.get("reserved_event")))

        device = InjectDevice(card, ref, eim, case, make_injector, problems)
        device.profile = profile
        activation = asn1.encode("IpaeActivationRequest", {"ipaeOption": (b"\x80", 1)})
        raw, sw = card._raw(bytes([ipad.cla(0x80), 0xE2, 0x91, 0x00, len(activation)]) + activation)
        if sw >> 8 == 0x61:
            raw, sw = card._raw(bytes([ipad.cla(0x00), 0xC0, 0x00, 0x00, sw & 0xFF]))
        device.sw = sw
        steps = device.run(40000)
        problems += judge(name, case, device, asn1)
        print(f"  {name}: {steps} steps; trace {device.trace}")
    finally:
        card.close()
    return problems


def package_seq(asn1, injector: Injector) -> list[int]:
    if injector.response is None:
        return []
    kind, value = asn1.decode("TransferEimPackageResponse", injector.response[2])
    if kind != "euiccPackageResult":
        return []
    signed = value[1]
    data = signed.get("euiccPackageResultDataSigned", {})
    return [data["seqNumber"]] if "seqNumber" in data else []


def judge(name: str, case: dict, device: InjectDevice, asn1) -> list[str]:
    problems: list[str] = []
    listens = [t for t in device.trace if t.startswith("listen")]
    if case["port"] is None or case.get("protocols") or case.get("no_server_mode"):
        if listens:
            problems.append(f"{name}: an OPEN CHANNEL in UICC Server Mode without a port: {device.trace}")
        return problems
    if len(listens) != (2 if case.get("install") else 1):
        problems.append(f"{name}: {len(listens)} OPEN CHANNELs in UICC Server Mode: {device.trace}")
    if case.get("open") == "refused":
        # The poll after the refusal runs as usual, and no second OPEN CHANNEL (counted above).
        if device.eim.log.count("getEimPackageRequest") < 2:
            problems.append(f"{name}: the retrieval did not run as before, a poll after the refusal included: {device.eim.log}")
        return problems
    if "poll bound" in device.trace:
        problems.append(f"{name}: the run ended at its bound of polls: {device.trace[-12:]}")
    if case.get("refuse"):
        # The IPAe closed for the CAT session (clause 8.12 '30'): every channel it held
        # closed, the listening one whole ('00'), but none the terminal said was gone.
        if not device.refused:
            problems.append(f"{name}: the refusal was not made: {device.trace}")
            return problems
        after = device.trace[device.trace.index(f"refused {case['refuse']}") + 1:]
        if case["refuse"] == "send1" and "chan1 close" not in after:
            problems.append(f"{name}: the retrieval's channel was not closed when the IPAe shut: {after}")
        gone = any(c.get("gone") for c in case["connections"])
        closes = [t for t in after if t.startswith("close 0")]
        if gone and closes:
            problems.append(f"{name}: a CLOSE CHANNEL for the listening channel the terminal said is gone: {after}")
        if not gone and closes != ["close 00"]:
            problems.append(f"{name}: the listening channel not closed whole when the IPAe shut: {after}")
    if case.get("open_state") == "CLOSED":
        if device.trace.count("close 00") != 1:
            problems.append(f"{name}: the channel answered in TCP CLOSED state was not closed: {device.trace}")
        return problems
    if case.get("install"):
        # One REFRESH, the listening again in the new CAT session.
        if device.refreshes != 1 or len(listens) != 2:
            problems.append(f"{name}: {device.refreshes} REFRESH, {len(listens)} OPEN CHANNELs in UICC Server Mode (1 and 2): {device.trace}")
    if case.get("closed_event"):
        if "close 00" not in device.trace:
            problems.append(f"{name}: the channel in TCP CLOSED state was not closed: {device.trace}")
        return problems
    if case.get("reserved_event"):
        before = device.trace[:device.trace.index("connect")] if "connect" in device.trace else device.trace
        if "report-listen" not in before or any(t.startswith("close") for t in before) or "reserved" not in device.trace:
            problems.append(f"{name}: a LISTEN report started a session, or the events were not sent: {device.trace}")
    if "drop" in device.trace:
        after = device.trace[device.trace.index("drop") + 1:]
        closes = [i for i, t in enumerate(after) if t.startswith("close")]
        if not closes or "timer2" in after[:closes[0]]:
            problems.append(f"{name}: the dropped connection was not ended at its LISTEN event: {device.trace}")
    if device.pending:
        problems.append(f"{name}: connections not made: {device.pending}; trace {device.trace}")
    if device.injector is not None:
        problems.append(f"{name}: a connection the IPAe never ended: {device.current}; trace {device.trace[:12]}")
    for connection, injector in device.done:
        expect = connection["expect"]
        response = injector.response
        if expect == "refused":
            if injector.handshaken or response is not None:
                problems.append(f"{name}: the handshake with another key was not refused")
            continue
        if expect in ("dropped", "gone"):
            continue
        if expect == "no-response":
            # The ISD-R's REFRESH ends the injected session; nothing answered on that connection.
            if response is not None:
                problems.append(f"{name}: a response to the switching package: {response[0]} {response[2][:16].hex()}")
            continue
        if response is None:
            problems.append(f"{name}: no response to {connection['send']} (TLS {injector.tls_error})")
            continue
        status, fields, body, status_line = response
        if not status_line.startswith(b"HTTP/1.1 "):
            problems.append(f"{name}: status line {status_line!r} (clause 6.1.1: HTTP/1.1)")
        if fields.get("X-Admin-Protocol") != "gsma/rsp/v1.3.0":
            problems.append(f"{name}: X-Admin-Protocol {fields.get('X-Admin-Protocol')!r}")
        if isinstance(expect, int):
            if status != expect or (expect == 405 and fields.get("Allow") != "POST") or fields.get("Connection") != "close":
                problems.append(f"{name}: refusal {status} Allow {fields.get('Allow')!r} Connection {fields.get('Connection')!r}")
            continue
        if status != 200 or fields.get("Content-Type") != "application/x-gsma-rsp-asn1":
            problems.append(f"{name}: response {status} {fields.get('Content-Type')!r}")
            continue
        try:
            kind, value = asn1.decode("TransferEimPackageResponse", body)
        except Exception as error:  # noqa: BLE001
            problems.append(f"{name}: no TransferEimPackageResponse: {error}: {body.hex()}")
            continue
        if kind != expect:
            problems.append(f"{name}: {connection['send']} answered {kind} {value}, not {expect}")
            continue
        if not injector.closed_by_ipa:
            problems.append(f"{name}: no close_notify after the response")
        if connection["send"] == "data":
            data = value[1] if isinstance(value, tuple) else value
            if data.get("eimTransactionId") != TX or "ipaCapabilities" not in data or "euiccInfo1" not in data:
                problems.append(f"{name}: IPA data {data}")
        if connection["send"] == "package":
            signed = value[1].get("euiccPackageResultDataSigned", {}) if isinstance(value, tuple) else {}
            if signed.get("eimTransactionId") != TX or signed.get("eimId") != dl.EIM_ID:
                problems.append(f"{name}: the package result {value}")
        if connection["send"] == "trigger":
            if value.get("correlationId") != ("eimTransactionId", TX):
                problems.append(f"{name}: the trigger's answer {value} without its eimTransactionId")
            if kind == "eimPackageErrorWithCid" and value.get("eimPackageError") != 127:
                problems.append(f"{name}: the indirect trigger answered {value}, not undefinedError")
            if kind == "eimPackageReceivedWithCid":
                result = device.eim.pdtr and device.eim.pdtr.get("eimPackageResult")
                data = result[1].get("profileDownloadTriggerResultData") if result and result[0] == "profileDownloadTriggerResult" else None
                if data is None or result[1].get("eimTransactionId") != TX:
                    problems.append(f"{name}: no ProfileDownloadTriggerResult at the retrieval eIM after the direct trigger: {device.eim.pdtr}")
        if connection["send"] == "acks":
            if value.get("correlationId") != ("eidValue", device.eim.smdp.eid):
                problems.append(f"{name}: the acknowledgement's correlationId {value}")
        if connection["send"] == "results" and connection.get("kept"):
            # The switching package's result kept for the eIM (SGP.32 v1.3 clause 2.11.2.1): enableResult ok(0).
            data = value[1] if isinstance(value, tuple) else value
            if find_choice(data.get("euiccPackageResultList"), "enableResult") != [0]:
                problems.append(f"{name}: the enabling's result not kept for the eIM: {data.get('euiccPackageResultList')}")
        elif connection["send"] == "results":
            data = value[1] if isinstance(value, tuple) else value
            if data.get("euiccPackageResultList"):
                problems.append(f"{name}: the acknowledged result is still there: {data}")
        if connection["send"] == "not-transfer":
            if value.get("eimPackageError") != 2 or value.get("correlationId") != ("eidValue", device.eim.smdp.eid):
                problems.append(f"{name}: {value}, not unknownPackage")
    return problems


def find_choice(value, name: str) -> list:
    """Every value of the CHOICE alternative `name` (asn1tools' (name, value) pairs) anywhere in a decoded value."""
    found = []
    if isinstance(value, tuple) and len(value) == 2 and value[0] == name:
        found.append(value[1])
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, (list, tuple)):
        for item in value:
            found += find_choice(item, name)
    return found


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print(__doc__)
        return 2
    mkimage, host, work = argv[1], argv[2], pathlib.Path(argv[3])
    names = argv[4:] or list(CASES)
    try:
        import sgp33_download as module  # noqa: PLC0415
        dl.sgp33_download = module
        import sgp33_eim as eimmod  # noqa: PLC0415
        codec = load("urdos_eim_codec_vectors", ROOT / "tools/vectors/eim_codec.py")
        sgp32 = dl.LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"
        if not sgp32.exists() or not dl.PYSIM_RSP.exists():
            raise sgp33_lib.Unavailable("the SGP.32 v1.3 module or pySim's rsp folder")
        asn1, _parsed = codec.load(dl.PYSIM_RSP, sgp32)
        rsp = module.rsp()
        ref = load("urdos_ipae_reference", ROOT / "tests/ipae_reference.py")
        eimmod.eim_key()
    except (sgp33_lib.Unavailable, ImportError) as missing:
        print(f"skipped: {missing}")
        return SKIP
    work.mkdir(parents=True, exist_ok=True)
    total = 0
    for name in names:
        with tempfile.TemporaryDirectory(dir=work) as scratch:
            problems = run_case(name, CASES[name], mkimage, host, pathlib.Path(scratch), asn1, rsp, ref, eimmod)
        for problem in problems:
            print("PROBLEM", problem)
        print(f"{name}: {'held' if not problems else 'FAILED'}")
        total += len(problems)
    print(f"the listening IPAe: {len(names)} cases, {total} problems")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
