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

"""eIM Package Injection over CoAP with DTLS end to end (A404 ipaInjectCoaps; GSMA SGP.32 v1.3 clauses 2.6.3.2,
3.1.1.2, 3.1.2.2, 4.1, 4.2, 5.14.4, 6.2; ETSI TS 102 223 v18.3 clauses 6.4.27, 6.4.29, 6.4.30), through urdos-host.

The eIM's entry has eimSupportedProtocol eimInjectCoaps(3) alone ('10', 4 bits). The IPAe's attempt opens a UDP
channel to the eIM's port 5684 (the IoT Device's terminal of tests/test_ipae_coaps.py, datagram by datagram), is
the DTLS client there ("only the eIM is authenticated by the IPA", clause 3.1.2.2), with the eIM's certificate of
tools/vectors/tls_flights.py held to the entry's trustedEimPkTls (clause 2.6.3.2), and is then the CoAP server of
the eIM's ESipa.TransferEimPackage calls: tests/dtls_peer.py is the eIM's DTLS server, tests/coap_inject_peer.py
its CoAP client, whose requests carry TransferEimPackageRequests written by asn1tools on the SGP.32 v1.3 module,
the eUICC Packages signed with the SGP.26 Variant O eIM key (tests/sgp33_eim.py). Each response body is read by
asn1tools as TransferEimPackageResponse. After the last request the IPAe's wait for another runs out and the
association ends with close_notify, as a success: the IPAe's next timer is the poll's interval, not the retry's.

  data              IpaEuiccDataRequest: ipaEuiccDataResponse with the eimTransactionId, ipaCapabilities with
                    ipaInjectCoaps, euiccInfo1; the response in Block2 blocks of the 64 octets the request asks for
                    (RFC 7959 2.4); the Echo asked first (RFC 9175 2.3)
  package-ack       an eUICC Package (getRAT), then EimAcknowledgements of its seqNumber, then the results asked for: three
                    calls on one association, the acknowledged result gone (clause 5.14.4)
  block1            the package in Block1 blocks of 32 octets with a Request-Tag; the IPA asks for no larger ones
  unknown           a body that is no TransferEimPackageRequest: eimPackageErrorWithCid unknownPackage
  get-then-data     a GET first: 4.05 (clause 6.1.1 after 6.2: POST); the data request after it on the same association
  trigger-indirect  a ProfileDownloadTriggerRequest of an eIM with indirectProfileDownload: undefinedError
  trigger-direct    the same of an eIM without it: over CoAP injection the result would have no session to go in, so
                    undefinedError as well
  too-large         a request of 420 octets without Block1, past the IPAe's reader of 384: 4.13 with Block1 SZX 4
                    (RFC 7959 2.9.3), the record passed over; the data request after it on the same association is served
  eim-closes        the eIM sends close_notify after its response: the association ends at once as served
  wrong-cert        the eIM's DTLS certificate of another P-256 key under the same chain: the IPAe refuses the handshake
                    with a fatal alert (clause 2.6.3.2: the entry's trustedEimPkTls), no CoAP at all

A404's Notifications end to end (clause 3.3.1 steps 9 to 16, pages 72 to 74; clause 5.14.4):
PROFILE_OPERATIONAL1 installed first by the test's own IPAd (tests/sgp33_download.py,
#METADATA_OP_PROF1 with notificationConfigurationInfo for every event), its Notifications removed.

  notify-delete     an eUICC Package deleting it: TransferEimPackageResponse ePRAndNotifications, the signed result
                    (euiccSignEPR verified) and the pending delete Notification (OtherSignedNotification, its signature
                    verified with PK.EUICC.ECDSA); EimAcknowledgements of both sequence numbers; an IpaEuiccDataRequest
                    for 'A0' and 'A2' then finds both lists empty (steps 13, 15, 16)
  notify-switch     an eUICC Package enabling it: the ISD-R's REFRESH ends the association with no response;
                    the new CAT session's association (resumed: the session is kept over the REFRESH) gives the kept
                    result and the enable Notification to an IpaEuiccDataRequest for 'A0' and 'A2', both verified,
                    acknowledged, and gone at the next request
  notify-pir        the installation's ProfileInstallationResult and install Notification left pending: a getRAT
                    package's response is ePRAndNotifications with both (a package with PSMOs, step 9)
  notify-full       PROFILE_OPERATIONAL2 installed as well, four records pending (some 3200 octets, more than the ISD-R's
                    response of 2048): the oldest that fit go with the result, oldest first; the rest with the IpaEuiccData
                    after the eIM's acknowledgement; none after the second (UD-21)
  notify-eco        the same as notify-pir with an eUICC Package of eCOs (listEim): the result alone (step 9 asks for PSMOs), the
                    ProfileInstallationResult left for an IpaEuiccDataRequest

DTLS session resumption (clause 3.1.2.2: "IPA SHOULD implement both ... The Session Identifiers as defined in
RFC 5246 [8], or The Session Tickets as defined in RFC 5077 [20]"): the attempt's poll timer runs again after
the first association, and the eIM's DTLS servers share their sessions (tests/dtls_peer.py cache and tickets).

  resume-id         two associations, the eIM keeps session IDs: the second is the abbreviated handshake (RFC 5246 7.3)
  resume-ticket     the same with RFC 5077 tickets of 32 octets (the SessionTicket extension in every ClientHello)
  resume-ticket-long a ticket of 37 octets, one past URDOS_IPAE_TICKET_MAX: not kept (its ClientHello with the eIM's
                    cookie would not fit one datagram of 240 octets), the second association a full handshake
  resume-23h        the terminal's clock 23 hours later at the second: resumed (within URDOS_IPAE_RESUME_SECONDS)
  resume-expired    two days later: no session offered, a full handshake (RFC 5246 Appendix F.1.4, 24 hours)
  resume-trust      the eIM's configuration replaced between them (ES10b.eUICCMemoryReset resetEimConfigData, then
                    AddInitialEim with another trustedEimPkTls): the session is not offered to the new entry's eIM
  resume-alert      the second eIM's ServerHello takes the session with extended_master_secret the other way round: the
                    IPAe refuses it (RFC 7627 5.3, handshake_failure), forgets the session (RFC 5246 7.2.2), and the third
                    association (the retry) offers none
  resume-timeout    the second eIM answers nothing: the IPAe's DTLS timer runs out (RFC 6347 4.2.4.1), the attempt fails
                    without an alert, the session is kept (no fatal alert: RFC 5246 7.2.2 does not apply), and the third
                    association resumes it
  resume-back       the terminal's clock a day earlier at the second: no session offered (a clock that went back is no
                    measure of the session's age)

    test_ipae_coap_inject.py <urdos-mkimage> <urdos-host> <work dir> [case ...]   (exit 77: skipped without pySim or the module)
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "vectors"))


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


coaps = load("urdos_test_ipae_coaps", ROOT / "tests" / "test_ipae_coaps.py")
inj = load("urdos_test_ipae_inject", ROOT / "tests" / "test_ipae_inject.py")
dl = coaps.dl
import coap_inject_peer  # noqa: E402
import coap_peer  # noqa: E402
import dtls_peer  # noqa: E402
import sgp33_lib  # noqa: E402

COAPS_PORT = 5684
POST, GET = coap_peer.code(0, 2), coap_peer.code(0, 1)
INJECT_COAPS = (b"\x10", 4)  # EimSupportedProtocol eimInjectCoaps(3) alone (clause 4.2)

CASES = {
    "data": {"sends": ["data"], "expect": ["ipaEuiccDataResponse"], "block2_szx": 2},
    "package-ack": {"sends": ["package", "acks", "results"], "expect": ["euiccPackageResult", "eimPackageReceivedWithCid", "ipaEuiccDataResponse"]},
    "block1": {"sends": ["package"], "expect": ["euiccPackageResult"], "block1_szx": 1},
    "unknown": {"sends": ["not-transfer"], "expect": ["eimPackageErrorWithCid"]},
    "get-then-data": {"sends": ["get", "data"], "expect": [coap_peer.code(4, 5), "ipaEuiccDataResponse"]},
    "trigger-indirect": {"sends": ["trigger"], "expect": ["eimPackageErrorWithCid"]},
    "trigger-direct": {"sends": ["trigger"], "expect": ["eimPackageErrorWithCid"], "no_indirect": True},
    "too-large": {"sends": ["large", "data"], "expect": [coap_peer.code(4, 13), "ipaEuiccDataResponse"]},
    "eim-closes": {"sends": ["data"], "expect": ["ipaEuiccDataResponse"], "eim_closes": True},
    "wrong-cert": {"sends": ["data"], "expect": [], "tag": "other"},
    # Notifications (A404). `associations` the requests of each association when there are several.
    "notify-delete": {"install": True, "sends": ["delete", "acks", "lists"],
                      "expect": ["ePRAndNotifications", "eimPackageReceivedWithCid", "ipaEuiccDataResponse"], "notify": "delete"},
    "notify-switch": {"install": True, "associations": [["enable"], ["lists", "acks", "lists"]], "notify": "enable",
                      "share": "cache"},
    "notify-pir": {"install": True, "keep_notes": True, "sends": ["package"], "notify": "pir"},
    "notify-eco": {"install": True, "keep_notes": True, "sends": ["eco", "lists"], "notify": "eco"},
    "notify-full": {"install": True, "install2": True, "keep_notes": True, "sends": ["package", "acks", "lists", "acks", "lists"],
                    "notify": "full"},
    # Resumption. `resumed` and `offered` per association, `between` what changes before each next one, `dtls` the
    # eIM's DTLS options per association (beside the sessions its servers share), `failed` the associations refused.
    "resume-id": {"sends": ["data"], "expect": ["ipaEuiccDataResponse"], "resume": {"share": "cache", "offered": [False, True],
                  "resumed": [False, True]}},
    "resume-ticket": {"sends": ["data"], "expect": ["ipaEuiccDataResponse"], "resume": {"share": "tickets",
                      "offered": [False, True], "resumed": [False, True], "ticket": True,
                      "dtls": [{"ticket_len": 32}, {"ticket_len": 32}]}},
    "resume-ticket-long": {"sends": ["data"], "expect": ["ipaEuiccDataResponse"], "resume": {"share": "tickets",
                           "offered": [False, False], "resumed": [False, False], "dtls": [{"ticket_len": 37}, {}]}},
    "resume-23h": {"sends": ["data"], "expect": ["ipaEuiccDataResponse"], "resume": {"share": "cache", "offered": [False, True],
                   "resumed": [False, True], "between": ["23h"]}},
    "resume-expired": {"sends": ["data"], "expect": ["ipaEuiccDataResponse"], "resume": {"share": "cache",
                       "offered": [False, False], "resumed": [False, False], "between": ["2d"]}},
    "resume-trust": {"sends": ["data"], "expect": ["ipaEuiccDataResponse"], "resume": {"share": "cache",
                     "offered": [False, False], "resumed": [False, False], "between": ["trust"], "tags": ["p256", "other"]}},
    "resume-alert": {"sends": ["data"], "expect": ["ipaEuiccDataResponse"], "resume": {"share": "cache",
                     "offered": [False, True, False], "resumed": [False, False, False], "failed": {1: b"\x02\x28"},
                     "dtls": [{}, {"flip_ems": True}, {}]}},
    "resume-timeout": {"sends": ["data"], "expect": ["ipaEuiccDataResponse"], "resume": {"share": "cache",
                       "offered": [False, True, True], "resumed": [False, False, True], "failed": {1: None},
                       "dtls": [{}, {"mute": True}, {}]}},
    "resume-back": {"sends": ["data"], "expect": ["ipaEuiccDataResponse"], "resume": {"share": "cache",
                    "offered": [False, False], "resumed": [False, False], "between": ["back"]}},
}


class Stand:
    """What test_ipae_download.py's Device asks of its eIM: done (the next poll's timer is not run) and closed()."""

    def __init__(self) -> None:
        self.done = False

    def closed(self) -> None:
        pass


class InjectCoapsDevice(dl.Device):
    """The terminal of tests/test_ipae_coaps.py: a UDP channel to the eIM's port 5684 carried datagram by datagram, whose
    DTLS server's application is the injecting eIM's CoAP client; the client's first request once the handshake is done."""

    case: dict = {}

    def begin(self, make_client) -> None:
        """After the constructor (tests/test_ipae_coaps.py's replaying_raw puts the download test's in its place)."""
        self.sessions: list = []  # (DTLS server, CoAP client)
        self.shared: dict = {}  # The sessions the eIM's DTLS servers keep (session ID or ticket -> session)
        self.refreshes = 0
        self.refreshed = False
        self.make_client = make_client
        self.trace: list[str] = []
        self.closed_channels = 0

    def step(self) -> bool:
        if self.refreshed and self.sw >> 8 != 0x91:
            # After the REFRESH, the channel gone with it, the timers of the old CAT session dropped.
            self.refreshed = False
            self.channels.clear()
            self.timers.clear()
            self.trace.append("profile")
            _d, self.sw = self.card.send(dl.PROFILE)
            return True
        return super().step()

    def fetch(self) -> None:
        command, sw = self.card._raw(bytes([0x80, 0x12, 0x00, 0x00, self.sw & 0xFF]))
        if sw != 0x9000 or not command or command[0] != 0xD0:
            raise RuntimeError(f"FETCH answered {sw:04X} {command.hex()}")
        _tag, start, length, _end = dl.read_tlv(command)
        objects = dl.comprehension(command[start:start + length])
        number, kind, qualifier = objects[0x01][0], objects[0x01][1], objects[0x01][2]
        channel = self.channels.get(1)
        ours = channel is not None and getattr(channel, "coaps", False)
        if kind == 0x40 and not qualifier & 0x08 and objects[0x3C][0] == 0x01 and int.from_bytes(objects[0x3C][1:3], "big") == COAPS_PORT:
            self.commands.append(kind)
            ch = dl.Channel("udp", objects[0x3E][1:], COAPS_PORT)
            ch.coaps, ch.queue = True, []
            pki = dl.load("urdos_tls_flights", ROOT / "tools/vectors/tls_flights.py").make_pki()
            pki["other"] = other_leaf(pki["p256"])
            client = self.make_client()
            # The eIM's servers of one case share their sessions (cache, tickets) for resumption.
            resume = self.case.get("resume", {})
            at = len(self.sessions)
            opts = dict(resume.get("dtls", [{}] * (at + 1))[at]) if resume else {}
            if resume or self.case.get("share"):
                opts[resume.get("share") or self.case["share"]] = self.shared
            tag = resume.get("tags", [])[at] if at < len(resume.get("tags", [])) else self.case.get("tag", "p256")
            ch.server = coaps.InProcessDtls(ch.queue, pki, tag=tag, app=client, **opts)
            ch.client = client
            self.sessions.append((ch.server, client))
            self.channels[1] = ch
            self.trace.append("open 5684")
            self.respond(self.tr("TR_OPEN_CHANNEL", number))
            return
        if ours and kind == 0x43:  # SEND DATA: one datagram (TS 102 223 v18.3 clause 6.4.30)
            self.commands.append(kind)
            if qualifier & 0x01 == 0:
                raise RuntimeError("SEND DATA to store: the IPAe's datagrams are one command each")
            channel.server.datagram(objects[0x36], ("card", 1))
            if channel.server.open and not channel.client.started:
                for message in channel.client.start():
                    channel.server.send(channel.server.record(dtls_peer.CT_APP, message, 1))
            if self.case.get("eim_closes") and channel.client.done and not getattr(channel, "eim_closed", False):
                # The eIM's close_notify after its last response (RFC 5246 7.2.1 in RFC 6347).
                channel.eim_closed = True
                self.trace.append("eim close_notify")
                channel.server.send(channel.server.record(dtls_peer.CT_ALERT, b"\x01\x00", 1))
            self.coap_next(channel)
            self.respond(self.tr("TR_SEND_DATA", number))
            return
        if ours and kind == 0x42:  # RECEIVE DATA: of the SDU in the Rx buffer (clause 6.4.29)
            self.commands.append(kind)
            want = objects[0x37][0]
            part, channel.rx = channel.rx[:want], channel.rx[want:]
            head = self.tr("TR_RECEIVE_HEAD", number)
            self.respond(head + dl.tlv(0xB6, part) + bytes([0xB7, 0x01, min(len(channel.rx), 0xFF)]))
            if not channel.rx:
                self.coap_next(channel)
            return
        if kind == 0x01:
            # REFRESH performed (Result '00', as in tests/test_ipae_inject.py); the terminal closes the channel
            # (TS 102 223 v18.3 clause 6.4.27.5, page 67) and sends its profile again (a new CAT session).
            self.commands.append(kind)
            self.trace.append(f"refresh {qualifier:02X}")
            self.refreshes += 1
            self.refreshed = True
            self.respond(bytes([0x81, 0x03, number, kind, qualifier, 0x82, 0x02, 0x82, 0x81, 0x83, 0x01, 0x00]))
            return
        if ours and kind == 0x41:  # CLOSE CHANNEL
            self.commands.append(kind)
            self.channels.pop(1, None)
            self.closed_channels += 1
            self.trace.append("close 5684")
            self.eim.done = True
            self.respond(self.tr("TR_CLOSE_CHANNEL", number))
            return
        self._replay = (command, sw)
        super().fetch()

    def coap_next(self, channel) -> None:
        if not channel.rx and channel.queue:
            channel.rx = channel.queue.pop(0)
            channel.told = False


coaps.replaying_raw(InjectCoapsDevice)


def other_leaf(p256: dict) -> dict:
    """The eIM's chain of tools/vectors/tls_flights.py with a leaf of another P-256 key for the same name, issued by the
    same Sub CA: a valid chain whose key is not the entry's trustedEimPkTls (SGP.32 v1.3 clause 2.6.3.2)."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.derive_private_key(0x6B46 * 7919 + 1, ec.SECP256R1())
    sub = p256["sub"]
    utc = datetime.timezone.utc
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dl.HOST)]))
            .issuer_name(sub.subject).public_key(key.public_key()).serial_number(46)
            .not_valid_before(datetime.datetime(2026, 1, 1, tzinfo=utc)).not_valid_after(datetime.datetime(2036, 1, 1, tzinfo=utc))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(dl.HOST)]), critical=False)
            .sign(p256_sub_key(p256), hashes.SHA256()))
    return dict(p256, leaf=leaf, leaf_key=key)


def p256_sub_key(p256: dict):
    """The Sub CA's key as tools/vectors/tls_flights.py derives it ("sub p256")."""
    flights = sys.modules.get("urdos_tls_flights") or dl.load("urdos_tls_flights", ROOT / "tools/vectors/tls_flights.py")
    from cryptography.hazmat.primitives.asymmetric import ec

    return flights.scalar("sub p256", ec.SECP256R1())


def body_of(asn1, eimmod, smdp, send: str, seq: list[int]) -> tuple[int, bytes]:
    """The request's method and body: test_ipae_inject.py's TransferEimPackageRequest without its HTTP head."""
    if send == "get":
        return GET, b""
    if send == "large":
        return POST, dl.tlv(0xBF4E, dl.tlv(0xBF52, dl.tlv(0x5C, b"\xA2") + dl.tlv(0x83, bytes(410))))
    if send == "lists":
        # An IpaEuiccDataRequest for the Notifications and the eUICC Package Results (clause 2.11.1.2, 'A0' 'A2').
        return POST, asn1.encode("TransferEimPackageRequest", ("ipaEuiccDataRequest", {"tagList": bytes.fromhex("A0A2")}))
    if send == "eco":
        # An eUICC Package of eCOs (listEim, clause 2.11.1.1.2).
        package = eimmod.package(smdp.eid, 1, eimmod.ecos(("listEim", {})), eim_id=dl.EIM_ID, transaction=inj.TX)
        return POST, dl.tlv(0xBF4E, package)
    if send == "delete":
        # An eUICC Package deleting PROFILE_OPERATIONAL1 (disabled since its installation, conf EMPTY).
        package = eimmod.package(smdp.eid, 1, eimmod.psmos(eimmod.delete(dl.sgp33_download.ICCID_OP_PROF1)), eim_id=dl.EIM_ID,
                                 transaction=inj.TX)
        return POST, dl.tlv(0xBF4E, package)
    whole = inj.request_of(asn1, eimmod, smdp, send, seq)
    return POST, whole[whole.index(b"\r\n\r\n") + 4:]


def records_of(asn1, body: bytes) -> list[tuple[str, int, bytes]]:
    """The signed eUICC Package Results and the Notifications of a TransferEimPackageResponse, each as (kind 'result'
    or 'notification', seqNumber, its octets as sent): the euiccPackageResult alone or with its notificationList
    (ePRAndNotifications), and an ipaEuiccDataResponse's euiccPackageResultList 'A2' and notificationsList 'A0'."""
    kind, value = asn1.decode("TransferEimPackageResponse", body)
    outer = dl.inner(body)
    found = []

    def result(octets):
        kind_r, v = asn1.decode("EuiccPackageResult", octets)
        if kind_r == "euiccPackageResultSigned" and "seqNumber" in v["euiccPackageResultDataSigned"]:
            found.append(("result", v["euiccPackageResultDataSigned"]["seqNumber"], octets))

    def note(octets):
        from pySim.esim import rsp as pysim_rsp  # SGP.22's PendingNotification, as tests/test_sgp33_notify.py reads it

        kind_n, v = pysim_rsp.asn1.decode("PendingNotification", octets)
        meta = v.get("tbsOtherNotification") or v.get("profileInstallationResultData", {}).get("notificationMetadata") or {}
        if "seqNumber" in meta:
            found.append(("notification", meta["seqNumber"], octets))
        elif kind_n:
            found.append(("notification", -1, octets))

    if kind == "euiccPackageResult":
        result(outer)
    elif kind == "ePRAndNotifications":
        parts = dl.children(dl.inner(outer))
        result(parts[0][1])
        for _tag, octets in dl.children(dl.inner(parts[1][1])):
            note(octets)
    elif kind == "ipaEuiccDataResponse" and value[0] == "ipaEuiccData":
        # IpaEuiccDataResponse [82] CHOICE: ipaEuiccData its first alternative, [0] under the module's AUTOMATIC TAGS.
        for tag, member in dl.children(dl.inner(dl.children(dl.inner(outer))[0][1])):
            if tag == 0xA2:
                for _t, octets in dl.children(dl.inner(member)):
                    result(octets)
            if tag == 0xA0:
                for _t, octets in dl.children(dl.inner(member)):
                    note(octets)
    return found


def run_case(name: str, case: dict, mkimage: str, host: str, work: pathlib.Path, asn1, rsp, ref, eimmod) -> list[str]:
    problems: list[str] = []
    flash, identity = sgp33_lib.card_image(mkimage, work)
    ipad = sgp33_lib.Ipad(host, flash)
    card = ipad.card
    try:
        smdp = dl.sgp33_download.Smdp(ipad, identity, curve="NIST", seed=f"ipae coap inject {name}")
        _tls_files, tls_spki = dl.tls_material(work)
        for label, apdu in (("TERMINAL CAPABILITY", dl.CAPABILITY_IPAD), ("TERMINAL PROFILE", dl.PROFILE)):
            _d, sw = card.send(apdu)
            if label == "TERMINAL PROFILE" and sw >> 8 == 0x91:
                sw = dl.os_event_list(card, ref, sw)
            if sw != 0x9000:
                return [f"{label} answered {sw:04X}"]
        problems += ipad.open_channel_and_select_isdr()
        if case.get("install"):
            # As test_ipae_inject.py's case of a package that enables a profile: PROFILE_OPERATIONAL1 installed, its Notifications removed.
            _aid, more = dl.sgp33_download.install(ipad, identity, 1, f"ipae coap inject {name}", conf="EMPTY", step=name)
            problems += more
            if case.get("install2"):
                _aid, more = dl.sgp33_download.install(ipad, identity, 2, f"ipae coap inject {name} 2", conf="EMPTY", step=name)
                problems += more
            if not case.get("keep_notes"):
                problems += eimmod.cleared(name, eimmod.Session(ipad, identity, f"ipae coap inject {name}"))
            if problems:
                return problems
        _d, sw = ipad.store_data_script(inj.add_initial_eim(asn1, eimmod, tls_spki, smdp.pki.ci_id, INJECT_COAPS, not case.get("no_indirect")))
        if sw != 0x9000:
            return problems + [f"AddInitialEim answered {sw:04X}"]
        device = InjectCoapsDevice(card, ref, Stand(), [])

        def make_client():
            # The acknowledgement names the sequence number of the result the package before it got (clause
            # 5.14.4), and those of the Notifications and kept results the association was given (step 13).
            sends = case["associations"][len(device.sessions)] if case.get("associations") else case["sends"]
            client = coap_inject_peer.CoapClient([], dl.HOST, block1_szx=case.get("block1_szx"), block2_szx=case.get("block2_szx"))
            client.requests = [None] * len(sends)
            client.sends = sends
            client.prepare = lambda index: body_of(asn1, eimmod, smdp, sends[index], seqs(client))
            return client

        def seqs(client) -> list[int]:
            found = []
            for c, body in client.responses:
                if c == coap_peer.code(2, 4) and body:
                    found += [seq for _kind, seq, _octets in records_of(asn1, body)]
            return found

        device.begin(make_client)
        InjectCoapsDevice.case = case
        activation = asn1.encode("IpaeActivationRequest", {"ipaeOption": (b"\x80", 1)})
        raw, sw = card._raw(bytes([ipad.cla(0x80), 0xE2, 0x91, 0x00, len(activation)]) + activation)
        if sw >> 8 == 0x61:
            raw, sw = card._raw(bytes([ipad.cla(0x00), 0xC0, 0x00, 0x00, sw & 0xFF]))
        device.sw = sw
        steps = device.run(40000)
        resume = case.get("resume")
        if case.get("notify"):
            # The switching package's REFRESH ends the first association; the next CAT session's is the second.
            if case.get("associations") and len(device.sessions) < len(case["associations"]):
                device.eim.done = False
                steps += device.run(40000)
            problems += judge_notify(name, case, device, asn1, eimmod.euicc_public(identity, smdp.pki.ci_id))
        elif resume:
            # The next associations, each after what changes before it, at the poll timer (or the retry's).
            for at in range(1, len(resume["offered"])):
                between = resume.get("between", [])
                change = between[at - 1] if at - 1 < len(between) else None
                if change in ("23h", "2d", "back"):
                    later_clock(device, change)
                elif change == "trust":
                    problems += new_trust(ipad, asn1, eimmod, smdp)
                device.eim.done = False
                steps += device.run(40000)
            problems += judge_resume(name, case, device, asn1)
        else:
            problems += judge(name, case, device, asn1, smdp)
        print(f"  {name}: {steps} steps; trace {device.trace}; CoAP {[c.log for _s, c in device.sessions]}; timers {device.timers} at {device.now}"
              f"; ClientHello records {[s.hello_sizes for s, _c in device.sessions]}")
    finally:
        card.close()
    return problems


def verify_records(label: str, records, euicc_key, operation: str) -> list[str]:
    """Each result's euiccSignEPR over its euiccPackageResultDataSigned and '84 01 00' (no associationToken, clause
    2.11.2.1; tests/test_eim_end_to_end.py), each Notification an OtherSignedNotification of PROFILE_OPERATIONAL1's
    `operation` whose euiccNotificationSignature verifies over its tbsOtherNotification (SGP.22 v2.7 clause 5.7.10)."""
    from cryptography import x509

    problems = []
    import sgp33_eim
    # NotificationEvent (SGP.22 v2.7 clause 2.4a.1): notificationEnable(1), notificationDelete(3), as pySim reads a BIT STRING.
    want_op = {"delete": (b"\x10", 4), "enable": (b"\x40", 2)}[operation]
    for kind, seq, octets in records:
        if kind == "result":
            data = dl.children(dl.inner(dl.inner(octets)))
            signed, signature = data[0][1], dl.inner(data[1][1])
            if not dl.sgp33_download.verifies(euicc_key, signature, signed + sgp33_eim.TOKEN_ZERO):
                problems.append(f"{label}: the result {seq}'s euiccSignEPR does not verify with PK.EUICC.ECDSA")
            continue
        parts = dl.children(dl.inner(octets))
        if octets[:1] != b"\x30" or [t for t, _ in parts] != [0xBF2F, 0x5F37, 0x30, 0x30]:
            problems.append(f"{label}: notification {seq} is not a whole OtherSignedNotification: {octets[:24].hex()}")
            continue
        tbs, signature = parts[0][1], dl.inner(parts[1][1])
        meta = dl.sgp33_download.rsp().decode("NotificationMetadata", tbs)
        if meta.get("iccid") != dl.sgp33_download.ICCID_OP_PROF1 or meta.get("profileManagementOperation") != want_op:
            problems.append(f"{label}: notification {seq} is {meta}, not {want_op} of PROFILE_OPERATIONAL1")
        key = x509.load_der_x509_certificate(parts[2][1]).public_key()
        if key.public_numbers() != euicc_key.public_numbers() or not dl.sgp33_download.verifies(key, signature, tbs):
            problems.append(f"{label}: notification {seq}'s euiccNotificationSignature does not verify with PK.EUICC.ECDSA")
    return problems


def judge_notify(name: str, case: dict, device: InjectCoapsDevice, asn1, euicc_key) -> list[str]:
    """The Notifications of an injected PSMO package reach the eIM, verify, and are gone once acknowledged."""
    problems: list[str] = []
    if case["notify"] in ("pir", "eco", "full"):
        return problems + judge_pir(name, case, device, asn1)
    want = len(case.get("associations", [case.get("sends")]))
    if len(device.sessions) != want:
        return [f"{name}: {len(device.sessions)} associations, {want} expected: {device.trace}"]
    for at, (server, client) in enumerate(device.sessions):
        label = f"{name} association {at + 1}"
        problems += [f"{label}: DTLS: {p}" for p in server.problems] + [f"{label}: CoAP: {p}" for p in client.problems]
    server, client = device.sessions[-1]
    if not client.done or len(client.responses) != len(client.sends):
        return problems + [f"{name}: {len(client.responses)} of {len(client.sends)} requests answered: {client.log}"]
    answers = []
    for c, body in client.responses:
        if c != coap_peer.code(2, 4):
            return problems + [f"{name}: answered {c >> 5}.{c & 31:02d}"]
        answers.append((asn1.decode("TransferEimPackageResponse", body)[0], records_of(asn1, body)))
    first_kind, delivered = answers[0]
    acked = asn1.decode("TransferEimPackageResponse", client.responses[1][1])
    if case["notify"] == "delete":
        # Step 10 and clause 5.14.4: the result with the pending Notification, on the same association.
        if first_kind != "ePRAndNotifications":
            problems.append(f"{name}: the package answered {first_kind}, not ePRAndNotifications")
    else:
        # The switching package's association ends at the REFRESH, unanswered; the second one gives both lists.
        first_server, first_client = device.sessions[0]
        if device.refreshes != 1 or first_client.responses:
            problems.append(f"{name}: {device.refreshes} REFRESH, the enable answered {first_client.responses}")
        if first_kind != "ipaEuiccDataResponse":
            problems.append(f"{name}: the IpaEuiccDataRequest answered {first_kind}")
        # The DTLS session of the first association kept over the REFRESH and the new CAT session.
        if not server.resumed:
            problems.append(f"{name}: the association after the REFRESH was a full handshake ({server.log})")
    kinds = sorted(k for k, _s, _o in delivered)
    if kinds != ["notification", "result"]:
        problems.append(f"{name}: delivered {[(k, s) for k, s, _o in delivered]}, one result and one Notification expected")
    problems += verify_records(name, delivered, euicc_key, case["notify"])
    # Steps 13, 15, 16: the eIM's EimAcknowledgements of both numbers (eimPackageReceivedWithCid), then both lists empty.
    if acked[0] != "eimPackageReceivedWithCid":
        problems.append(f"{name}: the acknowledgement answered {acked}")
    last_kind, left = answers[-1]
    if last_kind != "ipaEuiccDataResponse" or left:
        problems.append(f"{name}: after the acknowledgement {last_kind} still holds {[(k, s) for k, s, _o in left]}")
    return problems


def judge_pir(name: str, case: dict, device: InjectCoapsDevice, asn1) -> list[str]:
    """A ProfileInstallationResult pending: with the result of a PSMO package, not with an eCO package's."""
    problems: list[str] = []
    if len(device.sessions) != 1:
        return [f"{name}: {len(device.sessions)} associations: {device.trace}"]
    server, client = device.sessions[0]
    problems += [f"{name}: DTLS: {p}" for p in server.problems] + [f"{name}: CoAP: {p}" for p in client.problems]
    if not client.done or any(c != coap_peer.code(2, 4) for c, _b in client.responses):
        return problems + [f"{name}: {client.log}"]
    kind = asn1.decode("TransferEimPackageResponse", client.responses[0][1])[0]
    records = records_of(asn1, client.responses[0][1])
    pirs = [o for k, _s, o in records if k == "notification" and o[:2] == b"\xBF\x37"]
    if case["notify"] == "full":
        # UD-21: the list longer than the ISD-R's response: the oldest Notifications that fit go with the result, the
        # rest with the IpaEuiccData after the eIM's acknowledgement, and after the second acknowledgement none is left.
        first = [s for k, s, _o in records if k == "notification"]
        later = [s for k, s, _o in records_of(asn1, client.responses[2][1]) if k == "notification"]
        last = records_of(asn1, client.responses[4][1])
        sizes = [len(b) for _c, b in client.responses]
        if (kind != "ePRAndNotifications" or not first or first != sorted(first) or not later or later != sorted(later)
                or max(first) >= min(later) or len(first) + len(later) < 3 or len(set(first + later)) != len(first + later)
                or last or max(sizes) > 2048):
            problems.append(f"{name}: {kind} with {first}, then {later}, then {[(k, s) for k, s, _o in last]}; sizes {sizes}")
    elif case["notify"] == "pir":
        # The ProfileInstallationResult and the installation's Other Notification (#METADATA_OP_PROF1: every event).
        if kind != "ePRAndNotifications" or len(pirs) != 1 or len(records) != 3:
            problems.append(f"{name}: the PSMO package answered {kind} with {[(k, s) for k, s, _o in records]}")
    else:
        later = records_of(asn1, client.responses[1][1])
        if kind != "euiccPackageResult" or len(records) != 1:
            problems.append(f"{name}: the eCO package answered {kind} with {[(k, s) for k, s, _o in records]}")
        if not any(k == "notification" and o[:2] == b"\xBF\x37" for k, _s, o in later):
            problems.append(f"{name}: the ProfileInstallationResult not in the IpaEuiccData after: {[(k, s) for k, s, _o in later]}")
    return problems


def later_clock(device, change: str) -> None:
    """The terminal's date and time (TS 102 223 v18.3 clause 8.39, tests/ipae_reference.py:
    28 November 2026, 01:30:45) 23 hours later (29 November 2026, 00:30:45) or two days
    later (30 November 2026, 01:30:45) for the next attempt's PROVIDE LOCAL INFORMATION."""
    data = bytearray(device.responses["TR_PLI_DATE_TIME"])
    at = data.index(b"\x26\x07")
    semi = lambda v: (v % 10) << 4 | v // 10  # noqa: E731
    data[at + 4], data[at + 5] = {"23h": (semi(29), semi(0)), "2d": (semi(30), semi(1)), "back": (semi(27), semi(1))}[change]
    device.responses["TR_PLI_DATE_TIME"] = bytes(data)


def new_trust(ipad, asn1, eimmod, smdp) -> list[str]:
    """The eIM's configuration removed (SGP.32 v1.3 ES10b.eUICCMemoryReset with resetEimConfigData(5))
    and the same eIM added again with the TLS key of other_leaf as its trustedEimPkTls (clause 2.6.3.2)."""
    from cryptography.hazmat.primitives import serialization

    # EuiccMemoryResetRequest [100] { resetOptions [2] BIT STRING }: six bits, resetEimConfigData(5) alone (two unused bits).
    reset = dl.tlv(0xBF64, dl.tlv(0x82, b"\x02\x04"))
    _d, sw = ipad.store_data_script(reset)
    if sw != 0x9000:
        return [f"eUICCMemoryReset answered {sw:04X}"]
    flights = sys.modules.get("urdos_tls_flights") or dl.load("urdos_tls_flights", ROOT / "tools/vectors/tls_flights.py")
    other = other_leaf(flights.make_pki()["p256"])
    spki = other["leaf"].public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    _d, sw = ipad.store_data_script(inj.add_initial_eim(asn1, eimmod, spki, smdp.pki.ci_id, INJECT_COAPS, True))
    return [] if sw == 0x9000 else [f"AddInitialEim of the new trust answered {sw:04X}"]


def judge_resume(name: str, case: dict, device: InjectCoapsDevice, asn1) -> list[str]:
    """Each association as the case has it: offered a session or not, resumed or not, refused or served."""
    problems: list[str] = []
    resume = case["resume"]
    if len(device.sessions) != len(resume["offered"]):
        return [f"{name}: {len(device.sessions)} associations, {len(resume['offered'])} expected: {device.trace}"]
    for at, (server, client) in enumerate(device.sessions):
        label = f"{name} association {at + 1}"
        problems += [f"{label}: DTLS: {p}" for p in server.problems] + [f"{label}: CoAP: {p}" for p in client.problems]
        hello = getattr(server, "ch", None) or {}
        # RFC 5077 3.2: the IPAe's DTLS client offers the SessionTicket extension in every ClientHello over CoAP.
        if dtls_peer.EXT_TICKET not in hello.get("ext", {}):
            problems.append(f"{label}: no SessionTicket extension in the ClientHello")
        # Every ClientHello in one datagram (URDOS_IPAE_SEND_MAX; tests/dtls_peer.py takes no ClientHello in fragments).
        if not server.hello_sizes or max(server.hello_sizes) > 240:
            problems.append(f"{label}: ClientHello records {server.hello_sizes}")
        offered = bool(server.offered_session) or bool(server.offered_ticket)
        if offered != resume["offered"][at]:
            problems.append(f"{label}: a session {'offered' if offered else 'not offered'} (ID {server.offered_session.hex()}, "
                            f"ticket {len(server.offered_ticket)} octets)")
        if resume.get("ticket") and resume["offered"][at] and not server.offered_ticket:
            problems.append(f"{label}: the session offered without its ticket")
        if server.resumed != resume["resumed"][at]:
            problems.append(f"{label}: {'abbreviated' if server.resumed else 'full'} handshake, log {server.log}")
        if at in resume.get("failed", {}):
            # RFC 7627 5.3 "the client MUST abort the handshake": handshake_failure (40), fatal; a mute eIM: no alert at all.
            if server.open or client.started or server.alert != resume["failed"][at]:
                problems.append(f"{label}: the association not refused as expected ({server.alert}, {server.log})")
            continue
        if not client.done or client.echoes != 1:
            problems.append(f"{label}: {len(client.responses)} of {len(case['sends'])} requests answered, Echo {client.echoes}")
        if not server.closed or server.alert != b"\x01\x00":
            problems.append(f"{label}: not ended with close_notify (alert {server.alert})")
        for c, body in client.responses:
            if c != coap_peer.code(2, 4) or asn1.decode("TransferEimPackageResponse", body)[0] != "ipaEuiccDataResponse":
                problems.append(f"{label}: answered {c >> 5}.{c & 31:02d}")
    if device.closed_channels != len(device.sessions):
        problems.append(f"{name}: {device.closed_channels} channels closed of {len(device.sessions)}")
    return problems


def judge(name: str, case: dict, device: InjectCoapsDevice, asn1, smdp) -> list[str]:
    problems: list[str] = []
    if not device.sessions:
        return [f"{name}: no UDP channel to the eIM's port 5684 was opened: {device.trace}"]
    server, client = device.sessions[0]
    # How the attempt ended, as the IPAe's next timer shows it: after a success the poll's
    # interval (an hour by default), after a failure the retry's (a minute by default).
    due = device.timers.get(1)
    succeeded = due is not None and due - device.now >= 600
    if case.get("tag"):
        if succeeded:
            problems.append(f"{name}: the attempt with a refused handshake ended as a success (timer {due} at {device.now})")
        # The handshake refused (clause 2.6.3.2: the eIM's key is the entry's trustedEimPkTls): no request, the channel closed.
        if server.open or client.started or client.responses:
            problems.append(f"{name}: the DTLS handshake with another key was not refused")
        # A fatal alert from the IPAe (RFC 5246 7.2.2): bad_certificate (42) or certificate_unknown (46), unknown_ca (48).
        if not server.alert or server.alert[0] != 2 or server.alert[1] not in (42, 46, 48):
            problems.append(f"{name}: the refusal's alert {server.alert.hex() if server.alert else None}")
        if not device.closed_channels:
            problems.append(f"{name}: the channel not closed after the refused handshake")
        return problems
    problems += [f"{name}: DTLS: {p}" for p in server.problems] + [f"{name}: CoAP: {p}" for p in client.problems]
    if len(device.sessions) != 1:
        problems.append(f"{name}: {len(device.sessions)} associations, one expected (the next poll's is not run)")
    if not client.done:
        problems.append(f"{name}: {len(client.responses)} of {len(case['sends'])} requests answered: {client.log}")
    if client.echoes != 1:
        problems.append(f"{name}: the Echo asked {client.echoes} times, once per association expected")
    if not succeeded:
        problems.append(f"{name}: the association did not end as served (the next timer {due} at {device.now}: a retry)")
    if case.get("eim_closes") and "eim close_notify" not in device.trace:
        problems.append(f"{name}: the eIM's close_notify was not sent")
    if not server.closed or server.alert != b"\x01\x00":
        problems.append(f"{name}: the association not ended with close_notify (alert {server.alert})")
    if not device.closed_channels:
        problems.append(f"{name}: the channel to port 5684 not closed")
    if case.get("block1_szx") is not None and client.blocks_out < 2:
        problems.append(f"{name}: the request not sent in Block1 blocks ({client.blocks_out})")
    for index, expect in enumerate(case["expect"]):
        if index >= len(client.responses):
            break
        c, body = client.responses[index]
        send = case["sends"][index]
        if isinstance(expect, int):
            if expect == coap_peer.code(4, 13) and client.hints.get(index) != (0, False, 4):
                problems.append(f"{name}: the 4.13's Block1 {client.hints.get(index)}, (0, no M, SZX 4) expected")
            if c != expect:
                problems.append(f"{name}: {send} answered {c >> 5}.{c & 31:02d}, {expect >> 5}.{expect & 31:02d} expected")
            continue
        if c != coap_peer.code(2, 4):
            problems.append(f"{name}: {send} answered {c >> 5}.{c & 31:02d}, not 2.04")
            continue
        try:
            kind, value = asn1.decode("TransferEimPackageResponse", body)
        except Exception as error:  # noqa: BLE001
            problems.append(f"{name}: no TransferEimPackageResponse: {error}: {body.hex()}")
            continue
        if kind != expect:
            problems.append(f"{name}: {send} answered {kind} {value}, not {expect}")
            continue
        if send == "data":
            data = value[1] if isinstance(value, tuple) else value
            caps = data.get("ipaCapabilities", {})
            protocols = caps.get("ipaSupportedProtocols")
            # ipaInjectCoaps(3) declared (clause 4.1): the fourth bit of
            # the BIT STRING; ipaRetrieveCoaps(1), the second, as well.
            if (data.get("eimTransactionId") != inj.TX or "euiccInfo1" not in data or not protocols or protocols[1] < 4
                    or protocols[0][0] & 0x50 != 0x50):
                problems.append(f"{name}: IPA data {data}")
            if case.get("block2_szx") is not None and client.blocks_in < 2:
                problems.append(f"{name}: the IPA data not in Block2 blocks ({client.blocks_in})")
        if send == "package":
            signed = value[1].get("euiccPackageResultDataSigned", {}) if isinstance(value, tuple) else {}
            if signed.get("eimTransactionId") != inj.TX or signed.get("eimId") != dl.EIM_ID:
                problems.append(f"{name}: the package result {value}")
        if send == "acks" and value.get("correlationId") != ("eidValue", smdp.eid):
            problems.append(f"{name}: the acknowledgement's correlationId {value}")
        if send == "results":
            data = value[1] if isinstance(value, tuple) else value
            if data.get("euiccPackageResultList"):
                problems.append(f"{name}: the acknowledged result is still there: {data}")
        if send == "not-transfer" and value.get("eimPackageError") != 2:
            problems.append(f"{name}: {value}, not unknownPackage")
        if send == "trigger" and (value.get("eimPackageError") != 127 or value.get("correlationId") != ("eimTransactionId", inj.TX)):
            problems.append(f"{name}: the indirect trigger answered {value}, not undefinedError with its eimTransactionId")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print(__doc__)
        return 2
    mkimage, host, work = argv[1], argv[2], pathlib.Path(argv[3])
    names = argv[4:] or list(CASES)
    try:
        import sgp33_download as module  # noqa: PLC0415
        dl.sgp33_download = module
        inj.dl.sgp33_download = module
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
        return 77
    work.mkdir(parents=True, exist_ok=True)
    total = 0
    for name in names:
        with tempfile.TemporaryDirectory(dir=work) as scratch:
            problems = run_case(name, CASES[name], mkimage, host, pathlib.Path(scratch), asn1, rsp, ref, eimmod)
        for problem in problems:
            print("PROBLEM", problem)
        print(f"{name}: {'held' if not problems else 'FAILED'}")
        total += len(problems)
    print(f"eIM Package Injection over CoAP with DTLS: {len(names)} cases, {total} problems")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
