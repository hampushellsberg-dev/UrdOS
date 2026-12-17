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

"""The IPAe's ESipa over CoAP with DTLS (A45, A75 ipaRetrieveCoaps; SGP.32 v1.3 clauses 3.1.2.2 and 6.2), end
to end through urdos-host: an eIM entry with eimRetrieveCoaps alone, the IoT Device's terminal of
tests/test_ipae_download.py carrying a UDP channel datagram by datagram (TS 102 223 v18.3 clauses 6.4.29 and
6.4.30: one SDU in the Rx buffer at a time; one SEND DATA a datagram), tests/dtls_peer.py as the eIM's DTLS
1.2 server and tests/coap_peer.py as its CoAP server, which hold every datagram and message to RFC 6347, RFC
9146, RFC 7252, RFC 7959, RFC 9175 and SGP.32 v1.3 clause 6.2, and the eIM's ESipa side and the SGP.23
S_SM-DP+ of test_ipae_download.py, whose judge holds the session to SGP.32 v1.3 clause 3.2.3.2 as over HTTPS.

  empty            the empty trigger: the indirect download whole, the bound profile package down in Block2 blocks
  activation-code  the same with an Activation Code
  echo             the eIM asks for its Echo first (RFC 9175 2.3)
  separate         the eIM answers with an empty ACK and Confirmable responses (RFC 7252 5.2.2)
  lost-flight      the eIM's DTLS flight 2 lost once: the IPAe's DTLS timer on TIMER MANAGEMENT sends its ClientHello again
  lost-request     the eIM drops the first CoAP request: the IPAe's CoAP timer sends it again

    test_ipae_coaps.py <urdos-mkimage> <urdos-host> <work dir> [case ...]    (exit 77: skipped without pySim or the module)
"""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools" / "vectors"))


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


dl = load("urdos_ipae_download", ROOT / "tests" / "test_ipae_download.py")
import coap_peer  # noqa: E402
import dtls_peer  # noqa: E402

COAPS_PORT = 5684
CASES = {
    "empty": {"base": "empty"},
    "activation-code": {"base": "activation-code"},
    "echo": {"base": "empty", "coap": {"echo": True}},
    "separate": {"base": "empty", "coap": {"separate": True}},
    "lost-flight": {"base": "empty", "dtls": {"drop_flights": (1,)}},
    "lost-request": {"base": "empty", "coap": {"drop_first": 1}},
}


class InProcessDtls(dtls_peer.DtlsServer):
    """The DTLS server with its datagrams to the device's channel instead of a socket."""

    def __init__(self, out, pki, **opts):
        self.out = out
        super().__init__(None, pki, **opts)

    def send(self, datagram):
        self.out.append(datagram)


BaseDevice = dl.Device


class CoapsDevice(BaseDevice):
    """test_ipae_download.py's terminal, with a UDP channel to the eIM's port 5684 carried datagram by datagram."""

    case: dict = {}
    servers: list = []

    def fetch(self) -> None:
        command, sw = self.card._raw(bytes([0x80, 0x12, 0x00, 0x00, self.sw & 0xFF]))
        if sw != 0x9000 or not command or command[0] != 0xD0:
            raise RuntimeError(f"FETCH answered {sw:04X} {command.hex()}")
        _tag, start, length, _end = dl.read_tlv(command)
        objects = dl.comprehension(command[start:start + length])
        number, kind, qualifier = objects[0x01][0], objects[0x01][1], objects[0x01][2]
        channel = self.channels.get(1)
        coaps = channel is not None and getattr(channel, "coaps", False)
        if kind == 0x40 and not qualifier & 0x08 and objects[0x3C][0] == 0x01 and int.from_bytes(objects[0x3C][1:3], "big") == COAPS_PORT:
            self.commands.append(kind)
            ch = dl.Channel("udp", objects[0x3E][1:], COAPS_PORT)
            ch.coaps, ch.queue = True, []
            pki = dl.load("urdos_tls_flights", ROOT / "tools/vectors/tls_flights.py").make_pki()
            coap = coap_peer.CoapServer(self.handler, host=dl.HOST, port=COAPS_PORT, **self.case.get("coap", {}))
            ch.server = InProcessDtls(ch.queue, pki, app=coap, **self.case.get("dtls", {}))
            ch.coap = coap
            self.servers.append((ch.server, coap))
            self.channels[1] = ch
            self.respond(self.tr("TR_OPEN_CHANNEL", number))
            return
        if coaps and kind == 0x43:  # SEND DATA: one datagram (clause 6.4.30, "send immediately")
            self.commands.append(kind)
            if qualifier & 0x01 == 0:
                raise RuntimeError("SEND DATA to store: the IPAe's datagrams are one command each")
            channel.server.datagram(objects[0x36], ("card", 1))
            self.next_sdu(channel)
            self.respond(self.tr("TR_SEND_DATA", number))
            return
        if coaps and kind == 0x42:  # RECEIVE DATA: of the SDU in the Rx buffer (clause 6.4.29)
            self.commands.append(kind)
            want = objects[0x37][0]
            part, channel.rx = channel.rx[:want], channel.rx[want:]
            head = self.tr("TR_RECEIVE_HEAD", number)
            self.respond(head + dl.tlv(0xB6, part) + bytes([0xB7, 0x01, min(len(channel.rx), 0xFF)]))
            if not channel.rx:
                self.next_sdu(channel)
            return
        if coaps and kind == 0x41:  # CLOSE CHANNEL
            self.commands.append(kind)
            self.channels.pop(1, None)
            self.respond(self.tr("TR_CLOSE_CHANNEL", number))
            return
        # Everything else as the download test's terminal does: FETCH again is not possible, so it is replayed here.
        self._replay = (command, sw)
        super().fetch()

    def next_sdu(self, channel) -> None:
        """After one SDU has been downloaded the terminal "shall insert the next SDU" (clause 6.4.29)."""
        if not channel.rx and channel.queue:
            channel.rx = channel.queue.pop(0)
            channel.told = False

    def handler(self, body: bytes):
        status, answer = self.eim.esipa(body)
        return coap_peer.code(2, 4), (answer if status == 200 else b"")


def replaying_raw(device_cls):
    """The download test's fetch FETCHes itself: hand it the command already fetched once."""
    original = device_cls.fetch

    def raw_once(self, apdu):
        if apdu[1] == 0x12 and getattr(self, "_replay", None) is not None:
            r, self._replay = self._replay, None
            return r
        return self._card_raw(apdu)

    def init(self, card, ref, eim, log):
        BaseDevice.__init__(self, card, ref, eim, log)
        self._card_raw = card._raw
        card._raw = lambda apdu: raw_once(self, apdu)

    device_cls.__init__ = init
    return original


replaying_raw(CoapsDevice)


def add_initial_eim_coaps(asn1, tls_spki: bytes, ci_id: bytes, indirect: bool = True) -> bytes:
    """test_ipae_download.py's entry with eimSupportedProtocol eimRetrieveCoaps(1) alone (SGP.32 v1.3 clause 4.2)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    signing = ec.derive_private_key(int.from_bytes(hashlib.sha256(b"eim1 signing").digest(), "big") % (2**255) + 1, ec.SECP256R1())
    spki = signing.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    entry = {"eimId": dl.EIM_ID, "eimFqdn": dl.HOST, "eimIdType": 2, "counterValue": 0, "associationToken": -1,
             "eimPublicKeyData": ("eimPublicKey", asn1.decode("SubjectPublicKeyInfo", spki)),
             "trustedPublicKeyDataTls": ("trustedEimPkTls", asn1.decode("SubjectPublicKeyInfo", tls_spki)),
             "eimSupportedProtocol": (b"\x40", 2), "euiccCiPKId": ci_id}
    if indirect:
        entry["indirectProfileDownload"] = None
    return asn1.encode("AddInitialEimRequest", {"eimConfigurationDataList": [entry]})


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print(__doc__)
        return 2
    mkimage, host, work = argv[1], argv[2], pathlib.Path(argv[3])
    names = argv[4:] or list(CASES)
    try:
        import sgp33_download as module  # noqa: PLC0415
        dl.sgp33_download = module
        codec = dl.load("urdos_eim_codec_vectors", ROOT / "tools/vectors/eim_codec.py")
        sgp32 = dl.LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"
        if not sgp32.exists() or not dl.PYSIM_RSP.exists():
            raise dl.sgp33_lib.Unavailable("the SGP.32 v1.3 module or pySim's rsp folder")
        asn1, _parsed = codec.load(dl.PYSIM_RSP, sgp32)
        rsp = module.rsp()
        ref = dl.load("urdos_ipae_reference", ROOT / "tests/ipae_reference.py")
    except (dl.sgp33_lib.Unavailable, ImportError) as missing:
        print(f"skipped: {missing}")
        return dl.SKIP
    dl.Device = CoapsDevice
    dl.add_initial_eim = add_initial_eim_coaps
    work.mkdir(parents=True, exist_ok=True)
    total = 0
    for name in names:
        case = CASES[name]
        CoapsDevice.case = case
        CoapsDevice.servers = []
        with tempfile.TemporaryDirectory(dir=work) as scratch:
            problems = dl.run_case(name, dl.CASES[case["base"]], mkimage, host, pathlib.Path(scratch), asn1, rsp, ref)
        servers = CoapsDevice.servers
        if not servers:
            problems.append("no UDP channel to the eIM's port 5684 was opened")
        for srv, coap in servers:
            problems += ["DTLS: " + p for p in srv.problems] + ["CoAP: " + p for p in coap.problems]
        requests = sum(c.requests for _s, c in servers)
        if "echo" in case.get("coap", {}) and not any("4.01 with Echo" in c.log for _s, c in servers):
            problems.append("no Echo asked")
        if case.get("dtls", {}).get("drop_flights") and not any(s.peer_resent for s, _c in servers):
            problems.append("the lost flight was never asked for again")
        if case.get("coap", {}).get("drop_first") and not any(c.dropped for _s, c in servers):
            problems.append("no request dropped")
        for problem in problems:
            print("PROBLEM", problem)
        print(f"{name}: {'held' if not problems else 'FAILED'} ({len(servers)} DTLS sessions, {requests} CoAP requests)")
        total += len(problems)
    print(f"the IPAe's ESipa over CoAP with DTLS: {len(names)} cases, {total} problems")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
