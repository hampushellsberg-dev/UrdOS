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

"""UrdOS test: the IPAe rows of tests/test_ipae_w20.c end to end, against peers of Python's own (no YggdraSIM service).

urdos-host built with -Dipae=true on the card image of tests/sgp33_lib.py, driven by the device and the eIM of
tests/test_ipae_download.py (Python's ssl as the eIM's TLS 1.2 server, http.client's header reader, asn1tools on the
SGP.32 v1.3 module for every ESipa message, dnspython for the name), each case changing one thing of the peers:

- fqdn-type: the eIM associated with eimIdType eimIdTypeFqdn and no eimFqdn (SGP.32 v1.3 clause 2.11.1.1.2, page 34: eimFqdn
  "SHALL NOT be provided if eimIdType is eimIdTypeFqdn ... to avoid redundancy with eimId"): the IPAe reaches it at the
  eimId, its server_name is the eimId (clause 2.6.5: "the eIM FQDN registered during the eIM association").
- sni-retry: the eIM's server answers the first ClientHello, which carries server_name, with the fatal alert
  handshake_failure(40); clause 2.6.5 (page 26): "the IPA SHALL retry the TLS handshake without sending the Server Name
  indication extension". Two handshakes, the second without the extension, then the session as usual. sni-retry-twice:
  the second refused too: no third handshake in the attempt.
- sni-unrecognized: the alert is unrecognized_name(112): no retry, every handshake carries the name.
- device-change: a second CAT session whose device answers another IMEI: GetEimPackage carries notifyStateChange and
  stateChangeCause deviceChange(6) (clauses 5.14.5 and 6.3.2.6); a third session with the same IMEI carries none (told).
- rplmn: a Location status event with normal service and a Location information (TS 31.111 v19.4 clause 8.19: bytes 3 to
  5 MCC and MNC as TS 24.008 codes them, written here for MCC 001 MNC 01): GetEimPackage's rPLMN is those 3 octets.
- longer-objects: every COMPREHENSION-TLV object the IPAe reads one octet longer than defined (TS 102 223 v18.3 clause
  6.10.8, page 110: the receiver "shall ignore this extra information"): IMEI, Date-Time and Time zone, DNS server
  address, Channel status, Channel data length, Location status; the session runs whole and 'A9' has the TAC.

Usage: test_ipae_w20.py <urdos-mkimage> <urdos-host built with -Dipae=true> <work dir> [case ...]   (exit 77: skipped)
"""

from __future__ import annotations

import importlib.util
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


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dl = load("urdos_test_ipae_download", ROOT / "tests/test_ipae_download.py")

# MCC 001, MNC 01 (the test network of TS 23.003) as TS 24.008 clause 10.5.1.3 codes them: MCC digit 2 | digit 1, MNC
# digit 3 ('F' for a two-digit MNC) | MCC digit 3, MNC digit 2 | digit 1.
PLMN = bytes([0x00, 0xF1, 0x10])
# The rplmn case's Location status event: MCC 001, MNC 02, so that its rPLMN is told apart from the
# location the device of tests/ipae_reference.py answers PROVIDE LOCAL INFORMATION with (TR_PLI_LOCATION:
# MCC 001, MNC 01, which the IPAe asks for at the start of each session, and reports as rPLMN).
PLMN_EVENT = bytes([0x00, 0xF1, 0x20])
IMEI_OTHER = "001011234567808"

CASES = {
    "fqdn-type": {"fqdn_type": True},
    "sni-retry": {"sni_alert": ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE, "sni_refusals": 1},
    "sni-retry-twice": {"sni_alert": ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE, "sni_refusals": 2, "no_session": True},
    "sni-unrecognized": {"sni_alert": ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME, "sni_refusals": 1, "no_session": True},
    "device-change": {"device_change": True},
    "rplmn": {"rplmn": True},
    "longer-objects": {"longer": True, "data_tags": bytes.fromhex("A9A8")},
    # Step 21 of clause 3.2.3.2: a download from the default SM-DP+ with immediate enabling configured (clause 5.9.17)
    # is enabled by ES10b.ImmediateEnable, its REFRESH answered, and the next GetEimPackage carries notifyStateChange with
    # stateChangeCause immediateEnableProfile(5) (step 24); not configured, the IPAe's call is refused and nothing changes.
    # The eIM's ctxParams1 carries no MatchingID: clause 5.9.6 (page 132) grants the immediate enabling only "in case the
    # MatchingID is missing in CtxParams1" (core/src/psmo.c urdos_psmo_installed), in both cases, so that only the
    # configuration tells them apart.
    "immediate-enable": {"immediate": True, "trigger": {"profileDownloadData": ("contactDefaultSmdp", None)},
                         "expect_address": dl.DP_ADDRESS, "installs": True, "ctx_without_matching_id": True},
    # r6: the IPA and eUICC data items of clause 2.11.1.2 whole, each read by asn1tools and held to what the card has.
    "data-items": {"data_request": {"tagList": bytes.fromhex("A081A2BF20BF228384A5A6A8A9")}},
    "data-ci-truncated": {"data_request": {"tagList": bytes.fromhex("A5A6"), "ci": 4}},
    "data-ci-whole": {"data_request": {"tagList": bytes.fromhex("A6A5"), "ci": 20}},
    "data-ci-not-found": {"data_request": {"tagList": bytes.fromhex("A5A8"), "ci_other": True}},
    "data-criteria": {"data_request": {"tagList": bytes.fromhex("A0A2"), "searchCriteriaNotification": ("seqNumber", 999),
                                       "searchCriteriaEuiccPackageResult": ("seqNumber", 998)}},
    "immediate-not-configured": {"immediate": False, "trigger": {"profileDownloadData": ("contactDefaultSmdp", None)},
                                 "expect_address": dl.DP_ADDRESS, "installs": True, "ctx_without_matching_id": True},
}


class RefreshingDevice(dl.Device):
    """The device of tests/test_ipae_download.py that also takes a REFRESH: performed, then its TERMINAL PROFILE again."""

    refreshes = 0

    def fetch(self) -> None:
        sw = self.sw
        command, got = self.card._raw(bytes([0x80, 0x12, 0x00, 0x00, sw & 0xFF]))
        if got == 0x9000 and command and command[0] == 0xD0 and dl.comprehension(command[2 if command[1] < 0x80 else 3:]).get(0x01, b"\0\0")[1] == 0x01:
            objects = dl.comprehension(command[2 if command[1] < 0x80 else 3:])
            number, qualifier = objects[0x01][0], objects[0x01][2]
            self.refreshes += 1
            # TS 102 223 v18.3 clause 6.8: Command details, Device identities (terminal to UICC), Result '00'.
            self.respond(bytes([0x81, 0x03, number, 0x01, qualifier, 0x82, 0x02, 0x82, 0x81, 0x83, 0x01, 0x00]))
            self.refreshed = True
            return
        # Not a REFRESH: the parent's handling, its FETCH answered once with the command already fetched.
        card = self.card

        def once(_apdu: bytes):
            del card._raw
            return command, got

        card._raw = once
        dl.Device.fetch(self)

    def step(self) -> bool:
        if getattr(self, "refreshed", False) and self.sw >> 8 != 0x91:
            self.refreshed = False
            # The terminal's profile after the REFRESH (eUICC Profile State Change), a new CAT session.
            _d, self.sw = self.card.send(dl.PROFILE)
            self.timers.clear()
            self.channels.clear()
            self.eim.closed()
            return True
        return super().step()


class Eim20(dl.Eim):
    """The eIM of tests/test_ipae_download.py with a server_name callback and the GetEimPackage requests kept."""

    def __init__(self, *args, refusals: int = 0, alert: int | None = None, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.names: list[str | None] = []
        self.refusals, self.alert = refusals, alert
        self.gets: list[dict] = []
        self.context.sni_callback = self.sni

    def sni(self, _sslobject, name, _context):
        self.names.append(name)
        if self.alert is not None and len(self.names) <= self.refusals:
            return self.alert
        return None

    def received(self, data: bytes) -> bytes:
        if self.tls is None:
            # Python's ssl calls the callback only for a ClientHello with the extension: a handshake without one is
            # counted here, at the first octets of each connection.
            self.connections = getattr(self, "connections", 0) + 1
        try:
            return super().received(data)
        except ssl.SSLError:
            # The handshake refused (the callback's alert): the alert record is what goes back; the connection is done.
            out = self.outgoing.read()
            self.refused = getattr(self, "refused", 0) + 1
            return out

    def esipa(self, body: bytes) -> tuple[int, bytes]:
        # EUICCInfo2 ends with urdosExtensions [PRIVATE 20] ('F4', asn1/urdos-sgp32-extensions.asn), which SGP.32's
        # module reads as an unknown extension and does not write again: the parent's DER check is held to the card's
        # octets with that element taken out (each 'F4' inside an 'BF22', its lengths made again), and only there.
        stripped = strip_private_20(body)
        if stripped == body:
            return super().esipa(body)
        kept, self.problems = self.problems, []
        try:
            answer = super().esipa(body)
        finally:
            found, self.problems = self.problems, kept
        mine = self.asn1.encode("EsipaMessageFromIpaToEim", self.asn1.decode("EsipaMessageFromIpaToEim", body))
        for problem in found:
            if problem.endswith("not DER as asn1tools writes it") and mine == stripped:
                continue
            self.problems.append(problem)
        return answer

    def on_initiateAuthenticationRequestEsipa(self, value, body):
        status, answer = super().on_initiateAuthenticationRequestEsipa(value, body)
        if not self.script.get("ctx_without_matching_id") or self.ctx is None:
            return status, answer
        kind, (which, ok) = self.asn1.decode("EsipaMessageFromEimToIpa", answer)
        if which != "initiateAuthenticationOkEsipa" or "ctxParams1" not in ok:
            return status, answer
        context, members = ok["ctxParams1"]
        self.ctx = (context, {k: v for k, v in members.items() if k != "matchingId"})
        ok["ctxParams1"] = self.ctx
        return status, self.encode(kind, (which, ok))

    def on_authenticateClientRequestEsipa(self, value, body):
        if not self.script.get("ctx_without_matching_id"):
            return super().on_authenticateClientRequestEsipa(value, body)
        # The parent holds euiccSigned1's ctxParams1 to its own MatchingID; here it is held to the eIM's ctxParams1 without one.
        kind, ok = value["authenticateServerResponse"]
        if kind == "authenticateResponseOk" and ok["euiccSigned1"].get("ctxParams1") != self.ctx:
            self.problems.append(f"AuthenticateClient: euiccSigned1's ctxParams1 {ok['euiccSigned1'].get('ctxParams1')} is not the eIM's {self.ctx}")
        kept = len(self.problems)
        answer = super().on_authenticateClientRequestEsipa(value, body)
        self.problems[kept:] = [p for p in self.problems[kept:]
                                if p != "AuthenticateClient: euiccSigned1 does not hold the serverChallenge and the eIM's ctxParams1"]
        return answer

    def on_getEimPackageRequest(self, value, body):
        self.gets.append(value)
        request = self.script.get("data_request")
        if request is not None and not self.served_trigger:
            self.served_trigger = True
            wanted = {k: v for k, v in request.items() if k in ("tagList", "searchCriteriaNotification", "searchCriteriaEuiccPackageResult")}
            if "ci" in request:
                wanted["euiccCiPKIdentifierToBeUsed"] = self.smdp.pki.ci_id[:request["ci"]]
            if request.get("ci_other"):
                wanted["euiccCiPKIdentifierToBeUsed"] = bytes(20)
            wanted["eimTransactionId"] = dl.EIM_TX
            return 200, self.encode("getEimPackageResponse", ("ipaEuiccDataRequest", wanted))
        return super().on_getEimPackageRequest(value, body)


def strip_private_20(whole: bytes, inside: bool = False) -> bytes:
    """`whole` (one BER-TLV or several, definite lengths) with every 'F4' element inside an 'BF22' left out, the lengths of
    the elements around it made again; anything that does not read as BER-TLV is given back as it is."""
    out, at = b"", 0
    try:
        while at < len(whole):
            start = at
            tag = whole[at]
            at += 1
            if tag & 0x1F == 0x1F:
                while whole[at] & 0x80:
                    at += 1
                at += 1
            head = whole[start:at]
            n = whole[at]
            at += 1
            if n & 0x80:
                count = n & 0x7F
                n = int.from_bytes(whole[at:at + count], "big")
                at += count
            value = whole[at:at + n]
            if len(value) != n:
                return whole
            at += n
            if inside and head == b"\xF4":
                continue
            if head[0] & 0x20:
                value = strip_private_20(value, inside or head == b"\xBF\x22")
            out += head + der_length(len(value)) + value
    except IndexError:
        return whole
    return out


def der_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    octets = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(octets)]) + octets


def add_fqdn_type(asn1, tls_spki: bytes, ci_id: bytes) -> bytes:
    """AddInitialEimRequest with eimIdType eimIdTypeFqdn(2), the eimId the FQDN, and no eimFqdn."""
    whole = asn1.decode("AddInitialEimRequest", dl.add_initial_eim(asn1, tls_spki, ci_id))
    entry = whole["eimConfigurationDataList"][0]
    entry["eimId"] = dl.HOST
    entry.pop("eimFqdn")
    return asn1.encode("AddInitialEimRequest", whole)


def longer(data: bytes, tag: int) -> bytes:
    """`data`'s first object of `tag` (one-octet length) one octet longer, its BER-TLV head (D0 / D6, one-octet length) kept right."""
    at = 2 if data[0] in (0xD0, 0xD6, 0xD7) else 0
    while at < len(data):
        t, n = data[at], data[at + 1]
        if t & 0x7F == tag:
            out = data[:at] + bytes([t, n + 1]) + data[at + 2:at + 2 + n] + b"\x5A" + data[at + 2 + n:]
            if out[0] in (0xD0, 0xD6, 0xD7):
                out = out[:1] + bytes([out[1] + 1]) + out[2:]
            return out
        at += 2 + n
    raise RuntimeError(f"no object {tag:02X} in {data.hex()}")


def session(card, ref, eim, profile: bytes, imei: str | None = None, location: bytes | None = None, longer_objects: bool = False,
            most: int = 20000) -> tuple[object, int]:
    """One CAT session: TERMINAL PROFILE, then the device runs until the eIM has no package (or `most` exchanges)."""

    _d, sw = card.send(profile)
    if sw != 0x9000 and sw >> 8 != 0x91:
        raise RuntimeError(f"TERMINAL PROFILE answered {sw:04X}")
    device = dl.Device(card, ref, eim, [])
    prepare(device, imei, location, longer_objects)
    device.sw = sw
    return device, device.run(most)


def prepare(device, imei: str | None = None, location: bytes | None = None, longer_objects: bool = False) -> None:
    """The device's answers with the case's objects: another IMEI, a Location information, every object one octet longer."""
    from pySim import cat

    if imei is not None:
        number_one = device.responses["TR_PLI_IMEI"]
        head = number_one[:len(number_one) - 10]
        device.responses["TR_PLI_IMEI"] = head + cat.IMEI(decoded=imei).to_tlv()
    if location is not None:
        env = device.envelopes["ENV_LOCATION_NORMAL"]
        body = env[2:] + bytes([0x13, len(location)]) + location
        device.envelopes["ENV_LOCATION_NORMAL"] = bytes([0xD6, len(body)]) + body
    if longer_objects:
        r, e = device.responses, device.envelopes
        r["TR_PLI_IMEI"] = longer(r["TR_PLI_IMEI"], 0x14)
        r["TR_PLI_DATE_TIME"] = longer(r["TR_PLI_DATE_TIME"], 0x26)
        r["TR_OPEN_DNS_REQUEST"] = longer(longer(r["TR_OPEN_DNS_REQUEST"], 0x40), 0x38)
        r["TR_OPEN_CHANNEL"] = longer(r["TR_OPEN_CHANNEL"], 0x38)
        e["ENV_LOCATION_NORMAL"] = longer(e["ENV_LOCATION_NORMAL"], 0x1B)
        e["ENV_DATA_AVAILABLE_1"] = longer(e["ENV_DATA_AVAILABLE_1"], 0x38)


def run_immediate(name: str, case: dict, mkimage: str, host: str, work: pathlib.Path, asn1, rsp, ref) -> list[str]:
    problems: list[str] = []
    flash, identity = sgp33_lib.card_image(mkimage, work)
    ipad = sgp33_lib.Ipad(host, flash)
    card = ipad.card
    try:
        smdp = dl.sgp33_download.Smdp(ipad, identity, curve="NIST", seed=f"ipae w20 {name}")
        tls_files, tls_spki = dl.tls_material(work)
        for label, apdu in (("TERMINAL CAPABILITY", dl.CAPABILITY_IPAD), ("TERMINAL PROFILE", dl.PROFILE)):
            _d, sw = card.send(apdu)
            # The OS's own SET UP EVENT LIST after TERMINAL PROFILE,
            # answered as tests/test_ipae_download.py answers it.
            if label == "TERMINAL PROFILE" and sw >> 8 == 0x91:
                sw = dl.os_event_list(card, ref, sw)
            if sw != 0x9000:
                return [f"{label} answered {sw:04X}"]
        problems += ipad.open_channel_and_select_isdr()
        # The configured case: ConfigureImmediateProfileEnabling (clause 5.9.17) before any eIM is associated ("If any eIM
        # Configuration Data is already present ... associatedEimAlreadyExists"), with the SM-DP+'s OID and address ("the
        # eUICC SHALL verify that the OID and FQDN of the SM-DP+ ... match", clause 2.9.2); the other: SetDefaultDpAddress
        # (clause 5.9.25) as tests/test_ipae_download.py writes it, after the eIM.
        if case["immediate"]:
            request = asn1.encode("ConfigureImmediateProfileEnablingRequest",
                                  {"immediateEnableFlag": None, "defaultSmdpOid": dl.sgp33_download.S_SM_DP_OID, "defaultSmdpAddress": dl.DP_ADDRESS})
            answer, sw = ipad.store_data_script(request)
            if sw != 0x9000 or asn1.decode("ConfigureImmediateProfileEnablingResponse", answer).get("configImmediateEnableResult") != 0:
                return problems + [f"ConfigureImmediateProfileEnabling answered {sw:04X} {answer.hex()}"]
        _d, sw = ipad.store_data_script(dl.add_initial_eim(asn1, tls_spki, smdp.pki.ci_id))
        if sw != 0x9000:
            return problems + [f"AddInitialEim answered {sw:04X}"]
        if not case["immediate"]:
            _d, sw = ipad.store_data_script(dl.tlv(0xBF65, dl.tlv(0x80, dl.DP_ADDRESS.encode())))
            if sw != 0x9000:
                return problems + [f"SetDefaultDpAddress answered {sw:04X}"]
        eim = Eim20(asn1, rsp, smdp, tls_files, case["trigger"], problems, case)
        activation = asn1.encode("IpaeActivationRequest", {"ipaeOption": (b"\x80", 1)})
        raw, sw = card._raw(bytes([ipad.cla(0x80), 0xE2, 0x91, 0x00, len(activation)]) + activation)
        if sw >> 8 == 0x61:
            raw, sw = card._raw(bytes([ipad.cla(0x00), 0xC0, 0x00, 0x00, sw & 0xFF]))
        device = RefreshingDevice(card, ref, eim, [])
        device.sw = sw
        device.run()
        if not eim.gets:
            return problems + [f"{name}: no GetEimPackage ({eim.log})"]
        told = [g for g in eim.gets if "notifyStateChange" in g]
        if case["immediate"]:
            if device.refreshes != 1:
                problems.append(f"{name}: {device.refreshes} REFRESH, not the one of the immediate enabling")
            if len(told) != 1 or told[0].get("stateChangeCause") != 5 or told[0] is not eim.gets[1]:
                problems.append(f"{name}: GetEimPackage {eim.gets}: not notifyStateChange with immediateEnableProfile(5) once, after the switch")
            if "handleNotificationEsipa" not in eim.log[eim.log.index("getEimPackageRequest", 1) - 1 if eim.log.count("getEimPackageRequest") > 1 else 0:]:
                problems.append(f"{name}: no Notification delivered after the switch ({eim.log})")
        else:
            if device.refreshes != 0 or told:
                problems.append(f"{name}: {device.refreshes} REFRESH, {told}: immediate enabling not configured, nothing changes")
        if os.environ.get("URDOS_IPAE_W20_VERBOSE"):
            print(f"  {name}: ESipa {eim.log}, gets {eim.gets}")
    finally:
        card.close()
    return problems


def run_case(name: str, case: dict, mkimage: str, host: str, work: pathlib.Path, asn1, rsp, ref) -> list[str]:
    if "immediate" in case:
        return run_immediate(name, case, mkimage, host, work, asn1, rsp, ref)
    problems: list[str] = []
    flash, identity = sgp33_lib.card_image(mkimage, work)
    ipad = sgp33_lib.Ipad(host, flash)
    card = ipad.card
    try:
        smdp = dl.sgp33_download.Smdp(ipad, identity, curve="NIST", seed=f"ipae w20 {name}")
        tls_files, tls_spki = dl.tls_material(work)
        for label, apdu in (("TERMINAL CAPABILITY", dl.CAPABILITY_IPAD), ("TERMINAL PROFILE", dl.PROFILE)):
            _d, sw = card.send(apdu)
            # The OS's own SET UP EVENT LIST after TERMINAL PROFILE,
            # answered as tests/test_ipae_download.py answers it.
            if label == "TERMINAL PROFILE" and sw >> 8 == 0x91:
                sw = dl.os_event_list(card, ref, sw)
            if sw != 0x9000:
                return [f"{label} answered {sw:04X}"]
        problems += ipad.open_channel_and_select_isdr()
        add = add_fqdn_type(asn1, tls_spki, smdp.pki.ci_id) if case.get("fqdn_type") else dl.add_initial_eim(asn1, tls_spki, smdp.pki.ci_id)
        _d, sw = ipad.store_data_script(add)
        if sw != 0x9000:
            return problems + [f"AddInitialEim answered {sw:04X}"]
        eim = Eim20(asn1, rsp, smdp, tls_files, None, problems, case, refusals=case.get("sni_refusals", 0), alert=case.get("sni_alert"))
        activation = asn1.encode("IpaeActivationRequest", {"ipaeOption": (b"\x80", 1)})
        raw, sw = card._raw(bytes([ipad.cla(0x80), 0xE2, 0x91, 0x00, len(activation)]) + activation)
        if sw >> 8 == 0x61:
            raw, sw = card._raw(bytes([ipad.cla(0x00), 0xC0, 0x00, 0x00, sw & 0xFF]))
        if case.get("no_session"):
            device = dl.Device(card, ref, eim, [])
            device.sw = sw
            # The first attempt alone: its end is the CLOSE CHANNEL after the refusals (a bounded run of the device).
            device.run(160)
            return problems + judge_sni(name, case, eim)
        device = dl.Device(card, ref, eim, [])
        # E-UTRAN's Location information (TS 31.111 v19.4 clause 8.19.3): MCC and MNC, a TAC of 2 octets, an ECI of 4.
        prepare(device, location=PLMN_EVENT + b"\x00\x01\x00\x00\x00\x01" if case.get("rplmn") else None,
                longer_objects=bool(case.get("longer")))
        device.sw = sw
        device.run()
        if "data_request" in case:
            return problems + judge_items(name, case, eim, smdp, asn1)
        if case.get("fqdn_type") or case.get("sni_alert") is not None:
            problems += judge_sni(name, case, eim)
        if not eim.gets:
            return problems + [f"{name}: no GetEimPackage ({eim.log})"]
        if case.get("fqdn_type"):
            if any(n != dl.HOST for n in eim.names):
                problems.append(f"{name}: server_name {eim.names}, not the eimId {dl.HOST}")
        if case.get("rplmn"):
            got = [g.get("rPLMN") for g in eim.gets]
            if PLMN_EVENT not in got:
                problems.append(f"{name}: rPLMN {got!r}, none the event's {PLMN_EVENT.hex()}")
        elif eim.gets[0].get("rPLMN") != PLMN:
            problems.append(f"{name}: rPLMN {eim.gets[0].get('rPLMN')!r}, not the {PLMN.hex()} of the device's PROVIDE LOCAL INFORMATION")
        if case.get("device_change"):
            if "notifyStateChange" in eim.gets[0]:
                problems.append(f"{name}: the first device owes nothing, and the request says {eim.gets[0]}")
            for label, imei, cause in (("another IMEI", IMEI_OTHER, 6), ("the same IMEI again", IMEI_OTHER, None)):
                eim.gets.clear()
                eim.done = False
                session(card, ref, eim, dl.PROFILE, imei=imei)
                first = eim.gets[0] if eim.gets else {}
                if cause is None and ("notifyStateChange" in first or "stateChangeCause" in first):
                    problems.append(f"{name}: {label}: {first} (the change was told)")
                if cause is not None and (first.get("notifyStateChange", 1) is not None or first.get("stateChangeCause") != cause):
                    problems.append(f"{name}: {label}: {first}, not notifyStateChange with stateChangeCause {cause}")
                if any("notifyStateChange" in g for g in eim.gets[1:]):
                    problems.append(f"{name}: {label}: notifyStateChange on a later GetEimPackage of the session")
        elif any("notifyStateChange" in g or "stateChangeCause" in g for g in eim.gets):
            problems.append(f"{name}: a state change notified with none made ({eim.gets})")
        if case.get("longer"):
            problems += dl.judge_data(name, dict(case, trigger=None), eim, device, asn1, smdp, ref)
    finally:
        card.close()
    return problems


def judge_items(name: str, case: dict, eim: Eim20, smdp, asn1) -> list[str]:
    """The IpaEuiccDataResponse of the case, read by asn1tools: every item asked for, as the card has it."""
    import sgp33_lib as lib

    provided = getattr(eim, "provided", None)
    if provided is None:
        return [f"{name}: no ProvideEimPackageResult ({eim.log})"]
    kind, response = provided["eimPackageResult"]
    if kind != "ipaEuiccDataResponse":
        return [f"{name}: {kind}"]
    request = case["data_request"]
    if request.get("ci_other"):
        want = ("ipaEuiccDataResponseError", {"eimTransactionId": dl.EIM_TX, "ipaEuiccDataErrorCode": 5})
        return [] if response == want else [f"{name}: {response}, not euiccCiPKIdNotFound"]
    if response[0] != "ipaEuiccData":
        return [f"{name}: {response}"]
    data = response[1]
    problems = []
    tags = request["tagList"]
    asked = lambda t: bytes.fromhex(t) in tags
    if asked("A5") and asn1.encode("Certificate", data.get("eumCertificate", {})) != smdp.eum_cert:
        problems.append(f"{name}: eumCertificate not the image's CERT.EUM.ECDSA")
    if asked("A6") and asn1.encode("Certificate", data.get("euiccCertificate", {})) != smdp.euicc_cert:
        problems.append(f"{name}: euiccCertificate not the image's CERT.EUICC.ECDSA")
    if asked("BF22"):
        info2 = data.get("euiccInfo2")
        if info2 is None or smdp.pki.ci_id not in info2.get("euiccCiPKIdListForSigning", []):
            problems.append(f"{name}: euiccInfo2 {info2!r:.120} without the CI of the image for signing")
    if asked("BF20") and "euiccInfo1" not in data:
        problems.append(f"{name}: no euiccInfo1")
    if asked("83") and data.get("rootSmdsAddress") != lib.TEST_ROOT_DS_ADDRESS:
        problems.append(f"{name}: rootSmdsAddress {data.get('rootSmdsAddress')!r}, not {lib.TEST_ROOT_DS_ADDRESS}")
    if asked("A0") and data.get("notificationsList") != []:
        problems.append(f"{name}: notificationsList {data.get('notificationsList')!r:.80}, the card keeps none")
    if asked("A2") and data.get("euiccPackageResultList") != []:
        problems.append(f"{name}: euiccPackageResultList {data.get('euiccPackageResultList')!r:.80}, the card keeps none")
    if asked("84") and "associationToken" not in data:
        problems.append(f"{name}: no associationToken (the IPA SHALL provide it)")
    if data.get("eimTransactionId") != dl.EIM_TX:
        problems.append(f"{name}: not the request's eimTransactionId")
    for member, tag in (("eumCertificate", "A5"), ("euiccCertificate", "A6"), ("euiccInfo2", "BF22"), ("rootSmdsAddress", "83"),
                        ("notificationsList", "A0"), ("euiccPackageResultList", "A2"), ("euiccInfo1", "BF20")):
        if member in data and not asked(tag):
            problems.append(f"{name}: {member} not asked for")
    return problems


def judge_sni(name: str, case: dict, eim: Eim20) -> list[str]:
    problems = []
    connections = getattr(eim, "connections", 0)
    named = [n for n in eim.names if n is not None]
    alert = case.get("sni_alert")
    if alert == ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE:
        # The retry: the second connection of the attempt sends no server_name, so the callback saw the first alone.
        want = 2
        if connections < want or eim.names[:2] != [dl.HOST, None]:
            problems.append(f"{name}: {connections} connections, server_name {eim.names}; want the name, then a ClientHello without it")
        # After the retry failed too the attempt is over: a connection after it is the next attempt's, with the name again.
        if case.get("sni_refusals") == 2 and (eim.names[:2] != [dl.HOST, None] or eim.names[2:3] not in ([], [dl.HOST])):
            problems.append(f"{name}: after the retry failed too: names {eim.names} (no third handshake in the attempt)")
    elif alert == ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME:
        if len(named) != connections or connections < 1:
            problems.append(f"{name}: {connections} connections, {len(named)} with server_name: a retry without it after unrecognized_name")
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
        codec = load("urdos_eim_codec_vectors", ROOT / "tools/vectors/eim_codec.py")
        sgp32 = dl.LIBRARY / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"
        if not sgp32.exists() or not dl.PYSIM_RSP.exists():
            raise sgp33_lib.Unavailable("the SGP.32 v1.3 module or pySim's rsp folder")
        asn1, _parsed = codec.load(dl.PYSIM_RSP, sgp32)
        rsp = module.rsp()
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
    print(f"the IPAe's rows: {len(names)} cases, {total} problems")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
