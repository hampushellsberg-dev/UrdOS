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

"""UrdOS tests: the octets the IPAe's tests hold the card to (tests/test_ipae.c), written by outside libraries.

- The proactive commands the IPAe issues and the TERMINAL RESPONSEs and ENVELOPEs the scripted
  terminal sends (TS 102 223 v18.3), encoded by pySim's CAT module (pySim.cat) from their decoded
  form. pySim codes every object with the comprehension required flag set; the card's commands carry
  the flags, so tests/test_ipae.c compares tags without that flag. Where pySim has no codec, the
  octets are built here with struct and the gap is named beside them: Date-Time and Time zone (clause
  8.39, NotImplementedError), ENVELOPE (TIMER EXPIRATION) (clause 7.4.2, NotImplementedError), the DNS
  server address (clause 8.104, a raw octet string in pySim, and no member of its TerminalResponse),
  and the Timer value (clause 8.38), which pySim codes as binary integers where the clause has the
  semi-octets of TS 23.040 v19 clause 9.2.3.11: the value is handed to pySim already in semi-octets.
- The DNS queries and answers (RFC 1035 clause 4.1), written and read by dnspython; the answers it cannot write
  (a pointer that loops, lengths that lie) are built with struct, and their expected reading is the clause's.
- The time of a Date-Time and Time zone in seconds since 1970-01-01 UTC, by Python's datetime.
- The 'E1' template of the ISD-R's SELECT answer, IpaeActivationRequest and IpaeActivationResponse (SGP.32 v1.3 clause
  3.8.4), encoded by asn1tools from the three type definitions as the SGP.32 v1.3 ASN.1 module has them (its header:
  AUTOMATIC TAGS, EXTENSIBILITY IMPLIED), cut from the module's own text.

Usage: ipae_reference.py [tests/data/ipae_vectors.inc] (write), or ipae_reference.py --check <file>.
"""
from __future__ import annotations

import datetime
import os
import pathlib
import re
import struct
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

import asn1tools

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import pySim.cat as cat

HOST = "eim.example.test"
# The terminal's IMEI of the tests: TAC 00101123, SNR 456789 and a spare digit 0 ("it shall be set to zero, when
# transmitted by the MS", TS 23.003 v19.7 clause 6.2.1). A made-up identity of 15 decimal digits.
IMEI = "001011234567890"
DNS_SERVERS = (bytes([192, 0, 2, 53]), bytes([198, 51, 100, 53]))
EIM_ADDRESS = bytes([192, 0, 2, 4])
EIM_PORT = 443
BUFFER = 1400
BEARER = {"bearer_description": {"bearer_type": "packet_grps_utran_eutran", "bearer_parameters": {
    "precendence_class": 3, "delay": 4, "reliability": 3, "peak_throughput": 4, "mean_throughput": 31, "pdp_type": "ip"}}}


def cd(number: int, kind: str, qualifier: int) -> dict:
    return {"command_details": {"command_number": number, "type_of_command": kind, "command_qualifier": qualifier}}


def di(source: str, destination: str) -> dict:
    return {"device_identities": {"source_dev_id": source, "dest_dev_id": destination}}


def enc(cls, value) -> bytes:
    o = cls()
    o.from_dict(value)
    return o.to_tlv()


def semi(value: int) -> int:
    """TS 23.040 v19 clause 9.2.3.11: two digits in semi-octets, the first in the low half."""
    return ((value % 10) << 4) | (value // 10)


def timer_value(seconds: int) -> dict:
    # pySim's TimerValue is three Int8ub: hand it the semi-octets the clause has.
    return {"timer_value": {"hour": semi(seconds // 3600), "minute": semi((seconds // 60) % 60), "second": semi(seconds % 60)}}


def commands(query: bytes) -> list[tuple[str, bytes]]:
    """The commands the IPAe issues in the chain of tests/test_ipae.c, command number 1 (the test masks it)."""
    out = [
        ("SET_UP_EVENT_LIST", enc(cat.SetUpEventList, {"set_up_event_list": [cd(1, "set_up_event_list", 0), di("uicc", "terminal"),
                                                                         {"event_list": ["location_status", "data_available", "channel_status",
                                                                                         # Network Rejection (TS 31.111 v19.4 clause
                                                                                         # 7.5.2): pySim's Enum has no name for '12'.
                                                                                         0x12]}]})),
        # The default build's list, the IPAe's events with the BIP agent's and SCP81's (Local connection '0D').
        ("SET_UP_EVENT_LIST_DEFAULT", enc(cat.SetUpEventList, {"set_up_event_list": [cd(1, "set_up_event_list", 0), di("uicc", "terminal"),
                                                                                 {"event_list": ["location_status", "data_available", "channel_status",
                                                                                                 "local_connection", 0x12]}]})),
        # The IPAe inactive (an IPAd declared): the OS's session events and the BIP agent's Local
        # connection; a build with no application that asks for anything: the OS's two alone.
        ("SET_UP_EVENT_LIST_BIP", enc(cat.SetUpEventList, {"set_up_event_list": [cd(1, "set_up_event_list", 0), di("uicc", "terminal"),
                                                                             {"event_list": ["data_available", "channel_status", "local_connection"]}]})),
        ("SET_UP_EVENT_LIST_OS", enc(cat.SetUpEventList, {"set_up_event_list": [cd(1, "set_up_event_list", 0), di("uicc", "terminal"),
                                                                            {"event_list": ["data_available", "channel_status"]}]})),
        ("TIMER_START_POLL", enc(cat.TimerManagement, {"timer_management": [cd(1, "timer_management", 0), di("uicc", "terminal"),
                                                                        {"timer_identifier": 1}, timer_value(3600)]})),
        ("TIMER_START_RETRY", enc(cat.TimerManagement, {"timer_management": [cd(1, "timer_management", 0), di("uicc", "terminal"),
                                                                         {"timer_identifier": 1}, timer_value(60)]})),
        ("TIMER_START_RETRY_2", enc(cat.TimerManagement, {"timer_management": [cd(1, "timer_management", 0), di("uicc", "terminal"),
                                                                           {"timer_identifier": 1}, timer_value(120)]})),
        # The first attempt's timer at the start of a CAT session (URDOS_IPAE_FIRST_SECONDS), and
        # the watchdog (timer 2, URDOS_IPAE_WAIT_SECONDS) at each wait for data and each yield.
        ("TIMER_START_FIRST", enc(cat.TimerManagement, {"timer_management": [cd(1, "timer_management", 0), di("uicc", "terminal"),
                                                                         {"timer_identifier": 1}, timer_value(30)]})),
        ("TIMER_START_WATCH", enc(cat.TimerManagement, {"timer_management": [cd(1, "timer_management", 0), di("uicc", "terminal"),
                                                                         {"timer_identifier": 2}, timer_value(30)]})),
        ("PLI_DATE_TIME", enc(cat.ProvideLocalInformation, {"provide_local_information": [cd(1, "provide_local_info", 3),
                                                                                       di("uicc", "terminal")]})),
        # Command Qualifier '00', "Location Information (MCC, MNC, LAC/TAC, Cell ID ...)".
        ("PLI_LOCATION", enc(cat.ProvideLocalInformation, {"provide_local_information": [cd(1, "provide_local_info", 0),
                                                                                      di("uicc", "terminal")]})),
        # Command Qualifier '01', "IMEI of the terminal" (TS 102 223 v18.3 clause 8.6).
        ("PLI_IMEI", enc(cat.ProvideLocalInformation, {"provide_local_information": [cd(1, "provide_local_info", 1),
                                                                                  di("uicc", "terminal")]})),
        # Clause 6.6.27.2: the OPEN CHANNEL that asks for DNS servers, qualifier '09' (immediate link, DNS servers requested).
        ("OPEN_DNS_REQUEST", enc(cat.OpenChannel, {"open_channel": [cd(1, "open_channel", 9), di("uicc", "terminal"), BEARER,
                                                                  {"buffer_size": BUFFER}]})),
        ("CLOSE_CHANNEL_1", enc(cat.CloseChannel, {"close_channel": [cd(1, "close_channel", 0), di("uicc", "channel_1")]})),
        ("OPEN_UDP_DNS_1", enc(cat.OpenChannel, {"open_channel": [cd(1, "open_channel", 1), di("uicc", "terminal"), BEARER,
                                                                {"buffer_size": BUFFER},
                                                                {"uicc_transport_level": {"protocol_type": "udp_uicc_client_remote", "port_number": 53}},
                                                                {"other_address": {"type_of_address": "ipv4", "address": DNS_SERVERS[0]}}]})),
        ("OPEN_UDP_DNS_2", enc(cat.OpenChannel, {"open_channel": [cd(1, "open_channel", 1), di("uicc", "terminal"), BEARER,
                                                                {"buffer_size": BUFFER},
                                                                {"uicc_transport_level": {"protocol_type": "udp_uicc_client_remote", "port_number": 53}},
                                                                {"other_address": {"type_of_address": "ipv4", "address": DNS_SERVERS[1]}}]})),
        ("SEND_QUERY", enc(cat.SendData, {"send_data": [cd(1, "send_data", 1), di("uicc", "channel_1"), {"channel_data": query}]})),
        ("RECEIVE_237", enc(cat.ReceiveData, {"receive_data": [cd(1, "receive_data", 0), di("uicc", "channel_1"), {"channel_data_length": 237}]})),
        ("OPEN_TCP_EIM", enc(cat.OpenChannel, {"open_channel": [cd(1, "open_channel", 1), di("uicc", "terminal"), BEARER,
                                                              {"buffer_size": BUFFER},
                                                              {"uicc_transport_level": {"protocol_type": "tcp_uicc_client_remote", "port_number": EIM_PORT}},
                                                              {"other_address": {"type_of_address": "ipv4", "address": EIM_ADDRESS}}]})),
    ]
    return out


def ok_result() -> dict:
    return {"result": {"general_result": "performed_successfully", "additional_information": b""}}


def responses() -> list[tuple[str, bytes]]:
    """The data fields of the TERMINAL RESPONSEs the scripted terminal sends, command number 1 (it puts the real one in)."""
    dns_objects = b"".join(enc(cat.DnsServerAddress, {"dns_server_address": b"\x21" + a}) for a in DNS_SERVERS)
    # Clause 8.39: the date and time of the tests, year 26, month 11, day 28, 01:30:45 at UTC+1 (four quarters of an hour), built here.
    date_time = bytes([0x26, 0x07]) + bytes(semi(v) for v in (26, 11, 28, 1, 30, 45)) + bytes([semi(4)])
    return [
        ("TR_SET_UP_EVENT_LIST", enc(cat.TerminalResponse, [cd(1, "set_up_event_list", 0), di("terminal", "uicc"), ok_result()])),
        ("TR_TIMER_START", enc(cat.TerminalResponse, [cd(1, "timer_management", 0), di("terminal", "uicc"), ok_result()])
         + enc(cat.TimerIdentifier, {"timer_identifier": 1})),
        ("TR_TIMER_START_2", enc(cat.TerminalResponse, [cd(1, "timer_management", 0), di("terminal", "uicc"), ok_result()])
         + enc(cat.TimerIdentifier, {"timer_identifier": 2})),
        ("TR_PLI_DATE_TIME", enc(cat.TerminalResponse, [cd(1, "provide_local_info", 3), di("terminal", "uicc"), ok_result()]) + date_time),
        # The Location Information (TS 31.111 v19.4 clause 8.19, E-UTRAN's 9 octets: MCC 001, MNC 01, TAC '0001',
        # ECI '0000001'), pySim's codec taking it as octets (it cannot tell the access technology from the object).
        ("TR_PLI_LOCATION", enc(cat.TerminalResponse, [cd(1, "provide_local_info", 0), di("terminal", "uicc"), ok_result()])
         + enc(cat.LocationInformation, {"location_information": bytes.fromhex("00F110000100000010")})),
        # The IMEI data object (clause 8.20) by pySim's IMEI codec, after Result (clause 6.8.7).
        ("TR_PLI_IMEI", enc(cat.TerminalResponse, [cd(1, "provide_local_info", 1), di("terminal", "uicc"), ok_result()])
         + enc(cat.IMEI, {"imei": IMEI})),
        ("TR_OPEN_DNS_REQUEST", enc(cat.TerminalResponse, [cd(1, "open_channel", 9), di("terminal", "uicc"), ok_result(),
                                                           {"channel_status": b"\x81\x00"}, BEARER, {"buffer_size": BUFFER}]) + dns_objects),
        ("TR_OPEN_CHANNEL", enc(cat.TerminalResponse, [cd(1, "open_channel", 1), di("terminal", "uicc"), ok_result(),
                                                       {"channel_status": b"\x81\x00"}, BEARER, {"buffer_size": BUFFER}])),
        ("TR_SEND_DATA", enc(cat.TerminalResponse, [cd(1, "send_data", 1), di("terminal", "uicc"), ok_result(),
                                                    {"channel_data_length": 255}])),
        ("TR_CLOSE_CHANNEL", enc(cat.TerminalResponse, [cd(1, "close_channel", 0), di("terminal", "uicc"), ok_result()])),
        ("TR_RECEIVE_HEAD", enc(cat.TerminalResponse, [cd(1, "receive_data", 0), di("terminal", "uicc"), ok_result()])),
    ]


def envelopes() -> list[tuple[str, bytes]]:
    location = lambda status: enc(cat.EventDownload, {"event_download": [{"event_list": ["location_status"]}, di("terminal", "uicc"),
                                                                         {"location_status": status}]})
    timer = bytes([0x82, 0x02, 0x82, 0x81, 0xA4, 0x01, 0x01, 0xA5, 0x03, 0x00, 0x00, 0x00])
    timer_2 = bytes([0x82, 0x02, 0x82, 0x81, 0xA4, 0x01, 0x02, 0xA5, 0x03, 0x00, 0x00, 0x00])
    return [
        ("ENV_LOCATION_NORMAL", location("normal_service")),
        ("ENV_LOCATION_LIMITED", location("limited_service")),
        ("ENV_LOCATION_NONE", location("no_service")),
        # Clause 7.5.10 for channel 1, 12 octets; tests/test_ipae.c puts the real count in the last octet.
        ("ENV_DATA_AVAILABLE_1", enc(cat.EventDownload, {"event_download": [{"event_list": ["data_available"]}, di("terminal", "uicc"),
                                                                             {"channel_status": b"\x81\x00"}, {"channel_data_length": 12}]})),
        # Clause 7.5.11: channel 1, link not established, "Link dropped" (clause 8.56 byte 4 '05').
        ("ENV_CHANNEL_DROPPED_1", enc(cat.EventDownload, {"event_download": [{"event_list": ["channel_status"]}, di("terminal", "uicc"),
                                                                              {"channel_status": b"\x01\x05"}]})),
        # Clause 7.4.2: built here (pySim has no codec of it).
        ("ENV_TIMER_1", bytes([0xD7, len(timer)]) + timer),
        ("ENV_TIMER_2", bytes([0xD7, len(timer_2)]) + timer_2),
    ]


# ---- DNS ----

def query(ident: int) -> dns.message.Message:
    return dns.message.make_query(HOST, "A", id=ident, use_edns=False)


def response(ident: int, records: list[tuple[str, str, str]], rcode: int = 0, flags: int = 0) -> bytes:
    r = dns.message.make_response(query(ident))
    r.set_rcode(rcode)
    r.flags |= flags
    for name, kind, value in records:
        r.answer.append(dns.rrset.from_text(name, 300, "IN", kind, value))
    return r.to_wire()


def expected_address(wire: bytes, ident: int) -> tuple[str, int, bytes]:
    """dnspython's reading of an answer as the IPAe's question has it: result, RCODE, address."""
    try:
        m = dns.message.from_wire(wire)
    except Exception:
        return ("MALFORMED", 0, bytes(4))
    if m.id != ident or not (m.flags & dns.flags.QR) or m.opcode() != 0:
        return ("MISMATCH", m.rcode() & 0x0F, bytes(4))
    if m.flags & dns.flags.TC:
        return ("TRUNCATED", m.rcode() & 0x0F, bytes(4))
    if m.rcode() != 0:
        return ("RCODE", m.rcode() & 0x0F, bytes(4))
    if len(m.question) != 1 or m.question[0].name != dns.name.from_text(HOST) or m.question[0].rdtype != dns.rdatatype.A:
        return ("MISMATCH", 0, bytes(4))
    target = dns.name.from_text(HOST)
    for _ in range(9):
        a = [rr for rr in m.answer if rr.name == target and rr.rdtype == dns.rdatatype.A and rr.rdclass == 1]
        if a:
            return ("ADDRESS", 0, bytes(map(int, a[0][0].address.split("."))))
        cname = [rr for rr in m.answer if rr.name == target and rr.rdtype == dns.rdatatype.CNAME and rr.rdclass == 1]
        if not cname:
            break
        target = cname[0][0].target
    return ("NO_ADDRESS", 0, bytes(4))


def dns_cases() -> list[tuple[str, bytes, str, int, bytes]]:
    i = 1
    plain = response(i, [(HOST + ".", "A", "192.0.2.4")])
    cases = [
        ("an A record", plain),
        ("two A records: the first", response(i, [(HOST + ".", "A", "192.0.2.4 192.0.2.6".split()[0]),
                                                 ("other.example.test.", "A", "192.0.2.9")])),
        ("a CNAME chain of two", response(i, [(HOST + ".", "CNAME", "edge.example.test."), ("edge.example.test.", "CNAME", "far.example.test."),
                                              ("far.example.test.", "A", "192.0.2.5")])),
        ("a CNAME chain written last first", response(i, [("far.example.test.", "A", "192.0.2.5"), ("edge.example.test.", "CNAME", "far.example.test."),
                                                          (HOST + ".", "CNAME", "edge.example.test.")])),
        ("a CNAME loop", response(i, [(HOST + ".", "CNAME", "edge.example.test."), ("edge.example.test.", "CNAME", HOST + ".")])),
        ("a CNAME to a name without A", response(i, [(HOST + ".", "CNAME", "edge.example.test.")])),
        ("no answer", response(i, [])),
        ("only an AAAA", response(i, [(HOST + ".", "AAAA", "2001:db8::4")])),
        ("an A of another name", response(i, [("other.example.test.", "A", "192.0.2.9")])),
        ("format error", response(i, [], rcode=1)),
        ("server failure", response(i, [], rcode=2)),
        ("name error", response(i, [], rcode=3)),
        ("not implemented", response(i, [], rcode=4)),
        ("refused", response(i, [], rcode=5)),
        ("a reserved RCODE 6", response(i, [], rcode=6)),
        ("a reserved RCODE 15", response(i, [], rcode=15)),
        ("truncated", response(i, [(HOST + ".", "A", "192.0.2.4")], flags=dns.flags.TC)),
        ("another ID", response(i + 1, [(HOST + ".", "A", "192.0.2.4")])),
        ("the query itself (QR clear)", query(i).to_wire()),
        ("a longer answer than one RECEIVE DATA", response(i, [(f"n{k}.example.test.", "A", f"198.51.100.{k}") for k in range(14)]
                                                         + [(HOST + ".", "A", "192.0.2.7")])),
    ]
    # The question for another name, and for another type.
    other = dns.message.make_response(dns.message.make_query("other.example.test", "A", id=i, use_edns=False)).to_wire()
    cases.append(("the question of another name", other))
    aaaa = dns.message.make_response(dns.message.make_query(HOST, "AAAA", id=i, use_edns=False)).to_wire()
    cases.append(("the question of another type", aaaa))
    # The question name in other letters (RFC 1035 clause 3.1: case insensitive); dnspython matches names the same way.
    upper = bytearray(plain)
    upper[12:12 + 4] = b"\x03EIM"
    cases.append(("the question in capitals", bytes(upper)))
    out = []
    for text, wire in cases:
        result, rcode, address = expected_address(wire, i)
        out.append((text, wire, result, rcode, address))
    # Built with struct: dnspython does not write these, and refuses to read them (its reading is the expectation).
    header = struct.pack(">HHHHHH", i, 0x8180, 1, 1, 0, 0)
    question = plain[12:12 + len(query(i).to_wire()) - 12]
    built = [
        ("nothing", b""),
        ("one octet", b"\x00"),
        ("a cut header", plain[:11]),
        ("an RDLENGTH beyond the message", plain[:-6] + struct.pack(">H", 40) + plain[-4:]),
        ("an answer cut in its name", header + question + b"\x03eim"),
        ("a pointer to itself", header + question + struct.pack(">H", 0xC000 | (len(header) + len(question))) + struct.pack(">HHIH", 1, 1, 300, 4) + EIM_ADDRESS),
        ("a pointer forward", header + question + struct.pack(">H", 0xC000 | (len(header) + len(question) + 4)) + struct.pack(">HHIH", 1, 1, 300, 4) + EIM_ADDRESS),
        ("a label of the reserved form 01", header + question + b"\x40" + struct.pack(">HHIH", 1, 1, 300, 4) + EIM_ADDRESS),
        ("a question without its type", plain[:12 + len(question) - 4]),
    ]
    for text, wire in built:
        result, rcode, address = expected_address(wire, i)
        out.append((text, wire, result, rcode, address))
    # An A record of five octets (RFC 1035 clause 3.4.1: "A 32 bit Internet address").
    five = header + question + struct.pack(">H", 0xC00C) + struct.pack(">HHIH", 1, 1, 300, 5) + EIM_ADDRESS + b"\x00"
    result, rcode, address = expected_address(five, i)
    out.append(("an A record of five octets", five, result, rcode, address))
    return out


# ---- time: TS 102 223 v18.3 clause 8.39 ----

def time_cases() -> list[tuple[bytes, bool, int]]:
    def row(year: int, month: int, day: int, hour: int, minute: int, second: int, quarters: int | None) -> tuple[bytes, bool, int]:
        if quarters is None:
            zone_octet = 0xFF
            zone = 0
        else:
            zone_octet = semi(abs(quarters)) | (0x08 if quarters < 0 else 0)
            zone = quarters * 15 * 60
        octets = bytes(semi(v) for v in (year % 100, month, day, hour, minute, second)) + bytes([zone_octet])
        try:
            local = datetime.datetime(year, month, day, hour, minute, second, tzinfo=datetime.timezone(datetime.timedelta(seconds=zone)))
            return (octets, True, int(local.timestamp()))
        except ValueError:
            return (octets, False, 0)
    rows = [
        row(2026, 11, 28, 1, 30, 45, 4),
        row(2026, 11, 28, 1, 30, 45, -20),
        row(2026, 11, 28, 1, 30, 45, None),
        row(2024, 2, 29, 23, 59, 59, 0),
        row(2000, 1, 1, 0, 0, 0, 0),
        row(2099, 12, 31, 23, 59, 59, 0),
        row(2100 - 100, 3, 1, 12, 0, 0, 48),
    ]
    # Fields out of range: no time.
    rows.append((bytes([semi(26), semi(13), semi(1), 0, 0, 0, 0]), False, 0))
    rows.append((bytes([semi(26), semi(1), semi(0), 0, 0, 0, 0]), False, 0))
    rows.append((bytes([semi(26), semi(1), semi(1), semi(24), 0, 0, 0]), False, 0))
    # A semi-octet that is no digit reads as 0 (TS 23.040 v19 clause 9.2.3.11), the low half the first digit: the year
    # octet '2F' is 02, the day octet 'A1' is 10.
    rows.append((bytes([0x2F, semi(1), 0xA1, 0, 0, 0, 0]), True,
                 int(datetime.datetime(2002, 1, 10, tzinfo=datetime.timezone.utc).timestamp())))
    return rows


MODULE = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY") / "_assets/SGP.32-v1.3/SGP.32-v1.3.asn1"


def asn1_rows() -> list[tuple[str, bytes]]:
    text = MODULE.read_text(encoding="utf-8")
    head = re.search(r"DEFINITIONS\s+(AUTOMATIC TAGS)\s+(EXTENSIBILITY IMPLIED)\s+::=", text)
    assert head is not None, "the module's header is not AUTOMATIC TAGS, EXTENSIBILITY IMPLIED"
    names = ["ISDRProprietaryApplicationTemplateIoT", "IpaeActivationRequest", "IpaeActivationResponse"]
    types = [re.search(r"^" + n + r" ::= .*?^}", text, re.S | re.M).group(0) for n in names]
    spec = asn1tools.compile_string("IpaeTypes DEFINITIONS AUTOMATIC TAGS EXTENSIBILITY IMPLIED ::= BEGIN\n" + "\n".join(types) + "\nEND\n", "der")
    e1 = lambda bits, count: spec.encode("ISDRProprietaryApplicationTemplateIoT", {"euiccConfiguration": (bits, count)})
    return [
        ("E1_NONE", e1(b"", 0)),
        ("E1_IPAE", e1(b"\x80", 1)),
        ("E1_ENABLED", e1(b"\x40", 2)),
        ("E1_BOTH", e1(b"\xC0", 2)),
        ("ACTIVATE", spec.encode("IpaeActivationRequest", {"ipaeOption": (b"\x80", 1)})),
        ("ACTIVATE_NOTHING", spec.encode("IpaeActivationRequest", {"ipaeOption": (b"", 0)})),
        ("ACTIVATION_OK", spec.encode("IpaeActivationResponse", {"ipaeActivationResult": 0})),
        ("ACTIVATION_NOT_SUPPORTED", spec.encode("IpaeActivationResponse", {"ipaeActivationResult": 1})),
    ]


def c_hex(data: bytes) -> str:
    return '"' + data.hex().upper() + '"'


def c_text(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def tac_cases() -> list[tuple[bytes, bool, bytes]]:
    """IMEI values as clause 8.20 has them (pySim's IMEI codec, the value part of TS 24.008's Mobile Identity) and the TAC
    each gives: its first 8 digits as two digits an octet, the first in the low half (pySim's swap_nibbles, its BCD of an
    ICCID or an IMSI), or none for a value that is no IMEI of 15 decimal digits (built here, the codec makes none of them)."""
    from pySim.utils import swap_nibbles

    def value(imei: str) -> bytes:
        return enc(cat.IMEI, {"imei": imei})[2:]

    out = []
    for imei in (IMEI, "010203040506070", "999999999999999", "000000000000000"):
        out.append((value(imei), True, bytes.fromhex(swap_nibbles(imei[:8]))))
    good = value(IMEI)
    out.append((bytes([good[0] & 0xF8 | 0x01]) + good[1:], False, bytes(4)))  # type of identity IMSI ('001')
    out.append((bytes([good[0] & 0xF8 | 0x03]) + good[1:], False, bytes(4)))  # IMEISV ('011')
    out.append((bytes([good[0] & 0xF7]) + good[1:], False, bytes(4)))         # the even indication
    out.append((good[:3] + bytes([0x1F]) + good[4:], False, bytes(4)))        # a digit of 'F' in the TAC
    out.append((good[:7] + bytes([0xA0]), False, bytes(4)))                   # a digit of 'A' in the last place
    out.append((bytes([0xFA]) + good[1:], False, bytes(4)))                   # identity digit 1 of 'F'
    return out


def inc() -> str:
    q = query(1).to_wire()
    lines = [C_HEADER + "/* Written by tests/ipae_reference.py from pySim.cat, dnspython and datetime; do not edit. */\n"]
    lines.append(f"#define IPAE_HOST {c_text(HOST)}\n")
    lines.append("#define IPAE_COMMAND_ROWS(X) \\\n")
    for name, data in commands(q):
        lines.append(f"    X({name}, {c_hex(data)}) \\\n")
    lines.append("\n#define IPAE_RESPONSE_ROWS(X) \\\n")
    for name, data in responses():
        lines.append(f"    X({name}, {c_hex(data)}) \\\n")
    lines.append("\n#define IPAE_ENVELOPE_ROWS(X) \\\n")
    for name, data in envelopes():
        lines.append(f"    X({name}, {c_hex(data)}) \\\n")
    lines.append("\n#define IPAE_ASN1_ROWS(X) \\\n")
    for name, data in asn1_rows():
        lines.append(f"    X({name}, {c_hex(data)}) \\\n")
    lines.append(f"\n#define IPAE_DNS_QUERY_1 {c_hex(q)}\n")
    lines.append("#define IPAE_DNS_ROWS(X) \\\n")
    for text, wire, result, rcode, address in dns_cases():
        lines.append(f"    X({c_text(text)}, {c_hex(wire)}, URDOS_IPAE_DNS_{result}, {rcode}u, {c_hex(address)}) \\\n")
    lines.append("\n#define IPAE_TAC_ROWS(X) \\\n")
    for octets, ok, tac in tac_cases():
        lines.append(f"    X({c_hex(octets)}, {'true' if ok else 'false'}, {c_hex(tac)}) \\\n")
    lines.append("\n#define IPAE_TIME_ROWS(X) \\\n")
    for octets, ok, seconds in time_cases():
        lines.append(f"    X({c_hex(octets)}, {'true' if ok else 'false'}, {seconds}u) \\\n")
    lines.append("\n")
    return "".join(lines)


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        if pathlib.Path(sys.argv[2]).read_text(encoding="utf-8") != inc():
            print(f"{sys.argv[2]} is not what tests/ipae_reference.py writes")
            return 1
        print(f"{sys.argv[2]} is what tests/ipae_reference.py writes")
        return 0
    target = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "tests/data/ipae_vectors.inc")
    target.write_text(inc(), encoding="utf-8")
    print(f"written: {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
