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

"""UrdOS tests: the second implementation of the LwM2M UICC Application's secured packets (core/src/lwm2m.c), and the
vectors tests/test_lwm2m.c runs (tests/data/lwm2m_vectors.inc).

OMA-TS-LightweightM2M_Transport-V1_2_2-20240613-A clause 5.3.2.1.2: a CoAP request "MUST be encapsulated in [3GPP 31.115]
Secured Packets", "addressed to the LwM2M UICC Application in the Smartcard where it will be decrypted, aggregated if needed,
and checked for integrity", and handed to the client as data_rcv ::= <address> <coap_msg>, coap_msg ::= CoAP_TAG <16-bit length>
<CoAP message>; clause 5.3.2.1.3: the "Command Packet" for both directions, SPI with CC, ciphering and a counter higher, TAR 'B2
02 03', the Secured Data one BER-TLV of the tag "TBD : e.g. 0x05" (UrdOS takes '05').

The server's packets are built by tests/ota_reference.py's sending entity (its AES from tests/aes_modes_reference.py),
on the key set of the test image's domain at 'B2 02 03'. For each case this script writes what the card answers: the
envelope's status and acknowledgement, the data_rcv GET DATA then returns, and for the card's own messages the SEND SHORT
MESSAGEs whose Command Packets it works out itself (TS 31.115 v19 clauses 4.2 and 4.3).

Usage: lwm2m_reference.py [tests/data/lwm2m_vectors.inc]
"""
from __future__ import annotations

import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import ota_reference as ota  # noqa: E402
from aes_modes_reference import cbc_decrypt, cmac  # noqa: E402

TAR = bytes.fromhex("B20203")
# The test image's domain at 'B2 02 03' (tests/test_lwm2m.c): SCP80 key set 1, KIc and KID of 16 octets, a CC of 8.
KIC = bytes(range(0xA0, 0xB0))
KID = bytes(range(0xB0, 0xC0))
CC_LEN = 8
# Key set 2 is the MNO-SD's of the reference image (TEST_RFM_KIC, TEST_RFM_KID): a domain at 'B2 02 03' without keys of
# its own must not open a packet with it.
ota.KEYS = {1: (KIC, KID, CC_LEN), 2: (bytes(range(0x00, 0x10)), bytes(range(0x10, 0x20)), 8)}
VERSION = 1
KIC_BYTE = (VERSION << 4) | 0x02
KID_BYTE = (VERSION << 4) | 0x02
SPI1 = 0x16
# A request whose PoR goes in the acknowledgement with a CC (TS 102 225 v19 clause 5.1.1: SPI2 b2 b1 '01', b4 b3 '10').
SPI2_POR = 0x09
COAP_TAG = 0x05
PID, DCS = 0x7F, 0xF6
SM_MAX, FIRST, NEXT = 140, 132, 134


def coap(n: int, seed: int) -> bytes:
    """A CoAP message of n octets (RFC 7252 clause 3: version 1, a confirmable GET, its message ID), the rest a payload."""
    head = bytes([0x40, 0x01, seed, n & 0xFF])
    return (head + bytes((seed + i) & 0xFF for i in range(n)))[:n]


def secured(message: bytes, tag: int = COAP_TAG) -> bytes:
    if len(message) < 0x80:
        length = bytes([len(message)])
    elif len(message) <= 0xFF:
        length = bytes([0x81, len(message)])
    else:
        length = bytes([0x82]) + len(message).to_bytes(2, "big")
    return bytes([tag]) + length + message


def request(cntr: int, message: bytes, *, spi1: int = SPI1, spi2: int = 0x00, tag: int = COAP_TAG, version: int = VERSION) -> bytes:
    key = (version << 4) | 0x02
    packet = ota.command_packet(spi1, spi2, key, key, TAR, cntr.to_bytes(5, "big"), secured(message, tag))
    return ota.envelope(ota.deliver_tpdu(bytes([0x02, 0x70, 0x00]) + packet))


def request_segments(cntr: int, message: bytes) -> list[bytes]:
    packet = ota.command_packet(SPI1, 0x00, KIC_BYTE, KID_BYTE, TAR, cntr.to_bytes(5, "big"), secured(message))
    return ota.concatenated(packet, 0x42)


def data_rcv(message: bytes) -> bytes:
    """Transport clause 5.3.2.1.2: the TP-OA as the SMS-DELIVER had it, CoAP_TAG, the length in 16 bits, the message."""
    return ota.OA + bytes([COAP_TAG]) + len(message).to_bytes(2, "big") + message


def card_packet(cntr: int, message: bytes) -> bytes:
    """The Command Packet the card sends, from its user data header '02 70 00' on (TS 31.115 v19 Table 1)."""
    return bytes([0x02, 0x70, 0x00]) + ota.command_packet(SPI1, 0x00, KIC_BYTE, KID_BYTE, TAR, cntr.to_bytes(5, "big"), secured(message))


def submit_uds(packet: bytes, ref: int) -> list[bytes]:
    """The TP-UDs of its SMS-SUBMITs: one SM, or the octets after '02 70 00' with the CPI in the first segment's UDH
    (TS 31.115 v19 clause 4.3: "The first Short Message shall contain the Concatenation Control Header ... and the
    Command Packet Identifier (CPI) in the User Data Header")."""
    if len(packet) <= SM_MAX:
        return [packet]
    rest = packet[3:]
    parts = [rest[:FIRST]] + [rest[at:at + NEXT] for at in range(FIRST, len(rest), NEXT)]
    assert len(parts) <= 4, len(parts)
    uds = []
    for n, part in enumerate(parts, start=1):
        udh = bytes([0x07, 0x00, 0x03, ref, len(parts), n, 0x70, 0x00]) if n == 1 else bytes([0x05, 0x00, 0x03, ref, len(parts), n])
        assert len(udh) + len(part) <= SM_MAX
        uds.append(udh + part)
    return uds


def opens(packet: bytes) -> bytes:
    """What the server does with a packet the card sent: checks its CC, deciphers it, returns the CoAP message."""
    cpl = int.from_bytes(packet[3:5], "big")
    chl = packet[5]
    assert packet[6:13] == bytes([SPI1, 0x00, KIC_BYTE, KID_BYTE]) + TAR and len(packet) == 5 + cpl
    body = cbc_decrypt(KIC, bytes(16), packet[13:])
    pcntr = body[5]
    sum_len = chl - 13
    data = body[6 + sum_len:]
    assert cmac(KID, packet[3:13] + body[:6] + data, sum_len) == body[6:6 + sum_len], "the card's CC"
    data = data[:len(data) - pcntr]
    assert data[0] == COAP_TAG
    at = 2 if data[1] < 0x80 else (3 if data[1] == 0x81 else 4)
    return data[at:]


def store_blocks(da: bytes, message: bytes, size: int) -> list[bytes]:
    """STORE DATA (GPCS v2.4 Table 11-88) of TP-DA and the CoAP message in blocks of `size`, the last with P1 b8."""
    data = da + message
    blocks = [data[at:at + size] for at in range(0, len(data), size)]
    out = []
    for n, block in enumerate(blocks):
        p1 = 0x80 if n == len(blocks) - 1 else 0x00
        out.append(bytes([0x80, 0xE2, p1, n, len(block)]) + block)
    return out


def hexs(b: bytes) -> str:
    return b.hex().upper()


def vectors() -> str:
    small = coap(24, 0x11)
    big = coap(180, 0x21)
    out_small = coap(32, 0x31)
    out_big = coap(300, 0x41)
    first = card_packet(2, out_small)
    second = card_packet(3, out_big)
    assert opens(first[0:]) == out_small and opens(second) == out_big
    por = ota.response_packet(SPI2_POR, KIC_BYTE, KID_BYTE, TAR, (5).to_bytes(5, "big"), 0x00, b"")
    lines = [
        C_HEADER + "/* Generated by tests/lwm2m_reference.py: the cases of tests/test_lwm2m.c. Do not edit. */",
        f'#define LWM2M_KIC "{hexs(KIC)}"',
        f'#define LWM2M_KID "{hexs(KID)}"',
        f'#define LWM2M_DA "{hexs(ota.OA)}"',
        "/* A request in one SM, counter 1, no PoR; then its data_rcv. */",
        f'#define LWM2M_REQUEST "{hexs(request(1, small))}"',
        f'#define LWM2M_REQUEST_RCV "{hexs(data_rcv(small))}"',
        "/* A second request, counter 2, while the first waits: '93 00' and the counter not moved. */",
        f'#define LWM2M_REQUEST_2 "{hexs(request(2, coap(8, 0x51)))}"',
        f'#define LWM2M_REQUEST_2_RCV "{hexs(data_rcv(coap(8, 0x51)))}"',
        "/* Counter 2 again after it was taken: CNTR_LOW, silent. Counter 3 without ciphering: below the MSL, silent. */",
        f'#define LWM2M_REPLAY "{hexs(request(2, coap(8, 0x51), spi2=SPI2_POR))}"',
        f'#define LWM2M_NO_CIPHER "{hexs(request(3, coap(8, 0x61), spi1=0x12, spi2=SPI2_POR))}"',
        "/* Counter 4 under another tag ('06'): processed, nothing for the client; counter 5 with a PoR in the acknowledgement. */",
        f'#define LWM2M_OTHER_TAG "{hexs(request(4, coap(8, 0x71), tag=0x06))}"',
        f'#define LWM2M_WITH_POR "{hexs(request(5, coap(8, 0x81), spi2=SPI2_POR))}"',
        f'#define LWM2M_WITH_POR_ACK "{hexs(por)}"',
        f'#define LWM2M_WITH_POR_RCV "{hexs(data_rcv(coap(8, 0x81)))}"',
        "/* A request under the MNO-SD's key set 2, counter 1: opened by no LwM2M application. */",
        f'#define LWM2M_REQUEST_MNO "{hexs(request(1, small, version=2))}"',
    ]
    segments = request_segments(6, big)
    lines.append(f"/* A request of {len(big)} octets in {len(segments)} concatenated SMs, counter 6; its data_rcv. */")
    lines.append(f"#define LWM2M_SEGMENTS {len(segments)}")
    lines.append("#define LWM2M_SEGMENT_LIST \\")
    lines += [f'    "{hexs(s)}",' + (" \\" if i < len(segments) - 1 else "") for i, s in enumerate(segments)]
    lines.append(f'#define LWM2M_SEGMENTS_RCV "{hexs(data_rcv(big))}"')
    lines.append("/* The card's message of 32 octets with counter 2, and its STORE DATA in one block. */")
    lines.append(f'#define LWM2M_STORE_SMALL "{hexs(store_blocks(ota.OA, out_small, 255)[0])}"')
    sms = ota.send_short_message(1, first, address=None, oa=ota.OA, pid=PID, dcs=DCS)
    lines.append(f'#define LWM2M_SEND_SMALL "{hexs(sms)}"')
    blocks = store_blocks(ota.OA, out_big, 200)
    lines.append(f"/* The card's message of {len(out_big)} octets with counter 3, STORE DATA in {len(blocks)} blocks, its SEND SHORT MESSAGEs. */")
    lines.append(f"#define LWM2M_STORE_BIG_COUNT {len(blocks)}")
    lines.append("#define LWM2M_STORE_BIG_LIST \\")
    lines += [f'    "{hexs(b)}",' + (" \\" if i < len(blocks) - 1 else "") for i, b in enumerate(blocks)]
    uds = submit_uds(second, 3)
    lines.append(f"#define LWM2M_SEND_BIG_COUNT {len(uds)}")
    lines.append("#define LWM2M_SEND_BIG_LIST \\")
    for i, ud in enumerate(uds):
        tpdu = bytes([0x41, 0x00]) + ota.OA + bytes([PID, DCS, len(ud)]) + ud
        objects = bytes([0x81, 0x03, i + 1, 0x13, 0x00, 0x82, 0x02, 0x81, 0x83, 0x85, 0x00, 0x8B]) + ota.ber_len(len(tpdu)) + tpdu
        command = bytes([0xD0]) + ota.ber_len(len(objects)) + objects
        lines.append(f'    "{hexs(command)}",' + (" \\" if i < len(uds) - 1 else ""))
    return "\n".join(lines) + "\n"


def main() -> int:
    text = vectors()
    if len(sys.argv) > 1:
        if pathlib.Path(sys.argv[1]).read_text(encoding="utf-8") != text:
            print(f"{sys.argv[1]} is not what tests/lwm2m_reference.py makes", file=sys.stderr)
            return 1
        print("LwM2M UICC Application: the server's packets, data_rcv and the card's Command Packets held")
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
