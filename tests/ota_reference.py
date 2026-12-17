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

"""UrdOS tests: a second implementation of the secured packets of SMS-PP data download (TS 31.115 v19 clauses 4.2 to
4.5, TS 102 225 v19 clauses 5.1 and 5.2), and the cases tests/test_ota.c runs (tests/data/ota_vectors.inc).

It builds command packets as a sending entity does, and holds its builder to the packet YggdraSIM's OTA shell made for
the same settings (the first case). For each case the outcome is written down with the clause it comes from: the
packet is discarded, refused with a status, or processed; this script works out the octets of what the card then
answers: the response packet in the envelope's acknowledgement, the SEND SHORT MESSAGEs that carry one by SMS-SUBMIT
(concatenated when it does not fit one SM), or nothing. Its CRCs are held to TS 102 225 v19 Annex B, its AES modes are those of tests/aes_modes_reference.py.

Usage: ota_reference.py [tests/data/ota_vectors.inc]
"""
from __future__ import annotations

import binascii
import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)
from dataclasses import dataclass, field

from aes_modes_reference import cbc_encrypt as aes_cbc_encrypt, cmac

# The test receiver of tests/test_ota.c: its TAR and key sets by key version (KIc, KID, length of its CC).
TAR = bytes.fromhex("B00120")
KEYS = {
    1: (bytes(range(0x60, 0x78)), bytes(range(0x78, 0x90)), 8),
    2: (bytes(range(0x00, 0x10)), bytes(range(0x10, 0x20)), 8),
    3: (bytes(range(0x20, 0x40)), bytes(range(0x40, 0x60)), 4),
    # Triple DES of two keys and of three (TS 102 225 v18.0.0 clauses 5.1.2 and 5.1.3.1), each key
    # of the bundle different (NIST SP 800-67 Rev. 2 clause 3.1); the CC their whole last block.
    4: (bytes(range(0x81, 0x91)), bytes(range(0x91, 0xA1)), 8),
    5: (bytes(range(0xA1, 0xB9)), bytes(range(0xB9, 0xD1)), 8),
}
# The key versions whose keys are triple DES: "The algorithm to be used with the key shall be the algorithm associated with
# the key" (TS 102 225 v18.0.0 Annex A.2), whatever the KIc or KID names; the card refuses the packet where they disagree.
TDEA_VERSIONS = {4, 5}
# What a sending entity uses for a key version the receiver has none of: the card cannot open the packet anyway.
NO_KEYS = (bytes(16), bytes(16), 8)
# The originating SME and the Service Centre of the cases: fictional numbers, +1 555 0100 and +1 555 0199.
OA = bytes.fromhex("08915155" "1000")
SC = bytes.fromhex("9151551099")
SCTS = bytes.fromhex("62114221430000")
ACK_MAX = 128
SM_MAX = 140
# A Response Packet in concatenated SMS (TS 31.115 v19 clause 4.5): at most 4 SMs, 132 octets of it in the first after
# '07 00 03 rr nn 01 71 00', 134 in each next after '05 00 03 rr nn ss', besides the '02 71 00' its checksum covers.
POR_SEGMENTS, POR_FIRST, POR_NEXT = 4, 132, 134
RESPONSE_MAX = 3 + POR_FIRST + (POR_SEGMENTS - 1) * POR_NEXT


def ber_len(n: int) -> bytes:
    return bytes([n]) if n < 0x80 else bytes([0x81, n])


def crc16(data: bytes) -> bytes:
    """TS 102 225 v19 clause 5.1.3.2: X^16 + X^12 + X^5 + 1, bits least significant first, register 'FFFF', inverted."""
    v = 0xFFFF
    for b in data:
        v ^= b
        for _ in range(8):
            v = (v >> 1) ^ 0x8408 if v & 1 else v >> 1
    return (v ^ 0xFFFF).to_bytes(2, "big")


def crc32(data: bytes) -> bytes:
    """The CRC 32 of the same clause is the one of ISO/IEC 13239 that Python's binascii computes."""
    return binascii.crc32(data).to_bytes(4, "big")


def _self_check() -> None:
    # The triple DES CC (Python's cryptography) held, where installed, to pySim's OTA algorithm (pycryptodome).
    try:
        from pySim.ota import OtaAlgoAuthDES3, OtaKeyset
    except ImportError:
        OtaAlgoAuthDES3 = None
    for v in sorted(TDEA_VERSIONS) if OtaAlgoAuthDES3 is not None else []:
        for data in (b"", bytes(range(7)), bytes(range(8)), bytes(range(21))):
            ks = OtaKeyset("triple_des_cbc2", v, keys(v)[0], "triple_des_cbc2", v, keys(v)[1])
            assert OtaAlgoAuthDES3(ks).sign(data if data else bytes(8)) == tdea_cc(keys(v)[1], data), (v, data.hex())
    # TS 102 225 v19 Annex B, examples 1 and 2.
    assert crc32(bytes([1, 2, 3, 4, 5])) == bytes.fromhex("470B99F4"), "Annex B example 1"
    assert crc16(bytes([1, 2, 3, 4, 5])) == bytes.fromhex("22EC"), "Annex B example 2"


def keys(version: int) -> tuple[bytes, bytes, int]:
    return KEYS.get(version, NO_KEYS)


def _tdea_cipher(key: bytes, mode):
    """The venv's cryptography package (TripleDES of its decrepit module): an outside implementation, not the card's."""
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        from cryptography.hazmat.primitives.ciphers import Cipher
        return Cipher(TripleDES(key), mode)


def tdea_cbc_encrypt(key: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import modes
    op = _tdea_cipher(key, modes.CBC(bytes(8))).encryptor()
    return op.update(data) + op.finalize()


def tdea_cc(key: bytes, data: bytes) -> bytes:
    """TS 102 225 v18.0.0 clause 5.1.3.1: triple DES in outer-CBC mode, the chaining value zero, '00' padding where a block
    is not whole (not part of the secured data); the last block, eight octets."""
    padded = data + bytes(-len(data) % 8) if data else bytes(8)
    return tdea_cbc_encrypt(key, padded)[-8:]


def block(kic: int) -> int:
    return 8 if (kic >> 4) in TDEA_VERSIONS else 16


def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """CBC under the KIc's key: triple DES for a triple DES key (8-octet blocks), AES otherwise."""
    if any(v in KEYS and key == KEYS[v][0] for v in TDEA_VERSIONS):
        return tdea_cbc_encrypt(key, data)
    return aes_cbc_encrypt(key, iv, data)


def checksum(kind: int, kid: int, data: bytes, length: int) -> bytes:
    if kind == 2 and (kid >> 4) in TDEA_VERSIONS:
        return tdea_cc(keys(kid >> 4)[1], data)[:length]
    if kind == 2:
        return cmac(keys(kid >> 4)[1], data, length)
    if kind == 1:
        return crc32(data) if (kid & 0x0C) == 0x04 else crc16(data)
    return b""


def checksum_length(kind: int, kid: int) -> int:
    if kind == 2:
        return keys(kid >> 4)[2]
    if kind == 1:
        return 4 if (kid & 0x0C) == 0x04 else 2
    return 0


def command_packet(spi1: int, spi2: int, kic: int, kid: int, tar: bytes, cntr: bytes, message: bytes, *,
                   sum_len: int | None = None, pcntr: int | None = None, tamper: bool = False,
                   tamper_last: bool = False) -> bytes:
    """TS 31.115 v19 Table 1 after the user data header: CPL, CHL, SPI, KIc, KID, TAR, CNTR, PCNTR, RC/CC, data."""
    kind = spi1 & 0x03
    cipher = bool(spi1 & 0x04)
    length = checksum_length(kind, kid) if sum_len is None else sum_len
    pad = (-(5 + 1 + length + len(message))) % block(kic) if cipher else 0
    secured = message + bytes(pad)
    count = pad if pcntr is None else pcntr
    chl = 13 + length
    cpl = 1 + chl + len(secured)
    head = cpl.to_bytes(2, "big") + bytes([chl, spi1, spi2, kic, kid]) + tar
    # CPL, CHL and the header but the checksum, then the secured data with its padding (TS 31.115 v19 clause 4.2).
    total = checksum(kind, kid, head + cntr + bytes([count]) + secured, length) if kind else b""
    if kind and len(total) < length:
        total = total + bytes(length - len(total))
    total = total[:length]
    if tamper:
        total = bytes([total[0] ^ 0x01]) + total[1:]
    if tamper_last:
        total = total[:-1] + bytes([total[-1] ^ 0x80])
    body = cntr + bytes([count]) + total + secured
    if cipher:
        body = cbc_encrypt(keys(kic >> 4)[0], bytes(16), body)
    return head + body


def ussd_command_packet(spi1: int, spi2: int, kic: int, kid: int, tar: bytes, cntr: bytes, message: bytes) -> bytes:
    """TS 31.115 v19 clause 6.1: the generic Command Packet after the CPI '03', which the checksum
    covers with CPL and CHL ("CPI, CPL and CHL shall be included in the calculation of the RC/CC/DS")."""
    kind = spi1 & 0x03
    cipher = bool(spi1 & 0x04)
    length = checksum_length(kind, kid)
    pad = (-(5 + 1 + length + len(message))) % block(kic) if cipher else 0
    secured = message + bytes(pad)
    chl = 13 + length
    cpl = 1 + chl + len(secured)
    head = cpl.to_bytes(2, "big") + bytes([chl, spi1, spi2, kic, kid]) + tar
    total = checksum(kind, kid, bytes([0x03]) + head + cntr + bytes([pad]) + secured, length) if kind else b""
    body = cntr + bytes([pad]) + total + secured
    if cipher:
        body = cbc_encrypt(keys(kic >> 4)[0], bytes(16), body)
    return bytes([0x03]) + head + body


def ussd_response_packet(spi2: int, kic: int, kid: int, tar: bytes, cntr: bytes, status: int, data: bytes) -> bytes:
    """TS 31.115 v19 clause 6.3: the generic Response Packet after the RPI '04', which the checksum covers with RPL and RHL."""
    kind = (spi2 >> 2) & 0x03
    cipher = bool(spi2 & 0x10)
    length = checksum_length(kind, kid)
    pad = (-(5 + 1 + 1 + length + len(data))) % block(kic) if cipher else 0
    rhl = 10 + length
    rpl = 1 + rhl + len(data) + pad
    head = bytes([0x04]) + rpl.to_bytes(2, "big") + bytes([rhl]) + tar
    middle = cntr + bytes([pad, status])
    tail = data + bytes(pad)
    total = checksum(kind, kid, head + middle + tail, length) if kind else b""
    body = middle + total + tail
    if cipher:
        body = cbc_encrypt(keys(kic >> 4)[0], bytes(16), body)
    return head + body


def ussd_envelope(string: bytes, *, dcs: int = 0x96) -> bytes:
    """ENVELOPE (USSD DATA DOWNLOAD), TS 31.111 v19.4 clause 7.6.2: Device identities network to UICC, the USSD string
    (TS 102 223 v18.3 clause 8.17: its DCS, then the string, here the PFI '01' of TS 31.115 v19 Annex A and the packet)."""
    objects = bytes([0x82, 0x02, 0x83, 0x81, 0x8A]) + ber_len(1 + len(string)) + bytes([dcs]) + string
    body = bytes([0xD9]) + ber_len(len(objects)) + objects
    return bytes([0x80, 0xC2, 0x00, 0x00, len(body)]) + body


def ber_tv(n: int) -> bytes:
    return bytes([n]) if n < 0x80 else (bytes([0x81, n]) if n <= 0xFF else bytes([0x82]) + n.to_bytes(2, "big"))


def generic_command_packet(spi1: int, spi2: int, kic: int, kid: int, tar: bytes, cntr: bytes, message: bytes) -> bytes:
    """TS 102 225 v19 Table 1 in the generic form of clause 7 (TCP/IP): CPI '01', CPL and CHL in BER-TV, CHI null, the
    checksum over CPI, CPL, CHL and the rest as over SMS."""
    kind = spi1 & 0x03
    cipher = bool(spi1 & 0x04)
    length = checksum_length(kind, kid)
    pad = (-(5 + 1 + length + len(message))) % block(kic) if cipher else 0
    secured = message + bytes(pad)
    chl = 13 + length
    cpl = len(ber_tv(chl)) + chl + len(secured)
    head = bytes([0x01]) + ber_tv(cpl) + ber_tv(chl) + bytes([spi1, spi2, kic, kid]) + tar
    total = checksum(kind, kid, head + cntr + bytes([pad]) + secured, length) if kind else b""
    body = cntr + bytes([pad]) + total + secured
    if cipher:
        body = cbc_encrypt(keys(kic >> 4)[0], bytes(16), body)
    return head + body


def generic_response_packet(spi2: int, kic: int, kid: int, tar: bytes, cntr: bytes, status: int, data: bytes) -> bytes:
    """TS 102 225 v19 Table 3 in the generic form: RPI '02', RPL in BER-TV, RHL, the checksum over RPI, RPL, RHL and on."""
    kind = (spi2 >> 2) & 0x03
    cipher = bool(spi2 & 0x10)
    length = checksum_length(kind, kid)
    pad = (-(5 + 1 + 1 + length + len(data))) % block(kic) if cipher else 0
    rhl = 10 + length
    rpl = 1 + rhl + len(data) + pad
    head = bytes([0x02]) + ber_tv(rpl) + bytes([rhl]) + tar
    middle = cntr + bytes([pad, status])
    tail = data + bytes(pad)
    total = checksum(kind, kid, head + middle + tail, length) if kind else b""
    body = middle + total + tail
    if cipher:
        body = cbc_encrypt(keys(kic >> 4)[0], bytes(16), body)
    return head + body


def cb_envelopes(packet: bytes, *, sn: int = 0x0010, mid: int = 0x1080, dcs: int = 0x16) -> list[bytes]:
    """ENVELOPE (CELL BROADCAST DOWNLOAD), TS 31.111 v19.4 clause 7.1.2.2, one per CBS page of 88 octets (TS 31.115 v19
    clause 5.1): SN, MID ('1080' to '109F', 5.2), DCS, the Page Parameter (TS 23.041 v19.4 9.4.1.2.4: total in bits 0-3,
    number in 4-7), then 82 octets of the Command Packet from CPL on, the last padded."""
    parts = [packet[at:at + 82] for at in range(0, len(packet), 82)]
    out = []
    for n, part in enumerate(parts, start=1):
        page = sn.to_bytes(2, "big") + mid.to_bytes(2, "big") + bytes([dcs, (n << 4) | len(parts)]) + part + bytes(82 - len(part))
        objects = bytes([0x82, 0x02, 0x83, 0x81, 0x8C, 0x58]) + page
        body = bytes([0xD2]) + ber_len(len(objects)) + objects
        out.append(bytes([0x80, 0xC2, 0x00, 0x00, len(body)]) + body)
    return out


def deliver_tpdu(ud: bytes, *, first: int = 0x40, pid: int = 0x7F, dcs: int = 0xF6, oa: bytes = OA, udl: int | None = None) -> bytes:
    """TS 23.040 v19 clause 9.2.2.1: first octet, TP-OA, TP-PID, TP-DCS, TP-SCTS, TP-UDL, TP-UD."""
    return bytes([first]) + oa + bytes([pid, dcs]) + SCTS + bytes([len(ud) if udl is None else udl]) + ud


def envelope(tpdu: bytes, *, sender: int = 0x83, address: bytes | None = SC, flags: bool = True) -> bytes:
    """ENVELOPE (SMS-PP DOWNLOAD), TS 31.111 v19.4 clause 7.1.1.2: Device identities, Address, SMS TPDU.

    The comprehension flags of the first two are set, or clear as the OTA shell sends them."""
    cr = 0x80 if flags else 0x00
    objects = bytes([cr | 0x02, 0x02, sender, 0x81])
    if address is not None:
        objects += bytes([cr | 0x06, len(address)]) + address
    objects += bytes([0x8B]) + ber_len(len(tpdu)) + tpdu
    body = bytes([0xD1]) + ber_len(len(objects)) + objects
    return bytes([0x80, 0xC2, 0x00, 0x00, len(body)]) + body


def response_packet(spi2: int, kic: int, kid: int, tar: bytes, cntr: bytes, status: int, data: bytes) -> bytes:
    """TS 31.115 v19 Table 3 with its user data header: '02 71 00', RPL, RHL, TAR, CNTR, PCNTR, status, RC/CC, data."""
    kind = (spi2 >> 2) & 0x03
    cipher = bool(spi2 & 0x10)
    length = checksum_length(kind, kid)
    pad = (-(5 + 1 + 1 + length + len(data))) % block(kic) if cipher else 0
    rhl = 10 + length
    rpl = 1 + rhl + len(data) + pad
    head = bytes([0x02, 0x71, 0x00]) + rpl.to_bytes(2, "big") + bytes([rhl]) + tar
    middle = cntr + bytes([pad, status])
    tail = data + bytes(pad)
    # The user data header, RPL and RHL in the checksum (TS 31.115 v19 clause 4.4), TAR to the data (Table 4 note 2).
    total = checksum(kind, kid, head + middle + tail, length) if kind else b""
    body = middle + total + tail
    if cipher:
        body = cbc_encrypt(keys(kic >> 4)[0], bytes(16), body)
    return head + body


def send_short_message(number: int, response: bytes, *, address: bytes | None, oa: bytes, pid: int, dcs: int) -> bytes:
    """SEND SHORT MESSAGE (TS 102 223 v18.3 clause 6.6.9): a null Alpha identifier, the Address, the SMS-SUBMIT."""
    tpdu = bytes([0x41, 0x00]) + oa + bytes([pid, dcs, len(response)]) + response
    objects = bytes([0x81, 0x03, number, 0x13, 0x00, 0x82, 0x02, 0x81, 0x83, 0x85, 0x00])
    if address:
        objects += bytes([0x86, len(address)]) + address
    objects += bytes([0x8B]) + ber_len(len(tpdu)) + tpdu
    return bytes([0xD0]) + ber_len(len(objects)) + objects


def submit_uds(response: bytes, ref: int) -> list[bytes]:
    """The TP-UDs of the SMS-SUBMITs of a Response Packet: the packet itself up to one SM, else the octets after its
    '02 71 00' over concatenated SMs with an 8-bit reference (TS 31.115 v19 clause 4.5, TS 23.040 v19 clause 9.2.3.24.1)."""
    if len(response) <= SM_MAX:
        return [response]
    rest = response[3:]
    parts = [rest[:POR_FIRST]] + [rest[at:at + POR_NEXT] for at in range(POR_FIRST, len(rest), POR_NEXT)]
    assert len(parts) <= POR_SEGMENTS, len(parts)
    uds = []
    for n, part in enumerate(parts, start=1):
        if n == 1:
            udh = bytes([0x07, 0x00, 0x03, ref, len(parts), n, 0x71, 0x00])
        else:
            udh = bytes([0x05, 0x00, 0x03, ref, len(parts), n])
        assert len(udh) + len(part) <= SM_MAX
        uds.append(udh + part)
    return uds


def answer_cap(spi2: int, kic: int, kid: int, offers_sms: bool) -> int:
    """The most data a response still carries: four SMs when SMS-SUBMIT can take it, else the 128 of the acknowledgement."""
    limit = RESPONSE_MAX if (spi2 & 0x20 or offers_sms) else ACK_MAX
    best = 0
    for n in range(RESPONSE_MAX + 1):
        if len(response_packet(spi2, kic, kid, TAR, bytes(5), 0, bytes(n))) <= limit:
            best = n
    return best


def receiver_answer(message: bytes, cap: int) -> bytes:
    """The test receiver: 'AA' n asks for n octets of 01, 02, ..., 'AD' and two octets for more; 'BB' reports more than
    its room; else an echo."""
    if message[:1] == b"\xAA":
        return bytes((i + 1) & 0xFF for i in range(min(message[1], cap)))
    if message[:1] == b"\xAD":
        return bytes((i + 1) & 0xFF for i in range(min(int.from_bytes(message[1:3], "big"), cap)))
    if message[:1] == b"\xBB":
        return b""
    return message[:cap]


@dataclass
class Case:
    name: str
    why: str
    # "discard" or "ignore" (no packet the card takes), "process", a status of TS 102 225 v19 Table 5 the card refuses
    # the packet with, or "storage" (a case only its own test in tests/test_ota.c runs).
    outcome: str | int
    spi1: int = 0x16
    spi2: int = 0x09
    kic: int = 0x22
    kid: int = 0x22
    tar: bytes = TAR
    cntr: bytes = bytes.fromhex("0000000001")
    message: bytes = bytes.fromhex("A0A40000023F00")
    stored: bytes | None = bytes.fromhex("0000000000")
    msl: bytes = b""
    offers_sms: bool = True
    sum_len: int | None = None
    pcntr: int | None = None
    tamper: bool = False
    tamper_last: bool = False
    tpdu: dict = field(default_factory=dict)
    sender: int = 0x83
    address: bytes | None = SC
    apdu: bytes | None = None


CASES = [
    Case("shell_fixture", "YggdraSIM's OTA shell: SPI 1621, AES key version 2, PoR by SMS-SUBMIT", "process",
         spi2=0x21, sender=0x82, address=bytes.fromhex("8001"),
         apdu=bytes.fromhex("80C2000049D14702028281060280018B3D4005811250F37FF6222222222222222D02700000281516212222B00120"
                            "690D3AED294E35401096D5B586A1EB85A2828B07A896042F7573E06119CB249C")),
    Case("report_plain", "PoR in the SMS-DELIVER-REPORT, no checksum on it (TS 31.115 v19 clause 4.4)", "process", spi2=0x01),
    Case("report_cc", "PoR with a CC", "process", spi2=0x09),
    Case("report_cc_ciphered", "PoR with a CC, ciphered (TS 102 225 v19 clause 5.1.1 rule 2 allows it)", "process", spi2=0x19),
    Case("on_error_none", "PoR on error only, and there is none (clause 5.1.1)", "process", spi2=0x0A),
    Case("no_por", "no PoR asked for", "process", spi2=0x00),
    # The TS 102 225 v19 reader's missing vector: the reserved bits, "set to zero and ignored by RE" (clause 5.1.1):
    # SPI1 b8 b7 b6 and SPI2 b8 b7 set, the packet processed and answered as report_cc and report_cc_ciphered.
    Case("spi_reserved_bits", "SPI1 b8-b6 and SPI2 b8-b7 set, ignored (TS 102 225 v19 clause 5.1.1)", "process", spi1=0xF6, spi2=0xC9),
    Case("spi_reserved_bits_ciphered", "the same with a ciphered PoR", "process", spi1=0xF6, spi2=0xD9),
    Case("counter_equal", "counter not higher than the receiver's (clause 5.1.4): CNTR low", 0x02,
         cntr=bytes.fromhex("0000000005"), stored=bytes.fromhex("0000000005")),
    Case("counter_lower_on_error", "CNTR low with a PoR on error only", 0x02, spi2=0x0A,
         cntr=bytes.fromhex("0000000004"), stored=bytes.fromhex("0000000005")),
    Case("counter_two_higher", "SPI1 counter '11', two higher: CNTR high", 0x03, spi1=0x1E,
         cntr=bytes.fromhex("0000000005"), stored=bytes.fromhex("0000000003")),
    Case("counter_one_higher", "SPI1 counter '11', one higher, a carry", "process", spi1=0x1E,
         cntr=bytes.fromhex("0000000100"), stored=bytes.fromhex("00000000FF")),
    Case("counter_blocked", "the counter at its maximum is blocked (clause 5.1.4)", 0x04,
         cntr=bytes.fromhex("0000000006"), stored=bytes.fromhex("FFFFFFFFFF")),
    Case("counter_to_maximum", "the last value: taken, and the counter blocked after it", "process",
         cntr=bytes.fromhex("FFFFFFFFFF"), stored=bytes.fromhex("FFFFFFFFFE")),
    Case("cc_wrong", "a CC that does not verify: the sender is not authenticated (TS 31.115 v19 clause 4.2)", "discard", tamper=True),
    Case("cc_wrong_in_its_last_octet", "a CC that differs in one bit of its last octet: every octet is compared", "discard", tamper_last=True),
    Case("cc_wrong_no_por", "the same with no PoR asked for (TS 102 225 v19 clause 4.1 rule 2)", "discard", spi2=0x00, tamper=True),
    Case("tar_unknown", "no receiver by this TAR, no key: TAR unknown is not answered over SMS-PP", "discard", tar=bytes.fromhex("B00199")),
    Case("kic_des", "KIc names single DES, reserved since Release 8 (TS 102 225 v18.0.0 clause 5.1.2)", "discard", kic=0x21),
    Case("kid_triple_des", "KID names triple DES with two keys for an AES key: not the key's algorithm (Annex A.2)", "discard",
         kid=0x25),
    # Triple DES in outer-CBC mode, TS 102 225 v18.0.0 clauses 5.1.2 and 5.1.3.1
    # (pages 14 and 15), with key version 4 (two keys) and 5 (three keys).
    Case("tdea2_cc", "triple DES with two keys: KIc and KID '45', a CC of 8, a PoR with a CC", "process", kic=0x45, kid=0x45),
    Case("tdea2_ciphered", "the same with the PoR ciphered in blocks of 8", "process", kic=0x45, kid=0x45, spi2=0x19),
    Case("tdea3_ciphered", "triple DES with three keys: KIc and KID '59', the PoR ciphered", "process", kic=0x59, kid=0x59,
         spi2=0x19),
    Case("tdea_implicit", "KIc and KID '40': the algorithm both know is the key's, triple DES (Annex A.2)", "process", kic=0x40,
         kid=0x40, spi2=0x19),
    Case("tdea_mixed_kic", "a triple DES KIc with an AES KID of the same set cannot be: KIc '45' with KID '42'", "discard",
         kic=0x45, kid=0x42),
    Case("tdea_three_for_two", "KIc '49' (three keys) for key version 4's two keys", "discard", kic=0x49, kid=0x45),
    Case("tdea_two_for_three", "KID '55' (two keys) for key version 5's three keys", "discard", kic=0x59, kid=0x55),
    Case("tdea_single_kic", "KIc '41': b4b3 '00', single DES, stays refused", "discard", kic=0x41, kid=0x45),
    Case("tdea_single_kid", "KID '4D': b4b3 '11', reserved for the KID", "discard", kic=0x45, kid=0x4D),
    Case("tdea_reserved_kic", "KIc '4D': b4b3 '11', single DES of a previous release", "discard", kic=0x4D, kid=0x45),
    Case("tdea_aes_named", "KIc and KID '42' name AES for key version 4's triple DES keys", "discard", kic=0x42, kid=0x42),
    Case("tdea_cc_wrong", "a triple DES CC that does not verify", "discard", kic=0x45, kid=0x45, tamper=True),
    Case("tdea_cc_wrong_last", "a triple DES CC wrong in one bit of its last octet", "discard", kic=0x59, kid=0x59,
         tamper_last=True),
    Case("tdea_cc_short", "CHL with a CC of 4 for a triple DES key, which makes 8", "discard", kic=0x45, kid=0x45,
         sum_len=4),
    Case("tdea_without_counter", "triple DES with the counter '00': the card asks for '10' or '11' as with AES",
         "discard", kic=0x45, kid=0x45, spi1=0x06),
    Case("tdea_long_ciphered", "a long answer by SMS-SUBMIT, ciphered in blocks of 8 before the split", "process", kic=0x59,
         kid=0x59, spi2=0x39, message=bytes.fromhex("ADFFFF")),
    Case("tdea_one_block", "a message whose ciphered part is a whole number of blocks of 8: no padding", "process", kic=0x45,
         kid=0x45, message=bytes.fromhex("A0A400000002")),
    Case("kid_aes_reserved_mode", "KID names AES with b4b3 '01', reserved (clause 5.1.3.1)", "discard", kid=0x26),
    Case("kic_proprietary", "KIc names a proprietary algorithm", "discard", kic=0x23),
    Case("version_zero", "a key in use of key version '0', reserved (Annex A.1)", "discard", kic=0x02, kid=0x02),
    Case("version_mismatch", "KIc and KID of key versions 2 and 3, rejected as Unidentified security error (Annex A.2), "
         "whose response has no security (Table 5): not sent over SMS-PP", "discard", kid=0x32, spi2=0x19),
    Case("version_missing", "a key version the receiver has no keys of", "discard", kic=0x62, kid=0x62),
    Case("msl_insufficient", "no ciphering where the minimum asks for it (TS 102 226 v19 clause 8.2.1.3.2.4.2)", 0x0A,
         spi1=0x12, msl=bytes.fromhex("0116")),
    Case("msl_counter", "counter '10' where the minimum asks for '11'", 0x0A, msl=bytes.fromhex("011E")),
    Case("msl_sufficient", "a minimum the packet meets", "process", spi1=0x1E, msl=bytes.fromhex("0116")),
    Case("msl_other_parameter", "a minimum of a parameter that is RFU: no check can pass", 0x0A, msl=bytes.fromhex("0200")),
    Case("aes_without_counter", "AES with the counter '00' (clauses 5.1.2 and 5.1.3.1)", "discard", spi1=0x06),
    Case("aes_counter_information", "AES with the counter '01'", "discard", spi1=0x0E),
    Case("rc_crc16", "a redundancy check by CRC 16, no PoR, no counter", "process", spi1=0x01, spi2=0x00, kic=0x00, kid=0x01,
         stored=None),
    Case("rc_crc32", "a redundancy check by CRC 32", "process", spi1=0x01, spi2=0x00, kic=0x00, kid=0x05, stored=None),
    Case("rc_implicit", "KID '00' with a redundancy check: the CRC both know, CRC 16 (Annex A.2 allows '00')", "process",
         spi1=0x01, spi2=0x00, kic=0x00, kid=0x00, stored=None),
    Case("rc_reserved", "KID names a reserved CRC", "discard", spi1=0x01, spi2=0x00, kic=0x00, kid=0x09, stored=None),
    Case("rc_counter", "a redundancy check with the counter '10' of key version 1", "process", spi1=0x11, spi2=0x00, kic=0x00,
         kid=0x11, stored=bytes.fromhex("0000000000")),
    Case("rc_wrong", "a redundancy check that fails", "discard", spi1=0x01, spi2=0x00, kic=0x00, kid=0x01, stored=None, tamper=True),
    Case("rc_with_por", "a PoR asked for by a sender a redundancy check cannot authenticate", "discard", spi1=0x01, spi2=0x01,
         kic=0x00, kid=0x01, stored=None),
    Case("plain", "no security at all, no PoR", "process", spi1=0x00, spi2=0x00, kic=0x00, kid=0x00, stored=None),
    Case("plain_with_por", "no security at all, a PoR asked for", "discard", spi1=0x00, spi2=0x01, kic=0x00, kid=0x00, stored=None),
    Case("plain_versions_differ", "no security, but KIc and KID of versions 1 and 2: rejected (Annex A.2)", "discard",
         spi1=0x00, spi2=0x00, kic=0x10, kid=0x20, stored=None),
    Case("signature", "SPI1 b2b1 '11', reserved for a digital signature", "discard", spi1=0x17),
    Case("por_reserved", "SPI2 b2b1 '11', reserved", "discard", spi2=0x0B),
    Case("response_checksum_differs", "a PoR with an RC to a packet with a CC (clause 5.1.1 rule 1)", "discard", spi2=0x05),
    Case("response_ciphered_alone", "a ciphered PoR to a packet not ciphered (rule 2)", "discard", spi1=0x12, spi2=0x19),
    Case("pcntr_too_large", "PCNTR larger than the secured data (clause 4.1 rule 5)", "discard", pcntr=0xC8),
    Case("chl_short", "CHL with a CC of 4 for a key of 8 (clause 5.1.3.1)", "discard", sum_len=4),
    Case("aes256_cc4", "key version 3: AES-256 keys and a CC of 4", "process", kic=0x32, kid=0x32, spi2=0x19),
    Case("aes192", "key version 1: AES-192 keys", "process", kic=0x12, kid=0x12, spi2=0x19),
    Case("long_answer", "a response too long for the acknowledgement: '0B' in it, the whole by SMS-SUBMIT (TS 31.115 v19 clause 7)",
         "process", spi2=0x01, message=bytes.fromhex("AA78")),
    Case("long_answer_no_sms", "the same where the terminal offers no SEND SHORT MESSAGE: an answer the acknowledgement holds",
         "process", spi2=0x01, message=bytes.fromhex("AA78"), offers_sms=False),
    Case("long_answer_ciphered", "a long answer, ciphered", "process", spi2=0x19, message=bytes.fromhex("AAFF")),
    Case("submit_no_sms", "PoR by SMS-SUBMIT to a terminal that offers no SEND SHORT MESSAGE", "process", spi2=0x21, offers_sms=False),
    # The bounds of a PoR in concatenated SMS (TS 31.115 v19 clauses 4.1 and 4.5), with a
    # CC of 8: 140 octets in one SM, 141 in two, 269 in two full ones, 270 in three, 537 in
    # four full ones, clear and ciphered, by SMS-SUBMIT and by '0B' in the acknowledgement.
    Case("submit_one_full", "a PoR of 140 octets: one SM", "process", spi2=0x29, message=bytes.fromhex("AA74")),
    Case("submit_two", "a PoR of 141 octets: two SMs, 132 and 6", "process", spi2=0x29, message=bytes.fromhex("AA75")),
    Case("submit_two_full", "a PoR of 269 octets: two full SMs", "process", spi2=0x29, message=bytes.fromhex("AAF5")),
    Case("submit_three", "a PoR of 270 octets: three SMs, the last with one octet", "process", spi2=0x29, message=bytes.fromhex("AAF6")),
    Case("submit_four_full", "a PoR of 537 octets: four full SMs, the whole room", "process", spi2=0x29, message=bytes.fromhex("ADFFFF")),
    Case("submit_four_ciphered", "the whole room ciphered: 537 octets, ciphered before the split", "process", spi2=0x39,
         message=bytes.fromhex("ADFFFF")),
    Case("report_four", "a PoR asked for in the acknowledgement, the whole room: '0B' in it, four SMs after it", "process",
         spi2=0x09, message=bytes.fromhex("ADFFFF")),
    Case("report_four_ciphered", "the same ciphered", "process", spi2=0x19, message=bytes.fromhex("ADFFFF")),
    Case("submit_reference", "a PoR over two SMs whose reference is the last octet of CNTR, '5C'", "process",
         spi2=0x29, message=bytes.fromhex("AA75"), cntr=bytes.fromhex("0000003A5C")),
    Case("submit_cc_ciphered", "PoR by SMS-SUBMIT with a CC, ciphered", "process", spi2=0x39),
    Case("receiver_overreach", "a receiver that reports more than its room: no data", "process", message=bytes.fromhex("BB")),
    Case("not_data_download", "TP-PID '00': not for the (U)SIM", "ignore", tpdu={"pid": 0x00}),
    Case("not_class_2", "TP-DCS 'F5', class 1", "ignore", tpdu={"dcs": 0xF5}),
    Case("general_class_2", "TP-DCS '16', the general data coding group (TS 23.038 v19 clause 4)", "process", tpdu={"dcs": 0x16}),
    Case("compressed", "TP-DCS '36', compressed", "ignore", tpdu={"dcs": 0x36}),
    Case("seven_bit", "TP-DCS 'F2', the 7 bit alphabet", "ignore", tpdu={"dcs": 0xF2}),
    Case("no_header", "TP-UDHI clear", "ignore", tpdu={"first": 0x00}),
    Case("not_deliver", "TP-MTI '01'", "ignore", tpdu={"first": 0x41}),
    Case("concatenated", "a lone first segment of a concatenated message is held, nothing done", "ignore", tpdu={"concatenated": True}),
    Case("too_long", "TP-UDL past 140 octets", "ignore", tpdu={"udl_extra": 1}),
    Case("no_address", "an envelope without the Address", "process", spi2=0x21, address=None),
    Case("write_not_held", "a write the storage does not hold, under a PoR that waits: run by test_storage_does_not_hold",
         "storage", spi2=0x21, message=bytes.fromhex("CC")),
    Case("write_not_held_long", "the same with an answer of 300 octets, a PoR over three SMs: run by test_concatenated_por",
         "storage", spi2=0x29, message=bytes.fromhex("CD012C")),
    Case("por_signature", "SPI2 b4b3 '11', reserved for a PoR with a digital signature", "discard", spi2=0x0D),
    Case("msl_rfu_00", "MSL Parameter '00', RFU (TS 102 226 v19 clause 8.2.1.3.2.4.1)", 0x0A, msl=bytes.fromhex("0016")),
    Case("msl_proprietary", "MSL Parameter '80', proprietary", 0x0A, msl=bytes.fromhex("8016")),
    Case("msl_rfu_ff", "MSL Parameter 'FF', RFU", 0x0A, msl=bytes.fromhex("FF16")),
    Case("msl_without_data", "Minimum SPI1 without its octet of data", 0x0A, msl=bytes.fromhex("01")),
    Case("msl_checksum", "a redundancy check where the minimum asks for a CC: refused, and no PoR asked for", 0x0A, spi1=0x01,
         spi2=0x00, kic=0x00, kid=0x01, stored=None, msl=bytes.fromhex("0102")),
    Case("reserved_group", "TP-DCS '96', of a reserved coding group (TS 23.038 v19 clause 4)", "ignore", tpdu={"dcs": 0x96}),
    Case("long_answer_cc", "a long answer under a PoR with a CC: the room less the CC, '0B', then SMS-SUBMIT", "process", spi2=0x09,
         message=bytes.fromhex("AAFF")),
    Case("udl_past", "TP-UDL one past the SMS-DELIVER", "ignore", tpdu={"udl_claim": 1}),
    Case("cc_kic_zero", "a CC without ciphering, KIc '00' (Annex A.2)", "process", spi1=0x12, kic=0x00),
    Case("iei_70_with_data", "IEI '70' with two octets of data", "ignore", tpdu={"udh": bytes.fromhex("0470020000")}),
    Case("udh_overrun", "an element that runs past the user data header", "ignore", tpdu={"udh": bytes.fromhex("0470002405")}),
    Case("cpl_past", "CPL one past the user data", "ignore", spi1=0x00, spi2=0x00, kic=0x00, kid=0x00, stored=None,
         tpdu={"cpl_extra": 1}),
    Case("rc_with_por_on_error", "a PoR on error asked for by a sender a redundancy check cannot authenticate", "discard",
         spi1=0x01, spi2=0x02, kic=0x00, kid=0x01, stored=None),
]
# Every value of the algorithm nibble of KIc and of KID (TS 102 225 v19 clauses 5.1.2, 5.1.3.1 and
# 5.1.3.2): AES by b2b1 '10' and b4b3 '00', or '00', the algorithm both know (AES here); for a
# redundancy check a CRC by b2b1 '01' or '00' with b4b3 '00' or '01'; every other value discarded.
CASES += [Case(f"kic_coding_{low:X}", "KIc of this algorithm nibble", "process" if low in (0x0, 0x2) else "discard",
               kic=0x20 | low) for low in range(16)]
CASES += [Case(f"kid_cc_coding_{low:X}", "KID of this algorithm nibble for a CC", "process" if low in (0x0, 0x2) else "discard",
               kid=0x20 | low) for low in range(16)]
CASES += [Case(f"kid_rc_coding_{low:X}", "KID of this algorithm nibble for a redundancy check",
               "process" if low in (0x0, 0x1, 0x4, 0x5) else "discard", spi1=0x01, spi2=0x00, kic=0x00, kid=low, stored=None)
          for low in range(16)]


def build_apdu(c: Case) -> bytes:
    if c.apdu is not None:
        return c.apdu
    packet = command_packet(c.spi1, c.spi2, c.kic, c.kid, c.tar, c.cntr, c.message, sum_len=c.sum_len, pcntr=c.pcntr, tamper=c.tamper,
                            tamper_last=c.tamper_last)
    if c.tpdu.get("cpl_extra"):
        cpl = int.from_bytes(packet[:2], "big") + c.tpdu["cpl_extra"]
        packet = cpl.to_bytes(2, "big") + packet[2:]
    ud = c.tpdu.get("udh", bytes([0x02, 0x70, 0x00])) + packet
    if c.tpdu.get("concatenated"):
        ud = bytes([0x07, 0x00, 0x03, 0x01, 0x02, 0x01, 0x70, 0x00]) + packet
    udl = len(ud) + c.tpdu["udl_claim"] if c.tpdu.get("udl_claim") else None
    if c.tpdu.get("udl_extra"):
        ud = ud + bytes(SM_MAX + c.tpdu["udl_extra"] - len(ud))
    tpdu = deliver_tpdu(ud, first=c.tpdu.get("first", 0x40), pid=c.tpdu.get("pid", 0x7F), dcs=c.tpdu.get("dcs", 0xF6), udl=udl)
    return envelope(tpdu, sender=c.sender, address=c.address)


def tpdu_fields(apdu: bytes) -> tuple[bytes, int, int, bytes | None]:
    """The TP-OA, TP-PID and TP-DCS of the SMS-DELIVER an envelope carries, and its Address."""
    body = apdu[5:]
    at = 2 if body[1] < 0x80 else 3
    address = None
    while at < len(body):
        tag, n = body[at], body[at + 1]
        start = at + 2
        if n == 0x81:
            n = body[at + 2]
            start = at + 3
        value = body[start:start + n]
        if tag & 0x7F == 0x06 and address is None:
            address = value
        if tag & 0x7F == 0x0B:
            oa_len = 2 + (value[1] + 1) // 2
            return value[1:1 + oa_len], value[1 + oa_len], value[2 + oa_len], address
        at = start + n
    raise ValueError("no SMS TPDU")


def expect(c: Case) -> dict:
    apdu = build_apdu(c)
    oa, pid, dcs, address = tpdu_fields(apdu)
    out = {"apdu": apdu, "sw": 0x9000, "ack": b"", "after": 0x9000, "submit": [], "status": 0xFF, "processed": None,
           "counter": c.stored}
    if c.outcome in ("discard", "ignore", "storage"):
        return out
    status = 0x00 if c.outcome == "process" else int(c.outcome)
    data = b""
    if c.outcome == "process":
        out["processed"] = c.message
        cap = answer_cap(c.spi2, c.kic, c.kid, c.offers_sms)
        data = receiver_answer(c.message, cap)
        if c.stored is not None and (c.spi1 >> 3) & 0x03 >= 2:
            out["counter"] = c.cntr
    out["status"] = status
    por = c.spi2 & 0x03
    if por == 0 or (por == 2 and status == 0):
        return out
    response = response_packet(c.spi2, c.kic, c.kid, c.tar, c.cntr, status, data)
    assert len(response) <= RESPONSE_MAX, c.name
    sms = [send_short_message(n, ud, address=address, oa=oa, pid=pid, dcs=dcs)
           for n, ud in enumerate(submit_uds(response, c.cntr[-1]), start=1)]
    if c.spi2 & 0x20:
        if c.offers_sms:
            out["submit"] = sms
            out["sw"] = 0x9100 | len(sms[0])
        return out
    if len(response) <= ACK_MAX:
        out["ack"] = response
        out["sw"] = 0x6100 | len(response)
        return out
    assert c.offers_sms, c.name
    brief = response_packet(c.spi2, c.kic, c.kid, c.tar, c.cntr, 0x0B, b"")
    out["ack"] = brief
    out["sw"] = 0x6100 | len(brief)
    out["submit"] = sms
    out["after"] = 0x9100 | len(sms[0])
    return out


def concatenated(packet: bytes, ref: int, *, wide: bool = False, cuts: list[int] | None = None, cpi_everywhere: bool = False,
                 maximum: int | None = None, cpi_first: bool = True, oa: bytes = OA, element: bytes | None = None) -> list[bytes]:
    """The SMS-DELIVER envelopes of a Command Packet split over concatenated SMs (TS 31.115 v19 clause 4.3, TS 23.040 v19
    clauses 9.2.3.24.1 and 9.2.3.24.8): the first segment's UDH the element and the CPI, each next one the element alone
    (cpi_everywhere: the CPI in every segment, as YggdraSIM's OTA shell writes them). Segments as full as TP-UD allows,
    unless `cuts` gives their sizes; `maximum` writes another maximum, `element` other elements into the first segment."""
    first_room = SM_MAX - (1 + (len(element) if element is not None else (6 if wide else 5)) + 2)
    room = SM_MAX - (1 + (6 if wide else 5) + (2 if cpi_everywhere else 0))
    parts: list[bytes] = []
    at = 0
    if cuts is not None:
        for size in cuts:
            parts.append(packet[at:at + size])
            at += size
        parts.append(packet[at:])
    else:
        parts.append(packet[:first_room])
        at = first_room
        while at < len(packet):
            parts.append(packet[at:at + room])
            at += room
    total = len(parts) if maximum is None else maximum
    out = []
    for n, part in enumerate(parts, start=1):
        if element is not None and n == 1:
            ie = element
        elif wide:
            ie = bytes([0x08, 0x04, ref >> 8, ref & 0xFF, total, n])
        else:
            ie = bytes([0x00, 0x03, ref & 0xFF, total, n])
        udh = ie + (bytes([0x70, 0x00]) if (n == 1 and cpi_first) or cpi_everywhere else b"")
        ud = bytes([len(udh)]) + udh + part
        assert len(ud) <= SM_MAX, (n, len(ud))
        out.append(envelope(deliver_tpdu(ud, oa=oa)))
    return out


def _fixture_check() -> None:
    """The shell's packet is the one this builder makes for the same settings."""
    c = CASES[0]
    packet = command_packet(c.spi1, 0x21, 0x22, 0x22, TAR, c.cntr, c.message)
    tpdu = deliver_tpdu(bytes([0x02, 0x70, 0x00]) + packet, oa=bytes.fromhex("05811250F3"), dcs=0xF6)
    tpdu = tpdu[:1 + 5 + 2] + bytes.fromhex("22222222222222") + tpdu[1 + 5 + 2 + 7:]
    assert envelope(tpdu, sender=0x82, address=bytes.fromhex("8001"), flags=False) == c.apdu, "the OTA shell's packet"


def hexs(b: bytes | None) -> str:
    return "-" if b is None else b.hex().upper()


def vectors() -> str:
    lines = [
        C_HEADER + "/* Generated by tests/ota_reference.py: the cases of tests/test_ota.c, one line each. Do not edit. */",
        "/* X(name, msl, key version of the counter, stored counter, offers SEND SHORT MESSAGE, envelope, sw,",
        " *   acknowledgement, sw after it, the SEND SHORT MESSAGEs in order separated by '|', status, message processed,",
        " *   counter after) */",
        "#define OTA_VECTORS(X) \\",
    ]
    for c in CASES:
        e = expect(c)
        version = (c.kid >> 4) or (c.kic >> 4)
        lines.append(
            f'    X({c.name}, "{c.msl.hex().upper()}", {version}u, "{hexs(c.stored)}", {1 if c.offers_sms else 0}, "{hexs(e["apdu"])}", '
            f'0x{e["sw"]:04X}u, "{hexs(e["ack"])}", 0x{e["after"]:04X}u, "{"|".join(m.hex().upper() for m in e["submit"])}", 0x{e["status"]:02X}u, '
            f'"{hexs(e["processed"])}", "{hexs(e["counter"])}") \\'
        )
    # The last line of the macro ends it.
    lines[-1] = lines[-1][:-2]
    # An envelope to the store's RFM instance 'B0 01 20' of tests/support.c's TEST_IMAGE_RFM, whose key version 2 is KEYS[2]:
    # SPI '16 00' (CC, ciphered, a counter higher than the card's, no PoR), counter 1, a script that updates EF PL.
    script = bytes.fromhex("00A4000C022F05 00D6000002 7A7A")
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x00, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), script)
    lines.append("/* An envelope to the RFM instance 'B0 01 20' of TEST_IMAGE_RFM: key version 2, no PoR, counter 1, EF PL updated to '7A 7A'. */")
    lines.append(f'#define OTA_RFM_UPDATE_ENVELOPE "{envelope(deliver_tpdu(ud)).hex().upper()}"')
    # The same counter 1 under the same key set to the USIM's instance 'B0 01
    # 40', whose counter is its own; and counter 2 to 'B0 01 20' after it.
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x00, 0x22, 0x22, bytes.fromhex("B00140"), (1).to_bytes(5, "big"),
                                                    bytes.fromhex("00A4000C026F07"))
    lines.append("/* Counter 1 to the USIM's RFM instance 'B0 01 40' of TEST_IMAGE_RFM, key version 2, no PoR: a SELECT of EF IMSI. */")
    lines.append(f'#define OTA_RFM_USIM_ENVELOPE "{envelope(deliver_tpdu(ud)).hex().upper()}"')
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x00, 0x22, 0x22, TAR, (2).to_bytes(5, "big"), script)
    lines.append("/* OTA_RFM_UPDATE_ENVELOPE with counter 2. */")
    lines.append(f'#define OTA_RFM_UPDATE_ENVELOPE_2 "{envelope(deliver_tpdu(ud)).hex().upper()}"')
    # The same script under a redundancy check alone (SPI '01 00', KID '01': CRC16): under the instance's MSL '02'.
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x01, 0x00, 0x00, 0x01, TAR, bytes(5), script)
    lines.append("/* The same under a redundancy check alone (SPI '01 00', KID '01'), which the instance's minimum level '02' refuses. */")
    lines.append(f'#define OTA_RFM_UPDATE_ENVELOPE_RC "{envelope(deliver_tpdu(ud)).hex().upper()}"')
    # A script with a PIN command between two updates (SPI '16 00', counter 1): EF PL's first octet, a wrong ADM1 (counted
    # on the card before it is compared, core/src/pin.c), EF PL's second octet.
    script = bytes.fromhex("00A4000C022F05 00D6000001 7A 0020000A08 3131313131313131 00D6000101 7B")
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x00, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), script)
    lines.append("/* An update, a wrong ADM1 and another update to 'B0 01 20': no PoR, counter 1. */")
    lines.append(f'#define OTA_RFM_PIN_ENVELOPE "{envelope(deliver_tpdu(ud)).hex().upper()}"')
    # TS 103 481 v16.6 6.2.2.6 step 2 on 'B0 01 20' (SPI '16 21': its PoR by SMS-SUBMIT, counter 1): SELECT MF, PLAY TONE,
    # early response, SELECT EF PL, UPDATE BINARY of its first octet, DISPLAY TEXT, EF.RMA record 2 (REFRESH).
    script = bytes.fromhex("AA3E 2207 00A4000C023F00 810C 8103012000 82028103 8E0101 810182 2207 00A4000C022F05"
                           "2206 00D6000001 7A 810E 8103012180 82028102 8D03044869 810102")
    assert script[1] == len(script) - 2
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x21, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), script)
    lines.append("/* TS 103 481 v16.6 6.2.2.6 step 2 to 'B0 01 20', its Proof of Receipt by SMS-SUBMIT: counter 1. */")
    lines.append(f'#define OTA_RFM_ACTIONS_ENVELOPE "{envelope(deliver_tpdu(ud)).hex().upper()}"')
    # Two Immediate Actions and no PoR (SPI '16 00', counter 1): PLAY TONE, DISPLAY TEXT, SELECT MF.
    script = bytes.fromhex("AA27 810C 8103012000 82028103 8E0101 810E 8103012180 82028102 8D03044869 2207 00A4000C023F00")
    assert script[1] == len(script) - 2
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x00, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), script)
    lines.append("/* Two Immediate Actions to 'B0 01 20' and no PoR: counter 1. */")
    lines.append(f'#define OTA_RFM_TWO_ACTIONS_ENVELOPE "{envelope(deliver_tpdu(ud)).hex().upper()}"')
    # An early response with the PoR by SMS-DELIVER-REPORT (SPI2 '19'), counter 1: SELECT and READ BINARY of EF ICCID,
    # early response, PLAY TONE; the RP-ACK carries the answer of the early response (TS 102 226 v19 clause 5.2.1.2).
    script = bytes.fromhex("AA21 2207 00A4000C022FE2 2205 00B000000A 810182 810C 8103012000 82028103 8E0101")
    assert script[1] == len(script) - 2
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x19, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), script)
    early = bytes.fromhex("AB11 800103 230C 988802214365870921F3 9000")
    assert early[1] == len(early) - 2
    ack = response_packet(0x19, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), 0x00, early)
    assert len(ack) <= ACK_MAX
    lines.append("/* An early response to 'B0 01 20' with its PoR in the SMS-DELIVER-REPORT, PLAY TONE after it; and that report. */")
    lines.append(f'#define OTA_RFM_EARLY_REPORT_ENVELOPE "{envelope(deliver_tpdu(ud)).hex().upper()}"')
    lines.append(f'#define OTA_RFM_EARLY_REPORT_ACK "{ack.hex().upper()}"')
    # A compact script too long for one SM (TS 31.115 v19 clause 4.3): 22 SELECTs of EF ICCID, then SELECT and UPDATE of
    # EF PL; no PoR, counter 1 (and 2); its segments in the forms the card takes and the ones it ignores (choices 218-220).
    long_script = bytes.fromhex("00A4000C022FE2" * 22 + "00A4000C022F05 00D6000002 7A7A")
    long_one = command_packet(0x16, 0x00, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), long_script)
    long_two = command_packet(0x16, 0x00, 0x22, 0x22, TAR, (2).to_bytes(5, "big"), long_script)
    long_por = command_packet(0x16, 0x01, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), long_script)
    assert SM_MAX - 3 < len(long_one) <= 2 * 132
    forms = {
        "CAT8": concatenated(long_one, 0x2A),
        "CAT16": concatenated(long_one, 0x1234, wide=True),
        "CAT3": concatenated(long_one, 0x2B, cuts=[100, 50]),
        "CATSHELL": concatenated(long_one, 0x2C, cpi_everywhere=True),
        "CATNOCPI": concatenated(long_one, 0x2D, cpi_first=False),
        "CATMAX0": concatenated(long_one, 0x2E, maximum=0),
        "CATSEQHIGH": concatenated(long_one, 0x2F, element=bytes([0x00, 0x03, 0x2F, 0x02, 0x03])),
        "CATSEQ0": concatenated(long_one, 0x30, element=bytes([0x00, 0x03, 0x30, 0x02, 0x00])),
        "CATMAX6": concatenated(long_one, 0x31, maximum=6),
        "CATOA": concatenated(long_one, 0x2A, oa=bytes.fromhex("08915155" "1001")),
        "CATTWO": concatenated(long_two, 0x32),
        "CATPOR": concatenated(long_por, 0x33),
        "CATBOTH": concatenated(long_one, 0x2A, element=bytes([0x08, 0x04, 0x12, 0x34, 0x02, 0x01, 0x00, 0x03, 0x2A, 0x02, 0x01])),
        "CATBADLEN": concatenated(long_one, 0x35, element=bytes([0x00, 0x04, 0x35, 0x02, 0x01, 0x00])),
        "CATBADLEN16": concatenated(long_one, 0x3636, wide=True, element=bytes([0x08, 0x05, 0x36, 0x36, 0x02, 0x01, 0x00])),
        "CATW2A": concatenated(long_one, 0x002A, wide=True),
        "CATMAX3": concatenated(long_one, 0x2A, cuts=[100, 50]),
        "CATTWO2A": concatenated(long_two, 0x2A),
    }
    # The largest message the card holds (five segments): 132 + 4 x 134 = 668 octets. With a
    # checksum and no ciphering it fills exactly (90 SELECTs, SELECT and UPDATE of EF PL), and
    # its secured data, 644 octets, is at least the 512 of OMA SCWS V1.2.1 clause 14.3.1 ("The
    # total internal allocated size for incoming OTA messages, that contain administration
    # commands, SHALL be at least 512 bytes"); ciphered, the largest whole number of blocks.
    full_script = bytes.fromhex("00A4000C022FE2" * 90 + "00A4000C022F05 00D6000002 7A7A")
    full_plain = command_packet(0x12, 0x01, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), full_script)
    assert len(full_plain) == 132 + 4 * 134, len(full_plain)
    assert len(full_script) >= 512, len(full_script)
    forms["CATFULL"] = concatenated(full_plain, 0x40)
    assert len(forms["CATFULL"]) == 5
    cipher_script = bytes.fromhex("00A4000C022FE2" * 89 + "00A4000C022F05 00D6000002 7A7A")
    full_cipher = command_packet(0x16, 0x01, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), cipher_script)
    assert 132 + 3 * 134 < len(full_cipher) <= 132 + 4 * 134 and len(full_cipher) + 16 > 132 + 4 * 134, len(full_cipher)
    assert len(cipher_script) >= 512, len(cipher_script)
    forms["CATFULLC"] = concatenated(full_cipher, 0x41)
    # One octet more than five segments hold: the same script with a CC under ciphering would need a sixth segment.
    over_script = bytes.fromhex("00A4000C022FE2" * 91 + "00A4000C022F05 00D6000002 7A7A")
    over = command_packet(0x12, 0x01, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), over_script)
    assert len(over) > 132 + 4 * 134, len(over)
    forms["CATOVER"] = concatenated(over, 0x42)
    assert len(forms["CATOVER"]) == 6
    one_ud = bytes([0x07, 0x00, 0x03, 0x34, 0x01, 0x01, 0x70, 0x00]) + command_packet(
        0x16, 0x00, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), bytes.fromhex("00A4000C022F05 00D6000002 7A7A"))
    forms["CATONE"] = [envelope(deliver_tpdu(one_ud))]
    lines.append("/* Segments of concatenated Command Packets to 'B0 01 20' (OTA_<form>_<sequence number>), and the RP-ACK of CATPOR. */")
    for name, envelopes in forms.items():
        for n, e in enumerate(envelopes, start=1):
            lines.append(f'#define OTA_{name}_{n} "{e.hex().upper()}"')
        lines.append(f"#define OTA_{name}_COUNT {len(envelopes)}u")
    lines.append(f'#define OTA_CATPOR_ACK "{response_packet(0x01, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), 0x00, bytes([24, 0x90, 0x00])).hex().upper()}"')
    lines.append(f'#define OTA_CATFULL_ACK "{response_packet(0x01, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), 0x00, bytes([92, 0x90, 0x00])).hex().upper()}"')
    lines.append(f'#define OTA_CATFULLC_ACK "{response_packet(0x01, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), 0x00, bytes([91, 0x90, 0x00])).hex().upper()}"')
    # TS 103 481 v16.6 6.2.2.1 (definite form) to 'B0 01 20', over DFTEST '7F4A' and EFTARU '6F03' (Annex B.1) of
    # TEST_IMAGE_RFM, counter 1: step 1 two SELECTs, step 2 a READ BINARY with Le '00' whose answer of 129 octets ('AB 7F
    # ...', 120 octets of 'FF') is a PoR of 153 that takes two SMs (TS 31.115 v19 clause 4.5), step 3 an UPDATE BINARY.
    # Step 2's PoR asked for in the RP-ACK ('09': '0B' in it, then the SMs) and by SMS-SUBMIT ('29').
    steps = {
        1: (bytes.fromhex("AA12 2207 00A4000C023F00 2207 00A4000C027F4A"), bytes.fromhex("AB07 800102 23029000")),
        2: (bytes.fromhex("AA22 2207 00A4000C023F00 2207 00A4000C027F4A 2207 00A4000C026F03 2205 00B0000000"),
            bytes.fromhex("AB7F 800104 237A") + b"\xFF" * 120 + bytes.fromhex("9000")),
        3: (bytes.fromhex("AA23 2207 00A4000C023F00 2207 00A4000C027F4A 2207 00A4000C026F03 2206 00D6000001 00"),
            bytes.fromhex("AB07 800104 23029000")),
    }
    lines.append("/* TS 103 481 v16.6 6.2.2.1 steps 1 to 3 to 'B0 01 20': the envelopes, the RP-ACKs, and step 2's SMs ('|' between). */")
    for step, (script, answer) in steps.items():
        assert script[1] == len(script) - 2 and answer[1] == len(answer) - 2, step
        for spi2 in ((0x09, 0x29) if step == 2 else (0x09,)):
            ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, spi2, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), script)
            apdu = envelope(deliver_tpdu(ud))
            oa, pid, dcs, address = tpdu_fields(apdu)
            response = response_packet(spi2, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), 0x00, answer)
            name = f"OTA_RFM_6221_STEP{step}" + ("_SUBMIT" if spi2 & 0x20 else "")
            lines.append(f'#define {name}_ENVELOPE "{apdu.hex().upper()}"')
            if len(response) <= ACK_MAX and not spi2 & 0x20:
                lines.append(f'#define {name}_ACK "{response.hex().upper()}"')
                continue
            assert len(response) == 153 and len(submit_uds(response, 1)) == 2, len(response)
            if not spi2 & 0x20:
                brief = response_packet(spi2, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), 0x0B, b"")
                lines.append(f'#define {name}_ACK "{brief.hex().upper()}"')
            sms = [send_short_message(n, u, address=address, oa=oa, pid=pid, dcs=dcs)
                   for n, u in enumerate(submit_uds(response, 1), start=1)]
            lines.append(f'#define {name}_SMS "{"|".join(m.hex().upper() for m in sms)}"')
    # A reading script whose Proof of Receipt goes back in the SMS-DELIVER-REPORT (SPI2 '19': PoR required, by the report,
    # with a checksum, ciphered), counter 1: the RP-ACK the card is to give, with the session's answer (TS 102 226 v19
    # Table 5.1) over TEST_IMAGE's EF ICCID as its additional data (TS 31.115 v19 clause 4.4).
    iccid = bytes.fromhex("988802214365870921F3")
    script = bytes.fromhex("00A4000C022FE2 00B000000A")
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x19, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), script)
    ack = response_packet(0x19, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), 0x00, bytes([0x02, 0x90, 0x00]) + iccid)
    assert len(ack) <= ACK_MAX
    lines.append("/* A reading script to 'B0 01 20' whose Proof of Receipt goes in the SMS-DELIVER-REPORT, and that report. */")
    lines.append(f'#define OTA_RFM_READ_REPORT_ENVELOPE "{envelope(deliver_tpdu(ud)).hex().upper()}"')
    lines.append(f'#define OTA_RFM_READ_REPORT_ACK "{ack.hex().upper()}"')
    # The MNO-SD of TEST_IMAGE_RFM at the Issuer Security Domain's TARs (TS 101 220 v19 Table D.1): key version 2,
    # the Proof of Receipt in the report. TS 102 226 v19 Table 8.1's LOAD, which waits for a load file ('6D 00'), and a
    # command of the interindustry class, which a remote application management session does not take ('6E 00'); the
    # compact format answers the count and the last status (clause 5.1.1), the expanded one 'AB' with the number of
    # commands executed ('80') and the R-APDU ('23') (clause 5.2).
    # PUT KEY in a packet to the MNO-SD of TEST_IMAGE_SD_CMD, whose key set '02' (KEYS[2]) has a DEK of 32 octets: the
    # key data of tests/vectors/sd_cmd.inc (pySim's and TS 102 226 v19 clause 8.2.1.5.1's layout), then
    # GET RESPONSE for all of it (clause 5.1.1). TS 103 481 v16.6 6.5.5.4: a new key set '03', '02 90 00' and
    # 'KVN KCV1 KCV2 KCV3'. And key '01' of the packet's own set '02' replaced: the report is still under the old keys
    # (clause 8.2.1.5.0: "the same as the ones of the Command Packet").
    sd_cmd = {}
    for line in (pathlib.Path(__file__).resolve().parent / "vectors/sd_cmd.inc").read_text(encoding="utf-8").splitlines():
        if line.startswith(("#define PK_", "#define SD_K16_", "#define SD_D16_", "#define SD_D24_", "#define SD_E16_", "#define SD_E24_")):
            _, key_name, value = line.split(" ", 2)
            sd_cmd[key_name] = value.strip('"')

    def put_key(p1: int, p2: int, data: str) -> str:
        return f"80D8{p1:02X}{p2:02X}{len(data) // 2:02X}{data}" + "00C0000000"

    for name, tar, script, answer in (
        ("OTA_DOMAIN_PUT_KEY_NEW", "000000", put_key(0x00, 0x81, sd_cmd["PK_ETSI16_DATA"]), "029000" + sd_cmd["PK_ETSI16_RESPONSE"]),
        ("OTA_DOMAIN_PUT_KEY_OWN", "000000", put_key(0x02, 0x01, sd_cmd["PK_ETSI_KIC_DATA"]), "029000" + sd_cmd["PK_ETSI_KIC_RESPONSE"]),
        # LOAD with no INSTALL [for load] before it: '69 85' (CIC v2.1 clause 5.9.2, page 64).
        ("OTA_DOMAIN_COMPACT_LOAD", "000000", "80E8000000", "016985"),
        # SET STATUS of the first supplementary domain of TEST_IMAGE_DOMAINS to LOCKED (GPCS v2.4 Table 11-5, '83'),
        # which a verified checksum lets the MNO-SD do: '90 00'.
        ("OTA_DOMAIN_SET_STATUS", "000000", "80F0408308A000000151000001", "019000"),
        # ES6's first block alone (STORE DATA P1 '10', more to come, SGP.23 v1.16 page 709): the personalization session stays open.
        ("OTA_DOMAIN_ES6_FIRST", "000000", "80E6200016 00 00 10 A0000005591010FFFFFFFF89 00000F00 00 00 00"
                                           "80E210000E BF2A0B 9109 5350204E616D652032", "029000"),
        ("OTA_DOMAIN_COMPACT_CLASS", "000000", "00B0000001", "016E00"),
        ("OTA_DOMAIN_EXPANDED_LOAD", "B20100", "AA0722 05 80E8000000", "AB07800101 23026985"),
        # ES6 UpdateMetadata as SGP.23 v1.16 sends it (page 53): INSTALL [for personalization] of the
        # reserved ISD-P AID (page 844), then one STORE DATA block ('90': the last, block 0) with an
        # UpdateMetadataRequest that sets the serviceProviderName (SGP.22 v2.7 clause 5.4.1). Two
        # commands, the last '90 00'. GET DATA 'E0' (GPCS v2.4 Table 11-28) of TEST_IMAGE_RFM's MNO-SD:
        # a 'C0' per key, its identifier, version, type and length: key set '02' (AES keys '01' and
        # '02'), the image's only set since it lost the DES set '01' (the card takes no DES key).
        ("OTA_DOMAIN_GET_DATA", "000000", "80CA00E000",
         "019000" "E00C" "C00401028810" "C00402028810"),
        ("OTA_DOMAIN_ES6", "000000", "80E6200016 00 00 10 A0000005591010FFFFFFFF89 00000F00 00 00 00"
                                     "80E290000E BF2A0B 9109 5350204E616D652032", "029000"),
    ):
        isd = bytes.fromhex(tar)
        ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x19, 0x22, 0x22, isd, (1).to_bytes(5, "big"), bytes.fromhex(script))
        ack = response_packet(0x19, 0x22, 0x22, isd, (1).to_bytes(5, "big"), 0x00, bytes.fromhex(answer))
        assert len(ack) <= ACK_MAX
        lines.append(f"/* To the MNO-SD at '{tar}': {script.replace(' ', '')}, answered {answer.replace(' ', '')} in the report. */")
        lines.append(f'#define {name}_ENVELOPE "{envelope(deliver_tpdu(ud)).hex().upper()}"')
        lines.append(f'#define {name}_ACK "{ack.hex().upper()}"')
    # The key set '03' PUT KEY made (KIc, KID, DEK of sd_cmd.inc's SD_K16_*, checksums of 8) opens a packet of its own:
    # LOAD, '69 85' (no INSTALL [for load] before it, CIC v2.1 clause 5.9.2), under version '03', counter 1.
    kept = KEYS[3]
    KEYS[3] = (bytes.fromhex(sd_cmd["SD_K16_1"]), bytes.fromhex(sd_cmd["SD_K16_2"]), 8)
    isd = bytes(3)
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x19, 0x32, 0x32, isd, (1).to_bytes(5, "big"), bytes.fromhex("80E8000000"))
    ack = response_packet(0x19, 0x32, 0x32, isd, (1).to_bytes(5, "big"), 0x00, bytes.fromhex("016985"))
    KEYS[3] = kept
    lines.append("/* Under the key set '03' that OTA_DOMAIN_PUT_KEY_NEW made: LOAD, answered '69 85' in the report. */")
    lines.append(f'#define OTA_DOMAIN_NEW_SET_ENVELOPE "{envelope(deliver_tpdu(ud)).hex().upper()}"')
    lines.append(f'#define OTA_DOMAIN_NEW_SET_ACK "{ack.hex().upper()}"')
    # Triple DES key sets through the MNO-SD's receiver. Under version '02' (AES) PUT KEY makes '0A' (two keys)
    # or '0B' (three); a packet under that set (KIc and KID 'A5' or 'B9', TS 102 225 v18.0.0 clauses 5.1.2 and
    # 5.1.3.1) carries TS 103 481 v16.6 Annex C.1's PUT KEY ('82'), deciphered under the set's triple DES Key-DEK
    # in ECB (TS 102 226 v12.0.0 clause 8.2.1.5), which makes '0C' or '0D'; under that one LOAD, '69 85'.
    for size, made, then, kic_made, kic_then in ((16, 0x0A, 0x0C, 0xA5, 0xC5), (24, 0x0B, 0x0D, 0xB9, 0xD9)):
        first = "D16" if size == 16 else "D24"
        second = "E16" if size == 16 else "E24"
        if size == 16:
            steps = (
                (0x22, put_key(0x00, 0x81, sd_cmd["PK_DES16_DATA"]), "029000" + sd_cmd["PK_DES16_RESPONSE"]),
                (kic_made, put_key(0x00, 0x81, sd_cmd["PK_DES82_16_DATA"]), "029000" + sd_cmd["PK_DES82_16_RESPONSE"]),
                (kic_then, "80E8000000", "016985"),
            )
        else:
            # Three keys of 24 do not fit one SM: the Key-DEK '03' alone (P2 '03'), then keys '01' and '02' added under it
            # (P2 '81'; a key added to a set is ciphered under the set's own DEK, core/src/sd_cmd.c dek_version).
            steps = (
                (0x22, put_key(0x00, 0x03, sd_cmd["PK_DES24A_DATA"]), "029000" + sd_cmd["PK_DES24A_RESPONSE"]),
                (0x22, put_key(0x00, 0x81, sd_cmd["PK_DES24B_DATA"]), "029000" + sd_cmd["PK_DES24B_RESPONSE"]),
                (kic_made, put_key(0x00, 0x03, sd_cmd["PK_DES82_24A_DATA"]), "029000" + sd_cmd["PK_DES82_24A_RESPONSE"]),
                (kic_made, put_key(0x00, 0x81, sd_cmd["PK_DES82_24B_DATA"]), "029000" + sd_cmd["PK_DES82_24B_RESPONSE"]),
                (kic_then, "80E8000000", "016985"),
            )
        counters = {}
        KEYS[made] = (bytes.fromhex(sd_cmd[f"SD_{first}_1"]), bytes.fromhex(sd_cmd[f"SD_{first}_2"]), 8)
        KEYS[then] = (bytes.fromhex(sd_cmd[f"SD_{second}_1"]), bytes.fromhex(sd_cmd[f"SD_{second}_2"]), 8)
        TDEA_VERSIONS.update({made, then})
        for n, (k, script, answer) in enumerate(steps):
            # The counter of the ISD's TAR under each key version, one higher at each packet.
            counters[k] = counters.get(k, 0) + 1
            cntr = counters[k].to_bytes(5, "big")
            ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x19, k, k, isd, cntr, bytes.fromhex(script))
            ack = response_packet(0x19, k, k, isd, cntr, 0x00, bytes.fromhex(answer))
            assert len(ack) <= ACK_MAX
            assert len(ud) <= SM_MAX, (size, n, len(ud))
            lines.append(f"/* Triple DES of {size} octets, step {n + 1}: under KIc and KID '{k:02X}', {script}, answered {answer}. */")
            lines.append(f'#define OTA_DOMAIN_DES{size}_{n + 1}_ENVELOPE "{envelope(deliver_tpdu(ud)).hex().upper()}"')
            lines.append(f'#define OTA_DOMAIN_DES{size}_{n + 1}_ACK "{ack.hex().upper()}"')
        TDEA_VERSIONS.difference_update({made, then})
        del KEYS[made], KEYS[then]
    # A233: PUSH (TS 102 226 v19 clause 9, Table 9.1) in packets to the MNO-SD of TEST_IMAGE_RFM, key version 2,
    # counter 1, SPI1 '16'. TS 103 481 v16.6 6.6.2.3: PUSH '01' (a BIP channel; its data with the Network Access
    # Name's tag '47' the printed data lacks, tests/test_bip_channels.c) and PUSH '02' (a CAT_TP link) in one
    # script, the PoR required. The answer waits for the link's OPEN (clause 9.1.2), then goes by SMS-SUBMIT (TS
    # 31.116 v19 clause 7.1): SPI2 '39' nothing in the RP-ACK, SPI2 '19' '0B' there. '01' alone refused by the
    # terminal (its general result '3A 01'): '6F 00' and the Result TLV (clause 9.2.1). At the Multiplexing
    # Application's TAR 'B2 02 00' (TS 101 220 v19 Table D.1) with a terminal that offers no OPEN CHANNEL, the
    # answer is final at once: '6F 00' with '03 01 30', in the RP-ACK; any other command there '6D 00'.
    push1 = "80EC010125" "350702000003000002" "3C03011F40" "39020578" "470A0947534D416555494343" "3E05217F000001"
    push2 = "80EC0102053C03010202"
    assert len(bytes.fromhex(push1)) == 5 + 0x25

    def c_apdus(*apdus: str) -> str:
        body = "".join(f"22{len(bytes.fromhex(a)):02X}{a}" for a in apdus)
        return f"AA{len(bytes.fromhex(body)):02X}{body}"

    lines.append("/* A233: PUSH in packets to the MNO-SD and the Multiplexing Application, the PoR after the agent's answer. */")
    # A PUSH with no PoR asked (SPI2 '00'): its answer is taken all the same, and a next PUSH (counter 2) finds the agent free.
    for name, tar, spi2, count, script, answer, later in (
        ("OTA_PUSH_6623_SUBMIT", "000000", 0x39, 1, push1 + push2, "", "029000"),
        ("OTA_PUSH_6623_REPORT", "000000", 0x19, 1, push1 + push2, "0B", "029000"),
        ("OTA_PUSH_EXPANDED", "B20100", 0x39, 1, c_apdus(push1, push2), "", "AB07800102 23029000"),
        ("OTA_PUSH_FAILED", "000000", 0x39, 1, push1, "", "016F00 03023A01"),
        ("OTA_PUSH_EXPANDED_FAILED", "B20100", 0x39, 1, c_apdus(push1), "", "AB0B800101 2306 03023A01 6F00"),
        ("OTA_PUSH_MUX_NO_BIP", "B20200", 0x19, 1, push1, "00", "016F00 030130"),
        ("OTA_PUSH_MUX_OTHER", "B20200", 0x19, 1, "80CA00E000", "00", "016D00"),
        # PUSH '03' (clause 9.2.3: "sent to the Multiplexing application identified by its TAR"): a TCP connection to
        # 192.0.2.1 (RFC 5737) port 8000, no Network Access Name; '90 00' by SMS-SUBMIT once OPEN CHANNEL succeeded.
        ("OTA_PUSH_MUX_TCP", "B20200", 0x39, 1, "80EC010315" "350702000003000002" "3C03021F40" "3E0521C0000201", "", "019000"),
        ("OTA_PUSH_NO_POR", "000000", 0x00, 1, push1, "none", ""),
        ("OTA_PUSH_AFTER", "000000", 0x39, 2, push1, "", "016F00 03023A01"),
        # Seven GET DATA 'E0' with Le before the PUSH (one SM): more additional response data (136) than a waiting PoR keeps (128).
        ("OTA_PUSH_LONG", "B20100", 0x39, 1, c_apdus(*(["80CA00E000"] * 7), push1), "none", ""),
    ):
        isd = bytes.fromhex(tar)
        cntr = count.to_bytes(5, "big")
        ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, spi2, 0x22, 0x22, isd, cntr, bytes.fromhex(script))
        apdu = envelope(deliver_tpdu(ud))
        lines.append(f'#define {name}_ENVELOPE "{apdu.hex().upper()}"')
        if answer == "none":
            continue
        por = response_packet(spi2, 0x22, 0x22, isd, cntr, 0x00, bytes.fromhex(later))
        if answer == "00":
            lines.append(f'#define {name}_ACK "{por.hex().upper()}"')
            continue
        if answer == "0B":
            brief = response_packet(spi2, 0x22, 0x22, isd, cntr, 0x0B, b"")
            lines.append(f'#define {name}_ACK "{brief.hex().upper()}"')
        oa, pid, dcs, address = tpdu_fields(apdu)
        assert len(submit_uds(por, 1)) == 1
        lines.append(f'#define {name}_SMS "{send_short_message(1, por, address=address, oa=oa, pid=pid, dcs=dcs).hex().upper()}"')
    # Row A189: TS 103 481 v16.6 clause 6.6.2.3 step 1 with the SPI it prints, '02 21' (a cryptographic checksum,
    # no ciphering, no counter; the PoR required, without security, by SMS-SUBMIT), the script corrected as above. Under
    # the AES key version 2 it breaks TS 102 225 v19 clause 5.1.3.1 ("AES shall be used together with counter settings
    # ... 10 or 11"): the card discards it unanswered. (Under a triple DES key set the clause allows it; UD-11 refuses it.)
    isd = bytes.fromhex("000000")
    cntr = (1).to_bytes(5, "big")
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x02, 0x21, 0x22, 0x22, isd, cntr, bytes.fromhex(push1 + push2))
    apdu = envelope(deliver_tpdu(ud))
    lines.append("/* Row A189: TS 103 481 v16.6 6.6.2.3 at the SPI it prints, '02 21': AES without a counter, discarded. */")
    lines.append(f'#define OTA_PUSH_6623_SPEC_ENVELOPE "{apdu.hex().upper()}"')
    # The same update over USSD, to the RFM instance 'B0 01 20' with key version 2, SPI '16 19' (PoR
    # with a CC, ciphered, in the envelope's response), counter 1; the UICC response is the PFI '01' and
    # the Response Packet, whose additional data is the compact format's count and status ('02 90 00').
    script = bytes.fromhex("00A4000C022F05 00D6000002 7A7A")
    packet = ussd_command_packet(0x16, 0x19, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), script)
    lines.append("/* Over USSD (TS 31.115 v19 clause 6): the update of EF PL with a PoR in the response, and the UICC response. */")
    lines.append(f'#define OTA_USSD_ENVELOPE "{ussd_envelope(bytes([0x01]) + packet).hex().upper()}"')
    por = bytes([0x01]) + ussd_response_packet(0x19, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), 0x00, bytes.fromhex("029000"))
    lines.append(f'#define OTA_USSD_RESPONSE "{por.hex().upper()}"')
    # The same packet with its checksum over CPL alone (as SMS has it): the card does not open it, and answers nothing.
    bad = bytearray(packet)
    # A CCF of total 0 (TS 31.115 v19 Annex A: "the whole USSD message
    # shall be ignored"); a CCF of total 1 is a whole message and taken.
    lines.append(f'#define OTA_USSD_ENVELOPE_PFI_CCF "{ussd_envelope(bytes([0x05, 0x01, 0x00, 0x01]) + packet).hex().upper()}"')
    lines.append(f'#define OTA_USSD_ENVELOPE_OTHER_DCS "{ussd_envelope(bytes([0x01]) + packet, dcs=0x0F).hex().upper()}"')
    sms_sum = bytes([0x03]) + command_packet(0x16, 0x19, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), script)
    lines.append(f'#define OTA_USSD_ENVELOPE_SMS_CHECKSUM "{ussd_envelope(bytes([0x01]) + sms_sum).hex().upper()}"')
    del bad
    # Over SMS-CB (TS 31.115 v19 clause 5): the update of EF PL to '7B 7B' in one page (SPI '16 00', counter 2), and in
    # two pages (counter 3, the script led by SELECTs of the MF so that it takes more than one page); no response.
    one = command_packet(0x16, 0x00, 0x22, 0x22, TAR, (2).to_bytes(5, "big"), bytes.fromhex("00A4000C022F05 00D6000002 7B7B"))
    pages = cb_envelopes(one)
    assert len(pages) == 1
    lines.append("/* Over SMS-CB: EF PL to '7B 7B' in one CBS page (counter 2), and to '7C 7C' in two (counter 3). */")
    lines.append(f'#define OTA_CB_ENVELOPE "{pages[0].hex().upper()}"')
    two = command_packet(0x16, 0x00, 0x22, 0x22, TAR, (3).to_bytes(5, "big"),
                         bytes.fromhex("00A4000C023F00" * 10 + "00A4000C022F05 00D6000002 7C7C"))
    pages = cb_envelopes(two, sn=0x0020)
    assert len(pages) == 2
    lines.append(f'#define OTA_CB_ENVELOPE_PAGE_1 "{pages[0].hex().upper()}"')
    lines.append(f'#define OTA_CB_ENVELOPE_PAGE_2 "{pages[1].hex().upper()}"')
    lines.append(f'#define OTA_CB_ENVELOPE_OTHER_MID "{cb_envelopes(one, mid=0x1000)[0].hex().upper()}"')
    # TS 102 225 v19 clause 7 (TCP/IP): the generic form to 'B0 01 20' with key version 2, SPI '16 19', compact scripts of n
    # SELECTs of the MF whose CPL is 0x7F, 0x80 and past 0x100 (one, two and three octets of BER-TV), counters 4 to 6; the
    # Response Packet, RPI '02', with the count and '90 00'. And one whose CC fails: nothing (rule 4, second option).
    lines.append("/* X(name, command packet, response packet) of TS 102 225 v19 clause 7: CPL of one, two and three octets. */")
    lines.append("#define OTA_TCP_ROWS(X) \\")
    rows = []
    for name, spi1, spi2, cntr, fits in (("cpl_7f", 0x12, 0x09, 4, lambda c: c <= 0x7F), ("cpl_80", 0x12, 0x09, 5, lambda c: c >= 0x80),
                                         ("cpl_100", 0x16, 0x19, 6, lambda c: c >= 0x100)):
        chosen = None
        for n in range(1, 60):
            script = bytes.fromhex("00A4000C023F00") * n
            pkt = generic_command_packet(spi1, spi2, 0x22, 0x22, TAR, cntr.to_bytes(5, "big"), script)
            got_cpl = int.from_bytes(pkt[2:4], "big") if pkt[1] == 0x82 else (pkt[2] if pkt[1] == 0x81 else pkt[1])
            if fits(got_cpl):
                chosen = (n, pkt)
                if name != "cpl_7f":
                    break
            elif name == "cpl_7f":
                break
        n, pkt = chosen
        rsp = generic_response_packet(spi2, 0x22, 0x22, TAR, cntr.to_bytes(5, "big"), 0x00, bytes([n, 0x90, 0x00]))
        rows.append(f'    X({name}, "{pkt.hex().upper()}", "{rsp.hex().upper()}")')
    lines.append(" \\\n".join(rows))
    # Responses whose RPL takes two and three octets (BER-TV, TS 102 225 v19 clause 7): the USIM's RFM instance at
    # 'B0 01 40' reads 144 and 320 octets of EF '4F01' under DF '5FD0' of tests/support.c's TEST_IMAGE_SUCI ('A0020000',
    # the rest 'FF'); the compact answer is the count, the status word and the data (TS 102 226 v19 clause 5.1.2).
    lines.append("#define OTA_TCP_LONG_ROWS(X) \\")
    content = bytes.fromhex("A0020000") + b"\xFF" * 316
    rows = []
    for name, spi1, spi2, cntr, le, data in (("rpl_81", 0x12, 0x09, 1, 0x90, content[:0x90]), ("rpl_82", 0x16, 0x19, 2, 0x00, content)):
        script = bytes.fromhex("00A4000C025FD0" "00A4000C024F01" "00B00000") + bytes([le])
        usim_tar = bytes.fromhex("B00140")
        pkt = generic_command_packet(spi1, spi2, 0x22, 0x22, usim_tar, cntr.to_bytes(5, "big"), script)
        rsp = generic_response_packet(spi2, 0x22, 0x22, usim_tar, cntr.to_bytes(5, "big"), 0x00, bytes([3, 0x90, 0x00]) + data)
        assert rsp[1] == (0x81 if name == "rpl_81" else 0x82)
        rows.append(f'    X({name}, "{pkt.hex().upper()}", "{rsp.hex().upper()}")')
    lines.append(" \\\n".join(rows))
    bad = bytearray(generic_command_packet(0x16, 0x19, 0x22, 0x22, TAR, (7).to_bytes(5, "big"), bytes.fromhex("00A4000C023F00")))
    bad[-1] ^= 0x01
    lines.append(f'#define OTA_TCP_BAD_CC "{bytes(bad).hex().upper()}"')
    # The runtime's own tests, with its watching test applets on the card: a Command Packet to the TAR '4B 35 35' of an
    # installed TarApplet, under the MNO-SD's key version 2 (its associated domain): SPI '16 01' (CC, ciphered, a
    # counter higher than the card's, the PoR in the acknowledgement without security), counter 1, 18 octets of secured
    # data so that no padding follows; the applet posts 'A1', their length and their first octet, the PoR's data.
    watch_tar = bytes.fromhex("4B3535")
    secured = bytes.fromhex("C0") + bytes(range(1, 18))
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x01, 0x22, 0x22, watch_tar, (1).to_bytes(5, "big"), secured)
    lines.append("/* Counter 1 to an installed applet's TAR '4B 35 35' (key version 2, PoR in the acknowledgement). */")
    lines.append(f'#define OTA_APPLET_TAR_ENVELOPE "{envelope(deliver_tpdu(ud)).hex().upper()}"')
    por = response_packet(0x01, 0x22, 0x22, watch_tar, (1).to_bytes(5, "big"), 0x00, tar_post(0xA1, secured, applet_view(0x16, 0x01, 0x22, 0x22, watch_tar, (1).to_bytes(5, "big"), secured)))
    lines.append("/* Its Response Packet, the applet's post 'A1', the length (two octets), the first and last octets. */")
    lines.append(f'#define OTA_APPLET_TAR_POR "{por.hex().upper()}"')
    # Two RFM command strings for EVENT_REMOTE_FILE_UPDATE (TS 102 241 v18.1 clause 6.2), no PoR, counter 1 each. To 'B0 01 20':
    # EF PL updated, EFLF4R4b '6FFC' of DFTEST record 1 twice, EFTARU '6F03' updated and then deleted in the same string.
    script = bytes.fromhex("00A4000C022F05 00D6000002 7A7A 00A4000C027F4A 00A4000C026FFC 00DC010404 AABBCCDD 00DC010404 11223344"
                           "00A4000C026F03 00D6000001 55 00E40000026F03")
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x00, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), script)
    lines.append("/* To 'B0 01 20', no PoR, counter 1: EF PL, EFLF4R4b record 1 twice, EFTARU updated and deleted. */")
    lines.append(f'#define OTA_RFM_WATCH_ENVELOPE "{envelope(deliver_tpdu(ud)).hex().upper()}"')
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x00, 0x22, 0x22, bytes.fromhex("B00140"), (1).to_bytes(5, "big"),
                                                    bytes.fromhex("00A4000C026FE0 00D6000002 BEEF"))
    lines.append("/* To the USIM's 'B0 01 40', no PoR, counter 1: '6FE0' of the USIM updated. */")
    lines.append(f'#define OTA_RFM_WATCH_USIM_ENVELOPE "{envelope(deliver_tpdu(ud)).hex().upper()}"')
    k53_vectors(lines)
    lines.append("")
    return "\n".join(lines)


# ---- The runtime's own tests: the formatted and linked messages of TS 31.130 v19.2.0 clause 6.2 to the applets of the
# runtime's watching test applets, the lists they are given built here a second time from the clause (TS 102 223 v18.3
# clause 8: Device identities '82', Address '86', SMS TPDU '8B', Cell Broadcast page '8C', USSD string '8A', AID 'AF'). ----
WATCH_TAR = bytes.fromhex("4B3535")
EF_SMS_RP_OA = bytes.fromhex("912143")


def ctlv(tag: int, value: bytes) -> bytes:
    """A COMPREHENSION-TLV, its length in one to three octets (TS 101 220 v19 Table 7.6)."""
    n = len(value)
    head = bytes([n]) if n < 0x80 else (bytes([0x81, n]) if n <= 0xFF else bytes([0x82]) + n.to_bytes(2, "big"))
    return bytes([tag]) + head + value


def applet_view(spi1: int, spi2: int, kic: int, kid: int, tar: bytes, cntr: bytes, message: bytes, *, ussd: bool = False) -> bytes:
    """The Command Packet as the applet of its TAR reads it, deciphered (clause 6.2): CPL, CHL, SPI, KIc, KID, TAR, CNTR, a
    PCNTR of 0 with the padding taken off, the RC/CC/DS the packet came with (computed over its padding), the data."""
    kind = spi1 & 0x03
    length = checksum_length(kind, kid)
    pad = (-(5 + 1 + length + len(message))) % block(kic) if spi1 & 0x04 else 0
    secured = message + bytes(pad)
    chl = 13 + length
    head = (1 + chl + len(secured)).to_bytes(2, "big") + bytes([chl, spi1, spi2, kic, kid]) + tar
    cc = checksum(kind, kid, (b"\x03" if ussd else b"") + head + cntr + bytes([pad]) + secured, length) if kind else b""
    return (1 + chl + len(message)).to_bytes(2, "big") + bytes([chl, spi1, spi2, kic, kid]) + tar + cntr + b"\x00" + cc + message


def tar_post(marker: int, secured: bytes, view: bytes | None = None) -> bytes:
    """TarApplet's post: 'A1' (SMS-PP) or 'A2' (USSD), the Secured Data's length in two octets, its first and last octets;
    over SMS-PP the TP-UDL of the packet as the applet reads it (`view`): '02 70 00' and the packet, 'FF' past 255."""
    udl = b"" if view is None else bytes([min(3 + len(view), 0xFF)])
    return bytes([marker]) + len(secured).to_bytes(2, "big") + secured[:1] + secured[-1:] + udl


def tar_display(event: int, tag: int, items: bytes, secured: bytes) -> bytes:
    """TarApplet's DISPLAY TEXT for EVENT_FORMATTED_SMS_PP_UPD and _SMS_CB: event, tag, the list's length and the Secured
    Data's, its first and last octets, the list as far as 200 octets go."""
    head = bytes([event, tag]) + len(items).to_bytes(2, "big") + len(secured).to_bytes(2, "big") + secured[:1] + secured[-1:]
    return head + items[:200 - len(head)]


def sms_list(view: bytes, *, devices: bytes = bytes([0x83, 0x81]), address: bytes = SC, first: int = 0x40, dcs: int = 0xF6) -> bytes:
    """The list of an SMS-PP's applet: Device identities, Address, the SMS-DELIVER of the last SM
    with the whole packet, TP-UDHI set and TP-UDL on one octet ('FF' past 255), the UDH '02 70 00'."""
    ud = bytes([0x02, 0x70, 0x00]) + view
    tpdu = bytes([first | 0x40]) + OA + bytes([0x7F, dcs]) + SCTS + bytes([min(len(ud), 0xFF)]) + ud
    return bytes([0x82, 0x02]) + devices + ctlv(0x86, address) + ctlv(0x8B, tpdu)


def record_apdu(number: int, tpdu: bytes, *, status: int = 0x03) -> bytes:
    """UPDATE RECORD (absolute) of EF SMS record `number` (176 octets, TS 31.102 v19.5 clause 4.2.25): the status, the RP-OA
    of TS 24.011 (its length octet first), the SMS TPDU, 'FF' to the end."""
    record = bytes([status, len(EF_SMS_RP_OA)]) + EF_SMS_RP_OA + tpdu
    assert len(record) <= 176
    return bytes([0x00, 0xDC, number, 0x04, 0xB0]) + record + b"\xFF" * (176 - len(record))


def k53_vectors(lines: list[str]) -> None:
    def put(name: str, value: bytes, comment: str | None = None) -> None:
        if comment:
            lines.append(f"/* {comment[0].upper()}{comment[1:]} */")
        lines.append(f'#define {name} "{value.hex().upper()}"')

    def tar_sms(cntr: int, secured: bytes, spi2: int = 0x01) -> bytes:
        ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, spi2, 0x22, 0x22, WATCH_TAR, cntr.to_bytes(5, "big"), secured)
        return envelope(deliver_tpdu(ud))

    def tar_view(cntr: int, secured: bytes) -> bytes:
        return applet_view(0x16, 0x01, 0x22, 0x22, WATCH_TAR, cntr.to_bytes(5, "big"), secured)

    def tar_por(cntr: int, data: bytes) -> bytes:
        return response_packet(0x01, 0x22, 0x22, WATCH_TAR, cntr.to_bytes(5, "big"), 0x00, data)

    body = bytes(range(1, 18))
    # TS 31.130 v19.2.0 clause 6.1.1 and TS 102 241 v18.1 clause 6.1.1 (A157): '6F 42' passed on (counter 1), REPLY_BUSY
    # passed on with the counter given back (counter 2, then the same counter taken), an ArithmeticException not (counter 3).
    put("K53_TAR_6F", tar_sms(1, b"\x6F" + body), "counter 1, the applet throws the exception with reason code '6F 42'.")
    put("K53_TAR_6F_AGAIN", tar_sms(1, b"\xC1" + body), "counter 1 again: '6F 42' kept the counter.")
    put("K53_TAR_6F_AGAIN_POR", response_packet(0x01, 0x22, 0x22, WATCH_TAR, (1).to_bytes(5, "big"), 0x02, b""))
    put("K53_TAR_BUSY", tar_sms(2, b"\x93" + body), "counter 2, the applet replies busy.")
    put("K53_TAR_AGAIN", tar_sms(2, b"\xC0" + body), "counter 2 again, taken: the busy one left the counter as it was.")
    put("K53_TAR_AGAIN_POR", tar_por(2, tar_post(0xA1, b"\xC0" + body, tar_view(2, b"\xC0" + body))))
    put("K53_TAR_ARITH", tar_sms(3, b"\xAE" + body), "counter 3, the applet throws an ArithmeticException: not passed on.")
    put("K53_TAR_ARITH_POR", tar_por(3, b""))
    # A concatenated Command Packet to the TAR whose SMS TPDU is past 255 octets (counter 4, three SMs).
    long = bytes([0x5A]) + bytes((7 * i + 3) & 0xFF for i in range(1, 300))
    packet = command_packet(0x16, 0x01, 0x22, 0x22, WATCH_TAR, (4).to_bytes(5, "big"), long)
    parts = concatenated(packet, 0x35)
    assert len(parts) == 3
    lines.append("/* Counter 4, 300 octets of secured data in three SMs: an SMS TPDU of more than 255 octets for the applet. */")
    lines.append("#define K53_TAR_LONG(X) \\")
    lines.append(" \\\n".join(f'    X("{e.hex().upper()}")' for e in parts))
    view = applet_view(0x16, 0x01, 0x22, 0x22, WATCH_TAR, (4).to_bytes(5, "big"), long)
    assert len(sms_list(view)) > 255 + 20
    assert 3 + len(view) > 0xFF
    put("K53_TAR_LONG_POR", tar_por(4, tar_post(0xA1, long, view)))
    # USSD (A210): one USSD String to the TAR (counter 5), then a Command Packet over two concatenated USSD Messages (counter
    # 6, the CCF '05' reference, total 2), the PoR of each in the UICC response with the applet's post 'A2'.
    one = b"\x51" + bytes(range(2, 19))
    pkt = ussd_command_packet(0x16, 0x01, 0x22, 0x22, WATCH_TAR, (5).to_bytes(5, "big"), one)
    put("K53_USSD_ONE", ussd_envelope(bytes([0x01]) + pkt), "a USSD String to the applet's TAR, counter 5.")
    put("K53_USSD_ONE_POR", bytes([0x01]) + ussd_response_packet(0x01, 0x22, 0x22, WATCH_TAR, (5).to_bytes(5, "big"), 0x00, tar_post(0xA2, one)))
    two = b"\x52" + bytes((5 * i + 1) & 0xFF for i in range(1, 250))
    pkt = ussd_command_packet(0x16, 0x01, 0x22, 0x22, WATCH_TAR, (6).to_bytes(5, "big"), two)
    assert pkt[0] == 0x03
    first, rest = pkt[:156], pkt[156:]
    assert 0 < len(rest) <= 156
    put("K53_USSD_CAT_1", ussd_envelope(bytes([0x05, 0x05, 0x02, 0x01]) + first), "two concatenated USSD Messages, counter 6.")
    put("K53_USSD_CAT_2", ussd_envelope(bytes([0x05, 0x05, 0x02, 0x02]) + rest))
    put("K53_USSD_CAT_POR", bytes([0x01]) + ussd_response_packet(0x01, 0x22, 0x22, WATCH_TAR, (6).to_bytes(5, "big"), 0x00, tar_post(0xA2, two)))
    # Five USSD Messages whose whole passes the slot's 670 octets (core/src/ota.c take_segment): none is processed (counter 7).
    big = ussd_command_packet(0x16, 0x01, 0x22, 0x22, WATCH_TAR, (7).to_bytes(5, "big"), b"\x53" + bytes(735))
    chunks = [big[at:at + 156] for at in range(0, len(big), 156)]
    assert len(chunks) == 5 and len(big) - 1 > 670, len(big)
    lines.append("/* A Command Packet over five USSD Messages, past the slot's room. */")
    lines.append("#define K53_USSD_BIG(X) \\")
    lines.append(" \\\n".join(f'    X("{ussd_envelope(bytes([0x05, 0x07, 0x05, n + 1]) + c).hex().upper()}")' for n, c in enumerate(chunks)))
    # A CCF of total 1 and sequence 2 (Annex A: past the total, ignored), counter 8; then the applet's '6F 42' over USSD (not
    # passed on: clause 6.1.1 names EVENT_FORMATTED_SMS_PP_ENV alone; counter 9) and its '93 00' (Table 2: REPLY_BUSY
    # allowed for EVENT_FORMATTED_USSD; counter 10, then the same counter taken).
    one8 = ussd_command_packet(0x16, 0x01, 0x22, 0x22, WATCH_TAR, (8).to_bytes(5, "big"), b"\x54" + bytes(8))
    put("K53_USSD_SEQ_2_OF_1", ussd_envelope(bytes([0x05, 0x08, 0x01, 0x02]) + one8), "a CCF of total 1, sequence 2: ignored.")
    six = b"\x6F" + bytes(range(9))
    put("K53_USSD_6F", ussd_envelope(bytes([0x01]) + ussd_command_packet(0x16, 0x01, 0x22, 0x22, WATCH_TAR, (9).to_bytes(5, "big"), six)),
        "over USSD the applet's '6F 42' is not passed on (counter 9), its '93 00' is (counter 10).")
    put("K53_USSD_6F_POR", bytes([0x01]) + ussd_response_packet(0x01, 0x22, 0x22, WATCH_TAR, (9).to_bytes(5, "big"), 0x00, b""))
    busy = b"\x93" + bytes(range(9))
    put("K53_USSD_BUSY", ussd_envelope(bytes([0x01]) + ussd_command_packet(0x16, 0x01, 0x22, 0x22, WATCH_TAR, (10).to_bytes(5, "big"), busy)))
    again = b"\x55" + bytes(range(9))
    put("K53_USSD_AGAIN", ussd_envelope(bytes([0x01]) + ussd_command_packet(0x16, 0x01, 0x22, 0x22, WATCH_TAR, (10).to_bytes(5, "big"), again)))
    put("K53_USSD_AGAIN_POR", bytes([0x01]) + ussd_response_packet(0x01, 0x22, 0x22, WATCH_TAR, (10).to_bytes(5, "big"), 0x00, tar_post(0xA2, again)))
    # '93 00' to the last of two concatenated USSD Messages (counter 11, the CCF '09' reference): the first stays in the slot,
    # the terminal's retry of the last alone is the whole packet again (busy again); then counter 11 is still taken.
    busy2 = b"\x93" + bytes((11 * i + 5) & 0xFF for i in range(1, 200))
    pkt = ussd_command_packet(0x16, 0x01, 0x22, 0x22, WATCH_TAR, (11).to_bytes(5, "big"), busy2)
    assert 156 < len(pkt) <= 2 * 156
    put("K53_USSD_CAT_BUSY_1", ussd_envelope(bytes([0x05, 0x09, 0x02, 0x01]) + pkt[:156]), "counter 11 over two USSD Messages, busy.")
    put("K53_USSD_CAT_BUSY_2", ussd_envelope(bytes([0x05, 0x09, 0x02, 0x02]) + pkt[156:]))
    after = b"\x56" + bytes(range(9))
    put("K53_USSD_AFTER", ussd_envelope(bytes([0x01]) + ussd_command_packet(0x16, 0x01, 0x22, 0x22, WATCH_TAR, (11).to_bytes(5, "big"), after)))
    put("K53_USSD_AFTER_POR", bytes([0x01]) + ussd_response_packet(0x01, 0x22, 0x22, WATCH_TAR, (11).to_bytes(5, "big"), 0x00, tar_post(0xA2, after)))
    # Annex A: a total of 0, a sequence of 0 or past the total: the whole USSD Message ignored.
    put("K53_USSD_TOTAL_0", ussd_envelope(bytes([0x05, 0x06, 0x00, 0x01]) + first), "a CCF of total 0, sequence 0, past the total.")
    put("K53_USSD_SEQ_0", ussd_envelope(bytes([0x05, 0x06, 0x02, 0x00]) + first))
    put("K53_USSD_SEQ_3", ussd_envelope(bytes([0x05, 0x06, 0x02, 0x03]) + first))
    # Cell Broadcast (A237): a Command Packet to the TAR over two pages of MID '1080' (counter 7, no PoR); TarApplet shows it.
    cbm = b"\x63" + bytes((3 * i) & 0xFF for i in range(1, 120))
    packet = command_packet(0x16, 0x00, 0x22, 0x22, WATCH_TAR, (7).to_bytes(5, "big"), cbm)
    pages = cb_envelopes(packet, sn=0x0030)
    assert len(pages) == 2
    put("K53_CB_TAR_1", pages[0], "a Command Packet to the TAR over two Cell Broadcast pages, counter 7.")
    put("K53_CB_TAR_2", pages[1])
    view = applet_view(0x16, 0x00, 0x22, 0x22, WATCH_TAR, (7).to_bytes(5, "big"), cbm)
    header = pages[1][5 + 2 + 6:5 + 2 + 6 + 6]
    items = bytes([0x82, 0x02, 0x83, 0x81]) + ctlv(0x8C, header + view)
    put("K53_CB_TAR_SHOWN", tar_display(24, 0xD2, items, cbm), "what TarApplet shows: EVENT_FORMATTED_SMS_CB.")
    # Unformatted pages (A237): two pages of MID '1000' linked by serial number and MID for ControlApplet.
    raw = bytes((11 * i + 5) & 0xFF for i in range(164))
    unf = []
    for n in (1, 2):
        page = (0x0040).to_bytes(2, "big") + (0x1000).to_bytes(2, "big") + bytes([0x11, (n << 4) | 2]) + raw[(n - 1) * 82:n * 82]
        objects = bytes([0x82, 0x02, 0x83, 0x81, 0x8C, 0x58]) + page
        unf.append(bytes([0x80, 0xC2, 0x00, 0x00, len(objects) + 2, 0xD2, len(objects)]) + objects)
    put("K53_CB_UNF_1", unf[1], "an unformatted message of two pages (MID '1000'), the second page first.")
    put("K53_CB_UNF_2", unf[0])
    items = bytes([0x82, 0x02, 0x83, 0x81]) + ctlv(0x8C, unf[0][5 + 2 + 6:5 + 2 + 6 + 6] + raw)
    # A page numbered past its total (TS 23.041 v19.4 clause 9.4.1.2.4): no page of several, given to the applets as it is.
    page = (0x0041).to_bytes(2, "big") + (0x1000).to_bytes(2, "big") + bytes([0x11, (3 << 4) | 2]) + raw[:82]
    objects = bytes([0x82, 0x02, 0x83, 0x81, 0x8C, 0x58]) + page
    put("K53_CB_UNF_PAST", bytes([0x80, 0xC2, 0x00, 0x00, len(objects) + 2, 0xD2, len(objects)]) + objects,
        "page 3 of 2: given to ControlApplet alone, unlinked.")
    put("K53_CB_UNF_PAST_SHOWN", bytes([0x06, 0xD2, len(objects)]) + objects)
    put("K53_CB_UNF_SHOWN", bytes([0x06, 0xD2, len(items) & 0xFF]) + items, "what ControlApplet shows (the last page's header).")
    # Unformatted concatenated SMS-PP (8-bit, then UCS2) for ControlApplet's EVENT_UNFORMATTED_SMS_PP_ENV.
    for name, dcs, ref in (("K53_UNF_8BIT", 0xF6, 0x41), ("K53_UNF_UCS2", 0x1A, 0x42)):
        data = bytes((13 * i + ref) & 0xFF for i in range(200))
        segs = [data[:134], data[134:]]
        env = [envelope(deliver_tpdu(bytes([5, 0x00, 0x03, ref, 2, n + 1]) + seg, dcs=dcs)) for n, seg in enumerate(segs)]
        lines.append(f"/* An unformatted message of two SMs, DCS '{dcs:02X}', linked for ControlApplet. */")
        put(name + "_1", env[0])
        put(name + "_2", env[1])
        tpdu = bytes([0x00]) + OA + bytes([0x7F, dcs]) + SCTS + bytes([len(data)]) + data
        items = bytes([0x82, 0x02, 0x83, 0x81]) + ctlv(0x86, SC) + ctlv(0x8B, tpdu)
        put(name + "_POSTED", bytes([0xB2]) + len(items).to_bytes(2, "big") + len(data).to_bytes(2, "big") + data[:1] + data[-1:] + bytes([len(data)]))
    # EF SMS (A235): a formatted message stored by UPDATE RECORD (counter 8, record 1); the same again (refused, the counter
    # has moved); a Command Packet to the RFM TAR 'B0 01 20' stored (not run: the stored message is the applet's alone);
    # one over two records (counter 9, records 1 and 2); an unformatted one over two records for ControlApplet.
    upd = b"\x77" + bytes((9 * i + 2) & 0xFF for i in range(1, 40))
    # Its SPI2 asks for a Proof of Receipt always ('01'): none is sent for a stored message.
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x01, 0x22, 0x22, WATCH_TAR, (8).to_bytes(5, "big"), upd)
    put("K53_UPD_ONE", record_apdu(1, deliver_tpdu(ud)), "a Command Packet to the TAR stored in EF SMS record 1, counter 8.")
    view = applet_view(0x16, 0x01, 0x22, 0x22, WATCH_TAR, (8).to_bytes(5, "big"), upd)
    items = sms_list(view, devices=bytes([0x01, 0x03]), address=EF_SMS_RP_OA)
    put("K53_UPD_ONE_SHOWN", tar_display(3, 0xD1, items, upd), "what TarApplet shows: EVENT_FORMATTED_SMS_PP_UPD.")
    script = bytes.fromhex("00A4000C022F05 00D6000002 5E5E")
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x00, 0x22, 0x22, TAR, (1).to_bytes(5, "big"), script)
    put("K53_UPD_RFM", record_apdu(2, deliver_tpdu(ud)), "an RFM command string to 'B0 01 20' stored in record 2: not run.")
    upd2 = b"\x78" + bytes((5 * i + 9) & 0xFF for i in range(1, 160))
    packet = command_packet(0x16, 0x00, 0x22, 0x22, WATCH_TAR, (9).to_bytes(5, "big"), upd2)
    cut = 132
    seg1 = bytes([7, 0x00, 0x03, 0x2A, 2, 1, 0x70, 0x00]) + packet[:cut]
    seg2 = bytes([5, 0x00, 0x03, 0x2A, 2, 2]) + packet[cut:]
    put("K53_UPD_CAT_1", record_apdu(1, deliver_tpdu(seg1)), "a Command Packet over records 1 and 2, counter 9.")
    put("K53_UPD_CAT_2", record_apdu(2, deliver_tpdu(seg2)))
    view = applet_view(0x16, 0x00, 0x22, 0x22, WATCH_TAR, (9).to_bytes(5, "big"), upd2)
    items = sms_list(view, devices=bytes([0x02, 0x03]), address=EF_SMS_RP_OA)
    put("K53_UPD_CAT_SHOWN", tar_display(3, 0xD1, items, upd2), "what TarApplet shows: the last record's number and status.")
    nxt = b"\x79" + bytes(range(30, 50))
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x00, 0x22, 0x22, WATCH_TAR, (10).to_bytes(5, "big"), nxt)
    put("K53_UPD_NEXT", record_apdu(1, deliver_tpdu(ud)), "counter 10 in record 1: taken after any cut.")
    # A stored packet to which TarApplet replies busy, counter 10 (TS 31.130 v19.2.0 Table 2:
    # EVENT_FORMATTED_SMS_PP_UPD passes no REPLY_BUSY, so it is a plain return and the counter
    # is written); then K53_UPD_NEXT, the same counter, refused; then counter 11, taken.
    busy = b"\x93" + bytes(range(50, 70))
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x00, 0x22, 0x22, WATCH_TAR, (10).to_bytes(5, "big"), busy)
    put("K53_UPD_BUSY", record_apdu(1, deliver_tpdu(ud)), "counter 10 in record 1, the applet replies busy: no status passed on.")
    after = b"\x7A" + bytes(range(70, 90))
    ud = bytes([0x02, 0x70, 0x00]) + command_packet(0x16, 0x00, 0x22, 0x22, WATCH_TAR, (11).to_bytes(5, "big"), after)
    put("K53_UPD_AFTER_BUSY", record_apdu(1, deliver_tpdu(ud)), "counter 11 in record 1: taken.")
    data = bytes((17 * i + 4) & 0xFF for i in range(60))
    segs = [data[:35], data[35:]]
    put("K53_UPD_UNF_1", record_apdu(1, deliver_tpdu(bytes([5, 0x00, 0x03, 0x2B, 2, 1]) + segs[0])),
        "an unformatted message over records 1 and 2 for ControlApplet.")
    put("K53_UPD_UNF_2", record_apdu(2, deliver_tpdu(bytes([5, 0x00, 0x03, 0x2B, 2, 2]) + segs[1])))
    tpdu = bytes([0x00]) + OA + bytes([0x7F, 0xF6]) + SCTS + bytes([len(data)]) + data
    items = bytes([0x82, 0x02, 0x02, 0x03]) + ctlv(0x86, EF_SMS_RP_OA) + ctlv(0x8B, tpdu)
    # The second SM of K53_UNF_8BIT (the same TP-OA and reference) stored in record 2: another bearer, another message.
    data8 = bytes((13 * i + 0x41) & 0xFF for i in range(200))
    put("K53_UPD_MIX_2", record_apdu(2, deliver_tpdu(bytes([5, 0x00, 0x03, 0x41, 2, 2]) + data8[134:])),
        "the second SM of K53_UNF_8BIT stored in EF SMS: not joined to the first, which came by SMS-PP download.")
    put("K53_UPD_UNF_SHOWN", bytes([0x05, 0xD1, len(items)]) + items, "what ControlApplet shows: EVENT_UNFORMATTED_SMS_PP_UPD.")


def main() -> int:
    _self_check()
    _fixture_check()
    text = vectors()
    if len(sys.argv) > 1:
        if open(sys.argv[1], encoding="utf-8").read() != text:
            print(f"{sys.argv[1]} is not what tests/ota_reference.py makes", file=sys.stderr)
            return 1
        print(f"secured packets: TS 102 225 v19 Annex B held, the OTA shell's packet rebuilt, {len(CASES)} cases")
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
