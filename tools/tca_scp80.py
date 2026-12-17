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

"""UrdOS: the TCA v3.4 test steps that send commands "using SCP80", and their answers, carried out on the card.

The eUICC Profile Package Interoperability Test Specification v3.4 checks a loaded profile's security domains and RFM
instances by commands sent over SCP80 (its clause 6.6.3, page 52: SPI byte 2 shall be '21', a PoR by SMS-SUBMIT). This
handler builds the secured packet as a sending entity does, with the keys, counter and TAR the package gives, carries
it to the card the way a terminal does, takes the response packet out of the SEND SHORT MESSAGE the card issues, and
holds what the answer step states to it. It shares no code with the card. The pages read for it, by what they settle:

- Command packet and response packet: ETSI TS 102 225 v19.0.0 clauses 5.1 (Table 1, Table 2, page 12 and 13), 5.1.1
  (SPI, pages 13 and 14), 5.1.2 (KIc, page 14), 5.1.3.1 (KID for a cryptographic checksum, page 15), 5.1.4 (counter,
  page 16), 5.2 (Table 3, Table 4, page 17), Table 5 (response status codes, page 18), Annex A (Table A.1, A.2: key
  version and key identifiers 1 KIc, 2 KID, 3 DEK; KIc '00' without ciphering, page 21).
- Its SMS form: 3GPP TS 31.115 v19.0.0 clauses 4.1 (page 9: a Response Packet SMS need not carry the UDHI bit), 4.2
  (Table 1, CPI '70', CPL and CHL in the checksum, SPI2 b6 SMS-SUBMIT, page 10), 4.4 (Table 3, RPI '71', page 12), 4.5
  (concatenated Response Packet, page 12).
- The envelope and the TPDUs: 3GPP TS 31.111 v19.4.0 clause 7.1.1.2 (ENVELOPE (SMS-PP DOWNLOAD), page 63 and 64) and
  clause 5.2 (TERMINAL PROFILE, pages 24 and 25); 3GPP TS 23.040 v19.0.0 clauses 9.2.2.1 (SMS-DELIVER, page 51),
  9.2.2.2 (SMS-SUBMIT, page 55), 9.2.3.1 (TP-MTI, page 63), 9.2.3.3 (TP-VPF, page 64), 9.2.3.9 (TP-PID '7F' (U)SIM
  data download and TP-DCS '11110110', pages 66 and 67), 9.2.3.23 (TP-UDHI, page 73); ETSI TS 102 223 v18.3.0 clauses
  5.2 (TERMINAL PROFILE bytes, pages 27 to 32), 6.6.9 (SEND SHORT MESSAGE, page 85), 6.8 (TERMINAL RESPONSE, pages 102
  to 104), 8.7 (device identities, page 156), 8.12 (result '00', page 158), 9.4 (type of command '13', page 207);
  ETSI TS 101 220 v19.0.0 Table 7.18 to 7.20 (scripting template tags, page 18), the COMPREHENSION-TLV tags (page 19
  and 20) and Annex D Table D.1 (TAR values and the data format each range takes, page 27), Annex E Table E.1 (USIM
  application code '1002', page 29).
- The remote APDU formats: ETSI TS 102 226 v19.0.0 clause 4 (a command list stops at the first error, page 11), 5.1.1
  and 5.1.2 (compact format, Table 5.1, pages 11 and 12), 5.2.1 (expanded format, Table 5.2, pages 12 and 13), 5.2.2
  (Table 5.10, 5.11, 5.12, pages 16 and 17), 7.0 to 7.2 (RFM, page 19 to 21), 8.2.1.3.2.2.1 (UICC toolkit parameters:
  the MSL and the TAR list of an instance, page 26), 8.2.1.3.2.4 (MSL, pages 28 and 29), 8.2.1.6.0 (GET STATUS with an
  SCP Registry Data TLV 'EA', Table 8.2, page 33), 8.2.1.7.0 (GET DATA, CLA '80', page 34).
- The commands inside: ETSI TS 102 221 v18.4.0 clause 10.1.2 (INS codes, pages 80 and 81), Tables 10.7 to 10.15
  (status words, pages 82 to 84), clause 11.1.1.2 (SELECT P1, P2, page 88), clause 9.5.2 and Tables 9.3 to 9.5 (key
  references, the PS template DO, pages 76 and 77); GlobalPlatform Card Specification v2.4 clauses 11.3 (GET DATA,
  Tables 11-27, 11-28, 11-29, pages 175 to 178), 11.4 (GET STATUS, Tables 11-32 to 11-36, pages 182 to 187), 11.1.8
  (Table 11-16, key types, page 165), 11.1.12 (DGI coding, page 169), 11.11.2 (STORE DATA P1, Table 11-89, pages 220 to
  222); GlobalPlatform UICC Configuration v2.0 clause 3.2 (TAR 'B2 01 00' for both formats, Card Recognition Data
  Table 3-3, page 17).
- The package's members: the eUICC Profile Package technical specification v3.4.1 clauses 8.6.2 to 8.6.5 (the first
  SD is the MNO-SD, KeyObject, keyCounterValue, sdPersoData in DGI '0070', TAR of an SD, pages 55 to 57) and 8.8
  (PE-RFM: securityDomainAID, tarList or bytes 13 to 15 of the instance AID, adfRFMAccess and '7FFF', pages 62 to 64).
- The test tool's initialisation, before the first secured packet of a card session: the test specification's
  clause 6.9 (pages 57 and 58: the TERMINAL PROFILE and, Note 2, FETCH and TERMINAL RESPONSE for what the card sends).

Usage: tca_scp80.py --self-test       holds the packet builder to the packet YggdraSIM's OTA shell made
                                      (tests/ota_reference.py, its first case) and the forms to the steps
       tca_scp80.py forms             every distinct text of the family, claimed or not, and why
"""
from __future__ import annotations

import pathlib
import re
import sys
from dataclasses import dataclass, field

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from tca_steps import Unread  # noqa: E402

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.cmac import CMAC  # noqa: E402

# ---------------------------------------------------------------------------------------------------------------------
# Tables, each read from its page.

# TS 102 225 v19 Table 5 (page 18): response status codes. '0D' to 'BF' reserved, 'C0' to 'FE' proprietary, 'FF' reserved.
RESPONSE_STATUS = {
    0x00: "PoR OK", 0x01: "RC/CC/DS failed", 0x02: "CNTR low", 0x03: "CNTR high", 0x04: "CNTR Blocked",
    0x05: "Ciphering error", 0x06: "Unidentified security error",
    0x07: "Insufficient memory to process incoming message", 0x08: "more time", 0x09: "TAR Unknown",
    0x0A: "Insufficient security level", 0x0B: "Reserved for 3GPP", 0x0C: "Reserved for 3GPP",
}


def status_name(code: int) -> str:
    if code in RESPONSE_STATUS:
        return RESPONSE_STATUS[code]
    if 0x0D <= code <= 0xBF or code == 0xFF:
        return "Reserved for future use"
    return "Reserved for proprietary use"


# TS 102 221 v18.4 Tables 10.7 to 10.15 (pages 82 to 84): the status words of the commands RFM carries. 'XX' rows are
# kept by SW1 alone.
STATUS_WORDS = {
    0x9000: "Normal ending of the command",
    0x9300: "SIM Application Toolkit is busy. Command cannot be executed at present, further normal commands are allowed",
    0x6200: "No information given, state of non-volatile memory unchanged", 0x6281: "Part of returned data may be corrupted",
    0x6282: "End of file/record reached before reading Le bytes or unsuccessful search", 0x6283: "Selected file invalidated",
    0x6285: "Selected file in termination state", 0x62F1: "More data available",
    0x62F2: "More data available and proactive command pending", 0x62F3: "Response data available",
    0x63F1: "More data expected", 0x63F2: "More data expected and proactive command pending",
    0x6400: "No information given, state of non-volatile memory unchanged",
    0x6500: "No information given, state of non-volatile memory changed", 0x6581: "Memory problem",
    0x6700: "Wrong length", 0x6B00: "Wrong parameter(s) P1-P2", 0x6D00: "Instruction code not supported or invalid",
    0x6E00: "Class not supported", 0x6F00: "Technical problem, no precise diagnosis",
    0x6800: "No information given", 0x6881: "Logical channel not supported", 0x6882: "Secure messaging not supported",
    0x6900: "No information given", 0x6981: "Command incompatible with file structure",
    0x6982: "Security status not satisfied", 0x6983: "Authentication/PIN method blocked",
    0x6984: "Referenced data invalidated", 0x6985: "Conditions of use not satisfied",
    0x6986: "Command not allowed (no EF selected)", 0x6989: "Command not allowed - secure channel - security not satisfied",
    0x6A80: "Incorrect parameters in the data field", 0x6A81: "Function not supported", 0x6A82: "File not found",
    0x6A83: "Record not found", 0x6A84: "Not enough memory space", 0x6A86: "Incorrect parameters P1 to P2",
    0x6A87: "Lc inconsistent with P1 to P2", 0x6A88: "Referenced data not found",
    0x9850: "INCREASE cannot be performed, max value reached", 0x9862: "Authentication error, application specific",
    0x9863: "Security session or association expired", 0x9864: "Minimum UICC suspension time is too long",
}
# Table 10.11: SW1 '67' and '6F' with any other SW2 are command dependent; Table 10.7: '91' and '92'; Table 10.9: '63 CX'.
# Table 10.8 (postponed processing) is the '93 00' row above.
SW1_ONLY = {0x67, 0x6F, 0x91, 0x92}


def sw_known(sw: int) -> bool:
    return sw in STATUS_WORDS or (sw >> 8) in SW1_ONLY or (sw & 0xFFF0) == 0x63C0


# TS 102 221 v18.4 Table 9.3 (page 76): PIN mapping into key references.
KEY_REFERENCES = {f"PIN Appl {n}": n for n in range(1, 9)}
KEY_REFERENCES.update({f"ADM{n}": 0x09 + n for n in range(1, 6)})
KEY_REFERENCES.update({"PIN Universal PIN": 0x11})
KEY_REFERENCES.update({f"Second PIN Appl {n}": 0x80 + n for n in range(1, 9)})
KEY_REFERENCES.update({f"ADM{n}": 0x84 + n for n in range(6, 11)})


def key_reference(name: str) -> int:
    """A PIN as a step names it ("adm1", "PINAppl1", "secondPINAppl1") by Table 9.3's name, spaces and case aside."""
    wanted = re.sub(r"\s", "", name).lower()
    found = [v for k, v in KEY_REFERENCES.items() if re.sub(r"\s", "", k).lower() == wanted]
    if len(found) != 1:
        raise Unread(f"'{name}' is no key reference of TS 102 221 v18.4 Table 9.3")
    return found[0]


# GlobalPlatform Card Specification v2.4 Table 11-16 (page 165): key types. Only AES is a key SCP80 still has (TS 102 225
# v19 clauses 5.1.2 and 5.1.3.1: DES and triple DES deprecated, their codings reserved).
KEY_TYPE_AES = 0x88
KEY_TYPES_NOT_SUPPORTED = {0x80: "DES (DEPRECATED)", 0x85: "Pre-Shared Key for TLS", 0x89: "SM4"}

# TS 102 225 v19 Annex A Table A.1 (page 21): key identifiers within a key version.
KEY_ID_KIC, KEY_ID_KID = 0x01, 0x02

# Test specification v3.4 clause 6.6.3 (page 52).
SPI2 = 0x21

# TS 101 220 v19 Table D.1 (page 27): the TARs whose data format the table fixes. None: a value the issuer allocates.
TAR_RANGES = (
    (0x000000, 0x000000, "compact"),          # Issuer Security Domain
    (0xB20100, 0xB20100, "expanded"),         # Issuer Security Domain, expanded or automatic detection
    (0xB00000, 0xB00000, "compact"),          # UICC Shared File System
    (0xB00002, 0xB0000F, "compact"),
    (0xB00010, 0xB0001F, "compact"),          # SIM File System
    (0xB00001, 0xB00001, "compact"),          # ADF
    (0xB00020, 0xB0011F, "compact"),
    (0xB00120, 0xB0012F, "expanded"),         # UICC Shared File System, expanded or automatic detection
    (0xB00130, 0xB0013F, "expanded"),         # SIM File System
    (0xB00140, 0xB001FF, "expanded"),         # ADF
)
TAR_ISD_EXPANDED = bytes.fromhex("B20100")


def tar_format(tar: bytes) -> str | None:
    value = int.from_bytes(tar, "big")
    for low, high, form in TAR_RANGES:
        if low <= value <= high:
            return form
    return None


# TS 101 220 v19 Tables 7.18 to 7.20 (page 18).
TAG_COMMAND_SCRIPT, TAG_RESPONSE_SCRIPT = 0xAA, 0xAB
TAG_C_APDU, TAG_R_APDU, TAG_EXECUTED, TAG_BAD_FORMAT = 0x22, 0x23, 0x80, 0x90
# TS 101 220 v19 COMPREHENSION-TLV tags (page 19), the CR flag aside.
CT_COMMAND_DETAILS, CT_DEVICES, CT_RESULT, CT_ADDRESS, CT_SMS_TPDU = 0x01, 0x02, 0x03, 0x06, 0x0B
# TS 102 223 v18.3 clause 9.4 (page 207) and 8.7 (page 156).
SEND_SHORT_MESSAGE = 0x13
DEV_UICC, DEV_TERMINAL, DEV_NETWORK = 0x81, 0x82, 0x83

# TS 102 221 v18.4 clause 10.1.2 (page 80 and 81).
INS_SELECT, INS_READ_BINARY, INS_UPDATE_BINARY, INS_GET_RESPONSE = 0xA4, 0xB0, 0xD6, 0xC0
INS_TERMINAL_PROFILE, INS_ENVELOPE, INS_FETCH, INS_TERMINAL_RESPONSE = 0x10, 0xC2, 0x12, 0x14
# TS 102 221 v18.4 Table 11.2 (page 88): '04' return the FCP template, '0C' no data returned.
P2_FCP, P2_NO_DATA = 0x04, 0x0C
# GlobalPlatform Card Specification v2.4 Tables 11-27 and 11-32: GET DATA 'CA', GET STATUS 'F2'; TS 102 226 v19 clause
# 8.2.1.7.0 (page 34): CLA '80' shall be supported.
INS_GET_DATA, INS_GET_STATUS, CLA_GP = 0xCA, 0xF2, 0x80
# GlobalPlatform Card Specification v2.4 clause 11.3.2.1 (page 175) and GP UICC Configuration v2.0 Table 3-3 (page 17).
GET_DATA_NAMES = {0x42: ("Issuer Identification Number",), 0x45: ("Card Image Number",),
                  0x66: ("Card Data", "Card Recognition Data"), 0xE0: ("Key Information Template",)}
# GP UICC Configuration v2.0 Table 3-3 (page 17): Card Data '66' holds Card Recognition Data '73'.
TAG_CARD_DATA, TAG_CARD_RECOGNITION = 0x66, 0x73
# TS 101 220 v19 Table E.1 (page 29): the 3GPP RID and the USIM application code.
USIM_AID_PREFIX = bytes.fromhex("A0000000871002")

# TS 23.040 v19 clause 9.2.3.9 (pages 66 and 67): TP-PID '7F' (U)SIM data download, TP-DCS '11110110' class 2.
PID_DATA_DOWNLOAD, DCS_CLASS2_8BIT = 0x7F, 0xF6
# Fictional numbers: originating SME +1 555 0100, Service Centre +1 555 0199 (the same as tests/ota_reference.py).
OA = bytes.fromhex("089151551000")
SC = bytes.fromhex("9151551099")
SCTS = bytes.fromhex("62114221430000")
SM_MAX = 140


def terminal_profile() -> bytes:
    """The test specification's clause 6.9 profile, from its one home in tools/tca_initialise.py."""
    import tca_initialise

    return tca_initialise.terminal_profile()


# ---------------------------------------------------------------------------------------------------------------------
# BER-TLV and COMPREHENSION-TLV.

def ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82]) + n.to_bytes(2, "big")


def tlv(tag: int, value: bytes) -> bytes:
    return (tag.to_bytes(2, "big") if tag > 0xFF else bytes([tag])) + ber_len(len(value)) + value


def read_tlvs(data: bytes) -> list[tuple[int, bytes, bytes]]:
    """(tag, value, the whole TLV) of a run of BER-TLVs; ValueError when the run does not read."""
    out = []
    at = 0
    while at < len(data):
        start = at
        tag = data[at]
        at += 1
        if tag & 0x1F == 0x1F:
            if at >= len(data):
                raise ValueError("tag cut")
            tag = (tag << 8) | data[at]
            at += 1
        if at >= len(data):
            raise ValueError("length missing")
        n = data[at]
        at += 1
        if n == 0x81 or n == 0x82:
            k = n - 0x80
            if at + k > len(data):
                raise ValueError("length cut")
            n = int.from_bytes(data[at:at + k], "big")
            at += k
        elif n > 0x80:
            raise ValueError("length form")
        if at + n > len(data):
            raise ValueError("value cut")
        out.append((tag, data[at:at + n], data[start:at + n]))
        at += n
    return out


def read_ctlvs(data: bytes) -> list[tuple[int, bytes]]:
    """COMPREHENSION-TLVs: one-octet tags here, the CR flag dropped (TS 101 220 v19 page 19)."""
    return [(tag & 0x7F, value) for tag, value, _ in read_tlvs(data)]


# ---------------------------------------------------------------------------------------------------------------------
# Cryptography (AES of the `cryptography` library: CBC with zero chaining value, CMAC; TS 102 225 v19 clauses 5.1.2, 5.1.3.1).

def aes_cbc(key: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def aes_cmac(key: bytes, data: bytes, length: int) -> bytes:
    mac = CMAC(algorithms.AES(key))
    mac.update(data)
    return mac.finalize()[:length]


@dataclass
class KeySet:
    sd: str                # the security domain's instance AID, hex: the counter is the SD's per key version (Table A.1)
    version: int
    kic: bytes | None
    kid: bytes
    cc_len: int
    initial: int = 0       # keyCounterValue, or 0 (technical specification v3.4.1 clause 8.6.3, page 56)


def command_packet(spi1: int, spi2: int, kic: int, kid: int, tar: bytes, cntr: bytes, message: bytes, keys: KeySet) -> bytes:
    """TS 31.115 v19 Table 1 after its user data header: CPL, CHL, SPI, KIc, KID, TAR, CNTR, PCNTR, CC, secured data."""
    if spi1 & 0x03 not in (0x00, 0x02):
        raise Unread(f"SPI1 {spi1:02X}: only a cryptographic checksum or none is built")
    cc_len = keys.cc_len if spi1 & 0x03 == 0x02 else 0
    if cc_len and kid & 0x0F != 0x02:
        raise Unread(f"KID {kid:02X}: only AES in CMAC mode is built (TS 102 225 v19 clause 5.1.3.1)")
    cipher = bool(spi1 & 0x04)
    if cipher and (kic & 0x0F != 0x02 or keys.kic is None):
        raise Unread(f"KIc {kic:02X}: only AES in CBC mode is built (TS 102 225 v19 clause 5.1.2)")
    pad = (-(5 + 1 + cc_len + len(message))) % 16 if cipher else 0
    secured = message + bytes(pad)
    chl = 13 + cc_len
    cpl = 1 + chl + len(secured)
    head = cpl.to_bytes(2, "big") + bytes([chl, spi1, spi2, kic, kid]) + tar
    # CPL and CHL in the checksum (TS 31.115 v19 clause 4.2); SPI to the secured data (TS 102 225 v19 Table 2 note 2).
    cc = aes_cmac(keys.kid, head + cntr + bytes([pad]) + secured, cc_len) if cc_len else b""
    body = cntr + bytes([pad]) + cc + secured
    if cipher:
        # CNTR to the padded secured data, whole blocks (TS 102 225 v19 Table 2 note 1; AES CBC, clause 5.1.2).
        if len(body) % 16:
            raise Unread(f"ciphered part of {len(body)} octets is no whole number of AES blocks")
        body = aes_cbc(keys.kic, body)
    return head + body


def deliver_tpdu(ud: bytes) -> bytes:
    """SMS-DELIVER (TS 23.040 v19 clause 9.2.2.1) with TP-UDHI (clause 9.2.3.23): first octet, TP-OA, TP-PID, TP-DCS,
    TP-SCTS, TP-UDL, TP-UD."""
    return bytes([0x40]) + OA + bytes([PID_DATA_DOWNLOAD, DCS_CLASS2_8BIT]) + SCTS + bytes([len(ud)]) + ud


def envelope(tpdu: bytes) -> bytes:
    """ENVELOPE (SMS-PP DOWNLOAD), TS 31.111 v19.4 clause 7.1.1.2: device identities network to UICC, the Service
    Centre's address, the SMS TPDU."""
    objects = bytes([0x80 | CT_DEVICES, 0x02, DEV_NETWORK, DEV_UICC]) + bytes([0x80 | CT_ADDRESS, len(SC)]) + SC
    objects += bytes([0x80 | CT_SMS_TPDU]) + ber_len(len(tpdu)) + tpdu
    body = bytes([0xD1]) + ber_len(len(objects)) + objects
    return bytes([0x80, INS_ENVELOPE, 0x00, 0x00, len(body)]) + body


# ---------------------------------------------------------------------------------------------------------------------
# The card side of a terminal.

def ensure_initialised(ctx) -> None:
    """Clause 6.9 of the test specification, once per card session: the TERMINAL PROFILE, then FETCH and a TERMINAL
    RESPONSE "command performed successfully" for each proactive command the card issues (Note 2)."""
    if ctx.store.get("terminal_profile"):
        return
    profile = terminal_profile()
    data, sw = ctx.card.send(bytes([0x80, INS_TERMINAL_PROFILE, 0x00, 0x00, len(profile)]) + profile)
    if sw != 0x9000 and sw >> 8 != 0x91:
        raise RuntimeError(f"TERMINAL PROFILE answered {sw:04X}")
    drained = []
    while sw >> 8 == 0x91:
        command, sw = proactive(ctx, sw, drained)
    ctx.store["terminal_profile"] = True
    ctx.store["proactive_at_profile"] = drained


def proactive(ctx, sw: int, seen: list) -> tuple[bytes, int]:
    """FETCH the command '91 xx' announces and answer it performed successfully; the command and the next status word."""
    data, fetched = ctx.card.send(bytes([0x80, INS_FETCH, 0x00, 0x00, sw & 0xFF]))
    if fetched != 0x9000 or not data or data[0] != 0xD0:
        raise RuntimeError(f"FETCH answered {fetched:04X} {data.hex()}")
    objects = read_ctlvs(read_tlvs(data)[0][1])
    details = next((v for t, v in objects if t == CT_COMMAND_DETAILS), None)
    if details is None or len(details) != 3:
        raise RuntimeError(f"proactive command without command details: {data.hex()}")
    seen.append(details[1])
    # TS 102 223 v18.3 clause 6.8: the command details as the command gave them, terminal to UICC, result '00'.
    raw = next(whole for tag, _, whole in read_tlvs(read_tlvs(data)[0][1]) if tag & 0x7F == CT_COMMAND_DETAILS)
    body = raw + bytes([0x80 | CT_DEVICES, 0x02, DEV_TERMINAL, DEV_UICC, 0x80 | CT_RESULT, 0x01, 0x00])
    _, sw = ctx.card.send(bytes([0x80, INS_TERMINAL_RESPONSE, 0x00, 0x00, len(body)]) + body)
    return data, sw


def submit_ud(tpdu: bytes) -> bytes:
    """The TP-UD of an SMS-SUBMIT (TS 23.040 v19 clause 9.2.2.2): first octet, TP-MR, TP-DA, TP-PID, TP-DCS, TP-VP as
    TP-VPF says, TP-UDL, TP-UD (8-bit data: TP-UDL octets)."""
    if len(tpdu) < 7 or tpdu[0] & 0x03 != 0x01:
        raise ValueError(f"not an SMS-SUBMIT: {tpdu.hex()}")
    vpf = (tpdu[0] >> 3) & 0x03
    at = 2
    at += 2 + (tpdu[at] + 1) // 2
    at += 2
    at += {0: 0, 2: 1, 1: 7, 3: 7}[vpf]
    if at >= len(tpdu):
        raise ValueError("SMS-SUBMIT cut")
    udl = tpdu[at]
    ud = tpdu[at + 1:]
    if len(ud) != udl:
        raise ValueError(f"TP-UDL {udl}, {len(ud)} octets")
    return ud


def response_packet_of(uds: list[bytes]) -> bytes:
    """The Response Packet out of the TP-UDs of one SM or of concatenated SMs (TS 31.115 v19 clauses 4.4, 4.5), as one
    SM would carry it: '02 71 00', RPL to the end. The UDHI bit is not relied on (clause 4.1). Concatenation: IEI '00'
    (8-bit reference) or '08' (16-bit reference), then the number of SMs and the sequence number (TS 23.040 v19 clause
    9.2.3.24 table, page 76; 9.2.3.24.1, page 78; 9.2.3.24.8, page 83)."""
    parts = []
    for ud in uds:
        if not ud:
            raise ValueError("empty TP-UD")
        udhl = ud[0]
        if 1 + udhl > len(ud):
            raise ValueError("UDH cut")
        header = ud[1:1 + udhl]
        rpi = False
        place = None
        at = 0
        while at < len(header):
            if at + 2 > len(header) or at + 2 + header[at + 1] > len(header):
                raise ValueError("UDH element cut")
            iei, n = header[at], header[at + 1]
            value = header[at + 2:at + 2 + n]
            if iei == 0x71 and n == 0:
                rpi = True
            elif iei == 0x00 and n == 3:
                place = (value[0], value[1], value[2])
            elif iei == 0x08 and n == 4:
                place = (int.from_bytes(value[:2], "big"), value[2], value[3])
            at += 2 + n
        parts.append((place, rpi, ud[1 + udhl:]))
    if len(parts) == 1 and parts[0][0] is None:
        if not parts[0][1]:
            raise ValueError("no RPI '71' in the UDH")
        return bytes([0x02, 0x71, 0x00]) + parts[0][2]
    refs = {p[0][0] for p in parts if p[0]}
    if None in [p[0] for p in parts] or len(refs) != 1:
        raise ValueError("concatenated SMs without one reference")
    total = parts[0][0][1]
    ordered = sorted(parts, key=lambda p: p[0][2])
    if [p[0][2] for p in ordered] != list(range(1, total + 1)) or not ordered[0][1]:
        raise ValueError(f"concatenated SMs out of sequence or without the RPI in the first: {[p[0] for p in parts]}")
    return bytes([0x02, 0x71, 0x00]) + b"".join(p[2] for p in ordered)


def deliver(ctx, apdu: bytes) -> tuple[bytes, int, list[bytes]]:
    """The envelope to the card; its acknowledgement, its status word and the TP-UD of every SEND SHORT MESSAGE."""
    ack, sw = ctx.card.send(apdu)
    first = sw
    uds = []
    seen: list = []
    guard = 0
    while sw >> 8 == 0x91:
        guard += 1
        if guard > 16:
            raise RuntimeError("more than 16 proactive commands after one envelope")
        command, sw = proactive(ctx, sw, seen)
        if seen[-1] == SEND_SHORT_MESSAGE:
            objects = read_ctlvs(read_tlvs(command)[0][1])
            tpdu = next((v for t, v in objects if t == CT_SMS_TPDU), None)
            if tpdu is None:
                raise RuntimeError(f"SEND SHORT MESSAGE without an SMS TPDU: {command.hex()}")
            uds.append(submit_ud(tpdu))
    return ack, first, uds


# ---------------------------------------------------------------------------------------------------------------------
# The package: security domains, RFM instances, their keys and TARs.

def security_domains(ctx) -> list:
    return [e for e in ctx.elements.pe_list if e.type == "securityDomain"]


def element(ctx, identification: int):
    for e in ctx.elements.pe_list:
        if e.identification == identification:
            return e
    raise Unread(f"no element with identification {identification}")


def sd_named(ctx, name: str):
    """'MNO-SD': the first SD of the package (technical specification v3.4.1 clause 8.6.2); 'SSD-3', 'SSD1': the element
    the case's list names so; 'SSD': the one SD besides the MNO-SD."""
    sds = security_domains(ctx)
    if not sds:
        raise Unread("the package has no PE-SecurityDomain")
    if name == "MNO-SD":
        named = [v for k, v in ctx.identifications.items() if re.fullmatch(r"PE-SecurityDomain-MNO-SD-\d+", k)]
        if named and named[0] != sds[0].identification:
            raise Unread(f"the list's MNO-SD {named} is not the package's first SD {sds[0].identification}")
        return sds[0]
    m = re.fullmatch(r"SSD-?(\d+)", name)
    if m:
        key = f"PE-SecurityDomain-SSD-{m.group(1)}"
        if key not in ctx.identifications:
            raise Unread(f"{name}: the case's list has no {key}")
        return element(ctx, ctx.identifications[key])
    if name == "SSD":
        if len(sds) != 2:
            raise Unread(f"'SSD' with {len(sds)} SDs in the package")
        return sds[1]
    raise Unread(f"no security domain '{name}'")


def toolkit_parameters(instance: dict) -> tuple[bytes | None, list[bytes]]:
    """The MSL Data and the TARs of a UICC Toolkit Application specific parameters field (TS 102 226 v19 clause
    8.2.1.3.2.2.1, page 26; MSL Parameter '01' Minimum SPI1, clause 8.2.1.3.2.4.1, page 28)."""
    field_ = (instance.get("applicationParameters") or {}).get("uiccToolkitApplicationSpecificParametersField")
    if not field_:
        return None, []
    p = bytes(field_)
    try:
        at = 4
        at += 2 * p[3]
        at += 1
        msl_len = p[at]
        msl = p[at + 1:at + 1 + msl_len]
        at += 1 + msl_len
        tar_len = p[at]
        tars = [p[at + 1 + i:at + 4 + i] for i in range(0, tar_len, 3)]
        if tar_len % 3 or at + 1 + tar_len > len(p):
            raise IndexError
    except IndexError:
        raise Unread(f"toolkit parameters do not read: {p.hex()}") from None
    msld = None
    if msl:
        if msl[0] != 0x01 or len(msl) != 2:
            raise Unread(f"MSL {msl.hex()}: only Minimum SPI1 is read")
        msld = msl[1]
    return msld, tars


def sd_tar(sd) -> bytes:
    """The TAR of an SD: the TAR list of its install parameters, else bytes 13 to 15 of its AID (technical specification
    v3.4.1 clause 8.6.5, page 57)."""
    instance = sd.decoded["instance"]
    _, tars = toolkit_parameters(instance)
    if tars:
        return tars[0]
    aid = bytes(instance["instanceAID"])
    if len(aid) >= 15:
        return aid[12:15]
    raise Unread(f"SD {aid.hex()}: no TAR")


def key_set(sd) -> KeySet:
    """The SD's lowest key version '01' to '0F' with a KID (identifier 2) and maybe a KIc (identifier 1), AES only."""
    instance = sd.decoded["instance"]
    aid = bytes(instance["instanceAID"]).hex().upper()
    by_version: dict[int, dict[int, dict]] = {}
    for key in sd.decoded.get("keyList") or []:
        version = bytes(key["keyVersionNumber"])[0]
        by_version.setdefault(version, {})[bytes(key["keyIdentifier"])[0]] = key
    for version in sorted(v for v in by_version if 0x01 <= v <= 0x0F):
        keys = by_version[version]
        if KEY_ID_KID not in keys:
            continue
        found = {}
        for ident in (KEY_ID_KIC, KEY_ID_KID):
            if ident not in keys:
                continue
            components = keys[ident]["keyCompontents"]
            kind = bytes(components[0]["keyType"])[0]
            if len(components) != 1 or kind != KEY_TYPE_AES:
                raise Unread(f"SD {aid} key {ident} version {version}: key type {kind:02X} "
                             f"({KEY_TYPES_NOT_SUPPORTED.get(kind, 'not AES')}) not built")
            found[ident] = components[0]
        counter = keys[KEY_ID_KID].get("keyCounterValue")
        return KeySet(aid, version, bytes(found[KEY_ID_KIC]["keyData"]) if KEY_ID_KIC in found else None,
                      bytes(found[KEY_ID_KID]["keyData"]), int(found[KEY_ID_KID].get("macLength", 8)),
                      int.from_bytes(bytes(counter), "big") if counter else 0)
    raise Unread(f"SD {aid}: no key version '01' to '0F' with a KID")


def rfm_named(ctx, which: str, tar: bytes | None):
    rfms = [e for e in ctx.elements.pe_list if e.type == "rfm"]
    if tar is not None:
        chosen = [e for e in rfms if tar in [bytes(t) for t in e.decoded.get("tarList") or []]]
    elif which == "RFM USIM":
        chosen = [e for e in rfms if bytes((e.decoded.get("adfRFMAccess") or {}).get("adfAID", b"")).startswith(USIM_AID_PREFIX)]
    else:
        chosen = rfms
    if len(chosen) != 1:
        raise Unread(f"{which}{' ' + tar.hex().upper() if tar else ''}: {len(chosen)} PE-RFM fit")
    return chosen[0]


def rfm_tar(rfm) -> bytes:
    """tarList, else bytes 13 to 15 of the instance AID (technical specification v3.4.1 clause 8.8, page 63)."""
    tars = rfm.decoded.get("tarList")
    if tars:
        return bytes(tars[0])
    aid = bytes(rfm.decoded["instanceAID"])
    if len(aid) >= 15:
        return aid[12:15]
    raise Unread(f"RFM {aid.hex()}: no TAR")


def spi1_for(msld: int | None, keys: KeySet) -> int:
    """The first SPI octet: the instance's Minimum SPI1, raised to a cryptographic checksum and a counter that must be
    higher (AES takes counter settings 10 or 11, TS 102 225 v19 clauses 5.1.2 and 5.1.3.1), ciphered when the key set
    has a KIc (TS 102 226 v19 clause 8.2.1.3.2.4.2: each field equal to or greater than the MSL's)."""
    spi1 = msld or 0
    if spi1 & 0x03 < 0x02:
        spi1 = (spi1 & ~0x03) | 0x02
    if (spi1 >> 3) & 0x03 < 0x02:
        spi1 = (spi1 & ~0x18) | 0x10
    if keys.kic is not None:
        spi1 |= 0x04
    if spi1 & 0x03 == 0x03:
        raise Unread("an MSL asking for a digital signature")
    return spi1


# ---------------------------------------------------------------------------------------------------------------------
# The steps' texts.

HEX4 = r"'([0-9A-F]{4})'"
LABEL = r"(?: \((?:Custom DF|EF1)\))?"


@dataclass
class Command:
    target: str                    # "RFM USIM", "RFM instance", "MNO-SD", "SSD-3", ...
    commands: list = field(default_factory=list)   # ("SELECT", fid) / ("UPDATE", data) / ("READ", n) / ("GET STATUS", p1, p2, data) / ("GET DATA", p1, p2)
    tar: bytes | None = None       # a TAR the step gives
    keys_of: str | None = None     # "SSD1": whose SCP80 parameters
    spi: tuple | None = None       # (spi1, spi2, kic, kid, counter) the step gives
    selects: str = "FILE"          # "FILE" for "SELECT FILE", "ID" for "SELECT by FILE ID"


RFM_ITEM = (r"SELECT FILE with Data = " + HEX4 + r"|SELECT by FILE ID command with Data = " + HEX4 + LABEL +
            r"|UPDATE BINARY with Data '([0-9A-F]+)'|READ BINARY with Length = (\d+)")


def rfm_items(text: str) -> list:
    """A list of RFM commands joined by "; " and " and ", read whole."""
    items = []
    rest = text
    while True:
        m = re.match(RFM_ITEM, rest)
        if m is None:
            raise Unread(f"RFM command not read: {rest[:80]}")
        if m.group(1) or m.group(2):
            items.append(("SELECT", bytes.fromhex(m.group(1) or m.group(2)), "FILE" if m.group(1) else "ID"))
        elif m.group(3):
            items.append(("UPDATE", bytes.fromhex(m.group(3))))
        else:
            items.append(("READ", int(m.group(4))))
        rest = rest[m.end():]
        if not rest:
            return items
        sep = re.match(r"(?:; | and )", rest)
        if sep is None:
            raise Unread(f"left over: {rest[:80]}")
        rest = rest[sep.end():]


def hex_octets(text: str) -> bytes:
    return bytes.fromhex(text.replace(" ", ""))


def read_command(text: str) -> Command:
    m = re.fullmatch(r"Send the following commands to (RFM USIM|RFM instance) using SCP80: (.+)\.", text)
    if m:
        items = rfm_items(m.group(2))
        return Command(m.group(1), [i[:2] for i in items], selects=items[0][2] if items[0][0] == "SELECT" else "FILE")
    m = re.fullmatch(r"Send (.+?) to the RFM instance using SCP80", text)
    if m:
        items = rfm_items(m.group(1))
        return Command("RFM instance", [i[:2] for i in items], selects="ID")
    m = re.fullmatch(r"Send SELECT by FILE ID command to the RFM instance(?:_(\d+) \(TAR value is ([0-9A-F]{6})\))? using SCP80"
                     r"( with the SCP80 parameters of (SSD-?\d+) and)? with Data = " + HEX4 + r"\.", text)
    if m:
        if bool(m.group(1)) != bool(m.group(2)):
            raise Unread(f"instance without its TAR: {text}")
        return Command("RFM instance", [("SELECT", bytes.fromhex(m.group(5)))], tar=bytes.fromhex(m.group(2)) if m.group(2) else None,
                       keys_of=m.group(4), selects="ID")
    m = re.fullmatch(r"Send GET[ _]STATUS command (?:to (MNO-SD|SSD-\d+) using SCP80|using SCP80 to (MNO-SD|SSD-\d+)) with "
                     r"P1 = '([0-9A-F]{2})' P2 ?= '([0-9A-F]{2})' Data = '4F ([0-9A-F]{2})(?: ([0-9A-F]{10,32})| (#instanceAID of SSD))?'\.", text)
    if m:
        length = int(m.group(5), 16)
        if m.group(6):
            data = bytes.fromhex(m.group(6))
            if len(data) != length:
                raise Unread(f"'4F {m.group(5)}' with {len(data)} octets")
        elif m.group(7):
            data = ("#instanceAID of SSD", length)
        elif length == 0:
            data = b""
        else:
            raise Unread(f"'4F {m.group(5)}' with no AID")
        return Command(m.group(1) or m.group(2), [("GET STATUS", int(m.group(3), 16), int(m.group(4), 16), data)])
    m = re.fullmatch(r"Send GET DATA command to MNO-SD using SCP80 with P1 = '?([0-9A-F]{2})'? P2 = '?([0-9A-F]{2})'?"
                     r"(?: \(([A-Za-z ]+)\))?(?: SPI = ([0-9A-F]{2}) ([0-9A-F]{2}) KIC = ([0-9A-F]{2}) KID = ([0-9A-F]{2}) "
                     r"Counter = ((?:[0-9A-F]{2} ){4}[0-9A-F]{2}))?\.", text)
    if m:
        p1, p2 = int(m.group(1), 16), int(m.group(2), 16)
        if m.group(3) and m.group(3) not in GET_DATA_NAMES.get((p1 << 8 | p2) if p1 else p2, ()):
            raise Unread(f"GET DATA '{p1:02X}{p2:02X}' is not '{m.group(3)}' (GP Card Specification v2.4 clause 11.3.2.1)")
        spi = None
        if m.group(4):
            spi = (int(m.group(4), 16), int(m.group(5), 16), int(m.group(6), 16), int(m.group(7), 16), hex_octets(m.group(8)))
        return Command("MNO-SD", [("GET DATA", p1, p2)], spi=spi)
    raise Unread(f"no command form reads: {text[:120]}")


@dataclass
class Answer:
    kind: str
    sws: set = field(default_factory=set)
    count: int = 0                  # commands the step names
    data: bytes | None = None
    pins: dict = field(default_factory=dict)      # key reference -> enabled
    refs: list = field(default_factory=list)
    sd: str = ""
    lcs: int | None = None          # a literal life cycle state; None: the package's
    second_byte: bool = False
    tag: int = 0
    source: str = ""
    statuses: set = field(default_factory=set)
    none_allowed: bool = False


NOTE_LCS = (r"(?:nd )?Note: a 2(?:nd)? byte may be returned containing the Contactless Activation State\. "
            r"The value of the Contactless Activation State shall not be verified\.")


def sw_named(code: str, name: str) -> int:
    sw = int(code.replace(" ", ""), 16)
    def words(s: str) -> list[str]:
        return [w.rstrip("s") for w in re.findall(r"[a-z]+", s.lower()) if w not in ("is", "the")]

    if sw not in STATUS_WORDS or words(STATUS_WORDS[sw]) != words(name):
        raise Unread(f"SW '{code}' - {name} is not as TS 102 221 v18.4 Tables 10.7 to 10.15 name it")
    return sw


def pin_states(text: str) -> dict:
    """"adm1, PINAppl1 and secondPINAppl1 are enabled" or "adm1 is enabled, PINAppl1 is disabled and ...", read whole."""
    m = re.fullmatch(r"((?:\w+, )*\w+ and \w+) are (enabled|disabled)", text)
    if m:
        return {key_reference(n): m.group(2) == "enabled" for n in re.split(r", | and ", m.group(1))}
    out = {}
    for part in re.split(r", | and ", text):
        p = re.fullmatch(r"(\w+) is (enabled|disabled)", part)
        if p is None:
            raise Unread(f"PIN state not read: {part}")
        out[key_reference(p.group(1))] = p.group(2) == "enabled"
    return out


def read_answer(text: str) -> Answer:
    m = re.fullmatch(r"The second SELECT FILE command response contains an FCP with the PS_DO\. The value of the PS_DO \(tag '90'\) "
                     r"shall indicate that (.+?)\. There shall be (two|three|four) key references: ('83[0-9A-F]{4}'(?: and '83[0-9A-F]{4}')*)\.?", text)
    if m:
        # '83' '01' and the key reference (TS 102 221 v18.4 Table 9.5).
        refs = [bytes.fromhex(r)[1] for r in re.findall(r"'83([0-9A-F]{4})'", m.group(3)) if bytes.fromhex(r)[0] == 0x01]
        count = {"two": 2, "three": 3, "four": 4}[m.group(2)]
        pins = pin_states(m.group(1))
        if len(refs) != count or sorted(refs) != sorted(pins):
            raise Unread(f"key references {m.group(3)} against {count} and the PINs named")
        return Answer("psdo", {0x9000}, 2, pins=pins, refs=refs)
    m = re.fullmatch(r"The two SELECT by FILE ID and (UPDATE|READ) BINARY commands succeed \(SW '90 00'\)"
                     r"( with response data containing the content of EF1 '([0-9A-F]+)')?", text)
    if m:
        if (m.group(1) == "READ") != bool(m.group(2)):
            raise Unread(f"READ BINARY and response data go together: {text}")
        return Answer("succeed", {0x9000}, 3, data=bytes.fromhex(m.group(3)) if m.group(3) else None)
    m = re.fullmatch(r"SELECT by FILE ID and READ BINARY commands succeed \(SW '90 00'\)", text)
    if m:
        return Answer("succeed", {0x9000}, 2)
    m = re.fullmatch(r"SELECT command succeeds \(SW '90 00'\)", text)
    if m:
        return Answer("succeed", {0x9000}, 1)
    m = re.fullmatch(r"SELECT command fails with (?:an )?error SW '([0-9A-F]{2} [0-9A-F]{2})' - ([A-Za-z ]+?)"
                     r"(?: ,or SW '([0-9A-F]{2} [0-9A-F]{2})' - ([A-Za-z ]+?)\.)?", text)
    if m:
        sws = {sw_named(m.group(1), m.group(2))}
        if m.group(3):
            sws.add(sw_named(m.group(3), m.group(4)))
        return Answer("fail", sws, 1)
    m = re.fullmatch(r"GET STATUS command responds with - AID of (MNO-SD|SSD-\d+|SSD) \(#instanceAID\) - Life cycle state "
                     r"\((#lifeCyleState|'([0-9A-F]{2})'H)\) See Note - Privileges \(#applicationPrivileges\) - SCP Registry Data "
                     r"is present(?: -)? SW='9000'\. " + NOTE_LCS, text)
    if m:
        return Answer("status", {0x9000}, 1, sd=m.group(1), lcs=int(m.group(3), 16) if m.group(3) else None, second_byte=True)
    m = re.fullmatch(r"GET DATA command responds with - key information data containing #keyIdentifier, #keyVersionNumber and "
                     r"#keyType\. - SW='9000'\.", text)
    if m:
        return Answer("keys", {0x9000}, 1, tag=0xE0)
    m = re.fullmatch(r"GET DATA command responds with - (IIN|CIN|Card Recognition Data) out of #(sdPersoData|processData)\. (?:- )?SW='9000'\.", text)
    if m:
        tag = {"IIN": 0x42, "CIN": 0x45, "Card Recognition Data": TAG_CARD_DATA}[m.group(1)]
        return Answer("data", {0x9000}, 1, tag=tag, source=m.group(2))
    m = re.fullmatch(r"Status Code of SCP80 protocol = ([0-9A-F]{2}) \(([A-Za-z ]+)\)( , OR No Response Packet)?", text)
    if m:
        code = int(m.group(1), 16)
        if RESPONSE_STATUS.get(code) != m.group(2):
            raise Unread(f"status code {m.group(1)} is not '{m.group(2)}' in TS 102 225 v19 Table 5")
        return Answer("code", statuses={code}, none_allowed=bool(m.group(3)))
    raise Unread(f"no answer form reads: {text[:120]}")


def claims(text: str) -> bool:
    try:
        if text.startswith(("Send ",)):
            read_command(text)
        else:
            read_answer(text)
    except Unread:
        return False
    return True


# ---------------------------------------------------------------------------------------------------------------------
# A command step.

def answer_of(ctx, step):
    """The answer step that holds this command step (its Step.command), from the case's own list."""
    import tca_steps

    for s in tca_steps.case_steps(ctx.case, ctx.package):
        if s.command is not None and s.command.position == step.position and s.family == "scp80":
            return s
    return None


def compact_script(commands: list, fcp_last: bool) -> tuple[bytes, list[str]]:
    """T = 0 TPDUs (TS 102 226 v19 clause 5.1.1); a GET RESPONSE after the last SELECT when its FCP is wanted."""
    out = b""
    names = []
    for k, item in enumerate(commands):
        if item[0] == "SELECT":
            last = k == len(commands) - 1
            out += bytes([0x00, INS_SELECT, 0x00, P2_FCP if (last and fcp_last) else P2_NO_DATA, len(item[1])]) + item[1]
            names.append("SELECT")
        elif item[0] == "UPDATE":
            out += bytes([0x00, INS_UPDATE_BINARY, 0x00, 0x00, len(item[1])]) + item[1]
            names.append("UPDATE BINARY")
        elif item[0] == "READ":
            out += bytes([0x00, INS_READ_BINARY, 0x00, 0x00, item[1]])
            names.append("READ BINARY")
        else:
            raise Unread(f"{item[0]} is not an RFM command")
    if fcp_last:
        if commands[-1][0] != "SELECT":
            raise Unread("an FCP asked after a command other than SELECT")
        out += bytes([0x00, INS_GET_RESPONSE, 0x00, 0x00, 0x00])
        names.append("GET RESPONSE")
    return out, names


def expanded_script(apdus: list[bytes]) -> bytes:
    """A Command Scripting template, definite length, of C-APDU TLVs (TS 102 226 v19 Table 5.2)."""
    return tlv(TAG_COMMAND_SCRIPT, b"".join(tlv(TAG_C_APDU, a) for a in apdus))


def sd_apdu(ctx, item) -> bytes:
    if item[0] == "GET STATUS":
        _, p1, p2, data = item
        if isinstance(data, tuple):
            aid = bytes(sd_named(ctx, "SSD").decoded["instance"]["instanceAID"])
            if len(aid) != data[1]:
                raise Unread(f"#instanceAID of SSD has {len(aid)} octets, the step says {data[1]}")
            data = aid
        body = tlv(0x4F, data)
        return bytes([CLA_GP, INS_GET_STATUS, p1, p2, len(body)]) + body + b"\x00"
    _, p1, p2 = item
    return bytes([CLA_GP, INS_GET_DATA, p1, p2, 0x00])


def send_command(ctx, step, cmd: Command) -> None:
    if cmd.target.startswith("RFM"):
        rfm = rfm_named(ctx, cmd.target, cmd.tar)
        tar = cmd.tar or rfm_tar(rfm)
        if cmd.keys_of:
            sd = sd_named(ctx, cmd.keys_of)
        elif rfm.decoded.get("securityDomainAID"):
            aid = bytes(rfm.decoded["securityDomainAID"])
            sds = [e for e in security_domains(ctx) if bytes(e.decoded["instance"]["instanceAID"]) == aid]
            if len(sds) != 1:
                raise Unread(f"RFM's security domain {aid.hex()} is not in the package")
            sd = sds[0]
        else:
            sd = security_domains(ctx)[0]
        msld = bytes(rfm.decoded["minimumSecurityLevel"])[0]
        form = tar_format(tar)
        if form != "compact":
            raise Unread(f"RFM TAR {tar.hex().upper()} takes the {form} format: only the compact is built for RFM")
        answer = answer_of(ctx, step)
        fcp = answer is not None and read_answer(answer.text).kind == "psdo"
        message, names = compact_script(cmd.commands, fcp)
    else:
        sd = sd_named(ctx, cmd.target)
        tar = sd_tar(sd)
        msld, _ = toolkit_parameters(sd.decoded["instance"])
        form = tar_format(tar) or "expanded"
        if form != "expanded":
            raise Unread(f"SD TAR {tar.hex().upper()} takes the {form} format: only the expanded is built for an SD")
        apdus = [sd_apdu(ctx, item) for item in cmd.commands]
        message = expanded_script(apdus)
        names = [item[0] for item in cmd.commands]
    keys = key_set(sd)
    counters = ctx.store.setdefault("scp80_counters", {})
    slot = (keys.sd, keys.version)
    if cmd.spi:
        spi1, spi2, kic, kid, cntr = cmd.spi
        if spi2 != SPI2:
            raise Unread(f"SPI2 {spi2:02X}: clause 6.6.3 sets '21'")
        for byte in (kic, kid):
            if byte >> 4 not in (0, keys.version):
                raise Unread(f"key version {byte >> 4} of KIc/KID {byte:02X} is not the SD's {keys.version}")
        value = int.from_bytes(cntr, "big")
    else:
        spi1 = spi1_for(msld, keys)
        kic = (keys.version << 4 | 0x02) if spi1 & 0x04 else 0x00
        kid = keys.version << 4 | 0x02
        value = max(counters.get(slot, keys.initial), keys.initial) + 1
        cntr = value.to_bytes(5, "big")
    packet = command_packet(spi1, SPI2, kic, kid, tar, cntr, message, keys)
    ud = bytes([0x02, 0x70, 0x00]) + packet
    if len(ud) > SM_MAX:
        raise Unread(f"a command packet of {len(ud)} octets needs concatenated SMs, which are not built")
    apdu = envelope(deliver_tpdu(ud))
    ack, sw, uds = deliver(ctx, apdu)
    unread = ""
    try:
        por = response_packet_of(uds) if uds else b""
    except ValueError as error:
        por, unread = b"", f"the SEND SHORT MESSAGEs carry no Response Packet that reads: {error}: {[u.hex() for u in uds]}"
    # The SE sets the counter and only increments it (TS 102 225 v19 clause 5.1.4): the next one is above every one sent.
    counters[slot] = max(counters.get(slot, keys.initial), value)
    ctx.last = (apdu, por, sw)
    ctx.store["scp80"] = {"position": step.position, "case": ctx.case, "apdu": apdu, "tar": tar, "cntr": cntr, "format": form,
                          "names": names, "ack": ack, "sw": sw, "sms": len(uds), "unread": unread, "spi": (spi1, SPI2, kic, kid),
                          "sd": sd.identification}


# ---------------------------------------------------------------------------------------------------------------------
# An answer step.

def read_response_packet(por: bytes, sent: dict) -> tuple[int, bytes, list[str]]:
    """Status and additional response data of a Response Packet held to TS 102 225 v19 Table 3 and TS 31.115 v19
    clause 4.4 for the command packet sent: TAR and CNTR copied, no checksum and no ciphering (SPI2 '21'), RPL and RHL
    as the packet is long."""
    problems = []
    if len(por) < 3 + 3 + 10 or por[:3] != b"\x02\x71\x00":
        return -1, b"", [f"no Response Packet: {por.hex()}"]
    rpl = int.from_bytes(por[3:5], "big")
    rhl = por[5]
    rest = por[6:]
    if rhl != 10:
        problems.append(f"RHL {rhl}, SPI2 '21' asks no RC/CC/DS: 10")
    if rpl != 1 + len(rest):
        problems.append(f"RPL {rpl} for {1 + len(rest)} octets")
    if len(rest) < max(rhl, 10):
        return -1, b"", problems + ["Response Header cut"]
    tar, cntr, pcntr, status = rest[0:3], rest[3:8], rest[8], rest[9]
    if tar != sent["tar"]:
        problems.append(f"TAR {tar.hex().upper()}, the command packet's {sent['tar'].hex().upper()}")
    if cntr != sent["cntr"]:
        problems.append(f"CNTR {cntr.hex().upper()}, the command packet's {sent['cntr'].hex().upper()}")
    if pcntr != 0:
        problems.append(f"PCNTR {pcntr} in a Response Packet not ciphered")
    data = rest[rhl:]
    if status != 0x00 and data:
        problems.append(f"additional response data with status {status:02X} (Table 3: empty)")
    return status, data, problems


def compact_answer(data: bytes) -> tuple[int, int, bytes]:
    """TS 102 226 v19 Table 5.1: commands executed, the last status word, its response data."""
    if len(data) < 3:
        raise ValueError(f"compact response data of {len(data)} octets")
    return data[0], int.from_bytes(data[1:3], "big"), data[3:]


def expanded_answer(data: bytes) -> tuple[int, list[tuple[bytes, int]], int | None]:
    """TS 102 226 v19 Tables 5.10 to 5.12: executed command TLVs, the R-APDUs, a Bad format TLV's error type."""
    top = read_tlvs(data)
    if len(top) != 1 or top[0][0] != TAG_RESPONSE_SCRIPT:
        raise ValueError(f"no Response Scripting template: {data.hex()}")
    executed = None
    rapdus = []
    bad = None
    for tag, value, _ in read_tlvs(top[0][1]):
        if tag == TAG_EXECUTED and executed is None and not rapdus:
            executed = int.from_bytes(value, "big")
        elif tag == TAG_R_APDU and len(value) >= 2:
            rapdus.append((value[:-2], int.from_bytes(value[-2:], "big")))
        elif tag == TAG_BAD_FORMAT and len(value) == 1:
            bad = value[0]
        else:
            raise ValueError(f"TLV {tag:02X} {value.hex()} in the Response Scripting template")
    if executed is None:
        raise ValueError("no number of executed command TLVs")
    return executed, rapdus, bad


def ps_template(fcp: bytes) -> tuple[bytes, list[int]] | None:
    """The PS_DO and the key references of the FCP's PS template DO 'C6' (TS 102 221 v18.4 clause 9.5.2, Tables 9.5, 9.6)."""
    top = read_tlvs(fcp)
    if len(top) != 1 or top[0][0] != 0x62:
        raise ValueError(f"no FCP template: {fcp.hex()}")
    c6 = [v for t, v, _ in read_tlvs(top[0][1]) if t == 0xC6]
    if len(c6) != 1:
        return None
    inner = read_tlvs(c6[0])
    if not inner or inner[0][0] != 0x90:
        raise ValueError(f"PS template DO without a PS_DO first: {c6[0].hex()}")
    refs = []
    for tag, value, _ in inner[1:]:
        if tag == 0x83 and len(value) == 1:
            refs.append(value[0])
        elif tag != 0x95:
            raise ValueError(f"TLV {tag:02X} in the PS template DO")
    return inner[0][1], refs


def registry_entries(data: bytes) -> list[dict]:
    """GlobalPlatform Application Data 'E3' templates (GP Card Specification v2.4 Table 11-36)."""
    out = []
    for tag, value, _ in read_tlvs(data):
        if tag != 0xE3:
            raise ValueError(f"TLV {tag:02X} in a GET STATUS response")
        out.append({t: v for t, v, _ in read_tlvs(value)})
    return out


def key_information(data: bytes) -> list[tuple[int, int, list[int]]]:
    """(key identifier, key version, key types) of each Key Information Data 'C0' in 'E0' (GP Card Specification v2.4
    Table 11-28; the deprecated extended structure of Table 11-29 when the type is 'FF xx')."""
    top = read_tlvs(data)
    if len(top) != 1 or top[0][0] != 0xE0:
        raise ValueError(f"no Key Information Template: {data.hex()}")
    out = []
    for tag, value, _ in read_tlvs(top[0][1]):
        if tag != 0xC0 or len(value) < 4:
            raise ValueError(f"TLV {tag:02X} {value.hex()} in the Key Information Template")
        types = []
        at = 2
        if value[2] == 0xFF:
            while at + 4 <= len(value) and value[at] == 0xFF:
                types.append(value[at + 1])
                at += 4
        else:
            if (len(value) - 2) % 2:
                raise ValueError(f"Key Information Data {value.hex()}")
            types = [value[i] for i in range(2, len(value), 2)]
        out.append((value[0], value[1], types))
    return out


def stored_object(sd, source: str, tag: int) -> bytes:
    """The data object with this tag the package stores in the SD: from sdPersoData, DGI '0070' (technical specification
    v3.4.1 clause 8.6.4, GP Card Specification v2.4 clause 11.1.12: a two-octet DGI, a one-octet length or 'FF' and two);
    from processData, STORE DATA commands whose P1 b5 b4 say DGI or BER-TLV (GP Card Specification v2.4 Table 11-89)."""
    found = None
    records = (sd.decoded["instance"].get("processData") if source == "processData" else sd.decoded.get("sdPersoData")) or []
    for record in records:
        record = bytes(record)
        try:
            if source == "processData":
                if len(record) < 5 or record[1] != 0xE2 or record[4] != len(record) - 5:
                    raise ValueError("no STORE DATA")
                structure = (record[2] >> 3) & 0x03
                body = record[5:]
                if structure == 0x02:
                    tlvs = read_tlvs(body)
                    found = next((whole for t, _, whole in reversed(tlvs) if t == tag), found)
                    continue
                if structure != 0x01:
                    raise ValueError("STORE DATA of no stated structure")
            else:
                body = record
            at = 0
            while at < len(body):
                dgi = int.from_bytes(body[at:at + 2], "big")
                n = body[at + 2]
                at += 3
                if n == 0xFF:
                    n = int.from_bytes(body[at:at + 2], "big")
                    at += 2
                value = body[at:at + n]
                at += n
                if dgi == 0x0070:
                    found = next((whole for t, _, whole in reversed(read_tlvs(value)) if t == tag), found)
        except (ValueError, IndexError) as error:
            raise Unread(f"#{source} record {record.hex()} does not read: {error}") from None
    if found is None:
        raise Unread(f"#{source} of the SD holds no data object '{tag:02X}'")
    return found


def hold(ctx, step, ans: Answer) -> list[str]:
    sent = ctx.store.get("scp80")
    if step.command is None or sent is None or sent.get("position") != step.command.position or sent.get("case") != ctx.case:
        raise Unread("no exchange of the command step this answer holds")
    if ctx.last is None or ctx.last[0] != sent["apdu"]:
        raise Unread("the last exchange is not the command step's")
    _, por, _ = ctx.last
    if sent["unread"]:
        return [sent["unread"]]
    if ans.kind == "code":
        if not por:
            return [] if ans.none_allowed else ["no Response Packet"]
        status, _, problems = read_response_packet(por, sent)
        if status not in ans.statuses:
            problems.append(f"status code {status:02X} ({status_name(status) if status >= 0 else '-'}), the step: "
                            + " or ".join(f"{s:02X} ({RESPONSE_STATUS[s]})" for s in sorted(ans.statuses)))
        return problems
    if not por:
        return [f"no Response Packet (envelope answered {sent['sw']:04X}, acknowledgement {sent['ack'].hex() or 'empty'}, "
                f"{sent['sms']} SMS-SUBMIT)"]
    status, data, problems = read_response_packet(por, sent)
    if status != 0x00:
        return problems + [f"status code {status:02X} ({status_name(status) if status >= 0 else '-'}), not 00 (PoR OK)"]
    try:
        if sent["format"] == "compact":
            executed, sw, rdata = compact_answer(data)
            rapdus = None
        else:
            executed, rapdus, bad = expanded_answer(data)
            if bad is not None:
                problems.append(f"Bad format TLV, error type {bad:02X}")
            if not rapdus:
                return problems + ["no R-APDU"]
            rdata, sw = rapdus[-1]
    except ValueError as error:
        return problems + [f"response data {data.hex()}: {error}"]
    names = sent["names"]
    if sw not in ans.sws:
        problems.append(f"last status word {sw:04X} ({STATUS_WORDS.get(sw, 'not in TS 102 221 v18.4 Table 10') if sw_known(sw) else 'unknown'}), "
                        f"the step: {' or '.join(f'{s:04X}' for s in sorted(ans.sws))}")
    if ans.kind == "fail":
        # The command list ends at the first error (TS 102 226 v19 clause 4, item 3): the failing SELECT is the last executed.
        if executed != len(names):
            problems.append(f"{executed} commands executed of {len(names)}")
        return problems
    # Every command executed and the last ended '90 00': none before it ended in an error (TS 102 226 v19 clause 4).
    if executed != len(names):
        problems.append(f"{executed} commands executed of {len(names)} ({', '.join(names)})")
    if ans.kind == "succeed":
        if len([n for n in names if n != "GET RESPONSE"]) != ans.count:
            problems.append(f"the step names {ans.count} commands, {len(names)} were sent")
        if ans.data is not None and rdata != ans.data:
            problems.append(f"response data {rdata.hex().upper()}, the step: {ans.data.hex().upper()}")
        return problems
    if ans.kind == "psdo":
        try:
            ps = ps_template(rdata)
        except ValueError as error:
            return problems + [str(error)]
        if ps is None:
            return problems + [f"no PS template DO in the FCP {rdata.hex()}"]
        psdo, refs = ps
        if len(refs) != len(ans.refs) or sorted(refs) != sorted(ans.refs):
            problems.append(f"key references {[f'{r:02X}' for r in refs]}, the step: {[f'{r:02X}' for r in ans.refs]}")
        for i, ref in enumerate(refs):
            if ref in ans.pins:
                bit = i // 8 < len(psdo) and bool(psdo[i // 8] & (0x80 >> (i % 8)))
                if bit != ans.pins[ref]:
                    problems.append(f"key reference {ref:02X} {'enabled' if bit else 'disabled'} in PS_DO {psdo.hex().upper()}, "
                                    f"the step: {'enabled' if ans.pins[ref] else 'disabled'}")
        return problems
    sd_element = element(ctx, sent["sd"])
    if ans.kind == "status":
        if ans.sd in ("MNO-SD", "SSD") or re.fullmatch(r"SSD-\d+", ans.sd):
            target = sd_named(ctx, ans.sd)
        else:
            raise Unread(f"AID of {ans.sd}")
        instance = target.decoded["instance"]
        aid = bytes(instance["instanceAID"])
        try:
            entries = registry_entries(rdata)
        except ValueError as error:
            return problems + [str(error)]
        mine = [e for e in entries if e.get(0x4F) == aid]
        if len(mine) != 1:
            return problems + [f"{len(mine)} entries with AID {aid.hex().upper()} in {rdata.hex()}"]
        entry = mine[0]
        lcs = ans.lcs if ans.lcs is not None else bytes(instance["lifeCycleState"])[0]
        state = entry.get(0x9F70, b"")
        if not (len(state) == 1 or (ans.second_byte and len(state) == 2)) or state[0] != lcs:
            problems.append(f"life cycle state {state.hex().upper()}, the step: {lcs:02X}{' (and a 2nd byte)' if ans.second_byte else ''}")
        privileges = bytes(instance["applicationPrivileges"])
        if entry.get(0xC5) != privileges:
            problems.append(f"privileges {entry.get(0xC5, b'').hex().upper()}, the package: {privileges.hex().upper()}")
        if 0xEA not in entry:
            problems.append("no SCP Registry Data 'EA' (TS 102 226 v19 Table 8.2)")
        return problems
    if ans.kind == "keys":
        try:
            info = key_information(rdata)
        except ValueError as error:
            return problems + [str(error)]
        for key in sd_element.decoded.get("keyList") or []:
            want = (bytes(key["keyIdentifier"])[0], bytes(key["keyVersionNumber"])[0], [bytes(c["keyType"])[0] for c in key["keyCompontents"]])
            if want not in info:
                problems.append(f"no key information {want[0]:02X} {want[1]:02X} {' '.join(f'{t:02X}' for t in want[2])} in {rdata.hex().upper()}")
        return problems
    if ans.kind == "data":
        want = stored_object(sd_element, ans.source, ans.tag)
        if rdata != want:
            problems.append(f"GET DATA answered {rdata.hex().upper()}, #{ans.source}: {want.hex().upper()}")
        return problems
    raise Unread(f"answer kind {ans.kind}")


def run(ctx, step) -> list[str]:
    if step.direction.startswith("T"):
        cmd = read_command(step.text)
        try:
            ensure_initialised(ctx)
            send_command(ctx, step, cmd)
        except (RuntimeError, ValueError) as error:
            # A terminal-side exchange that broke (a refused TERMINAL PROFILE, a FETCH or SEND SHORT MESSAGE that does
            # not read, the card process gone): the command step fails with it, and so does its answer step.
            ctx.last = (b"", b"", 0)
            ctx.store["scp80"] = {"position": step.position, "case": ctx.case, "apdu": b"", "unread": f"the exchange broke: {error}"}
            return [f"the exchange broke: {error}"]
        return []
    return hold(ctx, step, read_answer(step.text))


# ---------------------------------------------------------------------------------------------------------------------

def self_test() -> int:
    """The command packet of YggdraSIM's OTA shell (tests/ota_reference.py, case shell_fixture: SPI '16 21', KIc and KID
    '22', key version 2's keys of the reference) is the one this builder makes; and every family text reads."""
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tests"))
    import ota_reference

    fixture = ota_reference.CASES[0]
    kic_key, kid_key, cc = ota_reference.KEYS[2]
    packet = command_packet(0x16, 0x21, 0x22, 0x22, ota_reference.TAR, fixture.cntr, fixture.message,
                            KeySet("", 2, kic_key, kid_key, cc))
    at = fixture.apdu.index(bytes([0x02, 0x70, 0x00]))
    if fixture.apdu[at + 3:] != packet:
        print("FAILED the OTA shell's packet:", fixture.apdu[at + 3:].hex(), packet.hex())
        return 1
    print("held: the OTA shell's command packet")
    # The envelope and the SMS-DELIVER of the reference, built apart from this file, for the same user data.
    ud = bytes([0x02, 0x70, 0x00]) + packet
    if deliver_tpdu(ud) != ota_reference.deliver_tpdu(ud) or envelope(deliver_tpdu(ud)) != ota_reference.envelope(deliver_tpdu(ud)):
        print("FAILED the reference's SMS-DELIVER and ENVELOPE (SMS-PP DOWNLOAD)")
        return 1
    print("held: the reference's SMS-DELIVER and ENVELOPE")
    # A Response Packet over 2, 3 and 4 concatenated SMs as the reference's card side cuts it (its submit_uds), whole again.
    for size in (140, 300, 400):
        data = bytes(i & 0xFF for i in range(size))
        response = ota_reference.response_packet(SPI2, 0x12, 0x12, ota_reference.TAR, bytes(4) + b"\x07", 0, data)
        uds = ota_reference.submit_uds(response, 7)
        if len(uds) < 2 or response_packet_of(uds) != response or response_packet_of(list(reversed(uds))) != response:
            print(f"FAILED reassembling {len(uds)} SMs of a {len(response)}-octet Response Packet")
            return 1
    print("held: concatenated Response Packets of 2 to 4 SMs reassembled")
    return 0


def forms() -> int:
    import tca_steps

    texts: dict[str, list[str]] = {}
    for package in ("v3", "v2"):
        for case in tca_steps.cases_now(package):
            for s in tca_steps.case_steps(case, package):
                if s.family == "scp80":
                    norm = re.sub(r"'[0-9A-F ]+'|\b[0-9A-F]{2}\b|\b[0-9A-F]{6,}\b|\b\d+\b", "#", s.text)
                    texts.setdefault(norm, []).append(f"{case} {package} {s.number}")
    bad = 0
    for norm, where in sorted(texts.items()):
        s = next(x for x in tca_steps.case_steps(where[0].split()[0], where[0].split()[1]) if x.number == where[0].split()[2])
        ok = claims(s.text)
        bad += not ok
        print(f"{'claimed' if ok else 'NOT CLAIMED'} ({len(where)}: {', '.join(where)}): {norm[:150]}")
    print(f"{len(texts)} distinct texts, {len(texts) - bad} claimed")
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        raise SystemExit(self_test())
    if sys.argv[1:] == ["forms"]:
        raise SystemExit(forms())
    print(__doc__)
    raise SystemExit(2)
