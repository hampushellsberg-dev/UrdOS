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

"""UrdOS test: the UICC EAP client of ETSI TS 102 310 v9.1 with EAP-AKA (IETF RFC 4187) and EAP-AKA' (RFC
9048), against an EAP server of this script's own, on Python's hashlib, hmac and the cryptography package
(AES-CBC) and the second Milenage of tests/milenage_reference.py, none of which shares code with the card.

Usage: test_eap.py <urdos-pkgcard> <urdos-mkimage> <tools/upp2prov.py> <work dir>   (exit 77 without pySim or cryptography)

The profile is PROFILE_OPERATIONAL1 of SGP.23 v1.14 Annex E (tests/sgp33_download.py, pySim's SAIP values) with the
USIM's EF DIR record carrying TS 102 310's EAP objects ('73', 'A0', '80' EAP-AKA and EAP-AKA', '81' DF '6D35' and
'6D36', '82'), and two PE-EAP (TCA v3.4.1 clause 8.3.4.7) after the USIM: DF '6D35' for EAP-AKA, '6D36' for EAP-AKA',
EF PUId "0001010000000001" and EF Realm "example.test" in each. Encoded with pySim's ProfileElement, installed by the
card's interpreter (tests/pkg_card.c), then:

  1. EAP-AKA: EAP-Request/Identity; AKA-Identity with AT_ANY_ID_REQ, then AT_FULLAUTH_ID_REQ; AKA-Challenge with
     AT_BIDDING (the application offers EAP-AKA' too, RFC 9048 clause 4), AT_RESULT_IND, AT_CHECKCODE over the two
     rounds, AT_IV and AT_ENCR_DATA with AT_NEXT_PSEUDONYM, AT_NEXT_REAUTH_ID and AT_PADDING; the card's AT_RES,
     AT_CHECKCODE, AT_RESULT_IND and AT_MAC checked; AKA-Notification "Success" with AT_MAC; EAP-Success: EF EAPKEYS'
     MSK, EF EAPSTATUS, EF CurID, EF Ps and EF ReID as the server computes them.
  2. EAP-AKA fast re-authentication: EAP-Request/Identity answered with the identity of AT_NEXT_REAUTH_ID (and EF ReID
     emptied, a one-time identity), AKA-Reauthentication with AT_COUNTER, AT_NONCE_S, a next identity; the card's
     encrypted AT_COUNTER (its own random AT_IV) and AT_MAC over the packet and NONCE_S; the new MSK.
  3. The counter too small: AT_COUNTER_TOO_SMALL, then the full authentication the server falls back to, its keys
     derived with the fast re-authentication identity; no next identity: the state forgotten.
  4. Bidding down (AT_BIDDING's D bit set): Authentication-Reject, then EAP-Failure '98 62' and "Held"; AT_BIDDING
     missing and a wrong AT_CHECKCODE: Client-Error.
  5. EAP-AKA' in DF '6D36': the full authentication with the next identity, then the fast re-authentication (PRF' with
     K_re, "EAP-AKA' re-auth").
  6. The two routes: the same package with the USIM's EF ARR its own (the tool takes no linked template
     file) and EF UMPC's content given, made into an image by the card's interpreter (urdos-mkimage
     --package) and by tools/upp2prov.py's script: the two DF EAP and their files the same line by line of
     urdos-mkimage --list. (The USIM template's files the element leaves out differ between the routes.)
"""
from __future__ import annotations

import hashlib
import hmac
import pathlib
import subprocess
import sys

SKIP = 77
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "tools" / "vectors"))

AKA, PRIME = 0x17, 0x32
USIM_AID_HEX = "A0000000871002FF33FF018900000100"
PIN1 = "31323334FFFFFFFF"
PERMANENT = b"0001010000000001@example.test"
AMF = bytes.fromhex("8000")


def attr(t: int, value: bytes) -> bytes:
    """An attribute (RFC 4187 clause 8.1): type, length in four octets, the value padded with zeros."""
    n = 2 + len(value)
    pad = (4 - n % 4) % 4
    return bytes([t, (n + pad) // 4]) + value + bytes(pad)


def two(v: int) -> bytes:
    return v.to_bytes(2, "big")


def eap_packet(code: int, ident: int, body: bytes) -> bytes:
    return bytes([code, ident]) + two(4 + len(body)) + body


def aka_request(method: int, ident: int, subtype: int, attributes: bytes) -> bytes:
    return eap_packet(1, ident, bytes([method, subtype, 0, 0]) + attributes)


def attributes_of(packet: bytes) -> list[tuple[int, bytes, int]]:
    """(type, value after type and length, offset of the attribute) of an EAP-AKA packet."""
    out, at = [], 8
    while at < len(packet):
        size = packet[at + 1] * 4
        out.append((packet[at], packet[at + 2:at + size], at))
        at += size
    return out


class Server:
    """The EAP server's side of RFC 4187 and RFC 9048 for one application's key K and OPc (Milenage)."""

    def __init__(self, method: int, k: bytes, opc: bytes) -> None:
        import milenage_reference as mil

        self.mil = mil
        self.method = method
        self.k, self.opc = k, opc
        self.identity = b""
        self.checkcode = hashlib.sha1() if method == AKA else hashlib.sha256()
        self.k_encr = self.k_aut = self.mk = self.k_re = b""
        self.msk = b""

    # -- keys (RFC 4187 clause 7, RFC 9048 clause 3.3) --
    def prf(self, xkey: bytes, n: int) -> bytes:
        import crypto_sha1

        return crypto_sha1.prf(xkey, n)

    @staticmethod
    def prf_prime(key: bytes, s: bytes, n: int) -> bytes:
        out, t, i = b"", b"", 1
        while len(out) < n:
            t = hmac.new(key, t + s + bytes([i]), hashlib.sha256).digest()
            out += t
            i += 1
        return out[:n]

    def challenge_vector(self, sqn: bytes, rand: bytes, name: bytes = b"") -> tuple[bytes, bytes]:
        """AUTN and XRES; the keys of the full authentication with the identity the exchange used."""
        f = self.mil.milenage(self.k, self.opc, rand, sqn, AMF)
        autn = bytes(a ^ b for a, b in zip(sqn, f["f5"])) + AMF + f["f1"]
        ck, ik = f["f3"], f["f4"]
        if self.method == AKA:
            self.mk = hashlib.sha1(self.identity + ik + ck).digest()
            x = self.prf(self.mk, 160)
            self.k_encr, self.k_aut, self.msk = x[:16], x[16:32], x[32:96]
        else:
            s = b"\x20" + name + two(len(name)) + autn[:6] + b"\x00\x06"
            ck_ik = hmac.new(ck + ik, s, hashlib.sha256).digest()
            mk = self.prf_prime(ck_ik[16:] + ck_ik[:16], b"EAP-AKA'" + self.identity, 208)
            self.k_encr, self.k_aut, self.k_re, self.msk = mk[:16], mk[16:48], mk[48:80], mk[80:144]
        return autn, f["f2"]

    def reauth_keys(self, counter: int, nonce: bytes) -> None:
        if self.method == AKA:
            xkey = hashlib.sha1(self.identity + two(counter) + nonce + self.mk).digest()
            self.msk = self.prf(xkey, 128)[:64]
        else:
            self.msk = self.prf_prime(self.k_re, b"EAP-AKA' re-auth" + self.identity + two(counter) + nonce, 128)[:64]

    # -- AT_MAC, AT_ENCR_DATA --
    def mac(self, packet: bytes, mac_at: int, extra: bytes = b"") -> bytes:
        zeroed = packet[:mac_at + 4] + bytes(16) + packet[mac_at + 20:]
        h = hashlib.sha1 if self.method == AKA else hashlib.sha256
        return hmac.new(self.k_aut, zeroed + extra, h).digest()[:16]

    def with_mac(self, packet: bytes, extra: bytes = b"") -> bytes:
        """The packet whose last attribute is AT_MAC of zeros, its MAC filled in."""
        at = len(packet) - 20
        return packet[:at + 4] + self.mac(packet, at, extra)

    def mac_holds(self, packet: bytes, extra: bytes = b"") -> bool:
        for t, value, at in attributes_of(packet):
            if t == 11:
                return value[2:18] == self.mac(packet, at, extra)
        return False

    def encrypt(self, iv: bytes, plain: bytes) -> bytes:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        e = Cipher(algorithms.AES(self.k_encr), modes.CBC(iv)).encryptor()
        return e.update(plain) + e.finalize()

    def decrypt(self, iv: bytes, data: bytes) -> bytes:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        d = Cipher(algorithms.AES(self.k_encr), modes.CBC(iv)).decryptor()
        return d.update(data) + d.finalize()

    @staticmethod
    def padded(plain: bytes) -> bytes:
        """AT_PADDING to a multiple of sixteen (RFC 4187 clause 10.12)."""
        n = (16 - len(plain) % 16) % 16
        return plain + (bytes([6, n // 4]) + bytes(n - 2) if n else b"")


class Card:
    def __init__(self, pkgcard: str, package: pathlib.Path) -> None:
        self.p = subprocess.Popen([pkgcard, str(package)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.installed = self.p.stdout.readline().strip() == "installed: yes"

    def apdu(self, hex_text: str) -> tuple[bytes, int]:
        self.p.stdin.write(hex_text.replace(" ", "") + "\n")
        self.p.stdin.flush()
        out = bytes.fromhex(self.p.stdout.readline().strip())
        data, sw = out[:-2], int.from_bytes(out[-2:], "big")
        if sw >> 8 == 0x61:
            return self.apdu(f"00C00000{sw & 0xFF:02X}")
        return data, sw

    def eap(self, packet: bytes) -> tuple[bytes, int]:
        return self.apdu(f"00880000{len(packet):02X}" + packet.hex())

    def read(self, fid: int, size: int) -> bytes:
        self.apdu(f"00A4000C02{fid:04X}")
        data, _sw = self.apdu(f"00B00000{size:02X}")
        return data

    def close(self) -> None:
        self.p.stdin.close()
        self.p.wait(timeout=30)


def package(own_arr: bool = False) -> bytes:
    from pySim.esim import saip
    import sgp33_download as dl

    def eap_element(number: int, fid: str) -> tuple:
        fd = lambda size: ("fileDescriptor", {"efFileSize": bytes.fromhex(size)})  # noqa: E731
        return ("eap", {"eap-header": {"identification": number}, "templateID": "2.23.143.1.2.12",
                        "df-eap": [("fileDescriptor", {"fileID": bytes.fromhex(fid), "pinStatusTemplateDO": bytes.fromhex("01810A")})],
                        "ef-eapkeys": [fd("84")], "ef-eapstatus": [],
                        "ef-puid": [fd("20"), ("fillFileContent", b"0001010000000001")],
                        "ef-ps": [fd("20")], "ef-curid": [fd("40")], "ef-reid": [fd("40")],
                        "ef-realm": [fd("10"), ("fillFileContent", bytes([12]) + b"example.test")]})

    # Tables 5.1 to 5.3: '73' { 'A0' { '80' EAP-AKA and EAP-AKA', '81' their DFs, '82' the label } } in the USIM's record.
    record = bytes.fromhex("61" "2F" "4F10" + USIM_AID_HEX + "50045553494D" "7315" "A013" "80021732" "81046D356D36" "8207") + b"EAP-AKA"
    elements = dl.profile_elements(1)
    out = b""
    mf_arr: list = []
    for kind, value in elements:
        if kind == "mf":
            value["ef-dir"] = [("fileDescriptor", {"fileDescriptor": bytes.fromhex("42210040"), "efFileSize": bytes.fromhex("80")}),
                               ("fillFileContent", record)]
            if own_arr:
                value["ef-umpc"] = [("fillFileContent", bytes.fromhex("0AFF000000"))]
                mf_arr = [t for t in value["ef-arr"] if t[0] != "fileDescriptor"]
        if kind == "usim" and own_arr:
            value["ef-arr"] = [("fileDescriptor", {"fileDescriptor": bytes.fromhex("42210025"), "efFileSize": bytes.fromhex("022B")})] + mf_arr
        if kind == "akaParameter":
            out += saip.asn1.encode("ProfileElement", (kind, value))
            out += saip.asn1.encode("ProfileElement", eap_element(40, "6D35"))
            out += saip.asn1.encode("ProfileElement", eap_element(41, "6D36"))
            continue
        out += saip.asn1.encode("ProfileElement", (kind, value))
    return out


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__)
        return 2
    pkgcard, mkimage, upp2prov, work = sys.argv[1], sys.argv[2], sys.argv[3], pathlib.Path(sys.argv[4]).resolve()
    try:
        from pySim.esim import saip  # noqa: F401
        import cryptography  # noqa: F401
    except ImportError:
        print("skipped: pySim or cryptography is missing")
        return SKIP
    work.mkdir(parents=True, exist_ok=True)
    pkg = work / "eap.der"
    pkg.write_bytes(package())
    failures = checks = 0

    def check(what: str, ok: bool, detail: str = "") -> None:
        nonlocal failures, checks
        checks += 1
        print(("ok    " if ok else "FAIL  ") + what + ("" if ok else f": {detail}"))
        failures += 0 if ok else 1

    card = Card(pkgcard, pkg)
    check("the profile with two PE-EAP installed", card.installed)
    if not card.installed:
        return 1
    k = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    opc = bytes.fromhex("0102030405060708090A0B0C0D0E0F00")
    seq = [0]

    def sqn() -> bytes:
        seq[0] += 1
        return (seq[0] << 5).to_bytes(6, "big")

    card.apdu("00A4040C10" + USIM_AID_HEX)
    card.apdu("0020000108" + PIN1)
    card.apdu("00A4000C026D35")

    # 1. EAP-AKA, the full authentication with everything the challenge may carry.
    s = Server(AKA, k, opc)
    data, sw = card.eap(eap_packet(1, 1, b"\x01"))
    check("EAP-Request/Identity: the permanent identity of EF PUId and EF Realm", sw == 0x9000 and data == eap_packet(2, 1, b"\x01" + PERMANENT),
          f"{sw:04X} {data.hex()}")
    rounds = []
    for ident, req_type in ((2, 13), (3, 17)):
        req = aka_request(AKA, ident, 5, attr(req_type, b"\0\0"))
        data, sw = card.eap(req)
        ids = [v for t, v, _ in attributes_of(data) if t == 14] if sw == 0x9000 else []
        check(f"AKA-Identity with attribute {req_type}: AT_IDENTITY the permanent identity",
              len(ids) == 1 and ids[0][2:2 + int.from_bytes(ids[0][:2], "big")] == PERMANENT, f"{sw:04X} {data.hex()}")
        s.checkcode.update(req)
        s.checkcode.update(data)
    s.identity = PERMANENT
    rand = bytes(range(16))
    autn, xres = s.challenge_vector(sqn(), rand)
    iv = bytes([0x11] * 16)
    plain = s.padded(attr(132, two(7) + b"pseudo1") + attr(133, two(20) + b"reauth1@example.test"))
    req = aka_request(AKA, 4, 1, attr(1, b"\0\0" + rand) + attr(2, b"\0\0" + autn) + attr(136, b"\x00\x00") + attr(135, b"\0\0") +
                      attr(134, b"\0\0" + s.checkcode.digest()) + attr(129, b"\0\0" + iv) + attr(130, b"\0\0" + s.encrypt(iv, plain)) +
                      attr(11, b"\0\0" + bytes(16)))
    req = s.with_mac(req)
    data, sw = card.eap(req)
    got = {t: v for t, v, _ in attributes_of(data)} if sw == 0x9000 and len(data) > 8 else {}
    check("AKA-Challenge answered: AT_RES is XRES", sw == 0x9000 and data[5:6] == b"\x01" and 3 in got and got[3][2:2 + len(xres)] == xres,
          f"{sw:04X} {data.hex()}")
    check("AKA-Challenge: the card's AT_CHECKCODE is the rounds' SHA-1", got.get(134, b"")[2:] == s.checkcode.digest(), str(got.get(134)))
    check("AKA-Challenge: AT_RESULT_IND", 135 in got)
    check("AKA-Challenge: the card's AT_MAC holds (HMAC-SHA1-128 with K_aut)", s.mac_holds(data))
    _d, sw = card.eap(eap_packet(3, 5, b""))
    check("with AT_RESULT_IND, EAP-Success before the notification: discarded (RFC 4187 clause 6.3.4)", sw == 0x6200, f"{sw:04X}")
    data, sw = card.eap(s.with_mac(aka_request(AKA, 5, 12, attr(12, two(0x8000)) + attr(11, b"\0\0" + bytes(16)))))
    check("AKA-Notification Success: answered with AT_MAC", sw == 0x9000 and data[5] == 12 and s.mac_holds(data), f"{sw:04X} {data.hex()}")
    _d, sw = card.eap(eap_packet(4, 6, b""))
    check("after the success indications, EAP-Failure: discarded (RFC 3748 clause 4.2)", sw == 0x6200, f"{sw:04X}")
    _d, sw = card.eap(eap_packet(3, 6, b""))
    check("EAP-Success", sw == 0x9000, f"{sw:04X}")
    check("EF EAPKEYS: '80 40' and the MSK (RFC 4187 clause 7), 'FF' after", card.read(0x4F01, 0x84) == b"\x80\x40" + s.msk + b"\xFF" * 66)
    card.apdu("00A4000C026D35")
    check("EF EAPSTATUS: '02' Authenticated", card.read(0x4F02, 1) == b"\x02")
    card.apdu("00A4000C026D35")
    check("EF CurID: the permanent identity, type '00'", card.read(0x4F20, 0x40)[:2 + len(PERMANENT)] == b"\x00" + bytes([len(PERMANENT)]) + PERMANENT)
    card.apdu("00A4000C026D35")
    check("EF Ps: the pseudonym of AT_NEXT_PSEUDONYM", card.read(0x4F04, 0x20) == b"pseudo1" + b"\xFF" * 25)
    card.apdu("00A4000C026D35")
    check("EF ReID: '80' the next identity, '81' the counter 1", card.read(0x4F21, 0x40)[:26] == b"\x80\x14reauth1@example.test\x81\x02\x00\x01")
    card.apdu("00A4000C026D35")

    # 2. The fast re-authentication.
    data, sw = card.eap(eap_packet(1, 7, b"\x01"))
    check("EAP-Request/Identity: the fast re-authentication identity", data == eap_packet(2, 7, b"\x01reauth1@example.test"), data.hex())
    check("EF ReID emptied (a one-time identity)", card.read(0x4F21, 0x40) == b"\xFF" * 0x40)
    card.apdu("00A4000C026D35")
    s.identity = b"reauth1@example.test"
    nonce = bytes([0x5A] * 16)
    iv = bytes([0x22] * 16)
    plain = s.padded(attr(19, two(1)) + attr(21, b"\0\0" + nonce) + attr(133, two(20) + b"reauth2@example.test"))
    req = s.with_mac(aka_request(AKA, 8, 13, attr(129, b"\0\0" + iv) + attr(130, b"\0\0" + s.encrypt(iv, plain)) + attr(11, b"\0\0" + bytes(16))))
    data, sw = card.eap(req)
    got = {t: v for t, v, _ in attributes_of(data)} if sw == 0x9000 and len(data) > 8 else {}
    inner = s.decrypt(got[129][2:], got[130][2:]) if 129 in got and 130 in got else b""
    check("AKA-Reauthentication answered: the card's AT_IV is not the server's", 129 in got and got[129][2:] != iv)
    check("AKA-Reauthentication: AT_ENCR_DATA is AT_COUNTER 1 and AT_PADDING of zeros", inner == attr(19, two(1)) + bytes([6, 3]) + bytes(10), inner.hex())
    check("AKA-Reauthentication: AT_MAC over the packet and NONCE_S", s.mac_holds(data, nonce))
    _d, sw = card.eap(eap_packet(3, 9, b""))
    s.reauth_keys(1, nonce)
    check("fast re-authentication: EF EAPKEYS' MSK from XKEY' = SHA1(Identity|counter|NONCE_S|MK)",
          sw == 0x9000 and card.read(0x4F01, 0x84)[:66] == b"\x80\x40" + s.msk)
    card.apdu("00A4000C026D35")
    check("EF CurID: type '02', the fast re-authentication identity", card.read(0x4F20, 0x40)[:22] == b"\x02\x14reauth1@example.test")
    card.apdu("00A4000C026D35")
    check("EF ReID: the next identity, the counter 2", card.read(0x4F21, 0x40)[:26] == b"\x80\x14reauth2@example.test\x81\x02\x00\x02")
    card.apdu("00A4000C026D35")

    # 3. The counter too small, and the full authentication after it.
    data, sw = card.eap(eap_packet(1, 10, b"\x01"))
    s.identity = b"reauth2@example.test"
    check("the second fast re-authentication identity offered", data == eap_packet(2, 10, b"\x01" + s.identity), data.hex())
    plain = s.padded(attr(19, two(1)) + attr(21, b"\0\0" + nonce))
    req = s.with_mac(aka_request(AKA, 11, 13, attr(129, b"\0\0" + iv) + attr(130, b"\0\0" + s.encrypt(iv, plain)) + attr(11, b"\0\0" + bytes(16))))
    data, sw = card.eap(req)
    got = {t: v for t, v, _ in attributes_of(data)} if sw == 0x9000 and len(data) > 8 else {}
    inner = s.decrypt(got[129][2:], got[130][2:]) if 129 in got and 130 in got else b""
    check("counter 1 below the card's 2: AT_COUNTER_TOO_SMALL and AT_COUNTER 1", inner[:8] == attr(20, b"\0\0") + attr(19, two(1)), inner.hex())
    check("counter too small: AT_MAC over the packet and NONCE_S", s.mac_holds(data, nonce))
    autn, xres = s.challenge_vector(sqn(), bytes(range(16, 32)))
    req = s.with_mac(aka_request(AKA, 12, 1, attr(1, b"\0\0" + bytes(range(16, 32))) + attr(2, b"\0\0" + autn) + attr(136, b"\0\0") +
                                 attr(11, b"\0\0" + bytes(16))))
    data, sw = card.eap(req)
    check("the full authentication after it, keys of the fast re-authentication identity", sw == 0x9000 and s.mac_holds(data), f"{sw:04X} {data.hex()}")
    _d, sw = card.eap(eap_packet(3, 13, b""))
    check("its MSK", sw == 0x9000 and card.read(0x4F01, 0x84)[:66] == b"\x80\x40" + s.msk)
    card.apdu("00A4000C026D35")
    check("no next identity given: EF ReID empty, the state forgotten", card.read(0x4F21, 0x40) == b"\xFF" * 0x40)
    card.apdu("00A4000C026D35")
    data, sw = card.eap(eap_packet(1, 14, b"\x01"))
    check("next EAP-Request/Identity: the pseudonym of EF Ps", data == eap_packet(2, 14, b"\x01pseudo1@example.test"), data.hex())

    # 4. Bidding down, AT_BIDDING missing, a wrong checkcode.
    s.identity = b"pseudo1@example.test"
    autn, _x = s.challenge_vector(sqn(), bytes(range(32, 48)))
    req = s.with_mac(aka_request(AKA, 15, 1, attr(1, b"\0\0" + bytes(range(32, 48))) + attr(2, b"\0\0" + autn) + attr(136, b"\x80\x00") +
                                 attr(11, b"\0\0" + bytes(16))))
    data, sw = card.eap(req)
    check("AT_BIDDING with D set: Authentication-Reject (RFC 9048 clause 4)", sw == 0x9000 and data == eap_packet(2, 15, bytes([AKA, 2, 0, 0])), data.hex())
    _d, sw = card.eap(eap_packet(4, 15, b""))
    check("EAP-Failure: '98 62'", sw == 0x9862, f"{sw:04X}")
    check("EF EAPSTATUS: '03' Held", card.read(0x4F02, 1) == b"\x03")
    card.apdu("00A4000C026D35")
    card.eap(eap_packet(1, 16, b"\x01"))
    autn, _x = s.challenge_vector(sqn(), bytes(range(48, 64)))
    req = s.with_mac(aka_request(AKA, 17, 1, attr(1, b"\0\0" + bytes(range(48, 64))) + attr(2, b"\0\0" + autn) + attr(11, b"\0\0" + bytes(16))))
    data, sw = card.eap(req)
    check("AT_BIDDING missing where the application offers EAP-AKA' (Table 2's '1'): Client-Error",
          data == eap_packet(2, 17, bytes([AKA, 14, 0, 0]) + attr(22, two(0))), data.hex())
    card.eap(eap_packet(1, 18, b"\x01"))
    autn, _x = s.challenge_vector(sqn(), bytes(range(64, 80)))
    req = s.with_mac(aka_request(AKA, 19, 1, attr(1, b"\0\0" + bytes(range(64, 80))) + attr(2, b"\0\0" + autn) + attr(136, b"\0\0") +
                                 attr(134, b"\0\0" + bytes(20)) + attr(11, b"\0\0" + bytes(16))))
    data, sw = card.eap(req)
    check("an AT_CHECKCODE that is not the rounds' (none were): Client-Error", data == eap_packet(2, 19, bytes([AKA, 14, 0, 0]) + attr(22, two(0))),
          data.hex())
    # The notification "Success" where the challenge had no AT_RESULT_IND: unexpected (clause 6.2), Client-Error.
    data, sw = card.eap(eap_packet(1, 30, b"\x01"))
    s.identity = b"pseudo1@example.test"
    autn, _x = s.challenge_vector(sqn(), bytes(range(96, 112)))
    data, sw = card.eap(s.with_mac(aka_request(AKA, 31, 1, attr(1, b"\0\0" + bytes(range(96, 112))) + attr(2, b"\0\0" + autn) +
                                               attr(136, b"\0\0") + attr(11, b"\0\0" + bytes(16)))))
    check("a challenge without AT_RESULT_IND answered", sw == 0x9000 and s.mac_holds(data), f"{sw:04X} {data.hex()}")
    data, sw = card.eap(s.with_mac(aka_request(AKA, 32, 12, attr(12, two(0x8000)) + attr(11, b"\0\0" + bytes(16)))))
    check("then the notification Success: Client-Error", data == eap_packet(2, 32, bytes([AKA, 14, 0, 0]) + attr(22, two(0))), data.hex())
    _d, sw = card.eap(eap_packet(3, 33, b""))
    check("and EAP-Success after it: discarded", sw == 0x6200, f"{sw:04X}")

    # 5. EAP-AKA' in DF '6D36'.
    card.apdu("00A4040C10" + USIM_AID_HEX)
    card.apdu("00A4000C026D36")
    p = Server(PRIME, k, opc)
    req = aka_request(PRIME, 20, 5, attr(10, b"\0\0"))
    data, sw = card.eap(req)
    p.identity = PERMANENT
    autn, xres = p.challenge_vector(sqn(), bytes(range(80, 96)), b"WLAN")
    iv = bytes([0x33] * 16)
    plain = p.padded(attr(133, two(20) + b"reauthp@example.test"))
    req = p.with_mac(aka_request(PRIME, 21, 1, attr(1, b"\0\0" + bytes(range(80, 96))) + attr(2, b"\0\0" + autn) + attr(24, two(1)) +
                                 attr(23, two(4) + b"WLAN") + attr(129, b"\0\0" + iv) + attr(130, b"\0\0" + p.encrypt(iv, plain)) +
                                 attr(11, b"\0\0" + bytes(16))))
    data, sw = card.eap(req)
    got = {t: v for t, v, _ in attributes_of(data)} if sw == 0x9000 and len(data) > 8 else {}
    check("EAP-AKA': AT_RES and AT_MAC (HMAC-SHA-256-128)", got.get(3, b"")[2:2 + len(xres)] == xres and p.mac_holds(data), f"{sw:04X} {data.hex()}")
    _d, sw = card.eap(eap_packet(3, 22, b""))
    check("EAP-AKA': EF EAPKEYS' MSK of PRF'", sw == 0x9000 and card.read(0x4F01, 0x84)[:66] == b"\x80\x40" + p.msk)
    card.apdu("00A4000C026D36")
    data, sw = card.eap(eap_packet(1, 23, b"\x01"))
    check("EAP-AKA': the fast re-authentication identity offered", data == eap_packet(2, 23, b"\x01reauthp@example.test"), data.hex())
    p.identity = b"reauthp@example.test"
    nonce = bytes([0x6B] * 16)
    plain = p.padded(attr(19, two(1)) + attr(21, b"\0\0" + nonce))
    req = p.with_mac(aka_request(PRIME, 24, 13, attr(129, b"\0\0" + iv) + attr(130, b"\0\0" + p.encrypt(iv, plain)) + attr(11, b"\0\0" + bytes(16))))
    data, sw = card.eap(req)
    check("EAP-AKA' re-authentication: AT_MAC over the packet and NONCE_S", sw == 0x9000 and p.mac_holds(data, nonce), f"{sw:04X} {data.hex()}")
    _d, sw = card.eap(eap_packet(3, 25, b""))
    p.reauth_keys(1, nonce)
    check("EAP-AKA' re-authentication: MSK = PRF'(K_re, \"EAP-AKA' re-auth\"|Identity|counter|NONCE_S)",
          sw == 0x9000 and card.read(0x4F01, 0x84)[:66] == b"\x80\x40" + p.msk)
    card.close()

    # 6. The two routes.
    routes = work / "routes.der"
    routes.write_bytes(package(own_arr=True))
    image, oracle, script = work / "routes.card.img", work / "routes.oracle.img", work / "routes.prov"
    for f in (image, oracle, script):
        f.unlink(missing_ok=True)
    made = subprocess.run([mkimage, "--package", str(routes), str(image)], capture_output=True, text=True)
    converted = subprocess.run([sys.executable, upp2prov, str(routes), str(script)], capture_output=True, text=True)
    built = subprocess.run([mkimage, str(script), str(oracle)], capture_output=True, text=True) if converted.returncode == 0 else None
    check("the two routes: the card's interpreter installs it", made.returncode == 0, made.stderr[-300:])
    check("the two routes: tools/upp2prov.py converts it (PE-EAP from the template table)", converted.returncode == 0, converted.stderr[-300:])
    check("the two routes: urdos-mkimage builds the script", built is not None and built.returncode == 0, "" if built is None else built.stderr[-300:])
    if made.returncode == 0 and built is not None and built.returncode == 0:
        def eap_lines(img: pathlib.Path) -> list[str]:
            out = subprocess.run([mkimage, "--list", str(img)], capture_output=True, text=True).stdout
            return sorted(line for line in out.splitlines() if "/6D35" in line or "/6D36" in line or line.startswith("file 3F00/2F00 "))
        ours, theirs = eap_lines(image), eap_lines(oracle)
        check("the two routes: EF DIR, both DF EAP and their files the same, line by line", ours == theirs and len(ours) == 17,
              f"{len(ours)} and {len(theirs)} lines; first differing: {sorted(set(ours) ^ set(theirs))[:1]}")
    print(f"test_eap.py: {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
