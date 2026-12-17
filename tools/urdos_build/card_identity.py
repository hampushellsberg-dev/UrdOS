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

"""urdos-build: the identity born on the card (register page UX-93; core/include/urdos/ecasd.h).

The workstation card (urdos-host on a store image of `identity.form = "card"`) is driven through its standard input as a
terminal would drive a card: the ECASD selected, an SCP03 session of its EUM key set opened at C-MAC (GP Amendment D
v1.1.2 clauses 4.1.5, 6.2 and 6.2.4, the host's side of what core/src/scp03.c does on the card's), and STORE DATA (GPCS
v2.4 clause 11.11) carrying the ECASD's DGIs:

  request   DGI '0F41' with the curve: the card makes the curve's key pair once and answers a PKCS#10 request over it
            (RFC 2986), signed with the new key, the EID in its subject; asked again before its certificate, it answers a
            request over the same key;
  install   DGIs '0F11' / '0F12' (and '0F21' / '0F22' when an EUM certificate goes with them): the EUM's certificate of
            the request's key; the card holds it to the key it made, to its EID and to the EUM's chain, and ends its
            personalisation (the ECASD PERSONALIZED; no request after it).

The private key never leaves the card: no command answers it. The tool sends nothing to a board: urdos-host is the card.
"""
from __future__ import annotations

import os
import pathlib
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import algorithms

# SGP.02 v4.2 clause 2.2.3 and Annex H: the ECASD's AID.
ECASD_AID = bytes.fromhex("A0000005591010FFFFFFFF8900000200")
# The ECASD's DGIs (core/include/urdos/ecasd.h URDOS_ECASD_DGI_ROWS).
DGI_REQUEST = 0x0F41
DGI_CERT_EUICC = {"nist": 0x0F11, "brp": 0x0F12}
DGI_CERT_EUM = {"nist": 0x0F21, "brp": 0x0F22}
CURVE_NUMBER = {"nist": 1, "brp": 2}
CURVE_NAMES = {"secp256r1": "nist", "brainpoolP256r1": "brp"}
# Amendment D v1.1.2 Table 4-1: the derivation constants.
CARD_CRYPTOGRAM, HOST_CRYPTOGRAM, S_MAC = 0x00, 0x01, 0x06
# The data of one STORE DATA: 255 octets less the C-MAC.
BLOCK = 247


class CardRefused(Exception):
    """The card answered a status word other than the one the step needs."""

    def __init__(self, step: str, sw: bytes) -> None:
        super().__init__(f"{step}: the card answered '{sw.hex().upper()}'")
        self.step = step
        self.sw = sw


def ecasd_keys(item: bytes) -> tuple[int, bytes]:
    """The key version and Key-MAC of an `ecasd_keys` item (format '01', version, length, ENC, MAC, DEK): C-MAC alone
    needs no other key, and no command of this tool carries a key to cipher."""
    if len(item) < 3 or item[0] != 1 or item[2] not in (16, 24, 32) or len(item) != 3 + 3 * item[2]:
        raise ValueError("no ECASD key set (format 1, a key version, three AES keys of 16, 24 or 32 octets)")
    n = item[2]
    return item[1], item[3 + n:3 + 2 * n]


def derive(key: bytes, constant: int, context: bytes, octets: int) -> bytes:
    """Amendment D v1.1.2 clause 4.1.5: SP 800-108 in counter mode with CMAC; label, '00', L, the counter, the context."""
    out = b""
    counter = 1
    while len(out) < octets:
        c = cmac.CMAC(algorithms.AES(key))
        c.update(bytes(11) + bytes([constant, 0]) + (8 * octets).to_bytes(2, "big") + bytes([counter]) + context)
        out += c.finalize()
        counter += 1
    return out[:octets]


class HostCard:
    """urdos-host on a flash file, one command a line on its standard input; '61 XX' fetched with GET RESPONSE."""

    def __init__(self, host: pathlib.Path, flash: pathlib.Path) -> None:
        self.p = subprocess.Popen([str(host), "--flash", str(flash), "--stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True)
        self._write("on")

    def _write(self, line: str) -> None:
        assert self.p.stdin is not None
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()

    def send(self, apdu: bytes) -> tuple[bytes, bytes]:
        assert self.p.stdout is not None
        self._write(apdu.hex())
        answer = self.p.stdout.readline().strip().replace(" ", "")
        if len(answer) < 4:
            raise CardRefused("the card", b"")
        out = bytes.fromhex(answer)
        if out[-2] == 0x61:
            self._write(bytes([0x00, 0xC0, 0x00, 0x00, out[-1]]).hex())
            out = bytes.fromhex(self.p.stdout.readline().strip().replace(" ", ""))
        return out[:-2], out[-2:]

    def close(self) -> None:
        if self.p.stdin is not None:
            self.p.stdin.close()
        try:
            self.p.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait(timeout=10)

    def __enter__(self) -> "HostCard":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class EcasdSession:
    """The ECASD selected on the basic channel and an SCP03 session of its EUM key set at C-MAC (security level '01')."""

    def __init__(self, card: HostCard, item: bytes) -> None:
        self.card = card
        version, key_mac = ecasd_keys(item)
        _, sw = card.send(bytes([0x00, 0xA4, 0x04, 0x00, len(ECASD_AID)]) + ECASD_AID + b"\x00")
        if sw != b"\x90\x00":
            raise CardRefused("SELECT of the ECASD", sw)
        host_challenge = os.urandom(8)
        data, sw = card.send(bytes([0x80, 0x50, version, 0x00, 8]) + host_challenge + b"\x00")
        if sw != b"\x90\x00" or len(data) < 29 or data[10] != version or data[11] != 0x03:
            raise CardRefused("INITIALIZE UPDATE", sw)
        card_challenge, card_cryptogram = data[13:21], data[21:29]
        context = host_challenge + card_challenge
        self.s_mac = derive(key_mac, S_MAC, context, len(key_mac))
        if derive(self.s_mac, CARD_CRYPTOGRAM, context, 8) != card_cryptogram:
            raise CardRefused("the card cryptogram does not verify", sw)
        self.chaining = bytes(16)
        host_cryptogram = derive(self.s_mac, HOST_CRYPTOGRAM, context, 8)
        _, sw = self.send(bytes([0x84, 0x82, 0x01, 0x00]), host_cryptogram)
        if sw != b"\x90\x00":
            raise CardRefused("EXTERNAL AUTHENTICATE", sw)

    def send(self, header: bytes, data: bytes, le: bool = False) -> tuple[bytes, bytes]:
        """A command with its C-MAC (Amendment D v1.1.2 clause 6.2.4): CMAC over the chaining value, the header with Lc and the data."""
        apdu = bytes([header[0] | 0x04]) + header[1:4] + bytes([len(data) + 8]) + data
        c = cmac.CMAC(algorithms.AES(self.s_mac))
        c.update(self.chaining + apdu)
        self.chaining = c.finalize()
        return self.card.send(apdu + self.chaining[:8] + (b"\x00" if le else b""))

    def store(self, octets: bytes, le: bool = False) -> tuple[bytes, bytes]:
        """STORE DATA of DGIs in blocks (P1 '08' then '88' on the last, GPCS v2.4 Table 11-89); the last block's answer.

        With `le` the last block is an ISO case 4 command, P1 '89' (b1): the card answers data only so (clause 11.11.3.1).
        """
        blocks = [octets[i:i + BLOCK] for i in range(0, len(octets), BLOCK)] or [b""]
        for number, block in enumerate(blocks):
            last = number == len(blocks) - 1
            p1 = (0x89 if le else 0x88) if last else 0x08
            data, sw = self.send(bytes([0x80, 0xE2, p1, number]), block, le=last and le)
            if not last and sw != b"\x90\x00":
                return data, sw
        return data, sw


def dgi(number: int, value: bytes) -> bytes:
    """A DGI: its number, its length (one octet up to 254, else 'FF' and two; GPCS v2.4 Table 11-90), its value."""
    length = bytes([len(value)]) if len(value) < 0xFF else b"\xFF" + len(value).to_bytes(2, "big")
    return number.to_bytes(2, "big") + length + value


def request(host: pathlib.Path, flash: pathlib.Path, item: bytes, curve: str) -> x509.CertificateSigningRequest:
    """The card's request on `curve` ("nist" or "brp"), checked here as a PKCS#10 request signed by its own key."""
    with HostCard(host, flash) as card:
        session = EcasdSession(card, item)
        data, sw = session.store(dgi(DGI_REQUEST, bytes([CURVE_NUMBER[curve]])), le=True)
        if sw != b"\x90\x00":
            raise CardRefused(f"the request on {curve}", sw)
    csr = x509.load_der_x509_csr(data)
    if not csr.is_signature_valid:
        raise ValueError("the card's request does not verify under its own key")
    return csr


def install(host: pathlib.Path, flash: pathlib.Path, item: bytes, certificates: list[bytes], eum: list[bytes] | None = None) -> list[str]:
    """The eUICC certificates (and EUM certificates) in one sequence; the curves they were for."""
    octets = b""
    curves = []
    for der, table in [(d, DGI_CERT_EUICC) for d in certificates] + [(d, DGI_CERT_EUM) for d in (eum or [])]:
        key = x509.load_der_x509_certificate(der).public_key()
        name = CURVE_NAMES.get(key.curve.name) if isinstance(key, ec.EllipticCurvePublicKey) else None
        if name is None:
            raise ValueError("a certificate on a curve the card does not have")
        octets += dgi(table[name], der)
        if table is DGI_CERT_EUICC:
            curves.append(name)
    with HostCard(host, flash) as card:
        session = EcasdSession(card, item)
        _, sw = session.store(octets)
        if sw != b"\x90\x00":
            raise CardRefused("the certificates' sequence", sw)
    return curves
