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

"""UrdOS test: SCP11b and SCP11a with a profile's MNO-SD on the workstation
card (A102), the off-card entity made of Python's `cryptography` and pySim.

Usage: test_scp11.py <urdos-mkimage> <urdos-host> <work directory>

The card is urdos-host on tests/data/reference.prov with an MNO-SD that holds SK.SD.ECKA for SCP11b (GP Amendment F v1.2
clause 5.1: KID '13', here KVN '18' of CIC v2.1 Table 4-1's '18' to '1F'), a P-256 key made here and written by the image
tool's STORE DATA of DGIs '00B9' and '8137' (GPCS v2.4 Tables 11-102 to 11-105), and its SIN and SDIN ('42', '45').

The OCE side shares no code with the card: its ephemeral key, the two ECKA shared secrets (TR-03111 v2.1 clause 4.3.1)
and the X9.63 KDF with SHA-256 (clause 3.1.2) are `cryptography`'s (ECDH, X963KDF), the receipt (Table 6-19) its AES
CMAC; the session after INTERNAL AUTHENTICATE is pySim's SCP03 secure messaging on those session keys with the receipt as
the first MAC chaining value (clauses 4.4, 5.3.2). What is checked:

  - INTERNAL AUTHENTICATE (clause 6.6) at '34' and '3C', AES-128 and AES-256, with and without the Host and Card IDs
    (Table 6-2 b3; SharedInfo of clause 6.5.2.3: HostID-LV, SIN-LV, SDIN-LV): the card's receipt equal to the one
    computed here, and commands of the session (GET DATA 'E0') whose R-MAC (and R-ENCRYPTION) pySim verifies;
  - the session is not AUTHENTICATED (clause 4.7: SCP11b gives "C_MAC and R_MAC"): DELETE refused '6982';
  - the refusals of Tables 6-25 and 6-17: no SK.SD.ECKA at the KVN or KID ('6A88'), a qualifier, a key type, an SCP
    identifier or variant, '84' without b3 or b3 without '84', a point off the curve ('6A80'), P1 b8 ('6A86');
  - INTERNAL AUTHENTICATE ends an SCP03 session on the channel (clause 6.6.1), and a new one ends it again;
  - BEGIN R-MAC SESSION is refused in an SCP11 session (clause 4.4: "shall not be supported by SCP11").

Needs the Python that has pySim and cryptography.
"""
from __future__ import annotations

import logging
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

from cryptography.hazmat.primitives import cmac, hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.ciphers import algorithms  # noqa: E402
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF  # noqa: E402

try:
    import pySim.log  # noqa: E402
    from pySim.global_platform import GpCardKeyset  # noqa: E402
    from pySim.global_platform.scp import SCP03, Scp03SessionKeys  # noqa: E402
except ImportError as missing:  # pySim not in this Python: skipped, and named
    print(f"skipped: test_scp11: {missing}")
    sys.exit(77)

pySim.log.PySimLogger.setup(lambda *a, **k: None)
pySim.log.PySimLogger.set_level(logging.WARNING)

MNO_SD = "A000000151000000"
KVN = 0x18
KID = 0x13
SIN = bytes.fromhex("4D4E4F")
SDIN = bytes.fromhex("0102")
SCP03_KEYS = {"enc": "40" * 16, "mac": "50" * 16, "dek": "60" * 16}


def tlv(tag: bytes, value: bytes) -> bytes:
    assert len(value) < 0x80
    return tag + bytes([len(value)]) + value


def point(key: ec.EllipticCurvePublicKey) -> bytes:
    n = key.public_numbers()
    return b"\x04" + n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")


def sk_ca_dgis(sk: ec.EllipticCurvePrivateKey, ca: ec.EllipticCurvePrivateKey, dek: bytes | None = None, kid: int = 0x11) -> tuple[str, str]:
    """The DGIs of SK.SD.ECKA KID '11' ('00B9', '8137', its value ciphered under `dek` when given) and of PK.CA-KLOC.ECDSA KID '10'."""
    d = sk.private_numbers().private_value.to_bytes(32, "big")
    if dek is not None:
        from cryptography.hazmat.primitives.ciphers import Cipher, modes
        # Amd D v1.1.2 clause 6.2.8 (the card's core/src/scp03.c urdos_scp03_decrypt_sensitive): AES-CBC, Key-DEK, zero ICV.
        enc = Cipher(algorithms.AES(dek), modes.CBC(b"\x00" * 16)).encryptor()
        d = enc.update(d) + enc.finalize()
    b9 = "B706" + f"8201{kid:02X}" + f"8301{KVN:02X}" + "B9099501428001B1810120" + "B9068001F0850100"
    sk_line = f"00B9{len(bytes.fromhex(b9)):02X}{b9}8137{len(d):02X}{d.hex().upper()}"
    b9 = "B706" + "820110" + f"8301{KVN:02X}" + "B9099501828001B0810141" + "B9068001F0850100"
    ca_line = f"00B9{len(bytes.fromhex(b9)):02X}{b9}003641{point(ca.public_key()).hex().upper()}"
    return sk_line, ca_line


def sk_ca_lines(sk: ec.EllipticCurvePrivateKey, ca: ec.EllipticCurvePrivateKey) -> list[str]:
    return [f"store sd=0 dgis={line}" for line in sk_ca_dgis(sk, ca)]


def provisioning(sk: ec.EllipticCurvePrivateKey, ca: ec.EllipticCurvePrivateKey | None = None) -> str:
    base = (ROOT / "tests/data/reference.prov").read_text(encoding="ascii").splitlines()
    tail = [line for line in base if line.startswith("seed ") or line == "end"]
    lines = [line for line in base if line not in tail]
    lines += [f"sd   index=0 aid={MNO_SD} privileges=82DC00 lcs=0F"]
    for ident, value in enumerate(("40" * 16, "50" * 16, "60" * 16), start=1):
        lines.append(f"key  sd=0 version=30 id={ident:02X} type=88 mac=08 data={value}")
    # GPCS v2.4 Tables 11-102, 11-104, 11-105: 'B7' KID and KVN, 'B9' of the private key and of its reference, then '8137'.
    b9 = "B706" + f"8201{KID:02X}" + f"8301{KVN:02X}" + "B9099501428001B1810120" + "B9068001F0850100"
    d = sk.private_numbers().private_value.to_bytes(32, "big").hex().upper()
    lines.append(f"store sd=0 dgis=00B9{len(bytes.fromhex(b9)):02X}{b9}813720{d}")
    lines.append(f"store sd=0 tlvs=42{len(SIN):02X}{SIN.hex().upper()}45{len(SDIN):02X}{SDIN.hex().upper()}")
    if ca is not None:
        # SCP11a (Amd F 5.1): SK.SD.ECKA KID '11' (the same key here) and PK.CA-KLOC.ECDSA KID '10' ('B0' and 'F0', DGI '0036').
        # The image tool counts the key records of these lines, and keeps a 65-octet public key.
        lines += sk_ca_lines(sk, ca)
        # GP5, SCP11c: SK.SD.ECKA KID '15' (Amd F 5.1), the same key here.
        lines.append(f"store sd=0 dgis={sk_ca_dgis(sk, ca, kid=0x15)[0]}")
    return "\n".join(lines + tail) + "\n"


class Card:
    """urdos-host on the standard input, one command a line; '61 XX' fetched with GET RESPONSE on the same channel."""

    def __init__(self, host: str, image: pathlib.Path) -> None:
        self.p = subprocess.Popen([host, "--image", str(image), "--stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def line(self, text: str) -> str:
        assert self.p.stdin is not None and self.p.stdout is not None
        self.p.stdin.write(text + "\n")
        self.p.stdin.flush()
        return self.p.stdout.readline().strip().replace(" ", "").upper()

    def send(self, apdu: bytes) -> tuple[bytes, bytes]:
        out = bytes.fromhex(self.line(apdu.hex()))
        data, sw = out[:-2], out[-2:]
        if sw[0] == 0x61:
            channel = apdu[0] & 0x03 if apdu[0] & 0x40 == 0 else 0
            out = bytes.fromhex(self.line(bytes([channel, 0xC0, 0x00, 0x00, sw[1]]).hex()))
            data, sw = out[:-2], out[-2:]
        return data, sw

    def power(self, what: str) -> None:
        assert self.p.stdin is not None
        self.p.stdin.write(what + "\n")
        self.p.stdin.flush()

    def close(self) -> None:
        assert self.p.stdin is not None
        self.p.stdin.close()
        self.p.wait(timeout=30)


class Oce:
    """The off-card entity of SCP11b: its ephemeral key, the request, and the session it computes from the response."""

    def __init__(self, pk_sd: ec.EllipticCurvePublicKey, qualifier: int, key_len: int, host_id: bytes | None,
                 static: ec.EllipticCurvePrivateKey | None = None, group: bytes | None = None) -> None:
        self.pk_sd = pk_sd
        self.e = ec.generate_private_key(ec.SECP256R1())
        # SCP11a (Table 6-2 '01') with the OCE's static key: ShSee || ShSss (clause 6.5.2.3); SCP11b ShSee || ShSes.
        self.static = static
        # GP5, SCP11c (Table 6-2 '11'): ShSes || ShSss, the Card Group ID in SharedInfo instead of SIN and SDIN.
        self.group = group
        params = (0x04 if host_id is not None else 0x00) | (0x03 if group is not None else 0x01 if static is not None else 0x00)
        inner = tlv(b"\x90", bytes([0x11, params])) + tlv(b"\x95", bytes([qualifier])) + tlv(b"\x80", b"\x88") + tlv(b"\x81", bytes([key_len]))
        if host_id is not None:
            inner += tlv(b"\x84", host_id)
        self.crt = tlv(b"\xA6", inner)
        self.qualifier, self.key_len, self.host_id = qualifier, key_len, host_id
        self.data = self.crt + b"\x5F\x49\x41" + point(self.e.public_key())

    def session(self, response: bytes) -> tuple[bytes, SCP03]:
        """The receipt Python computes from the card's ePK.SD.ECKA, and pySim's SCP03 on the session keys."""
        assert response[:3] == b"\x5F\x49\x41" and response[68:70] == b"\x86\x10" and len(response) == 86
        epk_sd = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), response[3:68])
        # Clause 6.6.2.3: ShSee then ShSes, here from the OCE's side (eSK.OCE with ePK.SD, eSK.OCE with PK.SD).
        second = self.static if self.static is not None else self.e
        shs = self.e.exchange(ec.ECDH(), epk_sd) + second.exchange(ec.ECDH(), self.pk_sd)
        info = bytes([self.qualifier, 0x88, self.key_len])
        if self.host_id is not None and self.group is not None:
            info += bytes([len(self.host_id)]) + self.host_id + bytes([len(self.group)]) + self.group
        elif self.host_id is not None:
            info += bytes([len(self.host_id)]) + self.host_id + bytes([len(SIN)]) + SIN + bytes([len(SDIN)]) + SDIN
        l = self.key_len
        keys = X963KDF(algorithm=hashes.SHA256(), length=5 * l, sharedinfo=info).derive(shs)
        c = cmac.CMAC(algorithms.AES(keys[:l]))
        c.update(self.crt + b"\x5F\x49\x41" + point(self.e.public_key()) + response[:68])
        receipt = c.finalize()
        scp = SCP03(card_keys=GpCardKeyset(0x30, b"\x00" * 16, b"\x00" * 16, b"\x00" * 16))
        scp.sk = Scp03SessionKeys(scp.card_keys, b"\x00" * 8, b"\x00" * 8)
        scp.sk.s_enc, scp.sk.s_mac, scp.sk.s_rmac = keys[l:2 * l], keys[2 * l:3 * l], keys[3 * l:4 * l]
        scp.sk.mac_chaining_value = receipt
        scp.sk.block_nr = 0
        scp.security_level = {0x3C: 0x33, 0x1C: 0x03, 0x74: 0x13}.get(self.qualifier, 0x11)
        return receipt, scp


R_ENC = 0x20


def unwrap(scp: SCP03, sw: bytes, data: bytes) -> bytes:
    """pySim's unwrap_rsp_apdu, but for a ciphered session's response without data (the R-MAC alone)."""
    if scp.security_level & R_ENC and len(data) == 8 and (sw == b"\x90\x00" or sw[0] in (0x62, 0x63)):
        if data != scp.sk.calc_rmac(sw)[:8]:
            raise ValueError("R-MAC of a response without data does not match")
        return b""
    return scp.unwrap_rsp_apdu(sw, data)


def main() -> int:
    mkimage, urdos_host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    work.mkdir(parents=True, exist_ok=True)
    sk = ec.generate_private_key(ec.SECP256R1())
    script = work / "scp11.prov"
    script.write_text(provisioning(sk), encoding="ascii")
    image = work / "scp11.img"
    image.unlink(missing_ok=True)
    made = subprocess.run([mkimage, str(script), str(image)], capture_output=True, text=True, timeout=60)
    if made.returncode != 0:
        print(f"FAILED the image is not made: {made.stderr.strip()}")
        return 1
    failures = checks = 0

    def check(what: str, ok: bool, detail: str = "") -> None:
        nonlocal failures, checks
        checks += 1
        if not ok:
            failures += 1
            print(f"FAILED: {what} {detail}")

    card = Card(urdos_host, image)
    card.power("on")
    select = lambda: card.send(bytes.fromhex("00A4040008" + MNO_SD))  # noqa: E731

    def authenticate(oce: Oce, p1: int = KVN, p2: int = KID, data: bytes | None = None) -> tuple[bytes, bytes]:
        body = oce.data if data is None else data
        return card.send(bytes([0x80, 0x88, p1, p2, len(body)]) + body + b"\x00")

    check("the MNO-SD is selected", select()[1] == b"\x90\x00")
    for qualifier in (0x34, 0x3C):
        for key_len in (16, 32):
            for host_id in (None, bytes.fromhex("0102030405")):
                oce = Oce(sk.public_key(), qualifier, key_len, host_id)
                data, sw = authenticate(oce)
                what = f"INTERNAL AUTHENTICATE '{qualifier:02X}' AES-{key_len * 8}{' with IDs' if host_id else ''}"
                if sw != b"\x90\x00":
                    check(what, False, sw.hex())
                    continue
                receipt, scp = oce.session(data)
                check(f"{what}: the receipt is Python's", data[70:] == receipt, f"{data[70:].hex()} {receipt.hex()}")
                for n in range(2):
                    info, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex("80CA00E000")))
                    try:
                        clear = unwrap(scp, sw, info)
                    except Exception as error:
                        clear = repr(error).encode()
                    check(f"{what}: GET DATA 'E0' {n + 1} in the session, pySim takes its R-MAC", sw == b"\x90\x00" and clear[:1] == b"\xE0",
                          f"{sw.hex()} {clear.hex()}")
                # Clause 4.7: no AUTHENTICATED in SCP11b; GPCS v2.4 Table 11-2 asks it of DELETE, PUT KEY, STORE DATA, SET STATUS.
                for name, plain in (("DELETE", "80E40000" "06" "4F04F0010203"), ("PUT KEY", "80D8000104" "73010203"),
                                    ("STORE DATA", "80E290000442020102"),
                                    ("SET STATUS", "80F040800401020304")):
                    data, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex(plain.replace(" ", ""))))
                    check(f"{what}: {name} refused, the session not AUTHENTICATED", sw not in (b"\x90\x00",) and sw[0] != 0x61, sw.hex())
                check("the MNO-SD again", select()[1] == b"\x90\x00")

    # Clause 4.4: "Changing of the Security Level with the commands BEGIN or END R-MAC SESSION ... shall not be supported by SCP11."
    oce = Oce(sk.public_key(), 0x34, 16, None)
    data, sw = authenticate(oce)
    if sw == b"\x90\x00":
        _, scp = oce.session(data)
        _, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex("807A10010100")))
        check("BEGIN R-MAC SESSION in an SCP11 session refused", sw != b"\x90\x00", sw.hex())

    # The refusals (Tables 6-17, 6-25 and clause 6.6.2).
    check("the MNO-SD for the refusals", select()[1] == b"\x90\x00")
    good = Oce(sk.public_key(), 0x34, 16, None)
    refusals = [
        ("no SK.SD.ECKA at KVN '19'", dict(p1=0x19), b"\x6A\x88"),
        ("KID '11' (SCP11a's)", dict(p2=0x11), b"\x6A\x88"),
        ("P1 b8", dict(p1=0x98), b"\x6A\x86"),
        ("qualifier '1C' (SCP11c's)", dict(data=good.data.replace(b"\x95\x01\x34", b"\x95\x01\x1C")), b"\x6A\x80"),
        ("key type '80'", dict(data=good.data.replace(b"\x80\x01\x88", b"\x80\x01\x80")), b"\x6A\x80"),
        ("key length 20", dict(data=good.data.replace(b"\x81\x01\x10", b"\x81\x01\x14")), b"\x6A\x80"),
        ("SCP identifier '03'", dict(data=good.data.replace(b"\x90\x02\x11\x00", b"\x90\x02\x03\x00")), b"\x6A\x80"),
        ("variant SCP11a", dict(data=good.data.replace(b"\x90\x02\x11\x00", b"\x90\x02\x11\x01")), b"\x6A\x80"),
        ("b3 without '84'", dict(data=good.data.replace(b"\x90\x02\x11\x00", b"\x90\x02\x11\x04")), b"\x6A\x80"),
        ("a point off the curve", dict(data=good.data[:-1] + bytes([good.data[-1] ^ 0x01])), b"\x6A\x80"),
    ]
    with_id = Oce(sk.public_key(), 0x34, 16, b"\x01")
    refusals.append(("'84' without b3", dict(data=with_id.data.replace(b"\x90\x02\x11\x04", b"\x90\x02\x11\x00")), b"\x6A\x80"))
    for what, kw, want in refusals:
        _, sw = authenticate(good, **kw)
        check(f"INTERNAL AUTHENTICATE with {what}: '{want.hex()}'", sw == want, sw.hex())

    # Clause 6.6.1: INTERNAL AUTHENTICATE ends the SCP03 session there was; the SCP03 session's next command finds none.
    card.power("reset")
    check("the MNO-SD for SCP03 then SCP11b", select()[1] == b"\x90\x00")
    s3 = SCP03(card_keys=GpCardKeyset(0x30, bytes.fromhex(SCP03_KEYS["enc"]), bytes.fromhex(SCP03_KEYS["mac"]), bytes.fromhex(SCP03_KEYS["dek"])))
    data, sw = card.send(s3.gen_init_update_apdu(os.urandom(8)))
    opened = False
    if sw == b"\x90\x00":
        s3.parse_init_update_resp(data)
        opened = card.send(s3.gen_ext_auth_apdu(0x01))[1] == b"\x90\x00"
    check("an SCP03 session at C-MAC", opened)
    oce = Oce(sk.public_key(), 0x34, 16, None)
    data, sw = authenticate(oce)
    check("INTERNAL AUTHENTICATE in an SCP03 session: taken", sw == b"\x90\x00", sw.hex())
    if sw == b"\x90\x00":
        _, scp = oce.session(data)
        info, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex("80CA00E000")))
        check("the SCP11b session is the channel's now", sw == b"\x90\x00", sw.hex())
        _, sw = card.send(s3.wrap_cmd_apdu(bytes.fromhex("80CA00E000")))
        check("the SCP03 session's C-MAC no longer taken", sw == b"\x69\x82", sw.hex())

    # Clauses 6.7 and 6.2: STORE DATA (ECKA Certificate) in an SCP03 session at C-MAC ('A6' with the key's '83', then
    # 'BF21'), and GET DATA 'BF21' with the same 'A6' gives the store back; another key's store '6A88'.
    card.power("reset")
    check("the MNO-SD for the certificate store", select()[1] == b"\x90\x00")
    s3 = SCP03(card_keys=GpCardKeyset(0x30, bytes.fromhex(SCP03_KEYS["enc"]), bytes.fromhex(SCP03_KEYS["mac"]), bytes.fromhex(SCP03_KEYS["dek"])))
    data, sw = card.send(s3.gen_init_update_apdu(os.urandom(8)))
    if sw == b"\x90\x00":
        s3.parse_init_update_resp(data)
        card.send(s3.gen_ext_auth_apdu(0x01))
    cert = b"\x7F\x21" + bytes([120]) + bytes(range(120))
    crt = bytes([0xA6, 0x04, 0x83, 0x02, KID, KVN])
    body = crt + b"\xBF\x21" + bytes([len(cert)]) + cert
    _, sw = card.send(s3.wrap_cmd_apdu(bytes([0x80, 0xE2, 0x90, 0x00, len(body)]) + body))
    check("STORE DATA of the SCP11 certificate store", sw == b"\x90\x00", sw.hex())
    bad = bytes([0xA6, 0x04, 0x83, 0x02, 0x11, KVN]) + b"\xBF\x21" + bytes([len(cert)]) + cert
    _, sw = card.send(s3.wrap_cmd_apdu(bytes([0x80, 0xE2, 0x90, 0x00, len(bad)]) + bad))
    check("STORE DATA of a store for no SK.SD.ECKA: '6A88'", sw == b"\x6A\x88", sw.hex())
    # Table 6-26, "two BER-TLVs": an object beside them, or 'BF21' twice, '6A80' and the store as it was (written
    # only once the whole command was read).
    other = b"\x7F\x21" + bytes([8]) + bytes(8)
    for what, extra in (("a '42' after 'BF21'", b"\x42\x01\x01"), ("'BF21' twice", b"\xBF\x21" + bytes([len(other)]) + other)):
        beside = crt + b"\xBF\x21" + bytes([len(other)]) + other + extra
        _, sw = card.send(s3.wrap_cmd_apdu(bytes([0x80, 0xE2, 0x90, 0x00, len(beside)]) + beside))
        check(f"STORE DATA with {what}: '6A80'", sw == b"\x6A\x80", sw.hex())
    # In the session at C-MAC (level '01': no R-MAC), GET DATA with its C-MAC.
    data, sw = card.send(s3.wrap_cmd_apdu(bytes([0x80, 0xCA, 0xBF, 0x21, len(crt)]) + crt + b"\x00"))
    check("GET DATA 'BF21' gives the store back", sw == b"\x90\x00" and data == b"\xBF\x21" + bytes([len(cert)]) + cert, f"{sw.hex()} {data.hex()}")
    _, sw = card.send(s3.wrap_cmd_apdu(bytes([0x80, 0xCA, 0xBF, 0x21, 6, 0xA6, 0x04, 0x83, 0x02, KID, 0x19, 0x00])))
    check("GET DATA 'BF21' of no store: '6A88'", sw == b"\x6A\x88", sw.hex())

    card.close()

    # SCP11a (clauses 6.4, 6.5): CERT.OCE.ECKA made and signed here (Table 6-12, ECDSA SHA-256 in plain r || s, GPCS v2.4
    # B.4.3), PERFORM SECURITY OPERATION, MUTUAL AUTHENTICATE; the receipt over ShSee || ShSss is Python's.
    from cryptography.hazmat.primitives.asymmetric import utils
    ca = ec.generate_private_key(ec.SECP256R1())
    oce_static = ec.generate_private_key(ec.SECP256R1())
    script.write_text(provisioning(sk, ca), encoding="ascii")
    image.unlink(missing_ok=True)
    made = subprocess.run([mkimage, str(script), str(image)], capture_output=True, text=True, timeout=60)
    # The image tool counts the key records of 'store ... dgis=' lines.
    check("the SCP11a image is made", made.returncode == 0, made.stderr.strip()[-200:])

    def certificate(subject: bytes, usage: bytes = b"\x00\x80", bad: bool = False, bf20: bytes | None = None,
                    signer: ec.EllipticCurvePrivateKey | None = None, q: bytes | None = None, csn: bytes = b"\x01") -> bytes:
        body = (tlv(b"\x93", csn) + tlv(b"\x42", b"CA1") + tlv(b"\x5F\x20", subject) + tlv(b"\x95", usage) +
                tlv(b"\x5F\x24", bytes.fromhex("20301231")) + (tlv(b"\xBF\x20", bf20) if bf20 is not None else b"") +
                tlv(b"\x7F\x49", tlv(b"\xB0", q if q is not None else point(oce_static.public_key())) + b"\xF0\x01\x00"))
        r, s = utils.decode_dss_signature((signer if signer is not None else ca).sign(body, ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        if bad:
            sig = sig[:-1] + bytes([sig[-1] ^ 1])
        value = body + b"\x5F\x37\x40" + sig
        return b"\x7F\x21\x81" + bytes([len(value)]) + value

    def scp11a(where: str, aid: str, qualifier: int, key_len: int, host_id: bytes | None, subject: bytes, owner: bool) -> None:
        """PERFORM SECURITY OPERATION and MUTUAL AUTHENTICATE at the domain `aid` (selected here); the session's commands."""
        check(f"{where} selected for SCP11a", card.send(bytes.fromhex(f"00A40400{len(aid) // 2:02X}{aid}"))[1] == b"\x90\x00")
        cert = certificate(subject)
        _, sw = card.send(bytes([0x80, 0x2A, KVN, 0x10, len(cert)]) + cert)
        check(f"{where}: PERFORM SECURITY OPERATION with CERT.OCE.ECKA", sw == b"\x90\x00", sw.hex())
        oce = Oce(sk.public_key(), qualifier, key_len, host_id, oce_static)
        data, sw = card.send(bytes([0x80, 0x82, KVN, 0x11, len(oce.data)]) + oce.data + b"\x00")
        what = f"{where}: MUTUAL AUTHENTICATE '{qualifier:02X}' AES-{key_len * 8}{' with IDs' if host_id else ''} subject {subject.hex()}"
        if sw != b"\x90\x00":
            check(what, False, sw.hex())
            return
        receipt, scp = oce.session(data)
        check(f"{what}: the receipt is Python's", data[70:] == receipt, f"{data[70:].hex()} {receipt.hex()}")
        info, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex("80CA00E000")))
        try:
            clear = unwrap(scp, sw, info)
        except Exception as error:
            clear = repr(error).encode()
        check(f"{what}: GET DATA in the session, pySim takes its R-MAC", sw == b"\x90\x00" and clear[:1] == b"\xE0", f"{sw.hex()} {clear.hex()}")
        # Clause 4.7: AUTHENTICATED when '5F20' is the Application Provider Identifier INSTALL kept from 'B6'; else
        # ANY_AUTHENTICATED: DELETE (Table 11-2 asks AUTHENTICATED) '69 82'; the owner's passes that check and meets the
        # next, GPCS v2.4 clause 9.5.1's privilege ("a Security Domain with Delegated Management or Authorized Management
        # privilege", which the SSD INSTALLed with '80' has not): '69 85'. GP4: a command that writes nothing, so the image's
        # exact room (STORE DATA of '42' at the SSD found no free entry, '6400') does not decide the test.
        _, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex("80E4000007" "4F05A000000999")))
        want = b"\x69\x85" if owner else b"\x69\x82"
        check(f"{what}: DELETE of an absent AID '{want.hex()}'", sw == want, sw.hex())

    if made.returncode == 0:
        card = Card(urdos_host, image)
        card.power("on")
        # The MNO-SD is made with the image, not by INSTALL: no Application Provider Identifier, no owner.
        for qualifier, key_len, host_id, subject in ((0x34, 16, None, SIN), (0x3C, 32, b"\x0A\x0B", SIN), (0x34, 16, None, b"\x77")):
            scp11a("the MNO-SD", MNO_SD, qualifier, key_len, host_id, subject, False)
        # Table 6-15: a signature that does not verify '6600'; Key Usage '82' '6A80'; no PK.CA-KLOC at KID '20' '6A88'.
        check("the MNO-SD for the refusals", select()[1] == b"\x90\x00")
        for what, cert, p2, want in (("a bad signature", certificate(SIN, bad=True), 0x10, b"\x66\x00"),
                                     ("Key Usage '82'", certificate(SIN, usage=b"\x82"), 0x10, b"\x6A\x80"),
                                     ("no CA key at KID '20'", certificate(SIN), 0x20, b"\x6A\x88")):
            _, sw = card.send(bytes([0x80, 0x2A, KVN, p2, len(cert)]) + cert)
            check(f"PERFORM SECURITY OPERATION with {what}: '{want.hex()}'", sw == want, sw.hex())
        oce = Oce(sk.public_key(), 0x34, 16, None, oce_static)
        _, sw = card.send(bytes([0x80, 0x82, KVN, 0x11, len(oce.data)]) + oce.data + b"\x00")
        check("MUTUAL AUTHENTICATE without PK.OCE.ECKA: '6985'", sw == b"\x69\x85", sw.hex())
        # GP5, a chain (clause 6.4.1): CERT.KA-KLOC.ECDSA ('82') signed by the CA, CERT.OCE.ECKA signed by the KA, both
        # Python's; P2 b8 1 for the first; then MUTUAL AUTHENTICATE with the OCE's key, the receipt Python's.
        ka = ec.generate_private_key(ec.SECP256R1())
        check("the MNO-SD for a chain", select()[1] == b"\x90\x00")
        cert = certificate(b"KA1", usage=b"\x82", q=point(ka.public_key()), csn=b"\x02")
        _, sw = card.send(bytes([0x80, 0x2A, KVN, 0x90, len(cert)]) + cert)
        check("PERFORM SECURITY OPERATION with CERT.KA-KLOC.ECDSA, P2 b8", sw == b"\x90\x00", sw.hex())
        cert = certificate(SIN, signer=ka)
        _, sw = card.send(bytes([0x80, 0x2A, KVN, 0x10, len(cert)]) + cert)
        check("PERFORM SECURITY OPERATION with CERT.OCE.ECKA signed by the KA", sw == b"\x90\x00", sw.hex())
        oce = Oce(sk.public_key(), 0x34, 16, None, oce_static)
        data, sw = card.send(bytes([0x80, 0x82, KVN, 0x11, len(oce.data)]) + oce.data + b"\x00")
        check("MUTUAL AUTHENTICATE after the chain", sw == b"\x90\x00" and data[70:] == oce.session(data)[0] if sw == b"\x90\x00" else False,
              sw.hex())
        check("the MNO-SD again", select()[1] == b"\x90\x00")
        _, sw = card.send(bytes([0x80, 0x2A, KVN, 0x10, len(cert)]) + cert)
        check("the KA's CERT.OCE.ECKA without the chain: '6600'", sw == b"\x66\x00", sw.hex())

        # The owner (clause 4.7): an SSD INSTALLed by the MNO-SD over SCP03 with 'B6' { '5F20' OWNER } (GPCS v2.4 Table
        # 11-49), its SK.SD.ECKA '11' (the '8137' value ciphered under Key-DEK) and PK.CA-KLOC.ECDSA '10' written by
        # STORE DATA in its own SCP03 session (keyless, the MNO-SD's set: CIC-04); then SCP11a with the owner's subject.
        owner_id, ssd = bytes.fromhex("0A0B0C0D0E"), "A00000015100000B"
        dek = bytes.fromhex(SCP03_KEYS["dek"])

        def scp03(aid: str) -> SCP03 | None:
            if card.send(bytes.fromhex(f"00A40400{len(aid) // 2:02X}{aid}"))[1] != b"\x90\x00":
                return None
            s = SCP03(card_keys=GpCardKeyset(0x30, bytes.fromhex(SCP03_KEYS["enc"]), bytes.fromhex(SCP03_KEYS["mac"]), dek))
            data, sw = card.send(s.gen_init_update_apdu(os.urandom(8)))
            if sw != b"\x90\x00":
                return None
            s.parse_init_update_resp(data)
            return s if card.send(s.gen_ext_auth_apdu(0x01))[1] == b"\x90\x00" else None

        s3 = scp03(MNO_SD)
        check("an SCP03 session to the MNO-SD", s3 is not None)
        if s3 is not None:
            b6 = b"\xB6" + bytes([3 + len(owner_id)]) + b"\x5F\x20" + bytes([len(owner_id)]) + owner_id
            params = b"\xC9\x00" + b6
            elf, module, aid = bytes.fromhex("A0000001515350"), bytes.fromhex("A000000151535041"), bytes.fromhex(ssd)
            body = (bytes([len(elf)]) + elf + bytes([len(module)]) + module + bytes([len(aid)]) + aid + b"\x01\x80" +
                    bytes([len(params)]) + params + b"\x00")
            _, sw = card.send(s3.wrap_cmd_apdu(bytes([0x80, 0xE6, 0x0C, 0x00, len(body)]) + body))
            check("INSTALL [for install and make selectable] of an SSD with 'B6' '5F20'", sw == b"\x90\x00", sw.hex())
        s3 = scp03(ssd)
        check("an SCP03 session to the SSD (the MNO-SD's key set)", s3 is not None)
        if s3 is not None:
            for p1, dgis in zip((0xA8, 0x88), sk_ca_dgis(sk, ca, dek)):
                body = bytes.fromhex(dgis)
                _, sw = card.send(s3.wrap_cmd_apdu(bytes([0x80, 0xE2, p1, 0x00, len(body)]) + body))
                check(f"STORE DATA of the SSD's {'SK.SD.ECKA' if p1 == 0xA8 else 'PK.CA-KLOC.ECDSA'}", sw == b"\x90\x00", sw.hex())
        for qualifier, key_len, host_id in ((0x34, 16, None), (0x3C, 32, None)):
            scp11a("the SSD", ssd, qualifier, key_len, host_id, owner_id, True)
        scp11a("the SSD", ssd, 0x34, 16, None, SIN, False)

        # GP5, SCP11c (clause 6.5.2.3, Annex B): at the MNO-SD (no owner: ANY_AUTHENTICATED), a CERT.OCE.ECKA with 'BF20'
        # { 'EF' { '8E' A000000999 } } (Table B-2); CERT.SD.ECKA with its '5F20', the Card Group ID, stored over SCP03 first.
        group = b"GRP"
        card.power("reset")
        s3 = scp03(MNO_SD)
        check("an SCP03 session to the MNO-SD for CERT.SD.ECKA", s3 is not None)
        if s3 is not None:
            inner = tlv(b"\x93", b"\x01") + tlv(b"\x5F\x20", group)
            cert_sd = b"\x7F\x21" + bytes([len(inner)]) + inner
            body = bytes([0xA6, 0x04, 0x83, 0x02, 0x15, KVN]) + b"\xBF\x21" + bytes([len(cert_sd)]) + cert_sd
            _, sw = card.send(s3.wrap_cmd_apdu(bytes([0x80, 0xE2, 0x90, 0x00, len(body)]) + body))
            check("STORE DATA of CERT.SD.ECKA for KID '15'", sw == b"\x90\x00", sw.hex())
        auth = bytes.fromhex("EF078E05A000000999")
        for qualifier, host_id in ((0x34, None), (0x34, b"\x0A\x0B"), (0x3C, None), (0x1C, None)):
            what = f"SCP11c '{qualifier:02X}'{' with the Card Group ID' if host_id else ''}"
            check(f"{what}: the MNO-SD selected", select()[1] == b"\x90\x00")
            cert = certificate(b"\x77", bf20=auth)
            _, sw = card.send(bytes([0x80, 0x2A, KVN, 0x10, len(cert)]) + cert)
            check(f"{what}: PERFORM SECURITY OPERATION with 'BF20'", sw == b"\x90\x00", sw.hex())
            oce = Oce(sk.public_key(), qualifier, 16, host_id, oce_static, group)
            data, sw = card.send(bytes([0x80, 0x82, KVN, 0x15, len(oce.data)]) + oce.data + b"\x00")
            if sw != b"\x90\x00":
                check(f"{what}: MUTUAL AUTHENTICATE", False, sw.hex())
                continue
            check(f"{what}: '5F49' is PK.SD.ECKA (Table 6-20)", data[3:68] == point(sk.public_key()))
            receipt, scp = oce.session(data)
            check(f"{what}: the receipt over ShSes || ShSss is Python's", data[70:] == receipt, f"{data[70:].hex()} {receipt.hex()}")
            info, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex("80CA00E000")))
            try:
                clear = unwrap(scp, sw, info) if qualifier != 0x1C else info
            except Exception as error:
                clear = repr(error).encode()
            check(f"{what}: GET DATA in the session (Table B-3: always)", sw == b"\x90\x00" and clear[:1] == b"\xE0", f"{sw.hex()} {clear.hex()}")
            # '8E' allows DELETE of an AID under A000000999: its handler's '6A88' (no such item); GET STATUS is no command
            # Table B-3 allows: '6982', and "the SCP11c session shall be closed" (Annex B.2): its next command finds none.
            _, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex("80E4000008" "4F06A00000099901")))
            check(f"{what}: DELETE that '8E' allows reaches its handler ('6A88')", sw == b"\x6A\x88", sw.hex())
            _, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex("80F28000024F0000")))
            check(f"{what}: GET STATUS refused ('6982')", sw == b"\x69\x82", sw.hex())
            _, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex("80CA00E000")))
            check(f"{what}: the session closed", sw != b"\x90\x00", sw.hex())
        card.close()
    print(f"SCP11b with the MNO-SD, Python's cryptography and pySim as the OCE: {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
