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

"""UrdOS test: a security domain's data and keys on the workstation card, pySim as the host.

Usage: test_sd_pysim.py <urdos-mkimage> <urdos-host> <work directory>

The card is urdos-host on tests/data/reference.prov with an MNO-SD holding SCP03 key sets '30', '31', '32' and two
supplementary domains. Over an SCP03 session pySim opens (pySim.global_platform.scp.SCP03, which shares no code with
the card) and with pySim's GlobalPlatform decoders, which share none either:

  - GET DATA '67' read by pySim's CardCapabilityInformation (GPCS v2.4 Annex H.4, UICC Configuration v2.0 clause 3.2.2:
    "it shall be possible to retrieve Card Capability Information using a GET DATA command requesting tag '67'");
  - GET DATA '66' read by pySim's CardData (UICC-C v2.0 Tables 3-3 and 3-4), the SELECT response's FCI by pySim's
    FciTemplate with its '73' (CIC v2.1 Table 5-3);
  - PUT KEY of a new AES key set '33' in pySim's own Basic Format, its Key-DEK ciphering included, the response's
    check values against pySim's compute_kcv, the key information 'E0' read by pySim's KeyInformation, and a session
    opened with the new set;
  - STORE DATA in DGI format: DGI '00B9' with pySim's CRTs and '8113' ciphered by pySim, a key set '34' made that way and
    a session opened with it; DGI '7F0D' naming '34' the Default Key Set, which INITIALIZE UPDATE P1 '00' then takes;
  - PUT KEY of an RSA public key at '73' in pySim's Basic Format (Table 11-75), read back by pySim's KeyInformation.

Needs the Python that has pySim and cryptography; without them it says so and exits 77.
"""
from __future__ import annotations

import logging
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIP = 77

try:
    import pySim.log  # noqa: E402
    from cryptography.hazmat.primitives.asymmetric import rsa
    from osmocom.tlv import bertlv_parse_one
    from pySim.global_platform import (ADF_SD, CardData, CiphersForDAPs, CiphersForLFDBEncryption, FciTemplate, GpCardKeyset,
                                       KeyInformation, KeyLoading, SupportedKeysForScp03, compute_kcv)
    from pySim.global_platform.scp import SCP03
except ImportError as error:  # pragma: no cover - the machine without pySim
    print(f"skipped: {error}")
    sys.exit(SKIP)

pySim.log.PySimLogger.setup(lambda *a, **k: None)
pySim.log.PySimLogger.set_level(logging.WARNING)

MNO_SD = "A000000151000000"
SSD_1 = "A000000151000001"
LENGTHS = {0x30: 16, 0x31: 16, 0x32: 16, 0x35: 16, 0x36: 16, 0x37: 16}


def keys(kvn: int) -> tuple[bytes, bytes, bytes]:
    n = LENGTHS.get(kvn, 16)
    return (bytes((0x40 + kvn + j) & 0xFF for j in range(n)), bytes((0x50 + kvn + j) & 0xFF for j in range(n)),
            bytes((0x60 + kvn + j) & 0xFF for j in range(n)))


def provisioning() -> str:
    base = (ROOT / "tests/data/reference.prov").read_text(encoding="ascii").splitlines()
    tail = [line for line in base if line.startswith("seed ") or line == "end"]
    lines = [line for line in base if line not in tail]
    lines += [f"sd   index=0 aid={MNO_SD} privileges=82DC00 lcs=0F",
              "key  sd=0 version=02 id=01 type=88 mac=08 data=000102030405060708090A0B0C0D0E0F"]
    # Six SCP03 sets: the image tool gives each key line of a version above '0F' an object, so their 18 lines leave the
    # card twelve free for what PUT KEY and STORE DATA make here.
    for kvn in LENGTHS:
        for ident, value in enumerate(keys(kvn), start=1):
            lines.append(f"key  sd=0 version={kvn:02X} id={ident:02X} type=88 mac=08 data={value.hex().upper()}")
    lines.append(f"sd   index=1 aid={SSD_1} privileges=808000 lcs=07")
    return "\n".join(lines + tail) + "\n"


class Card:
    """urdos-host on the standard input, one command a line; '61 XX' fetched with GET RESPONSE."""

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
            out = bytes.fromhex(self.line(bytes([apdu[0] & 0x03, 0xC0, 0x00, 0x00, sw[1]]).hex()))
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


def main() -> int:
    mkimage, urdos_host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    work.mkdir(parents=True, exist_ok=True)
    script = work / "perso.prov"
    script.write_text(provisioning(), encoding="ascii")
    image = work / "perso.img"
    image.unlink(missing_ok=True)
    made = subprocess.run([mkimage, str(script), str(image)], capture_output=True, text=True, timeout=60)
    if made.returncode != 0:
        print(f"FAILED the image is not made: {made.stderr.strip()} {made.stdout.strip()}")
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

    def select(aid: str) -> tuple[bytes, bytes]:
        return card.send(bytes([0x00, 0xA4, 0x04, 0x00, len(bytes.fromhex(aid))]) + bytes.fromhex(aid) + b"\x00")

    def session(kvn: int, p1: int | None = None, enc_mac_dek: tuple[bytes, bytes, bytes] | None = None) -> SCP03 | None:
        enc, mac, dek = enc_mac_dek if enc_mac_dek is not None else keys(kvn)
        scp = SCP03(card_keys=GpCardKeyset(kvn, enc, mac, dek))
        apdu = bytearray(scp.gen_init_update_apdu(os.urandom(8)))
        if p1 is not None:
            apdu[2] = p1
        data, sw = card.send(bytes(apdu))
        if sw != b"\x90\x00":
            check(f"INITIALIZE UPDATE of key set {kvn:02X}", False, sw.hex())
            return None
        try:
            scp.parse_init_update_resp(data)
        except Exception as error:  # pySim raises when the card cryptogram is not the one it computes
            check(f"the card cryptogram of key set {kvn:02X}", False, repr(error))
            return None
        _, sw = card.send(scp.gen_ext_auth_apdu(0x01))
        check(f"EXTERNAL AUTHENTICATE with key set {kvn:02X}", sw == b"\x90\x00", sw.hex())
        return scp

    def protected(scp: SCP03, plain: bytes) -> tuple[bytes, bytes]:
        data, sw = card.send(scp.wrap_cmd_apdu(plain))
        return data, sw

    data, sw = select(MNO_SD)
    check("the MNO-SD is selected", sw == b"\x90\x00", sw.hex())
    # CIC v2.1 Table 5-3: '6F' { '84', 'A5' { '73', '9F65' } }, read by pySim.
    try:
        fci = FciTemplate()
        fci.from_tlv(data)
        text = repr(fci.to_dict())
        check("the SELECT response carries the recognition data '73' in 'A5'", "security_domain_management_data" in text, text)
    except Exception as error:
        check("pySim reads the SELECT response", False, f"{data.hex()} {error!r}")
    scp = session(0x30)
    if scp is None:
        card.close()
        print(f"{checks} checks, {failures} failed")
        return 1

    # GET DATA '67' through pySim's decoder.
    data, sw = protected(scp, bytes.fromhex("80CA006700"))
    check("GET DATA '67'", sw == b"\x90\x00", sw.hex())
    # pySim's CardCapabilityInformation cannot read 'A0' (its ScpType is a HexAdapter over one int) nor '81' to '83'
    # (no construct): the template is taken apart with its BER-TLV parser and each member read by pySim's own class.
    try:
        tag, _length, value, rest = bertlv_parse_one(data)
        check("'67' is one object", tag["tag"] == 0x07 and tag["class"] == 1 and rest == b"", repr(tag))
        members = []
        while value:
            raw = value
            t, _length, v, value = bertlv_parse_one(value)
            members.append((raw[: len(raw) - len(value)], t, v))
        scps = [v for _raw, t, v in members if t["constructed"] and t["tag"] == 0]
        check("'67': two 'A0', SCP03 then SCP80", len(scps) == 2 and scps[0][:3] == b"\x80\x01\x03" and scps[1][:3] == b"\x80\x01\x80",
              repr(scps))
        keys03 = SupportedKeysForScp03()
        keys03.from_tlv(scps[0][-3:])
        k = keys03.to_dict()["supported_keys_for_scp03"]
        # SCP03D-01: every "i" a domain may name, '00' '10' '20' '30' '60' '70' (Table H-6 '81').
        check("'67': SCP03 with i '00' to '70' and keys of 128, 192 and 256 bits",
              scps[0][3:11] == bytes.fromhex("810600102030 6070".replace(" ", "")) and k["aes128"] and k["aes192"] and k["aes256"], repr(k))
        check("'67': SCP80 with no options", scps[1][3:5] == b"\x81\x00", scps[1].hex())
        simple = {t["tag"]: (raw, v) for raw, t, v in members if not t["constructed"]}
        # '84' to '88' (GPCS v2.4 H.4.4, H.4.5; UICC Configuration v2.0 clause 3.2.2).
        check("'67': '81' to '88', '8A'", sorted(simple) == [1, 2, 3, 4, 5, 6, 7, 8, 10], repr(sorted(simple)))
        lfdb = CiphersForLFDBEncryption()
        lfdb.from_tlv(simple[4][0])
        daps = CiphersForDAPs()
        daps.from_tlv(simple[7][0])
        check("'67': LFDB ciphers AES-128, -192, -256 with the ICV; DAPs by AES CMAC, ECDSA-256 and RSA (pySim's reading)",
              simple[4][1] == b"\x8e" and simple[7][1] == b"\x7b" and any(daps.to_dict()["ciphers_for_da_ps"].values()),
              f"{lfdb.to_dict()} {daps.to_dict()}")
        check("'67': '85' tokens as '87' (RSA above 1024 since the chaining), '86' receipts AES CMAC, '88' curves P-256 and brainpoolP256r1",
              simple[5][1] == b"\x7B" and simple[6][1] == b"\x38" and simple[8][1] == b"\x00\x03", repr(simple))
        check("'67': '83' SHA-256, SHA-384, SHA-512 ('02' '03' '04')", simple[3][1] == b"\x02\x03\x04", simple[3][1].hex())
        check("'67': '81' with Security Domain and Trusted Path, no Card Lock or Card Terminate",
              simple[1][1][0] & 0x80 and simple[1][1][1] & 0x80 and not simple[1][1][0] & 0x18, simple[1][1].hex())
    except Exception as error:
        check("pySim's parser reads GET DATA '67'", False, f"{data.hex()} {error!r}")

    # GET DATA '66' through pySim's CardData: two '64' and the '66' Card/Chip Details; without the applet runtime
    # (URDOS_APPLET_RUNTIME=0) neither '65' nor '66' (UD-24).
    runtime = os.environ.get("URDOS_APPLET_RUNTIME", "1") != "0"
    data, sw = protected(scp, bytes.fromhex("80CA006600"))
    try:
        cd = CardData()
        cd.from_tlv(data)
        text = repr(cd.to_dict())
        check("'66': two SCPs of the ISD (Format 1)", text.count("secure_channel_protocol_of_isd") == 2, text)
        if runtime:
            check("'66': Card/Chip Details", "card_chip_details" in text, text)
        else:
            check("'66': no Card/Chip Details and no Card Configuration Details without the applet runtime",
                  "card_chip_details" not in text and "card_configuration_details" not in text, text)
    except Exception as error:
        check("pySim reads GET DATA '66'", False, f"{data.hex()} {error!r}")

    # PUT KEY of a new key set '33' in pySim's Basic Format, ciphered under the session's Key-DEK by pySim.
    new = keys(0x33)
    blocks = [{"key_type": "aes", "clear_key": k, "kcv": compute_kcv("aes", k)} for k in new]
    field = ADF_SD.AddlShellCommands.build_put_key_data(0x33, blocks, scp)
    data, sw = protected(scp, bytes([0x80, 0xD8, 0x00, 0x81, len(field)]) + field + b"\x00")
    check("PUT KEY of key set '33'", sw == b"\x90\x00", sw.hex())
    check("PUT KEY's response: the version and pySim's check values", data == b"\x33" + b"".join(b["kcv"] for b in blocks), data.hex())
    data, sw = protected(scp, bytes.fromhex("80CA00E000"))
    try:
        ki = KeyInformation()
        ki.from_tlv(data)
        text = repr(ki.to_dict())
        check("'E0' read by pySim holds key set '33'", "'key_version_number': 51" in text, text)
    except Exception as error:
        check("pySim reads 'E0'", False, f"{data.hex()} {error!r}")

    # STORE DATA in DGI format: '00B9' of three CRTs (pySim's), '8113' each ciphered by pySim, a key set '34'.
    store_keys = keys(0x34)
    crts = b""
    for ident, value in enumerate(store_keys, start=1):
        crt = KeyLoading.ControlReferenceTemplate()
        crt.from_dict({"control_reference_template": [{"key_usage_qualifier": {"sm_command": True, "crypto_checksum": True}},
                                                      {"key_type": "aes"}, {"key_length": 16}, {"key_identifier": ident},
                                                      {"key_version_number": 0x34}]})
        inner = crt.to_bytes() + b"\x84\x03" + compute_kcv("aes", value)
        crts += b"\xB9" + bytes([len(inner)]) + inner
    dgis = b"\x00\xB9" + bytes([len(crts)]) + crts
    for value in store_keys:
        ciphered = scp.encrypt_key(value)
        dgis += b"\x81\x13" + bytes([len(ciphered)]) + ciphered
    data, sw = protected(scp, bytes([0x80, 0xE2, 0xA8, 0x00, len(dgis)]) + dgis)
    check("STORE DATA '00B9' and three '8113' (P1 'A8')", sw == b"\x90\x00", sw.hex())
    # DGI '7F0D': '34' the Default Key Set (GPCS v2.4 clause 11.11.4.3).
    data, sw = protected(scp, bytes.fromhex("80E28801047F0D0134"))
    check("STORE DATA '7F0D' naming '34' (block '01' of the sequence)", sw == b"\x6A\x86", sw.hex())
    data, sw = protected(scp, bytes.fromhex("80E28800047F0D0134"))
    check("STORE DATA '7F0D' naming '34'", sw == b"\x90\x00", sw.hex())
    data, sw = protected(scp, bytes.fromhex("80CA00D500"))
    check("GET DATA 'D5': '34'", data[-1:] == b"\x34" and sw == b"\x90\x00", f"{data.hex()} {sw.hex()}")

    # RSA public key of 1024 bits at '73', Table 11-75 in pySim's Basic Format.
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key().public_numbers()
    n = key.n.to_bytes(128, "big")
    e = key.e.to_bytes(3, "big")
    field = (b"\x73" + ADF_SD.AddlShellCommands.encode_key_data_basic("rsa_modulus_n_cleartext", n, b"")[:-1]
             + ADF_SD.AddlShellCommands.encode_key_data_basic("rsa_public_exponent_e_cleartex", e, b""))
    data, sw = protected(scp, bytes([0x80, 0xD8, 0x00, 0x01, len(field)]) + field + b"\x00")
    check("PUT KEY of an RSA public key at '73'", sw == b"\x90\x00" and data == b"\x73", f"{data.hex()} {sw.hex()}")
    data, sw = protected(scp, bytes.fromhex("80CA00E000"))
    try:
        ki = KeyInformation()
        ki.from_tlv(data)
        text = repr(ki.to_dict())
        check("'E0' read by pySim holds the RSA key at '73'", "'key_version_number': 115" in text and "rsa_modulus_n_cleartext" in text, text)
    except Exception as error:
        check("pySim reads 'E0' with the RSA key", False, f"{data.hex()} {error!r}")

    # A session with the set STORE DATA made, and with P1 '00' the Default Key Set '7F0D' named.
    check("the MNO-SD is selected again", select(MNO_SD)[1] == b"\x90\x00")
    check("a session with key set '34', made by STORE DATA", session(0x34) is not None)
    check("the MNO-SD is selected again", select(MNO_SD)[1] == b"\x90\x00")
    check("a session with key set '33', made by PUT KEY", session(0x33) is not None)
    check("the MNO-SD is selected again", select(MNO_SD)[1] == b"\x90\x00")
    check("P1 '00' takes the Default Key Set '34'", session(0x34, p1=0x00) is not None)
    card.close()
    print(f"{checks} checks, {failures} failed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
