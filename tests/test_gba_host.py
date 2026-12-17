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

"""UrdOS test: GBA_U of the ISIM on the workstation card, read back with pySim.

Usage: test_gba_host.py <urdos-host> <urdos-mkimage> <tools/upp2prov.py> <TS.48 folder> <work directory>

The GSMA test profile (TS.48 v7.0, eSIM_GTP_SAIP2.3_NoBERTLV_NoRAMRFM) through tools/upp2prov.py (pySim) and urdos-mkimage,
with service 2 (GBA) set in the ISIM's EF IST and service 68 in the USIM's EF UST; its ISIM has EF GBABP '6FD5' and EF
GBANL '6FD7' (the optional ISIM template, TCA v3.4.1 clause 9.6.2), its USIM neither. Then, through urdos-host's line
interface, as a terminal does it (TS 33.220 v19.1 Annex G; TS 31.103 v19 clauses 7.1.1.2, 7.1.1.3, 7.1.2.3, 7.1.2.4):

  - AUTHENTICATE in GBA bootstrapping mode with RAND and AUTN* computed here: the profile's USIM test algorithm (3GPP TS
    34.108 v15.2 clause 8.1.2, tests/aka_reference.py), MAC* = MAC XOR Trunc(SHA-256(IK)) with Python's hashlib; the
    answer 'DB' and RES with its last bit flipped;
  - EF GBABP read and decoded by pySim (pySim.ts_31_103.EF_GBABP): the RAND; the ME's B-TID and key lifetime written
    with pySim's encoder;
  - AUTHENTICATE in NAF derivation mode: Ks_ext_NAF = HMAC-SHA-256(CK || IK, S) of Annex B (tests/gba_reference.py's
    kdf, the IMPI as pySim decodes EF IMPI); EF GBANL's record decoded by pySim (EF_GBANL): the NAF_ID and the B-TID;
  - a second NAF_ID into the next record, the first again in its own record;
  - the USIM with service 68 and no EF GBABP: '6A 88'; the ISIM without service 2: '98 64'.
Every status word is held to TS 31.103 v19 clause 7.1.3.2's column of AUTHENTICATE. Without the packages or pySim the
test counts as skipped (77).
"""
from __future__ import annotations

import hashlib
import pathlib
import re
import subprocess
import sys
import spec_library  # noqa: E402  (tests/spec_library.py: the library and the packages, from the option or the environment)

SKIP = 77
HERE = pathlib.Path(__file__).resolve().parent
PACKAGE = "TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV_NoRAMRFM.rename2der"
ISIM = "A0000000871004FF49FF0589"
USIM = "A0000000871002FF49FF0589"
# TS 31.103 v19 clause 7.1.3.2: the status words of AUTHENTICATE in an ISIM.
ISIM_WORDS = {"9000", "91XX", "9862", "9864", "6200", "62F1", "62F3", "63F1", "6400", "6500", "6581", "6700", "67XX", "6800", "6881",
              "6882", "6982", "6984", "6985", "6A81", "6A86", "6A88", "6B00", "6E00", "6F00", "6FXX"}


def word_allowed(sw: int, words: set[str]) -> bool:
    text = f"{sw:04X}"
    return any(all(w[i] in ("X", text[i]) for i in range(4)) for w in words)


def edit_prov(text: str) -> str:
    """Service 2 in the ISIM's EF IST, service 68 in the USIM's EF UST (byte 9, b4)."""
    out = []
    for line in text.splitlines():
        m = re.match(r"(ef\s+6F07 in=3F00/7FB0 .* data=)([0-9A-F]+)$", line)
        if m:
            data = bytearray(bytes.fromhex(m.group(2)))
            data[0] |= 0x02
            line = m.group(1) + data.hex().upper()
        m = re.match(r"(ef\s+6F38 in=3F00/7FD0 .* data=)([0-9A-F]+)$", line)
        if m:
            data = bytearray(bytes.fromhex(m.group(2)))
            data[8] |= 0x08
            line = m.group(1) + data.hex().upper()
        out.append(line)
    return "\n".join(out) + "\n"


def main() -> int:
    host, mkimage, upp2prov, given, work = sys.argv[1:6]
    folder = spec_library.ts48(given)
    if folder is None:
        print(spec_library.NOT_SET)
        return SKIP
    package = folder / PACKAGE
    if not package.is_file():
        print("skipped: the GSMA test profile package is not in the specification library")
        return SKIP
    try:
        from pySim.ts_31_103 import EF_GBABP, EF_GBANL, EF_IMPI
    except ImportError:
        print("skipped: the decoding needs pySim")
        return SKIP
    sys.path.insert(0, str(HERE))
    import aka_reference as T
    import gba_reference as G
    from test_conf_31122 import Card

    out = pathlib.Path(work)
    out.mkdir(parents=True, exist_ok=True)
    prov, image = out / "gba.prov", out / "gba.img"
    done = subprocess.run([sys.executable, upp2prov, str(package), str(prov)], capture_output=True, text=True, timeout=300)
    if done.returncode != 0:
        print(f"FAILED upp2prov: {done.stdout}{done.stderr}")
        return 1
    text = prov.read_text(encoding="ascii")
    key = bytes.fromhex(re.search(r"aka\s+in=3F00/7FB0 algorithm=3 options=([0-9A-F]{2}) key=([0-9A-F]{32})", text).group(2))
    if "6FD5 in=3F00/7FB0" not in text or "6FD7 in=3F00/7FB0" not in text:
        print("FAILED the image has no EF GBABP and EF GBANL in its ISIM: the build carries no GBA (core/include/urdos/features.h)")
        return 1
    prov.write_text(edit_prov(text), encoding="ascii")
    done = subprocess.run([mkimage, str(prov), str(image)], capture_output=True, text=True, timeout=120)
    if done.returncode != 0:
        print(f"FAILED urdos-mkimage: {done.stdout}{done.stderr}")
        return 1

    failures: list[str] = []
    held = 0

    def expect(what: str, ok: bool) -> None:
        nonlocal held
        if ok:
            held += 1
        else:
            failures.append(what)

    card = Card(host, str(image))
    try:
        card.line("on")

        def apdu(command: str) -> tuple[bytes, int]:
            data, sw = card.apdu(command)
            if command.replace(" ", "")[2:4] == "88":
                expect(f"{command[:14]} answered {sw:04X}, which TS 31.103 7.1.3.2 does not have", word_allowed(sw, ISIM_WORDS))
            return data, sw

        _, sw = apdu("00A4040C0C" + ISIM)
        expect(f"SELECT ISIM {sw:04X}", sw == 0x9000)
        rand = bytes.fromhex("23553CBE9637A89D218AE64DAE47BF35")
        xdout = T.xdout_of(key, rand)
        sqn, amf = bytes.fromhex("000000000040"), bytes.fromhex("8000")
        plain = T.network_autn(key, rand, sqn, amf)
        ck, ik = T.f3(xdout), T.f4(xdout)
        mac_star = bytes(a ^ b for a, b in zip(plain[8:], hashlib.sha256(ik).digest()[:8]))
        autn_star = plain[:8] + mac_star
        data, sw = apdu("00880084 23 DD 10" + rand.hex() + "10" + autn_star.hex())
        if sw == 0x6982:
            # The profile's PIN 1, if it is enabled: '0000' of the GSMA test profile.
            apdu("0020000108 30303030FFFFFFFF")
            data, sw = apdu("00880084 23 DD 10" + rand.hex() + "10" + autn_star.hex())
        res = bytes(data[2:2 + data[1]]) if len(data) >= 2 else b""
        want = bytearray(T.f2(xdout, len(res) * 8 - 1)) if res else bytearray()
        if want:
            want[-1] ^= 0x01
        expect(f"bootstrapping: {sw:04X} {data.hex()}", sw == 0x9000 and data[:1] == b"\xDB" and len(res) >= 4 and res == bytes(want))
        # The token as a plain AUTN (no MAC modification): '98 62'.
        _, sw = apdu("00880084 23 DD 10" + rand.hex() + "10" + plain.hex())
        expect(f"the unmodified AUTN: {sw:04X}", sw == 0x9862)
        # EF GBABP through pySim's decoder: the RAND, an empty B-TID and key lifetime.
        _, sw = apdu("00A4000C02 6FD5")
        expect(f"SELECT EF GBABP {sw:04X}", sw == 0x9000)
        body, sw = apdu("00B0000000")
        decoded = EF_GBABP().decode_bin(body) or {}
        expect(f"EF GBABP {decoded}", sw == 0x9000 and decoded.get("rand") == rand.hex() and decoded.get("b_tid") == "" and decoded.get("key_lifetime") == "")
        # The ME's B-TID and key lifetime, by pySim's encoder.
        b_tid = "base64rand@bsf.example.test"
        written = EF_GBABP().encode_bin({"rand": rand.hex(), "b_tid": b_tid.encode().hex(), "key_lifetime": "0E10"})
        _, sw = apdu(f"00D60000{len(written):02X}" + written.hex())
        expect(f"UPDATE BINARY EF GBABP {sw:04X}", sw == 0x9000)
        # The IMPI as pySim reads EF IMPI.
        _, sw = apdu("00A4000C02 6F02")
        impi_body, _ = apdu("00B0000000")
        impi = EF_IMPI().decode_bin(impi_body)["nai"].encode()
        ks = ck + ik
        for record, naf in ((1, b"naf1.example.test" + bytes.fromhex("0100000002")), (2, b"naf2.example.test" + bytes.fromhex("0100000100")),
                            (1, b"naf1.example.test" + bytes.fromhex("0100000002"))):
            data, sw = apdu(f"00880084{2 + len(naf):02X} DE {len(naf):02X}" + naf.hex())
            expect(f"NAF derivation of {naf!r}: {sw:04X} {data.hex()}",
                   sw == 0x9000 and data == bytes([0xDB, 0x20]) + G.kdf(ks, b"gba-me", rand, impi, naf))
            _, sw = apdu("00A4000C02 6FD7")
            body, sw = apdu(f"00B2{record:02X}0400")
            try:
                got = EF_GBANL().decode_record_bin(body, record)
                ok = got[0]["naf_id"]["fqdn"] == naf[:-5].decode() and got[0]["naf_id"]["ua_spi"] == naf[-5:] and got[1]["b_tid"] == b_tid
            except (IndexError, KeyError, ValueError, TypeError) as error:
                got, ok = f"{body.hex()} ({error})", False
            expect(f"EF GBANL record {record}: {sw:04X} {got}", sw == 0x9000 and ok)
        # The USIM with service 68 and no EF GBABP: "this file shall be present", '6A 88'.
        _, sw = apdu("00A4040C0C" + USIM)
        _, sw = card.apdu("00880084 23 DD 10" + rand.hex() + "10" + autn_star.hex())
        expect(f"the USIM without EF GBABP: {sw:04X}", sw == 0x6A88)
    finally:
        card.close()
    # The ISIM without service 2: '98 64'.
    prov.write_text(text, encoding="ascii")
    done = subprocess.run([mkimage, str(prov), str(image)], capture_output=True, text=True, timeout=120)
    card = Card(host, str(image))
    try:
        card.line("on")
        card.apdu("00A4040C0C" + ISIM)
        _, sw = card.apdu("00880084 23 DD 10" + rand.hex() + "10" + autn_star.hex())
        expect(f"the ISIM without service 2: {sw:04X}", sw == 0x9864)
    finally:
        card.close()
    for failure in failures:
        print("FAILED", failure)
    print(f"gba host: {held} held, {len(failures)} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
