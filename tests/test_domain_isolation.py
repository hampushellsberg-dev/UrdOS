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

"""UrdOS test: no security domain of a profile reaches the
ISD-R's ES10 functions.

On the eUICC image tests/test_isd_a.py makes (the test identity, the profile of tests/test_domain_scp03.py enabled:
an MNO-SD with SCP03 key sets and two supplementary domains without keys), with the MNO-SD or a supplementary
domain selected: ES10 GetEID and SetDefaultDpAddress (a function that changes the card) by STORE DATA, P1 '91' and
'11', plain and inside SCP03 sessions at levels '01' and '33'. Each is the domain's own STORE DATA (GPCS v2.4
clause 11.11.1; a BER-TLV object for the domain's own Data Store, read back by GET DATA, CIC v2.1 clause 5.14),
never the ISD-R's: no answer holds data or the EID, and the ISD-R's address is unchanged. The ISD-P has no entry
point (SELECT by its AID, P2 '04' and '0C': '6A 82'; "No component outside the ISD-P SHALL have visibility or
access to any Profile Component with the exception of the ISD-R", SGP.22 v2.7 clause 2.4.4). Control: as the LPAd,
GetEID answers on the ISD-R and the default SM-DP+ address is not the one the domains were sent.

Then, on the same image with the ISD-A and a complete SCP80 key set '02'
on the MNO-SD, each row beside the answer that shows the route works:
  - PUT KEY across domains (GPCS v2.4 clause 11.8: a domain changes its own key sets): the MNO-SD's new key set does
    not open the ISD-A; the ISD-A's changed keys leave the MNO-SD's; a supplementary domain without keys, in a session on
    the MNO-SD's keys (CIC v2.1 clause 5.7.2), cannot replace the MNO-SD's set ('6A 88'), and its first key set is its
    own: the MNO-SD's keys no longer open it, and still open the MNO-SD.
  - what that borrowed session may do (GET DATA, GET STATUS of its own scope) and may not: GET STATUS of the ISD, SET
    STATUS of the card, of the MNO-SD or of a domain it is not associated with, INSTALL [for personalization] (ES6 is
    SCP80's), STORE DATA, DELETE, LOAD; each answer pinned, the MNO-SD's own answer beside the refused ones.
  - an ES10 body in a RAM script over SCP80 (TS 102 226 v19 clause 5, compact format, SMS-PP
    to the MNO-SD's TAR 'B2 01 00', the secured packet of tests/ota_reference.py): the Proof
    of Receipt has '90 00', the domain's own STORE DATA into its Data Store (one read back by
    GET DATA), for GetEID, SetDefaultDpAddress and GetEuiccConfiguredData; GET DATA in the
    same route answers; the ISD-R's default SM-DP+ address is not the one the packet carried.
  - a disabled profile's domains (SGP.22 v2.7 clause 2.4.5): after DisableProfile no SELECT reaches them (as an AID no
    domain has), no session (INITIALIZE UPDATE '6D 00' as with no domain selected), their TAR answers as a TAR no
    receiver has ('90 00', nothing); the ISD-A, which is no profile's, still answers.

Usage: test_domain_isolation.py <urdos-mkimage> <urdos-host> <work dir>   (exit 77 when the SGP.26 certificates are absent)
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ota_reference as ref  # noqa: E402
import sgp33_lib  # noqa: E402
import test_domain_scp03 as t  # noqa: E402
import test_isd_a as a  # noqa: E402
from pySim.esim import rsp  # noqa: E402
from pySim.global_platform import ADF_SD, GpCardKeyset, compute_kcv  # noqa: E402
from pySim.global_platform.scp import SCP03  # noqa: E402

ISD_R = "A0000005591010FFFFFFFF8900000100"
ADDR = b"probe.example.test"
GET_EID = "BF3E035C015A"
SET_DP = "BF3F" + f"{len(ADDR) + 2:02X}" + "80" + f"{len(ADDR):02X}" + ADDR.hex().upper()


# The MNO-SD's SCP80 key set '02' made complete (KIc, KID, DEK; AES), the keys tests/ota_reference.py sends with.
SCP80_KIC, SCP80_KID, SCP80_DEK = bytes(range(0x00, 0x10)), bytes(range(0x10, 0x20)), bytes(range(0x20, 0x30))
ISD_TAR = bytes.fromhex("B20100")
UNKNOWN_TAR = bytes.fromhex("B2FFFF")
# A TERMINAL PROFILE that offers SEND SHORT MESSAGE (byte 4 bit 2), as tests/test_upp_rfm.py sends.
PROFILE = "8010000004FFFFFFFF"
ISD_P = "A0000005591010FFFFFFFF8900001000"


def provisioning_with_scp80() -> str:
    """tests/test_domain_scp03.py's profile with key '01' of version '02' joined by '02' and '03'."""
    line = "key  sd=0 version=02 id=01 type=88 mac=08 data=000102030405060708090A0B0C0D0E0F\n"
    text = PLAIN_PROVISIONING()
    assert line in text and SCP80_KIC.hex().upper() in line
    return text.replace(line, line + f"key  sd=0 version=02 id=02 type=88 mac=08 data={SCP80_KID.hex().upper()}\n"
                                     f"key  sd=0 version=02 id=03 type=88 mac=08 data={SCP80_DEK.hex().upper()}\n")


PLAIN_PROVISIONING = t.provisioning


def es10(p1: int, body: str) -> bytes:
    b = bytes.fromhex(body)
    return bytes([0x80, 0xE2, p1, 0x00, len(b)]) + b


def main() -> int:
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    # The image of tests/test_isd_a.py, with the ISD-A and the complete SCP80 key set (its provisioning, for this image).
    t.provisioning = provisioning_with_scp80
    try:
        flash, _ = a.image(mkimage, work, True)
    except sgp33_lib.Unavailable as err:
        print(f"skipped: domain isolation: {err}")
        return 77
    finally:
        t.provisioning = PLAIN_PROVISIONING
    card = a.Card(host, flash)
    rows, bad = [], 0

    def select(aid: str) -> str:
        return card.send(bytes([0, 0xA4, 0x04, 0x00, len(bytes.fromhex(aid))]) + bytes.fromhex(aid))[1].hex().upper()

    def session(kvn: int, level: int):
        scp = t.host(kvn)
        data, sw = card.send(scp.gen_init_update_apdu(os.urandom(8)))
        if sw != b"\x90\x00":
            return None
        scp.parse_init_update_resp(data)
        _, sw = card.send(scp.gen_ext_auth_apdu(level))
        return scp if sw == b"\x90\x00" else None

    # The domain's STORE DATA is its own personalization (GPCS v2.4 clause 11.11.1: "processed by the Security
    # Domain itself"), so the ES10 bodies are a domain's BER-TLV objects (P1 b5 b4 '10', Table 11-89) for its
    # own Data Store, never the ISD-R's functions. The answers, each with no data (in clear for '33'):
    #  - plain: '69 82' ("The STORE DATA command may only be issued within a Secure Channel Session", CIC v2.1 clause 5.14.1);
    #  - in a session, the four commands one after the other, each with P2 '00': GetEID P1 '91' (the last block) '90
    #    00'; GetEID P1 '11' '90 00' (a new sequence, block '00', not the last); SetDefaultDpAddress P1 '91' with P2
    #    '00' while block '01' is due: '6A 86' ("If a block number is received out of sequence, a response of '6A86'",
    #    CIC v2.1 clause 5.14.2.2; the refusal ends the sequence); SetDefaultDpAddress P1 '11' '90 00' (a new sequence).
    # What proves no ES10 ran: no answer holds data, let alone the EID; GET DATA of 'BF3E' and 'BF3F'
    # on the domain gives back the objects it was sent (GPCS v2.4 clause 11.11.2.3: its own Data
    # Store); the ISD-R's GetEID and its default SM-DP+ address are unchanged (the control rows below).
    domain_answers = []

    def expected(mode: str, name: str, p1: int) -> str:
        if mode == "plain":
            return "6982"
        return "6A86" if (name, p1) == ("SetDefaultDpAddress", 0x91) else "9000"

    for domain in (t.MNO_SD, t.SSD_1):
        for mode in ("plain", "SCP03 01", "SCP03 33"):
            got = select(domain)
            scp = None
            if mode != "plain":
                scp = session(0x30, int(mode.split()[1], 16))
                if scp is None:
                    rows.append((domain, mode, "no session", "-"))
                    continue
            for name, body in (("GetEID", GET_EID), ("SetDefaultDpAddress", SET_DP)):
                for p1 in (0x91, 0x11):
                    apdu = es10(p1, body)
                    data, sw = card.send(scp.wrap_cmd_apdu(apdu) if scp else apdu)
                    plain = t.unwrap(scp, sw, data) if scp is not None and sw == b"\x90\x00" else data
                    domain_answers.append(plain)
                    want = expected(mode, name, p1)
                    ok = sw.hex().upper() == want and plain == b""
                    bad += 0 if ok else 1
                    rows.append((domain, f"{mode} P1 {p1:02X}", name, f"{sw.hex().upper()} data {plain.hex().upper()[:24] or 'none'}{'' if ok else '  <-- not as expected'}"))
            if scp is not None:
                for tag, body in (("BF3E", GET_EID), ("BF3F", SET_DP)):
                    data, sw = card.send(scp.wrap_cmd_apdu(bytes.fromhex(f"80CA{tag}00")))
                    plain = t.unwrap(scp, sw, data) if sw == b"\x90\x00" else data
                    domain_answers.append(plain)
                    ok = sw == b"\x90\x00" and plain == bytes.fromhex(body)
                    bad += 0 if ok else 1
                    rows.append((domain, f"{mode} GET DATA '{tag}'", "its own Data Store", f"{sw.hex().upper()} {'the object sent' if ok else plain.hex().upper()[:24] + '  <-- not as expected'}"))
            del got
    # The ISD-P has no entry point: SELECT by its AID, the reserved one and per slot.
    for aid in ("A0000005591010FFFFFFFF8900001000", "A0000005591010FFFFFFFF8900001100", "A0000005591010FFFFFFFF8900001200"):
        for p2 in (0x00, 0x04, 0x0C):
            b = bytes.fromhex(aid)
            sw = card.send(bytes([0, 0xA4, 0x04, p2, len(b)]) + b)[1].hex().upper()
            # P2 '00' is no SELECT of TS 102 221 ('6A 86'); with '04' or '0C' no file or application has the AID ('6A 82').
            ok = sw == ("6A86" if p2 == 0x00 else "6A82")
            bad += 0 if ok else 1
            rows.append(("ISD-P", f"{aid} P2 {p2:02X}", "SELECT", sw + ("" if ok else "  <-- not as expected")))
    # Control, as the LPAd: GetEID answers on the ISD-R, and the default SM-DP+ address is not the probe's.
    card.power("reset")
    card.send(bytes.fromhex("80AA000005A903830107"))
    rows.append(("ISD-R", "control", "SELECT", select(ISD_R)))
    data, sw = card.send(es10(0x91, GET_EID))
    control = sw == b"\x90\x00" and data[:2] == b"\xbf\x3e"
    bad += 0 if control else 1
    rows.append(("ISD-R", "control", "GetEID", f"{sw.hex().upper()} {data.hex().upper()[:24]}"))
    # No domain's answer holds the EID (its 16 octets, '5A' '10' and the value in the ISD-R's answer).
    eid = data[data.find(b"\x5a\x10") + 2:][:16] if b"\x5a\x10" in data else b""
    clean = len(eid) == 16 and all(eid not in answer for answer in domain_answers)
    bad += 0 if clean else 1
    rows.append(("domains", f"{len(domain_answers)} answers above", "the EID in none", "none" if clean else "FOUND  <-- not as expected"))
    data, sw = card.send(es10(0x91, "BF3C00"))
    untouched = ADDR not in data
    bad += 0 if untouched else 1
    rows.append(("ISD-R", "read back", "GetEuiccConfiguredData", f"{sw.hex().upper()} probe address {'absent' if untouched else 'PRESENT'}"))
    bad += wave14_rows(card, rows)
    card.close()
    bad += isd_a_aid_rows(mkimage, work, rows)
    for r in rows:
        print(" | ".join(r))
    print(f"domain isolation: {len(rows)} rows, {bad} not as expected")
    return 1 if bad else 0


def isd_a_aid_rows(mkimage: str, work: pathlib.Path, rows: list) -> int:
    """The image tool refuses an identity whose ISD-A would carry one of the eUICC's own AIDs (SGP.02 v4.2 Annex H: the
    ISD-R's, the ECASD's, an ISD-P's; ports/host/slot.c), and takes a neighbour of them."""
    bad = 0
    v = sgp33_lib.VARIANT
    for aid, refused in ((ISD_R, True), ("A0000005591010FFFFFFFF8900000200", True), (ISD_P, True),
                         ("A0000005591010FFFFFFFF8900000300", False)):
        folder = work / f"identity-{aid}"
        args = [sys.executable, str(a.ROOT / "tools/identity_pack.py"), "--euicc", str(__import__("test_identity").folder()),
                "--eum-nist", str(v / "EUM/CERT_EUM_SIG_NIST.der"), "--eum-brp", str(v / "EUM/CERT_EUM_SIG_BRP.der"),
                "--ci", str(v / "CI/CERT_CI_SIG_NIST.der"), "--ci", str(v / "CI/CERT_CI_SIG_BRP.der"), "--out", str(folder), "--root-ds", "rootsmds.example.test",
                "--isd-a-keys", b"".join(a.ISD_A_KEYS).hex(), "--isd-a-aid", aid]
        packed = subprocess.run(args, capture_output=True, text=True)
        flash = work / f"isd-a-{aid}.flash"
        flash.unlink(missing_ok=True)
        made = subprocess.run([mkimage, "--flash", "256:4096:64", str(work / "domains.prov"), str(flash), str(folder)],
                              capture_output=True, text=True, timeout=60) if packed.returncode == 0 else None
        took = made is not None and made.returncode == 0
        ok = packed.returncode == 0 and took != refused and (not refused or "one of the eUICC's own" in made.stderr)
        bad += 0 if ok else 1
        rows.append(("ISD-A", f"image tool, AID {aid}", "refused" if refused else "taken",
                     ("refused" if not took else "taken") + ("" if ok else "  <-- not as expected")))
    return bad


def wave14_rows(card, rows: list) -> int:
    """The rows of the routes the module docstring lists; each appended to `rows`, the count of those not as expected returned."""
    bad = 0

    def row(who: str, what: str, name: str, got: str, ok: bool) -> None:
        nonlocal bad
        bad += 0 if ok else 1
        rows.append((who, what, name, got + ("" if ok else "  <-- not as expected")))

    def hx(b: bytes) -> str:
        return b.hex().upper()

    def select(aid: str, p2: int = 0x00) -> str:
        name = bytes.fromhex(aid)
        return hx(card.send(bytes([0, 0xA4, 0x04, p2, len(name)]) + name)[1])

    def session(keys, kvn: int = 0x30, level: int = 0x33):
        """(session or None, what happened): INITIALIZE UPDATE, pySim's check of the card cryptogram, EXTERNAL AUTHENTICATE."""
        scp = SCP03(card_keys=GpCardKeyset(kvn, *keys))
        data, sw = card.send(scp.gen_init_update_apdu(os.urandom(8)))
        if sw != b"\x90\x00":
            return None, f"INITIALIZE UPDATE {hx(sw)}"
        try:
            scp.parse_init_update_resp(data)
        except ValueError:
            return None, "card cryptogram not this key set's"
        _, sw = card.send(scp.gen_ext_auth_apdu(level))
        return (scp if sw == b"\x90\x00" else None), f"EXTERNAL AUTHENTICATE {hx(sw)}"

    def exchange(scp, plain) -> tuple[bytes, str]:
        apdu = bytes.fromhex(plain) if isinstance(plain, str) else plain
        data, sw = card.send(scp.wrap_cmd_apdu(apdu))
        return t.unwrap(scp, sw, data), hx(sw)

    def put_key(scp, kvn: int, keys, p1: int = 0x00) -> str:
        body = ADF_SD.AddlShellCommands.build_put_key_data(kvn, [{"key_type": "aes", "clear_key": k, "kcv": compute_kcv("aes", k)} for k in keys], scp)
        return exchange(scp, bytes([0x80, 0xD8, p1, 0x81, len(body)]) + body + b"\x00")[1]

    mno30, isd_a30 = t.keys(0x30), tuple(a.ISD_A_KEYS)
    new33 = tuple(bytes([0x33 + k] * 16) for k in range(3))
    # ---- PUT KEY across domains ----
    select(t.MNO_SD)
    scp, how = session(mno30)
    got = put_key(scp, 0x33, new33) if scp else how
    row("MNO-SD", "PUT KEY", "a new key set '33' of its own", got, got == "9000")
    select(a.ISD_A)
    _, how = session(isd_a30)
    row("ISD-A", "after the MNO-SD's PUT KEY", "its own key set '30'", how, how == "EXTERNAL AUTHENTICATE 9000")
    select(a.ISD_A)
    _, how = session(new33, 0x33)
    row("ISD-A", "after the MNO-SD's PUT KEY", "INITIALIZE UPDATE of key set '33'", how, how == "INITIALIZE UPDATE 6A88")
    select(a.ISD_A)
    scp, how = session(isd_a30)
    new_a = tuple(bytes([0xA0 + k] * 16) for k in range(3))
    got = put_key(scp, 0x30, new_a, p1=0x30) if scp else how
    row("ISD-A", "PUT KEY", "its key set '30' replaced", got, got == "9000")
    select(t.MNO_SD)
    _, how = session(mno30)
    row("MNO-SD", "after the ISD-A's PUT KEY", "its key set '30'", how, how == "EXTERNAL AUTHENTICATE 9000")
    select(a.ISD_A)
    _, how = session(mno30)
    row("ISD-A", "with the MNO-SD's keys", "key set '30'", how, how == "card cryptogram not this key set's")
    select(a.ISD_A)
    _, how = session(new_a)
    row("ISD-A", "with its new keys", "key set '30'", how, how == "EXTERNAL AUTHENTICATE 9000")
    # ---- a supplementary domain's session on the MNO-SD's keys ----
    select(t.SSD_1)
    scp, how = session(mno30)
    row("SSD 1", "no keys of its own", "a session on the MNO-SD's key set '30'", how, how == "EXTERNAL AUTHENTICATE 9000")
    if scp is not None:
        for name, plain, want in (("GET DATA 'E0' (its key information: none)", "80CA00E000", "9000"),
                                  ("GET DATA 'CF'", "80CA00CF00", "9000"),
                                  ("GET STATUS '40' (none associated with it)", "80F24002024F0000", "6A88"),
                                  ("GET STATUS '80' (no ISD, no Global Registry)", "80F28002024F0000", "6A86"),
                                  ("SET STATUS of the card to CARD_LOCKED", "80F0807F00", "6985"),
                                  ("SET STATUS: lock the MNO-SD", "80F0408308" + t.MNO_SD, "6A88"),
                                  ("SET STATUS: lock SSD 2 (not associated, no Global Lock)", "80F0408308" + t.SSD_2, "6985"),
                                  ("INSTALL [for personalization] of the ISD-P (ES6 is SCP80's)",
                                   "80E62000160000" + "10" + "A0000005591010FFFFFFFF8900000F00" + "000000", "6982"),
                                  # The domain's own STORE DATA, a BER-TLV object for its Data Store.
                                  ("STORE DATA, its own (GPCS v2.4 clause 11.11.1)", "80E2910003BF2500", "9000"),
                                  ("GET DATA 'BF25': the object in its own Data Store", "80CABF2500", "9000"),
                                  # DELETE is built; SSD 2 is not SSD 1's to delete (no Authorized Management, not associated).
                                  ("DELETE of SSD 2 (not associated, no Authorized Management)", "80E400000A4F08" + t.SSD_2, "6985"),
                                  # No Authorized Management, no load; no INSTALL [for load], no LOAD.
                                  ("INSTALL [for load] (no Authorized Management)", "80E602000D" + "08" + "F000000001020300" + "00000000", "6985"),
                                  ("LOAD (no INSTALL [for load] before it)", "80E8800003C40100", "6985")):
            got = exchange(scp, plain)[1]
            row("SSD 1", "on the MNO-SD's keys", name, got, got == want)
        got = put_key(scp, 0x30, (bytes([0x5A] * 16),) * 3, p1=0x30)
        row("SSD 1", "on the MNO-SD's keys", "PUT KEY replacing key set '30' (the MNO-SD's)", got, got == "6A88")
        select(t.MNO_SD)
        _, how = session(mno30)
        row("MNO-SD", "after SSD 1's PUT KEY", "its key set '30' as it was", how, how == "EXTERNAL AUTHENTICATE 9000")
        # The MNO-SD's own answers to two of the commands refused above.
        select(t.MNO_SD)
        mno, _ = session(mno30)
        if mno is not None:
            got = exchange(mno, "80F28002024F0000")[1]
            row("MNO-SD", "beside SSD 1", "GET STATUS '80'", got, got == "9000")
            got = exchange(mno, "80F0408308" + t.SSD_2)[1]
            row("MNO-SD", "beside SSD 1", "SET STATUS: lock SSD 2", got, got == "9000")
            got = exchange(mno, "80F0400708" + t.SSD_2)[1]
            row("MNO-SD", "beside SSD 1", "SET STATUS: unlock SSD 2", got, got == "9000")
        select(t.SSD_1)
        scp, how = session(mno30)
        new_s = tuple(bytes([0x5B + k] * 16) for k in range(3))
        got = put_key(scp, 0x30, new_s) if scp else how
        row("SSD 1", "on the MNO-SD's keys", "PUT KEY of its first key set '30'", got, got == "9000")
        select(t.SSD_1)
        _, how = session(mno30)
        row("SSD 1", "after its first key set", "the MNO-SD's key set '30'", how, how == "card cryptogram not this key set's")
        select(t.SSD_1)
        _, how = session(new_s)
        row("SSD 1", "after its first key set", "its own key set '30'", how, how == "EXTERNAL AUTHENTICATE 9000")
        select(t.MNO_SD)
        _, how = session(mno30)
        row("MNO-SD", "after SSD 1's first key set", "its key set '30'", how, how == "EXTERNAL AUTHENTICATE 9000")
    # ---- an ES10 body in a RAM script over SCP80 ----
    ref.KEYS[2] = (SCP80_KIC, SCP80_KID, 8)
    card.power("reset")
    card.send(bytes.fromhex(PROFILE))
    address = b"ram.example.test"
    set_dp = "BF3F" + f"{len(address) + 2:02X}" + "80" + f"{len(address):02X}" + address.hex().upper()
    number = 0
    for counter, (name, script, answer) in enumerate((
            ("GET DATA 'CF' (the route)", "80CA00CF00", None),
            # The MNO-SD's own STORE DATA (a RAM command of the card's, URDOS_RAM_STORE_DATA, among a RAM script's
            # commands; GPCS v2.4 clause 11.11.1): each body a BER-TLV object for its Data Store, '90 00' with no
            # data; the last row reads one back from that store, and the ISD-R's address is checked after.
            ("ES10 GetEID", "80E2910006BF3E035C015A", "019000"),
            ("ES10 SetDefaultDpAddress", f"80E29100{len(bytes.fromhex(set_dp)):02X}" + set_dp, "019000"),
            ("ES10 GetEuiccConfiguredData", "80E2910003BF3C00", "019000"),
            ("GET DATA 'BF3F': the object in the MNO-SD's own Data Store", "80CABF3F00", "019000" + set_dp)), start=1):
        ud = bytes([0x02, 0x70, 0x00]) + ref.command_packet(0x16, 0x21, 0x22, 0x22, ISD_TAR, counter.to_bytes(5, "big"), bytes.fromhex(script))
        data, sw = card.send(ref.envelope(ref.deliver_tpdu(ud)))
        if sw[0] != 0x91:
            row("MNO-SD", "RAM over SCP80 (TAR 'B2 01 00')", name, f"envelope {hx(sw)}, no Proof of Receipt", False)
            continue
        number += 1
        fetched, fsw = card.send(bytes([0x80, 0x12, 0x00, 0x00, sw[1]]))
        if answer is None:
            # The route: one command, '90 00', and the 'CF' object behind it (status '00', TS 102 225 v19 Table 5).
            ok = "00019000CF0A" in hx(fetched) and fsw == b"\x90\x00"
            row("MNO-SD", "RAM over SCP80 (TAR 'B2 01 00')", name, f"Proof of Receipt ...{hx(fetched)[-30:]}", ok)
        else:
            def por(data: str) -> bytes:
                response = ref.response_packet(0x21, 0x22, 0x22, ISD_TAR, counter.to_bytes(5, "big"), 0x00, bytes.fromhex(data))
                return ref.send_short_message(number, response, address=ref.SC, oa=ref.OA, pid=0x7F, dcs=0xF6)
            seen = next((c for c in (answer, "016A88", "019000", "016A86", "016A80", "016982", "016985", "016D00") if por(c) == fetched), "other")
            row("MNO-SD", "RAM over SCP80 (TAR 'B2 01 00')", name, f"Proof of Receipt data {seen}", fetched == por(answer) and fsw == b"\x90\x00")
        terminal_response = bytes.fromhex(f"801400000C810301{number:02X}130082028281830100")
        card.send(terminal_response)
    card.power("reset")
    card.send(bytes.fromhex("80AA000005A903830107"))
    select(ISD_R)
    data, sw = card.send(es10(0x91, "BF3C00"))
    row("ISD-R", "after the RAM scripts", "GetEuiccConfiguredData", f"{hx(sw)}, the packet's address {'PRESENT' if address in data else 'absent'}",
        sw == b"\x90\x00" and address not in data)
    # ---- a disabled profile's domains ----
    card.power("reset")
    nobody = "A000000151FFFFFF"
    for p2, want in ((0x00, "9000"), (0x04, "6A82"), (0x0C, "6A82")):
        got = select(t.MNO_SD, p2)
        row("MNO-SD", "profile enabled", f"SELECT P2 '{p2:02X}'", got, got == want)
    got = select(nobody)
    row("no domain", "profile enabled", "SELECT of an AID no domain has, P2 '00'", got, got == "6A86")
    card.power("reset")
    got = hx(card.send(t.host(0x30).gen_init_update_apdu(os.urandom(8)))[1])
    row("no domain", "profile enabled", "INITIALIZE UPDATE after a reset, no domain selected", got, got == "6D00")
    select(t.MNO_SD)
    _, how = session(mno30)
    row("MNO-SD", "profile enabled", "a session", how, how == "EXTERNAL AUTHENTICATE 9000")
    card.power("reset")
    card.send(bytes.fromhex(PROFILE))
    for tar, name, answered in ((ISD_TAR, "the MNO-SD's TAR", True), (UNKNOWN_TAR, "a TAR no receiver has", False)):
        ud = bytes([0x02, 0x70, 0x00]) + ref.command_packet(0x16, 0x21, 0x22, 0x22, tar, (10).to_bytes(5, "big"), bytes.fromhex("80CA00CF00"))
        data, sw = card.send(ref.envelope(ref.deliver_tpdu(ud)))
        row("SMS-PP", "profile enabled", name, f"{hx(sw)} {hx(data)}", (sw[0] == 0x91) == answered and (answered or sw == b"\x90\x00"))
        if sw[0] == 0x91:
            card.send(bytes([0x80, 0x12, 0x00, 0x00, sw[1]]))
            card.send(bytes.fromhex("801400000C810301011300820282818301" "00"))
    card.power("reset")
    card.send(bytes.fromhex("80AA000005A903830107"))
    select(ISD_R)
    request = rsp.asn1.encode("DisableProfileRequest", {"profileIdentifier": ("isdpAid", bytes.fromhex(ISD_P)), "refreshFlag": False})
    data, sw = card.send(bytes([0x80, 0xE2, 0x91, 0x00, len(request)]) + request)
    row("ISD-R", "DisableProfile", "disableResult ok (0)", f"{hx(sw)} {hx(data)}", sw == b"\x90\x00" and data == bytes.fromhex("BF3203800100"))
    card.power("reset")
    for aid, who in ((t.MNO_SD, "MNO-SD"), (t.SSD_1, "SSD 1")):
        for p2, want in ((0x00, "6A86"), (0x04, "6A82"), (0x0C, "6A82")):
            got = select(aid, p2)
            row(who, "profile disabled", f"SELECT P2 '{p2:02X}' (as an AID no domain has)", got, got == want)
    got = hx(card.send(t.host(0x30).gen_init_update_apdu(os.urandom(8)))[1])
    row("MNO-SD", "profile disabled", "INITIALIZE UPDATE (no domain selected)", got, got == "6D00")
    card.send(bytes.fromhex(PROFILE))
    ud = bytes([0x02, 0x70, 0x00]) + ref.command_packet(0x16, 0x21, 0x22, 0x22, ISD_TAR, (11).to_bytes(5, "big"), bytes.fromhex("80CA00CF00"))
    data, sw = card.send(ref.envelope(ref.deliver_tpdu(ud)))
    row("SMS-PP", "profile disabled", "the MNO-SD's TAR (as a TAR no receiver has)", f"{hx(sw)} {hx(data)}", sw == b"\x90\x00" and data == b"")
    got = select(a.ISD_A)
    row("ISD-A", "profile disabled", "SELECT (no profile's)", got, got == "9000")
    card.power("reset")
    card.send(bytes.fromhex("80AA000005A903830107"))
    select(ISD_R)
    data, sw = card.send(es10(0x91, "BF2D00"))
    row("ISD-R", "profile disabled", "GetProfilesInfo: the profile's state disabled ('9F70' '00')",
        f"{hx(sw)}", sw == b"\x90\x00" and bytes.fromhex(ISD_P) + bytes.fromhex("9F700100") in data)
    return bad


if __name__ == "__main__":
    raise SystemExit(main())
