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

"""UrdOS: the SEMS_PULL_KEY response of GP Amendment I v1.2 checked as the off-card
entity of Figure 4-8 does, with Python's `cryptography` and no code of the card's.

The unit tests (URDOS_TEST_ONLY=k38) write the response and the key set it put into the SSD to URDOS_SEMS_PROBE_OUT. This
checks, after clause 4.8.2.1 and Table 7-20: the signature over every field before it with PK.CASD.ECDSA (the key of
CERT.CASD.ECDSA, itself verified with PK.CA-KLCC.ECDSA, clause 4.5.3); RGK deciphered with K, the most significant 128
bits of SHA-256 over the ECDH of SK.SP.ENC.S4 and R (clause 4.6.3.5), AES-CBC with IV 0; the three SCP03 keys of Amd A
v1.2 clause 3.5.2, AES(RGK)[FF..FF 0i], against the keys the card holds; the SD AID and the SE serial number ('42' || '93').

Then the script of the virtual I/O (URDOS_TEST_ONLY=k41, URDOS_SEMS_K41_PROBE_OUT): each secured command's PROCESS
SCRIPT COMMAND response read as the SEMS Device Agent reads it (clause 6.2.6.2, Table 6-7: '61' holding '43' '40'
and '44' with the Target's response data and status word, or a bare status word for a command the SEMS Application
refused itself), against the answers this file derives from the clauses (K41_EXPECT below, written from Amd I v1.2
and not read from tools/vectors/sems.py), and each command's tag against the plaintext the vectors hold.

Then the commands of keys, binding and the ELF Upgrade (URDOS_TEST_ONLY=k47, URDOS_SEMS_K47_PROBE_OUT): the script's
responses against K47_EXPECT and K47_D8_EXPECT (written from the clauses, as K41_EXPECT is); SEMS_PULL_KEY_GP scenario
#1 as the off-card entity of Figure 4-9 reads it (Table 7-28; the Remainder Data as Amd A Table 3-20): RSASSA-PSS with
SHA-256 and a salt of 32 (GPCS v2.4 B.3.2.1) verified with PK.CASD.AUT, the RGK deciphered with SK.SP.ENC.S1 by
RSAES-OAEP with SHA-256 (B.3.2.2) and held to the key the SSD holds; SEMS_STORE_KEY's diversification of clause
7.14.4, AES and triple DES, computed here from the base keys and the last 16 octets of '42' || '93' (A480 (5)).

Then the script that makes Supplementary Security Domains under the ISD-A (URDOS_TEST_ONLY=k52s, the same probe
variable, URDOS_SEMS_K47_PROBE_OUT): each response against K52_EXPECT (written from the clauses: GPCS v2.4 Table
11-36 for GET STATUS, Amd I Table 7-29 for scenario #3's receipt, which tools/vectors/casd.py computed with
Python's cryptography from the CASD's and the SP's test keys), and SEMS_PULL_KEY_GP scenario #1 into the script's
SSD read as in the script of keys above: its response gathered from the '44's of its parts, PSS with PK.CASD.AUT,
OAEP with SK.SP.ENC.S1, the RGK the key the SSD holds, the Remainder Data naming the SSD the script made.

Usage: sems_reference.py <urdos-tests>
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

INC = Path(__file__).resolve().parent / "vectors" / "sems.inc"


def vectors() -> dict[str, bytes]:
    out = {}
    for name, value in re.findall(r'#define SEMS_([A-Z0-9_]+) "([0-9A-F]+)"', INC.read_text(encoding="utf-8")):
        out[name] = bytes.fromhex(value)
    return out


def tlvs(data: bytes) -> list[tuple[bytes, bytes]]:
    """BER-TLV members of a constructed value (tags of one or two octets, lengths up to '82')."""
    items = []
    at = 0
    while at < len(data):
        tag = data[at:at + 1]
        at += 1
        if tag[0] & 0x1F == 0x1F:
            tag += data[at:at + 1]
            at += 1
        n = data[at]
        at += 1
        if n == 0x81:
            n = data[at]
            at += 1
        elif n == 0x82:
            n = int.from_bytes(data[at:at + 2], "big")
            at += 2
        items.append((tag, data[at:at + n]))
        at += n
    return items


def aes(key: bytes, data: bytes, decrypt: bool) -> bytes:
    c = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16))
    op = c.decryptor() if decrypt else c.encryptor()
    return op.update(data) + op.finalize()


# The script of tools/vectors/sems.py k41_commands, one row a command: its tag, and what clause it is answered by.
# ("R", data) a SEMS command that succeeded: '44' holds the Target's response data and status word; ("S", sw) refused.
# What the unit tests print for a suite a build without the applet runtime skips (tests/test_main.c urdos_test_skip); agent
# Or one whose runtime has no test load files in this build (the runtime of subprojects/urdos-rt).
NO_RUNTIME = re.compile(r"^skipped, no (?:applet runtime in this build|test load files of this build's applet runtime): ", re.M)

K41_EXPECT = [
    (0x49, ("R", "9000"), "clause 7.3: the ISD-A, associated with the SEMS Application, selected (clause 4.7.1.2)"),
    (0x4A, ("R", "6A88"), "clause 7.4: GET DATA '42' forwarded; the ISD-A has no IIN, GPCS v2.4 Table 11-29 '6A88'"),
    (0x53, ("R", "009000"), "clause 7.9: INSTALL [for install and make selectable], its '00' (GPCS v2.4 Table 11-48)"),
    (0x49, ("S", "6999"), "Table 7-4 '6999': an applet is not a Target on this card (register page UD-10)"),
    (0x4E, ("R", "9000"), "clause 7.5.1: the Application is present, the PERSO block is parsed and not executed"),
    (0x4A, ("R", "9000"), "clause 7.5.1: inside the skipped PERSO block, '9000' without forwarding"),
    (0x4F, ("R", "9000"), "clause 7.6: the end of the PERSO block"),
    (0x54, ("S", "6999"), "clause 4.7.1.2 '6999': no Target, the applet's SEMS_SELECT dropped the old one"),
    (0x49, ("R", "9000"), "clause 7.3: the ISD-A again"),
    (0x54, ("R", "009000"), "clause 7.10: the instance the script made, DELETE's '00' (GPCS v2.4 Table 11-23)"),
    (0x54, ("R", "9000"), "clause 7.10.1: not present, '9000' without forwarding"),
    (0x4A, ("S", "6985"), "clause 7.4.2: a SELECT CAPDU, Table 7-6 '6985'"),
    (0x54, ("S", "6985"), "clause 7.10.2: an ELF no SEMS script loaded, Table 7-18 '6985'"),
    (0x53, ("R", "009000"), "clause 7.9: an SSD the ISD-A makes on the platform, INSTALL's '00'"),
]


def k41(binary: str, v: dict[str, bytes]) -> list[str]:
    """The script of the virtual I/O run by the unit tests, each response held against K41_EXPECT."""
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        probe = Path(tmp) / "k41.txt"
        env = dict(os.environ, URDOS_TEST_ONLY="k41", URDOS_SEMS_K41_PROBE_OUT=str(probe))
        run = subprocess.run([binary], env=env, capture_output=True, text=True, timeout=540)
        if run.returncode == 0 and not probe.exists() and NO_RUNTIME.search(run.stdout):
            # A build without the applet runtime (meson option applet_runtime false) skips the suites that write it.
            print(f"skipped, no applet runtime in this build: {env['URDOS_TEST_ONLY']}'s script")
            return []
        if run.returncode != 0 or not probe.exists():
            print(run.stdout[-4000:], run.stderr[-2000:])
            return ["the unit tests did not write the script's responses"]
        rows = [line.split(" ") for line in probe.read_text(encoding="ascii").splitlines()]
    if len(rows) != len(K41_EXPECT):
        failures.append(f"{len(rows)} responses for {len(K41_EXPECT)} commands")
    for i, (row, (tag, (kind, want), why)) in enumerate(zip(rows, K41_EXPECT), start=1):
        sw = row[1]
        data = bytes.fromhex(row[2]) if len(row) > 2 else b""
        plain = v.get(f"K41_CMD_{i}", b"")
        if plain[:1] != bytes([tag]):
            failures.append(f"command {i}: the vectors' plaintext has tag {plain[:1].hex()}, the script {tag:02X}")
        if kind == "S":
            if sw != want or data:
                failures.append(f"command {i}: {sw} {data.hex()}, wanted a bare {want} ({why})")
            continue
        # Table 6-7: '61' L { '43' 01 '40', '44' L response || SW }.
        outer = tlvs(data)
        inner = tlvs(outer[0][1]) if len(outer) == 1 and outer[0][0] == b"\x61" else []
        if sw != "9000" or [t for t, _ in inner] != [b"\x43", b"\x44"] or inner[0][1] != b"\x40":
            failures.append(f"command {i}: {sw} {data.hex()} is not Table 6-7's '61' {{'43' '40', '44'}} ({why})")
            continue
        if inner[1][1] != bytes.fromhex(want):
            failures.append(f"command {i}: '44' holds {inner[1][1].hex()}, wanted {want} ({why})")
    return failures


# The script of tools/vectors/sems.py k47_commands and its D8 script, from the clauses (not read from the vectors' WANT).
K47_EXPECT = [
    (0x58, ("R", "9000"), "clause 7.17: the card's serial number, '42' || '93' of CERT.CASD.ECDSA (clause 7.17.2)"),
    (0x58, ("R", "9000"), "Table 7-39: the Serial Number is Optional; none given binds nothing"),
    (0x5F, ("S", "6985"), "Table 7-46: SEMS_BEGIN_MANAGE_ELF_UPGRADE is missing"),
    (0x5E, ("S", "6985"), "Table 7-45: a preloaded ELF in the List without the '4D' permission"),
    (0x5E, ("R", "9000"), "clause 7.19.1: a version strictly greater, an empty List"),
    (0x5F, ("R", "9000"), "clause 7.20: after SEMS_BEGIN_MANAGE_ELF_UPGRADE"),
    (0x59, ("R", "9000"), "clause 7.18: the root's '4C' has b2 (Table 4-5)"),
    (0x58, ("R", "9000"), "clause 7.17.1: another serial number, the command itself succeeds"),
    (0x57, ("S", "6985"), "clause 7.17.1: every SEMS command after it rejected with '6985'"),
]
K47_D8_EXPECT = [
    (0x49, ("R", "9000"), "clause 7.3: the ISD-A"),
    (0x4A, ("R", "9000"), "GPCS v2.4 clause 11.11: STORE DATA block 0, BER-TLV"),
    (0x4A, ("R", "9000"), "block 1, the last, in the next PROCESS SCRIPT COMMAND: the sequence goes on"),
    (0x4A, ("R", "42034D4E4F9000"), "GET DATA '42': what block 0 stored"),
]
CRT1 = bytes.fromhex("900101" "95015C" "800180" "810110" "820101" "830101")


def responses(rows: list[list[str]], expect, prefix: str, v: dict[str, bytes], name: str) -> list[str]:
    failures = []
    if len(rows) != len(expect):
        failures.append(f"{name}: {len(rows)} responses for {len(expect)} commands")
    for i, (row, (tag, (kind, want), why)) in enumerate(zip(rows, expect), start=1):
        sw = row[1]
        data = bytes.fromhex(row[2]) if len(row) > 2 else b""
        plain = v.get(f"{prefix}_CMD_{i}", b"")
        if plain[:1] != bytes([tag]):
            failures.append(f"{name} {i}: the vectors' plaintext has tag {plain[:1].hex()}, here {tag:02X}")
        if kind == "S":
            if sw != want or data:
                failures.append(f"{name} {i}: {sw} {data.hex()}, wanted a bare {want} ({why})")
            continue
        outer = tlvs(data)
        inner = tlvs(outer[0][1]) if len(outer) == 1 and outer[0][0] == b"\x61" else []
        if sw != "9000" or [t for t, _ in inner] != [b"\x43", b"\x44"] or inner[0][1] != b"\x40":
            failures.append(f"{name} {i}: {sw} {data.hex()} is not Table 6-7's '61' {{'43' '40', '44'}} ({why})")
            continue
        if inner[1][1] != bytes.fromhex(want):
            failures.append(f"{name} {i}: '44' holds {inner[1][1].hex()}, wanted {want} ({why})")
    return failures


def ber_length(b: bytes, at: int) -> tuple[int, int]:
    if b[at] < 0x80:
        return b[at], at + 1
    n = b[at] & 0x7F
    return int.from_bytes(b[at + 1:at + 1 + n], "big"), at + 1 + n


def tdes_ecb(key: bytes, block: bytes) -> bytes:
    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError:  # an older `cryptography`
        TripleDES = algorithms.TripleDES  # noqa: N806
    op = Cipher(TripleDES(key), modes.ECB()).encryptor()
    return op.update(block) + op.finalize()


def k47(binary: str, v: dict[str, bytes]) -> list[str]:
    """The K47 suites run by the unit tests, each response and key held against the clauses and this file's own crypto."""
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        probe = Path(tmp) / "k47.txt"
        env = dict(os.environ, URDOS_TEST_ONLY="k47", URDOS_SEMS_K47_PROBE_OUT=str(probe))
        run = subprocess.run([binary], env=env, capture_output=True, text=True, timeout=1500)
        if run.returncode == 0 and not probe.exists() and NO_RUNTIME.search(run.stdout):
            # A build without the applet runtime (meson option applet_runtime false) skips the suites that write it.
            print(f"skipped, no applet runtime in this build: {env['URDOS_TEST_ONLY']}'s script")
            return []
        if run.returncode != 0 or not probe.exists():
            print(run.stdout[-4000:], run.stderr[-2000:])
            return ["the unit tests did not write K47's responses"]
        lines = [line.split(" ") for line in probe.read_text(encoding="ascii").splitlines()]
    failures += responses([r for r in lines if r[0].startswith("cmd")], K47_EXPECT, "K47", v, "K47 script")
    failures += responses([r for r in lines if r[0].startswith("d8_")], K47_D8_EXPECT, "K47_D8", v, "K47 D8")
    named = {" ".join(r[:-1]): bytes.fromhex(r[-1]) for r in lines if not r[0].startswith(("cmd", "d8_"))}

    # SEMS_PULL_KEY_GP scenario #1 (Table 7-28): the signature and the Remainder Data, each with its BER length.
    r = named.get("gp1 response", b"")
    sig_len, at = ber_length(r, 0)
    sig = r[at:at + sig_len]
    at += sig_len
    rem_len, at = ber_length(r, at)
    rem = r[at:at + rem_len]
    if at + rem_len != len(r) or sig_len != 256:
        failures.append(f"Table 7-28: lengths {sig_len}, {rem_len} in {len(r)} octets")
    e = 65537
    aut = rsa.RSAPublicNumbers(e, int.from_bytes(v["K47_AUT_N"], "big")).public_key()
    try:
        aut.verify(sig, rem, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    except Exception:  # noqa: BLE001
        failures.append("GPCS v2.4 B.3.2.1: the signature does not verify with PK.CASD.AUT")
    # Amd A Table 3-20: L SD AID, SD AID, L CRI, CRI ('A6''s content), L, the enciphered RGK.
    i = 0
    aid = rem[i + 1:i + 1 + rem[i]]
    i += 1 + rem[i]
    cri = rem[i + 1:i + 1 + rem[i]]
    i += 1 + rem[i]
    enc_len, i = ber_length(rem, i)
    enc = rem[i:i + enc_len]
    if aid != v["K41_SSD"] or cri != CRT1 or i + enc_len != len(rem) or enc_len != 256:
        failures.append(f"Amd A Table 3-20: AID {aid.hex()}, CRI {cri.hex()}, RGK of {enc_len}")
    p = int.from_bytes(v["K47_SP_P"], "big")
    q = int.from_bytes(v["K47_SP_Q"], "big")
    d = pow(e, -1, (p - 1) * (q - 1))
    sp = rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p), rsa.RSAPublicNumbers(e, p * q)).private_key()
    try:
        rgk = sp.decrypt(enc, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    except Exception:  # noqa: BLE001
        rgk = b""
        failures.append("GPCS v2.4 B.3.2.2: the RGK does not decipher with SK.SP.ENC.S1")
    if rgk != named.get("gp1 rgk") or len(rgk) != 16:
        failures.append(f"Amd A clause 3.5.2: the RGK {rgk.hex()} is not the SSD's key {named.get('gp1 rgk', b'').hex()}")

    # SEMS_STORE_KEY mode '02' (clause 7.14.4) with the last 16 octets of '42' || '93'.
    sn = v["K47_SERIAL"][-16:]
    for kind, each in (("88", 16), ("80", 16)):
        base = named.get(f"div{kind} base", b"")
        got = named.get(f"div{kind} keys", b"")
        want = b""
        for k in range(3):
            key = base[k * each:(k + 1) * each]
            if kind == "88":
                op = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
                want += op.update(sn) + op.finalize()
            else:
                want += tdes_ecb(key, sn[:8]) + tdes_ecb(key, sn[8:])
        if len(base) != 3 * each or got != want:
            failures.append(f"clause 7.14.4 ({kind}): the SSD holds {got.hex()}, the diversification gives {want.hex()}")
    return failures


def k52_entry(v: dict[str, bytes], aid: bytes, life_cycle: int) -> str:
    """GPCS v2.4 Table 11-36 for the '5C' asked: '4F', '9F70', 'C5' (the SD privilege with Table 6-2's Trusted Path for an
    SSD, GPCS v2.4 page 80), 'CC' the associated domain, the ISD-A."""
    def tlv(tag: bytes, value: bytes) -> bytes:
        return tag + bytes([len(value)]) + value
    e3 = tlv(b"\x4F", aid) + tlv(b"\x9F\x70", bytes([life_cycle])) + tlv(b"\xC5", bytes.fromhex("808000")) + tlv(b"\xCC", v["K41_ISD_A"])
    return (tlv(b"\xE3", e3) + b"\x90\x00").hex()


def k52_expect(v: dict[str, bytes]) -> list:
    receipt = (b"\x86\x10" + v["K52_RECEIPT"] + b"\x90\x00").hex()
    out = [
        (0x49, ("R", "9000"), "clause 7.3: the ISD-A"),
        (0x4A, ("R", "9000"), "GPCS v2.4 clause 11.11: STORE DATA of the ISD-A's IIN '42'"),
        (0x4A, ("R", "9000"), "and its CIN '45', the last block"),
        (0x53, ("R", "009000"), "clause 7.9: SSD A made by the ISD-A, INSTALL's '00'"),
        (0x5B, ("R", "9000"), "clause 7.14.3: a key set given in clear"),
        (0x5B, ("R", "9000"), "clause 7.14.4: a key set diversified from base keys"),
        (0x4A, ("R", k52_entry(v, v["K52_SSD_A"], 0x0F)), "GPCS v2.4 Table 11-36: SSD A PERSONALIZED (CIC v2.1 clause 3.3.2)"),
        (0x53, ("R", "009000"), "clause 7.9: SSD B"),
        (0x5D, ("R", receipt), "clause 7.12, Table 7-29: scenario #3's receipt, '86' (Amd A Table 3-28 with the IDs)"),
        (0x54, ("R", "009000"), "clause 7.10 and GPCS v2.4 clause 11.2: SSD A deleted"),
        (0x4A, ("S", "6985"), "Table 7-6: SSD A's owner record gone with it, its GET STATUS no longer the holder's"),
        (0x53, ("R", "009000"), "clause 7.9: SSD C"),
        (0x5D, ("R", "9000"), "clause 7.12.2: scenario #1, the first part ('00', more to come)"),
        (0x5D, ("X", ""), "the last part: the first 245 octets of Table 7-28"),
        (0x5D, ("X", ""), "clause 7.13: the next 245 by a SEMS_PULL_KEY_GP of length 0"),
        (0x5D, ("X", ""), "the rest"),
        (0x4A, ("R", k52_entry(v, v["K52_SSD_B"], 0x0F)), "SSD B PERSONALIZED by its key set"),
        (0x4A, ("R", k52_entry(v, v["K52_SSD_C"], 0x07)), "SSD C SELECTABLE: one triple DES key completes no SCP03 set"),
    ]
    return out


def k52(binary: str, v: dict[str, bytes]) -> list[str]:
    """K52's script run by the unit tests, each response held against the clauses and scenario #1 against this file's crypto."""
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        probe = Path(tmp) / "k52.txt"
        env = dict(os.environ, URDOS_TEST_ONLY="k52s", URDOS_SEMS_K47_PROBE_OUT=str(probe))
        run = subprocess.run([binary], env=env, capture_output=True, text=True, timeout=1500)
        if run.returncode == 0 and not probe.exists() and NO_RUNTIME.search(run.stdout):
            # A build without the applet runtime (meson option applet_runtime false) skips the suites that write it.
            print(f"skipped, no applet runtime in this build: {env['URDOS_TEST_ONLY']}'s script")
            return []
        if run.returncode != 0 or not probe.exists():
            print(run.stdout[-4000:], run.stderr[-2000:])
            return ["the unit tests did not write K52's responses"]
        lines = [line.split(" ") for line in probe.read_text(encoding="ascii").splitlines()]
    rows = [r for r in lines if r[0].startswith("k52cmd")]
    expect = k52_expect(v)
    if len(rows) != len(expect):
        failures.append(f"K52 script: {len(rows)} responses for {len(expect)} commands")
    plain = [i for i, e in enumerate(expect) if e[1][0] != "X" and i < len(rows)]
    # responses() numbers its rows from 1: the plaintexts renumbered to the rows without 'X'.
    renumbered = dict(v, **{f"K52P_CMD_{j + 1}": v.get(f"K52_CMD_{i + 1}", b"") for j, i in enumerate(plain)})
    failures += responses([rows[i] for i in plain], [expect[i] for i in plain], "K52P", renumbered, "K52 script")
    # The tags of the 'X' rows against the plaintext the vectors hold, and their '44's gathered (data, then '9000').
    whole = b""
    for i, (row, (tag, (kind, _), why)) in enumerate(zip(rows, expect), start=1):
        if kind != "X":
            continue
        if v.get(f"K52_CMD_{i}", b"")[:1] != bytes([tag]):
            failures.append(f"K52 {i}: the plaintext's tag is not {tag:02X}")
        outer = tlvs(bytes.fromhex(row[2]) if len(row) > 2 else b"")
        inner = tlvs(outer[0][1]) if len(outer) == 1 and outer[0][0] == b"\x61" else []
        if row[1] != "9000" or [t for t, _ in inner] != [b"\x43", b"\x44"] or inner[1][1][-2:] != b"\x90\x00":
            failures.append(f"K52 {i}: {row[1]} is not Table 6-7's '61' with a '44' ending '9000' ({why})")
            continue
        whole += inner[1][1][:-2]
    named = {" ".join(r[:-1]): bytes.fromhex(r[-1]) for r in lines if r[0] == "k52"}
    # Table 7-28: '82' 0100 the signature, '82' the Remainder Data (Amd A Table 3-20).
    sig_len, at = ber_length(whole, 0) if whole else (0, 0)
    sig = whole[at:at + sig_len]
    at += sig_len
    rem_len, at = ber_length(whole, at) if at < len(whole) else (0, at)
    rem = whole[at:at + rem_len]
    if not whole or at + rem_len != len(whole) or sig_len != 256:
        return failures + [f"K52 Table 7-28: {len(whole)} octets gathered, a signature of {sig_len}"]
    aut = rsa.RSAPublicNumbers(65537, int.from_bytes(v["K47_AUT_N"], "big")).public_key()
    try:
        aut.verify(sig, rem, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    except Exception:  # noqa: BLE001
        failures.append("K52: GPCS v2.4 B.3.2.1: the signature does not verify with PK.CASD.AUT")
    i = 0
    aid = rem[i + 1:i + 1 + rem[i]]
    i += 1 + rem[i]
    cri = rem[i + 1:i + 1 + rem[i]]
    i += 1 + rem[i]
    enc_len, i = ber_length(rem, i)
    enc = rem[i:i + enc_len]
    if aid != v["K52_SSD_C"] or cri != CRT1 or enc_len != 256:
        failures.append(f"K52 Amd A Table 3-20: AID {aid.hex()}, CRI {cri.hex()}, RGK of {enc_len}")
    e = 65537
    p = int.from_bytes(v["K47_SP_P"], "big")
    q = int.from_bytes(v["K47_SP_Q"], "big")
    d = pow(e, -1, (p - 1) * (q - 1))
    sp = rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p), rsa.RSAPublicNumbers(e, p * q)).private_key()
    try:
        rgk = sp.decrypt(enc, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    except Exception:  # noqa: BLE001
        rgk = b""
        failures.append("K52: GPCS v2.4 B.3.2.2: the RGK does not decipher with SK.SP.ENC.S1")
    if len(rgk) != 16 or rgk != named.get("k52 gp1 rgk"):
        failures.append(f"K52 Amd A clause 3.5.2: the RGK {rgk.hex()} is not the key of the script's SSD")
    # Scenario #3 with the DR the card drew (Table 7-25 b2): tools/vectors/casd.py's derivation and receipt from that DR.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "vectors"))
    import casd  # noqa: E402  (Amd A v1.2 Tables 3-27 to 3-32 with Python's cryptography)
    response = named.get("k52 dr response", b"")
    crt = bytes.fromhex("A610" "90020303" "950110" "800188" "810110" "830130")
    if len(response) != 36 or response[:2] != b"\x85\x10" or response[18:20] != b"\x86\x10":
        failures.append(f"K52 Table 7-29 with b2: {response.hex()}")
    else:
        got = {}
        for line in casd.case("K52DR", "P256", casd.AP_D[3], crt, [(0x10, 0x88, 16)] * 3, False, False, response[2:18]):
            name, value = line.split(" ")[1:3]
            got[name] = bytes.fromhex(value.strip('"'))
        if got.get("CASD_K52DR_RECEIPT") != response[20:36]:
            failures.append("K52 Amd A Table 3-32: the receipt is not the one the DR gives")
        if got.get("CASD_K52DR_KEYS") != named.get("k52 dr keys"):
            failures.append("K52 Amd A Table 3-27: the SSD's keys are not the ones the DR gives")
    # The platform's limit of the domains scripts make: budget.json's figure is the card's constant (UX-50).
    root = Path(__file__).resolve().parents[1]
    budget = __import__("json").loads((root / "budget.json").read_text(encoding="utf-8"))["platform"].get("ssd_max")
    header = (root / "core" / "include" / "urdos" / "sd_install.h").read_text(encoding="utf-8")
    m = re.search(r"#define URDOS_SD_PLATFORM_SSD_MAX (\d+)u", header)
    if m is None or budget != int(m.group(1)):
        failures.append(f"K52: budget.json platform.ssd_max {budget} is not URDOS_SD_PLATFORM_SSD_MAX {m.group(1) if m else None}")
    # SEMS_STORE_KEY mode '02' with AES base keys of 24 and 32 octets: AES(K)[SN], one block each (clause 7.14.4).
    sn = v["K47_SERIAL"][-16:]
    for each in (24, 32):
        base = named.get(f"k52 div{each} base", b"")
        want = b""
        for k in range(3):
            op = Cipher(algorithms.AES(base[k * each:(k + 1) * each]), modes.ECB()).encryptor()
            want += op.update(sn) + op.finalize()
        if len(base) != 3 * each or named.get(f"k52 div{each} keys") != want:
            failures.append(f"K52 clause 7.14.4: AES-{each * 8} base keys not diversified as AES(K)[SN]")
    return failures


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    v = vectors()
    k41_failures = k41(sys.argv[1], v)
    for f in k41_failures:
        print("FAILED", "K41", f)
    if not k41_failures:
        print(f"sems reference: the virtual I/O script's {len(K41_EXPECT)} responses as clauses 6.2.6.2 and 7.3 to 7.10 give them")
    with tempfile.TemporaryDirectory() as tmp:
        probe = Path(tmp) / "pull_key.txt"
        env = dict(os.environ, URDOS_TEST_ONLY="k38", URDOS_SEMS_PROBE_OUT=str(probe))
        run = subprocess.run([sys.argv[1]], env=env, capture_output=True, text=True, timeout=540)
        if run.returncode != 0 or not probe.exists():
            print(run.stdout[-4000:], run.stderr[-2000:])
            print("FAILED: the unit tests did not write the SEMS_PULL_KEY response")
            return 1
        lines = dict(line.split(" ", 1) for line in probe.read_text(encoding="ascii").splitlines())
    response = bytes.fromhex(lines["response"])
    keys = [bytes.fromhex(lines[f"key{i}"].split()[0]) for i in (1, 2, 3)]
    types = [lines[f"key{i}"].split()[2] for i in (1, 2, 3)]
    failures = []

    # CERT.CASD.ECDSA: its signature by PK.CA-KLCC.ECDSA over the members before '5F37', then '7F49' (Table 4-10).
    cert = dict(tlvs(tlvs(v["CASD_CERT"])[0][1]))
    body = tlvs(v["CASD_CERT"])[0][1]
    cut = body.index(b"\x5F\x37\x40")
    head = body[:cut]
    pk_tlv = body[cut + 3 + 64:]
    klcc = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), v["KLCC_Q"])
    sig = cert[b"\x5F\x37"]
    klcc.verify(utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), head + pk_tlv,
                ec.ECDSA(hashes.SHA256()))
    casd_q = dict(tlvs(cert[b"\x7F\x49"]))[b"\x86"]
    casd = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), casd_q)

    # Table 7-20.
    at = 0
    r_len = response[at]
    r_point = response[at + 1:at + 1 + r_len]
    at += 1 + r_len
    rgk_len = response[at]
    enc_rgk = response[at + 1:at + 1 + rgk_len]
    at += 1 + rgk_len
    aid_len = response[at]
    aid = response[at + 1:at + 1 + aid_len]
    at += 1 + aid_len
    sn_len = response[at]
    sn = response[at + 1:at + 1 + sn_len]
    at += 1 + sn_len
    signed = response[:at]
    sig_len = response[at]
    sig_tlv = response[at + 1:at + 1 + sig_len]
    if at + 1 + sig_len != len(response):
        failures.append("Table 7-20: octets after the signature")
    # Table 7-21: '30' 44 '02' 20 r '02' 20 s.
    if not (sig_len == 70 and sig_tlv[:2] == b"\x30\x44" and sig_tlv[2:4] == b"\x02\x20" and sig_tlv[36:38] == b"\x02\x20"):
        failures.append(f"Table 7-21: the signature's form {sig_tlv[:4].hex()}")
    r = int.from_bytes(sig_tlv[4:36], "big")
    s = int.from_bytes(sig_tlv[38:70], "big")
    try:
        casd.verify(utils.encode_dss_signature(r, s), signed, ec.ECDSA(hashes.SHA256()))
    except Exception:  # noqa: BLE001
        failures.append("clause 4.8.2.1: the signature does not verify with PK.CASD.ECDSA")
    if r_len != 65 or rgk_len != 16:
        failures.append(f"Table 7-20: lengths of R {r_len} and of the RGK {rgk_len}")
    if aid != v["SSD_AID"]:
        failures.append(f"Table 7-20: SD AID {aid.hex()}")
    if sn != cert[b"\x42"] + cert[b"\x93"]:
        failures.append(f"clause 7.17.2: SE SN {sn.hex()}")

    # RGK by the SP's side: ECDH of SK.SP.ENC.S4 with R, the KDF, AES-CBC.
    sp = ec.derive_private_key(int.from_bytes(v["SP_ENC_D"], "big"), ec.SECP256R1())
    shared = sp.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), r_point))
    k = hashlib.sha256(shared).digest()[:16]
    rgk = aes(k, enc_rgk, True)
    for i in range(3):
        want = aes(rgk, b"\xFF" * 15 + bytes([i + 1]), False)
        if keys[i] != want:
            failures.append(f"Amd A clause 3.5.2: key {i + 1} of the SSD is {keys[i].hex()}, AES(RGK) gives {want.hex()}")
        if types[i] != "88":
            failures.append(f"key {i + 1}: type {types[i]}")
    if len(set(keys)) != 3:
        failures.append("the three keys are not apart")
    for f in failures:
        print("FAILED", f)
    if not failures:
        print("sems reference: SEMS_PULL_KEY verified (signature, RGK, the three SCP03 keys, AID, SE SN)")
    k47_failures = k47(sys.argv[1], v)
    for f in k47_failures:
        print("FAILED", "K47", f)
    if not k47_failures:
        print(f"sems reference: K47's {len(K47_EXPECT)} + {len(K47_D8_EXPECT)} responses as the clauses give them; SEMS_PULL_KEY_GP "
              "scenario #1 verified (PSS, OAEP, the RGK in the SSD); SEMS_STORE_KEY's AES and triple DES diversification")
    k52_failures = k52(sys.argv[1], v)
    for f in k52_failures:
        print("FAILED", "K52", f)
    if not k52_failures:
        print(f"sems reference: K52's {len(k52_expect(v))} responses as the clauses give them: SSDs made by a script under the "
              "ISD-A, listed, deleted; scenario #3's receipt; scenario #1 into the script's SSD verified (PSS, OAEP, the RGK)")
    return 1 if failures or k41_failures or k47_failures or k52_failures else 0


if __name__ == "__main__":
    sys.exit(main())
