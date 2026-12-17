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

"""UrdOS tests: pySim as the host of the card's SCP03 in S16 mode (GP Amendment D v1.2; core/src/scp03.c).

Usage: scp03_s16.py <urdos-scp03-card> [<tests/vectors/scp03_s16.inc>]
       scp03_s16.py --write <tests/vectors/scp03_s16.inc>

Amendment D v1.2 Table 5-1 (page 15) b1 selects S16 mode: host and card challenges, both cryptograms ("L" '0080',
clauses 6.2.2.2 and 6.2.2.3), the pseudo-random card challenge ("L" '0080', clause 6.2.2.1), the C-MAC and the R-MAC
(clauses 6.2.4 and 6.2.5, all 16 octets of the CMAC) are 16 octets; INITIALIZE UPDATE has Lc '10' (Table 7-2) and
EXTERNAL AUTHENTICATE Lc '20' (Table 7-5). The off-card side here is pySim's `pySim.global_platform.scp.SCP03` with
`s_mode=16`, which shares no code with the card.

`--write` writes the sessions pySim computes alone (fixed challenges, every command wrapped by pySim, every response
the card has to send made with pySim's primitives and unwrapped again by pySim's unwrap_rsp_apdu). With the test card
of tests/scp03_card.c as the first argument, pySim opens S16 sessions on it for every key length, the S16 "i" values
and the levels of Table 7-6, sends commands of every length class and unwraps the answers; the second argument, when
given, is compared with what pySim writes now.

Run with a Python that has pySim; without one the script runs itself under URDOS_PYSIM_PYTHON (else
URDOS_PYSIM_PYTHON) or ends with 77, which the build system counts as skipped.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import sys

import subprocess

HERE = pathlib.Path(__file__).resolve().parent


def find_pysim() -> None:
    """Imports pySim, or runs this script again under a Python that has it, or ends with 77."""
    try:
        import pySim.global_platform.scp  # noqa: F401
        return
    except Exception:
        pass
    other = os.environ.get("URDOS_PYSIM_PYTHON") or "/nonexistent/URDOS_PYSIM_PYTHON"
    if os.environ.get("URDOS_SCP03_S16_NESTED") or not os.access(other, os.X_OK):
        print("skipped: no Python with pySim (URDOS_PYSIM_PYTHON)")
        sys.exit(77)
    environment = dict(os.environ, URDOS_SCP03_S16_NESTED="1")
    sys.exit(subprocess.run([other, "-I", str(pathlib.Path(__file__).resolve()), *sys.argv[1:]], env=environment).returncode)


find_pysim()
_spec = importlib.util.spec_from_file_location("scp03_pysim", HERE / "scp03_pysim.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)  # pySim is there now: the S8 script's helpers, its key sets and its test card's driver

from pySim.global_platform.scp import SCP03, Scp03SessionKeys, scp03_key_derivation  # noqa: E402

C_MAC, C_DEC, R_MAC, R_ENC = base.C_MAC, base.C_DEC, base.R_MAC, base.R_ENC
S16 = 0x01
I_S16 = tuple(i | S16 for i in base.I_VALUES)
LEVELS = base.LEVELS
TEST_AID = bytes.fromhex(base.TEST_AID)


def offered(i: int, level: int) -> bool:
    return base.offered(i, level)


class Host:
    """pySim's SCP03 in S16 mode as the off-card entity of one session."""

    def __init__(self, kvn: int) -> None:
        self.kvn = kvn
        self.scp = SCP03(card_keys=base.keyset(kvn), s_mode=16)

    def external_authenticate(self, level: int) -> bytes:
        if level & C_MAC:
            return self.scp.gen_ext_auth_apdu(level)
        # pySim leaves out the C-MAC clause 6.2.3 mandates for level '00': built with pySim's own C-MAC, all 16 octets.
        self.scp.security_level = level
        header = bytes([0x84, 0x82, level, 0x00, 0x20])
        return header + self.scp.host_cryptogram + self.scp.sk.calc_cmac(header + self.scp.host_cryptogram)[:16]

    def unwrap(self, sw: bytes, data: bytes) -> bytes:
        if self.scp.security_level & R_ENC and len(data) == 16 and (sw == b"\x90\x00" or sw[0] in (0x62, 0x63)):
            # Clause 6.2.7: no encryption without response data; pySim deciphers nothing and fails on the padding.
            if data != self.scp.sk.calc_rmac(sw):
                raise ValueError("R-MAC of a response without data does not match")
            return b""
        return self.scp.unwrap_rsp_apdu(sw, data)


def card_response(host: Host, plain: bytes, sw: bytes) -> bytes:
    scp, level = host.scp, host.scp.security_level
    if not level & R_MAC:
        return plain
    if sw != b"\x90\x00" and sw[0] not in (0x62, 0x63):
        return b""
    data = plain
    if level & R_ENC and plain:
        data = scp.sk._encrypt(plain + b"\x80" + b"\x00" * (15 - len(plain) % 16), is_response=True)
    sent = data + scp.sk.calc_rmac(data + sw)
    if plain and host.unwrap(sw, sent) != plain:
        raise SystemExit("pySim does not unwrap a response this script made for the card")
    return sent


def sessions() -> list[dict]:
    """Each key length at the levels '01', '13' and '33' with a pseudo-random challenge, and '03' and '00' with a random
    one and no response protection offered."""
    out = []
    plan = [(kvn, 0x71, level) for kvn in base.KEY_LENGTHS for level in (0x01, 0x13, 0x33)]
    plan += [(0x30, 0x01, 0x03), (0x32, 0x01, 0x00), (0x31, 0x21, 0x11)]
    for kvn, i, level in plan:
        host = Host(kvn)
        host_challenge = bytes((kvn + level + i + 5 * j) & 0xFF for j in range(16))
        sequence = bytes([0x00, level, kvn])
        if i & 0x10:
            card_challenge = scp03_key_derivation(b"\x02", sequence + TEST_AID, base.keyset(kvn).enc, l=128)
        else:
            card_challenge = bytes((0xB0 + kvn + level + 3 * j) & 0xFF for j in range(16))
        keys = Scp03SessionKeys(base.keyset(kvn), host_challenge, card_challenge)
        card_cryptogram = scp03_key_derivation(b"\x00", host_challenge + card_challenge, keys.s_mac, l=128)
        response = bytes(10) + bytes([kvn, 0x03, i]) + card_challenge + card_cryptogram + (sequence if i & 0x10 else b"")
        command = host.scp.gen_init_update_apdu(host_challenge)
        host.scp.parse_init_update_resp(response)
        session = {"kvn": kvn, "i": i, "level": level, "host_challenge": host_challenge, "card_challenge": card_challenge,
                   "sequence": sequence, "initialize_update": command, "response": response,
                   "s_enc": host.scp.sk.s_enc, "s_mac": host.scp.sk.s_mac, "s_rmac": host.scp.sk.s_rmac,
                   "host_cryptogram": host.scp.host_cryptogram, "external_authenticate": host.external_authenticate(level),
                   "steps": []}
        # Lc of one octet with 16 of C-MAC (clause 6.2.4): 239 plain octets, 223 when ciphered (whole blocks, padding).
        max_data = 223 if level & C_DEC else 239 if level & C_MAC else 255
        room = 239 if level & R_ENC else 240 if level & R_MAC else 256
        steps = []
        for n in (0, 1, 15, 16, 17, 100, max_data):
            data = base.pattern(n)
            steps.append((bytes([0x80, 0xE0, 0x00, n & 0x0F]) + (bytes([n]) + data if n else b""), data[::-1][:room], b"\x90\x00"))
            steps.append((bytes([0x80, 0xE0, 0x01, n & 0x0F]) + (bytes([n]) + data if n else b"") + b"\x00", base.pattern(min(n, room)), b"\x90\x00"))
        steps.append((bytes.fromhex("80E6620003010203"), b"\x01\x02\x03", b"\x62\x00"))
        steps.append((bytes.fromhex("80E663100100"), base.pattern(room), b"\x63\x10"))
        steps.append((bytes.fromhex("80E66A800401020304"), b"\x01\x02\x03\x04", b"\x6A\x80"))
        steps.append((bytes.fromhex("80CA006600"), b"", b"\x90\x00"))
        for plain, answer, sw in steps:
            wrapped = host.scp.wrap_cmd_apdu(plain)
            session["steps"].append({"wrapped": wrapped, "plain": plain, "answer": answer, "sw": sw,
                                     "sent": card_response(host, answer, sw)})
        out.append(session)
    return out


def c_string(data: bytes) -> str:
    return '"' + data.hex().upper() + '"'


def render() -> str:
    out = [base.C_HEADER + "/*",
           " * Generated by tools/vectors/scp03_s16.py --write: do not edit. Everything here is computed by pySim",
           " * (pySim.global_platform.scp.SCP03 with s_mode=16), the off-card side of SCP03 in the S16 mode of GP Amendment D",
           " * v1.2, with no card and none of the card's code.",
           " */", "", "static const struct s16_step S16_STEPS[] = {"]
    all_sessions = sessions()
    first = 0
    for session in all_sessions:
        session["first"] = first
        out.append(f"    /* {first}: key version {session['kvn']:02X}, \"i\" {session['i']:02X}, level {session['level']:02X} */")
        for step in session["steps"]:
            out.append(f"    {{ {c_string(step['wrapped'])},")
            out.append(f"      {c_string(step['plain'])},")
            out.append(f"      {c_string(step['answer'])}, 0x{step['sw'].hex().upper()}u,")
            out.append(f"      {c_string(step['sent'])} }},")
        first += len(session["steps"])
    out += ["};", "", "static const struct s16_session S16_SESSIONS[] = {"]
    for session in all_sessions:
        out.append(f"    {{ 0x{session['kvn']:02X}u, 0x{session['i']:02X}u, 0x{session['level']:02X}u, {c_string(session['host_challenge'])},")
        out.append(f"      {c_string(session['card_challenge'])}, {c_string(session['sequence'])},")
        out.append(f"      {c_string(session['initialize_update'])},")
        out.append(f"      {c_string(session['response'])},")
        out.append(f"      {c_string(session['s_enc'])}, {c_string(session['s_mac'])}, {c_string(session['s_rmac'])},")
        out.append(f"      {c_string(session['host_cryptogram'])},")
        out.append(f"      {c_string(session['external_authenticate'])}, {session['first']}u, {len(session['steps'])}u }},")
    out += ["};", ""]
    return "\n".join(out)


def live(run: "base.Run", card: "base.Card") -> None:
    """pySim in S16 mode against the card: every key length, every S16 "i", every level "i" offers."""
    for kvn in base.KEY_LENGTHS:
        for i in I_S16:
            for level in LEVELS:
                if not offered(i, level):
                    continue
                what = f"S16 key version {kvn:02X}, \"i\" {i:02X}, level {level:02X}"
                card.control(f"i {i:02X}")
                host = Host(kvn)
                # Table 7-2: Lc '08' is the wrong length in S16 mode, '6700', and nothing is counted.
                data, sw = card.send(bytes([0x80, 0x50, kvn, 0x00, 0x08]) + os.urandom(8) + b"\x00")
                run.check(sw == b"\x67\x00" and data == b"", f"{what}: a host challenge of 8 gave {sw.hex()}")
                data, sw = card.send(host.scp.gen_init_update_apdu(os.urandom(16)))
                if not run.check(sw == b"\x90\x00" and len(data) == (48 if i & 0x10 else 45), f"{what}: INITIALIZE UPDATE {data.hex()} {sw.hex()}"):
                    continue
                run.check(data[:13] == bytes(10) + bytes([kvn, 0x03, i]), f"{what}: key information {data[:13].hex()}")
                try:
                    host.scp.parse_init_update_resp(data)
                except Exception as error:
                    run.check(False, f"{what}: pySim refuses the response: {error}")
                    continue
                data, sw = card.send(host.external_authenticate(level))
                if not run.check(sw == b"\x90\x00" and data == b"", f"{what}: EXTERNAL AUTHENTICATE {data.hex()} {sw.hex()}"):
                    continue
                run.check(card.level() == (0x80 | level, 2), f"{what}: the Current Security Level is {card.level()}")
                run.sessions += 1
                room = 239 if level & R_ENC else 240 if level & R_MAC else 256
                for n in (0, 1, 16, 17, 223 if level & C_DEC else 239):
                    plain = bytes([0x80, 0xE0, 0x00, 0x00]) + (bytes([n]) + base.pattern(n) if n else b"") + b"\x00"
                    data, sw = card.send(host.scp.wrap_cmd_apdu(plain))
                    try:
                        answer = host.unwrap(sw, data)
                    except Exception as error:
                        run.check(False, f"{what}: pySim refuses the response of {n}: {error}")
                        continue
                    run.check(sw == b"\x90\x00" and answer == base.pattern(n)[:room], f"{what}: echo of {n} gave {sw.hex()}")
                data, sw = card.send(host.scp.wrap_cmd_apdu(bytes([0x80, 0xE4, 0x00, room & 0xFF, 0x00]) if room < 256 else bytes.fromhex("80E4010000")))
                try:
                    answer = host.unwrap(sw, data)
                    run.check(sw == b"\x90\x00" and answer == base.pattern(room), f"{what}: the longest response gave {sw.hex()}")
                except Exception as error:
                    run.check(False, f"{what}: pySim refuses the longest response: {error}")
                if level & C_MAC:
                    # A C-MAC of 8 octets (S8's) in an S16 session: a security error, the session aborted (clause 5.6).
                    wrapped = host.scp.wrap_cmd_apdu(bytes.fromhex("80E0000003010203"))
                    short = bytes([wrapped[0], wrapped[1], wrapped[2], wrapped[3], wrapped[4] - 8]) + wrapped[5:-8]
                    data, sw = card.send(short)
                    run.check(sw == b"\x69\x82", f"{what}: a C-MAC of 8 gave {sw.hex()}")
                card.control("select")


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--write":
        pathlib.Path(sys.argv[2]).write_text(render())
        print(f"wrote {sys.argv[2]}")
        return 0
    if len(sys.argv) not in (2, 3):
        print(__doc__)
        return 2
    card = base.Card(sys.argv[1])
    run = base.Run(card)
    if len(sys.argv) == 3:
        run.check(pathlib.Path(sys.argv[2]).read_text() == render(), f"{sys.argv[2]} is not what pySim writes now (scp03_s16.py --write)")
    live(run, card)
    card.close()
    print(f"scp03 s16 host: {run.sessions} sessions opened by pySim in S16 mode, {run.checks} checks, {run.failures} failed")
    return 1 if run.failures else 0


if __name__ == "__main__":
    sys.exit(main())
