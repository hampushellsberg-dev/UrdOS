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

"""UrdOS tests: pySim as the host of the card's SCP03 (core/src/scp03.c).

Usage: scp03_pysim.py <urdos-scp03-card> [<tests/vectors/scp03_pysim.inc>]
       scp03_pysim.py --write <tests/vectors/scp03_pysim.inc>

The off-card side here is pySim's `pySim.global_platform.scp.SCP03`, which shares no code with the card. Against
the card on the standard input of `urdos-scp03-card` (tests/scp03_card.c):

  1. The recorded card of pySim's own unit tests (tests/unittests/test_globalplatform.py, classes SCP03_Test_*,
     read from pySim's source when it is beside the package): the same commands in the same order, and the card
     has to answer what that card answered, octet for octet, the pseudo-random card challenge included.
  2. Sessions with pySim as the host for every key length, every "i" of Table 5-1 of Amendment D and every
     security level pySim can ask for, with commands and responses of 0, 1, 15, 16, 17, 239 octets and the
     longest that fit, warnings and errors, sensitive data under Key-DEK, and what ends a session.
  3. What pySim cannot produce is built here from pySim's own primitives (its key derivation, its C-MAC and
     R-MAC) and the document's layout, and says so where it is done: EXTERNAL AUTHENTICATE with "no secure
     messaging expected" (pySim sends that one without the C-MAC clause 6.2.3 mandates), BEGIN and END R-MAC
     SESSION (pySim has neither command), a logical channel number in the class (pySim leaves it out of the
     wrapped command), and a ciphered session's response without data (pySim's unwrapping fails on it, where
     clause 6.2.7 has no encryption).
  4. Responses longer than one APDU (GPCS v2.4 clause 11.1.5.2: one R-MAC and one encryption over the
     non-segmented response), unwrapped whole by pySim; the dispatch of urdos_scp03_command (GET RESPONSE left to
     the transport, EXTERNAL AUTHENTICATE refused '6985' and the session terminated where the Common Implementation
     Configuration v2.1 clause 5.4.2 has it, a card in SECURED).

`--write` writes the vectors the unit tests include (tests/vectors/scp03_pysim.inc): sessions computed by pySim
alone, no card involved. Each response the card has to send is unwrapped again by pySim's own unwrap_rsp_apdu
before it is written, so that the vector holds from pySim's side and not only from this script's reading. Given
that file as the second argument, the run also checks that it is what pySim writes now.

Run with a Python that has pySim. Without one this script looks for the one tools/check.sh uses
(URDOS_PYSIM_PYTHON) and runs itself there; when there is none it says so
and ends with 77, which the build system counts as skipped.
"""
from __future__ import annotations

import importlib.util
import logging
import os
import pathlib
import subprocess
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

SKIP = 77
# The AID that reproduces the card challenges of pySim's recorded card (found by trying; all nine fit).
RECORDED_AID = "A0000005591010FFFFFFFF8900000100"
TEST_AID = "F000000001020304"
KEY_LENGTHS = {0x30: 16, 0x31: 24, 0x32: 32}
I_VALUES = (0x00, 0x10, 0x20, 0x30, 0x60, 0x70)
LEVELS = (0x00, 0x01, 0x03, 0x11, 0x13, 0x33)
C_MAC, C_DEC, R_MAC, R_ENC = 0x01, 0x02, 0x10, 0x20


def find_pysim() -> None:
    """Imports pySim, or runs this script again under a Python that has it, or ends with 77."""
    try:
        import pySim.global_platform.scp  # noqa: F401
        return
    except Exception:
        pass
    other = os.environ.get("URDOS_PYSIM_PYTHON") or "/nonexistent/URDOS_PYSIM_PYTHON"
    if os.environ.get("URDOS_SCP03_HOST_NESTED") or not os.access(other, os.X_OK):
        print("skipped: no Python with pySim (URDOS_PYSIM_PYTHON)")
        sys.exit(SKIP)
    environment = dict(os.environ, URDOS_SCP03_HOST_NESTED="1")
    sys.exit(subprocess.run([other, "-I", str(pathlib.Path(__file__).resolve()), *sys.argv[1:]], env=environment).returncode)


find_pysim()

import pySim.log  # noqa: E402
from pySim.global_platform import GpCardKeyset  # noqa: E402
from pySim.global_platform.scp import SCP03, Scp03SessionKeys, scp03_key_derivation  # noqa: E402

pySim.log.PySimLogger.setup(lambda *a, **k: None)
pySim.log.PySimLogger.set_level(logging.WARNING)


def keyset(kvn: int) -> GpCardKeyset:
    """The key sets of pySim's unit tests, which the test card holds too."""
    n = KEY_LENGTHS[kvn]
    return GpCardKeyset(kvn, bytes(0x00 + j % 16 for j in range(n)), bytes(0x10 + j % 16 for j in range(n)),
                        bytes(0x20 + j % 16 for j in range(n)))


def offered(i: int, level: int) -> bool:
    if level & R_ENC and i & 0x60 != 0x60:
        return False
    return not level & R_MAC or bool(i & 0x20)


def pattern(n: int) -> bytes:
    return bytes((j * 7 + 1) & 0xFF for j in range(n))


def recorded_classes() -> list[type]:
    """The SCP03 vector classes of pySim's unit tests, or none when its source is not beside the package."""
    import pySim
    source = pathlib.Path(pySim.__file__).resolve().parent.parent / "tests" / "unittests" / "test_globalplatform.py"
    if not source.is_file():
        return []
    spec = importlib.util.spec_from_file_location("pysim_test_globalplatform", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    names = sorted(name for name in vars(module) if name.startswith("SCP03_Test_AES"))
    return [getattr(module, name) for name in names]


class Host:
    """pySim's SCP03 as the off-card entity of one session, with the additions the docstring names."""

    def __init__(self, kvn: int) -> None:
        self.kvn = kvn
        self.scp = SCP03(card_keys=keyset(kvn))

    def initialize_update(self, host_challenge: bytes) -> bytes:
        return self.scp.gen_init_update_apdu(host_challenge)

    def take_response(self, response: bytes) -> None:
        """Verifies the card cryptogram: pySim raises when it is not the one it computes."""
        self.scp.parse_init_update_resp(response)

    def external_authenticate(self, level: int) -> bytes:
        if level & C_MAC:
            return self.scp.gen_ext_auth_apdu(level)
        # pySim sends this one without a C-MAC and in class '80'. Clause 6.2.3 mandates the MAC and Table 7-5 the
        # class: built here over a chaining value of zeroes with pySim's C-MAC, which also becomes the chaining value.
        self.scp.security_level = level
        mac = self.scp.sk.calc_cmac(bytes([0x84, 0x82, level, 0x00, 0x10]) + self.scp.host_cryptogram)
        return bytes([0x84, 0x82, level, 0x00, 0x10]) + self.scp.host_cryptogram + mac[:8]

    def wrap(self, plain: bytes) -> bytes:
        return self.scp.wrap_cmd_apdu(plain)

    def unwrap(self, sw: bytes, data: bytes) -> bytes:
        level = self.scp.security_level
        if level & R_ENC and len(data) == 8 and (sw == b"\x90\x00" or sw[0] in (0x62, 0x63)):
            # Clause 6.2.7: no encryption without response data; pySim deciphers nothing and fails on the padding.
            if data != self.scp.sk.calc_rmac(sw)[:8]:
                raise ValueError("R-MAC of a response without data does not match")
            return b""
        return self.scp.unwrap_rsp_apdu(sw, data)


# ---------------------------------------------------------------------------------------------------------------
# The vectors of the unit tests: sessions pySim computes alone.


def card_response(host: Host, plain: bytes, sw: bytes) -> bytes:
    """What the card has to send for `plain` and `sw` at the host's level, computed with pySim's primitives, and
    unwrapped again by pySim's unwrap_rsp_apdu (which stops at an R-MAC that does not verify)."""
    scp, level = host.scp, host.scp.security_level
    if not level & R_MAC:
        return plain
    if sw != b"\x90\x00" and sw[0] not in (0x62, 0x63):
        return b""
    data = plain
    if level & R_ENC and plain:
        padded = plain + b"\x80" + b"\x00" * (15 - len(plain) % 16)
        data = scp.sk._encrypt(padded, is_response=True)
    sent = data + scp.sk.calc_rmac(data + sw)[:8]
    if plain and host.unwrap(sw, sent) != plain:
        raise SystemExit("pySim does not unwrap a response this script made for the card")
    return sent


def vector_sessions() -> list[dict]:
    """One session per key length and level, with a fixed host challenge and the steps the unit tests replay."""
    sessions = []
    for kvn in KEY_LENGTHS:
        for level in LEVELS:
            for pseudo in ((True,) if level != 0x13 else (True, False)):
                i = 0x60 | (0x10 if pseudo else 0x00)
                host = Host(kvn)
                host_challenge = bytes((kvn + level + 3 * j) & 0xFF for j in range(8))
                sequence = bytes([0x00, level, kvn])
                if pseudo:
                    card_challenge = scp03_key_derivation(b"\x02", sequence + bytes.fromhex(TEST_AID), keyset(kvn).enc, l=64)
                else:
                    card_challenge = bytes((0xC0 + kvn + level + j) & 0xFF for j in range(8))
                keys = Scp03SessionKeys(keyset(kvn), host_challenge, card_challenge)
                card_cryptogram = scp03_key_derivation(b"\x00", host_challenge + card_challenge, keys.s_mac, l=64)
                response = bytes(10) + bytes([kvn, 0x03, i]) + card_challenge + card_cryptogram + (sequence if pseudo else b"")
                command = host.initialize_update(host_challenge)
                host.take_response(response)
                session = {
                    "kvn": kvn, "i": i, "level": level, "host_challenge": host_challenge, "card_challenge": card_challenge,
                    "sequence": sequence, "initialize_update": command, "response": response,
                    "s_enc": host.scp.sk.s_enc, "s_mac": host.scp.sk.s_mac, "s_rmac": host.scp.sk.s_rmac,
                    "host_cryptogram": host.scp.host_cryptogram, "external_authenticate": host.external_authenticate(level),
                    "steps": [],
                }
                max_data = 255 - host.scp.overhead if level & C_MAC else 255
                room = 239 if level & R_ENC else 248 if level & R_MAC else 256
                steps: list[tuple[bytes, bytes, bytes]] = []
                for n in (0, 1, 15, 16, 17, 239, max_data):
                    data = pattern(n)
                    # Each length once without and once with an Le; the response is the pattern backwards.
                    steps.append((bytes([0x80, 0xE0, 0x00, n & 0x0F]) + (bytes([n]) + data if n else b""), data[::-1][:room], b"\x90\x00"))
                    steps.append((bytes([0x80, 0xE0, 0x01, n & 0x0F]) + (bytes([n]) + data if n else b"") + b"\x00", pattern(min(n, room)), b"\x90\x00"))
                steps.append((bytes.fromhex("80E6620003010203"), b"\x01\x02\x03", b"\x62\x00"))
                steps.append((bytes.fromhex("80E663100100"), pattern(room), b"\x63\x10"))
                steps.append((bytes.fromhex("80E66A800401020304"), b"\x01\x02\x03\x04", b"\x6A\x80"))
                steps.append((bytes.fromhex("80CA006600"), b"", b"\x90\x00"))
                for plain, answer, sw in steps:
                    wrapped = host.wrap(plain)
                    sent = card_response(host, answer, sw)
                    session["steps"].append({"wrapped": wrapped, "plain": plain, "answer": answer, "sw": sw, "sent": sent})
                # GPCS v2.4 clause 11.1.5.2: responses past one APDU, the R-MAC and the encryption over the whole.
                session["long"] = []
                if level & R_MAC:
                    for n, sw in ((100, b"\x90\x00"), (249, b"\x90\x00"), (257, b"\x63\x10"), (1000, b"\x90\x00")):
                        plain = bytes([0x80, 0xEA, n >> 8, n & 0xFF, 0x00])
                        wrapped = host.wrap(plain)
                        sent = card_response(host, pattern(n), sw)
                        session["long"].append({"wrapped": wrapped, "plain": plain, "n": n, "sw": sw, "sent": sent})
                sessions.append(session)
    return sessions


def vector_rmac_sessions() -> list[dict]:
    """BEGIN and END R-MAC SESSION for each level that can begin one: computed with pySim's primitives (see above)."""
    sessions = []
    for kvn, level, p1 in ((0x30, 0x01, 0x10), (0x31, 0x03, 0x10), (0x32, 0x03, 0x30), (0x30, 0x13, 0x30)):
        host = Host(kvn)
        host_challenge = bytes((0x51 + kvn + level + p1 + 5 * j) & 0xFF for j in range(8))
        card_challenge = bytes((0xA7 + kvn + level + p1 + 9 * j) & 0xFF for j in range(8))
        keys = Scp03SessionKeys(keyset(kvn), host_challenge, card_challenge)
        card_cryptogram = scp03_key_derivation(b"\x00", host_challenge + card_challenge, keys.s_mac, l=64)
        response = bytes(10) + bytes([kvn, 0x03, 0x60]) + card_challenge + card_cryptogram
        command = host.initialize_update(host_challenge)
        host.take_response(response)
        session = {"kvn": kvn, "level": level, "p1": p1, "host_challenge": host_challenge, "card_challenge": card_challenge,
                   "initialize_update": command, "response": response, "external_authenticate": host.external_authenticate(level),
                   "steps": []}

        def step(plain: bytes, answer: bytes, sw: bytes, after: int | None = None) -> None:
            wrapped = host.wrap(plain)
            sent = card_response(host, answer, sw)
            session["steps"].append({"wrapped": wrapped, "plain": plain, "answer": answer, "sw": sw, "sent": sent})
            if after is not None:
                host.scp.security_level = after

        step(bytes.fromhex("80E000000411223344"), b"\x11\x22\x33\x44", b"\x90\x00")
        # BEGIN: its own response as the level before has it (clauses 7.1.3.3, 7.1.3.6); then the new level.
        step(bytes([0x80, 0x7A, p1, 0x01, 0x05, 0x04]) + b"\xDE\xAD\xBE\xEF", b"", b"\x90\x00", after=level | p1)
        step(bytes.fromhex("80E000000411223344"), b"\x11\x22\x33\x44", b"\x90\x00")
        step(bytes.fromhex("80E0000000"), b"", b"\x90\x00")
        step(bytes.fromhex("80E0000011") + pattern(17), pattern(17), b"\x62\x83")
        # END: its response still carries the R-MAC (clause 7.1.4.6); then the level of EXTERNAL AUTHENTICATE.
        step(bytes.fromhex("8078000300"), b"", b"\x90\x00", after=level)
        step(bytes.fromhex("80E000000411223344"), b"\x11\x22\x33\x44", b"\x90\x00")
        sessions.append(session)
    return sessions


def vector_recorded(classes: list[type]) -> list[dict]:
    """The session keys and cryptograms pySim derives for its recorded sessions (Table 4-1, every row but '02')."""
    rows = []
    for cls in classes:
        host_challenge = cls.init_upd_cmd[5:13]
        card_challenge = cls.init_upd_rsp[13:21]
        keys = Scp03SessionKeys(cls.keyset, host_challenge, card_challenge)
        context = host_challenge + card_challenge
        rows.append({"name": cls.__name__, "s_enc": keys.s_enc, "s_mac": keys.s_mac, "s_rmac": keys.s_rmac,
                     "card_cryptogram": scp03_key_derivation(b"\x00", context, keys.s_mac, l=64),
                     "host_cryptogram": scp03_key_derivation(b"\x01", context, keys.s_mac, l=64)})
    return rows


def vector_sensitive() -> list[dict]:
    rows = []
    for kvn in KEY_LENGTHS:
        scp = SCP03(card_keys=keyset(kvn))
        for n in (16, 32, 48):
            plain = bytes((0x40 + kvn + 11 * j) & 0xFF for j in range(n))
            rows.append({"kvn": kvn, "plain": plain, "ciphered": scp.dek_encrypt(plain)})
    return rows


def c_string(data: bytes) -> str:
    return '"' + data.hex().upper() + '"'


def render() -> str | None:
    classes = recorded_classes()
    if len(classes) != 9:
        return None
    out = [
        C_HEADER + "/*",
        " * Generated by tools/vectors/scp03_pysim.py --write: do not edit. Everything here is computed by pySim",
        " * (pySim.global_platform.scp), the off-card side of SCP03, with no card and none of the card's code: sessions",
        " * with fixed challenges, each command wrapped by pySim and each response as pySim's primitives make it.",
        " */",
        "",
        "/* The session keys and cryptograms pySim derives for the recorded sessions of its unit tests, in the order of",
        " * RECORDED[] of tests/test_scp03.c. */",
        "static const struct pysim_recorded PYSIM_RECORDED[] = {",
    ]
    for row in vector_recorded(classes):
        out.append(f"    {{ \"{row['name']}\", {c_string(row['s_enc'])}, {c_string(row['s_mac'])}, {c_string(row['s_rmac'])},")
        out.append(f"      {c_string(row['card_cryptogram'])}, {c_string(row['host_cryptogram'])} }},")
    out += ["};", "", "static const struct pysim_step PYSIM_STEPS[] = {"]
    sessions = vector_sessions()
    rmac_sessions = vector_rmac_sessions()
    first = 0
    for session in sessions + rmac_sessions:
        session["first"] = first
        out.append(f"    /* {first}: key version {session['kvn']:02X}, level {session['level']:02X} */")
        for step in session["steps"]:
            out.append(f"    {{ {c_string(step['wrapped'])},")
            out.append(f"      {c_string(step['plain'])},")
            out.append(f"      {c_string(step['answer'])}, 0x{step['sw'].hex().upper()}u,")
            out.append(f"      {c_string(step['sent'])} }},")
        first += len(session["steps"])
    out += ["};", "", "static const struct pysim_session PYSIM_SESSIONS[] = {"]
    for session in sessions:
        out.append(f"    {{ 0x{session['kvn']:02X}u, 0x{session['i']:02X}u, 0x{session['level']:02X}u, {c_string(session['host_challenge'])},"
                   f" {c_string(session['card_challenge'])}, {c_string(session['sequence'])},")
        out.append(f"      {c_string(session['response'])},")
        out.append(f"      {c_string(session['s_enc'])}, {c_string(session['s_mac'])}, {c_string(session['s_rmac'])},")
        out.append(f"      {c_string(session['host_cryptogram'])}, {c_string(session['external_authenticate'])}, {session['first']}u, {len(session['steps'])}u }},")
    out += ["};", "", "/* BEGIN and END R-MAC SESSION: the second step begins (P1 as named), the sixth ends. */",
            "static const struct pysim_rmac_session PYSIM_RMAC_SESSIONS[] = {"]
    for session in rmac_sessions:
        out.append(f"    {{ 0x{session['kvn']:02X}u, 0x{session['level']:02X}u, 0x{session['p1']:02X}u, {c_string(session['host_challenge'])},"
                   f" {c_string(session['card_challenge'])},")
        out.append(f"      {c_string(session['external_authenticate'])}, {session['first']}u, {len(session['steps'])}u }},")
    out += ["};", "", "/* Responses of the pattern (j * 7 + 1) past one APDU, after the steps of the session PYSIM_SESSIONS[session]",
            " * (GPCS v2.4 clause 11.1.5.2), each unwrapped whole by pySim. */",
            "static const struct pysim_long PYSIM_LONG[] = {"]
    for index, session in enumerate(sessions):
        for step in session["long"]:
            out.append(f"    {{ {index}u, {c_string(step['wrapped'])}, {c_string(step['plain'])}, {step['n']}u, 0x{step['sw'].hex().upper()}u,")
            out.append(f"      {c_string(step['sent'])} }},")
    out += ["};", "", "/* Sensitive data under Key-DEK (clause 6.2.8), as pySim's dek_encrypt ciphers it. */",
            "static const struct pysim_sensitive PYSIM_SENSITIVE[] = {"]
    for row in vector_sensitive():
        out.append(f"    {{ 0x{row['kvn']:02X}u, {c_string(row['plain'])},")
        out.append(f"      {c_string(row['ciphered'])} }},")
    out += ["};", ""]
    return "\n".join(out)


# ---------------------------------------------------------------------------------------------------------------
# The card on the standard input of the test program.


class Card:
    def __init__(self, program: str) -> None:
        self.process = subprocess.Popen([program], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def line(self, text: str) -> str:
        self.process.stdin.write(text + "\n")
        self.process.stdin.flush()
        answer = self.process.stdout.readline()
        if not answer:
            raise RuntimeError("the card ended")
        return answer.strip()

    def control(self, text: str) -> None:
        if self.line(text) != "ok":
            raise RuntimeError(f"the card refused '{text}'")

    def send(self, apdu: bytes) -> tuple[bytes, bytes]:
        answer = bytes.fromhex(self.line(apdu.hex()))
        return answer[:-2], answer[-2:]

    def level(self) -> tuple[int, int]:
        level, state = self.line("level").split()
        return int(level, 16), int(state, 16)

    def close(self) -> None:
        self.process.stdin.close()
        self.process.wait(timeout=10)


class Run:
    def __init__(self, card: Card) -> None:
        self.card = card
        self.checks = 0
        self.failures = 0
        self.sessions = 0
        self.by_hand = 0

    def check(self, condition: bool, what: str) -> bool:
        self.checks += 1
        if not condition:
            self.failures += 1
            if self.failures <= 40:
                print(f"FAILED: {what}")
        return bool(condition)

    def open(self, kvn: int, i: int, level: int, what: str) -> Host | None:
        """A session opened by pySim; None (and a failure) when the card does not follow."""
        self.card.control(f"i {i:02X}")
        host = Host(kvn)
        data, sw = self.card.send(host.initialize_update(os.urandom(8)))
        if not self.check(sw == b"\x90\x00" and len(data) == (32 if i & 0x10 else 29), f"{what}: INITIALIZE UPDATE answered {data.hex()} {sw.hex()}"):
            return None
        self.check(data[:13] == bytes(10) + bytes([kvn, 0x03, i]), f"{what}: key diversification data and key information {data[:13].hex()}")
        try:
            host.take_response(data)
        except Exception as error:
            self.check(False, f"{what}: pySim refuses the INITIALIZE UPDATE response: {error}")
            return None
        data, sw = self.card.send(host.external_authenticate(level))
        if not self.check(sw == b"\x90\x00" and data == b"", f"{what}: EXTERNAL AUTHENTICATE answered {data.hex()} {sw.hex()}"):
            return None
        self.check(self.card.level() == (0x80 | level, 2), f"{what}: the Current Security Level is {self.card.level()}")
        self.sessions += 1
        return host

    def exchange(self, host: Host, plain: bytes, what: str) -> tuple[bytes | None, bytes]:
        """A command wrapped by pySim, its response unwrapped by pySim; None for a response pySim refuses."""
        data, sw = self.card.send(host.wrap(plain))
        try:
            return host.unwrap(sw, data), sw
        except Exception as error:
            self.check(False, f"{what}: pySim refuses the response {data.hex()} {sw.hex()}: {error}")
            return None, sw


def replay_recorded(run: Run) -> int:
    """Step 1 of the docstring. Returns the number of classes replayed."""
    card = run.card
    classes = recorded_classes()
    card.control(f"aid {RECORDED_AID}")
    for cls in classes:
        name = cls.__name__
        sequence = int.from_bytes(cls.init_upd_rsp[29:32], "big")
        card.control(f"i {cls.init_upd_rsp[12]:02X}")
        card.control(f"seq {cls.init_upd_cmd[2]:02X}{sequence - 1:06X}")
        data, sw = card.send(cls.init_upd_cmd)
        run.check(data == cls.init_upd_rsp and sw == b"\x90\x00", f"{name}: INITIALIZE UPDATE answered {data.hex()} {sw.hex()}")
        data, sw = card.send(cls.ext_auth_cmd)
        run.check(data == b"" and sw == b"\x90\x00", f"{name}: EXTERNAL AUTHENTICATE answered {data.hex()} {sw.hex()}")
        run.check(card.level() == (0x80 | cls.ext_auth_cmd[2], 2), f"{name}: level {card.level()}")
        card.control(f"next {cls.get_eid_rsp_plain.hex()}")
        data, sw = card.send(cls.get_eid_cmd)
        run.check(data == cls.get_eid_rsp and sw == b"\x90\x00", f"{name}: the response to the first command is {data.hex()} {sw.hex()}")
        run.check(bytes.fromhex(card.line("plain")) == cls.get_eid_cmd_plain, f"{name}: the first command unwrapped is {card.line('plain')}")
        for case in ("case_1_apdu", "case_2_apdu", "case_3_apdu", "case_4_apdu"):
            card.control("next")
            data, sw = card.send(getattr(cls, case))
            run.check(sw == b"\x90\x00", f"{name}: {case} answered {sw.hex()}")
            run.check(bytes.fromhex(card.line("plain")) == getattr(cls, case + "_plain"), f"{name}: {case} unwrapped is {card.line('plain')}")
        card.control("select")
    card.control(f"aid {TEST_AID}")
    return len(classes)


def session_traffic(run: Run, host: Host, level: int, what: str) -> None:
    max_data = 255 - host.scp.overhead if level & C_MAC else 255
    room = 239 if level & R_ENC else 248 if level & R_MAC else 256
    for n in (0, 1, 15, 16, 17, 239, max_data):
        data = pattern(n)
        body = bytes([n]) + data if n else b""
        # Echo, with and without an Le; the echo of the longest command fits every level's response.
        for le in (b"", b"\x00"):
            answer, sw = run.exchange(host, bytes([0x80, 0xE0, 0x00, 0x00]) + body + le, f"{what}: echo of {n}")
            run.check(answer == data and sw == b"\x90\x00", f"{what}: echo of {n} octets{' with Le' if le else ''} gave {answer!r} {sw.hex()}")
        answer, sw = run.exchange(host, bytes([0x80, 0xE2, 0x00, 0x00]) + body + b"\x00", f"{what}: digest of {n}")
        run.check(answer == __import__("hashlib").sha256(data).digest() and sw == b"\x90\x00", f"{what}: digest of {n} octets")
    for n in (0, 1, 15, 16, 17, 239, room):
        answer, sw = run.exchange(host, bytes([0x80, 0xE4, n >> 8, n & 0xFF, 0x00]), f"{what}: response of {n}")
        run.check(answer == pattern(n) and sw == b"\x90\x00", f"{what}: a response of {n} octets gave {sw.hex()}")
    if room < 256:
        answer, sw = run.exchange(host, bytes([0x80, 0xE4, (room + 1) >> 8, (room + 1) & 0xFF, 0x00]), f"{what}: response past the room")
        run.check(answer == b"" and sw == b"\x67\x00", f"{what}: a response of {room + 1} octets was not refused: {sw.hex()}")
    # GPCS v2.4 clause 11.1.5.2: a response past one APDU, protected whole (urdos_scp03_wrap_long), unwrapped whole.
    for n in (0, 1, 16, 239, 240, 248, 249, 256, 257, 300, 511, 1000, 1024):
        answer, sw = run.exchange(host, bytes([0x80, 0xEA, n >> 8, n & 0xFF, 0x00]), f"{what}: long response of {n}")
        run.check(answer == pattern(n) and sw == b"\x90\x00", f"{what}: a long response of {n} octets gave {sw.hex()}")
    # Warnings are protected like '9000'; an error status travels alone (clause 6.2.5).
    for status in (b"\x62\x00", b"\x63\x10", b"\x62\x83"):
        answer, sw = run.exchange(host, bytes([0x80, 0xE6]) + status + b"\x03\xA1\xA2\xA3", f"{what}: warning {status.hex()}")
        run.check(answer == b"\xA1\xA2\xA3" and sw == status, f"{what}: warning {status.hex()} gave {answer!r} {sw.hex()}")
    for status in (b"\x6A\x80", b"\x69\x85", b"\x64\x00", b"\x91\x00", b"\x61\x10"):
        data, sw = run.card.send(host.wrap(bytes([0x80, 0xE6]) + status + b"\x03\xA1\xA2\xA3"))
        expected = b"" if level & R_MAC else b"\xA1\xA2\xA3"
        run.check(data == expected and sw == status, f"{what}: error {status.hex()} gave {data.hex()} {sw.hex()}")
    # Sensitive data under Key-DEK, ciphered by pySim (clause 6.2.8).
    for n in (16, 32, 48):
        secret = os.urandom(n)
        answer, sw = run.exchange(host, bytes([0x80, 0xE8, 0x00, 0x00, n]) + host.scp.dek_encrypt(secret) + b"\x00", f"{what}: sensitive data")
        run.check(answer == secret and sw == b"\x90\x00", f"{what}: {n} octets of sensitive data")


def live_sessions(run: Run) -> None:
    """Step 2: every key length, every "i", every level."""
    card = run.card
    for kvn in KEY_LENGTHS:
        for i in I_VALUES:
            for level in LEVELS:
                what = f"key version {kvn:02X}, i {i:02X}, level {level:02X}"
                if not offered(i, level):
                    # The card does not have what "i" did not offer: '6A86', and the session is terminated (CIC v2.1
                    # clause 5.4.2).
                    card.control(f"i {i:02X}")
                    host = Host(kvn)
                    data, sw = card.send(host.initialize_update(os.urandom(8)))
                    host.take_response(data)
                    data, sw = card.send(host.external_authenticate(level))
                    run.check(sw == b"\x6A\x86" and card.level() == (0, 0), f"{what}: not refused: {sw.hex()} {card.level()}")
                    continue
                host = run.open(kvn, i, level, what)
                if host is None:
                    continue
                if not level & C_MAC:
                    run.by_hand += 1
                session_traffic(run, host, level, what)
                card.control("select")
                run.check(card.level() == (0, 0), f"{what}: a new selection left {card.level()}")


def pseudo_random(run: Run) -> None:
    """The pseudo-random card challenge against pySim's derivation, and the sequence counter (clause 6.2.2.1)."""
    card = run.card
    for kvn in KEY_LENGTHS:
        card.control("i 70")
        card.control(f"seq {kvn:02X}000000")
        for expected in (1, 2, 3):
            # A refused INITIALIZE UPDATE spends no value of the counter (review T3): Lc 7, P1 above '6F' (CIC v2.1
            # clause 5.7.2.1).
            data, sw = card.send(bytes([0x80, 0x50, kvn, 0x00, 0x07]) + bytes(7) + b"\x00")
            run.check(sw == b"\x67\x00", f"key version {kvn:02X}: a host challenge of 7 octets gave {sw.hex()}")
            data, sw = card.send(bytes([0x80, 0x50, 0x70, 0x00, 0x08]) + bytes(8) + b"\x00")
            run.check(sw == b"\x6A\x86", f"key version {kvn:02X}: P1 '70' gave {sw.hex()}")
            host = Host(kvn)
            data, sw = card.send(host.initialize_update(os.urandom(8)))
            sequence = expected.to_bytes(3, "big")
            challenge = scp03_key_derivation(b"\x02", sequence + bytes.fromhex(TEST_AID), keyset(kvn).enc, l=64)
            run.check(sw == b"\x90\x00" and data[29:32] == sequence and data[13:21] == challenge,
                      f"key version {kvn:02X}: sequence counter {expected}: {data.hex()}")
            host.take_response(data)
        card.control(f"seq {kvn:02X}FFFFFE")
        data, sw = card.send(Host(kvn).initialize_update(os.urandom(8)))
        run.check(sw == b"\x90\x00" and data[29:32] == b"\xFF\xFF\xFF", f"key version {kvn:02X}: the last sequence counter: {data.hex()} {sw.hex()}")
        data, sw = card.send(Host(kvn).initialize_update(os.urandom(8)))
        run.check(sw == b"\x69\x85" and data == b"", f"key version {kvn:02X}: at the maximum: {data.hex()} {sw.hex()}")
        card.control(f"seq {kvn:02X}000000")
    # A random challenge differs from one INITIALIZE UPDATE to the next and carries no counter.
    card.control("i 60")
    first, _ = card.send(Host(0x30).initialize_update(bytes(8)))
    second, _ = card.send(Host(0x30).initialize_update(bytes(8)))
    run.check(len(first) == 29 and len(second) == 29 and first[13:21] != second[13:21], "random card challenges repeat")


def rules(run: Run) -> None:
    """What ends a session and what refuses one (clauses 5.2, 5.6, 7.1.1 and 7.1.2), with pySim's commands."""
    card = run.card
    echo = bytes.fromhex("80E000000411223344")
    for kvn in KEY_LENGTHS:
        what = f"key version {kvn:02X}"
        # A wrong C-MAC: security error, aborted; every command after it refused, plain ones too; INITIALIZE UPDATE starts anew.
        host = run.open(kvn, 0x70, 0x33, what)
        wrapped = bytearray(host.wrap(echo))
        wrapped[-1] ^= 0x01
        data, sw = card.send(bytes(wrapped))
        run.check(data == b"" and sw == b"\x69\x82" and card.level() == (0, 3), f"{what}: a wrong C-MAC gave {sw.hex()} {card.level()}")
        data, sw = card.send(host.wrap(echo))
        run.check(data == b"" and sw == b"\x69\x82", f"{what}: a command after the abort gave {sw.hex()}")
        data, sw = card.send(echo)
        run.check(data == b"" and sw == b"\x69\x82", f"{what}: a plain command after the abort gave {sw.hex()}")
        host = run.open(kvn, 0x70, 0x33, what + " after an abort")
        answer, sw = run.exchange(host, echo, what)
        run.check(answer == echo[5:], f"{what}: the session after an abort does not work")
        # A plain command in a session with C-MAC does not match the level.
        data, sw = card.send(echo)
        run.check(data == b"" and sw == b"\x69\x82" and card.level() == (0, 3), f"{what}: a plain command in a session gave {sw.hex()}")
        card.control("select")
        # A command out of order: pySim wraps two, the second arrives first.
        host = run.open(kvn, 0x70, 0x01, what)
        host.wrap(echo)
        data, sw = card.send(host.wrap(echo))
        run.check(sw == b"\x69\x82", f"{what}: a command out of sequence gave {sw.hex()}")
        card.control("select")
        # A deciphered command whose padding is none: pySim made to cipher without it.
        host = run.open(kvn, 0x70, 0x03, what)
        scp = host.scp
        ciphered = scp.sk._encrypt(bytes(16))
        header = bytes([0x84, 0xE0, 0x00, 0x00, 0x18])
        mac = scp.sk.calc_cmac(header + ciphered)[:8]
        data, sw = card.send(header + ciphered + mac)
        run.check(sw == b"\x69\x82" and card.level() == (0, 3), f"{what}: a data field of zeroes without padding gave {sw.hex()}")
        card.control("select")
        # A data field that is no whole number of blocks where the level ciphers.
        host = run.open(kvn, 0x70, 0x03, what)
        scp = host.scp
        header = bytes([0x84, 0xE0, 0x00, 0x00, 0x0C])
        data, sw = card.send(header + b"\x01\x02\x03\x04" + scp.sk.calc_cmac(header + b"\x01\x02\x03\x04")[:8])
        run.check(sw == b"\x69\x82" and card.level() == (0, 3), f"{what}: four octets where blocks are due gave {sw.hex()}")
        card.control("select")
        # EXTERNAL AUTHENTICATE: a wrong host cryptogram with a right C-MAC is '6300'; a wrong C-MAC is '6982'.
        card.control("i 70")
        host = Host(kvn)
        data, sw = card.send(host.initialize_update(os.urandom(8)))
        host.take_response(data)
        cryptogram = bytes(b ^ 0xFF for b in host.scp.host_cryptogram)
        header = bytes([0x84, 0x82, 0x01, 0x00, 0x10])
        data, sw = card.send(header + cryptogram + host.scp.sk.calc_cmac(header + cryptogram)[:8])
        run.check(sw == b"\x63\x00" and card.level() == (0, 0), f"{what}: a wrong host cryptogram gave {sw.hex()} {card.level()}")
        # The initiation is over, terminated (CIC v2.1 clause 5.4.2): the right command finds no INITIALIZE UPDATE.
        host.scp.sk.mac_chaining_value = bytes(16)
        data, sw = card.send(host.external_authenticate(0x01))
        run.check(sw == b"\x69\x85" and card.level() == (0, 0), f"{what}: EXTERNAL AUTHENTICATE after a failed one gave {sw.hex()}")
        host = Host(kvn)
        data, sw = card.send(host.initialize_update(os.urandom(8)))
        host.take_response(data)
        command = bytearray(host.external_authenticate(0x01))
        command[-1] ^= 0x80
        data, sw = card.send(bytes(command))
        run.check(sw == b"\x69\x82" and card.level() == (0, 0), f"{what}: a wrong C-MAC on EXTERNAL AUTHENTICATE gave {sw.hex()}")
        # Terminated, not aborted: a plain command passes unchecked (Amendment D clause 5.6).
        data, sw = card.send(echo)
        run.check(data == echo[5:] and sw == b"\x90\x00", f"{what}: a plain command after a refused EXTERNAL AUTHENTICATE gave {sw.hex()}")
        card.control("select")
        # EXTERNAL AUTHENTICATE with nothing before it; and after another command came in between.
        data, sw = card.send(host.external_authenticate(0x01))
        run.check(sw == b"\x69\x85" and card.level() == (0, 0), f"{what}: EXTERNAL AUTHENTICATE without INITIALIZE UPDATE gave {sw.hex()}")
        host = Host(kvn)
        data, sw = card.send(host.initialize_update(os.urandom(8)))
        host.take_response(data)
        data, sw = card.send(echo)
        run.check(data == echo[5:] and sw == b"\x90\x00", f"{what}: a plain command after INITIALIZE UPDATE gave {sw.hex()}")
        data, sw = card.send(host.external_authenticate(0x01))
        run.check(sw == b"\x69\x85" and card.level() == (0, 0), f"{what}: EXTERNAL AUTHENTICATE after another command gave {sw.hex()}")
        # pySim's own EXTERNAL AUTHENTICATE for "no secure messaging expected": no C-MAC, class '80'. Refused (clause 6.2.3, Table 7-5).
        host = Host(kvn)
        data, sw = card.send(host.initialize_update(os.urandom(8)))
        host.take_response(data)
        command = host.scp.gen_ext_auth_apdu(0x00)
        run.check(len(command) == 13 and command[0] == 0x80, f"{what}: pySim's EXTERNAL AUTHENTICATE of level 00 changed: {command.hex()}")
        data, sw = card.send(command)
        run.check(sw == b"\x6E\x00" and card.level() == (0, 0), f"{what}: pySim's EXTERNAL AUTHENTICATE of level 00 gave {sw.hex()}")
        card.control("select")
        # EXTERNAL AUTHENTICATE inside an open session: '6985', and the session is terminated (CIC v2.1 clause 5.4.2).
        again = Host(kvn)
        data, sw = card.send(again.initialize_update(os.urandom(8)))
        again.take_response(data)
        command = again.external_authenticate(0x33)
        host = run.open(kvn, 0x70, 0x33, what)
        data, sw = card.send(command)
        run.check(sw == b"\x69\x85" and card.level() == (0, 0), f"{what}: EXTERNAL AUTHENTICATE in a session gave {sw.hex()} {card.level()}")
        data, sw = card.send(echo)
        run.check(data == echo[5:] and sw == b"\x90\x00", f"{what}: a plain command after it gave {sw.hex()}")
        # GET RESPONSE is the transport's (TS 102 221 v18.4 clause 7.3.1.1.4): between INITIALIZE UPDATE and EXTERNAL
        # AUTHENTICATE, and inside a session, it changes nothing; the session goes on.
        card.control("i 70")
        host = Host(kvn)
        data, sw = card.send(host.initialize_update(os.urandom(8)))
        host.take_response(data)
        data, sw = card.send(bytes.fromhex("00C000001D"))
        run.check(sw == b"\x69\x85" and card.level() == (0, 1), f"{what}: GET RESPONSE after INITIALIZE UPDATE gave {sw.hex()} {card.level()}")
        data, sw = card.send(host.external_authenticate(0x33))
        run.check(sw == b"\x90\x00" and card.level() == (0xB3, 2), f"{what}: EXTERNAL AUTHENTICATE after GET RESPONSE gave {sw.hex()}")
        for cla in (0x00, 0x01, 0x40, 0x6F):
            data, sw = card.send(bytes([cla, 0xC0, 0x00, 0x00, 0x00]))
            run.check(sw == b"\x69\x85" and card.level() == (0xB3, 2), f"{what}: GET RESPONSE in class {cla:02X} in a session gave {sw.hex()}")
        answer, sw = run.exchange(host, echo, what)
        run.check(answer == echo[5:] and sw == b"\x90\x00", f"{what}: the session after GET RESPONSE does not work")
        card.control("select")
        # A card in SECURED (CIC v2.1 clause 5.4.2.1): EXTERNAL AUTHENTICATE below C-MAC is '6985' and terminated.
        card.control("secured 1")
        host = Host(kvn)
        data, sw = card.send(host.initialize_update(os.urandom(8)))
        host.take_response(data)
        data, sw = card.send(host.external_authenticate(0x00))
        run.check(sw == b"\x69\x85" and card.level() == (0, 0), f"{what}: level 00 in SECURED gave {sw.hex()} {card.level()}")
        host = run.open(kvn, 0x70, 0x01, what + " in SECURED")
        card.control("secured 0")
        card.control("select")
        # INITIALIZE UPDATE: a host challenge that is not 8 octets, a P2 that is not zero, a key version the card has not.
        data, sw = card.send(bytes([0x80, 0x50, kvn, 0x00, 0x07]) + bytes(7) + b"\x00")
        run.check(sw == b"\x67\x00" and data == b"", f"{what}: a host challenge of 7 octets gave {sw.hex()}")
        data, sw = card.send(bytes([0x80, 0x50, kvn, 0x00, 0x09]) + bytes(9) + b"\x00")
        run.check(sw == b"\x67\x00" and data == b"", f"{what}: a host challenge of 9 octets gave {sw.hex()}")
        data, sw = card.send(bytes([0x80, 0x50, kvn, 0x01, 0x08]) + bytes(8) + b"\x00")
        run.check(sw == b"\x6A\x86", f"{what}: P2 '01' gave {sw.hex()}")
        data, sw = card.send(bytes([0x80, 0x50, 0x40, 0x00, 0x08]) + bytes(8) + b"\x00")
        run.check(sw == b"\x6A\x88", f"{what}: key version '40' gave {sw.hex()}")
        # A new INITIALIZE UPDATE inside a session ends it, also when it is refused.
        host = run.open(kvn, 0x70, 0x13, what)
        data, sw = card.send(bytes([0x80, 0x50, 0x40, 0x00, 0x08]) + bytes(8) + b"\x00")
        run.check(sw == b"\x6A\x88" and card.level() == (0, 0), f"{what}: a refused INITIALIZE UPDATE left {card.level()}")
        # A response that cannot be protected is not sent; the session goes on (GPCS v2.4 clause 10.2.3 aborts for a
        # command only).
        host = run.open(kvn, 0x70, 0x33, what)
        data, sw = card.send(host.wrap(bytes.fromhex("80EC00F000")))
        run.check(data == b"" and sw == b"\x64\x00" and card.level() == (0xB3, 2), f"{what}: a response of 240 octets to cipher gave {sw.hex()} {card.level()}")
        answer, sw = run.exchange(host, echo, what)
        run.check(answer == echo[5:] and sw == b"\x90\x00", f"{what}: the session after a response that did not fit does not work")
        card.control("select")
    # Key version zero is the first key set the card has.
    card.control("i 70")
    host = Host(0x30)
    data, sw = card.send(bytes.fromhex("8050000008") + bytes(8) + b"\x00")
    host.scp.host_challenge = bytes(8)
    host.take_response(data)
    run.check(sw == b"\x90\x00" and data[10] == 0x30, f"key version zero: {data.hex()} {sw.hex()}")
    card.control("select")


def by_hand(run: Run) -> None:
    """Step 3: logical channels and BEGIN / END R-MAC SESSION, on pySim's primitives."""
    card = run.card
    echo = bytes.fromhex("80E000000411223344")
    for kvn in KEY_LENGTHS:
        # The channel number goes into the class after the C-MAC was computed (clause 6.2.4); 4 to 19 use the
        # further coding with secure messaging in bit 6 (GPCS Tables 11-11 and 11-12).
        for channel in (1, 2, 3, 4, 7, 19):
            what = f"key version {kvn:02X}, channel {channel}"
            host = run.open(kvn, 0x70, 0x33, what)
            wrapped = bytearray(host.wrap(echo))
            wrapped[0] = 0x84 | channel if channel < 4 else 0xE0 | (channel - 4)
            data, sw = card.send(bytes(wrapped))
            run.check(host.unwrap(sw, data) == echo[5:], f"{what}: the echo gave {data.hex()} {sw.hex()}")
            plain = bytes.fromhex(card.line("plain"))
            run.check(plain[0] == (0x80 | channel if channel < 4 else 0xC0 | (channel - 4)) and plain[1:] == echo[1:],
                      f"{what}: unwrapped to {plain.hex()}")
            card.control("select")
            # EXTERNAL AUTHENTICATE on that channel.
            card.control("i 70")
            host = Host(kvn)
            data, sw = card.send(host.initialize_update(os.urandom(8)))
            host.take_response(data)
            command = bytearray(host.external_authenticate(0x01))
            command[0] = 0x84 | channel if channel < 4 else 0xE0 | (channel - 4)
            data, sw = card.send(bytes(command))
            run.check(sw == b"\x90\x00" and card.level() == (0x81, 2), f"{what}: EXTERNAL AUTHENTICATE gave {sw.hex()}")
            card.control("select")
        # BEGIN and END R-MAC SESSION.
        for level, p1 in ((0x01, 0x10), (0x03, 0x10), (0x03, 0x30), (0x13, 0x30)):
            what = f"key version {kvn:02X}, level {level:02X}, BEGIN R-MAC SESSION {p1:02X}"
            host = run.open(kvn, 0x70, level, what)
            answer, sw = run.exchange(host, bytes([0x80, 0x7A, p1, 0x01, 0x05, 0x04]) + os.urandom(4), what)
            run.check(answer == b"" and sw == b"\x90\x00", f"{what}: gave {sw.hex()}")
            run.check(card.level() == (0x80 | level | p1, 2), f"{what}: the level is {card.level()}")
            host.scp.security_level = level | p1
            for plain in (echo, bytes.fromhex("80E0000000"), bytes.fromhex("80E4002100")):
                answer, sw = run.exchange(host, plain, what)
                run.check(sw == b"\x90\x00" and answer is not None, f"{what}: a command inside gave {sw.hex()}")
            # A second BEGIN is refused and changes nothing; so is an END with a wrong P2.
            answer, sw = run.exchange(host, bytes([0x80, 0x7A, p1, 0x01, 0x01, 0x00]), what)
            run.check(sw == b"\x69\x85" and card.level() == (0x80 | level | p1, 2), f"{what}: a second BEGIN gave {sw.hex()}")
            answer, sw = run.exchange(host, bytes.fromhex("8078000100"), what)
            run.check(sw == b"\x6A\x86" and card.level() == (0x80 | level | p1, 2), f"{what}: END with P2 '01' gave {sw.hex()}")
            answer, sw = run.exchange(host, bytes.fromhex("8078000300"), what)
            run.check(answer == b"" and sw == b"\x90\x00", f"{what}: END gave {sw.hex()}")
            run.check(card.level() == (0x80 | level, 2), f"{what}: the level after END is {card.level()}")
            host.scp.security_level = level
            answer, sw = run.exchange(host, echo, what)
            run.check(answer == echo[5:] and sw == b"\x90\x00", f"{what}: a command after END gave {sw.hex()}")
            answer, sw = run.exchange(host, bytes.fromhex("8078000300"), what)
            run.check(sw == b"\x69\x85", f"{what}: an END with nothing to end gave {sw.hex()}")
            card.control("select")
        # The four refusals of clause 7.1.3.7, none of which aborts the session.
        for level, p1 in ((0x33, 0x10), (0x33, 0x30), (0x11, 0x10), (0x13, 0x10), (0x00, 0x10), (0x00, 0x30), (0x01, 0x30), (0x11, 0x30)):
            what = f"key version {kvn:02X}, level {level:02X}, BEGIN R-MAC SESSION {p1:02X}"
            host = run.open(kvn, 0x70, level, what)
            data, sw = card.send(host.wrap(bytes([0x80, 0x7A, p1, 0x01, 0x01, 0x00])))
            run.check(sw == b"\x69\x85" and card.level() == (0x80 | level, 2), f"{what}: gave {sw.hex()} {card.level()}")
            card.control("select")


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--write":
        text = render()
        if text is None:
            print("pySim's unit tests are not beside its package: nothing written")
            return 1
        pathlib.Path(sys.argv[2]).write_text(text)
        print(f"wrote {sys.argv[2]}")
        return 0
    if len(sys.argv) not in (2, 3):
        print(__doc__)
        return 2
    card = Card(sys.argv[1])
    run = Run(card)
    replayed = replay_recorded(run)
    if len(sys.argv) == 3:
        text = render()
        if text is None:
            print("pySim's unit tests are not beside its package: the vectors file is not compared")
        else:
            run.check(pathlib.Path(sys.argv[2]).read_text() == text, f"{sys.argv[2]} is not what pySim writes now (scp03_pysim.py --write)")
    live_sessions(run)
    pseudo_random(run)
    rules(run)
    by_hand(run)
    card.close()
    print(f"scp03 host: {replayed} recorded sessions of pySim's unit tests replayed, {run.sessions} sessions opened by pySim "
          f"({run.by_hand} of them with an EXTERNAL AUTHENTICATE built by hand), {run.checks} checks, {run.failures} failed")
    return 1 if run.failures else 0


if __name__ == "__main__":
    sys.exit(main())
