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

"""The re-synchronisation a second time, for the tests: AUTS of 3GPP TS 33.102 v19.1 clause 6.3.3 as the HE/AuC opens it.

f1* and f5* come from tests/milenage_reference.py and tests/tuak_reference.py; f5** of TS 35.249 v19.1 (clauses 8.2.2
and 9.2.2) is written here on their kernels, and held to the document's own test data first (tests/data/
f5ss_milenage_ts35249.inc and f5ss_tuak_ts35249.inc, read from the library by script): the Milenage sets by K, OPc,
RAND and MAC-S = f1*, the Tuak sets by the input IN the document prints, which this file builds again from the fields
it carries. Then each case of its own is opened the way clause 6.3.5 step 1 says ("Conc(SQN_MS) xor f5*K(RAND)", or
f5** with EF eAKA, Annex J.1) and its MAC-S checked with f1*; a case that sent SQN_MS in clear would not open.

    resync_reference.py             the cases tests/test_aka_resync.c includes, as a C initializer
    resync_reference.py <file>      exit status 1 when <file> is not exactly those cases
"""
from __future__ import annotations

import pathlib
import re
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

import milenage_reference as mil
import tuak_reference as tk

HERE = pathlib.Path(__file__).resolve().parent
AMF_RESYNC = bytes(2)


def milenage_f5ss(k: bytes, opc: bytes, rand: bytes, mac_s: bytes, r=mil.DEFAULT_R, c=mil.DEFAULT_C) -> bytes:
    """TS 35.249 clause 8.2.2: IN6 = MAC-S with two bits inverted || MAC-S, OUT6 as OUT1 of TS 35.206.

    The text inverts MAC-S[0] and MAC-S[1], the most significant bits (clause 5.1.2); the six test sets of clause 11.1
    are made with MAC-S[6] and MAC-S[7] inverted, the last two bits of the first octet, and that is what is built.
    """
    bits = tk._bits(mac_s)
    bits[6] ^= 1
    bits[7] ^= 1
    in6 = tk._unbits(bits) + mac_s
    temp = mil.aes128_encrypt(k, mil._xor(rand, opc))
    out6 = mil._xor(mil.aes128_encrypt(k, mil._xor(mil._xor(temp, mil._rot(mil._xor(in6, opc), r[0])), c[0])), opc)
    return out6[:6]


def tuak_f5ss_input(topc: bytes, k: bytes, rand: bytes, mac_s: bytes) -> list[int]:
    """TS 35.249 clause 9.2.2: INSTANCE 1,1, the MAC-S length code, 0,0, the key bit; MAC-S from IN[768], padding at IN[1024]."""
    instance = [1, 1] + tk.CODE[len(mac_s) * 8] + [0, 0, 1 if len(k) == 32 else 0]
    bits = tk._input(topc, instance, k, rand)
    m = tk._bits(mac_s)
    for i in range(768, 1024):
        bits[i] = 0
    for i in range(len(m)):
        bits[768 + i] = m[len(m) - 1 - i]
    for i in range(1024, 1029):
        bits[i] = 1
    return bits


def tuak_f5ss(k: bytes, topc: bytes, rand: bytes, mac_s: bytes, iterations: int) -> bytes:
    return tk._take(tk._permute(tuak_f5ss_input(topc, k, rand, mac_s), iterations), 815, 768)


def _rows(name: str) -> list[list[str]]:
    rows = []
    for line in (HERE / "data" / name).read_text(encoding="ascii").splitlines():
        if line.startswith("    {"):
            rows.append(re.findall(r'"([0-9a-f]*)"|\b(\d+)\b', line))
    return [[a or b for a, b in row] for row in rows]


def _self_check() -> None:
    rows = _rows("f5ss_milenage_ts35249.inc")
    assert len(rows) == 6
    for k, rand, sqn, amf, op, opc, f1s, f5s, f5ss in rows:
        k, rand, sqn, amf, op, opc = (bytes.fromhex(x) for x in (k, rand, sqn, amf, op, opc))
        assert mil.opc_from(k, op) == opc
        v = mil.milenage(k, opc, rand, sqn, amf)
        assert v["f1*"].hex() == f1s and v["f5*"].hex() == f5s
        assert milenage_f5ss(k, opc, rand, v["f1*"]).hex() == f5ss
    rows = _rows("f5ss_tuak_ts35249.inc")
    assert len(rows) == 6
    for doc_in, doc_out, iterations, f5ss in rows:
        doc_in, doc_out, iterations = bytes.fromhex(doc_in), bytes.fromhex(doc_out), int(iterations)
        # The fields the document's IN carries (each value with its bytes reversed, TS 35.231 clause 6).
        instance = doc_in[32]
        key_len = 32 if instance & 0x01 else 16
        mac_len = {0x08: 8, 0x10: 16, 0x20: 32}[instance & 0x38]
        topc, rand = doc_in[0:32][::-1], doc_in[40:56][::-1]
        k, mac_s = doc_in[64:64 + key_len][::-1], doc_in[96:96 + mac_len][::-1]
        bits = tuak_f5ss_input(topc, k, rand, mac_s)
        assert bytes(sum(bits[8 * j + i] << i for i in range(8)) for j in range(200)) == doc_in
        out = tk._permute(bits, iterations)
        assert bytes(sum(out[8 * j + i] << i for i in range(8)) for j in range(200)) == doc_out
        assert tuak_f5ss(k, topc, rand, mac_s, iterations).hex() == f5ss


def _open(auts: bytes, conceal: bytes, f1s) -> bytes | None:
    """Clause 6.3.5 step 1 and step 4: SQN_MS = Conc(SQN_MS) xor the AK, then MAC-S verified; None when it does not."""
    sqn_ms = mil._xor(auts[:6], conceal)
    return sqn_ms if f1s(sqn_ms) == auts[6:] else None


def cases() -> str:
    state = 0x3C6EF372FE94F82B

    def rnd(n: int) -> bytes:
        nonlocal state
        out = bytearray()
        for _ in range(n):
            state = (state * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
            out.append(state >> 56)
        return bytes(out)

    lines = []
    # algorithm (0 Milenage, 1 Tuak), key bits, numberOfKeccak; each with sqnOptions b1 clear and set, EF eAKA off and on.
    for algorithm, key_bits, iterations in ((0, 128, 1), (0, 128, 1), (1, 128, 1), (1, 256, 2), (1, 256, 1)):
        for ak_not_used in (0, 1):
            for eaka in (0, 1):
                k, opc, rand = rnd(key_bits // 8), rnd(16 if algorithm == 0 else 32), rnd(16)
                seq = int.from_bytes(rnd(6), "big") & ((1 << 40) - 1)
                ind = rnd(1)[0] & 0x1F
                sqn_ms = ((seq << 5) | ind).to_bytes(6, "big")
                amf = bytes([0x80, 0x00])
                if algorithm == 0:
                    v = mil.milenage(k, opc, rand, sqn_ms, amf)
                    mac_s = mil.milenage(k, opc, rand, sqn_ms, AMF_RESYNC)["f1*"]
                    f5ss = milenage_f5ss(k, opc, rand, mac_s)

                    def f1s(s: bytes) -> bytes:
                        return mil.milenage(k, opc, rand, s, AMF_RESYNC)["f1*"]
                else:
                    v = tk.tuak(k, opc, rand, sqn_ms, amf, 64, 64, 128, 128, iterations)
                    mac_s = tk.tuak(k, opc, rand, sqn_ms, AMF_RESYNC, 64, 64, 128, 128, iterations)["f1*"]
                    f5ss = tuak_f5ss(k, opc, rand, mac_s, iterations)

                    def f1s(s: bytes) -> bytes:
                        return tk.tuak(k, opc, rand, s, AMF_RESYNC, 64, 64, 128, 128, iterations)["f1*"]
                # AUTN for the number the card holds already: SQN in clear under b1 (f5 = 0, clause 6.3.2).
                conceal_autn = bytes(6) if ak_not_used else v["f5"]
                autn = mil._xor(sqn_ms, conceal_autn) + amf + v["f1"]
                conceal = f5ss if eaka else v["f5*"]
                auts = mil._xor(sqn_ms, conceal) + mac_s
                assert _open(auts, conceal, f1s) == sqn_ms
                # The other reading: SQN_MS sent in clear does not open at an AuC that follows clause 6.3.5.
                assert _open(sqn_ms + mac_s, conceal, f1s) is None
                lines.append(f"    {{ {algorithm}, {key_bits}, {iterations}, 0x{0x02 | ak_not_used:02X}u, {eaka}, " +
                             ", ".join(f'"{x.hex()}"' for x in (k, opc, rand, sqn_ms, autn, auts)) + " },")
    return (C_HEADER + "/* Made by tests/resync_reference.py: algorithm, key bits, numberOfKeccak, sqnOptions, EF eAKA b1, K, OPc or TOPc, "
            "RAND, SQN_MS, AUTN, AUTS. */\n" + "\n".join(lines) + "\n")


def main() -> int:
    _self_check()
    text = cases()
    if len(sys.argv) > 1:
        if open(sys.argv[1], encoding="utf-8").read() != text:
            print(f"{sys.argv[1]} is not what tests/resync_reference.py makes", file=sys.stderr)
            return 1
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
