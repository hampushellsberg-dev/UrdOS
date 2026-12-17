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

"""UrdOS tests: NIST's ACVP vectors for FIPS 203 and FIPS 204, read from the files by script into tests/data/*.inc.

  pq_vectors.py [<json-files folder>]

Writes tests/data/mldsa_acvp.inc and tests/data/mlkem_acvp.inc from NIST's ACVP-Server gen-val/json-files
(internalProjection.json of each folder; by default the folder URDOS_PQ_VECTORS names), and
tests/data/pq_shake.inc, a few SHAKE and SHA-3 answers of Python's hashlib (an outside implementation of FIPS
202). A subset, to keep the tree small: ML-DSA sigVer, every case of the external pure groups (45, the three
sets: the interface the OS image uses); ML-DSA keyGen and deterministic external pure sigGen, the first three
cases of each set (for the test signer, tests/mldsa_sign.c); ML-KEM encapsulation, every case (75), and
encapsulationKeyCheck, every case (30). The rest of the files (decapsulation, pre-hash and external-mu groups)
are no function of the card's and are held to the second implementation alone (tests/test_pq_reference.py).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = os.environ.get("URDOS_PQ_VECTORS") or "/nonexistent/URDOS_PQ_VECTORS"
SETS_DSA = {"ML-DSA-44": "URDOS_MLDSA_44", "ML-DSA-65": "URDOS_MLDSA_65", "ML-DSA-87": "URDOS_MLDSA_87"}
SETS_KEM = {"ML-KEM-512": "URDOS_MLKEM_512", "ML-KEM-768": "URDOS_MLKEM_768", "ML-KEM-1024": "URDOS_MLKEM_1024"}
HEADER = """/* SPDX-License-Identifier: GPL-3.0-or-later
 * -----------------------------------------------------------------------------
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */
"""
SOURCE = ("NIST ACVP-Server gen-val/json-files, snapshot of 2026-12-01 (release v1.1.0.44, commit c719d09b), "
          "internalProjection.json")


def groups(folder: str, name: str):
    with open(os.path.join(folder, name, "internalProjection.json"), encoding="ascii") as f:
        return json.load(f)["testGroups"]


def lit(hexstr: str) -> str:
    """A hexadecimal string as C string literals of at most 100 digits a line."""
    hexstr = hexstr.lower()
    if not hexstr:
        return '""'
    return "\n        ".join(f'"{hexstr[i:i + 100]}"' for i in range(0, len(hexstr), 100))


ARRAYS: list[str] = []


def field(name: str, hexstr: str) -> str:
    """A field as a named array of pieces of at most 4,000 digits (C99's 4,095 octets a string), NULL at its end."""
    pieces = [hexstr[i:i + 4000] for i in range(0, len(hexstr), 4000)] or [""]
    ARRAYS.append(f"static const char *const {name}[] = {{\n        " + ",\n        ".join(lit(p) for p in pieces)
                  + ",\n        NULL };")
    return name


def table(macro: str, comment: str, prefix: str, rows: list[tuple[list[str], list[tuple[str, str]]]]) -> list[str]:
    """An X-macro of rows: each row its plain arguments, then its hexadecimal fields as named arrays of pieces."""
    out = [f"/* {comment} */", f"#define {macro}(X) \\"]
    lines = []
    for plain, fields in rows:
        tc = plain[1].rstrip("u")
        names = [field(f"V_{prefix}{tc}_{name}", value) for name, value in fields]
        lines.append(f"    X({', '.join(plain + names)})")
    out.append(" \\\n".join(lines))
    out.append("")
    return out


def write(name: str, source: str, parts: list[list[str]]) -> None:
    body = [f"/* Made by tests/pq_vectors.py from {source}. Read from the files by script. */"] + ARRAYS
    for part in parts:
        body += part
    with open(os.path.join(HERE, "data", name), "w", encoding="utf-8") as f:
        f.write(HEADER + "\n" + "\n".join(body) + "\n")
    ARRAYS.clear()


def main() -> int:
    folder = sys.argv[1] if len(sys.argv) > 1 else DEFAULT
    sigver, keygen, siggen = [], [], []
    for g in groups(folder, "ML-DSA-sigVer-FIPS204"):
        if g["signatureInterface"] == "external" and g["preHash"] == "pure":
            for t in g["tests"]:
                sigver.append(([SETS_DSA[g["parameterSet"]], f"{t['tcId']}u", "true" if t["testPassed"] else "false"],
                               [("PK", t["pk"]), ("MSG", t["message"]), ("CTX", t["context"]), ("SIG", t["signature"])]))
    for g in groups(folder, "ML-DSA-keyGen-FIPS204"):
        for t in g["tests"][:3]:
            keygen.append(([SETS_DSA[g["parameterSet"]], f"{t['tcId']}u"], [("SEED", t["seed"]), ("PK", t["pk"]), ("SK", t["sk"])]))
    for g in groups(folder, "ML-DSA-sigGen-FIPS204"):
        if g["deterministic"] and g["signatureInterface"] == "external" and g["preHash"] == "pure":
            for t in g["tests"][:3]:
                siggen.append(([SETS_DSA[g["parameterSet"]], f"{t['tcId']}u"],
                               [("SK", t["sk"]), ("MSG", t["message"]), ("CTX", t["context"]), ("SIG", t["signature"])]))
    parts = [table("MLDSA_SIGVER_VECTORS", "ML-DSA sigVer, external pure: set, tcId, passed, pk, message, context, signature.",
                   "DSV", sigver),
             table("MLDSA_KEYGEN_VECTORS", "ML-DSA keyGen, the first three of each set: set, tcId, seed, pk, sk.", "DKG", keygen),
             table("MLDSA_SIGGEN_VECTORS", "ML-DSA sigGen, deterministic, external pure, the first three of each set: set, tcId, "
                   "sk, message, context, signature.", "DSG", siggen)]
    write("mldsa_acvp.inc", SOURCE, parts)
    encaps, keys = [], []
    for g in groups(folder, "ML-KEM-encapDecap-FIPS203"):
        for t in g["tests"]:
            if g["function"] == "encapsulation":
                encaps.append(([SETS_KEM[g["parameterSet"]], f"{t['tcId']}u"],
                               [("EK", t["ek"]), ("M", t["m"]), ("C", t["c"]), ("K", t["k"])]))
            elif g["function"] == "encapsulationKeyCheck":
                keys.append(([SETS_KEM[g["parameterSet"]], f"{t['tcId']}u", "true" if t["testPassed"] else "false"],
                             [("EK", t["ek"])]))
    write("mlkem_acvp.inc", SOURCE,
          [table("MLKEM_ENCAPS_VECTORS", "ML-KEM encapsulation: set, tcId, ek, m, c, k.", "KEN", encaps),
           table("MLKEM_EK_CHECK_VECTORS", "ML-KEM encapsulationKeyCheck (FIPS 203 clause 7.2): set, tcId, passed, ek.", "KEC", keys)])
    rows = []
    for n in (0, 1, 135, 136, 137, 167, 168, 169, 300):
        data = bytes((i * 7 + n) & 0xFF for i in range(n))
        for kind, fn in ((0, lambda d: hashlib.shake_128(d).digest(200)), (1, lambda d: hashlib.shake_256(d).digest(300)),
                         (2, lambda d: hashlib.sha3_256(d).digest()), (3, lambda d: hashlib.sha3_512(d).digest())):
            rows.append(([f"{kind}u", f"{len(rows)}u"], [("IN", data.hex()), ("OUT", fn(data).hex())]))
    write("pq_shake.inc", "Python's hashlib (FIPS 202) on inputs of its own choosing",
          [table("PQ_SHAKE_VECTORS", "kind (0 SHAKE128, 1 SHAKE256, 2 SHA3-256, 3 SHA3-512), row, input, output.", "SH", rows)])
    return 0


if __name__ == "__main__":
    sys.exit(main())
