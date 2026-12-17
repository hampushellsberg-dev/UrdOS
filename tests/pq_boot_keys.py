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
"""UrdOS: ports/pico2/osboot_keys_pq.h, the ML-DSA halves of the boot code's test keys.

Test keys only: ML-DSA-65 keys from the seeds tests/test_osupdate_pq.c uses (xi = "URDOS test ML-DSA key", zeroes, the
key's index in the last octet), made by tests/pq_reference.py (FIPS 204 Algorithm 6). The boot code holds the SHA-256
of each key's public key, and the root's public key whole (OSBOOT_ROOT_ML_PUBLIC, for a boot code whose
OSBOOT_ROOT_KEYS names a root). A build for a real key writes this header from the user's own keys (tools/urdos_build).

Usage: pq_boot_keys.py [<out.h>]   (default ports/pico2/osboot_keys_pq.h)
"""
from __future__ import annotations

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import pq_reference  # noqa: E402

SET = 2  # urdos/pq.h URDOS_MLDSA_65


def seed(index: int) -> bytes:
    xi = bytearray(32)
    xi[:21] = b"URDOS test ML-DSA key"
    xi[31] = index
    return bytes(xi)


def octets(data: bytes, indent: str) -> str:
    rows = [", ".join(f"0x{b:02X}u" for b in data[i:i + 16]) for i in range(0, len(data), 16)]
    return (",\n" + indent).join(rows)


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(HERE), "ports", "pico2", "osboot_keys_pq.h")
    publics = [pq_reference.mldsa_keygen(seed(i), "ML-DSA-65")[0] for i in range(2)]
    header = open(os.path.join(HERE, "..", "tests", "pq_vectors.py"), encoding="utf-8").read()
    licence = header[header.index('HEADER = """') + len('HEADER = """'):header.index('"""', header.index('HEADER = """') + 12)]
    rows = []
    for i in range(4):
        if i < 2:
            rows.append("    { " + str(SET) + "u,\n      { " + octets(hashlib.sha256(publics[i]).digest(), "        ") + " } },")
        else:
            rows.append("    { 0u, { 0u } },")
    text = (licence + "\n/*\n * UrdOS on the Pico 2: the ML-DSA halves of the boot code's test keys, written by tests/pq_boot_keys.py:\n"
            " * ML-DSA-65 (urdos/pq.h URDOS_MLDSA_65) and the SHA-256 of each public key; the root's public key whole\n"
            " * for a boot code whose OSBOOT_ROOT_KEYS names index 1. Test keys, never a manufacturer's.\n */\n"
            "#ifndef URDOS_PICO2_OSBOOT_KEYS_PQ_H\n#define URDOS_PICO2_OSBOOT_KEYS_PQ_H\n\n#include \"urdos/osupdate.h\"\n\n"
            "static const urdos_osu_pq_key OSBOOT_PQ_KEYS[URDOS_OSU_KEYS_MAX] = {\n" + "\n".join(rows) + "\n};\n"
            "#if OSBOOT_ROOT_KEYS != 0u\n"
            f"static const uint8_t OSBOOT_ROOT_ML_PUBLIC[{len(publics[1])}] = {{\n    " + octets(publics[1], "    ") + "\n};\n"
            "#define OSBOOT_ROOT_ML OSBOOT_ROOT_ML_PUBLIC\n#else\n#define OSBOOT_ROOT_ML NULL\n#endif\n\n#endif\n")
    with open(out, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"{out}: {len(publics)} keys of ML-DSA-65")
    return 0


if __name__ == "__main__":
    sys.exit(main())
