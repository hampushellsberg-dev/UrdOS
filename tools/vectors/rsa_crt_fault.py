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

"""UrdOS vectors: one bit of a CRT component flipped so that the components still make a whole key.

For each RSA key in CRT form the tests hold the card to (tests/vectors/sd_keys.inc: the security domains' keys of 1024 and
2048 bits; tests/vectors/usat_plugins.inc: the USAT plug-ins' keys A and B), this script finds, by Python's own integers
(pow with a negative exponent, math.gcd: no code shared with the card or its crypto library):
  - a bit of d mod (q - 1), and one of d mod (p - 1), whose flip keeps the component inside its range (0, p - 1) and keeps
    the components a whole key: both inverses exist and agree modulo gcd(p - 1, q - 1), so that one exponent e' joins
    them (the Chinese remainder theorem modulo lcm(p - 1, q - 1)); e' is printed with its length in bits, which is over
    256 (FIPS 186-5 Appendix A.1.1, criterion 1(b): e < 2^256). Such a key is refused by the exponent's length alone, so a
    card that refuses it reaches that check (the fault row that removes it fails the test);
  - a bit of d mod (q - 1) whose flip makes no key at all (no inverse, or two that disagree): the contrast, refused before.
The search starts at octet 5 of the component (as tests/rsa_crt_fault.h does) and goes bit by bit, so the file is the same on every run.
Where no single flip keeps a whole key (key B: gcd(p - 1, q - 1) large), the changed component is that of e' = e + k (p - 1)
(or (q - 1)) for the least k that has an inverse: the same defect, a change of many bits.

Usage: rsa_crt_fault.py [--out FILE]    (default: stdout); run from anywhere, it reads the two kept vector files.
"""
from __future__ import annotations

import argparse
import math
import pathlib
import re
import sys

sys.path.append(str(pathlib.Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
VECTORS = ROOT / "tests" / "vectors"


def sd_key(text: str, bits: int) -> tuple[int, int, int, int, int, int]:
    def get(name: str) -> int:
        m = re.search(rf'#define V_RSA{bits}_{name} "([0-9A-F]+)"', text)
        if m is None:
            raise SystemExit(f"V_RSA{bits}_{name} not in sd_keys.inc")
        return int(m.group(1), 16)
    return get("P"), get("Q"), get("PQ"), get("DP1"), get("DQ1"), bits // 16


def plugin_key(text: str, name: str) -> tuple[int, int, int, int, int, int]:
    m = re.search(rf"static const uint8_t {name}\[(\d+)\] = \{{(.*?)\}};", text, re.S)
    if m is None:
        raise SystemExit(f"{name} not in usat_plugins.inc")
    octets = bytes(int(x, 16) for x in re.findall(r"0x([0-9A-Fa-f]{2})", m.group(2)))
    half = int(m.group(1)) // 5
    if len(octets) != 5 * half:
        raise SystemExit(f"{name}: {len(octets)} octets")
    parts = [int.from_bytes(octets[i * half:(i + 1) * half], "big") for i in range(5)]
    return parts[0], parts[1], parts[2], parts[3], parts[4], half


def exponent(p: int, q: int, dp: int, dq: int) -> int | None:
    """The least positive e with e dp = 1 mod (p - 1) and e dq = 1 mod (q - 1), or None when there is none."""
    m1, m2 = p - 1, q - 1
    try:
        ep = pow(dp, -1, m1)
        eq = pow(dq, -1, m2)
    except ValueError:
        return None
    g = math.gcd(m1, m2)
    if (eq - ep) % g != 0:
        return None
    lcm = m1 // g * m2
    k = ((eq - ep) // g) * pow(m1 // g, -1, m2 // g) % (m2 // g)
    e = (ep + m1 * k) % lcm
    assert e * dp % m1 == 1 and e * dq % m2 == 1
    return e


def flips(value: int, half: int):
    for at in range(5, half):
        for bit in range(8):
            yield value ^ (1 << (8 * (half - 1 - at) + bit))


def constructed(p: int, q: int, e: int, comp: str) -> int:
    """A component of another whole key: e' = e + k (p - 1) (or (q - 1)), the first k whose inverse exists."""
    m_kept, m_changed = (p - 1, q - 1) if comp == "DQ" else (q - 1, p - 1)
    for k in range(1, 1000):
        e2 = e + k * m_kept
        if math.gcd(e2, m_changed) == 1:
            return pow(e2, -1, m_changed)
    raise SystemExit("no constructed component")


def array(name: str, value: int, half: int) -> list[str]:
    octets = value.to_bytes(half, "big")
    rows = [", ".join(f"0x{b:02X}u" for b in octets[i:i + 16]) for i in range(0, half, 16)]
    return [f"static const uint8_t {name}[{half}] = {{"] + [f"    {r}," for r in rows] + ["};"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    args = ap.parse_args()
    sd = (VECTORS / "sd_keys.inc").read_text()
    ui = (VECTORS / "usat_plugins.inc").read_text()
    keys = [("SD1024", sd_key(sd, 1024)), ("SD2048", sd_key(sd, 2048)), ("UI_A", plugin_key(ui, "vec_a_crt")),
            ("UI_B", plugin_key(ui, "vec_b_crt"))]
    lines = [C_HEADER.rstrip("\n"),
             "/* Generated by tools/vectors/rsa_crt_fault.py from sd_keys.inc and usat_plugins.inc: do not edit. */",
             "/*",
             " * RSA_FAULT_<KEY>_<COMPONENT>: the component changed so that the five still make a whole key; _EBITS the length of",
             " * its exponent e' in bits; _FLIP 1 when one bit of the kept component was flipped (from its octet 5 on), 0 when no",
             " * such flip keeps a whole key (gcd(p - 1, q - 1) too large) and the component is that of e' = e + k (p - 1) (or q - 1).",
             " * RSA_FAULT_<KEY>_NOKEY: d mod (q - 1) with one bit flipped so that the five make no key (no inverse, or two that",
             " * disagree modulo gcd(p - 1, q - 1)).",
             " */"]
    for name, (p, q, pq, dp, dq, half) in keys:
        assert pq * q % p == 1
        e = exponent(p, q, dp, dq)
        if e is None or e.bit_length() > 256:
            raise SystemExit(f"{name}: the kept key itself is not whole")
        lines.append(f"#define RSA_FAULT_{name}_E {e}u")
        for comp, value, bound in (("DQ", dq, q - 1), ("DP", dp, p - 1)):
            changed = None
            flip = 1
            for flipped in flips(value, half):
                if 0 < flipped < bound and exponent(p, q, flipped if comp == "DP" else dp, flipped if comp == "DQ" else dq) is not None:
                    changed = flipped
                    break
            if changed is None:
                changed = constructed(p, q, e, comp)
                flip = 0
            e2 = exponent(p, q, changed if comp == "DP" else dp, changed if comp == "DQ" else dq)
            assert e2 is not None and 0 < changed < bound and changed != value
            if e2.bit_length() <= 256:
                raise SystemExit(f"{name} {comp}: a changed component with a short exponent ({e2.bit_length()} bits)")
            lines.append(f"#define RSA_FAULT_{name}_{comp}_EBITS {e2.bit_length()}u")
            lines.append(f"#define RSA_FAULT_{name}_{comp}_FLIP {flip}u")
            lines += array(f"RSA_FAULT_{name}_{comp}", changed, half)
        for flipped in flips(dq, half):
            if 0 < flipped < q - 1 and exponent(p, q, dp, flipped) is None:
                lines += array(f"RSA_FAULT_{name}_NOKEY", flipped, half)
                break
        else:
            raise SystemExit(f"{name}: every flip keeps a key")
    text = "\n".join(lines) + "\n"
    if args.out:
        pathlib.Path(args.out).write_text(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
