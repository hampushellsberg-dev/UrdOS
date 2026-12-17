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

"""UrdOS: the vectors of tests/test_mep.c (tests/vectors/mep.inc), written by a second implementation: asn1tools on pySim's
SGP.22 v3 module (pySim/esim/asn1/rsp_v3/rsp.asn, with the PKIX modules of its rsp folder and the PEDefinitions of its saip folder), each value encoded and decoded
again and compared with what went in. What is written: EnableProfileRequest of SGP.22 v3.1 clause 5.7.16 with and without
targetEsimPort, and the v2 form of the same request from pySim's v2 module.

Usage:
    mep.py <pySim's esim/asn1 folder> [tests/vectors/mep.inc]
    mep.py --check <pySim's esim/asn1 folder> tests/vectors/mep.inc     (exit 1 when the file is not what is written)
"""

from __future__ import annotations

import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

ICCID_2 = bytes.fromhex("988802214365870931F1")


def compiled(asn1: pathlib.Path, version: str):
    import asn1tools

    files = [asn1 / version / "rsp.asn", asn1 / "rsp" / "PKIX1Explicit88.asn", asn1 / "rsp" / "PKIX1Implicit88.asn"]
    if version == "rsp_v3":
        # UICCCapability comes from the profile package's PEDefinitions (the v3 module's IMPORTS).
        files += sorted((asn1 / "saip").glob("*.asn"))
    return asn1tools.compile_files([str(f) for f in files], "der")


def round_trip(spec, name: str, value: dict) -> bytes:
    octets = spec.encode(name, value)
    if spec.decode(name, octets) != value:
        sys.exit(f"{name}: {value} does not read back")
    return octets


def build(asn1: pathlib.Path) -> str:
    v3 = compiled(asn1, "rsp_v3")
    v2 = compiled(asn1, "rsp")
    rows = []
    for name, spec, port in (("V3_PORT_1", v3, 1), ("V3_PORT_254", v3, 254), ("V3_NO_PORT", v3, None), ("V2", v2, None)):
        value = {"profileIdentifier": ("iccid", ICCID_2), "refreshFlag": False}
        if port is not None:
            value["targetEsimPort"] = port
        rows.append((name, 0xFF if port is None else port, round_trip(spec, "EnableProfileRequest", value)))
    lines = [
        C_HEADER + "/* UrdOS tests: the vectors of tests/test_mep.c. Written by tools/vectors/mep.py from pySim's SGP.22 modules; not edited by hand. */",
        "",
        "typedef struct { const char *name; unsigned port; const char *hex; } vec_enable;",
        "static const vec_enable VEC_ENABLE_REQUESTS[] = {",
    ]
    lines += [f'    {{ "{n}", {p}u, "{o.hex().upper()}" }},' for n, p, o in rows]
    lines += ["};", f"static const unsigned VEC_ENABLE_REQUESTS_COUNT = {len(rows)}u;", ""]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    check = len(argv) == 4 and argv[1] == "--check"
    args = argv[2:] if check else argv[1:]
    if len(args) not in (1, 2):
        print(__doc__)
        return 2
    text = build(pathlib.Path(args[0]))
    if check:
        return 0 if pathlib.Path(args[1]).read_text(encoding="utf-8") == text else 1
    if len(args) == 2:
        pathlib.Path(args[1]).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
