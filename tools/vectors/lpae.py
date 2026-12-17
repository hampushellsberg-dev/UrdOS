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

"""UrdOS: the vectors of tests/test_lpae.c (tests/vectors/lpae.inc), written by a second implementation.

asn1tools on pySim's SGP.22 module with SGP.32 v1.3's, loaded as tools/vectors/eim_codec.py loads them, each value
encoded and decoded again (eim_codec.Reference). What is written: LpaeActivationRequest (SGP.22 v2.7 clause 5.7.1, 'BF42')
with each set of lpaeOption's named bits, IpaeActivationRequest (SGP.32 v1.3 clause 3.8.4, the same tag), and
LpaeActivationResponse for both named numbers; ISDRProprietaryApplicationTemplate with and without lpaeSupport.

Usage:
    lpae.py <pySim's esim/asn1/rsp folder> <SGP.32-v1.3.asn1> [tests/vectors/lpae.inc]
    lpae.py --check <the two inputs> tests/vectors/lpae.inc     (exit 1 when the file is not what is written)
"""

from __future__ import annotations

import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import eim_codec  # noqa: E402

OPTIONS = [("NONE", b"", 0), ("CAT", b"\x80", 1), ("SCWS", b"\x40", 2), ("BOTH", b"\xc0", 2)]


def build(pysim_rsp: pathlib.Path, sgp32: pathlib.Path) -> str:
    spec, parsed = eim_codec.load(pysim_rsp, sgp32)
    ref = eim_codec.Reference(spec)
    hexs = eim_codec.hexs
    lines = [
        C_HEADER + "/*",
        " * UrdOS tests: the vectors of tests/test_lpae.c. Written by tools/vectors/lpae.py; not edited by hand.",
        " *",
        " * The octets are asn1tools' own, from pySim's SGP.22 module and the ASN.1 module of GSMA SGP.32 v1.3, each value",
        " * decoded again and compared with what went in.",
        " */",
        "",
        "typedef struct { const char *name; unsigned mask; const char *hex; } vec_lpae;",
        "static const vec_lpae VEC_LPAE_REQUESTS[] = {",
    ]
    masks = {"NONE": 0, "CAT": 1, "SCWS": 2, "BOTH": 3}
    for name, octets, bits in OPTIONS:
        lines.append(f'    {{ "{name}", {masks[name]}u, {hexs(ref.encode("LpaeActivationRequest", {"lpaeOption": (octets, bits)}))} }},')
    lines += ["};", f"static const unsigned VEC_LPAE_REQUESTS_COUNT = {len(OPTIONS)}u;", ""]
    lines.append(f'static const char VEC_IPAE_REQUEST[] = {hexs(ref.encode("IpaeActivationRequest", {"ipaeOption": (b"\x80", 1)}))};')
    results = parsed["RSPDefinitions"]["types"]["LpaeActivationResponse"]["members"][0]["named-numbers"]
    lines.append("typedef struct { const char *name; unsigned value; const char *hex; } vec_lpae_answer;")
    lines.append("static const vec_lpae_answer VEC_LPAE_ANSWERS[] = {")
    for name, value in results.items():
        lines.append(f'    {{ "{name}", {int(value)}u, {hexs(ref.encode("LpaeActivationResponse", {"lpaeActivationResult": int(value)}))} }},')
    lines += ["};", f"static const unsigned VEC_LPAE_ANSWERS_COUNT = {len(results)}u;", ""]
    template = ref.encode("ISDRProprietaryApplicationTemplate", {"svn": b"\x02\x07\x00"})
    with_cat = ref.encode("ISDRProprietaryApplicationTemplate", {"svn": b"\x02\x07\x00", "lpaeSupport": (b"\x80", 1)})
    lines.append(f"static const char VEC_E0_PLAIN[] = {hexs(template)};")
    lines.append(f"static const char VEC_E0_CAT[] = {hexs(with_cat)};")
    lines.append("")
    lines.append(f"/* {ref.count} values encoded and read back. */")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    check = len(argv) == 5 and argv[1] == "--check"
    args = argv[2:] if check else argv[1:]
    if len(args) not in (2, 3) or (check and len(args) != 3):
        print(__doc__)
        return 2
    text = build(pathlib.Path(args[0]), pathlib.Path(args[1]))
    if check:
        if pathlib.Path(args[2]).read_text(encoding="utf-8") != text:
            print(f"{args[2]} is not what tools/vectors/lpae.py writes")
            return 1
        return 0
    if len(args) == 3:
        pathlib.Path(args[2]).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
