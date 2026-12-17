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

"""UrdOS vectors: the health tests' cutoffs of NIST SP 800-90B (January 2018), for tests/test_entropy.c.

Reads Table 2 of clause 4.4.2 and the two worked examples of clause 4.4.1 from the library's converted pages, and
computes a grid of cutoffs by a second implementation that shares no code with core/src/entropy.c: the binomial tail
summed term by term from the top in decimal arithmetic of 80 digits (math.comb for the coefficients, 2^-H to the same
precision), and the Repetition Count cutoff in integers. Before it writes anything it holds its own implementation to every row it read from the document.
Writes tests/data/entropy_cutoffs.inc. Usage: entropy_cutoffs.py [library root] [output]
"""
from __future__ import annotations

import math
import os
import pathlib
import re
import sys
from decimal import Decimal, getcontext

sys.path.append(str(pathlib.Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402

LIBRARY = pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY") / "NIST.SP.800-90B"
getcontext().prec = 80


def p_of(h_milli: int) -> Decimal:
    """2^(-H) for H in thousandths of a bit, to 80 significant digits."""
    return Decimal(2) ** (-Decimal(h_milli) / Decimal(1000))


def apt_cutoff(window: int, h_milli: int, alpha_log2: int) -> int:
    """Clause 4.4.2, footnote 10: 1 + CRITBINOM(W, 2^-H, 1 - alpha): the least C with Pr(B >= C) <= alpha."""
    p = p_of(h_milli)
    q = 1 - p
    alpha = Decimal(1) / Decimal(2 ** alpha_log2)
    tail = Decimal(0)
    for c in range(window, -1, -1):
        tail += Decimal(math.comb(window, c)) * p ** c * q ** (window - c)
        if tail > alpha:
            return c + 1
    return 0


def rct_cutoff(h_milli: int, alpha_log2: int) -> int:
    """Clause 4.4.1: C = 1 + ceil(-log2(alpha) / H), in integers."""
    return 1 + -(-alpha_log2 * 1000 // h_milli)


def read_table_2(root: pathlib.Path) -> list[tuple[int, int, int]]:
    text = next((root / "tables").glob("table-004-page-035-*.md")).read_text(encoding="utf-8")
    rows = []
    for line in text.splitlines():
        m = re.fullmatch(r"\s*([0-9.]+)\s+([0-9]+)\s+([0-9.]+)\s+([0-9]+)\s*", line)
        if m:
            rows.append((1024, round(float(m.group(1)) * 1000), int(m.group(2))))
            rows.append((512, round(float(m.group(3)) * 1000), int(m.group(4))))
    rows.sort(key=lambda r: (-r[0], r[1]))
    if len(rows) != 10:
        raise SystemExit(f"Table 2: {len(rows)} rows read, 10 expected")
    return rows


def read_examples(root: pathlib.Path) -> list[tuple[int, int, int]]:
    text = re.sub(r"\s+", " ", (root / "pages" / "page-034.md").read_text(encoding="utf-8"))
    first = re.search(r"for α = 2−20, an entropy source with H = ([0-9.]+) bits per sample would have a repetition count "
                      r"test cutoff value of 1\+\W?20/[0-9.]+\W? = ([0-9]+)", text)
    second = re.search(r"evaluated at (eight) bits of min-entropy per sample has a cutoff value of (six) repetitions to "
                       r"ensure a false-positive rate of approximately once per 10 ?(12) samples", text)
    if not first or not second:
        raise SystemExit("clause 4.4.1: the examples were not found on page 34")
    words = {"eight": 8, "six": 6}
    # "approximately once per 10^12 samples" (the converted page prints the power as "1012"): 2^-40 is 9.1e-13.
    if round(int(second.group(3)) / math.log10(2)) != 40:
        raise SystemExit("clause 4.4.1: 10^12 is not 2^40 to the nearest power")
    return [(round(float(first.group(1)) * 1000), 20, int(first.group(2))), (words[second.group(1)] * 1000, 40, words[second.group(2)])]


def main() -> int:
    root = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else LIBRARY
    out = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else pathlib.Path(__file__).resolve().parents[2] / "tests/data/entropy_cutoffs.inc"
    table = read_table_2(root)
    examples = read_examples(root)
    for window, h, c in table:
        if apt_cutoff(window, h, 20) != c:
            raise SystemExit(f"Table 2 row W={window} H={h / 1000}: {apt_cutoff(window, h, 20)} computed, {c} printed")
    for h, a, c in examples:
        if rct_cutoff(h, a) != c:
            raise SystemExit(f"clause 4.4.1 example H={h / 1000}: {rct_cutoff(h, a)} computed, {c} printed")
    lines = [C_HEADER + "/* Written by tools/vectors/entropy_cutoffs.py; do not edit. NIST SP 800-90B (January 2018) clauses 4.4.1 and 4.4.2. */"]
    lines.append("#define ENTROPY_TABLE_2_READ \\")
    lines += [f"    X({w}u, {h}u, {c}u) \\" for w, h, c in table]
    lines.append("")
    lines.append("#define ENTROPY_RCT_EXAMPLES_READ \\")
    lines += [f"    X({h}u, {a}u, {c}u) \\" for h, a, c in examples]
    lines.append("")
    # The grid: the claims the ports make, the shares of alpha the tests take, and a spread of entropies.
    lines.append("/* window, H in thousandths of a bit, alpha_log2, the Adaptive Proportion cutoff, the Repetition Count cutoff */")
    lines.append("#define ENTROPY_GRID \\")
    count = 0
    for window in (1024, 512):
        for h in (50, 100, 137, 250, 500, 999, 1000, 1001, 1500, 2000, 3333, 4000, 6000, 7000, 7500, 8000):
            if window == 1024 and h > 1000:
                continue
            for a in (20, 21, 30, 40, 41, 43, 44):
                lines.append(f"    X({window}u, {h}u, {a}u, {apt_cutoff(window, h, a)}u, {rct_cutoff(h, a)}u) \\")
                count += 1
    lines.append("")
    lines.append(f"#define ENTROPY_GRID_ROWS {count}u")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{out}: Table 2 ({len(table)} rows) and clause 4.4.1 ({len(examples)} examples) read and held; {count} grid rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
