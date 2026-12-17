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

"""UrdOS: SGP.33-1 v1.2 Table 5, the applicability of its tests, held to the document.

tools/data/sgp33_v1.2_applicability.tsv is transcribed from the rendered pages 9 to 13, because the PDF's text layer has
no case number or name in 23 of its 76 rows. This tool reads the text layer (pdftotext -raw, pages 9 to 13) row by row
and holds the transcription to it: the same number of rows, in order, each with the same applicability, and the same
case number and name wherever the text layer has them; it also reads Table 4 (the options) and Table 6 (the conditions)
and holds tools/data/sgp33_v1.2_options.tsv and sgp33_v1.2_conditions.tsv to them.

With SGP.23 v1.14's document as well, tools/data/sgp23_v1.14_rows.tsv and sgp23_v1.14_conditions.tsv are held to it:
each row's case on its page, the k-th row of a case on a page to the k-th time that page names it, the last of its four
applicability columns ("V2.4 and V2.5") the row's; each condition word for word.

Usage: sgp33_spec.py check <SGP.33-1-v1.2.pdf> [<SGP.23-v1.14.pdf>]
Exit status: 0 the files are what the document gives, 1 not, 77 without pdftotext or the document.
"""
from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "tools" / "data"
SKIP = 77
# Running heads and the table's column titles, repeated on every page.
NOISE = re.compile(r"^(GSM Association|Official Document|SGP\.33-1 V1\.2 Page|Test$|case$|Name Role|V1\.2$|Test Env\.$|Internal Error)")
STATUS = re.compile(r"\b(M|NA|SGP\.23|C30\d\d)\b")


def rows(path: pathlib.Path) -> list[list[str]]:
    return [line.split("\t") for line in path.read_text(encoding="ascii").splitlines() if line and not line.startswith("#")]


def text_layer(pdf: str) -> list[str]:
    out = subprocess.run(["pdftotext", "-raw", "-f", "9", "-l", "13", pdf, "-"], capture_output=True, text=True, check=True).stdout
    return out.splitlines()


def blocks(lines: list[str]) -> list[str]:
    """Table 5's rows, each the text of its cells joined: from its first row to the end, the conditions (Table 6) set
    apart, the rows the text layer puts after them taken in their order."""
    start = next(i for i, line in enumerate(lines) if line.startswith("4.2.1.2.1"))
    out: list[str] = []
    cur: list[str] = []
    in_conditions = False
    for line in lines[start:]:
        if line.startswith("Table 5: Applicability of Tests"):
            in_conditions = True
            continue
        if line.startswith("Table 6: Conditional Items"):
            in_conditions = False
            continue
        if in_conditions or NOISE.match(line) or line == "Test Specifications":
            continue
        cur.append(line)
        joined = " ".join(cur)
        if re.search(r"(TE_eUICC|Te_eUICC)$", line) or line == "7.1" and "See section" in joined or (joined.strip() == "eUICC NA NA"):
            out.append(joined)
            cur = []
    return out


def check_table(lines: list[str]) -> list[str]:
    problems = []
    data = rows(DATA / "sgp33_v1.2_applicability.tsv")
    got = blocks(lines)
    if len(got) != len(data):
        return [f"Table 5: the text layer has {len(got)} rows, the transcription {len(data)}"]
    for n, (block, row) in enumerate(zip(got, data), 1):
        case, name, _scope, _role, status, _env = row
        flat = re.sub(r"\s+", " ", block)
        statuses = STATUS.findall(flat.replace(name, ""))
        if not statuses or statuses[0] != status:
            problems.append(f"row {n} ({case}): applicability {status}, the text layer {statuses[:1] or 'none'}")
        # A case number the text layer cuts after its fourth dot, the last digit on the next line.
        m = re.match(r"^(\d+(?:\.\d+)*\.?)\s+(\d+\b)?", flat)
        if m and m.group(1).startswith("4."):
            number = m.group(1) + (m.group(2) or "") if m.group(1).endswith(".") else m.group(1)
            if number != case:
                problems.append(f"row {n}: case {case}, the text layer {number}")
        # Where the text layer has the name, it is the whole of it: right after it come the role or the row's note on
        # its sequences (spaces and the hyphens of a cut left out on both sides).
        squeezed = re.sub(r"[\s-]", "", flat)
        if "TC_eUICC" in squeezed and not re.search(re.escape(re.sub(r"[\s-]", "", name)) + r"(eUICC|eUCC|All|Only|Test)", squeezed):
            problems.append(f"row {n}: name {name} is not the text layer's {squeezed[squeezed.index('TC_eUICC'):][:70]}")
    return problems


def check_options_and_conditions(lines: list[str]) -> list[str]:
    problems = []
    text = re.sub(r"\s+", " ", " ".join(lines))
    for mnemonic, *_ in rows(DATA / "sgp33_v1.2_options.tsv"):
        # The text layer cuts two mnemonics in the middle ("O_E_CATBUSY_EN_DIS_RE FRESH").
        if mnemonic not in text.replace("RE FRESH", "REFRESH").replace("NO REFRESH", "NOREFRESH"):
            problems.append(f"Table 4: {mnemonic} is not in the document")
    for item, condition in rows(DATA / "sgp33_v1.2_conditions.tsv"):
        if f"{item} {condition}" not in text:
            problems.append(f"Table 6: {item} is not '{condition}' in the document")
    return problems


def check_sgp23(pdf: str) -> list[str]:
    problems = []
    seen: dict[tuple[str, str], int] = {}
    for case, scope, status, page in rows(DATA / "sgp23_v1.14_rows.tsv"):
        seen[(case, page)] = seen.get((case, page), 0) + 1
        nth = seen[(case, page)]
        text = subprocess.run(["pdftotext", "-raw", "-f", page, "-l", page, pdf, "-"], capture_output=True, text=True).stdout
        flat = re.sub(r"\s+", " ", re.sub(r"\.\n(\d)", r".\1", text))
        found = [m.end() for m in re.finditer(re.escape(case) + r"(?![\d.])", flat)]
        if len(found) < nth:
            problems.append(f"SGP.23 v1.14 page {page}: case {case} is not there {nth} time(s)")
            continue
        after = flat[found[nth - 1]:][:400]
        columns = re.findall(r"(?<![\w/])(M|N/A|C\d{3})(?![\w/])", after.split("eUICC", 1)[-1])[:4]
        if len(columns) != 4 or columns[3] != status:
            problems.append(f"SGP.23 v1.14 page {page}: case {case} ({scope}) has {columns}, the row {status}")
    text = re.sub(r"\s+", " ", subprocess.run(["pdftotext", "-raw", "-f", "30", "-l", "33", pdf, "-"], capture_output=True, text=True).stdout)
    for item, condition in rows(DATA / "sgp23_v1.14_conditions.tsv"):
        if f"{item} {condition}" not in text:
            problems.append(f"SGP.23 v1.14: {item} is not '{condition}'")
    return problems


def main() -> int:
    if len(sys.argv) not in (3, 4) or sys.argv[1] != "check":
        print(__doc__)
        return 2
    pdf = sys.argv[2]
    if shutil.which("pdftotext") is None or not pathlib.Path(pdf).exists():
        print("skipped: the SGP.33-1 v1.2 document or pdftotext is not there")
        return SKIP
    lines = text_layer(pdf)
    problems = check_table(lines) + check_options_and_conditions(lines)
    if len(sys.argv) == 4 and pathlib.Path(sys.argv[3]).exists():
        problems += check_sgp23(sys.argv[3])
    for problem in problems:
        print("FAILED", problem)
    if not problems:
        print(f"SGP.33-1 v1.2 Tables 4 to 6: {len(rows(DATA / 'sgp33_v1.2_applicability.tsv'))} rows, "
              f"{len(rows(DATA / 'sgp33_v1.2_options.tsv'))} options, {len(rows(DATA / 'sgp33_v1.2_conditions.tsv'))} conditions, as the document has them")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
