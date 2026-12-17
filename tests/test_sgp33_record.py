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

"""UrdOS test: every sequence of the SGP.33-1 v1.2 cases on the card, held to its recorded outcome.

The cases are the functions of tests/test_sgp33_cases.py, test_sgp33_auth.py, test_sgp33_isdr.py,
test_sgp33_download.py, test_sgp33_notify.py, test_sgp33_esep.py, test_sgp33_eimconf.py, test_sgp33_g75.py and
test_sgp33_rerun294.py (their CASES), each run on
a fresh copy of the card's image as their own runners do. A sequence's
outcome is HELD (no problem), NOT APPLICABLE (every problem says "not applicable: "), WAITING (every problem says
"WAITING: ", what the card or the image cannot give yet) or FAILED. tests/conformance/sgp33_v1.2_sequences.tsv records
each one, with a note where an outcome other than HELD was decided (a recorded deviation, a sequence a later version of
SGP.23 voids): a sequence whose outcome differs from its record fails the test, in either direction, until the record is
written again (--write, which keeps the notes) and read. A Table 5 row is transcribed only when all its sequences are
HELD or NOT APPLICABLE (tests/test_sgp33_table.py reads this record).

Usage: test_sgp33_record.py <urdos-mkimage> <urdos-host> <work dir> [--write]
Skipped (77) where the SGP.26 certificates or pySim are not on the machine.
"""
from __future__ import annotations

import csv
import importlib
import pathlib
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
SKIP = 77
RECORD = HERE / "conformance" / "sgp33_v1.2_sequences.tsv"
MODULES = ("test_sgp33_cases", "test_sgp33_auth", "test_sgp33_isdr", "test_sgp33_download", "test_sgp33_notify", "test_sgp33_esep",
           "test_sgp33_eimconf", "test_sgp33_g75", "test_sgp33_rerun294")
OUTCOMES = ("HELD", "NOT APPLICABLE", "WAITING", "FAILED")
# The sequences SGP.33-1 v1.2 lists for a transcribed row and leaves without a test: VOID or "This test
# sequence is FFS". They are recorded NOT APPLICABLE with the document's word, so that a row's record holds
# every sequence its pages name (read against SGP.33-1's case sections by a script outside the tree).
DOCUMENT_ONLY = {
    ("test_sgp33_download", "4.2.5.2.1", "#06"): "SGP.33-1 v1.2 page 30: Test Sequence #06 VOID",
    ("test_sgp33_auth", "4.2.19.2.1", "#01"): "SGP.33-1 v1.2 page 58: Test Sequence #01 Nominal: VOID",
    ("test_sgp33_auth", "4.2.19.2.1", "#02"): "SGP.33-1 v1.2 page 58: Test Sequence #02 Nominal: VOID",
    ("test_sgp33_auth", "4.2.19.2.1", "#03"): "SGP.33-1 v1.2 page 58: Test Sequence #03 Nominal: VOID",
    ("test_sgp33_auth", "4.2.19.2.2", "#01"): "SGP.33-1 v1.2 page 58: Test Sequence #01 Nominal: VOID",
    ("test_sgp33_auth", "4.2.19.2.2", "#02"): "SGP.33-1 v1.2 page 58: Test Sequence #02 Nominal: VOID",
    ("test_sgp33_auth", "4.2.19.2.2", "#03"): "SGP.33-1 v1.2 page 58: Test Sequence #03 Nominal: VOID",
    ("test_sgp33_isdr", "4.2.20.2.1", "#04"): "SGP.33-1 v1.2 page 62: Test Sequence #04 Nominal: EIM Reset, 'This test sequence is FFS'",
    ("test_sgp33_isdr", "4.2.20.2.1", "#05"): "SGP.33-1 v1.2 page 62: Test Sequence #05 Nominal: Immediate Enable Reset, 'This test sequence is FFS'",
    ("test_sgp33_isdr", "4.2.20.2.2.2", "#03"): "SGP.33-1 v1.2 page 63: Test Sequence #03 Error: EIM Reset, 'This test sequence is FFS'",
    ("test_sgp33_isdr", "4.2.20.2.2.2", "#04"): "SGP.33-1 v1.2 page 63: Test Sequence #04 Error: EIM Reset not supported, 'This test sequence is FFS'",
    ("test_sgp33_isdr", "4.2.20.2.2.2", "#05"): "SGP.33-1 v1.2 page 63: Test Sequence #05 Error: Immediate Enable Reset, 'This test sequence is FFS'",
    ("test_sgp33_isdr", "4.2.23.2.1", "#07"): "SGP.33-1 v1.2 page 67: Test Sequence #07 Nominal: VOID",
}


def outcome(problems: list[str]) -> str:
    if not problems:
        return "HELD"
    if all(p.startswith("not applicable: ") for p in problems):
        return "NOT APPLICABLE"
    if all(p.startswith("WAITING: ") for p in problems):
        return "WAITING"
    return "FAILED"


def clause_of(case_name: str) -> str:
    """case_4_2_5_2_1 is Table 5's 4.2.5.2.1."""
    return case_name[len("case_"):].replace("_", ".")


def read_record() -> dict[tuple[str, str, str], tuple[str, str]]:
    if not RECORD.exists():
        return {}
    with RECORD.open(newline="") as handle:
        rows = [r for r in csv.reader(handle, delimiter="\t") if r and not r[0].startswith("#")]
    return {(r[0], r[1], r[2]): (r[3], r[4] if len(r) > 4 else "") for r in rows}


def main() -> int:
    args = sys.argv[1:]
    if len(args) not in (3, 4) or (len(args) == 4 and args[3] != "--write"):
        print(__doc__)
        return 2
    mkimage, host, work = args[0], args[1], pathlib.Path(args[2]).resolve()
    write = len(args) == 4
    try:
        import pySim.esim.rsp  # noqa: F401
        import sgp33_lib

        flash, identity = sgp33_lib.card_image(mkimage, work)
        modules = [importlib.import_module(name) for name in MODULES]
        # What the modules' own runners make ready first: the SGP.32 v1.3 module (test_sgp33_isdr.sgp32) and the icons.
        modules[2].sgp32()
        modules[3].dl.icon("profile_O1.png")
        modules[3].dl.icon("ICON_JPG.jpg")
        modules[3].dl.icon("profile_O2.png")
    except (ImportError, sgp33_lib.Unavailable) as error:
        print(f"skipped: the SGP.33-1 record: {error}")
        return SKIP
    except Exception as error:  # noqa: BLE001  (test_sgp33_isdr.Unavailable: the SGP.32 module is not in the library)
        if type(error).__name__ != "Unavailable":
            raise
        print(f"skipped: the SGP.33-1 record: {error}")
        return SKIP
    record = read_record()
    seen: dict[tuple[str, str, str], tuple[str, str]] = {}
    drift = []
    for module in modules:
        for case in module.CASES:
            copy = work / f"record-{case.__name__}.flash"
            shutil.copy(flash, copy)
            ipad = sgp33_lib.Ipad(host, copy)
            try:
                results = case(ipad, identity)
            except Exception as error:  # noqa: BLE001  (a test fault or a card answer nothing reads: the case's sequences fail)
                results = {"(the case)": [f"{type(error).__name__}: {error}"]}
            finally:
                ipad.close()
            for sequence, problems in results.items():
                key = (module.__name__, clause_of(case.__name__), sequence)
                got = outcome(problems)
                want, note = record.get(key, ("(not recorded)", ""))
                seen[key] = (got, note)
                if got != want:
                    drift.append(f"{key[1]} {sequence} ({key[0]}): {got}, recorded {want}"
                                 + (f"; {problems[0][:160]}" if problems else ""))
    for key, reason in DOCUMENT_ONLY.items():
        if key in seen:
            drift.append(f"{key[1]} {key[2]} ({key[0]}): run, where the document leaves it without a test ({reason})")
            continue
        want, _ = record.get(key, ("(not recorded)", ""))
        seen[key] = ("NOT APPLICABLE", reason)
        if want != "NOT APPLICABLE":
            drift.append(f"{key[1]} {key[2]} ({key[0]}): NOT APPLICABLE (the document's), recorded {want}")
    for key in record:
        if key not in seen:
            drift.append(f"{key[1]} {key[2]} ({key[0]}): recorded {record[key][0]}, not run")
    counts = {o: sum(1 for got, _ in seen.values() if got == o) for o in OUTCOMES}
    summary = ", ".join(f"{counts[o]} {o.lower()}" for o in OUTCOMES)
    if write:
        with RECORD.open("w", newline="") as handle:
            handle.write("# module\tTable 5 row\tsequence\toutcome\tnote (why an outcome other than HELD stands)\n")
            out = csv.writer(handle, delimiter="\t", lineterminator="\n")
            for key in sorted(seen):
                out.writerow([*key, *seen[key]])
        print(f"the SGP.33-1 record written: {len(seen)} sequences, {summary}")
        return 0
    for line in drift:
        print(f"DRIFT {line}")
    print(f"SGP.33-1 v1.2 sequences on the card: {len(seen)}, {summary}; {len(drift)} not as recorded")
    return 1 if drift else 0


if __name__ == "__main__":
    raise SystemExit(main())
