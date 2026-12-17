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

"""UrdOS test: every TCA v3.4 test case that applies, run step by step on the card offline.

The cases are the registry's (tools/tca_steps.py cases_now, each package version on its own column of Table 2), the same
94 that tests/conformance/tca_v3.4.tsv derives as needing no part but OTA, RSP and the security domains; each package is built at test time from the
test suite in the specification library (tools/tca_build.py), and tools/tca_run.py runs the case: the card's own
installer makes the image, the steps go through their handlers. Its count line ("N held, F failed, W waiting") has to be
the one tests/conformance/tca_v3.4_verdicts.tsv records for the case and version: a step that held and fails now, or a
step that waited and holds now, fails the test until the record is written again (--write) and read.

The record also carries each run's RSP verdict, the count line of tools/tca_run.py on the flash the Local SM-DP+ shell's
download wrote (clauses 6.10 to 6.13, with clause 6.6.2's post-conditions); that run needs the virtual reader and the
YggdraSIM checkout's shell, so it is not run here: --write takes it from a batch's results file (case, version, the
installation result, the ISD-P, the count line), and tests/test_tca_table.py makes a case "transcribed" only when every
version of it held whole there.

Usage: test_tca_cases.py <work dir>
       test_tca_cases.py <work dir> --write <batch results.tsv> [<case> <version> <results file> ...]
       test_tca_cases.py --self-test
The extra triples name a run the batch's file does not hold whole (8.2.2.5, loaded with its metadata, beside
it). --write refuses, and writes nothing, when a run that applies now has no count line: its offline run,
its row of the batch's file (a case whose package was missing showed "?" there) or its extra results file. A
run the batch's file does not name at all is written "not run". --self-test holds that refusal to planted
rows. Without the YggdraSIM checkout, the library or pySim the test says so and counts as skipped (77).
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys

SKIP = 77
ROOT = pathlib.Path(__file__).resolve().parent.parent
YGGDRASIM = pathlib.Path(os.environ.get("URDOS_YGGDRASIM", ROOT.parent / "YggdraSIM-dev"))
RECORD = ROOT / "tests" / "conformance" / "tca_v3.4_verdicts.tsv"
HEAD = ("# TCA test specification v3.4: the verdict of each test case and package version that applies now: case, version, "
        "the offline count line (tests/test_tca_cases.py runs it), the RSP count line (tools/tca_run.py on the flash of the "
        "Local SM-DP+ shell's download, with clause 6.6.2's post-conditions), the installation result. Written by "
        "tests/test_tca_cases.py --write.")
COUNT = re.compile(r"(\d+) held, (\d+) failed, (\d+) waiting(, \d+ skipped)?$")


def counted(line: str) -> str:
    m = COUNT.search(line.strip())
    return f"{m.group(1)} held, {m.group(2)} failed, {m.group(3)} waiting{m.group(4) or ''}" if m else "no count"


def run_case(case: str, version: str, work: pathlib.Path) -> str:
    """The count line of one case run offline, with its package and identifications built now."""
    import tca_build

    der, _, _ = tca_build.build(case, version)
    package = work / f"{case}-{version}.der"
    package.write_bytes(der)
    idents = work / f"{case}-{version}.json"
    idents.write_text(json.dumps(tca_build.identifications(case, version), sort_keys=True))
    run = subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "tca_run.py"), case, version, str(package), str(idents),
                          "--work", str(work)], capture_output=True, text=True, cwd=ROOT, timeout=900)
    return counted((run.stdout.strip().splitlines() or [""])[-1])


def record_rows(runs: list[tuple[str, str]], offline: dict[tuple[str, str], str], batch: list[str],
                triples: list[tuple[str, str, str, str]]) -> tuple[list[str], list[str]]:
    """The record's rows, and the runs that apply now without a count line: when any is, nothing is
    written. batch: the lines of the batch's results file (case, version, the installation result,
    the ISD-P, the count line); triples: case, version, the results file's name and its last line."""
    rsp: dict[tuple[str, str], tuple[str, str]] = {}
    refused = [f"{case} {version} offline: no count line" for case, version in runs if offline[(case, version)] == "no count"]
    for line in batch:
        fields = line.split("\t")
        if len(fields) == 5:
            rsp[(fields[0], fields[1])] = (counted(fields[4]), fields[2])
    for case, version, name, last in triples:
        rsp[(case, version)] = (counted(last), f"with its metadata, from {name}")
    refused += [f"{case} {version} RSP: no count line in the batch's results ({rsp[(case, version)][1]})"
                for case, version in runs if (case, version) in rsp and rsp[(case, version)][0] == "no count"]
    rows = [f"{case}\t{version}\t{offline[(case, version)]}\t{rsp.get((case, version), ('not run', '-'))[0]}\t"
            f"{rsp.get((case, version), ('not run', '-'))[1]}" for case, version in runs]
    return rows, refused


def write_record(record: pathlib.Path, runs: list[tuple[str, str]], offline: dict[tuple[str, str], str], batch: list[str],
                 triples: list[tuple[str, str, str, str]]) -> int:
    """--write: the record whole, or nothing and 1 when a run that applies has no count line."""
    rows, refused = record_rows(runs, offline, batch, triples)
    if refused:
        for reason in refused:
            print(f"REFUSED {reason}")
        print(f"{record.name} not written: {len(refused)} runs without a count line")
        return 1
    record.write_text(HEAD + "\n" + "\n".join(rows) + "\n", encoding="ascii")
    print(f"{record.name}: {len(rows)} runs written")
    return 0


def self_test() -> int:
    """--write's refusal held to planted rows: each plant has to be refused, the whole record written."""
    runs = [("8.2.1.2", "v3"), ("8.2.12.10", "v3"), ("8.2.3.31", "v2")]
    offline = {key: "8 held, 0 failed, 0 waiting" for key in runs}
    batch = ["8.2.1.2\tv3\tok\tA0000005591010FFFFFFFF8900001100\t8.2.1.2 v3: 8 held, 0 failed, 0 waiting",
             "8.2.12.10\tv3\tok\tA0000005591010FFFFFFFF8900001100\t8.2.12.10 v3: 9 held, 0 failed, 0 waiting"]
    plants = {
        "a batch row whose count is \"?\" (no package)": (offline, [batch[0], "8.2.12.10\tv3\t?\t?\t?"], []),
        "a batch row with an empty count": (offline, [batch[0], "8.2.12.10\tv3\tok\t-\t"], []),
        "an offline run without a count line": ({**offline, ("8.2.3.31", "v2"): "no count"}, batch, []),
        "an extra results file without a count line": (offline, batch, [("8.2.3.31", "v2", "r.txt", "Traceback")]),
    }
    ok = True
    rows, refused = record_rows(runs, offline, batch, [("8.2.3.31", "v2", "r.txt", "8.2.3.31 v2: 15 held, 0 failed, 0 waiting")])
    whole = not refused and len(rows) == 3 and rows[2].endswith("15 held, 0 failed, 0 waiting\twith its metadata, from r.txt")
    print(f"the whole record: {'written' if whole else 'FAILED'}")
    ok &= whole
    rows, refused = record_rows(runs, offline, batch, [])
    absent = not refused and rows[2].endswith("\tnot run\t-")
    print(f"a run the batch does not name: {'written not run' if absent else 'FAILED'}")
    ok &= absent
    import contextlib
    import io
    import tempfile
    with tempfile.TemporaryDirectory() as scratch:
        record = pathlib.Path(scratch) / "verdicts.tsv"
        for name, (off, lines, triples) in plants.items():
            _, refused = record_rows(runs, off, lines, triples)
            record.write_text("before\n", encoding="ascii")
            with contextlib.redirect_stdout(io.StringIO()):
                code = write_record(record, runs, off, lines, triples)
            held = len(refused) == 1 and code == 1 and record.read_text(encoding="ascii") == "before\n"
            print(f"{name}: {'refused, the record untouched' if held else 'FAILED, not refused'}")
            ok &= held
        with contextlib.redirect_stdout(io.StringIO()):
            code = write_record(record, runs, offline, batch, [])
        written = code == 0 and record.read_text(encoding="ascii").startswith(HEAD) and len(record.read_text().splitlines()) == 4
        print(f"--write of a whole batch: {'written' if written else 'FAILED'}")
        ok &= written
    return 0 if ok else 1


def main() -> int:
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    work = pathlib.Path(sys.argv[1]).resolve()
    if not (YGGDRASIM / "Tools" / "ProfilePackage" / "saip_asn1_value.py").exists():
        print(f"skipped: building the TCA packages needs the YggdraSIM checkout ({YGGDRASIM})")
        return SKIP
    try:
        import pySim.esim.saip  # noqa: F401
    except ImportError:
        print("skipped: the runner's checks need pySim")
        return SKIP
    sys.path.insert(0, str(ROOT / "tools"))
    os.chdir(YGGDRASIM)
    import tca_build
    import tca_steps

    if not tca_build.ELEMENTS.exists():
        print("skipped: the TCA test suite is not in the specification library")
        return SKIP
    work.mkdir(parents=True, exist_ok=True)
    runs = [(case, version) for version in ("v3", "v2") for case in tca_steps.cases_now(version)]
    offline = {(case, version): run_case(case, version, work) for case, version in runs}
    if "--write" in sys.argv:
        at = sys.argv.index("--write")
        extra = sys.argv[at + 2:]
        triples = [(extra[i], extra[i + 1], pathlib.Path(extra[i + 2]).name,
                    (pathlib.Path(extra[i + 2]).read_text().splitlines() or [""])[-1]) for i in range(0, len(extra) - 2, 3)]
        return write_record(RECORD, runs, offline, pathlib.Path(sys.argv[at + 1]).read_text().splitlines(), triples)
    recorded = {}
    for line in RECORD.read_text(encoding="ascii").splitlines()[1:]:
        fields = line.split("\t")
        recorded[(fields[0], fields[1])] = fields[2]
    failures = 0
    for key in runs:
        if recorded.get(key) != offline[key]:
            print(f"FAILED {key[0]} {key[1]}: offline {offline[key]}, the record {recorded.get(key, 'nothing')}")
            failures += 1
    if set(recorded) - set(runs):
        print(f"FAILED the record has runs that do not apply now: {sorted(set(recorded) - set(runs))}")
        failures += 1
    whole = sum(1 for key in runs if re.search(r" 0 failed, 0 waiting(, \d+ skipped)?$", offline[key]))
    print(f"TCA test cases offline: {len(runs)} runs of {len({c for c, _ in runs})} cases, {whole} whole, "
          f"{len(runs) - failures} as recorded")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
