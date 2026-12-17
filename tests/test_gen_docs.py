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

"""UrdOS tests: tools/gen_docs.py, the generated pages of site-docs/reference/.

Usage: test_gen_docs.py    (no arguments; works on a copy of the tables in a scratch folder and never writes into the tree)

Held: the pages in the tree are what the script makes; a changed page, a missing page and a changed table each make --check
exit 1 and name the page; an integer option of meson_options.txt is shown with its value, a changed value makes the options page
stale and a value that is no decimal integer exits 2; the status-word page keeps Table 10.16's 30 commands and 620 marks; every key of
docs/urdos-build.example.toml is on the keys page; every page is ASCII (but for the licence header's name) and carries the
header; board-figures.md is "not checked: no cross build" without failing when build/ is empty, is compared when the builds
are there (a stub stands in for tools/size_report.py), and a changed figure then makes --check exit 1. The status page of
site-docs/conformance/ is what the script makes, lists every register page with its state and rows, lists every open and in part
row of the sheet once, and follows the front matter: a changed state makes --check exit 1, an unknown state, a missing front matter
and a row the sheet does not have exit 2. With the option applet_runtime off by default the page says the release has no
applet runtime and marks what tools/data/applet_runtime_rows.tsv names, and lists and marks the rows of
tools/data/release_untested_rows.tsv as not tested for this release; on by default it marks nothing.
"""
from __future__ import annotations

import csv
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
TREE = HERE.parent
failures = 0
checks = 0

EFFORT = "design/effort.tsv"
INPUTS = ["budget.json", "meson_options.txt", "meson.build", "core/include/urdos/sw_by_command.h", "core/include/urdos/platform.h",
          "ports/host/slot.c", "ports/pico2/CMakeLists.txt", "tests/support.c", "tools/gen_docs.py", "tools/license_header.py", "tools/check.sh",
          "tools/urdos_build/plan.py", "tools/urdos_build/config.py", "tools/urdos_build/ipae.py", "design/coverage.tsv", EFFORT,
          "tools/data/applet_runtime_rows.tsv", "tools/data/release_untested_rows.tsv"]
# The table of the differences; a release carries the page made from it, not the table.
DIFFERENCES = "design/differences.tsv"
DIFFERENCES_PAGE = "site-docs/reference/card-differences.md"
STUB = """import sys
if sys.argv[1] == "--firmware":
    print("firmware for pico2: flash 900000 of the 1273856 of a slot's payload (the core 500000, the crypto library 100000, the SDK and the port the rest); RAM 300000 of 532480 (the stack 32768 of it), 232480 spare of at least 65536")
else:
    print("boot code for pico2: flash 40000 of its 49152, RAM 50000")
"""
STACK = ("the deepest item main: 10000 octets, with the deepest handler on top 12000\n"
         "the stack: 32768 octets (.stack_dummy); two thirds of it 21845; the deepest 12000 (36.6 % of it)\n")


def first_row_of(listed: str) -> str:
    """The first row of the sheet (an id that is no UX-/UD- entry) that tools/data/applet_runtime_rows.tsv names."""
    return next(line.split("\t")[0] for line in listed.splitlines()
                if line and not line.startswith(("#", "id\t", "UX-", "UD-")))


def check(cond: bool, what: str, detail: str = "") -> None:
    global failures, checks
    checks += 1
    if not cond:
        failures += 1
        if failures <= 200:
            print(f"FAILED {what}" + (f": {detail[:400]}" if detail else ""))


def run(root: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", str(root / "tools" / "gen_docs.py"), "--root", str(root), *args],
                          capture_output=True, text=True)


def copy_inputs(into: pathlib.Path) -> None:
    suites = {suite for line in (TREE / "tools" / "data" / "release_untested_rows.tsv").read_text(encoding="utf-8").splitlines()
              if line and not line.startswith(("#", "id\t")) for suite in line.split("\t")[1].split()}
    kept = DIFFERENCES if (TREE / DIFFERENCES).is_file() else DIFFERENCES_PAGE
    inputs = [name for name in INPUTS if name != EFFORT or (TREE / EFFORT).is_file()]
    for name in [*inputs, *sorted(suites), kept]:
        (into / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(TREE / name, into / name)
    (into / "site-docs" / "register").mkdir(parents=True, exist_ok=True)
    for page in sorted((TREE / "site-docs" / "register").glob("u[xd]-*.md")):
        shutil.copy(page, into / "site-docs" / "register" / page.name)


def differences(root: pathlib.Path, diffs: pathlib.Path) -> None:
    """The table of the differences, held row by row to what the script refuses and what its page shows."""
    good_diffs = diffs.read_text(encoding="utf-8")
    head, *lines = good_diffs.splitlines()
    cols = head.split("\t")
    choice = next(line for line in lines if line.split("\t")[cols.index("kind")] == "a choice the clause leaves open")
    cells = choice.split("\t")
    conforming = next(line for line in lines if line.split("\t")[cols.index("register")] == "conforms")

    def with_cell(name: str, value: str) -> str:
        changed = list(cells)
        changed[cols.index(name)] = value
        return good_diffs.replace(choice, "\t".join(changed), 1)

    for bad, why, what in ((with_cell("register", "conforms"), "register page", "a choice that names conforms: exit 2"),
                           (with_cell("clause", "Table 10.16"), "names no clause", "a row without a clause: exit 2"),
                           (with_cell("register", "UX-999"), "UX-999", "a page that does not exist: exit 2"),
                           (good_diffs + choice + "\n", "twice", "an id twice: exit 2"),
                           (with_cell("register", "UD-02"), "register page UX-nn", "a choice that names a deviation's page: exit 2"),
                           (with_cell("excerpt", ""), "has no excerpt", "an empty cell: exit 2"),
                           (with_cell("kind", "a guess"), "is not one of", "a kind that is none of the five: exit 2"),
                           (with_cell("id", "CD-1"), "no id like CD-001", "an id that is not CD-nnn: exit 2"),
                           (good_diffs.replace(conforming, conforming.replace("\tconforms\t", "\tUX-999\t", 1), 1), "UX-999",
                            "a conforming row that names a page that does not exist: exit 2"),
                           (good_diffs.replace("\tsource\n", "\torigin\n", 1), "no column source", "a column missing: exit 2"),
                           (with_cell("command or procedure", "as R9 sends it"), "R9", "a card's label on the page: exit 2"),
                           (with_cell("what UrdOS does (file:line)", "answers at core/src/card.c:12"), "core/src/card.c:12",
                            "a place in the code outside the parentheses: exit 2")):
        diffs.write_text(bad, encoding="utf-8")
        done = run(root, "--check", "--skip-figures")
        check(done.returncode == 2 and why in done.stderr, what, done.stderr)
    diffs.write_text(with_cell("command or procedure", "a command written otherwise"), encoding="utf-8")
    done = run(root, "--check", "--skip-figures")
    check(done.returncode == 1 and "card-differences.md" in done.stdout, "a changed row: the page is stale", done.stdout)
    # What the other cards answer, and the source, are the table's alone: a change there leaves the page as it is.
    diffs.write_text(with_cell("what the reference cards do", "R9 answers '6F 00'").replace("\t" + cells[cols.index("source")] + "\n",
                                                                                        "\tanother comparison\n", 1), encoding="utf-8")
    done = run(root, "--check", "--skip-figures")
    check(done.returncode == 0, "another card's answer and the source change nothing on the page", done.stdout + done.stderr)
    diffs.write_text(good_diffs, encoding="utf-8")
    run(root, "--skip-figures")
    page_text = (root / "site-docs" / "reference" / "card-differences.md").read_text(encoding="utf-8")
    check(not re.search(r"\bR\d+\b", page_text), "the page names no card's label")
    check(not re.search(r"[\w.-]+/[\w./-]+\.(?:c|h|py):\d", page_text), "the page shows no place in the code")
    for r in csv.DictReader(good_diffs.splitlines(), delimiter="\t", quoting=csv.QUOTE_NONE):
        if r["what the reference cards do"] not in ("not observed",) and len(r["what the reference cards do"]) > 12:
            check(r["what the reference cards do"] not in page_text, f"{r['id']}: the other cards' answer is not on the page")
    for phrase, kind_or_seen in (("conforms where a reference card does not", "conforms where another card does not"),
                                 ("a reference card answers differently", "a choice the clause leaves open"),
                                 ("not seen on a reference card", "not observed")):
        check(phrase in page_text, f"the page says {phrase!r} for a row of {kind_or_seen!r}")


def main() -> int:
    # 1. The tree's own pages are what the script makes (the figures page is compared only where the builds are).
    done = run(TREE, "--check")
    check(done.returncode == 0, "the pages of the tree are what tools/gen_docs.py makes", done.stdout[-400:] + done.stderr[-200:])
    pages = sorted((TREE / "site-docs" / "reference").glob("*.md"))
    names = {p.name for p in pages}
    for need in ("meson-options.md", "status-words.md", "platform-items.md", "budget.md", "urdos-build-keys.md", "coverage.md", "card-differences.md",
                 "board-figures.md"):
        check(need in names, f"{need} is in the tree")
    pages = pages + [TREE / "site-docs" / "conformance" / "implementation-status.md"]
    check(pages[-1].is_file(), "implementation-status.md is in the tree")
    for p in pages:
        text = p.read_text(encoding="utf-8")
        check("SPDX-License-Identifier: GPL-3.0-or-later" in text, f"{p.name} carries the licence header")
        check(not re.search(r"[^\x00-\x7f]", text.replace("1oT OÜ", "")), f"{p.name} is ASCII but for the header's name")
        check("<!--" in text and text.count("<!--") == text.count("-->"), f"{p.name}: comments are closed")
    sw = (TREE / "site-docs" / "reference" / "status-words.md").read_text(encoding="utf-8")
    check("30 commands and 620 marks" in sw, "Table 10.16: 30 commands and 620 marks")
    keys = (TREE / "site-docs" / "reference" / "urdos-build-keys.md").read_text(encoding="utf-8")
    example = tomllib.loads((TREE / "docs" / "urdos-build.example.toml").read_text(encoding="utf-8"))

    def walk(table: dict, path: str):
        for k, v in table.items():
            if isinstance(v, dict):
                yield from walk(v, f"{path}.{k}" if path else k)
            else:
                yield path, k
    free_tables = {"identity.ci", "identity.nist", "identity.brainpool"}  # tables whose keys are named by the rows of the page
    for table, key in walk(example, ""):
        if table in free_tables or not table:
            continue
        check(f"`{key}`" in keys, f"the key {table}.{key} of the example is on the keys page")

    status = (TREE / "site-docs" / "conformance" / "implementation-status.md").read_text(encoding="utf-8")
    head, *lines = (TREE / "design" / "coverage.tsv").read_text(encoding="utf-8").splitlines()
    sheet = [dict(zip(head.split("\t"), line.split("\t"))) for line in lines]
    for page in sorted((TREE / "site-docs" / "register").glob("u[xd]-*.md")):
        uid = re.match(r"(u[xd]-\d+)", page.name).group(1).upper()
        check(f"[{uid}](../register/{page.name})" in status, f"the status page lists {uid}")
    listed = set(re.findall(r"^\| ([AXC]\d+) \| (?:open|in part) \|", status, re.M))
    wanted = {r["id"] for r in sheet if r["status"].strip().lower().startswith(("open", "in part"))}
    check(listed == wanted, "the status page lists every open and in part row of the sheet once", f"{sorted(listed ^ wanted)[:10]}")

    with tempfile.TemporaryDirectory(prefix="gen_docs_test_") as scratch:
        root = pathlib.Path(scratch)
        copy_inputs(root)
        (root / "tools" / "size_report.py").write_text(STUB)
        # 2. Writing makes the pages; --check then agrees; a missing and a changed page are named.
        done = run(root)
        check(done.returncode == 0 and "wrote site-docs/reference/budget.md" in done.stdout, "a run writes the pages", done.stdout + done.stderr)
        done = run(root, "--check")
        check(done.returncode == 0, "--check agrees with what was written", done.stdout)
        check("board-figures.md: not checked: no cross build" in done.stdout, "no builds: the figures page is 'not checked: no cross build'", done.stdout)
        page = root / "site-docs" / "reference" / "budget.md"
        good = page.read_text(encoding="utf-8")
        page.write_text(good + "\nan edit by hand\n", encoding="utf-8")
        done = run(root, "--check")
        check(done.returncode == 1 and "site-docs/reference/budget.md" in done.stdout and "differs" in done.stdout, "an edited page: exit 1 and the page named", done.stdout)
        page.unlink()
        done = run(root, "--check")
        check(done.returncode == 1 and "budget.md: is missing" in done.stdout, "a missing page: exit 1 and the page named", done.stdout)
        page.write_text(good, encoding="utf-8")
        # 3. A changed table makes the page stale.
        budget = root / "budget.json"
        budget.write_text(budget.read_text().replace("1273856", "1273857"), encoding="utf-8")
        done = run(root, "--check")
        check(done.returncode == 1 and "budget.md" in done.stdout, "a changed table: the page is stale", done.stdout)
        shutil.copy(TREE / "budget.json", budget)
        # 3a. An integer option (cattp_retries): its value is read and shown, and a changed value makes the page stale.
        options_page = (root / "site-docs" / "reference" / "meson-options.md").read_text(encoding="utf-8")
        check("| `cattp_retries` | integer | `3` |" in options_page, "an integer option is on the options page with its value",
              "\n".join(l for l in options_page.splitlines() if "cattp_retries" in l)[:400])
        options = root / "meson_options.txt"
        good_options = options.read_text(encoding="utf-8")
        check(good_options.count("min: 1, max: 255, value: 3,") == 1, "the integer option's line is the one this test changes")
        options.write_text(good_options.replace("min: 1, max: 255, value: 3,", "min: 1, max: 255, value: 5,"), encoding="utf-8")
        done = run(root, "--check", "--skip-figures")
        check(done.returncode == 1 and "meson-options.md" in done.stdout, "a changed integer value: the options page is stale", done.stdout + done.stderr)
        options.write_text(good_options.replace("min: 1, max: 255, value: 3,", "min: 1, max: 255, value: 0x5,"), encoding="utf-8")
        done = run(root, "--check", "--skip-figures")
        check(done.returncode == 2 and "does not read" in done.stderr, "a value that is no decimal integer: exit 2", done.stderr)
        options.write_text(good_options, encoding="utf-8")
        # 4. The figures page with the builds present (a stub for the size tool) is compared, and a changed figure fails.
        build = root / "build"
        for folder in ("pico2", "pico2-noipae", "pico2-osu", "pico2-every", "pico2-release"):
            (build / folder).mkdir(parents=True)
            (build / folder / "urdos_pico2.elf").write_bytes(b"")
            (build / folder / "urdos_pico2.map").write_bytes(b"")
            (build / f"{folder}-stack.log").write_text(STACK)
        (build / "pico2-osu" / "urdos_pico2_osboot.elf").write_bytes(b"")
        (build / "pico2-osboot-stack.log").write_text(STACK)
        (build / "store-fill.log").write_text("the store's room: 24 copies of TS.48 on 256:4096:383 (32 slots)\n")
        done = run(root)
        check(done.returncode == 0 and "wrote site-docs/reference/board-figures.md" in done.stdout, "with the builds the figures page is written", done.stdout + done.stderr)
        figures = (root / "site-docs" / "reference" / "board-figures.md").read_text(encoding="utf-8")
        check("took 24 copies of the TS.48" in figures and "900,000" in figures and "36.6 %" in figures, "the figures are on the page", figures[-600:])
        done = run(root, "--check")
        check(done.returncode == 0 and "not checked" not in done.stdout, "with the builds the figures page is compared and agrees", done.stdout)
        (build / "pico2-noipae-stack.log").write_text(STACK.replace("(36.6 %", "(39.6 %").replace("on top 12000", "on top 13000"))
        done = run(root, "--check")
        check(done.returncode == 1 and "board-figures.md" in done.stdout, "a changed figure: exit 1 and the page named", done.stdout)
        (build / "pico2-noipae-stack.log").unlink()
        done = run(root, "--check")
        check(done.returncode == 0 and "board-figures.md: not checked" in done.stdout, "one build missing: not checked, no failure", done.stdout)
        # 4a. The figure by estimated effort: every row sized once, the fraction as the status says. A release carries no sizes.
        effort_file = root / "design" / "effort.tsv"
        if effort_file.is_file():
            good_effort = effort_file.read_text(encoding="utf-8")
            status_page = (root / "site-docs" / "conformance" / "implementation-status.md").read_text(encoding="utf-8")
            check("## The figure by estimated effort" in status_page and "units, of which" in status_page,
                  "the status page gives the figure by estimated effort")
            lines = good_effort.splitlines()
            effort_file.write_text("\n".join(lines[:1] + lines[2:]) + "\n", encoding="utf-8")
            done = run(root, "--check", "--skip-figures")
            check(done.returncode == 2 and "without a size" in done.stderr, "a row without a size: exit 2", done.stderr)
            first_row = lines[1].split("\t")
            state_of_first = next(r["status"] for r in sheet if r["id"] == first_row[0]).strip().lower()
            bad_fraction = "0.5" if state_of_first.startswith(("built", "open", "excluded", "deferred", "not applicable")) else "1"
            effort_file.write_text("\n".join(lines[:1] + ["\t".join([first_row[0], first_row[1], bad_fraction] + first_row[3:])] + lines[2:]) + "\n",
                                   encoding="utf-8")
            done = run(root, "--check", "--skip-figures")
            check(done.returncode == 2 and "does not agree" in done.stderr, "a fraction against the row's status: exit 2", done.stderr)
            effort_file.write_text(good_effort, encoding="utf-8")
        # 4b. The status page follows the front matter of the register pages.
        first = sorted((root / "site-docs" / "register").glob("ux-*.md"))[0]
        good_page = first.read_text(encoding="utf-8")
        run(root)
        state = re.search(r"^state: (.*)$", good_page, re.M).group(1)
        other = "in part" if state != "in part" else "built"
        first.write_text(good_page.replace(f"state: {state}", f"state: {other}", 1), encoding="utf-8")
        done = run(root, "--check", "--skip-figures")
        check(done.returncode == 1 and "implementation-status.md" in done.stdout, "a changed state: the status page is stale", done.stdout)
        first.write_text(good_page.replace(f"state: {state}", "state: half", 1), encoding="utf-8")
        done = run(root, "--check", "--skip-figures")
        check(done.returncode == 2 and "state" in done.stderr, "an unknown state: exit 2", done.stderr)
        first.write_text(good_page.replace(f"state: {state}", f"state: {state}\nrows: [A99999]", 1) if "rows:" not in good_page else re.sub(r"^rows: .*$", "rows: [A99999]", good_page, flags=re.M), encoding="utf-8")
        done = run(root, "--check", "--skip-figures")
        check(done.returncode == 2 and "A99999" in done.stderr, "a row the sheet does not have: exit 2", done.stderr)
        first.write_text(re.sub(r"\A---\n.*?\n---\n", "", good_page, flags=re.S), encoding="utf-8")
        done = run(root, "--check", "--skip-figures")
        check(done.returncode == 2 and "front matter" in done.stderr, "no front matter: exit 2", done.stderr)
        first.write_text(good_page, encoding="utf-8")
        done = run(root, "--check", "--skip-figures")
        check(done.returncode == 0, "the page restored: --check agrees again", done.stdout + done.stderr)
        # 4c. Without the applet runtime by default, the status page says so and marks what depends on it; with the runtime on
        # by default it says nothing of it; an id that is no entry and no row stops the script.
        status = root / "site-docs" / "conformance" / "implementation-status.md"
        options = root / "meson_options.txt"
        good_options = options.read_text(encoding="utf-8")
        listed = root / "tools" / "data" / "applet_runtime_rows.tsv"
        good_list = listed.read_text(encoding="utf-8")
        on = re.sub(r"(option\('applet_runtime', type: 'boolean', value: )(true|false)", r"\g<1>true", good_options)
        off = re.sub(r"(option\('applet_runtime', type: 'boolean', value: )(true|false)", r"\g<1>false", good_options)
        check(on != off, "the option applet_runtime is found in meson_options.txt")
        options.write_text(off, encoding="utf-8")
        run(root, "--skip-figures")
        text = status.read_text(encoding="utf-8")
        check("## This release" in text and "does not carry the applet runtime" in text, "off by default: the page says the release has no runtime")
        first_id = next(line.split("\t")[0] for line in good_list.splitlines()[1:] if line and not line.startswith(("#", "id\t")))
        check(f"[{first_id}](" in text and "(not in this release)" in text, "off by default: the entries are marked", first_id)
        options.write_text(on, encoding="utf-8")
        run(root, "--skip-figures")
        text = status.read_text(encoding="utf-8")
        check("## This release" not in text and "not in this release" not in text, "on by default: nothing is marked")
        options.write_text(off, encoding="utf-8")
        listed.write_text(good_list + "A99999\twhole\n", encoding="utf-8")
        done = run(root, "--check", "--skip-figures")
        check(done.returncode == 2 and "A99999" in done.stderr, "an id that is no entry and no row: exit 2", done.stderr)
        listed.write_text(good_list, encoding="utf-8")
        # 4d. The rows the gate of a build without the runtime does not test (tools/data/release_untested_rows.tsv): listed
        # and marked with the option off by default, absent with it on; an id that is no row, an id also in
        # applet_runtime_rows.tsv and a suite that is no file stop the script.
        untested = root / "tools" / "data" / "release_untested_rows.tsv"
        good_untested = untested.read_text(encoding="utf-8")
        untested_ids = [line.split("\t")[0] for line in good_untested.splitlines() if line and not line.startswith(("#", "id\t"))]
        check(len(untested_ids) == len(set(untested_ids)) > 0, "the untested rows are listed once each", str(len(untested_ids)))
        run(root, "--skip-figures")
        text = status.read_text(encoding="utf-8")
        check("### Rows not tested for this release" in text and f"| {untested_ids[0]} |" in text,
              "off by default: the untested rows are listed", untested_ids[0])
        sheet = {r.split("\t")[0]: r for r in (root / "design" / "coverage.tsv").read_text(encoding="utf-8").splitlines()[1:]}
        in_part = [i for i in untested_ids if sheet.get(i, "").split("\t")[-1].startswith("in part")]
        check(not in_part or f"| {in_part[0]} | in part (not tested for this release) |" in text,
              "off by default: an untested row in part is marked in its area's table", in_part[0] if in_part else "none in part")
        options.write_text(on, encoding="utf-8")
        run(root, "--skip-figures")
        text = status.read_text(encoding="utf-8")
        check("not tested for this release" not in text, "on by default: no row is marked untested")
        options.write_text(off, encoding="utf-8")
        for bad, why in ((good_untested + "A99999\ttests/test_gen_docs.py\n", "A99999"),
                         (good_untested + first_row_of(good_list) + "\ttests/test_gen_docs.py\n", "also in"),
                         (good_untested.replace(f"{untested_ids[0]}\t", f"{untested_ids[0]}\ttests/no_such_suite.c ", 1), "no_such_suite")):
            untested.write_text(bad, encoding="utf-8")
            done = run(root, "--check", "--skip-figures")
            check(done.returncode == 2 and why in done.stderr, f"release_untested_rows.tsv refused: {why}", done.stderr)
        untested.write_text(good_untested, encoding="utf-8")
        options.write_text(good_options, encoding="utf-8")
        run(root, "--skip-figures")
        # 4e. design/differences.tsv: a row of a kind that needs a register page and names none, a row that names
        # no clause, a page that does not exist and an id twice each stop the script; a changed row makes the page
        # stale. The page shows the behaviour only; a card's label in a cell the page shows, or a place in the code
        # outside the parentheses, stops the script; the other cards' answers and the places are not on the page.
        diffs = root / DIFFERENCES
        if diffs.is_file():
            differences(root, diffs)
        # 5. A table the script cannot read stops it with exit 2.
        shutil.rmtree(build)
        (root / "core/include/urdos/sw_by_command.h").write_text("/* nothing */\n")
        done = run(root, "--check")
        check(done.returncode == 2, "an unreadable table: exit 2", f"{done.returncode} {done.stderr[-200:]}")
    print(f"gen_docs: {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
