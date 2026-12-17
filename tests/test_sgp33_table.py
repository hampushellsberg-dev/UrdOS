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

"""UrdOS test: the verdict of each row of SGP.33-1 v1.2 Table 5 (the eUICC's IoT test cases) for this card.

Usage: test_sgp33_table.py [--write]

Holds tests/conformance/sgp33_v1.2_card_options.tsv to Table 4 (every option answered once, every test row naming a
function that exists), evaluates each row's applicability with those answers (Table 6's conditions, read whole: an
IF over options joined by AND and NOT, M or N/A), and derives tests/conformance/sgp33_v1.2.tsv, one row per row of
Table 5; a case Table 5 gives in parts, by its sequences, is "<case>/<part>":

  not applicable  NA in Table 5, or a condition that gives N/A by a NOT of an option the card has (a behaviour the
                  card chose), or a case the document leaves without one for this card (NOT_APPLICABLE: 4.2.13.2.2,
                  FFS; 4.2.16.2.2, 4.2.19.2.5 and 4.2.19.2.6, VOID)
  open: <rows>    a condition that gives N/A because the card answers N to options it has yet to build: their rows of
                  design/coverage.tsv (A63, A65), none an exclusion (row A110, C31)
  excluded: <Xn>  a condition that gives N/A by an option whose row stands under an exclusion (A64, X3)
  transcribed     a row a test performs: the TCA cases' row (tests/test_tca_cases.py), ES6.UpdateMetadata (its eleven
                  sequences, tests/test_sd_metadata.c), and the rows tests/conformance/sgp33_v1.2_verdicts.tsv names,
                  each only when tests/conformance/sgp33_v1.2_sequences.tsv (tests/test_sgp33_record.py) has every
                  sequence of it HELD or NOT APPLICABLE
  finding         such a row whose other sequences are recorded FAILED with a note that names a recorded finding (a
                  card that follows SGP.22 where the sequence of SGP.23 v1.14 asks otherwise)
  pending         M, or "SGP.23" and M by SGP.23 [8], v1.14 (tools/data/sgp23_v1.14_rows.tsv, its column "V2.4
                  and V2.5", with tests/conformance/sgp23_v1.14_card_options.tsv), and no test: RSP for the functions this card has, eIM for those of eUICC
                  Packages and eIM configuration (SGP.33-1 clauses 4.2.24 to 4.2.39, ES10b.eUICCPackageResultsList and
                  the indirect download's CancelSession; 4.2.26, GetCertificates, because its general initial condition is
                  an S_eIM configured with #EIM_CONFIG_DATA1, AddInitialEim being the eIM's)

The derived table has to be tests/conformance/sgp33_v1.2.tsv as it stands, its header with the counts; --write writes it.
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import conformance  # noqa: E402  (the sheet's rows and the labels, tools/conformance.py)

DATA = ROOT / "tools" / "data"
CARD = ROOT / "tests" / "conformance" / "sgp33_v1.2_card_options.tsv"
CARD_SGP23 = ROOT / "tests" / "conformance" / "sgp23_v1.14_card_options.tsv"
VERDICTS = ROOT / "tests" / "conformance" / "sgp33_v1.2_verdicts.tsv"
SEQUENCES = ROOT / "tests" / "conformance" / "sgp33_v1.2_sequences.tsv"
FINDING = "a recorded finding"
TABLE = ROOT / "tests" / "conformance" / "sgp33_v1.2.tsv"
HEAD = ("# SGP.33-1 v1.2, Table 5: one row per row of the table: clause (a case given in parts by its sequences as "
        "<case>/<part>), title, verdict, where. Derived by tests/test_sgp33_table.py from tools/data/sgp33_v1.2_*.tsv "
        "and tests/conformance/sgp33_v1.2_card_options.tsv and the option rows of design/coverage.tsv; tools/conformance.py "
        "holds it to the tests it names. {counts}.")
# Built tests that perform a row whole, by its case.
BUILT = {
    "7.1": "test_tca_cases.py:run_case; the TCA cases that apply, tests/conformance/tca_v3.4.tsv",
    "4.2.2.2.1": "test_sd_metadata.c:test_sequences; its eleven sequences",
}
# Rows that apply by Table 5 and that the document itself leaves without a case for this card.
NOT_APPLICABLE = {
    "4.2.13.2.2": ("SGP.33-1 v1.2 page 40: \"This test case is FFS\"; the SGP.23 v1.14 case it names (page 116) holds an "
                   "integrated eUICC's treProperties (isIntegrated '1'), and this card answers O_E_INTEGRATED N"),
    # Table 5 lists these three, and the body of the document voids them.
    "4.2.16.2.2": "SGP.33-1 v1.2 page 54: \"4.2.16.2.2 VOID\" (Table 5's TC_eUICC_ES10b.eUICCPackageResultsList has no sequence)",
    "4.2.19.2.5": "SGP.33-1 v1.2 page 60: \"4.2.19.2.5 VOID\" (Table 5's CancelSession of the indirect download has no sequence)",
    "4.2.19.2.6": "SGP.33-1 v1.2 page 60: \"4.2.19.2.6 VOID\" (Table 5's CancelSession of the indirect download, its error cases, has no sequence)",
}
# Clauses whose functions are eUICC Packages and eIM configuration, and 4.2.26 (GetCertificates), which needs an eIM.
EIM_CASES = re.compile(r"^4\.2\.(2[4-9]|3\d)\.|^4\.2\.16\.2\.2$|^4\.2\.19\.2\.[56]$")


def rows(path: pathlib.Path) -> list[list[str]]:
    return [line.split("\t") for line in path.read_text(encoding="ascii").splitlines() if line and not line.startswith("#")]


def false_terms(condition: str, answers: dict[str, bool]) -> list[tuple[str, bool]]:
    """Table 6's form, whole: IF (<option> [AND [NOT] <option>]...) THEN M ELSE N/A, where the first may be NOT; the
    terms that are false with these answers, each as (option, negated)."""
    m = re.fullmatch(r"IF \((.+)\) THEN M ELSE N/A", condition)
    if not m:
        raise ValueError(f"a condition that does not read: {condition}")
    false = []
    for term in m.group(1).split(" AND "):
        negated = term.startswith("NOT ")
        option = term[4:] if negated else term
        if option not in answers:
            raise ValueError(f"an option the card has not answered: {option}")
        if answers[option] == negated:
            false.append((option, negated))
    return false


def evaluate(condition: str, answers: dict[str, bool]) -> str:
    return "N/A" if false_terms(condition, answers) else "M"


def label(rows: dict[str, dict[str, str]], document: str, false: list[tuple[str, bool]]) -> tuple[str, str]:
    """A condition that gives N/A: not applicable when a NOT of an option the card has decides it (every term has to be
    true), else open or excluded by the rows of the options answered N (tools/conformance.py label_of)."""
    if any(negated for _, negated in false) or not false:
        return "not applicable", ""
    verdict, words = conformance.label_of(rows, document, sorted({option for option, _ in false}))
    return verdict, "; " + words


def main() -> int:
    problems: list[str] = []
    options = [r[0] for r in rows(DATA / "sgp33_v1.2_options.tsv")]
    card = {r[0]: r for r in rows(CARD)}
    if sorted(card) != sorted(options) or len(rows(CARD)) != len(options):
        problems.append(f"the card's answers {sorted(card)} are not Table 4's options {sorted(options)}, each once")
    answers = {name: r[1] == "Y" for name, r in card.items()}
    for name, r in card.items():
        if r[1] not in ("Y", "N"):
            problems.append(f"{name}: answer {r[1]}")
        if r[2].startswith("test: "):
            for item in r[2][len("test: "):].split(", "):
                file, function = item.split(":")
                if not re.search(rf"^static (void|bool|unsigned) {function}\(", (ROOT / "tests" / file).read_text(), re.M):
                    problems.append(f"{name}: {item} does not exist")
        elif not r[2].startswith("reason: "):
            problems.append(f"{name}: neither a test nor a reason")
    conditions = {item: condition for item, condition in rows(DATA / "sgp33_v1.2_conditions.tsv")}
    # The rows Table 5 marks "SGP.23": their applicability is SGP.23 v1.14's, with SGP.23's options.
    sgp23 = {(case, scope): status for case, scope, status, _page in rows(DATA / "sgp23_v1.14_rows.tsv")}
    sgp23_conditions = {item: condition for item, condition in rows(DATA / "sgp23_v1.14_conditions.tsv")}
    sgp23_answers = {r[0]: r[1] == "Y" for r in rows(CARD_SGP23)}
    named = {o for c in sgp23_conditions.values() for o in re.findall(r"O_[A-Z0-9_]+", c)}
    if sorted(named) != sorted(sgp23_answers):
        problems.append(f"SGP.23 v1.14's options {sorted(named)} are not answered once each: {sorted(sgp23_answers)}")
    verdicts = {r[0]: r[1] for r in rows(VERDICTS)} if VERDICTS.exists() else {}
    table = rows(DATA / "sgp33_v1.2_applicability.tsv")
    parts = {case: sum(1 for r in table if r[0] == case) for case in {r[0] for r in table}}
    # The record's outcomes by row: a case function of a part (case_4_2_20_2_2_2) is the row "<case>/<part>".
    outcomes: dict[str, list[tuple[str, str]]] = {}
    for r in rows(SEQUENCES) if SEQUENCES.exists() else []:
        clause = r[1]
        head, _, last = clause.rpartition(".")
        if clause not in parts and parts.get(head, 1) > 1:
            clause = f"{head}/{last}"
        outcomes.setdefault(clause, []).append((r[3], r[4] if len(r) > 4 else ""))
    seen: dict[str, int] = {}
    derived = [""]
    sheet_rows = conformance.sheet(ROOT / "design" / "coverage.tsv")
    for case, name, scope, _role, status, _env in table:
        seen[case] = seen.get(case, 0) + 1
        clause = case if parts[case] == 1 else f"{case}/{seen[case]}"
        title = name + ("" if scope == "all" else f" (sequences {scope})")
        verdict = "not applicable"
        if status in conditions:
            value = evaluate(conditions[status], answers)
            why = f"{status} gives {value}"
            if value == "N/A":
                verdict, words = label(sheet_rows, "GSMA SGP.33-1", false_terms(conditions[status], answers))
                why += words
        elif status == "SGP.23":
            own = sgp23.get((case, scope))
            if own is None:
                problems.append(f"{clause}: no row of SGP.23 v1.14 for it in tools/data/sgp23_v1.14_rows.tsv")
                continue
            value = own if own == "M" else evaluate(sgp23_conditions[own], sgp23_answers)
            why = f"SGP.23: SGP.23 v1.14 gives {own}" + (f", which gives {value}" if own != "M" else "")
            if value == "N/A":
                verdict, words = label(sheet_rows, "GSMA SGP.23", false_terms(sgp23_conditions[own], sgp23_answers))
                why += words
        elif status in ("M", "NA"):
            value = {"M": "M", "NA": "N/A"}[status]
            why = status
        else:
            problems.append(f"{clause}: applicability {status}")
            continue
        if value == "N/A":
            derived.append(f"{clause}\t{title}\t{verdict}\t{why}")
        elif case in NOT_APPLICABLE:
            derived.append(f"{clause}\t{title}\tnot applicable\t{NOT_APPLICABLE[case]}; {why}")
        elif case in BUILT:
            derived.append(f"{clause}\t{title}\ttranscribed\t{BUILT[case]}; {why}")
        elif clause in verdicts:
            held = outcomes.get(clause, [])
            found = [o for o in held if o[0] not in ("HELD", "NOT APPLICABLE")]
            if not held:
                problems.append(f"{clause}: a verdict row with no sequence in tests/conformance/sgp33_v1.2_sequences.tsv")
            elif any(o[0] != "FAILED" or not o[1].startswith(FINDING) for o in found):
                problems.append(f"{clause}: a verdict row whose recorded sequences are not all held: {sorted({o[0] for o in found})}")
            state = "finding" if found else "transcribed"
            derived.append(f"{clause}\t{title}\t{state}\t{verdicts[clause]}; {why}")
        elif EIM_CASES.match(case):
            derived.append(f"{clause}\t{title}\tpending\teIM: an eUICC Package or eIM configuration function; {why}")
        else:
            derived.append(f"{clause}\t{title}\tpending\tRSP: a function the card has, its sequences not a test; {why}")
    unknown = sorted(set(verdicts) - {line.split("\t")[0] for line in derived[1:]})
    if unknown:
        problems.append(f"tests/conformance/sgp33_v1.2_verdicts.tsv names rows Table 5 has not: {unknown}")
    derived[0] = HEAD.format(counts=conformance.counts_line([line.split("\t")[2] for line in derived[1:]]))
    text = "\n".join(derived) + "\n"
    if "--write" in sys.argv[1:]:
        TABLE.write_text(text, encoding="ascii")
    elif not TABLE.exists() or TABLE.read_text(encoding="ascii") != text:
        problems.append("tests/conformance/sgp33_v1.2.tsv is not what the tables and the card's options give (test_sgp33_table.py --write, and read the difference)")
    for problem in problems:
        print("FAILED", problem)
    counts = {v: sum(1 for line in derived[1:] if conformance.kind_of(line.split("\t")[2]) == v)
              for v in ("transcribed", "finding", "not applicable", "open", "excluded", "pending")}
    rsp = sum(1 for line in derived[1:] if line.split("\t")[3].startswith("RSP:"))
    print(f"SGP.33-1 v1.2 Table 5: {len(derived) - 1} rows; {counts['transcribed']} transcribed, {counts['finding']} a finding, {counts['not applicable']} not "
          f"applicable, {counts['open']} open, {counts['excluded']} excluded, {counts['pending']} pending ({rsp} RSP, {counts['pending'] - rsp} eIM); {len(card)} options answered")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
