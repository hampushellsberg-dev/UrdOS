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

"""UrdOS test: which test cases of TS 103 481 v16.6 apply to the card.

Reads the specification's tables as tools/ts103481_spec.py wrote them (Table 4.1, the options; Table 4.2 a), the status
of each case; Table 4.2 b), the conditions) and the card's answers (tests/conformance/ts103481_v16.6_card_options.tsv),
holds the answers to the options one for one, each test row to a function that exists and each "same" row to the TCA
table's answer, evaluates every condition (failing on a word it cannot read), and derives each case's applicability:
M; or, where the condition gives N/A, "open: <rows>" when it gives M once the options the card answers N are built (the
rows of design/coverage.tsv for those options, A48 to A62, none an exclusion; row A110, C31), "excluded: <Xn>" when it
does only with an option whose row stands under an exclusion as well; or FFS as the table has it. The conditions of
Table 4.2 b) have no NOT, so a case they give N/A is always one of the two. The derived table has to be
tests/conformance/ts103481_v16.6.tsv as it stands, its header with the counts; --write writes it.

Then the verdicts (tests/conformance/ts103481_v16.6_verdicts.tsv): every case that applies has one row and no other case
has one; a "test:" row names a function that is in its file and is called there; a "pending:" row names the part it needs
(tools/conformance.py PARTS); a "finding:" row names the page of the register that records it.

Usage: test_ts103481_table.py [--write]
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import conformance  # noqa: E402  (the sheet's rows and the labels, tools/conformance.py)

DATA = ROOT / "tools" / "data"
CONF = ROOT / "tests" / "conformance"
DERIVED = CONF / "ts103481_v16.6.tsv"
VERDICTS = CONF / "ts103481_v16.6_verdicts.tsv"
TEST_ROW = re.compile(r"^test: (tests/[A-Za-z0-9_]+\.c):([A-Za-z0-9_]+)$")
PENDING_ROW = re.compile(r"^pending: (applet runtime|security domains|applet API)\b.+")
FINDING_ROW = re.compile(r"^finding: .+\(register page U[DX]-\d+\)$")
HEADER = ("# TS 103 481 v16.6 Table 4.2 a) with the card's answers to Table 4.1 and the option rows of design/coverage.tsv (derived "
          "by tests/test_ts103481_table.py; not edited by hand): clause, status in the table, applicability to the card, why, "
          "title. {counts}.")
SHEET_DOCUMENT = "ETSI TS 103 481"


def rows(path: pathlib.Path) -> list[list[str]]:
    return [line.split("\t") for line in path.read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]


class Condition:
    """IF <expression> THEN M ELSE N/A, the expression of option names, AND, OR and parentheses (Table 4.2 b))."""

    FORM = re.compile(r"^IF\s+(.*)\s+THEN\s+M\s+ELSE\s+N/A$", re.IGNORECASE)
    TOKEN = re.compile(r"\s*(\(|\)|AND\b|OR\b|O_[A-Za-z0-9_]+)")

    def __init__(self, name: str, text: str) -> None:
        m = self.FORM.match(text.strip())
        if not m:
            raise ValueError(f"{name}: not of the form IF ... THEN M ELSE N/A: {text!r}")
        self.tokens: list[str] = []
        at = 0
        expression = m.group(1)
        while at < len(expression):
            t = self.TOKEN.match(expression, at)
            if not t:
                if expression[at:].strip() == "":
                    break
                raise ValueError(f"{name}: a word it cannot read at {expression[at:]!r}")
            self.tokens.append(t.group(1))
            at = t.end()
        self.names = sorted({t for t in self.tokens if t.startswith("O_")})

    def value(self, answers: dict[str, bool]) -> bool:
        tokens = list(self.tokens)

        def expr() -> bool:
            left = term()
            while tokens and tokens[0] == "OR":
                tokens.pop(0)
                right = term()
                left = left or right
            return left

        def term() -> bool:
            left = factor()
            while tokens and tokens[0] == "AND":
                tokens.pop(0)
                right = factor()
                left = left and right
            return left

        def factor() -> bool:
            if not tokens:
                raise ValueError("an expression cut short")
            t = tokens.pop(0)
            if t == "(":
                v = expr()
                if not tokens or tokens.pop(0) != ")":
                    raise ValueError("a parenthesis not closed")
                return v
            if t.startswith("O_"):
                if t not in answers:
                    raise ValueError(f"{t} is no option of Table 4.1")
                return answers[t]
            raise ValueError(f"{t!r} where an option or a parenthesis belongs")

        v = expr()
        if tokens:
            raise ValueError(f"words left over: {tokens}")
        return v


def main() -> int:
    # A tree may hold no design/, which this test reads;
    # there it is skipped (77).
    if not (ROOT / "design").is_dir():
        print("ts103481 table: skipped: no design/ in this tree")
        return 77
    failures = 0

    def fail(text: str) -> None:
        nonlocal failures
        failures += 1
        print(f"FAILED {text}")

    options = [r for r in rows(DATA / "ts103481_v16.6_options.tsv") if r[1] != "Void"]
    mnemonics = [r[1] for r in options]
    answers_rows = rows(CONF / "ts103481_v16.6_card_options.tsv")
    if [r[0] for r in answers_rows] != mnemonics:
        fail("the answers are not Table 4.1's options one for one, in its order")
    answers: dict[str, bool] = {}
    tca = {r[0]: r[1] for r in rows(CONF / "tca_v3.4_card_options.tsv")}
    for mnemonic, answer, basis in answers_rows:
        if answer not in ("Y", "N"):
            fail(f"{mnemonic}: the answer is {answer!r}, not Y or N")
        answers[mnemonic] = answer == "Y"
        if basis.startswith("test: "):
            path, _, function = basis[6:].partition(":")
            source = (ROOT / path).read_text(encoding="utf-8") if (ROOT / path).exists() else ""
            if not re.search(rf"^(static )?void {re.escape(function)}\(", source, re.MULTILINE):
                fail(f"{mnemonic}: {basis[6:]} is no test function")
            if answer != "Y":
                fail(f"{mnemonic}: answered N on a test that shows the behaviour (a test row is a Y)")
        elif basis.startswith("same: tca "):
            other = basis[10:]
            if tca.get(other) != answer:
                fail(f"{mnemonic}: the TCA table answers {other} {tca.get(other)!r}, this one {answer!r}")
        elif not basis.startswith("reason: ") or answer != "N":
            fail(f"{mnemonic}: {basis!r} is no test, no TCA answer and no reason for N")
    conditions = {}
    for name, text in rows(DATA / "ts103481_v16.6_conditions.tsv"):
        if text.strip() == "Void":
            continue
        try:
            conditions[name] = Condition(name, text)
        except ValueError as error:
            fail(str(error))
    derived = []
    counts = {"M": 0, "open": 0, "excluded": 0, "FFS": 0}
    sheet_rows = conformance.sheet(ROOT / "design" / "coverage.tsv")

    def needed(c: Condition, answers_now: dict[str, bool], options: list[str]) -> list[str]:
        """Of the options turned Y in answers_now, those the condition still needs (all of them where any one would do)."""
        need = [o for o in options if not c.value({**answers_now, o: False})]
        return need or options
    for clause, _release, status, title in rows(DATA / "ts103481_v16.6_applicability.tsv"):
        if status == "M":
            applies, why = "M", "M in the table"
        elif status == "FFS":
            applies, why = "FFS", "FFS in the table: no requirement to test"
        elif status in conditions:
            c = conditions[status]
            try:
                applies = "M" if c.value(answers) else "N/A"
            except ValueError as error:
                fail(f"{clause}: {status}: {error}")
                continue
            given = ", ".join(f"{n} ({'Y' if answers.get(n) else 'N'})" for n in c.names)
            why = f"{status} gives {applies}, as {given}"
            if applies == "N/A":
                no = [n for n in c.names if not answers[n]]
                rows_of = {n: conformance.option_row(sheet_rows, SHEET_DOCUMENT, n) for n in no}
                if None in rows_of.values():
                    fail(f"{clause}: answered N with no row of design/coverage.tsv: {sorted(n for n, r in rows_of.items() if r is None)} (a NEW row)")
                    continue
                to_build = [n for n in no if not conformance.exclusion_of(sheet_rows, rows_of[n])]
                built = {**answers, **{n: True for n in to_build}}
                everything = {**built, **{n: True for n in no}}
                if c.value(built):
                    applies, words = conformance.label_of(sheet_rows, SHEET_DOCUMENT, needed(c, built, to_build))
                elif c.value(everything):
                    applies, words = conformance.label_of(sheet_rows, SHEET_DOCUMENT,
                                                          needed(c, everything, [n for n in no if n not in to_build]))
                else:
                    fail(f"{clause}: {status} gives N/A with every option answered Y")
                    continue
                why += "; " + words
        else:
            fail(f"{clause}: the status {status!r} is no condition of Table 4.2 b)")
            continue
        counts[conformance.kind_of(applies)] += 1
        derived.append(f"{clause}\t{status}\t{applies}\t{why}\t{title}")
    header = HEADER.format(counts=conformance.counts_line([line.split("\t")[2] for line in derived], "test cases"))
    text = header + "\n" + "".join(line + "\n" for line in derived)
    if "--write" in sys.argv[1:]:
        DERIVED.write_text(text, encoding="utf-8")
    elif not DERIVED.exists() or DERIVED.read_text(encoding="utf-8") != text:
        fail(f"{DERIVED.relative_to(ROOT)} is not what the tables and the card's options give (test_ts103481_table.py --write, and "
             "read the difference)")
    print(f"TS 103 481 v16.6: {len(derived)} test cases; {counts['M']} apply, {counts['open']} open, {counts['excluded']} excluded, "
          f"{counts['FFS']} FFS; "
          f"{len(answers)} options answered, {sum(answers.values())} Y")

    applies_to = [line.split("\t")[0] for line in derived if line.split("\t")[2] == "M"]
    verdict_rows = rows(VERDICTS) if VERDICTS.exists() else []
    if not VERDICTS.exists():
        fail(f"{VERDICTS.relative_to(ROOT)} is not there")
    seen: dict[str, str] = {}
    kinds = {"test": 0, "applet runtime": 0, "security domains": 0, "applet API": 0, "finding": 0}
    sources: dict[str, str] = {}
    for row in verdict_rows:
        if len(row) != 3 or not row[2].strip():
            fail(f"a verdict row that is not clause, verdict, evidence: {row[:2]}")
            continue
        clause, verdict, _evidence = row
        if clause in seen:
            fail(f"{clause}: two verdicts")
        seen[clause] = verdict
        if clause not in applies_to:
            fail(f"{clause}: a verdict for a case that does not apply to the card")
        test, pending = TEST_ROW.match(verdict), PENDING_ROW.match(verdict)
        if test:
            path, function = test.group(1), test.group(2)
            if path not in sources:
                sources[path] = (ROOT / path).read_text(encoding="utf-8") if (ROOT / path).exists() else ""
            if not re.search(rf"^static void {re.escape(function)}\(void\)$", sources[path], re.MULTILINE):
                fail(f"{clause}: {path}:{function} is no test function")
            elif not re.search(rf"^    {re.escape(function)}\(\);$", sources[path], re.MULTILINE):
                fail(f"{clause}: {path}:{function} is never called")
            elif function != "case_" + clause.replace(".", "_"):
                fail(f"{clause}: {function} is not named after the clause")
            kinds["test"] += 1
        elif pending:
            kinds[pending.group(1)] += 1
        elif FINDING_ROW.match(verdict):
            kinds["finding"] += 1
        else:
            fail(f"{clause}: {verdict[:60]!r} is no test, no pending part and no finding with its register page")
    for clause in applies_to:
        if clause not in seen:
            fail(f"{clause}: applies to the card and has no verdict")
    for path, source in sources.items():
        entry = re.search(r"^void (test_[A-Za-z0-9_]+)\(void\)$", source, re.MULTILINE)
        main = (ROOT / "tests" / "test_main.c").read_text(encoding="utf-8")
        if not entry or not re.search(rf"^    {re.escape(entry.group(1))}\(\);$", main, re.MULTILINE):
            fail(f"{path}: its entry is not called from tests/test_main.c")
    print(f"TS 103 481 v16.6 verdicts: {len(seen)} of {len(applies_to)} cases that apply; {kinds['test']} run as tests, "
          f"{len(seen) - kinds['test'] - kinds['finding']} pending (" + ", ".join(f"{k} {n}" for k, n in kinds.items() if k not in ("test", "finding")) + "), "
          f"{kinds['finding']} findings")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
