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

"""UrdOS test: the verdict of each test case of the TCA test specification v3.4 for this card.

Usage: test_tca_table.py [--write]

Holds tests/conformance/tca_v3.4_card_options.tsv to Table 1 (every option answered once) and to
the build (a switch row to its SERVICE_* in core/src/pkg_build.c, a test row to a function that
exists), evaluates the condition of every cell with those answers (refusing any word it cannot
read), and derives each test case's verdict from tools/data/tca_v3.4_*.tsv:

  not applicable  VOID in Table 2, or N/A in the 3.4.1 column and, since the card takes packages
                  of version 2 (O_PP_V2), in the column "3.x with O_PP_V2" as well, for the document's own
                  reasons only: N/A or X in Table 2, or a condition on a behaviour the card chose (a NOT of an
                  option it has)
  open: <rows>    such a case that applies once options the card answers N are built: the rows of
                  design/coverage.tsv for those options (A3 to A47), none an exclusion (row A110, C31)
  excluded: <Xn>  such a case that needs an option whose row stands under an exclusion
  pending         it applies in one of them (M or O), with the card's answers or once the options
                  a build can add or the document mandates are there (the last column of the
                  answers names the part that has them), and names the parts it runs with: the
                  package is loaded by the procedures of RSP (clause 6.10), a package with
                  PE-SecurityDomain needs the security domains, with PE-RFM OTA and those, with
                  PE-Application the applet runtime, and a case whose procedure sends INSTALL, LOAD
                  or DELETE (tools/data/tca_v3.4_procedures.tsv) the applet runtime's loader
  transcribed     a pending case that needs no part but those of BUILT, whose every package version held
                  whole by RSP in tests/conformance/tca_v3.4_verdicts.tsv (tests/test_tca_cases.py runs it offline
                  and holds it to that record); one that did not stays pending with the count it got

The derived table has to be tests/conformance/tca_v3.4.tsv as it stands, its header with the counts; --write writes it.
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import conformance  # noqa: E402  (the sheet's rows and the labels, tools/conformance.py)

DATA = ROOT / "tools" / "data"
CARD = ROOT / "tests" / "conformance" / "tca_v3.4_card_options.tsv"
TABLE = ROOT / "tests" / "conformance" / "tca_v3.4.tsv"
VERDICTS = ROOT / "tests" / "conformance" / "tca_v3.4_verdicts.tsv"
BUILT = {"OTA", "security domains", "RSP"}
COLUMN_341, COLUMN_PP_V2 = 7, 5
HEAD = ("# TCA test specification v3.4, Table 2: one row per test case: clause, title, verdict, where. Derived by "
        "tests/test_tca_table.py from tools/data/tca_v3.4_*.tsv, tests/conformance/tca_v3.4_card_options.tsv and the option "
        "rows of design/coverage.tsv; tools/conformance.py holds it to the tests it names; tests/conformance/NOTES.md has the "
        "readings. {counts}.")
SHEET_DOCUMENT = "TCA test specification"
# Words of a condition other than the options (clause 6.3.3).
WORDS = {"IF", "THEN", "ELSE", "AND", "NOT", "SUPPORTED", "M", "O", "N/A", "X"}
# The misprints of Table 3, each read as what it stands for; every one has to occur once in its condition.
MISPRINTS = {
    "C027": [("THEM", "THEN")],
    "C029": [("O_USIM_SUPPORTED", "O_USIM SUPPORTED")],
    "C065": [("THEM", "THEN")],
    "C068": [("O_GBA_ISIM_SUPPORTED", "O_GBA_ISIM SUPPORTED")],
    "C069": [("O_GBA_ISIM_SUPPORTED", "O_GBA_ISIM SUPPORTED")],
    "C078": [("THEM", "THEN")],
    "C079": [("THEM", "THEN")],
    "C080": [("THEM", "THEN")],
    "C081": [("THEM", "THEN")],
    "C083": [("O_GBA_ISIM_SUPPORTED", "O_GBA_ISIM SUPPORTED")],
}


def rows(path: pathlib.Path) -> list[list[str]]:
    return [line.split("\t") for line in path.read_text(encoding="ascii").splitlines() if line and not line.startswith("#")]


def switches() -> dict[str, int]:
    """SERVICE_* of the header check, each resolved to 0 or 1 through the URDOS_HAS_* of features.h."""
    has = {name: int(value) for name, value in re.findall(r"^#define (URDOS_HAS_[A-Z0-9_]+) ([01])\b",
                                                         (ROOT / "core/include/urdos/features.h").read_text(), re.M)}
    found: dict[str, int] = {}
    for name, value in re.findall(r"^#define (SERVICE_[A-Z0-9_]+) (\S+)", (ROOT / "core/src/pkg_build.c").read_text(), re.M):
        found[name] = int(value) if value in ("0", "1") else has[value]
    return found


def tokens(text: str, mnemonics: list[str]) -> list[tuple[str, str]]:
    """The words of a condition; an option is matched against Table 1's mnemonics, the longest first."""
    patterns = [(m, re.compile(r"\s+".join(re.escape(part) for part in m.split(" ")))) for m in sorted(mnemonics, key=len, reverse=True)]
    out: list[tuple[str, str]] = []
    at = 0
    while at < len(text):
        if text[at].isspace():
            at += 1
        elif text[at] in "()":
            out.append(("word", text[at]))
            at += 1
        elif text.startswith("O_", at):
            for mnemonic, pattern in patterns:
                m = pattern.match(text, at)
                if m and (m.end() == len(text) or not (text[m.end()].isalnum() or text[m.end()] == "_")):
                    out.append(("option", mnemonic))
                    at = m.end()
                    break
            else:
                raise ValueError(f"no option of Table 1 at {text[at:at + 40]!r}")
        else:
            m = re.compile(r"[A-Z/]+").match(text, at)
            if not m or m.group() not in WORDS:
                raise ValueError(f"a word of no condition at {text[at:at + 40]!r}")
            out.append(("word", m.group()))
            at = m.end()
    return out


def evaluate(text: str, mnemonics: list[str], support: dict[str, bool]) -> tuple[str, list[str]]:
    """IF <terms joined by AND> THEN <status> ELSE <status>: the status, and the terms that were false."""
    words = tokens(text, mnemonics)
    at = 0

    def take(*wanted: str) -> str:
        nonlocal at
        if at >= len(words) or (wanted and words[at][1] not in wanted):
            raise ValueError(f"expected {' or '.join(wanted)} in {text!r}")
        at += 1
        return words[at - 1][1]

    take("IF")
    bracket = at < len(words) and words[at] == ("word", "(")
    if bracket:
        take("(")
    false: list[str] = []
    while True:
        negated = False
        if words[at] == ("word", "NOT"):
            take("NOT")
            negated = True
        if words[at][0] != "option":
            raise ValueError(f"expected an option in {text!r}")
        option = words[at][1]
        at += 1
        if at < len(words) and words[at] == ("word", "NOT"):
            take("NOT")
            take("SUPPORTED")
            negated = not negated
        elif at < len(words) and words[at] == ("word", "SUPPORTED"):
            take("SUPPORTED")
        value = support[option] != negated
        if not value:
            false.append(f"{'NOT ' if negated else ''}{option} ({'Y' if support[option] else 'N'})")
        if at < len(words) and words[at] == ("word", "AND"):
            take("AND")
            continue
        break
    if bracket:
        take(")")
    take("THEN")
    then = take("M", "O", "N/A", "X")
    take("ELSE")
    otherwise = take("M", "O", "N/A", "X")
    if at != len(words):
        raise ValueError(f"words after the condition in {text!r}")
    return (otherwise if false else then), false


def main() -> int:
    # A tree may hold no design/, which this test reads;
    # there it is skipped (77).
    if not (ROOT / "design").is_dir():
        print("tca table: skipped: no design/ in this tree")
        return 77
    problems: list[str] = []
    table1 = [mnemonic for item, mnemonic in rows(DATA / "tca_v3.4_options.tsv") if mnemonic != "VOID"]
    card = {fields[0]: fields[1:3] for fields in rows(CARD)}
    pending = {fields[0]: fields[3] for fields in rows(CARD) if len(fields) > 3 and fields[3] != "-"}
    for option, part in pending.items():
        if not re.match(r"[^:]+: \S", part) or part.split(":")[0] not in conformance.PARTS or card[option][0] != "N":
            problems.append(f"{option}: a pending part '{part}' is for an option answered N, as 'applet runtime: why'")
    if sorted(card) != sorted(table1):
        problems.append(f"options answered and Table 1's differ: {sorted(set(card) ^ set(table1))}")
    known = switches()
    for option, (answer, basis) in card.items():
        if answer not in ("Y", "N"):
            problems.append(f"{option}: '{answer}' is neither Y nor N")
        elif basis.startswith("SERVICE_"):
            if basis not in known:
                problems.append(f"{option}: {basis} is no switch of core/src/pkg_build.c")
            elif known[basis] != (answer == "Y"):
                problems.append(f"{option}: answered {answer}, and {basis} is {known[basis]}")
        elif basis.startswith("test: "):
            m = re.fullmatch(r"test: (tests/[a-z_0-9]+\.(c|py)):([a-z_0-9]+)", basis)
            form = r"^static (void|bool|unsigned) {}\(" if m and m.group(2) == "c" else r"^def {}\("
            if not m or not re.search(form.format(m.group(3)), (ROOT / m.group(1)).read_text(), re.M):
                problems.append(f"{option}: {basis} names no function")
        elif not basis.startswith("reason: "):
            problems.append(f"{option}: '{basis}' is no switch, test or reason")
    support = {option: fields[0] == "Y" for option, fields in card.items()}
    # The card with every part: each pending option taken as built.
    later = {option: value or option in pending for option, value in support.items()}
    conditions = {key: text for key, text in rows(DATA / "tca_v3.4_conditions.tsv")}
    for key, fixes in MISPRINTS.items():
        for wrong, right in fixes:
            if conditions.get(key, "").count(wrong) != 1:
                problems.append(f"{key}: the misprint {wrong!r} is not there once; drop it from MISPRINTS")
            else:
                conditions[key] = conditions[key].replace(wrong, right)
    for key, text in conditions.items():
        if not text.startswith("VOID"):
            try:
                evaluate(text, table1, support)
            except ValueError as error:
                problems.append(f"{key}: {error}")

    def status(cell: str, answers: dict[str, bool]) -> tuple[str, str, list[str], list[tuple[str, bool]]]:
        """The status of a cell with these answers, why, the options whose answer decided it, and each with its NOT."""
        if cell in ("NA", "N/A"):
            return "N/A", "N/A in Table 2", [], []
        if cell in ("M", "O", "X"):
            return cell, f"{cell} in Table 2", [], []
        if re.fullmatch(r"O\.\d+", cell):
            return "O", f"{cell} in Table 2", [], []
        if conditions[cell].startswith("VOID"):
            raise ValueError(f"{cell} is VOID and named in Table 2")
        value, false = evaluate(conditions[cell], table1, answers)
        terms = [(f.split(" (")[0].replace("NOT ", ""), f.startswith("NOT ")) for f in false]
        return value, f"{cell} gives {value}" + (f", as {', '.join(false)}" if false else ""), [t[0] for t in terms], terms

    rows_of_sheet = conformance.sheet(ROOT / "design" / "coverage.tsv")

    def label(columns: list[tuple[str, list[tuple[str, bool]]]]) -> tuple[str, str]:
        """A case neither column gives M or O: open, excluded or not applicable (row A110), and which rows say so.

        Every condition of Table 3 is IF <terms joined by AND> THEN M ELSE N/A (evaluate refuses another form), so a
        column comes to apply only when every false term turns: a NOT of an option the card has never does (the
        document's own reason), an option answered N does once its row is built, unless that row is an exclusion."""
        kinds: list[tuple[str, str, str]] = []
        for value, terms in columns:
            if value in ("M", "O"):
                raise ValueError("a column that applies")
            if not terms or any(negated for _, negated in terms):
                kinds.append(("not applicable", "", ""))
                continue
            verdict, words = conformance.label_of(rows_of_sheet, SHEET_DOCUMENT, sorted({option for option, _ in terms}))
            kinds.append((conformance.kind_of(verdict), verdict, words))
        for kind in ("open", "excluded"):
            chosen = [k for k in kinds if k[0] == kind]
            if chosen:
                rows = sorted({r for k in chosen for r in k[1].split(": ")[1].split(", ")}, key=lambda r: (r[0], int(r[1:])))
                return f"{kind}: {', '.join(rows)}", "; ".join(dict.fromkeys(k[2] for k in chosen))
        return "not applicable", ""

    lists: dict[str, list[tuple[str, str, str, str]]] = {}
    for case, version, name, clause, file, how in rows(DATA / "tca_v3.4_elements.tsv"):
        lists.setdefault(case, []).append((version, name, file, how))
    procedures: dict[str, list[tuple[str, str]]] = {}
    for case, step, direction, text in rows(DATA / "tca_v3.4_procedures.tsv"):
        procedures.setdefault(case, []).append((direction, text))
    runs: dict[str, dict[str, tuple[str, str, str]]] = {}
    for case, version, offline, by_rsp, result in (rows(VERDICTS) if VERDICTS.exists() else []):
        runs.setdefault(case, {})[version] = (offline, by_rsp, result)
    derived = [""]
    for case, title, *cells in rows(DATA / "tca_v3.4_applicability.tsv"):
        if cells == ["VOID"]:
            derived.append(f"{case}\t{title}\tnot applicable\tVOID in Table 2")
            continue
        v3, why_v3, deciding_v3, terms_v3 = status(cells[COLUMN_341], support)
        v2, why_v2, deciding_v2, terms_v2 = status(cells[COLUMN_PP_V2], support) if support["O_PP_V2"] else ("N/A", "", [], [])
        why = f"3.4.1: {why_v3}" + (f"; 3.x with O_PP_V2: {why_v2}" if support["O_PP_V2"] else "")
        awaited: set[str] = set()
        if v3 not in ("M", "O") and v2 not in ("M", "O"):
            v3_later = status(cells[COLUMN_341], later)[0]
            v2_later = status(cells[COLUMN_PP_V2], later)[0] if later["O_PP_V2"] else "N/A"
            if v3_later not in ("M", "O") and v2_later not in ("M", "O"):
                try:
                    verdict, rows_named = label([(v3, terms_v3)] + ([(v2, terms_v2)] if support["O_PP_V2"] else []))
                except ValueError as error:
                    problems.append(f"{case}: {error}")
                    continue
                derived.append(f"{case}\t{title}\t{verdict}\t{why}" + (f"; {rows_named}" if rows_named else ""))
                continue
            # It applies once the pending options that decide it are built.
            awaited = {option for option in deciding_v3 + deciding_v2 if option in pending}
            v3, v2 = v3_later, v2_later
        versions = (["v3"] if v3 in ("M", "O") else []) + (["v2"] if v2 in ("M", "O") else [])
        elements = [(version, name, file, how) for version, name, file, how in lists.get(case, []) if version in versions]
        parts = {"RSP"} | {pending[option].split(":")[0] for option in awaited}
        needs = []
        for version, name, file, how in elements:
            if name.startswith("PE-SecurityDomain"):
                parts.add("security domains")
                needs.append(name)
            elif name.startswith("PE-RFM"):
                parts.update(("OTA", "security domains"))
                needs.append(name)
            elif name.startswith("PE-Application"):
                parts.add("applet runtime")
                needs.append(name)
        gaps = sorted({f"{name} ({how})" for version, name, file, how in elements if file == "-"})
        if not elements:
            gaps.append(f"the document gives no element list for the package of version {' or '.join(versions)}")
        # A step that sends GlobalPlatform's INSTALL, LOAD or DELETE to the card: the applet runtime's loader.
        sends = sorted({word for direction, text in procedures.get(case, []) if direction.startswith("T")
                        and "Load Profile Package" not in text
                        for word in re.findall(r"\bSend [^|]*?\b(INSTALL|LOAD|DELETE)\b", text)})
        if sends:
            parts.add("applet runtime")
        reason = "loaded by the procedures of RSP (clause 6.10)"
        if awaited:
            reason = "applies once " + " and ".join(f"{option} ({pending[option]})" for option in sorted(awaited)) + " is built; " + reason
        if needs:
            reason += "; its package has " + ", ".join(sorted(set(needs)))
        if sends:
            reason += "; its procedure sends " + ", ".join(sends) + " (the applet runtime's loader)"
        if gaps:
            reason += "; " + "; ".join(gaps)
        if parts <= BUILT:
            recorded = runs.pop(case, {})
            if set(recorded) != set(versions):
                problems.append(f"{case}: runs {sorted(versions)} apply, tca_v3.4_verdicts.tsv records {sorted(recorded)}")
            # Whole: every step held, or skipped where the case's own text skips it (8.2.4.8's "skip to step 25").
            held = {v: run for v, run in recorded.items() if re.fullmatch(r"[1-9]\d* held, 0 failed, 0 waiting(, \d+ skipped)?", run[1])}
            # A run the record took from elsewhere than the batch's own load says so (8.2.2.5: the load with its metadata).
            evidence = "; ".join(f"{v}: by RSP {recorded[v][1]}" + ("" if recorded[v][2].startswith("status") else f" ({recorded[v][2]})")
                                 + f", offline {recorded[v][0]}" for v in sorted(recorded))
            if recorded and len(held) == len(recorded):
                derived.append(f"{case}\t{title}\ttranscribed\ttest_tca_cases.py:run_case; {evidence}; {why}")
                continue
            reason += f"; not held whole by RSP ({evidence or 'no run recorded'})"
        derived.append(f"{case}\t{title}\tpending\t{', '.join(sorted(parts, key=conformance.PARTS.index))}: {reason}; {why}")
    if runs:
        problems.append(f"tca_v3.4_verdicts.tsv records cases that are no pending case of the parts built: {sorted(runs)}")
    derived[0] = HEAD.format(counts=conformance.counts_line([line.split("\t")[2] for line in derived[1:]], "test cases"))
    text = "\n".join(derived) + "\n"
    if "--write" in sys.argv[1:]:
        TABLE.write_text(text, encoding="ascii")
    elif TABLE.read_text(encoding="ascii") != text:
        problems.append("tests/conformance/tca_v3.4.tsv is not what the tables and the card's options give (test_tca_table.py --write, and read the difference)")
    for problem in problems:
        print("FAILED", problem)
    counts = {verdict: sum(1 for line in derived[1:] if conformance.kind_of(line.split("\t")[2]) == verdict)
              for verdict in ("not applicable", "open", "excluded", "pending", "transcribed")}
    print(f"TCA test specification v3.4: {len(derived) - 1} test cases; {counts['transcribed']} transcribed, "
          f"{counts['not applicable']} not applicable, {counts['open']} open, {counts['excluded']} excluded, "
          f"{counts['pending']} pending; {len(card)} options answered")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
