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

"""UrdOS: every step of the TCA v3.4 test cases that apply now, given to the family of handler that carries it out.

The steps are tools/data/tca_v3.4_procedures.tsv (tools/tca_procedures.py, read from clause 8.2 of the eUICC Profile
Package Interoperability Test Specification v3.4). A step's text may hold several branches, by the version of the
package ("If Profile Package v2 is used:") and by the version of the format the card implements ("If TCA_VERSION IS
3.2, OR ABOVE:"); the branch is chosen here, once, for the card's TCA_VERSION 3.4.1 and the package's version, so that
no handler chooses one itself. TCA_VERSION is the supplier's item 1 of the test specification's clause 6.1.1 (page 26):
the version of the technical specification the eUICC implements, for this card 3.4.1; clause 6.2 (pages 45 and 46)
runs column 3.4 with packages of version 3 and, with O_PP_V2, column "3.x with O_PP_V2" with packages of version 2. A family is chosen by the step's direction and the start of the chosen text; a step no
family takes is a failure of this tool, never left over: `check` says how many each family has and fails on any step
without one, or with a branch that does not read.

Families: load (Load Profile Package, clause 6.10), pestatus (the eUICC's PEStatus answer to it), enable / disable
(clauses 6.11, 6.12), files (select and read the files of a DF and verify their FCP and content, clauses 6.6.4 and
6.6.5), command / answer (one command and what it returns), scp80 (a command over SCP80 and its PoR, clause 6.6.3),
suci (the test tool's own computation of a SUCI), repeat (steps done again).

A handler (one module per family, tools/tca_<family>.py) has two functions:
    claims(text: str) -> bool       True only when its forms read every sentence of the step's chosen text
    run(ctx: Context, step: Step) -> list[str]   what does not hold, nothing when the step holds; it raises Unread
                                    when the text does not read after all
It sends commands through ctx.card (tools/tca_card.py) and nothing else; an expectation comes from the step's text, the
package or a computation of its own, never from the card's answer. A command step leaves its exchange in ctx.last; the
answer step after it (Step.command names it) is held to that. A case's notes ("Note1: ...", "Note: ...") are on every
step of the case (Step.notes), as a step's text may say "See Note1" of a note another step carries.

Usage: tca_steps.py check [<v3|v2>]
       tca_steps.py show <case> [<v3|v2>]
"""
from __future__ import annotations

import pathlib
import re
import sys
from dataclasses import dataclass, field
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROCEDURES = ROOT / "tools" / "data" / "tca_v3.4_procedures.tsv"
TABLE = ROOT / "tests" / "conformance" / "tca_v3.4.tsv"
TCA_VERSION = (3, 4, 1)

FAMILIES = (
    ("load", r"^T -> eUICC$", r"Load Profile Package"),
    ("pestatus", r"^eUICC -> T$", r"(?i)pe ?status"),
    ("enable", r"<->", r"Enabl(e|ing) Profile Package"),
    ("disable", r"<->", r"Disabl(e|ing) Profile Package"),
    ("initialise", r"<->", r"(?i)Initiali[sz]e eUICC"),
    ("files", r"<->", r"(?i)^(Select|Read)\b"),
    ("scp80", r"", r"(?i)using SCP80|SCP80 protocol|\bPoR\b"),
    ("suci", r"^T$", r""),
    ("repeat", r"^-$", r"Repeat steps"),
    ("command", r"^T -> eUICC$", r"(?i)^(Send|Select)\b"),
    ("answer", r"^eUICC -> T$", r"(?i)(returns|responds|succeeds|fails|SW|response)"),
)
BRANCH = re.compile(r"(If (?:TCA_VERSION|Profile Package v\d)[^:]*:)", re.I)


class Unread(Exception):
    pass


def joined(text: str) -> str:
    """A step's lines as one text: a name cut at its hyphen joined again."""
    return re.sub(r"\s+", " ", re.sub(r"-\s*\|\s*", "-", text).replace(" | ", " ")).strip()


def holds(condition: str, package: str) -> bool:
    condition = condition.upper()
    for version in ("V2", "V3"):
        if f"PROFILE PACKAGE {version}" in condition and version.lower() != package:
            return False
    versions = [(int(a), int(b), int(c or 0)) for a, b, c in re.findall(r"(\d)\.(\d)(?:\.(\d))?", condition)]
    if not versions:
        return True
    if "ABOVE" in condition:
        return TCA_VERSION >= min(versions)
    if "BELOW" in condition or "BELLOW" in condition:
        return TCA_VERSION <= max(versions)
    return any(TCA_VERSION[:2] == v[:2] and (v[2] == 0 or TCA_VERSION[2] == v[2]) for v in versions)


def branch(text: str, package: str) -> str:
    """The text of the step for this card and package; the whole text when it has no branches."""
    text = joined(text)
    parts = BRANCH.split(text)
    if len(parts) == 1:
        return text
    chosen = [parts[i + 1].strip() for i in range(1, len(parts), 2) if holds(parts[i], package)]
    if len(chosen) != 1:
        raise Unread(f"{len(chosen)} branches hold of: {text[:120]}")
    # A heading the branches share before the first one ("Select all files in OPT USIM ...") goes with each.
    return (parts[0].strip() + " " + chosen[0]).strip()


def family(direction: str, text: str) -> str | None:
    for name, direction_rule, text_rule in FAMILIES:
        if re.search(direction_rule, direction) and (not text_rule or re.search(text_rule, text)):
            return name
    return None


@dataclass
class Step:
    case: str
    position: int          # 1 for the first row of the table: steps go by position (8.2.7.1 numbers two steps 5)
    number: str            # as the table writes it
    direction: str
    text: str              # the branch for the package's version and TCA_VERSION 3.4.1, its lines joined
    family: str
    notes: list[str] = field(default_factory=list)
    command: "Step | None" = None   # for an answer: the command step before it


@dataclass
class Context:
    case: str
    package: str           # "v3" or "v2"
    der: pathlib.Path      # the package's DER (tools/tca_build.py)
    elements: Any          # the package decoded with the module (tools/tca_check.py Package)
    identifications: dict  # an element's name as the case's list writes it -> its header's identification, from the source
    card: Any              # tools/tca_card.py Card
    last: tuple | None = None   # the last command's (apdu, data, sw)
    store: dict = field(default_factory=dict)   # what a step keeps for a later one (a received value, a counter)


NOTE = re.compile(r"\b(Note\s*\d*\s*:.*?)(?=\bNote\s*\d*\s*:|$)", re.S)


def cases_now(package: str) -> list[str]:
    rows = [line.split("\t") for line in TABLE.read_text(encoding="ascii").splitlines() if line and not line.startswith("#")]
    def applies(where: str, column: str) -> bool:
        m = re.search(re.escape(column) + r": ([^;]*)", where)
        return m is not None and not re.match(r"(N/A|C\d{3} gives N/A)", m.group(1))

    # Each version by its own column of Table 2: "3.4.1" for packages of version 3, "3.x with O_PP_V2" for version 2.
    column = "3.4.1" if package == "v3" else "3.x with O_PP_V2"
    # A case that runs now: transcribed (it held whole by RSP, tests/test_tca_table.py), or pending with no need of the applet runtime.
    return [r[0] for r in rows if (r[2] == "transcribed" or (r[2] == "pending" and "applet runtime" not in r[3].split(":")[0]))
            and applies(r[3], column)]


def steps(case: str, package: str) -> list[tuple[str, str, str, str]]:
    """(step, direction, the chosen text, family) of a case."""
    return [(s.number, s.direction, s.text, s.family) for s in case_steps(case, package)]


def case_steps(case: str, package: str) -> list[Step]:
    """The steps of a case, each with the case's notes and, for an answer, the command it answers."""
    out: list[Step] = []
    rows = [line.split("\t") for line in PROCEDURES.read_text(encoding="ascii").splitlines()[1:]]
    for position, (c, number, direction, text) in enumerate((r for r in rows if r[0] == case), start=1):
        chosen = branch(text, package)
        out.append(Step(case, position, number, direction, chosen, family(direction, chosen) or ""))
    notes = [m.group(1).strip() for step in out for m in NOTE.finditer(step.text)]
    last_command = None
    for step in out:
        step.notes = notes
        if step.family in ("command", "scp80") and step.direction.startswith("T"):
            last_command = step
        elif step.family in ("answer", "scp80") and step.direction.startswith("eUICC"):
            step.command = last_command
            # The answer to a command sent over SCP80 is the SCP80 handler's: it holds the secured packet's exchange.
            if last_command is not None and last_command.family == "scp80":
                step.family = "scp80"
    return out


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in ("check", "show"):
        print(__doc__)
        return 2
    if sys.argv[1] == "show":
        for number, direction, text, name in steps(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "v3"):
            print(f"{number:>3} {name or '?':10} {direction:12} {text[:150]}")
        return 0
    package = sys.argv[2] if len(sys.argv) > 2 else "v3"
    counts: dict[str, int] = {}
    problems = []
    for case in cases_now(package):
        try:
            for number, direction, text, name in steps(case, package):
                if not name:
                    problems.append(f"{case} step {number}: no family for {direction} {text[:100]}")
                counts[name] = counts.get(name, 0) + 1
        except Unread as error:
            problems.append(f"{case}: {error}")
    for problem in problems:
        print("FAILED", problem)
    print(f"TCA steps ({package}): {len(cases_now(package))} cases; " + ", ".join(f"{n} {k}" for k, n in sorted(counts.items(), key=lambda x: -x[1])))
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
