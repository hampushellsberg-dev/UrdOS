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

"""UrdOS: the PEStatus step of a TCA v3.4 test case, read whole, and the card's answer held to it.

The step after "Load Profile Package" says what the eUICC answers (the EUICCResponse of the format, its clause 8.11). The
test specification writes it in a few forms, all read here: the plain answer ("eUICC responds with PEStatus containing
status ok (0) ... no profileInstallationAborted object ... no PE Identification"); a list ("eUICC responds with peStatus
containing: - status o <name> (<n>), OR o in the range of [1...11] or [31] ... - identification of <element> - offset
value The last eUICC response contains profileInstallationAborted object."); and the warnings written inline, one of
them with two statuses at once. "OR" between two whole answers makes them alternatives, either of which passes. A
sentence no form reads fails the step: nothing is left over. A status written by name and number is held to the named
values of the module (PEStatus, tools/data/PEDefinitions-3.4.1.asn). The element a step names is found by its header's
identification in the package's source (tools/tca_build.py), never by the card's answer.

The answer is what urdos-mkimage --package prints, or the ProfileInstallationResult of an RSP load printed the same
way: "status <n>[ identification <n>][ additional-information <n>][ offset <n>]" per PEStatus, then "installed" or
"not installed".
"""
from __future__ import annotations

import pathlib
import re
from dataclasses import dataclass, field

import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from tca_steps import Unread  # noqa: E402  (one exception for a text that does not read, whichever handler raises it)

MODULE = pathlib.Path(__file__).resolve().parent / "data" / "PEDefinitions-3.4.1.asn"


def named_statuses() -> dict[str, int]:
    text = MODULE.read_text(encoding="ascii")
    block = re.search(r"PEStatus ::= SEQUENCE \{\s*status INTEGER \{(.*?)\}", text, re.S).group(1)
    block = re.sub(r"/\*.*?\*/", "", block, flags=re.S)
    return {name: int(number) for name, number in re.findall(r"([a-z][a-z-]*)\s*\((\d+)\)", block)}


@dataclass
class Answer:
    """One answer the step allows."""

    ok: bool = False
    statuses: set[int] | None = None   # None: any status but ok
    elements: list[str] = field(default_factory=list)   # the PEStatus names one of these; none: the step names none
    additional: set[int] | None = None   # the additional-information allowed; None: not looked at
    no_additional: bool = False
    pair: tuple[int, int] | None = None   # two PEStatus, one with each additional-information
    offset: tuple[int, int] | None | bool = None   # False: not asked; True: present; (a, b): present, in a..b
    aborted: bool = False


RANGES = r"in the range of ((?:\[\d+(?:\.\.\.\d+)?\](?: or )?)+)"


def ranges(text: str) -> set[int]:
    out: set[int] = set()
    for a, b in re.findall(r"\[(\d+)(?:\.\.\.(\d+))?\]", text):
        out |= set(range(int(a), int(b or a) + 1))
    return out


def named(name: str, number: int, names: dict[str, int]) -> int:
    if names.get(name) != number:
        raise Unread(f"'{name} ({number})' is no named value of PEStatus.status")
    return number


def consume(pattern: str, text: str) -> tuple[re.Match, str]:
    m = re.match(r"\s*" + pattern, text, re.I)
    if m is None:
        raise Unread(f"not read: {text[:100]}")
    return m, text[m.end():]


def read_one(text: str, names: dict[str, int]) -> tuple[Answer, str]:
    """One answer from the start of text; the rest of text after it."""
    a = Answer()
    if re.match(r"\s*eUICC respon(?:ds|se) with PEStatus containing status ok \(0\)", text, re.I):
        _, text = consume(r"eUICC respon(?:ds|se) with PEStatus containing status ok \(0\)\.?", text)
        a.ok = True
        # 8.2.5.11 leaves this sentence out; "status ok (0)" says the installation went through all the same.
        m = re.match(r"\s*eUICC response contains no profileInstallationAborted object\.?", text, re.I)
        if m:
            text = text[m.end():]
        _, text = consume(r"eUICC response contains no PE Identification(?: object)?\.?", text)
        return a, text
    m = re.match(r"\s*eUICC respon(?:ds|se) with pe ?status containing:", text, re.I)
    if m:
        text = text[m.end():]
        m, text = consume(r"- status (.*?)(?= - identification| - additional-information| - offset| The last| eUICC response)", text)
        status = m.group(1).strip()
        options = [o.strip() for o in re.split(r",? OR o ", re.sub(r"^o ", "", status))]
        a.statuses = set()
        for option in options:
            if option == "different from (0)":
                a.statuses = None
                break
            r = re.fullmatch(RANGES, option)
            n = re.fullmatch(r"([a-z-]+) \((\d+)\)", option)
            if r:
                a.statuses |= ranges(r.group(1))
            elif n:
                a.statuses.add(named(n.group(1), int(n.group(2)), names))
            else:
                raise Unread(f"status not read: {option}")
        m = re.match(r"\s*- identification (?:of ([A-Za-z0-9-]+)|o ([A-Za-z0-9-]+) , OR o ([A-Za-z0-9-]+))", text)
        if m:
            a.elements = [x for x in m.groups() if x]
            text = text[m.end():]
        m = re.match(r"\s*- additional-information set to (?:to )?((?:'\d+'(?:, or )?)+)", text)
        if m:
            a.additional = {int(x) for x in re.findall(r"'(\d+)'", m.group(1))}
            text = text[m.end():]
        m = re.match(r"\s*- offset (?:value|with value between (\d+) and (\d+) inclusive\.)", text)
        a.offset = False
        if m:
            a.offset = (int(m.group(1)), int(m.group(2))) if m.group(1) else True
            text = text[m.end():]
        m = re.match(r"\s*The last eUICC response contains profileInstallationAborted object\.?", text)
        if m:
            a.aborted = True
            return a, text[m.end():]
        _, text = consume(r"eUICC response contains no profileInstallationAborted object\.?", text)
        return a, text
    m = re.match(r"\s*eUICC respon(?:ds|se) with PEStatus different from \(0\) and identification of ([A-Za-z0-9-]+)\.", text, re.I)
    if m:
        a.statuses, a.elements, a.offset = None, [m.group(1)], False
        _, text = consume(r"eUICC response contains no profileInstallationAborted object\.?", text[m.end():])
        return a, text
    m = re.match(r"\s*eUICC respon(?:ds|se) with PEStatus containing status \((\d+)\) ([a-z-]+) and identification of ([A-Za-z0-9-]+) and "
                 r"(no additional-information object|additional-information field set to '(\d+)')\.", text, re.I)
    if m:
        a.statuses = {named(m.group(2), int(m.group(1)), names)}
        a.elements, a.offset = [m.group(3)], False
        if m.group(5):
            a.additional = {int(m.group(5))}
        else:
            a.no_additional = True
        _, text = consume(r"eUICC response contains no profileInstallationAborted object\.?", text[m.end():])
        return a, text
    m = re.match(r"\s*eUICC responds with multiple PEStatus fields containing status \((\d+)\) ([a-z-]+) and identification of ([A-Za-z0-9-]+), "
                 r"one PEStatus with additional-information field set to '(\d+)' and another PEStatus with additional-information field set to '(\d+)'\.",
                 text, re.I)
    if m:
        a.statuses = {named(m.group(2), int(m.group(1)), names)}
        a.elements, a.offset = [m.group(3)], False
        a.pair = (int(m.group(4)), int(m.group(5)))
        _, text = consume(r"eUICC response contains no profileInstallationAborted object\.?", text[m.end():])
        return a, text
    raise Unread(f"no form reads: {text[:120]}")


def read(text: str) -> list[Answer]:
    """Every answer the step allows; Unread when any of it does not read."""
    names = named_statuses()
    text = re.sub(r"object(?=eUICC)", "object ", text)
    answers = []
    while True:
        answer, text = read_one(text, names)
        answers.append(answer)
        m = re.match(r"\s*OR\b", text)
        if not m:
            break
        text = text[m.end():]
    if text.strip():
        raise Unread(f"left over: {text.strip()[:120]}")
    return answers


def statuses_of(line: str) -> tuple[list[dict[str, int]], bool]:
    """urdos-mkimage's print of an installation: its PEStatus and whether it was installed."""
    parts = [p for p in line.split(";") if p]
    if not parts or parts[-1] not in ("installed", "not installed"):
        raise Unread(f"no answer of an installation in {line!r}")
    got = [{k: int(v) for k, v in re.findall(r"(status|identification|additional-information|offset) (\d+)", p)} for p in parts if p.startswith("status")]
    return got, parts[-1] == "installed"


def holds(answer: Answer, got: list[dict[str, int]], installed: bool, identifications: dict[str, int]) -> list[str]:
    """What of the answer the card's answer does not have; nothing when it holds."""
    if answer.ok:
        if not installed or len(got) != 1 or got[0].get("status") != 0 or "identification" in got[0]:
            return [f"not the plain ok: {got}, {'installed' if installed else 'not installed'}"]
        return []
    problems = []
    if answer.aborted == installed:
        problems.append("installed" if installed else "not installed")
    wanted = None
    if answer.elements:
        missing = [e for e in answer.elements if e not in identifications]
        if missing:
            return [f"the step names {missing}, which no element of the package is"]
        wanted = {identifications[e] for e in answer.elements}
    # The PEStatus the step is about: the last one when the installation ended; a warning before an ok otherwise.
    candidates = [g for g in got if g.get("status") != 0]
    if answer.aborted:
        candidates = candidates[-1:] if got and got[-1].get("status") != 0 else []

    def fits(g: dict[str, int], additional: set[int] | None) -> bool:
        return ((answer.statuses is None or g["status"] in answer.statuses)
                and (wanted is None or g.get("identification") in wanted)
                and (additional is None or g.get("additional-information") in additional)
                and (not answer.no_additional or "additional-information" not in g)
                and (answer.offset is False or ("offset" in g and (answer.offset is True or answer.offset[0] <= g["offset"] <= answer.offset[1]))))

    if answer.pair:
        if not all(any(fits(g, {x}) for g in candidates) for x in answer.pair):
            problems.append(f"not two PEStatus with additional-information {answer.pair}: {candidates}")
    elif not any(fits(g, answer.additional) for g in candidates):
        problems.append(f"no PEStatus as the step has it: {candidates}")
    if not answer.aborted and (not got or got[-1] != {"status": 0}):
        problems.append(f"the installation's last status is not ok: {got[-1:]}")
    return problems


def verdict(text: str, line: str, identifications: dict[str, int]) -> list[str]:
    """Nothing when one of the step's answers holds; else what each lacks."""
    got, installed = statuses_of(line)
    problems = []
    for k, answer in enumerate(read(text)):
        lacks = holds(answer, got, installed, identifications)
        if not lacks:
            return []
        problems.append(f"answer {k + 1}: " + "; ".join(lacks))
    return problems
