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

"""UrdOS: "Repeat steps a-b above" of the TCA v3.4 test cases (8.2.4.8 steps 9 and 16), carried out.

The steps are the case's own, by the numbers its table writes (Step.number), and only those before the repeat: each
number in the range has to name exactly one earlier step, which runs again through the handler of its family
(tools/tca_<family>.py), claimed as it was the first time. What each of them does not hold is the repeat's. A step of
a family this file cannot run again (load, pestatus, enable: tools/tca_run.py's own) does not read.
"""
from __future__ import annotations

import importlib
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import tca_apdu as A  # noqa: E402
import tca_steps  # noqa: E402
from tca_steps import Unread  # noqa: E402

FORM = re.compile(r"Repeat steps (\d+) ?- ?(\d+) above\.?")
NOT_AGAIN = ("load", "pestatus", "enable", "repeat", "")


def claims(text: str) -> bool:
    m = FORM.fullmatch(text.strip())
    return m is not None and int(m.group(1)) <= int(m.group(2))


def run(ctx, step) -> list[str]:
    m = FORM.fullmatch(step.text.strip())
    if m is None or int(m.group(1)) > int(m.group(2)):
        raise Unread(f"not read: {step.text}")
    if A.skipping(ctx, step):
        return []
    first, last = int(m.group(1)), int(m.group(2))
    before = [s for s in tca_steps.case_steps(ctx.case, ctx.package) if s.position < step.position]
    chosen = []
    for number in range(first, last + 1):
        found = [s for s in before if s.number == str(number)]
        if len(found) != 1:
            raise Unread(f"step {number} is {len(found)} steps before the repeat")
        chosen.append(found[0])
    problems = []
    for again in chosen:
        if again.family in NOT_AGAIN:
            raise Unread(f"step {again.number} ({again.family or 'no family'}) is not run again here")
        module = importlib.import_module(f"tca_{again.family}")
        if not module.claims(again.text):
            raise Unread(f"step {again.number}'s handler does not claim its text")
        problems += [f"step {again.number} again: {p}" for p in module.run(ctx, again)]
    return problems
