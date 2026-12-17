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

"""TOML written back from a configuration read by tomllib (the shell's SAVE, the GUI's save of a form): tables, arrays
of tables, strings, integers, booleans and lists. Comments of the file read are not kept. tomllib reads what this writes
into the same dictionary (tests/test_urdos_build_surfaces.py)."""
from __future__ import annotations

import datetime
import re
from typing import Any

BARE = re.compile(r"[A-Za-z0-9_-]+")


def key(name: str) -> str:
    return name if BARE.fullmatch(name) else string(name)


def string(text: str) -> str:
    out = []
    for ch in text:
        if ch in ('"', "\\"):
            out.append("\\" + ch)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\u{ord(ch):04X}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def inline(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        return string(value)
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()  # tomllib's dates and times (a datetime is a date)
    if isinstance(value, list):
        return "[" + ", ".join(inline(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{key(k)} = {inline(v)}" for k, v in value.items()) + " }"
    raise TypeError(f"no TOML value for {type(value).__name__}")


def dumps(value: dict[str, Any], prefix: str = "") -> str:
    """The document: plain values first, then each table and each array of tables (a list of tables, not empty)."""
    lines: list[str] = []
    subs: list[str] = []
    for k, v in value.items():
        name = prefix + key(k)
        if isinstance(v, dict):
            subs.append(f"\n[{name}]\n" + dumps(v, name + "."))
        elif isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
            for x in v:
                subs.append(f"\n[[{name}]]\n" + dumps(x, name + "."))
        else:
            lines.append(f"{key(k)} = {inline(v)}")
    return "\n".join(lines) + ("\n" if lines else "") + "".join(subs)
