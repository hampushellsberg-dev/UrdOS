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

"""urdos-build: one setting of a configuration changed in its text, the rest of the text as it was.

The window's fields change the file through here, so that a file filled in by fields keeps the comments, the order and the
spacing its user gave it. `apply` works out what the configuration has to say after the change (on the parsed dictionary),
edits the text, and reads the edited text back: where the two differ, or the text has a form this reader does not follow
(a dotted or quoted key, a table it cannot find), the whole text is written anew by tomlw and the answer says so
(`comments_kept` False). What the text says after a change is therefore never left to the editing below.
"""
from __future__ import annotations

import copy
import re
import tomllib
from dataclasses import dataclass
from typing import Any

from . import tomlw

Path = list[Any]  # names of tables and keys, and the numbers of items of a list

PART = re.compile(r"[^.\[\]]+|\[\d+\]")
HEADER = re.compile(r"[ \t]*(\[\[?)[ \t]*([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)[ \t]*(\]\]?)")
PAIR = re.compile(r"[ \t]*([A-Za-z0-9_-]+)[ \t]*=[ \t]*")


class Unfollowed(Exception):
    """The text has a form the editing does not follow: it is written anew."""


def path_of(text: str) -> Path:
    """`isd_a.keys[0].components[1].data`, as a refusal names a place, to its parts."""
    parts = PART.findall(text)
    if not text or "".join(p if p.startswith("[") else "." + p for p in parts).lstrip(".") != text:
        raise ValueError(f"{text!r} names no place of a configuration")
    return [int(p[1:-1]) if p.startswith("[") else p for p in parts]


# ---- the dictionary ----

def changed(data: dict[str, Any], path: Path, value: Any, remove: bool) -> dict[str, Any]:
    """A copy of `data` with the value at `path` set, or taken out. Tables on the way are made; an item is added to a list
    only right after its last one."""
    out = copy.deepcopy(data)
    at: Any = out
    for part, following in zip(path, path[1:]):
        if isinstance(part, int):
            if not isinstance(at, list) or part > len(at):
                raise ValueError("no such item")
            if part == len(at):
                if remove:
                    return out
                at.append([] if isinstance(following, int) else {})
            at = at[part]
            continue
        if not isinstance(at, dict):
            raise ValueError(f"{part}: not in a table")
        if part not in at:
            if remove:
                return out
            at[part] = [] if isinstance(following, int) else {}
        at = at[part]
    last = path[-1]
    if isinstance(last, int):
        if not isinstance(at, list) or last > len(at) or (remove and last == len(at)):
            raise ValueError("no such item")
        if remove and len(at) == 1 and isinstance(path[-2], str):
            return changed(data, path[:-1], None, True)  # no item left: the key goes too, as an empty list can mean something else
        if remove:
            del at[last]
        elif last == len(at):
            at.append(value)
        else:
            at[last] = value
    elif not isinstance(at, dict):
        raise ValueError(f"{last}: not in a table")
    elif remove:
        at.pop(last, None)
    else:
        at[last] = value
    return out


def lookup(data: Any, path: Path) -> Any:
    for part in path:
        data = data[part]
    return data


# ---- the text ----

@dataclass
class Statement:
    path: Path    # the table's whole path, or the key's
    header: bool
    start: int    # its first line's start
    end: int      # past its last line's end
    value: tuple[int, int] = (0, 0)


def value_end(text: str, at: int) -> int:
    """Past the value that starts at `at`: strings, brackets and the comments inside them followed."""
    depth = 0
    while at < len(text):
        ch = text[at]
        if ch in "\"'":
            if text.startswith(ch * 3, at):
                raise Unfollowed("a text of several lines")
            at += 1
            while at < len(text) and text[at] != ch:
                at += 2 if ch == '"' and text[at] == "\\" else 1
            at += 1
            if depth == 0:
                return at
            continue
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
            if depth == 0:
                return at + 1
        elif ch == "#":
            if depth == 0:
                break
            at = text.find("\n", at)
            if at < 0:
                raise Unfollowed("a list without its end")
            continue
        elif ch == "\n" and depth == 0:
            break
        at += 1
    while at > 0 and text[at - 1] in " \t\r":
        at -= 1
    return at


def line_end(text: str, at: int) -> int:
    end = text.find("\n", at)
    return len(text) if end < 0 else end + 1


def statements(text: str) -> list[Statement]:
    out: list[Statement] = []
    table: Path = []
    counts: dict[str, int] = {}
    latest: dict[str, int] = {}
    at = 0
    while at < len(text):
        line = text[at:line_end(text, at)]
        if not line.strip() or line.lstrip().startswith("#"):
            at += len(line)
            continue
        head = HEADER.match(text, at)
        if head:
            names = head.group(2).split(".")
            path: Path = []
            for i, name in enumerate(names):
                path.append(name)
                so_far = ".".join(names[:i + 1])
                if i == len(names) - 1 and head.group(1) == "[[":
                    parent = repr(path)
                    latest[so_far] = counts[parent] = counts.get(parent, -1) + 1
                    path.append(latest[so_far])
                elif so_far in latest and i < len(names) - 1:
                    path.append(latest[so_far])
            table = path
            end = line_end(text, head.end())
            out.append(Statement(path, True, at, end))
            at = end
            continue
        pair = PAIR.match(text, at)
        if not pair:
            raise Unfollowed("a key this reader does not follow")
        end = value_end(text, pair.end())
        out.append(Statement(table + [pair.group(1)], False, at, line_end(text, end), (pair.end(), end)))
        at = out[-1].end
    return out


def under(path: Path, top: Path) -> bool:
    return path[:len(top)] == top


def block(path: Path, value: dict[str, Any]) -> str:
    """A table with its header, as tomlw writes it."""
    name = ".".join(str(p) for p in path if not isinstance(p, int))
    return (f"[[{name}]]" if isinstance(path[-1], int) else f"[{name}]") + "\n" + tomlw.dumps(value, name + ".")


def put(text: str, at: int, what: str, gap: bool) -> str:
    before, after = text[:at], text[at:]
    if before and not before.endswith("\n"):
        before += "\n"
    if gap and before.strip() and not before.endswith("\n\n"):
        before += "\n"
    if gap and after.strip() and not after.startswith("\n"):
        what += "\n"
    return before + what + after


def edited(text: str, path: Path, old: dict[str, Any], new: dict[str, Any], remove: bool) -> str:
    """The text with the one change made in it, or Unfollowed."""
    found = statements(text)
    # A key of its own, or the key whose list or inline table holds the place: its value is written again.
    for s in found:
        if not s.header and under(path, s.path):
            if remove and (s.path == path or s.path[-1] not in lookup(new, s.path[:-1])):
                return text[:s.start] + text[s.end:]
            return text[:s.value[0]] + tomlw.inline(lookup(new, s.path)) + text[s.value[1]:]
    if remove:
        # The last item of a list: the key goes, with every table of it.
        if isinstance(path[-1], int) and path[-1] == 0 and path[-2] not in lookup(new, path[:-2]):
            path = path[:-1]
        own = [i for i, s in enumerate(found) if under(s.path, path)]
        if not own or not found[own[0]].header or own != list(range(own[0], own[-1] + 1)):
            raise Unfollowed("a table in several places")
        # The comments right above the next table are that table's; those right above this one are its own.
        start, end = found[own[0]].start, found[own[-1]].end
        while start > 0:
            before = text.rfind("\n", 0, start - 1) + 1
            if not text[before:start].lstrip().startswith("#"):
                break
            start = before
        while end < len(text) and not text[end:line_end(text, end)].strip():
            end = line_end(text, end)
        return text[:start] + text[end:]
    # The first part of the path that is not there yet: a key goes into its table, a table after its family.
    depth = len(path)
    while depth > 1:
        try:
            lookup(old, path[:depth - 1])
            break
        except (KeyError, IndexError, TypeError):
            depth -= 1
    place = path[:depth]
    if len(path) > depth and isinstance(path[depth], int):
        place = path[:depth + 1]
    value = lookup(new, place)
    if isinstance(value, dict):
        family = place[:-1] if isinstance(place[-1], int) else place
        while family:
            own = [s for s in found if under(s.path, family)]
            if own:
                return put(text, own[-1].end, block(place, value), True)
            family = family[:-1]
        return put(text, len(text), block(place, value), True)
    table, line = place[:-1], f"{tomlw.key(place[-1])} = {tomlw.inline(value)}\n"
    pairs = [s for s in found if not s.header and s.path[:-1] == table]
    if pairs:
        return put(text, pairs[-1].end, line, False)
    for s in found:
        if s.header and s.path == table:
            return put(text, s.end, line, False)
    if not table:
        return put(text, found[0].start if found else len(text), line, False)
    raise Unfollowed("a table without a header")


def apply(text: str, place: str, value: Any = None, remove: bool = False) -> dict[str, Any]:
    """One change: `place` as a refusal names it, its new value or `remove`. Answers the text, what it says, and whether the
    user's comments and spacing are kept. tomllib.TOMLDecodeError when the text was no TOML before."""
    old = tomllib.loads(text)
    path = path_of(place)
    new = changed(old, path, value, remove)
    if new == old:
        return {"text": text, "values": old, "comments_kept": True}
    try:
        out = edited(text, path, old, new, remove)
        if tomllib.loads(out) == new:
            return {"text": out, "values": new, "comments_kept": True}
    except (Unfollowed, tomllib.TOMLDecodeError, KeyError, IndexError, TypeError):
        pass
    return {"text": tomlw.dumps(new), "values": new, "comments_kept": "#" not in text}
