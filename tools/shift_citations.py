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

"""UrdOS: moves file:line citations written against sources without the licence header to the same lines
in sources that have it (tools/license_header.py puts the header in and moves every later line down).

A citation is PATH:N or PATH:N-M (PATH with a suffix, from the tree's root or a unique tail of a path in it, such as
pin.c or urdos/card.h), and in a table cell a bare :N or :N-M after a space, "(" or "," continues the last PATH of the
same cell. Each one is moved by the number of lines the header put in front of line N of the cited file, and only when
line N of the file in OLD is word for word line N + shift of the file in NEW; otherwise it is refused and left as it
is. Where the file changed in more places than its head (a generator that imports the header beside it), the line is
moved to the one the matching blocks of the two versions give (difflib), held to its text the same way and listed. A
citation of a file that has no header (vendor/, data), or that the header did not move, stays. A path that is not
in the tree (a copy elsewhere, k/tree/...) stays and is listed.

Usage: shift_citations.py --old OLD --new NEW [--base BASE] [--dry-run] FILE...
  OLD     the tree the citations were written against (its sources without the header)
  NEW     the tree with the header; the FILEs (paths from NEW's root) are rewritten there
  --base  touch only the lines of each FILE that OLD's copy of it has and BASE's has not: the rows added or
          changed since BASE, once they are brought into NEW
          (rows written against sources without the header)
  --dry-run  print what would change and write nothing
Run it once per table and per set of rows brought in: its check is that line N of OLD is the line it moves to in
NEW, which holds again for citations that were moved already, so a second run moves them a second time. Exit
status: 0 when nothing was refused, 1 when a citation was refused (each is printed with its reason), 2 on usage.
"""
from __future__ import annotations

import difflib
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import license_header  # noqa: E402

SUFFIXES = "c|h|inc|py|java|sh|pio|ld|S|md|html|build|txt|ini|toml|js|css|tsv|asn|json"
CITE = re.compile(rf"(?<![A-Za-z0-9_./:-])([A-Za-z0-9_][A-Za-z0-9_./-]*\.(?:{SUFFIXES})):(\d+)(?:-(\d+))?(?![\d])")
CONT = re.compile(r"(?<=[\s(,;])():(\d+)(?:-(\d+))?(?![\d:])")
TOKEN = re.compile(CITE.pattern + "|" + CONT.pattern)


class Tree:
    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        self.lines: dict[str, list[str] | None] = {}
        self._files: list[str] | None = None

    def files(self) -> list[str]:
        if self._files is None:
            self._files = sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*")
                                 if p.is_file() and not any(part in ("__pycache__", ".ruff_cache") or part.startswith("build")
                                                            for part in p.relative_to(self.root).parts[:-1]))
        return self._files

    def text(self, rel: str) -> list[str] | None:
        if rel not in self.lines:
            path = self.root / rel
            self.lines[rel] = path.read_text(encoding="utf-8", errors="replace").split("\n") if path.is_file() else None
        return self.lines[rel]


def resolve(path: str, new: Tree) -> list[str]:
    """The files of NEW a cited path names: itself, or every file whose path ends in /path."""
    if (new.root / path).is_file():
        return [path]
    tail = "/" + path
    found = [f for f in new.files() if f.endswith(tail)]
    # A short name that is also a file of vendor/ (platform.h, crypto.h) is the project's own when there is one.
    ours = [f for f in found if not f.startswith("vendor/")]
    return ours if ours and len(ours) < len(found) else found


def shift_of(rel: str, old: Tree, new: Tree) -> tuple[int, int] | str:
    """(the line number from which lines moved, 1-based; by how many) for a file, or why it cannot be said."""
    form, _ = license_header.form_of(rel)
    if form is None:
        return (1, 0)
    o, n = old.text(rel), new.text(rel)
    if o is None:
        return "not in the old tree"
    if n is None:
        return "not in the new tree"
    had, has = license_header.has_header(o, form), license_header.has_header(n, form)
    if had == has:
        return (1, 0)
    if had:
        return "the old file has the header and the new one has not"
    # The header put in front of the text, or in place of an earlier short one: when the rest of the file is the same,
    # the line from which old and new agree to the end says where lines moved from, and by how much.
    d = len(n) - len(o)
    if d > 0:
        b = len(o)
        while b > 0 and o[b - 1] == n[b - 1 + d]:
            b -= 1
        if b <= 60:
            return (b + 1, d)
    k = license_header.insert_at(n, form)
    size = len(license_header.header(form))
    # The tool puts a blank line after the header; a header put in by hand may have none.
    with_blank = len(n) > k + size and n[k + size] == "" and not (
        len(o) > k and o[k] == "" and len(n) > k + size + 1 and n[k + size + 1] != "")
    return (k + 1, size + (1 if with_blank else 0))


def matched(rel: str, old: Tree, new: Tree, cache: dict) -> dict[int, int]:
    """Old line to new line (1-based) by the matching blocks of the two versions, for a file that changed in more places
    than its head (a generator given its import of the header beside it)."""
    if rel not in cache:
        o, n = old.text(rel), new.text(rel)
        m: dict[int, int] = {}
        if o is not None and n is not None:
            for blk in difflib.SequenceMatcher(None, o, n, autojunk=False).get_matching_blocks():
                for i in range(blk.size):
                    m[blk.a + i + 1] = blk.b + i + 1
        cache[rel] = m
    return cache[rel]


def head_only(rel: str, old: Tree, new: Tree) -> bool:
    """The two versions differ only in their first lines (the header): the rest of the file is the same."""
    o, n = old.text(rel), new.text(rel)
    d = len(n) - len(o)
    if d < 0:
        return False
    b = len(o)
    while b > 0 and o[b - 1] == n[b - 1 + d]:
        b -= 1
    return b <= 60


def moved(n: int, start: int, by: int) -> int:
    return n + by if n >= start else n


class Shifter:
    def __init__(self, old: Tree, new: Tree) -> None:
        self.old, self.new = old, new
        self.moved = self.same = self.left = 0
        self.refused: list[str] = []
        self.notes: list[str] = []
        self.cache: dict = {}

    def one(self, where: str, path: str, first: int, last: int | None) -> tuple[str, int, int | None] | None:
        """The cited path's file and the moved numbers, or None (left as it is; the reason recorded)."""
        names = resolve(path, self.new)
        if not names:
            self.left += 1
            self.notes.append(f"{where}: {path}: not a file of the tree, left")
            return None
        xs = [first] if last is None else [first, last]
        found: dict[str, tuple[int, ...]] = {}
        diffed: set[str] = set()
        reasons = []
        for rel in names:
            s = shift_of(rel, self.old, self.new)
            if license_header.form_of(rel)[0] is None:
                found[rel] = tuple(xs)              # no header ever (vendor/, data): it stays, nothing to compare
                continue
            o, n = self.old.text(rel), self.new.text(rel)
            if isinstance(s, str):
                reasons.append(f"{rel}: {s}")
                continue
            bad = [x for x in xs if not 1 <= x < len(o) + (o[-1] != "")]
            if bad:
                reasons.append(f"{rel}: line {bad[0]} is not in the old file ({len(o) - 1} lines)")
                continue
            ys = tuple(moved(x, *s) for x in xs)
            if all(y <= len(n) and o[x - 1] == n[y - 1] for x, y in zip(xs, ys)):
                found[rel] = ys
                continue
            # More changed than the head (a generator given its import of the header beside it): the line its
            # matching block puts it on, held to its text all the same. Never for a file whose only change is its head:
            # there the shift is exact, and a line that does not match is refused.
            if head_only(rel, self.old, self.new):
                reasons.append(f"{rel}: the old line is not the new line {ys[0]}")
                continue
            m = matched(rel, self.old, self.new, self.cache)
            if all(x in m for x in xs):
                found[rel] = tuple(m[x] for x in xs)
                diffed.add(rel)
                continue
            reasons.append(f"{rel}: the old line is not the new line {ys[0]}, and no matching line")
        if not found:
            self.refused.append(f"{where}: {path}:{first}{'' if last is None else f'-{last}'}: refused: " + "; ".join(reasons))
            return None
        if len(set(found.values())) != 1:
            self.refused.append(f"{where}: {path}:{first}: refused: names {len(names)} files that move differently: "
                                + ", ".join(found))
            return None
        rel, ys = next(iter(found.items()))
        if len(names) > 1:
            self.notes.append(f"{where}: {path} names {len(names)} files ({', '.join(names)}); all move alike")
        if rel in diffed:
            self.notes.append(f"{where}: {path}:{first}: {rel} changed beyond its head; moved by its matching lines")
        a, b2 = ys[0], (None if last is None else ys[1])
        if (a, b2) == (first, last):
            self.same += 1
        else:
            self.moved += 1
        return rel, a, b2

    def line(self, where: str, text: str) -> str:
        out = []
        for cell in text.split("\t"):
            current: str | None = None

            def sub(m: re.Match) -> str:
                nonlocal current
                if m.group(1) is not None:
                    path, first, last = m.group(1), int(m.group(2)), m.group(3)
                    current = path
                else:
                    if current is None:
                        return m.group(0)
                    path, first, last = current, int(m.group(5)), m.group(6)
                r = self.one(where, path, first, None if last is None else int(last))
                if r is None:
                    return m.group(0)
                _, a, b = r
                head = path if m.group(1) is not None else ""
                return f"{head}:{a}" + ("" if b is None else f"-{b}")
            out.append(TOKEN.sub(sub, cell))
        return "\t".join(out)


def main(argv: list[str]) -> int:
    args = list(argv)
    old = new = base = None
    dry = False
    files: list[str] = []
    try:
        while args:
            a = args.pop(0)
            if a == "--old":
                old = pathlib.Path(args.pop(0)).resolve()
            elif a == "--new":
                new = pathlib.Path(args.pop(0)).resolve()
            elif a == "--base":
                base = pathlib.Path(args.pop(0)).resolve()
            elif a == "--dry-run":
                dry = True
            elif a in ("-h", "--help"):
                print(__doc__)
                return 0
            else:
                files.append(a)
    except IndexError:
        print(__doc__)
        return 2
    if old is None or new is None or not files:
        print(__doc__)
        return 2
    shifter = Shifter(Tree(old), Tree(new))
    changed_files = 0
    for rel in files:
        path = new / rel
        text = path.read_text(encoding="utf-8")
        mine: set[str] | None = None
        if base is not None:
            copy = old / rel
            kept = set((base / rel).read_text(encoding="utf-8").split("\n")) if (base / rel).is_file() else set()
            mine = set(copy.read_text(encoding="utf-8").split("\n")) - kept if copy.is_file() else set()
        lines = text.split("\n")
        out = []
        for i, line in enumerate(lines, 1):
            if mine is not None and line not in mine:
                out.append(line)
                continue
            out.append(shifter.line(f"{rel}:{i}", line))
        new_text = "\n".join(out)
        if new_text != text:
            changed_files += 1
            if dry:
                for i, (a, b) in enumerate(zip(lines, out), 1):
                    if a != b:
                        print(f"{rel}:{i}\n  - {a[:300]}\n  + {b[:300]}")
            else:
                path.write_text(new_text, encoding="utf-8")
    for note in shifter.notes:
        print("note:", note)
    for r in shifter.refused:
        print(r)
    print(f"{shifter.moved} citations moved, {shifter.same} not moved by the header, {shifter.left} left (not in the tree), "
          f"{len(shifter.refused)} refused; {changed_files} files {'would change' if dry else 'changed'}")
    return 1 if shifter.refused else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
