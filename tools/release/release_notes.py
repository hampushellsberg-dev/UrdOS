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
"""The release of a tag: its version, its notes and the notes as published (.github/workflows/build.yml; docs/releasing.md).

The page of a GitHub release is the message of the annotated tag, so the message is judged before anything is published:
the tag is <board>/v<version>, the board one this tree has a port of with a firmware build; the message opens with "UrdOS <tag>", lists at least one point, is not the commit's message and carries no trailer.

Usage: release_notes.py version                                     the version of meson.build
       release_notes.py check TAG NOTES COMMIT_MESSAGE [OUTPUT]     files; OUTPUT gets the page
       release_notes.py published NOTES BODY                        what the page says against what was checked
Exit 0: it holds; 1: refused, with the reason.
"""
from __future__ import annotations

import pathlib
import re
import sys

TREE = pathlib.Path(__file__).resolve().parents[2]
SIGNATURE = re.compile(r"\n?-----BEGIN (PGP|SSH) SIGNATURE-----\n.*?-----END \1 SIGNATURE-----\n?", re.DOTALL)
TRAILER = re.compile(r"^[A-Za-z][A-Za-z-]*-(?:[Bb]y|[Ss]ession):\s", re.MULTILINE)


class Refused(Exception):
    pass


def boards(tree: pathlib.Path = TREE) -> list[str]:
    """The boards a release can be for: those whose port builds a firmware."""
    return sorted(p.parent.name for p in (tree / "ports").glob("*/CMakeLists.txt"))


def version(tree: pathlib.Path = TREE) -> str:
    found = re.search(r"^project\('urdos', 'c',\n  version: '(\d+\.\d+\.\d+)',$", (tree / "meson.build").read_text(encoding="utf-8"), re.MULTILINE)
    if not found:
        raise Refused("meson.build names no version")
    return found.group(1)


def plain(text: str) -> str:
    """The text as a page keeps it: no signature, no space at the ends of lines, one newline at the end."""
    lines = [line.rstrip() for line in SIGNATURE.sub("\n", text.replace("\r\n", "\n")).split("\n")]
    return "\n".join(lines).strip("\n") + "\n"


def check(tag: str, notes: str, commit: str, own: str, known: list[str]) -> str:
    board, _, numbered = tag.partition("/")
    if board not in known:
        raise Refused(f"the tag is {tag}: <board>/v<version>, the board one of {', '.join(known)}")
    if numbered != f"v{own}":
        raise Refused(f"the tag is {tag} and meson.build says {own}")
    page = plain(notes)
    if page == plain(commit):
        raise Refused("the tag's message is the commit's: write the release notes into it")
    if page.split("\n", 1)[0] != f"UrdOS {tag}":
        raise Refused(f"the tag's message does not open with 'UrdOS {tag}'")
    if not re.search(r"^[-*] \S", page, re.MULTILINE):
        raise Refused("the tag's message lists nothing ('- ' at the start of a line)")
    if TRAILER.search(page):
        raise Refused("the tag's message carries a trailer")
    return page


def main(argv: list[str]) -> int:
    def read(name: str) -> str:
        return pathlib.Path(name).read_text(encoding="utf-8")
    try:
        if argv == ["version"]:
            print(version())
        elif argv[:1] == ["check"] and len(argv) in (4, 5):
            page = check(argv[1], read(argv[2]), read(argv[3]), version(), boards())
            if len(argv) == 5:
                pathlib.Path(argv[4]).write_text(page, encoding="utf-8")
            print(f"release notes of {argv[1]}: {page.count(chr(10))} lines")
        elif argv[:1] == ["published"] and len(argv) == 3:
            if plain(read(argv[1])) != plain(read(argv[2])):
                raise Refused("the page published is not the notes that were checked")
            print("the page is the notes")
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except Refused as why:
        print(f"REFUSED: {why}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
