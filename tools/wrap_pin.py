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

"""UrdOS: the pin of each git wrap in subprojects/. The applet runtime, VefrRT,
comes in as the meson subproject urdos-rt; its wrap names the repository and,
from the release that turns the runtime on, the release it takes. The rule:

- revision "head" (meson's value for the default branch, nothing pinned) or no revision: allowed only while the meson
  option applet_runtime is off by default (meson_options.txt), as in UrdOS 1.0.0;
- any other revision: a release tag v<major>.<minor>.<patch> or a commit of 40 hexadecimal digits.

A wrap of another kind than [wrap-git] is not this rule's. Usage: tools/wrap_pin.py [TREE]   (default: the tree this
file is in). Exit 0: every wrap holds the rule; 1: a wrap breaks it (each named); 2: meson_options.txt or a wrap could
not be read."""
import configparser
import pathlib
import re
import sys

TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
COMMIT = re.compile(r"[0-9a-f]{40}")
OPTION = re.compile(r"option\(\s*'applet_runtime'\s*,\s*type\s*:\s*'boolean'\s*,\s*value\s*:\s*(true|false)\s*,")


def runtime_default(root: pathlib.Path) -> bool:
    found = OPTION.findall((root / "meson_options.txt").read_text(encoding="utf-8"))
    if len(found) != 1:
        raise ValueError("meson_options.txt: no single boolean option applet_runtime with a value")
    return found[0] == "true"


def problems(root: pathlib.Path) -> list[str]:
    on = runtime_default(root)
    out = []
    for wrap in sorted((root / "subprojects").glob("*.wrap")):
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(wrap.read_text(encoding="utf-8"))
        if not parser.has_section("wrap-git"):
            continue
        name = wrap.relative_to(root).as_posix()
        revision = parser.get("wrap-git", "revision", fallback=None)
        if revision is None or revision.strip().lower() == "head":
            if on:
                shown = "no revision" if revision is None else "revision head"
                out.append(f"{name}: {shown} pins nothing, and the option applet_runtime is on by default: "
                           "a release that takes the runtime names its tag v<x.y.z> or a 40-digit commit")
        elif not (TAG.fullmatch(revision.strip()) or COMMIT.fullmatch(revision.strip())):
            out.append(f"{name}: revision {revision.strip()!r} is no release tag v<x.y.z>, no 40-digit commit and not head")
    return out


def main() -> int:
    root = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent
    try:
        found = problems(root)
    except (OSError, ValueError, configparser.Error) as e:
        print(f"wrap_pin: {e}", file=sys.stderr)
        return 2
    for line in found:
        print(f"WRAP NOT PINNED: {line}")
    n = len(list((root / "subprojects").glob("*.wrap"))) if (root / "subprojects").is_dir() else 0
    print(f"wrap_pin: {n} wraps, {len(found)} breaking the rule")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
