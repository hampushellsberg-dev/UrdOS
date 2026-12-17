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

"""UrdOS tests: tools/wrap_pin.py on trees of its own: each revision form against the option applet_runtime
off and on by default, a wrap of another kind, an unreadable option, and the tree's own wraps."""
import os
import pathlib
import subprocess
import sys
import tempfile

TREE = pathlib.Path(__file__).resolve().parent.parent
TOOL = TREE / "tools" / "wrap_pin.py"
failed = 0


def check(ok: bool, what: str, detail: str = "") -> None:
    global failed
    if not ok:
        failed += 1
        if failed <= 200:
            print(f"FAIL: {what}: {detail[:400]}")


OPTIONS = ("option('applet_runtime', type: 'boolean', value: {v},\n       description: 'the runtime')\n")
WRAP = "# a comment as the licence header has it\n[wrap-git]\nurl = https://example.test/VefrRT.git\n{rev}depth = 1\ndirectory = urdos-rt\n"


def run(root: pathlib.Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(TOOL), str(root)], capture_output=True, text=True, timeout=60)


with tempfile.TemporaryDirectory() as scratch:
    root = pathlib.Path(scratch)
    (root / "subprojects").mkdir()
    cases = [  # (revision line, option default, expected exit, words the output must hold)
        ("revision = head\n", "false", 0, "0 breaking"),
        ("", "false", 0, "0 breaking"),
        ("revision = HEAD\n", "false", 0, "0 breaking"),
        ("revision = head\n", "true", 1, "revision head pins nothing"),
        ("", "true", 1, "no revision pins nothing"),
        ("revision = v1.0.0\n", "true", 0, "0 breaking"),
        ("revision = v1.0.0\n", "false", 0, "0 breaking"),
        ("revision = " + "0123456789abcdef" * 2 + "01234567\n", "true", 0, "0 breaking"),
        ("revision = main\n", "false", 1, "'main' is no release tag"),
        ("revision = v1.0\n", "true", 1, "'v1.0' is no release tag"),
        ("revision = 1.0.0\n", "true", 1, "'1.0.0' is no release tag"),
        ("revision = v1.0.0-rc1\n", "true", 1, "'v1.0.0-rc1' is no release tag"),
        ("revision = VEFRRT-TAG-NOT-SET\n", "false", 1, "'VEFRRT-TAG-NOT-SET' is no release tag"),
        ("revision = " + "0123456789ABCDEF" * 2 + "01234567\n", "true", 1, "is no release tag"),
    ]
    for rev, default, want, words in cases:
        (root / "meson_options.txt").write_text(OPTIONS.format(v=default), encoding="utf-8")
        (root / "subprojects" / "urdos-rt.wrap").write_text(WRAP.format(rev=rev), encoding="utf-8")
        done = run(root)
        check(done.returncode == want and words in done.stdout, f"{rev.strip() or 'no revision'}, default {default}: "
              f"exit {want}", done.stdout + done.stderr)
    # A wrap of another kind is not the rule's.
    (root / "subprojects" / "urdos-rt.wrap").unlink()
    (root / "subprojects" / "other.wrap").write_text("[wrap-file]\ndirectory = other\nsource_url = https://example.test/o.tar.gz\n",
                                                    encoding="utf-8")
    (root / "meson_options.txt").write_text(OPTIONS.format(v="true"), encoding="utf-8")
    done = run(root)
    check(done.returncode == 0, "a [wrap-file] is left alone", done.stdout + done.stderr)
    # No single option applet_runtime: exit 2, never a pass.
    (root / "meson_options.txt").write_text("option('other', type: 'boolean', value: true, description: 'x')\n", encoding="utf-8")
    done = run(root)
    check(done.returncode == 2 and "applet_runtime" in done.stderr, "no option applet_runtime: exit 2", done.stdout + done.stderr)

# The tree's own wraps hold the rule.
done = run(TREE)
check(done.returncode == 0, "the tree's own wraps", done.stdout + done.stderr)

print(f"wrap_pin: {failed} failed")
sys.exit(1 if failed else 0)
