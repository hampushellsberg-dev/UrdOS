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
"""tools/release/release_notes.py held to what it lets onto a release page, and the workflow's actions held to a commit each."""
import pathlib
import re
import subprocess
import sys

TREE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TREE / "tools/release"))
import release_notes as rn  # noqa: E402

checks = failed = 0


def ok(value, what):
    global checks, failed
    checks += 1
    if not value:
        failed += 1
        print("FAILED", what)


def refused(part, *args):
    try:
        rn.check(*args)
    except rn.Refused as why:
        ok(part in str(why), f"refused for another reason than {part!r}: {why}")
    else:
        ok(False, f"not refused: {part}")


BOARDS = ["pico2"]
GOOD = "UrdOS pico2/v1.2.3\n\n## New\n\n- A thing.\n"
ok(rn.check("pico2/v1.2.3", GOOD, "a commit", "1.2.3", BOARDS) == GOOD, "notes as they are")
signed = GOOD + "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"
ok(rn.check("pico2/v1.2.3", signed, "a commit", "1.2.3", BOARDS) == GOOD, "the signature is no part of the page")
refused("meson.build says", "pico2/v1.2.4", GOOD, "a commit", "1.2.3", BOARDS)
refused("one of pico2", "v1.2.3", GOOD, "a commit", "1.2.3", BOARDS)
refused("one of pico2", "other/v1.2.3", GOOD, "a commit", "1.2.3", BOARDS)
ok(rn.boards() and "pico2" in rn.boards(), f"the boards of this tree: {rn.boards()}")
refused("is the commit's", "pico2/v1.2.3", GOOD, GOOD + "\n", "1.2.3", BOARDS)
refused("does not open", "pico2/v1.2.3", GOOD.replace("v1.2.3", "v1.2.2"), "a commit", "1.2.3", BOARDS)
refused("lists nothing", "pico2/v1.2.3", "UrdOS pico2/v1.2.3\n", "a commit", "1.2.3", BOARDS)
refused("a trailer", "pico2/v1.2.3", GOOD + "\nSigned-off-by: someone\n", "a commit", "1.2.3", BOARDS)
said = subprocess.run([sys.executable, str(TREE / "tools/release/release_notes.py"), "version"], capture_output=True, text=True, check=False)
ok(said.returncode == 0 and re.fullmatch(r"\d+\.\d+\.\d+\n", said.stdout), "the version of meson.build")

# An action is named by its commit: a tag of another repository can be moved. A job writes only where it publishes.
flow = (TREE / ".github/workflows/build.yml").read_text(encoding="utf-8")
used = re.findall(r"uses: (\S+)", flow)
ok(used and all(re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", u) for u in used), "every action pinned to a commit")
ok(flow.count("contents: write") == 1 and flow.index("contents: write") > flow.index("publish-release:"), "only the publishing job writes")
ok("pull_request_target" not in flow, "no run with rights on another's change")
print(f"release notes: {checks} checks, {failed} failed")
sys.exit(1 if failed else 0)
