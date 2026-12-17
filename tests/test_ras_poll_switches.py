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

"""UrdOS: the RAS polling has no switch but the domains' own setting.

Interval, on/off and server are per domain, "set by STORE DATA to that domain or by the profile, no firmware-level switch".
The setting is the Data Store object URDOS_RAS_POLL_TAG (core/include/urdos/ras_poll.h), and the Data Store is written by
STORE DATA and a profile's sdPersoData only. This scan of the sources holds that: no build option, no port flag, no
compile-time condition and no other writer names the polling, and the schedule's entry points are called from the SCP81
session and the STORE DATA writer alone. A new switch is a decision, not a line.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCANNED = ("core", "ports", "tools")

# name: the files allowed to use it (paths from the root).
ALLOWED = {
    r"\bURDOS_RAS_POLL_TAG\b": {"core/include/urdos/ras_poll.h", "core/src/ras_poll.c", "core/src/sd.c"},
    r"\burdos_ras_poll_check\s*\(": {"core/include/urdos/ras_poll.h", "core/src/ras_poll.c", "core/src/sd.c"},
    r"\burdos_ras_poll_(profile|start|issue|outcome|expired|ended)\s*\(": {"core/include/urdos/ras_poll.h", "core/src/ras_poll.c",
                                                                         "core/src/scp81.c"},
    r"\burdos_ras_poll_changed\s*\(": {"core/include/urdos/ras_poll.h", "core/src/ras_poll.c", "core/src/sd_perso.c"},
    r"\bURDOS_RAS_POLL_TIMER\b": {"core/include/urdos/ras_poll.h", "core/src/ras_poll.c", "core/src/scp81.c"},
}
# No condition of the preprocessor and no build option names the polling.
FORBIDDEN = (
    (r"#\s*(if|ifdef|ifndef|elif)\b[^\n]*(RAS_POLL|POLL_RAS)(?!_H\b)", "a compile-time switch"),
    (r"\.poll\.(flags|step|d\[)[^\n]*=", "a write of the schedule outside its module"),
)


def main() -> int:
    files = [p for d in SCANNED for p in (ROOT / d).rglob("*") if p.suffix in (".c", ".h", ".py", ".inc") and p.is_file()]
    if len(files) < 100:
        print(f"only {len(files)} sources found under {ROOT}: not the tree", file=sys.stderr)
        return 1
    bad = []
    seen = {name: set() for name in ALLOWED}
    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        for name, allowed in ALLOWED.items():
            if re.search(name, text):
                seen[name].add(rel)
                if rel not in allowed:
                    bad.append(f"{rel}: {name}")
        for pattern, what in FORBIDDEN:
            if re.search(pattern, text):
                bad.append(f"{rel}: {what}")
    for name, allowed in ALLOWED.items():
        for rel in sorted(allowed - seen[name]):
            bad.append(f"{rel}: listed for {name} and does not use it")
    for build in ("meson_options.txt", "meson.build"):
        text = (ROOT / build).read_text(encoding="utf-8")
        if re.search(r"option\s*\(\s*'[^']*(poll|ras)[^']*'", text, re.IGNORECASE) or re.search(r"RAS_POLL", text):
            bad.append(f"{build}: a build option of the RAS polling")
    for line in bad:
        print(line, file=sys.stderr)
    if bad:
        return 1
    print(f"RAS polling: {len(files)} sources scanned, no switch but the domains' setting ({sum(len(s) for s in seen.values())} uses)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
