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

"""UrdOS: no firmware-level key or switch reaches a counter of the secured packets.

The counters per domain, key version and TAR (core/include/urdos/ota_counter.h) are written by
core/src/ota_counter.c alone, on behalf of the processing of a packet (the receivers' set_counter
in core/src/rfm.c) and of nothing else; their store (the object URDOS_OBJECT_OTA_COUNTERS) is
named nowhere else but where it is declared; its object is made by core/src/sd.c's urdos_sd_create
alone, with the domain. The ISD-R's former item ('705C') and its holder are named nowhere. The key
sets' counter, every TAR's initial value, is written by profile provisioning and SCP03's sequence
counter only. This scan of the sources holds that: a new writer is a decision, not a line.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCANNED = ("core", "ports", "tools")

# name: the files allowed to use it (paths from the root).
ALLOWED = {
    # The ISD-R's receiver of secured packets (core/src/sd_isdr.c isdr_set_counter), as rfm.c's.
    r"\burdos_ota_counter_write\s*\(": {"core/src/ota_counter.c", "core/src/rfm.c", "core/src/sd_isdr.c",
                                         "core/include/urdos/ota_counter.h"},
    r"\burdos_ota_counter_next\s*\(": {"core/src/ota_counter.c", "core/include/urdos/ota_counter.h"},
    r"\burdos_ota_counters_drop_(version|domain)\s*\(": {"core/src/ota_counter.c", "core/src/sd.c", "core/include/urdos/ota_counter.h"},
    r"\bURDOS_OBJECT_OTA_COUNTERS\b": {"core/src/ota_counter.c", "core/src/fs.c", "core/include/urdos/fs.h",
                                       "core/include/urdos/ota_counter.h"},
    # The object made with its domain, by urdos_sd_create alone.
    r"\burdos_ota_counters_make\s*\(": {"core/src/ota_counter.c", "core/src/sd.c", "core/include/urdos/ota_counter.h"},
    # The ISD-R's item '705C' and its holder are gone; any use is a new store of a counter.
    r"\bURDOS_PLATFORM_OTA_COUNTERS_ISDR(_FID)?\b|\bURDOS_OTA_HOLDER_ISD_R\b": set(),
    r"\burdos_sd_counter_write\s*\(": {"core/src/sd.c", "core/include/urdos/sd.h", "core/src/pkg_sd.c", "core/src/domain.c",
                                     "ports/host/provision.c"},
}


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
    # Each allowed user is there: a list that names a file which no longer uses the name is out of date.
    for name, allowed in ALLOWED.items():
        for rel in sorted(allowed - seen[name]):
            bad.append(f"{rel}: listed for {name} and does not use it")
    # The host's identity, the one way an image's platform items are written by name, names no counter.
    slot = (ROOT / "ports/host/slot.c").read_text(encoding="utf-8")
    if "OTA_COUNTERS" in slot:
        bad.append("ports/host/slot.c: the identity names a counter item")
    for line in bad:
        print(line, file=sys.stderr)
    if bad:
        return 1
    print(f"OTA counters: {len(files)} sources scanned, writers as listed ({sum(len(s) for s in seen.values())} uses)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
