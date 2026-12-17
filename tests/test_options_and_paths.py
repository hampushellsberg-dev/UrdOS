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

"""UrdOS test: the build's options and the tree's paths.

Usage: test_options_and_paths.py [<tree>]     (default: the tree this script is in)

- No meson option defaults to a path in a home folder. urdos_spec_library and urdos_package_samples default to empty, and
  each description names the environment variable that stands in for it.
- No option is named by a tag of its making (_w20 or _w19d, say): the two EUICCInfo2
  options are euiccinfo2_uicc_capability_bits and euiccinfo2_more_claims, each reaches its own C macro in meson.build,
  and no source of the tree names the old macros.
- tests/spec_library.py, which the tests of the library read, takes the option's value, else the environment's, and
  says which option and variable to set when neither names one; it never makes "." of an empty value.
- No file of the tree that ships names a home folder: the sources, tests, tools,
  ports, the integration, the meson files, hardware/ and the sheet the generated pages are made
  from (design/coverage.tsv). The site and docs/ are held by their own checks.
"""
from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import spec_library  # noqa: E402

FAILURES: list[str] = []


def check(ok: bool, what: str, detail: object = "") -> None:
    if not ok:
        FAILURES.append(f"{what}: {detail}" if detail != "" else what)


def options(text: str) -> dict[str, tuple[str, str]]:
    """meson_options.txt: name -> (default as written, description)."""
    found = {}
    for m in re.finditer(r"option\('(\w+)',(.*?)description: '((?:[^'\\]|\\.)*)'\)", text, flags=re.S):
        value = re.search(r"value: ('(?:[^'\\]|\\.)*'|\S+?)[,)]", m.group(2))
        found[m.group(1)] = (value.group(1) if value else "", m.group(3))
    return found


# Written in pieces, so that a search for the same paths does not find this pattern itself.
HOME = re.compile("~" + r"/Documents|/home/|/\.[a-z0-9]+" + r"/harness|\$HOME/Documents|home\(\) / \"Documents|HOME / \"Documents|"
                  r"REAL_HOME / \"Documents|HOME / \"\.[a-z]")
# What the scan reads: the parts of the tree that ship besides the site and docs/.
SCANNED = ("core", "ports", "tools", "tests", "integrations", "hardware", "asn1", "cross", "meson.build", "meson_options.txt",
           "budget.json", "README.md", "mkdocs.yml", "design/coverage.tsv", "design/effort.tsv")
TEXT = (".c", ".h", ".py", ".sh", ".txt", ".build", ".json", ".md", ".inc", ".tsv", ".toml", ".yml", ".asn", ".ini", ".pio",
        ".cmake", ".trace", ".skel", ".html", "")


def scan(root: pathlib.Path) -> list[str]:
    hits = []
    for part in SCANNED:
        base = root / part
        paths = [base] if base.is_file() else sorted(p for p in base.rglob("*") if p.is_file()) if base.is_dir() else []
        for path in paths:
            rel = path.relative_to(root).as_posix()
            if "/__pycache__/" in f"/{rel}" or path.suffix not in TEXT:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for n, line in enumerate(text.splitlines(), 1):
                # This file's own patterns name what it looks for.
                if rel == "tests/test_options_and_paths.py":
                    continue
                if HOME.search(line):
                    hits.append(f"{rel}:{n}: {line.strip()[:120]}")
    return hits


def main(argv: list[str]) -> int:
    root = pathlib.Path(argv[1]).resolve() if len(argv) > 1 else HERE.parent
    opts = options((root / "meson_options.txt").read_text(encoding="utf-8"))
    build = (root / "meson.build").read_text(encoding="utf-8")

    # Item 4: no home default; the two paths empty, their variables named.
    for name, (value, _) in opts.items():
        check(not HOME.search(value) and not value.startswith("'~"), f"meson option {name} defaults to a home path", value)
    for name, variable in ((spec_library.LIBRARY_OPTION, spec_library.LIBRARY_VARIABLE),
                           (spec_library.SAMPLES_OPTION, spec_library.SAMPLES_VARIABLE)):
        check(name in opts and opts[name][0] == "''", f"meson option {name} defaults to empty", opts.get(name))
        check(name in opts and variable in opts[name][1], f"the description of {name} names {variable}", opts.get(name))
        check(f"get_option('{name}') == '' ? ''" in build, f"meson.build passes an empty {name} on empty")

    # Item 5: the option names say what they do; each reaches its own macro.
    for name in opts:
        check(not re.search(r"_(?:w|b)\d+[a-z]?$", name), f"meson option {name} carries a tag of its making")
    for name, macro in (("euiccinfo2_uicc_capability_bits", "URDOS_EUICCINFO2_UICC_CAPABILITY_BITS"),
                        ("euiccinfo2_more_claims", "URDOS_EUICCINFO2_MORE_CLAIMS")):
        check(name in opts and opts[name][0] == "true", f"meson option {name} is there, on by default", opts.get(name))
        check(f"urdos_c_args += '-D{macro}=' + (get_option('{name}') ? '1' : '0')" in build,
              f"meson.build gives {name} to {macro}")
    # A build that sets neither (the Pico 2 firmware) declares as the default build
    # does, and the replay alone runs on a build with both off, the recorded card's.
    for source, macro in (("core/src/isdr.c", "URDOS_EUICCINFO2_UICC_CAPABILITY_BITS"), ("core/src/isdr.c", "URDOS_EUICCINFO2_MORE_CLAIMS"),
                          ("core/include/urdos/features.h", "URDOS_EUICCINFO2_MORE_CLAIMS")):
        check(f"#ifndef {macro}\n#define {macro} 1\n#endif" in (root / source).read_text(encoding="utf-8"),
              f"{source} gives {macro} 1 where the build sets nothing")
    gate = (root / "tools/check.sh").read_text(encoding="utf-8")
    check("-Deuiccinfo2_uicc_capability_bits=false" in gate and "-Deuiccinfo2_more_claims=false" in gate
          and "tests/test_download_replay.py build/host/urdos-mkimage build/recorded/urdos-host" in gate,
          "tools/check.sh replays the recorded download on build/recorded, with both options off")
    old = re.compile(r"\b(?:uicc_capability_w20|answers_w19d|URDOS_UICC_CAPABILITY_W20|URDOS_ANSWERS_W19D)\b")
    for part in ("core", "ports", "tests", "tools", "meson.build", "meson_options.txt", "site-docs", "design"):
        base = root / part
        for path in ([base] if base.is_file() else sorted(base.rglob("*.[chp]*")) + sorted(base.rglob("*.md")) + sorted(base.rglob("*.tsv"))):
            rel = path.relative_to(root).as_posix()
            if not path.is_file() or rel == "tests/test_options_and_paths.py":
                continue
            try:
                hit = old.search(path.read_text(encoding="utf-8"))
            except (UnicodeDecodeError, OSError):
                continue
            check(hit is None, f"{rel} names an old option or macro", hit.group(0) if hit else "")

    # The helper: the option's value first, the environment's second, None and a message naming both otherwise.
    saved = {v: os.environ.pop(v, None) for v in (spec_library.LIBRARY_VARIABLE, spec_library.SAMPLES_VARIABLE)}
    try:
        check(spec_library.library("") is None and spec_library.ts48("") is None and spec_library.samples("") is None,
              "an empty option and no variable name no folder (not '.')")
        check(spec_library.LIBRARY_OPTION in spec_library.NOT_SET and spec_library.LIBRARY_VARIABLE in spec_library.NOT_SET,
              "the skip message names the option and the variable", spec_library.NOT_SET)
        check(all(w in spec_library.NO_PACKAGES for w in (spec_library.LIBRARY_OPTION, spec_library.SAMPLES_OPTION,
                                                         spec_library.LIBRARY_VARIABLE, spec_library.SAMPLES_VARIABLE)),
              "the packages' skip message names both options and both variables", spec_library.NO_PACKAGES)
        os.environ[spec_library.LIBRARY_VARIABLE] = "/lib-of-the-environment"
        os.environ[spec_library.SAMPLES_VARIABLE] = "/samples-of-the-environment"
        check(spec_library.library("") == pathlib.Path("/lib-of-the-environment"), "an empty option takes the variable")
        check(spec_library.library("/lib-of-the-option") == pathlib.Path("/lib-of-the-option"), "a set option wins over the variable")
        check(spec_library.ts48("") == pathlib.Path("/lib-of-the-environment") / spec_library.TS48,
              "the TS.48 folder of the environment's library", spec_library.ts48(""))
        check(spec_library.ts48("/given/ts48") == pathlib.Path("/given/ts48"), "a TS.48 folder given is taken as it is")
        check(spec_library.samples("") == pathlib.Path("/samples-of-the-environment"), "the samples of the environment")
        # A script given an empty option and no variable skips with the message (exit 77), not "no library at .".
        os.environ.pop(spec_library.LIBRARY_VARIABLE)
        done = subprocess.run([sys.executable, str(HERE / "isim_sw_table.py"), "", str(root / "tests" / "support.c")],
                              capture_output=True, text=True, timeout=60)
        check(done.returncode == 77 and spec_library.LIBRARY_VARIABLE in done.stdout, "isim_sw_table.py with nothing set skips",
              (done.returncode, done.stdout[-200:]))
    finally:
        for v, value in saved.items():
            if value is None:
                os.environ.pop(v, None)
            else:
                os.environ[v] = value

    # The shipping parts of the tree name no home folder and no harness.
    for hit in scan(root):
        FAILURES.append(f"a home or harness path: {hit}")

    for failure in FAILURES[:200]:
        print("FAILED", failure)
    if len(FAILURES) > 200:
        print(f"... and {len(FAILURES) - 200} more")
    print(f"options and paths: {len(FAILURES)} failed")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
