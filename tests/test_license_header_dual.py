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

"""UrdOS tests: the dual header of the interface headers VefrRT builds against (tools/license_header.py):
the eight files named, each in this tree with the dual header and nothing else; the header as long as
UrdOS's GPL header in each form; on a tree of its own, the swap at the header's place with no other line changed, the
dual header put into a file without one, --check refusing UrdOS's GPL header on a dual file and the dual header on any
other file, and a second run that changes nothing.

Usage: test_license_header_dual.py      (exit 0 when every check holds)
"""
from __future__ import annotations

import contextlib
import io
import pathlib
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))
import license_header as lh  # noqa: E402

failures = 0
EIGHT = {"core/include/urdos/" + n for n in ("applet_rt.h", "fault_count.h", "fs.h", "platform.h", "random.h",
                                             "slice.h", "sw.h", "tx.h")}


def check(ok: bool, what: str) -> None:
    global failures
    if not ok:
        failures += 1
        print("FAIL:", what)


def run(*args: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = lh.main(list(args))
    return rc, out.getvalue()


def main() -> int:
    check(lh.DUAL == EIGHT, f"the dual files are the eight interface headers: {sorted(lh.DUAL ^ EIGHT)}")
    lic = ROOT / "LICENSES/Apache-2.0.txt"
    check(lic.is_file() and __import__("hashlib").sha256(lic.read_bytes()).hexdigest()
          == "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30", "LICENSES/Apache-2.0.txt is the licence's text")
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8") if (ROOT / "NOTICE").is_file() else ""
    check(all(r.split("/")[-1] in notice for r in EIGHT) and "Interface headers notice:" in notice,
          "NOTICE lists the eight under its interface headers notice")
    for form in ("c", "hash", "html"):
        d, g = lh.dual_header(form), lh.header(form)
        check(len(d) == len(g), f"{form}: the dual header is as long as UrdOS's ({len(d)} and {len(g)})")
        j = "\n".join(d)
        check(lh.DUAL_SPDX in j and lh.COPYRIGHT in j and "either of two licences" in j and "VefrRT" in j,
              f"{form}: the SPDX expression, the choice, VefrRT and the holder")
        check("Every other file" not in j and "eight" not in j and "NOTICE" in j,
              f"{form}: no count and no claim about other files; NOTICE named")
        check("GNU General Public License" not in j and "Apache License" not in j and "WARRANT" not in j,
              f"{form}: no licence's own notice quoted (ScanCode would read it as a further licence)")
    check(all("--" not in line for line in lh.dual_header("html")[1:-1]), "the HTML form holds no '--'")
    # This tree: each of the eight has the dual header and no second header.
    for rel in sorted(EIGHT):
        p = ROOT / rel
        check(p.is_file(), f"{rel} is in the tree")
        if p.is_file():
            lines = p.read_text(encoding="utf-8").split("\n")
            check(lh.has_dual(lines, "c"), f"{rel} has the dual header")
            check(sum(1 for x in lines[:60] if "SPDX-License-Identifier" in x) == 1, f"{rel}: one SPDX line")
    rc, out = run("--check", "--root", str(ROOT), *[str(ROOT / r) for r in sorted(EIGHT) if (ROOT / r).is_file()])
    check(rc == 0, f"--check takes the eight: {out}")
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d)
        body = "#ifndef X_H\n#define X_H\nint x;\n#endif\n"
        gpl_text = lh.stamp(body, "c")
        a, b, c = "core/include/urdos/applet_rt.h", "core/include/urdos/sw.h", "core/include/urdos/other.h"
        for rel, text in ((a, gpl_text), (b, body), (c, body)):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        rc, out = run("--check", "--root", str(root), str(root / a))
        check(rc == 1 and a in out, f"--check refuses UrdOS's GPL header on a dual file: {out}")
        rc, out = run("--root", str(root), str(root / a), str(root / b), str(root / c))
        ta, tb, tc = ((root / r).read_text(encoding="utf-8") for r in (a, b, c))
        n = len(lh.header("c"))
        check(ta.split("\n")[:n] == lh.dual_header("c") and ta.split("\n")[n:] == gpl_text.split("\n")[n:],
              "the swap changes the header's lines only")
        check(ta.count("\n") == gpl_text.count("\n"), "no line moves")
        check(tb == "\n".join(lh.dual_header("c")) + "\n\n" + body, "a dual file without a header gets the dual one")
        check(tc == lh.stamp(body, "c"), "any other file gets UrdOS's header")
        rc, out = run("--root", str(root), str(root / a), str(root / b), str(root / c))
        check("into 0 files" in out, f"a second run changes nothing: {out}")
        (root / c).write_text(tb, encoding="utf-8")
        rc, out = run("--check", "--root", str(root), str(root / c))
        check(rc == 1 and c in out, f"the dual header on a file outside the eight is no header: {out}")
    print(f"license_header dual: {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
