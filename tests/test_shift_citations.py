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

"""UrdOS tests: tools/shift_citations.py on trees of its own. An old tree without the licence header, the same tree with
it (tools/license_header.py), and tables citing the old one: every citation moved by its file's header, a shebang's
line kept, ranges, bare continuations, short paths, paths that are not in the tree, files without a header; a citation
whose line is not there or differs refused and left; --base touching only another copy's rows.

Usage: test_shift_citations.py      (exit 0 when every check holds)
"""
from __future__ import annotations

import contextlib
import io
import pathlib
import shutil
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
import license_header as lh  # noqa: E402
import shift_citations as sc  # noqa: E402

failures = 0


def check(ok: bool, what: str) -> None:
    global failures
    if not ok:
        failures += 1
        print("FAIL:", what)


def run(*args: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = sc.main(list(args))
    return rc, out.getvalue()


def write(root: pathlib.Path, rel: str, text: str) -> None:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text, encoding="utf-8")


C = "".join(f"int line_{i};\n" for i in range(1, 41))                      # line i holds line_i
PY = "#!/usr/bin/env python3\n" + "".join(f"x{i} = {i}\n" for i in range(2, 31))
MD = "".join(f"para {i}\n" for i in range(1, 21))
H = len(lh.header("c")) + 1                                                 # the header and its blank line
HM = len(lh.header("html")) + 1


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        old, new, base = tmp / "old", tmp / "new", tmp / "base"
        write(old, "core/src/pin.c", C)
        write(old, "core/src/other/pin.c", C)                                # a second pin.c: "pin.c" names two files
        write(old, "core/include/urdos/card.h", C)
        write(old, "tools/gen.py", PY)
        write(old, "tools/data/t.tsv", "a\tb\n" * 10)
        write(old, "vendor/lib/x.c", C)
        write(old, "NOTES.md", MD)
        write(old, "core/src/short.c", "/*\n * SPDX-License-Identifier: GPL-3.0-or-later\n * " + lh.COPYRIGHT + "\n *\n * Short.\n */\n" + C)
        table = ("id\tcode\ttext\n"
                 "R1\tcore/src/pin.c:5 (line_5)\tcore/src/pin.c:7, :9 and :11-12; urdos/card.h:3\n"
                 "R2\ttools/gen.py:1 and tools/gen.py:4-6\ttools/data/t.tsv:3; vendor/lib/x.c:8; k/tree/core/src/pin.c:5\n"
                 "R3\tNOTES.md:4\tpin.c:2\n"
                 "R4\tcore/src/pin.c:99\tcore/src/pin.c:6 (x) :7\n"
                 "R5\tno citation here: 12:30, p178, row P6:sgp22.c:12\t:5 alone\n")
        write(old, "design/table.tsv", table)
        write(old, "tests/test_rows.py", 'GOOD = "core/src/pin.c:10-12 (line_10)"\n')
        shutil.copytree(old, new)
        shutil.copytree(old, base)
        with contextlib.redirect_stdout(io.StringIO()):
            lh.main(["--root", str(new)])
        check((new / "core/src/pin.c").read_text().split("\n")[H] == "int line_1;", "the header moved the C file by H")
        rc, out = run("--old", str(old), "--new", str(new), "design/table.tsv", "tests/test_rows.py")
        got = (new / "design/table.tsv").read_text().split("\n")
        check(got[1] == f"R1\tcore/src/pin.c:{5 + H} (line_5)\tcore/src/pin.c:{7 + H}, :{9 + H} and :{11 + H}-{12 + H}; urdos/card.h:{3 + H}",
              f"paths, continuations, a range, a short path: {got[1]}")
        check(got[2] == f"R2\ttools/gen.py:1 and tools/gen.py:{4 + H}-{6 + H}\ttools/data/t.tsv:3; vendor/lib/x.c:8; k/tree/core/src/pin.c:5",
              f"a shebang's line kept, data and vendor not moved, another copy's path left: {got[2]}")
        check(got[3] == f"R3\tNOTES.md:{4 + HM}\tpin.c:{2 + H}", f"Markdown by its own header; a name of two files that move alike: {got[3]}")
        check(got[4] == f"R4\tcore/src/pin.c:99\tcore/src/pin.c:{6 + H} (x) :{7 + H}", f"a line past the end refused and left: {got[4]}")
        check(got[5] == "R5\tno citation here: 12:30, p178, row P6:sgp22.c:12\t:5 alone",
              f"a time, a page, a row id and a continuation with no path before it in its cell left: {got[5]}")
        check(rc == 1 and "core/src/pin.c:99: refused" in out and "1 refused" in out, f"the refusal reported: {out}")
        check("k/tree/core/src/pin.c: not a file of the tree" in out, "a path of another copy listed")
        check((new / "tests/test_rows.py").read_text().startswith("\n".join(lh.header("hash")))
              and f'"core/src/pin.c:{10 + H}-{12 + H} (line_10)"' in (new / "tests/test_rows.py").read_text(),
              "a test that holds a citation moved")
        # A file whose earlier short header the full one replaced: 3 lines out, the header and its blank line in.
        write(new, "design/t5.tsv", "x\tcore/src/short.c:10 and core/src/short.c:3\n")
        rc, out = run("--old", str(old), "--new", str(new), "design/t5.tsv")
        check((new / "design/t5.tsv").read_text() == f"x\tcore/src/short.c:{10 + H - 3} and core/src/short.c:3\n" and rc == 1
              and "core/src/short.c:3: refused" in out, f"a replaced short header: {(new / 'design/t5.tsv').read_text()} {out}")
        # A line that differs between the trees is refused.
        changed = (new / "core/include/urdos/card.h").read_text().replace("int line_3;", "int line_3b;")
        (new / "core/include/urdos/card.h").write_text(changed)
        write(new, "design/t2.tsv", "x\tcore/include/urdos/card.h:3 and core/include/urdos/card.h:4\n")
        rc, out = run("--old", str(old), "--new", str(new), "design/t2.tsv")
        check((new / "design/t2.tsv").read_text() == f"x\tcore/include/urdos/card.h:3 and core/include/urdos/card.h:{4 + H}\n"
              and rc == 1 and "the old line is not the new line" in out, f"a line that differs refused: {out}")
        # --dry-run writes nothing.
        write(new, "design/t3.tsv", "x\tcore/src/pin.c:20\n")
        rc, out = run("--old", str(old), "--new", str(new), "--dry-run", "design/t3.tsv")
        check((new / "design/t3.tsv").read_text() == "x\tcore/src/pin.c:20\n" and f"core/src/pin.c:{20 + H}" in out, "--dry-run")
        # A vendored file the old tree does not even have: no header ever, so it stays and nothing is refused.
        write(new, "vendor/only/y.c", C)
        write(new, "design/t4.tsv", "x\tvendor/only/y.c:3\n")
        rc, out = run("--old", str(old), "--new", str(new), "design/t4.tsv")
        check(rc == 0 and (new / "design/t4.tsv").read_text() == "x\tvendor/only/y.c:3\n", f"a vendored file stays: {out}")
        # --base: another copy (old) added row A2 and changed row A3 against its base; NEW holds both, A1 moved before.
        write(base, "design/copy.tsv", "A1\tcore/src/pin.c:5\nA3\tcore/src/pin.c:6\n")
        write(old, "design/copy.tsv", "A1\tcore/src/pin.c:5\nA2\tcore/src/pin.c:8\nA3\tcore/src/pin.c:16\n")
        write(new, "design/copy.tsv", f"A1\tcore/src/pin.c:{5 + H}\nA2\tcore/src/pin.c:8\nA3\tcore/src/pin.c:16\nA4\tcore/src/pin.c:5\n")
        rc, out = run("--old", str(old), "--new", str(new), "--base", str(base), "design/copy.tsv")
        check((new / "design/copy.tsv").read_text()
              == f"A1\tcore/src/pin.c:{5 + H}\nA2\tcore/src/pin.c:{8 + H}\nA3\tcore/src/pin.c:{16 + H}\nA4\tcore/src/pin.c:5\n"
              and rc == 0, f"--base moves another copy's rows only: {(new / 'design/copy.tsv').read_text()} {out}")
        rc, out = run("--old", str(old))
        check(rc == 2, "usage")
    print(f"shift_citations: {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
