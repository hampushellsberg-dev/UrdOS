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

"""UrdOS tests: tools/license_header.py on a tree of its own: each comment form where it goes, a
second run that changes nothing, --check, the files it must leave alone, and stamp() agreeing with the tool.

Usage: test_license_header.py      (exit 0 when every check holds)
"""
from __future__ import annotations

import io
import contextlib
import pathlib
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
import license_header as lh  # noqa: E402

failures = 0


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


FILES = {
    "core/src/a.c": "/* UrdOS: a. */\nint a;\n",
    "core/include/urdos/a.h": "#ifndef A_H\n#define A_H\n#endif\n",
    "core/src/rows.inc": "X(1)\n",
    "ports/pico2/contact.pio": "; the frame\n.program t0\n",
    "ports/pico2/region.ld": "FLASH(rx) : ORIGIN = 0x10000000, LENGTH = 4096\n",
    "tests/jc/A.java": "public class A {}\n",
    "tools/gui/app.js": "(function () {})();\n",
    "tools/gui/app.css": ":root { }\n",
    "tools/run.py": "#!/usr/bin/env python3\n\"\"\"Doc.\"\"\"\nprint(1)\n",
    "tools/enc.py": "#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\nx = 1\n",
    "tools/plain.py": "\"\"\"No shebang.\"\"\"\n",
    # A parser that looks for another's copyright in a document: a string, not a header.
    "tools/pdfscan.py": "COPY = \"Copyright (c) ETSI 2024\"\n# SPDX-License-Identifier: GPL-3.0-or-later\n",
    "tools/empty/__init__.py": "",
    # Earlier, shorter headers of the project's: the full one takes their place.
    "core/src/short.c": "/*\n * SPDX-License-Identifier: GPL-3.0-or-later\n * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.\n"
                        " *\n * UrdOS: short.\n */\nint s;\n",
    "tests/vectors/short.inc": "/* SPDX-License-Identifier: GPL-3.0-or-later */\n/* Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg. */\n"
                               "/* Written by a script. */\nX(1)\n",
    "tools/short.py": "#!/usr/bin/env python3\n# SPDX-License-Identifier: GPL-3.0-or-later\n"
                      "# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.\n\"\"\"Doc.\"\"\"\n",
    "docs/short.md": "<!--\nSPDX-License-Identifier: GPL-3.0-or-later\n\nThis program is free software, in other words.\n\n"
                     "Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.\n-->\n# Orders\n",
    "tools/check.sh": "#!/bin/sh\nset -e\n",
    "meson.build": "project('x', 'c')\n",
    "meson_options.txt": "option('a', type: 'boolean', value: false)\n",
    "ports/pico2/CMakeLists.txt": "cmake_minimum_required(VERSION 3.13)\n",
    "cross/m33.ini": "[binaries]\nc = 'gcc'\n",
    "docs/x.toml": "[a]\n",
    "docs/a.md": "# Title\n\ntext\n",
    "docs/fm.md": "---\ntitle: x\n---\n# Title\n",
    "docs/page.html": "<!DOCTYPE html>\n<html></html>\n",
    "docs/frag.html": "<title>x</title>\n",
    # Left alone.
    "design/coverage.tsv": "id\tx\n",
    "budget.json": "{}\n",
    "tests/data/milenage_ts35208.inc": "/* 3GPP TS 35.208: read from the document by script. */\n",
    "tests/data/reference.prov": "mf\n",
    "tests/replay/bringup.skel": "a\n",
    "tests/data/ota_shell.txt": "x\n",
    "vendor/lib/x.c": "/* theirs */\n",
    "build/host/gen.c": "int g;\n",
    "LICENSE": "GNU GENERAL PUBLIC LICENSE\n",
}
LEFT = ["design/coverage.tsv", "budget.json", "tests/data/milenage_ts35208.inc", "tests/data/reference.prov",
        "tests/replay/bringup.skel", "tests/data/ota_shell.txt", "vendor/lib/x.c", "build/host/gen.c", "LICENSE"]


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        for rel, text in FILES.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        (root / "tools/run.py").chmod(0o755)
        rc, out = run("--check", "--root", str(root))
        check(rc == 1 and "no licence header" in out and "core/src/a.c" in out, "--check refuses a tree without headers")
        rc, out = run("--root", str(root))
        check(rc == 0, f"the tool puts the headers in: {out}")
        text = {rel: (root / rel).read_text(encoding="utf-8") for rel in FILES}
        c, h, m = lh.header("c"), lh.header("hash"), lh.header("html")
        # Where each form goes.
        check(text["core/src/a.c"] == "\n".join(c) + "\n\n" + FILES["core/src/a.c"], "C: the block first, a blank line after")
        check(text["core/src/short.c"] == "\n".join(c) + "\n\n/*\n * UrdOS: short.\n */\nint s;\n", f"a short C header replaced: {text['core/src/short.c']!r}")
        check(text["tests/vectors/short.inc"] == "\n".join(c) + "\n\n/* Written by a script. */\nX(1)\n", "two one-line comments replaced")
        check(text["tools/short.py"] == "#!/usr/bin/env python3\n" + "\n".join(h) + "\n\n\"\"\"Doc.\"\"\"\n", "a short # header replaced")
        check(text["docs/short.md"] == "\n".join(m) + "\n\n# Orders\n", "an HTML comment header in other words replaced")
        for rel in ("core/include/urdos/a.h", "core/src/rows.inc", "ports/pico2/contact.pio", "ports/pico2/region.ld",
                    "tests/jc/A.java", "tools/gui/app.js", "tools/gui/app.css"):
            check(text[rel].startswith("\n".join(c) + "\n\n"), f"{rel}: the /* */ block")
        check(text["tools/run.py"] == "#!/usr/bin/env python3\n" + "\n".join(h) + "\n\n\"\"\"Doc.\"\"\"\nprint(1)\n",
              "Python: after the shebang")
        check(text["tools/enc.py"].startswith("#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n" + "\n".join(h) + "\n\nx = 1"),
              "Python: after the shebang and the encoding line")
        check(text["tools/plain.py"].startswith("\n".join(h) + "\n\n\"\"\""), "Python without a shebang: first")
        check(text["tools/pdfscan.py"].startswith("\n".join(h) + "\n\nCOPY ="),
              "a file that quotes another's copyright and names SPDX in its body still gets the header")
        check(text["tools/empty/__init__.py"] == "\n".join(h) + "\n", "an empty file: the header alone")
        check(text["tools/check.sh"].startswith("#!/bin/sh\n" + "\n".join(h) + "\n\nset -e"), "shell: after the shebang")
        for rel in ("meson.build", "meson_options.txt", "ports/pico2/CMakeLists.txt", "cross/m33.ini", "docs/x.toml"):
            check(text[rel].startswith("\n".join(h) + "\n\n"), f"{rel}: # lines")
        check(text["docs/a.md"].startswith("\n".join(m) + "\n\n# Title"), "Markdown: the HTML comment first")
        check(text["docs/fm.md"].startswith("---\ntitle: x\n---\n" + "\n".join(m) + "\n\n# Title"), "Markdown: after front matter")
        check(text["docs/page.html"].startswith("<!DOCTYPE html>\n" + "\n".join(m) + "\n\n<html>"), "HTML: after <!DOCTYPE>")
        check(text["docs/frag.html"].startswith("\n".join(m) + "\n\n<title>"), "HTML without <!DOCTYPE>: first")
        check(all("--" not in line for line in m[1:-1]), "the HTML form holds no '--'")
        for form in ("c", "hash", "html"):
            joined = "\n".join(lh.header(form))
            check(lh.SPDX in joined and lh.COPYRIGHT in joined and "GNU General Public License" in joined, f"{form}: the text")
        check(lh.COPYRIGHT == "Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.", "the copyright line of the header")
        check((root / "tools/run.py").stat().st_mode & 0o111 != 0, "the mode of an executable kept")
        for rel in LEFT:
            check(text[rel] == FILES[rel], f"{rel}: left alone")
        # A second run changes nothing.
        rc, out = run("--root", str(root))
        again = {rel: (root / rel).read_text(encoding="utf-8") for rel in FILES}
        check(rc == 0 and again == text and "into 0 files" in out, f"a second run changes nothing: {out}")
        rc, out = run("--check", "--root", str(root))
        check(rc == 0 and "no licence header" not in out, f"--check takes the tree: {out}")
        # stamp() is what the tool leaves: a generator that writes stamp(text) writes what the tool would.
        for rel, form in (("core/src/a.c", "c"), ("tools/run.py", "hash"), ("docs/page.html", "html"),
                          ("tools/empty/__init__.py", "hash")):
            check(lh.stamp(FILES[rel], form) == text[rel], f"stamp() of {rel} is the tool's result")
            check(lh.stamp(text[rel], form) == text[rel], f"stamp() of {rel} with the header changes nothing")
        check(lh.C_HEADER + FILES["core/src/a.c"] == text["core/src/a.c"], "C_HEADER in front of a generated text is the tool's result")
        # header_span: the header and its blank line, or nothing.
        check(lh.header_span(text["core/src/a.c"], "c") == (0, len(c) + 1), "header_span of a C file")
        check(lh.header_span(text["tools/run.py"], "hash") == (1, len(h) + 1), "header_span after a shebang")
        check(lh.header_span(FILES["core/src/a.c"], "c") == (0, 0), "header_span without the header")
        # A changed header is no header; a new file without it fails --check; a new suffix needs a decision.
        broken = text["core/src/a.c"].replace("1oT OÜ", "1oT OU")
        (root / "core/src/a.c").write_text(broken, encoding="utf-8")
        (root / "core/src/b.c").write_text("int b;\n", encoding="utf-8")
        (root / "core/src/c.xyz").write_text("x\n", encoding="utf-8")
        rc, out = run("--check", "--root", str(root))
        check(rc == 1 and "core/src/b.c" in out and "core/src/a.c" in out, f"--check names a changed header and a new file: {out}")
        check("no decision for core/src/c.xyz" in out, "--check names a suffix with no decision")
        # Naming files puts the header into those only.
        (root / "core/src/a.c").write_text(FILES["core/src/a.c"], encoding="utf-8")
        rc, out = run("--root", str(root), str(root / "core/src/b.c"))
        check((root / "core/src/b.c").read_text(encoding="utf-8").startswith(c[0]), "a named file gets the header")
        check((root / "core/src/a.c").read_text(encoding="utf-8") == FILES["core/src/a.c"], "a file not named is left")
    # The applet runtime's folder: the runtime's Apache-2.0 header there and only there.
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        rt_c, os_c = "subprojects/urdos-rt/src/x.c", "core/src/y.c"
        for rel in (rt_c, os_c, "subprojects/urdos-rt/meson.build", "subprojects/urdos-rt/LICENSE"):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text("int x;\n" if rel.endswith(".c") else "project('urdos-rt', 'c')\n" if
                                    rel.endswith("meson.build") else "the licence\n", encoding="utf-8")
        rc, out = run("--root", str(root))
        rt_text = (root / rt_c).read_text(encoding="utf-8")
        check(rt_text.startswith("\n".join(lh.header("c", "rt"))), "a runtime file gets the runtime's header")
        check(lh.RT_SPDX in rt_text and lh.RT_COPYRIGHT in rt_text and lh.SPDX not in rt_text and lh.COPYRIGHT not in rt_text,
              "the runtime's header names Apache-2.0 and the user, not UrdOS's licence or holder")
        check((root / os_c).read_text(encoding="utf-8").startswith(c[0]), "UrdOS's file keeps UrdOS's header")
        check((root / "subprojects/urdos-rt/LICENSE").read_text(encoding="utf-8") == "the licence\n",
              "the runtime's LICENSE is a licence file")
        rc, out = run("--check", "--root", str(root))
        check(rc == 0, f"--check accepts each header in its place: {out}")
        # UrdOS's header inside the runtime's folder, and the runtime's outside it, are no header.
        (root / rt_c).write_text(lh.stamp("int x;\n", "c"), encoding="utf-8")
        (root / os_c).write_text(lh.stamp("int y;\n", "c", "rt"), encoding="utf-8")
        rc, out = run("--check", "--root", str(root))
        check(rc == 1 and rt_c in out and os_c in out and "the runtime's Apache-2.0" in out and "UrdOS's GPL-3.0-or-later" in out,
              f"--check refuses UrdOS's header in the runtime and the runtime's outside it: {out}")
        # relicense(): only the header's lines change, and the swap turns back.
        gpl = lh.stamp("int x;\n/* SPDX-License-Identifier: GPL-3.0-or-later is quoted here */\n", "c")
        new = lh.relicense(gpl, "c")
        check(new is not None and new.split("\n")[len(lh.header("c", "rt")):] == gpl.split("\n")[len(lh.header("c")):],
              "relicense changes the header's lines only")
        check(lh.relicense("int x;\n", "c") is None, "relicense refuses a text without UrdOS's header")
        rc, out = run("--root", str(root))
        check(lh.has_header((root / rt_c).read_text(encoding="utf-8").split("\n"), "c", "rt")
              and not lh.has_header((root / rt_c).read_text(encoding="utf-8").split("\n"), "c"),
              "the tool swaps UrdOS's header in the runtime's folder instead of putting a second one in front")
    print(f"license_header: {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
