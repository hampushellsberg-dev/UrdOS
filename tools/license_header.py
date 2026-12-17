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

"""UrdOS: the licence header of every file the project wrote.

The header is YggdraSIM's (its GPL notice, as SCP03/logic/sgp22.py carries it) with the SPDX line in front, in the
comment form of the file: a /* */ block for C, headers, .inc, .pio, .S, .ld, Java, JavaScript and CSS; # lines for
Python, shell, meson.build, meson_options.txt, CMakeLists.txt, .ini, .toml and .yml; an HTML comment for Markdown and
HTML. It stands at the top of the file, after a shebang and a Python encoding line, after <!DOCTYPE> in HTML and after
front matter in Markdown, and one blank line follows it. A file that has it already is left as it is, so a second run
changes nothing.

Not touched: vendor/, build*/, caches; data a parser reads whole (.tsv, .json, .bin, .der, .pem, .cap, .exp, .asn, the
recorded and scripted inputs of the tests, .txt data); the test vectors read from the standards (FROM_DOCUMENTS);
LICENSE, NOTICE, AUTHORS. A generated file gets the header from its generator, which imports stamp() from here.

The applet runtime is a work of its own, under Apache-2.0, in a repository of its own
that UrdOS takes as the meson subproject subprojects/urdos-rt: inside that folder (RUNTIME_DIR) the header is the
runtime's (SPDX-License-Identifier: Apache-2.0, the Apache notice, "Copyright (c) 2026 Hampus Hellsberg."), in the same
comment forms, and UrdOS's header is no header there; outside it the runtime's header is none either. LICENSE, NOTICE
and AUTHORS at the folder's root are its licence files. relicense() swaps UrdOS's header for the runtime's in a text
that has it exactly and changes no other line.

Usage: license_header.py [--check | --list] [--root DIR] [FILE...]
  (no option)  put the header into every file in scope that lacks it (or into the FILEs named)
  --check      change nothing; list every file in scope without the header and exit 1 if there is one (tools/check.sh)
  --list       print each file in scope with its form, and the files left out with the reason
"""
from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

SPDX = "SPDX-License-Identifier: GPL-3.0-or-later"
COPYRIGHT = "Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg."
# YggdraSIM's GPL notice, paragraph by paragraph (its SCP03/logic/sgp22.py lines 2 to 14).
NOTICE = [
    ["This program is free software: you can redistribute it and/or modify",
     "it under the terms of the GNU General Public License as published by",
     "the Free Software Foundation, either version 3 of the License, or",
     "(at your option) any later version."],
    ["This program is distributed in the hope that it will be useful,",
     "but WITHOUT ANY WARRANTY; without even the implied warranty of",
     "MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the",
     "GNU General Public License for more details."],
    ["You should have received a copy of the GNU General Public License",
     "along with this program. If not, see <https://www.gnu.org/licenses/>."],
]
RULE = "-" * 77

# The applet runtime's folder and its header: Apache-2.0, its author's copyright.
RUNTIME_DIR = "subprojects/urdos-rt/"
RT_SPDX = "SPDX-License-Identifier: Apache-2.0"
RT_COPYRIGHT = "Copyright (c) 2026 Hampus Hellsberg."
# The Apache License's own notice for a file (its appendix, "How to apply the Apache License to your work").
RT_NOTICE = [
    ["Licensed under the Apache License, Version 2.0 (the \"License\");",
     "you may not use this file except in compliance with the License.",
     "You may obtain a copy of the License at"],
    ["    http://www.apache.org/licenses/LICENSE-2.0"],
    ["Unless required by applicable law or agreed to in writing, software",
     "distributed under the License is distributed on an \"AS IS\" BASIS,",
     "WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.",
     "See the License for the specific language governing permissions and",
     "limitations under the License."],
]


def licence_of(rel: str) -> str:
    """"rt" for a file of the applet runtime's folder, "urdos" for every other."""
    return "rt" if rel.startswith(RUNTIME_DIR) else "urdos"


def _body(lic: str = "urdos") -> list[str]:
    """The notice and the copyright line, paragraphs apart, without comment marks."""
    out: list[str] = []
    for paragraph in (RT_NOTICE if lic == "rt" else NOTICE):
        out += paragraph + [""]
    return out + [RT_COPYRIGHT if lic == "rt" else COPYRIGHT]


def header(form: str, lic: str = "urdos") -> list[str]:
    """The header's lines in one comment form ("c", "hash" or "html"), without line ends; lic "rt" for the runtime's."""
    body = _body(lic)
    spdx = RT_SPDX if lic == "rt" else SPDX
    if form == "hash":
        # The form integrations/yggdrasim carried first: the SPDX line over YggdraSIM's block.
        return ["# " + spdx, "# " + RULE] + [("# " + line) if line else "#" for line in body] + ["# " + RULE]
    if form == "c":
        return (["/* " + spdx, " * " + RULE] + [(" * " + line) if line else " *" for line in body]
                + [" * " + "-" * 74 + " */"])
    if form == "html":
        # No run of hyphens inside: an HTML or XML comment may not hold "--".
        return ["<!--", spdx, ""] + body + ["-->"]
    raise ValueError(f"no header form {form!r}")


# The C form and the blank line after it: what a generator puts in front of the first line of a file it writes, so that
# the file is what this tool would leave of it (tests/test_license_header.py holds the two together).
C_HEADER = "\n".join(header("c")) + "\n\n"

# Files by name, then by suffix.
FORM_BY_NAME = {"meson.build": "hash", "meson_options.txt": "hash", "CMakeLists.txt": "hash"}
FORM_BY_SUFFIX = {
    ".c": "c", ".h": "c", ".inc": "c", ".pio": "c", ".S": "c", ".s": "c", ".ld": "c", ".java": "c", ".js": "c",
    ".css": "c",
    ".py": "hash", ".spec": "hash", ".sh": "hash", ".ini": "hash", ".toml": "hash", ".yml": "hash", ".yaml": "hash", ".cmake": "hash",
    ".api": "hash",   # an API list of the toolchain: lines that begin with '#' are comments
    ".wrap": "hash",  # a meson wrap file (subprojects/urdos-rt.wrap): an INI file whose '#' lines are comments
    ".md": "html", ".html": "html", ".htm": "html",
}
SKIP_DIRS = {"description", "vendor", "__pycache__", "node_modules"}
# Hidden folders are a tool's own, but for these two.
HIDDEN_IN_SCOPE = {".github", ".githooks"}
# Data a parser reads whole, and inputs recorded or written as data: no header.
DATA_SUFFIXES = {".tsv", ".json", ".bin", ".der", ".pem", ".cap", ".exp", ".asn", ".asn1", ".prov", ".skel", ".trace",
                 ".noise", ".log", ".lock", ".txt", ".pyc", ".jar", ".img", ".flash", ".gitignore", ".orig", ".png"}
ROOT_FILES = {"LICENSE", "NOTICE", "AUTHORS"}
# The project's instructions file, as YggdraSIM's own, carries no header, and this tool never changes it.
_NO_HEADER = pathlib.Path(__file__).resolve().parent.parent / "private/no-header"
INSTRUCTIONS = set(_NO_HEADER.read_text(encoding="utf-8").split()) if _NO_HEADER.is_file() else set()
# Test vectors a script read from a standard's text (data, no header); their own first line names the
# document. ts102384_sequences.inc and ts31124_sequences.inc are written by tools/cat_conformance.py from the documents'
# expected sequences and compared with them byte for byte by its check.
FROM_DOCUMENTS = {
    "tests/data/ecies_ts33501.inc", "tests/data/f5ss_milenage_ts35249.inc", "tests/data/f5ss_tuak_ts35249.inc",
    "tests/data/hmac_drbg_cavp.inc", "tests/data/keccak_ts35233.inc", "tests/data/milenage_ts35208.inc",
    "tests/data/tuak_ts35233.inc", "tests/data/ts102384_sequences.inc", "tests/data/ts31124_sequences.inc",
    # RFC 8032 clause 7.1, RFC 8410 clause 10, FIPS 197 Appendices A and B.
    "tests/data/ed25519_rfc8032.inc", "tests/data/ed25519_rfc8410.inc", "tests/data/aes_fips197.inc", "tests/data/aes_cbc_sp800_38a.inc",
}


def form_of(rel: str) -> tuple[str | None, str]:
    """(the comment form, "") for a file in scope; (None, why) for one left out. rel: the path from the root, with /."""
    parts = rel.split("/")
    for part in parts[:-1]:
        if part in SKIP_DIRS or part.startswith("build") or (part.startswith(".") and part not in HIDDEN_IN_SCOPE):
            return None, f"in {part}/"
    name = parts[-1]
    if rel in ROOT_FILES or (rel.startswith(RUNTIME_DIR) and rel[len(RUNTIME_DIR):] in ROOT_FILES):
        return None, "licence file"
    if name in INSTRUCTIONS:
        return None, "named in private/no-header"
    if rel in FROM_DOCUMENTS:
        return None, "test vectors read from a standard"
    if name in FORM_BY_NAME:
        return FORM_BY_NAME[name], ""
    suffix = pathlib.PurePosixPath(name).suffix
    if suffix in FORM_BY_SUFFIX:
        return FORM_BY_SUFFIX[suffix], ""
    if suffix in DATA_SUFFIXES or name.startswith("."):
        return None, f"data ({suffix or name})"
    if suffix == "":
        return None, "data (no suffix)"
    return None, f"UNCLASSIFIED ({suffix})"


def insert_at(lines: list[str], form: str) -> int:
    """Where the header goes: after a shebang and a Python encoding line, <!DOCTYPE> or Markdown front matter."""
    k = 0
    if form == "hash":
        if lines and lines[0].startswith("#!"):
            k = 1
        if len(lines) > k and k < 2 and lines[k].startswith("#") and "coding" in lines[k] and \
                ("coding:" in lines[k] or "coding=" in lines[k]):
            k += 1
    elif form == "html":
        if lines and lines[0].lstrip("﻿").lower().startswith("<!doctype"):
            k = 1
        elif lines and lines[0].strip() == "---":
            for i in range(1, min(len(lines), 200)):
                if lines[i].strip() in ("---", "..."):
                    k = i + 1
                    break
    return k


def has_header(lines: list[str], form: str, lic: str = "urdos") -> bool:
    block = header(form, lic)
    k = insert_at(lines, form)
    return lines[k:k + len(block)] == block


def header_span(text: str, form: str) -> tuple[int, int]:
    """(where the header starts, 0-based; how many lines it and the blank line after it take) in a text that has the
    header; (insert position, 0) in one that has none."""
    lines = text.split("\n")
    k = insert_at(lines, form)
    if not has_header(lines, form):
        return k, 0
    n = len(header(form))
    return k, n + (1 if len(lines) > k + n and lines[k + n] == "" else 0)


def _bare(line: str) -> str:
    """A comment line without its marks."""
    s = line.strip()
    for mark in ("<!--", "-->", "/*", "*/", "//", "#", "*"):
        s = s.removeprefix(mark).strip() if s.startswith(mark) else s
    return s.removesuffix("*/").removesuffix("-->").strip()


def drop_short(rest: list[str], form: str) -> list[str]:
    """The lines at the header's place without an earlier, shorter header of the project's (the SPDX line and the
    copyright line, as some files carried them before this tool): the full header takes its place, not a second one."""
    if form == "html":
        if rest and rest[0].strip() == "<!--":
            end = next((i for i in range(min(len(rest), 40)) if rest[i].strip().endswith("-->")), None)
            if end is not None and any(_bare(x) == SPDX for x in rest[:end + 1]) and any(_bare(x) == COPYRIGHT for x in rest[:end + 1]):
                rest = rest[end + 1:]
                return rest[1:] if rest and rest[0] == "" else rest
        return rest
    # The comment that starts the text (C: up to its "*/"; hash: the run of # lines), within its first 40 lines.
    if form == "c":
        if not rest or not rest[0].lstrip().startswith("/*"):
            return rest
        end = next((i for i in range(min(len(rest), 40)) if "*/" in rest[i]), None)
        if end is None:
            return rest
        # A run of one-line comments ("/* SPDX ... */" then "/* Copyright ... */") counts as one comment.
        while end + 1 < len(rest) and rest[end + 1].lstrip().startswith("/*") and rest[end + 1].rstrip().endswith("*/") \
                and _bare(rest[end + 1]) in (SPDX, COPYRIGHT):
            end += 1
    else:
        end = 0
        while end < len(rest) and end < 40 and rest[end].startswith("#"):
            end += 1
        end -= 1
        if end < 0:
            return rest
    block = rest[:end + 1]
    if not (any(_bare(x) == SPDX for x in block) and any(_bare(x) == COPYRIGHT for x in block)):
        return rest
    kept = []
    for i, line in enumerate(block):
        if _bare(line) in (SPDX, COPYRIGHT) and (form != "c" or line.strip() not in ("/*",)):
            if form == "c" and line.lstrip().startswith("/*") and not line.rstrip().endswith("*/"):
                kept.append("/*")            # "/* SPDX..." opening a longer comment: the opening stays
            continue
        kept.append(line)
    # A comment left empty goes; an empty comment line left at the top of one goes.
    if form == "c" and len(kept) >= 2 and kept[0].strip() == "/*" and kept[1].strip() == "*":
        kept = [kept[0]] + kept[2:]
    if form == "c" and len(kept) >= 2 and kept[0].strip() == "/*" and kept[1].strip() == "*/":
        kept = kept[2:]
    if form == "hash" and kept and kept[0].strip() == "#":
        kept = kept[1:]
    out = kept + rest[end + 1:]
    return out[1:] if not kept and out and out[0] == "" else out


def relicense(text: str, form: str) -> str | None:
    """text with UrdOS's header, exactly as this tool puts it, replaced by the runtime's at the same place; no other
    line changes. None when text does not have UrdOS's header there."""
    lines = text.split("\n")
    if not has_header(lines, form):
        return None
    k = insert_at(lines, form)
    return "\n".join(lines[:k] + header(form, "rt") + lines[k + len(header(form)):])


def stamp(text: str, form: str = "c", lic: str = "urdos") -> str:
    """text with the header put in where this tool puts it; text itself when it has it. For the generators: a file
    they write is then what this tool would leave of it."""
    lines = text.split("\n")
    if has_header(lines, form, lic):
        return text
    k = insert_at(lines, form)
    rest = drop_short(lines[k:], form) if lic == "urdos" else lines[k:]
    empty = all(line == "" for line in rest)
    new = lines[:k] + header(form, lic) + ([] if empty else [""]) + rest
    out = "\n".join(new)
    if empty and not out.endswith("\n"):
        out += "\n"
    return out


def scope(root: pathlib.Path):
    """Every file under root as (rel, form or None, reason)."""
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        form, why = form_of(rel)
        yield rel, form, why


# The interface headers the applet runtime VefrRT (Apache-2.0) builds against
# are offered under either licence. Their header is as long as UrdOS's GPL header in each form.
DUAL_SPDX = "SPDX-License-Identifier: GPL-3.0-or-later OR Apache-2.0"
DUAL_NOTICE = [
    ["This file is offered under either of two licences, at your choice,",
     "as the SPDX line above says. UrdOS carries the full text of each: the",
     "one in its LICENSE file, the other in the LICENSES folder. Each gives",
     "its terms in full."],
    ["It is one of UrdOS's interface headers that the applet runtime VefrRT",
     "builds against. UrdOS's NOTICE file lists them under its interface",
     "headers notice."],
    ["The projects:",
     "UrdOS: https://github.com/hampushellsberg-dev/UrdOS",
     "VefrRT: https://github.com/hampushellsberg-dev/VefrRT"],
]
DUAL = {
    "core/include/urdos/applet_rt.h", "core/include/urdos/fault_count.h", "core/include/urdos/fs.h",
    "core/include/urdos/platform.h", "core/include/urdos/random.h", "core/include/urdos/slice.h",
    "core/include/urdos/sw.h", "core/include/urdos/tx.h",
}


def dual_header(form: str) -> list[str]:
    """The dual header's lines in one comment form, as long as header(form)."""
    body: list[str] = []
    for paragraph in DUAL_NOTICE:
        body += paragraph + [""]
    body += [COPYRIGHT]
    gpl = header(form)
    if form == "hash":
        out = ["# " + DUAL_SPDX, gpl[1]] + [("# " + line) if line else "#" for line in body] + [gpl[-1]]
    elif form == "c":
        out = ["/* " + DUAL_SPDX, gpl[1]] + [(" * " + line) if line else " *" for line in body] + [gpl[-1]]
    elif form == "html":
        out = ["<!--", DUAL_SPDX, ""] + body + ["-->"]
    else:
        raise ValueError(f"no header form {form!r}")
    assert len(out) == len(gpl), "the dual header of form %s is %d lines, UrdOS's %d" % (form, len(out), len(gpl))
    return out


def has_dual(lines: list[str], form: str) -> bool:
    block = dual_header(form)
    k = insert_at(lines, form)
    return lines[k:k + len(block)] == block


def dual_swap(text: str, form: str) -> str:
    """text with the dual header: UrdOS's GPL header swapped at its place (no line moves), or the dual header put in."""
    lines = text.split("\n")
    if has_dual(lines, form):
        return text
    k = insert_at(lines, form)
    gpl = header(form)
    if lines[k:k + len(gpl)] == gpl:
        return "\n".join(lines[:k] + dual_header(form) + lines[k + len(gpl):])
    rest = lines[k:]
    empty = all(line == "" for line in rest)
    out = "\n".join(lines[:k] + dual_header(form) + ([] if empty else [""]) + rest)
    return out + ("\n" if empty and not out.endswith("\n") else "")


def main(argv: list[str]) -> int:
    mode = "apply"
    root = ROOT
    names: list[str] = []
    args = list(argv)
    while args:
        a = args.pop(0)
        if a in ("--check", "--list"):
            mode = a[2:]
        elif a == "--root":
            root = pathlib.Path(args.pop(0)).resolve()
        elif a in ("-h", "--help"):
            print(__doc__)
            return 0
        else:
            names.append(a)
    if names:
        files = []
        for n in names:
            p = pathlib.Path(n).resolve()
            rel = p.relative_to(root).as_posix()
            files.append((rel,) + form_of(rel))
    else:
        files = list(scope(root))
    missing: list[str] = []
    unclassified: list[str] = []
    changed = 0
    counts: dict[str, int] = {}
    for rel, form, why in files:
        if form is None:
            if why.startswith("UNCLASSIFIED"):
                unclassified.append(f"{rel}: {why}")
            if mode == "list":
                print(f"left out\t{rel}\t{why}")
            continue
        path = root / rel
        raw = path.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            unclassified.append(f"{rel}: not UTF-8")
            continue
        ext = pathlib.PurePosixPath(rel).suffix or pathlib.PurePosixPath(rel).name
        counts[ext] = counts.get(ext, 0) + 1
        if rel in DUAL:   # an interface header VefrRT builds against
            ok = has_dual(text.split("\n"), form)
            if mode == "list":
                print(f"{form}\t{rel}\t{'has it' if ok else 'lacks it'}\tdual")
                continue
            if ok:
                continue
            if mode == "check":
                missing.append(rel)
                continue
            new = dual_swap(text, form)
            mode_bits = path.stat().st_mode
            path.write_bytes(new.encode("utf-8"))
            path.chmod(mode_bits)
            changed += 1
            continue
        lic = licence_of(rel)
        if mode == "list":
            print(f"{form}\t{rel}\t{'has it' if has_header(text.split(chr(10)), form, lic) else 'lacks it'}")
            continue
        if has_header(text.split("\n"), form, lic):
            continue
        if mode == "check":
            missing.append(rel)
            continue
        if lic == "rt" and has_header(text.split("\n"), form):
            # UrdOS's header inside the runtime's folder: swapped, not a second header put in front of it.
            new = relicense(text, form)
        else:
            new = stamp(text, form, lic)
        mode_bits = path.stat().st_mode
        path.write_bytes(new.encode("utf-8"))
        path.chmod(mode_bits)
        changed += 1
    for line in unclassified:
        print(f"no decision for {line}: give its suffix a form or name it data in tools/license_header.py")
    if mode == "check":
        for rel in missing:
            which = "the runtime's Apache-2.0" if licence_of(rel) == "rt" else "UrdOS's GPL-3.0-or-later"
            print(f"no licence header ({which}; tools/license_header.py {rel} puts it in): {rel}")
        total = sum(counts.values())
        print(f"licence headers: {total - len(missing)} of {total} files in scope")
        return 1 if missing or unclassified else 0
    if mode == "apply":
        print(f"licence headers put into {changed} files; in scope by type: "
              + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    return 1 if unclassified else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
