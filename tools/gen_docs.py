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

"""UrdOS: the reference pages of the site that a table in the tree already holds.

Each page of site-docs/reference/ is made from one table of the tree, and tools/check.sh fails when a page differs from
what this script makes of the tree it runs in:

  meson-options.md         meson_options.txt, with the places meson.build reads each option and the defines it sets
  status-words.md          core/include/urdos/sw_by_command.h (TS 102 221 Table 10.16 by command, the TS 102 222 commands),
                           and the application additions in tests/support.c
  platform-items.md        core/include/urdos/platform.h URDOS_PLATFORM_ITEMS, with the image tool's file of each item
  budget.md                budget.json
  urdos-build-keys.md      tools/urdos_build/plan.py (the keys of every table of the configuration, read from the syntax
                           tree, never by importing the module)
  coverage.md              design/coverage.tsv: the counts by status and by document
  card-differences.md      design/differences.tsv: each known difference between UrdOS's answer and a reference card's,
                           with its clause, its kind and the register page that holds it; every row names a
                           clause and either a register page of its kind or conforms. The page gives UrdOS's
                           behaviour only: no card's label, answer or values, and no place in the code
  implementation-status.md the one page that says how far UrdOS is built (site-docs/conformance/): the register's
                           entries with their state and coverage rows (read from the front matter of
                           site-docs/register/u[xd]-*.md) and the rows of design/coverage.tsv that are open or in
                           part, by area, with the coverage figures; when the option applet_runtime is off by default,
                           what tools/data/applet_runtime_rows.tsv names as depending on the runtime, marked as not in
                           this release; and the progress figure (how far the build has come is on this page only)
  board-figures.md         the Pico 2's measured figures beside budget.json's limits: what the gate's cross-build stage
                           leaves under build/ (see the rule below)

Usage: gen_docs.py [--check] [--skip-figures] [--root DIR]
  (no option)  write the pages into DIR/site-docs/reference/ and the status page into DIR/site-docs/conformance/ (DIR: the
               tree this script is in)
  --check      write nothing; print a unified diff of every page that differs (or is missing) and exit 1
  --skip-figures  leave board-figures.md out (tools/check.sh runs the check once before the cross builds with it)

The rule of board-figures.md. Its figures exist only after the cross builds of tools/check.sh. They are read from what the
stage leaves: build/<dir>-stack.log of each Pico 2 firmware build (the output of tools/stack_depth.py --gate), the figures
tools/size_report.py --firmware prints for build/<dir>/urdos_pico2.elf and its map, the boot code's --boot line and
build/pico2-osboot-stack.log, and the count of build/store-fill.log (the gate's store-fill step writes it). The builds are those the pico2_build calls of
tools/check.sh name with their folder unquoted (the power bench's firmware, register page UX-57, is called with its folder
quoted: it is no release build and has no row here). With every one of them present the page is made and --check compares it. With a build missing, or the
Arm tools not on the PATH, --check compares nothing and says "not checked: no cross build" (or what is missing) without
failing, and without --check the page already in the tree is left as it is. A tree that never had the page gets it with the
limits alone and a note that no figures are recorded.

The front matter of a register page. Each page site-docs/register/ux-*.md and ud-*.md starts with `title: "UX-nn: ..."`,
`state: built | in part | not built` and `rows: [A1, C2]` (the ids of design/coverage.tsv that hold the page; `[]` for none).
A page without them, an unknown state or a row that the sheet does not have stops the script with exit 2.

Python 3 standard library only. A table whose shape this script does not know (a call it cannot read, an item without its
description) stops it with exit 2 and a message: a page is never made from a table read in part.
"""
from __future__ import annotations

import argparse
import ast
import collections
import csv
import difflib
import json
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import license_header  # noqa: E402  (the header a generated file starts with)


class Unreadable(Exception):
    """A table of the tree has a form this script does not read."""


# ---- small helpers ----

def cell(text: object) -> str:
    """A value in a Markdown table cell."""
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def code(text: object) -> str:
    return "`" + str(text).replace("`", "'").replace("|", "\\|") + "`"


def thousands(n: int) -> str:
    return f"{n:,}"


def table(head: list[str], rows: list[list[object]]) -> str:
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(cell(c) for c in row) + " |" for row in rows]
    return "\n".join(out)


def page(title: str, body: str) -> str:
    """A page: front matter, the licence header in its comment form, the body."""
    text = f'---\ntitle: "{title}"\n---\n\n' + body.rstrip("\n") + "\n"
    return license_header.stamp(text, "html")


def read(root: pathlib.Path, rel: str) -> str:
    try:
        return (root / rel).read_text(encoding="utf-8")
    except OSError as error:
        raise Unreadable(f"{rel} does not read: {error.strerror}") from None


def generated_note(sources: str) -> str:
    return (f"This page is generated by `tools/gen_docs.py` from {sources}. Do not edit it: `tools/check.sh` fails when it "
            "differs from what the script makes of the tree.")


def balanced_statements(text: str) -> list[tuple[int, str]]:
    """A meson file as statements: (first line number, text), a statement being every line up to the point where its
    brackets close. Comments are dropped; a quote is respected."""
    out: list[tuple[int, str]] = []
    depth, start, buf = 0, 0, []
    for number, line in enumerate(text.split("\n"), 1):
        stripped = line.strip()
        if depth == 0 and (not stripped or stripped.startswith("#")):
            continue
        if depth == 0:
            start, buf = number, []
        # Count brackets outside quotes; a # outside quotes starts a comment.
        quote = None
        kept = []
        for ch in line:
            if quote:
                kept.append(ch)
                if ch == quote:
                    quote = None
                continue
            if ch in "'\"":
                quote = ch
            elif ch == "#":
                break
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            kept.append(ch)
        buf.append("".join(kept))
        if depth <= 0:
            out.append((start, "\n".join(buf)))
            depth = 0
    return out


# ---- meson-options.md ----

def split_top(text: str) -> list[str]:
    parts, depth, quote, cur = [], 0, None, []
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


def meson_value(text: str) -> object:
    text = text.strip()
    if text in ("true", "false"):
        return text == "true"
    if text.startswith("["):
        return [meson_value(p) for p in split_top(text[1:-1])]
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1].replace("\\'", "'")
    # An integer option's value, min and max (the option cattp_retries).
    if re.fullmatch(r"-?[0-9]+", text):
        return int(text)
    raise Unreadable(f"meson_options.txt: a value this script does not read: {text!r}")


def parse_options(text: str) -> list[dict]:
    options = []
    for number, statement in balanced_statements(text):
        m = re.fullmatch(r"\s*option\((.*)\)\s*", statement, re.S)
        if not m:
            raise Unreadable(f"meson_options.txt:{number}: a statement that is no option(...)")
        args = split_top(m.group(1))
        name = meson_value(args[0])
        keys: dict[str, object] = {}
        for arg in args[1:]:
            key, _, value = arg.partition(":")
            keys[key.strip()] = meson_value(value)
        for need in ("type", "value", "description"):
            if need not in keys:
                raise Unreadable(f"meson_options.txt:{number}: option {name} has no {need}")
        options.append({"name": name, "line": number, **keys})
    return options


def option_uses(build: str, name: str) -> tuple[list[int], list[str]]:
    """The lines of meson.build that read an option (or a variable it was put in) and the C defines set from it."""
    statements = balanced_statements(build)
    names: set[str] = set()   # the variables the option was put in
    for _, statement in statements:
        m = re.match(r"\s*(\w+)\s*=\s*get_option\('" + re.escape(name) + r"'\)\s*$", statement)
        if m:
            names.add(m.group(1))
    lines: list[int] = []
    defines: list[str] = []
    for number, statement in statements:
        used = f"get_option('{name}')" in statement or any(
            re.search(r"(?<![\w'])" + re.escape(var) + r"(?![\w'])", re.sub(r"'[^']*'", "''", statement)) for var in names)
        if not used:
            continue
        lines.append(number)
        for define in re.findall(r"'-D(\w+)=?", statement):
            if define not in defines:
                defines.append(define)
    return lines, defines


def meson_options(root: pathlib.Path) -> str:
    options = parse_options(read(root, "meson_options.txt"))
    build = read(root, "meson.build")
    rows = []
    for o in options:
        lines, defines = option_uses(build, o["name"])
        value = o["value"]
        shown = ("true" if value else "false") if isinstance(value, bool) else str(value)
        kind = o["type"] + (f" ({', '.join(o['choices'])})" if "choices" in o else "")
        rows.append([code(o["name"]), kind, code(shown) if shown != "" else "empty", o["description"],
                     ", ".join(f"`meson.build:{n}`" for n in lines) or "none",
                     ", ".join(code(d) for d in defines) or "none"])
    body = [
        "# meson options",
        "",
        generated_note("`meson_options.txt` and `meson.build`"),
        "",
        "An option is given at `meson setup` as `-D<name>=<value>` and can be changed later with `meson configure`. "
        f"The tree has {len(options)} options. The page [Build options](../configuration/build-options.md) says what they "
        "do together.",
        "",
        table(["Option", "Type", "Default", "Description (from `meson_options.txt`)", "Read at", "C defines in those statements"], rows),
        "",
        "`Read at` lists the statements of `meson.build` that read the option, directly or through a variable it was put "
        "in, by the line where the statement starts. `C defines in those statements` lists every `-D` argument of those "
        "statements, so a statement that reads two options or sets a define of its own shows it for both.",
    ]
    return page("meson options", "\n".join(body))


# ---- status-words.md ----

def sw_rows(text: str, macro: str) -> list[tuple[str, str]]:
    m = re.search(r"#define " + macro + r"\(X\)(.*?)(?=\n\n|\n/\*|\n#endif)", text, re.S)
    if not m:
        raise Unreadable(f"sw_by_command.h: no macro {macro}")
    rows = re.findall(r'\bX\((\w+),\s*"([^"]*)"\)', m.group(1))
    leftover = re.sub(r'\bX\((\w+),\s*"([^"]*)"\)|/\*.*?\*/|\\|\s', "", m.group(1), flags=re.S)
    if not rows or leftover:
        raise Unreadable(f"sw_by_command.h: {macro} holds something that is no X(command, \"words\") row: {leftover[:60]!r}")
    return rows


def c_string_constant(text: str, name: str) -> tuple[str, str]:
    """(the comment above, the value) of `const char NAME[] = "..." "...";` in a C file."""
    m = re.search(r"((?:/\*(?:(?!\*/).)*\*/\s*)?)(?:static\s+)?const char " + re.escape(name) + r"\[\]\s*=\s*((?:\s*\"[^\"]*\")+)\s*;", text, re.S)
    if not m:
        raise Unreadable(f"tests/support.c: no string constant {name}")
    comment = re.sub(r"\s*\n\s*\*\s?", " ", m.group(1).strip().removeprefix("/*").removesuffix("*/"))
    value = "".join(re.findall(r'"([^"]*)"', m.group(2)))
    return " ".join(comment.split()), value


# What each constant of tests/support.c does to Table 10.16's column, read from run() in the same file
# (the check below fails when run() no longer uses a constant in the way written here).
ADDITIONS = [
    ("AUTHENTICATE_3GPP", "AUTHENTICATE of a USIM", "widens the column: an answer is held if it is in the column or in this list",
     r"in_words\(AUTHENTICATE_3GPP, sw\)"),
    ("AUTHENTICATE_ISIM", "AUTHENTICATE on a channel whose application is an ISIM", "replaces the column: the answer has to be in this list",
     r"in_words\(AUTHENTICATE_ISIM, sw\)"),
    ("AUTHENTICATE_HPSIM", "AUTHENTICATE on a channel whose application is an HPSIM", "replaces the column: the answer has to be in this list",
     r"in_words\(AUTHENTICATE_HPSIM, sw\)"),
    ("GET_IDENTITY_3GPP", "GET IDENTITY of a USIM", "narrows the column: the answer has to be in the column and in this list",
     r"in_words\(GET_IDENTITY_3GPP, sw\)"),
]


def status_words(root: pathlib.Path) -> str:
    header = read(root, "core/include/urdos/sw_by_command.h")
    support = read(root, "tests/support.c")
    main = sw_rows(header, "URDOS_SW_BY_COMMAND")
    more = sw_rows(header, "URDOS_SW_BY_COMMAND_TS102222")
    marks = sum(len(w.split()) for _, w in main)

    def words(w: str) -> str:
        return " ".join(f"`{x}`" for x in w.split())

    body = [
        "# Status words by command",
        "",
        generated_note("`core/include/urdos/sw_by_command.h` and `tests/support.c`"),
        "",
        "The status words a command may return, as the tree holds them. The tests hold every answer of the card to its "
        "command's row (`run()` in `tests/support.c`). `XX` and `X` stand for any value, as in the standard's table. How the "
        "table is used, and the answers that come before a command's own handler, are on "
        "[Status words](../operation/status-words.md).",
        "",
        "## TS 102 221 v18.4 Table 10.16, by command",
        "",
        f"`URDOS_SW_BY_COMMAND`: {len(main)} commands and {marks} marks, in the order of the standard's rows. GET RESPONSE and "
        "EXCHANGE CAPABILITIES have no column; `61 XX`, `6C XX` and `6D 00` have no row.",
        "",
        table(["Command", "Status words"], [[code(c), words(w)] for c, w in main]),
        "",
        "## TS 102 222 v17.1: the commands of file administration",
        "",
        "`URDOS_SW_BY_COMMAND_TS102222`: the status conditions of CREATE FILE, DELETE FILE, RESIZE FILE and the three "
        "TERMINATE commands, with `91 XX` and the class errors added as the header says.",
        "",
        table(["Command", "Status words"], [[code(c), words(w)] for c, w in more]),
        "",
        "## Additions of the applications",
        "",
        "A status word that an application's own specification gives a command is added beside Table 10.16 and never put "
        "into it. The additions are string constants in `tests/support.c`; what each does to the column is read from "
        "`run()` in the same file.",
        "",
    ]
    rows = []
    for name, where, effect, pattern in ADDITIONS:
        comment, value = c_string_constant(support, name)
        if not re.search(pattern, support):
            raise Unreadable(f"tests/support.c: run() no longer uses {name} as the generator says ({effect})")
        rows.append([code(name), where, effect, words(value), comment])
    body.append(table(["Constant", "Applies to", "Effect", "Status words", "Source (from the comment in `tests/support.c`)"], rows))
    body += ["", "Commands of the GlobalPlatform classes on a channel whose application is a security domain have no column "
             "and are not held to it (`domain_command` in `tests/support.c`)."]
    return page("Status words by command", "\n".join(body))


# ---- platform-items.md ----

# What each item holds, in a line: the header comments above the macro say more. A new item with no line stops the script.
PURPOSE = {
    "EID": "the eUICC's identifier, 16 octets (SGP.02 v4.2 clause 2.2.2)",
    "CERT_EUICC_NIST": "CERT.EUICC.ECDSA on NIST P-256, DER",
    "CERT_EUICC_BRP": "CERT.EUICC.ECDSA on brainpoolP256r1, DER",
    "CERT_EUM_NIST": "CERT.EUM.ECDSA on NIST P-256, DER",
    "CERT_EUM_BRP": "CERT.EUM.ECDSA on brainpoolP256r1, DER",
    "CI_KEYS": "the CI public keys the card trusts: records of 87 octets, four at most",
    "DEFAULT_DP_ADDRESS": "the default SM-DP+ address now in use (SGP.22 v2.7 clause 5.7.4)",
    "MEMORY_RESET_INTENT": "an eUICCMemoryReset begun and not ended: its form and options",
    "DEFAULT_DP_ADDRESS_INITIAL": "the default SM-DP+ address the card was made with, which a memory reset puts back (clause 5.7.19)",
    "ROOT_DS_ADDRESS": "the Root SM-DS address the card is made with; no function changes it",
    "RAT": "the Rules Authorisation Table, DER rules one after the other; no function changes it",
    "EIM_CONFIG": "the directory of the eIM configuration: per slot its state, counter value and association token",
    "EIM_TOKEN": "the association token counter, which no function resets but a factory reset",
    "DEVICE_STATE": "what the Profile Rollback, Fallback and Immediate Enabling mechanisms keep",
    "SAS_NUMBER": "the EUM's SAS accreditation number, UTF-8 (EUICCInfo2 sasAcreditationNumber)",
    "FAULTS": "the faults a countermeasure detected: version, count, source of the last",
    "FAULT_LIMIT": "the count at which the card terminates and wipes itself",
    "JC_VIEWS": "uicc.access FileView objects: a version octet and 16 records of 43 octets",
    "IPAE_STATE": "what the IPAe keeps over a power cut: state changes owed to each eIM and the device last seen",
    "EIM_TLS_CRL": "CRLs of the eIM's TLS CA, DER one after another",
    "EIM_INJECT_PORT": "the TCP port the IPAe listens on for eIM package injection, two octets; absent or 0: none",
    "UI_CONFIGS": "the USAT Interpreter's Configuration Sets",
    "UI_KEYS": "the keys of the USAT Interpreter's configurations",
    "UI_DATA": "the USAT Interpreter's other data: variables, texts, menu entries, events, plug-ins",
    "UI_PAGES": "the USAT Interpreter's page pool",
    "SUSPENDED": "the status SUSPEND UICC stored, until a resume",
    "RSP_OT_KEY": "an unused one-time key pair kept for a retry of an RSP session",
    "RSP_LTR": "the lower time reference, YYYYMMDDHHMMSS in 8 octets (SGP.22 v3.1 clause 4.6.3.1)",
    "CRL_KEPT": "what LoadCRL leaves: the time reference, a state per CI key, the revoked certificates",
    "KEY_DEK_POLICY": "the issuer's Key-DEK policy, one octet: 1 enforced, anything else not",
    "FACTORY_ISDA": "the ISD-A as the factory made it, kept through a factory reset",
    "FACTORY_ISDR": "the ISD-R's key sets as the factory gave them, kept through a factory reset",
    "ELF_UPGRADE": "the ELF Upgrade Session record (GP Amendment H v1.1)",
    "CI_INFO": "per CI key: serial number, GSMA CI OID and SHA-256 of the subject, 86 octets each, after a format octet",
    "ECASD_KEYS": "the ECASD's EUM key set for key and certificate renewal (SGP.22 v2.7 clause 2.4.2), made with the image and changed by no function",
    "ECASD_STAGE": "the blocks of a renewal sequence as they came, until its last block",
    "IPAE_SETTINGS": "the IPAe's settings as a signed ipaeSetSettings of an eIM set them",
    "IPAE_SETTINGS_INITIAL": "the IPAe's settings as the image made them",
    "IPAE_MCC": "the last mobile country code the IPAe saw",
    "HPSIM_POLL_INTERVAL": "the HPSIM's poll interval in seconds, four octets (TS 31.104 v19 clause 8.5); absent or 0: one registration and no repeat",
}


def eval_size(expr: str, defines: dict[str, int]) -> int:
    """An item's identifier or size: integer constants, the defines above the macro, + and *."""
    text = re.sub(r"\b(0[xX][0-9A-Fa-f]+|\d+)[uU]\b", r"\1", expr)

    def value(node: ast.AST) -> int:
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.Name) and node.id in defines:
            return defines[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult)):
            a, b = value(node.left), value(node.right)
            return a + b if isinstance(node.op, ast.Add) else a * b
        raise Unreadable(f"platform.h: an item's size or identifier this script does not evaluate: {expr!r}")

    try:
        return value(ast.parse(text.strip(), mode="eval").body)
    except SyntaxError:
        raise Unreadable(f"platform.h: an item's size or identifier this script does not evaluate: {expr!r}") from None


def platform_items(root: pathlib.Path) -> str:
    text = read(root, "core/include/urdos/platform.h")
    defines = {m.group(1): eval_size(m.group(2), {}) for m in re.finditer(r"^#define (URDOS_PLATFORM_\w+)\s+((?:0[xX][0-9A-Fa-f]+|\d+)[uU]?)\s*$", text, re.M)}
    m = re.search(r"#define URDOS_PLATFORM_ITEMS\(X\)(.*?)\n(?:/\*|#define|#endif)", text, re.S)
    if not m:
        raise Unreadable("platform.h: no URDOS_PLATFORM_ITEMS")
    macro = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S)
    macro = macro.replace("\\\n", "\n")
    items = []
    for line in macro.split("\n"):
        if not line.strip():
            continue
        r = re.fullmatch(r"\s*X\((\w+),\s*(.+?),\s*(.+?)\)\s*", line)
        if not r:
            raise Unreadable(f"platform.h: a line of URDOS_PLATFORM_ITEMS that is no X(name, id, size): {line.strip()!r}")
        items.append((r.group(1), eval_size(r.group(2), defines), eval_size(r.group(3), defines)))
    names = [n for n, _, _ in items]
    if len(set(names)) != len(names) or len({f for _, f, _ in items}) != len(items):
        raise Unreadable("platform.h: two items share a name or an identifier")
    missing = [n for n in names if n not in PURPOSE]
    extra = [n for n in PURPOSE if n not in names]
    if missing or extra:
        raise Unreadable(f"tools/gen_docs.py PURPOSE: no line for {missing}, a line for no item {extra}")
    slot = read(root, "ports/host/slot.c")
    files: dict[str, list[str]] = collections.defaultdict(list)
    for fname, item in re.findall(r'\{\s*"([\w.]+)",\s*URDOS_PLATFORM_(\w+)\s*\}', slot):
        files[item].append(fname)
    # An item that host_slot_identity fills by a call of its own, not through the table: the file's name is checked here.
    if re.search(r'identity_has\(folder, "ecasd_keys"\)', slot) and "urdos_ecasd_make" in slot:
        files["ECASD_KEYS"].append("ecasd_keys")
    unknown = [i for i in files if i not in names]
    if unknown:
        raise Unreadable(f"ports/host/slot.c: an identity file for an item the header has not: {unknown}")
    rows = [[code(n), code(f"{fid:04X}"), thousands(size), ", ".join(code(f) for f in files.get(n, [])) or "none", PURPOSE[n]] for n, fid, size in items]
    body = [
        "# Platform items",
        "",
        generated_note("`core/include/urdos/platform.h` (`URDOS_PLATFORM_ITEMS`) and `ports/host/slot.c` (`host_slot_identity`)"),
        "",
        "What the eUICC holds of itself: each item is a file of the platform's own file system, as long as its content, "
        "with the identifier and the most octets below. `core/src/platform.c` refuses at compile time an item whose identifier "
        "is taken (`70A0` and `6100` to `62FF`). The column `Identity file` names the file of the identity folder that "
        "`urdos-mkimage --flash` reads into the item (a folder `urdos-build` makes; see [the image script](../configuration/image-script.md)); "
        "`none` means the image tool writes the item by no folder file. The descriptions are written in `tools/gen_docs.py`; "
        "it stops when an item has none.",
        "",
        f"The tree has {len(items)} items.",
        "",
        table(["Item", "Identifier", "Most octets", "Identity file", "Holds"], rows),
    ]
    return page("Platform items", "\n".join(body))


# ---- budget.md ----

BUDGET_GLOSS = {
    "what": "what the board is",
    "flash_partition": "octets of flash for the firmware where the board has no `slot_payload`; `tools/size_report.py` prints it as the board's room for firmware",
    "ram": "octets of RAM the board has",
    "report_only": "present when the board is measured and never fails the gate; its value is the reason",
    "slot_payload": "octets a firmware may take: an OS slot's payload (`tools/size_report.py --firmware` fails above it)",
    "boot_code": "octets the boot code may take (`tools/size_report.py --boot` fails above it)",
    "store": "octets of the store's area: 383 sectors of 4,096 (documentation only: no script in `tools/` reads it)",
    "ram_spare_min": "octets of RAM that stay free after the firmware (`tools/size_report.py --firmware` fails below it)",
    "stack_factor": "how the stack is held to the deepest call chain (`tools/stack_depth.py --gate`)",
    "since": "the decisions and the date the numbers date from",
}


def budget(root: pathlib.Path) -> str:
    data = json.loads(read(root, "budget.json"))
    boards = data["boards"]
    keys = {k for b in boards.values() for k in b}
    lacking = sorted(keys - set(BUDGET_GLOSS))
    if lacking:
        raise Unreadable(f"tools/gen_docs.py BUDGET_GLOSS: no line for the budget.json keys {lacking}")
    body = [
        "# The budget of each board",
        "",
        generated_note("`budget.json`"),
        "",
        data.get("comment", ""),
        "",
        "`tools/size_report.py` and `tools/stack_depth.py` read these numbers; the gate fails a firmware, a boot code or a "
        "stack that is past them. The Pico 2 is the board; the SAM3S4B is measured and never fails the gate.",
        "",
        "## Fields",
        "",
        table(["Field", "Meaning"], [[code(k), BUDGET_GLOSS[k]] for k in BUDGET_GLOSS if k in keys]),
    ]
    for name, board in boards.items():
        rows = []
        for k, v in board.items():
            if isinstance(v, int) and not isinstance(v, bool):
                shown = thousands(v) + (f" (0x{v:X})" if v >= 4096 else "")
            else:
                shown = str(v)
            rows.append([code(k), shown])
        body += ["", f"## {name}", "", table(["Field", "Value"], rows)]
    return page("Budget", "\n".join(body))


# ---- urdos-build-keys.md ----

class Multi(list):
    """A name that stands for several values (a loop over constants, a parameter given constants at its call sites)."""


class Open:
    """A name that stands for a value this script does not follow; it is shown as <name>."""

    def __init__(self, name: str):
        self.name = name


def module_constants(tree: ast.Module) -> dict[str, object]:
    consts: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            value = literal(node.value, consts)
            if value is not NotImplemented:
                consts[node.targets[0].id] = value
    return consts


def literal(node: ast.AST, env: dict[str, object]) -> object:
    """A constant expression as a Python value, or NotImplemented."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        items = [literal(e, env) for e in node.elts]
        if any(i is NotImplemented for i in items):
            return NotImplemented
        return set(items) if isinstance(node, ast.Set) else tuple(items)
    if isinstance(node, ast.Dict):
        keys = [literal(k, env) if k is not None else NotImplemented for k in node.keys]
        if any(k is NotImplemented for k in keys):
            return NotImplemented
        return {k: literal(v, env) for k, v in zip(keys, node.values)}
    if isinstance(node, ast.Name):
        return env.get(node.id, NotImplemented)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "set" and len(node.args) == 1:
        inner = literal(node.args[0], env)
        return NotImplemented if inner is NotImplemented else set(inner)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "range" and node.args:
        bounds = [literal(a, env) for a in node.args]
        if all(isinstance(b, int) for b in bounds):
            return range(*bounds)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        a, b = literal(node.left, env), literal(node.right, env)
        if isinstance(a, set) and isinstance(b, set):
            return a | b
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult, ast.Sub, ast.Pow)):
        a, b = literal(node.left, env), literal(node.right, env)
        if isinstance(a, int) and isinstance(b, int) and not isinstance(a, bool):
            if isinstance(node.op, ast.Add):
                return a + b
            if isinstance(node.op, ast.Mult):
                return a * b
            if isinstance(node.op, ast.Sub):
                return a - b
            if 0 <= b <= 64:
                return a ** b
    return NotImplemented


class Reader:
    """Reads plan.py for the tables of the configuration: what each known_keys call allows, what validates each key, the
    defaults, and the keys refused whenever they are given."""

    VALIDATORS = {"integer", "choice", "boolean", "hex_octets", "fqdn", "version_text"}

    def __init__(self, tree: ast.Module):
        self.tree = tree
        self.consts = module_constants(tree)
        self.functions = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        self.callsites: dict[tuple[str, int], list[str]] = collections.defaultdict(list)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in self.functions:
                for i, arg in enumerate(node.args):
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        self.callsites[(node.func.id, i)].append(arg.value)
        self.tables: dict[str, dict] = {}        # table name -> {"keys": {key: condition}, "var": ...}
        self.validators: list[tuple[str, str, str]] = []   # (where, description, clause)
        self.defaults: dict[tuple[str, str], str] = {}     # (table, key) -> default expression
        self.refusals: dict[str, list[tuple[str, str]]] = collections.defaultdict(list)   # where -> [(kind, what)]
        self.unresolved: list[str] = []
        self.var_tables: dict[tuple[str, str], list[str]] = {}

    # -- strings with their placeholders --
    def strings(self, node: ast.AST, env: dict) -> list[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if isinstance(node, ast.Name):
            value = env.get(node.id, self.consts.get(node.id))
            if isinstance(value, Multi):
                return [str(v) for v in value]
            if isinstance(value, (str, int)) and not isinstance(value, bool):
                return [str(value)]
            return [f"<{node.id}>"]
        if isinstance(node, ast.JoinedStr):
            results = [""]
            for part in node.values:
                if isinstance(part, ast.Constant):
                    options = [str(part.value)]
                else:
                    options = self.strings(part.value, env)
                results = [r + o for r in results for o in options]
            return results
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return [a + b for a in self.strings(node.left, env) for b in self.strings(node.right, env)]
        if isinstance(node, ast.IfExp):
            return self.strings(node.body, env) + self.strings(node.orelse, env)
        return ["<" + ast.unparse(node) + ">"]

    def value_of(self, node: ast.AST, env: dict) -> object:
        """A constant, a Multi of constants, an Open, or NotImplemented."""
        value = literal(node, {**self.consts, **{k: v for k, v in env.items() if not isinstance(v, (Multi, Open))}})
        if value is not NotImplemented:
            return value
        if isinstance(node, ast.Name):
            return env.get(node.id, NotImplemented)
        return NotImplemented

    # -- the walk --
    def run(self) -> None:
        for fn in self.functions.values():
            env: dict[str, object] = {}
            for i, arg in enumerate(fn.args.args):
                sites = self.callsites.get((fn.name, i + 0))
                if sites:
                    env[arg.arg] = Multi(sites)
                else:
                    env[arg.arg] = Open(arg.arg)
            self.visit_body(fn.body, env, fn.name, guarded=False)

    def visit_body(self, body: list[ast.stmt], env: dict, fn: str, guarded: bool) -> None:
        for stmt in body:
            self.visit(stmt, env, fn, guarded)

    def visit(self, stmt: ast.stmt, env: dict, fn: str, guarded: bool) -> None:
        if isinstance(stmt, ast.For):
            inner = dict(env)
            self.bind_loop(stmt.target, stmt.iter, inner)
            self.scan(stmt.iter, env, fn, guarded)
            self.visit_body(stmt.body, inner, fn, guarded)
            self.visit_body(stmt.orelse, env, fn, guarded)
        elif isinstance(stmt, ast.If):
            self.scan(stmt.test, env, fn, guarded)
            presence = (isinstance(stmt.test, ast.Compare) and len(stmt.test.ops) == 1 and isinstance(stmt.test.ops[0], ast.In)
                        and isinstance(stmt.test.comparators[0], ast.Name))
            self.visit_body(stmt.body, env, fn, guarded or presence)
            self.visit_body(stmt.orelse, env, fn, guarded)
        elif isinstance(stmt, (ast.With, ast.Try)):
            self.visit_body(stmt.body, env, fn, guarded)
            for extra in getattr(stmt, "handlers", []):
                self.visit_body(extra.body, env, fn, guarded)
            self.visit_body(getattr(stmt, "orelse", []), env, fn, guarded)
            self.visit_body(getattr(stmt, "finalbody", []), env, fn, guarded)
        elif isinstance(stmt, ast.While):
            self.visit_body(stmt.body, env, fn, guarded)
        elif isinstance(stmt, (ast.FunctionDef, ast.ClassDef)):
            return
        else:
            self.scan(stmt, env, fn, guarded)
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                self.assign(stmt.targets[0], stmt.value, env, fn)

    def bind_loop(self, target: ast.AST, iterable: ast.AST, env: dict) -> None:
        if isinstance(iterable, ast.Call) and isinstance(iterable.func, ast.Name) and iterable.func.id == "enumerate":
            if isinstance(target, ast.Tuple) and len(target.elts) == 2:
                for t in target.elts:
                    if isinstance(t, ast.Name):
                        env[t.id] = Open(t.id)
            return
        values = self.value_of(iterable, env)
        if isinstance(values, Multi):
            values = tuple(values)
        if isinstance(values, (tuple, list)) and values:
            if isinstance(target, ast.Name):
                env[target.id] = Multi(values)
                return
            if isinstance(target, ast.Tuple) and all(isinstance(v, tuple) and len(v) == len(target.elts) for v in values):
                for k, t in enumerate(target.elts):
                    if isinstance(t, ast.Name):
                        env[t.id] = Multi(v[k] for v in values)
                return
        for t in ast.walk(target):
            if isinstance(t, ast.Name):
                env[t.id] = Open(t.id)

    def assign(self, target: ast.AST, value: ast.AST, env: dict, fn: str) -> None:
        if isinstance(target, ast.Name):
            if isinstance(value, (ast.JoinedStr, ast.Constant)) and (isinstance(value, ast.JoinedStr) or isinstance(value.value, str)):
                env[target.id] = Multi(self.strings(value, env))
            elif isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "known_keys":
                pass
            else:
                known = self.value_of(value, env)
                env[target.id] = known if known is not NotImplemented else Open(target.id)

    # -- the calls --
    def scan(self, node: ast.AST, env: dict, fn: str, guarded: bool) -> None:
        # known_keys calls assigned to a name: remember the name's table
        assigned: dict[int, str] = {}
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            assigned[id(node.value)] = node.targets[0].id
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                self.call(sub, env, fn, guarded, assigned.get(id(sub)))

    def allowed_keys(self, node: ast.AST, env: dict) -> dict[str, str]:
        """key -> the condition it is allowed under ('' for always)."""
        if isinstance(node, ast.IfExp):
            cond = ast.unparse(node.test)
            out: dict[str, str] = {}
            for k, v in self.allowed_keys(node.body, env).items():
                out[k] = (cond + (" and " + v if v else "")).strip()
            for k, v in self.allowed_keys(node.orelse, env).items():
                out.setdefault(k, ("not (" + cond + ")" + (" and " + v if v else "")))
            return out
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            out = self.allowed_keys(node.left, env)
            out.update(self.allowed_keys(node.right, env))
            return out
        value = self.value_of(node, env)
        if isinstance(value, Multi):
            value = set(value)
        if isinstance(value, (set, tuple, list)):
            return {str(k): "" for k in value}
        if isinstance(node, ast.Name):
            # a variable set from an IfExp earlier in the function
            raise Unreadable(f"plan.py: the allowed keys of a known_keys call are {ast.unparse(node)}, which this script does not follow")
        raise Unreadable(f"plan.py: the allowed keys of a known_keys call are {ast.unparse(node)}, which this script does not read")

    def call(self, node: ast.Call, env: dict, fn: str, guarded: bool, var: str | None) -> None:
        f = node.func
        name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
        args = node.args
        if name == "known_keys":
            if len(args) < 4:
                raise Unreadable(f"plan.py:{node.lineno}: a known_keys call this script does not read")
            wheres = self.strings(args[1], env)
            allowed_node = args[3]
            if isinstance(allowed_node, ast.Name) and allowed_node.id not in self.consts:
                allowed_node = self.local_value(fn, allowed_node.id, node.lineno)
            keys = self.allowed_keys(allowed_node, env)
            for w in wheres:
                entry = self.tables.setdefault(w, {"keys": {}})
                entry["keys"].update(keys)
                if var:
                    self.var_tables.setdefault((fn, var), [])
                    if w not in self.var_tables[(fn, var)]:
                        self.var_tables[(fn, var)].append(w)
        elif name in self.VALIDATORS and len(args) >= 3:
            self.validator(name, node, env)
        elif name == "path" and isinstance(f, ast.Attribute) and len(args) >= 2:
            clause = self.clause(args[2], env) if len(args) > 2 else ""
            for w in self.strings(args[0], env):
                self.validators.append((w, "a file", clause))
        elif name == "get" and isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and len(args) == 2:
            for key in self.strings(args[0], env):
                self.defaults[(f"{fn}:{f.value.id}", key)] = ast.unparse(args[1])
        elif name == "refuse" and isinstance(f, ast.Attribute) and len(args) >= 2:
            kind = "refused"
            for kw in node.keywords:
                if kw.arg == "kind" and isinstance(kw.value, ast.Constant):
                    kind = str(kw.value.value)
            whats = self.strings(args[1], env)
            for w in self.strings(args[0], env):
                self.refusals[w].append((kind, whats[0]))

    def local_value(self, fn: str, name: str, before: int) -> ast.AST:
        """The expression last assigned to a name in a function before a line."""
        found = None
        for node in ast.walk(self.functions[fn]):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                    and node.targets[0].id == name and node.lineno < before:
                found = node.value
        if found is None:
            raise Unreadable(f"plan.py: {name} in {fn} is not assigned before line {before}")
        return found

    def clause(self, node: ast.AST, env: dict) -> str:
        if isinstance(node, ast.Name):
            value = self.consts.get(node.id)
            if isinstance(value, str):
                return value
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        return ""

    def validator(self, name: str, node: ast.Call, env: dict) -> None:
        args = node.args
        wheres = self.strings(args[1], env)
        clause = ""
        if name == "integer" and len(args) >= 6:
            low, high = self.value_of(args[3], env), self.value_of(args[4], env)
            if not isinstance(low, int) or not isinstance(high, int):
                raise Unreadable(f"plan.py:{node.lineno}: an integer range this script does not read")
            desc = f"a whole number, {thousands(low)} to {thousands(high)}"
            clause = self.clause(args[5], env)
        elif name == "boolean":
            desc, clause = "true or false", self.clause(args[3], env) if len(args) > 3 else ""
        elif name == "choice" and len(args) >= 5:
            choices = self.value_of(args[3], env)
            if isinstance(choices, dict):
                choices = list(choices)
            if not isinstance(choices, (tuple, list)):
                raise Unreadable(f"plan.py:{node.lineno}: the choices of a choice() call are not constants")
            desc = "one of " + ", ".join(f'"{c}"' for c in sorted(choices))
            clause = self.clause(args[4], env)
        elif name == "hex_octets" and len(args) >= 5:
            sizes = self.value_of(args[3], env)
            if isinstance(sizes, range):
                text = f"{sizes.start} to {sizes.stop - 1}" if sizes.stop - sizes.start > 1 else str(sizes.start)
            elif isinstance(sizes, (tuple, list)):
                text = " or ".join(str(s) for s in sizes)
            else:
                raise Unreadable(f"plan.py:{node.lineno}: the sizes of a hex_octets() call are not constants")
            desc = f"hexadecimal digits, {text} octets"
            clause = self.clause(args[4], env)
        elif name == "fqdn":
            desc, clause = "an FQDN (RFC 1035 clauses 2.3.1 and 2.3.4)", self.clause(args[3], env) if len(args) > 3 else ""
        elif name == "version_text":
            desc = "three numbers 0 to 255 separated by dots"
            clause = "urdos/osupdate.h: major, minor, revision, an octet each"
        else:
            return
        for w in wheres:
            self.validators.append((w, desc, clause))

    # -- the result --
    def result(self) -> list[dict]:
        out = []
        for tname, entry in self.tables.items():
            rows = []
            for key, cond in sorted(entry["keys"].items()):
                full = f"{tname}.{key}" if tname else key
                desc, clause = self.find_validator(full, tname)
                default = self.find_default(tname, key)
                children = [t for t in self.tables if t == full or t.startswith(full + "[")]
                if not desc and children:
                    desc = ("a list of tables " if any("[" in t[len(full):] for t in children) else "a table ") + ", ".join(
                        code(show_name(t)) for t in sorted(children))
                refused = self.refusals.get(full, [])
                texts = [(f"(not built) {what}" if kind == "not built" else what) for kind, what in refused]
                note = re.sub(r"<[^<>]*>", "...", "; ".join(dict.fromkeys(texts)))
                rows.append({"key": key, "condition": cond, "type": desc, "default": default, "clause": clause, "note": note})
            out.append({"name": tname, "rows": rows})
        return out

    def find_validator(self, full: str, table_name: str) -> tuple[str, str]:
        exact = [(d, c) for w, d, c in self.validators if w == full]
        if exact:
            return exact[0]
        for w, d, c in self.validators:
            if "<" in w and re.fullmatch(re.sub(r"<[^>]*>", r"[A-Za-z0-9_]+", re.escape(w).replace("\\<", "<").replace("\\>", ">")), full):
                return d, c
        return "", ""

    def find_default(self, table_name: str, key: str) -> str:
        for var_key, tables in self.var_tables.items():
            if table_name in tables and (f"{var_key[0]}:{var_key[1]}", key) in self.defaults:
                return self.defaults[(f"{var_key[0]}:{var_key[1]}", key)]
        return ""


def show_name(name: str) -> str:
    return re.sub(r"\[<\w+>\]", "[n]", name) or "(top level)"


def build_keys(root: pathlib.Path) -> str:
    text = read(root, "tools/urdos_build/plan.py")
    reader = Reader(ast.parse(text))
    reader.run()
    tables = reader.result()
    if not tables:
        raise Unreadable("plan.py: no known_keys call found")
    # Tables that differ only in a domain's name are one table.
    merged: dict[str, dict] = {}
    for t in tables:
        shape = json.dumps(t["rows"], sort_keys=True).replace("isd_a", "<d>").replace("isd_r", "<d>")
        entry = merged.setdefault(shape, {"names": [], "rows": t["rows"]})
        entry["names"].append(show_name(t["name"]))
    config_py = read(root, "tools/urdos_build/config.py")
    note = ""
    if "SCHEMA" in config_py and not re.search(r"^SCHEMA\b", config_py, re.M):
        note = ("`tools/urdos_build/config.py` names a `SCHEMA` in its docstring; the module has none. The keys below are the "
                "`known_keys(...)` calls of `tools/urdos_build/plan.py`, which is where the builder refuses a key it does not know.")
    body = [
        "# urdos-build: the keys of the configuration",
        "",
        generated_note("`tools/urdos_build/plan.py`, read as a syntax tree (the module is not imported)"),
        "",
        "Every table of a `urdos-build` configuration file, with the keys it allows, what each key is held to, its default "
        "where the reader gives one, and the clause it is held to. A key that a table does not list is refused with "
        "\"is no key of this table\". What the keys mean is on [urdos-build: the image builder](../configuration/urdos-build.md).",
        "",
        note,
        "",
        "A key shown with a condition is allowed only when it holds. A key that is refused whenever it is given is shown "
        "with the refusal. `n` stands for the number of an item of a list.",
    ]
    for entry in sorted(merged.values(), key=lambda e: (e["names"][0] != "(top level)", e["names"][0])):
        names = ", ".join(code(n) for n in entry["names"])
        body += ["", f"## {', '.join(entry['names'])}", "", f"Table {names}.", ""]
        rows = []
        for r in entry["rows"]:
            key = code(r["key"]) + (f" (only when `{r['condition']}`)" if r["condition"] else "")
            rows.append([key, r["type"] or "-", code(r["default"]) if r["default"] else "-", r["clause"] or "-", r["note"] or "-"])
        body.append(table(["Key", "Accepts", "Default", "Held to", "Refusal (the message follows the key's name)"], rows))
    # The [ipae] section is read by tools/urdos_build/ipae.py from its own tables of keys,
    # ranges and defaults (SECONDS, COUNTS, FLAGS), taken here as literals from its syntax tree.
    ipae_tree = ast.parse(read(root, "tools/urdos_build/ipae.py"))
    lit = {n.targets[0].id: ast.literal_eval(n.value) for n in ipae_tree.body
           if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
           and n.targets[0].id in ("SECONDS", "COUNTS", "FLAGS")}
    if set(lit) != {"SECONDS", "COUNTS", "FLAGS"}:
        raise Unreadable("tools/urdos_build/ipae.py: SECONDS, COUNTS and FLAGS not all found")
    rows = [[code(k), f"integer {lo} to {hi} (seconds)", code(str(d)), "urdos/ipae_settings.h", "-"] for k, _, lo, hi, d in lit["SECONDS"]]
    rows += [[code(k), f"integer {lo} to {hi} (0 never)", code(str(d)), "urdos/ipae_settings.h", "-"] for k, _, lo, hi, d in lit["COUNTS"]]
    rows += [[code(k), "true or false", code("true"), "register pages UX-21 and UX-22", "-"] for k, _ in lit["FLAGS"]]
    body += ["", "## ipae", "", "Table `ipae` (tools/urdos_build/ipae.py).", "",
             table(["Key", "Accepts", "Default", "Held to", "Refusal (the message follows the key's name)"], rows)]
    return page("urdos-build keys", "\n".join(body))


# ---- coverage.md ----

STATUS_ORDER = ["built", "in part", "open", "excluded", "deferred", "not applicable", "other"]


def status_of(text: str) -> str:
    low = text.strip().lower()
    for prefix in ("built", "in part", "open", "excluded", "deferred", "not applicable"):
        if low.startswith(prefix):
            return prefix
    return "other"


def coverage(root: pathlib.Path) -> str:
    text = read(root, "design/coverage.tsv")
    rows = list(csv.DictReader(text.splitlines(), delimiter="\t", quoting=csv.QUOTE_NONE))
    for need in ("id", "document", "status"):
        if not rows or need not in rows[0]:
            raise Unreadable(f"design/coverage.tsv: no column {need}")
    by_status = collections.Counter(status_of(r["status"]) for r in rows)
    by_document: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for r in rows:
        by_document[r["document"].strip() or "(none)"][status_of(r["status"])] += 1
    other = [r["id"] for r in rows if status_of(r["status"]) == "other"]
    body = [
        "# Coverage of the documents",
        "",
        generated_note("`design/coverage.tsv`"),
        "",
        "`design/coverage.tsv` has one row for each feature of a document that the code is held against. A row has the "
        "document, its version, the clause and page, the feature, the files of the tree that hold it and a status. "
        "The first word of a "
        "row's `status` decides the count: `built`, `in part`, `open`, `excluded`, `deferred` or `not applicable`; a row "
        "whose status starts with any other word is counted under `other`. The document names are as the sheet writes them.",
        "",
        f"The sheet has {len(rows)} rows. How far the build has come is on the "
        "[implementation status](../conformance/implementation-status.md) page.",
        "",
        "## Rows by status",
        "",
        table(["Status", "Rows"], [[s, by_status[s]] for s in STATUS_ORDER] + [["all", len(rows)]]),
    ]
    if other:
        body += ["", "Rows under `other`: " + ", ".join(code(i) for i in other) + "."]
    body += ["", "## Rows by document and status", ""]
    order = sorted(by_document.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))
    body.append(table(["Document"] + STATUS_ORDER + ["all"],
                      [[d] + [c[s] or "" for s in STATUS_ORDER] + [sum(c.values())] for d, c in order]))
    return page("Coverage", "\n".join(body))


# ---- card-differences.md ----

DIFFERENCES = "design/differences.tsv"
DIFFERENCES_PAGE = "card-differences.md"
DIFF_COLUMNS = ("id", "document", "version", "clause", "excerpt", "command or procedure", "what UrdOS does (file:line)",
                "what the reference cards do", "kind", "register", "source")
# The kinds of a difference, in the order of the page, and what each says.
DIFF_KINDS = {
    "conforms where another card does not": "UrdOS does what the clause asks and a reference card does not.",
    "a choice the clause leaves open": "The clause leaves the answer to the card; UrdOS's choice has its page in the register.",
    "UD deviation": "UrdOS departs from what the clause asks; the deviation has its page in the register.",
    "UX extension": "UrdOS does something no clause defines; the extension has its page in the register.",
    "both conform": "Both answers meet the clause; the difference is in the profile, the image or a build setting.",
}
# The register prefix a kind has to name; the two kinds without one name "conforms" or any page of the register.
DIFF_REGISTER = {"a choice the clause leaves open": "UX-", "UD deviation": "UD-", "UX extension": "UX-"}
# The public page gives the behaviour only. The other cards' answers, their labels and the
# values that could tell a card apart stay in the table; the page says one of these instead.
DIFF_OTHER_CONFORMS = "conforms where a reference card does not"
DIFF_OTHER_DIFFERS = "a reference card answers differently"
DIFF_OTHER_NOT_SEEN = "not seen on a reference card"
# A card's label (R and a number) on the page stops the script; so does a source path, which the page does not show.
DIFF_LABEL = re.compile(r"\bR\d+\b")
# What UrdOS does, as the table writes it, ends in the places of the code that do it: "(core/src/isdr.c:1865, ...)". The
# page leaves them out; the table keeps them.
DIFF_PLACES = re.compile(r"\s*\((?:[^()]*?[\w.-]+/[\w./-]+\.(?:c|h|py):\d[^()]*)\)")


def difference_other(r: dict) -> str:
    """What the public page says of the other cards."""
    if r["what the reference cards do"].startswith("not observed"):
        return DIFF_OTHER_NOT_SEEN
    if r["kind"] == "conforms where another card does not":
        return DIFF_OTHER_CONFORMS
    return DIFF_OTHER_DIFFERS


def differences(root: pathlib.Path) -> str:
    text = read(root, DIFFERENCES)
    rows = list(csv.DictReader(text.splitlines(), delimiter="\t", quoting=csv.QUOTE_NONE))
    if not rows:
        raise Unreadable(f"{DIFFERENCES}: no rows")
    for need in DIFF_COLUMNS:
        if need not in rows[0]:
            raise Unreadable(f"{DIFFERENCES}: no column {need}")
    known_rows = {r["id"] for r in csv.DictReader(read(root, "design/coverage.tsv").splitlines(), delimiter="\t",
                                                  quoting=csv.QUOTE_NONE)}
    pages = {e["id"]: e for e in register_entries(root, known_rows)}
    seen: set[str] = set()
    for r in rows:
        rid = r["id"]
        if not re.fullmatch(r"CD-\d{3}", rid or ""):
            raise Unreadable(f"{DIFFERENCES}: {rid!r} is no id like CD-001")
        if rid in seen:
            raise Unreadable(f"{DIFFERENCES}: {rid} twice")
        seen.add(rid)
        for need in DIFF_COLUMNS:
            if not (r.get(need) or "").strip():
                raise Unreadable(f"{DIFFERENCES}: {rid} has no {need}")
        if r["kind"] not in DIFF_KINDS:
            raise Unreadable(f"{DIFFERENCES}: {rid}: kind {r['kind']!r} is not one of {', '.join(DIFF_KINDS)}")
        if not re.search(r"\b(?:clause|section) [A-Z]?\d+(?:\.\d+)*\b", r["clause"]):
            raise Unreadable(f"{DIFFERENCES}: {rid} names no clause (clause 10.1.1, or section 4 for an RFC)")
        prefix = DIFF_REGISTER.get(r["kind"])
        if prefix is None:
            if r["register"] != "conforms" and r["register"] not in pages:
                raise Unreadable(f"{DIFFERENCES}: {rid}: a row of kind {r['kind']!r} names conforms or a register page, "
                                 f"not {r['register']!r}")
        elif not r["register"].startswith(prefix) or r["register"] not in pages:
            raise Unreadable(f"{DIFFERENCES}: {rid}: a row of kind {r['kind']!r} names a register page {prefix}nn, "
                             f"not {r['register']!r}")

    def where(r: dict) -> str:
        if r["register"] == "conforms":
            return "conforms"
        return f"[{r['register']}](../register/{pages[r['register']]['file']})"

    def citation(r: dict) -> str:
        if r["version"] == "none":
            return r["clause"]
        short = r["document"].split()[-1]
        if r["clause"].startswith(short):
            return f"{r['document']} ({r['version']}) {r['clause'][len(short):].strip()}"
        return f"{r['document']} {r['version']} {r['clause']}"

    def urdos(r: dict) -> str:
        return DIFF_PLACES.sub("", r["what UrdOS does (file:line)"]).strip()

    by_kind = collections.Counter(r["kind"] for r in rows)
    body = [
        "# Where UrdOS answers differently from other cards",
        "",
        generated_note(f"`{DIFFERENCES}`"),
        "",
        "Two cards that meet the same specifications can still answer the same command differently. This page lists the "
        "differences known between UrdOS and reference cards: for each, the clause that governs it, what the clause says, "
        "what UrdOS does, and whether a reference card answers differently or does not meet the clause. It describes "
        "UrdOS's behaviour only; what a given reference card answers is not shown.",
        "",
        "Each row has one of five kinds. A row whose kind is a choice, a deviation or an extension names the page of the "
        "[register of extensions and deviations](../register/index.md) that holds it; the others say `conforms`, or name "
        "the page of a behaviour that is registered for another reason.",
        "",
        table(["Kind", "What it means", "Rows"], [[k, v, by_kind[k]] for k, v in DIFF_KINDS.items()] + [["all", "", len(rows)]]),
    ]
    order: list[str] = []
    for r in rows:
        if r["document"] not in order:
            order.append(r["document"])
    for document in order:
        rs = [r for r in rows if r["document"] == document]
        body += ["", f"## {document}", "",
                 table(["Row", "Clause", "The clause says", "Command or procedure", "UrdOS", "Reference cards", "Kind", "Register"],
                       [[r["id"], citation(r), '"' + r["excerpt"] + '"', r["command or procedure"], urdos(r),
                         difference_other(r), r["kind"], where(r)] for r in rs])]
    text = page("Card differences", "\n".join(body))
    label = DIFF_LABEL.search(text)
    if label:
        raise Unreadable(f"{DIFFERENCES}: the page would name the card {label.group(0)} (behaviour only)")
    place = re.search(r"[\w.-]+/[\w./-]+\.(?:c|h|py):\d+", text)
    if place:
        raise Unreadable(f"{DIFFERENCES}: the page would show the place {place.group(0)}; write it in parentheses at the "
                         "end of what UrdOS does")
    return text


# ---- board-figures.md ----

class NotChecked(Exception):
    """The figures of the cross builds are not there (or not all of them)."""


FIRMWARE_LINE = re.compile(r"firmware for (\w+): flash (\d+) of the (\d+) of a slot's payload \(the core (\d+), the crypto library (\d+), "
                           r"the SDK and the port the rest\); RAM (\d+) of (\d+) \(the stack (\d+) of it\), (-?\d+) spare of at least (\d+)")
BOOT_LINE = re.compile(r"boot code for (\w+): flash (\d+) of its (\d+), RAM (\d+)")
DEEPEST_LINE = re.compile(r"the deepest item (\S+): (\d+) octets, with the deepest handler on top (\d+)")
STACK_LINE = re.compile(r"the stack: (\d+) octets \(\.stack_dummy\); two thirds of it (\d+); the deepest (\d+) \(([\d.]+) % of it\)")
STORE_LINE = re.compile(r"the store's room: (\d+) copies of TS\.48 on (\S+) \((\d+) slots\)")


def run_size_report(root: pathlib.Path, args: list[str]) -> str:
    """The output of tools/size_report.py; its exit status does not matter (it is 1 when over budget), its line does."""
    try:
        done = subprocess.run([sys.executable, str(root / "tools" / "size_report.py")] + args, capture_output=True, text=True, cwd=root)
    except OSError as error:
        raise NotChecked(f"tools/size_report.py does not run: {error.strerror}") from None
    return done.stdout


def board_figures(root: pathlib.Path, with_figures: bool = True) -> str:
    """The page. With the figures when every build is there; NotChecked when none or not all are, unless `with_figures`
    is False (the page of the limits alone)."""
    data = json.loads(read(root, "budget.json"))["boards"]["pico2"]
    check = read(root, "tools/check.sh")
    variants = re.findall(r'^\s*pico2_build (pico2[\w-]*) "([^"]+)"', check, re.M)
    if not variants:
        raise Unreadable("tools/check.sh: no pico2_build call found")
    cmake = read(root, "ports/pico2/CMakeLists.txt")
    stack_default = re.search(r"set\(URDOS_PICO2_STACK (0x[0-9A-Fa-f]+) CACHE", cmake)
    if not stack_default:
        raise Unreadable("ports/pico2/CMakeLists.txt: no URDOS_PICO2_STACK default found")
    sizes_missing = []
    figures: list[dict] = []
    if with_figures:
        build = root / "build"
        for folder, what in variants:
            elf, mapfile, log = build / folder / "urdos_pico2.elf", build / folder / "urdos_pico2.map", build / f"{folder}-stack.log"
            if not (elf.is_file() and mapfile.is_file() and log.is_file()):
                sizes_missing.append(folder)
                continue
            line = FIRMWARE_LINE.search(run_size_report(root, ["--firmware", str(elf), str(mapfile), "pico2"]))
            deepest, stack = DEEPEST_LINE.search(log.read_text(errors="replace")), STACK_LINE.search(log.read_text(errors="replace"))
            if not (line and deepest and stack):
                raise NotChecked(f"no figures could be read for build/{folder} (is the Arm toolchain on the PATH?)")
            figures.append({"dir": folder, "what": what, "flash": int(line[2]), "core": int(line[4]), "crypto": int(line[5]),
                            "ram": int(line[6]), "stack_ram": int(line[8]), "spare": int(line[9]), "deepest": int(deepest[3]),
                            "stack": int(stack[1]), "percent": stack[4]})
        boot_elf, boot_log = build / "pico2-osu" / "urdos_pico2_osboot.elf", build / "pico2-osboot-stack.log"
        boot = None
        if boot_elf.is_file() and boot_log.is_file():
            bl = BOOT_LINE.search(run_size_report(root, ["--boot", str(boot_elf), "pico2"]))
            bs = STACK_LINE.search(boot_log.read_text(errors="replace"))
            if bl and bs:
                boot = {"flash": int(bl[2]), "ram": int(bl[4]), "deepest": int(bs[3]), "stack": int(bs[1]), "percent": bs[4]}
        if sizes_missing or boot is None:
            raise NotChecked("no cross build" if len(sizes_missing) == len(variants) else
                             "the cross build is incomplete: " + ", ".join(sizes_missing + ([] if boot else ["the boot code"])))
        store = root / "build" / "store-fill.log"
        found = STORE_LINE.search(store.read_text(errors="replace")) if store.is_file() else None
        if not found:
            raise NotChecked("no build/store-fill.log with the store's count (the test is skipped without the specification library or pySim)")
    body = [
        "# The Pico 2 in figures",
        "",
        generated_note("`budget.json` and the files the cross-build stage of `tools/check.sh` leaves under `build/`"),
        "",
        "<!-- The rule of this page: its figures exist only after the cross builds of tools/check.sh. tools/gen_docs.py --check "
        "compares the page only when every build's files are present, and otherwise prints \"not checked: no cross build\" "
        "(or what is missing) and does not fail; a run without --check then leaves the page as it is. -->",
        "",
        "The limits are the board's physical ones. The figures are what the last gate measured. "
        "They exist only after the cross builds: `tools/gen_docs.py --check` compares this page with them when every build is "
        "there, and says \"not checked: no cross build\" without failing when a build or the Arm tools are missing.",
        "",
        "## Limits",
        "",
        table(["Limit", "Value"], [
            ["a firmware's flash", f"{thousands(data['slot_payload'])} octets, an OS slot's payload"],
            ["the boot code's flash", f"{thousands(data['boot_code'])} octets"],
            ["RAM", f"{thousands(data['ram'])} octets, of which at least {thousands(data['ram_spare_min'])} stay free"],
            ["the stack", f"the deepest call chain at most two thirds of the stack (`stack_factor` of `budget.json`; the firmware's stack is {thousands(int(stack_default[1], 16))} octets, `URDOS_PICO2_STACK`)"],
            ["the store", "takes the TS.48 test profile at least 8 times (`COPIES_MIN` of `tests/test_store_fill.py`)"],
        ]),
    ]
    if not with_figures:
        body += ["", "No figures are recorded: the page is made again by `tools/gen_docs.py` after the gate's cross builds."]
        return page("The Pico 2 in figures", "\n".join(body))
    pct = lambda v, of: f"{100 * v / of:.1f} %"  # noqa: E731
    body += ["", "## Firmware builds", "",
             table(["Build", "Flash (octets)", "of the slot payload", "of it the core", "of it the crypto library", "RAM (octets)", "Spare RAM",
                    "Stack", "Deepest chain", "of the stack"],
                   [[f"{f['what']} (`build/{f['dir']}`)", thousands(f["flash"]), pct(f["flash"], data["slot_payload"]), thousands(f["core"]),
                     thousands(f["crypto"]), thousands(f["ram"]), thousands(f["spare"]), thousands(f["stack"]), thousands(f["deepest"]),
                     f"{f['percent']} %"] for f in figures]),
             "", "`Flash` is code, constants and the initial values of `.data`; the SDK and the port take the rest."]
    body += ["", "## Boot code (the OS update build)", "",
             table(["Flash (octets)", "of its limit", "RAM (octets)", "Stack", "Deepest chain", "of the stack"],
                   [[thousands(boot["flash"]), pct(boot["flash"], data["boot_code"]), thousands(boot["ram"]), thousands(boot["stack"]),
                     thousands(boot["deepest"]), f"{boot['percent']} %"]])]
    body += ["", "## Profiles that fit", "",
             f"The store on the board's geometry (`{found[2]}`, {found[3]} slots) took {found[1]} copies of the TS.48 test profile "
             "(`tests/test_store_fill.py`; the gate asks for at least 8)."]
    return page("The Pico 2 in figures", "\n".join(body))


# ---- conformance/implementation-status.md ----

STATES = ("built", "in part", "not built")

# The area of a row of design/coverage.tsv, for the status page: the ids first, then the document. The names are those of the
# pages of site-docs/limitations/. A row that is open or in part and is in no area stops the script.
AREAS = [
    "Transport, file system and applications",
    "Security and algorithms",
    "Toolkit and BIP",
    "OTA and remote management",
    "GlobalPlatform",
    "eUICC (SGP.22, SGP.32) and profiles",
    "Applet runtime",
    "The board and the OS update",
]
AREA_IDS = [
    "C1 C5 C10 A17 A25 A43 A59 A80 A110 A111 A120 A121 A123 A129 A134 A136 A137 A138 A139 A140 A141 A143 A186 A192 A197 A202 "
    "A203 A205 A208 A184 A330 A413 A414 X1 X4 X8 X9 X11 X12 A1 A2 A7 A9 A10 A11 A22 A35 A36 A37 A38 A51 A52 A60 A130",
    "C8 C12 A5 A20 A26 A44 A54 A55 A57 A90 A132 A178 A179 A195 A245 A246 A247 A319 A320 A419 A422 A423 A424 A425 A426 A438 "
    "A498 A499 A562 A566 A608 X2 X5 X7",
    "A21 A47 A48 A118 A145 A148 A151 A153 A154 A161 A162 A168 A169 A170 A174 A175 A177 A180 A189 A206 A207 A210 A211 A213 "
    "A214 A218 A223 A225 A227 A230 A235 A236 A237 A695",
    "C15 C16 A45 A50 A117 A157 A160 A164 A165 A181 A188 A220 A226 A233 A313 A380 A381 A382 A383 A384 A385 A386 A388 A389 A600 "
    "A399 A436 A495 A496 A497 A506 A509 A119 A530",
    "A16 A18 A28 A30 A31 A32 A34 A42 A58 A101 A102 A103 A112 A248 A250 A251 A252 A253 A254 A256 A257 A258 A259 A260 A261 "
    "A262 A265 A267 A268 A274 A276 A277 A278 A280 A281 A282 A284 A285 A286 A287 A289 A290 A292 A415 A416 A417 A604 A418 A507 "
    "A687 A688 A689 A690 A691 A692 A693 A694 A12 A53 A61",
    "C17 C18 C19 C20 C21 C23 C29 C31 A6 A33 A46 A63 A66 A67 A68 A69 A73 A74 A75 A76 A93 A96 A97 A106 A307 A309 A311 A315 "
    "A321 A322 A324 A327 A333 A341 A342 A343 A344 A346 A347 A348 A357 A359 A363 A366 A368 A372 A378 A404 A671 A405 A406 A432 "
    "A510 A521 A377 X6 A308",
    "C24 C27 C28 A8 A13 A87 A88 A89 A113 A114 A115 A116 A122 A171 A172 A173 A182 A239 A240 A241 A242 A243 A271 A293 A294 "
    "A295 A296 A298 A299 A301 A304 A305 A492 A493 A512 A513 A302 A303",
    "C25 X3 X10 A64 A125 A402 A408 A409 A420 A427 A428 A429 A379 A430 A431 A433 A434 A503 A508 A92",
]
AREA_OF = {i: n for n, ids in enumerate(AREA_IDS) for i in ids.split()}
GP_PREFIXES = ("GP Amendment", "GPD_SPE", "GP Card", "GP Common", "GP UICC", "GPC ")

LEFT = re.compile(r"\b[Ll]eft(?: with [^:]{1,40})?:\s+")
TYPOGRAPHY = (("™", ""), ("–", "-"), ("—", " - "), ("‘", "'"), ("’", "'"), ("“", '"'), ("”", '"'),
              ("…", "..."), (" ", " "))


def scrub(text: str) -> str:
    """A text of the sheet in plain ASCII typography."""
    for a, b in TYPOGRAPHY:
        text = text.replace(a, b)
    return text.strip()


def cut(text: str, n: int) -> str:
    text = text.strip()
    if len(text) <= n:
        return text
    head = text[:n]
    k = max(head.rfind("; "), head.rfind(". "))
    if k < n * 0.45:
        k = max(k, head.rfind(", "))
    if k < n * 0.45:
        k = head.rfind(" ")
    return head[:k].rstrip(" ,;.:") + " ..."


def table_text(text: str) -> str:
    """A text in a table cell of this page: no pipe, no tag, no brace."""
    text = " ".join(text.replace("|", "/").replace("<", "&lt;").replace(">", "&gt;").replace("*", "\\*")
                    .replace("{", "&#123;").replace("}", "&#125;").split())
    return text


def left_part(row: dict) -> str:
    """What the status of an open or in part row says is left: the text after its last "left:", else what follows the state
    word in its newest layer, else the feature."""
    layers = row["status"].strip().split(" | ")
    if any(layer.startswith("before:") for layer in layers[1:]):
        layers = layers[:1]
    for layer in reversed(layers):
        found = list(LEFT.finditer(layer))
        if found:
            return cut(scrub(layer[found[-1].end():]), 360)
    last = re.sub(r"^(?:in part|open|built)[^:]*:\s*", "", layers[-1].strip(), flags=re.I)
    last = scrub(last)
    if last and last.lower() not in ("open", "in part"):
        return cut(last, 300)
    return cut(scrub(row.get("the document / the feature", "")), 300)


def area_of(row: dict) -> str:
    n = AREA_OF.get(row["id"])
    if n is None and row["document"].startswith(GP_PREFIXES):
        n = 4
    if n is None:
        raise Unreadable(f"design/coverage.tsv: the open or in part row {row['id']} is in no area of tools/gen_docs.py AREA_IDS")
    return AREAS[n]


def register_entries(root: pathlib.Path, known_rows: set[str]) -> list[dict]:
    """The register's pages (ux-*.md, ud-*.md) with the id and title, state and rows of their front matter."""
    folder = root / "site-docs" / "register"
    entries = []
    for path in sorted(folder.glob("u[xd]-*.md")):
        rel = f"site-docs/register/{path.name}"
        text = path.read_text(encoding="utf-8")
        m = re.match(r"---\n(.*?)\n---\n", text, re.S)
        if not m:
            raise Unreadable(f"{rel}: no front matter")
        front = {}
        for line in m.group(1).split("\n"):
            key, _, value = line.partition(":")
            front[key.strip()] = value.strip()
        title = front.get("title", "").strip('"')
        t = re.match(r"(U[XD]-\d+): (.*)", title)
        if not t:
            raise Unreadable(f"{rel}: the title is no 'UX-nn: ...' or 'UD-nn: ...'")
        if front.get("state") not in STATES:
            raise Unreadable(f"{rel}: state is {front.get('state')!r}, not one of {', '.join(STATES)}")
        rows_text = front.get("rows", "")
        r = re.fullmatch(r"\[([A-Z0-9, ]*)\]", rows_text)
        if not r:
            raise Unreadable(f"{rel}: rows is no list like [A1, C2]")
        rows = [x.strip() for x in r.group(1).split(",") if x.strip()]
        for i in rows:
            if i not in known_rows:
                raise Unreadable(f"{rel}: row {i} is not in design/coverage.tsv")
        entries.append({"id": t.group(1), "title": t.group(2), "state": front["state"], "rows": rows, "file": path.name})
    if not entries:
        raise Unreadable("site-docs/register: no page ux-*.md or ud-*.md")
    return entries


# ---- the figure by estimated effort ----

EFFORT_FILE = "design/effort.tsv"


def effort(root: pathlib.Path, rows: list[dict]):
    """design/effort.tsv: one line per row of the sheet (id, size in units, fraction done, basis). None when the file is
    absent. Every row of the sheet has its line and no line names another row; the fraction agrees with the row's status
    (open, excluded, deferred and not applicable 0; in part above 0 and below 1; built 0.9 or more)."""
    path = root / EFFORT_FILE
    if not path.exists():
        return None
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0].split("\t")[:3] != ["id", "size", "fraction"]:
        raise Unreadable(f"{EFFORT_FILE}: the header is not id, size, fraction, basis")
    sized: dict[str, tuple[float, float, str]] = {}
    for n, line in enumerate(lines[1:], 2):
        cells = line.split("\t")
        if len(cells) < 3:
            raise Unreadable(f"{EFFORT_FILE}:{n}: fewer than three cells")
        try:
            size, fraction = float(cells[1]), float(cells[2])
        except ValueError:
            raise Unreadable(f"{EFFORT_FILE}:{n}: size or fraction is no number") from None
        if cells[0] in sized:
            raise Unreadable(f"{EFFORT_FILE}:{n}: {cells[0]} twice")
        if size < 0 or not 0.0 <= fraction <= 1.0:
            raise Unreadable(f"{EFFORT_FILE}:{n}: size below 0 or fraction outside 0 to 1")
        sized[cells[0]] = (size, fraction, cells[3] if len(cells) > 3 else "")
    ids = [r["id"] for r in rows]
    missing = [i for i in ids if i not in sized]
    extra = sorted(set(sized) - set(ids))
    if missing or extra:
        raise Unreadable(f"{EFFORT_FILE}: rows of the sheet without a size {missing[:8]}; sizes of no row {extra[:8]}")
    wrong = []
    for r in rows:
        state, (size, fraction, _) = status_of(r["status"]), sized[r["id"]]
        if (state in ("open", "excluded", "deferred", "not applicable") and fraction != 0.0) or \
                (state == "in part" and not 0.0 < fraction < 1.0) or (state == "built" and fraction < 0.9):
            wrong.append(f"{r['id']} ({state}, {fraction})")
    if wrong:
        raise Unreadable(f"{EFFORT_FILE}: the fraction does not agree with the sheet's status: {', '.join(wrong[:8])}")
    counted = [r for r in rows if status_of(r["status"]) not in ("excluded", "deferred", "not applicable")]
    total = sum(sized[r["id"]][0] for r in counted)
    done = sum(sized[r["id"]][0] * sized[r["id"]][1] for r in counted)
    left = sorted(((sized[r["id"]][0] * (1.0 - sized[r["id"]][1]), r["id"], status_of(r["status"]), sized[r["id"]][2])
                   for r in counted), key=lambda t: (-t[0], t[1]))
    return total, done, [t for t in left if t[0] > 0][:20]


# ---- what a release without the applet runtime leaves out ----

RUNTIME_ROWS = "tools/data/applet_runtime_rows.tsv"
DEPENDS = ("whole", "in part")


def without_runtime(root: pathlib.Path) -> bool:
    """Whether the release is the build without the applet runtime: the default of the meson option applet_runtime. The
    option is the one place the build says it, so the page cannot disagree with what a default build makes."""
    for option in parse_options(read(root, "meson_options.txt")):
        if option["name"] == "applet_runtime":
            return option["value"] is False
    raise Unreadable("meson_options.txt: no option applet_runtime")


def runtime_rows(root: pathlib.Path, entries: list[dict], known_rows: set[str]) -> dict[str, str]:
    """tools/data/applet_runtime_rows.tsv: the register entries (UX-nn, UD-nn) and the rows of the sheet that depend on the
    applet runtime, each whole or in part. Every id is an entry or a row, and none is there twice."""
    known = known_rows | {e["id"] for e in entries}
    lines = [line for line in read(root, RUNTIME_ROWS).splitlines() if line and not line.startswith("#")]
    if not lines or lines[0].split("\t") != ["id", "depends"]:
        raise Unreadable(f"{RUNTIME_ROWS}: the header is not id, depends")
    found: dict[str, str] = {}
    for line in lines[1:]:
        cells = line.split("\t")
        if len(cells) != 2 or cells[1] not in DEPENDS:
            raise Unreadable(f"{RUNTIME_ROWS}: {line!r} is no id and one of {', '.join(DEPENDS)}")
        if cells[0] not in known:
            raise Unreadable(f"{RUNTIME_ROWS}: {cells[0]} is no register entry and no row of design/coverage.tsv")
        if cells[0] in found:
            raise Unreadable(f"{RUNTIME_ROWS}: {cells[0]} twice")
        found[cells[0]] = cells[1]
    return found


def release_mark(depends: str | None) -> str:
    return {"whole": " (not in this release)", "in part": " (in part not in this release)"}.get(depends or "", "")


UNTESTED_ROWS = "tools/data/release_untested_rows.tsv"
UNTESTED_MARK = " (not tested for this release)"


def untested_rows(root: pathlib.Path, known_rows: set[str], left_out: dict[str, str]) -> dict[str, list[str]]:
    """tools/data/release_untested_rows.tsv: the rows of the sheet built or in part by functions the build without an
    applet runtime has, whose only suites run only with a runtime. Every id is a row, none is there twice or also in
    tools/data/applet_runtime_rows.tsv, and every suite is a file of the tree."""
    lines = [line for line in read(root, UNTESTED_ROWS).splitlines() if line and not line.startswith("#")]
    if not lines or lines[0].split("\t") != ["id", "suites"]:
        raise Unreadable(f"{UNTESTED_ROWS}: the header is not id, suites")
    found: dict[str, list[str]] = {}
    for line in lines[1:]:
        cells = line.split("\t")
        if len(cells) != 2 or not cells[1].split():
            raise Unreadable(f"{UNTESTED_ROWS}: {line!r} is no id and its suites")
        if cells[0] not in known_rows:
            raise Unreadable(f"{UNTESTED_ROWS}: {cells[0]} is no row of design/coverage.tsv")
        if cells[0] in found:
            raise Unreadable(f"{UNTESTED_ROWS}: {cells[0]} twice")
        if cells[0] in left_out:
            raise Unreadable(f"{UNTESTED_ROWS}: {cells[0]} is also in {RUNTIME_ROWS}")
        for suite in cells[1].split():
            if not (root / suite).is_file():
                raise Unreadable(f"{UNTESTED_ROWS}: {cells[0]}: {suite} is no file of the tree")
        found[cells[0]] = cells[1].split()
    return found


def row_mark(row_id: str, left_out: dict[str, str], untested: dict[str, list[str]]) -> str:
    return release_mark(left_out.get(row_id)) + (UNTESTED_MARK if row_id in untested else "")


def implementation_status(root: pathlib.Path) -> str:
    text = read(root, "design/coverage.tsv")
    rows = list(csv.DictReader(text.splitlines(), delimiter="\t", quoting=csv.QUOTE_NONE))
    for need in ("id", "document", "clause", "status"):
        if not rows or need not in rows[0]:
            raise Unreadable(f"design/coverage.tsv: no column {need}")
    entries = register_entries(root, {r["id"] for r in rows})
    left_out = runtime_rows(root, entries, {r["id"] for r in rows}) if without_runtime(root) else {}
    untested = untested_rows(root, {r["id"] for r in rows}, left_out) if left_out else {}
    by_status = collections.Counter(status_of(r["status"]) for r in rows)
    counted = len(rows) - by_status["excluded"] - by_status["deferred"] - by_status["not applicable"]
    percent = 100.0 * (by_status["built"] + by_status["in part"] / 2) / counted if counted else 0.0
    kinds = collections.Counter(e["state"] for e in entries)
    body = [
        "# Implementation status",
        "",
        generated_note("`design/coverage.tsv` and the front matter of the pages of the [register](../register/index.md)"),
        "",
        "This is the one page that says how far UrdOS is built. Every other page describes the card as decided. The figures "
        "below are those of the coverage sheet; [Coverage](../reference/coverage.md) has its counts by status and by document.",
        "",
        "## The coverage figures",
        "",
        f"The sheet has {len(rows)} rows. Of the {counted} counted rows, {by_status['built']} are built and "
        f"{by_status['in part']} in part, which is {percent:.1f} % with an in part row counted as half. "
        f"{by_status['open']} rows are open; {by_status['excluded']} are excluded, {by_status['deferred']} deferred and "
        f"{by_status['not applicable']} not applicable, and none of the three is counted. {by_status['other']} rows have a "
        "status that starts with no state word and are counted under `other`.",
        "",
        "## Progress",
        "",
        f"Counted rows: {counted}, which is every row but those excluded ({by_status['excluded']}), deferred "
        f"({by_status['deferred']}) and not applicable ({by_status['not applicable']}). Progress is (built + in part / 2) / "
        f"counted = ({by_status['built']} + {by_status['in part']} / 2) / {counted} = {percent:.1f} %. "
        "The rows under `other` are in the divisor and in no part of the dividend.",
    ]
    if left_out:
        out_entries = [e for e in entries if e["id"] in left_out]
        out_rows = [r for r in rows if r["id"] in left_out]
        whole = sum(1 for r in out_rows if left_out[r["id"]] == "whole")
        body += [
            "",
            "## This release",
            "",
            "This release does not carry the applet runtime: the meson option `applet_runtime` is off by default "
            "(`meson_options.txt`), and the card is the one of [UD-24](../register/ud-24-build-without-applet-runtime.md). "
            f"What depends on the runtime is not in this release: the {len(out_entries)} register entries and the "
            f"{len(out_rows)} rows of the sheet below ({whole} of them wholly), whatever their state elsewhere on this page, "
            "where each carries the same mark. The pages of the site describe the card with its runtime, as decided; "
            f"`{RUNTIME_ROWS}` lists what depends on it.",
            "",
            table(["Id", "Title", "State", "In this release"],
                  [[f"[{e['id']}](../register/{e['file']})", e["title"], e["state"],
                    "no" if left_out[e["id"]] == "whole" else "in part"] for e in out_entries]),
            "",
            table(["Id", "State in the sheet", "Document", "The document / the feature", "In this release"],
                  [[r["id"], status_of(r["status"]), table_text(cut(scrub(r["document"]), 70)),
                    table_text(cut(scrub(r.get("the document / the feature", "")), 120)),
                    "no" if left_out[r["id"]] == "whole" else "in part"] for r in out_rows]),
        ]
    if untested:
        tested_rows = [r for r in rows if r["id"] in untested]
        n_built = sum(1 for r in tested_rows if status_of(r["status"]) == "built")
        body += [
            "",
            "### Rows not tested for this release",
            "",
            f"The {len(tested_rows)} rows below ({n_built} built and {len(tested_rows) - n_built} in part in the sheet) are "
            "functions of the card: SEMS and its keys, the security domains' INSTALL and GET STATUS, the ELF Upgrade's "
            "session. The suites that test them load an applet runtime's test load files, and the applet runtime is off by "
            "default in this release, so they are not tested for it. The workstation gate builds them and runs their suites "
            "with the option applet_runtime on, but the card path behind them, an applet loaded, installed and selected, is "
            "not yet exercised there; they are shown with VefrRT 1.0.0. In the tables of the areas below, a row of them that is in "
            f"part carries the mark \"{UNTESTED_MARK.strip()}\"; the sheet's own status is unchanged. "
            f"`{UNTESTED_ROWS}` lists them with their suites.",
            "",
            table(["Id", "State in the sheet", "Document", "The document / the feature", "Suites"],
                  [[r["id"], status_of(r["status"]), table_text(cut(scrub(r["document"]), 70)),
                    table_text(cut(scrub(r.get("the document / the feature", "")), 120)),
                    ", ".join(code(x) for x in untested[r["id"]])] for r in tested_rows]),
        ]
    sized = effort(root, rows)
    if sized is not None:
        total, done, left = sized
        body += [
            "",
            "## The figure by estimated effort",
            "",
            f"Each row of the sheet has a size in `{EFFORT_FILE}`: S 1, M 3, L 8 and XL 20 units, a "
            "unit about one hour of building with its tests and fault rows. A row carries its own job; a parent row "
            "carries only what its children do not name. A row in part has the fraction of its job done, a built row the "
            f"whole. The counted rows come to {total:.0f} units, of which {done:.0f} are done: {100.0 * done / total:.1f} %. "
            "The sizes are estimates and are corrected against what each job cost.",
            "",
            "The largest jobs left:",
            "",
            table(["Id", "State", "Units left", "What makes it that size"],
                  [[i, st, f"{u:.0f}", table_text(cut(scrub(basis), 140))] for u, i, st, basis in left]),
        ]
    body += [
        "",
        "## The register's entries",
        "",
        f"{kinds['built']} entries are built, {kinds['in part']} in part and {kinds['not built']} not built. A page is `built` "
        "when the code of the tree holds every statement of the page, `in part` when it holds some of them and `not built` when "
        "it holds none. The rows are those of the sheet that hold the entry.",
        "",
        table(["Id", "Title", "State", "Rows"],
              [[f"[{e['id']}](../register/{e['file']})", e["title"], e["state"] + release_mark(left_out.get(e["id"])),
                ", ".join(code(i) for i in e["rows"]) or "none"] for e in entries]),
        "",
        "## Rows that are open or in part, by area",
        "",
        "Each row is a feature of a document that the code is held against. The last column is what the row's status says is "
        "left, or the feature itself where nothing of it is built. The areas are those of the "
        "[limitations](../limitations/index.md) pages.",
    ]
    per: dict[str, list[dict]] = {a: [] for a in AREAS}
    for r in rows:
        if status_of(r["status"]) in ("open", "in part"):
            per[area_of(r)].append(r)
    for name in AREAS:
        rs = per[name]
        body += ["", f"### {name}", ""]
        if not rs:
            body.append("No row is open or in part.")
            continue
        n_open = sum(1 for r in rs if status_of(r["status"]) == "open")
        body += [f"{len(rs)} rows: {n_open} open and {len(rs) - n_open} in part.", "",
                 table(["Id", "State", "Document", "Clause", "Left"],
                       [[r["id"], status_of(r["status"]) + row_mark(r["id"], left_out, untested), table_text(cut(scrub(r["document"]), 70)),
                         table_text(cut(scrub(r["clause"]), 60)), table_text(left_part(r))] for r in rs])]
    return page("Implementation status", "\n".join(body))


# ---- the pages and the command line ----

PAGES = {
    "meson-options.md": meson_options,
    "status-words.md": status_words,
    "platform-items.md": platform_items,
    "budget.md": budget,
    "urdos-build-keys.md": build_keys,
    "coverage.md": coverage,
    "card-differences.md": differences,
}
FIGURES_PAGE = "board-figures.md"
# The page of site-docs/conformance/ (the others are in site-docs/reference/).
STATUS_FOLDER = "conformance"
STATUS_PAGE = "implementation-status.md"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true", help="write nothing; print what differs and exit 1")
    parser.add_argument("--skip-figures", action="store_true", help="leave board-figures.md out")
    parser.add_argument("--root", type=pathlib.Path, default=HERE.parent, help="the tree (default: the tree this script is in)")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    folder = root / "site-docs" / "reference"
    made: dict[str, str] = {}
    status_text = ""
    notes: list[str] = []
    try:
        for name, make in PAGES.items():
            if name == DIFFERENCES_PAGE and not (root / DIFFERENCES).exists() and (folder / name).is_file():
                notes.append(f"site-docs/reference/{name}: kept as it is (a release carries the page, not {DIFFERENCES})")
                continue
            made[name] = make(root)
        status_text = implementation_status(root)
        if not args.skip_figures:
            try:
                made[FIGURES_PAGE] = board_figures(root)
            except NotChecked as why:
                reason = str(why)
                if args.check:
                    notes.append(f"site-docs/reference/{FIGURES_PAGE}: not checked: {reason}")
                elif (folder / FIGURES_PAGE).is_file():
                    notes.append(f"site-docs/reference/{FIGURES_PAGE}: kept as it is ({reason})")
                else:
                    made[FIGURES_PAGE] = board_figures(root, with_figures=False)
    except Unreadable as error:
        print(f"gen_docs.py: {error}", file=sys.stderr)
        return 2
    for note in notes:
        print(note)
    differs = False
    pages = [(folder, f"site-docs/reference/{name}", name, text) for name, text in made.items()]
    pages.append((root / "site-docs" / STATUS_FOLDER, f"site-docs/{STATUS_FOLDER}/{STATUS_PAGE}", STATUS_PAGE, status_text))
    for where, shown, name, text in pages:
        path = where / name
        have = path.read_text(encoding="utf-8") if path.is_file() else None
        if have == text:
            continue
        differs = True
        if args.check:
            print(f"{shown}: " + ("is missing" if have is None else "differs from what tools/gen_docs.py makes"))
            diff = difflib.unified_diff((have or "").splitlines(), text.splitlines(), shown,
                                        f"tools/gen_docs.py {name}", lineterm="", n=1)
            for i, line in enumerate(diff):
                if i >= 60:
                    print("...")
                    break
                print(line)
        else:
            where.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            print(f"wrote {shown}")
    if args.check and differs:
        print("the generated pages are out of date: run tools/gen_docs.py", file=sys.stderr)
        return 1
    if args.check:
        print(f"gen_docs.py: {len(pages)} generated pages are what the tables make")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
