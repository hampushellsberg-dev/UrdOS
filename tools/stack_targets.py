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

"""UrdOS: the table of the targets of every call through a pointer
(tools/data/stack_targets.tsv), which tools/ stack_depth.py follows
so that the measured stack is the deepest path through them.

The table is made from the compiler's own view of each translation unit, never from the source by eye:
  - each call through a pointer and the type of that pointer: GCC's -fdump-tree-optimized-lineno, where the pointer is
    a declared SSA temporary (_5), a named local (function_22), a member split out of a structure (source$read_195) or
    a parameter (out_23(D), or out_235 past a PHI; ISRA.524_8(D) where IPA-SRA passed a member in its
    structure's place) of a function type, a typedef's name standing where the dump would
    put its type tag ((*entry_seen)); the call's line is kept in the row's note;
  - the functions whose address is taken: every relocation of an object that is not a call (R_ARM_THM_CALL and the
    jumps), outside the debug sections, against a function;
  - the type of each such function: its signature in the same dump.
A call's targets are the functions of its pointer's type whose address some unit takes (C does not let a function of
another type be called through it without a cast). Rows that the type alone makes too wide stay as written by hand,
their note beginning "by hand:" with the file and line that sets the pointer; a new run of the generator keeps them.

The applet runtime is not compiled here: its own calls through a pointer are the chained items' of its own
check (subprojects/urdos-rt/check.sh rt_stack), a row of its own says so ("-"). What the runtime hands to the core (urdos/applet_rt.h
URDOS_APPLET_RT_IMPORTS: urdos_toolkit_set_applets's urdos_tk_applets and urdos_tk_store) is RUNTIME_TYPES: a call
of such a type goes into the runtime, and its row is "-" as well, left to the chained items, where the core has no
function of that type; where it has (the toolkit applications' hooks beside the runtime's), the row names the
core's and its note the runtime's part. The urdos_bytes_source the runtime hands to the cryptographic imports is not a
runtime type: a chain that reaches one starts in the runtime, under the chained items.

Usage: stack_targets.py generate <meson cross build> <Pico 2 build>  (build/m33 and build/pico2-every: the every-option
       firmware; the dumps go to a temporary folder; writes tools/data/stack_targets.tsv)
"""
from __future__ import annotations

import collections
import concurrent.futures
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
TABLE = ROOT / "tools" / "data" / "stack_targets.tsv"
# The types the applet runtime fills (urdos/toolkit.h urdos_tk_applets and urdos_tk_store), as the dumps print them with
# struct, union and enum left out.
RUNTIME_TYPES = {
    "bool(*)(urdos_card*,uint8_t)": "urdos_tk_applets.selectable",
    "void(*)(urdos_card*,const urdos_tk_cause*,bool)": "urdos_tk_applets.begin_event",
    "uint16_t(*)(urdos_card*,uint8_t*,uint16_t,uint16_t*)": "urdos_tk_applets.posted",
    "urdos_tk_trigger(*)(urdos_card*,uint8_t,int16_t)": "urdos_tk_applets.trigger",
    "urdos_tk_trigger(*)(urdos_card*,uint8_t,const uint8_t*,uint16_t)": "urdos_tk_applets.resume",
    "bool(*)(urdos_card*,uint8_t,uint8_t*,uint8_t*)": "urdos_tk_applets.associated",
    "void(*)(urdos_card*,uint8_t)": "urdos_tk_applets.drop",
    "bool(*)(void*,uint8_t,uint16_t,uint8_t*,uint16_t)": "urdos_tk_store.read",
    "bool(*)(void*,uint8_t,uint16_t,const uint8_t*,uint16_t)": "urdos_tk_store.write",
    "bool(*)(void*,uint16_t,uint8_t*)": "urdos_tk_store.entry_for",
    "bool(*)(void*)": "urdos_tk_store.dormant",
}
NODE = re.compile(r'node:\s*\{\s*title:\s*"([^"]+)"\s*label:\s*"([^"]*)"')
CALL_RELOCATIONS = {"R_ARM_THM_CALL", "R_ARM_THM_JUMP24", "R_ARM_THM_JUMP19", "R_ARM_THM_JUMP11", "R_ARM_THM_JUMP8",
                    "R_ARM_CALL", "R_ARM_JUMP24"}
TAG = re.compile(r"<T[0-9a-f]+>")


def short(path: str) -> str:
    """A file as the table names it: from core/, ports/, vendor/ or pico-sdk/ on."""
    for root in ("/core/", "/ports/", "/vendor/", "/pico-sdk/"):
        if root in "/" + path:
            return root[1:] + ("/" + path).split(root, 1)[1]
    return path


def key_of(title: str) -> str:
    """A function as the table names it: <file>:<name> for a static (as GCC's call graph titles it), the name alone."""
    if ":" in title:
        path, name = title.rsplit(":", 1)
        return short(path) + ":" + name
    return title


def normal(text: str) -> str:
    text = TAG.sub("", text)
    text = re.sub(r"\(\*\s*\w+\s*\)", "(*)", text)   # a typedef's name where the dump has one: (*entry_seen)
    text = re.sub(r"\b(struct|union|enum)\s+", "", text).replace("_Bool", "bool")
    text = re.sub(r"\s+", " ", text)
    return re.sub(r"\s*([(),*])\s*", r"\1", text).strip()


def parameters(text: str) -> list[str]:
    out, depth, current = [], 0, ""
    for ch in text:
        depth += (ch == "(") - (ch == ")")
        if ch == "," and depth == 0:
            out.append(current)
            current = ""
        else:
            current += ch
    if current.strip():
        out.append(current)
    return out


def unnamed(parameter: str) -> str:
    """A parameter's type without its name ('uint8_t * out' -> 'uint8_t *'; a pointer to a function keeps its form)."""
    parameter = parameter.strip()
    m = re.match(r"^(.*\(\*\s*(?:<T[0-9a-f]+>|\w+)?\s*\)\s*\(.*\))\s+\w+$", parameter)
    if m:
        return m.group(1)
    if parameter in ("...", "void"):
        return parameter
    return re.sub(r"\s*\b\w+$", "", parameter) if re.search(r"[\w*]\s+\w+$", parameter) else parameter


def dump(build: pathlib.Path, out: pathlib.Path) -> None:
    """Compile every unit of the two builds again into `out` with the dumps; the runtime's units are left out."""
    jobs = []
    for entry in json.loads((build[0] / "compile_commands.json").read_text()):
        if "urdos-rt" not in pathlib.Path(entry["file"]).parts:
            jobs.append((entry["directory"], shlex.split(entry["command"]), entry["file"]))
    ninja = (os.environ.get("URDOS_PICO_TOOLS") or "/nonexistent/URDOS_PICO_TOOLS") + "/ninja"
    commands = subprocess.run([ninja, "-C", str(build[1]), "-t", "commands", "urdos_pico2.elf"], capture_output=True, text=True,
                              check=True).stdout.splitlines()
    for command in commands:
        if " -c " in command and re.search(r"\.c\.o(bj)?\b", command):
            words = shlex.split(command)
            source = words[words.index("-c") + 1]
            if "urdos-rt" not in pathlib.Path(source).parts:
                jobs.append((str(build[1]), words, source))

    def run(job: tuple[str, list[str], str]) -> str | None:
        folder, words, source = job
        name = re.sub(r"[^A-Za-z0-9_.]", "_", "_".join(pathlib.Path(source).parts[-3:]))
        args, skip = [], False
        for word in words:
            if skip:
                skip = False
            elif word in ("-MF", "-MQ", "-MT", "-o"):
                skip = True
            elif word not in ("-MD", "-MMD"):
                args.append(word)
        args += ["-o", str(out / f"{name}.o"), "-fdump-tree-optimized-lineno", "-fcallgraph-info=su", "-fdiagnostics-color=never"]
        done = subprocess.run(args, cwd=folder, capture_output=True, text=True)
        return None if done.returncode == 0 else f"{source}: {done.stderr[-400:]}"

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        failed = [f for f in pool.map(run, jobs) if f]
    if failed:
        sys.exit("dumps failed:\n" + "\n".join(failed[:5]))


def unit_calls(text: str, titles: dict[str, str], calls: dict, types: dict[str, str]) -> None:
    """One unit's dump: every function's type into `types` and its calls through a pointer, (line, the pointer's type),
    into `calls`, both under the function's call graph title (`titles`: its name in the dump -> its title)."""
    lines = text.split("\n")
    starts = [(i, re.match(r"^;; Function \S+ \((\S+?),", line).group(1)) for i, line in enumerate(lines) if line.startswith(";; Function ")]
    starts.append((len(lines), ""))
    for (a, name), (b, _) in zip(starts, starts[1:]):
        body = lines[a:b]
        key = titles.get(name, name)
        k = next((j for j, line in enumerate(body) if line == "{"), None)
        if k is None:
            continue
        sig = re.match(r"^(.*?)\b" + re.escape(name.split(".")[0]) + r"[\w.]*\s*\((.*)\)\s*$", body[k - 1])
        own: dict[str, str] = {}
        if sig:
            ps = [unnamed(p) for p in parameters(sig.group(2))] if sig.group(2).strip() else ["void"]
            types[key] = normal(f"{sig.group(1)}(*)({','.join(ps)})")
            for p in parameters(sig.group(2)):
                pm = re.match(r"^\s*(.*\(\*\s*(?:<T[0-9a-f]+>|\w+)?\s*\)\s*\(.*\))\s+([\w.]+)$", p)
                if pm:
                    own[pm.group(2)] = normal(pm.group(1))
        declared = {}
        for line in body[k:]:
            d = re.match(r"^\s+(.*\(\*\s*(?:<T[0-9a-f]+>|\w+)?\s*\)\s*\(.*\))\s+(\S+);$", line)
            if d:
                declared[d.group(2)] = normal(d.group(1))
        for line in body[k:]:
            c = re.match(r"^\s*(?:\[[^\]]*\]\s*)+(?:[\w.]+ = )?((?:_\d+)|(?:[A-Za-z_][\w.$]*_\d+(?:\(D\))?)) \(", line)
            if not c:
                continue
            v = c.group(1)
            base = re.sub(r"_\d+(?:\(D\))?$", "", v)
            # An SSA temporary (_5) is declared by its own name, a named local (function_22) by the variable's.
            t = declared.get(v) or declared.get(v.replace("(D)", "")) or (declared.get(base) if base else None)
            if t is None:
                t = own.get(base)   # a parameter, at its entry (out_23(D)) or past a PHI (out_235)
            if t is None:
                continue
            where = re.findall(r"\[([^\]:]+):(\d+):\d+", line)
            calls[key].append((short(where[-1][0]) + ":" + where[-1][1] if where else "?", t))


def analyse(folder: pathlib.Path) -> tuple[dict, dict, set[str], set[str]]:
    """calls: caller -> [(line, pointer type)]; types: function -> its type; taken: functions whose address is taken;
    foreign: names taken whose definition no analysed unit has (the runtime's)."""
    calls: dict[str, list[tuple[str, str]]] = collections.defaultdict(list)
    types: dict[str, str] = {}
    titles_of: dict[str, dict[str, str]] = {}
    for opt in sorted(folder.glob("*.optimized")):
        unit = opt.name.split(".c.")[0] + ".c"
        ci = folder / f"{unit}.ci"
        titles = {}
        if ci.exists():
            for m in NODE.finditer(ci.read_text(errors="replace")):
                titles.setdefault(m.group(1).rsplit(":", 1)[-1], key_of(m.group(1)))
        titles_of[unit] = titles
        unit_calls(opt.read_text(errors="replace"), titles, calls, types)
    known = set()
    for titles in titles_of.values():
        known |= set(titles)
    taken: set[str] = set()
    foreign: set[str] = set()
    for opt in sorted(folder.glob("*.optimized")):
        unit = opt.name.split(".c.")[0] + ".c"
        obj = folder / f"{unit}.o"
        if not obj.exists():
            continue
        symbols = subprocess.run(["arm-none-eabi-readelf", "-sW", str(obj)], capture_output=True, text=True, check=True).stdout
        names = {p[7] for p in (line.split() for line in symbols.splitlines()) if len(p) >= 8 and (p[3] == "FUNC" or p[6] == "UND")}
        relocations = subprocess.run(["arm-none-eabi-readelf", "-rW", str(obj)], capture_output=True, text=True, check=True).stdout
        section = ""
        for line in relocations.splitlines():
            m = re.match(r"Relocation section '\.rel(\S+)'", line)
            if m:
                section = m.group(1)
                continue
            p = line.split()
            if section.startswith(".debug") or len(p) < 5 or p[2] in CALL_RELOCATIONS:
                continue
            name = p[4][len(".text."):] if p[4].startswith(".text.") else p[4]
            if not (p[4].startswith(".text.") or name in names):
                continue
            title = titles_of[unit].get(name, name)
            if title in types or name in known:
                taken.add(title)
            elif p[4] in names and not name.startswith("__"):
                foreign.add(name)
    return calls, types, taken, foreign


def read_table() -> list[list[str]]:
    if not TABLE.exists():
        return []
    return [line.split("\t") for line in TABLE.read_text().splitlines() if line and not line.startswith("#")]


def generate(build: list[pathlib.Path]) -> int:
    with tempfile.TemporaryDirectory(prefix="urdos-stack-targets-") as scratch:
        folder = pathlib.Path(scratch)
        dump(build, folder)
        calls, types, taken, foreign = analyse(folder)
    by_type: dict[str, set[str]] = collections.defaultdict(set)
    for f in taken:
        if f in types:
            by_type[types[f]].add(f)
    kept = {row[0]: row for row in read_table() if len(row) > 2 and row[2].startswith("by hand:")}
    rows = []
    for caller in sorted(calls):
        if caller in kept:
            rows.append(kept.pop(caller))
            continue
        targets: set[str] = set()
        notes = []
        pointers = sorted({t for _, t in calls[caller]})
        for pointer in pointers:
            lines = sorted({line for line, t in calls[caller] if t == pointer})
            targets |= by_type.get(pointer, set())
            notes.append(f"{pointer} at {' '.join(lines)}" +
                         (f" (the applet runtime's {RUNTIME_TYPES[pointer]}: the chained items')" if pointer in RUNTIME_TYPES else ""))
        empty = "-" if all(p in RUNTIME_TYPES for p in pointers) else "(none)"
        rows.append([caller, " ".join(sorted(targets)) or empty, "type: " + "; ".join(notes)])
    rows += list(kept.values())
    head = [line for line in TABLE.read_text().splitlines() if line.startswith("#")] if TABLE.exists() else []
    TABLE.write_text("\n".join(head + ["\t".join(r) for r in rows]) + "\n")
    print(f"{os.path.relpath(TABLE, ROOT)}: {len(rows)} callers, {len(taken)} functions whose address is taken, "
          f"{len(by_type)} pointer types with a target")
    if foreign:
        print("taken, defined in no analysed unit (the runtime's or the library's; a row by hand names them where they are "
              "targets): " + ", ".join(sorted(foreign)))
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[0] != "generate":
        print(__doc__)
        return 2
    return generate([pathlib.Path(argv[1]).resolve(), pathlib.Path(argv[2]).resolve()])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
