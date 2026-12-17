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

"""UrdOS: the deepest stack of a firmware, from GCC's -fcallgraph-info=su files (.ci,
VCG), and the gate that holds the stack to at least 1.5 times the measured depth.

Usage: stack_depth.py [--gate] [--also <table>] --elf <ELF> <build dir>... -- <item>...
       stack_depth.py --msplim --elf <ELF>
  Every .ci file under the build directories is read; only the functions the ELF links (arm-none-eabi-nm) are kept, so
  that a build is not charged for code it leaves out. An item is
    X        the deepest chain below function X, frames summed, X's own included;
    A>D+H    the deepest chain from A down to D (D's frame included, nothing below D) and on top of it the deepest chain
             below H: a hook H that D calls through a pointer, which the call graph does not follow; H may be a pattern
             of fnmatch (ui_*; '*' every linked function), the deepest function of that name taken that does not
             reach D again (a recursion through the pointer): for '*' a bound from above for that hop.
    A>D+H>E+J... the same hop again from H: the deepest chain from A down to D, through the pointer into H, from H down
             to E (E's frame included), through the next pointer into J, and so on. A hook may be a pattern at every hop:
             it names the functions that reach no D of the item so far (the last hook) or none but the next D (a hook
             before the last), and of those the one of the deepest chain is taken. An applet's turn crosses the command
             table, the interpreter's native pointer (native_call: vm->native) and the native table (the runtime's call
             of a row: row->fn), and a native may run one nested invocation on the runtime's second stack (never two).
  To the deepest item the deepest chain of an interrupt handler is added (the same stack serves both). With
  --gate the stack is the ELF's own (.stack_dummy, which the SDK puts under __StackTop) and the exit status is 1
  when that sum is more than two thirds of it (the stack at least 1.5 times the measured depth), and the chain
  is printed; --gate also holds the ELF to --msplim. With --msplim alone the exit status is 1 unless the ELF
  writes the stack's limit register MSPLIM outside the start code (crt0.S writes 0 there in _reset_handler: the
  SDK's stack guard, PICO_USE_STACK_GUARDS, writes __StackBottom in runtime_init_per_core_install_stack_guard
  before main). --also <table>: the rows of a second table of the same form after the first, for a build whose
  code the first table's builds do not have (tools/data/stack_targets_bench.tsv: the power bench's build,
  register page UX-57, whose rows by hand name functions of core/ that no other build compiles).

Calls through a pointer are followed into the targets tools/data/stack_targets.tsv gives them (tools/stack_targets.py
makes it from the compiler's dumps: the functions of the pointer's type whose address is taken, narrowed by hand
where the type is too wide), before any item is measured; the chained items' hooks join on top. A row's targets may
be '-' (the applet runtime's own pointers and what it hands to the core: left to the runtime's chained items, listed), '(rom)' (the boot ROM's functions, outside the image: counted as 0, listed) or '(none)' (no function of the
type is taken). A call through a pointer below the first item or an interrupt handler without a row, or a row written
by hand naming a function of core/ or vendor/ no .ci file has, fails --gate. A recursion (Tarjan's components,
through the table's calls too) counts as one pass through each of its functions; a function with no frame in any .ci
file (the C library, the SDK's assembly) counts as 0. Each is listed: the figure is a bound from below where those
lists are not empty. (Following every pointer into every function no direct call reaches puts a command handler under
the flash's read hook, and a pattern of the runtime's functions as a target makes a store's read call a signature
check: the table's rows are by type and by hand instead.)
"""
from __future__ import annotations

import fnmatch
import pathlib
import re
import subprocess
import sys

NODE = re.compile(r'node:\s*\{\s*title:\s*"([^"]+)"\s*label:\s*"([^"]*)"')
EDGE = re.compile(r'edge:\s*\{\s*sourcename:\s*"([^"]+)"\s*targetname:\s*"([^"]+)"')
SIZE = re.compile(r'(\d+) bytes \((static|dynamic|bounded)')
LOCATION = re.compile(r'\\n([^\\]+):\d+:\d+\\n')
TABLE = pathlib.Path(__file__).resolve().parent / 'data' / 'stack_targets.tsv'
INDIRECT = "__indirect_call"
POINTER_LEVELS = 0
# Pointer calls into the C library, not into a hook: mbedtls_platform_zeroize calls memset through a volatile pointer
# (vendor/mbedtls-3.6.8/library/platform_util.c), so that the compiler keeps the call; mbedtls_calloc and mbedtls_free
# call the arena's allocator of core/src/crypto_random.c through the library's platform pointers, which calls nothing deep.
LIBRARY_POINTERS = {"mbedtls_platform_zeroize", "mbedtls_calloc", "mbedtls_free"}
# The interrupt handlers of the firmware (the SDK's names): their chains run on the same stack, on top of the deepest.
HANDLER = re.compile(r'(^|:)(isr_\w+|\w+_irq_handler\w*|\w+IRQHandler|dcd_int_handler\w*|tud_int_handler\w*)$')

frame: dict[str, int] = {}
kind: dict[str, str] = {}
source: dict[str, str] = {}
calls: dict[str, set[str]] = {}
cycles: set[str] = set()
unknown: set[str] = set()


def bare(title: str) -> str:
    return title.rsplit(':', 1)[-1]


def short(path: str) -> str:
    """A file as tools/data/stack_targets.tsv names it: from core/, ports/, vendor/ or pico-sdk/ on."""
    for root in ('/core/', '/ports/', '/vendor/', '/pico-sdk/'):
        if root in '/' + path:
            return root[1:] + ('/' + path).split(root, 1)[1]
    return path


def key_of(title: str) -> str:
    """A function as the table names it: <file>:<name> for a static, the name alone for the others."""
    if ':' in title:
        path, name = title.rsplit(':', 1)
        return short(path) + ':' + name
    return title


def load(build: pathlib.Path) -> None:
    for ci in sorted(build.rglob('*.ci')):
        text = ci.read_text(errors='replace')
        for m in NODE.finditer(text):
            s = SIZE.search(m.group(2))
            if s:
                frame[m.group(1)] = max(frame.get(m.group(1), 0), int(s.group(1)))
                kind[m.group(1)] = s.group(2)
                where = LOCATION.search(m.group(2))
                source.setdefault(m.group(1), short(where.group(1)) if where else '')
        for m in EDGE.finditer(text):
            calls.setdefault(m.group(1), set()).add(m.group(2))


def read_table(path: pathlib.Path = TABLE) -> list[tuple[str, list[str], str]]:
    """The rows of tools/data/stack_targets.tsv: caller, targets ('-': not followed), note."""
    if not path.exists():
        return []
    rows = []
    for line in path.read_text().splitlines():
        if line and not line.startswith('#'):
            cells = line.split('\t')
            rows.append((cells[0], cells[1].split(), cells[2] if len(cells) > 2 else ''))
    return rows


def named(token: str, titles: list[str]) -> list[str]:
    """The functions of `titles` a table name gives: its key, or the keys a pattern of fnmatch matches (an extern's key
    for a pattern is <its file>:<its name>)."""
    if any(ch in token for ch in '*?['):
        return [t for t in titles if fnmatch.fnmatchcase(key_of(t) if ':' in t else f'{source.get(t, "")}:{t}', token)]
    return [t for t in titles if key_of(t) == token]


held_out: set[str] = set()
rom: set[str] = set()   # callers of a row '(rom)': into the boot ROM, outside the image and its .ci files


def apply_table(rows: list[tuple[str, list[str], str]], everything: list[str]) -> tuple[int, list[str]]:
    """Every row's caller calls its targets: the pointer becomes calls (the targets the build links), the marker of a call
    through a pointer goes. A pattern's targets leave out the functions that reach the caller again, by direct calls or
    through the rows applied before it (a recursion through the pointer, as a hook of an item). A caller of '-' keeps its marker and is held_out. Returns the
    edges added and the names of rows written by hand that name no function of the .ci files read (`everything`) in
    core/ or vendor/ (those are read whole in every build; a port's or the SDK's may be absent from one)."""
    linked_titles = sorted(frame)
    edges = 0
    unknown_names: list[str] = []
    callers_of: dict[str, set[str]] = {}
    for n, cs in calls.items():
        for c in cs:
            callers_of.setdefault(c, set()).add(n)

    def reaching(x: str) -> set[str]:
        seen = {x}
        todo = [x]
        while todo:
            for n in callers_of.get(todo.pop(), ()):
                if n in frame and n not in seen:
                    seen.add(n)
                    todo.append(n)
        return seen

    plan = []
    for caller, targets, note in rows:
        who = [t for t in named(caller, linked_titles) if INDIRECT in calls.get(t, ())]
        if note.startswith('by hand:'):
            for token in [caller] + [x for x in targets if x not in ('-', '(none)', '(rom)')]:
                if token.startswith(('core/', 'vendor/')) and not any(ch in token for ch in '*?[') and not named(token, everything):
                    unknown_names.append(token)
        if targets == ['-']:
            held_out.update(who)
            continue
        if targets == ['(rom)']:
            rom.update(who)
            continue
        plan.append((who, targets))
    # The names first, then the patterns one caller at a time against the calls added so far: a pattern's target that
    # reaches its caller through another row's pointer is left out too, so that two patterns never make a recursion.
    for patterns in (False, True):
        for who, targets in plan:
            for caller in who:
                out = set()
                for token in targets:
                    if token == '(none)' or any(ch in token for ch in '*?[') != patterns:
                        continue
                    got = named(token, linked_titles)
                    if patterns:
                        above = reaching(caller)
                        got = [g for g in got if g not in above]
                    out.update(got)
                calls[caller].discard(INDIRECT)
                calls[caller].update(out)
                for g in out:
                    callers_of.setdefault(g, set()).add(caller)
                edges += len(out)
    _callers.clear()
    _ancestors.clear()
    return edges, unknown_names


def unfollowed(starts: list[str]) -> tuple[list[str], list[str], list[str], list[str]]:
    """The calls through a pointer the table leaves below `starts` (the first item and the interrupt handlers): those of
    the rows of '-' (the applet runtime's), those into the C library (LIBRARY_POINTERS), those of the rows of '(rom)'
    (the boot ROM's functions, whose stack no .ci file gives), and those without a row."""
    below: set[str] = set()
    for start in starts:
        below |= reach(start)
    pointers = [n for n in below if INDIRECT in calls.get(n, ())]
    others = held_out | rom | LIBRARY_POINTERS
    return (sorted(key_of(n) for n in pointers if n in held_out),
            sorted(key_of(n) for n in pointers if n in LIBRARY_POINTERS and n not in held_out),
            sorted(key_of(n) for n in pointers if n in rom and n not in held_out),
            sorted(key_of(n) for n in pointers if n not in others))


def linked(elf: str) -> set[str]:
    out = subprocess.run(['arm-none-eabi-nm', elf], check=True, capture_output=True, text=True).stdout
    names = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] in 'tTwW':
            names.add(parts[2])
            names.add(parts[2].split('.', 1)[0])
    return names


def resolve(name: str) -> str:
    if name in frame:
        return name
    hits = [t for t in frame if t.endswith(':' + name)]
    if len(hits) == 1:
        return hits[0]
    sys.exit(f'{name}: {"more than one static of that name" if hits else "no such function in the .ci files"}')


def components(nodes: list[str]) -> dict[str, int]:
    """Tarjan's components of the direct calls, iteratively; a component's callees have lower numbers."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    comp: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    counter = count = 0
    for start in nodes:
        if start in index:
            continue
        index[start] = low[start] = counter
        counter += 1
        stack.append(start)
        on_stack.add(start)
        work = [(start, iter(sorted(c for c in calls.get(start, ()) if c in frame)))]
        while work:
            node, it = work[-1]
            advanced = False
            for callee in it:
                if callee not in index:
                    index[callee] = low[callee] = counter
                    counter += 1
                    stack.append(callee)
                    on_stack.add(callee)
                    work.append((callee, iter(sorted(c for c in calls.get(callee, ()) if c in frame))))
                    advanced = True
                    break
                if callee in on_stack:
                    low[node] = min(low[node], index[callee])
            if advanced:
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[node])
            if low[node] == index[node]:
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    comp[member] = count
                    if member == node:
                        break
                count += 1
    return comp


def reach(start: str) -> set[str]:
    seen = {start}
    todo = [start]
    while todo:
        for c in calls.get(todo.pop(), ()):
            if c in frame and c not in seen:
                seen.add(c)
                todo.append(c)
    return seen


def depths(targets: list[str]) -> dict[str, tuple[int, list[str]]]:
    """The deepest chain below every function, pointers followed POINTER_LEVELS deep."""
    nodes = sorted(frame)
    comp = components(nodes)
    members: dict[int, list[str]] = {}
    for n in nodes:
        members.setdefault(comp[n], []).append(n)
    for group in members.values():
        if len(group) > 1 or group[0] in calls.get(group[0], ()):
            cycles.add(' <-> '.join(group[:12]) + (' ...' if len(group) > 12 else ''))
    for n in nodes:
        for c in calls.get(n, ()):
            if c != INDIRECT and c not in frame:
                unknown.add(c)
    reaches = {t: reach(t) for t in targets}
    previous: dict[str, tuple[int, list[str]]] | None = None
    depth: dict[str, tuple[int, list[str]]] = {}
    for _level in range(POINTER_LEVELS + 1):
        depth = {}
        for number in sorted(members):
            group = members[number]
            own = sum(frame[g] for g in group)
            best: tuple[int, list[str]] = (0, [])
            for g in group:
                for callee in calls.get(g, ()):
                    if callee == INDIRECT:
                        if previous is None or g in LIBRARY_POINTERS:
                            continue
                        for t in targets:
                            if g not in reaches[t] and previous[t][0] > best[0]:
                                best = (previous[t][0], ['  (through a pointer)'] + previous[t][1])
                        continue
                    if callee in frame and comp[callee] != number and depth[callee][0] > best[0]:
                        best = depth[callee]
            label = [f'{g} {frame[g]}' for g in group] if len(group) == 1 else [f'(recursion) {g} {frame[g]}' for g in group]
            for g in group:
                depth[g] = (own + best[0], label + best[1])
        previous = depth
    return depth


# crt0.S of the SDK: its writes of MSPLIM are of 0 ("we do not know what it should be") and do not count.
START_CODE = {"_reset_handler", "_entry_point", "_enter_vtable_in_r0", "hold_non_core0_in_bootrom"}
FUNCTION = re.compile(r'^[0-9a-f]+ <([^>]+)>:$')
MSPLIM_WRITE = re.compile(r'\bmsr\s+(MSPLIM|msplim)\b')


def msplim_writers(elf: str) -> list[str]:
    """The functions of the ELF with an instruction that writes MSPLIM, the start code's left out."""
    out = subprocess.run(['arm-none-eabi-objdump', '-d', '--no-show-raw-insn', elf], check=True, capture_output=True,
                         text=True).stdout
    current = ''
    writers: list[str] = []
    for line in out.splitlines():
        m = FUNCTION.match(line)
        if m:
            current = m.group(1)
        elif MSPLIM_WRITE.search(line) and current not in START_CODE and current not in writers:
            writers.append(current)
    return writers


def msplim_check(elf: str) -> bool:
    writers = msplim_writers(elf)
    print(f'{elf}: MSPLIM written by ' + (', '.join(writers) if writers else 'nothing but the start code'))
    if not writers:
        print('MSPLIM NOT SET: the stack has no limit in hardware (PICO_USE_STACK_GUARDS)')
    return bool(writers)


def stack_of(elf: str) -> int:
    out = subprocess.run(['arm-none-eabi-size', '-A', elf], check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = line.split()
        if parts and parts[0] == '.stack_dummy':
            return int(parts[1])
    sys.exit(f'{elf}: no .stack_dummy section')


def down_to(name: str, target: str, on: tuple[str, ...], memo: dict) -> tuple[int, list[str]] | None:
    """The deepest chain from name down to target, target's frame included; None when target is not reached."""
    if name == target:
        return frame[name], [f'{name} {frame[name]}']
    if name in memo:
        return memo[name]
    if name in on:
        return None
    best = None
    for callee in sorted(c for c in calls.get(name, ()) if c in frame):
        d = down_to(callee, target, on + (name,), memo)
        if d is not None and (best is None or d[0] > best[0]):
            best = d
    result = None if best is None else (frame[name] + best[0], [f'{name} {frame[name]}'] + best[1])
    memo[name] = result
    return result


_callers: dict[str, set[str]] = {}
_ancestors: dict[str, set[str]] = {}
_hooks: dict[tuple[str, tuple[str, ...]], list[str]] = {}
_down: dict[str, dict] = {}
_chains: dict[tuple, tuple[int, list[str]] | str] = {}


def ancestors(x: str) -> set[str]:
    """The functions that reach x by direct calls, x among them (one walk up the call graph, kept)."""
    if x not in _ancestors:
        if not _callers:
            for n, cs in calls.items():
                for c in cs:
                    _callers.setdefault(c, set()).add(n)
        seen = {x}
        todo = [x]
        while todo:
            for n in _callers.get(todo.pop(), ()):
                if n in frame and n not in seen:
                    seen.add(n)
                    todo.append(n)
        _ancestors[x] = seen
    return _ancestors[x]


def hooks(h: str, leave_out: tuple[str, ...]) -> list[str]:
    """The functions a hook names: one, or those a pattern matches that reach none of the functions leave_out names (the
    item's D so far: a function the chain already went down through is no callee of the pointer, so the session loop
    above the command table never stands in for a native)."""
    if not any(ch in h for ch in '*?['):
        return [resolve(h)]
    key = (h, tuple(sorted(set(leave_out))))
    if key not in _hooks:
        out = set().union(*(ancestors(x) for x in key[1])) if key[1] else set()
        _hooks[key] = [n for n in frame if fnmatch.fnmatchcase(bare(n), h) and bare(n) != 'main' and n not in out]
    return _hooks[key]


def chain(a: str, hops: list[list[str]], depth: dict[str, tuple[int, list[str]]], item: str,
          above: tuple[str, ...] = ()) -> tuple[int, list[str]] | str:
    """The deepest chain of an item A>D+H(>E+J)...: from A down to D, through the pointer into H, and on; a text when the
    item does not hold (D not reached from A, or no hook that reaches the next D). A pattern hook leaves out the functions
    that reach a D of the item so far; one before the last keeps those that reach the next D (the nested invocation)."""
    key = (a, tuple(tuple(hop) for hop in hops), above)
    if key in _chains:
        got = _chains[key]
        return got if not isinstance(got, str) else got.replace('{item}', item)
    got = chain_of(a, hops, depth, '{item}', above)
    _chains[key] = got
    return got if not isinstance(got, str) else got.replace('{item}', item)


def chain_of(a: str, hops: list[list[str]], depth: dict[str, tuple[int, list[str]]], item: str,
             above: tuple[str, ...]) -> tuple[int, list[str]] | str:
    d_name, h = hops[0]
    d = resolve(d_name)
    to = down_to(a, d, (), _down.setdefault(d, {}))
    if to is None:
        return f'{item}: {d} not reached from {a}'
    seen = above + (d,)
    if len(hops) == 1:
        candidates = hooks(h, seen)
    else:
        following = resolve(hops[1][0])
        candidates = hooks(h, tuple(x for x in seen if x != following))
    if not candidates:
        return f'{item}: no linked function matches {h}'
    if len(hops) == 1:
        best = max(candidates, key=lambda n: depth[n][0])
        return to[0] + depth[best][0], to[1] + ['  (through the pointer)'] + depth[best][1]
    deepest: tuple[int, list[str]] | None = None
    for c in candidates:
        rest = chain(c, hops[1:], depth, item, seen)
        if not isinstance(rest, str) and (deepest is None or rest[0] > deepest[0]):
            deepest = rest
    if deepest is None:
        return f'{item}: no function {h} names reaches {hops[1][0]}'
    return to[0] + deepest[0], to[1] + ['  (through the pointer)'] + deepest[1]


def main(argv: list[str]) -> int:
    if argv[:1] == ['--msplim']:
        if len(argv) != 3 or argv[1] != '--elf':
            print(__doc__)
            return 2
        return 0 if msplim_check(argv[2]) else 1
    gate = argv[:1] == ['--gate']
    argv = argv[1:] if gate else argv
    also = None
    if argv[:1] == ['--also'] and len(argv) > 1:
        also = pathlib.Path(argv[1])
        if not also.exists():
            print(f'{also}: no such table')
            return 2
        argv = argv[2:]
    if len(argv) < 4 or argv[0] != '--elf' or '--' not in argv or argv.index('--') == len(argv) - 1:
        print(__doc__)
        return 2
    elf = argv[1]
    split = argv.index('--')
    for build in argv[2:split]:
        load(pathlib.Path(build))
    names = linked(elf)
    everything = sorted(frame)
    for title in [t for t in frame if bare(t) not in names and bare(t).split('.', 1)[0] not in names]:
        del frame[title]
    edges, unknown_names = apply_table(read_table(TABLE) + (read_table(also) if also is not None else []), everything)
    depth = depths([])
    deepest: tuple[int, list[str], str] = (0, [], '')
    for item in argv[split + 1:]:
        if '>' in item:
            parts = item.split('>')
            hops = [part.split('+', 1) for part in parts[1:]]
            if any(len(hop) != 2 for hop in hops):
                print(f'{item}: a hop that is no D+H')
                return 1
            got = chain(resolve(parts[0]), hops, depth, item)
            if isinstance(got, str):
                print(got)
                return 1
            total, path = got
        else:
            total, path = depth[resolve(item)]
        print(f'{item}: {total} octets')
        if total > deepest[0]:
            deepest = (total, path, item)
    first = resolve(argv[split + 1].split('>', 1)[0])
    handlers = sorted((depth[n][0], n) for n in frame if HANDLER.search(n))
    handler = handlers[-1] if handlers else (0, '')
    runtime, library, boot_rom, missing = unfollowed([first] + [n for _, n in handlers])
    print(f'{elf}: {len(frame)} functions with a frame')
    print(f'the table of the targets of calls through a pointer ({TABLE.name}): {edges} calls followed')
    print(f'calls through a pointer below {bare(first)} and the interrupt handlers left to the chained items (the applet '
          f'runtime, "-" in the table) ({len(runtime)}): ' + ', '.join(runtime)[:3000])
    print(f'calls through a pointer into the C library, not followed ({len(library)}): ' + ', '.join(library))
    print(f'calls through a pointer into the boot ROM, its stack not counted ("(rom)" in the table) ({len(boot_rom)}): '
          + ', '.join(boot_rom))
    print(f'calls through a pointer without a row in the table ({len(missing)}): ' + ', '.join(missing)[:3000])
    if unknown_names:
        print(f'names of rows written by hand that no .ci file read has ({len(unknown_names)}): ' + ', '.join(unknown_names))
    print(f'cycles ({len(cycles)}): ' + ('; '.join(sorted(cycles))[:2000] if cycles else 'none'))
    print(f'callees without a frame, counted as 0 ({len(unknown)}): ' + ', '.join(sorted(bare(u) for u in unknown))[:2000])
    dynamic = sorted(n for n, k in kind.items() if k != 'static' and n in frame)
    print(f'frames not static ({len(dynamic)}): ' + ', '.join(dynamic)[:2000])
    print(f'interrupt handlers ({len(handlers)}): the deepest {handler[1] or "none"} {handler[0]}')
    total = deepest[0] + handler[0]
    print(f'the deepest item {deepest[2]}: {deepest[0]} octets, with the deepest handler on top {total}')
    for step in deepest[1]:
        print(f'    {step}')
    if gate:
        stack = stack_of(elf)
        print(f'the stack: {stack} octets (.stack_dummy); two thirds of it {stack * 2 // 3}; the deepest {total} '
              f'({100 * total / stack:.1f} % of it)')
        if total * 3 > stack * 2:
            print('STACK GATE FAILED: the deepest chain is more than two thirds of the stack')
            return 1
        if missing or unknown_names:
            print('STACK GATE FAILED: a call through a pointer without a row in tools/data/stack_targets.tsv, or a row by hand '
                  'that names no function (tools/stack_targets.py generate)')
            return 1
        if not msplim_check(elf):
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
