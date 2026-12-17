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

"""UrdOS: the seam between UrdOS and its applet runtime held.

core/include/urdos/applet_rt.h is the one way between them. This check holds six things over the tree:
  1. no file of UrdOS outside the runtime (core, ports) includes a header of the runtime, in quotes or in angle brackets,
     or names an identifier of it in its code (comments and strings aside);
  2. the functions of UrdOS the runtime's files use, called or taken by their address (a callback), are those of the
     table URDOS_APPLET_RT_CALLS, and every row of the table is one the runtime uses; a function is any name a header of
     UrdOS declares as one, with or without the urdos_ prefix;
  3. the header itself includes and names nothing of the runtime's own (rule 1 reads it as it reads every file);
  4. no file outside the runtime uses a function the runtime defines under a name of UrdOS (a hook a header of UrdOS
     declares): such a call goes through the header too, so that a build without the runtime links;
  5. with --card-lib, exactly one implementation of the header is linked: the card's library defines no function of
     the header twice, and urdos_applet_rt_built once;
  6. the runtime's C files (every .c, .h and .inc under subprojects/urdos-rt) name only
     the members of struct urdos_card that the list CARD_MEMBERS below has: a
     member named through card->, through (*card)., or through any other name the file declares as a pointer to
     the struct (struct urdos_card * or urdos_card *, a parameter, a local, a global or a field) is in the
     list, and of toolkit, proactive and isdr only the second-level members the list names are; a failure names
     the file, line and member, and the members named are listed. Whether a member is read or written is not
     looked at; nor is a struct held by value, or a pointer the file declares under another type and casts.
Comments and string literals are blanked in one pass from the left, so a string that holds '//' or '/*'
hides nothing after it. Checks 1, 2 and 4 also find a function taken by address (urdos_install_access_domain
is one); tests/test_applet_rt_seam.py plants a miss of each kind in a tree of its own.

The runtime's files are every file under subprojects/urdos-rt, whose names are not known beforehand, so nothing hangs
on a prefix:
  - an include of UrdOS is the runtime's when its path names the folder, or ends as the path of a header in the folder
    does and is no header of UrdOS (the including file's folder, core/include, core/src, core/crypto, ports/, tests/,
    the crypto library's include folder);
  - its identifiers are the external names it defines: the functions its .c files define without static, read from the
    source, and with --runtime-lib every name the compiled library defines (nm), less the names UrdOS's headers
    declare (the header's own functions among them) and the names the UrdOS file in question defines itself or
    declares static (a prototype of its own without static is no excuse); its types and macros can reach UrdOS only
    through a header, which the include rule covers;
  - what it calls of UrdOS is read from the compiled library (--runtime-lib LIB, the static library urdos_rt_lib that
    the subproject gives): every undefined name of it that a header of UrdOS declares or one of UrdOS's libraries
    defines (--urdos-lib LIB, given once per library: urdos-core-base, the crypto library urdos-crypto and its part
    urdos-crypto-rsa; a data name counts as a function does) is a row, so a direct call into the crypto library past
    the rows fails; and every row is one of its undefined names. Without --runtime-lib this is not looked at, and the
    check says so. The folder's other files (its tests, its tools) are not the library, and only rule 1 holds them.
  - --partial (a runtime built package by package): a row the runtime does not use is told, not
    failed; everything else holds as without it. meson's test holds the whole runtime without it.
meson.build runs it with the three libraries in a build whose runtime is the subproject, and with --card-lib in every
build; tests/test_rt_subproject.py plants a miss of each kind in a copy of the tree with a dummy runtime.
Exit 0 when all hold.
"""
import argparse
import glob
import os
import re
import subprocess
import sys

# A string, a character constant, a block comment or a line comment, whichever starts first.
LEXEMES = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|/\*.*?\*/|//[^\n]*', re.S)
# What a declaration's name can be that is no function: C's own words.
C_WORDS = frozenset('auto bool break case char const continue default do double else enum extern float for goto if inline int '
                    'long register restrict return short signed sizeof static struct switch typedef union unsigned void '
                    'volatile while _Alignas _Alignof _Bool _Static_assert _Thread_local'.split())
IDENTIFIER = re.compile(r'\b[A-Za-z_]\w*\b')
# The runtime's subproject, and the folders a header of UrdOS is found in besides the including file's.
RT_DIR = 'subprojects/urdos-rt'
URDOS_INCLUDE_DIRS = ('core/include', 'core/src', 'core/crypto', 'ports/host', 'ports/pico2', 'ports/cross', 'tests',
                      'vendor/mbedtls-3.6.8/include')
INCLUDE = re.compile(r'#\s*include\s*[<"]([^>"]+)[>"]')
# The members of struct urdos_card (core/include/urdos/card.h) the applet runtime
# (subprojects/urdos-rt) may name, one row per first-level member: True when the
# runtime may name it whole, else the second-level members of it the runtime may name.
CARD_MEMBERS = {
    'applet_rt': True,            # the runtime place the port gave, read only
    'channel': True,              # the channel of the command in hand, read only
    'sel': True,                  # the command's channel's selection: application, domain, domain_platform written,
    'channels': True,             # df, ef and record for an applet's file view; channels[n] another open channel's
    'platform': True,             # read only
    'fs': True,                   # read only
    'features': True,             # read only
    'rfm': True,                  # saved and given back around an applet's file access inside an RFM session
    'terminal': True,             # as section 11 of the description says
    'terminal_capability': True,  # as section 11 says
    'part_committed': True,       # set to true after the runtime's checkpoint has held
    'toolkit': ('iso_status',     # as section 11 says
                'applets',        # read only, changed through urdos_toolkit_set_applets
                'store'),         # read only
    'proactive': ('state', 'len'),         # as section 11 says
    'isdr': ('collecting', 'channel'),     # read only, whether a selection ends the ISD-R's collection
}
# A declarator of a pointer to the card, its name in the second group: struct urdos_card * or the typedef's urdos_card *.
CARD_DECL = re.compile(r'(?<![\w])(?:struct\s+urdos_card|urdos_card)\s*((?:\*\s*(?:(?:const|volatile|restrict)\b\s*)*)+)'
                       r'([A-Za-z_]\w*)')
CARD_MORE = re.compile(r'\s*,\s*((?:\*\s*(?:(?:const|volatile|restrict)\b\s*)*)+)([A-Za-z_]\w*)')


def strip(text):
    """The code of a C file: comments blanked (their lines kept) and string and character literals emptied."""
    def blank(m):
        s = m.group(0)
        if s[0] == '"':
            return '""'
        if s[0] == "'":
            return "''"
        if s.startswith('/*'):
            return re.sub(r'[^\n]', ' ', s)
        return ''
    return LEXEMES.sub(blank, text)


def declared_functions(code):
    """The names a header declares as functions: '<type> name(' at the start of a line, typedefs aside."""
    names = []
    for m in re.finditer(r'^([A-Za-z_][\w \*]*?)\b([A-Za-z_]\w*)\s*\(', code, flags=re.M):
        if m.group(2) not in C_WORDS and not m.group(1).lstrip().startswith('typedef'):
            names.append(m.group(2))
    return names


def defined_functions(code):
    return [m.group(1) for m in re.finditer(r'^[A-Za-z_][\w \*]*?\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*\{', code, flags=re.M)
            if m.group(1) not in C_WORDS]


def runtime_files():
    """Every file under the runtime's folder, and the C ones (sources and headers) among them."""
    every = sorted(f for f in glob.glob(RT_DIR + '/**/*', recursive=True) if os.path.isfile(f))
    return every, [f for f in every if f.endswith(('.c', '.h', '.inc'))]


def nm(lib):
    """The names a compiled library (or object) defines and the names it leaves undefined, from nm; each defined name with
    the members that define it."""
    done = subprocess.run([os.environ.get('NM', 'nm'), '-A', '-P', '-g', lib], capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit('applet runtime seam: nm could not read %s: %s' % (lib, done.stderr.strip()))
    defined = {}
    undefined = set()
    for line in done.stdout.splitlines():
        where, _, rest = line.rpartition(': ')
        fields = rest.split()
        if len(fields) < 2:
            continue
        name, kind = fields[0], fields[1]
        if sys.platform == 'darwin':  # its object files put an underscore before every C name
            name = name.removeprefix('_')
        if kind == 'U':
            undefined.add(name)
        elif kind not in ('w', 'v'):
            defined.setdefault(name, []).append(where)
    return defined, undefined


def runtime_include(f, path, rt_headers):
    """Whether an include of UrdOS's file f, its path as written, is a header of the runtime."""
    norm = os.path.normpath(path).replace(os.sep, '/')
    if 'subprojects/' in norm or 'urdos-rt' in norm:
        return True
    tails = [h for h in rt_headers if h == RT_DIR + '/' + norm or h.endswith('/' + norm)]
    if not tails:
        return False
    for d in (os.path.dirname(f),) + URDOS_INCLUDE_DIRS:
        if os.path.isfile(os.path.join(d, path)):
            return False
    return True


def opener(code, at):
    """The place of the innermost '(' still open at code[at] (the code has a '(' open there)."""
    level = 0
    for k in range(at - 1, -1, -1):
        if code[k] == ')':
            level += 1
        elif code[k] == '(':
            if level == 0:
                return k
            level -= 1
    return 0


def card_pointers(code):
    """The names a C file's code (comments and strings blanked) declares as pointers to struct urdos_card, each with
    the span of the code it holds in: a parameter of a function's definition its body, a local the rest of its
    function (one a for declares too), a global or a field of a struct the whole file; a parameter of a prototype, or
    of a function type (a pointer to a function, as a parameter, a field or a local), nothing. card is always one."""
    # A file that declares no pointer to the card has card alone, over the whole file: the walk below only places
    # the declarations it finds (the walk over the runtime's 1,523 C files was two thirds of the check).
    if not CARD_DECL.search(code):
        return [('card', 0, len(code))]
    depth = paren = 0
    depths, parens = [], []
    blocks = []
    start = 0
    for i, ch in enumerate(code):
        if ch == '{':
            if depth == 0:
                start = i
            depth += 1
        elif ch == '}' and depth > 0:
            depth -= 1
            if depth == 0:
                k = start - 1
                while k >= 0 and code[k].isspace():
                    k -= 1
                blocks.append((start, i, k >= 0 and code[k] == ')'))
        elif ch == '(':
            paren += 1
        elif ch == ')' and paren > 0:
            paren -= 1
        depths.append(depth)
        parens.append(paren)
    spans = [('card', 0, len(code))]
    found = []
    for m in CARD_DECL.finditer(code):
        found.append((m.group(2), m.start()))
        # The declaration's further declarators (urdos_card *a = x, *b;): each piece after a comma at the declaration's
        # own level, up to its ';' (or a brace, or the ')' that closes the list it stands in), that starts with '*'.
        level = 0
        for j in range(m.end(), len(code)):
            ch = code[j]
            if ch in '([':
                level += 1
            elif ch in ')]':
                level -= 1
                if level < 0:
                    break
            elif ch in ';{}' and level == 0:
                break
            elif ch == ',' and level == 0:
                more = CARD_MORE.match(code, j)
                if more:
                    found.append((more.group(2), more.start(2)))
    for name, at in found:
        if depths[at] == 0 and parens[at] > 1:
            continue  # a parameter of a function type inside a parameter list: of no definition's body
        if depths[at] == 0 and parens[at] > 0:
            # A parameter: of a definition when the parameter list is followed by its body.
            j = at
            while j < len(code) and parens[j] > 0:
                j += 1
            rest = code[j + 1:].lstrip()
            if rest.startswith('{'):
                body = j + 1 + (len(code[j + 1:]) - len(rest))
                for b0, b1, _ in blocks:
                    if b0 == body:
                        spans.append((name, at, b1))
        elif depths[at] == 0:
            spans.append((name, 0, len(code)))
        elif parens[at] > 0 and not re.search(r'\bfor\s*$', code[:opener(code, at)]):
            continue  # inside braces and parentheses that are no for's: a parameter of a function type (a field, a local)
        else:
            # A local the rest of its function (a for's own included); a field, or anything in a block that is no
            # function's body, the file.
            scope = (name, 0, len(code))
            for b0, b1, function in blocks:
                if b0 < at < b1 and function:
                    scope = (name, at, b1)
            spans.append(scope)
    return spans


def card_members(code):
    """Every member of struct urdos_card a C file's code names through a pointer to
    it, as (line, the way it is named, the member, whether the list has it)."""
    named = {}
    for name, lo, hi in card_pointers(code):
        use = re.compile(r'(?:(?<![\w])%s\s*->|\(\s*\*\s*%s\s*\)\s*\.)\s*([A-Za-z_]\w*)(?:\s*\.\s*([A-Za-z_]\w*))?'
                         % (name, name))
        for m in use.finditer(code, lo, hi):
            if m.start() in named:
                continue
            first, second = m.group(1), m.group(2)
            if first not in CARD_MEMBERS:
                member, ok = first, False
            elif CARD_MEMBERS[first] is not True:
                member = '%s.%s' % (first, second) if second else first
                ok = second in CARD_MEMBERS[first]
            else:
                member, ok = first, True
            named[m.start()] = (code.count('\n', 0, m.start()) + 1, re.sub(r'\s+', '', m.group(0)), member, ok)
    return [named[k] for k in sorted(named)]


def main(argv):
    ap = argparse.ArgumentParser(description='the seam between UrdOS and its applet runtime')
    ap.add_argument('root', nargs='?', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    ap.add_argument('--runtime-lib', help='the static library the subproject subprojects/urdos-rt gives (urdos_rt_lib)')
    ap.add_argument('--urdos-lib', action='append', default=[],
                    help="a library of UrdOS without a runtime (urdos-core-base, urdos-crypto, urdos-crypto-rsa); once per library")
    ap.add_argument('--partial', action='store_true',
                    help='a runtime built in part: a row of URDOS_APPLET_RT_CALLS it does not use is told, not failed')
    ap.add_argument('--card-lib', help="the card's library, the runtime in it (urdos-core)")
    args = ap.parse_args(argv)
    libs = dict((k, os.path.abspath(v) if v else None) for k, v in
                (('runtime', args.runtime_lib), ('card', args.card_lib)))
    libs['urdos'] = [os.path.abspath(v) for v in args.urdos_lib]
    os.chdir(args.root)
    failures = []
    told_unused = []
    outside = sorted(glob.glob('core/src/*.[ch]') + glob.glob('core/include/urdos/*.h') + glob.glob('ports/**/*.[ch]', recursive=True))
    rt_every, rt_c = runtime_files()
    rt_headers = [f for f in rt_every if f.endswith(('.h', '.inc'))]
    header = open('core/include/urdos/applet_rt.h', encoding='utf-8').read()
    table = header[header.index('#define URDOS_APPLET_RT_CALLS(X)'):]
    rows = dict((fn, group) for group, fn in re.findall(r'X\((\w+), (\w+)\)', table))
    interface = set(declared_functions(strip(header)))
    declared = {}
    for h in sorted(glob.glob('core/include/urdos/*.h') + glob.glob('core/src/*.h')):
        if h.endswith('/applet_rt.h'):
            continue
        for name in declared_functions(strip(open(h, encoding='utf-8').read())):
            declared.setdefault(name, h)
    # The runtime's external names, from its sources and, given, from its compiled library.
    rt_defined, rt_undefined = nm(libs['runtime']) if libs['runtime'] else ({}, set())
    rt_names = {}
    for f in rt_c:
        if f.endswith('.c'):
            code = strip(open(f, encoding='utf-8', errors='replace').read())
            for m in re.finditer(r'^([A-Za-z_][\w \*]*?)\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*\{', code, flags=re.M):
                if m.group(2) not in C_WORDS and not re.search(r'\bstatic\b', m.group(1)):
                    rt_names.setdefault(m.group(2), f)
    for name in rt_defined:
        rt_names.setdefault(name, libs['runtime'])
    rt_all = dict(rt_names)
    for name in list(rt_names):
        if name in interface or name in declared or name in C_WORDS or name == 'main':
            del rt_names[name]
    # 1. UrdOS outside the runtime reaches it through the header only.
    for f in outside:
        raw = open(f, encoding='utf-8').read()
        for n, line in enumerate(raw.split('\n'), 1):
            m = INCLUDE.search(line)
            if m and rt_every and runtime_include(f, m.group(1), rt_headers):
                failures.append('%s:%d includes a header of the runtime (%s): %s' % (f, n, RT_DIR, m.group(1)))
        code = strip(raw)
        # What the file defines itself, or declares static, is its own; a prototype without static is not.
        own = set(defined_functions(code)) | set(m.group(1) for m in re.finditer(
            r'^\s*static\b[\w \*]*?\b([A-Za-z_]\w*)\s*[\(\[=;]', code, flags=re.M))
        for n, line in enumerate(code.split('\n'), 1):
            for name in IDENTIFIER.findall(line):
                if name in rt_names and name not in own:
                    failures.append('%s:%d names %s, which the runtime defines (%s)' % (f, n, name, rt_names[name]))
    # 2. What the runtime uses of UrdOS is the table: its calls are read from its compiled library, what it leaves
    # undefined and UrdOS has.
    urdos_defined = {}
    for lib in libs['urdos']:
        for name in nm(lib)[0]:
            urdos_defined.setdefault(name, os.path.basename(lib))
    rt_calls = set()
    if libs['runtime']:
        rt_calls = set(n for n in rt_undefined if (n in declared or n in urdos_defined) and n not in rt_defined)
        for fn in sorted(rt_calls - set(rows)):
            failures.append('the runtime (%s) calls %s (%s), which URDOS_APPLET_RT_CALLS does not list'
                            % (RT_DIR, fn, declared.get(fn) or urdos_defined[fn]))
    elif rt_c:
        print('told: the runtime of %s is not held to URDOS_APPLET_RT_CALLS without --runtime-lib (its calls are read from '
              'its compiled library)' % RT_DIR)
    # A tree with no runtime in it holds nothing that uses the table, so only its other half is held there.
    if not rt_every:
        print('applet runtime seam: no runtime in this tree: the rows are not held to its use')
    for fn in sorted(rows):
        if fn not in declared:
            failures.append('URDOS_APPLET_RT_CALLS lists %s, which no header of UrdOS declares' % fn)
            continue
        unused = []
        if libs['runtime'] and fn not in rt_calls:
            unused.append('URDOS_APPLET_RT_CALLS lists %s, which the runtime of %s does not use' % (fn, RT_DIR))
        if args.partial:
            told_unused.extend(unused)
        else:
            failures.extend(unused)
    # 4. What the runtime defines under a name of UrdOS is not used from outside it.
    hooks = dict((fn, f) for fn, f in rt_all.items() if fn in declared)
    for f in outside:
        if not f.endswith('.c') or f.endswith('/applet_rt_none.c'):
            continue
        for n, line in enumerate(strip(open(f, encoding='utf-8').read()).split('\n'), 1):
            for fn in IDENTIFIER.findall(line):
                if fn in hooks:
                    failures.append('%s:%d uses %s, which the runtime defines (%s)' % (f, n, fn, hooks[fn]))
    # 5. Exactly one implementation of the header in the card's library.
    if libs['card']:
        card_defined = nm(libs['card'])[0]
        for fn in sorted(interface):
            if len(card_defined.get(fn, [])) > 1:
                failures.append("the card's library defines %s %d times (%s): more than one implementation of "
                                'urdos/applet_rt.h is linked' % (fn, len(card_defined[fn]), ', '.join(card_defined[fn])))
        if len(card_defined.get('urdos_applet_rt_built', [])) != 1:
            failures.append("the card's library defines urdos_applet_rt_built %d times, not once"
                            % len(card_defined.get('urdos_applet_rt_built', [])))
        print("the card's library %s: %d functions of urdos/applet_rt.h defined in it"
              % (libs['card'], sum(1 for fn in interface if fn in card_defined)))
    # 6. The subproject's runtime names only the members of struct urdos_card the list gives it.
    members_named = set()
    for f in rt_c:
        for line, how, member, ok in card_members(strip(open(f, encoding='utf-8', errors='replace').read())):
            members_named.add(member)
            if not ok:
                if member in CARD_MEMBERS:
                    parts = ', '.join('%s.%s' % (member, sub) for sub in CARD_MEMBERS[member])
                    failures.append('%s:%d names the card\'s member %s whole (%s), where the seam\'s list has only %s of it'
                                    % (f, line, member, how, parts))
                else:
                    failures.append('%s:%d names the card\'s member %s (%s), which the seam\'s list does not have'
                                    % (f, line, member, how))
    if rt_c:
        print('the runtime of %s names %d members of struct urdos_card: %s'
              % (RT_DIR, len(members_named), ', '.join(sorted(members_named)) or 'none'))
    if told_unused:
        print('told (--partial): %d rows of URDOS_APPLET_RT_CALLS the runtime does not use yet, the first %s'
              % (len(told_unused), told_unused[0]))
    for line in failures[:200]:
        print(line)
    print('applet runtime seam: %d files outside the runtime, %d under %s, %d rows of URDOS_APPLET_RT_CALLS, '
          '%d failures' % (len(outside), len(rt_every), RT_DIR, len(rows), len(failures)))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
