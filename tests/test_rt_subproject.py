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

"""UrdOS tests: the applet runtime as a meson subproject.

A copy of the tree takes tests/fixtures/urdos-rt-dummy as subprojects/urdos-rt and is set up with the option applet_runtime
on. It has to choose the subproject, build the card with it, run the subproject's own test
(urdos-rt:dummy, built against UrdOS's test support), run two selections of the unit program and
pass the seam check on the three libraries. Then a fault of each kind is planted in the copy, one
at a time, and each has to fail where it should, with its reason, and pass again without it:
  - a file of UrdOS that includes a header of the runtime (by the folder's path, and by the header's name alone);
  - a call of the runtime into UrdOS that has no row of URDOS_APPLET_RT_CALLS, and a runtime that uses none of the rows,
    both read from the compiled library;
  - both implementations linked (the stub put into the card's library beside the runtime);
  - the folder without its meson.build with the option on, and no runtime at all.
Why only two selections of the unit program: with the option on UrdOS's unit suite holds a working runtime (loading,
the fault latch, the resident libraries); the dummy answers as the stub does, so those checks fail by design and the
whole program is not a verdict on the build. k12 (the ISD-R) and k35 (the card's events) run the card's commands
through the seam without asking an applet anything.
Usage: test_rt_subproject.py SOURCE_ROOT SCRATCH. Every step is bounded; the copy is removed when everything passed.
"""
import json
import os
import shutil
import subprocess
import sys

JOBS = ['-j', os.environ.get('URDOS_RT_JOBS', '2')]
LEFT_OUT = ('__pycache__', '.ruff_cache')


def ignore(src_root):
    def leave(folder, names):
        rel = os.path.relpath(folder, src_root).replace(os.sep, '/')
        out = set()
        for name in names:
            path = name if rel == '.' else rel + '/' + name
            if name in LEFT_OUT or name.endswith('.pyc') or (rel == '.' and name.startswith('build')):
                out.add(name)
            elif rel == 'toolchain' and name != 'meson.build':
                # The toolchain's packages need the runtime's own variables, which the dummy does not give.
                out.add(name)
            elif path in ('tests/test_rt_subproject.py', 'subprojects'):
                # The copy does not register this test again, and its subprojects/ is the dummy alone.
                out.add(name)
        return out
    return leave


def run(cmd, cwd, timeout=900, env=None):
    done = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                          env=dict(os.environ, **(env or {})))
    return done.returncode, done.stdout + done.stderr


class Copy:
    def __init__(self, src, work):
        self.src = os.path.abspath(src)
        self.root = os.path.join(os.path.abspath(work), 'tree')
        self.build = os.path.join(self.root, 'build', 'host')
        self.failures = 0
        self.found = 0

    def path(self, rel):
        return os.path.join(self.root, rel)

    def read(self, rel):
        with open(self.path(rel), encoding='utf-8') as f:
            return f.read()

    def write(self, rel, text):
        with open(self.path(rel), 'w', encoding='utf-8') as f:
            f.write(text)

    def fail(self, what, out):
        print('FAILED: %s\n%s' % (what, out[-3000:]))
        self.failures += 1

    def holds(self, what, ok, out):
        if ok:
            print('found: %s' % what)
            self.found += 1
        else:
            self.fail(what, out)

    def seam(self, urdos_lib=True, card_lib='liburdos-core.a', partial=False):
        lib = os.path.join(self.build, 'subprojects', 'urdos-rt', 'liburdos-rt.a')
        more = []
        if urdos_lib:
            for name in ('liburdos-core-base.a', 'liburdos-crypto.a', 'liburdos-crypto-rsa.a'):
                more += ['--urdos-lib', os.path.join(self.build, name)]
        if partial:
            more.append('--partial')
        return run([sys.executable, '-I', '-B', self.path('tools/applet_rt_seam.py'), self.root, '--runtime-lib', lib]
                   + more + ['--card-lib', os.path.join(self.build, card_lib)], self.root, timeout=120)

    def compile(self, *targets):
        return run(['meson', 'compile', '-C', self.build] + JOBS + list(targets), self.root, timeout=1500)


def main():
    if len(sys.argv) != 3:
        print('usage: test_rt_subproject.py SOURCE_ROOT SCRATCH')
        return 2
    c = Copy(sys.argv[1], sys.argv[2])
    work = os.path.dirname(c.root)
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)
    shutil.copytree(c.src, c.root, ignore=ignore(c.src), symlinks=True)
    shutil.copytree(c.path('tests/fixtures/urdos-rt-dummy'), c.path('subprojects/urdos-rt'))

    # The copy as it is: the subproject chosen, built, its test and the seam's check passed.
    rc, out = run(['meson', 'setup', c.build, '-Dapplet_runtime=true'], c.root, timeout=300)
    if rc != 0 or 'applet runtime: subproject' not in out:
        c.fail('a tree with only subprojects/urdos-rt does not set up with the subproject', out)
        return 1
    rc, out = c.compile('urdos-core', 'urdos-tests', 'subprojects/urdos-rt/urdos-rt-dummy-test')
    if rc != 0:
        c.fail('the copy with the dummy runtime does not build', out)
        return 1
    print('the copy with the dummy runtime builds: the card, the unit program, the subproject\'s test')
    # What UrdOS gives the subproject: its own C arguments, the project's C11 and warnings as errors (urdos-seam and the
    # default options of the subproject() call).
    with open(os.path.join(c.build, 'compile_commands.json'), encoding='utf-8') as f:
        commands = json.load(f)
    dummy_cmd = next((e['command'] for e in commands if e['file'].endswith('subprojects/urdos-rt/rt_dummy.c')), '')
    wanted = ['-std=c11', '-Werror', '-Wpedantic', '-Wconversion', '-Wmissing-prototypes', '-DURDOS_APPLET_RUNTIME=1',
              '-DURDOS_HAS_ELF_UPGRADE=1', 'MBEDTLS_CONFIG_FILE']
    c.holds('the runtime compiled with UrdOS\'s arguments (%s)' % ', '.join(wanted),
            all(w in dummy_cmd for w in wanted), dummy_cmd or 'no compile command of rt_dummy.c')
    rc, out = run(['meson', 'test', '-C', c.build, '--no-rebuild', '--print-errorlogs', 'urdos-rt:dummy',
                   'applet runtime seam'], c.root, timeout=300)
    log = ''
    if os.path.exists(os.path.join(c.build, 'meson-logs', 'testlog.txt')):
        with open(os.path.join(c.build, 'meson-logs', 'testlog.txt'), encoding='utf-8', errors='replace') as f:
            log = f.read()
    c.holds("the subproject's own test (urdos-rt:dummy, UrdOS's test support) and the seam's check as meson runs them, "
            "given its libraries (the runtime's, UrdOS's, the crypto library's, the card's)",
            rc == 0 and 'urdos-rt / dummy' in out and 'applet runtime seam' in out and 'urdos-rt dummy: ' in log
            and "the card's library " in log and 'without --runtime-lib' not in log and ', 0 failures' in log
            and all(word in log for word in ('--urdos-lib', 'liburdos-core-base.a', 'liburdos-crypto.a', 'liburdos-crypto-rsa.a')),
            out + log)
    # A check of the subproject's test that fails: its main() returns non-zero and meson test fails (urdos-test sets no
    # exit status of its own).
    test_src = c.read('subprojects/urdos-rt/test_rt_dummy.c')
    planted = test_src.replace('    CHECK(!urdos_applet_rt_runs(place));\n', '    CHECK(urdos_applet_rt_runs(place));\n', 1)
    if planted == test_src:
        c.fail('test_rt_dummy.c has no line to plant a failing check in', '')
    else:
        c.write('subprojects/urdos-rt/test_rt_dummy.c', planted)
        rc, out = c.compile('subprojects/urdos-rt/urdos-rt-dummy-test')
        rc2, out2 = run(['meson', 'test', '-C', c.build, '--no-rebuild', 'urdos-rt:dummy'], c.root, timeout=300)
        c.holds("a failing check of the subproject's test fails its meson test", rc == 0 and rc2 != 0, out + out2)
        c.write('subprojects/urdos-rt/test_rt_dummy.c', test_src)
        rc, out = c.compile('subprojects/urdos-rt/urdos-rt-dummy-test')
        if rc != 0:
            c.fail("the subproject's test made again does not build", out)
    for selection in ('k12', 'k35'):
        rc, out = run([os.path.join(c.build, 'urdos-tests')], c.root, timeout=900, env={'URDOS_TEST_ONLY': selection})
        last = out.strip().split('\n')[-1] if out.strip() else ''
        c.holds('the unit program on the dummy runtime, selection %s: %s' % (selection, last),
                rc == 0 and last.endswith(' 0 failed'), out)
    rc, out = c.seam()
    if rc != 0 or ', 0 failures' not in out:
        c.fail('the copy as it is does not pass the seam check', out)
        return 1

    # A file of UrdOS that includes a header of the runtime: by the folder's path and by its name alone.
    card = c.read('core/src/card.c')
    c.write('subprojects/urdos-rt/rt_private.h', '/* a header of the runtime */\n')
    at = card.split('\n').index('#include <string.h>') + 2
    for include in ('../../subprojects/urdos-rt/rt_private.h', 'rt_private.h'):
        c.write('core/src/card.c', card.replace('#include <string.h>\n', '#include <string.h>\n#include "%s"\n' % include, 1))
        rc, out = c.seam()
        c.holds('core/src/card.c including the runtime\'s header as "%s", named with its line' % include,
                rc != 0 and 'core/src/card.c:%d includes a header of the runtime (subprojects/urdos-rt): %s' % (at, include) in out
                and out.count('includes a header of the runtime (subprojects/urdos-rt)') == 1, out)
    c.write('core/src/card.c', card)
    os.remove(c.path('subprojects/urdos-rt/rt_private.h'))

    # A call of the runtime without a row, and no row used: read from the compiled library.
    dummy = c.read('subprojects/urdos-rt/rt_dummy.c')
    plants = [
        ('a call of the runtime into UrdOS without a row (urdos_card_terminated)',
         dummy + '\nbool urdos_rt_dummy_more(const urdos_card *card);\n'
                 'bool urdos_rt_dummy_more(const urdos_card *card)\n{\n    return urdos_card_terminated(card);\n}\n',
         'calls urdos_card_terminated (core/include/urdos/card.h), which URDOS_APPLET_RT_CALLS does not list'),
        # A handler of UrdOS declared through its type (internal.h: urdos_handler urdos_cmd_get_challenge;), which no
        # prototype the checker reads names: only UrdOS's compiled library tells that the runtime reaches into UrdOS.
        ('a call of the runtime into UrdOS that only UrdOS\'s library shows (urdos_cmd_get_challenge)',
         dummy + '\n#include "internal.h"\nbool urdos_rt_dummy_more(void);\n'
                 'bool urdos_rt_dummy_more(void)\n{\n    void (*volatile taken)(void) = (void (*)(void))urdos_cmd_get_challenge;\n'
                 '    return taken != NULL;\n}\n',
         'calls urdos_cmd_get_challenge (liburdos-core-base.a), which URDOS_APPLET_RT_CALLS does not list'),
        # A direct call into the crypto library past the rows (the runtime's cryptography goes through the crypto_ext rows).
        ('a direct call of the runtime into the crypto library (mbedtls_platform_zeroize)',
         dummy + '\n#include "mbedtls/platform_util.h"\nvoid urdos_rt_dummy_wipe(void *place, size_t len);\n'
                 'void urdos_rt_dummy_wipe(void *place, size_t len)\n{\n    mbedtls_platform_zeroize(place, len);\n}\n',
         'calls mbedtls_platform_zeroize (liburdos-crypto.a), which URDOS_APPLET_RT_CALLS does not list'),
        ('a runtime that uses no row of the table',
         dummy.replace('#define DUMMY_ROW(group, fn) DUMMY_ROW_##group(fn)', '#define DUMMY_ROW(group, fn) NULL,'),
         'URDOS_APPLET_RT_CALLS lists urdos_wipe, which the runtime of subprojects/urdos-rt does not use'),
    ]
    for what, text, word in plants:
        c.write('subprojects/urdos-rt/rt_dummy.c', text)
        rc, out = c.compile('subprojects/urdos-rt/urdos-rt')
        if rc != 0:
            c.fail('%s: the plant does not build' % what, out)
            continue
        rc, out = c.seam()
        c.holds(what, rc != 0 and word in out, out)
        if 'no row of the table' in what:
            # A runtime built package by package: with --partial the unused rows are told and pass.
            rc, out = c.seam(partial=True)
            c.holds(what + ', with --partial: told, and it passes',
                    rc == 0 and 'told (--partial): 112 rows of URDOS_APPLET_RT_CALLS the runtime does not use yet' in out
                    and ', 0 failures' in out, out)
        if 'urdos_card_terminated' in what:
            # The same without UrdOS's library: a function a header of UrdOS declares is UrdOS's by that alone.
            rc, out = c.seam(urdos_lib=False)
            c.holds(what + ', without --urdos-lib', rc != 0 and word in out, out)
    # A name the runtime defines only as compiled (the definition a macro writes, which no parser of its sources sees),
    # named by a file of UrdOS.
    c.write('subprojects/urdos-rt/rt_dummy.c', dummy + '\n#define DUMMY_DEFINE(name) bool name(void); '
            'bool name(void) { return true; }\nDUMMY_DEFINE(urdos_rt_dummy_hidden)\n')
    rc, out = c.compile('subprojects/urdos-rt/urdos-rt')
    if rc != 0:
        c.fail('the runtime with a name of its compiled library alone does not build', out)
    else:
        c.write('core/src/card.c', card.replace('#include <string.h>\n', '#include <string.h>\n'
                                                'bool urdos_rt_dummy_hidden(void);\n', 1))
        rc, out = c.seam()
        c.holds('a file of UrdOS that names what the runtime defines only as compiled (urdos_rt_dummy_hidden)',
                rc != 0 and 'core/src/card.c:%d names urdos_rt_dummy_hidden, which the runtime defines (' % at in out
                and 'liburdos-rt.a)' in out, out)
        c.write('core/src/card.c', card)
    c.write('subprojects/urdos-rt/rt_dummy.c', dummy)
    rc, out = c.compile('subprojects/urdos-rt/urdos-rt')
    rc2, out2 = c.seam()
    if rc != 0 or rc2 != 0:
        c.fail('the runtime written again does not pass', out + out2)

    # No implementation in the library given as the card's: UrdOS's own library without the runtime.
    rc, out = c.seam(card_lib='liburdos-core-base.a')
    c.holds("a card's library without an implementation of urdos/applet_rt.h",
            rc != 0 and "the card's library defines urdos_applet_rt_built 0 times, not once" in out, out)

    # Both implementations linked: the stub put into the card's library beside the runtime.
    meson = c.read('meson.build')
    line = "core = static_library('urdos-core', link_whole: [core_base, rt_lib]"
    if meson.count(line) != 1:
        c.fail("meson.build has no single line that makes the card's library of the subproject", line)
    else:
        c.write('meson.build', meson.replace(line, "core = static_library('urdos-core', 'core/src/applet_rt_none.c', "
                                             "include_directories: [core_inc, crypto_inc], link_whole: [core_base, rt_lib]"))
        rc, out = c.compile('urdos-core')
        if rc != 0:
            c.fail('both implementations: the plant does not build', out)
        else:
            rc, out = c.seam()
            c.holds('both implementations in the card\'s library (the stub beside the runtime)',
                    rc != 0 and "the card's library defines urdos_applet_rt_built 2 times, not once" in out
                    and "the card's library defines urdos_applet_rt_select 2 times" in out, out)
        c.write('meson.build', meson)
        rc, out = c.compile('urdos-core')
        rc2, out2 = c.seam()
        if rc != 0 or rc2 != 0:
            c.fail("the card's library made again does not pass", out + out2)

    # The rule of the build, at setup: each in a build folder of its own.
    def setup(name, *options):
        folder = os.path.join(c.root, 'build', name)
        rc, out = run(['meson', 'setup', folder] + list(options), c.root, timeout=300)
        shutil.rmtree(folder, ignore_errors=True)
        return rc, out
    os.rename(c.path('subprojects/urdos-rt/meson.build'), c.path('subprojects/urdos-rt/meson.build.away'))
    rc, out = setup('no-build-file', '-Dapplet_runtime=true')
    c.holds('subprojects/urdos-rt without its meson.build, the option on: meson stops',
            rc != 0 and 'subprojects/urdos-rt holds no meson.build' in out, out)
    rc, out = setup('no-build-file-off', '-Dapplet_runtime=false')
    c.holds('the same folder with the option off: the stub, set up', rc == 0 and 'applet runtime: stub' in out, out)
    os.rename(c.path('subprojects/urdos-rt/meson.build.away'), c.path('subprojects/urdos-rt/meson.build'))
    rc, out = setup('subproject-off', '-Dapplet_runtime=false')
    c.holds('the subproject in its folder, the option off: the stub, the subproject not entered',
            rc == 0 and 'applet runtime: stub' in out and 'urdos-rt' not in out.replace('subprojects/urdos-rt', ''), out)
    os.rename(c.path('subprojects'), c.path('subprojects.away'))
    rc, out = setup('none', '-Dapplet_runtime=true')
    c.holds('no runtime, the option on: meson stops',
            rc != 0 and 'subprojects/urdos-rt/meson.build is not in this tree' in out, out)
    os.rename(c.path('subprojects.away'), c.path('subprojects'))

    print('applet runtime subproject: %d found, %d failures' % (c.found, c.failures))
    if c.failures == 0:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if c.failures else 0


if __name__ == '__main__':
    sys.exit(main())
