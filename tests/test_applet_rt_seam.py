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

"""UrdOS tests: tools/applet_rt_seam.py on a tree of its own, with a miss of each kind planted.

Each miss is planted one at a time, in a small tree that passes as written; the check has to fail on each with the
reason that names it. The calls of a runtime against the table are read from its compiled library, so
tests/test_rt_subproject.py plants those in a copy of the whole tree.

Check 6, the members of struct urdos_card the runtime may name. The list is transcribed a second time here
and compared row by row with the tool's; a file of the runtime that names every listed member passes, and a member
outside the list (first level, and second level under toolkit), the toolkit named whole, and a member named through
a second pointer to the struct each fail with file, line and member; a comment or a string naming one does not.
"""
import importlib.util
import os
import subprocess
import sys
import tempfile

SEAM = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools', 'applet_rt_seam.py')

HEADER = '''#ifndef URDOS_APPLET_RT_H
#define URDOS_APPLET_RT_H
int urdos_applet_rt_go(void);
#define URDOS_APPLET_RT_CALLS(X) \\
    X(thing, urdos_thing_call) X(thing, plain_known)
#endif
'''
THING = '''#ifndef URDOS_THING_H
#define URDOS_THING_H
typedef int urdos_thing_fn(int x);
int urdos_thing_call(int x);
int plain_known(int x);
int urdos_thing_callback(int x);
int plain_unknown(int x);
int urdos_thing_hook(int x);
#endif
'''
OUTSIDE = '''#include "urdos/thing.h"
#include "urdos/applet_rt.h"
int outside(void)
{
    const char *u = "http://example.test/";
    return urdos_applet_rt_go() + (u != 0);
}
/*PLANT_OUTSIDE*/
'''


def write_tree(root, outside):
    """The small tree of UrdOS's own files, without a runtime."""
    for d in ('core/include/urdos', 'core/src', 'ports'):
        os.makedirs(os.path.join(root, d), exist_ok=True)
    files = {'core/include/urdos/applet_rt.h': HEADER, 'core/include/urdos/thing.h': THING, 'core/src/user.c': outside}
    for name, text in files.items():
        with open(os.path.join(root, name), 'w', encoding='utf-8') as f:
            f.write(text)


def run(root, *more):
    done = subprocess.run([sys.executable, '-I', '-B', SEAM, root, *more], capture_output=True, text=True, timeout=60)
    return done.returncode, done.stdout + done.stderr


# The runtime's folder, whose names carry no prefix. Its library file defines step_engine
# (an external name), a hook a header of UrdOS declares and a static helper; its private header sits under include/urdos/ beside a
# header of the same name of UrdOS's; its test file calls a function of UrdOS that has no row.
RUNTIME_TREE = {
    'subprojects/urdos-rt/meson.build': "project('urdos-rt', 'c')\n",
    'subprojects/urdos-rt/src/engine.c': '#include "urdos/thing.h"\n#include "engine.h"\n'
                                         'static int helper(int x)\n{\n    return x;\n}\n'
                                         'static int step(int x)\n{\n    return x;\n}\n'
                                         'int shared_name(int x)\n{\n    return step(x);\n}\n'
                                         'int urdos_applet_rt_go(void)\n{\n    return 0;\n}\n'
                                         'int engine_level(void)\n{\n    return 1;\n}\n'
                                         'int urdos_thing_hook(int x)\n{\n    return x;\n}\n'
                                         'int step_engine(int x)\n{\n    return helper(x);\n}\n',
    'subprojects/urdos-rt/src/engine.h': 'int step_engine(int x);\n',
    'subprojects/urdos-rt/include/urdos/thing.h': '/* the runtime\'s own header of the same name */\n',
    'subprojects/urdos-rt/tests/test_engine.c': '#include "urdos/thing.h"\nint main(void)\n{\n    return plain_unknown(1);\n}\n',
}
# (what is planted in core/src/user.c, a word of the failure that must be printed); each has to fail.
RUNTIME_PLANTS = [
    ('a header of the runtime by the path of its folder', '#include "../../subprojects/urdos-rt/src/engine.h"',
     'core/src/user.c:3 includes a header of the runtime (subprojects/urdos-rt)'),
    ('a header of the runtime by its name alone', '#include "engine.h"',
     'core/src/user.c:3 includes a header of the runtime (subprojects/urdos-rt): engine.h'),
    ('an external name the runtime defines, declared and called by UrdOS', 'int step_engine(int x);\n'
     'int again(void) { return step_engine(2); }', 'names step_engine, which the runtime defines'),
    ('a hook of the runtime taken by its address outside it', 'urdos_thing_fn *hook = urdos_thing_hook;',
     'uses urdos_thing_hook, which the runtime defines'),
    ('a name of the runtime after a string that holds //', 'int step_engine(int x);\n'
     'int hidden(void) { const char *v = "coap://example.test"; return step_engine(v != 0); }',
     'core/src/user.c:9 names step_engine'),
    ('a header of the runtime in angle brackets', '#include <engine.h>', 'core/src/user.c:3 includes a header of the runtime'),
]


def runtime_cases():
    """The runtime's folder: as written it passes (a shared header name, the same static name on both sides, its own
    tests calling UrdOS freely), then each plant of RUNTIME_PLANTS fails, and the uncompiled check says what it left."""
    failures = 0
    with tempfile.TemporaryDirectory() as root:
        # The same static name on both sides (helper), a name the runtime defines static used for a local (step), an
        # external name of the runtime that this file defines static for itself (shared_name), and the header's own
        # function, which the runtime defines and UrdOS calls (urdos_applet_rt_go): each passes.
        outside = OUTSIDE.replace('/*PLANT_OUTSIDE*/', 'static int helper(int x) { return x; }\n'
                                  'static int shared_name(int x) { int step = x; return helper(step); }\n'
                                  'static int engine_level = 3;\n'
                                  'int again(void) { return shared_name(engine_level); }')
        write_tree(root, outside)
        for name, text in RUNTIME_TREE.items():
            os.makedirs(os.path.dirname(os.path.join(root, name)), exist_ok=True)
            with open(os.path.join(root, name), 'w', encoding='utf-8') as f:
                f.write(text)
        rc, out = run(root)
        if rc != 0 or '0 failures' not in out or 'not held to URDOS_APPLET_RT_CALLS without --runtime-lib' not in out:
            print('FAILED: a tree with the runtime as written does not pass, or does not say what it left:\n' + out)
            failures += 1
        else:
            print('found: the runtime as written passes (a shared header name, one static name on both sides, a local '
                  'of a static name, its own static function and variable of an external name, the header\'s function, its tests outside the table), '
                  'and the calls unread without its library are told')
        for what, text, word in RUNTIME_PLANTS:
            plant = OUTSIDE.replace('/*PLANT_OUTSIDE*/', text) if not text.startswith('#include') else \
                OUTSIDE.replace('#include "urdos/applet_rt.h"\n', '#include "urdos/applet_rt.h"\n' + text + '\n')
            write_tree(root, plant)
            rc, out = run(root)
            if rc == 0 or word not in out:
                print('FAILED: %s was not found (exit %d):\n%s' % (what, rc, out))
                failures += 1
            else:
                print('found: %s' % what)
    return failures


# The seam's member list transcribed a second time: the first-level
# members the runtime may name whole, and for toolkit, proactive and isdr the second-level members it may name.
LISTED_FIRST = ('applet_rt', 'channel', 'sel', 'channels', 'platform', 'fs', 'features', 'rfm', 'terminal',
                    'terminal_capability', 'part_committed')
LISTED_SECOND = (('toolkit', 'iso_status'), ('toolkit', 'applets'), ('toolkit', 'store'), ('proactive', 'state'),
                     ('proactive', 'len'), ('isdr', 'collecting'), ('isdr', 'channel'))
# A file of the runtime that names every listed member, through card->, through (*card). and through a second
# pointer of each spelling; a comment and a string name a member outside the list, and a pointer to another struct
# declared after a parameter list that names the card (where), and later passed on (peek), is no pointer to the card;
# nor is a name that a prototype's parameter (pp), another function's parameter (mine) or local (other) gives the card,
# in a function of its own; a field (held) and a global (kept) hold in the whole file, and card-> is held wherever it
# stands; a parameter of a function type (c of struct ops, cbc of run_cb, lp of hook) is no pointer to the card where
# the same name is another's (via_c, run_cb's local, card_use's lp), and one a for declares is; what follows a parameter
# list is no further declarator of it (wp in fill's for). /*PLANT*/ (in card_use) or /*PLANT_MINE*/ (in channel_of)
# takes each plant.
CARD_USE = ('#include "urdos/card.h"\n'
            '/* card->powered and card->toolkit.pending are named in this comment only */\n'
            'static const char *note = "card->tx card->isdr.next_block";\n'
            'struct spot { int pending; };\n'
            'struct hold { struct urdos_card *held; };\n'
            'static urdos_card *kept;\n'
            'struct ops { int (*go)(struct urdos_card *c); };\n'
            'static int run_cb(int (*cb)(urdos_card *cbc), const struct spot *s2)\n{\n'
            '    const struct spot *cbc = s2;\n'
            '    return cb(0) + cbc->pending;\n}\n'
            'static int via_c(const struct spot *c)\n{\n    return c->pending;\n}\n'
            'static int fill(urdos_card *fc, struct spot *wp, struct spot spot)\n{\n'
            '    int x = fc != 0, k;\n'
            '    for (k = 0, *wp = spot; k < 1; k++)\n        x += wp->pending;\n'
            '    return x;\n}\n'
            'static int peek(int a, struct spot s)\n{\n    return a + s.pending;\n}\n'
            'int card_hand(struct urdos_card *pp);\n'
            'static int channel_of(const urdos_card *mine)\n{\n'
            '    int x = mine->channel;\n'
            '/*PLANT_MINE*/\n'
            '    return x;\n}\n'
            'static int pending_of(const struct spot *other, const struct spot *pp, const struct spot *mine)\n{\n'
            '    return other->pending + pp->pending + mine->pending;\n}\n'
            'static int card_use(struct urdos_card *card, int n)\n{\n'
            '    const urdos_card *other = card;\n'
            '    struct urdos_card *const third = card, *fourth = (struct urdos_card *)(void *)third, **fifth = 0;\n'
            '    struct spot spot = {0};\n'
            '    struct spot *(*pick)(struct urdos_card *p) = 0, *where = &spot;\n'
            '    int x = n + (note != 0);\n'
            '    for (urdos_card *it = card; it != 0; it = 0)\n        x += it->rfm != 0;\n'
            '    int (*hook)(urdos_card *lp) = 0;\n'
            '    struct spot *lp = &spot;\n'
            '    x += (hook != 0) + lp->pending;\n'
            + ''.join('    x += (int)(long)&card->%s;\n' % m for m in LISTED_FIRST)
            + ''.join('    x += (int)(long)&card -> %s . %s;\n' % (a, b) for a, b in LISTED_SECOND)
            + '    x += (*card).channels[1].df + other->sel.ef + third->toolkit.iso_status + where->pending + (pick != 0);\n'
            '    x += peek(n, *where) + where->pending;\n'
            '/*PLANT*/\n'
            '    return x;\n}\n'
            'int card_use_go(void)\n{\n    return card_use(0, 1);\n}\n')
# (what is planted, the text, words of the failure that must be printed: file, line and member; the slot, /*PLANT*/ when
# not given)
CARD_PLANTS = [
    ('a first-level member outside the list', '    x += card->powered;',
     "subprojects/urdos-rt/src/card_use.c:%d names the card's member powered (card->powered), which the seam's list does "
     "not have"),
    ('a second-level member under toolkit outside the list', '    x += card->toolkit.pending;',
     "subprojects/urdos-rt/src/card_use.c:%d names the card's member toolkit.pending (card->toolkit.pending)"),
    ('the toolkit named whole', '    x += (int)(long)&card->toolkit;',
     "subprojects/urdos-rt/src/card_use.c:%d names the card's member toolkit whole (card->toolkit), where the seam's "
     "list has only toolkit.iso_status, toolkit.applets, toolkit.store"),
    ('a member through a second pointer, the typedef\'s spelling', '    x += other->pin_verified[0];',
     "subprojects/urdos-rt/src/card_use.c:%d names the card's member pin_verified (other->pin_verified)"),
    ('a second-level member under isdr through a third pointer, const itself', '    x += third->isdr.next_block;',
     "subprojects/urdos-rt/src/card_use.c:%d names the card's member isdr.next_block (third->isdr.next_block)"),
    ('a member through a further declarator of the same declaration', '    x += fourth->tx.depth + (fifth != 0);',
     "subprojects/urdos-rt/src/card_use.c:%d names the card's member tx (fourth->tx.depth)"),
    ('a member through a parameter of another name in a function of its own', '    x += mine->proactive.pending;',
     "subprojects/urdos-rt/src/card_use.c:%d names the card's member proactive.pending (mine->proactive.pending)",
     '/*PLANT_MINE*/'),
    ('a member through a field of a struct of the file', '    x += ((struct hold *)0)->held->powered;',
     "subprojects/urdos-rt/src/card_use.c:%d names the card's member powered (held->powered)"),
    ('card-> where the function declares no card', '    x += card->powered;',
     "subprojects/urdos-rt/src/card_use.c:%d names the card's member powered (card->powered)", '/*PLANT_MINE*/'),
    ('a member through a pointer a for declares', '    x += it->powered;',
     "subprojects/urdos-rt/src/card_use.c:%d names the card's member powered (it->powered)"),
    ('a member through a global of the file', '    x += kept->ipae.state;',
     "subprojects/urdos-rt/src/card_use.c:%d names the card's member ipae (kept->ipae.state)"),
]


def card_members():
    """Check 6: the tool's list against this transcription, the file naming every listed member passing,
    each plant of CARD_PLANTS failing with its file, line and member."""
    failures = 0
    spec = importlib.util.spec_from_file_location('applet_rt_seam', SEAM)
    seam = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(seam)
    theirs = sorted(m for m, whole in seam.CARD_MEMBERS.items() if whole is True) + \
        sorted('%s.%s' % (m, sub) for m, subs in seam.CARD_MEMBERS.items() if subs is not True for sub in subs)
    ours = sorted(LISTED_FIRST) + sorted('%s.%s' % row for row in LISTED_SECOND)
    if theirs != ours:
        print('FAILED: the tool\'s list of members differs from the transcription here:\n  tool %s\n  here %s'
              % (theirs, ours))
        failures += 1
    else:
        print('found: the tool\'s list of members is the transcription here, row by row (%d rows)' % len(ours))
    with tempfile.TemporaryDirectory() as root:
        write_tree(root, OUTSIDE)
        for name, text in RUNTIME_TREE.items():
            os.makedirs(os.path.dirname(os.path.join(root, name)), exist_ok=True)
            with open(os.path.join(root, name), 'w', encoding='utf-8') as f:
                f.write(text)
        use = os.path.join(root, 'subprojects/urdos-rt/src/card_use.c')
        with open(use, 'w', encoding='utf-8') as f:
            f.write(CARD_USE)
        rc, out = run(root)
        listed = ', '.join(sorted(LISTED_FIRST + tuple('%s.%s' % row for row in LISTED_SECOND)))
        if rc != 0 or '0 failures' not in out or 'names %d members of struct urdos_card: %s' % (
                len(LISTED_FIRST) + len(LISTED_SECOND), listed) not in out:
            print('FAILED: a runtime file naming every member of the list (and others in a comment and a string) does '
                  'not pass, or does not list them:\n' + out)
            failures += 1
        else:
            print('found: a runtime file naming every listed member passes, a comment and a string naming others '
                  'aside, and the members are listed')
        for what, text, word, *slot in CARD_PLANTS:
            slot = slot[0] if slot else '/*PLANT*/'
            line = CARD_USE.split('\n').index(slot) + 1
            with open(use, 'w', encoding='utf-8') as f:
                f.write(CARD_USE.replace(slot, text))
            rc, out = run(root)
            if rc == 0 or word % line not in out or '1 failures' not in out:
                print('FAILED: %s was not found alone at line %d (exit %d):\n%s' % (what, line, rc, out))
                failures += 1
            else:
                print('found: %s' % what)
    return failures


def main():
    failures = 0
    total = 2 + len(RUNTIME_PLANTS) + 1
    # A tree with no runtime: the table is not held to a use there, but still to UrdOS's headers.
    with tempfile.TemporaryDirectory() as root:
        write_tree(root, OUTSIDE)
        rc, out = run(root)
        if rc != 0 or 'no runtime in this tree' not in out:
            print('FAILED: a tree without the runtime does not pass:\n' + out)
            failures += 1
        else:
            print('found: a tree without the runtime passes, the rows not held to its use')
        with open(os.path.join(root, 'core/include/urdos/applet_rt.h'), 'w', encoding='utf-8') as f:
            f.write(HEADER.replace('X(thing, plain_known)', 'X(thing, plain_known) X(thing, urdos_thing_gone)'))
        rc, out = run(root)
        if rc == 0 or 'urdos_thing_gone, which no header of UrdOS declares' not in out:
            print('FAILED: a row no header declares passes in a tree without the runtime (exit %d):\n%s' % (rc, out))
            failures += 1
        else:
            print('found: a row no header declares, in a tree without the runtime')
    failures += runtime_cases()
    failures += card_members()
    total += 2 + len(CARD_PLANTS)
    print('applet runtime seam planted: %d of %d plants found, %d failures' % (total - failures, total, failures))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
