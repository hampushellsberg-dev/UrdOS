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

"""UrdOS: which parts the toolchain has, read from its folders alone; toolchain/meson.build runs it
at setup, so a package joins the build by its folder.

Usage: toolchain_scan.py TOOLCHAIN_DIR [--work FOLDER]
       toolchain_scan.py --self-test
Prints one finding per line, fields split by one TAB, paths relative to TOOLCHAIN_DIR:
  pkg   ID SYM          a package folder ID/ (any folder but tests/ whose name is an id: letters and digits, at most
                        one '-' inside); SYM is the id in upper case with '-' as '_' (URT_HAS_<SYM>)
  src   ID PATH         a C source of the package, compiled into the toolchain's library
  obj   ID PATH         an object of the package (a package kept as objects), put into that library as it is
  prog  ID NAME PATH    a program: the file main_NAME.c (or main_NAME.o) anywhere in the package's folder; NAME is
                        letters, digits and '_'; the program is named NAME and links the toolchain's library
  test  DIR NAME PATH   a test program: DIR is tests/ID or tests/ID-unit, the file test_NAME.c in it
  tsup  DIR PATH        another C source of such a test folder, linked into each of its test programs
A file main_*.c or test_*.c whose NAME breaks the rule is a line "bad PATH reason" and the setup stops on it.
Folders and files come in octet order of their names, so the output is the same on every run over the same tree.
With --work, FOLDER/DIR.NAME is made for each test (its working folder). Nothing else of the tree is read or written.
"""
import os
import re
import sys
import tempfile

ID = re.compile(r"^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)?$")
TEST_DIR = re.compile(r"^([A-Za-z0-9]+(?:-[A-Za-z0-9]+)?)(-unit)?$")
NAME = re.compile(r"^[A-Za-z0-9_]+$")
TESTS = "tests"


def sym(pid):
    return pid.upper().replace("-", "_")


def files_under(top):
    out = []
    for d, dirs, files in os.walk(top):
        dirs[:] = sorted(dirs)
        out += [os.path.join(d, f) for f in sorted(files)]
    return out


def scan(root):
    rel = lambda p: os.path.relpath(p, root).replace(os.sep, "/")
    lines = []
    if not os.path.isdir(root):
        return lines
    for pid in sorted(os.listdir(root)):
        top = os.path.join(root, pid)
        if pid == TESTS or not (os.path.isdir(top) and ID.match(pid)):
            continue
        lines.append("pkg\t%s\t%s" % (pid, sym(pid)))
        for p in files_under(top):
            base = os.path.basename(p)
            if not base.endswith((".c", ".o")):
                continue
            if base.startswith("main_"):
                name = base[len("main_"):-2]
                if NAME.match(name):
                    lines.append("prog\t%s\t%s\t%s" % (pid, name, rel(p)))
                else:
                    lines.append("bad\t%s\ta program's name is letters, digits and '_'" % rel(p))
            else:
                lines.append("%s\t%s\t%s" % ("src" if base.endswith(".c") else "obj", pid, rel(p)))
    tests = os.path.join(root, TESTS)
    if os.path.isdir(tests):
        for d in sorted(os.listdir(tests)):
            top = os.path.join(tests, d)
            if not (os.path.isdir(top) and TEST_DIR.match(d)):
                continue
            for f in sorted(os.listdir(top)):
                p = os.path.join(top, f)
                if not (os.path.isfile(p) and f.endswith(".c")):
                    continue
                if f.startswith("test_"):
                    name = f[len("test_"):-len(".c")]
                    if NAME.match(name):
                        lines.append("test\t%s\t%s\t%s" % (d, name, rel(p)))
                    else:
                        lines.append("bad\t%s\ta test's name is letters, digits and '_'" % rel(p))
                else:
                    lines.append("tsup\t%s\t%s" % (d, rel(p)))
    return lines


def self_test():
    fails = []

    def case(name, cond):
        print("  %-70s %s" % (name, "ok" if cond else "FAIL"))
        if not cond:
            fails.append(name)

    with tempfile.TemporaryDirectory() as t:
        for rel in ("meson.build", "D10-B/tok.c", "D10-B/tok.h", "D10-B/sub/more.c", "D10-B/main_tokens.c",
                    "D10-E/conv.o", "D10-E/main_conv.o", "D10-E/main_bad-name.c", "tests/D10-B/test_rule.c",
                    "tests/D10-B/util.c", "tests/D10-B/data.tsv", "tests/D10-B-unit/test_one.c", "tests/x_y/test_n.c",
                    "odd_name/a.c", "tests/D10-B/test_a-b.c"):
            p = os.path.join(t, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w").close()
        got = scan(t)
        case("packages are the folders named as ids; tests/ and other names are not",
             [x for x in got if x.startswith("pkg")] == ["pkg\tD10-B\tD10_B", "pkg\tD10-E\tD10_E"])
        case("every .c of a package is a source, in sub-folders too; a header is not",
             [x for x in got if x.startswith("src")] == ["src\tD10-B\tD10-B/tok.c", "src\tD10-B\tD10-B/sub/more.c"])
        case("main_NAME.c and main_NAME.o are programs, a kept .o is an object",
             "prog\tD10-B\ttokens\tD10-B/main_tokens.c" in got and "prog\tD10-E\tconv\tD10-E/main_conv.o" in got
             and "obj\tD10-E\tD10-E/conv.o" in got)
        case("a program or test named against the rule is a bad line",
             "bad\tD10-E/main_bad-name.c\ta program's name is letters, digits and '_'" in got and
             "bad\ttests/D10-B/test_a-b.c\ta test's name is letters, digits and '_'" in got)
        case("tests of a package and of its unit folder, their other sources; other folders and files not",
             [x for x in got if x.startswith(("test", "tsup"))] == [
                 "test\tD10-B\trule\ttests/D10-B/test_rule.c", "tsup\tD10-B\ttests/D10-B/util.c",
                 "test\tD10-B-unit\tone\ttests/D10-B-unit/test_one.c"])
        case("an absent folder gives nothing", scan(os.path.join(t, "none")) == [])
        empty = os.path.join(t, "empty")
        os.makedirs(empty)
        case("a folder without packages gives nothing", scan(empty) == [])
    print("toolchain_scan self-test: %s" % ("FAILED (%d)" % len(fails) if fails else "passed"))
    return 1 if fails else 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if len(argv) not in (2, 4) or (len(argv) == 4 and argv[2] != "--work"):
        print(__doc__, file=sys.stderr)
        return 2
    lines = scan(argv[1])
    if len(argv) == 4:
        for line in lines:
            f = line.split("\t")
            if f[0] == "test":
                os.makedirs(os.path.join(argv[3], "%s.%s" % (f[1], f[2])), exist_ok=True)
    sys.stdout.write("".join(x + "\n" for x in lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
