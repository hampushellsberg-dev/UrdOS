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

"""UrdOS tests: tools/stack_targets.py's reading of GCC's -fdump-tree-optimized-lineno, the forms a call through a pointer
takes in it, and the rows it makes of them.

A dump of one unit written as GCC 14 prints it stands in for the build: each function below holds one form of the pointer,
and the type each call must be given is the one its declaration says.
"""
from __future__ import annotations

import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
import stack_targets as st  # noqa: E402

FAILED: list[str] = []
CHECKS = [0]


def check(ok: bool, what: str) -> None:
    CHECKS[0] += 1
    if not ok:
        FAILED.append(what)


L = "[../../core/src/x.c:{}:3]"
DUMP = "\n".join([
    ";; Function temp (temp, funcdef_no=1, decl_uid=1, cgraph_uid=1, symbol_order=1)",
    "",
    "int temp (struct urdos_card * card)",
    "{",
    "  _Bool (*<T1a2>) (void *, uint8_t *, size_t) _5;",
    "  int _7;",
    "",
    f"  {L.format(10)} _5 = card_2(D)->draw;",
    f"  {L.format(11)} _7 = _5 (0B, 0B, 0);",
    f"  {L.format(12)} _8 = urdos_direct (card_2(D));",
    "}",
    "",
    ";; Function local (local, funcdef_no=2, decl_uid=2, cgraph_uid=2, symbol_order=2)",
    "",
    "urdos_sw local (struct urdos_card * card, size_t len)",
    "{",
    "  urdos_sw (*<T13c9>) (struct urdos_card *, size_t, struct urdos_der_out *) function;",
    "",
    f"  {L.format(20)} function_22 = urdos_isdr_function (3);",
    f"  {L.format(21)} _2 = function_22 (card_26(D), len_25(D), &out);",
    "}",
    "",
    ";; Function member (member, funcdef_no=3, decl_uid=3, cgraph_uid=3, symbol_order=3)",
    "",
    "_Bool member (void)",
    "{",
    "  _Bool (*<T39a>) (void *, uint32_t, uint8_t *, size_t) source$read;",
    "",
    f"  {L.format(30)} _195 = source$read_194 (ctx_3(D), 0, &buf, 4);",
    "}",
    "",
    ";; Function each (each, funcdef_no=4, decl_uid=4, cgraph_uid=4, symbol_order=4)",
    "",
    "_Bool each (const struct urdos_platform * p, _Bool (*entry_seen) (void *, uint16_t, uint16_t) each, void * ctx)",
    "{",
    f"  {L.format(40)} _9 = each_12(D) (ctx_13(D), 1, 2);",
    f"  {L.format(41)} # out_235 = PHI <_out_null(2), each_12(D)(3)>",
    f"  {L.format(42)} out_235 (ctx_13(D), 3, 4);",
    "}",
    "",
    ";; Function phi (phi, funcdef_no=5, decl_uid=5, cgraph_uid=5, symbol_order=5)",
    "",
    "int phi (void (*out_fct_type) (char, void *, size_t, size_t) out, char * buffer)",
    "{",
    f"  {L.format(50)} out_235 (32, buffer_4(D), 0, 1);",
    "}",
    "",
    ";; Function active.isra (active.isra.0, funcdef_no=7, decl_uid=7, cgraph_uid=7, symbol_order=7)",
    "",
    "_Bool active.isra (const struct urdos_card * card, _Bool (*<T1460>) (const struct urdos_card *) ISRA.524)",
    "{",
    f"  {L.format(60)} _3 = ISRA.524_8(D) (card_2(D)); [tail call]",
    "}",
    "",
    ";; Function sink (sink, funcdef_no=6, decl_uid=6, cgraph_uid=6, symbol_order=6)",
    "",
    "_Bool sink (void * ctx, uint16_t a, uint16_t b)",
    "{",
    "  return 1;",
    "}",
    "",
])


def parse_checks() -> None:
    calls: dict = {}
    types: dict[str, str] = {}
    import collections
    calls = collections.defaultdict(list)
    st.unit_calls(DUMP, {"local": "core/src/x.c:local"}, calls, types)
    check(calls["temp"] == [("core/src/x.c:11", "bool(*)(void*,uint8_t*,size_t)")], f"an SSA temporary (_5): {calls['temp']}")
    check(calls["core/src/x.c:local"] == [("core/src/x.c:21", "urdos_sw(*)(urdos_card*,size_t,urdos_der_out*)")],
          f"a named local (function_22), under its title: {calls['core/src/x.c:local']}")
    check(calls["member"] == [("core/src/x.c:30", "bool(*)(void*,uint32_t,uint8_t*,size_t)")],
          f"a member split out of a structure (source$read_194): {calls['member']}")
    check(calls["each"] == [("core/src/x.c:40", "bool(*)(void*,uint16_t,uint16_t)")],
          f"a parameter of a typedef's type at its entry; the PHI line is no call: {calls['each']}")
    check(calls["phi"] == [("core/src/x.c:50", "void(*)(char,void*,size_t,size_t)")], f"a parameter past a PHI (out_235): {calls['phi']}")
    check(calls["active.isra.0"] == [("core/src/x.c:60", "bool(*)(const urdos_card*)")],
          f"a member IPA-SRA passed as a parameter (ISRA.524_8(D)): {calls['active.isra.0']}")
    check("urdos_direct" not in str(dict(calls)) and "sink" not in calls, "a direct call is not a call through a pointer")
    check(types.get("sink") == "bool(*)(void*,uint16_t,uint16_t)", f"a function's type: {types.get('sink')}")
    check(types.get("each") == "bool(*)(const urdos_platform*,bool(*)(void*,uint16_t,uint16_t),void*)",
          f"a typedef'd pointer parameter in a function's type: {types.get('each')}")
    check(st.normal("_Bool (*entry_seen) (void *, uint16_t, uint16_t)") == st.normal("_Bool (*<T3>) (void *, uint16_t, uint16_t)"),
          "a typedef's name and a type tag give one type")


def generate_checks() -> None:
    """generate() with analyse() standing in: a caller's targets are the taken functions of its pointer's type, a type
    of the runtime's alone makes '-', a type without a taken function '(none)', and a row by hand stays."""
    saved = (st.dump, st.analyse, st.TABLE)
    with tempfile.TemporaryDirectory() as folder:
        table = pathlib.Path(folder, "t.tsv")
        table.write_text("# head\nkept\tcore/src/a.c:f\tby hand: narrowed\nold\tcore/src/a.c:f\ttype: gone\n")
        calls = {"one": [("core/src/b.c:3", "int(*)(void*)")], "kept": [("core/src/b.c:4", "int(*)(void*)")],
                 "rt": [("core/src/b.c:5", "bool(*)(urdos_card*,uint8_t)")],
                 "mixed": [("core/src/b.c:6", "bool(*)(urdos_card*,uint8_t)"), ("core/src/b.c:7", "int(*)(void*)")],
                 "null": [("core/src/b.c:8", "int(*)(int)")]}
        types = {"core/src/a.c:f": "int(*)(void*)", "core/src/a.c:g": "int(*)(void*)", "h": "int(*)(int)"}
        st.dump = lambda build, out: None
        st.analyse = lambda out: (calls, types, {"core/src/a.c:f", "core/src/a.c:g"}, set())
        st.TABLE = table
        try:
            import contextlib
            import io
            with contextlib.redirect_stdout(io.StringIO()):
                st.generate([pathlib.Path(folder), pathlib.Path(folder)])
            listed = [line.split("\t") for line in table.read_text().splitlines() if not line.startswith("#")]
            rows = {row[0]: row for row in listed}
            head = table.read_text().splitlines()[0]
        finally:
            st.dump, st.analyse, st.TABLE = saved
    check(head == "# head", "the table's head stays")
    check(rows["one"][1] == "core/src/a.c:f core/src/a.c:g" and rows["one"][2] == "type: int(*)(void*) at core/src/b.c:3",
          f"the taken functions of the type: {rows['one']}")
    check([row[1:] for row in listed if row[0] == "kept"] == [["core/src/a.c:f", "by hand: narrowed"]],
          f"a row by hand stays, the one row of its caller: {[row for row in listed if row[0] == 'kept']}")
    check("old" not in rows, "a generated row no call has any more goes")
    check(rows["rt"][1] == "-" and "the applet runtime's urdos_tk_applets.selectable" in rows["rt"][2], f"a runtime type alone: {rows['rt']}")
    check(rows["mixed"][1] == "core/src/a.c:f core/src/a.c:g" and "the chained items'" in rows["mixed"][2],
          f"a runtime type beside the core's: the core's named, the runtime's in the note: {rows['mixed']}")
    check(rows["null"][1] == "(none)", f"a type whose functions none takes: {rows['null']}")


def main() -> int:
    parse_checks()
    generate_checks()
    for f in FAILED:
        print(f"FAILED {f}")
    print(f"stack targets: {CHECKS[0] - len(FAILED)} of {CHECKS[0]} checks held")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
