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

"""UrdOS tests: tools/stack_depth.py's items with chained hops (part P1: the deepest
chain of the Pico 2 includes an applet's turn, which crosses the command table, the
interpreter's native pointer and the native table, and a native's one nested invocation).

A call graph of eight functions stands in for the .ci files; the figures each item must give are worked out by hand in the
comments. The old item forms (a function alone, A>D+H) keep their meaning.
"""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
import stack_depth as sd  # noqa: E402

FAILED: list[str] = []
CHECKS = [0]


def check(ok: bool, what: str) -> None:
    CHECKS[0] += 1
    if not ok:
        FAILED.append(what)


def graph() -> dict[str, tuple[int, list[str]]]:
    # main 10 -> disp 20 -> (pointer); cmd_a 30 -> run 40 -> nat 50 -> (pointer); cmd_b 5, a leaf;
    # native_w 5 -> run, a shallow nested invocation named first; native_x 100 -> ovr 10 -> run (the deep one);
    # native_y 200, a leaf that reaches nothing; loop 500 -> disp, the session loop above the command table (no callee
    # of any pointer); cmd_c 60 -> feed 70 -> (pointer), a command whose reader calls its sink through a pointer, and
    # ev 15 -> run, that sink (a download's on_event: the applet code a PE-Application runs below a second pointer).
    frames = {"main": 10, "disp": 20, "cmd_a": 30, "cmd_b": 5, "run": 40, "nat": 50, "native_w": 5, "native_x": 100, "ovr": 10,
              "native_y": 200, "loop": 500, "cmd_c": 60, "feed": 70, "ev": 15}
    edges = {"main": {"disp"}, "disp": {sd.INDIRECT}, "cmd_a": {"run"}, "run": {"nat"}, "nat": {sd.INDIRECT},
             "native_w": {"run"}, "native_x": {"ovr"}, "ovr": {"run"}, "loop": {"disp"}, "cmd_c": {"feed"}, "feed": {sd.INDIRECT},
             "ev": {"run"}}
    sd.frame.clear()
    sd.kind.clear()
    sd.calls.clear()
    sd.cycles.clear()
    sd.unknown.clear()
    sd._callers.clear()
    sd._ancestors.clear()
    sd._hooks.clear()
    sd._down.clear()
    sd._chains.clear()
    sd.source.clear()
    sd.held_out.clear()
    sd.rom.clear()
    sd.frame.update(frames)
    sd.kind.update({n: "static" for n in frames})
    sd.calls.update({n: set(c) for n, c in edges.items()})
    return sd.depths([])


def item(text: str, depth: dict[str, tuple[int, list[str]]]) -> int | str:
    parts = text.split(">")
    got = sd.chain(sd.resolve(parts[0]), [p.split("+", 1) for p in parts[1:]], depth, text)
    return got if isinstance(got, str) else got[0]


def table_checks() -> None:
    """The table of the targets of calls through a pointer (tools/data/stack_targets.tsv): the same graph, its pointer
    calls given rows. The figures by hand: disp's handlers are cmd_a 120 and cmd_c (60 + 70 + the sink); feed's sink is
    ev (15 + 40 + 50 = 105, its pointer nat a row of the runtime: not followed), so cmd_c is 235 and main 10 + 20 + 235."""
    graph()
    sd.calls["main"].add(sd.INDIRECT)       # a pointer of main's with no function of its type: (none)
    sd.calls["native_y"] = {sd.INDIRECT}   # a pointer call no row names
    sd.calls["loop"].add(sd.INDIRECT)      # a pointer whose row is a pattern
    sd.calls["native_x"].add(sd.INDIRECT)  # a pointer into the boot ROM
    sd.source.update({n: "core/src/rt_x.c" for n in ("native_w", "native_x", "native_y", "ovr")})
    rows = [("disp", ["cmd_a", "cmd_c"], "type: ..."), ("feed", ["ev"], "by hand: the sink"), ("main", ["(none)"], "by hand: NULL"),
            ("nat", ["-"], "by hand: the runtime's"), ("core/src/x.c:gone", ["cmd_a"], "by hand: a name no .ci has"),
            ("loop", ["core/src/rt_*.c:*"], "type: a pattern"), ("native_x", ["(rom)"], "by hand: the ROM")]
    edges, unknown = sd.apply_table(rows, sorted(sd.frame))
    depth = sd.depths([])
    check(edges == 2 + 1 + 4, f"the edges: disp 2, feed 1, loop the four functions of rt_*.c: {edges}")
    check(unknown == ["core/src/x.c:gone"], f"a row by hand that names no function: {unknown}")
    check(sd.INDIRECT not in sd.calls["disp"] and sd.INDIRECT not in sd.calls["main"], "a followed pointer and (none) lose the marker")
    check(sd.INDIRECT in sd.calls["nat"] and "nat" in sd.held_out, "a row of '-' keeps it, held out")
    check(sd.INDIRECT in sd.calls["native_x"] and sd.rom == {"native_x"}, "a row of '(rom)' keeps it, into the boot ROM")
    check(depth["cmd_c"][0] == 60 + 70 + 105, f"cmd_c through feed's pointer into ev: {depth['cmd_c'][0]}")
    check(depth["main"][0] == 10 + 20 + 235, f"main through disp's pointer: {depth['main'][0]}")
    check("  (through a pointer)" not in depth["main"][1] and depth["main"][1][2].startswith("cmd_c"), f"the path: {depth['main'][1]}")
    # loop's pattern names the functions of rt_*.c (by their file, these being externs); native_x reaches run and run
    # reaches nat, none of them loop: the deepest, native_y 200, against native_x 100 + 10 + 40 + 50 = 200: 500 + 20 + 200.
    check(depth["loop"][0] == 500 + 20 + 235, f"loop: its own disp (20 + 235) is deeper than the pattern's 200: {depth['loop'][0]}")
    runtime, library, boot_rom, missing = sd.unfollowed(["main", "loop"])
    check(runtime == ["nat"] and library == [] and boot_rom == ["native_x"] and missing == ["native_y"],
          f"what is left below main and loop: {runtime} {library} {boot_rom} {missing}")
    # A pattern leaves out a function that reaches the caller again: ovr is made to call loop, so it and native_x drop out.
    graph()
    sd.source.update({n: "core/src/rt_x.c" for n in ("native_w", "native_x", "ovr")})
    sd.calls["ovr"].add("loop")
    sd.calls["loop"].add(sd.INDIRECT)
    sd.apply_table([("loop", ["core/src/rt_*.c:*"], "type: a pattern")], sorted(sd.frame))
    check(sd.calls["loop"] == {"disp", "native_w"}, f"the pattern's functions that do not reach loop: {sorted(sd.calls['loop'])}")
    # Two patterns that name each other's file: the first row's call is added, the second leaves out what reaches its
    # caller through that call, so that the two never make a recursion.
    sd.frame.clear()
    sd.calls.clear()
    sd.source.clear()
    sd.frame.update({"x": 10, "y": 20})
    sd.source.update({"x": "core/src/a.c", "y": "core/src/b.c"})
    sd.calls.update({"x": {sd.INDIRECT}, "y": {sd.INDIRECT}})
    sd.apply_table([("x", ["core/src/b.c:*"], "type: a"), ("y", ["core/src/a.c:*"], "type: b")], ["x", "y"])
    check(sd.calls["x"] == {"y"} and sd.calls["y"] == set(), f"two patterns, no recursion: {sd.calls}")


CI = """graph: { title: "x.c"
node: { title: "main" label: "main\\n../../ports/pico2/main.c:1:5\\n100 bytes (static)" }
node: { title: "../../core/src/card.c:dispatch" label: "dispatch\\n../../core/src/card.c:9:13\\n200 bytes (static)" }
node: { title: "cmd_x" label: "cmd_x\\n../../core/src/cmd.c:3:10\\n300 bytes (static)" }
node: { title: "cmd_y" label: "cmd_y\\n../../core/src/cmd.c:7:10\\n50 bytes (static)" }
node: { title: "isr_irq5" label: "isr_irq5\\n../../ports/pico2/main.c:20:6\\n16 bytes (static)" }
edge: { sourcename: "isr_irq5" targetname: "__indirect_call" }
edge: { sourcename: "main" targetname: "../../core/src/card.c:dispatch" }
edge: { sourcename: "../../core/src/card.c:dispatch" targetname: "__indirect_call" }
}
"""


def gate_checks() -> None:
    """main() whole, --gate on a .ci file of five functions: the table's row makes main 100 + 200 + 300 = 600, and the
    interrupt handler isr_irq5 (16) on top 616; without a row the step fails for the call without one (main's or the
    handler's), and past two thirds of the stack (616 * 3 > 923 * 2) for the depth."""
    import contextlib
    import io
    import tempfile

    def run(table: str, stack: int, also: str | None = None) -> tuple[int, str]:
        graph()
        sd.frame.clear()
        sd.calls.clear()
        with tempfile.TemporaryDirectory() as folder:
            pathlib.Path(folder, "x.ci").write_text(CI)
            pathlib.Path(folder, "t.tsv").write_text(table)
            extra = [] if also is None else ["--also", str(pathlib.Path(folder, "a.tsv"))]
            if also is not None:
                pathlib.Path(folder, "a.tsv").write_text(also)
            saved = (sd.linked, sd.stack_of, sd.msplim_check, sd.TABLE)
            sd.linked = lambda elf: {"main", "dispatch", "cmd_x", "cmd_y", "isr_irq5"}
            sd.stack_of = lambda elf: stack
            sd.msplim_check = lambda elf: True
            sd.TABLE = pathlib.Path(folder, "t.tsv")
            out = io.StringIO()
            try:
                with contextlib.redirect_stdout(out):
                    status = sd.main(["--gate"] + extra + ["--elf", "fw.elf", folder, "--", "main"])
            finally:
                sd.linked, sd.stack_of, sd.msplim_check, sd.TABLE = saved
        return status, out.getvalue()

    whole = "core/src/card.c:dispatch\tcmd_x cmd_y\ttype: ...\nisr_irq5\t(none)\tby hand: NULL\n"
    status, text = run(whole, 924)
    check(status == 0 and "the deepest item main: 600 octets, with the deepest handler on top 616" in text,
          f"the gate through the table: {status} {text[-400:]!r}")
    status, text = run("core/src/card.c:dispatch\tcmd_x cmd_y\ttype: ...\n", 924)
    check(status == 1 and "without a row in the table (1): isr_irq5" in text, f"an interrupt handler's call without a row: {status} {text[-300:]!r}")
    status, text = run("isr_irq5\t(none)\tby hand: NULL\n", 924)
    check(status == 1 and "without a row in the table (1): core/src/card.c:dispatch" in text and "STACK GATE FAILED: a call" in text,
          f"a call through a pointer without a row fails the gate: {status} {text[-300:]!r}")
    status, text = run(whole, 923)
    check(status == 1 and "more than two thirds" in text, f"616 is more than two thirds of 923: {status}")
    status, text = run(whole.replace("cmd_x cmd_y\ttype: ...", "cmd_x core/src/cmd.c:nothere\tby hand: a name"), 924)
    check(status == 1 and "core/src/cmd.c:nothere" in text, f"a row by hand that names no function fails the gate: {status} {text[-300:]!r}")
    # --also adds a second table's rows to the first (the power bench's build): the handler's row from it.
    status, text = run("core/src/card.c:dispatch\tcmd_x cmd_y\ttype: ...\n", 924, "isr_irq5\t(none)\tby hand: NULL\n")
    check(status == 0 and "with the deepest handler on top 616" in text, f"--also: the second table's row is followed: {status} {text[-300:]!r}")
    status, text = run("core/src/card.c:dispatch\tcmd_x cmd_y\ttype: ...\n", 924, "isr_irq5\tcore/src/x.c:nothere\tby hand: a name\n")
    check(status == 1 and "core/src/x.c:nothere" in text, f"--also: a row by hand of it that names no function fails the gate: {status}")


def main() -> int:
    depth = graph()
    # A function alone: its own chain, no pointer followed.
    check(depth["main"][0] == 30, "main alone: 10 + 20")
    check(depth["cmd_a"][0] == 120, "cmd_a alone: 30 + 40 + 50")
    # One hop as before: main down to disp (30), then the deepest of the functions the pattern names that do not reach disp
    # again: native_x 100 + 10 + 40 + 50 = 200 and native_y 200, so 230.
    check(item("main>disp+*", depth) == 230, "one hop, a pattern: 30 + 200")
    check(item("main>disp+cmd_a", depth) == 150, "one hop, a name: 30 + 120")
    # Two hops: main..disp 30, cmd_a..nat 120, the deepest native 200: 350.
    check(item("main>disp+cmd_a>nat+native_*", depth) == 350, "two hops: 30 + 120 + 200")
    # The last hook a pattern: loop (500 + 20) reaches disp, a D the chain went down through, and is left out; native_x,
    # native_w, ovr and run reach nat; the deepest left is native_y: 350, not 30 + 120 + 520.
    check(item("main>disp+cmd_a>nat+*", depth) == 350, "the session loop is no native")
    # The first hook a pattern: of the functions that reach nat and not disp (cmd_a 120, native_w 95, native_x 200,
    # ovr 100, run 90, nat 50), the deepest chain is native_x's: 30 + 200 + 200 = 430.
    check(item("main>disp+*>nat+native_y", depth) == 430, "a pattern before the last: the deepest that reaches the next D")
    # Three hops, the nested invocation: of native_*, native_w (5 + 40 + 50 = 95) and native_x (100 + 10 + 40 + 50 = 200)
    # reach nat again, and the deeper is taken, then native_y 200 on top: 30 + 120 + 200 + 200 = 550 (with native_w 445).
    check(item("main>disp+cmd_a>nat+native_*>nat+native_y", depth) == 550, "three hops: the hook before the last that reaches the next D")
    check(item("main>disp+cmd_a>nat+native_x>nat+native_y", depth) == 550, "three hops, the hooks named")
    # The applet code below a second pointer. Without the join the first hook takes ev on its own
    # (15 + 40 + 50 = 105), and native_x (200) is deeper, so the item stays 430 and the 130 octets of
    # cmd_c and feed above ev's pointer are not counted; with it: 30 + (60 + 70) + 105 + 200 = 465.
    check(item("main>disp+*>nat+native_y", depth) == 430, "without the join: cmd_c and feed above the sink's pointer are not counted")
    check(item("main>disp+*>feed+ev>nat+native_y", depth) == 465, "the join through the reader's pointer: 30 + 130 + 105 + 200")
    check(item("main>disp+cmd_c>feed+ev>nat+native_*>nat+native_y", depth) == 30 + 130 + 105 + 200 + 200,
          "the join with the native's nested invocation: 30 + 130 + 105 + 200 + 200")
    # Refusals: a D the chain does not reach, a hook before the last that reaches no next D, a pattern that names nothing.
    got = item("main>disp+cmd_b>nat+native_y", depth)
    check(isinstance(got, str) and "cmd_b names reaches nat" in got, f"cmd_b does not reach nat: {got!r}")
    got = item("main>disp+cmd_a>nat+native_y>nat+native_x", depth)
    check(isinstance(got, str) and "reaches nat" in got, f"native_y reaches no nat: {got!r}")
    got = item("main>disp+zz_*", depth)
    check(isinstance(got, str) and "no linked function matches" in got, f"a pattern that names nothing: {got!r}")
    # The deepest chain's path names each pointer it went through.
    path = sd.chain("main", [["disp", "cmd_a"], ["nat", "native_x"], ["nat", "native_y"]], depth, "x")
    check(not isinstance(path, str) and path[1].count("  (through the pointer)") == 3, "the path names the three pointers")
    table_checks()
    gate_checks()
    for f in FAILED:
        print(f"FAILED {f}")
    print(f"stack depth items: {CHECKS[0] - len(FAILED)} of {CHECKS[0]} checks held")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
