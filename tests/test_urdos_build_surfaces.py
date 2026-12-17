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

"""UrdOS test: urdos-build's surfaces over its one core
and the ISD-R key sets.

- the library API (tools/urdos_build/api.py): a configuration in, a result out that json.dumps takes, nothing printed;
- the command line with --json and its exit codes (0 done, 1 refused, 2 usage, 3 failed);
- the shell as YggdraSIM's (guides/CLI_AND_PIPING_GUIDE.md): --cmd, --stdin with comments and blank lines, the
  interactive prompt fed by a pipe, USE / SET / UNSET / SHOW / SAVE, a batch that stops at its first failure;
- the GUI's backend over HTTP on 127.0.0.1 without a browser: the token, the Host check, the body rules, open, save,
  check, build (the board file of a Pico 2 build made in memory, never written), inspect;
- [[isd_r.keys]]: refused without --isdr-keys-card-pending, with the reason; with it, the key lines go through
  urdos-mkimage, which checks them and says it stored none; a malformed line and one without --flash refused.
No board file, no .uf2, .bin or .hex is written; nothing talks to a board.

Usage: test_urdos_build_surfaces.py <urdos-mkimage> <urdos-host> <scratch>   (77 without the SGP.26 certificates)
"""
from __future__ import annotations

import contextlib
import copy
import http.client
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
TREE = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(TREE / "tools"))

import test_urdos_build as base  # noqa: E402
from test_urdos_build import AES, check  # noqa: E402
from urdos_build import api, form, gui, tomlw  # noqa: E402
from urdos_build import plan as planmod  # noqa: E402

TOOL = [sys.executable, str(TREE / "tools/urdos_build.py")]


def run(args: list[str], stdin: str | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(TOOL + args, input=stdin, capture_output=True, text=True, timeout=timeout)


def json_lines(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            out.append({"unparsed": line})
    return out


def workstation(fx: base.Fixture) -> dict:
    config = copy.deepcopy(fx.config)
    config["board"]["target"] = "workstation"
    del config["os"]["boot_elf"]
    return config


ISDR_KEYS = [
    {"key_version": "01", "key_identifier": "01", "counter": "0000000001", "components": [{"type": "88", "data": AES}]},
    {"key_version": "01", "key_identifier": "02", "components": [{"type": "88", "data": AES, "mac_length": 8}]},
    {"key_version": "30", "key_identifier": "01", "key_access": "01", "components": [{"type": "88", "data": AES}]},
    {"key_version": "30", "key_identifier": "02", "key_access": "01", "components": [{"type": "88", "data": AES}]},
    {"key_version": "30", "key_identifier": "03", "key_access": "01", "components": [{"type": "88", "data": AES}]},
    {"key_version": "40", "key_identifier": "01", "components": [{"type": "85", "data": "11" * 16}]},
]


def test_toml_writer(fx: base.Fixture) -> None:
    for what, data in (("the filled example", fx.config), ("the example", tomllib.loads(api.example())),
                       ("ISD-R keys and a RAT", base.set_at(fx.config, "isd_r.keys", ISDR_KEYS)),
                       ("text that needs escapes", {"a": {"b": "q\"uote\\back\nline\ttab\x01", "c d": [1, 2], "e": []}})):
        again = tomllib.loads(tomlw.dumps(data))
        check(again == data, f"tools/urdos_build/tomlw.py writes what tomllib reads back the same: {what}")


def test_api(fx: base.Fixture) -> None:
    text = fx.write("api.toml", workstation(fx))
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        by_path = api.check(text)
        by_text = api.check(text.read_text(), base=fx.dir)
        by_dict = api.check(workstation(fx), base=fx.dir)
        bad = api.check(base.set_at(workstation(fx), "isd_r.fault_limit", 70000), base=fx.dir)
        not_toml = api.check("format = = 1", base=fx.dir)
        dry = api.build(text, fx.dir / "api-dry", mkimage=fx.mkimage, dry_run=True)
        made = api.build(text, fx.dir / "api-out", mkimage=fx.mkimage)
        seen = api.inspect(fx.dir / "api-out/os-image.urdos")
        nothing = api.inspect(fx.dir / "api.toml")
        no_tool = api.build(text, fx.dir / "api-none", mkimage=fx.dir / "no-such-mkimage")
        order = api.order("terminate", key=fx.dir / "os-operational.pem", running=fx.dir / "api-out/os-image.urdos",
                          out=fx.dir / "api-terminate.order", rollback=1)
        no_eid = api.order("terminate", key=fx.dir / "os-operational.pem", running=fx.dir / "api-out/os-image.urdos",
                           out=fx.dir / "api-terminate-2.order", rollback=1)
        made_end = api.order("terminate", key=fx.dir / "os-operational.pem", running=fx.dir / "api-out/os-image.urdos",
                             out=fx.dir / "api-terminate-3.order", rollback=1, eid="89049032858200000100000000000147", installs=1)
        made_turn = api.order("rotate", key=fx.dir / "os-root.pem", key_index=1, running=fx.dir / "api-out/os-image.urdos",
                              out=fx.dir / "api-rotate.order", rollback=1, eid="89049032858200000100000000000147", installs=1,
                              rotation=1, new_key=fx.dir / "os-operational.pem")
        no_new = api.order("rotate", key=fx.dir / "os-root.pem", key_index=1, running=fx.dir / "api-out/os-image.urdos",
                           out=fx.dir / "api-rotate-2.order", rollback=1, eid="89049032858200000100000000000147", installs=1, rotation=2)
        bad_kind = api.order("explode", key=fx.dir / "os-operational.pem", running=fx.dir / "api-out/os-image.urdos",
                             out=fx.dir / "api-x.order", rollback=1)
    check(stdout.getvalue() == "" and stderr.getvalue() == "", "the core prints nothing",
          stdout.getvalue()[:200] + stderr.getvalue()[:200])
    for name, r in (("path", by_path), ("text", by_text), ("dict", by_dict)):
        check(r["ok"] and r["exit"] == api.EXIT_OK and r["target"] == "workstation", f"api.check takes a configuration as a {name}", str(r)[:300])
    check(not bad["ok"] and bad["exit"] == api.EXIT_REFUSED and bad["refusals"][0]["where"] == "isd_r.fault_limit"
          and set(bad["refusals"][0]) == {"where", "what", "clause", "kind"}, "api.check answers a refusal as a result", str(bad)[:300])
    check(not_toml["exit"] == api.EXIT_REFUSED and not_toml["refusals"][0]["clause"] == "TOML v1.0.0", "text that is no TOML is a refusal")
    check(dry["ok"] and dry["dry_run"] and not (fx.dir / "api-dry").exists(), "api.build dry_run writes nothing", str(dry)[:300])
    check(made["ok"] and set(made["files"]) >= {"store", "image", "manifest"} and made["board"] is None, "api.build of the workstation",
          str(made)[:400])
    check(seen["ok"] and seen["kind"] == "image or order" and any("OS version" in x for x in seen["lines"]), "api.inspect of an image")
    check(nothing["exit"] == api.EXIT_REFUSED, "api.inspect of a TOML file is refused")
    check(no_tool["exit"] == api.EXIT_FAILED and "urdos-mkimage" in no_tool["error"], "api.build without urdos-mkimage fails (3)")
    check(order["exit"] == api.EXIT_USAGE and no_eid["exit"] == api.EXIT_USAGE and "eid and installs" in order["error"],
          "api.order terminate without the EID and the installation is a usage error")
    check(made_end["ok"] and any("terminate order" in x for x in made_end["lines"]), "api.order terminate", str(made_end)[:300])
    check(made_turn["ok"] and any("key rotation order" in x for x in made_turn["lines"]), "api.order rotate", str(made_turn)[:300])
    check(no_new["exit"] == api.EXIT_USAGE and "rotation and new_key" in no_new["error"], "api.order rotate without the new key is a usage error")
    check(bad_kind["exit"] == api.EXIT_USAGE, "api.order of no kind is a usage error")
    for r in (by_path, bad, not_toml, dry, made, seen, nothing, no_tool, order, bad_kind, no_eid, made_end, made_turn, no_new):
        json.dumps(r)
    check(True, "every result json.dumps takes")


def test_command_line(fx: base.Fixture) -> None:
    cfg = fx.write("cli2.toml", workstation(fx))
    done = run(["--json", "check", str(cfg)])
    r = json_lines(done.stdout)
    check(done.returncode == 0 and len(r) == 1 and r[0].get("command") == "check" and r[0].get("ok") is True,
          "--json check: one JSON object, exit 0", done.stdout[-300:] + done.stderr[-300:])
    bad = fx.write("cli2-bad.toml", base.set_at(workstation(fx), "os.rollback", -1))
    done = run(["--json", "check", str(bad)])
    r = json_lines(done.stdout)
    check(done.returncode == 1 and r and r[0].get("exit") == 1 and r[0]["refusals"], "--json check of a refused value: exit 1")
    done = run(["explode"])
    check(done.returncode == 2, "an unknown command: exit 2", done.stderr[-200:])
    done = run(["--json", "build", str(cfg)])
    check(done.returncode == 2 and json_lines(done.stdout)[0].get("exit") == 2, "build without --out: exit 2", done.stdout[-200:])
    done = run(["--json", "build", str(cfg), "--out", str(fx.dir / "cli2-x"), "--mkimage", str(fx.dir / "none")])
    check(done.returncode == 3 and json_lines(done.stdout)[0].get("exit") == 3, "build without urdos-mkimage: exit 3", done.stdout[-200:])
    done = run(["--json", "build", str(cfg), "--out", str(fx.dir / "cli2-out"), "--mkimage", str(fx.mkimage)])
    r = json_lines(done.stdout)
    check(done.returncode == 0 and r[0].get("ok") and pathlib.Path(r[0]["files"]["store"]).is_file(), "--json build: exit 0, the files named",
          done.stdout[-300:] + done.stderr[-300:])
    done = run(["--help"])
    check(done.returncode == 0 and "--stdin" in done.stdout, "--help names the shell's modes")


def test_shell(fx: base.Fixture) -> None:
    cfg = fx.write("shell.toml", workstation(fx))
    done = run(["--json", "--cmd", f"USE {cfg}; SET isd_r.fault_limit 70000; CHECK; SHOW os.version; EXIT"])
    r = json_lines(done.stdout)
    check(done.returncode == 1 and [x.get("command") for x in r] == ["use", "set", "check"] and r[2]["refusals"][0]["where"] == "isd_r.fault_limit",
          "--cmd runs in order and stops at the first failure with its code", done.stdout[-500:])
    saved = fx.dir / "shell-saved.toml"
    done = run(["--json", "--cmd", f"USE {cfg}; SET os.rollback 3; SET isd_a.keys.0.key_access \"02\"; UNSET isd_r.eim_inject_port; SAVE {saved}; SHOW os.rollback; EXIT"])
    r = json_lines(done.stdout)
    want = base.set_at(base.set_at(workstation(fx), "os.rollback", 3), "isd_a.keys.0.key_access", "02")
    del want["isd_r"]["eim_inject_port"]
    check(done.returncode == 0 and saved.is_file() and tomllib.loads(saved.read_text()) == want and r[-1].get("value") == 3,
          "SET, UNSET, SAVE and SHOW: the saved file reads as the edited configuration", done.stdout[-500:])
    script = f"""# a comment, then a blank line

USE {cfg}
CHECK
BUILD --out {fx.dir / 'shell-dry'} --dry-run --mkimage {fx.mkimage}
EXIT
INSPECT never-reached
"""
    done = run(["--json", "--stdin"], stdin=script)
    r = json_lines(done.stdout)
    check(done.returncode == 0 and [x.get("command") for x in r] == ["use", "check", "build"] and r[2].get("dry_run") is True
          and not (fx.dir / "shell-dry").exists(), "--stdin skips comments and blank lines, ends at EXIT; a dry run writes nothing",
          done.stdout[-500:])
    done = run([], stdin=f"HELP\nJSON ON\nNEW {fx.dir / 'shell-new.toml'}\nCHECK\nSHOW format\nEXIT\n")
    r = [x for x in json_lines(done.stdout) if "command" in x]
    check(done.returncode == 0 and "USE <config.toml>" in done.stdout and any(x["command"] == "check" and x["exit"] == 1 for x in r)
          and r[-1].get("value") == 1, "the interactive shell from a pipe: a refusal does not end it, EXIT does", done.stdout[-500:])
    check(not (fx.dir / "shell-new.toml").exists(), "NEW writes nothing until SAVE")
    done = run(["--cmd", "CHECK", "check", str(cfg)])
    check(done.returncode == 2, "--cmd with a command beside it: exit 2")
    done = run(["--json", "--cmd", "SET a 1"])
    check(done.returncode == 2 and "USE or NEW" in json_lines(done.stdout)[0].get("error", ""), "SET before USE: exit 2 with the reason")
    done = run(["--json", "--cmd", f"USE {cfg}; SHOW no.such.key"])
    check(done.returncode == 2, "SHOW of a key not there: exit 2")


SHAPES = (("os", "5"), ("os.keys", "1"), ("isd_a.keys", "7"), ("isd_a.keys.0", "\"x\""), ("isd_a.keys.0.components", "{ a = 1 }"),
          ("isd_r.rat", "\"x\""), ("isd_r.rat.0", "3"), ("isd_r.rat.0.operators", "[1, 2]"), ("board", "1"), ("board.target", "1.5"),
          ("os.rollback", "1979-05-27"), ("os.version", "[1, 0, 0]"), ("identity", "[]"), ("identity.ci", "\"x\""), ("identity.nist", "2"),
          ("profile", "true"), ("store", "\"x\""), ("store.seed_file", "7"), ("isd_r.eim_tls_crls", "\"x\""), ("os.keys.boot_keys", "\"x\""),
          ("format", "[1]"))


def test_shapes(fx: base.Fixture) -> None:
    """A value of the wrong shape, set by the shell or typed in the GUI, is a refusal naming its key (exit 1), never a
    traceback: every shape below through the shell (--json, its prompt fed by a pipe) and through /api/check."""
    cfg = fx.write("shapes.toml", workstation(fx))
    commands = [f"USE {cfg}"]
    for key, value in SHAPES:
        commands += [f"SET {key} {value}", "CHECK", f"USE {cfg}"]
    # The interactive shell from a pipe: a batch would stop at the first refusal, the prompt goes on.
    done = run(["--json"], stdin="\n".join(commands + ["EXIT"]) + "\n")
    answers = json_lines(done.stdout)
    checks = [a for a in answers if a.get("command") in ("check", "shell")]
    for (key, value), a in zip(SHAPES, checks):
        top = key.split(".")[0]
        check(a.get("exit") == 1 and any(r["where"].startswith(top) for r in a.get("refusals", [])),
              f"SET {key} {value}: a refusal naming the key (exit 1)", json.dumps(a)[:300])
    check(len(checks) == len(SHAPES), "every shape answered", str(len(checks)))
    server, state, url = gui.serve(cfg, mkimage=fx.mkimage)
    try:
        cl = Client(url)
        for key, value in SHAPES:
            text = tomlw.dumps(base.set_at(workstation(fx), key, tomllib.loads("v = " + value)["v"]))
            status, r, _ = cl.call("POST", "/api/check", {"text": text, "path": str(cfg)})
            check(status == 200 and isinstance(r, dict) and r.get("exit") == 1, f"/api/check with {key} = {value}: exit 1", str(r)[:300])
    finally:
        server.shutdown()
        server.server_close()


def test_isdr_keys(fx: base.Fixture) -> None:
    config = base.set_at(workstation(fx), "isd_r.keys", ISDR_KEYS)
    r = api.check(config, base=fx.dir)
    why = [x for x in r["refusals"] if x["where"] == "isd_r.keys"]
    check(r["exit"] == 1 and why and why[0]["kind"] == "not built" and "--isdr-keys-card-pending" in why[0]["what"]
          and "UX-12" in why[0]["clause"], "ISD-R keys without the flag: refused, naming the flag and the reason", str(r)[:400])
    r = api.check(config, base=fx.dir, isdr_keys_card_pending=True)
    check(r["ok"] and r["isd_r_keys"] == len(ISDR_KEYS), "ISD-R keys with the flag: checked", str(r)[:400])
    cfg = fx.write("isdr.toml", config)
    done = run(["--json", "build", str(cfg), "--out", str(fx.dir / "isdr-out"), "--mkimage", str(fx.mkimage), "--isdr-keys-card-pending"])
    r = json_lines(done.stdout)[0]
    # urdos-mkimage stores the ISD-R's key lines in its record (op_isdr_key).
    check(done.returncode == 0 and (r.get("isdr_report") or "").startswith(f"isdr: {len(ISDR_KEYS)} key lines stored in the ISD-R's record"),
          "with the flag the ISD-R's key lines go through urdos-mkimage, which stores them all in the ISD-R's record", done.stdout[-500:] + done.stderr[-300:])
    written = b"".join((fx.dir / "isdr-out" / name).read_bytes() for name in ("manifest.txt", "os-image.urdos", "boot-keys.h"))
    check(not any(v in written for v in (AES.encode(), bytes.fromhex(AES), b"11" * 16, bytes.fromhex("11" * 16))),
          "no ISD-R key value in the manifest, the image or boot-keys.h")
    check(any("ISD-R key 01 of version 40" in m for m in r.get("manifest", [])), "the manifest names the ISD-R's keys, not their values")
    # urdos-mkimage's own checks of a key line of owner=isdr.
    body = [x for x in (TREE / "tests/data/reference.prov").read_text().splitlines() if x.strip() and x.strip() != "end"]
    plan, c = base.plan_of(fx, workstation(fx))
    folder = base.identity_folder(fx, plan)

    def make(name: str, extra: list[str], flash: bool = True) -> tuple[int, str]:
        idir = fx.dir / f"isdr-id-{name}"
        idir.mkdir(mode=0o700)
        for fname, value in folder.items():
            (idir / fname).write_bytes(value)
        script = fx.dir / f"isdr-{name}.prov"
        script.write_text("\n".join(body + extra + ["end"]) + "\n")
        args = ["--flash", "256:4096:383", str(script), str(fx.dir / f"isdr-{name}.flash"), str(idir)] if flash else [str(script), str(fx.dir / f"isdr-{name}.img")]
        done = subprocess.run([str(fx.mkimage)] + args, capture_output=True, text=True, timeout=300)
        return done.returncode, done.stderr
    # op_isdr_key holds the line to its ranges and puts it by op_key, whose reasons these are.
    rc, err = make("odd", [f"key owner=isdr sd=0 version=30 id=01 type=88 mac=08 data={AES}0"])
    check(rc != 0 and "is missing or malformed" in err, "urdos-mkimage refuses an ISD-R key line of odd hex", err[-300:])
    rc, err = make("sd1", [f"key owner=isdr sd=1 version=30 id=01 type=88 mac=08 data={AES}"])
    check(rc != 0 and "key owner=isdr: the ISD-R is sd=0" in err, "urdos-mkimage refuses an ISD-R key line at sd=1", err[-300:])
    sd_h = (TREE / "core/include/urdos/sd.h").read_text()
    check(f"#define URDOS_SD_VALUES_MAX {planmod.SD_VALUES_MAX}u" in sd_h, "the builder's SD_VALUES_MAX is urdos/sd.h's URDOS_SD_VALUES_MAX")
    most = planmod.SD_VALUES_MAX
    # A PSK record is held by the card's own check to urdos/scp81.h URDOS_SCP81_PSK_MAX (64): taken whole, one more refused.
    psk_max = int(next(x.split()[2].rstrip("u") for x in (TREE / "core/include/urdos/scp81.h").read_text().splitlines()
                       if x.startswith("#define URDOS_SCP81_PSK_MAX ")))
    rc, err = make("long", [f"key owner=isdr sd=0 version=41 id=01 type=85 data={'22' * psk_max}"])
    check(rc == 0 and "isdr: 1 key lines stored" in err, f"urdos-mkimage stores an ISD-R PSK record of {psk_max} octets", err[-300:])
    rc, err = make("psk", [f"key owner=isdr sd=0 version=41 id=01 type=85 data={'22' * (psk_max + 1)}"])
    check(rc != 0 and "a key record the card's installer refuses ('6A 80'" in err, f"and refuses one of {psk_max + 1} by the card's check", err[-300:])
    # Past the record's room of components the line itself is refused before the card's check.
    rc, err = make("longer", [f"key owner=isdr sd=0 version=41 id=01 type=85 data={'22' * (most + 1)}"])
    check(rc != 0 and "is missing or malformed" in err, f"and a component of {most + 1} octets, past the record's {most}", err[-300:])
    big = base.set_at(workstation(fx), "isd_r.keys", [{"key_version": "41", "key_identifier": "01",
                                                     "components": [{"type": "85", "data": "22" * most}]}])
    r = api.check(big, base=fx.dir, isdr_keys_card_pending=True)
    check(r["ok"], f"the builder takes an ISD-R key record of {most} octets", str(r)[:400])
    big = base.set_at(workstation(fx), "isd_r.keys", [{"key_version": "41", "key_identifier": "01",
                                                     "components": [{"type": "85", "data": "22" * (most + 1)}]}])
    r = api.check(big, base=fx.dir, isdr_keys_card_pending=True)
    check(not r["ok"] and any(x["where"].startswith("isd_r.keys[0].components") for x in r["refusals"]),
          f"and refuses one of {most + 1}, as urdos-mkimage does", str(r)[:400])
    usage = base.set_at(workstation(fx), "isd_r.keys", [{"key_version": "30", "key_identifier": "01", "key_usage_qualifier": "38",
                                                       "components": [{"type": "88", "data": AES}]}])
    r = api.check(usage, base=fx.dir, isdr_keys_card_pending=True)
    check(not r["ok"] and any(x["where"] == "isd_r.keys[0].key_usage_qualifier" and "no keyUsageQualifier" in x["what"]
                              for x in r["refusals"]), "the builder refuses a keyUsageQualifier on an ISD-R key, as urdos-mkimage does", str(r)[:400])
    rc, err = make("field", [f"key owner=isdr sd=0 version=30 id=01 type=88 mac=08 data={AES} colour=blue"])
    check(rc != 0 and "field 'colour' is not known here" in err, "urdos-mkimage refuses an ISD-R key line with a field it does not know", err[-300:])
    rc, err = make("count", [f"key owner=isdr sd=0 version=40 id=01 type=85,88 data={AES}"])
    check(rc != 0 and "is missing or malformed" in err, "urdos-mkimage refuses an ISD-R key record of two types and one component", err[-300:])
    rc, err = make("noflash", [f"key owner=isdr sd=0 version=30 id=01 type=88 mac=08 data={AES}"], flash=False)
    check(rc != 0 and "made only with --flash" in err, "urdos-mkimage refuses an ISD-R key line without a platform", err[-300:])
    rc, err = make("store", [f"store owner=isdr sd=0 tlvs=4F0100"])
    check(rc != 0 and "the only owner of a key or store line is isda" in err, "an ISD-R store line is refused: keys alone", err[-300:])


class Client:
    def __init__(self, url: str):
        self.port = int(url.split(":")[2].split("/")[0])
        self.token = url.split("#token=", 1)[1]

    def call(self, method: str, route: str, body: object = None, *, token: str | None = "", host: str | None = None,
             kind: str = "application/json", raw: bytes | None = None, length: int | None = None) -> tuple[int, dict | str, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=600)
        headers = {"Host": host or f"127.0.0.1:{self.port}"}
        if token is not None:
            headers["Authorization"] = f"Bearer {self.token if token == '' else token}"
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        if data is not None:
            headers["Content-Type"] = kind
        if length is not None:
            headers["Content-Length"] = str(length)  # a length the body does not have: the server answers before it reads
        conn.request(method, route, body=data, headers=headers)
        resp = conn.getresponse()
        text = resp.read().decode()
        head = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            return resp.status, json.loads(text), head
        except ValueError:
            return resp.status, text, head


def test_gui(fx: base.Fixture) -> None:
    cfg = fx.write("gui.toml", workstation(fx))
    server, state, url = gui.serve(cfg, mkimage=fx.mkimage)
    try:
        cl = Client(url)
        check(server.server_address[0] == "127.0.0.1" and url.startswith("http://127.0.0.1:"), "the GUI's server listens on 127.0.0.1 alone")
        status, page, head = cl.call("GET", "/", token=None)
        check(status == 200 and "urdos-build" in page and "script-src 'self'" in head.get("content-security-policy", "")
              and "<script>" not in page, "the page is served with its CSP and no inline script")
        status, js, _ = cl.call("GET", "/app.js", token=None)
        check(status == 200 and "Authorization" in js and "innerHTML" not in js, "the page's script sends the token and writes no HTML")
        status, fields, _ = cl.call("GET", "/form.js", token=None)
        check(status == 200 and "innerHTML" not in fields and "UrdosForm" in fields, "the fields' script is served and writes no HTML")
        named = set(re.findall(r'\$\("([a-z]+)"\)', js)) | {"open", "save", "example", "check", "build", "inspect"}
        ids = re.findall(r'\bid="([a-z]+)"', page)
        check(len(ids) == len(set(ids)) and named <= set(ids), "every element the script names is in the page, once", str(sorted(named - set(ids))))
        status, css, _ = cl.call("GET", "/app.css", token=None)
        check(status == 200 and " style=" not in page and "url(" not in css and "@import" not in css,
              "the page is dressed by its own style sheet alone, and fetches nothing else")
        status, r, _ = cl.call("GET", "/api/health", token=None)
        check(status == 401, "/api/ without a token: 401")
        status, r, _ = cl.call("GET", "/api/health", token="wrong" * 8)
        check(status == 401, "/api/ with a wrong token: 401")
        status, r, _ = cl.call("GET", "/api/health", host="evil.example.test")
        check(status == 403, "a Host other than the loopback's: 403 (DNS rebinding)")
        status, r, _ = cl.call("GET", "/api/health")
        check(status == 200 and r["ok"] and r["config"] == str(cfg), "/api/health with the token")
        status, r, _ = cl.call("POST", "/api/check", {"text": "x"}, kind="text/plain")
        check(status == 415, "a body that is not JSON: 415")
        status, r, _ = cl.call("POST", "/api/check", raw=b"{}", length=gui.BODY_MAX + 1)
        check(status == 413, "a body over 1 MB: 413")
        status, r, _ = cl.call("POST", "/api/open", {"path": str(cfg)})
        check(status == 200 and r["ok"] and tomllib.loads(r["text"]) == workstation(fx), "/api/open reads the configuration")
        text = r["text"]
        status, r, _ = cl.call("POST", "/api/check", {"text": text, "path": str(cfg)})
        check(r["ok"] and r["exit"] == 0, "/api/check through the core", str(r)[:300])
        status, r, _ = cl.call("POST", "/api/check", {"text": text.replace("fault_limit = 10", "fault_limit = 70000"), "path": str(cfg)})
        check(r["exit"] == 1 and r["refusals"][0]["where"] == "isd_r.fault_limit", "/api/check answers a refusal with its clause")
        saved = fx.dir / "gui-saved.toml"
        status, r, _ = cl.call("POST", "/api/save", {"path": str(saved), "text": text + "\n# saved by the GUI\n"})
        check(r["ok"] and saved.read_text().endswith("# saved by the GUI\n"), "/api/save writes the text, comments kept")
        check(saved.stat().st_mode & 0o777 == 0o600, "/api/save: a new file, which can hold key values, is its owner's alone")
        saved.chmod(0o640)
        status, r, _ = cl.call("POST", "/api/save", {"path": str(saved), "text": text})
        check(r["ok"] and saved.read_text() == text and saved.stat().st_mode & 0o777 == 0o640, "/api/save over the open file keeps its mode")
        # Under another name: the file says the same from its new folder, and is taken in again as it was.
        near = text.replace(f"{cfg.parent}/", "")
        check(near != text and not api.check(near, base=cfg.parent)["refusals"], "the configuration with relative paths holds")
        other = fx.dir / "kept" / "card-2.toml"
        other.parent.mkdir()
        status, r, _ = cl.call("POST", "/api/save", {"path": str(other), "text": "# mine\n" + near, "from": str(cfg)})
        check(r["ok"] and r["comments_kept"] and r["text"] == other.read_text() and r["text"].startswith("# mine\n"), "/api/save as: the text as written comes back, comments kept")
        status, r, _ = cl.call("POST", "/api/open", {"path": str(other)})
        here, there = form.files(tomllib.loads(near)), form.files(tomllib.loads(r["text"]))
        check(len(here) > 4 and [p for p, _ in here] == [p for p, _ in there] and all(
            (cfg.parent / a).resolve() == (other.parent / b).resolve() for (_, a), (_, b) in zip(here, there)), "a configuration saved elsewhere names the same files")
        check(any(a != b for (_, a), (_, b) in zip(here, there)), "its relative paths are written from the new folder")
        before = api.check(near, base=cfg.parent)["refusals"]
        status, r, _ = cl.call("POST", "/api/check", {"text": r["text"], "path": str(other)})
        check(r["refusals"] == before, "a configuration saved elsewhere and imported is judged as the first one")
        saved.write_text("# another card\n")
        for body, what in (({}, "a typed name"), ({"from": str(cfg)}, "save as")):
            status, r, _ = cl.call("POST", "/api/save", {"path": str(saved), "text": text, **body})
            check(not r["ok"] and "there already" in r["error"] and saved.read_text() == "# another card\n", f"/api/save, {what}: another file is not written over")
        status, r, _ = cl.call("POST", "/api/save", {"path": str(other), "text": text, "from": ""})
        check(not r["ok"] and "there already" in r["error"], "/api/save of a new card: the file opened before is not written over")
        status, r, _ = cl.call("POST", "/api/save", {"path": str(saved), "text": text, "from": str(cfg), "replace": True})
        check(r["ok"] and saved.read_text() == text, "/api/save as over a file the dialog asked about")
        (fx.dir / "bytes.toml").write_bytes(b"\xff\xfe\x00")
        status, r, _ = cl.call("POST", "/api/open", {"path": str(fx.dir / "bytes.toml")})
        check(not r["ok"] and "is no text" in r["error"], "/api/open of a file that is no text")
        status, r, _ = cl.call("POST", "/api/open", {"path": str(cfg)})
        status, r, _ = cl.call("POST", "/api/save", {"path": str(fx.dir / "gui-bad.toml"), "text": "format = = 1"})
        check(r["exit"] == 1 and not (fx.dir / "gui-bad.toml").exists(), "/api/save of text that is no TOML writes nothing")
        status, r, _ = cl.call("POST", "/api/save", {"path": str(fx.dir / "gui.txt"), "text": text})
        check(r["exit"] == 2 and not (fx.dir / "gui.txt").exists(), "/api/save to a name not ending in .toml: exit 2")
        status, r, _ = cl.call("POST", "/api/build", {"text": text, "path": str(cfg), "out": str(fx.dir / "gui-out")})
        check(r["ok"] and pathlib.Path(r["files"]["store"]).is_file(), "/api/build of the workstation through the core", str(r)[:400])
        check("configuration" not in r["files"] and not (fx.dir / "gui-out/card.toml").exists(), "a build keeps the configuration only when asked")
        status, r, _ = cl.call("POST", "/api/build", {"text": text, "path": str(cfg), "out": str(fx.dir / "gui-dry"), "dry_run": True, "keep_config": True})
        check(r["ok"] and not (fx.dir / "gui-dry/card.toml").exists(), "a dry run writes no configuration")
        status, r, _ = cl.call("POST", "/api/build", {"text": near, "path": str(cfg), "out": str(fx.dir / "gui-kept"), "keep_config": True})
        kept = pathlib.Path(r["files"].get("configuration", "none"))
        check(r["ok"] and kept == fx.dir / "gui-kept/card.toml" and kept.stat().st_mode & 0o777 == 0o600, "/api/build keeps the configuration beside the image")
        status, r, _ = cl.call("POST", "/api/build", {"text": kept.read_text(), "path": str(kept), "out": str(fx.dir / "gui-again")})
        check(r["ok"], "the configuration kept beside an image builds again", str(r)[:300])
        pico = fx.write("gui-pico.toml", fx.config)
        status, r, _ = cl.call("POST", "/api/build", {"text": pico.read_text(), "path": str(pico), "out": str(fx.dir / "gui-pico")})
        names = sorted(p.name for p in (fx.dir / "gui-pico").iterdir()) if (fx.dir / "gui-pico").is_dir() else []
        check(r["ok"] and r["board"] and r["board"]["octets"] > 0 and r["board"]["written"] is None and "board.uf2" not in names,
              "a Pico 2 build through the GUI makes the board file in memory and writes none", str(r)[:300] + str(names))
        status, r, _ = cl.call("POST", "/api/inspect", {"path": str(fx.dir / "gui-out/os-image.urdos")})
        check(r["ok"] and r["kind"] == "image or order", "/api/inspect through the core")
        status, r, _ = cl.call("POST", "/api/format", {"text": text})
        check(r["ok"] and tomllib.loads(r["text"]) == tomllib.loads(text), "/api/format: the TOML writer's text reads the same")
        status, r, _ = cl.call("GET", "/api/form")
        check(r["ok"] and {"card", "identity"} <= {s["id"] for s in r["sections"]} and tomllib.loads(r["new"])["format"] == 1,
              "/api/form: the fields and a new card's text")
        status, r, _ = cl.call("POST", "/api/read", {"text": text})
        check(r["ok"] and r["values"] == tomllib.loads(text), "/api/read: what the text says")
        status, r, _ = cl.call("POST", "/api/read", {"text": "a = = 1"})
        check(r["exit"] == 1 and r["refusals"][0]["clause"] == "TOML v1.0.0", "/api/read of text that is no TOML is a refusal")
        status, r, _ = cl.call("POST", "/api/edit", {"text": "# mine\n" + text, "where": "isd_r.fault_limit", "value": 11})
        check(r["ok"] and r["values"]["isd_r"]["fault_limit"] == 11 and r["text"].startswith("# mine\n") and r["comments_kept"],
              "/api/edit changes one setting and keeps the comments")
        status, r, _ = cl.call("POST", "/api/edit", {"text": text, "where": "isd_r.fault_limit", "remove": True})
        check(r["ok"] and "fault_limit" not in r["values"]["isd_r"], "/api/edit takes a setting out")
        status, r, _ = cl.call("POST", "/api/edit", {"text": text, "where": "isd_a.keys[99].counter", "value": "1"})
        check(r["exit"] == 2 and not r["ok"], "/api/edit of an item that is not there: exit 2")
        status, r, _ = cl.call("POST", "/api/pick", {"kind": "open"})
        check(r["exit"] == 2, "/api/pick without a window: exit 2")
        state.pick = lambda kind, near: str(near / "sub" / kind)
        status, r, _ = cl.call("POST", "/api/pick", {"kind": "open", "path": str(cfg), "relative": True})
        check(r["path"] == "sub/open", "/api/pick: the file picked, from the configuration's folder")
        status, r, _ = cl.call("POST", "/api/pick", {"kind": "save", "path": str(cfg)})
        check(r["path"] == str(cfg.parent / "sub/save.toml") and r["replace"] is False, "/api/pick for a save: a name without its ending gets it, and was not asked about")
        state.pick = lambda kind, near: str(near / "named.toml")
        status, r, _ = cl.call("POST", "/api/pick", {"kind": "save", "path": str(cfg)})
        check(r["path"] == str(cfg.parent / "named.toml") and r["replace"] is True, "/api/pick for a save: the name as the dialog gave it")
        state.pick = lambda kind, near: None
        status, r, _ = cl.call("POST", "/api/pick", {"kind": "folder", "path": str(cfg)})
        check(r["ok"] and r["path"] is None, "/api/pick left without a file")
        status, r, _ = cl.call("GET", "/api/example")
        check(r["ok"] and "PLACEHOLDER/" in r["text"], "/api/example: the example's text")
        status, r, _ = cl.call("POST", "/api/nothing", {})
        check(r["exit"] == 2, "an unknown route: exit 2")
        status, r, _ = cl.call("PUT", "/api/check", {})
        check(status == 405, "PUT: 405")
    finally:
        server.shutdown()
        server.server_close()


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, _host, scratch = (pathlib.Path(a).resolve() for a in sys.argv[1:4])
    if not (base.SGP26 / "EUM/CERT_EUM_SIG_NIST.der").is_file():
        print(f"skipped: urdos-build surfaces; the SGP.26 test certificates are not at {base.SGP26}")
        return 77
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(parents=True)
    os.environ["TMPDIR"] = str(scratch)
    tempfile.tempdir = str(scratch)
    fx = base.Fixture(scratch, mkimage)
    test_toml_writer(fx)
    test_api(fx)
    test_command_line(fx)
    test_shell(fx)
    test_isdr_keys(fx)
    test_gui(fx)
    test_shapes(fx)
    written = [p for p in scratch.rglob("*") if p.suffix.lower() in (".uf2", ".bin", ".hex")]
    check(not written, "no .uf2, .bin or .hex file written anywhere by this test", str(written))
    print(f"urdos-build surfaces: {base.checks} checks, {base.failures} failed")
    return 1 if base.failures else 0


if __name__ == "__main__":
    sys.exit(main())
