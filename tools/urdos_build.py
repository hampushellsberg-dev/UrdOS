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

"""urdos-build: the image builder (site-docs/configuration/urdos-build.md).

One command:
  urdos_build.py [--json] check <config.toml> [--isdr-keys-card-pending]
  urdos_build.py [--json] build <config.toml> --out <folder> [--mkimage <urdos-mkimage>] [--dry-run] [--isdr-keys-card-pending]
                     the store image, the signed OS image, boot-keys.h, manifest.txt and, for the Pico 2, board.uf2 (the
                     only file of this tool a board takes; the user copies it to the BOOTSEL drive)
  urdos_build.py [--json] boot-keys --operational <pem> [--root <pem>] --out <boot-keys.h>
                     [--operational-ml <pem> [--root-ml <pem>]]   (the tiers' ML-DSA key files,
                     every tier's or none; boot-keys-pq.h is written beside boot-keys.h, as <out stem>-pq.h)
  urdos_build.py [--json] keygen <private.pem> [--passphrase-file <file>]
  urdos_build.py [--json] order (delete|terminate|rotate|update|update-retain|reflash) --key <pem> --running <image> --rollback N
                     --out <file> ...   (delete, terminate: --eid --installs; rotate: also --rotation N --new-key <pem>,
                     signed by the root key with --key-index its index; docs/os-orders.md); --ml-key <pem>
                     (and for rotate --new-ml-key <pem>): format 2, signed with ECDSA and ML-DSA both
  urdos_build.py [--json] inspect <file>
  urdos_build.py [--json] card-request <store.flash> --config <config.toml> --curve nist|brp --out <request.der> [--host <urdos-host>]
  urdos_build.py [--json] card-install <store.flash> --config <config.toml> --cert <cert.der> [--cert ...] [--eum-cert <der> ...] [--host <urdos-host>]
                     the workstation card of an `identity.form = "card"` build makes its key pair and answers
                     a PKCS#10 request; the EUM's certificate of it goes back and ends its personalisation
  urdos_build.py gui [<config.toml>] [--port N] [--no-window] [--mkimage <urdos-mkimage>]
The shell, as YggdraSIM's (guides/CLI_AND_PIPING_GUIDE.md):
  urdos_build.py                     interactive (HELP lists the commands)
  urdos_build.py --cmd "USE c.toml; SET os.rollback 2; CHECK; EXIT"
  urdos_build.py --stdin < commands.txt     (blank lines and lines starting with '#' are skipped)
--json: one JSON object per command on standard output (JSON Lines). Exit codes: 0 done, 1 refused, 2 usage, 3 failed; a
batch stops at its first command that does not end in 0 and exits with that command's code.

The tool writes files into the folder named and stops: it never talks to a board (no picotool, no probe).
"""
from __future__ import annotations

import argparse
import copy
import json
import pathlib
import shlex
import sys
import tomllib
from typing import Any, TextIO

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from urdos_build import api, tomlw  # noqa: E402

TREE = pathlib.Path(__file__).resolve().parent.parent


class UsageError(Exception):
    pass


class Parser(argparse.ArgumentParser):
    """argparse that raises instead of leaving the process: a shell's malformed line is a result of code 2."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise UsageError(message)

    def exit(self, status: int = 0, message: str | None = None) -> None:  # type: ignore[override]
        if message:
            raise UsageError(message.strip())
        raise UsageError("help shown") if status == 0 else UsageError(f"exit {status}")


def command_parser() -> Parser:
    """The commands, one parser for the command line and the shell."""
    parser = Parser(prog="urdos_build.py", add_help=False)
    sub = parser.add_subparsers(dest="verb", parser_class=Parser)
    p = sub.add_parser("check", add_help=False)
    p.add_argument("config", type=pathlib.Path, nargs="?")
    p.add_argument("--isdr-keys-card-pending", action="store_true")
    p = sub.add_parser("build", add_help=False)
    p.add_argument("config", type=pathlib.Path, nargs="?")
    p.add_argument("--out", type=pathlib.Path, required=True)
    p.add_argument("--mkimage", type=pathlib.Path)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--isdr-keys-card-pending", action="store_true")
    p = sub.add_parser("keygen", add_help=False)
    p.add_argument("private", type=pathlib.Path)
    p.add_argument("--passphrase-file", type=pathlib.Path)
    p = sub.add_parser("boot-keys", add_help=False)
    p.add_argument("--operational", type=pathlib.Path, required=True)
    p.add_argument("--operational-index", type=int, default=0)
    p.add_argument("--root", type=pathlib.Path)
    p.add_argument("--root-index", type=int, default=1)
    p.add_argument("--operational-passphrase-file", type=pathlib.Path)
    p.add_argument("--root-passphrase-file", type=pathlib.Path)
    p.add_argument("--out", type=pathlib.Path, required=True)
    p.add_argument("--operational-ml", type=pathlib.Path)
    p.add_argument("--root-ml", type=pathlib.Path)
    p = sub.add_parser("order", add_help=False)
    p.add_argument("kind")
    p.add_argument("--key", type=pathlib.Path, required=True)
    p.add_argument("--passphrase-file", type=pathlib.Path)
    p.add_argument("--running", type=pathlib.Path, required=True)
    p.add_argument("--out", type=pathlib.Path, required=True)
    p.add_argument("--key-index", type=int, default=0)
    p.add_argument("--eid")
    p.add_argument("--installs", type=int)
    p.add_argument("--payload", type=pathlib.Path)
    p.add_argument("--version")
    p.add_argument("--rollback", type=int, required=True)
    p.add_argument("--rotation", type=int)
    p.add_argument("--new-key", type=pathlib.Path)
    p.add_argument("--new-passphrase-file", type=pathlib.Path)
    p.add_argument("--ml-key", type=pathlib.Path)
    p.add_argument("--new-ml-key", type=pathlib.Path)
    p = sub.add_parser("inspect", add_help=False)
    p.add_argument("file", type=pathlib.Path)
    p = sub.add_parser("card-request", add_help=False)
    p.add_argument("store", type=pathlib.Path)
    p.add_argument("--config", type=pathlib.Path, required=True)
    p.add_argument("--curve", required=True)
    p.add_argument("--out", type=pathlib.Path, required=True)
    p.add_argument("--host", type=pathlib.Path)
    p = sub.add_parser("card-install", add_help=False)
    p.add_argument("store", type=pathlib.Path)
    p.add_argument("--config", type=pathlib.Path, required=True)
    p.add_argument("--cert", type=pathlib.Path, action="append", required=True)
    p.add_argument("--eum-cert", type=pathlib.Path, action="append")
    p.add_argument("--host", type=pathlib.Path)
    p = sub.add_parser("gui", add_help=False)
    p.add_argument("config", type=pathlib.Path, nargs="?")
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--no-window", action="store_true")
    p.add_argument("--mkimage", type=pathlib.Path)
    return parser


def run_verb(args: argparse.Namespace, config: Any = None, base: pathlib.Path | None = None) -> dict[str, Any]:
    """One command through the core (tools/urdos_build/api.py). `config` stands in for a missing file argument (the
    shell's configuration in memory)."""
    source = args.config if getattr(args, "config", None) is not None else config
    if args.verb in ("check", "build") and source is None:
        return {"ok": False, "exit": api.EXIT_USAGE, "error": f"{args.verb}: no configuration (a file, or USE in the shell)", "refusals": []}
    if args.verb == "check":
        return api.check(source, base=base, isdr_keys_card_pending=args.isdr_keys_card_pending)
    if args.verb == "build":
        # The command line writes the board file of a Pico 2 build; nothing else does (api.build write_board).
        return api.build(source, args.out, base=base, mkimage=args.mkimage, dry_run=args.dry_run,
                         isdr_keys_card_pending=args.isdr_keys_card_pending, write_board=True)
    if args.verb == "keygen":
        return api.keygen(args.private, passphrase_file=args.passphrase_file)
    if args.verb == "boot-keys":
        return api.boot_keys(args.out, args.operational, operational_index=args.operational_index, root=args.root,
                             root_index=args.root_index, operational_passphrase_file=args.operational_passphrase_file,
                             root_passphrase_file=args.root_passphrase_file, operational_ml=args.operational_ml,
                             root_ml=args.root_ml)
    if args.verb == "order":
        return api.order(args.kind, key=args.key, running=args.running, out=args.out, rollback=args.rollback, key_index=args.key_index,
                         passphrase_file=args.passphrase_file, eid=args.eid, installs=args.installs, payload=args.payload,
                         version=args.version, rotation=args.rotation, new_key=args.new_key,
                         new_passphrase_file=args.new_passphrase_file, ml_key=args.ml_key, new_ml_key=args.new_ml_key)
    if args.verb == "inspect":
        return api.inspect(args.file)
    if args.verb == "card-request":
        return api.card_request(args.store, args.config, args.curve, args.out, host=args.host)
    if args.verb == "card-install":
        return api.card_install(args.store, args.config, args.cert, eum=args.eum_cert, host=args.host)
    return {"ok": False, "exit": api.EXIT_USAGE, "error": f"no command {args.verb!r}", "refusals": []}


def text_of(name: str, result: dict[str, Any]) -> list[str]:
    """A result as the lines a person reads."""
    lines: list[str] = []
    for r in result.get("refusals", []):
        lines.append(f"{r['kind']}: {r['where']}: {r['what']} ({r['clause']})")
    if result.get("error"):
        lines.append(f"urdos-build: {result['error']}")
    if name == "check" and "error" not in result:
        lines.append(f"{len(result.get('refusals', []))} refusals")
    if name == "build":
        if result.get("ok"):
            lines += result.get("manifest", [])
            board = result.get("board")
            if board is not None:
                lines.append(f"board file: {board['octets']} octets, sha256 {board['sha256']}" +
                             (f", written to {board['written']}" if board.get("written") else ", not written"))
        elif result.get("refusals"):
            lines.append(f"urdos-build: {len(result['refusals'])} refusals; nothing written")
    if name == "keygen" and result.get("ok"):
        lines += [f"public point {result['public_point']}", f"fingerprint {result['fingerprint']}"]
    if name in ("order", "inspect", "card-request", "card-install") and result.get("ok"):
        lines += result.get("lines", [])
    if name == "boot-keys" and result.get("ok"):
        lines.append(f"boot keys at indexes {result['indexes']} written to {result['path']}")
        if result.get("pq_path"):
            lines.append(f"their ML-DSA halves written to {result['pq_path']}")
    return lines


def emit(out: TextIO, err: TextIO, name: str, result: dict[str, Any], as_json: bool) -> None:
    if as_json:
        out.write(json.dumps({"command": name, **result}, sort_keys=True, default=str) + "\n")
        return
    # A check's refusals are what it was asked for (standard output); any other command's go to standard error.
    stream = out if result.get("ok") or name == "check" else err
    for line in text_of(name, result):
        stream.write(line + "\n")
    stream.flush()


SHELL_HELP = """Commands (case does not matter; arguments as on the command line):
  USE <config.toml>          read a configuration; CHECK and BUILD work on it, edits included
  NEW <config.toml>          start from the example (test values, PLACEHOLDER paths); SAVE writes it
  SHOW [<key>]               the configuration, or one value (keys with dots: isd_a.keys.0.key_access)
  SET <key> <value>          a TOML value (true, 12, "text", ["ppr1"]); a word that is no TOML value is taken as text
  UNSET <key>                remove a value
  SAVE [<config.toml>]       write the configuration (its comments are not kept)
  CHECK [--isdr-keys-card-pending]
  BUILD --out <folder> [--dry-run] [--mkimage <path>] [--isdr-keys-card-pending]
  INSPECT <file> | KEYGEN <pem> | BOOT-KEYS ... | ORDER <kind> ...
  CARD-REQUEST <store> --config <toml> --curve nist|brp --out <der> | CARD-INSTALL <store> --config <toml> --cert <der> ...
  JSON ON|OFF                one JSON object per command
  HELP | EXIT"""


class Shell:
    """The interactive shell and its batch modes: the same commands, the same core."""

    def __init__(self, out: TextIO, err: TextIO, as_json: bool):
        self.out, self.err, self.as_json = out, err, as_json
        self.path: pathlib.Path | None = None
        self.data: dict[str, Any] | None = None
        self.parser = command_parser()

    def base(self) -> pathlib.Path:
        return self.path.resolve().parent if self.path is not None else pathlib.Path.cwd()

    def node(self, dotted: str, make: bool) -> tuple[Any, str | int]:
        if self.data is None:
            raise UsageError("no configuration: USE or NEW first")
        parts = dotted.split(".")
        at: Any = self.data
        for part in parts[:-1]:
            if isinstance(at, list):
                if not part.isdigit() or int(part) >= len(at):
                    raise UsageError(f"{dotted}: {part} is no index of the list")
                at = at[int(part)]
            elif isinstance(at, dict):
                if part not in at:
                    if not make:
                        raise UsageError(f"{dotted}: no {part}")
                    at[part] = {}
                at = at[part]
            else:
                raise UsageError(f"{dotted}: {part} holds a value, not a table")
        last = parts[-1]
        if isinstance(at, list):
            if not last.isdigit() or int(last) > len(at) or (not make and int(last) >= len(at)):
                raise UsageError(f"{dotted}: {last} is no index of the list")
            return at, int(last)
        if not isinstance(at, dict):
            raise UsageError(f"{dotted}: a value, not a table")
        return at, last

    def one(self, line: str) -> int:
        """One command line; returns its exit code, or -1 for EXIT. What the core did not foresee is exit 3, never a
        traceback that would leave the batch with Python's 1, the code of a refusal."""
        try:
            return self.one_line(line)
        except Exception as error:  # noqa: BLE001
            return self.answer("shell", api.failed(f"{type(error).__name__}: {error}"))

    def one_line(self, line: str) -> int:
        try:
            words = shlex.split(line, comments=False)
        except ValueError as error:
            return self.answer("shell", {"ok": False, "exit": api.EXIT_USAGE, "error": str(error), "refusals": []})
        if not words:
            return 0
        name = words[0].lower()
        rest = words[1:]
        try:
            if name in ("exit", "quit"):
                return -1
            if name == "help":
                if self.as_json:
                    return self.answer("help", {"ok": True, "exit": 0, "text": SHELL_HELP})
                self.out.write(SHELL_HELP + "\n")
                return 0
            if name == "json":
                if rest not in (["on"], ["off"], ["ON"], ["OFF"]):
                    raise UsageError("JSON ON|OFF")
                self.as_json = rest[0].lower() == "on"
                return self.answer("json", {"ok": True, "exit": 0})
            if name in ("use", "new"):
                if len(rest) != 1:
                    raise UsageError(f"{name.upper()} <config.toml>")
                path = pathlib.Path(rest[0])
                if name == "use":
                    try:
                        self.data = tomllib.loads(path.read_text(encoding="utf-8"))
                    except (OSError, tomllib.TOMLDecodeError) as error:
                        return self.answer(name, {"ok": False, "exit": api.EXIT_REFUSED, "refusals": [
                            {"where": str(path), "what": f"does not read as TOML: {error}", "clause": "TOML v1.0.0", "kind": "refused"}]})
                else:
                    self.data = tomllib.loads(api.example())
                self.path = path
                return self.answer(name, {"ok": True, "exit": 0, "path": str(path)})
            if name == "show":
                if self.data is None:
                    raise UsageError("no configuration: USE or NEW first")
                if not rest:
                    value: Any = self.data
                else:
                    at, k = self.node(rest[0], make=False)
                    if (isinstance(at, dict) and k not in at):
                        raise UsageError(f"{rest[0]}: not set")
                    value = at[k]
                if self.as_json:
                    return self.answer("show", {"ok": True, "exit": 0, "value": value})
                self.out.write((tomlw.dumps(value) if isinstance(value, dict) else tomlw.inline(value)) + "\n")
                return 0
            if name == "set":
                if len(rest) < 2:
                    raise UsageError("SET <key> <value>")
                text = " ".join(rest[1:])
                try:
                    value = tomllib.loads("v = " + text)["v"]
                except tomllib.TOMLDecodeError:
                    value = text
                at, k = self.node(rest[0], make=True)
                if isinstance(at, list) and k == len(at):
                    at.append(value)
                else:
                    at[k] = value
                return self.answer("set", {"ok": True, "exit": 0, "key": rest[0]})
            if name == "unset":
                if len(rest) != 1:
                    raise UsageError("UNSET <key>")
                at, k = self.node(rest[0], make=False)
                if isinstance(at, dict) and k not in at:
                    raise UsageError(f"{rest[0]}: not set")
                del at[k]
                return self.answer("unset", {"ok": True, "exit": 0, "key": rest[0]})
            if name == "save":
                if self.data is None:
                    raise UsageError("no configuration: USE or NEW first")
                path = pathlib.Path(rest[0]) if rest else self.path
                if path is None or len(rest) > 1:
                    raise UsageError("SAVE [<config.toml>]")
                try:
                    path.write_text(tomlw.dumps(self.data), encoding="utf-8")
                except OSError as error:
                    return self.answer("save", api.failed(error))
                self.path = path
                return self.answer("save", {"ok": True, "exit": 0, "path": str(path)})
            if name == "gui":
                raise UsageError("GUI is a command of its own: urdos_build.py gui")
            args = self.parser.parse_args([name] + rest)
            if args.verb is None:
                raise UsageError(f"no command {name!r}: HELP lists them")
            config = copy.deepcopy(self.data) if self.data is not None else None
            return self.answer(args.verb, run_verb(args, config, self.base()))
        except UsageError as error:
            return self.answer(name, {"ok": False, "exit": api.EXIT_USAGE, "error": str(error), "refusals": []})

    def answer(self, name: str, result: dict[str, Any]) -> int:
        emit(self.out, self.err, name, result, self.as_json)
        return int(result["exit"])

    def batch(self, lines: list[str]) -> int:
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            code = self.one(line)
            if code == -1:
                return 0
            if code != 0:
                return code
        return 0

    def interactive(self, source: TextIO) -> int:
        last = 0
        while True:
            if source.isatty():
                self.out.write("urdos-build> ")
                self.out.flush()
            line = source.readline()
            if not line:
                return last
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            code = self.one(line)
            if code == -1:
                return 0
            last = code


def main(argv: list[str], stdin: TextIO = sys.stdin, out: TextIO = sys.stdout, err: TextIO = sys.stderr) -> int:
    """Exit codes are the API's: what is not foreseen is 3 with an "error", never Python's 1 (a refusal's)."""
    as_json = "--json" in argv
    try:
        return main_of(argv, stdin, out, err)
    except KeyboardInterrupt:
        return api.EXIT_FAILED
    except Exception as error:  # noqa: BLE001
        emit(out, err, "urdos-build", api.failed(f"{type(error).__name__}: {error}"), as_json)
        return api.EXIT_FAILED


def main_of(argv: list[str], stdin: TextIO, out: TextIO, err: TextIO) -> int:
    top = Parser(prog="urdos_build.py", add_help=False)
    top.add_argument("--json", action="store_true")
    top.add_argument("--cmd")
    top.add_argument("--stdin", action="store_true")
    top.add_argument("-h", "--help", action="store_true")
    try:
        opts, rest = top.parse_known_args(argv)
    except UsageError as error:
        emit(out, err, "usage", {"ok": False, "exit": api.EXIT_USAGE, "error": str(error), "refusals": []}, False)
        return api.EXIT_USAGE
    if opts.help:
        out.write(__doc__)
        return 0
    if opts.cmd is not None or opts.stdin:
        if rest or (opts.cmd is not None and opts.stdin):
            emit(out, err, "usage", {"ok": False, "exit": api.EXIT_USAGE, "error": "--cmd or --stdin, with no command beside it", "refusals": []}, opts.json)
            return api.EXIT_USAGE
        shell = Shell(out, err, opts.json)
        lines = opts.cmd.split(";") if opts.cmd is not None else stdin.read().splitlines()
        return shell.batch(lines)
    if not rest:
        return Shell(out, err, opts.json).interactive(stdin)
    try:
        args = command_parser().parse_args(rest)
    except UsageError as error:
        emit(out, err, "usage", {"ok": False, "exit": api.EXIT_USAGE, "error": str(error), "refusals": []}, opts.json)
        return api.EXIT_USAGE
    if args.verb == "gui":
        from urdos_build import gui
        return gui.launch(args.config, port=args.port, window=not args.no_window, mkimage=args.mkimage, out=out)
    result = run_verb(args)
    emit(out, err, args.verb, result, opts.json)
    return int(result["exit"])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
