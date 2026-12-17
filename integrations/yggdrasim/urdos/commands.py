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
"""The UrdOS plugin's one command language: the GUI console, the launcher shell and the tests run the same lines.

A line is a verb and its words; execute() answers text, or raises CommandError with what to do instead.
Both surfaces, the shell and the GUI, call this one function.
"""
from __future__ import annotations

import dataclasses
import json
import pathlib
import shlex
from typing import Any, Callable

from .card import MODES, CardError, Settings, UrdosCard

BACKEND_NAME = "urdos"


class CommandError(ValueError):
    """A line the language refuses, or a command the card refused."""


@dataclasses.dataclass(frozen=True)
class Command:
    name: str
    usage: str
    summary: str
    group: str
    run: Callable[[UrdosCard, list[str]], str]


def _status(card: UrdosCard, _words: list[str]) -> str:
    s = card.status()
    lines = [f"mode {s['mode']}, {'running pid ' + str(s['pid']) if s['running'] else 'stopped'}, card "
             f"{'on' if s['powered'] else 'off'}, {s['handles']} handle(s) open, {s['apdus']} APDUs"]
    if s["atr"]:
        lines.append(f"ATR {s['atr']}")
    lines.append(f"store {s['store']} ({'present' if s['store_present'] else 'absent'}; pristine "
                 f"{'present' if s['pristine_present'] else 'absent'})")
    lines.append(f"config {s['config'] or '(none: SET config <file.toml>)'}")
    if s["mode"] == "vpcd":
        lines.append(f"virtual reader {s['vpcd_reader']!r} at {s['vpcd'] or 'the default address'}")
    if s["mode"] == "usb":
        lines.append(f"board device {s['device'] or '(none: SET device <path>)'}")
    lines.append(f"snapshots {', '.join(s['snapshots']) or '(none)'}")
    backend = _active_backend()
    if backend:
        lines.append(f"YggdraSIM card backend {backend}")
    if s["last_error"]:
        lines.append(f"last error: {s['last_error']}")
    return "\n".join(lines)


def _active_backend() -> str:
    try:
        from yggdrasim_common.card_backend import get_card_backend
    except ImportError:
        return ""
    return get_card_backend()


def _set(card: UrdosCard, words: list[str]) -> str:
    fields = [field.name for field in dataclasses.fields(Settings)]
    if len(words) == 0:
        return "\n".join(f"{name} = {json.dumps(value)}" for name, value in dataclasses.asdict(card.settings).items())
    if len(words) < 2 and words[0] not in ("t1",):
        raise CommandError(f"SET <name> <value>: one of {', '.join(fields)}")
    name = words[0].lower()
    if name not in fields:
        raise CommandError(f"no setting {name!r}: one of {', '.join(fields)}")
    raw = " ".join(words[1:])
    value: Any = raw
    if name == "t1":
        if raw.lower() not in ("on", "off", "true", "false", "1", "0"):
            raise CommandError("SET t1 on|off")
        value = raw.lower() in ("on", "true", "1")
    if name == "mode" and raw not in MODES:
        raise CommandError(f"SET mode {'|'.join(MODES)}")
    try:
        card.configure(**{name: value})
    except ValueError as error:
        raise CommandError(str(error)) from error
    note = " (a running card keeps its process: STOP and START for it to take effect)" if card.running else ""
    return f"{name} = {json.dumps(value)}{note}"


def _start(card: UrdosCard, _words: list[str]) -> str:
    card.start()
    return _status(card, [])


def _stop(card: UrdosCard, _words: list[str]) -> str:
    card.stop()
    return "stopped"


def _reset(card: UrdosCard, _words: list[str]) -> str:
    s = card.reset()
    return f"reset; ATR {s['atr']}"


def _factory_reset(card: UrdosCard, _words: list[str]) -> str:
    card.factory_reset()
    return "factory reset: the store is the image as built" + (" (the card runs again)" if card.running else "")


def _snapshot(card: UrdosCard, words: list[str]) -> str:
    if len(words) != 1:
        raise CommandError("SNAPSHOT <name>")
    answer = card.snapshot(words[0])
    return f"snapshot {answer['snapshot']} at {answer['path']}"


def _restore(card: UrdosCard, words: list[str]) -> str:
    if len(words) != 1:
        raise CommandError("RESTORE <name>")
    card.restore(words[0])
    return f"restored {words[0]}" + (" (the card runs again)" if card.running else "")


def _snapshots(card: UrdosCard, _words: list[str]) -> str:
    return "\n".join(card.snapshots()) or "(no snapshots)"


def _refusals(answer: dict[str, Any]) -> list[str]:
    return [f"{r.get('kind', 'refused')}: {r.get('where', '')}: {r.get('what', '')} ({r.get('clause', '')})"
            for r in answer.get("refusals", [])]


def _check(card: UrdosCard, words: list[str]) -> str:
    answer = card.check_config(words[0] if words else "")
    if answer.get("ok"):
        return f"configuration accepted: target {answer.get('target', '?')}"
    raise CommandError("\n".join(["configuration refused:"] + _refusals(answer) + ([answer["error"]] if answer.get("error") else [])))


def _build(card: UrdosCard, words: list[str]) -> str:
    answer = card.build_image(words[0] if words else "")
    if not answer.get("ok"):
        raise CommandError("\n".join(["build refused:"] + _refusals(answer) + ([answer["error"]] if answer.get("error") else [])))
    lines = [f"built: store {answer['files']['store']}"]
    if answer.get("note"):
        lines.append(answer["note"])
    lines += [str(line) for line in answer.get("manifest", [])[:40]]
    return "\n".join(lines)


def _inspect(card: UrdosCard, words: list[str]) -> str:
    answer = card.inspect(words[0] if words else "")
    if not answer.get("ok"):
        raise CommandError("\n".join(["inspect refused:"] + _refusals(answer) + ([answer["error"]] if answer.get("error") else [])))
    return "\n".join([f"kind {answer.get('kind', '?')}"] + [str(line) for line in answer.get("lines", [])[:200]])


def _backend(_card: UrdosCard, words: list[str]) -> str:
    try:
        from yggdrasim_common import card_backend as cb
    except ImportError as error:
        raise CommandError("BACKEND needs YggdraSIM") from error
    if not words:
        return f"card backend {cb.get_card_backend()} ({cb.describe_card_backend()})"
    wanted = words[0].lower()
    if not cb.is_known_card_backend(wanted):
        known = ", ".join(row["name"] for row in cb.available_card_backends())
        raise CommandError(f"BACKEND <name>: one of {known}")
    # Saved as the launcher's Card Backend menu saves it.
    cb.set_card_backend(wanted, persist=True)
    return f"card backend {cb.get_card_backend()} ({cb.describe_card_backend()})"


def _apdu(card: UrdosCard, words: list[str]) -> str:
    if len(words) != 1:
        raise CommandError("APDU <hex>")
    try:
        command = bytes.fromhex(words[0])
    except ValueError as error:
        raise CommandError("APDU <hex>: an even number of hex digits") from error
    connection = card.connect()
    try:
        data, sw1, sw2 = connection.transmit(list(command))
    finally:
        connection.disconnect()
    return f"{bytes(data).hex().upper()} {sw1:02X}{sw2:02X}".strip()


_BUILDER: dict[str, Any] = {}


def _builder(card: UrdosCard, words: list[str]) -> str:
    """urdos-build's own GUI: its server in this process, on 127.0.0.1, its address answered."""
    if words and words[0].upper() == "STOP":
        server = _BUILDER.pop("server", None)
        if server is None:
            return "the builder is not running"
        server.shutdown()
        return "builder stopped"
    if "server" in _BUILDER:
        return f"builder at {_BUILDER['url']}"
    card._api()
    from urdos_build import gui

    config = card.settings.config
    server, _state, url = gui.serve(pathlib.Path(config).expanduser() if config else None, mkimage=card.mkimage_path)
    _BUILDER.update(server=server, url=url)
    return f"builder at {url}\n(open it in a browser; the token after '#' is this launch's; BUILDER STOP ends it)"


COMMANDS: dict[str, Command] = {c.name: c for c in (
    Command("STATUS", "STATUS", "The card's mode, process, power, handles, store and snapshots.", "Card", _status),
    Command("SET", "SET [<name> <value>]", "Show or change a setting (mode, config, store, host, mkimage, vpcd, vpcd_reader, device, t1).", "Card", _set),
    Command("START", "START", "Start urdos-host in the mode the settings name.", "Life", _start),
    Command("STOP", "STOP", "Stop urdos-host (power off, end of input, then its own PID).", "Life", _stop),
    Command("RESET", "RESET", "A warm reset of the card.", "Life", _reset),
    Command("FACTORY-RESET", "FACTORY-RESET", "Write the image as built back over the store.", "Life", _factory_reset),
    Command("SNAPSHOT", "SNAPSHOT <name>", "Copy the store file as it stands.", "Life", _snapshot),
    Command("RESTORE", "RESTORE <name>", "Put a snapshot back as the store (the card is restarted).", "Life", _restore),
    Command("SNAPSHOTS", "SNAPSHOTS", "List the snapshots.", "Life", _snapshots),
    Command("CHECK", "CHECK [<config.toml>]", "urdos-build's check of a configuration: every refusal with its clause.", "Image", _check),
    Command("BUILD", "BUILD [<config.toml>]", "urdos-build into the card's store (and its pristine copy); no board file.", "Image", _build),
    Command("INSPECT", "INSPECT [<file>]", "urdos-build's view of a store, image or order (default the card's store).", "Image", _inspect),
    Command("BUILDER", "BUILDER [STOP]", "urdos-build's own GUI on 127.0.0.1: its address.", "Image", _builder),
    Command("BACKEND", "BACKEND [urdos|sim|reader]", "Show or switch YggdraSIM's card backend.", "Card", _backend),
    Command("APDU", "APDU <hex>", "Send one command APDU on a handle of its own.", "Card", _apdu),
)}


def help_text() -> str:
    width = max(len(c.usage) for c in COMMANDS.values())
    return "\n".join(f"{c.usage.ljust(width)}  {c.summary}" for c in COMMANDS.values())


def execute(card: UrdosCard, line: str) -> str:
    text = str(line or "").strip()
    if not text:
        return ""
    try:
        words = shlex.split(text)
    except ValueError as error:
        raise CommandError(f"cannot read the line: {error}") from error
    verb = words[0].upper()
    if verb == "HELP":
        return help_text()
    command = COMMANDS.get(verb)
    if command is None:
        raise CommandError(f"no command {words[0]!r}; HELP lists them")
    try:
        return command.run(card, words[1:])
    except CommandError:
        raise
    except (CardError, ValueError, OSError) as error:
        raise CommandError(str(error)) from error
