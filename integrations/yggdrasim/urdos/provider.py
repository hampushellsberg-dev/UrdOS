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
"""The UrdOS capability, fanned out to YggdraSIM's card backend selector, its launcher menu and its GUI.

extend_target recognises the targets by class name, as YggdraSIM's plugin contract has it: CardBackendRegistry (for
the backend "urdos"), LauncherMenu (the entry "U", an interactive shell on commands.py) and PluginConsoleRegistry (the
GUI module: a console whose actions, command line and log are the same command language). One UrdosCard serves all
three, so the GUI, the shell and the shells YggdraSIM runs on the backend see one card.
"""
from __future__ import annotations

import sys
import threading
from typing import Any, TextIO

from . import commands
from .card import MODES, UrdosCard

CAPABILITY_NAME = "urdos.card.v1"
LAUNCHER_KEY = "U"
LAUNCHER_LABEL = "UrdOS card - image, life and backend"
CONSOLE_ID = "urdos"
READER_NAME = "UrdOS Card"


class UrdosConsole:
    """The GUI module: YggdraSIM's generic console view renders this manifest; every call is the command language."""

    def __init__(self, card: UrdosCard) -> None:
        self._card = card
        self._transition = threading.Lock()

    @staticmethod
    def manifest() -> dict[str, Any]:
        mode_options = [{"value": mode, "label": label} for mode, label in
                        (("process", "process: urdos-host as a child, no PC/SC"),
                         ("vpcd", "vpcd: behind the virtual reader"),
                         ("usb", "usb: the board over its USB link"))]
        assert [o["value"] for o in mode_options] == list(MODES)
        backend_options = [{"value": "urdos", "label": "UrdOS"}, {"value": "sim", "label": "SIM"}, {"value": "reader", "label": "Reader"}]
        return {
            "id": CONSOLE_ID,
            "title": "UrdOS card",
            "summary": "The UrdOS workstation card as YggdraSIM's card backend: its image from urdos-build, its process, "
                       "reset, factory reset, snapshots, and the backend switch.",
            "start": {"label": "Start the card", "fields": [
                {"name": "mode", "label": "Mode", "type": "choice", "options": mode_options, "default": "process"},
                {"name": "config", "label": "urdos-build configuration", "type": "text", "max_length": 4096,
                 "placeholder": "path of a .toml", "hint": "What BUILD and CHECK read; empty keeps the saved one."},
                {"name": "store", "label": "Store file", "type": "text", "max_length": 4096,
                 "placeholder": "the plugin's own", "hint": "The card's flash file; empty keeps the saved one."},
                {"name": "vpcd", "label": "Virtual reader address", "type": "text", "max_length": 256,
                 "placeholder": "localhost:35963", "hint": "vpcd mode: host[:port]; empty for urdos-host's default."},
                {"name": "vpcd_reader", "label": "Virtual reader name", "type": "text", "max_length": 256,
                 "placeholder": "Virtual PCD 00 00", "hint": "vpcd mode: the reader is chosen by its name."},
                {"name": "device", "label": "Board device", "type": "text", "max_length": 256,
                 "placeholder": "/dev/ttyACM0", "hint": "usb mode: the board's USB serial device."},
                {"name": "t1", "label": "T = 1", "type": "boolean", "default": False, "hint": "urdos-host --t1."},
            ]},
            "actions": [
                {"id": "status", "label": "Status", "template": "STATUS", "fields": [], "group": "Card"},
                {"id": "backend", "label": "Card backend", "template": "BACKEND {backend}", "group": "Card",
                 "fields": [{"name": "backend", "label": "Backend", "type": "choice", "options": backend_options, "default": "urdos"}]},
                {"id": "reset", "label": "Reset", "template": "RESET", "fields": [], "group": "Life"},
                {"id": "factory_reset", "label": "Factory reset", "template": "FACTORY-RESET", "fields": [], "group": "Life",
                 "hint": "The store becomes the image as built; every change the card made is gone."},
                {"id": "snapshot", "label": "Snapshot", "template": "SNAPSHOT {name}", "group": "Life",
                 "fields": [{"name": "name", "label": "Name", "type": "text", "pattern": "[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", "max_length": 64}]},
                {"id": "restore", "label": "Restore", "template": "RESTORE {name}", "group": "Life",
                 "fields": [{"name": "name", "label": "Name", "type": "text", "pattern": "[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", "max_length": 64}]},
                {"id": "snapshots", "label": "Snapshots", "template": "SNAPSHOTS", "fields": [], "group": "Life"},
                {"id": "check", "label": "Check configuration", "template": "CHECK", "fields": [], "group": "Image"},
                {"id": "build", "label": "Build image", "template": "BUILD", "fields": [], "group": "Image",
                 "hint": "urdos-build into the card's store and its pristine copy; no board file is written."},
                {"id": "inspect", "label": "Inspect store", "template": "INSPECT", "fields": [], "group": "Image"},
                {"id": "builder", "label": "Open the builder", "template": "BUILDER", "fields": [], "group": "Image",
                 "hint": "urdos-build's own window: its address on 127.0.0.1."},
            ],
            "command_line": {"placeholder": "STATUS", "hint": "The UrdOS card's command language (HELP); the launcher's U entry takes the same lines."},
            "state": {"title": "Card"},
            "pills": [{"id": "card", "label": "UrdOS"}],
            "streams": [{"id": "log", "title": "Card log", "columns": [
                {"key": "at", "label": "Time", "format": "time"},
                {"key": "kind", "label": "Kind", "width": "narrow"},
                {"key": "text", "label": "Message"}]}],
        }

    def status(self) -> dict[str, Any]:
        state = self._card.status()
        return {"available": True, "running": state["running"], "busy": "", "options": {"mode": state["mode"]},
                "log_next": self._card.log(0)["next"], "started_at": state["started_at"], "last_error": state["last_error"],
                "state": state}

    def start(self, values: dict[str, Any]) -> dict[str, Any]:
        changes: dict[str, Any] = {}
        for name in ("mode", "config", "store", "vpcd", "vpcd_reader", "device"):
            value = str(values.get(name) or "").strip()
            if value:
                changes[name] = value
        if "t1" in values:
            changes["t1"] = bool(values.get("t1"))
        with self._transition:
            if changes:
                self._card.configure(**changes)
            self._card.start()
        return self.status()

    def stop(self) -> dict[str, Any]:
        with self._transition:
            self._card.stop()
        return self.status()

    def command(self, line: str) -> dict[str, Any]:
        with self._transition:
            try:
                output = commands.execute(self._card, line)
            except commands.CommandError as error:
                raise ValueError(str(error)) from error
        return {"line": str(line or ""), "output": output}

    def stream(self, stream_id: str, after: int = 0) -> dict[str, Any]:
        if stream_id != "log":
            raise ValueError(f"no stream {stream_id!r}")
        return self._card.log(after)

    def pills(self) -> dict[str, Any]:
        state = self._card.status()
        if not state["running"]:
            return {}
        return {"card": {"value": f"{state['mode']} {'on' if state['powered'] else 'off'}", "state": "ok"}}

    @staticmethod
    def help() -> dict[str, Any]:
        groups: dict[str, list[dict[str, Any]]] = {}
        for c in commands.COMMANDS.values():
            groups.setdefault(c.group, []).append({"name": c.name, "usage": c.usage, "summary": c.summary, "aliases": []})
        return {"groups": [{"group": g, "commands": items} for g, items in groups.items()]}


def run_shell(card: UrdosCard, stdin: TextIO = sys.stdin, out: TextIO = sys.stdout) -> int:
    """The launcher entry: a prompt on the command language; EXIT or end of input returns to YggdraSIM's menu."""
    out.write("UrdOS card (HELP lists the commands; EXIT returns to the menu)\n")
    out.write(commands.execute(card, "STATUS") + "\n")
    while True:
        out.write("urdos> ")
        out.flush()
        line = stdin.readline()
        if not line:
            out.write("\n")
            return 0
        text = line.strip()
        if text.upper() in ("EXIT", "QUIT", "Q"):
            return 0
        if not text or text.startswith("#"):
            continue
        try:
            answer = commands.execute(card, text)
        except commands.CommandError as error:
            answer = f"[!] {error}"
        except Exception as error:  # noqa: BLE001 - the prompt stays up; the error is shown whole
            answer = f"[!] {type(error).__name__}: {error}"
        if answer:
            out.write(answer + "\n")


class UrdosCapability:
    CAPABILITY_NAME = CAPABILITY_NAME

    def __init__(self, card: UrdosCard | None = None) -> None:
        self._card = card
        self._card_lock = threading.Lock()
        self._console: UrdosConsole | None = None

    @property
    def card(self) -> UrdosCard:
        with self._card_lock:
            if self._card is None:
                self._card = UrdosCard()
            return self._card

    # --- the card backend ----------------------------------------------------------------------

    def _connect(self, protocol: Any = None, reader_name: str = "") -> Any:
        return self.card.connect(protocol=protocol, reader_name=reader_name)

    def _status(self) -> str:
        return self.card.status_line()

    def _atr(self) -> bytes:
        return self.card.atr()

    def _deselect(self) -> None:
        # Another backend is chosen: the card's process ends, its store stays as it is.
        self.card.stop()

    def extend_target(self, target: Any) -> None:
        name = type(target).__name__
        if name == "CardBackendRegistry":
            target.add_backend(name=commands.BACKEND_NAME, label="UrdOS", connect=self._connect, reader_name=READER_NAME,
                               status=self._status, atr=self._atr, on_deselect=self._deselect, provider=CAPABILITY_NAME)
        elif name == "LauncherMenu":
            target.add_entry(LAUNCHER_KEY, LAUNCHER_LABEL, lambda: run_shell(self.card))
        elif name == "PluginConsoleRegistry":
            if self._console is None:
                self._console = UrdosConsole(self.card)
            target.add_console(self._console)
