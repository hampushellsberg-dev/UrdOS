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

"""urdos-build's GUI builder: a basic window in the manner of YggdraSIM's GUI Command Center (a local
HTTP server that serves one page and a JSON API, shown in a pywebview window or a browser), written for
this tool on Python's standard library: no package beyond the standard library serves it, and pywebview
is used for the window when it is installed, else the page's address is printed for a browser.

The page shows the configuration as fields (tools/urdos_build/form.py) or as its TOML text, changes one setting of the text
at a time through tomledit.py, which keeps the file's comments, and runs check, build and inspect through the core
(tools/urdos_build/api.py). It never writes a board file: a Pico 2 build through the GUI makes and checks the board file in memory and
reports its size and digest; board.uf2 is written by the command line's build alone.

Its posture, after YggdraSIM's GUI server (yggdrasim_common/gui_server/auth.py): bound to 127.0.0.1 only; every /api/
request carries `Authorization: Bearer <token>`, a token drawn per launch and handed to the page in the address's
fragment (never sent in a request line or logged); a Host header other than the loopback's is refused (DNS rebinding);
POST bodies are JSON of at most 1 MB; the page's CSP allows its own script and style alone.
"""
from __future__ import annotations

import hmac
import json
import os
import pathlib
import secrets
import sys
import threading
import tomllib
import webbrowser
from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, TextIO

from . import api, form, tomledit, tomlw

STATIC = pathlib.Path(__file__).resolve().parent / "gui_static"
FILES = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/form.js": ("form.js", "text/javascript; charset=utf-8"),
         "/app.css": ("app.css", "text/css; charset=utf-8")}
BODY_MAX = 1 << 20
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'"


class State:
    """What a launch holds: its token, the configuration file it opened, the urdos-mkimage it builds with, one lock so that
    two builds never run at once, and the window's own file dialog (None in a browser, which tells a page no path)."""

    def __init__(self, token: str, config: pathlib.Path | None, mkimage: pathlib.Path | None):
        self.token = token
        self.config = config
        self.mkimage = mkimage
        self.lock = threading.Lock()
        self.pick: Callable[[str, pathlib.Path], str | None] | None = None


def request_path(text: Any, what: str) -> pathlib.Path:
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f"{what}: a path")
    return pathlib.Path(text).expanduser()


def moved(text: str, old: pathlib.Path, new: pathlib.Path) -> tuple[str, bool]:
    """The configuration's text for another folder: its relative paths name the same files from there. Returns the text and
    whether its comments were kept."""
    kept = True
    if old.resolve() == new.resolve():
        return text, kept
    for place, path in form.files(tomllib.loads(text)):
        if not path or pathlib.Path(path).expanduser().is_absolute():
            continue
        target = old.resolve() / path
        try:
            path = os.path.relpath(target, new.resolve())
        except ValueError:  # another drive: no relative path leads there
            path = str(target)
        answer = tomledit.apply(text, place, pathlib.Path(path).as_posix(), False)
        text, kept = answer["text"], kept and answer["comments_kept"]
    return text, kept


def write_config(path: pathlib.Path, text: str) -> None:
    """The file whole or not at all. It can hold key values: a new one is its owner's alone, one that is there keeps its mode."""
    temp = path.with_name(path.name + ".saving")
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    temp.unlink(missing_ok=True)
    try:
        with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
            file.write(text)
        temp.chmod(mode)
        temp.replace(path)
    except OSError:
        temp.unlink(missing_ok=True)
        raise


def folder_of(state: State, body: dict[str, Any], key: str = "path") -> pathlib.Path:
    """The folder a configuration's relative paths start from: its file's, else that of the one opened last, else the working folder."""
    if body.get(key):
        return request_path(body[key], key).resolve().parent
    return state.config.resolve().parent if state.config else pathlib.Path.cwd()


def handle(state: State, route: str, body: dict[str, Any]) -> dict[str, Any]:
    """One API call: the route and its JSON body to the core's answer. Testable without a server."""
    if route == "/api/health":
        return {"ok": True, "exit": 0, "tool": "urdos-build", "api": api.API_VERSION,
                "config": str(state.config) if state.config else None, "pick": state.pick is not None, "folder": str(folder_of(state, {}))}
    if route == "/api/form":
        return {"ok": True, "exit": 0, "sections": form.sections(), "new": form.NEW}
    if route == "/api/example":
        return {"ok": True, "exit": 0, "text": api.example()}
    if route == "/api/open":
        path = request_path(body.get("path"), "open")
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as error:
            return api.failed(error)
        except UnicodeDecodeError:
            return api.failed(f"{path.name} is no text: a configuration is a TOML file")
        state.config = path
        return {"ok": True, "exit": 0, "path": str(path), "text": text}
    if route == "/api/save":
        path = request_path(body.get("path"), "save")
        text = body.get("text")
        if path.suffix != ".toml" or not isinstance(text, str):
            return {"ok": False, "exit": api.EXIT_USAGE, "error": "save: a path ending in .toml and the text", "refusals": []}
        own = "from" not in body and state.config is not None and state.config.resolve() == path.resolve()
        if path.exists() and not own and not body.get("replace", False):
            return api.failed(f"{path} is there already and is not the file that is open: open it first, or give another name")
        check = api.check(text, base=path.resolve().parent)
        if check["refusals"] and check["refusals"][0]["clause"] == "TOML v1.0.0":
            return check  # not TOML: not saved
        kept = True
        try:
            if "from" in body:  # saved under another name: its files are named from the new folder
                text, kept = moved(text, folder_of(state, body, "from"), path.resolve().parent)
                check = api.check(text, base=path.resolve().parent)
            write_config(path, text)
        except OSError as error:
            return api.failed(error)
        state.config = path
        return {"ok": True, "exit": 0, "path": str(path), "text": text, "comments_kept": kept, "refusals_at_save": len(check["refusals"])}
    if route in ("/api/read", "/api/edit"):
        # What the text says, or the text with one setting changed: `where` as a refusal names it, `value`, or `remove`.
        text = body.get("text")
        if not isinstance(text, str) or (route == "/api/edit" and not isinstance(body.get("where"), str)):
            return {"ok": False, "exit": api.EXIT_USAGE, "error": f"{route[5:]}: the configuration's text", "refusals": []}
        try:
            if route == "/api/read":
                return {"ok": True, "exit": 0, "values": tomllib.loads(text)}
            return {"ok": True, "exit": 0, **tomledit.apply(text, body["where"], body.get("value"), bool(body.get("remove", False)))}
        except tomllib.TOMLDecodeError as error:
            return api.refused([api.Refusal("<text>", f"is no TOML: {error}", "TOML v1.0.0")])
    if route == "/api/pick":
        if state.pick is None or body.get("kind") not in ("open", "folder", "config", "save"):
            return {"ok": False, "exit": api.EXIT_USAGE, "error": "pick: no file dialog here", "refusals": []}
        near = folder_of(state, body)
        got = state.pick(body["kind"], near)
        if got and body["kind"] == "save":
            # The dialog asked before it gave a name that is there already; a name that gets its ending here was not asked about.
            named = got.endswith(".toml")
            return {"ok": True, "exit": 0, "path": got if named else got + ".toml", "replace": named}
        if got and body.get("relative") and pathlib.Path(got).is_relative_to(near):
            got = str(pathlib.Path(got).relative_to(near))  # as the configuration names its files: from its own folder
        return {"ok": True, "exit": 0, "path": got}
    if route == "/api/format":
        # The text as tomlw writes it (comments not kept): what SAVE of the shell would write.
        text = body.get("text")
        if not isinstance(text, str):
            return {"ok": False, "exit": api.EXIT_USAGE, "error": "format: the text", "refusals": []}
        try:
            return {"ok": True, "exit": 0, "text": tomlw.dumps(tomllib.loads(text))}
        except tomllib.TOMLDecodeError as error:
            return api.refused([api.Refusal("<text>", f"is no TOML: {error}", "TOML v1.0.0")])
    if route in ("/api/check", "/api/build"):
        text = body.get("text")
        if not isinstance(text, str):
            return {"ok": False, "exit": api.EXIT_USAGE, "error": f"{route[5:]}: the configuration's text", "refusals": []}
        base = folder_of(state, body)
        pending = bool(body.get("isdr_keys_card_pending", False))
        if route == "/api/check":
            return api.check(text, base=base, isdr_keys_card_pending=pending)
        out = request_path(body.get("out"), "build: out")
        if not state.lock.acquire(blocking=False):
            return {"ok": False, "exit": api.EXIT_FAILED, "error": "a build runs already", "refusals": []}
        try:
            # write_board stays False: the GUI never writes a board file.
            answer = api.build(text, out, base=base, mkimage=state.mkimage, dry_run=bool(body.get("dry_run", False)),
                               isdr_keys_card_pending=pending, write_board=False)
            if answer["ok"] and body.get("keep_config", False):
                if not answer["dry_run"]:
                    write_config(out / "card.toml", moved(text, base, out)[0])
                answer["files"]["configuration"] = str(out / "card.toml")
            return answer
        finally:
            state.lock.release()
    if route == "/api/inspect":
        return api.inspect(request_path(body.get("path"), "inspect"))
    return {"ok": False, "exit": api.EXIT_USAGE, "error": f"no route {route}", "refusals": []}


def make_handler(state: State, port_of: list[int]) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "urdos-build"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # nothing logged: a request line could name a path the user keeps private

        def send(self, status: int, data: bytes, kind: str, extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def json(self, status: int, value: dict[str, Any]) -> None:
            self.send(status, json.dumps(value, default=str).encode(), "application/json")

        def host_ok(self) -> bool:
            host = self.headers.get("Host", "")
            return host in (f"127.0.0.1:{port_of[0]}", f"localhost:{port_of[0]}")

        def token_ok(self) -> bool:
            given = self.headers.get("Authorization", "")
            return given.startswith("Bearer ") and hmac.compare_digest(given[7:].encode(), state.token.encode())

        def gate(self) -> bool:
            if not self.host_ok():
                self.json(HTTPStatus.FORBIDDEN, {"ok": False, "exit": api.EXIT_USAGE, "error": "this server answers 127.0.0.1 alone"})
                return False
            if self.path.startswith("/api/") and not self.token_ok():
                self.json(HTTPStatus.UNAUTHORIZED, {"ok": False, "exit": api.EXIT_USAGE, "error": "no token, or a wrong one"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if not self.gate():
                return
            route = self.path.split("?", 1)[0]
            if route in FILES:
                name, kind = FILES[route]
                self.send(HTTPStatus.OK, (STATIC / name).read_bytes(), kind)
            elif route in ("/api/health", "/api/example", "/api/form"):
                self.json(HTTPStatus.OK, handle(state, route, {}))
            else:
                self.json(HTTPStatus.NOT_FOUND, {"ok": False, "exit": api.EXIT_USAGE, "error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self.gate():
                return
            if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
                self.json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"ok": False, "exit": api.EXIT_USAGE, "error": "JSON only"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 <= length <= BODY_MAX:
                self.json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "exit": api.EXIT_USAGE, "error": "a body of at most 1 MB"})
                return
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("a JSON object")
                answer = handle(state, self.path.split("?", 1)[0], body)
            except ValueError as error:
                answer = {"ok": False, "exit": api.EXIT_USAGE, "error": str(error), "refusals": []}
            except Exception as error:  # noqa: BLE001  (an answer, never a dropped connection)
                answer = api.failed(f"{type(error).__name__}: {error}")
            self.json(HTTPStatus.OK, answer)

        def do_PUT(self) -> None:  # noqa: N802
            self.json(HTTPStatus.METHOD_NOT_ALLOWED, {"ok": False, "exit": api.EXIT_USAGE, "error": "GET or POST"})

        do_DELETE = do_PUT

    return Handler


def serve(config: pathlib.Path | None = None, *, port: int = 0, mkimage: pathlib.Path | None = None,
          token: str | None = None) -> tuple[ThreadingHTTPServer, State, str]:
    """The server on 127.0.0.1 (port 0: one the system picks), started in a thread; returns it, its state and the page's
    address with the token in its fragment. The caller ends it with server.shutdown()."""
    state = State(token or secrets.token_urlsafe(32), config, mkimage)
    port_of = [0]
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(state, port_of))
    server.daemon_threads = True
    port_of[0] = server.server_address[1]
    threading.Thread(target=server.serve_forever, name="urdos-build-gui", daemon=True).start()
    return server, state, f"http://127.0.0.1:{port_of[0]}/#token={state.token}"


def window_pick(webview: Any, window: Any) -> Callable[[str, pathlib.Path], str | None]:
    """The window's own dialog for a file or a folder: the page gets the one path the user picked, and no listing."""
    def pick(kind: str, near: pathlib.Path) -> str | None:
        toml = ("Image configuration (*.toml)",)
        more: dict[str, Any] = {"save": {"save_filename": "card.toml", "file_types": toml},
                                "config": {"file_types": toml + ("All files (*.*)",)}}.get(kind, {})
        dialog = {"folder": webview.FOLDER_DIALOG, "save": webview.SAVE_DIALOG}.get(kind, webview.OPEN_DIALOG)
        got = window.create_file_dialog(dialog, directory=str(near), **more)
        return str(got if isinstance(got, str) else got[0]) if got else None
    return pick


def launch(config: pathlib.Path | None, *, port: int = 0, window: bool = True, mkimage: pathlib.Path | None = None,
           out: TextIO = sys.stdout) -> int:
    """`urdos_build.py gui`: the server, then the window (pywebview) or the address for a browser."""
    server, state, url = serve(config, port=port, mkimage=mkimage)
    try:
        if window:
            try:
                import webview  # type: ignore[import-not-found]
            except ImportError:
                window = False
                # The packaged program carries no pywebview: the page opens in the user's browser.
                if not (getattr(sys, "frozen", False) and webbrowser.open(url)):
                    out.write("urdos-build: pywebview is not installed: open this address in a browser\n")
            else:
                state.pick = window_pick(webview, webview.create_window("urdos-build", url, width=1440, height=860))
                webview.start()
                return 0
        out.write(f"urdos-build GUI at {url}\n(the token after '#' is this launch's; Ctrl-C ends it)\n")
        out.flush()
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
    return 0
