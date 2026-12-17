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
"""The UrdOS card YggdraSIM drives: urdos-host as a child process, its store file and its life.

Modes:

  process  urdos-host --flash <store> [--t1] --stdin: the default. One line per command on the child's standard input
           (ports/host/main.c serve_stdin: "on", "off", "reset", "atr" or a command APDU in hex), one line per answer.
  vpcd     urdos-host --flash <store> [--t1] --vpcd [host[:port]] --stay: the card behind the virtual reader (vpcd),
           for tools outside YggdraSIM; YggdraSIM reaches it through PC/SC by the reader's name, never by an index.
  usb      urdos-host --link <device> --stdin: the card on the board at the end of the USB link (docs/usb-link.md), its
           ATR and APDUs through urdos-host. The store is on the board: no snapshot, restore or factory reset here.

The card's store is a flash file (urdos-host --flash): what the card writes is in the file after every
operation, so the card keeps its state across starts, and a snapshot is a copy of the file taken between
two commands. The image comes from urdos-build (tools/urdos_build/api.py); a build keeps its store as the
pristine copy that a factory reset writes back. The child is stopped by its own process (Popen.terminate
and kill act on its PID), never by a name (a stop by name once reached a test's own process).

Handles: YggdraSIM opens one connection per session and the reader list may open another; they share the card. The first
handle powers the card on, the last one closing powers it off, so a reconnect after every handle closed is a cold start
(the SCP11 transport's command boundary), and a second handle never resets the card under the first.
"""
from __future__ import annotations

import atexit
import collections
import dataclasses
import json
import os
import pathlib
import re
import select
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable

MODES = ("process", "vpcd", "usb")
DEFAULT_MODE = "process"
DEFAULT_VPCD_READER = "Virtual PCD 00 00"
SNAPSHOT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
ANSWER_TIMEOUT_S = 60.0
START_TIMEOUT_S = 10.0
STOP_TIMEOUT_S = 5.0
LOG_LIMIT = 1000
STATE_ENV = "URDOS_YGGDRASIM_STATE"
TREE_ENV = "URDOS_TREE"
# A file the card's commands and answers are appended to, in hex, one exchange a line (test values only: nothing else
# reaches this card); unset, nothing is written.
TRACE_ENV = "URDOS_YGGDRASIM_TRACE"

# This file is integrations/yggdrasim/urdos/card.py of the UrdOS tree (the plugin folder is linked into YggdraSIM's
# runtime root, and resolve() follows the link back here).
DEFAULT_TREE = pathlib.Path(__file__).resolve().parents[3]


class CardError(RuntimeError):
    """The card or its process refused or failed; the message says what to do."""


def urdos_tree() -> pathlib.Path:
    configured = os.environ.get(TREE_ENV, "").strip()
    return pathlib.Path(configured).expanduser().resolve() if configured else DEFAULT_TREE


def default_state_dir() -> pathlib.Path:
    """Where the plugin keeps its settings, store and snapshots: $URDOS_YGGDRASIM_STATE, else YggdraSIM's workspace."""
    configured = os.environ.get(STATE_ENV, "").strip()
    if configured:
        return pathlib.Path(configured).expanduser()
    try:
        from yggdrasim_common.runtime_paths import workspace_path
    except ImportError:
        return pathlib.Path.home() / ".urdos" / "yggdrasim"
    return pathlib.Path(workspace_path("urdos"))


@dataclasses.dataclass
class Settings:
    mode: str = DEFAULT_MODE
    config: str = ""                 # the urdos-build configuration (TOML) a BUILD uses
    store: str = ""                  # the card's store file; empty: <state>/card/store.flash
    host: str = ""                   # urdos-host; empty: <tree>/build/host/urdos-host
    mkimage: str = ""                # urdos-mkimage; empty: <tree>/build/host/urdos-mkimage
    vpcd: str = ""                   # host[:port] of the virtual reader; empty: urdos-host's default
    vpcd_reader: str = DEFAULT_VPCD_READER
    device: str = ""                 # the board's USB serial device (usb mode)
    t1: bool = False                 # the card offers and runs T = 1 (urdos-host --t1)

    def check(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"mode {self.mode!r}: one of {', '.join(MODES)}")
        if not isinstance(self.t1, bool):
            raise ValueError("t1 is true or false")
        for name in ("config", "store", "host", "mkimage", "vpcd", "vpcd_reader", "device"):
            value = getattr(self, name)
            if not isinstance(value, str) or "\n" in value or len(value) > 4096:
                raise ValueError(f"{name}: a line of text")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Settings":
        known = {field.name for field in dataclasses.fields(cls)}
        unknown = sorted(set(data) - known)
        if unknown:
            raise ValueError("unknown setting(s) " + ", ".join(unknown))
        settings = cls(**data)
        settings.check()
        return settings


GET_RESPONSE_LIMIT = 32


def _get_response_cla(cla: int) -> int:
    """GET RESPONSE on the command's logical channel without its secure messaging (TS 102 221 v18.4 clause 10.1.1)."""
    if cla & 0x40:
        return 0x40 | (cla & 0x0F)
    return cla & 0x03


def _with_le(command: bytes, le: int) -> bytes:
    """The command again with the Le a '6C XX' asked for: a short Le replaced, or appended where there was none."""
    if len(command) == 4:
        return command + bytes([le])
    if len(command) == 5:
        return command[:4] + bytes([le])
    lc = command[4]
    if len(command) == 5 + lc:
        return command + bytes([le])
    return command[:5 + lc] + bytes([le])


class PipeConnection:
    """A handle on the card of a pipe mode, with the pyscard methods YggdraSIM's transports call."""

    def __init__(self, card: "UrdosCard", reader_name: str) -> None:
        self._card = card
        self.reader_name = reader_name
        self._open = True

    def getATR(self) -> list[int]:
        return list(self._card.atr())

    def getProtocol(self) -> Any:
        """pyscard's protocol mask: T = 1 ('02') when urdos-host runs --t1, else T = 0 ('01'); the usb mode's link is T = 0."""
        return 0x02 if self._card.settings.t1 and self._card.settings.mode == "process" else 0x01

    def transmit(self, apdu: Any) -> tuple[list[int], int, int]:
        """One C-APDU, its whole R-APDU: on T = 0 the handle is the terminal's transport layer (TS 102 221 v18.4 clause
        7.3.1.1), as an APDU-level reader and YggdraSIM's simulator are: '61 XX' is followed by GET RESPONSE and '6C XX'
        by the command again with Le 'XX', so YggdraSIM never wraps a transport command in a secure channel. Bounded."""
        if not self._open:
            raise CardError("this UrdOS card handle is closed")
        command = bytes(apdu)
        answer = self._status_checked(self._card.apdu(command))
        data = b""
        for _ in range(GET_RESPONSE_LIMIT):
            sw1, sw2 = answer[-2], answer[-1]
            if sw1 == 0x6C and len(command) >= 4:
                command = _with_le(command, sw2)
                answer = self._status_checked(self._card.apdu(command))
                continue
            if sw1 != 0x61:
                break
            data += answer[:-2]
            answer = self._status_checked(self._card.apdu(bytes([_get_response_cla(command[0]), 0xC0, 0x00, 0x00, sw2])))
        data += answer[:-2]
        return list(data), answer[-2], answer[-1]

    @staticmethod
    def _status_checked(answer: bytes) -> bytes:
        if len(answer) < 2:
            raise CardError(f"the card answered {answer.hex().upper() or 'nothing'}: no status word")
        return answer

    def connect(self, *_args: Any, **_kwargs: Any) -> None:
        """pyscard's connect after a disconnect (YggdraSIM's reset is disconnect, then connect): the handle opens
        again; when it was the last one the card was powered off and is powered on now, a cold reset."""
        if not self._open:
            self._card._acquire()
            self._open = True

    def disconnect(self) -> None:
        if self._open:
            self._open = False
            self._card.release()


class UrdosCard:
    """One UrdOS card: its settings, its child process and its store, shared by every surface of the plugin."""

    def __init__(self, state_dir: pathlib.Path | None = None, *, tree: pathlib.Path | None = None,
                 pcsc_readers: Callable[[], Any] | None = None) -> None:
        self.state_dir = pathlib.Path(state_dir) if state_dir is not None else default_state_dir()
        self.tree = pathlib.Path(tree) if tree is not None else urdos_tree()
        # The vpcd mode's reader enumeration; the tests give their own (no PC/SC in an unmarked test).
        self._pcsc_readers = pcsc_readers
        self._lock = threading.RLock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._buffer = b""
        self._powered = False
        self._handles = 0
        self._atr = b""
        self._apdus = 0
        self._started_at: float | None = None
        self._last_error = ""
        self._stderr_path: pathlib.Path | None = None
        self._log: collections.deque[tuple[int, float, str, str]] = collections.deque(maxlen=LOG_LIMIT)
        self._log_seq = 0
        self._atexit_registered = False
        self.settings = self._load_settings()

    # --- settings and paths --------------------------------------------------------------------

    @property
    def settings_path(self) -> pathlib.Path:
        return self.state_dir / "settings.json"

    def _load_settings(self) -> Settings:
        try:
            data = json.loads(self.settings_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return Settings()
        except (OSError, ValueError) as error:
            self._note("error", f"settings {self.settings_path} not read ({error}); defaults used")
            return Settings()
        try:
            return Settings.from_dict(data if isinstance(data, dict) else {})
        except (TypeError, ValueError) as error:
            self._note("error", f"settings {self.settings_path} refused ({error}); defaults used")
            return Settings()

    def configure(self, **changes: Any) -> Settings:
        """Change settings (saved at once); a running card keeps its process until the next start."""
        with self._lock:
            data = dataclasses.asdict(self.settings)
            for name, value in changes.items():
                if name not in data:
                    raise ValueError(f"unknown setting {name!r}")
                data[name] = value
            settings = Settings.from_dict(data)
            self.state_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.settings_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(dataclasses.asdict(settings), indent=2, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(tmp, self.settings_path)
            self.settings = settings
            return settings

    def _path(self, value: str, default: pathlib.Path) -> pathlib.Path:
        return pathlib.Path(value).expanduser() if value else default

    @property
    def store_path(self) -> pathlib.Path:
        return self._path(self.settings.store, self.state_dir / "card" / "store.flash")

    @property
    def pristine_path(self) -> pathlib.Path:
        return self.store_path.with_name(self.store_path.name + ".pristine")

    @property
    def snapshots_dir(self) -> pathlib.Path:
        return self.state_dir / "snapshots"

    @property
    def host_path(self) -> pathlib.Path:
        return self._path(self.settings.host, self.tree / "build" / "host" / "urdos-host")

    @property
    def mkimage_path(self) -> pathlib.Path:
        return self._path(self.settings.mkimage, self.tree / "build" / "host" / "urdos-mkimage")

    # --- the log the GUI and the shell show -----------------------------------------------------

    def _note(self, kind: str, text: str) -> None:
        with self._lock:
            self._log_seq += 1
            self._log.append((self._log_seq, time.time(), kind, text[:2000]))
            if kind == "error":
                self._last_error = text[:2000]

    def log(self, after: int = 0) -> dict[str, Any]:
        with self._lock:
            entries = [{"seq": seq, "at": at, "kind": kind, "text": text} for seq, at, kind, text in self._log if seq > int(after)]
            return {"entries": entries, "next": self._log_seq}

    # --- the child process ------------------------------------------------------------------------

    @property
    def running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    @property
    def pid(self) -> int | None:
        with self._lock:
            return self._proc.pid if self.running and self._proc is not None else None

    def argv(self) -> list[str]:
        """The command line of the mode the settings name."""
        s = self.settings
        if s.mode == "usb":
            if not s.device:
                raise CardError("usb mode needs the board's device: SET device /dev/ttyACM<n>")
            return [str(self.host_path), "--link", s.device, "--stdin"]
        argv = [str(self.host_path), "--flash", str(self.store_path)]
        if s.t1:
            argv.append("--t1")
        if s.mode == "vpcd":
            argv.append("--vpcd")
            if s.vpcd:
                argv.append(s.vpcd)
            argv.append("--stay")
        else:
            argv.append("--stdin")
        return argv

    def start(self) -> dict[str, Any]:
        with self._lock:
            if self.running:
                return self.status()
            self._reap()
            if not self.host_path.is_file():
                raise CardError(f"urdos-host is not at {self.host_path}: build UrdOS first (meson, ninja), or SET host")
            if self.settings.mode != "usb" and not self.store_path.is_file():
                raise CardError(f"no card store at {self.store_path}: BUILD an image first, or SET store to a store file")
            argv = self.argv()
            self.state_dir.mkdir(parents=True, exist_ok=True)
            self._stderr_path = self.state_dir / "urdos-host.stderr"
            with open(self._stderr_path, "wb") as stderr:
                pipe = subprocess.PIPE if self.settings.mode != "vpcd" else subprocess.DEVNULL
                self._proc = subprocess.Popen(argv, stdin=pipe, stdout=pipe, stderr=stderr, bufsize=0,
                                              start_new_session=True, close_fds=True)
            self._buffer = b""
            self._powered = False
            self._atr = b""
            self._started_at = time.time()
            if not self._atexit_registered:
                # The child of a vpcd mode reads no input, so the end of YggdraSIM would not end it: stop it at exit.
                atexit.register(self._stop_at_exit)
                self._atexit_registered = True
            self._note("life", f"started pid {self._proc.pid}: {' '.join(argv)}")
            try:
                if self.settings.mode == "vpcd":
                    # urdos-host ends at once when no virtual reader takes it; with --stay it waits for one.
                    time.sleep(0.3)
                    if self._proc.poll() is not None:
                        raise CardError(f"urdos-host ended with {self._proc.returncode}: {self._stderr_tail()}")
                else:
                    self._atr = self._ask_hex("atr")
            except Exception:
                self._kill()
                raise
            return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            if self._proc is None:
                return self.status()
            proc = self._proc
            if proc.poll() is None and proc.stdin is not None:
                # The card is taken out as from a reader: power off, then end of input ends serve_stdin.
                try:
                    if self._powered:
                        proc.stdin.write(b"off\n")
                    proc.stdin.close()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=STOP_TIMEOUT_S)
                except subprocess.TimeoutExpired:
                    pass
            self._kill()
            return self.status()

    def _stop_at_exit(self) -> None:
        try:
            self.stop()
        except Exception:  # noqa: BLE001 - the interpreter is ending; nothing is left to tell
            pass

    def _kill(self) -> None:
        """End the child by its own PID (terminate, then kill), and forget it."""
        proc = self._proc
        if proc is None:
            return
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=STOP_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=STOP_TIMEOUT_S)
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        self._note("life", f"stopped pid {proc.pid} (exit {proc.returncode})")
        self._proc = None
        self._powered = False
        self._handles = 0
        self._buffer = b""

    def _reap(self) -> None:
        """A child that ended by itself (a lost link, a crash) is forgotten, with what it said."""
        if self._proc is not None and self._proc.poll() is not None:
            self._note("error", f"urdos-host pid {self._proc.pid} ended with {self._proc.returncode}: {self._stderr_tail()}")
            self._kill()

    def _stderr_tail(self) -> str:
        try:
            return " ".join((self._stderr_path or pathlib.Path("/nonexistent")).read_text(errors="replace").split()[-40:])
        except OSError:
            return ""

    # --- the pipe protocol of urdos-host --stdin --------------------------------------------------

    def _pipe_mode(self) -> None:
        if self.settings.mode == "vpcd":
            raise CardError("in vpcd mode the card is reached through its virtual reader, not a pipe")

    def _send(self, line: str) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.poll() is not None:
            self._reap()
            raise CardError("the UrdOS card is not running: START it")
        try:
            proc.stdin.write(line.encode("ascii") + b"\n")
        except OSError as error:
            self._reap()
            raise CardError(f"urdos-host does not take input: {error}") from error

    def _read_line(self, timeout: float = ANSWER_TIMEOUT_S) -> str:
        proc = self._proc
        assert proc is not None and proc.stdout is not None
        deadline = time.monotonic() + timeout
        while b"\n" not in self._buffer:
            left = deadline - time.monotonic()
            if left <= 0:
                raise CardError(f"urdos-host gave no answer in {timeout:.0f} s")
            ready, _w, _x = select.select([proc.stdout], [], [], min(left, 1.0))
            if not ready:
                continue
            chunk = os.read(proc.stdout.fileno(), 65536)
            if not chunk:
                self._reap()
                raise CardError("urdos-host ended")
            self._buffer += chunk
            if len(self._buffer) > 1 << 20:
                raise CardError("urdos-host sent a line longer than any answer")
        line, _sep, self._buffer = self._buffer.partition(b"\n")
        return line.decode("ascii", errors="replace").strip()

    def _ask_hex(self, line: str) -> bytes:
        self._send(line)
        answer = self._read_line()
        if answer == "!link":
            self._note("error", "the link to the board is lost (urdos-host answered !link)")
            self._reap()
            raise CardError("the link to the board is lost")
        if answer == "?":
            raise ValueError(f"urdos-host refused the line {line[:40]!r}")
        try:
            return bytes.fromhex(answer)
        except ValueError as error:
            raise CardError(f"urdos-host answered {answer[:80]!r}") from error

    def _power(self, word: str) -> None:
        """on, off or reset: no answer on success; a lost link shows at the next line, so the ATR is asked after."""
        self._send(word)
        self._atr = self._ask_hex("atr")
        self._powered = word != "off"

    # --- what the connections and the commands call -----------------------------------------------

    def connect(self, protocol: Any = None, reader_name: str = "") -> Any:
        """A handle on the card (YggdraSIM's backend ``connect``), starting it if it is not running."""
        del protocol
        with self._lock:
            if not self.running:
                self.start()
            if self.settings.mode == "vpcd":
                # The virtual reader shows the card a moment after urdos-host connected to it.
                deadline = time.monotonic() + START_TIMEOUT_S
                while True:
                    try:
                        return self._pcsc_connection()
                    except Exception:  # noqa: BLE001 - PC/SC's own errors while the card arrives; the last one is raised
                        if time.monotonic() > deadline or not self.running:
                            raise
                        time.sleep(0.25)
            self._acquire()
            return PipeConnection(self, reader_name)

    def _acquire(self) -> None:
        """One more handle of a pipe mode: the first powers the card on, a further one leaves it as it is."""
        with self._lock:
            if not self.running:
                self.start()
            if self._handles == 0 and not self._powered:
                self._power("on")
                self._note("card", "power on, ATR " + self._atr.hex().upper())
            self._handles += 1

    def release(self) -> None:
        with self._lock:
            if self._handles > 0:
                self._handles -= 1
            if self._handles == 0 and self._powered and self.running:
                try:
                    self._power("off")
                    self._note("card", "power off (the last handle closed)")
                except CardError as error:
                    self._note("error", f"power off: {error}")

    def atr(self) -> bytes:
        """The card's ATR without a handle (the reader list); starts the card if it is not running."""
        with self._lock:
            if self.settings.mode == "vpcd":
                connection = self.connect()
                try:
                    return bytes(connection.getATR())
                finally:
                    connection.disconnect()
            if not self.running:
                self.start()
            if not self._atr:
                self._atr = self._ask_hex("atr")
            return self._atr

    def apdu(self, command: bytes) -> bytes:
        with self._lock:
            self._pipe_mode()
            if not self._powered:
                raise CardError("the card is off: open a handle (connect) first")
            answer = self._ask_hex(command.hex().upper())
            self._apdus += 1
            trace = os.environ.get(TRACE_ENV, "").strip()
            if trace:
                with open(trace, "a", encoding="ascii") as out:
                    out.write(f"{command.hex().upper()} -> {answer.hex().upper()}\n")
            if not answer:
                raise CardError("the card gave no answer (it is off)")
            return answer

    def reset(self) -> dict[str, Any]:
        """A warm reset of a powered card (TS 102 221 clause 6.2); a card that is off is powered on and off again."""
        with self._lock:
            if self.settings.mode == "vpcd":
                connection = self._pcsc_connection()
                try:
                    connection.reset()
                finally:
                    connection.disconnect()
                self._note("card", "reset through the virtual reader")
                return self.status()
            if not self.running:
                raise CardError("the UrdOS card is not running: START it")
            if self._powered:
                self._power("reset")
            else:
                self._power("on")
                self._power("off")
            self._note("card", "reset, ATR " + self._atr.hex().upper())
            return self.status()

    # --- images, factory reset, snapshots ----------------------------------------------------------

    def _api(self) -> Any:
        tools = str(self.tree / "tools")
        if tools not in sys.path:
            sys.path.insert(0, tools)
        from urdos_build import api

        return api

    def check_config(self, config: str = "") -> dict[str, Any]:
        path = pathlib.Path(config or self.settings.config).expanduser()
        if not str(path) or not path.is_file():
            raise CardError(f"no urdos-build configuration at {path}: SET config <file.toml>")
        return self._api().check(path)

    def build_image(self, config: str = "") -> dict[str, Any]:
        """urdos-build into a scratch folder; its store becomes the card's store and the pristine copy."""
        path = pathlib.Path(config or self.settings.config).expanduser()
        if not str(path) or not path.is_file():
            raise CardError(f"no urdos-build configuration at {path}: SET config <file.toml>")
        self.state_dir.mkdir(parents=True, exist_ok=True)
        out = pathlib.Path(tempfile.mkdtemp(prefix="build-", dir=self.state_dir))
        try:
            answer = self._api().build(path, out, mkimage=self.mkimage_path)
            if answer.get("ok"):
                store = pathlib.Path(answer["files"]["store"])
                with self._lock:
                    was_running = self.running
                    if self.settings.mode == "usb":
                        answer["note"] = "usb mode: the store is the board's; the image is kept as the pristine copy only"
                    else:
                        self.stop()
                    self.store_path.parent.mkdir(parents=True, exist_ok=True)
                    _copy_private(store, self.pristine_path)
                    if self.settings.mode != "usb":
                        _copy_private(store, self.store_path)
                    self._note("life", f"image built from {path}: store {self.store_path}")
                    if was_running and self.settings.mode != "usb":
                        self.start()
                answer["files"] = {"store": str(self.store_path), "pristine": str(self.pristine_path)}
            return answer
        finally:
            shutil.rmtree(out, ignore_errors=True)

    def inspect(self, path: str = "") -> dict[str, Any]:
        return self._api().inspect(pathlib.Path(path).expanduser() if path else self.store_path)

    def _store_mode(self, what: str) -> None:
        if self.settings.mode == "usb":
            raise CardError(f"{what}: in usb mode the store is on the board, not in a file here")

    def factory_reset(self) -> dict[str, Any]:
        with self._lock:
            self._store_mode("FACTORY-RESET")
            if not self.pristine_path.is_file():
                raise CardError(f"no pristine image at {self.pristine_path}: BUILD one first")
            was_running = self.running
            self.stop()
            _copy_private(self.pristine_path, self.store_path)
            self._note("life", "factory reset: the store is the image as built")
            if was_running:
                self.start()
            return self.status()

    def snapshot(self, name: str) -> dict[str, Any]:
        with self._lock:
            self._store_mode("SNAPSHOT")
            if SNAPSHOT_NAME.fullmatch(name or "") is None:
                raise ValueError(f"snapshot name {name!r}: letters, digits, '_', '.', '-', at most 64")
            if not self.store_path.is_file():
                raise CardError(f"no card store at {self.store_path}")
            self.snapshots_dir.mkdir(parents=True, exist_ok=True)
            # Under the card's lock no command is in flight: the file is as the last operation left it.
            _copy_private(self.store_path, self.snapshots_dir / f"{name}.flash")
            self._note("life", f"snapshot {name}")
            return {"snapshot": name, "path": str(self.snapshots_dir / f"{name}.flash")}

    def restore(self, name: str) -> dict[str, Any]:
        with self._lock:
            self._store_mode("RESTORE")
            if SNAPSHOT_NAME.fullmatch(name or "") is None:
                raise ValueError(f"snapshot name {name!r}: letters, digits, '_', '.', '-', at most 64")
            source = self.snapshots_dir / f"{name}.flash"
            if not source.is_file():
                raise CardError(f"no snapshot {name!r}; SNAPSHOTS lists them")
            was_running = self.running
            self.stop()
            _copy_private(source, self.store_path)
            self._note("life", f"restored snapshot {name}")
            if was_running:
                self.start()
            return self.status()

    def snapshots(self) -> list[str]:
        if not self.snapshots_dir.is_dir():
            return []
        return sorted(p.stem for p in self.snapshots_dir.glob("*.flash"))

    # --- vpcd: the card through its virtual reader, by name ----------------------------------------

    def _pcsc_connection(self) -> Any:
        readers = self._pcsc_readers
        if readers is None:
            from smartcard.System import readers as pcsc_readers

            readers = pcsc_readers
        wanted = self.settings.vpcd_reader
        for reader in readers():
            if str(reader) == wanted:
                connection = reader.createConnection()
                try:
                    from smartcard.scard import SCARD_LEAVE_CARD

                    connection.connect(disposition=SCARD_LEAVE_CARD)
                except (ImportError, TypeError):
                    connection.connect()
                return _PcscHandle(connection)
        raise CardError(f"no reader named {wanted!r}: is vpcd installed and urdos-host connected? (SET vpcd_reader)")

    # --- status ------------------------------------------------------------------------------------

    def status_line(self) -> str:
        """One line for YggdraSIM's banners: no APDU, no process started."""
        with self._lock:
            state = f"pid {self._proc.pid}" if self.running and self._proc is not None else "stopped"
            power = "on" if self._powered else "off"
            return f"{self.settings.mode}, {state}, card {power}, {self._handles} open"

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "mode": self.settings.mode,
                "running": self.running,
                "pid": self.pid,
                "powered": self._powered,
                "handles": self._handles,
                "atr": self._atr.hex().upper(),
                "apdus": self._apdus,
                "store": str(self.store_path),
                "store_present": self.store_path.is_file(),
                "pristine_present": self.pristine_path.is_file(),
                "snapshots": self.snapshots(),
                "config": self.settings.config,
                "host": str(self.host_path),
                "vpcd": self.settings.vpcd,
                "vpcd_reader": self.settings.vpcd_reader,
                "device": self.settings.device,
                "t1": self.settings.t1,
                "started_at": self._started_at,
                "last_error": self._last_error,
            }


class _PcscHandle:
    """A PC/SC handle on the virtual reader, with the methods YggdraSIM calls and a warm reset."""

    def __init__(self, connection: Any) -> None:
        self._connection = connection

    def getATR(self) -> list[int]:
        return list(self._connection.getATR())

    def getProtocol(self) -> Any:
        return self._connection.getProtocol()

    def transmit(self, apdu: Any) -> tuple[list[int], int, int]:
        data, sw1, sw2 = self._connection.transmit(list(bytes(apdu)))
        return list(data), sw1, sw2

    def reset(self) -> None:
        from smartcard.scard import SCARD_PROTOCOL_T0, SCARD_PROTOCOL_T1, SCARD_RESET_CARD, SCARD_SHARE_SHARED, SCardReconnect

        SCardReconnect(self._connection.hcard, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, SCARD_RESET_CARD)

    def disconnect(self) -> None:
        self._connection.disconnect()


def _copy_private(source: pathlib.Path, target: pathlib.Path) -> None:
    """Copy a store (it holds the eUICC's keys) as a file only its owner reads, replacing the target whole."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle, open(source, "rb") as src:
        shutil.copyfileobj(src, handle)
    os.replace(tmp, target)
