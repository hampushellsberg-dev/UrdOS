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
"""UrdOS test: the YggdraSIM plugin (integrations/yggdrasim/urdos).

Usage: test_plugin.py <urdos-mkimage> <urdos-host> <work directory> [card|yggdrasim]

Part 1, without YggdraSIM: an image built by urdos-build (the example configuration with test values, as
tests/test_urdos_build.py fills it, for the workstation) becomes the plugin card's store; the card's life through the
plugin's command language: START (a child whose PID is the plugin's), handles (the first powers the card on, a second does
not reset it, the last powers it off), ES10c GetEID through the pipe, RESET, SNAPSHOT, RESTORE (the store file octet for
octet), FACTORY-RESET (the image as built), STOP (the child gone by its PID); every mode's command line; the vpcd mode's
reader chosen by its name among others (an enumeration the test gives: no PC/SC here); the usb mode over the USB link
with a second urdos-host playing the board (--serve-link on a pseudo terminal, as tools/check.sh runs it); refusals.

Part 2, with YggdraSIM ($YGGDRASIM_TREE, the checkout; skipped, and said so, when that tree lacks its
CardBackendRegistry): a runtime root of its own holding only plugins/urdos (a link to this plugin) and the
SCP03 shell's keys.ini, so neither the user's plugins nor their Workspace are touched. In it: the backend urdos
offered and chosen beside sim and reader, switched among the three; the launcher entry U and the GUI console
urdos; an APDU through create_card_connection; then one SCP03 shell session of YggdraSIM run on the urdos
backend (python -m SCP03 --cmd): AUTH-SD (an SCP03 session to the ISD-A with the configuration's key set '30'),
APPS (GET STATUS), LOGOUT and ES10c GetEID (MANAGE-PROFILE's SGP.22 action 8), with the EID the store holds.

The vpcd and USB modes against a real virtual reader and a board are in
test_live_modes.py, marked: they are run by hand, in a live session started on purpose.
"""
from __future__ import annotations

import copy
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
PLUGIN_PARENT = HERE.parent
TREE = HERE.parents[2]
sys.path.insert(0, str(PLUGIN_PARENT))
sys.path.insert(0, str(TREE / "tests"))
sys.path.insert(0, str(TREE / "tools"))

import test_urdos_build as tub  # noqa: E402
from urdos import commands  # noqa: E402
from urdos.card import CardError, UrdosCard, _get_response_cla, _with_le  # noqa: E402

ISD_R = "A0000005591010FFFFFFFF8900000100"
ISD_A = "F05572644F5349534441"
# TS 102 221 v18.4 clause 11.1.19 TERMINAL CAPABILITY with the eUICC-related objects ('A9' with '83' and '84', core/src/terminal.c):
# the card answers ES10 '69 85' until the terminal sent it (measured here); tests/test_euicc_image.py sends it the same way.
TERMINAL_CAPABILITY = "80AA000008A906830107840101"
GET_EID = "80E2910006BF3E035C015A"  # SGP.22 v2.7 clause 5.7.20: GetEuiccDataRequest, tagList '5A'
YGGDRASIM_TREE = pathlib.Path(os.environ.get("YGGDRASIM_TREE") or "/nonexistent/YGGDRASIM_TREE").expanduser()
YGGDRASIM_PYTHON = os.environ.get("YGGDRASIM_PYTHON", sys.executable)

failures = 0
checks = 0


def check(cond: bool, what: str, detail: str = "") -> None:
    global failures, checks
    checks += 1
    if not cond:
        failures += 1
        if failures <= 200:
            print(f"FAIL: {what}" + (f": {detail}" if detail else ""))


def exchange(connection, apdu_hex: str) -> bytes:
    """One command with T = 0's GET RESPONSE ('61 XX'), bounded; the response data and status word."""
    data, sw1, sw2 = connection.transmit(list(bytes.fromhex(apdu_hex)))
    out = bytes(data)
    for _ in range(16):
        if sw1 != 0x61:
            break
        data, sw1, sw2 = connection.transmit([0x00, 0xC0, 0x00, 0x00, sw2])
        out += bytes(data)
    return out + bytes([sw1, sw2])


def eid_of(connection) -> str:
    exchange(connection, TERMINAL_CAPABILITY)
    exchange(connection, f"00A4040010{ISD_R}")
    answer = exchange(connection, GET_EID)
    if answer[-2:] != b"\x90\x00" or b"\x5a\x10" not in answer:
        return answer.hex().upper()
    at = answer.index(b"\x5a\x10") + 2
    return answer[at:at + 16].hex().upper()


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def make_config(scratch: pathlib.Path, mkimage: pathlib.Path) -> pathlib.Path:
    fx = tub.Fixture(scratch, mkimage)
    config = copy.deepcopy(fx.config)
    config["board"]["target"] = "workstation"
    del config["os"]["boot_elf"]
    return fx.write("plugin.toml", config)


# ---- part 1: the card's life through the command language ----

def run(card: UrdosCard, line: str) -> str:
    try:
        return commands.execute(card, line)
    except commands.CommandError as error:
        return f"REFUSED {error}"


def test_life(card: UrdosCard, config: pathlib.Path) -> str:
    check(run(card, f"SET config {config}").startswith("config = "), "SET config")
    built = run(card, "BUILD")
    check(built.startswith("built: store"), "BUILD makes the card's store from urdos-build", built[:400])
    check(card.store_path.is_file() and card.pristine_path.is_file(), "the store and its pristine copy are there")
    check(card.store_path.read_bytes() == card.pristine_path.read_bytes(), "the store is the pristine image after a build")
    check((card.store_path.stat().st_mode & 0o777) == 0o600, "the store is 0600 (it holds the eUICC's keys)")
    check(not list(card.state_dir.rglob("*.uf2")), "no board file anywhere in the plugin's folder")
    started = run(card, "START")
    pid = card.pid
    check(pid is not None and pid_alive(pid), "START runs urdos-host as the plugin's child", started)
    check(card.argv()[-1] == "--stdin" and "--flash" in card.argv(), "process mode: urdos-host --flash <store> --stdin", str(card.argv()))
    check("card off" in card.status_line() and "stopped" not in card.status_line(), "the status line: running, card off", card.status_line())

    first = card.connect()
    check(card.status()["powered"] and card.status()["handles"] == 1, "the first handle powers the card on")
    atr = bytes(first.getATR())
    check(len(atr) >= 2 and atr[0] in (0x3B, 0x3F), "an ATR", atr.hex())
    exchange(first, TERMINAL_CAPABILITY)
    exchange(first, f"00A4040010{ISD_R}")
    second = card.connect()
    check(card.status()["handles"] == 2, "a second handle beside the first")
    answer = exchange(first, GET_EID)
    check(answer[-2:] == b"\x90\x00" and b"\xbf\x3e" in answer, "the second handle did not reset the card: the ISD-R is still selected", answer.hex())
    second.disconnect()
    check(card.status()["powered"], "the card stays on while a handle is open")
    eid = eid_of(first)
    check(eid.startswith("89049032") and len(eid) == 32, "ES10c GetEID answers the store's EID", eid)
    first.disconnect()
    first.disconnect()
    check(not card.status()["powered"] and card.status()["handles"] == 0, "the last handle powers the card off (twice is once)")
    try:
        first.transmit(list(bytes.fromhex("00A4040000")))
        check(False, "a closed handle is refused")
    except CardError:
        check(True, "a closed handle is refused")

    reset = run(card, "RESET")
    check(reset.startswith("reset; ATR " + atr.hex().upper()), "RESET of a card that is off: on and off again, the same ATR", reset)
    handle = card.connect()
    exchange(handle, f"00A4040010{ISD_R}")
    check(run(card, "RESET").startswith("reset; ATR"), "RESET of a powered card (a warm reset)")
    after = exchange(handle, GET_EID)
    check(after[-2:] != b"\x90\x00", "after the warm reset the ISD-R is no longer selected", after.hex())
    handle.disconnect()

    # A snapshot, a change to the store, the snapshot back, the image back.
    store_before = card.store_path.read_bytes()
    check(run(card, "SNAPSHOT before").startswith("snapshot before at"), "SNAPSHOT")
    check(run(card, "SNAPSHOTS") == "before", "SNAPSHOTS lists it")
    check((card.snapshots_dir / "before.flash").read_bytes() == store_before, "the snapshot is the store octet for octet")
    handle = card.connect()
    exchange(handle, f"00A404000A{ISD_A}")
    for _ in range(3):
        exchange(handle, "8050300008" + "0102030405060708")
    handle.disconnect()
    changed = card.store_path.read_bytes() != store_before
    check(changed, "INITIALIZE UPDATE draws the card's random numbers and the store's seed changes with them")
    restored = run(card, "RESTORE before")
    check(restored.startswith("restored before"), "RESTORE", restored)
    check(card.store_path.read_bytes() == store_before, "after RESTORE the store is the snapshot's")
    check(card.running and card.pid is not None and card.pid != pid, "RESTORE restarted the card (a new child)", str(card.pid))
    if changed:
        handle = card.connect()
        exchange(handle, f"00A404000A{ISD_A}")
        exchange(handle, "8050300008" + "0102030405060708")
        handle.disconnect()
    check(run(card, "FACTORY-RESET").startswith("factory reset"), "FACTORY-RESET")
    check(card.store_path.read_bytes() == card.pristine_path.read_bytes(), "after FACTORY-RESET the store is the image as built")
    handle = card.connect()
    check(eid_of(handle) == eid, "the card answers with the same EID after the factory reset")
    handle.disconnect()

    for line, piece in (("SNAPSHOT ../x", "snapshot name"), ("SNAPSHOT", "SNAPSHOT <name>"), ("RESTORE nothing", "no snapshot"),
                        ("SET mode tcp", "SET mode"), ("SET colour blue", "no setting"), ("FLY", "no command"),
                        ("APDU 00A", "even number"), ("CHECK /nonexistent.toml", "no urdos-build configuration")):
        answer = run(card, line)
        check(answer.startswith("REFUSED") and piece in answer, f"{line!r} is refused, naming why", answer)
    check(run(card, "CHECK").startswith("configuration accepted"), "CHECK of the configuration", run(card, "CHECK")[:300])
    inspected = run(card, "INSPECT")
    check(inspected.startswith("kind") and "REFUSED" not in inspected, "INSPECT of the card's store", inspected[:300])
    check(run(card, "APDU 00A40400" + "10" + ISD_R).endswith("9000") or "61" in run(card, "APDU 00A4040010" + ISD_R)[-4:],
          "APDU sends one command on a handle of its own")
    check(not card.status()["powered"], "APDU closed its handle")

    # T = 0 by default, T = 1 with the setting: the protocol the handle reports is the one urdos-host runs.
    handle = card.connect()
    check(handle.getProtocol() == 0x01, "process mode on T = 0: the handle reports pyscard's T0 mask '01'", str(handle.getProtocol()))
    raw = card.apdu(bytes.fromhex("00A4040010" + ISD_R))
    check(raw[-2] == 0x61 and len(raw) == 2, "on T = 0 the card answers a SELECT with data '61 XX'", raw.hex())
    t0_select = handle.transmit(list(bytes.fromhex("00A4040010" + ISD_R)))
    check((t0_select[1], t0_select[2]) == (0x90, 0x00) and bytes(t0_select[0])[:1] == b"\x6f" and len(t0_select[0]) == raw[-1],
          "the handle on T = 0 is the transport layer: the SELECT's whole FCI with '90 00' (GET RESPONSE done)", str(t0_select))
    # READ BINARY of EF.ICCID (10 octets) with Le '20': the card answers '6C 0A' (TS 102 221 v18.4 clause 7.3.1.1.5.1,
    # core/src/cmd_data.c) and the handle sends it again with Le '0A'.
    handle.transmit(list(bytes.fromhex("00A40004023F00")))
    handle.transmit(list(bytes.fromhex("00A40004022FE2")))
    raw_read = card.apdu(bytes.fromhex("00B0000020"))
    read = handle.transmit(list(bytes.fromhex("00B0000020")))
    check(raw_read == bytes.fromhex("6C0A") and (read[1], read[2]) == (0x90, 0x00) and len(read[0]) == 10,
          "a '6C XX' is answered by the command again with Le 'XX'", f"{raw_read.hex()} {read}")
    check(_get_response_cla(0x84) == 0x00 and _get_response_cla(0x81) == 0x01 and _get_response_cla(0x8F) == 0x03
          and _get_response_cla(0xE1) == 0x41 and _get_response_cla(0x00) == 0x00,
          "GET RESPONSE on the command's logical channel, its secure messaging dropped")
    check(_with_le(bytes.fromhex("00B0000000"), 0x0A) == bytes.fromhex("00B000000A")
          and _with_le(bytes.fromhex("00B00000"), 0x0A) == bytes.fromhex("00B000000A")
          and _with_le(bytes.fromhex("00A4000C023F00"), 0x10) == bytes.fromhex("00A4000C023F0010")
          and _with_le(bytes.fromhex("00A4000C023F0000"), 0x10) == bytes.fromhex("00A4000C023F0010"),
          "a '6C XX' resend: Le replaced, or appended to a command that had none")
    handle.disconnect()
    card.configure(t1=True)
    card.stop()
    card.start()
    handle = card.connect()
    check(handle.getProtocol() == 0x02, "process mode on T = 1 (--t1): the handle reports pyscard's T1 mask '02'", str(handle.getProtocol()))
    t1_select = handle.transmit(list(bytes.fromhex("00A4040010" + ISD_R + "00")))
    check((t1_select[1], t1_select[2]) == (0x90, 0x00) and bytes(t1_select[0])[:1] == b"\x6f",
          "on T = 1 a SELECT with Le '00' answers its FCI with '90 00' (no GET RESPONSE)", str(t1_select))
    handle.disconnect()
    card.configure(t1=False)
    card.stop()

    card.start()
    last_pid = card.pid
    check(run(card, "STOP") == "stopped", "STOP")
    time.sleep(0.1)
    check(not card.running and last_pid is not None and not pid_alive(last_pid), "the child is gone after STOP", str(last_pid))
    check(card.pid is None and "stopped" in card.status_line(), "the status line says stopped", card.status_line())
    return eid


def test_modes(card: UrdosCard) -> None:
    card.configure(mode="vpcd", vpcd="localhost:35963", vpcd_reader="Virtual PCD 00 01")
    argv = card.argv()
    check(argv[1:] == ["--flash", str(card.store_path), "--vpcd", "localhost:35963", "--stay"], "vpcd mode's command line", str(argv))
    card.configure(t1=True)
    check("--t1" in card.argv() and card.argv().index("--t1") < card.argv().index("--vpcd"), "--t1 before the mode", str(card.argv()))

    class Reader:
        def __init__(self, name: str) -> None:
            self.name = name

        def __str__(self) -> str:
            return self.name

        def createConnection(self):
            reader = self

            class Connection:
                def connect(self, *args, **kwargs):
                    picked.append(reader.name)

                def getATR(self):
                    return [0x3B, 0x00]

                def disconnect(self):
                    pass
            return Connection()

    picked: list[str] = []
    named = UrdosCard(card.state_dir, tree=card.tree, pcsc_readers=lambda: [Reader("Physical Reader 00 00"), Reader("Virtual PCD 00 00"), Reader("Virtual PCD 00 01")])
    handle = named._pcsc_connection()
    check(picked == ["Virtual PCD 00 01"] and handle.getATR() == [0x3B, 0x00], "vpcd mode: the reader chosen by its name, not its index", str(picked))
    named.configure(vpcd_reader="Virtual PCD 00 07")
    try:
        named._pcsc_connection()
        check(False, "a reader name that is not there is refused")
    except CardError as error:
        check("no reader named 'Virtual PCD 00 07'" in str(error), "a reader name that is not there is refused, naming it", str(error))
    card.configure(mode="usb", device="", t1=False)
    try:
        card.argv()
        check(False, "usb mode without a device is refused")
    except CardError as error:
        check("device" in str(error), "usb mode without a device is refused", str(error))
    card.configure(device="/dev/ttyACM9")
    check(card.argv()[1:] == ["--link", "/dev/ttyACM9", "--stdin"], "usb mode's command line", str(card.argv()))
    for line in ("SNAPSHOT x", "RESTORE x", "FACTORY-RESET"):
        answer = run(card, line)
        check(answer.startswith("REFUSED") and "usb mode" in answer, f"{line} refused in usb mode: the store is on the board", answer)
    card.configure(mode="process", device="", vpcd="", vpcd_reader="Virtual PCD 00 00")


def test_usb_over_served_link(card: UrdosCard, host: pathlib.Path, scratch: pathlib.Path, eid: str) -> None:
    """The usb mode end to end without a board: a second urdos-host plays it on a pseudo terminal (--serve-link)."""
    board_store = scratch / "board.flash"
    shutil.copyfile(card.pristine_path, board_store)
    link_name = scratch / "board-link"
    board = subprocess.Popen([str(host), "--flash", str(board_store), "--serve-link", str(link_name)], stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        for _ in range(100):
            if link_name.exists():
                break
            time.sleep(0.05)
        check(link_name.exists(), "the board's stand-in names its pseudo terminal")
        if not link_name.exists():
            return
        card.configure(mode="usb", device=str(link_name))
        card.start()
        check(card.argv()[1:3] == ["--link", str(link_name)], "usb mode runs urdos-host --link <device>")
        handle = card.connect()
        check(eid_of(handle) == eid, "usb mode: GetEID through urdos-host and the link answers the board's EID")
        handle.disconnect()
        check(run(card, "RESET").startswith("reset; ATR"), "usb mode: RESET through the link")
        card.stop()
        check(not card.running, "usb mode: STOP")
    finally:
        card.stop()
        card.configure(mode="process", device="")
        board.terminate()
        try:
            board.wait(timeout=10)
        except subprocess.TimeoutExpired:
            board.kill()
            board.wait(timeout=10)


# ---- part 2: YggdraSIM with the plugin ----

YGG_SCRIPT = r'''
import os, sys, json
from yggdrasim_common import card_backend as cb
from yggdrasim_common.launcher_menu import plugin_launcher_menu
out = {}
out["available"] = [row["name"] for row in cb.available_card_backends()]
out["start"] = cb.get_card_backend()
cb.set_card_backend("urdos", persist=False)
out["urdos"] = [cb.get_card_backend(), cb.is_virtual_card_backend(), cb.is_simulated_card_backend(), cb.virtual_reader_name()]
connection = cb.create_card_connection(reader_name="any reader")
data, sw1, sw2 = connection.transmit(list(bytes.fromhex("00A4040010A0000005591010FFFFFFFF8900000100")))
out["select"] = "%02X%02X" % (sw1, sw2)
out["describe"] = cb.describe_card_backend()
connection.disconnect()
cb.set_card_backend("sim", persist=False)
out["sim"] = [cb.get_card_backend(), cb.is_simulated_card_backend(), cb.virtual_reader_name()]
out["after_sim"] = cb.describe_card_backend()
from yggdrasim_common.plugin_runtime import get_capability
out["running_after_sim"] = get_capability("urdos.card.v1").card.running
cb.set_card_backend("reader", persist=False)
out["reader"] = [cb.get_card_backend(), cb.is_virtual_card_backend()]
cb.set_card_backend("urdos", persist=False)
out["back"] = cb.get_card_backend()
out["launcher"] = plugin_launcher_menu().lines()
try:
    from yggdrasim_common.gui_server.plugin_console_registry import console_registry
    registry = console_registry()
    out["consoles"] = [m["id"] for m in registry.manifests()]
    out["refused"] = registry.refused()
    manifest, console = registry.get("urdos")
    out["console_status"] = console.command("STATUS")["output"].splitlines()[0]
except ImportError as error:
    out["consoles"] = "no GUI stack: %s" % error
from yggdrasim_common.plugin_runtime import plugin_status_report
report = plugin_status_report()
out["plugin_errors"] = report["errors"]
out["health"] = report["health_errors"]
cb.set_card_backend("reader", persist=False)
print("RESULT " + json.dumps(out))
'''


def yggdrasim_has_hook() -> bool:
    source = YGGDRASIM_TREE / "yggdrasim_common" / "card_backend.py"
    return source.is_file() and "class CardBackendRegistry" in source.read_text(encoding="utf-8", errors="replace")


def ygg_env(root: pathlib.Path, state: pathlib.Path, backend: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("YGGDRASIM_")}
    env.update({"YGGDRASIM_RUNTIME_ROOT": str(root), "YGGDRASIM_ALLOW_PLUGINS": "1", "YGGDRASIM_CARD_BACKEND": backend,
                "URDOS_YGGDRASIM_STATE": str(state), "PYTHONDONTWRITEBYTECODE": "1", "NO_COLOR": "1",
                # No PC/SC service is reached: a stray enumeration fails instead of finding a reader.
                "PCSCLITE_CSOCK_NAME": "/nonexistent/pcscd.comm"})
    return env


def test_yggdrasim(card: UrdosCard, scratch: pathlib.Path, eid: str) -> None:
    root = scratch / "ygg-runtime"
    (root / "plugins").mkdir(parents=True)
    (root / "plugins" / "urdos").symlink_to(PLUGIN_PARENT / "urdos", target_is_directory=True)
    keys = root / "Workspace" / "SCP03" / "keys.ini"
    keys.parent.mkdir(parents=True)
    # The ISD-A's key set '30' of the example configuration (test values, docs/urdos-build.example.toml).
    keys.write_text("[KEYS]\nenc = 404142434445464748494A4B4C4D4E4F\nmac = 505152535455565758595A5B5C5D5E5F\n"
                    "dek = 606162636465666768696A6B6C6D6E6F\nkvn = 30\naid = F05572644F5349534441\nadm = 3132333435363738\n")
    card.stop()
    env = ygg_env(root, card.state_dir, "reader")
    done = subprocess.run([YGGDRASIM_PYTHON, "-c", YGG_SCRIPT], cwd=YGGDRASIM_TREE, env=env, capture_output=True, text=True, timeout=900)
    line = next((x for x in done.stdout.splitlines() if x.startswith("RESULT ")), "")
    check(done.returncode == 0 and line, "YggdraSIM with the plugin runs the backend script", (done.stdout + done.stderr)[-1500:])
    if not line:
        return
    import json

    out = json.loads(line[7:])
    check(out["available"] == ["reader", "sim", "urdos"], "YggdraSIM offers reader, sim and urdos", str(out["available"]))
    check(out["start"] == "reader", "the runtime starts on the reader backend (as the test set it)")
    check(out["urdos"] == ["urdos", True, False, "UrdOS Card"], "urdos chosen: a virtual card, not the simulator, reader 'UrdOS Card'", str(out["urdos"]))
    check(out["select"] in ("9000",) or out["select"].startswith("61"), "an APDU through create_card_connection reaches the card", out["select"])
    check(out["describe"].startswith("urdos [process, pid"), "the banner's description carries the card's status line", out["describe"])
    check(out["sim"] == ["sim", True, "YggdraSIM Simulator"], "switched to sim", str(out["sim"]))
    check(out["after_sim"].startswith("sim"), "sim's own description")
    check(out["running_after_sim"] is False, "switching away from urdos stopped the card's process (on_deselect)")
    check(out["reader"] == ["reader", False], "switched to reader", str(out["reader"]))
    check(out["back"] == "urdos", "and back to urdos")
    check(any(x.strip().startswith("[U] UrdOS card") for x in out["launcher"]), "the launcher's Plugins list carries U", str(out["launcher"]))
    if isinstance(out["consoles"], list):
        check(out["consoles"] == ["urdos"] and out["refused"] == [], "the GUI console urdos is registered, not refused", str(out))
        check(out["console_status"].startswith("mode process"), "the console answers the command language", out["console_status"])
    else:
        print(f"note: {out['consoles']}")
    check(not out["plugin_errors"] and not out["health"], "no plugin load, extend or health error", str(out["plugin_errors"]) + str(out["health"]))

    # One SCP03 shell session of YggdraSIM on the urdos backend, the card on T = 0 as urdos-host runs it by
    # default. LOGOUT ends the SCP03 session before MANAGE-PROFILE: without it the wizard's ES10 STORE DATA
    # goes out wrapped in the ISD-A's session to the ISD-A, which is still selected (a YggdraSIM observation).
    env = ygg_env(root, card.state_dir, "urdos")
    done = subprocess.run([YGGDRASIM_PYTHON, "-m", "SCP03", "--cmd", "AUTH-SD; APPS; LOGOUT; MANAGE-PROFILE; EXIT"], cwd=YGGDRASIM_TREE, env=env,
                          input="1\n8\n", capture_output=True, text=True, timeout=900)
    transcript = done.stdout + done.stderr
    (scratch / "scp03-session.txt").write_text(transcript)
    check(done.returncode == 0, "the SCP03 shell session ends with 0", transcript[-1500:])
    check("CONNECTED (UrdOS)" in transcript, "the SCP03 shell connected to the UrdOS card", transcript[:800])
    plain = re.sub(r"\x1b\[[0-9;]*m", "", transcript)
    check("SCP03 Authenticated (Level 0x33, KVN 0x30)" in plain, "AUTH-SD opened an SCP03 session to the ISD-A (key set '30', level '33')",
          plain[:1500])
    registry = plain.split("--- GlobalPlatform Registry (APPS) ---", 1)[-1].split("--- eSIM Profile Management ---", 1)[0]
    check(ISD_A in registry.upper().replace(" ", "") and "Error listing registry" not in plain,
          "APPS (GET STATUS '40' under the session) lists the ISD-A", plain[:2500])
    shown = plain.split("--- EID ---", 1)[-1][:200] if "--- EID ---" in plain else ""
    check(eid in shown.upper().replace(" ", ""), "MANAGE-PROFILE's GetEID shows the store's EID", plain[-1500:])


def main() -> int:
    if len(sys.argv) not in (4, 5) or (len(sys.argv) == 5 and sys.argv[4] not in ("card", "yggdrasim")):
        print(__doc__)
        print("A fifth word runs one part: card (part 1) or yggdrasim (part 2, 77 without the hook).")
        return 2
    part = sys.argv[4] if len(sys.argv) == 5 else "all"
    mkimage, host, scratch = (pathlib.Path(a).resolve() for a in sys.argv[1:4])
    if not (tub.SGP26 / "EUM/CERT_EUM_SIG_NIST.der").is_file():
        print(f"skipped: the YggdraSIM plugin; the SGP.26 test certificates are not at {tub.SGP26}")
        return 77
    if part == "yggdrasim" and not yggdrasim_has_hook():
        print(f"skipped: part 2 (YggdraSIM): {YGGDRASIM_TREE} has no CardBackendRegistry; set YGGDRASIM_TREE")
        return 77
    shutil.rmtree(scratch, ignore_errors=True)
    (scratch / "fixture").mkdir(parents=True)
    os.environ["TMPDIR"] = str(scratch)
    tempfile.tempdir = str(scratch)
    config = make_config(scratch / "fixture", mkimage)
    card = UrdosCard(scratch / "state", tree=TREE)
    card.configure(host=str(host), mkimage=str(mkimage))
    try:
        if part in ("all", "card"):
            eid = test_life(card, config)
            test_modes(card)
            test_usb_over_served_link(card, host, scratch, eid)
        else:
            check(run(card, f"SET config {config}").startswith("config"), "SET config")
            check(run(card, "BUILD").startswith("built"), "BUILD")
            handle = card.connect()
            eid = eid_of(handle)
            handle.disconnect()
        if part in ("all", "yggdrasim"):
            if yggdrasim_has_hook():
                test_yggdrasim(card, scratch, eid)
            else:
                print(f"skipped: part 2 (YggdraSIM): {YGGDRASIM_TREE} has no CardBackendRegistry; set YGGDRASIM_TREE")
    finally:
        card.stop()
    written = [p for p in scratch.rglob("*") if p.suffix.lower() in (".uf2", ".bin", ".hex")]
    check(not written, "no .uf2, .bin or .hex file written anywhere by this test", str(written))
    print(f"urdos yggdrasim plugin ({part}): {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
