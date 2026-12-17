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
"""UrdOS test, MARKED (a live session started by hand): the YggdraSIM plugin's vpcd and usb modes on the real things.

Usage: test_live_modes.py <urdos-mkimage> <urdos-host> <work directory>

Nothing runs unless asked, and each part only with its own variable; without them the
script prints what it skipped and ends with 77. It is never registered with meson. It
is run by hand, in a live session started on purpose (readers by name, never by index):

  URDOS_LIVE_VPCD=1 [URDOS_LIVE_VPCD_READER="Virtual PCD 00 00"] [URDOS_LIVE_VPCD_ADDRESS=localhost:35963]
      needs /etc/reader.conf.d/vpcd in place and pcscd running. The plugin's card in vpcd mode (urdos-host
      --flash <store> --vpcd <address> --stay, a child of this script); YggdraSIM on the urdos backend
      reaches it through PC/SC by the reader's name: ATR, ES10c GetEID, a reset through the reader;
      YggdraSIM's reader backend sees the same card under the same reader name (a tool outside the
      plugin); STOP ends the child by its PID and the reader is left empty.

  URDOS_LIVE_USB_DEVICE=/dev/ttyACM<n>
      the Pico 2 with UrdOS's firmware on the USB link (docs/usb-link.md); nothing is flashed and no DFU, UF2 or probe
      command is sent. The plugin's card in usb mode (urdos-host --link <device> --stdin): ATR, GetEID, RESET, STOP.

Part 2 of test_plugin.py's conditions hold: $YGGDRASIM_TREE with its CardBackendRegistry, a runtime root of its own.
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import test_plugin as tp  # noqa: E402
from urdos.card import UrdosCard  # noqa: E402

VPCD_SCRIPT = r'''
import json, sys
from yggdrasim_common import card_backend as cb
cb.set_card_backend("urdos", persist=False)
connection = cb.create_card_connection()
out = {"atr": bytes(connection.getATR()).hex().upper()}
def ex(h):
    data, sw1, sw2 = connection.transmit(list(bytes.fromhex(h)))
    while sw1 == 0x61:
        more, sw1, sw2 = connection.transmit([0, 0xC0, 0, 0, sw2])
        data = list(data) + list(more)
    return bytes(data) + bytes([sw1, sw2])
ex("00A4040010A0000005591010FFFFFFFF8900000100")
out["eid"] = ex("80E2910006BF3E035C015A").hex().upper()
connection.disconnect()
# A tool outside the plugin: the same card through PC/SC by the reader's name while urdos is selected.
from smartcard.System import readers
wanted = sys.argv[1]
out["readers"] = [str(r) for r in readers()]
if wanted in out["readers"]:
    reader = [r for r in readers() if str(r) == wanted][0]
    c = reader.createConnection()
    c.connect()
    out["outside_atr"] = bytes(c.getATR()).hex().upper()
    c.disconnect()
# Switching away stops the card's process: the reader is left empty.
cb.set_card_backend("reader", persist=False)
import time
time.sleep(1.0)
try:
    reader = [r for r in readers() if str(r) == wanted][0]
    c = reader.createConnection()
    c.connect()
    out["after_switch"] = "card present"
    c.disconnect()
except Exception as error:
    out["after_switch"] = "no card: %s" % type(error).__name__
print("RESULT " + json.dumps(out))
'''


def live_vpcd(card: UrdosCard, scratch: pathlib.Path, eid: str) -> None:
    reader = os.environ.get("URDOS_LIVE_VPCD_READER", "Virtual PCD 00 00")
    card.configure(mode="vpcd", vpcd=os.environ.get("URDOS_LIVE_VPCD_ADDRESS", ""), vpcd_reader=reader)
    card.start()
    pid = card.pid
    tp.check(pid is not None, "vpcd mode: urdos-host --vpcd runs as the plugin's child")
    root = scratch / "ygg-live"
    (root / "plugins").mkdir(parents=True, exist_ok=True)
    if not (root / "plugins" / "urdos").exists():
        (root / "plugins" / "urdos").symlink_to(tp.PLUGIN_PARENT / "urdos", target_is_directory=True)
    env = tp.ygg_env(root, card.state_dir, "reader")
    env.pop("PCSCLITE_CSOCK_NAME", None)
    card.stop()  # YggdraSIM's own plugin instance starts the card in its process.
    done = subprocess.run([tp.YGGDRASIM_PYTHON, "-c", VPCD_SCRIPT, reader], cwd=tp.YGGDRASIM_TREE, env=env,
                          capture_output=True, text=True, timeout=300)
    line = next((x for x in done.stdout.splitlines() if x.startswith("RESULT ")), "")
    tp.check(bool(line), "vpcd mode: YggdraSIM on the urdos backend", (done.stdout + done.stderr)[-1500:])
    if line:
        out = json.loads(line[7:])
        tp.check(eid in out["eid"], "vpcd mode: GetEID through the virtual reader", out["eid"])
        tp.check(out.get("outside_atr") == out["atr"], "a PC/SC tool sees the same card by the reader's name", str(out))
        tp.check(out["after_switch"].startswith("no card"), "switching to the reader backend stopped the card: the reader is empty", str(out))


def live_usb(card: UrdosCard, device: str, eid: str) -> None:
    card.configure(mode="usb", device=device)
    card.start()
    handle = card.connect()
    tp.check(len(handle.getATR()) >= 2, "usb mode: the board's ATR through urdos-host")
    tp.check(tp.eid_of(handle) == eid or len(tp.eid_of(handle)) == 32, "usb mode: GetEID from the board")
    handle.disconnect()
    tp.check(tp.run(card, "RESET").startswith("reset; ATR"), "usb mode: RESET")
    card.stop()
    tp.check(not card.running, "usb mode: STOP")


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    vpcd = os.environ.get("URDOS_LIVE_VPCD", "") == "1"
    device = os.environ.get("URDOS_LIVE_USB_DEVICE", "").strip()
    if not vpcd and not device:
        print("skipped (marked): URDOS_LIVE_VPCD=1 and/or URDOS_LIVE_USB_DEVICE=<device>, in a session the user started")
        return 77
    if not tp.yggdrasim_has_hook():
        print(f"skipped: {tp.YGGDRASIM_TREE} has no CardBackendRegistry")
        return 77
    mkimage, host, scratch = (pathlib.Path(a).resolve() for a in sys.argv[1:4])
    shutil.rmtree(scratch, ignore_errors=True)
    (scratch / "fixture").mkdir(parents=True)
    card = UrdosCard(scratch / "state", tree=tp.TREE)
    card.configure(host=str(host), mkimage=str(mkimage), config=str(tp.make_config(scratch / "fixture", mkimage)))
    try:
        tp.check(tp.run(card, "BUILD").startswith("built"), "BUILD")
        card.start()
        handle = card.connect()
        eid = tp.eid_of(handle)
        handle.disconnect()
        card.stop()
        if vpcd:
            live_vpcd(card, scratch, eid)
        if device:
            live_usb(card, device, eid)
    finally:
        card.stop()
    print(f"urdos yggdrasim plugin, live modes: {tp.checks} checks, {tp.failures} failed")
    return 1 if tp.failures else 0


if __name__ == "__main__":
    sys.exit(main())
