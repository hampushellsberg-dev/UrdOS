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
"""UrdOS as a YggdraSIM plugin.

Installed by linking this folder into YggdraSIM's runtime root as plugins/urdos (a link, so that the plugin finds the
UrdOS tree it came from: build/host/urdos-host, tools/urdos_build), with YGGDRASIM_ALLOW_PLUGINS=1. Through YggdraSIM's
one plugin contract (extend_target) it adds:

  - the card backend "urdos" beside "reader" and "sim" (YggdraSIM's CardBackendRegistry): the workstation card
    urdos-host as a child of YggdraSIM, in one of three modes (card.py): "process" (the default: --flash <store>
    --stdin, APDUs over a pipe, no PC/SC), "vpcd" (--vpcd, the card behind the virtual reader for tools outside
    YggdraSIM, YggdraSIM reaching it by the reader's name) and "usb" (--link <device> --stdin, the card on the board,
    its ATR and APDUs through urdos-host);
  - the virtual card's life: an image from urdos-build (tools/urdos_build/api.py), start, stop (by the child's own
    process, never by a name), reset, factory reset, snapshot and restore of the store file;
  - a GUI module (a plugin console: PluginConsoleRegistry) and a CLI main-menu entry (LauncherMenu, key "U"), both
    on one command language (commands.py), with the urdos-build checks, builds and its own builder window.

Nothing here is loaded by UrdOS itself; integrations/yggdrasim/tests/ holds its tests.
"""
from __future__ import annotations

from typing import Any

from .provider import CAPABILITY_NAME, UrdosCapability


def register_plugins(manager: Any) -> None:
    manager.register_capability(CAPABILITY_NAME, UrdosCapability())
