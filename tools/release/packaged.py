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
"""The packaged urdos-build: the tools of this repository as they are, in the folders they have here, behind this start.

Without arguments it opens the builder's page in the browser, which is what a double click gives; with arguments it is
tools/urdos_build.py. The builder runs tools/upp2prov.py through sys.executable, so a first argument that names a tool of the
bundle runs that tool (tools/urdos_build/build.py, profile_script).
"""
import os
import pathlib
import runpy
import sys


def main() -> None:
    tools = pathlib.Path(sys._MEIPASS) / "urdos" / "tools"  # type: ignore[attr-defined]
    sys.path.insert(0, str(tools))
    tool = tools / "urdos_build.py"
    asked = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path()
    # By its name: a program started from a running one may be unpacked into a folder of its own.
    if asked.suffix == ".py" and asked.parent.name == "tools" and (tools / asked.name).is_file():
        tool = tools / asked.name
        del sys.argv[1]
    elif len(sys.argv) == 1:
        sys.argv.append("gui")
        # A double click starts in the program's folder on some systems and in the root on others.
        if not os.access(os.getcwd(), os.W_OK) or pathlib.Path.cwd() == pathlib.Path(pathlib.Path.cwd().anchor):
            os.chdir(pathlib.Path.home())
    sys.argv[0] = str(tool)
    runpy.run_path(str(tool), run_name="__main__")


main()
