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
# PyInstaller's description of the packaged urdos-build: one file that carries the tools, urdos-mkimage, urdos-host, Python
# and the packages they import. The tools go in as files, not as compiled modules, so that they find the tree around them
# as in a checkout (tools/release/packaged.py). docs/releasing.md.
#   python -m PyInstaller --noconfirm --distpath DIST --workpath WORK tools/release/urdos-build.spec
import importlib.util
import os
import pathlib

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

TREE = pathlib.Path(SPECPATH).resolve().parents[1]
EXE_SUFFIX = ".exe" if os.name == "nt" else ""
TOP = [p.stem for p in (TREE / "tools").glob("*.py")]
BUILDER = ["urdos_build." + p.stem for p in (TREE / "tools/urdos_build").glob("*.py") if p.stem != "__init__"]
WANTED = ["identity_pack", "euicc_identity", "os_image", "uf2", "upp2prov"]
datas = [(str(p), str(pathlib.Path("urdos") / p.parent.relative_to(TREE)))
         for pattern in ("tools/*.py", "tools/data/*", "tools/urdos_build/*.py", "tools/urdos_build/gui_static/*",
                         "docs/urdos-build.example.toml", "core/include/urdos/features.h", "LICENSE", "NOTICE", "AUTHORS")
         for p in TREE.glob(pattern) if p.is_file()]
hidden = ["urdos_build"] + BUILDER + WANTED
datas += copy_metadata("pySim", recursive=True)  # packages that read their own version when they start
for name in ("pySim", "osmocom"):
    if importlib.util.find_spec(name) is None:
        raise SystemExit(f"{name} is not installed: the packaged builder reads profile packages with it")
    hidden += [m for m in collect_submodules(name) if ".test" not in m]
    datas += collect_data_files(name)

a = Analysis([str(TREE / "tools/release/packaged.py")], pathex=[str(TREE / "tools")], datas=datas, hiddenimports=hidden,
             binaries=[(str(TREE / "build/host" / (name + EXE_SUFFIX)), "urdos/build/host") for name in ("urdos-mkimage", "urdos-host")],
             excludes=["webview", "PyQt5", "PyQt6", "PySide6", "qtpy", "tkinter", "numpy", "PIL"])
# The tools are there as files: a compiled copy beside them would be found first, and would look for its files elsewhere.
a.pure = [m for m in a.pure if m[0].split(".")[0] not in {"urdos_build", *TOP}]
exe = EXE(PYZ(a.pure), a.scripts, a.binaries, a.datas, name="urdos-build", console=True, upx=False)
