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
"""The archive of one system's programs for a release: archive.py <system>, into build/archive/. A zip for Windows, a tar.gz
elsewhere; in both the programs, what they are, the licences, and the licence of every package inside urdos-build."""
from __future__ import annotations

import importlib.metadata
import pathlib
import re
import shutil
import sys
import tarfile
import zipfile

import release_notes

TREE = pathlib.Path(__file__).resolve().parents[2]
README = """UrdOS {version} for {system}

urdos-build    the image builder: started without arguments it opens in your browser; --help lists its commands
urdos-mkimage  makes a card's store from a script
urdos-host     the card on this computer, for a virtual PC/SC reader or standard input

None of the three is signed by a certificate your system knows. {note}
Documentation, source and the licence's terms: https://github.com/hampushellsberg-dev/UrdOS
"""
NOTES = {"windows": "Windows shows \"Windows protected your PC\" at the first start: More info, Run anyway.",
         "macos": "macOS blocks them after a download: xattr -dr com.apple.quarantine <this folder> lets them start.",
         "linux": "SHA256SUMS on the release's page has the archive's checksum."}


def packages() -> list[importlib.metadata.Distribution]:
    """What packaged-requirements.txt installs, with what those need: everything that can be inside urdos-build."""
    wanted = [re.split(r"[ =@<>\\[]", line, maxsplit=1)[0] for line in (TREE / "tools/release/packaged-requirements.txt").read_text(encoding="utf-8").splitlines()
              if line and not line.startswith("#")]
    found: dict[str, importlib.metadata.Distribution] = {}
    while wanted:
        name = re.sub(r"[-_.]+", "-", wanted.pop()).lower()
        if name in found:
            continue
        try:
            found[name] = importlib.metadata.distribution(name)
        except importlib.metadata.PackageNotFoundError:
            continue  # a requirement of another system
        wanted += [re.split(r"[^A-Za-z0-9._-]", r, maxsplit=1)[0] for r in found[name].requires or [] if "extra ==" not in r]
    return [found[name] for name in sorted(found)]


def main(system: str) -> int:
    version = release_notes.version()
    name = f"urdos-{version}-{system}"
    exe = ".exe" if system.startswith("windows") else ""
    out = TREE / "build/archive"
    shutil.rmtree(out, ignore_errors=True)
    folder = out / name
    folder.mkdir(parents=True)
    for program in (TREE / "build/dist" / f"urdos-build{exe}", TREE / "build/host" / f"urdos-mkimage{exe}", TREE / "build/host" / f"urdos-host{exe}"):
        shutil.copyfile(program, folder / program.name)
        (folder / program.name).chmod(0o755)
    for file in ("LICENSE", "NOTICE", "AUTHORS"):
        shutil.copyfile(TREE / file, folder / file)
    shutil.copytree(TREE / "LICENSES", folder / "LICENSES")
    lines = [f"Python {sys.version.split()[0]}: the Python Software Foundation License, https://docs.python.org/3/license.html"]
    for dist in packages():
        meta = dist.metadata
        terms = meta.get("License-Expression") or "; ".join(c.split(" :: ")[-1] for c in meta.get_all("Classifier") or [] if c.startswith("License"))
        link = meta.get("Home-page") or next((u.split(", ", 1)[-1] for u in meta.get_all("Project-URL") or []), "")
        lines.append(f"{meta['Name']} {dist.version}: {terms or (meta.get('License') or 'see its page').splitlines()[0]} {link}".rstrip())
        for file in dist.files or []:
            if re.match(r"(LICEN[CS]E|COPYING|NOTICE|AUTHORS)", file.name, re.I) and pathlib.Path(file.locate()).is_file():
                at = folder / "LICENSES/packages" / meta["Name"]
                at.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(file.locate(), at / file.name)
    (folder / "LICENSES/packages.txt").write_text("What urdos-build carries beside UrdOS:\n\n" + "\n".join(lines) + "\n", encoding="utf-8")
    (folder / "README.txt").write_text(README.format(version=version, system=system, note=NOTES[system.split("-")[0]]), encoding="utf-8")
    files = sorted(p for p in folder.rglob("*") if p.is_file())
    if exe:
        with zipfile.ZipFile(out / f"{name}.zip", "w", zipfile.ZIP_DEFLATED) as z:
            for file in files:
                z.write(file, file.relative_to(out).as_posix())
    else:
        def plain(info: tarfile.TarInfo) -> tarfile.TarInfo:
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            return info
        with tarfile.open(out / f"{name}.tar.gz", "w:gz") as t:
            for file in files:
                t.add(file, file.relative_to(out).as_posix(), filter=plain)
    shutil.rmtree(folder)
    print("\n".join(lines))
    print(f"{len(files)} files: {next(out.iterdir()).name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
