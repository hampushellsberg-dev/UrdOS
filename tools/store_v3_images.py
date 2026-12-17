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
"""UrdOS: the frozen images of the store's format 3, remade.

tests/data/store-v3 holds byte images of a card's flash in the store's first public format, version 3, on the three
geometries of the store's power-cut suite (and the Pico 2's in clear), with a listing of what each card holds, the card's
script (card.prov) and the SHA-256 of all of them (sha256.txt). tests/test_store_v3.c mounts and reads them with every
build. This tool remakes them through the core's own creation functions (`urdos-store-v3 --make`, the test's own
program), never by hand; the gate does not run it.

It refuses before it makes anything when format 3's layout has changed in the source: the defines of urdos/store.h and
core/src/store.c that place a page's header, its kinds, its checksum and its sizes, and the code that writes and reads
them, the CRC-64, the store's identity byte, the cipher's counter block, the tag's input, the derivation of the two keys
and the workstation's test key (each code fragment by the SHA-256 of its text without comments and blanks). Images made
by a build whose format 3 is another are no longer the format the cards in the field hold: a new format brings a
migration and keeps these images (urdos/store.h URDOS_STORE_VERSION).

Usage: store_v3_images.py <urdos-store-v3> [--write]
  Without --write the images are made in a scratch folder and compared with sha256.txt, file by file; --write puts them
  into tests/data/store-v3 and writes sha256.txt. Exit 0 when the layout is format 3's (and, without --write, every file is
  as frozen), 1 when a file differs, 2 when the layout changed or the images were not made.
"""
from __future__ import annotations

import hashlib
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "tests" / "data" / "store-v3"
NAMES = ("page32-erase32-tagged", "page32-erase256-tagged", "page256-erase4096-tagged", "page256-erase4096-clear")

# Format 3's defines, by value, as the images were made.
DEFINES = {
    "core/include/urdos/store.h": {
        "URDOS_STORE_H_TAG": "12u",
        "URDOS_STORE_TAG": "8u",
        "URDOS_STORE_SUM": "8u",
        "URDOS_STORE_HEADER_V3": "(URDOS_STORE_H_TAG + URDOS_STORE_SUM)",
        "URDOS_STORE_HEADER_V3_TAGGED": "(URDOS_STORE_H_TAG + URDOS_STORE_TAG + URDOS_STORE_SUM)",
        "URDOS_STORE_VERSION_3": "3u",
        "URDOS_STORE_VERSION": "URDOS_STORE_VERSION_3",
        "URDOS_STORE_PAGE_MIN": "32u",
        "URDOS_STORE_PAGE_MAX": "256u",
        "URDOS_STORE_NO_PAGE": "0xFFFFu",
        "URDOS_STORE_SLACK_MIN": "8u",
        "URDOS_STORE_KEY_LEN": "16u",
        "URDOS_STORE_KEY_TAG": "1u",
        "URDOS_STORE_KEY_CIPHER": "2u",
    },
    "core/src/store.c": {
        "KIND_DATA": "0xD1u",
        "KIND_COMMIT": "0xC0u",
        "KIND_COPY": "0xA7u",
        "H_KIND": "0u",
        "H_ID": "1u",
        "H_LPN": "2u",
        "H_TXN": "4u",
        "H_SEQ": "8u",
        "H_TAG": "URDOS_STORE_H_TAG",
        "FORMAT_VERSION_3": "URDOS_STORE_VERSION_3",
    },
}

# The code that writes and reads format 3's octets: (file, the fragment's name, SHA-256 of its text without comments and
# blanks). A name is a function's, or a static table's; "append:page" is the lines of append() that fill a page.
FRAGMENTS = [
    ("core/src/store.c", "CRC64_TABLE", "7ddba872843a30b24b1460d51155e779aa86af7473b2bc5f6d507154e7419e5b"),
    ("core/src/store.c", "urdos_crc64", "f6efaa32b6f7d54b2611441a9b8887125fb885a75caaccab6e1f1e42a4a360e0"),
    ("core/src/store.c", "slack", "6301eed5317ba53690e2116b5c07b1c34833aba7a6a2c0d38805c608351a826c"),
    ("core/src/store.c", "urdos_store_max_logical_pages", "6c7a5f64e5e8da9128a5a5d4ae3b83535d19ea12696295948582eb6b470165dd"),
    ("core/src/store.c", "crc_at", "949d01e9c288cbe5422e33d39e2229158ad7c89cfc4cebb4d688002eaa358e5d"),
    ("core/src/store.c", "sum_holds", "90ae3d301eee68f55548807ef0eac5b199ae38cf5506444e36189ec71f2ea2ee"),
    ("core/src/store.c", "sum_put", "6f7a07daa283d62d1cb9c56bde87c2bee7a238fa0d8c97852b162c62ee914481"),
    ("core/src/store.c", "store_id", "f56ae8f59742ca227086fbffc38d273a48e38dc80452fed68601d22f7a109f39"),
    ("core/src/store.c", "page_address", "c57e42b8a95325c689753f1ff327a9d9b45cbe89a75dea55cf0715aeb6f664e8"),
    ("core/src/store.c", "append:page", "426d307b91515faedeb0ab7e5b6d2fda62cd156cc725d3114e790734370b85d2"),
    ("core/src/store.c", "prepare", "2ce00eae964bd3ff7f43cbeba9681843e7549db122646ed9d33eaa55c5dc6269"),
    ("core/src/store_cipher.c", "urdos_store_key", "bde4de86799074f9948de1e7cc1415a1aba3666796dc1ca39dd3528fdfab1d09"),
    ("core/src/store_cipher.c", "urdos_store_aes_ctr", "a29d3afe4fbc31b05318d308a2d6c4ff5de287b2087134a4c82e38480223c898"),
    ("core/src/store_cipher.c", "urdos_store_aes_cmac", "828e9e2005864c8e01d63d8691f0b05f86a92c4d55eea3ba913dce2dfba68c71"),
    ("ports/host/store_cipher.c", "test_key", "afcd5134202590169132a7c61f3ee2e177a53c71db5ca379838d07ca5295d131"),
    ("ports/host/store_cipher.c", "apply", "70194e9dd0ee5d3baf088533a526fe06cb347347d1d0fa0a92e994e24178a6e9"),
    ("ports/host/store_cipher.c", "tag", "1483315f51c77874e59c55ae2377c592f7573721109287d25e123e0d30574e30"),
]


class Refused(Exception):
    pass


def bare(text: str) -> str:
    """The text without comments and without blanks: what a comment or a reflow does not change."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return re.sub(r"\s+", "", text)


def define(text: str, name: str) -> str | None:
    found = re.findall(rf"^#define {re.escape(name)}\s+(.*?)\s*(?:/\*.*)?$", text, flags=re.M)
    return found[0].strip() if len(found) == 1 else None


def braced(text: str, start: int) -> str:
    """From `start` to the brace that closes the first one after it."""
    depth = 0
    for at in range(text.index("{", start), len(text)):
        if text[at] == "{":
            depth += 1
        elif text[at] == "}":
            depth -= 1
            if depth == 0:
                return text[start:at + 1]
    raise Refused("an unbalanced brace")


def fragment(text: str, name: str) -> str:
    if name == "append:page":
        body = fragment(text, "append")
        first, last = body.find("memset(page, 0xFF, size);"), body.find("sum_put(s, page);")
        if first < 0 or last < first:
            raise Refused("append() no longer fills a page between memset(page, 0xFF, size) and sum_put(s, page)")
        return body[first:last + len("sum_put(s, page);")]
    found = [m.start() for m in re.finditer(rf"^\w[\w *]*?\b{re.escape(name)}\b(?:\[[^\]]*\])?\s*[(=]", text, flags=re.M)]
    if len(found) != 1:
        raise Refused(f"{name}: {len(found)} definitions")
    return braced(text, found[0])


def layout_changes() -> list[str]:
    changes: list[str] = []
    for path, names in DEFINES.items():
        text = (ROOT / path).read_text(encoding="utf-8")
        for name, value in names.items():
            have = define(text, name)
            if have != value:
                changes.append(f"{path}: {name} is {have!r}, format 3 has {value!r}")
    for path, name, want in FRAGMENTS:
        text = (ROOT / path).read_text(encoding="utf-8")
        try:
            have = hashlib.sha256(bare(fragment(text, name)).encode("utf-8")).hexdigest()
        except Refused as reason:
            changes.append(f"{path}: {reason}")
            continue
        if have != want:
            changes.append(f"{path}: {name} changed since format 3 was frozen (its text's SHA-256 is {have})")
    return changes


def sums(folder: pathlib.Path) -> dict[str, str]:
    files = ["card.prov"] + [n + ".bin" for n in NAMES] + [n + ".txt" for n in NAMES]
    return {name: hashlib.sha256((folder / name).read_bytes()).hexdigest() for name in files}


def main() -> int:
    args = sys.argv[1:]
    write = "--write" in args
    args = [a for a in args if a != "--write"]
    if len(args) != 1:
        print(__doc__.split("Usage:")[1].strip(), file=sys.stderr)
        return 2
    maker = pathlib.Path(args[0]).resolve()
    changes = layout_changes()
    if changes:
        print("refused: format 3's layout is not what the frozen images were made with:", file=sys.stderr)
        for line in changes:
            print("  " + line, file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="urdos-store-v3-", dir=ROOT / "build" if (ROOT / "build").is_dir() else None) as scratch:
        out = pathlib.Path(scratch)
        made = subprocess.run([str(maker), "--make", str(DATA / "card.prov"), str(out)], capture_output=True, text=True, timeout=600)
        if made.returncode != 0:
            print(made.stderr, file=sys.stderr)
            print("refused: the images were not made", file=sys.stderr)
            return 2
        shutil.copyfile(DATA / "card.prov", out / "card.prov")
        new = sums(out)
        if write:
            for name in new:
                if name != "card.prov":
                    shutil.copyfile(out / name, DATA / name)
            (DATA / "sha256.txt").write_text("".join(f"{digest}  {name}\n" for name, digest in new.items()), encoding="ascii")
            print(f"written: {len(new) - 1} files and sha256.txt in {DATA.relative_to(ROOT)}")
            return 0
    frozen: dict[str, str] = {}
    for line in (DATA / "sha256.txt").read_text(encoding="ascii").splitlines():
        digest, _, name = line.partition("  ")
        frozen[name] = digest
    differ = [name for name in new if frozen.get(name) != new[name]]
    for name in new:
        print(f"{'same' if name not in differ else 'DIFFERS'}  {name}")
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
