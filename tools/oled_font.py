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

"""UrdOS: the glyphs of the Pico 2's display, from the X11 misc-fixed 5x7 bitmap font (public domain).

Reads /usr/share/fonts/X11/misc/5x7.pcf.gz with Pillow's PCF reader and writes, for the printable ASCII characters
0x20 to 0x7E, five column octets per glyph: bit 0 is the top row, as the SSD1306 lays a page out (one octet a column of
eight rows, the least significant bit at the top: SSD1306 datasheet Rev 1.1 clause 8.7, GDDRAM). No glyph is typed by
hand; `--check <file>` says whether the kept file is what this script writes.

Usage: oled_font.py <out.inc> | --check <file.inc>
"""
from __future__ import annotations

import gzip
import io
import pathlib
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[0]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

FONT = pathlib.Path("/usr/share/fonts/X11/misc/5x7.pcf.gz")
FIRST, LAST, WIDTH, HEIGHT = 0x20, 0x7E, 5, 7


def glyphs() -> list[list[int]]:
    from PIL import PcfFontFile

    font = PcfFontFile.PcfFontFile(io.BytesIO(gzip.decompress(FONT.read_bytes())))
    out = []
    for code in range(FIRST, LAST + 1):
        entry = font.glyph[code]
        if entry is None:
            raise SystemExit(f"oled_font.py: the font has no glyph for {code:#04x}")
        _advance, box, _source, image = entry
        # Each glyph of misc-fixed 5x7 is its whole cell: the box from 6 above the baseline to 1 below, 5 wide.
        if box != (0, -6, 5, 1) or image.size != (WIDTH, HEIGHT):
            raise SystemExit(f"oled_font.py: glyph {code:#04x} is not a whole 5x7 cell ({box}, {image.size})")
        columns = [0] * WIDTH
        for y in range(HEIGHT):
            for x in range(WIDTH):
                if image.getpixel((x, y)):
                    columns[x] |= 1 << y
        out.append(columns)
    return out


def text() -> str:
    lines = [C_HEADER + "/* Made by tools/oled_font.py from the X11 misc-fixed 5x7 font (public domain): 5 column octets per character,",
             " * 0x20 to 0x7E, bit 0 the top row. Not edited by hand. */"]
    for code, columns in zip(range(FIRST, LAST + 1), glyphs()):
        shown = chr(code) if chr(code) not in "\\*/" else " "
        lines.append("    { " + ", ".join(f"0x{c:02X}u" for c in columns) + f" }}, /* {code:#04x} {shown} */")
    return "\n".join(lines) + "\n"


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        same = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8") == text()
        print(f"{sys.argv[2]}: {'what oled_font.py writes' if same else 'NOT what oled_font.py writes'}")
        return 0 if same else 1
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    pathlib.Path(sys.argv[1]).write_text(text(), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
