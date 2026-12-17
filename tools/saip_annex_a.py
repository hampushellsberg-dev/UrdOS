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

"""UrdOS: the file system templates of the profile package format, read from the document.

Annex A of the TCA eUICC Profile Package specification defines the templates as ruled tables:
pages 69 to 110 of version 3.4.1, and pages 57 to 78 of version 2.3.1, which has the first
versions of the templates that version 3.4.1 gives only from their second version on. The text of those pages in the specification library has
lost the cells (a cell that wraps takes three lines, and its neighbours stand between them), so
this tool reads the PDF itself: the rules of every table from a vector rendering of the page,
the words from their bounding boxes, each word into the cell it stands in. Nothing is typed by
hand, and nothing comes from another implementation.

Usage:
  saip_annex_a.py write <3.4.1|2.3.1> <pdf> <out.tsv>    read that version of the document and write its templates
  saip_annex_a.py check <3.4.1|2.3.1> <pdf> <out.tsv>    say whether the file is what the document gives
  saip_annex_a.py census <out.tsv> <pages dir>           hold the rows to the text of the same pages in the specification library

The output has one line per file of a template, tab separated, under a line that names the
template: its name and version by the identifier in the text above the table (Annex B has the
same list), the clause, the kind ("created by default" or not), the page. Lines that begin with
"note" carry what the document says beside the table: notes, and which files have a high update
activity. tools/saip_gen.py makes the card's tables from this file.

The census is the check that no row was lost on the way: the library's text of a page comes from
another conversion of the same PDF, which knows nothing of rules and cells. A row shows there as
a line with a file identifier among its first words and a file type behind it. Every such row has
to be among the rows of that page here. (Seven rows that stand first on a page, in a table that
goes on from the page before, were lost once: such a row has no rule above it.)

Needs poppler's pdftocairo and pdftotext.
"""
from __future__ import annotations

import html
import pathlib
import re
import subprocess
import sys
import tempfile

# Per version of the document: the pages of Annex A, and the running header of a page.
DOCUMENTS = {
    "3.4.1": (69, 110, "Enabling trust in a connected future"),
    "2.3.1": (57, 78, "Securing connected and mobile services"),
}
COLUMNS = ("Ass. Serv.", "FID", "EF Name", "File Type", "NB Rec.", "File / Rec Size", "Access Rules", "SFI", "Default Value",
           "Content Required", "Parameters", "Version")


class Unreadable(Exception):
    """The document is not laid out as this tool expects."""


def rules(pdf: str, page: int) -> tuple[list[tuple[float, float, float]], list[tuple[float, float, float]]]:
    """The rule segments of a page: thin black filled rectangles of the vector rendering, as (from, to, at)."""
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "page.svg"
        subprocess.run(["pdftocairo", "-svg", "-f", str(page), "-l", str(page), pdf, str(out)], check=True, capture_output=True)
        svg = out.read_text()
    horizontal, vertical = [], []
    for attrs in re.findall(r"<path([^>]*)>", svg):
        d = re.search(r'\bd="([^"]*)"', attrs)
        fill = re.search(r'fill="rgb\(([^)]*)\)"', attrs)
        if not d or not fill or "transform" in attrs:
            continue
        if [float(v.strip(" %")) for v in fill.group(1).split(",")] != [0.0, 0.0, 0.0]:
            continue
        if not re.match(r"^M [-\d. ]+ L [-\d. ]+ L [-\d. ]+ L [-\d. ]+ Z", d.group(1)):
            continue
        numbers = [float(v) for v in re.findall(r"-?\d+(?:\.\d+)?", d.group(1))]
        xs, ys = numbers[0:8:2], numbers[1:8:2]
        x0, x1, y0, y1 = min(xs), max(xs), min(ys), max(ys)
        if y1 - y0 < 1.6 and x1 - x0 > 3:
            horizontal.append((x0, x1, (y0 + y1) / 2))
        elif x1 - x0 < 1.6 and y1 - y0 > 3:
            vertical.append((y0, y1, (x0 + x1) / 2))
    return horizontal, vertical


def words(pdf: str, page: int) -> list[tuple[float, float, float, float, str]]:
    out = subprocess.run(["pdftotext", "-bbox", "-f", str(page), "-l", str(page), pdf, "-"], check=True, capture_output=True, text=True).stdout
    return [(float(a), float(b), float(c), float(d), html.unescape(text))
            for a, b, c, d, text in re.findall(r'<word xMin="([\d.]+)" yMin="([\d.]+)" xMax="([\d.]+)" yMax="([\d.]+)">(.*?)</word>', out)]


def cluster(values: list[float], tolerance: float = 1.5) -> list[float]:
    groups: list[list[float]] = []
    for value in sorted(values):
        if groups and value - groups[-1][-1] <= tolerance:
            groups[-1].append(value)
        else:
            groups.append([value])
    return [sum(group) / len(group) for group in groups]


def lines_of(cell: list[tuple[float, float, str]]) -> list[str]:
    lines: dict[float, list[tuple[float, str]]] = {}
    for y, x, text in sorted(cell):
        key = next((k for k in lines if abs(k - y) <= 2.5), y)
        lines.setdefault(key, []).append((x, text))
    return [" ".join(text for _x, text in sorted(line)) for _key, line in sorted(lines.items())]


def page_items(pdf: str, page: int) -> list[tuple[float, str, object]]:
    """What a page holds from top to bottom: ("text", line) and ("table", rows of cells, each cell a list of lines)."""
    horizontal, vertical = rules(pdf, page)
    page_words = words(pdf, page)
    ys = cluster([at for _a, _b, at in horizontal])
    tables = []
    start = 0
    for i in range(1, len(ys) + 1):
        joined = i < len(ys) and any(v0 <= ys[i - 1] + 1.5 and v1 >= ys[i] - 1.5 for v0, v1, _x in vertical)
        if not joined:
            if i - start >= 2:
                tables.append(ys[start:i])
            start = i
    items: list[tuple[float, str, object]] = []
    covered: list[tuple[float, float]] = []
    for table_ys in tables:
        top, bottom = table_ys[0], table_ys[-1]
        inside = [(v0, v1, x) for v0, v1, x in vertical if v1 > top - 1.5 and v0 < bottom + 1.5]
        xs = cluster([x for _v0, _v1, x in inside])
        if len(xs) < 2:
            continue
        # A table that goes on from the page before has no rule above its first row, and one that goes on to the next
        # page may have none below its last: the vertical rules still reach to where such a row begins or ends.
        reach_up, reach_down = min(v0 for v0, _v1, _x in inside), max(v1 for _v0, v1, _x in inside)
        if reach_up < top - 3:
            table_ys = [reach_up] + table_ys
            top = reach_up
        if reach_down > bottom + 3:
            table_ys = table_ys + [reach_down]
            bottom = reach_down
        covered.append((top, bottom))
        rows = []
        for r in range(len(table_ys) - 1):
            y0, y1 = table_ys[r], table_ys[r + 1]
            cells: list[list[tuple[float, float, str]]] = [[] for _ in range(len(xs) - 1)]
            for xmin, ymin, xmax, ymax, text in page_words:
                cx, cy = (xmin + xmax) / 2, (ymin + ymax) / 2
                if y0 < cy < y1 and xs[0] < cx < xs[-1]:
                    cells[max(c for c in range(len(xs) - 1) if xs[c] < cx)].append((round(ymin, 0), xmin, text))
            # A cell that spans columns has no rule between them in this row.
            whole = all(any(abs(x - xs[c]) < 1.5 and v0 <= y0 + 1.5 and v1 >= y1 - 1.5 for v0, v1, x in vertical) for c in range(len(xs)))
            rows.append(([lines_of(cell) for cell in cells], whole))
        items.append((top, "table", rows))
    loose = [(round(ymin, 0), xmin, text) for xmin, ymin, xmax, ymax, text in page_words
             if not any(top - 1.5 < (ymin + ymax) / 2 < bottom + 1.5 for top, bottom in covered)]
    by_line: dict[float, list[tuple[float, str]]] = {}
    for y, x, text in sorted(loose):
        key = next((k for k in by_line if abs(k - y) <= 2.5), y)
        by_line.setdefault(key, []).append((x, text))
    for y, line in by_line.items():
        items.append((y, "text", " ".join(text for _x, text in sorted(line))))
    return sorted(items, key=lambda item: item[0])


def one_line(cell: list[str]) -> str:
    return " ".join(cell).strip()


def header_row(cells: list[list[str]]) -> bool:
    joined = [re.sub(r"[^A-Za-z]", "", one_line(cell)).lower() for cell in cells]
    return "fid" in joined and "efname" in joined


def read(pdf: str, version: str) -> list[str]:
    first_page, last_page, running_header = DOCUMENTS[version]
    out: list[str] = []
    template: dict | None = None
    columns: list[str] | None = None
    clause = ""
    kind = ""
    pending_oid = ""
    high = ""
    counts: dict[str, int] = {}

    def close_high() -> None:
        nonlocal high
        if high and template is not None:
            out.append("note\t" + re.sub(r"\s+", " ", high).strip())
        high = ""

    for page in range(first_page, last_page + 1):
        for _y, what, value in page_items(pdf, page):
            if what == "text":
                line = str(value).strip()
                if line.startswith(running_header) or re.match(r"^\d+$", line):
                    continue
                heading = re.match(r"^(9(?:\.\d+)+)\s+(\S.*)$", line)
                if heading:
                    close_high()
                    clause = f"{heading.group(1)} {heading.group(2)}"
                    if re.match(r"^9\.(9|10\.3)\b", heading.group(1)):
                        # Access rules: tables of another kind, for the profile's creator.
                        template = None
                        columns = None
                    continue
                if "type template" in line or pending_oid == "kind":
                    close_high()
                    text = line
                    made = re.search(r'"(Not [Cc]reated by default|Created by default)"', text) or re.search(r"(Not [Cc]reated )?by default\"", text)
                    kind = "not-created-by-default" if (made and "Not" in made.group(0)) or "Not created" in text or "Not Created" in text else "created-by-default"
                    if 'by default" type template' in text and "Not" not in text and "Created" not in text:
                        # The sentence began on the line above ("... is a "Not created / by default" type template").
                        kind = "not-created-by-default" if pending_oid == "not" else kind
                    pending_oid = ""
                    continue
                if re.search(r'is a "Not created$', line):
                    pending_oid = "not"
                    continue
                if line.startswith("Template OID:") or pending_oid.startswith("Template OID:"):
                    pending_oid = (pending_oid + " " + line).strip() if pending_oid.startswith("Template OID:") else line
                    if "}" not in pending_oid:
                        continue
                    close_high()
                    oid = pending_oid.replace("- ", "-")
                    pending_oid = ""
                    found = re.search(r"template\(2\)\s*([a-z0-9-]+)\s*\((\d+)\)\s*(?:version\s*\d+\s*\((\d+)\))?\s*\}", oid)
                    if not found:
                        raise Unreadable(f"page {page}: a template identifier that does not read: {oid}")
                    template = {"name": found.group(1), "arc": int(found.group(2)), "version": int(found.group(3) or 1)}
                    columns = None
                    key = f"{template['name']} {template['version']}"
                    if key in counts:
                        raise Unreadable(f"page {page}: template {key} a second time")
                    counts[key] = 0
                    out.append(f"template\t{template['name']}\t{template['arc']}\t{template['version']}\t{kind}\t{clause}\tpage {page}")
                    continue
                if re.search(r"high update activity|High update activity", line) or high:
                    high = (high + " " + line).strip()
                    if line.rstrip().endswith("."):
                        close_high()
                    continue
                if template is not None and re.match(r"^(NOTE|Note)\b", line):
                    out.append("note\t" + line)
                continue
            rows = value
            if template is None:
                continue
            close_high()
            for cells, whole in rows:  # type: ignore[union-attr]
                if header_row(cells):
                    names = [re.sub(r"[^A-Za-z]", "", one_line(cell)).lower() for cell in cells]
                    columns = []
                    for name in names:
                        match = next((c for c in COLUMNS if re.sub(r"[^A-Za-z]", "", c).lower() == name
                                      or (name.startswith("acce") and c == "Access Rules") or (name.startswith("filetyp") and c == "File Type")), None)
                        if match is None:
                            raise Unreadable(f"page {page}: a column named {name!r}")
                        columns.append(match)
                    continue
                if columns is None:
                    raise Unreadable(f"page {page}: a table of template {template['name']} before its header")
                if not whole or len(cells) != len(columns):
                    out.append("note\t" + " ".join(one_line(cell) for cell in cells if cell).strip())
                    continue
                row = dict(zip(columns, cells))
                fields = [" / ".join(row.get(column, [])) for column in COLUMNS]
                if not fields[1] and not fields[2]:
                    out.append("note\t" + " ".join(field for field in fields if field))
                    continue
                counts[f"{template['name']} {template['version']}"] += 1
                out.append("file\t" + "\t".join(field if field else "-" for field in fields) + f"\tpage {page}")
    close_high()
    out.insert(0, "# " + "\t".join(("file",) + COLUMNS + ("page",)))
    out.insert(0, "# Read from the PDF by tools/saip_annex_a.py; not edited by hand. A cell's lines are joined by ' / '; '-' is an empty cell.")
    out.insert(0, f"# The file system templates of Annex A of the TCA eUICC Profile Package specification v{version}, pages {first_page} to {last_page}.")
    return out


def census(tsv: pathlib.Path, pages: pathlib.Path) -> int:
    kept: dict[int, dict[str, int]] = {}
    for line in tsv.read_text(encoding="utf-8").splitlines():
        cells = line.split("\t")
        if cells[0] != "file":
            continue
        page = int(cells[-1].split()[1])
        words_of_fid = cells[2].replace(" / ", " ").split()
        fid = words_of_fid[0].upper() if words_of_fid else "-"
        kept.setdefault(page, {})
        kept[page][fid] = kept[page].get(fid, 0) + 1
    file_type = re.compile(r"\b(TR|LF|CY|DF|ADF|MF|BER-?|NA)\b")
    row = re.compile(r"^\s*(?:and\s+)?(?:\d+(?:\s*(?:,|or|and)\s*\d+)*\s+)?([0-9A-F]{4})\b(.*)$")
    first_of_range = re.compile(r"^\s*([0-9A-F]{4}) to\s*$")
    lost = unseen = rows = 0
    for page in sorted(kept):
        source = pages / f"page-{page:03d}.md"
        if not source.is_file():
            print(f"saip_annex_a: no text of page {page} in {pages}")
            return 1
        seen: dict[str, int] = {}
        for line in source.read_text(encoding="utf-8").splitlines():
            match = first_of_range.match(line)
            if match is None:
                match = row.match(line)
                if match is None or not file_type.search(match.group(2)):
                    continue
            seen[match.group(1)] = seen.get(match.group(1), 0) + 1
        rows += sum(kept[page].values())
        for fid, count in seen.items():
            if count > kept[page].get(fid, 0):
                lost += count - kept[page].get(fid, 0)
                print(f"saip_annex_a: page {page}: the text has {count} row(s) of file '{fid}', the table read from the page {kept[page].get(fid, 0)}")
        # A row whose first cell wraps ("109 for / USIM and / 15 for ISIM") stands in the text over several lines and is not seen there.
        unseen += sum(max(0, count - seen.get(fid, 0)) for fid, count in kept[page].items() if re.fullmatch(r"[0-9A-F]{4}", fid))
    print(f"{tsv}: {rows} rows on {len(kept)} pages; rows of the library's text that are not among them: {lost}; "
          f"rows the text does not show on one line: {unseen}")
    return 1 if lost else 0


def main() -> int:
    if len(sys.argv) == 4 and sys.argv[1] == "census":
        return census(pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))
    if len(sys.argv) != 5 or sys.argv[1] not in ("write", "check") or sys.argv[2] not in DOCUMENTS:
        print(__doc__)
        return 2
    try:
        text = "\n".join(read(sys.argv[3], sys.argv[2])) + "\n"
    except Unreadable as unreadable:
        print(f"saip_annex_a: {unreadable}")
        return 1
    out = pathlib.Path(sys.argv[4])
    if sys.argv[1] == "write":
        out.write_text(text, encoding="utf-8")
        templates = text.count("\ntemplate\t")
        print(f"{out}: {templates} templates, {text.count(chr(10) + 'file' + chr(9))} files")
        return 0
    if not out.is_file() or out.read_text(encoding="utf-8") != text:
        print(f"{out}: not what the document gives; run tools/saip_annex_a.py write")
        return 1
    print(f"{out}: as read from the document")
    return 0


if __name__ == "__main__":
    sys.exit(main())
