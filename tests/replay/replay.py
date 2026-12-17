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

"""UrdOS: the recorded bring-up of a terminal, played against the card.

Usage: replay.py <urdos-host> <image, flash file or link:<device>> <skeleton> <exceptions.tsv> <provisioning script> <expected totals> [--verbose]

The skeleton (tools/bringup_skeleton.py) says what the terminal did and what class of status
the recorded card gave. This script is that terminal again: it keeps instruction, parameters
and file from the skeleton and takes everything a terminal takes from the card in front of it
from this card: the length after '61 xx' and '6C xx', record lengths from the FCP, the name
of the USIM from EF.DIR. It sends FETCH only after '91 xx', and reads a file only if its
selection worked.

A row is "same" when the card's status is of the class the recorded card gave. A read of a
record or an offset that the file on this card does not have is not sent, as a terminal that
read this card's FCP would not send it; such rows are counted as "size". Any other row that
differs has to match a line of the exceptions table, else the run fails.

Two things keep the run from passing while the card is wrong. The sizes a terminal acts on are
not taken on the card's word: every FCP this terminal reads is held against the script the
image was built from, and a size, record length or record count that differs fails the run.
And the totals of every column have to be the ones in the expected-totals file, which changes
only together with the code or the exceptions that move a row.
"""
from __future__ import annotations

import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import aka_reference  # noqa: E402  (tests/aka_reference.py: the test algorithm a second time)

USIM_PREFIX = bytes.fromhex("A0000000871002")
ISIM_PREFIX = bytes.fromhex("A0000000871004")
ROOT = Path(__file__).resolve().parent.parent.parent


def services_cleared() -> dict[str, set[int]]:
    """The services the card clears in EF UST and EF IST at installation: those of
    tools/data/uicc_services.tsv that wait for a function whose switch in features.h is 0."""
    switches = {}
    for line in (ROOT / "core" / "include" / "urdos" / "features.h").read_text(encoding="utf-8").splitlines():
        words = line.split()
        if len(words) >= 3 and words[0] == "#define" and words[1].startswith("URDOS_HAS_"):
            switches[words[1][len("URDOS_HAS_"):].lower().replace("_", "-")] = words[2] != "0"
    cleared: dict[str, set[int]] = {"UST": set(), "IST": set()}
    for line in (ROOT / "tools" / "data" / "uicc_services.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        table, number, _, verdict, function = line.split("\t")[:5]
        # The ProSe sub-tables are rows of the table too; the replay holds EF UST and EF IST only.
        if verdict == "function" and not switches[function] and table in cleared:
            cleared[table].add(int(number))
    return cleared


def settled(table: bytes, services: set[int]) -> bytes:
    """A service table as the card leaves it: the services cleared that the file is long enough to hold."""
    out = bytearray(table)
    for number in services:
        if (number - 1) // 8 < len(out):
            out[(number - 1) // 8] &= ~(1 << ((number - 1) % 8)) & 0xFF
    return bytes(out)


def status_class(sw: int) -> str:
    if sw == 0x9000 or sw >> 8 in (0x91, 0x61):
        return "ok"
    if sw & 0xFFF0 == 0x63C0:
        return "63Cx"
    if sw >> 8 == 0x6C:
        return "6Cxx"
    return f"{sw:04X}"


class Card:
    def __init__(self, host: str, image: str) -> None:
        # A file that ends in .flash is a store in a flash file; link:<device> the card on a board at
        # the end of the link of docs/usb-link.md; anything else a plain image.
        if image.startswith("link:"):
            card = ["--link", image[len("link:"):]]
        else:
            card = ["--flash" if image.endswith(".flash") else "--image", image]
        self.process = subprocess.Popen([host, *card, "--stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.sent = 0

    def control(self, word: str) -> None:
        self.process.stdin.write(word + "\n")
        self.process.stdin.flush()

    def apdu(self, command: bytes) -> tuple[bytes, int]:
        self.process.stdin.write(command.hex() + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline().strip()
        self.sent += 1
        if len(line) < 4:
            raise RuntimeError(f"the card gave no answer to {command.hex()}")
        raw = bytes.fromhex(line)
        return raw[:-2], int.from_bytes(raw[-2:], "big")

    def close(self) -> int:
        self.process.stdin.close()
        return self.process.wait(timeout=10)


class Terminal:
    """What a terminal's transport layer and file layer do (TS 102 221 v18.4 clauses 7.3.1.1 and 14.1)."""

    def __init__(self, card: Card) -> None:
        self.card = card
        self.usim: bytes | None = None
        self.record_length: int | None = None   # of the EF selected last, from its FCP
        self.record_count: int | None = None
        self.file_size: int | None = None
        self.where = ""                         # the path selected last
        self.directory = ""                     # the current directory, as a path
        self.selected = True                    # did the last selection work?
        self.pending_proactive = False
        self.last_luicc: dict[str, int] = {}

    def power_cycle(self) -> None:
        self.card.control("off")
        self.card.control("on")
        self.record_length = None
        self.record_count = None
        self.file_size = None
        self.where = ""
        self.directory = ""
        self.selected = True
        self.pending_proactive = False
        self.last_luicc.clear()

    def exchange(self, command: bytes) -> tuple[bytes, int, int]:
        """One command with what T=0 has the terminal do next. Returns data, final status, first status."""
        data, first = self.card.apdu(command)
        sw = first
        if sw >> 8 == 0x61:
            data, sw = self.card.apdu(bytes([0x00, 0xC0, 0x00, 0x00, sw & 0xFF]))
        if sw >> 8 == 0x91:
            self.pending_proactive = True
        return data, sw, first

    def case2(self, header: bytes, le: int) -> tuple[bytes, int, int]:
        data, sw, first = self.exchange(header + bytes([le & 0xFF]))
        if sw >> 8 == 0x6C:
            data, sw, _ = self.exchange(header + bytes([sw & 0xFF]))
        return data, sw, first

    def note_fcp(self, fcp: bytes) -> None:
        self.record_length = None
        self.record_count = None
        self.file_size = None
        if len(fcp) < 2 or fcp[0] != 0x62:
            return
        at = 2
        while at + 2 <= len(fcp):
            tag, length = fcp[at], fcp[at + 1]
            value = fcp[at + 2:at + 2 + length]
            if tag == 0x82 and length == 5:
                self.record_length = int.from_bytes(value[2:4], "big")
                self.record_count = value[4]
            elif tag == 0x80:
                self.file_size = int.from_bytes(value, "big")
            at += 2 + length

    def learn_usim(self) -> None:
        """Clause 14.3.1: the application is found in EF.DIR."""
        if self.usim is not None:
            return
        data, sw, _ = self.exchange(bytes.fromhex("00A40804022F00"))
        if status_class(sw) != "ok":
            return
        self.note_fcp(data)
        length = self.record_length or 0
        for number in range(1, 9):
            record, sw, _ = self.case2(bytes([0x00, 0xB2, number, 0x04]), length)
            if status_class(sw) != "ok":
                break
            at = record.find(b"\x4F")
            if at >= 0 and record[at + 2:at + 2 + record[at + 1]].startswith(USIM_PREFIX):
                self.usim = record[at + 2:at + 2 + record[at + 1]]
                break


def files_of(script: str) -> tuple[dict[str, tuple[int, int, int]], dict[str, bytes], dict[tuple[str, int], str]]:
    """From the provisioning script, per path as a terminal names it: file size, record length and record count;
    the content; and which file an SFI means in which directory."""
    rows: dict[str, dict[str, str]] = {}
    usim = None
    naa: dict[str, str] = {}
    for line in Path(script).read_text(encoding="ascii").splitlines():
        words = line.split()
        if not words or words[0] not in ("ef", "link", "adf"):
            continue
        fields = dict(word.split("=", 1) for word in words[2:])
        if words[0] == "adf":
            if bytes.fromhex(fields["name"]).startswith(USIM_PREFIX):
                usim = words[1]
                naa[words[1]] = "UST"
            elif bytes.fromhex(fields["name"]).startswith(ISIM_PREFIX):
                naa[words[1]] = "IST"
            continue
        rows[fields["in"] + "/" + words[1]] = fields
    out: dict[str, tuple[int, int, int]] = {}
    content: dict[str, bytes] = {}
    by_sfi: dict[tuple[str, int], str] = {}
    cleared = services_cleared()
    for path, fields in rows.items():
        owner = rows[fields["to"]] if "to" in fields else fields
        if owner.get("type") == "tr":
            shape = (int(owner["size"]), 0, 0)
        else:
            shape = (int(owner["reclen"]) * int(owner["records"]), int(owner["reclen"]), int(owner["records"]))
        parts = path.split("/")[1:]
        if usim is not None and parts and parts[0] == usim:
            parts[0] = "7FFF"
        out["/".join(parts)] = shape
        body = bytes.fromhex(owner.get("data", ""))
        body = body + b"\xFF" * (shape[0] - len(body))   # a new file is all 'FF'
        # EF UST of a USIM, EF IST of an ISIM: the card clears what this build lacks (urdos_services_settle).
        table = naa.get(path.split("/")[1]) if len(path.split("/")) == 3 else None
        if table is not None and owner.get("type") == "tr" and path.split("/")[2] == {"UST": "6F38", "IST": "6F07"}[table]:
            body = settled(body, cleared[table])
        content["/".join(parts)] = body
        sfi = fields.get("sfi", "none")
        number = (int(parts[-1], 16) & 0x1F) if sfi == "fid" else 0 if sfi == "none" else int(sfi)
        if 1 <= number <= 30:
            by_sfi[("/".join(parts[:-1]), number)] = "/".join(parts)
    return out, content, by_sfi


def usim_key_of(script: str) -> tuple[bytes, int] | None:
    """The key and the RES length in bits that the script gives the USIM, when its algorithm is the test algorithm."""
    usim = None
    for line in Path(script).read_text(encoding="ascii").splitlines():
        words = line.split()
        if words[:1] == ["adf"]:
            fields = dict(word.split("=", 1) for word in words[2:])
            if bytes.fromhex(fields["name"]).startswith(USIM_PREFIX):
                usim = "3F00/" + words[1]
        elif words[:1] == ["aka"]:
            fields = dict(word.split("=", 1) for word in words[1:])
            if fields["in"] == usim and fields["algorithm"] == "3":
                return bytes.fromhex(fields["key"]), 32 << (int(fields["options"], 16) & 7)
    return None


def parse(line: str) -> tuple[str, dict[str, str], str]:
    left, _, expected = line.partition(" -> ")
    words = left.split()
    fields: dict[str, str] = {}
    for word in words[1:]:
        key, _, value = word.partition("=")
        fields[key] = value
    return words[0], fields, expected.strip()


def main() -> int:
    host, image, skeleton_path, exceptions_path, script_path, expected_path = sys.argv[1:7]
    verbose = "--verbose" in sys.argv
    truth, content, by_sfi = files_of(script_path)
    usim_key = usim_key_of(script_path)
    challenges = 0
    authenticated = 0
    written: set[str] = set()   # files this terminal has written to: their content is no longer the script's
    expected_totals = {}
    for line in Path(expected_path).read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            label, _, count = line.rpartition("\t")
            expected_totals[label] = int(count)
    exceptions: dict[tuple[str, str], tuple[str, str]] = {}
    for line in Path(exceptions_path).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        instruction, target, label, reason = line.split("\t")
        exceptions[(instruction, target)] = (label, reason)
    lines = Path(skeleton_path).read_text(encoding="ascii").splitlines()
    if not lines or lines[0] != "urdos-bringup-skeleton 1" or lines[-1] != "end":
        print("replay: the skeleton is not whole")
        return 2

    card = Card(host, image)
    terminal = Terminal(card)
    counts: dict[str, Counter] = defaultdict(Counter)
    used: Counter = Counter()
    failures: list[str] = []
    notes: Counter = Counter()
    follows: tuple[str, str] | None = None   # the exception a failed selection put the next reads under
    fcp_checked: set[str] = set()
    content_checked = 0
    last_was: tuple[str, int] | None = None
    sessions = 0

    def judge(name: str, target: str, expected: str, got: str | None, row: int, line: str) -> None:
        nonlocal follows
        if got is not None and got == expected:
            counts[name]["same"] += 1
            return
        key = (name, target) if (name, target) in exceptions else (name, "*")
        if key in exceptions:
            label = exceptions[key][0]
            counts[name][label] += 1
            used[key] += 1
            if name == "SELECT":
                follows = key
            return
        counts[name]["DIFFERS"] += 1
        failures.append(f"row {row}: {line}   card: {got}")

    for row, line in enumerate(lines[1:-1], start=2):
        if not line or line.startswith("#"):
            continue
        if line == "reset":
            terminal.power_cycle()
            follows = None
            last_was = None
            sessions += 1
            continue
        name, f, expected = parse(line)
        target = "*"
        got: str | None = None
        if name == "SELECT":
            p2 = int(f.get("p2", "04"), 16)
            follows = None
            if "aid" in f:
                target = "aid"
                if f["aid"] != "usim":
                    notes["a SELECT by a name that is no USIM was not replayed"] += 1
                    continue
                terminal.learn_usim()
                if terminal.usim is None:
                    failures.append(f"row {row}: no USIM application in EF.DIR")
                    continue
                command = bytes([0x00, 0xA4, 0x04, p2, len(terminal.usim)]) + terminal.usim
            else:
                how = "fid" if "fid" in f else "path" if "path" in f else "relpath"
                target = f[how]
                path = bytes.fromhex(target.replace("/", ""))
                command = bytes([0x00, 0xA4, {"fid": 0x00, "path": 0x08, "relpath": 0x09}[how], p2, len(path)]) + path
            data, sw, _ = terminal.exchange(command)
            got = status_class(sw)
            terminal.selected = got == "ok"
            if terminal.selected:
                terminal.note_fcp(data)
                terminal.where = "7FFF" if target == "aid" else "" if target == "3F00" else target
                target_key = terminal.where
                # The directory a later SFI is looked for in: the file's own, or the directory just selected.
                terminal.directory = target_key.rpartition("/")[0] if target_key in truth else target_key
                if target in truth and "fcp" in f:
                    said = (terminal.file_size or 0, terminal.record_length or 0, terminal.record_count or 0)
                    if said != truth[target]:
                        failures.append(f"row {row}: the FCP of {target} says size, record length, records {said}; the image was built with {truth[target]}")
                    fcp_checked.add(target)
            judge(name, target, expected, got, row, line)
        elif name == "GET_RESPONSE":
            # The transport layer's own doing: this terminal sent its GET RESPONSE where its card asked for one.
            counts[name]["transport"] += 1
        elif name in ("FETCH", "TERMINAL_RESPONSE", "ENVELOPE"):
            if name == "FETCH" and terminal.pending_proactive:
                failures.append(f"row {row}: the card announced a proactive command; this replay does not know that session")
            judge(name, "*", expected, None, row, line)
        elif name in ("READ_BINARY", "READ_RECORD", "SEARCH_RECORD", "UPDATE_BINARY", "UPDATE_RECORD"):
            by_sfi_form = "sfi" in f
            if not by_sfi_form and not terminal.selected:
                # A terminal does not read a file it failed to select.
                if follows is not None:
                    counts[name][exceptions[follows][0]] += 1
                    used[follows] += 1
                else:
                    counts[name]["DIFFERS"] += 1
                    failures.append(f"row {row}: {line}   not sent: the selection before it failed on this card")
                continue
            sfi = int(f["sfi"]) if by_sfi_form else 0
            length = int(f["len"])
            # A file read by SFI is named by the directory it is looked for in. On this card it is the
            # file the image has under that SFI there, and it becomes the current EF (clause 8.4.3).
            target = f"{terminal.directory or 'MF'}:sfi={sfi}" if by_sfi_form else "*"
            if by_sfi_form and (terminal.directory, sfi) in by_sfi:
                terminal.where = by_sfi[(terminal.directory, sfi)]
                terminal.selected = True
                size, record_length, record_count = truth[terminal.where]
                terminal.file_size, terminal.record_length, terminal.record_count = size, record_length or None, record_count or None
            if not by_sfi_form and name == "READ_BINARY" and terminal.file_size is not None and int(f["offset"]) >= terminal.file_size:
                counts[name]["size"] += 1
                continue
            if not by_sfi_form and name == "READ_RECORD" and int(f["mode"]) == 4 and terminal.record_count is not None and \
                    int(f["rec"]) > terminal.record_count:
                counts[name]["size"] += 1
                continue
            if name in ("READ_BINARY", "UPDATE_BINARY"):
                offset = int(f["offset"])
                header = bytes([0x00, 0xB0 if name == "READ_BINARY" else 0xD6, (0x80 | sfi) if by_sfi_form else offset >> 8, offset & 0xFF])
                if name == "READ_BINARY":
                    data, sw, first = terminal.case2(header, length)
                    if first >> 8 == 0x6C:
                        notes["a read was repeated with the length this card has"] += 1
                    if status_class(sw) == "ok" and terminal.where in content and terminal.where not in written:
                        if data != content[terminal.where][offset:offset + len(data)]:
                            failures.append(f"row {row}: {terminal.where} from offset {offset}: the card returned other bytes than the image was built with")
                        content_checked += 1
                else:
                    data, sw, _ = terminal.exchange(header + bytes([length]) + b"\xFF" * length)
                    written.add(terminal.where)
            else:
                p2 = (sfi << 3) | int(f["mode"])
                known = terminal.record_length
                if name == "READ_RECORD":
                    data, sw, first = terminal.case2(bytes([0x00, 0xB2, int(f["rec"]), p2]), known or length)
                    if first >> 8 == 0x6C:
                        notes["a read was repeated with the length this card has"] += 1
                    if int(f["mode"]) == 4 and status_class(sw) == "ok" and terminal.where in content and \
                            terminal.where not in written and known:
                        start = (int(f["rec"]) - 1) * known
                        if data != content[terminal.where][start:start + known]:
                            failures.append(f"row {row}: {terminal.where} record {f['rec']}: the card returned other bytes than the image was built with")
                        content_checked += 1
                elif name == "UPDATE_RECORD":
                    size = known or length
                    data, sw, _ = terminal.exchange(bytes([0x00, 0xDC, int(f["rec"]), p2, size]) + b"\xFF" * size)
                    written.add(terminal.where)
                else:
                    size = known or length
                    fill = f.get("fill", "FF")
                    if fill == "other":
                        notes["a search for a string that is not a fill pattern was not replayed"] += 1
                        continue
                    pattern = (b"\x00" + b"\xFF" * (size - 1)) if fill == "00FF" else bytes([int(fill, 16)]) * size
                    data, sw, _ = terminal.exchange(bytes([0x00, 0xA2, int(f["rec"]), p2, size]) + pattern)
                    if int(f["mode"]) == 4 and status_class(sw) == "ok" and terminal.where in content and \
                            terminal.where not in written and known:
                        # A string as long as a record matches the records that equal it, from the one named on.
                        body = content[terminal.where]
                        want = bytes(n for n in range(int(f["rec"]), len(body) // known + 1) if body[(n - 1) * known:n * known] == pattern)
                        if data != want:
                            failures.append(f"row {row}: {terminal.where}: the search found records {data.hex()}, the image has {want.hex()}")
                        content_checked += 1
            judge(name, target, expected, status_class(sw), row, line)
        elif name == "STATUS":
            p1, p2, length = int(f["p1"], 16), int(f["p2"], 16), int(f["len"])
            header = bytes([0x80, 0xF2, p1, p2])
            if last_was == ("STATUS", p2) and "STATUS" in terminal.last_luicc:
                length = terminal.last_luicc["STATUS"]   # the header again with the length the card named
            data, sw = terminal.card.apdu(header + bytes([length & 0xFF]))
            terminal.last_luicc.pop("STATUS", None)
            if sw >> 8 == 0x6C:
                terminal.last_luicc["STATUS"] = sw & 0xFF
                if expected == "ok":
                    # The recorded terminal asked for the length its card had; this card has another.
                    data, sw = terminal.card.apdu(header + bytes([sw & 0xFF]))
                    notes["a STATUS was repeated with the length this card has"] += 1
            judge(name, "*", expected, status_class(sw), row, line)
            last_was = ("STATUS", p2)
            continue
        elif name in ("VERIFY_PIN", "UNBLOCK_PIN"):
            length = int(f["len"])
            if length != 0:
                notes["a PIN presentation with a value was not replayed"] += 1
                continue
            data, sw = terminal.card.apdu(bytes([0x00, 0x20 if name == "VERIFY_PIN" else 0x2C, 0x00, int(f["ref"], 16)]))
            judge(name, "*", expected, status_class(sw), row, line)
        elif name == "TERMINAL_CAPABILITY":
            # The template is this terminal's own, in the shape the recorded one had: the objects with
            # their lengths, and the template's length byte where the recorded one was not the length.
            if f.get("objects", "unreadable") == "unreadable":
                counts[name]["DIFFERS"] += 1
                failures.append(f"row {row}: {line}   the shape of the template is not in the skeleton")
                continue
            own = {0x80: bytes([0x01, 0x3C, 0xFF]), 0x82: bytes([0x00])}   # class A, 60 mA, no clock; no other interface
            body = b""
            for item in ([] if f["objects"] == "none" else f["objects"].split(",")):
                tag, _, size = item.partition(":")
                value = own.get(int(tag, 16), b"")[:int(size)]
                body += bytes([int(tag, 16), int(size)]) + value + bytes(int(size) - len(value))
            template = bytes([0xA9, int(f["template"], 16) if "template" in f else len(body)]) + body
            if len(template) != int(f["len"]):
                counts[name]["DIFFERS"] += 1
                failures.append(f"row {row}: {line}   the objects do not add up to the length")
                continue
            data, sw, _ = terminal.exchange(bytes([0x80, 0xAA, 0x00, 0x00, len(template)]) + template)
            judge(name, f"template={f['template']}" if "template" in f else "well-formed", expected, status_class(sw), row, line)
        elif name == "TERMINAL_PROFILE":
            length = int(f["len"])
            data, sw, _ = terminal.exchange(bytes([0x80, 0x10, 0x00, 0x00, length]) + bytes(length))
            judge(name, "*", expected, status_class(sw), row, line)
        elif name == "AUTHENTICATE":
            # The recorded challenge was made for the recorded card's key. This terminal plays the
            # network as well: a challenge of its own, with a token made for the key the image has.
            if usim_key is None or f["p2"] != "81" or terminal.directory.split("/")[0] != "7FFF":
                counts[name]["DIFFERS"] += 1
                failures.append(f"row {row}: {line}   no test algorithm key for the USIM in the script, another context, or outside the USIM")
                continue
            key, res_bits = usim_key
            challenges += 1
            rand = bytes((17 * challenges + 29 * i + row) & 0xFF for i in range(16))
            sqn = (0x20 * challenges + 1).to_bytes(6, "big")
            autn = aka_reference.network_autn(key, rand, sqn, bytes.fromhex("8000"))
            want = aka_reference.card(key, rand, autn, res_bits)
            data, sw, _ = terminal.exchange(bytes([0x00, 0x88, 0x00, 0x81, 34, 16]) + rand + bytes([16]) + autn)
            judge(name, "*", expected, status_class(sw), row, line)
            if status_class(sw) == "ok":
                # Service 27 (GSM access) of the image's EF UST decides whether Kc follows IK.
                ust = content.get("7FFF/6F38", b"")
                with_kc = len(ust) > 3 and bool(ust[3] & 0x04) and "7FFF/6F38" not in written
                answer = bytes([0xDB, len(want["res"])]) + want["res"] + bytes([16]) + want["ck"] + bytes([16]) + want["ik"]
                if with_kc:
                    answer += bytes([8]) + want["kc"]
                if data != answer:
                    failures.append(f"row {row}: the answer to the challenge is not RES, CK, IK{' and Kc' if with_kc else ''} of the image's key")
                # The same challenge with a wrong MAC, and with the AMF that asks for re-synchronisation.
                bad = autn[:15] + bytes([autn[15] ^ 0x01])
                _, sw_bad, _ = terminal.exchange(bytes([0x00, 0x88, 0x00, 0x81, 34, 16]) + rand + bytes([16]) + bad)
                if sw_bad != 0x9862:
                    failures.append(f"row {row}: a token with a wrong MAC was answered {sw_bad:04X}")
                resync = aka_reference.network_autn(key, rand, sqn, aka_reference.AMF_RESYNCH)
                auts, sw_auts, _ = terminal.exchange(bytes([0x00, 0x88, 0x00, 0x81, 34, 16]) + rand + bytes([16]) + resync)
                if sw_auts != 0x9000 or auts != bytes([0xDC, 14]) + aka_reference.card(key, rand, resync, res_bits)["auts"]:
                    failures.append(f"row {row}: the re-synchronisation was answered {sw_auts:04X} {auts.hex()}")
                authenticated += 1
        else:
            counts[name]["DIFFERS"] += 1
            failures.append(f"row {row}: {line}   this replay does not know the instruction")
        last_was = None

    ended = card.close()
    labels = ["same", "transport", "size", "toolkit", "file set", "malformed", "not built yet", "DIFFERS"]
    print(f"{'instruction':20s}" + "".join(f"{label:>14s}" for label in labels))
    totals: Counter = Counter()
    for name in sorted(counts, key=lambda n: -sum(counts[n].values())):
        print(f"{name:20s}" + "".join(f"{counts[name][label]:14d}" for label in labels))
        totals.update(counts[name])
    print(f"{'total':20s}" + "".join(f"{totals[label]:14d}" for label in labels))
    print(f"{sum(totals.values())} rows in {sessions} power cycles; {card.sent} commands sent to the card")
    for note, count in notes.items():
        print(f"note: {note}: {count}")
    for key, (label, reason) in exceptions.items():
        if used[key] == 0:
            # An exception nothing needs would excuse the next real difference of its kind.
            failures.append(f"the exception for {key[0]} {key[1]} ({label}) was not needed: take it out of {exceptions_path}")
        elif verbose:
            print(f"excepted {used[key]:4d}  {key[0]} {key[1]}: {label}: {reason}")
    print(f"{len(fcp_checked)} files: the sizes in their FCP are those the image was built with")
    print(f"{content_checked} reads and searches of a selected file: the answer is what the image was built with")
    print(f"{authenticated} challenges of this terminal's own: RES, CK and IK, the MAC failure and the re-synchronisation are those of the image's key")
    for label in labels:
        if totals[label] != expected_totals.get(label, 0):
            failures.append(f"the column '{label}' has {totals[label]} rows; {expected_totals.get(label, 0)} are expected ({expected_path})")
    for line in failures:
        print("DIFFERS", line)
    if ended != 0:
        print(f"replay: urdos-host ended with {ended}")
        return 1
    print(f"replay: {len(failures)} failures; {totals['not built yet']} rows wait for code that is not built yet")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
