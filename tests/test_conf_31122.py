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

"""UrdOS test: TS 31.122 v18.6 on the card with a profile, the procedures that need a whole profile.

Usage: test_conf_31122.py <urdos-host> <tools/data/ts31102_files.tsv> <differences.tsv>
                          <image> <its provisioning script> [<image> <script> ...] [--nai <image> <script>]

On the card through urdos-host's line interface, with code of its own for every reading:
  7.1 procedure 1  every EF of TS 31.102 v19.5 clause 4 (tools/data/ts31102_files.tsv) under its
                   directory: the mandatory ones there, each one there selectable by its
                   identifier, and its FCP as the table has it: tag '83', the structure in '82',
                   the size in '80' or the record length in '82', the SFI in '88' by the rules of
                   Rel-6 and later, and the access conditions of the EF ARR record '8B' names
                   (TS 102 221 v18.4 clauses 9.2.6 and 9.2.7, the key references of Table 9.3,
                   the access mode bits of Annex F Table F.1).
  7.1 procedure 3  an IMSI USIM: EF IMSI with SFI '07', DF 5GS, no EF SUPI_NAI.
  7.1 procedure 4  (the NAI image) a USIM with service 130: no EF IMSI, the length of the MNC 0 in
                   EF AD, DF 5GS, EF SUPI_NAI with SFI '09'.
  8.1.1            STATUS with class 'A0' after the USIM is activated: '6E 00'; with '80': '90 00'.
  8.2.2            the voltage classes of the ATR: '03', '06' or '07'.
  8.2.3            the USIM's minimum application clock frequency, when its FCP has one: '1E' or less.
  8.3 procedure 2  every EF under the USIM (the image's script names them) has a '8B'.
  8.4.1            EF ARR under the MF; the entries of EF DIR for a 3GPP application have a label
                   and no path.
A difference between the profile and the tables of TS 31.102 is not the card's: each one has to be
a row of <differences.tsv> (the file as directory/identifier, what differs, why). One that is not
there fails the test, as does a row that no longer differs. The card's own part, that every answer
says what the image holds, is the test of the image (tests/test_image.py) and the replay.
"""
from __future__ import annotations

import pathlib
import re
import selectors
import subprocess
import sys

# TS 102 221 v18.4 Annex F Table F.1: the access mode bits of an EF.
MODE_BITS = {"read": 0x01, "update": 0x02, "deactivate": 0x08, "activate": 0x10}
# INCREASE has no bit: an AM_DO with its instruction ('84', clause 9.2.2 and TS 102 221 Table 10.5 '32').
INCREASE = 0x32
# TS 102 221 v18.4 Table 9.3: the key references by level, in the words of the tables of TS 31.102.
LEVEL = {**{k: "PIN" for k in range(0x01, 0x09)}, 0x11: "PIN", **{k: "PIN2" for k in range(0x81, 0x89)},
         **{k: "ADM" for k in range(0x0A, 0x0F)}, **{k: "ADM" for k in range(0x8A, 0x8F)}}
STRUCTURE = {"tr": 0x01, "lf": 0x02, "cy": 0x06}
USIM = bytes.fromhex("A0000000871002")
THREE_GPP = (bytes.fromhex("A0000000871002"), bytes.fromhex("A0000000871004"))  # TS 101 220: the USIM's and the ISIM's application codes


def tlvs(data: bytes) -> list[tuple[int, bytes]]:
    """BER-TLV objects side by side: tags of one or two octets, lengths of one to three."""
    out, at = [], 0
    while at < len(data):
        tag = data[at]
        at += 1
        if tag & 0x1F == 0x1F:
            tag = (tag << 8) | data[at]
            at += 1
        size = data[at]
        at += 1
        if size & 0x80:
            count = size & 0x7F
            size = int.from_bytes(data[at:at + count], "big")
            at += count
        out.append((tag, data[at:at + size]))
        at += size
    return out


class Card:
    """The card behind urdos-host --stdin, one line out and one back, as a terminal's T = 0 transport fetches answers."""

    # A card that stops answering fails the test at once rather than at meson's timeout, which the
    # fault runner would count as undecided.
    ANSWER_SECONDS = 20

    def __init__(self, host: str, image: str):
        self.process = subprocess.Popen([host, "--image", image, "--stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        text=True, bufsize=1)
        self.waiting = selectors.DefaultSelector()
        self.waiting.register(self.process.stdout, selectors.EVENT_READ)

    def line(self, text: str) -> str:
        self.process.stdin.write(text + "\n")
        self.process.stdin.flush()
        if text in ("on", "off", "reset"):
            return ""
        if not self.waiting.select(self.ANSWER_SECONDS):
            self.process.kill()
            raise RuntimeError(f"urdos-host gave no answer to {text} within {self.ANSWER_SECONDS} s")
        answer = self.process.stdout.readline()
        if not answer:
            raise RuntimeError(f"urdos-host ended before it answered {text}")
        return answer.strip()

    def apdu(self, command: str) -> tuple[bytes, int]:
        command = command.replace(" ", "")
        answer = bytes.fromhex(self.line(command))
        data, sw = answer[:-2], int.from_bytes(answer[-2:], "big")
        if sw >> 8 == 0x61:
            answer = bytes.fromhex(self.line(f"00C00000{sw & 0xFF:02X}"))
            data, sw = data + answer[:-2], int.from_bytes(answer[-2:], "big")
        elif sw >> 8 == 0x6C:
            answer = bytes.fromhex(self.line(command[:8] + f"{sw & 0xFF:02X}"))
            data, sw = answer[:-2], int.from_bytes(answer[-2:], "big")
        return data, sw

    def close(self) -> None:
        self.process.stdin.close()
        self.process.wait(timeout=30)


def select(card: Card, path: list[int]) -> tuple[dict[int, bytes] | None, int]:
    """SELECT by path from the MF, the FCP asked for: its objects (None when not selected) and the status."""
    body = b"".join(fid.to_bytes(2, "big") for fid in path)
    data, sw = card.apdu(f"00A40804{len(body):02X}{body.hex()}")
    if sw != 0x9000:
        return None, sw
    return dict(tlvs(dict(tlvs(data)).get(0x62, b""))), sw


def rule_of(card: Card, directory: list[int], fcp: dict[int, bytes]) -> bytes | None:
    """
    The rule an EF's '8B' references (TS 102 221 v18.4 clause 9.2.7): the EF ARR with the file ID
    in the EF's DF, else its parent and on, "until the EF(ARR) is found or until an ADF or the MF
    is reached". With SE IDs (Table 9.0c) the record of SE01, the global PIN being enabled.
    """
    reference = fcp.get(0x8B)
    if reference is None or len(reference) < 3:
        return None
    arr = int.from_bytes(reference[:2], "big")
    record = reference[2] if len(reference) == 3 else dict(zip(reference[2::2], reference[3::2])).get(0x01, reference[-1])
    stop = 1 if directory[:1] == [0x7FFF] else 0
    for depth in range(len(directory), stop - 1, -1):
        found, _ = select(card, directory[:depth] + [arr])
        if found is not None:
            data, sw = card.apdu(f"00B2{record:02X}04{int.from_bytes(found[0x82][2:4], 'big'):02X}")
            return data if sw == 0x9000 else None
    return None


def conditions(sc: list[tuple[int, bytes]]) -> list[frozenset[str]]:
    """The alternatives an SC_DO sequence allows: side by side they all hold, 'A0' is OR and 'AF' is AND (TS 102 221 v18.4 Annex E)."""
    alternatives = [frozenset()]
    for tag, value in sc:
        if tag == 0x90:
            options = [frozenset({"ALW"})]
        elif tag == 0x97:
            options = [frozenset({"NEV"})]
        elif tag == 0xA4:
            key = dict(tlvs(value)).get(0x83, b"\x00")[0]
            options = [frozenset({LEVEL.get(key, f"key {key:02X}")})]
        elif tag == 0xA0:
            options = [alternative for inner in tlvs(value) for alternative in conditions([inner])]
        elif tag == 0xAF:
            options = conditions(tlvs(value))
        else:
            options = [frozenset({f"SC_DO {tag:02X}"})]
        alternatives = [a | o for a in alternatives for o in options]
    return alternatives


def access_of(rule: bytes, mode: str) -> str:
    """What a rule asks for one access mode, in the words of the tables: ALW, NEV, PIN, PIN2, ADM, others joined by 'and' and 'or'."""
    objects = tlvs(rule.rstrip(b"\xFF"))
    allowed: list[frozenset[str]] = []
    at = 0
    while at < len(objects):
        tag, value = objects[at]
        at += 1
        sc = []
        while at < len(objects) and not 0x80 <= objects[at][0] <= 0x8F:
            sc.append(objects[at])
            at += 1
        if (tag == 0x80 and value and not value[0] & 0x80 and value[0] & MODE_BITS.get(mode, 0)) or \
                (tag == 0x84 and mode == "increase" and INCREASE in value):
            allowed.extend(conditions(sc))
    words = sorted({" and ".join(sorted(a - {"ALW"})) or "ALW" for a in allowed if "NEV" not in a})
    return " or ".join(words) if words else "NEV"


def readings(words: str) -> set[str]:
    """The answers the words of a table allow."""
    words = words.strip()
    if words in ("ALW", "ALWAYS"):
        return {"ALW"}
    if words.startswith("PIN/PIN2"):
        return {"PIN", "PIN2"}
    if words.startswith("PIN/ADM"):
        return {"PIN", "ADM"}
    if words.startswith("PIN or Issuer Specified PIN"):
        return {"PIN", "PIN2"}
    return {words}


def sizes(size: str) -> list[tuple[int, bool]]:
    """
    The sizes the table's words allow, as alternatives each a least value and whether more is
    allowed: '9 bytes' [(9, False)], '= 110 bytes' [(110, False)], 'X+4 bytes' [(4, True)],
    '5n bytes (where n >=8)' [(40, True)], 'Z (>=2) bytes' [(2, True)], '>= 7 bytes' [(7, True)],
    '15 or 17 bytes' [(15, False), (17, False)]. A variable without a bound is 0 beside other
    terms and 1 alone.
    """
    words = size.split("(TS 31.103")[0].strip().rstrip(".")
    bounds = {var: int(value) + (1 if op == ">" else 0) for var, op, value in re.findall(r"\b([A-Za-z])\s*(>=|>)\s*(\d+)\b", words)}
    bounds.update({var: int(value) for var, value in re.findall(r"\b([A-Za-z])\s*\(\s*>=\s*(\d+)\s*\)", words)})
    main = re.sub(r"\(.*?\)", " ", words)
    main = re.sub(r",.*$|;.*$|\bbytes?\b.*$", "", main).strip()
    found = []
    for alternative in re.split(r"\s+or\s+", main):
        alternative = alternative.replace(" ", "")
        at_least = alternative.startswith(">") or re.match(r"^[A-Za-z]>=\d", alternative) is not None
        alternative = alternative.lstrip("=>")
        alternative = re.sub(r"^[A-Za-z]>=", "", alternative)
        alternative = re.sub(r"([A-Za-z])(>=|>)\d+", r"\1", alternative)
        terms = [t for t in alternative.split("+") if t and t != "..."]
        if len(terms) == 1 and terms[0].isdigit():
            found.append((int(terms[0]), at_least))
            continue
        total, variable = 0, False
        for term in terms:
            m = re.fullmatch(r"(\d*)([A-Za-z]\d*)?", term)
            if m is None:
                variable = True
                continue
            coefficient = int(m.group(1)) if m.group(1) else 1
            if m.group(2):
                variable = True
                total += coefficient * bounds.get(m.group(2), 0 if len(terms) > 1 else 1)
            else:
                total += coefficient
        found.append((max(total, 1), True if variable else at_least))
    return found or [(1, True)]


def size_allows(size: str, value: int, exact_counts: bool) -> bool:
    """Whether a value is one the words allow; a file's size only has to be at least it (CR5), a record's length as given."""
    return any(value >= least if (more or not exact_counts) else value == least for least, more in sizes(size))


def atr_classes(atr: bytes) -> int | None:
    """TS 31.122 v18.6 clause 8.2.2: the low six bits of TA(i) after the first T = 15 in TD(i-1), i > 2."""
    groups, y, at = [], atr[1] >> 4, 2
    while True:
        group = {}
        for bit, name in ((1, "TA"), (2, "TB"), (4, "TC"), (8, "TD")):
            if y & bit:
                group[name] = atr[at]
                at += 1
        groups.append(group)
        if "TD" not in group:
            break
        y = group["TD"] >> 4
    for i in range(3, len(groups) + 1):
        if groups[i - 2].get("TD", 0) & 0x0F == 15:
            return groups[i - 1]["TA"] & 0x3F if "TA" in groups[i - 1] else None
    return None


def usim_files(script: str) -> list[list[int]]:
    """The paths below the USIM of every EF the provisioning script makes there."""
    adf = next(m.group(1) for line in script.splitlines() if (m := re.match(r"adf\s+(\w{4})\s+name=A0000000871002", line)))
    found = []
    for line in script.splitlines():
        m = re.match(r"ef\s+(\w{4})\s+in=3F00/" + adf + r"((?:/\w{4})*)\s", line)
        if m:
            found.append([0x7FFF] + [int(p, 16) for p in m.group(2).split("/") if p] + [int(m.group(1), 16)])
    return found


class Run:
    """What the procedures found: the profile's differences from the tables, and the failures."""

    def __init__(self, differences_path: str):
        self.known: dict[tuple[str, str], str] = {}
        for line in pathlib.Path(differences_path).read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#"):
                place, what, why = line.split("\t")[:3]
                self.known[(place, what)] = why
        self.name = pathlib.Path(differences_path).name
        self.seen: set[tuple[str, str]] = set()
        self.failures: list[str] = []
        self.held = self.absent = 0
        self.clocks = 0

    def differs(self, place: str, what: str, detail: str) -> None:
        self.seen.add((place, what))
        if (place, what) not in self.known:
            self.failures.append(f"7.1/1 {place}: {what}: {detail}")

    def fail(self, what: str) -> None:
        self.failures.append(what)


def started(host: str, image: str) -> tuple[Card, bytes, bytes]:
    """The card on the image, powered, the USIM selected by its name with its FCP: the card, the ATR and the FCP."""
    card = Card(host, image)
    card.line("on")
    atr = bytes.fromhex(card.line("atr"))
    data, sw = card.apdu(f"00A40404{len(USIM):02X}{USIM.hex()}")
    return card, atr, data if sw == 0x9000 else b""


def contents_of_efs(card: Card, rows: list[list[str]], run: Run) -> None:
    """7.1 procedure 1: every EF of the tables there is held to them; a mandatory one has to be there."""
    for row in rows:
        clause, name, directory, identifier, structure, status, sfi, size = row[:8]
        if identifier == "-" or "X" in identifier:
            continue
        path = [0x7FFF if p == "ADF" else int(p, 16) for p in directory.split("/")]
        fid = int(identifier, 16)
        place = f"{directory}/{identifier}"
        fcp, sw = select(card, path + [fid])
        if fcp is None:
            run.absent += 1
            if status == "M":
                run.differs(place, "absent", f"{clause} {name} is mandatory, and SELECT answers {sw:04X}")
            continue
        run.held += 1
        descriptor = fcp.get(0x82, b"")
        if fcp.get(0x83) != fid.to_bytes(2, "big"):
            run.differs(place, "identifier", f"'83' is {fcp.get(0x83, b'').hex()}")
        if not descriptor or descriptor[0] & 0xBF == 0x38 or \
                (descriptor[0] & 0x3F != 0x39 if structure == "bt" else descriptor[0] & 0x07 != STRUCTURE[structure]):
            run.differs(place, "structure", f"'82' is {descriptor.hex()}, the table has {structure}")
        file_size = int.from_bytes(fcp.get(0x80, b""), "big")
        if structure == "tr" and not size_allows(size, file_size, False):
            run.differs(place, "size", f"'80' is {file_size}, the table has {size}")
        if structure in ("lf", "cy") and len(descriptor) >= 5:
            record = int.from_bytes(descriptor[2:4], "big")
            if not size_allows(size, record, True):
                run.differs(place, "record length", f"{record}, the table has {size}")
            if record and file_size % record:
                run.differs(place, "size", f"'80' is {file_size}, no multiple of the record length {record}")
        given = fcp.get(0x88)
        if len(sfi) == 2 and sfi != "YY":
            want = bytes([int(sfi, 16) << 3])
            if (int(sfi, 16) == fid & 0x1F and given not in (None, want)) or (int(sfi, 16) != fid & 0x1F and given != want):
                run.differs(place, "sfi", f"'88' is {given.hex() if given is not None else 'absent'}, the table has '{sfi}'")
        elif sfi == "YY":
            if given is not None and len(given) != 1:
                run.differs(place, "sfi", f"'88' is {given.hex()}, the table asks for an SFI and leaves its value free")
        elif sfi == "Optional":
            # TS 31.122 has no rule of its own for it; TS 31.102 v19.5 clause 4: "the file may support an
            # SFI", so '88' absent, with one octet, or empty (no SFI) are all the table's. Where Annex H
            # (normative) assigns the EF a value, an SFI the file supports is that one (H.1's NOTE for EF ACM:
            # "When used the value '1C' shall be used"); '88' absent gives the SFI of the identifier's five
            # low bits (TS 102 221 v18.4 clause 11.1.1.4.8), which then has to be it too.
            annex = row[13] if len(row) > 13 else "-"
            if given is not None and len(given) > 1:
                run.differs(place, "sfi", f"'88' is {given.hex()}, which is no SFI")
            elif annex != "-" and given != b"" and (given or bytes([(fid & 0x1F) << 3])) != bytes([int(annex, 16) << 3]):
                run.differs(place, "sfi", f"'88' is {given.hex() if given is not None else 'absent'}, Annex H assigns '{annex}'")
        elif sfi == "-" and given != b"":
            run.differs(place, "sfi", f"'88' is {given.hex() if given is not None else 'absent'}, the table has no SFI")
        rule = rule_of(card, path, fcp)
        if rule is None:
            run.differs(place, "access", "no access rule through '8B'")
            continue
        for mode, words in zip(("read", "update", "increase", "deactivate", "activate"), row[8:13]):
            if words and access_of(rule, mode) not in readings(words):
                run.differs(place, f"access {mode}", f"the card asks {access_of(rule, mode)}, the table {words}")


def imsi_usim(card: Card, run: Run) -> None:
    """7.1 procedure 3: EF IMSI with the SFI '07' in '88', DF 5GS, and no EF SUPI_NAI."""
    fcp, sw = select(card, [0x7FFF, 0x6F07])
    if fcp is None or fcp.get(0x88) != bytes([0x07 << 3]):
        run.fail(f"7.1/3: EF IMSI {sw:04X}, '88' {fcp.get(0x88, b'').hex() if fcp else '-'}")
    if select(card, [0x7FFF, 0x5FC0])[1] != 0x9000 or select(card, [0x7FFF, 0x5FC0, 0x4F09])[1] != 0x6A82:
        run.fail("7.1/3: DF 5GS, and no EF SUPI_NAI")


def nai_usim(card: Card, run: Run) -> None:
    """7.1 procedure 4: no EF IMSI and the MNC length 0 in EF AD, DF 5GS, EF SUPI_NAI with the SFI '09' in '88'."""
    ad = card.apdu("00B0000004")[0] if select(card, [0x7FFF, 0x6FAD])[0] is not None else b""
    if select(card, [0x7FFF, 0x6F07])[1] != 0x6A82 or len(ad) < 4 or ad[3] & 0x0F != 0:
        run.fail(f"7.1/4: EF IMSI is there, or the MNC length in EF AD is not 0 ({ad.hex()})")
    fcp, sw = select(card, [0x7FFF, 0x5FC0, 0x4F09])
    if select(card, [0x7FFF, 0x5FC0])[1] != 0x9000 or fcp is None or fcp.get(0x88) != bytes([0x09 << 3]):
        run.fail(f"7.1/4: EF SUPI_NAI {sw:04X}, '88' {fcp.get(0x88, b'').hex() if fcp else '-'}")


def referenced_rules(card: Card, script: str, run: Run) -> None:
    """8.3 procedure 2: every EF under the USIM has a '8B'."""
    for path in usim_files(script):
        fcp, sw = select(card, path)
        if fcp is None or 0x8B not in fcp:
            run.fail(f"8.3/2: {'/'.join(f'{p:04X}' for p in path)}: {sw:04X}, no '8B'")


def gsm_usim_interaction(card: Card, run: Run) -> None:
    """8.1.1: with the USIM activated, STATUS with class 'A0' is '6E 00', with '80' '90 00'."""
    card.apdu(f"00A4040C{len(USIM):02X}{USIM.hex()}")
    if card.apdu("A0F2000000")[1] != 0x6E00 or card.apdu("80F2000000")[1] != 0x9000:
        run.fail("8.1.1: STATUS with class 'A0', then '80', after the USIM was activated")


def mf_files(card: Card, run: Run) -> None:
    """8.4.1: EF ARR under the MF; an entry of EF DIR for a 3GPP application has a label and no path."""
    if select(card, [0x2F06])[1] != 0x9000:
        run.fail("8.4.1: no EF ARR under the MF")
    fcp, _ = select(card, [0x2F00])
    for _ in range(fcp.get(0x82, b"\x00" * 5)[4] if fcp else 0):
        data, sw = card.apdu(f"00B20002{int.from_bytes(fcp[0x82][2:4], 'big'):02X}")
        entry = dict(tlvs(dict(tlvs(data.rstrip(b"\xFF"))).get(0x61, b"")))
        if entry.get(0x4F, b"")[:7] in THREE_GPP and (0x50 not in entry or 0x51 in entry):
            run.fail(f"8.4.1: EF DIR entry of {entry[0x4F].hex()}: label {'there' if 0x50 in entry else 'missing'}, "
                     f"path {'there' if 0x51 in entry else 'none'}")


def voltage_classes(atr: bytes, run: Run) -> None:
    """8.2.2: the classes of the ATR are '03', '06' or '07'."""
    if atr_classes(atr) not in (0x03, 0x06, 0x07):
        run.fail(f"8.2.2: the ATR's voltage classes are {atr_classes(atr)}")


def minimum_clock(usim_fcp: bytes, run: Run) -> None:
    """8.2.3: the USIM's minimum application clock frequency ('82' in 'A5'), when there is one, is '1E' or less.

    The step is conditional ("If the returned FCP contains the Proprietary Information object (Tag
    'A5') and [it] contains the Minimum application clock frequency object (Tag '82')"), and for an
    ADF the object is optional (TS 102 221 v18.4 clause 11.1.1.4.6.0, C3); run.clocks counts the
    images on which there was one to hold, so that the summary says when the step held nothing.
    """
    value = dict(tlvs(dict(tlvs(dict(tlvs(usim_fcp)).get(0x62, b""))).get(0xA5, b""))).get(0x82)
    if value is None:
        return
    run.clocks += 1
    if value[0] > 0x1E:
        run.fail(f"8.2.3: the USIM's minimum clock frequency is '{value.hex()}'")


def main() -> int:
    host, table_path, differences_path = sys.argv[1:4]
    rest = sys.argv[4:]
    nai = rest[rest.index("--nai") + 1:rest.index("--nai") + 3] if "--nai" in rest else None
    images = rest[:rest.index("--nai")] if "--nai" in rest else rest
    rows = [line.split("\t") for line in pathlib.Path(table_path).read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]
    run = Run(differences_path)
    for image, script in zip(images[::2], images[1::2]):
        card, atr, usim_fcp = started(host, image)
        if not usim_fcp:
            run.fail(f"{image}: the USIM is not selected by its name")
        minimum_clock(usim_fcp, run)
        contents_of_efs(card, rows, run)
        imsi_usim(card, run)
        referenced_rules(card, pathlib.Path(script).read_text(encoding="ascii"), run)
        gsm_usim_interaction(card, run)
        mf_files(card, run)
        card.close()
        voltage_classes(atr, run)
    if nai:
        card, _, _ = started(host, nai[0])
        nai_usim(card, run)
        card.close()
    for key, why in run.known.items():
        if key not in run.seen:
            run.fail(f"{key[0]}: {key[1]}: a row of {run.name} ({why}) that no longer differs")
    for failure in run.failures:
        print("FAILED", failure)
    print(f"TS 31.122 v18.6: 7.1 on {len(images) // 2} images, {run.held} EFs of TS 31.102's tables held to them and {run.absent} "
          f"not there; {len(run.seen)} differences of the profile, each with its reason; 7.1/3, 7.1/4, 8.1.1, 8.2.2, "
          f"8.2.3 (a minimum clock frequency on {run.clocks} of the images), 8.3/2, 8.4.1; {len(run.failures)} failed")
    return 1 if run.failures else 0


if __name__ == "__main__":
    sys.exit(main())
