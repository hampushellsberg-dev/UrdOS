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

"""UrdOS test: the PIN attributes of a profile package, from the package to the card's answers.

Usage: test_upp_pins.py <profile package (DER), or empty> <urdos-mkimage> <urdos-host> <work directory>   (exit 77 without pySim or the package)

The package's PE-PINCodes are rewritten with pySim: the global PIN '01' of the MF's element and the local PIN
'81' of the USIM's element take every value of pinAttributes (TCA v3.4.1 clause 8.5.1, page 53: b1 "PIN
state", 1 enabled; b2 "PIN can be changed"; b3 "PIN state change allowed"; b8 to b4 RFU, 0), and the member
left out, which is 7 by its DEFAULT. Each variant becomes an image by both routes: tools/upp2prov.py and the
image builder's script, and the card's own interpreter (urdos-mkimage --package, core/src/pkg_secrets.c), the
package without its CSIM (tests/saip_edit.py). On each image the card is asked, each question on a fresh copy:

  - the PIN status template of the directory that has the PIN in its FCP (TS 102 221 v18.4 clause 9.5.2: "For each
    bit set to '1' the corresponding key reference (PIN) is enabled", b8 of the first byte for the first '83'; the key
    references are the profile's pinStatusTemplateDO, TCA v3.4.1 clause 8.3.2);
  - VERIFY PIN with the value (clause 11.1.9.1.1: "PIN is not disabled", else '6984') and without (clause 11.1.9.1.2);
  - CHANGE PIN (b2 clear: '6A81', the function the profile took away; clause 11.1.10.1: an enabled PIN);
  - DISABLE PIN and ENABLE PIN (b3 clear: '6A81'; clauses 11.1.11.1 and 11.1.12.1, the PIN in the other state), and
    after a DISABLE or ENABLE that is taken, the template again;
  - UNBLOCK PIN with the PUK the element names (clause 11.1.13.1.1: "After a successful unblocking attempt the PIN is
    enabled"), whatever b1 said, and the template after it.

The expectations are written here from the clauses, not read from the card. A pinAttributes with an RFU bit is refused
by both routes.

Gap item (b) of the same decision: the package with a PE-GenericFileManagement after its last one that makes the DF
'7FE0' under the MF with the local PIN '81' in its template and the DF link '7FA1' to DF TELECOM '7F10' (clause 8.3.5,
"Create DF Link", page 46), and a PE-PINCodes after it whose pinCodes is filePath, the USIM's ADF by its temporary file
identifier (clause 8.5.1, "shared with another DF/ADF"). By both routes: the link's FCP is DF TELECOM's but for its file
identifier and access rule (its descriptor and PIN status template are "the settings of the source file"), a file of DF
TELECOM selected through the link has the same FCP, and the PIN '81' verified in '7FE0' is the USIM's: a wrong value
there costs the USIM's PIN an attempt. A link to the USIM's ADF, and a link with a PIN status template of its own, are
refused by both. Needs the Python that has pySim; the package is given without the GBA and MBMS files this build lacks
(tests/saip_edit.py --without-os-files) or is made so here.
"""
from __future__ import annotations

import copy
import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "tools"))
import saip_edit  # noqa: E402
try:
    import upp2prov  # noqa: E402  (imports pySim)
    from pySim.esim.saip import ProfileElementSequence  # noqa: E402
except ImportError:
    print("pySim's SAIP module is not installed")
    raise SystemExit(77)

TS48 = "TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV_NoRAMRFM.rename2der"
NEW = "3132333435FFFFFF"
WRONG = "3939393939FFFFFF"
NOT_SUPPORTED, INVALIDATED, NOT_ALLOWED, OK = "6A81", "6984", "6900", "9000"
# The status words that mean a disabled PIN is refused (clause 11.1.11.1: "shall not be executed when PIN is already
# disabled") and an enabled one is refused ENABLE: '6984' and '6900', the columns of Table 10.16 for the two commands.


def pin_element_of(sequence, reference: int):
    """The PE-PINCodes that defines `reference`, and the PIN's member in it: for a local PIN the USIM's, the first after
    the USIM element (the package's DF TELECOM has a local '81' of its own)."""
    start = 0
    if reference & 0x80:
        start = next(i for i, pe in enumerate(sequence.pe_list) if pe.type == "usim")
    for pe in sequence.pe_list[start:]:
        if pe.type != "pinCodes" or pe.decoded["pinCodes"][0] != "pinconfig":
            continue
        for pin in pe.decoded["pinCodes"][1]:
            if int(pin["keyReference"]) == reference:
                return pe, pin
    raise SystemExit(f"the package has no PIN {reference:02X}")


def rewritten(der: bytes, reference: int, attributes: int | None) -> bytes:
    """The package with PIN `reference`'s pinAttributes set to `attributes`, or left out (None: its DEFAULT 7)."""
    sequence = ProfileElementSequence.from_der(der)
    pe, _ = pin_element_of(sequence, reference)
    choice, pins = pe.decoded["pinCodes"]
    pins = copy.deepcopy(list(pins))
    for pin in pins:
        if int(pin["keyReference"]) == reference:
            if attributes is None:
                pin.pop("pinAttributes", None)
            else:
                pin["pinAttributes"] = attributes
    decoded = dict(pe.decoded)
    decoded["pinCodes"] = (choice, pins)
    pe.decoded = decoded
    return sequence.to_der()


class Bench:
    def __init__(self, mkimage: str, host: str, work: pathlib.Path) -> None:
        self.mkimage, self.host, self.work = mkimage, host, work
        self.failures: list[str] = []
        self.checks = 0

    def check(self, what: str, ok: bool, detail: str = "") -> None:
        self.checks += 1
        if not ok:
            self.failures.append(what)
            print(f"FAILED: {what} {detail}")

    def images(self, der: bytes, name: str) -> list[tuple[str, pathlib.Path]]:
        """The images of both routes: the script's, and the card's interpreter's."""
        made = []
        try:
            lines = upp2prov.build(der).lines()
        except upp2prov.Refused as refusal:
            self.check(f"{name}: the tool carries the package over", False, str(refusal))
            lines = None
        if lines is not None:
            script, image = self.work / f"{name}.prov", self.work / f"{name}.img"
            script.write_text("\n".join(lines) + "\n", encoding="ascii")
            done = subprocess.run([self.mkimage, str(script), str(image)], capture_output=True, text=True, timeout=60)
            self.check(f"{name}: the image is built from the script", done.returncode == 0, done.stderr.strip()[-300:])
            if done.returncode == 0:
                made.append((f"{name} (script)", image))
        card_image, said = self.interpreted(der, name)
        self.check(f"{name}: the card's interpreter installs the package", card_image is not None, said)
        if card_image is not None:
            made.append((f"{name} (the card's interpreter)", card_image))
        return made

    def interpreted(self, der: bytes, name: str) -> tuple[pathlib.Path | None, str]:
        package, card_image = self.work / f"{name}.der", self.work / f"{name}.card.img"
        package.write_bytes(saip_edit.join(saip_edit.without_csim(saip_edit.split(der))))
        card_image.unlink(missing_ok=True)
        run = subprocess.run([self.mkimage, "--package", str(package), str(card_image)], capture_output=True, text=True, timeout=60)
        installed = run.returncode == 0 and "\ninstalled" in "\n" + run.stderr + run.stdout
        return (card_image if installed and card_image.exists() else None), (run.stderr + run.stdout).strip()[-300:]

    def card(self, image: pathlib.Path, lines: list[str]) -> list[str]:
        """The answers of a card on a fresh copy of the image, one line for each command."""
        fresh = self.work / "session.img"
        shutil.copyfile(image, fresh)
        run = subprocess.run([self.host, "--image", str(fresh), "--stdin"], input="\n".join(["on", *lines, "off"]) + "\n",
                             capture_output=True, text=True, timeout=60)
        return [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]


def template_bits(fcp: str, references: list[int]) -> dict[int, bool] | None:
    """From an FCP in hex: the enabled state of each key reference its 'C6' names (clause 9.5.2), or None."""
    data = bytes.fromhex(fcp)
    if len(data) < 2 or data[0] != 0x62:
        return None
    at, end = 2, min(len(data), 2 + data[1])
    while at + 2 <= end:
        tag, size = data[at], data[at + 1]
        value = data[at + 2:at + 2 + size]
        if tag == 0xC6:
            ps_do, refs, i = b"", [], 0
            while i + 2 <= len(value):
                t, n = value[i], value[i + 1]
                if t == 0x90:
                    ps_do = value[i + 2:i + 2 + n]
                elif t == 0x83 and n == 1:
                    refs.append(value[i + 2])
                i += 2 + n
            out = {}
            for index, ref in enumerate(refs):
                byte = index // 8
                out[ref] = byte < len(ps_do) and bool(ps_do[byte] & (0x80 >> (index % 8)))
            return {ref: out[ref] for ref in references if ref in out}
        at += 2 + size
    return None


def with_links(der: bytes, link_fcp: bytes, share: bytes | None, at: bytes = bytes.fromhex("8000")) -> bytes:
    """The package with a generic file management element after its last one (DF '7FE0', not shareable, with the local
    PIN '81'; then from the MF, or from the path `at` gives, the createFCP `link_fcp`; then the link '7FA2' to '7FE0' given as shareable, and beneath it
    the EF '6F05' of 4 bytes '0102', read always by record 2 of EF ARR '2F06'), and, when `share` is given, a PE-PINCodes with pinCodes filePath `share`."""
    elements = saip_edit.split(der)
    numbers = [n for n in (saip_edit.number_of(content) for _, content in elements) if n is not None]
    first = max(numbers) + 1
    tlv = saip_edit.tlv
    header = tlv(0xA0, tlv(0x81, bytes([first])))
    df = tlv(0x62, bytes.fromhex("82023821 83027FE0 8B032F0601") + tlv(0xC6, bytes.fromhex("81010A")))
    second = tlv(0x62, bytes.fromhex("82027821 83027FA2 8B010D C7027FE0".replace(" ", "")))
    beneath = tlv(0x62, bytes.fromhex("82024121 83026F05 8B032F0602 800104")) + bytes.fromhex("81020102")
    command = tlv(0x30, bytes.fromhex("8000") + df + at + tlv(0x62, link_fcp) + bytes.fromhex("8000") + second + beneath)
    added = [(bytes([saip_edit.GENERIC_FILE_MANAGEMENT]), header + tlv(0xA1, command))]
    if share is not None:
        added.append((bytes([saip_edit.PIN_CODES]), tlv(0xA0, bytes.fromhex("8000") + tlv(0x81, bytes([first + 1]))) + tlv(0xA1, tlv(0x81, share))))
    last = max(i for i, (tag, _) in enumerate(elements) if tag == bytes([saip_edit.GENERIC_FILE_MANAGEMENT]))
    return saip_edit.join(elements[:last + 1] + added + elements[last + 1:])


def fcp_items(answer: str) -> dict[int, str]:
    """The top-level items of an FCP template in hex ('62' ...), each tag to its value in hex."""
    data = bytes.fromhex(answer[:-4]) if answer.endswith("9000") else b""
    out, at = {}, 2
    while len(data) >= 2 and at + 2 <= min(len(data), 2 + data[1]):
        out[data[at]] = data[at + 2:at + 2 + data[at + 1]].hex().upper()
        at += 2 + data[at + 1]
    return out


def links_and_shared_pins(bench: Bench, der: bytes, usim: str, value81: str) -> None:
    usim_fid = next(line for line in upp2prov.build(der).lines() if line.startswith("adf ")).split()[1]
    # '3821', not shareable: the link shows DF TELECOM's '7821' all the same (TCA test case 8.2.3.40).
    link = bytes.fromhex("82023821 83027FA1 8B01 0D C7027F10".replace(" ", ""))
    package = with_links(der, link, bytes.fromhex(usim_fid))
    select_usim = f"00A4040C{len(usim) // 2:02X}{usim}"

    def fcp(image: pathlib.Path, path: str) -> dict[int, str]:
        body = path.replace("/", "")
        announced = bench.card(image, [f"00A40804{len(body) // 2:02X}{body}"])
        if len(announced) != 1 or not announced[0].startswith("61"):
            return {}
        answers = bench.card(image, [f"00A40804{len(body) // 2:02X}{body}", "00C00000" + announced[0][2:]])
        return fcp_items(answers[-1]) if answers else {}

    for where, image in bench.images(package, "links"):
        telecom, linked = fcp(image, "7F10"), fcp(image, "7FA1")
        bench.check(f"{where}: the link's FCP is DF TELECOM's but for '83' and '8B'",
                    bool(telecom) and linked.get(0x83) == "7FA1" and all(linked.get(t) == telecom.get(t) for t in (0x82, 0xC6, 0x8A)) and
                    linked.get(0x8B) == "2F060D", f"{linked} {telecom}")
        for fid in ("6F06", "6F54"):
            through, direct = fcp(image, f"7FA1/{fid}"), fcp(image, f"7F10/{fid}")
            bench.check(f"{where}: '{fid}' through the link is DF TELECOM's", bool(direct) and through == direct, f"{through} {direct}")
        named, second = fcp(image, "7FE0"), fcp(image, "7FA2")
        bench.check(f"{where}: the link '7FA2', given '7821', shows the named DF's '3821'",
                    named.get(0x82, "").startswith("38") and second.get(0x82) == named.get(0x82), f"{second} {named}")
        beneath, there = fcp(image, "7FA2/6F05"), fcp(image, "7FE0/6F05")
        bench.check(f"{where}: the EF created beneath the link '7FA2' is in '7FE0'", there.get(0x83) == "6F05" and beneath == there,
                    f"{beneath} {there}")
        answers = bench.card(image, ["00A40004023F00", "00A40004027FE0", "00A4000C026F05", "00B0000004"])
        bench.check(f"{where}: '7FE0/6F05' holds '0102' and the rest of its size", answers[-1:] == ["0102FFFF9000"], str(answers))
        mine = fcp(image, "7FE0")
        bench.check(f"{where}: '7FE0' lists the PIN '81'", "830181" in mine.get(0xC6, ""), str(mine))
        answers = bench.card(image, ["00A40004023F00", "00A40004027FE0", "0020008100", f"0020008108{value81}"])
        bench.check(f"{where}: the PIN '81' of '7FE0' is the USIM's value", answers[-2:] == ["63C3", OK], str(answers))
        answers = bench.card(image, ["00A40004023F00", "00A40004027FE0", f"0020008108{WRONG}", select_usim, "0020008100"])
        bench.check(f"{where}: a wrong value in '7FE0' costs the USIM's PIN '81' an attempt", answers[-3:] == ["63C2", OK, "63C2"], str(answers))
    for name, refused in (("a link to the USIM's ADF", with_links(der, bytes.fromhex("82027821 83027FA1 8B010D C702".replace(" ", "")) +
                                                                     bytes.fromhex(usim_fid), None)),
                          ("a link with a PIN status template", with_links(der, link + bytes.fromhex("C603010A0B"), None)),
                          ("a link in DF TELECOM to DF TELECOM, a cycle",
                           with_links(der, bytes.fromhex("82027821 83025F99 8B010D C7027F10".replace(" ", "")), None, bytes.fromhex("80027F10")))):
        card_image, said = bench.interpreted(refused, "links-refused")
        bench.check(f"{name}: refused by the card's interpreter", card_image is None and "not installed" in said, said)
        try:
            upp2prov.build(refused)
            bench.check(f"{name}: refused by the tool", False, "carried over")
        except upp2prov.Refused as refusal:
            bench.check(f"{name}: refused by the tool", "link" in str(refusal), str(refusal))


def run_case(bench: Bench, where: str, image: pathlib.Path, select: list[str], reference: int, value: str, puk: tuple[int, str],
             attributes: int) -> None:
    """Every question of the module's description for PIN `reference` of attributes `attributes`."""
    enabled, change, state = bool(attributes & 1), bool(attributes & 2), bool(attributes & 4)
    ref = f"{reference:02X}"

    # The SELECT that asks for the FCP (P2 '04'), and under T = 0 the GET RESPONSE of the length it announces: the
    # length does not change with the PIN's state (one bit of the PS_DO).
    with_fcp = select[-1][:6] + "04" + select[-1][8:]
    announced = bench.card(image, [with_fcp])
    bench.check(f"{where}: the SELECT announces the FCP", len(announced) == 1 and announced[0].startswith("61"), str(announced))
    get_response = "00C00000" + (announced[0][2:] if announced and announced[0].startswith("61") else "00")

    def fcp_after(commands: list[str]) -> tuple[list[str], dict[int, bool] | None]:
        answers = bench.card(image, [*commands, with_fcp, get_response])
        last = answers[-1] if answers else ""
        return answers, template_bits(last[:-4], [reference]) if last.endswith("9000") else None

    answers, bits = fcp_after([])
    bench.check(f"{where}: the template says enabled={enabled}", bits == {reference: enabled}, f"{bits} {answers}")
    answers = bench.card(image, [*select, f"002000{ref}00", f"002000{ref}08{value}"])
    bench.check(f"{where}: VERIFY without data gives the retry counter, with the value {OK if enabled else INVALIDATED}",
                answers[-2:] == ["63C3", OK if enabled else INVALIDATED], str(answers))
    answers = bench.card(image, [*select, f"002400{ref}10{value}{NEW}"])
    expected = NOT_SUPPORTED if not change else (OK if enabled else INVALIDATED)
    bench.check(f"{where}: CHANGE PIN {expected}", answers[-1:] == [expected], str(answers))
    if change and enabled:
        answers = bench.card(image, [*select, f"002400{ref}10{value}{NEW}", f"002000{ref}08{NEW}", f"002000{ref}08{value}"])
        bench.check(f"{where}: after CHANGE PIN the new value is the PIN's", answers[-3:] == [OK, OK, "63C2"], str(answers))
    # DISABLE PIN.
    expected = NOT_SUPPORTED if not state else (OK if enabled else INVALIDATED)
    answers, bits = fcp_after([*select, f"002600{ref}08{value}"])
    bench.check(f"{where}: DISABLE PIN {expected}", len(answers) > len(select) and answers[len(select)] == expected, str(answers))
    bench.check(f"{where}: after DISABLE PIN the template says enabled={enabled and not state}",
                bits == {reference: enabled and not state}, f"{bits} {answers}")
    # ENABLE PIN.
    expected = NOT_SUPPORTED if not state else (NOT_ALLOWED if enabled else OK)
    answers, bits = fcp_after([*select, f"002800{ref}08{value}"])
    bench.check(f"{where}: ENABLE PIN {expected}", len(answers) > len(select) and answers[len(select)] == expected, str(answers))
    bench.check(f"{where}: after ENABLE PIN the template says enabled={enabled or state}", bits == {reference: enabled or state},
                f"{bits} {answers}")
    # UNBLOCK PIN: enabled after it, the new value verified.
    answers, bits = fcp_after([*select, f"002C00{ref}10{puk[1]}{NEW}", f"002000{ref}08{NEW}", f"002000{ref}08{WRONG}"])
    bench.check(f"{where}: UNBLOCK PIN with PUK {puk[0]:02X} takes, and the PIN is enabled with the new value",
                answers[len(select):len(select) + 3] == [OK, OK, "63C2"], str(answers))
    bench.check(f"{where}: after UNBLOCK PIN the template says enabled", bits == {reference: True}, f"{bits} {answers}")


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    # An empty first argument: the library's TS.48 package, from URDOS_SPEC_LIBRARY (meson.build passes the option's).
    package = pathlib.Path(sys.argv[1]) if sys.argv[1] else (pathlib.Path(os.environ.get("URDOS_SPEC_LIBRARY") or "/nonexistent/URDOS_SPEC_LIBRARY")
                                                           / "_assets/TS.48-v7.1/eSIM_GTP_SAIP2.3" / TS48)
    if not package.is_file():
        print(f"the TS.48 package is not at {package}")
        return 77
    # Without the files of GBA and MBMS the build lacks (a mandated element
    # would be refused); a package that has none of them already is unchanged.
    der = saip_edit.join(saip_edit.without_os_files(saip_edit.split(package.read_bytes())))
    work = pathlib.Path(sys.argv[4])
    work.mkdir(parents=True, exist_ok=True)
    bench = Bench(sys.argv[2], sys.argv[3], work)

    base = ProfileElementSequence.from_der(der)
    _, pin1 = pin_element_of(base, 0x01)
    _, pin81 = pin_element_of(base, 0x81)
    value1, value81 = bytes(pin1["pinValue"]).hex().upper(), bytes(pin81["pinValue"]).hex().upper()
    puks = {int(puk["keyReference"]): bytes(puk["pukValue"]).hex().upper()
            for pe in base.pe_list if pe.type == "pukCodes" for puk in pe.decoded["pukCodes"]}
    usim = next(line for line in upp2prov.build(der).lines() if line.startswith("adf ")).split("name=")[1].split()[0]
    select_usim = [f"00A4040C{len(usim) // 2:02X}{usim}"]
    # The MF by its identifier, the USIM by its name; no answer data asked for (P2 '0C').
    cases = [
        ("pin01", 0x01, value1, (int(pin1["unblockingPINReference"]), puks[int(pin1["unblockingPINReference"])]), ["00A4000C023F00"]),
        ("pin81", 0x81, value81, (int(pin81["unblockingPINReference"]), puks[int(pin81["unblockingPINReference"])]), select_usim),
    ]
    for name, reference, value, puk, select in cases:
        for attributes in (*range(8), None):
            label = f"{name}-{'default' if attributes is None else attributes}"
            for where, image in bench.images(rewritten(der, reference, attributes), label):
                run_case(bench, where, image, select, reference, value, puk, 7 if attributes is None else attributes)
        for rfu in (0x08, 0x80):
            package = rewritten(der, reference, rfu)
            card_image, said = bench.interpreted(package, f"{name}-rfu")
            bench.check(f"{name}: pinAttributes {rfu:02X} is refused by the card's interpreter", card_image is None and "not installed" in said, said)
            try:
                upp2prov.build(package)
                bench.check(f"{name}: pinAttributes {rfu:02X} is refused by the tool", False, "carried over")
            except upp2prov.Refused as refusal:
                bench.check(f"{name}: pinAttributes {rfu:02X} is refused by the tool", "reserved bits" in str(refusal), str(refusal))

    links_and_shared_pins(bench, der, usim, value81)
    print(f"PIN attributes, DF links and shared PINs of a profile package: {bench.checks} checks, {len(bench.failures)} failed")
    return 1 if bench.failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
