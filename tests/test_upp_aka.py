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

"""UrdOS test: authentication parameters from a profile package to the card.

Usage: test_upp_aka.py <profile package (DER)> <urdos-mkimage> <urdos-host> <work directory>
The package names the USIM test algorithm. Its AKA element for the USIM is rewritten with pySim
to name Milenage and Tuak, with and without the values that have a default; tools/upp2prov.py
turns each variant into a script, the image is built from it, and the card answers challenges
made by the second implementations beside this file. Variants the card does not run have to
be refused by the tool with a message. Needs the Python that has pySim.

Each variant goes through the card's own interpreter as well (urdos-mkimage --package,
core/src/pkg_secrets.c), the package without its CSIM (tests/saip_edit.py), and the card on that image
answers the same challenges the same way: a profile's own rotation and XOR constants of Milenage (TCA
v3.4.1 clause 8.4.2, rotationConstants and xoringConstants), its sqnOptions, sqnDelta, sqnAgeLimit,
sqnInit and authCounterMax are taken by both routes. Every refusal of the tool is the interpreter's too.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "tools"))
import milenage_reference  # noqa: E402
import saip_edit  # noqa: E402
import tuak_reference  # noqa: E402
import upp2prov  # noqa: E402
from pySim.esim.saip import ProfileElementSequence  # noqa: E402

RAND = bytes.fromhex("5A17C3E90B44D2F18E6037AC91F5B20D")
AMF = bytes.fromhex("8000")
K = bytes.fromhex("3C6E0B8A9C15224A8FB14928A2B6D0E7")
OPC = bytes.fromhex("9B7C4E1D2A3F5061728394A5B6C7D8E9")
K256 = bytes(range(0x21, 0x41))
TOPC = bytes(range(0xC0, 0xE0))


def rewritten(der: bytes, algo: dict | None, choice: str = "algoParameter", which: int = 0, **top) -> bytes:
    """The package with one AKA element replaced: the first is the USIM's, the second the ISIM's."""
    sequence = ProfileElementSequence.from_der(der)
    element = [pe for pe in sequence.pe_list if pe.type == "akaParameter"][which]
    element.decoded = {"aka-header": element.decoded["aka-header"], "algoConfiguration": (choice, algo), **top}
    return sequence.to_der()


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class Bench:
    def __init__(self, mkimage: str, host: str, work: pathlib.Path) -> None:
        self.mkimage, self.host, self.work = mkimage, host, work
        self.failures: list[str] = []
        self.checks = 0
        # The images the card's own interpreter made of each variant, by the variant's name.
        self.card_images: dict[str, pathlib.Path] = {}

    def check(self, what: str, ok: bool, detail: str = "") -> None:
        self.checks += 1
        if not ok:
            self.failures.append(what)
            print(f"FAILED: {what} {detail}")

    def image(self, der: bytes, name: str) -> tuple[pathlib.Path, list[str]] | None:
        try:
            lines = upp2prov.build(der).lines()
        except upp2prov.Refused as refusal:
            self.check(f"{name}: the package is carried over", False, str(refusal))
            return None
        script = self.work / f"{name}.prov"
        script.write_text("\n".join(lines) + "\n", encoding="ascii")
        image = self.work / f"{name}.img"
        done = subprocess.run([self.mkimage, str(script), str(image)], capture_output=True, text=True, timeout=60)
        self.check(f"{name}: the image is built", done.returncode == 0, done.stderr.strip())
        card_image, said = self.interpreted(der, name)
        self.check(f"{name}: the card's interpreter installs the package", card_image is not None, said)
        if card_image is not None:
            self.card_images[name] = card_image
        return (image, lines) if done.returncode == 0 else None

    def interpreted(self, der: bytes, name: str) -> tuple[pathlib.Path | None, str]:
        """The package through the card's own interpreter (urdos-mkimage --package), without the CSIM this card does not
        have (tests/saip_edit.py): the image, or None and what the interpreter said."""
        package, card_image = self.work / f"{name}.der", self.work / f"{name}.card.img"
        package.write_bytes(saip_edit.join(saip_edit.without_csim(saip_edit.split(der))))
        card_image.unlink(missing_ok=True)
        run = subprocess.run([self.mkimage, "--package", str(package), str(card_image)], capture_output=True, text=True, timeout=60)
        installed = run.returncode == 0 and "\ninstalled" in "\n" + run.stderr + run.stdout
        return (card_image if installed and card_image.exists() else None), (run.stderr + run.stdout).strip()[-300:]

    def card(self, image: pathlib.Path, lines: list[str]) -> list[str]:
        run = subprocess.run([self.host, "--image", str(image), "--stdin"], input="\n".join(["on", *lines, "off"]) + "\n",
                             capture_output=True, text=True, timeout=60)
        return [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]

    def refused(self, der: bytes, name: str, word: str) -> None:
        card_image, said = self.interpreted(der, "refused")
        self.check(f"refused by the card's interpreter: {name}", card_image is None and "not installed" in said, said)
        try:
            upp2prov.build(der)
        except upp2prov.Refused as refusal:
            self.check(f"refused with a reason: {name}", word in str(refusal), str(refusal))
            return
        self.check(f"refused: {name}", False, "the tool carried it over")


def exchange(bench: Bench, name: str, image: pathlib.Path, script: list[str], vectors, res_len: int, steps) -> None:
    """Run challenges on the script's image, then the same on the image the card's own interpreter made of the variant.

    `steps` is a list of (SEQ, IND, plain, expectation) or (SEQ, IND, plain, expectation, application): the
    expectation is 'fresh', ('old', highest SQN, plain) or a status word; the application is 0 for the first
    with parameters in the script (the USIM) and 1 for the second (the ISIM).
    """
    exchange_on(bench, name, image, script, vectors, res_len, steps)
    card_image = bench.card_images.get(name)
    bench.check(f"{name}: the card's interpreter made an image to run", card_image is not None)
    if card_image is not None:
        exchange_on(bench, f"{name} (the card's interpreter)", card_image, script, vectors, res_len, steps)


def exchange_on(bench: Bench, name: str, image: pathlib.Path, script: list[str], vectors, res_len: int, steps) -> None:
    selects = []
    for aka in (line for line in script if line.startswith("aka ")):
        path = aka.split("in=")[1].split()[0]
        adf = next(line for line in script if line.startswith("adf ") and line.split()[1] == path.split("/")[-1])
        aid = adf.split("name=")[1].split()[0]
        selects.append("00A4040C" + f"{len(aid) // 2:02X}" + aid)
    steps = [step if len(step) == 5 else (*step, 0) for step in steps]

    def token(seq: int, ind: int, plain: bool) -> tuple[bytes, dict[str, bytes]]:
        sqn = ((seq << 5) | ind).to_bytes(6, "big")
        v = vectors(sqn, AMF)
        return (sqn if plain else xor(sqn, v["f5"])) + AMF + v["f1"], v

    # With service 27 a USIM's answer carries Kc after IK: for each application a first run tells which length the card announces.
    plain_len = 1 + 1 + res_len + 17 + 17
    announced = {}
    for app in sorted({step[4] for step in steps if step[3] == "fresh"}):
        seq, ind, plain = next(step[:3] for step in steps if step[4] == app and step[3] == "fresh")
        autn, v = token(seq, ind, plain)
        first = bench.card(image, [selects[app], "0088008122" + "10" + RAND.hex() + "10" + autn.hex()])
        announced[app] = int(first[-1][2:], 16) if len(first) == 2 and first[-1].startswith("61") else -1
        bench.check(f"{name}: a first challenge in application {app} is answered with a length the response can have",
                    announced[app] in (plain_len, plain_len + 9), str(first))
    bench.check(f"{name}: an ISIM's answer carries no Kc", announced.get(1, plain_len) == plain_len, str(announced))
    _, v = token(steps[0][0], steps[0][1], steps[0][2])
    kc = xor(xor(v["f3"][:8], v["f3"][8:]), xor(v["f4"][:8], v["f4"][8:]))
    lines = []
    expected = []
    current = None
    for seq, ind, plain, expectation, app in steps:
        if app != current:
            lines.append(selects[app])
            expected.append("9000")
            current = app
        autn, v = token(seq, ind, plain)
        lines.append("0088008122" + "10" + RAND.hex() + "10" + autn.hex())
        if expectation == "fresh":
            lines.append(f"00C00000{announced[app] & 0xFF:02X}")
            answer = f"DB{res_len:02X}" + v["f2"].hex() + "10" + v["f3"].hex() + "10" + v["f4"].hex() + ("08" + kc.hex() if announced[app] == plain_len + 9 else "")
            expected += [f"61{announced[app] & 0xFF:02X}", answer.upper() + "9000"]
        elif isinstance(expectation, tuple):
            highest = expectation[1]
            mac_s = vectors(highest, bytes(2))["f1*"]
            lines.append("00C0000010")
            # AUTS is SQN_MS xor f5*K(RAND) whatever sqnOptions b1 says, which is the "f5 = 0" of
            # AUTN alone (TS 33.102 v19.1 clauses 6.3.2, 6.3.3, 6.3.5; core/src/aka.c set_run).
            # The step's third member (the number in clear) still says how AUTN carries it.
            expected += ["6110", ("DC0E" + xor(highest, v["f5*"]).hex() + mac_s.hex()).upper() + "9000"]
        else:
            expected.append(expectation)
    answers = bench.card(image, lines)
    bench.check(f"{name}: the card answers as the second implementation says", answers == expected, f"\n   got      {answers}\n   expected {expected}")


def main() -> int:
    der = pathlib.Path(sys.argv[1]).read_bytes()
    work = pathlib.Path(sys.argv[4])
    work.mkdir(parents=True, exist_ok=True)
    bench = Bench(sys.argv[2], sys.argv[3], work)

    def sqn_of(seq: int, ind: int) -> bytes:
        return ((seq << 5) | ind).to_bytes(6, "big")

    # Milenage with every default: the constants of TS 35.206, an array of zeros, delta and age limit of 2^28.
    built = bench.image(rewritten(der, {"algorithmID": 1, "algorithmOptions": b"\x00", "key": K, "opc": OPC}), "upp-milenage")
    if built:
        line = next(text for text in built[1] if text.startswith("aka "))
        bench.check("upp-milenage: the script names the defaults", all(word in line for word in (
            "algorithm=1", "r=4000204060", "sqn_options=02", "delta=000010000000", "age=000010000000")) and
            ("sqn_init=" not in line or set(line.split("sqn_init=")[1].split()[0]) == {"0"}), line)
        exchange(bench, "upp-milenage", built[0], built[1], lambda sqn, amf: milenage_reference.milenage(K, OPC, RAND, sqn, amf), 8, [
            (1, 0, False, "fresh"), (1, 0, False, ("old", sqn_of(1, 0), False)), (7, 3, False, "fresh"), ((1 << 28) + 8, 4, False, ("old", sqn_of(7, 3), False)),
            ((1 << 28) + 7, 4, False, "fresh")])

    # Milenage with its own constants, rules, start values and a limit of three commands.
    r = bytes.fromhex("4000204061")
    c = [bytes(15) + bytes([value]) for value in (0x00, 0x01, 0x02, 0x04, 0x10)]
    start = [(100 + i).to_bytes(6, "big") for i in range(32)]
    built = bench.image(rewritten(der, {"algorithmID": 1, "algorithmOptions": b"\x00", "key": K, "opc": OPC, "rotationConstants": r,
                                        "xoringConstants": b"".join(c), "authCounterMax": bytes.fromhex("000003")},
                                  sqnOptions=b"\x0d", sqnDelta=bytes.fromhex("000000000100"), sqnAgeLimit=bytes.fromhex("000000000200"), sqnInit=start),
                        "upp-milenage-own")
    if built:
        bench.check("upp-milenage-own: the script carries the limit", "authmax max=000003" in built[1], str([t for t in built[1] if t.startswith("authmax")]))
        # sqnOptions '0D': the number travels in clear, no delta, no age limit, wrap around allowed. Entry 5 starts at 105.
        exchange(bench, "upp-milenage-own", built[0], built[1], lambda sqn, amf: milenage_reference.milenage(K, OPC, RAND, sqn, amf, list(r), c), 8, [
            (106, 5, True, "fresh"), (105, 6, True, ("old", sqn_of(131, 31), True)), (1 << 40, 5, True, "fresh"), (107, 6, True, "6F00")])

    # Tuak: a key of 256 bits, a RES of 64 bits, two applications of the permutation.
    built = bench.image(rewritten(der, {"algorithmID": 2, "algorithmOptions": b"\x01", "key": K256, "opc": TOPC, "numberOfKeccak": 2}), "upp-tuak")
    if built:
        line = next(text for text in built[1] if text.startswith("aka "))
        bench.check("upp-tuak: the script names the algorithm, the number of applications and no Milenage constant",
                    all(word in line for word in ("algorithm=2", "options=01", "keccak=02")) and " r=" not in line and " c=" not in line, line)
        exchange(bench, "upp-tuak", built[0], built[1], lambda sqn, amf: tuak_reference.tuak(K256, TOPC, RAND, sqn, amf, 64, 64, 128, 128, 2), 8, [
            (1, 0, False, "fresh"), (1, 0, False, ("old", sqn_of(1, 0), False)), (7, 3, False, "fresh"), (2, 0, False, "fresh")])

    # Tuak: a key of 128 bits, a RES of 32 bits, the number of applications left to its default, a delta of 256.
    built = bench.image(rewritten(der, {"algorithmID": 2, "algorithmOptions": b"\x00", "key": K, "opc": TOPC}, sqnDelta=bytes.fromhex("000000000100")), "upp-tuak-128")
    if built:
        line = next(text for text in built[1] if text.startswith("aka "))
        bench.check("upp-tuak-128: one application by default", "keccak=01" in line and "delta=000000000100" in line, line)
        exchange(bench, "upp-tuak-128", built[0], built[1], lambda sqn, amf: tuak_reference.tuak(K, TOPC, RAND, sqn, amf, 64, 32, 128, 128, 1), 4, [
            (256, 9, False, "fresh"), (513, 2, False, ("old", sqn_of(256, 9), False)), (512, 2, False, "fresh")])
    # Tuak with a RES of 128 bits is carried over as well.
    built = bench.image(rewritten(der, {"algorithmID": 2, "algorithmOptions": b"\x02", "key": K, "opc": TOPC, "numberOfKeccak": 3}), "upp-tuak-res128")
    if built:
        exchange(bench, "upp-tuak-res128", built[0], built[1], lambda sqn, amf: tuak_reference.tuak(K, TOPC, RAND, sqn, amf, 64, 128, 128, 128, 3), 16, [
            (5, 1, False, "fresh")])

    # What the tool refuses, with the reason in its message.
    tuak = {"algorithmID": 2, "algorithmOptions": b"\x01", "key": K256, "opc": TOPC}
    for name, change, word in (
        ("Tuak with MACs of 128 bits", {"algorithmOptions": b"\x09"}, "MACs of 64 bits"),
        ("Tuak with MACs of 256 bits", {"algorithmOptions": b"\x11"}, "MACs of 64 bits"),
        ("Tuak with CK and IK of 256 bits", {"algorithmOptions": b"\x41"}, "CK and IK of"),
        ("Tuak with a RES of 256 bits", {"algorithmOptions": b"\x03"}, "RES of 32, 64 or 128"),
        ("Tuak with the RFU bit", {"algorithmOptions": b"\x81"}, "algorithmOptions 81"),
        ("Tuak with no application of the permutation", {"numberOfKeccak": 0}, "numberOfKeccak 0"),
        ("Tuak with a key of 24 bytes", {"key": K256[:24]}, "key of 16 or 32 bytes"),
        ("Tuak with a TOPc of 16 bytes", {"opc": TOPC[:16]}, "TOPc of 32 bytes"),
    ):
        bench.refused(rewritten(der, {**tuak, **change}), name, word)
    bench.refused(rewritten(der, {"algorithmID": 1, "algorithmOptions": b"\x00", "key": K, "opc": OPC[:8]}), "Milenage with an OPc of 8 bytes", "OPc of 16 bytes")
    bench.refused(rewritten(der, {"algorithmID": 1, "algorithmOptions": b"\x00", "key": K256, "opc": OPC}), "Milenage with a key of 32 bytes", "key and an OPc of 16 bytes")
    # Parameters mapped from another application: the ISIM from a USIM with Milenage whose every entry starts at 100.
    usim = next(line for line in upp2prov.build(der).lines() if line.startswith("adf ")).split("name=")[1].split()[0]
    isim = [line for line in upp2prov.build(der).lines() if line.startswith("adf ")][1].split("name=")[1].split()[0]
    hundred = [(100).to_bytes(6, "big")] * 32
    two_hundred = [(200).to_bytes(6, "big")] * 32
    with_source = rewritten(der, {"algorithmID": 1, "algorithmOptions": b"\x00", "key": K, "opc": OPC}, sqnInit=hundred)
    milenage = lambda sqn, amf: milenage_reference.milenage(K, OPC, RAND, sqn, amf)  # noqa: E731

    def mapped(options: int, **top) -> bytes:
        return rewritten(with_source, {"mappingOptions": bytes([options]), "mappingSource": bytes.fromhex(usim)}, choice="mappingParameter", which=1, **top)

    # 06: one array. What the USIM accepted is old in the ISIM, and the other way round.
    built = bench.image(mapped(0x06), "upp-mapped-06")
    if built:
        line = [text for text in built[1] if text.startswith("aka ")][1]
        bench.check("upp-mapped-06: the script names the source by its path and nothing the options share",
                    " map=" in line and "options=06" in line and "sqn_" not in line and "delta" not in line and "age=" not in line and "key=" not in line, line)
        exchange(bench, "upp-mapped-06", built[0], built[1], milenage, 8, [
            (105, 0, False, "fresh", 0), (105, 0, False, ("old", sqn_of(105, 0), False), 1), (106, 0, False, "fresh", 1),
            (106, 0, False, ("old", sqn_of(106, 0), False), 0)])
    # 07: bit 1 is read over (UX-97): the mapping of 06, by the converter and by the card.
    built = bench.image(mapped(0x07), "upp-mapped-07")
    if built:
        line = [text for text in built[1] if text.startswith("aka ")][1]
        bench.check("upp-mapped-07: the script carries the options without bit 1", "options=06" in line, line)
        exchange(bench, "upp-mapped-07", built[0], built[1], milenage, 8, [
            (105, 0, False, "fresh", 0), (105, 0, False, ("old", sqn_of(105, 0), False), 1), (106, 0, False, "fresh", 1)])
    # 02: an array of its own that starts as the source's: 100 everywhere, though the element says 200.
    built = bench.image(mapped(0x02, sqnInit=two_hundred), "upp-mapped-02")
    if built:
        exchange(bench, "upp-mapped-02", built[0], built[1], milenage, 8, [
            (100, 0, False, ("old", sqn_of(100, 31), False), 1), (150, 0, False, "fresh", 1), (150, 0, False, "fresh", 0)])
    # 04: the source's rules, its own start values: 200, and the delta of 16 it carries is not run.
    built = bench.image(mapped(0x04, sqnInit=two_hundred, sqnDelta=bytes.fromhex("000000000010")), "upp-mapped-04")
    if built:
        line = [text for text in built[1] if text.startswith("aka ")][1]
        bench.check("upp-mapped-04: the script carries the start values and not the delta", "sqn_init=" in line and "delta" not in line, line)
        exchange(bench, "upp-mapped-04", built[0], built[1], milenage, 8, [
            (150, 0, False, ("old", sqn_of(200, 31), False), 1), (300, 0, False, "fresh", 1)])
    # 00: nothing of the sequence numbers shared: its own delta of 16 and its own start values.
    built = bench.image(mapped(0x00, sqnInit=two_hundred, sqnDelta=bytes.fromhex("000000000010")), "upp-mapped-00")
    if built:
        line = [text for text in built[1] if text.startswith("aka ")][1]
        bench.check("upp-mapped-00: the script carries its own rules", "delta=000000000010" in line and "sqn_options=02" in line, line)
        exchange(bench, "upp-mapped-00", built[0], built[1], milenage, 8, [
            (217, 0, False, ("old", sqn_of(200, 31), False), 1), (216, 0, False, "fresh", 1), (300, 0, False, "fresh", 0)])

    for name, package, word in (
        ("a mapping from an application that comes later",
         rewritten(der, {"mappingOptions": b"\x06", "mappingSource": bytes.fromhex(isim)}, choice="mappingParameter"), "before it can be referenced"),
        ("a mapping from an application the profile does not have",
         rewritten(with_source, {"mappingOptions": b"\x06", "mappingSource": bytes.fromhex("A000000087100299")}, choice="mappingParameter", which=1), "no application created before this element"),
        ("a mapping from the application itself",
         rewritten(with_source, {"mappingOptions": b"\x06", "mappingSource": bytes.fromhex(isim)}, choice="mappingParameter", which=1), "mapped from itself"),
        ("a mapping with a high RFU bit", mapped(0x16), "RFU"),
        ("a mapping with bit 4", mapped(0x0E), "RFU"),
    ):
        bench.refused(package, name, word)
    # A script the tool writes and the card's builder refuses: Milenage with a rotation of 128 bits.
    try:
        lines = upp2prov.build(rewritten(der, {"algorithmID": 1, "algorithmOptions": b"\x00", "key": K, "opc": OPC, "rotationConstants": bytes.fromhex("4000208060")})).lines()
        script = work / "upp-bad.prov"
        script.write_text("\n".join(lines) + "\n", encoding="ascii")
        done = subprocess.run([bench.mkimage, str(script), str(work / "upp-bad.img")], capture_output=True, text=True, timeout=60)
        bench.check("the image builder refuses a rotation of 128 bits", done.returncode != 0 and "upp-bad.prov" in done.stderr, done.stderr.strip())
        card_image, said = bench.interpreted(rewritten(der, {"algorithmID": 1, "algorithmOptions": b"\x00", "key": K, "opc": OPC,
                                                             "rotationConstants": bytes.fromhex("4000208060")}), "upp-bad")
        bench.check("the card's interpreter refuses a rotation of 128 bits", card_image is None and "not installed" in said, said)
    except upp2prov.Refused as refusal:
        bench.check("a rotation of 128 bits reaches the image builder", False, str(refusal))

    print(f"profile package to card: {bench.checks} checks, {len(bench.failures)} failed")
    return 1 if bench.failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
