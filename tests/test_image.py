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

"""UrdOS test: a card image built from a provisioning script, and the card on it.

Usage: test_image.py <urdos-mkimage> <urdos-host> <directory of tests/data>
Builds the reference script, then scripts with one line changed that have to be refused, and
drives the workstation card on the image through its line interface.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import aka_reference  # noqa: E402  (the second implementation of the test algorithm, beside this file)
import ecies_reference  # noqa: E402  (and of the schemes that conceal the subscription identifier)
import milenage_reference  # noqa: E402  (and of Milenage)
import suci_reference  # noqa: E402  (and of the first concealed identifier of a card session)
import tuak_reference  # noqa: E402  (and of Tuak)

USIM = "A0000000871002FF49FF0589"
ISIM = "A0000000871004FF49FF0589"
# The keys of tests/data/reference.prov; the challenge and the sequence number are this test's own.
USIM_KEY = bytes.fromhex("101112131415161718191A1B1C1D1E1F")
ISIM_KEY = bytes.fromhex("A0A1A2A3A4A5A6A7A8A9AAABACADAEAF")
RAND = bytes.fromhex("5A17C3E90B44D2F18E6037AC91F5B20D")


def main() -> int:
    mkimage, host, data = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    reference = (data / "reference.prov").read_text(encoding="ascii")
    failures: list[str] = []
    autn_usim = aka_reference.network_autn(USIM_KEY, RAND, bytes.fromhex("0000000004E1"), bytes.fromhex("8000"))
    autn_isim = aka_reference.network_autn(ISIM_KEY, RAND, bytes.fromhex("0000000004E2"), bytes.fromhex("8000"))
    usim = aka_reference.card(USIM_KEY, RAND, autn_usim, 128)
    isim = aka_reference.card(ISIM_KEY, RAND, autn_isim, 64)

    def check(what: str, condition: bool, detail: str = "") -> None:
        if not condition:
            failures.append(f"{what} {detail}".strip())

    with tempfile.TemporaryDirectory(prefix="urdos-image-") as scratch:
        work = pathlib.Path(scratch)
        image = work / "reference.img"

        def build(text: str, name: str) -> subprocess.CompletedProcess:
            script = work / name
            script.write_text(text, encoding="ascii")
            return subprocess.run([mkimage, str(script), str(work / (name + ".img"))], capture_output=True, text=True, timeout=30)

        done = subprocess.run([mkimage, str(data / "reference.prov"), str(image)], capture_output=True, text=True, timeout=30)
        check("the reference script builds", done.returncode == 0, done.stderr)
        check("the report counts the files", "3 directories" not in done.stderr and "(1 MF, 2 DF, 2 ADF)" in done.stderr, done.stderr)
        check("the report counts the links and secrets", "1 links, 7 PINs and PUKs" in done.stderr, done.stderr)
        check("the report counts the authentication keys", "2 authentication keys" in done.stderr, done.stderr)
        check("the image starts with its magic", image.read_bytes()[:8] == b"URDOSFS\x02")
        # Building twice gives the same bytes.
        again = build(reference, "again.prov")
        check("the build is reproducible", again.returncode == 0 and (work / "again.prov.img").read_bytes() == image.read_bytes())

        # One line changed each: every one of these has to be refused, with the line named.
        def without(start: str) -> str:
            kept = [line for line in reference.split("\n") if not line.startswith(start)]
            return "\n".join(kept)

        # The ISIM's transparent '6F02' made a BER-TLV EF, with the sizes and objects a case gives (no data= for None).
        transparent_6f02 = "ef   6F02 in=3F00/7FB0 type=tr size=4 sfi=fid arr=6F06:02 lcs=05 special=00 shareable=1 data=49534D31"
        check("the reference has the transparent 6F02 the BER-TLV cases change", reference.count(transparent_6f02) == 1)

        def ber_tlv(sizes: str, objects: str | None) -> str:
            line = f"ef   6F02 in=3F00/7FB0 type=bt {sizes} sfi=fid arr=6F06:02 lcs=05 special=00 shareable=1"
            return reference.replace(transparent_6f02, line + ("" if objects is None else f" data={objects}"), 1)

        refused = {
            "no EF.DIR": without("ef   2F00 in=3F00 "),
            "no EF.PL": without("ef   2F05 in=3F00 "),
            "no EF.ICCID": without("ef   2FE2 in=3F00 "),
            "no EF.UMPC": without("ef   2F08 in=3F00 "),
            "an EF.UMPC of two bytes": reference.replace("size=5 sfi=8 arr=2F06:02 lcs=05 special=40 shareable=1 data=3C3C000000", "size=2 sfi=8 arr=2F06:02 lcs=05 special=40 shareable=1 data=3C3C", 1),
            "no header": reference.replace("urdos-provision 1\n", "", 1),
            "another version": reference.replace("urdos-provision 1", "urdos-provision 2", 1),
            "no end line": reference.replace("\nend\n", "\n", 1),
            "an unknown operation": reference.replace("puk  01 in=3F00", "pux  01 in=3F00", 1),
            "an unknown field": reference.replace("special=40 shareable=1 data=9888", "special=40 sharable=1 data=9888", 1),
            "a field missing": reference.replace(" lcs=05 pins=010A0B shareable=1\n", " pins=010A0B shareable=1\n", 1),
            "a directory that does not exist": reference.replace("ef   4F20 in=3F00/7FD0/5F3B", "ef   4F20 in=3F00/7FD0/5F3C", 1),
            "an identifier used twice": reference.replace("ef   2F05 in=3F00", "ef   2FE2 in=3F00", 1),
            "an SFI used twice": reference.replace("size=6 sfi=fid", "size=6 sfi=2", 1),
            "a DF name used twice": reference.replace("name=A0000000871004FF49FF0589", "name=A0000000871002FF49FF0589", 1),
            "data longer than the file": reference.replace("data=49534D31", "data=49534D3132", 1),
            "data that is not hex": reference.replace("data=49534D31", "data=49534D3", 1),
            "a BER-TLV file whose content is no objects": ber_tlv("size=16", "49534D31"),
            "a BER-TLV file with neither a reserved nor a maximum size": ber_tlv("size=0", None),
            "a BER-TLV file with a maximum of 0": ber_tlv("size=16 max=0", None),
            "a BER-TLV file with a maximum below its reservation": ber_tlv("size=16 max=8", None),
            "a BER-TLV file with a tag twice": ber_tlv("size=16", "8101AA8101BB"),
            "a BER-TLV file with an object after the end of its objects": ber_tlv("size=16", "8101AAFF8101BB"),
            "a maximum file size for a transparent file": reference.replace(transparent_6f02, transparent_6f02.replace(" size=4 ", " size=4 max=8 "), 1),
            "a link to a directory": reference.replace("to=3F00/7FD0/6F3B", "to=3F00/7FD0/5F3B", 1),
            "a link to nothing": reference.replace("to=3F00/7FD0/6F3B", "to=3F00/7FD0/6F3C", 1),
            "an access rule file that is not there": reference.replace("ef   6F02 in=3F00/7FB0 type=tr size=4 sfi=fid arr=6F06:02", "ef   6F02 in=3F00/7FB0 type=tr size=4 sfi=fid arr=6F16:02", 1),
            "an access rule record that is not there": reference.replace("ef   6F02 in=3F00/7FB0 type=tr size=4 sfi=fid arr=6F06:02", "ef   6F02 in=3F00/7FB0 type=tr size=4 sfi=fid arr=6F06:03", 1),
            "a key reference without a PIN": reference.replace("df   7F10 in=3F00 arr=2F06:01 lcs=05 pins=010A0B", "df   7F10 in=3F00 arr=2F06:01 lcs=05 pins=010A0C", 1),
            "a PIN whose PUK is not there": reference.replace("puk=81 value=39393939FFFFFFFF", "puk=82 value=39393939FFFFFFFF", 1),
            "a PIN in a file": reference.replace("pin  0B in=3F00 ", "pin  0B in=3F00/2FE2 ", 1),
            "a PIN created twice": reference.replace("pin  0B in=3F00 ", "pin  0A in=3F00 ", 1),
            "more attempts than a status word can report": reference.replace("max=10 left=10 puk=none value=3535353535353535", "max=16 left=10 puk=none value=3535353535353535", 1),
            "a PIN value that is not 8 bytes": reference.replace("value=3636363636363636", "value=36363636363636", 1),
            "a second MF": reference.replace("adf  7FD0 name=A0000000871002FF49FF0589 arr=2F06:01 lcs=05 pins=81010A0B shareable=1", "mf   arr=2F06:01 lcs=05 pins=010A0B shareable=1", 1),
            "a temporary identifier used twice": reference.replace("adf  7FB0", "adf  7FD0", 1),
            "an authentication algorithm the card does not have": reference.replace("algorithm=3 options=02", "algorithm=1 options=02", 1),
            "an authentication key of 15 bytes": reference.replace("key=101112131415161718191A1B1C1D1E1F", "key=101112131415161718191A1B1C1D1E", 1),
            "a RES size the test algorithm does not have": reference.replace("algorithm=3 options=01", "algorithm=3 options=03", 1),
            "authentication parameters for a directory": reference.replace("aka  in=3F00/7FB0", "aka  in=3F00/7F10", 1),
            "authentication parameters twice for one application": reference.replace("aka  in=3F00/7FB0", "aka  in=3F00/7FD0", 1),
            "authentication parameters without a key": reference.replace(" options=01 key=A0A1A2A3A4A5A6A7A8A9AAABACADAEAF", " options=01", 1),
        }
        # EF.UMPC says what the card is: whatever the script gives, bytes 1 and 3 to 5 are the card's and only the
        # operator's time-out stays (TCA eUICC Profile Package v3.4.1 clause 8.3.5; TS 102 221 v18.4 clause 13.6).
        for what, umpc_given in (("as the script has it", "3C3C000000"), ("claiming the suspension procedure", "3C3C020000"),
                                 ("with RFU bits set", "BC3CFCFFFF")):
            result = build(reference.replace("data=3C3C000000", "data=" + umpc_given, 1), "umpc.prov")
            listing = subprocess.run([mkimage, "--list", str(work / "umpc.prov.img")], capture_output=True, text=True, timeout=30).stdout
            umpc = next((line for line in listing.splitlines() if line.startswith("file 3F00/2F08 ")), "")
            check(f"EF.UMPC {what}: built, with the card's own values", result.returncode == 0 and umpc.endswith(" data=0A3C020000"),
                  result.stderr.strip()[-200:] + " " + umpc)
        # A BER-TLV EF that is taken: two objects, a reserved size and a maximum; the body is the maximum, 'FF' after the objects.
        result = build(ber_tlv("size=16 max=32", "81030A0B0C83010D"), "ber.prov")
        listing = subprocess.run([mkimage, "--list", str(work / "ber.prov.img")], capture_output=True, text=True, timeout=30).stdout
        line = next((row for row in listing.splitlines() if "/6F02 bt " in row), "")
        check("a BER-TLV EF with objects and a maximum: built, its body the maximum, the objects in it",
              result.returncode == 0 and " size=32 reserved=16 max=32 " in line and line.endswith(" data=81030A0B0C83010D" + "FF" * 24),
              result.stderr.strip()[-200:] + " " + line)
        check("the report counts the BER-TLV EF", "1 BER-TLV" in result.stderr, result.stderr.strip()[-300:])
        for what, text in refused.items():
            check(f"changed script ({what}) differs from the reference", text != reference)
            result = build(text, "bad.prov")
            check(f"refused: {what}", result.returncode != 0, result.stderr.strip())
            check(f"refused with a message: {what}", "bad.prov" in result.stderr, result.stderr.strip())

        # The card on the image, through its line interface.
        lines = [
            "on",
            "atr",
            "00A4000C023F00",
            "00A40004023F00",          # 61 xx
            "00C0000028",
            "00A4080C022FE2",
            "00B000000A",
            "00A4040C0C" + USIM,
            "00B2015C05",              # SFI 11, which this USIM does not have
            "00B2010405",
            "00A4080C047F106F3B",
            "00B2020405",
            "80F2000100",
            "80F200010E",
            "00A4040C0C" + USIM,
            "0020008100",              # the counter of PIN 2
            "00DC02DC05AAAAAAAAAA",    # the FDN by SFI 27: UPDATE needs PIN 2
            "0020008108" + "39393939FFFFFFFF",
            "00DC02DC05AAAAAAAAAA",
            "00B2020405",
            "00D6870001FF",            # the IMSI: UPDATE with PIN 1, which is disabled
            "00A4000C022FE2",
            "reset",
            "00A4000C027FFF",
            "00A4080C022FE2",
            "00D600000100",            # the ICCID has no UPDATE in its rule
            "00A4040C0C" + USIM,
            "0088008122" + "10" + RAND.hex() + "10" + autn_usim.hex(),
            "00C0000034",
            "0088008122" + "10" + RAND.hex() + "10" + autn_usim[:15].hex() + "00",
            "00A4040C0C" + ISIM,
            "0088008122" + "10" + RAND.hex() + "10" + autn_isim.hex(),
            "00C000002C",
            "off",
        ]
        # The MF's FCP has the '81' total file size and 'A5' objects (TS 102 221 v18.4 clause 11.1.1.4), whose
        # '83' available memory and '81' follow the storage, so its length is each run's own: GET RESPONSE asks
        # for the '61 XX' a SELECT alone gives on the same card, and the FCP is held by its objects (fcp_whole).
        def fcp_le(source: list[str]) -> str:
            probe = subprocess.run([host, *source, "--stdin"], input="on\n00A40004023F00\noff\n", capture_output=True, text=True, timeout=30)
            words = [w.strip().replace(" ", "").upper() for w in probe.stdout.splitlines() if w.strip()]
            return next((w[2:] for w in words if w.startswith("61") and len(w) == 4), "28")

        def with_le(le: str) -> list[str]:
            return [("00C00000" + le) if line == "00C0000028" else line for line in lines]

        def tlv_map(data: bytes) -> dict[int, bytes]:
            out, at = {}, 0
            while at + 2 <= len(data):
                tag, n = data[at], data[at + 1]
                out.setdefault(tag, data[at + 2:at + 2 + n])
                at += 2 + n
            return out

        def fcp_whole(answer: str) -> bool:
            if not answer.endswith("9000"):
                return False
            top = tlv_map(bytes.fromhex(answer[:-4]))
            fcp = tlv_map(top.get(0x62, b""))
            a5 = tlv_map(fcp.get(0xA5, b""))
            return (fcp.get(0x82) == bytes.fromhex("7821") and fcp.get(0x83) == bytes.fromhex("3F00") and fcp.get(0x8A) == b"\x05"
                    and fcp.get(0x8B) == bytes.fromhex("2F0601") and fcp.get(0xC6) == bytes.fromhex("900160830101830" "10A83010B")
                    and len(fcp.get(0x81, b"")) >= 2 and a5.get(0x80) == b"\x61" and a5.get(0x87) == b"\x01" and a5.get(0x8A) == b"\x00"
                    and 0x83 in a5)

        def same(got: list[str], want: list) -> bool:
            return len(got) == len(want) and all(w(g) if callable(w) else g == w for g, w in zip(got, want))

        le_image = fcp_le(["--image", str(image)])
        run = subprocess.run([host, "--image", str(image), "--stdin"], input="\n".join(with_le(le_image)) + "\n", capture_output=True, text=True, timeout=30)
        check("urdos-host runs on the image", run.returncode == 0, run.stderr)
        answers = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
        expected = [
            "3B9795801FC68031E073F62117B9",
            "9000",
            "61" + le_image,
            fcp_whole,
            "9000",
            "988802214365870921F3" "9000",
            "9000",
            "6A82",                    # SFI 11 does not exist in this USIM
            "6986",                    # and so no EF is current
            "9000",
            "2222222222" "9000",
            "6C0E",
            "840C" + USIM + "9000",
            "9000",
            "63C3",
            "6982",
            "9000",
            "9000",
            "AAAAAAAAAA" "9000",
            "9000",
            "6A82",                    # the ICCID is not a file of the application
            "6A82",                    # after the reset no application is active
            "9000",
            "6982",
            "9000",
            "6134",                    # this USIM has no service table, so no Kc
            ("DB10" + usim["res"].hex() + "10" + usim["ck"].hex() + "10" + usim["ik"].hex()).upper() + "9000",
            "9862",
            "9000",
            "612C",
            ("DB08" + isim["res"].hex() + "10" + isim["ck"].hex() + "10" + isim["ik"].hex()).upper() + "9000",
        ]
        check("the card answers as expected", same(answers, expected), f"\n   got      {answers}\n   expected {expected}")

        # The same script as a store in a flash file, in both geometries: one transaction, and the same answers.
        for geometry in ("256:256:256", "256:4096:16"):
            flash = work / ("reference-" + geometry.replace(":", "-") + ".flash")
            script = work / "reference.prov"
            script.write_text(reference, encoding="ascii")
            made = subprocess.run([mkimage, "--flash", geometry, str(script), str(flash)], capture_output=True, text=True, timeout=30)
            check(f"the reference script builds on a flash file ({geometry})", made.returncode == 0, made.stderr)
            words = made.stderr.split()
            programmed = int(words[words.index("pages") - 1]) if "pages" in words else -1
            # A page holds 240 bytes; a transaction per line of the script would cost two pages a line and more,
            # which for this script is more than twice the bound. The count is the image tool's whole run: the
            # platform's format, its default file system, the profile's record, the profile, its enabling (38 pages).
            lines_of_script = len([line for line in reference.splitlines() if line.strip() and not line.startswith("#")])
            check(f"the profile is one transaction ({geometry})", 0 < programmed <= 46 < 2 * lines_of_script,
                  f"{programmed} pages programmed for {lines_of_script} lines")
            le_flash = fcp_le(["--flash", str(flash)])
            run = subprocess.run([host, "--flash", str(flash), "--stdin"], input="\n".join(with_le(le_flash)) + "\n", capture_output=True, text=True, timeout=30)
            got = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
            # On a flash file the card has its platform, so its ATR says it has the eUICC's functions (TB3 '82', TS 102 221
            # v18.4 Table 6.7; core/src/card.c); every other answer is the image's.
            on_flash = ["3B9795803FC6828031E073F621171B", expected[1], "61" + le_flash] + expected[3:]
            check(f"the card on the flash file answers as the card on the image ({geometry})", run.returncode == 0 and same(got, on_flash),
                  f"\n   got      {got}\n   expected {on_flash}")
            # What the first run wrote is in the file: PIN 2 was verified once wrongly never, the FDN record was updated.
            again = subprocess.run([host, "--flash", str(flash), "--stdin"], input="\n".join(["on", "00A4040C0C" + USIM, "00B202DC05", "off"]) + "\n",
                                   capture_output=True, text=True, timeout=30)
            got = [line.strip().replace(" ", "").upper() for line in again.stdout.splitlines() if line.strip()]
            check(f"what the card wrote is in the flash file afterwards ({geometry})", got == ["9000", "AAAAAAAAAA9000"], str(got))
        bad = subprocess.run([mkimage, "--flash", "16:64:64", str(script), str(work / "bad.flash")], capture_output=True, text=True, timeout=30)
        check("a geometry the store does not take is refused", bad.returncode != 0 and "geometry" in bad.stderr, bad.stderr)
        small = subprocess.run([mkimage, "--flash", "32:32:40", str(script), str(work / "small.flash")], capture_output=True, text=True, timeout=30)
        # The platform comes first on a flash file (ports/host/slot.c), so it is the platform that finds no room.
        check("a flash too small for the platform and the profile is refused", small.returncode != 0 and "too small" in small.stderr, small.stderr)
        none = subprocess.run([host, "--flash", str(image), "--stdin"], input="", capture_output=True, text=True, timeout=30)
        check("a file that is no flash file is refused", none.returncode != 0 and "no flash file" in none.stderr, none.stderr)

        # A profile with Milenage and a limit on AUTHENTICATE commands: the script, the image, the card.
        # K and OPc are those of test set 1 of 3GPP TS 35.208; the tokens come from the second implementation.
        usim_line = "aka  in=3F00/7FD0 algorithm=3 options=02 key=101112131415161718191A1B1C1D1E1F"
        m_k = bytes.fromhex("465b5ce8b199b49faa5f0a2ee238a6bc")
        m_opc = bytes.fromhex("cd63cb71954a9f4e48a5994e37a02baf")
        milenage_line = f"aka  in=3F00/7FD0 algorithm=1 options=00 key={m_k.hex().upper()} opc={m_opc.hex().upper()}"
        with_milenage = reference.replace(usim_line, milenage_line + "\nauthmax max=000004", 1)
        check("the reference script has the line the Milenage variant replaces", with_milenage != reference)
        done = build(with_milenage, "milenage.prov")
        check("an image with Milenage is built", done.returncode == 0, done.stderr)

        def token(seq: int, ind: int) -> tuple[bytes, dict[str, bytes]]:
            sqn = ((seq << 5) | ind).to_bytes(6, "big")
            amf = bytes.fromhex("8000")
            v = milenage_reference.milenage(m_k, m_opc, RAND, sqn, amf)
            return bytes(a ^ b for a, b in zip(sqn, v["f5"])) + amf + v["f1"], v

        autn_1, v = token(1, 0)
        autn_2, _ = token(7, 3)
        highest = ((7 << 5) | 3).to_bytes(6, "big")
        auts = bytes(a ^ b for a, b in zip(highest, v["f5*"])) + milenage_reference.milenage(m_k, m_opc, RAND, highest, bytes(2))["f1*"]
        lines = [
            "on",
            "00A4040C0C" + USIM,
            "0088008122" + "10" + RAND.hex() + "10" + autn_1.hex(),      # 1: fresh
            "00C000002C",
            "0088008122" + "10" + RAND.hex() + "10" + autn_2.hex(),      # 2: fresh, under another index
            "00C000002C",
            "0088008122" + "10" + RAND.hex() + "10" + autn_1.hex(),      # 3: old now; AUTS names the highest
            "00C0000010",
            "0088008122" + "10" + RAND.hex() + "10" + autn_1[:15].hex() + "00",  # 4: a wrong MAC
            "0088008122" + "10" + RAND.hex() + "10" + autn_2.hex(),      # the limit of four is reached
            "off",
        ]
        run = subprocess.run([host, "--image", str(work / "milenage.prov.img"), "--stdin"], input="\n".join(lines) + "\n",
                             capture_output=True, text=True, timeout=30)
        answers = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
        success = ("DB08" + v["f2"].hex() + "10" + v["f3"].hex() + "10" + v["f4"].hex()).upper() + "9000"
        expected = ["9000", "612C", success, "612C", success, "6110", ("DC0E" + auts.hex()).upper() + "9000", "9862", "6F00"]
        check("the card with Milenage answers as the second implementation says", answers == expected,
              f"\n   got      {answers}\n   expected {expected}")
        check("a second rotation of 0 with its own c is taken", build(with_milenage.replace(milenage_line, milenage_line + " r=4000204000", 1), "pairs.prov").returncode == 0)
        for what, text in {
            "Milenage without an OPc": with_milenage.replace(f" opc={m_opc.hex().upper()}", "", 1),
            "an OPc of 15 bytes": with_milenage.replace(f"opc={m_opc.hex().upper()}", f"opc={m_opc.hex().upper()[:30]}", 1),
            "a rotation of 128 bits": with_milenage.replace(milenage_line, milenage_line + " r=4000208060", 1),
            "two pairs of constants that are the same": with_milenage.replace(
                milenage_line, milenage_line + " r=4000204000 c=" + "00" * 16 + ("00" * 15 + "01") + ("00" * 15 + "02") + ("00" * 15 + "04") + ("00" * 15 + "01"), 1),
            # The same rotation with another c is another pair, and is taken: the builder reads pairs, not rotations.
            "an RFU bit in sqnOptions": with_milenage.replace(milenage_line, milenage_line + " sqn_options=12", 1),
            "a delta of more than 43 bits": with_milenage.replace(milenage_line, milenage_line + " delta=080000000000", 1),
            "a sequence number of more than 43 bits": with_milenage.replace(milenage_line, milenage_line + " sqn_init=" + "08" + "00" * 191, 1),
            "an array of 31 sequence numbers": with_milenage.replace(milenage_line, milenage_line + " sqn_init=" + "00" * 186, 1),
            "a second limit on AUTHENTICATE": with_milenage.replace("authmax max=000004", "authmax max=000004\nauthmax max=000005", 1),
            "a limit of two bytes": with_milenage.replace("authmax max=000004", "authmax max=0004", 1),
            "the test algorithm with an OPc": reference.replace(usim_line, usim_line + f" opc={m_opc.hex().upper()}", 1),
        }.items():
            check(f"changed script ({what}) differs", text not in (reference, with_milenage))
            result = build(text, "bad.prov")
            check(f"refused: {what}", result.returncode != 0, result.stderr.strip())
            check(f"refused with a message: {what}", "bad.prov" in result.stderr, result.stderr.strip())

        # Security domains, their keys and RFM instances: built, listed, and the lines it refuses.
        sd_line = "sd   index=0 aid=A000000151000000 privileges=82DC00 lcs=0F"
        key_1 = "key  sd=0 version=02 id=01 type=88 mac=08 data=000102030405060708090A0B0C0D0E0F"
        key_2 = "key  sd=0 version=02 id=02 type=88 mac=08 data=101112131415161718191A1B1C1D1E1F counter=0000000102"
        rfm_1 = "rfm  index=0 aid=A00000055910100001 sd=0 tars=B00120,B00121 msl=02 uicc=00 admin=02010203"
        rfm_2 = "rfm  index=1 aid=A00000055910100002 sd=0 tars=none msl=02 uicc=00 admin=00 adf=A0000000871002FF49FF0589 adfaccess=00 adfadmin=FF"
        with_domain = reference.replace("\nend\n", "\n" + "\n".join((sd_line, key_1, key_2, rfm_1, rfm_2)) + "\nend\n", 1)
        done = build(with_domain, "domain.prov")
        check("an image with a security domain, its keys and two RFM instances is built", done.returncode == 0, done.stderr)
        listing = subprocess.run([mkimage, "--list", str(work / "domain.prov.img")], capture_output=True, text=True, timeout=30).stdout.splitlines()
        objects = [line for line in listing if line.startswith(("object kind=5 ", "object kind=6 ", "object kind=7 "))]
        check("the image holds the domain, one key set and two RFM instances", len(objects) == 4, "\n".join(objects))
        # A counter on the set's second key is the set's counter.
        check("the key set holds its counter and both keys",
              any(line.startswith("object kind=6 variant=02 ") and " data=0000000102881008000102030405060708090A0B0C0D0E0F" in line and
                  "881008101112131415161718191A1B1C1D1E1F" in line for line in objects), "\n".join(objects))
        for what, text in {
            "a domain index past 15": with_domain.replace("sd   index=0 ", "sd   index=16 ", 1),
            "a domain twice": with_domain.replace(sd_line, sd_line + "\n" + sd_line, 1),
            "privileges of two bytes": with_domain.replace("privileges=82DC00", "privileges=82DC", 1),
            "a domain's AID of four bytes": with_domain.replace("sd   index=0 aid=A000000151000000", "sd   index=0 aid=A0000001", 1),
            "a key of a domain not made": with_domain.replace("key  sd=0 version=02 id=01", "key  sd=1 version=02 id=01", 1),
            "a key identifier twice in a set": with_domain.replace("version=02 id=02", "version=02 id=01", 1),
            "key version 0": with_domain.replace("version=02 id=01", "version=00 id=01", 1),
            "key identifier 4": with_domain.replace("version=02 id=01", "version=02 id=04", 1),
            "a key without its data": with_domain.replace(" data=000102030405060708090A0B0C0D0E0F", "", 1),
            "a key of 33 bytes": with_domain.replace("data=000102030405060708090A0B0C0D0E0F", "data=000102030405060708090A0B0C0D0E0F" + "00" * 17, 1),
            "a counter of four bytes": with_domain.replace("counter=0000000102", "counter=00000001", 1),
            "a key type that is no octet": with_domain.replace("id=01 type=88", "id=01 type=8", 1),
            "a field a key does not have": with_domain.replace(key_1, key_1 + " usage=18", 1),
            "an RFM instance of a domain not made": with_domain.replace("sd=0 tars=B00120", "sd=1 tars=B00120", 1),
            "an RFM instance naming no ADF made": with_domain.replace("adf=A0000000871002FF49FF0589", "adf=A0000000871009FF49FF0589", 1),
            "an RFM instance twice": with_domain.replace("rfm  index=1 ", "rfm  index=0 ", 1),
            "a TAR of two bytes": with_domain.replace("tars=B00120,B00121", "tars=B00120,B001", 1),
            "five TARs": with_domain.replace("tars=B00120,B00121", "tars=B00120,B00121,B00122,B00123,B00124", 1),
            "an RFM instance without its TARs": with_domain.replace(" tars=none", "", 1),
            "an access domain the card does not take": with_domain.replace("sd=0 tars=B00120,B00121 msl=02 uicc=00", "sd=0 tars=B00120,B00121 msl=02 uicc=01", 1),
            "an access domain of another length than its parameter's": with_domain.replace("admin=02010203", "admin=020102", 1),
            "an ADF without its access domains": with_domain.replace(" adfaccess=00 adfadmin=FF", "", 1),
        }.items():
            check(f"changed script ({what}) differs", text not in (reference, with_domain))
            result = build(text, "bad.prov")
            check(f"refused: {what}", result.returncode != 0, result.stderr.strip())
            check(f"refused with a message: {what}", "bad.prov" in result.stderr, result.stderr.strip())

        # Key records ('key' lines of SCP11's, SCP81's and CIC v2.1 Table 4-2's versions) and the keyAccess of a
        # key set that is not SCP80's, as tools/upp2prov.py writes them; written under the card installer's
        # rules (urdos_sd_record_profile). tests/test_upp_sd.py holds the images to the card's own installation.
        psk_line = "key  sd=0 version=40 id=01 type=85 data=" + "11" * 64 + " usage=18"
        token_line = "key  sd=0 version=70 id=01 type=88 data=" + "22" * 32 + " usage=82 access=01"
        ecc_line = "key  sd=0 version=18 id=01 type=B1,F0 data=" + bytes(range(1, 33)).hex().upper() + ",00 usage=18"
        scp03_line = "key  sd=0 version=30 id=01 type=88 mac=08 data=" + "33" * 16 + " access=02"
        # An RSA public key of 2048 bits (an odd modulus, as the crypto library asks): a record of two places of the store,
        # which the first pass counts (key_record_places); the table has no entry to spare for it otherwise.
        rsa_line = "key  sd=0 version=73 id=01 type=A1,A0 data=" + "C3" * 255 + "C5,010001 usage=82"
        rsa_lines = [rsa_line.replace("id=01", f"id={ident:02X}", 1) for ident in (1, 2, 3)]
        with_records = with_domain.replace(key_2, "\n".join((key_2, psk_line, token_line, ecc_line, scp03_line, *rsa_lines)), 1)
        done = build(with_records, "records.prov")
        check("an image with six key records and an SCP03 key with its keyAccess is built", done.returncode == 0, done.stderr)
        listing = subprocess.run([mkimage, "--list", str(work / "records.prov.img")], capture_output=True, text=True, timeout=30).stdout.splitlines()
        records = [line for line in listing if line.startswith("object kind=14 ")]
        check("the image holds the six key records", sum(1 for line in records if "1111111111" in line or "2222222222" in line or "0102030405" in line) >= 3
              and sum(1 for line in records if "C3C3C3C3" in line) == 6,
              "\n".join(records))
        for what, text in {
            "a record's key identifier '80'": (with_records.replace("version=70 id=01", "version=70 id=80", 1), "('6A 88'"),
            "a record's key identifier '00'": (with_records.replace("version=18 id=01", "version=18 id=00", 1), "('6A 88'"),
            "a PSK TLS key at '70'": (with_records.replace("version=70 id=01 type=88 data=" + "22" * 32, "version=70 id=01 type=85 data=" + "22" * 32, 1), "('6A 80'"),
            "a PSK TLS key of 65 octets": (with_records.replace("type=85 data=" + "11" * 64, "type=85 data=" + "11" * 65, 1), "('6A 80'"),
            "keyAccess '05' on a record": (with_records.replace("usage=82 access=01", "usage=82 access=05", 1), "('6A 80'"),
            "a record twice": (with_records.replace(token_line, token_line + "\n" + token_line, 1), "('6A 80'"),
            "a record of a domain not made": (with_records.replace("key  sd=0 version=70", "key  sd=1 version=70", 1), "is not made yet"),
            "a record with a MAC length": (with_records.replace(token_line, token_line + " mac=08", 1), "field 'mac' is not known"),
            "a record with a counter": (with_records.replace(token_line, token_line + " counter=0000000001", 1), "field 'counter' is not known"),
            "a record with two types and one value": (with_records.replace(",00 usage=18", " usage=18", 1), "is missing or malformed"),
            "a record with one type and two values": (with_records.replace("type=B1,F0 data=", "type=B1 data=", 1), "is missing or malformed"),
            "a record with a type of two octets": (with_records.replace("type=B1,F0", "type=B1,F000", 1), "is missing or malformed"),
            "a record with an empty value": (with_records.replace(",00 usage=18", ", usage=18", 1), "is missing or malformed"),
            "a record with a usage of three octets": (with_records.replace("usage=82 access=01", "usage=820000 access=01", 1), "is missing or malformed"),
            "a record with six components": (with_records.replace("type=B1,F0 data=" + bytes(range(1, 33)).hex().upper() + ",00",
                                                                 "type=A0,A1,A2,A3,A4,A5 data=01,01,01,01,01,01", 1), "is missing or malformed"),
            "an ECC key on no curve the card knows": (with_records.replace(",00 usage=18", ",0A usage=18", 1), "('6A 80'"),
            "keyAccess on an SCP80 key": (with_records.replace(key_1, key_1 + " access=01", 1), "is no keyAccess the card keeps"),
            "keyAccess '05' on an SCP03 key": (with_records.replace("data=" + "33" * 16 + " access=02", "data=" + "33" * 16 + " access=05", 1), "is no keyAccess the card keeps"),
            "keyAccess of two octets on an SCP03 key": (with_records.replace("data=" + "33" * 16 + " access=02", "data=" + "33" * 16 + " access=0202", 1), "is no keyAccess the card keeps"),
        }.items():
            text, reason = text
            check(f"changed script ({what}) differs", text not in (reference, with_domain, with_records))
            result = build(text, "bad.prov")
            check(f"refused: {what}", result.returncode != 0, result.stderr.strip())
            check(f"refused with a message: {what}", "bad.prov" in result.stderr, result.stderr.strip())
            check(f"refused by the check it names: {what}", reason in result.stderr, result.stderr.strip())

        # A profile with Tuak: a key of 256 bits, a RES of 64 bits and two applications of the permutation;
        # then one of 128 bits with the defaults. The tokens come from the second implementation.
        t_k = bytes(range(0x40, 0x60))
        t_topc = bytes(range(0xA0, 0xC0))
        tuak_line = f"aka  in=3F00/7FD0 algorithm=2 options=01 key={t_k.hex().upper()} opc={t_topc.hex().upper()} keccak=02"
        with_tuak = reference.replace(usim_line, tuak_line, 1)
        done = build(with_tuak, "tuak.prov")
        check("an image with Tuak is built", done.returncode == 0, done.stderr)

        def tuak_lines(k: bytes, res_bits: int, iterations: int) -> tuple[list[str], list[str]]:
            def token(seq: int, ind: int) -> tuple[bytes, dict[str, bytes]]:
                sqn = ((seq << 5) | ind).to_bytes(6, "big")
                amf = bytes.fromhex("8000")
                v = tuak_reference.tuak(k, t_topc, RAND, sqn, amf, 64, res_bits, 128, 128, iterations)
                return bytes(a ^ b for a, b in zip(sqn, v["f5"])) + amf + v["f1"], v

            autn_1, v = token(1, 0)
            autn_2, _ = token(7, 3)
            highest = ((7 << 5) | 3).to_bytes(6, "big")
            mac_s = tuak_reference.tuak(k, t_topc, RAND, highest, bytes(2), 64, res_bits, 128, 128, iterations)["f1*"]
            auts = bytes(a ^ b for a, b in zip(highest, v["f5*"])) + mac_s
            length = 1 + 1 + res_bits // 8 + 17 + 17
            lines = [
                "on",
                "00A4040C0C" + USIM,
                "0088008122" + "10" + RAND.hex() + "10" + autn_1.hex(),      # fresh
                f"00C00000{length:02X}",
                "0088008122" + "10" + RAND.hex() + "10" + autn_2.hex(),      # fresh, under another index
                f"00C00000{length:02X}",
                "0088008122" + "10" + RAND.hex() + "10" + autn_1.hex(),      # old now; AUTS names the highest
                "00C0000010",
                "0088008122" + "10" + RAND.hex() + "10" + autn_1[:15].hex() + "00",  # a wrong MAC
                "off",
            ]
            success = (f"DB{res_bits // 8:02X}" + v["f2"].hex() + "10" + v["f3"].hex() + "10" + v["f4"].hex()).upper() + "9000"
            return lines, ["9000", f"61{length:02X}", success, f"61{length:02X}", success, "6110", ("DC0E" + auts.hex()).upper() + "9000", "9862"]

        lines, expected = tuak_lines(t_k, 64, 2)
        run = subprocess.run([host, "--image", str(work / "tuak.prov.img"), "--stdin"], input="\n".join(lines) + "\n",
                             capture_output=True, text=True, timeout=30)
        answers = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
        check("the card with Tuak (key of 256 bits, two applications) answers as the second implementation says", answers == expected,
              f"\n   got      {answers}\n   expected {expected}")
        short_line = f"aka  in=3F00/7FD0 algorithm=2 options=00 key={t_k[:16].hex().upper()} opc={t_topc.hex().upper()}"
        done = build(reference.replace(usim_line, short_line, 1), "tuak128.prov")
        check("an image with Tuak and a key of 128 bits is built", done.returncode == 0, done.stderr)
        lines, expected = tuak_lines(t_k[:16], 32, 1)
        run = subprocess.run([host, "--image", str(work / "tuak128.prov.img"), "--stdin"], input="\n".join(lines) + "\n",
                             capture_output=True, text=True, timeout=30)
        answers = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
        check("the card with Tuak (key of 128 bits, RES of 32) answers as the second implementation says", answers == expected,
              f"\n   got      {answers}\n   expected {expected}")
        for what, text in {
            "Tuak with a key of 24 bytes": with_tuak.replace(f"key={t_k.hex().upper()}", f"key={t_k[:24].hex().upper()}", 1),
            "Tuak without a TOPc": with_tuak.replace(f" opc={t_topc.hex().upper()}", "", 1),
            "a TOPc of 16 bytes": with_tuak.replace(f"opc={t_topc.hex().upper()}", f"opc={t_topc[:16].hex().upper()}", 1),
            "MACs of 128 bits": with_tuak.replace("options=01", "options=09", 1),
            "MACs of 256 bits": with_tuak.replace("options=01", "options=11", 1),
            "a MAC size the table does not have": with_tuak.replace("options=01", "options=19", 1),
            "CK and IK of 256 bits": with_tuak.replace("options=01", "options=41", 1),
            "a RES of 256 bits": with_tuak.replace("options=01", "options=03", 1),
            "a RES size the table does not have": with_tuak.replace("options=01", "options=04", 1),
            "the RFU bit of algorithmOptions": with_tuak.replace("options=01", "options=81", 1),
            "no application of the permutation": with_tuak.replace("keccak=02", "keccak=00", 1),
            "a number of applications of two bytes": with_tuak.replace("keccak=02", "keccak=0002", 1),
            "Tuak with an RFU bit in sqnOptions": with_tuak.replace(tuak_line, tuak_line + " sqn_options=12", 1),
            "Tuak with a sequence number of more than 43 bits": with_tuak.replace(tuak_line, tuak_line + " sqn_init=" + "00" * 186 + "080000000000", 1),
            "Tuak with rotation constants": with_tuak.replace(tuak_line, tuak_line + " r=4000204060", 1),
            "Milenage with a number of applications": with_milenage.replace(milenage_line, milenage_line + " keccak=01", 1),
            "an algorithm the format does not name": with_tuak.replace("algorithm=2", "algorithm=4", 1),
        }.items():
            check(f"changed script ({what}) differs", text not in (reference, with_tuak, with_milenage))
            result = build(text, "bad.prov")
            check(f"refused: {what}", result.returncode != 0, result.stderr.strip())
            check(f"refused with a message: {what}", "bad.prov" in result.stderr, result.stderr.strip())
        # The reason has to be the right one: a key of 24 bytes is refused for its length, not for the options.
        result = build(with_tuak.replace(f"key={t_k.hex().upper()}", f"key={t_k[:24].hex().upper()}", 1), "bad.prov")
        check("a Tuak key of 24 bytes is refused for its length", result.returncode != 0 and "128 or 256 bits" in result.stderr, result.stderr.strip())
        for what, text in {
            "RES of 128 bits": with_tuak.replace("options=01", "options=02", 1),
            "255 applications": with_tuak.replace("keccak=02", "keccak=FF", 1),
            "its own rules for sequence numbers": with_tuak.replace(tuak_line, tuak_line + " sqn_options=0D delta=000000000100 age=000000000200", 1),
        }.items():
            check(f"taken: Tuak with {what}", build(text, "good.prov").returncode == 0)

        # Parameters mapped from another application: the ISIM from a USIM with Milenage, with the array shared
        # (mappingOptions 06) and with an array of its own that starts at the source's start values (02).
        isim_line = "aka  in=3F00/7FB0 algorithm=3 options=01 key=A0A1A2A3A4A5A6A7A8A9AAABACADAEAF"
        check("the reference script has the ISIM's line", isim_line in reference)
        start = "".join(f"{100:012X}" for _ in range(32))

        def mapped(options: str, more: str = "", source_more: str = "") -> str:
            return reference.replace(usim_line, milenage_line + source_more, 1).replace(
                isim_line, f"aka  in=3F00/7FB0 map=3F00/7FD0 options={options}{more}", 1)

        def m_token(seq: int, ind: int) -> tuple[bytes, dict[str, bytes]]:
            sqn = ((seq << 5) | ind).to_bytes(6, "big")
            amf = bytes.fromhex("8000")
            v = milenage_reference.milenage(m_k, m_opc, RAND, sqn, amf)
            return bytes(a ^ b for a, b in zip(sqn, v["f5"])) + amf + v["f1"], v

        def m_auts(seq: int, ind: int, v: dict[str, bytes]) -> str:
            highest = ((seq << 5) | ind).to_bytes(6, "big")
            mac_s = milenage_reference.milenage(m_k, m_opc, RAND, highest, bytes(2))["f1*"]
            return ("DC0E" + bytes(a ^ b for a, b in zip(highest, v["f5*"])).hex() + mac_s.hex()).upper() + "9000"

        def auth(autn: bytes) -> str:
            return "0088008122" + "10" + RAND.hex() + "10" + autn.hex()

        done = build(mapped("06"), "mapped06.prov")
        check("an image with the ISIM mapped from the USIM (array shared) is built", done.returncode == 0, done.stderr)
        check("the report names the mapped application", "1 applications with authentication parameters mapped" in done.stderr, done.stderr)
        autn_5, v = m_token(5, 0)
        autn_6, _ = m_token(6, 0)
        success = ("DB08" + v["f2"].hex() + "10" + v["f3"].hex() + "10" + v["f4"].hex()).upper() + "9000"
        lines = ["on", "00A4040C0C" + USIM, auth(autn_5), "00C000002C",          # the source accepts 5
                 "00A4040C0C" + ISIM, auth(autn_5), "00C0000010",                # for the mapped application it is old
                 auth(autn_6), "00C000002C",                                     # 6 is fresh there, with the USIM's key
                 "00A4040C0C" + USIM, auth(autn_6), "00C0000010", "off"]         # and old for the source afterwards
        run = subprocess.run([host, "--image", str(work / "mapped06.prov.img"), "--stdin"], input="\n".join(lines) + "\n",
                             capture_output=True, text=True, timeout=30)
        answers = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
        expected = ["9000", "612C", success, "9000", "6110", m_auts(5, 0, v), "612C", success, "9000", "6110", m_auts(6, 0, v)]
        check("a mapped application shares the source's array with mappingOptions 06", answers == expected,
              f"\n   got      {answers}\n   expected {expected}")

        done = build(mapped("02", source_more=" sqn_init=" + start), "mapped02.prov")
        check("an image with the ISIM mapped from the USIM (start values shared) is built", done.returncode == 0, done.stderr)
        autn_100, v = m_token(100, 0)
        autn_150, _ = m_token(150, 0)
        lines = ["on", "00A4040C0C" + ISIM, auth(autn_100), "00C0000010",        # the source's start value is the mapped application's
                 auth(autn_150), "00C000002C",
                 "00A4040C0C" + USIM, auth(autn_150), "00C000002C", "off"]       # the source has its own array
        run = subprocess.run([host, "--image", str(work / "mapped02.prov.img"), "--stdin"], input="\n".join(lines) + "\n",
                             capture_output=True, text=True, timeout=30)
        answers = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
        expected = ["9000", "6110", m_auts(100, 31, v), "612C", success, "9000", "612C", success]
        check("a mapped application starts at the source's start values with mappingOptions 02", answers == expected,
              f"\n   got      {answers}\n   expected {expected}")
        for what, text in {
            "rules of its own with nothing shared": mapped("00", " sqn_options=0E delta=000000000010 age=000000000020 sqn_init=" + start),
            "start values of its own with the rules shared": mapped("04", " sqn_init=" + start),
            "a source with the test algorithm": reference.replace(isim_line, "aka  in=3F00/7FB0 map=3F00/7FD0 options=06", 1),
        }.items():
            check(f"taken: a mapping with {what}", build(text, "good.prov").returncode == 0)
        for what, text in {
            "a mapping with an RFU bit": mapped("07"),
            "a mapping with a high RFU bit": mapped("86"),
            "a mapping from the application itself": mapped("06").replace("in=3F00/7FB0 map=3F00/7FD0", "in=3F00/7FB0 map=3F00/7FB0", 1),
            "a mapping from a directory that is no application": mapped("06").replace("map=3F00/7FD0", "map=3F00/7FD0/5F3B", 1),
            "a mapping from the MF": mapped("06").replace("map=3F00/7FD0", "map=3F00", 1),
            "a mapping from a path that is not there": mapped("06").replace("map=3F00/7FD0", "map=3F00/7FEE", 1),
            "a mapping before its source has parameters": reference.replace(usim_line, "aka  in=3F00/7FD0 map=3F00/7FB0 options=06", 1),
            "a mapping without mappingOptions": mapped("06").replace(" options=06", "", 1),
            "a mapping with a key": mapped("06", " key=" + m_k.hex().upper()),
            "a mapping with an algorithm": mapped("06", " algorithm=1"),
            "rules beside mappingOptions that share them": mapped("04", " delta=000000000010"),
            "sqnOptions beside mappingOptions that share them": mapped("06", " sqn_options=02"),
            "an age limit beside mappingOptions that share it": mapped("02", " age=000000000010"),
            "start values beside mappingOptions that share them": mapped("02", " sqn_init=" + start),
            "start values beside a shared array": mapped("06", " sqn_init=" + start),
            "rules of its own with an RFU bit": mapped("00", " sqn_options=12"),
            "start values of its own beyond 43 bits": mapped("00", " sqn_init=" + "08" + "00" * 191),
        }.items():
            check(f"changed script ({what}) differs", text not in (reference, with_tuak, with_milenage))
            result = build(text, "bad.prov")
            check(f"refused: {what}", result.returncode != 0, result.stderr.strip())
            check(f"refused with a message: {what}", "bad.prov" in result.stderr, result.stderr.strip())

        # The reason has to be the right one: a source that is no application is refused as that.
        for what, path in (("a directory", "3F00/7FD0/5F3B"), ("the MF", "3F00"), ("a path that is not there", "3F00/7FEE")):
            result = build(mapped("06").replace("map=3F00/7FD0", f"map={path}", 1), "bad.prov")
            check(f"a mapping from {what} is refused for its source", result.returncode != 0 and "no application is there" in result.stderr, result.stderr.strip())

        # Random numbers: every image has a seed, and the workstation card adds the operating system's noise to it.
        seed_line = next(line for line in reference.splitlines() if line.startswith("seed "))
        for what, text in {
            "a script without a seed": reference.replace(seed_line + "\n", "", 1),
            "a seed of 31 bytes": reference.replace(seed_line, seed_line[:-2], 1),
            "a seed of 33 bytes": reference.replace(seed_line, seed_line + "00", 1),
            "a second seed": reference.replace(seed_line, seed_line + "\n" + seed_line, 1),
            "a seed of 32 equal bytes": reference.replace(seed_line, "seed value=" + "A5" * 32, 1),
            "a seed with another field": reference.replace(seed_line, seed_line + " owner=3F00", 1),
        }.items():
            check(f"changed script ({what}) differs", text != reference)
            result = build(text, "bad.prov")
            check(f"refused: {what}", result.returncode != 0, result.stderr.strip())
            check(f"refused with a message: {what}", "bad.prov" in result.stderr and ("seed" in result.stderr or "field" in result.stderr), result.stderr.strip())
            # On a flash file the seed goes to the platform, not to the profile: the same refusals there.
            if what in ("a script without a seed", "a second seed"):
                (work / "bad-seed.flash").unlink(missing_ok=True)
                on_flash = subprocess.run([mkimage, "--flash", "256:256:320", str(work / "bad.prov"), str(work / "bad-seed.flash")],
                                          capture_output=True, text=True, timeout=30)
                check(f"refused on a flash file: {what}", on_flash.returncode != 0 and "seed" in on_flash.stderr, on_flash.stderr.strip())
        challenges = ["on"] + ["0084000008"] * 100 + ["0084000000", "0084000001", "0084010008", "00840000", "off"]
        runs = []
        for _ in range(2):
            run = subprocess.run([host, "--image", str(image), "--stdin"], input="\n".join(challenges) + "\n", capture_output=True, text=True, timeout=30)
            runs.append([line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()])
        first = runs[0]
        check("100 challenges of 8 bytes are given", len(first) == 104 and all(len(a) == 20 and a.endswith("9000") for a in first[:100]), str(first[:3]))
        check("no challenge is given twice (TS 102 230-2 clause 6.9.1.18.4)", len(set(first[:100])) == 100)
        check("Le '00' asks for 256 bytes and '01' for one", len(first) == 104 and len(first[100]) == 2 * 256 + 4 and len(first[101]) == 6, str(first[100:])[:80])
        check("P1 other than '00' and a missing Le are refused", first[102:] == ["6A86", "6700"], str(first[102:]))
        check("a second run of the same image gives other challenges", not set(first[:100]) & set(runs[1][:100]))
        # With the noise read from a file the card's bytes are known: the seed and the noise of the second sequence
        # of tests/data/hmac_drbg_custom.inc, whose requests are 8, 256 and 3 bytes.
        import re
        sequence = re.findall(r'\{ "([0-9a-f]{64})", "([0-9a-f]*)", "([0-9a-f]{64})", \d+, \{ ([0-9, ]+) \}, \{\n((?:\s+"[0-9a-f]+",?\n?)+)',
                              (data / "hmac_drbg_custom.inc").read_text(encoding="utf-8"))[1]
        outputs = re.findall(r'"([0-9a-f]+)"', sequence[4])
        known = build(reference.replace(seed_line, "seed value=" + sequence[0].upper(), 1), "known.prov")
        check("an image with the second sequence's seed is built", known.returncode == 0, known.stderr)
        (work / "noise.bin").write_bytes(bytes.fromhex(sequence[1]))
        run = subprocess.run([host, "--image", str(work / "known.prov.img"), "--noise", str(work / "noise.bin"), "--stdin"],
                             input="on\n0084000008\n0084000000\n0084000003\noff\n", capture_output=True, text=True, timeout=30)
        answers = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
        check("with a known seed and known noise the challenges are the second implementation's",
              answers == [(o + "9000").upper() for o in outputs[:3]], f"\n   got      {answers}\n   expected {outputs[:3]}")
        # A source that cannot give what it is asked for stops the random numbers: nothing is made from less.
        for what, content in (("an empty source", b""), ("a source of 31 bytes", bytes(31))):
            (work / "short.bin").write_bytes(content)
            run = subprocess.run([host, "--image", str(image), "--noise", str(work / "short.bin"), "--stdin"],
                                 input="on\n0084000008\noff\n", capture_output=True, text=True, timeout=30)
            answers = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
            check(f"{what} gives no random numbers", answers == ["6F00"], str(answers))
        run = subprocess.run([host, "--image", str(image), "--noise", str(work / "none.bin"), "--stdin"],
                             input="on\n0084000008\noff\n", capture_output=True, text=True, timeout=30)
        check("a source that is not there gives no random numbers",
              [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()] == ["6F00"])

        # The concealed identity (TS 31.102 v19.5 clause 7.5). A USIM that computes it, with the home network keys of
        # TS 33.501 v19.7 Annex C.4 in EF.SUCI_Calc_Info_USIM. What the card conceals is read back with the home
        # network's private key by the second implementation, which is built on another library.
        sets = ecies_reference.annex_sets(str(data / "ecies_ts33501.inc"))
        home = {1: next(x for x in sets if x["profile"] == 1), 2: next(x for x in sets if x["profile"] == 2)}
        home_public = {1: home[1]["hn_public"], 2: home[2]["hn_public_other"]}
        check("the annex gives profile B's key in the form that is not compressed", len(home_public[2]) == 65 and home_public[2][0] == 4)

        def with_identity(info: bytes, routing: str = "F0FFFFFF", ad: str = "00000002") -> str:
            lines = [
                "ef   6F38 in=3F00/7FD0 type=tr size=18 sfi=none arr=6F06:01 lcs=05 special=00 shareable=1 data=000000042000000000000000000000180000",
                f"ef   6FAD in=3F00/7FD0 type=tr size=4 sfi=none arr=6F06:01 lcs=05 special=00 shareable=1 data={ad}",
                "df   5FC0 in=3F00/7FD0 arr=6F06:01 lcs=05 pins=81010A0B shareable=1",
                f"ef   4F0A in=3F00/7FD0/5FC0 type=tr size=4 sfi=10 arr=6F06:01 lcs=05 special=00 shareable=1 data={routing}",
                "df   5FD0 in=3F00/7FD0 arr=6F06:01 lcs=05 pins=81010A0B shareable=1",
                f"ef   4F01 in=3F00/7FD0/5FD0 type=tr size={len(info)} sfi=none arr=6F06:01 lcs=05 special=00 shareable=1 data={info.hex().upper()}",
            ]
            marker = "puk  81 in=3F00/7FD0 "
            check("the reference script has the line the identity files go in front of", reference.count(marker) == 1)
            return reference.replace(marker, "\n".join(lines) + "\n" + marker, 1)

        def info_for(scheme: int, key_id: int) -> bytes:
            key = home_public[scheme]
            entry = bytes([0x80, 0x01, key_id, 0x81, len(key)]) + key
            return bytes([0xA0, 0x02, scheme, 0x01, 0xA1, len(entry)]) + entry

        def card_lines(image_path: pathlib.Path, lines: list[str], noise: pathlib.Path | None = None) -> list[str]:
            command = [host, "--image", str(image_path)] + (["--noise", str(noise)] if noise else []) + ["--stdin"]
            done = subprocess.run(command, input="\n".join(["on"] + lines + ["off"]) + "\n", capture_output=True, text=True, timeout=60)
            return [line.strip().replace(" ", "").upper() for line in done.stdout.splitlines() if line.strip()]

        select_usim = "00A4040C0C" + USIM
        msin = bytes.fromhex("1032547698")  # the IMSI of the reference script is 001 01 0123456789
        seen_keys: set[bytes] = set()
        for scheme, key_id in ((1, 0x1B), (2, 0xC7)):
            name = "profile A" if scheme == 1 else "profile B"
            built = build(with_identity(info_for(scheme, key_id)), f"identity{scheme}.prov")
            check(f"an image whose USIM conceals with {name} is built", built.returncode == 0, built.stderr)
            length = 2 + 8 + (32 if scheme == 1 else 33) + 5 + 8
            for attempt in range(2):
                answers = card_lines(work / f"identity{scheme}.prov.img", [select_usim, "8078000100"] + [f"80780001{length:02X}"] * 20 + ["8078000200", "8078010100"])
                check(f"{name}: the card names the length of the data object", answers[1:2] == [f"6C{length:02X}"], str(answers[:2]))
                check(f"{name}: the NSWO context without service 142 and a P1 that is none are refused", answers[22:] == ["6985", "6A86"], str(answers[22:]))
                given = answers[2:22]
                check(f"{name}: 20 identities are given", len(given) == 20 and all(len(a) == 2 * length + 4 and a.endswith("9000") for a in given), str(given[:1]))
                for answer in given:
                    suci = bytes.fromhex(answer[:-4])
                    head = bytes([0xA1, length - 2, 0x01, 0x00, 0xF1, 0x10, 0xF0, 0xFF, scheme, key_id])
                    check(f"{name}: the identity starts with its type, network, Routing Indicator, scheme and key identifier", suci[:10] == head, suci[:10].hex())
                    read_back = ecies_reference.deconceal(scheme, home[scheme]["hn_private"], suci[10:])
                    check(f"{name}: the home network reads the MSIN back", read_back == msin, str(read_back))
                    public = suci[10:10 + (32 if scheme == 1 else 33)]
                    check(f"{name}: no ephemeral public key comes twice, in a card session or in the next", public not in seen_keys)
                    seen_keys.add(public)
            # With the noise read from a file the first identity of a card session is known to the second implementation.
            noise = bytes(range(0x40, 0x60))
            (work / "identity-noise.bin").write_bytes(noise)
            answers = card_lines(work / f"identity{scheme}.prov.img", [select_usim, f"80780001{length:02X}"], work / "identity-noise.bin")
            expected = suci_reference.first_suci(scheme, home_public[scheme], key_id, bytes.fromhex("F0FF"), noise).hex().upper() + "9000"
            check(f"{name}: with known noise the first identity is the second implementation's", answers[1:] == [expected], f"\n   got      {answers[1:]}\n   expected {expected}")
        # The null scheme, as the GSMA test profile configures it, and with an MNC of three digits and another Routing Indicator.
        built = build(with_identity(bytes.fromhex("A0020000")), "identity0.prov")
        check("an image whose USIM uses the null scheme is built", built.returncode == 0, built.stderr)
        answers = card_lines(work / "identity0.prov.img", [select_usim, "8078000100", "807800010F"])
        check("the null scheme gives the identifier as it is", answers[1:] == ["6C0F", "A10D0100F110F0FF000010325476989000"], str(answers))
        built = build(with_identity(bytes.fromhex("A0020000"), routing="2143FFFF", ad="00000003"), "identity3.prov")
        answers = card_lines(work / "identity3.prov.img", [select_usim, "807800010F"])
        check("an MNC of three digits and a Routing Indicator of four", built.returncode == 0 and answers[1:] == ["A10D010001102143000021436587F99000"], str(answers))
        # A USIM whose files do not say how: an error, and nothing of the identifier.
        built = build(with_identity(bytes.fromhex("A0020201A1050001020304")), "identity-bad.prov")
        answers = card_lines(work / "identity-bad.prov.img", [select_usim, "8078000100"])
        check("a key list that is none gives no identity", built.returncode == 0 and answers[1:] == ["6A88"], str(answers))
        # The reference image has no service table at all: the command is not to be executed there.
        answers = card_lines(image, [select_usim, "8078000100", "8078000100"])
        check("without service 124 the conditions are not satisfied", answers[1:] == ["6985", "6985"], str(answers))

        # An image that is no image, and one cut short, are refused before the card starts.
        (work / "junk.img").write_bytes(b"\x00" * 64)
        junk = subprocess.run([host, "--image", str(work / "junk.img"), "--stdin"], input="", capture_output=True, text=True, timeout=30)
        check("an image of zeros is refused", junk.returncode != 0)
        (work / "cut.img").write_bytes(image.read_bytes()[:20])
        cut = subprocess.run([host, "--image", str(work / "cut.img"), "--stdin"], input="", capture_output=True, text=True, timeout=30)
        check("a cut image is refused", cut.returncode != 0)
        missing = subprocess.run([host, "--image", str(work / "none.img"), "--stdin"], input="", capture_output=True, text=True, timeout=30)
        check("a missing image is refused", missing.returncode != 0)
        usage = subprocess.run([host, "--stdin"], input="", capture_output=True, text=True, timeout=30)
        check("no image at all is a usage error", usage.returncode == 2)

    for line in failures:
        print("FAILED", line)
    print(f"image: {len(failures)} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
