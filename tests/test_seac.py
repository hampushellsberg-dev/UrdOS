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

"""UrdOS tests: Secure Element Access Control through the image tools and the workstation card.

An image is made by urdos-mkimage from tests/data/reference.prov with a domain, the profile's ARA-M
instance (the OS ARA-M reads the ARF always), a rule of its own (`ararule`) and the Access Rule
Files of tools/seac_arf.py (GPD_SPE_013 v1.1.0.10 Annex C's four examples, read from the library,
and the tool's Table 7-4 set), its EF DIR in place of the image's. urdos-host --t1 then plays an
ACE: SELECT, GET DATA [Config] (or none: an ACE of v1.0, clause 4.4.1.2), GET DATA [All] and its
[Next]s, and the rules it is given are held to what this file predicts from the same files: a
reader of the ARF (chapter 7) and an encoder of the REF-AR-DO (Tables 6-3 to 6-9) of its own, which
share no code with the card's (core/src/ara_arf.c, core/src/ara_do.c) nor with the tool's writer.

Usage: test_seac.py <urdos-mkimage> <urdos-host> <directory of tests/data> <scratch folder>
"""
from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ARA_M = "A00000015141434C00"
OWN_RULE = "E211E10A4F06A00000015109C100E303D00100"  # the ARA-M's own: AID 'A0 00 00 01 51 09' to all, APDU NEVER

failures = 0
checks = 0


def check(cond: bool, what: str, detail: str = "") -> None:
    global failures, checks
    checks += 1
    if not cond:
        failures += 1
        print(f"FAILED {what}" + (f"\n  {detail[:2000]}" if detail else ""))


# ---- a reader of DER as X.690 clause 8.1 writes it ----

def tlvs(data: bytes) -> list[tuple[int, bytes]]:
    out = []
    i = 0
    while i < len(data):
        if data[i] == 0xFF:
            # Clause 7.1.1: what is left of a file after its last element is 'FF' padding.
            if any(b != 0xFF for b in data[i:]):
                raise ValueError("padding that is not 'FF'")
            break
        tag = data[i]
        i += 1
        n = data[i]
        i += 1
        if n & 0x80:
            k = n & 0x7F
            n = int.from_bytes(data[i:i + k], "big")
            i += k
        if i + n > len(data):
            raise ValueError("a length past the end")
        out.append((tag, data[i:i + n]))
        i += n
    return out


def path_of(value: bytes) -> str:
    """A Path's contents (or the Path, '30', whole, as the ODF's '[7]' holds it): its OCTET STRING of file identifiers."""
    inner = tlvs(value)
    if len(inner) == 1 and inner[0][0] == 0x30:
        inner = tlvs(inner[0][1])
    (tag, fids), = [t for t in inner if t[0] == 0x04]
    return fids.hex().upper()


# ---- the rules an ARF gives, chapter 7 ----

def accf_rules(target: tuple[str, bytes], accf: bytes | None, id_len: int) -> list[tuple]:
    """(target, DeviceAppID, APDU, NFC) for each Condition; APDU 'never', 'always' or a list of filters (Table 7-4)."""
    if accf is None or not accf.strip(b"\xFF"):
        return [(target, b"", "never", "never")]  # clause 7.1.6: an empty ACCF denies every device application
    out = []
    for tag, cond in tlvs(accf):
        assert tag == 0x30
        dev = b""
        apdu = nfc = None
        for t, v in tlvs(cond):
            if t == 0x04:
                assert len(v) == id_len
                dev = v
            elif t == 0xA0:
                for rt, rv in tlvs(v):
                    (ct, cv), = tlvs(rv)
                    if rt == 0xA0 and ct == 0x80:
                        apdu = "always" if cv[0] else "never"
                    elif rt == 0xA0 and ct == 0xA1:
                        apdu = [fv for _, fv in tlvs(cv)]
                    elif rt == 0xA1 and ct == 0x80:
                        nfc = "always" if cv[0] else "never"
        if apdu is None and nfc is None:
            apdu = nfc = "always"
        if apdu is None:
            apdu = "never"  # Table 7-4: NFC alone, APDU NEVER for v1.1 or newer
        if nfc is None:
            nfc = "never" if apdu == "never" else "always"
        out.append((target, dev, apdu, nfc))
    return out


def arf_rules(files: dict[str, bytes], v12: bool) -> list[tuple]:
    """Every rule of the ARF in the order of the ODF (DODF(1) first, page 76), DODF(2)'s for an ACE of v1.2 only."""
    def get(fid: str) -> bytes | None:
        return files.get("3F00/7F50/" + fid)

    out = []
    for tag, value in tlvs(get("5031")):
        if tag != 0xA7:
            continue
        for ot, entry in tlvs(get(path_of(value))):
            if ot != 0xA1:
                continue
            _, _, (_, oid_do) = tlvs(entry)
            (_, seq), = tlvs(oid_do)
            (_, oid), (_, acmf_path) = tlvs(seq)
            version = oid[-1]
            if version == 2 and not v12:
                continue
            (_, acmf), = tlvs(get(path_of(acmf_path)))
            (_, refresh), (_, acrf_path) = tlvs(acmf)
            for rt, rule in tlvs(get(path_of(acrf_path))):
                (tt, tv), (_, accf_path) = tlvs(rule)
                target = ("aid", tlvs(tv)[0][1]) if tt == 0xA0 else {0x81: ("default", b""), 0x82: ("others", b"")}[tt]
                out += accf_rules(target, get(path_of(accf_path)), 20 if version == 1 else 32)
    return out


# ---- the REF-AR-DO, Tables 6-3 to 6-9 ----

def do(tag: int, value: bytes) -> bytes:
    n = len(value)
    return bytes([tag]) + (bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF])) + value


def ref_ar_do(rule: tuple) -> bytes:
    (kind, aid), dev, apdu, nfc = rule
    target = do(0x4F, aid) if kind == "aid" else do(0xC0, b"") if kind == "default" else do(0x4F, b"")
    apdu_do = do(0xD0, b"".join(apdu)) if isinstance(apdu, list) else do(0xD0, bytes([apdu == "always"]))
    return do(0xE2, do(0xE1, target + do(0xC1, dev)) + do(0xE3, apdu_do + do(0xD1, bytes([nfc == "always"]))))


# ---- the card ----

def image(mkimage: str, data: pathlib.Path, scratch: pathlib.Path, name: str, lines: list[str]) -> pathlib.Path | None:
    reference = (data / "reference.prov").read_text(encoding="ascii").splitlines()
    own_dir = any(line.startswith("ef   2F00 ") for line in lines)
    out = []
    for line in reference:
        if line.startswith("ef   2F00 ") and own_dir:
            continue
        if line.startswith("seed "):
            out += ["sd   index=0 aid=A000000151000000 privileges=82DC00 lcs=0F", f"ara  kind=m aid={ARA_M} sd=0",
                    f"ararule aid={ARA_M} rule={OWN_RULE}", *lines]
        out.append(line)
    script = scratch / f"seac_{name}.prov"
    script.write_text("\n".join(out) + "\n", encoding="ascii")
    made = scratch / f"seac_{name}.img"
    run = subprocess.run([mkimage, str(script), str(made)], capture_output=True, text=True, timeout=120)
    check(run.returncode == 0, f"{name}: urdos-mkimage takes the ARF and the ara lines", run.stderr)
    return made if run.returncode == 0 else None


def all_rules(host: str, made: pathlib.Path, config: bool) -> tuple[str, bytes]:
    """The ACE's session under T = 1: the status of GET DATA [All] and the value of 'FF 40' joined over its [Next]s."""
    lines = ["on", "00A4040009" + ARA_M]
    if config:
        lines.append("80CADF2107E405E603010200")
    lines += ["80CAFF4000"] + ["80CAFF6000"] * 12 + ["off"]
    run = subprocess.run([host, "--image", str(made), "--t1", "--stdin"], input="\n".join(lines) + "\n", capture_output=True, text=True,
                         timeout=120)
    got = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
    first = 2 if config else 1
    if run.returncode != 0 or len(got) <= first:
        return "none", run.stdout + run.stderr
    answer = got[first]
    if not answer.endswith("9000"):
        return answer[-4:], b""
    whole = bytes.fromhex(answer[:-4])
    for more in got[first + 1:]:
        if not more.endswith("9000"):
            break
        whole += bytes.fromhex(more[:-4])
    assert whole[:2] == b"\xFF\x40"
    n = whole[2]
    head = 3
    if n == 0x81:
        n, head = whole[3], 4
    elif n == 0x82:
        n, head = int.from_bytes(whole[3:5], "big"), 5
    check(len(whole) == head + n, "the length of 'FF 40' and the octets the [Next]s gave", whole.hex())
    return "9000", whole[head:]


def files_read(host: str, made: pathlib.Path, files: dict[str, bytes]) -> dict[str, str]:
    """A device that does not use the ARA (clause 2.3): each file below DF '7F50' by its path from the MF, READ BINARY."""
    names = [w for w in files if w != "3F00/2F00"]
    lines = ["on"]
    for where in names:
        size = len(files[where]) or 2
        lines += ["00A4080C04" + where[5:].replace("/", ""), f"00B00000{size:02X}"]
    lines.append("off")
    run = subprocess.run([host, "--image", str(made), "--t1", "--stdin"], input="\n".join(lines) + "\n", capture_output=True, text=True,
                         timeout=120)
    got = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
    return {where: (got[2 * i + 1] if 2 * i + 1 < len(got) else "none") for i, where in enumerate(names)}


def main(argv: list[str]) -> int:
    if len(argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    mkimage, host, data, scratch = argv[1], argv[2], pathlib.Path(argv[3]), pathlib.Path(argv[4])
    scratch.mkdir(parents=True, exist_ok=True)
    spec = importlib.util.spec_from_file_location("seac_arf", HERE.parent / "tools" / "seac_arf.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    # The files as the tool writes them from the annex's descriptions; the annex itself is held by 'seac arf vectors'.
    sets = dict(tool.examples())
    sets["T.74"] = tool.defaults()
    for name, files in sets.items():
        made = image(mkimage, data, scratch, name.replace(".", ""), tool.script_lines(files))
        if made is None:
            continue
        # The files as a device without an ARA reads them: the octets the tool wrote, an empty ACCF its 'FF' padding.
        read = files_read(host, made, files)
        for where, octets in files.items():
            if where != "3F00/2F00":
                want_hex = (octets or b"\xFF\xFF").hex().upper() + "9000"
                check(read.get(where) == want_hex, f"{name}: {where} read by SELECT and READ BINARY", f"{read.get(where)} for {want_hex}")
        for config in (True, False):
            sw, got = all_rules(host, made, config)
            want = bytes.fromhex(OWN_RULE) + b"".join(ref_ar_do(r) for r in arf_rules(files, v12=config)
                                                       if config or len(r[1]) != 32)
            check(sw == "9000" and got == want, f"{name}, an ACE of {'v1.2.0' if config else 'v1.0'}: GET DATA [All]",
                  f"status {sw}\n  got:  {got.hex().upper() if isinstance(got, bytes) else got}\n  want: {want.hex().upper()}")
    # Clause 7.1.2 Step 1: the PKCS#15 directory an ADF found by its AID, EF DIR without a record for it.
    made = image(mkimage, data, scratch, "adf", tool.script_lines(sets["C.3"], adf=True))
    if made is not None:
        for config in (True, False):
            sw, got = all_rules(host, made, config)
            want = bytes.fromhex(OWN_RULE) + b"".join(ref_ar_do(r) for r in arf_rules(sets["C.3"], v12=config))
            check(sw == "9000" and got == want, f"C.3 in an ADF, an ACE of {'v1.2.0' if config else 'v1.0'}: GET DATA [All]",
                  f"status {sw}\n  got:  {got.hex().upper() if isinstance(got, bytes) else got}\n  want: {want.hex().upper()}")
    # Clause 7.4: an ACRF that does not parse: '69 85' to [All], the ARA-M's own rule not given either.
    files = dict(sets["C.1"])
    files["3F00/7F50/4300"] = b"\x31" + files["3F00/7F50/4300"][1:]
    made = image(mkimage, data, scratch, "broken", tool.script_lines(files))
    if made is not None:
        sw, _ = all_rules(host, made, True)
        check(sw == "6985", "an ACRF that does not parse: GET DATA [All] '69 85'", sw)
    print(f"SEAC through the image: {len(sets)} sets of files and C.3 in an ADF, {checks} checks, {failures} failed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
