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

"""UrdOS (D9 (a)): the SEMS Application's credentials from the image's script.

GP Amendment I v1.2 clause 4.5.1 leaves their provisioning "out of scope of this specification"; urdos-mkimage takes them
as two lines of its script (ports/host/provision.c, op_sems and op_semscert), on an eUICC image with an identity whose
ISD-A the SEMS Application is associated with (clause 4.7.1.1):

  semscert owner=isda which=A0 cert=<CERT.CASD.ECDSA, the '7F21' TLV>
  sems owner=isda ca=.. kid=.. encid=.. enccurve=03 enc=.. autcurve=00 aut=.. casdcurve=00 casd=..

The values are the test credentials of tests/vectors/sems.inc (tools/vectors/sems.py). What is checked, on the workstation
card (urdos-host) over its standard input:

  - the image made, its report naming the SEMS Application; SELECT of its instance AID '9000';
  - the credentials are the ones given: STORE DATA '4F', the root certificate and the Authentication Frame of the
    script of tools/vectors/sems.py (signed with the CA-SEMS and SP keys those credentials verify) each '9000', and the
    script's first secured command, SEMS_SELECT of the ISD-A, answered with Table 6-7's '61' {'43' '40', '44' '9000'};
  - an image without the lines has no SEMS Application (the file system answers the SELECT, '6A86');
  - refusals: no owner=isda, no identity (no --flash), a second sems line, a key of the wrong length, a key off its
    curve, a certificate criterion outside Table 7-36, a certificate that is not one of Table 4-9.

Usage: test_sems_provision.py <urdos-mkimage> <urdos-host> <work directory>
"""
from __future__ import annotations

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
INC = ROOT / "tests" / "vectors" / "sems.inc"
SEMS_AID = "A00000015153454D5300000001"


def vectors() -> dict[str, str]:
    return dict(re.findall(r'#define SEMS_([A-Z0-9_]+) "([0-9A-F]+)"', INC.read_text(encoding="utf-8")))


class Card:
    """urdos-host on a flash file and the standard input; '61 XX' fetched with GET RESPONSE."""

    def __init__(self, host: str, flash: pathlib.Path) -> None:
        self.p = subprocess.Popen([host, "--flash", str(flash), "--stdin"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  text=True)
        self.write("on")

    def write(self, text: str) -> None:
        assert self.p.stdin is not None
        self.p.stdin.write(text + "\n")
        self.p.stdin.flush()

    def send(self, hexapdu: str) -> tuple[bytes, str]:
        assert self.p.stdout is not None
        self.write(hexapdu)
        out = bytes.fromhex(self.p.stdout.readline().strip().replace(" ", ""))
        if len(out) >= 2 and out[-2] == 0x61:
            self.write(f"00C00000{out[-1]:02X}")
            out = bytes.fromhex(self.p.stdout.readline().strip().replace(" ", ""))
        return out[:-2], out[-2:].hex().upper()

    def close(self) -> None:
        assert self.p.stdin is not None
        self.p.stdin.close()
        self.p.wait(timeout=30)


def identity(work: pathlib.Path) -> pathlib.Path:
    """An identity folder as tools/identity_pack.py writes one: the EID of the tests' range, and the ISD-A's key set."""
    folder = work / "identity"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "eid").write_bytes(bytes.fromhex("89049032858200000100000000000147"))
    (folder / "isd_a_keys").write_bytes(bytes((0xC1 + 0x10 * k + j) & 0xFF for k in range(3) for j in range(16)))
    return folder


def make(mkimage: str, work: pathlib.Path, name: str, lines: list[str], ident: pathlib.Path | None) -> subprocess.CompletedProcess:
    base = [line for line in (ROOT / "tests/data/reference.prov").read_text().splitlines() if line.strip() != "end"]
    script = work / f"{name}.prov"
    script.write_text("\n".join(base + lines + ["end"]) + "\n", encoding="ascii")
    image = work / f"{name}.flash"
    image.unlink(missing_ok=True)
    command = [mkimage, "--flash", "256:4096:64", str(script), str(image)] if ident is not None else [mkimage, str(script), str(image)]
    if ident is not None:
        command.append(str(ident))
    return subprocess.run(command, capture_output=True, text=True, timeout=120, cwd=work)


def apdu(cla_ins_p1_p2: str, data: str) -> str:
    return f"{cla_ins_p1_p2}{len(data) // 2:02X}{data}"


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, host = (str(pathlib.Path(a).resolve()) for a in sys.argv[1:3])
    work = pathlib.Path(sys.argv[3]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    v = vectors()
    ident = identity(work)
    cert = f"semscert owner=isda which=A0 cert={v['CASD_CERT']}"
    sems = (f"sems owner=isda ca={v['CA_ID']} kid={v['KEY_ID']} encid={v['ENC_ID']} enccurve=03 enc={v['ENC_D']} autcurve=00 "
            f"aut={v['AUT_Q']} casdcurve=00 casd={v['CASD_D']}")
    failures = 0
    checks = 0

    def check(ok: bool, what: str) -> None:
        nonlocal failures, checks
        checks += 1
        if not ok:
            failures += 1
            print("FAILED", what)

    # The image with both lines, the credentials put after the certificate whatever the lines' order.
    run = make(mkimage, work, "sems", [sems, cert], ident)
    check(run.returncode == 0, f"the image with the SEMS lines: {run.stderr.strip()[-400:]}")
    check("sems: the SEMS Application associated with the ISD-A" in run.stderr, f"the report: {run.stderr.strip()[-300:]}")
    if run.returncode == 0:
        card = Card(host, work / "sems.flash")
        _, sw = card.send(apdu("00A40400", SEMS_AID) + "00")
        check(sw == "9000", f"SELECT of the SEMS Application: {sw}")
        _, sw = card.send(apdu("80E20000", "4F0401020304"))
        check(sw == "9000", f"STORE DATA '4F': {sw}")
        _, sw = card.send(apdu("80A00000", v["CERT_ROOT"]))
        check(sw == "9000", f"the root certificate: {sw}")
        _, sw = card.send(apdu("80A00000", v["K41_FRAME"]))
        check(sw == "9000", f"the Authentication Frame (the credentials verify it): {sw}")
        data, sw = card.send(apdu("80A00000", v["K41_SECURED_1"]))
        check(sw == "9000" and data == bytes.fromhex("6107" "430140" "44029000"),
              f"SEMS_SELECT of the ISD-A: {data.hex()} {sw}, wanted Table 6-7's '61' {{'43' '40', '44' '9000'}}")
        card.close()

    # Without the lines: no SEMS Application.
    run = make(mkimage, work, "plain", [], ident)
    check(run.returncode == 0, f"the image without the SEMS lines: {run.stderr.strip()[-300:]}")
    if run.returncode == 0:
        card = Card(host, work / "plain.flash")
        _, sw = card.send(apdu("00A40400", SEMS_AID) + "00")
        # No application takes the name: the file system's SELECT by DF name, whose P2 '00' TS 102 221 Table 11.2 refuses.
        check(sw == "6A86", f"SELECT of the SEMS Application on an image without it: {sw}")
        card.close()

    off_curve = "04" + "00" * 64
    refusals = [
        ("no owner", [sems.replace(" owner=isda", ""), cert], ident, "owner=isda"),
        ("another owner", [sems.replace("owner=isda", "owner=profile"), cert], ident, "owner=isda"),
        ("no identity", [sems, cert], None, "made only with --flash and an identity"),
        ("two sems lines", [sems, sems, cert], ident, "one set of its credentials"),
        ("a key of 31 bytes", [sems.replace(f"enc={v['ENC_D']}", f"enc={v['ENC_D'][:-2]}"), cert], ident, "sems enc=<32 bytes"),
        ("a curve not given", [sems.replace(" autcurve=00", ""), cert], ident, "autcurve"),
        ("an unknown field", [sems + " pin=1234", cert], ident, "field 'pin' is not known here"),
        ("a key off its curve", [sems.replace(f"aut={v['AUT_Q']}", f"aut={off_curve}"), cert], ident, "a key not on its curve"),
        ("criterion 02", [sems, cert.replace("which=A0", "which=02")], ident, "Table 7-36"),
        ("no certificate", [sems, "semscert owner=isda which=A0"], ident, "semscert cert="),
        ("a certificate of Table 4-9 cut short", [sems, cert[:-8]], ident, "not a certificate of Table 4-9"),
    ]
    for name, lines, who, why in refusals:
        run = make(mkimage, work, "refused", lines, who)
        check(run.returncode != 0 and why in run.stderr, f"{name}: exit {run.returncode}, report {run.stderr.strip()[-300:]}")

    print(f"sems provision: {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
