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
"""What a release's programs do on the system they were made for, from the outside: a chain of certificates is made here,
the builder checks and builds a card with it, reads it back, serves its page, and urdos-host starts the card and answers.
Nothing is skipped: what can not run is a failure. Test identifiers only.

Usage: smoke.py <urdos-host> <builder> [<builder's arguments>...]      (urdos-mkimage beside urdos-host)
       a builder named `python` is the Python this runs with
"""
from __future__ import annotations

import datetime
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier

TREE = pathlib.Path(__file__).resolve().parents[2]
IIN = "89049032"
checks = failed = 0


def ok(value: object, what: str, detail: object = "") -> bool:
    global checks, failed
    checks += 1
    if not value:
        failed += 1
        print(f"FAILED {what} {detail}", flush=True)
    return bool(value)


def chain(folder: pathlib.Path) -> None:
    """A CI and an EUM on NIST P-256 as SGP.22 v2.7 clause 4.5.2.1 has them, the EUM held to one IIN."""
    def name(*parts: tuple[ObjectIdentifier, str]) -> x509.Name:
        return x509.Name([x509.NameAttribute(oid, value) for oid, value in parts])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    end = start + datetime.timedelta(days=12000)
    ci_key, eum_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ci_name = name((NameOID.COMMON_NAME, "UrdOS smoke CI"), (NameOID.ORGANIZATION_NAME, "example.test"))
    usage = x509.KeyUsage(False, False, False, False, False, True, True, False, False)

    def common(subject: x509.Name, key: ec.EllipticCurvePrivateKey, oid: str) -> x509.CertificateBuilder:
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(ci_name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ci_key.public_key()), critical=False)
                .add_extension(usage, critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.RegisteredID(ObjectIdentifier(oid))]), critical=False))
    ci = (common(ci_name, ci_key, "2.999.1").add_extension(x509.BasicConstraints(True, None), critical=True)
          .sign(ci_key, hashes.SHA256()))
    eum_name = name((NameOID.COUNTRY_NAME, "EE"), (NameOID.ORGANIZATION_NAME, "example.test EUM"), (NameOID.COMMON_NAME, "UrdOS smoke EUM"))
    inside = x509.DirectoryName(name((NameOID.ORGANIZATION_NAME, "example.test EUM"), (NameOID.SERIAL_NUMBER, IIN)))
    eum = (common(eum_name, eum_key, "2.999.2").add_extension(x509.BasicConstraints(True, 0), critical=True)
           .add_extension(x509.CertificatePolicies([x509.PolicyInformation(ObjectIdentifier("2.23.146.1.2.1.2"), None)]), critical=True)
           .add_extension(x509.NameConstraints([inside], None), critical=True).sign(ci_key, hashes.SHA256()))
    for file, cert in (("ci.der", ci), ("eum.der", eum)):
        (folder / file).write_bytes(cert.public_bytes(serialization.Encoding.DER))
    (folder / "eum.pem").write_bytes(eum_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                           serialization.NoEncryption()))


CONFIG = """format = 1

[board]
target = "workstation"

[os]
version = "1.0.0"
rollback = 1
payload = "firmware.payload"

[os.keys]
operational = "os.pem"
make = true

[profile]
script = "profile.prov"

[identity]
form = "make"
number = 7
ci = ["{0}ci.der"]

[identity.nist]
eum_cert = "{0}eum.der"
eum_key = "{0}eum.pem"

[isd_r]
default_smdp_address = "smdp.example.test"
root_smds_address = "smds.example.test"
"""


def main(argv: list[str]) -> int:
    host = str(pathlib.Path(argv[0]).resolve())
    builder = [sys.executable if argv[1] == "python" else str(pathlib.Path(argv[1]).resolve()), *argv[2:]]

    def run(*args: object, at: pathlib.Path | None = None) -> tuple[int, dict]:
        done = subprocess.run([*builder, "--json", *map(str, args)], cwd=at, capture_output=True, text=True, encoding="utf-8", timeout=600)
        try:
            return done.returncode, json.loads(done.stdout)
        except ValueError:
            return done.returncode, {"stdout": done.stdout[-2000:], "stderr": done.stderr[-2000:]}

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as scratch:
        # A folder name with a space and a letter outside ASCII: what a home folder can hold.
        work = pathlib.Path(scratch) / "kort nr å"
        (work / "certs").mkdir(parents=True)
        chain(work / "certs")
        (work / "firmware.payload").write_bytes(bytes(range(256)) * 16)
        shutil.copyfile(TREE / "tests/data/reference.prov", work / "profile.prov")
        (work / "card.toml").write_text(CONFIG.format("certs/"), encoding="utf-8")
        code, said = run("check", work / "card.toml")
        ok(code == 0, "the configuration is taken", said)
        code, said = run("build", work / "card.toml", "--out", work / "out")
        if not ok(code == 0 and (work / "out/store.flash").is_file(), "a card is built", said):
            return done()
        manifest = (work / "out/manifest.txt").read_text(encoding="utf-8")
        eid = re.search(r"\b89\d{30}\b", manifest)
        ok(eid and eid.group().startswith(IIN) and int(eid.group()) % 97 == 1, "the manifest names an EID of the EUM's IIN", manifest)
        # What was written is what was given, octet for octet: the card lists its EUM certificate (platform item '7004').
        mkimage = pathlib.Path(host).with_name(pathlib.Path(host).name.replace("urdos-host", "urdos-mkimage"))
        listed = subprocess.run([str(mkimage), "--platform", str(work / "out/store.flash")], capture_output=True, text=True, timeout=120).stdout
        ok((work / "certs/eum.der").read_bytes().hex() in "".join(listed.split()).lower(), "the card holds the EUM certificate as it was given", listed[:300])
        key = (work / "os.pem").read_bytes()
        ok(b"\r" not in key and key.startswith(b"-----BEGIN"), "a key file is written as it is made", key[:40])
        (work / "bad.toml").write_text(CONFIG.format("missing/"), encoding="utf-8")
        code, said = run("check", work / "bad.toml")
        ok(code == 1 and said.get("refusals"), "a configuration whose files are not there is refused", said)

        # The card: power on, TERMINAL CAPABILITY with an IPAd (SGP.32 v1.3 clause 3.8.2), the ISD-R, GetEID (SGP.22 v2.7
        # clause 5.7.20).
        script = "on\n80AA000005A903840101\n00A4040010A0000005591010FFFFFFFF8900000100\n80E2910006BF3E035C015A00\n"
        card = subprocess.run([host, "--flash", str(work / "out/store.flash"), "--stdin"], input=script, capture_output=True, text=True, timeout=120)
        answers = "".join(card.stdout.split()).upper()
        more = re.search(r"61([0-9A-F]{2})$", answers)
        if more:
            card = subprocess.run([host, "--flash", str(work / "out/store.flash"), "--stdin"], input=script + f"00C00000{more.group(1)}\n",
                                  capture_output=True, text=True, timeout=120)
            answers = "".join(card.stdout.split()).upper()
        ok(eid and eid.group() in answers, "the card starts and answers GetEID with the EID it was built with", (card.returncode, card.stdout[-400:], card.stderr[-400:]))

        if argv[1] != "python":
            # The packaged builder brings pySim: the tool that reads a profile package starts and asks for its arguments.
            reader = subprocess.run([*builder, "tools/upp2prov.py"], capture_output=True, text=True, timeout=300)
            ok(reader.returncode == 2 and "upp2prov.py" in reader.stderr and "Error" not in reader.stderr, "the reader of profile packages starts",
               (reader.returncode, reader.stderr[-600:]))

        # The page.
        gui = subprocess.Popen([*builder, "gui", "--no-window", str(work / "card.toml")], stdout=subprocess.PIPE, text=True, encoding="utf-8")
        try:
            assert gui.stdout is not None
            line = gui.stdout.readline()
            at = re.search(r"(http://127\.0\.0\.1:\d+)/#token=(\S+)", line)
            if ok(at, "the builder serves its page", line):
                assert at is not None
                page = urllib.request.urlopen(at.group(1) + "/", timeout=30).read().decode("utf-8")
                ok("<script src=" in page, "the page is the builder's", page[:200])
                asked = urllib.request.Request(at.group(1) + "/api/health", data=b"{}", method="POST",
                                               headers={"Authorization": "Bearer " + at.group(2), "Content-Type": "application/json"})
                try:
                    ok(urllib.request.urlopen(asked, timeout=30).status == 200, "its interface answers")
                    text = (work / "card.toml").read_text(encoding="utf-8")
                    save = urllib.request.Request(at.group(1) + "/api/save", method="POST", headers={"Authorization": "Bearer " + at.group(2), "Content-Type": "application/json"},
                                                  data=json.dumps({"path": str(work / "sub.toml"), "text": text, "from": str(work / "card.toml"), "replace": False}).encode())
                    answer = json.load(urllib.request.urlopen(save, timeout=30))
                    ok(answer.get("ok"), "the page saves a configuration", answer)
                    code, said = run("check", work / "sub.toml")
                    ok(code == 0, "and what it saved is taken", said)
                except OSError as error:
                    ok(False, "its interface answers", error)
        finally:
            # The packaged builder is two processes, and the first passes a termination on to the second; a kill leaves the second.
            if os.name == "nt":
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(gui.pid)], capture_output=True, check=False)
            else:
                gui.terminate()
            try:
                gui.wait(timeout=10)
            except subprocess.TimeoutExpired:
                gui.kill()
            gui.wait(timeout=30)
    return done()


def done() -> int:
    print(f"smoke: {checks} checks, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
