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

"""UrdOS tests: a profile package installed by the card itself, held to the workstation path.

Usage: test_package_install.py <urdos-mkimage> <urdos-pkgstore> <tools/upp2prov.py> <work dir> <package.der or a directory of them> [...]

Two routes lead from a profile package to a card. The workstation path decodes the package with
pySim, expands its templates with pySim's tables, and writes a provisioning script that
urdos-mkimage executes. The card's own interpreter (core/src/pkg_*.c) reads the DER itself,
by tables generated from the format's module and templates read out of the specification's
pages. They share the file system underneath and nothing above it. For every package given:

  1. The unchanged package is offered to the card. Every package of the GSMA test profile names
     the CSIM as a service the card shall have; the card has to refuse it at that place in the
     header, with the status the format has for it, and write no image.
  2. A copy without the CSIM and what belongs to it (tests/saip_edit.py: its files, PIN
     codes, CDMA parameters and the RFM instance of its ADF), its DES keys given the
     type AES (the copy with them is offered first, and both routes take its triple DES
     keys), and without the files of GBA and MBMS the card does not have (its optional
     ISIM is mandated and would be aborted), is installed with its security domain, the
     key sets and the RFM instances. The image has to be the image the workstation path
     makes of the same bytes, line by line of `urdos-mkimage --list`: every file with
     its attributes and content, every PIN and PUK, the parameters of every
     authentication algorithm, every security domain, key set and RFM instance. Only the
     card's own seed for random numbers differs. The USIM's EF.UST and the ISIM's EF.IST
     are what tests/service_literals.py says the card leaves of the profile's own. A
     package with an RFM instance for the CSIM's ADF is offered once more with that
     instance left in: both routes refuse it, the card at that element with bad-values.
  3. A copy without the CSIM and without security domain and RFM is installed, and held to the
     workstation path the same way. For the first package with BER-TLV files, a copy of that
     copy with one more element (saip_edit.py --with-ber-tlv-file: a BER-TLV EF with objects and
     a maximum, which the GSMA files lack) goes through both routes as well, and the file has to
     be there as written.
  4. On the store, on the flash model of the store's own tests (tests/pkg_store.c), with an
     erase unit of one page and of sixteen. The copy with the CSIM's RFM instance is refused
     there after the files, the security domain, its key sets and the RFM instances before it
     were written, and has to leave the store as it was: in memory, as it stands, and after a
     new start from the flash. The copy of step 2 is installed again with the power cut during
     every operation of the flash (the first package) or every seventeenth (the others), three
     ways each, and has to be on the card whole or not at all after every cut.

Run with a Python that has pySim's profile package support; without it the test says so and
ends with 77, which the build system counts as skipped.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import spec_library  # noqa: E402  (tests/spec_library.py: the library and the packages, from the option or the environment)
import saip_edit  # noqa: E402
import service_literals  # noqa: E402

BAD_VALUES, FEATURE_NOT_SUPPORTED, RUNTIME_NOT_SUPPORTED = 3, 10, 7
SERVICE_CSIM = 0x83
SECURITY_DOMAIN, RFM = 0xA6, 0xA7
# This test's own list of the services the card has, by their tags in the header's list, and the two that are runtimes.
SERVICES_BUILT = {0x81, 0x82, 0x84, 0x85, 0x90, 0x91, 0x92, 0x95, 0x96, 0x97}
RUNTIMES = {0x8B, 0x8C}


def refusal(services: list[tuple[int, int]]) -> str | None:
    """The status line of a header's first service the card lacks, or None when it has them all."""
    for tag, place in services:
        if tag not in SERVICES_BUILT and tag != 0x8B:  # javacard is read over in a header (UX-97)
            return f"status {RUNTIME_NOT_SUPPORTED if tag in RUNTIMES else FEATURE_NOT_SUPPORTED} offset {place}"
    return None


def header_services(data: bytes) -> list[tuple[int, int]]:
    """(tag octet, place in the header) of every one-octet service tag of the profile header."""
    found = []
    header_tag, header = saip_edit.split(data)[0]
    at = len(header_tag) + len(saip_edit.length(len(header)))
    for tag, content in saip_edit.split(header):
        inner_at = at + len(tag) + len(saip_edit.length(len(content)))
        if tag[0] == saip_edit.SERVICES:
            for service_tag, service in saip_edit.split(content):
                found.append((service_tag[0], inner_at))
                inner_at += len(service_tag) + len(saip_edit.length(len(service))) + len(service)
        at += len(tag) + len(saip_edit.length(len(content))) + len(content)
    return found


def identification(element: bytes) -> int | None:
    members = saip_edit.split(element)
    if not members or members[0][0] != b"\xA0":
        return None
    for tag, content in saip_edit.split(members[0][1]):
        if tag == b"\x81":
            return int.from_bytes(content, "big")
    return None


def main() -> int:
    mkimage, pkgstore, converter, work = sys.argv[1], sys.argv[2], sys.argv[3], pathlib.Path(sys.argv[4])
    try:
        import pySim.esim.saip  # noqa: F401
    except Exception:
        print("skipped: this Python has no pySim with profile package support")
        return 77
    work.mkdir(parents=True, exist_ok=True)
    failures = checks = installed = 0
    refusals_on_store = cuts = swept = des_refused = 0
    filled_done = False
    packages: list[str] = []
    places = list(sys.argv[5:])
    # meson passes an empty argument for an empty option: the folders of the run's environment stand there instead.
    unset = "" in places
    if unset:
        places = [p for p in places if p] + [str(p) for p in (spec_library.ts48(""), spec_library.samples("")) if p is not None]
    for argument in places:
        path = pathlib.Path(argument)
        if path.is_dir():
            packages.extend(str(found) for found in sorted(path.iterdir()) if found.suffix == ".rename2der" or
                            (found.suffix == ".der" and found.name.startswith("TS48v")))
        elif path.is_file():
            packages.append(argument)
    if not packages:
        print(spec_library.NO_PACKAGES if unset and not places else "skipped: no profile package files where they were looked for")
        return 77

    def check(condition: bool, what: str) -> None:
        nonlocal failures, checks
        checks += 1
        if not condition:
            failures += 1
            print("FAILED:", what)

    def card(package: pathlib.Path, image: pathlib.Path) -> tuple[int, list[str]]:
        image.unlink(missing_ok=True)
        run = subprocess.run([mkimage, "--package", str(package), str(image)], capture_output=True, text=True)
        return run.returncode, [line for line in run.stderr.splitlines() if line.startswith("status ")]

    def on_store(package: pathlib.Path, geometry: str, every: str | None = None) -> tuple[int, str]:
        run = subprocess.run([pkgstore, str(package), geometry] + ([every] if every else []), capture_output=True, text=True)
        return run.returncode, run.stdout

    def own_table(script: pathlib.Path, prefix: str, fid: str) -> str:
        """The content the profile gives the service table of the application whose name starts so."""
        adf = None
        for line in script.read_text(encoding="ascii").splitlines():
            words = line.split()
            if words[:1] == ["adf"] and any(w.startswith("name=" + prefix) for w in words):
                adf = words[1]
            elif adf is not None and words[:2] == ["ef", fid] and f"in=3F00/{adf}" in words:
                return next((w[5:] for w in words if w.startswith("data=")), "")
        return ""

    def card_table(lines: list[str], prefix: str, fid: str) -> str:
        """The content of that table on the card, from its listing."""
        for line in lines:
            words = line.split()
            if words[:1] == ["file"] and words[1].startswith(f"3F00/ADF:{prefix}") and words[1].endswith("/" + fid):
                return next((w[5:] for w in words if w.startswith("data=")), "")
        return ""

    def listing(image: pathlib.Path) -> list[str]:
        out = subprocess.run([mkimage, "--list", str(image)], check=True, capture_output=True, text=True).stdout
        # The seed for random numbers is the card's own, drawn when the image is made.
        return sorted(line for line in out.splitlines() if not line.startswith("object kind=4 "))

    def compared(package: pathlib.Path, image: pathlib.Path, what: str) -> list[str] | None:
        """The card's image of a package held to the workstation path's from the same bytes; the card's lines, or None."""
        script = package.with_suffix(".prov")
        oracle = package.with_suffix(".oracle.img")
        convert = subprocess.run([sys.executable, converter, str(package), str(script)], capture_output=True, text=True)
        check(convert.returncode == 0, f"{what}: the workstation path does not convert it: {convert.stderr[-300:]}")
        if convert.returncode != 0 or not image.exists():
            return None
        build = subprocess.run([mkimage, str(script), str(oracle)], capture_output=True, text=True)
        check(build.returncode == 0, f"{what}: the workstation path does not build it: {build.stderr[-300:]}")
        if build.returncode != 0:
            return None
        ours, theirs = listing(image), listing(oracle)
        only_card = sorted(set(ours) - set(theirs))
        only_oracle = sorted(set(theirs) - set(ours))
        check(ours == theirs, f"{what}: the card's image and the workstation path's differ in {len(only_card) + len(only_oracle)} lines; "
                              f"first of the card's: {(only_card or ['-'])[0][:160]}; first of the other: {(only_oracle or ['-'])[0][:160]}")
        for prefix, fid, literals in (("A0000000871002", "6F38", service_literals.UST), ("A0000000871004", "6F07", service_literals.IST)):
            own, held = own_table(script, prefix, fid), card_table(ours, prefix, fid)
            check(own in literals and held == literals[own], f"{what}: {fid} of {prefix}... is {held or 'missing'} on the card from "
                                                             f"{own or 'nothing'} in the profile; tests/service_literals.py says "
                                                             f"{literals.get(own, 'nothing for it')}")
        return ours

    for number, name in enumerate(packages):
        source = pathlib.Path(name)
        data = source.read_bytes()
        label = source.name
        stem = work / f"package-{number}"
        services = header_services(data)
        csim = next((place for tag, place in services if tag == SERVICE_CSIM), None)
        check(csim is not None, f"{label}: this test expects a package that names the CSIM")

        # 1. Unchanged: refused at the first service the card lacks.
        image = stem.with_suffix(".unchanged.img")
        code, statuses = card(source, image)
        check(code != 0 and not image.exists() and statuses == [refusal(services)],
              f"{label}, unchanged: {statuses} with exit {code}, expected {refusal(services)}")

        # 2. Without the CSIM and what belongs to it, with its security domain, key sets and RFM instances.
        elements = saip_edit.without_os_files(saip_edit.without_csim(saip_edit.split(data)))
        # 2-. Its DES keys as the package has them: triple DES keys of its SCP80 key
        # sets, taken by both routes (core/src/pkg_sd.c key_ends, tools/upp2prov.py).
        if saip_edit.des_as_aes(elements) != elements:
            sd_element = next(identification(content) for tag, content in elements if tag == bytes([SECURITY_DOMAIN]))
            with_des = stem.with_suffix(".with-des.der")
            with_des.write_bytes(saip_edit.join(elements))
            image = stem.with_suffix(".with-des.img")
            code, statuses = card(with_des, image)
            if refusal(header_services(with_des.read_bytes())) is None:
                check(code == 0 and image.exists(),
                      f"{label}, with its DES keys (element {sd_element}): {statuses} with exit {code}, expected installed")
                convert = subprocess.run([sys.executable, converter, str(with_des), str(stem.with_suffix(".with-des.prov"))],
                                         capture_output=True, text=True)
                check(convert.returncode == 0,
                      f"{label}, with its DES keys: the workstation path gave {convert.returncode}, {convert.stderr.strip()[-200:]}")
                des_refused += 1
            elements = saip_edit.des_as_aes(elements)
        with_domain = stem.with_suffix(".with-domain.der")
        with_domain.write_bytes(saip_edit.join(elements))
        image = stem.with_suffix(".with-domain.img")
        code, statuses = card(with_domain, image)
        left = refusal(header_services(with_domain.read_bytes()))
        if left is not None:
            # A header that still names a service the card lacks (the first version of the test profile asks for an applet runtime).
            check(code != 0 and not image.exists() and statuses == [left], f"{label}, without the CSIM: {statuses} with exit {code}, expected {left}")
            continue
        domains = sum(1 for tag, _ in elements if tag == bytes([SECURITY_DOMAIN]))
        rfms = sum(1 for tag, _ in elements if tag == bytes([RFM]))
        check(domains > 0, f"{label}: no security domain element")
        check(code == 0 and statuses == ["status 0"], f"{label}, with its security domain: {statuses} with exit {code}, expected an installation without a warning")
        ours = compared(with_domain, image, f"{label}, with its security domain")
        if ours is not None:
            check(sum(1 for line in ours if line.startswith("object kind=5 ")) == domains and
                  sum(1 for line in ours if line.startswith("object kind=7 ")) == rfms and
                  any(line.startswith("object kind=6 ") for line in ours),
                  f"{label}, with its security domain: the image does not hold {domains} security domains with key sets and {rfms} RFM instances")
            installed += 1
            print(f"{label}: installed by the card with {domains} security domain, its key sets and {rfms} RFM instances, "
                  f"{len(ours)} lines the same as the workstation path's")

        # 2a. The CSIM gone and the files of GBA left in the mandated optional ISIM: refused there by both
        # routes, the card with feature-not-supported and additional-information '1' (TCA v3.4.1 clause 9.6.2).
        with_gba = saip_edit.des_as_aes(saip_edit.without_csim(saip_edit.split(data)))
        opt_isim = next((identification(content) for tag, content in with_gba if tag == bytes([saip_edit.OPT_ISIM])), None)
        if opt_isim is not None and with_gba != saip_edit.without_os_files(with_gba):
            gba = stem.with_suffix(".with-gba.der")
            gba.write_bytes(saip_edit.join(with_gba))
            image = stem.with_suffix(".with-gba.img")
            code, statuses = card(gba, image)
            check(code != 0 and not image.exists() and len(statuses) == 1
                  and statuses[0].startswith(f"status {FEATURE_NOT_SUPPORTED} identification {opt_isim} additional-information 1 offset "),
                  f"{label}, with the optional ISIM's files of GBA: {statuses} with exit {code}, expected feature-not-supported '1' at element {opt_isim}")
            convert = subprocess.run([sys.executable, converter, str(gba), str(stem.with_suffix(".with-gba.prov"))], capture_output=True, text=True)
            check(convert.returncode == 1 and "a file of GBA in a mandated element" in convert.stderr,
                  f"{label}, with the optional ISIM's files of GBA: the workstation path gave {convert.returncode}, {convert.stderr.strip()[-200:]}")

        # 2b. The CSIM gone and its RFM instance left: refused at that element, by both routes, and on the store as it was.
        kept_rfm = saip_edit.des_as_aes(saip_edit.without_os_files(saip_edit.without_csim(saip_edit.split(data), keep_its_rfm=True)))
        orphan = next((identification(content) for tag, content in kept_rfm
                       if tag == bytes([RFM]) and all(content != other for t, other in elements if t == bytes([RFM]))), None)
        if orphan is not None:
            late = stem.with_suffix(".orphan-rfm.der")
            late.write_bytes(saip_edit.join(kept_rfm))
            image = stem.with_suffix(".orphan-rfm.img")
            code, statuses = card(late, image)
            check(code != 0 and not image.exists() and len(statuses) == 1 and statuses[0].startswith(f"status {BAD_VALUES} identification {orphan} offset "),
                  f"{label}, with the CSIM's RFM instance: {statuses} with exit {code}, expected bad-values at element {orphan}")
            convert = subprocess.run([sys.executable, converter, str(late), str(stem.with_suffix(".orphan-rfm.prov"))], capture_output=True, text=True)
            check(convert.returncode == 1 and "names no ADF made before" in convert.stderr,
                  f"{label}, with the CSIM's RFM instance: the workstation path gave {convert.returncode}, {convert.stderr.strip()[-200:]}")
            for geometry in ("page", "sector"):
                code, out = on_store(late, geometry)
                check(code == 0 and f"status {BAD_VALUES} identification {orphan} offset " in out and
                      "refused, the store as it stands: as before the installation" in out and
                      "refused, after a new start from the flash: as before the installation" in out,
                      f"{label}, with the CSIM's RFM instance, on the store ({geometry}): exit {code}, {out.strip().splitlines()[-4:]}")
                refusals_on_store += 1

        # 3. Without the CSIM, the security domain and RFM: installed, and the same card as the workstation path makes.
        copy = stem.with_suffix(".copy.der")
        copy.write_bytes(saip_edit.join(saip_edit.without_domain(elements)))
        image = stem.with_suffix(".card.img")
        code, statuses = card(copy, image)
        check(code == 0 and statuses == ["status 0"], f"{label}, the copy: {statuses} with exit {code}, expected an installation without a warning")
        ours = compared(copy, image, f"{label}, without its security domain")
        if ours is not None:
            check(not any(line.startswith(("object kind=5 ", "object kind=6 ", "object kind=7 ")) for line in ours),
                  f"{label}, without its security domain: the image holds security domain objects")
            print(f"{label}, without its security domain: installed by the card, {len(ours)} lines the same as the workstation path's")

        # 3b. Once: a BER-TLV EF with objects and a maximum, through both routes (the GSMA files are empty, with no maximum).
        if not filled_done and "BERTLV" in label.upper() and "NOBERTLV" not in label.upper():
            filled_done = True
            filled = stem.with_suffix(".filled.der")
            filled.write_bytes(saip_edit.join(saip_edit.with_ber_tlv_file(saip_edit.without_domain(elements))))
            filled_image = stem.with_suffix(".filled.img")
            code, statuses = card(filled, filled_image)
            check(code == 0 and statuses == ["status 0"], f"{label}, with a BER-TLV EF that has objects: the card {statuses} with exit {code}")
            ours = compared(filled, filled_image, f"{label}, with a BER-TLV EF that has objects")
            if ours is not None:
                line = next((row for row in ours if row.startswith("file 3F00/2FF5 ")), "")
                check(" bt " in line and " size=64 reserved=32 max=64 " in line and line.endswith(" data=81030A0B0C83010D" + "FF" * 56),
                      f"{label}, with a BER-TLV EF that has objects: its line is {line[:200] or 'missing'}")
                print(f"{label}, with a BER-TLV EF that has objects and a maximum: installed by the card, {len(ours)} lines the same as the workstation path's")

        # 4. Power cuts on the store, on the copy with its security domain.
        every = "1" if swept == 0 else "17"
        for geometry in ("page", "sector"):
            code, out = on_store(with_domain, geometry, every)
            line = next((row for row in out.splitlines() if row.startswith("cuts: ")), "")
            check(code == 0 and "anything else: 0;" in line, f"{label}, power cuts on the store ({geometry}, every {every}): exit {code}, "
                                                              f"{out.strip().splitlines()[-5:]}")
            cuts += int(line.split()[1]) if line else 0
        swept += 1
    print(f"packages installed by the card: {installed} of {len(packages)} ({des_refused} with triple DES keys taken as they are); on the store: {refusals_on_store} late refusals left it as it was, "
          f"{cuts} power cuts left the profile whole or not there; {checks} checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
