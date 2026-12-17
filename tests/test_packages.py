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

"""UrdOS tests: real profile packages through the card's reader and its installation.

Usage: test_packages.py <urdos-pkgdump> <package.der> [...]

For every package file: a reading of this script's own (a plain walk over the DER, and the
header rules of TCA eUICC Profile Package v3.4.1 clause 8.2.1 written out once more) says which
elements there are, what each element's header holds, and how the installation has to end.
urdos-pkgdump says what the card's code makes of the same file, handed over whole and in pieces
of 1, 7 and 1020 octets (1020 is the size of a segment of a bound profile package). The two have
to agree, and the answer in DER has to decode, with the format's own module, to the same status
list.

With pySim importable, its decoding of the package is a third reading of the elements.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
import saip_gen  # noqa: E402

# This script's own list of what the build has, by the numbers of the format's module.
SERVICES_BUILT = {1, 2, 4, 5, 16, 17, 21, 22, 23}   # usim isim milenage tuak128 tuak256 usim-test-algorithm get-identity profile-a profile-b
TEMPLATES_BUILT = {(1, 1), (2, 1), (3, 1), (3, 2), (3, 3), (4, 1), (4, 2), (5, 1), (5, 2), (5, 3), (5, 4), (6, 1), (7, 1), (8, 1), (9, 1), (9, 2),
                   (9, 3), (13, 1), (13, 2), (13, 3), (13, 4), (14, 1), (15, 1), (15, 2), (16, 1), (16, 2)}
RUNTIMES = {11, 12}   # the module's services 11 and 12: a status of their own
MAJORS_TAKEN = {2, 3}
TEMPLATE_ARCS = bytes.fromhex("67810F0102")
FEATURE_NOT_SUPPORTED, TEMPLATE_NOT_SUPPORTED, LIB_NOT_SUPPORTED, UNSUPPORTED_VERSION = 10, 9, 8, 31
PE_NOT_SUPPORTED, INVALID_REQUEST_FORMAT, OK = 1, 5, 0


class Tlv:
    def __init__(self, data: bytes, at: int):
        self.at = at
        first = data[at]
        pos = at + 1
        number = first & 0x1F
        if number == 0x1F:
            number = 0
            while True:
                octet = data[pos]
                pos += 1
                number = (number << 7) | (octet & 0x7F)
                if not octet & 0x80:
                    break
        self.form, self.number = first & 0xE0, number
        length = data[pos]
        pos += 1
        if length > 0x80:
            count = length & 0x7F
            length = int.from_bytes(data[pos:pos + count], "big")
            pos += count
        self.content_at, self.length = pos, length
        self.end = pos + length
        self.value = data[pos:self.end]
        if self.end > len(data):
            raise ValueError(f"a value at {at} runs past the end")

    def children(self, data: bytes) -> list["Tlv"]:
        found, at = [], self.content_at
        while at < self.end:
            child = Tlv(data, at)
            found.append(child)
            at = child.end
        return found


def elements(data: bytes) -> list[Tlv]:
    found, at = [], 0
    while at < len(data):
        element = Tlv(data, at)
        found.append(element)
        at = element.end
    return found


def header_of(data: bytes, element: Tlv) -> tuple[int | None, bool]:
    """(identification, mandated) from an element's header, the first member under 'A0'."""
    members = element.children(data)
    if not members or (members[0].form, members[0].number) != (0xA0, 0):
        return None, False
    identification, mandated = None, False
    for member in members[0].children(data):
        if (member.form, member.number) == (0x80, 0):
            mandated = True
        elif (member.form, member.number) == (0x80, 1):
            identification = int.from_bytes(member.value, "big")
    return identification, mandated


def header_ends(data: bytes, header: Tlv) -> tuple[int, int] | None:
    """The status a profile header ends the installation with and where, or None when the header is taken."""
    for member in header.children(data):
        where = member.at - header.at
        if member.number == 0 and int.from_bytes(member.value, "big") not in MAJORS_TAKEN:
            return UNSUPPORTED_VERSION, where
        if member.number == 5:
            for service in member.children(data):
                if service.number not in SERVICES_BUILT:
                    return (7 if service.number in RUNTIMES else FEATURE_NOT_SUPPORTED), service.at - header.at
        if member.number == 6:
            for oid in member.children(data):
                arcs = oid.value
                known = len(arcs) in (6, 7) and arcs.startswith(TEMPLATE_ARCS)
                if not known or (arcs[5], arcs[6] if len(arcs) == 7 else 1) not in TEMPLATES_BUILT:
                    return TEMPLATE_NOT_SUPPORTED, oid.at - header.at
        if member.number == 8:
            for entry in member.children(data):
                return LIB_NOT_SUPPORTED, entry.at - header.at
        if member.number == 9:
            return FEATURE_NOT_SUPPORTED, where
    return None


def pysim_listing(data: bytes) -> list[tuple[str, int | None, bool]] | None:
    try:
        from pySim.esim.saip import ProfileElementSequence
    except Exception:  # pySim is not in this Python
        return None
    rows = []
    for pe in ProfileElementSequence.from_der(data).pe_list:
        header = next((value for key, value in pe.decoded.items() if key.lower().endswith("header") and isinstance(value, dict)), None)
        rows.append((pe.type, header.get("identification") if header else None, bool(header and "mandated" in header)))
    return rows


def main() -> int:
    tool = sys.argv[1]
    spec = saip_gen.compiled()
    names = {number: name for name, _form, number in saip_gen.elements(spec)}
    failures = checks = with_pysim = 0

    def check(condition: bool, what: str) -> None:
        nonlocal failures, checks
        checks += 1
        if not condition:
            failures += 1
            print("FAILED:", what)

    for name in sys.argv[2:]:
        data = pathlib.Path(name).read_bytes()
        label = pathlib.Path(name).name
        found = elements(data)
        expected_lines = []
        for index, element in enumerate(found):
            line = f"element {index}: form {element.form:02X} number {element.number} length {element.length}"
            if index > 0:
                identification, mandated = header_of(data, element)
                if identification is not None:
                    line += f" identification {identification}" + (" mandated" if mandated else "")
            expected_lines.append(line)
        check(found[0].number == 0 and found[-1].number == 10, f"{label}: does not begin with a header and end with an end element")
        ending = header_ends(data, found[0])
        check(ending is not None, f"{label}: this script expects the header of every package it knows to be refused for now")
        third = pysim_listing(data)
        if third is not None:
            with_pysim += 1
            ours = [(names.get(e.number, "?"), None if i == 0 else header_of(data, e)[0], False if i == 0 else header_of(data, e)[1])
                    for i, e in enumerate(found)]
            check(ours == third, f"{label}: pySim reads other elements: {third} against {ours}")
        for piece in (0, 1, 7, 1020):
            out = subprocess.run([tool, name, str(piece)], check=True, capture_output=True, text=True).stdout.splitlines()
            listed = [line for line in out if line.startswith("element ")]
            check(listed == expected_lines, f"{label}, pieces of {piece}: the reader lists other elements")
            check("reader: between two elements, error 0" in out, f"{label}, pieces of {piece}: the reader did not come to the end")
            statuses = [line for line in out if line.startswith("status ")]
            response = bytes.fromhex(next(line for line in out if line.startswith("response:")).split(":", 1)[1])
            decoded = spec.decode("EUICCResponse", response)
            if ending is not None:
                status, where = ending
                check("installed: no" in out and statuses == [f"status {status} offset {where}"],
                      f"{label}, pieces of {piece}: ended with {statuses}, expected status {status} at {where}")
                check(decoded == {"peStatus": [{"status": status, "offset": where}], "profileInstallationAborted": None},
                      f"{label}, pieces of {piece}: the answer decodes to {decoded}")
    print(f"packages: {len(sys.argv) - 2} files, {checks} checks, {failures} failed; pySim read {with_pysim} of them as a third reading")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
