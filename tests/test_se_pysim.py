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

"""UrdOS test: the multi-verification card's answers through pySim's own decoders.

Usage: test_se_pysim.py <urdos-se-card>

The card is tests/se_card.c: the image of TEST_IMAGE_UNIVERSAL (the universal PIN '11', '8B' by security environment,
TS 102 221 v18.4 clauses 9.2.7, 9.3 and 9.5.2), and the reference image with "plain". pySim decodes, with code that
shares nothing with the card's:
  - the FCP of SELECT (pySim.ts_102_221.CardProfileUICC.decode_select_response): the PS template DO 'C6' with the
    usage qualifier '95' in front of key reference '11' and of no other (Table 9.6), the PS_DO bits by enabled PIN;
  - the records of EF.ARR (pySim.ts_102_221.EF_ARR.decode_record_hex): records 9 to 16 of the USIM's are records 1 to
    8 with the universal PIN where they name PIN 1; the MF's records 4 and 5, the applications' rules of SE 01 and 00;
  - an AND template 'AF' and a NOT template 'A7' written to a record with UPDATE RECORD, read back, decoded, and the
    access they give the file that names the record.
Two readings of pySim differ from the documents, and the script holds both so that a change is seen:
pySim takes '8B' as File ID and record only (the third octet as the record, the SE ID of Table 9.0c
here), and pySim names 'AF' NOT and 'A7' AND, where ETSI TS 101 220 v19 Table 7.10 gives 'AF' to AND.

Ends with 77 (skipped) in a Python without pySim.
"""
from __future__ import annotations

import subprocess
import sys

try:
    from pySim.ts_102_221 import EF_ARR, CardProfileUICC
except ImportError:  # pragma: no cover - the machine's other Pythons
    print("pySim is not importable here: skipped")
    sys.exit(77)

USIM = "A0000000871002FF49FF0589"
ISIM = "A0000000871004FF49FF0589"
PIN1 = "30303030FFFFFFFF"
PIN2 = "39393939FFFFFFFF"
UPIN = "32323232FFFFFFFF"
ADM1 = "3535353535353535"

failures: list[str] = []


def check(condition: bool, what: str) -> None:
    if not condition:
        failures.append(what)
        print("FAILED:", what)


class Card:
    """The card over its line interface, behind a T = 0 terminal's '61 xx' and '6C xx' (TS 102 221 v18.4 7.3.1.1)."""

    def __init__(self, program: str, plain: bool = False):
        self.proc = subprocess.Popen([program] + (["plain"] if plain else []), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, text=True)

    def raw(self, apdu: str) -> tuple[bytes, int]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(apdu.replace(" ", "") + "\n")
        self.proc.stdin.flush()
        answer = bytes.fromhex(self.proc.stdout.readline().strip())
        return answer[:-2], int.from_bytes(answer[-2:], "big")

    def send(self, apdu: str) -> tuple[bytes, int]:
        data, sw = self.raw(apdu)
        for _ in range(4):
            if sw >> 8 == 0x6C and len(bytes.fromhex(apdu.replace(" ", ""))) == 5:
                apdu = apdu.replace(" ", "")[:8] + "%02X" % (sw & 0xFF)
                data, sw = self.raw(apdu)
            elif sw >> 8 == 0x61:
                data, sw = self.raw("00C00000%02X" % (sw & 0xFF))
            else:
                break
        return data, sw

    def reset(self) -> None:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write("reset\n")
        self.proc.stdin.flush()
        self.proc.stdout.readline()

    def close(self) -> int:
        assert self.proc.stdin is not None
        self.proc.stdin.close()
        return self.proc.wait()


def tlv_value(fcp: bytes, tag: int) -> bytes | None:
    """One data object of the FCP template '62', read here without pySim (Table 9.0c is not pySim's)."""
    if len(fcp) < 2 or fcp[0] != 0x62:
        return None
    at, end = 2, 2 + fcp[1]
    while at + 2 <= end:
        if fcp[at] == tag:
            return fcp[at + 2:at + 2 + fcp[at + 1]]
        at += 2 + fcp[at + 1]
    return None


def ps_entries(decoded: dict) -> list[tuple[int, int | None]]:
    """pySim's PS template DO as (key reference, the usage qualifier in front of it or None)."""
    entries: list[tuple[int, int | None]] = []
    usage = None
    for item in decoded.get("pin_status_template_do", []):
        if "usage_qualifier_do" in item:
            usage = item["usage_qualifier_do"][0] if item["usage_qualifier_do"] else None
        elif "key_reference" in item:
            entries.append((item["key_reference"], usage))
            usage = None
    return entries


def ps_byte(decoded: dict) -> int:
    for item in decoded.get("pin_status_template_do", []):
        if "ps_do" in item:
            return item["ps_do"][0]
    return -1


def crts(decoded_record) -> list[str]:
    """Every key reference name pySim's EF_ARR decoder gives a record, templates included."""
    names: list[str] = []
    for rule in decoded_record:
        for element in rule:
            for key, value in element.items():
                if key == "control_reference_template":
                    names.append(value)
                elif key in ("or", "and", "not"):
                    names += [inner["control_reference_template"] for inner in value if "control_reference_template" in inner]
    return names


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    program = sys.argv[1]
    arr = EF_ARR()

    card = Card(program)
    card.reset()
    # SELECT the USIM: '95' '00' in front of '11' only; every PIN enabled (PS_DO 'F8' for five key references).
    data, sw = card.send("00A404040C" + USIM)
    check(sw == 0x9000, "SELECT USIM %04X" % sw)
    decoded = CardProfileUICC.decode_select_response(data.hex())
    entries = ps_entries(decoded)
    check([k for k, _ in entries] == [0x81, 0x01, 0x11, 0x0A, 0x0B], "PS template key references %s" % entries)
    check(all((u is not None) == (k == 0x11) for k, u in entries), "a usage qualifier in front of '11' only %s" % entries)
    check(dict(entries).get(0x11) == 0x00, "usage qualifier '00' %s" % entries)
    check(ps_byte(decoded) == 0xF8, "PS_DO %02X" % ps_byte(decoded))
    # '8B' of the ADF by SE (Table 9.0c); pySim's reading: the File ID, and the octet after it as a record.
    reference = tlv_value(data, 0x8B)
    check(reference == bytes.fromhex("2F0601040005"), "ADF '8B' %s" % (reference.hex() if reference else None))
    sa = decoded.get("security_attrib_referenced", {})
    check(sa.get("ef_arr_file_id") == bytes.fromhex("2F06") and sa.get("ef_arr_record_nr") == 0x01,
          "pySim's reading of '8B' with SE IDs %s" % sa)
    # The EFs of the USIM: each '8B' names SE 01's record r and SE 00's record r + 8.
    for fid in ("6F07", "6F44", "6F0B", "6F3B", "6F38", "6F06"):
        data, sw = card.send("00A4000402" + fid)
        reference = tlv_value(data, 0x8B)
        check(sw == 0x9000 and reference is not None and len(reference) == 6 and reference[:2] == bytes.fromhex("6F06")
              and reference[2] == 0x01 and reference[4] == 0x00 and reference[5] == reference[3] + 8,
              "EF %s '8B' %s" % (fid, reference.hex() if reference else None))
        check(CardProfileUICC.decode_select_response(data.hex()).get("pin_status_template_do") is None, "EF %s has no 'C6'" % fid)
    # The USIM's EF.ARR, 16 records, decoded by pySim: 9 to 16 are 1 to 8 with UNIVERSAL_PIN for PIN1.
    data, sw = card.send("00A4000C026F06")
    records = []
    raws = []
    for number in range(1, 17):
        data, sw = card.send("00B2%02X0428" % number)
        check(sw == 0x9000, "READ RECORD %d %04X" % (number, sw))
        raws.append(data)
        try:
            records.append(arr.decode_record_hex(data.hex()))
        except ValueError:
            # pySim's EF_ARR reads one SC_DO per AM_DO; two side by side (an AND, TS 102 221 v18.4 Annex E.3.2) it refuses.
            records.append(None)
    decoded_pairs = 0
    for number in range(1, 9):
        low, high = raws[number - 1], raws[number + 7]
        check(high == low.replace(bytes.fromhex("830101"), bytes.fromhex("830111")), "record %d and record %d" % (number, number + 8))
        if records[number - 1] is not None and records[number + 7] is not None:
            names_low, names_high = crts(records[number - 1]), crts(records[number + 7])
            check(names_high == ["UNIVERSAL_PIN" if name == "PIN1" else name for name in names_low],
                  "record %d %s and record %d %s" % (number, names_low, number + 8, names_high))
            decoded_pairs += 1
    check(decoded_pairs == 7 and records[3] is None and records[11] is None, "pySim decodes 7 pairs; record 4 has two SC_DOs side by side")
    check([n + 9 for n, r in enumerate(records[8:]) if r is not None and "UNIVERSAL_PIN" in crts(r)] == [10, 11], "records 10 and 11 of SE 00 name the universal PIN")
    # The MF's records 4 and 5: the applications' rules of SE 01 and SE 00.
    card.send("00A4000C023F00")
    card.send("00A4000C022F06")
    data, _ = card.send("00B2040420")
    check(crts(arr.decode_record_hex(data.hex())) == ["PIN1", "ADM1"], "MF record 4")
    data, _ = card.send("00B2050420")
    check(crts(arr.decode_record_hex(data.hex())) == ["UNIVERSAL_PIN", "ADM1"], "MF record 5")
    # An AND and a NOT template written to record 7 (EF '6F3A' names it in SE 01), read back, decoded, evaluated.
    card.reset()
    card.send("00A404040C" + USIM)
    check(card.send("0020000A08" + ADM1)[1] == 0x9000, "VERIFY ADM1")
    card.send("00A4000C026F06")
    and_record = "800101AF10A406830101950108A406830181950108" + "FF" * 19
    check(card.send("00DC070428" + and_record)[1] == 0x9000, "UPDATE RECORD 7")
    data, _ = card.send("00B2070428")
    decoded_and = arr.decode_record_hex(data.hex())
    check(decoded_and[0][1].get("not") is not None and crts(decoded_and) == ["PIN1", "2PIN1"],
          "pySim names 'AF' NOT (TS 101 220 v19 Table 7.10: AND) %s" % decoded_and)
    card.send("00A4000C026F3A")
    check(card.send("00B0000002")[1] == 0x6982, "AND, nothing verified")
    card.send("0020000108" + PIN1)
    check(card.send("00B0000002")[1] == 0x6982, "AND, PIN 1 alone")
    card.send("0020008108" + PIN2)
    check(card.send("00B0000002")[1] == 0x9000, "AND, PIN 1 and PIN2")
    card.send("00A4000C026F06")
    not_record = "800101A708A406830181950108" + "FF" * 27
    check(card.send("00DC070428" + not_record)[1] == 0x9000, "UPDATE RECORD 7, NOT")
    data, _ = card.send("00B2070428")
    decoded_not = arr.decode_record_hex(data.hex())
    check(decoded_not[0][1].get("and") is not None and crts(decoded_not) == ["2PIN1"],
          "pySim names 'A7' AND %s" % decoded_not)
    card.send("00A4000C026F3A")
    check(card.send("00B0000002")[1] == 0x6982, "NOT PIN2, PIN2 verified")
    card.reset()
    card.send("00A404040C" + USIM)
    card.send("00A4000C026F3A")
    check(card.send("00B0000002")[1] == 0x9000, "NOT PIN2, PIN2 not verified")
    # DISABLE PIN with the universal PIN as replacement: '95' '08', PIN 1's bit off.
    check(card.send("0026910108" + PIN1)[1] == 0x9000, "DISABLE PIN '91'")
    data, sw = card.send("00A404040C" + USIM)
    decoded = CardProfileUICC.decode_select_response(data.hex())
    check(dict(ps_entries(decoded)).get(0x11) == 0x08 and ps_byte(decoded) == 0xB8, "after the replacement %s %02X"
          % (ps_entries(decoded), ps_byte(decoded)))
    rc = card.close()
    check(rc == 0, "the card's own checks (Table 10.16) %d" % rc)

    plain = Card(program, plain=True)
    plain.reset()
    data, sw = plain.send("00A404040C" + USIM)
    decoded = CardProfileUICC.decode_select_response(data.hex())
    check(0x11 not in dict(ps_entries(decoded)) and all(u is None for _, u in ps_entries(decoded)), "plain: no '11', no '95'")
    check(decoded.get("security_attrib_referenced", {}).get("ef_arr_record_nr") == 1 and len(tlv_value(data, 0x8B) or b"") == 3,
          "plain: '8B' of three octets")
    check(plain.close() == 0, "plain card's own checks")

    print("se pysim: %d failed" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
