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

"""What a card answers GET IDENTITY with, for the tests: the first SUCI of a card session.

The card's generator is the HMAC_DRBG of tests/drbg_reference.py instantiated from the stored
seed (and what a source of noise gave); its first 32 bytes are the next seed, its next 32 the
ephemeral private key. A draw that is no private key of the curve is followed by another:
whether it is one is asked of the `cryptography` package, on which tests/ecies_reference.py
runs the scheme, with the home network keys of 3GPP TS 33.501 v19.7 Annex C.4. The SUCI is laid
out as TS 31.102 v19.5 clause 7.5.2.1 has it.

    suci_reference.py                 the vectors tests/test_identity.c includes, as a C initializer
    suci_reference.py <file>          exit status 1 when <file> is not exactly those vectors
    suci_reference.py --nai [<file>]  the same for a SUPI in the form of a NAI (service 130)

A SUCI for a NAI is the NAI of TS 23.003 v19.7 clause 28.7.3 after byte 1 (TS 31.102 v19.5 clause
7.5.2.1): "type<t>.rid<routing indicator>.schid<scheme>." and either "userid<username>" or
"hnkey<key id>.ecckey<..>.cip<..>.mac<..>" in upper-case hexadecimal digits (TS 33.501 v19.7 Annex
C.4.3.2), then "@" and the realm; the scheme input is the username's octets (Annex C.3.1).
"""
from __future__ import annotations

import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1] / "tools"))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

from cryptography.hazmat.primitives.asymmetric import ec

import drbg_reference
import ecies_reference

# The seed of the unit-test image (tests/support.h, TEST_SEED) and its IMSI 001 01 0123456789 with an MNC of two digits.
SEED = bytes.fromhex("98108a397e350a261fa303eb9ecf14c129acd2564b9da486d678cc0b39f2798f")
# Seeds found by search (one in 2^32) whose first draw for the ephemeral key is no private key of
# secp256r1, so that the card has to draw a second time: the search program is not part of the
# project, and the property is checked below every time this script runs.
REDRAW_SEEDS: tuple[bytes, ...] = (bytes.fromhex("514d065345454400000000002af4df6f3c96a15e07d24b88f0196db32ac47e15"),)
NETWORK = bytes.fromhex("00F110")
MSIN = bytes.fromhex("1032547698")
# Annex C.4.3.1 and C.4.4.1: the home network's public keys (profile B in both forms).
KEY_A = bytes.fromhex("5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650")
KEY_B = bytes.fromhex("0272da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1")
KEY_B_LONG = bytes.fromhex("0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1"
                           "5a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4")


def is_private_key(scheme: int, draw: bytes) -> bool:
    """Whether 32 drawn bytes are a private key of the scheme's curve: any for Curve25519, 1 to n - 1 for secp256r1."""
    if scheme != ecies_reference.PROFILE_B:
        return True
    try:
        ec.derive_private_key(int.from_bytes(draw, "big"), ec.SECP256R1())
    except ValueError:
        return False
    return True


def first_identity(scheme: int, key: bytes, key_id: int, routing: bytes, noise: bytes = b"", seed: bytes = SEED) -> tuple[bytes, bytes, int]:
    """The SUCI data object, the 8 bytes the generator gives next when nothing else was drawn, and the number of draws for the key."""
    drbg = drbg_reference.HmacDrbg(seed + noise)
    drbg.generate(32)
    draws = 1
    eph_private = drbg.generate(32)
    while not is_private_key(scheme, eph_private):
        draws += 1
        eph_private = drbg.generate(32)
    output = ecies_reference.conceal(scheme, key, eph_private, MSIN)["output"]
    value = b"\x01" + NETWORK + routing + bytes([scheme, key_id]) + output
    return b"\xA1" + bytes([len(value)]) + value, drbg.generate(8), draws


def first_suci(scheme: int, key: bytes, key_id: int, routing: bytes, noise: bytes = b"") -> bytes:
    return first_identity(scheme, key, key_id, routing, noise)[0]


def suci_nai(scheme: int, key: bytes, key_id: int, routing_digits: str, username: bytes, realm: bytes, seed: bytes = SEED) -> bytes:
    """The SUCI data object of the first GET IDENTITY of a card session, for a network specific identifier."""
    head = f"type1.rid{routing_digits}.schid{scheme}.".encode()
    if scheme == 0:
        body = b"userid" + username
    else:
        drbg = drbg_reference.HmacDrbg(seed)
        drbg.generate(32)
        eph_private = drbg.generate(32)
        while not is_private_key(scheme, eph_private):
            eph_private = drbg.generate(32)
        output = ecies_reference.conceal(scheme, key, eph_private, username)["output"]
        eph_len = len(output) - len(username) - 8
        eph, cipher, tag = output[:eph_len], output[eph_len:eph_len + len(username)], output[eph_len + len(username):]
        body = f"hnkey{key_id}.ecckey{eph.hex().upper()}.cip{cipher.hex().upper()}.mac{tag.hex().upper()}".encode()
    value = b"\x11" + head + body + b"@" + realm
    length = bytes([len(value)]) if len(value) < 0x80 else b"\x81" + bytes([len(value)])
    return b"\xA1" + length + value


def nai_vectors() -> str:
    lines = [C_HEADER + "/* Made by tests/suci_reference.py --nai: EF.SUCI_Calc_Info_USIM, EF.Routing_Indicator, EF.SUPI_NAI and the first SUCI data",
             "   object of a card session on the unit-test image, for a network specific identifier. */"]
    rows = [(1, KEY_A, 0x1B, "76F8", "678", b"user17", b"example.com"),
            (2, KEY_B_LONG, 0x2C, "F0FF", "0", b"user17", b"example.com"),
            (1, KEY_A, 0xFF, "2143", "1234", b"verylongusername1", b"3gpp.com"),
            # A NAI of more than 127 octets: the SUCI's length in two octets.
            (2, KEY_B_LONG, 0x2C, "76F8", "678", b"an.account.with.a.long.username", b"home.example.com")]
    for scheme, key, key_id, routing, digits, username, realm in rows:
        info = f"A002{scheme:02X}01A1{3 + 2 + len(key):02X}8001{key_id:02X}81{len(key):02X}{key.hex()}"
        nai = username + b"@" + realm
        nai_file = "80" + (f"{len(nai):02X}" if len(nai) < 0x80 else f"81{len(nai):02X}") + nai.hex()
        suci = suci_nai(scheme, key, key_id, digits, username, realm)
        lines.append(f'    {{ "{info}", "{routing}FFFF", "{nai_file}", "{suci.hex()}" }},')
    return "\n".join(lines) + "\n"


def custom_vectors() -> str:
    lines = [C_HEADER + "/* Made by tests/suci_reference.py: the card's seed, scheme, key identifier, home network public key, Routing Indicator, draws for the",
             "   ephemeral key, the SUCI data object, and the next 8 bytes of the generator were nothing drawn to blind the multiplication with. */"]
    # Profile B with the key not compressed, as TCA Profile Package v3.4.1 clause 12.2 has it in EF.SUCI_Calc_Info_USIM.
    rows = [(SEED, 1, KEY_A, 0x1B, "F0FF"), (SEED, 2, KEY_B_LONG, 0x2C, "F0FF"), (SEED, 2, KEY_B_LONG, 0x00, "71FF"), (SEED, 1, KEY_A, 0xFF, "2143")]
    for seed in REDRAW_SEEDS:
        rows += [(seed, 2, KEY_B_LONG, 0x2C, "F0FF"), (seed, 1, KEY_A, 0x1B, "F0FF")]
    for seed, scheme, key, key_id, routing in rows:
        suci, unblinded, draws = first_identity(scheme, key, key_id, bytes.fromhex(routing), seed=seed)
        if seed in REDRAW_SEEDS and draws != (2 if scheme == 2 else 1):
            raise SystemExit(f"the seed {seed.hex()} does not make profile B draw twice and profile A once: {draws} draws for scheme {scheme}")
        if seed == SEED and draws != 1:
            raise SystemExit("the seed of the unit-test image makes the card draw more than once")
        lines.append(f'    {{ "{seed.hex()}", {scheme}, 0x{key_id:02X}, "{key.hex()}", "{routing}", {draws}, "{suci.hex()}", "{unblinded.hex()}" }},')
    return "\n".join(lines) + "\n"


def main() -> int:
    args = sys.argv[1:]
    text = custom_vectors()
    if args[:1] == ["--nai"]:
        args = args[1:]
        text = nai_vectors()
    if args:
        if open(args[0], encoding="utf-8").read() != text:
            print(f"{args[0]} is not what tests/suci_reference.py makes", file=sys.stderr)
            return 1
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
