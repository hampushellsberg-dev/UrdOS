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

"""UrdOS: the test tool's own deconcealment of a SUCI in the TCA v3.4 test cases 8.2.12.1, 8.2.12.2,
8.2.12.4, 8.2.12.5, and the SUCI 5G NSWO cases 8.2.12.10, 8.2.12.11, 8.2.12.13, 8.2.12.14.

The step: "Using the received [USIM Public] and the Home Network Private Key as defined in Section 6.14.5.6.<n>
PE-SAIP-by-Template-<n> the Test Tool: - decrypts the received [Concealed SUPI] (or [Concealed SUPI username]) and
checks, if it equals to '<value>'H - verifies the [MAC Tag]". The received values are the placeholders the GET
IDENTITY answer step kept (tools/tca_answer.py); in a SUCI in NAI format (byte 1 '11', 3GPP TS 31.102 v19.5 7.5.2.1,
page 363) they are written as hexadecimal text and read back into octets here.

The keys are the test specification's (6.14.5.6.1, 6.14.5.6.2, page 228): Profile A and Profile B of 3GPP TS 33.501
v19.7 Annex C.3.4 (pages 256 to 258). The home network side of C.3.3 is computed with the `cryptography` package, which
shares nothing with the card: X25519 (Profile A) or cofactor ECDH on secp256r1 with the received point compressed
(Profile B; h = 1, so cofactor and plain ECDH agree, C.3.4.0), ANSI-X9.63-KDF with SHA-256 and SharedInfo1 the
ephemeral public key, 64 octets of keying data cut into EK (16), ICB (16), MK (32), AES-128 in CTR mode from the ICB,
HMAC-SHA-256 cut to 8 octets. The public key computed from the page's private key has to be the one the page writes
and the one the package's ef-suci-calc-info-usim carries. --self-test computes the four data sets of C.4.3.1,
C.4.3.2, C.4.4.1 and C.4.4.2 (pages 258 to 261), which use the same home network keys, and holds each to its page.

ERRATA (register page UD-20): step 8 of 8.2.12.10, .11, .13 and .14 (pages 641, 642, 645, 646) writes the MSIN as
'1943787656'H, its digits in plain order. TS 33.501 v19.7 Annex C.3.1 (page 255), which TS 31.102 v19.5 clause
7.5.1.2 NOTE 2 (page 361) names for the SUCI 5G NSWO context, packs the MSIN in BCD with the order of digits
within an octet of TS 24.501 v19.7 Figure 9.11.3.4.3a (page 902): '9134876765'H, the value 8.2.12.1 and 8.2.12.2
(pages 628, 630) write for the same MSIN. On those four steps the card's answer is held to the corrected value,
the step's own value has to be the one the table records, and the runner prints that it held the step so.

Usage: tca_suci.py --self-test
"""
from __future__ import annotations

import pathlib
import re
import sys

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import tca_apdu as A  # noqa: E402
from tca_steps import Unread  # noqa: E402

# Test specification v3.4, 6.14.5.6.1 and 6.14.5.6.2 (page 228): the element, its protection scheme, the home network
# ECC private and public keys.
KEYS = {
    "6.14.5.6.1": ("PE-SAIP-by-Template-1", "A",
                   "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d",
                   "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650"),
    "6.14.5.6.2": ("PE-SAIP-by-Template-2", "B",
                   "F1AB1074477EBCC7F554EA1C5FC368B1616730155E0041AC447D6301975FECDA",
                   "0472DA71976234CE833A6907425867B82E074D44EF907DFB4B3E21C1C2256EBCD15"
                   "A7DED52FCBB097A4ED250E036C7B9C8C7004C4EEDC4F068CD7BF8D3F900E3B4"),
}
FORM = re.compile(r"Using the received \[USIM Public\] and the Home Network Private Key as defined in Section "
                  r"(?P<clause>6\.14\.5\.6\.\d) (?P<pe>PE-SAIP-by-Template-\d) the Test Tool: - decrypts the received "
                  r"\[(?P<field>Concealed SUPI(?: username)?)\] and checks, if it equals to ['\"](?P<value>[0-9A-Fa-f]+)['\"]H "
                  r"- verifies the \[MAC Tag\]")
MACLEN = 8

# The steps whose value departs from TS 33.501 v19.7 Annex C.3.1 (page 255) with TS 24.501 v19.7 Figure
# 9.11.3.4.3a (page 902), read through TS 31.102 v19.5 clause 7.5.1.2 NOTE 2 (page 361): (case, step)
# -> the test specification's page, the value as the step writes it, the value per those clauses.
ERRATA = {
    ("8.2.12.10", "8"): (641, "1943787656", "9134876765"),
    ("8.2.12.11", "8"): (642, "1943787656", "9134876765"),
    ("8.2.12.13", "8"): (645, "1943787656", "9134876765"),
    ("8.2.12.14", "8"): (646, "1943787656", "9134876765"),
}


def bcd_order(digits: str) -> str:
    """The digits packed as Figure 9.11.3.4.3a orders them: digit 1 in bits 1 to 4 of an octet, digit 2 in bits 5 to 8,
    an odd last digit with 'F' (Annex C.3.1), written as hexadecimal text, high nibble first."""
    digits += "F" * (len(digits) % 2)
    return "".join(digits[i + 1] + digits[i] for i in range(0, len(digits), 2))


def expected(step, value: str) -> str:
    """The value the card's answer is held to: the step's own, or an erratum row's corrected value."""
    row = ERRATA.get((step.case, step.number))
    if row is None:
        return value
    page, written, corrected = row
    if value.upper() != written:
        raise Unread(f"{step.case} step {step.number} writes '{value}'H, where its erratum row (page {page}) has '{written}'H")
    return corrected


def parse(text: str) -> dict:
    m = FORM.fullmatch(text.strip())
    if m is None:
        raise A.NoForm(f"no form reads: {text[:120]}")
    if m.group("clause") not in KEYS or KEYS[m.group("clause")][0] != m.group("pe"):
        raise A.NoForm(f"{m.group('clause')} is not {m.group('pe')} on page 228")
    return m.groupdict()


def claims(text: str) -> bool:
    try:
        parse(text)
    except A.NoForm:
        return False
    return True


def public_of(profile: str, private: bytes) -> bytes:
    if profile == "A":
        return x25519.X25519PrivateKey.from_private_bytes(private).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key = ec.derive_private_key(int.from_bytes(private, "big"), ec.SECP256R1())
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def deconceal(profile: str, private: bytes, ephemeral: bytes, cipher: bytes, mac: bytes) -> tuple[bytes, bool]:
    """TS 33.501 v19.7 C.3.3 with the parameters of C.3.4.1 (A) or C.3.4.2 (B): the plaintext, and whether the MAC holds."""
    if profile == "A":
        shared = x25519.X25519PrivateKey.from_private_bytes(private).exchange(x25519.X25519PublicKey.from_public_bytes(ephemeral))
    else:
        key = ec.derive_private_key(int.from_bytes(private, "big"), ec.SECP256R1())
        shared = key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ephemeral))
    keying = X963KDF(algorithm=hashes.SHA256(), length=16 + 16 + 32, sharedinfo=ephemeral).derive(shared)
    ek, icb, mk = keying[:16], keying[16:32], keying[32:]
    # CTR from the ICB; cryptography counts over all 128 bits, which equals NIST SP 800-38A B.1 with m = 32 for fewer
    # than 2^32 blocks.
    plain = Cipher(algorithms.AES(ek), modes.CTR(icb)).decryptor().update(cipher)
    h = hmac.HMAC(mk, hashes.SHA256())
    h.update(cipher)
    return plain, h.finalize()[:MACLEN] == mac


def received(values: dict[str, bytes], name: str, form: str) -> bytes:
    # The NSWO cases 8.2.12.10, .11, .13 and .14 name in step 8 "[Concealed SUPI]" the field
    # their step 7 calls "[Concealed SUPI username]": the one field of the answer either way.
    if name == "Concealed SUPI" and name not in values and "Concealed SUPI username" in values:
        name = "Concealed SUPI username"
    if name not in values:
        raise Unread(f"the GET IDENTITY answer kept no [{name}]")
    v = values[name]
    if form == "nai":
        try:
            return bytes.fromhex(v.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            raise Unread(f"[{name}] of a SUCI in NAI format is no hexadecimal text: {v!r}")
    return v


def package_key(ctx, pe_name: str) -> bytes:
    """The ef-suci-calc-info-usim content of the element the case lists by that name."""
    if pe_name not in ctx.identifications:
        raise Unread(f"the case lists no {pe_name}")
    wanted = ctx.identifications[pe_name]
    for pe in ctx.elements.pe_list:
        if pe.identification == wanted and isinstance(pe.decoded, dict) and "ef-suci-calc-info-usim" in pe.decoded:
            return b"".join(bytes(v) for n, v in pe.decoded["ef-suci-calc-info-usim"] if n == "fillFileContent")
    raise Unread(f"{pe_name} ({wanted}) carries no ef-suci-calc-info-usim")


def run(ctx, step) -> list[str]:
    try:
        g = parse(step.text)
    except A.NoForm as error:
        raise Unread(str(error))
    if A.skipping(ctx, step):
        return []
    _, profile, private_hex, public_hex = KEYS[g["clause"]]
    private, public = bytes.fromhex(private_hex), bytes.fromhex(public_hex)
    if public_of(profile, private) != public:
        raise Unread(f"the private key of {g['clause']} does not give its public key")
    if public not in package_key(ctx, g["pe"]):
        return [f"the package's {g['pe']} does not carry the public key of {g['clause']}"]
    kept = ctx.store.get("identity")
    if not kept:
        raise Unread("no GET IDENTITY answer was held before this step")
    form, values = kept["form"], kept["values"]
    ephemeral = received(values, "USIM Public", form)
    cipher = received(values, g["field"], form)
    mac = received(values, "MAC Tag", form)
    try:
        plain, mac_holds = deconceal(profile, private, ephemeral, cipher, mac)
    except ValueError as error:
        return [f"the received [USIM Public] {ephemeral.hex().upper()} is no Profile {profile} public key: {error}"]
    problems = []
    value = expected(step, g["value"])
    if plain != bytes.fromhex(value):
        where = "" if value == g["value"] else f" (an erratum, register page UD-20; the step writes {g['value'].upper()})"
        problems.append(f"[{g['field']}] decrypts to {plain.hex().upper()} where the step has {value.upper()}{where}")
    if not mac_holds:
        problems.append("the [MAC Tag] does not verify")
    if not problems and value != g["value"]:
        page = ERRATA[(step.case, step.number)][0]
        print(f"ERRATUM {step.case} step {step.number} (page {page}): [{g['field']}] held to '{value}'H, TS 33.501 v19.7 "
              f"Annex C.3.1 with TS 24.501 Figure 9.11.3.4.3a, where the step writes '{g['value']}'H (register page UD-20)")
    return problems


# TS 33.501 v19.7 C.4 (pages 258 to 261): profile, ephemeral public key (compressed for B), ciphertext, MAC, plaintext.
VECTORS = (
    ("C.4.3.1", "A", "b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457d", "cb02352410", "cddd9e730ef3fa87",
     "00012080f6"),
    ("C.4.3.2", "A", "977D8B2FDAA7B64AA700D04227D5B440630EA4EC50F9082273A26BB678C92222", "8E358A1582ADB15322C10E515141D2039A",
     "12E1D7783A97F1AC", "766572796C6F6E67757365726E616D6531"),
    ("C.4.4.1", "B", "039AAB8376597021E855679A9778EA0B67396E68C66DF32C0F41E9ACCA2DA9B9D1", "46A33FC271", "6AC7DAE96AA30A4D",
     "00012080F6"),
    ("C.4.4.2", "B", "03759BB22C563D9F4A6B3C1419E543FC2F39D6823F02A9D71162B39399218B244B",
     "BE22D8B9F856A52ED381CD7EAF4CF2D525", "3CDDC61A0A7882EB", "766572796C6F6E67757365726E616D6531"),
)


def self_test() -> int:
    ok = True
    for clause, (pe, profile, private_hex, public_hex) in KEYS.items():
        same = public_of(profile, bytes.fromhex(private_hex)) == bytes.fromhex(public_hex)
        print(f"{clause} {pe}: the public key {'follows' if same else 'DOES NOT follow'} from the private key")
        ok &= same
    private = {"A": bytes.fromhex(KEYS["6.14.5.6.1"][2]), "B": bytes.fromhex(KEYS["6.14.5.6.2"][2])}
    for clause, profile, eph, cipher, mac, plain in VECTORS:
        got, mac_holds = deconceal(profile, private[profile], bytes.fromhex(eph), bytes.fromhex(cipher), bytes.fromhex(mac))
        good = mac_holds and got == bytes.fromhex(plain)
        # One octet of the MAC changed has to be refused.
        bad = bytes.fromhex(mac)
        bad = bytes([bad[0] ^ 1]) + bad[1:]
        _, refused = deconceal(profile, private[profile], bytes.fromhex(eph), bytes.fromhex(cipher), bad)
        print(f"TS 33.501 {clause}: {'as the page has it' if good and not refused else 'FAILED'}")
        ok &= good and not refused
    # The errata: each corrected value is its written digits packed as Figure 9.11.3.4.3a orders them, and the value
    # 8.2.12.1 and 8.2.12.2 (pages 628, 630) write for the same MSIN.
    for (case, number), (page, written, corrected) in ERRATA.items():
        good = bcd_order(written) == corrected == "9134876765"
        print(f"erratum {case} step {number} (page {page}): '{corrected}'H {'is' if good else 'is NOT'} '{written}' in BCD order")
        ok &= good
    return 0 if ok else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        raise SystemExit(self_test())
    print(__doc__)
    raise SystemExit(2)
