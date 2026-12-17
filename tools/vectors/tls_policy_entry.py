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

"""Vectors for tests/test_tls_policy.c: the eIM's TLS trust as an entry holds it, from the module to the policy.

SGP.32 v1.3 clause 2.11.1.1.1 has trustedPublicKeyDataTls [6] a CHOICE of trustedEimPkTls (a SubjectPublicKeyInfo) and
trustedCertificateTls (a Certificate) in a module with AUTOMATIC TAGS, so the stored alternative begins 'A0' or 'A1'
where the PKIX type begins '30' (X.680 (02/2021) clause 31.2.7, X.690 (02/2021) clause 8.14.4). This script has
asn1tools, on the module of the specification library with pySim's RSP and PKIX modules beside it (the same load as
tools/vectors/eim_codec.py), write AddInitialEimRequest values whose one entry carries a certificate or a key of the
policy's test PKI (tests/vectors/tls_policy.inc, read from that file), and checks by hand that the alternative is
what the clauses say: one tag octet changed, the rest of the octets the PKIX type's own. The C test reads each request
with the tree's eim_codec, hands the alternative to urdos_tls_policy_trust_data and asks the policy.

    tools/vectors/tls_policy_entry.py <pySim rsp folder> <SGP.32 v1.3 module> tests/vectors/tls_policy.inc <out.inc>
"""
from __future__ import annotations

import importlib.util
import pathlib
import re
import sys
sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[1]))  # tools/license_header.py
from license_header import C_HEADER  # noqa: E402  (the header a generated file starts with)

HERE = pathlib.Path(__file__).resolve().parent


def eim_codec_script():
    spec = importlib.util.spec_from_file_location("eim_codec_vectors", HERE / "eim_codec.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def arrays(path: pathlib.Path) -> dict[str, bytes]:
    text = path.read_text(encoding="utf-8")
    return {m.group(1): bytes(int(b, 16) for b in re.findall(r"0x([0-9A-F]{2}),", m.group(2)))
            for m in re.finditer(r"static const uint8_t (TLSFX_\w+)\[\d+\] = \{(.*?)\};", text, re.S)}


def der_tlv(tag: int, value: bytes) -> bytes:
    """A value under a one-octet tag, its length in the shortest form (X.690 (02/2021) clause 10.1)."""
    if len(value) < 0x80:
        return bytes([tag, len(value)]) + value
    size = (len(value).bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + len(value).to_bytes(size, "big") + value


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    rsp, module, fixtures, out = (pathlib.Path(a) for a in sys.argv[1:])
    script = eim_codec_script()
    spec, _parsed = script.load(rsp, module)
    fx = arrays(fixtures)
    rows = [
        # (name, alternative, the fixture it carries)
        ("ca", "trustedCertificateTls", "TLSFX_ROOT"),
        ("certificate", "trustedCertificateTls", "TLSFX_LEAF"),
        ("key", "trustedEimPkTls", "TLSFX_LEAF_SPKI"),
        ("intermediate", "trustedCertificateTls", "TLSFX_INTER"),
        ("unusable", "trustedCertificateTls", "TLSFX_LEAF_V1"),
    ]
    lines = [C_HEADER + "/*\n * Made by tools/vectors/tls_policy_entry.py with asn1tools on the SGP.32 v1.3 module (its docstring says how).\n"
             " * AddInitialEimRequest values with one entry each; `fixture` is the PKIX value the entry's trustedPublicKeyDataTls\n"
             " * carries, `alternative` 0 for trustedEimPkTls and 1 for trustedCertificateTls. Not edited by hand.\n */\n"]
    table = []
    for name, alternative, fixture in rows:
        pkix = fx[fixture]
        kind = "SubjectPublicKeyInfo" if alternative == "trustedEimPkTls" else "Certificate"
        value = spec.decode(kind, pkix)
        if bytes(spec.encode(kind, value)) != pkix:
            sys.exit(f"{fixture} does not come back from the PKIX module as it went in")
        config = {"eimId": "2.999.10", "eimFqdn": "eim.example.test", "counterValue": 1,
                  "eimPublicKeyData": ("eimPublicKey", spec.decode("SubjectPublicKeyInfo", fx["TLSFX_LEAF_SPKI"])),
                  "trustedPublicKeyDataTls": (alternative, value)}
        request = bytes(spec.encode("AddInitialEimRequest", {"eimConfigurationDataList": [config]}))
        if spec.decode("AddInitialEimRequest", request)["eimConfigurationDataList"][0]["trustedPublicKeyDataTls"] != (alternative, value):
            sys.exit(f"{name}: the request does not decode to what was encoded")
        # By hand: [6] (explicit, a CHOICE) around the alternative, whose own tag replaces the PKIX type's '30'.
        tag = 0xA0 if alternative == "trustedEimPkTls" else 0xA1
        stored = bytes([tag]) + pkix[1:]
        member = der_tlv(0xA6, stored)
        if pkix[0] != 0x30 or request.count(member) != 1:
            sys.exit(f"{name}: the stored alternative is not '{tag:02X}' and the PKIX octets inside [6]")
        lines.append(f"/* {name}: {alternative} carrying {fixture} */\n")
        lines.append(f"static const uint8_t TLSEN_{name.upper()}[{len(request)}] = {{\n")
        for at in range(0, len(request), 24):
            lines.append("    " + " ".join(f"0x{b:02X}," for b in request[at:at + 24]) + "\n")
        lines.append("};\n")
        table.append(f"    {{ \"{name}\", TLSEN_{name.upper()}, sizeof(TLSEN_{name.upper()}), {0 if tag == 0xA0 else 1}, {fixture}, sizeof({fixture}) }},\n")
    lines.append("typedef struct {\n    const char *name;\n    const uint8_t *request;\n    size_t len;\n    unsigned alternative;\n"
                 "    const uint8_t *fixture;\n    size_t fixture_len;\n} tlsen_row;\n")
    lines.append("static const tlsen_row TLSEN_ROWS[] = {\n" + "".join(table) + "};\n")
    out.write_text("".join(lines), encoding="utf-8")
    print(f"{out}: {len(rows)} requests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
