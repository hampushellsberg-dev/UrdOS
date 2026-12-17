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

"""UrdOS: the vectors of the UrdOS alternatives delivered through ESipa.

The second way an eIM's UrdOS operation reaches the card: GetEimPackageResponse to the IPAe (SGP.32 v1.3 clause 6.3.2.6),
the IPAe giving the package to the ISD-R in process, and the signed result back in ProvideEimPackageResult (clause
6.3.2.7). The card and eim1 are tools/vectors/esipa.py's (the tests' card, V_ADD, the association token 1); the packages
are signed with eim1's key and the results with the card's in deterministic ECDSA, as that script does, and every
structure of the UrdOS module (asn1/urdos-sgp32-extensions.asn) is encoded by asn1tools with SGP.32 v1.3's module beside
it. GetEimPackageResponse and ProvideEimPackageResult hold the package and the result in their SGP.32 alternatives; their
wrapping is held to asn1tools' encoding of the same messages around an SGP.32 package and result.

Usage:
    urdos_ext_esipa.py <pySim's esim/asn1/rsp folder> <SGP.32-v1.3.asn1> [tests/vectors/urdos_ext_esipa.inc]
    urdos_ext_esipa.py --check <the two inputs> tests/vectors/urdos_ext_esipa.inc
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys

import asn1tools

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
_spec = importlib.util.spec_from_file_location("urdos_esipa_vectors", HERE / "esipa.py")
esipa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(esipa)
pkg = esipa.pkg
codec = pkg.codec
tlv = codec.tlv
MODULE = ROOT / "asn1" / "urdos-sgp32-extensions.asn"
DEFAULTS = {"firstSeconds": 30, "pollSeconds": 3600, "retrySeconds": 60, "waitSeconds": 30, "lostPollSeconds": 60,
            "rollbackAfter": 5, "lossAttempts": 5, "flags": (b"\xe0", 3)}


def build(pysim_rsp: pathlib.Path, sgp32: pathlib.Path) -> str:
    from cryptography.hazmat.primitives.asymmetric import ec

    spec, parsed = codec.load(pysim_rsp, sgp32)
    parsed.update(asn1tools.parse_string(MODULE.read_text(encoding="utf-8")))
    m = asn1tools.compile_dict(parsed, codec="der").modules["UrdosSgp32ExtensionsV1"]
    out = pkg.Out()
    out.lines[0] = esipa.C_HEADER + "/* Written by tools/vectors/urdos_ext_esipa.py; do not edit. */"
    card_key, card_public = pkg.card_keys()[("CARD", "NIST")]
    eim1 = pkg.fixed_key("eim1.example.test", ec.SECP256R1())

    def package(counter: int, kind: str, items: list) -> bytes:
        signed = {"eimId": esipa.EIM_ID, "eidValue": esipa.EID, "counterValue": counter, "euiccPackage": (kind, items)}
        tbs = m["UrdosEuiccPackageSigned"].encode(signed)
        signature = pkg.raw_signature(eim1, tbs + pkg.token_object(esipa.TOKEN))
        return m["UrdosEuiccPackageRequest"].encode({"euiccPackageSigned": signed, "eimSignature": signature})

    def result(counter: int, seq: int, results: list) -> bytes:
        data = {"eimId": esipa.EIM_ID, "counterValue": counter, "seqNumber": seq, "euiccResult": results}
        tbs = m["UrdosEuiccPackageResultDataSigned"].encode(data)
        signature = pkg.raw_signature(card_key, tbs + pkg.token_object(esipa.TOKEN))
        pkg.verify_raw(card_public, tbs + pkg.token_object(esipa.TOKEN), signature)
        return m["UrdosEuiccPackageResult"].encode(("euiccPackageResultSigned", {"euiccPackageResultDataSigned": data, "euiccSignEPR": signature}))

    # The wrapping, held to asn1tools on an SGP.32 package and result: GetEimPackageResponse is 'BF4F' around the request,
    # ProvideEimPackageResult 'BF50' around the EID and the result.
    plain = package(1, "psmoList", [("psmo", ("getRAT", {}))])
    if spec.encode("GetEimPackageResponse", ("euiccPackageRequest", spec.decode("EuiccPackageRequest", plain))) != tlv("BF4F", plain):
        sys.exit("GetEimPackageResponse is not 'BF4F' around EuiccPackageRequest")
    plain_result = result(1, 1, [("result", ("getRATResult", []))])
    provided = spec.encode("ProvideEimPackageResult", {"eidValue": esipa.EID,
                                                      "eimPackageResult": ("euiccPackageResult", spec.decode("EuiccPackageResult", plain_result))})
    if provided != tlv("BF50", tlv("5A", esipa.EID) + plain_result):
        sys.exit("ProvideEimPackageResult is not 'BF50' around the EID and EuiccPackageResult")

    def pair(symbol: str, kind: str, items: list, results: list, comment: str) -> None:
        out.blob(f"U_GOT_{symbol}", tlv("BF4F", package(1, kind, items)), f"GetEimPackageResponse: {comment}, counter 1")
        out.blob(f"U_PROVIDE_{symbol}", tlv("BF50", tlv("5A", esipa.EID) + result(1, 1, results)),
                 f"ProvideEimPackageResult: the signed result of U_GOT_{symbol}, seq 1")

    pair("READ", "ecoList", [("ipaeReadSettings", {})], [("ipaeReadSettingsResult", DEFAULTS)], "ipaeReadSettings")
    pair("SET", "ecoList", [("ipaeSetSettings", {"pollSeconds": 7200})], [("ipaeSetSettingsResult", {"setSettingsResult": 0})],
         "ipaeSetSettings pollSeconds 7200")
    # The tests' card has its profile enabled and no Fallback Profile: fallbackNotAvailable, as ExecuteFallbackMechanism.
    pair("FALLBACK", "psmoList", [("ipaeExecuteFallback", {})], [("ipaeExecuteFallbackResult", 6)], "ipaeExecuteFallback")
    return out.text()


def main(argv: list[str]) -> int:
    check = "--check" in argv
    args = [a for a in argv[1:] if a != "--check"]
    if len(args) not in (2, 3):
        sys.exit(__doc__)
    text = build(pathlib.Path(args[0]), pathlib.Path(args[1]))
    if len(args) == 2:
        sys.stdout.write(text)
        return 0
    target = pathlib.Path(args[2])
    if check:
        if not target.is_file() or target.read_text(encoding="utf-8") != text:
            print(f"{target} is not what this script writes")
            return 1
        print(f"{target}: as written")
        return 0
    target.write_text(text, encoding="utf-8")
    print(f"{target}: {len(text.splitlines())} lines")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
