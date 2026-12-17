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

"""UrdOS tests: the second implementation (tests/pq_reference.py) held to NIST's ACVP vectors and to OpenSSL 3.5.

  test_pq_reference.py [<json-files folder>]

The folder holds NIST's ACVP-Server gen-val/json-files (the five FIPS 203 and FIPS 204 folders,
internalProjection.json each); by default the folder URDOS_PQ_VECTORS names. Every keyGen case, every
encapsulation, decapsulation and key-check case, every sigVer and sigGen case of the external pure interface
and of the internal one without an external mu (the hedged sigGen cases with the rnd NIST drew). Pre-hash and
external-mu groups are counted as skipped: nothing here uses them. Then OpenSSL (the `openssl` on PATH, 3.5 or
newer) on keys from fixed seeds: its public keys, its signatures verified here, ours verified by it, its
encapsulations decapsulated here and ours by it. A case that cannot run is counted as skipped, never as passed.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pq_reference as pq  # noqa: E402

DEFAULT = os.environ.get("URDOS_PQ_VECTORS") or "/nonexistent/URDOS_PQ_VECTORS"
checks = failures = skipped = 0


def check(ok: bool, what: str) -> None:
    global checks, failures
    checks += 1
    if not ok:
        failures += 1
        if failures <= 50:
            print("FAILED", what)


def groups(folder: str, name: str):
    with open(os.path.join(folder, name, "internalProjection.json"), encoding="ascii") as f:
        for g in json.load(f)["testGroups"]:
            yield g


def h(text: str) -> bytes:
    return bytes.fromhex(text)


def acvp(folder: str) -> None:
    global skipped
    for g in groups(folder, "ML-KEM-keyGen-FIPS203"):
        for t in g["tests"]:
            ek, dk = pq.mlkem_keygen(h(t["d"]), h(t["z"]), g["parameterSet"])
            check(ek == h(t["ek"]) and dk == h(t["dk"]), f"ML-KEM keyGen {t['tcId']}")
    for g in groups(folder, "ML-KEM-encapDecap-FIPS203"):
        p, fn = g["parameterSet"], g["function"]
        for t in g["tests"]:
            if fn == "encapsulation":
                key, c = pq.mlkem_encaps(h(t["ek"]), h(t["m"]), p)
                check(key == h(t["k"]) and c == h(t["c"]), f"ML-KEM encaps {t['tcId']}")
            elif fn == "decapsulation":
                check(pq.mlkem_decaps(h(t["dk"]), h(t["c"]), p) == h(t["k"]), f"ML-KEM decaps {t['tcId']}")
            elif fn == "encapsulationKeyCheck":
                check(pq.mlkem_ek_valid(h(t["ek"]), p) == t["testPassed"], f"ML-KEM ek check {t['tcId']}")
            else:
                check(pq.mlkem_dk_valid(h(t["dk"]), p) == t["testPassed"], f"ML-KEM dk check {t['tcId']}")
    for g in groups(folder, "ML-DSA-keyGen-FIPS204"):
        for t in g["tests"]:
            pk, sk = pq.mldsa_keygen(h(t["seed"]), g["parameterSet"])
            check(pk == h(t["pk"]) and sk == h(t["sk"]), f"ML-DSA keyGen {t['tcId']}")
    for g in groups(folder, "ML-DSA-sigVer-FIPS204"):
        p = g["parameterSet"]
        for t in g["tests"]:
            if g["signatureInterface"] == "external" and g["preHash"] == "pure":
                ok = pq.mldsa_verify(h(t["pk"]), h(t["message"]), h(t["signature"]), h(t["context"]), p)
            elif g["signatureInterface"] == "internal" and not g["externalMu"]:
                ok = pq.mldsa_verify_internal(h(t["pk"]), h(t["message"]), h(t["signature"]), p)
            else:
                skipped += 1
                continue
            check(ok == t["testPassed"], f"ML-DSA sigVer {t['tcId']} ({t.get('reason')})")
    for g in groups(folder, "ML-DSA-sigGen-FIPS204"):
        p = g["parameterSet"]
        pure = g["signatureInterface"] == "external" and g["preHash"] == "pure"
        internal = g["signatureInterface"] == "internal" and not g["externalMu"]
        if not pure and not internal:
            skipped += len(g["tests"])
            continue
        for t in g["tests"]:
            rnd = bytes(32) if g["deterministic"] else h(t["rnd"])
            if pure:
                sig = pq.mldsa_sign(h(t["sk"]), h(t["message"]), h(t["context"]), rnd, p)
            else:
                sig = pq.mldsa_sign_internal(h(t["sk"]), h(t["message"]), rnd, p)
            check(sig == h(t["signature"]), f"ML-DSA sigGen {t['tcId']}")


def openssl(args: list[str], data: bytes | None = None) -> bytes:
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


def outside() -> None:
    global skipped
    listed = subprocess.run(["openssl", "list", "-signature-algorithms"], capture_output=True, check=False).stdout if shutil.which("openssl") else b""
    if b"ML-DSA-65" not in listed:  # none, one before 3.5, or another program of that name (LibreSSL has no list)
        print("skipped: no openssl with ML-DSA")
        skipped += 1
        return
    with tempfile.TemporaryDirectory() as tmp:
        for name in pq.MLDSA:
            seed = bytes(range(32))
            key = os.path.join(tmp, name + ".pem")
            openssl(["genpkey", "-algorithm", name, "-pkeyopt", "hexseed:" + seed.hex(), "-out", key])
            pk_len = pq.d_sizes(name)[0]
            pk_ossl = openssl(["pkey", "-in", key, "-pubout", "-outform", "DER"])[-pk_len:]
            pk, sk = pq.mldsa_keygen(seed, name)
            check(pk == pk_ossl, f"{name} public key as OpenSSL's")
            msg = os.path.join(tmp, "m")
            with open(msg, "wb") as f:
                f.write(b"URDOS test message for " + name.encode())
            for ctx in (b"", b"URDOS-OS"):
                sig_path = os.path.join(tmp, "s")
                opts = ["-pkeyopt", "deterministic:1"] + (["-pkeyopt", "context-string:" + ctx.decode()] if ctx else [])
                openssl(["pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", msg, "-out", sig_path, *opts])
                with open(sig_path, "rb") as f:
                    sig_ossl = f.read()
                with open(msg, "rb") as f:
                    m = f.read()
                check(pq.mldsa_verify(pk, m, sig_ossl, ctx, name), f"{name} OpenSSL's signature verified here")
                ours = pq.mldsa_sign(sk, m, ctx, bytes(32), name)
                check(ours == sig_ossl, f"{name} deterministic signature as OpenSSL's")
                bad = bytearray(ours)
                bad[-1 - pq.MLDSA[name][4]] ^= 1
                check(not pq.mldsa_verify(pk, m, bytes(bad), ctx, name), f"{name} a changed hint refused")
        for name in pq.MLKEM:
            d, z = bytes(range(32)), bytes(range(32, 64))
            key = os.path.join(tmp, name + ".pem")
            openssl(["genpkey", "-algorithm", name, "-pkeyopt", "hexseed:" + (d + z).hex(), "-out", key])
            ek, dk = pq.mlkem_keygen(d, z, name)
            ek_ossl = openssl(["pkey", "-in", key, "-pubout", "-outform", "DER"])[-len(ek):]
            check(ek == ek_ossl, f"{name} encapsulation key as OpenSSL's")
            pub = os.path.join(tmp, name + ".pub")
            openssl(["pkey", "-in", key, "-pubout", "-out", pub])
            ct, sec = os.path.join(tmp, "ct"), os.path.join(tmp, "ss")
            openssl(["pkeyutl", "-encap", "-pubin", "-inkey", pub, "-out", ct, "-secret", sec])
            with open(ct, "rb") as f:
                c = f.read()
            with open(sec, "rb") as f:
                ss = f.read()
            check(pq.mlkem_decaps(dk, c, name) == ss, f"{name} OpenSSL's encapsulation decapsulated here")
            k2, c2 = pq.mlkem_encaps(ek, bytes(range(100, 132)), name)
            with open(ct, "wb") as f:
                f.write(c2)
            openssl(["pkeyutl", "-decap", "-inkey", key, "-in", ct, "-secret", sec])
            with open(sec, "rb") as f:
                check(f.read() == k2, f"{name} our encapsulation decapsulated by OpenSSL")


def main() -> int:
    folder = sys.argv[1] if len(sys.argv) > 1 else DEFAULT
    if os.path.isdir(folder):
        acvp(folder)
    else:
        print(f"skipped: no ACVP vectors at {folder}")
        skipped_add = 1
        globals()["skipped"] += skipped_add
    outside()
    print(f"pq reference: {checks} checks, {failures} failed, {skipped} skipped")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
