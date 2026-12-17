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

"""UrdOS tests: eUICC OS Update images signed by Python's cryptography, checked by the card's code and refused by name.

Usage: test_os_image.py <urdos-osu-tool> <scratch folder>

The outside reference is Python's cryptography (ECDSA with SHA-256 on NIST P-256, SHA-256):
tools/os_image.py makes and signs each image with it, the card's check (tests/osu_tool.c over
core/src/osupdate.c) takes or refuses it, and os_image.py's own check, written apart from the card's, has
to give the same verdict. Then the boot code on the flash model with these images in its two slots: a
first install, an update started on trial, an armed one refused for each reason (the bound key, a reset
at the same rollback version, no carry), a deletion order taken and one for another installation refused.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "tools"))

import os_image  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

CAPACITY = 16384 - 1024  # tests/osu_tool.c: the slot less the header's unit
failures = 0
checks = 0


def check(cond: bool, what: str) -> None:
    global failures, checks
    checks += 1
    if not cond:
        failures += 1
        if failures <= 200:
            print(f"FAILED {what}")


def fields(**over: object) -> dict[str, object]:
    base: dict[str, object] = dict(target=1, key_index=0, flags=0, impact=0, reboots=1, sgp22=bytes([2, 7, 0]),
                                   version=bytes([1, 0, 0]), iin=bytes.fromhex("89049032"), rollback=2)
    base.update(over)
    return base


def tool(binary: str, *args: str) -> tuple[int, str]:
    done = subprocess.run([binary, *args], capture_output=True, text=True, timeout=60)
    return done.returncode, done.stdout.strip()


def main() -> int:
    binary, scratch = sys.argv[1], sys.argv[2]
    os.makedirs(scratch, exist_ok=True)
    # Two keys made here, by the outside library; a third that the card does not trust.
    k0, k1, stranger = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    publics = [os_image.public_point(k0), os_image.public_point(k1)]
    keys_hex = [p.hex() for p in publics]
    payload = bytes((i * 7 + 3) & 0xFF for i in range(3000))

    def write(name: str, image: bytes) -> str:
        path = os.path.join(scratch, name)
        with open(path, "wb") as f:
            f.write(image)
        return path

    def resign(image: bytes, key: ec.EllipticCurvePrivateKey) -> bytes:
        signed = image[:os_image.SIGNED_LEN]
        return signed + os_image.sign(key, signed) + image[os_image.HEADER_LEN:]

    good = os_image.make(k0, payload, **fields())  # type: ignore[arg-type]
    cases: list[tuple[str, bytes, int, str, str]] = []
    cases.append(("good", good, 0, "workstation", "OK"))
    cases.append(("good, floor at its rollback version", good, 2, "workstation", "OK"))
    cases.append(("second key", os_image.make(k1, payload, **fields(key_index=1)), 0, "workstation", "OK"))  # type: ignore[arg-type]
    cases.append(("wrong signature: another key", resign(good, stranger), 0, "workstation", "SIGNATURE"))
    cases.append(("wrong signature: the first key's, naming the second",
                  os_image.make(k0, payload, **fields(key_index=1)), 0, "workstation", "SIGNATURE"))  # type: ignore[arg-type]
    broken = bytearray(good)
    broken[100] ^= 0x01
    cases.append(("a signature octet changed", bytes(broken), 0, "workstation", "SIGNATURE"))
    broken = bytearray(good)
    broken[18] ^= 0x01
    cases.append(("a signed field changed after signing", bytes(broken), 0, "workstation", "SIGNATURE"))
    cases.append(("older version", good, 3, "workstation", "ROLLBACK"))
    cases.append(("cut by one octet", good[:-1], 0, "workstation", "CUT"))
    cases.append(("cut to its header", good[:os_image.HEADER_LEN], 0, "workstation", "CUT"))
    cases.append(("cut inside its header", good[:100], 0, "workstation", "READ"))
    cases.append(("nothing", b"", 0, "workstation", "READ"))
    broken = bytearray(good)
    broken[os_image.HEADER_LEN + 1500] ^= 0x40
    cases.append(("a payload octet changed", bytes(broken), 0, "workstation", "HASH"))
    cases.append(("for the Pico 2", good, 0, "pico2", "TARGET"))
    cases.append(("magic", b"X" + good[1:], 0, "workstation", "MAGIC"))
    cases.append(("format 2", good[:8] + b"\x02" + good[9:], 0, "workstation", "FORMAT"))
    cases.append(("ciphered", os_image.make(k0, payload, **fields(flags=1)), 0, "workstation", "CIPHERED"))  # type: ignore[arg-type]
    cases.append(("an undefined flag", os_image.make(k0, payload, **fields(flags=0x80)), 0, "workstation", "FLAGS"))  # type: ignore[arg-type]
    cases.append(("retain the profiles", os_image.make(k0, payload, **fields(flags=os_image.FLAG_RETAIN)), 0, "workstation", "OK"))  # type: ignore[arg-type]
    eid = os_image.eid_octets("89049032123451234512345678901235")
    order = os_image.order_payload(eid, os_image.identity(good), 1)
    cases.append(("a deletion order", os_image.make(k0, order, **fields(flags=os_image.FLAG_DELETE)), 0, "workstation", "OK"))  # type: ignore[arg-type]
    cases.append(("a deletion that keeps the profiles",
                  os_image.make(k0, order, **fields(flags=os_image.FLAG_DELETE | os_image.FLAG_RETAIN)), 0, "workstation", "FLAGS"))  # type: ignore[arg-type]
    cases.append(("a deletion order one octet long", os_image.make(k0, order + b"\x00", **fields(flags=os_image.FLAG_DELETE)), 0,
                  "workstation", "LENGTH"))  # type: ignore[arg-type]
    cases.append(("impact 3", os_image.make(k0, payload, **fields(impact=3)), 0, "workstation", "IMPACT"))  # type: ignore[arg-type]
    cases.append(("key index 2, not given", os_image.make(k0, payload, **fields(key_index=2)), 0, "workstation", "KEY"))  # type: ignore[arg-type]
    cases.append(("payload length 0", os_image.make(k0, payload, **fields(payload_len=0)), 0, "workstation", "LENGTH"))  # type: ignore[arg-type]
    # The terminate and the rotation, and the tiers (key 1 the root: target "workstation:2").
    cases.append(("a terminate order", os_image.make(k0, order, **fields(flags=os_image.FLAG_TERMINATE)), 0, "workstation", "OK"))  # type: ignore[arg-type]
    cases.append(("a terminate that keeps the profiles",
                  os_image.make(k0, order, **fields(flags=os_image.FLAG_TERMINATE | os_image.FLAG_RETAIN)), 0, "workstation", "FLAGS"))  # type: ignore[arg-type]
    cases.append(("a terminate and a deletion at once",
                  os_image.make(k0, order, **fields(flags=os_image.FLAG_TERMINATE | os_image.FLAG_DELETE)), 0, "workstation", "FLAGS"))  # type: ignore[arg-type]
    rotation = os_image.rotate_payload(eid, os_image.identity(good), 1, 1, os_image.public_point(stranger))
    cases.append(("a rotation under the root", os_image.make(k1, rotation, **fields(key_index=1, flags=os_image.FLAG_ROTATE)), 0,
                  "workstation:2", "OK"))  # type: ignore[arg-type]
    cases.append(("a rotation under an operational key", os_image.make(k0, rotation, **fields(flags=os_image.FLAG_ROTATE)), 0,
                  "workstation:2", "ROOT"))  # type: ignore[arg-type]
    cases.append(("a rotation where the boot code holds no root", os_image.make(k1, rotation, **fields(key_index=1, flags=os_image.FLAG_ROTATE)), 0,
                  "workstation", "ROOT"))  # type: ignore[arg-type]
    cases.append(("an image under the root", os_image.make(k1, payload, **fields(key_index=1)), 0, "workstation:2", "ROOT"))  # type: ignore[arg-type]
    cases.append(("a rotation of a deletion's length", os_image.make(k1, order, **fields(key_index=1, flags=os_image.FLAG_ROTATE)), 0,
                  "workstation:2", "LENGTH"))  # type: ignore[arg-type]
    big = bytes(CAPACITY + 1)
    cases.append(("payload past the slot", os_image.make(k0, big, **fields()), 0, "workstation", "LENGTH"))  # type: ignore[arg-type]
    seen: set[str] = set()
    for n, (what, image, floor, target, expected) in enumerate(cases):
        path = write(f"case{n}.img", image)
        code, out = tool(binary, "check", path, target, str(floor), *keys_hex)
        verdict = out.split()[0] if out else "?"
        check(verdict == expected, f"{what}: the card said {out!r}, expected {expected}")
        check(code == (0 if expected == "OK" else 1), f"{what}: exit {code}")
        name, _, roots = target.partition(":")
        ours = os_image.verify(image, publics, os_image.TARGETS[name], floor, CAPACITY, int(roots or 0))
        check(ours == expected, f"{what}: os_image.py said {ours}, expected {expected}")
        seen.add(expected)
    seen |= hybrid_cases(binary, write, k0, k1, payload, eid, good)
    # Every verdict of the check but CHECK_FAILED (the library out of memory) and the loader's three.
    check(seen == set(os_image.VERDICTS) - {"SHORT", "CHECK_FAILED", "ISSUER", "ORDER", "WRITE", "BOUND", "REPLAY", "NO_OS", "UNCONFIRMED",
                                            "LIFECYCLE", "TERMINATED"},
          f"verdicts reached: {sorted(seen)}")

    # The boot code with these images in its slots: slot 0 runs unless the record names slot 1; no carry in the tool's region.
    older = os_image.make(k0, payload[:2000], **fields(version=bytes([1, 0, 0]), rollback=1))  # type: ignore[arg-type]
    newer = os_image.make(k0, payload, **fields(version=bytes([2, 0, 0]), rollback=2))  # type: ignore[arg-type]
    kept = os_image.make(k0, payload, **fields(version=bytes([2, 0, 0]), rollback=2, flags=os_image.FLAG_RETAIN))  # type: ignore[arg-type]
    a, b, r = write("older.img", older), write("newer.img", newer), write("kept.img", kept)
    damaged = write("bad.img", newer[:-1] + bytes([newer[-1] ^ 1]))
    second = write("second.img", os_image.make(k1, payload, **fields(key_index=1, version=bytes([2, 0, 0]), rollback=2,
                                                                    flags=os_image.FLAG_RETAIN)))  # type: ignore[arg-type]
    first_by_k1 = write("k1.img", os_image.make(k1, payload[:2000], **fields(key_index=1, version=bytes([1, 0, 0]), rollback=1)))  # type: ignore[arg-type]
    same = write("same.img", os_image.make(k0, payload[:1000], **fields(version=bytes([1, 0, 1]), rollback=1)))  # type: ignore[arg-type]
    deletion = write("delete.img", os_image.make(k0, os_image.order_payload(eid, os_image.identity(older), 1),
                                                 **fields(flags=os_image.FLAG_DELETE, rollback=1)))  # type: ignore[arg-type]
    other_install = write("delete2.img", os_image.make(k0, os_image.order_payload(eid, os_image.identity(older), 2),
                                                       **fields(flags=os_image.FLAG_DELETE, rollback=1)))  # type: ignore[arg-type]
    runs = [
        ("first install, no OS on the region", (a, "-", "absent", "0", "-"), 0, "RUN 1.0.0 slot 0 INSTALLED OK floor 1"),
        ("first install from slot 1", ("-", a, "absent", "0", "-"), 0, "RUN 1.0.0 slot 1 INSTALLED OK floor 1"),
        ("an update that keeps the profiles, started on trial", (a, r, "1", "1", "0"), 0, "RUN 2.0.0 slot 1 trial NONE OK floor 1"),
        ("an update that resets, with no carry put aside", (a, b, "1", "1", "0"), 0, "RUN 1.0.0 slot 0 REFUSED WRITE floor 1"),
        ("older armed", (r, a, "1", "2", "0"), 0, "RUN 2.0.0 slot 0 REFUSED ROLLBACK floor 2"),
        ("stranger's armed", (a, write("stranger.img", resign(kept, stranger)), "1", "1", "0"), 0,
         "RUN 1.0.0 slot 0 REFUSED SIGNATURE floor 1"),
        ("cut armed", (a, write("cut.img", kept[:-200]), "1", "1", "0"), 0, "RUN 1.0.0 slot 0 REFUSED HASH floor 1"),
        ("an update under the second key, the OS bound to the first", (a, second, "1", "1", "0"), 0,
         "RUN 1.0.0 slot 0 REFUSED BOUND floor 1"),
        ("a reset at the running rollback version", (a, same, "1", "1", "0"), 0, "RUN 1.0.0 slot 0 REFUSED REPLAY floor 1"),
        ("the running image damaged, none before it", (damaged, "-", "0", "2", "0"), 1, "NONE HASH NONE OK floor 2"),
        ("nothing at all", ("-", "-", "absent", "0", "-"), 1, "NONE MAGIC NONE OK floor 0"),
        ("the running image older than the floor", (a, "-", "0", "2", "0"), 1, "NONE ROLLBACK NONE OK floor 2"),
        ("an image under another key than the bound one", (first_by_k1, "-", "0", "0", "-"), 1, "NONE BOUND NONE OK floor 0"),
        ("a deletion order: everything wiped, nothing runs", (a, deletion, "1", "1", "0"), 1, "NONE MAGIC DELETED OK floor 0"),
        ("an order for another installation", (a, other_install, "1", "1", "0"), 0, "RUN 1.0.0 slot 0 REFUSED REPLAY floor 1"),
    ]
    for what, args, code_expected, expected in runs:
        code, out = tool(binary, "boot", *args, *keys_hex)
        check(out == expected and code == code_expected, f"{what}: {out!r} exit {code}, expected {expected!r}")
    # The command line as the user runs it: a key under a passphrase, its public point, an image made with it.
    script = os.path.join(os.path.dirname(HERE), "tools", "os_image.py")
    secret = os.path.join(scratch, "passphrase")
    with open(secret, "w") as f:
        f.write("test passphrase\n")
    pem = os.path.join(scratch, "maker.pem")
    if os.path.exists(pem):
        os.remove(pem)
    made = subprocess.run([sys.executable, script, "keygen", pem, "--passphrase-file", secret], capture_output=True, text=True, timeout=60)
    point = made.stdout.strip()
    with open(pem, "rb") as f:
        check(b"ENCRYPTED PRIVATE KEY" in f.read(), "keygen wrote the key in the clear")
    check(oct(os.stat(pem).st_mode & 0o777) == "0o600", "keygen's file is not 0600")
    shown = subprocess.run([sys.executable, script, "public", pem, "--passphrase-file", secret], capture_output=True, text=True, timeout=60)
    check(shown.stdout.strip() == point and len(point) == 130, f"public {shown.stdout.strip()!r} against keygen's {point!r}")
    refused = subprocess.run([sys.executable, script, "public", pem], capture_output=True, text=True, timeout=60)
    check(refused.returncode != 0, "the key read without its passphrase")
    payload_file = write("payload.bin", payload)
    image_file = os.path.join(scratch, "cli.img")
    if os.path.exists(image_file):
        os.remove(image_file)
    built = subprocess.run([sys.executable, script, "make", "--key", pem, "--passphrase-file", secret, "--payload", payload_file,
                            "--out", image_file, "--target", "workstation", "--version", "3.0.0", "--iin", "89049032",
                            "--rollback", "4"], capture_output=True, text=True, timeout=60)
    check(built.returncode == 0, f"make: {built.stderr.strip()!r}")
    code, out = tool(binary, "check", image_file, "workstation", "4", point)
    check(code == 0 and out.startswith("OK"), f"the CLI's image: {out!r}")
    with open(image_file, "rb") as f:
        made_image = f.read()
    check(made_image[11] == 0, "make without --retain set a flag")
    kept_file = os.path.join(scratch, "cli-kept.img")
    order_file = os.path.join(scratch, "cli-order.img")
    for path in (kept_file, order_file):
        if os.path.exists(path):
            os.remove(path)
    built = subprocess.run([sys.executable, script, "make", "--key", pem, "--passphrase-file", secret, "--payload", payload_file,
                            "--out", kept_file, "--target", "workstation", "--version", "3.0.1", "--iin", "89049032",
                            "--rollback", "4", "--retain"], capture_output=True, text=True, timeout=60)
    check(built.returncode == 0, f"make --retain: {built.stderr.strip()!r}")
    with open(kept_file, "rb") as f:
        check(f.read()[11] == os_image.FLAG_RETAIN, "make --retain did not set RETAIN")
    built = subprocess.run([sys.executable, script, "order", "--key", pem, "--passphrase-file", secret, "--eid",
                            "89049032123451234512345678901235", "--running", image_file, "--installs", "3", "--out", order_file,
                            "--target", "workstation", "--iin", "89049032", "--rollback", "4"], capture_output=True, text=True, timeout=60)
    check(built.returncode == 0, f"order: {built.stderr.strip()!r}")
    with open(order_file, "rb") as f:
        made_order = f.read()
    check(made_order[11] == os_image.FLAG_DELETE and made_order[os_image.HEADER_LEN:] ==
          os_image.order_payload(eid, os_image.identity(made_image), 3), "the order's payload")
    code, out = tool(binary, "check", order_file, "workstation", "4", point)
    check(code == 0 and out.startswith("OK"), f"the CLI's order: {out!r}")
    tables()
    print(f"{checks} checks, {failures} failed")
    return 0 if failures == 0 else 1


def hybrid_cases(binary: str, write, k0: ec.EllipticCurvePrivateKey, k1: ec.EllipticCurvePrivateKey, payload: bytes,
                 eid: bytes, good: bytes) -> set[str]:
    """Images of format 2, ECDSA and ML-DSA both, signed by os_image.py (OpenSSL's ML-DSA), checked by the
    card's code and by os_image.py's own check, and their ML-DSA signatures held to tests/pq_reference.py, the
    second implementation of FIPS 204. Without an OpenSSL that has ML-DSA the cases are skipped, and so is PQ."""
    import shutil
    import tempfile
    import pq_reference
    seen: set[str] = set()
    if shutil.which("openssl") is None or b"ML-DSA-65" not in os_image.openssl(["list", "-signature-algorithms"]).stdout:
        print("hybrid images skipped: no openssl with ML-DSA")
        return {"PQ"}
    folder = tempfile.mkdtemp(prefix="pq-", dir=os.path.dirname(write("probe", b"")))
    ml = []
    for n in range(3):
        path = os.path.join(folder, f"ml{n}.pem")
        with open(path, "wb") as f:
            f.write(os_image.ml_keygen(2, bytes([0x51, n]) + bytes(30)))
        ml.append((path, os_image.ml_public(path)))
    publics = [os_image.public_point(k0), os_image.public_point(k1)]
    keys_arg = [f"{p.hex()}/{ml[i][1][0]}/{ml[i][1][1].hex()}" for i, p in enumerate(publics)]
    pq = [(ml[i][1][0], hashlib.sha256(ml[i][1][1]).digest()) for i in range(2)]
    trailer = 1 + 1952 + 3309
    hgood = os_image.make(k0, payload, ml_key=ml[0][0], **fields())  # type: ignore[arg-type]
    check(len(hgood) == len(good) + trailer and hgood[8] == 2, "a hybrid image's length and format")
    at = os_image.HEADER_LEN + len(payload)
    # The ML-DSA signature OpenSSL made, held to the second implementation; and one octet of it changed.
    sig = hgood[at + 1 + 1952:]
    check(pq_reference.mldsa_verify(ml[0][1][1], hgood[:64], sig, os_image.PQ_CONTEXT, "ML-DSA-65"), "pq_reference verifies OpenSSL's")
    check(not pq_reference.mldsa_verify(ml[0][1][1], hgood[:64], sig[:-1] + bytes([sig[-1] ^ 1]), os_image.PQ_CONTEXT, "ML-DSA-65"),
          "pq_reference refuses a changed signature")
    check(sig == pq_reference.mldsa_sign(pq_reference.mldsa_keygen(bytes([0x51, 0]) + bytes(30), "ML-DSA-65")[1], hgood[:64],
                                         os_image.PQ_CONTEXT, bytes(32), "ML-DSA-65"),
          "OpenSSL's deterministic signature is pq_reference's")

    def flip(image: bytes, i: int, bit: int = 1) -> bytes:
        return image[:i] + bytes([image[i] ^ bit]) + image[i + 1:]

    other_pk = os_image.make(k0, payload, ml_key=ml[1][0], **fields())  # type: ignore[arg-type]
    rotation = os_image.rotate_payload(eid, os_image.identity(hgood), 1, 1, os_image.public_point(k0), ml[2][1])
    cases = [
        ("hybrid: good", hgood, "workstation", "OK"),
        ("hybrid: the first format under a hybrid boot code", good, "workstation", "FORMAT"),
        ("hybrid: the trailer's set", flip(hgood, at, 3), "workstation", "PQ"),
        ("hybrid: an octet of the trailer's key", flip(hgood, at + 100), "workstation", "PQ"),
        ("hybrid: an octet of the ML-DSA signature", flip(hgood, at + 1 + 1952 + 2000), "workstation", "PQ"),
        ("hybrid: another key's ML-DSA half", other_pk, "workstation", "PQ"),
        ("hybrid: an octet of the ECDSA signature", flip(hgood, 70), "workstation", "SIGNATURE"),
        ("hybrid: the trailer cut by one octet", hgood[:-1], "workstation", "CUT"),
        ("hybrid: payload and trailer past the slot",
         os_image.make(k0, bytes(CAPACITY - trailer + 1), ml_key=ml[0][0], **fields()), "workstation", "LENGTH"),  # type: ignore[arg-type]
        ("hybrid: a rotation under the root", os_image.make(k1, rotation, ml_key=ml[1][0], **fields(key_index=1, flags=os_image.FLAG_ROTATE)),
         "workstation:2", "OK"),  # type: ignore[arg-type]
        ("hybrid: a rotation of the first format's length",
         os_image.make(k1, rotation[:os_image.ROTATE_LEN], ml_key=ml[1][0], **fields(key_index=1, flags=os_image.FLAG_ROTATE)),
         "workstation:2", "LENGTH"),  # type: ignore[arg-type]
    ]
    for n, (what, image, target, expected) in enumerate(cases):
        path = write(f"hybrid{n}.img", image)
        code, out = tool(binary, "check", path, target, "0", *keys_arg)
        verdict = out.split()[0] if out else "?"
        check(verdict == expected, f"{what}: the card said {out!r}, expected {expected}")
        name, _, roots = target.partition(":")
        ours = os_image.verify(image, publics, os_image.TARGETS[name], 0, CAPACITY, int(roots or 0), pq)
        check(ours == expected, f"{what}: os_image.py said {ours}, expected {expected}")
        seen.add(expected)
    # A hybrid image under a boot code of ECDSA alone: FORMAT, both checks.
    path = write("hybrid-plain.img", hgood)
    code, out = tool(binary, "check", path, "workstation", "0", *[p.hex() for p in publics])
    check(out.startswith("FORMAT") and os_image.verify(hgood, publics, 1, 0, CAPACITY) == "FORMAT", f"hybrid under ECDSA alone: {out!r}")
    # The fingerprint an installation is bound to, as the card has it (urdos_osu_key_identity).
    check(os_image.key_identity(publics[0], 2, ml[0][1][1]) ==
          hashlib.sha256(publics[0] + b"\x02" + hashlib.sha256(ml[0][1][1]).digest()).digest(), "key_identity")
    return seen


def tables() -> None:
    """os_image.py's verdicts and orders held to urdos/osupdate.h row by row (one table of orders)."""
    import re
    header = open(os.path.join(os.path.dirname(HERE), "core", "include", "urdos", "osupdate.h"), encoding="utf-8").read()
    block = header[header.index("#define URDOS_OSU_VERDICT_ROWS"):header.index("} urdos_osu_verdict;")]
    names = tuple(re.findall(r"\bX\((\w+), \"", block))
    check(names == os_image.VERDICTS, f"os_image.VERDICTS is urdos/osupdate.h's list: {names}")
    block = header[header.index("#define URDOS_OSU_ORDER_ROWS"):header.index("#define URDOS_OSU_FLAG_ORDERS")]
    rows = re.findall(r"X\((\w+), URDOS_OSU_FLAG_(\w+), URDOS_OSU_(\w+), URDOS_OSU_TIER_(\w+),", block)
    lengths = {"ORDER_LEN": os_image.ORDER_LEN, "ROTATE_LEN": os_image.ROTATE_LEN}
    flags = {"DELETE": os_image.FLAG_DELETE, "TERMINATE": os_image.FLAG_TERMINATE, "ROTATE": os_image.FLAG_ROTATE}
    ours = {flag: (name, length, tier) for flag, (name, length, tier) in os_image.ORDERS.items()}
    theirs = {flags[flag]: (name.lower(), lengths[length], tier.lower()) for name, flag, length, tier in rows}
    check(len(rows) == 3 and ours == theirs, f"os_image.ORDERS is URDOS_OSU_ORDER_ROWS: {theirs}")
    check(os_image.KEY_ROTATED == 4 and "#define URDOS_OSU_KEY_ROTATED URDOS_OSU_KEYS_MAX" in header and
          "#define URDOS_OSU_KEYS_MAX 4u" in header, "the rotated key's index")


if __name__ == "__main__":
    sys.exit(main())
