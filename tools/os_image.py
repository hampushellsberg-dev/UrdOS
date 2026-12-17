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

"""UrdOS eUICC OS Update images: made, signed, shown and checked (urdos/osupdate.h has the format).

An image is a header of 128 octets and the payload. The header's first 64 octets are signed with ECDSA and SHA-256 on
NIST P-256 by the manufacturer's key; the signature is R || S (urdos/rsp_pki.h). The card's boot code checks the header,
the signature, the rollback version against its floor and the payload's hash before it runs the payload, and the
running card's loader checks the same before it arms an update (core/src/osupdate.c).

  os_image.py keygen <private.pem> (--passphrase-file <file> | --test) a key pair; the private
                                                   key to a new file (0600), encrypted under
                                                   the passphrase or, for a test key alone, in
                                                   the clear; the public point printed
  os_image.py public <private.pem> [--passphrase-file <file>]
  os_image.py make --key <private.pem> [--passphrase-file <file>] --payload <file> --out <image> [--retain] [fields]
                                                   an update; --retain keeps the installed profiles,
                                                   without it the update ends in a factory reset
  os_image.py order --key <private.pem> [--passphrase-file <file>] --eid <32 digits> --running <image> --installs N
                    --out <order> [--kind delete|terminate] [fields]
                                                   a deletion of the installed OS or a terminate (the card
                                                   TERMINATED for good): an image whose payload names the card
                                                   (EID), the running image (its identity) and the installation
                                                   (GET DATA 'FF70' tag '8D'); signed by the bound operational key
  os_image.py rotate --key <root.pem> [--passphrase-file <file>] --eid <32 digits> --running <image> --installs N
                     --rotation N --new-public <hex> --out <order> [fields]
                                                   an OS key rotation: the deletion's payload, the rotation's
                                                   number (above 'FF70' tag '8F') and the new operational
                                                   key's point; signed by the root key at its index
  os_image.py ml-keygen <private.pem> --test [--set 44|65|87] [--seed <hex>]
  os_image.py ml-public <private.pem>
                                                   An ML-DSA test key by OpenSSL 3.5 or newer, and its public
                                                   half; --ml-key on make, order and rotate (with --new-ml-key,
                                                   the new key's ML-DSA half) makes an image of format 2,
                                                   signed with ECDSA and ML-DSA both (urdos/osupdate.h)
  os_image.py show <image>
  os_image.py verify <image> --public <hex> [--public <hex>...] [--target workstation|pico2] [--floor N]
                     [--pq SET:SHA256 ...]

The payload is the firmware as it lies in a slot from the payload's place on (ports/pico2/osboot.h: linked at 0x10400000,
the same octets for either slot), made by the user's build; this tool never builds or converts a firmware. Keys made here
are for tests unless the user makes them: the manufacturer's private key never enters this tree or a session.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import subprocess
import sys
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

MAGIC = b"URDOS-OS"
FORMAT = 1
SIGNED_LEN = 64
HEADER_LEN = 128
KEYS_MAX = 4
FLAG_CIPHERED = 0x01
FLAG_RETAIN = 0x02
FLAG_DELETE = 0x04
FLAG_TERMINATE = 0x08
FLAG_ROTATE = 0x10
ORDER_LEN = 16 + 32 + 4
ROTATE_LEN = ORDER_LEN + 4 + 65
# Format 2, the hybrid image. The same header, format octet 2, and after the payload a trailer: the
# ML-DSA set, the signer's ML-DSA public key, its ML-DSA signature (FIPS 204 Algorithm 2, deterministic)
# over the same 64 signed octets with the context string PQ_CONTEXT. A rotation names the new key's
# point, its ML-DSA set and the SHA-256 of its ML-DSA public key. urdos/osupdate.h has the format.
FORMAT_HYBRID = 2
PQ_CONTEXT = b"URDOS-OS"
ROTATE_HYBRID_LEN = ROTATE_LEN + 1 + 32
# urdos/pq.h URDOS_MLDSA_SET_ROWS: value -> (name, public key, signature), FIPS 204 Table 2.
MLDSA = {1: ("ML-DSA-44", 1312, 2420), 2: ("ML-DSA-65", 1952, 3309), 3: ("ML-DSA-87", 2592, 4627)}
# The DER SubjectPublicKeyInfo of an ML-DSA key: 22 octets (RFC 9881's AlgorithmIdentifier, no parameters) and the key.
SPKI_PREFIX_LEN = 22
# urdos/osupdate.h URDOS_OSU_KEY_ROTATED: the index that names the operational key a rotation brought (the record's).
KEY_ROTATED = 4
# URDOS_OSU_ORDER_ROWS: flag -> (name, payload length, tier); tests/test_os_image.py holds this to the header.
ORDERS = {FLAG_DELETE: ("delete", ORDER_LEN, "operational"), FLAG_TERMINATE: ("terminate", ORDER_LEN, "operational"),
          FLAG_ROTATE: ("rotate", ROTATE_LEN, "root")}
TARGETS = {"workstation": 1, "pico2": 2}
IMPACTS = {"none": 0, "temporary": 1, "permanent": 2}
# The verdicts of urdos/osupdate.h, in its order; verify() answers the first that applies, as urdos_osu_check does.
VERDICTS = ("OK", "SHORT", "READ", "MAGIC", "FORMAT", "TARGET", "CIPHERED", "FLAGS", "IMPACT", "KEY", "LENGTH", "CUT",
            "SIGNATURE", "ROLLBACK", "HASH", "CHECK_FAILED", "ISSUER", "ORDER", "WRITE", "BOUND", "REPLAY", "NO_OS",
            "UNCONFIRMED", "ROOT", "LIFECYCLE", "TERMINATED", "PQ")


def version_octets(text: str) -> bytes:
    parts = [int(p) for p in text.split(".")]
    if len(parts) != 3 or any(p < 0 or p > 255 for p in parts):
        raise ValueError(f"a version is three numbers of 0 to 255: {text!r}")
    return bytes(parts)


def iin_octets(text: str) -> bytes:
    """The IIN, the first 8 digits of the EID (SGP.22 v2.7 page 11), as the EID holds them: 4 octets of BCD."""
    if len(text) != 8 or not text.isdigit():
        raise ValueError(f"an IIN is 8 digits: {text!r}")
    return bytes.fromhex(text)


def public_point(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def passphrase(path: str | None) -> bytes | None:
    if path is None:
        return None
    with open(path, "rb") as f:
        value = f.read().rstrip(b"\r\n")
    if not value:
        raise ValueError("an empty passphrase")
    return value


def load_private(path: str, secret: bytes | None = None) -> ec.EllipticCurvePrivateKey:
    with open(path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=secret)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("the key is no NIST P-256 private key")
    return key


def header_fields(*, target: int, key_index: int, flags: int, impact: int, reboots: int, sgp22: bytes, version: bytes,
                  iin: bytes, rollback: int, payload: bytes, payload_len: int | None = None, fmt: int = FORMAT) -> bytes:
    length = len(payload) if payload_len is None else payload_len
    signed = (MAGIC + bytes([fmt, target, key_index, flags, impact, reboots]) + sgp22 + version + iin
              + struct.pack(">II", rollback, length) + hashlib.sha256(payload).digest())
    assert len(signed) == SIGNED_LEN
    return signed


def sign(key: ec.EllipticCurvePrivateKey, signed: bytes) -> bytes:
    r, s = decode_dss_signature(key.sign(signed, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def openssl(args: list[str], data: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    """OpenSSL 3.5 or newer, the builder's ML-DSA signer; tests/pq_reference.py is the second implementation."""
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=False)


def ml_set_of(spki: bytes) -> int:
    for value, (_, pk_len, _) in MLDSA.items():
        if len(spki) == SPKI_PREFIX_LEN + pk_len:
            return value
    raise ValueError("no ML-DSA public key")


def ml_keygen(set_value: int, seed: bytes | None = None) -> bytes:
    """An ML-DSA private key in PEM (from a 32-octet seed for a test key); refused by an OpenSSL without ML-DSA."""
    args = ["genpkey", "-algorithm", MLDSA[set_value][0]]
    if seed is not None:
        args += ["-pkeyopt", "hexseed:" + seed.hex()]
    done = openssl(args)
    if done.returncode != 0 or b"PRIVATE KEY" not in done.stdout:
        raise ValueError("openssl made no ML-DSA key (OpenSSL 3.5 or newer is needed)")
    return done.stdout


def ml_public(path: str) -> tuple[int, bytes]:
    """The ML-DSA set and raw public key of a private key file."""
    done = openssl(["pkey", "-in", path, "-pubout", "-outform", "DER"])
    if done.returncode != 0:
        raise ValueError(f"no ML-DSA key in {path}")
    set_value = ml_set_of(done.stdout)
    return set_value, done.stdout[SPKI_PREFIX_LEN:]


def ml_sign(path: str, signed: bytes) -> bytes:
    """ML-DSA.Sign, deterministic, with PQ_CONTEXT, by OpenSSL."""
    with tempfile.TemporaryDirectory() as folder:
        message = os.path.join(folder, "m")
        out = os.path.join(folder, "s")
        with open(message, "wb") as f:
            f.write(signed)
        done = openssl(["pkeyutl", "-sign", "-rawin", "-inkey", path, "-in", message, "-out", out, "-pkeyopt",
                        "deterministic:1", "-pkeyopt", "context-string:" + PQ_CONTEXT.decode()])
        if done.returncode != 0:
            raise ValueError("openssl did not sign with ML-DSA")
        with open(out, "rb") as f:
            return f.read()


def ml_verify(set_value: int, public: bytes, signed: bytes, signature: bytes) -> bool:
    """ML-DSA.Verify with PQ_CONTEXT, by OpenSSL, on the raw public key."""
    name, pk_len, _ = MLDSA[set_value]
    oid_last = {1: 0x11, 2: 0x12, 3: 0x13}[set_value]
    algorithm = bytes([0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oid_last])
    bit_string = b"\x03\x82" + struct.pack(">H", pk_len + 1) + b"\x00" + public
    body = algorithm + bit_string
    spki = b"\x30\x82" + struct.pack(">H", len(body)) + body
    assert len(spki) == SPKI_PREFIX_LEN + pk_len, name
    with tempfile.TemporaryDirectory() as folder:
        paths = {n: os.path.join(folder, n) for n in ("k", "m", "s")}
        for n, data in (("k", spki), ("m", signed), ("s", signature)):
            with open(paths[n], "wb") as f:
                f.write(data)
        done = openssl(["pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", paths["k"], "-rawin", "-in", paths["m"],
                        "-sigfile", paths["s"], "-pkeyopt", "context-string:" + PQ_CONTEXT.decode()])
        return done.returncode == 0 and b"Signature Verified Successfully" in done.stdout


def key_identity(point: bytes, set_value: int = 0, public: bytes = b"") -> bytes:
    """urdos_osu_key_identity: SHA-256 of the point, or of the point, the ML-DSA set and the SHA-256 of the ML-DSA key."""
    if not set_value:
        return hashlib.sha256(point).digest()
    return hashlib.sha256(point + bytes([set_value]) + hashlib.sha256(public).digest()).digest()


def make(key: ec.EllipticCurvePrivateKey, payload: bytes, ml_key: str | None = None, **fields: object) -> bytes:
    """An image of format 1, or with `ml_key` (an ML-DSA private key file) of format 2 with its trailer."""
    if ml_key is None:
        signed = header_fields(payload=payload, **fields)  # type: ignore[arg-type]
        return signed + sign(key, signed) + payload
    set_value, public = ml_public(ml_key)
    signed = header_fields(payload=payload, fmt=FORMAT_HYBRID, **fields)  # type: ignore[arg-type]
    return signed + sign(key, signed) + payload + bytes([set_value]) + public + ml_sign(ml_key, signed)


def identity(image: bytes) -> bytes:
    """The image's identity, SHA-256 of its 64 signed octets (urdos_osu_info.id): what a deletion order names."""
    return hashlib.sha256(image[:SIGNED_LEN]).digest()


def eid_octets(text: str) -> bytes:
    if len(text) != 32 or not text.isdigit():
        raise ValueError(f"an EID is 32 digits: {text!r}")
    return bytes.fromhex(text)


def order_payload(eid: bytes, running: bytes, installs: int) -> bytes:
    """A deletion order's payload: the card's EID, the running image's identity, the installation's number."""
    if len(eid) != 16 or len(running) != 32 or not 0 <= installs <= 0xFFFFFFFF:
        raise ValueError("an order is an EID of 16 octets, an identity of 32 and a number")
    return eid + running + struct.pack(">I", installs)


def rotate_payload(eid: bytes, running: bytes, installs: int, rotation: int, point: bytes,
                   ml: tuple[int, bytes] | None = None) -> bytes:
    """A rotation's payload: the deletion's, the rotation's number and the new operational key's point ('04' X Y); for
    format 2 (`ml`, the new key's ML-DSA set and public key) its set and the SHA-256 of its ML-DSA public key."""
    if not 0 <= rotation <= 0xFFFFFFFF or len(point) != 65 or point[0] != 4:
        raise ValueError("a rotation is a number and an uncompressed NIST P-256 point of 65 octets")
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)  # a point on the curve, or ValueError
    payload = order_payload(eid, running, installs) + struct.pack(">I", rotation) + point
    if ml is not None:
        if ml[0] not in MLDSA or len(ml[1]) != MLDSA[ml[0]][1]:
            raise ValueError("an ML-DSA public key of a set of urdos/pq.h")
        payload += bytes([ml[0]]) + hashlib.sha256(ml[1]).digest()
    return payload


def parse(image: bytes) -> dict[str, object]:
    h = image[:HEADER_LEN]
    rollback, length = struct.unpack(">II", h[24:32])
    return {
        "magic": h[0:8], "format": h[8], "target": h[9], "key": h[10], "flags": h[11], "impact": h[12], "reboots": h[13],
        "sgp22": ".".join(str(b) for b in h[14:17]), "version": ".".join(str(b) for b in h[17:20]), "iin": h[20:24].hex(),
        "rollback": rollback, "payload_len": length, "hash": h[32:64].hex(), "signature": h[64:128].hex(),
        "id": identity(image).hex(),
    }


def verify(image: bytes, publics: list[bytes], target: int, floor: int, capacity: int, roots: int = 0,
           pq: list[tuple[int, bytes]] | None = None) -> str:
    """The check of core/src/osupdate.c, written apart from it: the same verdict for the same image. `publics` by key index
    (index 4 the operational key a rotation brought, when given); `roots` the boot code's root indexes as bits; `pq` for a
    hybrid boot code the ML-DSA halves by key index (set, SHA-256 of the public key), None for one of ECDSA alone."""
    if len(image) < HEADER_LEN:
        return "READ"
    f = parse(image)
    if f["magic"] != MAGIC:
        return "MAGIC"
    if f["format"] != (FORMAT if pq is None else FORMAT_HYBRID):
        return "FORMAT"
    if f["target"] not in TARGETS.values() or f["target"] != target:
        return "TARGET"
    flags = int(f["flags"])
    if flags & FLAG_CIPHERED:
        return "CIPHERED"
    if flags not in (0, FLAG_RETAIN) and flags not in ORDERS:
        return "FLAGS"
    if f["impact"] not in IMPACTS.values():
        return "IMPACT"
    key_index = int(f["key"])
    if key_index >= min(len(publics), KEY_ROTATED + 1) or not publics[key_index]:
        return "KEY"
    trailer = 0
    if pq is not None:
        if key_index >= len(pq) or pq[key_index][0] not in MLDSA:
            return "KEY"
        trailer = 1 + MLDSA[pq[key_index][0]][1] + MLDSA[pq[key_index][0]][2]
    is_root = key_index < KEY_ROTATED and bool(roots >> key_index & 1)
    if is_root != (flags in ORDERS and ORDERS[flags][2] == "root"):
        return "ROOT"
    length = int(f["payload_len"])
    order_len = ROTATE_HYBRID_LEN if (pq is not None and flags == FLAG_ROTATE) else ORDERS[flags][1] if flags in ORDERS else 0
    if length == 0 or length > capacity or trailer > capacity - length or (order_len and length != order_len):
        return "LENGTH"
    if length + trailer > len(image) - HEADER_LEN:
        return "CUT"
    signature = image[SIGNED_LEN:HEADER_LEN]
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), publics[key_index])
    try:
        public.verify(der, image[:SIGNED_LEN], ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return "SIGNATURE"
    if pq is not None:
        set_value, pk_hash = pq[key_index]
        at = HEADER_LEN + length
        pk_len = MLDSA[set_value][1]
        public_ml = image[at + 1:at + 1 + pk_len]
        if image[at] != set_value or hashlib.sha256(public_ml).digest() != pk_hash:
            return "PQ"
        if not ml_verify(set_value, public_ml, image[:SIGNED_LEN], image[at + 1 + pk_len:at + trailer]):
            return "PQ"
    if int(f["rollback"]) < floor:
        return "ROLLBACK"
    if hashlib.sha256(image[HEADER_LEN:HEADER_LEN + length]).hexdigest() != f["hash"]:
        return "HASH"
    return "OK"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("keygen")
    p.add_argument("private")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--passphrase-file")
    group.add_argument("--test", action="store_true", help="a test key, written in the clear")
    p = sub.add_parser("public")
    p.add_argument("private")
    p.add_argument("--passphrase-file")
    p = sub.add_parser("ml-keygen", help="an ML-DSA test key: to a new file (0600), in the clear")
    p.add_argument("private")
    p.add_argument("--set", choices=("44", "65", "87"), default="65")
    p.add_argument("--seed", help="32 octets in hex: the same key every time (a test key)")
    p.add_argument("--test", action="store_true", required=True, help="a test key, written in the clear")
    p = sub.add_parser("ml-public", help="the ML-DSA set, public key and its SHA-256 (what the boot code holds)")
    p.add_argument("private")
    p = sub.add_parser("make")
    p.add_argument("--key", required=True)
    p.add_argument("--passphrase-file")
    p.add_argument("--payload", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--key-index", type=int, default=0)
    p.add_argument("--target", choices=sorted(TARGETS), default="pico2")
    p.add_argument("--impact", choices=sorted(IMPACTS), default="temporary")
    p.add_argument("--reboots", type=int, default=1)
    p.add_argument("--sgp22", default="2.7.0")
    p.add_argument("--version", required=True)
    p.add_argument("--iin", required=True)
    p.add_argument("--rollback", type=int, required=True)
    p.add_argument("--retain", action="store_true", help="keep the installed profiles (no factory reset)")
    p.add_argument("--ml-key", help="the signer's ML-DSA key: an image of format 2")
    p = sub.add_parser("order")
    p.add_argument("--key", required=True)
    p.add_argument("--passphrase-file")
    p.add_argument("--eid", required=True)
    p.add_argument("--running", required=True, help="the image the card runs (GET DATA 'FF70' tag '87' is its identity)")
    p.add_argument("--installs", type=int, required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--key-index", type=int, default=0)
    p.add_argument("--target", choices=sorted(TARGETS), default="pico2")
    p.add_argument("--sgp22", default="2.7.0")
    p.add_argument("--iin", required=True)
    p.add_argument("--rollback", type=int, required=True, help="at least the card's floor (GET DATA 'FF70' tag '86')")
    p.add_argument("--kind", choices=("delete", "terminate"), default="delete")
    p.add_argument("--ml-key", help="the signer's ML-DSA key: an order of format 2")
    p = sub.add_parser("rotate")
    p.add_argument("--key", required=True, help="the root key")
    p.add_argument("--passphrase-file")
    p.add_argument("--eid", required=True)
    p.add_argument("--running", required=True)
    p.add_argument("--installs", type=int, required=True)
    p.add_argument("--rotation", type=int, required=True, help="above the card's last (GET DATA 'FF70' tag '8F')")
    p.add_argument("--new-public", required=True, help="the new operational key's point, '04' X Y in hex")
    p.add_argument("--out", required=True)
    p.add_argument("--key-index", type=int, required=True, help="the root key's index in the boot code")
    p.add_argument("--ml-key", help="the root's ML-DSA key: a rotation of format 2")
    p.add_argument("--new-ml-key", help="the new operational key's ML-DSA key file (its public half is named)")
    p.add_argument("--target", choices=sorted(TARGETS), default="pico2")
    p.add_argument("--sgp22", default="2.7.0")
    p.add_argument("--iin", required=True)
    p.add_argument("--rollback", type=int, required=True, help="at least the card's floor (GET DATA 'FF70' tag '86')")
    p = sub.add_parser("show")
    p.add_argument("image")
    p = sub.add_parser("verify")
    p.add_argument("image")
    p.add_argument("--public", action="append", required=True)
    p.add_argument("--target", choices=sorted(TARGETS), default="pico2")
    p.add_argument("--floor", type=int, default=0)
    p.add_argument("--capacity", type=int, default=0x138000 - 0x1000)  # a slot's payload (ports/pico2/osboot.h)
    p.add_argument("--roots", type=int, default=0, help="the boot code's root key indexes as bits (osboot_keys.h OSBOOT_ROOT_KEYS)")
    p.add_argument("--pq", action="append", help="a hybrid boot code: SET:SHA256 of each key's ML-DSA half, in index order")
    args = parser.parse_args(argv)

    if args.command == "keygen":
        key = ec.generate_private_key(ec.SECP256R1())
        secret = passphrase(args.passphrase_file)
        protection = (serialization.BestAvailableEncryption(secret) if secret is not None
                      else serialization.NoEncryption())
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, protection)
        fd = os.open(args.private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        print(public_point(key).hex().upper())
        return 0
    if args.command == "public":
        print(public_point(load_private(args.private, passphrase(args.passphrase_file))).hex().upper())
        return 0
    if args.command == "ml-keygen":
        seed = bytes.fromhex(args.seed) if args.seed else None
        if seed is not None and len(seed) != 32:
            parser.error("a seed is 32 octets")
        pem = ml_keygen({"44": 1, "65": 2, "87": 3}[args.set], seed)
        fd = os.open(args.private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        set_value, public = ml_public(args.private)
        print(f"{MLDSA[set_value][0]} {hashlib.sha256(public).hexdigest().upper()}")
        return 0
    if args.command == "ml-public":
        set_value, public = ml_public(args.private)
        print(f"{MLDSA[set_value][0]} set {set_value} sha256 {hashlib.sha256(public).hexdigest().upper()}")
        print(public.hex().upper())
        return 0
    if args.command == "make":
        if not 0 <= args.key_index <= KEY_ROTATED or not 0 <= args.reboots <= 255 or not 0 <= args.rollback <= 0xFFFFFFFF:
            parser.error("a value out of its range")
        with open(args.payload, "rb") as f:
            payload = f.read()
        if not payload:
            parser.error("an empty payload")
        image = make(load_private(args.key, passphrase(args.passphrase_file)), payload, ml_key=args.ml_key, target=TARGETS[args.target],
                     key_index=args.key_index, flags=FLAG_RETAIN if args.retain else 0, impact=IMPACTS[args.impact], reboots=args.reboots, sgp22=version_octets(args.sgp22),
                     version=version_octets(args.version), iin=iin_octets(args.iin), rollback=args.rollback)
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(image)
        print(f"{len(image)} octets, payload {len(payload)}, sha256 {hashlib.sha256(payload).hexdigest()}")
        return 0
    if args.command in ("order", "rotate"):
        if not 0 <= args.key_index <= KEY_ROTATED or not 0 <= args.rollback <= 0xFFFFFFFF:
            parser.error("a value out of its range")
        with open(args.running, "rb") as f:
            running = identity(f.read())
        if args.command == "rotate":
            if args.key_index == KEY_ROTATED:
                parser.error("a rotation is signed by the root key, a constant of the boot code")
            if (args.ml_key is None) != (args.new_ml_key is None):
                parser.error("a rotation of format 2 names --ml-key and --new-ml-key both")
            new_ml = ml_public(args.new_ml_key) if args.new_ml_key else None
            payload = rotate_payload(eid_octets(args.eid), running, args.installs, args.rotation, bytes.fromhex(args.new_public), new_ml)
            flags = FLAG_ROTATE
        else:
            payload = order_payload(eid_octets(args.eid), running, args.installs)
            flags = FLAG_TERMINATE if args.kind == "terminate" else FLAG_DELETE
        image = make(load_private(args.key, passphrase(args.passphrase_file)), payload, ml_key=args.ml_key, target=TARGETS[args.target],
                     key_index=args.key_index, flags=flags, impact=IMPACTS["permanent"], reboots=1, sgp22=version_octets(args.sgp22),
                     version=bytes(3), iin=iin_octets(args.iin), rollback=args.rollback)
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(image)
        print(f"an order of {len(image)} octets ({ORDERS[flags][0]}) naming {running.hex()}")
        return 0
    with open(args.image, "rb") as f:
        image = f.read()
    if args.command == "show":
        for name, value in parse(image).items():
            print(f"{name}: {value.hex() if isinstance(value, bytes) else value}")
        return 0
    publics = [bytes.fromhex(h) for h in args.public]
    pq = None
    if args.pq:
        pq = [(int(item.split(":")[0]), bytes.fromhex(item.split(":")[1])) for item in args.pq]
    verdict = verify(image, publics, TARGETS[args.target], args.floor, args.capacity, args.roots, pq)
    print(verdict)
    return 0 if verdict == "OK" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
