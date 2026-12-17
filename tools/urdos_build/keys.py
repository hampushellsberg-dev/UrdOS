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

"""urdos-build: private keys, made or imported, and what may be said of them.

A key made here is written once to a new file (O_EXCL) with mode 0600, encrypted under a passphrase when the user
gives a passphrase file; a key is never printed, logged or written into another output: only its public point and
the point's fingerprint (SHA-256 of the uncompressed point, what the boot record binds, urdos/osupdate.h) are
shown. An imported key is held to its curve and length, and to the certificate or public point it is to match.
"""
from __future__ import annotations

import hashlib
import os
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

CURVES = {"secp256r1": ec.SECP256R1, "brainpoolP256r1": ec.BrainpoolP256R1}


class KeyProblem(Exception):
    pass


def passphrase(path: pathlib.Path | None) -> bytes | None:
    if path is None:
        return None
    value = path.read_bytes().rstrip(b"\r\n")
    if not value:
        raise KeyProblem(f"{path} holds an empty passphrase")
    return value


def write_private(path: pathlib.Path, key: ec.EllipticCurvePrivateKey, secret: bytes | None) -> None:
    """A new file of mode 0600 that did not exist (an existing key is never written over)."""
    protection = serialization.BestAvailableEncryption(secret) if secret else serialization.NoEncryption()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, protection)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)


def make(path: pathlib.Path, curve: str = "secp256r1", secret: bytes | None = None) -> ec.EllipticCurvePrivateKey:
    key = ec.generate_private_key(CURVES[curve]())
    write_private(path, key, secret)
    return key


def load(path: pathlib.Path, curve: str, secret: bytes | None = None) -> ec.EllipticCurvePrivateKey:
    """An imported private key, held to its curve and to the 32 octets of a 256-bit scalar."""
    data = path.read_bytes()
    try:
        key = serialization.load_pem_private_key(data, password=secret) if data.lstrip().startswith(b"-----") \
            else serialization.load_der_private_key(data, password=secret)
    except (ValueError, TypeError) as error:
        raise KeyProblem(f"{path} is no private key this tool reads, or its passphrase is wrong ({type(error).__name__})") from None
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise KeyProblem(f"{path} is no elliptic-curve private key")
    if key.curve.name != curve:
        raise KeyProblem(f"{path} is a key on {key.curve.name}, not on {curve}")
    if key.private_numbers().private_value.bit_length() > 256 or key.key_size != 256:
        raise KeyProblem(f"{path} is no key of 256 bits")
    return key


def point(key: ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey) -> bytes:
    public = key.public_key() if isinstance(key, ec.EllipticCurvePrivateKey) else key
    return public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def fingerprint(key: ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey | bytes) -> str:
    """SHA-256 of the uncompressed public point: the boot record's bound key (urdos/osupdate.h, record octets 96 to 127)."""
    return hashlib.sha256(key if isinstance(key, bytes) else point(key)).hexdigest().upper()


def matches(key: ec.EllipticCurvePrivateKey, certificate: x509.Certificate) -> bool:
    public = certificate.public_key()
    return isinstance(public, ec.EllipticCurvePublicKey) and public.curve.name == key.curve.name \
        and public.public_numbers() == key.public_key().public_numbers()


def scalar(key: ec.EllipticCurvePrivateKey) -> bytes:
    """The private scalar in 32 octets, for the card's platform item alone (identity file sk_euicc_*)."""
    return key.private_numbers().private_value.to_bytes(32, "big")


def boot_keys_header(points: list[bytes | None], root_index: int | None = None) -> str:
    """The boot code's trusted keys as ports/pico2/osboot_keys.h holds them, for the user's own build of the boot
    code; the root key's index into OSBOOT_ROOT_KEYS (urdos_osu_trust.roots; none: a boot code of one tier)."""
    if len(points) > 4:
        raise KeyProblem("the boot code holds four keys at most (URDOS_OSU_KEYS_MAX)")
    if root_index is not None and not (0 <= root_index < len(points) and points[root_index] is not None):
        raise KeyProblem("the root key's index holds no key")
    roots = 0 if root_index is None else 1 << root_index
    rows = []
    for p in list(points) + [None] * (4 - len(points)):
        if p is None:
            rows.append("    { URDOS_RSP_CURVE_NONE, { 0u } },")
            continue
        octets = [f"0x{b:02X}u" for b in p]
        lines = [", ".join(octets[i:i + 16]) for i in range(0, len(octets), 16)]
        rows.append("    { URDOS_RSP_CURVE_P256,\n      { " + ",\n        ".join(lines) + " } },")
    return ("/*\n * UrdOS on the Pico 2: the keys the boot code trusts, written by urdos-build (public points only).\n"
            " * Replace ports/pico2/osboot_keys.h with this file for the boot code's build.\n */\n"
            "#ifndef URDOS_PICO2_OSBOOT_KEYS_H\n#define URDOS_PICO2_OSBOOT_KEYS_H\n\n#include \"urdos/osupdate.h\"\n\n"
            "#define OSBOOT_KEYS_ARE_TEST_KEYS 0\n"
            f"#define OSBOOT_ROOT_KEYS 0x{roots:02X}u\n"
            "static const urdos_rsp_public_key OSBOOT_KEYS[URDOS_OSU_KEYS_MAX] = {\n" + "\n".join(rows) + "\n};\n\n#endif\n")


def boot_keys_pq_header(halves: list[tuple[int, bytes] | None], root_index: int | None = None) -> str:
    """The ML-DSA halves of the boot code's keys as ports/pico2/osboot_keys_pq.h holds
    them (set and SHA-256 of the public key by index), and the root's ML-DSA public
    key whole; for a boot code built with URDOS_OSBOOT_HYBRID beside boot-keys.h."""
    import hashlib
    if len(halves) > 4:
        raise KeyProblem("the boot code holds four keys at most (URDOS_OSU_KEYS_MAX)")
    if root_index is not None and not (0 <= root_index < len(halves) and halves[root_index] is not None):
        raise KeyProblem("the root key's index holds no ML-DSA key")

    def octets(data: bytes, indent: str) -> str:
        return (",\n" + indent).join(", ".join(f"0x{b:02X}u" for b in data[i:i + 16]) for i in range(0, len(data), 16))
    rows = []
    for h in list(halves) + [None] * (4 - len(halves)):
        rows.append("    { 0u, { 0u } }," if h is None else
                    "    { " + str(h[0]) + "u,\n      { " + octets(hashlib.sha256(h[1]).digest(), "        ") + " } },")
    root = ("#if OSBOOT_ROOT_KEYS != 0u\n" + (f"static const uint8_t OSBOOT_ROOT_ML_PUBLIC[{len(halves[root_index][1])}] = {{\n    "
            + octets(halves[root_index][1], "    ") + "\n};\n#define OSBOOT_ROOT_ML OSBOOT_ROOT_ML_PUBLIC\n" if root_index is not None else
            "#define OSBOOT_ROOT_ML NULL\n") + "#else\n#define OSBOOT_ROOT_ML NULL\n#endif\n")
    return ("/*\n * UrdOS on the Pico 2: the ML-DSA halves of the keys the boot code trusts, written by urdos-build (public keys only).\n"
            " * Replace ports/pico2/osboot_keys_pq.h with this file and build the boot code with\n"
            " * URDOS_OSBOOT_HYBRID.\n */\n#ifndef URDOS_PICO2_OSBOOT_KEYS_PQ_H\n#define URDOS_PICO2_OSBOOT_KEYS_PQ_H\n\n"
            "#include \"urdos/osupdate.h\"\n\nstatic const urdos_osu_pq_key OSBOOT_PQ_KEYS[URDOS_OSU_KEYS_MAX] = {\n"
            + "\n".join(rows) + "\n};\n" + root + "\n#endif\n")
