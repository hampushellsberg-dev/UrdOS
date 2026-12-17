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

"""urdos-build: the signed orders the boot code takes, made with tools/os_image.py.

Built: the first image (it binds its key), an update without RETAIN (a factory reset) and with it, a
reflash of the version that runs (the floor admits an equal rollback version), a deletion (an order
naming the card's EID, the running image and the installation), a terminate (the same order under its
own flag; the card is TERMINATED for good) and an OS key rotation (the same order with a rotation
number and the new operational key's point, signed by the root key). The format is docs/os-orders.md,
one table in urdos/osupdate.h (URDOS_OSU_ORDER_ROWS) and os_image.ORDERS. Every signature is
deterministic (RFC 6979, ECDSA with SHA-256 on P-256), so the same key and inputs make the same octets.
"""
from __future__ import annotations

import hashlib
import pathlib
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

TOOLS = pathlib.Path(__file__).resolve().parent.parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
import os_image  # noqa: E402

KINDS = ("first", "update", "update-retain", "reflash", "delete", "terminate", "rotate")
ORDER_KINDS = ("delete", "terminate", "rotate")


class OrderRefused(Exception):
    pass


def finish(key: ec.EllipticCurvePrivateKey, ml_key: str | None, payload: bytes, **fields: object) -> bytes:
    """The header signed with ECDSA, the payload, and with `ml_key` (an ML-DSA key file) the header of
    format 2 and the trailer: the ML-DSA set, public key and deterministic signature (os_image.py's)."""
    if ml_key is None:
        signed = os_image.header_fields(payload=payload, **fields)  # type: ignore[arg-type]
        return signed + sign(key, signed) + payload
    try:
        set_value, public = os_image.ml_public(ml_key)
        signed = os_image.header_fields(payload=payload, fmt=os_image.FORMAT_HYBRID, **fields)  # type: ignore[arg-type]
        return signed + sign(key, signed) + payload + bytes([set_value]) + public + os_image.ml_sign(ml_key, signed)
    except ValueError as error:
        raise OrderRefused(str(error)) from None


def sign(key: ec.EllipticCurvePrivateKey, signed: bytes) -> bytes:
    r, s = decode_dss_signature(key.sign(signed, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def image(key: ec.EllipticCurvePrivateKey, kind: str, payload: bytes, *, target: int, key_index: int, impact: int,
          reboots: int, sgp22: bytes, version: bytes, iin: bytes, rollback: int, running: bytes | None = None,
          ml_key: str | None = None) -> bytes:
    """An image of `kind`: first, update, update-retain or reflash. A reflash names the image that runs and keeps its
    version and rollback version (the floor admits an equal one; urdos_osu_check ROLLBACK is below the floor alone)."""
    if kind in ORDER_KINDS:
        raise OrderRefused(f"{kind!r} is an order, made by orders.{kind}, not an image")
    if kind not in ("first", "update", "update-retain", "reflash"):
        raise OrderRefused(f"{kind!r} is no image")
    if kind == "reflash":
        if running is None:
            raise OrderRefused("a reflash names the image that runs (its version and rollback version are kept)")
        f = os_image.parse(running)
        if bytes(int(p) for p in str(f["version"]).split(".")) != version or int(f["rollback"]) != rollback:
            raise OrderRefused(f"a reflash keeps the running image's version {f['version']} and rollback {f['rollback']}")
    flags = os_image.FLAG_RETAIN if kind == "update-retain" else 0
    return finish(key, ml_key, payload, target=target, key_index=key_index, flags=flags, impact=impact, reboots=reboots,
                  sgp22=sgp22, version=version, iin=iin, rollback=rollback)


def delete(key: ec.EllipticCurvePrivateKey, *, eid: bytes, running: bytes, installs: int, target: int, key_index: int,
           sgp22: bytes, iin: bytes, rollback: int, ml_key: str | None = None) -> bytes:
    """A deletion of the installed OS: signed by the bound key, at a rollback version at least the floor."""
    payload = os_image.order_payload(eid, os_image.identity(running), installs)
    return finish(key, ml_key, payload, target=target, key_index=key_index, flags=os_image.FLAG_DELETE,
                  impact=os_image.IMPACTS["permanent"], reboots=1, sgp22=sgp22, version=bytes(3), iin=iin, rollback=rollback)


def terminate(key: ec.EllipticCurvePrivateKey, *, eid: bytes, running: bytes, installs: int, target: int, key_index: int,
              sgp22: bytes, iin: bytes, rollback: int, ml_key: str | None = None) -> bytes:
    """A terminate: the deletion's payload under FLAG_TERMINATE, signed by the bound operational key. The
    boot code marks the life-cycle unit TERMINATED and wipes everything; nothing brings the card back."""
    payload = os_image.order_payload(eid, os_image.identity(running), installs)
    return finish(key, ml_key, payload, target=target, key_index=key_index, flags=os_image.FLAG_TERMINATE,
                  impact=os_image.IMPACTS["permanent"], reboots=1, sgp22=sgp22, version=bytes(3), iin=iin, rollback=rollback)


def rotate(root: ec.EllipticCurvePrivateKey, *, eid: bytes, running: bytes, installs: int, rotation: int, new_point: bytes,
           target: int, key_index: int, sgp22: bytes, iin: bytes, rollback: int, ml_key: str | None = None,
           new_ml: tuple[int, bytes] | None = None) -> bytes:
    """An OS key rotation: signed by the root key at its index, it makes `new_point` the operational key. `rotation`
    is above every rotation the card took (its status, tag '8F'); the new key is named by index 4 afterwards."""
    if key_index == os_image.KEY_ROTATED:
        raise OrderRefused("a rotation is signed by the root key, a constant of the boot code, never by index 4")
    if new_point == os_image.public_point(root):
        raise OrderRefused("the root key cannot be made the operational key (the card refuses it, ROOT)")
    try:
        if (ml_key is None) != (new_ml is None):
            raise ValueError("a rotation of format 2 has the root's ML-DSA key and names the new key's")
        payload = os_image.rotate_payload(eid, os_image.identity(running), installs, rotation, new_point, new_ml)
    except ValueError as error:
        raise OrderRefused(str(error)) from None
    return finish(root, ml_key, payload, target=target, key_index=key_index, flags=os_image.FLAG_ROTATE,
                  impact=os_image.IMPACTS["permanent"], reboots=1, sgp22=sgp22, version=bytes(3), iin=iin, rollback=rollback)


def describe(octets: bytes) -> list[str]:
    """What an image or order holds, never a key: kind, target, version, rollback, signer's index, identity."""
    if len(octets) < os_image.HEADER_LEN or octets[:8] != os_image.MAGIC:
        return ["no image of tools/os_image.py (its magic)"]
    f = os_image.parse(octets)
    flags = int(f["flags"])
    kind = {os_image.FLAG_DELETE: "delete order", os_image.FLAG_TERMINATE: "terminate order",
            os_image.FLAG_ROTATE: "key rotation order", os_image.FLAG_RETAIN: "update, profiles retained", 0: "image"}.get(flags, f"flags {flags:#04x}")
    target = {v: k for k, v in os_image.TARGETS.items()}.get(int(f["target"]), f"unknown {f['target']}")
    lines = [f"kind: {kind}", f"target: {target}", f"OS version: {f['version']}", f"SGP.22: {f['sgp22']}",
             f"rollback version: {f['rollback']}", f"signed by the boot code's key {f['key']}", f"IIN: {f['iin']}",
             f"payload: {f['payload_len']} octets, sha256 {str(f['hash']).upper()}", f"identity: {str(f['id']).upper()}"]
    if int(f["format"]) == os_image.FORMAT_HYBRID:
        at = os_image.HEADER_LEN + int(f["payload_len"])
        name = os_image.MLDSA.get(octets[at], ("ML-DSA of no set",))[0] if len(octets) > at else "no trailer"
        lines.append(f"format 2: ECDSA and {name}")
    p = octets[os_image.HEADER_LEN:]
    if flags in (os_image.FLAG_DELETE, os_image.FLAG_TERMINATE) and len(p) >= os_image.ORDER_LEN:
        verb = "deletes" if flags == os_image.FLAG_DELETE else "terminates"
        lines += [f"{verb} on EID {p[:16].hex().upper()} the image {p[16:48].hex().upper()}, installation {int.from_bytes(p[48:52], 'big')}"]
    if flags == os_image.FLAG_ROTATE and len(p) >= os_image.ROTATE_LEN:
        lines += [f"rotates on EID {p[:16].hex().upper()} running {p[16:48].hex().upper()}, installation {int.from_bytes(p[48:52], 'big')}",
                  f"rotation {int.from_bytes(p[52:56], 'big')}, the new operational key's fingerprint {hashlib.sha256(p[56:121]).hexdigest().upper()}"]
    return lines
