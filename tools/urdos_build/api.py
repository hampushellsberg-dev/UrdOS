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

"""urdos-build's library API: the one core under the command line, the shell (--cmd, --stdin), the GUI and
the YggdraSIM module. A configuration goes in; a result comes out as a dictionary that json.dumps takes, with
"ok", "exit" (EXIT_*) and what the call made. Nothing here prints, reads standard input or talks to a board;
a refusal is a result, not an exception. site-docs/configuration/urdos-build.md, "Library API", describes it.

A configuration is given as a pathlib.Path (a TOML file; relative paths in it are taken from its folder), as a str (TOML
text; relative paths from `base`, or the working folder) or as a dict as tomllib reads one (paths from `base`).
"""
from __future__ import annotations

import hashlib
import os
import pathlib
import subprocess
from typing import Any

from . import board, build as buildmod, keys as keymod, orders, plan as planmod
from .config import Checker, Refusal, Refused, load, loads

EXIT_OK = 0        # done
EXIT_REFUSED = 1   # the configuration, an order or a file was refused; the result lists why
EXIT_USAGE = 2     # the call was malformed (a missing argument, an unknown command)
EXIT_FAILED = 3    # a tool or the file system failed (urdos-mkimage not there, a folder that cannot be written)

TREE = pathlib.Path(__file__).resolve().parents[2]
EXAMPLE = TREE / "docs/urdos-build.example.toml"
API_VERSION = 1


def refusal_dict(r: Refusal) -> dict[str, str]:
    return {"where": r.where, "what": r.what, "clause": r.clause, "kind": r.kind}


def refused(refusals: list[Refusal], **extra: Any) -> dict[str, Any]:
    return {"ok": False, "exit": EXIT_REFUSED, "refusals": [refusal_dict(r) for r in refusals], **extra}


def failed(error: BaseException | str, **extra: Any) -> dict[str, Any]:
    return {"ok": False, "exit": EXIT_FAILED, "error": str(error), "refusals": [], **extra}


def source(config: pathlib.Path | str | dict[str, Any], base: pathlib.Path | None) -> tuple[dict[str, Any], Checker]:
    """The configuration and its checker; raises Refused when it does not read."""
    if isinstance(config, pathlib.Path):
        return load(config)
    if isinstance(config, str):
        return loads(config, base or pathlib.Path.cwd())
    if isinstance(config, dict):
        return config, Checker(base=(base or pathlib.Path.cwd()).resolve())
    raise TypeError("a configuration is a pathlib.Path, TOML text or a dict")


def check(config: pathlib.Path | str | dict[str, Any], *, base: pathlib.Path | None = None,
          isdr_keys_card_pending: bool = False) -> dict[str, Any]:
    """Every value held to its clause; nothing read but the configuration and the files it names, nothing written."""
    try:
        data, c = source(config, base)
    except Refused as error:
        return refused(error.refusals)
    plan = planmod.read(data, c, isdr_keys_card_pending=isdr_keys_card_pending)
    if c.refusals:
        return refused(c.refusals)
    return {"ok": True, "exit": EXIT_OK, "refusals": [], "target": plan.target, "isd_r_keys": len(plan.isd_r_keys)}


def build(config: pathlib.Path | str | dict[str, Any], out: pathlib.Path, *, base: pathlib.Path | None = None,
          mkimage: pathlib.Path | None = None, dry_run: bool = False, isdr_keys_card_pending: bool = False,
          write_board: bool = False) -> dict[str, Any]:
    """The whole build into `out` (an empty folder). The board file of a Pico 2 build is made and checked in memory;
    written as out/board.uf2 only when `write_board` is True, which the command line's build alone passes (never the
    GUI, never a test). Nothing is sent to a board."""
    mkimage = mkimage or buildmod.program("urdos-mkimage")
    if not dry_run and not pathlib.Path(mkimage).is_file():
        return failed(f"urdos-mkimage is not at {mkimage}: build it first (meson, ninja)")
    if pathlib.Path(out).resolve().is_relative_to((TREE / "build" / "pico2").resolve()):
        return refused([Refusal("out", "may not be in build/pico2", "the cross builds make an ELF for sizes only")])
    try:
        data, c = source(config, base)
        result = buildmod.build((data, c), pathlib.Path(out), mkimage=pathlib.Path(mkimage), dry_run=dry_run,
                                isdr_keys_card_pending=isdr_keys_card_pending)
    except Refused as error:
        return refused(error.refusals)
    except keymod.KeyProblem as error:
        return refused([Refusal("os.keys", str(error), "register page UX-11")])
    except (OSError, subprocess.SubprocessError) as error:
        return failed(error)
    files = {name: str(path) for name, path in result.files.items()}
    answer: dict[str, Any] = {"ok": True, "exit": EXIT_OK, "refusals": [], "dry_run": dry_run, "files": files,
                              "manifest": result.manifest, "uf2_set": result.uf2_set, "isdr_report": result.isdr_report,
                              "board": None}
    if result.board is not None:
        answer["board"] = {"octets": len(result.board), "sha256": hashlib.sha256(result.board).hexdigest().upper(),
                           "written": None}
        if write_board:
            path = pathlib.Path(out) / "board.uf2"
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(result.board)
            except OSError as error:
                return failed(error, files=files)
            answer["board"]["written"] = str(path)
            files["board"] = str(path)
    return answer


def inspect(path: pathlib.Path) -> dict[str, Any]:
    """What an image, an order, a board file or a store image holds; never a key value."""
    try:
        data = pathlib.Path(path).read_bytes()
    except OSError as error:
        return failed(error)
    if data[:8] == orders.os_image.MAGIC:
        return {"ok": True, "exit": EXIT_OK, "kind": "image or order", "lines": orders.describe(data)}
    if data.startswith(b"urdos-flash "):
        head = data[:64].split(b"\n", 1)[0].decode("ascii", "replace")
        return {"ok": True, "exit": EXIT_OK, "kind": "store image",
                "lines": [f"store image: {head}", f"{len(data)} octets, sha256 {hashlib.sha256(data).hexdigest().upper()}",
                          "its platform: urdos-mkimage --platform <file>"]}
    if len(data) % 512 == 0 and data[:4] == (0x0A324655).to_bytes(4, "little"):
        blocks = len(data) // 512
        lines = [f"board file: {blocks} blocks of tools/uf2.py"]
        lay = planmod.layout.PICO2
        board.uf2_on(lay)
        slot = bytearray()
        for n in range(blocks):
            b = data[n * 512:(n + 1) * 512]
            at = int.from_bytes(b[12:16], "little") - board.uf2.FLASH_BASE
            if lay.slot_0 <= at < lay.slot_0 + 256:
                slot += b[32:32 + 256]
        if slot[:8] == orders.os_image.MAGIC:
            lines += ["slot 0:"] + ["  " + line for line in orders.describe(bytes(slot[:128]))]
        return {"ok": True, "exit": EXIT_OK, "kind": "board file", "lines": lines}
    return refused([Refusal(str(path), "is no image, order, board file or store image of UrdOS", "urdos/osupdate.h")])


def keygen(path: pathlib.Path, *, passphrase_file: pathlib.Path | None = None) -> dict[str, Any]:
    """An OS key (NIST P-256) written once, mode 0600; the answer holds its public point and fingerprint, never the key."""
    try:
        key = keymod.make(pathlib.Path(path), secret=keymod.passphrase(passphrase_file) if passphrase_file else None)
    except FileExistsError:
        return refused([Refusal(str(path), "exists: a key is never written over", "register page UX-10")])
    except keymod.KeyProblem as error:
        return refused([Refusal(str(passphrase_file), str(error), "register page UX-10")])
    except OSError as error:
        return failed(error)
    return {"ok": True, "exit": EXIT_OK, "path": str(path), "public_point": keymod.point(key).hex().upper(),
            "fingerprint": keymod.fingerprint(key)}


def boot_keys(out: pathlib.Path, operational: pathlib.Path, *, operational_index: int = 0, root: pathlib.Path | None = None,
              root_index: int = 1, operational_passphrase_file: pathlib.Path | None = None,
              root_passphrase_file: pathlib.Path | None = None, operational_ml: pathlib.Path | None = None,
              root_ml: pathlib.Path | None = None) -> dict[str, Any]:
    """The boot code's trusted keys (public points) as ports/pico2/osboot_keys.h lays them out,
    for its build. With the tiers' ML-DSA key files also boot-keys-pq.h beside it, as
    ports/pico2/osboot_keys_pq.h lays it out: every tier given has its ML-DSA file, or none has."""
    tiers = [("operational", operational, operational_ml)] + ([("root", root, root_ml)] if root is not None else [])
    if root is None and root_ml is not None:
        return refused([Refusal("root_ml", "is the root's ML-DSA half: name the root key too", "register page UX-13")])
    if len({ml is not None for _tier, _key, ml in tiers}) > 1:
        return refused([Refusal("operational_ml", "and root_ml go together: a hybrid boot code holds both tiers' ML-DSA halves",
                                "register page UX-13")])
    halves: list[tuple[int, bytes] | None] = [None] * 4
    pq_out = out.with_name(out.stem + "-pq" + out.suffix) if operational_ml is not None else None
    if pq_out is not None:
        for tier, _key, ml in tiers:
            try:
                halves[operational_index if tier == "operational" else root_index] = orders.os_image.ml_public(str(ml))
            except (ValueError, OSError) as error:
                return refused([Refusal(f"{tier}_ml", str(error), "register page UX-13")])
        if pq_out.exists():
            return refused([Refusal(str(pq_out), "exists: written once", "urdos-build")])
    points: list[bytes | None] = [None] * 4
    for path, index, secret in ((operational, operational_index, operational_passphrase_file), (root, root_index, root_passphrase_file)):
        if path is None:
            continue
        if not 0 <= index <= 3 or points[index] is not None:
            return refused([Refusal("index", "two keys at one index, or an index outside 0 to 3", "ports/pico2/osboot_keys.h")])
        try:
            points[index] = keymod.point(keymod.load(pathlib.Path(path), "secp256r1", keymod.passphrase(secret) if secret else None))
        except (keymod.KeyProblem, OSError, ValueError) as error:
            return refused([Refusal(str(path), f"is no key of NIST P-256 this tool reads: {error}", "register page UX-11")])
    try:
        pq_text = keymod.boot_keys_pq_header(halves, root_index if root is not None else None) if pq_out is not None else None
    except keymod.KeyProblem as error:
        return refused([Refusal("root_ml", str(error), "register page UX-13")])
    try:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "w", encoding="ascii", newline="\n") as handle:
            handle.write(keymod.boot_keys_header(points, root_index if root is not None else None))
    except FileExistsError:
        return refused([Refusal(str(out), "exists: written once", "urdos-build")])
    except OSError as error:
        return failed(error)
    result = {"ok": True, "exit": EXIT_OK, "path": str(out), "indexes": [i for i, p in enumerate(points) if p is not None]}
    if pq_out is not None and pq_text is not None:
        try:
            fd = os.open(pq_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            with os.fdopen(fd, "w", encoding="ascii", newline="\n") as handle:
                handle.write(pq_text)
        except OSError as error:
            out.unlink(missing_ok=True)  # both headers or neither: the boot code is built with the two together
            return failed(error)
        result["pq_path"] = str(pq_out)
    return result


def order(kind: str, *, key: pathlib.Path, running: pathlib.Path, out: pathlib.Path, rollback: int, key_index: int = 0,
          passphrase_file: pathlib.Path | None = None, eid: str | None = None, installs: int | None = None,
          payload: pathlib.Path | None = None, version: str | None = None, rotation: int | None = None,
          new_key: pathlib.Path | None = None, new_passphrase_file: pathlib.Path | None = None,
          ml_key: pathlib.Path | None = None, new_ml_key: pathlib.Path | None = None) -> dict[str, Any]:
    """A signed order from the image the card runs (docs/os-orders.md): update, update-retain, reflash,
    delete, terminate (signed by the operational key) and rotate (signed by the root key at its index,
    naming the rotation number and the new operational key, a PEM file whose public point is taken)."""
    if kind not in orders.KINDS[1:]:
        return {"ok": False, "exit": EXIT_USAGE, "error": f"no order {kind!r}: one of {', '.join(orders.KINDS[1:])}", "refusals": []}
    try:
        running_octets = pathlib.Path(running).read_bytes()
        f = orders.os_image.parse(running_octets)
        signer = keymod.load(pathlib.Path(key), "secp256r1", keymod.passphrase(passphrase_file) if passphrase_file else None)
    except (keymod.KeyProblem, OSError, ValueError) as error:
        return refused([Refusal("running or key", str(error), "tools/os_image.py")])
    common = dict(target=int(f["target"]), key_index=key_index, sgp22=bytes(int(x) for x in str(f["sgp22"]).split(".")),
                  iin=bytes.fromhex(str(f["iin"])), rollback=rollback)
    # With the signer's ML-DSA key file the order is of format 2 (a hybrid boot code takes no other).
    ml = dict(ml_key=str(ml_key)) if ml_key is not None else {}
    try:
        if kind in orders.ORDER_KINDS:
            if eid is None or installs is None:
                return {"ok": False, "exit": EXIT_USAGE, "error": f"{kind}: eid and installs", "refusals": []}
            if kind == "rotate":
                if rotation is None or new_key is None:
                    return {"ok": False, "exit": EXIT_USAGE, "error": "rotate: rotation and new_key", "refusals": []}
                try:
                    new_point = keymod.point(keymod.load(pathlib.Path(new_key), "secp256r1",
                                                         keymod.passphrase(new_passphrase_file) if new_passphrase_file else None))
                except (keymod.KeyProblem, OSError, ValueError) as error:
                    return refused([Refusal("new_key", str(error), "register page UX-11")])
                try:
                    new_ml = orders.os_image.ml_public(str(new_ml_key)) if new_ml_key is not None else None
                except ValueError as error:
                    return refused([Refusal("new_ml_key", str(error), "register page UX-13")])
                octets = orders.rotate(signer, eid=orders.os_image.eid_octets(eid), running=running_octets, installs=installs,
                                       rotation=rotation, new_point=new_point, new_ml=new_ml, **ml, **common)
            else:
                make = orders.delete if kind == "delete" else orders.terminate
                octets = make(signer, eid=orders.os_image.eid_octets(eid), running=running_octets, installs=installs, **ml, **common)
        else:
            if payload is None:
                return {"ok": False, "exit": EXIT_USAGE, "error": f"{kind}: payload", "refusals": []}
            v = f["version"] if kind == "reflash" else version
            if v is None:
                return {"ok": False, "exit": EXIT_USAGE, "error": f"{kind}: version", "refusals": []}
            octets = orders.image(signer, kind, pathlib.Path(payload).read_bytes(), impact=int(f["impact"]), reboots=int(f["reboots"]),
                                  version=orders.os_image.version_octets(str(v)), running=running_octets, **ml, **common)
    except orders.OrderRefused as error:
        return refused([Refusal(kind, str(error), "register page UX-07")])
    except OSError as error:
        return failed(error)
    try:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as handle:
            handle.write(octets)
    except OSError as error:
        return failed(error)
    return {"ok": True, "exit": EXIT_OK, "path": str(out), "lines": orders.describe(octets)}


# ---- the identity born on the workstation card (tools/urdos_build/card_identity.py) ----

C_CARD_ID = "register page UX-93; core/include/urdos/ecasd.h"


def card_keys(config: pathlib.Path | str | dict[str, Any], base: pathlib.Path | None) -> tuple[bytes | None, dict[str, Any] | None]:
    """The ECASD key set of a configuration of `identity.form = "card"`, or a refusal."""
    try:
        data, c = source(config, base)
    except Refused as error:
        return None, refused(error.refusals)
    plan = planmod.read(data, c)
    if c.refusals:
        return None, refused(c.refusals)
    if plan.identity.get("form") != "card" or "ecasd_keys" not in plan.identity:
        return None, refused([Refusal("identity.form", "is not \"card\" with an ECASD key set: the image holds its eUICC keys", C_CARD_ID)])
    return plan.identity["ecasd_keys"], None


def card_request(store: pathlib.Path, config: pathlib.Path | str | dict[str, Any], curve: str, out: pathlib.Path, *,
                 host: pathlib.Path | None = None, base: pathlib.Path | None = None) -> dict[str, Any]:
    """The card's PKCS#10 request on `curve` ("nist" or "brp") from the workstation card on `store`, written to `out` (DER,
    a file that did not exist); the answer holds its subject and the SHA-256 of its public key, never a private key."""
    from cryptography.hazmat.primitives import serialization

    from . import card_identity

    if curve not in card_identity.CURVE_NUMBER:
        return refused([Refusal("--curve", "is neither nist nor brp", C_CARD_ID)])
    item, why = card_keys(config, base)
    if why is not None:
        return why
    try:
        csr = card_identity.request(host or buildmod.program("urdos-host"), store, item, curve)  # type: ignore[arg-type]
    except card_identity.CardRefused as error:
        return refused([Refusal(str(store), str(error), C_CARD_ID)])
    except (OSError, ValueError) as error:
        return failed(error)
    der = csr.public_bytes(serialization.Encoding.DER)
    try:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as handle:
            handle.write(der)
    except OSError as error:
        return failed(error)
    point = csr.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return {"ok": True, "exit": EXIT_OK, "path": str(out), "subject": csr.subject.rfc4514_string(),
            "public_key_sha256": hashlib.sha256(point).hexdigest().upper(),
            "lines": [f"request on {curve}: {csr.subject.rfc4514_string()}, public key sha256 {hashlib.sha256(point).hexdigest().upper()}"]}


def card_install(store: pathlib.Path, config: pathlib.Path | str | dict[str, Any], certificates: list[pathlib.Path], *,
                 eum: list[pathlib.Path] | None = None, host: pathlib.Path | None = None, base: pathlib.Path | None = None) -> dict[str, Any]:
    """The EUM's certificates of the card's requests (and EUM certificates) into the workstation card on `store`, in one
    sequence that ends its personalisation."""
    from . import card_identity

    item, why = card_keys(config, base)
    if why is not None:
        return why
    try:
        curves = card_identity.install(host or buildmod.program("urdos-host"), store, item,  # type: ignore[arg-type]
                                       [pathlib.Path(p).read_bytes() for p in certificates], [pathlib.Path(p).read_bytes() for p in (eum or [])])
    except card_identity.CardRefused as error:
        return refused([Refusal(str(store), str(error), C_CARD_ID)])
    except (OSError, ValueError) as error:
        return failed(error)
    return {"ok": True, "exit": EXIT_OK, "curves": curves, "lines": [f"certified on {', '.join(curves)}: the card is personalised"]}


def example() -> str:
    """The example configuration's text (test values; every file a PLACEHOLDER path)."""
    return EXAMPLE.read_text(encoding="utf-8")
