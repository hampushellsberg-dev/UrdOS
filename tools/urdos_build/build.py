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

"""urdos-build: a configuration turned into the signed OS image, the store image and the board file.

The store image is written by the card's own code alone: urdos-mkimage --flash runs the core's creation
functions on a provisioning script and an identity folder. This module writes that script and folder into
a private working folder (mode 0700, its files 0600, removed when the build ends, whatever the outcome),
and never shows a line of either: they hold private keys. The outputs go to the folder the user names:

  store.flash      the store image (urdos-mkimage --flash <geometry> ...), its header line, store and life-cycle unit
  os-image.urdos   the signed OS image (tools/os_image.py's format)
  boot-keys.h      the boot code's trusted keys as public points, for the user's build of the boot code
  manifest.txt     what the build holds: never a key value
  board.uf2        (pico2, written by the command line alone) the board file of tools/uf2.py --os-update
  firmware.region  (workstation) the OS update region urdos-host --firmware takes
"""
from __future__ import annotations

import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Any

from . import board, identity, keys as keymod, orders, plan as planmod
from .config import Checker, Refusal, Refused, load

TREE = pathlib.Path(__file__).resolve().parent.parent.parent
PYSIM_PYTHON = pathlib.Path(os.environ.get("URDOS_PYSIM_PYTHON") or "/nonexistent/URDOS_PYSIM_PYTHON")


@dataclass
class Result:
    files: dict[str, pathlib.Path] = field(default_factory=dict)
    board: bytes | None = None
    manifest: list[str] = field(default_factory=list)
    uf2_set: list[str] = field(default_factory=list)
    isdr_report: str | None = None  # urdos-mkimage's line on the ISD-R's key lines


def private_file(path: pathlib.Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def key_lines(c: Checker, keys: list[planmod.DomainKey], owner: str = "isda") -> list[str]:
    """The ISD-A's keys as provisioning lines of owner=isda (ports/host/provision.c op_key, op_key_record): the card's own
    urdos_sd_key_put and urdos_sd_record_profile put them, as they do a PE-SecurityDomain's."""
    lines = []
    for i, k in enumerate(keys):
        where = f"{'isd_a' if owner == 'isda' else 'isd_r'}.keys[{i}]"
        record = 0x18 <= k.version <= 0x1F or 0x40 <= k.version <= 0x4F or 0x70 <= k.version <= 0x7F
        head = f"key owner={owner} sd=0 version={k.version:02X} id={k.identifier:02X}"
        access = f" access={k.access:02X}" if k.access is not None else ""
        if record:
            if k.counter is not None:
                c.refuse(f"{where}.counter", "a key record has no counter", planmod.C_TPCS)
            types = ",".join(f"{p.type:02X}" for p in k.components)
            data = ",".join(p.data.hex().upper() for p in k.components)
            usage = f" usage={k.usage.hex().upper()}" if k.usage is not None else ""
            lines.append(f"{head} type={types} data={data}{usage}{access}")
            continue
        if k.usage is not None:
            c.refuse(f"{where}.key_usage_qualifier", "the card keeps no keyUsageQualifier with a key of a key set (its use "
                     "is that of the key version and identifier)", "TCA eUICC Profile Package v3.4.1 clause 8.6.3")
        part = k.components[0] if k.components else None
        if part is None:
            continue
        mac = part.mac_length if part.mac_length is not None else 8
        counter = f" counter={k.counter.hex().upper()}" if k.counter is not None else ""
        lines.append(f"{head} type={part.type:02X} mac={mac:02X} data={part.data.hex().upper()}{counter}{access}")
    return lines


def program(name: str) -> pathlib.Path:
    """A program of the workstation build, by its name on this system."""
    return TREE / "build" / "host" / (name + (".exe" if os.name == "nt" else ""))


def profile_script(c: Checker, plan: planmod.Plan, work: pathlib.Path) -> list[str] | None:
    """The profile's provisioning lines, its seed lines taken out (the card's seed is the build's, below)."""
    if "package" in plan.profile and plan.profile["package"] is not None:
        out = work / "profile.prov"
        python = PYSIM_PYTHON if PYSIM_PYTHON.is_file() else pathlib.Path(sys.executable)
        done = subprocess.run([str(python), str(TREE / "tools/upp2prov.py"), str(plan.profile["package"]), str(out)],
                              capture_output=True, text=True, timeout=600)
        if done.returncode != 0:
            c.refuse("profile.package", "tools/upp2prov.py did not take it: " + (done.stderr.strip().splitlines() or ["no reason given"])[-1][:300],
                     "TCA eUICC Profile Package v3.4.1")
            return None
        text = out.read_text(encoding="ascii")
    elif plan.profile.get("script") is not None:
        text = plan.profile["script"].read_text(encoding="ascii", errors="replace")
    else:
        return None
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines or lines[0].strip() != "urdos-provision 1" or lines[-1].strip() != "end":
        c.refuse("profile.script", "is no provisioning script ('urdos-provision 1' to 'end')", "ports/host/provision.c")
        return None
    for line in lines:
        if line.split(" ", 1)[0] in ("key", "store") and " owner=isda" in line:
            c.refuse("profile.script", "holds lines of the ISD-A, which the configuration's [isd_a] gives", "register page UX-10")
            return None
    return [line for line in lines[:-1] if not line.startswith("seed ")]


def run_mkimage(mkimage: pathlib.Path, plan: planmod.Plan, script: pathlib.Path, store: pathlib.Path, ident: pathlib.Path) -> str | None:
    """urdos-mkimage --slots --flash; its report is kept to the lines that name no value (a script line may hold a key)."""
    done = subprocess.run([str(mkimage), "--slots", str(plan.profile_slots), "--flash", plan.layout.geometry, str(script), str(store), str(ident)],
                          capture_output=True, text=True, timeout=600)
    if done.returncode == 0:
        return None if "isdr:" not in done.stderr else "".join(line for line in done.stderr.splitlines() if line.startswith("isdr:"))
    reasons = [line.split(": ", 2)[-1] if line.startswith(str(script)) else line for line in done.stderr.splitlines()]
    return "; ".join(r for r in reasons if "data=" not in r and "value=" not in r)[:600] or "no reason given"


def build(config_path: pathlib.Path | tuple[dict[str, Any], Checker], out: pathlib.Path, *, mkimage: pathlib.Path | None = None,
          dry_run: bool = False, want_board: bool = True, isdr_keys_card_pending: bool = False) -> Result:
    """The whole build. Raises Refused with every refusal; on success the outputs are in `out` and the board file's octets
    in the result (written by the caller, the command line, never here)."""
    data, c = load(config_path) if isinstance(config_path, (str, pathlib.Path)) else config_path
    plan = planmod.read(data, c, isdr_keys_card_pending=isdr_keys_card_pending)
    if c.refusals:
        raise Refused(c.refusals)
    mkimage = mkimage or program("urdos-mkimage")
    result = Result()
    k = plan.os_keys
    # Keys: made where asked and absent, never written over; a dry run makes none.
    signers: dict[str, Any] = {}
    for tier in ("operational", "root"):
        if tier not in k:
            continue
        entry = k[tier]
        secret = keymod.passphrase(entry["passphrase_file"]) if entry.get("passphrase_file") else None
        if not entry["path"].is_file():
            if plan.target == "pico2":
                # The boot code holds the keys as constants of its build, so they exist before it.
                c.refuse(f"os.keys.{tier}", "does not exist: on the Pico 2 make it with `urdos_build.py keygen` and build the "
                         "boot code with the header of `urdos_build.py boot-keys` first", planmod.C_OSKEY)
                continue
            if dry_run:
                result.manifest.append(f"{tier} key: would be made at {entry['path']} (mode 0600)")
                continue
            signers[tier] = keymod.make(entry["path"], secret=secret)
        else:
            signers[tier] = keymod.load(entry["path"], "secp256r1", secret)
        entry["point"] = keymod.point(signers[tier])
        result.manifest.append(f"{tier} key: index {entry['index']}, fingerprint {keymod.fingerprint(signers[tier])}")
    boot_keys = k.get("boot_keys")
    if boot_keys is not None and "point" in k["operational"]:
        index = k["operational"]["index"]
        if index >= len(boot_keys) or boot_keys[index] != k["operational"]["point"]:
            c.refuse("os.keys.boot_keys", f"does not hold the operational key at its index {index}", planmod.C_OSKEY)
    # The board's boot code holds the operational key before anything is written (its keys are constants of its build).
    if plan.target == "pico2" and want_board and "point" in k["operational"] and plan.os.get("boot_elf") is not None:
        try:
            if k["operational"]["point"] not in board.trusted_points(plan.os["boot_elf"].read_bytes()):
                c.refuse("os.boot_elf", "does not hold the operational key's public point: build the boot code with the "
                         "boot-keys.h of `urdos_build.py boot-keys` first", "register pages UX-06 and UX-11; ports/pico2/osboot_keys.h")
            # A hybrid build's boot code holds the ML-DSA halves too.
            if "ml" in k["operational"]:
                lacking = board.missing_halves(plan.os["boot_elf"].read_bytes(), k["operational"]["ml"],
                                               k["root"].get("ml") if "root" in k else None)
                if lacking:
                    c.refuse("os.boot_elf", "does not hold " + " nor ".join(lacking) + ": build the boot code with "
                             "URDOS_OSBOOT_HYBRID and the boot-keys-pq.h of `urdos_build.py boot-keys --operational-ml` first",
                             "register page UX-13; ports/pico2/osboot_keys_pq.h")
        except board.uf2.Refused as error:
            c.refuse("os.boot_elf", str(error), "tools/uf2.py --os-update")
    ident = identity.folder(c, plan)
    lines = key_lines(c, plan.isd_a_keys) + key_lines(c, plan.isd_r_keys, owner="isdr")
    # urdos-mkimage refuses an optional application its build does not carry.
    lines += [f"application {name}" for name in plan.applications]
    if c.refusals:
        raise Refused(c.refusals)
    result.manifest += identity.summary(ident)
    result.manifest += [f"ISD-R {name}: {len(value)} octets" for name, value in sorted(plan.isd_r.items())]
    result.manifest += [f"ISD-A {name}: {value.hex().upper()}" for name, value in sorted(plan.isd_a.items())]
    result.manifest += [f"HPSIM {name}: {int.from_bytes(value, 'big')} s" for name, value in sorted(plan.hpsim.items())]
    result.manifest += [f"ISD-A key {kk.identifier:02X} of version {kk.version:02X}" + (f", access {kk.access:02X}" if kk.access is not None else "")
                        for kk in plan.isd_a_keys]
    result.manifest += [f"ISD-R key {kk.identifier:02X} of version {kk.version:02X} (an extension, register page UX-12): checked, not "
                        "in the image until the card keeps an ISD-R key set" for kk in plan.isd_r_keys]
    if dry_run:
        result.manifest.append("dry run: nothing written")
        return result
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise Refused([Refusal("--out", f"{out} is not empty: a build writes a folder of its own", "urdos-build")])
    work = pathlib.Path(tempfile.mkdtemp(prefix="urdos-build-"))  # mode 0700
    done = False
    try:
        idir = work / "identity"
        idir.mkdir(mode=0o700)
        for name, value in {**ident, **plan.isd_r, **plan.isd_a, **plan.hpsim}.items():
            private_file(idir / name, value)
        body = profile_script(c, plan, work)
        if body is None:
            if not c.refusals:
                c.refuse("profile", "gives no profile", "ports/host/mkimage.c")
            raise Refused(c.refusals)
        seed = plan.seed if plan.seed is not None else os.urandom(32)
        script = work / "card.prov"
        private_file(script, ("\n".join(body + [f"seed value={seed.hex().upper()}"] + lines + ["end"]) + "\n").encode("ascii"))
        store = out / "store.flash"
        why = run_mkimage(mkimage, plan, script, store, idir)
        if why is not None and why.startswith("isdr:"):
            result.isdr_report = why
            result.manifest.append("urdos-mkimage: " + why)
            why = None
        if why is not None:
            store.unlink(missing_ok=True)
            raise Refused([Refusal("store", f"urdos-mkimage refused the card: {why}", "the card's own checks")])
        store.chmod(0o600)
        result.files["store"] = store
        # The signed OS image: a first install's (it binds the operational key).
        o = plan.os
        payload = o["payload"].read_bytes()
        eid = ident["eid"].hex()
        ml_path = k["operational"].get("ml_path")
        try:
            img = orders.image(signers["operational"], "first", payload, target=orders.os_image.TARGETS[plan.target],
                               key_index=k["operational"]["index"], impact=o["impact"], reboots=o["reboots"], sgp22=o["sgp22"],
                               version=o["version"], iin=bytes.fromhex(eid[:8]), rollback=o["rollback"],
                               ml_key=str(ml_path) if ml_path is not None else None)
        except orders.OrderRefused as error:
            raise Refused([Refusal("os.keys.operational_ml", str(error), "register page UX-13")]) from None
        publics = [b""] * 4
        publics[k["operational"]["index"]] = k["operational"]["point"]
        # A hybrid build's image is held to both halves, as its boot code holds them.
        pq = None
        if ml_path is not None:
            pq = [(0, b"")] * 4
            pq[k["operational"]["index"]] = (k["operational"]["ml"][0], hashlib.sha256(k["operational"]["ml"][1]).digest())
        verdict = orders.os_image.verify(img, publics, orders.os_image.TARGETS[plan.target], 0, plan.layout.capacity, 0, pq)
        if verdict != "OK":
            raise Refused([Refusal("os", f"the signed image does not pass os_image.py's check: {verdict}", "urdos/osupdate.h")])
        (out / "os-image.urdos").write_bytes(img)
        result.files["image"] = out / "os-image.urdos"
        points: list[bytes | None] = [None] * 4
        for tier in ("operational", "root"):
            if tier in k and "point" in k[tier]:
                points[k[tier]["index"]] = k[tier]["point"]
        root_index = k["root"]["index"] if "root" in k and "point" in k["root"] else None
        try:
            header = keymod.boot_keys_header(points if boot_keys is None else list(boot_keys), root_index)
        except keymod.KeyProblem as error:
            raise Refused([Refusal("os.keys.boot_keys", f"{error}: the root key is one of the boot code's keys", "register page UX-11")]) from None
        (out / "boot-keys.h").write_text(header, encoding="ascii")
        result.files["boot keys"] = out / "boot-keys.h"
        if ml_path is not None:
            halves: list[tuple[int, bytes] | None] = [None] * 4
            for tier in ("operational", "root"):
                if tier in k and "ml" in k[tier]:
                    halves[k[tier]["index"]] = k[tier]["ml"]
            (out / "boot-keys-pq.h").write_text(keymod.boot_keys_pq_header(halves, root_index), encoding="ascii")
            result.files["boot keys pq"] = out / "boot-keys-pq.h"
        if plan.target == "pico2" and want_board:
            result.board, result.uf2_set = board.board_octets(plan.layout, o["boot_elf"].read_bytes(), img, store.read_bytes(),
                                                              k["operational"]["point"], k["operational"].get("ml"),
                                                              k["root"].get("ml") if "root" in k else None)
            result.manifest.append(f"board file: {len(result.board) // 512} blocks, sha256 {hashlib.sha256(result.board).hexdigest().upper()}")
        elif plan.target == "workstation":
            (out / "firmware.region").write_bytes(board.region_octets(plan.layout, img))
            result.files["region"] = out / "firmware.region"
        result.manifest += orders.describe(img)
        result.manifest.append(f"store: {plan.layout.geometry}, sha256 {hashlib.sha256(store.read_bytes()).hexdigest().upper()}")
        # Per image, given to urdos-mkimage --slots (run_mkimage).
        result.manifest.append(f"profile slots: {plan.profile_slots}")
        (out / "manifest.txt").write_text("\n".join(result.manifest) + "\n", encoding="utf-8")
        result.files["manifest"] = out / "manifest.txt"
        done = True
        return result
    except board.BoardRefused as error:
        raise Refused([Refusal("board", str(error), "tools/uf2.py; register page UX-06")]) from None
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if not done:  # a build that does not end leaves nothing behind
            for name in ("store.flash", "os-image.urdos", "boot-keys.h", "boot-keys-pq.h", "manifest.txt", "firmware.region"):
                (out / name).unlink(missing_ok=True)
