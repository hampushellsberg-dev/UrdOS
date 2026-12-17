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

"""UrdOS: one TCA v3.4 test case, step by step, on a card.

The steps are the registry's (tools/tca_steps.py), each carried out by the handler of its family, tools/tca_<family>.py,
or by the three of this file: load (clause 6.10), pestatus (tools/tca_pestatus.py) and enable. A step whose family has
no handler yet, or whose handler does not claim its text, is WAITING, never passed.

Offline (the default): the card's own installer makes the image (urdos-mkimage --package), its print of the statuses is
the PEStatus answer, and the profile it holds is the one enabled; urdos-host runs it on its standard input. This is a
development run: loading, enabling, disabling and deleting by the standard procedures of the eUICC (clauses 6.10 to
6.13: SGP.22 and SGP.32, by RSP) are the RSP runner's, and a step that needs one of them offline is WAITING. With
--card and --result (a flash an RSP load wrote, and its result printed by the RSP runner the same way) the steps after
the load run on that card.

Usage: tca_run.py <case> <v3|v2> <package.der> <identifications.json> [--card <flash> --result <line> [--aid <ISD-P AID>
       --post] [--before <flash>]] [--work <dir>]
       --before <flash>: the card the RSP load started from; a refused load has to leave its list of profiles as it was.
       --post: the post-conditions of the test specification's clause 6.6.2 (page 52: "the Profile Package shall be
       disabled according to 6.12, and deleted according to 6.13"), by ES10c on the card (tools/tca_card.py FlashCard),
       then the list of profiles, which must not hold it any more.
       identifications.json: {"<element name as the case's list writes it>": <its header's identification>, ...}
Exit status: 0 every step held, 1 one did not, 2 none failed but one is WAITING or does not read.
"""
from __future__ import annotations

import importlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import tca_card  # noqa: E402
import tca_pestatus  # noqa: E402
import tca_steps  # noqa: E402

ROOT = HERE.parent
MKIMAGE = ROOT / "build" / "host" / "urdos-mkimage"
HOST = ROOT / "build" / "host" / "urdos-host"


def built_in(ctx: tca_steps.Context, step: tca_steps.Step) -> list[str] | None:
    """The families of this file; None for any other."""
    if step.family == "load":
        # 8.2.6.3 writes "according. To 6.10.".
        if not re.fullmatch(r"Load Profile Package (?:to the eUICC )?according(?: to|\. To) 6\.10 ?\.?", step.text):
            raise tca_steps.Unread(f"load not read: {step.text}")
        return []
    if step.family == "pestatus":
        return tca_pestatus.verdict(step.text, ctx.store["result"], ctx.identifications)
    if step.family == "enable":
        # "fail", "fails", "shall fail", "6.11.fail"; 8.2.2.5 adds where its other requirements are tested, a remark.
        m = re.fullmatch(r"(?:Enable|Enabling) Profile Package (?:according to 6\.11|\(see description in 6\.11\))\.?( fails?| shall fail|fail)?\.?"
                         r"(?: Futher requirements related to Profile Header are tested in 8\.2\.3 and 8\.2\.11\.)?", step.text)
        if m is None:
            raise tca_steps.Unread(f"enable not read: {step.text}")
        installed = ctx.store["result"].rstrip(";").split(";")[-1] == "installed"
        if m.group(1):
            # "Enabling ... fail": the package was refused, so there is no profile to enable (clause 6.11). On the flash
            # of an RSP load the ISD-R is asked: it lists the ISD-Ps of the card the load started from (--before), no
            # other.
            if installed:
                return ["the package was installed, so enabling it does not fail"]
            if isinstance(ctx.card, tca_card.FlashCard):
                before = ctx.store.get("before")
                if before is None:
                    raise tca_card.NotOffline("a refused load is held to the card it started from (--before)")
                listed = {bytes(p.get("isdpAid", b"")) for p in ctx.card.profiles()}
                ctx.card.reset()
                if listed != before:
                    return [f"the ISD-R lists {sorted(a.hex().upper() for a in listed - before)} beside the card's own after a refused load"]
            return []
        if not installed:
            return ["the package was not installed: nothing to enable"]
        # Offline the image holds the profile as its one enabled profile. By RSP the Local SM-DP+ shell enables it after
        # the load (its ES10c EnableProfile, "Auto-enable"), so on that flash the ISD-R is asked (GetProfilesInfo) and
        # the ISD-P of the load has to be enabled; after a disable step of the case (8.2.4.8 step 15) it is enabled
        # again by ES10c first. Either way the card is reset after, for a new session.
        if isinstance(ctx.card, tca_card.FlashCard):
            aid = isdp_aid(ctx)
            if ctx.store.get("disabled"):
                ctx.card.enable(aid)
                ctx.card.reset()
                ctx.store["disabled"] = False
            states = {bytes(p.get("isdpAid", b"")): p.get("profileState") for p in ctx.card.profiles()}
            ctx.card.reset()
            if states.get(aid) not in (1, "enabled"):
                return [f"the ISD-R lists the ISD-P {aid.hex().upper()} as {states.get(aid, 'absent')}, not enabled"]
            return []
        return []
    if step.family == "disable":
        if not re.fullmatch(r"Disable Profile Package according to 6\.12\.?", step.text):
            raise tca_steps.Unread(f"disable not read: {step.text}")
        # Clause 6.12 by ES10c (SGP.22 v2.7 DisableProfile), then a reset: the eUICC applies it at the next session.
        ctx.card.disable(isdp_aid(ctx))
        ctx.card.reset()
        ctx.store["disabled"] = True
        return []
    return None


def isdp_aid(ctx: tca_steps.Context) -> bytes:
    """The ISD-P the load made (--aid); a disable or an enable without it does not read as a step of this run."""
    aid = ctx.store.get("aid")
    if aid is None:
        raise tca_card.NotOffline("disabling and enabling by ES10c need the ISD-P of the load (--aid)")
    return aid


def handler(family: str):
    try:
        return importlib.import_module(f"tca_{family}")
    except ModuleNotFoundError:
        return None


def main() -> int:
    args = sys.argv[1:]
    if len(args) < 4:
        print(__doc__)
        return 2
    case, package, der, idents = args[0], args[1], pathlib.Path(args[2]), json.loads(pathlib.Path(args[3]).read_text())
    work = pathlib.Path(args[args.index("--work") + 1]) if "--work" in args else pathlib.Path(tempfile.mkdtemp(prefix="tca-run-"))
    work.mkdir(parents=True, exist_ok=True)
    if "--card" in args:
        card_file = args[args.index("--card") + 1]
        result = args[args.index("--result") + 1]
    else:
        image = work / f"{case}-{package}.img"
        image.unlink(missing_ok=True)
        made = subprocess.run([str(MKIMAGE), "--package", str(der), str(image)], capture_output=True, text=True)
        # The installer prints its statuses on its error stream.
        result = ";".join(line for line in (made.stdout + made.stderr).splitlines()
                          if line.startswith("status") or line in ("installed", "not installed")) + ";"
        card_file = str(image) if image.exists() else ""
    import tca_check  # noqa: E402  (the module's decoder; it needs asn1tools)

    if card_file and "--card" in args:
        card = tca_card.FlashCard(str(HOST), card_file)
    else:
        card = tca_card.OfflineCard(str(HOST), card_file) if card_file else None
    ctx = tca_steps.Context(case=case, package=package, der=der, elements=tca_check.Package(der.read_bytes()),
                            identifications=idents, card=card, store={"result": result})
    if "--aid" in args:
        ctx.store["aid"] = bytes.fromhex(args[args.index("--aid") + 1])
    if "--before" in args:
        # The ISD-Ps of the card the RSP load started from, listed on a copy of it.
        with tempfile.TemporaryDirectory() as scratch:
            copy = pathlib.Path(scratch) / "before.flash"
            copy.write_bytes(pathlib.Path(args[args.index("--before") + 1]).read_bytes())
            base = tca_card.FlashCard(str(HOST), str(copy))
            try:
                ctx.store["before"] = {bytes(p.get("isdpAid", b"")) for p in base.profiles()}
            finally:
                base.close()
    if card is not None:
        # A reset ends the card session: what a handler set up for it (clause 6.9's TERMINAL PROFILE, which the SCP80
        # handler sends before its first packet and marks) is gone with it, whichever handler resets.
        def reset_session(reset=card.reset) -> None:
            reset()
            for key in ("terminal_profile", "proactive_at_profile"):
                ctx.store.pop(key, None)

        card.reset = reset_session
    counts = {"held": 0, "failed": 0, "waiting": 0, "skipped": 0}
    try:
        for step in tca_steps.case_steps(case, package):
            label = f"{case} {package} step {step.number} ({step.family})"
            try:
                problems = built_in(ctx, step)
                if problems is None:
                    module = handler(step.family)
                    if module is None or not module.claims(step.text):
                        counts["waiting"] += 1
                        print(f"WAITING {label}: {'no handler for its family' if module is None else 'its handler does not claim the text'}")
                        continue
                    if ctx.card is None:
                        counts["waiting"] += 1
                        print(f"WAITING {label}: no card (the package was not installed)")
                        continue
                    problems = module.run(ctx, step)
            except tca_card.NotOffline as error:
                counts["waiting"] += 1
                print(f"WAITING {label}: {error}")
                continue
            except tca_steps.Unread as error:
                counts["waiting"] += 1
                print(f"UNREAD {label}: {error}")
                continue
            except Exception as error:  # noqa: BLE001  (a handler that raises fails its step; the steps after it still run)
                counts["failed"] += 1
                print(f"FAILED {label}: the handler raised {type(error).__name__}: {error}")
                continue
            if problems:
                counts["failed"] += 1
                print(f"FAILED {label}: {'; '.join(problems)}")
            elif f"{step.case} step {step.number}" in ctx.store.get("skipped", []):
                # A step the case's own text skips ("In this case, skip to step 25", 8.2.4.8): not run, not failed.
                counts["skipped"] += 1
                print(f"SKIPPED {label}")
            else:
                counts["held"] += 1
        if "--post" in args and isinstance(card, tca_card.FlashCard):
            aid = bytes.fromhex(args[args.index("--aid") + 1]) if "--aid" in args else None
            try:
                card.reset()
                listed = {bytes(p.get("isdpAid", b"")): p.get("profileState") for p in card.profiles()}
                if aid is not None and aid in listed:
                    # The profile the case ran on is enabled at its end, unless a step of the case disabled it.
                    if listed[aid] == 1:
                        card.disable(aid)
                        card.reset()
                    elif not ctx.store.get("disabled"):
                        raise RuntimeError(f"the profile {aid.hex()} is in state {listed[aid]} at the end of the case, not enabled")
                    card.delete(aid)
                    card.reset()
                    if aid in {bytes(p.get("isdpAid", b"")) for p in card.profiles()}:
                        raise RuntimeError("still listed after DeleteProfile")
                elif aid is not None:
                    raise RuntimeError(f"the profile {aid.hex()} is not listed")
                counts["held"] += 1
            except RuntimeError as error:
                counts["failed"] += 1
                print(f"FAILED {case} {package} post-conditions (clause 6.6.2): {error}")
    finally:
        if card is not None:
            card.close()
    print(f"{case} {package}: {counts['held']} held, {counts['failed']} failed, {counts['waiting']} waiting"
          + (f", {counts['skipped']} skipped" if counts["skipped"] else ""))
    return 1 if counts["failed"] else (2 if counts["waiting"] else 0)


if __name__ == "__main__":
    raise SystemExit(main())
