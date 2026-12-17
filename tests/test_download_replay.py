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

"""UrdOS tests: a profile download replayed against the workstation card, octet for octet.

tests/data/download/load.log is a run of YggdraSIM's local SM-DP+ shell (LOAD-PROFILE of the
GSMA TS.48 generic test profile without its CSIM, and without the files of GBA its mandated
optional ISIM has, which this card refuses; its three DES keys given the type AES, saip_edit.py
--des-as-aes; the card takes DES keys as triple DES, but the recorded run is of the AES copy
and stays so, since the octets of the replay are the run's) against urdos-host on the virtual
reader, written by urdos-host --log: every power event and every command with the card's
answer, from GetEUICCInfo1 through AuthenticateServer, PrepareDownload, the bound profile
package and the Profile Installation Result to the shell's EnableProfile. The card is made
again as the run had it (the identity packed from tests/data/euicc_identity and the SGP.26
Variant O certificates by tools/identity_pack.py, tests/data/reference.prov, the noise of
tests/data/download/noise, a store in clear: GEOMETRY); its random numbers then are the run's,
its signatures are deterministic (urdos/rsp_pki.h), so every answer has to be the recorded one.

The run's card had no IPAe: with the IPAe in the default build, tools/check.sh gives this
test the urdos-host built with -Dipae=false, whose ISD-R answers as the recorded one did;
and since EUICCInfo2's further claims are declared by default, that build also has
-Deuiccinfo2_uicc_capability_bits=false and -Deuiccinfo2_more_claims=false (build/recorded).

The run's card was firmware 0.0.1, which EUICCInfo2's euiccFirmwareVersion carries under the card's signature:
build/recorded is compiled with the macro URDOS_FIRMWARE_VERSION of urdos/features.h set to it (tools/check.sh).

Usage: test_download_replay.py <urdos-mkimage> <urdos-host> <work dir>
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))  # tools/test_identity.py: the test identity's folder
DATA = ROOT / "tests/data/download"
SGP26 = pathlib.Path(os.environ.get("URDOS_SGP26_CERTS") or "/nonexistent/URDOS_SGP26_CERTS")
# The card's store as the board keeps it: in clear (ports/pico2/main.c, no cipher until the board is sealed;
# urdos-mkimage reads ":clear" from the geometry, ports/host/mkimage.c, and the flash file's header carries it
# to urdos-host, ports/host/flash.c set_geometry). The workstation's ciphered store has a tag on every page
# since design row C25 (urdos/store.h: 8 octets less a page, 232 octets of content where clear has 240), and
# EUICCInfo2's extCardResource counts free memory in those units: the ciphered store answers 0x19D40 (456 x
# 232) in AuthenticateServer's response where load.log, recorded before the tag, has 0x1AD60 (458 x 240). The
# free memory is the card's real state and is not adjusted. The replay goes back to the ciphered workstation
# store when load.log is recorded again in the testing phase. Since format version 3 of the store (A403) a page
# has four octets less content (236 in clear), and the card of load.log is made with its store in the version
# before (":legacy", format version 1, 240 octets): the card the run had, and a card on a store of before
# version 3 that keeps working through a whole download. Back to version 3 when load.log is recorded again.
GEOMETRY = "256:4096:64:clear:legacy"
# The platform of load.log's card: eight profile slots, where urdos-mkimage --slots makes 16
# unless given. Sixteen take more of the platform's room for its files (16 + 4 x slots), and the
# free memory AuthenticateServer's EUICCInfo2 names (answer 14) would differ from the recording's.
SLOTS = ["--slots", "8"]
# A349: the run's card had no Root SM-DS address (GetEuiccConfiguredAddresses answered 'BF3C 02 81 00'); an eUICC's
# identity is no longer made without one (tools/identity_pack.py --root-ds, urdos-mkimage), so the card made again
# answers the packed address. These two answers, and no other, differ from load.log, which stays the run's.
ROOT_DS = "rootsmds.example.test"


def exceptions() -> dict[int, tuple[str, str]]:
    """The answers (1-based) that differ from the run's: (the run's answer, the card's answer now)."""
    whole = "BF3C" + f"{2 + len(ROOT_DS):02X}" + "81" + f"{len(ROOT_DS):02X}" + ROOT_DS.encode("ascii").hex().upper()
    n = len(whole) // 2
    return {6: ("6105", f"61{n:02X}"), 7: ("BF3C0281009000", whole[:10] + f"61{n - 5:02X}")}


def main() -> int:
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    variant = SGP26 / "Valid Test Cases" / "Variant O"
    if not variant.exists():
        print(f"skipped: the download replay; the SGP.26 certificates are not at {SGP26}")
        return 0
    # The recorded run is made under SGP.26 test material and the test identity's certificates, and does not ship: it is
    # on the machine that recorded it, beside the identity it was recorded with (tests/data/euicc_identity).
    if not (DATA / "load.log").is_file() or not (ROOT / "tests/data/euicc_identity/CERT_EUICC_SIG_NIST.der").is_file():
        print("skipped: the download replay; the recorded run tests/data/download/load.log or the identity it was recorded "
              "with (tests/data/euicc_identity) is not in this tree")
        return 0
    work.mkdir(parents=True, exist_ok=True)
    identity = work / "identity"
    packed = subprocess.run([sys.executable, str(ROOT / "tools/identity_pack.py"), "--euicc", str(__import__("test_identity").folder()),
                             "--eum-nist", str(variant / "EUM/CERT_EUM_SIG_NIST.der"), "--eum-brp", str(variant / "EUM/CERT_EUM_SIG_BRP.der"),
                             "--ci", str(variant / "CI/CERT_CI_SIG_NIST.der"), "--ci", str(variant / "CI/CERT_CI_SIG_BRP.der"), "--out", str(identity), "--root-ds", ROOT_DS,
                             # The run's card had a RAT with no rule, which EUICCInfo2's forbiddenProfilePolicyRules says;
                             # an identity without the file now gets Annex G.1.4's table, so the empty one is given.
                             "--rat", ""],
                            capture_output=True, text=True)
    if packed.returncode != 0 and "already" not in packed.stderr:
        print(f"FAILED the identity is not packed: {packed.stderr.strip()}")
        return 1
    # A321: the run's card was made before CI_INFO, which takes a unit of the platform and so EUICCInfo2's
    # free memory (answer 14, under the card's signature the SM-DP+'s later signatures cover); the card is
    # made of the old form, which the image tool and the card still take, until load.log is recorded again.
    (identity / "ci_info").unlink(missing_ok=True)
    flash = work / "card.flash"
    flash.unlink(missing_ok=True)
    made = subprocess.run([mkimage, *SLOTS, "--flash", GEOMETRY, str(ROOT / "tests/data/reference.prov"), str(flash), str(identity)],
                          capture_output=True, text=True)
    if made.returncode != 0:
        print(f"FAILED the image is not made: {made.stderr.strip()}")
        return 1
    lines = [line.strip() for line in (DATA / "load.log").read_text(encoding="ascii").splitlines() if line.strip()]
    commands = [line.split(" ")[0] for line in lines]
    wanted = [line.split(" ")[1] for line in lines if " " in line]
    run = subprocess.run([host, "--flash", str(flash), "--noise", str(DATA / "noise"), "--stdin"], input="\n".join(commands) + "\n",
                         capture_output=True, text=True, timeout=120)
    got = [line.strip().replace(" ", "").upper() for line in run.stdout.splitlines() if line.strip()]
    if run.returncode != 0 or len(got) != len(wanted):
        print(f"FAILED the replay: exit {run.returncode}, {len(got)} answers for {len(wanted)} commands")
        return 1
    differ = exceptions()
    for k, (have, want) in enumerate(zip(got, wanted)):
        if k + 1 in differ:
            if want != differ[k + 1][0]:
                print(f"FAILED answer {k + 1} of {len(wanted)}: the run's {want[:40]} is not the one the exception is for ({differ[k + 1][0]})")
                return 1
            want = differ[k + 1][1]
        if have != want:
            command = [line for line in lines if " " in line][k].split(" ")[0]
            print(f"FAILED answer {k + 1} of {len(wanted)}, to {command[:40]}...: {have[:80]} where the run had {want[:80]}")
            return 1
    print(f"the download replayed: {len(wanted)} commands and {len(lines) - len(wanted)} power events, every answer the recorded one, "
          f"the Profile Installation Result included, but the {len(differ)} of the Root SM-DS address (A349)")
    return errors(host, made_image(mkimage, identity, work), lines)


def made_image(mkimage: str, identity: pathlib.Path, work: pathlib.Path):
    """A fresh copy of the starting image for each run of a case."""
    def fresh() -> pathlib.Path:
        flash = work / "case.flash"
        flash.unlink(missing_ok=True)
        subprocess.run([mkimage, *SLOTS, "--flash", GEOMETRY, str(ROOT / "tests/data/reference.prov"), str(flash), str(identity)], check=True,
                       capture_output=True)
        return flash
    return fresh


def flipped(command: str, after: str, skip: int = 0) -> str:
    """The command with one octet changed: the `skip`-th octet behind the first `after`, its lowest bit."""
    at = command.index(after) + len(after) + 2 * skip
    return command[:at] + format(int(command[at:at + 2], 16) ^ 0x01, "02X") + command[at + 2:]


def errors(host: str, fresh, lines: list[str]) -> int:
    """
    The run's commands up to a point, one of them changed by one octet, and the card's answer from there on: each refusal
    the clauses give that point (SGP.22 v2.7 clauses 5.7.13 and 5.7.5; 5.5.1, 5.5.3 and 5.5.5 by the Profile Installation
    Result's errorResult, Table 4a), and after a result with an error the ISD-P gone: the list holds the reference profile alone.
    """
    commands = [line.split(" ")[0] for line in lines]
    reference_iccid, ts48_iccid = "988802214365870921F3", "98001032547698103214"
    # (what, the 1-based line changed or None, the change, the line whose answer is the error, what the error's data ends with or holds)
    cases = [
        ("serverSignature1 changed: invalidSignature(2)", 13, lambda c: flipped(c, "5F3740", 10), 16, "020102", "BF38"),
        ("AuthenticateServer without GetEUICCChallenge: noSessionContext(4)", None, None, 16, "020104", "BF38"),
        ("smdpSignature2 changed: invalidSignature(2)", 23, lambda c: flipped(c, "5F3740", 10), 25, "020102", "BF21"),
        ("smdpSign of InitialiseSecureChannel changed: initialiseSecureChannel(0), invalidSignature(2)", 29, lambda c: flipped(c, "5F3740", 10), 29,
         "800100810102", "BF37"),
        ("the StoreMetadata segment changed: storeMetadata(2), scp03tSecurityError(8)", 32, lambda c: flipped(c, "888195", 40), 32, "800102810108", "BF37"),
        ("a profile element segment changed: loadProfileElements(5), scp03tSecurityError(8)", 36, lambda c: flipped(c, "80E21101FF", 30), 38,
         "800105810108", "BF37"),
    ]
    failures = 0
    for what, changed, change, answer_line, holds, starts in cases:
        sent = []
        for number, command in enumerate(commands[:answer_line], start=1):
            if changed is None and number in (11, 12):
                continue
            sent.append(change(command) if number == changed else command)
        first = subprocess.run([host, "--flash", str(fresh()), "--noise", str(DATA / "noise"), "--stdin"], input="\n".join(sent) + "\n",
                               capture_output=True, text=True, timeout=120)
        last = [line.strip() for line in first.stdout.splitlines() if line.strip()][-1].replace(" ", "").upper()
        if not last.startswith("61"):
            print(f"FAILED {what}: the card answered {last[:20]}, not '61 XX' with a response")
            failures += 1
            continue
        more = sent + [f"00C00000{last[2:4]}", "80E2910003BF2D00"]
        second = subprocess.run([host, "--flash", str(fresh()), "--noise", str(DATA / "noise"), "--stdin"], input="\n".join(more) + "\n",
                                capture_output=True, text=True, timeout=120)
        out = [line.strip().replace(" ", "").upper() for line in second.stdout.splitlines() if line.strip()]
        data = out[-2]
        if not data.endswith("9000") or not data.startswith(starts) or holds not in data:
            print(f"FAILED {what}: {data[:120]}")
            failures += 1
            continue
        if starts == "BF37":
            # The ISD-P is gone with its error: GetProfilesInfo lists the reference profile, not the TS.48 one.
            listed = subprocess.run([host, "--flash", str(fresh()), "--noise", str(DATA / "noise"), "--stdin"],
                                    input="\n".join(more + [f"00C00000{out[-1][2:4]}"]) + "\n", capture_output=True, text=True, timeout=120)
            profiles = [line.strip().replace(" ", "").upper() for line in listed.stdout.splitlines() if line.strip()][-1]
            if reference_iccid not in profiles or ts48_iccid in profiles:
                print(f"FAILED {what}: the list after the error is {profiles[:120]}")
                failures += 1
                continue
        print(f"the download with one octet changed: {what}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
