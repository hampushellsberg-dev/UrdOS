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

"""UrdOS test: the Profile Policy Enabler's PPR1 rule and the RAT the image tool takes (SGP.22 v2.7 clauses 2.9.3.1,
5.7.8 and 2.9.2).

Clause 2.9.3.1, Figure 7 (page 56): a Profile whose PPRs are all allowed is "not allowed" when "PPR1 set AND other
Operational Profile already installed". Clause 5.7.8 (page 206): "PPR1 is 'forbidden' if an Operational Profile is
currently installed on the eUICC". On the card of SGP.33-1 v1.2 Annex G.1.4 (#PPRS_ALLOWED): EUICCInfo2 names no forbidden
PPR on a card without profiles and PPR1 once PROFILE_OPERATIONAL1 (SGP.23 v1.14 Annex E, operational) is installed; a
second download whose metadata sets PPR1 (#METADATA_FULL's rules with #ICCID_OP_PROF2) is then refused at StoreMetadata
with pprNotAllowed, and nothing of it is left. A RAT that is no table the card reads (a rule with no member) is refused
by the image tool, never written. No SGP.23 v1.14 sequence holds the card to either.

Usage: test_rsp_policy.py <urdos-mkimage> <urdos-host> <work dir>
Skipped (77) where the SGP.26 certificates or pySim are not on the machine.
"""
from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
SKIP = 77


def forbidden(ipad) -> tuple[bytes | None, list[str]]:
    """EUICCInfo2's forbiddenProfilePolicyRules ('99'), the TLV whole."""
    import sgp33_download as dl

    data, sw = ipad.store_data(bytes.fromhex("BF2200"))
    if sw != 0x9000:
        return None, [f"GetEUICCInfo2: SW {sw:04X}"]
    for tag, value in dl.children(dl.inner(data)):
        if tag == 0x99:
            return value, []
    return None, ["GetEUICCInfo2 has no forbiddenProfilePolicyRules"]


def sequence(ipad, identity) -> list[str]:
    import sgp33_download as dl
    import test_sgp33_download as t

    smdp, problems = t.start(ipad, identity, "policy/1")
    if problems:
        return problems
    # PprIds BIT STRING (SGP.22 v2.7 clause 2.8.1.1), DER without trailing 0 bits: none set is '99 01 00'; ppr1(1) '99 02 06 40'.
    value, problems = forbidden(ipad)
    if problems or value != bytes.fromhex("990100"):
        return problems or [f"step 1: forbiddenProfilePolicyRules {value.hex().upper()} with no profile, not '990100' (no PPR forbidden)"]
    bpp = smdp.generate_bpp(meta=dl.metadata("OP_PROF1"), upp_der=dl.upp(1))
    problems = t.segments(smdp, bpp, ["seg_init", "seg_a0", "seg_a1"], ["step 2 IC4", "step 2 IC5", "step 2 IC6"])
    if problems:
        return problems
    pir, problems = dl.expect_data_last(smdp.script(bpp.seg_a3), "step 2 <BPP_SEG_A3>")
    if problems:
        return problems
    problems, _ = smdp.check_pir(pir, "step 2", ("success",), iccid=dl.ICCID_OP_PROF1)
    if problems:
        return problems
    value, problems = forbidden(ipad)
    if problems or value != bytes.fromhex("99020640"):
        return problems or [f"step 3: forbiddenProfilePolicyRules {value.hex().upper()} with an Operational Profile installed, not '99020640' (PPR1)"]
    # A second download, with PPR1 in its metadata: the session is a new one on the same card.
    second = dl.Smdp(ipad, identity, "NIST", seed="policy/2")
    problems = second.mutual_authentication("step 4")
    data, sw = second.prepare_download("NO_CC")
    problems += second.check_prepare_ok(data, sw, "step 4 #PREP_DOWNLOAD_NO_CC")
    if problems:
        return problems
    meta = dl.v27().encode("StoreMetadataRequest", {**dl.metadata_value("FULL"), "iccid": dl.ICCID_OP_PROF2})
    bpp = second.generate_bpp(meta=meta, upp_der=dl.upp(1))
    problems = t.segments(second, bpp, ["seg_init", "seg_a0"], ["step 5 IC4", "step 5 IC5"])
    if problems:
        return problems
    pir, problems = dl.expect_data_last(second.script(bpp.seg_a1), "step 5 <BPP_SEG_A1>")
    if problems:
        return problems
    problems, _ = second.check_pir(pir, "step 5", ("error", "storeMetadata", ("pprNotAllowed",)), iccid=dl.ICCID_OP_PROF2)
    return problems + t.no_profile(second, dl.ICCID_OP_PROF2, "step 6")


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, host, work = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]).resolve()
    try:
        import pySim.esim.saip  # noqa: F401
        import sgp33_lib

        flash, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable) as error:
        print(f"skipped: the policy rules: {error}")
        return SKIP
    failures = []
    copy = work / "policy.flash"
    shutil.copy(flash, copy)
    ipad = sgp33_lib.Ipad(host, copy)
    try:
        failures += sequence(ipad, identity)
    except Exception as error:  # noqa: BLE001  (a test fault or a card answer nothing reads)
        failures.append(f"{type(error).__name__}: {error}")
    finally:
        ipad.close()
    # A rule that is a SEQUENCE with no member: no ProfilePolicyAuthorisationRule (pprIds, allowedOperators and pprFlags).
    try:
        sgp33_lib.card_image(mkimage, work / "bad-rat", rat=bytes.fromhex("3000"))
        failures.append("the image tool wrote a RAT whose rule has no member")
    except RuntimeError as error:
        if not re.search(r"no Rules Authorisation Table the card reads", str(error)):
            failures.append(f"the image tool refused the RAT for another reason: {error}")
    # A curve's EUM and eUICC certificates over 1,400 octets together (URDOS_ISDR_CERTIFICATES_MAX): no image. The file is
    # only its length here; the image tool refuses by the length before anything reads it.
    big = work / "big-certs"
    shutil.copytree(identity, big, dirs_exist_ok=True)
    (big / "cert_eum_nist.der").write_bytes(bytes(1000))
    made = subprocess.run([mkimage, "--flash", "256:4096:64", str(sgp33_lib.ROOT / "tests/data/reference.prov"), str(work / "big.flash"),
                           str(big)], capture_output=True, text=True, timeout=60)
    if made.returncode == 0 or "certificates are more than 1400 octets" not in made.stderr:
        failures.append(f"the image tool took a curve's certificates of {(big / 'cert_euicc_nist.der').stat().st_size} + 1000 octets: {made.stderr.strip()[:160]}")
    for failure in failures:
        print(f"FAILED {failure}")
    print(f"the policy rules: {'held' if not failures else 'not held'} (PPR1 with an Operational Profile installed, the RAT and the certificates the image tool takes)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
