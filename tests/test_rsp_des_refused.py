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

"""UrdOS test: a profile with a DES key is refused outright.

The profile is refused outright: TCA v3.4.1 clause 8.6.3 (page 57): "If "keyType" or any other
"KeyObject" parameters are not supported by the eUICC, the error code "feature-not-supported" shall
be returned and the installation of the Profile Package shall be aborted by the eUICC";
feature-not-supported is PEStatus status 10 (page 65). Three ways in, each refused with nothing left:

1. RSP: PROFILE_OPERATIONAL1 as SGP.23 v1.14 Annex E writes it (its SCP80 keys "keyType '80'H", pages 862 to 864),
   downloaded by the S_SM-DP+ of tests/sgp33_download.py: the Profile Installation Result is an errorResult at
   loadProfileElements with installFailedDueToPEProcessingError (SGP.22 v2.7 clause 2.5.6), its simaResponse names
   feature-not-supported for the security domain element, and no profile is there afterwards. The same profile with the
   same key values as AES installs on that card next (the copy every other test loads).
2. The image tool: the GSMA test profile with RAM / RFM (TS.48 v7.0, NoBERTLV), whose key version 1 is DES, is refused by
   `urdos-mkimage --package` and by tools/upp2prov.py, and its `saip_edit.py --des-as-aes` copy is taken by both.

Usage: test_rsp_des_refused.py <urdos-mkimage> <urdos-host> <work dir> <TS.48 package with RAM / RFM>
Skipped (77) where the SGP.26 certificates, pySim or the package are not on the machine.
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
FEATURE_NOT_SUPPORTED = 10
MNO_SD_IDENTIFICATION = 7  # the MNO-SD's sd-Header identification in profile_elements()


def rsp_refused(ipad, identity) -> list[str]:
    import sgp33_download as dl
    import test_sgp33_download as t
    from pySim.esim import saip

    smdp, problems = t.start(ipad, identity, "des/1")
    if problems:
        return problems
    bpp = smdp.generate_bpp(meta=dl.metadata("OP_PROF1"), upp_der=dl.upp(1, key_type=dl.ANNEX_KEY_TYPE))
    problems = t.segments(smdp, bpp, ["seg_init", "seg_a0", "seg_a1"], ["step 1 IC4", "step 1 IC5", "step 1 IC6"])
    if problems:
        return problems
    pir, problems = dl.expect_data_one(smdp.script(bpp.seg_a3), "step 2 <BPP_SEG_A3>")
    if problems:
        return problems
    problems, _ = smdp.check_pir(pir, "step 2", ("error", "loadProfileElements", ("installFailedDueToPEProcessingError",)),
                                 iccid=dl.ICCID_OP_PROF1)
    final = dl.rsp().decode("ProfileInstallationResult", pir)["profileInstallationResultData"]["finalResult"]
    sima = final[1].get("simaResponse") if final[0] == "errorResult" else None
    try:
        statuses = saip.asn1.decode("EUICCResponse", sima)["peStatus"] if sima else []
    except Exception as error:  # noqa: BLE001
        return problems + [f"step 2: the simaResponse does not read ({type(error).__name__})"]
    if not any(s.get("status") == FEATURE_NOT_SUPPORTED and s.get("identification") == MNO_SD_IDENTIFICATION for s in statuses):
        problems.append(f"step 2: the simaResponse {statuses} names no feature-not-supported for the MNO-SD (identification "
                        f"{MNO_SD_IDENTIFICATION})")
    problems += t.no_profile(smdp, dl.ICCID_OP_PROF1, "step 3")
    # The same values as AES: installed on the card that refused the DES one.
    second = dl.Smdp(ipad, identity, "NIST", seed="des/2")
    more = second.mutual_authentication("step 4")
    data, sw = second.prepare_download("NO_CC")
    more += second.check_prepare_ok(data, sw, "step 4 #PREP_DOWNLOAD_NO_CC")
    if more:
        return problems + more
    bpp = second.generate_bpp(meta=dl.metadata("OP_PROF1"), upp_der=dl.upp(1))
    more = t.segments(second, bpp, ["seg_init", "seg_a0", "seg_a1"], ["step 5 IC4", "step 5 IC5", "step 5 IC6"])
    if not more:
        more, _ = t.pir_last(second, bpp, "seg_a3", "step 5", ("success",), iccid=dl.ICCID_OP_PROF1)
    return problems + more


def image_tool(mkimage: str, work: pathlib.Path, package: pathlib.Path) -> list[str]:
    import saip_edit

    problems = []
    plain = work / "des.der"
    plain.write_bytes(saip_edit.join(saip_edit.without_os_files(saip_edit.without_csim(saip_edit.split(package.read_bytes())))))
    aes = work / "aes.der"
    aes.write_bytes(saip_edit.join(saip_edit.des_as_aes(saip_edit.split(plain.read_bytes()))))
    if plain.read_bytes().count(b"\x80\x01\x80\x86") == 0:
        return [f"{package.name}: the package has no DES key, so it proves nothing here"]
    for name, der, taken in (("the DES package", plain, False), ("its AES copy", aes, True)):
        made = subprocess.run([mkimage, "--package", str(der), str(work / f"{der.stem}.img")], capture_output=True, text=True, timeout=60)
        if (made.returncode == 0) != taken:
            problems.append(f"urdos-mkimage --package: {name} {'refused' if taken else 'taken'}: {made.stderr.strip()[-200:]}")
        elif not taken and not re.search(rf"\bstatus {FEATURE_NOT_SUPPORTED}\b", made.stderr):
            problems.append(f"urdos-mkimage --package refused {name} for another reason: {made.stderr.strip()[-200:]}")
        prov = subprocess.run([sys.executable, str(HERE.parent / "tools" / "upp2prov.py"), str(der), str(work / f"{der.stem}.prov")],
                              capture_output=True, text=True, timeout=120)
        if (prov.returncode == 0) != taken:
            problems.append(f"upp2prov.py: {name} {'refused' if taken else 'taken'}: {prov.stderr.strip()[-200:]}")
        elif not taken and "key type 80" not in prov.stderr:
            problems.append(f"upp2prov.py refused {name} for another reason: {prov.stderr.strip()[-200:]}")
    return problems


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__)
        return 2
    mkimage, host, work, package = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]).resolve(), pathlib.Path(sys.argv[4])
    work.mkdir(parents=True, exist_ok=True)
    try:
        import pySim.esim.saip  # noqa: F401
        import sgp33_lib

        flash, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable) as error:
        print(f"skipped: a profile with a DES key: {error}")
        return SKIP
    if not package.is_file():
        print(f"skipped: a profile with a DES key: no {package}")
        return SKIP
    failures = []
    copy = work / "des.flash"
    shutil.copy(flash, copy)
    ipad = sgp33_lib.Ipad(host, copy)
    try:
        failures += rsp_refused(ipad, identity)
    except Exception as error:  # noqa: BLE001  (a test fault or a card answer nothing reads)
        failures.append(f"{type(error).__name__}: {error}")
    finally:
        ipad.close()
    failures += image_tool(mkimage, work, package)
    for failure in failures:
        print(f"FAILED {failure}")
    print(f"a profile with a DES key: {'refused' if not failures else 'NOT as it should be'} (by RSP with nothing left, and by the "
          "image tool; the AES copies taken)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
