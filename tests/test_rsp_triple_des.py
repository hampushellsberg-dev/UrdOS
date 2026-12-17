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

"""UrdOS test: a profile's DES keys taken as triple DES, and one of 8 octets refused.

A key of keyType '80' (GPCS v2.4 Table 11-16) is triple DES where its 8-octet keys differ: two keys in 16 octets, three
in 24 (TS 102 225 v18.0.0 clauses 5.1.2 and 5.1.3.1; core/src/sd_key.c urdos_sd_des_key_allowed). One of 8 octets
is refused: the value out of range, PEStatus bad-values (status 3, TCA v3.4.1 page 65), and the installation aborted.
One of 16 octets whose keys are the same is single DES: it is left out, and the profile installs (UX-97).

1. RSP: PROFILE_OPERATIONAL1 as SGP.23 v1.14 Annex E writes it (its SCP80 keys "keyType '80'H", pages 862 to 864),
   downloaded by the S_SM-DP+ of tests/sgp33_download.py. The MNO-SD's keys are triple DES; the SSD's keys
   are cut to 8 octets, so the Profile Installation Result is an errorResult at
   loadProfileElements with installFailedDueToPEProcessingError (SGP.22 v2.7 clause 2.5.6), its simaResponse names
   bad-values for the SSD's element, and no profile is there afterwards. The same profile with the SSD's two keys
   different, every key still of type '80', installs on that card next.
2. The image tool: the GSMA test profile with RAM / RFM (TS.48 v7.0, NoBERTLV), whose key version 1 is DES of 16 octets
   with two different keys, is taken by `urdos-mkimage --package` and by tools/upp2prov.py; so is its copy with
   those keys made single DES of 16 octets, without them; the copy with keys of 8 octets is refused by both
   (saip_edit.des_as_single_des).

Usage: test_rsp_triple_des.py <urdos-mkimage> <urdos-host> <work dir> <TS.48 package with RAM / RFM>
Skipped (77) where the SGP.26 certificates, pySim or the package are not on the machine.
"""
from __future__ import annotations

import copy
import pathlib
import re
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
SKIP = 77
BAD_VALUES = 3
SSD_IDENTIFICATION = 8  # the SSD's sd-Header identification in profile_elements()
# The SSD's key with its two 8-octet keys different: triple DES of two keys (a test value).
SSD_TDEA_KEY = bytes.fromhex("11223344556677888877665544332211")


def with_ssd_key(key_type: int, value: bytes) -> bytes:
    """#UPP_OP_PROF1 with every SCP80 key of type key_type and the SSD's three keys `value`, in DER."""
    import sgp33_download as dl
    from pySim.esim import saip

    elements = copy.deepcopy(dl.profile_elements(1, key_type=key_type))
    for name, element in elements:
        if name == "securityDomain" and element["sd-Header"]["identification"] == SSD_IDENTIFICATION:
            for key in element["keyList"]:
                key["keyComponents"][0]["keyData"] = value
    return b"".join(saip.asn1.encode("ProfileElement", element) for element in elements)


def rsp(ipad, identity) -> list[str]:
    import sgp33_download as dl
    import test_sgp33_download as t
    from pySim.esim import saip

    smdp, problems = t.start(ipad, identity, "des/1")
    if problems:
        return problems
    bpp = smdp.generate_bpp(meta=dl.metadata("OP_PROF1"), upp_der=with_ssd_key(dl.ANNEX_KEY_TYPE, SSD_TDEA_KEY[:8]))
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
    if not any(s.get("status") == BAD_VALUES and s.get("identification") == SSD_IDENTIFICATION for s in statuses):
        problems.append(f"step 2: the simaResponse {statuses} names no bad-values for the SSD's single DES key (identification "
                        f"{SSD_IDENTIFICATION})")
    problems += t.no_profile(smdp, dl.ICCID_OP_PROF1, "step 3")
    # Every key triple DES: installed on the card that refused the single DES one.
    second = dl.Smdp(ipad, identity, "NIST", seed="des/2")
    more = second.mutual_authentication("step 4")
    data, sw = second.prepare_download("NO_CC")
    more += second.check_prepare_ok(data, sw, "step 4 #PREP_DOWNLOAD_NO_CC")
    if more:
        return problems + more
    bpp = second.generate_bpp(meta=dl.metadata("OP_PROF1"), upp_der=with_ssd_key(dl.ANNEX_KEY_TYPE, SSD_TDEA_KEY))
    more = t.segments(second, bpp, ["seg_init", "seg_a0", "seg_a1"], ["step 5 IC4", "step 5 IC5", "step 5 IC6"])
    if not more:
        more, _ = t.pir_last(second, bpp, "seg_a3", "step 5", ("success",), iccid=dl.ICCID_OP_PROF1)
    return problems + more


def image_tool(mkimage: str, work: pathlib.Path, package: pathlib.Path) -> list[str]:
    import saip_edit

    problems = []
    tdea = work / "tdea.der"
    tdea.write_bytes(saip_edit.join(saip_edit.without_os_files(saip_edit.without_csim(saip_edit.split(package.read_bytes())))))
    if tdea.read_bytes().count(b"\x80\x01\x80\x86\x10") == 0:
        return [f"{package.name}: the package has no DES key of 16 octets, so it proves nothing here"]
    copies = [("the package's triple DES keys", tdea, True, None, None)]
    for octets, upp2prov_reason in ((16, None), (8, "triple DES key of 8 bytes")):  # 16: left out, the rest installed (UX-97)
        single = work / f"single{octets}.der"
        single.write_bytes(saip_edit.join(saip_edit.des_as_single_des(saip_edit.split(tdea.read_bytes()), octets)))
        copies.append((f"its copy with single DES keys of {octets} octets", single, octets == 16, BAD_VALUES, upp2prov_reason))
    for name, der, taken, status, reason in copies:
        made = subprocess.run([mkimage, "--package", str(der), str(work / f"{der.stem}.img")], capture_output=True, text=True, timeout=60)
        if (made.returncode == 0) != taken:
            problems.append(f"urdos-mkimage --package: {name} {'refused' if taken else 'taken'}: {made.stderr.strip()[-200:]}")
        elif not taken and not re.search(rf"\bstatus {status}\b", made.stderr):
            problems.append(f"urdos-mkimage --package refused {name} for another reason: {made.stderr.strip()[-200:]}")
        prov = subprocess.run([sys.executable, str(HERE.parent / "tools" / "upp2prov.py"), str(der), str(work / f"{der.stem}.prov")],
                              capture_output=True, text=True, timeout=120)
        if (prov.returncode == 0) != taken:
            problems.append(f"upp2prov.py: {name} {'refused' if taken else 'taken'}: {prov.stderr.strip()[-200:]}")
        elif not taken and reason not in prov.stderr:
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
        print(f"skipped: a profile with DES keys: {error}")
        return SKIP
    if not package.is_file():
        print(f"skipped: a profile with DES keys: no {package}")
        return SKIP
    failures = []
    card = work / "des.flash"
    shutil.copy(flash, card)
    ipad = sgp33_lib.Ipad(host, card)
    try:
        failures += rsp(ipad, identity)
    except Exception as error:  # noqa: BLE001  (a test fault or a card answer nothing reads)
        failures.append(f"{type(error).__name__}: {error}")
    finally:
        ipad.close()
    failures += image_tool(mkimage, work, package)
    for failure in failures:
        print(f"FAILED {failure}")
    print(f"a profile with DES keys: {'triple DES taken, 16 octets of single DES left out, 8 octets refused' if not failures else 'NOT as it should be'} (by RSP, "
          "with nothing left after a refusal, and by the image tool)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
