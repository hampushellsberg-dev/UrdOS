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

"""UrdOS test: the one-time key of PrepareDownload is drawn until it is a key of its curve.

The private key is BSI TR-03111 v2.1 clause 4.1.1's Algorithm 1 (page 20): a draw kept when it is in 1 to n - 1. For
brainpoolP256r1 a draw misses one time in three, and the card's bound of four draws made 1.27 % of downloads answer a
valid PrepareDownload with undefinedError (core/src/rsp_session.c, OT_DRAWS_MAX now). tests/data/rsp_ot_draws.noise is
a seed of the card's generator (urdos-host --noise) under which the first four draws all miss: with it, PrepareDownload
on brainpoolP256r1 has to be answered downloadResponseOk, three runs in a row, and so on NIST P-256.

Usage: test_rsp_ot_draws.py <urdos-mkimage> <urdos-host> <work dir>
Skipped (77) where the SGP.26 certificates or pySim are not on the machine.
"""
from __future__ import annotations

import pathlib
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
SKIP = 77


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    mkimage, host, work = sys.argv[1], str(pathlib.Path(sys.argv[2]).resolve()), pathlib.Path(sys.argv[3]).resolve()
    try:
        import sgp33_lib
        import test_sgp33_auth as auth

        flash, identity = sgp33_lib.card_image(mkimage, work)
    except (ImportError, sgp33_lib.Unavailable) as error:
        print(f"skipped: the one-time key's draws: {error}")
        return SKIP
    # urdos-host with the card's noise from the file: sgp33_lib.Ipad starts "<host> --flash <file> --stdin".
    wrapper = work / "host_noise.sh"
    wrapper.write_text(f'#!/bin/sh\nexec "{host}" "$1" "$2" --noise "{HERE / "data" / "rsp_ot_draws.noise"}" "$3"\n')
    wrapper.chmod(0o755)
    materials = auth.materials(identity)
    failures = 0
    for curve in ("BRP", "BRP", "BRP", "NIST"):
        shutil.copy(flash, work / "draws.flash")
        ipad = sgp33_lib.Ipad(str(wrapper), work / "draws.flash")
        try:
            problems, session = auth.open_session(ipad, materials, materials[curve], "initial condition")
            found, _otpk = auth.prepare_download(ipad, session, "#PREP_DOWNLOAD_NO_CC")
        finally:
            ipad.close()
        if problems or found:
            failures += 1
            print(f"FAILED {curve}: {'; '.join(problems + found)}")
    print(f"the one-time key's draws: {4 - failures} of 4 PrepareDownloads answered downloadResponseOk under the seed that misses four times")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
