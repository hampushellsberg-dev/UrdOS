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

"""UrdOS tests: what tools/size_report.py counts as the card's library
and as the applet runtime, on a linker map the test writes.

With the runtime of subprojects/urdos-rt the card's library liburdos-core.a holds UrdOS's own objects, compiled for
urdos-core-base, and the subproject's, compiled for its library; the linker's map names each member by its path. Both
have to be counted as the card's, and the subproject's as the runtime's; the crypto library stays apart.
"""
import os
import pathlib
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools'))
import size_report  # noqa: E402

MAP = """Archive member included to satisfy reference by file (symbol)

Linker script and memory map

 .text.urdos_card_init
                0x100006a0       0x54 liburdos-core-base.a.p/core_src_card.c.o
 .text.dummy    0x10000700       0x30 subprojects/urdos-rt/liburdos-rt.a.p/rt_dummy.c.o
 .bss.place     0x20000010       0x08 subprojects/urdos-rt/liburdos-rt.a.p/rt_dummy.c.o
 .text.urdos_tx_begin
                0x10000900       0x10 liburdos-core.a.p/core_src_tx.c.o
 .text.mbedtls_aes_crypt_ecb
                0x10000a00       0x20 liburdos-crypto.a.p/vendor_mbedtls-3.6.8_library_aes.c.o
"""


def main():
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, 'probe.map')
        with open(path, 'w', encoding='utf-8') as f:
            f.write(MAP)
        core = size_report.core_objects(pathlib.Path(path))
        crypto = size_report.core_objects(pathlib.Path(path), 'liburdos-crypto.a')
    want = {
        'liburdos-core-base.a.p/core_src_card.c.o': {'code': 0x54, 'ram': 0},
        'subprojects/urdos-rt/liburdos-rt.a.p/rt_dummy.c.o': {'code': 0x30, 'ram': 0x08},
        'liburdos-core.a.p/core_src_tx.c.o': {'code': 0x10, 'ram': 0},
    }
    if core != want:
        print('FAILED: the card\'s library is not what the map holds of it: %r' % core)
        failures += 1
    if list(crypto) != ['liburdos-crypto.a.p/vendor_mbedtls-3.6.8_library_aes.c.o']:
        print('FAILED: the crypto library is not apart: %r' % crypto)
        failures += 1
    runtime = sorted(name for name in core if size_report.runtime_object(name))
    if runtime != ['subprojects/urdos-rt/liburdos-rt.a.p/rt_dummy.c.o']:
        print('FAILED: the runtime\'s objects are not the subproject\'s: %r' % runtime)
        failures += 1
    print('size report parts: the card\'s library of UrdOS\'s objects and the subproject\'s, the runtime\'s part, '
          'the crypto library apart; %d failures' % failures)
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
