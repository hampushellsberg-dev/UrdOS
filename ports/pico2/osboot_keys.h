/* SPDX-License-Identifier: GPL-3.0-or-later
 * -----------------------------------------------------------------------------
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */

/*
 * UrdOS on the Pico 2: the keys the boot code trusts, constants of its own build (urdos/osupdate.h URDOS_OSU_KEYS_MAX).
 *
 * TEST KEYS ONLY. Index 0 is the public point of the tests' first private scalar ('0511A7E57' then
 * 1, tests/test_osupdate.c), which anyone can sign with; indexes 1 to 3 are empty (curve none).
 * The manufacturer's keys replace this file when the manufacturer makes them, with a script that
 * prints only their public points, the second kept offline, and never from a file of this tree.
 */
#ifndef URDOS_PICO2_OSBOOT_KEYS_H
#define URDOS_PICO2_OSBOOT_KEYS_H

#include "urdos/osupdate.h"

#define OSBOOT_KEYS_ARE_TEST_KEYS 1
/*
 * Bit i set for a root key at index i (urdos_osu_trust.roots), at most one. The test keys hold no root: a boot code
 * of one tier, which takes no rotation. urdos-build's boot-keys writes the owner's (tools/urdos_build/keys.py).
 */
#define OSBOOT_ROOT_KEYS 0x00u
static const urdos_rsp_public_key OSBOOT_KEYS[URDOS_OSU_KEYS_MAX] = {
    { URDOS_RSP_CURVE_P256,
      { 0x04u, 0x01u, 0x4Du, 0x11u, 0x53u, 0x2Fu, 0xB7u, 0x0Du, 0x51u, 0x7Cu, 0xB2u, 0xCBu, 0xBAu, 0x53u, 0x6Eu, 0xB7u, 0x0Bu,
        0xA3u, 0x15u, 0xB8u, 0x20u, 0x29u, 0x1Cu, 0x47u, 0x7Du, 0xD5u, 0x90u, 0x87u, 0xA8u, 0x1Cu, 0x0Du, 0xB3u, 0xE7u,
        0xDDu, 0xEFu, 0x1Cu, 0x7Eu, 0xE7u, 0xFAu, 0x29u, 0xE0u, 0x2Du, 0x71u, 0x68u, 0x5Fu, 0x75u, 0x09u, 0x79u, 0x83u,
        0xD8u, 0xBFu, 0x2Cu, 0x4Au, 0x8Au, 0x15u, 0xA4u, 0xD2u, 0x7Du, 0xB7u, 0x73u, 0x31u, 0xFEu, 0x09u, 0x71u, 0x22u } },
    { URDOS_RSP_CURVE_NONE, { 0u } },
    { URDOS_RSP_CURVE_NONE, { 0u } },
    { URDOS_RSP_CURVE_NONE, { 0u } },
};

/*
 * With OSBOOT_HYBRID the keys' ML-DSA halves and the root's ML-DSA public key (test keys,
 * osboot_keys_pq.h, written by tests/pq_boot_keys.py); without, a boot code of ECDSA alone (format 1).
 */
#ifndef OSBOOT_HYBRID
#define OSBOOT_HYBRID 0
#endif
#if OSBOOT_HYBRID
#include "osboot_keys_pq.h"
#endif

#endif
