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
 * UrdOS tests: the platform of tests/test_metadata.c and tests/test_notify.c. A store on the flash model of its
 * own, the platform on it with the identity of tests/data/euicc_identity (both curves: the keys, CERT.EUICC.ECDSA
 * and CERT.EUM.ECDSA of SGP.26 Variant O) and two CI records, and the two profiles of tools/vectors/notify.py: A
 * in slot 0 (enabled, NIST P-256, every member), B in slot 1 (disabled, brainpoolP256r1).
 */
#ifndef URDOS_TEST_NOTIFY_SUPPORT_H
#define URDOS_TEST_NOTIFY_SUPPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "flash_model.h"
#include "urdos/es10_profile.h"
#include "urdos/platform.h"

#define NS_LOGICAL 96u
#define NS_ROOM 48u
#define NS_SLOTS 3u
/* Each profile's slice: its file system is no part of these tests, so a few units. */
#define NS_PROFILE_ROOM 4u

extern flash_model ns_flash;
extern urdos_platform ns_platform;

/* A store formatted and the platform made on it with `room` units (NS_ROOM or less), and nothing else. */
bool ns_fresh(bool by_page, uint16_t room);
/* The store and the platform mounted again from the flash as it is: after a cut, or for a second look. */
bool ns_mount(void);
bool ns_begin(void);
bool ns_commit(void);
/* The identity into the platform, inside the transaction. */
bool ns_identity(void);
/* SK.EUICC.ECDSA of one curve alone, inside the transaction. */
bool ns_key(uint8_t curve);
/* Profile 'A' or 'B' made in its slot with its registry record and its metadata, inside the transaction. */
bool ns_profile(char which);
/* The two above in a transaction of their own, on a fresh platform. */
bool ns_fresh_with_profiles(bool by_page, uint16_t room);
/* The decoded StoreMetadataRequest of a profile (its pointers into the vector), with the dpProprietaryData of ConfigureISDP for A. */
bool ns_metadata_of(char which, urdos_es10_profile *profile);
const uint8_t *ns_iccid(char which);
/* A blinding source for urdos_rsp_sign: bytes of a counter, never none. */
bool ns_blind(void *context, uint8_t *out, size_t len);
/* Whether `part` is found in `whole`. */
bool ns_holds(const uint8_t *whole, size_t whole_len, const uint8_t *part, size_t part_len);

#endif
