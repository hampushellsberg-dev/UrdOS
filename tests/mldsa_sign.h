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

/* UrdOS tests: the ML-DSA signer for test keys (tests/mldsa_sign.c). */
#ifndef URDOS_TESTS_MLDSA_SIGN_H
#define URDOS_TESTS_MLDSA_SIGN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* KeyGen_internal (FIPS 204 Algorithm 6) from the 32-octet seed xi: the public and the private key of the set. */
bool test_mldsa_keygen(uint8_t set, const uint8_t xi[32], uint8_t *pk, uint8_t *sk);
/* Sign (Algorithm 2), deterministic (rnd of zeroes), over M' = 0 || |ctx| || ctx || msg. */
bool test_mldsa_sign(uint8_t set, const uint8_t *sk, const uint8_t *ctx, size_t ctx_len, const uint8_t *msg, size_t msg_len,
                     uint8_t *sig);

#endif
