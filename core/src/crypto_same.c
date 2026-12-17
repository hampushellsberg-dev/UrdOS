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

/* UrdOS: comparing with a secret, from the pinned crypto library (vendor/README.md). */
#include "mbedtls/constant_time.h"

#include "urdos/crypto.h"

bool urdos_same_octets(const uint8_t *a, const uint8_t *b, size_t len)
{
    return mbedtls_ct_memcmp(a, b, len) == 0;
}
