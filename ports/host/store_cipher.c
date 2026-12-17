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
 * UrdOS host port: the store's pages under AES-128 in CTR mode and proven by their tag (CMAC, design row C25), both
 * keys taken from one test key as the board's will be from the key the chip holds (ports/host/store_cipher.h).
 */
#include "store_cipher.h"

#include <string.h>

#include "urdos/wipe.h"

/* A test key, not a secret: sixteen ASCII characters, the same on every workstation. */
static const uint8_t test_key[16] = { 0x73u, 0x69u, 0x6Du, 0x4Fu, 0x53u, 0x20u, 0x73u, 0x74u,
                                      0x6Fu, 0x72u, 0x65u, 0x20u, 0x74u, 0x65u, 0x73u, 0x74u };

/* The two keys of the test key, derived once: they are no secret on the workstation, and deriving them for every page
 * (two CMACs and a key schedule each) took a third of the fuzz target's time. The board derives its own from the chip. */
static bool test_store_key(uint8_t which, uint8_t out[URDOS_STORE_KEY_LEN])
{
    static uint8_t keys[2][URDOS_STORE_KEY_LEN];
    static bool made[2];
    unsigned i = (which == URDOS_STORE_KEY_TAG) ? 0u : 1u;

    if (!made[i]) {
        if (!urdos_store_key(test_key, sizeof(test_key), which, keys[i])) {
            return false;
        }
        made[i] = true;
    }
    memcpy(out, keys[i], URDOS_STORE_KEY_LEN);
    return true;
}

static bool apply(void *ctx, uint32_t seq, uint16_t ppn, uint16_t lpn, uint8_t *content, uint16_t len)
{
    uint8_t key[URDOS_STORE_KEY_LEN];
    bool ok;

    (void)ctx;
    /* One key for every store of the workstation, and no value of the format: a store made again takes the streams of
     * the one before. A test key allows it; the board's cipher does not. */
    ok = test_store_key(URDOS_STORE_KEY_CIPHER, key) && urdos_store_aes_ctr(key, sizeof(key), 0u, seq, ppn, lpn, content, len);
    urdos_wipe(key, sizeof(key));
    return ok;
}

static bool tag(void *ctx, uint16_t ppn, const uint8_t *header, const uint8_t *content, uint16_t len, uint8_t *out)
{
    uint8_t key[URDOS_STORE_KEY_LEN];
    bool ok;

    (void)ctx;
    ok = test_store_key(URDOS_STORE_KEY_TAG, key) && urdos_store_aes_cmac(key, sizeof(key), 0u, ppn, header, content, len, out);
    urdos_wipe(key, sizeof(key));
    return ok;
}

const urdos_store_cipher urdos_host_store_cipher = { NULL, apply, tag };
