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
 * UrdOS: the cipher and the tag of the store's pages (core/include/urdos/store.h; design
 * row C25 for the tag), and the two keys they take from the one key the chip holds.
 *
 * The cipher: AES in CTR mode (NIST SP 800-38A clause 6.5) under the cipher's key, its counter block made of a value of
 * the format, the page's running number, its physical and its logical page number, the block number in its last
 * octet: no two pages of one format share a stream (core/include/urdos/store.h says why), and with a value that changes
 * at each format, no two formats do either.
 *
 * The tag: CMAC (NIST SP 800-38B clause 6.2) under the tag's key over what the page says and holds as it is on the
 * flash, its place and the format value, truncated to 64 bits. The tag is over the content as ciphered, so a page is
 * proven before anything of it is deciphered.
 */
#include <string.h>

#include "urdos/crypto.h"
#include "urdos/store.h"
#include "urdos/wipe.h"

/* SP 800-108r1-upd1 clause 4.1: the Label of the store's keys, and L = 256 bits (two keys of 128) as [L]_32. */
static const uint8_t KEY_LABEL[] = { 'U', 'r', 'd', 'O', 'S', ' ', 's', 't', 'o', 'r', 'e' };
#define KEY_BITS 256u

bool urdos_store_key(const uint8_t *key, size_t key_len, uint8_t which, uint8_t *out)
{
    /* [i]_32 || Label || 0x00 || Context (empty) || [L]_32. */
    uint8_t input[4u + sizeof(KEY_LABEL) + 1u + 4u];
    size_t at = 0u;
    bool ok;

    /* Step 2 of clause 4.1 holds for n = 2 and r = 32; only K(1) and K(2) are keys of the store. */
    if (key == NULL || out == NULL || (which != URDOS_STORE_KEY_TAG && which != URDOS_STORE_KEY_CIPHER)) {
        return false;
    }
    input[at++] = 0u;
    input[at++] = 0u;
    input[at++] = 0u;
    input[at++] = which;
    memcpy(&input[at], KEY_LABEL, sizeof(KEY_LABEL));
    at += sizeof(KEY_LABEL);
    input[at++] = 0x00u;
    input[at++] = (uint8_t)(KEY_BITS >> 24);
    input[at++] = (uint8_t)(KEY_BITS >> 16);
    input[at++] = (uint8_t)(KEY_BITS >> 8);
    input[at++] = (uint8_t)KEY_BITS;
    ok = urdos_aes_cmac(key, key_len, input, at, out, URDOS_STORE_KEY_LEN);
    if (!ok) {
        urdos_wipe(out, URDOS_STORE_KEY_LEN);
    }
    return ok;
}

bool urdos_store_aes_ctr(const uint8_t *key, size_t key_len, uint32_t format, uint32_t seq, uint16_t ppn, uint16_t lpn,
                         uint8_t *content, uint16_t len)
{
    uint8_t counter[URDOS_AES_BLOCK];

    /* A page holds at most 15 blocks: the last octet counts them and carries into nothing else. */
    if (len > 15u * URDOS_AES_BLOCK) {
        return false;
    }
    memset(counter, 0, sizeof(counter));
    counter[0] = (uint8_t)(format >> 24);
    counter[1] = (uint8_t)(format >> 16);
    counter[2] = (uint8_t)(format >> 8);
    counter[3] = (uint8_t)format;
    counter[4] = (uint8_t)(seq >> 24);
    counter[5] = (uint8_t)(seq >> 16);
    counter[6] = (uint8_t)(seq >> 8);
    counter[7] = (uint8_t)seq;
    counter[8] = (uint8_t)(ppn >> 8);
    counter[9] = (uint8_t)ppn;
    counter[10] = (uint8_t)(lpn >> 8);
    counter[11] = (uint8_t)lpn;
    return urdos_aes_ctr(key, key_len, counter, content, len, content);
}

bool urdos_store_aes_cmac(const uint8_t *key, size_t key_len, uint32_t format, uint16_t ppn, const uint8_t *header,
                          const uint8_t *content, uint16_t len, uint8_t *out)
{
    /* The format value, the place, the header before the tag, the content: one message for the library's CMAC. */
    uint8_t message[4u + 2u + URDOS_STORE_H_TAG + (URDOS_STORE_PAGE_MAX - URDOS_STORE_HEADER_TAGGED)];
    bool ok;

    if (header == NULL || (content == NULL && len != 0u) || out == NULL || len > (URDOS_STORE_PAGE_MAX - URDOS_STORE_HEADER_TAGGED)) {
        return false;
    }
    message[0] = (uint8_t)(format >> 24);
    message[1] = (uint8_t)(format >> 16);
    message[2] = (uint8_t)(format >> 8);
    message[3] = (uint8_t)format;
    message[4] = (uint8_t)(ppn >> 8);
    message[5] = (uint8_t)ppn;
    memcpy(&message[6], header, URDOS_STORE_H_TAG);
    if (len != 0u) {
        memcpy(&message[6u + URDOS_STORE_H_TAG], content, len);
    }
    /* Nothing secret in the message: the header is clear on the flash and the content ciphered as it is there. */
    ok = urdos_aes_cmac(key, key_len, message, 6u + URDOS_STORE_H_TAG + (size_t)len, out, URDOS_STORE_TAG);
    return ok;
}
