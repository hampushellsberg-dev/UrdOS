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
 * UrdOS: the protection of the Bound Profile Package (core/include/urdos/bsp.h).
 *
 * The cipher, the MAC and the hash are urdos/crypto.h's, the tag and the length of a segment are read by the tree's
 * DER walker. Two things the tree's modes do not have are worked around here and not built a second time: its CMAC
 * takes one piece, so the chaining value is laid in front of the segment in the caller's buffer; its CBC starts from a
 * chaining value of zero, so the ICV is added to the first block after the decryption (P1 = D(C1) xor ICV, NIST SP
 * 800-38A clause 6.2).
 */
#include <string.h>

#include "urdos/bsp.h"
#include "urdos/crypto.h"
#include "urdos/der_out.h"
#include "urdos/wipe.h"

_Static_assert(URDOS_BSP_KEY_LEN == URDOS_AES_BLOCK && URDOS_BSP_HEAD == URDOS_AES_BLOCK, "a key, a chaining value, the head: one block");
/* The NOTE of SGP.22 v2.7 clause 2.5.3: 1020 less the tag, three length octets and the MAC is 1008, 63 blocks, of which one octet is '80'. */
_Static_assert(URDOS_BSP_PLAIN_MAX == URDOS_BSP_SEGMENT_MAX - 1u - 3u - URDOS_BSP_MAC_LEN - 1u, "the largest plaintext of a segment");
_Static_assert((URDOS_BSP_PLAIN_MAX + 1u) % URDOS_AES_BLOCK == 0u, "the largest data field is whole blocks");

/* KeyData is three values of L octets (Annex G, Table 65), SHA-256 gives 32 at a time. */
#define KEY_DATA (3u * URDOS_BSP_KEY_LEN)
#define KEY_DATA_HASHES ((KEY_DATA + URDOS_SHA256_LEN - 1u) / URDOS_SHA256_LEN)
/* Z, the counter of four octets, then SharedInfo: key type, key length, hostId-LV, EID-LV. */
#define AT_COUNTER URDOS_BSP_SHARED_LEN
#define KDF_INPUT_MAX (URDOS_BSP_SHARED_LEN + 4u + 2u + 1u + URDOS_BSP_HOST_ID_MAX + 1u + URDOS_BSP_EID_LEN)

urdos_bsp_error urdos_bsp_error_of(urdos_bsp_result result)
{
    switch (result) {
    case URDOS_BSP_OK:
        return URDOS_BSP_ERROR_NONE;
    case URDOS_BSP_LENGTH:
    case URDOS_BSP_ENCODING:
    case URDOS_BSP_TAG:
    case URDOS_BSP_NO_MAC:
    case URDOS_BSP_BLOCKS:
    case URDOS_BSP_PADDING:
        return URDOS_BSP_ERROR_STRUCTURE;
    case URDOS_BSP_MAC:
        return URDOS_BSP_ERROR_SECURITY;
    case URDOS_BSP_CRT:
        return URDOS_BSP_ERROR_CRT;
    case URDOS_BSP_KEY_LENGTH:
    case URDOS_BSP_CHAINING_LENGTH:
        return URDOS_BSP_ERROR_INPUT;
    case URDOS_BSP_NOT_OPEN:
    case URDOS_BSP_ARGUMENT:
    case URDOS_BSP_COUNTER:
    case URDOS_BSP_CRYPTO:
    case URDOS_BSP_RESULTS:
    default:
        return URDOS_BSP_ERROR_INTERNAL;
    }
}

void urdos_bsp_close(urdos_bsp *bsp)
{
    if (bsp != NULL) {
        urdos_wipe(bsp, sizeof(*bsp));
    }
}

urdos_bsp_result urdos_bsp_open(urdos_bsp *bsp, const uint8_t *shared, size_t shared_len, uint8_t key_type, uint8_t key_len,
                                const uint8_t *host_id, size_t host_id_len, const uint8_t *eid, size_t eid_len)
{
    uint8_t input[KDF_INPUT_MAX];
    uint8_t key_data[KEY_DATA_HASHES * URDOS_SHA256_LEN];
    size_t n = AT_COUNTER;
    uint8_t counter;
    bool ok = true;

    if (bsp == NULL) {
        return URDOS_BSP_ARGUMENT;
    }
    urdos_bsp_close(bsp);
    if (key_type != URDOS_BSP_KEY_TYPE_AES || key_len != URDOS_BSP_KEY_LEN) {
        return URDOS_BSP_CRT;
    }
    if (shared == NULL || shared_len != URDOS_BSP_SHARED_LEN || host_id == NULL || host_id_len == 0u || host_id_len > URDOS_BSP_HOST_ID_MAX ||
        eid == NULL || eid_len != URDOS_BSP_EID_LEN) {
        return URDOS_BSP_ARGUMENT;
    }
    memcpy(input, shared, URDOS_BSP_SHARED_LEN);
    memset(&input[n], 0, 4u);
    n += 4u;
    input[n++] = key_type;
    input[n++] = key_len;
    input[n++] = (uint8_t)host_id_len;
    memcpy(&input[n], host_id, host_id_len);
    n += host_id_len;
    input[n++] = (uint8_t)eid_len;
    memcpy(&input[n], eid, eid_len);
    n += eid_len;
    /* TR-03111 clause 4.3.3: Hi = H(Z || counter || SharedInfo), the counter of 32 bits, big-endian, from 1. */
    for (counter = 1u; ok && counter <= KEY_DATA_HASHES; counter++) {
        input[AT_COUNTER + 3u] = counter;
        ok = urdos_sha256(input, n, &key_data[(size_t)(counter - 1u) * URDOS_SHA256_LEN]);
    }
    if (ok) {
        /* Annex G, Table 65: 1 to L the initial MAC chaining value, L+1 to 2L S-ENC, 2L+1 to 3L S-MAC. */
        memcpy(bsp->chain, &key_data[0], URDOS_BSP_KEY_LEN);
        memcpy(bsp->enc, &key_data[URDOS_BSP_KEY_LEN], URDOS_BSP_KEY_LEN);
        memcpy(bsp->mac, &key_data[2u * URDOS_BSP_KEY_LEN], URDOS_BSP_KEY_LEN);
        /* Amendment D clause 6.2.6: 1 for the first command of the session. */
        bsp->counter = 1u;
        bsp->open = true;
    }
    urdos_wipe(input, sizeof(input));
    urdos_wipe(key_data, sizeof(key_data));
    return ok ? URDOS_BSP_OK : URDOS_BSP_CRYPTO;
}

urdos_bsp_result urdos_bsp_replace_keys(urdos_bsp *bsp, const uint8_t *chaining, size_t chaining_len, const uint8_t *enc, size_t enc_len,
                                        const uint8_t *mac, size_t mac_len)
{
    urdos_bsp_result result = URDOS_BSP_OK;

    if (bsp == NULL) {
        return URDOS_BSP_ARGUMENT;
    }
    if (!bsp->open) {
        return URDOS_BSP_NOT_OPEN;
    }
    if (chaining == NULL || enc == NULL || mac == NULL) {
        result = URDOS_BSP_ARGUMENT;
    } else if (enc_len != URDOS_BSP_KEY_LEN || mac_len != URDOS_BSP_KEY_LEN) {
        /* SGP.22 v2.7 clause 5.5.4: the new keys are of the same length as the old, or the loading is aborted. */
        result = URDOS_BSP_KEY_LENGTH;
    } else if (chaining_len != URDOS_BSP_KEY_LEN) {
        result = URDOS_BSP_CHAINING_LENGTH;
    }
    if (result != URDOS_BSP_OK) {
        urdos_bsp_close(bsp);
        return result;
    }
    memcpy(bsp->enc, enc, URDOS_BSP_KEY_LEN);
    memcpy(bsp->mac, mac, URDOS_BSP_KEY_LEN);
    memcpy(bsp->chain, chaining, URDOS_BSP_KEY_LEN);
    /* Clause 2.5.3: "the encryption counter for ICV calculation is reset to its initial state". */
    bsp->counter = 1u;
    return URDOS_BSP_OK;
}

/* The checks and the work on one segment; what has to happen on every way out is the caller's. */
static urdos_bsp_result unprotect(urdos_bsp *bsp, uint8_t *buffer, size_t len, urdos_bsp_segment *out)
{
    uint8_t *segment = &buffer[URDOS_BSP_HEAD];
    size_t segment_len = len - URDOS_BSP_HEAD;
    urdos_der_item item;
    uint8_t block[URDOS_AES_BLOCK];
    uint8_t *data;
    size_t data_len;
    size_t at = 0u;
    size_t pad;
    size_t i;
    uint32_t counter;
    bool ciphered;
    bool ok;

    if (segment_len > URDOS_BSP_SEGMENT_MAX) {
        return URDOS_BSP_LENGTH;
    }
    if (urdos_der_in_next(segment, segment_len, &at, &item) != URDOS_DER_IN_ITEM || at != segment_len) {
        return URDOS_BSP_ENCODING;
    }
    if (item.tag != URDOS_DER_TAG(URDOS_DER_CONTEXT, URDOS_BSP_TAG_ELEMENTS & 0x1Fu) &&
        item.tag != URDOS_DER_TAG(URDOS_DER_CONTEXT, URDOS_BSP_TAG_CIPHERED & 0x1Fu) &&
        item.tag != URDOS_DER_TAG(URDOS_DER_CONTEXT, URDOS_BSP_TAG_MACED & 0x1Fu)) {
        return URDOS_BSP_TAG;
    }
    if (item.length < URDOS_BSP_MAC_LEN) {
        return URDOS_BSP_NO_MAC;
    }
    data = &segment[item.whole_length - item.length];
    data_len = item.length - URDOS_BSP_MAC_LEN;
    /* SGP.22 v2.7 clause 2.5.4.3: StoreMetadata is MACed only. */
    ciphered = item.tag != URDOS_DER_TAG(URDOS_DER_CONTEXT, URDOS_BSP_TAG_MACED & 0x1Fu);
    if (ciphered && data_len % URDOS_AES_BLOCK != 0u) {
        return URDOS_BSP_BLOCKS;
    }
    /* The counter after 'FF FF FF FF' is not one this card holds: 2 to the 32 segments are no package. */
    if (bsp->counter == 0u) {
        return URDOS_BSP_COUNTER;
    }
    /*
     * Amendment D clause 6.2.4 as SGP.02 v4.2 Figure 46 applies it: the CMAC with S-MAC over the chaining value, the
     * tag, the length (which counts the MAC) and the data field as it came; its first eight octets are the C-MAC,
     * the whole of it the next chaining value.
     */
    memcpy(buffer, bsp->chain, URDOS_BSP_HEAD);
    if (!urdos_aes_cmac(bsp->mac, URDOS_BSP_KEY_LEN, buffer, len - URDOS_BSP_MAC_LEN, block, sizeof(block))) {
        urdos_wipe(block, sizeof(block));
        return URDOS_BSP_CRYPTO;
    }
    /* A difference in any octet, in a time that does not depend on where it is. */
    if (!urdos_same_octets(block, &segment[segment_len - URDOS_BSP_MAC_LEN], URDOS_BSP_MAC_LEN)) {
        urdos_wipe(block, sizeof(block));
        return URDOS_BSP_MAC;
    }
    memcpy(bsp->chain, block, URDOS_BSP_KEY_LEN);
    /* SGP.22 v2.7 clause 2.5.4: counted for each '86', '87' and '88', ciphered or not (Amendment D clause 6.2.6). */
    counter = bsp->counter;
    bsp->counter++;
    if (ciphered && data_len != 0u) {
        /* Clause 6.2.6: the counter left padded with zeroes to a block, encrypted with S-ENC, is the ICV. */
        memset(block, 0, sizeof(block));
        block[12] = (uint8_t)(counter >> 24);
        block[13] = (uint8_t)(counter >> 16);
        block[14] = (uint8_t)(counter >> 8);
        block[15] = (uint8_t)counter;
        ok = urdos_aes_cbc(bsp->enc, URDOS_BSP_KEY_LEN, false, block, sizeof(block), block) &&
             urdos_aes_cbc(bsp->enc, URDOS_BSP_KEY_LEN, true, data, data_len, data);
        for (i = 0u; ok && i < URDOS_AES_BLOCK; i++) {
            data[i] ^= block[i];
        }
        urdos_wipe(block, sizeof(block));
        if (!ok) {
            urdos_wipe(data, data_len);
            return URDOS_BSP_CRYPTO;
        }
        /* GlobalPlatform Card Specification v2.4 clause B.2.3: '80', then zeroes to the end of the block and no further: fifteen at most. */
        pad = 0u;
        while (pad < URDOS_AES_BLOCK - 1u && data[data_len - 1u - pad] == 0x00u) {
            pad++;
        }
        if (data[data_len - 1u - pad] != 0x80u) {
            urdos_wipe(data, data_len);
            return URDOS_BSP_PADDING;
        }
        data_len -= pad + 1u;
    } else {
        urdos_wipe(block, sizeof(block));
    }
    out->tag = segment[0];
    out->data = data;
    out->len = data_len;
    return URDOS_BSP_OK;
}

urdos_bsp_result urdos_bsp_unprotect(urdos_bsp *bsp, uint8_t *buffer, size_t len, urdos_bsp_segment *out)
{
    urdos_bsp_result result;

    if (out != NULL) {
        out->tag = 0u;
        out->data = NULL;
        out->len = 0u;
    }
    if (bsp == NULL) {
        return URDOS_BSP_ARGUMENT;
    }
    if (!bsp->open) {
        return URDOS_BSP_NOT_OPEN;
    }
    if (buffer == NULL || out == NULL || len < URDOS_BSP_HEAD) {
        urdos_bsp_close(bsp);
        return URDOS_BSP_ARGUMENT;
    }
    result = unprotect(bsp, buffer, len, out);
    /* The chaining value lay there. */
    urdos_wipe(buffer, URDOS_BSP_HEAD);
    if (result != URDOS_BSP_OK) {
        urdos_bsp_close(bsp);
    }
    return result;
}
