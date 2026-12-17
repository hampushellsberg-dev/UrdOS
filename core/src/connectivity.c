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
 * UrdOS: a profile's Connectivity Parameters (urdos/connectivity.h).
 */
#include <string.h>

#include "eim_config.h"
#include "internal.h"
#include "urdos/connectivity.h"
#include "urdos/eim_codec.h"
#include "urdos/package.h"

/* Table 3's tags in its order (urdos/connectivity.h). */
static const uint8_t ROW_TAG[URDOS_CONNECTIVITY_ROWS] = {
#define ROW_TAG_ENTRY(name, tag) (uint8_t)(tag),
    URDOS_CONNECTIVITY_TABLE(ROW_TAG_ENTRY)
#undef ROW_TAG_ENTRY
};

/* The outer tags of SGP.02 v4.2 Table 93: 'A0' SMS, 'A1' HTTP (SGP.32 v1.3 Table 2: "HTTP and CoAP"), 'A2' CAT_TP. */
#define TAG_SMS 0xA0u
#define TAG_HTTP 0xA1u
#define TAG_CAT_TP 0xA2u

bool urdos_connectivity_valid(const uint8_t *params, size_t len)
{
    size_t at = 0u;
    unsigned next = 0u;

    if (len > URDOS_CONNECTIVITY_MAX || (len > 0u && params == NULL)) {
        return false;
    }
    while (at < len) {
        uint8_t tag = params[at];
        size_t value_len;
        unsigned row;

        /*
         * A tag of one octet: '00', '80' and 'FF' are no tag and '7F' begins the three-octet format (ETSI TS 101 220 v19
         * clause 7.1.1.1), whose tags Table 3 has none of; b8 set is the CR bit, which "SHALL be set to zero".
         */
        if ((tag & 0x80u) != 0u) {
            return false;
        }
        /* The next row of the table that has this tag: none is taken twice, none out of its order. */
        for (row = next; row < URDOS_CONNECTIVITY_ROWS && ROW_TAG[row] != tag; row++) {
        }
        if (row == URDOS_CONNECTIVITY_ROWS || at + 1u >= len) {
            return false;
        }
        /* The length (TS 101 220 v19 clause 7.1.2): '00' to '7F', or '81' with '80' to 'FF'. */
        if (params[at + 1u] < 0x80u) {
            value_len = params[at + 1u];
            at += 2u;
        } else if (params[at + 1u] == 0x81u && at + 2u < len && params[at + 2u] >= 0x80u) {
            value_len = params[at + 2u];
            at += 3u;
        } else {
            return false;
        }
        if (value_len == 0u || value_len > len - at) {
            return false;
        }
        at += value_len;
        next = row + 1u;
    }
    return true;
}

bool urdos_connectivity_parse(const uint8_t *data, size_t len, bool legacy, const uint8_t **params, size_t *params_len)
{
    size_t at = 0u;

    *params = NULL;
    *params_len = 0u;
    if (len > 0u && data == NULL) {
        return false;
    }
    while (at < len) {
        urdos_der_item item;

        if (urdos_der_in_next(data, len, &at, &item) != URDOS_DER_IN_ITEM) {
            return false;
        }
        if (item.tag == URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 1u)) {
            /* "If several TLVs are provided for the same protocol, the eUICC SHALL use the first TLV" (SGP.02 v4.2 Table 93). */
            if (*params == NULL) {
                if (!urdos_connectivity_valid(item.value, item.length)) {
                    return false;
                }
                *params = item.value;
                *params_len = item.length;
            } else if (!legacy) {
                /* Table 2 of SGP.32 has one 'A1'. */
                return false;
            }
        } else if (!legacy || (item.tag != URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u) &&
                               item.tag != URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 2u))) {
            return false;
        }
    }
    return true;
}

urdos_platform_error urdos_connectivity_store(urdos_platform *platform, uint16_t slot, const uint8_t *params, size_t len)
{
    urdos_profile_about about;
    urdos_platform_error error;

    if (platform == NULL || slot >= platform->shape.slots || !urdos_connectivity_valid(params, len)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open || !urdos_platform_profile_about(platform, slot, &about)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    /* Made the size it takes, then written; a size of nothing removes it, its octets wiped by the file system. */
    error = urdos_platform_file_resize(platform, URDOS_CONNECTIVITY_FILE(slot), (uint32_t)len);
    if (error == URDOS_PLATFORM_OK && len > 0u) {
        error = urdos_platform_file_write(platform, URDOS_CONNECTIVITY_FILE(slot), 0u, params, len);
    }
    return error;
}

bool urdos_connectivity_load(const urdos_platform *platform, uint16_t slot, uint8_t *out, size_t cap, size_t *len)
{
    uint32_t size = 0u;

    *len = 0u;
    if (platform == NULL || slot >= platform->shape.slots || !urdos_platform_file_size(platform, URDOS_CONNECTIVITY_FILE(slot), &size) ||
        size == 0u || size > cap || size > URDOS_CONNECTIVITY_MAX || !urdos_platform_file_read(platform, URDOS_CONNECTIVITY_FILE(slot), 0u, out, size) ||
        !urdos_connectivity_valid(out, size)) {
        return false;
    }
    *len = size;
    return true;
}

urdos_platform_error urdos_connectivity_from_header(urdos_platform *platform, uint16_t slot, const uint8_t *value, size_t len)
{
    const uint8_t *params = NULL;
    size_t params_len = 0u;

    if (!urdos_connectivity_parse(value, len, true, &params, &params_len)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    return urdos_connectivity_store(platform, slot, params, params_len);
}

urdos_sw urdos_connectivity_update(urdos_platform *platform, uint16_t slot, const uint8_t *data, size_t len)
{
    const uint8_t *params = NULL;
    size_t params_len = 0u;
    size_t dgi_len;
    size_t at;
    urdos_platform_error error;

    if (data == NULL || len < 3u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "The data field is defined in Table 2 of section 2.4.4, including tag '3A07'": that DGI and no other. */
    if ((((uint16_t)data[0] << 8) | data[1]) != URDOS_CONNECTIVITY_DGI) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (data[2] < 0xFFu) {
        dgi_len = data[2];
        at = 3u;
    } else if (len >= 5u) {
        dgi_len = ((size_t)data[3] << 8) | data[4];
        at = 5u;
        /* GPCS v2.4 clause 11.1.12: "Implementations may return an error if the length indicator for length < 255 is encoded on three bytes." */
        if (dgi_len < 0xFFu) {
            return URDOS_SW_INCORRECT_DATA;
        }
    } else {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (dgi_len != len - at || !urdos_connectivity_parse(&data[at], dgi_len, false, &params, &params_len)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    error = urdos_connectivity_store(platform, slot, params, params_len);
    if (error == URDOS_PLATFORM_ERR_FULL) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    return (error == URDOS_PLATFORM_OK) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

urdos_sw urdos_isdr_get_connectivity(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    uint16_t slot = URDOS_SLOT_NONE;
    bool enabled = false;
    size_t len = 0u;

    if (urdos_eim_decode_connectivity(card->isdr.request, request_len) != URDOS_EIM_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * "of the currently enabled Profile, if available ... If not available, the parametersNotAvailable error SHALL be
     * returned": no profile enabled, or one that has none. The request's buffer takes them: the request is read.
     */
    if (!urdos_platform_current(card->platform, &slot, &enabled) || !enabled ||
        !urdos_connectivity_load(card->platform, slot, card->isdr.request, sizeof(card->isdr.request), &len)) {
        urdos_eim_encode_connectivity_error(out, URDOS_EIM_CONNECTIVITY_PARAMETERS_NOT_AVAILABLE);
        return URDOS_SW_OK;
    }
    urdos_eim_encode_connectivity(out, card->isdr.request, len);
    return URDOS_SW_OK;
}
