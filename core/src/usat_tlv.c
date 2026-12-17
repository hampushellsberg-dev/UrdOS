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
 * UrdOS: the TLV of the USAT Interpreter (TS 31.113 v8.0.0 clause 5; TS 31.114 v8.0.0 clause 4 takes it for its
 * UI-TLVs) and the lookups of the tables in core/include/urdos/usat_interp.h.
 */
#include <stddef.h>
#include <string.h>

#include "urdos/usat_interp.h"

/* Clause 5: a length of 1, 2 or 3 octets, BER (ISO/IEC 7816-6): '00'-'7F', '81 xx', '82 xx xx'. */
static bool read_length(const uint8_t *buf, uint16_t len, uint16_t *at, uint16_t *out)
{
    uint8_t first;

    if (*at >= len) {
        return false;
    }
    first = buf[*at];
    if (first < 0x80u) {
        *out = first;
        *at = (uint16_t)(*at + 1u);
        return true;
    }
    if (first == 0x81u && (uint32_t)*at + 2u <= len) {
        *out = buf[*at + 1u];
        *at = (uint16_t)(*at + 2u);
        return true;
    }
    if (first == 0x82u && (uint32_t)*at + 3u <= len) {
        *out = (uint16_t)((buf[*at + 1u] << 8) | buf[*at + 2u]);
        *at = (uint16_t)(*at + 3u);
        return true;
    }
    return false;
}

urdos_ui_tlv_result urdos_ui_tlv_next(const uint8_t *buf, uint16_t len, uint16_t *at, urdos_ui_tlv *out)
{
    uint16_t pos = *at;
    uint16_t value_len = 0u;
    uint16_t i = 0u;
    uint8_t byte;

    memset(out, 0, sizeof(*out));
    if (buf == NULL || pos >= len) {
        return URDOS_UI_TLV_END;
    }
    out->tag = (uint8_t)(buf[pos] & URDOS_UI_TAG_MASK);
    out->has_attributes = (buf[pos] & URDOS_UI_ATTRIBUTES) != 0u;
    pos = (uint16_t)(pos + 1u);
    if (!read_length(buf, len, &pos, &value_len) || (uint32_t)pos + value_len > len) {
        return URDOS_UI_TLV_MALFORMED;
    }
    out->value = &buf[pos];
    out->len = value_len;
    if (out->has_attributes) {
        /* Clause 5.3: attribute bytes as long as the follow bit is set, each within the value. */
        do {
            if (i >= value_len) {
                return URDOS_UI_TLV_MALFORMED;
            }
            byte = out->value[i];
            if (i < URDOS_UI_ATTRIBUTE_BYTES_READ) {
                out->attributes |= (uint32_t)(byte & 0x7Fu) << (7u * i);
            }
            i++;
        } while ((byte & URDOS_UI_FOLLOW) != 0u);
    }
    out->attribute_bytes = (uint8_t)((i > 0xFFu) ? 0xFFu : i);
    out->data = &out->value[i];
    out->data_len = (uint16_t)(value_len - i);
    out->octets = (uint16_t)(pos + value_len - *at);
    *at = (uint16_t)(pos + value_len);
    return URDOS_UI_TLV_OK;
}

bool urdos_ui_tlv_find(const uint8_t *buf, uint16_t len, uint16_t *at, uint8_t tag, urdos_ui_tlv *out)
{
    /* Each TLV moves `*at` on by its octets, at least two: the loop ends within `len` steps. */
    while (urdos_ui_tlv_next(buf, len, at, out) == URDOS_UI_TLV_OK) {
        if (out->tag == (uint8_t)(tag & URDOS_UI_TAG_MASK)) {
            return true;
        }
    }
    return false;
}

uint8_t urdos_ui_length_put(uint16_t n, uint8_t out[3])
{
    if (n < 0x80u) {
        out[0] = (uint8_t)n;
        return 1u;
    }
    if (n <= 0xFFu) {
        out[0] = 0x81u;
        out[1] = (uint8_t)n;
        return 2u;
    }
    out[0] = 0x82u;
    out[1] = (uint8_t)(n >> 8);
    out[2] = (uint8_t)n;
    return 3u;
}

bool urdos_ui_tlv_put(uint8_t *buf, uint16_t cap, uint16_t *len, uint8_t tag, const uint8_t *attributes, uint8_t attribute_len,
                      const uint8_t *data, uint16_t data_len)
{
    uint8_t head[3];
    uint32_t value_len = (uint32_t)attribute_len + data_len;
    uint8_t n;

    if (value_len > URDOS_UI_LENGTH_MAX || (attribute_len > 0u && attributes == NULL) || (data_len > 0u && data == NULL)) {
        return false;
    }
    n = urdos_ui_length_put((uint16_t)value_len, head);
    if ((uint32_t)*len + 1u + n + value_len > cap) {
        return false;
    }
    buf[*len] = (uint8_t)((tag & URDOS_UI_TAG_MASK) | ((attribute_len > 0u) ? URDOS_UI_ATTRIBUTES : 0u));
    memcpy(&buf[*len + 1u], head, n);
    if (attribute_len > 0u) {
        memcpy(&buf[*len + 1u + n], attributes, attribute_len);
    }
    if (data_len > 0u) {
        memcpy(&buf[*len + 1u + n + attribute_len], data, data_len);
    }
    *len = (uint16_t)(*len + 1u + n + value_len);
    return true;
}

/* The tables as rows: a range lookup in a loop over them (a constant first bound of 0 would be a comparison GCC warns of). */
typedef struct {
    uint8_t first;
    uint8_t last;
    uint8_t kind;
    bool attributes;
} tag_row;

static const tag_row tag_rows[] = {
#define URDOS_UI_TAG_ROW(first, last, name, kind, attributes) { (first), (last), (uint8_t)(kind), (attributes) },
    URDOS_UI_TAG_TABLE(URDOS_UI_TAG_ROW)
#undef URDOS_UI_TAG_ROW
};

static const tag_row *tag_row_of(uint8_t tag)
{
    uint8_t t = (uint8_t)(tag & URDOS_UI_TAG_MASK);
    size_t i;

    for (i = 0u; i < sizeof(tag_rows) / sizeof(tag_rows[0]); i++) {
        if (t >= tag_rows[i].first && t <= tag_rows[i].last) {
            return &tag_rows[i];
        }
    }
    return NULL;
}

urdos_ui_tag_kind urdos_ui_tag_kind_of(uint8_t tag)
{
    const tag_row *row = tag_row_of(tag);

    return (row != NULL) ? (urdos_ui_tag_kind)row->kind : URDOS_UI_RFU;
}

bool urdos_ui_tag_takes_attributes(uint8_t tag)
{
    const tag_row *row = tag_row_of(tag);

    return row != NULL && row->attributes;
}

static const uint16_t error_codes[] = {
#define URDOS_UI_ERROR_CODE(value, name) (value),
    URDOS_UI_ERROR_TABLE(URDOS_UI_ERROR_CODE)
#undef URDOS_UI_ERROR_CODE
};

bool urdos_ui_error_known(uint16_t code)
{
    size_t i;

    for (i = 0u; i < sizeof(error_codes) / sizeof(error_codes[0]); i++) {
        if (error_codes[i] == code) {
            return true;
        }
    }
    return false;
}

typedef struct {
    uint8_t first;
    uint8_t last;
    uint8_t partition;
} partition_row;

static const partition_row partition_rows[] = {
#define URDOS_UI_PARTITION_ROW(first, last, name, partition) { (first), (last), (uint8_t)(partition) },
    URDOS_UI_ENVIRONMENT_TABLE(URDOS_UI_PARTITION_ROW)
#undef URDOS_UI_PARTITION_ROW
};

urdos_ui_partition urdos_ui_partition_of(uint8_t variable)
{
    uint8_t v = URDOS_UI_VARIABLE_OF(variable);
    size_t i;

    for (i = 0u; i < sizeof(partition_rows) / sizeof(partition_rows[0]); i++) {
        if (v >= partition_rows[i].first && v <= partition_rows[i].last) {
            return (urdos_ui_partition)partition_rows[i].partition;
        }
    }
    return URDOS_UI_PARTITION_RFU;
}

typedef struct {
    bool exception;
    uint8_t first;
    uint8_t last;
    uint32_t actions;
} trhc_row;

static const trhc_row default_rows[] = {
#define URDOS_UI_DEFAULT_ROW(is_exception, first, last, bits) { (is_exception), (first), (last), (bits) },
    URDOS_UI_DEFAULT_TRHC_TABLE(URDOS_UI_DEFAULT_ROW)
#undef URDOS_UI_DEFAULT_ROW
};

uint32_t urdos_ui_default_actions(uint8_t general_result, bool exception)
{
    uint32_t actions = 0u;
    size_t i;

    for (i = 0u; i < sizeof(default_rows) / sizeof(default_rows[0]); i++) {
        if (default_rows[i].exception == exception && general_result >= default_rows[i].first && general_result <= default_rows[i].last) {
            actions |= default_rows[i].actions;
        }
    }
    return actions;
}

typedef struct {
    uint8_t first;
    uint8_t last;
    uint8_t mode;
} tar_row;

static const tar_row tar_rows[] = {
#define URDOS_UI_TAR_ROW(first, last, mode) { (first), (last), (uint8_t)(mode) },
    URDOS_UI_TAR_TABLE(URDOS_UI_TAR_ROW)
#undef URDOS_UI_TAR_ROW
};

urdos_ui_mode urdos_ui_mode_of(const uint8_t tar[3])
{
    size_t i;

    if (tar[0] != 0xB2u || tar[1] != 0x00u) {
        return URDOS_UI_MODE_NONE;
    }
    for (i = 0u; i < sizeof(tar_rows) / sizeof(tar_rows[0]); i++) {
        if (tar[2] >= tar_rows[i].first && tar[2] <= tar_rows[i].last) {
            return (urdos_ui_mode)tar_rows[i].mode;
        }
    }
    return URDOS_UI_MODE_RFU;
}

static const tag_row ui_tlv_rows[] = {
#define URDOS_UI_TLV_ROW(first, last, name, kind, attributes) { (first), (last), (uint8_t)(kind), (attributes) },
    URDOS_UI_TLV_TABLE(URDOS_UI_TLV_ROW)
#undef URDOS_UI_TLV_ROW
};

static const tag_row *ui_tlv_row_of(uint8_t tag)
{
    uint8_t t = (uint8_t)(tag & URDOS_UI_TAG_MASK);
    size_t i;

    for (i = 0u; i < sizeof(ui_tlv_rows) / sizeof(ui_tlv_rows[0]); i++) {
        if (t >= ui_tlv_rows[i].first && t <= ui_tlv_rows[i].last) {
            return &ui_tlv_rows[i];
        }
    }
    return NULL;
}

urdos_ui_tlv_kind urdos_ui_tlv_kind_of(uint8_t tag)
{
    const tag_row *row = ui_tlv_row_of(tag);

    return (row != NULL) ? (urdos_ui_tlv_kind)row->kind : URDOS_UI_KIND_NONE;
}

bool urdos_ui_tlv_takes_attributes(uint8_t tag)
{
    const tag_row *row = ui_tlv_row_of(tag);

    return row != NULL && row->attributes;
}

static const uint16_t adm_error_codes[] = {
#define URDOS_UI_ADM_ERROR_CODE(code, name, additional) (code),
    URDOS_UI_ADM_ERROR_TABLE(URDOS_UI_ADM_ERROR_CODE)
#undef URDOS_UI_ADM_ERROR_CODE
};

bool urdos_ui_adm_error_known(uint16_t code)
{
    size_t i;

    for (i = 0u; i < sizeof(adm_error_codes) / sizeof(adm_error_codes[0]); i++) {
        if (adm_error_codes[i] == code) {
            return true;
        }
    }
    return false;
}

uint8_t urdos_ui_parameter_sets(uint8_t index)
{
    switch (index) {
#define URDOS_UI_PARAMETER_CASE(value, name, sets) \
    case (value):                                  \
        return (uint8_t)(sets);
        URDOS_UI_PARAMETER_TABLE(URDOS_UI_PARAMETER_CASE)
#undef URDOS_UI_PARAMETER_CASE
    default:
        return 0u;
    }
}

bool urdos_ui_length_read(const uint8_t *buf, uint16_t len, uint16_t *at, uint16_t *out)
{
    return buf != NULL && read_length(buf, len, at, out);
}

/* TS 31.114 v8.0.0 Table 5.2 (core/include/urdos/usat_interp.h): the rows, read by their number. */
static const struct {
    uint8_t parameter;
    uint8_t sets;
    uint8_t octets;
} config_rows[URDOS_UI_ROW_COUNT] = {
#define URDOS_UI_CONFIG_ROW(name, parameter, sets, octets) [URDOS_UI_ROW_##name] = { (parameter), (uint8_t)(sets), (octets) },
    URDOS_UI_CONFIG_TABLE(URDOS_UI_CONFIG_ROW)
#undef URDOS_UI_CONFIG_ROW
};

uint8_t urdos_ui_row_sets(urdos_ui_config_row row)
{
    return ((unsigned)row < URDOS_UI_ROW_COUNT) ? config_rows[row].sets : 0u;
}

uint8_t urdos_ui_row_parameter(urdos_ui_config_row row)
{
    return ((unsigned)row < URDOS_UI_ROW_COUNT) ? config_rows[row].parameter : 0u;
}

uint8_t urdos_ui_row_octets(urdos_ui_config_row row)
{
    return ((unsigned)row < URDOS_UI_ROW_COUNT) ? config_rows[row].octets : 0u;
}

uint16_t urdos_ui_row_offset(urdos_ui_config_row row)
{
    uint16_t at = 0u;
    unsigned i;

    for (i = 0u; i < (unsigned)row && i < URDOS_UI_ROW_COUNT; i++) {
        at = (uint16_t)(at + config_rows[i].octets);
    }
    return at;
}

uint8_t urdos_ui_set_of(urdos_ui_mode mode)
{
    switch (mode) {
    case URDOS_UI_MODE_PULL:
        return URDOS_UI_IN_PULL;
    case URDOS_UI_MODE_PUSH:
        return URDOS_UI_IN_PUSH;
    case URDOS_UI_MODE_ADMINISTRATION:
        return URDOS_UI_IN_ADMINISTRATION;
    default:
        return 0u;
    }
}

/* TS 31.114 v8.0.0 Tables 5.5 and 5.6 (core/include/urdos/usat_interp.h). */
static const struct {
    uint8_t push;
    uint8_t adm;
} state_rows[URDOS_UI_STATE_COUNT] = {
#define URDOS_UI_STATE_ROW(name, push, adm) [URDOS_UI_STATE_##name] = { (uint8_t)(push), (uint8_t)(adm) },
    URDOS_UI_STATE_TABLE(URDOS_UI_STATE_ROW)
#undef URDOS_UI_STATE_ROW
};

urdos_ui_push_handling urdos_ui_push_handling_in(urdos_ui_state state)
{
    /* A state the tables do not name is none the interpreter takes: the push is kept, as in the last row. */
    return ((unsigned)state < URDOS_UI_STATE_COUNT) ? (urdos_ui_push_handling)state_rows[state].push : URDOS_UI_PUSH_KEEP;
}

urdos_ui_adm_handling urdos_ui_adm_handling_in(urdos_ui_state state)
{
    return ((unsigned)state < URDOS_UI_STATE_COUNT) ? (urdos_ui_adm_handling)state_rows[state].adm : URDOS_UI_ADM_DISCARD;
}
