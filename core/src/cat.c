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

/* UrdOS: the tables of the card application toolkit (core/include/urdos/cat.h). TS 102 223 v18.3 clauses 8 and 9. */
#include "urdos/cat.h"

const urdos_cat_command_row urdos_cat_command_rows[] = {
#define URDOS_CAT_COMMAND_ROW(first, last, name, use) { (first), (last), (uint8_t)(use) },
    URDOS_CAT_COMMAND_TABLE(URDOS_CAT_COMMAND_ROW)
#undef URDOS_CAT_COMMAND_ROW
};
const unsigned urdos_cat_command_row_count = sizeof(urdos_cat_command_rows) / sizeof(urdos_cat_command_rows[0]);

const urdos_cat_result_row urdos_cat_result_rows[] = {
#define URDOS_CAT_RESULT_ROW(value, name, klass) { (value), (uint8_t)(klass) },
    URDOS_CAT_RESULT_TABLE(URDOS_CAT_RESULT_ROW)
#undef URDOS_CAT_RESULT_ROW
};
const unsigned urdos_cat_result_row_count = sizeof(urdos_cat_result_rows) / sizeof(urdos_cat_result_rows[0]);

const urdos_cat_event_row urdos_cat_event_rows[] = {
#define URDOS_CAT_EVENT_ROW(value, name, use) { (value), (uint8_t)(use) },
    URDOS_CAT_EVENT_TABLE(URDOS_CAT_EVENT_ROW)
#undef URDOS_CAT_EVENT_ROW
};
const unsigned urdos_cat_event_row_count = sizeof(urdos_cat_event_rows) / sizeof(urdos_cat_event_rows[0]);

const urdos_cat_device_row urdos_cat_device_rows[] = {
#define URDOS_CAT_DEVICE_ROW(first, last, name) { (first), (last) },
    URDOS_CAT_DEVICE_TABLE(URDOS_CAT_DEVICE_ROW)
#undef URDOS_CAT_DEVICE_ROW
};
const unsigned urdos_cat_device_row_count = sizeof(urdos_cat_device_rows) / sizeof(urdos_cat_device_rows[0]);

const uint8_t urdos_cat_response_objects[] = {
#define URDOS_CAT_RESPONSE_OBJECT(tag) (tag),
    URDOS_CAT_RESPONSE_OBJECT_TABLE(URDOS_CAT_RESPONSE_OBJECT)
#undef URDOS_CAT_RESPONSE_OBJECT
};
const unsigned urdos_cat_response_object_count = sizeof(urdos_cat_response_objects) / sizeof(urdos_cat_response_objects[0]);

uint8_t urdos_cat_result_class_of(uint8_t general)
{
    unsigned i;

    for (i = 0u; i < urdos_cat_result_row_count; i++) {
        if (urdos_cat_result_rows[i].value == general) {
            return urdos_cat_result_rows[i].klass;
        }
    }
    return 0u;
}

bool urdos_cat_is_response_object(uint16_t tag)
{
    unsigned i;

    for (i = 0u; i < urdos_cat_response_object_count; i++) {
        if (urdos_cat_response_objects[i] == tag) {
            return true;
        }
    }
    return false;
}

bool urdos_cat_is_device(uint8_t value)
{
    unsigned i;

    for (i = 0u; i < urdos_cat_device_row_count; i++) {
        if (value >= urdos_cat_device_rows[i].first && value <= urdos_cat_device_rows[i].last) {
            return true;
        }
    }
    return false;
}

/* TS 102 223 v18.3 clause 6.11: one row per command of Tables 6.1 to 6.3. */
typedef struct {
    uint8_t type;
    uint64_t results;
} possible_row;

static const possible_row POSSIBLE[] = {
#define URDOS_CAT_POSSIBLE_ROW(type, name, results) { (type), (results) },
    URDOS_CAT_POSSIBLE_RESULT_TABLE(URDOS_CAT_POSSIBLE_ROW)
#undef URDOS_CAT_POSSIBLE_ROW
};

bool urdos_cat_result_table_has(uint8_t type)
{
    unsigned i;

    for (i = 0u; i < sizeof(POSSIBLE) / sizeof(POSSIBLE[0]); i++) {
        if (POSSIBLE[i].type == type) {
            return true;
        }
    }
    return false;
}

bool urdos_cat_result_possible(uint8_t type, uint8_t general)
{
    unsigned i;

    if (urdos_cat_result_class_of(general) == 0u) {
        return false;
    }
    for (i = 0u; i < sizeof(POSSIBLE) / sizeof(POSSIBLE[0]); i++) {
        if (POSSIBLE[i].type == type) {
            /* Every value of clause 8.12.0 is below '40', so the shift stays inside the 64 bits. */
            return general < 64u && ((POSSIBLE[i].results >> general) & 1u) != 0u;
        }
    }
    return true;
}

bool urdos_cat_applet_may_send(uint8_t type)
{
#define URDOS_CAT_REFUSED(t) \
    if (type == (t)) {       \
        return false;        \
    }
    URDOS_CAT_REFUSED_TO_APPLETS(URDOS_CAT_REFUSED)
#undef URDOS_CAT_REFUSED
    return true;
}

/* Row A223: TS 102 223 v18.3 clause 5.2, octet `byte` (from 1) bit `bit` (from 1) of the profile. */
bool urdos_cat_profile_offers_command(const uint8_t *profile, uint16_t len, uint8_t type)
{
    static const struct {
        uint8_t type, byte, bit;
    } rows[] = {
#define URDOS_CAT_COMMAND_PROFILE_ROW(t, byte, bit, name) { (t), (byte), (bit) },
        URDOS_CAT_COMMAND_PROFILE(URDOS_CAT_COMMAND_PROFILE_ROW)
#undef URDOS_CAT_COMMAND_PROFILE_ROW
    };
    unsigned i;

    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        if (rows[i].type == type && rows[i].byte <= len && (profile[rows[i].byte - 1u] & (1u << (rows[i].bit - 1u))) != 0u) {
            return true;
        }
    }
    return false;
}
