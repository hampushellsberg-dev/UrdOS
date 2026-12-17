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
 * UrdOS tests: GetProfilesInfo's tag list for a peer of SGP.22 v3.1 and of v2.7 (core/src/es10_profile.c,
 * urdos_es10_profiles_decode_peer). The eight tags are the document's
 * own list (SGP.22 v3.1 clause 5.7.15, pages 342 and 343), transcribed here a second time and compared row by row.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/es10_profile.h"

/* Called by tests/test_main.c. */
void test_profiles_v3(void);

/* The tags of pages 342 and 343 after 'BF22', in the document's order. */
static const char *const DOCUMENT[] = { "BA", "9B", "BC", "BD", "9F1F", "BF20", "9F24", "9F25" };

static urdos_es10_status decoded(const char *list_hex, bool v3, urdos_es10_profiles_request *request)
{
    static uint8_t data[64];
    uint8_t list[48];
    size_t n = hex_bytes(list_hex, list, sizeof(list));

    data[0] = 0xBFu;
    data[1] = 0x2Du;
    data[2] = (uint8_t)(n + 2u);
    data[3] = 0x5Cu;
    data[4] = (uint8_t)n;
    memcpy(&data[5], list, n);
    return urdos_es10_profiles_decode_peer(data, n + 5u, urdos_es10_members_default, v3, request);
}

void test_profiles_v3(void)
{
    static const char *const texts[] = {
#define TEXT(name, first, second, length, text) text,
        URDOS_ES10_V3_PROFILE_TAGS(TEXT)
#undef TEXT
    };
    static const uint8_t octets[][3] = {
#define OCTETS(name, first, second, length, text) { (length), (first), (second) },
        URDOS_ES10_V3_PROFILE_TAGS(OCTETS)
#undef OCTETS
    };
    urdos_es10_profiles_request r;
    unsigned i;

    /* The table against the document's list, row by row. */
    CHECK_EQ_U(URDOS_ES10_V3_TAG_COUNT, sizeof(DOCUMENT) / sizeof(DOCUMENT[0]));
    for (i = 0u; i < URDOS_ES10_V3_TAG_COUNT && i < sizeof(DOCUMENT) / sizeof(DOCUMENT[0]); i++) {
        uint8_t tag[2];
        size_t n = hex_bytes(DOCUMENT[i], tag, sizeof(tag));

        CHECK(texts[i][0] != '\0');
        CHECK(n == octets[i][0] && tag[0] == octets[i][1] && (n == 1u || tag[1] == octets[i][2]));
        /* Alone: a v3 peer's request is read with no member of v2.7 and the row kept; a v2 peer's is incorrectInputValues. */
        CHECK_EQ_U(decoded(DOCUMENT[i], true, &r), URDOS_ES10_FINE);
        CHECK(r.members == 0u && r.v3_members == (1u << i));
        CHECK_EQ_U(decoded(DOCUMENT[i], false, &r), URDOS_ES10_RESULT);
        CHECK(r.result == URDOS_ES10_PROFILES_INCORRECT_INPUT_VALUES && r.members == 0u && r.v3_members == 0u);
    }
    /* The reader's example: '5A 9F25 9F1F BF20', answered with the ICCID alone for a v3 peer. */
    CHECK_EQ_U(decoded("5A9F259F1FBF20", true, &r), URDOS_ES10_FINE);
    CHECK_EQ_U(r.members, URDOS_ES10_HAS_ICCID);
    CHECK_EQ_U(r.v3_members, (1u << URDOS_ES10_V3_PROFILE_SIZE) | (1u << URDOS_ES10_V3_SERVICE_DESCRIPTION) | (1u << URDOS_ES10_V3_DEVICE_CHANGE_CONFIGURATION));
    CHECK_EQ_U(decoded("5A9F259F1FBF20", false, &r), URDOS_ES10_RESULT);
    /* A tag no version defines, and a two-octet tag cut at the end: incorrectInputValues for both. */
    CHECK_EQ_U(decoded("5A9F7F", true, &r), URDOS_ES10_RESULT);
    CHECK_EQ_U(decoded("5A9F", true, &r), URDOS_ES10_RESULT);
    CHECK_EQ_U(decoded("BE", true, &r), URDOS_ES10_RESULT);
    /* v2.7's own tags read the same for both peers. */
    CHECK_EQ_U(decoded("5A9F70BF22", true, &r), URDOS_ES10_FINE);
    CHECK(r.v3_members == 0u && r.members != 0u);
    CHECK_EQ_U(decoded("5A9F70BF22", false, &r), URDOS_ES10_FINE);
    printf("GetProfilesInfo's tag list: the %u tags of SGP.22 v3.1 read for a v3 peer and omitted, refused for a v2 peer\n", (unsigned)URDOS_ES10_V3_TAG_COUNT);
}
