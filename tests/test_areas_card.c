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
 * UrdOS tests: the areas on the card (urdos/platform.h), through its commands. GetEUICCInfo2's free memory
 * counts what the areas were promised (SGP.22 v2.7 clause 5.7.8; TS 102 226 v19 clause 8.2.1.7.2: "The free
 * memory indicated shall be at least available"); eUICCMemoryReset deletes the profiles' areas with them
 * and keeps the ISD-A's (SGP.22 v2.7 clause 5.7.19: "Delete all the selected ISD-Ps with their Profiles"),
 * with the power cut at every flash operation; the start's recovery drops an installation's areas with it.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/area.h"
#include "urdos/platform.h"

#define ISD_R "A0000005591010FFFFFFFF8900000100"
/* TERMINAL CAPABILITY with an LPAd (tests/test_es10c.c's DECLARE_LPAD). */
#define DECLARE_LPAD "80AA000005A903830107"
/* eUICCMemoryReset with deleteOperationalProfiles: resetOptions [2] BIT STRING, bit 0 (tests/test_es10c.c's RESET22). */
#define RESET_OPERATIONAL "07" "BF3404" "8202" "0780"
#define RESET_ANSWER 0x6106u
#define ISDA URDOS_AREA_ISDA
#define AREA_TABLE 8u

static urdos_area card_area[4];
static uint16_t card_area_table[4][AREA_TABLE];
static uint16_t look_table[AREA_TABLE];

/* The areas of the image: slot 0's heap, slot 2's package area, the ISD-A's heap; each `extent` octets of `value`. Committed. */
static bool areas_made(void)
{
    static const struct {
        uint16_t owner;
        urdos_area_kind kind;
        uint32_t extent;
        uint8_t value;
    } MADE[3] = {
        { 0u, URDOS_AREA_HEAP, 300u, 0x71u },
        { TEST_SLOT_SECOND, URDOS_AREA_PACKAGE, 200u, 0x72u },
        { ISDA, URDOS_AREA_HEAP, 500u, 0x73u },
    };
    struct urdos_platform *p = test_card_platform();
    bool ok = p != NULL;
    unsigned i;

    test_work_begins();
    for (i = 0u; ok && i < 3u; i++) {
        ok = urdos_platform_area_create(p, MADE[i].owner, MADE[i].kind, 4u) == URDOS_PLATFORM_OK &&
             urdos_platform_area_open(p, MADE[i].owner, MADE[i].kind, &card_area[i], card_area_table[i], AREA_TABLE) == URDOS_PLATFORM_OK &&
             urdos_platform_area_extent(&card_area[i], MADE[i].extent) == URDOS_PLATFORM_OK &&
             urdos_area_fill(&card_area[i], 0u, MADE[i].value, MADE[i].extent) == URDOS_PLATFORM_OK;
        if (card_area[i].open) {
            urdos_platform_area_close(&card_area[i]);
        }
    }
    test_work_ends();
    return ok;
}

static bool holds(uint16_t owner, urdos_area_kind kind, uint32_t extent, uint8_t value)
{
    static urdos_area a;
    uint8_t got[500];
    uint16_t room = 0u;
    uint32_t have = 0u;
    uint32_t i;
    bool same;

    if (!urdos_platform_area_info(test_card_platform(), owner, kind, &room, &have) || have != extent || extent > sizeof(got) ||
        urdos_platform_area_open(test_card_platform(), owner, kind, &a, look_table, AREA_TABLE) != URDOS_PLATFORM_OK) {
        return false;
    }
    same = urdos_area_read(&a, 0u, got, extent);
    for (i = 0u; same && i < extent; i++) {
        same = got[i] == value;
    }
    urdos_platform_area_close(&a);
    return same;
}

static bool none(uint16_t owner, urdos_area_kind kind)
{
    uint16_t room = 0u;
    uint32_t extent = 0u;

    return !urdos_platform_area_info(test_card_platform(), owner, kind, &room, &extent);
}

/* Every page is one thing, the free ones are the bitmap's, and the ISD-A's areas hold `isda_least` pages at least. */
static bool pages_sound(uint16_t isda_least)
{
    struct urdos_platform *p = test_card_platform();
    uint16_t free_pages = 0u;
    uint16_t isda = 0u;
    uint16_t page;

    for (page = 0u; page < p->pages; page++) {
        urdos_page_owner owner = urdos_platform_page_owner(p, page);

        if (owner == URDOS_PAGE_NONE) {
            return false;
        }
        free_pages = (uint16_t)(free_pages + ((owner == URDOS_PAGE_FREE) ? 1u : 0u));
        isda = (uint16_t)(isda + ((owner == URDOS_PAGE_ISDA) ? 1u : 0u));
    }
    return free_pages == urdos_platform_free_pages(p) && isda >= isda_least;
}

/* The '82' of extCardResource in GetEUICCInfo2 (SGP.22 v2.7 clause 5.7.8, tag '84'), as the card answers it now. */
static bool free_memory(uint32_t *octets)
{
    static const uint8_t lead[] = { 0x84u, 0x0Fu, 0x81u, 0x01u, 0x00u, 0x82u, 0x04u };
    char get_response[11];
    unsigned sw = run_hex("80E29100" "03" "BF2200");
    size_t i;

    if ((sw & 0xFF00u) != 0x6100u) {
        return false;
    }
    (void)snprintf(get_response, sizeof(get_response), "00C00000%02X", sw & 0xFFu);
    if (run_hex(get_response) != 0x9000u) {
        return false;
    }
    for (i = 0u; i + sizeof(lead) + 4u <= out_len; i++) {
        if (memcmp(&out[i], lead, sizeof(lead)) == 0) {
            *octets = ((uint32_t)out[i + 7u] << 24) | ((uint32_t)out[i + 8u] << 16) | ((uint32_t)out[i + 9u] << 8) | out[i + 10u];
            return true;
        }
    }
    return false;
}

static void test_free_memory(void)
{
    struct urdos_platform *p;
    uint32_t before = 0u;
    uint32_t after = 0u;
    uint32_t written = 0u;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    p = test_card_platform();
    CHECK(p != NULL && power_cycle());
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK(free_memory(&before));
    CHECK_EQ_U(before, (uint32_t)urdos_platform_room_pages(p) * p->unit);
    /* An area of the ISD-A grown by three units and not written: three units less to promise, and the card says so. */
    test_work_begins();
    CHECK_EQ_U(urdos_platform_area_create(p, ISDA, URDOS_AREA_HEAP, 6u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_area_open(p, ISDA, URDOS_AREA_HEAP, &card_area[0], card_area_table[0], AREA_TABLE), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(free_memory(&before));
    test_work_begins();
    CHECK_EQ_U(urdos_platform_area_extent(&card_area[0], 3u * p->unit), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(free_memory(&after));
    CHECK_EQ_U(after, before - 3u * p->unit);
    CHECK_EQ_U(after, (uint32_t)urdos_platform_room_pages(p) * p->unit);
    /* Written, the promise becomes pages: the free memory stays. */
    test_work_begins();
    CHECK_EQ_U(urdos_area_fill(&card_area[0], 0u, 0x5Eu, 3u * p->unit), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(free_memory(&written));
    CHECK_EQ_U(written, after);
    /* Closed, the same; and after a power cycle, from the tables alone. */
    urdos_platform_area_close(&card_area[0]);
    CHECK(free_memory(&written));
    CHECK_EQ_U(written, after);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK(free_memory(&written));
    CHECK_EQ_U(written, after);
    /* Shrunk to nothing: what it held is given back and the card can promise it again. */
    CHECK_EQ_U(urdos_platform_area_open(p, ISDA, URDOS_AREA_HEAP, &card_area[0], card_area_table[0], AREA_TABLE), URDOS_PLATFORM_OK);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_area_extent(&card_area[0], 0u), URDOS_PLATFORM_OK);
    test_work_ends();
    urdos_platform_area_close(&card_area[0]);
    CHECK(free_memory(&written));
    CHECK_EQ_U(written, before);
    /* "number of installed application ... SHALL be set to '00'" (SGP.22 v2.7 clause 5.7.8, page 205): the areas change nothing of it. */
    CHECK(pages_sound(0u));
}

static void test_reset(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(power_cycle() && areas_made());
    CHECK(holds(0u, URDOS_AREA_HEAP, 300u, 0x71u) && holds(TEST_SLOT_SECOND, URDOS_AREA_PACKAGE, 200u, 0x72u) && holds(ISDA, URDOS_AREA_HEAP, 500u, 0x73u));
    CHECK(pages_sound(2u));
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E29100" RESET_OPERATIONAL), RESET_ANSWER);
    CHECK(run_hex("00C0000006") == 0x9000u && data_is("BF3403800100"));
    /* Both profiles went with their areas; the ISD-A's heap is as it was, now and after a start. */
    CHECK(none(0u, URDOS_AREA_HEAP) && none(TEST_SLOT_SECOND, URDOS_AREA_PACKAGE));
    CHECK(holds(ISDA, URDOS_AREA_HEAP, 500u, 0x73u));
    CHECK(pages_sound(2u));
    CHECK(power_cycle());
    CHECK(holds(ISDA, URDOS_AREA_HEAP, 500u, 0x73u) && none(0u, URDOS_AREA_HEAP) && pages_sound(2u));
}

/*
 * The power cut at every flash operation of the memory reset, in 3 styles (as tests/test_es10c.c's test_reset_cut): after
 * the next start the profiles and their areas are there whole or gone whole, and the ISD-A's heap is there whole always.
 */
static void test_reset_cut(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long total;
    unsigned long cut;
    unsigned untouched = 0u;
    unsigned done = 0u;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(power_cycle() && areas_made());
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    card_flash.ops = 0;
    CHECK_EQ_U(run_hex("80E29100" RESET_OPERATIONAL), RESET_ANSWER);
    total = card_flash.ops;
    CHECK(total >= 2u && none(0u, URDOS_AREA_HEAP));
    for (cut = 1u; cut <= total * 3u; cut++) {
        unsigned sw;
        bool gone;
        bool kept;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || run_hex(DECLARE_LPAD) != 0x9000u || run_hex("00A4040010" ISD_R) != 0x6127u) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        sw = run_hex("80E29100" RESET_OPERATIONAL);
        card_flash.cut_at = 0u;
        CHECK(sw == 0x6400u || sw == 0x6581u || sw == RESET_ANSWER);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        gone = none(0u, URDOS_AREA_HEAP) && none(TEST_SLOT_SECOND, URDOS_AREA_PACKAGE);
        kept = holds(0u, URDOS_AREA_HEAP, 300u, 0x71u) && holds(TEST_SLOT_SECOND, URDOS_AREA_PACKAGE, 200u, 0x72u);
        if ((!gone && !kept) || !holds(ISDA, URDOS_AREA_HEAP, 500u, 0x73u) || !pages_sound(2u)) {
            CHECK(false);
            printf("  areas: a memory reset cut at operation %lu (style %u): the profiles' areas neither whole nor gone, or the ISD-A's touched\n",
                   (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
            return;
        }
        untouched += gone ? 0u : 1u;
        done += gone ? 1u : 0u;
        CHECK(!card_flash.violation);
    }
    CHECK(untouched > 0u && done > 0u);
    printf("areas: eUICCMemoryReset of two profiles with areas beside the ISD-A's, the power cut at each of its %lu flash operations in 3 "
           "styles: %u times untouched, %u times done whole after the next start, the ISD-A's heap whole every time\n",
           total, untouched, done);
}

/* An installation that did not end (its record still says "installing") is dropped at the start with its areas. */
static void test_recovery(void)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(power_cycle() && areas_made());
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_set_state(test_card_platform(), TEST_SLOT_SECOND, URDOS_PROFILE_INSTALLING), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(holds(TEST_SLOT_SECOND, URDOS_AREA_PACKAGE, 200u, 0x72u));
    CHECK(power_cycle());
    CHECK(none(TEST_SLOT_SECOND, URDOS_AREA_PACKAGE) && holds(0u, URDOS_AREA_HEAP, 300u, 0x71u) && holds(ISDA, URDOS_AREA_HEAP, 500u, 0x73u));
    CHECK(pages_sound(2u));
}

void test_areas_card(void);

void test_areas_card(void)
{
    test_free_memory();
    test_reset();
    test_reset_cut();
    test_recovery();
}
