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
 * UrdOS tests: the HPSIM's poll interval as an item of the platform (TS 31.104 v19 clause 8.5, coverage row
 * A205): HPSIM_POLL_INTERVAL ('706C', urdos/platform.h), read by core/src/hpsim.c urdos_hpsim_interval_platform,
 * the default of the seam urdos_hpsim_interval. The item is made with the image (tools/urdos_build's [hpsim]
 * section, ports/host/slot.c's identity file hpsim_poll_interval); absent, 0 or of another length it gives the
 * default, one registration and no repeat. Its write is held to the power cut at every flash operation, in each
 * of the flash model's three styles, on both store geometries with a slice (the erase unit a page, and sixteen
 * pages as on the Pico 2): after the cut the card reads the old interval or the new one, never another.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "flash_model.h"
#include "support.h"
#include "urdos/hpsim.h"
#include "urdos/platform.h"
#include "urdos/tx.h"

static uint32_t interval_now(void)
{
    uint32_t seconds = 0xFFFFFFFFu;

    if (!urdos_hpsim_interval_platform(&card, URDOS_HPSIM_DOMAIN, &seconds)) {
        return (seconds == 0u) ? 0u : 0xFFFFFFFFu;
    }
    return seconds;
}

/*
 * The item written as the image tool writes the platform's items (ports/host/slot.c host_slot_identity): in a transaction of
 * the platform's own. False when anything refuses, a power cut among it (nothing is checked here, so that a cut is no
 * failure of the test but the state the card is started again on).
 */
static bool put(const uint8_t *value, size_t len)
{
    urdos_platform *pf = test_card_platform();

    if (pf == NULL || !urdos_tx_begin(&pf->tx)) {
        return false;
    }
    if (urdos_platform_put(pf, URDOS_PLATFORM_HPSIM_POLL_INTERVAL, value, len) != URDOS_PLATFORM_OK) {
        urdos_tx_abort(&pf->tx);
        return false;
    }
    return urdos_tx_commit(&pf->tx);
}

static void test_reader(test_backing backing)
{
    static const uint8_t hour[4] = { 0x00u, 0x00u, 0x0Eu, 0x10u };
    static const uint8_t most[4] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu };
    static const uint8_t zero[4] = { 0u, 0u, 0u, 0u };
    uint32_t seconds = 7u;

    fresh_on(backing, 0u);
    CHECK(test_card_platform() != NULL && card.platform == test_card_platform());
    /* The seam's default is the platform's item: nothing else gives the HPSIM an interval. */
    CHECK(urdos_hpsim_interval == urdos_hpsim_interval_platform);
    /* An image without the item: one registration and no repeat. */
    CHECK(!urdos_hpsim_interval_platform(&card, URDOS_HPSIM_DOMAIN, &seconds) && seconds == 0u);
    CHECK(put(hour, sizeof(hour)));
    CHECK_EQ_U(interval_now(), 3600u);
    /* Kept over a power cut: made with the image, changed by no function. */
    CHECK(power_cycle());
    CHECK_EQ_U(interval_now(), 3600u);
    /* Another domain than the HPSIM's: none (the seam is asked for URDOS_HPSIM_DOMAIN only). */
    seconds = 7u;
    CHECK(!urdos_hpsim_interval_platform(&card, (uint8_t)(URDOS_HPSIM_DOMAIN + 1u), &seconds) && seconds == 0u);
    /* The most four octets say, read whole and big-endian. */
    CHECK(put(most, sizeof(most)));
    CHECK_EQ_U(interval_now(), 0xFFFFFFFFu);
    CHECK(urdos_hpsim_interval_platform(&card, URDOS_HPSIM_DOMAIN, &seconds) && seconds == 0xFFFFFFFFu);
    /* 0: no repeat. */
    CHECK(put(zero, sizeof(zero)));
    seconds = 7u;
    CHECK(!urdos_hpsim_interval_platform(&card, URDOS_HPSIM_DOMAIN, &seconds) && seconds == 0u);
    /* Nothing, one octet, three, and an item cut short of its four: none. Five does not go in (the item's most is 4). */
    CHECK(put(hour, 0u));
    seconds = 7u;
    CHECK(!urdos_hpsim_interval_platform(&card, URDOS_HPSIM_DOMAIN, &seconds) && seconds == 0u);
    CHECK(put(hour, 1u));
    seconds = 7u;
    CHECK(!urdos_hpsim_interval_platform(&card, URDOS_HPSIM_DOMAIN, &seconds) && seconds == 0u);
    CHECK(put(hour, 3u));
    seconds = 7u;
    CHECK(!urdos_hpsim_interval_platform(&card, URDOS_HPSIM_DOMAIN, &seconds) && seconds == 0u);
    {
        static const uint8_t five[5] = { 0u, 0u, 0x0Eu, 0x10u, 0u };

        CHECK(!put(five, sizeof(five)));
    }
    /* A card without a platform (a file system alone) and no card: none. */
    {
        struct urdos_platform *held = card.platform;

        card.platform = NULL;
        seconds = 7u;
        CHECK(!urdos_hpsim_interval_platform(&card, URDOS_HPSIM_DOMAIN, &seconds) && seconds == 0u);
        card.platform = held;
    }
    seconds = 7u;
    CHECK(!urdos_hpsim_interval_platform(NULL, URDOS_HPSIM_DOMAIN, &seconds) && seconds == 0u);
}

/* ---- the power cut at every flash operation of the item's write ---- */

static uint32_t cut_before;
static uint32_t cut_after;

static void cut_write(test_backing backing, const char *what, const uint8_t *old_value, size_t old_len, uint32_t before, uint32_t after)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    uint8_t value[4];
    unsigned long total;
    unsigned long cut;
    unsigned seen_before = 0u;
    unsigned seen_after = 0u;

    value[0] = (uint8_t)(after >> 24);
    value[1] = (uint8_t)(after >> 16);
    value[2] = (uint8_t)(after >> 8);
    value[3] = (uint8_t)after;
    fresh_on(backing, 0u);
    if (old_value != NULL) {
        CHECK(put(old_value, old_len));
    }
    CHECK(power_cycle());
    CHECK_EQ_U(interval_now(), before);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    card_flash.ops = 0;
    CHECK(put(value, sizeof(value)));
    total = card_flash.ops;
    if (!(total >= 1u && interval_now() == after)) {
        CHECK(false);
        printf("  %s: %lu flash operations, and not the interval after it\n", what, total);
        return;
    }
    /* A bounded loop: three styles of each operation the write made, no more. */
    for (cut = 1u; cut <= total * 3u; cut++) {
        uint32_t now;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        (void)put(value, sizeof(value));
        card_flash.cut_at = 0u;
        flash_model_power_on(&card_flash);
        if (!power_cycle()) {
            CHECK(false);
            printf("  %s cut at operation %lu: the card does not start again\n", what, cut);
            return;
        }
        now = interval_now();
        if (now != before && now != after) {
            CHECK(false);
            printf("  %s cut at operation %lu: the interval reads %lu, neither %lu nor %lu\n", what, cut, (unsigned long)now,
                   (unsigned long)before, (unsigned long)after);
            return;
        }
        seen_before += (now == before) ? 1u : 0u;
        seen_after += (now == after) ? 1u : 0u;
        CHECK(!card_flash.violation);
    }
    CHECK(seen_before > 0u && seen_after > 0u);
    CHECK_EQ_U(seen_before + seen_after, total * 3u);
    cut_before += seen_before;
    cut_after += seen_after;
    printf("%s on the %s, the power cut at each of its %lu flash operations in 3 styles: %u times before, %u times after\n", what,
           test_backing_name(backing), total, seen_before, seen_after);
}

void test_hpsim_interval(void); /* tests/test_main.c */
void test_hpsim_interval(void)
{
    static const uint8_t hour[4] = { 0x00u, 0x00u, 0x0Eu, 0x10u };
    static const test_backing backings[2] = { TEST_ON_SLICE_PAGE, TEST_ON_SLICE_SECTOR };
    unsigned b;

    for (b = 0u; b < 2u; b++) {
        test_reader(backings[b]);
        /* The first write of an image without it (none, then 2 hours), and a change of it (1 hour, then 1 day). */
        cut_write(backings[b], "the HPSIM's poll interval written", NULL, 0u, 0u, 7200u);
        cut_write(backings[b], "the HPSIM's poll interval written again", hour, sizeof(hour), 3600u, 86400u);
    }
    CHECK(cut_before > 0u && cut_after > 0u);
    fresh();
}
