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
 * UrdOS tests: the card's TERMINATED state and its wipe (urdos/lifecycle.h).
 *
 * The life-cycle unit alone: every bit of its marker, the wipe's record, a power cut at every flash operation of the
 * termination and the wipe. Then the card: one detection counts once, the image's limit, a count at the limit already at
 * the start, the answers of a TERMINATED card, and what is left of its secrets in the flash and in its RAM.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "flash_model.h"
#include "support.h"
#include "urdos/applet_rt.h"
#include "urdos/atr.h"
#include "urdos/card.h"
#include "urdos/lifecycle.h"
#include "urdos/platform.h"
#include "urdos/scws.h"

void test_terminate(void);

#define LC_UNIT 4096u
#define STORE_UNITS 16u

static flash_model lc;
static flash_model st;

/* A store's flash full of pages that each carry the secret. TEST KEY: a pattern invented for these tests and published
 * with the source; it protects nothing. */
static const uint8_t SECRET[16] = { 0x5Eu, 0xC2u, 0xE7u, 0x01u, 0x5Eu, 0xC2u, 0xE7u, 0x02u,
                                    0x5Eu, 0xC2u, 0xE7u, 0x03u, 0x5Eu, 0xC2u, 0xE7u, 0x04u };

static bool holds_secret(const uint8_t *bytes, size_t len, const uint8_t *secret, size_t secret_len)
{
    size_t i;

    for (i = 0u; i + secret_len <= len; i++) {
        if (memcmp(bytes + i, secret, secret_len) == 0) {
            return true;
        }
    }
    return false;
}

static bool all_erased(const flash_model *m)
{
    uint32_t i;

    for (i = 0u; i < m->api.size; i++) {
        if (m->bytes[i] != 0xFFu) {
            return false;
        }
    }
    return true;
}

/* A life-cycle unit as the image tool gives it: erased (a unit nobody erased holds anything, and reads TERMINATED). */
static void fresh_lc(void)
{
    flash_model_init(&lc, LC_UNIT, 256u, LC_UNIT);
    (void)lc.api.erase(lc.api.ctx, 0u);
    lc.ops = 0u;
    lc.erases = 0u;
}

static void fresh_units(void)
{
    uint8_t page[256];
    uint32_t at;

    fresh_lc();
    flash_model_init(&st, STORE_UNITS * 4096u, 256u, 4096u);
    memset(st.bytes, 0xFF, sizeof(st.bytes));
    memset(page, 0x11, sizeof(page));
    memcpy(page + 40, SECRET, sizeof(SECRET));
    /* Every page but those of unit 5, so that the wipe has an erased unit to leave as it is. */
    for (at = 0u; at < st.api.size; at += 256u) {
        if (at / 4096u != 5u) {
            (void)st.api.program(st.api.ctx, at, page, sizeof(page));
        }
    }
    st.ops = 0u;
    st.programs = 0u;
}

static void unit_states(void)
{
    flash_model odd;
    unsigned bit;
    unsigned terminated = 0u;

    fresh_units();
    CHECK(!urdos_lc_terminated(NULL));
    CHECK(urdos_lc_usable(&lc.api));
    CHECK(!urdos_lc_terminated(&lc.api));
    CHECK(!urdos_lc_wiped(&lc.api));
    /* A geometry that cannot hold the marker and the record is no unit: the port's error, no TERMINATED. */
    flash_model_init(&odd, 256u, 256u, 256u);
    CHECK(!urdos_lc_usable(&odd.api));
    CHECK(!urdos_lc_terminated(&odd.api));
    CHECK(!urdos_lc_terminate(&odd.api));
    /* A unit nobody erased (a chip from the shelf, a sector an earlier program used) reads TERMINATED: the image tools erase it. */
    flash_model_init(&odd, LC_UNIT, 256u, LC_UNIT);
    CHECK(urdos_lc_terminated(&odd.api));
    /* A unit that does not read is no proof of OPERATIONAL. */
    lc.dead = true;
    CHECK(urdos_lc_terminated(&lc.api));
    lc.dead = false;
    /* Every single bit of the marker's program unit cleared alone reads TERMINATED (a half programmed or damaged marker). */
    for (bit = 0u; bit < 256u * 8u; bit++) {
        uint8_t keep = lc.bytes[bit / 8u];

        lc.bytes[bit / 8u] = (uint8_t)(keep & (uint8_t)~(1u << (bit % 8u)));
        terminated += urdos_lc_terminated(&lc.api) ? 1u : 0u;
        lc.bytes[bit / 8u] = keep;
    }
    CHECK_EQ_U(terminated, 256u * 8u);
    /* A bit of the unit beyond the marker says nothing of the state. */
    lc.bytes[300] = 0x7Fu;
    CHECK(!urdos_lc_terminated(&lc.api));
    lc.bytes[300] = 0xFFu;
    /* No wipe of a card that works. */
    CHECK(!urdos_lc_wipe(&lc.api, &st.api));
    CHECK_EQ_U(st.erases, 0u);
    CHECK(holds_secret(st.bytes, st.api.size, SECRET, sizeof(SECRET)));
    /* The marker, then the wipe: the store all erased, the unit the marker and the record; again, and nothing more is done. */
    CHECK(urdos_lc_terminate(&lc.api));
    CHECK(urdos_lc_terminated(&lc.api));
    CHECK(urdos_lc_terminate(&lc.api));
    CHECK(urdos_lc_wipe(&lc.api, &st.api));
    CHECK(all_erased(&st));
    CHECK(!holds_secret(st.bytes, st.api.size, SECRET, sizeof(SECRET)));
    CHECK_EQ_U(st.erases, STORE_UNITS - 1u); /* unit 5 was erased already and is left as it is (wear) */
    CHECK(urdos_lc_wiped(&lc.api));
    CHECK(urdos_lc_wipe(&lc.api, &st.api));
    CHECK_EQ_U(st.erases, STORE_UNITS - 1u);
    /* A record with one bit wrong is no record: the wipe goes round again, erases nothing new and says it did not end. */
    fresh_units();
    CHECK(urdos_lc_terminate(&lc.api));
    {
        uint8_t page[256];

        memset(page, 0, sizeof(page));
        memcpy(page, "UrdOS WIPED OVEQ", 16u);
        (void)lc.api.program(lc.api.ctx, 256u, page, sizeof(page));
    }
    CHECK(!urdos_lc_wiped(&lc.api));
    CHECK(!urdos_lc_wipe(&lc.api, &st.api));
    CHECK(all_erased(&st));
    CHECK(urdos_lc_terminated(&lc.api));
    /* A record whose program a cut stopped after its pattern: the rest of its page still erased, and no record. */
    fresh_units();
    CHECK(urdos_lc_terminate(&lc.api));
    {
        uint8_t page[256];

        memset(page, 0xFF, sizeof(page));
        memcpy(page, "UrdOS WIPED OVER", 16u);
        (void)lc.api.program(lc.api.ctx, 256u, page, sizeof(page));
    }
    CHECK(!urdos_lc_wiped(&lc.api));
}

/*
 * A power cut at each flash operation of the termination and the wipe, in each way a cut leaves an operation, then
 * starts until the wipe ends: once the marker's program had any effect the unit never reads OPERATIONAL again, and the
 * store ends all erased.
 */
static void unit_power_cuts(void)
{
    static const cut_style styles[] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned s;
    unsigned k;
    unsigned cases = 0u;
    unsigned alive_after_marker = 0u;
    unsigned left_dirty = 0u;

    for (s = 0u; s < sizeof(styles) / sizeof(styles[0]); s++) {
        /* The life-cycle unit's operations: the marker (1) and the record (2). */
        for (k = 1u; k <= 2u; k++) {
            unsigned start;
            bool marked;

            fresh_units();
            lc.cut_at = k;
            lc.style = styles[s];
            (void)urdos_lc_terminate(&lc.api);
            (void)urdos_lc_wipe(&lc.api, &st.api);
            flash_model_power_on(&lc);
            flash_model_power_on(&st);
            marked = urdos_lc_terminated(&lc.api);
            /* A cut at the marker that left it erased is a card that never terminated: it terminates at its next start. */
            if (!marked) {
                CHECK(k == 1u && styles[s] != CUT_ALL);
                (void)urdos_lc_terminate(&lc.api);
            }
            for (start = 0u; start < 3u && !urdos_lc_wiped(&lc.api); start++) {
                (void)urdos_lc_wipe(&lc.api, &st.api);
            }
            alive_after_marker += urdos_lc_terminated(&lc.api) ? 0u : 1u;
            left_dirty += all_erased(&st) ? 0u : 1u;
            cases++;
        }
        /* The store's erases, each the one the power goes at. */
        for (k = 1u; k <= STORE_UNITS - 1u; k++) {
            unsigned start;

            fresh_units();
            CHECK(urdos_lc_terminate(&lc.api));
            st.cut_at = k;
            st.style = styles[s];
            CHECK(!urdos_lc_wipe(&lc.api, &st.api));
            flash_model_power_on(&st);
            CHECK(urdos_lc_terminated(&lc.api));
            CHECK(!urdos_lc_wiped(&lc.api));
            for (start = 0u; start < 3u && !urdos_lc_wiped(&lc.api); start++) {
                (void)urdos_lc_wipe(&lc.api, &st.api);
            }
            CHECK(urdos_lc_wiped(&lc.api));
            alive_after_marker += urdos_lc_terminated(&lc.api) ? 0u : 1u;
            left_dirty += all_erased(&st) ? 0u : 1u;
            cases++;
        }
    }
    CHECK_EQ_U(cases, 3u * (2u + STORE_UNITS - 1u));
    CHECK_EQ_U(alive_after_marker, 0u);
    CHECK_EQ_U(left_dirty, 0u);
}

#if URDOS_APPLET_RUNTIME
/* ---- the card ---- */

/*
 * The applet runtime's place with a fault latch and no runtime (urdos/applet_rt.h
 * urdos_applet_rt_for_test), kept apart from the card so that the latch is read after the card
 * wiped itself. Sources of detections, as a countermeasure gives them: any octet the count keeps.
 */
static urdos_applet_rt *rt;
#define SOURCE_A 0x23u
#define SOURCE_B 0x11u
#define SOURCE_C 0x14u

static uint16_t count_now(void)
{
    uint16_t count = 0u;

    return urdos_applet_rt_fault_count(card.platform, &count, NULL) ? count : 0u;
}

/* A card on a platform with an applet runtime place that has a latch and no runtime, and the life-cycle unit `unit`. */
static bool card_with(const urdos_flash *unit)
{
    fresh_on(TEST_ON_SLICE_SECTOR, 0u);
    if (card.platform == NULL) {
        return false;
    }
    rt = urdos_applet_rt_for_test(0u, false, 0u, NULL, NULL, false);
    urdos_card_set_applet_rt(&card, rt);
    return !urdos_card_set_lifecycle(&card, unit, &card_flash.api);
}

static void set_limit(uint16_t limit)
{
    uint8_t b[2] = { (uint8_t)(limit >> 8), (uint8_t)limit };

    CHECK(urdos_tx_begin(&card.platform->tx));
    CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_FAULT_LIMIT, b, sizeof(b)), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&card.platform->tx));
}

/* The card answers a SELECT of the MF as a working card does ('61 XX' under T=0, or '90 00'). */
static bool works(void)
{
    unsigned sw = run_hex("00 A4 00 04 02 3F 00");

    return sw == 0x9000u || (sw & 0xFF00u) == 0x6100u;
}

/* A detection, as a countermeasure makes one: the latch locked, then the runtime asked again while it is locked. */
static void detect(void)
{
    (void)urdos_applet_rt_fault(&card, SOURCE_A);
    (void)urdos_applet_rt_fault(&card, SOURCE_B);
    (void)urdos_applet_rt_fault(&card, SOURCE_C);
}

static void card_counts_once(void)
{
    uint16_t limit;

    fresh_lc();
    CHECK(card_with(&lc.api));
    CHECK(!urdos_card_terminated(&card));
    CHECK_EQ_U(urdos_applet_rt_fault_limit(card.platform), URDOS_FAULT_LIMIT_DEFAULT);
    CHECK_EQ_U(count_now(), 0u);
    /* Opened at the start, no count. */
    CHECK(!urdos_applet_rt_locked(rt));
    detect();
    CHECK(urdos_applet_rt_locked(rt));
    CHECK_EQ_U(count_now(), 1u);
    /* Still locked: no command of the card session counts it again. */
    detect();
    CHECK(works());
    CHECK_EQ_U(count_now(), 1u);
    /* A reset opens the latch; the next detection is one of its own. */
    urdos_card_reset(&card);
    CHECK(!urdos_applet_rt_locked(rt));
    detect();
    CHECK_EQ_U(count_now(), 2u);
    /* The default limit: the card works up to the ninth detection and terminates at the tenth. */
    for (limit = 3u; limit <= URDOS_FAULT_LIMIT_DEFAULT - 1u; limit++) {
        urdos_card_reset(&card);
        detect();
    }
    CHECK_EQ_U(count_now(), URDOS_FAULT_LIMIT_DEFAULT - 1u);
    CHECK(!urdos_card_terminated(&card));
    CHECK(urdos_lc_terminated(&lc.api) == false);
    urdos_card_reset(&card);
    detect();
    CHECK(urdos_card_terminated(&card));
    CHECK(urdos_lc_terminated(&lc.api));
}

static void card_limits(void)
{
    unsigned i;

    /* An image's own limit. */
    fresh_lc();
    CHECK(card_with(&lc.api));
    set_limit(3u);
    CHECK_EQ_U(urdos_applet_rt_fault_limit(card.platform), 3u);
    for (i = 0u; i < 2u; i++) {
        urdos_card_reset(&card);
        detect();
    }
    CHECK(!urdos_card_terminated(&card));
    urdos_card_reset(&card);
    detect();
    CHECK(urdos_card_terminated(&card));
    /* A test image's never. */
    fresh_lc();
    CHECK(card_with(&lc.api));
    set_limit(URDOS_FAULT_LIMIT_NEVER);
    for (i = 0u; i < 30u; i++) {
        urdos_card_reset(&card);
        detect();
    }
    CHECK_EQ_U(count_now(), 30u);
    CHECK(!urdos_card_terminated(&card) && !urdos_lc_terminated(&lc.api));
    /* A limit of another length reads as the default. */
    {
        uint8_t b[1] = { 1u };

        CHECK(urdos_tx_begin(&card.platform->tx));
        CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_FAULT_LIMIT, b, sizeof(b)), URDOS_PLATFORM_OK);
        CHECK(urdos_tx_commit(&card.platform->tx));
        CHECK_EQ_U(urdos_applet_rt_fault_limit(card.platform), URDOS_FAULT_LIMIT_DEFAULT);
    }
    /* A card made without a life-cycle unit counts and does not terminate. */
    CHECK(card_with(NULL));
    set_limit(1u);
    detect();
    CHECK_EQ_U(count_now(), 1u);
    CHECK(!urdos_card_terminated(&card));
    CHECK(works());
    /* A count at the limit already (a cut between its commit and the marker) terminates the card at its next start. */
    fresh_lc();
    CHECK(card_with(&lc.api));
    set_limit(2u);
    {
        uint8_t b[4] = { 1u, 0u, 2u, SOURCE_A };

        CHECK(urdos_tx_begin(&card.platform->tx));
        CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_FAULTS, b, sizeof(b)), URDOS_PLATFORM_OK);
        CHECK(urdos_tx_commit(&card.platform->tx));
    }
    CHECK(!urdos_card_terminated(&card));
    urdos_card_reset(&card);
    CHECK(urdos_card_terminated(&card));
    CHECK(urdos_lc_terminated(&lc.api));
}

/* A noise source that detects a fault when the card asks it (a stand-in for a countermeasure inside a command). */
static unsigned noise_calls;

static bool faulting_noise(void *context, uint8_t *noise, size_t cap, size_t *got)
{
    (void)context;
    noise_calls++;
    (void)urdos_applet_rt_fault(&card, SOURCE_A);
    memset(noise, 0x5A, cap);
    *got = cap;
    return true;
}

/* A detection inside a command that reaches the limit: that command's own answer is not let out, only '6E 00'. */
static void card_fault_in_command(void)
{
    unsigned sw;

    fresh_lc();
    CHECK(card_with(&lc.api));
    set_limit(1u);
    noise_calls = 0u;
    urdos_card_set_noise_source(&card, faulting_noise, NULL);
    sw = run_hex("00 84 00 00 08");
    CHECK(noise_calls > 0u);
    CHECK(urdos_card_terminated(&card));
    CHECK_EQ_U(sw, 0x6E00u);
    CHECK_EQ_U(out_len, 2u);
    CHECK(all_erased(&card_flash));
}

/*
 * Where a count could fail to be written: a platform with no page left to give (the platform's items are kept apart
 * from the profiles' slices, so the count is written all the same), and a card without a platform (nothing to count
 * in, and nothing of a profile to protect: the latch still locks).
 */
static void card_count_room(void)
{
    fresh_lc();
    CHECK(card_with(&lc.api));
    test_slice_pages(0u);
    detect();
    CHECK_EQ_U(count_now(), 1u);
    test_slice_pages(TEST_SLICE_PAGES_ALL);
    fresh_on(TEST_ON_STORE_SECTOR, 0u);
    CHECK(card.platform == NULL);
    rt = urdos_applet_rt_for_test(0u, false, 0u, NULL, NULL, false);
    urdos_card_set_applet_rt(&card, rt);
    fresh_lc();
    CHECK(!urdos_card_set_lifecycle(&card, &lc.api, &card_flash.api));
    detect();
    CHECK(urdos_applet_rt_locked(rt));
    CHECK(!urdos_card_terminated(&card) && !urdos_lc_terminated(&lc.api));
    CHECK(works());
}

/* What is left of a TERMINATED card: its answers, its flash, its RAM. */
static void card_after(void)
{
    static const char *const commands[] = { "00 A4 00 04 02 3F 00", "80 F2 00 00 00", "00 C0 00 00 10", "80 E2 91 00 03 BF 3E 00",
                                            "00 88 00 81 22 10 00", "FF 10 00 00", "80 AA 00 00 00", "A0 A4 00 00 02 3F 00" };
    uint8_t atr_before[33];
    uint8_t atr_after[33];
    size_t atr_len;
    uint8_t k[16];
    urdos_platform *platform;
    urdos_profile *profile;
    urdos_scws_local *scws;
    urdos_ui_octets *ui;
    urdos_ecat *ecat;
    urdos_card copy;
    size_t i;
    bool zero = true;

    fresh_lc();
    CHECK(card_with(&lc.api));
    CHECK_EQ_U(hex_bytes(TEST_USIM_KEY, k, sizeof(k)), 16u);
    /* Before: the key is in the store's flash, in clear on this test's store, so the scan below can find it. */
    CHECK(holds_secret(card_flash.bytes, card_flash.api.size, k, sizeof(k)));
    atr_len = urdos_card_atr(&card, atr_before, sizeof(atr_before));
    platform = card.platform;
    profile = card.profile;
    /* The optional applications' RAM the port gave holds something of theirs before. */
    scws = card.scws_local;
    ui = card.ota_octets.ui;
    ecat = card.ecat;
    if (scws != NULL) {
        memset(scws->https.buffer, 0x5A, 16u);
    }
    if (ui != NULL) {
        memcpy(ui->ui_keys, k, sizeof(k));
    }
    if (ecat != NULL) {
        memset(ecat->client[0].a.kic, 0x5A, sizeof(ecat->client[0].a.kic));
    }
    set_limit(1u);
    detect();
    CHECK(urdos_card_terminated(&card));
    /* The marker is there at the detection; the wipe is the next command's (or the next start's), before its answer. */
    CHECK(urdos_lc_terminated(&lc.api));
    CHECK_EQ_U(run_hex("00 A4 00 04 02 3F 00"), 0x6E00u);
    CHECK_EQ_U(out_len, 2u);
    /* The flash: the store erased whole, the life-cycle unit the marker and the record, the key nowhere. */
    CHECK(all_erased(&card_flash));
    CHECK(!holds_secret(card_flash.bytes, card_flash.api.size, k, sizeof(k)));
    CHECK(urdos_lc_wiped(&lc.api));
    /* The RAM: the platform and the profile the card was told, and the card but for what answers. */
    CHECK(!holds_secret((const uint8_t *)platform, sizeof(*platform), k, sizeof(k)));
    for (i = 0u; i < sizeof(*platform); i++) {
        zero = zero && ((const uint8_t *)platform)[i] == 0u;
    }
    for (i = 0u; i < sizeof(*profile); i++) {
        zero = zero && ((const uint8_t *)profile)[i] == 0u;
    }
    CHECK(zero);
    /* And the RAM of the optional applications, in every build that gave it. */
    for (i = 0u; scws != NULL && i < sizeof(*scws); i++) {
        zero = zero && ((const uint8_t *)scws)[i] == 0u;
    }
    for (i = 0u; ui != NULL && i < sizeof(*ui); i++) {
        zero = zero && ((const uint8_t *)ui)[i] == 0u;
    }
    for (i = 0u; ecat != NULL && i < sizeof(*ecat); i++) {
        zero = zero && ((const uint8_t *)ecat)[i] == 0u;
    }
    CHECK(zero && (scws != NULL || !URDOS_HAS_SCWS_LOCAL) && (ui != NULL || !URDOS_HAS_USAT_INTERPRETER) && (ecat != NULL || !URDOS_HAS_ECAT));
    memcpy(&copy, &card, sizeof(copy));
    copy.features = NULL;
    copy.lifecycle = NULL;
    copy.wipe_store = NULL;
    copy.life = 0u;
    copy.life_inv = 0u;
    copy.powered = false;
    zero = true;
    for (i = 0u; i < sizeof(copy); i++) {
        zero = zero && ((const uint8_t *)&copy)[i] == 0u;
    }
    CHECK(zero);
    /* The latch: zeroes, which read as locked. */
    CHECK(urdos_applet_rt_locked(rt));
    /*
     * The answers: the ATR, without the eUICC's functions (TB3 b2) that the card no longer has; the same at every start
     * after (below); '6E 00' to every command, whatever its class.
     */
    {
        urdos_features plain = urdos_build_features;
        uint8_t atr_plain[33];
        size_t plain_len;

        plain.euicc_functions = false;
        plain_len = urdos_atr_build(&plain, atr_plain, sizeof(atr_plain));
        CHECK(atr_len > 0u);
        CHECK_EQ_U(urdos_card_atr(&card, atr_after, sizeof(atr_after)), plain_len);
        CHECK(memcmp(atr_plain, atr_after, plain_len) == 0);
        CHECK(plain_len != atr_len || memcmp(atr_before, atr_after, atr_len) != 0);
    }
    for (i = 0u; i < sizeof(commands) / sizeof(commands[0]); i++) {
        CHECK_EQ_U(run_hex(commands[i]), 0x6E00u);
        CHECK_EQ_U(out_len, 2u);
    }
    /*
     * MANAGE CHANNEL too: '6E 00', not GP CIC v2.1 clause 5.10.2's '6D00', which Table 10.16's
     * MANAGE CHANNEL column does not have; an open, a close and a P1 the command does not have.
     */
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x6E00u);
    CHECK_EQ_U(out_len, 2u);
    CHECK_EQ_U(run_hex("00 70 80 01"), 0x6E00u);
    CHECK_EQ_U(run_hex("00 70 40 00 01"), 0x6E00u);
    /* Across a start: a new card on the same unit is TERMINATED before anything is mounted, and answers the same. */
    urdos_card_power_off(&card);
    urdos_card_init(&card, &urdos_build_features, NULL);
    CHECK(urdos_card_set_lifecycle(&card, &lc.api, &card_flash.api));
    urdos_card_power_on(&card);
    CHECK(urdos_card_terminated(&card));
    {
        uint8_t again[33];

        CHECK_EQ_U(urdos_card_atr(&card, again, sizeof(again)), urdos_card_atr(&card, atr_after, sizeof(atr_after)));
    }
    CHECK_EQ_U(run_hex("00 A4 00 04 02 3F 00"), 0x6E00u);
    /*
     * A card the port gave none of the optional applications' RAM (a build without them) is wiped the same
     * at a start on the unit (the file system it was told forgotten), with nothing of theirs to wipe.
     */
    {
        static urdos_fs told;

        memset(&told, 0, sizeof(told));
        urdos_card_power_off(&card);
        urdos_card_init(&card, &urdos_build_features, &told);
        CHECK(card.scws_local == NULL && card.ota_octets.ui == NULL && card.ecat == NULL);
        CHECK(urdos_card_set_lifecycle(&card, &lc.api, &card_flash.api));
        CHECK(urdos_card_terminated(&card) && card.fs == NULL);
        urdos_card_power_on(&card);
    }
    /* Nothing brings it back: the platform's mount finds no store, set_platform refuses. */
    CHECK(!urdos_card_set_platform(&card, platform, profile, NULL, 0u));
    CHECK(urdos_card_terminated(&card));
}

#endif

void test_terminate(void)
{
    unit_states();
    unit_power_cuts();
#if URDOS_APPLET_RUNTIME
    card_counts_once();
    card_limits();
    card_fault_in_command();
    card_count_room();
    card_after();
#else
    /* A build without the applet runtime has no fault latch to lock (urdos/applet_rt.h). */
    urdos_test_skip("terminate: the card's detections through the runtime's fault latch (five cases)");
#endif
}
