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
 * UrdOS tests: the IPAe's settings and the last mobile country code on the platform
 * (urdos/ipae_settings.h), and the codec of the UrdOS alternatives of the eUICC Package (urdos/ipae_ext.h).
 *
 * The settings table is transcribed here a second time and compared row by row; each range is held at its edges; the
 * record's octets are those tools/urdos_build/ipae.py writes (tests/test_urdos_build.py holds that side); the precedence of
 * IPAE_SETTINGS over IPAE_SETTINGS_INITIAL over the defaults, a damaged item passed over. A settings write and an MCC write
 * are cut at each of their flash operations in three styles on both geometries of a slice card: after each cut the item is
 * the one before or the one after. The alternatives' octets come from asn1tools on asn1/urdos-sgp32-extensions.asn
 * (tests/test_urdos_ext.py round-trips the same values): the card reads each and writes each result as the module does.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "flash_model.h"
#include "support.h"
#include "urdos/der_out.h"
#include "urdos/ipae_ext.h"
#include "urdos/ipae_settings.h"
#include "urdos/platform.h"
#include "urdos/tx.h"

/* The table of urdos/ipae_settings.h, the second time: number, name, min, max, default. */
static const struct {
    uint8_t number;
    const char *name;
    uint32_t min;
    uint32_t max;
    uint32_t def;
} SETTINGS[] = {
    { 0u, "FIRST_SECONDS", 1u, 86400u, 30u },  { 1u, "POLL_SECONDS", 1u, 86400u, 3600u }, { 2u, "RETRY_SECONDS", 1u, 86400u, 60u },
    { 3u, "WAIT_SECONDS", 1u, 86400u, 30u },   { 4u, "LOST_POLL_SECONDS", 1u, 86400u, 60u }, { 5u, "ROLLBACK_AFTER", 0u, 255u, 5u },
    { 6u, "LOSS_ATTEMPTS", 0u, 255u, 5u },     { 7u, "FLAGS", 0u, 7u, 7u },
};
#define SETTINGS_ROWS (sizeof(SETTINGS) / sizeof(SETTINGS[0]))

/* The defaults as tools/urdos_build/ipae.py writes them (tests/test_urdos_build.py's record). */
#define DEFAULT_RECORD "0100001E000E1000003C00001E00003C050507"

static size_t unhex(const char *text, uint8_t *octets, size_t cap)
{
    size_t n = 0u;

    while (text[0] != '\0' && text[1] != '\0' && n < cap) {
        unsigned v = 0u;

        if (sscanf(text, "%2x", &v) != 1) {
            break;
        }
        octets[n++] = (uint8_t)v;
        text += 2;
    }
    return n;
}

static void test_table(void)
{
    static const struct {
        uint8_t number;
        const char *name;
        uint32_t min;
        uint32_t max;
        uint32_t def;
    } code[] = {
#define ROW(number, name, member, min, max, def) { number, #name, min, max, def },
        URDOS_IPAE_SETTINGS_TABLE(ROW)
#undef ROW
    };
    urdos_ipae_settings d;
    size_t i;

    CHECK_EQ_U(sizeof(code) / sizeof(code[0]), SETTINGS_ROWS);
    CHECK_EQ_U(URDOS_IPAE_SETTING_COUNT, SETTINGS_ROWS);
    urdos_ipae_settings_default(&d);
    for (i = 0u; i < SETTINGS_ROWS && i < sizeof(code) / sizeof(code[0]); i++) {
        uint32_t v = 0u;

        CHECK_EQ_U(code[i].number, SETTINGS[i].number);
        CHECK(strcmp(code[i].name, SETTINGS[i].name) == 0);
        CHECK_EQ_U(code[i].min, SETTINGS[i].min);
        CHECK_EQ_U(code[i].max, SETTINGS[i].max);
        CHECK_EQ_U(code[i].def, SETTINGS[i].def);
        CHECK(urdos_ipae_setting_get(&d, SETTINGS[i].number, &v) && v == SETTINGS[i].def);
    }
    {
        uint32_t v = 0u;

        CHECK(!urdos_ipae_setting_get(&d, (uint8_t)SETTINGS_ROWS, &v));
        CHECK(!urdos_ipae_setting_set(&d, (uint8_t)SETTINGS_ROWS, 1u));
    }
}

/* Each setting at its edges: in at min and max, out one beyond; the consistency of retry and lost_poll against poll. */
static void test_ranges(void)
{
    urdos_ipae_settings s;
    uint8_t setting = 0xFFu;
    size_t i;

    for (i = 0u; i < SETTINGS_ROWS; i++) {
        urdos_ipae_settings_default(&s);
        if (SETTINGS[i].number == 1u) {
            /* poll at its least needs retry and lost_poll there too. */
            s.retry_seconds = 1u;
            s.lost_poll_seconds = 1u;
        }
        CHECK(urdos_ipae_setting_set(&s, SETTINGS[i].number, SETTINGS[i].min));
        CHECK_EQ_U(urdos_ipae_settings_valid(&s, &setting), URDOS_IPAE_SETTINGS_FINE);
        urdos_ipae_settings_default(&s);
        s.poll_seconds = 86400u;
        CHECK(urdos_ipae_setting_set(&s, SETTINGS[i].number, SETTINGS[i].max));
        CHECK_EQ_U(urdos_ipae_settings_valid(&s, &setting), URDOS_IPAE_SETTINGS_FINE);
        CHECK(urdos_ipae_setting_set(&s, SETTINGS[i].number, SETTINGS[i].max + 1u));
        setting = 0xFFu;
        CHECK_EQ_U(urdos_ipae_settings_valid(&s, &setting), URDOS_IPAE_SETTINGS_OUT_OF_RANGE);
        CHECK_EQ_U(setting, SETTINGS[i].number);
        if (SETTINGS[i].min > 0u) {
            CHECK(urdos_ipae_setting_set(&s, SETTINGS[i].number, SETTINGS[i].min - 1u));
            CHECK_EQ_U(urdos_ipae_settings_valid(&s, &setting), URDOS_IPAE_SETTINGS_OUT_OF_RANGE);
            CHECK_EQ_U(setting, SETTINGS[i].number);
        }
    }
    urdos_ipae_settings_default(&s);
    s.retry_seconds = s.poll_seconds + 1u;
    CHECK_EQ_U(urdos_ipae_settings_valid(&s, &setting), URDOS_IPAE_SETTINGS_NOT_CONSISTENT);
    CHECK_EQ_U(setting, URDOS_IPAE_SETTING_RETRY_SECONDS);
    urdos_ipae_settings_default(&s);
    s.lost_poll_seconds = s.poll_seconds + 1u;
    CHECK_EQ_U(urdos_ipae_settings_valid(&s, &setting), URDOS_IPAE_SETTINGS_NOT_CONSISTENT);
    CHECK_EQ_U(setting, URDOS_IPAE_SETTING_LOST_POLL_SECONDS);
    urdos_ipae_settings_default(&s);
    s.retry_seconds = s.poll_seconds;
    s.lost_poll_seconds = s.poll_seconds;
    CHECK_EQ_U(urdos_ipae_settings_valid(&s, &setting), URDOS_IPAE_SETTINGS_FINE);
}

static void test_record(void)
{
    uint8_t want[URDOS_IPAE_SETTINGS_OCTETS];
    uint8_t got[URDOS_IPAE_SETTINGS_OCTETS];
    urdos_ipae_settings d;
    urdos_ipae_settings back;

    CHECK_EQ_U(unhex(DEFAULT_RECORD, want, sizeof(want)), URDOS_IPAE_SETTINGS_OCTETS);
    urdos_ipae_settings_default(&d);
    urdos_ipae_settings_encode(&d, got);
    CHECK(memcmp(got, want, sizeof(got)) == 0);
    CHECK(urdos_ipae_settings_decode(got, sizeof(got), &back) && memcmp(&back, &d, sizeof(d)) == 0);
    /* Refused: another length, another version, a value the card would not write. */
    CHECK(!urdos_ipae_settings_decode(got, sizeof(got) - 1u, &back));
    got[0] = 2u;
    CHECK(!urdos_ipae_settings_decode(got, sizeof(got), &back));
    got[0] = 1u;
    got[18] = 0x08u; /* a flag beyond URDOS_IPAE_SET_FLAGS_ALL */
    CHECK(!urdos_ipae_settings_decode(got, sizeof(got), &back));
    got[18] = 0x07u;
    got[4] = 0x02u; /* poll 0x020E10 = 134672 s, beyond a day */
    CHECK(!urdos_ipae_settings_decode(got, sizeof(got), &back));
}

static bool put_item(urdos_platform_item item, const uint8_t *data, size_t len)
{
    urdos_platform *p = test_card_platform();

    return p != NULL && urdos_tx_begin(&p->tx) && urdos_platform_put(p, item, data, len) == URDOS_PLATFORM_OK && urdos_tx_commit(&p->tx);
}

/* IPAE_SETTINGS over IPAE_SETTINGS_INITIAL over the defaults; a damaged item is passed over as an absent one. */
static void test_precedence(void)
{
    uint8_t record[URDOS_IPAE_SETTINGS_OCTETS];
    urdos_ipae_settings s;
    urdos_ipae_settings got;
    urdos_platform *p;

    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    p = test_card_platform();
    CHECK(p != NULL);
    if (p == NULL) {
        return;
    }
    urdos_ipae_settings_read(p, &got);
    urdos_ipae_settings_default(&s);
    CHECK(memcmp(&got, &s, sizeof(s)) == 0);
    s.poll_seconds = 1800u;
    urdos_ipae_settings_encode(&s, record);
    CHECK(put_item(URDOS_PLATFORM_IPAE_SETTINGS_INITIAL, record, sizeof(record)));
    urdos_ipae_settings_read(p, &got);
    CHECK_EQ_U(got.poll_seconds, 1800u);
    s.poll_seconds = 900u;
    CHECK(urdos_tx_begin(&p->tx) && urdos_ipae_settings_put(p, &s) == URDOS_PLATFORM_OK && urdos_tx_commit(&p->tx));
    urdos_ipae_settings_read(p, &got);
    CHECK_EQ_U(got.poll_seconds, 900u);
    /* Kept over a power cycle. */
    CHECK(power_cycle());
    urdos_ipae_settings_read(test_card_platform(), &got);
    CHECK_EQ_U(got.poll_seconds, 900u);
    /* A damaged current item: the initial one again. */
    record[0] = 9u;
    CHECK(put_item(URDOS_PLATFORM_IPAE_SETTINGS, record, sizeof(record)));
    urdos_ipae_settings_read(test_card_platform(), &got);
    CHECK_EQ_U(got.poll_seconds, 1800u);
    /* Both damaged: the defaults. */
    CHECK(put_item(URDOS_PLATFORM_IPAE_SETTINGS_INITIAL, record, 5u));
    urdos_ipae_settings_read(test_card_platform(), &got);
    CHECK_EQ_U(got.poll_seconds, 3600u);
    /* A set out of range is never written. */
    s.poll_seconds = 0u;
    p = test_card_platform();
    CHECK(urdos_tx_begin(&p->tx));
    CHECK_EQ_U(urdos_ipae_settings_put(p, &s), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK(urdos_tx_commit(&p->tx));
}

static void test_mcc(void)
{
    static const uint8_t place_001[] = { 0x00u, 0xF1u, 0x10u };
    static const uint8_t place_244[] = { 0x42u, 0xF4u, 0x05u };
    uint8_t mcc[2];
    uint8_t last[2];
    urdos_platform *p;

    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    p = test_card_platform();
    CHECK(p != NULL && !urdos_ipae_mcc_last(p, last));
    CHECK(!urdos_ipae_mcc_of(place_001, 1u, mcc));
    CHECK(urdos_ipae_mcc_of(place_001, sizeof(place_001), mcc) && mcc[0] == 0x00u && mcc[1] == 0x01u);
    CHECK(urdos_tx_begin(&p->tx) && urdos_ipae_mcc_put(p, mcc) == URDOS_PLATFORM_OK && urdos_tx_commit(&p->tx));
    CHECK(power_cycle());
    CHECK(urdos_ipae_mcc_last(test_card_platform(), last) && memcmp(last, mcc, 2u) == 0);
    /* The MNC's digit 3 of the second octet is not kept: 242 F4 and 242 04 are the same country. */
    CHECK(urdos_ipae_mcc_of(place_244, sizeof(place_244), mcc) && mcc[0] == 0x42u && mcc[1] == 0x04u);
}

typedef bool (*item_writer)(void);

static bool write_settings(void)
{
    urdos_platform *p = test_card_platform();
    urdos_ipae_settings s;

    urdos_ipae_settings_default(&s);
    s.poll_seconds = 7200u;
    s.loss_attempts = 9u;
    return p != NULL && urdos_tx_begin(&p->tx) && urdos_ipae_settings_put(p, &s) == URDOS_PLATFORM_OK && urdos_tx_commit(&p->tx);
}

static bool write_mcc(void)
{
    static const uint8_t mcc[2] = { 0x42u, 0x04u };
    urdos_platform *p = test_card_platform();

    return p != NULL && urdos_tx_begin(&p->tx) && urdos_ipae_mcc_put(p, mcc) == URDOS_PLATFORM_OK && urdos_tx_commit(&p->tx);
}

static size_t item_now(urdos_platform_item item, uint8_t *into, size_t cap)
{
    size_t len = 0u;

    return urdos_platform_get(test_card_platform(), item, into, cap, &len) ? len : 0u;
}

/*
 * A write cut at each of its flash operations in three styles, on a card whose item already holds a value (an earlier
 * write): after each cut and a power cycle the item is the one before or the one after, nothing else.
 */
static void power_cuts(test_backing backing, const char *what, urdos_platform_item item, item_writer first, item_writer second)
{
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static uint8_t image[1u << 20];
    uint8_t before[32];
    uint8_t after[32];
    uint8_t now[32];
    size_t before_len;
    size_t after_len;
    unsigned long total;
    unsigned long cut;
    unsigned n_before = 0u;
    unsigned n_after = 0u;

    fresh_on(backing, 0u);
    if (first != NULL) {
        CHECK(first());
    }
    before_len = item_now(item, before, sizeof(before));
    if (card_flash.api.size > sizeof(image)) {
        CHECK(false);
        return;
    }
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    card_flash.ops = 0u;
    CHECK(second());
    total = card_flash.ops;
    after_len = item_now(item, after, sizeof(after));
    CHECK(total > 0u && after_len > 0u && (after_len != before_len || memcmp(before, after, after_len) != 0));
    for (cut = 1u; cut <= total * 3u; cut++) {
        size_t now_len;
        bool is_before;
        bool is_after;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        (void)second();
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            printf("  %s: after a cut at operation %lu the card does not start\n", what, (cut - 1u) % total + 1u);
            return;
        }
        now_len = item_now(item, now, sizeof(now));
        is_before = now_len == before_len && memcmp(now, before, now_len) == 0;
        is_after = now_len == after_len && memcmp(now, after, now_len) == 0;
        if (!is_before && !is_after) {
            CHECK(false);
            printf("  %s: after a cut at operation %lu (style %lu) the item is neither the one before nor the one after\n", what,
                   (cut - 1u) % total + 1u, (cut - 1u) / total);
            return;
        }
        n_before += is_before ? 1u : 0u;
        n_after += is_after ? 1u : 0u;
        CHECK(!card_flash.violation);
    }
    CHECK(n_before > 0u && n_after > 0u && n_before + n_after == total * 3u);
    printf("%s, the power cut at each of its %lu flash operations in 3 styles: %u times the item before, %u times the one after\n", what,
           total, n_before, n_after);
}

static bool write_settings_first(void)
{
    urdos_platform *p = test_card_platform();
    urdos_ipae_settings s;

    urdos_ipae_settings_default(&s);
    s.poll_seconds = 1800u;
    return p != NULL && urdos_tx_begin(&p->tx) && urdos_ipae_settings_put(p, &s) == URDOS_PLATFORM_OK && urdos_tx_commit(&p->tx);
}

static bool write_mcc_first(void)
{
    static const uint8_t mcc[2] = { 0x00u, 0x01u };
    urdos_platform *p = test_card_platform();

    return p != NULL && urdos_tx_begin(&p->tx) && urdos_ipae_mcc_put(p, mcc) == URDOS_PLATFORM_OK && urdos_tx_commit(&p->tx);
}

static void test_power_cuts(void)
{
    static const struct {
        test_backing backing;
        const char *name;
    } geometries[] = { { TEST_ON_SLICE_PAGE, "page" }, { TEST_ON_SLICE_SECTOR, "sector" } };
    size_t g;

    for (g = 0u; g < sizeof(geometries) / sizeof(geometries[0]); g++) {
        char what[96];

        snprintf(what, sizeof(what), "the IPAe's settings made, %s store", geometries[g].name);
        power_cuts(geometries[g].backing, what, URDOS_PLATFORM_IPAE_SETTINGS, NULL, write_settings);
        snprintf(what, sizeof(what), "the IPAe's settings replaced, %s store", geometries[g].name);
        power_cuts(geometries[g].backing, what, URDOS_PLATFORM_IPAE_SETTINGS, write_settings_first, write_settings);
        snprintf(what, sizeof(what), "the last MCC made, %s store", geometries[g].name);
        power_cuts(geometries[g].backing, what, URDOS_PLATFORM_IPAE_MCC, NULL, write_mcc);
        snprintf(what, sizeof(what), "the last MCC replaced, %s store", geometries[g].name);
        power_cuts(geometries[g].backing, what, URDOS_PLATFORM_IPAE_MCC, write_mcc_first, write_mcc);
    }
}

/* ---- the alternatives (octets by asn1tools on asn1/urdos-sgp32-extensions.asn) ---- */

static bool read_one(const char *hex, bool eco, urdos_eim_operation *op, urdos_eim_status *status)
{
    static uint8_t octets[64];
    size_t len = unhex(hex, octets, sizeof(octets));
    urdos_der_item item;

    memset(op, 0, sizeof(*op));
    if (urdos_der_in_single(octets, len, &item) != URDOS_DER_FITS) {
        return false;
    }
    return urdos_ext_read(&item, eco, op, status);
}

static void test_read(void)
{
    urdos_eim_operation op;
    urdos_eim_status status = URDOS_EIM_DAMAGED;

    CHECK(read_one("F000", true, &op, &status) && status == URDOS_EIM_FINE && op.kind == URDOS_EXT_OP_READ_SETTINGS);
    CHECK(read_one("F200", false, &op, &status) && status == URDOS_EIM_FINE && op.kind == URDOS_EXT_OP_EXECUTE_FALLBACK);
    CHECK(read_one("F300", false, &op, &status) && status == URDOS_EIM_FINE && op.kind == URDOS_EXT_OP_PROFILE_ROLLBACK);
    /* ipaeSetSettings {pollSeconds 7200, flags '1'B}: asn1tools' octets. */
    CHECK(read_one("F10881021C2087020780", true, &op, &status) && status == URDOS_EIM_FINE && op.kind == URDOS_EXT_OP_SET_SETTINGS);
    CHECK_EQ_U(op.settings_present, (1u << 1) | (1u << 7));
    CHECK_EQ_U(op.settings[1], 7200u);
    CHECK_EQ_U(op.settings[7], URDOS_IPAE_SET_LOSS_ROLLBACK);
    /* In the wrong list: not UrdOS's (the caller reads it as SGP.32's, unknown there). */
    CHECK(!read_one("F000", false, &op, &status));
    CHECK(!read_one("F200", true, &op, &status));
    /* A PRIVATE tag the module does not have, and a primitive one. */
    CHECK(!read_one("F500", true, &op, &status));
    CHECK(!read_one("D000", true, &op, &status));
    /*
     * The module is EXTENSIBILITY IMPLIED, as SGP.32's (pages 15 and 203): a member the type does not have is a later
     * version's and is passed over, in SEQUENCE {} and after flags alike. A member twice is damaged.
     */
    CHECK(read_one("F003800100", true, &op, &status) && status == URDOS_EIM_FINE && op.kind == URDOS_EXT_OP_READ_SETTINGS);
    CHECK(read_one("F106810101880100", true, &op, &status) && status == URDOS_EIM_FINE && op.settings_present == (1u << 1));
    CHECK(read_one("F106810101810102", true, &op, &status) && status == URDOS_EIM_DAMAGED);
    /* An INTEGER that is no DER, and one beyond any setting (the executor names it out of range). */
    CHECK(read_one("F10481020001", true, &op, &status) && status == URDOS_EIM_DAMAGED);
    CHECK(read_one("F10781050100000000", true, &op, &status) && status == URDOS_EIM_FINE && op.settings[1] > 86400u);
}

static void put_one(const urdos_eim_result *r, const char *want)
{
    uint8_t buffer[64];
    uint8_t expected[64];
    urdos_der_out writer;
    const uint8_t *data;
    size_t len = 0u;
    size_t n = unhex(want, expected, sizeof(expected));

    urdos_der_out_begin(&writer, buffer, sizeof(buffer));
    urdos_ext_put_result(&writer, r);
    data = urdos_der_out_data(&writer, &len);
    if (n == 0u) {
        CHECK(data == NULL);
        return;
    }
    CHECK(data != NULL && len == n && memcmp(data, expected, n) == 0);
    if (data == NULL || len != n || memcmp(data, expected, n) != 0) {
        size_t i;

        printf("  the result written: ");
        for (i = 0u; data != NULL && i < len; i++) {
            printf("%02X", data[i]);
        }
        printf(", the module's %s\n", want);
    }
}

static void test_results(void)
{
    static const uint8_t settings[] = { 0x80, 0x01, 0x1E, 0x81, 0x02, 0x0E, 0x10, 0x82, 0x01, 0x3C, 0x83, 0x01, 0x1E,
                                        0x84, 0x01, 0x3C, 0x85, 0x01, 0x03, 0x86, 0x01, 0x05, 0x87, 0x02, 0x05, 0xE0 };
    urdos_eim_result r;

    /* ipaeReadSettingsResult of the defaults; asn1tools: F01A 80011E 81020E10 82013C 83011E 84013C 850103 860105 870205E0. */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_EXT_RESULT_READ_SETTINGS;
    r.with_data = true;
    r.content.data = settings;
    r.content.length = sizeof(settings);
    put_one(&r, "F01A80011E81020E1082013C83011E84013C8501038601058702" "05E0");
    r.with_data = false;
    put_one(&r, "");
    /* ipaeSetSettingsResult: ok; outOfRange with refusedSetting 1. */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_EXT_RESULT_SET_SETTINGS;
    put_one(&r, "F103800100");
    r.code = URDOS_EXT_SET_SETTINGS_OUT_OF_RANGE;
    r.with_data = true;
    r.token = 1u;
    put_one(&r, "F106800101810101");
    r.code = 5u; /* no code of the set */
    put_one(&r, "");
    /* ipaeExecuteFallbackResult fallbackNotAvailable(6), ipaeProfileRollbackResult rollbackNotAllowed(1). */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_EXT_RESULT_EXECUTE_FALLBACK;
    r.code = 6u;
    put_one(&r, "D20106");
    r.kind = URDOS_EXT_RESULT_PROFILE_ROLLBACK;
    r.code = 1u;
    put_one(&r, "D30101");
    r.with_data = true;
    put_one(&r, "");
}

void test_ipae_settings(void);
void test_ipae_settings(void)
{
    test_table();
    test_ranges();
    test_record();
    test_precedence();
    test_mcc();
    test_power_cuts();
    test_read();
    test_results();
}
