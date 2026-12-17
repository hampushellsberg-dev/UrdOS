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
 * UrdOS tests: the ISD-R's record and key sets on the platform's file system, an UrdOS
 * extension beyond SGP.22 and SGP.32 (core/src/sd_isdr.c). The sessions themselves are
 * tests/test_isdr_keys.py's, with pySim's SCP03 and tests/ota_reference.py's secured
 * packets; here the record, its isolation, the SCP80 receiver's callbacks and the selection.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/platform.h"
#include "urdos/scp81.h"
#include "urdos/sd.h"
#include "urdos/ota_counter.h"
#include "urdos/sd_isdr.h"
#include "../core/src/sd_key.h"

void test_isdr_keys(void);

static const uint8_t ISD_R_AID_OCTETS[URDOS_SD_AID_LEN] = URDOS_ISD_R_AID;
#define ISD_R_SELECT "00A4040010A0000005591010FFFFFFFF8900000100"
#define INITIALIZE_UPDATE_30 "8050300008 0102030405060708"
/* The three-slot platform: object entries for the ISD-R's record, two key sets and a key record (support.c CARD_SHAPE_THREE). */
#define ISDR_IMAGE (TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SECOND_PROFILE)

static void work_begins(void)
{
    test_work_begins();
    if (card.platform != NULL && &card.platform->tx != urdos_card_tx(&card)) {
        CHECK(urdos_tx_begin(&card.platform->tx));
    }
}

static void work_ends(void)
{
    if (card.platform != NULL && &card.platform->tx != urdos_card_tx(&card)) {
        CHECK(urdos_tx_commit(&card.platform->tx));
    }
    test_work_ends();
}

static void put_key(uint8_t sd, uint8_t version, uint8_t id, uint8_t fill, const uint8_t *counter)
{
    urdos_sd_key key;
    uint8_t i;

    memset(&key, 0, sizeof(key));
    key.type = URDOS_SD_AES_TYPE;
    key.len = 16u;
    key.mac_len = 8u;
    for (i = 0u; i < 16u; i++) {
        key.data[i] = (uint8_t)(fill + i);
    }
    CHECK_EQ_U(urdos_sd_key_put(&card.platform->fs, sd, version, id, &key, counter), URDOS_FS_OK);
}

/* The card of the slice backing with the record made and, when `keys`, an SCP03 key set '30' and an SCP80 key set '01'. */
static uint8_t keyed_card(bool keys)
{
    static const uint8_t counter[URDOS_SD_COUNTER] = { 0u, 0u, 0u, 0u, 5u };
    uint8_t index = 0u;

    fresh_on(TEST_ON_SLICE_PAGE, ISDR_IMAGE);
    CHECK(card.platform != NULL);
    if (card.platform == NULL) {
        return 0u;
    }
    work_begins();
    CHECK_EQ_U(urdos_sd_isdr_make(&card.platform->fs, &index), URDOS_FS_OK);
    if (keys) {
        put_key(index, 0x30u, 1u, 0x10u, NULL);
        put_key(index, 0x30u, 2u, 0x20u, NULL);
        put_key(index, 0x30u, 3u, 0x30u, NULL);
        put_key(index, 0x01u, 1u, 0x40u, counter);
        put_key(index, 0x01u, 2u, 0x50u, NULL);
    }
    work_ends();
    return index;
}

/* ---- the record ---- */

static void test_isdr_record(void)
{
    urdos_sd sd;
    uint8_t index;
    uint8_t again = 0u;
    uint8_t found = 0u;
    static const uint8_t privileges[3] = URDOS_SD_ISDR_PRIVILEGES;

    fresh_on(TEST_ON_SLICE_PAGE, ISDR_IMAGE);
    CHECK(card.platform != NULL);
    if (card.platform == NULL) {
        return;
    }
    CHECK(!urdos_sd_isdr_find(&card.platform->fs, &found));
    CHECK(!urdos_sd_isdr_keyed(&card));
    CHECK_EQ_U(urdos_sd_isdr_make(NULL, &found), URDOS_FS_ERR_PARAMETER);
    index = keyed_card(false);
    CHECK(index != URDOS_ISD_A_INDEX);
    CHECK(urdos_sd_isdr_keyed(&card));
    CHECK(urdos_sd_isdr_find(&card.platform->fs, &found) && found == index);
    CHECK(urdos_sd_read(&card.platform->fs, index, &sd));
    /* SGP.02 v4.3 Table 233: Security Domain and Trusted Path; SGP.22 v2.7 clause 2.4.3: personalized, associated with itself. */
    CHECK(sd.aid_len == URDOS_SD_AID_LEN && memcmp(sd.aid, ISD_R_AID_OCTETS, URDOS_SD_AID_LEN) == 0);
    CHECK(memcmp(sd.privileges, privileges, 3u) == 0);
    CHECK_EQ_U(sd.life_cycle, URDOS_SD_PERSONALIZED);
    CHECK_EQ_U(sd.associated, index);
    /* Made once: a second making finds it. */
    work_begins();
    CHECK_EQ_U(urdos_sd_isdr_make(&card.platform->fs, &again), URDOS_FS_OK);
    work_ends();
    CHECK_EQ_U(again, index);
    /* Never a second domain under the ISD-R's AID (core/src/sd.c). */
    CHECK(!urdos_sd_by_aid(&card.platform->fs, ISD_R_AID_OCTETS, URDOS_SD_AID_LEN, &found));
    CHECK(urdos_sd_isdr_aid(ISD_R_AID_OCTETS, URDOS_SD_AID_LEN));
    CHECK(!urdos_sd_isdr_aid(ISD_R_AID_OCTETS, URDOS_SD_AID_LEN - 1u));
    CHECK(!urdos_sd_isdr_aid(NULL, URDOS_SD_AID_LEN));
    /* Index 0 (the ISD-A's place) is never the ISD-R's, whatever its record's AID: here the profile's MNO-SD made so. */
    work_begins();
    sd.associated = 0u;
    CHECK(urdos_sd_write(card.fs, 0u, &sd));
    work_ends();
    CHECK(!urdos_sd_isdr_is(card.fs, 0u));
    CHECK(urdos_sd_isdr_is(&card.platform->fs, index));
    CHECK(urdos_sd_isdr_find(&card.platform->fs, &found) && found == index);
}

/* A full platform: every index after the ISD-A's taken, the record not made. */
static void test_isdr_record_full(void)
{
    urdos_sd sd;
    uint8_t index = 0u;
    uint8_t i;
    urdos_fs_error last = URDOS_FS_OK;

    fresh_on(TEST_ON_SLICE_PAGE, ISDR_IMAGE);
    if (card.platform == NULL) {
        CHECK(false);
        return;
    }
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = 5u;
    sd.aid[0] = 0xF0u;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    work_begins();
    for (i = 1u; i < URDOS_SD_MAX && last == URDOS_FS_OK; i++) {
        if (!urdos_sd_read(&card.platform->fs, i, &sd)) {
            sd.aid[4] = i;
            last = urdos_sd_create(&card.platform->fs, i, &sd);
        }
    }
    /*
     * The record has no room: URDOS_FS_ERR_FULL, from urdos_sd_isdr_make's own walk when every index is taken, else from
     * the file system's object entries (the test shapes have fewer than URDOS_SD_MAX of them, as the board's 16).
     */
    CHECK_EQ_U(urdos_sd_isdr_make(&card.platform->fs, &index), URDOS_FS_ERR_FULL);
    CHECK(!urdos_sd_isdr_find(&card.platform->fs, &index));
    if (last != URDOS_FS_OK) {
        printf("isdr keys: the platform took %u domains before its object entries were full\n", (unsigned)i - 1u);
    }
    work_ends();
}

/* ---- the SCP80 receiver at '00 00 01' ---- */

static void test_isdr_receiver(void)
{
    static const uint8_t tar[3] = URDOS_SD_ISDR_TAR;
    static const uint8_t other[3] = { 0x00u, 0x00u, 0x02u };
    static const uint8_t six[URDOS_OTA_COUNTER] = { 0u, 0u, 0u, 0u, 6u };
    urdos_rfm_receiver r;
    urdos_ota_keys keys;
    uint8_t value[URDOS_OTA_COUNTER];
    uint8_t index;

    /* No record: no receiver. */
    fresh_on(TEST_ON_SLICE_PAGE, ISDR_IMAGE);
    CHECK(!urdos_sd_isdr_receiver_find(&card, tar, &r));
    index = keyed_card(true);
    CHECK(!urdos_sd_isdr_receiver_find(&card, other, &r));
    CHECK(urdos_sd_isdr_receiver_find(&card, tar, &r));
    CHECK_EQ_U(r.instance.sd, index);
    CHECK_EQ_U(r.key_domain, index);
    CHECK(r.domain && r.trusted);
    CHECK_EQ_U(r.instance.msl, 0x02u);
    CHECK(r.base.keys(&r.base, &card, 0x01u, &keys));
    CHECK_EQ_U(keys.kic_len, 16u);
    CHECK_EQ_U(keys.kic[0], 0x40u);
    CHECK_EQ_U(keys.kid_len, 16u);
    CHECK_EQ_U(keys.kid[0], 0x50u);
    CHECK_EQ_U(keys.cc_len, 8u);
    CHECK(!r.base.keys(&r.base, &card, 0x02u, &keys));
    CHECK(r.base.counter(&r.base, &card, 0x01u, value) && value[4] == 5u);
    work_begins();
    CHECK(r.base.set_counter(&r.base, &card, 0x01u, six));
    work_ends();
    CHECK(r.base.counter(&r.base, &card, 0x01u, value) && memcmp(value, six, sizeof(six)) == 0);
    /*
     * The counter is per domain and TAR (urdos/ota_counter.h), an object of the
     * ISD-R's own on the platform's file system: its key set's counter stays the first
     * value, the ISD-A (index 0) holds none, and a value not higher is never written.
     */
    {
        urdos_sd_keyset set;
        static const uint8_t five[URDOS_OTA_COUNTER] = { 0u, 0u, 0u, 0u, 5u };

        CHECK(urdos_sd_keyset_read(&card.platform->fs, index, 0x01u, &set) && set.counter[4] == 5u);
        CHECK_EQ_U(urdos_ota_counters_in_use(&card.platform->fs, index), 1u);
        CHECK_EQ_U(urdos_ota_counters_in_use(&card.platform->fs, 0u), 0u);
        work_begins();
        CHECK(!r.base.set_counter(&r.base, &card, 0x01u, five));
        CHECK(!r.base.set_counter(&r.base, &card, 0x01u, six));
        work_ends();
    }
    /* The ISD-A's key sets and the profile's are not its: the MNO-SD's SCP80 set '02' is not found under the ISD-R. */
    CHECK(!r.base.keys(&r.base, &card, 0x02u, &keys));
    /* A record that is no longer selectable answers to no TAR. */
    work_begins();
    CHECK(urdos_sd_life_cycle_write(&card.platform->fs, index, 0x83u));
    work_ends();
    CHECK(!urdos_sd_isdr_receiver_find(&card, tar, &r));
    /* No enabled profile: no network, no packet. */
    index = keyed_card(true);
    CHECK(test_disable_profile());
    CHECK(!urdos_sd_isdr_receiver_find(&card, tar, &r));
    (void)index;
}

/* ---- the selection and INITIALIZE UPDATE ---- */

/* INITIALIZE UPDATE of key set '30' with a host challenge, '61 XX' fetched. */
static unsigned initialize_update(void)
{
    unsigned sw = run_hex(INITIALIZE_UPDATE_30);
    char get[16];

    if ((sw & 0xFF00u) == 0x6100u) {
        snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    return sw;
}

/* SELECT of the ISD-R by its AID: '90 00' or '61 XX' (TS 102 221 v18.4 clause 11.1.1). */
static bool select_isdr(void)
{
    unsigned sw = run_hex(ISD_R_SELECT);

    return sw == 0x9000u || (sw & 0xFF00u) == 0x6100u;
}

/* GetEID at the ISD-R: '61 XX' fetched; true when the answer is 'BF3E' with '5A 10' and the tests' EID. */
static bool get_eid(void)
{
    static const char eid[] = TEST_EID;
    uint8_t want[16];
    unsigned sw = run_hex("80E2910006BF3E035C015A");
    char get[16];

    if ((sw & 0xFF00u) == 0x6100u) {
        snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    CHECK_EQ_U(hex_bytes(eid, want, sizeof(want)), 16u);
    return sw == 0x9000u && out_len >= 21u && out[0] == 0xBFu && out[1] == 0x3Eu && out[3] == 0x5Au && out[4] == 0x10u &&
           memcmp(&out[5], want, sizeof(want)) == 0;
}

static void test_isdr_select(void)
{
    uint8_t index;

    /* No record: SELECT of the ISD-R as before, INITIALIZE UPDATE '6D 00'. */
    fresh_on(TEST_ON_SLICE_PAGE, ISDR_IMAGE);
    CHECK(select_isdr());
    CHECK(!card.sel.domain_platform);
    CHECK(!urdos_sd_isdr_selected(&card.sel));
    CHECK_EQ_U(initialize_update(), 0x6D00u);
    /* The record without key sets: selected as a domain of the platform, but no key set '30'. */
    index = keyed_card(false);
    CHECK(select_isdr());
    CHECK(urdos_sd_isdr_selected(&card.sel));
    CHECK_EQ_U(card.sel.domain, index);
    CHECK(initialize_update() != 0x9000u);
    /* With them: the card's challenge and cryptogram, key information '30 03'. */
    index = keyed_card(true);
    CHECK(select_isdr());
    CHECK_EQ_U(card.sel.domain, index);
    CHECK_EQ_U(initialize_update(), 0x9000u);
    CHECK(out_len >= 29u && out[10] == 0x30u && out[11] == 0x03u);
    /* Diversification data: the AID's last two octets first (core/src/domain.c). */
    CHECK(out_len >= 2u && out[0] == ISD_R_AID_OCTETS[14] && out[1] == ISD_R_AID_OCTETS[15]);
    /*
     * Outside a session STORE DATA is ES10's (GetEID): 'BF3E' with the EID, as before the record. TERMINAL CAPABILITY with
     * the eUICC-related capabilities first, as an IPA sends it before ES10 (tests/test_domain_isolation.py).
     */
    CHECK(select_isdr());
    (void)run_hex("80AA000005A903830107");
    CHECK(get_eid());
    /*
     * GET DATA outside a session (the reference-card comparison, row 6; CIC v2.1 clause 5.5.2): the domain's key
     * information, as the ISD-A gives it, and '6A 88' for a tag it does not hold. STORE DATA is ES10's after it.
     */
    {
        char again[16];
        unsigned sw = run_hex("80CA00E000");

        if ((sw & 0xFF00u) == 0x6C00u) {
            snprintf(again, sizeof(again), "80CA00E0%02X", sw & 0xFFu);
            sw = run_hex(again);
        } else if ((sw & 0xFF00u) == 0x6100u) {
            snprintf(again, sizeof(again), "00C00000%02X", sw & 0xFFu);
            sw = run_hex(again);
        }
        CHECK_EQ_U(sw, 0x9000u);
        CHECK(out_len >= 2u && out[0] == 0xE0u && out[1] != 0x00u);
        CHECK_EQ_U(run_hex("80CA00FE00"), 0x6A88u);
        /*
         * '2F00' with its tag list '5C 00' (GPCS v2.4 clause 11.3.2.2), a case 4 command at the ISD-R with
         * its record as without one; the list of applications associated with it, or '6A 88'. Another data field is '6A 80'.
         */
        sw = run_hex("80CA2F00025C0000");
        CHECK(sw == 0x6A88u || (sw & 0xFF00u) == 0x6100u || sw == 0x9000u);
        CHECK_EQ_U(run_hex("80CA2F00025C01"), 0x6A80u);
        /*
         * Row A2: with an ISO class the same object, its value alone (GPCS v2.4 Table 11-27 and
         * clause 11.3.3.1), on the basic channel and on a logical one; 'CB' stays '6D 00' (CIC v2.1 clause 5.5.2.1).
         */
        {
            static uint8_t template[URDOS_RESPONSE_MAX];
            size_t template_len;
            const char *const classes[2] = { "00", "01" };
            unsigned c;
            size_t head;

            /* The GlobalPlatform class's answer again, the template whole. */
            sw = run_hex("80CA00E000");
            if ((sw & 0xFF00u) == 0x6C00u) {
                snprintf(again, sizeof(again), "80CA00E0%02X", sw & 0xFFu);
                sw = run_hex(again);
            } else if ((sw & 0xFF00u) == 0x6100u) {
                snprintf(again, sizeof(again), "00C00000%02X", sw & 0xFFu);
                sw = run_hex(again);
            }
            CHECK_EQ_U(sw, 0x9000u);
            template_len = out_len >= 2u ? out_len - 2u : 0u;
            memcpy(template, out, template_len);
            /* 'E0', its length in one octet or as '81 XX' (BER-TLV), the value: the ISO class's answer is that value. */
            head = (template_len >= 3u && template[1] == 0x81u) ? 3u : 2u;
            CHECK(template_len >= head && template[head - 1u] == template_len - head);
            CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
            CHECK(data_is("01"));
            CHECK_EQ_U(run_hex("01A4040010A0000005591010FFFFFFFF8900000100") & 0xFF00u, 0x6100u);
            for (c = 0u; c < 2u; c++) {
                snprintf(again, sizeof(again), "%sCA00E000", classes[c]);
                sw = run_hex(again);
                if ((sw & 0xFF00u) == 0x6C00u) {
                    snprintf(again, sizeof(again), "%sCA00E0%02X", classes[c], sw & 0xFFu);
                    sw = run_hex(again);
                } else if ((sw & 0xFF00u) == 0x6100u) {
                    snprintf(again, sizeof(again), "%sC00000%02X", classes[c], sw & 0xFFu);
                    sw = run_hex(again);
                }
                CHECK_EQ_U(sw, 0x9000u);
                CHECK(out_len == template_len - head + 2u && memcmp(out, &template[head], template_len - head) == 0);
                snprintf(again, sizeof(again), "%sCA00FE00", classes[c]);
                CHECK_EQ_U(run_hex(again), 0x6A88u);
                snprintf(again, sizeof(again), "%sCB00E000", classes[c]);
                CHECK_EQ_U(run_hex(again), 0x6D00u);
            }
            CHECK_EQ_U(run_hex("0070800100"), 0x9000u);
        }
    }
    CHECK(get_eid());
    /* An INITIALIZE UPDATE that is not followed by EXTERNAL AUTHENTICATE opens nothing: STORE DATA is still ES10's. */
    CHECK_EQ_U(initialize_update(), 0x9000u);
    CHECK(get_eid());
    CHECK(!urdos_sd_isdr_selected(NULL));
}

/* ---- SCP81's domain octet ---- */

static void test_isdr_scp81_octet(void)
{
    CHECK_EQ_U(URDOS_SCP81_DOMAIN_INDEX(0x83u), 3u);
    CHECK(URDOS_SCP81_DOMAIN_ON_PLATFORM(0x83u));
    CHECK(!URDOS_SCP81_DOMAIN_ON_PLATFORM(0x03u));
    /* A platform domain's index that b8 cannot carry is refused, nothing started. */
    fresh_on(TEST_ON_SLICE_PAGE, ISDR_IMAGE);
    CHECK_EQ_U(urdos_scp81_trigger_on(&card, true, 0x80u, (const uint8_t *)"\x81", 1u), URDOS_SCP81_NO_SCP81);
}

/* The ISD-R's PSK (SCP81 key version '40', a record) read under b8 of the domain octet, never under the bare index. */
static void test_isdr_scp81_keys(void)
{
    urdos_sd_record record;
    uint8_t got[64];
    uint8_t type = 0u;
    uint8_t len = 0u;
    uint8_t index;
    uint8_t i;

    index = keyed_card(false);
    memset(&record, 0, sizeof(record));
    record.version = 0x40u;
    record.id = 0x01u;
    record.count = 1u;
    record.c[0].type = 0x85u;
    record.c[0].len = 16u;
    record.values_len = 16u;
    for (i = 0u; i < 16u; i++) {
        record.values[i] = (uint8_t)(0xA0u + i);
    }
    work_begins();
    CHECK_EQ_U(urdos_sd_record_profile(&card.platform->fs, index, &record), URDOS_SW_OK);
    work_ends();
    CHECK(urdos_sd_scp81_key(&card, (uint8_t)(URDOS_SCP81_DOMAIN_PLATFORM | index), 0x40u, 0x01u, &type, got, sizeof(got), &len));
    CHECK(type == 0x85u && len == 16u && got[0] == 0xA0u && got[15] == 0xAFu);
    /* The bare index is the profile's domain of that index, which has no such key. */
    CHECK(!urdos_sd_scp81_key(&card, index, 0x40u, 0x01u, &type, got, sizeof(got), &len) || got[0] != 0xA0u);
}

void test_isdr_keys(void)
{
    test_isdr_record();
    test_isdr_record_full();
    test_isdr_receiver();
    test_isdr_select();
    test_isdr_scp81_octet();
    test_isdr_scp81_keys();
    printf("isdr keys: the ISD-R's record on the platform (once, never index 0, hidden from domain lookups by AID), its SCP80 "
           "receiver at '00 00 01' (its own keys and counter, refused when locked or with no profile), SELECT and "
           "INITIALIZE UPDATE with and without the record\n");
}
