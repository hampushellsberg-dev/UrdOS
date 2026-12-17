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
 * UrdOS tests: the counters of the secured packets per security domain, key version
 * and TAR (urdos/ota_counter.h; TS 102 225 v19 clause 5.1.4 and Annex A.1).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "data/ota_vectors.inc"
#include "support.h"
#include "urdos/ota_counter.h"
#include "urdos/platform.h"
#include "urdos/rfm.h"
#include "urdos/sd.h"
#include "urdos/sd_isdr.h"
#include "urdos/wipe.h"

#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define DECLARE_LPAD "80AA000005A903830107"
#define ENABLE(iccid, refresh) "14" "BF3111" "A00C" "5A0A" iccid "8101" refresh
#define DELETE(iccid) "0F" "BF330C" "5A0A" iccid

void test_ota_counter(void);

static const uint8_t TAR_MF[3] = { 0xB0u, 0x01u, 0x20u };
static const uint8_t TAR_USIM[3] = { 0xB0u, 0x01u, 0x40u };

static urdos_ota_counter_ref ref_of(uint8_t holder, uint8_t domain, const uint8_t tar[3], uint8_t version)
{
    urdos_ota_counter_ref ref;

    ref.holder = holder;
    ref.domain = domain;
    memcpy(ref.tar, tar, 3u);
    ref.version = version;
    return ref;
}

/* The last octet of a counter, 0xFF for none (the cases stay below it). */
static unsigned last_of(uint8_t holder, uint8_t domain, const uint8_t tar[3], uint8_t version)
{
    urdos_ota_counter_ref ref = ref_of(holder, domain, tar, version);
    uint8_t value[URDOS_OTA_COUNTER];

    return urdos_ota_counter_read(&card, &ref, value) ? value[4] : 0xFFu;
}

static bool put(uint8_t holder, uint8_t domain, const uint8_t tar[3], uint8_t version, uint8_t last)
{
    urdos_ota_counter_ref ref = ref_of(holder, domain, tar, version);
    uint8_t value[URDOS_OTA_COUNTER] = { 0u, 0u, 0u, 0u, last };
    bool ok;

    test_work_begins();
    ok = urdos_ota_counter_write(&card, &ref, value);
    test_work_ends();
    return ok;
}

static bool pl_is(const char *hex)
{
    return run_hex("00A4000C022F05") == 0x9000u && run_hex("00B0000002") == 0x9000u && data_is(hex);
}

/*
 * Two RFM instances under the MNO-SD's key set '02': a packet to one moves only its own counter, so the
 * same counter value is taken by the other, and each refuses its own value again (clause 5.1.4, status '02'
 * unanswered without a PoR); the key set's own counter, the initial value of every TAR, does not move.
 */
static void test_per_tar(void)
{
    urdos_sd_keyset set;

    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 0u);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_USIM, 2u), 0u);
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE), 0x9000u);
    CHECK(pl_is("7A7A"));
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 1u);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_USIM, 2u), 0u);
    CHECK_EQ_U(run_hex(OTA_RFM_USIM_ENVELOPE), 0x9000u);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_USIM, 2u), 1u);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 1u);
    CHECK_EQ_U(urdos_ota_counters_in_use(card.fs, 0u), 2u);
    CHECK(urdos_sd_keyset_read(card.fs, 0u, 2u, &set) && set.counter[4] == 0u);
    /* Each TAR's counter refuses its own value again, and takes the next. */
    CHECK(run_hex("00A4000C022F05") == 0x9000u && run_hex("00D6000002 6565") == 0x9000u);
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE), 0x9000u);
    CHECK(pl_is("6565"));
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE_2), 0x9000u);
    CHECK(pl_is("7A7A"));
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 2u);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_USIM, 2u), 1u);
    /* The records live in the profile's own file system, on its MF (the ISD-P's: its deletion takes them). */
    CHECK(urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(card.fs), 0u) != URDOS_OBJECT_NONE);
    urdos_wipe(&set, sizeof(set));
}

/* What a counter takes and refuses: only higher; blocked at the maximum; the initial value from the key set. */
static void test_values(void)
{
    urdos_ota_counter_ref ref = ref_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u);
    static const uint8_t top[URDOS_OTA_COUNTER] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
    static const uint8_t below_top[URDOS_OTA_COUNTER] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFEu };
    static const uint8_t seven[URDOS_OTA_COUNTER] = { 0u, 0u, 0u, 0u, 7u };
    uint8_t value[URDOS_OTA_COUNTER];

    fresh_with(TEST_IMAGE_RFM);
    /* The initial value is the key set's counter (the profile's keyCounterValue), for every TAR without a record. */
    test_work_begins();
    CHECK(urdos_sd_counter_write(card.fs, 0u, 2u, seven));
    test_work_ends();
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 7u);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_USIM, 2u), 7u);
    CHECK(!put(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u, 7u));
    CHECK(!put(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u, 6u));
    CHECK_EQ_U(urdos_ota_counters_in_use(card.fs, 0u), 0u);
    CHECK(put(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u, 8u));
    CHECK(urdos_ota_counter_next(&card, &ref, value) && value[4] == 9u && value[3] == 0u);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 8u);
    /* No key set of the version, a version out of '01' to '0F', a domain out of range: no counter. */
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 3u), 0xFFu);
    CHECK(!put(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 3u, 1u));
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 0u), 0xFFu);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 0x10u), 0xFFu);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, URDOS_SD_MAX, TAR_MF, 2u), 0xFFu);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PLATFORM + 1u, 0u, TAR_MF, 2u), 0xFFu);
    /* Clause 5.1.4: at the maximum the counter is blocked: nothing written, nothing sent. */
    test_work_begins();
    CHECK(urdos_ota_counter_write(&card, &ref, below_top));
    CHECK(urdos_ota_counter_next(&card, &ref, value) && memcmp(value, top, sizeof(top)) == 0);
    CHECK(urdos_ota_counter_write(&card, &ref, top));
    CHECK(!urdos_ota_counter_next(&card, &ref, value));
    CHECK(!urdos_ota_counter_write(&card, &ref, top));
    test_work_ends();
    CHECK(urdos_ota_counter_read(&card, &ref, value) && memcmp(value, top, sizeof(top)) == 0);
    /* The USIM's instance is not blocked with it. */
    CHECK(urdos_ota_counter_next(&card, &(urdos_ota_counter_ref){ URDOS_OTA_HOLDER_PROFILE, 0u, { 0xB0u, 0x01u, 0x40u }, 2u }, value)
          && value[4] == 8u);
}

/* A domain's records: URDOS_OTA_COUNTER_RECORDS (TAR, version) pairs at most, then refused, never one evicted. */
static void test_full(void)
{
    uint8_t tar[3] = { 0xC0u, 0x00u, 0x00u };
    unsigned i;
    int failed = urdos_test_failures;

    fresh_with(TEST_IMAGE_RFM);
    for (i = 0u; i < URDOS_OTA_COUNTER_RECORDS && urdos_test_failures == failed; i++) {
        tar[2] = (uint8_t)i;
        CHECK(put(URDOS_OTA_HOLDER_PROFILE, 0u, tar, 2u, 1u));
    }
    CHECK_EQ_U(urdos_ota_counters_in_use(card.fs, 0u), URDOS_OTA_COUNTER_RECORDS);
    tar[2] = 0xEEu;
    CHECK(!put(URDOS_OTA_HOLDER_PROFILE, 0u, tar, 2u, 1u));
    /* Those there still move. */
    tar[2] = 0u;
    CHECK(put(URDOS_OTA_HOLDER_PROFILE, 0u, tar, 2u, 2u));
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, tar, 2u), 2u);
    /* A packet to a TAR with no record then: its counter cannot be written, '07' unanswered, nothing done. */
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE), 0x9000u);
    CHECK(pl_is("656E"));
}

/* The key set cleared takes its records; the domain removed takes all of its; another version's stay. */
static void test_lifetime(void)
{
    urdos_sd_key key;
    uint8_t kid[16];

    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(hex_bytes(TEST_RFM_KID, kid, sizeof(kid)), 16u);
    memset(&key, 0, sizeof(key));
    key.type = URDOS_SD_AES_TYPE;
    key.len = 16u;
    key.mac_len = 8u;
    memcpy(key.data, kid, 16u);
    test_work_begins();
    CHECK_EQ_U(urdos_sd_key_put(card.fs, 0u, 3u, 2u, &key, NULL), URDOS_FS_OK);
    test_work_ends();
    CHECK(put(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u, 5u));
    CHECK(put(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_USIM, 2u, 6u));
    CHECK(put(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 3u, 4u));
    CHECK_EQ_U(urdos_ota_counters_in_use(card.fs, 0u), 3u);
    test_work_begins();
    CHECK(urdos_sd_keyset_clear(card.fs, 0u, 2u));
    test_work_ends();
    CHECK_EQ_U(urdos_ota_counters_in_use(card.fs, 0u), 1u);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 3u), 4u);
    /* Version 2 again from its (cleared) set's counter: 0 for every TAR. */
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 0u);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_USIM, 2u), 0u);
    /* The domain's records go with it (core/src/sd.c urdos_sd_remove). */
    test_work_begins();
    CHECK_EQ_U(urdos_sd_remove(card.fs, 0u), URDOS_FS_OK);
    CHECK_EQ_U(urdos_ota_counters_drop_domain(card.fs, 0u), URDOS_FS_OK);
    CHECK_EQ_U(urdos_ota_counters_drop_domain(card.fs, URDOS_SD_MAX), URDOS_FS_ERR_PARAMETER);
    test_work_ends();
    CHECK(urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(card.fs), 0u) == URDOS_OBJECT_NONE);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 3u), 0xFFu);
}

/* A store this module did not write is refused, never read as empty: an object of another size. */
static void test_damaged(void)
{
    static const uint8_t short_one[9] = { 0xB0u, 0x01u, 0x20u, 2u, 0u, 0u, 0u, 0u, 1u };
    urdos_object_info info;

    fresh_with(TEST_IMAGE_RFM);
    memset(&info, 0, sizeof(info));
    info.kind = URDOS_OBJECT_OTA_COUNTERS;
    info.variant = 0u;
    info.owner = urdos_fs_mf(card.fs);
    info.size = sizeof(short_one);
    test_work_begins();
    /* The MNO-SD's object, made with it, put in place of one of another size. */
    CHECK_EQ_U(urdos_fs_object_delete(card.fs, urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(card.fs), 0u)),
               URDOS_FS_OK);
    CHECK_EQ_U(urdos_fs_object_create(card.fs, &info, short_one), URDOS_FS_OK);
    test_work_ends();
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 0xFFu);
    CHECK(!put(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u, 1u));
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE), 0x9000u);
    CHECK(pl_is("656E"));
}

/*
 * The ISD-R's own (its record's object on the platform's file system: "Isdr has its
 * own"), the ISD-A's own (the platform's file system, index 0), and each ISD-P's own
 * (its profile's file system): the same TAR and key version in each is three counters.
 */
static void test_holders(void)
{
    static const uint8_t TAR_X[3] = { 0xB2u, 0x00u, 0x10u };
    urdos_sd_key key;
    uint8_t isdr = 0u;

    /* Without a platform there is no ISD-R or ISD-A store. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PLATFORM, 0u, TAR_X, 1u), 0xFFu);
    CHECK(!put(URDOS_OTA_HOLDER_PLATFORM, 0u, TAR_X, 1u, 1u));

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_SECOND_PROFILE);
    CHECK(card.platform != NULL);
    if (card.platform == NULL) {
        return;
    }
    memset(&key, 0, sizeof(key));
    key.type = URDOS_SD_AES_TYPE;
    key.len = 16u;
    key.mac_len = 8u;
    memset(key.data, 0x5Au, 16u);
    /* The ISD-R's record, its counters' object made with it, and an SCP80 key set '01' of its own. */
    test_work_begins();
    CHECK_EQ_U(urdos_sd_isdr_make(&card.platform->fs, &isdr), URDOS_FS_OK);
    test_work_ends();
    CHECK(urdos_fs_object_find_variant(&card.platform->fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(&card.platform->fs), isdr) != URDOS_OBJECT_NONE);
    CHECK_EQ_U(urdos_ota_counters_in_use(&card.platform->fs, isdr), 0u);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PLATFORM, isdr, TAR_X, 1u), 0xFFu);
    test_work_begins();
    CHECK_EQ_U(urdos_sd_key_put(&card.platform->fs, isdr, 1u, 2u, &key, NULL), URDOS_FS_OK);
    test_work_ends();
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PLATFORM, isdr, TAR_X, 1u), 0u);
    /* Key versions '01' to '0F' only (Annex A.1: '00' reserved), whatever the holder. */
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PLATFORM, isdr, TAR_X, 0u), 0xFFu);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PLATFORM, isdr, TAR_X, 0x10u), 0xFFu);
    CHECK(put(URDOS_OTA_HOLDER_PLATFORM, isdr, TAR_X, 1u, 3u));
    CHECK(put(URDOS_OTA_HOLDER_PLATFORM, isdr, TAR_MF, 1u, 1u));
    CHECK(!put(URDOS_OTA_HOLDER_PLATFORM, isdr, TAR_X, 1u, 3u));
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PLATFORM, isdr, TAR_X, 1u), 3u);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PLATFORM, isdr, TAR_MF, 1u), 1u);
    CHECK_EQ_U(urdos_ota_counters_in_use(&card.platform->fs, isdr), 2u);
    /* The ISD-A, domain 0 of the platform's file system, with an SCP80 key set '01' of its own. */
    test_work_begins();
    CHECK_EQ_U(urdos_sd_key_put(&card.platform->fs, URDOS_ISD_A_INDEX, 1u, 2u, &key, NULL), URDOS_FS_OK);
    test_work_ends();
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PLATFORM, URDOS_ISD_A_INDEX, TAR_X, 1u), 0u);
    CHECK(put(URDOS_OTA_HOLDER_PLATFORM, URDOS_ISD_A_INDEX, TAR_X, 1u, 5u));
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PLATFORM, URDOS_ISD_A_INDEX, TAR_X, 1u), 5u);
    CHECK(urdos_fs_object_find_variant(&card.platform->fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(&card.platform->fs), 0u) != URDOS_OBJECT_NONE);
    /* The enabled ISD-P's MNO-SD at the same TAR and version: its own, from its own key set (it has none of '01'). */
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_X, 1u), 0xFFu);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 0u);
    CHECK(put(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u, 9u));
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PLATFORM, isdr, TAR_X, 1u), 3u);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PLATFORM, URDOS_ISD_A_INDEX, TAR_X, 1u), 5u);
    CHECK_EQ_U(urdos_ota_counters_in_use(&card.platform->fs, URDOS_ISD_A_INDEX), 1u);
    CHECK_EQ_U(urdos_ota_counters_in_use(&card.platform->fs, isdr), 2u);
    CHECK_EQ_U(urdos_ota_counters_in_use(card.fs, 0u), 1u);
    /* '705C', the ISD-R's item in earlier versions, is no item: nothing is written there. */
    CHECK(urdos_fs_child(&card.platform->fs, urdos_fs_mf(&card.platform->fs), 0x705Cu) == URDOS_NODE_NONE);
}

/*
 * The object is made with its domain, so a full object table afterwards (key sets that PUT KEY made,
 * here made straight in the store) leaves the domain's first counter its room: the packet is taken with
 * its Proof of Receipt. Were the object made by the first packet, the packet would take '07' here.
 */
static void test_made_with_domain(void)
{
    urdos_sd_key key;
    uint8_t kid[16];
    uint8_t version;
    urdos_fs_error error = URDOS_FS_OK;

    fresh_with(TEST_IMAGE_RFM);
    CHECK(urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(card.fs), 0u) != URDOS_OBJECT_NONE);
    CHECK_EQ_U(urdos_ota_counters_in_use(card.fs, 0u), 0u);
    CHECK_EQ_U(hex_bytes(TEST_RFM_KID, kid, sizeof(kid)), 16u);
    memset(&key, 0, sizeof(key));
    key.type = URDOS_SD_AES_TYPE;
    key.len = 16u;
    key.mac_len = 8u;
    memcpy(key.data, kid, 16u);
    test_work_begins();
    for (version = 3u; version <= 0x0Fu && error == URDOS_FS_OK; version++) {
        error = urdos_sd_key_put(card.fs, 0u, version, 2u, &key, NULL);
    }
    test_work_ends();
    /* The object table is full (version '0F' at most, so the loop is bounded). */
    CHECK_EQ_U(error, URDOS_FS_ERR_FULL);
    CHECK(!urdos_sd_keyset_room(card.fs));
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE), 0x9000u);
    CHECK(pl_is("7A7A"));
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 1u);
}

/*
 * A domain of a store made by an earlier version of the card has no object; its first counter written
 * makes it (urdos_ota_counter_write), as an update that retains the profiles keeps such a store.
 */
static void test_store_before(void)
{
    fresh_with(TEST_IMAGE_RFM);
    test_work_begins();
    CHECK_EQ_U(urdos_ota_counters_drop_domain(card.fs, 0u), URDOS_FS_OK);
    test_work_ends();
    CHECK(urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(card.fs), 0u) == URDOS_OBJECT_NONE);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 0u);
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE), 0x9000u);
    CHECK(pl_is("7A7A"));
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 1u);
    CHECK(urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(card.fs), 0u) != URDOS_OBJECT_NONE);
    CHECK_EQ_U(urdos_ota_counters_in_use(card.fs, 0u), 1u);
}

/*
 * Each ISD-P its own across a switch of the enabled profile, and a profile's deletion takes its counters with its slice
 * (SGP.22 v2.7 clause 5.7.18: "delete the ISD-P containing the target Profile").
 */
static void test_profiles(void)
{
    uint16_t slot = 0u;
    bool enabled = false;
    uint16_t before;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_SECOND_PROFILE);
    CHECK(card.platform != NULL);
    if (card.platform == NULL) {
        return;
    }
    CHECK_EQ_U(run_hex(OTA_RFM_UPDATE_ENVELOPE), 0x9000u);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 1u);
    CHECK_EQ_U(run_hex(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("81E29100" ENABLE(TEST_ICCID_SECOND, "00")), 0x6106u);
    CHECK(urdos_platform_current(card.platform, &slot, &enabled) && slot == TEST_SLOT_SECOND && enabled);
    /* The second ISD-P: none of the first's records is there, and with no key set '02' of its own it has no such counter. */
    CHECK(urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(card.fs), 0u) == URDOS_OBJECT_NONE);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 0xFFu);
    CHECK(!put(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u, 4u));
    /* Back to the first: its counter as it left it. */
    CHECK_EQ_U(run_hex("81E29100" ENABLE(TEST_ICCID, "00")), 0x6106u);
    CHECK(urdos_platform_current(card.platform, &slot, &enabled) && slot == 0u && enabled);
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 1u);
    /* The second deleted: its slice, the counters' object with it, is free again; the first's counter stays. */
    before = urdos_platform_free_pages(card.platform);
    CHECK_EQ_U(run_hex("81E29100" DELETE(TEST_ICCID_SECOND)), 0x6106u);
    CHECK(run_hex("01C0000006") == 0x9000u && data_is("BF3303800100"));
    CHECK(urdos_platform_free_pages(card.platform) > before);
    CHECK(power_cycle());
    CHECK_EQ_U(last_of(URDOS_OTA_HOLDER_PROFILE, 0u, TAR_MF, 2u), 1u);
}

void test_ota_counter(void)
{
    test_per_tar();
    test_values();
    test_full();
    test_lifetime();
    test_damaged();
    test_holders();
    test_profiles();
    test_made_with_domain();
    test_store_before();
}
