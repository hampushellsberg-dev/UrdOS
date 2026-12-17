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
 * UrdOS tests: the seam to the applet runtime (core/include/urdos/applet_rt.h), in both builds. With
 * the runtime (meson option applet_runtime on): INSTALL [for load] and INSTALL [for install] of an
 * applet reach their checks. Without it they answer as a card with the runtime and no place does:
 * [for load] '6985', [for install] '6A88'; the stub holds no applet and no load file, and it keeps
 * the card's fault count as the runtime does, to its saturation and past an item that does not read.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "sd_load.h"
#include "support.h"
#include "urdos/applet_rt.h"
#include "urdos/platform.h"
#include "urdos/sd.h"
#include "urdos/tx.h"

void test_applet_rt(void);

#define MNO 0u

static uint8_t answer[URDOS_RESPONSE_MAX];

/* A load file's AID and an applet's: test values. */
static const uint8_t LOAD_FILE[] = { 0xA0u, 0x00u, 0x00u, 0x05u, 0x59u, 0x10u, 0x10u, 0x51u };
static const uint8_t MODULE[] = { 0xA0u, 0x00u, 0x00u, 0x05u, 0x59u, 0x10u, 0x10u, 0x51u, 0x01u };
static const uint8_t APPLET[] = { 0xA0u, 0x00u, 0x00u, 0x05u, 0x59u, 0x10u, 0x10u, 0x51u, 0x01u, 0x01u };

/* INSTALL by the MNO-SD over SCP80 with a verified checksum (as tests/test_sd_load.c's calls). */
static unsigned install(uint8_t p1, const uint8_t *data, size_t len)
{
    urdos_sd_call c;
    urdos_command cmd;
    urdos_response resp;
    urdos_sw sw;

    memset(&c, 0, sizeof(c));
    c.transport = URDOS_SD_BY_SCP80;
    c.domain = MNO;
    c.key_domain = MNO;
    c.key_version = 0x02u;
    c.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    c.response_room = URDOS_RESPONSE_MAX;
    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = 0xE6u;
    cmd.p1 = p1;
    cmd.has_p3 = true;
    cmd.p3 = (uint8_t)len;
    cmd.data = data;
    cmd.data_len = (uint16_t)len;
    resp.buf = answer;
    resp.len = 0u;
    test_work_begins();
    sw = urdos_sd_install(&card, &c, &cmd, &resp);
    test_work_ends();
    return sw;
}

/* Table 11-42: the load file's AID, no domain, no hash, no parameters, no token. */
static unsigned for_load(void)
{
    uint8_t d[32];
    size_t at = 0u;

    d[at++] = (uint8_t)sizeof(LOAD_FILE);
    memcpy(&d[at], LOAD_FILE, sizeof(LOAD_FILE));
    at += sizeof(LOAD_FILE);
    d[at++] = 0u;
    d[at++] = 0u;
    d[at++] = 0u;
    d[at++] = 0u;
    return install(0x02u, d, at);
}

/* Table 11-43: load file, module, applet, no privileges, 'C9 00', no token. */
static unsigned for_install(void)
{
    uint8_t d[64];
    size_t at = 0u;

    d[at++] = (uint8_t)sizeof(LOAD_FILE);
    memcpy(&d[at], LOAD_FILE, sizeof(LOAD_FILE));
    at += sizeof(LOAD_FILE);
    d[at++] = (uint8_t)sizeof(MODULE);
    memcpy(&d[at], MODULE, sizeof(MODULE));
    at += sizeof(MODULE);
    d[at++] = (uint8_t)sizeof(APPLET);
    memcpy(&d[at], APPLET, sizeof(APPLET));
    at += sizeof(APPLET);
    d[at++] = 1u;
    d[at++] = 0x00u;
    d[at++] = 2u;
    d[at++] = 0xC9u;
    d[at++] = 0x00u;
    d[at++] = 0u;
    return install(0x04u, d, at);
}

static void installs(void)
{
    fresh_on(TEST_ON_SLICE_SECTOR, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD);
    CHECK(test_card_platform() != NULL);
    CHECK_EQ_U(urdos_applet_rt_built() ? 1u : 0u, URDOS_APPLET_RUNTIME ? 1u : 0u);
#if URDOS_APPLET_RUNTIME
    /* No runtime given to the card: no load file is taken ('69 85', D4), and no load file of that AID is there ('6A 88'). */
    urdos_card_set_applet_rt(&card, NULL);
    CHECK_EQ_U(for_load(), 0x6985u);
    CHECK_EQ_U(for_install(), 0x6A88u);
    /* A place with a fault latch and no runtime runs no applet: the same refusal. */
    urdos_card_set_applet_rt(&card, urdos_applet_rt_for_test(2u, false, 0u, NULL, NULL, false));
    CHECK(card.applet_rt != NULL && !urdos_applet_rt_runs(card.applet_rt));
    CHECK_EQ_U(for_load(), 0x6985u);
    /* A runtime given: the load begins. */
    urdos_card_set_applet_rt(&card, urdos_applet_rt_for_test(1u, true, URDOS_APPLET_RT_UNITS, NULL, NULL, false));
    CHECK(urdos_applet_rt_runs(card.applet_rt));
    CHECK_EQ_U(for_load(), 0x9000u);
    CHECK(card.load.active);
    urdos_sd_load_clear(&card);
    CHECK_EQ_U(for_install(), 0x6A88u);
    urdos_card_set_applet_rt(&card, NULL);
    printf("applet rt: with the runtime, INSTALL [for load] '6985' without a place and '9000' with one; [for install] '6A88'\n");
#else
    /*
     * The stub gives no place: no load file is taken ('69 85', GPCS v2.4 Table 11-10), and the registry holds none of that
     * AID ('6A 88', CIC v2.1 clause 5.8.4.1), the answers of a card with the runtime and no place.
     */
    CHECK(urdos_applet_rt_for_test(1u, true, URDOS_APPLET_RT_UNITS, NULL, NULL, false) == NULL);
    CHECK(urdos_applet_rt_port(false) == NULL);
    CHECK_EQ_U(for_load(), 0x6985u);
    CHECK(!card.load.active);
    CHECK_EQ_U(for_install(), 0x6A88u);
    printf("applet rt: without the runtime, INSTALL [for load] '6985' and [for install] of an applet '6A88'\n");
#endif
}

/* What the stub holds and answers (the runtime's own answers are its tests'). */
static void stub_answers(void)
{
#if !URDOS_APPLET_RUNTIME
    urdos_load_file_record entry;
    urdos_applet_record applet;
    urdos_applet_install_request request;
    char why[64];
    uint16_t importers = 1u;
    bool applet_aid = true;

    memset(&request, 0, sizeof(request));
    CHECK_EQ_U(urdos_applet_rt_install(&card, &request), URDOS_APPLET_INSTALL_UNSUPPORTED);
    CHECK(!urdos_applet_rt_applet_at(&card, MNO, 0u, &applet));
    CHECK(!urdos_applet_rt_load_file_at(NULL, 0u, &entry));
    CHECK_EQ_U((unsigned)urdos_applet_rt_load_file_count(NULL), 0u);
    CHECK(!urdos_applet_rt_load_file_importers(&card, NULL, 0u, &importers) && importers == 0u);
    CHECK_EQ_U(urdos_applet_rt_image_add(NULL, LOAD_FILE, sizeof(LOAD_FILE), NULL, 0u, &entry, why, sizeof(why)), URDOS_LOAD_FILE_ERR_LINK);
    CHECK(strcmp(why, "this build has no applet runtime") == 0);
    CHECK(!urdos_applet_rt_routes(&card, LOAD_FILE, sizeof(LOAD_FILE), false));
    CHECK(urdos_applet_rt_area(&card, MNO, URDOS_AREA_PACKAGE) == NULL);
    CHECK(!urdos_applet_rt_fault(&card, URDOS_FAULT_STORE_TAG));
    CHECK(!urdos_applet_rt_runs(NULL) && !urdos_applet_rt_locked(NULL));
    CHECK_EQ_U(urdos_applet_rt_select(&card, NULL, NULL, &applet_aid), 0x9000u);
    CHECK(!applet_aid);
    printf("applet rt: the stub holds no applet and no load file, routes nothing, gives no place\n");
#endif
}

/*
 * The item of the fault count (urdos/platform.h FAULTS: a version octet, 1, the count big-endian, the last source):
 * at its most, of another version, and one octet short.
 */
static const uint8_t FAULTS_FULL[] = { 0x01u, 0xFFu, 0xFFu, 0x42u };
static const uint8_t FAULTS_OTHER_VERSION[] = { 0x02u, 0x00u, 0x05u, 0x42u };
static const uint8_t FAULTS_SHORT[] = { 0x01u, 0x00u, 0x05u };

/* The item written as given, in a transaction of its own. */
static void put_faults(urdos_platform *p, const uint8_t *item, size_t len)
{
    CHECK(urdos_tx_begin(&p->tx));
    CHECK_EQ_U(urdos_platform_put(p, URDOS_PLATFORM_FAULTS, item, len), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&p->tx));
}

/* The card's fault count, as both builds keep it in the platform's two items. */
static void fault_count(void)
{
    urdos_platform *p;
    uint16_t count = 0u;
    uint8_t source = 0u;
    uint8_t limit[2] = { 0x00u, 0x03u };

    fresh_on(TEST_ON_SLICE_SECTOR, 0u);
    p = test_card_platform();
    CHECK(p != NULL);
    if (p == NULL) {
        return;
    }
    CHECK(!urdos_applet_rt_fault_count(p, &count, &source));
    CHECK_EQ_U(urdos_applet_rt_fault_limit(p), URDOS_FAULT_LIMIT_DEFAULT);
    CHECK(urdos_applet_rt_fault_record(p, &p->tx, 0x42u));
    CHECK(urdos_applet_rt_fault_count(p, &count, &source));
    CHECK_EQ_U(count, 1u);
    CHECK_EQ_U(source, 0x42u);
    CHECK(urdos_applet_rt_fault_record(p, &p->tx, 0x23u));
    CHECK(urdos_applet_rt_fault_count(p, &count, &source));
    CHECK_EQ_U(count, 2u);
    CHECK_EQ_U(source, 0x23u);
    CHECK(urdos_tx_begin(&p->tx));
    CHECK_EQ_U(urdos_platform_put(p, URDOS_PLATFORM_FAULT_LIMIT, limit, sizeof(limit)), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&p->tx));
    CHECK_EQ_U(urdos_applet_rt_fault_limit(p), 3u);
    CHECK(!urdos_applet_rt_fault_record(NULL, &p->tx, 0x42u));
    CHECK(urdos_applet_rt_fault_count(p, &count, NULL) && count == 2u);
    /* The count stops at 0xFFFF: a fault recorded there keeps it, with its own source (the item's version octet is 1). */
    put_faults(p, FAULTS_FULL, sizeof(FAULTS_FULL));
    CHECK(urdos_applet_rt_fault_count(p, &count, &source) && count == 0xFFFFu && source == 0x42u);
    CHECK(urdos_applet_rt_fault_record(p, &p->tx, 0x23u));
    CHECK(urdos_applet_rt_fault_count(p, &count, &source));
    CHECK_EQ_U(count, 0xFFFFu);
    CHECK_EQ_U(source, 0x23u);
    /* An item that does not read (another version, or short) holds no count, and the next fault is counted from zero. */
    put_faults(p, FAULTS_OTHER_VERSION, sizeof(FAULTS_OTHER_VERSION));
    CHECK(!urdos_applet_rt_fault_count(p, &count, &source));
    CHECK(urdos_applet_rt_fault_record(p, &p->tx, 0x11u));
    CHECK(urdos_applet_rt_fault_count(p, &count, &source));
    CHECK_EQ_U(count, 1u);
    CHECK_EQ_U(source, 0x11u);
    put_faults(p, FAULTS_SHORT, sizeof(FAULTS_SHORT));
    CHECK(!urdos_applet_rt_fault_count(p, &count, &source));
    CHECK(urdos_applet_rt_fault_record(p, &p->tx, 0x14u));
    CHECK(urdos_applet_rt_fault_count(p, &count, &source));
    CHECK_EQ_U(count, 1u);
    CHECK_EQ_U(source, 0x14u);
    printf("applet rt: the fault count, its source and its limit in the platform's items; saturated, and past an item that does not read\n");
    fresh();
}

void test_applet_rt(void)
{
    installs();
    stub_answers();
    fault_count();
    fresh();
}
