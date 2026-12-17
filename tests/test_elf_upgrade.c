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
 * UrdOS tests: GP Amendment H v1.1. Tables 3-1, 3-2 and 4-1 to 4-10 transcribed a second time from the amendment's
 * pages 21 to 29 and held to urdos/elf_upgrade.h row by row; P1 over all 256 values; the record through the store;
 * MANAGE ELF UPGRADE's refusals each reaching its own check; a session on a test load file with an applet instance
 * (FX_OBJECTS of tests/rt_fixture.h, as tests/test_sd_install.c loads it) through the Saving, Loading and Restore
 * Phases, the Recovery Procedure, [abort] in each phase, option b3 at the last LOAD and option b8 at power-up; and
 * the power cut at each flash operation of [start] and of the Restore Phase on two geometries.
 */
#include <stdio.h>
#include <string.h>

#include "ara_card.h"
#include "check.h"
#include "elf_upgrade_internal.h"
#include "sd_chain.h"
#include "sd_load.h"
#include "support.h"
#include "urdos/area.h"
#include "urdos/crypto.h"
#include "urdos/domain.h"
#include "urdos/elf_upgrade.h"
#include "urdos/platform.h"
#include "urdos/sd.h"
#include "urdos/tx.h"

/* The ELF Upgrade test applet, its old (1.0) and new (1.1) version, are the runtime's test load files FX_UPG_* (tests/rt_fixture.h). */
#include "rt_fixture.h"

#define UNITS 256u
#define PKG_UNITS 64u
#define HEAP_UNITS 16u
#define ISDA URDOS_AREA_ISDA
#define MNO 0u
#define SSD_AM 4u
#define SSD_DM 5u
#define SSD_PLAIN 6u
#define PKG_OBJECTS FX_OBJECTS
#define PKG_FWLIB FX_LIB
#define PKG_FWSERVER FX_SERVER

static uint8_t answer[URDOS_RESPONSE_MAX];
static uint16_t answer_len;
static const uint8_t SSD_AID[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x00u, 0x00u, 0x04u };
static const uint8_t SSD_DM_AID[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x00u, 0x00u, 0x05u };
static const uint8_t SSD_PLAIN_AID[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x00u, 0x00u, 0x06u };
static const uint8_t ISD_A[] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x49u, 0x53u, 0x44u, 0x41u };
static const uint8_t UNKNOWN_ELF[] = { 0xF0u, 0x45u, 0x4Cu, 0x46u, 0x00u, 0x01u };

/* ---- the card, as tests/test_sd_install.c makes it ---- */

static void place_give(void)
{
    fx_runtime_give(fx_api_stub);
}

/*
 * A card without the ISD-A's domain on the platform, for the sessions of two instances: the platform's file
 * system of the tests (tests/support.c CARD_SHAPE, 16 units) then has room for a record of two saved instances.
 */
static bool card_without_isda;

static void card_with(test_backing backing, bool domains)
{
    struct urdos_platform *p;
    urdos_sd sd;

    fresh_on(backing, domains ? (TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD | TEST_IMAGE_SECOND_PROFILE)
                              : (TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS));
    p = test_card_platform();
    CHECK(p != NULL);
    if (p == NULL) {
        return;
    }
    test_work_begins();
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = sizeof(ISD_A);
    memcpy(sd.aid, ISD_A, sizeof(ISD_A));
    sd.privileges[0] = 0x80u;
    sd.privileges[1] = 0xC0u;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    if (!card_without_isda) {
        CHECK_EQ_U(urdos_sd_create(&p->fs, URDOS_ISD_A_INDEX, &sd), URDOS_FS_OK);
    }
    /* The profile's heap; no areas of the ISD-A's, so that the small store of the tests has room to load a version again. */
    CHECK(urdos_platform_area_create(p, 0u, URDOS_AREA_HEAP, HEAP_UNITS) == URDOS_PLATFORM_OK);
    /*
     * A supplementary domain with Authorized Management, and one with Delegated Management (GPCS v2.4 Table 11-7). Not on
     * the cards of a session: their OTA counters take pages the store of the tests needs to load the applet's package again.
     */
    if (!domains) {
        test_work_ends();
        place_give();
        return;
    }
    sd.aid_len = sizeof(SSD_AID);
    memcpy(sd.aid, SSD_AID, sizeof(SSD_AID));
    sd.associated = SSD_AM;
    CHECK_EQ_U(urdos_sd_create(card.fs, SSD_AM, &sd), URDOS_FS_OK);
    sd.aid_len = sizeof(SSD_DM_AID);
    memcpy(sd.aid, SSD_DM_AID, sizeof(SSD_DM_AID));
    sd.privileges[0] = 0xA0u;
    sd.privileges[1] = 0x00u;
    sd.associated = SSD_DM;
    CHECK_EQ_U(urdos_sd_create(card.fs, SSD_DM, &sd), URDOS_FS_OK);
    test_work_ends();
    place_give();
}

static urdos_sd_call call_of(urdos_sd_transport transport, uint8_t domain)
{
    urdos_sd_call c;

    memset(&c, 0, sizeof(c));
    c.transport = transport;
    c.domain = domain;
    c.key_domain = domain;
    c.key_version = (transport == URDOS_SD_BY_SCP80) ? 0x02u : 0x30u;
    c.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    c.response_room = URDOS_RESPONSE_MAX;
    return c;
}

/* Whether the last command's transaction was kept. */
static bool last_kept;

static unsigned command_cla(urdos_sd_handler *handler, const urdos_sd_call *call, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data,
                            size_t len)
{
    urdos_command cmd;
    urdos_response resp;
    urdos_sw sw;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = cla;
    cmd.ins = ins;
    cmd.p1 = p1;
    cmd.p2 = p2;
    cmd.has_p3 = true;
    cmd.p3 = (uint8_t)len;
    cmd.data = data;
    cmd.data_len = (uint16_t)len;
    resp.buf = answer;
    resp.len = 0u;
    test_work_begins();
    sw = handler(&card, call, &cmd, &resp);
    /*
     * As core/src/card.c: a command whose transaction the handler doomed (a refusal after it wrote) is not kept, and the
     * load it went on with ends. Whatever answered '9000' has to be kept.
     */
    last_kept = urdos_tx_commit(urdos_card_tx(&card));
    if (!last_kept) {
        urdos_sd_load_clear(&card);
    }
    CHECK(last_kept || sw != 0x9000u);
    answer_len = resp.len;
    return sw;
}

static unsigned command(urdos_sd_handler *handler, const urdos_sd_call *call, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    return command_cla(handler, call, 0x80u, ins, p1, p2, data, len);
}

/* MANAGE ELF UPGRADE from the MNO-SD in an authenticated SCP03 session. */
static unsigned elf(uint8_t p1, const uint8_t *data, size_t len)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP03, MNO);

    return command(urdos_sd_manage_elf_upgrade, &mno, 0xEAu, p1, 0x00u, data, len);
}

/* The same with the command's transaction as core/src/card.c keeps it, for the power cuts: *kept when it committed. */
static unsigned elf_kept(uint8_t p1, const uint8_t *data, size_t len, bool *kept)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP03, MNO);
    urdos_command cmd;
    urdos_response resp;
    urdos_sw sw = 0u;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = 0xEAu;
    cmd.p1 = p1;
    cmd.data = data;
    cmd.data_len = (uint16_t)len;
    resp.buf = answer;
    resp.len = 0u;
    *kept = false;
    if (urdos_tx_begin(urdos_card_tx(&card))) {
        sw = urdos_sd_manage_elf_upgrade(&card, &mno, &cmd, &resp);
        *kept = urdos_tx_commit(urdos_card_tx(&card));
    }
    answer_len = resp.len;
    return sw;
}

static size_t put_lv(uint8_t *d, size_t at, const uint8_t *v, size_t n)
{
    d[at++] = (uint8_t)n;
    if (n != 0u) {
        memcpy(&d[at], v, n);
    }
    return at + n;
}

/* ---- loads ---- */

static uint8_t package_aid(fx_id package, uint8_t *aid)
{
    return fx_aid(fx_octets(package), fx_size(package), aid);
}

static uint8_t load_file[8192];
static uint8_t patched[8192];

/* INSTALL [for load] and the LOADs of a load file's octets (the CAP file's components) by the domain of `call`. */
/* Where the last LOAD of load_prefix() starts in load_file, its length and its block number. */
static size_t last_at;
static size_t last_n;
static uint8_t last_number;

/* INSTALL [for load] and every LOAD of the load file but the last, which last_at, last_n and last_number describe. */
static unsigned load_prefix(const urdos_sd_call *call, const uint8_t *octets, size_t size)
{
    uint8_t data[64];
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t aid_len = fx_aid(octets, size, aid);
    size_t total = 0u;
    size_t at = 0u;
    uint8_t number = 0u;
    unsigned sw;

    data[0] = aid_len;
    memcpy(&data[1], aid, aid_len);
    memset(&data[1u + aid_len], 0, 4u);
    sw = command(urdos_sd_install, call, 0xE6u, 0x02u, 0x00u, data, 1u + aid_len + 4u);
    if (sw != 0x9000u || size + 4u > sizeof(load_file)) {
        return sw;
    }
    load_file[total++] = 0xC4u;
    if (size < 0x80u) {
        load_file[total++] = (uint8_t)size;
    } else if (size < 0x100u) {
        load_file[total++] = 0x81u;
        load_file[total++] = (uint8_t)size;
    } else {
        load_file[total++] = 0x82u;
        load_file[total++] = (uint8_t)(size >> 8);
        load_file[total++] = (uint8_t)size;
    }
    memcpy(&load_file[total], octets, size);
    total += size;
    while (total - at > 240u && sw == 0x9000u) {
        sw = command(urdos_sd_load, call, 0xE8u, 0x00u, number++, &load_file[at], 240u);
        at += 240u;
    }
    last_at = at;
    last_n = total - at;
    last_number = number;
    return sw;
}

static unsigned load_octets(const urdos_sd_call *call, const uint8_t *octets, size_t size)
{
    unsigned sw = load_prefix(call, octets, size);

    if (sw != 0x9000u) {
        return sw;
    }
    return command(urdos_sd_load, call, 0xE8u, 0x80u, last_number, &load_file[last_at], last_n);
}

/* The last LOAD of load_prefix() with its transaction as core/src/card.c keeps it: *kept when it committed. */
static unsigned load_last_kept(const urdos_sd_call *call, bool *kept)
{
    urdos_command cmd;
    urdos_response resp;
    urdos_sw sw = 0u;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = 0xE8u;
    cmd.p1 = 0x80u;
    cmd.p2 = last_number;
    cmd.has_p3 = true;
    cmd.p3 = (uint8_t)last_n;
    cmd.data = &load_file[last_at];
    cmd.data_len = (uint16_t)last_n;
    resp.buf = answer;
    resp.len = 0u;
    *kept = false;
    if (urdos_tx_begin(urdos_card_tx(&card))) {
        sw = urdos_sd_load(&card, call, &cmd, &resp);
        *kept = urdos_tx_commit(urdos_card_tx(&card));
    }
    if (!*kept) {
        urdos_sd_load_clear(&card);
    }
    answer_len = resp.len;
    return sw;
}

static unsigned load_package(const urdos_sd_call *call, fx_id package)
{
    return load_octets(call, fx_octets(package), fx_size(package));
}

/* The test load file with its own minor version raised by `up` (tests/rt_fixture.h fx_version_up). */
static unsigned load_version(const urdos_sd_call *call, fx_id package, uint8_t up)
{
    size_t size = fx_size(package);

    if (!fx_version_up(fx_octets(package), size, up, patched, sizeof(patched))) {
        return 0u;
    }
    return load_octets(call, patched, size);
}

static urdos_area *package_area(uint16_t owner)
{
    return urdos_applet_rt_area(&card, owner, URDOS_AREA_PACKAGE);
}

static bool entry_of(fx_id package, urdos_load_file_record *e)
{
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t aid_len = package_aid(package, aid);
    urdos_area *a = package_area(0u);
    uint8_t i;

    for (i = 0u; a != NULL && i < URDOS_LOAD_FILES_MAX; i++) {
        if (urdos_applet_rt_load_file_at(a, i, e) && e->aid_len == aid_len && memcmp(e->aid, aid, aid_len) == 0) {
            return true;
        }
    }
    return false;
}

/* The applet package's first module, and the instance of it named after the module (AID1 of TS 103 481's cases). */
static uint8_t elf_aid[URDOS_APPLET_AID_MAX];
static uint8_t elf_aid_len;
static uint8_t module_aid[URDOS_APPLET_AID_MAX];
static uint8_t module_aid_len;

static bool applet_loaded(void)
{
    urdos_load_file_record e;
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO);

    if (!entry_of(PKG_OBJECTS, &e) && load_package(&mno, PKG_OBJECTS) != 0x9000u) {
        return false;
    }
    if (!entry_of(PKG_OBJECTS, &e) || e.modules == 0u || !urdos_applet_rt_load_file_module(package_area(0u), &e, 0u, module_aid, &module_aid_len)) {
        return false;
    }
    memcpy(elf_aid, e.aid, e.aid_len);
    elf_aid_len = e.aid_len;
    return true;
}

/* INSTALL [for install and make selectable] of the module with privileges `priv` and the 'C9' parameters (none). */
static unsigned install_instance_by(uint8_t domain);
static unsigned install_instance(void)
{
    return install_instance_by(MNO);
}

/* The same by `domain` (one with Authorized Management whose ELF it is). */
static unsigned install_instance_by(uint8_t domain)
{
    /* A supplementary domain over SCP03, so that no OTA counter of its takes a page of the store of the tests. */
    urdos_sd_call mno = call_of(domain == MNO ? URDOS_SD_BY_SCP80 : URDOS_SD_BY_SCP03, domain);
    uint8_t d[96];
    size_t at = 0u;
    const uint8_t priv = 0x00u;
    const uint8_t params[2] = { 0xC9u, 0x00u };

    at = put_lv(d, at, elf_aid, elf_aid_len);
    at = put_lv(d, at, module_aid, module_aid_len);
    at = put_lv(d, at, module_aid, module_aid_len);
    at = put_lv(d, at, &priv, 1u);
    at = put_lv(d, at, params, sizeof(params));
    d[at++] = 0x00u;
    return command(urdos_sd_install, &mno, 0xE6u, 0x0Cu, 0x00u, d, at);
}

static bool instance_entry(urdos_applet_record *e)
{
    uint8_t i;

    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
        if (urdos_applet_rt_applet_at(&card, 0u, i, e) && e->aid_len == module_aid_len && memcmp(e->aid, module_aid, module_aid_len) == 0) {
            return true;
        }
    }
    return false;
}

/* ---- the data fields ---- */

/* An 'A1' with the old ELF's AID, a new one (NULL: none), the options (-1: none) and the minimum version (-1: none). */
static size_t request(uint8_t *d, const uint8_t *old_aid, size_t old_len, const uint8_t *new_aid, size_t new_len, int options, int min)
{
    size_t at = 2u;

    d[0] = 0xA1u;
    d[at++] = 0x4Fu;
    at = put_lv(d, at, old_aid, old_len);
    if (new_aid != NULL) {
        d[at++] = 0x4Fu;
        at = put_lv(d, at, new_aid, new_len);
    }
    if (options >= 0) {
        d[at++] = 0x80u;
        d[at++] = 0x01u;
        d[at++] = (uint8_t)options;
    }
    if (min >= 0) {
        d[at++] = 0x81u;
        d[at++] = 0x02u;
        d[at++] = (uint8_t)(min >> 8);
        d[at++] = (uint8_t)min;
    }
    d[1] = (uint8_t)(at - 2u);
    return at;
}

/* The status of the session as the store has it. */
static uint8_t status_now(void)
{
    static urdos_elf_record rec;

    if (!urdos_elf_record_read(&card, &rec)) {
        return 0xFFu;
    }
    return rec.status;
}

/* The response of a command that reports the status alone (Table 4-6 around Table 4-7): '00', '05', 'A1 03 90 01' status. */
static bool status_only(uint8_t status)
{
    const uint8_t expected[7] = { 0x00u, 0x05u, 0xA1u, 0x03u, 0x90u, 0x01u, status };

    return answer_len == sizeof(expected) && memcmp(answer, expected, sizeof(expected)) == 0;
}

/* The status first in the information of a response that may carry more (the old ELFs and the options, Table 4-7). */
static bool status_is(uint8_t status)
{
    return answer_len >= 7u && answer[0] == 0x00u && answer[2] == 0xA1u && answer[4] == 0x90u && answer[5] == 0x01u && answer[6] == status &&
           (size_t)answer[1] + 2u == answer_len;
}

/* ---- Tables 3-2 and 4-1 to 4-10, transcribed again from pages 21 to 29 ---- */

static void test_elf_tables(void)
{
    /* Table 4-1 (page 22): code, its values. */
    static const struct {
        const char *code;
        uint8_t low;
        uint8_t high;
    } T41[] = { { "CLA", 0x80u, 0x8Fu }, { "CLA", 0xC0u, 0xCFu }, { "CLA", 0xE0u, 0xEFu }, { "INS", 0xEAu, 0xEAu }, { "P1", 0x00u, 0xFFu },
                { "P2", 0x00u, 0xFFu },  { "LC", 0x00u, 0xFFu },  { "DATA", 0x00u, 0xFFu }, { "LE", 0x00u, 0x00u } };
    static const struct {
        const char *code;
        uint8_t low;
        uint8_t high;
    } C41[] = {
#define X(code, low, high, meaning) { #code, low, high },
        URDOS_ELF_COMMAND_TABLE(X)
#undef X
    };
    /* Table 4-2 (page 23): the bits b8 to b1 as printed, '-' for "any". */
    static const char *const T42[] = { "0-------", "1-------", "---00001", "---10001", "----0010", "----0011", "----0100", "----1000", "-xx-----" };
    static const struct {
        uint8_t mask;
        uint8_t value;
    } C42[] = {
#define X(name, mask, value, meaning) { mask, value },
        URDOS_ELF_P1_TABLE(X)
#undef X
    };
    /* Table 4-3 (page 24): tag, parent, length range, presence. */
    static const struct {
        uint16_t tag;
        uint8_t parent;
        uint8_t least;
        uint8_t most;
        const char *presence;
    } T43[] = { { 0xA1u, 0x00u, 0u, 0u, "Conditional" }, { 0x4Fu, 0xA1u, 5u, 16u, "Mandatory" },   { 0x4Fu, 0xA1u, 5u, 16u, "Optional" },
                { 0x80u, 0xA1u, 1u, 1u, "Optional" },    { 0x81u, 0xA1u, 2u, 2u, "Optional" },     { 0xC7u, 0xA1u, 2u, 4u, "Optional" },
                { 0xC8u, 0xA1u, 2u, 4u, "Optional" },    { 0x82u, 0x00u, 32u, 32u, "Conditional" }, { 0xB6u, 0x00u, 0u, 0u, "Conditional" },
                { 0x42u, 0xB6u, 1u, 0u, "Optional" },    { 0x45u, 0xB6u, 1u, 0u, "Optional" },     { 0x5F20u, 0xB6u, 1u, 0u, "Optional" },
                { 0x93u, 0xB6u, 1u, 0u, "Conditional" }, { 0x9Eu, 0x00u, 1u, 0u, "Conditional" } };
    static const struct {
        uint16_t tag;
        uint8_t parent;
        uint8_t least;
        uint8_t most;
        const char *presence;
    } C43[] = {
#define X(name, tag, parent, least, most, presence) { tag, parent, least, most, presence },
        URDOS_ELF_DATA_TABLE(X)
#undef X
    };
    /* Table 4-4 (page 25). */
    static const char *const T44[] = { "-------0", "------x-", "-----1--", "1-------", "-xxxx---" };
    static const struct {
        uint8_t bits;
        uint8_t value;
    } C44[] = {
#define X(name, bits, value, meaning) { bits, value },
        URDOS_ELF_OPTIONS_TABLE(X)
#undef X
    };
    /* Table 4-5 (page 26): the lengths, 0 for "Var.". */
    static const uint8_t T45[] = { 1u, 1u, 1u, 0u, 0u, 0u };
    static const uint8_t C45[] = {
#define X(name, length, meaning) length,
        URDOS_ELF_TOKEN_TABLE(X)
#undef X
    };
    /* Table 4-6 (page 27). */
    static const struct {
        uint8_t least;
        uint8_t most;
        const char *presence;
    } T46[] = { { 1u, 2u, "Mandatory" }, { 0u, 0u, "Conditional" }, { 1u, 3u, "Mandatory" }, { 0u, 0u, "Mandatory" } };
    static const struct {
        uint8_t least;
        uint8_t most;
        const char *presence;
    } C46[] = {
#define X(name, least, most, presence) { least, most, presence },
        URDOS_ELF_RESPONSE_TABLE(X)
#undef X
    };
    /* Table 4-7 (page 27). */
    static const struct {
        uint8_t tag;
        uint8_t parent;
        const char *presence;
    } T47[] = { { 0xA1u, 0x00u, "Mandatory" }, { 0x90u, 0xA1u, "Mandatory" },   { 0x4Fu, 0xA1u, "Conditional" },
                { 0x4Fu, 0xA1u, "Conditional" }, { 0x80u, 0xA1u, "Conditional" }, { 0xA1u, 0x00u, "Conditional" } };
    static const struct {
        uint8_t tag;
        uint8_t parent;
        const char *presence;
    } C47[] = {
#define X(name, tag, parent, least, most, presence) { tag, parent, presence },
        URDOS_ELF_INFO_TABLE(X)
#undef X
    };
    /* Table 4-8 (page 28): the codings as printed, b8 first. */
    static const char *const T48[] = { "00000000", "00000001", "00000010", "00000011", "00000100", "00010000",
                                       "00100000", "00110000", "01000000", "01010000", "01100000" };
    static const uint8_t C48[] = {
#define X(name, value) value,
        URDOS_ELF_STATUS_TABLE(X)
#undef X
    };
    /* Table 4-9 (page 28). */
    static const uint8_t T49[][2] = { { 1u, 0u }, { 1u, 1u }, { 32u, 32u } };
    static const uint8_t C49[][2] = {
#define X(name, least, most, meaning) { least, most },
        URDOS_ELF_RECEIPT_TABLE(X)
#undef X
    };
    /* Table 4-10 (page 29). */
    static const uint16_t T410[] = { 0x6400u, 0x6401u, 0x6402u, 0x6403u, 0x6410u, 0x6900u, 0x6200u, 0x6201u, 0x6202u, 0x6203u };
    static const uint16_t C410[] = {
#define X(name, word, meaning) word,
        URDOS_ELF_ERROR_TABLE(X)
#undef X
    };
    /* Table 3-2 (page 21). */
    static const char *const T32[] = { "-------0", "-------1", "xxxxxxx-" };
    static const struct {
        uint8_t bits;
        uint8_t value;
    } C32[] = {
#define X(name, bits, value, meaning) { bits, value },
        URDOS_ELF_CAPABILITY_TABLE(X)
#undef X
    };
    unsigned i;

    CHECK_EQ_U(sizeof(T41) / sizeof(T41[0]), sizeof(C41) / sizeof(C41[0]));
    for (i = 0u; i < sizeof(T41) / sizeof(T41[0]) && i < sizeof(C41) / sizeof(C41[0]); i++) {
        CHECK(strcmp(T41[i].code, C41[i].code) == 0 && T41[i].low == C41[i].low && T41[i].high == C41[i].high);
    }
    /* Table 4-2: a '0' or '1' is in the mask with its value, an 'x' (RFU) is in the mask with 1, a '-' is not in the mask. */
    CHECK_EQ_U(sizeof(T42) / sizeof(T42[0]), (unsigned)URDOS_ELF_P1_COUNT);
    for (i = 0u; i < sizeof(T42) / sizeof(T42[0]) && i < (unsigned)URDOS_ELF_P1_COUNT; i++) {
        uint8_t mask = 0u;
        uint8_t value = 0u;
        unsigned b;

        for (b = 0u; b < 8u; b++) {
            char c = T42[i][b];
            uint8_t bit = (uint8_t)(0x80u >> b);

            if (c != '-') {
                mask = (uint8_t)(mask | bit);
            }
            if (c == '1' || c == 'x') {
                value = (uint8_t)(value | bit);
            }
        }
        CHECK_EQ_U(C42[i].mask, mask);
        CHECK_EQ_U(C42[i].value, value);
    }
    CHECK_EQ_U(sizeof(T43) / sizeof(T43[0]), sizeof(C43) / sizeof(C43[0]));
    for (i = 0u; i < sizeof(T43) / sizeof(T43[0]) && i < sizeof(C43) / sizeof(C43[0]); i++) {
        CHECK(T43[i].tag == C43[i].tag && T43[i].parent == C43[i].parent && T43[i].least == C43[i].least && T43[i].most == C43[i].most &&
              strcmp(T43[i].presence, C43[i].presence) == 0);
    }
    CHECK_EQ_U(sizeof(T44) / sizeof(T44[0]), sizeof(C44) / sizeof(C44[0]));
    for (i = 0u; i < sizeof(T44) / sizeof(T44[0]) && i < sizeof(C44) / sizeof(C44[0]); i++) {
        uint8_t bits = 0u;
        uint8_t value = 0u;
        unsigned b;

        for (b = 0u; b < 8u; b++) {
            char c = T44[i][b];
            uint8_t bit = (uint8_t)(0x80u >> b);

            if (c != '-') {
                bits = (uint8_t)(bits | bit);
            }
            if (c == '1' || c == 'x') {
                value = (uint8_t)(value | bit);
            }
        }
        CHECK_EQ_U(C44[i].bits, bits);
        CHECK_EQ_U(C44[i].value, value);
    }
    CHECK_EQ_U(sizeof(T45), sizeof(C45));
    CHECK(memcmp(T45, C45, sizeof(T45)) == 0);
    CHECK_EQ_U(sizeof(T46) / sizeof(T46[0]), sizeof(C46) / sizeof(C46[0]));
    for (i = 0u; i < sizeof(T46) / sizeof(T46[0]) && i < sizeof(C46) / sizeof(C46[0]); i++) {
        CHECK(T46[i].least == C46[i].least && T46[i].most == C46[i].most && strcmp(T46[i].presence, C46[i].presence) == 0);
    }
    CHECK_EQ_U(sizeof(T47) / sizeof(T47[0]), sizeof(C47) / sizeof(C47[0]));
    for (i = 0u; i < sizeof(T47) / sizeof(T47[0]) && i < sizeof(C47) / sizeof(C47[0]); i++) {
        CHECK(T47[i].tag == C47[i].tag && T47[i].parent == C47[i].parent && strcmp(T47[i].presence, C47[i].presence) == 0);
    }
    CHECK_EQ_U(sizeof(T48) / sizeof(T48[0]), sizeof(C48));
    for (i = 0u; i < sizeof(T48) / sizeof(T48[0]) && i < sizeof(C48); i++) {
        uint8_t v = 0u;
        unsigned b;

        for (b = 0u; b < 8u; b++) {
            v = (uint8_t)(((unsigned)v << 1) | (T48[i][b] == '1' ? 1u : 0u));
        }
        CHECK_EQ_U(C48[i], v);
        /* "x x x x 0 0 0 0": the six INTERRUPTED sub-states and nothing else of the table. */
        CHECK_EQ_U(urdos_elf_interrupted(v), (v & 0x0Fu) == 0u && v != 0u);
        /* b4 is RFU: no status has it. */
        CHECK_EQ_U(v & URDOS_ELF_STATUS_RFU, 0u);
    }
    CHECK_EQ_U(sizeof(T49) / sizeof(T49[0]), sizeof(C49) / sizeof(C49[0]));
    CHECK(memcmp(T49, C49, sizeof(T49)) == 0);
    CHECK_EQ_U(sizeof(T410) / sizeof(T410[0]), sizeof(C410) / sizeof(C410[0]));
    CHECK(memcmp(T410, C410, sizeof(T410)) == 0);
    CHECK_EQ_U(sizeof(T32) / sizeof(T32[0]), sizeof(C32) / sizeof(C32[0]));
    for (i = 0u; i < sizeof(T32) / sizeof(T32[0]) && i < sizeof(C32) / sizeof(C32[0]); i++) {
        uint8_t bits = 0u;
        uint8_t value = 0u;
        unsigned b;

        for (b = 0u; b < 8u; b++) {
            char c = T32[i][b];
            uint8_t bit = (uint8_t)(0x80u >> b);

            if (c != '-') {
                bits = (uint8_t)(bits | bit);
            }
            if (c == '1') {
                value = (uint8_t)(value | bit);
            }
        }
        CHECK_EQ_U(C32[i].bits, bits);
        CHECK_EQ_U(C32[i].value, value);
    }
    /* Table 3-1: '89', the version '01' of this document; the options a row of Table 3-2 with no RFU bit. */
    CHECK_EQ_U(URDOS_ELF_CAPABILITY_TAG, 0x89u);
    CHECK_EQ_U(URDOS_ELF_CAPABILITY_VERSION, 0x01u);
    CHECK_EQ_U(URDOS_ELF_CAPABILITY_OPTIONS & 0xFEu, 0u);
}

/* Table 4-2 over every P1: the role read from the bits as page 23 prints them, independent of the table's masks. */
static void test_p1(void)
{
    unsigned v;
    unsigned roles[(unsigned)URDOS_ELF_P1_COUNT + 1u];

    memset(roles, 0, sizeof(roles));
    for (v = 0u; v < 256u; v++) {
        uint8_t p1 = (uint8_t)v;
        uint8_t low = (uint8_t)(p1 & 0x0Fu);
        bool b5 = (p1 & 0x10u) != 0u;
        urdos_elf_p1_row expected = URDOS_ELF_P1_COUNT;
        urdos_elf_p1_row got = urdos_elf_p1_role(p1);

        if ((p1 & 0x60u) == 0u) {
            if (low == 0x01u) {
                expected = b5 ? URDOS_ELF_P1_START_MORE : URDOS_ELF_P1_START_LAST;
            } else if (low == 0x02u) {
                expected = URDOS_ELF_P1_RESUME;
            } else if (low == 0x03u) {
                expected = URDOS_ELF_P1_RECOVERY;
            } else if (low == 0x04u) {
                expected = URDOS_ELF_P1_ABORT;
            } else if (low == 0x08u) {
                expected = URDOS_ELF_P1_STATUS;
            }
        }
        CHECK_EQ_U((unsigned)got, (unsigned)expected);
        roles[(unsigned)got]++;
    }
    /* Each role with b8 and b6 b7 free of RFU: 2 (b8) x 2 (b5) for those that ignore b5, 2 for the two starts. */
    CHECK_EQ_U(roles[URDOS_ELF_P1_START_LAST], 2u);
    CHECK_EQ_U(roles[URDOS_ELF_P1_START_MORE], 2u);
    CHECK_EQ_U(roles[URDOS_ELF_P1_RESUME], 4u);
    CHECK_EQ_U(roles[URDOS_ELF_P1_STATUS], 4u);
    CHECK_EQ_U(roles[URDOS_ELF_P1_COUNT], 256u - 20u);
}

/* The record through the platform's store and back, and a record of another format read as none. */
static void test_record(void)
{
    static urdos_elf_record rec;
    static urdos_elf_record back;
    unsigned i;

    card_with(TEST_ON_SLICE_PAGE, true);
    memset(&rec, 0, sizeof(rec));
    rec.status = (uint8_t)URDOS_ELF_INTERRUPTED_RESTORE;
    rec.step = (uint8_t)URDOS_ELF_STEP_RESTORE;
    rec.index = 3u;
    rec.options = 0x84u;
    rec.flags = (uint8_t)(URDOS_ELF_RECORD_RECOVERY | URDOS_ELF_RECORD_RESUME_DUE);
    rec.requests = URDOS_ELF_REQUESTS_MAX;
    rec.saved_count = URDOS_ELF_SAVED_MAX;
    rec.owner = 0u;
    rec.token_id_len = 5u;
    memset(rec.token_id, 0x93, 5u);
    memset(rec.digest, 0x82, sizeof(rec.digest));
    for (i = 0u; i < URDOS_ELF_REQUESTS_MAX; i++) {
        rec.request[i].old_aid_len = 16u;
        memset(rec.request[i].old_aid, (int)(0x10u + i), 16u);
        rec.request[i].new_aid_len = 5u;
        memset(rec.request[i].new_aid, (int)(0x20u + i), 5u);
        rec.request[i].modules = URDOS_ELF_MODULES_MAX;
        rec.request[i].module_len[URDOS_ELF_MODULES_MAX - 1u] = 16u;
        rec.request[i].old_major = 1u;
        rec.request[i].old_minor = (uint8_t)i;
    }
    for (i = 0u; i < URDOS_ELF_SAVED_MAX; i++) {
        rec.saved[i].request = (uint8_t)(i % URDOS_ELF_REQUESTS_MAX);
        rec.saved[i].sequence = (uint16_t)(0x0101u * (i + 1u));
        rec.saved[i].system_len = URDOS_ELF_SYSTEM_MAX;
        memset(rec.saved[i].system, (int)i, URDOS_ELF_SYSTEM_MAX);
        rec.saved[i].quota = 0x01020304u;
        rec.saved[i].root = (uint16_t)(0x1234u + i);
    }
    test_work_begins();
    CHECK(urdos_elf_record_write(&card, &rec));
    test_work_ends();
    CHECK(power_cycle());
    place_give();
    CHECK(urdos_elf_record_read(&card, &back));
    /* The resumption b8 schedules is RAM's: never on the store. */
    rec.flags = URDOS_ELF_RECORD_RECOVERY;
    CHECK(memcmp(&rec, &back, sizeof(rec)) == 0);
    /* Another format: as no session, and false. */
    {
        uint8_t odd[URDOS_ELF_RECORD_OCTETS];

        memset(odd, 0, sizeof(odd));
        test_work_begins();
        CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_ELF_UPGRADE, odd, sizeof(odd)), URDOS_PLATFORM_OK);
        test_work_ends();
        CHECK(!urdos_elf_record_read(&card, &back));
        CHECK_EQ_U(back.status, 0u);
        /* A record whose request count is past the most does not read either. */
        memset(&back, 0, sizeof(back));
        rec.requests = (uint8_t)(URDOS_ELF_REQUESTS_MAX + 1u);
        test_work_begins();
        CHECK(urdos_elf_record_write(&card, &rec));
        test_work_ends();
        CHECK(!urdos_elf_record_read(&card, &back));
    }
    /* A record of no request: as written it reads; with another first octet, or one octet more, it does not. */
    {
        static uint8_t raw[URDOS_ELF_RECORD_OCTETS];
        size_t got = 0u;

        memset(&rec, 0, sizeof(rec));
        rec.status = (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE;
        test_work_begins();
        CHECK(urdos_elf_record_write(&card, &rec));
        test_work_ends();
        CHECK(urdos_platform_get(card.platform, URDOS_PLATFORM_ELF_UPGRADE, raw, sizeof(raw), &got));
        CHECK(got > 4u && got < sizeof(raw));
        CHECK(urdos_elf_record_read(&card, &back) && back.status == (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
        if (got > 4u && got < sizeof(raw)) {
            raw[got] = 0x00u;
            test_work_begins();
            CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_ELF_UPGRADE, raw, got + 1u), URDOS_PLATFORM_OK);
            test_work_ends();
            CHECK(!urdos_elf_record_read(&card, &back));
            raw[0] = (uint8_t)(raw[0] ^ 0x01u);
            test_work_begins();
            CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_ELF_UPGRADE, raw, got), URDOS_PLATFORM_OK);
            test_work_ends();
            CHECK(!urdos_elf_record_read(&card, &back));
        }
    }
    /* NO_UPGRADE_SESSION takes the item away. */
    memset(&rec, 0, sizeof(rec));
    test_work_begins();
    CHECK(urdos_elf_record_write(&card, &rec));
    test_work_ends();
    {
        uint8_t one[4];
        size_t len = 9u;

        CHECK(!urdos_platform_get(card.platform, URDOS_PLATFORM_ELF_UPGRADE, one, sizeof(one), &len) && len == 0u);
    }
    CHECK(urdos_elf_record_read(&card, &back));
    CHECK_EQ_U(back.status, 0u);
}

/* ---- the command's own refusals, each reaching its check ---- */

/* Whether the answer to GET DATA '0067' holds '89' among the TLVs right inside '67' (core/src/sd_cmd.c card_capability), and its two octets. */
static bool capability_has_89(uint8_t *value)
{
    size_t at = 0u;
    size_t end = answer_len;

    if (answer_len < 4u || answer[0] != 0x67u) {
        return false;
    }
    at = (answer[1] == 0x81u) ? 3u : 2u;
    while (at + 2u <= end) {
        uint8_t tag = answer[at];
        size_t len = answer[at + 1u];
        size_t head = 2u;

        if (len == 0x81u && at + 3u <= end) {
            len = answer[at + 2u];
            head = 3u;
        }
        if (at + head + len > end) {
            return false;
        }
        if (tag == 0x89u) {
            if (len == 2u && value != NULL) {
                value[0] = answer[at + head];
                value[1] = answer[at + head + 1u];
            }
            return len == 2u;
        }
        at += head + len;
    }
    return false;
}

static void test_refusals(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP03, MNO);
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_sd_call dm = call_of(URDOS_SD_BY_SCP03, SSD_DM);
    uint8_t d[200];
    size_t len;

    card_with(TEST_ON_SLICE_PAGE, true);
    CHECK(applet_loaded());
    /*
     * Through the card's own command frame (core/src/card.c), the MNO-SD selected and no secure channel: switched off 'EA' is
     * no instruction ('6D00'); on, the row past Table 8.1's reaches the handler, which asks for the secure channel ('6982').
     */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    urdos_elf_upgrade_switch(false);
    CHECK_EQ_U(run_hex("80EA0800"), 0x6D00u);
    urdos_elf_upgrade_switch(true);
    CHECK_EQ_U(run_hex("80EA0800"), 0x6982u);
    /* Switched off: no command ('6D00'), no '89' in the Card Capability Information (GET DATA '0067'). */
    urdos_elf_upgrade_switch(false);
    CHECK_EQ_U(elf(0x08u, NULL, 0u), 0x6D00u);
    CHECK_EQ_U(command(urdos_sd_get_data, &mno, 0xCAu, 0x00u, 0x67u, NULL, 0u), 0x9000u);
    CHECK(!capability_has_89(NULL));
    /* On: '89' '02' '01' '01' (Table 3-1: version '01'; Table 3-2 b1: several ELFs in one session). */
    urdos_elf_upgrade_switch(true);
    CHECK_EQ_U(command(urdos_sd_get_data, &mno, 0xCAu, 0x00u, 0x67u, NULL, 0u), 0x9000u);
    {
        uint8_t value[2] = { 0u, 0u };

        CHECK(capability_has_89(value));
        CHECK(value[0] == 0x01u && value[1] == 0x01u);
    }
    /* The routing pieces: the handler of the row core/src/card.c gives 'EA', and 'EA' chains (Table 4-2 b8). */
    CHECK(urdos_domain_handler((int)URDOS_DOMAIN_ROW_ELF_UPGRADE) == urdos_sd_manage_elf_upgrade);
    CHECK(urdos_domain_handler((int)URDOS_RAM_COUNT) == NULL);
    CHECK(urdos_sd_chain_ins(0xEAu));
    /* Table 4-1: CLA '80'-'8F', 'C0'-'CF', 'E0'-'EF'; '00' is no GlobalPlatform class ('6E00'). */
    CHECK_EQ_U(command_cla(urdos_sd_manage_elf_upgrade, &mno, 0x00u, 0xEAu, 0x08u, 0x00u, NULL, 0u), 0x6E00u);
    CHECK_EQ_U(command_cla(urdos_sd_manage_elf_upgrade, &mno, 0xA0u, 0xEAu, 0x08u, 0x00u, NULL, 0u), 0x6E00u);
    CHECK_EQ_U(command_cla(urdos_sd_manage_elf_upgrade, &mno, 0xC4u, 0xEAu, 0x08u, 0x00u, NULL, 0u), 0x9000u);
    CHECK_EQ_U(command_cla(urdos_sd_manage_elf_upgrade, &mno, 0xE1u, 0xEAu, 0x08u, 0x00u, NULL, 0u), 0x9000u);
    /* Clause 4.1.1: "only within a Secure Channel Session": over SCP80 and before EXTERNAL AUTHENTICATE '6982'. */
    CHECK_EQ_U(command(urdos_sd_manage_elf_upgrade, &scp80, 0xEAu, 0x08u, 0x00u, NULL, 0u), 0x6982u);
    mno.level = 0u;
    CHECK_EQ_U(command(urdos_sd_manage_elf_upgrade, &mno, 0xEAu, 0x08u, 0x00u, NULL, 0u), 0x6982u);
    mno = call_of(URDOS_SD_BY_SCP03, MNO);
    /* Clause 4.1.2.2: P2 '00'; Table 4-2: RFU b7 b6, a P1 with no row ('6A86'). */
    CHECK_EQ_U(command(urdos_sd_manage_elf_upgrade, &mno, 0xEAu, 0x08u, 0x01u, NULL, 0u), 0x6A86u);
    CHECK_EQ_U(elf(0x48u, NULL, 0u), 0x6A86u);
    CHECK_EQ_U(elf(0x28u, NULL, 0u), 0x6A86u);
    CHECK_EQ_U(elf(0x05u, NULL, 0u), 0x6A86u);
    CHECK_EQ_U(elf(0x00u, NULL, 0u), 0x6A86u);
    /* [status] with no session: '9000', NO_UPGRADE_SESSION (Table 4-7 with '90' alone). */
    CHECK_EQ_U(elf(0x08u, NULL, 0u), 0x9000u);
    CHECK(status_only(0x00u));
    /* [resume] with none: its status; [abort] and [recovery] with none: '6985' (page 24). */
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
    CHECK(status_only(0x00u));
    CHECK_EQ_U(elf(0x04u, NULL, 0u), 0x6985u);
    CHECK_EQ_U(elf(0x03u, NULL, 0u), 0x6985u);
    /* Page 24: 'A1' "shall be absent" without P1.b1; any data on [status] is refused ('6A80'). */
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, -1);
    CHECK_EQ_U(elf(0x08u, d, len), 0x6A80u);
    /* [start] without 'A1'; with an unknown tag; '4F' too short; a third '4F'; '80' of two octets; '81' of one; 'C7' of three. */
    CHECK_EQ_U(elf(0x01u, NULL, 0u), 0x6A80u);
    d[0] = 0x83u;
    d[1] = 0x00u;
    CHECK_EQ_U(elf(0x01u, d, 2u), 0x6A80u);
    {
        static const uint8_t short_aid[] = { 0xA1u, 0x06u, 0x4Fu, 0x04u, 0x01u, 0x02u, 0x03u, 0x04u };
        static const uint8_t two_options[] = { 0xA1u, 0x0Bu, 0x4Fu, 0x05u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x80u, 0x02u, 0x00u, 0x00u };
        static const uint8_t short_min[] = { 0xA1u, 0x0Au, 0x4Fu, 0x05u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x81u, 0x01u, 0x00u };
        static const uint8_t c7_three[] = { 0xA1u, 0x0Cu, 0x4Fu, 0x05u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0xC7u, 0x03u, 0x00u, 0x00u, 0x01u };
        static const uint8_t no_aid[] = { 0xA1u, 0x03u, 0x80u, 0x01u, 0x00u };
        static const uint8_t three_aids[] = { 0xA1u, 0x15u, 0x4Fu, 0x05u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x4Fu, 0x05u, 0x01u,
                                              0x02u, 0x03u, 0x04u, 0x06u, 0x4Fu, 0x05u, 0x01u, 0x02u, 0x03u, 0x04u, 0x07u };

        CHECK_EQ_U(elf(0x01u, short_aid, sizeof(short_aid)), 0x6A80u);
        CHECK_EQ_U(elf(0x01u, two_options, sizeof(two_options)), 0x6A80u);
        CHECK_EQ_U(elf(0x01u, short_min, sizeof(short_min)), 0x6A80u);
        CHECK_EQ_U(elf(0x01u, c7_three, sizeof(c7_three)), 0x6A80u);
        CHECK_EQ_U(elf(0x01u, no_aid, sizeof(no_aid)), 0x6A80u);
        CHECK_EQ_U(elf(0x01u, three_aids, sizeof(three_aids)), 0x6A80u);
    }
    /* Table 4-4: b1 "Legacy. Shall be set to 0", b2 and b7 to b4 RFU ('6A80'); b3 and b8 taken (below). */
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, 0x01, -1);
    CHECK_EQ_U(elf(0x01u, d, len), 0x6A80u);
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, 0x02, -1);
    CHECK_EQ_U(elf(0x01u, d, len), 0x6A80u);
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, 0x40, -1);
    CHECK_EQ_U(elf(0x01u, d, len), 0x6A80u);
    /* Page 25: '9E' without Delegated Management, and '9E' on a [start] with more requests expected. */
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, -1);
    d[len++] = 0x9Eu;
    d[len++] = 0x01u;
    d[len++] = 0x00u;
    CHECK_EQ_U(elf(0x01u, d, len), 0x6A80u);
    CHECK_EQ_U(elf(0x11u, d, len), 0x6A80u);
    /* ... and a domain with Delegated Management that sends none ('6A80'). */
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, -1);
    CHECK_EQ_U(command(urdos_sd_manage_elf_upgrade, &dm, 0xEAu, 0x01u, 0x00u, d, len), 0x6A80u);
    /* A domain with neither Authorized nor Delegated Management ('6985'): a supplementary domain made for it. */
    {
        urdos_sd_call plain = call_of(URDOS_SD_BY_SCP03, SSD_PLAIN);
        urdos_sd sd;

        memset(&sd, 0, sizeof(sd));
        sd.aid_len = sizeof(SSD_PLAIN_AID);
        memcpy(sd.aid, SSD_PLAIN_AID, sizeof(SSD_PLAIN_AID));
        sd.privileges[0] = 0x80u;
        /* Global Delete (GPCS v2.4 Table 11-7), so that the check of clause 9.5.3 would let it through: the refusal is for having neither Authorized nor Delegated Management. */
        sd.privileges[1] = 0x10u;
        sd.life_cycle = URDOS_SD_PERSONALIZED;
        sd.associated = SSD_PLAIN;
        test_work_begins();
        CHECK_EQ_U(urdos_sd_create(card.fs, SSD_PLAIN, &sd), URDOS_FS_OK);
        test_work_ends();
        CHECK_EQ_U(command(urdos_sd_manage_elf_upgrade, &plain, 0xEAu, 0x01u, 0x00u, d, len), 0x6985u);
        CHECK_EQ_U(status_now(), 0x00u);
    }
    {
        urdos_sd_call am = call_of(URDOS_SD_BY_SCP03, SSD_AM);

        /* SSD_AM is not the ELF's associated domain and has no Global Delete (GPCS v2.4 clause 9.5.3): '6985'. */
        CHECK_EQ_U(command(urdos_sd_manage_elf_upgrade, &am, 0xEAu, 0x01u, 0x00u, d, len), 0x6985u);
    }
    /* No load file of the old AID ('6A88'). */
    len = request(d, UNKNOWN_ELF, sizeof(UNKNOWN_ELF), NULL, 0u, -1, -1);
    CHECK_EQ_U(elf(0x01u, d, len), 0x6A88u);
    /* Page 11 and Table 4-10: the old version below the minimum ('6401'); the converter's package is version 1.0. */
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, 0x0101);
    CHECK_EQ_U(elf(0x01u, d, len), 0x6401u);
    CHECK_EQ_U(status_now(), 0x00u);
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, 0x0100);
    {
        /* 'C7' and 'C8' (page 25): more than the card has ('6A84'). */
        size_t at = len;

        d[1] = (uint8_t)(d[1] + 6u);
        d[at++] = 0xC8u;
        d[at++] = 0x04u;
        d[at++] = 0x7Fu;
        d[at++] = 0xFFu;
        d[at++] = 0xFFu;
        d[at++] = 0xFFu;
        CHECK_EQ_U(elf(0x01u, d, at), 0x6A84u);
        d[at - 6u] = 0xC7u;
        CHECK_EQ_U(elf(0x01u, d, at), 0x6A84u);
        CHECK_EQ_U(status_now(), 0x00u);
    }
    /* A new ELF version already there with no module of the old one ('6403'): the library as the new version. */
    {
        uint8_t lib[URDOS_APPLET_AID_MAX];
        uint8_t lib_len = package_aid(PKG_FWLIB, lib);

        CHECK_EQ_U(load_package(&scp80, PKG_FWLIB), 0x9000u);
        len = request(d, elf_aid, elf_aid_len, lib, lib_len, -1, -1);
        CHECK_EQ_U(elf(0x01u, d, len), 0x6403u);
        /* ... and one associated with another domain ('6402'): the server loaded by SSD_AM. */
        {
            urdos_sd_call am80 = call_of(URDOS_SD_BY_SCP80, SSD_AM);
            uint8_t server[URDOS_APPLET_AID_MAX];
            uint8_t server_len = package_aid(PKG_FWSERVER, server);

            CHECK_EQ_U(load_package(&am80, PKG_FWSERVER), 0x9000u);
            len = request(d, elf_aid, elf_aid_len, server, server_len, -1, -1);
            CHECK_EQ_U(elf(0x01u, d, len), 0x6402u);
        }
        /* Page 11, static dependencies: the library alone, which the server imports ('6985'). */
        len = request(d, lib, lib_len, NULL, 0u, -1, -1);
        CHECK(entry_of(PKG_FWSERVER, &(urdos_load_file_record){ 0 }));
        CHECK_EQ_U(elf(0x01u, d, len), 0x6985u);
    }
    /* Options alike in every request (page 26): a second request with other options ('6A80'), and nothing is left of the first. */
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, 0x80, -1);
    CHECK_EQ_U(elf(0x11u, d, len), 0x9000u);
    CHECK(status_only(0x00u));
    {
        uint8_t lib[URDOS_APPLET_AID_MAX];
        uint8_t lib_len = package_aid(PKG_FWLIB, lib);

        len = request(d, lib, lib_len, NULL, 0u, 0x04, -1);
        CHECK_EQ_U(elf(0x01u, d, len), 0x6A80u);
    }
    CHECK_EQ_U(status_now(), 0x00u);
    /* The same old ELF twice in one session ('6A80'). */
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, -1);
    CHECK_EQ_U(elf(0x11u, d, len), 0x9000u);
    CHECK_EQ_U(elf(0x01u, d, len), 0x6A80u);
    /* Page 25: a digest that is not SHA-256 of the requests aborts the session ('6A80'), and one that is starts it. */
    {
        uint8_t digest[32];
        size_t at;

        len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, -1);
        urdos_sha256(d, len, digest);
        at = len;
        d[at++] = 0x82u;
        d[at++] = 0x20u;
        memcpy(&d[at], digest, 32u);
        d[at] = (uint8_t)(d[at] ^ 0x01u);
        at += 32u;
        CHECK_EQ_U(elf(0x01u, d, at), 0x6A80u);
        CHECK_EQ_U(status_now(), 0x00u);
        d[len + 2u] = (uint8_t)(d[len + 2u] ^ 0x01u);
        CHECK_EQ_U(elf(0x01u, d, at), 0x9000u);
        CHECK(status_only((uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE));
    }
    /* A session there: [start] '6900' (Table 4-10), [recovery] in WAITING_EXECUTABLE_LOAD_FILE taken below. */
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, -1);
    CHECK_EQ_U(elf(0x01u, d, len), 0x6900u);
    CHECK_EQ_U(elf(0x04u, NULL, 0u), 0x9000u);
    CHECK(status_only(0x00u));
    CHECK_EQ_U(status_now(), 0x00u);
    urdos_elf_upgrade_switch(false);
}

/* ---- a whole session ---- */

/* A card with the applet package loaded and one instance of its module installed and selectable. */
static bool session_card(test_backing backing)
{
    card_with(backing, false);
    if (!applet_loaded()) {
        CHECK(false);
        return false;
    }
    if (install_instance() != 0x9000u) {
        CHECK(false);
        return false;
    }
    return true;
}

static unsigned start_one(int options)
{
    uint8_t d[64];
    size_t len = request(d, elf_aid, elf_aid_len, NULL, 0u, options, -1);

    return elf(0x01u, d, len);
}

static void test_session(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_applet_record before;
    urdos_applet_record after;
    urdos_load_file_record e;

    urdos_elf_upgrade_switch(true);
    if (!session_card(TEST_ON_SLICE_PAGE)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK(instance_entry(&before));
    CHECK_EQ_U(before.life_cycle, 0x07u);
    CHECK(urdos_applet_rt_applet_sequence(&card, 0u, before.instance) >= 1u);
    /* Page 11: an instance of the old ELF selected on a channel ('6985'); no session, nothing changed. */
    {
        urdos_selection kept_sel = card.sel;

        card.sel.application = (uint8_t)URDOS_APPLICATION_APPLET;
        card.sel.domain = (uint8_t)((before.instance - 1u) % URDOS_APPLET_INSTANCES_MAX);
        card.sel.domain_platform = false;
        CHECK_EQ_U(start_one(-1), 0x6985u);
        card.sel = kept_sel;
        CHECK_EQ_U(status_now(), 0x00u);
        CHECK(entry_of(PKG_OBJECTS, &e));
    }
    /* Annex A.1.1: outside the Saving and Restore Phases no upgrade is going on for the natives. */
    {
        uint8_t major = 0xEEu;
        uint8_t minor = 0xEEu;
        const uint8_t *aid = NULL;
        uint8_t aid_len = 0u;

        CHECK(!urdos_elf_upgrade_context(&major, &minor, &aid, &aid_len));
        CHECK(major == 0xEEu && aid == NULL);
    }
    /* [start]: the Saving Phase whole (no listener: nothing saved but the Registry Data), the old ELF and its instance gone. */
    CHECK_EQ_U(start_one(-1), 0x9000u);
    CHECK(status_only((uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE));
    CHECK(!entry_of(PKG_OBJECTS, &e));
    CHECK(!instance_entry(&after));
    /* [status] (page 27): one 'A1' per request with '90', the '4F' and '80'. */
    CHECK_EQ_U(elf(0x08u, NULL, 0u), 0x9000u);
    {
        uint8_t expected[64];
        size_t at = 0u;

        expected[at++] = 0x00u;
        expected[at++] = (uint8_t)(2u + 3u + 2u + elf_aid_len + 3u);
        expected[at++] = 0xA1u;
        expected[at++] = (uint8_t)(3u + 2u + elf_aid_len + 3u);
        expected[at++] = 0x90u;
        expected[at++] = 0x01u;
        expected[at++] = (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE;
        expected[at++] = 0x4Fu;
        at = put_lv(expected, at, elf_aid, elf_aid_len);
        expected[at++] = 0x80u;
        expected[at++] = 0x01u;
        expected[at++] = 0x00u;
        CHECK(answer_len == at && memcmp(answer, expected, at) == 0);
    }
    /* Clause 3.4 (page 20): DELETE of the old ELF; INSTALL [for load] of the instance's AID; the old version again ('6985'). */
    {
        uint8_t del[24];

        del[0] = 0x4Fu;
        del[1] = elf_aid_len;
        memcpy(&del[2], elf_aid, elf_aid_len);
        CHECK_EQ_U(command(urdos_sd_delete, &scp80, 0xE4u, 0x00u, 0x00u, del, 2u + elf_aid_len), 0x6985u);
    }
    {
        uint8_t data[32];

        data[0] = module_aid_len;
        memcpy(&data[1], module_aid, module_aid_len);
        memset(&data[1u + module_aid_len], 0, 4u);
        CHECK_EQ_U(command(urdos_sd_install, &scp80, 0xE6u, 0x02u, 0x00u, data, 1u + module_aid_len + 4u), 0x6985u);
    }
    CHECK_EQ_U(load_package(&scp80, PKG_OBJECTS), 0x6985u);
    CHECK(!entry_of(PKG_OBJECTS, &e));
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
    /* [resume] with the new version not there: nothing done (page 15). */
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
    CHECK(status_only((uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE));
    /* The new version (1.1, the same AID): WAITING_RESTORE (no b3), then [resume]: the Restore Phase. */
    CHECK_EQ_U(load_version(&scp80, PKG_OBJECTS, 1u), 0x9000u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
    CHECK(entry_of(PKG_OBJECTS, &e) && e.minor == 1u);
    /* Clause 3.4 (page 20): no instance of the expected AID installed outside the session ('6985'). */
    CHECK_EQ_U(install_instance(), 0x6985u);
    CHECK(!instance_entry(&after));
    /* ... and no DELETE of the new version, which is there ('6985'); it stays. */
    {
        uint8_t del[24];

        del[0] = 0x4Fu;
        del[1] = elf_aid_len;
        memcpy(&del[2], elf_aid, elf_aid_len);
        CHECK_EQ_U(command(urdos_sd_delete, &scp80, 0xE4u, 0x00u, 0x00u, del, 2u + elf_aid_len), 0x6985u);
        CHECK_EQ_U(command(urdos_sd_delete, &scp80, 0xE4u, 0x00u, 0x80u, del, 2u + elf_aid_len), 0x6985u);
        CHECK(entry_of(PKG_OBJECTS, &e) && e.minor == 1u);
    }
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
    CHECK(status_only((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
    /* Reported once (page 28): the next [status] finds none. */
    CHECK_EQ_U(elf(0x08u, NULL, 0u), 0x9000u);
    CHECK(status_only(0x00u));
    /* The instance again, from the new version, with the same AID, domain, privileges and life cycle (page 16). */
    CHECK(instance_entry(&after));
    CHECK(after.sd_aid_len == before.sd_aid_len && memcmp(after.sd_aid, before.sd_aid, before.sd_aid_len) == 0);
    CHECK(memcmp(after.privileges, before.privileges, 3u) == 0);
    CHECK_EQ_U(after.life_cycle, before.life_cycle);
    CHECK(after.module_aid_len == before.module_aid_len && memcmp(after.module_aid, before.module_aid, before.module_aid_len) == 0);
    /* With the session over, DELETE is as usual. */
    urdos_elf_upgrade_switch(false);
}

/* The Recovery Procedure: [recovery] in WAITING_EXECUTABLE_LOAD_FILE, the old version reloaded, '6201' at completion. */
static void test_recovery(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_applet_record after;

    urdos_elf_upgrade_switch(true);
    if (!session_card(TEST_ON_SLICE_SECTOR)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK_EQ_U(start_one(-1), 0x9000u);
    CHECK_EQ_U(elf(0x03u, NULL, 0u), 0x9000u);
    CHECK(status_only((uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED));
    /* Once per session (page 18). */
    CHECK_EQ_U(elf(0x03u, NULL, 0u), 0x6985u);
    /* In the recovery the old version is expected, by its version too: 1.1 refused, 1.0 taken (page 20). */
    CHECK_EQ_U(load_version(&scp80, PKG_OBJECTS, 1u), 0x6985u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED);
    CHECK_EQ_U(load_package(&scp80, PKG_OBJECTS), 0x9000u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x6201u);
    CHECK(instance_entry(&after));
    /* The response reports UPGRADE_COMPLETED, and that once (page 28): the session is over. */
    CHECK(status_only((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
    CHECK_EQ_U(status_now(), 0x00u);
    urdos_elf_upgrade_switch(false);
}

/*
 * Clause 3.2.4.1 (page 19): a new ELF version that does not conform, here a library under another AID with none of the old
 * ELF's modules: the Recovery Procedure starts by itself and '6203' says why (Table 4-10); the old version loaded again
 * ends the session with '6201'.
 */
static void test_nonconforming(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_load_file_record e;
    urdos_applet_record after;
    uint8_t lib[URDOS_APPLET_AID_MAX];
    uint8_t lib_len = package_aid(PKG_FWLIB, lib);
    uint8_t d[64];
    size_t len;

    urdos_elf_upgrade_switch(true);
    if (!session_card(TEST_ON_SLICE_PAGE)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    len = request(d, elf_aid, elf_aid_len, lib, lib_len, -1, -1);
    CHECK_EQ_U(elf(0x01u, d, len), 0x9000u);
    CHECK_EQ_U(load_package(&scp80, PKG_FWLIB), 0x9000u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x6203u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED);
    /* The Recovery Procedure deleted the new version (clause 3.2.4.2). */
    CHECK(!entry_of(PKG_FWLIB, &e));
    CHECK_EQ_U(load_package(&scp80, PKG_OBJECTS), 0x9000u);
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x6201u);
    CHECK(instance_entry(&after) && after.life_cycle == 0x07u);
    urdos_elf_upgrade_switch(false);
}

/*
 * Two ELFs in one session (Table 3-2 b1, '89' '01' '01'): the server and the library it imports, by two [start] (b5, then the
 * last), an instance of the server's module saved and installed again once both new versions are there (page 15: "all").
 */
static void test_two_elfs(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_load_file_record e;
    urdos_applet_record before;
    urdos_applet_record after;
    uint8_t lib[URDOS_APPLET_AID_MAX];
    uint8_t lib_len = package_aid(PKG_FWLIB, lib);
    uint8_t d[64];
    size_t len;

    urdos_elf_upgrade_switch(true);
    card_with(TEST_ON_SLICE_PAGE, false);
    CHECK_EQ_U(load_package(&scp80, PKG_FWLIB), 0x9000u);
    CHECK_EQ_U(load_package(&scp80, PKG_FWSERVER), 0x9000u);
    if (!entry_of(PKG_FWSERVER, &e) || e.modules == 0u || !urdos_applet_rt_load_file_module(package_area(0u), &e, 0u, module_aid, &module_aid_len)) {
        CHECK(false);
        urdos_elf_upgrade_switch(false);
        return;
    }
    memcpy(elf_aid, e.aid, e.aid_len);
    elf_aid_len = e.aid_len;
    CHECK_EQ_U(install_instance(), 0x9000u);
    CHECK(instance_entry(&before));
    /* The server first (b5: more requests), then the library: the static dependency is inside the session (page 11). */
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, -1);
    CHECK_EQ_U(elf(0x11u, d, len), 0x9000u);
    CHECK(status_only(0x00u));
    len = request(d, lib, lib_len, NULL, 0u, -1, -1);
    CHECK_EQ_U(elf(0x01u, d, len), 0x9000u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
    CHECK(!entry_of(PKG_FWSERVER, &e) && !entry_of(PKG_FWLIB, &e) && !instance_entry(&after));
    /* One of the two new versions: still waiting. */
    CHECK_EQ_U(load_version(&scp80, PKG_FWLIB, 1u), 0x9000u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
    CHECK_EQ_U(load_version(&scp80, PKG_FWSERVER, 1u), 0x9000u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
    CHECK(status_is((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
    CHECK_EQ_U(status_now(), 0x00u);
    CHECK(entry_of(PKG_FWSERVER, &e) && e.minor == 1u);
    CHECK(entry_of(PKG_FWLIB, &e) && e.minor == 1u);
    CHECK(instance_entry(&after) && after.life_cycle == before.life_cycle);
    urdos_elf_upgrade_switch(false);
}

/* Option b3 (Table 4-4): the Restore Phase runs before the last LOAD answers. */
static void test_auto_restore(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_applet_record after;

    urdos_elf_upgrade_switch(true);
    if (!session_card(TEST_ON_SLICE_PAGE)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK_EQ_U(start_one(0x04), 0x9000u);
    CHECK(status_only((uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE));
    CHECK_EQ_U(load_version(&scp80, PKG_OBJECTS, 2u), 0x9000u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_UPGRADE_COMPLETED);
    CHECK(instance_entry(&after));
    /* A [start] closes a completed session, unreported as it is, and starts anew (page 23). */
    CHECK_EQ_U(start_one(-1), 0x9000u);
    CHECK(status_only((uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE));
    CHECK_EQ_U(elf(0x04u, NULL, 0u), 0x9000u);
    CHECK_EQ_U(status_now(), 0x00u);
    urdos_elf_upgrade_switch(false);
}

/* [abort] in the Loading Phase (page 15) and in the Restore Phase (page 18). */
static void test_abort(void)
{
    static urdos_elf_record rec;
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_load_file_record e;
    urdos_applet_record after;

    urdos_elf_upgrade_switch(true);
    if (!session_card(TEST_ON_SLICE_PAGE)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK_EQ_U(start_one(-1), 0x9000u);
    CHECK_EQ_U(load_version(&scp80, PKG_OBJECTS, 1u), 0x9000u);
    CHECK_EQ_U(elf(0x04u, NULL, 0u), 0x9000u);
    CHECK(status_only(0x00u));
    /* Loading Phase: the new version stays, the saved data goes; DELETE as usual again. */
    CHECK(entry_of(PKG_OBJECTS, &e) && !instance_entry(&after));
    CHECK_EQ_U(status_now(), 0x00u);
    /* A Restore Phase interrupted (the record as a power cut leaves it at INTERRUPTED_RESTORE): [abort] deletes the new version. */
    CHECK_EQ_U(install_instance(), 0x9000u);
    CHECK_EQ_U(start_one(-1), 0x9000u);
    /* The old ELF is 1.1 now: 1.2 is the new version. */
    CHECK_EQ_U(load_version(&scp80, PKG_OBJECTS, 2u), 0x9000u);
    CHECK(urdos_elf_record_read(&card, &rec));
    rec.status = (uint8_t)URDOS_ELF_INTERRUPTED_RESTORE;
    rec.step = (uint8_t)URDOS_ELF_STEP_RESTORE;
    test_work_begins();
    CHECK(urdos_elf_record_write(&card, &rec));
    test_work_ends();
    CHECK_EQ_U(elf(0x04u, NULL, 0u), 0x9000u);
    CHECK(!entry_of(PKG_OBJECTS, &e));
    CHECK_EQ_U(status_now(), 0x00u);
    urdos_elf_upgrade_switch(false);
}

/* Option b8 (page 26): scheduled at power-up for an INTERRUPTED session; a MANAGE ELF UPGRADE first discards it. */
static void test_auto_resume(void)
{
    static urdos_elf_record rec;
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_applet_record after;

    urdos_elf_upgrade_switch(true);
    if (!session_card(TEST_ON_SLICE_PAGE)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK_EQ_U(start_one(0x80), 0x9000u);
    CHECK_EQ_U(load_version(&scp80, PKG_OBJECTS, 1u), 0x9000u);
    CHECK(urdos_elf_record_read(&card, &rec));
    CHECK_EQ_U(rec.status, (uint8_t)URDOS_ELF_WAITING_RESTORE);
    /* The record as a cut in the Installation Sequence leaves it. */
    rec.status = (uint8_t)URDOS_ELF_INTERRUPTED_INSTALL;
    rec.step = (uint8_t)URDOS_ELF_STEP_INSTALL;
    test_work_begins();
    CHECK(urdos_elf_record_write(&card, &rec));
    test_work_ends();
    CHECK(power_cycle());
    place_give();
    CHECK(urdos_elf_resumption_due());
    /* A MANAGE ELF UPGRADE before it: discarded. */
    CHECK_EQ_U(elf(0x08u, NULL, 0u), 0x9000u);
    CHECK(status_is((uint8_t)URDOS_ELF_INTERRUPTED_INSTALL));
    CHECK(!urdos_elf_resumption_due());
    CHECK(power_cycle());
    place_give();
    CHECK(urdos_elf_resumption_due());
    /* Any other command, through the card's command frame (core/src/card.c): the resumption runs first, in its transaction. */
    (void)run_hex("00A40004023F00");
    CHECK(!urdos_elf_resumption_due());
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_UPGRADE_COMPLETED);
    CHECK(instance_entry(&after));
    /* Without b8 no resumption is scheduled, for an interrupted session too. */
    CHECK(power_cycle());
    place_give();
    CHECK(!urdos_elf_resumption_due());
    rec.options = 0x00u;
    test_work_begins();
    CHECK(urdos_elf_record_write(&card, &rec));
    test_work_ends();
    CHECK(power_cycle());
    place_give();
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_INTERRUPTED_INSTALL);
    CHECK(!urdos_elf_resumption_due());
    urdos_elf_upgrade_switch(false);
}

/*
 * The power cut at each flash operation of `what` 0: [start] (the Saving Phase whole); 1: [resume] in WAITING_RESTORE
 * (the Restore Phase whole), in three styles. After each the card starts with the session at a status of Table 4-8 that
 * says where it is, the old or new ELF and the instance there whole or gone with it, and the session ends as it would
 * have with [resume] (or [start] again when the cut left no session).
 */
static void test_power(test_backing backing, unsigned what)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static const char *const NAMES[2] = { "[start] (the Saving Phase)", "[resume] (the Restore Phase)" };
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    uint8_t d[64];
    size_t len;
    unsigned long total;
    unsigned long cut;
    unsigned none = 0u;
    unsigned midway = 0u;
    unsigned done = 0u;
    bool kept = false;
    uint8_t p1 = (what == 0u) ? 0x01u : 0x02u;
    /* [resume] reports UPGRADE_COMPLETED in its response, so the session ends with it (page 28). */
    uint8_t end = (what == 0u) ? (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE : 0x00u;

    urdos_elf_upgrade_switch(true);
    if (!session_card(backing)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, -1);
    if (what == 1u) {
        CHECK_EQ_U(elf(0x01u, d, len), 0x9000u);
        CHECK_EQ_U(load_version(&scp80, PKG_OBJECTS, 1u), 0x9000u);
        CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
        len = 0u;
    }
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    place_give();
    card_flash.ops = 0u;
    CHECK_EQ_U(elf_kept(p1, d, len, &kept), 0x9000u);
    CHECK(kept);
    CHECK_EQ_U(status_now(), end);
    total = card_flash.ops;
    CHECK(total >= 2u);
    for (cut = 1u; cut <= total * 3u; cut++) {
        urdos_load_file_record e;
        urdos_applet_record inst;
        uint8_t status;
        unsigned sw;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        (void)elf_kept(p1, d, len, &kept);
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            printf("  elf upgrade, %s, %s: after a cut at operation %lu (style %u) the card does not start\n", test_backing_name(backing), NAMES[what],
                   (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
            return;
        }
        place_give();
        status = status_now();
        if (what == 0u) {
            /* Before the Deletion Sequence the old ELF and its instance are there whole; after it neither is. */
            bool old_there = entry_of(PKG_OBJECTS, &e);
            bool inst_there = instance_entry(&inst);

            CHECK(old_there == inst_there);
            CHECK(old_there == (status != (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE));
            CHECK(status == 0x00u || status == (uint8_t)URDOS_ELF_INTERRUPTED_SAVING || status == (uint8_t)URDOS_ELF_INTERRUPTED_CLEANUP ||
                  status == (uint8_t)URDOS_ELF_INTERRUPTED_DELETE || status == (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
            if (status == 0x00u) {
                none++;
                sw = elf(0x01u, d, len);
            } else if (status == (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE) {
                done++;
                sw = 0x9000u;
            } else {
                midway++;
                sw = elf(0x02u, NULL, 0u);
            }
        } else {
            /*
             * Before the Installation Sequence's first commit no instance; at UPGRADE_COMPLETED (not reported yet) and once
             * the session is over the instance whole. A [resume] then reports what is left, and the session ends.
             */
            CHECK(status == (uint8_t)URDOS_ELF_WAITING_RESTORE || urdos_elf_interrupted(status) || status == (uint8_t)URDOS_ELF_UPGRADE_COMPLETED ||
                  status == 0x00u);
            CHECK(entry_of(PKG_OBJECTS, &e));
            if (status == (uint8_t)URDOS_ELF_WAITING_RESTORE) {
                CHECK(!instance_entry(&inst));
                none++;
            } else if (status == 0x00u) {
                CHECK(instance_entry(&inst));
                done++;
            } else {
                if (status == (uint8_t)URDOS_ELF_UPGRADE_COMPLETED) {
                    CHECK(instance_entry(&inst));
                }
                midway++;
            }
            sw = (status == 0x00u) ? 0x9000u : elf(0x02u, NULL, 0u);
        }
        if (sw != 0x9000u || status_now() != end) {
            CHECK(false);
            printf("  elf upgrade, %s, %s: after a cut at operation %lu (style %u), status %02X, the session does not go on to its end (%04X)\n",
                   test_backing_name(backing), NAMES[what], (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total), status, sw);
            return;
        }
        if (what == 1u) {
            CHECK(instance_entry(&inst) && inst.life_cycle == 0x07u);
        } else {
            CHECK(!entry_of(PKG_OBJECTS, &e) && !instance_entry(&inst));
        }
        CHECK(!card_flash.violation);
    }
    CHECK(none > 0u && done > 0u);
    printf("elf upgrade, %s, %s: the power cut at each of %lu flash operations in 3 styles: %u times no step taken, %u times midway "
           "(resumed), %u times done whole\n",
           test_backing_name(backing), NAMES[what], total, none, midway, done);
    urdos_elf_upgrade_switch(false);
}

/* The patched version load_version() makes, for load_prefix(). */
static const uint8_t *version_of(fx_id package, uint8_t up)
{
    (void)fx_version_up(fx_octets(package), fx_size(package), up, patched, sizeof(patched));
    return patched;
}

/*
 * The power cut at each flash operation of the other writing phases, `what` 2: [recovery] in WAITING_EXECUTABLE_LOAD_FILE
 * (clause 3.2.4.2); 3: [abort] in the Restore Phase (page 18: the new version deleted); 4: the last LOAD of the new version
 * in a session with option b3 (the Loading Phase's status and the Restore Phase in the LOAD's command). After each the card
 * starts with the session where the cut left it and goes on to the phase's end.
 */
static void test_power_phase(test_backing backing, unsigned what)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static urdos_elf_record rec;
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static const char *const NAMES[6] = { "", "", "[recovery]", "[abort] in the Restore Phase", "the last LOAD with option b3",
                                          "[resume] with a new version that does not conform (the Recovery Procedure by itself)" };
    uint8_t lib[URDOS_APPLET_AID_MAX];
    uint8_t lib_len = package_aid(PKG_FWLIB, lib);
    unsigned want = (what == 5u) ? 0x6203u : 0x9000u;
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    unsigned long total = 0u;
    unsigned long cut;
    unsigned none = 0u;
    unsigned midway = 0u;
    unsigned done = 0u;
    bool kept = false;
    unsigned sw;

    urdos_elf_upgrade_switch(true);
    if (!session_card(backing)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    if (what == 5u) {
        /* The library as the new version (clause 3.2.4.1: none of the old modules), loaded: WAITING_RESTORE. */
        uint8_t d[64];
        size_t len = request(d, elf_aid, elf_aid_len, lib, lib_len, -1, -1);

        CHECK_EQ_U(elf(0x01u, d, len), 0x9000u);
        CHECK_EQ_U(load_package(&scp80, PKG_FWLIB), 0x9000u);
        CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
    } else {
        CHECK_EQ_U(start_one((what == 4u) ? 0x04 : -1), 0x9000u);
    }
    if (what == 3u) {
        /* The record as a cut in the Restore Phase leaves it, the new version there. */
        CHECK_EQ_U(load_version(&scp80, PKG_OBJECTS, 1u), 0x9000u);
        CHECK(urdos_elf_record_read(&card, &rec));
        rec.status = (uint8_t)URDOS_ELF_INTERRUPTED_RESTORE;
        rec.step = (uint8_t)URDOS_ELF_STEP_RESTORE;
        test_work_begins();
        CHECK(urdos_elf_record_write(&card, &rec));
        test_work_ends();
    }
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    for (cut = 0u; cut <= 3u * 4096u; cut++) {
        urdos_load_file_record e;
        urdos_applet_record inst;
        uint8_t status;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        if (what == 4u) {
            CHECK_EQ_U(load_prefix(&scp80, version_of(PKG_OBJECTS, 1u), fx_size(PKG_OBJECTS)), 0x9000u);
        }
        card_flash.ops = 0u;
        if (cut != 0u) {
            card_flash.cut_at = (cut - 1u) % total + 1u;
            card_flash.style = styles[(cut - 1u) / total];
            card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        }
        sw = (what == 2u)   ? elf_kept(0x03u, NULL, 0u, &kept)
             : (what == 3u) ? elf_kept(0x04u, NULL, 0u, &kept)
             : (what == 5u) ? elf_kept(0x02u, NULL, 0u, &kept)
                            : load_last_kept(&scp80, &kept);
        if (cut == 0u) {
            /* The run without a cut: the phase whole, and how many flash operations it takes. */
            CHECK_EQ_U(sw, want);
            CHECK(kept);
            total = card_flash.ops;
            CHECK(total >= 2u);
            if (total < 2u) {
                break;
            }
            continue;
        }
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        status = status_now();
        if (what == 2u) {
            /* One step: the record at WAITING_RESTORE_FAILED or as it was; the old ELF is to be loaded again. */
            CHECK(!entry_of(PKG_OBJECTS, &e) && !instance_entry(&inst));
            if (status == (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE) {
                none++;
                sw = elf(0x03u, NULL, 0u);
            } else {
                CHECK_EQ_U(status, (uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED);
                done++;
                sw = 0x9000u;
            }
            CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED);
        } else if (what == 3u) {
            /* The new version there while the session is; with the session gone, gone too. */
            CHECK(entry_of(PKG_OBJECTS, &e) == (status != 0x00u));
            CHECK(!instance_entry(&inst));
            if (status == (uint8_t)URDOS_ELF_INTERRUPTED_RESTORE) {
                none++;
                sw = elf(0x04u, NULL, 0u);
            } else if (status == 0x00u) {
                done++;
                sw = 0x9000u;
            } else {
                midway++;
                sw = elf(0x04u, NULL, 0u);
            }
            CHECK_EQ_U(status_now(), 0x00u);
            CHECK(!entry_of(PKG_OBJECTS, &e));
        } else if (what == 5u) {
            /* The library there while the Recovery Procedure has not run; gone once it has (WAITING_RESTORE_FAILED). */
            if (status == (uint8_t)URDOS_ELF_WAITING_RESTORE) {
                CHECK(entry_of(PKG_FWLIB, &e));
                none++;
                sw = elf(0x02u, NULL, 0u);
            } else if (status == (uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED) {
                CHECK(!entry_of(PKG_FWLIB, &e));
                done++;
                sw = want;
            } else {
                midway++;
                sw = elf(0x02u, NULL, 0u);
            }
            CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED);
            CHECK(!entry_of(PKG_FWLIB, &e) && !entry_of(PKG_OBJECTS, &e) && !instance_entry(&inst));
        } else {
            /* No new version (the LOAD not kept: loaded again), or the Restore Phase where the cut left it ([resume]). */
            if (status == (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE) {
                CHECK(!entry_of(PKG_OBJECTS, &e) && !instance_entry(&inst));
                none++;
                sw = load_version(&scp80, PKG_OBJECTS, 1u);
            } else if (status == (uint8_t)URDOS_ELF_UPGRADE_COMPLETED) {
                done++;
                sw = 0x9000u;
            } else {
                CHECK(status == (uint8_t)URDOS_ELF_WAITING_RESTORE || urdos_elf_interrupted(status));
                CHECK(entry_of(PKG_OBJECTS, &e));
                midway++;
                sw = elf(0x02u, NULL, 0u);
            }
            CHECK(status_now() == (uint8_t)URDOS_ELF_UPGRADE_COMPLETED || status_now() == 0x00u);
            CHECK(entry_of(PKG_OBJECTS, &e) && e.minor == 1u);
            CHECK(instance_entry(&inst) && inst.life_cycle == 0x07u);
        }
        if (sw != want) {
            CHECK(false);
            printf("  elf upgrade, %s, %s: after a cut at operation %lu (style %u), status %02X, the phase does not go on to its end (%04X)\n",
                   test_backing_name(backing), NAMES[what], (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total), status, sw);
            return;
        }
        CHECK(!card_flash.violation);
        if (cut == 3u * total) {
            break;
        }
    }
    CHECK(none > 0u && done > 0u);
    printf("elf upgrade, %s, %s: the power cut at each of %lu flash operations in 3 styles: %u times no step taken, %u times midway "
           "(resumed), %u times done whole\n",
           test_backing_name(backing), NAMES[what], total, none, midway, done);
    urdos_elf_upgrade_switch(false);
}

/*
 * A489: a session whose owner's profile is deleted, or emptied by an eUICC memory reset, goes with it
 * (core/src/platform.c drop); one of another slot or of the ISD-A stays. The owner is where the platform reads it
 * (urdos/platform.h URDOS_PLATFORM_ELF_OWNER_AT). A scheduled b8 resumption with the record gone does nothing.
 */
static bool elf_item_there(void)
{
    static uint8_t raw[URDOS_ELF_RECORD_OCTETS];
    size_t len = 0u;

    return urdos_platform_get(test_card_platform(), URDOS_PLATFORM_ELF_UPGRADE, raw, sizeof(raw), &len) && len != 0u;
}

static void owner_record(uint16_t owner)
{
    static urdos_elf_record rec;

    memset(&rec, 0, sizeof(rec));
    rec.status = (uint8_t)URDOS_ELF_INTERRUPTED_SAVING;
    rec.options = URDOS_ELF_OPTION_AUTO_RESUME;
    rec.owner = owner;
    rec.platform = owner == ISDA;
    test_work_begins();
    CHECK(urdos_elf_record_write(&card, &rec));
    test_work_ends();
}

static void test_owner_gone(void)
{
    static const uint16_t owners[3] = { TEST_SLOT_SECOND, 0u, ISDA };
    static uint8_t raw[URDOS_ELF_RECORD_OCTETS];
    size_t len = 0u;
    unsigned i;

    urdos_elf_upgrade_switch(true);
    /* The profile of the second slot deleted (disabled, as DeleteProfile needs it): its session goes, another's stays. */
    for (i = 0u; i < 3u; i++) {
        fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
        owner_record(owners[i]);
        CHECK(urdos_platform_get(test_card_platform(), URDOS_PLATFORM_ELF_UPGRADE, raw, sizeof(raw), &len) &&
              len > URDOS_PLATFORM_ELF_OWNER_AT + 1u && raw[URDOS_PLATFORM_ELF_OWNER_AT] == (uint8_t)(owners[i] >> 8) &&
              raw[URDOS_PLATFORM_ELF_OWNER_AT + 1u] == (uint8_t)owners[i]);
        test_work_begins();
        CHECK_EQ_U(urdos_platform_profile_drop(test_card_platform(), TEST_SLOT_SECOND), URDOS_PLATFORM_OK);
        test_work_ends();
        CHECK_EQ_U(elf_item_there(), owners[i] != TEST_SLOT_SECOND);
        CHECK(power_cycle());
        CHECK_EQ_U(elf_item_there(), owners[i] != TEST_SLOT_SECOND);
        /* b8 scheduled by that start for the session that stayed (INTERRUPTED_SAVING), none for the one that went. */
        CHECK_EQ_U(urdos_elf_resumption_due(), owners[i] != TEST_SLOT_SECOND);
    }
    /* Scheduled, then the record dropped before the next command: the resumption finds nothing and does nothing. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    owner_record(TEST_SLOT_SECOND);
    CHECK(power_cycle());
    CHECK(urdos_elf_resumption_due());
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_drop(test_card_platform(), TEST_SLOT_SECOND), URDOS_PLATFORM_OK);
    test_work_ends();
    urdos_elf_before_command(&card, 0xA4u);
    CHECK(!urdos_elf_resumption_due() && !elf_item_there());
    /* A real session of the enabled profile (slot 0), then an eUICC memory reset that deletes it: the session goes too. */
    if (session_card(TEST_ON_SLICE_PAGE)) {
        CHECK_EQ_U(start_one(-1), 0x9000u);
        CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
        /* [start] again: '6900', the session there (Table 4-10). */
        CHECK_EQ_U(start_one(-1), 0x6900u);
        CHECK_EQ_U(run_hex("80AA000005A903830107"), 0x9000u);
        CHECK_EQ_U(run_hex("00A4040010A0000005591010FFFFFFFF8900000100"), 0x6127u);
        CHECK_EQ_U(run_hex("80E2910007BF340482020780"), 0x6106u);
        CHECK_EQ_U(run_hex("00C0000006"), 0x9000u);
        CHECK(data_is("BF3403800100"));
        CHECK(!elf_item_there());
        CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_NO_UPGRADE_SESSION);
    }
    urdos_elf_upgrade_switch(false);
    printf("A489: an ELF upgrade session goes with its owner's profile (DeleteProfile's drop, an eUICC memory reset); another "
           "slot's and the ISD-A's stay\n");
}


/* ==== the Upgrade API (Annex A) observed by the test applet's two versions, and Annex B's sequences with it ==== */

/* The applet's load file AID (FX_UPG_OLD's and FX_UPG_NEW's); its module and instance the AID with '01'. */
static const uint8_t UPG_AID[8] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x54u, 0x55u };
/* The applet's modes (its MODE_*, as the runtime's test applet keeps them). */
#define MODE_NOMINAL 0u
#define MODE_SAVE_THROWS 1u
#define MODE_SAVE_NULL 2u
#define MODE_SAVE_CUSTOM 3u
#define MODE_CLEANUP_THROWS 4u
#define MODE_RESTORE_THROWS 5u
#define MODE_SAVE_CUSTOM_ARRAY 6u
/* What the old version's onSave() found of the API in the Saving Phase, all eight bits (v1 onSave's probes). */
#define SAVED_PROBES 0xFFu
/* What the new version's onRestore() found in the Restore Phase, all eight bits (v2 onRestore's probes). */
#define RESTORE_PROBES 0xFFu
/* The new version's flags: install() upgrading with the LV bArray, onRestore() upgrading, the old AID, restored, consolidated,
 * createElement '6985' in onConsolidate(). */
#define NEW_FLAGS 0x7Fu
/* The new version's further probes: write(Object) '6985' in the Restore Phase, a raw byte 2 read by readBoolean() as true,
 * canReadObject() 0 for an Element with room for a reference and none written: checkPreviousPackageAID()
 * false for an AID of the old one's length that is not it. */
#define MORE_PROBES 0x0Fu

/* The old version loaded by the MNO-SD and its instance installed (AID1 of the module), nothing selected. */
static bool api_card(test_backing backing)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO);

    card_with(backing, false);
    elf_aid_len = (uint8_t)sizeof(UPG_AID);
    memcpy(elf_aid, UPG_AID, sizeof(UPG_AID));
    module_aid_len = (uint8_t)(sizeof(UPG_AID) + 1u);
    memcpy(module_aid, UPG_AID, sizeof(UPG_AID));
    module_aid[sizeof(UPG_AID)] = 0x01u;
    /* The packages the applet imports first (the library and the second applet's), then the applet. */
    if (load_octets(&mno, FX(UPG_LIB)) != 0x9000u || load_octets(&mno, FX(UPG_SRV)) != 0x9000u ||
        load_octets(&mno, FX(UPG_OLD)) != 0x9000u || install_instance() != 0x9000u) {
        CHECK(false);
        return false;
    }
    return true;
}

/*
 * The applet's command '80' `ins` `p1` `p2` through the card's command frame after a SELECT of the instance, its data in
 * `data` (*len octets), then the selection as it was so that no instance of the ELF stays selected (page 11). The status word.
 */
static unsigned app(uint8_t ins, uint8_t p1, uint8_t p2, uint8_t *data, size_t *len)
{
    uint8_t apdu[24];
    uint8_t rsp[300];
    size_t n;
    unsigned sw = 0u;
    urdos_selection kept_sel = card.sel;

    *len = 0u;
    apdu[0] = 0x00u;
    apdu[1] = 0xA4u;
    apdu[2] = 0x04u;
    apdu[3] = 0x00u;
    apdu[4] = module_aid_len;
    memcpy(&apdu[5], module_aid, module_aid_len);
    n = urdos_card_apdu(&card, apdu, 5u + module_aid_len, rsp, sizeof(rsp));
    if (n < 2u || rsp[n - 2u] != 0x90u) {
        card.sel = kept_sel;
        return n >= 2u ? (((unsigned)rsp[n - 2u] << 8) | rsp[n - 1u]) : 0u;
    }
    apdu[0] = 0x80u;
    apdu[1] = ins;
    apdu[2] = p1;
    apdu[3] = p2;
    apdu[4] = 0x00u;
    n = urdos_card_apdu(&card, apdu, 5u, rsp, sizeof(rsp));
    sw = n >= 2u ? (((unsigned)rsp[n - 2u] << 8) | rsp[n - 1u]) : 0u;
    if ((sw & 0xFF00u) == 0x6C00u) {
        apdu[4] = (uint8_t)sw;
        n = urdos_card_apdu(&card, apdu, 5u, rsp, sizeof(rsp));
        sw = n >= 2u ? (((unsigned)rsp[n - 2u] << 8) | rsp[n - 1u]) : 0u;
    }
    if ((sw & 0xFF00u) == 0x6100u) {
        const uint8_t get[5] = { 0x00u, 0xC0u, 0x00u, 0x00u, (uint8_t)sw };

        n = urdos_card_apdu(&card, get, sizeof(get), rsp, sizeof(rsp));
        sw = n >= 2u ? (((unsigned)rsp[n - 2u] << 8) | rsp[n - 1u]) : 0u;
    }
    if (n >= 2u && data != NULL) {
        memcpy(data, rsp, n - 2u);
        *len = n - 2u;
    }
    /* The selection as before (as test_session does): no instance of the ELF stays selected (page 11). */
    card.sel = kept_sel;
    return sw;
}

/* The instance's state ('30'): the old version's 11 octets, the new one's 17. */
static bool state_of_app(uint8_t *s, size_t want)
{
    size_t len = 0u;

    return app(0x30u, 0x00u, 0x00u, s, &len) == 0x9000u && len == want;
}

/* An instance of the old version with its counter and data set and the mode given. */
static bool api_ready(test_backing backing, uint8_t mode)
{
    size_t len = 0u;

    if (!api_card(backing)) {
        return false;
    }
    CHECK_EQ_U(app(0x20u, 0x12u, 0x34u, NULL, &len), 0x9000u);
    CHECK_EQ_U(app(0x50u, mode, 0x00u, NULL, &len), 0x9000u);
    return true;
}

/* The new version's state after a restore of the nominal saved data: what each Annex A method gave (the new version's '30'). */
static void new_state_nominal(uint8_t mode, uint8_t flags)
{
    uint8_t s[32];

    CHECK(state_of_app(s, 17u));
    CHECK(s[0] == 0x12u && s[1] == 0x34u);                             /* the counter, a short of the primitive data */
    CHECK(s[2] == 0x12u && s[3] == 0x34u && s[4] == 0x00u && s[5] == 0x77u); /* the byte array saved as an object, onCleanup's mark */
    CHECK(s[6] == 0x11u && s[7] == 0x22u && s[8] == 0x33u);            /* the custom Node through its own Element, now a Pair */
    CHECK_EQ_U(s[9], mode);
    CHECK_EQ_U(s[10], SAVED_PROBES);
    CHECK_EQ_U(s[11], RESTORE_PROBES);
    CHECK_EQ_U(s[12], flags);
    CHECK(s[13] == 0x01u && s[14] == 0x00u);                           /* getPreviousPackageVersion: 1.0 */
    CHECK_EQ_U(s[15], 0x00u);                                         /* isUpgrading() in process(): false */
    CHECK_EQ_U(s[16], MORE_PROBES);
}

/*
 * Annex A in a whole session (B.1 with the listener; A.1.1 to A.2.3): outside a session the API's refusals; onSave() maps
 * the instance to a MappedElement and saves a byte array, a custom object through a second Element and the Non-Null
 * Reference; onCleanup() marks the array; the Deletion Sequence keeps the saved objects (page 13) and a collection in the
 * Loading Phase leaves them (page 12); the new version's install() and onRestore() read them back in its own classes, with
 * the ownership given to the new instance (page 17), and onConsolidate() runs.
 */
static void test_api_session(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    static urdos_elf_record rec;
    uint8_t s[32];
    size_t len = 0u;
    urdos_applet_record inst;

    urdos_elf_upgrade_switch(true);
    if (!api_ready(TEST_ON_SLICE_PAGE, MODE_NOMINAL)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    /* Outside a session: createElement, getPreviousPackageVersion, checkPreviousPackageAID,
     * matchMappedElement '6985' (the javadoc), isUpgrading false, nonNullReference one object. */
    CHECK_EQ_U(app(0x40u, 0x00u, 0x00u, s, &len), 0x9000u);
    CHECK(len == 1u && s[0] == 0x3Fu);
    CHECK(state_of_app(s, 11u));
    CHECK(s[0] == 0x12u && s[1] == 0x34u && s[6] == 0x11u && s[10] == 0x00u);
    /* [start]: the Saving Phase; the root kept in the record, the old ELF and its instance gone. */
    CHECK_EQ_U(start_one(-1), 0x9000u);
    CHECK(status_only((uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE));
    CHECK(urdos_elf_record_read(&card, &rec));
    CHECK(rec.saved_count == 1u && rec.saved[0].root != 0u);
    {
        uint16_t root = 0u;

        CHECK(urdos_elf_saved_root(&card, rec.owner, 0u, &root) && root == rec.saved[0].root);
        CHECK(!urdos_elf_saved_root(&card, rec.owner, 1u, &root));
        CHECK(!urdos_elf_saved_root(&card, (uint16_t)(rec.owner + 1u), 0u, &root));
    }
    CHECK(!instance_entry(&inst));
    /* Page 12: a collection of the heap in the Loading Phase leaves what was saved (the runtime holds the roots). */
    test_work_begins();
    CHECK_EQ_U(urdos_applet_rt_saved(&card, rec.owner, URDOS_APPLET_SAVED_COLLECT, NULL, 0u, NULL, 0u, 0u, 0u), URDOS_APPLET_SAVED_OK);
    test_work_ends();
    /* The new version, then [resume]: the Restore Phase whole. */
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_NEW)), 0x9000u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
    CHECK(status_only((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
    CHECK(instance_entry(&inst));
    new_state_nominal(MODE_NOMINAL, NEW_FLAGS);
    /* The session over: no root is held any more. */
    {
        uint16_t root = 0u;

        CHECK(!urdos_elf_saved_root(&card, MNO, 0u, &root));
    }
    urdos_elf_upgrade_switch(false);
}

/*
 * The Saving Phase's endings by the applet (pages 12 and 13, Table 4-10): onSave() throws ('6400'); a custom object saved,
 * directly or as an array of custom objects ('6410', detected at the end of the Cleanup Sequence, onCleanup() run); each
 * leaves the old ELF and its instance as they were. onSave() returning null and onCleanup() throwing go on (page 13:
 * "caught and ignored"): a null root, which the new version's onRestore() is given.
 */
static void test_api_saving_ends(void)
{
    static const struct {
        uint8_t mode;
        unsigned sw;
        uint8_t mark; /* data[3] after: onCleanup() ran */
    } CASES[] = {
        { MODE_SAVE_THROWS, 0x6400u, 0x00u },
        { MODE_SAVE_CUSTOM, 0x6410u, 0x77u },
        { MODE_SAVE_CUSTOM_ARRAY, 0x6410u, 0x77u },
    };
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    uint8_t s[32];
    size_t i;

    urdos_elf_upgrade_switch(true);
    for (i = 0u; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        urdos_applet_record inst;

        if (!api_ready(TEST_ON_SLICE_PAGE, CASES[i].mode)) {
            break;
        }
        CHECK_EQ_U(start_one(-1), CASES[i].sw);
        CHECK_EQ_U(status_now(), 0x00u);
        CHECK(instance_entry(&inst));
        CHECK(state_of_app(s, 11u));
        CHECK(s[0] == 0x12u && s[1] == 0x34u && s[5] == CASES[i].mark && s[6] == 0x11u && s[9] == CASES[i].mode);
    }
    /* onSave() returns null: the session goes on; the new version's onRestore(null). */
    if (api_ready(TEST_ON_SLICE_PAGE, MODE_SAVE_NULL)) {
        CHECK_EQ_U(start_one(-1), 0x9000u);
        CHECK_EQ_U(load_octets(&scp80, FX(UPG_NEW)), 0x9000u);
        CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
        CHECK(status_only((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
        CHECK(state_of_app(s, 17u));
        CHECK(s[0] == 0x00u && s[1] == 0x00u && (s[12] & 0x80u) != 0u && (s[12] & 0x10u) == 0u && (s[12] & 0x20u) != 0u);
    }
    /* onCleanup() throws: ignored, the session goes on whole. */
    if (api_ready(TEST_ON_SLICE_PAGE, MODE_CLEANUP_THROWS)) {
        CHECK_EQ_U(start_one(-1), 0x9000u);
        CHECK_EQ_U(load_octets(&scp80, FX(UPG_NEW)), 0x9000u);
        CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
        CHECK(status_only((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
        new_state_nominal(MODE_CLEANUP_THROWS, NEW_FLAGS);
    }
    urdos_elf_upgrade_switch(false);
}

/*
 * B.3 with an applet's failure (page 44; clause 3.2.4.2): the new version's onRestore() throws, '6200' and the Recovery
 * Procedure (the new version and its instance deleted, the saved data kept, WAITING_RESTORE_FAILED); the old version
 * loaded again, [resume]: its onRestore() restores from the same saved data, '6201' (Table 4-10).
 */
static void test_api_recovery(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_applet_record inst;
    uint8_t s[32];

    urdos_elf_upgrade_switch(true);
    if (!api_ready(TEST_ON_SLICE_PAGE, MODE_RESTORE_THROWS)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK_EQ_U(start_one(-1), 0x9000u);
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_NEW)), 0x9000u);
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x6200u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED);
    CHECK(!instance_entry(&inst));
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_OLD)), 0x9000u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x6201u);
    CHECK(instance_entry(&inst));
    CHECK(state_of_app(s, 11u));
    CHECK(s[0] == 0x12u && s[1] == 0x34u && s[5] == 0x77u && s[6] == 0x11u && s[7] == 0x22u && s[8] == 0x33u);
    CHECK(s[9] == MODE_RESTORE_THROWS && s[10] == 0x5Au);
    urdos_elf_upgrade_switch(false);
}

/* [abort] in the Restore Phase's waiting (page 15): the session and the saved data gone, the collector run; the card goes on. */
static void test_api_abort(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_applet_record inst;
    uint16_t root = 0u;

    urdos_elf_upgrade_switch(true);
    if (!api_ready(TEST_ON_SLICE_PAGE, MODE_NOMINAL)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK_EQ_U(start_one(-1), 0x9000u);
    CHECK(urdos_elf_saved_root(&card, MNO, 0u, &root));
    CHECK_EQ_U(elf(0x04u, NULL, 0u), 0x9000u);
    CHECK_EQ_U(status_now(), 0x00u);
    CHECK(!urdos_elf_saved_root(&card, MNO, 0u, &root));
    /* With the saved objects collected the new version installs as any load file. */
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_NEW)), 0x9000u);
    CHECK_EQ_U(install_instance(), 0x9000u);
    CHECK(instance_entry(&inst));
    urdos_elf_upgrade_switch(false);
}

/*
 * The power cut at each flash operation of the session with the test applet, in three styles (`what` 0: [start], the
 * Saving Phase with its Elements, the parking and the deletion; 1: [resume], the Restore Phase with the ownership given and
 * onRestore() reading). After each cut the session goes on ([start] again, or [resume]) to its end, and the new version's
 * instance shows every saved value: no saved object is lost or half given at any commit point.
 */
static void test_api_power(test_backing backing, unsigned what)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    uint8_t d[64];
    size_t len;
    unsigned long total;
    unsigned long cut;
    unsigned resumed = 0u;
    bool kept = false;
    uint8_t p1 = (what == 0u) ? 0x01u : 0x02u;

    urdos_elf_upgrade_switch(true);
    if (!api_ready(backing, MODE_NOMINAL)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, -1);
    if (what == 1u) {
        CHECK_EQ_U(elf(0x01u, d, len), 0x9000u);
        CHECK_EQ_U(load_octets(&scp80, FX(UPG_NEW)), 0x9000u);
        len = 0u;
    }
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    place_give();
    card_flash.ops = 0u;
    (void)elf_kept(p1, d, len, &kept);
    CHECK(kept);
    total = card_flash.ops;
    CHECK(total >= 2u);
    for (cut = 1u; cut <= total * 3u; cut++) {
        uint8_t status;
        unsigned sw = 0x9000u;
        int guard;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        (void)elf_kept(p1, d, len, &kept);
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        /* On to the end: [start] again with no session, [resume] while interrupted, the new version when it waits for it. */
        for (guard = 0; guard < 6 && sw == 0x9000u; guard++) {
            status = status_now();
            if (status == 0x00u) {
                /* No session: the cut came before [start] kept one (once), or the session is over. */
                if (what == 1u || guard > 0) {
                    break;
                }
                sw = elf(0x01u, d, len);
            } else if (status == (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE) {
                sw = load_octets(&scp80, FX(UPG_NEW));
            } else if (status == (uint8_t)URDOS_ELF_UPGRADE_COMPLETED) {
                sw = elf(0x08u, NULL, 0u);
                break;
            } else {
                resumed++;
                sw = elf(0x02u, NULL, 0u);
            }
        }
        if (sw != 0x9000u || status_now() != 0x00u) {
            CHECK(false);
            printf("  elf upgrade API, %s, %s: after a cut at operation %lu (style %u) the session does not end (%04X, status %02X)\n",
                   test_backing_name(backing), what == 0u ? "[start]" : "[resume]", (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total), sw,
                   status_now());
            return;
        }
        new_state_nominal(MODE_NOMINAL, NEW_FLAGS);
        CHECK(!card_flash.violation);
        if (urdos_test_failures > 0) {
            return;
        }
    }
    printf("elf upgrade API, %s, %s: the power cut at each of %lu flash operations in 3 styles, the saved data whole every time (%u resumed)\n",
           test_backing_name(backing), what == 0u ? "[start] (Elements, parking, deletion)" : "[resume] (ownership given, onRestore)", total, resumed);
    urdos_elf_upgrade_switch(false);
}

void test_elf_upgrade_api(void);
void test_elf_upgrade_api(void)
{
    test_api_session();
    test_api_saving_ends();
    test_api_recovery();
    test_api_abort();
    test_api_power(TEST_ON_SLICE_PAGE, 0u);
    test_api_power(TEST_ON_SLICE_SECTOR, 0u);
    test_api_power(TEST_ON_SLICE_PAGE, 1u);
    test_api_power(TEST_ON_SLICE_SECTOR, 1u);
}

void test_elf_upgrade(void);
void test_elf_upgrade(void)
{
    test_elf_tables();
    test_p1();
    test_record();
    test_refusals();
    test_session();
    test_recovery();
    test_nonconforming();
    test_two_elfs();
    test_auto_restore();
    test_abort();
    test_auto_resume();
    test_power(TEST_ON_SLICE_PAGE, 0u);
    test_power(TEST_ON_SLICE_SECTOR, 0u);
    test_power(TEST_ON_SLICE_PAGE, 1u);
    test_power(TEST_ON_SLICE_SECTOR, 1u);
    test_power_phase(TEST_ON_SLICE_PAGE, 2u);
    test_power_phase(TEST_ON_SLICE_SECTOR, 2u);
    test_power_phase(TEST_ON_SLICE_PAGE, 3u);
    test_power_phase(TEST_ON_SLICE_SECTOR, 3u);
    test_power_phase(TEST_ON_SLICE_PAGE, 4u);
    test_power_phase(TEST_ON_SLICE_SECTOR, 4u);
    test_power_phase(TEST_ON_SLICE_PAGE, 5u);
    test_power_phase(TEST_ON_SLICE_SECTOR, 5u);
    test_owner_gone();
}

/*
 * ==== rows A481 to A494: the remaining cases, A485 and A488 among them ====
 */

/* A supplementary domain made on the card of a session, associated with itself, PERSONALIZED, with the privileges given. */
static void ssd_made(uint8_t index, const uint8_t *aid, size_t aid_len, uint8_t p0, uint8_t p1, uint8_t p2)
{
    urdos_sd sd;

    memset(&sd, 0, sizeof(sd));
    sd.aid_len = (uint8_t)aid_len;
    memcpy(sd.aid, aid, aid_len);
    sd.privileges[0] = p0;
    sd.privileges[1] = p1;
    sd.privileges[2] = p2;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    sd.associated = index;
    test_work_begins();
    CHECK_EQ_U(urdos_sd_create(card.fs, index, &sd), URDOS_FS_OK);
    test_work_ends();
}

/* MANAGE ELF UPGRADE from `domain` in an authenticated SCP03 session. */
static unsigned elf_from(uint8_t domain, uint8_t p1, const uint8_t *data, size_t len)
{
    urdos_sd_call c = call_of(URDOS_SD_BY_SCP03, domain);

    return command(urdos_sd_manage_elf_upgrade, &c, 0xEAu, p1, 0x00u, data, len);
}

/* DELETE [card content] of `aid` with P2 `p2` from `domain` (SCP80, its own keys). */
static unsigned delete_from(uint8_t domain, uint8_t p2, const uint8_t *aid, size_t aid_len)
{
    urdos_sd_call c = call_of(URDOS_SD_BY_SCP80, domain);
    uint8_t d[2u + URDOS_APPLET_AID_MAX];

    d[0] = 0x4Fu;
    d[1] = (uint8_t)aid_len;
    memcpy(&d[2], aid, aid_len);
    return command(urdos_sd_delete, &c, 0xE4u, 0x00u, p2, d, 2u + aid_len);
}

/* The domain at `index` there. */
static bool domain_there(uint8_t index)
{
    urdos_sd sd;

    return urdos_sd_read(card.fs, index, &sd);
}

/* The second applet's load file (FX_UPG_SRV) and its module, the AID of its instances. */
static const uint8_t SRV_PKG[8] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x53u, 0x53u };
static const uint8_t SRV_MODULE[9] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x53u, 0x53u, 0x01u };

/* A load file of `octets` with its own minor version raised by `up` (as load_version). */
static unsigned load_minor(const urdos_sd_call *call, const uint8_t *octets, size_t size, uint8_t up)
{
    if (!fx_version_up(octets, size, up, patched, sizeof(patched))) {
        return 0u;
    }
    return load_octets(call, patched, size);
}

/*
 * A session card whose applet package (the second applet's, the smallest with an applet, so that the store of the tests
 * has room for a version again beside a supplementary domain) is associated with the supplementary domain SSD_AM
 * (Authorized Management, Self-Removal) and loaded by it over SCP03 (no OTA counter of its), an instance of its module
 * installed by it; with `plain`, an unrelated domain SSD_PLAIN (Authorized Management).
 */
static bool domain_session_card(test_backing backing, bool plain)
{
    urdos_sd_call am = call_of(URDOS_SD_BY_SCP03, SSD_AM);
    urdos_load_file_record e;

    card_with(backing, false);
    ssd_made(SSD_AM, SSD_AID, sizeof(SSD_AID), 0x80u, 0x40u, 0x04u);
    if (plain) {
        ssd_made(SSD_PLAIN, SSD_PLAIN_AID, sizeof(SSD_PLAIN_AID), 0x80u, 0x40u, 0x00u);
    }
    elf_aid_len = (uint8_t)sizeof(SRV_PKG);
    memcpy(elf_aid, SRV_PKG, sizeof(SRV_PKG));
    module_aid_len = (uint8_t)sizeof(SRV_MODULE);
    memcpy(module_aid, SRV_MODULE, sizeof(SRV_MODULE));
    if (load_octets(&am, FX(UPG_SRV)) != 0x9000u || !urdos_elf_load_file(&card, 0u, SRV_PKG, sizeof(SRV_PKG), &e)) {
        CHECK(false);
        return false;
    }
    CHECK(e.sd_aid_len == sizeof(SSD_AID) && memcmp(e.sd_aid, SSD_AID, sizeof(SSD_AID)) == 0);
    if (install_instance_by(SSD_AM) != 0x9000u) {
        CHECK(false);
        return false;
    }
    return true;
}

/*
 * A483, A487: clause 3.2.1 (page 11), "It shall not be possible to delete a Security Domain that is associated with any
 * of the ELFs and/or Application instances involved ... Other unrelated Security Domains may still be deleted": DELETE
 * of the old ELF's domain ('00'), of its hierarchy ('40') and its Self-Removal ('20') refused '6985' through the
 * session; the unrelated domain deleted; the domain deleted once the session ended. Without the session each of the
 * three goes on to its own checks, which give other words (the hierarchy of an ELF's domain, a domain with an ELF).
 */
static void test_domain_deletion(void)
{
    uint8_t d[64];
    size_t len;

    urdos_elf_upgrade_switch(true);
    if (!domain_session_card(TEST_ON_SLICE_PAGE, true)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, -1);
    CHECK_EQ_U(elf_from(SSD_AM, 0x01u, d, len), 0x9000u);
    CHECK(status_only((uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE));
    /* In the Loading Phase nothing is associated with SSD_AM any more but the session's ELF: each deletion refused. */
    CHECK_EQ_U(delete_from(MNO, 0x00u, SSD_AID, sizeof(SSD_AID)), 0x6985u);
    CHECK_EQ_U(delete_from(MNO, 0x40u, SSD_AID, sizeof(SSD_AID)), 0x6985u);
    CHECK_EQ_U(delete_from(SSD_AM, 0x20u, SSD_AID, sizeof(SSD_AID)), 0x6985u);
    CHECK(domain_there(SSD_AM));
    /* P2 '80' names a load file alone: '6A80' as before, the session or not. */
    CHECK_EQ_U(delete_from(MNO, 0x80u, SSD_AID, sizeof(SSD_AID)), 0x6A80u);
    /* "Other unrelated Security Domains may still be deleted." */
    CHECK_EQ_U(delete_from(MNO, 0x00u, SSD_PLAIN_AID, sizeof(SSD_PLAIN_AID)), 0x9000u);
    CHECK(!domain_there(SSD_PLAIN));
    /* [abort] in the Loading Phase: the session gone, the domain is any domain again (its Self-Removal deletes it). */
    CHECK_EQ_U(elf_from(SSD_AM, 0x04u, NULL, 0u), 0x9000u);
    CHECK_EQ_U(status_now(), 0x00u);
    CHECK_EQ_U(delete_from(SSD_AM, 0x20u, SSD_AID, sizeof(SSD_AID)), 0x9000u);
    CHECK(!domain_there(SSD_AM));
    urdos_elf_upgrade_switch(false);
}

/* INSTALL [for install and make selectable] by `domain` of `module` of `elf` as `aid` with the privileges given (1 or 3 octets). */
static unsigned install_full(uint8_t domain, const uint8_t *elf_id, size_t elf_len, const uint8_t *module, size_t module_len, const uint8_t *aid,
                             size_t aid_len, const uint8_t *priv, size_t priv_len)
{
    urdos_sd_call c = call_of(URDOS_SD_BY_SCP80, domain);
    uint8_t d[96];
    size_t at = 0u;
    const uint8_t params[2] = { 0xC9u, 0x00u };

    at = put_lv(d, at, elf_id, elf_len);
    at = put_lv(d, at, module, module_len);
    at = put_lv(d, at, aid, aid_len);
    at = put_lv(d, at, priv, priv_len);
    at = put_lv(d, at, params, sizeof(params));
    d[at++] = 0x00u;
    return command(urdos_sd_install, &c, 0xE6u, 0x0Cu, 0x00u, d, at);
}

/* INSTALL with P1 `p1` by the MNO-SD of the hex-free data `d` (Tables 11-45 to 11-47). */
static unsigned install_role(uint8_t p1, const uint8_t *d, size_t len)
{
    urdos_sd_call c = call_of(URDOS_SD_BY_SCP80, MNO);

    return command(urdos_sd_install, &c, 0xE6u, p1, 0x00u, d, len);
}

/* Instance AIDs of the tests below that no package of theirs uses. */
static const uint8_t FRESH_AID[9] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x4Bu, 0x48u, 0x01u };

/*
 * A487, clause 3.4 (page 20), each refusal against its own check: while the session expects the instance AID1 (with Card
 * Reset, GPCS v2.4 Table 11-7), INSTALL [for install] from an unrelated ELF (the second applet's package, urdostest.upgsrv)
 * with AID1 itself and with Card Reset under another AID; [for extradition], [for registry update] and [for
 * personalization] of AID1; with the new version there, an instance of it under another AID. Each '6985'. Without the
 * session's checks each would go on: AID1 and Card Reset are free once the Deletion Sequence took the old instance, and
 * AID1 is not on the card ('6A88'). The unrelated installation goes through meanwhile ("Card Content Management
 * operations may be performed as usual"), and its ELF is deleted with it; after the session the new version's instance
 * installs as any. Final Application is refused by this card's privilege checks before ('6A80'): its row is not reached.
 */
static void test_install_refusals(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    static const uint8_t PRIV_NONE[1] = { 0x00u };
    static const uint8_t PRIV_RESET[1] = { 0x04u };
    static const uint8_t MNO_AID[8] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x00u, 0x00u, 0x00u };
    urdos_applet_record after;
    uint8_t d[64];
    size_t len;

    urdos_elf_upgrade_switch(true);
    card_with(TEST_ON_SLICE_PAGE, false);
    if (!applet_loaded() || load_octets(&scp80, FX(UPG_SRV)) != 0x9000u) {
        CHECK(false);
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK_EQ_U(install_full(MNO, elf_aid, elf_aid_len, module_aid, module_aid_len, module_aid, module_aid_len, PRIV_RESET, 1u), 0x9000u);
    len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, -1);
    CHECK_EQ_U(elf(0x01u, d, len), 0x9000u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
    CHECK(!instance_entry(&after));
    /* "Install an Application instance with the same AID as one of the Application instances expected to be created". */
    CHECK_EQ_U(install_full(MNO, SRV_PKG, sizeof(SRV_PKG), SRV_MODULE, sizeof(SRV_MODULE), module_aid, module_aid_len, PRIV_NONE, 1u), 0x6985u);
    /* "... with one of the following privileges if it shall be assigned to one of the Application instances expected". */
    CHECK_EQ_U(install_full(MNO, SRV_PKG, sizeof(SRV_PKG), SRV_MODULE, sizeof(SRV_MODULE), FRESH_AID, sizeof(FRESH_AID), PRIV_RESET, 1u), 0x6985u);
    /* An unrelated installation goes on as usual (page 20). */
    CHECK_EQ_U(install_full(MNO, SRV_PKG, sizeof(SRV_PKG), SRV_MODULE, sizeof(SRV_MODULE), FRESH_AID, sizeof(FRESH_AID), PRIV_NONE, 1u), 0x9000u);
    /* [for extradition] (Table 11-45), [for registry update] (11-46), [for personalization] (11-47) naming AID1. */
    len = 0u;
    len = put_lv(d, len, MNO_AID, sizeof(MNO_AID));
    d[len++] = 0x00u;
    len = put_lv(d, len, module_aid, module_aid_len);
    d[len++] = 0x00u;
    d[len++] = 0x00u;
    d[len++] = 0x00u;
    CHECK_EQ_U(install_role(0x10u, d, len), 0x6985u);
    len = 0u;
    d[len++] = 0x00u;
    d[len++] = 0x00u;
    len = put_lv(d, len, module_aid, module_aid_len);
    d[len++] = 0x00u;
    d[len++] = 0x00u;
    d[len++] = 0x00u;
    CHECK_EQ_U(install_role(0x40u, d, len), 0x6985u);
    CHECK_EQ_U(install_role(0x20u, d, len), 0x6985u);
    /* The unrelated ELF and its instance deleted as usual, which also gives the store of the tests room for the new version. */
    CHECK_EQ_U(delete_from(MNO, 0x80u, SRV_PKG, sizeof(SRV_PKG)), 0x9000u);
    /* The new version; its instances are test_api_install's (this applet takes one instance only). */
    CHECK_EQ_U(load_version(&scp80, PKG_OBJECTS, 1u), 0x9000u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
    CHECK(status_only((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
    CHECK(instance_entry(&after) && after.privileges[0] == 0x04u);
    urdos_elf_upgrade_switch(false);
}

/*
 * '6202' and the Recovery Procedure's second failure (clause 3.2.4.1 bullet 1, clause 3.2.4.2, page 18; Annex C.5 and
 * C.6, page 52; Table 4-10): the old ELF is SSD_AM's; the new version loaded by the MNO-SD is associated with another
 * domain: [resume] '6202', the Recovery Procedure (WAITING_RESTORE_FAILED, the new version deleted). The old version
 * loaded by SSD_AM: [resume] '6201', the instance back. On a second card the old version is loaded by the MNO-SD again:
 * the Restore Phase of the recovery fails as well and the session is "fully aborted" ('6402', its word with "Upgrade
 * process aborted"): no session, neither version, no instance of the module (C.6).
 */
static void test_domain_recovery(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_sd_call am = call_of(URDOS_SD_BY_SCP03, SSD_AM);
    urdos_load_file_record e;
    urdos_applet_record after;
    uint8_t d[64];
    size_t len;
    unsigned second;

    urdos_elf_upgrade_switch(true);
    for (second = 0u; second < 2u; second++) {
        if (!domain_session_card(second == 0u ? TEST_ON_SLICE_PAGE : TEST_ON_SLICE_SECTOR, false)) {
            break;
        }
        len = request(d, elf_aid, elf_aid_len, NULL, 0u, -1, -1);
        CHECK_EQ_U(elf_from(SSD_AM, 0x01u, d, len), 0x9000u);
        CHECK_EQ_U(load_minor(&scp80, FX(UPG_SRV), 1u), 0x9000u);
        CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
        CHECK_EQ_U(elf_from(SSD_AM, 0x02u, NULL, 0u), 0x6202u);
        CHECK(status_only((uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED));
        CHECK(!urdos_elf_load_file(&card, 0u, SRV_PKG, sizeof(SRV_PKG), &e));
        CHECK(!instance_entry(&after));
        if (second == 0u) {
            CHECK_EQ_U(load_octets(&am, FX(UPG_SRV)), 0x9000u);
            CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
            CHECK_EQ_U(elf_from(SSD_AM, 0x02u, NULL, 0u), 0x6201u);
            CHECK(status_only((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
            CHECK(instance_entry(&after) && after.life_cycle == 0x07u);
            CHECK(urdos_elf_load_file(&card, 0u, SRV_PKG, sizeof(SRV_PKG), &e) && e.minor == 0u && e.sd_aid_len == sizeof(SSD_AID) && memcmp(e.sd_aid, SSD_AID, sizeof(SSD_AID)) == 0);
        } else {
            CHECK_EQ_U(load_octets(&scp80, FX(UPG_SRV)), 0x9000u);
            CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
            CHECK_EQ_U(elf_from(SSD_AM, 0x02u, NULL, 0u), 0x6402u);
            CHECK_EQ_U(status_now(), 0x00u);
            CHECK(!urdos_elf_load_file(&card, 0u, SRV_PKG, sizeof(SRV_PKG), &e));
            CHECK(!instance_entry(&after));
            /* No session: the domain is deleted as any (page 11's refusal ends with it). */
            CHECK_EQ_U(delete_from(MNO, 0x00u, SSD_AID, sizeof(SSD_AID)), 0x9000u);
        }
    }
    urdos_elf_upgrade_switch(false);
}

/* ==== the Upgrade API with the second applet (urdostest.upgsrv), the library (urdostest.upglib), Annex B.5 ==== */

/* The applet's further modes (as the runtime's test applet keeps them). */
#define MODE_RESTORE_TWICE 7u
#define MODE_SAVE_SIO 8u
#define MODE_SAVE_BOX 9u
#define MODE_CLEANUP_RELEASE 10u
/* What the second applet's SIO found of the API from its own context, an instance not involved (its probe). */
#define SRV_PROBES 0x1Fu
/* The library's load file AID and the second applet's other load file AID of B.5 (FX_UPG_LIB's, FX_UPG_SRV_B5's). */
static const uint8_t LIB_AID[8] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x54u, 0x4Cu };
static const uint8_t SRV_B5_AID[8] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x53u, 0x56u };
static const uint8_t NO_PRIVILEGES[1] = { 0x00u };

/* The applet's command to the instance `aid` instead of AID1 (app()'s SELECT names module_aid). */
static unsigned app_on(const uint8_t *aid, uint8_t aid_len, uint8_t ins, uint8_t p1, uint8_t p2, uint8_t *data, size_t *len)
{
    uint8_t kept[URDOS_APPLET_AID_MAX];
    uint8_t kept_len = module_aid_len;
    unsigned sw;

    memcpy(kept, module_aid, module_aid_len);
    memcpy(module_aid, aid, aid_len);
    module_aid_len = aid_len;
    sw = app(ins, p1, p2, data, len);
    memcpy(module_aid, kept, kept_len);
    module_aid_len = kept_len;
    return sw;
}

/* The second applet's instance (its module's AID), installed by the MNO-SD. */
static unsigned srv_installed(void)
{
    return install_full(MNO, SRV_PKG, sizeof(SRV_PKG), SRV_MODULE, sizeof(SRV_MODULE), SRV_MODULE, sizeof(SRV_MODULE), NO_PRIVILEGES, 1u);
}

/* The new version's '31' of the instance `aid`: onSave()'s number, the server's probe, the match probe, the SIO's ping, the Box, onRestore()'s number. */
static bool restored_of(const uint8_t *aid, uint8_t aid_len, uint8_t got[6])
{
    uint8_t s[32];
    size_t len = 0u;

    if (app_on(aid, aid_len, 0x31u, 0x00u, 0x00u, s, &len) != 0x9000u || len != 6u) {
        return false;
    }
    memcpy(got, s, 6u);
    return true;
}

/*
 * Page 12, "in the same order the Application instances were initially installed (i.e. historical order)", and page 17,
 * onRestore() "in the same order as it invoked the onSave() method": AID2 installed, AID1 deleted and installed again, so
 * that the historical order (AID2, AID1) is not the order of the places. Each onSave() asks the second applet's SIO to
 * call the Upgrade API from the server's context (Annex A.1.1: an instance that is not involved: isUpgrading() false,
 * '6985' from createElement, getPreviousPackageVersion, checkPreviousPackageAID and matchMappedElement), and asks
 * matchMappedElement() for the Non-Null Reference, which the instance before it mapped (page 37: none of its own, null).
 */
static void test_api_order(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    uint8_t a2[URDOS_APPLET_AID_MAX];
    uint8_t r[6];
    size_t len = 0u;

    urdos_elf_upgrade_switch(true);
    card_without_isda = true;
    if (!api_card(TEST_ON_SLICE_PAGE)) {
        card_without_isda = false;
        urdos_elf_upgrade_switch(false);
        return;
    }
    card_without_isda = false;
    memcpy(a2, module_aid, module_aid_len);
    a2[module_aid_len - 1u] = 0x02u;
    CHECK_EQ_U(srv_installed(), 0x9000u);
    CHECK_EQ_U(install_full(MNO, UPG_AID, sizeof(UPG_AID), module_aid, module_aid_len, a2, module_aid_len, NO_PRIVILEGES, 1u), 0x9000u);
    CHECK_EQ_U(delete_from(MNO, 0x00u, module_aid, module_aid_len), 0x9000u);
    CHECK_EQ_U(install_instance(), 0x9000u);
    CHECK_EQ_U(app(0x20u, 0x12u, 0x34u, NULL, &len), 0x9000u);
    CHECK_EQ_U(start_one(-1), 0x9000u);
    CHECK(status_only((uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE));
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_NEW)), 0x9000u);
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
    CHECK(status_only((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
    CHECK(restored_of(a2, module_aid_len, r));
    CHECK_EQ_U(r[0], 1u);
    CHECK_EQ_U(r[1], SRV_PROBES);
    CHECK_EQ_U(r[2], 1u);
    CHECK_EQ_U(r[5], 1u);
    CHECK(restored_of(module_aid, module_aid_len, r));
    CHECK_EQ_U(r[0], 2u);
    CHECK_EQ_U(r[1], SRV_PROBES);
    CHECK_EQ_U(r[2], 1u);
    CHECK_EQ_U(r[5], 2u);
    new_state_nominal(MODE_NOMINAL, NEW_FLAGS);
    urdos_elf_upgrade_switch(false);
}

/*
 * A refused Deletion Sequence (page 13, Table 4-10 '6400'): the second applet holds a reference to
 * AID1 (a dynamic dependency the runtime keeps), so the old instance cannot be deleted: [start]
 * '6400', the session kept at INTERRUPTED_DELETE with the old instance there. The server lets it go;
 * [resume] deletes and the session goes on to its end. With MODE_CLEANUP_RELEASE onCleanup() has the
 * server let it go (page 13: "releasing some dynamic dependencies"), and [start] goes through.
 */
static void test_api_deletion_refused(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_applet_record inst;
    size_t len = 0u;
    unsigned release;

    urdos_elf_upgrade_switch(true);
    for (release = 0u; release < 2u; release++) {
        if (!api_ready(TEST_ON_SLICE_PAGE, release == 0u ? MODE_NOMINAL : MODE_CLEANUP_RELEASE)) {
            break;
        }
        CHECK_EQ_U(srv_installed(), 0x9000u);
        CHECK_EQ_U(app(0x60u, 0x01u, 0x00u, NULL, &len), 0x9000u);
        if (release == 0u) {
            CHECK_EQ_U(start_one(-1), 0x6400u);
            CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_INTERRUPTED_DELETE);
            CHECK(instance_entry(&inst));
            /* Still referenced: [resume] is refused the same way. */
            CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x6400u);
            CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_INTERRUPTED_DELETE);
            CHECK_EQ_U(app_on(SRV_MODULE, sizeof(SRV_MODULE), 0x71u, 0x00u, 0x00u, NULL, &len), 0x9000u);
            CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
        } else {
            CHECK_EQ_U(start_one(-1), 0x9000u);
        }
        CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
        CHECK(!instance_entry(&inst));
        CHECK_EQ_U(load_octets(&scp80, FX(UPG_NEW)), 0x9000u);
        CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
        CHECK(status_only((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
        new_state_nominal(release == 0u ? MODE_NOMINAL : MODE_CLEANUP_RELEASE, NEW_FLAGS);
    }
    urdos_elf_upgrade_switch(false);
}

/*
 * A493 (page 12): onSave() saves the second applet's Shareable Interface Object, an object of a package not upgraded; the
 * server lets its own reference go and a collection runs in the Loading Phase: the object stays (the runtime holds the
 * saved roots) and the new version reaches the server through it (ping). Page 13's residual dependency: the server's
 * package and instance are not deleted during the session ('6985').
 */
static void test_api_saved_sio(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    uint8_t r[6];
    size_t len = 0u;

    urdos_elf_upgrade_switch(true);
    if (!api_ready(TEST_ON_SLICE_PAGE, MODE_SAVE_SIO)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK_EQ_U(srv_installed(), 0x9000u);
    CHECK_EQ_U(start_one(-1), 0x9000u);
    CHECK_EQ_U(app_on(SRV_MODULE, sizeof(SRV_MODULE), 0x70u, 0x00u, 0x00u, NULL, &len), 0x9000u);
    test_work_begins();
    CHECK_EQ_U(urdos_applet_rt_saved(&card, MNO, URDOS_APPLET_SAVED_COLLECT, NULL, 0u, NULL, 0u, 0u, 0u), URDOS_APPLET_SAVED_OK);
    test_work_ends();
    CHECK_EQ_U(delete_from(MNO, 0x80u, SRV_PKG, sizeof(SRV_PKG)), 0x6985u);
    CHECK_EQ_U(delete_from(MNO, 0x00u, SRV_MODULE, sizeof(SRV_MODULE)), 0x6985u);
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_NEW)), 0x9000u);
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
    CHECK(status_only((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
    CHECK(restored_of(module_aid, module_aid_len, r));
    CHECK_EQ_U(r[3], 0x5Au);
    new_state_nominal(MODE_SAVE_SIO, NEW_FLAGS);
    urdos_elf_upgrade_switch(false);
}

/*
 * Annex B.6 (page 47) with a library not upgraded, and page 13's residual dynamic dependency. Without a library object
 * saved, the old library is deleted in the Loading Phase, its version 1.1 loaded, then the new version, which links
 * against it; the session completes. With a Box saved directly (MODE_SAVE_BOX, "otherwise it will not be possible to
 * delete the Library ELF"), the DELETE of the library is refused '6985' while the session lasts; restored, the Box comes
 * back with its value; on another card [abort] ends the session and the library is deleted.
 */
static void test_api_library(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_load_file_record e;
    uint8_t r[6];
    unsigned run;

    urdos_elf_upgrade_switch(true);
    for (run = 0u; run < 3u; run++) {
        if (!api_ready(TEST_ON_SLICE_PAGE, run == 0u ? MODE_NOMINAL : MODE_SAVE_BOX)) {
            break;
        }
        CHECK_EQ_U(start_one(-1), 0x9000u);
        CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
        if (run == 0u) {
            CHECK_EQ_U(delete_from(MNO, 0x00u, LIB_AID, sizeof(LIB_AID)), 0x9000u);
            CHECK(!urdos_elf_load_file(&card, MNO, LIB_AID, sizeof(LIB_AID), &e));
            CHECK_EQ_U(load_octets(&scp80, FX(UPG_LIB_11)), 0x9000u);
            CHECK(urdos_elf_load_file(&card, MNO, LIB_AID, sizeof(LIB_AID), &e) && e.major == 1u && e.minor == 1u);
        } else {
            CHECK_EQ_U(delete_from(MNO, 0x00u, LIB_AID, sizeof(LIB_AID)), 0x6985u);
            CHECK(urdos_elf_load_file(&card, MNO, LIB_AID, sizeof(LIB_AID), &e));
        }
        if (run == 2u) {
            CHECK_EQ_U(elf(0x04u, NULL, 0u), 0x9000u);
            CHECK_EQ_U(status_now(), 0x00u);
            CHECK_EQ_U(delete_from(MNO, 0x00u, LIB_AID, sizeof(LIB_AID)), 0x9000u);
            continue;
        }
        CHECK_EQ_U(load_octets(&scp80, FX(UPG_NEW)), 0x9000u);
        CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
        CHECK(status_only((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
        CHECK(restored_of(module_aid, module_aid_len, r));
        CHECK_EQ_U(r[4], run == 0u ? 0x00u : 0x42u);
        new_state_nominal(run == 0u ? MODE_NOMINAL : MODE_SAVE_BOX, NEW_FLAGS);
    }
    urdos_elf_upgrade_switch(false);
}

/*
 * Annex B.6's second way (page 47): the library in the session as well ([start] b5 for the applet, then the library). A
 * Box saved is then a custom object, an object of a class of a package being upgraded (page 12): '6410' at the end of
 * the Cleanup Sequence, the session aborted, the old versions and the instance in place.
 */
static void test_api_library_upgraded(void)
{
    urdos_load_file_record e;
    urdos_applet_record inst;
    uint8_t d[64];
    size_t len;

    urdos_elf_upgrade_switch(true);
    if (!api_ready(TEST_ON_SLICE_PAGE, MODE_SAVE_BOX)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    len = request(d, UPG_AID, sizeof(UPG_AID), NULL, 0u, -1, -1);
    CHECK_EQ_U(elf(0x11u, d, len), 0x9000u);
    len = request(d, LIB_AID, sizeof(LIB_AID), NULL, 0u, -1, -1);
    CHECK_EQ_U(elf(0x01u, d, len), 0x6410u);
    CHECK_EQ_U(status_now(), 0x00u);
    CHECK(instance_entry(&inst));
    CHECK(urdos_elf_load_file(&card, MNO, LIB_AID, sizeof(LIB_AID), &e) && urdos_elf_load_file(&card, MNO, UPG_AID, sizeof(UPG_AID), &e));
    urdos_elf_upgrade_switch(false);
}

/*
 * The Recovery Procedure failing as well (clause 3.2.4.2, page 18; Annex C.5 and C.6, page 52): both versions' onRestore()
 * throw (MODE_RESTORE_TWICE). [resume] '6200', the old version loaded again, [resume]: "a failure of the recovery
 * procedure should return an error status word of '6400'", the session fully aborted: no session, no saved root, no
 * instance, and the expected (old) version deleted ("full deletion of all the Applications involved").
 */
static void test_api_second_failure(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_load_file_record e;
    urdos_applet_record inst;
    uint16_t root = 0u;

    urdos_elf_upgrade_switch(true);
    if (!api_ready(TEST_ON_SLICE_PAGE, MODE_RESTORE_TWICE)) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK_EQ_U(start_one(-1), 0x9000u);
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_NEW)), 0x9000u);
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x6200u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED);
    CHECK(urdos_elf_saved_root(&card, MNO, 0u, &root));
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_OLD)), 0x9000u);
    CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
    CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x6400u);
    CHECK_EQ_U(status_now(), 0x00u);
    CHECK(!urdos_elf_saved_root(&card, MNO, 0u, &root));
    CHECK(!instance_entry(&inst));
    CHECK(!urdos_elf_load_file(&card, MNO, UPG_AID, sizeof(UPG_AID), &e));
    /* The card goes on: the library and the server stay, the old version loads and installs as any. */
    CHECK(urdos_elf_load_file(&card, MNO, LIB_AID, sizeof(LIB_AID), &e));
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_OLD)), 0x9000u);
    CHECK_EQ_U(install_instance(), 0x9000u);
    urdos_elf_upgrade_switch(false);
}

/* A card with the second applet's package (1.0) loaded by the MNO-SD and its instance: the old version of Annex B.5's runs. */
static bool b5_card(test_backing backing)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);

    card_with(backing, false);
    elf_aid_len = (uint8_t)sizeof(SRV_PKG);
    memcpy(elf_aid, SRV_PKG, sizeof(SRV_PKG));
    module_aid_len = (uint8_t)sizeof(SRV_MODULE);
    memcpy(module_aid, SRV_MODULE, sizeof(SRV_MODULE));
    if (load_octets(&scp80, FX(UPG_SRV)) != 0x9000u || srv_installed() != 0x9000u) {
        CHECK(false);
        return false;
    }
    return true;
}

/*
 * Annex B.5 (page 46) and clause 3.2.4.1 NOTE (page 18): the new version under another package AID, its module AID
 * the old one's, loaded before the session: with the switch off GPCS 6.5.1.1's uniqueness refuses it; on, it loads, the
 * old instance still answers, and [start] with option b3 (Table 4-4) completes the whole session in that one command. The
 * predicate on its own: another domain, the old load file's own AID, an AID no load file defines as a module, the
 * package AID, each false; inside a session only for the load file a request expects.
 */
static void test_b5(void)
{
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    static const uint8_t MNO_SD_AID[8] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x00u, 0x00u, 0x00u };
    urdos_load_file_record e;
    urdos_applet_record inst;
    uint8_t d[64];
    size_t len = 0u;

    if (!b5_card(TEST_ON_SLICE_PAGE)) {
        return;
    }
    urdos_elf_upgrade_switch(false);
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_SRV_B5)), 0x6985u);
    CHECK(!urdos_elf_load_file(&card, MNO, SRV_B5_AID, sizeof(SRV_B5_AID), &e));
    CHECK(!urdos_elf_module_expected(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), SRV_B5_AID, sizeof(SRV_B5_AID), MNO_SD_AID, sizeof(MNO_SD_AID)));
    urdos_elf_upgrade_switch(true);
    CHECK(urdos_elf_module_expected(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), SRV_B5_AID, sizeof(SRV_B5_AID), MNO_SD_AID, sizeof(MNO_SD_AID)));
    CHECK(!urdos_elf_module_expected(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), SRV_B5_AID, sizeof(SRV_B5_AID), SSD_AID, sizeof(SSD_AID)));
    CHECK(!urdos_elf_module_expected(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), SRV_PKG, sizeof(SRV_PKG), MNO_SD_AID, sizeof(MNO_SD_AID)));
    CHECK(!urdos_elf_module_expected(&card, MNO, FRESH_AID, sizeof(FRESH_AID), SRV_B5_AID, sizeof(SRV_B5_AID), MNO_SD_AID, sizeof(MNO_SD_AID)));
    CHECK(!urdos_elf_module_expected(&card, MNO, SRV_PKG, sizeof(SRV_PKG), SRV_B5_AID, sizeof(SRV_B5_AID), MNO_SD_AID, sizeof(MNO_SD_AID)));
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_SRV_B5)), 0x9000u);
    CHECK(urdos_elf_load_file(&card, MNO, SRV_B5_AID, sizeof(SRV_B5_AID), &e) && urdos_elf_load_file(&card, MNO, SRV_PKG, sizeof(SRV_PKG), &e));
    /* Two load files define the module now: a third one is let through by neither. */
    CHECK(!urdos_elf_module_expected(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), LIB_AID, sizeof(LIB_AID), MNO_SD_AID, sizeof(MNO_SD_AID)));
    /* The old instance still answers (its SELECT finds the instance of the old version). */
    CHECK_EQ_U(app_on(SRV_MODULE, sizeof(SRV_MODULE), 0x71u, 0x00u, 0x00u, d, &len), 0x9000u);
    CHECK(instance_entry(&inst) && inst.load_file_aid_len == sizeof(SRV_PKG) && memcmp(inst.load_file_aid, SRV_PKG, sizeof(SRV_PKG)) == 0);
    len = request(d, SRV_PKG, sizeof(SRV_PKG), SRV_B5_AID, sizeof(SRV_B5_AID), 0x04, -1);
    CHECK_EQ_U(elf(0x01u, d, len), 0x9000u);
    CHECK(status_is((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
    CHECK(instance_entry(&inst) && inst.load_file_aid_len == sizeof(SRV_B5_AID) && memcmp(inst.load_file_aid, SRV_B5_AID, sizeof(SRV_B5_AID)) == 0);
    CHECK(!urdos_elf_load_file(&card, MNO, SRV_PKG, sizeof(SRV_PKG), &e));
    CHECK_EQ_U(app_on(SRV_MODULE, sizeof(SRV_MODULE), 0x71u, 0x00u, 0x00u, d, &len), 0x9000u);
    /* An instance named after the module that is another load file's: the AID is not the old version's alone. */
    if (api_card(TEST_ON_SLICE_SECTOR)) {
        CHECK_EQ_U(install_full(MNO, UPG_AID, sizeof(UPG_AID), module_aid, module_aid_len, SRV_MODULE, sizeof(SRV_MODULE), NO_PRIVILEGES, 1u), 0x9000u);
        CHECK(!urdos_elf_module_expected(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), SRV_B5_AID, sizeof(SRV_B5_AID), MNO_SD_AID, sizeof(MNO_SD_AID)));
        CHECK_EQ_U(load_octets(&scp80, FX(UPG_SRV_B5)), 0x6985u);
    }
    /* A domain with the module's AID (made here as the store has it): the load is still refused for it. */
    card_with(TEST_ON_SLICE_PAGE, false);
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_SRV)), 0x9000u);
    ssd_made(SSD_AM, SRV_MODULE, sizeof(SRV_MODULE), 0x80u, 0x00u, 0x00u);
    CHECK(urdos_elf_module_expected(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), SRV_B5_AID, sizeof(SRV_B5_AID), MNO_SD_AID, sizeof(MNO_SD_AID)));
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_SRV_B5)), 0x6985u);
    CHECK(!urdos_elf_load_file(&card, MNO, SRV_B5_AID, sizeof(SRV_B5_AID), &e));
    /* A load file under the module's AID (INSTALL [for load] asks no module AID): the predicate false, the load refused. */
    card_with(TEST_ON_SLICE_PAGE, false);
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_SRV)), 0x9000u);
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_LIB_AT_MODULE)), 0x9000u);
    CHECK(urdos_elf_load_file(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), &e));
    CHECK(!urdos_elf_module_expected(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), SRV_B5_AID, sizeof(SRV_B5_AID), MNO_SD_AID, sizeof(MNO_SD_AID)));
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_SRV_B5)), 0x6985u);
    CHECK(!urdos_elf_load_file(&card, MNO, SRV_B5_AID, sizeof(SRV_B5_AID), &e));
    /* An ISD-A of the module's AID (its record made here after the old version's load, as the store has it): refused. */
    card_without_isda = true;
    card_with(TEST_ON_SLICE_PAGE, false);
    card_without_isda = false;
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_SRV)), 0x9000u);
    {
        struct urdos_platform *p = test_card_platform();
        urdos_sd isda;

        memset(&isda, 0, sizeof(isda));
        isda.aid_len = (uint8_t)sizeof(SRV_MODULE);
        memcpy(isda.aid, SRV_MODULE, sizeof(SRV_MODULE));
        isda.privileges[0] = 0x80u;
        isda.privileges[1] = 0xC0u;
        isda.life_cycle = URDOS_SD_PERSONALIZED;
        test_work_begins();
        CHECK(p != NULL && urdos_sd_create(&p->fs, URDOS_ISD_A_INDEX, &isda) == URDOS_FS_OK);
        test_work_ends();
        place_give();
    }
    CHECK(urdos_elf_module_expected(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), SRV_B5_AID, sizeof(SRV_B5_AID), MNO_SD_AID, sizeof(MNO_SD_AID)));
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_SRV_B5)), 0x6985u);
    CHECK(!urdos_elf_load_file(&card, MNO, SRV_B5_AID, sizeof(SRV_B5_AID), &e));
    /*
     * An ARA-C of the module's AID (its record made here after the old version's
     * load, as the store has it): the AID stays taken, the load refused.
     */
    card_with(TEST_ON_SLICE_PAGE, false);
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_SRV)), 0x9000u);
    {
        urdos_ara_env env = urdos_ara_card_env(&card);
        urdos_ara_spec spec;
        uint8_t sd_index = 0u;
        uint8_t made = 0u;

        CHECK(urdos_sd_by_aid(card.fs, MNO_SD_AID, sizeof(MNO_SD_AID), &sd_index));
        memset(&spec, 0, sizeof(spec));
        spec.kind = URDOS_ARA_KIND_C;
        spec.aid_len = (uint8_t)sizeof(SRV_MODULE);
        memcpy(spec.aid, SRV_MODULE, sizeof(SRV_MODULE));
        spec.sd = sd_index;
        spec.life_cycle = URDOS_ARA_SELECTABLE;
        spec.pages = 1u; /* the test card's file system has no room for the default four beside the two load files */
        test_work_begins();
        CHECK_EQ_U(urdos_ara_create(&env, &spec, &made), URDOS_SW_OK);
        test_work_ends();
        place_give();
        CHECK(urdos_ara_aid_taken(&env, SRV_MODULE, sizeof(SRV_MODULE)));
    }
    CHECK(urdos_elf_module_expected(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), SRV_B5_AID, sizeof(SRV_B5_AID), MNO_SD_AID, sizeof(MNO_SD_AID)));
    CHECK_EQ_U(load_octets(&scp80, FX(UPG_SRV_B5)), 0x6985u);
    CHECK(!urdos_elf_load_file(&card, MNO, SRV_B5_AID, sizeof(SRV_B5_AID), &e));
    /* Inside a session: the expected load file only. The old version is gone, so the load meets no other module. */
    if (b5_card(TEST_ON_SLICE_SECTOR)) {
        len = request(d, SRV_PKG, sizeof(SRV_PKG), SRV_B5_AID, sizeof(SRV_B5_AID), -1, -1);
        CHECK_EQ_U(elf(0x01u, d, len), 0x9000u);
        CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
        CHECK(urdos_elf_module_expected(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), SRV_B5_AID, sizeof(SRV_B5_AID), MNO_SD_AID, sizeof(MNO_SD_AID)));
        CHECK(!urdos_elf_module_expected(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), SRV_PKG, sizeof(SRV_PKG), MNO_SD_AID, sizeof(MNO_SD_AID)));
        CHECK(!urdos_elf_module_expected(&card, MNO, SRV_MODULE, sizeof(SRV_MODULE), SRV_B5_AID, sizeof(SRV_B5_AID), SSD_AID, sizeof(SSD_AID)));
        CHECK(!urdos_elf_module_expected(&card, MNO, FRESH_AID, sizeof(FRESH_AID), SRV_B5_AID, sizeof(SRV_B5_AID), MNO_SD_AID, sizeof(MNO_SD_AID)));
        CHECK_EQ_U(load_octets(&scp80, FX(UPG_SRV_B5)), 0x9000u);
        CHECK_EQ_U(status_now(), (uint8_t)URDOS_ELF_WAITING_RESTORE);
        CHECK_EQ_U(elf(0x02u, NULL, 0u), 0x9000u);
        CHECK(status_only((uint8_t)URDOS_ELF_UPGRADE_COMPLETED));
    }
    urdos_elf_upgrade_switch(false);
}

/*
 * Annex B.5's single command under the power cut: [start] with option b3 and the new version there runs the Saving,
 * Loading and Restore Phases in one command; a cut at each of its flash operations in three styles, then the session
 * driven to its end ([start] again with no session, [resume] while interrupted), and the instance is the new version's.
 */
static void test_b5_power(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    urdos_sd_call scp80 = call_of(URDOS_SD_BY_SCP80, MNO);
    urdos_load_file_record e;
    urdos_applet_record inst;
    uint8_t d[64];
    size_t len;
    unsigned long total;
    unsigned long cut;
    unsigned resumed = 0u;
    bool kept = false;

    urdos_elf_upgrade_switch(true);
    if (!b5_card(backing) || load_octets(&scp80, FX(UPG_SRV_B5)) != 0x9000u) {
        CHECK(false);
        urdos_elf_upgrade_switch(false);
        return;
    }
    len = request(d, SRV_PKG, sizeof(SRV_PKG), SRV_B5_AID, sizeof(SRV_B5_AID), 0x04, -1);
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    place_give();
    card_flash.ops = 0u;
    (void)elf_kept(0x01u, d, len, &kept);
    CHECK(kept);
    total = card_flash.ops;
    CHECK(total >= 2u);
    for (cut = 1u; cut <= total * 3u; cut++) {
        unsigned sw = 0x9000u;
        int guard;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            break;
        }
        place_give();
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        (void)elf_kept(0x01u, d, len, &kept);
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            break;
        }
        place_give();
        for (guard = 0; guard < 6 && sw == 0x9000u; guard++) {
            uint8_t status = status_now();

            if (status == 0x00u) {
                /* No session: a cut before the record was written, or after the session ended and its record went. */
                if (guard > 0 || !urdos_elf_load_file(&card, MNO, SRV_PKG, sizeof(SRV_PKG), &e)) {
                    break;
                }
                sw = elf(0x01u, d, len);
            } else if (status == (uint8_t)URDOS_ELF_UPGRADE_COMPLETED) {
                sw = elf(0x08u, NULL, 0u);
                break;
            } else {
                resumed++;
                sw = elf(0x02u, NULL, 0u);
            }
        }
        if (sw != 0x9000u || status_now() != 0x00u || !instance_entry(&inst) || inst.load_file_aid_len != sizeof(SRV_B5_AID) ||
            memcmp(inst.load_file_aid, SRV_B5_AID, sizeof(SRV_B5_AID)) != 0 || urdos_elf_load_file(&card, MNO, SRV_PKG, sizeof(SRV_PKG), &e)) {
            CHECK(false);
            printf("  elf upgrade B.5, %s: after a cut at operation %lu (style %u) the session does not end with the new version (%04X, status %02X)\n",
                   test_backing_name(backing), (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total), sw, status_now());
            break;
        }
        CHECK(!card_flash.violation);
        if (urdos_test_failures > 0) {
            break;
        }
    }
    printf("elf upgrade B.5, %s, [start] with b3 (Saving, Loading and Restore Phases in one command): the power cut at each of %lu flash operations in 3 styles (%u resumed)\n",
           test_backing_name(backing), total, resumed);
    urdos_elf_upgrade_switch(false);
}

void test_elf_upgrade_k48(void);
void test_elf_upgrade_k48(void)
{
    test_domain_deletion();
    test_install_refusals();
    test_domain_recovery();
    test_api_order();
    test_api_deletion_refused();
    test_api_saved_sio();
    test_api_library();
    test_api_library_upgraded();
    test_api_second_failure();
    test_b5();
    test_b5_power(TEST_ON_SLICE_PAGE);
    test_b5_power(TEST_ON_SLICE_SECTOR);
}
