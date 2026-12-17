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
 * UrdOS tests: INSTALL [for load] and LOAD (core/src/sd_load.c) on the card of tests/support.c (the
 * reference profile on a platform, its MNO-SD '82 DC 00' with Authorized Management, three supplementary domains
 * without it), with the card's applet runtime given as a port gives it, and the ISD-A made on the platform beside it.
 *
 * The handlers are called as both transports call them (urdos_sd_call), each command in a transaction of its own as the
 * card's command frame has it; tests/test_sd_load.py drives the same commands through the card's SCP03 and SCP80 with
 * pySim as the host. The load files are the test load files of the build's runtime (tests/rt_fixture.h), so the card's
 * own runtime reads, links and checks them, and makes their static data in the owner's heap.
 *
 * What is held: Table 11-41's P1 values whole; Table 11-42's fields, each length at its bounds and past them; Table
 * 11-48's tags; the refusals of GPCS v2.4 clause 9.3.5 and CIC v2.1 clauses 5.8.2, 5.8.3 and 5.9.2, each with what it
 * leaves (no trace of a refused load: the package area as it was); the Load File of Table 11-58 in blocks of every size,
 * the block number past 'FF'; the context across commands and what ends it; the hash; the power cut at every flash
 * operation of a whole load, the area holding the load file whole or not at all after the next request.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "rt_fixture.h"
#include "sd_chain.h"
#include "sd_load.h"
#include "sd_metadata.h"
#include "support.h"
#include "urdos/area.h"
#include "urdos/crypto.h"
#include "urdos/platform.h"
#include "urdos/rfm.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"

#define UNITS 256u
#define PKG_UNITS 64u
#define HEAP_UNITS 16u
#define ISDA URDOS_AREA_ISDA
#define MNO 0u
#define SSD_SELECTABLE 1u
#define SSD_LOCKED 2u
#define SSD_INSTALLED 3u
/* A supplementary domain this test makes: PERSONALIZED, with Authorized Management ('80 C0 00'). */
#define SSD_AM 4u
#define PKG_OBJECTS FX_OBJECTS
#define PKG_FWLIB FX_LIB
#define PKG_FWSERVER FX_SERVER

static uint8_t answer[URDOS_RESPONSE_MAX];
static uint16_t answer_len;

static const uint8_t MNO_SD[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x00u, 0x00u, 0x00u };
static const uint8_t ISD_A[] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x49u, 0x53u, 0x44u, 0x41u };
static const uint8_t ISD_R[] __attribute__((unused)) = { 0xA0u, 0x00u, 0x00u, 0x05u, 0x59u, 0x10u, 0x10u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x89u, 0x00u, 0x00u, 0x01u, 0x00u };

/* The runtime a port gives (urdos/card.h); `stub`: the tests' rows of the resident API (tests/rt_fixture.h) instead of the card's. */
static void place_give(bool stub)
{
    fx_runtime_give(stub ? fx_api_stub : NULL);
}

/* The card with its profile and domains, the ISD-A's record and its two areas, the place given. */
static void card_with(test_backing backing, bool stub, bool heap)
{
    struct urdos_platform *p;
    urdos_sd sd;

    fresh_on(backing, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD | TEST_IMAGE_SECOND_PROFILE);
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
    CHECK_EQ_U(urdos_sd_create(&p->fs, URDOS_ISD_A_INDEX, &sd), URDOS_FS_OK);
    /* Rooms the test platform's file system has tables for; the card's own defaults (128 and 256 units) are larger. */
    CHECK(urdos_platform_area_create(p, ISDA, URDOS_AREA_PACKAGE, PKG_UNITS) == URDOS_PLATFORM_OK);
    CHECK(urdos_platform_area_create(p, ISDA, URDOS_AREA_HEAP, HEAP_UNITS) == URDOS_PLATFORM_OK);
    if (heap) {
        CHECK(urdos_platform_area_create(p, 0u, URDOS_AREA_HEAP, HEAP_UNITS) == URDOS_PLATFORM_OK);
    }
    /* A supplementary domain with Authorized Management, PERSONALIZED, keys of its own not needed by the handler. */
    sd.aid_len = sizeof(MNO_SD);
    memcpy(sd.aid, MNO_SD, sizeof(MNO_SD));
    sd.aid[7] = SSD_AM;
    sd.privileges[0] = 0x80u;
    sd.privileges[1] = 0xC0u;
    sd.privileges[2] = 0x00u;
    sd.associated = SSD_AM;
    CHECK_EQ_U(urdos_sd_create(card.fs, SSD_AM, &sd), URDOS_FS_OK);
    test_work_ends();
    place_give(stub);
}

/* A call as a transport makes it: SCP80 with a verified checksum, or SCP03 at AUTHENTICATED with C-MAC. */
static urdos_sd_call call_of(urdos_sd_transport transport, uint8_t domain, bool platform)
{
    urdos_sd_call c;

    memset(&c, 0, sizeof(c));
    c.transport = transport;
    c.domain = domain;
    c.platform = platform;
    c.key_domain = domain;
    c.key_version = (transport == URDOS_SD_BY_SCP80) ? 0x02u : 0x30u;
    c.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    c.response_room = URDOS_RESPONSE_MAX;
    return c;
}

/* One command through a handler, in a transaction of its own that is committed whatever the status word (card.c). */
static unsigned command(urdos_sd_handler *handler, const urdos_sd_call *call, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data,
                        size_t len)
{
    urdos_command cmd;
    urdos_response resp;
    urdos_sw sw;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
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
    test_work_ends();
    answer_len = resp.len;
    return sw;
}

/* Table 11-42's data field, each LV written with its one-octet length (the fields here are all below '80'). */
static size_t for_load_data(uint8_t *dst, const uint8_t *aid, uint8_t aid_len, const uint8_t *sd, uint8_t sd_len, const uint8_t *hash,
                            uint8_t hash_len, const uint8_t *params, uint8_t params_len, const uint8_t *token, uint8_t token_len)
{
    size_t at = 0u;

    dst[at++] = aid_len;
    memcpy(&dst[at], aid, aid_len);
    at += aid_len;
    dst[at++] = sd_len;
    if (sd_len != 0u) {
        memcpy(&dst[at], sd, sd_len);
    }
    at += sd_len;
    dst[at++] = hash_len;
    if (hash_len != 0u) {
        memcpy(&dst[at], hash, hash_len);
    }
    at += hash_len;
    dst[at++] = params_len;
    if (params_len != 0u) {
        memcpy(&dst[at], params, params_len);
    }
    at += params_len;
    dst[at++] = token_len;
    if (token_len != 0u) {
        memcpy(&dst[at], token, token_len);
    }
    at += token_len;
    return at;
}

/* The test load file's own AID (tests/rt_fixture.h). */
static uint8_t package_aid(fx_id package, uint8_t *aid)
{
    return fx_aid(fx_octets(package), fx_size(package), aid);
}

static unsigned install_for_load(const urdos_sd_call *call, uint8_t package, const uint8_t *hash)
{
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t data[64];
    uint8_t aid_len = package_aid(package, aid);
    size_t len = for_load_data(data, aid, aid_len, NULL, 0u, hash, hash != NULL ? (uint8_t)URDOS_SHA256_LEN : 0u, NULL, 0u, NULL, 0u);

    return command(urdos_sd_install, call, 0xE6u, 0x02u, 0x00u, data, len);
}

/* The Load File of Table 11-58 for a package: 'C4', its length in the shortest form, the load file. */
static uint8_t load_file[8192];
static size_t load_file_of(const uint8_t *data, size_t size)
{
    size_t at = 0u;

    load_file[at++] = 0xC4u;
    if (size < 0x80u) {
        load_file[at++] = (uint8_t)size;
    } else if (size < 0x100u) {
        load_file[at++] = 0x81u;
        load_file[at++] = (uint8_t)size;
    } else {
        load_file[at++] = 0x82u;
        load_file[at++] = (uint8_t)(size >> 8);
        load_file[at++] = (uint8_t)size;
    }
    memcpy(&load_file[at], data, size);
    return at + size;
}

/* The Load File in LOAD commands of `block` octets; the status word of the first that is not '90 00', or of the last. */
static unsigned load_blocks(const urdos_sd_call *call, size_t total, size_t block)
{
    size_t at = 0u;
    uint8_t number = 0u;
    unsigned sw = 0x9000u;

    while (at < total && sw == 0x9000u) {
        size_t n = (total - at < block) ? total - at : block;
        bool last = at + n == total;

        sw = command(urdos_sd_load, call, 0xE8u, last ? 0x80u : 0x00u, number, &load_file[at], n);
        if (sw == 0x9000u && (answer_len != 1u || answer[0] != 0x00u)) {
            sw = 0u;
        }
        number = (uint8_t)(number + 1u);
        at += n;
    }
    return sw;
}

static unsigned load_package(const urdos_sd_call *call, uint8_t package, size_t block)
{
    size_t total = load_file_of(fx_octets(package), fx_size(package));

    return load_blocks(call, total, block);
}

/* The owner's package area as the card's place holds it. */
static urdos_area *package_area(uint16_t owner)
{
    return urdos_applet_rt_area(&card, owner, URDOS_AREA_PACKAGE);
}

static uint32_t extent_of(uint16_t owner)
{
    uint16_t room = 0u;
    uint32_t extent = 0u;

    return urdos_platform_area_info(test_card_platform(), owner, URDOS_AREA_PACKAGE, &room, &extent) ? extent : 0xFFFFFFFFu;
}

/* The registry entry of a package's AID in the owner's area, or false. */
static bool entry_of(uint16_t owner, uint8_t package, urdos_load_file_record *e)
{
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t aid_len = package_aid(package, aid);
    urdos_area *a = package_area(owner);
    uint8_t i;

    for (i = 0u; a != NULL && i < URDOS_LOAD_FILES_MAX; i++) {
        if (urdos_applet_rt_load_file_at(a, i, e) && e->aid_len == aid_len && memcmp(e->aid, aid, aid_len) == 0) {
            return true;
        }
    }
    return false;
}

/* Whether the owner's package area is as it was (`before`, from extent_of) and holds no entry of the package. */
static bool as_before(uint32_t before, uint8_t package)
{
    urdos_load_file_record e;

    return extent_of(0u) == before && !entry_of(0u, package, &e);
}

/* The highest image's end in an owner's area: what the extent is when nothing is kept above the images. */
static uint32_t images_top(uint16_t owner)
{
    urdos_load_file_record e;
    urdos_area *a = package_area(owner);
    uint32_t top = fx_images_floor();
    uint8_t i;

    for (i = 0u; a != NULL && i < URDOS_LOAD_FILES_MAX; i++) {
        if (urdos_applet_rt_load_file_at(a, i, &e) && e.at + e.size + e.modules_len > top) {
            top = e.at + e.size + e.modules_len;
        }
    }
    return top;
}

/* ---- the positive paths ---- */

static void test_whole(void)
{
    static const size_t BLOCKS[] = { 240u, 1u, 7u, 127u, 255u };
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_sd_call isda = call_of(URDOS_SD_BY_SCP03, URDOS_ISD_A_INDEX, true);
    urdos_load_file_record e;
    unsigned b;

    for (b = 0u; b < sizeof(BLOCKS) / sizeof(BLOCKS[0]); b++) {
        card_with(TEST_ON_SLICE_PAGE, true, true);
        CHECK_EQ_U(install_for_load(&mno, PKG_OBJECTS, NULL), 0x9000u);
        /* GPCS v2.4 clause 11.5.3.1: "a single byte of '00'". */
        CHECK(answer_len == 1u && answer[0] == 0x00u);
        CHECK_EQ_U(load_package(&mno, PKG_OBJECTS, BLOCKS[b]), 0x9000u);
        /* An Executable Load File, associated with the domain that loaded it; nothing kept above the images. */
        CHECK(entry_of(0u, PKG_OBJECTS, &e) && e.sd_aid_len == sizeof(MNO_SD) && memcmp(e.sd_aid, MNO_SD, sizeof(MNO_SD)) == 0 &&
              e.life_cycle == URDOS_LOAD_FILE_LOADED);
        CHECK_EQ_U(extent_of(0u), images_top(0u));
        CHECK(!card.load.active);
    }
    /* Into the ISD-A's area over SCP03, with the hash of the Load File Data Block given (SHA-256, GPCS v2.4 C.2). */
    card_with(TEST_ON_SLICE_SECTOR, true, true);
    {
        uint8_t digest[URDOS_SHA256_LEN];

        CHECK(urdos_sha256(fx_octets(PKG_FWLIB), fx_size(PKG_FWLIB), digest));
        CHECK_EQ_U(install_for_load(&isda, PKG_FWLIB, digest), 0x9000u);
        CHECK_EQ_U(load_package(&isda, PKG_FWLIB, 200u), 0x9000u);
        CHECK(entry_of(ISDA, PKG_FWLIB, &e) && e.sd_aid_len == sizeof(ISD_A) && memcmp(e.sd_aid, ISD_A, sizeof(ISD_A)) == 0);
        CHECK(!entry_of(0u, PKG_FWLIB, &e));
        /* A package over the library, the library in its owner's scope. */
        CHECK_EQ_U(install_for_load(&isda, PKG_FWSERVER, NULL), 0x9000u);
        CHECK_EQ_U(load_package(&isda, PKG_FWSERVER, 100u), 0x9000u);
        CHECK(entry_of(ISDA, PKG_FWSERVER, &e));
        CHECK_EQ_U(extent_of(ISDA), images_top(ISDA));
    }
    /* The block number goes from 'FF' to '00' (CIC v2.1 clause 5.9.2.2): more than 256 blocks of one octet. */
    card_with(TEST_ON_SLICE_PAGE, true, true);
    CHECK(fx_size(PKG_FWLIB) + 4u > 256u);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(load_package(&mno, PKG_FWLIB, 1u), 0x9000u);
    CHECK(entry_of(0u, PKG_FWLIB, &e));
}


/* A small library built for a test (tests/rt_fixture.h fx_library). */
static uint8_t built_file[2048];
static uint8_t built_aid_len;

static unsigned install_aid(const urdos_sd_call *call, const uint8_t *aid, uint8_t aid_len, const uint8_t *hash)
{
    uint8_t data[64];
    size_t len = for_load_data(data, aid, aid_len, NULL, 0u, hash, hash != NULL ? (uint8_t)URDOS_SHA256_LEN : 0u, NULL, 0u, NULL, 0u);

    return command(urdos_sd_install, call, 0xE6u, 0x02u, 0x00u, data, len);
}

/* A domain record made in the profile for a test: PERSONALIZED unless `life_cycle` says other, with `privileges`. */
static void domain_made(uint8_t index, uint8_t p0, uint8_t p1, uint8_t p2, uint8_t life_cycle)
{
    urdos_sd sd;

    memset(&sd, 0, sizeof(sd));
    sd.aid_len = sizeof(MNO_SD);
    memcpy(sd.aid, MNO_SD, sizeof(MNO_SD));
    sd.aid[7] = index;
    sd.privileges[0] = p0;
    sd.privileges[1] = p1;
    sd.privileges[2] = p2;
    sd.life_cycle = life_cycle;
    sd.associated = index;
    test_work_begins();
    CHECK_EQ_U(urdos_sd_create(card.fs, index, &sd), URDOS_FS_OK);
    test_work_ends();
}

/* ---- INSTALL: P1 and P2 (GPCS v2.4 Table 11-41, clause 11.5.2.2; CIC v2.1 clauses 5.8.2.1, 5.8.2.2) ---- */

/*
 * Table 11-41's roles whole, and what this card does with each: [for load] (b2) and [for personalization] (b6) are
 * built, the rest (b3 install, b4 make selectable, b5 extradition, b7 registry update, and the combinations b4 b3 and
 * b4 b3 b2) wait for B3 and are '6A 86', as is b8 (command chaining, CIC v2.1 clause 5.8.2.1).
 */
static const struct {
    uint8_t p1;
    const char *role;
    bool built;
} ROLES[] = {
    /* Every role but the combined load, install and make selectable is built (core/src/sd_install.c). */
    { 0x40u, "for registry update", true },       { 0x20u, "for personalization", true },
    { 0x10u, "for extradition", true },           { 0x08u, "for make selectable", true },
    { 0x04u, "for install", true },               { 0x02u, "for load", true },
    { 0x0Cu, "for install and make selectable", true }, { 0x0Eu, "for load, install and make selectable", false },
};

static void test_install_p1(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t data[64];
    uint8_t aid_len;
    size_t len;
    unsigned v;
    unsigned roles = 0u;

    card_with(TEST_ON_SLICE_PAGE, true, true);
    aid_len = package_aid(PKG_FWLIB, aid);
    len = for_load_data(data, aid, aid_len, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
    for (v = 0u; v < 256u; v++) {
        unsigned sw;
        unsigned want;

        /* With b8 a P1 of a role is the first part of a chain, kept ('90 00', no data). */
        urdos_sd_chain_done(&card);
        sw = command(urdos_sd_install, &mno, 0xE6u, (uint8_t)v, 0x00u, data, len);
        if ((v & 0x80u) != 0u) {
            unsigned r = v & 0x7Fu;

            want = (r == 0x02u || r == 0x04u || r == 0x08u || r == 0x0Cu || r == 0x10u || r == 0x20u || r == 0x40u) ? 0x9000u : 0x6A86u;
            if (want == 0x9000u) {
                CHECK_EQ_U(answer_len, 0u);
                CHECK(!card.load.active);
            }
        } else if (v == 0x02u) {
            want = 0x9000u;
        } else if (v == 0x20u) {
            /* The personalization role is urdos_sd_install_personalisation's: the same command to it answers the same. */
            urdos_command c;
            urdos_response r;

            memset(&c, 0, sizeof(c));
            c.cla = 0x80u;
            c.ins = 0xE6u;
            c.p1 = 0x20u;
            c.data = data;
            c.data_len = (uint16_t)len;
            r.buf = answer;
            r.len = 0u;
            test_work_begins();
            want = urdos_sd_install_personalisation(&card, &mno, &c, &r);
            test_work_ends();
        } else if (v == 0x04u || v == 0x08u || v == 0x0Cu || v == 0x10u || v == 0x40u) {
            /* B3's roles read their own data fields, which a Table 11-42 one is not (CIC v2.1 clause 5.8.2.3). */
            want = 0x6A80u;
        } else {
            want = 0x6A86u;
        }
        CHECK_EQ_U(sw, want);
        if (v == 0x02u) {
            CHECK(card.load.active);
            urdos_sd_load_clear(&card);
        }
    }
    urdos_sd_chain_done(&card);
    for (v = 0u; v < sizeof(ROLES) / sizeof(ROLES[0]); v++) {
        unsigned sw = command(urdos_sd_install, &mno, 0xE6u, ROLES[v].p1, 0x00u, data, len);

        roles++;
        CHECK(ROLES[v].built ? sw != 0x6A86u : sw == 0x6A86u);
        urdos_sd_load_clear(&card);
    }
    CHECK_EQ_U(roles, 8u);
    /* P2: '00' alone for [for load] (the combined process, '01' and '03', is not built). */
    for (v = 1u; v < 256u; v++) {
        CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x02u, (uint8_t)v, data, len), 0x6A86u);
        CHECK(!card.load.active);
    }
    /* The ISD-A has no [for personalization] role. */
    {
        urdos_sd_call isda = call_of(URDOS_SD_BY_SCP03, URDOS_ISD_A_INDEX, true);

        CHECK_EQ_U(command(urdos_sd_install, &isda, 0xE6u, 0x20u, 0x00u, data, len), 0x6A86u);
    }
    printf("sd load: INSTALL P1 all 256 values (b8 a chain's part for the seven roles), Table 11-41 %u of 8 roles, P2 255 refused\n",
           roles);
}

/* ---- INSTALL [for load]: its data field (Table 11-42) and Load Parameters (Table 11-48) ---- */

static unsigned install_raw(const urdos_sd_call *call, const uint8_t *data, size_t len)
{
    unsigned sw = command(urdos_sd_install, call, 0xE6u, 0x02u, 0x00u, data, len);

    urdos_sd_load_clear(&card);
    return sw;
}

/* A request with Load Parameters `params` (hex), and an AID of `aid_len` octets of 'F0 ...'. */
static unsigned install_with(const urdos_sd_call *call, uint8_t aid_len, uint8_t sd_len, uint8_t hash_len, const char *params)
{
    uint8_t aid[32];
    uint8_t sd[32];
    uint8_t hash[0x90];
    uint8_t p[300];
    uint8_t data[600];
    size_t plen = (params != NULL) ? hex_bytes(params, p, sizeof(p)) : 0u;
    size_t at = 0u;
    unsigned i;

    for (i = 0u; i < sizeof(aid); i++) {
        aid[i] = (uint8_t)(0xF0u + (i == 0u ? 0u : i));
        sd[i] = (i < sizeof(MNO_SD)) ? MNO_SD[i] : 0u;
    }
    memset(hash, 0x11, sizeof(hash));
    data[at++] = aid_len;
    memcpy(&data[at], aid, aid_len);
    at += aid_len;
    data[at++] = sd_len;
    memcpy(&data[at], sd, sd_len);
    at += sd_len;
    data[at++] = hash_len;
    memcpy(&data[at], hash, hash_len);
    at += hash_len;
    if (plen < 0x81u) {
        data[at++] = (uint8_t)plen;
    } else if (plen < 0x100u) {
        data[at++] = 0x81u;
        data[at++] = (uint8_t)plen;
    } else {
        data[at++] = 0x82u;
        data[at++] = (uint8_t)(plen >> 8);
        data[at++] = (uint8_t)plen;
    }
    memcpy(&data[at], p, plen);
    at += plen;
    data[at++] = 0x00u;
    return install_raw(call, data, at);
}

static void test_install_fields(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_sd_call none = mno;
    uint8_t data[400];
    uint8_t big[0x90];
    size_t len;
    unsigned n;

    card_with(TEST_ON_SLICE_PAGE, true, true);
    /* GPCS v2.4 Table 11-2: AUTHENTICATED. */
    none.level = 0u;
    CHECK_EQ_U(install_with(&none, 8u, 0u, 0u, NULL), 0x6982u);
    none.level = URDOS_SCP03_C_MAC;
    CHECK_EQ_U(install_with(&none, 8u, 0u, 0u, NULL), 0x6982u);
    none.level = URDOS_SCP03_AUTHENTICATED;
    CHECK_EQ_U(install_with(&none, 8u, 0u, 0u, NULL), 0x9000u);
    /* The Load File AID: 5 to 16 octets. */
    CHECK_EQ_U(install_with(&mno, 4u, 0u, 0u, NULL), 0x6A80u);
    CHECK_EQ_U(install_with(&mno, 5u, 0u, 0u, NULL), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 16u, 0u, 0u, NULL), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 17u, 0u, 0u, NULL), 0x6A80u);
    CHECK_EQ_U(install_with(&mno, 0u, 0u, 0u, NULL), 0x6A80u);
    /* The Security Domain AID: none, or 5 to 16 octets. */
    for (n = 1u; n <= 4u; n++) {
        CHECK_EQ_U(install_with(&mno, 8u, (uint8_t)n, 0u, NULL), 0x6A80u);
    }
    CHECK_EQ_U(install_with(&mno, 8u, 8u, 0u, NULL), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 8u, 17u, 0u, NULL), 0x6A80u);
    /* The hash: '00' to '7F' by the table, of SHA-256 alone here (UICC Configuration v2.0 clause 3.1.7). */
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 32u, NULL), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 20u, NULL), 0x6A80u);
    /* UICCC-06: SHA-384 and SHA-512 besides SHA-256; SHA-1's 20 octets are DEPRECATED (Table C-3). */
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 48u, NULL), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 64u, NULL), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 63u, NULL), 0x6A80u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 1u, NULL), 0x6A80u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0x80u, NULL), 0x6A80u);
    /* Nothing, one octet, a cut header, an over-claiming length. */
    CHECK_EQ_U(install_raw(&mno, NULL, 0u), 0x6A80u);
    CHECK_EQ_U(install_raw(&mno, (const uint8_t[]){ 0x08u }, 1u), 0x6A80u);
    len = for_load_data(data, (const uint8_t[]){ 0xF0, 1, 2, 3, 4, 5, 6, 7 }, 8u, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
    CHECK_EQ_U(install_raw(&mno, data, len), 0x9000u);
    CHECK_EQ_U(install_raw(&mno, data, len - 1u), 0x6A80u);
    CHECK_EQ_U(install_raw(&mno, data, len - 2u), 0x6A80u);
    data[len] = 0x00u;
    CHECK_EQ_U(install_raw(&mno, data, len + 1u), 0x6A80u);
    data[0] = 0x10u;
    CHECK_EQ_U(install_raw(&mno, data, len), 0x6A80u);
    /* The lengths of Load Parameters and Load Token: '00' to '80', '81 80' to '81 FF', '82 01 00' to '82 FF FF'. */
    len = for_load_data(data, (const uint8_t[]){ 0xF0, 1, 2, 3, 4, 5, 6, 7 }, 8u, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
    data[len - 2u] = 0x81u;
    data[len - 1u] = 0x05u;
    for (n = 0u; n < 6u; n++) {
        data[len + n] = 0x00u;
    }
    CHECK_EQ_U(install_raw(&mno, data, len + 6u), 0x6A80u);
    data[len - 2u] = 0x82u;
    data[len - 1u] = 0x00u;
    data[len] = 0x80u;
    CHECK_EQ_U(install_raw(&mno, data, len + 1u), 0x6A80u);
    data[len - 2u] = 0x83u;
    CHECK_EQ_U(install_raw(&mno, data, len + 1u), 0x6A80u);
    /* '80' on one octet is 128 octets of parameters; '81 80' the same in two octets: an 'EF' that holds an unknown tag. */
    memset(big, 0x00, sizeof(big));
    big[0] = 0xEFu;
    big[1] = 0x7Eu;
    big[2] = 0x9Fu;
    big[3] = 0x70u;
    big[4] = 0x7Bu;
    len = for_load_data(data, (const uint8_t[]){ 0xF0, 1, 2, 3, 4, 5, 6, 7 }, 8u, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
    data[len - 2u] = 0x80u;
    memcpy(&data[len - 1u], big, 128u);
    data[len - 1u + 128u] = 0x00u;
    CHECK_EQ_U(install_raw(&mno, data, len + 128u), 0x9000u);
    data[len - 2u] = 0x81u;
    data[len - 1u] = 0x80u;
    memcpy(&data[len], big, 128u);
    data[len + 128u] = 0x00u;
    CHECK_EQ_U(install_raw(&mno, data, len + 129u), 0x9000u);
    /* A Load Token: a domain without Delegated Management (CIC v2.1 clause 5.8.3.5), whatever its length coding. */
    len = for_load_data(data, (const uint8_t[]){ 0xF0, 1, 2, 3, 4, 5, 6, 7 }, 8u, NULL, 0u, NULL, 0u, NULL, 0u, (const uint8_t[]){ 0x5A }, 1u);
    CHECK_EQ_U(install_raw(&mno, data, len), 0x6A80u);
    /* Table 11-48: 'EF' with 'C6', 'C7', 'C8' of 2 or 4 octets ('FFFF' ignored), 'CD' of 1, 'DD' of 1 or more; 'B6'. */
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 04 C6 02 FF FF"), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 04 C6 02 01 00"), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 05 C6 03 00 01 00"), 0x6A80u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 06 C6 04 00 00 01 00"), 0x6A80u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 04 C6 02 7F FF"), 0x6A84u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 06 C6 04 00 01 00 00"), 0x6A84u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 04 C8 02 0F FF"), 0x6A84u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 04 C8 02 00 10"), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 04 C7 02 7F FF"), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 0C C6 02 FF FF C7 02 FF FF C8 02 FF FF"), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 03 CD 01 01"), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 04 CD 02 01 01"), 0x6A80u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 03 DD 01 01"), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 02 DD 00"), 0x6A80u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "B6 0D 42 01 01 45 01 01 5F 20 01 01 93 01 01"), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "B6 02 42 00"), 0x6A80u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "B6 03 5F 20 00"), 0x6A80u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "C9 01 00"), 0x9000u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 05 C6 02 FF FF"), 0x6A80u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF 04 C6 05 FF FF"), 0x6A80u);
    CHECK_EQ_U(install_with(&mno, 8u, 0u, 0u, "EF"), 0x6A80u);
    /* No room for the '00' of the answer. */
    none = mno;
    none.response_room = 0u;
    CHECK_EQ_U(install_with(&none, 8u, 0u, 0u, NULL), 0x6F00u);
}

/* ---- INSTALL [for load]: who loads, what it loads, for whom (GPCS v2.4 clause 9.3.5; CIC v2.1 clause 5.8.3) ---- */

static void test_install_domains(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t data[64];
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t aid_len;
    uint8_t hash[URDOS_SHA256_LEN];
    size_t len;
    uint8_t i;

    card_with(TEST_ON_SLICE_PAGE, true, true);
    aid_len = package_aid(PKG_FWLIB, aid);
    memset(hash, 0x22, sizeof(hash));
    /* Not PERSONALIZED (SELECTABLE, LOCKED, INSTALLED), and PERSONALIZED without Authorized Management: '69 85'. */
    for (i = SSD_SELECTABLE; i <= SSD_INSTALLED; i++) {
        urdos_sd_call c = call_of(URDOS_SD_BY_SCP80, i, false);

        CHECK_EQ_U(install_aid(&c, aid, aid_len, NULL), 0x6985u);
    }
    domain_made(5u, 0x80u, 0x80u, 0x00u, URDOS_SD_PERSONALIZED);
    {
        urdos_sd_call c = call_of(URDOS_SD_BY_SCP80, 5u, false);

        CHECK_EQ_U(install_aid(&c, aid, aid_len, NULL), 0x6985u);
    }
    /* With Authorized Management and SELECTABLE: the life cycle refuses it on its own. */
    domain_made(9u, 0x80u, 0xC0u, 0x00u, 0x07u);
    {
        urdos_sd_call c = call_of(URDOS_SD_BY_SCP80, 9u, false);

        CHECK_EQ_U(install_aid(&c, aid, aid_len, NULL), 0x6985u);
    }
    /* With it, on its own keys; on another domain's keys a token would be needed (B7): '69 82'. */
    {
        urdos_sd_call c = call_of(URDOS_SD_BY_SCP80, SSD_AM, false);

        CHECK_EQ_U(install_aid(&c, aid, aid_len, NULL), 0x9000u);
        urdos_sd_load_clear(&card);
        c.key_domain = MNO;
        CHECK_EQ_U(install_aid(&c, aid, aid_len, NULL), 0x6982u);
    }
    /* A card without an applet runtime takes no load file. */
    urdos_card_set_applet_rt(&card, NULL);
    CHECK_EQ_U(install_aid(&mno, aid, aid_len, NULL), 0x6985u);
    place_give(true);
    /* The AID taken: a domain's, the ISD-A's, the eUICC's own (the ISD-R), a load file's. */
    CHECK_EQ_U(install_aid(&mno, MNO_SD, sizeof(MNO_SD), NULL), 0x6985u);
    {
        uint8_t ssd[sizeof(MNO_SD)];

        memcpy(ssd, MNO_SD, sizeof(MNO_SD));
        ssd[7] = SSD_INSTALLED;
        CHECK_EQ_U(install_aid(&mno, ssd, sizeof(ssd), NULL), 0x6985u);
    }
    CHECK_EQ_U(install_aid(&mno, ISD_A, sizeof(ISD_A), NULL), 0x6985u);
    CHECK_EQ_U(install_aid(&mno, ISD_R, sizeof(ISD_R), NULL), 0x6985u);
    CHECK_EQ_U(install_aid(&mno, aid, aid_len, NULL), 0x9000u);
    CHECK_EQ_U(load_package(&mno, PKG_FWLIB, 240u), 0x9000u);
    CHECK_EQ_U(install_aid(&mno, aid, aid_len, NULL), 0x6985u);
    /* The ISD-A's registry is another: the same AID loads into it. */
    {
        urdos_sd_call isda = call_of(URDOS_SD_BY_SCP03, URDOS_ISD_A_INDEX, true);

        CHECK_EQ_U(install_aid(&isda, aid, aid_len, NULL), 0x9000u);
        urdos_sd_load_clear(&card);
    }
    /* The associated domain: the one performing it named, any other (the default policy '00'), none of this owner's. */
    aid_len = package_aid(PKG_OBJECTS, aid);
    len = for_load_data(data, aid, aid_len, MNO_SD, sizeof(MNO_SD), NULL, 0u, NULL, 0u, NULL, 0u);
    CHECK_EQ_U(install_raw(&mno, data, len), 0x9000u);
    {
        uint8_t other[sizeof(MNO_SD)];

        memcpy(other, MNO_SD, sizeof(MNO_SD));
        other[7] = SSD_AM;
        len = for_load_data(data, aid, aid_len, other, sizeof(other), NULL, 0u, NULL, 0u, NULL, 0u);
        CHECK_EQ_U(install_raw(&mno, data, len), 0x6985u);
        /*
         * The '82' the domain kept at its INSTALL decides, its Executable Load File octet (Table 3-5): '20'
         * accepts from the Issuer Security Domain, the MNO-SD; the Applications' octet alone does not count for a load.
         */
        {
            urdos_sd_install_params tp;

            memset(&tp, 0, sizeof(tp));
            tp.kept = true;
            tp.accept_extradition[0] = 0x00u;
            tp.accept_extradition[1] = 0x20u;
            test_work_begins();
            CHECK_EQ_U(urdos_sd_install_params_write(card.fs, SSD_AM, &tp), URDOS_FS_OK);
            test_work_ends();
            CHECK_EQ_U(install_raw(&mno, data, len), 0x9000u);
            urdos_sd_load_clear(&card);
            tp.accept_extradition[0] = 0x20u;
            tp.accept_extradition[1] = 0x00u;
            test_work_begins();
            CHECK_EQ_U(urdos_sd_install_params_write(card.fs, SSD_AM, &tp), URDOS_FS_OK);
            test_work_ends();
            CHECK_EQ_U(install_raw(&mno, data, len), 0x6985u);
            tp.accept_extradition[1] = 0x20u;
            test_work_begins();
            CHECK_EQ_U(urdos_sd_install_params_write(card.fs, SSD_AM, &tp), URDOS_FS_OK);
            CHECK(urdos_sd_life_cycle_write(card.fs, SSD_AM, 0x07u));
            test_work_ends();
            CHECK_EQ_U(install_raw(&mno, data, len), 0x6985u);
            test_work_begins();
            CHECK(urdos_sd_life_cycle_write(card.fs, SSD_AM, URDOS_SD_PERSONALIZED));
            test_work_ends();
        }
        other[7] = 0x0Eu;
        len = for_load_data(data, aid, aid_len, other, sizeof(other), NULL, 0u, NULL, 0u, NULL, 0u);
        CHECK_EQ_U(install_raw(&mno, data, len), 0x6A88u);
        /* A supplementary domain naming the profile's ISD, the MNO-SD. */
        {
            urdos_sd_call c = call_of(URDOS_SD_BY_SCP80, SSD_AM, false);

            len = for_load_data(data, aid, aid_len, MNO_SD, sizeof(MNO_SD), NULL, 0u, NULL, 0u, NULL, 0u);
            CHECK_EQ_U(install_raw(&c, data, len), 0x6985u);
        }
    }
    len = for_load_data(data, aid, aid_len, ISD_A, sizeof(ISD_A), NULL, 0u, NULL, 0u, NULL, 0u);
    CHECK_EQ_U(install_raw(&mno, data, len), 0x6A88u);
    /*
     * A domain with DAP Verification, one with Mandated DAP, one with Ciphered LFDB: the hash is required (CIC v2.1
     * clause 5.8.3.3); with it the request is taken and the LOAD refused (B5, B6), leaving nothing.
     */
    domain_made(6u, 0xC0u, 0xC0u, 0x00u, URDOS_SD_PERSONALIZED);
    domain_made(8u, 0x80u, 0xC0u, 0x40u, URDOS_SD_PERSONALIZED);
    for (i = 6u; i <= 8u; i += 2u) {
        urdos_sd_call c = call_of(URDOS_SD_BY_SCP80, i, false);
        uint32_t before = extent_of(0u);

        CHECK_EQ_U(install_aid(&c, aid, aid_len, NULL), 0x6A80u);
        CHECK_EQ_U(install_aid(&c, aid, aid_len, hash), 0x9000u);
        CHECK_EQ_U(load_package(&c, PKG_OBJECTS, 240u), 0x6985u);
        CHECK(!card.load.active && extent_of(0u) == before);
    }
    /* Mandated DAP in a supplementary domain that is PERSONALIZED binds every load of the profile; in SELECTABLE it does not. */
    domain_made(7u, 0xC1u, 0x80u, 0x00u, 0x07u);
    CHECK_EQ_U(install_aid(&mno, aid, aid_len, NULL), 0x9000u);
    urdos_sd_load_clear(&card);
    test_work_begins();
    CHECK(urdos_sd_life_cycle_write(card.fs, 7u, URDOS_SD_PERSONALIZED));
    test_work_ends();
    CHECK_EQ_U(install_aid(&mno, aid, aid_len, NULL), 0x6A80u);
    CHECK_EQ_U(install_aid(&mno, aid, aid_len, hash), 0x9000u);
    CHECK_EQ_U(load_package(&mno, PKG_OBJECTS, 240u), 0x6985u);
    printf("sd load: INSTALL [for load] by every domain kind of the profile, the AIDs it must not take, the associated domain, "
           "DAP, Mandated DAP and Ciphered LFDB without their blocks refused\n");
}

/* ---- LOAD: the Load File of Table 11-58 in blocks, and every refusal leaving no trace (CIC v2.1 clause 5.9.2) ---- */

/* A LOAD of hex text with the block number and P1 given. */
static unsigned load_hex(const urdos_sd_call *call, uint8_t p1, uint8_t p2, const char *hex)
{
    uint8_t d[300];
    size_t n = hex_bytes(hex, d, sizeof(d));

    return command(urdos_sd_load, call, 0xE8u, p1, p2, d, n);
}

/* INSTALL [for load] of fwlib, then one LOAD of hex: its answer, the context ended, the area's extent as before. */
static bool refused_leaving_nothing(const urdos_sd_call *call, const char *hex, unsigned want)
{
    uint32_t before = extent_of(0u);
    unsigned sw;

    if (install_for_load(call, PKG_FWLIB, NULL) != 0x9000u) {
        return false;
    }
    sw = load_hex(call, 0x00u, 0x00u, hex);
    if (sw != want) {
        printf("  sd load: LOAD %s answered %04X, expected %04X\n", hex, sw, want);
        return false;
    }
    return !card.load.active && extent_of(0u) == before;
}

static void test_load_refusals(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_sd_call scp03 = call_of(URDOS_SD_BY_SCP03, MNO, false);
    urdos_sd_call ssd = call_of(URDOS_SD_BY_SCP80, SSD_AM, false);
    urdos_sd_call none;
    size_t total;
    uint32_t before;
    urdos_load_file_record e;

    card_with(TEST_ON_SLICE_PAGE, true, true);
    /* No INSTALL [for load] before it. */
    CHECK_EQ_U(load_hex(&mno, 0x80u, 0x00u, "C4 01 00"), 0x6985u);
    /* A context of another domain, of the other transport, of another channel: '69 85', and it goes on unharmed. */
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(load_hex(&ssd, 0x00u, 0x00u, "C4"), 0x6985u);
    CHECK_EQ_U(load_hex(&scp03, 0x00u, 0x00u, "C4"), 0x6985u);
    CHECK(card.load.active);
    CHECK_EQ_U(load_package(&mno, PKG_FWLIB, 64u), 0x9000u);
    CHECK(entry_of(0u, PKG_FWLIB, &e));
    card_with(TEST_ON_SLICE_PAGE, true, true);
    card.channel = 1u;
    CHECK_EQ_U(install_for_load(&scp03, PKG_FWLIB, NULL), 0x9000u);
    card.channel = 2u;
    CHECK_EQ_U(load_hex(&scp03, 0x00u, 0x00u, "C4"), 0x6985u);
    card.channel = 1u;
    CHECK_EQ_U(load_package(&scp03, PKG_FWLIB, 64u), 0x9000u);
    card.channel = 0u;
    /* Its own refusals: each ends the load, the area as it was. */
    card_with(TEST_ON_SLICE_PAGE, true, true);
    none = mno;
    none.level = 0u;
    CHECK(install_for_load(&mno, PKG_FWLIB, NULL) == 0x9000u && load_hex(&none, 0x00u, 0x00u, "C4") == 0x6982u && !card.load.active);
    CHECK(install_for_load(&mno, PKG_FWLIB, NULL) == 0x9000u && load_hex(&mno, 0x00u, 0x01u, "C4") == 0x6A86u && !card.load.active);
    none = mno;
    none.response_room = 0u;
    CHECK(install_for_load(&mno, PKG_FWLIB, NULL) == 0x9000u && load_hex(&none, 0x00u, 0x00u, "C4") == 0x6F00u && !card.load.active);
    /* Table 11-58: a DAP Block of a signature of nothing ('6A80', test_dap_form), 'D3' and 'D4', a tag the table does not have. */
    CHECK(refused_leaving_nothing(&mno, "E2 0C 4F 08 A0 00 00 01 51 00 00 00 C3 00", 0x6A80u));
    /* An ICV of DES's eight octets (a whole 'D3' of sixteen is taken, test_dap_form). */
    CHECK(refused_leaving_nothing(&mno, "D3 08 00 00 00 00 00 00 00 00", 0x6A80u));
    CHECK(refused_leaving_nothing(&mno, "D4 01 00", 0x6A80u));
    CHECK(refused_leaving_nothing(&mno, "C5 01 00", 0x6A80u));
    /* 'C4''s length: the indefinite form, five octets and more, a longer form than needed, a leading zero, none. */
    CHECK(refused_leaving_nothing(&mno, "C4 80", 0x6A80u));
    CHECK(refused_leaving_nothing(&mno, "C4 85 00 00 00 00 01", 0x6A80u));
    CHECK(refused_leaving_nothing(&mno, "C4 81 05", 0x6A80u));
    CHECK(refused_leaving_nothing(&mno, "C4 82 00 FF", 0x6A80u));
    CHECK(refused_leaving_nothing(&mno, "C4 83 00 01 00", 0x6A80u));
    CHECK(refused_leaving_nothing(&mno, "C4 00", 0x6A80u));
    /* Larger than a linked image can be, larger than the area's room. */
    CHECK(refused_leaving_nothing(&mno, "C4 84 01 00 00 00", 0x6A84u));
    CHECK(refused_leaving_nothing(&mno, "C4 82 FF FF", 0x6A84u));
    /* The Load File Data Block whole and something behind it; the last block with it not whole. */
    CHECK(refused_leaving_nothing(&mno, "C4 01 00 00", 0x6A80u));
    before = extent_of(0u);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(load_hex(&mno, 0x80u, 0x00u, "C4 81 90 00 00"), 0x6A80u);
    CHECK(!card.load.active && extent_of(0u) == before);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(load_hex(&mno, 0x80u, 0x00u, "C4"), 0x6A80u);
    CHECK(!card.load.active && extent_of(0u) == before);
    /* The length across blocks, an empty block between, an empty last block after the data whole: taken. */
    total = load_file_of(fx_octets(PKG_FWLIB), fx_size(PKG_FWLIB));
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x00u, &load_file[0], 1u), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x01u, &load_file[1], 1u), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x02u, &load_file[2], 1u), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x03u, NULL, 0u), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x04u, &load_file[3], total - 3u), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x05u, &load_file[3], 1u), 0x6A80u);
    CHECK(!card.load.active && extent_of(0u) == before);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x00u, load_file, total), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x80u, 0x01u, NULL, 0u), 0x9000u);
    CHECK(entry_of(0u, PKG_FWLIB, &e) && extent_of(0u) == images_top(0u));
    /* P1's bits b7 to b1 are RFU and "should not be checked" (CIC v2.1 page 64). */
    card_with(TEST_ON_SLICE_PAGE, true, true);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x7Fu, 0x00u, load_file, total - 1u), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0xFFu, 0x01u, &load_file[total - 1u], 1u), 0x9000u);
    CHECK(entry_of(0u, PKG_FWLIB, &e));
}

/* ---- the last LOAD: hash, the CAP file, the linker, the registry, the heap ---- */

/* A whole load of raw load file octets `lf` under the load file AID `aid` with an optional hash: the last answer. */
static unsigned load_raw(const urdos_sd_call *call, const uint8_t *aid, uint8_t aid_len, const uint8_t *hash, const uint8_t *lf, size_t size)
{
    size_t total;

    if (install_aid(call, aid, aid_len, hash) != 0x9000u) {
        return 0u;
    }
    total = load_file_of(lf, size);
    return load_blocks(call, total, 200u);
}

static urdos_area *profile_heap(void *ctx)
{
    (void)ctx;
    return urdos_applet_rt_area(&card, 0u, URDOS_AREA_HEAP);
}

static void test_last_block(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t other[URDOS_APPLET_AID_MAX];
    uint8_t aid_len;
    uint8_t digest[URDOS_SHA256_LEN];
    uint8_t damaged[4096];
    uint32_t before;
    size_t n;
    urdos_load_file_record e;
    unsigned i;

    card_with(TEST_ON_SLICE_PAGE, true, true);
    before = extent_of(0u);
    aid_len = package_aid(PKG_FWLIB, aid);
    CHECK(urdos_sha256(fx_octets(PKG_FWLIB), fx_size(PKG_FWLIB), digest));
    /* The hash given and not the octets' (CIC v2.1 page 65: '6982'). */
    digest[31] ^= 0x01u;
    CHECK_EQ_U(load_raw(&mno, aid, aid_len, digest, fx_octets(PKG_FWLIB), fx_size(PKG_FWLIB)), 0x6982u);
    CHECK(as_before(before, PKG_FWLIB));
    digest[31] ^= 0x01u;
    /* The load file AID not the CAP file's package (GPCS v2.4 clause 11.5.2.3.1). */
    (void)package_aid(PKG_OBJECTS, other);
    CHECK_EQ_U(load_raw(&mno, other, aid_len, NULL, fx_octets(PKG_FWLIB), fx_size(PKG_FWLIB)), 0x6A80u);
    CHECK(as_before(before, PKG_FWLIB));
    /* A load file the runtime's reader refuses: one octet of its format changed. */
    n = fx_size(PKG_FWLIB);
    CHECK(fx_spoiled(fx_octets(PKG_FWLIB), n, damaged, sizeof(damaged)));
    CHECK_EQ_U(load_raw(&mno, aid, aid_len, NULL, damaged, n), 0x6A80u);
    CHECK(as_before(before, PKG_FWLIB));
    /* An import no package of the owner has (fwserver before fwlib): the unsatisfied load, '69 85' (D5). */
    aid_len = package_aid(PKG_FWSERVER, aid);
    CHECK_EQ_U(load_raw(&mno, aid, aid_len, NULL, fx_octets(PKG_FWSERVER), fx_size(PKG_FWSERVER)), 0x6985u);
    CHECK(as_before(before, PKG_FWSERVER));
    /* The same through the step itself, which says why: URDOS_LINK_IMPORT_UNKNOWN. */
    {
        urdos_load_target t;
        urdos_load_link_error le;
        uint32_t at = 0u;
        urdos_area *a;

        memset(&t, 0, sizeof(t));
        test_work_begins();
        a = package_area(0u);
        if (a == NULL) {
            CHECK(urdos_platform_area_create(test_card_platform(), 0u, URDOS_AREA_PACKAGE, PKG_UNITS) == URDOS_PLATFORM_OK);
            urdos_card_applet_areas(&card);
            a = package_area(0u);
        }
        CHECK(a != NULL);
        if (a != NULL) {
            t.package = a;
            t.heap = profile_heap;
            t.rt = card.applet_rt;
            t.built = fx_api_stub;
            CHECK_EQ_U(urdos_applet_rt_load_file_keep(a, fx_size(PKG_FWSERVER), &at), URDOS_LOAD_FILE_OK);
            CHECK(urdos_area_write(a, at, fx_octets(PKG_FWSERVER), fx_size(PKG_FWSERVER)) == URDOS_PLATFORM_OK);
            CHECK_EQ_U(urdos_load_link(&t, at, fx_size(PKG_FWSERVER), aid, aid_len, MNO_SD, sizeof(MNO_SD), NULL, digest, &e, &le),
                       URDOS_LOADED_LINK);
            CHECK_EQ_U(le.reason, URDOS_LINK_IMPORT_UNKNOWN);
            CHECK(a->extent == images_top(0u));
            /* The set the registry opened over its own frame is closed on a refusal too (the runtime's own check). */
            CHECK(card.applet_rt != NULL);
        }
        test_work_ends();
    }
    /* An import of a resident library at a version the card's does not satisfy. */
    n = fx_library(FXL_IMPORT_TOO_NEW, 0u, built_file, sizeof(built_file), aid, &built_aid_len);
    CHECK_EQ_U(load_raw(&mno, aid, built_aid_len, NULL, built_file, n), 0x6985u);
    /* A load file under a resident library's AID: refused as an AID already there. */
    n = fx_library(FXL_RESIDENT_AID, 0u, built_file, sizeof(built_file), aid, &built_aid_len);
    CHECK_EQ_U(load_raw(&mno, aid, built_aid_len, NULL, built_file, n), 0x6985u);
    /* A row of the resident API the card has not built (A7, A8): objects refused, the row of an applet's registration taken out of the card's rows. */
    fx_runtime_give(fx_api_but_register);
    aid_len = package_aid(PKG_OBJECTS, aid);
    before = extent_of(0u);
    CHECK_EQ_U(load_raw(&mno, aid, aid_len, NULL, fx_octets(PKG_OBJECTS), fx_size(PKG_OBJECTS)), 0x6985u);
    CHECK(as_before(before, PKG_OBJECTS));
    place_give(true);
    /* Eight load files fill the registry (URDOS_LOAD_FILES_MAX): the ninth '6A 84', nothing of it kept. */
    before = 0u;
    for (i = 0u; i < URDOS_LOAD_FILES_MAX + 1u; i++) {
        unsigned sw;

        n = fx_library(FXL_NUMBERED, (uint8_t)i, built_file, sizeof(built_file), aid, &built_aid_len);
        sw = load_raw(&mno, aid, built_aid_len, NULL, built_file, n);
        CHECK_EQ_U(sw, (i < URDOS_LOAD_FILES_MAX) ? 0x9000u : 0x6A84u);
    }
    CHECK(extent_of(0u) == images_top(0u) && extent_of(0u) > before);
    printf("sd load: the last LOAD: hash, the load file's AID, the reader, an unknown import, a version, a resident's AID, an unbuilt row, "
           "a full registry, each refused with nothing kept\n");
}

/* The heap: made for a package with static fields when the owner has none; none to be had; the arena untouched. */
static void test_heap(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_sd_call isda = call_of(URDOS_SD_BY_SCP03, URDOS_ISD_A_INDEX, true);
    urdos_load_file_record e;
    uint16_t room = 0u;
    uint32_t heap_extent = 0u;

    /*
     * No heap: the last LOAD makes one of HEAP_ROOM units, and on the test platform its pages run out under the static
     * field image. The command's transaction is doomed (urdos/applet_rt.h URDOS_LOADED_STATICS): its commit fails
     * and nothing of it stays, the heap it made included; the blocks earlier commands kept are given back by the next load.
     */
    card_with(TEST_ON_SLICE_PAGE, true, false);
    CHECK(!urdos_platform_area_info(test_card_platform(), 0u, URDOS_AREA_HEAP, &room, &heap_extent));
    CHECK_EQ_U(install_for_load(&mno, PKG_OBJECTS, NULL), 0x9000u);
    {
        size_t total = load_file_of(fx_octets(PKG_OBJECTS), fx_size(PKG_OBJECTS));
        size_t at = 0u;
        uint8_t number = 0u;
        urdos_command c;
        urdos_response r;

        while (total - at > 240u) {
            CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, number, &load_file[at], 240u), 0x9000u);
            at += 240u;
            number++;
        }
        memset(&c, 0, sizeof(c));
        c.cla = 0x80u;
        c.ins = 0xE8u;
        c.p1 = 0x80u;
        c.p2 = number;
        c.data = &load_file[at];
        c.data_len = (uint16_t)(total - at);
        r.buf = answer;
        r.len = 0u;
        CHECK(urdos_tx_begin(urdos_card_tx(&card)));
        (void)urdos_sd_load(&card, &mno, &c, &r);
        CHECK(!urdos_tx_commit(urdos_card_tx(&card)));
    }
    CHECK(!card.load.active && !entry_of(0u, PKG_OBJECTS, &e));
    CHECK(!urdos_platform_area_info(test_card_platform(), 0u, URDOS_AREA_HEAP, &room, &heap_extent));
    CHECK(extent_of(0u) > images_top(0u));
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(load_package(&mno, PKG_FWLIB, 240u), 0x9000u);
    CHECK(extent_of(0u) == images_top(0u));
    /* A heap there: the static field image made in it, the transient arena as it was (statics_in lends, never attaches). */
    card_with(TEST_ON_SLICE_SECTOR, true, true);
    CHECK(urdos_platform_area_info(test_card_platform(), 0u, URDOS_AREA_HEAP, &room, &heap_extent));
    CHECK_EQ_U(install_for_load(&mno, PKG_OBJECTS, NULL), 0x9000u);
    CHECK_EQ_U(load_package(&mno, PKG_OBJECTS, 240u), 0x9000u);
    CHECK(entry_of(0u, PKG_OBJECTS, &e));
    {
        uint32_t now = 0u;

        CHECK(urdos_platform_area_info(test_card_platform(), 0u, URDOS_AREA_HEAP, &room, &now) && now > heap_extent);
        heap_extent = now;
    }
    CHECK_EQ_U(install_for_load(&isda, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(load_package(&isda, PKG_FWLIB, 255u), 0x9000u);
}

/* ---- the context: across commands, and what ends it ---- */

static void test_context(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_sd_call scp03 = call_of(URDOS_SD_BY_SCP03, MNO, false);
    urdos_sd_call isda = call_of(URDOS_SD_BY_SCP03, URDOS_ISD_A_INDEX, true);
    size_t total;
    uint32_t top;
    urdos_load_file_record e;

    card_with(TEST_ON_SLICE_PAGE, true, true);
    total = load_file_of(fx_octets(PKG_FWLIB), fx_size(PKG_FWLIB));
    top = images_top(0u);
    /*
     * A card reset deletes it (TS 102 226 v19 clause 8.2.1.0); what it kept is given back by the next load, which then
     * goes through whole.
     */
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x00u, load_file, 100u), 0x9000u);
    CHECK(extent_of(0u) > top);
    urdos_card_reset(&card);
    CHECK(!card.load.active);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x01u, &load_file[100], 100u), 0x6985u);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(load_blocks(&mno, total, 150u), 0x9000u);
    CHECK(entry_of(0u, PKG_FWLIB, &e) && extent_of(0u) == images_top(0u));
    /* A new INSTALL [for load] ends the one before and gives back what it kept at once. */
    card_with(TEST_ON_SLICE_PAGE, true, true);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x00u, load_file, 100u), 0x9000u);
    CHECK(extent_of(0u) > top);
    CHECK_EQ_U(install_for_load(&mno, PKG_OBJECTS, NULL), 0x9000u);
    CHECK_EQ_U(extent_of(0u), 0xFFFFFFFFu);
    /* Under SCP03 it is the session's: the session's end on its channel ends it; another channel's end does not. */
    card_with(TEST_ON_SLICE_PAGE, true, true);
    CHECK_EQ_U(install_for_load(&scp03, PKG_FWLIB, NULL), 0x9000u);
    urdos_domain_session_end(&card, 1u);
    CHECK(card.load.active);
    urdos_domain_session_end(&card, 0u);
    CHECK(!card.load.active);
    /* Under SCP80 a session's end is no load's end (the compact format keeps it across command sessions). */
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    urdos_domain_session_end(&card, 0u);
    CHECK(card.load.active);
    /* A change of the enabled profile ends a load into the profile's area, not one into the ISD-A's. */
    urdos_card_after_switch(&card);
    CHECK(!card.load.active);
    place_give(true);
    CHECK_EQ_U(install_for_load(&isda, PKG_FWLIB, NULL), 0x9000u);
    urdos_card_after_switch(&card);
    CHECK(card.load.active);
    place_give(true);
    /*
     * With a package area there before the load (a load file in it): a refusal gives back what the load kept, the area as
     * it was; a LOAD whose command was not kept (its transaction aborted after the keep) leaves the area unlike the context,
     * and the next LOAD is '69 85'.
     */
    card_with(TEST_ON_SLICE_PAGE, true, true);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(load_package(&mno, PKG_FWLIB, 240u), 0x9000u);
    top = extent_of(0u);
    CHECK(top == images_top(0u) && top != 0xFFFFFFFFu);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWSERVER, NULL), 0x9000u);
    total = load_file_of(fx_octets(PKG_FWSERVER), fx_size(PKG_FWSERVER));
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x00u, load_file, 100u), 0x9000u);
    CHECK(extent_of(0u) > top);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x05u, &load_file[100], 100u), 0x6A86u);
    CHECK(!card.load.active && extent_of(0u) == top);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWSERVER, NULL), 0x9000u);
    {
        urdos_command c;
        urdos_response r;

        memset(&c, 0, sizeof(c));
        c.cla = 0x80u;
        c.ins = 0xE8u;
        c.data = load_file;
        c.data_len = 100u;
        r.buf = answer;
        r.len = 0u;
        CHECK(urdos_tx_begin(urdos_card_tx(&card)));
        CHECK_EQ_U(urdos_sd_load(&card, &mno, &c, &r), 0x9000u);
        urdos_tx_abort(urdos_card_tx(&card));
    }
    CHECK(card.load.active && extent_of(0u) == top);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x01u, &load_file[100], 100u), 0x6985u);
    CHECK_EQ_U(extent_of(0u), top);
    /* A LOAD whose command was not kept, the area made by it: the area goes with the command. */
    total = load_file_of(fx_octets(PKG_FWLIB), fx_size(PKG_FWLIB));
    card_with(TEST_ON_SLICE_PAGE, true, true);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    {
        urdos_command c;
        urdos_response r;

        memset(&c, 0, sizeof(c));
        c.cla = 0x80u;
        c.ins = 0xE8u;
        c.data = load_file;
        c.data_len = 100u;
        r.buf = answer;
        r.len = 0u;
        CHECK(urdos_tx_begin(urdos_card_tx(&card)));
        CHECK_EQ_U(urdos_sd_load(&card, &mno, &c, &r), 0x9000u);
        urdos_tx_abort(urdos_card_tx(&card));
        /* The card reads its open areas again after an abort, as its command frame has the platform do. */
    }
    CHECK(card.load.active);
    CHECK_EQ_U(command(urdos_sd_load, &mno, 0xE8u, 0x00u, 0x01u, &load_file[100], 100u), 0x6985u);
    /* The package area that command made went with it. */
    CHECK_EQ_U(extent_of(0u), 0xFFFFFFFFu);
}

/* ---- the power cut at every flash operation of a whole load ---- */

/* A command whose transaction may not be kept (the power goes): nothing is checked, the status word is the answer. */
static unsigned command_quiet(urdos_sd_handler *handler, const urdos_sd_call *call, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data,
                              size_t len, bool *kept)
{
    urdos_command cmd;
    urdos_response resp;
    urdos_sw sw = 0u;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = ins;
    cmd.p1 = p1;
    cmd.p2 = p2;
    cmd.data = data;
    cmd.data_len = (uint16_t)len;
    resp.buf = answer;
    resp.len = 0u;
    *kept = false;
    if (urdos_tx_begin(urdos_card_tx(&card))) {
        sw = handler(&card, call, &cmd, &resp);
        *kept = urdos_tx_commit(urdos_card_tx(&card));
    }
    answer_len = resp.len;
    return sw;
}

/* INSTALL [for load] of `package` and its LOADs of `block` octets, until a command is not kept or not '90 00'; how many were. */
static unsigned sequence(const urdos_sd_call *call, uint8_t package, size_t block)
{
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t data[64];
    uint8_t aid_len = package_aid(package, aid);
    size_t len = for_load_data(data, aid, aid_len, NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
    size_t total = load_file_of(fx_octets(package), fx_size(package));
    size_t at = 0u;
    uint8_t number = 0u;
    unsigned done = 0u;
    bool kept = false;

    if (command_quiet(urdos_sd_install, call, 0xE6u, 0x02u, 0x00u, data, len, &kept) != 0x9000u || !kept) {
        return done;
    }
    done++;
    while (at < total) {
        size_t n = (total - at < block) ? total - at : block;

        if (command_quiet(urdos_sd_load, call, 0xE8u, (at + n == total) ? 0x80u : 0x00u, number, &load_file[at], n, &kept) != 0x9000u || !kept) {
            return done;
        }
        done++;
        number++;
        at += n;
    }
    return done;
}

static void test_power(test_backing backing, uint16_t owner)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    urdos_sd_call call = (owner == ISDA) ? call_of(URDOS_SD_BY_SCP03, URDOS_ISD_A_INDEX, true) : call_of(URDOS_SD_BY_SCP80, MNO, false);
    uint8_t package = (owner == ISDA) ? PKG_FWLIB : PKG_OBJECTS;
    unsigned long total;
    unsigned long cut;
    unsigned commands;
    unsigned before = 0u;
    unsigned after = 0u;
    urdos_load_file_record e;

    card_with(backing, true, true);
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    place_give(true);
    card_flash.ops = 0u;
    commands = sequence(&call, package, 255u);
    total = card_flash.ops;
    CHECK(entry_of(owner, package, &e) && commands >= 3u && total >= 3u);
    for (cut = 1u; cut <= total * 3u; cut++) {
        bool present;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give(true);
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        (void)sequence(&call, package, 255u);
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            printf("  sd load, %s: after a cut at operation %lu (style %u) the card does not start\n", test_backing_name(backing),
                   (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
            return;
        }
        place_give(true);
        /* The registry reads whole, the load file in it whole or not at all. */
        CHECK(package_area(owner) == NULL || urdos_applet_rt_load_files_sound(package_area(owner)));
        present = entry_of(owner, package, &e);
        if (present) {
            after++;
            /* Already there: a second request is refused, and the area holds nothing above its images. */
            CHECK_EQ_U(install_for_load(&call, package, NULL), 0x6985u);
            CHECK(extent_of(owner) == images_top(owner));
        } else {
            before++;
            /* Not there: the next request gives back what the cut left and the load goes through whole. */
            if (sequence(&call, package, 255u) != commands || !entry_of(owner, package, &e) || extent_of(owner) != images_top(owner)) {
                CHECK(false);
                printf("  sd load, %s: after a cut at operation %lu (style %u) the load does not go through again whole\n",
                       test_backing_name(backing), (cut - 1u) % total + 1u, (unsigned)((cut - 1u) / total));
                return;
            }
        }
        CHECK(!card_flash.violation);
    }
    CHECK(before > 0u && after > 0u);
    printf("sd load, %s, %s: INSTALL [for load] and %u LOADs, the power cut at each of %lu flash operations in 3 styles: %u times "
           "the load file not there (and loaded whole after), %u times there whole\n",
           test_backing_name(backing), (owner == ISDA) ? "the ISD-A's area" : "a profile's area", commands - 1u, total, before, after);
}

/* ---- the registry's keep and trim, and the hash over an accessor, at their bounds ---- */

static const uint8_t *hashed;
static bool hashed_read(void *ctx, uint32_t at, uint8_t *dst, uint16_t len)
{
    const uint32_t *size = ctx;

    if (at > *size || len > *size - at) {
        return false;
    }
    memcpy(dst, &hashed[at], len);
    return true;
}

static bool refusing_read(void *ctx, uint32_t at, uint8_t *dst, uint16_t len)
{
    (void)ctx;
    (void)at;
    (void)dst;
    (void)len;
    return false;
}

static void test_sha256_read(void)
{
    static const uint32_t SIZES[] = { 0u, 1u, 63u, 64u, 65u, 127u, 128u, 1000u, 2796u };
    uint8_t one[URDOS_SHA256_LEN];
    uint8_t two[URDOS_SHA256_LEN];
    unsigned i;

    hashed = fx_octets(PKG_OBJECTS);
    /* Against the one-shot SHA-256 of the same octets (urdos_sha256, held to its own references), at every block bound. */
    for (i = 0u; i < sizeof(SIZES) / sizeof(SIZES[0]); i++) {
        uint32_t size = SIZES[i];

        CHECK(urdos_sha256(hashed, size, one) && urdos_sha256_read(hashed_read, &size, size, two) && memcmp(one, two, sizeof(one)) == 0);
    }
    /* An accessor that refuses, one that has fewer octets than asked for, no accessor, no output: false, the output untouched. */
    memset(two, 0x5A, sizeof(two));
    {
        uint32_t size = 10u;

        CHECK(!urdos_sha256_read(refusing_read, NULL, 1u, two));
        CHECK(!urdos_sha256_read(hashed_read, &size, 11u, two));
        CHECK(!urdos_sha256_read(NULL, &size, 1u, two));
        CHECK(!urdos_sha256_read(hashed_read, &size, 1u, NULL));
    }
    CHECK(two[0] == 0x5Au && two[31] == 0x5Au);
}

/* ---- DAP Blocks, the Ciphered Load File Data Block, the longer hashes (UICCC-06) ---- */

#include "dap.h"
#include "vectors/dap.inc"

/* The domains these tests make: DAP Verification (6), Mandated DAP Verification (7), Ciphered LFDB (8), each with AM. */
#define SD_DAP 6u
#define SD_MANDATED 7u
#define SD_CIPHER 8u

static uint8_t vbuf[1024];

/* A key record '01' of `version` for `domain`: one component, or two (an ECC point and its reference, an RSA modulus and exponent). */
static void record_put(uint8_t domain, uint8_t version, uint8_t t1, const char *v1, uint8_t t2, const char *v2)
{
    urdos_sd_record r;
    size_t n;

    memset(&r, 0, sizeof(r));
    r.version = version;
    r.id = URDOS_KID_MECHANISM;
    r.attr.access = URDOS_SD_ACCESS_DOMAIN;
    n = hex_bytes(v1, &r.values[0], sizeof(r.values));
    r.c[0].type = t1;
    r.c[0].len = (uint16_t)n;
    r.c[0].at = 0u;
    r.count = 1u;
    r.values_len = (uint16_t)n;
    if (v2 != NULL) {
        size_t m = hex_bytes(v2, &r.values[n], sizeof(r.values) - n);

        r.c[1].type = t2;
        r.c[1].len = (uint16_t)m;
        r.c[1].at = (uint16_t)n;
        r.count = 2u;
        r.values_len = (uint16_t)(n + m);
    }
    test_work_begins();
    CHECK_EQ_U(urdos_sd_record_write(card.fs, domain, &r), URDOS_FS_OK);
    test_work_ends();
}

static void record_gone(uint8_t domain, uint8_t version)
{
    test_work_begins();
    CHECK_EQ_U(urdos_sd_record_delete(card.fs, domain, version, URDOS_KID_MECHANISM), URDOS_FS_OK);
    test_work_ends();
}

/* INSTALL [for load] of fwlib by `call` with a hash of `hash_hex` (NULL for none). */
static unsigned install_hashed(const urdos_sd_call *call, const char *hash_hex)
{
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t hash[URDOS_LOAD_HASH_MAX];
    uint8_t data[128];
    uint8_t aid_len = package_aid(PKG_FWLIB, aid);
    size_t hl = (hash_hex != NULL) ? hex_bytes(hash_hex, hash, sizeof(hash)) : 0u;
    size_t len = for_load_data(data, aid, aid_len, NULL, 0u, hash, (uint8_t)hl, NULL, 0u, NULL, 0u);

    return command(urdos_sd_install, call, 0xE6u, 0x02u, 0x00u, data, len);
}

/* A BER length into `dst` at `at` (one to three octets). */
static size_t ber_length(uint8_t *dst, size_t at, size_t n)
{
    if (n < 0x80u) {
        dst[at++] = (uint8_t)n;
    } else if (n < 0x100u) {
        dst[at++] = 0x81u;
        dst[at++] = (uint8_t)n;
    } else {
        dst[at++] = 0x82u;
        dst[at++] = (uint8_t)(n >> 8);
        dst[at++] = (uint8_t)n;
    }
    return at;
}

/* A DAP Block of Table 11-58 into load_file at `at`: 'E2' { '4F' the domain's AID, 'C3' the signature }. */
static size_t dap_block_put(size_t at, uint8_t domain, const char *sig_hex)
{
    uint8_t sig[URDOS_GP_SIGNATURE_MAX];
    size_t sl = hex_bytes(sig_hex, sig, sizeof(sig));
    size_t inner = 2u + sizeof(MNO_SD) + 1u + ((sl < 0x80u) ? 1u : (sl < 0x100u) ? 2u : 3u) + sl;

    load_file[at++] = 0xE2u;
    at = ber_length(load_file, at, inner);
    load_file[at++] = 0x4Fu;
    load_file[at++] = (uint8_t)sizeof(MNO_SD);
    memcpy(&load_file[at], MNO_SD, sizeof(MNO_SD));
    load_file[at + 7u] = domain;
    at += sizeof(MNO_SD);
    load_file[at++] = 0xC3u;
    at = ber_length(load_file, at, sl);
    memcpy(&load_file[at], sig, sl);
    return at + sl;
}

/* FX_LIB's Load File Data Block in clear behind what load_file holds up to `at`. */
static size_t clear_block_put(size_t at)
{
    load_file[at++] = 0xC4u;
    at = ber_length(load_file, at, fx_size(PKG_FWLIB));
    memcpy(&load_file[at], fx_octets(PKG_FWLIB), fx_size(PKG_FWLIB));
    return at + fx_size(PKG_FWLIB);
}

/* 'D3' with the ICV (or none) and 'D4' with the cipher text of `hex`. */
static size_t ciphered_block_put(size_t at, bool icv, const char *hex)
{
    size_t n = hex_bytes(hex, vbuf, sizeof(vbuf));

    if (icv) {
        load_file[at++] = 0xD3u;
        load_file[at++] = 16u;
        at += hex_bytes(LFDB_ICV, &load_file[at], 16u);
    }
    load_file[at++] = 0xD4u;
    at = ber_length(load_file, at, n);
    memcpy(&load_file[at], vbuf, n);
    return at + n;
}

/* A whole load: INSTALL [for load] with the hash, then load_file's `total` octets in blocks of `block`; the last status word. */
static unsigned dap_load(const urdos_sd_call *call, const char *hash_hex, size_t total, size_t block)
{
    unsigned sw = install_hashed(call, hash_hex);

    return (sw != 0x9000u) ? sw : load_blocks(call, total, block);
}

/* fwlib's load, refused with `want` and nothing of it kept, or taken and then deleted from the registry again. */
static bool dap_case(const urdos_sd_call *call, const char *hash_hex, size_t total, size_t block, unsigned want, const char *what)
{
    uint32_t before = extent_of(0u);
    urdos_load_file_record e;
    unsigned sw = dap_load(call, hash_hex, total, block);

    if (sw != want) {
        printf("  sd load (B5/B6): %s answered %04X, expected %04X\n", what, sw, want);
        return false;
    }
    if (want != 0x9000u) {
        return !card.load.active && extent_of(0u) == before && !entry_of(0u, PKG_FWLIB, &e);
    }
    return entry_of(0u, PKG_FWLIB, &e);
}

/* A card with the three domains of these tests (AM each, PERSONALIZED) and no load file of fwlib. */
static void dap_card(void)
{
    card_with(TEST_ON_SLICE_PAGE, true, true);
    domain_made(SD_DAP, 0xC0u, 0xC0u, 0x00u, URDOS_SD_PERSONALIZED);
    domain_made(SD_MANDATED, 0x81u, 0xC0u, 0x00u, 0x07u);
    domain_made(SD_CIPHER, 0x80u, 0xC0u, 0x40u, URDOS_SD_PERSONALIZED);
}

static void test_dap(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_sd_call dap = call_of(URDOS_SD_BY_SCP80, SD_DAP, false);
    urdos_sd_call ssd = call_of(URDOS_SD_BY_SCP80, SSD_AM, false);
    static const size_t BLOCKS[] = { 1u, 3u, 16u, 17u, 64u, 255u };
    size_t total;
    unsigned b;

    /* The associated domain has DAP Verification and an AES-128 key '73': a good DAP Block in every block size. */
    for (b = 0u; b < sizeof(BLOCKS) / sizeof(BLOCKS[0]); b++) {
        dap_card();
        record_put(SD_DAP, URDOS_KVN_DAP, URDOS_SD_AES_TYPE, DAP_AES128_KEY, 0u, NULL);
        total = clear_block_put(dap_block_put(0u, SD_DAP, DAP_AES128_SIG));
        CHECK(dap_case(&dap, DAP_LFDBH_256, total, BLOCKS[b], 0x9000u, "a good AES DAP"));
    }
    dap_card();
    record_put(SD_DAP, URDOS_KVN_DAP, URDOS_SD_AES_TYPE, DAP_AES128_KEY, 0u, NULL);
    /* CIC v2.1 clause 5.9.2.3: no DAP Block of the associated domain, '6985'; a signature that does not verify, '6982'. */
    total = clear_block_put(0u);
    CHECK(dap_case(&dap, DAP_LFDBH_256, total, 255u, 0x6985u, "no DAP Block"));
    total = clear_block_put(dap_block_put(0u, SD_DAP, DAP_AES128_SIG));
    /* The last octet of the signature, before 'C4' and its three length octets. */
    load_file[total - fx_size(PKG_FWLIB) - 5u] ^= 0x01u;
    CHECK(dap_case(&dap, DAP_LFDBH_256, total, 255u, 0x6982u, "a wrong signature"));
    /* A signature of another length than the key's scheme gives (B.2.2: 16 octets). */
    total = clear_block_put(dap_block_put(0u, SD_DAP, "00112233445566778899AABBCCDDEE"));
    CHECK(dap_case(&dap, DAP_LFDBH_256, total, 255u, 0x6982u, "a short signature"));
    /* Another hash in the request: the DAP is over the request's hash (GPCS v2.4 page 110), so it fails there ('6982'). */
    {
        char other[2u * URDOS_SHA256_LEN + 1u];

        memcpy(other, DAP_LFDBH_256, sizeof(other));
        other[0] = (other[0] == '0') ? '1' : '0';
        total = clear_block_put(dap_block_put(0u, SD_DAP, DAP_AES128_SIG));
        CHECK(dap_case(&dap, other, total, 255u, 0x6982u, "a hash that is not the load file's"));
    }
    /* A DAP Block with no hash in INSTALL [for load] ('6982'), taken by a domain that needs none (the MNO-SD). */
    total = clear_block_put(dap_block_put(0u, SD_DAP, DAP_AES128_SIG));
    CHECK(dap_case(&mno, NULL, total, 255u, 0x6982u, "a DAP Block without a hash"));
    /* Not enforced but present, to a domain with DAP Verification: verified, and the load taken (GPCS v2.4 page 110). */
    CHECK(dap_case(&mno, DAP_LFDBH_256, total, 255u, 0x9000u, "an unenforced DAP Block"));
    dap_card();
    record_put(SD_DAP, URDOS_KVN_DAP, URDOS_SD_AES_TYPE, DAP_AES128_KEY, 0u, NULL);
    /* A DAP Block naming a domain without either DAP privilege (the MNO-SD, a supplementary domain), or none of the profile. */
    record_put(SSD_AM, URDOS_KVN_DAP, URDOS_SD_AES_TYPE, DAP_AES128_KEY, 0u, NULL);
    total = clear_block_put(dap_block_put(0u, SSD_AM, DAP_AES128_SIG));
    CHECK(dap_case(&ssd, DAP_LFDBH_256, total, 255u, 0x6982u, "a DAP of a domain without the privilege"));
    total = clear_block_put(dap_block_put(0u, 0x0Eu, DAP_AES128_SIG));
    CHECK(dap_case(&ssd, DAP_LFDBH_256, total, 255u, 0x6982u, "a DAP of no domain"));
    /* A domain with the privilege but no key '73' (C.1.2: "shall fail if the DAP Verification key is not present"). */
    record_gone(SD_DAP, URDOS_KVN_DAP);
    total = clear_block_put(dap_block_put(0u, SD_DAP, DAP_AES128_SIG));
    CHECK(dap_case(&dap, DAP_LFDBH_256, total, 255u, 0x6982u, "a domain without its DAP key"));
    /* A domain that is not PERSONALIZED ('6982'). */
    record_put(SD_DAP, URDOS_KVN_DAP, URDOS_SD_AES_TYPE, DAP_AES128_KEY, 0u, NULL);
    test_work_begins();
    CHECK(urdos_sd_life_cycle_write(card.fs, SD_DAP, 0x07u));
    test_work_ends();
    total = clear_block_put(dap_block_put(0u, SD_DAP, DAP_AES128_SIG));
    CHECK(dap_case(&mno, DAP_LFDBH_256, total, 255u, 0x6982u, "a DAP of a domain that is not PERSONALIZED"));
    printf("sd load: DAP Blocks verified in blocks of 1 to 255 octets; missing, wrong, short, of another hash, without a "
           "hash, unenforced, of a domain without the privilege, of none, without its key, not PERSONALIZED\n");
}

static void test_dap_schemes(void)
{
    static const struct {
        const char *what;
        uint8_t t1;
        const char *v1;
        uint8_t t2;
        const char *v2;
        const char *hash;
        const char *sig;
        unsigned want;
    } ROWS[] = {
        { "AES-128, SHA-256", URDOS_SD_AES_TYPE, DAP_AES128_KEY, 0u, NULL, DAP_LFDBH_256, DAP_AES128_SIG, 0x9000u },
        { "AES-192, SHA-384", URDOS_SD_AES_TYPE, DAP_AES192_KEY, 0u, NULL, DAP_LFDBH_384, DAP_AES192_SIG, 0x9000u },
        { "AES-256, SHA-512", URDOS_SD_AES_TYPE, DAP_AES256_KEY, 0u, NULL, DAP_LFDBH_512, DAP_AES256_SIG, 0x9000u },
        { "AES-128, SHA-512", URDOS_SD_AES_TYPE, DAP_AES128_KEY, 0u, NULL, DAP_LFDBH_512, DAP_AES128_512_SIG, 0x9000u },
        /* Table C-3: AES-192 takes SHA-384 or SHA-512, AES-256 SHA-512 alone. */
        { "AES-192 over SHA-256", URDOS_SD_AES_TYPE, DAP_AES192_KEY, 0u, NULL, DAP_LFDBH_256, DAP_AES192_SIG, 0x6982u },
        { "AES-256 over SHA-384", URDOS_SD_AES_TYPE, DAP_AES256_KEY, 0u, NULL, DAP_LFDBH_384, DAP_AES256_SIG, 0x6982u },
        { "ECDSA P-256", URDOS_KEY_ECC_PUBLIC, DAP_P256_Q, URDOS_KEY_ECC_REFERENCE, "00", DAP_LFDBH_256, DAP_P256_SIG, 0x9000u },
        { "ECDSA brainpoolP256r1", URDOS_KEY_ECC_PUBLIC, DAP_BP256_Q, URDOS_KEY_ECC_REFERENCE, "03", DAP_LFDBH_256, DAP_BP256_SIG, 0x9000u },
        { "ECDSA on the other curve", URDOS_KEY_ECC_PUBLIC, DAP_P256_Q, URDOS_KEY_ECC_REFERENCE, "03", DAP_LFDBH_256, DAP_P256_SIG, 0x6982u },
        { "RSA scheme 2, 2048 bits", URDOS_KEY_RSA_N, DAP_RSA2048_N, URDOS_KEY_RSA_E, DAP_RSA2048_E, DAP_LFDBH_256, DAP_RSA2048_SIG, 0x9000u },
        { "RSA scheme 1, 1024 bits", URDOS_KEY_RSA_N, DAP_RSA1024_N, URDOS_KEY_RSA_E, DAP_RSA1024_E, DAP_LFDBH_256, DAP_RSA1024_SIG, 0x9000u },
        { "RSA scheme 2 with scheme 1's signature", URDOS_KEY_RSA_N, DAP_RSA2048_N, URDOS_KEY_RSA_E, DAP_RSA2048_E, DAP_LFDBH_256, DAP_RSA1024_SIG,
          0x6982u },
        /* A54: triple DES of 16 octets, the Retail MAC of B.1.2.2 over the hash (C.3), 8 octets,
         * over SHA-256 and SHA-512 (Table C-3); the signature of one hash over the other refused. */
        { "triple DES, SHA-256", URDOS_SD_DES_TYPE, DAP_DES_KEY, 0u, NULL, DAP_LFDBH_256, DAP_DES_SIG, 0x9000u },
        { "triple DES, SHA-512", URDOS_SD_DES_TYPE, DAP_DES_KEY, 0u, NULL, DAP_LFDBH_512, DAP_DES_512_SIG, 0x9000u },
        { "triple DES with SHA-256's signature over SHA-512", URDOS_SD_DES_TYPE, DAP_DES_KEY, 0u, NULL, DAP_LFDBH_512, DAP_DES_SIG, 0x6982u },
        { "triple DES with an AES signature", URDOS_SD_DES_TYPE, DAP_DES_KEY, 0u, NULL, DAP_LFDBH_256, DAP_AES128_SIG, 0x6982u },
    };
    urdos_sd_call dap = call_of(URDOS_SD_BY_SCP80, SD_DAP, false);
    unsigned i;
    size_t total;

    for (i = 0u; i < sizeof(ROWS) / sizeof(ROWS[0]); i++) {
        dap_card();
        record_put(SD_DAP, URDOS_KVN_DAP, ROWS[i].t1, ROWS[i].v1, ROWS[i].t2, ROWS[i].v2);
        total = clear_block_put(dap_block_put(0u, SD_DAP, ROWS[i].sig));
        CHECK(dap_case(&dap, ROWS[i].hash, total, 200u, ROWS[i].want, ROWS[i].what));
    }
    printf("sd load: the DAP schemes of GPCS v2.4 Table C-1 with Table C-3's hashes, %u rows against Python's cryptography\n", i);
}

static void test_dap_mandated(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_sd_call dap = call_of(URDOS_SD_BY_SCP80, SD_DAP, false);
    size_t total;

    dap_card();
    record_put(SD_DAP, URDOS_KVN_DAP, URDOS_SD_AES_TYPE, DAP_AES128_KEY, 0u, NULL);
    record_put(SD_MANDATED, URDOS_KVN_DAP, URDOS_KEY_ECC_PUBLIC, DAP_P256_Q, URDOS_KEY_ECC_REFERENCE, "00");
    /* SELECTABLE, the Mandated DAP domain binds nothing (GPCS v2.4 page 110: "and is in the PERSONALIZED state"). */
    total = clear_block_put(0u);
    CHECK(dap_case(&mno, DAP_LFDBH_256, total, 255u, 0x9000u, "Mandated DAP of a SELECTABLE domain"));
    dap_card();
    record_put(SD_DAP, URDOS_KVN_DAP, URDOS_SD_AES_TYPE, DAP_AES128_KEY, 0u, NULL);
    record_put(SD_MANDATED, URDOS_KVN_DAP, URDOS_KEY_ECC_PUBLIC, DAP_P256_Q, URDOS_KEY_ECC_REFERENCE, "00");
    test_work_begins();
    CHECK(urdos_sd_life_cycle_write(card.fs, SD_MANDATED, URDOS_SD_PERSONALIZED));
    test_work_ends();
    /* PERSONALIZED: every load of the profile needs its DAP ('6985' without it). */
    CHECK(dap_case(&mno, DAP_LFDBH_256, total, 255u, 0x6985u, "no Mandated DAP Block"));
    /* Another domain's DAP does not stand in for it (page 111: "the above Security Domain has successfully verified a DAP"). */
    total = clear_block_put(dap_block_put(0u, SD_DAP, DAP_AES128_SIG));
    CHECK(dap_case(&mno, DAP_LFDBH_256, total, 255u, 0x6985u, "another domain's DAP for the Mandated one"));
    /* The associated domain's and the mandated domain's, each needed: one alone is refused, both taken, in either order. */
    total = clear_block_put(dap_block_put(0u, SD_MANDATED, DAP_P256_SIG));
    CHECK(dap_case(&dap, DAP_LFDBH_256, total, 255u, 0x6985u, "the Mandated DAP without the associated domain's"));
    total = clear_block_put(dap_block_put(dap_block_put(0u, SD_DAP, DAP_AES128_SIG), SD_MANDATED, DAP_P256_SIG));
    CHECK(dap_case(&dap, DAP_LFDBH_256, total, 7u, 0x9000u, "both DAPs"));
    dap_card();
    record_put(SD_DAP, URDOS_KVN_DAP, URDOS_SD_AES_TYPE, DAP_AES128_KEY, 0u, NULL);
    record_put(SD_MANDATED, URDOS_KVN_DAP, URDOS_KEY_ECC_PUBLIC, DAP_P256_Q, URDOS_KEY_ECC_REFERENCE, "00");
    test_work_begins();
    CHECK(urdos_sd_life_cycle_write(card.fs, SD_MANDATED, URDOS_SD_PERSONALIZED));
    test_work_ends();
    total = clear_block_put(dap_block_put(dap_block_put(0u, SD_MANDATED, DAP_P256_SIG), SD_DAP, DAP_AES128_SIG));
    CHECK(dap_case(&dap, DAP_LFDBH_256, total, 255u, 0x9000u, "both DAPs, the Mandated one first"));
    printf("sd load: Mandated DAP Verification, SELECTABLE and PERSONALIZED, each domain's own DAP held for itself\n");
}

static void test_dap_form(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    static const struct {
        const char *hex;
        unsigned want;
    } ROWS[] = {
        { "E2 00", 0x6A80u },                                              /* nothing */
        { "E2 0A 4F 08 A0 00 00 01 51 00 00 06", 0x6A80u },                /* no 'C3' */
        { "E2 03 C3 01 00", 0x6A80u },                                     /* no '4F' */
        { "E2 09 4F 04 A0 00 00 01 C3 01 00 00", 0x6A80u },                /* an AID of 4 octets, and the lengths not adding up */
        { "E2 08 4F 04 A0 00 00 01 C3 00", 0x6A80u },                      /* an AID of 4 octets */
        { "E2 0C 4F 08 A0 00 00 01 51 00 00 06 C3 00", 0x6A80u },          /* a signature of nothing */
        { "E2 0F 4F 08 A0 00 00 01 51 00 00 06 C3 01 00 90 00", 0x6A80u }, /* a member behind the signature */
        { "E2 0D C3 01 00 4F 08 A0 00 00 01 51 00 00 06", 0x6A80u },       /* the members swapped */
        { "E2 81 05", 0x6A80u },                                           /* a longer length form than needed */
        { "E2 83 00 00 05", 0x6A80u },                                     /* a length of four octets */
        { "E2 82 00 90", 0x6A80u },                                        /* a leading zero */
        { "E2 82 01 20", 0x6A80u },                                        /* more than the card keeps in RAM */
        { "E2 80", 0x6A80u },                                              /* the indefinite form */
        { "D3 08 00 00 00 00 00 00 00 00", 0x6A80u },                      /* an ICV of DES's block (DEPRECATED) */
        { "D3 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 E2 00", 0x6A80u }, /* a DAP Block behind the ICV */
        { "D3 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 D3", 0x6A80u },    /* the ICV twice */
        { "D3 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 C4 01 00", 0x6A80u }, /* an ICV for a block in clear */
        { "D4 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00", 0x6A80u },       /* 'D4' to a domain without the privilege */
    };
    unsigned i;

    card_with(TEST_ON_SLICE_PAGE, true, true);
    for (i = 0u; i < sizeof(ROWS) / sizeof(ROWS[0]); i++) {
        CHECK(refused_leaving_nothing(&mno, ROWS[i].hex, ROWS[i].want));
    }
    printf("sd load (B5, B6): %u malformed DAP Blocks and ICVs refused, nothing kept\n", i);
}

static void test_ciphered(void)
{
    urdos_sd_call cipher = call_of(URDOS_SD_BY_SCP80, SD_CIPHER, false);
    static const size_t BLOCKS[] = { 1u, 15u, 16u, 17u, 100u, 255u };
    size_t total;
    unsigned b;

    /* A Load File Data Block enciphered by Python's cryptography (C.6), deciphered in every block size and linked. */
    for (b = 0u; b < sizeof(BLOCKS) / sizeof(BLOCKS[0]); b++) {
        dap_card();
        record_put(SD_CIPHER, URDOS_KVN_LFDB, URDOS_SD_AES_TYPE, LFDB_AES128_KEY, 0u, NULL);
        total = ciphered_block_put(0u, true, LFDB_CIPHERED);
        CHECK(dap_case(&cipher, DAP_LFDBH_256, total, BLOCKS[b], 0x9000u, "a ciphered block"));
    }
    /* AES-256 with SHA-512 (Table C-3), and AES-256 with SHA-256 refused ('6985'). */
    dap_card();
    record_put(SD_CIPHER, URDOS_KVN_LFDB, URDOS_SD_AES_TYPE, LFDB_AES256_KEY, 0u, NULL);
    total = ciphered_block_put(0u, true, LFDB_AES256_CIPHERED);
    CHECK(dap_case(&cipher, DAP_LFDBH_256, total, 255u, 0x6985u, "AES-256 over SHA-256"));
    CHECK(dap_case(&cipher, DAP_LFDBH_512, total, 255u, 0x9000u, "AES-256 over SHA-512"));
    dap_card();
    record_put(SD_CIPHER, URDOS_KVN_LFDB, URDOS_SD_AES_TYPE, LFDB_AES128_KEY, 0u, NULL);
    /*
     * The privilege makes 'D4' required ('6985' for 'C4'); 'D4' without 'D3' takes a zero ICV (GPCS v2.4 C.6, UICC
     * Configuration): the cipher text made from the 'D3' ICV then deciphers to something else, refused at the last LOAD
     * ('6A80' or '6982'), and the one made from zeroes is taken.
     */
    total = clear_block_put(0u);
    CHECK(dap_case(&cipher, DAP_LFDBH_256, total, 255u, 0x6985u, "a clear block to the ciphering domain"));
    total = ciphered_block_put(0u, false, LFDB_CIPHERED);
    {
        unsigned sw = dap_load(&cipher, DAP_LFDBH_256, total, 255u);

        CHECK((sw == 0x6A80u || sw == 0x6982u) && !card.load.active);
    }
    total = ciphered_block_put(0u, false, LFDB_ZERO_ICV_CIPHERED);
    CHECK(dap_case(&cipher, DAP_LFDBH_256, total, 255u, 0x9000u, "no ICV, a zero ICV"));
    /* The load file is on the card now: the cases after it on a card without it. */
    dap_card();
    record_put(SD_CIPHER, URDOS_KVN_LFDB, URDOS_SD_AES_TYPE, LFDB_AES128_KEY, 0u, NULL);
    /* The wrong key: padding that is not there, or the hash of the octets not the request's. */
    total = ciphered_block_put(0u, true, LFDB_AES256_CIPHERED);
    {
        unsigned sw = dap_load(&cipher, DAP_LFDBH_256, total, 255u);

        CHECK(sw == 0x6A80u || sw == 0x6982u);
        CHECK(!card.load.active);
    }
    /*
     * A clear text of whole blocks takes a whole block of padding: 512 octets deciphered from 528, the length the hash and
     * the link are over, seen in the context before the last LOAD; the same cipher text with no padding block, '6A80'.
     */
    {
        size_t at = 0u;
        uint8_t number = 0u;
        unsigned sw = 0x9000u;

        CHECK_EQ_U(install_hashed(&cipher, DAP_LFDBH_256), 0x9000u);
        total = ciphered_block_put(0u, true, LFDB_PART_CIPHERED);
        while (at < total && sw == 0x9000u) {
            size_t n = (total - at < 100u) ? total - at : 100u;

            sw = command(urdos_sd_load, &cipher, 0xE8u, 0x00u, number++, &load_file[at], n);
            at += n;
        }
        CHECK(sw == 0x9000u && card.load.part == (uint8_t)URDOS_LOAD_AT_END && card.load.size == 512u && card.load.staged == 528u);
        /* A LOAD out of sequence ends it and gives back what it kept ('6A86', CIC v2.1 clause 5.9.2.2). */
        CHECK_EQ_U(command(urdos_sd_load, &cipher, 0xE8u, 0x80u, (uint8_t)(number + 1u), NULL, 0u), 0x6A86u);
        CHECK(!card.load.active);
        total = ciphered_block_put(0u, true, LFDB_UNPADDED);
        CHECK(dap_case(&cipher, DAP_LFDBH_256, total, 255u, 0x6A80u, "no padding"));
    }
    /* A length that is not of whole blocks. */
    total = ciphered_block_put(0u, true, LFDB_CIPHERED);
    load_file[19u] = 0x82u;
    {
        size_t n = hex_bytes(LFDB_CIPHERED, vbuf, sizeof(vbuf)) - 1u;

        load_file[20u] = (uint8_t)(n >> 8);
        load_file[21u] = (uint8_t)n;
        CHECK(dap_case(&cipher, DAP_LFDBH_256, total - 1u, 255u, 0x6A80u, "a cipher text of a part block"));
    }
    /* No key '75' (C.1.3: "Decryption ... shall fail if the ... key is not present"). */
    record_gone(SD_CIPHER, URDOS_KVN_LFDB);
    total = ciphered_block_put(0u, true, LFDB_CIPHERED);
    CHECK(dap_case(&cipher, DAP_LFDBH_256, total, 255u, 0x6985u, "no key '75'"));
    printf("sd load: a Ciphered Load File Data Block deciphered in blocks of 1 to 255 octets, AES-128 and AES-256, "
           "its refusals (clear to the ciphering domain, no ICV, the wrong key, no padding, a part block, no key)\n");
}

/* A load with DAP and ciphering together: the DAP over the clear text's hash, the block deciphered (CIC v2.1 page 65). */
static void test_dap_ciphered(void)
{
    urdos_sd_call cipher = call_of(URDOS_SD_BY_SCP80, SD_CIPHER, false);
    size_t total;

    dap_card();
    test_work_begins();
    {
        urdos_sd sd;

        CHECK(urdos_sd_read(card.fs, SD_CIPHER, &sd));
        sd.privileges[0] = 0xC0u;
        CHECK(urdos_sd_write(card.fs, SD_CIPHER, &sd));
    }
    test_work_ends();
    record_put(SD_CIPHER, URDOS_KVN_LFDB, URDOS_SD_AES_TYPE, LFDB_AES128_KEY, 0u, NULL);
    record_put(SD_CIPHER, URDOS_KVN_DAP, URDOS_SD_AES_TYPE, DAP_AES128_KEY, 0u, NULL);
    total = ciphered_block_put(dap_block_put(0u, SD_CIPHER, DAP_AES128_SIG), true, LFDB_CIPHERED);
    CHECK(dap_case(&cipher, DAP_LFDBH_256, total, 33u, 0x9000u, "DAP and ciphering"));
    printf("sd load (B5, B6): a DAP Block and a ciphered block together\n");
}

/* The power cut at every flash operation of a load with a DAP Block and a ciphered block (the proof of the assignment). */
static unsigned dap_sequence(const urdos_sd_call *call, size_t total)
{
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t hash[URDOS_SHA256_LEN];
    uint8_t data[128];
    uint8_t aid_len = package_aid(PKG_FWLIB, aid);
    size_t len;
    size_t at = 0u;
    uint8_t number = 0u;
    unsigned done = 0u;
    bool kept = false;

    (void)hex_bytes(DAP_LFDBH_256, hash, sizeof(hash));
    len = for_load_data(data, aid, aid_len, NULL, 0u, hash, (uint8_t)sizeof(hash), NULL, 0u, NULL, 0u);
    if (command_quiet(urdos_sd_install, call, 0xE6u, 0x02u, 0x00u, data, len, &kept) != 0x9000u || !kept) {
        return done;
    }
    done++;
    while (at < total) {
        size_t n = (total - at < 128u) ? total - at : 128u;

        if (command_quiet(urdos_sd_load, call, 0xE8u, (at + n == total) ? 0x80u : 0x00u, number, &load_file[at], n, &kept) != 0x9000u || !kept) {
            return done;
        }
        done++;
        number++;
        at += n;
    }
    return done;
}

static void test_dap_power(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    urdos_sd_call call = call_of(URDOS_SD_BY_SCP80, SD_CIPHER, false);
    unsigned long total_ops;
    unsigned long cut;
    unsigned commands;
    unsigned before = 0u;
    unsigned after = 0u;
    size_t total;
    urdos_load_file_record e;

    card_with(backing, true, true);
    domain_made(SD_CIPHER, 0xC0u, 0xC0u, 0x40u, URDOS_SD_PERSONALIZED);
    record_put(SD_CIPHER, URDOS_KVN_LFDB, URDOS_SD_AES_TYPE, LFDB_AES128_KEY, 0u, NULL);
    record_put(SD_CIPHER, URDOS_KVN_DAP, URDOS_SD_AES_TYPE, DAP_AES128_KEY, 0u, NULL);
    total = ciphered_block_put(dap_block_put(0u, SD_CIPHER, DAP_AES128_SIG), true, LFDB_CIPHERED);
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    place_give(true);
    card_flash.ops = 0u;
    commands = dap_sequence(&call, total);
    total_ops = card_flash.ops;
    CHECK(entry_of(0u, PKG_FWLIB, &e) && commands >= 3u && total_ops >= 3u);
    for (cut = 1u; cut <= total_ops * 3u; cut++) {
        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give(true);
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total_ops + 1u;
        card_flash.style = styles[(cut - 1u) / total_ops];
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        (void)dap_sequence(&call, total);
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give(true);
        CHECK(package_area(0u) == NULL || urdos_applet_rt_load_files_sound(package_area(0u)));
        if (entry_of(0u, PKG_FWLIB, &e)) {
            after++;
            CHECK_EQ_U(install_hashed(&call, DAP_LFDBH_256), 0x6985u);
            CHECK(extent_of(0u) == images_top(0u));
        } else {
            before++;
            if (dap_sequence(&call, total) != commands || !entry_of(0u, PKG_FWLIB, &e)) {
                CHECK(false);
                printf("  sd load (B5, B6), %s: after a cut at operation %lu the load does not go through again\n", test_backing_name(backing),
                       (cut - 1u) % total_ops + 1u);
                return;
            }
        }
        CHECK(!card_flash.violation);
    }
    CHECK(before > 0u && after > 0u);
    printf("sd load (B5, B6), %s: a load with a DAP Block and a ciphered block, the power cut at each of %lu flash operations "
           "in 3 styles: %u times not there (and loaded whole after), %u times there whole\n",
           test_backing_name(backing), total_ops, before, after);
}

/*
 * The ISD-A with Mandated DAP Verification and a key '73' on the platform's file system
 * binds every load into the ISD-A's area: none without its DAP Block ('6985'), one with it
 * taken. The key and the privilege are given here as the identity tool would give them.
 */
static size_t dap_block_aid_put(size_t at, const uint8_t *aid, uint8_t aid_len, const char *sig_hex)
{
    uint8_t sig[URDOS_GP_SIGNATURE_MAX];
    size_t sl = hex_bytes(sig_hex, sig, sizeof(sig));

    load_file[at++] = 0xE2u;
    load_file[at++] = (uint8_t)(2u + aid_len + 2u + sl);
    load_file[at++] = 0x4Fu;
    load_file[at++] = aid_len;
    memcpy(&load_file[at], aid, aid_len);
    at += aid_len;
    load_file[at++] = 0xC3u;
    load_file[at++] = (uint8_t)sl;
    memcpy(&load_file[at], sig, sl);
    return at + sl;
}

static void test_isd_a_mandated_dap(void)
{
    urdos_sd_call isda = call_of(URDOS_SD_BY_SCP03, URDOS_ISD_A_INDEX, true);
    struct urdos_platform *p;
    urdos_sd sd;
    urdos_sd_record r;
    urdos_load_file_record e;
    size_t total;
    uint32_t before;

    card_with(TEST_ON_SLICE_PAGE, true, true);
    p = test_card_platform();
    CHECK(p != NULL);
    if (p == NULL) {
        return;
    }
    test_work_begins();
    CHECK(urdos_sd_read(&p->fs, URDOS_ISD_A_INDEX, &sd));
    sd.privileges[0] = 0xC1u;
    CHECK(urdos_sd_write(&p->fs, URDOS_ISD_A_INDEX, &sd));
    memset(&r, 0, sizeof(r));
    r.version = URDOS_KVN_DAP;
    r.id = URDOS_KID_MECHANISM;
    r.count = 1u;
    r.c[0].type = URDOS_SD_AES_TYPE;
    r.c[0].len = (uint16_t)hex_bytes(DAP_AES128_KEY, r.values, sizeof(r.values));
    r.values_len = r.c[0].len;
    CHECK_EQ_U(urdos_sd_record_write(&p->fs, URDOS_ISD_A_INDEX, &r), URDOS_FS_OK);
    test_work_ends();
    /* Unsigned: '6985', nothing kept in the ISD-A's area. */
    before = extent_of(ISDA);
    total = clear_block_put(0u);
    CHECK_EQ_U(install_hashed(&isda, DAP_LFDBH_256), 0x9000u);
    CHECK_EQ_U(load_blocks(&isda, total, 255u), 0x6985u);
    CHECK(!card.load.active && extent_of(ISDA) == before && !entry_of(ISDA, PKG_FWLIB, &e));
    /* Signed by the ISD-A's key: taken. */
    total = clear_block_put(dap_block_aid_put(0u, ISD_A, (uint8_t)sizeof(ISD_A), DAP_AES128_SIG));
    CHECK_EQ_U(install_hashed(&isda, DAP_LFDBH_256), 0x9000u);
    CHECK_EQ_U(load_blocks(&isda, total, 255u), 0x9000u);
    CHECK(entry_of(ISDA, PKG_FWLIB, &e));
    printf("sd load (B5, D1 (c)): the ISD-A with Mandated DAP Verification: an unsigned load refused, a signed one taken\n");
}

/* UICCC-06: the hashes of SHA-384 and SHA-512 checked at the last LOAD; one of another length refused at the request. */
static void test_long_hashes(void)
{
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    size_t total;
    char wrong[2u * URDOS_SHA512_LEN + 1u];

    dap_card();
    total = clear_block_put(0u);
    CHECK(dap_case(&mno, DAP_LFDBH_384, total, 255u, 0x9000u, "SHA-384"));
    dap_card();
    CHECK(dap_case(&mno, DAP_LFDBH_512, total, 255u, 0x9000u, "SHA-512"));
    dap_card();
    memcpy(wrong, DAP_LFDBH_512, sizeof(wrong));
    wrong[0] = (wrong[0] == '0') ? '1' : '0';
    CHECK(dap_case(&mno, wrong, total, 255u, 0x6982u, "a SHA-512 hash that is not the octets'"));
    memcpy(wrong, DAP_LFDBH_384, 2u * URDOS_SHA384_LEN + 1u);
    wrong[95] = (wrong[95] == '0') ? '1' : '0';
    CHECK(dap_case(&mno, wrong, total, 255u, 0x6982u, "a SHA-384 hash that is not the octets'"));
    printf("sd load (UICCC-06): the Load File Data Block Hash of SHA-384 and SHA-512\n");
}

/* ---- an applet AID already on the card (register UD-17) ---- */

static void test_applet_aid_taken(void)
{
    static uint8_t copy[2048];
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_load_file_record e;
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t aid_len;
    size_t size = fx_size(PKG_FWSERVER);
    uint32_t before;

    /* fwserver (an Applet component, importing fwlib) resident beside fwlib. */
    card_with(TEST_ON_SLICE_PAGE, true, true);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(load_package(&mno, PKG_FWLIB, 240u), 0x9000u);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWSERVER, NULL), 0x9000u);
    CHECK_EQ_U(load_package(&mno, PKG_FWSERVER, 240u), 0x9000u);
    CHECK(entry_of(0u, PKG_FWSERVER, &e) && e.modules >= 1u);
    /* The same load file under another load file AID (its PIX's last octet): its applet's AID is the resident one's. */
    CHECK(fx_renamed(fx_octets(PKG_FWSERVER), size, 0x40u, copy, sizeof(copy)));
    aid_len = package_aid(PKG_FWSERVER, aid);
    aid[aid_len - 1u] ^= 0x40u;
    before = extent_of(0u);
    CHECK_EQ_U(load_raw(&mno, aid, aid_len, NULL, copy, size), 0x6985u);
    CHECK(!card.load.active && extent_of(0u) == before);
    /* Without the resident fwserver the same copy loads (the refusal was the applet's AID alone). */
    card_with(TEST_ON_SLICE_PAGE, true, true);
    CHECK_EQ_U(install_for_load(&mno, PKG_FWLIB, NULL), 0x9000u);
    CHECK_EQ_U(load_package(&mno, PKG_FWLIB, 240u), 0x9000u);
    CHECK_EQ_U(load_raw(&mno, aid, aid_len, NULL, copy, size), 0x9000u);
    printf("sd load (UD-17): a load file whose applet AID another resident load file has refused ('6985'), nothing kept\n");
}

/* ---- Delegated Management, tokens and receipts (B7) against tools/vectors/dm.py ---- */

#include "token.h"
#include "vectors/dm.inc"

#define SD_TV 6u
#define SD_DM 9u

/* A command of hex data through a handler: its status word, the answer in `answer`. */
static unsigned hex_command(urdos_sd_handler *handler, const urdos_sd_call *call, uint8_t ins, uint8_t p1, uint8_t p2, const char *hex)
{
    size_t n = hex_bytes(hex, vbuf, sizeof(vbuf));

    return command(handler, call, ins, p1, p2, vbuf, n);
}

/* Whether the last answer is the hex given. */
static bool answered(const char *hex)
{
    uint8_t want[URDOS_CONFIRMATION_MAX];
    size_t n = hex_bytes(hex, want, sizeof(want));

    if (answer_len != n || memcmp(answer, want, n) != 0) {
        printf("  sd load: an answer of %u octets is not the vector's %u\n", (unsigned)answer_len, (unsigned)n);
        return false;
    }
    return true;
}

/*
 * The domains of these tests: T (6) with Authorized Management, Token Verification and Receipt Generation ('80 E0 80'),
 * its '42' and '45', its keys '70' (AES, or the ECC point given) and '71'; D (9) with Delegated Management ('A0 80 00'),
 * associated with T. Both PERSONALIZED.
 */
static void dm_card(bool ecc_token)
{
    urdos_sd sd;
    uint8_t sdud[16];
    size_t n;

    card_with(TEST_ON_SLICE_PAGE, true, true);
    domain_made(SD_TV, 0x80u, 0xE0u, 0x80u, URDOS_SD_PERSONALIZED);
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = sizeof(MNO_SD);
    memcpy(sd.aid, MNO_SD, sizeof(MNO_SD));
    sd.aid[7] = SD_DM;
    sd.privileges[0] = 0xA0u;
    sd.privileges[1] = 0x80u;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    sd.associated = SD_TV;
    test_work_begins();
    CHECK_EQ_U(urdos_sd_create(card.fs, SD_DM, &sd), URDOS_FS_OK);
    n = hex_bytes(DM_SDUD, sdud, sizeof(sdud));
    CHECK_EQ_U(urdos_sd_store_tlvs(card.fs, SD_TV, sdud, n), URDOS_SD_STORE_OK);
    test_work_ends();
    if (ecc_token) {
        record_put(SD_TV, URDOS_KVN_TOKEN, URDOS_KEY_ECC_PUBLIC, DM_TOKEN_P256_Q, URDOS_KEY_ECC_REFERENCE, "00");
    } else {
        record_put(SD_TV, URDOS_KVN_TOKEN, URDOS_SD_AES_TYPE, DM_TOKEN_KEY, 0u, NULL);
    }
    record_put(SD_TV, URDOS_KVN_RECEIPT, URDOS_SD_AES_TYPE, DM_RECEIPT_KEY, 0u, NULL);
}

/*
 * fwlib's Load File in clear after an INSTALL [for load] of hex: the last LOAD's status word, its answer (the Load
 * Confirmation) in `answer`; every LOAD before it answered '00'.
 */
static unsigned dm_load(const urdos_sd_call *call, const char *for_load)
{
    unsigned sw = hex_command(urdos_sd_install, call, 0xE6u, 0x02u, 0x00u, for_load);
    size_t total = clear_block_put(0u);
    size_t at = 0u;
    uint8_t number = 0u;

    while (sw == 0x9000u && at < total) {
        size_t n = (total - at < 255u) ? total - at : 255u;
        bool last = at + n == total;

        sw = command(urdos_sd_load, call, 0xE8u, last ? 0x80u : 0x00u, number++, &load_file[at], n);
        if (sw == 0x9000u && !last && (answer_len != 1u || answer[0] != 0x00u)) {
            sw = 0u;
        }
        at += n;
    }
    return sw;
}

static void test_delegated(void)
{
    urdos_sd_call dm = call_of(URDOS_SD_BY_SCP80, SD_DM, false);
    urdos_sd_call tv = call_of(URDOS_SD_BY_SCP80, SD_TV, false);
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_load_file_record e;
    char bad[sizeof(DM_A_FOR_LOAD)];

    /* A: a delegated load, its deletion and the installation of a domain, each with its receipt, counters 0, 1, 2. */
    dm_card(false);
    CHECK_EQ_U(dm_load(&dm, DM_A_FOR_LOAD), 0x9000u);
    CHECK(answered(DM_A_LOAD_CONF) && entry_of(0u, PKG_FWLIB, &e));
    /* The linker's set the link opened over arrays of a frame now gone is closed (the runtime's own check). */
    CHECK(card.applet_rt != NULL);
    /* A Delete Token that does not verify: '6982', the load file still there (GPCS v2.4 C.4.6, CIC v2.1 clause 5.3.2.3.1). */
    {
        size_t n = hex_bytes(DM_A_DELETE, vbuf, sizeof(vbuf));

        vbuf[n - 1u] ^= 0x01u;
        CHECK_EQ_U(command(urdos_sd_delete, &dm, 0xE4u, 0x00u, 0x00u, vbuf, n), 0x6982u);
        CHECK(entry_of(0u, PKG_FWLIB, &e));
    }
    CHECK_EQ_U(hex_command(urdos_sd_delete, &dm, 0xE4u, 0x00u, 0x00u, DM_A_DELETE), 0x9000u);
    CHECK(answered(DM_A_DELETE_CONF) && !entry_of(0u, PKG_FWLIB, &e));
    /* And the set the CAP file deletion opened is closed too. */
    CHECK(card.applet_rt != NULL);
    CHECK_EQ_U(hex_command(urdos_sd_install, &dm, 0xE6u, 0x0Cu, 0x00u, DM_A_INSTALL_SD), 0x9000u);
    CHECK(answered(DM_A_INSTALL_CONF));
    /* GET DATA 'C2' of the generator: three receipts made (GPCS v2.4 clause 11.3.2.1). */
    CHECK_EQ_U(command(urdos_sd_get_data, &tv, 0xCAu, 0x00u, 0xC2u, NULL, 0u), 0x9000u);
    CHECK(answer_len == 4u && answer[0] == 0xC2u && answer[1] == 0x02u && answer[2] == 0x00u && answer[3] == 0x03u);
    /* The token over another P1 ('6982'), and nothing made. */
    CHECK_EQ_U(hex_command(urdos_sd_install, &dm, 0xE6u, 0x04u, 0x00u, DM_A_INSTALL_WRONG_P1), 0x6982u);
    /*
     * The other roles, each with its token (GPCS v2.4 Tables C-5 to C-8) and its receipt (Tables C-12 to C-14) as
     * Python's: [for install], [for make selectable], [for registry update]; on a fresh card (its image has room for
     * one more domain), counters 0 to 2. With A's Load, Install and Delete: tokens 5 of 7 (Extradition below; the
     * combined Load, Install and Make Selectable Token of C.4.7 is not built) and receipts 4 of 6 (Extradition, C.5.6).
     */
    dm_card(false);
    CHECK_EQ_U(hex_command(urdos_sd_install, &dm, 0xE6u, 0x04u, 0x00u, DM_A2_INSTALL), 0x9000u);
    CHECK(answered(DM_A2_INSTALL_CONF));
    CHECK_EQ_U(hex_command(urdos_sd_install, &dm, 0xE6u, 0x08u, 0x00u, DM_A2_SELECTABLE), 0x9000u);
    CHECK(answered(DM_A2_SELECTABLE_CONF));
    CHECK_EQ_U(hex_command(urdos_sd_install, &dm, 0xE6u, 0x40u, 0x00u, DM_A2_REGISTRY), 0x9000u);
    CHECK(answered(DM_A2_REGISTRY_CONF));
    /*
     * [for extradition] of the domain to domain 6 (T): GP7 found GP6's '6985', T's acceptance policy '82' (CIC v2.1 Table
     * 3-5), the default '00' for a domain with no install parameters: "SD does not accept the operation". With '08' (b4:
     * "from any SD with DM privilege under an ancestor SD with AM privilege", D under T, T with AM) the policy takes D.
     * The test card has no object entry left for T's install parameters after this chain (urdos_sd_install_params_write
     * answers URDOS_FS_ERR_FULL), so the vectors DM_A2_EXTRADITE and its receipt are held here to the policy alone
     * (the room); the token's own verification is the other roles' code path (token.c).
     */
    CHECK_EQ_U(hex_command(urdos_sd_install, &dm, 0xE6u, 0x10u, 0x00u, DM_A2_EXTRADITE), 0x6985u);
    CHECK(!urdos_sd_accepts(card.fs, false, SD_TV, SD_DM, 0x00u));
    CHECK(urdos_sd_accepts(card.fs, false, SD_TV, SD_DM, 0x08u));
    /* The MNO-SD holds no Delegated Management: b4 alone does not take it. */
    CHECK(!urdos_sd_accepts(card.fs, false, SD_TV, MNO, 0x08u));

    dm_card(false);
    /* A token that does not verify: '6982', nothing kept; the counter unmoved. */
    memcpy(bad, DM_A_FOR_LOAD, sizeof(bad));
    bad[sizeof(bad) - 2u] = (bad[sizeof(bad) - 2u] == '0') ? '1' : '0';
    CHECK_EQ_U(dm_load(&dm, bad), 0x6982u);
    CHECK(!card.load.active && !entry_of(0u, PKG_FWLIB, &e));
    /* The Delegated Management domain without a token: '6982'. */
    {
        size_t n = hex_bytes(DM_A_FOR_LOAD, vbuf, sizeof(vbuf));

        vbuf[n - 17u] = 0x00u;
        CHECK_EQ_U(command(urdos_sd_install, &dm, 0xE6u, 0x02u, 0x00u, vbuf, n - 16u), 0x6982u);
    }
    /* A token at a domain with Authorized Management whose provider opened the session (CIC v2.1 clause 5.8.3.5: '6A80'). */
    CHECK_EQ_U(hex_command(urdos_sd_install, &mno, 0xE6u, 0x02u, 0x00u, DM_A_FOR_LOAD), 0x6A80u);
    /* The DELETE of an AID with a token at a domain without Delegated Management: '6A80' (CIC v2.1 clause 5.3.2.3.1). */
    CHECK_EQ_U(hex_command(urdos_sd_delete, &mno, 0xE4u, 0x00u, 0x00u, DM_A_DELETE), 0x6A80u);
    /* No receipt key: the operation fails before anything changes (GPCS v2.4 C.1.1.2), '6985'. */
    record_gone(SD_TV, URDOS_KVN_RECEIPT);
    CHECK_EQ_U(hex_command(urdos_sd_install, &dm, 0xE6u, 0x02u, 0x00u, DM_A_FOR_LOAD), 0x6985u);
    /* No token key: '6982'. */
    record_put(SD_TV, URDOS_KVN_RECEIPT, URDOS_SD_AES_TYPE, DM_RECEIPT_KEY, 0u, NULL);
    record_gone(SD_TV, URDOS_KVN_TOKEN);
    CHECK_EQ_U(hex_command(urdos_sd_install, &dm, 0xE6u, 0x02u, 0x00u, DM_A_FOR_LOAD), 0x6982u);

    /* B: an ECDSA token with a token identifier; its receipt carries the identifier. */
    dm_card(true);
    CHECK_EQ_U(dm_load(&dm, DM_B_FOR_LOAD), 0x9000u);
    CHECK(answered(DM_B_LOAD_CONF));
    /* The deny list (clause 11.11.5): the identifier added to T's, the same token refused, GET DATA 'A0' lists it; removed, taken again. */
    dm_card(true);
    CHECK_EQ_U(command(urdos_sd_get_data, &tv, 0xCAu, 0x00u, 0xA0u, NULL, 0u), 0x9000u);
    CHECK(answer_len == 2u && answer[0] == 0xA0u && answer[1] == 0x00u);
    CHECK_EQ_U(hex_command(urdos_sd_store_data, &tv, 0xE2u, 0x90u, 0x00u, DM_B_DENY), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_get_data, &tv, 0xCAu, 0x00u, 0xA0u, NULL, 0u), 0x9000u);
    CHECK(answered(DM_B_DENY));
    CHECK_EQ_U(dm_load(&dm, DM_B_FOR_LOAD), 0x6982u);
    CHECK(!entry_of(0u, PKG_FWLIB, &e));
    /* A removal of an identifier not listed fails whole ('6A80'); the listed one removed; the load taken. */
    CHECK_EQ_U(hex_command(urdos_sd_store_data, &tv, 0xE2u, 0x90u, 0x00u, "A1 03 93 01 78"), 0x6A80u);
    CHECK_EQ_U(hex_command(urdos_sd_store_data, &tv, 0xE2u, 0x90u, 0x00u, DM_B_UNDENY), 0x9000u);
    CHECK_EQ_U(dm_load(&dm, DM_B_FOR_LOAD), 0x9000u);
    CHECK(answered(DM_B_LOAD_CONF));
    /* A deny list at a domain without Token Verification ('6985'), and its GET DATA '6A88'. */
    CHECK_EQ_U(hex_command(urdos_sd_store_data, &mno, 0xE2u, 0x90u, 0x00u, DM_B_DENY), 0x6985u);
    CHECK_EQ_U(command(urdos_sd_get_data, &mno, 0xCAu, 0x00u, 0xA0u, NULL, 0u), 0x6A88u);
    printf("sd load: Delegated Management: Load, Delete and Install Tokens (AES, ECDSA) and their receipts against "
           "Python's cryptography, the counter, a wrong P1, a token that does not verify, none, one where none is due, no "
           "receipt key, no token key, the Token Identifier Deny List\n");
}

/*
 * The power cut at every flash operation of a delegated load (the assignment's proof): the token verified, the load file
 * kept and linked, the receipt made and the Confirmation Counter written, all in the last LOAD's transaction or the
 * earlier ones; after each cut the load file is there with the counter at 1, or not there with the counter at 0 and the
 * load goes through again with the receipt of counter 0.
 */
static unsigned dm_sequence(const urdos_sd_call *call, bool *receipt)
{
    size_t total = clear_block_put(0u);
    size_t at = 0u;
    uint8_t number = 0u;
    unsigned done = 0u;
    bool kept = false;
    size_t n = hex_bytes(DM_A_FOR_LOAD, vbuf, sizeof(vbuf));

    *receipt = false;
    if (command_quiet(urdos_sd_install, call, 0xE6u, 0x02u, 0x00u, vbuf, n, &kept) != 0x9000u || !kept) {
        return done;
    }
    done++;
    while (at < total) {
        size_t k = (total - at < 200u) ? total - at : 200u;
        bool last = at + k == total;

        if (command_quiet(urdos_sd_load, call, 0xE8u, last ? 0x80u : 0x00u, number, &load_file[at], k, &kept) != 0x9000u || !kept) {
            return done;
        }
        if (last) {
            *receipt = answered(DM_A_LOAD_CONF);
        }
        done++;
        number++;
        at += k;
    }
    return done;
}

static uint16_t counter_now(void)
{
    uint8_t v[2] = { 0u, 0u };
    size_t len = 0u;

    /* GP3: no conditional expression, which -Wconversion under the sanitizers' build refused. */
    if (!urdos_sd_store_get(card.fs, SD_TV, URDOS_TAG_CONFIRMATION_COUNTER, v, sizeof(v), &len) || len != 2u) {
        return 0u;
    }
    return (uint16_t)((v[0] << 8) | v[1]);
}

static void test_dm_power(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    urdos_sd_call dm = call_of(URDOS_SD_BY_SCP80, SD_DM, false);
    unsigned long total_ops;
    unsigned long cut;
    unsigned commands;
    unsigned before = 0u;
    unsigned after = 0u;
    bool receipt = false;
    urdos_load_file_record e;

    card_with(backing, true, true);
    {
        urdos_sd sd;
        uint8_t sdud[16];
        size_t n;

        domain_made(SD_TV, 0x80u, 0xE0u, 0x80u, URDOS_SD_PERSONALIZED);
        memset(&sd, 0, sizeof(sd));
        sd.aid_len = sizeof(MNO_SD);
        memcpy(sd.aid, MNO_SD, sizeof(MNO_SD));
        sd.aid[7] = SD_DM;
        sd.privileges[0] = 0xA0u;
        sd.privileges[1] = 0x80u;
        sd.life_cycle = URDOS_SD_PERSONALIZED;
        sd.associated = SD_TV;
        test_work_begins();
        CHECK_EQ_U(urdos_sd_create(card.fs, SD_DM, &sd), URDOS_FS_OK);
        n = hex_bytes(DM_SDUD, sdud, sizeof(sdud));
        CHECK_EQ_U(urdos_sd_store_tlvs(card.fs, SD_TV, sdud, n), URDOS_SD_STORE_OK);
        test_work_ends();
        record_put(SD_TV, URDOS_KVN_TOKEN, URDOS_SD_AES_TYPE, DM_TOKEN_KEY, 0u, NULL);
        record_put(SD_TV, URDOS_KVN_RECEIPT, URDOS_SD_AES_TYPE, DM_RECEIPT_KEY, 0u, NULL);
    }
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    place_give(true);
    card_flash.ops = 0u;
    commands = dm_sequence(&dm, &receipt);
    total_ops = card_flash.ops;
    CHECK(receipt && entry_of(0u, PKG_FWLIB, &e) && counter_now() == 1u && commands >= 3u && total_ops >= 3u);
    for (cut = 1u; cut <= total_ops * 3u; cut++) {
        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give(true);
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total_ops + 1u;
        card_flash.style = styles[(cut - 1u) / total_ops];
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        (void)dm_sequence(&dm, &receipt);
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give(true);
        if (entry_of(0u, PKG_FWLIB, &e)) {
            after++;
            CHECK_EQ_U(counter_now(), 1u);
        } else {
            before++;
            CHECK_EQ_U(counter_now(), 0u);
            if (dm_sequence(&dm, &receipt) != commands || !receipt || !entry_of(0u, PKG_FWLIB, &e) || counter_now() != 1u) {
                CHECK(false);
                printf("  sd load, %s: after a cut at operation %lu the delegated load does not go through again\n", test_backing_name(backing),
                       (cut - 1u) % total_ops + 1u);
                return;
            }
        }
        CHECK(!card_flash.violation);
    }
    CHECK(before > 0u && after > 0u);
    printf("sd load, %s: a delegated load with its token and receipt, the power cut at each of %lu flash operations in 3 styles: "
           "%u times not there (counter 0, then loaded with the receipt of counter 0), %u times there with the counter at 1\n",
           test_backing_name(backing), total_ops, before, after);
}

/* ---- GlobalPlatform command chaining of DELETE, INSTALL and PUT KEY ---- */

/*
 * `hex` through a handler in parts of `part` octets, P1 b8 on all but the last (GPCS v2.4 clause 11.1.5.1): the last
 * part's status word, the answer in `answer`; 0 when a part before it was not answered '90 00' with no data.
 */
static unsigned chained(urdos_sd_handler *handler, const urdos_sd_call *call, uint8_t ins, uint8_t p1, uint8_t p2, const char *hex, size_t part)
{
    size_t n = hex_bytes(hex, vbuf, sizeof(vbuf));
    size_t at = 0u;
    unsigned sw = 0u;
    unsigned k;

    for (k = 0u; k < 64u && at < n; k++) {
        size_t take = (n - at < part) ? n - at : part;
        bool last = at + take == n;

        sw = command(handler, call, ins, last ? p1 : (uint8_t)(p1 | URDOS_SD_CHAIN_MORE), p2, &vbuf[at], take);
        at += take;
        if (!last && (sw != 0x9000u || answer_len != 0u)) {
            return 0u;
        }
    }
    return sw;
}

/* dm_load with INSTALL [for load] in parts of `part` octets. */
static unsigned dm_load_chained(const urdos_sd_call *call, const char *for_load, size_t part)
{
    unsigned sw = chained(urdos_sd_install, call, 0xE6u, 0x02u, 0x00u, for_load, part);
    size_t total = clear_block_put(0u);
    size_t at = 0u;
    uint8_t number = 0u;

    while (sw == 0x9000u && at < total) {
        size_t n = (total - at < 255u) ? total - at : 255u;
        bool last = at + n == total;

        sw = command(urdos_sd_load, call, 0xE8u, last ? 0x80u : 0x00u, number++, &load_file[at], n);
        if (sw == 0x9000u && !last && (answer_len != 1u || answer[0] != 0x00u)) {
            sw = 0u;
        }
        at += n;
    }
    return sw;
}

/* dm_card with T's token key a 2048-bit RSA public key (Python's, tools/vectors/dm.py section C). */
static void dm_card_rsa(void)
{
    dm_card(false);
    record_gone(SD_TV, URDOS_KVN_TOKEN);
    record_put(SD_TV, URDOS_KVN_TOKEN, URDOS_KEY_RSA_N, DM_RSA_N, URDOS_KEY_RSA_E, DM_RSA_E);
}

/*
 * The chain through the handlers (a Remote Application Management script, or no session at C-MAC): the Load Token and
 * the Delete Token of a 2048-bit RSA key, whose commands are 303 and 526 octets, put together from parts of 255 and of
 * 100 octets, the receipts as Python's; the Delete Token over the three-octet length (page 262) and not the one-octet
 * one; the header kept ('6985'), the limit ('6A86'), a command between the parts.
 */
static void test_chain_handlers(void)
{
    urdos_sd_call dm = call_of(URDOS_SD_BY_SCP80, SD_DM, false);
    urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
    urdos_load_file_record e;
    size_t n;
    unsigned k;

    dm_card_rsa();
    CHECK_EQ_U(dm_load_chained(&dm, DM_C_FOR_LOAD, 255u), 0x9000u);
    CHECK(answered(DM_C_LOAD_CONF) && entry_of(0u, PKG_FWLIB, &e));
    CHECK_EQ_U(chained(urdos_sd_delete, &dm, 0xE4u, 0x00u, 0x00u, DM_C_DELETE_SHORT, 255u), 0x6982u);
    CHECK(entry_of(0u, PKG_FWLIB, &e));
    CHECK_EQ_U(chained(urdos_sd_delete, &dm, 0xE4u, 0x00u, 0x00u, DM_C_DELETE, 255u), 0x9000u);
    CHECK(answered(DM_C_DELETE_CONF) && !entry_of(0u, PKG_FWLIB, &e));
    /* Parts of 100 octets: four for the load's INSTALL, six for the DELETE; the same receipts. */
    dm_card_rsa();
    CHECK_EQ_U(dm_load_chained(&dm, DM_C_FOR_LOAD, 100u), 0x9000u);
    CHECK(answered(DM_C_LOAD_CONF));
    CHECK_EQ_U(chained(urdos_sd_delete, &dm, 0xE4u, 0x00u, 0x00u, DM_C_DELETE, 100u), 0x9000u);
    CHECK(answered(DM_C_DELETE_CONF));

    /* "the same command header, except for Lc and the chaining information in P1": P2, the instruction, the domain. */
    dm_card_rsa();
    n = hex_bytes(DM_C_FOR_LOAD, vbuf, sizeof(vbuf));
    CHECK_EQ_U(command(urdos_sd_install, &dm, 0xE6u, 0x82u, 0x00u, vbuf, 200u), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_install, &dm, 0xE6u, 0x02u, 0x01u, &vbuf[200], n - 200u), 0x6985u);
    /* The chain is gone ("the chaining session shall be aborted"). */
    CHECK_EQ_U(card.perso.ctx.kind, URDOS_SD_PERSO_NONE);
    CHECK_EQ_U(command(urdos_sd_install, &dm, 0xE6u, 0x82u, 0x00u, vbuf, 200u), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_delete, &dm, 0xE4u, 0x00u, 0x00u, &vbuf[200], n - 200u), 0x6985u);
    CHECK_EQ_U(command(urdos_sd_install, &dm, 0xE6u, 0x82u, 0x00u, vbuf, 200u), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_install, &mno, 0xE6u, 0x02u, 0x00u, &vbuf[200], n - 200u), 0x6985u);
    CHECK_EQ_U(command(urdos_sd_install, &dm, 0xE6u, 0x82u, 0x00u, vbuf, 200u), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_install, &dm, 0xE6u, 0x84u, 0x00u, &vbuf[200], 10u), 0x6985u);
    /* A command between the parts ends the chain (core/src/card.c and core/src/rfm.c call this before each). */
    CHECK_EQ_U(command(urdos_sd_install, &dm, 0xE6u, 0x82u, 0x00u, vbuf, 200u), 0x9000u);
    urdos_sd_perso_command(&card, card.channel, (int)URDOS_RAM_GET_DATA_CASE_2);
    CHECK_EQ_U(card.perso.ctx.kind, URDOS_SD_PERSO_NONE);
    CHECK(!card.load.active);
    /* The whole put together all the same once the parts follow each other. */
    CHECK_EQ_U(command(urdos_sd_install, &dm, 0xE6u, 0x82u, 0x00u, vbuf, 200u), 0x9000u);
    CHECK_EQ_U(command(urdos_sd_install, &dm, 0xE6u, 0x02u, 0x00u, &vbuf[200], n - 200u), 0x9000u);
    CHECK(card.load.active);
    urdos_sd_load_clear(&card);
    /* The limit, the chain buffer of urdos/sd_perso.h: '6A86' at the part that does not fit, and the chain gone. */
    for (k = 0u; k < URDOS_SD_PERSO_BUF / 255u; k++) {
        CHECK_EQ_U(command(urdos_sd_delete, &dm, 0xE4u, 0x80u, 0x00u, vbuf, 255u), 0x9000u);
    }
    CHECK_EQ_U(command(urdos_sd_delete, &dm, 0xE4u, 0x80u, 0x00u, vbuf, 255u), 0x6A86u);
    CHECK_EQ_U(card.perso.ctx.kind, URDOS_SD_PERSO_NONE);
    printf("sd load (chaining): chains through the handlers: RSA-2048 Load and Delete Tokens in commands of 303 and 526 octets "
           "(parts of 255 and 100), receipts as Python's, the three-octet token length, the header, a command between, the limit\n");
}

/* ---- the same under an SCP03 session at C-MAC: security over the non-segmented command ---- */

/* The host's side of a session: the card's session keys stand for the host's (as tests/test_domain.c does). */
typedef struct {
    urdos_scp03 *keys; /* the card's session, for its counter */
    uint8_t s_enc[URDOS_SCP03_KEY_MAX];
    uint8_t s_mac[URDOS_SCP03_KEY_MAX];
    uint8_t key_len;
    uint8_t chaining[URDOS_SCP03_BLOCK];
    uint32_t counter;
    uint8_t level;
} chain_host;

/* INITIALIZE UPDATE with key set '30' and EXTERNAL AUTHENTICATE at `level` on the domain selected on channel 0. */
static bool chain_session(chain_host *h, uint8_t level)
{
    uint8_t ea[21] = { 0x84u, 0x82u, 0x00u, 0x00u, 0x10u };
    uint8_t input[URDOS_SCP03_BLOCK + 13u];
    uint8_t mac[URDOS_SCP03_BLOCK];

    char get[16];
    unsigned sw;

    memset(h, 0, sizeof(*h));
    sw = run_hex("8050300008" "0102030405060708");
    if ((sw & 0xFF00u) != 0x6100u) {
        return false;
    }
    snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
    if (run_hex(get) != 0x9000u) {
        return false;
    }
    h->keys = urdos_domain_session_of(&card, 0u);
    if (h->keys == NULL) {
        return false;
    }
    /* The host's copy of the session keys: an aborted session wipes the card's. */
    memcpy(h->s_enc, h->keys->s_enc, sizeof(h->s_enc));
    memcpy(h->s_mac, h->keys->s_mac, sizeof(h->s_mac));
    h->key_len = h->keys->key_len;
    ea[2] = level;
    memcpy(&ea[5], h->keys->host_cryptogram, 8u);
    memcpy(&input[URDOS_SCP03_BLOCK], ea, 13u);
    memset(input, 0, URDOS_SCP03_BLOCK);
    CHECK(urdos_aes_cmac(h->keys->s_mac, h->keys->key_len, input, sizeof(input), mac, sizeof(mac)));
    memcpy(h->chaining, mac, URDOS_SCP03_BLOCK);
    memcpy(&ea[13], mac, 8u);
    h->level = level;
    return run(ea, sizeof(ea)) == 0x9000u;
}

/*
 * The non-segmented command made on the host's side: the data field ciphered at C-DECRYPTION (Amendment D v1.1.2
 * clause 6.2.6: GPCS B.2.3 padding, CBC from the ICV that is the encryption of the counter block), then the C-MAC over
 * the chaining value, the header with class '84', the length of the field with its C-MAC (`form` 0: one octet up to 255
 * and three above; 1 or 3 forced), and the field. `wire` gets the field and the first eight octets of the C-MAC.
 */
static size_t chain_protect(chain_host *h, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *plain, size_t len, unsigned form, uint8_t *wire)
{
    static uint8_t msg[URDOS_SCP03_BLOCK + 7u + 1100u];
    uint8_t mac[URDOS_SCP03_BLOCK];
    size_t n = len;
    size_t m = 0u;
    size_t whole;
    size_t i;

    if (h->keys == NULL) {
        CHECK(false);
        return 0u;
    }
    h->counter++;
    if (len != 0u) {
        memcpy(wire, plain, len);
    }
    if ((h->level & URDOS_SCP03_C_DECRYPTION) != 0u && len != 0u) {
        uint8_t block[URDOS_SCP03_BLOCK];
        uint8_t icv[URDOS_SCP03_BLOCK];

        wire[n++] = 0x80u;
        while (n % URDOS_SCP03_BLOCK != 0u) {
            wire[n++] = 0x00u;
        }
        memset(block, 0, sizeof(block));
        block[12] = (uint8_t)(h->counter >> 24);
        block[13] = (uint8_t)(h->counter >> 16);
        block[14] = (uint8_t)(h->counter >> 8);
        block[15] = (uint8_t)h->counter;
        CHECK(urdos_aes_cbc(h->s_enc, h->key_len, false, block, sizeof(block), icv));
        /* CBC from the ICV is CBC from zeroes with the ICV added to the first block. */
        for (i = 0u; i < URDOS_SCP03_BLOCK; i++) {
            wire[i] ^= icv[i];
        }
        CHECK(urdos_aes_cbc(h->s_enc, h->key_len, false, wire, n, wire));
    }
    whole = n + 8u;
    memcpy(&msg[m], h->chaining, URDOS_SCP03_BLOCK);
    m += URDOS_SCP03_BLOCK;
    msg[m++] = 0x84u;
    msg[m++] = ins;
    msg[m++] = p1;
    msg[m++] = p2;
    if (form == 3u || (form == 0u && whole > 255u)) {
        msg[m++] = 0x00u;
        msg[m++] = (uint8_t)(whole >> 8);
    }
    msg[m++] = (uint8_t)whole;
    memcpy(&msg[m], wire, n);
    m += n;
    CHECK(urdos_aes_cmac(h->s_mac, h->key_len, msg, m, mac, sizeof(mac)));
    memcpy(h->chaining, mac, URDOS_SCP03_BLOCK);
    memcpy(&wire[n], mac, 8u);
    return whole;
}

/* `wire` on the card in parts of `part` octets, class '84', P1 b8 on all but the last: as chained() for APDUs. */
static unsigned chain_send(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *wire, size_t len, size_t part)
{
    uint8_t apdu[5u + 255u];
    size_t at = 0u;
    unsigned sw = 0u;
    unsigned k;

    for (k = 0u; k < 64u && at < len; k++) {
        size_t take = (len - at < part) ? len - at : part;
        bool last = at + take == len;

        apdu[0] = 0x84u;
        apdu[1] = ins;
        apdu[2] = last ? p1 : (uint8_t)(p1 | URDOS_SD_CHAIN_MORE);
        apdu[3] = p2;
        apdu[4] = (uint8_t)take;
        memcpy(&apdu[5], &wire[at], take);
        sw = run(apdu, 5u + take);
        at += take;
        if (!last && (sw != 0x9000u || out_len != 2u)) {
            return 0u;
        }
    }
    return sw;
}

/* A command of the session with no data (GET DATA 'E0'), its C-MAC on the host's side: its status word. */
static unsigned chain_next(chain_host *h)
{
    uint8_t apdu[13] = { 0x84u, 0xCAu, 0x00u, 0xE0u, 0x08u };
    uint8_t wire[8];

    (void)chain_protect(h, 0xCAu, 0x00u, 0xE0u, NULL, 0u, 0u, wire);
    memcpy(&apdu[5], wire, 8u);
    return run(apdu, sizeof(apdu));
}

/* PUT KEY's data field of a 2048-bit RSA public key at '73' (Table 11-75: 'A1' modulus, 'A0' exponent, no check value). */
static size_t rsa_put_key_data(uint8_t *d)
{
    size_t n = 0u;

    d[n++] = 0x73u;
    d[n++] = URDOS_KEY_RSA_N;
    d[n++] = 0x82u;
    d[n++] = 0x01u;
    d[n++] = 0x00u;
    n += hex_bytes(DM_RSA_N, &d[n], 256u);
    d[n++] = URDOS_KEY_RSA_E;
    d[n++] = 0x03u;
    n += hex_bytes(DM_RSA_E, &d[n], 3u);
    d[n++] = 0x00u;
    return n;
}

/*
 * Under SCP03 at C-MAC (GPCS v2.4 clause 11.1.5.1: "Security shall be applied to the command data before segmenting
 * it"; the C-MAC over the non-segmented command, appended at the end of the last; the field ciphered whole):
 * - PUT KEY of a 2048-bit RSA key (267 octets) at levels '01', '03', '13' and '33': each part '90 00' alone (no R-MAC),
 *   the response the level's, the key kept, the next command's C-MAC on the chaining value the chain left;
 * - the length the C-MAC covers at 247, 248, 255 and 256 octets of data: one octet while the field with its C-MAC is
 *   255 at most, three above ('6A80' from the handler: the C-MAC verified), the other form '6982' and the session aborted;
 * - '6985' for another header, '6A86' at the limit, '6700' for a part without data, a command between ends the chain;
 * - the Delete Token of a 2048-bit RSA key in a DELETE of 526 octets (three parts) at level '03', the receipt Python's.
 */
static void test_chain_scp03(void)
{
    static const uint8_t levels[4] = { 0x01u, 0x03u, 0x13u, 0x33u };
    /* The response '73': plain, plain, with an R-MAC, ciphered (one block) with an R-MAC. */
    static const uint8_t answers[4] = { 1u, 1u, 9u, 24u };
    static const size_t bounds[4] = { 247u, 248u, 255u, 256u };
    static uint8_t plain[1100];
    static uint8_t wire[1200];
    chain_host h;
    urdos_load_file_record e;
    size_t n;
    size_t w;
    unsigned i;
    unsigned sw;

    n = rsa_put_key_data(plain);
    for (i = 0u; i < 4u; i++) {
        card_with(TEST_ON_SLICE_PAGE, true, true);
        CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
        if (!chain_session(&h, levels[i])) {
            CHECK(false);
            continue;
        }
        w = chain_protect(&h, 0xD8u, 0x00u, 0x02u, plain, n, 0u, wire);
        sw = chain_send(0xD8u, 0x00u, 0x02u, wire, w, 200u);
        CHECK_EQ_U(sw, 0x6100u | answers[i]);
        CHECK(urdos_sd_record_any(card.fs, MNO, 0x73u));
        CHECK_EQ_U(h.keys->counter, h.counter);
        CHECK_EQ_U(chain_next(&h) & 0xFF00u, 0x6100u);
    }
    /* The length under the C-MAC at its bounds (level '01'): the rule, then the other form. */
    memset(plain, 0xFF, sizeof(plain));
    for (i = 0u; i < 4u; i++) {
        unsigned form;

        for (form = 0u; form < 2u; form++) {
            bool three = bounds[i] + 8u > 255u;

            card_with(TEST_ON_SLICE_PAGE, true, true);
            CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
            if (!chain_session(&h, 0x01u)) {
                CHECK(false);
                continue;
            }
            w = chain_protect(&h, 0xD8u, 0x00u, 0x02u, plain, bounds[i], (form == 0u) ? 0u : (three ? 1u : 3u), wire);
            CHECK_EQ_U(chain_send(0xD8u, 0x00u, 0x02u, wire, w, 200u), (form == 0u) ? 0x6A80u : 0x6982u);
            CHECK_EQ_U(chain_next(&h) & 0xFF00u, (form == 0u) ? 0x6100u : 0x6900u);
        }
    }
    /* A lone part, another header, a part without data, a command between (level '13': no part has an R-MAC). */
    card_with(TEST_ON_SLICE_PAGE, true, true);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK(chain_session(&h, 0x13u));
    n = rsa_put_key_data(plain);
    w = chain_protect(&h, 0xD8u, 0x00u, 0x02u, plain, n, 0u, wire);
    /* One part with b8 clear is no chain: a lone command, its C-MAC not there ('6982', the session aborted). */
    CHECK_EQ_U(chain_send(0xD8u, 0x00u, 0x02u, wire, 200u, 200u), 0x6982u);
    CHECK_EQ_U(chain_next(&h), 0x6982u);
    card_with(TEST_ON_SLICE_PAGE, true, true);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK(chain_session(&h, 0x13u));
    w = chain_protect(&h, 0xD8u, 0x00u, 0x02u, plain, n, 0u, wire);
    CHECK_EQ_U(run_hex("84D88002"), 0x6700u);
    CHECK_EQ_U(run_hex("84D88002C8" "00"), 0x6700u);
    {
        uint8_t apdu[5u + 200u] = { 0x84u, 0xD8u, 0x80u, 0x02u, 200u };

        memcpy(&apdu[5], wire, 200u);
        CHECK_EQ_U(run(apdu, sizeof(apdu)), 0x9000u);
        CHECK_EQ_U(out_len, 2u);
        apdu[3] = 0x03u;
        CHECK_EQ_U(run(apdu, sizeof(apdu)), 0x6985u);
        /* The chain is gone, the session not: the protected command again, whole. */
        CHECK_EQ_U(chain_send(0xD8u, 0x00u, 0x02u, wire, w, 200u), 0x6109u);
        CHECK(urdos_sd_record_any(card.fs, MNO, 0x73u));
        /* A command between the parts: processed (GPCS v2.4 page 164, "implementation dependent"), the chain ended. */
        w = chain_protect(&h, 0xD8u, 0x73u, 0x02u, plain, n, 0u, wire);
        apdu[2] = 0xF3u;
        apdu[3] = 0x02u;
        memcpy(&apdu[5], wire, 200u);
        CHECK_EQ_U(run(apdu, sizeof(apdu)), 0x9000u);
        CHECK_EQ_U(run_hex("80CA006600") & 0xFF00u, 0x6900u); /* a GET DATA without its C-MAC: the session's refusal */
        CHECK_EQ_U(card.perso.ctx.kind, URDOS_SD_PERSO_NONE);
    }
    /* The limit: the buffer less the head the C-MAC is computed in (URDOS_SCP03_WHOLE_HEAD). */
    card_with(TEST_ON_SLICE_PAGE, true, true);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK(chain_session(&h, 0x01u));
    {
        uint8_t apdu[5u + 255u] = { 0x84u, 0xD8u, 0x80u, 0x02u, 255u };

        memset(&apdu[5], 0x11, 255u);
        for (i = 0u; i < (URDOS_SD_PERSO_BUF - URDOS_SCP03_WHOLE_HEAD) / 255u; i++) {
            CHECK_EQ_U(run(apdu, sizeof(apdu)), 0x9000u);
        }
        CHECK_EQ_U(run(apdu, sizeof(apdu)), 0x6A86u);
        CHECK_EQ_U(card.perso.ctx.kind, URDOS_SD_PERSO_NONE);
        /* 765 octets, then 180 more: 945 fits the buffer (960) but not beside the head (937): '6A86'. */
        for (i = 0u; i < 3u; i++) {
            CHECK_EQ_U(run(apdu, sizeof(apdu)), 0x9000u);
        }
        apdu[4] = 180u;
        CHECK_EQ_U(run(apdu, 5u + 180u), 0x6A86u);
        apdu[4] = 255u;
        CHECK_EQ_U(card.perso.ctx.kind, URDOS_SD_PERSO_NONE);
    }

    /* The Delete Token of a 2048-bit RSA key under SCP03 at C-MAC and C-DECRYPTION: D selected, its session on the MNO-SD's set. */
    {
        urdos_sd_call dm = call_of(URDOS_SD_BY_SCP80, SD_DM, false);
        char select[32];

        urdos_sd t;

        dm_card_rsa();
        CHECK_EQ_U(dm_load_chained(&dm, DM_C_FOR_LOAD, 255u), 0x9000u);
        CHECK(answered(DM_C_LOAD_CONF));
        /* T associated with the MNO-SD, so that D's session takes the MNO-SD's key set up the associations (core/src/domain.c). */
        test_work_begins();
        CHECK(urdos_sd_read(card.fs, SD_TV, &t));
        t.associated = MNO;
        CHECK(urdos_sd_write(card.fs, SD_TV, &t));
        test_work_ends();
        snprintf(select, sizeof(select), "00A4040008A0000001510000%02X", SD_DM);
        CHECK_EQ_U(run_hex(select) & 0xFF00u, 0x6100u);
        CHECK(chain_session(&h, 0x03u));
        n = hex_bytes(DM_C_DELETE, plain, sizeof(plain));
        w = chain_protect(&h, 0xE4u, 0x00u, 0x00u, plain, n, 0u, wire);
        sw = chain_send(0xE4u, 0x00u, 0x00u, wire, w, 255u);
        CHECK_EQ_U(sw & 0xFF00u, 0x6100u);
        if ((sw & 0xFF00u) == 0x6100u) {
            char get[16];

            snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
            CHECK_EQ_U(run_hex(get), 0x9000u);
            memcpy(answer, out, out_len - 2u);
            answer_len = (uint16_t)(out_len - 2u);
            CHECK(answered(DM_C_DELETE_CONF));
        }
        CHECK(!entry_of(0u, PKG_FWLIB, &e));
    }
    printf("sd load (chaining): chains under SCP03: PUT KEY of an RSA-2048 key at levels 01, 03, 13, 33, the C-MAC over the "
           "non-segmented command and its length at 247, 248, 255, 256 octets, the header, a part without data, the limit, a "
           "command between, an RSA-2048 Delete Token in three parts at C-DECRYPTION with Python's receipt\n");
}

/*
 * A refused load through the MNO-SD that made its owner's package area leaves
 * the card as it was, its free pages and its room too (CIC v2.1 clause 5.9.2: "the content of the card
 * is not altered in any way"). A defect here leaves a page fewer of both, the deleted
 * area's table a gap in the platform's file system (core/src/platform.c urdos_platform_area_delete).
 */
static void test_refused_loads_room(void)
{
    static const test_backing backings[] = { TEST_ON_SLICE_PAGE, TEST_ON_SLICE_SECTOR };
    /* Refused for room ('6A84', the keep larger than the area), and after the first block was kept ('6A80'). */
    static const struct {
        const char *hex;
        unsigned sw;
    } loads[] = { { "C4 82 FF FF", 0x6A84u }, { "C4 84 01 00 00 00", 0x6A84u }, { "C4 01 00 00", 0x6A80u }, { "C4 82 FF FF", 0x6A84u } };
    unsigned b;

    for (b = 0u; b < 2u; b++) {
        urdos_sd_call mno = call_of(URDOS_SD_BY_SCP80, MNO, false);
        struct urdos_platform *p;
        uint16_t room;
        uint32_t extent;
        unsigned free0;
        unsigned room0;
        unsigned i;
        unsigned k;

        card_with(backings[b], true, true);
        p = test_card_platform();
        CHECK(p != NULL);
        if (p == NULL) {
            return;
        }
        CHECK(!urdos_platform_area_info(p, 0u, URDOS_AREA_PACKAGE, &room, &extent));
        free0 = urdos_platform_free_pages(p);
        room0 = urdos_platform_room_pages(p);
        printf("  sd load (refused loads, %s): fresh free %u room %u\n", test_backing_name(backings[b]), free0, room0);
        for (k = 0u; k < 2u; k++) {
            for (i = 0u; i < sizeof(loads) / sizeof(loads[0]); i++) {
                CHECK(refused_leaving_nothing(&mno, loads[i].hex, loads[i].sw));
                /* The area the load made went with the refusal. */
                CHECK(!urdos_platform_area_info(p, 0u, URDOS_AREA_PACKAGE, &room, &extent));
                printf("  sd load (refused loads, %s): after LOAD %s refused %04X: free %u room %u\n", test_backing_name(backings[b]), loads[i].hex,
                       loads[i].sw, (unsigned)urdos_platform_free_pages(p), (unsigned)urdos_platform_room_pages(p));
                CHECK_EQ_U(urdos_platform_free_pages(p), free0);
                CHECK_EQ_U(urdos_platform_room_pages(p), room0);
            }
        }
    }
}

void test_sd_load_leak1(void);
void test_sd_load_leak1(void)
{
    test_refused_loads_room();
}

void test_sd_load(void);
void test_sd_load(void)
{
    test_refused_loads_room();
    test_sha256_read();
    test_whole();
    test_install_p1();
    test_install_fields();
    test_install_domains();
    test_load_refusals();
    test_last_block();
    test_heap();
    test_context();
    test_power(TEST_ON_SLICE_PAGE, 0u);
    test_power(TEST_ON_SLICE_SECTOR, 0u);
    test_power(TEST_ON_SLICE_PAGE, ISDA);
    test_power(TEST_ON_SLICE_SECTOR, ISDA);
    test_dap();
    test_dap_schemes();
    test_dap_mandated();
    test_dap_form();
    test_ciphered();
    test_dap_ciphered();
    test_long_hashes();
    test_dap_power(TEST_ON_SLICE_PAGE);
    test_dap_power(TEST_ON_SLICE_SECTOR);
    test_delegated();
    test_applet_aid_taken();
    test_isd_a_mandated_dap();
    test_dm_power(TEST_ON_SLICE_PAGE);
    test_dm_power(TEST_ON_SLICE_SECTOR);
    test_chain_handlers();
    test_chain_scp03();
}
