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
 * UrdOS tests: the OPEN's virtual I/O and the SEMS commands of Card Content Management (GP Amendment I v1.2
 * clauses 4.4, 4.7.1, 4.9, 4.10, 7.3 to 7.10; core/src/sems_vio.c, core/src/sems_ccm.c): clause 7.4.2's rows
 * transcribed a second time; a whole script of the Service Provider's side made by tools/vectors/sems.py (Python's
 * `cryptography`, none of the card's code), each response held to what the script says the card answers; every
 * refusal of the commands reached by its own input, executed straight on an open session; the PERSO block's record
 * and the owner records through a power cut at every flash operation of the commands that write them.
 *
 * With URDOS_SEMS_K41_PROBE_OUT set, the responses of the script are written to that file for tests/sems_reference.py.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "casd.h"
#include "check.h"
#include "internal.h"
#include "rt_fixture.h"
#include "sd_key.h"
#include "sd_load.h"
#include "sems_card.h"
#include "support.h"
#include "urdos/area.h"
#include "urdos/crypto.h"
#include "urdos/scp03.h"
#include "urdos/platform.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/sems.h"
#include "urdos/wipe.h"

#include "vectors/sems.inc"

#define INSTANCE_HEX "A00000015153454D5300000001"
#define UNITS 256u
#define PKG_UNITS 64u
#define HEAP_UNITS 16u
#define ISDA URDOS_AREA_ISDA
/*
 * The domain a test places on the platform for a state no script reaches in one command
 * (a domain with entities, a LOCKED one, one no script made). A script makes SSDs under
 * the ISD-A; those are made by their commands in tests/test_sems_k47.c (test_sems_k52).
 */
#define SD_BY_SCRIPT 2u
/* The module of the test load file FX_SERVER (tests/rt_fixture.h, loaded where a test needs a second applet); its instance takes the module's AID. */
#define MODULE2 "F05572644F53543401"

/* ---- clause 7.4.2, transcribed a second time (page 78) ---- */

static const struct {
    uint8_t ins;
    uint8_t mask;
    uint8_t value;
    urdos_sems_apdu_rule rule;
} APDU_ROWS[] = {
    { 0xA4u, 0x00u, 0x00u, URDOS_SEMS_APDU_REFUSED },       /* "shall not be a SELECT command" */
    { 0xE6u, 0x02u, 0x02u, URDOS_SEMS_APDU_NOT_AT_SD },     /* INSTALL [for load] */
    { 0xE6u, 0x04u, 0x04u, URDOS_SEMS_APDU_NOT_AT_SD },     /* INSTALL [for install] */
    { 0xE4u, 0x00u, 0x00u, URDOS_SEMS_APDU_NOT_AT_SD },     /* DELETE */
    { 0xE6u, 0x7Fu, 0x20u, URDOS_SEMS_APDU_INSTALL_RIGHT }, /* INSTALL [for personalization] */
    { 0xE6u, 0x7Fu, 0x10u, URDOS_SEMS_APDU_INSTALL_RIGHT }, /* INSTALL [for extradition] */
    { 0xE6u, 0x7Fu, 0x40u, URDOS_SEMS_APDU_INSTALL_RIGHT }, /* INSTALL [for registry update] */
    { 0xF2u, 0x00u, 0x00u, URDOS_SEMS_APDU_STATUS_RIGHT },  /* GET STATUS */
    { 0xF0u, 0x00u, 0x00u, URDOS_SEMS_APDU_STATUS_RIGHT },  /* SET STATUS */
    { 0xEAu, 0x01u, 0x01u, URDOS_SEMS_APDU_AFTER_BEGIN },   /* MANAGE ELF UPGRADE [start] */
};

static void test_sems_ccm_tables(void)
{
    size_t i;
    unsigned p1;

    CHECK_EQ_U(sizeof(APDU_ROWS) / sizeof(APDU_ROWS[0]), URDOS_SEMS_APDU_COUNT);
    for (i = 0u; i < sizeof(APDU_ROWS) / sizeof(APDU_ROWS[0]); i++) {
        CHECK_EQ_U(urdos_sems_apdu_rule_of((urdos_sems_apdu_row)i), APDU_ROWS[i].rule);
        /* The row's own INS and P1 find it, unless a row before it takes them (INSTALL [for install and make selectable]). */
        CHECK(urdos_sems_apdu_row_of(APDU_ROWS[i].ins, APDU_ROWS[i].value) <= (urdos_sems_apdu_row)i);
    }
    /* Every P1 of INSTALL to its row: b2 [for load], b3 [for install] before the roles of one bit; the chaining bit ignored. */
    for (p1 = 0u; p1 < 256u; p1++) {
        urdos_sems_apdu_row r = urdos_sems_apdu_row_of(0xE6u, (uint8_t)p1);
        uint8_t role = (uint8_t)(p1 & 0x7Fu);

        if ((role & 0x02u) != 0u) {
            CHECK_EQ_U(r, URDOS_SEMS_APDU_INSTALL_FOR_LOAD);
        } else if ((role & 0x04u) != 0u) {
            CHECK_EQ_U(r, URDOS_SEMS_APDU_INSTALL_FOR_INSTALL);
        } else if (role == 0x20u) {
            CHECK_EQ_U(r, URDOS_SEMS_APDU_INSTALL_FOR_PERSONALIZATION);
        } else if (role == 0x10u) {
            CHECK_EQ_U(r, URDOS_SEMS_APDU_INSTALL_FOR_EXTRADITION);
        } else if (role == 0x40u) {
            CHECK_EQ_U(r, URDOS_SEMS_APDU_INSTALL_FOR_REGISTRY_UPDATE);
        } else {
            CHECK_EQ_U(r, URDOS_SEMS_APDU_COUNT);
        }
    }
    CHECK_EQ_U(urdos_sems_apdu_row_of(0xEAu, 0x00u), URDOS_SEMS_APDU_COUNT);
    CHECK_EQ_U(urdos_sems_apdu_row_of(0xCAu, 0x00u), URDOS_SEMS_APDU_COUNT);
    CHECK_EQ_U(urdos_sems_apdu_rule_of(URDOS_SEMS_APDU_COUNT), 0u);
}

/* ---- the card ---- */

static uint8_t answer[URDOS_RESPONSE_MAX];
static uint16_t answer_len;

/* True while a power cut is set: the transaction's begin and commit may then fail, which is what is tested. */
static bool cutting;

static void work_begins(void)
{
    if (cutting) {
        (void)urdos_tx_begin(urdos_card_tx(&card));
    } else {
        test_work_begins();
    }
    if (card.platform != NULL && &card.platform->tx != urdos_card_tx(&card)) {
        bool ok = urdos_tx_begin(&card.platform->tx);

        CHECK(cutting || ok);
    }
}

static void work_ends(void)
{
    if (card.platform != NULL && &card.platform->tx != urdos_card_tx(&card)) {
        bool ok = urdos_tx_commit(&card.platform->tx);

        CHECK(cutting || ok);
    }
    if (cutting) {
        (void)urdos_tx_commit(urdos_card_tx(&card));
    } else {
        test_work_ends();
    }
}

/* The card's applet runtime as a port gives it (tests/rt_fixture.h fx_runtime_give), the card's rows of the resident API. */
static void place_give(void)
{
    fx_runtime_give(NULL);
}

static void credentials_of(urdos_sems_credentials *c)
{
    memset(c, 0, sizeof(*c));
    CHECK_EQ_U(hex_bytes(SEMS_CA_ID, c->ca_id, sizeof(c->ca_id)), sizeof(c->ca_id));
    CHECK_EQ_U(hex_bytes(SEMS_KEY_ID, c->key_id, sizeof(c->key_id)), sizeof(c->key_id));
    CHECK_EQ_U(hex_bytes(SEMS_ENC_ID, c->enc_id, sizeof(c->enc_id)), sizeof(c->enc_id));
    c->enc_curve = 0x03u;
    CHECK_EQ_U(hex_bytes(SEMS_ENC_D, c->enc_private, sizeof(c->enc_private)), sizeof(c->enc_private));
    c->aut_curve = 0x00u;
    CHECK_EQ_U(hex_bytes(SEMS_AUT_Q, c->aut_public, sizeof(c->aut_public)), sizeof(c->aut_public));
    c->casd_curve = 0x00u;
    CHECK_EQ_U(hex_bytes(SEMS_CASD_D, c->casd_private, sizeof(c->casd_private)), sizeof(c->casd_private));
}

static urdos_sd_call isda_call(void)
{
    urdos_sd_call c;

    memset(&c, 0, sizeof(c));
    c.transport = URDOS_SD_BY_SCP03;
    c.domain = URDOS_ISD_A_INDEX;
    c.platform = true;
    c.key_domain = URDOS_ISD_A_INDEX;
    c.key_version = 0x30u;
    c.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    c.response_room = URDOS_RESPONSE_MAX;
    return c;
}

/* One GlobalPlatform command of the ISD-A over SCP03 (not through SEMS), in a transaction of its own. */
static unsigned gp(urdos_sd_handler *handler, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    urdos_sd_call call = isda_call();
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
    work_begins();
    sw = handler(&card, &call, &cmd, &resp);
    work_ends();
    answer_len = resp.len;
    return sw;
}

static uint8_t package_aid(fx_id package, uint8_t *aid)
{
    return fx_aid(fx_octets(package), fx_size(package), aid);
}

/* The Load File of GPCS v2.4 Table 11-58: 'C4', its length, the package. */
static uint8_t load_file[4096];
static size_t load_file_of(fx_id package)
{
    size_t size = fx_size(package);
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
    memcpy(&load_file[at], fx_octets(package), size);
    return at + size;
}

/* A package loaded into the ISD-A by INSTALL [for load] and LOAD (GlobalPlatform, no SEMS script: "preloaded"). */
static unsigned gp_load(fx_id package)
{
    uint8_t data[64];
    uint8_t aid[16];
    uint8_t aid_len = package_aid(package, aid);
    size_t total = load_file_of(package);
    size_t at = 0u;
    uint8_t number = 0u;
    unsigned sw;

    data[0] = aid_len;
    memcpy(&data[1], aid, aid_len);
    memcpy(&data[1u + aid_len], "\x00\x00\x00\x00", 4u);
    sw = gp(urdos_sd_install, 0xE6u, 0x02u, 0x00u, data, 5u + aid_len);
    while (sw == 0x9000u && at < total) {
        size_t n = total - at < 200u ? total - at : 200u;

        sw = gp(urdos_sd_load, 0xE8u, at + n == total ? 0x80u : 0x00u, number++, &load_file[at], n);
        at += n;
    }
    return sw;
}

/*
 * The card: the profile and its domains, the ISD-A on the platform with Authorized Management and its two areas, the
 * SEMS Application on the platform's MF associated with it and PERSONALIZED, the runtime given (the card's own rows of the resident API); the test load
 * files FX_OBJECTS (an applet's) and FX_LIB (a library) of tests/rt_fixture.h loaded into the ISD-A by GlobalPlatform commands.
 */
static void ccm_card_with(bool packages)
{
    urdos_sems_credentials c;
    urdos_sd sd;
    uint8_t cert[300];
    size_t n;
    struct urdos_platform *p;

    /* The owner records, the PERSO block's record and the domains a test makes need objects beyond the shape's nine. */
    test_platform_objects = 24u;
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD | TEST_IMAGE_SD_PERSO | TEST_IMAGE_SECOND_PROFILE);
    p = test_card_platform();
    CHECK(p != NULL);
    if (p == NULL) {
        return;
    }
    work_begins();
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = (uint8_t)hex_bytes(SEMS_K41_ISD_A, sd.aid, sizeof(sd.aid));
    sd.privileges[0] = 0x80u;
    sd.privileges[1] = 0xC0u;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    CHECK_EQ_U(urdos_sd_create(&p->fs, URDOS_ISD_A_INDEX, &sd), URDOS_FS_OK);
    CHECK(urdos_platform_area_create(p, ISDA, URDOS_AREA_PACKAGE, PKG_UNITS) == URDOS_PLATFORM_OK);
    CHECK(urdos_platform_area_create(p, ISDA, URDOS_AREA_HEAP, HEAP_UNITS) == URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_sems_make(&p->fs, URDOS_ISD_A_INDEX), URDOS_FS_OK);
    n = hex_bytes(SEMS_CASD_CERT, cert, sizeof(cert));
    CHECK_EQ_U(urdos_sems_put_certificate(&p->fs, 0xA0u, cert, n), URDOS_SW_OK);
    credentials_of(&c);
    CHECK_EQ_U(urdos_sems_personalize(&p->fs, &c), URDOS_SW_OK);
    urdos_wipe(&c, sizeof(c));
    work_ends();
    place_give();
    if (packages) {
        CHECK_EQ_U(gp_load(FX_OBJECTS), 0x9000u);
        CHECK_EQ_U(gp_load(FX_LIB), 0x9000u);
    }
}

static void ccm_card(void)
{
    ccm_card_with(true);
}

/* The vectors' AIDs are those of the test load files the card holds (tests/rt_fixture.h), held here every run. */
static void aids_hold(void)
{
    uint8_t want[16];
    uint8_t got[16];
    uint8_t n = package_aid(FX_OBJECTS, got);

    CHECK_EQ_U(hex_bytes(SEMS_K41_ELF, want, sizeof(want)), n);
    CHECK(memcmp(want, got, n) == 0);
}

/* A command and its data out by GET RESPONSE. */
static unsigned apdu_get(const char *hex)
{
    unsigned sw = run_hex(hex);

    if ((sw & 0xFF00u) == 0x6100u) {
        char get[16];

        snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    return sw;
}

/* PROCESS SCRIPT COMMAND of one data field (255 octets at most here), its response by GET RESPONSE. */
static unsigned script(uint8_t p1, const char *hex)
{
    uint8_t apdu[5u + 255u];
    size_t n = hex_bytes(hex, &apdu[5], 255u);
    unsigned sw;

    apdu[0] = 0x80u;
    apdu[1] = 0xA0u;
    apdu[2] = p1;
    apdu[3] = 0x00u;
    apdu[4] = (uint8_t)n;
    sw = run(apdu, 5u + n);
    if ((sw & 0xFF00u) == 0x6100u) {
        char get[16];

        snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    return sw;
}

/* SELECT of the SEMS Application, STORE DATA '4F' of the SP Device Application, the root certificate and the frame. */
static void open_session(void)
{
    CHECK_EQ_U(apdu_get("00A404000D" INSTANCE_HEX), 0x9000u);
    CHECK_EQ_U(run_hex("80E20000064F04" "01020304"), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_K41_FRAME), 0x9000u);
    CHECK(card.sems.open);
}

static uint8_t status_now(void)
{
    uint8_t s = 0xEEu;
    urdos_object o = urdos_fs_object_find_variant(&card.platform->fs, URDOS_OBJECT_SEMS_STATUS, urdos_fs_mf(&card.platform->fs), 0u);

    if (o != URDOS_OBJECT_NONE) {
        CHECK(urdos_fs_object_read(&card.platform->fs, o, &s, 1u));
    }
    return s;
}

static const char *const K41_SECURED[] = {
    SEMS_K41_SECURED_1, SEMS_K41_SECURED_2, SEMS_K41_SECURED_3, SEMS_K41_SECURED_4, SEMS_K41_SECURED_5,
    SEMS_K41_SECURED_6, SEMS_K41_SECURED_7, SEMS_K41_SECURED_8, SEMS_K41_SECURED_9, SEMS_K41_SECURED_10,
    SEMS_K41_SECURED_11, SEMS_K41_SECURED_12, SEMS_K41_SECURED_13, SEMS_K41_SECURED_14,
};
static const char *const K41_WANT[] = {
    SEMS_K41_WANT_1, SEMS_K41_WANT_2, SEMS_K41_WANT_3, SEMS_K41_WANT_4, SEMS_K41_WANT_5, SEMS_K41_WANT_6, SEMS_K41_WANT_7,
    SEMS_K41_WANT_8, SEMS_K41_WANT_9, SEMS_K41_WANT_10, SEMS_K41_WANT_11, SEMS_K41_WANT_12, SEMS_K41_WANT_13, SEMS_K41_WANT_14,
};
static const char *const K41_CMD[] = {
    SEMS_K41_CMD_1, SEMS_K41_CMD_2, SEMS_K41_CMD_3, SEMS_K41_CMD_4, SEMS_K41_CMD_5, SEMS_K41_CMD_6, SEMS_K41_CMD_7,
    SEMS_K41_CMD_8, SEMS_K41_CMD_9, SEMS_K41_CMD_10, SEMS_K41_CMD_11, SEMS_K41_CMD_12, SEMS_K41_CMD_13, SEMS_K41_CMD_14,
};

/* Whether the last answer is what the script wants: 'R' and Table 6-7's '44' under '9000', or 'S' and a bare status word. */
static bool answer_is(unsigned sw, const char *want)
{
    uint8_t w[80];
    size_t n = hex_bytes(&want[1], w, sizeof(w));

    if (want[0] == 'S') {
        return n == 2u && sw == (((unsigned)w[0] << 8) | w[1]) && out_len == 2u;
    }
    return sw == 0x9000u && out_len == 2u + 2u + 3u + 2u + n && out[0] == 0x61u && out[1] == 3u + 2u + n && out[2] == 0x43u && out[3] == 1u &&
           out[4] == 0x40u && out[5] == 0x44u && out[6] == n && memcmp(&out[7], w, n) == 0;
}

static void probe(FILE *f, unsigned i, unsigned sw)
{
    size_t k;

    if (f == NULL) {
        return;
    }
    fprintf(f, "cmd%u %04X ", i, sw);
    for (k = 0u; k + 2u < out_len; k++) {
        fprintf(f, "%02X", out[k]);
    }
    fprintf(f, "\n");
}

static bool applet_there(void)
{
    urdos_applet_record a;
    uint8_t aid[16];
    uint8_t n = (uint8_t)hex_bytes(SEMS_K41_APP, aid, sizeof(aid));

    return urdos_sems_applet_find(&card, aid, n, &a);
}

static bool owner_there(void)
{
    urdos_sems_owner o;
    uint8_t aid[16];
    uint8_t n = (uint8_t)hex_bytes(SEMS_K41_APP, aid, sizeof(aid));

    return urdos_sems_owner_find(&card.platform->fs, aid, n, &o);
}

/* ---- the script of tools/vectors/sems.py, whole ---- */

static void test_sems_ccm_script(void)
{
    const char *path = getenv("URDOS_SEMS_K41_PROBE_OUT");
    FILE *f = path != NULL ? fopen(path, "w") : NULL;
    unsigned i;

    ccm_card();
    aids_hold();
    open_session();
    CHECK_EQ_U(sizeof(K41_SECURED) / sizeof(K41_SECURED[0]), SEMS_K41_COUNT);
    for (i = 0u; i < SEMS_K41_COUNT; i++) {
        uint8_t tag = 0u;
        unsigned sw;

        CHECK_EQ_U(hex_bytes(K41_CMD[i], &tag, 1u), 1u);
        sw = script(0x00u, K41_SECURED[i]);
        probe(f, i + 1u, sw);
        if (!answer_is(sw, K41_WANT[i])) {
            size_t k;

            printf("sems ccm: command %u (tag %02X) answered %04X, %u octets; the script wants %s:", i + 1u, tag, sw, (unsigned)out_len, K41_WANT[i]);
            for (k = 0u; k < out_len; k++) {
                printf("%02X", out[k]);
            }
            printf("\n");
            CHECK(false);
        }
        /* The instance and its owner record together (clause 4.7.1.1): made by the third command, deleted by the tenth. */
        if (i + 1u == 3u) {
            CHECK(applet_there());
            CHECK(owner_there());
        }
        if (i + 1u == 4u) {
            /* A refusal of the SEMS Application's own: the status of clause 4.14 reset; the session goes on (clause 4.6.2.1). */
            CHECK_EQ_U(status_now(), 0x00u);
            CHECK(card.sems.open);
            CHECK(!card.sems.target);
        }
        if (i + 1u == 10u) {
            CHECK(!applet_there());
            CHECK(!owner_there());
        }
        if (i + 1u == 14u) {
            /* The SSD made by the ISD-A, INSTALL's '9000' inside '44': the status set. */
            CHECK_EQ_U(status_now(), 0x01u);
        }
    }
    if (f != NULL) {
        fclose(f);
    }
    /* The last block ends the session and deselects the Target (clause 4.7.1.2). */
    CHECK(card.sems.target);
    CHECK_EQ_U(script(0x80u, "00"), 0x6982u);
    CHECK(!card.sems.open);
    CHECK(!card.sems.target);
    printf("sems ccm: the virtual I/O script of tools/vectors/sems.py, %u secured commands, each answered as it says\n", (unsigned)SEMS_K41_COUNT);
}

/* ---- the commands executed straight, each refusal by its own input ---- */

static uint8_t cmd[300];
static uint8_t resp[300];
static size_t got;
static urdos_sw tsw;
static unsigned del(const char *aid_hex);
static unsigned begin(const char *aid_hex);

/* One SEMS command executed in a transaction of the card: its tag and value as hex, the length written here. */
static unsigned ex(const char *hex)
{
    uint8_t v[260];
    size_t n = hex_bytes(hex, v, sizeof(v));
    size_t at = 0u;
    urdos_sw sw;

    if (n == 0u) {
        CHECK(false);
        return 0u;
    }
    cmd[at++] = v[0];
    if (n - 1u >= 0x80u) {
        cmd[at++] = 0x81u;
    }
    cmd[at++] = (uint8_t)(n - 1u);
    memcpy(&cmd[at], &v[1], n - 1u);
    at += n - 1u;
    work_begins();
    sw = urdos_sems_execute(&card, cmd, at, resp, sizeof(resp), &got, &tsw);
    work_ends();
    return sw;
}

/* The same with the TLV whole as given. */
static unsigned ex_raw(const char *hex)
{
    size_t n = hex_bytes(hex, cmd, sizeof(cmd));
    urdos_sw sw;

    work_begins();
    sw = urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw);
    work_ends();
    return sw;
}

static unsigned ex_bytes(const uint8_t *c, size_t n)
{
    urdos_sw sw;

    work_begins();
    sw = urdos_sems_execute(&card, c, n, resp, sizeof(resp), &got, &tsw);
    work_ends();
    return sw;
}

/* SEMS_SELECT of the ISD-A. */
#define SELECT_ISDA "4900000A" SEMS_K41_ISD_A

/* The '53' of the session replaced: '48' and what is given beside it (Table 4-2), the chain of one certificate. */
static void rights_set(const char *hex)
{
    uint8_t v[URDOS_SEMS_RIGHTS_MAX + 4u];
    size_t n = hex_bytes(hex, v, sizeof(v));
    size_t head = (n >= 2u && v[0] == 0x53u) ? 2u : 0u;

    /* The session keeps the value of each '53' (core/src/sems_script.c certificate). */
    memcpy(card.sems.rights[0], &v[head], n - head);
    card.sems.rights_count = 1u;
    card.sems.rights_len[0] = (uint16_t)(n - head);
}

static void test_sems_ccm_select(void)
{
    uint8_t ssd[16];
    urdos_sd sd;

    /* Without the packages: the platform's file system has room for one more domain. */
    ccm_card_with(false);
    /*
     * Row A286: GP CIC v2.1 clause 5.12.2.2 (page 71) for the SEMS Application as for a domain: its next
     * occurrence with no first or only occurrence since the reset '6A86', nothing selected; after a first, taken.
     */
    CHECK(power_cycle());
    place_give();
    CHECK(!card.gp_first_selected);
    CHECK_EQ_U(run_hex("00A404020D" INSTANCE_HEX), 0x6A86u);
    CHECK(card.sel.application != URDOS_APPLICATION_SEMS);
    CHECK_EQ_U(apdu_get("00A404000D" INSTANCE_HEX), 0x9000u);
    CHECK_EQ_U(apdu_get("00A404020D" INSTANCE_HEX), 0x9000u);
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_SEMS);
    open_session();
    /* Table 7-3: lengths; Table 7-4. */
    CHECK_EQ_U(ex("49" "0000"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("49" "0000" "04" "A0000001"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("4900000A" SEMS_K41_ISD_A "00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("4900001100112233445566778899AABBCCDDEEFF00"), URDOS_SW_INCORRECT_DATA);
    /* P2 other than by name, return FCI, first or next: '6A88'. */
    CHECK_EQ_U(ex("4900040A" SEMS_K41_ISD_A), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(ex("4900010A" SEMS_K41_ISD_A), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    /* "Application not present on the SE": '6A82'. */
    CHECK_EQ_U(ex("49" "0000" "05" "5656565656"), URDOS_SW_FILE_NOT_FOUND);
    /* A module's AID with no instance: not present. */
    CHECK_EQ_U(ex("49" "0000" "09" SEMS_K41_ELF "01"), URDOS_SW_FILE_NOT_FOUND);
    /* A domain of the platform no script created and not the associated one: '6999' (clause 4.7.1.2). */
    work_begins();
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = (uint8_t)hex_bytes(SEMS_SSD_AID, sd.aid, sizeof(sd.aid));
    memcpy(ssd, sd.aid, sd.aid_len);
    sd.privileges[0] = 0x80u;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    sd.associated = URDOS_ISD_A_INDEX;
    CHECK_EQ_U(urdos_sd_create(&card.platform->fs, SD_BY_SCRIPT, &sd), URDOS_FS_OK);
    work_ends();
    CHECK_EQ_U(ex("49000009" SEMS_SSD_AID), URDOS_SEMS_SW_NOT_SELECTED);
    CHECK(!card.sems.target);
    /* The same domain as a script's: selected, at the script's Security Level for its holder. */
    {
        urdos_sems_owner o;

        memset(&o, 0, sizeof(o));
        o.aid_len = sd.aid_len;
        memcpy(o.aid, ssd, sd.aid_len);
        o.what = (uint8_t)URDOS_SEMS_OWNED_SD;
        memcpy(o.holder, card.sems.holder, URDOS_SEMS_HOLDER_LEN);
        work_begins();
        CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &o), URDOS_SW_OK);
        work_ends();
    }
    CHECK_EQ_U(ex("49000009" SEMS_SSD_AID), URDOS_SW_OK);
    CHECK(card.sems.target && card.sems.target_platform && card.sems.target_index == SD_BY_SCRIPT);
    CHECK_EQ_U(urdos_sems_security_level(&card, ssd, sd.aid_len), 0x83u);
    /* Not SELECTABLE any more (LOCKED, '83'): the forward refused '6985' (clause 4.7.1.2). */
    work_begins();
    CHECK(urdos_sd_life_cycle_write(&card.platform->fs, SD_BY_SCRIPT, 0x83u));
    work_ends();
    CHECK_EQ_U(ex("4A00" "80CA004200"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* LOCKED, it is not selected again ("shall be selectable"): '6999'. */
    CHECK_EQ_U(ex("49000009" SEMS_SSD_AID), URDOS_SEMS_SW_NOT_SELECTED);
    /* A domain of the enabled profile: present (looked for after the platform's), not trusted: '6999'. */
    work_begins();
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = (uint8_t)hex_bytes("A0000001515350", sd.aid, sizeof(sd.aid));
    sd.privileges[0] = 0x80u;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    {
        urdos_sd other;
        uint8_t free_at = 1u;

        while (free_at + 1u < URDOS_SD_MAX && urdos_sd_read(urdos_domain_fs(&card, false), free_at, &other)) {
            free_at++;
        }
        CHECK_EQ_U(urdos_sd_create(urdos_domain_fs(&card, false), free_at, &sd), URDOS_FS_OK);
    }
    work_ends();
    CHECK_EQ_U(ex("49000007" "A0000001515350"), URDOS_SEMS_SW_NOT_SELECTED);
    /* SEMS_SELECT of the ISD-A: the earlier Target dropped, the new one taken. */
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK(card.sems.target && card.sems.target_index == URDOS_ISD_A_INDEX);
    /*
     * "becomes deselected" (clause 4.7.1.2): a GET STATUS the ISD-A had left to go on with is forgotten at the next
     * SEMS_SELECT, and at a forwarded command of another row (GPCS v2.4 clause 11.4.2.2), as on a channel.
     */
    card.sd_status_isd_a.p1 = 0x40u;
    card.sd_status_isd_a.next = 1u;
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(card.sd_status_isd_a.next, 0u);
    card.sd_status_isd_a.p1 = 0x40u;
    card.sd_status_isd_a.next = 1u;
    CHECK_EQ_U(ex("4A00" "80CA004200"), URDOS_SW_OK);
    CHECK_EQ_U(card.sd_status_isd_a.next, 0u);
    /* A failed SEMS_SELECT leaves no Target. */
    CHECK_EQ_U(ex("49" "0000" "05" "5656565656"), URDOS_SW_FILE_NOT_FOUND);
    CHECK(!card.sems.target);
    printf("sems ccm: SEMS_SELECT's refusals ('6A80' x4, '6A88' x2, '6A82' x3, '6999' x3), a script's SSD at '83', the profile's domain, the Target dropped\n");
}

static void test_sems_ccm_apdu(void)
{
    ccm_card();
    open_session();
    /* Table 7-5: shorter than a header and a length; an Lc the data does not fill; an Lc of zero. */
    CHECK_EQ_U(ex("4A00" "80CA00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("4A00" "80E2000003" "0102"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("4A00" "80E2000003" "010203" "0000"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("4A00" "80E2000000" "01"), URDOS_SW_INCORRECT_DATA);
    /* No Target: '6999' (clause 4.7.1.2), before the rows of clause 7.4.2. */
    CHECK_EQ_U(ex("4A00" "00A4040000"), URDOS_SEMS_SW_NOT_SELECTED);
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    /* The forwarding takes a CAPDU of at most 255 octets of data and a response room (Table 7-5's Lc is one octet). */
    {
        static uint8_t big[256];
        size_t n = 0u;
        urdos_sw t = 0u;

        work_begins();
        CHECK_EQ_U(urdos_sems_vio_forward(&card, 0x80u, 0xE2u, 0x80u, 0x00u, big, sizeof(big), NULL, 0u, resp, sizeof(resp), &n, &t),
                   URDOS_SW_INCORRECT_DATA);
        CHECK_EQ_U(urdos_sems_vio_forward(&card, 0x80u, 0xE2u, 0x80u, 0x00u, big, 2u, NULL, 0u, resp, 0u, &n, &t), URDOS_SW_INCORRECT_DATA);
        CHECK_EQ_U(t, 0u);
        work_ends();
    }
    /* The rows: SELECT, INSTALL [for load] and [for install] and DELETE at a domain, MANAGE ELF UPGRADE [start]. */
    CHECK_EQ_U(ex("4A00" "00A4040000"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("4A00" "80E6020004" "00000000"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("4A00" "80E60C0004" "00000000"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("4A00" "80E4000003" "4F0100"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("4A00" "80EA010000"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* INSTALL [for personalization] of an Application not the holder's and no '4D': '6985'; one naming no AID: '6985'. */
    CHECK_EQ_U(ex("4A00" "80E620000F" "0000" "09" SEMS_K41_ELF "01" "000000"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("4A00" "80E6200002" "0000"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* GET STATUS of an Application of nobody, with '4F' after another member; SET STATUS likewise; GET STATUS without '4F'. */
    CHECK_EQ_U(ex("4A00" "80F2400210" "5C014F" "4F09" SEMS_K41_ELF "01" "0000"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("4A00" "80F2400208" "5C014F" "5C034F9F70"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("4A00" "80F0400709" SEMS_K41_ELF "01"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("4A00" "80F0400702" "A000"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* An Application of another holder, without '4D': '6985'; the holder's own: forwarded (clause 7.4.2). */
    {
        urdos_sems_owner w;

        memset(&w, 0, sizeof(w));
        w.aid_len = (uint8_t)hex_bytes(SEMS_K41_ELF "01", w.aid, sizeof(w.aid));
        w.what = (uint8_t)URDOS_SEMS_OWNED_APP;
        memcpy(w.holder, card.sems.holder, URDOS_SEMS_HOLDER_LEN);
        w.holder[0] ^= 0x01u;
        work_begins();
        CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &w), URDOS_SW_OK);
        work_ends();
        CHECK_EQ_U(ex("4A00" "80F0400709" SEMS_K41_ELF "01"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        w.holder[0] ^= 0x01u;
        work_begins();
        CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &w), URDOS_SW_OK);
        work_ends();
        CHECK_EQ_U(ex("4A00" "80F0400709" SEMS_K41_ELF "01"), URDOS_SW_OK);
        /* At the script's level: past the ISD-A's security check (its own answer for an AID it does not list). */
        CHECK(tsw != 0u && tsw != URDOS_SW_SECURITY_NOT_SATISFIED);
        work_begins();
        CHECK(urdos_sems_owner_drop(&card.platform->fs, w.aid, w.aid_len));
        work_ends();
    }
    /* The same with '4D' giving the Get/Set Status privilege for it (Table 4-8 b4): forwarded, the Target's answer in '44'. */
    rights_set("5316" "4808" "0001000200030004" "4D0A08" SEMS_K41_ELF "01");
    CHECK_EQ_U(ex("4A00" "80F0400709" SEMS_K41_ELF "01"), URDOS_SW_OK);
    /* Not the holder's Application: forwarded at NO_SECURITY_LEVEL (clause 7.4.2), which the ISD-A's SET STATUS refuses. */
    CHECK_EQ_U(tsw, URDOS_SW_SECURITY_NOT_SATISFIED);
    /* GET STATUS whose '4F' follows another criterion ('5C'): the '4F' found, forwarded. */
    CHECK_EQ_U(ex("4A00" "80F2400210" "5C014F" "4F09" SEMS_K41_ELF "01" "0000"), URDOS_SW_OK);
    CHECK(tsw != 0u);
    /* '4D' with the Install privilege (b1) for INSTALL [for personalization]: forwarded. */
    rights_set("5316" "4808" "0001000200030004" "4D0A01" SEMS_K41_ELF "01");
    CHECK_EQ_U(ex("4A00" "80E620000F" "0000" "09" SEMS_K41_ELF "01" "000000"), URDOS_SW_OK);
    CHECK(tsw != 0u);
    /* A CAPDU of no row: forwarded; one the domain has no handler for: its '6D00' in '44'; GET DATA '42': its '6A88'. */
    CHECK_EQ_U(ex("4A00" "80FE000000"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, 0x6D00u);
    CHECK_EQ_U(ex("4A00" "80CA004200"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, 0x6A88u);
    CHECK_EQ_U(got, 0u);
    printf("sems ccm: SEMS_APDU's refusals ('6A80' x4, '6999', clause 7.4.2's rows), '4D' for status and install, the Target's words in '44'\n");
}

/*
 * SEMS_INSTALL_FOR_INSTALL (Table 7-14) with `options` and privileges `priv_lv` of the module of objects (`second` false)
 * or of fwserver, the instance AID the module's (register() names it so).
 */
static unsigned install(uint8_t options, const char *priv_lv, bool second)
{
    char hex[200];
    const char *elf = second ? "F05572644F535434" : SEMS_K41_ELF;
    const char *module = second ? MODULE2 : SEMS_K41_MODULE;

    /* The install parameters 'C9' empty and 'EF' with 'C8', the memory quota (GPCS v2.4 Table 11-49). */
    snprintf(hex, sizeof(hex), "53%02X00%02X" "08%.16s" "09%.18s" "09%.18s" "%.8s" "08C900EF04C8020100" "00",
             (unsigned)(2u + 9u + 10u + 10u + strlen(priv_lv) / 2u + 9u + 1u), options, elf, module, module, priv_lv);
    return ex_raw(hex);
}

static void test_sems_ccm_install(void)
{
    urdos_sems_owner o;
    uint8_t app[16];
    uint8_t app_len;

    ccm_card();
    open_session();
    app_len = (uint8_t)hex_bytes(SEMS_K41_APP, app, sizeof(app));
    /* Table 7-14: an LV that runs past the end, a token, a missing token octet, privileges of two octets, an AID of four. */
    CHECK_EQ_U(ex("53000C08"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("53000C" "08" SEMS_K41_ELF "09" SEMS_K41_MODULE "09" SEMS_K41_APP "0100" "02C900" "0101"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("53000C" "08" SEMS_K41_ELF "09" SEMS_K41_MODULE "09" SEMS_K41_APP "0100" "02C900"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("53000C" "08" SEMS_K41_ELF "09" SEMS_K41_MODULE "09" SEMS_K41_APP "020000" "02C900" "00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("53000C" "08" SEMS_K41_ELF "09" SEMS_K41_MODULE "04A0000001" "0100" "02C900" "00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("53000C" "08" SEMS_K41_ELF "04A0000001" "09" SEMS_K41_APP "0100" "02C900" "00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("53000C" "04A0000001" "09" SEMS_K41_MODULE "09" SEMS_K41_APP "0100" "02C900" "00"), URDOS_SW_INCORRECT_DATA);
    /* The token's length not 0 ("No Token"); the parameters' length '81' 02, not the shortest form (BER). */
    CHECK_EQ_U(ex("53000C" "08" SEMS_K41_ELF "09" SEMS_K41_MODULE "09" SEMS_K41_APP "0100" "02C900" "01"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("53000C" "08" SEMS_K41_ELF "09" SEMS_K41_MODULE "09" SEMS_K41_APP "0100" "8102C900" "00"), URDOS_SW_INCORRECT_DATA);
    /* A command that failed is no "successful" one for clause 7.8.2. */
    CHECK_EQ_U(card.sems.last, URDOS_SEMS_CMD_COUNT);
    /* Table 7-15: '08' alone is no Install Option of this command. */
    CHECK_EQ_U(install(0x08u, "0100", false), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    /* No Target: the Target's own refusal never reached, '6999'. */
    CHECK_EQ_U(install(0x0Cu, "0100", false), URDOS_SEMS_SW_NOT_SELECTED);
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    /* Privileges 'C6' does not give (Table 4-2 default '1E 87 30': not DAP Verification, '40'): '6985' (clause 7.9.2). */
    CHECK_EQ_U(install(0x0Cu, "0140", false), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(install(0x0Cu, "03000040", false), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* No Application may be created ('48' with 0 instances): '6985'. */
    rights_set("530A" "4808" "0000000100020000");
    CHECK_EQ_U(install(0x0Cu, "0100", false), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* One may: made, its owner record the session's holder and device; SEMS_PULL_KEY's AID is it. */
    rights_set("530A" "4808" "0000000000000001");
    CHECK_EQ_U(install(0x0Cu, "0100", false), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK(urdos_sems_owner_find(&card.platform->fs, app, app_len, &o));
    CHECK(o.what == (uint8_t)URDOS_SEMS_OWNED_APP && memcmp(o.holder, card.sems.holder, URDOS_SEMS_HOLDER_LEN) == 0 &&
          memcmp(o.device, card.sems.device, URDOS_SEMS_HASH_LEN) == 0);
    CHECK(card.sems.installed_len == app_len && memcmp(card.sems.installed, app, app_len) == 0);
    /* A second (fwserver's): the counter of clause 4.4 spent. */
    CHECK_EQ_U(install(0x0Cu, "0100", true), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* The Target's refusal (the AID taken) inside '44'; no owner record moves. */
    rights_set("530A" "4808" "0001000000000005");
    CHECK_EQ_U(install(0x0Cu, "0100", false), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(card.sems.last, URDOS_SEMS_CMD_COUNT);
    /* The same with the instance's owner record gone: the Target's refusal writes none. */
    work_begins();
    CHECK(urdos_sems_owner_drop(&card.platform->fs, app, app_len));
    work_ends();
    CHECK_EQ_U(install(0x0Cu, "0100", false), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK(!urdos_sems_owner_find(&card.platform->fs, app, app_len, &o));
    /*
     * An AMSD ('C5' giving Security Domain and Authorized Management): counted as an AMSD, the ISD-A's refusal in
     * '44' (an application's module makes no domain: a domain's AMSD is test_k52_refusals', register page UD-23).
     */
    rights_set("530F" "4808" "0001000000000000" "C503" "804000");
    CHECK_EQ_U(install(0x0Cu, "03804000", false), URDOS_SW_OK);
    CHECK(tsw != URDOS_SW_OK && tsw != 0u);
    /* With the one AMSD of '48' made already by the holder: the AMSD counter spent, '6985' before the Target (clause 4.4). */
    {
        urdos_sems_owner w;

        memset(&w, 0, sizeof(w));
        w.aid_len = (uint8_t)hex_bytes("A000000151999904", w.aid, sizeof(w.aid));
        w.what = (uint8_t)URDOS_SEMS_OWNED_AMSD;
        memcpy(w.holder, card.sems.holder, URDOS_SEMS_HOLDER_LEN);
        work_begins();
        CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &w), URDOS_SW_OK);
        work_ends();
        CHECK_EQ_U(install(0x0Cu, "03804000", false), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        CHECK_EQ_U(tsw, 0u);
        work_begins();
        CHECK(urdos_sems_owner_drop(&card.platform->fs, w.aid, w.aid_len));
        work_ends();
    }
    /* No object left on the platform for an owner record: '6985' before the Target. */
    {
        urdos_sems_owner w;
        unsigned k;

        memset(&w, 0, sizeof(w));
        w.aid_len = 9u;
        memcpy(w.aid, "\xA0\x00\x00\x01\x51\x99\x99\x00\x00", 9u);
        w.what = (uint8_t)URDOS_SEMS_OWNED_APP;
        work_begins();
        for (k = 0u; k < 64u; k++) {
            w.aid[8] = (uint8_t)k;
            if (urdos_sems_owner_put(&card.platform->fs, &w) != URDOS_SW_OK) {
                break;
            }
        }
        work_ends();
        CHECK(k < 64u);
        rights_set("530A" "4808" "0000000000000009");
        CHECK_EQ_U(install(0x0Cu, "0100", true), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        CHECK_EQ_U(tsw, 0u);
        work_begins();
        for (k = 0u; k < 64u; k++) {
            w.aid[8] = (uint8_t)k;
            (void)urdos_sems_owner_drop(&card.platform->fs, w.aid, w.aid_len);
        }
        work_ends();
    }
    /* '04' [for install] alone, of fwserver (loaded now). */
    CHECK_EQ_U(gp_load(FX_SERVER), 0x9000u);
    CHECK_EQ_U(install(0x04u, "0100", true), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK_EQ_U(card.sems.last, URDOS_SEMS_CMD_INSTALL_FOR_INSTALL);
    printf("sems ccm: SEMS_INSTALL_FOR_INSTALL's refusals ('6A80' x7, '6A88', '6999', '6985' x4), the instance and its owner, the Target's word in '44'\n");
}

/* The owner record of an ELF loaded by a script (as SEMS_LOAD writes it), with a License byte and a holder. */
static void elf_owned(const char *aid_hex, uint8_t license, bool mine)
{
    urdos_sems_owner o;

    memset(&o, 0, sizeof(o));
    o.aid_len = (uint8_t)hex_bytes(aid_hex, o.aid, sizeof(o.aid));
    o.what = (uint8_t)URDOS_SEMS_OWNED_ELF;
    memcpy(o.holder, card.sems.holder, URDOS_SEMS_HOLDER_LEN);
    if (!mine) {
        o.holder[0] ^= 0x01u;
    }
    o.license = license;
    o.version[0] = 1u;
    work_begins();
    CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &o), URDOS_SW_OK);
    work_ends();
}

static void test_sems_ccm_licence(void)
{
    ccm_card();
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    /* An ELF another holder loaded with a License byte of 1: no '4B' for it, '6985' (clause 7.9.2). */
    elf_owned(SEMS_K41_ELF, 1u, false);
    rights_set("530A" "4808" "0000000000000009");
    CHECK_EQ_U(install(0x0Cu, "0100", false), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* '4B' for one instance: the first made, the second refused; with an AMSD right the count does not hold. */
    rights_set("5316" "4808" "0000000000000009" "4B0A01" SEMS_K41_ELF "00");
    rights_set("5315" "4808" "0000000000000009" "4B0901" SEMS_K41_ELF);
    CHECK_EQ_U(install(0x0Cu, "0100", false), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK_EQ_U(install(0x0Cu, "0100", false), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* The SEMS Application lets each of these through; the Target answers for the AID it already holds ('6985' in '44'). */
    rights_set("5315" "4808" "0001000000000009" "4B0901" SEMS_K41_ELF);
    CHECK_EQ_U(install(0x0Cu, "0100", false), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* The ELF the holder loaded itself, or loaded with a License byte of 0: no licence asked. */
    elf_owned(SEMS_K41_ELF, 1u, true);
    rights_set("530A" "4808" "0000000000000009");
    CHECK_EQ_U(install(0x0Cu, "0100", false), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_CONDITIONS_NOT_SATISFIED);
    elf_owned(SEMS_K41_ELF, 0u, false);
    CHECK_EQ_U(install(0x0Cu, "0100", false), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_CONDITIONS_NOT_SATISFIED);
    printf("sems ccm: the licence of clause 7.9.2 ('4B' absent, spent, an AMSD right), an ELF of the holder's or without licence\n");
}

/* SEMS_INSTALL_FOR_LOAD of fwlib (Table 7-10) with the License byte, the version's length octet and the version given. */
static unsigned for_load_sd(uint8_t license, uint8_t version_len, uint8_t major, uint8_t minor, const char *sd_hex)
{
    uint8_t aid[16];
    uint8_t sd[16];
    uint8_t n = package_aid(FX_LIB, aid);
    uint8_t sd_len = sd_hex != NULL ? (uint8_t)hex_bytes(sd_hex, sd, sizeof(sd)) : 0u;
    uint8_t c[80];
    size_t at = 0u;

    c[at++] = 0x51u;
    c[at++] = (uint8_t)(5u + 1u + n + 4u + sd_len);
    c[at++] = 0x00u;
    c[at++] = license;
    c[at++] = version_len;
    c[at++] = major;
    c[at++] = minor;
    c[at++] = n;
    memcpy(&c[at], aid, n);
    at += n;
    c[at++] = sd_len;
    memcpy(&c[at], sd, sd_len);
    at += sd_len;
    memcpy(&c[at], "\x00\x00\x00", 3u);
    at += 3u;
    return ex_bytes(c, at);
}

static unsigned for_load_v(uint8_t license, uint8_t version_len, uint8_t major, uint8_t minor)
{
    return for_load_sd(license, version_len, major, minor, NULL);
}

static unsigned for_load(uint8_t license, uint8_t major, uint8_t minor)
{
    return for_load_v(license, 0x02u, major, minor);
}

/* The SEMS_LOADs of fwlib's Load File in blocks of 200 (Table 7-12); the first status word that is not '9000'. */
static unsigned sems_load(size_t stop_after)
{
    size_t total = load_file_of(FX_LIB);
    size_t at = 0u;
    uint8_t number = 0u;
    unsigned sw = 0x9000u;
    size_t blocks = 0u;

    while (sw == 0x9000u && at < total && blocks < stop_after) {
        size_t n = total - at < 200u ? total - at : 200u;
        uint8_t c[2u + 4u + 200u + 2u];

        c[0] = 0x52u;
        c[1] = 0x81u;
        c[2] = (uint8_t)(4u + n);
        c[3] = 0x00u;
        c[4] = at + n == total ? 0x80u : 0x00u;
        c[5] = number++;
        c[6] = (uint8_t)n;
        memcpy(&c[7], &load_file[at], n);
        if (4u + n < 0x80u) {
            c[1] = (uint8_t)(4u + n);
            memmove(&c[2], &c[3], 4u + n);
            sw = ex_bytes(c, 2u + 4u + n);
        } else {
            sw = ex_bytes(c, 3u + 4u + n);
        }
        if (sw == 0x9000u && tsw != 0u && tsw != URDOS_SW_OK) {
            sw = tsw;
        }
        at += n;
        blocks++;
    }
    return sw;
}

static void test_sems_ccm_load(void)
{
    urdos_load_file_record e;
    urdos_sems_owner o;
    uint8_t aid[16];
    uint8_t n;

    ccm_card();
    open_session();
    n = package_aid(FX_LIB, aid);
    /* The GlobalPlatform-loaded fwlib deleted first. */
    {
        uint8_t d[20];

        d[0] = 0x4Fu;
        d[1] = n;
        memcpy(&d[2], aid, n);
        CHECK_EQ_U(gp(urdos_sd_delete, 0xE4u, 0x00u, 0x00u, d, 2u + n), 0x9000u);
        CHECK(!urdos_sems_load_file_find(&card, aid, n, &e));
    }
    /* SEMS_LOAD before SEMS_INSTALL_FOR_LOAD: '6985' (clause 7.8.2). */
    CHECK_EQ_U(sems_load(1u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* Table 7-10: the version's length, a missing field; the License byte '02'. */
    CHECK_EQ_U(ex("51000001010100" "0500"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("510000020100"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(for_load(0x02u, 1u, 0u), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    /* The version's length octet not 2, the rest whole: '6A80'. */
    CHECK_EQ_U(for_load_v(0x01u, 0x01u, 1u, 0u), URDOS_SW_INCORRECT_DATA);
    /* No ELF may be loaded ('48' with 0 ELFs): '6985'. */
    rights_set("530A" "4808" "0000000000000000");
    CHECK_EQ_U(for_load(0x01u, 1u, 0u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    rights_set("530A" "4808" "0000000000010000");
    /* No Target: '6999'. */
    CHECK_EQ_U(for_load(0x01u, 1u, 0u), URDOS_SEMS_SW_NOT_SELECTED);
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    /* Loaded: INSTALL [for load] and the LOADs through the ISD-A, the ELF's owner record with its License byte and version. */
    CHECK_EQ_U(for_load(0x01u, 1u, 0u), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    /* A SEMS_LOAD whose Lc is not its data: '6A80', the load given up. */
    CHECK_EQ_U(ex("5200000003" "0102"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(sems_load(1u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(for_load(0x01u, 1u, 0u), URDOS_SW_OK);
    /*
     * Another SEMS command between (SEMS_DELETE of an absent object, '9000' without the Target): the next SEMS_LOAD refused
     * by the SEMS Application itself (clause 7.8.2), never forwarded.
     */
    CHECK_EQ_U(del("A000000151999901"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, 0u);
    CHECK_EQ_U(sems_load(1u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(tsw, 0u);
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(sems_load(1u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(tsw, 0u);
    /* The Target refuses INSTALL [for load] (an associated domain it does not hold): no SEMS_LOAD follows it. */
    CHECK_EQ_U(for_load(0x01u, 1u, 0u), URDOS_SW_OK);
    CHECK_EQ_U(card.sems.load, URDOS_SEMS_LOAD_RUNNING);
    CHECK_EQ_U(for_load_sd(0x01u, 0x02u, 1u, 0u, "A000000151999903"), URDOS_SW_OK);
    CHECK(tsw != URDOS_SW_OK && tsw != 0u);
    CHECK_EQ_U(card.sems.load, URDOS_SEMS_LOAD_NONE);
    CHECK_EQ_U(sems_load(1u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(tsw, 0u);
    /* The Target refuses a LOAD (its block number out of sequence): the load given up, the next SEMS_LOAD refused. */
    card.load.active = false;
    CHECK_EQ_U(for_load(0x01u, 1u, 0u), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK_EQ_U(ex("52" "000005" "02" "C400"), URDOS_SW_OK);
    CHECK(tsw != URDOS_SW_OK && tsw != 0u);
    CHECK_EQ_U(card.sems.load, URDOS_SEMS_LOAD_NONE);
    CHECK_EQ_U(sems_load(1u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(tsw, 0u);
    card.load.active = false;
    CHECK_EQ_U(for_load(0x01u, 1u, 0u), URDOS_SW_OK);
    CHECK_EQ_U(sems_load(100u), 0x9000u);
    CHECK(urdos_sems_load_file_find(&card, aid, n, &e));
    CHECK(urdos_sems_owner_find(&card.platform->fs, aid, n, &o));
    CHECK(o.what == (uint8_t)URDOS_SEMS_OWNED_ELF && o.license == 1u && o.version[0] == 1u && o.version[1] == 0u);
    CHECK_EQ_U(urdos_sems_owner_count(&card.platform->fs, card.sems.holder, (uint8_t)URDOS_SEMS_OWNED_ELF), 1u);
    /* The same version again: silently ignored, its SEMS_LOADs '9000' without the Target (clause 7.7.2). */
    CHECK_EQ_U(for_load(0x01u, 1u, 0u), URDOS_SW_OK);
    CHECK_EQ_U(tsw, 0u);
    CHECK_EQ_U(card.sems.load, URDOS_SEMS_LOAD_IGNORED);
    CHECK_EQ_U(sems_load(100u), 0x9000u);
    CHECK_EQ_U(tsw, 0u);
    CHECK_EQ_U(card.sems.load, URDOS_SEMS_LOAD_NONE);
    CHECK_EQ_U(for_load(0x01u, 0u, 9u), URDOS_SW_OK);
    CHECK_EQ_U(card.sems.load, URDOS_SEMS_LOAD_IGNORED);
    /* A higher version: the update of Amd H not driven from a script (UD-10), '6985'; another holder without '4D': '6985'. */
    CHECK_EQ_U(for_load(0x01u, 1u, 1u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(for_load(0x01u, 2u, 0u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* objects, loaded by GlobalPlatform: "not been loaded via the SEMS mechanism" (Table 7-11), with an owner record of an Application too. */
    CHECK_EQ_U(ex("51" "000102010008" SEMS_K41_ELF "00000000"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    {
        urdos_sems_owner w;

        memset(&w, 0, sizeof(w));
        w.aid_len = (uint8_t)hex_bytes(SEMS_K41_ELF, w.aid, sizeof(w.aid));
        w.what = (uint8_t)URDOS_SEMS_OWNED_APP;
        work_begins();
        CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &w), URDOS_SW_OK);
        work_ends();
        CHECK_EQ_U(ex("51" "000102010008" SEMS_K41_ELF "00000000"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    }
    /* fwlib of another holder, a higher version, '4D' giving the update (b3): still '6985', the update itself not built. */
    {
        urdos_sems_owner w;

        CHECK(urdos_sems_owner_find(&card.platform->fs, aid, n, &w));
        w.holder[0] ^= 0x01u;
        work_begins();
        CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &w), URDOS_SW_OK);
        work_ends();
        CHECK_EQ_U(for_load(0x01u, 1u, 1u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    }
    printf("sems ccm: SEMS_INSTALL_FOR_LOAD and SEMS_LOAD ('6985' x7, '6A80' x3, '6A88', '6999'), the ELF and its owner, silently ignored\n");
}

/* SEMS_DELETE (Table 7-17) of an AID given as hex, P2 '00'. */
static unsigned del(const char *aid_hex)
{
    char hex[80];
    size_t n = strlen(aid_hex) / 2u;

    snprintf(hex, sizeof(hex), "54%02X000000%02X4F%02X%.40s", (unsigned)(4u + 2u + n), (unsigned)(2u + n), (unsigned)n, aid_hex);
    return ex_raw(hex);
}

static void test_sems_ccm_delete(void)
{
    urdos_sems_owner o;
    uint8_t app[16];
    uint8_t app_len;

    ccm_card();
    open_session();
    app_len = (uint8_t)hex_bytes(SEMS_K41_APP, app, sizeof(app));
    /* Table 7-17: the Lc, the '4F', an AID of four; P1, P2. */
    CHECK_EQ_U(ex("5400000001"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("540000000B4E09" SEMS_K41_MODULE), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("54000000064F04A0000001"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("540000000C4F09" SEMS_K41_APP), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("54" "000001" "0B" "4F09" SEMS_K41_APP), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(ex("54" "000100" "0B" "4F09" SEMS_K41_APP), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    /* Absent: '9000' (clause 7.10.1), no Target needed. */
    CHECK_EQ_U(del("A0000001510102"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, 0u);
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(install(0x0Cu, "0100", false), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    /* An ELF GlobalPlatform loaded: '6985'; one of the holder's with an instance: '6985'; one of another holder's: '6985'. */
    CHECK_EQ_U(del(SEMS_K41_ELF), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    elf_owned(SEMS_K41_ELF, 0u, true);
    CHECK_EQ_U(del(SEMS_K41_ELF), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* An instance of another SP Device Application: '6985'; without STORE DATA '4F' in the session: '6985'. */
    card.sems.device[0] ^= 0x01u;
    CHECK_EQ_U(del(SEMS_K41_APP), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    card.sems.device[0] ^= 0x01u;
    card.sems.device_given = false;
    CHECK_EQ_U(del(SEMS_K41_APP), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    card.sems.device_given = true;
    /* A domain no script created (the ISD-A): '6985' (clause 4.11). */
    CHECK_EQ_U(del(SEMS_K41_ISD_A), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /*
     * Of another holder without '4D': '6985'; with '4D' b2 for it: "the deletion is allowed by tag '4D'" (clause 7.10.2),
     * forwarded at the Target's own level (clause 4.7.1.2), the instance and its record gone.
     */
    card.sems.holder[0] ^= 0x01u;
    CHECK_EQ_U(del(SEMS_K41_APP), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK(urdos_sems_owner_find(&card.platform->fs, app, app_len, &o));
    rights_set("5316" "4808" "0000000000000009" "4D0A02" SEMS_K41_APP);
    CHECK_EQ_U(del(SEMS_K41_APP), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK(!urdos_sems_owner_find(&card.platform->fs, app, app_len, &o));
    CHECK(!applet_there());
    card.sems.holder[0] ^= 0x01u;
    /* Without instances, its record an Application's (no ELF a script loaded): '6985'. */
    {
        urdos_sems_owner w;

        memset(&w, 0, sizeof(w));
        w.aid_len = (uint8_t)hex_bytes(SEMS_K41_ELF, w.aid, sizeof(w.aid));
        w.what = (uint8_t)URDOS_SEMS_OWNED_APP;
        memcpy(w.holder, card.sems.holder, URDOS_SEMS_HOLDER_LEN);
        work_begins();
        CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &w), URDOS_SW_OK);
        work_ends();
        CHECK_EQ_U(del(SEMS_K41_ELF), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    }
    /* Without instances, its record another holder's: '6985'. */
    elf_owned(SEMS_K41_ELF, 0u, false);
    CHECK_EQ_U(del(SEMS_K41_ELF), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* The ELF of the holder's without instances: deleted, its record with it. */
    elf_owned(SEMS_K41_ELF, 0u, true);
    CHECK_EQ_U(del(SEMS_K41_ELF), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    {
        uint8_t elf[16];
        uint8_t elf_len = (uint8_t)hex_bytes(SEMS_K41_ELF, elf, sizeof(elf));
        urdos_load_file_record e;

        CHECK(!urdos_sems_load_file_find(&card, elf, elf_len, &e));
        CHECK(!urdos_sems_owner_find(&card.platform->fs, elf, elf_len, &o));
    }
    printf("sems ccm: SEMS_DELETE's refusals ('6A80' x4, '6A88' x2, '6985' x6), absent '9000', the instance by '4D' and the ELF deleted\n");
}

/* A domain of the platform as a script would have made it, its owner record the session's. */
static bool perso_kept(const char *aid_hex);

static void sd_by_script(uint8_t associated_to_it)
{
    urdos_sems_owner o;
    urdos_sd sd;

    memset(&sd, 0, sizeof(sd));
    sd.aid_len = (uint8_t)hex_bytes(SEMS_K41_SSD, sd.aid, sizeof(sd.aid));
    sd.privileges[0] = 0x80u;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    sd.associated = URDOS_ISD_A_INDEX;
    memset(&o, 0, sizeof(o));
    o.aid_len = sd.aid_len;
    memcpy(o.aid, sd.aid, sd.aid_len);
    o.what = (uint8_t)URDOS_SEMS_OWNED_SD;
    memcpy(o.holder, card.sems.holder, URDOS_SEMS_HOLDER_LEN);
    memcpy(o.device, card.sems.device, URDOS_SEMS_HASH_LEN);
    work_begins();
    CHECK_EQ_U(urdos_sd_create(&card.platform->fs, SD_BY_SCRIPT, &sd), URDOS_FS_OK);
    CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &o), URDOS_SW_OK);
    /* 0xFF: the script's domain associated with itself (no other domain to perform its deletion). */
    if (associated_to_it == 0xFFu) {
        work_ends();
        work_begins();
        CHECK_EQ_U(urdos_fs_object_delete(&card.platform->fs, urdos_fs_object_find_variant(&card.platform->fs, URDOS_OBJECT_SD,
                                                                                           urdos_fs_mf(&card.platform->fs), SD_BY_SCRIPT)),
                   URDOS_FS_OK);
        sd.associated = SD_BY_SCRIPT;
        CHECK_EQ_U(urdos_sd_create(&card.platform->fs, SD_BY_SCRIPT, &sd), URDOS_FS_OK);
    } else if (associated_to_it != 0u) {
        sd.aid[sd.aid_len - 1u] = 0x77u;
        sd.associated = SD_BY_SCRIPT;
        CHECK_EQ_U(urdos_sd_create(&card.platform->fs, associated_to_it, &sd), URDOS_FS_OK);
    }
    work_ends();
}

static void test_sems_ccm_delete_domain(void)
{
    ccm_card_with(false);
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    /* "If the SD has no associated entities": a domain associated with it, '6985' (clause 7.10.2). */
    sd_by_script(1u);
    CHECK_EQ_U(del(SEMS_K41_SSD), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /*
     * A domain associated with itself named by an interrupted PERSO block: its own DELETE of itself refuses, so the next
     * frame leaves it and its name for the frame after (clause 7.5.1 as urdos_sems_perso_recover reads it).
     */
    ccm_card_with(false);
    open_session();
    sd_by_script(0xFFu);
    {
        uint8_t ssd[16];
        uint8_t index = 0u;
        size_t n = hex_bytes(SEMS_K41_SSD, ssd, sizeof(ssd));

        work_begins();
        CHECK(urdos_sems_perso_put(&card.platform->fs, ssd, (uint8_t)n));
        work_ends();
        open_session();
        CHECK(perso_kept(SEMS_K41_SSD));
        CHECK(urdos_sd_by_aid(&card.platform->fs, ssd, (uint8_t)n, &index) && index == SD_BY_SCRIPT);
        /* A SEMS_BEGIN_PERSO while the AID still names it: the AID is not empty, so it is kept (clause 4.10.1). */
        CHECK_EQ_U(begin("A000000151999902"), URDOS_SW_OK);
        CHECK(perso_kept(SEMS_K41_SSD));
    }
    /* Nothing associated with it: forwarded to the Target. */
    ccm_card_with(false);
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    sd_by_script(0u);
    CHECK_EQ_U(del(SEMS_K41_SSD), URDOS_SW_OK);
    CHECK(tsw != 0u);
    printf("sems ccm: SEMS_DELETE of a script's SSD: an associated domain refused '6985', none forwarded\n");
}

/* SEMS_BEGIN_PERSO (Table 7-7) of an AID given as hex. */
static unsigned begin(const char *aid_hex)
{
    char hex[80];
    size_t n = strlen(aid_hex) / 2u;

    snprintf(hex, sizeof(hex), "4E%02X00%02X%.40s", (unsigned)(2u + n), (unsigned)n, aid_hex);
    return ex_raw(hex);
}

static bool perso_kept(const char *aid_hex)
{
    uint8_t want[16];
    uint8_t kept[16];
    uint8_t kept_len = 0xEEu;
    size_t n = aid_hex != NULL ? hex_bytes(aid_hex, want, sizeof(want)) : 0u;

    return urdos_sems_perso_aid(&card.platform->fs, kept, &kept_len) && kept_len == n && memcmp(kept, want, n) == 0;
}

static void test_sems_ccm_perso(void)
{
    ccm_card();
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    /* Table 7-7: lengths; SEMS_END_PERSO with data, without its SEMS_BEGIN_PERSO ("Nested", Table 7-9). */
    CHECK_EQ_U(ex("4E" "00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("4E0004A0000001"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("4E" "0009" SEMS_K41_APP "00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("4F00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("4F"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* Absent: the AID kept, the commands executed; nested SEMS_BEGIN_PERSO '6985' (clause 4.10.1, Table 7-8). */
    CHECK(perso_kept(NULL));
    CHECK_EQ_U(begin(SEMS_K41_APP), URDOS_SW_OK);
    CHECK(perso_kept(SEMS_K41_APP));
    CHECK_EQ_U(begin(SEMS_K41_APP), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(install(0x0Cu, "0100", false), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK(applet_there());
    CHECK_EQ_U(ex("4F"), URDOS_SW_OK);
    CHECK(perso_kept(NULL));
    /* Present: "parsed but not executed", '9000' each, nothing kept (clause 7.5.1). */
    CHECK_EQ_U(begin(SEMS_K41_APP), URDOS_SW_OK);
    CHECK(card.sems.perso_skip);
    CHECK(perso_kept(NULL));
    CHECK_EQ_U(del(SEMS_K41_APP), URDOS_SW_OK);
    CHECK_EQ_U(tsw, 0u);
    CHECK(applet_there());
    CHECK_EQ_U(begin(SEMS_K41_APP), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("4F"), URDOS_SW_OK);
    CHECK(!card.sems.perso && !card.sems.perso_skip);
    /* An interrupted block: the AID stays; a second block of another AID does not replace it (clause 4.10.1). */
    CHECK_EQ_U(gp_load(FX_SERVER), 0x9000u);
    CHECK_EQ_U(begin(MODULE2), URDOS_SW_OK);
    CHECK(perso_kept(MODULE2));
    CHECK_EQ_U(install(0x0Cu, "0100", true), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK_EQ_U(script(0x80u, "00"), 0x6982u);
    CHECK(!card.sems.perso);
    CHECK(perso_kept(MODULE2));
    /* The next Authentication Frame deletes the Application and clears the AID; its owner record goes with it. */
    {
        uint8_t aid[16];
        urdos_applet_record a;
        urdos_sems_owner o;
        uint8_t n = (uint8_t)hex_bytes(MODULE2, aid, sizeof(aid));

        CHECK(urdos_sems_applet_find(&card, aid, n, &a));
        open_session();
        CHECK(!urdos_sems_applet_find(&card, aid, n, &a));
        CHECK(!urdos_sems_owner_find(&card.platform->fs, aid, n, &o));
        CHECK(perso_kept(NULL));
    }
    /* An AID named of an Application that is not there: cleared at the next frame. A record written twice keeps the second. */
    work_begins();
    CHECK(urdos_sems_perso_put(&card.platform->fs, (const uint8_t *)"\xA0\x00\x00\x01\x51\x98\x01", 7u));
    CHECK(urdos_sems_perso_put(&card.platform->fs, (const uint8_t *)"\xA0\x00\x00\x01\x51\x99", 6u));
    work_ends();
    CHECK(perso_kept("A00000015199"));
    /* A record whose length octet is over 16 is not read (the AID is 16 octets at most). */
    {
        uint8_t bad = 17u;
        uint8_t kept[16];
        uint8_t kept_len = 0u;

        work_begins();
        CHECK(urdos_fs_object_write(&card.platform->fs, urdos_fs_object_find_variant(&card.platform->fs, URDOS_OBJECT_SEMS_PERSO,
                                                                                     urdos_fs_mf(&card.platform->fs), 0u),
                                    0u, &bad, 1u));
        CHECK(!urdos_sems_perso_aid(&card.platform->fs, kept, &kept_len));
        CHECK(urdos_sems_perso_put(&card.platform->fs, (const uint8_t *)"\xA0\x00\x00\x01\x51\x99", 6u));
        work_ends();
        CHECK(perso_kept("A00000015199"));
    }
    open_session();
    CHECK(perso_kept(NULL));
    printf("sems ccm: the PERSO block ('6A80' x4, '6985' x3), skipped when present, the interrupted Application deleted at the next frame\n");
}

/* A whole command of the script under a power cut at every flash operation; `check` the state after each. */
static void cut_through(unsigned upto, const char *what, bool (*made)(void), bool (*gone)(void))
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long cut;
    unsigned long total = 0u;
    unsigned before = 0u;
    unsigned after = 0u;
    unsigned i;

    ccm_card();
    memcpy(image, card_flash.bytes, card_flash.api.size);
    for (cut = 1u; cut < 2000u; cut++) {
        uint8_t apdu[5u + 255u];
        size_t n;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        open_session();
        for (i = 0u; i + 1u < upto; i++) {
            (void)script(0x00u, K41_SECURED[i]);
        }
        n = hex_bytes(K41_SECURED[upto - 1u], &apdu[5], 255u);
        apdu[0] = 0x80u;
        apdu[1] = 0xA0u;
        apdu[2] = 0x00u;
        apdu[3] = 0x00u;
        apdu[4] = (uint8_t)n;
        card_flash.ops = 0u;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        out_len = urdos_card_apdu(&card, apdu, 5u + n, out, sizeof(out));
        total = card_flash.ops;
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        /* Whole or not at all: the entity and its owner record together (the card's transaction, core/src/card.c). */
        if (made()) {
            after++;
        } else {
            CHECK(gone());
            before++;
        }
        if (cut > total) {
            break;
        }
    }
    CHECK(before > 0u);
    CHECK(after > 0u);
    printf("sems ccm: %s cut at each of %lu flash operations: before %u times, after %u times\n", what, total, before, after);
}

static bool made_install(void)
{
    return applet_there() && owner_there();
}

static bool gone_install(void)
{
    return !applet_there() && !owner_there();
}

static bool made_delete(void)
{
    return gone_install();
}

static bool gone_delete(void)
{
    return made_install();
}

static bool made_begin(void)
{
    return perso_kept(MODULE2);
}

static bool gone_begin(void)
{
    return perso_kept(NULL);
}

/*
 * A SEMS command sent as the card's PROCESS SCRIPT COMMAND holds it (one transaction, tests' work_begins), under a power
 * cut at every flash operation: `base` once before the image is kept, `prepare` uncut after each power-up and the
 * session's frame, `act` cut, then `made` or `gone` after the next power-up.
 */
static void cut_direct(const char *what, void (*base)(void), void (*prepare)(void), void (*act)(void), bool (*made)(void),
                       bool (*gone)(void))
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long cut;
    unsigned long total = 0u;
    unsigned before = 0u;
    unsigned after = 0u;

    ccm_card();
    if (base != NULL) {
        base();
    }
    memcpy(image, card_flash.bytes, card_flash.api.size);
    for (cut = 1u; cut < 4000u; cut++) {
        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        open_session();
        if (prepare != NULL) {
            prepare();
        }
        card_flash.ops = 0u;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        cutting = true;
        act();
        cutting = false;
        total = card_flash.ops;
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        if (made()) {
            after++;
        } else {
            CHECK(gone());
            before++;
        }
        if (cut > total) {
            break;
        }
    }
    CHECK(before > 0u);
    CHECK(after > 0u);
    printf("sems ccm: %s cut at each of %lu flash operations: before %u times, after %u times\n", what, total, before, after);
}

static bool module2_there(void)
{
    urdos_applet_record a;
    uint8_t aid[16];
    uint8_t n = (uint8_t)hex_bytes(MODULE2, aid, sizeof(aid));

    return urdos_sems_applet_find(&card, aid, n, &a);
}

static bool fwlib_there(bool loaded)
{
    urdos_load_file_record e;
    urdos_sems_owner o;
    uint8_t aid[16];
    uint8_t n = package_aid(FX_LIB, aid);

    return urdos_sems_load_file_find(&card, aid, n, &e) == loaded && urdos_sems_owner_find(&card.platform->fs, aid, n, &o) == loaded;
}

static bool objects_there(bool loaded)
{
    urdos_load_file_record e;
    urdos_sems_owner o;
    uint8_t aid[16];
    uint8_t n = (uint8_t)hex_bytes(SEMS_K41_ELF, aid, sizeof(aid));

    return urdos_sems_load_file_find(&card, aid, n, &e) == loaded && urdos_sems_owner_find(&card.platform->fs, aid, n, &o) == loaded;
}

static void act_begin(void)
{
    (void)begin(MODULE2);
}

static void prep_end(void)
{
    CHECK_EQ_U(begin(MODULE2), URDOS_SW_OK);
}

static void act_end(void)
{
    (void)ex("4F");
}

static bool made_end(void)
{
    return perso_kept(NULL);
}

static bool gone_end(void)
{
    return perso_kept(MODULE2);
}

/* fwlib, loaded by GlobalPlatform in ccm_card, deleted so that a script loads it. */
static void base_load(void)
{
    uint8_t d[20];
    uint8_t n = package_aid(FX_LIB, &d[2]);

    d[0] = 0x4Fu;
    d[1] = n;
    CHECK_EQ_U(gp(urdos_sd_delete, 0xE4u, 0x00u, 0x00u, d, 2u + n), 0x9000u);
}

static void prep_load(void)
{
    rights_set("530A" "4808" "0000000000010000");
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(for_load(0x01u, 1u, 0u), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
}

static void act_load(void)
{
    (void)sems_load(100u);
}

static bool made_load(void)
{
    return fwlib_there(true);
}

static bool gone_load(void)
{
    return fwlib_there(false);
}

static void prep_delete_elf(void)
{
    elf_owned(SEMS_K41_ELF, 0u, true);
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
}

static void act_delete_elf(void)
{
    (void)del(SEMS_K41_ELF);
}

static bool made_delete_elf(void)
{
    return objects_there(false);
}

static bool gone_delete_elf(void)
{
    return objects_there(true);
}

static void base_recover(void)
{
    CHECK_EQ_U(gp_load(FX_SERVER), 0x9000u);
}

/* An interrupted PERSO block (the instance made, the AID kept), the card powered up again to the frame's certificate. */
static void prep_recover(void)
{
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(begin(MODULE2), URDOS_SW_OK);
    CHECK_EQ_U(install(0x0Cu, "0100", true), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK(power_cycle());
    place_give();
    CHECK_EQ_U(apdu_get("00A404000D" INSTANCE_HEX), 0x9000u);
    CHECK_EQ_U(run_hex("80E20000064F04" "01020304"), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
}

static void act_recover(void)
{
    (void)script(0x00u, SEMS_K41_FRAME);
}

static bool made_recover(void)
{
    return !module2_there() && perso_kept(NULL);
}

static bool gone_recover(void)
{
    return module2_there() && perso_kept(MODULE2);
}

static void test_sems_ccm_power_cuts(void)
{
    /* SEMS_INSTALL_FOR_INSTALL (the third command): the instance and its owner record. */
    cut_through(3u, "SEMS_INSTALL_FOR_INSTALL", made_install, gone_install);
    /* SEMS_DELETE (the tenth): both gone or both there. */
    cut_through(10u, "SEMS_DELETE", made_delete, gone_delete);
    /* SEMS_BEGIN_PERSO's record and SEMS_END_PERSO's clearing of it. */
    cut_direct("SEMS_BEGIN_PERSO", NULL, NULL, act_begin, made_begin, gone_begin);
    cut_direct("SEMS_END_PERSO", NULL, prep_end, act_end, made_end, gone_end);
    /* SEMS_LOAD's blocks, the last with the ELF's owner record (License byte and version). */
    cut_direct("SEMS_LOAD", base_load, prep_load, act_load, made_load, gone_load);
    /* SEMS_DELETE of an ELF of the holder's: the ELF and its record together. */
    cut_direct("SEMS_DELETE of an ELF", NULL, prep_delete_elf, act_delete_elf, made_delete_elf, gone_delete_elf);
    /* The Authentication Frame after an interrupted PERSO block: the instance deleted and the AID cleared together. */
    cut_direct("the frame's recovery of clause 4.10.1", base_recover, prep_recover, act_recover, made_recover, gone_recover);
}

/* The CASD as a Target, trusting the script by an owner record: GET DATA alone forwarded, any other CAPDU (STORE DATA) its '6985' in '44'. */
static void test_sems_ccm_casd(void)
{
    urdos_sems_owner o;
    urdos_sd casd;
    char hex[64];
    int n;
    uint8_t i;

    ccm_card_with(false);
    open_session();
    work_begins();
    CHECK_EQ_U(urdos_casd_make(&card.platform->fs, SD_BY_SCRIPT, URDOS_ISD_A_INDEX), URDOS_FS_OK);
    CHECK(urdos_sd_read(&card.platform->fs, SD_BY_SCRIPT, &casd));
    memset(&o, 0, sizeof(o));
    o.aid_len = casd.aid_len;
    memcpy(o.aid, casd.aid, casd.aid_len);
    o.what = (uint8_t)URDOS_SEMS_OWNED_SD;
    memcpy(o.holder, card.sems.holder, URDOS_SEMS_HOLDER_LEN);
    memcpy(o.device, card.sems.device, URDOS_SEMS_HASH_LEN);
    CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &o), URDOS_SW_OK);
    work_ends();
    n = snprintf(hex, sizeof(hex), "490000%02X", casd.aid_len);
    for (i = 0u; i < casd.aid_len && n > 0 && (size_t)n < sizeof(hex) - 3u; i++) {
        n += snprintf(&hex[n], sizeof(hex) - (size_t)n, "%02X", casd.aid[i]);
    }
    CHECK_EQ_U(ex(hex), URDOS_SW_OK);
    CHECK_EQ_U(ex("4A00" "80E28000020102"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("4A00" "80CA006600"), URDOS_SW_OK);
    CHECK(tsw != URDOS_SW_CONDITIONS_NOT_SATISFIED && tsw != 0u);
    printf("sems ccm: the CASD as a Target: GET DATA forwarded, STORE DATA its '6985' in '44'\n");
}

/*
 * A LOAD whose Load File the card can keep but whose static data finds no room in the owner's heap. GPCS v2.4
 * Table 11-60 (page 203): '6A84' "Not enough memory space"; CIC v2.1 clause 5.9.2: "the content of the card is
 * not altered in any way". The room the card can promise is taken down page by page by an area of the second
 * slot's, promised and not written. Over that boundary each LOAD of FX_OBJECTS is refused '6A84' at its first
 * block (the Load File itself does not fit) or at its last (its static data does not), or it loads, and never
 * '6581'. The one refused at its last block keeps nothing: with one page more the same LOAD is taken. Through
 * the card's frame, in an SCP03 session of the ISD-A at C-MAC, the card answers that LOAD '6A84'.
 */
static urdos_area room_area;
static uint16_t room_table[32];

/* The room the card can still promise brought down to `target` pages, from at most 24 above it. */
static bool room_down_to(uint16_t target)
{
    struct urdos_platform *p = test_card_platform();
    uint16_t room;
    bool ok;

    if (p == NULL) {
        return false;
    }
    room_area.open = false;
    work_begins();
    ok = urdos_platform_area_create(p, TEST_SLOT_SECOND, URDOS_AREA_HEAP, 24u) == URDOS_PLATFORM_OK &&
         urdos_platform_area_open(p, TEST_SLOT_SECOND, URDOS_AREA_HEAP, &room_area, room_table, 32u) == URDOS_PLATFORM_OK;
    room = urdos_platform_room_pages(p);
    ok = ok && room >= target && (unsigned)(room - target) <= 24u &&
         urdos_platform_area_extent(&room_area, (uint32_t)(room - target) * p->unit) == URDOS_PLATFORM_OK;
    work_ends();
    return ok && urdos_platform_room_pages(p) == target;
}

/* One page of that room given back. */
static bool room_up_one(void)
{
    struct urdos_platform *p = test_card_platform();
    uint16_t room = (p != NULL) ? urdos_platform_room_pages(p) : 0u;
    bool ok;

    if (p == NULL || !room_area.open || room_area.extent < p->unit) {
        return false;
    }
    work_begins();
    ok = urdos_platform_area_extent(&room_area, room_area.extent - p->unit) == URDOS_PLATFORM_OK;
    work_ends();
    return ok && urdos_platform_room_pages(p) == (uint16_t)(room + 1u);
}

/* One command of gp() in transactions the test does not hold to: whether they were kept. */
static unsigned gp_kept(urdos_sd_handler *handler, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, bool *kept)
{
    bool was = cutting;
    unsigned sw;
    bool both;

    cutting = true;
    CHECK(urdos_tx_begin(urdos_card_tx(&card)));
    both = card.platform != NULL && &card.platform->tx != urdos_card_tx(&card);
    CHECK(!both || urdos_tx_begin(&card.platform->tx));
    {
        urdos_sd_call call = isda_call();
        urdos_command c;
        urdos_response r;

        memset(&c, 0, sizeof(c));
        c.cla = 0x80u;
        c.ins = ins;
        c.p1 = p1;
        c.p2 = p2;
        c.has_p3 = true;
        c.p3 = (uint8_t)len;
        c.data = data;
        c.data_len = (uint16_t)len;
        r.buf = answer;
        r.len = 0u;
        sw = handler(&card, &call, &c, &r);
    }
    *kept = true;
    if (both && !urdos_tx_commit(&card.platform->tx)) {
        *kept = false;
    }
    if (!urdos_tx_commit(urdos_card_tx(&card))) {
        *kept = false;
    }
    cutting = was;
    return sw;
}

/* gp_load() through gp_kept(): the first status word that is not '9000', whether it was the last block's, and whether it was kept. */
static unsigned gp_load_kept(fx_id package, bool *at_last, bool *kept)
{
    uint8_t data[64];
    uint8_t aid[16];
    uint8_t aid_len = package_aid(package, aid);
    size_t total = load_file_of(package);
    size_t at = 0u;
    uint8_t number = 0u;
    unsigned sw;

    data[0] = aid_len;
    memcpy(&data[1], aid, aid_len);
    memcpy(&data[1u + aid_len], "\x00\x00\x00\x00", 4u);
    *at_last = false;
    sw = gp_kept(urdos_sd_install, 0xE6u, 0x02u, 0x00u, data, 5u + aid_len, kept);
    while (sw == 0x9000u && *kept && at < total) {
        size_t n = total - at < 200u ? total - at : 200u;

        *at_last = at + n == total;
        sw = gp_kept(urdos_sd_load, 0xE8u, *at_last ? 0x80u : 0x00u, number++, &load_file[at], n, kept);
        at += n;
    }
    return sw;
}

/* A command of the ISD-A's SCP03 session at C-MAC (Amendment D v1.1.2 clause 6.2.4), through the card's frame. */
static unsigned isda_cmac(urdos_scp03 *s, uint8_t chaining[URDOS_SCP03_BLOCK], uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    static uint8_t apdu[5u + 255u];
    static uint8_t input[URDOS_SCP03_BLOCK + 5u + 247u];
    uint8_t mac[URDOS_SCP03_BLOCK];

    if (len > 247u) {
        CHECK(false);
        return 0u;
    }
    apdu[0] = 0x84u;
    apdu[1] = ins;
    apdu[2] = p1;
    apdu[3] = p2;
    apdu[4] = (uint8_t)(len + 8u);
    memcpy(&apdu[5], data, len);
    memcpy(input, chaining, URDOS_SCP03_BLOCK);
    memcpy(&input[URDOS_SCP03_BLOCK], apdu, 5u + len);
    CHECK(urdos_aes_cmac(s->s_mac, s->key_len, input, URDOS_SCP03_BLOCK + 5u + len, mac, sizeof(mac)));
    memcpy(chaining, mac, URDOS_SCP03_BLOCK);
    memcpy(&apdu[5u + len], mac, 8u);
    return run(apdu, 5u + len + 8u);
}

/* The ISD-A keyed with an SCP03 key set '30' and opened at C-MAC on the basic channel; its session, NULL if it did not open. */
static urdos_scp03 *isda_session(uint8_t chaining[URDOS_SCP03_BLOCK])
{
    urdos_sd_key key;
    uint8_t id;
    urdos_scp03 *s;
    unsigned sw;

    work_begins();
    for (id = 1u; id <= 3u; id++) {
        memset(&key, 0, sizeof(key));
        key.type = 0x88u;
        key.len = 16u;
        memset(key.data, 0x40 + id, 16u);
        CHECK_EQ_U(urdos_sd_keyset_keep(&card, &card.platform->fs, URDOS_ISD_A_INDEX, 0x30u, id, &key, false), 0x9000u);
    }
    work_ends();
    urdos_wipe(&key, sizeof(key));
    sw = run_hex("00A404000A" SEMS_K41_ISD_A);
    CHECK(sw == 0x9000u || (sw & 0xFF00u) == 0x6100u);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    CHECK_EQ_U(run_hex("00C000001D"), 0x9000u);
    s = urdos_domain_session_of(&card, 0u);
    CHECK(s != NULL);
    if (s == NULL) {
        return NULL;
    }
    {
        uint8_t ea[21] = { 0x84u, 0x82u, 0x01u, 0x00u, 0x10u };
        uint8_t input[URDOS_SCP03_BLOCK + 13u];
        uint8_t mac[URDOS_SCP03_BLOCK];

        memcpy(&ea[5], s->host_cryptogram, 8u);
        memset(input, 0, URDOS_SCP03_BLOCK);
        memcpy(&input[URDOS_SCP03_BLOCK], ea, 13u);
        CHECK(urdos_aes_cmac(s->s_mac, s->key_len, input, sizeof(input), mac, sizeof(mac)));
        memcpy(chaining, mac, URDOS_SCP03_BLOCK);
        memcpy(&ea[13], mac, 8u);
        CHECK_EQ_U(run(ea, sizeof(ea)), 0x9000u);
    }
    return urdos_domain_session_of(&card, 0u);
}

/* The room's area of the second slot opened again after a power-up (its handle is RAM). */
static bool room_reopen(void)
{
    struct urdos_platform *p = test_card_platform();

    room_area.open = false;
    return p != NULL && urdos_platform_area_open(p, TEST_SLOT_SECOND, URDOS_AREA_HEAP, &room_area, room_table, 32u) == URDOS_PLATFORM_OK;
}

/*
 * The LOAD refused at its last block (`boundary` pages, its static data finds no room) under a power cut
 * at every flash operation of that block. CIC v2.1 clause 5.9.2 (page 64): "the content of the card is not altered in
 * any way (no trace of the load process remains)". After each cut and the next power-up the load file is not in the
 * registry and the room is the boundary's; with one page more the same LOAD is taken whole.
 */
static void test_sems_ccm_load_room_cuts(uint16_t boundary)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    uint8_t data[64];
    uint8_t aid[16];
    uint8_t aid_len = package_aid(FX_OBJECTS, aid);
    size_t total_octets = load_file_of(FX_OBJECTS);
    unsigned long cut;
    unsigned long total = 0u;
    unsigned refused = 0u;
    unsigned cuts = 0u;

    uint16_t left = 0u;
    unsigned pass;

    ccm_card_with(false);
    CHECK(room_down_to(boundary));
    if (room_area.open) {
        urdos_platform_area_close(&room_area);
    }
    memcpy(image, card_flash.bytes, card_flash.api.size);
    /* Pass 0 uncut: the room the refusal leaves after the next power-up (`left`); then a cut at each operation. */
    for (pass = 0u, cut = 0u; pass < 2u; pass++, cut = 1u) {
      for (; cut < 4000u; cut++) {
        urdos_load_file_record e;
        size_t at = 0u;
        uint8_t number = 0u;
        bool kept = false;
        unsigned sw;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        CHECK(test_card_platform() != NULL && urdos_platform_room_pages(test_card_platform()) == boundary);
        /* INSTALL [for load] and every block but the last, uncut. */
        data[0] = aid_len;
        memcpy(&data[1], aid, aid_len);
        memcpy(&data[1u + aid_len], "\x00\x00\x00\x00", 4u);
        sw = gp(urdos_sd_install, 0xE6u, 0x02u, 0x00u, data, 5u + aid_len);
        while (sw == 0x9000u && total_octets - at > 200u) {
            sw = gp(urdos_sd_load, 0xE8u, 0x00u, number++, &load_file[at], 200u);
            at += 200u;
        }
        CHECK_EQ_U(sw, 0x9000u);
        if (sw != 0x9000u) {
            return;
        }
        /* The last block, cut at its operation `cut`. */
        card_flash.ops = 0u;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        sw = gp_kept(urdos_sd_load, 0xE8u, 0x80u, number, &load_file[at], total_octets - at, &kept);
        total = card_flash.ops;
        card_flash.cut_at = 0u;
        if (cut == 0u || cut > total) {
            /* No cut reached it: the refusal itself, nothing kept. */
            CHECK_EQ_U(sw, 0x6A84u);
            CHECK(!kept);
            refused++;
        } else {
            cuts++;
        }
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        CHECK(!urdos_sems_load_file_find(&card, aid, aid_len, &e));
        /*
         * The blocks before the last were each their LOAD's, committed: their pages stay taken until the next INSTALL
         * [for load] gives them back. Whatever the cut, the room is the one the refusal leaves.
         */
        if (pass == 0u) {
            left = (test_card_platform() != NULL) ? urdos_platform_room_pages(test_card_platform()) : 0u;
        } else {
            CHECK(test_card_platform() != NULL && urdos_platform_room_pages(test_card_platform()) == left);
        }
        /* No trace in the registry: one page more and the same LOAD goes through whole. */
        CHECK(room_reopen());
        CHECK(room_up_one());
        CHECK_EQ_U(gp_load(FX_OBJECTS), 0x9000u);
        CHECK(urdos_sems_load_file_find(&card, aid, aid_len, &e));
        if (room_area.open) {
            urdos_platform_area_close(&room_area);
        }
        if (cut == 0u || cut > total) {
            break;
        }
      }
    }
    CHECK(refused == 2u && cuts > 0u);
    printf("sems ccm: the LOAD refused '6A84' at its last block (%u pages) cut at each of %lu flash operations: never in the "
           "registry, the room after the power-up %u pages each time (the earlier blocks' until the next INSTALL [for load]), "
           "taken whole with one page more after each (%u cuts)\n",
           (unsigned)boundary, total, (unsigned)left, cuts);
}

static void test_sems_ccm_load_room(void)
{
    uint16_t target;
    uint16_t boundary = 0u;
    unsigned seen_first = 0u;
    unsigned seen_loaded = 0u;
    uint16_t top;

    /*
     * The card's whole room (57 pages) and the seven pages below it: FX_OBJECTS's Load File is kept from 55 pages up, and
     * its static data needs one page more.
     */
    ccm_card_with(false);
    top = (test_card_platform() != NULL) ? urdos_platform_room_pages(test_card_platform()) : 0u;
    CHECK(top >= 8u);
    for (target = (uint16_t)(top - 7u); top >= 8u && target <= top; target++) {
        bool at_last = false;
        bool kept = false;
        unsigned sw;

        ccm_card_with(false);
        CHECK(room_down_to(target));
        sw = gp_load_kept(FX_OBJECTS, &at_last, &kept);
        CHECK(sw == 0x9000u || sw == 0x6A84u);
        if (sw == 0x6A84u && !at_last) {
            seen_first++;
            CHECK(kept);
        } else if (sw == 0x6A84u) {
            /* Refused at its last block: the command's transaction does not hold, and the card has the answer to give for it. */
            CHECK(!kept);
            CHECK_EQ_U(card.undone_sw, 0x6A84u);
            CHECK_EQ_U(card.undone_ins, 0xE8u);
            if (boundary == 0u) {
                boundary = target;
            }
            /* Nothing kept: one page more and the same LOAD is taken. */
            CHECK(room_up_one());
            CHECK_EQ_U(gp_load(FX_OBJECTS), 0x9000u);
        } else {
            seen_loaded++;
            CHECK(kept);
        }
        if (room_area.open) {
            urdos_platform_area_close(&room_area);
        }
    }
    CHECK(seen_first != 0u && seen_loaded != 0u && boundary != 0u);
    /* The same LOAD through the card's frame at the boundary: '6A84' for it, not '64 00' or '65 81'. */
    if (boundary != 0u) {
        uint8_t chaining[URDOS_SCP03_BLOCK];
        urdos_scp03 *s;
        uint8_t data[64];
        uint8_t aid[16];
        uint8_t aid_len = package_aid(FX_OBJECTS, aid);
        size_t total = load_file_of(FX_OBJECTS);
        size_t at = 0u;
        uint8_t number = 0u;
        unsigned sw;

        ccm_card_with(false);
        s = isda_session(chaining);
        CHECK(s != NULL && room_down_to(boundary));
        if (s != NULL) {
            data[0] = aid_len;
            memcpy(&data[1], aid, aid_len);
            memcpy(&data[1u + aid_len], "\x00\x00\x00\x00", 4u);
            sw = isda_cmac(s, chaining, 0xE6u, 0x02u, 0x00u, data, 5u + aid_len);
            CHECK(sw == 0x9000u || sw == 0x6101u);
            while ((sw == 0x9000u || sw == 0x6101u) && at < total) {
                size_t n = total - at < 200u ? total - at : 200u;

                sw = isda_cmac(s, chaining, 0xE8u, at + n == total ? 0x80u : 0x00u, number++, &load_file[at], n);
                at += n;
            }
            CHECK(at == total);
            CHECK_EQ_U(sw, 0x6A84u);
            /* The answer was that command's: the next command starts without it. */
            CHECK_EQ_U(card.undone_sw, 0x6A84u);
            (void)run_hex("00A40004023F00");
            CHECK_EQ_U(card.undone_sw, 0u);
        }
        if (room_area.open) {
            urdos_platform_area_close(&room_area);
        }
    }
    printf("sems ccm: a LOAD over the room's boundary '6A84' at its first block (%u) or its last (at %u pages, nothing kept, through the "
           "frame too), or taken (%u); never '6581'\n",
           seen_first, (unsigned)boundary, seen_loaded);
    if (boundary != 0u) {
        test_sems_ccm_load_room_cuts(boundary);
    }
}

void test_sems_ccm(void);
void test_sems_ccm(void)
{
    test_sems_ccm_tables();
    test_sems_ccm_script();
    test_sems_ccm_select();
    test_sems_ccm_apdu();
    test_sems_ccm_casd();
    test_sems_ccm_install();
    test_sems_ccm_licence();
    test_sems_ccm_load();
    test_sems_ccm_delete();
    test_sems_ccm_delete_domain();
    test_sems_ccm_perso();
    test_sems_ccm_power_cuts();
    test_sems_ccm_load_room();
    test_platform_objects = 0u;
}
