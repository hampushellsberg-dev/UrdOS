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
 * UrdOS tests: the SEMS commands of keys, binding and the ELF Upgrade (GP Amendment I v1.2 clauses 7.12 to 7.14 and
 * 7.17 to 7.20, Annex A.1; core/src/sems_keys.c, core/src/sems_elf.c): Table 7-24 transcribed a second time; a
 * script of the Service Provider's side made by tools/vectors/sems.py (SEMS_BINDING_SE, SEMS_KEY_ROTATION, the ELF
 * Upgrade block), then a session under the rotated keys; a STORE DATA of two blocks through SEMS_APDU; every refusal
 * reached by its own input on an open session; SEMS_PULL_KEY_GP in both scenarios, its response read back with the
 * card's RSA (the signature, the RGK) and handed to tests/sems_reference.py; an ELF update of the test applet with
 * its data through GP Amendment H; the commands that write through a power cut at every flash operation.
 *
 * With URDOS_SEMS_K47_PROBE_OUT set, the responses and keys are written to that file for tests/sems_reference.py.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "casd.h"
#include "check.h"
#include "internal.h"
#include "rt_fixture.h"
#include "sd_load.h"
#include "sems_card.h"
#include "support.h"
#include "urdos/applet_rt.h"
#include "urdos/area.h"
#include "urdos/atr.h"
#include "urdos/crypto.h"
#include "urdos/crypto_ext.h"
#include "urdos/elf_upgrade.h"
#include "urdos/iso_t0.h"
#include "urdos/platform.h"
#include "urdos/sd.h"
#include "urdos/scp03.h"
#include "urdos/sd_install.h"
#include "urdos/sems.h"
#include "urdos/tdea.h"
#include "urdos/wipe.h"

#include "vectors/casd.inc"
#include "vectors/sems.inc"

#define INSTANCE_HEX "A00000015153454D5300000001"
#define PKG_UNITS 64u
#define HEAP_UNITS 16u
#define ISDA URDOS_AREA_ISDA
#define CASD_AT 1u
/* The SSD a script made takes the platform's first free index (2 beside the CASD, 1 without it): found by its AID. */
#define SSD_AT ssd_at()
#define SELECT_ISDA "4900000A" SEMS_K41_ISD_A
#define ISDA_LV "0A" SEMS_K41_ISD_A
#define SSD_LV "09" SEMS_K41_SSD

static uint8_t answer[URDOS_RESPONSE_MAX];
static uint16_t answer_len;
static bool cutting;

/* ---- the probe for tests/sems_reference.py ---- */

static bool probe_started;

static void probe_line(const char *fmt, ...)
{
    const char *path = getenv("URDOS_SEMS_K47_PROBE_OUT");
    FILE *f;
    va_list ap;

    if (path == NULL) {
        return;
    }
    f = fopen(path, probe_started ? "a" : "w");
    probe_started = true;
    if (f == NULL) {
        return;
    }
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fclose(f);
}

static void probe_hex(const char *name, const uint8_t *d, size_t n)
{
    char line[2u * 700u + 64u];
    size_t at = (size_t)snprintf(line, sizeof(line), "%s ", name);
    size_t k;

    for (k = 0u; k < n && at + 3u < sizeof(line); k++) {
        at += (size_t)snprintf(&line[at], sizeof(line) - at, "%02X", d[k]);
    }
    probe_line("%s\n", line);
}

/* ---- the card (as tests/test_sems_ccm.c makes it) ---- */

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

/*
 * The card's applet runtime as a port gives it (tests/rt_fixture.h fx_runtime_give), the card's rows
 * of the resident API; its fault latch is wired to the card's fault response as it is attached.
 */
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

/* The Load File of GPCS v2.4 Table 11-58 ('C4', its length, the package's octets) into `out`. */
static size_t load_file_of(const uint8_t *octets, size_t size, uint8_t *dst, size_t room)
{
    size_t at = 0u;

    if (size + 4u > room) {
        return 0u;
    }
    dst[at++] = 0xC4u;
    if (size < 0x80u) {
        dst[at++] = (uint8_t)size;
    } else if (size < 0x100u) {
        dst[at++] = 0x81u;
        dst[at++] = (uint8_t)size;
    } else {
        dst[at++] = 0x82u;
        dst[at++] = (uint8_t)(size >> 8);
        dst[at++] = (uint8_t)size;
    }
    memcpy(&dst[at], octets, size);
    return at + size;
}

static uint8_t load_file[4096];

/* A package loaded into the ISD-A by INSTALL [for load] and LOAD over SCP03: "preloaded" for the SEMS Application. */
static unsigned gp_load(const uint8_t *octets, size_t size)
{
    uint8_t data[64];
    uint8_t aid[16];
    uint8_t aid_len = fx_aid(octets, size, aid);
    size_t total = load_file_of(octets, size, load_file, sizeof(load_file));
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

#define K47_CERT 0x01u     /* CERT.CASD.ECDSA in the SEMS Application (the SE serial number of clause 7.17.2) */
#define K47_OBJECTS 0x02u  /* the package objects preloaded into the ISD-A */
#define K47_CASD 0x04u     /* the CASD with SK.CASD.AUT (2048 bits) */
#define K47_ECKA 0x08u     /* the CASD with SK.CASD.ECKA (P-256) */
#define K47_SSD 0x10u      /* the SSD a script made (by SEMS_INSTALL_FOR_INSTALL) */
#define K47_CASD_1024 0x20u /* SK.CASD.AUT of 1024 bits instead */
#define K52_KEYED 0x40u     /* The SSD K52_Y made and given the SCP03 key set '30' by one script */

/* SK.CASD.AUT (KVN '74', KID '02', Key Usage '42') in CRT form by the image's STORE DATA: '00B9' and the five key DGIs. */
static void aut_key(bool short_key)
{
    static const uint16_t dgis[5] = { 0x8125u, 0x8124u, 0x8121u, 0x8123u, 0x8122u };
    const char *parts[5];
    uint8_t d[5u + 63u + 5u * (3u + 128u)];
    uint8_t half = short_key ? 64u : 128u;
    size_t n = 0u;
    unsigned k;

    parts[0] = short_key ? CASD_CT1024_P : SEMS_K47_AUT_P;
    parts[1] = short_key ? CASD_CT1024_Q : SEMS_K47_AUT_Q;
    parts[2] = short_key ? CASD_CT1024_PQ : SEMS_K47_AUT_PQ;
    parts[3] = short_key ? CASD_CT1024_DP : SEMS_K47_AUT_DP;
    parts[4] = short_key ? CASD_CT1024_DQ : SEMS_K47_AUT_DQ;
    d[n++] = 0x00u;
    d[n++] = 0xB9u;
    d[n++] = 0x3Fu;
    memcpy(&d[n], "\xB7\x06\x82\x01\x02\x83\x01\x74", 8u);
    n += 8u;
    for (k = 0u; k < 5u; k++) {
        memcpy(&d[n], "\xB9\x09\x95\x01\x42\x80\x01", 7u);
        n += 7u;
        d[n++] = (uint8_t)(0xA4u + k);
        d[n++] = 0x81u;
        d[n++] = 0x01u;
        d[n++] = half;
    }
    for (k = 0u; k < 5u; k++) {
        d[n++] = (uint8_t)(dgis[k] >> 8);
        d[n++] = (uint8_t)dgis[k];
        d[n++] = half;
        CHECK_EQ_U(hex_bytes(parts[k], &d[n], half), half);
        n += half;
    }
    work_begins();
    CHECK_EQ_U(urdos_sd_store_dgis(&card.platform->fs, CASD_AT, d, n), URDOS_SD_STORE_OK);
    work_ends();
}

/* SK.CASD.ECKA on P-256 (tests/test_casd.c ecka_dgis). */
static void ecka_key(void)
{
    static const uint8_t head[] = { 0x00u, 0xB9u, 0x1Cu, 0xB7u, 0x06u, 0x82u, 0x01u, 0x04u, 0x83u, 0x01u, 0x74u,
                                    0xB9u, 0x0Au, 0x95u, 0x02u, 0x00u, 0x80u, 0x80u, 0x01u, 0xB1u, 0x81u, 0x01u, 0x20u,
                                    0xB9u, 0x06u, 0x80u, 0x01u, 0xF0u, 0x85u, 0x01u, 0x00u, 0x81u, 0x37u, 0x20u };
    uint8_t d[sizeof(head) + 32u];

    memcpy(d, head, sizeof(head));
    CHECK_EQ_U(hex_bytes(CASD_SK_P256, &d[sizeof(head)], 32u), 32u);
    work_begins();
    CHECK_EQ_U(urdos_sd_store_dgis(&card.platform->fs, CASD_AT, d, sizeof(d)), URDOS_SD_STORE_OK);
    work_ends();
}

static uint8_t ssd_at(void)
{
    uint8_t aid[16];
    uint8_t index = 2u;
    size_t n = hex_bytes(SEMS_K41_SSD, aid, sizeof(aid));

    (void)urdos_sd_by_aid(&card.platform->fs, aid, (uint8_t)n, &index);
    return index;
}

/*
 * A domain no script can make, placed by hand: the SD privilege and `privilege2` (Authorized
 * Management, '40', which the ISD-A grants no domain: UICC Configuration v2.0 clause 3.1.1,
 * register page UD-23). Every other SSD of these tests is made by a script (ssd_by_script).
 */
static void ssd_place(uint8_t privilege2)
{
    urdos_sd sd;

    memset(&sd, 0, sizeof(sd));
    sd.aid_len = (uint8_t)hex_bytes(SEMS_K41_SSD, sd.aid, sizeof(sd.aid));
    sd.privileges[0] = 0x80u;
    sd.privileges[1] = privilege2;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    sd.associated = URDOS_ISD_A_INDEX;
    work_begins();
    CHECK_EQ_U(urdos_sd_create(&card.platform->fs, SSD_AT, &sd), URDOS_FS_OK);
    work_ends();
}

static void open_session(void);
static void session_end(void);
static unsigned ex(const char *hex);
static urdos_sw tsw;

/*
 * SEMS_INSTALL_FOR_INSTALL (Table 7-14) of a domain from the SD load file and module (GPCS v2.4 clause
 * 11.5.2.3.1), `options` '04' or '0C', the privileges and the install parameters as LVs in hex.
 */
static unsigned ssd_install(const char *aid_hex, uint8_t options, const char *priv_lv, const char *params_lv)
{
    char hex[220];

    snprintf(hex, sizeof(hex), "5300%02X" "07A0000001515350" "08A000000151535041" "%02X%s" "%s" "%s" "00", options,
             (unsigned)(strlen(aid_hex) / 2u), aid_hex, priv_lv, params_lv);
    return ex(hex);
}

/* The SSD made by a script of its own session: SEMS_SELECT of the ISD-A, SEMS_INSTALL_FOR_INSTALL ('0C'). */
static void ssd_by_script(const char *aid_hex)
{
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(ssd_install(aid_hex, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    session_end();
}

/* The domains of its tests, the AIDs of the SSDs of tests/test_sems_ccm.c's family. */
#define K52_X "A00000015153534433"
#define K52_Y "A00000015153534431"
#define K52_Z "A00000015153534432"
#define K52_W "A00000015153534434"
#define K52_V "A00000015153534435"
#define K52_AES_KEYS TEST_SSD_SCP03_ENC TEST_SSD_SCP03_MAC TEST_SSD_SCP03_DEK

/* SEMS_STORE_KEY (Table 7-32) of `ssd_hex` under the parent `parent_hex`: PUT KEY's P1 '00', P2 '81', one key block. */
static unsigned k52_store(const char *parent_hex, const char *ssd_hex, uint8_t mode, uint8_t kvn, uint8_t type, const char *keys_hex)
{
    char hex[400];
    size_t keys = strlen(keys_hex) / 2u;

    snprintf(hex, sizeof(hex), "5B" "0030" "%02X%s" "%02X" "%02X%s" "0081" "%02X" "%02X01%02X%02X%s", (unsigned)(strlen(parent_hex) / 2u),
             parent_hex, mode, (unsigned)(strlen(ssd_hex) / 2u), ssd_hex, (unsigned)(4u + keys), kvn, type, (unsigned)keys, keys_hex);
    return ex(hex);
}

/* K52_Y made by one script and given the SCP03 key set '30' of TEST_SSD_SCP03_* by SEMS_STORE_KEY. */
static void k52_make_keyed(void)
{
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(ssd_install(K52_Y, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK_EQ_U(k52_store(SEMS_K41_ISD_A, K52_Y, 0x01u, 0x30u, 0x88u, K52_AES_KEYS), URDOS_SW_OK);
    session_end();
}

/*
 * The card of tests/test_sems_ccm.c (the ISD-A with Authorized Management and its areas, the
 * SEMS Application associated with it and personalized) with what `what` asks. The platform's
 * file system takes 32 objects: the CASD's keys beside the SEMS Application's records.
 */
/* The backing of the next k47_card and the image options it adds (test_f23_applet_without_files). */
static test_backing k47_backing = TEST_ON_SLICE_PAGE;
static unsigned k47_options;

static void k47_card(unsigned what)
{
    urdos_sems_credentials c;
    urdos_sd sd;
    uint8_t cert[300];
    size_t n;
    struct urdos_platform *p;

    /* The figure of ports/host/slot.c shape_for. */
    test_platform_objects = 48u;
    fresh_on(k47_backing,
             TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD | TEST_IMAGE_SD_PERSO | TEST_IMAGE_SECOND_PROFILE | k47_options);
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
    if ((what & K47_CERT) != 0u) {
        n = hex_bytes(SEMS_CASD_CERT, cert, sizeof(cert));
        CHECK_EQ_U(urdos_sems_put_certificate(&p->fs, 0xA0u, cert, n), URDOS_SW_OK);
    }
    credentials_of(&c);
    CHECK_EQ_U(urdos_sems_personalize(&p->fs, &c), URDOS_SW_OK);
    urdos_wipe(&c, sizeof(c));
    if ((what & (K47_CASD | K47_ECKA | K47_CASD_1024)) != 0u) {
        CHECK_EQ_U(urdos_casd_make(&p->fs, CASD_AT, URDOS_ISD_A_INDEX), URDOS_FS_OK);
    }
    work_ends();
    place_give();
    if ((what & (K47_CASD | K47_CASD_1024)) != 0u) {
        aut_key((what & K47_CASD_1024) != 0u);
    }
    if ((what & K47_ECKA) != 0u) {
        ecka_key();
    }
    if ((what & K47_SSD) != 0u) {
        ssd_by_script(SEMS_K41_SSD);
    }
    if ((what & K52_KEYED) != 0u) {
        k52_make_keyed();
    }
    if ((what & K47_OBJECTS) != 0u) {
        CHECK_EQ_U(gp_load(FX(OBJECTS)), 0x9000u);
    }
}

/* PROCESS SCRIPT COMMAND of one data field, its response by GET RESPONSE. */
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

/* CERT.CASD.ECDSA taken out of the SEMS Application while a session runs (a session opens only with it). */
static void cert_gone(void)
{
    urdos_fs *fs = &card.platform->fs;
    uint8_t part;

    work_begins();
    for (part = 0u; part < 2u; part++) {
        urdos_object o = urdos_fs_object_find_variant(fs, (uint8_t)URDOS_OBJECT_SEMS_CERT, urdos_fs_mf(fs), (uint8_t)(0x20u | ((unsigned)part << 7u)));

        if (o != URDOS_OBJECT_NONE) {
            CHECK_EQ_U(urdos_fs_object_delete(fs, o), URDOS_FS_OK);
        }
    }
    work_ends();
}

/* SELECT of the SEMS Application, STORE DATA '4F', the certificate and the frame: the session open. */
static void session_with(const char *cert, const char *frame)
{
    CHECK_EQ_U(apdu_get("00A404000D" INSTANCE_HEX), 0x9000u);
    CHECK_EQ_U(run_hex("80E20000064F04" "01020304"), 0x9000u);
    CHECK_EQ_U(script(0x00u, cert), 0x9000u);
    CHECK_EQ_U(script(0x00u, frame), 0x9000u);
    CHECK(card.sems.open);
}

static void open_session(void)
{
    session_with(SEMS_CERT_ROOT, SEMS_K41_FRAME);
}

/* The session ended by a last block that is no secured command (clause 4.6.2.1). */
static void session_end(void)
{
    (void)script(0x80u, "00");
    CHECK(!card.sems.open);
}

/* ---- the commands executed straight ---- */

static uint8_t cmd[700];
static uint8_t resp[300];
static size_t got;

static unsigned ex_bytes(const uint8_t *c, size_t n)
{
    urdos_sw sw;

    work_begins();
    sw = urdos_sems_execute(&card, c, n, resp, sizeof(resp), &got, &tsw);
    work_ends();
    return sw;
}

/* One SEMS command: its tag and value as hex, the length written here. */
static unsigned ex(const char *hex)
{
    uint8_t v[400];
    size_t n = hex_bytes(hex, v, sizeof(v));
    size_t at = 0u;

    if (n == 0u) {
        CHECK(false);
        return 0u;
    }
    cmd[at++] = v[0];
    if (n - 1u >= 0x100u) {
        cmd[at++] = 0x82u;
        cmd[at++] = (uint8_t)((n - 1u) >> 8);
    } else if (n - 1u >= 0x80u) {
        cmd[at++] = 0x81u;
    }
    cmd[at++] = (uint8_t)(n - 1u);
    memcpy(&cmd[at], &v[1], n - 1u);
    at += n - 1u;
    return ex_bytes(cmd, at);
}

/* The same with the value as octets. */
static unsigned ex_tv(uint8_t tag, const uint8_t *v, size_t n)
{
    size_t at = 0u;

    cmd[at++] = tag;
    if (n >= 0x80u) {
        cmd[at++] = 0x81u;
    }
    cmd[at++] = (uint8_t)n;
    memcpy(&cmd[at], v, n);
    return ex_bytes(cmd, at + n);
}

/* The '53' of the session replaced (Table 4-2), the chain of one certificate. */
static void rights_set(const char *hex)
{
    uint8_t v[URDOS_SEMS_RIGHTS_MAX + 4u];
    size_t n = hex_bytes(hex, v, sizeof(v));
    size_t head = (n >= 2u && v[0] == 0x53u) ? 2u : 0u;

    memcpy(card.sems.rights[0], &v[head], n - head);
    card.sems.rights_count = 1u;
    card.sems.rights_len[0] = (uint16_t)(n - head);
}

/*
 * As if a SEMS_INSTALL_FOR_INSTALL had just made the SSD (clause 7.14.2's and Table 7-30's precondition): the session's
 * state that command leaves, for the many refusals below, each on the SSD the script made once (k47_card's K47_SSD). Agent
 * The whole path, the SSD made and keyed by the commands of one script, is test_k52_script's and test_k52_*'s.
 */
static void installed_ssd(void)
{
    card.sems.installed_len = (uint8_t)hex_bytes(SEMS_K41_SSD, card.sems.installed, sizeof(card.sems.installed));
    card.sems.last = (uint8_t)URDOS_SEMS_CMD_INSTALL_FOR_INSTALL;
}

/* ---- Table 7-24, transcribed a second time ---- */

static void test_k47_tables(void)
{
    static const struct {
        uint8_t tag;
        uint8_t least;
        uint8_t most;
        bool mandatory;
    } want[] = {
        /* Table 7-24 (page 95), read from the page again: '90' "1 or 2" M, '95' 1 M, '96' 1 O, '80' 1 M, '81' 1 M, '82' 1 O,
         * '83' 1 O, '91' "Var." O, '45' "1-n" O, '84' "1-n" C. */
        { 0x90u, 1u, 2u, true }, { 0x95u, 1u, 1u, true }, { 0x96u, 1u, 1u, false }, { 0x80u, 1u, 1u, true }, { 0x81u, 1u, 1u, true },
        { 0x82u, 1u, 1u, false }, { 0x83u, 1u, 1u, false }, { 0x91u, 1u, 127u, false }, { 0x45u, 1u, 127u, false }, { 0x84u, 1u, 127u, false },
    };
    static const struct {
        uint8_t tag;
        uint8_t least;
        uint8_t most;
        bool mandatory;
    } code[] = {
#define X(tag, name, least, most, mandatory) { (tag), (least), (most), (mandatory) },
        URDOS_SEMS_GP_CRT_ROWS(X)
#undef X
    };
    unsigned i;

    CHECK_EQ_U(sizeof(code) / sizeof(code[0]), sizeof(want) / sizeof(want[0]));
    for (i = 0u; i < sizeof(want) / sizeof(want[0]) && i < sizeof(code) / sizeof(code[0]); i++) {
        CHECK(code[i].tag == want[i].tag && code[i].least == want[i].least && code[i].most == want[i].most && code[i].mandatory == want[i].mandatory);
    }
    /* Table 7-2: the commands built; the two of the ELF Upgrade with the process switched on only. */
    CHECK(urdos_sems_command_built(URDOS_SEMS_CMD_BINDING_SE) && urdos_sems_command_built(URDOS_SEMS_CMD_KEY_ROTATION));
    CHECK(urdos_sems_command_built(URDOS_SEMS_CMD_STORE_KEY) && urdos_sems_command_built(URDOS_SEMS_CMD_PULL_KEY_GP));
    urdos_elf_upgrade_switch(false);
    CHECK(!urdos_sems_command_built(URDOS_SEMS_CMD_BEGIN_MANAGE_ELF_UPGRADE) && !urdos_sems_command_built(URDOS_SEMS_CMD_END_MANAGE_ELF_UPGRADE));
    urdos_elf_upgrade_switch(true);
    CHECK(urdos_sems_command_built(URDOS_SEMS_CMD_BEGIN_MANAGE_ELF_UPGRADE) && urdos_sems_command_built(URDOS_SEMS_CMD_END_MANAGE_ELF_UPGRADE));
    urdos_elf_upgrade_switch(false);
    printf("sems k47: Table 7-24's %u members as transcribed, Table 7-2's last six rows built\n", (unsigned)(sizeof(want) / sizeof(want[0])));
}

/* ---- the script of tools/vectors/sems.py (k47_commands) ---- */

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

static void answer_probe(const char *name, unsigned i, unsigned sw)
{
    char head[32];

    snprintf(head, sizeof(head), "%s%u %04X", name, i, sw);
    probe_hex(head, out, out_len >= 2u ? out_len - 2u : 0u);
}

static const char *const K47_SECURED[] = {
    SEMS_K47_SECURED_1, SEMS_K47_SECURED_2, SEMS_K47_SECURED_3, SEMS_K47_SECURED_4, SEMS_K47_SECURED_5,
    SEMS_K47_SECURED_6, SEMS_K47_SECURED_7, SEMS_K47_SECURED_8, SEMS_K47_SECURED_9,
};
static const char *const K47_WANT[] = {
    SEMS_K47_WANT_1, SEMS_K47_WANT_2, SEMS_K47_WANT_3, SEMS_K47_WANT_4, SEMS_K47_WANT_5,
    SEMS_K47_WANT_6, SEMS_K47_WANT_7, SEMS_K47_WANT_8, SEMS_K47_WANT_9,
};

static bool credentials_are(const char *enc_d, const char *aut_q, const char *ca_id, const char *key_id, const char *enc_id)
{
    urdos_sems_credentials c;
    uint8_t want[URDOS_SEMS_POINT_LEN];
    uint8_t state = 0u;
    uint8_t associated = 0u;
    bool ok = urdos_sems_credentials_read(&card.platform->fs, &state, &associated, &c);

    ok = ok && hex_bytes(enc_d, want, sizeof(want)) == 32u && memcmp(want, c.enc_private, 32u) == 0;
    ok = ok && hex_bytes(aut_q, want, sizeof(want)) == 65u && memcmp(want, c.aut_public, 65u) == 0;
    ok = ok && hex_bytes(ca_id, want, sizeof(want)) == 16u && memcmp(want, c.ca_id, 16u) == 0;
    ok = ok && hex_bytes(key_id, want, sizeof(want)) == 8u && memcmp(want, c.key_id, 8u) == 0;
    ok = ok && hex_bytes(enc_id, want, sizeof(want)) == 24u && memcmp(want, c.enc_id, 24u) == 0;
    urdos_wipe(&c, sizeof(c));
    return ok;
}

static bool credentials_old(void)
{
    return credentials_are(SEMS_ENC_D, SEMS_AUT_Q, SEMS_CA_ID, SEMS_KEY_ID, SEMS_ENC_ID);
}

static bool credentials_new(void)
{
    return credentials_are(SEMS_K47_NEW_ENC_D, SEMS_K47_NEW_AUT_Q, SEMS_K47_NEW_CA_ID, SEMS_K47_NEW_KEY_ID, SEMS_K47_NEW_ENC_ID);
}

static void test_k47_script(void)
{
    unsigned i;

    k47_card(K47_CERT | K47_OBJECTS);
    urdos_elf_upgrade_switch(true);
    session_with(SEMS_CERT_ROOT, SEMS_K47_FRAME);
    CHECK_EQ_U(sizeof(K47_SECURED) / sizeof(K47_SECURED[0]), SEMS_K47_COUNT);
    for (i = 0u; i < SEMS_K47_COUNT; i++) {
        unsigned sw = script(0x00u, K47_SECURED[i]);

        answer_probe("cmd", i + 1u, sw);
        if (!answer_is(sw, K47_WANT[i])) {
            printf("sems k47: command %u answered %04X, %u octets; the script wants %s\n", i + 1u, sw, (unsigned)out_len, K47_WANT[i]);
            CHECK(false);
        }
        /* SEMS_KEY_ROTATION: the new keys in place at once; the running script goes on under its K i (clause 4.6.1). */
        if (i + 1u == 7u) {
            CHECK(credentials_new());
        }
    }
    CHECK(card.sems.bound_elsewhere);
    session_end();
    /* The binding is the script's (clause 7.17.1: "within a SEMS script"). */
    CHECK(!card.sems.bound_elsewhere);
    /* Under the rotated keys: the root signed by the old SK.CA-SEMS.AUT refused, by the new one taken, the new K. */
    CHECK_EQ_U(apdu_get("00A404000D" INSTANCE_HEX), 0x9000u);
    CHECK_EQ_U(run_hex("80E20000064F04" "01020304"), 0x9000u);
    CHECK(script(0x00u, SEMS_CERT_ROOT) != 0x9000u);
    session_with(SEMS_K47_NEW_CERT_ROOT, SEMS_K47_NEW_FRAME);
    CHECK(answer_is(script(0x00u, SEMS_K47_NEW_SECURED_1), "R9000"));
    session_end();
    urdos_elf_upgrade_switch(false);
    printf("sems k47: the script of tools/vectors/sems.py, %u secured commands as it says; a session under the rotated keys\n",
           (unsigned)SEMS_K47_COUNT);
}

/* ---- a STORE DATA of two blocks, each in its own PROCESS SCRIPT COMMAND ---- */

static const char *const D8_SECURED[] = { SEMS_K47_D8_SECURED_1, SEMS_K47_D8_SECURED_2, SEMS_K47_D8_SECURED_3, SEMS_K47_D8_SECURED_4 };
static const char *const D8_WANT[] = { SEMS_K47_D8_WANT_1, SEMS_K47_D8_WANT_2, SEMS_K47_D8_WANT_3, SEMS_K47_D8_WANT_4 };

static void test_k47_store_data_blocks(void)
{
    unsigned i;

    k47_card(K47_CERT);
    session_with(SEMS_CERT_ROOT, SEMS_K47_D8_FRAME);
    CHECK_EQ_U(sizeof(D8_SECURED) / sizeof(D8_SECURED[0]), SEMS_K47_D8_COUNT);
    for (i = 0u; i < SEMS_K47_D8_COUNT; i++) {
        unsigned sw = script(0x00u, D8_SECURED[i]);

        answer_probe("d8_", i + 1u, sw);
        if (!answer_is(sw, D8_WANT[i])) {
            printf("sems k47: D8 command %u answered %04X, %u octets; the script wants %s\n", i + 1u, sw, (unsigned)out_len, D8_WANT[i]);
            CHECK(false);
        }
    }
    session_end();
    /* What card.c asks: a PROCESS SCRIPT COMMAND in the proprietary class, without secure messaging, to the SEMS Application. */
    {
        static const uint8_t select[] = { 0x00u, 0xA4u, 0x04u, 0x00u, 0x0Du };
        uint8_t apdu[5u + 13u];
        uint8_t rsp[300];
        urdos_selection kept = card.sel;

        memcpy(apdu, select, sizeof(select));
        CHECK_EQ_U(hex_bytes(INSTANCE_HEX, &apdu[5], 13u), 13u);
        CHECK(urdos_card_apdu(&card, apdu, sizeof(apdu), rsp, sizeof(rsp)) >= 2u);
        CHECK(urdos_sems_keeps_sequence(&card, 0x80u, 0xA0u));
        CHECK(!urdos_sems_keeps_sequence(&card, 0x80u, 0xCAu));
        CHECK(!urdos_sems_keeps_sequence(&card, 0x84u, 0xA0u));
        CHECK(!urdos_sems_keeps_sequence(&card, 0x00u, 0xA0u));
        /* The ISD-A selected: not the SEMS Application. */
        apdu[4] = (uint8_t)hex_bytes(SEMS_K41_ISD_A, &apdu[5], 13u);
        CHECK(urdos_card_apdu(&card, apdu, 5u + apdu[4], rsp, sizeof(rsp)) >= 2u);
        CHECK(!urdos_sems_selected(&card.sel));
        CHECK(!urdos_sems_keeps_sequence(&card, 0x80u, 0xA0u));
        card.sel = kept;
    }
    printf("sems k47: a STORE DATA of two blocks through SEMS_APDU in two PROCESS SCRIPT COMMANDs, the first block's data read back\n");
}

/* ---- SEMS_BINDING_SE (clause 7.17) ---- */

static void test_k47_binding(void)
{
    k47_card(K47_CERT);
    open_session();
    /* Table 7-39's length: the Serial Number shorter or longer than it says, nothing at all ('6A80'). */
    CHECK_EQ_U(ex("58" "0201"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("58" "010102"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("58" "01"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("58"), URDOS_SW_INCORRECT_DATA);
    CHECK(!card.sems.bound_elsewhere);
    /* The card's own serial number: the commands after it run; none named: nothing bound. */
    CHECK_EQ_U(ex("58" "14" SEMS_K47_SERIAL), URDOS_SW_OK);
    CHECK_EQ_U(ex("5800"), URDOS_SW_OK);
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK(!card.sems.bound_elsewhere);
    /* A serial number of the same length that differs in its last octet, then one that is shorter: bound elsewhere. */
    {
        uint8_t v[21];

        v[0] = 20u;
        CHECK_EQ_U(hex_bytes(SEMS_K47_SERIAL, &v[1], 20u), 20u);
        v[20] ^= 0x01u;
        CHECK_EQ_U(ex_tv(0x58u, v, sizeof(v)), URDOS_SW_OK);
        CHECK(card.sems.bound_elsewhere);
        CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        CHECK_EQ_U(ex("58" "14" SEMS_K47_SERIAL), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        session_end();
        open_session();
        v[0] = 19u;
        CHECK_EQ_U(ex_tv(0x58u, v, 20u), URDOS_SW_OK);
        CHECK(card.sems.bound_elsewhere);
        session_end();
    }
    /* One octet longer than the card's, its first 20 the card's: bound elsewhere. */
    {
        uint8_t w[22];

        open_session();
        w[0] = 21u;
        CHECK_EQ_U(hex_bytes(SEMS_K47_SERIAL, &w[1], 20u), 20u);
        w[21] = 0x00u;
        CHECK_EQ_U(ex_tv(0x58u, w, sizeof(w)), URDOS_SW_OK);
        CHECK(card.sems.bound_elsewhere);
    }
    session_end();
    /* Without CERT.CASD.ECDSA the card has no serial number to compare: '6985'. */
    k47_card(K47_CERT);
    open_session();
    cert_gone();
    CHECK_EQ_U(ex("58" "14" SEMS_K47_SERIAL), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK(!card.sems.bound_elsewhere);
    session_end();
    printf("sems k47: SEMS_BINDING_SE matched, absent, mismatched in value and in length, without the card's serial number\n");
}

/* ---- SEMS_KEY_ROTATION (clause 7.18) ---- */

/* Table 7-41's data: each member given (its length) or not (0). */
static size_t rotation(uint8_t *v, bool enc, bool enc_id, bool aut, bool ca_id, bool key_id)
{
    size_t at = 0u;

    v[at++] = 0x00u;
    v[at++] = enc ? 32u : 0u;
    at += enc ? hex_bytes(SEMS_K47_NEW_ENC_D, &v[at], 32u) : 0u;
    v[at++] = enc_id ? 24u : 0u;
    at += enc_id ? hex_bytes(SEMS_K47_NEW_ENC_ID, &v[at], 24u) : 0u;
    v[at++] = aut ? 65u : 0u;
    at += aut ? hex_bytes(SEMS_K47_NEW_AUT_Q, &v[at], 65u) : 0u;
    v[at++] = ca_id ? 16u : 0u;
    at += ca_id ? hex_bytes(SEMS_K47_NEW_CA_ID, &v[at], 16u) : 0u;
    v[at++] = key_id ? 8u : 0u;
    at += key_id ? hex_bytes(SEMS_K47_NEW_KEY_ID, &v[at], 8u) : 0u;
    return at;
}

static void test_k47_rotation(void)
{
    uint8_t v[200];
    size_t n;

    k47_card(K47_CERT);
    open_session();
    /* Clause 7.18.2: the certificate's '4C' without b2 ('06' has it; '04' not): '6985', checked before the data. */
    rights_set("530D" "48080001000200030004" "4C0104");
    n = rotation(v, true, true, true, true, true);
    CHECK_EQ_U(ex_tv(0x59u, v, n), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("5900"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    rights_set("530A" "48080001000200030004");
    CHECK_EQ_U(ex_tv(0x59u, v, n), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK(credentials_old());
    rights_set("530D" "48080001000200030004" "4C0102");
    /* Table 7-41's form ('6A80'): too short, a length other than 0 or the member's, one octet more, a member cut short. */
    CHECK_EQ_U(ex("5900"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("590000000000"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("59000000000000" "00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("5900" "1F" "0000000000000000000000000000000000000000000000000000000000000000" "00000000"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("5900" "1F" "01000000000000000000000000000000000000000000000000000000000000" "18" "111111111111111111111111111111111111111111111111"
                  "000000"),
               URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("5900" "000000" "41"), URDOS_SW_INCORRECT_DATA);
    v[n] = 0x00u;
    CHECK_EQ_U(ex_tv(0x59u, v, n + 1u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex_tv(0x59u, v, n - 1u), URDOS_SW_INCORRECT_DATA);
    /* A key without its identifier, an identifier without its key ("shall be present if"): '6A80'. */
    n = rotation(v, true, false, false, false, false);
    CHECK_EQ_U(ex_tv(0x59u, v, n), URDOS_SW_INCORRECT_DATA);
    n = rotation(v, false, true, false, false, false);
    CHECK_EQ_U(ex_tv(0x59u, v, n), URDOS_SW_INCORRECT_DATA);
    n = rotation(v, false, false, true, true, false);
    CHECK_EQ_U(ex_tv(0x59u, v, n), URDOS_SW_INCORRECT_DATA);
    n = rotation(v, false, false, true, false, true);
    CHECK_EQ_U(ex_tv(0x59u, v, n), URDOS_SW_INCORRECT_DATA);
    n = rotation(v, false, false, false, true, true);
    CHECK_EQ_U(ex_tv(0x59u, v, n), URDOS_SW_INCORRECT_DATA);
    CHECK(credentials_old());
    /* Keys that are none of their curve ('6A88'): a scalar of zero; a point off the curve; a point not uncompressed. */
    n = rotation(v, true, true, false, false, false);
    memset(&v[2], 0, 32u);
    CHECK_EQ_U(ex_tv(0x59u, v, n), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    n = rotation(v, false, false, true, true, true);
    v[4u + 64u] ^= 0x01u;
    CHECK_EQ_U(ex_tv(0x59u, v, n), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    n = rotation(v, false, false, true, true, true);
    v[4] = 0x03u;
    CHECK_EQ_U(ex_tv(0x59u, v, n), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK(credentials_old());
    /* Nothing given: '9000', nothing changed. SK.CA-SEMS.ENC alone: PK.CA-SEMS.AUT and its identifiers kept. */
    n = rotation(v, false, false, false, false, false);
    CHECK_EQ_U(ex_tv(0x59u, v, n), URDOS_SW_OK);
    CHECK(credentials_old());
    n = rotation(v, true, true, false, false, false);
    CHECK_EQ_U(ex_tv(0x59u, v, n), URDOS_SW_OK);
    CHECK(credentials_are(SEMS_K47_NEW_ENC_D, SEMS_AUT_Q, SEMS_CA_ID, SEMS_KEY_ID, SEMS_K47_NEW_ENC_ID));
    n = rotation(v, false, false, true, true, true);
    CHECK_EQ_U(ex_tv(0x59u, v, n), URDOS_SW_OK);
    CHECK(credentials_new());
    session_end();
    printf("sems k47: SEMS_KEY_ROTATION refused without '4C' b2, for each form of Table 7-41 and each key off its curve; each key alone\n");
}

/* ---- SEMS_STORE_KEY (clause 7.14) ---- */

#define AES_KEYS "404142434445464748494A4B4C4D4E4F" "505152535455565758595A5B5C5D5E5F" "606162636465666768696A6B6C6D6E6F"
#define AES_KEYS2 "707172737475767778797A7B7C7D7E7F" "808182838485868788898A8B8C8D8E8F" "909192939495969798999A9B9C9D9E9F"
#define DES_KEYS "0123456789ABCDEFFEDCBA9876543210" "1032547698BADCFEEFCDAB8967452301" "02468ACE13579BDF2468ACE013579BDF"

/* Table 7-32: Logical Channel ID, the parent's KVN and AID (the ISD-A), Mode, the SSD's AID, P1, P2, Lc, C-DATA. */
static size_t store_key(uint8_t *v, uint8_t mode, uint8_t p1, uint8_t p2, uint8_t kvn, uint8_t type, const char *keys_hex)
{
    size_t at = 0u;
    size_t keys;

    v[at++] = 0x00u;
    v[at++] = 0x30u;
    at += hex_bytes(ISDA_LV, &v[at], 17u);
    v[at++] = mode;
    at += hex_bytes(SSD_LV, &v[at], 17u);
    v[at++] = p1;
    v[at++] = p2;
    keys = hex_bytes(keys_hex, &v[at + 5u], 120u);
    v[at++] = (uint8_t)(4u + keys);
    v[at++] = kvn;
    v[at++] = 0x01u;
    v[at++] = type;
    v[at++] = (uint8_t)keys;
    return at + keys;
}

static bool ssd_keys(uint8_t version, uint8_t type, const uint8_t *keys, uint8_t each)
{
    urdos_sd_keyset set;
    unsigned k;
    bool ok = urdos_sd_keyset_read(&card.platform->fs, SSD_AT, version, &set);

    for (k = 0u; ok && k < URDOS_SD_KEYS; k++) {
        ok = set.keys[k].type == type && set.keys[k].len == each && memcmp(set.keys[k].data, &keys[k * each], each) == 0;
    }
    urdos_wipe(&set, sizeof(set));
    return ok;
}

static bool ssd_has(uint8_t version)
{
    return urdos_sd_keyset_present(&card.platform->fs, SSD_AT, version);
}

static unsigned store(uint8_t mode, uint8_t p1, uint8_t p2, uint8_t kvn, uint8_t type, const char *keys_hex)
{
    uint8_t v[200];
    size_t n = store_key(v, mode, p1, p2, kvn, type, keys_hex);

    installed_ssd();
    return ex_tv(0x5Bu, v, n);
}

/* The SSD's three keys of `version` and their base keys to the probe (tests/sems_reference.py diversifies them itself). */
static void probe_div(uint8_t type, uint8_t version, const char *base_hex, uint8_t each)
{
    urdos_sd_keyset set;
    uint8_t keys[96];
    char name[32];
    unsigned k;

    CHECK(urdos_sd_keyset_read(&card.platform->fs, SSD_AT, version, &set));
    for (k = 0u; k < URDOS_SD_KEYS; k++) {
        memcpy(&keys[k * each], set.keys[k].data, each);
    }
    snprintf(name, sizeof(name), "div%02X base", type);
    {
        uint8_t base[96];
        size_t n = hex_bytes(base_hex, base, sizeof(base));

        probe_hex(name, base, n);
    }
    snprintf(name, sizeof(name), "div%02X keys", type);
    probe_hex(name, keys, 3u * each);
    urdos_wipe(&set, sizeof(set));
}

static void test_k47_store_key(void)
{
    uint8_t keys[96];
    uint8_t v[200];
    size_t n;

    k47_card(K47_CERT | K47_SSD);
    open_session();
    /* Table 7-33 '6985': no SEMS_INSTALL_FOR_INSTALL, SEMS_PULL_KEY or SEMS_STORE_KEY before it; one of another Application. */
    n = store_key(v, 0x01u, 0x00u, 0x81u, 0x30u, 0x88u, AES_KEYS);
    CHECK_EQ_U(ex_tv(0x5Bu, v, n), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* The SSD installed earlier in the script, but another command since (SEMS_GET_DATA): '6985'. */
    installed_ssd();
    card.sems.last = (uint8_t)URDOS_SEMS_CMD_GET_DATA;
    CHECK_EQ_U(ex_tv(0x5Bu, v, n), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    installed_ssd();
    card.sems.installed[0] ^= 0x01u;
    CHECK_EQ_U(ex_tv(0x5Bu, v, n), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK(!ssd_has(0x30u));
    /* Mode '01': the AES key set given, '30' new (P1 '00'). */
    CHECK_EQ_U(store(0x01u, 0x00u, 0x81u, 0x30u, 0x88u, AES_KEYS), URDOS_SW_OK);
    CHECK_EQ_U(hex_bytes(AES_KEYS, keys, sizeof(keys)), 48u);
    CHECK(ssd_keys(0x30u, 0x88u, keys, 16u));
    /* Another SEMS_STORE_KEY right after it, for the same SD (no installed_ssd): mode '02', AES, '31'. */
    n = store_key(v, 0x02u, 0x00u, 0x81u, 0x31u, 0x88u, AES_KEYS2);
    CHECK_EQ_U(ex_tv(0x5Bu, v, n), URDOS_SW_OK);
    {
        uint8_t sn[20];
        uint8_t want[16];
        unsigned k;

        /* Clause 7.14.4 with the last 16 octets of '42' || '93' (A480 (5)), by the card's AES; Python checks it apart. */
        CHECK_EQ_U(hex_bytes(SEMS_K47_SERIAL, sn, sizeof(sn)), 20u);
        CHECK_EQ_U(hex_bytes(AES_KEYS2, keys, sizeof(keys)), 48u);
        for (k = 0u; k < 3u; k++) {
            CHECK(urdos_aes_cbc(&keys[16u * k], 16u, false, &sn[4], 16u, want));
            memcpy(&keys[16u * k], want, 16u);
        }
        CHECK(ssd_keys(0x31u, 0x88u, keys, 16u));
    }
    probe_div(0x88u, 0x31u, AES_KEYS2, 16u);
    /* Mode '02' with triple DES ('80') at an SCP80 version. */
    CHECK_EQ_U(store(0x02u, 0x00u, 0x81u, 0x01u, 0x80u, DES_KEYS), URDOS_SW_OK);
    {
        uint8_t sn[20];
        uint8_t des[48];
        uint8_t want[48];
        unsigned k;

        /* "DES3(KENC)[8 MSB byte SE SN] || DES3(KENC)[8 LSB byte SE SN]", by the card's TDEA; Python checks it apart. */
        CHECK_EQ_U(hex_bytes(SEMS_K47_SERIAL, sn, sizeof(sn)), 20u);
        CHECK_EQ_U(hex_bytes(DES_KEYS, des, sizeof(des)), 48u);
        for (k = 0u; k < 3u; k++) {
            CHECK(urdos_tdea_block(&des[16u * k], 16u, false, &sn[4], &want[16u * k]));
            CHECK(urdos_tdea_block(&des[16u * k], 16u, false, &sn[12], &want[16u * k + 8u]));
        }
        CHECK(ssd_keys(0x01u, 0x80u, want, 16u));
    }
    probe_div(0x80u, 0x01u, DES_KEYS, 16u);
    /* Mode '01' replacing '30' (P1 '30', C-DATA's KVN '30'). */
    CHECK_EQ_U(store(0x01u, 0x30u, 0x81u, 0x30u, 0x88u, AES_KEYS2), URDOS_SW_OK);
    CHECK_EQ_U(hex_bytes(AES_KEYS2, keys, sizeof(keys)), 48u);
    CHECK(ssd_keys(0x30u, 0x88u, keys, 16u));
    /* '6A88' of Table 7-33: P1 naming a key set the SD does not have. Of Table 7-1 ("Wrong SEMS command data"): C-DATA's
     * KVN not P1's, a new one that is there, a version that is none of a key set, DAP's; the Mode; P1 b8; P2; the key type;
     * the key lengths of the type; triple DES keys that collapse. */
    CHECK_EQ_U(store(0x01u, 0x32u, 0x81u, 0x32u, 0x88u, AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x01u, 0x30u, 0x81u, 0x31u, 0x88u, AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x01u, 0x00u, 0x81u, 0x30u, 0x88u, AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x01u, 0x00u, 0x81u, 0x7Fu, 0x88u, AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x01u, 0x00u, 0x81u, 0x11u, 0x88u, AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x03u, 0x00u, 0x81u, 0x32u, 0x88u, AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x00u, 0x00u, 0x81u, 0x32u, 0x88u, AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x01u, 0x80u, 0x81u, 0x32u, 0x88u, AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x01u, 0x00u, 0x01u, 0x32u, 0x88u, AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x01u, 0x00u, 0x82u, 0x32u, 0x88u, AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x01u, 0x00u, 0x81u, 0x02u, 0x82u, DES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x01u, 0x00u, 0x81u, 0x32u, 0x99u, AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x01u, 0x00u, 0x81u, 0x32u, 0x88u, "4041424344454647" "5051525354555657" "6061626364656667"),
               URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x01u, 0x00u, 0x81u, 0x02u, 0x80u, AES_KEYS AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(store(0x01u, 0x00u, 0x81u, 0x02u, 0x80u, "0123456789ABCDEF0123456789ABCDEF" "1032547698BADCFEEFCDAB8967452301"
                                                         "02468ACE13579BDF2468ACE013579BDF"),
               URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK(!ssd_has(0x32u) && !ssd_has(0x02u) && !ssd_has(0x7Fu));
    /* Triple DES where the card keeps none (an SCP03 version): the key writer's '6A80'. */
    CHECK_EQ_U(store(0x01u, 0x00u, 0x81u, 0x32u, 0x80u, DES_KEYS), URDOS_SW_INCORRECT_DATA);
    CHECK(!ssd_has(0x32u));
    /* '6A80': the lengths of Table 7-32 and of C-DATA. */
    CHECK_EQ_U(store(0x01u, 0x00u, 0x81u, 0x32u, 0x88u, "4041424344454647484940414243444546474849404142434445464748494041424344454647"),
               URDOS_SW_INCORRECT_DATA);
    n = store_key(v, 0x01u, 0x00u, 0x81u, 0x32u, 0x88u, AES_KEYS);
    installed_ssd();
    CHECK_EQ_U(ex_tv(0x5Bu, v, n - 1u), URDOS_SW_INCORRECT_DATA);
    v[n] = 0x00u;
    installed_ssd();
    CHECK_EQ_U(ex_tv(0x5Bu, v, n + 1u), URDOS_SW_INCORRECT_DATA);
    n = store_key(v, 0x01u, 0x00u, 0x81u, 0x32u, 0x88u, AES_KEYS);
    v[n - 49u - 2u] = 0x02u; /* the Key type length */
    installed_ssd();
    CHECK_EQ_U(ex_tv(0x5Bu, v, n), URDOS_SW_INCORRECT_DATA);
    n = store_key(v, 0x01u, 0x00u, 0x81u, 0x32u, 0x88u, AES_KEYS);
    v[n - 49u] = 0x2Du; /* the Key Data Value's length: 45, three keys of 15, not the 48 there */
    installed_ssd();
    CHECK_EQ_U(ex_tv(0x5Bu, v, n), URDOS_SW_INCORRECT_DATA);
    n = store_key(v, 0x01u, 0x00u, 0x81u, 0x32u, 0x88u, AES_KEYS);
    v[2] = 0x04u; /* the parent's AID: four octets */
    installed_ssd();
    CHECK_EQ_U(ex_tv(0x5Bu, v, n), URDOS_SW_INCORRECT_DATA);
    n = store_key(v, 0x01u, 0x00u, 0x81u, 0x32u, 0x88u, AES_KEYS);
    v[14] = 0x11u; /* the SSD's AID: seventeen octets */
    installed_ssd();
    CHECK_EQ_U(ex_tv(0x5Bu, v, n), URDOS_SW_INCORRECT_DATA);
    installed_ssd();
    CHECK_EQ_U(ex("5B00"), URDOS_SW_INCORRECT_DATA);
    n = store_key(v, 0x01u, 0x00u, 0x81u, 0x32u, 0x88u, AES_KEYS);
    installed_ssd();
    CHECK_EQ_U(ex_tv(0x5Bu, v, 14u), URDOS_SW_INCORRECT_DATA);
    CHECK(!ssd_has(0x32u));
    session_end();
    /* An SSD with Authorized Management: '6985'. Without the SE serial number, mode '02': '6985'; mode '01' needs none. */
    k47_card(K47_CERT);
    ssd_place(0x40u);
    open_session();
    CHECK_EQ_U(store(0x01u, 0x00u, 0x81u, 0x30u, 0x88u, AES_KEYS), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    session_end();
    k47_card(K47_CERT | K47_SSD);
    open_session();
    cert_gone();
    CHECK_EQ_U(store(0x02u, 0x00u, 0x81u, 0x30u, 0x88u, AES_KEYS), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(store(0x01u, 0x00u, 0x81u, 0x30u, 0x88u, AES_KEYS), URDOS_SW_OK);
    session_end();
    printf("sems k47: SEMS_STORE_KEY in both modes (AES, triple DES), the replacement, each refusal of Tables 7-1 and 7-33\n");
}

/* ---- SEMS_PULL_KEY_GP (clauses 7.12, 7.13) ---- */

/* Scenario #1's 'A6' of Table 7-24: mode '01', one base key '5C', type '80' of 16 octets, KID '01', KVN '01'. */
#define CRT1 "A612" "900101" "95015C" "800180" "810110" "820101" "830101"

/* Table 7-23 after Command Control: the KVN and AID of the ascendant SD, the SSD's AID, 'A6', '7F49'. */
static size_t gp_data(uint8_t *d, const char *crt_hex, const uint8_t *pk, size_t pk_len)
{
    size_t at = 0u;

    d[at++] = 0x30u;
    at += hex_bytes(ISDA_LV, &d[at], 17u);
    at += hex_bytes(SSD_LV, &d[at], 17u);
    at += hex_bytes(crt_hex, &d[at], 140u);
    memcpy(&d[at], pk, pk_len);
    return at + pk_len;
}

/* '7F49' of Table 7-26: '81' the modulus of `n_len`, '82' the exponent of `e_len` (65537 in three octets, or 3). */
static size_t rsa_pk(uint8_t *pk, const char *n_hex, size_t n_len, size_t e_len)
{
    size_t inner = 4u + n_len + 2u + e_len;
    size_t at = 0u;

    pk[at++] = 0x7Fu;
    pk[at++] = 0x49u;
    pk[at++] = 0x82u;
    pk[at++] = (uint8_t)(inner >> 8);
    pk[at++] = (uint8_t)inner;
    pk[at++] = 0x81u;
    pk[at++] = 0x82u;
    pk[at++] = (uint8_t)(n_len >> 8);
    pk[at++] = (uint8_t)n_len;
    CHECK_EQ_U(hex_bytes(n_hex, &pk[at], n_len), n_len);
    at += n_len;
    pk[at++] = 0x82u;
    pk[at++] = (uint8_t)e_len;
    if (e_len == 3u) {
        memcpy(&pk[at], "\x01\x00\x01", 3u);
    } else {
        memset(&pk[at], 0, e_len);
        pk[at + e_len - 1u] = 0x03u;
    }
    return at + e_len;
}

/* SEMS_PULL_KEY_GP of `data`: Command Control '00' (MORE) for each part of `part` octets, '01' (LAST) for the rest. */
static unsigned pull_gp_cc(const uint8_t *data, size_t len, size_t part, uint8_t last_cc);

static unsigned pull_gp(const uint8_t *data, size_t len, size_t part)
{
    return pull_gp_cc(data, len, part, 0x01u);
}

static unsigned pull_gp_cc(const uint8_t *data, size_t len, size_t part, uint8_t last_cc)
{
    uint8_t v[260];
    size_t at = 0u;
    unsigned sw = URDOS_SW_OK;

    while (sw == URDOS_SW_OK) {
        size_t n = len - at > part ? part : len - at;
        bool last = at + n == len;

        v[0] = 0x00u;
        v[1] = last ? last_cc : 0x00u;
        memcpy(&v[2], &data[at], n);
        sw = ex_tv(0x5Du, v, 2u + n);
        at += n;
        if (last) {
            break;
        }
        CHECK_EQ_U(got, 0u);
    }
    return sw;
}

/* The response of the command and the SEMS_PULL_KEY_GP of length 0 after it, 245 octets at a time, into `all`. */
static size_t response_whole(uint8_t *all, size_t room)
{
    size_t total = 0u;
    unsigned rounds;

    for (rounds = 0u; rounds < 8u; rounds++) {
        if (total + got > room) {
            CHECK(false);
            return total;
        }
        memcpy(&all[total], resp, got);
        total += got;
        if (got == 0u) {
            break;
        }
        CHECK(got <= 245u);
        CHECK_EQ_U(ex("5D"), URDOS_SW_OK);
    }
    return total;
}

static uint8_t gp_in[700];
static bool gp1_probed;
static uint8_t gp_pk[300];
static uint8_t gp_out[700];

static unsigned scenario1_with(const char *crt_hex)
{
    size_t pk = rsa_pk(gp_pk, SEMS_K47_SP_N, 256u, 3u);
    size_t n = gp_data(gp_in, crt_hex, gp_pk, pk);

    installed_ssd();
    return pull_gp(gp_in, n, 160u);
}

/* Table 7-28 read back with the card's RSA: the signature by PK.CASD.AUT over the Remainder Data, the RGK by SK.SP.ENC.S1. */
static void scenario1_check(const uint8_t *r, size_t len)
{
    uint8_t n[256];
    uint8_t hash[32];
    uint8_t rgk[256];
    uint8_t p[128];
    uint8_t q[128];
    uint8_t pq[128];
    uint8_t dp[128];
    uint8_t dq[128];
    size_t rgk_len = 0u;
    urdos_rsa_crt_key sp;
    urdos_sd_keyset set;
    const uint8_t *rem = &r[262];
    size_t rem_len = len >= 262u ? len - 262u : 0u;

    CHECK(len == 3u + 256u + 3u + 1u + 9u + 1u + 18u + 3u + 256u);
    CHECK(r[0] == 0x82u && r[1] == 0x01u && r[2] == 0x00u);
    CHECK(r[259] == 0x82u && r[260] == (uint8_t)(rem_len >> 8) && r[261] == (uint8_t)rem_len);
    if (len != 3u + 256u + 3u + 1u + 9u + 1u + 18u + 3u + 256u) {
        return;
    }
    /* Amd A Table 3-20 as the Remainder Data: the SD's AID, 'A6''s content, the enciphered RGK. */
    {
        uint8_t ssd[9];
        uint8_t crt[20];

        CHECK_EQ_U(hex_bytes(SEMS_K41_SSD, ssd, sizeof(ssd)), 9u);
        CHECK_EQ_U(hex_bytes(CRT1, crt, sizeof(crt)), 20u);
        CHECK(rem[0] == 9u && memcmp(&rem[1], ssd, 9u) == 0);
        CHECK(rem[10] == 18u && memcmp(&rem[11], &crt[2], 18u) == 0);
        CHECK(rem[29] == 0x82u && rem[30] == 0x01u && rem[31] == 0x00u);
    }
    CHECK_EQ_U(hex_bytes(SEMS_K47_AUT_N, n, sizeof(n)), 256u);
    CHECK(urdos_sha256(rem, rem_len, hash));
    CHECK(urdos_rsa_check(n, 256u, (const uint8_t *)"\x01\x00\x01", 3u, URDOS_DIGEST_SHA256, true, 32, hash, 32u, &r[3], 256u));
    CHECK_EQ_U(hex_bytes(SEMS_K47_SP_P, p, 128u), 128u);
    CHECK_EQ_U(hex_bytes(SEMS_K47_SP_Q, q, 128u), 128u);
    CHECK_EQ_U(hex_bytes(SEMS_K47_SP_PQ, pq, 128u), 128u);
    CHECK_EQ_U(hex_bytes(SEMS_K47_SP_DP, dp, 128u), 128u);
    CHECK_EQ_U(hex_bytes(SEMS_K47_SP_DQ, dq, 128u), 128u);
    sp.p = p;
    sp.q = q;
    sp.pq = pq;
    sp.dp = dp;
    sp.dq = dq;
    sp.half = 128u;
    CHECK(urdos_rsa_decrypt(URDOS_RSA_SCHEME_2, &sp, urdos_isdr_blind, &card, &rem[32], 256u, rgk, sizeof(rgk), &rgk_len));
    CHECK_EQ_U(rgk_len, 16u);
    /* The RGK is the SSD's key '01' of key set '01', a triple DES key (type '80'). */
    CHECK(urdos_sd_keyset_read(&card.platform->fs, SSD_AT, 0x01u, &set));
    CHECK(set.keys[0].type == 0x80u && set.keys[0].len == 16u && memcmp(set.keys[0].data, rgk, 16u) == 0);
    CHECK(set.keys[1].type == 0u && set.keys[2].type == 0u);
    /* The first response is the one the probe carries ("gp1 response"); its RGK with it. */
    if (!gp1_probed) {
        probe_hex("gp1 rgk", set.keys[0].data, 16u);
        gp1_probed = true;
    }
    urdos_wipe(&set, sizeof(set));
    urdos_wipe(rgk, sizeof(rgk));
}

static void test_k47_pull_key_gp1(void)
{
    size_t len;
    size_t pk;
    size_t n;

    k47_card(K47_CERT | K47_CASD | K47_SSD);
    open_session();
    /* Table 7-31 '6985': the form of length 0 with no SEMS_PULL_KEY_GP before it. */
    CHECK_EQ_U(ex("5D"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* Table 7-30 '6985': no SEMS_INSTALL_FOR_INSTALL, SEMS_PULL_KEY or SEMS_PULL_KEY_GP before it. */
    pk = rsa_pk(gp_pk, SEMS_K47_SP_N, 256u, 3u);
    n = gp_data(gp_in, CRT1, gp_pk, pk);
    CHECK_EQ_U(pull_gp(gp_in, n, 160u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* The whole: in two commands, the response in three and an empty fourth. */
    CHECK_EQ_U(scenario1_with(CRT1), URDOS_SW_OK);
    CHECK_EQ_U(got, 245u);
    len = response_whole(gp_out, sizeof(gp_out));
    probe_hex("gp1 response", gp_out, len);
    scenario1_check(gp_out, len);
    /* After the last part, again: nothing, '9000' (clause 7.13.1). Another command between: '6985' (Table 7-31). */
    CHECK_EQ_U(ex("5D"), URDOS_SW_OK);
    CHECK_EQ_U(got, 0u);
    CHECK_EQ_U(ex("5800"), URDOS_SW_OK);
    CHECK_EQ_U(ex("5D"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* Page 95: "If the indicated key set already exists, then it shall be replaced": a second RGK in '01'. */
    {
        urdos_sd_keyset before;

        CHECK(urdos_sd_keyset_read(&card.platform->fs, SSD_AT, 0x01u, &before));
        CHECK_EQ_U(scenario1_with(CRT1), URDOS_SW_OK);
        len = response_whole(gp_out, sizeof(gp_out));
        scenario1_check(gp_out, len);
        CHECK(!ssd_keys(0x01u, 0x80u, before.keys[0].data, 16u));
        urdos_wipe(&before, sizeof(before));
    }
    /* Key set '01' with three keys (SEMS_STORE_KEY), then SEMS_PULL_KEY_GP into it: replaced whole, the RGK its one key. */
    CHECK_EQ_U(store(0x01u, 0x01u, 0x81u, 0x01u, 0x80u, DES_KEYS), URDOS_SW_OK);
    {
        uint8_t des[48];

        CHECK_EQ_U(hex_bytes(DES_KEYS, des, sizeof(des)), 48u);
        CHECK(ssd_keys(0x01u, 0x80u, des, 16u));
    }
    CHECK_EQ_U(scenario1_with(CRT1), URDOS_SW_OK);
    len = response_whole(gp_out, sizeof(gp_out));
    scenario1_check(gp_out, len);
    /* A MORE then another command: what was gathered is dropped, the LAST alone is "previous command" '6985'. */
    installed_ssd();
    gp_in[0] = 0x00u;
    gp_in[1] = 0x00u;
    CHECK_EQ_U(ex_tv(0x5Du, gp_in, 40u), URDOS_SW_OK);
    CHECK_EQ_U(ex("5800"), URDOS_SW_OK);
    CHECK_EQ_U(ex("5D" "000130"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    session_end();
    printf("sems k47: SEMS_PULL_KEY_GP scenario #1 in two commands, its 550 octets in 245, 245 and 60, verified, the RGK replaced\n");
}

/* Each '6A80' of Table 7-30 by its own 'A6' or '7F49'; '6985' for an SSD that is not the one installed. */
static void test_k47_pull_key_gp1_refusals(void)
{
    static const char *const crt_bad[] = {
        "A612" "900101" "950110" "800180" "810110" "820101" "830101",   /* '95' not '5C' */
        "A615" "900101" "95015C" "960101" "800180" "810110" "820101" "830101", /* '96' not '00' */
        "A616" "900101" "95015C" "800180" "810110" "820101" "830101" "84021234", /* '84' in mode 1 */
        "A615" "900101" "95015C" "800180" "810110" "820101" "830101" "910101",   /* '91' not 0 */
        "A612" "900101" "95015C" "800182" "810110" "820101" "830101",   /* '82' SCP02 (UD-16) */
        "A612" "900101" "95015C" "800188" "810110" "820101" "830101",   /* '88' not mode 1's */
        "A612" "900101" "95015C" "800180" "810118" "820101" "830101",   /* 24 octets: not an RGK */
        "A612" "900101" "95015C" "800180" "810110" "820101" "830130",   /* KVN '30': no triple DES key set there */
        "A612" "900101" "95015C" "800180" "810110" "820104" "830101",   /* KID '04' */
        "A60F" "900101" "95015C" "800180" "820101" "830101",            /* '81' missing */
        "A615" "900101" "95015C" "800180" "810110" "820101" "830101" "830101", /* '83' twice */
        "A615" "900101" "95015C" "800180" "810110" "820101" "830101" "870101", /* a tag of no row */
        "A613" "900101" "95025C5C" "800180" "810110" "820101" "830101", /* '95' of two octets */
        "A613" "90020101" "95015C" "800180" "810110" "820101" "830101", /* '90' of two octets in mode 1 */
        "A612" "900102" "95015C" "800180" "810110" "820101" "830101",   /* mode '02' */
        "A612" "900101" "95015C" "800180" "810110" "820101" "8301",     /* 'A6' cut short */
        "A712" "900101" "95015C" "800180" "810110" "820101" "830101",   /* 'A7' for 'A6' */
        "A60F" "95015C" "800180" "810110" "820101" "830101",            /* '90' missing */
    };
    size_t pk;
    size_t n;
    unsigned i;

    k47_card(K47_CERT | K47_CASD | K47_SSD);
    open_session();
    for (i = 0u; i < sizeof(crt_bad) / sizeof(crt_bad[0]); i++) {
        unsigned sw = scenario1_with(crt_bad[i]);

        if (sw != URDOS_SW_INCORRECT_DATA) {
            printf("sems k47: 'A6' %u answered %04X\n", i, sw);
            CHECK(false);
        }
    }
    CHECK(!ssd_has(0x01u));
    /* '7F49': a modulus of 1024 bits, an exponent of two octets, a member it has no row for, octets after it. */
    pk = rsa_pk(gp_pk, SEMS_K47_SP_N, 128u, 3u);
    n = gp_data(gp_in, CRT1, gp_pk, pk);
    installed_ssd();
    CHECK_EQ_U(pull_gp(gp_in, n, 160u), URDOS_SW_INCORRECT_DATA);
    pk = rsa_pk(gp_pk, SEMS_K47_SP_N, 256u, 2u);
    gp_pk[pk - 2u] = 0x01u; /* 257: odd and minimal, refused by its length alone */
    gp_pk[pk - 1u] = 0x01u;
    n = gp_data(gp_in, CRT1, gp_pk, pk);
    installed_ssd();
    CHECK_EQ_U(pull_gp(gp_in, n, 160u), URDOS_SW_INCORRECT_DATA);
    pk = rsa_pk(gp_pk, SEMS_K47_SP_N, 256u, 3u);
    gp_pk[4] = (uint8_t)(gp_pk[4] + 3u);
    memcpy(&gp_pk[pk], "\x83\x01\x00", 3u);
    n = gp_data(gp_in, CRT1, gp_pk, pk + 3u);
    installed_ssd();
    CHECK_EQ_U(pull_gp(gp_in, n, 160u), URDOS_SW_INCORRECT_DATA);
    pk = rsa_pk(gp_pk, SEMS_K47_SP_N, 256u, 3u);
    n = gp_data(gp_in, CRT1, gp_pk, pk);
    gp_in[n] = 0x00u;
    installed_ssd();
    CHECK_EQ_U(pull_gp(gp_in, n + 1u, 160u), URDOS_SW_INCORRECT_DATA);
    /* An even exponent: "RSA Public key is incorrectly formatted". */
    pk = rsa_pk(gp_pk, SEMS_K47_SP_N, 256u, 1u);
    gp_pk[pk - 1u] = 0x02u;
    n = gp_data(gp_in, CRT1, gp_pk, pk);
    installed_ssd();
    CHECK_EQ_U(pull_gp(gp_in, n, 160u), URDOS_SW_INCORRECT_DATA);
    /* '7F48' for '7F49'; '7F49' without the modulus; without the exponent. */
    pk = rsa_pk(gp_pk, SEMS_K47_SP_N, 256u, 3u);
    gp_pk[1] = 0x48u;
    n = gp_data(gp_in, CRT1, gp_pk, pk);
    installed_ssd();
    CHECK_EQ_U(pull_gp(gp_in, n, 160u), URDOS_SW_INCORRECT_DATA);
    {
        static const uint8_t exponent_only[] = { 0x7Fu, 0x49u, 0x05u, 0x82u, 0x03u, 0x01u, 0x00u, 0x01u };

        n = gp_data(gp_in, CRT1, exponent_only, sizeof(exponent_only));
        installed_ssd();
        CHECK_EQ_U(pull_gp(gp_in, n, 160u), URDOS_SW_INCORRECT_DATA);
    }
    pk = rsa_pk(gp_pk, SEMS_K47_SP_N, 256u, 3u);
    pk -= 5u; /* '82' 03 01 00 01 off the end */
    gp_pk[4] = (uint8_t)(gp_pk[4] - 5u);
    n = gp_data(gp_in, CRT1, gp_pk, pk);
    installed_ssd();
    CHECK_EQ_U(pull_gp(gp_in, n, 160u), URDOS_SW_INCORRECT_DATA);
    /* The last part with Command Control '02': "Wrong SEMS command data"? Table 7-23 has '00' and '01' alone: '6A80'. */
    pk = rsa_pk(gp_pk, SEMS_K47_SP_N, 256u, 3u);
    n = gp_data(gp_in, CRT1, gp_pk, pk);
    installed_ssd();
    CHECK_EQ_U(pull_gp_cc(gp_in, n, 160u, 0x02u), URDOS_SW_INCORRECT_DATA);
    /* A MORE, then the form of length 0: no response to send ('6985', clause 7.13.2). */
    installed_ssd();
    gp_in[0] = 0x00u;
    gp_in[1] = 0x00u;
    CHECK_EQ_U(ex_tv(0x5Du, gp_in, 40u), URDOS_SW_OK);
    CHECK_EQ_U(ex("5D"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* An exponent of 3: a key, the command goes through. */
    pk = rsa_pk(gp_pk, SEMS_K47_SP_N, 256u, 1u);
    n = gp_data(gp_in, CRT1, gp_pk, pk);
    installed_ssd();
    CHECK_EQ_U(pull_gp(gp_in, n, 160u), URDOS_SW_OK);
    /* Command Control other than '00' and '01'; a command of two octets; more than the card gathers. */
    CHECK_EQ_U(ex("5D" "000230"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("5D" "0001"), URDOS_SW_INCORRECT_DATA);
    installed_ssd();
    memset(gp_in, 0x30, 200u);
    gp_in[0] = 0x00u;
    gp_in[1] = 0x00u;
    for (i = 0u; i < 3u; i++) {
        CHECK_EQ_U(ex_tv(0x5Du, gp_in, 200u), URDOS_SW_OK);
    }
    CHECK_EQ_U(ex_tv(0x5Du, gp_in, 200u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(card.sems.gp_len, 0u);
    /* The SSD AID of the data not the one installed: '6985'. */
    n = gp_data(gp_in, CRT1, gp_pk, rsa_pk(gp_pk, SEMS_K47_SP_N, 256u, 3u));
    gp_in[1u + 11u + 9u] ^= 0x01u;
    installed_ssd();
    CHECK_EQ_U(pull_gp(gp_in, n, 160u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    session_end();
    /* Clause 7.12.2: no SK.CASD.AUT ('6985', "Private key has not been personalized"), or one of 1024 bits; no CASD. */
    k47_card(K47_CERT | K47_ECKA | K47_SSD);
    open_session();
    CHECK_EQ_U(scenario1_with(CRT1), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    session_end();
    k47_card(K47_CERT | K47_CASD_1024 | K47_SSD);
    open_session();
    CHECK_EQ_U(scenario1_with(CRT1), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    session_end();
    k47_card(K47_CERT | K47_SSD);
    open_session();
    CHECK_EQ_U(scenario1_with(CRT1), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK(!ssd_has(0x01u));
    session_end();
    printf("sems k47: SEMS_PULL_KEY_GP scenario #1 refused for %u forms of 'A6', four of '7F49', Command Control, the gathering's end, "
           "another SSD, SK.CASD.AUT absent, short, no CASD\n",
           (unsigned)(sizeof(crt_bad) / sizeof(crt_bad[0])));
}

/* Scenario #3 through the CASD's key agreement (Amd A clause 3.5.4) with tests/vectors/casd.inc's case D. */
static unsigned scenario3_with(const char *crt_hex, const char *epk_hex, size_t epk_len)
{
    uint8_t pk[80];
    size_t n;

    pk[0] = 0x7Fu;
    pk[1] = 0x49u;
    pk[2] = (uint8_t)epk_len;
    CHECK_EQ_U(hex_bytes(epk_hex, &pk[3], epk_len), epk_len);
    n = gp_data(gp_in, crt_hex, pk, 3u + epk_len);
    installed_ssd();
    return pull_gp(gp_in, n, 160u);
}

static void test_k47_pull_key_gp3(void)
{
    uint8_t want[48];
    uint8_t receipt[16];

    k47_card(K47_CERT | K47_ECKA | K47_SSD);
    open_session();
    CHECK_EQ_U(scenario3_with(CASD_D_CRT, CASD_D_EPK, 65u), URDOS_SW_OK);
    CHECK_EQ_U(hex_bytes(CASD_D_RECEIPT, receipt, sizeof(receipt)), 16u);
    CHECK(got == 18u && resp[0] == 0x86u && resp[1] == 0x10u && memcmp(&resp[2], receipt, 16u) == 0);
    CHECK_EQ_U(hex_bytes(CASD_D_KEYS, want, sizeof(want)), 48u);
    CHECK(ssd_keys(0x02u, 0x88u, want, 16u));
    CHECK_EQ_U(ex("5D"), URDOS_SW_OK);
    CHECK_EQ_U(got, 0u);
    /* Table 7-30 '6A80': b1 0 (case G, A480 (4)); '95' '5C'; '90' of one octet; an RFU bit; the point's length and form. */
    CHECK_EQ_U(scenario3_with(CASD_G_CRT, CASD_G_EPK, 65u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(scenario3_with("A6179002030195015C80018881011083010291050000000009", CASD_D_EPK, 65u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(scenario3_with("A616900103950110800188810110830102910500000000 09", CASD_D_EPK, 65u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(scenario3_with("A6179002038195011080018881011083010291050000000009", CASD_D_EPK, 65u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(scenario3_with(CASD_D_CRT, CASD_D_EPK, 64u), URDOS_SW_INCORRECT_DATA);
    {
        char epk[131];

        memcpy(epk, CASD_D_EPK, 131u);
        epk[1] = '2';
        CHECK_EQ_U(scenario3_with(CASD_D_CRT, epk, 65u), URDOS_SW_INCORRECT_DATA);
    }
    /* Amd A Table 3-17 as the CASD reads it (key type '80' or '82' in mode 3: UD-16): the CASD's '6A80'. */
    CHECK_EQ_U(scenario3_with("A6179002030195011080018081011083010291050000000009", CASD_D_EPK, 65u), URDOS_SW_INCORRECT_DATA);
    session_end();
    /* No SK.CASD.ECKA ('6985'); no CASD. */
    k47_card(K47_CERT | K47_CASD | K47_SSD);
    open_session();
    CHECK_EQ_U(scenario3_with(CASD_D_CRT, CASD_D_EPK, 65u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    session_end();
    k47_card(K47_CERT | K47_SSD);
    open_session();
    CHECK_EQ_U(scenario3_with(CASD_D_CRT, CASD_D_EPK, 65u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK(!ssd_has(0x02u));
    session_end();
    printf("sems k47: SEMS_PULL_KEY_GP scenario #3 with Amd A case D (receipt, keys), refused for b1 0, '95', '90', RFU, the point, "
           "the key type, no SK.CASD.ECKA, no CASD\n");
}

/* ---- SEMS_BEGIN_MANAGE_ELF_UPGRADE and SEMS_END_MANAGE_ELF_UPGRADE (clauses 7.19, 7.20) ---- */

#define UPG_HEX "F05572644F535455"
#define UNKNOWN_ELF "F0454C460001"

/* Table 7-44: RFU, the ELF AID, the version (2), Action, the List (its count and LVs, as hex). */
static unsigned begin_elf(const char *elf_hex, uint8_t major, uint8_t minor, uint8_t action, const char *list_hex)
{
    char h[200];

    snprintf(h, sizeof(h), "5E00%02X%s02%02X%02X%02X%s", (unsigned)(strlen(elf_hex) / 2u), elf_hex, major, minor, action, list_hex);
    return ex(h);
}

static void test_k47_elf_block(void)
{
    urdos_load_file_record e;
    uint8_t aid[16];
    uint8_t aid_len;
    uint8_t major;
    uint8_t minor;

    k47_card(K47_CERT | K47_OBJECTS);
    open_session();
    aid_len = (uint8_t)hex_bytes(SEMS_K41_ELF, aid, sizeof(aid));
    CHECK(urdos_sems_load_file_find(&card, aid, aid_len, &e));
    major = e.major;
    minor = e.minor;
    /* The ELF Upgrade Process switched off: Table 6-8 '6F12' for both. */
    urdos_elf_upgrade_switch(false);
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x02u, "00"), URDOS_SEMS_SW_NOT_SUPPORTED);
    CHECK_EQ_U(ex("5F"), URDOS_SEMS_SW_NOT_SUPPORTED);
    urdos_elf_upgrade_switch(true);
    /* Table 7-44's form ('6A80'): no AID, one of four octets, the version's length 3, the List shorter than its count, more. */
    CHECK_EQ_U(ex("5E" "00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(begin_elf("F0454C46", 0x7Fu, 0x00u, 0x02u, "00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("5E" "00" "08" SEMS_K41_ELF "03"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("5E" "00" "08" SEMS_K41_ELF "027F00" "02" "00" "00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("5E" "00" "08" SEMS_K41_ELF "037F00" "02" "00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x02u, "02" "08" SEMS_K41_ELF), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x02u, "00" "00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x02u, "01" "04F0454C46"), URDOS_SW_INCORRECT_DATA);
    /* Table 7-43: Action '00' and an RFU bit: "Wrong SEMS command data" ('6A88'). */
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x00u, "00"), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x06u, "00"), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    /* Table 7-45 '6A88': the ELF of the version not on the card; one of the List not on it. */
    CHECK_EQ_U(begin_elf(UNKNOWN_ELF, 0x7Fu, 0x00u, 0x02u, "00"), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x02u, "01" "06" UNKNOWN_ELF), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    /* '6985': the preloaded ELF in the List without '4D' b3, with '4D' for another privilege; with b3 it opens. */
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x02u, "01" "08" SEMS_K41_ELF), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    rights_set("5315" "48080001000200030004" "4D0908" SEMS_K41_ELF);
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x02u, "01" "08" SEMS_K41_ELF), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    rights_set("5315" "48080001000200030004" "4D0904" SEMS_K41_ELF);
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x02u, "01" "08" SEMS_K41_ELF), URDOS_SW_OK);
    CHECK_EQ_U(card.sems.elf_block, (uint8_t)URDOS_SEMS_ELF_EXECUTE);
    /* Clause 7.19.2: no nesting with itself, nor with SEMS_BEGIN_PERSO either way ('6985'). */
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x02u, "00"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("4E" "0009" SEMS_K41_APP), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("5F" "00"), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ex("5F"), URDOS_SW_OK);
    CHECK_EQ_U(card.sems.elf_block, (uint8_t)URDOS_SEMS_ELF_NONE);
    CHECK_EQ_U(ex("5F"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("4E" "0009" SEMS_K41_APP), URDOS_SW_OK);
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x02u, "00"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("4F"), URDOS_SW_OK);
    /* An ELF loaded by a script of another holder in the List: '6985' (a '4D' b3 for it would let it pass, clause 7.7.2). */
    {
        urdos_sems_owner o;

        memset(&o, 0, sizeof(o));
        o.aid_len = aid_len;
        memcpy(o.aid, aid, aid_len);
        o.what = (uint8_t)URDOS_SEMS_OWNED_ELF;
        memcpy(o.holder, card.sems.holder, URDOS_SEMS_HOLDER_LEN);
        o.holder[0] ^= 0x01u;
        work_begins();
        CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &o), URDOS_SW_OK);
        work_ends();
        rights_set("530A" "48080001000200030004");
        CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x02u, "01" "08" SEMS_K41_ELF), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        /* The holder's own: it passes. */
        memcpy(o.holder, card.sems.holder, URDOS_SEMS_HOLDER_LEN);
        work_begins();
        CHECK(urdos_sems_owner_drop(&card.platform->fs, aid, aid_len));
        CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &o), URDOS_SW_OK);
        work_ends();
        CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x02u, "01" "08" SEMS_K41_ELF), URDOS_SW_OK);
        CHECK_EQ_U(ex("5F"), URDOS_SW_OK);
        work_begins();
        CHECK(urdos_sems_owner_drop(&card.platform->fs, aid, aid_len));
        work_ends();
    }
    /* Table 7-43 at the version on the card and at a lower one: INTERRUPT '6985'; IGNORE: the MANAGE ELF UPGRADE ignored. */
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, major, minor, 0x03u, "00"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x00u, 0x00u, 0x03u, "00"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, major, minor, 0x01u, "00"), URDOS_SW_OK);
    CHECK_EQ_U(card.sems.elf_block, (uint8_t)URDOS_SEMS_ELF_IGNORE);
    CHECK_EQ_U(ex("4A00" "80EA01000A" "A1084F06" UNKNOWN_ELF), URDOS_SW_OK);
    CHECK(got == 0u && tsw == 0u);
    CHECK_EQ_U(ex("4A00" "80EA080000"), URDOS_SW_OK);
    CHECK(got == 0u && tsw == 0u);
    CHECK_EQ_U(ex("5F"), URDOS_SW_OK);
    /* EXECUTE at the same version: the [start] right after SEMS_BEGIN_MANAGE_ELF_UPGRADE reaches the Target, whose
     * answer is in '44' (the ELF no request can name: '6A88', Amd H page 11); not right after it: '6985' (clause 7.4.2). */
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, major, minor, 0x02u, "00"), URDOS_SW_OK);
    CHECK_EQ_U(card.sems.elf_block, (uint8_t)URDOS_SEMS_ELF_EXECUTE);
    CHECK_EQ_U(ex("4A00" "80EA01000A" "A1084F06" UNKNOWN_ELF), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(ex("4A00" "80EA01000A" "A1084F06" UNKNOWN_ELF), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* A [status] in the block goes to the Target at any time (clause 3.3): NO_UPGRADE_SESSION. */
    CHECK_EQ_U(ex("4A00" "80EA080000"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK_EQ_U(ex("5F"), URDOS_SW_OK);
    /* A [start] expecting more that the Target refuses: the next [start] is not its continuation ('6985'). */
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x02u, "00"), URDOS_SW_OK);
    CHECK_EQ_U(ex("4A00" "80EA11000A" "A1084F06" UNKNOWN_ELF), URDOS_SW_OK);
    CHECK(tsw != 0u && tsw != URDOS_SW_OK);
    CHECK(!card.sems.elf_start_more);
    CHECK_EQ_U(ex("4A00" "80EA11000C" "A10A4F08" SEMS_K41_ELF), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("5F"), URDOS_SW_OK);
    /* Outside a block: a [start] '6985'. More [start]s of one session (P1 b5): each after the one before it. */
    CHECK_EQ_U(ex("4A00" "80EA01000A" "A1084F06" UNKNOWN_ELF), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x01u, "00"), URDOS_SW_OK);
    CHECK_EQ_U(ex("4A00" "80EA11000C" "A10A4F08" SEMS_K41_ELF), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK(card.sems.elf_start_more);
    CHECK_EQ_U(ex("4A00" "80EA11000C" "A10A4F08" SEMS_K41_ELF), URDOS_SW_OK);
    CHECK(tsw != 0u);
    CHECK_EQ_U(ex("5F"), URDOS_SW_OK);
    /* Another command to the Target between two [start]s: the next is not a continuation. */
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x01u, "00"), URDOS_SW_OK);
    CHECK_EQ_U(ex("4A00" "80EA11000C" "A10A4F08" SEMS_K41_ELF), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK(card.sems.elf_start_more);
    CHECK_EQ_U(ex("4A00" "80CA006600"), URDOS_SW_OK);
    CHECK(!card.sems.elf_start_more);
    CHECK_EQ_U(ex("4A00" "80EA11000C" "A10A4F08" SEMS_K41_ELF), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(ex("4A00" "80EA11000C" "A10A4F08" SEMS_K41_ELF), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* A [status] ends the requests the Target holds for a session not yet started (Amd H, any role but [start]). */
    CHECK_EQ_U(ex("4A00" "80EA080000"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK_EQ_U(ex("5F"), URDOS_SW_OK);
    /* The block is the script's: it ends with it. */
    CHECK_EQ_U(begin_elf(SEMS_K41_ELF, 0x7Fu, 0x00u, 0x01u, "00"), URDOS_SW_OK);
    session_end();
    CHECK_EQ_U(card.sems.elf_block, (uint8_t)URDOS_SEMS_ELF_NONE);
    open_session();
    CHECK_EQ_U(ex("5F"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    session_end();
    urdos_elf_upgrade_switch(false);
    printf("sems k47: SEMS_BEGIN and SEMS_END_MANAGE_ELF_UPGRADE: the forms, the List's rights, the nesting, the three Actions, "
           "the [start]s after it\n");
}

/* ---- an ELF update by a script (Annex A.1) through GP Amendment H ---- */

static uint8_t big[4096];

/* SEMS_INSTALL_FOR_LOAD (Table 7-10) of the test applet at major.minor, then its SEMS_LOADs; false at the first refusal. */
static bool sems_load(const char *aid_hex, const uint8_t *octets, size_t size, uint8_t major, uint8_t minor, uint8_t spoil_last)
{
    char h[80];
    size_t total = load_file_of(octets, size, big, sizeof(big));
    size_t at = 0u;
    uint8_t number = 0u;

    snprintf(h, sizeof(h), "51" "0000" "02%02X%02X" "%02X%s" "00000000", major, minor, (unsigned)(strlen(aid_hex) / 2u), aid_hex);
    if (ex(h) != URDOS_SW_OK || (tsw != 0u && tsw != URDOS_SW_OK)) {
        return false;
    }
    while (at < total) {
        uint8_t v[4u + 160u];
        size_t n = total - at < 160u ? total - at : 160u;
        bool last = at + n == total;

        v[0] = 0x00u;
        v[1] = last ? 0x80u : 0x00u;
        v[2] = (uint8_t)(number++ + (last ? spoil_last : 0u));
        v[3] = (uint8_t)n;
        memcpy(&v[4], &big[at], n);
        if (ex_tv(0x52u, v, 4u + n) != URDOS_SW_OK || (tsw != 0u && tsw != URDOS_SW_OK)) {
            return false;
        }
        at += n;
    }
    return true;
}

/* SEMS_INSTALL_FOR_INSTALL of the applet's instance (its module's AID), no privilege. */
static unsigned sems_instance(void)
{
    return ex("53" "000C" "08" UPG_HEX "09" UPG_HEX "01" "09" UPG_HEX "01" "0100" "02C900" "00");
}

/* The applet's command through the card's frame after a SELECT of the instance, the selection as it was after it. */
static unsigned app(uint8_t ins, uint8_t p1, uint8_t p2, uint8_t *data, size_t *len)
{
    static const uint8_t select[] = { 0x00u, 0xA4u, 0x04u, 0x00u, 0x09u, 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x54u, 0x55u, 0x01u };
    uint8_t apdu[5];
    uint8_t rsp[300];
    size_t n;
    unsigned sw;
    urdos_selection kept = card.sel;

    *len = 0u;
    n = urdos_card_apdu(&card, select, sizeof(select), rsp, sizeof(rsp));
    if (n < 2u || rsp[n - 2u] != 0x90u) {
        card.sel = kept;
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
    card.sel = kept;
    return sw;
}

static uint8_t upg_aid[8];

static uint8_t session_status(void)
{
    bool names = false;

    return urdos_elf_session_of(&card, upg_aid, sizeof(upg_aid), &names);
}

static bool owner_version(uint8_t major, uint8_t minor)
{
    urdos_sems_owner o;

    return urdos_sems_owner_find(&card.platform->fs, upg_aid, sizeof(upg_aid), &o) && o.what == (uint8_t)URDOS_SEMS_OWNED_ELF &&
           o.version[0] == major && o.version[1] == minor;
}

/* The old version loaded by a script, its instance made by it, the counter set to 1234 outside the session. */
static bool upgrade_base(void)
{
    size_t len = 0u;

    CHECK_EQ_U(hex_bytes(UPG_HEX, upg_aid, sizeof(upg_aid)), 8u);
    k47_card(K47_CERT);
    urdos_elf_upgrade_switch(true);
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    if (!sems_load(UPG_HEX, FX(SEMS_OLD), 0x01u, 0x00u, 0u)) {
        CHECK(false);
        return false;
    }
    CHECK_EQ_U(sems_instance(), URDOS_SW_OK);
    CHECK(owner_version(0x01u, 0x00u));
    session_end();
    CHECK_EQ_U(app(0x20u, 0x12u, 0x34u, NULL, &len), 0x9000u);
    CHECK_EQ_U(app(0x50u, 0x00u, 0x00u, NULL, &len), 0x9000u);
    return true;
}

/* The new version's state ('30', 17 octets): the counter restored, getPreviousPackageVersion 1.0 (tests/test_elf_upgrade.c). */
static bool upgraded(void)
{
    uint8_t s[32];
    size_t len = 0u;

    return session_status() == (uint8_t)URDOS_ELF_UPGRADE_COMPLETED && owner_version(0x01u, 0x01u) && app(0x30u, 0x00u, 0x00u, s, &len) == 0x9000u &&
           len == 17u && s[0] == 0x12u && s[1] == 0x34u && s[13] == 0x01u && s[14] == 0x00u;
}

/* The script of an update: the ISD-A selected, the new version at 1.1. */
static bool update_script(uint8_t spoil_last)
{
    bool ok;

    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    ok = sems_load(UPG_HEX, FX(SEMS_NEW), 0x01u, 0x01u, spoil_last);
    session_end();
    return ok;
}

static void test_k47_elf_update(void)
{
    uint8_t s[32];
    size_t len = 0u;

    if (!upgrade_base()) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK_EQ_U(app(0x30u, 0x00u, 0x00u, s, &len), 0x9000u);
    CHECK(len == 11u && s[0] == 0x12u && s[1] == 0x34u);
    /* Annex A.1: SEMS_INSTALL_FOR_LOAD at 1.1 saves and deletes (steps 1 to 3), the last SEMS_LOAD restores (5, 6). */
    CHECK(update_script(0u));
    CHECK(upgraded());
    /* At the version on the card: silently ignored (clause 7.7.2), nothing forwarded. */
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(ex("51" "0000" "020101" "08" UPG_HEX "00000000"), URDOS_SW_OK);
    CHECK(tsw == 0u && got == 0u);
    /* Another holder without '4D' b3: '6985'. */
    card.sems.holder[0] ^= 0x01u;
    CHECK_EQ_U(ex("51" "0000" "020102" "08" UPG_HEX "00000000"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    card.sems.holder[0] ^= 0x01u;
    session_end();
    CHECK(upgraded());
    /* The owner record behind the version on the card (a cut between the Target's load and the record): the replay at that
     * version brings it there; another holder's replay does not (UX-44). */
    {
        urdos_sems_owner o;

        CHECK(urdos_sems_owner_find(&card.platform->fs, upg_aid, sizeof(upg_aid), &o));
        o.version[1] = 0x00u;
        work_begins();
        CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &o), URDOS_SW_OK);
        work_ends();
        open_session();
        CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
        card.sems.holder[0] ^= 0x01u;
        CHECK_EQ_U(ex("51" "0000" "020101" "08" UPG_HEX "00000000"), URDOS_SW_OK);
        card.sems.holder[0] ^= 0x01u;
        CHECK(owner_version(0x01u, 0x00u));
        CHECK_EQ_U(ex("51" "0000" "020101" "08" UPG_HEX "00000000"), URDOS_SW_OK);
        CHECK(tsw == 0u && got == 0u);
        session_end();
        CHECK(upgraded());
        printf("sems k47: the platform's file system holds %u objects after the update\n", (unsigned)card.platform->fs.object_count);
    }

    /* Step 4: a load that fails keeps the saved data; the script again loads the ELF and restores it. */
    if (!upgrade_base()) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK(!update_script(1u));
    CHECK_EQ_U(session_status(), (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
    CHECK(urdos_sems_elf_waiting(&card, upg_aid, sizeof(upg_aid)));
    /* While it waits: another holder's load or deletion of it '6985'; its own SEMS_DELETE of something else is no abort. */
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    card.sems.holder[0] ^= 0x01u;
    CHECK_EQ_U(ex("51" "0000" "020101" "08" UPG_HEX "00000000"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(ex("54" "000000" "0A" "4F08" UPG_HEX), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    card.sems.holder[0] ^= 0x01u;
    CHECK_EQ_U(ex("54" "000000" "08" "4F06" UNKNOWN_ELF), URDOS_SW_OK);
    session_end();
    CHECK_EQ_U(session_status(), (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
    CHECK(update_script(0u));
    CHECK(upgraded());

    /* Step 4: SEMS_DELETE of the ELF that waits gives the session up ([abort]) and drops its owner record. */
    if (!upgrade_base()) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK(!update_script(1u));
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(ex("54" "000000" "0A" "4F08" UPG_HEX), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    session_end();
    CHECK(!urdos_sems_elf_waiting(&card, upg_aid, sizeof(upg_aid)));
    CHECK(!owner_version(0x01u, 0x00u));
    /* The owner record of an ELF on the card no more and in no session (a drop the flash refused after [abort]): its holder's SEMS_DELETE removes it, another's does not. */
    {
        urdos_sems_owner o;

        open_session();
        CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
        memset(&o, 0, sizeof(o));
        o.aid_len = (uint8_t)hex_bytes(UNKNOWN_ELF, o.aid, sizeof(o.aid));
        o.what = (uint8_t)URDOS_SEMS_OWNED_ELF;
        o.version[0] = 0x01u;
        memcpy(o.holder, card.sems.holder, URDOS_SEMS_HOLDER_LEN);
        work_begins();
        CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &o), URDOS_SW_OK);
        work_ends();
        card.sems.holder[0] ^= 0x01u;
        CHECK_EQ_U(ex("54" "000000" "08" "4F06" UNKNOWN_ELF), URDOS_SW_OK);
        card.sems.holder[0] ^= 0x01u;
        CHECK(urdos_sems_owner_find(&card.platform->fs, o.aid, o.aid_len, &o));
        CHECK_EQ_U(ex("54" "000000" "08" "4F06" UNKNOWN_ELF), URDOS_SW_OK);
        CHECK(tsw == 0u);
        session_end();
        CHECK(!urdos_sems_owner_find(&card.platform->fs, o.aid, o.aid_len, &o));
    }
    /* A session of another ELF on the card: the update of this one '6985' (one session at a time, Amd H page 23). */
    if (!upgrade_base()) {
        urdos_elf_upgrade_switch(false);
        return;
    }
    CHECK(!update_script(1u));
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    {
        /* The library FX_LIB of tests/rt_fixture.h, loaded by the script at 1.0, then named at 2.0. */
        uint8_t aid[16];
        uint8_t aid_len = fx_aid(FX(LIB), aid);
        char fw[40];
        char cmd_hex[80];
        uint8_t k;

        for (k = 0u; k < aid_len && k < 16u; k++) {
            snprintf(&fw[2u * k], 3u, "%02X", aid[k]);
        }
        CHECK(sems_load(fw, FX(LIB), 0x01u, 0x00u, 0u));
        snprintf(cmd_hex, sizeof(cmd_hex), "51" "0000" "020200" "%02X%s" "00000000", aid_len, fw);
        CHECK_EQ_U(ex(cmd_hex), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    }
    session_end();
    CHECK_EQ_U(session_status(), (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE);
    urdos_elf_upgrade_switch(false);
    /* Without the ELF Upgrade Process: an update '6985' (register page UD-10). */
    k47_card(K47_CERT);
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK(sems_load(UPG_HEX, FX(SEMS_OLD), 0x01u, 0x00u, 0u));
    CHECK_EQ_U(ex("51" "0000" "020101" "08" UPG_HEX "00000000"), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    session_end();
    printf("sems k47: an ELF update by SEMS_INSTALL_FOR_LOAD with its instance's data (Annex A.1), a failed load kept and "
           "loaded again, the ELF that waits deleted, other holders refused\n");
}

/* ---- power cuts through every flash operation of the commands that write ---- */

/*
 * The card of `what` kept as an image; for each flash operation: the image again, a power cycle, the session (`prepare`
 * after it), `act` cut at that operation, a power cycle, then `made` or `gone` (whole or not at all).
 */
static void cut_each(const char *what_name, unsigned what, void (*prepare)(void), void (*act)(void), bool (*made)(void), bool (*gone)(void))
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long cut;
    unsigned long total = 0u;
    unsigned before = 0u;
    unsigned after = 0u;

    k47_card(what);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    for (cut = 1u; cut < 6000u; cut++) {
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
    printf("sems k47: %s cut at each of %lu flash operations: before %u times, after %u times\n", what_name, total, before, after);
}

static void act_rotation(void)
{
    uint8_t v[200];
    size_t n = rotation(v, true, true, true, true, true);

    (void)ex_tv(0x59u, v, n);
}

static void act_store(void)
{
    (void)store(0x02u, 0x00u, 0x81u, 0x31u, 0x88u, AES_KEYS2);
}

static bool made_store(void)
{
    urdos_sd_keyset set;
    bool ok = urdos_sd_keyset_read(&card.platform->fs, SSD_AT, 0x31u, &set) && set.keys[0].type == 0x88u && set.keys[1].type == 0x88u &&
              set.keys[2].type == 0x88u;

    urdos_wipe(&set, sizeof(set));
    return ok;
}

static bool gone_31(void)
{
    return !ssd_has(0x31u);
}

static void act_gp1(void)
{
    (void)scenario1_with(CRT1);
}

static bool made_01(void)
{
    return ssd_has(0x01u);
}

static bool gone_01(void)
{
    return !ssd_has(0x01u);
}

static void act_gp3(void)
{
    (void)scenario3_with(CASD_D_CRT, CASD_D_EPK, 65u);
}

static bool made_02(void)
{
    uint8_t want[48];

    return hex_bytes(CASD_D_KEYS, want, sizeof(want)) == 48u && ssd_keys(0x02u, 0x88u, want, 16u);
}

static bool gone_02(void)
{
    return !ssd_has(0x02u);
}

/*
 * The update under a cut at every flash operation of SEMS_INSTALL_FOR_LOAD (the Saving Phase and INSTALL [for load]), then
 * of the last SEMS_LOAD (the Restore Phase): after the power-up the same script replayed whole (Annex A.1, "the SEMS Device
 * Agent should replay the same script") ends with the instance's data restored, whatever the cut left.
 */
static void cut_update(bool at_last_load)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long cut;
    unsigned long total = 0u;
    unsigned kinds[3] = { 0u, 0u, 0u };

    if (!upgrade_base()) {
        return;
    }
    memcpy(image, card_flash.bytes, card_flash.api.size);
    for (cut = 1u; cut < 6000u; cut++) {
        size_t load_total = load_file_of(FX(SEMS_NEW), big, sizeof(big));
        uint8_t status;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        open_session();
        CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
        if (at_last_load) {
            /* All but the last block uncut. */
            size_t at = 0u;
            uint8_t number = 0u;

            CHECK_EQ_U(ex("51" "0000" "020101" "08" UPG_HEX "00000000"), URDOS_SW_OK);
            while (load_total - at > 160u) {
                uint8_t v[4u + 160u];

                v[0] = 0x00u;
                v[1] = 0x00u;
                v[2] = number++;
                v[3] = 160u;
                memcpy(&v[4], &big[at], 160u);
                CHECK_EQ_U(ex_tv(0x52u, v, 164u), URDOS_SW_OK);
                at += 160u;
            }
            card_flash.ops = 0u;
            card_flash.cut_at = cut;
            card_flash.style = CUT_PART;
            card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
            cutting = true;
            {
                uint8_t v[4u + 160u];

                v[0] = 0x00u;
                v[1] = 0x80u;
                v[2] = number;
                v[3] = (uint8_t)(load_total - at);
                memcpy(&v[4], &big[at], load_total - at);
                (void)ex_tv(0x52u, v, 4u + load_total - at);
            }
        } else {
            card_flash.ops = 0u;
            card_flash.cut_at = cut;
            card_flash.style = CUT_PART;
            card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
            cutting = true;
            (void)ex("51" "0000" "020101" "08" UPG_HEX "00000000");
        }
        cutting = false;
        total = card_flash.ops;
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        status = session_status();
        kinds[status == (uint8_t)URDOS_ELF_NO_UPGRADE_SESSION ? 0u : (status == (uint8_t)URDOS_ELF_UPGRADE_COMPLETED ? 2u : 1u)]++;
        /* The run the cut fell past (its last SEMS_LOAD whole) completed the update by itself, before any replay. */
        if (at_last_load && cut > total) {
            CHECK(upgraded());
        }
        /* The SEMS Device Agent had no answer to the script: it replays it, whatever the cut left. */
        (void)update_script(0u);
        if (!upgraded()) {
            urdos_sems_owner o = { 0 };
            uint8_t st[32] = { 0 };
            size_t sl = 0u;
            unsigned asw = app(0x30u, 0x00u, 0x00u, st, &sl);
            bool found = urdos_sems_owner_find(&card.platform->fs, upg_aid, sizeof(upg_aid), &o);

            printf("sems k47: the update cut at %lu (%s) left status %02X, then %02X; owner %d %02X.%02X; app %04X len %u first %02X%02X\n", cut,
                   at_last_load ? "last LOAD" : "INSTALL_FOR_LOAD", status, session_status(), found, o.version[0], o.version[1], asw,
                   (unsigned)sl, st[0], st[1]);
            CHECK(false);
        }
        if (cut > total) {
            break;
        }
    }
    CHECK(kinds[0] + kinds[1] > 0u);
    printf("sems k47: the update cut at each of %lu flash operations of %s: no session %u, in the session %u, completed %u; "
           "replayed to the end each time\n",
           total, at_last_load ? "the last SEMS_LOAD" : "SEMS_INSTALL_FOR_LOAD", kinds[0], kinds[1], kinds[2]);
}

/*
 * SEMS_DELETE of the ELF that waits (Annex A.1 step 4): [abort] at the Target, then the owner record. A cut at each flash
 * operation, then the script replayed: the session given up, the owner record gone, whatever the cut left.
 */
static void cut_abort(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long cut;
    unsigned long total = 0u;
    unsigned stale = 0u;
    urdos_sems_owner o;

    if (!upgrade_base()) {
        return;
    }
    CHECK(!update_script(1u));
    CHECK(urdos_sems_elf_waiting(&card, upg_aid, sizeof(upg_aid)));
    memcpy(image, card_flash.bytes, card_flash.api.size);
    for (cut = 1u; cut < 2000u; cut++) {
        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        open_session();
        CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
        card_flash.ops = 0u;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        cutting = true;
        (void)ex("54" "000000" "0A" "4F08" UPG_HEX);
        cutting = false;
        total = card_flash.ops;
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        place_give();
        if (!urdos_sems_elf_waiting(&card, upg_aid, sizeof(upg_aid)) && urdos_sems_owner_find(&card.platform->fs, upg_aid, sizeof(upg_aid), &o)) {
            stale++;
        }
        /* The SEMS Device Agent replays the script. */
        open_session();
        CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
        CHECK_EQ_U(ex("54" "000000" "0A" "4F08" UPG_HEX), URDOS_SW_OK);
        session_end();
        CHECK(!urdos_sems_elf_waiting(&card, upg_aid, sizeof(upg_aid)));
        CHECK(!urdos_sems_owner_find(&card.platform->fs, upg_aid, sizeof(upg_aid), &o));
        if (cut > total) {
            break;
        }
    }
    /* The [abort] and the owner record go in the command's one transaction: no cut leaves the record of an absent ELF. */
    CHECK_EQ_U(stale, 0u);
    printf("sems k47: SEMS_DELETE of the ELF that waits cut at each of %lu flash operations: before or after it whole, the session "
           "given up and the owner record gone after the replay each time\n",
           total);
}

static void test_k47_power_cuts(void)
{
    cut_each("SEMS_KEY_ROTATION", K47_CERT, NULL, act_rotation, credentials_new, credentials_old);
    cut_each("SEMS_STORE_KEY", K47_CERT | K47_SSD, NULL, act_store, made_store, gone_31);
    cut_each("SEMS_PULL_KEY_GP scenario #1", K47_CERT | K47_CASD | K47_SSD, NULL, act_gp1, made_01, gone_01);
    cut_each("SEMS_PULL_KEY_GP scenario #3", K47_CERT | K47_ECKA | K47_SSD, NULL, act_gp3, made_02, gone_02);
    urdos_elf_upgrade_switch(true);
    cut_update(false);
    cut_update(true);
    cut_abort();
    urdos_elf_upgrade_switch(false);
}

/*
 * ==== an applet under the ISD-A with no file system mounted ====
 *
 * The SEMS test applet (FX_SEMS_OLD of tests/rt_fixture.h, its instance in the ISD-A's space) made as test_k47_elf_update makes
 * it, then the profile disabled on a platform without the default file system (TEST_IMAGE_NO_DEFAULT_FS): the card starts
 * with no file system mounted (core/src/card.c urdos_card_mount_current), and every command that reaches the applet runs
 * in the platform's transaction that core/src/card.c opens. INS '20' writes three persistent elements (the field counter
 * from P1 P2, data[0] and data[1]); INS '30' reads them back. A power cut at each flash operation of INS '20', in the
 * flash model's three ways, on both slice geometries: after the next start the three are all old or all new.
 */
static const uint8_t F23_SELECT[] = { 0x00u, 0xA4u, 0x04u, 0x00u, 0x09u, 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x54u, 0x55u, 0x01u };

/* One command through the card's frame on the channel its class names: the status word, 0 for none. */
static unsigned f23_apdu(const uint8_t *apdu, size_t n)
{
    uint8_t rsp[300];
    size_t got_n = urdos_card_apdu(&card, apdu, n, rsp, sizeof(rsp));

    return got_n >= 2u ? (((unsigned)rsp[got_n - 2u] << 8) | rsp[got_n - 1u]) : 0u;
}

/* The applet selected on the basic channel, then INS '20' with P1 P2 `v`: the command's status word. */
static unsigned f23_write(uint16_t v)
{
    const uint8_t write[5] = { 0x80u, 0x20u, (uint8_t)(v >> 8), (uint8_t)v, 0x00u };

    return f23_apdu(write, sizeof(write));
}

/* Its three elements read back by INS '30' after a SELECT: 0 old (1234), 1 new (5678), 2 anything else. */
static unsigned f23_state(void)
{
    uint8_t s[32];
    size_t len = 0u;

    if (app(0x30u, 0x00u, 0x00u, s, &len) != 0x9000u || len != 11u) {
        return 2u;
    }
    if (s[0] == 0x12u && s[1] == 0x34u && s[2] == 0x12u && s[3] == 0x34u) {
        return 0u;
    }
    return (s[0] == 0x56u && s[1] == 0x78u && s[2] == 0x56u && s[3] == 0x78u) ? 1u : 2u;
}

/* A start: the runtime given its place again; true when the card has the platform and no file system. */
static bool f23_restart(void)
{
    (void)power_cycle();
    place_give();
    return card.platform != NULL && !urdos_card_has_files(&card);
}

static void f23_cuts(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned seen[3] = { 0u, 0u, 0u };
    unsigned long total;
    unsigned long k;
    unsigned st;
    bool ok;

    k47_backing = backing;
    k47_options = TEST_IMAGE_NO_DEFAULT_FS;
    ok = upgrade_base();
    k47_backing = TEST_ON_SLICE_PAGE;
    k47_options = 0u;
    CHECK(ok);
    if (!ok) {
        return;
    }
    /* The profile disabled: no file system at the next start, and none to fall back on. */
    work_begins();
    CHECK(urdos_platform_profile_set_state(card.platform, 0u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK);
    work_ends();
    CHECK(f23_restart());
    CHECK(!card.platform->tx.open);
    CHECK_EQ_U(f23_state(), 0u);

    /* The runtime's before-command call runs for the applet's command (the implicit selection's turn after a reset). */
    CHECK_EQ_U(f23_apdu(F23_SELECT, sizeof(F23_SELECT)), 0x9000u);
    CHECK_EQ_U(f23_write(0x1234u), 0x9000u);
    /* And for a SELECT by DF name that selects it, from no selection (after a start). */
    CHECK(f23_restart());
    CHECK_EQ_U(f23_apdu(F23_SELECT, sizeof(F23_SELECT)), 0x9000u);
    CHECK(!card.platform->tx.open);

    /* Uncut: '90 00', the new value after a start, the command's flash operations counted. */
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(f23_restart());
    CHECK_EQ_U(f23_apdu(F23_SELECT, sizeof(F23_SELECT)), 0x9000u);
    total = card_flash.ops;
    CHECK_EQ_U(f23_write(0x5678u), 0x9000u);
    total = card_flash.ops - total;
    CHECK(!card.platform->tx.open);
    CHECK(f23_restart());
    CHECK_EQ_U(f23_state(), 1u);
    CHECK(total > 0u);
    for (k = 1u; k <= total && k < 4000u; k++) {
        unsigned s;

        for (s = 0u; s < 3u; s++) {
            memcpy(card_flash.bytes, image, card_flash.api.size);
            if (!f23_restart() || f23_apdu(F23_SELECT, sizeof(F23_SELECT)) != 0x9000u) {
                CHECK(false);
                return;
            }
            card_flash.cut_at = card_flash.ops + k;
            card_flash.style = styles[s];
            card_flash.rng = (uint32_t)(k * 7919u + s) | 1u;
            (void)f23_write(0x5678u);
            card_flash.cut_at = 0u;
            if (!f23_restart()) {
                CHECK(false);
                return;
            }
            st = f23_state();
            seen[st]++;
            CHECK(st != 2u);
            if (st == 2u) {
                printf("  sems k47, f23, %s: a cut at operation %lu of INS '20' (style %u) left the applet's three elements torn\n",
                       test_backing_name(backing), k, s);
            }
        }
    }
    CHECK(seen[0] > 0u);
    CHECK(seen[1] > 0u);
    printf("sems k47, f23, %s: an applet under the ISD-A with no file system, INS '20' cut at each of %lu flash operations in 3 styles: "
           "%u times all old, %u times all new, %u otherwise\n",
           test_backing_name(backing), total, seen[0], seen[1], seen[2]);
}

/*
 * MANAGE CHANNEL CLOSE of a channel that holds the applet, from the basic channel, with no file system: the platform's
 * transaction, the before-command call in it. The channel was opened and the applet selected there while the profile was
 * enabled; the profile then disabled without a start (no REFRESH), which leaves the platform's applet selected.
 */
static void f23_close(void)
{
    static const uint8_t OPEN[] = { 0x00u, 0x70u, 0x00u, 0x00u, 0x01u };
    static const uint8_t CLOSE_1[] = { 0x00u, 0x70u, 0x80u, 0x01u };
    uint8_t select_1[sizeof(F23_SELECT)];
    bool ok;

    k47_options = TEST_IMAGE_NO_DEFAULT_FS;
    ok = upgrade_base();
    k47_options = 0u;
    CHECK(ok);
    if (!ok) {
        return;
    }
    /*
     * A restart first: the basic channel at the MF, without the SEMS Application the script's session leaves selected
     * there (core/src/card.c runs a command to it in the platform's transaction too), so that only CLOSE reaches one.
     */
    (void)f23_restart();
    CHECK(urdos_card_has_files(&card) && card.channel == 0u && card.sel.application == URDOS_APPLICATION_NONE);
    CHECK_EQ_U(f23_apdu(OPEN, sizeof(OPEN)), 0x9000u);
    memcpy(select_1, F23_SELECT, sizeof(select_1));
    select_1[0] = 0x01u;
    CHECK_EQ_U(f23_apdu(select_1, sizeof(select_1)), 0x9000u);
    work_begins();
    CHECK(urdos_platform_profile_set_state(card.platform, 0u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK);
    work_ends();
    CHECK(!urdos_card_mount_current(&card));
    CHECK(!urdos_card_has_files(&card));
    CHECK(card.channel == 1u && card.sel.application == URDOS_APPLICATION_APPLET && card.sel.domain_platform);
    CHECK(card.channels[0].application == URDOS_APPLICATION_NONE && !card.channels[0].domain_platform);
    CHECK_EQ_U(f23_apdu(CLOSE_1, sizeof(CLOSE_1)), 0x9000u);
    CHECK(card.channel == 0u && !card.platform->tx.open);
    CHECK(!urdos_channel_is_open(&card, 1u));
}

/*
 * A fault detected while an applet's command runs with no file system (the platform's transaction
 * open, as core/src/card.c opens it): the fault response aborts that transaction and counts the fault
 * in one of its own, so what the command wrote before it is not kept (core/src/card.c card_fault).
 */
static void f23_fault(void)
{
    static const uint8_t LIMIT[2] = { 0x00u, 0x63u };
    uint16_t before = 0u;
    uint16_t after = 0u;
    bool ok;

    k47_options = TEST_IMAGE_NO_DEFAULT_FS;
    ok = upgrade_base();
    k47_options = 0u;
    CHECK(ok);
    if (!ok) {
        return;
    }
    work_begins();
    CHECK(urdos_platform_profile_set_state(card.platform, 0u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK);
    work_ends();
    CHECK(f23_restart());
    /*
     * The latch the card responds through: the test runtime's own (tests/rt_fixture.h fx_runtime_give), which
     * urdos_applet_rt_attach wired to card_fault as f23_restart gave it.
     */
    (void)urdos_applet_rt_fault_count(card.platform, &before, NULL);
    CHECK_EQ_U(urdos_applet_rt_fault_limit(card.platform), URDOS_FAULT_LIMIT_DEFAULT);
    CHECK(urdos_tx_begin(&card.platform->tx));
    CHECK(urdos_platform_put(card.platform, URDOS_PLATFORM_FAULT_LIMIT, LIMIT, sizeof(LIMIT)) == URDOS_PLATFORM_OK);
    CHECK(urdos_applet_rt_fault(&card, URDOS_FAULT_STORE_TAG));
    CHECK(!card.platform->tx.open);
    urdos_tx_abort(&card.platform->tx);
    CHECK_EQ_U(urdos_applet_rt_fault_limit(card.platform), URDOS_FAULT_LIMIT_DEFAULT);
    CHECK(urdos_applet_rt_fault_count(card.platform, &after, NULL));
    CHECK_EQ_U(after, (unsigned)before + 1u);
    /* Kept across a start: the count, and not the write. */
    CHECK(f23_restart());
    CHECK(urdos_applet_rt_fault_count(card.platform, &after, NULL) && after == (unsigned)before + 1u);
    CHECK_EQ_U(urdos_applet_rt_fault_limit(card.platform), URDOS_FAULT_LIMIT_DEFAULT);
}

/*
 * The applet as the basic channel's implicitly selected one (its entry's 'CF' '40', GPCS v2.4 clause
 * 6.4.2.1.1), with no file system: the first command after a reset selects it before it is routed,
 * in the platform's transaction (the runtime's before-command call), and INS '20' of the proprietary
 * class, which no command of the card has, is its own with the selection APPLET_IMPLICIT, the first
 * command after the reset included: in the platform's transaction too, its writes kept.
 */
static void f23_implicit(void)
{
    static const uint8_t UPG_I[9] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x54u, 0x55u, 0x01u };
    static const uint8_t CLOSE_1[] = { 0x00u, 0x70u, 0x80u, 0x01u };
    urdos_applet_record e;
    bool found = false;
    uint8_t i;
    bool ok;

    k47_options = TEST_IMAGE_NO_DEFAULT_FS;
    ok = upgrade_base();
    k47_options = 0u;
    CHECK(ok);
    if (!ok) {
        return;
    }
    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX && !found; i++) {
        found = urdos_applet_rt_applet_at(&card, URDOS_AREA_ISDA, i, &e) && e.aid_len == sizeof(UPG_I) && memcmp(e.aid, UPG_I, sizeof(UPG_I)) == 0;
    }
    CHECK(found);
    if (!found) {
        return;
    }
    e.implicit_count = 1u;
    e.implicit[0] = 0x40u;
    work_begins();
    CHECK(urdos_applet_rt_applet_write(&card, &e));
    CHECK(urdos_platform_profile_set_state(card.platform, 0u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK);
    work_ends();
    CHECK(f23_restart());
    CHECK(urdos_applet_rt_default_pending(&card));
    /*
     * The first command after the reset, INS '20', which the card has no command
     * for: the before-command call selects the applet in the platform's transaction
     * before the command is routed, and the command is the applet's, its write kept.
     */
    CHECK_EQ_U(f23_write(0x5678u), 0x9000u);
    CHECK(card.channel == 0u && card.sel.application == URDOS_APPLICATION_APPLET_IMPLICIT);
    CHECK(!card.platform->tx.open);
    CHECK(f23_restart());
    CHECK_EQ_U(f23_state(), 1u);
    /* STATUS first: the card's (runtime_command), the applet selected before it, in the platform's transaction. */
    CHECK(f23_restart());
    {
        const uint8_t status[] = { 0x80u, 0xF2u, 0x00u, 0x0Cu, 0x00u };

        (void)f23_apdu(status, sizeof(status));
    }
    CHECK(card.channel == 0u && card.sel.application == URDOS_APPLICATION_APPLET_IMPLICIT);
    CHECK(!card.platform->tx.open);
    CHECK_EQ_U(f23_write(0x5678u), 0x9000u);
    CHECK(!card.platform->tx.open);
    CHECK(f23_restart());
    CHECK_EQ_U(f23_state(), 1u);
    /* MANAGE CHANNEL CLOSE of a channel that is not open as the first command: refused, the default selected all the same. */
    CHECK(f23_restart());
    CHECK(urdos_applet_rt_default_pending(&card));
    CHECK(f23_apdu(CLOSE_1, sizeof(CLOSE_1)) != 0x9000u);
    CHECK(card.channel == 0u && card.sel.application == URDOS_APPLICATION_APPLET_IMPLICIT);
    CHECK_EQ_U(f23_write(0x1234u), 0x9000u);
    CHECK(f23_restart());
    CHECK_EQ_U(f23_state(), 0u);
    /* The ISD-A selected first: the default is selected before the SELECT, which then holds; GET DATA '66' keeps it. */
    CHECK(f23_restart());
    {
        uint8_t apdu[32];
        size_t n = hex_bytes("00A404000A" SEMS_K41_ISD_A, apdu, sizeof(apdu));
        const uint8_t get_66[] = { 0x80u, 0xCAu, 0x00u, 0x66u, 0x00u };
        unsigned sw;

        CHECK(n == 15u && (f23_apdu(apdu, n) >> 8) != 0x6Au);
        CHECK(!urdos_applet_rt_default_pending(&card) && card.sel.application == URDOS_APPLICATION_SD &&
              card.sel.domain_platform);
        sw = f23_apdu(get_66, sizeof(get_66));
        (void)sw;
        CHECK(card.sel.application == URDOS_APPLICATION_SD && card.sel.domain_platform);
    }
}

static void test_f23_applet_without_files(void)
{
    f23_cuts(TEST_ON_SLICE_PAGE);
    f23_cuts(TEST_ON_SLICE_SECTOR);
    f23_close();
    f23_fault();
    f23_implicit();
    urdos_elf_upgrade_switch(false);
    printf("sems k47, f23: with no file system the applet's command, a SELECT by DF name and MANAGE CHANNEL CLOSE of its channel "
           "run in the platform's transaction with the runtime's before-command call, the implicitly selected applet's too; a fault in it undoes "
           "what it wrote\n");
}

/*
 * ==== the implicitly selected applet takes the first command after a reset ====
 *
 * The SEMS test applet under the ISD-A made the basic channel's implicitly selected one ('CF' '40'), on a card with the
 * profile's file system mounted and on one with none (the profile disabled, no default file system). GPCS v2.4 clause
 * 6.4.2.1.1: the implicitly selectable application becomes the selected one "before the first command is issued to the
 * card"; core/src/card.c selects it before the first command is routed, in that command's transaction, and over T=0
 * judges that command's header as the applet's routing will once it is selected. The basic channel's split is UrdOS's
 * D3: the applet takes a proprietary class the card has no command for, the card keeps everything else.
 */
static const uint8_t F26_UPG_I[9] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x54u, 0x55u, 0x01u };
/* Whether the last f26_card made the applet implicitly selectable (what the seam shows of the default after a start). */
static bool f26_implicit;

/*
 * A start, as f23_restart; true when the card has the platform, a file system or none as `files` says, and the default due
 * (pending through the seam when the applet is implicitly selectable, not pending when it is not).
 */
static bool f26_restart(bool files)
{
    (void)power_cycle();
    place_give();
    return card.platform != NULL && urdos_card_has_files(&card) == files && urdos_applet_rt_default_pending(&card) == f26_implicit;
}

/* The test applet made by a script, made implicitly selectable on the basic channel when `implicit`, the card restarted. */
static bool f26_card(bool files, bool implicit, test_backing backing)
{
    urdos_applet_record e;
    bool found = false;
    uint8_t i;
    bool ok;

    k47_backing = backing;
    k47_options = files ? 0u : TEST_IMAGE_NO_DEFAULT_FS;
    ok = upgrade_base();
    k47_backing = TEST_ON_SLICE_PAGE;
    k47_options = 0u;
    if (!ok) {
        return false;
    }
    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX && !found; i++) {
        found = urdos_applet_rt_applet_at(&card, URDOS_AREA_ISDA, i, &e) && e.aid_len == sizeof(F26_UPG_I) &&
                memcmp(e.aid, F26_UPG_I, sizeof(F26_UPG_I)) == 0;
    }
    if (!found) {
        return false;
    }
    f26_implicit = implicit;
    e.implicit_count = implicit ? 1u : 0u;
    e.implicit[0] = 0x40u;
    work_begins();
    CHECK(urdos_applet_rt_applet_write(&card, &e));
    if (!files) {
        CHECK(urdos_platform_profile_set_state(card.platform, 0u, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK);
    }
    work_ends();
    return f26_restart(files);
}

/* The applet implicitly selected on the basic channel, the default no longer due, and no transaction left open. */
static bool f26_taken(void)
{
    return card.channel == 0u && card.sel.application == URDOS_APPLICATION_APPLET_IMPLICIT &&
           !card.platform->tx.open && !urdos_card_tx(&card)->open;
}

static unsigned f26_hex(const char *hex)
{
    uint8_t apdu[40];
    size_t n = hex_bytes(hex, apdu, sizeof(apdu));

    return f23_apdu(apdu, n);
}

/* Whole APDUs (T=1, the virtual reader): each first command after a reset. */
static void f26_first(bool files)
{
    const char *what = files ? "a file system" : "no file system";
    unsigned sw;

    if (!f26_card(files, true, TEST_ON_SLICE_PAGE)) {
        CHECK(false);
        return;
    }
    /* INS '20' first (proprietary, no command of the card's): the applet's, '90 00', its write kept. */
    CHECK_EQ_U(f23_write(0x5678u), 0x9000u);
    CHECK(f26_taken());
    CHECK(f26_restart(files));
    CHECK_EQ_U(f23_state(), 1u);
    /* With data (case 3, an Lc and its octets): the applet's too. */
    CHECK(f26_restart(files));
    CHECK_EQ_U(f26_hex("8020123402AABB"), 0x9000u);
    CHECK(f26_taken());
    CHECK(f26_restart(files));
    CHECK_EQ_U(f23_state(), 0u);
    /* An inter-industry instruction the card lacks: the card's '6D 00'; the applet selected before it takes the next. */
    CHECK(f26_restart(files));
    CHECK_EQ_U(f26_hex("00EE000000"), 0x6D00u);
    CHECK(f26_taken());
    CHECK_EQ_U(f23_write(0x5678u), 0x9000u);
    /* A wrong length first (Lc '05', one octet): '67 00' before any handler; the selection holds, the next is the applet's. */
    CHECK(f26_restart(files));
    CHECK_EQ_U(f26_hex("80201234" "05" "AA"), 0x6700u);
    CHECK(f26_taken());
    CHECK_EQ_U(f23_write(0x1234u), 0x9000u);
    CHECK(f26_restart(files));
    CHECK_EQ_U(f23_state(), 0u);
    /* The other refusals of a length (TS 102 221 v18.4 clause 10.1.4): Lc '00' with octets, an Lc with none, an Le with more. */
    {
        static const char *const WRONG[3] = { "8020123400AABB", "00A4000C02", "80F2000000AA" };
        unsigned w;

        for (w = 0u; w < 3u; w++) {
            CHECK(f26_restart(files));
            CHECK_EQ_U(f26_hex(WRONG[w]), 0x6700u);
            CHECK(f26_taken());
        }
    }
    /*
     * SELECT of the MF by its identifier first: the card's (TS 102 221 v18.4 clause 8.4.0), '90 00' from the
     * file system, '6F 00' with none mounted; the applet selected before it stays selected and takes the next.
     */
    CHECK(f26_restart(files));
    sw = f26_hex("00A4000C023F00");
    CHECK_EQ_U(sw, files ? 0x9000u : 0x6F00u);
    CHECK(f26_taken());
    CHECK_EQ_U(f23_write(0x5678u), 0x9000u);
    /* STATUS first: the card's (runtime_command, TS 102 221 v18.4 clause 11.1.2), the same. */
    CHECK(f26_restart(files));
    sw = f26_hex("80F2000C00");
    CHECK_EQ_U(sw, files ? 0x9000u : 0x6F00u);
    CHECK(f26_taken());
    CHECK_EQ_U(f23_write(0x1234u), 0x9000u);
    /*
     * The latch locked before the first command (through the seam, urdos_applet_rt_fault, a fault detected
     * outside the runtime, which the card's fault response counts as it counts every fault): the runtime
     * reads nothing while it is locked, so no default is pending; the command answered '6D 00', nothing
     * selected, no transaction open. A reset opens the latch again: the first command is the applet's.
     */
    CHECK(f26_restart(files));
    CHECK(!urdos_applet_rt_locked(card.applet_rt) && urdos_applet_rt_default_pending(&card));
    (void)urdos_applet_rt_fault(&card, URDOS_FAULT_STORE_TAG);
    CHECK(urdos_applet_rt_locked(card.applet_rt) && !urdos_applet_rt_default_pending(&card));
    CHECK_EQ_U(f23_write(0x5678u), 0x6D00u);
    CHECK(card.sel.application == URDOS_APPLICATION_NONE && !card.platform->tx.open && !urdos_card_tx(&card)->open);
    urdos_card_reset(&card);
    CHECK(!urdos_applet_rt_locked(card.applet_rt));
    CHECK_EQ_U(f23_write(0x5678u), 0x9000u);
    CHECK(f26_taken());
    printf("sems k47, f26, %s: INS '20' as the first command after a reset reaches the implicitly selected applet, with data too; "
           "'6D 00', '67 00', SELECT MF and STATUS first leave it selected for the next; a locked latch selects nothing\n",
           what);
}

/* The same applet not implicitly selectable: the first command answered as before ('6D 00'), no transaction, nothing selected. */
static void f26_none(bool files)
{
    const uint8_t header[5] = { 0x80u, 0x20u, 0x56u, 0x78u, 0x02u };

    if (!f26_card(files, false, TEST_ON_SLICE_PAGE)) {
        CHECK(false);
        return;
    }
    CHECK(urdos_card_p3_is_le(&card, header));
    CHECK_EQ_U(f23_write(0x5678u), 0x6D00u);
    CHECK(card.sel.application == URDOS_APPLICATION_NONE && !card.platform->tx.open && !urdos_card_tx(&card)->open);
    CHECK(f26_restart(files));
    CHECK_EQ_U(f23_state(), 0u);
    /*
     * The applet selected on channel 1 by SELECT takes that channel's commands, its P3 by the applet's rule ('00' Le). With
     * no file system MANAGE CHANNEL OPEN is refused before an applet is reached (core/src/cmd_channel.c).
     */
    if (!files) {
        return;
    }
    CHECK(f26_restart(files));
    CHECK_EQ_U(f26_hex("0070000001"), 0x9000u);
    {
        uint8_t select_1[sizeof(F23_SELECT)];
        const uint8_t header_1[5] = { 0x01u, 0xB0u, 0x00u, 0x00u, 0x02u };

        memcpy(select_1, F23_SELECT, sizeof(select_1));
        select_1[0] = 0x01u;
        CHECK_EQ_U(f23_apdu(select_1, sizeof(select_1)), 0x9000u);
        CHECK(card.channel == 1u && card.sel.application == URDOS_APPLICATION_APPLET);
        CHECK(!urdos_card_p3_is_le(&card, header_1));
        CHECK(urdos_card_p3_is_le(&card, header));
        CHECK_EQ_U(f26_hex("8120567800"), 0x9000u);
    }
    CHECK(f26_restart(files));
    CHECK_EQ_U(f23_state(), 1u);
}

/*
 * The applet implicitly selectable, MANAGE CHANNEL OPEN from the basic channel as the first command: the default selected
 * before it, as before this fix (a command of the card's that ran in a transaction). The applet, under a multi-selection
 * restriction (GPCS v2.4 clause 6.4.2.2) and active on the basic channel, would be the new channel's too: '69 85'
 * (GP CIC v2.1 clause 5.10.2), no channel opened; with no file system '6F 00' before the applet is reached
 * (core/src/cmd_channel.c).
 */
static void f26_channel(bool files)
{
    if (!f26_card(files, true, TEST_ON_SLICE_PAGE)) {
        CHECK(false);
        return;
    }
    CHECK_EQ_U(f26_hex("0070000001"), files ? 0x6985u : 0x6F00u);
    CHECK(f26_taken());
    CHECK(!urdos_channel_is_open(&card, 1u));
    CHECK_EQ_U(f23_write(0x5678u), 0x9000u);
}

/* The characters of T=0 in order; what the card sends after the last of them (tests/test_iso_t0.c feed). */
static size_t f26_feed(urdos_t0 *t0, const uint8_t *chars, size_t len, uint8_t *sent, size_t cap)
{
    size_t i;
    size_t n = 0u;
    bool changed = false;

    for (i = 0u; i < len; i++) {
        n = urdos_t0_take(t0, chars[i], sent, cap, &changed);
        if (i + 1u < len && n != 0u) {
            break;
        }
    }
    return n;
}

/*
 * Over T=0 (TS 102 221 v18.4 clause 7.2.2): the first header after a warm reset, '80 20 56 78 02', is the applet's, so
 * its P3 is Lc and the card sends the ACK for the data (clause 7.3.1.1.3); without urdos_card_p3_is_le seeing the
 * default it would be Le and the command run without its data.
 */
static void f26_t0(bool files)
{
    static urdos_t0 t0;
    static const uint8_t header[5] = { 0x80u, 0x20u, 0x56u, 0x78u, 0x02u };
    static const uint8_t data[2] = { 0xAAu, 0xBBu };
    static const uint8_t keeps[5] = { 0x00u, 0xEEu, 0x00u, 0x00u, 0x02u };
    static const uint8_t closed[5] = { 0x81u, 0x20u, 0x56u, 0x78u, 0x02u };
    uint8_t atr[URDOS_ATR_MAX];
    uint8_t sent[URDOS_T0_SEND_MAX];
    size_t n;

    if (!f26_card(files, true, TEST_ON_SLICE_PAGE)) {
        CHECK(false);
        return;
    }
    (void)urdos_t0_activate(&t0, &card, false, atr, sizeof(atr));
    CHECK(urdos_applet_rt_default_pending(&card));
    CHECK(!urdos_card_p3_is_le(&card, header));
    /* Asking selected nothing. */
    CHECK(urdos_applet_rt_default_pending(&card) && card.sel.application == URDOS_APPLICATION_NONE);
    n = f26_feed(&t0, header, sizeof(header), sent, sizeof(sent));
    CHECK(n == 1u && sent[0] == 0x20u);
    n = f26_feed(&t0, data, sizeof(data), sent, sizeof(sent));
    CHECK(n == 2u && sent[0] == 0x90u && sent[1] == 0x00u);
    CHECK(f26_taken());
    CHECK(f26_restart(files));
    CHECK_EQ_U(f23_state(), 1u);
    /* A header the card keeps (inter-industry '00 EE'): P3 is Le as before, '6D 00' on the header alone. */
    CHECK(f26_restart(files));
    (void)urdos_t0_activate(&t0, &card, false, atr, sizeof(atr));
    CHECK(urdos_card_p3_is_le(&card, keeps));
    n = f26_feed(&t0, keeps, sizeof(keeps), sent, sizeof(sent));
    CHECK(n == 2u && sent[0] == 0x6Du && sent[1] == 0x00u);
    CHECK(f26_taken());
    /*
     * The same instruction on channel 1, not open, as the first header: the default is the basic channel's, so P3 is Le as on a
     * card with no such applet (no ACK for a channel that is not there), whatever channel the last command came on.
     */
    CHECK(f26_restart(files));
    (void)urdos_t0_activate(&t0, &card, false, atr, sizeof(atr));
    CHECK(urdos_card_p3_is_le(&card, closed));
    n = f26_feed(&t0, closed, sizeof(closed), sent, sizeof(sent));
    CHECK(n == 2u && sent[0] != 0x20u && sent[0] != 0x90u);
    printf("sems k47, f26, %s: over T=0 the first header after a reset is the implicitly selected applet's (the ACK for its data), "
           "one the card keeps its own, one of a channel not open is no applet's\n",
           files ? "a file system" : "no file system");
}

/*
 * card.c's judgement of a header while the default is due (urdos_card_p3_is_le) held to the runtime's routing once the
 * applet is selected, for every instruction of three classes: the two never differ, so the card's copy of the implicit
 * selection's rule cannot drift from the runtime's.
 */
static void f26_same_judgement(bool files)
{
    static const uint8_t CLASSES[3] = { 0x00u, 0x80u, 0xA0u };
    static bool before[3][256];
    unsigned differ = 0u;
    unsigned lc = 0u;
    unsigned c;
    unsigned ins;

    if (!f26_card(files, true, TEST_ON_SLICE_PAGE)) {
        CHECK(false);
        return;
    }
    for (c = 0u; c < 3u; c++) {
        for (ins = 0u; ins < 256u; ins++) {
            const uint8_t header[5] = { CLASSES[c], (uint8_t)ins, 0x00u, 0x00u, 0x02u };

            before[c][ins] = urdos_card_p3_is_le(&card, header);
        }
    }
    CHECK(urdos_applet_rt_default_pending(&card) && card.sel.application == URDOS_APPLICATION_NONE);
    CHECK_EQ_U(f26_hex("80F2000C00"), files ? 0x9000u : 0x6F00u);
    CHECK(f26_taken());
    for (c = 0u; c < 3u; c++) {
        for (ins = 0u; ins < 256u; ins++) {
            const uint8_t header[5] = { CLASSES[c], (uint8_t)ins, 0x00u, 0x00u, 0x02u };
            bool after = urdos_card_p3_is_le(&card, header);

            if (after != before[c][ins]) {
                differ++;
                if (differ <= 5u) {
                    printf("  sems k47, f26: '%02X %02X 00 00 02' judged %s while the default was due, %s once selected\n", CLASSES[c], ins,
                           before[c][ins] ? "Le" : "Lc", after ? "Le" : "Lc");
                }
            }
            lc += after ? 0u : 1u;
        }
    }
    CHECK_EQ_U(differ, 0u);
    /* The applet's instructions are among them: P3 '02' is its Lc. */
    CHECK(lc > 0u && !before[1][0x20u]);
    printf("sems k47, f26, %s: the header's judgement while the default is due equals the routing's once selected for 768 "
           "instructions (%u of them Lc)\n",
           files ? "a file system" : "no file system", lc);
}

/* A power cut at every flash operation of the first command after a reset (INS '20', its write and the selection). */
static void f26_cuts(bool files, test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned seen[3] = { 0u, 0u, 0u };
    unsigned long total;
    unsigned long k;
    unsigned st;

    if (!f26_card(files, true, backing)) {
        CHECK(false);
        return;
    }
    CHECK_EQ_U(f23_state(), 0u);
    CHECK(f26_restart(files));
    memcpy(image, card_flash.bytes, card_flash.api.size);
    total = card_flash.ops;
    CHECK_EQ_U(f23_write(0x5678u), 0x9000u);
    total = card_flash.ops - total;
    CHECK(f26_taken());
    CHECK(f26_restart(files));
    CHECK_EQ_U(f23_state(), 1u);
    CHECK(total > 0u);
    for (k = 1u; k <= total && k < 4000u; k++) {
        unsigned s;

        for (s = 0u; s < 3u; s++) {
            memcpy(card_flash.bytes, image, card_flash.api.size);
            if (!f26_restart(files)) {
                CHECK(false);
                return;
            }
            card_flash.cut_at = card_flash.ops + k;
            card_flash.style = styles[s];
            card_flash.rng = (uint32_t)(k * 7919u + s) | 1u;
            /* A command whose transaction did not hold leaves the card as before it: the default selection undone. */
            if (f23_write(0x5678u) != 0x9000u) {
                CHECK(card.sel.application == URDOS_APPLICATION_NONE);
            }
            card_flash.cut_at = 0u;
            if (!f26_restart(files)) {
                CHECK(false);
                return;
            }
            st = f23_state();
            seen[st]++;
            CHECK(st != 2u);
            if (st == 2u) {
                printf("  sems k47, f26, %s: a cut at operation %lu of the first INS '20' (style %u) left the applet's elements torn\n",
                       test_backing_name(backing), k, s);
            }
        }
    }
    CHECK(seen[0] > 0u);
    CHECK(seen[1] > 0u);
    printf("sems k47, f26, %s, %s: the first INS '20' after a reset cut at each of %lu flash operations in 3 styles: %u times all old, "
           "%u times all new, %u otherwise\n",
           files ? "a file system" : "no file system", test_backing_name(backing), total, seen[0], seen[1], seen[2]);
}

static void test_f26_first_command(void)
{
    f26_first(true);
    f26_first(false);
    f26_none(true);
    f26_none(false);
    f26_channel(true);
    f26_channel(false);
    f26_t0(true);
    f26_t0(false);
    f26_same_judgement(true);
    f26_same_judgement(false);
    f26_cuts(true, TEST_ON_SLICE_PAGE);
    f26_cuts(true, TEST_ON_SLICE_SECTOR);
    f26_cuts(false, TEST_ON_SLICE_PAGE);
    f26_cuts(false, TEST_ON_SLICE_SECTOR);
    urdos_elf_upgrade_switch(false);
}

void test_sems_k47(void);
void test_sems_k47(void)
{
    test_k47_tables();
    test_k47_script();
    test_k47_store_data_blocks();
    test_k47_binding();
    test_k47_rotation();
    test_k47_store_key();
    test_k47_pull_key_gp1();
    test_k47_pull_key_gp1_refusals();
    test_k47_pull_key_gp3();
    test_k47_elf_block();
    test_k47_elf_update();
    test_k47_power_cuts();
    test_f23_applet_without_files();
    test_f26_first_command();
    urdos_elf_upgrade_switch(false);
    test_platform_objects = 0u;
}

/*
 * ==== the Supplementary Security Domains a SEMS script makes ====
 *
 * GP Amendment I v1.2 clause 7.9 (SEMS_INSTALL_FOR_INSTALL of a domain, the ISD-A as Target), clauses 7.12 and 7.14 (its
 * keys), clause 7.10 (SEMS_DELETE); GPCS v2.4 clauses 5.3.2 (life cycle), 6.6 (privileges), 11.4 (GET STATUS); register
 * pages UX-50 and UD-23.
 */

static const char *const K52_SECURED[] = {
    SEMS_K52_SECURED_1,  SEMS_K52_SECURED_2,  SEMS_K52_SECURED_3,  SEMS_K52_SECURED_4,  SEMS_K52_SECURED_5,  SEMS_K52_SECURED_6,
    SEMS_K52_SECURED_7,  SEMS_K52_SECURED_8,  SEMS_K52_SECURED_9,  SEMS_K52_SECURED_10, SEMS_K52_SECURED_11, SEMS_K52_SECURED_12,
    SEMS_K52_SECURED_13, SEMS_K52_SECURED_14, SEMS_K52_SECURED_15, SEMS_K52_SECURED_16, SEMS_K52_SECURED_17, SEMS_K52_SECURED_18,
};
static const char *const K52_WANT[] = {
    SEMS_K52_WANT_1,  SEMS_K52_WANT_2,  SEMS_K52_WANT_3,  SEMS_K52_WANT_4,  SEMS_K52_WANT_5,  SEMS_K52_WANT_6,
    SEMS_K52_WANT_7,  SEMS_K52_WANT_8,  SEMS_K52_WANT_9,  SEMS_K52_WANT_10, SEMS_K52_WANT_11, SEMS_K52_WANT_12,
    SEMS_K52_WANT_13, SEMS_K52_WANT_14, SEMS_K52_WANT_15, SEMS_K52_WANT_16, SEMS_K52_WANT_17, SEMS_K52_WANT_18,
};

static bool k52_index(const char *aid_hex, uint8_t *index)
{
    uint8_t aid[16];
    size_t n = hex_bytes(aid_hex, aid, sizeof(aid));
    urdos_sd sd;

    return urdos_sd_by_aid(&card.platform->fs, aid, (uint8_t)n, index) && urdos_sd_read(&card.platform->fs, *index, &sd) && sd.aid_len == n;
}

static uint8_t k52_life(const char *aid_hex)
{
    uint8_t index = 0u;
    urdos_sd sd;

    return (k52_index(aid_hex, &index) && urdos_sd_read(&card.platform->fs, index, &sd)) ? sd.life_cycle : 0u;
}

static bool k52_owned(const char *aid_hex)
{
    uint8_t aid[16];
    size_t n = hex_bytes(aid_hex, aid, sizeof(aid));
    urdos_sems_owner o;

    return urdos_sems_owner_find(&card.platform->fs, aid, n, &o) && o.what == (uint8_t)URDOS_SEMS_OWNED_SD;
}

static bool k52_keys_are(const char *aid_hex, uint8_t version, uint8_t type, const uint8_t *keys, uint8_t each)
{
    urdos_sd_keyset set;
    uint8_t index = 0u;
    unsigned k;
    bool ok = k52_index(aid_hex, &index) && urdos_sd_keyset_read(&card.platform->fs, index, version, &set);

    for (k = 0u; ok && k < URDOS_SD_KEYS; k++) {
        ok = set.keys[k].type == type && set.keys[k].len == each && memcmp(set.keys[k].data, &keys[k * each], each) == 0;
    }
    urdos_wipe(&set, sizeof(set));
    return ok;
}

/* The platform's objects in use. */
static unsigned k52_objects(void)
{
    urdos_object_info info;
    urdos_object o;
    unsigned n = 0u;

    /* The table's entries in use (object_count is its high-water mark: a deleted entry is reused, not shifted). */
    for (o = 0u; o < URDOS_OBJECT_SLOTS; o++) {
        if (urdos_fs_object_info(&card.platform->fs, o, &info)) {
            n++;
        }
    }
    return n;
}

/* Whether `n` octets occur anywhere in what the platform's storage gives back (its pages deciphered). */
static bool k52_in_store(const uint8_t *d, size_t n)
{
    const urdos_storage *st = card.platform->fs.storage;
    static uint8_t page[4096u + 64u];
    uint32_t at;

    for (at = 0u; at < st->size; at += 4096u) {
        size_t len = (st->size - at > sizeof(page)) ? sizeof(page) : (size_t)(st->size - at);
        size_t k;

        if (!st->read(st->ctx, at, page, len)) {
            return true;
        }
        for (k = 0u; k + n <= len; k++) {
            if (memcmp(&page[k], d, n) == 0) {
                return true;
            }
        }
    }
    return false;
}

/* 'X': Table 6-7's '61' {'43' '40', '44'} with a Target's response of data, held by tests/sems_reference.py. */
static bool k52_answer_is(unsigned sw, const char *want)
{
    if (want[0] == 'X') {
        return sw == 0x9000u && out_len > 9u && out[0] == 0x61u;
    }
    return answer_is(sw, want);
}

/*
 * The script of tools/vectors/sems.py (k52_commands): three SSDs made under the ISD-A, keyed by SEMS_STORE_KEY (both
 * modes), SEMS_PULL_KEY_GP scenario #3 with the Host and Card ID and scenario #1 in parts, listed by GET STATUS and one
 * deleted. The responses go to the probe for tests/sems_reference.py.
 */
static void test_k52_script(void)
{
    uint8_t want[48];
    urdos_sd_keyset set;
    uint8_t index = 0u;
    unsigned i;

    k47_card(K47_CERT | K47_CASD | K47_ECKA);
    session_with(SEMS_CERT_ROOT, SEMS_K52_FRAME);
    CHECK_EQ_U(sizeof(K52_SECURED) / sizeof(K52_SECURED[0]), SEMS_K52_COUNT);
    for (i = 0u; i < SEMS_K52_COUNT; i++) {
        unsigned sw = script(0x00u, K52_SECURED[i]);

        answer_probe("k52cmd", i + 1u, sw);
        if (!k52_answer_is(sw, K52_WANT[i])) {
            printf("sems k52: command %u answered %04X, %u octets; the script wants %s\n", i + 1u, sw, (unsigned)out_len, K52_WANT[i]);
            CHECK(false);
        }
    }
    session_end();
    /* SSD A gone with its owner record; B with scenario #3's keys (casd.py's), C with scenario #1's key. */
    CHECK(!k52_index(SEMS_K52_SSD_A, &index) && !k52_owned(SEMS_K52_SSD_A));
    CHECK(k52_owned(SEMS_K52_SSD_B) && k52_owned(SEMS_K52_SSD_C));
    CHECK_EQ_U(k52_life(SEMS_K52_SSD_B), (unsigned)URDOS_SD_PERSONALIZED);
    CHECK_EQ_U(k52_life(SEMS_K52_SSD_C), 0x07u);
    CHECK(hex_bytes(SEMS_K52_GP3_KEYS, want, sizeof(want)) == 48u && k52_keys_are(SEMS_K52_SSD_B, 0x30u, 0x88u, want, 16u));
    if (k52_index(SEMS_K52_SSD_C, &index) && urdos_sd_keyset_read(&card.platform->fs, index, 0x01u, &set)) {
        CHECK(set.keys[0].type == 0x80u && set.keys[0].len == 16u);
        probe_hex("k52 gp1 rgk", set.keys[0].data, 16u);
        urdos_wipe(&set, sizeof(set));
    } else {
        CHECK(false);
    }
    CHECK_EQ_U(urdos_sd_platform_ssds(&card), 2u);
    printf("sems k52: the script of tools/vectors/sems.py, %u secured commands as it says: three SSDs made, keyed, listed, "
           "one deleted\n", (unsigned)SEMS_K52_COUNT);
}

/* The ISD-A's own command over SCP03 (as tests/test_ara_resident.c's sd_command), outside any SEMS script. */
static uint16_t k52_room_limit;
static bool k52_profile;

static unsigned k52_scp03_of(uint8_t domain, urdos_sw (*handler)(urdos_card *, const urdos_sd_call *, const urdos_command *, urdos_response *),
                             uint8_t ins, uint8_t p1, uint8_t p2, const char *hex, uint8_t *reply, size_t *reply_len)
{
    static uint8_t data[300];
    size_t len = hex_bytes(hex, data, sizeof(data));
    urdos_sd_call call;
    urdos_command c;
    urdos_response r;
    unsigned sw;

    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP03;
    call.domain = domain;
    call.key_domain = domain;
    call.platform = !k52_profile;
    call.key_version = 0x30u;
    call.level = URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC;
    call.response_room = (k52_room_limit != 0u) ? k52_room_limit : URDOS_RESPONSE_MAX;
    memset(&c, 0, sizeof(c));
    c.cla = 0x80u;
    c.ins = ins;
    c.p1 = p1;
    c.p2 = p2;
    c.has_p3 = true;
    c.data = (len > 0u) ? data : NULL;
    c.data_len = (uint16_t)len;
    r.buf = reply;
    r.len = 0u;
    work_begins();
    sw = handler(&card, &call, &c, &r);
    work_ends();
    *reply_len = r.len;
    return sw;
}

#define k52_scp03(...) k52_scp03_of(URDOS_ISD_A_INDEX, __VA_ARGS__)

static bool k52_has(const uint8_t *d, size_t n, const char *hex)
{
    uint8_t w[20];
    size_t m = hex_bytes(hex, w, sizeof(w));
    size_t k;

    for (k = 0u; k + m <= n; k++) {
        if (memcmp(&d[k], w, m) == 0) {
            return true;
        }
    }
    return false;
}

/* Every refusal of the domain a script makes, each by its own input (register page UD-23). */
static void test_k52_refusals(void)
{
    static uint8_t reply[URDOS_RESPONSE_MAX];
    uint8_t keys[48];
    size_t reply_len = 0u;
    uint8_t index = 0u;
    char aid[24];
    unsigned k;

    k47_card(K47_CERT);
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    /* GPCS v2.4 Table 6-1 Card Reset ('04' of the first octet): the platform's SSD has it not ('6A80', UD-23). */
    CHECK_EQ_U(ssd_install(K52_X, 0x0Cu, "0184", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_INCORRECT_DATA);
    /* Delegated Management ('20' of the first octet): no content management in the ISD-A's package area (UD-23). */
    CHECK_EQ_U(ssd_install(K52_X, 0x0Cu, "01A0", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_INCORRECT_DATA);
    /* Authorized Management: granted by the ISD alone (UICC Configuration v2.0 clause 3.1.1), the ISD-A is none. */
    CHECK_EQ_U(ssd_install(K52_X, 0x0Cu, "03804000", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_INCORRECT_DATA);
    /*
     * '03804000' lacks Trusted Path, which urdos_privileges_check refuses first. With
     * Trusted Path ('0380C000') and with Mandated DAP Verification and its DAP Verification ('03C18000') the privileges
     * are whole, and only urdos_privileges_grantable refuses them: the ISD-A is no ISD (UICC Configuration v2.0 clause 3.1.1).
     */
    CHECK_EQ_U(ssd_install(K52_X, 0x0Cu, "0380C000", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ssd_install(K52_X, 0x0Cu, "03C18000", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_INCORRECT_DATA);
    /* Implicit selection ('CF' in 'EF') and UICC System Specific Parameters ('EA'): no interface on the platform (UD-23). */
    CHECK_EQ_U(ssd_install(K52_X, 0x0Cu, "0180", "07C900EF03CF0101"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(ssd_install(K52_X, 0x0Cu, "0180", "06C900EA028000"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_INCORRECT_DATA);
    /* An 'EA' with no member: no toolkit parameter for the other checks to refuse, the platform's refusal alone. */
    CHECK_EQ_U(ssd_install(K52_X, 0x0Cu, "0180", "04C900EA00"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_INCORRECT_DATA);
    CHECK(!k52_index(K52_X, &index) && !k52_owned(K52_X));
    /* One name space with the enabled profile's domains: the MNO-SD's AID taken ('6985', GPCS v2.4 Table 11-55). */
    CHECK_EQ_U(ssd_install(TEST_MNO_SD, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* An SSD left INSTALLED ('04' alone) takes its keys and stays INSTALLED (CIC v2.1 clause 3.3.2: from SELECTABLE). */
    CHECK_EQ_U(ssd_install(K52_Z, 0x04u, "0180", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    CHECK_EQ_U(k52_store(SEMS_K41_ISD_A, K52_Z, 0x01u, 0x30u, 0x88u, K52_AES_KEYS), URDOS_SW_OK);
    CHECK_EQ_U(k52_life(K52_Z), 0x03u);
    /*
     * The parent SD's AID not the SSD's associated domain: '6A88' (UX-50), each right after its domain's install (a refused
     * command is no precondition of the next, Table 7-33); one of the ISD-A's length that differs in its last octet too.
     */
    CHECK_EQ_U(ssd_install(K52_W, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(k52_store(TEST_MNO_SD, K52_W, 0x01u, 0x30u, 0x88u, K52_AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(ssd_install(K52_V, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(k52_store("F05572644F5349534442", K52_V, 0x01u, 0x30u, 0x88u, K52_AES_KEYS), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK(!urdos_sd_keyset_present(&card.platform->fs, (uint8_t)(k52_index(K52_W, &index) ? index : 0xFFu), 0x30u));
    CHECK(!urdos_sd_keyset_present(&card.platform->fs, (uint8_t)(k52_index(K52_V, &index) ? index : 0xFFu), 0x30u));
    /* The right one: PERSONALIZED. */
    CHECK_EQ_U(ssd_install(K52_Y, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(k52_life(K52_Y), 0x07u);
    CHECK_EQ_U(k52_store(SEMS_K41_ISD_A, K52_Y, 0x01u, 0x30u, 0x88u, K52_AES_KEYS), URDOS_SW_OK);
    CHECK_EQ_U(k52_life(K52_Y), (unsigned)URDOS_SD_PERSONALIZED);
    CHECK(hex_bytes(K52_AES_KEYS, keys, sizeof(keys)) == 48u && k52_keys_are(K52_Y, 0x30u, 0x88u, keys, 16u));
    /* AES-192 and AES-256 base keys diversified (clause 7.14.4): taken. */
    CHECK_EQ_U(k52_store(SEMS_K41_ISD_A, K52_Y, 0x02u, 0x31u, 0x88u,
                         "000102030405060708090A0B0C0D0E0F1011121314151617" "18191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F"
                         "303132333435363738393A3B3C3D3E3F4041424344454647"),
               URDOS_SW_OK);
    CHECK_EQ_U(k52_store(SEMS_K41_ISD_A, K52_Y, 0x02u, 0x32u, 0x88u,
                         "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"
                         "202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F"
                         "404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F"),
               URDOS_SW_OK);
    /* Each diversified to one AES block (16 octets); base and keys to the probe, tests/sems_reference.py computes them. */
    if (k52_index(K52_Y, &index)) {
        static const char *const bases[2] = {
            "000102030405060708090A0B0C0D0E0F1011121314151617" "18191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F"
            "303132333435363738393A3B3C3D3E3F4041424344454647",
            "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"
            "202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F"
            "404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F",
        };
        unsigned v;

        for (v = 0u; v < 2u; v++) {
            urdos_sd_keyset set;
            uint8_t base[96];
            char name[32];
            size_t n = hex_bytes(bases[v], base, sizeof(base));

            CHECK(urdos_sd_keyset_read(&card.platform->fs, index, (uint8_t)(0x31u + v), &set));
            CHECK(set.keys[0].len == 16u && set.keys[1].len == 16u && set.keys[2].len == 16u);
            snprintf(name, sizeof(name), "k52 div%u base", (unsigned)(n / 3u));
            probe_hex(name, base, n);
            memcpy(base, set.keys[0].data, 16u);
            memcpy(&base[16], set.keys[1].data, 16u);
            memcpy(&base[32], set.keys[2].data, 16u);
            snprintf(name, sizeof(name), "k52 div%u keys", (unsigned)(n / 3u));
            probe_hex(name, base, 48u);
            urdos_wipe(&set, sizeof(set));
        }
    }
    /* The platform's limit: URDOS_SD_PLATFORM_SSD_MAX domains, the next '6A84' (GPCS v2.4 Table 11-55, budget.json). */
    for (k = urdos_sd_platform_ssds(&card); k < URDOS_SD_PLATFORM_SSD_MAX; k++) {
        snprintf(aid, sizeof(aid), "A000000151535344%02X", 0x40u + k);
        CHECK_EQ_U(ssd_install(aid, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
        CHECK_EQ_U(tsw, URDOS_SW_OK);
    }
    CHECK_EQ_U(urdos_sd_platform_ssds(&card), URDOS_SD_PLATFORM_SSD_MAX);
    CHECK_EQ_U(ssd_install(K52_X, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_NOT_ENOUGH_MEMORY);
    session_end();
    /* Outside a script: the ISD-A's INSTALL of a domain '6985', its DELETE of a script's SSD '6985'. */
    CHECK_EQ_U(k52_scp03(urdos_sd_install, 0xE6u, 0x0Cu, 0x00u, "07A0000001515350" "08A000000151535041" "09" K52_X "0180" "02C900" "00",
                         reply, &reply_len),
               URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(k52_scp03(urdos_sd_delete, 0xE4u, 0x00u, 0x00u, "4F09" K52_Y, reply, &reply_len), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK(k52_index(K52_Y, &index) && k52_owned(K52_Y));
    /* GET STATUS of the ISD-A over SCP03 (GPCS v2.4 Table 11-33, P1 '40'): the script's SSDs listed with it. */
    CHECK_EQ_U(k52_scp03(urdos_sd_get_status, 0xF2u, 0x40u, 0x02u, "4F00", reply, &reply_len), URDOS_SW_OK);
    CHECK(k52_has(reply, reply_len, "4F09" K52_Y "9F70010F") && k52_has(reply, reply_len, "4F09" K52_Z "9F700103"));
    CHECK(k52_has(reply, reply_len, "4F0A" SEMS_K41_ISD_A));
    /* The same in parts (CIC v2.1 clause 5.6.2.4): what fits, '63 10', then P2 '03' for the next; each domain once. */
    {
        static uint8_t all[URDOS_RESPONSE_MAX * 4u];
        size_t total = 0u;
        unsigned sw;
        unsigned rounds;

        k52_room_limit = 60u;
        sw = k52_scp03(urdos_sd_get_status, 0xF2u, 0x40u, 0x02u, "4F00", reply, &reply_len);
        CHECK_EQ_U(sw, 0x6310u);
        for (rounds = 0u; rounds < 12u && total + reply_len <= sizeof(all); rounds++) {
            memcpy(&all[total], reply, reply_len);
            total += reply_len;
            if (sw != 0x6310u) {
                break;
            }
            sw = k52_scp03(urdos_sd_get_status, 0xF2u, 0x40u, 0x03u, "4F00", reply, &reply_len);
        }
        k52_room_limit = 0u;
        CHECK_EQ_U(sw, 0x9000u);
        CHECK(rounds >= 2u);
        CHECK(k52_has(all, total, "4F0A" SEMS_K41_ISD_A) && k52_has(all, total, "4F09" K52_Y) && k52_has(all, total, "4F09" K52_Z) &&
              k52_has(all, total, "4F09" K52_W) && k52_has(all, total, "4F09" K52_V));
        {
            uint8_t y[11];
            size_t at;
            unsigned seen = 0u;

            CHECK_EQ_U(hex_bytes("4F09" K52_Y, y, sizeof(y)), 11u);
            for (at = 0u; at + 11u <= total; at++) {
                seen += memcmp(&all[at], y, 11u) == 0 ? 1u : 0u;
            }
            CHECK_EQ_U(seen, 1u);
        }
    }
    /* A profile's INSTALL of a domain under an AID a script's SSD holds: '6985' (one name space, GPCS v2.4 Table 11-55). */
    k52_profile = true;
    CHECK_EQ_U(k52_scp03_of(0u, urdos_sd_install, 0xE6u, 0x0Cu, 0x00u,
                            "07A0000001515350" "08A000000151535041" "09" K52_Y "0180" "02C900" "00", reply, &reply_len),
               URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* Beside it, the same INSTALL under a free AID is made: the refusal above is the name space's. */
    CHECK_EQ_U(k52_scp03_of(0u, urdos_sd_install, 0xE6u, 0x0Cu, 0x00u,
                            "07A0000001515350" "08A000000151535041" "09" "A00000015153534439" "0180" "02C900" "00", reply, &reply_len),
               URDOS_SW_OK);
    k52_profile = false;
    /* P1 '80' (the ISD-A with Global Registry, GPCS v2.4 Table 6-1 b3 of the second octet): the ISD-A alone, none of its SSDs. */
    {
        urdos_sd isda;

        work_begins();
        CHECK(urdos_sd_read(&card.platform->fs, URDOS_ISD_A_INDEX, &isda));
        isda.privileges[1] |= 0x04u;
        CHECK(urdos_sd_write(&card.platform->fs, URDOS_ISD_A_INDEX, &isda));
        work_ends();
        CHECK_EQ_U(k52_scp03(urdos_sd_get_status, 0xF2u, 0x80u, 0x02u, "4F00", reply, &reply_len), URDOS_SW_OK);
        CHECK(k52_has(reply, reply_len, "4F0A" SEMS_K41_ISD_A) && !k52_has(reply, reply_len, "4F09" K52_Y));
        /* P1 '40' with Global Registry: every script SSD. */
        CHECK_EQ_U(k52_scp03(urdos_sd_get_status, 0xF2u, 0x40u, 0x02u, "4F00", reply, &reply_len), URDOS_SW_OK);
        CHECK(k52_has(reply, reply_len, "4F09" K52_Y) && k52_has(reply, reply_len, "4F09" K52_W));
    }
    printf("sems k52: an SSD with Card Reset, Authorized Management, 'CF' or 'EA' '6A80', a taken AID '6985', the wrong parent "
           "'6A88', the %uth past the limit '6A84', INSTALL and DELETE outside a script '6985', GET STATUS lists them\n",
           (unsigned)URDOS_SD_PLATFORM_SSD_MAX + 1u);
}

/* EXTERNAL AUTHENTICATE of `level` with its C-MAC over the zero chaining value (Amendment D v1.1.2 clause 6.2.3). */
static unsigned k52_external_authenticate(urdos_scp03 *session, uint8_t level)
{
    uint8_t ea[21] = { 0x84u, 0x82u, 0x00u, 0x00u, 0x10u };
    uint8_t input[URDOS_SCP03_BLOCK + 13u];
    uint8_t mac[URDOS_SCP03_BLOCK];

    ea[2] = level;
    memcpy(&ea[5], session->host_cryptogram, 8u);
    memset(input, 0, URDOS_SCP03_BLOCK);
    memcpy(&input[URDOS_SCP03_BLOCK], ea, 13u);
    CHECK(urdos_aes_cmac(session->s_mac, session->key_len, input, sizeof(input), mac, sizeof(mac)));
    memcpy(&ea[13], mac, 8u);
    return run(ea, sizeof(ea));
}

/* The script's SSD selected by the terminal (GPCS v2.4 clause 5.3.2.2) and opened under the key set SEMS_STORE_KEY gave. */
static void test_k52_select(void)
{
    urdos_scp03 *session;
    unsigned sw;

    k47_card(K47_CERT | K52_KEYED);
    CHECK_EQ_U(k52_life(K52_Y), (unsigned)URDOS_SD_PERSONALIZED);
    sw = run_hex("00A4040009" K52_Y);
    CHECK(sw == 0x9000u || (sw & 0xFF00u) == 0x6100u);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    CHECK_EQ_U(run_hex("00C000001D"), 0x9000u);
    /* Table E-3's key information: the key set '30' and SCP03. */
    CHECK(out_len == 31u && out[10] == 0x30u && out[11] == 0x03u);
    session = urdos_domain_session_of(&card, 0u);
    CHECK(session != NULL);
    if (session == NULL) {
        return;
    }
    CHECK_EQ_U(k52_external_authenticate(session, 0x01u), 0x9000u);
    CHECK_EQ_U(urdos_scp03_level(session), URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    /*
     * In its own session the script's SSD manages no content of the platform's: it holds neither Authorized nor Delegated
     * Management (UD-23), so INSTALL [for load], DELETE of the ISD-A or of the SEMS Application and SET STATUS of the
     * ISD-A are refused by their handlers (GPCS v2.4 clauses 11.2.2, 11.5.2, 11.10.2), whatever the session's level.
     */
    {
        static uint8_t reply[URDOS_RESPONSE_MAX];
        size_t reply_len = 0u;
        uint8_t me = 0u;

        CHECK(k52_index(K52_Y, &me));
        CHECK(k52_scp03_of(me, urdos_sd_install, 0xE6u, 0x02u, 0x00u, "07A0000001515350" "00" "00" "00" "00", reply, &reply_len) != 0x9000u);
        CHECK(k52_scp03_of(me, urdos_sd_delete, 0xE4u, 0x00u, 0x00u, "4F0A" SEMS_K41_ISD_A, reply, &reply_len) != 0x9000u);
        CHECK(k52_scp03_of(me, urdos_sd_delete, 0xE4u, 0x00u, 0x00u, "4F0D" INSTANCE_HEX, reply, &reply_len) != 0x9000u);
        CHECK(k52_scp03_of(me, urdos_sd_set_status, 0xF0u, 0x40u, 0x83u, SEMS_K41_ISD_A, reply, &reply_len) != 0x9000u);
        CHECK(k52_index(K52_Y, &me) && k52_owned(K52_Y));
        CHECK_EQ_U(k52_life(K52_Y), (unsigned)URDOS_SD_PERSONALIZED);
        {
            urdos_sd isda;

            CHECK(urdos_sd_read(&card.platform->fs, URDOS_ISD_A_INDEX, &isda) && isda.life_cycle == URDOS_SD_PERSONALIZED);
        }
    }
    /*
     * [first or only] and [next occurrence] by a partial AID (GPCS v2.4 clause 11.9.2.2) over two script SSDs: by their
     * index, after the profile's domains, the ISD-A and the CASD, then none.
     */
    ssd_by_script(K52_Z);
    {
        uint8_t y = 0u;
        uint8_t z = 0u;

        CHECK(k52_index(K52_Y, &y) && k52_index(K52_Z, &z) && y < z);
        sw = run_hex("00A4040008" "A000000151535344");
        CHECK((sw & 0xFF00u) == 0x6100u && card.sel.domain_platform && card.sel.domain == y);
        sw = run_hex("00A4040208" "A000000151535344");
        CHECK((sw & 0xFF00u) == 0x6100u && card.sel.domain_platform && card.sel.domain == z);
        CHECK_EQ_U(run_hex("00A4040208" "A000000151535344"), 0x6A82u);
        CHECK(card.sel.domain_platform && card.sel.domain == z);
    }
    /* A LOCKED one is not selected (GPCS v2.4 clause 5.3.2.2): the next of the AID is none. */
    work_begins();
    {
        uint8_t index = 0u;

        CHECK(k52_index(K52_Y, &index) && urdos_sd_life_cycle_write(&card.platform->fs, index, 0x83u));
    }
    work_ends();
    CHECK(run_hex("00A4040009" K52_Y) == 0x6A82u);
    printf("sems k52: the script's SSD selected by the terminal, INITIALIZE UPDATE and EXTERNAL AUTHENTICATE under its key set "
           "'30'; LOCKED, not found\n");
}

/* SEMS_DELETE of the script's SSD: its record, keys, owner record gone, the keys' octets nowhere in the store. */
static void test_k52_delete(void)
{
    uint8_t keys[48];
    uint8_t index = 0u;
    uint16_t objects;

    k47_card(K47_CERT);
    objects = (uint16_t)k52_objects();
    k52_make_keyed();
    CHECK_EQ_U(k52_objects(), objects + 5u);
    CHECK(hex_bytes(K52_AES_KEYS, keys, sizeof(keys)) == 48u && k52_in_store(keys, 16u));
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(ex("54" "000000" "0B" "4F09" K52_Y), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    /* Its owner record gone with it: a GET STATUS of it is no longer the holder's (Table 7-6, '6985'). */
    CHECK_EQ_U(ex("4A00" "80F24002" "0B" "4F09" K52_Y), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* A domain made and given no keys (a cut between the two commands) is deleted as well. */
    CHECK_EQ_U(ssd_install(K52_Z, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(ex("54" "000000" "0B" "4F09" K52_Z), URDOS_SW_OK);
    CHECK_EQ_U(tsw, URDOS_SW_OK);
    session_end();
    CHECK(!k52_index(K52_Y, &index) && !k52_owned(K52_Y) && !k52_index(K52_Z, &index) && !k52_owned(K52_Z));
    CHECK_EQ_U(k52_objects(), objects);
    CHECK(!k52_in_store(keys, 16u) && !k52_in_store(&keys[16], 16u) && !k52_in_store(&keys[32], 16u));
    printf("sems k52: SEMS_DELETE of the script's SSD: record, key set and owner record gone, the keys wiped from the store\n");
}

/*
 * The store's room per SSD (budget.json "platform", URDOS_SD_PLATFORM_SSD_MAX): the objects and octets of the platform's
 * file system a script's domain takes, bare, with an AES-128 SCP03 key set, and with a triple DES key set.
 */
static void test_k52_room(void)
{
    uint16_t o0;
    uint16_t o1;
    uint16_t o2;
    uint16_t o3;
    uint32_t d0;
    uint32_t d1;
    uint32_t d2;
    uint32_t d3;

    k47_card(K47_CERT | K47_CASD | K47_ECKA);
    o0 = (uint16_t)k52_objects();
    d0 = card.platform->fs.data_used;
    open_session();
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(ssd_install(K52_Y, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
    o1 = (uint16_t)k52_objects();
    d1 = card.platform->fs.data_used;
    CHECK_EQ_U(k52_store(SEMS_K41_ISD_A, K52_Y, 0x01u, 0x30u, 0x88u, K52_AES_KEYS), URDOS_SW_OK);
    o2 = (uint16_t)k52_objects();
    d2 = card.platform->fs.data_used;
    CHECK_EQ_U(ssd_install(K52_Z, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(k52_store(SEMS_K41_ISD_A, K52_Z, 0x01u, 0x30u, 0x88u, K52_AES_KEYS), URDOS_SW_OK);
    CHECK_EQ_U(k52_store(SEMS_K41_ISD_A, K52_Z, 0x01u, 0x31u, 0x88u, K52_AES_KEYS), URDOS_SW_OK);
    o3 = (uint16_t)k52_objects();
    d3 = card.platform->fs.data_used;
    /* The limit's worst case as budget.json writes it: URDOS_SD_PLATFORM_SSD_MAX SSDs, each with an AES-128 key set. */
    CHECK_EQ_U(ssd_install(K52_W, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(k52_store(SEMS_K41_ISD_A, K52_W, 0x01u, 0x30u, 0x88u, K52_AES_KEYS), URDOS_SW_OK);
    CHECK_EQ_U(ssd_install(K52_V, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
    CHECK_EQ_U(k52_store(SEMS_K41_ISD_A, K52_V, 0x01u, 0x30u, 0x88u, K52_AES_KEYS), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sd_platform_ssds(&card), URDOS_SD_PLATFORM_SSD_MAX);
    session_end();
    printf("sems k52: room: %u keyed SSDs (one with two key sets): %u objects of %u, %lu octets of the platform's data in use\n",
           (unsigned)URDOS_SD_PLATFORM_SSD_MAX, k52_objects(), (unsigned)card.platform->fs.object_capacity,
           (unsigned long)card.platform->fs.data_used);
    printf("sems k52: room: the platform with the eUICC's keys, the CASD and the SEMS Application %u objects, %lu octets; an "
           "SSD %u objects, %lu octets; with an AES-128 key set %u, %lu; with two key sets %u, %lu; capacity %u objects\n",
           (unsigned)o0, (unsigned long)d0, (unsigned)(o1 - o0), (unsigned long)(d1 - d0), (unsigned)(o2 - o0),
           (unsigned long)(d2 - d0), (unsigned)(o3 - o2), (unsigned long)(d3 - d2), (unsigned)card.platform->fs.object_capacity);
    /*
     * budget.json's figure: an SSD 4 objects, 5 with one AES-128 key set; the limit's keyed SSDs within the 21 objects
     * ports/host/slot.c shape_for keeps for what scripts make.
     */
    CHECK_EQ_U(o1 - o0, 4u);
    CHECK_EQ_U(o2 - o0, 5u);
    CHECK(URDOS_SD_PLATFORM_SSD_MAX * (unsigned)(o2 - o0) <= 21u);
    CHECK(o0 + URDOS_SD_PLATFORM_SSD_MAX * (unsigned)(o2 - o0) + 1u <= card.platform->fs.object_capacity);
}

static void prepare_select(void)
{
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
}

static void prepare_install(void)
{
    CHECK_EQ_U(ex(SELECT_ISDA), URDOS_SW_OK);
    CHECK_EQ_U(ssd_install(K52_Y, 0x0Cu, "0180", "02C900"), URDOS_SW_OK);
}

static void act_k52_install(void)
{
    (void)ssd_install(K52_Y, 0x0Cu, "0180", "02C900");
}

static void act_k52_store(void)
{
    (void)k52_store(SEMS_K41_ISD_A, K52_Y, 0x01u, 0x30u, 0x88u, K52_AES_KEYS);
}

static void act_k52_delete(void)
{
    (void)ex("54" "000000" "0B" "4F09" K52_Y);
}

static bool made_k52_install(void)
{
    return k52_owned(K52_Y) && k52_life(K52_Y) == 0x07u;
}

static bool gone_k52_install(void)
{
    uint8_t index = 0u;

    return !k52_owned(K52_Y) && !k52_index(K52_Y, &index);
}

static bool made_k52_store(void)
{
    uint8_t keys[48];

    return hex_bytes(K52_AES_KEYS, keys, sizeof(keys)) == 48u && k52_keys_are(K52_Y, 0x30u, 0x88u, keys, 16u) &&
           k52_life(K52_Y) == (uint8_t)URDOS_SD_PERSONALIZED;
}

static bool gone_k52_store(void)
{
    uint8_t index = 0u;

    return k52_index(K52_Y, &index) && !urdos_sd_keyset_present(&card.platform->fs, index, 0x30u) && k52_life(K52_Y) == 0x07u;
}

static bool made_k52_delete(void)
{
    uint8_t keys[48];

    return gone_k52_install() && hex_bytes(K52_AES_KEYS, keys, sizeof(keys)) == 48u && !k52_in_store(keys, 16u);
}

static bool gone_k52_delete(void)
{
    return k52_owned(K52_Y) && made_k52_store();
}

/*
 * SEMS_PULL_KEY_GP scenario #3 with b2 (Table 7-25: the derivation random): '85' and '86' answered (Table 7-29), the DR
 * the card drew, the receipt and the key set to the probe; tests/sems_reference.py recomputes both with
 * tools/vectors/casd.py from the DR (Amd A v1.2 Table 3-27, Table 3-32).
 */
static void test_k52_gp3_dr(void)
{
    urdos_sd_keyset set;
    uint8_t keys[48];
    unsigned k;

    k47_card(K47_CERT | K47_ECKA | K47_SSD);
    open_session();
    /* The ascendant SD's AID not the SSD's associated domain: '6A88' (UX-50), nothing written. */
    {
        uint8_t d[200];
        size_t n = 0u;

        d[n++] = 0x30u;
        n += hex_bytes("0A" "F05572644F5349534442", &d[n], 11u);
        n += hex_bytes(SSD_LV, &d[n], 17u);
        n += hex_bytes("A610" "90020303" "950110" "800188" "810110" "830130", &d[n], 18u);
        d[n++] = 0x7Fu;
        d[n++] = 0x49u;
        d[n++] = 65u;
        n += hex_bytes(CASD_D_EPK, &d[n], 65u);
        installed_ssd();
        CHECK_EQ_U(pull_gp(d, n, 160u), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
        CHECK(!ssd_has(0x30u));
    }
    CHECK_EQ_U(scenario3_with("A610" "90020303" "950110" "800188" "810110" "830130", CASD_D_EPK, 65u), URDOS_SW_OK);
    CHECK(got == 36u && resp[0] == 0x85u && resp[1] == 0x10u && resp[18] == 0x86u && resp[19] == 0x10u);
    probe_hex("k52 dr response", resp, got);
    CHECK(urdos_sd_keyset_read(&card.platform->fs, SSD_AT, 0x30u, &set));
    for (k = 0u; k < URDOS_SD_KEYS; k++) {
        CHECK(set.keys[k].type == 0x88u && set.keys[k].len == 16u);
        memcpy(&keys[16u * k], set.keys[k].data, 16u);
    }
    probe_hex("k52 dr keys", keys, sizeof(keys));
    urdos_wipe(&set, sizeof(set));
    urdos_wipe(keys, sizeof(keys));
    session_end();
    printf("sems k52: SEMS_PULL_KEY_GP scenario #3 with the derivation random: '85' and '86', the keys to the probe\n");
}

void test_sems_k52(void);
void test_sems_k52(void)
{
    test_k52_script();
    test_k52_gp3_dr();
    test_k52_refusals();
    test_k52_select();
    test_k52_delete();
    test_k52_room();
    cut_each("K52 SEMS_INSTALL_FOR_INSTALL of an SSD", K47_CERT, prepare_select, act_k52_install, made_k52_install, gone_k52_install);
    cut_each("K52 SEMS_STORE_KEY into the script's SSD", K47_CERT, prepare_install, act_k52_store, made_k52_store, gone_k52_store);
    cut_each("K52 SEMS_DELETE of the script's SSD", K47_CERT | K52_KEYED, prepare_select, act_k52_delete, made_k52_delete, gone_k52_delete);
    test_platform_objects = 0u;
}
