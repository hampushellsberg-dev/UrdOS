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
 * UrdOS tests: the SEMS Application of GP Amendment I v1.2 (core/src/sems*.c): its tables transcribed a second time,
 * CERT.SP.AUT and its chain (clauses 4.5.2 and 6.2.5.1), the rights of Table 4-4, the Authentication Frame and the
 * secured commands of Figure 4-2 against the Service Provider's side made by tools/vectors/sems.py (Python's
 * `cryptography`, no code of the card's), SEMS_GET_DATA and SEMS_PULL_KEY, the session's reset events of clause
 * 4.6.2.1, the script execution status of clause 4.14 through a power cut at every flash operation of a command.
 *
 * With URDOS_SEMS_PROBE_OUT set, the SEMS_PULL_KEY response and the key set it wrote are written to that file for
 * tests/sems_reference.py, which checks them as the off-card entity of Figure 4-8 does.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "sems_card.h"
#include "store_cipher.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/sems.h"

#include "vectors/sems.inc"

#define INSTANCE_HEX "A00000015153454D5300000001"
#define SSD_INDEX 2u

static const uint8_t INSTANCE[URDOS_SEMS_INSTANCE_AID_LEN] = URDOS_SEMS_INSTANCE_AID;

/* ---- the tables, transcribed a second time ---- */

/* Table 7-2 (pages 75-76): the tag of each SEMS command, and whether this card executes it. */
static const struct {
    uint8_t tag;
    bool built;
} COMMANDS[] = {
    /* The virtual I/O, the PERSO block, the loading, installing and deleting commands built. */
    { 0x49u, true }, { 0x4Au, true }, { 0x4Eu, true }, { 0x4Fu, true }, { 0x51u, true }, { 0x52u, true },
    { 0x53u, true }, { 0x54u, true }, { 0x56u, true },  { 0x57u, true },
    /* The rest; the two of the ELF Upgrade with the process switched on only (off here). */
    { 0x58u, true }, { 0x59u, true }, { 0x5Bu, true }, { 0x5Du, true }, { 0x5Eu, false }, { 0x5Fu, false },
};

/* GPCS v2.4 Table B-2 (page 247): the curve references, and the two of clause 4.6.3.1 this card computes on. */
static const struct {
    uint8_t reference;
    bool computed;
} CURVES[] = {
    { 0x00u, true }, { 0x01u, false }, { 0x02u, false }, { 0x03u, true }, { 0x04u, false },
    { 0x05u, false }, { 0x06u, false }, { 0x07u, false }, { 0x08u, false }, { 0x09u, false },
};

static void test_sems_tables(void)
{
    static const uint8_t elf[] = URDOS_SEMS_ELF_AID;
    static const uint8_t updater[] = URDOS_SEMS_UPDATER_INSTANCE_AID;
    uint8_t want[URDOS_SEMS_INSTANCE_AID_LEN];
    size_t i;
    unsigned t;

    CHECK_EQ_U(sizeof(COMMANDS) / sizeof(COMMANDS[0]), URDOS_SEMS_CMD_COUNT);
    for (i = 0u; i < sizeof(COMMANDS) / sizeof(COMMANDS[0]); i++) {
        CHECK_EQ_U(urdos_sems_command_tag((urdos_sems_command)i), COMMANDS[i].tag);
        CHECK_EQ_U(urdos_sems_command_built((urdos_sems_command)i), COMMANDS[i].built);
        CHECK_EQ_U(urdos_sems_command_of(COMMANDS[i].tag), i);
    }
    /* Tags Table 7-2 lacks. */
    for (t = 0u; t < 256u; t++) {
        bool listed = false;

        for (i = 0u; i < sizeof(COMMANDS) / sizeof(COMMANDS[0]); i++) {
            listed = listed || COMMANDS[i].tag == t;
        }
        if (!listed) {
            CHECK_EQ_U(urdos_sems_command_of((uint8_t)t), URDOS_SEMS_CMD_COUNT);
        }
    }
    CHECK(!urdos_sems_command_built(URDOS_SEMS_CMD_COUNT));
    for (i = 0u; i < sizeof(CURVES) / sizeof(CURVES[0]); i++) {
        CHECK_EQ_U(urdos_sems_curve(CURVES[i].reference) != (uint8_t)URDOS_RSP_CURVE_NONE, CURVES[i].computed);
    }
    CHECK_EQ_U(urdos_sems_curve(0x00u), URDOS_RSP_CURVE_P256);
    CHECK_EQ_U(urdos_sems_curve(0x03u), URDOS_RSP_CURVE_BRAINPOOL_P256R1);
    CHECK_EQ_U(urdos_sems_curve(0x0Au), URDOS_RSP_CURVE_NONE);
    /* Annex A, Table A-1: the ELF A0000001515345 4D53 000100 and its instance A0000001515345 4D53 00000001. */
    CHECK_EQ_U(hex_bytes(INSTANCE_HEX, want, sizeof(want)), sizeof(want));
    CHECK(memcmp(INSTANCE, want, sizeof(want)) == 0);
    CHECK_EQ_U(sizeof(elf), URDOS_SEMS_ELF_AID_LEN);
    CHECK_EQ_U(elf[9], 0x00u);
    CHECK_EQ_U(elf[10], 0x01u);
    CHECK_EQ_U(updater[9], 0xFFu);
    /* Table A-2: SELECTABLE '5A', PERSONALIZED 'A5'. */
    CHECK_EQ_U(URDOS_SEMS_SELECTABLE, 0x5Au);
    CHECK_EQ_U(URDOS_SEMS_PERSONALIZED, 0xA5u);
    /* Clause 5.1.1: 255 - 32 = 223, 208 of whole blocks, 16 of them the next key: 192 for the command. */
    CHECK_EQ_U(URDOS_SEMS_CIPHERTEXT_MAX, 208u);
    CHECK_EQ_U(URDOS_SEMS_COMMAND_MAX, 192u);
}

/* ---- the card ---- */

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

/*
 * The card with the SEMS Application on the platform's file system, associated with the ISD-A; `personalize`: with its
 * credentials and CERT.CASD.ECDSA (PERSONALIZED). An SSD of the AID the script's SEMS_PULL_KEY names at index 2.
 */
static void sems_card_on(bool personalize, bool with_ssd)
{
    urdos_sems_credentials c;
    urdos_sd ssd;
    uint8_t cert[300];
    size_t n;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD | TEST_IMAGE_SD_PERSO | TEST_IMAGE_SECOND_PROFILE);
    CHECK(card.platform != NULL);
    if (card.platform == NULL) {
        return;
    }
    work_begins();
    CHECK_EQ_U(urdos_sems_make(&card.platform->fs, URDOS_ISD_A_INDEX), URDOS_FS_OK);
    memset(&ssd, 0, sizeof(ssd));
    ssd.aid_len = (uint8_t)hex_bytes(SEMS_SSD_AID, ssd.aid, sizeof(ssd.aid));
    ssd.privileges[0] = 0x80u;
    /* SELECTABLE, as SEMS_INSTALL_FOR_INSTALL [and make selectable] leaves it. */
    ssd.life_cycle = 0x07u;
    ssd.associated = URDOS_ISD_A_INDEX;
    if (with_ssd) {
        CHECK_EQ_U(urdos_sd_create(&card.platform->fs, SSD_INDEX, &ssd), URDOS_FS_OK);
    }
    /* With the platform's objects of ports/host/slot.c, the install parameters INSTALL [for install] keeps. */
    if (with_ssd && test_platform_objects != 0u) {
        urdos_sd_install_params ip;

        memset(&ip, 0, sizeof(ip));
        ip.kept = true;
        CHECK_EQ_U(urdos_sd_install_params_write(&card.platform->fs, SSD_INDEX, &ip), URDOS_FS_OK);
    }
    if (personalize) {
        n = hex_bytes(SEMS_CASD_CERT, cert, sizeof(cert));
        CHECK_EQ_U(urdos_sems_put_certificate(&card.platform->fs, 0xA0u, cert, n), URDOS_SW_OK);
        credentials_of(&c);
        CHECK_EQ_U(urdos_sems_personalize(&card.platform->fs, &c), URDOS_SW_OK);
        urdos_wipe(&c, sizeof(c));
    }
    work_ends();
}

static void sems_card(bool personalize)
{
    sems_card_on(personalize, true);
}

/* A command and its data out by GET RESPONSE ('61 XX') or again with Le ('6C XX'). */
static unsigned apdu_get(const char *hex)
{
    unsigned sw = run_hex(hex);

    if ((sw & 0xFF00u) == 0x6C00u) {
        char again[64];
        size_t n = strlen(hex);

        if (n >= 2u && n < sizeof(again)) {
            memcpy(again, hex, n - 2u);
            snprintf(&again[n - 2u], sizeof(again) - (n - 2u), "%02X", sw & 0xFFu);
            sw = run_hex(again);
        }
    }
    if ((sw & 0xFF00u) == 0x6100u) {
        char get[16];

        snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    return sw;
}

static unsigned select_sems(void)
{
    return apdu_get("00A404000D" INSTANCE_HEX);
}

static unsigned store_device(void)
{
    return run_hex("80E20000064F04" "01020304");
}

/* PROCESS SCRIPT COMMAND: the data field by commands of 255 octets at most, P1 b1 on all but the last (Figure B-3 note 1). */
static unsigned script_bytes(uint8_t p1, const uint8_t *data, size_t len)
{
    uint8_t apdu[5u + 255u];
    size_t at = 0u;
    unsigned sw = 0u;
    unsigned rounds = 0u;

    do {
        size_t n = len - at > 255u ? 255u : len - at;
        bool more = at + n < len;

        apdu[0] = 0x80u;
        apdu[1] = 0xA0u;
        apdu[2] = more ? 0x01u : p1;
        apdu[3] = 0x00u;
        apdu[4] = (uint8_t)n;
        memcpy(&apdu[5], &data[at], n);
        sw = run(apdu, 5u + n);
        at += n;
        rounds++;
        if (more && sw != 0x9000u) {
            return sw;
        }
    } while (at < len && rounds < 4u);
    if ((sw & 0xFF00u) == 0x6100u) {
        char get[16];

        snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    return sw;
}

static unsigned script(uint8_t p1, const char *hex)
{
    static uint8_t data[1100];
    size_t n = hex_bytes(hex, data, sizeof(data));

    return script_bytes(p1, data, n);
}

/* The response of Table 6-7 to a certificate, a frame, a secured command without data. */
#define DONE_CERT "6108" "43027F21" "44029000"
#define DONE_FRAME "61074301604402" "9000"

static uint8_t status_now(void)
{
    uint8_t s = 0xEEu;
    urdos_object o = urdos_fs_object_find_variant(&card.platform->fs, URDOS_OBJECT_SEMS_STATUS, urdos_fs_mf(&card.platform->fs), 0u);

    CHECK(o != URDOS_OBJECT_NONE);
    if (o != URDOS_OBJECT_NONE) {
        CHECK(urdos_fs_object_read(&card.platform->fs, o, &s, 1u));
    }
    return s;
}

/* The chain root and child, then the frame: the session open. */
static void open_session(void)
{
    CHECK_EQ_U(select_sems(), 0x9000u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK(data_is(DONE_CERT));
    CHECK_EQ_U(script(0x00u, SEMS_CERT_CHILD), 0x9000u);
    CHECK(data_is(DONE_CERT));
    CHECK_EQ_U(script(0x00u, SEMS_FRAME), 0x9000u);
    CHECK(data_is(DONE_FRAME));
    CHECK(card.sems.open);
}

/* ---- SELECT, GET DATA, STORE DATA (clauses 6.1, 6.3, 6.4) ---- */

static void test_sems_application(void)
{
    char want[200];

    /* Not on the card: the AID is nobody's. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD | TEST_IMAGE_SD_PERSO | TEST_IMAGE_SECOND_PROFILE);
    CHECK(select_sems() != 0x9000u);
    sems_card(false);
    /* Table 6-11: '6F' with '84', '9F08' '0100' and '65' {'42', '45'}, zeros before they are given. */
    CHECK_EQ_U(select_sems(), 0x9000u);
    CHECK(data_is("6F32840D" INSTANCE_HEX "9F08020100651C4210" "00000000000000000000000000000000" "4508" "0000000000000000"));
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_SEMS);
    /* Clause 6.2.2 and 6.4.2: PERSONALIZED first. */
    CHECK_EQ_U(store_device(), 0x6985u);
    /* As if STORE DATA had been taken: only the state refuses the root. */
    card.sems.previous = (uint8_t)URDOS_SEMS_PREVIOUS_DEVICE_ID;
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x6985u);
    /* GET DATA (Table 6-2): '42' and '45' are not there yet. */
    CHECK_EQ_U(apdu_get("80CA004200"), 0x6A88u);
    sems_card(true);
    CHECK_EQ_U(select_sems(), 0x9000u);
    snprintf(want, sizeof(want), "6F32840D%s9F08020100651C4210%s4508%s", INSTANCE_HEX, SEMS_CA_ID, SEMS_KEY_ID);
    CHECK(data_is(want));
    snprintf(want, sizeof(want), "4210%s", SEMS_CA_ID);
    CHECK_EQ_U(apdu_get("80CA004200"), 0x9000u);
    CHECK(data_is(want));
    snprintf(want, sizeof(want), "4508%s", SEMS_KEY_ID);
    CHECK_EQ_U(apdu_get("80CA004500"), 0x9000u);
    CHECK(data_is(want));
    /* P1 '00' alone (Table 6-1); a tag Table 6-2 lacks ('6A88', Table 6-4); no data field. */
    CHECK_EQ_U(apdu_get("80CA014200"), 0x6A86u);
    CHECK_EQ_U(apdu_get("80CA004700"), 0x6A88u);
    /* '46', the script execution status of clause 4.14. */
    CHECK_EQ_U(apdu_get("80CA004600"), 0x9000u);
    CHECK(data_is("460100"));
    CHECK_EQ_U(run_hex("80CA0042024200"), 0x6700u);
    /* STORE DATA (Tables 6-13 to 6-15): P1 P2 '0000'; one '4F'; a length that holds. */
    CHECK_EQ_U(run_hex("80E2010006" "4F0401020304"), 0x6A86u);
    CHECK_EQ_U(run_hex("80E2000006" "4E0401020304"), 0x6A80u);
    CHECK_EQ_U(run_hex("80E2000006" "4F0501020304"), 0x6A80u);
    CHECK_EQ_U(run_hex("80E2000008" "4F0401020304" "9000"), 0x6A80u);
    CHECK_EQ_U(run_hex("80E2000002" "4F00"), 0x6A80u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK(card.sems.device_given);
    /* An instruction chapter 6 lacks ('F2' with P1 '00' is the terminal's STATUS, the card's own). */
    CHECK_EQ_U(run_hex("80E8000000"), 0x6D00u);
    /* PROCESS SCRIPT COMMAND: P2 '00', P1 b8 and b1 alone (Tables 6-5, 6-6), a data field. */
    CHECK_EQ_U(run_hex("80A0000100"), 0x6A86u);
    CHECK_EQ_U(run_hex("80A0020001" "00"), 0x6A86u);
    CHECK_EQ_U(run_hex("80A00000"), 0x6700u);
}

/* ---- CERT.SP.AUT (clauses 4.5.2, 6.2.5.1) ---- */

static void test_sems_certificates(void)
{
    static uint8_t data[600];
    urdos_sems_cert cert;
    size_t n;

    /* The reader alone: each refusal its verdict. */
    n = hex_bytes(SEMS_CERT_ROOT, data, sizeof(data));
    CHECK_EQ_U(urdos_sems_cert_read(data, n, &cert), URDOS_SEMS_CERT_OK);
    CHECK_EQ_U(cert.curve_reference, URDOS_SEMS_CURVE_DEFAULT);
    CHECK(cert.permissions != NULL);
    CHECK_EQ_U(urdos_sems_cert_read(data, n - 1u, &cert), URDOS_SEMS_CERT_NOT_7F21);
    data[0] = 0x7Eu;
    CHECK_EQ_U(urdos_sems_cert_read(data, n, &cert), URDOS_SEMS_CERT_NOT_7F21);
    n = hex_bytes(SEMS_CERT_CHILD, data, sizeof(data));
    CHECK_EQ_U(urdos_sems_cert_read(data, n, &cert), URDOS_SEMS_CERT_OK);
    CHECK_EQ_U(cert.curve_reference, 0x00u);
    n = hex_bytes(SEMS_CERT_512, data, sizeof(data));
    CHECK_EQ_U(n, 517u);
    CHECK_EQ_U(urdos_sems_cert_read(data, n, &cert), URDOS_SEMS_CERT_OK);
    n = hex_bytes(SEMS_CERT_513, data, sizeof(data));
    CHECK_EQ_U(urdos_sems_cert_read(data, n, &cert), URDOS_SEMS_CERT_TOO_LONG);
    n = hex_bytes(SEMS_CERT_BAD_USAGE, data, sizeof(data));
    CHECK_EQ_U(urdos_sems_cert_read(data, n, &cert), URDOS_SEMS_CERT_USAGE);
    n = hex_bytes(SEMS_CERT_BAD_CURVE, data, sizeof(data));
    CHECK_EQ_U(urdos_sems_cert_read(data, n, &cert), URDOS_SEMS_CERT_CURVE);
    n = hex_bytes(SEMS_CERT_BAD_53, data, sizeof(data));
    CHECK_EQ_U(urdos_sems_cert_read(data, n, &cert), URDOS_SEMS_CERT_PERMISSIONS);
    /* The '93' left out: the '42' comes first (order), and '5F20' with 15 octets (its length). */
    n = hex_bytes(SEMS_CERT_ROOT, data, sizeof(data));
    {
        size_t at = data[2] == 0x82u ? 5u : data[2] == 0x81u ? 4u : 3u;

        CHECK_EQ_U(data[at], 0x93u);
        data[at] = 0x42u;
        CHECK_EQ_U(urdos_sems_cert_read(data, n, &cert), URDOS_SEMS_CERT_ORDER);
        data[at] = 0x93u;
        data[at + 1u + 1u + 16u + 1u] = 15u; /* '42' of 15 */
        CHECK(urdos_sems_cert_read(data, n, &cert) != URDOS_SEMS_CERT_OK);
    }
    CHECK_EQ_U(urdos_sems_cert_sw(URDOS_SEMS_CERT_OK), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sems_cert_sw(URDOS_SEMS_CERT_SIGNATURE), 0x6982u);
    CHECK_EQ_U(urdos_sems_cert_sw(URDOS_SEMS_CERT_ORDER), 0x6A80u);
    CHECK_EQ_U(urdos_sems_cert_sw(URDOS_SEMS_CERT_NOT_CHECKED), 0x6F00u);

    /* On the card: the root after STORE DATA, a child after its parent, nothing else (clause 6.2.5.1). */
    sems_card(true);
    CHECK_EQ_U(select_sems(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x6985u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_CHILD), 0x6A80u); /* as a root: its '42' is not the CA-SEMS identifier */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_OTHER_CA), 0x6982u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x6985u); /* the failure ended it: STORE DATA first */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_BAD_CA), 0x6A80u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_BAD_KEY_ID), 0x6A80u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_BAD_USAGE), 0x6A80u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_513), 0x6A80u);
    /* 512 octets of value over three commands, P1 '01' on the first two. */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_512), 0x9000u);
    CHECK(data_is(DONE_CERT));
    CHECK_EQ_U(card.sems.chain, 1u);
    /* A child whose '42' is not its parent's '5F20'. */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_CHILD_ORPHAN), 0x6A80u);
    CHECK_EQ_U(card.sems.chain, 0u);
    /* The chain of three at most: root, child, and a third whose '42' is the child's holder is refused at the count. */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_CHILD), 0x9000u);
    CHECK_EQ_U(card.sems.chain, 2u);
    CHECK_EQ_U(card.sems.rights_count, 2u);
    /* One whose '42' is the child's holder, signed by the root's key: the child's key does not verify it ('6982')... */
    CHECK_EQ_U(script(0x00u, SEMS_CERT_CHILD_ORPHAN), 0x6982u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_CHILD), 0x9000u);
    /* ... and with three verified already the count refuses it before the signature ('6A80'). */
    card.sems.chain = URDOS_SEMS_CHAIN_MAX;
    CHECK_EQ_U(script(0x00u, SEMS_CERT_CHILD_ORPHAN), 0x6A80u);
    /* A child that grants more than its parent is taken; the least of the chain holds (clause 4.5.2.1). */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_CHILD_WIDE), 0x9000u);
    {
        urdos_sems_rights r;

        urdos_sems_rights_of(&card, &r);
        CHECK_EQ_U(r.count, 2u);
        CHECK_EQ_U(urdos_sems_right_limit(&r, URDOS_SEMS_RIGHT_APP), 4u);
    }
    /* A chain without '53' is refused at the frame (page 35). */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT_NO53), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_CHILD_NO53), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_FRAME), 0x6985u);
    /* Chaining that overflows the buffer. */
    CHECK_EQ_U(store_device(), 0x9000u);
    n = hex_bytes(SEMS_CERT_512, data, sizeof(data));
    CHECK_EQ_U(script_bytes(0x01u, data, 255u), 0x9000u);
    CHECK_EQ_U(script_bytes(0x01u, data, 255u), 0x9000u);
    CHECK_EQ_U(script_bytes(0x00u, data, 10u), 0x6A80u);
    CHECK_EQ_U(card.sems.in_len, 0u);
}

/* ---- the rights of Table 4-4 ---- */

static void test_sems_rights(void)
{
    /* Root: AMSD 1, SD 2, ELF 3, App 4, '4C' '06'; child: 0, 1, 2, 2, 'C6' '1E0000'. */
    static const uint8_t root[] = { 0x48u, 0x08u, 0x00u, 0x01u, 0x00u, 0x02u, 0x00u, 0x03u, 0x00u, 0x04u, 0x4Cu, 0x01u, 0x06u };
    static const uint8_t child[] = { 0x48u, 0x08u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x02u, 0x00u, 0x02u, 0xC6u, 0x03u, 0x1Eu, 0x00u, 0x00u };
    static const uint8_t licence[] = { 0x4Bu, 0x07u, 0x02u, 0xA0u, 0x00u, 0x00u, 0x00u, 0x51u, 0x01u, 0x4Du, 0x07u, 0x05u, 0xA0u, 0x00u,
                                       0x00u, 0x00u, 0x51u, 0x01u };
    static const uint8_t aid[] = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x51u, 0x01u };
    urdos_sems_rights r;
    uint8_t priv[3];
    uint8_t count = 0u;

    memset(&r, 0, sizeof(r));
    r.count = 1u;
    r.value[0] = root;
    r.len[0] = sizeof(root);
    CHECK_EQ_U(urdos_sems_right_limit(&r, URDOS_SEMS_RIGHT_SD), 2u);
    CHECK(urdos_sems_right_allows(&r, URDOS_SEMS_RIGHT_APP, 3u));
    /* Clause 4.4: an AMSD allowed makes the other counters not applicable. */
    CHECK(urdos_sems_right_allows(&r, URDOS_SEMS_RIGHT_APP, 400u));
    CHECK(urdos_sems_right_allows(&r, URDOS_SEMS_RIGHT_AMSD, 0u));
    CHECK(!urdos_sems_right_allows(&r, URDOS_SEMS_RIGHT_AMSD, 1u));
    CHECK_EQ_U(urdos_sems_privileges(&r), 0x06u);
    /* The minimum over the chain. */
    r.count = 2u;
    r.value[1] = child;
    r.len[1] = sizeof(child);
    CHECK_EQ_U(urdos_sems_right_limit(&r, URDOS_SEMS_RIGHT_APP), 2u);
    CHECK_EQ_U(urdos_sems_right_limit(&r, URDOS_SEMS_RIGHT_ELF), 2u);
    CHECK(!urdos_sems_right_allows(&r, URDOS_SEMS_RIGHT_AMSD, 0u));
    CHECK(urdos_sems_right_allows(&r, URDOS_SEMS_RIGHT_APP, 1u));
    CHECK(!urdos_sems_right_allows(&r, URDOS_SEMS_RIGHT_APP, 2u));
    /* The least of each counter, whichever certificate comes last. */
    r.value[0] = child;
    r.len[0] = sizeof(child);
    r.value[1] = root;
    r.len[1] = sizeof(root);
    CHECK_EQ_U(urdos_sems_right_limit(&r, URDOS_SEMS_RIGHT_APP), 2u);
    CHECK_EQ_U(urdos_sems_right_limit(&r, URDOS_SEMS_RIGHT_SD), 1u);
    r.value[0] = root;
    r.len[0] = sizeof(root);
    r.value[1] = child;
    r.len[1] = sizeof(child);
    /* 'C6' of the child ANDed with Table 4-2's default. */
    urdos_sems_allowed_privileges(&r, false, priv);
    CHECK_EQ_U(priv[0], 0x1Eu);
    CHECK_EQ_U(priv[1], 0x00u);
    CHECK(urdos_sems_privileges_allowed(&r, false, (const uint8_t *)"\x02", 1u));
    CHECK(!urdos_sems_privileges_allowed(&r, false, (const uint8_t *)"\x01\x80", 2u));
    /* '4C' of the root ANDed with a child that has none: nothing granted. */
    CHECK_EQ_U(urdos_sems_privileges(&r), 0x00u);
    /* Licence and policy: the AID in every '53' that names any. */
    r.count = 1u;
    r.value[0] = licence;
    r.len[0] = sizeof(licence);
    CHECK(urdos_sems_license(&r, aid, sizeof(aid), &count));
    CHECK_EQ_U(count, 2u);
    CHECK_EQ_U(urdos_sems_policy(&r, aid, sizeof(aid)), 0x05u);
    CHECK(!urdos_sems_license(&r, aid, sizeof(aid) - 1u, &count));
    /* Table 4-7: bit 8 of the first octet is ASP 1 of '82'. */
    CHECK(urdos_sems_asp_bit((const uint8_t *)"\x00\x00\x00\x01", 4u, (const uint8_t *)"\x07", 1u));
    CHECK(!urdos_sems_asp_bit((const uint8_t *)"\x00\x00\x00\x01", 4u, (const uint8_t *)"\x08", 1u));
    CHECK(urdos_sems_asp_bit((const uint8_t *)"\x80\x00\x00\x00", 4u, (const uint8_t *)"\xF8", 1u));
    CHECK(!urdos_sems_asp_bit((const uint8_t *)"\x80\x00\x00\x00", 4u, (const uint8_t *)"\x01\xF8", 2u));
    CHECK(urdos_sems_asp_bit((const uint8_t *)"\x00\x00\x00\x02\x80\x00\x00\x00", 8u, (const uint8_t *)"\x08\xF8", 2u));
    CHECK(!urdos_sems_asp_bit((const uint8_t *)"\x00\x00\x00\x01", 3u, (const uint8_t *)"\x07", 1u));
}

/* ---- the script (Figure 4-2, Figure B-3) ---- */

static void probe_write(const uint8_t *response, size_t len)
{
    const char *path = getenv("URDOS_SEMS_PROBE_OUT");
    urdos_sd_keyset set;
    uint8_t index = 0xFFu;
    uint8_t aid[16];
    uint8_t aid_len = (uint8_t)hex_bytes(SEMS_SSD_AID, aid, sizeof(aid));
    FILE *f;
    size_t i;
    unsigned k;

    if (path == NULL) {
        return;
    }
    memset(&set, 0, sizeof(set));
    CHECK(urdos_sd_by_aid(&card.platform->fs, aid, aid_len, &index));
    CHECK(urdos_sd_keyset_read(&card.platform->fs, index, 0x30u, &set));
    f = fopen(path, "w");
    CHECK(f != NULL);
    if (f == NULL) {
        return;
    }
    fprintf(f, "response ");
    for (i = 0u; i < len; i++) {
        fprintf(f, "%02X", response[i]);
    }
    fprintf(f, "\n");
    for (k = 0u; k < 3u; k++) {
        fprintf(f, "key%u ", k + 1u);
        for (i = 0u; i < set.keys[k].len && i < sizeof(set.keys[k].data); i++) {
            fprintf(f, "%02X", set.keys[k].data[i]);
        }
        fprintf(f, " type %02X\n", set.keys[k].type);
    }
    CHECK_EQ_U(fclose(f), 0);
}

static void test_sems_script(void)
{
    static const char CASD_TLV_HEAD[] = "61";
    uint8_t cert[300];
    uint8_t got[300];
    size_t cert_len;
    size_t at;
    urdos_sd_keyset set;
    uint8_t index = 0xFFu;
    uint8_t aid[16];
    uint8_t aid_len;

    (void)CASD_TLV_HEAD;
    /* The platform's 48 objects (ports/host/slot.c shape_for), room for the SSD's install parameters. */
    test_platform_objects = 48u;
    sems_card(true);
    test_platform_objects = 0u;
    CHECK_EQ_U(status_now(), 0x00u);
    open_session();
    CHECK_EQ_U(status_now(), 0x01u);
    /* Command 1, SEMS_GET_DATA of CERT.CASD.ECDSA: the first 245 octets ('44' with the data and '9000'). */
    cert_len = hex_bytes(SEMS_CASD_CERT, cert, sizeof(cert));
    CHECK_EQ_U(script(0x00u, SEMS_SECURED_1), 0x9000u);
    CHECK(out_len > 8u && out[0] == 0x61u);
    at = out[1] == 0x81u ? 3u : 2u;
    CHECK_EQ_U(out[at], 0x43u);
    CHECK_EQ_U(out[at + 1u], 1u);
    CHECK_EQ_U(out[at + 2u], 0x40u);
    CHECK_EQ_U(out[at + 3u], 0x44u);
    {
        size_t dl = out[at + 4u] == 0x81u ? out[at + 5u] : out[at + 4u];
        size_t d0 = at + (out[at + 4u] == 0x81u ? 6u : 5u);
        size_t first = cert_len > URDOS_SEMS_GET_DATA_CHUNK ? URDOS_SEMS_GET_DATA_CHUNK : cert_len;

        CHECK_EQ_U(dl, first + 2u);
        CHECK(memcmp(&out[d0], cert, first) == 0);
        CHECK_EQ_U(out[d0 + first], 0x90u);
        memcpy(got, &out[d0], first);
    }
    /* Command 2, SEMS_GET_DATA of length 0: the rest, none here (a certificate under 245 octets): '44 02 9000'. */
    CHECK_EQ_U(script(0x00u, SEMS_SECURED_2), 0x9000u);
    CHECK(data_is("610743014044029000"));
    /* Command 3, SEMS_PULL_KEY: without SEMS_INSTALL_FOR_INSTALL of the SSD '6985' (clause 7.11.2); the chain moved on. */
    aid_len = (uint8_t)hex_bytes(SEMS_SSD_AID, aid, sizeof(aid));
    {
        urdos_sems_ram saved = card.sems;

        CHECK_EQ_U(script(0x00u, SEMS_SECURED_3), 0x6985u);
        CHECK(!card.sems.open || memcmp(card.sems.hash, saved.hash, sizeof(saved.hash)) != 0);
        /* The same command again, from the state before it, with the SSD installed by the script. */
        card.sems = saved;
    }
    urdos_sems_installed(&card, aid, aid_len);
    CHECK_EQ_U(script(0x00u, SEMS_SECURED_3), 0x9000u);
    /* '61 81 C1' '43 01 40' '44 81 BB' with 185 octets (Table 7-20) and '9000', then the SW. */
    CHECK_EQ_U(out_len, 3u + 3u + 3u + 185u + 2u + 2u);
    if (out_len == 198u) {
        size_t d0 = 2u + 3u + 3u + 1u; /* '61 81 L' '43 01 40' '44 81 L' */

        CHECK_EQ_U(out[0], 0x61u);
        CHECK_EQ_U(out[1], 0x81u);
        CHECK_EQ_U(out[d0 - 3u], 0x44u);
        CHECK_EQ_U(out[d0], 65u);
        probe_write(&out[d0], out_len - 2u - d0 - 2u);
    }
    CHECK(urdos_sd_by_aid(&card.platform->fs, aid, aid_len, &index));
    CHECK_EQ_U(index, SSD_INDEX);
    memset(&set, 0, sizeof(set));
    CHECK(urdos_sd_keyset_read(&card.platform->fs, SSD_INDEX, 0x30u, &set));
    CHECK_EQ_U(set.keys[0].len, 16u);
    CHECK_EQ_U(set.keys[2].len, 16u);
    /* The SCP03 key set whole, the SSD PERSONALIZED (GP CIC v2.1 clause 3.3.2). */
    {
        urdos_sd ssd;

        CHECK(urdos_sd_read(&card.platform->fs, SSD_INDEX, &ssd) && ssd.life_cycle == URDOS_SD_PERSONALIZED);
    }
    /* Command 4, a tag Table 7-2 lacks, last (P1 b8): '6F12', the session ends, the status is reset. */
    CHECK_EQ_U(script(0x80u, SEMS_SECURED_4), 0x6F12u);
    CHECK(!card.sems.open);
    CHECK_EQ_U(status_now(), 0x00u);
    urdos_wipe(&set, sizeof(set));
}

/* The frame in its forms and lengths, the secured command's refusals, the reset events of clause 4.6.2.1. */
static void test_sems_frame(void)
{
    static uint8_t data[300];
    size_t n;

    sems_card(true);
    /* The frame first, no certificate: '6985'. */
    CHECK_EQ_U(select_sems(), 0x9000u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_FRAME_ROOT), 0x6985u);
    /* The root alone, the frame in '60' (Table 5-1), r and s of 33 octets each. */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_FRAME_ROOT_IN_60), 0x9000u);
    CHECK(data_is(DONE_FRAME));
    CHECK_EQ_U(script(0x00u, SEMS_ROOT_SECURED_1), 0x9000u);
    /* A command the session does not expect: integrity failed ('6982'), the session ends. */
    CHECK_EQ_U(script(0x00u, SEMS_ROOT_SECURED_1), 0x6982u);
    CHECK(!card.sems.open);
    CHECK_EQ_U(script(0x00u, SEMS_ROOT_SECURED_2), 0x6985u);

    /* The frame's length: 182 and 186 octets of '41' are '6700'; a byte of the signature changed is '6982'. */
    n = hex_bytes(SEMS_FRAME_ROOT, data, sizeof(data));
    CHECK_EQ_U(n, 3u + 185u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    data[2] = 182u;
    CHECK_EQ_U(script_bytes(0x00u, data, 3u + 182u), 0x6700u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    {
        uint8_t longer[3u + 186u];

        memcpy(longer, data, 3u + 185u);
        longer[2] = 186u;
        longer[3u + 185u] = 0x00u;
        CHECK_EQ_U(script_bytes(0x00u, longer, sizeof(longer)), 0x6700u);
    }
    n = hex_bytes(SEMS_FRAME_ROOT, data, sizeof(data));
    /* The leading '04' of ePK.SP.ENC: the format ('6985'). */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    data[3] = 0x05u;
    CHECK_EQ_U(script_bytes(0x00u, data, n), 0x6985u);
    data[3] = 0x04u;
    /* The signature's '30' made '31': the format. */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    data[3u + 113u] = 0x31u;
    CHECK_EQ_U(script_bytes(0x00u, data, n), 0x6985u);
    data[3u + 113u] = 0x30u;
    /* H1 changed: the signature does not hold ('6982'). */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    data[3u + 81u] ^= 0x01u;
    CHECK_EQ_U(script_bytes(0x00u, data, n), 0x6982u);
    data[3u + 81u] ^= 0x01u;
    /* ePK.SP.ENC not on SK.CA-SEMS.ENC's curve, the signature made over it by the test ('6985' as a format). */
    /* A frame with neither '41' nor '60'. */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    data[0] = 0x42u;
    CHECK_EQ_U(script_bytes(0x00u, data, n), 0x6985u);
    data[0] = 0x41u;

    /* The secured commands' refusals: 193 octets of command, a TLV over its block, a whole block of filler: '6A80'. */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_BAD_FRAME_1), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_BAD_SECURED_1), 0x6A80u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_BAD_FRAME_2), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_BAD_SECURED_2), 0x6A80u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_BAD_FRAME_3), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_BAD_SECURED_3), 0x6A80u);

    /* A STORE DATA that fails leaves the session open (clause 4.6.2.1), and the script goes on. */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_FRAME_ROOT), 0x9000u);
    CHECK_EQ_U(run_hex("80E2000006" "4E0401020304"), 0x6A80u);
    CHECK(card.sems.open);
    CHECK_EQ_U(script(0x00u, SEMS_ROOT_SECURED_1), 0x9000u);
    CHECK_EQ_U(script(0x80u, SEMS_ROOT_SECURED_2), 0x9000u);

    /* Reset events: SELECT, STORE DATA, a certificate, P1 '80' end an open session. */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_FRAME_ROOT), 0x9000u);
    CHECK_EQ_U(select_sems(), 0x9000u);
    CHECK(!card.sems.open);
    CHECK_EQ_U(script(0x00u, SEMS_ROOT_SECURED_1), 0x6985u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_FRAME_ROOT), 0x9000u);
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK(!card.sems.open);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_FRAME_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x80u, SEMS_ROOT_SECURED_1), 0x9000u);
    CHECK(!card.sems.open);
    CHECK_EQ_U(status_now(), 0x00u);
    /* A reset of the card. */
    CHECK_EQ_U(store_device(), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_CERT_ROOT), 0x9000u);
    CHECK_EQ_U(script(0x00u, SEMS_FRAME_ROOT), 0x9000u);
    CHECK(power_cycle());
    CHECK(!card.sems.open);
}

/* SEMS_GET_DATA and SEMS_PULL_KEY's refusals, executed straight (the decrypted command, Tables 7-19 and 7-34 to 7-38). */
static void test_sems_commands(void)
{
    uint8_t cmd[200];
    uint8_t resp[300];
    size_t n;
    size_t got = 0u;
    uint8_t aid[16];
    uint8_t aid_len;
    urdos_sw tsw = 0u;

    sems_card(true);
    aid_len = (uint8_t)hex_bytes(SEMS_SSD_AID, aid, sizeof(aid));
    work_begins();
    /* SEMS_GET_DATA: DOid length, the DOid, the criterion's tag, length and value. */
    n = hex_bytes("5703027F21", cmd, sizeof(cmd));
    CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_OK);
    CHECK(got > 100u);
    n = hex_bytes("5700", cmd, sizeof(cmd));
    CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_OK);
    CHECK_EQ_U(got, 0u);
    /* A SEMS_GET_DATA of length 0 after anything else. */
    n = hex_bytes("5C00", cmd, sizeof(cmd));
    CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SEMS_SW_NOT_SUPPORTED);
    n = hex_bytes("5700", cmd, sizeof(cmd));
    CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x04\x03\x7F\x21\x00", 6u, resp, sizeof(resp), &got, &tsw), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x02\x02\x7F", 4u, resp, sizeof(resp), &got, &tsw), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x03\x02\x7F\x22", 5u, resp, sizeof(resp), &got, &tsw), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x07\x02\x7F\x21\x03\x90\x01\xA0", 9u, resp, sizeof(resp), &got, &tsw), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x07\x02\x7F\x21\x03\x91\x01\xA0", 9u, resp, sizeof(resp), &got, &tsw),
               URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x07\x02\x7F\x21\x03\x90\x02\xA0", 9u, resp, sizeof(resp), &got, &tsw), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x07\x02\x7F\x21\x04\x90\x01\xA0", 9u, resp, sizeof(resp), &got, &tsw), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x07\x02\x7F\x21\x03\x90\x01\x02", 9u, resp, sizeof(resp), &got, &tsw),
               URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    /* CERT.CASD.AUT is not personalized: '6985'. */
    CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x07\x02\x7F\x21\x03\x90\x01\x01", 9u, resp, sizeof(resp), &got, &tsw),
               URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* A TLV whose length does not hold. */
    CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x04\x02\x7F\x21", 5u, resp, sizeof(resp), &got, &tsw), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57", 1u, resp, sizeof(resp), &got, &tsw), URDOS_SW_INCORRECT_DATA);

    /* SEMS_PULL_KEY: the command of the script; each field refused alone. */
    n = hex_bytes(SEMS_CMD_3, cmd, sizeof(cmd));
    CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    urdos_sems_installed(&card, aid, aid_len);
    {
        size_t key_at = 2u + 3u + 8u + 1u + 9u; /* tag, length, RFU, KVN, AID of 8, its length, the SSD of 9 */
        uint8_t keep;

        CHECK_EQ_U(cmd[key_at], 0x30u);
        cmd[key_at] = 0x80u; /* KVN b8 */
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
        cmd[key_at] = 0x30u;
        cmd[key_at + 1u] = 0x82u; /* SCP02 */
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
        cmd[key_at + 1u] = 0x88u;
        cmd[key_at + 2u] = 0x20u; /* 32 octets */
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
        cmd[key_at + 2u] = 0x10u;
        cmd[key_at + 3u] = 0x40u; /* the key's length */
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_INCORRECT_DATA);
        cmd[key_at + 3u] = 0x41u;
        keep = cmd[key_at + 4u];
        cmd[key_at + 4u] = 0x02u; /* no '04' */
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
        cmd[key_at + 4u] = keep;
        cmd[key_at + 40u] ^= 0x01u; /* off the curve */
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
        cmd[key_at + 40u] ^= 0x01u;
        cmd[4] = 0x04u; /* a parent AID too short */
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_INCORRECT_DATA);
        cmd[4] = 0x08u;
        cmd[key_at - 10u] = 0x11u; /* an SSD AID too long */
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_INCORRECT_DATA);
        cmd[key_at - 10u] = 0x09u;
        cmd[key_at - 1u] ^= 0x01u; /* another SSD than the one installed */
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        cmd[key_at - 1u] ^= 0x01u;
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n - 1u, resp, sizeof(resp), &got, &tsw), URDOS_SW_INCORRECT_DATA);
        /* An SSD AID installed that no domain has. */
        aid[aid_len - 1u] ^= 0x01u;
        urdos_sems_installed(&card, aid, aid_len);
        cmd[key_at - 1u] ^= 0x01u;
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        cmd[key_at - 1u] ^= 0x01u;
        aid[aid_len - 1u] ^= 0x01u;
        urdos_sems_installed(&card, aid, aid_len);
        /* A response without room. */
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, 100u, &got, &tsw), URDOS_SW_TECHNICAL_PROBLEM);
        /* KVN '00': the first SCP03 version. */
        cmd[key_at] = 0x00u;
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_OK);
        CHECK(urdos_sd_keyset_present(&card.platform->fs, SSD_INDEX, 0x30u));
        CHECK_EQ_U(got, 1u + 65u + 1u + 16u + 1u + 9u + 1u + 20u + 1u + 70u);
        /* KVN '30' again: the key set replaced (GPCS v2.4 clause 11.8.2.3.3: same type and length). */
        cmd[key_at] = 0x30u;
        CHECK_EQ_U(urdos_sems_execute(&card, cmd, n, resp, sizeof(resp), &got, &tsw), URDOS_SW_OK);
        CHECK(urdos_sd_keyset_present(&card.platform->fs, SSD_INDEX, 0x30u));
    }
    /* SEMS_BINDING_SE's refusal stands for every command after it (clause 7.17.1). */
    card.sems.bound_elsewhere = true;
    CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x03\x02\x7F\x21", 5u, resp, sizeof(resp), &got, &tsw), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* A command this card does not execute: '6F12' before the binding's refusal (the ELF Upgrade's, switched off). */
    CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x5F\x00", 2u, resp, sizeof(resp), &got, &tsw), URDOS_SEMS_SW_NOT_SUPPORTED);
    card.sems.bound_elsewhere = false;
    work_ends();
    /* The serial number of clause 7.17.2: '42' || '93' of CERT.CASD.ECDSA. */
    {
        uint8_t sn[40];
        size_t sl = 0u;

        CHECK(urdos_sems_serial_number(&card.platform->fs, sn, sizeof(sn), &sl));
        CHECK_EQ_U(sl, 4u + 16u);
        CHECK(memcmp(sn, "KLCC", 4u) == 0);
    }
    /* CERT.CASD.AUT of 300 octets: with the SSD and its key set the second part finds no room, and no first part stays. */
    work_begins();
    {
        uint8_t big[300];
        uint8_t part[8];
        uint16_t total = 0u;
        size_t i;

        for (i = 0u; i < sizeof(big); i++) {
            big[i] = (uint8_t)(i * 7u + 1u);
        }
        CHECK_EQ_U(urdos_sems_put_certificate(&card.platform->fs, 0x01u, big, sizeof(big)), URDOS_SW_NOT_ENOUGH_MEMORY);
        CHECK(!urdos_sems_certificate(&card.platform->fs, 0x01u, 0u, part, sizeof(part), &total));
    }
    work_ends();
    /* Two parts in the store, 245 octets then 55 then none (clause 7.16.4); a card without the SSD (object room). */
    sems_card_on(true, false);
    work_begins();
    {
        uint8_t big[300];
        size_t i;

        for (i = 0u; i < sizeof(big); i++) {
            big[i] = (uint8_t)(i * 7u + 1u);
        }
        CHECK_EQ_U(urdos_sems_put_certificate(&card.platform->fs, 0x01u, big, sizeof(big)), URDOS_SW_OK);
        CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x07\x02\x7F\x21\x03\x90\x01\x01", 9u, resp, sizeof(resp), &got, &tsw), URDOS_SW_OK);
        CHECK_EQ_U(got, URDOS_SEMS_GET_DATA_CHUNK);
        CHECK(memcmp(resp, big, URDOS_SEMS_GET_DATA_CHUNK) == 0);
        CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x00", 2u, resp, sizeof(resp), &got, &tsw), URDOS_SW_OK);
        CHECK_EQ_U(got, sizeof(big) - URDOS_SEMS_GET_DATA_CHUNK);
        CHECK(memcmp(resp, &big[URDOS_SEMS_GET_DATA_CHUNK], sizeof(big) - URDOS_SEMS_GET_DATA_CHUNK) == 0);
        CHECK_EQ_U(urdos_sems_execute(&card, (const uint8_t *)"\x57\x00", 2u, resp, sizeof(resp), &got, &tsw), URDOS_SW_OK);
        CHECK_EQ_U(got, 0u);
    }
    work_ends();
}

/* Owner records, the OPEN's checks of clause 4.7.1.2, credentials refused. */
static void test_sems_records(void)
{
    urdos_sems_owner o;
    urdos_sems_owner back;
    urdos_sems_forward f;
    urdos_sems_credentials c;
    uint8_t holder[URDOS_SEMS_HOLDER_LEN];
    uint8_t cert[300];
    size_t n;

    sems_card(false);
    work_begins();
    /* The credentials, each key checked on its curve. */
    credentials_of(&c);
    c.enc_curve = 0x01u;
    CHECK_EQ_U(urdos_sems_personalize(&card.platform->fs, &c), URDOS_SW_INCORRECT_DATA);
    credentials_of(&c);
    c.aut_public[64] ^= 0x01u;
    CHECK_EQ_U(urdos_sems_personalize(&card.platform->fs, &c), URDOS_SW_INCORRECT_DATA);
    credentials_of(&c);
    memset(c.casd_private, 0, sizeof(c.casd_private));
    CHECK_EQ_U(urdos_sems_personalize(&card.platform->fs, &c), URDOS_SW_INCORRECT_DATA);
    credentials_of(&c);
    CHECK_EQ_U(urdos_sems_personalize(&card.platform->fs, &c), URDOS_SW_OK);
    {
        uint8_t state = 0u;

        /* Without CERT.CASD.ECDSA it stays SELECTABLE. */
        CHECK(urdos_sems_present(&card.platform->fs, &state, NULL));
        CHECK_EQ_U(state, URDOS_SEMS_SELECTABLE);
        n = hex_bytes(SEMS_CASD_CERT, cert, sizeof(cert));
        CHECK_EQ_U(urdos_sems_put_certificate(&card.platform->fs, 0x02u, cert, n), URDOS_SW_INCORRECT_DATA);
        cert[n - 1u] ^= 0x01u;
        CHECK_EQ_U(urdos_sems_put_certificate(&card.platform->fs, 0xA0u, cert, n - 1u), URDOS_SW_INCORRECT_DATA);
        cert[n - 1u] ^= 0x01u;
        CHECK_EQ_U(urdos_sems_put_certificate(&card.platform->fs, 0xA0u, cert, n), URDOS_SW_OK);
        CHECK(urdos_sems_present(&card.platform->fs, &state, NULL));
        CHECK_EQ_U(state, URDOS_SEMS_PERSONALIZED);
    }
    urdos_wipe(&c, sizeof(c));
    /* Owners: put, find, count, drop. */
    memset(&o, 0, sizeof(o));
    o.aid_len = 9u;
    CHECK_EQ_U(hex_bytes(SEMS_SSD_AID, o.aid, sizeof(o.aid)), 9u);
    o.what = URDOS_SEMS_OWNED_SD;
    CHECK_EQ_U(hex_bytes(SEMS_CHILD_HOLDER, holder, sizeof(holder)), sizeof(holder));
    memcpy(o.holder, holder, sizeof(holder));
    CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &o), URDOS_SW_OK);
    CHECK(urdos_sems_owner_find(&card.platform->fs, o.aid, o.aid_len, &back));
    CHECK_EQ_U(back.what, URDOS_SEMS_OWNED_SD);
    CHECK_EQ_U(urdos_sems_owner_count(&card.platform->fs, holder, URDOS_SEMS_OWNED_SD), 1u);
    CHECK_EQ_U(urdos_sems_owner_count(&card.platform->fs, holder, URDOS_SEMS_OWNED_APP), 0u);
    o.what = URDOS_SEMS_OWNED_APP;
    CHECK_EQ_U(urdos_sems_owner_put(&card.platform->fs, &o), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sems_owner_count(&card.platform->fs, holder, URDOS_SEMS_OWNED_SD), 0u);
    CHECK(urdos_sems_owner_drop(&card.platform->fs, o.aid, o.aid_len));
    CHECK(!urdos_sems_owner_find(&card.platform->fs, o.aid, o.aid_len, &back));
    CHECK(!urdos_sems_owner_drop(&card.platform->fs, o.aid, o.aid_len));
    work_ends();
    /* Clause 4.7.1.2, each check alone. */
    memset(&f, 0, sizeof(f));
    CHECK_EQ_U(urdos_sems_forward_check(&f), 0x6999u);
    f.selected = true;
    CHECK_EQ_U(urdos_sems_forward_check(&f), 0x6985u);
    f.from_sems = true;
    CHECK_EQ_U(urdos_sems_forward_check(&f), 0x6985u);
    f.registered = true;
    CHECK_EQ_U(urdos_sems_forward_check(&f), 0x6985u);
    f.selectable = true;
    CHECK_EQ_U(urdos_sems_forward_check(&f), 0x9000u);
    f.security_domain = true;
    CHECK_EQ_U(urdos_sems_forward_check(&f), 0x6985u);
    f.associated = true;
    CHECK_EQ_U(urdos_sems_forward_check(&f), 0x9000u);
    f.associated = false;
    f.created_by_script = true;
    CHECK_EQ_U(urdos_sems_forward_check(&f), 0x9000u);
    /* The Security Level a Target reads: none outside a script. */
    CHECK_EQ_U(urdos_sems_security_level(&card, o.aid, o.aid_len), 0x00u);

    /* On a ciphered store neither private key is in the flash as it is (and on a plain one the search finds them). */
    for (unsigned ciphered = 0u; ciphered < 2u; ciphered++) {
        uint8_t keys[2][URDOS_SEMS_SCALAR_LEN];
        size_t k;
        size_t at;
        unsigned found = 0u;

        test_store_cipher = ciphered != 0u ? &urdos_host_store_cipher : NULL;
        sems_card(true);
        CHECK_EQ_U(hex_bytes(SEMS_ENC_D, keys[0], sizeof(keys[0])), sizeof(keys[0]));
        CHECK_EQ_U(hex_bytes(SEMS_CASD_D, keys[1], sizeof(keys[1])), sizeof(keys[1]));
        for (k = 0u; k < 2u; k++) {
            for (at = 0u; at + 8u <= card_flash.api.size; at++) {
                found += memcmp(&card_flash.bytes[at], keys[k], 8u) == 0 ? 1u : 0u;
            }
        }
        if (ciphered != 0u) {
            CHECK_EQ_U(found, 0u);
        } else {
            CHECK(found >= 2u);
        }
        CHECK_EQ_U(select_sems(), 0x9000u);
    }
    test_store_cipher = NULL;
}

/*
 * Clause 4.14 through the store: a power cut at every flash operation of the command that sets the script execution
 * status and of the SEMS_PULL_KEY that writes the key set. After it the status is what it was or what the command made,
 * the key set whole or not there, and the session gone with the RAM.
 */
static void test_sems_power_cuts(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    uint8_t aid[16];
    uint8_t aid_len;
    unsigned long cut;
    unsigned before = 0u;
    unsigned after = 0u;
    unsigned whole = 0u;
    unsigned none = 0u;
    unsigned long total = 0u;

    sems_card(true);
    aid_len = (uint8_t)hex_bytes(SEMS_SSD_AID, aid, sizeof(aid));
    memcpy(image, card_flash.bytes, card_flash.api.size);
    /* The first PROCESS SCRIPT COMMAND: status '00' to '01'. */
    for (cut = 1u; cut < 400u; cut++) {
        unsigned sw;
        uint8_t s;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        CHECK_EQ_U(select_sems(), 0x9000u);
        CHECK_EQ_U(store_device(), 0x9000u);
        card_flash.ops = 0u;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        {
            uint8_t data[300];
            uint8_t apdu[5u + 255u];
            size_t n = hex_bytes(SEMS_CERT_ROOT, data, sizeof(data));

            apdu[0] = 0x80u;
            apdu[1] = 0xA0u;
            apdu[2] = 0x00u;
            apdu[3] = 0x00u;
            apdu[4] = (uint8_t)n;
            memcpy(&apdu[5], data, n);
            out_len = urdos_card_apdu(&card, apdu, 5u + n, out, sizeof(out));
            sw = out_len >= 2u ? ((unsigned)out[out_len - 2u] << 8) | out[out_len - 1u] : 0u;
        }
        total = card_flash.ops;
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        CHECK(!card.sems.open);
        CHECK_EQ_U(card.sems.chain, 0u);
        s = status_now();
        CHECK(s == 0x00u || s == 0x01u);
        if (s == 0x01u) {
            after++;
        } else {
            before++;
        }
        if (cut > total) {
            CHECK_EQ_U(sw & 0xFF00u, 0x6100u);
            CHECK_EQ_U(s, 0x01u);
            break;
        }
    }
    CHECK(before > 0u);
    CHECK(after > 0u);
    printf("sems: the first PROCESS SCRIPT COMMAND cut at each of %lu flash operations: status '00' %u times, '01' %u times\n", total, before,
           after);
    /* SEMS_PULL_KEY: the key set whole or not there. */
    memcpy(card_flash.bytes, image, card_flash.api.size);
    for (cut = 1u; cut < 400u; cut++) {
        bool there;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        open_session();
        CHECK_EQ_U(script(0x00u, SEMS_SECURED_1), 0x9000u);
        CHECK_EQ_U(script(0x00u, SEMS_SECURED_2), 0x9000u);
        urdos_sems_installed(&card, aid, aid_len);
        card_flash.ops = 0u;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        {
            uint8_t data[300];
            uint8_t apdu[5u + 255u];
            size_t n = hex_bytes(SEMS_SECURED_3, data, sizeof(data));

            apdu[0] = 0x80u;
            apdu[1] = 0xA0u;
            apdu[2] = 0x00u;
            apdu[3] = 0x00u;
            apdu[4] = (uint8_t)n;
            memcpy(&apdu[5], data, n);
            out_len = urdos_card_apdu(&card, apdu, 5u + n, out, sizeof(out));
        }
        total = card_flash.ops;
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        there = urdos_sd_keyset_present(&card.platform->fs, SSD_INDEX, 0x30u);
        if (there) {
            urdos_sd_keyset set;

            CHECK(urdos_sd_keyset_read(&card.platform->fs, SSD_INDEX, 0x30u, &set));
            CHECK(set.keys[0].len == 16u && set.keys[1].len == 16u && set.keys[2].len == 16u);
            urdos_wipe(&set, sizeof(set));
            whole++;
        } else {
            none++;
        }
        CHECK_EQ_U(status_now(), 0x01u);
        if (cut > total) {
            CHECK(there);
            break;
        }
    }
    CHECK(whole > 0u);
    CHECK(none > 0u);
    CHECK(!card_flash.violation);
    printf("sems: SEMS_PULL_KEY cut at each of %lu flash operations: the key set whole %u times, not there %u times\n", total, whole, none);
}

void test_sems(void);
void test_sems(void)
{
    test_sems_tables();
    test_sems_application();
    test_sems_certificates();
    test_sems_rights();
    test_sems_script();
    test_sems_frame();
    test_sems_commands();
    test_sems_records();
    test_sems_power_cuts();
}
