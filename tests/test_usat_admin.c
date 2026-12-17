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
 * UrdOS tests: the USAT Interpreter's store, receiver and administration (3GPP TS 31.114 v8.0.0 clauses 5.3,
 * 5.5 to 5.8 and 6; core/src/usat_store.c, core/src/usat_admin.c). Tables 5.2, 5.5 and 5.6 are transcribed a
 * second time here and held to the code row by row; every ADM command and every error its clause names is run.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/ota.h"
#include "urdos/platform.h"
#include "urdos/toolkit.h"
#include "urdos/usat_admin.h"

#define PULL URDOS_UI_IN_PULL
#define PUSH URDOS_UI_IN_PUSH
#define ADM URDOS_UI_IN_ADMINISTRATION

/* Table 5.2 (page 13), transcribed: the row, the parameter of 6.1.2.10.3 that carries it, "--" read as a set left out. */
static const struct {
    urdos_ui_config_row row;
    uint8_t parameter;
    uint8_t sets;
} table_5_2[] = {
    { URDOS_UI_ROW_TAR_VALUE, 0x00u, PULL | PUSH | ADM },
    { URDOS_UI_ROW_COUNTER_TERMINATED, 0x01u, PULL | PUSH | ADM },
    { URDOS_UI_ROW_COUNTER_ORIGINATED, 0x02u, PULL | ADM },
    { URDOS_UI_ROW_KIC_KEYS, 0x03u, PULL | PUSH | ADM },
    { URDOS_UI_ROW_KID_KEYS, 0x04u, PULL | PUSH | ADM },
    { URDOS_UI_ROW_ORIGINATED_SECURITY, 0x05u, PULL | ADM },
    { URDOS_UI_ROW_TERMINATED_LIST, 0x06u, PULL | PUSH | ADM },
    { URDOS_UI_ROW_USAT_COMMAND_LIST, 0x07u, PULL | PUSH },
    { URDOS_UI_ROW_BYTE_CODE_LIST, 0x08u, PULL | PUSH },
    { URDOS_UI_ROW_ADMINISTRATION_COMMANDS, 0x00u, ADM },
    { URDOS_UI_ROW_CONFIGURATION_MODIFICATION, 0x00u, ADM },
    { URDOS_UI_ROW_BEARER_MODIFICATION, 0x00u, ADM },
    { URDOS_UI_ROW_LINKED_PULL_TAR, 0x09u, PUSH },
    { URDOS_UI_ROW_BEARER_REFERENCE, 0x0Au, PULL | ADM },
};

static void test_table_5_2(void)
{
    unsigned i;
    uint16_t offset = 0u;

    CHECK_EQ_U(sizeof(table_5_2) / sizeof(table_5_2[0]), URDOS_UI_ROW_COUNT);
    for (i = 0u; i < URDOS_UI_ROW_COUNT; i++) {
        CHECK_EQ_U(table_5_2[i].row, i);
        CHECK_EQ_U(urdos_ui_row_parameter(table_5_2[i].row), table_5_2[i].parameter);
        CHECK_EQ_U(urdos_ui_row_sets(table_5_2[i].row), table_5_2[i].sets);
        CHECK_EQ_U(urdos_ui_row_offset(table_5_2[i].row), offset);
        offset = (uint16_t)(offset + urdos_ui_row_octets(table_5_2[i].row));
        /* A row a parameter carries applies to the sets clause 6.1.2.10.3's table gives that parameter (UI's table). */
        if (table_5_2[i].parameter != 0u) {
            CHECK_EQ_U(urdos_ui_parameter_sets(table_5_2[i].parameter), table_5_2[i].sets);
        }
    }
    CHECK_EQ_U(offset, URDOS_UI_CONFIG_OCTETS);
    CHECK_EQ_U(urdos_ui_row_sets(URDOS_UI_ROW_COUNT), 0u);
    CHECK_EQ_U(urdos_ui_set_of(URDOS_UI_MODE_PULL), PULL);
    CHECK_EQ_U(urdos_ui_set_of(URDOS_UI_MODE_PUSH), PUSH);
    CHECK_EQ_U(urdos_ui_set_of(URDOS_UI_MODE_ADMINISTRATION), ADM);
    CHECK_EQ_U(urdos_ui_set_of(URDOS_UI_MODE_RFU), 0u);
    CHECK_EQ_U(urdos_ui_set_of(URDOS_UI_MODE_NONE), 0u);
}

/* Tables 5.5 and 5.6 (pages 22 and 23), transcribed: seven states and how each handles a Push and an Administration Message. */
static const struct {
    urdos_ui_state state;
    urdos_ui_push_handling push;
    urdos_ui_adm_handling adm;
} table_5_5_6[] = {
    { URDOS_UI_STATE_IDLE, URDOS_UI_PUSH_RENDER, URDOS_UI_ADM_EXECUTE },
    { URDOS_UI_STATE_BYTE_CODE, URDOS_UI_PUSH_ASK_USER, URDOS_UI_ADM_DISCARD },
    { URDOS_UI_STATE_RESIDENT_PAGES, URDOS_UI_PUSH_ASK_USER, URDOS_UI_ADM_DISCARD },
    { URDOS_UI_STATE_WAIT_STATE, URDOS_UI_PUSH_ASK_USER, URDOS_UI_ADM_DISCARD },
    { URDOS_UI_STATE_TRH, URDOS_UI_PUSH_ASK_USER, URDOS_UI_ADM_DISCARD },
    { URDOS_UI_STATE_ADMINISTRATION, URDOS_UI_PUSH_FINALISE_THEN_RENDER, URDOS_UI_ADM_DISCARD },
    { URDOS_UI_STATE_OTHER_APPLICATION, URDOS_UI_PUSH_KEEP, URDOS_UI_ADM_DISCARD },
};

static void test_tables_5_5_5_6(void)
{
    unsigned i;

    CHECK_EQ_U(sizeof(table_5_5_6) / sizeof(table_5_5_6[0]), URDOS_UI_STATE_COUNT);
    for (i = 0u; i < URDOS_UI_STATE_COUNT; i++) {
        CHECK_EQ_U(table_5_5_6[i].state, i);
        CHECK_EQ_U(urdos_ui_push_handling_in(table_5_5_6[i].state), table_5_5_6[i].push);
        CHECK_EQ_U(urdos_ui_adm_handling_in(table_5_5_6[i].state), table_5_5_6[i].adm);
    }
    CHECK_EQ_U(urdos_ui_push_handling_in(URDOS_UI_STATE_COUNT), URDOS_UI_PUSH_KEEP);
    CHECK_EQ_U(urdos_ui_adm_handling_in(URDOS_UI_STATE_COUNT), URDOS_UI_ADM_DISCARD);
}

static void test_records(void)
{
    uint8_t buf[64];
    uint16_t len = 1u;
    urdos_ui_record r;
    uint16_t at = 1u;
    static const uint8_t key_a[2] = { 0x50u, 0x31u };
    static const uint8_t value[5] = { 1u, 2u, 3u, 4u, 5u };

    buf[0] = URDOS_UI_ITEM_VERSION;
    CHECK(urdos_ui_records_sound(buf, len));
    CHECK(!urdos_ui_record_find(buf, len, URDOS_UI_REC_PAGE, key_a, 2u, &r));
    CHECK(urdos_ui_record_put(buf, &len, sizeof(buf), URDOS_UI_REC_PAGE, key_a, 2u, value, 5u));
    CHECK_EQ_U(len, 1u + 4u + 2u + 5u);
    CHECK(urdos_ui_records_sound(buf, len));
    CHECK(urdos_ui_record_find(buf, len, URDOS_UI_REC_PAGE, key_a, 2u, &r) && r.value_len == 5u && memcmp(&buf[r.value_at], value, 5u) == 0);
    /* Another kind with the same key, and a key of no octets. */
    CHECK(urdos_ui_record_put(buf, &len, sizeof(buf), URDOS_UI_REC_MENU_TEXT, key_a, 2u, value, 1u));
    CHECK(urdos_ui_record_put(buf, &len, sizeof(buf), URDOS_UI_REC_WAIT_TEXT, NULL, 0u, value, 2u));
    CHECK(urdos_ui_record_find(buf, len, URDOS_UI_REC_WAIT_TEXT, NULL, 0u, &r) && r.value_len == 2u);
    /* Replaced: the item holds the new value only. */
    CHECK(urdos_ui_record_put(buf, &len, sizeof(buf), URDOS_UI_REC_PAGE, key_a, 2u, value, 3u));
    CHECK(urdos_ui_record_find(buf, len, URDOS_UI_REC_PAGE, key_a, 2u, &r) && r.value_len == 3u);
    CHECK_EQ_U(len, 1u + (4u + 2u + 3u) + (4u + 2u + 1u) + (4u + 0u + 2u));
    /* Past the room: refused, nothing changed (a replacement counts the room the old record gives back). */
    CHECK(!urdos_ui_record_put(buf, &len, (uint16_t)len, URDOS_UI_REC_PAGE, key_a, 2u, value, 4u));
    CHECK(urdos_ui_record_put(buf, &len, (uint16_t)len, URDOS_UI_REC_PAGE, key_a, 2u, value, 3u));
    CHECK(!urdos_ui_record_put(buf, &len, sizeof(buf), 0u, key_a, 2u, value, 1u));
    CHECK(urdos_ui_record_remove(buf, &len, URDOS_UI_REC_MENU_TEXT, key_a, 2u));
    CHECK(!urdos_ui_record_remove(buf, &len, URDOS_UI_REC_MENU_TEXT, key_a, 2u));
    CHECK(urdos_ui_records_sound(buf, len));
    /* A record replaced goes to the end: the wait text, then the page. */
    CHECK(urdos_ui_record_next(buf, len, &at, &r) && r.kind == URDOS_UI_REC_WAIT_TEXT);
    CHECK(urdos_ui_record_next(buf, len, &at, &r) && r.kind == URDOS_UI_REC_PAGE);
    CHECK(!urdos_ui_record_next(buf, len, &at, &r));
    /* Decode boundaries: nothing, one octet, a cut head, a value that claims more than there is, kind 0, another version. */
    CHECK(!urdos_ui_records_sound(buf, 0u));
    CHECK(!urdos_ui_records_sound(NULL, 1u));
    CHECK(urdos_ui_records_sound(buf, 1u));
    CHECK(!urdos_ui_records_sound(buf, 4u));
    CHECK(!urdos_ui_records_sound(buf, (uint16_t)(len - 1u)));
    buf[3] = 0x01u; /* the wait text's value length 0x0102, past the item */
    CHECK(!urdos_ui_records_sound(buf, len));
    buf[3] = 0x00u;
    CHECK(urdos_ui_records_sound(buf, len));
    buf[1] = 0u;
    CHECK(!urdos_ui_records_sound(buf, len));
    buf[1] = URDOS_UI_REC_WAIT_TEXT;
    buf[0] = 0x02u;
    CHECK(!urdos_ui_records_sound(buf, len));
    at = 0u;
    CHECK(!urdos_ui_record_next(buf, len, &at, &r));
}

static void test_config_codec(void)
{
    urdos_ui_config a;
    urdos_ui_config b;
    uint8_t octets[URDOS_UI_CONFIG_OCTETS];
    unsigned i;

    urdos_ui_config_new(&a, 0x05u);
    /* Both counters '00 00 00 00 31', so that the first sent carries '00 00 00 00 32' (clause 5.2). */
    CHECK(a.counter_terminated[0] == 0u && a.counter_terminated[4] == 0x31u && a.counter_originated[4] == 0x31u);
    CHECK(!a.originated && a.terminated_count == 0u && !a.linked && !a.bearer);
    for (i = 0u; i < URDOS_UI_COMMAND_LIST_MAX; i++) {
        CHECK_EQ_U(a.usat_commands[i], 0u);
    }
    a.originated = true;
    memcpy(a.originated_security, "\x12\x21\x02\x12", 4u);
    a.terminated_count = 16u;
    for (i = 0u; i < 16u; i++) {
        a.terminated[i][0] = (uint8_t)i;
        a.terminated[i][1] = (uint8_t)(i + 1u);
        a.terminated[i][2] = (uint8_t)(i + 2u);
    }
    a.usat_commands[31] = 0x80u;
    a.byte_codes[3] = 0x01u;
    a.adm_commands[1] = 0x1Fu;
    a.modifiable_configs[3] = 0x80u;
    a.modifiable_bearers[31] = 0x80u;
    a.linked = true;
    a.linked_pull_tar = 0x0Fu;
    a.bearer = true;
    a.bearer_index = 0xFFu;
    urdos_ui_config_encode(&a, octets);
    CHECK(urdos_ui_config_decode(octets, sizeof(octets), &b));
    CHECK(memcmp(&a, &b, sizeof(a)) == 0);
    CHECK_EQ_U(octets[urdos_ui_row_offset(URDOS_UI_ROW_TAR_VALUE)], 0x05u);
    CHECK_EQ_U(octets[urdos_ui_row_offset(URDOS_UI_ROW_TERMINATED_LIST)], 16u);
    CHECK(!urdos_ui_config_decode(octets, (uint16_t)(sizeof(octets) - 1u), &b));
    CHECK(!urdos_ui_config_decode(NULL, sizeof(octets), &b));
    octets[urdos_ui_row_offset(URDOS_UI_ROW_TERMINATED_LIST)] = 17u;
    CHECK(!urdos_ui_config_decode(octets, sizeof(octets), &b));
}

/* ---- the card ------------------------------------------------------------------------------------------------------ */

static const urdos_toolkit_application *const ui_no_apps[] = { NULL };
static const urdos_ota_receiver *const ui_no_singles[] = { NULL };
/* The interpreter's receiver without its sender, so that the tests read the UIO message where it waits; and with it. */
static urdos_ota_range_receiver ui_quiet;
static const urdos_ota_range_receiver *const ui_ranges[] = { &ui_quiet, NULL };
static const urdos_ota_range_receiver *const ui_sending[] = { &urdos_ui_receiver, NULL };

#define ADMIN_TAR 0x70u
#define ADMIN_NARROW_TAR 0x71u
#define PULL_TAR 0x00u
#define PUSH_TAR 0x30u
/* SPI1 '12': CC, counter higher (TS 102 225 v19 clause 5.1.1); KIc '00' (not ciphered); KID '12': index 1, AES CMAC. */
#define SPI1 0x12u
#define KIC 0x00u
#define KID 0x12u

static void key_of(uint8_t tar, uint8_t key[16])
{
    memset(key, 0x30 + tar, 16u);
}

/* The Administration Configuration (personalised) and one Pull and one Push configuration. */
static void personalise(void)
{
    urdos_ui_config c;
    uint8_t key[16];
    urdos_ui_bearer bearer;

    test_work_begins();
    urdos_ui_config_new(&c, ADMIN_TAR);
    c.terminated_count = 1u;
    c.terminated[0][0] = SPI1;
    c.terminated[0][1] = KIC;
    c.terminated[0][2] = KID;
    c.adm_commands[0] = 0xFFu;
    c.adm_commands[1] = 0x1Fu;
    /* Every operational TAR but 'B2 00 3F'; bearer data set '00' and not '01'. */
    memset(c.modifiable_configs, 0xFF, 4u);
    c.modifiable_configs[3] = 0x7Fu;
    c.modifiable_bearers[0] = 0x01u;
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    /* A second Administration Configuration that may run Remove Event ('68') only. */
    c.tar = ADMIN_NARROW_TAR;
    c.adm_commands[0] = 0x40u;
    c.adm_commands[1] = 0x00u;
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    urdos_ui_config_new(&c, PULL_TAR);
    c.terminated_count = 1u;
    c.terminated[0][0] = SPI1;
    c.terminated[0][1] = KIC;
    c.terminated[0][2] = KID;
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    c.tar = PUSH_TAR;
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    key_of(ADMIN_TAR, key);
    CHECK_EQ_U(urdos_ui_key_put(&card, ADMIN_TAR, true, 1u, key, 16u), URDOS_UI_STORE_OK);
    key_of(PULL_TAR, key);
    CHECK_EQ_U(urdos_ui_key_put(&card, PULL_TAR, true, 1u, key, 16u), URDOS_UI_STORE_OK);
    key_of(PUSH_TAR, key);
    CHECK_EQ_U(urdos_ui_key_put(&card, PUSH_TAR, true, 1u, key, 16u), URDOS_UI_STORE_OK);
    memset(&bearer, 0, sizeof(bearer));
    bearer.type = URDOS_UI_BEARER_SMS_PP;
    CHECK_EQ_U(urdos_ui_bearer_put(&card, 0u, &bearer), URDOS_UI_STORE_OK);
    test_work_ends();
}

static void ui_ready(void)
{
    char profile[200];

    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    ui_quiet = urdos_ui_receiver;
    ui_quiet.send = NULL;
    urdos_toolkit_applications = ui_no_apps;
    urdos_ota_receivers = ui_no_singles;
    urdos_ota_range_receivers = ui_ranges;
    test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x02u);
    CHECK_EQ_U(run_hex(profile), 0x9000);
    personalise();
}

/*
 * An ENVELOPE (SMS-PP DOWNLOAD) with one Command Packet (TS 31.115 v19 clause 4.2) to 'B2 00 tar': SPI2 as given, a CC of
 * 8 octets with `key` when SPI1 asks for one, never ciphered. The data up to 100 octets.
 */
static unsigned send_ui(uint8_t spi1, uint8_t spi2, uint8_t kic, uint8_t kid, uint8_t tar, uint32_t counter, const uint8_t key[16],
                        const uint8_t *data, uint8_t n)
{
    uint8_t pkt[140];
    uint8_t input[140];
    uint8_t apdu[200];
    uint8_t cc_len = ((spi1 & 0x03u) == 0x02u) ? 8u : 0u;
    uint8_t chl = (uint8_t)(13u + cc_len);
    uint16_t cpl = (uint16_t)(1u + chl + n);
    uint16_t at = 0u;
    uint16_t i;

    CHECK(n <= 100u);
    pkt[at++] = (uint8_t)(cpl >> 8);
    pkt[at++] = (uint8_t)cpl;
    pkt[at++] = chl;
    pkt[at++] = spi1;
    pkt[at++] = spi2;
    pkt[at++] = kic;
    pkt[at++] = kid;
    pkt[at++] = 0xB2u;
    pkt[at++] = 0x00u;
    pkt[at++] = tar;
    pkt[at++] = 0x00u;
    pkt[at++] = (uint8_t)(counter >> 24);
    pkt[at++] = (uint8_t)(counter >> 16);
    pkt[at++] = (uint8_t)(counter >> 8);
    pkt[at++] = (uint8_t)counter;
    pkt[at++] = 0x00u;
    if (cc_len > 0u) {
        memcpy(input, pkt, at);
        memcpy(&input[at], data, n);
        CHECK(urdos_aes_cmac(key, 16u, input, (size_t)at + n, &pkt[at], cc_len));
        at = (uint16_t)(at + cc_len);
    }
    memcpy(&pkt[at], data, n);
    at = (uint16_t)(at + n);
    /* The SMS-DELIVER (TS 23.040 v19 clause 9.2.2.1): TP-OA, TP-PID '7F', TP-DCS 'F6', TP-SCTS, the UDH '02 70 00' and the packet. */
    {
        uint8_t tpdu[180];
        uint8_t objects[200];
        uint16_t t = 0u;
        uint16_t o = 0u;

        memcpy(&tpdu[t], "\x40\x05\x81\x12\x50\xF3\x7F\xF6", 8u);
        t = (uint16_t)(t + 8u);
        memset(&tpdu[t], 0x22, 7u);
        t = (uint16_t)(t + 7u);
        tpdu[t++] = (uint8_t)(3u + at);
        tpdu[t++] = 0x02u;
        tpdu[t++] = 0x70u;
        tpdu[t++] = 0x00u;
        memcpy(&tpdu[t], pkt, at);
        t = (uint16_t)(t + at);
        memcpy(&objects[o], "\x02\x02\x83\x81\x8B", 5u);
        o = (uint16_t)(o + 5u);
        if (t >= 0x80u) {
            objects[o++] = 0x81u;
        }
        objects[o++] = (uint8_t)t;
        memcpy(&objects[o], tpdu, t);
        o = (uint16_t)(o + t);
        memcpy(apdu, "\x80\xC2\x00\x00", 4u);
        i = 5u;
        apdu[i++] = 0xD1u;
        if (o >= 0x80u) {
            apdu[i++] = 0x81u;
        }
        apdu[i++] = (uint8_t)o;
        memcpy(&apdu[i], objects, o);
        i = (uint16_t)(i + o);
        apdu[4] = (uint8_t)(i - 5u);
    }
    return run(apdu, i);
}

/* A packet on the interpreter's configuration `tar` with its own key, the list's SPI, KIc and KID, no PoR. */
static unsigned send_on(uint8_t tar, uint32_t counter, const uint8_t *data, uint8_t n)
{
    uint8_t key[16];

    key_of(tar, key);
    return send_ui(SPI1, 0x00u, KIC, KID, tar, counter, key, data, n);
}

static void counter_is(uint8_t tar, uint8_t last)
{
    urdos_ui_config c;

    CHECK(urdos_ui_config_get(&card, tar, &c) && c.counter_terminated[0] == 0u && c.counter_terminated[3] == 0u
          && c.counter_terminated[4] == last);
}

static void mark(void)
{
    card.ota.ui.last_outcome = URDOS_UI_GO_NONE;
}

static void test_receiver(void)
{
    /* GO Administration: ADM Request ['64' Inline Value 'ABC'], RequestID '07'. */
    static const uint8_t adm[] = { 0xC4u, 0x0Bu, 0x60u, 0x06u, 0x64u, 0x04u, 0x0Eu, 0x02u, 0x01u, 0x41u, 0x40u, 0x01u, 0x07u };
    static const uint8_t c1[] = { 0xC1u, 0x09u, 0x61u, 0x04u, 0x45u, 0x02u, 0x00u, 0x00u, 0x40u, 0x01u, 0x07u };
    static const uint8_t pull_ok[] = { 0xC2u, 0x09u, 0x01u, 0x04u, 0x02u, 0x02u, 0x50u, 0x31u, 0x40u, 0x01u, 0x09u };
    static const uint8_t push_ok[] = { 0xC3u, 0x0Au, 0x01u, 0x04u, 0x02u, 0x02u, 0x50u, 0x31u, 0x0Eu, 0x02u, 0x01u, 0x41u };
    static const uint8_t push_swapped[] = { 0xC3u, 0x0Au, 0x0Eu, 0x02u, 0x01u, 0x41u, 0x01u, 0x04u, 0x02u, 0x02u, 0x50u, 0x31u };
    static const uint8_t pull_no_rid[] = { 0xC2u, 0x06u, 0x01u, 0x04u, 0x02u, 0x02u, 0x50u, 0x31u };
    static const uint8_t two_tlvs[] = { 0xC4u, 0x0Bu, 0x60u, 0x06u, 0x64u, 0x04u, 0x0Eu, 0x02u, 0x01u, 0x41u, 0x40u, 0x01u, 0x07u, 0xC4u, 0x00u };
    static const uint8_t padded[] = { 0xC4u, 0x0Bu, 0x60u, 0x06u, 0x64u, 0x04u, 0x0Eu, 0x02u, 0x01u, 0x41u, 0x40u, 0x01u, 0x07u, 0x00u };
    static const uint8_t rid_long[] = { 0xC4u, 0x0Cu, 0x60u, 0x06u, 0x64u, 0x04u, 0x0Eu, 0x02u, 0x01u, 0x41u, 0x40u, 0x02u, 0x07u, 0x07u };
    static const uint8_t uio[] = { 0xC0u, 0x00u };
    const urdos_ota_receiver *const *singles_before = urdos_ota_receivers;
    const urdos_ota_range_receiver *const *ranges_before = urdos_ota_range_receivers;
    const urdos_toolkit_application *const *apps = urdos_toolkit_applications;
    urdos_ui_push_handling push;
    uint8_t key[16];

    /* The default image: no range receiver, nothing of the interpreter on the platform. */
    CHECK(*urdos_ota_range_receivers == NULL);
    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    {
        uint8_t got[16];
        size_t len = 0u;

        CHECK(!urdos_platform_get(card.platform, URDOS_PLATFORM_UI_CONFIGS, got, sizeof(got), &len));
        CHECK(!urdos_platform_get(card.platform, URDOS_PLATFORM_UI_KEYS, got, sizeof(got), &len));
        CHECK(!urdos_platform_get(card.platform, URDOS_PLATFORM_UI_DATA, got, sizeof(got), &len));
        CHECK(!urdos_platform_get(card.platform, URDOS_PLATFORM_UI_PAGES, got, sizeof(got), &len));
    }

    ui_ready();
    /* An Administration Message in idle mode: executed, its UIO Administration message waits, the counter taken. */
    mark();
    CHECK_EQ_U(send_on(ADMIN_TAR, 0x32u, adm, sizeof(adm)), 0x9000u);
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_ADM_EXECUTED);
    CHECK_EQ_U(card.ota.ui.outbox_tag, 0xC1u);
    CHECK_EQ_U(card.ota.ui.outbox_tar, ADMIN_TAR);
    CHECK_EQ_U(card.ota.ui.outbox_len, sizeof(c1));
    CHECK(memcmp(card.ota_octets.ui->ui_outbox, c1, sizeof(c1)) == 0);
    CHECK_EQ_U(card.ota.ui.state, URDOS_UI_STATE_ADMINISTRATION);
    counter_is(ADMIN_TAR, 0x32u);
    /* Table 5.6: while that response waits, the next one is discarded without an error (its counter still moves). */
    mark();
    CHECK_EQ_U(send_on(ADMIN_TAR, 0x33u, adm, sizeof(adm)), 0x9000u);
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_ADM_DISCARDED);
    CHECK_EQ_U(card.ota.ui.outbox_len, sizeof(c1));
    counter_is(ADMIN_TAR, 0x33u);
    card.ota.ui.outbox_len = 0u;
    card.ota.ui.state = URDOS_UI_STATE_IDLE;
    /* Each other state of Table 5.6 discards it too. */
    card.ota.ui.state = URDOS_UI_STATE_TRH;
    mark();
    CHECK_EQ_U(send_on(ADMIN_TAR, 0x34u, adm, sizeof(adm)), 0x9000u);
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_ADM_DISCARDED);
    CHECK_EQ_U(card.ota.ui.outbox_len, 0u);
    card.ota.ui.state = URDOS_UI_STATE_IDLE;
    /* "another running application": another owner holds the proactive session. */
    card.proactive.state = URDOS_PROACTIVE_PENDING;
    CHECK_EQ_U(urdos_ui_state_now(&card), URDOS_UI_STATE_OTHER_APPLICATION);
    mark();
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_ADMINISTRATION, ADMIN_TAR, adm, sizeof(adm)), URDOS_UI_GO_ADM_DISCARDED);
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_PUSH, PUSH_TAR, push_ok, sizeof(push_ok)), URDOS_UI_GO_PUSH);
    CHECK(urdos_ui_last_outcome(&card, &push) == URDOS_UI_GO_PUSH && push == URDOS_UI_PUSH_KEEP);
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    CHECK_EQ_U(urdos_ui_state_now(&card), URDOS_UI_STATE_IDLE);

    /* Clause 5.3.1.1.7: an SPI, KIc or KID the list does not hold is discarded before any key: no counter, no processing. */
    mark();
    key_of(ADMIN_TAR, key);
    CHECK_EQ_U(send_ui(SPI1, 0x00u, KIC, 0x10u, ADMIN_TAR, 0x40u, key, adm, sizeof(adm)), 0x9000u);
    CHECK_EQ_U(send_ui(0x16u, 0x00u, KIC, KID, ADMIN_TAR, 0x40u, key, adm, sizeof(adm)), 0x9000u);
    CHECK_EQ_U(send_ui(SPI1, 0x00u, 0x01u, KID, ADMIN_TAR, 0x40u, key, adm, sizeof(adm)), 0x9000u);
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_NONE);
    counter_is(ADMIN_TAR, 0x34u);
    /* A wrong CC: discarded by the secured packet's check, the counter as it was. */
    key[0] ^= 0x01u;
    CHECK_EQ_U(send_ui(SPI1, 0x00u, KIC, KID, ADMIN_TAR, 0x40u, key, adm, sizeof(adm)), 0x9000u);
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_NONE);
    counter_is(ADMIN_TAR, 0x34u);
    /* Table 5.1 RFU ('B2 00 20', 'B2 00 80') and an Administration TAR with no configuration (clauses 5.3.1.4, 5.8). */
    CHECK_EQ_U(send_on(0x20u, 0x40u, adm, sizeof(adm)), 0x9000u);
    CHECK_EQ_U(send_on(0x80u, 0x40u, adm, sizeof(adm)), 0x9000u);
    CHECK_EQ_U(send_on(0x72u, 0x40u, adm, sizeof(adm)), 0x9000u);
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_NONE);
    /* Clause 5.3.1.2: Pull with no current configuration, then with another one, then with it. */
    CHECK_EQ_U(send_on(PULL_TAR, 0x32u, pull_ok, sizeof(pull_ok)), 0x9000u);
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_NONE);
    counter_is(PULL_TAR, 0x31u);
    card.ota.ui.current = true;
    card.ota.ui.current_tar = 0x01u;
    CHECK_EQ_U(send_on(PULL_TAR, 0x32u, pull_ok, sizeof(pull_ok)), 0x9000u);
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_NONE);
    card.ota.ui.current_tar = PULL_TAR;
    /* Not waiting: the GO Pull Response is taken by the security and discarded (clause 5.5.1.2). */
    CHECK_EQ_U(send_on(PULL_TAR, 0x32u, pull_ok, sizeof(pull_ok)), 0x9000u);
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_NOT_WAITING);
    counter_is(PULL_TAR, 0x32u);
    card.ota.ui.state = URDOS_UI_STATE_WAIT_STATE;
    card.ota.ui.waiting = true;
    card.ota.ui.request_id = 0x08u;
    CHECK_EQ_U(send_on(PULL_TAR, 0x33u, pull_ok, sizeof(pull_ok)), 0x9000u);
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_NOT_WAITING);
    card.ota.ui.request_id = 0x09u;
    CHECK_EQ_U(send_on(PULL_TAR, 0x34u, pull_ok, sizeof(pull_ok)), 0x9000u);
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_PULL_RESPONSE);
    CHECK(!card.ota.ui.waiting);
    /* The page waits for the machine (no application list here); a push meanwhile is not kept. */
    CHECK(card.ota.ui.incoming_len > 0u && card.ota.ui.incoming_kind == URDOS_UI_INCOMING_PULL);
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_PUSH, PUSH_TAR, push_ok, sizeof(push_ok)), URDOS_UI_GO_MALFORMED);
    card.ota.ui.incoming_len = 0u;
    card.ota.ui.state = URDOS_UI_STATE_IDLE;
    /* A GO Push in idle mode: render (Table 5.5); in another state: ask the user; the push's configuration kept (5.3.1.3). */
    CHECK_EQ_U(send_on(PUSH_TAR, 0x32u, push_ok, sizeof(push_ok)), 0x9000u);
    CHECK(urdos_ui_last_outcome(&card, &push) == URDOS_UI_GO_PUSH && push == URDOS_UI_PUSH_RENDER);
    CHECK(card.ota.ui.pushed && card.ota.ui.push_tar == PUSH_TAR);
    card.ota.ui.state = URDOS_UI_STATE_BYTE_CODE;
    CHECK_EQ_U(send_on(PUSH_TAR, 0x33u, push_ok, sizeof(push_ok)), 0x9000u);
    CHECK(urdos_ui_last_outcome(&card, &push) == URDOS_UI_GO_PUSH && push == URDOS_UI_PUSH_ASK_USER);
    card.ota.ui.state = URDOS_UI_STATE_ADMINISTRATION;
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_PUSH, PUSH_TAR, push_ok, sizeof(push_ok)), URDOS_UI_GO_PUSH);
    CHECK(urdos_ui_last_outcome(&card, &push) == URDOS_UI_GO_PUSH && push == URDOS_UI_PUSH_FINALISE_THEN_RENDER);
    card.ota.ui.state = URDOS_UI_STATE_IDLE;

    /* Clause 5.5: a tag of another access mode, and a UIO tag, are discarded. */
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_PUSH, PUSH_TAR, adm, sizeof(adm)), URDOS_UI_GO_WRONG_MODE);
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_ADMINISTRATION, ADMIN_TAR, push_ok, sizeof(push_ok)), URDOS_UI_GO_WRONG_MODE);
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_PULL, PULL_TAR, push_ok, sizeof(push_ok)), URDOS_UI_GO_WRONG_MODE);
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_PULL, PULL_TAR, uio, sizeof(uio)), URDOS_UI_GO_WRONG_MODE);
    CHECK_EQ_U(send_on(PUSH_TAR, 0x34u, adm, sizeof(adm)), 0x9000u);
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_WRONG_MODE);
    CHECK_EQ_U(card.ota.ui.outbox_len, 0u);
    /* Clause 4: one BER-TLV, no padding, the UI-TLVs in order; a RequestID of one octet. */
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_ADMINISTRATION, ADMIN_TAR, two_tlvs, sizeof(two_tlvs)), URDOS_UI_GO_MALFORMED);
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_ADMINISTRATION, ADMIN_TAR, padded, sizeof(padded)), URDOS_UI_GO_MALFORMED);
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_ADMINISTRATION, ADMIN_TAR, rid_long, sizeof(rid_long)), URDOS_UI_GO_MALFORMED);
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_PUSH, PUSH_TAR, push_swapped, sizeof(push_swapped)), URDOS_UI_GO_MALFORMED);
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_PULL, PULL_TAR, pull_no_rid, sizeof(pull_no_rid)), URDOS_UI_GO_MALFORMED);
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_ADMINISTRATION, ADMIN_TAR, adm, 1u), URDOS_UI_GO_MALFORMED);
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_ADMINISTRATION, ADMIN_TAR, adm, (uint16_t)(sizeof(adm) - 1u)), URDOS_UI_GO_MALFORMED);
    CHECK_EQ_U(urdos_ui_take_message(&card, URDOS_UI_MODE_ADMINISTRATION, ADMIN_TAR, NULL, 0u), URDOS_UI_GO_MALFORMED);
    CHECK_EQ_U(card.ota.ui.outbox_len, 0u);
    /* Without a RequestID the UIO message carries none (clause 5.4.2.2). */
    {
        static const uint8_t adm_bare[] = { 0xC4u, 0x08u, 0x60u, 0x06u, 0x64u, 0x04u, 0x0Eu, 0x02u, 0x01u, 0x41u };
        static const uint8_t c1_bare[] = { 0xC1u, 0x06u, 0x61u, 0x04u, 0x45u, 0x02u, 0x00u, 0x00u };

        CHECK_EQ_U(send_on(ADMIN_TAR, 0x41u, adm_bare, sizeof(adm_bare)), 0x9000u);
        CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_ADM_EXECUTED);
        CHECK_EQ_U(card.ota.ui.outbox_len, sizeof(c1_bare));
        CHECK(memcmp(card.ota_octets.ui->ui_outbox, c1_bare, sizeof(c1_bare)) == 0);
    }
    /* A card reset clears the session (clause 5.4.1.3). */
    CHECK(power_cycle());
    CHECK_EQ_U(card.ota.ui.outbox_len, 0u);
    CHECK(!card.ota.ui.current && !card.ota.ui.pushed);

    urdos_ota_receivers = singles_before;
    urdos_ota_range_receivers = ranges_before;
    urdos_toolkit_applications = apps;
}

/* ---- the ADM commands (clause 6.1.2), each run through urdos_ui_adm_request ---------------------------------------- */

static uint8_t adm_out[256];
static uint16_t adm_out_len;

/* An ADM Request of the commands in `hex` (no attributes), run under the Administration Configuration `tar`. */
static uint16_t adm_run_as(uint8_t tar, const char *hex, uint8_t attributes)
{
    uint8_t body[400];
    uint8_t req[420];
    uint16_t req_len = 0u;
    size_t n = hex_bytes(hex, body, sizeof(body));
    urdos_ui_config admin;

    CHECK(urdos_ui_config_get(&card, tar, &admin));
    CHECK(urdos_ui_tlv_put(req, sizeof(req), &req_len, URDOS_UI_TLV_ADM_REQUEST, (attributes != 0u) ? &attributes : NULL,
                           (attributes != 0u) ? 1u : 0u, body, (uint16_t)n));
    test_work_begins();
    adm_out_len = urdos_ui_adm_request(&card, &admin, req, req_len, adm_out, sizeof(adm_out));
    test_work_ends();
    return adm_out_len;
}

static uint16_t adm_run(const char *hex)
{
    return adm_run_as(ADMIN_TAR, hex, 0u);
}

/* The ADM Response is '61', its length and these ADM Results, in hex. */
static bool response_is(const char *results)
{
    uint8_t want[256];
    size_t n = hex_bytes(results, want, sizeof(want));
    uint16_t at = 0u;
    urdos_ui_tlv t;

    if (urdos_ui_tlv_next(adm_out, adm_out_len, &at, &t) != URDOS_UI_TLV_OK || t.tag != URDOS_UI_TLV_ADM_RESPONSE || at != adm_out_len
        || t.len != n || memcmp(t.value, want, n) != 0) {
        printf("    ADM Response: ");
        for (at = 0u; at < adm_out_len; at++) {
            printf("%02X", adm_out[at]);
        }
        printf(" (want 61 .. %s)\n", results);
        return false;
    }
    return true;
}

static bool record_there(urdos_ui_item item, uint8_t kind, const char *key_hex, const char *value_hex)
{
    uint8_t key[64];
    uint8_t value[400];
    size_t key_len = hex_bytes(key_hex, key, sizeof(key));
    size_t value_len = (value_hex != NULL) ? hex_bytes(value_hex, value, sizeof(value)) : 0u;
    uint8_t *buf;
    uint16_t len;
    urdos_ui_record r;

    if (!urdos_ui_item_load(&card, item, &buf, &len) || !urdos_ui_record_find(buf, len, kind, key, (uint8_t)key_len, &r)) {
        return false;
    }
    return value_hex == NULL || (r.value_len == value_len && memcmp(&buf[r.value_at], value, value_len) == 0);
}

#define KEY16 "000102030405060708090A0B0C0D0E0F"

static void test_adm_commands(void)
{
    urdos_ui_config c;
    urdos_ui_bearer bearer;
    uint8_t key[32];
    uint8_t key_len;
    char hex[900];
    unsigned i;

    const urdos_ota_receiver *const *singles_before = urdos_ota_receivers;
    const urdos_ota_range_receiver *const *ranges_before = urdos_ota_range_receivers;
    const urdos_toolkit_application *const *apps = urdos_toolkit_applications;

    ui_ready();

    /* 6.1.2.1 Install Page: no TAR; then linked to the Pull configuration 'B2 00 00'; access attribute in 'E2'. */
    CHECK(adm_run("6206" "010402025031") > 0u && response_is("45020000"));
    CHECK(record_there(URDOS_UI_ITEM_PAGES, URDOS_UI_REC_PAGE, "5031", "000000" "010402025031"));
    CHECK(adm_run("620B" "4203B20000" "010402025031") > 0u && response_is("45020000"));
    CHECK(record_there(URDOS_UI_ITEM_PAGES, URDOS_UI_REC_PAGE, "5031", "000100" "010402025031"));
    CHECK(adm_run("E207" "01" "010402025032") > 0u && response_is("45020000"));
    CHECK(record_there(URDOS_UI_ITEM_PAGES, URDOS_UI_REC_PAGE, "5032", "010000" "010402025032"));
    /* A page with attributes ('81') keeps them; the identification is the first TLV after them. */
    CHECK(adm_run("6209" "8107" "01" "02025033" "0A00") > 0u && response_is("45020000"));
    CHECK(record_there(URDOS_UI_ITEM_PAGES, URDOS_UI_REC_PAGE, "5033", NULL));
    /* "Configuration not available": no Pull configuration 'B2 00 05'; a Push TAR is none of the Pull set. */
    CHECK(adm_run("620B" "4203B20005" "010402025034") > 0u && response_is("45026F22"));
    CHECK(adm_run("620B" "4203B20030" "010402025034") > 0u && response_is("45026F22"));
    CHECK(!record_there(URDOS_UI_ITEM_PAGES, URDOS_UI_REC_PAGE, "5034", NULL));
    /* No Page, a Page without its identification, a TAR of two octets: not a command the card knows. */
    CHECK(adm_run("6205" "4203B20000") > 0u && response_is("45026F21"));
    CHECK(adm_run("6204" "01020A00") > 0u && response_is("45026F21"));
    CHECK(adm_run("620A" "4202B200" "010402025034") > 0u && response_is("45026F21"));
    /*
     * Not enough memory: pages of 106 octets until the pool or the platform refuses one ('6F20'), the memory available in two
     * octets less than the 115 its record needs; then they go again.
     */
    {
        unsigned taken = 0u;
        bool refused = false;

        for (i = 0u; i < 24u && !refused; i++) {
            size_t at = (size_t)snprintf(hex, sizeof(hex), "626A" "0168" "020251%02X" "0A62", i);
            unsigned k;

            for (k = 0u; k < 98u; k++) {
                at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "AA");
            }
            CHECK(adm_run(hex) > 0u);
            if (adm_out[3] == 0x02u && adm_out[4] == 0x00u && adm_out[5] == 0x00u) {
                taken++;
            } else {
                refused = true;
                CHECK(adm_out[2] == 0x45u && adm_out[3] == 0x04u && adm_out[4] == 0x6Fu && adm_out[5] == 0x20u);
                CHECK((unsigned)((adm_out[6] << 8) | adm_out[7]) < 115u);
            }
        }
        CHECK(refused && taken > 0u);
        for (i = 0u; i < taken; i++) {
            snprintf(hex, sizeof(hex), "6304" "020251%02X", i);
            CHECK(adm_run(hex) > 0u && response_is("45020000"));
        }
    }

    /* 6.1.2.4 Configure Menu Text for Page, 6.1.2.6 Install Event: on a page in the pool; else "Reference to undefined". */
    CHECK(adm_run("6508" "0E020141" "02025031") > 0u && response_is("45020000"));
    CHECK(record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_MENU_TEXT, "5031", "0E020141"));
    CHECK(adm_run("6508" "0E020142" "02025031") > 0u && response_is("45020000"));
    CHECK(record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_MENU_TEXT, "5031", "0E020142"));
    CHECK(adm_run("6508" "0E020141" "02025039") > 0u && response_is("45026F05"));
    CHECK(adm_run("6504" "02025031") > 0u && response_is("45026F21"));
    CHECK(adm_run("6705" "A0" "02025031") > 0u && response_is("45020000"));
    CHECK(record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_EVENT, "A0", "5031"));
    CHECK(adm_run("6705" "03" "02025031") > 0u && response_is("45020000"));
    CHECK(adm_run("6705" "05" "02025032") > 0u && response_is("45020000"));
    /* 'A1' (RFU), '1A' (void in TS 102 223 v18.3 clause 8.25), '20' (reserved), a page not in the pool. */
    CHECK(adm_run("6705" "A1" "02025031") > 0u && response_is("45026F05"));
    CHECK(adm_run("6705" "1A" "02025031") > 0u && response_is("45026F05"));
    CHECK(adm_run("6705" "20" "02025031") > 0u && response_is("45026F05"));
    CHECK(adm_run("6705" "03" "02025039") > 0u && response_is("45026F05"));
    CHECK(adm_run("6700") > 0u && response_is("45026F21"));
    /* 6.1.2.7 Remove Event: removed; not there: no error with '6F05'; not one octet: not known. */
    CHECK(adm_run("680105") > 0u && response_is("45020000"));
    CHECK(!record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_EVENT, "05", NULL));
    CHECK(adm_run("680105") > 0u && response_is("450400006F05"));
    CHECK(adm_run("68020503") > 0u && response_is("45026F21"));
    /* 6.1.2.5 Remove Menu Text for Page. */
    CHECK(adm_run("6508" "0E020141" "02025032") > 0u && response_is("45020000"));
    CHECK(adm_run("6604" "02025032") > 0u && response_is("45020000"));
    CHECK(adm_run("6604" "02025032") > 0u && response_is("450400006F05"));
    CHECK(adm_run("6600") > 0u && response_is("45026F21"));
    /* 6.1.2.2 Remove Page: the page only; with "Remove links", its menu entry and events as well. */
    CHECK(adm_run("6304" "02025032") > 0u && response_is("45020000"));
    CHECK(!record_there(URDOS_UI_ITEM_PAGES, URDOS_UI_REC_PAGE, "5032", NULL));
    CHECK(adm_run("6304" "02025032") > 0u && response_is("450400006F05"));
    CHECK(adm_run("6304" "02025033") > 0u && response_is("45020000"));
    CHECK(record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_EVENT, "03", "5031"));
    CHECK(adm_run("E305" "01" "02025031") > 0u && response_is("45020000"));
    CHECK(!record_there(URDOS_UI_ITEM_PAGES, URDOS_UI_REC_PAGE, "5031", NULL));
    CHECK(!record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_MENU_TEXT, "5031", NULL));
    CHECK(!record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_EVENT, "03", NULL));
    CHECK(!record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_EVENT, "A0", NULL));
    CHECK(adm_run("6300") > 0u && response_is("45026F21"));

    /* 6.1.2.3 Configure UI Entering Menu Title, with an Icon Identifier of two octets. */
    CHECK(adm_run("6408" "0E020141" "43020001") > 0u && response_is("45020000"));
    CHECK(record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_MENU_TITLE, "", "0E020141" "43020001"));
    CHECK(adm_run("6404" "0E020142") > 0u && response_is("45020000"));
    CHECK(record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_MENU_TITLE, "", "0E020142"));
    CHECK(adm_run("6409" "0E020141" "4303000102") > 0u && response_is("45026F21"));
    CHECK(adm_run("6404" "43020001") > 0u && response_is("45026F21"));
    /* 6.1.2.9 Modify Wait State Message. */
    CHECK(adm_run("6A04" "0E020143") > 0u && response_is("45020000"));
    CHECK(record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_WAIT_TEXT, "", "0E020143"));
    CHECK(adm_run("6A00") > 0u && response_is("45026F21"));
    /* 6.1.2.8 Modify Environment Variable: '14' to '28' only; no Inline Value removes it, a missing one with no error. */
    CHECK(adm_run("6905" "14" "0E020144") > 0u && response_is("45020000"));
    CHECK(record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_VARIABLE, "14", "0E020144"));
    CHECK(adm_run("6905" "28" "0E020145") > 0u && response_is("45020000"));
    CHECK(adm_run("6905" "13" "0E020144") > 0u && response_is("45026F05"));
    CHECK(adm_run("6905" "29" "0E020144") > 0u && response_is("45026F05"));
    CHECK(adm_run("690114") > 0u && response_is("45020000"));
    CHECK(!record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_VARIABLE, "14", NULL));
    CHECK(adm_run("690114") > 0u && response_is("45020000"));
    CHECK(adm_run("6900") > 0u && response_is("45026F21"));
    CHECK(adm_run("6903" "14" "0E05") > 0u && response_is("45026F21"));
    /* 6.1.2.12 / 6.1.2.13 Install and Remove Plug-In (a proprietary NCI: '00 02' is a plug-in of the build). */
    CHECK(adm_run("6D06" "8002" "46020102") > 0u && response_is("45020000"));
    CHECK(record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_PLUG_IN, "8002", "0102"));
    CHECK(adm_run("6D05" "8002" "460103") > 0u && response_is("45026F24"));
    CHECK(adm_run("6D02" "8003") > 0u && response_is("45026F21"));
    CHECK(adm_run("6E02" "8002") > 0u && response_is("45020000"));
    CHECK(adm_run("6E02" "8002") > 0u && response_is("450400006F05"));
    CHECK(adm_run("6E03" "800200") > 0u && response_is("45026F21"));
    /* A plug-in of the build is installed, and stays. */
    CHECK(adm_run("6D05" "0002" "460103") > 0u && response_is("45026F24"));
    CHECK(!record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_PLUG_IN, "0002", NULL));
    CHECK(adm_run("6E02" "0008") > 0u && response_is("45026F0A"));
    CHECK(adm_run("6E02" "0004") > 0u && response_is("450400006F05"));

    /* 6.1.2.10 Modify Configuration Data: a new Pull configuration with every parameter the set takes. */
    {
        /* The parameters, built up, so that the lengths are right. */
        static const char params[] = "01050000000044" "0205000000004A" "0312" "02" "10" KEY16 "0412" "03" "10" KEY16 "050412210212"
                                     "0606120012160012" "07020181" "0801FF" "0903B20030" "0A0103" "C00100" "0B00";
        uint8_t p[200];
        size_t pn = hex_bytes(params, p, sizeof(p));
        size_t at = 0u;

        at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "6B%02X" "B20001" "4481%02X", (unsigned)(3u + 3u + pn), (unsigned)pn);
        for (i = 0u; i < pn; i++) {
            at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "%02X", p[i]);
        }
        CHECK(adm_run(hex) > 0u && response_is("45020000"));
    }
    CHECK(urdos_ui_config_get(&card, 0x01u, &c));
    CHECK(c.counter_terminated[4] == 0x44u && c.counter_originated[4] == 0x4Au);
    CHECK(c.originated && memcmp(c.originated_security, "\x12\x21\x02\x12", 4u) == 0);
    CHECK(c.terminated_count == 2u && c.terminated[1][0] == 0x16u && c.terminated[1][2] == 0x12u);
    CHECK(c.usat_commands[0] == 0x01u && c.usat_commands[1] == 0x81u && c.usat_commands[2] == 0x00u);
    CHECK(c.byte_codes[0] == 0xFFu && c.byte_codes[1] == 0x00u);
    /* '09' is "--" for Pull (Table 5.2): ignored; '0A' taken; 'C0' proprietary and '0B' no parameter: ignored. */
    CHECK(!c.linked && c.bearer && c.bearer_index == 0x03u);
    CHECK(urdos_ui_key_get(&card, 0x01u, false, 2u, key, &key_len) && key_len == 16u && key[15] == 0x0Fu);
    CHECK(urdos_ui_key_get(&card, 0x01u, true, 3u, key, &key_len) && key_len == 16u && key[0] == 0x00u);
    CHECK(!urdos_ui_key_get(&card, 0x01u, true, 2u, key, &key_len));
    /* A Push configuration: '09' its linked Pull TAR; '02', '05' and '0A' are "--" for Push and ignored. */
    CHECK(adm_run("6B14" "B20031" "440F" "0903B2000F" "0205000000004A" "0A0101") > 0u && response_is("45020000"));
    CHECK(urdos_ui_config_get(&card, 0x31u, &c) && c.linked && c.linked_pull_tar == 0x0Fu && !c.bearer && c.counter_originated[4] == 0x31u);
    CHECK(c.counter_terminated[4] == 0x31u);
    /* The errors of 6.1.2.10.4 and this card's readings, each stopping the request. */
    CHECK(adm_run("6B05" "B20070" "4400") > 0u && response_is("45026F23"));
    CHECK(adm_run("6B05" "B20020" "4400") > 0u && response_is("45026F23"));
    CHECK(adm_run("6B05" "A20000" "4400") > 0u && response_is("45026F23"));
    CHECK(adm_run("6B05" "B2003F" "4400") > 0u && response_is("45026F0B"));
    CHECK(!urdos_ui_config_get(&card, 0x3Fu, &c));
    CHECK(adm_run("6B03" "B20002") > 0u && response_is("45026F21"));
    CHECK(adm_run("6B07" "B20031" "44020901") > 0u && response_is("45026F21"));
    CHECK(adm_run("6B0A" "B20031" "44050903B20030") > 0u && response_is("45026F21"));
    CHECK(adm_run("6B0B" "B20002" "4406" "010400000001") > 0u && response_is("45026F21"));
    CHECK(adm_run("6B0A" "B20002" "4405" "0503121202") > 0u && response_is("45026F21"));
    CHECK(adm_run("6B11" "B20002" "440C" "030A" "1008" "0001020304050607") > 0u && response_is("45026F21"));
    CHECK(adm_run("6B11" "B20002" "440C" "030A" "0208" "0001020304050607") > 0u && response_is("45026F04"));
    CHECK(adm_run("6B09" "B20002" "4404" "06021200") > 0u && response_is("45026F21"));
    CHECK(adm_run("6B07" "B20002" "4402" "0700") > 0u && response_is("45026F21"));
    CHECK(adm_run("6B0C" "B20002" "4407" "0805" "0102030405") > 0u && response_is("45026F21"));
    CHECK(adm_run("6B09" "B20002" "4404" "0A020102") > 0u && response_is("45026F21"));
    CHECK(adm_run("6B07" "B20002" "4402" "0105") > 0u && response_is("45026F21"));
    {
        /* Seventeen entries of the '06' list: "limited to 16". */
        size_t at = 0u;

        at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "6B3A" "B20002" "4435" "0633");
        for (i = 0u; i < 17u; i++) {
            at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "120012");
        }
        CHECK(adm_run(hex) > 0u && response_is("45026F21"));
        hex[2] = '3';
        hex[3] = '7';
        hex[12] = '3';
        hex[13] = '2';
        hex[16] = '3';
        hex[17] = '0';
        hex[strlen(hex) - 6u] = '\0';
        CHECK(adm_run(hex) > 0u && response_is("45020000"));
        CHECK(urdos_ui_config_get(&card, 0x02u, &c) && c.terminated_count == 16u);
    }
    /* A 33-octet USAT command list. */
    {
        size_t at = 0u;

        at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "6B28" "B20002" "4423" "0721");
        for (i = 0u; i < 33u; i++) {
            at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "01");
        }
        CHECK(adm_run(hex) > 0u && response_is("45026F21"));
    }
    /* 6.1.2.11 Modify Bearer Data: SMS-PP's '0B' of 28 octets; a set not allowed; another type; another length. */
    snprintf(hex, sizeof(hex), "6C22" "00" "00" "441E" "0B1C" "%s", "0581214365F7FFFFFFFFFFFF" "0581103254F6FFFFFFFFFFFF" "7F" "F6" "A7" "51");
    CHECK(adm_run(hex) > 0u && response_is("45020000"));
    CHECK(urdos_ui_bearer_get(&card, 0u, &bearer) && bearer.sms && bearer.type == 0u && bearer.sms_access[0] == 0x05u
          && bearer.sms_access[27] == 0x51u);
    CHECK(adm_run("6C04" "01" "00" "4400") > 0u && response_is("45026F0B"));
    CHECK(adm_run("6C04" "00" "01" "4400") > 0u && response_is("45026F21"));
    CHECK(adm_run("6C04" "00" "80" "4400") > 0u && response_is("45026F21"));
    CHECK(adm_run("6C07" "00" "00" "4403" "0B0100") > 0u && response_is("45026F21"));
    CHECK(adm_run("6C02" "0000") > 0u && response_is("45026F21"));
    CHECK(adm_run("6C07" "00" "00" "4403" "C00100") > 0u && response_is("45020000"));
    CHECK(urdos_ui_bearer_get(&card, 0u, &bearer) && bearer.sms);

    /* Clause 6.2: the commands in order; the first error stops the request, the results of those that ran are given. */
    CHECK(adm_run("6A04" "0E020146" "6A00" "6A04" "0E020147") > 0u && response_is("45020000" "45026F21"));
    CHECK(record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_WAIT_TEXT, "", "0E020146"));
    /* A "no error" with '6F05' does not stop it (clause 6.1.2.7). */
    CHECK(adm_run("680177" "6A04" "0E020148") > 0u && response_is("450400006F05" "45020000"));
    /* Clause 7.2: an RFU command tag, a data structure's tag, a malformed UI-TLV, a 'E4' form the table does not have. */
    CHECK(adm_run("6F00" "6A04" "0E020149") > 0u && response_is("45026F21"));
    CHECK(adm_run("7F00") > 0u && response_is("45026F21"));
    CHECK(adm_run("4500") > 0u && response_is("45026F21"));
    CHECK(adm_run("6A05" "0E020149") > 0u && response_is("45026F21"));
    CHECK(adm_run("E405" "00" "0E020141") > 0u && response_is("45026F21"));
    /* Clause 5.3.1.1.10: a command the Administration Configuration's list does not hold: '6F0A'; Remove Event it holds. */
    CHECK(adm_run_as(ADMIN_NARROW_TAR, "6A04" "0E020141", 0u) > 0u && response_is("45026F0A"));
    CHECK(adm_run_as(ADMIN_NARROW_TAR, "680177", 0u) > 0u && response_is("450400006F05"));
    /* Clause 6.1.1: the attributes ask for the refreshes once the list is done. */
    card.ota.ui.menu_refresh_due = false;
    card.ota.ui.events_refresh_due = false;
    CHECK(adm_run_as(ADMIN_TAR, "", 0x01u) > 0u && response_is(""));
    CHECK(card.ota.ui.menu_refresh_due && !card.ota.ui.events_refresh_due);
    CHECK(adm_run_as(ADMIN_TAR, "", 0x02u) > 0u && card.ota.ui.events_refresh_due);
    /* The response holds the Results that fit; a command whose Result would not fit is not run. */
    {
        urdos_ui_config admin;
        uint8_t req[64];
        uint16_t req_len = 0u;
        uint8_t body[32];
        size_t n = hex_bytes("6A04" "0E02014A" "6A04" "0E02014B" "6A04" "0E02014C", body, sizeof(body));

        CHECK(urdos_ui_config_get(&card, ADMIN_TAR, &admin));
        CHECK(urdos_ui_tlv_put(req, sizeof(req), &req_len, URDOS_UI_TLV_ADM_REQUEST, NULL, 0u, body, (uint16_t)n));
        test_work_begins();
        adm_out_len = urdos_ui_adm_request(&card, &admin, req, req_len, adm_out, 4u + 6u + 6u);
        test_work_ends();
        CHECK(response_is("45020000" "45020000"));
        CHECK(record_there(URDOS_UI_ITEM_DATA, URDOS_UI_REC_WAIT_TEXT, "", "0E02014B"));
        CHECK_EQ_U(urdos_ui_adm_request(&card, &admin, req, req_len, adm_out, 9u), 0u);
        CHECK_EQ_U(urdos_ui_adm_request(&card, &admin, body, (uint16_t)n, adm_out, sizeof(adm_out)), 0u);
        CHECK_EQ_U(urdos_ui_adm_request(&card, &admin, req, 1u, adm_out, sizeof(adm_out)), 0u);
    }
    /* Not personalised: no platform item to read, nothing taken. */
    fresh_on(TEST_ON_BUFFER, 0u);
    CHECK(!urdos_ui_config_get(&card, ADMIN_TAR, &c));
    CHECK(!urdos_ui_key_get(&card, ADMIN_TAR, true, 1u, key, &key_len));
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_FAILED);
    urdos_ota_receivers = singles_before;
    urdos_ota_range_receivers = ranges_before;
    urdos_toolkit_applications = apps;
}

/*
 * The Administration Configuration's '05' and its bearer data set '00' (TS 31.114 v8.0.0 clauses 6.1.2.10.3.5 and 6.1.2.11.4):
 * TP-DA '12345' international, the Service Centre '+123456', TP-PID '00', TP-DCS 'F6', TP-VP 'A7' and the first octet given.
 */
static void personalise_sending(uint8_t spi1, uint8_t kic, uint8_t first, bool blocked)
{
    static const uint8_t access[24] = { 0x05u, 0x91u, 0x21u, 0x43u, 0xF5u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
                                        0x04u, 0x91u, 0x21u, 0x43u, 0x65u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
    urdos_ui_config c;
    urdos_ui_bearer b;
    uint8_t key[16];

    test_work_begins();
    CHECK(urdos_ui_config_get(&card, ADMIN_TAR, &c));
    c.originated = true;
    c.originated_security[0] = spi1;
    c.originated_security[1] = 0x00u;
    c.originated_security[2] = kic;
    c.originated_security[3] = KID;
    c.bearer = true;
    c.bearer_index = 0u;
    if (blocked) {
        memset(c.counter_originated, 0xFF, sizeof(c.counter_originated));
    }
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    memset(key, 0x50, sizeof(key));
    CHECK_EQ_U(urdos_ui_key_put(&card, ADMIN_TAR, false, 1u, key, 16u), URDOS_UI_STORE_OK);
    memset(&b, 0, sizeof(b));
    b.type = URDOS_UI_BEARER_SMS_PP;
    b.sms = true;
    memcpy(b.sms_access, access, sizeof(access));
    b.sms_access[24] = 0x00u;
    b.sms_access[25] = 0xF6u;
    b.sms_access[26] = 0xA7u;
    b.sms_access[27] = first;
    CHECK_EQ_U(urdos_ui_bearer_put(&card, 0u, &b), URDOS_UI_STORE_OK);
    test_work_ends();
}

/* The SEND SHORT MESSAGE that '91 xx' announces fetched: its number, its Address and its SMS TPDU. False for another command. */
static bool fetch_sms(unsigned sw, uint8_t *number, uint8_t *address, size_t *address_len, uint8_t *tpdu, size_t *tpdu_len)
{
    char text[24];
    size_t at;
    size_t end;

    if ((sw & 0xFF00u) != 0x9100u) {
        return false;
    }
    snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
    if (run_hex(text) != 0x9000u || out_len < 4u || out[0] != 0xD0u) {
        return false;
    }
    at = (out[1] == 0x81u) ? 3u : 2u;
    end = at + ((out[1] == 0x81u) ? out[2] : out[1]);
    *address_len = 0u;
    *tpdu_len = 0u;
    while (at + 2u <= end) {
        uint8_t tag = (uint8_t)(out[at] & 0x7Fu);
        size_t n = out[at + 1u];
        size_t v = at + 2u;

        if (out[at + 1u] == 0x81u) {
            n = out[at + 2u];
            v = at + 3u;
        }
        if (tag == 0x01u && n == 3u) {
            if (out[v + 1u] != 0x13u) {
                return false;
            }
            *number = out[v];
        } else if (tag == 0x06u) {
            memcpy(address, &out[v], n);
            *address_len = n;
        } else if (tag == 0x0Bu) {
            memcpy(tpdu, &out[v], n);
            *tpdu_len = n;
        }
        at = v + n;
    }
    return *tpdu_len > 0u;
}

/* The TERMINAL RESPONSE of a SEND SHORT MESSAGE: performed successfully. */
static unsigned sms_sent(uint8_t number)
{
    char text[96];

    snprintf(text, sizeof(text), "80 14 00 00 0C 81 03 %02X 13 00 82 02 82 81 83 01 00", number);
    return run_hex(text);
}

/* The Command Packet of a fetched SMS-SUBMIT's user data (after its UDH) checked whole: header, counter, CC; its data out. */
static bool packet_is(const uint8_t *pkt, size_t n, uint8_t spi1, uint8_t kic, uint8_t last, const uint8_t *data, size_t data_len)
{
    uint8_t copy[600];
    uint8_t input[600];
    uint8_t key[16];
    uint8_t cc[8];
    size_t pad;

    if (n < 24u || n > sizeof(copy) || (size_t)((pkt[0] << 8) | pkt[1]) != n - 2u || pkt[2] != 21u || pkt[3] != spi1 || pkt[4] != 0x00u
        || pkt[5] != kic || pkt[6] != KID || pkt[7] != 0xB2u || pkt[8] != 0x00u || pkt[9] != ADMIN_TAR) {
        return false;
    }
    memcpy(copy, pkt, n);
    if ((spi1 & 0x04u) != 0u) {
        memset(key, 0x50, sizeof(key));
        if ((n - 10u) % 16u != 0u || !urdos_aes_cbc(key, sizeof(key), true, &copy[10], n - 10u, &copy[10])) {
            return false;
        }
    }
    pad = copy[15];
    if (copy[10] != 0u || copy[11] != 0u || copy[12] != 0u || copy[13] != 0u || copy[14] != last || n != 24u + data_len + pad
        || memcmp(&copy[24], data, data_len) != 0) {
        return false;
    }
    /* TS 31.115 v19 clause 4.2: the CC over CPL, CHL, the header to PCNTR and the data with its padding. */
    memcpy(input, copy, 16u);
    memcpy(&input[16], &copy[24], n - 24u);
    key_of(ADMIN_TAR, key);
    return urdos_aes_cmac(key, sizeof(key), input, n - 8u, cc, sizeof(cc)) && memcmp(cc, &copy[16], 8u) == 0;
}

static void test_ui_sends(void)
{
    static const uint8_t adm[] = { 0xC4u, 0x0Bu, 0x60u, 0x06u, 0x64u, 0x04u, 0x0Eu, 0x02u, 0x01u, 0x41u, 0x40u, 0x01u, 0x07u };
    static const uint8_t c1[] = { 0xC1u, 0x09u, 0x61u, 0x04u, 0x45u, 0x02u, 0x00u, 0x00u, 0x40u, 0x01u, 0x07u };
    static const uint8_t da[5] = { 0x05u, 0x91u, 0x21u, 0x43u, 0xF5u };
    static const uint8_t sc[4] = { 0x91u, 0x21u, 0x43u, 0x65u };
    const urdos_ota_receiver *const *singles_before = urdos_ota_receivers;
    const urdos_ota_range_receiver *const *ranges_before = urdos_ota_range_receivers;
    const urdos_toolkit_application *const *apps = urdos_toolkit_applications;
    uint8_t address[16];
    uint8_t tpdu[200];
    uint8_t whole[600];
    uint8_t big[70];
    size_t address_len;
    size_t tpdu_len;
    size_t whole_len;
    uint8_t number = 0u;
    urdos_ui_config c;
    unsigned sw;
    unsigned i;
    char profile[200];

    /* One SM: '91 xx' after the ENVELOPE, then SEND SHORT MESSAGE (TS 31.114 v8.0.0 clause 5.4.2), the counter '00 00 00 00 32'. */
    ui_ready();
    urdos_ota_range_receivers = ui_sending;
    personalise_sending(SPI1, KIC, 0x51u, false);
    sw = send_on(ADMIN_TAR, 0x32u, adm, sizeof(adm));
    CHECK_EQ_U(sw & 0xFF00u, 0x9100u);
    CHECK_EQ_U(card.ota.ui.outbox_len, 0u);
    CHECK_EQ_U(card.ota.ui.state, URDOS_UI_STATE_IDLE);
    CHECK(fetch_sms(sw, &number, address, &address_len, tpdu, &tpdu_len));
    CHECK(address_len == sizeof(sc) && memcmp(address, sc, sizeof(sc)) == 0);
    /* First octet '51': SMS-SUBMIT, VPF relative, UDHI; TP-MR '00'; TP-DA cut to its 5 octets; PID, DCS, VP; UDL; '02 70 00'. */
    CHECK(tpdu_len > 13u && tpdu[0] == 0x51u && tpdu[1] == 0x00u && memcmp(&tpdu[2], da, sizeof(da)) == 0 && tpdu[7] == 0x00u
          && tpdu[8] == 0xF6u && tpdu[9] == 0xA7u && tpdu[10] == tpdu_len - 11u && tpdu[11] == 0x02u && tpdu[12] == 0x70u && tpdu[13] == 0x00u);
    CHECK(packet_is(&tpdu[14], tpdu_len - 14u, SPI1, KIC, 0x32u, c1, sizeof(c1)));
    CHECK_EQ_U(sms_sent(number), 0x9000u);
    CHECK(urdos_ui_config_get(&card, ADMIN_TAR, &c) && c.counter_originated[4] == 0x32u);
    /* The next goes with '00 00 00 00 33'; ciphered (SPI1 '16', KIc index 1 AES CBC), TP-VPF '01' cleared: no TP-VP. */
    personalise_sending(0x16u, 0x12u, 0x49u, false);
    sw = send_on(ADMIN_TAR, 0x33u, adm, sizeof(adm));
    CHECK(fetch_sms(sw, &number, address, &address_len, tpdu, &tpdu_len));
    CHECK(tpdu[0] == 0x41u && tpdu[7] == 0x00u && tpdu[8] == 0xF6u && tpdu[9] == tpdu_len - 10u && tpdu[10] == 0x02u && tpdu[11] == 0x70u);
    CHECK(packet_is(&tpdu[13], tpdu_len - 13u, 0x16u, 0x12u, 0x33u, c1, sizeof(c1)));
    CHECK_EQ_U(sms_sent(number), 0x9000u);
    /* Concatenated (TS 31.115 v19 clause 4.3): twenty Remove Event of no event give a 'C1' of 124 octets, two SMs. */
    personalise_sending(SPI1, KIC, 0x41u, false);
    big[0] = 0xC4u;
    big[1] = 62u;
    big[2] = 0x60u;
    big[3] = 60u;
    for (i = 0u; i < 20u; i++) {
        big[4u + 3u * i] = 0x68u;
        big[5u + 3u * i] = 0x01u;
        big[6u + 3u * i] = 0x77u;
    }
    sw = send_on(ADMIN_TAR, 0x34u, big, 64u);
    CHECK(fetch_sms(sw, &number, address, &address_len, tpdu, &tpdu_len));
    /* The first SM: UDH '07 00 03 34 02 01 70 00' and 132 octets of the packet. */
    CHECK(tpdu_len == 10u + 140u && tpdu[0] == 0x41u && tpdu[9] == 140u && tpdu[10] == 0x07u && tpdu[11] == 0x00u && tpdu[12] == 0x03u
          && tpdu[13] == 0x34u && tpdu[14] == 0x02u && tpdu[15] == 0x01u && tpdu[16] == 0x70u && tpdu[17] == 0x00u);
    memcpy(whole, &tpdu[18], 132u);
    whole_len = 132u;
    /* While the second SM is owed, an SMS-PP download is answered '93 00' and not taken (its counter stays free). */
    CHECK_EQ_U(send_on(ADMIN_TAR, 0x3Fu, adm, sizeof(adm)), 0x9300u);
    sw = sms_sent(number);
    CHECK(fetch_sms(sw, &number, address, &address_len, tpdu, &tpdu_len));
    CHECK(tpdu_len > 16u && tpdu[9] == tpdu_len - 10u && tpdu[10] == 0x05u && tpdu[11] == 0x00u && tpdu[13] == 0x34u && tpdu[14] == 0x02u
          && tpdu[15] == 0x02u);
    memcpy(&whole[whole_len], &tpdu[16], tpdu_len - 16u);
    whole_len += tpdu_len - 16u;
    CHECK_EQ_U(sms_sent(number), 0x9000u);
    CHECK(whole_len == 24u + 124u && whole[24] == 0xC1u && whole[25] == 122u && whole[26] == 0x61u && whole[27] == 120u);
    CHECK(whole[28] == 0x45u && whole[29] == 0x04u && whole[30] == 0x00u && whole[31] == 0x00u && whole[32] == 0x6Fu && whole[33] == 0x05u);
    CHECK(packet_is(whole, whole_len, SPI1, KIC, 0x34u, &whole[24], 124u));

    /* At 'FF FF FF FF FF' nothing is sent any more (clause 5.2): the message goes, the interpreter idle. */
    personalise_sending(SPI1, KIC, 0x41u, true);
    CHECK_EQ_U(send_on(ADMIN_TAR, 0x35u, adm, sizeof(adm)), 0x9000u);
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_ADM_EXECUTED);
    CHECK(card.ota.ui.outbox_len == 0u && card.ota.ui.state == URDOS_UI_STATE_IDLE);
    /* No '05': nothing to send it with. */
    test_work_begins();
    CHECK(urdos_ui_config_get(&card, ADMIN_TAR, &c));
    c.originated = false;
    memset(c.counter_originated, 0, sizeof(c.counter_originated));
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    test_work_ends();
    CHECK_EQ_U(send_on(ADMIN_TAR, 0x36u, adm, sizeof(adm)), 0x9000u);
    CHECK(card.ota.ui.outbox_len == 0u && card.ota.ui.state == URDOS_UI_STATE_IDLE);
    /* A terminal that offers no SEND SHORT MESSAGE: the same. */
    personalise_sending(SPI1, KIC, 0x41u, false);
    test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x00u);
    CHECK_EQ_U(run_hex(profile), 0x9000);
    CHECK_EQ_U(send_on(ADMIN_TAR, 0x37u, adm, sizeof(adm)), 0x9000u);
    CHECK(card.ota.ui.outbox_len == 0u && card.ota.ui.state == URDOS_UI_STATE_IDLE);
    CHECK(!card.ota.submit_owed);
    /* An outgoing security the card does not make (DES, KID '01'): nothing sent. */
    test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x02u);
    CHECK_EQ_U(run_hex(profile), 0x9000);
    test_work_begins();
    CHECK(urdos_ui_config_get(&card, ADMIN_TAR, &c));
    c.originated_security[3] = 0x11u;
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    test_work_ends();
    CHECK_EQ_U(send_on(ADMIN_TAR, 0x38u, adm, sizeof(adm)), 0x9000u);
    CHECK(card.ota.ui.outbox_len == 0u && !card.ota.submit_owed);

    /*
     * A PoR asked for by SMS-SUBMIT (SPI2 '21') and the 'C1' share the Response Packet's room: the PoR ('02 71 00', to the
     * TP-OA, first octet '41') goes first, the 'C1' ('02 70 00', to the configured TP-DA) after its TERMINAL RESPONSE.
     */
    personalise_sending(SPI1, KIC, 0x41u, false);
    CHECK(urdos_ui_config_get(&card, ADMIN_TAR, &c));
    {
        static const uint8_t origin[5] = { 0x05u, 0x81u, 0x12u, 0x50u, 0xF3u };
        uint8_t next = (uint8_t)(c.counter_originated[4] + 1u);
        uint8_t k[16];

        key_of(ADMIN_TAR, k);
        sw = send_ui(SPI1, 0x21u, KIC, KID, ADMIN_TAR, 0x40u, k, adm, sizeof(adm));
        CHECK(fetch_sms(sw, &number, address, &address_len, tpdu, &tpdu_len));
        CHECK(tpdu_len > 13u && tpdu[0] == 0x41u && memcmp(&tpdu[2], origin, sizeof(origin)) == 0 && tpdu[7] == 0x7Fu && tpdu[10] == 0x02u
              && tpdu[11] == 0x71u && tpdu[12] == 0x00u);
        CHECK_EQ_U(card.ota.ui.outbox_len, sizeof(c1));
        sw = sms_sent(number);
        CHECK(fetch_sms(sw, &number, address, &address_len, tpdu, &tpdu_len));
        CHECK(tpdu_len > 13u && tpdu[0] == 0x41u && memcmp(&tpdu[2], da, sizeof(da)) == 0 && tpdu[10] == 0x02u && tpdu[11] == 0x70u
              && tpdu[12] == 0x00u);
        CHECK(packet_is(&tpdu[13], tpdu_len - 13u, SPI1, KIC, next, c1, sizeof(c1)));
        CHECK_EQ_U(sms_sent(number), 0x9000u);
        CHECK(card.ota.ui.outbox_len == 0u && !card.ota.submit_owed);
    }

    urdos_ota_receivers = singles_before;
    urdos_ota_range_receivers = ranges_before;
    urdos_toolkit_applications = apps;
}

/* The store's bounds, each on a fresh card so that the tests' small platform holds them. */
static void test_adm_bounds(void)
{
    const urdos_ota_receiver *const *singles_before = urdos_ota_receivers;
    const urdos_ota_range_receiver *const *ranges_before = urdos_ota_range_receivers;
    const urdos_toolkit_application *const *apps = urdos_toolkit_applications;
    char hex[120];
    uint8_t key[32];
    uint8_t key_len;
    unsigned i;

    /* Eight configurations at most: four personalised, four made; the ninth is "Not enough memory". */
    ui_ready();
    for (i = 1u; i <= 4u; i++) {
        snprintf(hex, sizeof(hex), "6B05" "B200%02X" "4400", i);
        CHECK(adm_run(hex) > 0u && response_is("45020000"));
    }
    CHECK(adm_run("6B05" "B20005" "4400") > 0u);
    CHECK(adm_out[2] == 0x45u && adm_out[3] == 0x04u && adm_out[4] == 0x6Fu && adm_out[5] == 0x20u);
    /* A configuration there already is modified, not counted again. */
    CHECK(adm_run("6B08" "B20004" "4403" "0A0101") > 0u && response_is("45020000"));

    /* Sixteen keys at most: three personalised, thirteen made; the next is "Not enough memory"; one replaced in place is not. */
    ui_ready();
    for (i = 0u; i < 13u; i++) {
        snprintf(hex, sizeof(hex), "6B19" "B20000" "4414" "0412" "%02X" "10" KEY16, i + 2u);
        CHECK(adm_run(hex) > 0u && response_is("45020000"));
    }
    snprintf(hex, sizeof(hex), "6B19" "B20000" "4414" "0312" "00" "10" KEY16);
    CHECK(adm_run(hex) > 0u);
    CHECK(adm_out[2] == 0x45u && adm_out[3] == 0x04u && adm_out[4] == 0x6Fu && adm_out[5] == 0x20u);
    CHECK(!urdos_ui_key_get(&card, PULL_TAR, false, 0u, key, &key_len));
    snprintf(hex, sizeof(hex), "6B19" "B20000" "4414" "0412" "02" "10" KEY16);
    CHECK(adm_run(hex) > 0u && response_is("45020000"));
    CHECK(urdos_ui_key_get(&card, PULL_TAR, true, 14u, key, &key_len) && key_len == 16u);

    urdos_ota_receivers = singles_before;
    urdos_ota_range_receivers = ranges_before;
    urdos_toolkit_applications = apps;
}

void test_usat_admin(void);

void test_usat_admin(void)
{
    test_table_5_2();
    test_tables_5_5_5_6();
    test_records();
    test_config_codec();
    test_receiver();
    test_adm_commands();
    test_adm_bounds();
    test_ui_sends();
}
