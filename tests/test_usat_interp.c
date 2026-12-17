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
 * UrdOS tests: the USAT Interpreter (core/src/usat_*.c, TS 31.113 and TS 31.114 v8.0.0). The tables of
 * core/include/urdos/usat_interp.h are transcribed here a second time from the library's pages and compared value by
 * value; the TLV codec of TS 31.113 clause 5 is held to hand-written octets, the boundaries among them.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/ota.h"
#include "urdos/toolkit.h"
#include "urdos/usat_interp.h"

/* TS 31.113 v8.0.0 clause 13 (page 77): the named tags; "'xx' / 'yy'" where the table gives the second form. */
static const struct {
    unsigned char tag;
    bool second_form;
    bool byte_code;
} named_tags[] = {
    { 0x01, true, false },  { 0x02, false, false }, { 0x03, false, false }, { 0x04, false, false }, { 0x05, false, false },
    { 0x06, false, false }, { 0x07, false, false }, { 0x08, true, false },  { 0x09, true, false },  { 0x0A, true, false },
    { 0x0B, false, false }, { 0x0C, false, false }, { 0x0D, false, false }, { 0x0E, true, false },  { 0x0F, true, false },
    { 0x10, false, false }, { 0x11, false, false }, { 0x12, false, false }, { 0x13, true, false },  { 0x14, false, false },
    { 0x15, true, false },  { 0x16, false, false }, { 0x40, false, true },  { 0x41, false, true },  { 0x42, false, true },
    { 0x43, true, true },   { 0x44, false, true },  { 0x45, true, true },   { 0x46, true, true },   { 0x47, true, true },
    { 0x48, false, true },  { 0x49, false, true },  { 0x4A, true, true },   { 0x4B, true, true },
};

static void test_tag_table(void)
{
    unsigned t;
    unsigned named = 0u;

    CHECK_EQ_U(sizeof(named_tags) / sizeof(named_tags[0]), 34u);
    for (t = 0u; t < 0x100u; t++) {
        unsigned v = t & 0x7Fu;
        size_t i;
        int found = -1;
        urdos_ui_tag_kind want;

        for (i = 0u; i < sizeof(named_tags) / sizeof(named_tags[0]); i++) {
            if (named_tags[i].tag == v) {
                found = (int)i;
            }
        }
        if (found >= 0) {
            want = named_tags[found].byte_code ? URDOS_UI_BYTE_CODE : URDOS_UI_DATA;
            named += (t < 0x80u) ? 1u : 0u;
        } else if (v >= 0x17u && v <= 0x3Fu) {
            want = URDOS_UI_RFU_DATA;
        } else if (v >= 0x4Cu && v <= 0x7Fu) {
            want = URDOS_UI_RFU_COMMAND;
        } else {
            want = URDOS_UI_RFU;
        }
        CHECK_EQ_U(urdos_ui_tag_kind_of((uint8_t)t), want);
        CHECK_EQ_U(urdos_ui_tag_takes_attributes((uint8_t)t), found >= 0 && named_tags[found].second_form);
    }
    CHECK_EQ_U(named, 34u);
    CHECK_EQ_U(URDOS_UI_TAG_PAGE, 0x01u);
    CHECK_EQ_U(URDOS_UI_TAG_SUBMIT, 0x16u);
    CHECK_EQ_U(URDOS_UI_TAG_SET_VARIABLE, 0x40u);
    CHECK_EQ_U(URDOS_UI_TAG_GET_INPUT, 0x4Bu);
}

/* TS 31.113 v8.0.0 clause 12.3 (page 76), the error codes in the table's order. */
static const unsigned error_codes[] = { 0x0000, 0x6F01, 0x6F02, 0x6F03, 0x6F04, 0x6F05, 0x6F06, 0x6F07,
                                        0x6F08, 0x6F09, 0x6F0A, 0x6F0B, 0x6F0C, 0x6FFF };

static void test_error_table(void)
{
    unsigned code;
    unsigned known = 0u;

    for (code = 0u; code < 0x10000u; code++) {
        size_t i;
        bool want = false;

        for (i = 0u; i < sizeof(error_codes) / sizeof(error_codes[0]); i++) {
            want = want || error_codes[i] == code;
        }
        if (urdos_ui_error_known((uint16_t)code) != want) {
            CHECK_EQ_U(code, 0xFFFFFFFFu);
        }
        known += want ? 1u : 0u;
    }
    CHECK_EQ_U(known, 14u);
    CHECK_EQ_U(URDOS_UI_ERR_SYNTAX_ERROR, 0x6F01u);
    CHECK_EQ_U(URDOS_UI_ERR_USAT_COMMAND_NOT_ALLOWED, 0x6F0Au);
    CHECK_EQ_U(URDOS_UI_ERR_TYPE_MISMATCH, 0x6F0Cu);
    CHECK_EQ_U(URDOS_UI_ERR_GENERAL_UNSPECIFIC, 0x6FFFu);
}

/* TS 31.113 v8.0.0 clauses 6.1 to 6.1.1.3 (pages 26 to 28): areas by b8 b7, partitions of the environment area. */
static void test_variable_tables(void)
{
    unsigned id;

    for (id = 0u; id < 0x100u; id++) {
        unsigned v = id & 0x3Fu;
        urdos_ui_partition want = (v <= 0x13u) ? URDOS_UI_PARTITION_SYSTEM
                                  : (v <= 0x28u) ? URDOS_UI_PARTITION_ISSUER
                                  : (v == 0x29u || v == 0x2Au) ? URDOS_UI_PARTITION_END_USER
                                                               : URDOS_UI_PARTITION_RFU;

        CHECK_EQ_U(URDOS_UI_AREA_OF(id), id >> 6);
        CHECK_EQ_U(urdos_ui_partition_of((uint8_t)id), want);
    }
    CHECK_EQ_U(URDOS_UI_AREA_OF(0x00u), URDOS_UI_AREA_ENVIRONMENT);
    CHECK_EQ_U(URDOS_UI_AREA_OF(0x40u), URDOS_UI_AREA_PERMANENT);
    CHECK_EQ_U(URDOS_UI_AREA_OF(0x80u), URDOS_UI_AREA_TEMPORARY);
    CHECK_EQ_U(URDOS_UI_AREA_OF(0xC0u), URDOS_UI_AREA_PAGE_STRING);
    /* The system information variables '00' to '0B' in the order of the table. */
    CHECK_EQ_U(URDOS_UI_VAR_ICCID, 0x00u);
    CHECK_EQ_U(URDOS_UI_VAR_VERSION, 0x01u);
    CHECK_EQ_U(URDOS_UI_VAR_USAT_COMMAND_FILTER, 0x02u);
    CHECK_EQ_U(URDOS_UI_VAR_NATIVE_COMMANDS, 0x03u);
    CHECK_EQ_U(URDOS_UI_VAR_TERMINAL_PROFILE, 0x04u);
    CHECK_EQ_U(URDOS_UI_VAR_ERROR_CODE, 0x05u);
    CHECK_EQ_U(URDOS_UI_VAR_MAXIMUM_PAGE_SIZE, 0x06u);
    CHECK_EQ_U(URDOS_UI_VAR_ISSUER_IDENTIFICATION, 0x07u);
    CHECK_EQ_U(URDOS_UI_VAR_ISSUER_IDENTIFICATION_HASH, 0x08u);
    CHECK_EQ_U(URDOS_UI_VAR_RECEPTION_BUFFER_SIZE, 0x09u);
    CHECK_EQ_U(URDOS_UI_VAR_BYTE_CODE_FILTER, 0x0Au);
    CHECK_EQ_U(URDOS_UI_VAR_TRANSMISSION_BUFFER_SIZE, 0x0Bu);
    CHECK_EQ_U(URDOS_UI_VAR_USER_NAME, 0x29u);
    CHECK_EQ_U(URDOS_UI_VAR_USER_EMAIL, 0x2Au);
}

/*
 * Table 4.1 (page 20), read again by column position: per general result the system actions, a bit each ('00' next byte
 * code, '01' quit, '02' go back, '03' retry); and the exceptions, every one under 'FF FF' quit.
 */
static void test_default_trhc(void)
{
    unsigned gr;

    for (gr = 0u; gr < 0x100u; gr++) {
        unsigned want = 0u;

        if (gr <= 0x0Fu) {
            want = 1u << 0;
        } else if (gr == 0x10u || gr == 0x12u || gr == 0x14u || (gr >= 0x30u && gr <= 0x3Fu)) {
            want = 1u << 1;
        } else if (gr == 0x11u) {
            want = 1u << 2;
        } else if (gr == 0x13u) {
            want = 1u << 3;
        } else if (gr >= 0x20u && gr <= 0x2Fu) {
            want = (1u << 1) | (1u << 3);
        }
        CHECK_EQ_U(urdos_ui_default_actions((uint8_t)gr, false), want);
        CHECK_EQ_U(urdos_ui_default_actions((uint8_t)gr, true), (gr <= 0xFEu) ? (1u << 1) : 0u);
    }
    CHECK_EQ_U(URDOS_UI_EXCEPTION_NO_MATCHING_GRR, 0x00u);
    CHECK_EQ_U(URDOS_UI_EXCEPTION_NO_MORE_BYTE_CODE, 0x01u);
    CHECK_EQ_U(URDOS_UI_EXCEPTION_TRANSPORT_ERROR, 0x02u);
    CHECK_EQ_U(URDOS_UI_EXCEPTION_HISTORY_EMPTY, 0x03u);
    CHECK_EQ_U(URDOS_UI_EXCEPTION_PLUG_IN_ERROR, 0x04u);
    CHECK_EQ_U(URDOS_UI_EXCEPTION_RFU, 0x05u);
    CHECK_EQ_U(URDOS_UI_MODIFY_REPLACE, 0u);
    CHECK_EQ_U(URDOS_UI_MODIFY_ADD, 1u);
    CHECK_EQ_U(URDOS_UI_MODIFY_RESTORE, 2u);
    CHECK_EQ_U(URDOS_UI_MODIFY_REMOVE, 3u);
    CHECK_EQ_U(URDOS_UI_SERVICE_ACTION_FIRST, 0x20u);
}

/* TS 31.113 v8.0.0 clauses 5 to 5.3: tag, BER length of 1 to 3 octets, attribute bytes with their follow bits. */
static void test_tlv_codec(void)
{
    static const uint8_t two[] = { 0x02, 0x02, 0xAA, 0xBB, 0x0B, 0x00 };
    static const uint8_t attr[] = { 0x88, 0x05, 0x81, 0x7F, 0x03, 0x10, 0x11 };
    static const uint8_t long1[] = { 0x07, 0x81, 0x80 };
    static const uint8_t bad_len[] = { 0x07, 0x83, 0x00, 0x00, 0x01 };
    static const uint8_t bad_80[] = { 0x07, 0x80 };
    static const uint8_t cut_81[] = { 0x07, 0x81 };
    static const uint8_t cut_82[] = { 0x07, 0x82, 0x00 };
    static const uint8_t over[] = { 0x07, 0x05, 0x01, 0x02 };
    static const uint8_t follow_past[] = { 0x81, 0x02, 0x80, 0x80 };
    static const uint8_t empty_attr[] = { 0x81, 0x00 };
    static const uint8_t many_attr[] = { 0x81, 0x06, 0x81, 0x82, 0x83, 0x84, 0x05, 0xEE };
    uint8_t buf[400];
    uint8_t src[0x100];
    uint8_t lenbuf[3];
    uint16_t at = 0u;
    uint16_t len = 0u;
    urdos_ui_tlv t;

    /* Decode boundaries: no octets, one octet, a header with no length octet, a length that claims too much. */
    CHECK_EQ_U(urdos_ui_tlv_next(NULL, 0u, &at, &t), URDOS_UI_TLV_END);
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(two, 0u, &at, &t), URDOS_UI_TLV_END);
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(two, 1u, &at, &t), URDOS_UI_TLV_MALFORMED);
    CHECK_EQ_U(at, 0u);
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(over, sizeof(over), &at, &t), URDOS_UI_TLV_MALFORMED);
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(long1, sizeof(long1), &at, &t), URDOS_UI_TLV_MALFORMED);
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(bad_len, sizeof(bad_len), &at, &t), URDOS_UI_TLV_MALFORMED);
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(bad_80, sizeof(bad_80), &at, &t), URDOS_UI_TLV_MALFORMED);
    /* A length field cut short: '81' with no octet after it, '82' with one. */
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(cut_81, sizeof(cut_81), &at, &t), URDOS_UI_TLV_MALFORMED);
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(cut_82, sizeof(cut_82), &at, &t), URDOS_UI_TLV_MALFORMED);
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(follow_past, sizeof(follow_past), &at, &t), URDOS_UI_TLV_MALFORMED);
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(empty_attr, sizeof(empty_attr), &at, &t), URDOS_UI_TLV_MALFORMED);

    /* Two TLVs in a row, the second of length '00' (allowed, clause 5). */
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(two, sizeof(two), &at, &t), URDOS_UI_TLV_OK);
    CHECK_EQ_U(t.tag, 0x02u);
    CHECK(!t.has_attributes);
    CHECK_EQ_U(t.len, 2u);
    CHECK_EQ_U(t.data_len, 2u);
    CHECK_EQ_U(t.data[1], 0xBBu);
    CHECK_EQ_U(t.octets, 4u);
    CHECK_EQ_U(at, 4u);
    CHECK_EQ_U(urdos_ui_tlv_next(two, sizeof(two), &at, &t), URDOS_UI_TLV_OK);
    CHECK_EQ_U(t.tag, 0x0Bu);
    CHECK_EQ_U(t.len, 0u);
    CHECK_EQ_U(urdos_ui_tlv_next(two, sizeof(two), &at, &t), URDOS_UI_TLV_END);

    /* Attribute bytes: '81' follows, '7F' ends; attribute #1 from b1, the second byte's bits above the first's seven. */
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(attr, sizeof(attr), &at, &t), URDOS_UI_TLV_OK);
    CHECK_EQ_U(t.tag, 0x08u);
    CHECK(t.has_attributes);
    CHECK_EQ_U(t.attribute_bytes, 2u);
    CHECK_EQ_U(t.attributes, 0x01u | (0x7Fu << 7));
    CHECK_EQ_U(t.data_len, 3u);
    CHECK_EQ_U(t.data[0], 0x03u);
    /* Five attribute bytes: the first four read, the fifth skipped by its follow bit (clause 5.2: unknown ones ignored). */
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(many_attr, sizeof(many_attr), &at, &t), URDOS_UI_TLV_OK);
    CHECK_EQ_U(t.attribute_bytes, 5u);
    CHECK_EQ_U(t.attributes, 0x01u | (0x02u << 7) | (0x03u << 14) | (0x04u << 21));
    CHECK_EQ_U(t.data_len, 1u);
    CHECK_EQ_U(t.data[0], 0xEEu);

    /* Find skips other tags. */
    at = 0u;
    CHECK(urdos_ui_tlv_find(two, sizeof(two), &at, 0x8Bu, &t));
    CHECK_EQ_U(t.tag, 0x0Bu);
    at = 0u;
    CHECK(!urdos_ui_tlv_find(two, sizeof(two), &at, 0x03u, &t));

    /* Lengths of 1, 2 and 3 octets, and a round trip through put. */
    CHECK_EQ_U(urdos_ui_length_put(0x7Fu, lenbuf), 1u);
    CHECK_EQ_U(urdos_ui_length_put(0x80u, lenbuf), 2u);
    CHECK_EQ_U(lenbuf[0], 0x81u);
    CHECK_EQ_U(urdos_ui_length_put(0x100u, lenbuf), 3u);
    CHECK_EQ_U(lenbuf[0], 0x82u);
    CHECK_EQ_U(lenbuf[1], 0x01u);
    memset(src, 0x5A, sizeof(src));
    CHECK(urdos_ui_tlv_put(buf, sizeof(buf), &len, 0x0Eu, (const uint8_t *)"\x02", 1u, src, 0x100u));
    CHECK_EQ_U(len, 1u + 3u + 0x101u);
    CHECK_EQ_U(buf[0], 0x8Eu);
    at = 0u;
    CHECK_EQ_U(urdos_ui_tlv_next(buf, len, &at, &t), URDOS_UI_TLV_OK);
    CHECK_EQ_U(t.tag, 0x0Eu);
    CHECK_EQ_U(t.attributes, 0x02u);
    CHECK_EQ_U(t.data_len, 0x100u);
    /* One that does not fit leaves the length as it was. */
    CHECK(!urdos_ui_tlv_put(buf, (uint16_t)(len + 3u), &len, 0x02u, NULL, 0u, src, 2u));
    CHECK_EQ_U(len, 1u + 3u + 0x101u);
    CHECK(urdos_ui_tlv_put(buf, (uint16_t)(len + 4u), &len, 0x02u, NULL, 0u, src, 2u));
}

/*
 * ---- core/src/ota.c's receiver of a TAR range (TS 31.114 v8.0.0 clauses 5.2, 5.3.1): a stand-in for the interpreter's
 * receiver, which takes the Operational Pull range 'B2 00 00' to 'B2 00 0F', names its keys by index and keeps one
 * counter, and admits a packet only by its own list. The CC is made here with the card's AES-CMAC (held to its test sets
 * in tests/test_aes_modes.c); what is tested is the routing, not the algorithm. ----
 */

static uint8_t range_counter[URDOS_OTA_COUNTER];
static unsigned range_processed;
static unsigned range_admit_calls;
static unsigned range_counter_version;
static bool range_admit_all;
static uint8_t range_seen_tar[3];
static bool range_wrong_cc;

static bool range_claims(const urdos_ota_range_receiver *self, urdos_card *c, const uint8_t tar[3])
{
    (void)self;
    (void)c;
    /* Table 5.1's Operational Pull range. */
    return tar[0] == 0xB2u && tar[1] == 0x00u && tar[2] <= 0x0Fu;
}

/* KIc key of index i: 16 octets of 0x10 * i; KID key of index i: 16 octets of 0x20 + i; an 8-octet CC (TS 31.114 clause 5.2). */
static bool range_keys(const urdos_ota_receiver *self, urdos_card *c, uint8_t index, urdos_ota_keys *set)
{
    (void)self;
    (void)c;
    if (index > 0x0Fu || index == 0x0Eu) {
        return false;
    }
    memset(set, 0, sizeof(*set));
    set->kic_len = 16u;
    set->kid_len = 16u;
    set->cc_len = 8u;
    memset(set->kic, 0x10 * index, 16u);
    memset(set->kid, 0x20 + index, 16u);
    return true;
}

static bool range_counter_get(const urdos_ota_receiver *self, urdos_card *c, uint8_t version, uint8_t value[URDOS_OTA_COUNTER])
{
    (void)self;
    (void)c;
    range_counter_version = version;
    memcpy(value, range_counter, URDOS_OTA_COUNTER);
    return true;
}

static bool range_counter_set(const urdos_ota_receiver *self, urdos_card *c, uint8_t version, const uint8_t value[URDOS_OTA_COUNTER])
{
    (void)self;
    (void)c;
    range_counter_version = version;
    memcpy(range_counter, value, URDOS_OTA_COUNTER);
    return true;
}

static void range_process(const urdos_ota_receiver *self, urdos_card *c, const uint8_t *message, uint16_t len, uint8_t *answer,
                          uint16_t cap, uint16_t *answer_len)
{
    (void)self;
    (void)message;
    (void)len;
    (void)answer;
    (void)cap;
    range_processed++;
    memcpy(range_seen_tar, c->ota.packet_tar, 3u);
    *answer_len = 0u;
}

/* The list of clause 5.3.1.1.7 the stand-in holds: SPI1 '12' with KIc nibble '2' and KID nibble '2'. */
static bool range_admit(const urdos_ota_range_receiver *self, urdos_card *c, uint8_t spi1, uint8_t kic, uint8_t kid)
{
    (void)self;
    (void)c;
    range_admit_calls++;
    return range_admit_all || (spi1 == 0x12u && (kic & 0x0Fu) == 0x02u && (kid & 0x0Fu) == 0x02u);
}

static const urdos_ota_range_receiver range_receiver = {
    { { 0xB2u, 0x00u, 0x00u }, 0u, { 0u, 0u }, range_keys, range_counter_get, range_counter_set, range_process },
    range_claims, true, range_admit, NULL, NULL
};
/* A receiver of one TAR the old way, beside it: key versions, Annex A.2 still applies. */
static const urdos_ota_receiver single_receiver = { { 0xB2u, 0x00u, 0x05u }, 0u, { 0u, 0u }, range_keys, range_counter_get,
                                                    range_counter_set, range_process };
static const urdos_ota_range_receiver *const range_receivers[] = { &range_receiver, NULL };
static const urdos_ota_range_receiver *const no_range_receivers[] = { NULL };
static const urdos_ota_receiver *const single_receivers[] = { &single_receiver, NULL };
static const urdos_ota_receiver *const no_single_receivers[] = { NULL };
static const urdos_toolkit_application *const range_no_apps[] = { NULL };

/*
 * An ENVELOPE (SMS-PP DOWNLOAD) with one Command Packet in an SMS-DELIVER (TS 31.115 v19 clause 4.2): no PoR asked
 * (SPI2 '00'), no ciphering; a CC of 8 octets with the KID key of the KID's index when SPI1 asks for one.
 */
static unsigned send_packet(uint8_t spi1, uint8_t kic, uint8_t kid, const uint8_t tar[3], uint32_t counter, const uint8_t *data, uint8_t n)
{
    uint8_t pkt[64];
    uint8_t input[64];
    uint8_t apdu[128];
    uint8_t key[16];
    uint8_t cc_len = ((spi1 & 0x03u) == 0x02u) ? 8u : 0u;
    uint8_t chl = (uint8_t)(13u + cc_len);
    uint16_t cpl = (uint16_t)(1u + chl + n);
    uint16_t at = 0u;
    uint16_t tpdu_at;
    uint16_t i;

    pkt[at++] = (uint8_t)(cpl >> 8);
    pkt[at++] = (uint8_t)cpl;
    pkt[at++] = chl;
    pkt[at++] = spi1;
    pkt[at++] = 0x00u;
    pkt[at++] = kic;
    pkt[at++] = kid;
    memcpy(&pkt[at], tar, 3u);
    at = (uint16_t)(at + 3u);
    pkt[at++] = 0x00u;
    pkt[at++] = (uint8_t)(counter >> 24);
    pkt[at++] = (uint8_t)(counter >> 16);
    pkt[at++] = (uint8_t)(counter >> 8);
    pkt[at++] = (uint8_t)counter;
    pkt[at++] = 0x00u; /* PCNTR */
    if (cc_len > 0u) {
        /* CPL, CHL, the header to the PCNTR, the data: what the checksum covers over SMS (TS 31.115 v19 clause 4.2). */
        memcpy(input, pkt, at);
        memcpy(&input[at], data, n);
        memset(key, 0x20 + (kid >> 4) + (range_wrong_cc ? 1 : 0), sizeof(key));
        CHECK(urdos_aes_cmac(key, sizeof(key), input, (size_t)at + n, &pkt[at], cc_len));
        at = (uint16_t)(at + cc_len);
    }
    memcpy(&pkt[at], data, n);
    at = (uint16_t)(at + n);
    if ((spi1 & 0x04u) != 0u) {
        /* Ciphered from CNTR on with the KIc key of the KIc's index; the callers make that a whole number of blocks. */
        memset(key, 0x10 * (kic >> 4), sizeof(key));
        CHECK((at - 10u) % 16u == 0u);
        CHECK(urdos_aes_cbc(key, sizeof(key), false, &pkt[10], (size_t)at - 10u, &pkt[10]));
    }

    i = 0u;
    memcpy(apdu, "\x80\xC2\x00\x00", 4u);
    i = 5u;
    apdu[i++] = 0xD1u;
    apdu[i++] = 0u; /* the BER-TLV length, below */
    apdu[i++] = 0x02u;
    apdu[i++] = 0x02u;
    apdu[i++] = 0x83u;
    apdu[i++] = 0x81u;
    apdu[i++] = 0x8Bu;
    apdu[i++] = 0u; /* the TPDU's length, below */
    tpdu_at = i;
    apdu[i++] = 0x40u;
    apdu[i++] = 0x05u;
    apdu[i++] = 0x81u;
    apdu[i++] = 0x12u;
    apdu[i++] = 0x50u;
    apdu[i++] = 0xF3u;
    apdu[i++] = 0x7Fu;
    apdu[i++] = 0xF6u;
    memset(&apdu[i], 0x22, 7u);
    i = (uint16_t)(i + 7u);
    apdu[i++] = (uint8_t)(3u + at);
    apdu[i++] = 0x02u;
    apdu[i++] = 0x70u;
    apdu[i++] = 0x00u;
    memcpy(&apdu[i], pkt, at);
    i = (uint16_t)(i + at);
    apdu[tpdu_at - 1u] = (uint8_t)(i - tpdu_at);
    apdu[6] = (uint8_t)(i - 7u);
    apdu[4] = (uint8_t)(i - 5u);
    return run(apdu, i);
}

static void range_ready(const urdos_ota_receiver *const *singles, const urdos_ota_range_receiver *const *ranges)
{
    char profile[200];

    fresh_on(TEST_ON_BUFFER, 0u);
    urdos_toolkit_applications = range_no_apps;
    urdos_ota_receivers = singles;
    urdos_ota_range_receivers = ranges;
    memset(range_counter, 0, sizeof(range_counter));
    range_processed = 0u;
    range_admit_calls = 0u;
    range_counter_version = 0xFFu;
    range_admit_all = false;
    test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x02u);
    CHECK_EQ_U(run_hex(profile), 0x9000);
}

static void test_ota_range_receiver(void)
{
    static const uint8_t pull0[3] = { 0xB2u, 0x00u, 0x00u };
    static const uint8_t pull7[3] = { 0xB2u, 0x00u, 0x07u };
    static const uint8_t push0[3] = { 0xB2u, 0x00u, 0x30u };
    static const uint8_t pull5[3] = { 0xB2u, 0x00u, 0x05u };
    static const uint8_t msg[2] = { 0xAAu, 0x55u };
    const urdos_ota_receiver *const *before = urdos_ota_receivers;
    const urdos_ota_range_receiver *const *ranges_before = urdos_ota_range_receivers;
    const urdos_toolkit_application *const *apps = urdos_toolkit_applications;

    /* KIc index 0 and KID index 5, which key versions refuse (Annex A.2, Table A.1): taken, the counter of version 0. */
    range_ready(no_single_receivers, range_receivers);
    CHECK_EQ_U(send_packet(0x12u, 0x02u, 0x52u, pull7, 1u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_processed, 1u);
    CHECK_EQ_U(range_admit_calls, 1u);
    CHECK_EQ_U(range_counter_version, 0u);
    CHECK_EQ_U(range_counter[4], 1u);
    CHECK(memcmp(range_seen_tar, pull7, 3u) == 0);
    /* KIc index 3 with KID index 5, both not 0 and different; and KID index 0. */
    CHECK_EQ_U(send_packet(0x12u, 0x32u, 0x52u, pull7, 2u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_processed, 2u);
    CHECK_EQ_U(send_packet(0x12u, 0x02u, 0x02u, pull7, 3u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_processed, 3u);
    CHECK_EQ_U(range_counter[4], 3u);
    range_processed = 1u;
    range_counter[4] = 1u;
    range_admit_calls = 1u;
    /* Every TAR of the range is the one receiver's; one outside it reaches none. */
    CHECK_EQ_U(send_packet(0x12u, 0x02u, 0x12u, pull0, 2u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_processed, 2u);
    CHECK_EQ_U(range_counter[4], 2u);
    CHECK_EQ_U(send_packet(0x12u, 0x02u, 0x12u, push0, 3u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_processed, 2u);
    CHECK_EQ_U(range_admit_calls, 2u);
    /* One counter for the configuration: a lower value on another key index is "CNTR low", nothing done. */
    CHECK_EQ_U(send_packet(0x12u, 0x02u, 0x32u, pull0, 2u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_processed, 2u);
    CHECK_EQ_U(range_counter[4], 2u);
    /* Outside the receiver's list (SPI1 '16' asks for ciphering): discarded before any key, the counter untouched. */
    CHECK_EQ_U(send_packet(0x16u, 0x02u, 0x12u, pull0, 9u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_admit_calls, 4u);
    CHECK_EQ_U(range_processed, 2u);
    CHECK_EQ_U(range_counter[4], 2u);
    /*
     * Ciphered, KIc index 3 and KID index 5: CNTR, PCNTR, the CC and two octets of data are one AES block, so PCNTR is
     * '00'. The stand-in's list names SPI1 '12' only, so it admits all for this one packet.
     */
    range_admit_all = true;
    CHECK_EQ_U(send_packet(0x16u, 0x32u, 0x52u, pull0, 3u, msg, sizeof(msg)), 0x9000u);
    range_admit_all = false;
    CHECK_EQ_U(range_processed, 3u);
    CHECK_EQ_U(range_counter[4], 3u);
    range_processed = 2u;
    range_counter[4] = 2u;
    range_admit_calls = 4u;
    /* A KID nibble AES names but the list does not ('0', the algorithm both know): discarded by the list. */
    CHECK_EQ_U(send_packet(0x12u, 0x02u, 0x10u, pull0, 9u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_admit_calls, 5u);
    CHECK_EQ_U(range_processed, 2u);
    CHECK_EQ_U(range_counter[4], 2u);
    /* A key index the receiver has none of: no keys, nothing done, the counter unchanged. */
    range_admit_all = true;
    CHECK_EQ_U(send_packet(0x12u, 0x02u, 0xE2u, pull0, 9u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_processed, 2u);
    CHECK_EQ_U(range_counter[4], 2u);
    /* A CC made with another key: discarded, the counter unchanged; then the right one is taken. */
    range_wrong_cc = true;
    CHECK_EQ_U(send_packet(0x12u, 0x02u, 0x42u, pull0, 9u, msg, sizeof(msg)), 0x9000u);
    range_wrong_cc = false;
    CHECK_EQ_U(range_processed, 2u);
    CHECK_EQ_U(range_counter[4], 2u);
    CHECK_EQ_U(send_packet(0x12u, 0x02u, 0x42u, pull0, 9u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_processed, 3u);
    CHECK_EQ_U(range_counter[4], 9u);

    /*
     * The receiver of one TAR keeps TS 102 225's rules: KIc version 3 with KID version 5 is refused (Annex A.2), and a
     * KID of version 0 is refused (Table A.1); the range receiver above took both.
     */
    range_ready(single_receivers, no_range_receivers);
    CHECK_EQ_U(send_packet(0x12u, 0x32u, 0x52u, pull5, 1u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_processed, 0u);
    CHECK_EQ_U(send_packet(0x12u, 0x02u, 0x02u, pull5, 1u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_processed, 0u);
    CHECK_EQ_U(send_packet(0x12u, 0x52u, 0x52u, pull5, 1u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_processed, 1u);
    CHECK_EQ_U(range_counter_version, 5u);
    /* Its exact TAR only, as before. */
    CHECK_EQ_U(send_packet(0x12u, 0x52u, 0x52u, pull7, 2u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_processed, 1u);

    /* A receiver of one TAR inside the range wins over the range receiver: the build's exact TARs are looked at first. */
    range_ready(single_receivers, range_receivers);
    CHECK_EQ_U(send_packet(0x12u, 0x52u, 0x52u, pull5, 3u, msg, sizeof(msg)), 0x9000u);
    CHECK_EQ_U(range_processed, 1u);
    CHECK_EQ_U(range_admit_calls, 0u);
    CHECK_EQ_U(range_counter_version, 5u);

    urdos_ota_receivers = before;
    urdos_ota_range_receivers = ranges_before;
    urdos_toolkit_applications = apps;
}

/* TS 31.114 v8.0.0 Table 5.1 (page 12) and the RFU sentence of clause 5.3.1 (page 13), every 'B2 00 xx'. */
static void test_31114_tars(void)
{
    uint8_t tar[3] = { 0xB2u, 0x00u, 0x00u };
    unsigned v;

    for (v = 0u; v < 0x100u; v++) {
        urdos_ui_mode want = (v <= 0x0Fu) ? URDOS_UI_MODE_PULL
                             : (v >= 0x30u && v <= 0x3Fu) ? URDOS_UI_MODE_PUSH
                             : (v >= 0x70u && v <= 0x7Fu) ? URDOS_UI_MODE_ADMINISTRATION
                                                          : URDOS_UI_MODE_RFU;

        tar[2] = (uint8_t)v;
        CHECK_EQ_U(urdos_ui_mode_of(tar), want);
    }
    tar[1] = 0x01u;
    CHECK_EQ_U(urdos_ui_mode_of(tar), URDOS_UI_MODE_NONE);
    tar[0] = 0xB0u;
    tar[1] = 0x00u;
    tar[2] = 0x00u;
    CHECK_EQ_U(urdos_ui_mode_of(tar), URDOS_UI_MODE_NONE);
}

/* TS 31.114 v8.0.0 clauses 7.1 and 7.2 (pages 42, 43), clause 6.3 (page 42), clause 6.1.2.10.3 with Table 5.2 (pages 13, 33-38). */
static void test_31114_tables(void)
{
    static const unsigned structures[] = { 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46 };
    static const unsigned commands[] = { 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E };
    static const unsigned adm_codes[] = { 0x0000, 0x6F03, 0x6F04, 0x6F05, 0x6F0A, 0x6F0B, 0x6F20, 0x6F21, 0x6F22, 0x6F23, 0x6F24 };
    /* Table 5.2's columns per parameter '01' to '0A': P(ull), U (push), A(dministration). */
    static const char *const sets[] = { "PUA", "PA", "PUA", "PUA", "PA", "PUA", "PU", "PU", "U", "PA" };
    unsigned t;
    unsigned code;
    unsigned known = 0u;

    for (t = 0u; t < 0x100u; t++) {
        unsigned v = t & 0x7Fu;
        urdos_ui_tlv_kind want = URDOS_UI_KIND_NONE;
        size_t i;

        if (v >= 0x01u && v <= 0x3Fu) {
            want = URDOS_UI_KIND_31113;
        } else if (v >= 0x47u && v <= 0x5Fu) {
            want = URDOS_UI_KIND_STRUCTURE_RFU;
        } else if (v == 0x60u || v == 0x61u) {
            want = URDOS_UI_KIND_ADM;
        } else if (v >= 0x6Fu) {
            want = URDOS_UI_KIND_COMMAND_RFU;
        }
        for (i = 0u; i < sizeof(structures) / sizeof(structures[0]); i++) {
            want = (structures[i] == v) ? URDOS_UI_KIND_STRUCTURE : want;
        }
        for (i = 0u; i < sizeof(commands) / sizeof(commands[0]); i++) {
            want = (commands[i] == v) ? URDOS_UI_KIND_COMMAND : want;
        }
        CHECK_EQ_U(urdos_ui_tlv_kind_of((uint8_t)t), want);
        CHECK_EQ_U(urdos_ui_tlv_takes_attributes((uint8_t)t), v == 0x60u || v == 0x62u || v == 0x63u);
        if (t >= 1u && t <= 0x0Au) {
            CHECK_EQ_U(urdos_ui_parameter_sets((uint8_t)t), (strchr(sets[t - 1u], 'P') ? URDOS_UI_IN_PULL : 0u) |
                                                               (strchr(sets[t - 1u], 'U') ? URDOS_UI_IN_PUSH : 0u) |
                                                               (strchr(sets[t - 1u], 'A') ? URDOS_UI_IN_ADMINISTRATION : 0u));
        } else {
            CHECK_EQ_U(urdos_ui_parameter_sets((uint8_t)t), 0u);
        }
    }
    for (code = 0u; code < 0x10000u; code++) {
        size_t i;
        bool want = false;

        for (i = 0u; i < sizeof(adm_codes) / sizeof(adm_codes[0]); i++) {
            want = want || adm_codes[i] == code;
        }
        if (urdos_ui_adm_error_known((uint16_t)code) != want) {
            CHECK_EQ_U(code, 0xFFFFFFFFu);
        }
        known += want ? 1u : 0u;
    }
    CHECK_EQ_U(known, 11u);
    CHECK_EQ_U(URDOS_UI_MSG_UIO_PULL_REQUEST, 0xC0u);
    CHECK_EQ_U(URDOS_UI_MSG_UIO_ADMINISTRATION, 0xC1u);
    CHECK_EQ_U(URDOS_UI_MSG_GO_PULL_RESPONSE, 0xC2u);
    CHECK_EQ_U(URDOS_UI_MSG_GO_PUSH, 0xC3u);
    CHECK_EQ_U(URDOS_UI_MSG_GO_ADMINISTRATION, 0xC4u);
    CHECK_EQ_U(URDOS_UI_ADM_NOT_ENOUGH_MEMORY, 0x6F20u);
}

/* Called by tests/test_main.c (declared there as well). */
void test_usat_interp(void);

void test_usat_interp(void)
{
    test_ota_range_receiver();
    test_tag_table();
    test_error_table();
    test_variable_tables();
    test_default_trhc();
    test_tlv_codec();
    test_31114_tars();
    test_31114_tables();
}
