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
 * UrdOS: the USAT Interpreter's side of the transmission protocol and its administration
 * (3GPP TS 31.114 v8.0.0 clauses 5.3, 5.5 to 5.8 and 6; core/include/urdos/usat_admin.h).
 *
 * The receiver takes every TAR of 'B2 00 00' to 'B2 00 FF' (Table 5.1), so that no other receiver answers one of them,
 * and admits a packet only on a TAR of the Pull, Push or Administration range whose configuration is in its set (5.3.1.3,
 * 5.3.1.4, 5.8), whose SPI, KIc and KID match an entry of the configuration's list (5.3.1.1.7) and, for Pull, whose TAR
 * is the current configuration's (5.3.1.2). Anything else is discarded: no response, no counter written.
 */
#include <stddef.h>
#include <string.h>

#include "internal.h"
#include "urdos/cat.h"
#include "urdos/toolkit.h"
#include "urdos/usat_admin.h"
#include "urdos/usat_machine.h"
#include "urdos/wipe.h"

/* TS 31.114 v8.0.0 clause 5.2: "The 8-byte output of the ... MAC calculation is used as CC". */
#define UI_CC_LENGTH 8u
/* Clause 6.2.2: the ADM Result UI-TLV of a code and two octets of additional information at most. */
#define UI_RESULT_MOST 6u
/* Room for the header of the ADM Response ('61' and 3 length octets) and of the UIO BER-TLV ('C1' and 3). */
#define UI_HEAD_MOST 4u

/* ---- the receiver -------------------------------------------------------------------------------------------------- */

static bool ui_claims(const urdos_ota_range_receiver *self, urdos_card *card, const uint8_t tar[3])
{
    (void)self;
    (void)card;
    return urdos_ui_mode_of(tar) != URDOS_UI_MODE_NONE;
}

static bool ui_admit(const urdos_ota_range_receiver *self, urdos_card *card, uint8_t spi1, uint8_t kic, uint8_t kid)
{
    const uint8_t *tar = card->ota.packet_tar;
    urdos_ui_mode mode = urdos_ui_mode_of(tar);
    urdos_ui_config config;
    unsigned i;

    (void)self;
    /* Table 5.1: the RFU values; clause 5.8: a TAR no Configuration Set supports. */
    if (mode != URDOS_UI_MODE_PULL && mode != URDOS_UI_MODE_PUSH && mode != URDOS_UI_MODE_ADMINISTRATION) {
        return false;
    }
    if (!urdos_ui_config_get(card, tar[2], &config)) {
        return false;
    }
    /* Clause 5.3.1.2: a Pull message on any TAR but the current configuration's is discarded. */
    if (mode == URDOS_UI_MODE_PULL && (!card->ota.ui.current || card->ota.ui.current_tar != tar[2])) {
        return false;
    }
    /* Clause 5.3.1.1.7: the SPI byte, the low nibble of KIc and of KID against each entry of the list. */
    for (i = 0u; i < config.terminated_count && i < URDOS_UI_TERMINATED_ENTRIES_MAX; i++) {
        if (config.terminated[i][0] == spi1 && (config.terminated[i][1] & 0x0Fu) == (kic & 0x0Fu)
            && (config.terminated[i][2] & 0x0Fu) == (kid & 0x0Fu)) {
            return true;
        }
    }
    return false;
}

/* Clauses 5.3.1.1.4 and 5.3.1.1.5: the KIc and the KID of an index, each from its own list of the packet's configuration. */
static bool ui_keys(const urdos_ota_receiver *self, urdos_card *card, uint8_t index, urdos_ota_keys *out)
{
    uint8_t tar = card->ota.packet_tar[2];
    bool kic;
    bool kid;

    (void)self;
    memset(out, 0, sizeof(*out));
    kic = urdos_ui_key_get(card, tar, false, index, out->kic, &out->kic_len);
    kid = urdos_ui_key_get(card, tar, true, index, out->kid, &out->kid_len);
    out->cc_len = UI_CC_LENGTH;
    return kic || kid;
}

/* Table 5.2: one UI-terminated counter per configuration (ota.c asks for version 0 of a receiver of key indexes). */
static bool ui_counter(const urdos_ota_receiver *self, urdos_card *card, uint8_t version, uint8_t value[URDOS_OTA_COUNTER])
{
    urdos_ui_config config;

    (void)self;
    if (version != 0u || !urdos_ui_config_get(card, card->ota.packet_tar[2], &config)) {
        return false;
    }
    memcpy(value, config.counter_terminated, URDOS_OTA_COUNTER);
    return true;
}

static bool ui_set_counter(const urdos_ota_receiver *self, urdos_card *card, uint8_t version, const uint8_t value[URDOS_OTA_COUNTER])
{
    urdos_ui_config config;

    (void)self;
    if (version != 0u || !urdos_ui_config_get(card, card->ota.packet_tar[2], &config)) {
        return false;
    }
    memcpy(config.counter_terminated, value, URDOS_OTA_COUNTER);
    return urdos_ui_config_put(card, &config) == URDOS_UI_STORE_OK;
}

/* Clause 5.2: "Additional Response Data ... for the PoR is not specified for the present document": none. */
static void ui_process(const urdos_ota_receiver *self, urdos_card *card, const uint8_t *message, uint16_t len, uint8_t *answer,
                       uint16_t cap, uint16_t *answer_len)
{
    (void)self;
    (void)answer;
    (void)cap;
    *answer_len = 0u;
    (void)urdos_ui_take_message(card, urdos_ui_mode_of(card->ota.packet_tar), card->ota.packet_tar[2], message, len);
}

/* The UIO message that waits is given up: nothing can send it; the interpreter is idle again. */
static bool give_up(urdos_card *card)
{
    if (card->ota.ui.outbox_tag == URDOS_UI_MSG_UIO_PULL_REQUEST) {
        card->ota.ui.sent = URDOS_UI_SENT_FAILED;
    }
    urdos_wipe(card->ota_octets.ui->ui_outbox, sizeof(card->ota_octets.ui->ui_outbox));
    card->ota.ui.outbox_len = 0u;
    card->ota.ui.outbox_tag = 0u;
    if (card->ota.ui.state == URDOS_UI_STATE_ADMINISTRATION) {
        card->ota.ui.state = URDOS_UI_STATE_IDLE;
    }
    return false;
}

/*
 * The SMS access data of a bearer specific data set (TS 31.114 v8.0.0 clause 6.1.2.11.4) as an SMS-SUBMIT's: TP-DA in its
 * TS 23.040 v19 clause 9.1.2.5 length (the Address-Length octet counts the useful semi-octets: 2 octets and their
 * halves), the Service Centre's RP-Destination Address of TS 24.011 v19 clause 8.2.5.2 (its length octet counts TON/NPI and
 * the digits, 2 to 11) as the TON/NPI and dialling number of SEND SHORT MESSAGE's Address (TS 102 223 v18.3 clause 8.1);
 * the unused 'F' octets cut. False for an address that does not fit.
 */
static bool sms_addresses(const urdos_ui_bearer *b, urdos_ota_outgoing *o)
{
    const uint8_t *da = &b->sms_access[0];
    const uint8_t *sc = &b->sms_access[12];
    uint8_t da_len = (uint8_t)(2u + (da[0] + 1u) / 2u);

    /* No Service Centre (length 0): no Address, the terminal inserts its default (TS 102 223 v18.3 clause 6.6.9). */
    if (da[0] == 0u || da_len > 12u || sc[0] == 1u || sc[0] > 11u) {
        return false;
    }
    o->da_len = da_len;
    memcpy(o->da, da, da_len);
    o->address_len = sc[0];
    memcpy(o->address, &sc[1], sc[0]);
    o->pid = b->sms_access[24];
    o->dcs = b->sms_access[25];
    o->vp = b->sms_access[26];
    o->first = b->sms_access[27];
    return true;
}

/*
 * With the slot free: the UIO message that waits, under its configuration (TS 31.114 v8.0.0 clauses 5.2, 5.3.1.1.6,
 * 5.3.1.1.14, 5.3.2): the security of its '05', its keys by the indexes there, its UI-originated counter plus one (written
 * first, in a transaction of its own: a counter is never used twice; at 'FF FF FF FF FF' nothing is sent any more), the SMS
 * access data of its bearer specific data set.
 */
static bool ui_send(const urdos_ota_range_receiver *self, urdos_card *card)
{
    urdos_ui_config config;
    urdos_ui_bearer bearer;
    urdos_ota_outgoing o;
    bool seeded = card->random.seeded;
    bool sent;
    int i;

    (void)self;
    if (card->ota.ui.outbox_len == 0u) {
        return false;
    }
    /*
     * Row A226: "Messages with a TAR within the Operational Push TAR range shall never be sent by the USAT
     * Interpreter" (TS 31.114 v8.0.0 clause 5.3.2.4): a UIO message goes under a configuration of the Operational Pull set
     * (a pushed page's, its push configuration's Linked Pull TAR, clause 5.3.1.1.13), an ADM Response under the
     * Administration TAR it answers.
     */
    {
        const uint8_t tar[3] = { 0xB2u, 0x00u, card->ota.ui.outbox_tar };

        if (urdos_ui_mode_of(tar) == URDOS_UI_MODE_PUSH) {
            return give_up(card);
        }
    }
    if (!urdos_ui_config_get(card, card->ota.ui.outbox_tar, &config) || !config.originated || !config.bearer
        || !urdos_ui_bearer_get(card, config.bearer_index, &bearer) || bearer.type != URDOS_UI_BEARER_SMS_PP || !bearer.sms) {
        return give_up(card);
    }
    memset(&o, 0, sizeof(o));
    if (!sms_addresses(&bearer, &o)) {
        return give_up(card);
    }
    /* Clause 5.2: "if the counter value reaches 'FF FF FF FF FF', the USAT Interpreter shall not send any messages any more". */
    for (i = (int)URDOS_OTA_COUNTER - 1; i >= 0; i--) {
        if (config.counter_originated[i] != 0xFFu) {
            break;
        }
    }
    if (i < 0) {
        return give_up(card);
    }
    for (i = (int)URDOS_OTA_COUNTER - 1; i >= 0; i--) {
        config.counter_originated[i]++;
        if (config.counter_originated[i] != 0u) {
            break;
        }
    }
    o.spi1 = config.originated_security[0];
    o.spi2 = config.originated_security[1];
    o.kic = config.originated_security[2];
    o.kid = config.originated_security[3];
    o.tar[0] = 0xB2u;
    o.tar[1] = 0x00u;
    o.tar[2] = config.tar;
    memcpy(o.counter, config.counter_originated, URDOS_OTA_COUNTER);
    o.keys.cc_len = 8u;
    /* TS 102 225 v19 clause 5.1.2: SPI2 b2 b1, a PoR asked for ('01' required, '10' on error); TS 31.114 v8.0.0 clause 5.2. */
    if ((o.spi2 & 0x03u) == 0x01u || (o.spi2 & 0x03u) == 0x02u) {
        card->ota.ui.por_spi2 = o.spi2;
        card->ota.ui.por_kic = o.kic;
        card->ota.ui.por_kid = o.kid;
        card->ota.ui.por_tar = config.tar;
        memcpy(card->ota.ui.por_counter, config.counter_originated, URDOS_OTA_COUNTER);
        card->ota.ui.por_waiting = true;
        card->ota.ui.por_received = false;
    }
    if ((o.spi1 & 0x04u) != 0u) {
        (void)urdos_ui_key_get(card, config.tar, false, (uint8_t)(o.kic >> 4), o.keys.kic, &o.keys.kic_len);
    }
    if ((o.spi1 & 0x03u) == 0x02u) {
        (void)urdos_ui_key_get(card, config.tar, true, (uint8_t)(o.kid >> 4), o.keys.kid, &o.keys.kid_len);
    }
    /* The counter on the storage before the packet is made: the slot's turn comes after the command's transaction. */
    if (!urdos_card_has_files(card) || !urdos_tx_begin(urdos_card_tx(card))) {
        urdos_wipe(&o.keys, sizeof(o.keys));
        return false;
    }
    if (urdos_ui_config_put(card, &config) != URDOS_UI_STORE_OK || !urdos_tx_commit(urdos_card_tx(card))) {
        if (urdos_card_tx(card)->open) {
            urdos_tx_abort(urdos_card_tx(card));
        }
        if (!seeded) {
            urdos_random_clear(&card->random);
        }
        urdos_wipe(&o.keys, sizeof(o.keys));
        return false;
    }
    sent = urdos_ota_send_packet(card, &o, card->ota_octets.ui->ui_outbox, card->ota.ui.outbox_len);
    urdos_wipe(&o.keys, sizeof(o.keys));
    if (!sent) {
        /* A packet the card cannot make, or a terminal that sends no SM: the message goes, its counter is spent. */
        return give_up(card);
    }
    {
        /* The machine's transport layer (TS 31.113 v8.0.0 clause 4.2.3): a UIO Pull Request handed to the bearer. */
        bool pull = card->ota.ui.outbox_tag == URDOS_UI_MSG_UIO_PULL_REQUEST;

        (void)give_up(card);
        if (pull) {
            card->ota.ui.sent = URDOS_UI_SENT_OK;
        }
    }
    return true;
}

/*
 * A Response Packet for the interpreter's TAR (core/src/ota.c reverse_por): checked against the last UIO message that asked for
 * one, with that configuration's keys by the indexes of its KIc and KID (TS 31.114 v8.0.0 clauses 5.2, 5.3.1.1.4/5); one that
 * does not pass is ignored (TS 31.114 v8.0.0 clause 5.8).
 */
static void ui_por(const urdos_ota_range_receiver *self, urdos_card *card, const uint8_t *ud, uint16_t len)
{
    urdos_ota_outgoing o;
    uint8_t status = 0u;
    uint16_t data_len = 0u;
    bool ok;

    (void)self;
    if (!card->ota.ui.por_waiting || len < 9u || ud[6] != 0xB2u || ud[7] != 0x00u || ud[8] != card->ota.ui.por_tar) {
        return;
    }
    memset(&o, 0, sizeof(o));
    o.spi2 = card->ota.ui.por_spi2;
    o.kic = card->ota.ui.por_kic;
    o.kid = card->ota.ui.por_kid;
    o.tar[0] = 0xB2u;
    o.tar[2] = card->ota.ui.por_tar;
    memcpy(o.counter, card->ota.ui.por_counter, URDOS_OTA_COUNTER);
    o.keys.cc_len = 8u;
    if ((o.spi2 & 0x10u) != 0u) {
        (void)urdos_ui_key_get(card, o.tar[2], false, (uint8_t)(o.kic >> 4), o.keys.kic, &o.keys.kic_len);
    }
    if (((o.spi2 >> 2) & 0x03u) == 0x02u) {
        (void)urdos_ui_key_get(card, o.tar[2], true, (uint8_t)(o.kid >> 4), o.keys.kid, &o.keys.kid_len);
    }
    ok = urdos_ota_check_response(card, &o, ud, len, &status, &data_len);
    urdos_wipe(&o.keys, sizeof(o.keys));
    if (ok) {
        card->ota.ui.por_waiting = false;
        card->ota.ui.por_received = true;
        card->ota.ui.por_status = status;
    }
}

bool urdos_ui_last_por(const urdos_card *card, uint8_t *status)
{
    if (card->ota.ui.por_received) {
        *status = card->ota.ui.por_status;
    }
    return card->ota.ui.por_received;
}

const urdos_ota_range_receiver urdos_ui_receiver = {
    { { 0xB2u, 0x00u, 0x00u }, 0u, { 0u, 0u }, ui_keys, ui_counter, ui_set_counter, ui_process },
    ui_claims,
    true,
    ui_admit,
    ui_send,
    ui_por,
};

urdos_ui_state urdos_ui_state_now(const urdos_card *card)
{
    urdos_ui_state state = (urdos_ui_state)card->ota.ui.state;

    if (state == URDOS_UI_STATE_IDLE && card->proactive.state != URDOS_PROACTIVE_IDLE) {
        return URDOS_UI_STATE_OTHER_APPLICATION;
    }
    return state;
}

urdos_ui_go_outcome urdos_ui_last_outcome(const urdos_card *card, urdos_ui_push_handling *push)
{
    if (push != NULL) {
        *push = (urdos_ui_push_handling)card->ota.ui.last_push;
    }
    return (urdos_ui_go_outcome)card->ota.ui.last_outcome;
}

/* ---- UI-TLVs in their order ----------------------------------------------------------------------------------------- */

/*
 * Whether a UI-TLV of TS 31.114 may carry attribute bytes: '01' to '3F' are TS 31.113's (clause 13), the rest the present
 * document's (clause 7.2). A tag with b8 set that has no such form is no UI-TLV the card knows.
 */
static bool attributes_allowed(uint8_t tag)
{
    return (tag >= 0x01u && tag <= 0x3Fu) ? urdos_ui_tag_takes_attributes(tag) : urdos_ui_tlv_takes_attributes(tag);
}

typedef enum {
    UI_PRESENT = 0,
    UI_ABSENT,
    UI_BROKEN
} ui_take;

/*
 * The next UI-TLV at `*at` when it has `tag` (TS 31.114 v8.0.0 clause 4: "mandatory ... to be provided in the order
 * given"): present and taken; absent and `*at` unchanged; broken when the octets do not hold a UI-TLV, or when a mandatory
 * one is not next.
 */
static ui_take take(const uint8_t *buf, uint16_t len, uint16_t *at, uint8_t tag, bool mandatory, urdos_ui_tlv *out)
{
    uint16_t pos = *at;
    urdos_ui_tlv_result r = urdos_ui_tlv_next(buf, len, &pos, out);

    if (r == URDOS_UI_TLV_MALFORMED || (r == URDOS_UI_TLV_OK && out->has_attributes && !attributes_allowed(out->tag))) {
        return UI_BROKEN;
    }
    if (r == URDOS_UI_TLV_OK && out->tag == tag) {
        *at = pos;
        return UI_PRESENT;
    }
    return mandatory ? UI_BROKEN : UI_ABSENT;
}

/* ---- the GO messages ----------------------------------------------------------------------------------------------- */

static urdos_ui_go_outcome outcome(urdos_card *card, urdos_ui_go_outcome o)
{
    card->ota.ui.last_outcome = (uint8_t)o;
    return o;
}

/* The ADM Request of a GO Administration message run, its UIO Administration message ('C1', clause 5.4.2) in the outbox. */
static urdos_ui_go_outcome administer(urdos_card *card, uint8_t tar, const urdos_ui_tlv *request, const uint8_t *request_at,
                                      const urdos_ui_tlv *request_id, bool has_request_id)
{
    uint8_t *box = card->ota_octets.ui->ui_outbox;
    urdos_ui_config admin;
    uint16_t len;
    uint16_t value_len;
    uint8_t head[3];
    uint8_t n;

    if (!urdos_ui_config_get(card, tar, &admin)) {
        return outcome(card, URDOS_UI_GO_ADM_DISCARDED);
    }
    /* The ADM Response after room for the UIO header, then the RequestID mirrored (clause 5.4.2.2). */
    len = urdos_ui_adm_request(card, &admin, request_at, request->octets, &box[UI_HEAD_MOST],
                               (uint16_t)(URDOS_UI_OUTBOX_MAX - UI_HEAD_MOST - (has_request_id ? 3u : 0u)));
    if (len == 0u) {
        return outcome(card, URDOS_UI_GO_ADM_DISCARDED);
    }
    value_len = len;
    if (has_request_id) {
        box[UI_HEAD_MOST + len] = URDOS_UI_TLV_REQUEST_ID;
        box[UI_HEAD_MOST + len + 1u] = 1u;
        box[UI_HEAD_MOST + len + 2u] = request_id->data[0];
        value_len = (uint16_t)(value_len + 3u);
    }
    n = urdos_ui_length_put(value_len, head);
    box[UI_HEAD_MOST - 1u - n] = URDOS_UI_MSG_UIO_ADMINISTRATION;
    memcpy(&box[UI_HEAD_MOST - n], head, n);
    memmove(box, &box[UI_HEAD_MOST - 1u - n], (size_t)1u + n + value_len);
    card->ota.ui.outbox_tag = URDOS_UI_MSG_UIO_ADMINISTRATION;
    card->ota.ui.outbox_tar = tar;
    card->ota.ui.outbox_len = (uint16_t)(1u + n + value_len);
    /* Table 5.6's "about to parse administrative code received prior to the current message" until the response has gone. */
    card->ota.ui.state = URDOS_UI_STATE_ADMINISTRATION;
    return outcome(card, URDOS_UI_GO_ADM_EXECUTED);
}

urdos_ui_go_outcome urdos_ui_take_message(urdos_card *card, urdos_ui_mode mode, uint8_t tar, const uint8_t *message, uint16_t len)
{
    urdos_ui_tlv first;
    urdos_ui_tlv second;
    const uint8_t *value;
    const uint8_t *first_at;
    uint16_t at = 1u;
    uint16_t value_len = 0u;
    uint16_t in = 0u;
    uint8_t tag;
    urdos_ui_mode message_mode;
    ui_take got;

    card->ota.ui.last_push = 0u;
    /*
     * Clause 4: one BER-TLV of a one-octet tag, a length of ISO/IEC 7816-6, nothing after it ("Padding characters are not
     * allowed").
     */
    if (message == NULL || len < 2u || !urdos_ui_length_read(message, len, &at, &value_len) || (uint32_t)at + value_len != len) {
        return outcome(card, URDOS_UI_GO_MALFORMED);
    }
    tag = message[0];
    value = &message[at];
    switch (tag) {
    case URDOS_UI_MSG_GO_PULL_RESPONSE:
        message_mode = URDOS_UI_MODE_PULL;
        break;
    case URDOS_UI_MSG_GO_PUSH:
        message_mode = URDOS_UI_MODE_PUSH;
        break;
    case URDOS_UI_MSG_GO_ADMINISTRATION:
        message_mode = URDOS_UI_MODE_ADMINISTRATION;
        break;
    default:
        /* 'C0', 'C1' are the interpreter's own; any other tag is no message of clause 7.1. */
        return outcome(card, URDOS_UI_GO_WRONG_MODE);
    }
    /* Clause 5.5: "a message whose Configuration Set does not match with the access mode ... shall be discarded". */
    if (message_mode != mode) {
        return outcome(card, URDOS_UI_GO_WRONG_MODE);
    }
    first_at = value;
    switch (tag) {
    case URDOS_UI_MSG_GO_PULL_RESPONSE:
        /* Clause 5.5.1: Page and RequestID, both mandatory. */
        if (take(value, value_len, &in, URDOS_UI_TAG_PAGE, true, &first) != UI_PRESENT
            || take(value, value_len, &in, URDOS_UI_TLV_REQUEST_ID, true, &second) != UI_PRESENT || second.data_len != 1u) {
            return outcome(card, URDOS_UI_GO_MALFORMED);
        }
        /* Clause 5.5.1.2, TS 31.113 v8.0.0 wait state: only the answer to the request the interpreter waits for. */
        if (card->ota.ui.state != URDOS_UI_STATE_WAIT_STATE || !card->ota.ui.waiting || card->ota.ui.request_id != second.data[0]) {
            return outcome(card, URDOS_UI_GO_NOT_WAITING);
        }
        /* The page goes to the machine (core/src/usat_machine.c), rendered at its next turn after this command's commit. */
        if (!urdos_ui_machine_incoming(card, URDOS_UI_INCOMING_PULL, value, value_len)) {
            return outcome(card, URDOS_UI_GO_MALFORMED);
        }
        card->ota.ui.waiting = false;
        return outcome(card, URDOS_UI_GO_PULL_RESPONSE);
    case URDOS_UI_MSG_GO_PUSH:
        /*
         * Clause 5.5.1: Page and the Inline Value of the Push Information Text, both mandatory. Row A225: clause 5.5.1.3's
         * "TS 31.113 [3]" is read as TS 31.113 ([3] of clause 2 is TS 23.048).
         */
        if (take(value, value_len, &in, URDOS_UI_TAG_PAGE, true, &first) != UI_PRESENT
            || take(value, value_len, &in, URDOS_UI_TAG_INLINE_VALUE, true, &second) != UI_PRESENT) {
            return outcome(card, URDOS_UI_GO_MALFORMED);
        }
        /* Clause 5.3.1.3: what a push page sends goes under the linked Pull TAR of the last push's configuration. */
        card->ota.ui.pushed = true;
        card->ota.ui.push_tar = tar;
        card->ota.ui.last_push = (uint8_t)urdos_ui_push_handling_in(urdos_ui_state_now(card));
        /* Kept for the machine (one; a newer replaces it): Table 5.5's handling is its turn's, when the slot is free. */
        if (!urdos_ui_machine_incoming(card, URDOS_UI_INCOMING_PUSH, value, value_len)) {
            return outcome(card, URDOS_UI_GO_MALFORMED);
        }
        return outcome(card, URDOS_UI_GO_PUSH);
    default:
        /* Clause 5.5.2: the ADM Request, mandatory, and a RequestID, optional. */
        if (take(value, value_len, &in, URDOS_UI_TLV_ADM_REQUEST, true, &first) != UI_PRESENT) {
            return outcome(card, URDOS_UI_GO_MALFORMED);
        }
        got = take(value, value_len, &in, URDOS_UI_TLV_REQUEST_ID, false, &second);
        if (got == UI_BROKEN || (got == UI_PRESENT && second.data_len != 1u)) {
            return outcome(card, URDOS_UI_GO_MALFORMED);
        }
        /* Table 5.6: executed in idle mode only; else discarded, no ADM Response. */
        if (urdos_ui_adm_handling_in(urdos_ui_state_now(card)) != URDOS_UI_ADM_EXECUTE || card->ota.ui.outbox_len != 0u) {
            return outcome(card, URDOS_UI_GO_ADM_DISCARDED);
        }
        return administer(card, tar, &first, first_at, &second, got == UI_PRESENT);
    }
}

/* ---- the ADM commands (clause 6.1.2) ------------------------------------------------------------------------------- */

typedef struct {
    uint16_t code;
    uint8_t extra_len;
    uint8_t extra[2];
} adm_result;

static void result(adm_result *r, uint16_t code)
{
    r->code = code;
    r->extra_len = 0u;
}

/* "No error" with the result code a command gives as additional information ('6F05', clauses 6.1.2.2.4 and others). */
static void result_noted(adm_result *r, uint16_t noted)
{
    r->code = URDOS_UI_ADM_NO_ERROR;
    r->extra_len = 2u;
    r->extra[0] = (uint8_t)(noted >> 8);
    r->extra[1] = (uint8_t)noted;
}

/* A store result as an ADM Result: "Not enough memory" with the memory available (clause 6.3), or a memory problem. */
static void result_store(urdos_card *card, adm_result *r, urdos_ui_store_result s, urdos_ui_item item, uint16_t len)
{
    uint16_t room = (s == URDOS_UI_STORE_FULL) ? urdos_ui_item_room(card, item, len) : 0u;

    if (s == URDOS_UI_STORE_OK) {
        result(r, URDOS_UI_ADM_NO_ERROR);
    } else if (s == URDOS_UI_STORE_FULL) {
        r->code = URDOS_UI_ADM_NOT_ENOUGH_MEMORY;
        r->extra_len = 2u;
        r->extra[0] = (uint8_t)(room >> 8);
        r->extra[1] = (uint8_t)room;
    } else {
        result(r, URDOS_UI_ADM_MEMORY_MANAGEMENT);
    }
}

/* A record put into an item and the item saved: the ADM Result of it. */
static void put_record(urdos_card *card, adm_result *r, urdos_ui_item item, uint16_t most, uint8_t kind, const uint8_t *key, uint8_t key_len,
                       const uint8_t *head, uint16_t head_len, const uint8_t *value, uint16_t value_len)
{
    uint8_t *buf;
    uint16_t len;
    uint16_t before;

    if (!urdos_ui_item_load(card, item, &buf, &len)) {
        result(r, URDOS_UI_ADM_MEMORY_MANAGEMENT);
        return;
    }
    before = len;
    if (!urdos_ui_record_put_parts(buf, &len, most, kind, key, key_len, head, head_len, value, value_len)) {
        result_store(card, r, URDOS_UI_STORE_FULL, item, before);
        return;
    }
    result_store(card, r, urdos_ui_item_save(card, item, buf, len), item, before);
}

/* A record removed: the ADM Result "no error", noted '6F05' when there was none (or a store problem). */
static void remove_record(urdos_card *card, adm_result *r, urdos_ui_item item, uint8_t kind, const uint8_t *key, uint8_t key_len)
{
    uint8_t *buf;
    uint16_t len;

    if (!urdos_ui_item_load(card, item, &buf, &len)) {
        result(r, URDOS_UI_ADM_MEMORY_MANAGEMENT);
        return;
    }
    if (!urdos_ui_record_remove(buf, &len, kind, key, key_len)) {
        result_noted(r, URDOS_UI_ADM_REFERENCE_TO_UNDEFINED);
        return;
    }
    result_store(card, r, urdos_ui_item_save(card, item, buf, len), item, len);
}

static bool page_known(urdos_card *card, const uint8_t *id, uint16_t id_len)
{
    uint8_t *buf;
    uint16_t len;
    urdos_ui_record r;

    return id_len > 0u && id_len <= 0xFFu && urdos_ui_item_load(card, URDOS_UI_ITEM_PAGES, &buf, &len)
           && urdos_ui_record_find(buf, len, URDOS_UI_REC_PAGE, id, (uint8_t)id_len, &r);
}

/*
 * TS 31.111 v19.4 / TS 102 223 v18.3 clause 8.25's events the card names, and the interpreter's 'A0' (clause 6.1.2.6.2).
 * Row A225: clause 6.1.2.6.2's "3GPP TS 31.111 [2]" is read as TS 31.111 ([2] of clause 2 is TS 31.113).
 */
static bool event_known(uint8_t event)
{
    unsigned i;

    if (event == URDOS_UI_EVENT_INITIALISATION) {
        return true;
    }
    for (i = 0u; i < urdos_cat_event_row_count; i++) {
        if (urdos_cat_event_rows[i].value == event) {
            return urdos_cat_event_rows[i].use != URDOS_CAT_EVENT_VOID && urdos_cat_event_rows[i].use != URDOS_CAT_EVENT_RESERVED;
        }
    }
    return false;
}

/* Clause 6.1.2.1 Install Page: attributes (b1 access), TAR Value '42' optional, the Page. */
static void install_page(urdos_card *card, const urdos_ui_tlv *cmd, adm_result *r)
{
    urdos_ui_tlv tar;
    urdos_ui_tlv page;
    urdos_ui_tlv id;
    urdos_ui_config config;
    uint16_t at = 0u;
    uint16_t page_at;
    uint16_t in = 0u;
    uint8_t head[3] = { 0u, 0u, 0u };
    ui_take got;

    head[0] = (uint8_t)((cmd->has_attributes ? cmd->attributes : 0u) & 0x01u);
    got = take(cmd->data, cmd->data_len, &at, URDOS_UI_TLV_TAR_VALUE, false, &tar);
    if (got == UI_BROKEN || (got == UI_PRESENT && tar.data_len != 3u)) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    page_at = at;
    if (take(cmd->data, cmd->data_len, &at, URDOS_UI_TAG_PAGE, true, &page) != UI_PRESENT
        || take(page.data, page.data_len, &in, URDOS_UI_TAG_PAGE_IDENTIFICATION, true, &id) != UI_PRESENT || id.data_len == 0u
        || id.data_len > 0xFFu) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    if (got == UI_PRESENT) {
        /* Clause 6.1.2.1.3: the TAR has a configuration of the Operational Pull set, else "Configuration not available". */
        if (urdos_ui_mode_of(tar.data) != URDOS_UI_MODE_PULL || !urdos_ui_config_get(card, tar.data[2], &config)) {
            result(r, URDOS_UI_ADM_CONFIGURATION_NOT_AVAILABLE);
            return;
        }
        head[1] = 1u;
        head[2] = tar.data[2];
    }
    /* Clause 6.1.2.1: "the received page shall overwrite the existing page" of the same identification. */
    put_record(card, r, URDOS_UI_ITEM_PAGES, URDOS_UI_PAGES_MOST, URDOS_UI_REC_PAGE, id.data, (uint8_t)id.data_len, head, sizeof(head),
               &cmd->data[page_at], page.octets);
}

/* The events whose page is `id`, and its menu entry, removed from the data item (clause 6.1.2.2.2 "Remove links"). */
static void remove_links(urdos_card *card, adm_result *r, const uint8_t *id, uint8_t id_len)
{
    uint8_t *buf;
    uint16_t len;
    uint16_t at = 1u;
    urdos_ui_record rec;
    bool changed;
    unsigned guard;

    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &len)) {
        result(r, URDOS_UI_ADM_MEMORY_MANAGEMENT);
        return;
    }
    changed = urdos_ui_record_remove(buf, &len, URDOS_UI_REC_MENU_TEXT, id, id_len);
    /* Each removal shortens the item by a record: at most as many rounds as the item holds records. */
    for (guard = 0u; guard <= URDOS_UI_DATA_MOST / URDOS_UI_RECORD_HEAD; guard++) {
        uint8_t event = 0u;
        bool found = false;

        at = 1u;
        while (urdos_ui_record_next(buf, len, &at, &rec)) {
            if (rec.kind == URDOS_UI_REC_EVENT && rec.key_len == 1u && rec.value_len == id_len && memcmp(&buf[rec.value_at], id, id_len) == 0) {
                event = rec.key[0];
                found = true;
                break;
            }
        }
        if (!found) {
            break;
        }
        (void)urdos_ui_record_remove(buf, &len, URDOS_UI_REC_EVENT, &event, 1u);
        changed = true;
    }
    if (changed) {
        urdos_ui_store_result s = urdos_ui_item_save(card, URDOS_UI_ITEM_DATA, buf, len);

        if (s != URDOS_UI_STORE_OK) {
            result_store(card, r, s, URDOS_UI_ITEM_DATA, len);
        }
    }
}

/* Clause 6.1.2.2 Remove Page: attributes (b1 remove links), the Page Identification. */
static void remove_page(urdos_card *card, const urdos_ui_tlv *cmd, adm_result *r)
{
    urdos_ui_tlv id;
    uint16_t at = 0u;
    bool links = cmd->has_attributes && (cmd->attributes & 0x01u) != 0u;

    if (take(cmd->data, cmd->data_len, &at, URDOS_UI_TAG_PAGE_IDENTIFICATION, true, &id) != UI_PRESENT || id.data_len == 0u
        || id.data_len > 0xFFu) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    remove_record(card, r, URDOS_UI_ITEM_PAGES, URDOS_UI_REC_PAGE, id.data, (uint8_t)id.data_len);
    if (links && (r->code == URDOS_UI_ADM_NO_ERROR)) {
        /* Links that point to the page are removed whether or not the page was there (it never comes back for them). */
        remove_links(card, r, id.data, (uint8_t)id.data_len);
    }
}

/* Clause 6.1.2.3 Configure UI Entering Menu Title: the Inline Value, and an Icon Identifier '43' of two octets. */
static void entering_menu_title(urdos_card *card, const urdos_ui_tlv *cmd, adm_result *r)
{
    urdos_ui_tlv text;
    urdos_ui_tlv icon;
    uint16_t at = 0u;
    ui_take got;

    if (take(cmd->data, cmd->data_len, &at, URDOS_UI_TAG_INLINE_VALUE, true, &text) != UI_PRESENT) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    got = take(cmd->data, cmd->data_len, &at, URDOS_UI_TLV_ICON_IDENTIFIER, false, &icon);
    if (got == UI_BROKEN || (got == UI_PRESENT && icon.data_len != 2u)) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    put_record(card, r, URDOS_UI_ITEM_DATA, URDOS_UI_DATA_MOST, URDOS_UI_REC_MENU_TITLE, NULL, 0u, NULL, 0u, cmd->data, at);
}

/* Clause 6.1.2.4 Configure Menu Text for Page: the Inline Value and the Page Identification of a page in the pool. */
static void menu_text(urdos_card *card, const urdos_ui_tlv *cmd, adm_result *r)
{
    urdos_ui_tlv text;
    urdos_ui_tlv id;
    uint16_t at = 0u;

    if (take(cmd->data, cmd->data_len, &at, URDOS_UI_TAG_INLINE_VALUE, true, &text) != UI_PRESENT
        || take(cmd->data, cmd->data_len, &at, URDOS_UI_TAG_PAGE_IDENTIFICATION, true, &id) != UI_PRESENT || id.data_len == 0u
        || id.data_len > 0xFFu) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    if (!page_known(card, id.data, id.data_len)) {
        result(r, URDOS_UI_ADM_REFERENCE_TO_UNDEFINED);
        return;
    }
    put_record(card, r, URDOS_UI_ITEM_DATA, URDOS_UI_DATA_MOST, URDOS_UI_REC_MENU_TEXT, id.data, (uint8_t)id.data_len, NULL, 0u, cmd->data,
               text.octets);
}

/* Clause 6.1.2.5 Remove Menu Text for Page. */
static void remove_menu_text(urdos_card *card, const urdos_ui_tlv *cmd, adm_result *r)
{
    urdos_ui_tlv id;
    uint16_t at = 0u;

    if (take(cmd->data, cmd->data_len, &at, URDOS_UI_TAG_PAGE_IDENTIFICATION, true, &id) != UI_PRESENT || id.data_len == 0u
        || id.data_len > 0xFFu) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    remove_record(card, r, URDOS_UI_ITEM_DATA, URDOS_UI_REC_MENU_TEXT, id.data, (uint8_t)id.data_len);
}

/* Clause 6.1.2.6 Install Event: the Event Identifier, then the Page Identification of a page in the pool. */
static void install_event(urdos_card *card, const urdos_ui_tlv *cmd, adm_result *r)
{
    urdos_ui_tlv id;
    uint16_t at = 1u;

    if (cmd->data_len < 1u || take(cmd->data, cmd->data_len, &at, URDOS_UI_TAG_PAGE_IDENTIFICATION, true, &id) != UI_PRESENT
        || id.data_len == 0u || id.data_len > 0xFFu) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    /* An event no table names (reserved, void, 'A1'-'AF' RFU) and a page not in the pool: "Reference to undefined". */
    if (!event_known(cmd->data[0]) || !page_known(card, id.data, id.data_len)) {
        result(r, URDOS_UI_ADM_REFERENCE_TO_UNDEFINED);
        return;
    }
    put_record(card, r, URDOS_UI_ITEM_DATA, URDOS_UI_DATA_MOST, URDOS_UI_REC_EVENT, cmd->data, 1u, NULL, 0u, id.data, id.data_len);
}

/* Clause 6.1.2.7 Remove Event: one octet, the Event Identifier. */
static void remove_event(urdos_card *card, const urdos_ui_tlv *cmd, adm_result *r)
{
    if (cmd->data_len != 1u) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    remove_record(card, r, URDOS_UI_ITEM_DATA, URDOS_UI_REC_EVENT, cmd->data, 1u);
}

/* Clause 6.1.2.8 Modify Environment Variable: the Variable ID '14' to '28', the Inline Value (absent: the variable removed). */
static void modify_variable(urdos_card *card, const urdos_ui_tlv *cmd, adm_result *r)
{
    urdos_ui_tlv text;
    uint16_t at = 1u;
    ui_take got;

    if (cmd->data_len < 1u) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    got = take(cmd->data, cmd->data_len, &at, URDOS_UI_TAG_INLINE_VALUE, false, &text);
    if (got == UI_BROKEN) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    /* Clause 6.1.2.8.2: "The valid range is '14' to '28'"; outside it "Reference to undefined". */
    if (cmd->data[0] < 0x14u || cmd->data[0] > 0x28u) {
        result(r, URDOS_UI_ADM_REFERENCE_TO_UNDEFINED);
        return;
    }
    if (got == UI_ABSENT) {
        /* "If the referenced variable to be removed does not exist, no error shall be generated." */
        remove_record(card, r, URDOS_UI_ITEM_DATA, URDOS_UI_REC_VARIABLE, cmd->data, 1u);
        if (r->code == URDOS_UI_ADM_NO_ERROR) {
            result(r, URDOS_UI_ADM_NO_ERROR);
        }
        return;
    }
    put_record(card, r, URDOS_UI_ITEM_DATA, URDOS_UI_DATA_MOST, URDOS_UI_REC_VARIABLE, cmd->data, 1u, NULL, 0u, &cmd->data[1], text.octets);
}

/* Clause 6.1.2.9 Modify Wait State Message: the Inline Value. */
static void wait_text(urdos_card *card, const urdos_ui_tlv *cmd, adm_result *r)
{
    urdos_ui_tlv text;
    uint16_t at = 0u;

    if (take(cmd->data, cmd->data_len, &at, URDOS_UI_TAG_INLINE_VALUE, true, &text) != UI_PRESENT) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    put_record(card, r, URDOS_UI_ITEM_DATA, URDOS_UI_DATA_MOST, URDOS_UI_REC_WAIT_TEXT, NULL, 0u, NULL, 0u, cmd->data, text.octets);
}

/* Bit `n` of a little-endian bit list. */
static bool bit_set(const uint8_t *bits, unsigned n)
{
    return (bits[n / 8u] & (1u << (n % 8u))) != 0u;
}

/* A key of parameter '03' or '04' that waits to be written. */
typedef struct {
    uint8_t index;
    uint8_t len;
    const uint8_t *key;
} key_entry;

/*
 * The parameters of a Parameter List (clause 6.1.2.10.3: Index-Length-Value, the length by the UI-TLV rules) read into
 * the configuration for the set `set` and the keys into `kic`/`kid`. Indexes '00' and '0B' to 'BF' no parameter has,
 * the proprietary 'C0' to 'FF' and a parameter Table 5.2 marks "--" for the set are ignored (clause 4 lets data be added;
 * the card's own readings). False with the ADM Result's code for a parameter the card cannot take.
 */
static bool read_parameters(const uint8_t *list, uint16_t len, uint8_t set, urdos_ui_config *config, key_entry kic[URDOS_UI_KEY_INDEXES],
                            key_entry kid[URDOS_UI_KEY_INDEXES], uint16_t *code)
{
    uint16_t at = 0u;

    *code = URDOS_UI_ADM_COMMAND_NOT_KNOWN;
    /* Each parameter moves `at` on by two octets at least: the loop ends within `len` steps. */
    while (at < len) {
        uint8_t index = list[at];
        uint16_t n = 0u;
        const uint8_t *d;

        at = (uint16_t)(at + 1u);
        if (!urdos_ui_length_read(list, len, &at, &n) || (uint32_t)at + n > len) {
            return false;
        }
        d = &list[at];
        at = (uint16_t)(at + n);
        if (index >= 0xC0u || (urdos_ui_parameter_sets(index) & set) == 0u) {
            continue;
        }
        switch (index) {
        case URDOS_UI_PARAM_COUNTER_TERMINATED:
        case URDOS_UI_PARAM_COUNTER_ORIGINATED:
            if (n != 5u) {
                return false;
            }
            memcpy((index == URDOS_UI_PARAM_COUNTER_TERMINATED) ? config->counter_terminated : config->counter_originated, d, 5u);
            break;
        case URDOS_UI_PARAM_KIC_KEYS:
        case URDOS_UI_PARAM_KID_KEYS: {
            /*
             * Clauses 6.1.2.10.3.3 and .4: KIc (KID) index '00'-'0F', the key's length, the key. A225:
             * clause 6.1.2.10.3.4's KID key "coded according to the requirements of the intended KIc
             * algorithm" is read as the KID algorithm's (the parameter is the KID keys').
             */
            key_entry *keys = (index == URDOS_UI_PARAM_KIC_KEYS) ? kic : kid;
            uint16_t k = 0u;

            while (k < n) {
                uint8_t key_index = d[k];
                uint16_t key_len = 0u;

                k = (uint16_t)(k + 1u);
                if (key_index >= URDOS_UI_KEY_INDEXES || !urdos_ui_length_read(d, n, &k, &key_len) || (uint32_t)k + key_len > n) {
                    return false;
                }
                /* A key of a length no algorithm of the card takes (AES, 16, 24 or 32 octets): "Security problem". */
                if (key_len != 16u && key_len != 24u && key_len != 32u) {
                    *code = URDOS_UI_ADM_SECURITY_PROBLEM;
                    return false;
                }
                keys[key_index].index = key_index;
                keys[key_index].len = (uint8_t)key_len;
                keys[key_index].key = &d[k];
                k = (uint16_t)(k + key_len);
            }
            break;
        }
        case URDOS_UI_PARAM_ORIGINATED_SECURITY:
            if (n != 4u) {
                return false;
            }
            config->originated = true;
            memcpy(config->originated_security, d, 4u);
            break;
        case URDOS_UI_PARAM_TERMINATED_LIST:
            /* Clause 6.1.2.10.3.6: entries of three octets, "limited to 16". */
            if (n % 3u != 0u || n / 3u > URDOS_UI_TERMINATED_ENTRIES_MAX) {
                return false;
            }
            config->terminated_count = (uint8_t)(n / 3u);
            memset(config->terminated, 0, sizeof(config->terminated));
            memcpy(config->terminated, d, n);
            break;
        case URDOS_UI_PARAM_USAT_COMMAND_LIST:
            /* Clause 6.1.2.10.3.7: 1 to 32 octets, "the missing bytes are assumed to have the value '00'". */
            if (n < 1u || n > URDOS_UI_COMMAND_LIST_MAX) {
                return false;
            }
            memset(config->usat_commands, 0, sizeof(config->usat_commands));
            memcpy(config->usat_commands, d, n);
            break;
        case URDOS_UI_PARAM_BYTE_CODE_LIST:
            if (n < 1u || n > URDOS_UI_BYTE_CODE_LIST_MAX) {
                return false;
            }
            memset(config->byte_codes, 0, sizeof(config->byte_codes));
            memcpy(config->byte_codes, d, n);
            break;
        case URDOS_UI_PARAM_LINKED_PULL_TAR:
            /* Clause 6.1.2.10.3.9: a "TAR value of Operational Pull Configuration Set". */
            if (n != 3u || urdos_ui_mode_of(d) != URDOS_UI_MODE_PULL) {
                return false;
            }
            config->linked = true;
            config->linked_pull_tar = d[2];
            break;
        default:
            /* URDOS_UI_PARAM_BEARER_DATA_SET: one octet, the data set's index. */
            if (n != 1u) {
                return false;
            }
            config->bearer = true;
            config->bearer_index = d[0];
            break;
        }
    }
    *code = URDOS_UI_ADM_NO_ERROR;
    return true;
}

/* Clause 6.1.2.10 Modify Configuration Data: the TAR of an operational configuration, the Parameter List. */
static void modify_configuration(urdos_card *card, const urdos_ui_config *admin, const urdos_ui_tlv *cmd, adm_result *r)
{
    key_entry kic[URDOS_UI_KEY_INDEXES];
    key_entry kid[URDOS_UI_KEY_INDEXES];
    urdos_ui_config config;
    urdos_ui_tlv list;
    urdos_ui_mode mode;
    urdos_ui_store_result s = URDOS_UI_STORE_OK;
    urdos_ui_item failed;
    uint16_t at = 3u;
    uint16_t code;
    unsigned bit;
    unsigned i;

    if (cmd->data_len < 3u || take(cmd->data, cmd->data_len, &at, URDOS_UI_TLV_PARAMETER_LIST, true, &list) != UI_PRESENT) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    /* Clause 6.1.2.10.4: "Bad TAR value", not in the range of one of the operational configuration sets. */
    mode = urdos_ui_mode_of(cmd->data);
    if (mode != URDOS_UI_MODE_PULL && mode != URDOS_UI_MODE_PUSH) {
        result(r, URDOS_UI_ADM_BAD_TAR);
        return;
    }
    /* Clause 5.3.1.1.11: the Administration Configuration's "Operational configuration modification" entry. */
    bit = (mode == URDOS_UI_MODE_PULL) ? cmd->data[2] : (unsigned)(16u + (cmd->data[2] - 0x30u));
    if (!bit_set(admin->modifiable_configs, bit)) {
        result(r, URDOS_UI_ADM_MODIFY_NOT_ALLOWED);
        return;
    }
    /* Clause 6.1.2.10.2: "If the addressed operational configuration does not exist, [it] shall be created". */
    if (!urdos_ui_config_get(card, cmd->data[2], &config)) {
        urdos_ui_config_new(&config, cmd->data[2]);
    }
    memset(kic, 0, sizeof(kic));
    memset(kid, 0, sizeof(kid));
    if (!read_parameters(list.data, list.data_len, urdos_ui_set_of(mode), &config, kic, kid, &code)) {
        result(r, code);
        return;
    }
    /* The configuration first, so that a key that does not fit leaves a configuration with the keys it had. */
    s = urdos_ui_config_put(card, &config);
    failed = URDOS_UI_ITEM_CONFIGS;
    for (i = 0u; s == URDOS_UI_STORE_OK && i < 2u * URDOS_UI_KEY_INDEXES; i++) {
        const key_entry *e = (i < URDOS_UI_KEY_INDEXES) ? &kic[i] : &kid[i - URDOS_UI_KEY_INDEXES];

        if (e->len > 0u) {
            s = urdos_ui_key_put(card, config.tar, i >= URDOS_UI_KEY_INDEXES, e->index, e->key, e->len);
            failed = URDOS_UI_ITEM_KEYS;
        }
    }
    if (s == URDOS_UI_STORE_FULL) {
        /* The memory available is that of the item that did not take it, as it stands. */
        uint8_t *buf;
        uint16_t len = 0u;

        (void)urdos_ui_item_load(card, failed, &buf, &len);
        result_store(card, r, s, failed, len);
        urdos_wipe(card->ota_octets.ui->ui_keys, sizeof(card->ota_octets.ui->ui_keys));
        return;
    }
    result_store(card, r, s, failed, 0u);
}

/* Clause 6.1.2.11 Modify Bearer Data: the data set's index, the type of bearer, the Parameter List. */
static void modify_bearer(urdos_card *card, const urdos_ui_config *admin, const urdos_ui_tlv *cmd, adm_result *r)
{
    urdos_ui_tlv list;
    urdos_ui_bearer bearer;
    uint16_t at = 2u;
    uint16_t p = 0u;

    if (cmd->data_len < 2u || take(cmd->data, cmd->data_len, &at, URDOS_UI_TLV_PARAMETER_LIST, true, &list) != UI_PRESENT
        || cmd->data[1] != URDOS_UI_BEARER_SMS_PP) {
        /* Clause 6.1.2.11.1: '01'-'7F' RFU, '80'-'FF' proprietary; only SMS-PP has its parameters. */
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    /* Clause 5.3.1.1.12: the Administration Configuration's "Bearer specific data set modification" entry. */
    if (!bit_set(admin->modifiable_bearers, cmd->data[0])) {
        result(r, URDOS_UI_ADM_MODIFY_NOT_ALLOWED);
        return;
    }
    if (!urdos_ui_bearer_get(card, cmd->data[0], &bearer)) {
        memset(&bearer, 0, sizeof(bearer));
    }
    bearer.type = cmd->data[1];
    /* Clause 6.1.2.11.4: '0B' SMS access data of '1C' octets; any other index is ignored as in 6.1.2.10.3. */
    while (p < list.data_len) {
        uint8_t index = list.data[p];
        uint16_t n = 0u;

        p = (uint16_t)(p + 1u);
        if (!urdos_ui_length_read(list.data, list.data_len, &p, &n) || (uint32_t)p + n > list.data_len) {
            result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
            return;
        }
        if (index == URDOS_UI_PARAM_SMS_ACCESS_DATA) {
            if (n != URDOS_UI_SMS_ACCESS_OCTETS) {
                result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
                return;
            }
            bearer.sms = true;
            memcpy(bearer.sms_access, &list.data[p], URDOS_UI_SMS_ACCESS_OCTETS);
        }
        p = (uint16_t)(p + n);
    }
    {
        urdos_ui_store_result s = urdos_ui_bearer_put(card, cmd->data[0], &bearer);
        uint8_t *buf;
        uint16_t len = 0u;

        if (s == URDOS_UI_STORE_FULL) {
            (void)urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &len);
        }
        result_store(card, r, s, URDOS_UI_ITEM_DATA, len);
    }
}

/* Clause 6.1.2.12 Install Plug-In: the NCI, the Plug-in Installation Data '46'. */
static void install_plug_in(urdos_card *card, const urdos_ui_tlv *cmd, adm_result *r)
{
    urdos_ui_tlv data;
    uint8_t *buf;
    uint16_t len;
    urdos_ui_record rec;
    uint16_t at = 2u;

    if (cmd->data_len < 2u || take(cmd->data, cmd->data_len, &at, URDOS_UI_TLV_PLUG_IN_INSTALLATION_DATA, true, &data) != UI_PRESENT) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &len)) {
        result(r, URDOS_UI_ADM_MEMORY_MANAGEMENT);
        return;
    }
    /*
     * "If the NCI value given in the Install Plug-in command is already used by an installed plug-in, an error": a plug-in of
     * the build is installed.
     */
    if (urdos_ui_record_find(buf, len, URDOS_UI_REC_PLUG_IN, cmd->data, 2u, &rec)
        || urdos_ui_nci_status_of((uint16_t)((cmd->data[0] << 8) | cmd->data[1])) == URDOS_UI_NCI_BUILT) {
        result(r, URDOS_UI_ADM_NCI_IN_USE);
        return;
    }
    put_record(card, r, URDOS_UI_ITEM_DATA, URDOS_UI_DATA_MOST, URDOS_UI_REC_PLUG_IN, cmd->data, 2u, NULL, 0u, data.data, data.data_len);
}

/* Clause 6.1.2.13 Remove Plug-In: two octets, the NCI. */
static void remove_plug_in(urdos_card *card, const urdos_ui_tlv *cmd, adm_result *r)
{
    if (cmd->data_len != 2u) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    /* A plug-in of the build is not taken out by an Administration Message. */
    if (urdos_ui_nci_status_of((uint16_t)((cmd->data[0] << 8) | cmd->data[1])) == URDOS_UI_NCI_BUILT) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_ALLOWED);
        return;
    }
    remove_record(card, r, URDOS_UI_ITEM_DATA, URDOS_UI_REC_PLUG_IN, cmd->data, 2u);
}

/* One ADM command: known (clause 7.2), allowed by the Administration Configuration (5.3.1.1.10), then run. */
static void run_command(urdos_card *card, const urdos_ui_config *admin, const urdos_ui_tlv *cmd, adm_result *r)
{
    result(r, URDOS_UI_ADM_NO_ERROR);
    if (urdos_ui_tlv_kind_of(cmd->tag) != URDOS_UI_KIND_COMMAND || (cmd->has_attributes && !urdos_ui_tlv_takes_attributes(cmd->tag))) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        return;
    }
    if (!bit_set(admin->adm_commands, (unsigned)(cmd->tag - URDOS_UI_TLV_INSTALL_PAGE))) {
        result(r, URDOS_UI_ADM_COMMAND_NOT_ALLOWED);
        return;
    }
    switch (cmd->tag) {
    case URDOS_UI_TLV_INSTALL_PAGE:
        install_page(card, cmd, r);
        break;
    case URDOS_UI_TLV_REMOVE_PAGE:
        remove_page(card, cmd, r);
        break;
    case URDOS_UI_TLV_CONFIGURE_ENTERING_MENU_TITLE:
        entering_menu_title(card, cmd, r);
        break;
    case URDOS_UI_TLV_CONFIGURE_MENU_TEXT:
        menu_text(card, cmd, r);
        break;
    case URDOS_UI_TLV_REMOVE_MENU_TEXT:
        remove_menu_text(card, cmd, r);
        break;
    case URDOS_UI_TLV_INSTALL_EVENT:
        install_event(card, cmd, r);
        break;
    case URDOS_UI_TLV_REMOVE_EVENT:
        remove_event(card, cmd, r);
        break;
    case URDOS_UI_TLV_MODIFY_ENVIRONMENT_VARIABLE:
        modify_variable(card, cmd, r);
        break;
    case URDOS_UI_TLV_MODIFY_WAIT_STATE_MESSAGE:
        wait_text(card, cmd, r);
        break;
    case URDOS_UI_TLV_MODIFY_CONFIGURATION_DATA:
        modify_configuration(card, admin, cmd, r);
        break;
    case URDOS_UI_TLV_MODIFY_BEARER_DATA:
        modify_bearer(card, admin, cmd, r);
        break;
    case URDOS_UI_TLV_INSTALL_PLUG_IN:
        install_plug_in(card, cmd, r);
        break;
    default:
        remove_plug_in(card, cmd, r);
        break;
    }
}

uint16_t urdos_ui_adm_request(urdos_card *card, const urdos_ui_config *admin, const uint8_t *request, uint16_t len, uint8_t *out, uint16_t cap)
{
    urdos_ui_tlv req;
    urdos_ui_tlv cmd;
    uint16_t at = 0u;
    uint16_t in = 0u;
    uint16_t results = UI_HEAD_MOST;
    uint8_t head[3];
    uint8_t n;
    adm_result r;

    if (cap < UI_HEAD_MOST + UI_RESULT_MOST || urdos_ui_tlv_next(request, len, &at, &req) != URDOS_UI_TLV_OK
        || req.tag != URDOS_UI_TLV_ADM_REQUEST) {
        return 0u;
    }
    /* Clause 6.2: the commands in order; at the first error no further one runs, and the response is sent. */
    for (;;) {
        urdos_ui_tlv_result got;

        /* The response holds the Result of each command that ran: one that would not fit is not run. */
        if ((uint32_t)results + UI_RESULT_MOST > cap) {
            break;
        }
        got = urdos_ui_tlv_next(req.data, req.data_len, &in, &cmd);
        if (got == URDOS_UI_TLV_END) {
            break;
        }
        if (got == URDOS_UI_TLV_MALFORMED) {
            result(&r, URDOS_UI_ADM_COMMAND_NOT_KNOWN);
        } else {
            run_command(card, admin, &cmd, &r);
        }
        out[results] = URDOS_UI_TLV_ADM_RESULT;
        out[results + 1u] = (uint8_t)(2u + r.extra_len);
        out[results + 2u] = (uint8_t)(r.code >> 8);
        out[results + 3u] = (uint8_t)r.code;
        memcpy(&out[results + 4u], r.extra, r.extra_len);
        results = (uint16_t)(results + 4u + r.extra_len);
        if (got == URDOS_UI_TLV_MALFORMED || r.code != URDOS_UI_ADM_NO_ERROR) {
            break;
        }
    }
    /* Clause 6.1.1: the refreshes asked for, owed once the command list is done. */
    if (req.has_attributes) {
        card->ota.ui.menu_refresh_due = card->ota.ui.menu_refresh_due || (req.attributes & 0x01u) != 0u;
        card->ota.ui.events_refresh_due = card->ota.ui.events_refresh_due || (req.attributes & 0x02u) != 0u;
    }
    /* Clause 6.2.1: '61', its length, the ADM Results. */
    n = urdos_ui_length_put((uint16_t)(results - UI_HEAD_MOST), head);
    out[UI_HEAD_MOST - 1u - n] = URDOS_UI_TLV_ADM_RESPONSE;
    memcpy(&out[UI_HEAD_MOST - n], head, n);
    memmove(out, &out[UI_HEAD_MOST - 1u - n], (size_t)(results - (UI_HEAD_MOST - 1u - n)));
    return (uint16_t)(results - (UI_HEAD_MOST - 1u - n));
}
