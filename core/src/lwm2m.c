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
 * UrdOS: the LwM2M UICC Application (core/src/lwm2m.h): the receiving application at TAR 'B2 02 03', GET DATA of the CoAP
 * request it holds and STORE DATA of the CoAP message the card sends. OMA-TS-LightweightM2M_Transport-V1_2_2-20240613-A
 * clauses 5.3.2, 5.3.2.1.2 and 5.3.2.1.3 (V1.0.2 clauses 7.2.2, 7.2.2.2 and 7.2.2.3, pages 65 to 68).
 */
#include <string.h>

#include "lwm2m.h"
#include "urdos/crypto.h"
#include "urdos/fs.h"
#include "urdos/ota.h"
#include "urdos/sd.h"
#include "urdos/wipe.h"

static const uint8_t LWM2M_TAR[3] = { URDOS_LWM2M_TAR0, URDOS_LWM2M_TAR1, URDOS_LWM2M_TAR2 };
/* Core Appendix H: the OMA RID 'A0 00 00 04 12' and the LwM2M application code '00 02'. */
static const uint8_t LWM2M_PREFIX[URDOS_LWM2M_PREFIX_LEN] = { 0xA0u, 0x00u, 0x00u, 0x04u, 0x12u, 0x00u, 0x02u };
/* Core Appendix H: "this specific code is relative to the Bootstrap data retrieval (00 00 00 00 00)". */
static const uint8_t BOOTSTRAP_CODE[URDOS_LWM2M_BOOTSTRAP_AID_LEN - URDOS_LWM2M_PREFIX_LEN] = { 0u, 0u, 0u, 0u, 0u };

/* GlobalPlatform Card Specification v2.4 (the library's v2.3.1.49 review) Tables 11-27 and 11-88: GET DATA 'CA', STORE DATA 'E2'. */
#define INS_GET_DATA 0xCAu
#define INS_STORE_DATA 0xE2u
/* Table 11-89: b8 the last block; b7 b6 the encryption information, b5 b4 the data structure, b3 b2 RFU; b1 the ISO case. */
#define P1_LAST_BLOCK 0x80u
#define P1_TAKEN_ZERO 0x7Eu
/* TS 23.040 v19 clause 9.1.2.5: an address of at most 20 digits, in 2 + 10 octets. */
#define ADDRESS_DIGITS_MAX 20u

bool urdos_lwm2m_adf(const urdos_card *card, urdos_node adf, bool *bootstrap)
{
    uint8_t name[URDOS_DF_NAME_MAX];
    size_t len;

    *bootstrap = false;
    if (card->fs == NULL || !urdos_card_has_files(card) || adf == URDOS_NODE_NONE) {
        return false;
    }
    len = urdos_fs_df_name(card->fs, adf, name);
    if (len < URDOS_LWM2M_PREFIX_LEN || len > sizeof(name) || memcmp(name, LWM2M_PREFIX, URDOS_LWM2M_PREFIX_LEN) != 0) {
        return false;
    }
    *bootstrap = len == URDOS_LWM2M_BOOTSTRAP_AID_LEN && memcmp(&name[URDOS_LWM2M_PREFIX_LEN], BOOTSTRAP_CODE, sizeof(BOOTSTRAP_CODE)) == 0;
    return true;
}

bool urdos_lwm2m_application(const urdos_card *card, const urdos_selection *sel, bool *bootstrap)
{
    *bootstrap = false;
    return sel != NULL && sel->application == URDOS_APPLICATION_NONE && urdos_lwm2m_adf(card, sel->adf, bootstrap);
}

bool urdos_lwm2m_secured(const urdos_card *card, const urdos_selection *sel)
{
    bool bootstrap = false;

    return urdos_lwm2m_application(card, sel, &bootstrap) && bootstrap;
}

bool urdos_lwm2m_domain(urdos_card *card, urdos_rfm_receiver *out)
{
    memset(out, 0, sizeof(*out));
    return card->fs != NULL && urdos_card_has_files(card) && urdos_rfm_domain_receiver_find(card->fs, LWM2M_TAR, out);
}


bool urdos_lwm2m_busy_at(const urdos_card *card, const uint8_t tar[3])
{
    return memcmp(tar, LWM2M_TAR, sizeof(LWM2M_TAR)) == 0 && card->ota.lwm2m_held != 0u;
}

/*
 * The application message of a packet that opened (Transport clause 5.3.2.1.2): "If decryption and integrity verification
 * succeed, the message contained in the SMS MUST be provided to the LwM2M Client", as data_rcv ::= <address> <coap_msg>,
 * address the TP-OA, coap_msg CoAP_TAG, a 16-bit length and the CoAP message. The Secured Data is one BER-TLV of tag '05'
 * (clause 5.3.2.1.3, LW-D2) and nothing else; anything else, and a data_rcv longer than one protected response holds
 * (URDOS_OTA_LWM2M_RCV_MAX, LW-D5), is not provided. No additional response data.
 */
static void process(const urdos_ota_receiver *self, urdos_card *card, const uint8_t *message, uint16_t len, uint8_t *answer, uint16_t cap,
                    uint16_t *answer_len)
{
    urdos_ota *ota = &card->ota;
    uint8_t *rcv = card->ota_octets.lwm2m_rcv;
    uint16_t at;
    uint16_t value_len;
    uint32_t total;

    (void)self;
    (void)answer;
    (void)cap;
    *answer_len = 0u;
    if (len < 2u || message[0] != URDOS_LWM2M_COAP_TAG) {
        return;
    }
    /* TS 101 220 v19 clause 7.1.2: a length below 128 in one octet, '81' and one octet up to 255, '82' and two. */
    if (message[1] < 0x80u) {
        value_len = message[1];
        at = 2u;
    } else if (message[1] == 0x81u && len >= 3u && message[2] >= 0x80u) {
        value_len = message[2];
        at = 3u;
    } else if (message[1] == 0x82u && len >= 4u && message[2] != 0u) {
        value_len = (uint16_t)((message[2] << 8) | message[3]);
        at = 4u;
    } else {
        return;
    }
    total = (uint32_t)ota->packet_origin_len + 3u + value_len;
    if (value_len == 0u || (uint32_t)at + value_len != len || ota->packet_origin_len == 0u || total > URDOS_OTA_LWM2M_RCV_MAX) {
        return;
    }
    memcpy(rcv, ota->packet_origin, ota->packet_origin_len);
    rcv[ota->packet_origin_len] = URDOS_LWM2M_COAP_TAG;
    rcv[ota->packet_origin_len + 1u] = (uint8_t)(value_len >> 8);
    rcv[ota->packet_origin_len + 2u] = (uint8_t)value_len;
    memcpy(&rcv[ota->packet_origin_len + 3u], &message[at], value_len);
    ota->lwm2m_held = (uint16_t)total;
    ota->lwm2m_dirty = true;
}

bool urdos_lwm2m_receiver_find(urdos_card *card, const uint8_t tar[3], urdos_rfm_receiver *out)
{
    uint8_t min;

    if (memcmp(tar, LWM2M_TAR, sizeof(LWM2M_TAR)) != 0 || !urdos_lwm2m_domain(card, out)) {
        return false;
    }
    /*
     * The domain's own SCP80 key sets and counters, never an ascendant's (urdos_rfm_domain_receiver_find would open the
     * packet with the closest one that has keys, the MNO-SD's): the LwM2M Server holds these keys (LW-D6). Without its
     * own, the application takes the TAR and opens nothing.
     */
    if (out->key_domain != out->instance.sd) {
        out->key_domain = URDOS_RFM_NO_KEY_DOMAIN;
    }
    /*
     * The domain's Minimum SPI1, each field raised to Transport clause 5.3.2.1.3's: the checksum field (b2 b1) at least
     * CC, ciphering (b3), the counter field (b5 b4) at least "higher" (TS 102 226 v19 clause 8.2.1.3.2.4.2 compares field
     * by field, core/src/ota.c level_sufficient).
     */
    min = (out->base.msl_len == 2u) ? out->base.msl[1] : 0u;
    if ((min & 0x03u) < (URDOS_LWM2M_MIN_SPI1 & 0x03u)) {
        min = (uint8_t)((min & (uint8_t)~0x03u) | (URDOS_LWM2M_MIN_SPI1 & 0x03u));
    }
    min = (uint8_t)(min | (URDOS_LWM2M_MIN_SPI1 & 0x04u));
    if ((min & 0x18u) < (URDOS_LWM2M_MIN_SPI1 & 0x18u)) {
        min = (uint8_t)((min & (uint8_t)~0x18u) | (URDOS_LWM2M_MIN_SPI1 & 0x18u));
    }
    out->base.msl_len = 2u;
    out->base.msl[0] = 0x01u;
    out->base.msl[1] = min;
    out->base.process = process;
    return true;
}

/* Transport clause 5.3.2: "MUST NOT respond with an error message secured using the correct parameters and keys" (LW-D3). */
bool urdos_lwm2m_silent(const urdos_ota_receiver *receiver)
{
    return receiver != NULL && receiver->process == process;
}

bool urdos_lwm2m_busy(const urdos_ota_receiver *receiver, const urdos_card *card)
{
    return urdos_lwm2m_silent(receiver) && card->ota.lwm2m_held != 0u;
}

/*
 * GET DATA (GPCS v2.4 clause 11.3, Table 11-27): P1 '00' and P2 the tag of the object, '05' (LW-D2); data_rcv whole, or
 * '6A 88' with none waiting (Table 11-30 "Referenced data not found"). The request is the client's once it is handed
 * over: the response of a command inside the SCP03 session goes out after '61 XX' whole, and outside it with an Le that
 * takes it all; one answered '6C XX' stays (the client sends the command again). Its octets go after the command held.
 */
urdos_sw urdos_lwm2m_get_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    uint16_t held = card->ota.lwm2m_held;
    urdos_scp03 *scp;
    uint16_t le;
    bool wrapped;

    if (cmd->p1 != 0x00u || cmd->p2 != URDOS_LWM2M_COAP_TAG) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data_len != 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (held == 0u) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    memcpy(resp->buf, card->ota_octets.lwm2m_rcv, held);
    resp->len = held;
    scp = urdos_domain_session_of(card, card->channel);
    wrapped = scp != NULL && (urdos_scp03_level(scp) & URDOS_SCP03_C_MAC) != 0u;
    le = (!cmd->has_p3 || cmd->p3 == 0u) ? 256u : cmd->p3;
    if (wrapped || le <= held) {
        card->ota.lwm2m_held = 0u;
    }
    return URDOS_SW_OK;
}

/* The first key version, 1 to 15, whose KIc and KID are AES keys the packet can use (TS 102 225 v19 Annex A; LW-D6). */
static bool sending_keys(urdos_card *card, const urdos_rfm_receiver *store, urdos_ota_keys *keys, uint8_t *version)
{
    uint8_t v;

    for (v = 1u; v <= 0x0Fu; v++) {
        memset(keys, 0, sizeof(*keys));
        /* Its SPI and KIc / KID name AES, so a triple DES key set is not one it sends with. */
        if (store->base.keys != NULL && store->base.keys(&store->base, card, v, keys) && !keys->kic_tdea && !keys->kid_tdea &&
            (keys->kic_len == 16u || keys->kic_len == 24u || keys->kic_len == 32u) &&
            (keys->kid_len == 16u || keys->kid_len == 24u || keys->kid_len == 32u) && (keys->cc_len == 4u || keys->cc_len == 8u)) {
            *version = v;
            return true;
        }
    }
    urdos_wipe(keys, sizeof(*keys));
    return false;
}

/*
 * "the Smartcard will be in charge to prepare (encryption / concatenation) the CoAP message before sending it
 * as a SMS Secure Packet ([ETSI 102 223] SEND_SMS command)" (Transport clause 5.3.2.1.2): a Command Packet
 * (clause 5.3.2.1.3: "MUST be used for both CoAP Request and Response message") to the TP-DA the client gave,
 * in one SM or concatenated (TS 31.115 v19 clauses 4.2 and 4.3), by SEND SHORT MESSAGE once the slot is free
 * (core/src/ota.c urdos_ota_issue_owed). Its counter is the key set's, one higher, written in this command. The
 * packet is made and owed by core/src/ota.c urdos_ota_send_packet, the one home of a packet the card sends:
 * secured data '05' L CoAP, SPI URDOS_LWM2M_SPI1/2, KIc and KID the key version with AES, the TAR 'B2 02 03',
 * SMS-SUBMIT first octet '41' (no TP-VP), no Service Centre address. `data` is the STORE DATA staging buffer,
 * the TP-DA then the CoAP message; the secured data is made in it, over the TP-DA once that is copied out.
 */
static urdos_sw send_message(urdos_card *card, uint8_t *data, uint16_t len)
{
    static const uint8_t blocked[URDOS_OTA_COUNTER] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
    urdos_ota *ota = &card->ota;
    urdos_rfm_receiver store;
    urdos_ota_outgoing o;
    uint8_t *counter = o.counter;
    uint8_t version = 0u;
    uint16_t da_len;
    uint16_t coap_len;
    uint16_t length_octets;
    uint16_t at;
    int i;

    /* TS 23.040 v19 clause 9.1.2.5: Address-Length in useful semi-octets, Type-of-Address, the digits; then the CoAP message. */
    if (len < 2u || data[0] > ADDRESS_DIGITS_MAX) {
        return URDOS_SW_INCORRECT_DATA;
    }
    da_len = (uint16_t)(2u + (data[0] + 1u) / 2u);
    if (da_len > sizeof(ota->submit_da) || da_len >= len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* The response buffer and the slot are a Proof of Receipt's while one waits, and a terminal without SEND SHORT MESSAGE gets none. */
    if (ota->submit_owed || ota->owed_head < ota->owed_count || !urdos_terminal_offers(card, 4u, 2u)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    memset(&o, 0, sizeof(o));
    if (!urdos_lwm2m_receiver_find(card, LWM2M_TAR, &store) || !sending_keys(card, &store, &o.keys, &version)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (store.base.counter == NULL || store.base.set_counter == NULL || !store.base.counter(&store.base, card, version, counter)) {
        urdos_wipe(&o, sizeof(o));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* TS 102 225 v19 clause 5.1.4: "When the counter value reaches its maximum value the counter is blocked." */
    if (memcmp(counter, blocked, URDOS_OTA_COUNTER) == 0) {
        urdos_wipe(&o, sizeof(o));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    for (i = (int)URDOS_OTA_COUNTER - 1; i >= 0; i--) {
        counter[i]++;
        if (counter[i] != 0u) {
            break;
        }
    }
    o.spi1 = URDOS_LWM2M_SPI1;
    o.spi2 = URDOS_LWM2M_SPI2;
    o.kic = (uint8_t)(((unsigned)version << 4) | URDOS_LWM2M_AES);
    o.kid = o.kic;
    memcpy(o.tar, LWM2M_TAR, sizeof(LWM2M_TAR));
    memcpy(o.da, data, da_len);
    o.da_len = (uint8_t)da_len;
    o.pid = URDOS_LWM2M_PID;
    o.dcs = URDOS_LWM2M_DCS;
    o.first = 0x41u;
    /* The secured data '05' L CoAP (BER length, as the request's, Transport clause 5.3.2.1.3), its header where the TP-DA ends. */
    coap_len = (uint16_t)(len - da_len);
    length_octets = (coap_len < 0x80u) ? 1u : ((coap_len <= 0xFFu) ? 2u : 3u);
    if (1u + length_octets > da_len) {
        uint16_t shift = (uint16_t)(1u + length_octets - da_len);

        if ((uint32_t)len + shift > URDOS_OTA_LWM2M_STORE_MAX) {
            urdos_wipe(&o, sizeof(o));
            return URDOS_SW_INCORRECT_DATA;
        }
        memmove(&data[da_len + shift], &data[da_len], coap_len);
        da_len = (uint16_t)(da_len + shift);
    }
    at = (uint16_t)(da_len - 1u - length_octets);
    data[at] = URDOS_LWM2M_COAP_TAG;
    if (length_octets == 1u) {
        data[at + 1u] = (uint8_t)coap_len;
    } else if (length_octets == 2u) {
        data[at + 1u] = 0x81u;
        data[at + 2u] = (uint8_t)coap_len;
    } else {
        data[at + 1u] = 0x82u;
        data[at + 2u] = (uint8_t)(coap_len >> 8);
        data[at + 3u] = (uint8_t)coap_len;
    }
    if (!urdos_ota_send_packet(card, &o, &data[at], (uint16_t)(1u + length_octets + coap_len))) {
        urdos_wipe(&o, sizeof(o));
        return URDOS_SW_INCORRECT_DATA;
    }
    urdos_wipe(&o.keys, sizeof(o.keys));
    if (!store.base.set_counter(&store.base, card, version, counter)) {
        urdos_wipe(card->ota_octets.response, ota->submit_len);
        ota->submit_owed = false;
        ota->submit_command = false;
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    ota->owed_count = 0u;
    ota->owed_head = 0u;
    ota->submit_at = URDOS_OTA_SUBMIT_LAST;
    return URDOS_SW_OK;
}

/*
 * STORE DATA (GPCS v2.4 clause 11.11, Tables 11-88 and 11-89): "the LwM2M Client prepares a data containing the right TP-DA
 * to use, concatenated with the CoAP message and MUST provide that data to the LwM2M UICC Application in using the
 * [GLOBALPLATFORM] STORE-DATA command" (Transport clause 5.3.2.1.2). Blocks numbered from '00' (P2), the last with P1 b8;
 * P1 b7 to b2 zero (no encryption information: inside the SCP03 session C-DECRYPTION has already deciphered the data; no
 * structure information); P1 b1 either. A block out of sequence drops what came before it.
 */
urdos_sw urdos_lwm2m_store_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_ota *ota = &card->ota;
    uint8_t *staged = card->ota_octets.lwm2m_store;
    urdos_sw sw;

    (void)resp;
    if ((cmd->p1 & P1_TAKEN_ZERO) != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->p2 == 0x00u) {
        ota->lwm2m_staged = 0u;
        ota->lwm2m_block = 0u;
    } else if (cmd->p2 != ota->lwm2m_block || ota->lwm2m_staged == 0u) {
        ota->lwm2m_staged = 0u;
        ota->lwm2m_block = 0u;
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data_len == 0u) {
        ota->lwm2m_staged = 0u;
        ota->lwm2m_block = 0u;
        return URDOS_SW_WRONG_LENGTH;
    }
    if ((uint32_t)ota->lwm2m_staged + cmd->data_len > URDOS_OTA_LWM2M_STORE_MAX ||
        ((cmd->p1 & P1_LAST_BLOCK) == 0u && cmd->p2 == 0xFFu)) {
        ota->lwm2m_staged = 0u;
        ota->lwm2m_block = 0u;
        return URDOS_SW_INCORRECT_DATA;
    }
    memcpy(&staged[ota->lwm2m_staged], cmd->data, cmd->data_len);
    ota->lwm2m_staged = (uint16_t)(ota->lwm2m_staged + cmd->data_len);
    ota->lwm2m_block = (uint8_t)(cmd->p2 + 1u);
    ota->lwm2m_dirty = true;
    if ((cmd->p1 & P1_LAST_BLOCK) == 0u) {
        return URDOS_SW_OK;
    }
    sw = send_message(card, staged, ota->lwm2m_staged);
    ota->lwm2m_staged = 0u;
    ota->lwm2m_block = 0u;
    return sw;
}

bool urdos_lwm2m_route(urdos_card *card, const urdos_command *cmd, int *index, urdos_cmd_impl *impl)
{
    urdos_cla cla = urdos_cla_decode(cmd->cla);
    bool bootstrap = false;

    if (cla.group != URDOS_CLA_GROUP_PROPRIETARY || cla.secure_messaging || !urdos_lwm2m_application(card, &card->sel, &bootstrap)) {
        return false;
    }
    if (cmd->ins == INS_GET_DATA) {
        impl->handler = urdos_lwm2m_get_data;
        impl->p3_use = (uint8_t)URDOS_P3_IS_LE;
        *index = (int)URDOS_CMD_COUNT;
        return true;
    }
    if (cmd->ins == INS_STORE_DATA) {
        impl->handler = urdos_lwm2m_store_data;
        impl->p3_use = (uint8_t)URDOS_P3_IS_LC;
        *index = (int)URDOS_CMD_STORE_DATA;
        return true;
    }
    if (bootstrap && cmd->ins == URDOS_SCP03_INS_INITIALIZE_UPDATE) {
        impl->handler = urdos_lwm2m_initialize_update;
        impl->p3_use = (uint8_t)URDOS_P3_IS_LC;
        *index = (int)URDOS_CMD_INITIALIZE_UPDATE;
        return true;
    }
    return false;
}

/* The octets nothing owes any more: the request once handed over, the blocks once sent or dropped. */
static void wipe_unowed(urdos_card *card)
{
    urdos_ota *ota = &card->ota;

    if (ota->lwm2m_held == 0u) {
        urdos_wipe(card->ota_octets.lwm2m_rcv, sizeof(card->ota_octets.lwm2m_rcv));
    }
    urdos_wipe(&card->ota_octets.lwm2m_store[ota->lwm2m_staged], sizeof(card->ota_octets.lwm2m_store) - ota->lwm2m_staged);
    ota->lwm2m_dirty = ota->lwm2m_held != 0u || ota->lwm2m_staged != 0u;
}

void urdos_lwm2m_held(urdos_card *card)
{
    if (card->ota.lwm2m_dirty) {
        wipe_unowed(card);
    }
}

void urdos_lwm2m_restored(urdos_card *card)
{
    /* The flag went back with the rest of urdos_ota: what the failed command wrote is wiped whatever it says. */
    wipe_unowed(card);
}
