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
 * UrdOS: the access rule applications on the card's interfaces (GPD_SPE_013 v1.1.0.10, "SEAC"): the ARA-M selected by
 * its AID and read by GET DATA (chapter 4, pages 31 to 48, the Device Interface), and every ARA managed by STORE DATA
 * through its security domain after INSTALL [for personalization] (chapter 5, pages 49 to 64, the Remote Management
 * Interface). The rules themselves are core/src/ara_store.c's; this file holds what one card session knows (urdos_card.ara).
 */
#include <string.h>

#include "ara_card.h"
#include "ara_internal.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"

#define INS_GET_DATA 0xCAu
#define INS_STORE_DATA 0xE2u
/* SEAC Table 4-1: P1 P2 of GET DATA. */
#define P1P2_ALL 0xFF40u
#define P1P2_SPECIFIC 0xFF50u
#define P1P2_REFRESH 0xDF20u
#define P1P2_NEXT 0xFF60u
#define P1P2_CONFIG 0xDF21u
/* SEAC Table 5-1: P1 of STORE DATA, b8 the last block, b5 b4 '10' BER-TLV, b1 a case 4 command. */
#define P1_LAST_BLOCK 0x80u
#define P1_STRUCTURE 0x18u
#define P1_BER_TLV 0x10u
#define P1_CASE_4 0x01u
#define P1_OTHER 0x66u
#define CLA_PROPRIETARY 0x80u
#define SW_UNKNOWN_DISCARDED ((urdos_sw)0x6382u)
#define SW_DO_NOT_SUPPORTED ((urdos_sw)0x6981u)
#define TAG_BLOCK 0xE7u
#define TAG_STORE 0xF0u
#define TAG_DELETE 0xF1u
#define TAG_UPDATE_TAG 0xF2u
#define TAG_GET 0xF3u
#define TAG_GET_ALL 0xF4u
#define TAG_GET_NEXT 0xF5u
#define TAG_GET_CLIENTS 0xF6u
#define TAG_REGISTER 0xF7u
#define TAG_GET_CONFIG 0xF8u

_Static_assert(URDOS_ARA_CHANNELS == URDOS_CHANNELS_MAX, "a retrieval per logical channel");

static const uint8_t VERSION[3] = { URDOS_ARA_VERSION_MAJOR, URDOS_ARA_VERSION_MINOR, URDOS_ARA_VERSION_PATCH };
static const uint8_t VERSION_1_0[3] = { 0x01u, 0x00u, 0x00u };

static bool card_random(void *ctx, uint8_t *out, size_t len)
{
    return urdos_card_random((urdos_card *)ctx, out, len) == URDOS_SW_OK;
}

/*
 * The OS ARA-M's sources: the file system of the profile enabled on this card's logical
 * interface (card->fs; with several enabled profiles each interface has its own card and
 * answers its own profile's rules, (2)), and the platform's, where the ISD-A's ARA-Cs are.
 */
static urdos_ara_env env_of(urdos_card *card)
{
    urdos_ara_env env;

    env.fs = urdos_card_has_files(card) ? card->fs : NULL;
    env.platform = (card->platform != NULL) ? &card->platform->fs : NULL;
    env.random = card_random;
    env.ctx = card;
    env.scratch = card->ara.scratch;
    env.tag = &card->ara.tag;
    return env;
}

urdos_ara_env urdos_ara_card_env(urdos_card *card)
{
    return env_of(card);
}

/* A write of the store that failed half way: the command's transaction is not committed. */
static urdos_sw kept(urdos_card *card, urdos_sw sw)
{
    if (sw == URDOS_SW_EXEC_MEMORY_PROBLEM) {
        urdos_tx_doom(urdos_card_tx(card));
    }
    return sw;
}

void urdos_ara_clear(urdos_card *card)
{
    memset(&card->ara, 0, sizeof(card->ara));
}

void urdos_ara_undo(urdos_card *card)
{
    uint8_t i;

    for (i = 0u; i < URDOS_ARA_CHANNELS; i++) {
        card->ara.channel[i].mode = 0u;
    }
    memset(&card->ara.remote, 0, sizeof(card->ara.remote));
}

bool urdos_ara_selected(const urdos_selection *sel)
{
    return sel->application == (uint8_t)URDOS_APPLICATION_ARA;
}

/* ---- SELECT ---- */

urdos_sw urdos_ara_select(urdos_card *card, const urdos_command *cmd, urdos_response *resp, bool *mine)
{
    static const uint8_t ARA_M_AID[URDOS_ARA_M_AID_LEN] = URDOS_ARA_M_AID;
    urdos_ara_env env = env_of(card);
    urdos_ara_channel *ch;
    urdos_ara a;
    uint8_t index = URDOS_ARA_M;
    bool ara_m;

    *mine = false;
    /* The AID whole, P2 '00' (GPCS v2.4 clause 11.9.2.2, first or only occurrence). Anything else is the file system's. */
    if (cmd->p2 != 0x00u || cmd->data_len < URDOS_ARA_AID_MIN || cmd->data_len > URDOS_ARA_AID_MAX) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    /*
     * The OS ARA-M answers at SEAC's AID (clause 2.1, page 18) on every card, whether or not a
     * profile installs an instance of it, and in any life cycle state of that instance. An ARA-C of
     * the enabled profile or of the ISD-A by its own AID, SELECTABLE and not LOCKED: SEAC clause 4
     * (page 31), "The ARA-M is not accessible (e.g. not installed, not selectable, or locked)".
     */
    ara_m = cmd->data_len == URDOS_ARA_M_AID_LEN && memcmp(cmd->data, ARA_M_AID, URDOS_ARA_M_AID_LEN) == 0;
    if (!ara_m && (!urdos_ara_locate(&env, cmd->data, cmd->data_len, &index) || !urdos_ara_read_at(&env, index, &a))) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    *mine = true;
    /* GPCS v2.4 Table 11-84, as core/src/domain.c answers a domain of the name that is not selectable: the selection stays. */
    if (!ara_m && ((a.life_cycle & URDOS_ARA_LOCKED_BIT) != 0u || (a.life_cycle & URDOS_ARA_SELECTABLE) != URDOS_ARA_SELECTABLE)) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    /* File Control Information as GPCS v2.4 Table 11-82 gives an application's: '6F' with the AID in '84'. */
    resp->buf[0] = 0x6Fu;
    resp->buf[1] = (uint8_t)(2u + cmd->data_len);
    resp->buf[2] = 0x84u;
    resp->buf[3] = (uint8_t)cmd->data_len;
    memcpy(&resp->buf[4], cmd->data, cmd->data_len);
    resp->len = (uint16_t)(4u + cmd->data_len);
    if (card->isdr.collecting && card->isdr.channel == card->channel) {
        urdos_isdr_clear(card);
    }
    urdos_domain_session_end(card, card->channel);
    card->sel.application = (uint8_t)URDOS_APPLICATION_ARA;
    card->sel.domain = index;
    card->sel.domain_platform = false;
    /* SEAC clause 4.4.1.2 (page 47): what the ACE on this channel is is learnt again from the next command. */
    ch = &card->ara.channel[card->channel];
    memset(ch, 0, sizeof(*ch));
    ch->fresh = ara_m;
    return URDOS_SW_OK;
}

/* ---- the Device Interface: GET DATA (SEAC clause 4.1) ---- */

/* A configuration into the list of Table 5-14, once, at most five. */
static void note_config(urdos_card *card, const uint8_t version[3])
{
    uint8_t i;

    for (i = 0u; i < card->ara.config_count; i++) {
        if (memcmp(card->ara.configs[i], version, 3u) == 0) {
            return;
        }
    }
    if (card->ara.config_count < URDOS_ARA_CONFIGS_MAX) {
        memcpy(card->ara.configs[card->ara.config_count], version, 3u);
        card->ara.config_count++;
    }
}

/* Clause 4.4.1.4 (page 48): an ACE below v1.2.0 is not given rules with SHA-256 DeviceAppIDs. */
static bool sha256_for(const urdos_ara_channel *ch)
{
    return memcmp(ch->version, VERSION, 3u) >= 0;
}

/* The status for a retrieval the rules changed under: '69 84', '69 85' to an ACE of v1.0 (clause 4.4.1.4). */
static urdos_sw changed_sw(const urdos_ara_channel *ch)
{
    return (memcmp(ch->version, VERSION_1_0, 3u) == 0) ? URDOS_SW_CONDITIONS_NOT_SATISFIED : URDOS_SW_REFERENCED_DATA_INVALIDATED;
}

static uint16_t le_of(const urdos_command *cmd, bool case_4)
{
    /* Le '00' asks for 256 octets; a case 4 command's P3 is its Lc, and its response goes out by GET RESPONSE. */
    return (case_4 || !cmd->has_p3 || cmd->p3 == 0u) ? (uint16_t)URDOS_RESPONSE_MAX : cmd->p3;
}

/*
 * A response from `ch->offset`: what Le asks for at most, the retrieval over once its last octet went. `case_2`: the data
 * goes out under TS 102 221 v18.4 clause 7.3.1.1.5.1, where a Le above what is there is answered '6C XX' and "the
 * terminal shall resend the previous command header" with P3 XX: the part is kept, and a [Next] with that P3 right after
 * gives it again. Under T = 1 (core/src/iso_t1.c) the same part is fetched by GET RESPONSE and nothing comes again.
 */
static urdos_sw window(urdos_card *card, urdos_ara_channel *ch, const urdos_ara_query *q, uint16_t le, bool case_2, urdos_response *resp)
{
    urdos_ara_env env = env_of(card);
    uint16_t got = 0u;
    uint32_t total = 0u;
    uint32_t from = ch->offset;
    urdos_sw sw = urdos_ara_response(&env, q, ch->offset, resp->buf, le, &got, &total);

    if (sw != URDOS_SW_OK) {
        ch->mode = 0u;
        return kept(card, sw);
    }
    if (ch->offset != 0u && total != ch->total) {
        ch->mode = 0u;
        return changed_sw(ch);
    }
    if (case_2 && got < le) {
        ch->again_mode = ch->mode;
        ch->again_len = got;
        ch->again_offset = from;
    }
    ch->total = total;
    ch->offset += got;
    resp->len = got;
    if (ch->offset >= ch->total) {
        ch->mode = 0u;
    }
    return URDOS_SW_OK;
}

static urdos_sw get_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_ara_channel *ch = &card->ara.channel[card->channel];
    urdos_ara_env env = env_of(card);
    uint16_t p1p2 = (uint16_t)(((uint16_t)cmd->p1 << 8) | cmd->p2);
    bool fresh = ch->fresh;
    uint16_t again = ch->again_len;
    uint8_t tag[URDOS_ARA_TAG_LEN];
    urdos_ara_query q;
    urdos_sw sw;

    ch->fresh = false;
    ch->again_len = 0u;
    memset(&q, 0, sizeof(q));
    /* Clause 4.1 (page 31): the Device Interface is the ARA-M's; an ARA-C answers no GET DATA. */
    if (card->sel.domain != URDOS_ARA_M) {
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    switch (p1p2) {
    case P1P2_ALL:
    case P1P2_SPECIFIC: {
        size_t at = 0u;
        uint32_t t;
        const uint8_t *v = NULL;
        size_t vl = 0u;

        if (p1p2 == P1P2_ALL ? cmd->data_len != 0u : cmd->data_len == 0u) {
            return URDOS_SW_WRONG_LENGTH;
        }
        if (p1p2 == P1P2_SPECIFIC) {
            /* Clause 4.1.1.2: "a REF-DO must be included in the Data field" ('E1'), whole and alone. */
            if (!urdos_ara_tlv(cmd->data, cmd->data_len, &at, &t, &v, &vl) || t != 0xE1u || at != cmd->data_len || vl > URDOS_ARA_REF_DO_MAX ||
                !urdos_ara_ref_do_valid(v, vl)) {
                return URDOS_SW_INCORRECT_DATA;
            }
            memcpy(card->ara.specific, v, vl);
            card->ara.specific_len = (uint8_t)vl;
            card->ara.specific_channel = card->channel;
        }
        sw = urdos_ara_refresh_tag(&env, tag);
        if (sw != URDOS_SW_OK) {
            return kept(card, sw);
        }
        ch->mode = (uint8_t)((p1p2 == P1P2_ALL) ? URDOS_ARA_ALL : URDOS_ARA_SPECIFIC);
        memcpy(ch->tag, tag, sizeof(tag));
        ch->offset = 0u;
        ch->total = 0u;
        q.what = (urdos_ara_what)ch->mode;
        q.sha256 = sha256_for(ch);
        q.dodf2 = q.sha256;
        q.ref_do = card->ara.specific;
        q.ref_do_len = card->ara.specific_len;
        /* Clause 4.4.1.4: SHA-256 rules held back from an older ACE only for "an empty DeviceAppID-REF-DO". */
        if (p1p2 == P1P2_SPECIFIC && vl >= 2u && v[vl - 1u] != 0x00u) {
            q.sha256 = true;
        }
        return window(card, ch, &q, le_of(cmd, p1p2 == P1P2_SPECIFIC), false, resp);
    }
    case P1P2_NEXT:
        if (cmd->data_len != 0u) {
            return URDOS_SW_WRONG_LENGTH;
        }
        /* Clause 4.1.1.1 (page 34): "A GET DATA [Next] command must be rejected by the ARA-M with SW '69 85' if the data retrieval process did not start with a GET DATA [All]". */
        if (ch->mode == 0u && again != 0u && cmd->has_p3 && cmd->p3 == again) {
            /* The header again after '6C XX' (window). */
            ch->mode = ch->again_mode;
            ch->offset = ch->again_offset;
        }
        if (ch->mode == 0u) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (ch->mode == (uint8_t)URDOS_ARA_SPECIFIC && card->ara.specific_channel != card->channel) {
            ch->mode = 0u;
            return changed_sw(ch);
        }
        sw = urdos_ara_refresh_tag(&env, tag);
        if (sw != URDOS_SW_OK) {
            ch->mode = 0u;
            return kept(card, sw);
        }
        /* Page 39: "If an access rule has been updated during the access rule retrieval process ... reject any GET DATA [Next] command with SW '69 84'". */
        if (memcmp(tag, ch->tag, sizeof(tag)) != 0) {
            ch->mode = 0u;
            return changed_sw(ch);
        }
        q.what = (urdos_ara_what)ch->mode;
        q.sha256 = sha256_for(ch);
        q.dodf2 = q.sha256;
        q.ref_do = card->ara.specific;
        q.ref_do_len = card->ara.specific_len;
        if (ch->mode == (uint8_t)URDOS_ARA_SPECIFIC && card->ara.specific_len >= 2u && card->ara.specific[card->ara.specific_len - 1u] != 0x00u) {
            q.sha256 = true;
        }
        return window(card, ch, &q, le_of(cmd, false), true, resp);
    case P1P2_REFRESH:
        if (cmd->data_len != 0u) {
            return URDOS_SW_WRONG_LENGTH;
        }
        sw = urdos_ara_refresh_tag(&env, tag);
        if (sw != URDOS_SW_OK) {
            return kept(card, sw);
        }
        /* Table 4-4: 'DF 20', 8, RefreshTag. */
        resp->buf[0] = 0xDFu;
        resp->buf[1] = 0x20u;
        resp->buf[2] = URDOS_ARA_TAG_LEN;
        memcpy(&resp->buf[3], tag, sizeof(tag));
        resp->len = (uint16_t)(3u + URDOS_ARA_TAG_LEN);
        return URDOS_SW_OK;
    case P1P2_CONFIG: {
        size_t at = 0u;
        size_t in = 0u;
        uint32_t t;
        const uint8_t *v;
        size_t vl;
        const uint8_t *x;
        size_t xl;
        bool have = false;

        /* Page 34: "rejected by the ARA-M with SW '69 85' if not received just after the SELECT command". */
        if (!fresh) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        /* Table 6-11: Device-Config-DO 'E4' with a Device-Interface-Version-DO 'E6' of three octets (Table 6-12). */
        if (cmd->data_len == 0u || !urdos_ara_tlv(cmd->data, cmd->data_len, &at, &t, &v, &vl) || t != 0xE4u || at != cmd->data_len) {
            return URDOS_SW_INCORRECT_DATA;
        }
        while (in < vl) {
            if (!urdos_ara_tlv(v, vl, &in, &t, &x, &xl)) {
                return URDOS_SW_INCORRECT_DATA;
            }
            if (t == 0xE6u) {
                if (have || xl != 3u) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                memcpy(ch->version, x, 3u);
                have = true;
            }
        }
        if (!have) {
            return URDOS_SW_INCORRECT_DATA;
        }
        ch->told = true;
        note_config(card, ch->version);
        /* Table 4-5: 'DF 21', the ARAM-Config-DO 'E5' with the version of the Device Interface this card implements. */
        resp->buf[0] = 0xDFu;
        resp->buf[1] = 0x21u;
        resp->buf[2] = 0x07u;
        resp->buf[3] = 0xE5u;
        resp->buf[4] = 0x05u;
        resp->buf[5] = 0xE6u;
        resp->buf[6] = 0x03u;
        memcpy(&resp->buf[7], VERSION, sizeof(VERSION));
        resp->len = 10u;
        return URDOS_SW_OK;
    }
    default:
        return URDOS_SW_INCORRECT_P1P2;
    }
}

/*
 * SEAC clause 5 (page 50): "This command can be sent directly to the ARA or through its security domain, using the
 * standard GlobalPlatform INSTALL [for personalization] command". On the device's channel there is no secure
 * channel of the ARA's own to authenticate a sender: STORE DATA sent directly is refused with Table 5-15's '69 82'.
 */
static urdos_sw store_direct(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    (void)cmd;
    (void)resp;
    card->ara.channel[card->channel].fresh = false;
    return URDOS_SW_SECURITY_NOT_SATISFIED;
}

/* Tables 4-6 and 5-15: "Invalid instruction" for every other instruction of the class. */
static urdos_sw other(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    (void)cmd;
    (void)resp;
    card->ara.channel[card->channel].fresh = false;
    return URDOS_SW_INS_NOT_SUPPORTED;
}

bool urdos_ara_route(urdos_card *card, const urdos_command *cmd, bool runtime, int *index, urdos_cmd_impl *impl)
{
    urdos_cla cla = urdos_cla_decode(cmd->cla);
    urdos_ara_channel *ch;
    uint16_t p1p2 = (uint16_t)(((uint16_t)cmd->p1 << 8) | cmd->p2);

    if (!urdos_ara_selected(&card->sel) || runtime || cla.group != URDOS_CLA_GROUP_PROPRIETARY || cla.secure_messaging) {
        return false;
    }
    ch = &card->ara.channel[card->channel];
    /* Clause 4.4.1.2 (page 47): no GET DATA [Config] right after the SELECT, an ACE of v1.0 (and its configuration, page 62). */
    if (ch->fresh && !(cmd->ins == INS_GET_DATA && p1p2 == P1P2_CONFIG)) {
        memcpy(ch->version, VERSION_1_0, 3u);
        note_config(card, VERSION_1_0);
    }
    *index = (int)URDOS_CMD_COUNT;
    if (cmd->ins == INS_GET_DATA) {
        impl->handler = get_data;
        impl->p3_use = (uint8_t)((p1p2 == P1P2_SPECIFIC || p1p2 == P1P2_CONFIG) ? URDOS_P3_IS_LC : URDOS_P3_IS_LE);
    } else if (cmd->ins == INS_STORE_DATA) {
        impl->handler = store_direct;
        impl->p3_use = (uint8_t)URDOS_P3_IS_LC;
    } else {
        impl->handler = other;
        impl->p3_use = (uint8_t)URDOS_P3_IS_LC;
    }
    return true;
}

bool urdos_ara_p3_is_le(uint8_t ins, uint8_t p1, uint8_t p2)
{
    uint16_t p1p2 = (uint16_t)(((uint16_t)p1 << 8) | p2);

    return ins == INS_GET_DATA && p1p2 != P1P2_SPECIFIC && p1p2 != P1P2_CONFIG;
}

/* ---- the Remote Management Interface: STORE DATA through the domain (SEAC clause 5.1) ---- */

bool urdos_ara_perso_target(urdos_card *card, const uint8_t *aid, size_t aid_len, uint8_t domain, bool platform, uint8_t *index, urdos_sw *refusal)
{
    urdos_ara_env env = env_of(card);
    urdos_fs *fs = platform ? env.platform : env.fs;
    urdos_ara a;
    uint8_t place = 0u;

    *refusal = URDOS_SW_OK;
    /*
     * An application of the domain's own file system: the profile's for a domain of the profile, the
     * platform's for the ISD-A. The OS ARA-M is no profile's and is personalised by none: its AID
     * names the profile's ARA-M instance alone, '6A 88' through the caller when the profile has none.
     */
    if (!urdos_ara_find(fs, aid, aid_len, &place) || !urdos_ara_read(fs, place, &a)) {
        return false;
    }
    *index = (uint8_t)(platform ? (URDOS_ARA_ON_PLATFORM | place) : place);
    /* CIC v2.1 clause 5.8.8.1: "If the specified Application is not associated with the Security Domain processing this command, '6985'". */
    if (a.sd != domain) {
        *refusal = URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    return true;
}

void urdos_ara_perso_begin(urdos_card *card, uint8_t index)
{
    urdos_ara_remote *r = &card->ara.remote;

    /* Page 54: a rule's parts are dropped when "No subsequent STORE DATA command is received" in their session; with Block-DO they wait (page 74). */
    if (r->storing && (!r->store_block || r->app != index)) {
        r->storing = false;
    }
    if (r->app != index) {
        r->get_what = 0u;
    }
}

/* Table 6-13: a Block-DO's offset and length. */
static bool block_of(const uint8_t *v, size_t vl, uint16_t *offset, uint8_t *len)
{
    if (vl != 3u) {
        return false;
    }
    *offset = (uint16_t)(((uint16_t)v[0] << 8) | v[1]);
    *len = v[2];
    return true;
}

/* A rule whole: stored, or the Register's AIDs registered. */
static urdos_sw complete(urdos_card *card, urdos_ara_remote *r)
{
    urdos_ara_env env = env_of(card);
    urdos_sw sw;

    r->storing = false;
    sw = (r->store_tag == TAG_STORE) ? urdos_ara_store_rule(&env, r->app, r->rule, r->store_total)
                                     : urdos_ara_register(&env, r->rule, r->store_total);
    return kept(card, sw);
}

/* The part of a response a retrieval sends next: the Block-DO's or what the room holds. */
static urdos_sw get_window(urdos_card *card, const urdos_sd_call *call, urdos_ara_remote *r, uint32_t offset, uint16_t len,
                           urdos_response *resp)
{
    urdos_ara_env env = env_of(card);
    urdos_ara_query q;
    uint16_t got = 0u;
    uint32_t total = 0u;
    uint16_t room = (call->response_room < URDOS_RESPONSE_MAX) ? call->response_room : (uint16_t)URDOS_RESPONSE_MAX;
    urdos_sw sw;

    memset(&q, 0, sizeof(q));
    q.what = (urdos_ara_what)r->get_what;
    q.app = r->get_app;
    q.sha256 = true;
    q.dodf2 = true;
    q.configs = r->rule;
    q.configs_len = 0u;
    if (q.what == URDOS_ARA_CONFIGS) {
        uint8_t i;

        /* Table 5-14: each configuration a Device-Config-DO, 'E4' with its 'E6'. */
        for (i = 0u; i < card->ara.config_count; i++) {
            uint8_t *d = &r->rule[7u * i];

            d[0] = 0xE4u;
            d[1] = 0x05u;
            d[2] = 0xE6u;
            d[3] = 0x03u;
            memcpy(&d[4], card->ara.configs[i], 3u);
        }
        q.configs_len = 7u * (size_t)card->ara.config_count;
    }
    if (len > room) {
        len = room;
    }
    sw = urdos_ara_response(&env, &q, offset, resp->buf, len, &got, &total);
    if (sw != URDOS_SW_OK) {
        r->get_what = 0u;
        return kept(card, sw);
    }
    if (offset != 0u && total != r->get_total) {
        r->get_what = 0u;
        return URDOS_SW_REFERENCED_DATA_INVALIDATED;
    }
    r->get_total = total;
    r->get_last_offset = offset;
    r->get_offset = offset + got;
    resp->len = got;
    return URDOS_SW_OK;
}

/* Table 5-1: the Command_Types of a case 4 command, which answer. */
static bool answers(uint8_t tag)
{
    return tag == TAG_GET || tag == TAG_GET_ALL || tag == TAG_GET_NEXT || tag == TAG_GET_CLIENTS || tag == TAG_GET_CONFIG;
}

static urdos_sw remote(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp, bool *ends)
{
    urdos_ara_remote *r = &card->ara.remote;
    urdos_ara_env env = env_of(card);
    uint8_t app = card->load.perso.target;
    bool last = (cmd->p1 & P1_LAST_BLOCK) != 0u;
    bool case_4 = (cmd->p1 & P1_CASE_4) != 0u;
    bool has_block = false;
    uint16_t b_offset = 0u;
    uint8_t b_len = 0u;
    size_t at = 0u;
    uint32_t tag = 0u;
    const uint8_t *v = NULL;
    size_t vl = 0u;
    urdos_ara a;
    urdos_sw sw;

    *ends = last;
    if (!urdos_ara_read_at(&env, app, &a)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Table 5-1: "Only CLA '80' is applicable with SCP80 and SCP81". */
    if ((cmd->cla & CLA_PROPRIETARY) == 0u || (call->transport != URDOS_SD_BY_SCP03 && cmd->cla != CLA_PROPRIETARY)) {
        return URDOS_SW_CLA_NOT_SUPPORTED;
    }
    /* GPCS v2.4 Table 11-2: STORE DATA in a Secure Channel session at AUTHENTICATED with C-MAC, as for an applet (sd_metadata.c). */
    if ((call->level & URDOS_SCP03_C_MAC) == 0u || (call->level & URDOS_SCP03_AUTHENTICATED) == 0u) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    if ((cmd->p1 & P1_STRUCTURE) != P1_BER_TLV || (cmd->p1 & P1_OTHER) != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data_len == 0u || cmd->data == NULL) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* Clause 5.1.1 (page 50): "the ARA shall terminate an already running STORE DATA session on a given interface if a STORE DATA command is received on another interface". */
    if (r->active && (r->transport != (uint8_t)call->transport || r->app != app)) {
        memset(r, 0, sizeof(*r));
    }
    r->active = true;
    r->transport = (uint8_t)call->transport;
    r->app = app;
    /* The rest of a rule, or of a Register's AIDs, that a first command began (page 54; Table 5-7). */
    if (r->storing) {
        const uint8_t *part = cmd->data;
        size_t part_len = cmd->data_len;

        if (r->store_block) {
            /* Page 74: "all the following STORE DATA () shall include a Block-DO, otherwise the ARA shall return SW '69 85'". */
            if (!urdos_ara_tlv(cmd->data, cmd->data_len, &at, &tag, &v, &vl) || tag != TAG_BLOCK) {
                r->storing = false;
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
            if (!block_of(v, vl, &b_offset, &b_len)) {
                r->storing = false;
                return URDOS_SW_INCORRECT_DATA;
            }
            part = &cmd->data[at];
            part_len = cmd->data_len - at;
            /* The first command again: its part follows the command data object's tag and the full length (Table 5-2). */
            if (b_offset == 0u && part_len >= 2u && part[0] == r->store_tag) {
                size_t k = (part[1] == 0x81u) ? 3u : (part[1] == 0x82u) ? 4u : 2u;

                if (k > part_len) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                part = &part[k];
                part_len -= k;
            }
            /* "the ARA shall not reject a repetition of the previous command". */
            if (b_offset == r->store_last_offset && b_len == r->store_last_len && b_offset + b_len == r->store_got) {
                if (part_len != b_len || memcmp(&r->rule[b_offset], part, part_len) != 0) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                *ends = false;
                return URDOS_SW_OK;
            }
            /* "If the offset is not equal to the (offset + length) of the previous command ... '6A 80'"; "If the length is not equal to the length of the part ... '6A 80'". */
            if (b_offset != r->store_got || b_len != part_len) {
                return URDOS_SW_INCORRECT_DATA;
            }
        }
        if (part_len > (size_t)(r->store_total - r->store_got)) {
            r->storing = false;
            return URDOS_SW_INCORRECT_DATA;
        }
        memcpy(&r->rule[r->store_got], part, part_len);
        r->store_last_offset = r->store_got;
        r->store_last_len = (uint16_t)part_len;
        r->store_got = (uint16_t)(r->store_got + part_len);
        if (r->store_got == r->store_total) {
            return complete(card, r);
        }
        /* Page 54: "P1 is set to 'last block' in a subsequent STORE DATA command before all the value bytes ... have been received": dropped. */
        if (last && !r->store_block) {
            r->storing = false;
            return URDOS_SW_INCORRECT_DATA;
        }
        *ends = last;
        return URDOS_SW_OK;
    }
    /* A first command: a Block-DO perhaps (Table 5-1, "Block-DO | Command_Type"), then one command data object. */
    if (!urdos_ara_tlv(cmd->data, cmd->data_len, &at, &tag, &v, &vl) && cmd->data[0] != TAG_STORE && cmd->data[0] != TAG_REGISTER) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (tag == TAG_BLOCK && at != 0u) {
        has_block = true;
        if (!block_of(v, vl, &b_offset, &b_len)) {
            return URDOS_SW_INCORRECT_DATA;
        }
    } else {
        at = 0u;
    }
    if (at >= cmd->data_len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    {
        uint8_t first = cmd->data[at];
        size_t head = at;

        /* Table 5-1: b1 of P1, 0 for the four that answer nothing, 1 for the five that answer. */
        if (first >= TAG_STORE && first <= TAG_GET_CONFIG && answers(first) != case_4) {
            return URDOS_SW_INCORRECT_P1P2;
        }
        /* Page 63: "If any other STORE DATA ... includes a Block-DO, the ARA-M/ARA-C shall reject the STORE DATA command with the SW '69 85'". */
        if (has_block && first != TAG_STORE && first != TAG_GET && first != TAG_GET_ALL && first != TAG_GET_NEXT) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        /* The four the ARA-M alone processes (pages 57, 58, 59, 60): an ARA-C does not support them (Table 5-15 '69 81'). */
        if (a.kind != URDOS_ARA_KIND_M && (first == TAG_GET_ALL || first == TAG_GET_CLIENTS || first == TAG_REGISTER || first == TAG_GET_CONFIG)) {
            return SW_DO_NOT_SUPPORTED;
        }
        if (first == TAG_STORE || first == TAG_REGISTER) {
            /* Tables 5-2 and 5-7: "n is the full length of all value bytes even if not all value bytes are present". */
            size_t n;
            size_t k = head + 1u;

            if (k >= cmd->data_len) {
                return URDOS_SW_INCORRECT_DATA;
            }
            n = cmd->data[k++];
            if (n == 0x81u && k < cmd->data_len) {
                n = cmd->data[k++];
            } else if (n == 0x82u && k + 1u < cmd->data_len) {
                n = ((size_t)cmd->data[k] << 8) | cmd->data[k + 1u];
                k += 2u;
            } else if (n >= 0x80u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            if (n > URDOS_ARA_RULE_MAX) {
                return URDOS_SW_NOT_ENOUGH_MEMORY;
            }
            if (cmd->data_len - k > n) {
                return URDOS_SW_INCORRECT_DATA;
            }
            /* Page 74: "For a Block-DO included in the initial STORE DATA (Command-Store-REF-AR-DO), the offset must be set to 0"; its length that of the part. */
            if (has_block && (b_offset != 0u || b_len != cmd->data_len - k)) {
                return URDOS_SW_INCORRECT_DATA;
            }
            r->storing = true;
            r->store_tag = first;
            r->store_block = has_block;
            r->store_total = (uint16_t)n;
            r->store_got = (uint16_t)(cmd->data_len - k);
            r->store_last_offset = 0u;
            r->store_last_len = r->store_got;
            memcpy(r->rule, &cmd->data[k], r->store_got);
            if (r->store_got == r->store_total) {
                return complete(card, r);
            }
            if (last && !has_block) {
                r->storing = false;
                return URDOS_SW_INCORRECT_DATA;
            }
            *ends = last;
            return URDOS_SW_OK;
        }
        at = head;
        if (!urdos_ara_tlv(cmd->data, cmd->data_len, &at, &tag, &v, &vl) || at != cmd->data_len) {
            return URDOS_SW_INCORRECT_DATA;
        }
        switch (first) {
        case TAG_DELETE:
            sw = urdos_ara_delete_rules(&env, app, v, vl);
            return kept(card, sw);
        case TAG_UPDATE_TAG:
            if (vl != 0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            return kept(card, urdos_ara_update_tag(&env));
        case TAG_GET:
        case TAG_GET_ALL:
        case TAG_GET_CLIENTS:
        case TAG_GET_CONFIG: {
            uint8_t target = app;
            uint8_t t[URDOS_ARA_TAG_LEN];

            if (first == TAG_GET && vl != 0u) {
                size_t in = 0u;
                uint32_t at2;
                const uint8_t *aid;
                size_t aid_len;
                urdos_ara c;

                /* Table 5-8: an AID-REF-DO only to the ARA-M, "the AID of an ARA-C already registered to the ARA-M". */
                if (a.kind != URDOS_ARA_KIND_M || !urdos_ara_tlv(v, vl, &in, &at2, &aid, &aid_len) || at2 != 0x4Fu || in != vl) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                if (!urdos_ara_locate(&env, aid, aid_len, &target) || !urdos_ara_read_at(&env, target, &c) || c.kind != URDOS_ARA_KIND_C ||
                    !c.registered) {
                    return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
                }
            } else if (first != TAG_GET && vl != 0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            /* Page 74: "The offset in a Block-DO included in a STORE DATA (Command-Get-All) or STORE DATA (Command-Get) must be set to 0". */
            if (has_block && b_offset != 0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            memset(t, 0, sizeof(t));
            sw = urdos_ara_refresh_tag(&env, t);
            if (sw != URDOS_SW_OK && sw != URDOS_SW_REFERENCED_DATA_NOT_FOUND) {
                return kept(card, sw);
            }
            r->get_what = (uint8_t)((first == TAG_GET)           ? URDOS_ARA_OWN
                                    : (first == TAG_GET_ALL)     ? URDOS_ARA_ALL
                                    : (first == TAG_GET_CLIENTS) ? URDOS_ARA_CLIENTS
                                                                 : URDOS_ARA_CONFIGS);
            r->get_app = target;
            r->get_block = has_block;
            r->get_total = 0u;
            memcpy(r->get_tag, t, sizeof(t));
            return get_window(card, call, r, 0u, has_block ? b_len : (uint16_t)URDOS_RESPONSE_MAX, resp);
        }
        case TAG_GET_NEXT: {
            uint8_t t[URDOS_ARA_TAG_LEN];
            uint32_t offset = r->get_offset;
            uint16_t len = (uint16_t)URDOS_RESPONSE_MAX;

            if (vl != 0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            /* Page 59: "If the data retrieval process did not start with a Command-Get ... rejected with SW '69 85'". */
            if (r->get_what == 0u) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
            /* Page 74: a retrieval begun with a Block-DO goes on with one, "otherwise the ARA shall return SW '69 85'". */
            if (r->get_block != has_block) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
            if (has_block) {
                /* "If the offset ... is not equal to the (offset + length) of the previous command ... '6A 80'", a repetition taken; past the whole, '6A 80'. */
                if ((b_offset != r->get_offset && b_offset != r->get_last_offset) || b_offset > r->get_total) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                offset = b_offset;
                len = b_len;
            }
            memset(t, 0, sizeof(t));
            sw = urdos_ara_refresh_tag(&env, t);
            if (sw != URDOS_SW_OK && sw != URDOS_SW_REFERENCED_DATA_NOT_FOUND) {
                return kept(card, sw);
            }
            /* Page 59: "If an access rule has been updated during the access rule retrieval process ... reject the STORE DATA (Command-Get-Next) command with SW '69 84'". */
            if (memcmp(t, r->get_tag, sizeof(t)) != 0) {
                r->get_what = 0u;
                return URDOS_SW_REFERENCED_DATA_INVALIDATED;
            }
            return get_window(card, call, r, offset, len, resp);
        }
        default:
            /* An undefined tag in the place of the Command_Type (Table 5-1). */
            return URDOS_SW_INCORRECT_DATA;
        }
    }
}

urdos_sw urdos_ara_store_data(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    bool ends = true;
    urdos_sw sw;

    resp->len = 0u;
    sw = remote(card, call, cmd, resp, &ends);
    if (sw != URDOS_SW_OK && sw != SW_UNKNOWN_DISCARDED) {
        resp->len = 0u;
    }
    /* GPCS v2.4 clause 11.11.1: the personalization session ends with its last block, or a refusal. */
    if (ends || (sw != URDOS_SW_OK && sw != SW_UNKNOWN_DISCARDED)) {
        urdos_sd_personalization_end(card);
    }
    return sw;
}
