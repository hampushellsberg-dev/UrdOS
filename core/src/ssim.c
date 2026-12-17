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
 * UrdOS: the SSIM of 3GPP TS 31.105 v19.2 with EAP-AKA' (IETF RFC 9048).
 * What a profile gives it and how the card tells one: urdos/ssim.h.
 */
#include <string.h>

#include "internal.h"
#include "urdos/ssim.h"

/* The RID of 3GPP's applications (TS 101 220 v19.0 Annex E) and the application code after it. */
static const uint8_t SSIM_RID[] = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x87u };

bool urdos_ssim_is(const urdos_fs *fs, urdos_node adf)
{
    uint8_t name[URDOS_DF_NAME_MAX];
    size_t len = urdos_fs_df_name(fs, adf, name);

    return len >= sizeof(SSIM_RID) + 2u && memcmp(name, SSIM_RID, sizeof(SSIM_RID)) == 0 &&
           (((uint16_t)name[sizeof(SSIM_RID)] << 8) | name[sizeof(SSIM_RID) + 1u]) == URDOS_SSIM_APP_CODE;
}

size_t urdos_ssim_eap_encode(bool name_given, const uint8_t *name, uint8_t name_len, const uint8_t *kdfs, uint8_t kdf_count,
                             uint8_t out[URDOS_SSIM_EAP_OBJECT_MAX])
{
    size_t at = 0;

    if (kdf_count > URDOS_SSIM_KDFS_MAX || name_len > URDOS_SSIM_NAME_MAX) {
        return 0;
    }
    out[at++] = name_given ? URDOS_SSIM_NAME_GIVEN : 0u;
    out[at++] = kdf_count;
    memcpy(&out[at], kdfs, kdf_count);
    at += kdf_count;
    out[at++] = name_len;
    memcpy(&out[at], name, name_len);
    at += name_len;
    return at;
}

/* ---- the SSIM's EAP-AKA' (RFC 9048 on RFC 4187; the method is core/src/eap_aka.c's) ---- */

#include "urdos/wipe.h"

/* The files of the SSIM (TS 31.105 v19.2 clause 4.2). */
#define FID_EAPID 0x6F01u
#define FID_NSSAI 0x6F02u
#define FID_EAPSTATUS 0x6F03u
#define TAG_EAP_ID 0x80u
/* Table 4.2.4-2: the authentication status. */
#define STATUS_AUTHENTICATING 0x01u
#define STATUS_AUTHENTICATED 0x02u
#define STATUS_HELD 0x03u
/* TCA v3.4.1 clause 8.4.2: keyDerivationFunctions "DEFAULT {'01'}". */
static const uint8_t KDF_DEFAULT_LIST[] = { 0x01u };

void urdos_ssim_end(urdos_ssim_session *session)
{
    urdos_wipe(session, sizeof(*session));
}

/* The SSIM's EAP ID (EF EAPID, TS 31.105 clause 4.2.2: the TLV '80'): "EAP Identity is provided by the SSIM application". */
static bool eap_id(const urdos_fs *fs, urdos_node adf, uint8_t *out, uint8_t *out_len)
{
    urdos_node ef = urdos_fs_child(fs, adf, FID_EAPID);
    urdos_file_info info;
    uint8_t content[2u + URDOS_SSIM_IDENTITY_MAX];
    size_t len;

    if (ef == URDOS_NODE_NONE || !urdos_fs_info(fs, ef, &info) || info.size < 2u) {
        return false;
    }
    len = (info.size < sizeof(content)) ? info.size : sizeof(content);
    if (!urdos_fs_read(fs, ef, 0u, content, len) || content[0] != TAG_EAP_ID || content[1] >= 0x80u || (size_t)content[1] + 2u > len) {
        return false;
    }
    memcpy(out, &content[2], content[1]);
    *out_len = content[1];
    return true;
}

/* The record of EF NSSAI an S-NSSAI is in, counted from 1; 0 when the SSIM does not support it. */
static uint8_t snssai_record(const urdos_fs *fs, urdos_node adf, const uint8_t snssai[URDOS_SSIM_SNSSAI_LEN])
{
    urdos_node ef = urdos_fs_child(fs, adf, FID_NSSAI);
    urdos_file_info info;
    uint8_t record[URDOS_SSIM_SNSSAI_LEN];

    if (ef == URDOS_NODE_NONE || !urdos_fs_info(fs, ef, &info) || info.record_length != URDOS_SSIM_SNSSAI_LEN) {
        return 0u;
    }
    for (uint8_t number = 1u; number <= info.record_count; number++) {
        if (urdos_fs_read_record(fs, ef, number, record) && memcmp(record, snssai, sizeof(record)) == 0) {
            return number;
        }
    }
    return 0u;
}

/* EF EAPSTATUS: "the same number of records as EFNSSAI", each the S-NSSAI and its status (Table 4.2.4-1). */
static bool set_status(urdos_fs *fs, urdos_node adf, uint8_t number, const uint8_t snssai[URDOS_SSIM_SNSSAI_LEN], uint8_t status)
{
    urdos_node ef = urdos_fs_child(fs, adf, FID_EAPSTATUS);
    urdos_file_info info;
    uint8_t record[URDOS_SSIM_SNSSAI_LEN + 1u];

    if (ef == URDOS_NODE_NONE || !urdos_fs_info(fs, ef, &info) || info.record_length != sizeof(record) || number > info.record_count) {
        return false;
    }
    memcpy(record, snssai, URDOS_SSIM_SNSSAI_LEN);
    record[URDOS_SSIM_SNSSAI_LEN] = status;
    return urdos_fs_write(fs, ef, (uint32_t)(number - 1u) * info.record_length, record, sizeof(record));
}

/* The SSIM's EAP-AKA' parameters (urdos/ssim.h): the KDFs it takes and the network name, if the profile gave one. */
typedef struct {
    uint8_t kdfs[URDOS_SSIM_KDFS_MAX];
    uint8_t kdf_count;
    bool name_given;
    uint8_t name_len;
    uint8_t name[URDOS_SSIM_NAME_MAX];
} ssim_parameters;

static bool parameters_of(const urdos_fs *fs, urdos_node adf, ssim_parameters *p)
{
    urdos_object object = urdos_fs_object_find(fs, URDOS_OBJECT_SSIM_EAP, adf);
    urdos_object_info info;
    uint8_t raw[URDOS_SSIM_EAP_OBJECT_MAX];

    memset(p, 0, sizeof(*p));
    if (object == URDOS_OBJECT_NONE || !urdos_fs_object_info(fs, object, &info) || info.size < 3u || info.size > sizeof(raw) ||
        !urdos_fs_object_read(fs, object, raw, info.size) || raw[1] > URDOS_SSIM_KDFS_MAX || 3u + raw[1] > info.size ||
        3u + (size_t)raw[1] + raw[2u + raw[1]] != info.size) {
        return false;
    }
    p->name_given = (raw[0] & URDOS_SSIM_NAME_GIVEN) != 0u;
    p->kdf_count = raw[1];
    memcpy(p->kdfs, &raw[2], raw[1]);
    p->name_len = raw[2u + raw[1]];
    memcpy(p->name, &raw[3u + raw[1]], p->name_len);
    return true;
}

/* What the method asks of the SSIM. */
typedef struct {
    urdos_card *card;
    urdos_node adf;
    uint8_t record;
    const uint8_t *snssai;
} ssim_context;

/* The permanent identity only: TS 31.105 has no file for a pseudonym or a fast re-authentication identity. */
static bool ssim_identity(void *ctx, urdos_eap_identity_kind kind, uint8_t *out, uint8_t *len)
{
    const ssim_context *x = ctx;

    return kind == URDOS_EAP_ID_PERMANENT && eap_id(x->card->fs, x->adf, out, len);
}

/* Nothing of AT_ENCR_DATA is kept: "the peer MAY ignore the AT_ENCR_DATA attribute and always use the permanent identity" (RFC 4187 clause 4.1.1.8). */
static uint16_t ssim_keep(void *ctx, const urdos_eap_kept *kept)
{
    (void)ctx;
    (void)kept;
    return URDOS_SW_OK;
}

/* "The SSIM application maintains the EAP authentication status" (clause 7.2.1): "Authenticating" once a challenge is answered. */
static uint16_t ssim_progress(void *ctx, urdos_eap_progress stage)
{
    const ssim_context *x = ctx;

    if (stage != URDOS_EAP_ANSWERED) {
        return URDOS_SW_OK;
    }
    return set_status(x->card->fs, x->adf, x->record, x->snssai, STATUS_AUTHENTICATING) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

uint16_t urdos_ssim_eap(urdos_card *card, urdos_node adf, const uint8_t *in, size_t in_len, uint8_t *out, size_t max, size_t *out_len)
{
    urdos_ssim_session *s = &card->ssim;
    ssim_parameters p;
    ssim_context x;
    urdos_eap_peer peer;
    uint8_t keys[2u * URDOS_EAP_MSK_LEN];
    urdos_eap_end end = URDOS_EAP_GOES_ON;
    size_t n = 0;
    uint16_t sw;

    *out_len = 0;
    if (max < URDOS_SSIM_SNSSAI_LEN + 8u + 4u + URDOS_SSIM_IDENTITY_MAX + 4u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* Table 7.2.2-3: the S-NSSAI, then the EAP packet. */
    if (in_len < URDOS_SSIM_SNSSAI_LEN + 4u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    x.card = card;
    x.adf = adf;
    x.snssai = in;
    x.record = snssai_record(card->fs, adf, in);
    if (x.record == 0u) {
        /* "the SSIM application that supports the S-NSSAI requiring the NSSAA procedure": this one does not. */
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Each S-NSSAI's NSSAA procedure is its own EAP conversation; another SSIM's, or a DF EAP's, ends this one. */
    if (!s->open || s->adf != adf || s->df != URDOS_NODE_NONE || memcmp(s->snssai, in, URDOS_SSIM_SNSSAI_LEN) != 0) {
        urdos_eap_conversation_end(&s->eap);
        s->open = true;
        s->adf = adf;
        s->df = URDOS_NODE_NONE;
        memcpy(s->snssai, in, URDOS_SSIM_SNSSAI_LEN);
    }
    if (!parameters_of(card->fs, adf, &p)) {
        memcpy(p.kdfs, KDF_DEFAULT_LIST, sizeof(KDF_DEFAULT_LIST));
        p.kdf_count = (uint8_t)sizeof(KDF_DEFAULT_LIST);
    }
    memset(&peer, 0, sizeof(peer));
    peer.card = card;
    peer.adf = adf;
    peer.method = URDOS_EAP_TYPE_AKA_PRIME;
    peer.kdfs = p.kdfs;
    peer.kdf_count = p.kdf_count;
    /* "If "networkName" is provided in the Profile, the SSIM shall check its value during the authentication sequence" (TCA v3.4.1 clause 8.4.2). */
    peer.name_given = p.name_given;
    peer.name = p.name;
    peer.name_len = p.name_len;
    peer.identity = ssim_identity;
    peer.keep = ssim_keep;
    peer.progress = ssim_progress;
    peer.ctx = &x;
    sw = urdos_eap_take(&peer, &s->eap, &in[URDOS_SSIM_SNSSAI_LEN], in_len - URDOS_SSIM_SNSSAI_LEN, &out[URDOS_SSIM_SNSSAI_LEN],
                        max - URDOS_SSIM_SNSSAI_LEN, &n, &end, keys);
    /* TS 31.105 exports no key: the MSK and EMSK go with the conversation. */
    urdos_wipe(keys, sizeof(keys));
    if (end != URDOS_EAP_GOES_ON) {
        /* EAP-Success: "Authenticated"; EAP-Failure: '98 62', "Authentication error (EAP Failure Packet received)" (Table 7.1.1-1), "Held". */
        if (!set_status(card->fs, adf, x.record, in, (end == URDOS_EAP_SUCCEEDED) ? STATUS_AUTHENTICATED : STATUS_HELD)) {
            sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        urdos_eap_conversation_end(&s->eap);
    }
    if (sw == URDOS_SW_OK && n != 0u) {
        memcpy(out, in, URDOS_SSIM_SNSSAI_LEN);
        *out_len = URDOS_SSIM_SNSSAI_LEN + n;
    }
    return sw;
}

/* ---- AUTHENTICATE with the odd instruction code (TS 31.105 v19.2 clause 7.2; TS 102 221 v18.4 clause 11.1.16) ---- */

/* Table 11.18a: b8 b7 b6 of P1. */
#define P1_FIRST_DATA 0x80u
#define P1_NEXT_DATA 0x00u
#define P1_RETRANSMIT_DATA 0x40u
#define P1_FIRST_RESPONSE 0xA0u
#define P1_NEXT_RESPONSE 0x20u
#define P1_RETRANSMIT_RESPONSE 0x60u
#define P1_BLOCK 0xE0u
/* "'53' for not structured data" (Table 7.2.2-3). */
#define TAG_ENCAPSULATED 0x53u
enum { CHAIN_NONE = 0, CHAIN_RECEIVING, CHAIN_RECEIVED, CHAIN_SENDING };
#define OBJECT_CONTENT_MAX 255u
_Static_assert(4u + OBJECT_CONTENT_MAX <= URDOS_SSIM_DATA_MAX, "the response object fits the work buffer");

/* "the current directory is the ... ADF or any subdirectory under this ADF": the selected ADF, from the current DF up. */
static bool inside_ssim(const urdos_card *card, urdos_node adf)
{
    urdos_node at = card->sel.df;
    urdos_file_info info;

    for (unsigned depth = 0u; depth <= card->fs->node_count; depth++) {
        if (at == adf) {
            return true;
        }
        if (!urdos_fs_info(card->fs, at, &info) || info.kind != URDOS_FILE_DF) {
            return false;
        }
        at = info.parent;
    }
    return false;
}

/* The '53' object's header: its tag and a length of one to four octets (TS 102 221 v18.4 clause 11.3), its content's length. */
static bool object_header(const uint8_t *data, size_t len, size_t *header, size_t *content)
{
    size_t count;
    size_t value = 0;

    if (len < 2u || data[0] != TAG_ENCAPSULATED) {
        return false;
    }
    if (data[1] < 0x80u) {
        *header = 2u;
        *content = data[1];
        return true;
    }
    count = data[1] & 0x7Fu;
    if (count == 0u || count > 3u || len < 2u + count) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        value = (value << 8) | data[2u + i];
    }
    *header = 2u + count;
    *content = value;
    return true;
}

/* The next block of the response object, as long as Le lets it be. */
static urdos_sw send_block(urdos_ssim_session *s, const urdos_command *cmd, urdos_response *resp)
{
    size_t le = (cmd->has_p3 && cmd->p3 != 0u) ? cmd->p3 : 256u;
    size_t n = s->len - s->at;

    if (n > le) {
        n = le;
    }
    if (n > URDOS_RESPONSE_MAX) {
        n = URDOS_RESPONSE_MAX;
    }
    memcpy(resp->buf, &s->data[s->at], n);
    resp->len = (uint16_t)n;
    s->at = (uint16_t)(s->at + n);
    s->last = (uint16_t)n;
    if (s->at < s->len) {
        /* "As long as the UICC has not sent all segments of the authentication response data ... '62 F1'". */
        return URDOS_SW_WARN_MORE_DATA;
    }
    s->phase = CHAIN_NONE;
    return URDOS_SW_OK;
}

urdos_sw urdos_ssim_authenticate(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_ssim_session *s = &card->ssim;
    urdos_node adf = card->sel.adf;
    uint8_t block = (uint8_t)(cmd->p1 & P1_BLOCK);
    size_t header = 0;
    size_t content = 0;
    uint8_t out[URDOS_SSIM_DATA_MAX];
    size_t out_len = 0;
    urdos_node df = URDOS_NODE_NONE;
    uint8_t type = 0;
    bool eap_df = urdos_eap_df_current(card, &df, &type);
    urdos_sw sw;

    /*
     * "cannot be executable unless this SSIM application is initialised" (clause 7.2.1); a DF EAP of TS 102 310 v9.1, "the
     * current directory is a DFEAP corresponding to a specific EAP method" (clause 6.1.1), one this card has a client of.
     */
    if (eap_df ? !urdos_eap_method_built(type)
               : (!urdos_card_has_files(card) || adf == URDOS_NODE_NONE || !urdos_ssim_is(card->fs, adf) || !inside_ssim(card, adf))) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * P1 'XXX0 0000': "The algorithm is known from EAP packets"; P2 '00' (Tables 7.2.2-1 and 7.2.2-2). For EAP Authenticate
     * P1 is TS 102 221's (Table 11.18a, the same bits) and P2 '00' as no application defines a reference (Table 6.1).
     */
    if ((cmd->p1 & 0x1Fu) != 0u || cmd->p2 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* "The SSIM application shall use a global key reference as PIN1" (clause 6.1); a DF EAP's application, its own PIN. */
    if (!urdos_naa_user_verified(card, adf)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    switch (block) {
    case P1_RETRANSMIT_DATA:
        if (s->phase != CHAIN_RECEIVING && s->phase != CHAIN_RECEIVED) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        /* The last block again: what it brought is taken back first; the first block again is a first block. */
        s->len = (uint16_t)(s->len - s->last);
        if (s->len != 0u) {
            s->phase = CHAIN_RECEIVING;
            block = P1_NEXT_DATA;
        } else {
            block = P1_FIRST_DATA;
        }
        break;
    case P1_RETRANSMIT_RESPONSE:
        if ((s->phase != CHAIN_SENDING && !(s->phase == CHAIN_NONE && s->len != 0u)) || s->at < s->last) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        s->at = (uint16_t)(s->at - s->last);
        s->phase = CHAIN_SENDING;
        return send_block(s, cmd, resp);
    default:
        break;
    }
    if (block == P1_FIRST_DATA || block == P1_NEXT_DATA) {
        if (block == P1_FIRST_DATA) {
            s->phase = CHAIN_NONE;
            s->len = 0u;
            if (!object_header(cmd->data, cmd->data_len, &header, &content)) {
                return URDOS_SW_WRONG_LENGTH;
            }
            /* What the SSIM can gather: an EAP-AKA' packet with the longest network name it keeps, and more. */
            if (header + content > sizeof(s->data)) {
                return URDOS_SW_EXEC_MEMORY_UNCHANGED;
            }
            s->want = (uint16_t)(header + content);
        } else if (s->phase != CHAIN_RECEIVING) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (cmd->data_len == 0u || cmd->data_len > s->want - s->len) {
            s->phase = CHAIN_NONE;
            return URDOS_SW_WRONG_LENGTH;
        }
        memcpy(&s->data[s->len], cmd->data, cmd->data_len);
        s->len = (uint16_t)(s->len + cmd->data_len);
        s->last = cmd->data_len;
        s->phase = (s->len == s->want) ? CHAIN_RECEIVED : CHAIN_RECEIVING;
        /* '63 F1' until every segment is there, then '62 F3' (TS 102 221 v18.4 clause 11.1.16.1). */
        return (s->phase == CHAIN_RECEIVED) ? URDOS_SW_WARN_RESPONSE_AVAILABLE : URDOS_SW_WARN_MORE_EXPECTED;
    }
    if (cmd->data_len != 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (block == P1_NEXT_RESPONSE) {
        return (s->phase == CHAIN_SENDING) ? send_block(s, cmd, resp) : URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (block != P1_FIRST_RESPONSE) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* "When the UICC receives this first AUTHENTICATE APDU with P1 indicating "First block of authentication response data", it shall perform the command". */
    if (s->phase != CHAIN_RECEIVED || !object_header(s->data, s->len, &header, &content)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* At most the 255 octets of content a length of '81 XX' gives the response object. */
    sw = eap_df ? (urdos_sw)urdos_eap_packet(card, &s->data[header], content, &out[4], OBJECT_CONTENT_MAX, &out_len)
                : (urdos_sw)urdos_ssim_eap(card, adf, &s->data[header], content, &out[4], OBJECT_CONTENT_MAX, &out_len);
    if (sw != URDOS_SW_OK) {
        s->phase = CHAIN_NONE;
        s->len = 0u;
        urdos_wipe(out, sizeof(out));
        return sw;
    }
    /* The response object: '53', its length, the S-NSSAI (an SSIM's) and the EAP packet, or nothing ('53 00'). */
    s->data[0] = TAG_ENCAPSULATED;
    if (out_len < 0x80u) {
        s->data[1] = (uint8_t)out_len;
        header = 2u;
    } else {
        s->data[1] = 0x81u;
        s->data[2] = (uint8_t)out_len;
        header = 3u;
    }
    memcpy(&s->data[header], &out[4], out_len);
    urdos_wipe(out, sizeof(out));
    s->len = (uint16_t)(header + out_len);
    s->at = 0u;
    s->phase = CHAIN_SENDING;
    return send_block(s, cmd, resp);
}
