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
 * UrdOS: the UICC EAP client of ETSI TS 102 310 v9.1: EAP Authenticate in a DF EAP of an
 * application, the DF and its method named in the application's EF DIR record, the method
 * one of core/src/eap_aka.c's, the files of clause 7 kept as the conversation goes. What a
 * profile installs it from: PE-EAP (TCA v3.4.1 clause 8.3.4.7, Annex A 9.8); urdos/eap.h.
 */
#include <string.h>

#include "internal.h"
#include "urdos/eap.h"
#include "urdos/wipe.h"

/*
 * EF EAPKEYS gets the EMSK beside the MSK when this is 1. RFC 3748 clause 7.10 keeps the EMSK on
 * the peer ("MUST NOT be transported to, or shared with, additional parties"); TS 102 310 lists
 * its tag '81'. Off by default: the MSK alone.
 */
#define URDOS_EAP_EMSK_EXPORT 0
/* The EF DIR record and the files of a DF EAP read here: at most a record's 255 octets, an identity's room. */
#define RECORD_MAX 255u
#define TAG_APPLICATION 0x61u
#define TAG_AID 0x4Fu
#define TAG_DISCRETIONARY 0x73u
#define TAG_EAP_DATA 0xA0u
#define TAG_TYPES 0x80u
#define TAG_DFS 0x81u
#define TAG_LABEL 0x82u
/* An expanded type in the supported types list: Type 254, Vendor-Id (3) and Vendor-Type (4) (RFC 3748 clause 5.7). */
#define EXPANDED_LEN 8u
#define FILL 0xFFu

bool urdos_eap_method_built(uint8_t type)
{
    return type == URDOS_EAP_TYPE_AKA || type == URDOS_EAP_TYPE_AKA_PRIME;
}

/* One TLV at `*at` of `data` (a tag of one octet, a length of one octet or '81' and one): its tag, value and length. */
static bool tlv(const uint8_t *data, size_t len, size_t *at, uint8_t *tag, const uint8_t **value, size_t *value_len)
{
    size_t n;
    size_t head = 2u;

    if (*at + 2u > len) {
        return false;
    }
    n = data[*at + 1u];
    if (n == 0x81u) {
        if (*at + 3u > len || data[*at + 2u] < 0x80u) {
            return false;
        }
        n = data[*at + 2u];
        head = 3u;
    } else if (n > 0x7Fu) {
        return false;
    }
    if (n > len - *at - head) {
        return false;
    }
    *tag = data[*at];
    *value = &data[*at + head];
    *value_len = n;
    *at += head + n;
    return true;
}

/*
 * Tables 5.1 to 5.3: inside the application template '61', the discretionary template '73', in it 'A0', in it '80' the
 * types list, '81' the DF list, '82' the label, each "M", in that order. The two lists into *types and *dfs.
 */
static bool eap_objects(const uint8_t *record, size_t len, const uint8_t **types, size_t *types_len, const uint8_t **dfs, size_t *dfs_len)
{
    size_t at = 0;
    uint8_t tag;
    const uint8_t *app;
    size_t app_len;
    const uint8_t *v;
    size_t v_len;
    size_t in;

    if (!tlv(record, len, &at, &tag, &app, &app_len) || tag != TAG_APPLICATION) {
        return false;
    }
    in = 0;
    while (in < app_len) {
        if (!tlv(app, app_len, &in, &tag, &v, &v_len)) {
            return false;
        }
        if (tag == TAG_DISCRETIONARY) {
            size_t d = 0;
            size_t e = 0;
            const uint8_t *eap;
            size_t eap_len;
            const uint8_t *label;
            size_t label_len;

            if (!tlv(v, v_len, &d, &tag, &eap, &eap_len) || tag != TAG_EAP_DATA || !tlv(eap, eap_len, &e, &tag, types, types_len) ||
                tag != TAG_TYPES || !tlv(eap, eap_len, &e, &tag, dfs, dfs_len) || tag != TAG_DFS ||
                !tlv(eap, eap_len, &e, &tag, &label, &label_len) || tag != TAG_LABEL) {
                return false;
            }
            return true;
        }
    }
    return false;
}

/*
 * The types list: "a list of supported EAP type (as defined in RFC 3748 [1]) each of them coded in one byte except for
 * expanded types that are coded on 8 bytes" (clause 5.2). The type of entry `index`, 0 for an expanded one; false past
 * the list or for a list that does not read. *count gets the number of entries.
 */
static bool type_at(const uint8_t *types, size_t len, size_t index, uint8_t *type, size_t *count)
{
    size_t at = 0;
    size_t n = 0;
    bool found = false;

    while (at < len) {
        size_t size = (types[at] == URDOS_EAP_TYPE_EXPANDED) ? EXPANDED_LEN : 1u;

        if (size > len - at) {
            return false;
        }
        if (n == index) {
            *type = (size == 1u) ? types[at] : 0u;
            found = true;
        }
        n++;
        at += size;
    }
    *count = n;
    return found;
}

bool urdos_eap_dir_method(const uint8_t *record, size_t len, uint16_t fid, uint8_t *type)
{
    const uint8_t *types;
    const uint8_t *dfs;
    size_t types_len;
    size_t dfs_len;
    size_t count = 0;

    if (!eap_objects(record, len, &types, &types_len, &dfs, &dfs_len) || dfs_len % 2u != 0u) {
        return false;
    }
    for (size_t i = 0; i < dfs_len / 2u; i++) {
        /* "each EAP method is associated to one DF": the DF of entry i is the method of entry i, both lists of one length. */
        if ((((uint16_t)dfs[2u * i] << 8) | dfs[2u * i + 1u]) == fid) {
            return type_at(types, types_len, i, type, &count) && count == dfs_len / 2u;
        }
    }
    return false;
}

bool urdos_eap_dir_lists(const uint8_t *record, size_t len, uint8_t type)
{
    const uint8_t *types;
    const uint8_t *dfs;
    size_t types_len;
    size_t dfs_len;
    size_t count = 0;
    uint8_t t = 0;

    if (!eap_objects(record, len, &types, &types_len, &dfs, &dfs_len) || !type_at(types, types_len, 0u, &t, &count)) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        if (type_at(types, types_len, i, &t, &count) && t == type) {
            return true;
        }
    }
    return false;
}

/* The EF DIR record of the application `adf` (its '4F' the ADF's name), into `record`; its length, 0 for none. */
static size_t dir_record(const urdos_fs *fs, urdos_node adf, uint8_t record[RECORD_MAX])
{
    urdos_node dir = urdos_fs_child(fs, urdos_fs_mf(fs), URDOS_EAP_FID_DIR);
    urdos_file_info info;
    uint8_t name[URDOS_DF_NAME_MAX];
    size_t name_len = urdos_fs_df_name(fs, adf, name);

    if (dir == URDOS_NODE_NONE || name_len == 0u || !urdos_fs_info(fs, dir, &info) || info.record_length == 0u ||
        info.record_length > RECORD_MAX) {
        return 0;
    }
    for (uint8_t n = 1u; n <= info.record_count; n++) {
        size_t at = 0;
        size_t in = 0;
        uint8_t tag;
        const uint8_t *app;
        size_t app_len;
        const uint8_t *v;
        size_t v_len;

        if (!urdos_fs_read_record(fs, dir, n, record) || !tlv(record, info.record_length, &at, &tag, &app, &app_len) || tag != TAG_APPLICATION) {
            continue;
        }
        while (in < app_len && tlv(app, app_len, &in, &tag, &v, &v_len)) {
            if (tag == TAG_AID) {
                if (v_len == name_len && memcmp(v, name, name_len) == 0) {
                    return info.record_length;
                }
                break;
            }
        }
    }
    return 0;
}

bool urdos_eap_df_current(const urdos_card *card, urdos_node *df, uint8_t *type)
{
    urdos_node adf = card->sel.adf;
    urdos_file_info info;
    uint8_t record[RECORD_MAX];
    size_t len;

    *df = card->sel.df;
    if (!urdos_card_has_files(card) || adf == URDOS_NODE_NONE || *df == URDOS_NODE_NONE || *df == adf ||
        !urdos_fs_info(card->fs, *df, &info) || info.kind != URDOS_FILE_DF || info.parent != adf) {
        return false;
    }
    len = dir_record(card->fs, adf, record);
    return len != 0u && urdos_eap_dir_method(record, len, info.fid, type);
}

/* ---- the files of clause 7 ---- */

typedef struct {
    urdos_card *card;
    urdos_node adf;
    urdos_node df;
    uint16_t fid; /* the DF EAP's, kept with the fast re-authentication state */
} df_context;

/* A file of the DF EAP: its node and size; false when the DF has none of that identifier or it is no transparent EF. */
static bool file_of(const df_context *x, uint16_t fid, urdos_node *ef, uint32_t *size)
{
    urdos_file_info info;

    *ef = urdos_fs_child(x->card->fs, x->df, fid);
    if (*ef == URDOS_NODE_NONE || !urdos_fs_info(x->card->fs, *ef, &info) || info.kind != URDOS_FILE_EF_TRANSPARENT) {
        return false;
    }
    *size = info.size;
    return true;
}

/* `data`, then 'FF' to the file's end ("Empty bytes at the end of the file ... set to 'FF'"); a file that is not there is not written. */
static bool write_filled(const df_context *x, uint16_t fid, const uint8_t *data, size_t len)
{
    static const uint8_t fill[32] = { FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL,
                                      FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL, FILL };
    urdos_node ef;
    uint32_t size;
    uint32_t at;

    if (!file_of(x, fid, &ef, &size)) {
        return true;
    }
    if (len > size) {
        len = 0;
    }
    if (len != 0u && !urdos_fs_write(x->card->fs, ef, 0u, data, len)) {
        return false;
    }
    for (at = (uint32_t)len; at < size;) {
        uint32_t n = (size - at < sizeof(fill)) ? size - at : (uint32_t)sizeof(fill);

        if (!urdos_fs_write(x->card->fs, ef, at, fill, n)) {
            return false;
        }
        at += n;
    }
    return true;
}

/* EF EAPSTATUS (clause 7.2, "Mandatory"): one octet of Table 7.2's values. */
static bool write_status(const df_context *x, uint8_t status)
{
    urdos_node ef;
    uint32_t size;

    return !file_of(x, URDOS_EAP_FID_STATUS, &ef, &size) || size == 0u || urdos_fs_write(x->card->fs, ef, 0u, &status, 1u);
}

/* A file's content up to its first 'FF' octet ("Unused bytes at the end shall be set to "FF" and shall not be considered as a part of the value"). */
static size_t read_trimmed(const df_context *x, uint16_t fid, uint8_t *out, size_t max)
{
    urdos_node ef;
    uint32_t size;
    size_t n;
    size_t len = 0;

    if (!file_of(x, fid, &ef, &size)) {
        return 0;
    }
    n = (size < max) ? size : max;
    if (n == 0u || !urdos_fs_read(x->card->fs, ef, 0u, out, n)) {
        return 0;
    }
    while (len < n && out[len] != FILL) {
        len++;
    }
    return len;
}

/* EF Realm (clause 7.7): "Realm length (L)", then the realm, "The "@" sign is not included in the realm value". */
static size_t realm_of(const df_context *x, uint8_t *out, size_t max)
{
    urdos_node ef;
    uint32_t size;
    uint8_t content[1u + URDOS_EAP_IDENTITY_MAX];
    size_t n;

    if (!file_of(x, URDOS_EAP_FID_REALM, &ef, &size) || size < 1u) {
        return 0;
    }
    n = (size < sizeof(content)) ? size : sizeof(content);
    if (!urdos_fs_read(x->card->fs, ef, 0u, content, n) || content[0] == FILL || content[0] == 0u || (size_t)content[0] + 1u > n ||
        content[0] > max) {
        return 0;
    }
    memcpy(out, &content[1], content[0]);
    return content[0];
}

/*
 * The identities of RFC 4187 clause 4.1.1 from the files: the permanent one EF PUId's username and the
 * pseudonym EF Ps's, each "the username part of the NAI" with "@" and EF Realm's realm after it when there
 * is one (clauses 7.3, 7.4 and 7.7; RFC 4187 clause 4.1.1.9: "the peer concatenates the received pseudonym
 * username with the "@" character and an NAI realm portion"); the fast re-authentication identity EF
 * ReID's whole NAI (clause 7.6). No EF PUId: no permanent identity (the card derives none from the IMSI).
 */
static bool identity_of(void *ctx, urdos_eap_identity_kind kind, uint8_t *out, uint8_t *len)
{
    const df_context *x = ctx;
    size_t n;
    size_t realm;

    if (kind == URDOS_EAP_ID_REAUTH) {
        uint8_t content[2u + URDOS_EAP_IDENTITY_MAX];
        urdos_node ef;
        uint32_t size;

        if (!file_of(x, URDOS_EAP_FID_REID, &ef, &size) || size < 2u) {
            return false;
        }
        n = (size < sizeof(content)) ? size : sizeof(content);
        if (!urdos_fs_read(x->card->fs, ef, 0u, content, n) || content[0] != URDOS_EAP_TAG_REAUTH_ID || content[1] == 0u || content[1] > URDOS_EAP_IDENTITY_MAX ||
            (size_t)content[1] + 2u > n) {
            return false;
        }
        memcpy(out, &content[2], content[1]);
        *len = content[1];
        return true;
    }
    n = read_trimmed(x, (kind == URDOS_EAP_ID_PERMANENT) ? URDOS_EAP_FID_PUID : URDOS_EAP_FID_PS, out, URDOS_EAP_IDENTITY_MAX);
    if (n == 0u) {
        return false;
    }
    if (n < URDOS_EAP_IDENTITY_MAX) {
        realm = realm_of(x, &out[n + 1u], URDOS_EAP_IDENTITY_MAX - n - 1u);
        if (realm != 0u) {
            out[n] = '@';
            n += 1u + realm;
        }
    }
    *len = (uint8_t)n;
    return true;
}

/* The fast re-authentication state, an object of the application kept with the DF EAP's FID (urdos/eap.h). */
static urdos_object reauth_object(const df_context *x)
{
    return urdos_fs_object_find(x->card->fs, URDOS_OBJECT_EAP_REAUTH, x->adf);
}

static bool reauth_load(void *ctx, urdos_eap_reauth *state)
{
    const df_context *x = ctx;
    urdos_object object = reauth_object(x);
    uint8_t raw[2u + URDOS_EAP_REAUTH_SIZE];

    if (object == URDOS_OBJECT_NONE || !urdos_fs_object_read(x->card->fs, object, raw, sizeof(raw)) ||
        (((uint16_t)raw[0] << 8) | raw[1]) != x->fid || raw[2] == 0u) {
        return false;
    }
    state->method = raw[2];
    state->counter = (uint16_t)(((uint16_t)raw[3] << 8) | raw[4]);
    memcpy(state->k_encr, &raw[5], 16u);
    memcpy(state->k_aut, &raw[21], 32u);
    memcpy(state->master, &raw[53], 32u);
    urdos_wipe(raw, sizeof(raw));
    return true;
}

/* The state written (or, with NULL, cleared: method 0 and zeros), the object made the first time. */
static bool reauth_store(const df_context *x, const urdos_eap_reauth *state)
{
    urdos_object object = reauth_object(x);
    uint8_t raw[2u + URDOS_EAP_REAUTH_SIZE];
    bool ok;

    memset(raw, 0, sizeof(raw));
    raw[0] = (uint8_t)(x->fid >> 8);
    raw[1] = (uint8_t)x->fid;
    if (state != NULL) {
        raw[2] = state->method;
        raw[3] = (uint8_t)(state->counter >> 8);
        raw[4] = (uint8_t)state->counter;
        memcpy(&raw[5], state->k_encr, 16u);
        memcpy(&raw[21], state->k_aut, 32u);
        memcpy(&raw[53], state->master, 32u);
    }
    if (object != URDOS_OBJECT_NONE) {
        ok = urdos_fs_object_write(x->card->fs, object, 0u, raw, sizeof(raw));
    } else if (state == NULL) {
        ok = true;
    } else {
        urdos_object_info info;

        memset(&info, 0, sizeof(info));
        info.kind = URDOS_OBJECT_EAP_REAUTH;
        info.owner = x->adf;
        info.size = sizeof(raw);
        ok = urdos_fs_object_create(x->card->fs, &info, raw) == URDOS_FS_OK;
    }
    urdos_wipe(raw, sizeof(raw));
    return ok;
}

/* "If the EAP server does not include the AT_NEXT_REAUTH_ID ... the peer MUST discard its current fast re-authentication state" (RFC 4187 clause 5.3). */
static uint16_t reauth_forget(const df_context *x)
{
    return (write_filled(x, URDOS_EAP_FID_REID, NULL, 0u) && reauth_store(x, NULL)) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

static uint16_t reauth_used(void *ctx)
{
    return reauth_forget(ctx);
}

/*
 * What a round gave: the pseudonym into EF Ps (clause 7.4, "Pseudonyms may be provided as part of a previous
 * authentication sequence"); the next fast re-authentication identity into EF ReID as '80' and the identity, '81' and the
 * counter (clause 7.6), its keys beside. One that does not fit its file is not kept (the peer "MAY ignore" them, RFC
 * 4187 clauses 4.1.1.8 and 5.3), and then no state is.
 */
static uint16_t keep(void *ctx, const urdos_eap_kept *kept)
{
    const df_context *x = ctx;
    urdos_node ef;
    uint32_t size;

    if (kept->pseudonym != NULL && kept->pseudonym_len != 0u && file_of(x, URDOS_EAP_FID_PS, &ef, &size) && kept->pseudonym_len <= size &&
        !write_filled(x, URDOS_EAP_FID_PS, kept->pseudonym, kept->pseudonym_len)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    if (kept->reauth_id != NULL && kept->reauth_id_len != 0u && kept->reauth_id_len <= URDOS_EAP_IDENTITY_MAX &&
        file_of(x, URDOS_EAP_FID_REID, &ef, &size) && 2u + kept->reauth_id_len + 4u <= size) {
        uint8_t content[2u + URDOS_EAP_IDENTITY_MAX + 4u];
        size_t n = 0;

        content[n++] = URDOS_EAP_TAG_REAUTH_ID;
        content[n++] = (uint8_t)kept->reauth_id_len;
        memcpy(&content[n], kept->reauth_id, kept->reauth_id_len);
        n += kept->reauth_id_len;
        content[n++] = URDOS_EAP_TAG_REAUTH_COUNTER;
        content[n++] = 2u;
        content[n++] = (uint8_t)(kept->state->counter >> 8);
        content[n++] = (uint8_t)kept->state->counter;
        if (reauth_store(x, kept->state) && write_filled(x, URDOS_EAP_FID_REID, content, n)) {
            return URDOS_SW_OK;
        }
    }
    return reauth_forget(x);
}

/* EF EAPKEYS (clause 7.1): the MSK under '80' (the EMSK under '81' where URDOS_EAP_EMSK_EXPORT), 'FF' after; 'FF' alone for none. */
static bool write_keys(const df_context *x, const uint8_t keys[2u * URDOS_EAP_MSK_LEN])
{
    uint8_t content[2u * (2u + URDOS_EAP_MSK_LEN)];
    size_t n = 0;
    urdos_node ef;
    uint32_t size;
    bool ok;

    if (keys == NULL || !file_of(x, URDOS_EAP_FID_KEYS, &ef, &size) || size < 2u + URDOS_EAP_MSK_LEN) {
        return write_filled(x, URDOS_EAP_FID_KEYS, NULL, 0u);
    }
    content[n++] = URDOS_EAP_TAG_MSK;
    content[n++] = URDOS_EAP_MSK_LEN;
    memcpy(&content[n], keys, URDOS_EAP_MSK_LEN);
    n += URDOS_EAP_MSK_LEN;
    if (URDOS_EAP_EMSK_EXPORT && size >= sizeof(content)) {
        content[n++] = URDOS_EAP_TAG_EMSK;
        content[n++] = URDOS_EAP_MSK_LEN;
        memcpy(&content[n], &keys[URDOS_EAP_MSK_LEN], URDOS_EAP_MSK_LEN);
        n += URDOS_EAP_MSK_LEN;
    }
    ok = write_filled(x, URDOS_EAP_FID_KEYS, content, n);
    urdos_wipe(content, sizeof(content));
    return ok;
}

/*
 * EF CurID (clause 7.5): the type, the length and the identity of the authentication that succeeded; "The whole file
 * content shall be set to 'FF' for a UICC that is not EAP authenticated". An identity longer than the file is not
 * revealed ("the Current User Identity Length may be set to '00'").
 */
static bool write_current(const df_context *x, const urdos_eap_conversation *c)
{
    uint8_t content[2u + URDOS_EAP_IDENTITY_MAX];
    urdos_node ef;
    uint32_t size;

    if (c == NULL || !file_of(x, URDOS_EAP_FID_CURID, &ef, &size) || size < 2u) {
        return write_filled(x, URDOS_EAP_FID_CURID, NULL, 0u);
    }
    content[0] = c->identity_kind;
    content[1] = (2u + (size_t)c->identity_len <= size) ? c->identity_len : 0u;
    memcpy(&content[2], c->identity, content[1]);
    return write_filled(x, URDOS_EAP_FID_CURID, content, 2u + content[1]);
}

/* The method has started: "Authenticating", and no keys or current identity of an EAP authentication that is not there. */
static uint16_t progress(void *ctx, urdos_eap_progress stage)
{
    const df_context *x = ctx;

    if (stage != URDOS_EAP_STARTED) {
        return URDOS_SW_OK;
    }
    return (write_status(x, URDOS_EAP_STATUS_AUTHENTICATING) && write_keys(x, NULL) && write_current(x, NULL)) ? URDOS_SW_OK
                                                                                                                 : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

uint16_t urdos_eap_packet(urdos_card *card, const uint8_t *in, size_t in_len, uint8_t *out, size_t max, size_t *out_len)
{
    urdos_ssim_session *s = &card->ssim;
    uint8_t record[RECORD_MAX];
    uint8_t keys[2u * URDOS_EAP_MSK_LEN];
    urdos_file_info info;
    urdos_eap_peer peer;
    df_context x;
    urdos_eap_end end = URDOS_EAP_GOES_ON;
    uint8_t type = 0;
    size_t len;
    uint16_t sw;

    *out_len = 0;
    if (!urdos_eap_df_current(card, &x.df, &type) || !urdos_eap_method_built(type) || !urdos_fs_info(card->fs, x.df, &info)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    x.card = card;
    x.adf = card->sel.adf;
    x.fid = info.fid;
    /* Another DF EAP or application starts afresh ("Once selected, all EAP-Client state machines of the application are reset", clause 5.3). */
    if (!s->open || s->adf != x.adf || s->df != x.df) {
        urdos_eap_conversation_end(&s->eap);
        s->open = true;
        s->adf = x.adf;
        s->df = x.df;
    }
    len = dir_record(card->fs, x.adf, record);
    memset(&peer, 0, sizeof(peer));
    peer.card = card;
    peer.adf = x.adf;
    peer.method = type;
    /* EAP-AKA in an application whose EF DIR record offers EAP-AKA' too (RFC 9048 clause 4: AT_BIDDING). */
    peer.prime_offered = type == URDOS_EAP_TYPE_AKA && len != 0u && urdos_eap_dir_lists(record, len, URDOS_EAP_TYPE_AKA_PRIME);
    peer.identity = identity_of;
    peer.reauth_load = reauth_load;
    peer.keep = keep;
    peer.reauth_used = reauth_used;
    peer.progress = progress;
    peer.ctx = &x;
    sw = urdos_eap_take(&peer, &s->eap, in, in_len, out, max, out_len, &end, keys);
    if (end == URDOS_EAP_SUCCEEDED) {
        /* Clause 5.4: "Keys derived from an authentication shall be retrieved by the terminal by inspecting the file EFEAPKEYS". */
        if (!write_keys(&x, keys) || !write_current(&x, &s->eap) || !write_status(&x, URDOS_EAP_STATUS_AUTHENTICATED)) {
            sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        urdos_eap_conversation_end(&s->eap);
    } else if (end == URDOS_EAP_FAILED) {
        /* Table 6.5's '98 62', the status "Held (Authentication failure)". */
        if (!write_status(&x, URDOS_EAP_STATUS_HELD) || !write_keys(&x, NULL) || !write_current(&x, NULL)) {
            sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        urdos_eap_conversation_end(&s->eap);
    }
    urdos_wipe(keys, sizeof(keys));
    if (sw != URDOS_SW_OK) {
        *out_len = 0;
    }
    return sw;
}

/*
 * EAP Authenticate with the even instruction code (clause 6.1): "shall not be executable unless this application has
 * been selected and activated, and the current directory is a DFEAP corresponding to a specific EAP method"; P1 as TS
 * 102 221 has it for the even code ('00'); P2 per Table 6.1, '00' "In case the UICC based application specification
 * does not define a Reference Data Number for the EAP AUTHENTICATE command", which no application this card has does;
 * the application's own PIN, as its AUTHENTICATE asks ("may require ... user PIN verification").
 */
urdos_sw urdos_eap_authenticate(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_node df;
    uint8_t type = 0;
    size_t n = 0;
    urdos_sw sw;

    if (cmd->p1 != 0u || cmd->p2 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* A DF EAP of a method this card has no client of: no client to give the packet to. */
    if (!urdos_eap_df_current(card, &df, &type) || !urdos_eap_method_built(type)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (!urdos_naa_user_verified(card, card->sel.adf)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* "Lc: Length of subsequent EAP command data": an EAP header at least. */
    if (cmd->data_len < 4u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    sw = (urdos_sw)urdos_eap_packet(card, cmd->data, cmd->data_len, resp->buf, URDOS_RESPONSE_MAX, &n);
    resp->len = (uint16_t)n;
    return sw;
}
