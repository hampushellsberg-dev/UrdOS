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
 * UrdOS: MANAGE SECURE CHANNEL (TS 102 221 v18.4 clause 11.1.20, pages 120 to 131) and the security associations of
 * ETSI TS 102 484 v11.2 clauses 5 and 7 behind it: the pre-shared keys they rest on, the Master SAs the store keeps
 * ("Master SA's shall exist until they expire or until they are terminated", clause 5.1.3.2), the Connection SAs of the
 * card session (clause 5.1.3.3), and the security policy of clauses 5.3, 9.1 and 9.2 with 3GPP TS 31.102 v19.5 Annex
 * L.3. TRANSACT DATA and the encrypted data coding of clause 10 are core/src/sc484_data.c.
 */
#include <string.h>

#include "internal.h"
#include "urdos/bertlv.h"
#include "urdos/crypto.h"
#include "urdos/sc484.h"
#include "urdos/sc484_tls.h"
#include "urdos/store.h"
#include "urdos/wipe.h"

/* The key's object (URDOS_SC484_KEY_OCTETS). */
#define K_VERSION 0u
#define K_STATE 1u
#define K_ENDPOINT 2u
#define K_FLAGS 3u
#define K_KEY_LEN 4u
#define K_KEY 5u
#define K_TID_LEN 37u
#define K_TID 38u
#define K_TAPP_LEN 54u
#define K_TAPP 55u
#define K_UAPP_LEN 87u
#define K_UAPP 88u
#define K_LIMITS 104u
#define K_MASTERS 120u
#define KEY_VERSION 1u
#define KEY_LIVE 1u
#define FLAG_WEAK 0x01u
#define FLAG_REQUIRED 0x02u

/* A record of the Master SAs' object: one octet of version, then URDOS_SC484_MASTER_SAS of these. */
#define M_USED 0u
#define M_KEY 1u
#define M_MSA_ID 2u
#define M_MS 18u
#define M_CSAS 50u
#define M_ENDPOINT 54u
#define MASTER_VERSION 1u

/* What MANAGE SECURE CHANNEL holds between its blocks. */
#define MSC_NONE 0u
#define MSC_COMMAND 1u
#define MSC_RESPONSE 2u

/* A card that requires the platform's channel, at the start of a card session and after (clause 9.1). */
#define POLICY_UNDECIDED 0u
#define POLICY_OPEN 1u
#define POLICY_NEGOTIATING 2u

/* EF ICCID under the MF (TS 102 221 v18.4 clause 13.2): UICC_ID is "the ICCID as defined for EFICCID" (page 122). */
#define FID_ICCID 0x2FE2u
#define ICCID_LEN 10u

/* The endpoint data container size the card can take: the most of byte 4 of its capability (page 123). */
#define CONTAINER URDOS_SC484_CONTAINER_MAX
/* The response block of MANAGE SECURE CHANNEL: "a maximum size of 255 bytes each" (clause 11.1.20.1). */
#define BLOCK_MAX 255u

_Static_assert(K_MASTERS + 2u == URDOS_SC484_KEY_OCTETS, "the key's layout");
_Static_assert(M_ENDPOINT + 4u == URDOS_SC484_MASTER_RECORD, "a Master SA's record");
_Static_assert(URDOS_SC484_KEY_OCTETS <= URDOS_OBJECT_SIZE_MAX && URDOS_SC484_MASTER_OCTETS <= URDOS_OBJECT_SIZE_MAX, "objects");

/* TS 102 484 v11.2 clauses 5.1.4 and 9.2: the application identifiers of the platform's channels, ASCII. */
static const uint8_t PLATFORM_ID[] = { 'p', 'l', 'a', 't', 'f', 'o', 'r', 'm' };
static const uint8_t CAT_ID[] = { 'C', 'A', 'T' };

/* TS 101 220 v19 Table E.1: the RID of 3GPP and the 3G application code of the USIM-RN (TS 31.102 v19.5 Annex L). */
static const uint8_t RID_3GPP[] = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x87u };
#define CODE_USIM_RN 0x1009u

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t get64(const uint8_t *p)
{
    return ((uint64_t)get32(p) << 32) | get32(&p[4]);
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static bool same(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
    return a_len == b_len && (a_len == 0u || memcmp(a, b, a_len) == 0);
}

/* ---- the keys (clause 5.1.4) ---- */

static urdos_object key_object(const urdos_fs *fs, uint8_t index)
{
    return urdos_fs_object_find_variant(fs, URDOS_OBJECT_SC484_KEY, urdos_fs_mf(fs), index);
}

static urdos_object master_object(const urdos_fs *fs)
{
    return urdos_fs_object_find_variant(fs, URDOS_OBJECT_SC484_MASTER, urdos_fs_mf(fs), 0u);
}

/* A live key at `index`, its object read whole into raw. */
static bool key_read(const urdos_fs *fs, uint8_t index, uint8_t raw[URDOS_SC484_KEY_OCTETS])
{
    urdos_object object = key_object(fs, index);

    return object != URDOS_OBJECT_NONE && urdos_fs_object_read(fs, object, raw, URDOS_SC484_KEY_OCTETS) &&
           raw[K_VERSION] == KEY_VERSION && raw[K_STATE] == KEY_LIVE && raw[K_KEY_LEN] <= URDOS_SC484_PSK_MAX &&
           raw[K_TID_LEN] <= URDOS_SC484_TERMINAL_ID_MAX && raw[K_TAPP_LEN] <= URDOS_SC484_TERMINAL_APPLI_MAX &&
           raw[K_UAPP_LEN] <= URDOS_SC484_UICC_APPLI_MAX;
}

/* The ADF whose AID is `aid` whole, or URDOS_NODE_NONE. */
static urdos_node adf_named(const urdos_fs *fs, const uint8_t *aid, size_t len)
{
    uint8_t name[URDOS_DF_NAME_MAX];
    urdos_node adf = URDOS_NODE_NONE;
    unsigned guard;

    for (guard = 0u; guard < 256u; guard++) {
        adf = urdos_fs_next_adf(fs, adf);
        if (adf == URDOS_NODE_NONE) {
            break;
        }
        if (same(name, urdos_fs_df_name(fs, adf, name), aid, len)) {
            return adf;
        }
    }
    return URDOS_NODE_NONE;
}

urdos_fs_error urdos_sc484_key_create(urdos_fs *fs, uint8_t index, const urdos_sc484_key *key)
{
    uint8_t raw[URDOS_SC484_KEY_OCTETS];
    urdos_object_info info;
    urdos_fs_error error = URDOS_FS_OK;
    bool labels;

    if (key == NULL || index >= URDOS_SC484_KEYS || key->key_len == 0u || key->key_len > URDOS_SC484_PSK_MAX ||
        key->terminal_id_len > URDOS_SC484_TERMINAL_ID_MAX || key->terminal_appli_len > URDOS_SC484_TERMINAL_APPLI_MAX ||
        key->uicc_appli_len == 0u || key->uicc_appli_len > URDOS_SC484_UICC_APPLI_MAX ||
        (!key->weak && key->key_len < URDOS_SC484_PSK_STRONG_MIN)) {
        return URDOS_FS_ERR_PARAMETER;
    }
    /*
     * Clause 5.1.4: for the Platform to Platform channel both application identifiers "shall be set to the ASCII
     * encoded string 'platform'"; clause 9.2: "CAT" for the CAT's; an application's endpoint is the ADF of its AID
     * (TS 102 221 v18.4 clause 11.1.20.3.2: UICC_appli_ID "shall be the AID of the application in that UICC").
     */
    switch (key->endpoint) {
    case URDOS_SC484_ENDPOINT_PLATFORM:
        labels = same(key->uicc_appli, key->uicc_appli_len, PLATFORM_ID, sizeof(PLATFORM_ID)) &&
                 same(key->terminal_appli, key->terminal_appli_len, PLATFORM_ID, sizeof(PLATFORM_ID));
        break;
    case URDOS_SC484_ENDPOINT_CAT:
        labels = same(key->uicc_appli, key->uicc_appli_len, CAT_ID, sizeof(CAT_ID)) &&
                 same(key->terminal_appli, key->terminal_appli_len, CAT_ID, sizeof(CAT_ID));
        break;
    case URDOS_SC484_ENDPOINT_APPLICATION:
        labels = adf_named(fs, key->uicc_appli, key->uicc_appli_len) != URDOS_NODE_NONE;
        break;
    case URDOS_SC484_ENDPOINT_ECAT:
        /* Clause 12.2: only "proprietary pre agreed strong pre-shared keys" for eCAT. */
        labels = !key->weak;
        break;
    default:
        labels = false;
        break;
    }
    if (!labels) {
        return URDOS_FS_ERR_PARAMETER;
    }
    memset(raw, 0, sizeof(raw));
    raw[K_VERSION] = KEY_VERSION;
    raw[K_STATE] = KEY_LIVE;
    raw[K_ENDPOINT] = key->endpoint;
    raw[K_FLAGS] = (uint8_t)((key->weak ? FLAG_WEAK : 0u) | (key->required ? FLAG_REQUIRED : 0u));
    raw[K_KEY_LEN] = key->key_len;
    memcpy(&raw[K_KEY], key->key, key->key_len);
    raw[K_TID_LEN] = key->terminal_id_len;
    memcpy(&raw[K_TID], key->terminal_id, key->terminal_id_len);
    raw[K_TAPP_LEN] = key->terminal_appli_len;
    memcpy(&raw[K_TAPP], key->terminal_appli, key->terminal_appli_len);
    raw[K_UAPP_LEN] = key->uicc_appli_len;
    memcpy(&raw[K_UAPP], key->uicc_appli, key->uicc_appli_len);
    memcpy(&raw[K_LIMITS], key->limits, URDOS_SC484_LIMITS_LEN);
    memset(&info, 0, sizeof(info));
    info.kind = URDOS_OBJECT_SC484_KEY;
    info.variant = index;
    info.owner = urdos_fs_mf(fs);
    info.size = URDOS_SC484_KEY_OCTETS;
    error = urdos_fs_object_create(fs, &info, raw);
    urdos_wipe(raw, sizeof(raw));
    if (error == URDOS_FS_OK && master_object(fs) == URDOS_OBJECT_NONE) {
        uint8_t table[URDOS_SC484_MASTER_OCTETS];

        memset(table, 0, sizeof(table));
        table[0] = MASTER_VERSION;
        info.kind = URDOS_OBJECT_SC484_MASTER;
        info.variant = 0u;
        info.size = URDOS_SC484_MASTER_OCTETS;
        error = urdos_fs_object_create(fs, &info, table);
    }
    return error;
}

bool urdos_sc484_uicc_id(const urdos_card *card, uint8_t out[ICCID_LEN])
{
    urdos_node ef;
    urdos_file_info info;

    if (!urdos_card_has_files(card)) {
        return false;
    }
    ef = urdos_fs_child(card->fs, urdos_fs_mf(card->fs), FID_ICCID);
    return ef != URDOS_NODE_NONE && urdos_fs_info(card->fs, ef, &info) && info.size == ICCID_LEN &&
           urdos_fs_read(card->fs, ef, 0u, out, ICCID_LEN);
}

/* A key with these labels, of this kind (Ks_Local_Ref = Terminal_ID || Terminal_appli_ID || UICC_ID || UICC_appli_ID). */
static int key_find(const urdos_card *card, uint8_t endpoint, const urdos_sc484_labels *labels, uint8_t raw[URDOS_SC484_KEY_OCTETS])
{
    uint8_t iccid[ICCID_LEN];
    uint8_t index;

    if (!urdos_sc484_uicc_id(card, iccid) || !same(labels->uicc_id, labels->uicc_id_len, iccid, sizeof(iccid))) {
        return -1;
    }
    for (index = 0u; index < URDOS_SC484_KEYS; index++) {
        if (key_read(card->fs, index, raw) && raw[K_ENDPOINT] == endpoint &&
            same(&raw[K_TID], raw[K_TID_LEN], labels->terminal_id, labels->terminal_id_len) &&
            same(&raw[K_TAPP], raw[K_TAPP_LEN], labels->terminal_appli, labels->terminal_appli_len) &&
            same(&raw[K_UAPP], raw[K_UAPP_LEN], labels->uicc_appli, labels->uicc_appli_len)) {
            return (int)index;
        }
    }
    urdos_wipe(raw, URDOS_SC484_KEY_OCTETS);
    return -1;
}

/* ---- the Master SAs the store keeps ---- */

static bool master_read(const urdos_card *card, uint8_t slot, uint8_t record[URDOS_SC484_MASTER_RECORD])
{
    uint8_t table[URDOS_SC484_MASTER_OCTETS];
    urdos_object object = master_object(card->fs);
    bool ok = object != URDOS_OBJECT_NONE && slot < URDOS_SC484_MASTER_SAS &&
              urdos_fs_object_read(card->fs, object, table, sizeof(table)) && table[0] == MASTER_VERSION;

    if (ok) {
        memcpy(record, &table[1u + slot * URDOS_SC484_MASTER_RECORD], URDOS_SC484_MASTER_RECORD);
    }
    urdos_wipe(table, sizeof(table));
    return ok && record[M_USED] == 1u;
}

static bool master_write(urdos_card *card, uint8_t slot, const uint8_t record[URDOS_SC484_MASTER_RECORD])
{
    urdos_object object = master_object(card->fs);

    return object != URDOS_OBJECT_NONE && slot < URDOS_SC484_MASTER_SAS &&
           urdos_fs_object_write(card->fs, object, (uint16_t)(1u + slot * URDOS_SC484_MASTER_RECORD), record, URDOS_SC484_MASTER_RECORD);
}

/* The Master SA of this MSA_ID, its slot; -1 for none. */
static int master_find(const urdos_card *card, const uint8_t *msa_id, uint8_t record[URDOS_SC484_MASTER_RECORD])
{
    uint8_t slot;

    for (slot = 0u; slot < URDOS_SC484_MASTER_SAS; slot++) {
        if (master_read(card, slot, record) && memcmp(&record[M_MSA_ID], msa_id, URDOS_SC484_ID_LEN) == 0) {
            return (int)slot;
        }
    }
    urdos_wipe(record, URDOS_SC484_MASTER_RECORD);
    return -1;
}

/* The Connection SAs derived from a Master SA end with it (clause 5.1.3.3). */
static void connections_end(urdos_card *card, uint8_t slot)
{
    uint8_t i;

    for (i = 0u; i < URDOS_SC484_CONNECTION_SAS; i++) {
        if (card->sc484.csa[i].state != URDOS_SC484_CSA_FREE && card->sc484.csa[i].master == slot) {
            urdos_wipe(&card->sc484.csa[i], sizeof(card->sc484.csa[i]));
        }
    }
}

/* A Master SA terminated: its record cleared in the store, its Connection SAs ended (clauses 5.1.3.3, 5.1.7). */
static bool master_end(urdos_card *card, uint8_t slot)
{
    uint8_t record[URDOS_SC484_MASTER_RECORD];

    memset(record, 0, sizeof(record));
    connections_end(card, slot);
    return master_write(card, slot, record);
}

/*
 * Clause 5.1.4.5: "Once this limit is reached the pre-shared key shall be deleted and all Master SAs and Connection SAs
 * based on it shall be terminated by the UICC." The key's octets are wiped where they lie: an object keeps its size.
 */
static bool key_delete(urdos_card *card, uint8_t index)
{
    uint8_t raw[URDOS_SC484_KEY_OCTETS];
    uint8_t record[URDOS_SC484_MASTER_RECORD];
    urdos_object object = key_object(card->fs, index);
    uint8_t slot;
    bool ok = object != URDOS_OBJECT_NONE;

    memset(raw, 0, sizeof(raw));
    raw[K_VERSION] = KEY_VERSION;
    ok = ok && urdos_fs_object_write(card->fs, object, 0u, raw, sizeof(raw));
    for (slot = 0u; ok && slot < URDOS_SC484_MASTER_SAS; slot++) {
        if (master_read(card, slot, record) && record[M_KEY] == index) {
            ok = master_end(card, slot);
        }
    }
    urdos_wipe(record, sizeof(record));
    return ok;
}

bool urdos_sc484_master_secret(const uint8_t *psk, size_t psk_len, const uint8_t msa_id[URDOS_SC484_ID_LEN], uint8_t ms[URDOS_SC484_MS_LEN])
{
    /* Clause 7.2: "MS= HMAC-SHA-256 (PSK,MSA_ID)" for a strong pre-shared key agreement. */
    return urdos_hmac_sha256(psk, psk_len, msa_id, URDOS_SC484_ID_LEN, ms);
}

urdos_sw urdos_sc484_master(urdos_card *card, uint8_t endpoint, const urdos_sc484_labels *labels, uint8_t *index,
                            uint8_t msa_id[URDOS_SC484_ID_LEN], uint8_t ms[URDOS_SC484_MS_LEN], uint8_t limits[URDOS_SC484_LIMITS_LEN])
{
    uint8_t raw[URDOS_SC484_KEY_OCTETS];
    uint8_t count[2];
    int found = key_find(card, endpoint, labels, raw);
    urdos_sw sw = URDOS_SW_OK;

    /*
     * Clause 5.1.4: "The UICC shall reject the setup of a Master SA if the values Terminal_ID and Terminal_appli_ID do
     * not match"; a weak key needs a TLS handshake first (clause 7.2), which the card has not.
     */
    if (found < 0 || (raw[K_FLAGS] & FLAG_WEAK) != 0u) {
        sw = URDOS_SW_EXEC_MEMORY_UNCHANGED;
    } else if (get16(&raw[K_MASTERS]) >= get16(&raw[K_LIMITS + 2u])) {
        /* Bytes 3 to 4 of the CL: the Master SAs this key may make. The one after the last is refused. */
        sw = key_delete(card, (uint8_t)found) ? URDOS_SW_SECURITY_SESSION_EXPIRED : URDOS_SW_EXEC_MEMORY_UNCHANGED;
    } else if ((sw = urdos_card_random(card, msa_id, URDOS_SC484_ID_LEN)) == URDOS_SW_OK) {
        put16(count, (uint16_t)(get16(&raw[K_MASTERS]) + 1u));
        if (!urdos_sc484_master_secret(&raw[K_KEY], raw[K_KEY_LEN], msa_id, ms) ||
            !urdos_fs_object_write(card->fs, key_object(card->fs, (uint8_t)found), K_MASTERS, count, sizeof(count))) {
            sw = URDOS_SW_EXEC_MEMORY_UNCHANGED;
        } else {
            *index = (uint8_t)found;
            memcpy(limits, &raw[K_LIMITS], URDOS_SC484_LIMITS_LEN);
        }
    }
    urdos_wipe(raw, sizeof(raw));
    return sw;
}

bool urdos_sc484_tls_psk(void *context, const uint8_t *identity, uint16_t identity_len, uint8_t *key, uint8_t *key_len, bool *weak)
{
    /*
     * TS 102 484 v11.2 clause 6.2.1: "The PSK Identity defined in IETF RFC 4279 [4] shall be set to the value of
     * Ks_Local_Ref" (Terminal_ID || Terminal_appli_ID || UICC_ID || UICC_appli_ID, clause 5.1.4): the card's key whose
     * labels make it, weak or strong (a weak key goes only with TLS_DHE_PSK or TLS_RSA_PSK, core/src/sc484_tls.c).
     */
    const urdos_card *card = context;
    uint8_t raw[URDOS_SC484_KEY_OCTETS];
    uint8_t iccid[ICCID_LEN];
    uint8_t ref[URDOS_SC484_TERMINAL_ID_MAX + URDOS_SC484_TERMINAL_APPLI_MAX + ICCID_LEN + URDOS_SC484_UICC_APPLI_MAX];
    uint8_t index;
    bool found = false;

    if (!urdos_sc484_uicc_id(card, iccid)) {
        return false;
    }
    for (index = 0u; !found && index < URDOS_SC484_KEYS; index++) {
        size_t at = 0u;

        if (!key_read(card->fs, index, raw) || raw[K_ENDPOINT] == URDOS_SC484_ENDPOINT_ECAT || raw[K_KEY_LEN] > URDOS_TLS11_PSK_MAX) {
            continue;
        }
        memcpy(&ref[at], &raw[K_TID], raw[K_TID_LEN]);
        at += raw[K_TID_LEN];
        memcpy(&ref[at], &raw[K_TAPP], raw[K_TAPP_LEN]);
        at += raw[K_TAPP_LEN];
        memcpy(&ref[at], iccid, sizeof(iccid));
        at += sizeof(iccid);
        memcpy(&ref[at], &raw[K_UAPP], raw[K_UAPP_LEN]);
        at += raw[K_UAPP_LEN];
        if (same(ref, at, identity, identity_len)) {
            memcpy(key, &raw[K_KEY], raw[K_KEY_LEN]);
            *key_len = raw[K_KEY_LEN];
            *weak = (raw[K_FLAGS] & FLAG_WEAK) != 0u;
            found = true;
        }
    }
    urdos_wipe(raw, sizeof(raw));
    urdos_wipe(ref, sizeof(ref));
    return found;
}

bool urdos_sc484_platform_required(const urdos_card *card)
{
    uint8_t raw[URDOS_SC484_KEY_OCTETS];
    uint8_t index;
    bool required = false;

    for (index = 0u; urdos_card_has_files(card) && !required && index < URDOS_SC484_KEYS; index++) {
        required = key_read(card->fs, index, raw) && raw[K_ENDPOINT] == URDOS_SC484_ENDPOINT_PLATFORM &&
                   (raw[K_FLAGS] & (FLAG_REQUIRED | FLAG_WEAK)) == FLAG_REQUIRED;
    }
    urdos_wipe(raw, sizeof(raw));
    return required;
}

bool urdos_sc484_cat_requested(const urdos_card *card)
{
    uint8_t raw[URDOS_SC484_KEY_OCTETS];
    uint8_t index;
    bool requested = false;

    for (index = 0u; urdos_card_has_files(card) && !requested && index < URDOS_SC484_KEYS; index++) {
        requested = key_read(card->fs, index, raw) && raw[K_ENDPOINT] == URDOS_SC484_ENDPOINT_CAT &&
                    (raw[K_FLAGS] & (FLAG_REQUIRED | FLAG_WEAK)) == FLAG_REQUIRED;
    }
    urdos_wipe(raw, sizeof(raw));
    return requested;
}

/* ---- the key derivations (clauses 7.2, 7.3, 7.5 and 11) ---- */

bool urdos_sc484_kexp(const uint8_t *key, size_t key_len, const uint8_t *str, size_t str_len, uint8_t *out, size_t len)
{
    /* Clause 11: T1 = HMAC-SHA-256(K, str || 0x01), Tn = HMAC-SHA-256(K, Tn-1 || str || n), Kexp = T1 || T2 || ... */
    uint8_t input[URDOS_SHA256_LEN + 64u + 1u];
    uint8_t t[URDOS_SHA256_LEN];
    size_t done = 0u;
    size_t previous = 0u;
    unsigned n;
    bool ok = str_len <= 64u;

    for (n = 1u; ok && done < len && n < 256u; n++) {
        size_t at = previous;
        size_t take;

        memcpy(input, t, previous);
        memcpy(&input[at], str, str_len);
        at += str_len;
        input[at++] = (uint8_t)n;
        ok = urdos_hmac_sha256(key, key_len, input, at, t);
        take = (len - done < sizeof(t)) ? len - done : sizeof(t);
        memcpy(&out[done], t, take);
        done += take;
        previous = sizeof(t);
    }
    urdos_wipe(input, sizeof(input));
    urdos_wipe(t, sizeof(t));
    return ok && done == len;
}

bool urdos_sc484_keys(urdos_sc484_agreement *a)
{
    uint8_t str[2u * URDOS_SC484_ID_LEN];
    uint8_t material[URDOS_SC484_KMATERIAL];
    bool ok;

    /*
     * Clause 7.3: "KMaterial = Kexp(MS, Unonce || Tnonce)", 464 bits; the first 128 are K_MAC. The ciphering key KIC is
     * "taken from the start of the remaining 336 bits", the integrity key KID from the bits after it: 128 bits each for
     * AES; CRC32 takes no key, and its KID is left as the material has it.
     */
    memcpy(str, a->unonce, URDOS_SC484_ID_LEN);
    memcpy(&str[URDOS_SC484_ID_LEN], a->tnonce, URDOS_SC484_ID_LEN);
    ok = urdos_sc484_kexp(a->ms, URDOS_SC484_MS_LEN, str, sizeof(str), material, sizeof(material));
    if (ok) {
        memcpy(a->k_mac, material, URDOS_SC484_KEY_LEN);
        memcpy(a->kic, &material[URDOS_SC484_KEY_LEN], URDOS_SC484_KEY_LEN);
        memcpy(a->kid, &material[2u * URDOS_SC484_KEY_LEN], URDOS_SC484_KEY_LEN);
    }
    urdos_wipe(material, sizeof(material));
    return ok;
}

static bool truncated(const uint8_t *key, size_t key_len, const uint8_t *in, size_t len, uint8_t out[URDOS_SC484_ID_LEN])
{
    uint8_t mac[URDOS_SHA256_LEN];
    bool ok = urdos_hmac_sha256(key, key_len, in, len, mac);

    /* "truncated to first 16 bytes as defined in IETF RFC 2104" (clause 7.3). */
    memcpy(out, mac, URDOS_SC484_ID_LEN);
    urdos_wipe(mac, sizeof(mac));
    return ok;
}

bool urdos_sc484_csamac(const urdos_sc484_agreement *a, uint8_t tsca, uint8_t tsim, uint8_t out[URDOS_SC484_ID_LEN])
{
    /* Clause 7.3: CSAMAC = HMAC-SHA-256(K_MAC, MSA_ID || Tnonce || TSCA || TSIM || CSA_ID || Unonce || UCA || UIM). */
    uint8_t in[4u * URDOS_SC484_ID_LEN + 4u];
    size_t at = 0u;

    memcpy(&in[at], a->msa_id, URDOS_SC484_ID_LEN);
    at += URDOS_SC484_ID_LEN;
    memcpy(&in[at], a->tnonce, URDOS_SC484_ID_LEN);
    at += URDOS_SC484_ID_LEN;
    in[at++] = tsca;
    in[at++] = tsim;
    memcpy(&in[at], a->csa_id, URDOS_SC484_ID_LEN);
    at += URDOS_SC484_ID_LEN;
    memcpy(&in[at], a->unonce, URDOS_SC484_ID_LEN);
    at += URDOS_SC484_ID_LEN;
    in[at++] = a->uca;
    in[at++] = a->uim;
    return truncated(a->k_mac, URDOS_SC484_KEY_LEN, in, at, out);
}

bool urdos_sc484_sscmac(const urdos_sc484_agreement *a, uint8_t out[URDOS_SC484_ID_LEN])
{
    /* Clause 7.3: SSCMAC = HMAC-SHA-256(K_MAC, CSA_ID || Unonce || UCA || UIM || CSAMAC). */
    uint8_t in[3u * URDOS_SC484_ID_LEN + 2u];
    size_t at = 0u;

    memcpy(&in[at], a->csa_id, URDOS_SC484_ID_LEN);
    at += URDOS_SC484_ID_LEN;
    memcpy(&in[at], a->unonce, URDOS_SC484_ID_LEN);
    at += URDOS_SC484_ID_LEN;
    in[at++] = a->uca;
    in[at++] = a->uim;
    memcpy(&in[at], a->csamac, URDOS_SC484_ID_LEN);
    at += URDOS_SC484_ID_LEN;
    return truncated(a->k_mac, URDOS_SC484_KEY_LEN, in, at, out);
}

uint8_t urdos_sc484_choose_cipher(uint8_t tsca)
{
    /* The one row of the table the card has built: AES-128 in CBC mode (clause 7.3, TS 102 225 v19 clause 5.1.2). */
    return ((tsca & 0x04u) != 0u) ? 0x04u : 0x00u;
}

uint8_t urdos_sc484_choose_integrity(uint8_t tsim)
{
    /* Both built rows: the keyed AES-128 CMAC before CRC32, which only the encryption protects. */
    if ((tsim & 0x04u) != 0u) {
        return 0x04u;
    }
    return ((tsim & 0x01u) != 0u) ? 0x01u : 0x00u;
}

bool urdos_sc484_checksum(uint8_t uim, const uint8_t kid[URDOS_SC484_KEY_LEN], const uint8_t *data, size_t len,
                          uint8_t out[URDOS_SC484_CHECKSUM])
{
    if (uim == 0x04u) {
        /* "AES with 128 bit key length in CMAC mode ... truncated to the first 64 bits (8 bytes)" (clause 7.3). */
        return urdos_aes_cmac(kid, URDOS_SC484_KEY_LEN, data, len, out, URDOS_SC484_CHECKSUM);
    }
    if (uim == 0x01u) {
        /*
         * CRC 32 of TS 102 225 v19 clause 5.1.3.2, its four octets the register's highest first (the order of that
         * document's Annex B), in the eight of the checksum (Tables 10.1 and 10.4) followed by four '00'.
         */
        uint32_t crc = urdos_crc32(0u, data, len);

        put32(out, crc);
        memset(&out[4], 0, 4u);
        return true;
    }
    return false;
}

/* ---- the TLVs of MANAGE SECURE CHANNEL (clause 11.1.20, one-octet tags; lengths by TS 101 220 v19 clause 7.1) ---- */

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t at;
} walk_t;

/* The next object of a walk: false at the end, or for one that does not read (then *broken). */
static bool walk_next(walk_t *w, uint8_t *tag, const uint8_t **value, size_t *value_len, bool *broken)
{
    uint32_t length = 0u;
    size_t n;

    if (w->at >= w->len) {
        return false;
    }
    if (w->len - w->at < 2u) {
        *broken = true;
        return false;
    }
    *tag = w->data[w->at];
    n = urdos_bertlv_length_parse(&w->data[w->at + 1u], w->len - w->at - 1u, &length);
    if (n == 0u || length > w->len - w->at - 1u - n) {
        *broken = true;
        return false;
    }
    *value = &w->data[w->at + 1u + n];
    *value_len = length;
    w->at += 1u + n + length;
    return true;
}

/*
 * The one object of `tag` in data, `want` octets long (0: any length); false when it is missing, twice there, of
 * another length, or when any object does not read.
 */
static bool field(const uint8_t *data, size_t len, uint8_t tag, size_t want, const uint8_t **value, size_t *value_len)
{
    walk_t w = { data, len, 0u };
    uint8_t t = 0u;
    const uint8_t *v = NULL;
    size_t n = 0u;
    bool broken = false;
    unsigned found = 0u;

    while (walk_next(&w, &t, &v, &n, &broken)) {
        if (t == tag) {
            found++;
            *value = v;
            *value_len = n;
        }
    }
    return !broken && found == 1u && (want == 0u || *value_len == want);
}

/* The objects of a value must all read to its end: TS 102 223's "consistent" lengths hold here too. */
static bool reads(const uint8_t *data, size_t len)
{
    walk_t w = { data, len, 0u };
    uint8_t t;
    const uint8_t *v;
    size_t n;
    bool broken = false;

    while (walk_next(&w, &t, &v, &n, &broken)) {
    }
    return !broken;
}

typedef struct {
    uint8_t *data;
    size_t cap;
    size_t len;
    bool overflow;
} out_t;

static void put_tlv(out_t *o, uint8_t tag, const uint8_t *value, size_t len)
{
    uint8_t head[1u + URDOS_BERTLV_LENGTH_MAX];
    size_t h;

    head[0] = tag;
    h = 1u + urdos_bertlv_length_put((uint32_t)len, &head[1]);
    if (o->overflow || o->cap - o->len < h + len) {
        o->overflow = true;
        return;
    }
    memcpy(&o->data[o->len], head, h);
    if (len != 0u) {
        memcpy(&o->data[o->len + h], value, len);
    }
    o->len += h + len;
}

/* The objects of out after its first octets, wrapped in a TLV of `tag` (the '73' or '53' of clause 11.1.20.1). */
static void wrap(out_t *o, uint8_t tag, size_t from)
{
    uint8_t head[1u + URDOS_BERTLV_LENGTH_MAX];
    size_t body = o->len - from;
    size_t h;

    head[0] = tag;
    h = 1u + urdos_bertlv_length_put((uint32_t)body, &head[1]);
    if (o->overflow || o->cap - o->len < h) {
        o->overflow = true;
        return;
    }
    memmove(&o->data[from + h], &o->data[from], body);
    memcpy(&o->data[from], head, h);
    o->len += h;
}

/* ---- the endpoints (clause 11.1.20.2; TS 102 484 v11.2 clauses 6.1 and 7.1) ---- */

static bool usim_rn(const urdos_fs *fs, urdos_node adf)
{
    uint8_t name[URDOS_DF_NAME_MAX];
    size_t len = urdos_fs_df_name(fs, adf, name);

    return len >= 7u && memcmp(name, RID_3GPP, sizeof(RID_3GPP)) == 0 && get16(&name[5]) == CODE_USIM_RN;
}

/* Whether the application of this ADF takes nothing but its secure channel: a key that says so, or Annex L.3's USIM-RN. */
static bool adf_requires(const urdos_card *card, urdos_node adf)
{
    uint8_t raw[URDOS_SC484_KEY_OCTETS];
    uint8_t name[URDOS_DF_NAME_MAX];
    size_t len;
    uint8_t index;
    bool required;

    if (adf == URDOS_NODE_NONE || !urdos_card_has_files(card)) {
        return false;
    }
    required = usim_rn(card->fs, adf);
    len = urdos_fs_df_name(card->fs, adf, name);
    for (index = 0u; !required && index < URDOS_SC484_KEYS; index++) {
        required = key_read(card->fs, index, raw) && raw[K_ENDPOINT] == URDOS_SC484_ENDPOINT_APPLICATION &&
                   (raw[K_FLAGS] & FLAG_REQUIRED) != 0u && same(&raw[K_UAPP], raw[K_UAPP_LEN], name, len);
    }
    urdos_wipe(raw, sizeof(raw));
    return required;
}

static uint8_t free_connections(const urdos_sc484 *sc)
{
    uint8_t i;
    uint8_t n = 0u;

    for (i = 0u; i < URDOS_SC484_CONNECTION_SAS; i++) {
        n = (uint8_t)(n + ((sc->csa[i].state == URDOS_SC484_CSA_FREE) ? 1u : 0u));
    }
    return n;
}

/* The level of the APDU running now, NULL outside every secure channel. */
static const urdos_sc484_csa *container(const urdos_sc484 *sc)
{
    return (sc->running < URDOS_SC484_DEPTH && sc->running < sc->depth) ? &sc->csa[sc->level[sc->running].csa] : NULL;
}

/*
 * Table 11.22 (page 122): UICC_ID, and an "Endpoint information" TLV per endpoint available: one per key whose key
 * agreement the card can carry out, the eCAT ones aside (TS 102 484 v11.2 clause 12.1: discovered by TS 102 223).
 * "If this command is sent via any existing secure channel, then the endpoints returned shall be the end points that are
 * currently available at the UICC end of this secure channel": the applications behind the platform's channel, the
 * application of its own.
 */
static urdos_sw endpoints(urdos_card *card, out_t *o)
{
    uint8_t iccid[ICCID_LEN];
    uint8_t raw[URDOS_SC484_KEY_OCTETS];
    uint8_t seen[URDOS_SC484_KEYS][2u + URDOS_SC484_UICC_APPLI_MAX];
    uint8_t seen_count = 0u;
    const urdos_sc484_csa *via = container(&card->sc484);
    uint8_t index;

    if (!urdos_sc484_uicc_id(card, iccid)) {
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    put_tlv(o, URDOS_SC484_TAG_UICC_ID, iccid, sizeof(iccid));
    for (index = 0u; index < URDOS_SC484_KEYS; index++) {
        uint8_t info[7u + URDOS_SC484_UICC_APPLI_MAX];
        uint8_t endpoint;
        uint8_t i;
        bool known = false;
        urdos_node adf = URDOS_NODE_NONE;

        if (!key_read(card->fs, index, raw) || (raw[K_FLAGS] & FLAG_WEAK) != 0u) {
            continue;
        }
        endpoint = raw[K_ENDPOINT];
        if (endpoint == URDOS_SC484_ENDPOINT_ECAT) {
            continue;
        }
        if (endpoint == URDOS_SC484_ENDPOINT_APPLICATION) {
            adf = adf_named(card->fs, &raw[K_UAPP], raw[K_UAPP_LEN]);
            if (adf == URDOS_NODE_NONE) {
                continue;
            }
        }
        if (via != NULL && (endpoint != URDOS_SC484_ENDPOINT_APPLICATION ||
                            (via->endpoint == URDOS_SC484_ENDPOINT_APPLICATION && via->adf != adf))) {
            continue;
        }
        /* One endpoint per UICC_appli_ID, however many terminals hold keys for it. */
        for (i = 0u; i < seen_count; i++) {
            known = known || (seen[i][0] == endpoint && same(&seen[i][2], seen[i][1], &raw[K_UAPP], raw[K_UAPP_LEN]));
        }
        if (known) {
            continue;
        }
        seen[seen_count][0] = endpoint;
        seen[seen_count][1] = raw[K_UAPP_LEN];
        memcpy(&seen[seen_count][2], &raw[K_UAPP], raw[K_UAPP_LEN]);
        seen_count++;
        info[0] = (endpoint == URDOS_SC484_ENDPOINT_APPLICATION) ? 0x02u : 0x01u;
        info[1] = 0x01u; /* accessible via the APDU interface */
        info[2] = (uint8_t)(0x04u | URDOS_SC484_CONCURRENT(free_connections(&card->sc484)) |
                            ((((raw[K_FLAGS] & FLAG_REQUIRED) != 0u) || (adf != URDOS_NODE_NONE && usim_rn(card->fs, adf)))
                                 ? URDOS_SC484_REQUIRED
                                 : 0u));
        info[3] = 0x02u; /* strong pre-shared keys, proprietary pre-agreed */
        info[4] = CONTAINER;
        /* "If the Endpoint Secure channel capability indicates support of TLS ... else this shall be set to 'FFFF'". */
        info[5] = 0xFFu;
        info[6] = 0xFFu;
        /* The AID of an application; for the platform's channels the identifier their keys name. */
        memcpy(&info[7], &raw[K_UAPP], raw[K_UAPP_LEN]);
        put_tlv(o, URDOS_SC484_TAG_ENDPOINT, info, 7u + raw[K_UAPP_LEN]);
    }
    urdos_wipe(raw, sizeof(raw));
    return o->overflow ? URDOS_SW_TECHNICAL_PROBLEM : URDOS_SW_OK;
}

/* ---- Establish SA - Master SA (clause 11.1.20.3; TS 102 484 v11.2 clause 7.2) ---- */

static urdos_sw master_sa(urdos_card *card, const uint8_t *data, size_t len, out_t *o)
{
    const uint8_t *agreement = NULL;
    urdos_sc484_labels labels;
    uint8_t record[URDOS_SC484_MASTER_RECORD];
    uint8_t limits[URDOS_SC484_LIMITS_LEN];
    uint8_t ms[URDOS_SC484_MS_LEN];
    uint8_t msa_id[URDOS_SC484_ID_LEN];
    uint8_t chosen;
    uint8_t endpoint;
    uint8_t key_index = 0u;
    uint8_t slot;
    size_t n = 0u;
    urdos_node adf = URDOS_NODE_NONE;
    urdos_sw sw;

    memset(&labels, 0, sizeof(labels));
    if (!reads(data, len) || !field(data, len, URDOS_SC484_TAG_KEY_AGREEMENT, 0u, &agreement, &n) || n < 1u ||
        !field(data, len, URDOS_SC484_TAG_TERMINAL_ID, 0u, &labels.terminal_id, &labels.terminal_id_len) ||
        !field(data, len, URDOS_SC484_TAG_TERMINAL_APPLI_ID, 0u, &labels.terminal_appli, &labels.terminal_appli_len) ||
        !field(data, len, URDOS_SC484_TAG_UICC_IDENTIFIER, 0u, &labels.uicc_id, &labels.uicc_id_len) ||
        !field(data, len, URDOS_SC484_TAG_UICC_APPLI_ID, 0u, &labels.uicc_appli, &labels.uicc_appli_len)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (same(labels.uicc_appli, labels.uicc_appli_len, PLATFORM_ID, sizeof(PLATFORM_ID))) {
        endpoint = URDOS_SC484_ENDPOINT_PLATFORM;
    } else if (same(labels.uicc_appli, labels.uicc_appli_len, CAT_ID, sizeof(CAT_ID))) {
        endpoint = URDOS_SC484_ENDPOINT_CAT;
    } else {
        endpoint = URDOS_SC484_ENDPOINT_APPLICATION;
        adf = adf_named(card->fs, labels.uicc_appli, labels.uicc_appli_len);
    }
    /*
     * TS 102 221 v18.4 clause 8.9: the platform's channel "shall only be allowed on logical channel 0", and "Logical
     * channel 0 cannot be a secure channel for application to application secure channel". Of the key agreements only
     * the strong pre-shared keys are built (urdos/sc484.h); none in common is a refusal "with the SW1 SW2 set to
     * 'Execution error - no information given, state of non-volatile memory unchanged'" (TS 102 484 v11.2 clause 7.2).
     */
    chosen = (uint8_t)(agreement[0] & 0x02u);
    if ((endpoint == URDOS_SC484_ENDPOINT_PLATFORM && card->channel != 0u) ||
        (endpoint == URDOS_SC484_ENDPOINT_APPLICATION && (card->channel == 0u || adf == URDOS_NODE_NONE)) || chosen == 0u) {
        if (endpoint == URDOS_SC484_ENDPOINT_PLATFORM && chosen == 0u) {
            /* Clause 9.1: "if there are no available mechanisms for key agreement ... the UICC shall allow the non-secured APDU commands". */
            card->sc484.platform_policy = POLICY_OPEN;
        }
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    for (slot = 0u; slot < URDOS_SC484_MASTER_SAS; slot++) {
        if (!master_read(card, slot, record)) {
            break;
        }
    }
    if (slot == URDOS_SC484_MASTER_SAS) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    sw = urdos_sc484_master(card, endpoint, &labels, &key_index, msa_id, ms, limits);
    if (sw != URDOS_SW_OK) {
        if (sw == URDOS_SW_EXEC_MEMORY_UNCHANGED && endpoint == URDOS_SC484_ENDPOINT_PLATFORM) {
            card->sc484.platform_policy = POLICY_OPEN;
        }
        urdos_wipe(ms, sizeof(ms));
        return sw;
    }
    memset(record, 0, sizeof(record));
    record[M_USED] = 1u;
    record[M_KEY] = key_index;
    memcpy(&record[M_MSA_ID], msa_id, sizeof(msa_id));
    memcpy(&record[M_MS], ms, sizeof(ms));
    record[M_ENDPOINT] = endpoint;
    urdos_wipe(ms, sizeof(ms));
    if (!master_write(card, slot, record)) {
        urdos_wipe(record, sizeof(record));
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    urdos_wipe(record, sizeof(record));
    /*
     * "a UICC application becomes implicitly selected upon successful completion of a MANAGE SECURE CHANNEL - Establish
     * SA - Master SA command" (TS 102 221 v18.4 clause 8.9; TS 31.102 v19.5 Annex L.2 for the USIM-RN).
     */
    if (endpoint == URDOS_SC484_ENDPOINT_APPLICATION && card->sel.adf != adf) {
        uint8_t name[URDOS_DF_NAME_MAX];
        urdos_command select;
        urdos_response ignored;
        uint8_t nothing[URDOS_RESPONSE_MAX];

        memset(&select, 0, sizeof(select));
        select.cla = (uint8_t)(card->channel < 4u ? card->channel : (0x40u | (card->channel - 4u)));
        select.ins = urdos_ins_rows[URDOS_CMD_SELECT].ins;
        select.p1 = 0x04u;
        select.p2 = 0x0Cu;
        select.has_p3 = true;
        select.data = name;
        select.data_len = (uint16_t)urdos_fs_df_name(card->fs, adf, name);
        select.p3 = (uint8_t)select.data_len;
        ignored.buf = nothing;
        ignored.len = 0u;
        if (urdos_cmd_select(card, &select, &ignored) != URDOS_SW_OK) {
            /* The application does not take the selection (not shareable elsewhere): no channel either. */
            (void)master_end(card, slot);
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
    }
    /* Table 11.24: the method taken, b8 for the key that exists; and the MSA_ID. */
    {
        uint8_t taken = (uint8_t)(chosen | URDOS_SC484_PSK_EXISTS);

        put_tlv(o, URDOS_SC484_TAG_KEY_AGREEMENT, &taken, 1u);
    }
    put_tlv(o, URDOS_SC484_TAG_MSA_ID, msa_id, sizeof(msa_id));
    if (endpoint == URDOS_SC484_ENDPOINT_PLATFORM && card->sc484.platform_policy == POLICY_UNDECIDED) {
        card->sc484.platform_policy = POLICY_NEGOTIATING;
    }
    return URDOS_SW_OK;
}

/* ---- Establish SA - Connection SA (clause 11.1.20.4; TS 102 484 v11.2 clause 7.3) ---- */

static urdos_sw connection_sa(urdos_card *card, const uint8_t *data, size_t len, out_t *o)
{
    const uint8_t *algorithms = NULL;
    const uint8_t *msa_id = NULL;
    const uint8_t *tnonce = NULL;
    uint8_t record[URDOS_SC484_MASTER_RECORD];
    uint8_t raw[URDOS_SC484_KEY_OCTETS];
    uint8_t random[2u * URDOS_SC484_ID_LEN];
    uint8_t value[2];
    urdos_sc484_agreement a;
    urdos_sc484_csa *csa = NULL;
    size_t n;
    int slot;
    uint8_t i;
    urdos_node adf = URDOS_NODE_NONE;
    urdos_sw sw = URDOS_SW_OK;

    if (!reads(data, len) || !field(data, len, URDOS_SC484_TAG_ALGORITHMS, 2u, &algorithms, &n) ||
        !field(data, len, URDOS_SC484_TAG_MSA_ID, URDOS_SC484_ID_LEN, &msa_id, &n) ||
        !field(data, len, URDOS_SC484_TAG_TNONCE, URDOS_SC484_ID_LEN, &tnonce, &n)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    slot = master_find(card, msa_id, record);
    if (slot < 0) {
        return URDOS_SW_INCORRECT_DATA;
    }
    memset(&a, 0, sizeof(a));
    /* A Master SA whose key went with its limit went with it (clause 5.1.4.5). */
    if (!key_read(card->fs, record[M_KEY], raw)) {
        (void)master_end(card, (uint8_t)slot);
        sw = URDOS_SW_SECURITY_SESSION_EXPIRED;
    } else if (get32(&record[M_CSAS]) >= get32(&raw[K_LIMITS + 4u])) {
        /* Bytes 5 to 8 of the CL: "Once this limit is reached the Master SA and Connection SAs based on it shall be terminated". */
        sw = master_end(card, (uint8_t)slot) ? URDOS_SW_SECURITY_SESSION_EXPIRED : URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    if (sw == URDOS_SW_OK && record[M_ENDPOINT] == URDOS_SC484_ENDPOINT_APPLICATION) {
        adf = adf_named(card->fs, &raw[K_UAPP], raw[K_UAPP_LEN]);
        /* The channel the application is selected on, never the basic one (TS 102 221 v18.4 clause 8.9). */
        if (adf == URDOS_NODE_NONE || card->sel.adf != adf || card->channel == 0u) {
            sw = URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    } else if (sw == URDOS_SW_OK && record[M_ENDPOINT] == URDOS_SC484_ENDPOINT_PLATFORM && card->channel != 0u) {
        sw = URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    for (i = 0u; sw == URDOS_SW_OK && csa == NULL && i < URDOS_SC484_CONNECTION_SAS; i++) {
        if (card->sc484.csa[i].state == URDOS_SC484_CSA_FREE) {
            csa = &card->sc484.csa[i];
        }
    }
    if (sw == URDOS_SW_OK && csa == NULL) {
        sw = URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    a.uca = urdos_sc484_choose_cipher(algorithms[0]);
    a.uim = urdos_sc484_choose_integrity(algorithms[1]);
    if (sw == URDOS_SW_OK && (a.uca == 0u || a.uim == 0u)) {
        sw = URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    if (sw == URDOS_SW_OK) {
        sw = urdos_card_random(card, random, sizeof(random));
    }
    if (sw == URDOS_SW_OK) {
        memcpy(a.msa_id, msa_id, URDOS_SC484_ID_LEN);
        memcpy(a.ms, &record[M_MS], URDOS_SC484_MS_LEN);
        memcpy(a.tnonce, tnonce, URDOS_SC484_ID_LEN);
        memcpy(a.unonce, random, URDOS_SC484_ID_LEN);
        memcpy(a.csa_id, &random[URDOS_SC484_ID_LEN], URDOS_SC484_ID_LEN);
        put32(&record[M_CSAS], get32(&record[M_CSAS]) + 1u);
        if (!urdos_sc484_keys(&a) || !urdos_sc484_csamac(&a, algorithms[0], algorithms[1], a.csamac) ||
            !master_write(card, (uint8_t)slot, record)) {
            sw = URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
    }
    if (sw == URDOS_SW_OK) {
        memset(csa, 0, sizeof(*csa));
        csa->state = URDOS_SC484_CSA_AGREED;
        csa->master = (uint8_t)slot;
        csa->endpoint = record[M_ENDPOINT];
        csa->channel = card->channel;
        csa->adf = adf;
        csa->uca = a.uca;
        csa->uim = a.uim;
        memcpy(csa->csa_id, a.csa_id, URDOS_SC484_ID_LEN);
        memcpy(csa->unonce, a.unonce, URDOS_SC484_ID_LEN);
        memcpy(csa->csamac, a.csamac, URDOS_SC484_ID_LEN);
        memcpy(csa->k_mac, a.k_mac, URDOS_SC484_KEY_LEN);
        memcpy(csa->kic, a.kic, URDOS_SC484_KEY_LEN);
        memcpy(csa->kid, a.kid, URDOS_SC484_KEY_LEN);
        /* Bytes 9 to 16 of the CL: the transactions of the Connection SA. */
        csa->limit = get64(&raw[K_LIMITS + 8u]);
        value[0] = a.uca;
        value[1] = a.uim;
        put_tlv(o, URDOS_SC484_TAG_ALGORITHMS, value, 2u);
        put_tlv(o, URDOS_SC484_TAG_CSA_ID, a.csa_id, URDOS_SC484_ID_LEN);
        put_tlv(o, URDOS_SC484_TAG_UNONCE, a.unonce, URDOS_SC484_ID_LEN);
        put_tlv(o, URDOS_SC484_TAG_CSAMAC, a.csamac, URDOS_SC484_ID_LEN);
    }
    urdos_wipe(&a, sizeof(a));
    urdos_wipe(record, sizeof(record));
    urdos_wipe(raw, sizeof(raw));
    urdos_wipe(random, sizeof(random));
    return sw;
}

/* ---- Start Secure Channel (clause 11.1.20.5; TS 102 484 v11.2 clauses 7.3 and 7.4) ---- */

static urdos_sw start(urdos_card *card, const uint8_t *data, size_t len, out_t *o)
{
    const uint8_t *algorithms = NULL;
    const uint8_t *csa_id = NULL;
    const uint8_t *sscmac = NULL;
    const uint8_t *size = NULL;
    urdos_sc484_csa *csa = NULL;
    urdos_sc484_agreement a;
    uint8_t expected[URDOS_SC484_ID_LEN];
    uint8_t taken = 0u;
    uint8_t session;
    uint8_t i;
    size_t n;
    bool ok;

    if (!reads(data, len) || !field(data, len, URDOS_SC484_TAG_ALGORITHMS, 2u, &algorithms, &n) ||
        !field(data, len, URDOS_SC484_TAG_CSA_ID, URDOS_SC484_ID_LEN, &csa_id, &n) ||
        !field(data, len, URDOS_SC484_TAG_SSCMAC, URDOS_SC484_ID_LEN, &sscmac, &n) ||
        !field(data, len, URDOS_SC484_TAG_CONTAINER_SIZE, 1u, &size, &n)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    for (i = 0u; i < URDOS_SC484_CONNECTION_SAS; i++) {
        if (card->sc484.csa[i].state == URDOS_SC484_CSA_AGREED && card->sc484.csa[i].channel == card->channel &&
            memcmp(card->sc484.csa[i].csa_id, csa_id, URDOS_SC484_ID_LEN) == 0) {
            csa = &card->sc484.csa[i];
        }
    }
    if (csa == NULL) {
        return URDOS_SW_INCORRECT_DATA;
    }
    memset(&a, 0, sizeof(a));
    memcpy(a.csa_id, csa->csa_id, URDOS_SC484_ID_LEN);
    memcpy(a.unonce, csa->unonce, URDOS_SC484_ID_LEN);
    memcpy(a.csamac, csa->csamac, URDOS_SC484_ID_LEN);
    memcpy(a.k_mac, csa->k_mac, URDOS_SC484_KEY_LEN);
    a.uca = csa->uca;
    a.uim = csa->uim;
    ok = urdos_sc484_sscmac(&a, expected);
    urdos_wipe(&a, sizeof(a));
    /*
     * Clause 7.3: "If SSCMAC' does not equal the value SSCMAC sent, then the UICC application shall terminate the
     * Connection SA establishment and set SW1 SW2 to 'Authentication error, application specific'". The algorithms
     * confirmed are the ones the card took, "Only one bit shall be indicated" in each (TS 102 221 v18.4 page 129).
     */
    if (!ok || !urdos_same_octets(expected, sscmac, URDOS_SC484_ID_LEN) || algorithms[0] != csa->uca || algorithms[1] != csa->uim) {
        urdos_wipe(csa, sizeof(*csa));
        urdos_wipe(expected, sizeof(expected));
        return ok ? URDOS_SW_AUTHENTICATION_ERROR : URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_wipe(expected, sizeof(expected));
    /* "The data container size set by the terminal shall be less or equal to the value indicated" by the endpoint (page 129). */
    if (size[0] == 0u || size[0] > CONTAINER) {
        return URDOS_SW_INCORRECT_DATA;
    }
    for (session = 0u; session < URDOS_SC484_SESSIONS; session++) {
        bool used = false;

        for (i = 0u; i < URDOS_SC484_CONNECTION_SAS; i++) {
            used = used || (card->sc484.csa[i].state == URDOS_SC484_CSA_STARTED && card->sc484.csa[i].session == session);
        }
        if (!used) {
            break;
        }
    }
    if (session == URDOS_SC484_SESSIONS) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    csa->state = URDOS_SC484_CSA_STARTED;
    csa->session = session;
    csa->container = size[0];
    /* "The transaction counter is reset when a new Connection SA is established" (TS 102 484 v11.2 clause 7.4). */
    csa->counter = 0u;
    csa->done = 0u;
    csa->phase = URDOS_SC484_IDLE;
    card->sc484.expired = (uint8_t)(card->sc484.expired & ~(1u << session));
    /* Table 11.28: the session number in b8 b7, the rest RFU; the response "encapsulated in BER-TLV using tag '53'". */
    taken = (uint8_t)(session << 6);
    put_tlv(o, URDOS_SC484_TAG_PLAIN, &taken, 1u);
    return URDOS_SW_OK;
}

/* ---- Terminate secure channel SA (clause 11.1.20.6; TS 102 484 v11.2 clause 7.5) ---- */

static urdos_sw terminate(urdos_card *card, const uint8_t *data, size_t len)
{
    walk_t w = { data, len, 0u };
    uint8_t tag = 0u;
    const uint8_t *value = NULL;
    size_t n = 0u;
    bool broken = false;
    unsigned masters = 0u;
    unsigned connections = 0u;
    int slot = -1;
    int owner = -1;
    uint8_t record[URDOS_SC484_MASTER_RECORD];
    uint8_t mac[URDOS_SC484_ID_LEN];
    uint8_t ending = 0u;
    uint8_t i;

    /*
     * "The command data shall contain either a Master_SA TLV only or a list of Connection_SA TLVs associated to the same
     * MSA. The UICC may reject the command when issued with a list of unrelated CSAs." Every MAC is checked before
     * anything ends: "Failure to terminate one or more Security Association(s) shall be indicated with an error status
     * word", '98 62' for a MAC that is wrong; one that names nothing is a success.
     */
    while (walk_next(&w, &tag, &value, &n, &broken)) {
        if (n != 2u * URDOS_SC484_ID_LEN || (tag != URDOS_SC484_TAG_MSA_ID && tag != URDOS_SC484_TAG_CSA_ID)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (tag == URDOS_SC484_TAG_MSA_ID) {
            masters++;
            slot = master_find(card, value, record);
            if (slot >= 0) {
                /* "If a Master SA is indicated then the MAC value shall be set to the first 16 bytes of HMAC SHA 256(MS, MSA_ID)". */
                bool ok = truncated(&record[M_MS], URDOS_SC484_MS_LEN, value, URDOS_SC484_ID_LEN, mac) &&
                          urdos_same_octets(mac, &value[URDOS_SC484_ID_LEN], URDOS_SC484_ID_LEN);

                urdos_wipe(record, sizeof(record));
                urdos_wipe(mac, sizeof(mac));
                if (!ok) {
                    return URDOS_SW_AUTHENTICATION_ERROR;
                }
            }
            continue;
        }
        connections++;
        for (i = 0u; i < URDOS_SC484_CONNECTION_SAS; i++) {
            urdos_sc484_csa *csa = &card->sc484.csa[i];
            bool ok;

            if (csa->state == URDOS_SC484_CSA_FREE || memcmp(csa->csa_id, value, URDOS_SC484_ID_LEN) != 0) {
                continue;
            }
            if (owner >= 0 && owner != csa->master) {
                return URDOS_SW_INCORRECT_DATA;
            }
            owner = csa->master;
            /* "If a Connection SA is indicated then the MAC value shall be set to the first 16 bytes of HMAC SHA 256(K_MAC, CSA_ID)". */
            ok = truncated(csa->k_mac, URDOS_SC484_KEY_LEN, value, URDOS_SC484_ID_LEN, mac) &&
                 urdos_same_octets(mac, &value[URDOS_SC484_ID_LEN], URDOS_SC484_ID_LEN);
            urdos_wipe(mac, sizeof(mac));
            if (!ok) {
                return URDOS_SW_AUTHENTICATION_ERROR;
            }
            ending = (uint8_t)(ending | (1u << i));
        }
    }
    if (broken || (masters != 0u && (masters != 1u || connections != 0u)) || (masters == 0u && connections == 0u)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (slot >= 0 && !master_end(card, (uint8_t)slot)) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    for (i = 0u; i < URDOS_SC484_CONNECTION_SAS; i++) {
        if ((ending & (1u << i)) != 0u) {
            urdos_wipe(&card->sc484.csa[i], sizeof(card->sc484.csa[i]));
        }
    }
    return URDOS_SW_OK;
}

/* ---- MANAGE SECURE CHANNEL: the blocks (clause 11.1.20.1) ---- */

static void msc_drop(urdos_sc484 *sc)
{
    urdos_wipe(sc->msc, sizeof(sc->msc));
    sc->msc_state = MSC_NONE;
    sc->msc_total = 0u;
    sc->msc_len = 0u;
    sc->msc_previous = 0u;
    sc->msc_sent = 0u;
}

/* The operation of the command data put together: its response, if any, in place of it. */
static urdos_sw operate(urdos_card *card)
{
    urdos_sc484 *sc = &card->sc484;
    uint8_t buffer[BLOCK_MAX + 1u];
    out_t o = { buffer, sizeof(buffer), 0u, false };
    uint32_t length = 0u;
    size_t head = 1u + urdos_bertlv_length_parse(&sc->msc[1], sc->msc_len - 1u, &length);
    urdos_sw sw;

    switch (sc->msc_p1) {
    case 0x01u:
        sw = master_sa(card, &sc->msc[head], length, &o);
        break;
    case 0x02u:
        sw = connection_sa(card, &sc->msc[head], length, &o);
        break;
    case 0x03u:
        sw = start(card, &sc->msc[head], length, &o);
        break;
    default:
        sw = terminate(card, &sc->msc[head], length);
        break;
    }
    if (sw == URDOS_SW_OK && o.overflow) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    }
    msc_drop(sc);
    if (sw != URDOS_SW_OK || o.len == 0u) {
        urdos_wipe(buffer, sizeof(buffer));
        return sw;
    }
    /* Start Secure Channel answers in '53' already; the others in '73' (pages 125 to 129). */
    if (buffer[0] != URDOS_SC484_TAG_PLAIN) {
        wrap(&o, URDOS_SC484_TAG_STRUCTURED, 0u);
    }
    if (o.overflow || o.len > sizeof(sc->msc)) {
        urdos_wipe(buffer, sizeof(buffer));
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    memcpy(sc->msc, buffer, o.len);
    urdos_wipe(buffer, sizeof(buffer));
    sc->msc_state = MSC_RESPONSE;
    sc->msc_len = (uint16_t)o.len;
    sc->msc_channel = card->channel;
    return URDOS_SW_WARN_RESPONSE_AVAILABLE;
}

static urdos_sw command_block(urdos_card *card, const urdos_command *cmd, uint8_t op, uint8_t block)
{
    urdos_sc484 *sc = &card->sc484;
    uint32_t length = 0u;
    size_t n;

    if (cmd->data_len == 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (block == 0x80u) {
        msc_drop(sc);
        /* The first block brings the '73' of the whole data and its length. */
        n = (cmd->data_len >= 2u && cmd->data[0] == URDOS_SC484_TAG_STRUCTURED)
                ? urdos_bertlv_length_parse(&cmd->data[1], cmd->data_len - 1u, &length)
                : 0u;
        if (n == 0u || 1u + n + length > sizeof(sc->msc) || cmd->data_len > 1u + n + length) {
            return URDOS_SW_INCORRECT_DATA;
        }
        sc->msc_state = MSC_COMMAND;
        sc->msc_p1 = op;
        sc->msc_channel = card->channel;
        sc->msc_total = (uint16_t)(1u + n + length);
    } else {
        if (sc->msc_state != MSC_COMMAND || sc->msc_p1 != op || sc->msc_channel != card->channel) {
            msc_drop(sc);
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (block == 0x40u) {
            /* "Retransmit previous block of command data": it takes the place of the one before. */
            sc->msc_len = sc->msc_previous;
        }
        if (cmd->data_len > sc->msc_total - sc->msc_len) {
            msc_drop(sc);
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    sc->msc_previous = sc->msc_len;
    memcpy(&sc->msc[sc->msc_len], cmd->data, cmd->data_len);
    sc->msc_len = (uint16_t)(sc->msc_len + cmd->data_len);
    /* "As long as the UICC has not received all segments of the command data it shall answer with SW1 SW2 '63 F1'". */
    if (sc->msc_len < sc->msc_total) {
        return URDOS_SW_WARN_MORE_EXPECTED;
    }
    return operate(card);
}

static urdos_sw response_block(urdos_card *card, const urdos_command *cmd, urdos_response *resp, uint8_t op, uint8_t block)
{
    urdos_sc484 *sc = &card->sc484;
    uint16_t from;
    uint16_t take;
    uint16_t le = (cmd->p3 == 0u) ? 256u : cmd->p3;

    if (op == 0x00u && block == 0xA0u) {
        out_t o = { sc->msc, sizeof(sc->msc), 0u, false };
        urdos_sw sw;

        msc_drop(sc);
        sw = endpoints(card, &o);
        if (sw != URDOS_SW_OK) {
            msc_drop(sc);
            return sw;
        }
        wrap(&o, URDOS_SC484_TAG_STRUCTURED, 0u);
        if (o.overflow) {
            msc_drop(sc);
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        sc->msc_state = MSC_RESPONSE;
        sc->msc_p1 = 0u;
        sc->msc_channel = card->channel;
        sc->msc_len = (uint16_t)o.len;
    } else if (sc->msc_state != MSC_RESPONSE || sc->msc_p1 != op || sc->msc_channel != card->channel) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    from = (block == 0xA0u) ? 0u : (block == 0x20u) ? sc->msc_sent : sc->msc_previous;
    if (from >= sc->msc_len) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    take = (uint16_t)(sc->msc_len - from);
    if (take > BLOCK_MAX) {
        take = BLOCK_MAX;
    }
    /*
     * The block is handed out only to an Le that takes it: a larger one is told its length ('6C XX', TS 102 221 v18.4
     * clause 7.3.1.1.5.1), so that the block that is asked again is the same; a smaller one takes as much as it asks.
     */
    if (le > take) {
        return URDOS_SW_REPEAT_WITH_LE(take);
    }
    take = le;
    memcpy(resp->buf, &sc->msc[from], take);
    resp->len = take;
    sc->msc_previous = from;
    sc->msc_sent = (uint16_t)(from + take);
    /* "As long as the UICC has not sent all segments of the response data it shall answer with SW1 SW2 '62 F1'". */
    return (sc->msc_sent < sc->msc_len) ? URDOS_SW_WARN_MORE_DATA : URDOS_SW_OK;
}

urdos_sw urdos_cmd_manage_secure_channel(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    /* "RFU bits in P1 and P2 shall be ignored by the UICC" (clause 11.1.20.1): P1 b8 to b5, P2 b5 to b1. */
    uint8_t op = (uint8_t)(cmd->p1 & 0x0Fu);
    uint8_t block = (uint8_t)(cmd->p2 & URDOS_SC484_P2_BLOCK);
    bool known = false;
    bool response = false;

#define URDOS_SC484_P2_ROW(value, name, is_response) \
    if (block == (value)) {                          \
        known = true;                                \
        response = (is_response);                    \
    }
    URDOS_SC484_P2_TABLE(URDOS_SC484_P2_ROW)
#undef URDOS_SC484_P2_ROW
    if (!urdos_card_has_files(card)) {
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    if (op > 0x04u || !known || (op == 0x00u && !response)) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    return response ? response_block(card, cmd, resp, op, block) : command_block(card, cmd, op, block);
}

/* ---- the security policy (TS 102 484 v11.2 clauses 5.3, 9.1, 9.2; TS 31.102 v19.5 Annex L.3) ---- */

static bool outside_platform(int index)
{
#define URDOS_SC484_ROW(name) || index == (int)URDOS_CMD_##name
    return false URDOS_SC484_OUTSIDE_PLATFORM(URDOS_SC484_ROW);
#undef URDOS_SC484_ROW
}

static bool inside_cat(int index)
{
#define URDOS_SC484_ROW(name) || index == (int)URDOS_CMD_##name
    return false URDOS_SC484_INSIDE_CAT(URDOS_SC484_ROW);
#undef URDOS_SC484_ROW
}

/*
 * The status a refused command answers: '69 89', "Command not allowed - secure channel - security not satisfied" (TS
 * 102 221 v18.4 Table 10.13), where Table 10.16 gives it the command; else '69 85', which TS 31.102 v19.5 clause 7.3.2
 * gives AUTHENTICATE and GET IDENTITY in a USIM; else '69 00'. tests/test_sc484.c holds each to its column.
 */
urdos_sw urdos_sc484_refusal(int index)
{
    switch (index) {
    case URDOS_CMD_STATUS:
    case URDOS_CMD_CREATE_FILE:
    case URDOS_CMD_DELETE_FILE:
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    case URDOS_CMD_AUTHENTICATE:
    case URDOS_CMD_GET_IDENTITY:
    case URDOS_CMD_SUSPEND_UICC:
    case URDOS_CMD_MANAGE_LSI:
    case URDOS_CMD_MANAGE_SECURE_CHANNEL:
    case URDOS_CMD_TRANSACT_DATA:
    case URDOS_CMD_RESIZE_FILE:
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    case URDOS_CMD_SELECT:
    case URDOS_CMD_READ_BINARY:
    case URDOS_CMD_READ_RECORD:
    case URDOS_CMD_UPDATE_BINARY:
    case URDOS_CMD_UPDATE_RECORD:
    case URDOS_CMD_SEARCH_RECORD:
    case URDOS_CMD_INCREASE:
    case URDOS_CMD_VERIFY_PIN:
    case URDOS_CMD_CHANGE_PIN:
    case URDOS_CMD_DISABLE_PIN:
    case URDOS_CMD_ENABLE_PIN:
    case URDOS_CMD_UNBLOCK_PIN:
    case URDOS_CMD_DEACTIVATE_FILE:
    case URDOS_CMD_ACTIVATE_FILE:
    case URDOS_CMD_GET_CHALLENGE:
    case URDOS_CMD_TERMINAL_PROFILE:
    case URDOS_CMD_ENVELOPE:
    case URDOS_CMD_FETCH:
    case URDOS_CMD_TERMINAL_RESPONSE:
    case URDOS_CMD_MANAGE_CHANNEL:
    case URDOS_CMD_RETRIEVE_DATA:
    case URDOS_CMD_SET_DATA:
    case URDOS_CMD_TERMINAL_CAPABILITY:
        return URDOS_SW_SECURE_CHANNEL_NOT_SATISFIED;
    default:
        /* A security domain's command and the GlobalPlatform class, which Table 10.16 has no column for. */
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
}

static bool started(const urdos_sc484 *sc, uint8_t endpoint, int channel)
{
    uint8_t i;

    for (i = 0u; i < URDOS_SC484_CONNECTION_SAS; i++) {
        if (sc->csa[i].state == URDOS_SC484_CSA_STARTED && sc->csa[i].endpoint == endpoint &&
            (channel < 0 || sc->csa[i].channel == (uint8_t)channel)) {
            return true;
        }
    }
    return false;
}

urdos_sw urdos_sc484_check(urdos_card *card, int index, uint8_t channel, uint8_t p1)
{
    urdos_sc484 *sc = &card->sc484;
    const urdos_sc484_csa *in = container(sc);
    uint8_t i;

    /* GET RESPONSE is the transport's (Table 9.1), in and outside every channel. */
    if (index == (int)URDOS_CMD_GET_RESPONSE) {
        return URDOS_SW_OK;
    }
    /* A channel closed takes its Connection SAs with it: nothing secures a channel that is not there. */
    for (i = 0u; i < URDOS_SC484_CONNECTION_SAS; i++) {
        if (sc->csa[i].state != URDOS_SC484_CSA_FREE && !urdos_channel_is_open(card, sc->csa[i].channel)) {
            urdos_wipe(&sc->csa[i], sizeof(sc->csa[i]));
        }
    }
    if (in == NULL) {
        if (started(sc, URDOS_SC484_ENDPOINT_PLATFORM, -1)) {
            /*
             * Clause 9.1: "while a platform to platform secure channel is active, the UICC shall reject APDUs on any other
             * logical channel"; clause 5.3: "each platform shall prevent communication, outside of this secure channel".
             */
            if (channel != 0u) {
                return URDOS_SW_CHANNEL_NOT_SUPPORTED;
            }
            if (!outside_platform(index)) {
                return urdos_sc484_refusal(index);
            }
        } else if (sc->platform_policy != POLICY_OPEN) {
            /*
             * A card that requires the channel takes the first command as the terminal's answer: "the terminal shall
             * negotiate the Secured APDU - Platform to Platform secure channel immediately following the PPS procedure";
             * a terminal that sends anything else does not support it, and "the UICC shall allow the non-secured APDU
             * commands". Once negotiation began, "it shall only process the following APDUs outside" (Table 9.1).
             */
            if (sc->platform_policy == POLICY_UNDECIDED) {
                sc->platform_policy = (urdos_sc484_platform_required(card) && index == (int)URDOS_CMD_MANAGE_SECURE_CHANNEL)
                                          ? POLICY_NEGOTIATING
                                          : POLICY_OPEN;
            }
            if (sc->platform_policy == POLICY_NEGOTIATING && !outside_platform(index)) {
                return urdos_sc484_refusal(index);
            }
        }
    } else if (in->endpoint == URDOS_SC484_ENDPOINT_CAT) {
        /* Clause 9.2: "all CAT APDUs ... shall be processed inside of the secure channel. No other APDUs are allowed inside". */
        return inside_cat(index) ? URDOS_SW_OK : urdos_sc484_refusal(index);
    } else if (in->endpoint == URDOS_SC484_ENDPOINT_APPLICATION) {
        /* An application's channel is its logical channel, and carries no channel of its own (clause 5.2). */
        if (channel != in->channel) {
            return URDOS_SW_CHANNEL_NOT_SUPPORTED;
        }
        return (index == (int)URDOS_CMD_MANAGE_SECURE_CHANNEL || index == (int)URDOS_CMD_TRANSACT_DATA) ? urdos_sc484_refusal(index)
                                                                                                         : URDOS_SW_OK;
    }
    /* Clause 5.3: "Once a platform to platform CAT secure channel is established, each platform shall prevent CAT communication, outside". */
    if (inside_cat(index) && started(sc, URDOS_SC484_ENDPOINT_CAT, -1)) {
        return urdos_sc484_refusal(index);
    }
    if (index == (int)URDOS_CMD_MANAGE_SECURE_CHANNEL || index == (int)URDOS_CMD_TRANSACT_DATA || index == (int)URDOS_CMD_MANAGE_CHANNEL) {
        return URDOS_SW_OK;
    }
    /*
     * Clause 5.3: "each application that has an endpoint for this channel shall prevent communication, outside of this
     * secure channel"; an endpoint that requires its channel takes nothing else at all (TS 31.102 v19.5 Annex L.3: "The
     * USIM-RN shall allow communication only via 'Secured APDU' secure channel"), but the SELECT by AID that selects it
     * explicitly "in clear text prior to secure channel establishment" (Annex L.2) and the toolkit's commands, which "are
     * not issued on the secure channel" (Annex L.4).
     */
    if (started(sc, URDOS_SC484_ENDPOINT_APPLICATION, channel)) {
        return urdos_sc484_refusal(index);
    }
    if (inside_cat(index) || (index == (int)URDOS_CMD_SELECT && p1 == 0x04u)) {
        return URDOS_SW_OK;
    }
    return adf_requires(card, card->sel.adf) ? urdos_sc484_refusal(index) : URDOS_SW_OK;
}

void urdos_sc484_clear(urdos_card *card)
{
    uint8_t policy = POLICY_UNDECIDED;

    urdos_wipe(&card->sc484, sizeof(card->sc484));
    card->sc484.platform_policy = policy;
    card->sc484.running = URDOS_SC484_DEPTH;
}
