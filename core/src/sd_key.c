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
 * UrdOS: the keys of a security domain as PUT KEY and STORE DATA bring them (core/src/sd_key.h).
 * GlobalPlatform Card Specification v2.4 ("GPCS") clauses 11.1.8 to 11.1.13, 11.8.2.3 and
 * 11.11.4; Common Implementation Configuration v2.1 ("CIC") chapter 4 and clauses 5.11 and 5.14.4.
 */
#include <string.h>

#include "sd_key.h"
#include "sd_status_check.h"
#include "urdos/mask.h"
#include "urdos/sd_install.h"
#include "urdos/crypto.h"
#include "urdos/platform.h"
#include "urdos/privilege.h"
#include "dap.h"
#include "urdos/scp81.h"
#include "urdos/tdea.h"
#include "urdos/wipe.h"

#define AES_TYPE URDOS_SD_AES_TYPE
#define ECC_PUBLIC_LEN 65u
#define ECC_PRIVATE_LEN 32u
#define UNCOMPRESSED 0x04u
/* Table 11-19b: a leading '00' and the SCP identifier, SCP03 '03' and SCP80 '80' (GPCS v2.4 section 10.7). */
#define PURPOSE_SCP03 0x0003u
#define PURPOSE_SCP80 0x0080u

bool urdos_sd_dgi_of(uint16_t dgi, urdos_sd_dgi_row *row)
{
#define DGI_ROW(value, name, ciphered_, component_, taken_) \
    if (dgi == (value)) {                                    \
        row->dgi = (value);                                  \
        row->ciphered = (ciphered_);                         \
        row->component = (component_);                       \
        row->taken = (taken_);                               \
        return true;                                         \
    }
    URDOS_SD_DGI_TABLE(DGI_ROW)
#undef DGI_ROW
    return false;
}

urdos_sw urdos_sd_auto_personalize(urdos_card *card, bool platform, uint8_t domain)
{
    urdos_fs *fs;
    urdos_sd sd;
    uint8_t state = 0u;

    /* On the platform, a Supplementary Security Domain a SEMS script made. */
    if (card == NULL || (platform && !urdos_sd_platform_ssd(card, domain)) || (fs = urdos_domain_fs(card, platform)) == NULL ||
        !urdos_sd_install_auto_personalized(fs, domain) ||
        !urdos_sd_read(fs, domain, &sd) || urdos_sd_own_state_check(fs, domain, &sd, URDOS_SD_PERSONALIZED, &state) != URDOS_SW_OK) {
        return URDOS_SW_OK;
    }
    if (!urdos_sd_life_cycle_write(fs, domain, state)) {
        urdos_tx_doom(urdos_card_tx(card));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return URDOS_SW_OK;
}

urdos_sw urdos_sd_dek_strength(const urdos_card *card, const urdos_sd_call *call, uint8_t dek_version, uint8_t key_type, size_t key_len)
{
    uint8_t policy = 0u;
    size_t policy_len = 0u;
    urdos_sd_keyset set;
    const urdos_fs *fs;
    bool shorter;

    /*
     * Whatever the policy, a triple DES Key-DEK (112 bits of strength at most, SP 800-57 Part
     * 1 Rev. 5 clause 5.6.1.1 Table 2) deciphers triple DES keys alone, so a legacy SCP80 key
     * set never makes an AES, SCP03 or SCP81 key (GPCS v2.4 clause 11.8.2.3.4: "It is
     * recommended to encrypt AES keys using an AES Key-DEK with the same or higher strength").
     */
    if (card != NULL && call != NULL && key_type != URDOS_SD_DES_TYPE && (fs = urdos_domain_fs(card, call->platform)) != NULL &&
        urdos_sd_keyset_read(fs, call->key_domain, dek_version, &set)) {
        bool des_dek = set.keys[2].type == URDOS_SD_DES_TYPE;

        urdos_wipe(&set, sizeof(set));
        if (des_dek) {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    if (card == NULL || call == NULL || card->platform == NULL || key_type != URDOS_SD_AES_TYPE ||
        !urdos_platform_get(card->platform, URDOS_PLATFORM_KEY_DEK_POLICY, &policy, sizeof(policy), &policy_len) || policy_len != 1u ||
        policy != 1u) {
        return URDOS_SW_OK;
    }
    fs = urdos_domain_fs(card, call->platform);
    if (fs == NULL || !urdos_sd_keyset_read(fs, call->key_domain, dek_version, &set) ||
        set.keys[2].type != URDOS_SD_AES_TYPE) {
        urdos_wipe(&set, sizeof(set));
        return URDOS_SW_OK;
    }
    shorter = set.keys[2].len < key_len;
    urdos_wipe(&set, sizeof(set));
    return shorter ? URDOS_SW_INCORRECT_DATA : URDOS_SW_OK;
}

bool urdos_sd_aes_kcv_holds(const uint8_t *key, size_t len, const uint8_t kcv[3])
{
    uint8_t block[URDOS_AES_BLOCK];
    bool ok;

    /* Annex B.8: sixteen octets '01' under the key; the first three. A424: the new key masked (urdos/mask.h). */
    memset(block, 0x01, sizeof(block));
    ok = urdos_mask_aes_block(key, len, false, block, block) && urdos_same_octets(block, kcv, 3u);
    urdos_wipe(block, sizeof(block));
    return ok;
}

static bool scp81_version(uint8_t version)
{
    return version >= URDOS_SD_SCP81_FIRST && version <= URDOS_SD_SCP81_LAST;
}

bool urdos_sd_psk_kcv_holds(const uint8_t *key, size_t len, uint8_t algorithm, const uint8_t kcv[3])
{
    uint8_t mine[3];
    bool ok = urdos_scp81_kcv((algorithm == 0u) ? 0x10u : algorithm, key, len, mine) && urdos_same_octets(mine, kcv, 3u);

    urdos_wipe(mine, sizeof(mine));
    return ok;
}

bool urdos_sd_scp81_key(const urdos_card *card, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t *type, uint8_t *out, uint8_t cap,
                        uint8_t *len)
{
    urdos_sd_record r;
    bool ok;

    *len = 0u;
    /* b8 of the domain octet names the platform's file system (urdos/scp81.h). */
    const urdos_fs *fs = (card == NULL) ? NULL
                         : URDOS_SCP81_DOMAIN_ON_PLATFORM(domain) ? ((card->platform != NULL) ? &card->platform->fs : NULL)
                         : (urdos_card_has_files(card) ? card->fs : NULL);

    ok = fs != NULL && scp81_version(kvn) && urdos_sd_record_for_holder(fs, URDOS_SCP81_DOMAIN_INDEX(domain), kvn, kid, &r) &&
         r.count == 1u && r.c[0].len <= cap;
    if (ok) {
        *type = r.c[0].type;
        memcpy(out, &r.values[r.c[0].at], r.c[0].len);
        *len = (uint8_t)r.c[0].len;
    }
    urdos_wipe(&r, sizeof(r));
    return ok;
}

bool urdos_sd_scp81_parameters(const urdos_card *card, uint8_t domain, uint8_t tag, uint8_t *out, uint16_t cap, uint16_t *len)
{
    size_t n = 0u;
    /* b8 of the domain octet names the platform's file system (urdos/scp81.h). */
    const urdos_fs *fs = (card == NULL) ? NULL
                         : URDOS_SCP81_DOMAIN_ON_PLATFORM(domain) ? ((card->platform != NULL) ? &card->platform->fs : NULL)
                         : (urdos_card_has_files(card) ? card->fs : NULL);
    bool ok = fs != NULL && (tag == 0x85u || tag == 0xF4u) && urdos_sd_store_get(fs, URDOS_SCP81_DOMAIN_INDEX(domain), tag, out, cap, &n);

    *len = ok ? (uint16_t)n : 0u;
    return ok;
}

static const urdos_sd_component *component(const urdos_sd_record *r, uint8_t type)
{
    uint8_t i;

    for (i = 0u; i < r->count; i++) {
        if (r->c[i].type == type) {
            return &r->c[i];
        }
    }
    return NULL;
}

static urdos_sw verdict(urdos_key_check check)
{
    return (check == URDOS_KEY_USABLE) ? URDOS_SW_OK : (check == URDOS_KEY_NOT_CHECKED) ? URDOS_SW_TECHNICAL_PROBLEM : URDOS_SW_INCORRECT_DATA;
}

/* The curve an 'F0' component names: its one or two octets (GPCS v2.4 B.4.2: "bit b8 of the first byte indicating a coding on 2 bytes"). */
static bool reference_of(const urdos_sd_record *r, const urdos_sd_component *f0, uint16_t *reference)
{
    const uint8_t *v = &r->values[f0->at];

    if (f0->len == 1u && (v[0] & 0x80u) == 0u) {
        *reference = v[0];
        return true;
    }
    if (f0->len == 2u && (v[0] & 0x80u) != 0u) {
        *reference = (uint16_t)((v[0] << 8) | v[1]);
        return true;
    }
    return false;
}

/* An ECC key with its reference (Table 11-73): on a curve the card knows, its point or scalar of the curve's lengths. */
static urdos_sw ecc_key(const urdos_sd_record *r, const urdos_sd_component *key, bool public_key)
{
    const urdos_sd_component *f0 = component(r, URDOS_KEY_ECC_REFERENCE);
    uint16_t reference = 0u;
    urdos_curve_use use;
    const uint8_t *v = &r->values[key->at];

    if (f0 == NULL || !reference_of(r, f0, &reference)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    use = urdos_gp_curve_use(reference);
    if (use == URDOS_CURVE_REFUSED) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (use == URDOS_CURVE_LENGTHS_ONLY) {
        /* brainpoolP256t1: the lengths of GPCS v2.4 clause 11.3.3.1.1 ("'40' (ECC 256)" after the '04', "'20'"). */
        return (public_key ? (key->len == ECC_PUBLIC_LEN && v[0] == UNCOMPRESSED) : key->len == ECC_PRIVATE_LEN) ? URDOS_SW_OK
                                                                                                             : URDOS_SW_INCORRECT_DATA;
    }
    return verdict(public_key ? urdos_ecc_public_check((uint8_t)reference, v, key->len)
                              : urdos_ecc_private_check((uint8_t)reference, v, key->len));
}

bool urdos_sd_des_key_allowed(uint8_t version, uint8_t id, const uint8_t *key, size_t len)
{
    /*
     * TS 102 225 v18.0.0 clauses 5.1.2 and 5.1.3.1 (KIc and KID) with Annex A.1 (key '03' the DEK, TS 102 226 v12.0.0
     * clause 8.2.1.5: "If a DES key is used to cipher a key value, the ciphering mode shall be ECB"); TS 102 226 v12.0.0
     * clauses 8.2.1.3.2.2.3 and 8.2.1.3.2.5.3 ("If DES is used, MAC in CBC mode"), key '02' of version '11'; GPCS v2.4
     * clause C.3's DAP of a DES key, the Retail MAC of clause B.1.2.2 with keying option 2 (16 octets).
     */
    if (key == NULL || !urdos_tdea_bundle_valid(key, len)) {
        return false;
    }
    if (version >= URDOS_SD_SCP80_FIRST && version <= URDOS_SD_SCP80_LAST) {
        return id >= 1u && id <= URDOS_SD_KEYS;
    }
    if (version == URDOS_SD_DAP_VERSION) {
        return id == 2u;
    }
    return version == URDOS_KVN_DAP && id == URDOS_KID_MECHANISM && len == URDOS_TDEA_KEY2;
}

urdos_sw urdos_sd_key_check(const urdos_sd_record *r)
{
    const urdos_sd_component *a1 = component(r, URDOS_KEY_RSA_N);
    const uint8_t *values = r->values;
    uint8_t i;
    uint8_t j;

    if (r->count == 0u || r->count > URDOS_SD_COMPONENTS_MAX) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "Each "keyCompontents" shall be specified only once per key" (TCA v3.4.1 clause 8.6.3); a type twice is no key here. */
    for (i = 0u; i < r->count; i++) {
        if (r->c[i].len == 0u || urdos_gp_key_type_use(r->c[i].type) != URDOS_KEY_TYPE_USED) {
            return URDOS_SW_INCORRECT_DATA;
        }
        for (j = (uint8_t)(i + 1u); j < r->count; j++) {
            if (r->c[i].type == r->c[j].type) {
                return URDOS_SW_INCORRECT_DATA;
            }
        }
    }
    /*
     * SCP81's key versions '40' to '4F' hold "the PSK TLS key and the DEK" (GP Amendment B v1.2 clause
     * 3.3.2), a PSK of type '85' (clause 3.9) as long as the session takes (urdos/scp81.h) or an AES key;
     * a PSK at any other version is no key of the card's. A DES DEK is refused by Table 11-16 already.
     */
    if (r->count == 1u && r->c[0].type == URDOS_KEY_TLS_PSK) {
        return (scp81_version(r->version) && r->c[0].len <= URDOS_SCP81_PSK_MAX) ? URDOS_SW_OK : URDOS_SW_INCORRECT_DATA;
    }
    if (scp81_version(r->version) && !(r->count == 1u && r->c[0].type == AES_TYPE)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* A DES key is a triple DES bundle, at the versions urdos_sd_des_key_allowed names (the DAP Verification key '73'). */
    if (r->count == 1u && r->c[0].type == URDOS_SD_DES_TYPE) {
        return (r->c[0].at <= r->values_len && r->c[0].len <= r->values_len - r->c[0].at &&
                urdos_sd_des_key_allowed(r->version, r->id, &values[r->c[0].at], r->c[0].len))
                   ? URDOS_SW_OK
                   : URDOS_SW_INCORRECT_DATA;
    }
    if (r->count == 1u && r->c[0].type == AES_TYPE) {
        /* CIC v2.1 clause 5.11.2.3.1: "If the actual length of the Key Component Value is not a valid length for the specified Key Type". */
        return (r->c[0].len == 16u || r->c[0].len == 24u || r->c[0].len == 32u) ? URDOS_SW_OK : URDOS_SW_INCORRECT_DATA;
    }
    if (r->count == 2u && a1 != NULL && component(r, URDOS_KEY_RSA_E) != NULL) {
        const urdos_sd_component *a0 = component(r, URDOS_KEY_RSA_E);

        return verdict(urdos_rsa_public_check(&values[a1->at], a1->len, &values[a0->at], a0->len));
    }
    if (r->count == 2u && component(r, URDOS_KEY_RSA_D) != NULL) {
        const urdos_sd_component *n = (a1 != NULL) ? a1 : component(r, URDOS_KEY_RSA_N_PRIVATE);
        const urdos_sd_component *d = component(r, URDOS_KEY_RSA_D);

        return (n == NULL) ? URDOS_SW_INCORRECT_DATA : verdict(urdos_rsa_private_check(&values[n->at], n->len, &values[d->at], d->len));
    }
    if (r->count == 5u && component(r, URDOS_KEY_RSA_P) != NULL && component(r, URDOS_KEY_RSA_Q) != NULL
        && component(r, URDOS_KEY_RSA_PQ) != NULL && component(r, URDOS_KEY_RSA_DP1) != NULL && component(r, URDOS_KEY_RSA_DQ1) != NULL) {
        uint16_t half = r->c[0].len;

        for (i = 0u; i < 5u; i++) {
            if (r->c[i].len != half) {
                return URDOS_SW_INCORRECT_DATA;
            }
        }
        return verdict(urdos_rsa_crt_check(&values[component(r, URDOS_KEY_RSA_P)->at], &values[component(r, URDOS_KEY_RSA_Q)->at],
                                           &values[component(r, URDOS_KEY_RSA_PQ)->at], &values[component(r, URDOS_KEY_RSA_DP1)->at],
                                           &values[component(r, URDOS_KEY_RSA_DQ1)->at], half));
    }
    if (r->count == 2u && component(r, URDOS_KEY_ECC_PUBLIC) != NULL) {
        return ecc_key(r, component(r, URDOS_KEY_ECC_PUBLIC), true);
    }
    if (r->count == 2u && component(r, URDOS_KEY_ECC_PRIVATE) != NULL) {
        return ecc_key(r, component(r, URDOS_KEY_ECC_PRIVATE), false);
    }
    return URDOS_SW_INCORRECT_DATA;
}

uint8_t urdos_sd_key_default_access(uint8_t version)
{
    return (uint8_t)(urdos_sd_keyset_version(version) ? URDOS_SD_ACCESS_ANY : URDOS_SD_ACCESS_DOMAIN);
}

urdos_sw urdos_sd_key_attributes_check(const urdos_sd *sd, uint8_t version, const urdos_sd_key_attributes *a)
{
    unsigned purpose;
    bool held = false;

    /* Table 11-19: '00', '01', '02' and 'FF' "Not available"; '03' to '1F' RFU, '20' to 'FE' proprietary (none here). */
    if (a->access > URDOS_SD_ACCESS_APPLICATIONS && a->access != 0xFFu) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (a->usage_len > 2u || a->details_len > URDOS_SD_PURPOSE_DETAILS_MAX || (a->purpose_len != 0u && a->purpose_len != 2u)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (a->purpose_len == 0u) {
        return (a->details_len == 0u) ? URDOS_SW_OK : URDOS_SW_INCORRECT_DATA;
    }
    purpose = ((unsigned)a->purpose[0] << 8) | a->purpose[1];
    if (urdos_sd_scp03_version(version)) {
        held = purpose == PURPOSE_SCP03;
    } else if (version >= URDOS_SD_SCP80_FIRST && version <= URDOS_SD_SCP80_LAST) {
        held = purpose == PURPOSE_SCP80;
    } else {
        /* The DAP key set '11' (TS 102 226 v19 clause 8.2.1.3.2.2.3) and the records: the mechanism, with its privilege. */
        switch (purpose) {
        case URDOS_SD_PURPOSE_TOKEN:
            held = version != URDOS_SD_DAP_VERSION && urdos_privilege_held(sd->privileges, (uint32_t)URDOS_PRIV_TOKEN_VERIFICATION);
            break;
        case URDOS_SD_PURPOSE_RECEIPT:
            held = version != URDOS_SD_DAP_VERSION && urdos_privilege_held(sd->privileges, (uint32_t)URDOS_PRIV_RECEIPT_GENERATION);
            break;
        case URDOS_SD_PURPOSE_DAP:
            held = urdos_privilege_held(sd->privileges, (uint32_t)URDOS_PRIV_DAP_VERIFICATION)
                   || urdos_privilege_held(sd->privileges, (uint32_t)URDOS_PRIV_MANDATED_DAP_VERIFICATION);
            break;
        case URDOS_SD_PURPOSE_LFDB:
            held = version != URDOS_SD_DAP_VERSION && urdos_privilege_held(sd->privileges, (uint32_t)URDOS_PRIV_CIPHERED_LOAD_FILE_DATA_BLOCK);
            break;
        default:
            /* '7004' CASD and Confidential Setup (Amendment A, row A101), the reserved and proprietary values. */
            held = false;
            break;
        }
    }
    return held ? URDOS_SW_OK : URDOS_SW_INCORRECT_DATA;
}

/* A replacement keeps the components' types and lengths, and an 'F0' its curve. */
static bool same_shape(const urdos_sd_record *had, const urdos_sd_record *now)
{
    uint8_t i;

    if (had->count != now->count) {
        return false;
    }
    for (i = 0u; i < now->count; i++) {
        const urdos_sd_component *c = component(had, now->c[i].type);

        if (c == NULL || c->len != now->c[i].len) {
            return false;
        }
        if (c->type == URDOS_KEY_ECC_REFERENCE && memcmp(&had->values[c->at], &now->values[now->c[i].at], c->len) != 0) {
            return false;
        }
    }
    return true;
}

/*
 * The attributes of a replacement: "the same Key Purpose and Details" as a replaced key that has them; what is not
 * given, the replaced key's ("If any optional key attribute is not present for an existing key, it may be provided").
 */
static bool replaced_attributes(const urdos_sd_key_attributes *had, urdos_sd_key_attributes *now, bool access_given)
{
    if (had->purpose_len != 0u) {
        if (now->purpose_len == 0u) {
            now->purpose_len = had->purpose_len;
            memcpy(now->purpose, had->purpose, sizeof(now->purpose));
            now->details_len = had->details_len;
            memcpy(now->details, had->details, sizeof(now->details));
        } else if (memcmp(now->purpose, had->purpose, 2u) != 0 || now->details_len != had->details_len
                   || memcmp(now->details, had->details, had->details_len) != 0) {
            return false;
        }
    }
    if (!access_given) {
        now->access = had->access;
        now->access_given = had->access_given;
    } else {
        now->access_given = 1u;
    }
    if (now->usage_len == 0u) {
        now->usage_len = had->usage_len;
        memcpy(now->usage, had->usage, sizeof(now->usage));
    }
    return true;
}

static urdos_sw storage_failed(urdos_card *card)
{
    if (card != NULL) {
        urdos_tx_doom(urdos_card_tx(card));
    }
    return URDOS_SW_EXEC_MEMORY_PROBLEM;
}

bool urdos_sd_keyset_complete(const urdos_sd_keyset *set)
{
    uint8_t k;

    for (k = 0u; k < URDOS_SD_KEYS; k++) {
        if (set->keys[k].type != AES_TYPE) {
            return false;
        }
    }
    return true;
}

/*
 * CIC-01: CIC v2.1 clause 3.2.5.4 (page 26), and 3.3.5.4 for a supplementary domain: "Initially, the
 * Default Key Set is the first Secure Channel Key Set loaded"; "If the KVN does not change ... the Key Set
 * remains the Default Key Set"; "If a new KVN is specified ... The new Key Set (with the new KVN) becomes
 * the new Default Key Set". The default is the store's '7F0D' mark (urdos/sd.h); unmarked, the lowest
 * complete SCP03 set is it, so a set first loaded where no other complete one is gets the mark, and a set
 * moved that was the default (marked, or the lowest unmarked) takes the mark with it. SCP03 alone has the
 * concept (GPCS v2.4 clause 11.11.4.3). In the transaction. A276: from PUT KEY (core/src/sd_cmd.c) and
 * from STORE DATA's key DGIs (core/src/sd_perso.c) alike; and a set loaded below an unmarked default ("the
 * first Secure Channel Key Set loaded" stays it) marks the default it would otherwise take the place of.
 */
urdos_sw urdos_sd_default_follows(urdos_card *card, urdos_fs *fs, uint8_t domain, uint8_t old, uint8_t target)
{
    urdos_sd_store store;
    urdos_sd_keyset other;
    uint8_t marked;
    uint8_t lowest = 0u;
    uint8_t v;

    if (!urdos_sd_scp03_version(target)) {
        return URDOS_SW_OK;
    }
    memset(&other, 0, sizeof(other));
    for (v = URDOS_SD_SCP03_FIRST; v <= URDOS_SD_SCP03_LAST && lowest == 0u; v++) {
        if (v != target && urdos_sd_keyset_read(fs, domain, v, &other) && urdos_sd_keyset_complete(&other)) {
            lowest = v;
        }
    }
    urdos_wipe(&other, sizeof(other));
    if (!urdos_sd_store_load(fs, domain, &store)) {
        return URDOS_SW_OK;
    }
    marked = urdos_sd_store_default_kvn(&store);
    /*
     * The mark is written only where the unmarked rule (the lowest complete set) would name another set than the one the
     * clause makes the default: a first set loaded is the lowest already; a set moved that was the default needs the mark
     * unless it is now the lowest; a new set below an unmarked default would take its place, so the default is marked
     * where it is. A replacement under the same KVN changes nothing ("remains the Default Key Set").
     */
    if (old == 0u && lowest == 0u && marked != 0u && marked != target) {
        urdos_sd_store_set_default_kvn(&store, target);
    } else if (old == 0u && lowest != 0u && marked == 0u && target < lowest) {
        urdos_sd_store_set_default_kvn(&store, lowest);
    } else if (old != 0u && old != target && (marked == old || (marked == 0u && (lowest == 0u || lowest > old))) &&
               !(marked == 0u && (lowest == 0u || target < lowest))) {
        urdos_sd_store_set_default_kvn(&store, target);
    } else {
        return URDOS_SW_OK;
    }
    if (urdos_sd_store_save(fs, &store) != URDOS_SD_STORE_OK) {
        return storage_failed(card);
    }
    return URDOS_SW_OK;
}

/*
 * A276: CIC v2.1 clause 3.2.5.4 (page 26), "If key deletion is supported, the Default Key Set may be deleted":
 * a DELETE [key] that leaves nothing of the marked set takes the mark with it, so a set loaded later at that
 * KVN is no default by an old mark; the domain's default is then its lowest complete SCP03 set, or none.
 */
urdos_sw urdos_sd_default_forget(urdos_card *card, urdos_fs *fs, uint8_t domain, uint8_t version)
{
    urdos_sd_store store;

    if (!urdos_sd_scp03_version(version) || !urdos_sd_store_load(fs, domain, &store) || urdos_sd_store_default_kvn(&store) != version) {
        return URDOS_SW_OK;
    }
    urdos_sd_store_set_default_kvn(&store, 0u);
    if (urdos_sd_store_save(fs, &store) != URDOS_SD_STORE_OK) {
        return storage_failed(card);
    }
    return URDOS_SW_OK;
}

urdos_sw urdos_sd_record_keep(urdos_card *card, urdos_fs *fs, uint8_t domain, urdos_sd_record *record, bool access_given,
                              urdos_sd_keep_mode mode, uint8_t old_version)
{
    urdos_sd_record had;
    uint8_t target = record->version;
    bool exists = urdos_sd_record_read(fs, domain, target, record->id, &had);
    bool in_place = false;
    urdos_fs_error error;
    urdos_sw sw = URDOS_SW_OK;

    if (mode == URDOS_SD_KEEP_REPLACE) {
        bool moving = old_version != target;

        /* "When replacing keys, the KVN of the new key may deviate ... the SE shall check that the new KVN/KID does not identify a key already present". */
        if (moving && exists) {
            sw = URDOS_SW_INCORRECT_DATA;
        } else if (!urdos_sd_record_read(fs, domain, old_version, record->id, &had)) {
            sw = URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        } else if (!same_shape(&had, record) || !replaced_attributes(&had.attr, &record->attr, access_given)) {
            sw = URDOS_SW_INCORRECT_DATA;
        }
        in_place = true;
    } else if (exists) {
        if (mode == URDOS_SD_KEEP_ADD) {
            sw = URDOS_SW_INCORRECT_DATA;
        } else if (!same_shape(&had, record) || !replaced_attributes(&had.attr, &record->attr, access_given)) {
            sw = URDOS_SW_INCORRECT_DATA;
        }
        in_place = true;
    } else {
        record->attr.access_given = access_given ? 1u : 0u;
        if (!access_given) {
            record->attr.access = urdos_sd_key_default_access(target);
        }
        /* Table 11-78: '6A84' "Not enough memory space". */
        if (!urdos_sd_record_room(fs, record->values_len)) {
            sw = URDOS_SW_NOT_ENOUGH_MEMORY;
        }
    }
    urdos_wipe(&had, sizeof(had));
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (in_place && mode == URDOS_SD_KEEP_REPLACE && old_version != target) {
        /* The new values over the old key's objects, then relabelled: one record whole, in the command's transaction. */
        record->version = old_version;
        error = urdos_sd_record_write(fs, domain, record);
        record->version = target;
        if (error != URDOS_FS_OK || !urdos_sd_record_move(fs, domain, old_version, record->id, target)) {
            return storage_failed(card);
        }
        return URDOS_SW_OK;
    }
    error = urdos_sd_record_write(fs, domain, record);
    if (error == URDOS_FS_ERR_FULL) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    return (error == URDOS_FS_OK) ? URDOS_SW_OK : storage_failed(card);
}

/*
 * The image tool's key record, in the order of core/src/pkg_sd.c record_ends, so that a
 * profile's key record is the same object whether the card installs the package or urdos-mkimage
 * writes the script tools/upp2prov.py made of it (tests/test_upp_sd.py compares the two images).
 */
urdos_sw urdos_sd_record_profile(urdos_fs *fs, uint8_t domain, urdos_sd_record *record)
{
    urdos_sd me;
    urdos_sw sw;

    /* The access is given (true below): absent from the KeyObject it is '00', its DEFAULT. */
    if (scp81_version(record->version)) {
        record->attr.access = urdos_sd_key_default_access(record->version);
        record->attr.usage_len = 0u;
    }
    if (!urdos_sd_record_version(record->version) || record->id == 0u || record->id > 0x7Fu) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (!urdos_sd_read(fs, domain, &me)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    sw = urdos_sd_key_check(record);
    if (sw == URDOS_SW_OK) {
        sw = urdos_sd_key_attributes_check(&me, record->version, &record->attr);
    }
    if (sw == URDOS_SW_OK) {
        sw = urdos_sd_record_keep(NULL, fs, domain, record, true, URDOS_SD_KEEP_ADD, 0u);
    }
    return sw;
}

urdos_sw urdos_sd_keyset_keep(urdos_card *card, urdos_fs *fs, uint8_t domain, uint8_t version, uint8_t id, const urdos_sd_key *key,
                              bool access_given)
{
    urdos_sd_keyset set;
    urdos_sd_key now = *key;
    bool exists;
    bool object;
    urdos_fs_error error;
    urdos_sw sw = URDOS_SW_OK;

    /* AES keys, or the triple DES keys urdos_sd_des_key_allowed names. */
    if (id == 0u || id > URDOS_SD_KEYS ||
        (key->type != AES_TYPE && !(key->type == URDOS_SD_DES_TYPE && urdos_sd_des_key_allowed(version, id, key->data, key->len)))) {
        urdos_wipe(&now, sizeof(now));
        return URDOS_SW_INCORRECT_DATA;
    }
    memset(&set, 0, sizeof(set));
    object = urdos_sd_keyset_read(fs, domain, version, &set);
    exists = object && set.keys[id - 1u].type != 0u;
    if (exists) {
        const urdos_sd_key *had = &set.keys[id - 1u];

        /* GPCS v2.4 clause 11.11.4: "the same Key Length, the same Key Type, and ... the same Key Purpose and Details". */
        if (had->type != now.type || had->len != now.len || !replaced_attributes(&had->attr, &now.attr, access_given)) {
            sw = URDOS_SW_INCORRECT_DATA;
        }
        /* The MAC length goes with the replaced KID (TS 102 226 v19 clause 8.2.1.5.1 names it at creation alone). */
        now.mac_len = had->mac_len;
    } else {
        now.attr.access_given = access_given ? 1u : 0u;
        if (!access_given) {
            now.attr.access = urdos_sd_key_default_access(version);
        }
        if (!object && !urdos_sd_keyset_room(fs)) {
            sw = URDOS_SW_NOT_ENOUGH_MEMORY;
        }
    }
    if (sw == URDOS_SW_OK) {
        set.keys[id - 1u] = now;
        /* CIC v2.1 clause 5.11.2.1: the Sequence Counter of an SCP03 set is reset when a key of it changes; SCP80's replay counter is kept. */
        if (urdos_sd_scp03_version(version)) {
            memset(set.counter, 0, sizeof(set.counter));
        }
        error = urdos_sd_keyset_write(fs, domain, version, &set);
        if (error == URDOS_FS_ERR_FULL) {
            sw = URDOS_SW_NOT_ENOUGH_MEMORY;
        } else if (error != URDOS_FS_OK) {
            sw = storage_failed(card);
        }
    }
    urdos_wipe(&set, sizeof(set));
    urdos_wipe(&now, sizeof(now));
    return sw;
}
