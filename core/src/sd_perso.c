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
 * UrdOS: STORE DATA processed by a security domain itself (core/src/sd_key.h). GlobalPlatform Card
 * Specification v2.4 ("GPCS") clause 11.11 (pages 219 to 237), Common Implementation Configuration v2.1
 * ("CIC") clause 5.14 (pages 76 to 79), UICC Configuration v2.0 ("UICC-C") clause 5.13 and chapter 4
 * (pages 25 and 29), TCA v3.4.1 clauses 8.6.4 and 8.7.3 for the same writer under the profile package.
 *
 * A command's DGIs are read one after the other into what the command will write (the Data Store in RAM, the life cycle
 * state, the AID, the Default Key Set) and written at its end when every one held: "unsuccessful completion indicates
 * that no data have been modified" (CIC v2.1 page 76). The one exception is the clause's own: keys whose components
 * have all come are kept at once, and "If an error occurs after the expected number of keys or key components has
 * been received and processed ... the creation or update of keys or key components may not be rolled back" (GPCS
 * v2.4 page 226).
 */
#include "token.h"
#include <string.h>

#include "casd.h"
#include "sd_key.h"
#include "sd_scp11.h"
#include "sd_status_check.h"
#include "urdos/domain.h"
#include "urdos/ras_poll.h"
#include "urdos/der_out.h"
#include "urdos/scp03.h"
#include "urdos/wipe.h"

/* Table 11-89. */
#define P1_LAST 0x80u
#define P1_CIPHER_MASK 0x60u
#define P1_CIPHER_NONE 0x00u
#define P1_CIPHER_BY_DGI 0x20u
#define P1_CIPHER_RFU 0x40u
#define P1_CIPHER_ALL 0x60u
#define P1_FORMAT_MASK 0x18u
#define P1_FORMAT_DGI 0x08u
#define P1_FORMAT_TLV 0x10u
/* GPCS v2.4 clause 11.1.12: "on a single byte for length < 255 and on three bytes with a leading 0xFF". */
#define DGI_LONG 0xFFu
#define AES_BLOCK URDOS_AES_BLOCK
#define DIVERSIFICATION_LEN 10u
#define AID_MIN 5u
#define TAG_AID 0x004Fu
#define TAG_DIVERSIFICATION 0x00CFu
/* GPCS v2.4 Table 11-92 to 11-104: the tags of DGI '00B9'. */
#define TAG_B7 URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 23u)
#define TAG_B9 URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 25u)
#define TAG_TYPE URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u)
#define TAG_LENGTH URDOS_DER_TAG(URDOS_DER_CONTEXT, 1u)
#define TAG_ID URDOS_DER_TAG(URDOS_DER_CONTEXT, 2u)
#define TAG_VERSION URDOS_DER_TAG(URDOS_DER_CONTEXT, 3u)
#define TAG_KCV URDOS_DER_TAG(URDOS_DER_CONTEXT, 4u)
#define TAG_REFERENCE URDOS_DER_TAG(URDOS_DER_CONTEXT, 5u)
#define TAG_USAGE URDOS_DER_TAG(URDOS_DER_CONTEXT, 21u)
#define TAG_ACCESS URDOS_DER_TAG(URDOS_DER_CONTEXT, 22u)
#define TAG_PURPOSE URDOS_DER_TAG(URDOS_DER_CONTEXT, 23u)
#define TAG_DETAILS URDOS_DER_TAG(URDOS_DER_CONTEXT, 24u)
#define KCV_LEN 3u

void urdos_sd_perso_init(urdos_sd_perso *ctx, uint8_t *buf, uint16_t cap)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->buf = buf;
    ctx->cap = cap;
    if (buf != NULL) {
        urdos_wipe(buf, cap);
    }
}

void urdos_sd_perso_end(urdos_sd_perso *ctx)
{
    uint8_t *buf = ctx->buf;
    uint16_t cap = ctx->cap;

    if (buf != NULL) {
        urdos_wipe(buf, cap);
    }
    urdos_wipe(ctx, sizeof(*ctx));
    ctx->buf = buf;
    ctx->cap = cap;
}

/* ---- what one command will write ---- */

typedef struct {
    urdos_sd_store store;
    bool store_loaded;
    bool life_cycle_set;
    uint8_t life_cycle;
    bool aid_set;
    uint8_t aid_len;
    uint8_t aid[URDOS_SD_AID_MAX];
    /* A102: GP Amendment F v1.2 clause 6.7, 'A6' read (1) and its 'BF21' stored (2); other objects seen. */
    uint8_t certificate;
    uint8_t certificate_kid;
    uint8_t certificate_kvn;
    bool objects;
    /* The 'BF21' of this command, written only once the whole command was read. */
    const uint8_t *certificate_store;
    size_t certificate_len;
    /*
     * Certificate 3, the CA-KLOC Identifier of Table 6-28; 4, after 'A6' a whitelist's '92'
     * or '70' (Table 6-27); kept as certificate_store is, written at the command's end.
     */
    const uint8_t *identifier;
    size_t identifier_len;
    bool counter_given;
    uint16_t counter;
    bool list_given;
    const uint8_t *list;
    size_t list_len;
    /* DGI '7F21' of the CASD (GP Amendment A v1.2 clause 3.3.2), written at the command's end as 'BF21' is. */
    const uint8_t *casd_store;
    size_t casd_store_len;
} pending;

static urdos_sw store_of(const urdos_sd_perso_target *t, pending *w)
{
    if (!w->store_loaded) {
        if (!urdos_sd_store_load(t->fs, t->domain, &w->store)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        w->store_loaded = true;
    }
    return URDOS_SW_OK;
}

/* The Data Store's answers as GPCS v2.4 Table 11-90 and CIC v2.1 page 78 give them. */
static urdos_sw store_sw(urdos_sd_store_result result)
{
    switch (result) {
    case URDOS_SD_STORE_OK:
        return URDOS_SW_OK;
    case URDOS_SD_STORE_FULL:
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    case URDOS_SD_STORE_NOT_SUPPORTED:
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    case URDOS_SD_STORE_STORAGE:
        return URDOS_SW_TECHNICAL_PROBLEM;
    default:
        /* Malformed, refused ("a response of '6A80' shall be returned"), longer than its recorded maximum. */
        return URDOS_SW_INCORRECT_DATA;
    }
}

/* An AID '4F' may take: 5 to 16 octets (CIC v2.1 page 77), none of the eUICC's own, no other domain's. */
static bool aid_free(const urdos_sd_perso_target *t, const uint8_t *aid, size_t len)
{
    urdos_sd sd;
    uint8_t i;

    if (len < AID_MIN || len > URDOS_SD_AID_MAX || urdos_domain_aid_reserved(aid, (uint8_t)len)) {
        return false;
    }
    for (i = 0u; i < URDOS_SD_MAX; i++) {
        if (i != t->domain && urdos_sd_read(t->fs, i, &sd) && sd.aid_len == len && memcmp(sd.aid, aid, len) == 0) {
            return false;
        }
        if (t->other_fs != NULL && urdos_sd_read(t->other_fs, i, &sd) && sd.aid_len == len && memcmp(sd.aid, aid, len) == 0) {
            return false;
        }
    }
    return true;
}

/*
 * BER-TLV objects for the Data Store, from DGI '0070' or the TLV format: CIC v2.1 page 77, '6A80' for a value that is
 * no run of BER-TLV and for 'E0', 'C0', 'C1', 'CF' (urdos_sd_store_put); '4F' the ISD's new AID.
 */
static urdos_sw tlv_objects(const urdos_sd_perso_target *t, pending *w, const uint8_t *data, size_t len)
{
    urdos_der_item item;
    size_t at = 0u;
    urdos_der_in_status status;
    urdos_sw sw = store_of(t, w);

    if (sw != URDOS_SW_OK) {
        return sw;
    }
    while ((status = urdos_der_in_next(data, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        if (item.whole_length >= 1u && item.whole[0] == TAG_AID && item.whole_length == item.length + 2u) {
            if (!t->issuer || !aid_free(t, item.value, item.length)) {
                return URDOS_SW_INCORRECT_DATA;
            }
            w->aid_set = true;
            w->aid_len = (uint8_t)item.length;
            memcpy(w->aid, item.value, item.length);
            continue;
        }
        /*
         * GPCS v2.4 clause 11.11.5, the Token Identifier Deny List managed "with STORE DATA commands in BER-TLV
         * formatting": 'A0' adds identifiers, 'A1' removes them, at a domain with Token Verification alone.
         */
        if (item.whole_length >= 2u && (item.whole[0] == (uint8_t)URDOS_TAG_DENY_LIST || item.whole[0] == (uint8_t)URDOS_TAG_DENY_REMOVE)) {
            urdos_sd me;

            if (!urdos_sd_read(t->fs, t->domain, &me)) {
                return URDOS_SW_TECHNICAL_PROBLEM;
            }
            sw = urdos_deny_list_update(&w->store, &me, item.whole[0], item.value, item.length);
            if (sw != URDOS_SW_OK) {
                return sw;
            }
            continue;
        }
        sw = store_sw(urdos_sd_store_put_tlvs(&w->store, item.whole, item.whole_length, t->issuer));
        if (sw != URDOS_SW_OK) {
            return sw;
        }
    }
    return (status == URDOS_DER_IN_END) ? URDOS_SW_OK : URDOS_SW_INCORRECT_DATA;
}

/*
 * DGI '9F70' (CIC v2.1 page 77): one octet; for the ISD the card's Life Cycle State of Table 11-6 and Figure 5-1, for a
 * supplementary domain its own of Table 11-5 and Figure 5-3 (taken: UICC-C v2.0 page 29 "The DGI '9F70' shall be
 * supported by any Security Domain"). The transitions are SET STATUS's own (core/src/sd_status.c).
 */
static urdos_sw life_cycle(const urdos_sd_perso_target *t, pending *w, const uint8_t *v, size_t len)
{
    urdos_sd sd;
    uint8_t state = 0u;
    urdos_sw sw;

    if (len != 1u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!urdos_sd_read(t->fs, t->domain, &sd)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (w->life_cycle_set) {
        sd.life_cycle = w->life_cycle;
    }
    sw = t->issuer ? urdos_sd_card_state_check(t->card, &sd, v[0]) : urdos_sd_own_state_check(t->fs, t->domain, &sd, v[0], &state);
    if (sw == URDOS_SW_OK && !t->issuer) {
        w->life_cycle_set = true;
        w->life_cycle = state;
    }
    return sw;
}

/*
 * DGI '7F0D' (GPCS v2.4 clause 11.11.4.3, CIC v2.1 clause 5.14.4.1): "rejected with a '6985' error status if the
 * specified KVN does not identify an existing Secure Channel Key Set, identifies an incomplete Key Set, or identifies a
 * Key Set bound to a Secure Channel Protocol that does not support the concept of Default Key Set". Of this card's
 * protocols SCP03 has a Default Key Set; SCP80 has none ("The Key Version Number '00' ... has no meaning" there is
 * TS 102 225's KIc and KID, not a default).
 */
static urdos_sw default_key_set(const urdos_sd_perso_target *t, pending *w, const uint8_t *v, size_t len)
{
    urdos_sd_keyset set;
    bool complete = false;
    uint8_t k;
    urdos_sw sw;

    if (len != 1u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (urdos_sd_scp03_version(v[0]) && urdos_sd_keyset_read(t->fs, t->domain, v[0], &set)) {
        complete = set.keys[0].len == 16u || set.keys[0].len == 24u || set.keys[0].len == 32u;
        for (k = 0u; k < URDOS_SD_KEYS; k++) {
            complete = complete && set.keys[k].type == URDOS_SD_AES_TYPE && set.keys[k].len == set.keys[0].len;
        }
    }
    urdos_wipe(&set, sizeof(set));
    if (!complete) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    sw = store_of(t, w);
    if (sw == URDOS_SW_OK) {
        urdos_sd_store_set_default_kvn(&w->store, v[0]);
    }
    return sw;
}

/* ---- DGI '00B9' and the keys it announces ---- */

typedef struct {
    bool has_type, has_len, has_id, has_version, has_access, has_usage, has_purpose, has_details, has_kcv, has_reference;
    uint8_t type;
    uint16_t len;
    uint8_t id;
    uint8_t version;
    uint8_t access;
    uint8_t usage_len;
    uint8_t usage[2];
    uint8_t purpose[2];
    uint8_t details_len;
    uint8_t details[URDOS_SD_PURPOSE_DETAILS_MAX];
    uint8_t kcv[KCV_LEN];
    uint16_t reference;
} crt;

/* An unsigned length of one or two octets ('81', "1 or 2"), or a reference of one or two. */
static bool number_of(const urdos_der_item *item, uint16_t *out)
{
    if (item->length == 1u) {
        *out = item->value[0];
        return true;
    }
    if (item->length == 2u) {
        *out = (uint16_t)((item->value[0] << 8) | item->value[1]);
        return true;
    }
    return false;
}

/* The members of a 'B7' or a 'B9'; `b7` the template the common attributes are in (only 'B7' has '97' and '98', no 'B7' has '84' or '85'). */
static bool crt_read(const uint8_t *data, size_t len, bool b7, crt *c)
{
    urdos_der_item item;
    size_t at = 0u;
    urdos_der_in_status status;

    memset(c, 0, sizeof(*c));
    while ((status = urdos_der_in_next(data, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        bool ok;

        if (item.tag == TAG_TYPE && !c->has_type) {
            ok = item.length == 1u;
            c->type = ok ? item.value[0] : 0u;
            c->has_type = ok;
        } else if (item.tag == TAG_LENGTH && !c->has_len) {
            ok = number_of(&item, &c->len) && c->len != 0u;
            c->has_len = ok;
        } else if (item.tag == TAG_ID && !c->has_id) {
            ok = item.length == 1u;
            c->id = ok ? item.value[0] : 0u;
            c->has_id = ok;
        } else if (item.tag == TAG_VERSION && !c->has_version) {
            ok = item.length == 1u;
            c->version = ok ? item.value[0] : 0u;
            c->has_version = ok;
        } else if (item.tag == TAG_ACCESS && !c->has_access) {
            ok = item.length == 1u;
            c->access = ok ? item.value[0] : 0u;
            c->has_access = ok;
        } else if (item.tag == TAG_USAGE && !b7 && !c->has_usage) {
            ok = item.length == 1u || item.length == 2u;
            if (ok) {
                c->usage_len = (uint8_t)item.length;
                memcpy(c->usage, item.value, item.length);
            }
            c->has_usage = ok;
        } else if (item.tag == TAG_PURPOSE && b7 && !c->has_purpose) {
            ok = item.length == 2u;
            if (ok) {
                memcpy(c->purpose, item.value, 2u);
            }
            c->has_purpose = ok;
        } else if (item.tag == TAG_DETAILS && b7 && !c->has_details) {
            ok = item.length >= 1u && item.length <= URDOS_SD_PURPOSE_DETAILS_MAX;
            if (ok) {
                c->details_len = (uint8_t)item.length;
                memcpy(c->details, item.value, item.length);
            }
            c->has_details = ok;
        } else if (item.tag == TAG_KCV && !b7 && !c->has_kcv) {
            ok = item.length == KCV_LEN;
            if (ok) {
                memcpy(c->kcv, item.value, KCV_LEN);
            }
            c->has_kcv = ok;
        } else if (item.tag == TAG_REFERENCE && !b7 && !c->has_reference) {
            ok = number_of(&item, &c->reference);
            c->has_reference = ok;
        } else {
            /* A tag the tables do not have there, or one twice. */
            ok = false;
        }
        if (!ok) {
            return false;
        }
    }
    return status == URDOS_DER_IN_END;
}

/*
 * DGI '00B9' (Tables 11-92 to 11-104): zero or one 'B7' first, then the 'B9' of each key (symmetric scheme) or of each
 * component of one key (asymmetric schemes). "Key attributes present in TLV 'B7' shall be absent in TLV 'B9'"; "If TLV
 * 'B7' is present, Key Usage Qualifier may be absent in TLVs 'B9', else it shall be present"; Key Identifier and Key
 * Version Number in 'B7' or "with the same values in all TLVs 'B9'" for an asymmetric key; the Key Check Value
 * mandatory for a symmetric key; the reference CRT of an ECC key ('80' 'F0' and '85') with nothing else.
 */
static urdos_sw plan_read(urdos_sd_perso *ctx, const uint8_t *data, size_t len)
{
    urdos_sd_plan *plan = &ctx->plan;
    urdos_der_item item;
    crt common;
    crt one;
    size_t at = 0u;
    bool has_b7 = false;
    bool any = false;
    bool asymmetric = false;
    bool symmetric = false;
    urdos_der_in_status status;
    uint8_t i;

    memset(plan, 0, sizeof(*plan));
    memset(&common, 0, sizeof(common));
    while ((status = urdos_der_in_next(data, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        urdos_sd_plan_item *p;

        if (item.tag == TAG_B7 && !any && !has_b7) {
            if (!crt_read(item.value, item.length, true, &common)) {
                return URDOS_SW_INCORRECT_DATA;
            }
            has_b7 = true;
            continue;
        }
        if (item.tag != TAG_B9 || !crt_read(item.value, item.length, false, &one)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        any = true;
        if (plan->count >= URDOS_SD_COMPONENTS_MAX) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if ((one.has_type && common.has_type) || (one.has_len && common.has_len) || (one.has_id && common.has_id)
            || (one.has_version && common.has_version) || (one.has_access && common.has_access)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        p = &plan->item[plan->count];
        p->type = one.has_type ? one.type : common.type;
        p->len = one.has_len ? one.len : common.len;
        p->id = one.has_id ? one.id : common.id;
        p->version = one.has_version ? one.version : common.version;
        p->access_given = one.has_access || common.has_access;
        p->attr.access = one.has_access ? one.access : common.access;
        p->attr.usage_len = one.usage_len;
        p->attr.usage[0] = one.usage[0];
        p->attr.usage[1] = one.usage[1];
        p->attr.purpose_len = common.has_purpose ? 2u : 0u;
        p->attr.purpose[0] = common.purpose[0];
        p->attr.purpose[1] = common.purpose[1];
        p->attr.details_len = common.details_len;
        for (i = 0u; i < URDOS_SD_PURPOSE_DETAILS_MAX; i++) {
            p->attr.details[i] = common.details[i];
        }
        p->has_kcv = one.has_kcv;
        memcpy(p->kcv, one.kcv, KCV_LEN);
        if (!(one.has_type || common.has_type) || !(one.has_id || common.has_id) || !(one.has_version || common.has_version)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (p->type == URDOS_KEY_ECC_REFERENCE) {
            /* Tables 11-102 and 11-104: '80' 'F0' and '85', the reference standing as the component's value. */
            if (!one.has_reference || one.has_len || one.has_usage || one.has_access || one.has_kcv) {
                return URDOS_SW_INCORRECT_DATA;
            }
            p->len = (one.reference > 0xFFu) ? 2u : 1u;
            p->reference = one.reference;
            asymmetric = true;
        } else {
            /*
             * GP Amendment B v1.2 Table 3-14, a PSK TLS key's '85' is its "Key check value algorithm", '10' or '11'
             * (optional, '10' without it), kept where an ECC reference would be; its value comes in '8113' (Table 3-15).
             */
            bool psk_algorithm = p->type == URDOS_KEY_TLS_PSK && one.has_reference && (one.reference == 0x10u || one.reference == 0x11u);

            if (!(one.has_len || common.has_len) || (one.has_reference && !psk_algorithm) || (!has_b7 && !one.has_usage)) {
                return URDOS_SW_INCORRECT_DATA;
            }
            p->reference = psk_algorithm ? one.reference : 0u;
            if (p->type == URDOS_KEY_TLS_PSK && !(p->version >= URDOS_SD_SCP81_FIRST && p->version <= URDOS_SD_SCP81_LAST)) {
                return URDOS_SW_INCORRECT_DATA;
            }
            if (urdos_gp_key_type_use(p->type) != URDOS_KEY_TYPE_USED || p->len > URDOS_SD_COMPONENT_MAX) {
                return URDOS_SW_INCORRECT_DATA;
            }
            if (p->type == URDOS_SD_AES_TYPE || p->type == URDOS_KEY_TLS_PSK) {
                if (!p->has_kcv) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                symmetric = true;
            } else {
                if (p->has_kcv) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                asymmetric = true;
            }
        }
        plan->count++;
    }
    if (status != URDOS_DER_IN_END || plan->count == 0u || (symmetric && asymmetric)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    plan->symmetric = symmetric;
    for (i = 0u; i < plan->count; i++) {
        urdos_sd_plan_item *p = &plan->item[i];
        uint8_t j;

        /*
         * The versions a key of this kind is kept at: an AES key in a key set or a record, any other in a record.
         * A101: the CASD's keys are of KVN '74' alone (GP Amendment A v1.2 clauses 3.3.2, 3.3.3, 5.2.2; UICC
         * Configuration v2.0 chapter 4: "Key Version Number '74' is reserved for the CASD Keys"), with its identities.
         */
        if (ctx->casd ? (p->version != URDOS_CASD_KVN || !urdos_casd_kid(p->id))
                      : (symmetric ? !(urdos_sd_keyset_version(p->version) || urdos_sd_record_version(p->version))
                                   : !urdos_sd_record_version(p->version))) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (urdos_sd_keyset_version(p->version) && (p->id == 0u || p->id > URDOS_SD_KEYS)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (p->id == 0u || p->id > 0x7Fu) {
            return URDOS_SW_INCORRECT_DATA;
        }
        for (j = (uint8_t)(i + 1u); j < plan->count; j++) {
            bool same_key = plan->item[j].version == p->version && plan->item[j].id == p->id;

            /* Symmetric: a key each, "Each key ... listed only once"; asymmetric: one key. */
            if (symmetric ? same_key : !same_key) {
                return URDOS_SW_INCORRECT_DATA;
            }
        }
        if (p->type == URDOS_KEY_ECC_REFERENCE) {
            p->filled = true;
            plan->filled++;
        }
    }
    return URDOS_SW_OK;
}

/* The key set the transport's Key-DEK is of, for a key of `version` (UICC-C v2.0 chapter 4; as PUT KEY has it, core/src/sd_cmd.c). */
static uint8_t dek_version(const urdos_sd_perso_target *t, uint8_t version)
{
    if (t->call->transport == URDOS_SD_BY_SCP80 && version <= URDOS_SD_SCP80_LAST && urdos_sd_keyset_present(t->fs, t->domain, version)) {
        return version;
    }
    return t->call->key_version;
}

/* The keys of a plan whose components have all come: checked whole, then kept, each in a key set or a record. */
static urdos_sw plan_keep(urdos_sd_perso *ctx, const urdos_sd_perso_target *t)
{
    urdos_sd_plan *plan = &ctx->plan;
    urdos_sd_record *record = NULL;
    urdos_sd_record local;
    urdos_sd sd;
    urdos_sw sw = URDOS_SW_OK;
    uint8_t i;

    if (!urdos_sd_read(t->fs, t->domain, &sd)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* Every check of every key first: "the card must handle the multiple keys or key components ... in an atomic manner". */
    for (i = 0u; sw == URDOS_SW_OK && i < plan->count; i++) {
        const urdos_sd_plan_item *p = &plan->item[i];

        sw = urdos_sd_key_attributes_check(&sd, p->version, &p->attr);
        /* Table 11-92 '84', GPCS v2.4 clause 11.11.4.1: "If this comparison fails, a '6982' error status shall be returned". */
        if (sw == URDOS_SW_OK && plan->symmetric &&
            !(p->type == URDOS_KEY_TLS_PSK ? urdos_sd_psk_kcv_holds(&ctx->buf[p->at], p->len, (uint8_t)p->reference, p->kcv)
                                           : urdos_sd_aes_kcv_holds(&ctx->buf[p->at], p->len, p->kcv))) {
            sw = URDOS_SW_SECURITY_NOT_SATISFIED;
        }
    }
    record = &local;
    memset(record, 0, sizeof(*record));
    if (sw == URDOS_SW_OK && !plan->symmetric) {
        record->version = plan->item[0].version;
        record->id = plan->item[0].id;
        record->attr = plan->item[0].attr;
        record->count = plan->count;
        for (i = 0u; i < plan->count; i++) {
            const urdos_sd_plan_item *p = &plan->item[i];

            record->c[i].type = p->type;
            record->c[i].len = p->len;
            record->c[i].at = record->values_len;
            if (p->type == URDOS_KEY_ECC_REFERENCE) {
                if (p->len == 2u) {
                    record->values[record->values_len++] = (uint8_t)(p->reference >> 8);
                }
                record->values[record->values_len++] = (uint8_t)p->reference;
            } else {
                memcpy(&record->values[record->values_len], &ctx->buf[p->at], p->len);
                record->values_len = (uint16_t)(record->values_len + p->len);
            }
        }
        sw = urdos_sd_key_check(record);
        if (sw == URDOS_SW_OK) {
            sw = urdos_sd_record_keep(t->card, t->fs, t->domain, record, plan->item[0].access_given, URDOS_SD_KEEP_UPSERT, 0u);
        }
    }
    for (i = 0u; sw == URDOS_SW_OK && plan->symmetric && i < plan->count; i++) {
        const urdos_sd_plan_item *p = &plan->item[i];

        if (urdos_sd_keyset_version(p->version)) {
            urdos_sd_key key;

            memset(&key, 0, sizeof(key));
            key.type = p->type;
            key.len = (uint8_t)p->len;
            memcpy(key.data, &ctx->buf[p->at], p->len);
            key.attr = p->attr;
            /*
             * The MAC length of a new KID of SCP80 (TS 102 226 v19 clause 8.2.1.5.1 has it in PUT KEY's format alone):
             * 8, as UICC-C v2.0 chapter 4 sets it "implicitly" for the KID a CASD scenario #3 makes.
             */
            key.mac_len = (p->version <= URDOS_SD_SCP80_LAST || p->version == URDOS_SD_DAP_VERSION) && p->id == 2u ? 8u : 0u;
            {
                urdos_sd_keyset set;
                bool was_complete;

                memset(&set, 0, sizeof(set));
                was_complete = urdos_sd_keyset_read(t->fs, t->domain, p->version, &set) && urdos_sd_keyset_complete(&set);
                sw = urdos_sd_keyset_keep(t->card, t->fs, t->domain, p->version, p->id, &key, p->access_given);
                /*
                 * A276: CIC v2.1 clause 3.2.5.4 (page 26), "Initially, the Default Key Set is the first Secure
                 * Channel Key Set loaded to the ISD": a set this STORE DATA completes is loaded as PUT KEY's is (the
                 * Default Key Set's mark, core/src/sd_key.c urdos_sd_default_follows); a key replaced in a complete
                 * set changes nothing ("If the KVN does not change ... the Key Set remains the Default Key Set").
                 */
                if (sw == URDOS_SW_OK && !was_complete && urdos_sd_keyset_read(t->fs, t->domain, p->version, &set) &&
                    urdos_sd_keyset_complete(&set)) {
                    sw = urdos_sd_default_follows(t->card, t->fs, t->domain, 0u, p->version);
                }
                urdos_wipe(&set, sizeof(set));
            }
            urdos_wipe(&key, sizeof(key));
        } else {
            memset(record, 0, sizeof(*record));
            record->version = p->version;
            record->id = p->id;
            record->attr = p->attr;
            record->count = 1u;
            record->c[0].type = p->type;
            record->c[0].len = p->len;
            memcpy(record->values, &ctx->buf[p->at], p->len);
            record->values_len = p->len;
            sw = urdos_sd_key_check(record);
            if (sw == URDOS_SW_OK) {
                sw = urdos_sd_record_keep(t->card, t->fs, t->domain, record, p->access_given, URDOS_SD_KEEP_UPSERT, 0u);
            }
        }
        /* A second key refused after a first was kept: nothing of the plan may stay (urdos/tx.h). */
        if (sw != URDOS_SW_OK && i > 0u && t->card != NULL) {
            urdos_tx_doom(urdos_card_tx(t->card));
        }
    }
    /* The automatic move to PERSONALIZED once the keys are complete ('84' not given at its INSTALL). */
    if (sw == URDOS_SW_OK && t->card != NULL && t->call != NULL) {
        sw = urdos_sd_auto_personalize(t->card, t->platform, t->domain);
    }
    urdos_wipe(record, sizeof(*record));
    memset(plan, 0, sizeof(*plan));
    urdos_wipe(ctx->buf, ctx->cap);
    ctx->used = 0u;
    return sw;
}

/*
 * A key DGI's value (8113, 0010, 0011, 8112, 8121 to 8125, 0036, 8137) at ctx->buf[ctx->used]: deciphered when it is,
 * held to the next component the plan waits for, and kept there as that component's value. A deciphered value is the
 * component's length "right-padded with as many arbitrary bytes as needed to reach the required block size" (GPCS v2.4
 * page 225); a clear one is the length exactly.
 */
static urdos_sw key_value(urdos_sd_perso *ctx, const urdos_sd_perso_target *t, uint8_t component, size_t len, bool ciphered)
{
    urdos_sd_plan *plan = &ctx->plan;
    urdos_sd_plan_item *p = NULL;
    uint8_t i;

    for (i = 0u; i < plan->count; i++) {
        if (!plan->item[i].filled) {
            p = &plan->item[i];
            break;
        }
    }
    /* "shall be used immediately after DGI '00B9'", in the order of its CRTs (Tables 11-93, 11-95, 11-97, 11-99, 11-103, 11-105). */
    /* A PSK TLS key's value comes in DGI '8113' too (GP Amendment B v1.2 Table 3-15). */
    if (p == NULL || !(p->type == component || (component == URDOS_KEY_RSA_N && p->type == URDOS_KEY_RSA_N_PRIVATE) ||
                       (component == URDOS_SD_AES_TYPE && p->type == URDOS_KEY_TLS_PSK))) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (ciphered) {
        if (len == 0u || len % AES_BLOCK != 0u || len < p->len || len - p->len >= AES_BLOCK || t->call == NULL
            || t->call->decrypt_sensitive == NULL) {
            return URDOS_SW_INCORRECT_DATA;
        }
        /* The issuer's policy of a Key-DEK of same or higher strength (urdos_sd_dek_strength). */
        {
            urdos_sw strength = urdos_sd_dek_strength(t->card, t->call, dek_version(t, p->version), p->type, p->len);

            if (strength != URDOS_SW_OK) {
                return strength;
            }
        }
        if (!t->call->decrypt_sensitive(t->call->ctx, dek_version(t, p->version), &ctx->buf[ctx->used], len)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        urdos_wipe(&ctx->buf[ctx->used + p->len], len - p->len);
    } else if (len != p->len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    p->at = ctx->used;
    p->filled = true;
    plan->filled++;
    ctx->used = (uint16_t)(ctx->used + p->len);
    return (plan->filled == plan->count) ? plan_keep(ctx, t) : URDOS_SW_OK;
}

/*
 * A101: DGI '00A6' and the DGI that follows it (GP Amendment A v1.2 clause 3.5): at a domain of a profile or the
 * platform that is not the CASD, in a secure channel (a profile package has none, and the image's STORE DATA none:
 * '6A88', the DGI is not this path's), "with at least MAC protection" (clause 3.5.4; STORE DATA itself asks for it,
 * core/src/sd_metadata.c). '00A6' is kept until its follower comes; scenario #3's '7F49' answers '85' and '86'.
 */
static urdos_sw kat_dgi(urdos_sd_perso *ctx, const urdos_sd_perso_target *t, uint16_t id, const uint8_t *v, size_t len, bool ciphered)
{
    urdos_casd_kat kat;
    urdos_casd_target c;
    urdos_sw sw;

    if (ctx->casd || t->call == NULL || t->card == NULL) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (id == 0x00A6u) {
        sw = urdos_casd_kat_read(v, len, &kat);
        /* Clause 3.5.1: "In scenario #4, tag 'A6' ... shall be provided directly in the discretionary data" of CERT.AP.ECKA. */
        if (sw == URDOS_SW_OK && kat.scenario != 0x03u && kat.scenario != 0x04u) {
            sw = URDOS_SW_INCORRECT_DATA;
        }
        if (sw == URDOS_SW_OK) {
            memcpy(ctx->kat, kat.crt, kat.crt_len);
            ctx->kat_len = kat.crt_len;
        }
        urdos_wipe(&kat, sizeof(kat));
        return sw;
    }
    if (ctx->kat_len == 0u || urdos_casd_kat_read(ctx->kat, ctx->kat_len, &kat) != URDOS_SW_OK) {
        return URDOS_SW_INCORRECT_DATA;
    }
    ctx->kat_len = 0u;
    urdos_wipe(ctx->kat, sizeof(ctx->kat));
    /* '7F49' follows '00A6' of #3, '8010' of #2.B. */
    if ((id == 0x7F49u) != (kat.scenario == 0x03u)) {
        urdos_wipe(&kat, sizeof(kat));
        return URDOS_SW_INCORRECT_DATA;
    }
    memset(&c, 0, sizeof(c));
    c.card = t->card;
    c.fs = t->fs;
    c.domain = t->domain;
    c.platform = t->platform;
    /*
     * Scenario #2.B (clause 3.5.3): '8010' is "Encrypt: Yes" (Table 3-22) by PK.CASD.CT, which P1 says by its b7 b6 '01'
     * ("Application dependent encryption"); its keys replace the session's (core/src/casd.c urdos_casd_push).
     */
    if (id == 0x8010u) {
        if (!ciphered) {
            urdos_wipe(&kat, sizeof(kat));
            return URDOS_SW_INCORRECT_DATA;
        }
        c.session_key_domain = t->call->key_domain;
        c.session_key_version = (t->call->platform == t->platform) ? t->call->key_version : 0u;
        sw = urdos_casd_push(&c, &kat, v, len);
        if ((sw == URDOS_SW_EXEC_MEMORY_PROBLEM || sw == URDOS_SW_NOT_ENOUGH_MEMORY) && t->card != NULL) {
            urdos_tx_doom(urdos_card_tx(t->card));
        }
        urdos_wipe(&kat, sizeof(kat));
        return sw;
    }
    /* Table 3-33 is response data: the case 4 form of STORE DATA (GPCS v2.4 Table 11-89 b1; UICC Configuration v2.0 5.13). */
    if (!t->case4 || t->out == NULL || t->out_len == NULL) {
        urdos_wipe(&kat, sizeof(kat));
        return URDOS_SW_INCORRECT_P1P2;
    }
    c.out = t->out;
    c.room = t->out_room;
    sw = urdos_casd_key_agreement(&c, &kat, v, len);
    if (t->out_len != NULL) {
        *t->out_len = c.out_len;
    }
    /* Keys deleted and written before a later refusal of the same command stay as GPCS v2.4 page 226 lets keys stay; a
     * storage that fails half way dooms the transaction. */
    if ((sw == URDOS_SW_EXEC_MEMORY_PROBLEM || sw == URDOS_SW_NOT_ENOUGH_MEMORY) && t->card != NULL) {
        urdos_tx_doom(urdos_card_tx(t->card));
    }
    urdos_wipe(&kat, sizeof(kat));
    return sw;
}

/* One whole DGI (or, in the TLV format, one whole object), its value at `v` (in the buffer at ctx->used when `in_buf`). */
static urdos_sw one_dgi(urdos_sd_perso *ctx, const urdos_sd_perso_target *t, pending *w, uint16_t id, const uint8_t *v, size_t len,
                        bool ciphered, bool in_buf)
{
    urdos_sd_dgi_row row;
    urdos_sw sw;

    if (!urdos_sd_dgi_of(id, &row) || !row.taken) {
        /* "Other DGIs are reserved for future use by GlobalPlatform" (CIC v2.1 page 78); the curve parameters are not taken here. */
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /*
     * GP Amendment A v1.2 Table 3-26, DGI '7F49' "shall follow DGI '00A6'", and clause 3.5.3's
     * '8010' "in the same or the next STORE DATA command": nothing between '00A6' and its follower.
     */
    if (ctx->kat_len != 0u && id != 0x7F49u && id != 0x8010u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* A key value waits for its '00B9'; anything else while a plan waits for its values breaks "immediately after". */
    if ((row.component != 0u) != (ctx->plan.count != 0u && ctx->plan.filled < ctx->plan.count) && id != 0x00B9u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (row.component != 0u) {
        if (len > (size_t)ctx->cap - ctx->used) {
            return URDOS_SW_NOT_ENOUGH_MEMORY;
        }
        if (!in_buf) {
            memcpy(&ctx->buf[ctx->used], v, len);
        }
        return key_value(ctx, t, row.component, len, ciphered);
    }
    switch (id) {
    case 0x00CFu:
        /* CIC v2.1 page 77: "If the length of the data is not 10, a response of '6A80'"; else into the Data Store. */
        if (len != DIVERSIFICATION_LEN) {
            return URDOS_SW_INCORRECT_DATA;
        }
        sw = store_of(t, w);
        return (sw == URDOS_SW_OK) ? store_sw(urdos_sd_store_put_own(&w->store, TAG_DIVERSIFICATION, v, len)) : sw;
    case 0x9F70u:
        return life_cycle(t, w, v, len);
    case 0x0070u:
        return tlv_objects(t, w, v, len);
    case 0x7F0Du:
        return default_key_set(t, w, v, len);
    case 0x7F21u:
        /* The CASD certificate store (GP Amendment A v1.2 clause 3.3.2), the CASD's alone. */
        if (!ctx->casd) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        if (w->casd_store != NULL) {
            return URDOS_SW_INCORRECT_DATA;
        }
        w->casd_store = v;
        w->casd_store_len = len;
        return URDOS_SW_OK;
    case 0x00A6u:
    case 0x7F49u:
    case 0x8010u:
        return kat_dgi(ctx, t, id, v, len, ciphered);
    default:
        /* '00B9': a plan while another waits for its values is refused; else the new plan. */
        if (ctx->plan.count != 0u && ctx->plan.filled < ctx->plan.count) {
            return URDOS_SW_INCORRECT_DATA;
        }
        return plan_read(ctx, v, len);
    }
}

/* What the command ends with, when every DGI held: the Data Store, the life cycle state, the AID. */
static urdos_sw pending_write(const urdos_sd_perso_target *t, pending *w)
{
    urdos_sd sd;
    urdos_sw sw = URDOS_SW_OK;

    if (w->store_loaded) {
        sw = store_sw(urdos_sd_store_save(t->fs, &w->store));
        if (sw == URDOS_SW_TECHNICAL_PROBLEM) {
            sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        /* The RAS Polling Parameters may have changed. */
        if (sw == URDOS_SW_OK && t->card != NULL) {
            urdos_ras_poll_changed(t->card);
        }
    }
    if (sw == URDOS_SW_OK && w->life_cycle_set && !urdos_sd_life_cycle_write(t->fs, t->domain, w->life_cycle)) {
        sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    if (sw == URDOS_SW_OK && w->aid_set) {
        if (!urdos_sd_read(t->fs, t->domain, &sd)) {
            sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
        } else {
            memset(sd.aid, 0, sizeof(sd.aid));
            memcpy(sd.aid, w->aid, w->aid_len);
            sd.aid_len = w->aid_len;
            if (!urdos_sd_write(t->fs, t->domain, &sd)) {
                sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
        }
    }
    /* What was written of a command that cannot be whole goes with its transaction. */
    if (sw != URDOS_SW_OK && t->card != NULL) {
        urdos_tx_doom(urdos_card_tx(t->card));
    }
    return sw;
}

/* The head of a DGI (two octets, then one or 'FF' and two) or of a BER-TLV object: its identifier, length and size; false when it is not whole. */
static bool head_of(bool tlv, const uint8_t *data, size_t len, uint16_t *id, size_t *value_len, size_t *head)
{
    if (tlv) {
        urdos_der_tag tag = 0u;
        uint32_t length = 0u;
        size_t n = urdos_der_in_head(data, len, &tag, &length);

        if (n == 0u || n - ((length < 0x80u) ? 1u : (length < 0x100u) ? 2u : 3u) > 2u) {
            return false;
        }
        *id = (uint16_t)((n - ((length < 0x80u) ? 1u : (length < 0x100u) ? 2u : 3u) == 1u) ? data[0] : ((data[0] << 8) | data[1]));
        *value_len = length;
        *head = n;
        return true;
    }
    if (len < 3u) {
        return false;
    }
    *id = (uint16_t)((data[0] << 8) | data[1]);
    if (data[2] != DGI_LONG) {
        *value_len = data[2];
        *head = 3u;
        return true;
    }
    if (len < 5u) {
        return false;
    }
    *value_len = ((size_t)data[3] << 8) | data[4];
    *head = 5u;
    return true;
}

/*
 * GP Amendment F v1.2 clause 6.8, the whitelist of a STORE DATA: "Update of the whitelist shall only be accepted
 * if the Security Level is AUTHENTICATED" (an SCP11c session at ANY_AUTHENTICATED that 'BF20' let through is not:
 * '6982'); the session decides the rule of '92'; a stored PK.OCE.ECKA goes (the card keeps it in RAM, card.h).
 */
static urdos_sw whitelist_write(const urdos_sd_perso_target *t, const pending *w)
{
    uint8_t session = URDOS_SCP11_WHITELIST_BY_OTHER;
    urdos_sw sw;

    if (t->card != NULL && t->call != NULL && t->call->transport == URDOS_SD_BY_SCP03) {
        urdos_domain_session *s = urdos_domain_slot_of(t->card, t->card->channel);

        if (s != NULL && s->scp.protocol == URDOS_SCP11_IDENTIFIER) {
            if (s->scp.not_authenticated) {
                return URDOS_SW_SECURITY_NOT_SATISFIED;
            }
            session = s->scp11c ? URDOS_SCP11_WHITELIST_BY_SCP11C : URDOS_SCP11_WHITELIST_BY_SCP11A;
        }
    }
    sw = urdos_scp11_store_whitelist(t->fs, t->domain, w->certificate_kid, w->certificate_kvn, session, w->counter_given, w->counter, w->list,
                                     w->list_len);
    if ((sw == URDOS_SW_NOT_ENOUGH_MEMORY || sw == URDOS_SW_EXEC_MEMORY_PROBLEM) && t->card != NULL) {
        urdos_tx_doom(urdos_card_tx(t->card));
    }
    /* "When a whitelist is newly stored or replaced, a stored PK.OCE.ECKA shall be deleted by the SD." */
    if (sw == URDOS_SW_OK && t->card != NULL) {
        urdos_wipe(&t->card->scp11_oce, sizeof(t->card->scp11_oce));
    }
    return sw;
}

/* One whole object of the TLV format: its octets whole into the Data Store, '4F' the ISD's AID. */
static urdos_sw one_tlv(const urdos_sd_perso_target *t, pending *w, const uint8_t *whole, size_t len)
{
    urdos_sw sw;

    /*
     * A102: GP Amendment F v1.2 clause 6.7, Table 6-26: "the data field of the command message shall contain two
     * BER-TLVs", 'A6' (the key's '83') and 'BF21' (the SCP11 certificate store), in one command and nothing beside them.
     */
    if (len >= 1u && whole[0] == 0xA6u) {
        if (w->objects || w->certificate != 0u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        sw = urdos_scp11_key_reference(whole, len, &w->certificate_kid, &w->certificate_kvn);
        if (sw == URDOS_SW_OK) {
            w->certificate = 1u;
            return sw;
        }
        /* Table 6-28, 'A6' with '42' and '83': the CA-KLOC Identifier, alone in the command. */
        sw = urdos_scp11_identifier_reference(whole, len, &w->certificate_kid, &w->certificate_kvn, &w->identifier, &w->identifier_len);
        w->certificate = (sw == URDOS_SW_OK) ? 3u : 0u;
        return sw;
    }
    /* Table 6-27, 'A6' then '92' (2, the counter, "C") then '70' (the whitelist), in that order and alone. */
    if (w->certificate == 1u && len == 4u && whole[0] == 0x92u && whole[1] == 0x02u) {
        w->certificate = 4u;
        w->counter_given = true;
        w->counter = (uint16_t)((whole[2] << 8) | whole[3]);
        return URDOS_SW_OK;
    }
    if ((w->certificate == 1u || w->certificate == 4u) && len >= 2u && whole[0] == 0x70u) {
        size_t head = (whole[1] < 0x80u) ? 2u : (whole[1] == 0x81u) ? 3u : 4u;

        if (w->list_given || head > len) {
            return URDOS_SW_INCORRECT_DATA;
        }
        w->certificate = 4u;
        w->list_given = true;
        w->list = &whole[head];
        w->list_len = len - head;
        return URDOS_SW_OK;
    }
    if (len >= 2u && whole[0] == 0xBFu && whole[1] == 0x21u) {
        if (w->certificate != 1u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        w->certificate = 2u;
        w->certificate_store = whole;
        w->certificate_len = len;
        return URDOS_SW_OK;
    }
    if (w->certificate != 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    w->objects = true;
    return tlv_objects(t, w, whole, len);
}

urdos_sw urdos_sd_perso_data(urdos_sd_perso *ctx, const urdos_sd_perso_target *t, uint8_t p1, const uint8_t *data, size_t len)
{
    pending w;
    uint8_t cipher = (uint8_t)(p1 & P1_CIPHER_MASK);
    bool tlv = (p1 & P1_FORMAT_MASK) == P1_FORMAT_TLV;
    bool last = (p1 & P1_LAST) != 0u;
    size_t at = 0u;
    urdos_sw sw = URDOS_SW_OK;

    memset(&w, 0, sizeof(w));
    /* The CASD is the domain with its AID (no other may take it: urdos_domain_aid_reserved). */
    {
        urdos_sd me;

        ctx->casd = urdos_sd_read(t->fs, t->domain, &me) && urdos_casd_aid(me.aid, me.aid_len);
    }
    /* Table 11-89: b7 b6 '10' and b5 b4 '11' are RFU; b5 b4 '00' is no format a domain has (CIC v2.1 clause 5.14.2.3: '6A80'). */
    if (cipher == P1_CIPHER_RFU || (p1 & P1_FORMAT_MASK) == P1_FORMAT_MASK) {
        sw = URDOS_SW_INCORRECT_P1P2;
    } else if ((p1 & P1_FORMAT_MASK) == 0u || (tlv && cipher != P1_CIPHER_NONE) || (cipher != P1_CIPHER_NONE && t->call == NULL)) {
        /* No ciphered Data Store object is defined, and the package's values are in clear (TCA v3.4.1 clause 8.6.4). */
        sw = URDOS_SW_INCORRECT_DATA;
    }
    /* A value that began in the command before. */
    if (sw == URDOS_SW_OK && ctx->in_part) {
        size_t want = (size_t)ctx->part_len - ctx->part_have;
        size_t n = (len < want) ? len : want;

        if (ctx->part_tlv != tlv) {
            sw = URDOS_SW_INCORRECT_DATA;
        } else {
            memcpy(&ctx->buf[ctx->used + ctx->part_have], data, n);
            ctx->part_have = (uint16_t)(ctx->part_have + n);
            at = n;
            if (ctx->part_have == ctx->part_len) {
                ctx->in_part = false;
                if (tlv) {
                    sw = one_tlv(t, &w, &ctx->buf[ctx->used], ctx->part_len);
                } else {
                    sw = one_dgi(ctx, t, &w, ctx->part_id, &ctx->buf[ctx->used], ctx->part_len, ctx->part_ciphered, true);
                }
            }
        }
    }
    while (sw == URDOS_SW_OK && at < len) {
        uint16_t id = 0u;
        size_t value_len = 0u;
        size_t head = 0u;
        bool ciphered;
        urdos_sd_dgi_row row;

        if (!head_of(tlv, &data[at], len - at, &id, &value_len, &head)) {
            sw = URDOS_SW_INCORRECT_DATA;
            break;
        }
        memset(&row, 0, sizeof(row));
        (void)urdos_sd_dgi_of(id, &row);
        ciphered = !tlv && (cipher == P1_CIPHER_ALL || (cipher == P1_CIPHER_BY_DGI && row.ciphered));
        /* All ciphered, a DGI whose table says it is not; none ciphered over a transport, a secret in clear. */
        if (!tlv && ((cipher == P1_CIPHER_ALL && !row.ciphered) || (cipher == P1_CIPHER_NONE && row.ciphered && t->call != NULL))) {
            sw = URDOS_SW_INCORRECT_DATA;
            break;
        }
        if (value_len > len - at - head) {
            /*
             * "If supported by the implementation, the content of a DGI may span across consecutive STORE DATA commands.
             * Such a DGI shall be processed only once its complete value has been received" (CIC v2.1 page 76): kept at
             * the buffer's free end until then; one longer than the buffer can hold is no value this card keeps.
             */
            size_t have = len - at - head;
            size_t whole = tlv ? head + value_len : value_len;

            if (whole > (size_t)ctx->cap - ctx->used) {
                sw = URDOS_SW_NOT_ENOUGH_MEMORY;
                break;
            }
            if (tlv) {
                memcpy(&ctx->buf[ctx->used], &data[at], head + have);
            } else {
                memcpy(&ctx->buf[ctx->used], &data[at + head], have);
            }
            ctx->in_part = true;
            ctx->part_tlv = tlv;
            ctx->part_id = id;
            ctx->part_len = (uint16_t)whole;
            ctx->part_have = (uint16_t)(tlv ? head + have : have);
            ctx->part_ciphered = ciphered;
            at = len;
            break;
        }
        if (tlv) {
            sw = one_tlv(t, &w, &data[at], head + value_len);
        } else {
            sw = one_dgi(ctx, t, &w, id, &data[at + head], value_len, ciphered, false);
        }
        at += head + value_len;
    }
    /* The last block ends the sequence: a value or a key still waited for is an incomplete one ('6A80', and discarded). */
    if (sw == URDOS_SW_OK && last && (ctx->in_part || ctx->plan.filled < ctx->plan.count || ctx->kat_len != 0u)) {
        sw = URDOS_SW_INCORRECT_DATA;
    }
    /* A102: an 'A6' without its 'BF21' (GP Amendment F v1.2 Table 6-26, both mandatory). */
    if (sw == URDOS_SW_OK && w.certificate == 1u) {
        sw = URDOS_SW_INCORRECT_DATA;
    }
    /* Nothing beside the two, also no object that begins after 'BF21' and ends in a later command. */
    if (sw == URDOS_SW_OK && w.certificate != 0u && ctx->in_part) {
        sw = URDOS_SW_INCORRECT_DATA;
    }
    /*
     * The store is written after the whole command was read and found to be 'A6' and 'BF21' alone, so a
     * refused command ('6A80', '6A88') leaves it as it was; a write that fails after the store before it
     * was removed dooms the transaction (urdos/tx.h), so the card answers '6400' and keeps the old store.
     */
    /* '92' without its '70'. */
    if (sw == URDOS_SW_OK && w.certificate == 4u && !w.list_given) {
        sw = URDOS_SW_INCORRECT_DATA;
    }
    if (sw == URDOS_SW_OK && w.certificate == 3u) {
        sw = urdos_scp11_store_identifier(t->fs, t->domain, w.certificate_kid, w.certificate_kvn, w.identifier, w.identifier_len);
        if ((sw == URDOS_SW_NOT_ENOUGH_MEMORY || sw == URDOS_SW_EXEC_MEMORY_PROBLEM) && t->card != NULL) {
            urdos_tx_doom(urdos_card_tx(t->card));
        }
    }
    if (sw == URDOS_SW_OK && w.certificate == 4u) {
        sw = whitelist_write(t, &w);
    }
    if (sw == URDOS_SW_OK && w.certificate == 2u) {
        sw = urdos_scp11_store_certificates(t->fs, t->domain, w.certificate_kid, w.certificate_kvn, w.certificate_store, w.certificate_len);
        if ((sw == URDOS_SW_NOT_ENOUGH_MEMORY || sw == URDOS_SW_EXEC_MEMORY_PROBLEM) && t->card != NULL) {
            urdos_tx_doom(urdos_card_tx(t->card));
        }
    }
    /* The CASD certificate store, after the whole command was read (as the command's 'BF21' is). */
    if (sw == URDOS_SW_OK && w.casd_store != NULL) {
        sw = urdos_casd_store_certificates(t->fs, t->domain, w.casd_store, w.casd_store_len);
        if ((sw == URDOS_SW_NOT_ENOUGH_MEMORY || sw == URDOS_SW_EXEC_MEMORY_PROBLEM) && t->card != NULL) {
            urdos_tx_doom(urdos_card_tx(t->card));
        }
    }
    if (sw == URDOS_SW_OK) {
        sw = pending_write(t, &w);
    }
    urdos_wipe(&w, sizeof(w));
    return sw;
}

urdos_sd_store_result urdos_sd_store_dgis(urdos_fs *fs, uint8_t domain, const uint8_t *data, size_t len)
{
    urdos_sd_perso ctx;
    urdos_sd_perso_target t;
    /*
     * The values of a key the line announces, as the card's STORE DATA holds them (an ECC public key of
     * 65 octets, '0036', was "no room" in the 48 octets of an AES key; the image tool alone calls this).
     */
    uint8_t buf[URDOS_SD_VALUES_MAX + AES_BLOCK];
    urdos_sw sw;

    memset(&t, 0, sizeof(t));
    t.fs = fs;
    t.domain = domain;
    t.issuer = domain == 0u;
    if (domain >= URDOS_SD_MAX || data == NULL || len == 0u) {
        return (domain >= URDOS_SD_MAX) ? URDOS_SD_STORE_STORAGE : URDOS_SD_STORE_MALFORMED;
    }
    urdos_sd_perso_init(&ctx, buf, (uint16_t)sizeof(buf));
    sw = urdos_sd_perso_data(&ctx, &t, (uint8_t)(P1_LAST | P1_FORMAT_DGI), data, len);
    urdos_sd_perso_end(&ctx);
    switch (sw) {
    case URDOS_SW_OK:
        return URDOS_SD_STORE_OK;
    case URDOS_SW_NOT_ENOUGH_MEMORY:
        return URDOS_SD_STORE_FULL;
    case URDOS_SW_REFERENCED_DATA_NOT_FOUND:
        return URDOS_SD_STORE_NOT_SUPPORTED;
    case URDOS_SW_EXEC_MEMORY_PROBLEM:
    case URDOS_SW_TECHNICAL_PROBLEM:
        return URDOS_SD_STORE_STORAGE;
    default:
        return URDOS_SD_STORE_MALFORMED;
    }
}
