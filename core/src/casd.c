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
 * UrdOS: the Controlling Authority Security Domain and the confidential setup of a domain's secure channel keys
 * (row A101). GP Amendment A v1.2 ("Amd A") chapters 3 and 6; what is built and what is not: core/src/casd.h.
 */
#include "casd.h"

#include <string.h>

#include "dap.h"
#include "sd_metadata.h"
#include "sd_scp11.h"
#include "urdos/domain.h"
#include "urdos/crypto.h"
#include "urdos/der_out.h"
#include "urdos/package.h"
#include "urdos/platform.h"
#include "urdos/rsp_pki.h"
#include "urdos/scp03.h"
#include "urdos/sd.h"
#include "urdos/wipe.h"

static const uint8_t CASD_AID[URDOS_CASD_AID_LEN] = URDOS_CASD_AID;

#define TAG_KAT URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 6u)      /* 'A6' */
#define TAG_KEY_DESCRIPTION URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 25u) /* 'B9' */
#define TAG_SCENARIO URDOS_DER_TAG(URDOS_DER_CONTEXT, 16u)              /* '90' */
#define TAG_COUNTER URDOS_DER_TAG(URDOS_DER_CONTEXT, 17u)               /* '91' */
#define TAG_USAGE URDOS_DER_TAG(URDOS_DER_CONTEXT, 21u)                 /* '95' */
#define TAG_ACCESS URDOS_DER_TAG(URDOS_DER_CONTEXT, 22u)                /* '96' */
#define TAG_TYPE URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u)                   /* '80' */
#define TAG_LENGTH URDOS_DER_TAG(URDOS_DER_CONTEXT, 1u)                 /* '81' */
#define TAG_ID URDOS_DER_TAG(URDOS_DER_CONTEXT, 2u)                     /* '82' */
#define TAG_VERSION URDOS_DER_TAG(URDOS_DER_CONTEXT, 3u)                /* '83' */
#define TAG_HOST_ID URDOS_DER_TAG(URDOS_DER_CONTEXT, 4u)                /* '84' */
#define TAG_SDIN URDOS_DER_TAG(0x40u, 5u)                               /* '45' */
#define TAG_CERTIFICATE URDOS_DER_TAG(0x60u, 0x21u)                     /* '7F21' */
#define TAG_LIST URDOS_DER_TAG(0x40u, 0x1Cu)                            /* '5C' */
#define TAG_IIN 0x0042u
#define TAG_CIN 0x0045u
#define CERTIFICATE_TYPE 0x21u
#define ISSUER_DOMAIN 0u
#define UNCOMPRESSED 0x04u
#define POINT_LEN 65u
#define SECRET_LEN 32u
#define REFERENCE_P256 0x00u
#define REFERENCE_BRAINPOOL_P256R1 0x03u
/* Table 3-17 '95': one secure channel base key, or three secure channel keys (GPCS v2.4 Table 11-17). */
#define QUALIFIER_BASE_KEY 0x5Cu
#define QUALIFIER_THREE_KEYS 0x10u
/* Table 3-27: the DR of a 256-bit key. */
#define DR_LEN 16u
#define RECEIPT_LEN 16u
#define KEY_DATA_MAX (RECEIPT_LEN + URDOS_SD_KEYS * URDOS_SD_KEY_MAX + URDOS_SD_KEY_MAX)
#define SHARED_INFO_MAX (3u + DR_LEN + 3u * (1u + URDOS_CASD_HOST_ID_MAX))

bool urdos_casd_scenario_built(uint8_t scenario)
{
#define SCENARIO_ROW(value, name, built) \
    if (scenario == (value)) {           \
        return (built);                  \
    }
    URDOS_CASD_SCENARIO_TABLE(SCENARIO_ROW)
#undef SCENARIO_ROW
    return false;
}

bool urdos_casd_aid(const uint8_t *aid, uint8_t aid_len)
{
    return aid != NULL && aid_len == URDOS_CASD_AID_LEN && memcmp(aid, CASD_AID, URDOS_CASD_AID_LEN) == 0;
}

bool urdos_casd_find(const urdos_card *card, uint8_t *index)
{
    return card != NULL && card->platform != NULL && urdos_sd_by_aid(&card->platform->fs, CASD_AID, URDOS_CASD_AID_LEN, index);
}

bool urdos_casd_is(const urdos_card *card, bool platform, uint8_t domain)
{
    uint8_t index = 0u;

    return platform && urdos_casd_find(card, &index) && index == domain;
}

urdos_fs_error urdos_casd_make(urdos_fs *fs, uint8_t index, uint8_t associated)
{
    urdos_sd sd;

    memset(&sd, 0, sizeof(sd));
    memcpy(sd.aid, CASD_AID, URDOS_CASD_AID_LEN);
    sd.aid_len = URDOS_CASD_AID_LEN;
    /* GPCS v2.4 Table 6-1: the Security Domain privilege (b8 of the first octet), nothing else. */
    sd.privileges[0] = 0x80u;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    sd.associated = associated;
    return urdos_sd_create(fs, index, &sd);
}

bool urdos_casd_kid(uint8_t kid)
{
    return kid == URDOS_CASD_KID_CA_AUT || kid == URDOS_CASD_KID_AUT || kid == URDOS_CASD_KID_CT || kid == URDOS_CASD_KID_ECKA ||
           kid == URDOS_CASD_KID_CA_ECDSA || kid == URDOS_CASD_KID_SIGN || (kid >= URDOS_CASD_KID_PROPRIETARY && kid < URDOS_CASD_KID_STORE);
}

static const urdos_sd_component *component_of(const urdos_sd_record *r, uint8_t type)
{
    uint8_t k;

    for (k = 0u; k < r->count && k < URDOS_SD_COMPONENTS_MAX; k++) {
        if (r->c[k].type == type) {
            return &r->c[k];
        }
    }
    return NULL;
}

/* An ECC key of the CASD (KVN '74', `kid`, component `type`) on a curve the card computes on: its value and curve. */
static bool ecc_key(const urdos_fs *fs, uint8_t index, uint8_t kid, uint8_t type, uint8_t *value, size_t len, urdos_rsp_curve *curve)
{
    urdos_sd_record r;
    const urdos_sd_component *key;
    const urdos_sd_component *reference;
    bool ok;

    if (!urdos_sd_record_read(fs, index, URDOS_CASD_KVN, kid, &r)) {
        return false;
    }
    key = component_of(&r, type);
    reference = component_of(&r, URDOS_KEY_ECC_REFERENCE);
    ok = key != NULL && reference != NULL && key->len == len && key->at <= r.values_len && key->len <= r.values_len - key->at &&
         reference->len == 1u && reference->at < r.values_len &&
         (r.values[reference->at] == REFERENCE_P256 || r.values[reference->at] == REFERENCE_BRAINPOOL_P256R1);
    if (ok) {
        if (value != NULL) {
            memcpy(value, &r.values[key->at], len);
        }
        if (curve != NULL) {
            *curve = (r.values[reference->at] == REFERENCE_P256) ? URDOS_RSP_CURVE_P256 : URDOS_RSP_CURVE_BRAINPOOL_P256R1;
        }
    }
    urdos_wipe(&r, sizeof(r));
    return ok;
}

/* SK.CASD.CT as an RSA key in CRT form of more than 1024 bits ('A4' to 'A8', GPCS v2.4 Table 11-77). */
static bool rsa_long(const urdos_fs *fs, uint8_t index)
{
    urdos_sd_record r;
    const urdos_sd_component *p;
    bool ok;

    if (!urdos_sd_record_read(fs, index, URDOS_CASD_KVN, URDOS_CASD_KID_CT, &r)) {
        return false;
    }
    p = component_of(&r, URDOS_KEY_RSA_P);
    ok = p != NULL && component_of(&r, URDOS_KEY_RSA_Q) != NULL && component_of(&r, URDOS_KEY_RSA_PQ) != NULL &&
         component_of(&r, URDOS_KEY_RSA_DP1) != NULL && component_of(&r, URDOS_KEY_RSA_DQ1) != NULL && 2u * (size_t)p->len > 128u;
    urdos_wipe(&r, sizeof(r));
    return ok;
}

void urdos_casd_capability(const urdos_fs *fs, uint8_t index, uint8_t out[2])
{
    bool ecka = ecc_key(fs, index, URDOS_CASD_KID_ECKA, URDOS_KEY_ECC_PRIVATE, NULL, SECRET_LEN, NULL);

    out[0] = 0u;
    out[1] = 0u;
    /* Table 3-2 B1 b4, Table 3-3 B2 b5 ("Scenario #4 using ECC-256"), B2 b4 ("Scenario #2.B using RSA keys longer than 1024 bits"). */
    if (ecka) {
        out[0] |= URDOS_CASD_B1_SCENARIO3_ECC256;
    }
    if (ecka && ecc_key(fs, index, URDOS_CASD_KID_CA_ECDSA, URDOS_KEY_ECC_PUBLIC, NULL, POINT_LEN, NULL)) {
        out[1] |= URDOS_CASD_B2_SCENARIO4_ECC256;
    }
    if (rsa_long(fs, index)) {
        out[1] |= URDOS_CASD_B2_SCENARIO2B_RSA_LONG;
    }
}

urdos_sw urdos_casd_store_certificates(urdos_fs *fs, uint8_t index, const uint8_t *value, size_t len)
{
    urdos_sd_record r;
    urdos_der_item cert;
    size_t at = 0u;
    urdos_der_in_status s;
    urdos_fs_error e;

    /* Clause 3.3.2: "one (or more) certificate(s) coded in TLV format with a tag value of '7F21'". */
    memset(&r, 0, sizeof(r));
    r.version = URDOS_CASD_KVN;
    r.id = URDOS_CASD_KID_STORE;
    while ((s = urdos_der_in_next(value, len, &at, &cert)) == URDOS_DER_IN_ITEM) {
        if (cert.tag != TAG_CERTIFICATE || r.count == URDOS_SD_COMPONENTS_MAX || cert.whole_length > URDOS_SD_COMPONENT_MAX ||
            cert.whole_length > (size_t)URDOS_SD_VALUES_MAX - r.values_len) {
            return URDOS_SW_INCORRECT_DATA;
        }
        r.c[r.count].type = CERTIFICATE_TYPE;
        r.c[r.count].len = (uint16_t)cert.whole_length;
        r.c[r.count].at = r.values_len;
        memcpy(&r.values[r.values_len], cert.whole, cert.whole_length);
        r.values_len = (uint16_t)(r.values_len + cert.whole_length);
        r.count++;
    }
    if (s != URDOS_DER_IN_END || r.count == 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "It is only possible to update all CASD certificates at once": the store before removed, then written new. */
    (void)urdos_sd_record_delete(fs, index, URDOS_CASD_KVN, URDOS_CASD_KID_STORE);
    e = urdos_sd_record_write(fs, index, &r);
    return (e == URDOS_FS_OK) ? URDOS_SW_OK : (e == URDOS_FS_ERR_FULL) ? URDOS_SW_NOT_ENOUGH_MEMORY : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

urdos_sw urdos_casd_certificates(const urdos_fs *fs, uint8_t index, uint8_t *out, size_t room, size_t *out_len)
{
    urdos_sd_record r;
    size_t n = 0u;
    uint8_t k;

    *out_len = 0u;
    if (!urdos_sd_record_read(fs, index, URDOS_CASD_KVN, URDOS_CASD_KID_STORE, &r)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    for (k = 0u; k < r.count; k++) {
        if (r.c[k].len > room - n) {
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
        memcpy(&out[n], &r.values[r.c[k].at], r.c[k].len);
        n += r.c[k].len;
    }
    *out_len = n;
    return URDOS_SW_OK;
}

urdos_sw urdos_casd_forwarded(const urdos_card *card, const uint8_t *data, size_t len, bool wrapped, uint8_t *out, size_t room,
                              size_t *out_len)
{
    static const uint8_t RECOGNITION[] = { 0x5Cu, 0x01u, 0x66u };
    static const uint8_t STORE[] = { 0x5Cu, 0x02u, 0x7Fu, 0x21u };
    uint8_t index = 0u;
    urdos_der_out w;
    size_t mark;
    size_t n = 0u;
    const uint8_t *made;

    *out_len = 0u;
    /* Clause 3.3.4: "a request for one (and only one) of the following data ... coded differently, ... '6A80'". */
    if (data == NULL || !((len == sizeof(RECOGNITION) && memcmp(data, RECOGNITION, len) == 0) ||
                          (len == sizeof(STORE) && memcmp(data, STORE, len) == 0))) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "If the CASD is not present or not yet able to provide such data, a status word of '6A88'". */
    if (!urdos_casd_find(card, &index)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    urdos_der_out_begin(&w, out, room);
    mark = urdos_der_out_mark(&w);
    if (len == sizeof(STORE)) {
        uint8_t store[URDOS_SD_VALUES_MAX];
        size_t got = 0u;
        urdos_sw sw = urdos_casd_certificates(&card->platform->fs, index, store, sizeof(store), &got);

        if (sw != URDOS_SW_OK) {
            return sw;
        }
        /* The store as it was given: its '7F21' certificates ("'BF 30' (length) '7F 21' (length) (value)"). */
        urdos_der_out_raw(&w, store, got);
    } else {
        size_t inner = urdos_der_out_mark(&w);

        if (!urdos_sd_write_recognition(&w, card, index, true)) {
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
        urdos_der_out_head(&w, URDOS_DER_TAG(0x60u, 6u), inner);
    }
    /* The GlobalPlatform class: in 'BF30'; the ISO class: the object alone. */
    if (wrapped) {
        urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0x30u), mark);
    }
    made = urdos_der_out_data(&w, &n);
    if (made == NULL) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    memmove(out, made, n);
    *out_len = n;
    return URDOS_SW_OK;
}

/* ---- the KAT of DGI '00A6' (Tables 3-16 to 3-19) ---- */

static bool one_octet(const urdos_der_item *item, uint8_t *out)
{
    if (item->length != 1u) {
        return false;
    }
    *out = item->value[0];
    return true;
}

/* One key description: '95', '96' (optional), '80', '81'; held to what a key set of the card takes (AES of 16, 24, 32). */
static urdos_sw key_read(const uint8_t *data, size_t len, bool by_b9, urdos_casd_key *key)
{
    static const uint8_t QUALIFIERS_B9[] = { 0x3Cu, 0x34u, 0x38u, 0xC8u };
    urdos_der_item item;
    size_t at = 0u;
    bool usage = false;
    bool type = false;
    bool length = false;
    urdos_der_in_status s;
    size_t q;

    memset(key, 0, sizeof(*key));
    while ((s = urdos_der_in_next(data, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        bool ok;

        if (item.tag == TAG_USAGE) {
            ok = !usage && one_octet(&item, &key->qualifier);
            usage = true;
        } else if (item.tag == TAG_ACCESS) {
            ok = !key->access_given && one_octet(&item, &key->access);
            key->access_given = true;
        } else if (item.tag == TAG_TYPE) {
            ok = !type && one_octet(&item, &key->type);
            type = true;
        } else if (item.tag == TAG_LENGTH) {
            ok = !length && one_octet(&item, &key->len);
            length = true;
        } else {
            ok = false;
        }
        if (!ok) {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    if (s != URDOS_DER_IN_END || !usage || !type || !length) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 3-18's qualifiers; Table 3-17's '5C' and '10' are checked by the caller. */
    if (by_b9) {
        bool known = false;

        for (q = 0u; q < sizeof(QUALIFIERS_B9); q++) {
            known = known || key->qualifier == QUALIFIERS_B9[q];
        }
        if (!known) {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    /* Table 11-18 '96': '00', '01', '02' (GPCS v2.4 clause 11.1.10); the key types: AES alone (Triple DES is X7). */
    if ((key->access_given && key->access > URDOS_SD_ACCESS_APPLICATIONS) || key->type != URDOS_SD_AES_TYPE ||
        (key->len != 16u && key->len != 24u && key->len != 32u)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    return URDOS_SW_OK;
}

urdos_sw urdos_casd_kat_read(const uint8_t *data, size_t len, urdos_casd_kat *kat)
{
    urdos_der_item a6;
    urdos_der_item item;
    size_t at = 0u;
    size_t in = 0u;
    bool scenario = false;
    bool qualifier_given = false;
    bool id_given = false;
    bool sdin = false;
    uint8_t qualifier = 0u;
    urdos_casd_key common;
    bool common_given = false;
    urdos_der_in_status s;
    uint8_t k;
    urdos_sw sw;

    memset(kat, 0, sizeof(*kat));
    memset(&common, 0, sizeof(common));
    if (data == NULL || urdos_der_in_next(data, len, &at, &a6) != URDOS_DER_IN_ITEM || at != len || a6.tag != TAG_KAT ||
        a6.whole_length > sizeof(kat->crt)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    memcpy(kat->crt, a6.whole, a6.whole_length);
    kat->crt_len = (uint8_t)a6.whole_length;
    /* Table 3-17's members collected; '95', '96', '80', '81' are the one key description of all the keys. */
    {
        uint8_t common_tlvs[16];
        size_t common_len = 0u;

        while ((s = urdos_der_in_next(a6.value, a6.length, &in, &item)) == URDOS_DER_IN_ITEM) {
            bool ok = true;

            if (item.tag == TAG_SCENARIO) {
                /* '90': one octet, or two with the Scenario parameters of #3 and #4 ("only present if byte 1 = '03' or '05'"). */
                ok = !scenario && (item.length == 1u || item.length == 2u);
                if (ok) {
                    kat->scenario = item.value[0];
                    kat->parameters = (item.length == 2u) ? item.value[1] : 0u;
                    ok = (item.length == 2u) == (kat->scenario == 0x03u || kat->scenario == 0x05u);
                }
                scenario = true;
            } else if (item.tag == TAG_USAGE || item.tag == TAG_ACCESS || item.tag == TAG_TYPE || item.tag == TAG_LENGTH) {
                ok = !kat->by_b9 && item.whole_length <= sizeof(common_tlvs) - common_len;
                if (ok) {
                    memcpy(&common_tlvs[common_len], item.whole, item.whole_length);
                    common_len += item.whole_length;
                    common_given = true;
                    if (item.tag == TAG_USAGE) {
                        ok = !qualifier_given && one_octet(&item, &qualifier);
                        qualifier_given = true;
                    }
                }
            } else if (item.tag == TAG_KEY_DESCRIPTION) {
                ok = !common_given && kat->count < URDOS_SD_KEYS;
                kat->by_b9 = true;
                if (ok) {
                    ok = key_read(item.value, item.length, true, &kat->key[kat->count]) == URDOS_SW_OK;
                    kat->count++;
                }
            } else if (item.tag == TAG_ID) {
                ok = !id_given && one_octet(&item, &kat->first_id) && kat->first_id <= 0x7Fu;
                id_given = true;
            } else if (item.tag == TAG_VERSION) {
                ok = kat->version == 0u && one_octet(&item, &kat->version) && kat->version != 0u;
            } else if (item.tag == TAG_COUNTER) {
                ok = kat->counter_len == 0u && item.length != 0u && item.length <= sizeof(kat->counter);
                if (ok) {
                    memcpy(kat->counter, item.value, item.length);
                    kat->counter_len = (uint8_t)item.length;
                }
            } else if (item.tag == TAG_SDIN) {
                /* "Security Domain Image Number (SDIN) ... Optional": it is in the receipt's 'A6'; the card keeps no more of it. */
                ok = !sdin && item.length != 0u;
                sdin = true;
            } else if (item.tag == TAG_HOST_ID) {
                ok = !kat->host_id_given && item.length != 0u && item.length <= sizeof(kat->host_id);
                if (ok) {
                    memcpy(kat->host_id, item.value, item.length);
                    kat->host_id_len = (uint8_t)item.length;
                }
                kat->host_id_given = true;
            } else {
                ok = false;
            }
            if (!ok) {
                return URDOS_SW_INCORRECT_DATA;
            }
        }
        if (s != URDOS_DER_IN_END || !scenario) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (!kat->by_b9) {
            sw = key_read(common_tlvs, common_len, false, &common);
            if (sw != URDOS_SW_OK) {
                return sw;
            }
            /*
             * Table 3-17 '95': '5C' (one base key: SCP02's, Triple DES, X7) is no key set of this card's protocols; '10' is
             * three keys alike, ENC, MAC and DEK.
             */
            if (common.qualifier != QUALIFIER_THREE_KEYS) {
                return URDOS_SW_INCORRECT_DATA;
            }
            for (k = 0u; k < URDOS_SD_KEYS; k++) {
                kat->key[k] = common;
            }
            kat->count = URDOS_SD_KEYS;
        }
    }
    /* "The use of Table 3-18 is limited to Scenario #3"; "Key Version Number ... Mandatory" there. */
    if (kat->by_b9 && kat->scenario != 0x03u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!urdos_casd_scenario_built(kat->scenario)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 3-19: b4 "Reserved for use by GSMA" and b5 to b8 RFU. */
    if ((kat->parameters & (URDOS_CASD_GSMA | URDOS_CASD_PARAMETERS_RFU)) != 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "If bit 3 is set ... and tag '84' (Host ID) is not present ... an error"; "Similarly, if bit 3 is not set and tag '84' ... is present". */
    if (((kat->parameters & URDOS_CASD_WITH_IDS) != 0u) != kat->host_id_given) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * '83': "Implementations may use proprietary rules to handle the case where tag '83' is not present": this
     * card asks for it. The version names the protocol (clause 3.5.1: "implicitly known from the specified Key Version
     * Number"): an SCP03 key set ('30' to '3F') or an SCP80 one ('01' to '0F'), three keys ("the number of keys ... not
     * consistent with the intended Secure Channel Protocol"), KID '01' to '03' (Table 3-17 '82', default '01').
     */
    if (!urdos_sd_keyset_version(kat->version) || kat->version == URDOS_SD_DAP_VERSION || kat->count != URDOS_SD_KEYS) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!id_given) {
        kat->first_id = 1u;
    }
    if (kat->first_id != 1u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* '91': "depends on the Secure Channel Protocol": the three octets of SCP03's sequence counter, the five of SCP80's. */
    if (kat->counter_len != 0u && kat->counter_len != (urdos_sd_scp03_version(kat->version) ? URDOS_SCP03_SEQUENCE : URDOS_SD_COUNTER)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    return URDOS_SW_OK;
}

/* ---- keys made and kept ---- */

/*
 * The keys of `kat` with the values of `material` (each key's length after the other): one key set at kat->version,
 * replaced whole when there is one, with the counter of '91' (zero without), and, when `others_go`, every other key of
 * the domain deleted (Table 3-19 b1 0: "all keys in the SD except the newly generated key set shall be deleted").
 */
static urdos_sw keys_keep(const urdos_casd_target *t, const urdos_casd_kat *kat, const uint8_t *material, bool others_go)
{
    urdos_sd_keyset set;
    size_t at = 0u;
    uint8_t k;
    urdos_fs_error e;
    bool existed = urdos_sd_keyset_present(t->fs, t->domain, kat->version);

    if (!existed && !urdos_sd_keyset_room(t->fs)) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    memset(&set, 0, sizeof(set));
    for (k = 0u; k < kat->count; k++) {
        urdos_sd_key *key = &set.keys[kat->first_id - 1u + k];

        key->type = kat->key[k].type;
        key->len = kat->key[k].len;
        memcpy(key->data, &material[at], key->len);
        at += key->len;
        key->attr.access_given = kat->key[k].access_given ? 1u : 0u;
        /* "When the Key Access field (tag '96') is not present, the default key access value is '00'". */
        key->attr.access = kat->key[k].access_given ? kat->key[k].access : URDOS_SD_ACCESS_ANY;
        if (kat->by_b9) {
            key->attr.usage_len = 1u;
            key->attr.usage[0] = kat->key[k].qualifier;
        }
        /* UICC Configuration v2.0 chapter 4: "the MAC length associated to that key shall be implicitly set to 8 bytes". */
        key->mac_len = (kat->version <= URDOS_SD_SCP80_LAST && kat->first_id + k == 2u) ? 8u : 0u;
    }
    /* Table 3-17 '91': "If not present, the sequence counter (if any) shall be initialized to a value of 0". */
    memcpy(set.counter, kat->counter, kat->counter_len);
    if (others_go) {
        uint8_t version;
        uint8_t id = 0u;
        uint8_t v = 0u;

        for (version = 1u; version < 0x80u; version++) {
            if (version != kat->version && urdos_sd_keyset_version(version) && urdos_sd_keyset_present(t->fs, t->domain, version) &&
                !urdos_sd_keyset_clear(t->fs, t->domain, version)) {
                urdos_wipe(&set, sizeof(set));
                return URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
        }
        /* The key records too, but the card's own marks of version 'FF' (core/src/scp11c_tx.c), which are no keys. */
        while (urdos_sd_record_next(t->fs, t->domain, &v, &id)) {
            if (v != 0xFFu && urdos_sd_record_delete(t->fs, t->domain, v, id) != URDOS_FS_OK) {
                urdos_wipe(&set, sizeof(set));
                return URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
        }
    }
    if (existed && !urdos_sd_keyset_clear(t->fs, t->domain, kat->version)) {
        urdos_wipe(&set, sizeof(set));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    e = urdos_sd_keyset_write(t->fs, t->domain, kat->version, &set);
    urdos_wipe(&set, sizeof(set));
    return (e == URDOS_FS_OK) ? URDOS_SW_OK : (e == URDOS_FS_ERR_FULL) ? URDOS_SW_NOT_ENOUGH_MEMORY : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

static size_t lv(uint8_t *out, const uint8_t *v, size_t n)
{
    out[0] = (uint8_t)n;
    if (n != 0u) {
        memcpy(&out[1], v, n);
    }
    return 1u + n;
}

/* Table 3-28 after the DR: HostID-LV, IIN-LV and CIN-LV (of the domain's issuer domain); false for none stored. */
static bool ids_of(const urdos_casd_target *t, const urdos_casd_kat *kat, uint8_t *out, size_t *n)
{
    uint8_t value[URDOS_SD_STORE_VALUE_MAX];
    size_t value_len = 0u;

    *n += lv(&out[*n], kat->host_id, kat->host_id_len);
    if (!urdos_sd_store_get(t->fs, ISSUER_DOMAIN, TAG_IIN, value, sizeof(value), &value_len) || value_len == 0u ||
        value_len > URDOS_CASD_HOST_ID_MAX) {
        return false;
    }
    *n += lv(&out[*n], value, value_len);
    if (!urdos_sd_store_get(t->fs, ISSUER_DOMAIN, TAG_CIN, value, sizeof(value), &value_len) || value_len == 0u ||
        value_len > URDOS_CASD_HOST_ID_MAX) {
        return false;
    }
    *n += lv(&out[*n], value, value_len);
    return true;
}

/*
 * KeyData from Z and SharedInfo (Tables 3-28 to 3-31), the receipt over `mac_input` (Tables 3-32, 3-36), the keys kept.
 * Same type and length (Table 3-17): the receipt key of L octets then L each; else (Table 3-18) one of 16, then each.
 */
static urdos_sw derive_and_keep(const urdos_casd_target *t, const urdos_casd_kat *kat, const uint8_t *z, size_t z_len, const uint8_t *dr,
                                const uint8_t *mac_input, size_t mac_len, bool others_go, uint8_t receipt[RECEIPT_LEN])
{
    uint8_t info[SHARED_INFO_MAX];
    uint8_t key_data[KEY_DATA_MAX];
    size_t n = 0u;
    size_t receipt_key = kat->by_b9 ? 16u : kat->key[0].len;
    size_t total = receipt_key;
    uint8_t k;
    urdos_sw sw = URDOS_SW_OK;

    /* Table 3-28: "Key usage qualifier, Key type, Key length" (of the first key under Table 3-18). */
    info[n++] = kat->by_b9 ? kat->key[0].qualifier : QUALIFIER_THREE_KEYS;
    info[n++] = kat->key[0].type;
    info[n++] = kat->key[0].len;
    if (dr != NULL) {
        memcpy(&info[n], dr, DR_LEN);
        n += DR_LEN;
    }
    if ((kat->parameters & URDOS_CASD_WITH_IDS) != 0u && !ids_of(t, kat, info, &n)) {
        urdos_wipe(info, sizeof(info));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    for (k = 0u; k < kat->count; k++) {
        total += kat->key[k].len;
    }
    if (!urdos_x963_kdf_sha256(z, z_len, info, n, key_data, total) || !urdos_aes_cmac(key_data, receipt_key, mac_input, mac_len, receipt, RECEIPT_LEN)) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* "The receipt key shall be deleted after calculating the receipt." */
    urdos_wipe(key_data, receipt_key);
    if (sw == URDOS_SW_OK) {
        sw = keys_keep(t, kat, &key_data[receipt_key], others_go);
    }
    urdos_wipe(key_data, sizeof(key_data));
    urdos_wipe(info, sizeof(info));
    return sw;
}

/*
 * An RSA private key of the CASD (KVN '74', `kid`: SK.CASD.CT, or SK.CASD.AUT for SEMS_PULL_KEY_GP) in CRT
 * form ('A4' to 'A8' of one length, GPCS v2.4 Table 11-77) pointing into `r`; false for none or another form.
 */
bool urdos_casd_rsa_private(const urdos_fs *fs, uint8_t index, uint8_t kid, urdos_sd_record *r, urdos_rsa_crt_key *key)
{
    const urdos_sd_component *p;
    const urdos_sd_component *q;
    const urdos_sd_component *pq;
    const urdos_sd_component *dp;
    const urdos_sd_component *dq;

    if (!urdos_sd_record_read(fs, index, URDOS_CASD_KVN, kid, r)) {
        return false;
    }
    p = component_of(r, URDOS_KEY_RSA_P);
    q = component_of(r, URDOS_KEY_RSA_Q);
    pq = component_of(r, URDOS_KEY_RSA_PQ);
    dp = component_of(r, URDOS_KEY_RSA_DP1);
    dq = component_of(r, URDOS_KEY_RSA_DQ1);
    if (p == NULL || q == NULL || pq == NULL || dp == NULL || dq == NULL || q->len != p->len || pq->len != p->len || dp->len != p->len ||
        dq->len != p->len) {
        return false;
    }
    key->p = &r->values[p->at];
    key->q = &r->values[q->at];
    key->pq = &r->values[pq->at];
    key->dp = &r->values[dp->at];
    key->dq = &r->values[dq->at];
    key->half = p->len;
    return true;
}

urdos_sw urdos_casd_push(urdos_casd_target *t, const urdos_casd_kat *kat, const uint8_t *ciphered, size_t len)
{
    urdos_sd_record r;
    urdos_rsa_crt_key key;
    uint8_t plain[3u * URDOS_SD_KEY_MAX];
    size_t plain_len = 0u;
    size_t want = 0u;
    uint8_t casd = 0u;
    uint8_t k;
    urdos_sw sw;

    t->out_len = 0u;
    /* "The APSD requests the CASD to extract and decrypt": the CASD and SK.CASD.CT, '6A88' without them. */
    if (!urdos_casd_find(t->card, &casd) || !urdos_casd_rsa_private(&t->card->platform->fs, casd, URDOS_CASD_KID_CT, &r, &key)) {
        urdos_wipe(&r, sizeof(r));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* TS 102 226 v19 clause 10.3: "RSA key sizes less than 2048 bits shall not be used" (the RSAES-PKCS-V1.5 of 1024 is not). */
    if (2u * key.half < 256u) {
        urdos_wipe(&r, sizeof(r));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    for (k = 0u; k < kat->count; k++) {
        want += kat->key[k].len;
    }
    /* Table 3-23: "ENC key, MAC key, DEK key", each of the length '81' gives; a cipher text that does not open is '6A80'. */
    if (!urdos_rsa_decrypt(URDOS_RSA_SCHEME_2, &key, urdos_isdr_blind, t->card, ciphered, len, plain, sizeof(plain), &plain_len) ||
        plain_len != want) {
        sw = URDOS_SW_INCORRECT_DATA;
    } else {
        sw = keys_keep(t, kat, plain, false);
    }
    urdos_wipe(&r, sizeof(r));
    urdos_wipe(&key, sizeof(key));
    urdos_wipe(plain, sizeof(plain));
    /* "the temporary Secure Channel keys are replaced by the received keys" (clause 3.2.2.2). */
    if (sw == URDOS_SW_OK && t->session_key_version != 0u && t->session_key_domain == t->domain && t->session_key_version != kat->version &&
        urdos_sd_keyset_present(t->fs, t->domain, t->session_key_version) && !urdos_sd_keyset_clear(t->fs, t->domain, t->session_key_version)) {
        sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return sw;
}

urdos_sw urdos_casd_key_agreement(urdos_casd_target *t, const urdos_casd_kat *kat, const uint8_t *epk, size_t epk_len)
{
    uint8_t casd = 0u;
    uint8_t d[SECRET_LEN];
    uint8_t mine[URDOS_RSP_PUBLIC_LEN];
    uint8_t shs[SECRET_LEN];
    uint8_t dr[DR_LEN];
    uint8_t mac_input[sizeof(kat->crt) + 2u + DR_LEN];
    uint8_t receipt[RECEIPT_LEN];
    size_t m;
    bool with_dr = (kat->parameters & URDOS_CASD_WITH_DR) != 0u;
    urdos_rsp_curve curve = URDOS_RSP_CURVE_NONE;
    urdos_sw sw;

    t->out_len = 0u;
    /* "requests the CASD to generate the shared secret ShS": the CASD and its SK.CASD.ECKA, '6A88' without them. */
    if (!urdos_casd_find(t->card, &casd) ||
        !ecc_key(&t->card->platform->fs, casd, URDOS_CASD_KID_ECKA, URDOS_KEY_ECC_PRIVATE, d, SECRET_LEN, &curve)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Table 3-26: "coded using uncompressed encoding as specified in [TR-03111] section 3.2.1". */
    if (epk == NULL || epk_len != POINT_LEN || epk[0] != UNCOMPRESSED) {
        urdos_wipe(d, sizeof(d));
        return URDOS_SW_INCORRECT_DATA;
    }
    /* The response: '85' DR (conditional) and '86' the receipt (Table 3-33). */
    if (t->room < (with_dr ? 2u + DR_LEN : 0u) + 2u + RECEIPT_LEN) {
        urdos_wipe(d, sizeof(d));
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    /* TR-03111 v2.1 clause 4.3.1 (ECKA-DH): a point that is not on the curve is refused by the library's check. */
    if (!urdos_rsp_ecka(curve, d, epk, epk_len, urdos_isdr_blind, t->card, mine, shs)) {
        urdos_wipe(d, sizeof(d));
        return URDOS_SW_INCORRECT_DATA;
    }
    urdos_wipe(d, sizeof(d));
    /* Table 3-27: a DR of 16 octets for a key of 256 to 383 bits. */
    if (with_dr) {
        sw = urdos_card_random(t->card, dr, sizeof(dr));
        if (sw != URDOS_SW_OK) {
            urdos_wipe(shs, sizeof(shs));
            return sw;
        }
    }
    /* Table 3-32: 'A6' with all its sub TLVs as received, '85' DR. */
    memcpy(mac_input, kat->crt, kat->crt_len);
    m = kat->crt_len;
    if (with_dr) {
        mac_input[m++] = 0x85u;
        mac_input[m++] = (uint8_t)DR_LEN;
        memcpy(&mac_input[m], dr, DR_LEN);
        m += DR_LEN;
    }
    sw = derive_and_keep(t, kat, shs, sizeof(shs), with_dr ? dr : NULL, mac_input, m, (kat->parameters & URDOS_CASD_KEEP_KEYS) == 0u, receipt);
    urdos_wipe(shs, sizeof(shs));
    if (sw == URDOS_SW_OK) {
        m = 0u;
        if (with_dr) {
            t->out[m++] = 0x85u;
            t->out[m++] = (uint8_t)DR_LEN;
            memcpy(&t->out[m], dr, DR_LEN);
            m += DR_LEN;
        }
        t->out[m++] = 0x86u;
        t->out[m++] = (uint8_t)RECEIPT_LEN;
        memcpy(&t->out[m], receipt, RECEIPT_LEN);
        t->out_len = m + RECEIPT_LEN;
    }
    urdos_wipe(receipt, sizeof(receipt));
    urdos_wipe(dr, sizeof(dr));
    return sw;
}

/* ---- scenario #4: INITIALIZE SECURITY (Amd A clauses 3.5.5 and 6.1) ---- */

#define TAG_CSN URDOS_DER_TAG(URDOS_DER_CONTEXT, 19u)           /* '93' */
#define TAG_CA_ID URDOS_DER_TAG(0x40u, 2u)                      /* '42' */
#define TAG_SUBJECT URDOS_DER_TAG(0x40u, 0x20u)                 /* '5F20' */
#define TAG_EFFECTIVE URDOS_DER_TAG(0x40u, 0x25u)               /* '5F25' */
#define TAG_EXPIRATION URDOS_DER_TAG(0x40u, 0x24u)              /* '5F24' */
#define TAG_DISCRETIONARY URDOS_DER_TAG(0x40u, 0x13u)           /* '53' */
#define TAG_DISCRETIONARY_TLV URDOS_DER_TAG(0x60u, 0x13u)       /* '73' */
#define TAG_PUBLIC_KEY URDOS_DER_TAG(0x60u, 0x49u)              /* '7F49' */
#define TAG_SIGNATURE URDOS_DER_TAG(0x40u, 0x37u)               /* '5F37' */
#define TAG_AID URDOS_DER_TAG(0x40u, 15u)                       /* '4F' */
#define TAG_Q URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 16u)  /* 'B0', as Table 3-8's note keeps it */
#define TAG_REFERENCE URDOS_DER_TAG(0xE0u, 16u)                 /* 'F0' */
#define SW_VERIFICATION_FAILED ((urdos_sw)0x6600u)
#define P1_MORE 0x80u
#define SCENARIO_4 0x05u
/* The mark of a key set scenario #4 made that no secure channel has used yet: a record of version 'FF' (no key's). */
#define MARK_VERSION 0xFFu
#define MARK_ID 0xFEu
#define MARK_TYPE 0x05u
#define RESPONSE4_LEN (3u + POINT_LEN + 2u + RECEIPT_LEN)

/* CERT.AP.ECKA as Table 3-6 has it: what the signature covers (Table 3-7: the TLVs before '5F37'), the key, '73''s parts. */
typedef struct {
    const uint8_t *signed_part;
    size_t signed_len;
    const uint8_t *signature;
    size_t signature_len;
    const uint8_t *q;
    uint8_t reference;
    bool reference_given;
    const uint8_t *aid;
    size_t aid_len;
    const uint8_t *kat;
    size_t kat_len;
} ap_certificate;

/*
 * Table 3-6 read in its order ('93', '42', '5F20', '95', '5F25', '5F24', '45', '53' or '73', '7F49', '5F37'), each at most
 * once, the optional ones ('5F25', '53') skipped or there; '95' the two octets '00 80' (key agreement); '73' holding '4F'
 * and 'A6' (Table 3-35); '7F49' 'B0' a point of 65 and 'F0' one octet (Table 3-8). False for any other.
 */
static bool certificate4_read(const uint8_t *data, size_t len, ap_certificate *c)
{
    static const urdos_der_tag ORDER[] = { TAG_CSN, TAG_CA_ID, TAG_SUBJECT, TAG_USAGE, TAG_EFFECTIVE, TAG_EXPIRATION, TAG_SDIN,
                                           TAG_DISCRETIONARY, TAG_DISCRETIONARY_TLV, TAG_PUBLIC_KEY, TAG_SIGNATURE };
    static const bool MANDATORY[] = { true, true, true, true, false, true, true, false, true, true, true };
    urdos_der_item cert;
    urdos_der_item item;
    size_t at = 0u;
    size_t in = 0u;
    size_t next = 0u;
    size_t k;
    bool seen[sizeof(ORDER) / sizeof(ORDER[0])];
    urdos_der_in_status s;

    memset(c, 0, sizeof(*c));
    memset(seen, 0, sizeof(seen));
    if (urdos_der_in_next(data, len, &at, &cert) != URDOS_DER_IN_ITEM || at != len || cert.tag != TAG_CERTIFICATE) {
        return false;
    }
    while ((s = urdos_der_in_next(cert.value, cert.length, &in, &item)) == URDOS_DER_IN_ITEM) {
        for (k = next; k < sizeof(ORDER) / sizeof(ORDER[0]) && ORDER[k] != item.tag; k++) {
        }
        if (k == sizeof(ORDER) / sizeof(ORDER[0]) || seen[sizeof(ORDER) / sizeof(ORDER[0]) - 1u]) {
            return false;
        }
        seen[k] = true;
        next = k + 1u;
        if (item.tag == TAG_CSN || item.tag == TAG_SUBJECT) {
            if (item.length == 0u || item.length > 16u) {
                return false;
            }
        } else if (item.tag == TAG_USAGE) {
            /* "'00 80' key agreement" (GPCS v2.4 clause 11.1.9). */
            if (item.length != 2u || item.value[0] != 0x00u || item.value[1] != 0x80u) {
                return false;
            }
        } else if (item.tag == TAG_EFFECTIVE || item.tag == TAG_EXPIRATION) {
            if (item.length != 4u) {
                return false;
            }
        } else if (item.tag == TAG_DISCRETIONARY_TLV) {
            urdos_der_item part;
            size_t p = 0u;

            while (urdos_der_in_next(item.value, item.length, &p, &part) == URDOS_DER_IN_ITEM) {
                if (part.tag == TAG_AID && c->aid == NULL && part.length >= 5u && part.length <= 16u) {
                    c->aid = part.value;
                    c->aid_len = part.length;
                } else if (part.tag == TAG_KAT && c->kat == NULL) {
                    c->kat = part.whole;
                    c->kat_len = part.whole_length;
                } else {
                    return false;
                }
            }
            if (p != item.length || c->aid == NULL || c->kat == NULL) {
                return false;
            }
        } else if (item.tag == TAG_PUBLIC_KEY) {
            urdos_der_item part;
            size_t p = 0u;

            while (urdos_der_in_next(item.value, item.length, &p, &part) == URDOS_DER_IN_ITEM) {
                if (part.tag == TAG_Q && c->q == NULL && part.length == POINT_LEN && part.value[0] == UNCOMPRESSED) {
                    c->q = part.value;
                } else if (part.tag == TAG_REFERENCE && part.length == 1u) {
                    c->reference = part.value[0];
                    c->reference_given = true;
                } else {
                    return false;
                }
            }
            if (p != item.length || c->q == NULL || !c->reference_given) {
                return false;
            }
        } else if (item.tag == TAG_SIGNATURE) {
            c->signed_part = cert.value;
            c->signed_len = (size_t)(item.whole - cert.value);
            c->signature = item.value;
            c->signature_len = item.length;
        } else if (item.length == 0u) {
            return false;
        }
    }
    /* '53' and '73' "are mutually exclusive", and '73' is mandatory here (Table 3-35). */
    if (s != URDOS_DER_IN_END || seen[7]) {
        return false;
    }
    for (k = 0u; k < sizeof(ORDER) / sizeof(ORDER[0]); k++) {
        if (MANDATORY[k] && !seen[k]) {
            return false;
        }
    }
    return true;
}

/* The version of the key set scenario #4 made and no secure channel has used yet; false for none. */
static bool pending_version(const urdos_fs *fs, uint8_t domain, uint8_t *version)
{
    urdos_sd_record r;
    bool ok = urdos_sd_record_read(fs, domain, MARK_VERSION, MARK_ID, &r) && r.count == 1u && r.c[0].type == MARK_TYPE &&
              r.c[0].len == 1u && r.values_len >= 1u;

    if (ok) {
        *version = r.values[r.c[0].at];
    }
    urdos_wipe(&r, sizeof(r));
    return ok;
}

/*
 * "The mechanism is only to be made available while no secure session keys have been personalized" (clause 3.2.4): no
 * key set of the domain but the one a scenario #4 before made and no session has used.
 */
static bool scenario4_enabled(const urdos_fs *fs, uint8_t domain)
{
    uint8_t pending = 0u;
    bool has_pending = pending_version(fs, domain, &pending);
    uint8_t version;

    for (version = 1u; version < 0x80u; version++) {
        if (urdos_sd_keyset_version(version) && urdos_sd_keyset_present(fs, domain, version) && !(has_pending && version == pending)) {
            return false;
        }
    }
    return true;
}

static urdos_sw scenario4(urdos_card *card, uint8_t domain, bool platform, const urdos_sd *sd, const uint8_t *data, size_t len,
                          urdos_response *resp)
{
    ap_certificate cert;
    urdos_der_item first;
    urdos_der_item second;
    urdos_sd_record ca;
    urdos_sd_record mark;
    urdos_casd_kat kat;
    urdos_casd_target t;
    urdos_rsp_curve curve = URDOS_RSP_CURVE_NONE;
    uint8_t casd = 0u;
    uint8_t d[SECRET_LEN];
    uint8_t esk[SECRET_LEN];
    uint8_t epk_sd[URDOS_RSP_PUBLIC_LEN];
    uint8_t mine[URDOS_RSP_PUBLIC_LEN];
    uint8_t z[2u * SECRET_LEN];
    uint8_t mac_input[2u + 16u + sizeof(kat.crt) + 3u + POINT_LEN];
    uint8_t receipt[RECEIPT_LEN];
    uint8_t pending = 0u;
    size_t at = 0u;
    size_t m = 0u;
    urdos_fs *fs = urdos_domain_fs(card, platform);
    urdos_gp_sig verdict;
    urdos_sw sw;

    /* Table 6-3: '7F21' CERT.AP.ECKA then '7F49' ePK.AP.ECKA, "M" both, nothing else. */
    if (urdos_der_in_next(data, len, &at, &first) != URDOS_DER_IN_ITEM || first.tag != TAG_CERTIFICATE ||
        urdos_der_in_next(data, len, &at, &second) != URDOS_DER_IN_ITEM || second.tag != TAG_PUBLIC_KEY || at != len ||
        second.length != POINT_LEN || second.value[0] != UNCOMPRESSED || !certificate4_read(first.whole, first.whole_length, &cert)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "The APSD checks that the Scenario #4 mechanism is enabled" (no status word named: '6985'). */
    if (!scenario4_enabled(fs, domain)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* "That the AID provided in the discretionary data matches its own AID"; "That the 'A6' data are correctly formed and correspond to the Scenario #4 mechanism". */
    if (cert.aid_len != sd->aid_len || memcmp(cert.aid, sd->aid, sd->aid_len) != 0 || urdos_casd_kat_read(cert.kat, cert.kat_len, &kat) != URDOS_SW_OK ||
        kat.scenario != SCENARIO_4) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 3-37 carries no DR; the confirmation that disables the mechanism is an SCP03 session's. */
    if ((kat.parameters & URDOS_CASD_WITH_DR) != 0u || !urdos_sd_scp03_version(kat.version)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "The recipient APSD forwards the certificate to the CASD, which verifies the certificate": PK.CA.ECDSA, SK.CASD.ECKA. */
    if (!urdos_casd_find(card, &casd) || !urdos_sd_record_read(&card->platform->fs, casd, URDOS_CASD_KVN, URDOS_CASD_KID_CA_ECDSA, &ca) ||
        !ecc_key(&card->platform->fs, casd, URDOS_CASD_KID_ECKA, URDOS_KEY_ECC_PRIVATE, d, SECRET_LEN, &curve)) {
        urdos_wipe(d, sizeof(d));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    verdict = urdos_gp_verify(&ca, cert.signed_part, cert.signed_len, 0u, cert.signature, cert.signature_len);
    urdos_wipe(&ca, sizeof(ca));
    if (verdict != URDOS_GP_SIG_OK) {
        urdos_wipe(d, sizeof(d));
        return (verdict == URDOS_GP_SIG_NOT_CHECKED) ? URDOS_SW_TECHNICAL_PROBLEM : SW_VERIFICATION_FAILED;
    }
    /* PK.AP.ECKA on the curve of SK.CASD.ECKA ("Key Parameter Reference", Table 3-8). */
    if (cert.reference != ((curve == URDOS_RSP_CURVE_P256) ? REFERENCE_P256 : REFERENCE_BRAINPOOL_P256R1)) {
        urdos_wipe(d, sizeof(d));
        return URDOS_SW_INCORRECT_DATA;
    }
    /* ShSss from PK.AP.ECKA and SK.CASD.ECKA; eSK/ePK.SD.ECKA made; ShSee from ePK.AP.ECKA and eSK.SD.ECKA (clause 3.5.5). */
    if (!urdos_rsp_ecka(curve, d, cert.q, POINT_LEN, urdos_isdr_blind, card, mine, z)) {
        urdos_wipe(d, sizeof(d));
        return URDOS_SW_INCORRECT_DATA;
    }
    urdos_wipe(d, sizeof(d));
    if (!urdos_rsp_one_time_key(curve, urdos_isdr_blind, card, esk, epk_sd)) {
        urdos_wipe(z, sizeof(z));
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (!urdos_rsp_ecka(curve, esk, second.value, POINT_LEN, urdos_isdr_blind, card, mine, &z[SECRET_LEN])) {
        urdos_wipe(z, sizeof(z));
        urdos_wipe(esk, sizeof(esk));
        return URDOS_SW_INCORRECT_DATA;
    }
    urdos_wipe(esk, sizeof(esk));
    /* Table 3-36: '4F' the APSD's AID, 'A6' as in CERT.AP.ECKA, '7F49' ePK.SD.ECKA. */
    mac_input[m++] = 0x4Fu;
    mac_input[m++] = sd->aid_len;
    memcpy(&mac_input[m], sd->aid, sd->aid_len);
    m += sd->aid_len;
    memcpy(&mac_input[m], kat.crt, kat.crt_len);
    m += kat.crt_len;
    mac_input[m++] = 0x7Fu;
    mac_input[m++] = 0x49u;
    mac_input[m++] = (uint8_t)POINT_LEN;
    memcpy(&mac_input[m], epk_sd, POINT_LEN);
    m += POINT_LEN;
    memset(&t, 0, sizeof(t));
    t.card = card;
    t.fs = fs;
    t.domain = domain;
    t.platform = platform;
    /* "The APSD creates a new key set"; Table 3-19 b1 "does not apply to Scenario #4 and shall be ignored". */
    sw = derive_and_keep(&t, &kat, z, sizeof(z), NULL, mac_input, m, false, receipt);
    urdos_wipe(z, sizeof(z));
    /*
     * "If that scenario is replayed before a Secure Channel session has been successfully established, then the previous
     * key set shall be discarded": once the new one is kept, so that a refusal before it leaves the card as it was.
     */
    if (sw == URDOS_SW_OK && pending_version(fs, domain, &pending) && pending != kat.version && urdos_sd_keyset_present(fs, domain, pending) &&
        !urdos_sd_keyset_clear(fs, domain, pending)) {
        sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    /* The key set marked until a secure channel uses it (urdos_casd_confirm). */
    if (sw == URDOS_SW_OK) {
        memset(&mark, 0, sizeof(mark));
        mark.version = MARK_VERSION;
        mark.id = MARK_ID;
        mark.count = 1u;
        mark.c[0].type = MARK_TYPE;
        mark.c[0].len = 1u;
        mark.values[0] = kat.version;
        mark.values_len = 1u;
        (void)urdos_sd_record_delete(fs, domain, MARK_VERSION, MARK_ID);
        if (urdos_sd_record_write(fs, domain, &mark) != URDOS_FS_OK) {
            sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    if (sw != URDOS_SW_OK) {
        urdos_wipe(receipt, sizeof(receipt));
        if (sw == URDOS_SW_EXEC_MEMORY_PROBLEM || sw == URDOS_SW_NOT_ENOUGH_MEMORY) {
            urdos_tx_doom(urdos_card_tx(card));
        }
        return sw;
    }
    /* Table 3-37: '7F49' ePK.SD.ECKA and '86' the receipt. */
    resp->buf[0] = 0x7Fu;
    resp->buf[1] = 0x49u;
    resp->buf[2] = (uint8_t)POINT_LEN;
    memcpy(&resp->buf[3], epk_sd, POINT_LEN);
    resp->buf[3u + POINT_LEN] = 0x86u;
    resp->buf[4u + POINT_LEN] = (uint8_t)RECEIPT_LEN;
    memcpy(&resp->buf[5u + POINT_LEN], receipt, RECEIPT_LEN);
    resp->len = (uint16_t)RESPONSE4_LEN;
    urdos_wipe(receipt, sizeof(receipt));
    return URDOS_SW_OK;
}

urdos_sw urdos_cmd_initialize_security(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_sd_perso *ctx = urdos_sd_perso_of(card);
    urdos_fs *fs;
    urdos_sd sd;
    uint8_t domain = card->sel.domain;
    bool platform = card->sel.domain_platform;
    bool more = (cmd->p1 & P1_MORE) != 0u;
    bool going_on;
    urdos_sw sw;

    resp->len = 0u;
    if (card->sel.application != URDOS_APPLICATION_SD) {
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    fs = urdos_domain_fs(card, platform);
    if (fs == NULL || !urdos_sd_read(fs, domain, &sd)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    going_on = ctx->kind == URDOS_SD_PERSO_INIT_SECURITY && ctx->channel == card->channel && ctx->domain == domain && ctx->platform == platform;
    /* Table 6-1: CLA '80'-'83', 'C0'-'CF', no secure messaging; "when no secure channel session has been established". */
    if (urdos_cla_decode(cmd->cla).secure_messaging) {
        sw = URDOS_SW_SM_NOT_SUPPORTED;
    } else if (!urdos_domain_selectable(sd.life_cycle) || urdos_casd_is(card, platform, domain) || urdos_domain_session_of(card, card->channel) != NULL) {
        sw = URDOS_SW_CONDITIONS_NOT_SATISFIED;
    } else if (cmd->p2 != 0x00u || (cmd->p1 & (uint8_t)~P1_MORE) != 0u) {
        /* Table 6-2 (P1: b8 the chaining information) and clause 6.1.2.2 ("P2 shall always be set to 0"). */
        sw = URDOS_SW_INCORRECT_P1P2;
    } else if (cmd->data == NULL || cmd->data_len == 0u) {
        sw = URDOS_SW_INCORRECT_DATA;
    } else {
        sw = URDOS_SW_OK;
    }
    if (sw != URDOS_SW_OK) {
        if (going_on) {
            urdos_sd_perso_end(ctx);
        }
        return sw;
    }
    /* Clause 6.1.2.3: the data "may be split across several consecutive INITIALIZE SECURITY commands" (the perso buffer). */
    if (!going_on) {
        urdos_sd_perso_end(ctx);
    }
    if ((size_t)cmd->data_len > (size_t)ctx->cap - ctx->used) {
        urdos_sd_perso_end(ctx);
        return URDOS_SW_INCORRECT_DATA;
    }
    memcpy(&ctx->buf[ctx->used], cmd->data, cmd->data_len);
    ctx->used = (uint16_t)(ctx->used + cmd->data_len);
    if (more) {
        ctx->kind = URDOS_SD_PERSO_INIT_SECURITY;
        ctx->channel = card->channel;
        ctx->domain = domain;
        ctx->platform = platform;
        return URDOS_SW_OK;
    }
    sw = scenario4(card, domain, platform, &sd, ctx->buf, ctx->used, resp);
    urdos_sd_perso_end(ctx);
    return sw;
}

void urdos_casd_confirm(urdos_card *card, uint8_t channel)
{
    urdos_domain_session *slot = urdos_domain_slot_of(card, channel);
    urdos_fs *fs;
    uint8_t pending = 0u;

    if (slot == NULL || !slot->used || slot->platform || slot->scp.state != URDOS_SCP03_OPEN || slot->key_domain != slot->domain) {
        return;
    }
    fs = urdos_domain_fs(card, false);
    /* "At this point the mechanism is disabled": the mark goes, in a transaction of its own (EXTERNAL AUTHENTICATE has none). */
    if (fs != NULL && pending_version(fs, slot->domain, &pending) && pending == slot->key_version && urdos_tx_begin(urdos_card_tx(card))) {
        (void)urdos_sd_record_delete(fs, slot->domain, MARK_VERSION, MARK_ID);
        (void)urdos_tx_commit(urdos_card_tx(card));
    }
}
