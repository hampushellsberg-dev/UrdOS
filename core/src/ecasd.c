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
 * UrdOS: the ECASD's EUM key set and the renewal under it (core/include/urdos/ecasd.h, A322).
 */
#include "urdos/ecasd.h"

#include <string.h>

#include "internal.h"
#include "urdos/ci_info.h"
#include "urdos/der_out.h"
#include "urdos/isdr.h"
#include "urdos/privilege.h"
#include "urdos/rsp_pki.h"
#include "urdos/scp03.h"
#include "urdos/wipe.h"

static const uint8_t ECASD_AID[URDOS_SD_AID_LEN] = URDOS_ECASD_AID;

/* STORE DATA's P1 (GPCS v2.4 Table 11-89): b8 the last block; b5 b4 '01' the DGI format; b1 an ISO case 4 command. */
#define P1_LAST_BLOCK 0x80u
#define P1_STRUCTURE 0x18u
#define P1_DGI 0x08u
#define P1_CASE4 0x01u
/* A DGI's length: one octet up to 254, else 'FF' and two octets (GPCS v2.4 clause 11.11.2.3, Table 11-90 NOTE). */
#define DGI_LONG 0xFFu
/* The SCP03 key identifiers '01' to '03' (urdos/sd.h): Key-ENC, Key-MAC, Key-DEK. */
#define KEYS 3u
/* The platform's two certificate pairs (urdos/platform.h): curve 1 NIST P-256, 2 brainpoolP256r1. */
#define CURVES 2u
/* A key pair made by KEY_GENERATE and not yet certified: an eUICC key object of this variant beside the curve's. */
#define PENDING 0x10u
#define CI_MAX URDOS_CI_INFO_KEYS_MAX
#define POINT_LEN URDOS_RSP_PUBLIC_LEN
/* GP Amendment A v1.2 Table 3-8 (page 34): '7F49' with 'B0' the point and 'F0' the key parameter reference of GPCS Table B-2. */
#define TAG_PUBLIC_KEY_HI 0x7Fu
#define TAG_PUBLIC_KEY_LO 0x49u
#define TAG_POINT 0xB0u
#define TAG_REFERENCE 0xF0u
#define REFERENCE_P256 0x00u
#define REFERENCE_BRAINPOOL_P256R1 0x03u
/* X.520's serialNumber { 2 5 4 5 } (RFC 5280 clause 4.1.2.6), where SGP.22 v2.7 Table 11 puts the EID. */
static const uint8_t ID_AT_SERIAL_NUMBER[] = { 0x55u, 0x04u, 0x05u };
#define TAG_SEQUENCE URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, 16u)
#define TAG_SET URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, 17u)
#define TAG_OID URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 6u)
#define EID_LEN 16u
/* SELECTABLE of a Security Domain (GPCS v2.4 Table 11-5, clause 5.3.2.2): the ECASD's state while the card is personalised. */
#define LCS_SELECTABLE 0x07u
/* The tags a request is written with (ITU-T X.690 (02/2021); X.680 clause 8.4, Table 1: INTEGER 2, BIT STRING 3, PrintableString 19). */
#define TAG_INTEGER URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 2u)
#define TAG_BIT_STRING URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 3u)
#define TAG_PRINTABLE URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 19u)
/* RFC 2986 clause 4.1: attributes [0] Attributes, a SET OF under the context tag 0, constructed; the card's is empty. */
#define TAG_ATTRIBUTES URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u)
/* RFC 5480 clause 2.1.1: id-ecPublicKey { 1 2 840 10045 2 1 }, the contents of the OBJECT IDENTIFIER. */
static const uint8_t ID_EC_PUBLIC_KEY[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x02u, 0x01u };
/* RFC 5480 clause 2.1.1.1: secp256r1 { 1 2 840 10045 3 1 7 }. */
static const uint8_t SECP256R1[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x03u, 0x01u, 0x07u };
/* RFC 5639 clause 4.1: brainpoolP256r1 { 1 3 36 3 3 2 8 1 1 7 }. */
static const uint8_t BRAINPOOL_P256R1[] = { 0x2Bu, 0x24u, 0x03u, 0x03u, 0x02u, 0x08u, 0x01u, 0x01u, 0x07u };
/* RFC 5758 clause 3.2: ecdsa-with-SHA256 { 1 2 840 10045 4 3 2 }, its parameters absent. */
static const uint8_t ECDSA_WITH_SHA256[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x02u };
/* Where the last block lays its octets out: the stage in the ISD-R's work buffer, CI_INFO behind it; a certificate the
 * card holds and the CI records in the request buffer (urdos_isdr_clear'd first when an ES10 request was being put together). */
#define WORK_CI_INFO URDOS_ECASD_STAGE_MOST
#define REQUEST_CI_KEYS CERT_MOST
#define CERT_MOST 1024u
_Static_assert(WORK_CI_INFO + URDOS_CI_INFO_MOST <= URDOS_ISDR_WORK_MAX, "the stage and CI_INFO share the work buffer");
_Static_assert(REQUEST_CI_KEYS + CI_MAX * URDOS_PLATFORM_CI_RECORD <= URDOS_ISDR_REQUEST_MAX, "a certificate and the CI records share the request buffer");

uint16_t urdos_ecasd_dgi_number(urdos_ecasd_dgi row)
{
    static const uint16_t NUMBERS[URDOS_ECASD_DGIS] = {
#define X(name, dgi, curve, what) (dgi),
        URDOS_ECASD_DGI_ROWS(X)
#undef X
    };

    return ((unsigned)row < URDOS_ECASD_DGIS) ? NUMBERS[row] : 0u;
}

urdos_ecasd_dgi urdos_ecasd_dgi_of(uint16_t number)
{
    unsigned row;

    for (row = 0u; row < URDOS_ECASD_DGIS; row++) {
        if (urdos_ecasd_dgi_number((urdos_ecasd_dgi)row) == number) {
            return (urdos_ecasd_dgi)row;
        }
    }
    return URDOS_ECASD_DGIS;
}

bool urdos_ecasd_aid(const uint8_t *aid, uint8_t aid_len)
{
    return aid != NULL && aid_len == URDOS_SD_AID_LEN && memcmp(aid, ECASD_AID, URDOS_SD_AID_LEN) == 0;
}

bool urdos_ecasd_is(const urdos_fs *fs, uint8_t index)
{
    urdos_sd sd;

    return fs != NULL && index != URDOS_ISD_A_INDEX && index < URDOS_SD_MAX && urdos_sd_read(fs, index, &sd) && urdos_ecasd_aid(sd.aid, sd.aid_len);
}

bool urdos_ecasd_find(const urdos_fs *fs, uint8_t *index)
{
    uint8_t i;

    for (i = (uint8_t)(URDOS_ISD_A_INDEX + 1u); fs != NULL && i < URDOS_SD_MAX; i++) {
        if (urdos_ecasd_is(fs, i)) {
            *index = i;
            return true;
        }
    }
    return false;
}

bool urdos_ecasd_selected(const urdos_selection *sel)
{
    return sel != NULL && sel->application == (uint8_t)URDOS_APPLICATION_ECASD && sel->domain_platform;
}

bool urdos_ecasd_item_valid(const uint8_t *item, size_t len)
{
    return item != NULL && len >= 3u && item[0] == URDOS_ECASD_ITEM_FORMAT && urdos_sd_scp03_version(item[1]) &&
           (item[2] == 16u || item[2] == 24u || item[2] == 32u) && len == 3u + KEYS * (size_t)item[2];
}

/* The record and its key set from a valid item, at the first index no domain holds after the ISD-A's. */
static bool record_make(urdos_platform *platform, const uint8_t *item)
{
    static const uint8_t privileges[URDOS_PRIVILEGES_LEN] = URDOS_ECASD_PRIVILEGES;
    urdos_sd sd;
    urdos_sd_key key;
    uint8_t i;
    uint8_t id;
    bool ok;

    if (urdos_ecasd_find(&platform->fs, &i)) {
        return false;
    }
    for (i = (uint8_t)(URDOS_ISD_A_INDEX + 1u); i < URDOS_SD_MAX && urdos_sd_read(&platform->fs, i, &sd); i++) {
    }
    if (i == URDOS_SD_MAX) {
        return false;
    }
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = URDOS_SD_AID_LEN;
    memcpy(sd.aid, ECASD_AID, URDOS_SD_AID_LEN);
    memcpy(sd.privileges, privileges, sizeof(privileges));
    /*
     * SGP.22 v2.7 clause 2.4.2: "After eUICC manufacturing, the ECASD SHALL be in life-cycle state PERSONALIZED"; a card
     * that holds no SK.EUICC on either curve is not past it: SELECTABLE, its identity made by REQUEST (urdos/ecasd.h).
     */
    sd.life_cycle = urdos_ecasd_holds_key(platform) ? URDOS_SD_PERSONALIZED : LCS_SELECTABLE;
    /*
     * Associated with itself, so that INITIALIZE UPDATE takes its own key set and never the ISD-R's (core/src/domain.c
     * key_owner walks up the associations); SGP.02 v4.2 clause 2.2.1.2's "Associated with the ISD-R" is the ISD-R's
     * services, which the ECASD gives without a record (core/src/rsp_session.c).
     */
    sd.associated = i;
    ok = urdos_sd_create(&platform->fs, i, &sd) == URDOS_FS_OK;
    for (id = 1u; ok && id <= KEYS; id++) {
        memset(&key, 0, sizeof(key));
        key.type = URDOS_SD_AES_TYPE;
        key.len = item[2];
        memcpy(key.data, &item[3u + (size_t)(id - 1u) * item[2]], item[2]);
        ok = urdos_sd_key_put(&platform->fs, i, item[1], id, &key, NULL) == URDOS_FS_OK;
    }
    urdos_wipe(&key, sizeof(key));
    return ok;
}

bool urdos_ecasd_holds_key(const urdos_platform *platform)
{
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    uint8_t curve;
    bool held = false;

    for (curve = 1u; platform != NULL && curve <= CURVES && !held; curve++) {
        held = urdos_platform_key_get(platform, curve, key);
    }
    urdos_wipe(key, sizeof(key));
    return held;
}

bool urdos_ecasd_make(urdos_platform *platform, const uint8_t *item, size_t len)
{
    return platform != NULL && urdos_ecasd_item_valid(item, len) &&
           urdos_platform_put(platform, URDOS_PLATFORM_ECASD_KEYS, item, len) == URDOS_PLATFORM_OK && record_make(platform, item);
}

bool urdos_ecasd_put_back(urdos_platform *platform)
{
    uint8_t item[URDOS_ECASD_ITEM_MOST];
    size_t len = 0u;
    bool ok;

    if (platform == NULL) {
        return false;
    }
    if (!urdos_platform_get(platform, URDOS_PLATFORM_ECASD_KEYS, item, sizeof(item), &len)) {
        /* A card made without the EUM key set has no ECASD record after a reset either. */
        return len == 0u;
    }
    /* The item came through the carry under its CRC: one that does not decode is a fault, and nothing is made. */
    ok = urdos_ecasd_item_valid(item, len) && record_make(platform, item);
    urdos_wipe(item, sizeof(item));
    return ok;
}

/* ---- the session ---- */

static urdos_domain_session *session_of(urdos_card *card)
{
    unsigned s;

    for (s = 0u; s < URDOS_DOMAIN_SESSIONS; s++) {
        urdos_domain_session *slot = &card->sessions[s];

        if (slot->used && !slot->scp11c && slot->channel == card->channel && slot->platform && slot->domain == card->sel.domain) {
            return slot;
        }
    }
    return NULL;
}

/* ---- the stage ---- */

/* The stage appended to in place (the first block replaces it), in the command's transaction. */
static urdos_sw stage_append(urdos_platform *p, const uint8_t *data, size_t len, bool first)
{
    urdos_node file = urdos_fs_child(&p->fs, urdos_fs_mf(&p->fs), URDOS_PLATFORM_ECASD_STAGE_FID);
    urdos_file_info info;
    uint32_t at = 0u;

    if (first && file != URDOS_NODE_NONE) {
        if (urdos_platform_put(p, URDOS_PLATFORM_ECASD_STAGE, NULL, 0u) != URDOS_PLATFORM_OK) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        file = URDOS_NODE_NONE;
    }
    if (file != URDOS_NODE_NONE) {
        if (!urdos_fs_info(&p->fs, file, &info)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        at = info.size;
    }
    if ((size_t)at + len > URDOS_ECASD_STAGE_MOST) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    if (file == URDOS_NODE_NONE) {
        /* Made by the platform with its content (FULL with nothing changed when there is no room). */
        urdos_platform_error e = urdos_platform_put(p, URDOS_PLATFORM_ECASD_STAGE, data, len);

        return (e == URDOS_PLATFORM_OK) ? URDOS_SW_OK : (e == URDOS_PLATFORM_ERR_FULL) ? URDOS_SW_NOT_ENOUGH_MEMORY : URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    if (urdos_fs_resize(&p->fs, file, at + (uint32_t)len) != URDOS_FS_OK) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    if (!urdos_fs_write(&p->fs, file, at, data, len)) {
        urdos_tx_doom(&p->tx);
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return URDOS_SW_OK;
}

/* ---- the sequence's checks ---- */

typedef struct {
    const uint8_t *value;
    size_t len;
    bool given;
} dgi_value;

/* What a curve has after the sequence: each member's octets (in the stage, or a certificate of the card's read when needed). */
typedef struct {
    bool touched;
    bool remove_euicc;     /* CERT.EUICC given empty: the certificate and the key go */
    bool remove_eum;
    bool key_given;        /* an SK DGI */
    bool key_pending;      /* the pending key of KEY_GENERATE becomes SK.EUICC */
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
} curve_plan;

typedef struct {
    dgi_value dgis[URDOS_ECASD_DGIS];
    curve_plan curves[CURVES];
    uint8_t *ci_records;   /* CI_KEYS as it will be */
    size_t ci_count;
    uint8_t *ci_info;      /* CI_INFO as it will be (format octet first) */
    bool ci_info_kept;     /* the card has CI_INFO, or the sequence adds a CI and so starts it */
    bool ci_changed;
} plan;

/* The DGIs of the stage: each known, each once, each within the stage. */
static urdos_sw dgis_read(const uint8_t *stage, size_t len, plan *p)
{
    size_t at = 0u;

    while (at < len) {
        uint16_t number;
        size_t n;
        urdos_ecasd_dgi row;

        if (len - at < 3u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        number = (uint16_t)(((unsigned)stage[at] << 8) | stage[at + 1u]);
        n = stage[at + 2u];
        at += 3u;
        if (n == DGI_LONG) {
            if (len - at < 2u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            n = ((size_t)stage[at] << 8) | stage[at + 1u];
            at += 2u;
        }
        row = urdos_ecasd_dgi_of(number);
        if (row == URDOS_ECASD_DGIS || p->dgis[row].given || n > len - at) {
            return URDOS_SW_INCORRECT_DATA;
        }
        p->dgis[row].given = true;
        p->dgis[row].value = &stage[at];
        p->dgis[row].len = n;
        at += n;
    }
    return URDOS_SW_OK;
}

static urdos_ecasd_dgi row_for(urdos_ecasd_dgi nist, unsigned c)
{
    return (urdos_ecasd_dgi)((unsigned)nist + c);
}

static urdos_platform_item euicc_item(unsigned c)
{
    return (c == 0u) ? URDOS_PLATFORM_CERT_EUICC_NIST : URDOS_PLATFORM_CERT_EUICC_BRP;
}

static urdos_platform_item eum_item(unsigned c)
{
    return (c == 0u) ? URDOS_PLATFORM_CERT_EUM_NIST : URDOS_PLATFORM_CERT_EUM_BRP;
}

/* The EID of a certificate's subject: its serialNumber of 32 digits, two an octet (SGP.22 v2.7 Table 11). */
static bool subject_eid(urdos_rsp_span subject, uint8_t eid[EID_LEN])
{
    urdos_der_item name;
    urdos_der_item set;
    urdos_der_item attribute;
    urdos_der_item member;
    size_t at = 0u;
    size_t in_set;
    size_t in_attribute;
    bool found = false;
    unsigned i;

    if (urdos_der_in_next(subject.data, subject.len, &at, &name) != URDOS_DER_IN_ITEM || name.tag != TAG_SEQUENCE) {
        return false;
    }
    at = 0u;
    while (urdos_der_in_next(name.value, name.length, &at, &set) == URDOS_DER_IN_ITEM) {
        in_set = 0u;
        if (set.tag != TAG_SET) {
            return false;
        }
        while (urdos_der_in_next(set.value, set.length, &in_set, &attribute) == URDOS_DER_IN_ITEM) {
            in_attribute = 0u;
            if (attribute.tag != TAG_SEQUENCE || urdos_der_in_next(attribute.value, attribute.length, &in_attribute, &member) != URDOS_DER_IN_ITEM ||
                member.tag != TAG_OID) {
                return false;
            }
            if (member.length != sizeof(ID_AT_SERIAL_NUMBER) || memcmp(member.value, ID_AT_SERIAL_NUMBER, sizeof(ID_AT_SERIAL_NUMBER)) != 0) {
                continue;
            }
            if (found || urdos_der_in_next(attribute.value, attribute.length, &in_attribute, &member) != URDOS_DER_IN_ITEM ||
                member.length != 2u * EID_LEN) {
                return false;
            }
            for (i = 0u; i < 2u * EID_LEN; i++) {
                uint8_t d = member.value[i];

                if (d < (uint8_t)'0' || d > (uint8_t)'9') {
                    return false;
                }
                d = (uint8_t)(d - (uint8_t)'0');
                eid[i / 2u] = (uint8_t)((i % 2u == 0u) ? (d << 4) : (eid[i / 2u] | d));
            }
            found = true;
        }
    }
    return found;
}

/* A certificate signed with `issuer`'s key, its authority key identifier `issuer_id`. */
static bool signed_by(const urdos_rsp_fields *f, const urdos_rsp_public_key *issuer, urdos_rsp_span issuer_id)
{
    return f->authority_key_id.len == issuer_id.len && issuer_id.len != 0u &&
           memcmp(f->authority_key_id.data, issuer_id.data, issuer_id.len) == 0 &&
           urdos_rsp_der_signature_verify(issuer, f->tbs.data, f->tbs.len, f->signature.data, f->signature.len) == URDOS_RSP_OK;
}

/* The CI record of an identifier in the result, or CI_MAX. */
static size_t ci_index(const plan *p, const uint8_t *id, size_t id_len)
{
    size_t i;

    for (i = 0u; i < p->ci_count; i++) {
        const uint8_t *r = &p->ci_records[i * URDOS_PLATFORM_CI_RECORD];

        if (r[1] == id_len && id_len != 0u && id_len <= 20u && memcmp(&r[2], id, id_len) == 0) {
            return i;
        }
    }
    return CI_MAX;
}

/* CI_ADD and CI_REMOVE on the result's CI records. */
static urdos_sw ci_plan(plan *p)
{
    const dgi_value *add = &p->dgis[URDOS_ECASD_DGI_CI_ADD];
    const dgi_value *gone = &p->dgis[URDOS_ECASD_DGI_CI_REMOVE];

    if (gone->given) {
        size_t i = ci_index(p, gone->value, gone->len);

        if (gone->len == 0u || gone->len > 20u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (i == CI_MAX) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        memmove(&p->ci_records[i * URDOS_PLATFORM_CI_RECORD], &p->ci_records[(i + 1u) * URDOS_PLATFORM_CI_RECORD],
                (p->ci_count - i - 1u) * URDOS_PLATFORM_CI_RECORD);
        memmove(&p->ci_info[1u + i * URDOS_CI_INFO_RECORD], &p->ci_info[1u + (i + 1u) * URDOS_CI_INFO_RECORD],
                (p->ci_count - i - 1u) * URDOS_CI_INFO_RECORD);
        p->ci_count--;
        p->ci_changed = true;
    }
    if (add->given) {
        urdos_rsp_span cert = { add->value, add->len };
        urdos_rsp_fields f;
        urdos_rsp_public_key key;
        urdos_rsp_span own;
        uint8_t *r;

        if (!urdos_rsp_certificate_fields(cert, &f) || urdos_rsp_certificate_key(cert, &key) != URDOS_RSP_OK ||
            (key.curve != 1u && key.curve != 2u) || f.subject_key_id.len == 0u || f.subject_key_id.len > 20u || !f.ca) {
            return URDOS_SW_INCORRECT_DATA;
        }
        /* Self-signed: its authority key identifier, when it has one, is its own, and its own key verifies it. */
        own.data = f.subject_key_id.data;
        own.len = f.subject_key_id.len;
        if ((f.authority_key_id.len != 0u && (f.authority_key_id.len != own.len || memcmp(f.authority_key_id.data, own.data, own.len) != 0)) ||
            urdos_rsp_der_signature_verify(&key, f.tbs.data, f.tbs.len, f.signature.data, f.signature.len) != URDOS_RSP_OK) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (ci_index(p, own.data, own.len) != CI_MAX || p->ci_count == CI_MAX) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        r = &p->ci_records[p->ci_count * URDOS_PLATFORM_CI_RECORD];
        memset(r, 0, URDOS_PLATFORM_CI_RECORD);
        r[0] = key.curve;
        r[1] = (uint8_t)own.len;
        memcpy(&r[2], own.data, own.len);
        memcpy(&r[22], key.point, POINT_LEN);
        if (!urdos_ci_info_record(cert, &p->ci_info[1u + p->ci_count * URDOS_CI_INFO_RECORD])) {
            return URDOS_SW_INCORRECT_DATA;
        }
        p->ci_count++;
        p->ci_changed = true;
        p->ci_info_kept = true;
    }
    return URDOS_SW_OK;
}

/* The public key of a private key on `curve` equals `point`. */
static bool key_matches(urdos_card *card, uint8_t curve, const uint8_t key[URDOS_PLATFORM_KEY_LEN], const uint8_t point[POINT_LEN])
{
    uint8_t mine[POINT_LEN];

    return urdos_rsp_ecka((urdos_rsp_curve)curve, key, NULL, 0u, urdos_isdr_blind, card, mine, NULL) && memcmp(mine, point, POINT_LEN) == 0;
}

/*
 * One curve of the result held to the rules of urdos/ecasd.h, in this order: what the sequence gives, the EUM
 * certificate under a CI key, the eUICC certificate under the EUM's, its EID and its key. `held` (the request buffer)
 * takes one certificate of the card's at a time, the one the sequence leaves in place and the other is checked against.
 * `whole`: the curve ends with its three.
 */
static urdos_sw curve_check(urdos_card *card, plan *p, unsigned c, uint8_t *held, bool *whole)
{
    curve_plan *cp = &p->curves[c];
    const dgi_value *euicc = &p->dgis[row_for(URDOS_ECASD_DGI_CERT_EUICC_NIST, c)];
    const dgi_value *eum = &p->dgis[row_for(URDOS_ECASD_DGI_CERT_EUM_NIST, c)];
    const dgi_value *sk = &p->dgis[row_for(URDOS_ECASD_DGI_SK_NIST, c)];
    uint8_t curve = (uint8_t)(c + 1u);
    uint8_t eid[EID_LEN];
    uint8_t eid_cert[EID_LEN];
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    urdos_rsp_span eum_octets = { NULL, 0u };
    urdos_rsp_span euicc_octets = { NULL, 0u };
    urdos_rsp_public_key eum_key;
    urdos_rsp_public_key cert_key;
    urdos_rsp_fields fe;
    urdos_rsp_fields fm;
    size_t len = 0u;
    size_t eid_len = 0u;
    size_t ci;
    bool eum_there;
    bool euicc_there;
    bool key_there;

    *whole = false;
    cp->touched = euicc->given || eum->given || sk->given;
    cp->remove_euicc = euicc->given && euicc->len == 0u;
    cp->remove_eum = eum->given && eum->len == 0u;
    /* A key comes with a certificate of it, and is never given empty. */
    if (sk->given && (!euicc->given || cp->remove_euicc)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (sk->given) {
        cp->key_given = true;
        memcpy(cp->key, sk->value, URDOS_PLATFORM_KEY_LEN);
    }
    /* A certificate longer than its item (urdos/platform.h) has no room, whatever its pair. */
    if ((eum->given && eum->len > CERT_MOST) || (euicc->given && euicc->len > CERT_MOST)) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    /* What the curve has after the sequence. */
    eum_there = eum->given ? !cp->remove_eum : (urdos_platform_get(card->platform, eum_item(c), held, CERT_MOST, &len) && len != 0u);
    if (eum->given && !cp->remove_eum) {
        eum_octets.data = eum->value;
        eum_octets.len = eum->len;
    } else if (eum_there) {
        eum_octets.data = held;
        eum_octets.len = len;
    }
    /* The EUM certificate's key and identifiers, on the curve. */
    if (eum_there && (!urdos_rsp_certificate_fields(eum_octets, &fm) || urdos_rsp_certificate_key(eum_octets, &eum_key) != URDOS_RSP_OK ||
                      eum_key.curve != curve)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Signed by a CI key of the result on the curve, which its authority key identifier names (a new one, or one kept). */
    if (eum_there && (eum->given || p->ci_changed)) {
        urdos_rsp_span id = { fm.authority_key_id.data, fm.authority_key_id.len };
        urdos_rsp_public_key ci_key;

        ci = ci_index(p, fm.authority_key_id.data, fm.authority_key_id.len);
        if (ci == CI_MAX || p->ci_records[ci * URDOS_PLATFORM_CI_RECORD] != curve) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        ci_key.curve = curve;
        memcpy(ci_key.point, &p->ci_records[ci * URDOS_PLATFORM_CI_RECORD + 22u], POINT_LEN);
        if (eum->given && !signed_by(&fm, &ci_key, id)) {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    /* The eUICC certificate: the sequence's, or the card's when the EUM certificate changed under it (the EUM's is in the stage then). */
    if (euicc->given) {
        euicc_there = !cp->remove_euicc;
        euicc_octets.data = euicc->value;
        euicc_octets.len = euicc->len;
    } else if (eum->given) {
        euicc_there = urdos_platform_get(card->platform, euicc_item(c), held, CERT_MOST, &len) && len != 0u;
        euicc_octets.data = held;
        euicc_octets.len = len;
    } else {
        /* Neither certificate changes: the card's pair stands as it was made (`held` holds the EUM's, read above). */
        euicc_there = eum_there;
    }
    /* None of the three, or all three. */
    if (eum_there != euicc_there) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (euicc_there && (euicc->given || eum->given)) {
        urdos_rsp_span id = { fm.subject_key_id.data, fm.subject_key_id.len };

        if (!urdos_rsp_certificate_fields(euicc_octets, &fe) || !signed_by(&fe, &eum_key, id)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        /* The EID is the card's, never renewed (SGP.22 v2.7 Table 11: the subject's serialNumber). */
        if (!urdos_platform_get(card->platform, URDOS_PLATFORM_EID, eid, sizeof(eid), &eid_len) || eid_len != EID_LEN ||
            !subject_eid(fe.subject, eid_cert) || memcmp(eid, eid_cert, EID_LEN) != 0) {
            return URDOS_SW_INCORRECT_DATA;
        }
        /* The room AuthenticateServer and GetCerts read a curve's two certificates into (urdos/isdr.h). */
        if (eum_octets.len + euicc_octets.len > URDOS_ISDR_CERTIFICATES_MAX) {
            return URDOS_SW_NOT_ENOUGH_MEMORY;
        }
    }
    /* The key of the result: the sequence's, the pending one KEY_GENERATE made, or the card's, whichever the certificate's is. */
    key_there = false;
    if (euicc_there && euicc->given) {
        if (urdos_rsp_certificate_key(euicc_octets, &cert_key) != URDOS_RSP_OK || cert_key.curve != curve) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (cp->key_given) {
            key_there = key_matches(card, curve, cp->key, cert_key.point);
        } else if (urdos_platform_key_get(card->platform, (uint8_t)(PENDING | curve), key) && key_matches(card, curve, key, cert_key.point)) {
            cp->key_pending = true;
            memcpy(cp->key, key, sizeof(key));
            key_there = true;
        } else {
            key_there = urdos_platform_key_get(card->platform, curve, key) && key_matches(card, curve, key, cert_key.point);
        }
        urdos_wipe(key, sizeof(key));
        if (!key_there) {
            return URDOS_SW_INCORRECT_DATA;
        }
    } else if (euicc_there) {
        key_there = urdos_platform_key_get(card->platform, curve, key);
        urdos_wipe(key, sizeof(key));
    }
    *whole = euicc_there && key_there;
    return URDOS_SW_OK;
}

/* KEY_GENERATE alone in its sequence: a key pair on the curve, the private key pending, the public key answered. */
static urdos_sw generate(urdos_card *card, const dgi_value *g, urdos_response *resp)
{
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    uint8_t point[POINT_LEN];
    uint8_t curve;
    urdos_platform_error e;

    if (g->len != 1u || (g->value[0] != 1u && g->value[0] != 2u)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    curve = g->value[0];
    if (!urdos_rsp_one_time_key((urdos_rsp_curve)curve, urdos_isdr_blind, card, key, point)) {
        urdos_wipe(key, sizeof(key));
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    e = urdos_platform_key_remove(card->platform, (uint8_t)(PENDING | curve));
    if (e == URDOS_PLATFORM_OK) {
        e = urdos_platform_key_put(card->platform, (uint8_t)(PENDING | curve), key);
    }
    urdos_wipe(key, sizeof(key));
    if (e != URDOS_PLATFORM_OK) {
        urdos_tx_doom(&card->platform->tx);
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    resp->buf[0] = TAG_PUBLIC_KEY_HI;
    resp->buf[1] = TAG_PUBLIC_KEY_LO;
    resp->buf[2] = (uint8_t)(2u + POINT_LEN + 3u);
    resp->buf[3] = TAG_POINT;
    resp->buf[4] = (uint8_t)POINT_LEN;
    memcpy(&resp->buf[5], point, POINT_LEN);
    resp->buf[5u + POINT_LEN] = TAG_REFERENCE;
    resp->buf[6u + POINT_LEN] = 1u;
    resp->buf[7u + POINT_LEN] = (curve == 1u) ? REFERENCE_P256 : REFERENCE_BRAINPOOL_P256R1;
    resp->len = (uint16_t)(8u + POINT_LEN);
    return URDOS_SW_OK;
}

/* Whether the ECASD selected is SELECTABLE: the card's personalisation state (urdos/ecasd.h). A record that does not read is not. */
static bool personalising(const urdos_card *card)
{
    urdos_sd sd;

    return urdos_sd_read(&card->platform->fs, card->sel.domain, &sd) && sd.life_cycle == LCS_SELECTABLE;
}

/*
 * The CertificationRequestInfo of RFC 2986 clause 4.1 into `out`: version 0, the subject's serialNumber the EID's 32 digits
 * (SGP.22 v3.1 Table 11), the public key of `curve`, no attributes. Written last member first (urdos/der_out.h).
 */
static void request_info(urdos_der_out *out, uint8_t curve, const uint8_t eid[EID_LEN], const uint8_t point[POINT_LEN])
{
    uint8_t digits[2u * EID_LEN];
    uint8_t bits[1u + POINT_LEN];
    size_t whole = urdos_der_out_mark(out);
    size_t mark;
    size_t name;
    size_t set;
    unsigned i;

    for (i = 0u; i < EID_LEN; i++) {
        digits[2u * i] = (uint8_t)('0' + (eid[i] >> 4));
        digits[2u * i + 1u] = (uint8_t)('0' + (eid[i] & 0x0Fu));
    }
    urdos_der_out_value(out, TAG_ATTRIBUTES, NULL, 0u);
    /* SubjectPublicKeyInfo (RFC 5480 clause 2): the algorithm with the curve's named OID, the point uncompressed in a BIT STRING. */
    mark = urdos_der_out_mark(out);
    bits[0] = 0x00u;
    memcpy(&bits[1], point, POINT_LEN);
    urdos_der_out_value(out, TAG_BIT_STRING, bits, sizeof(bits));
    {
        size_t algorithm = urdos_der_out_mark(out);

        if (curve == 1u) {
            urdos_der_out_value(out, TAG_OID, SECP256R1, sizeof(SECP256R1));
        } else {
            urdos_der_out_value(out, TAG_OID, BRAINPOOL_P256R1, sizeof(BRAINPOOL_P256R1));
        }
        urdos_der_out_value(out, TAG_OID, ID_EC_PUBLIC_KEY, sizeof(ID_EC_PUBLIC_KEY));
        urdos_der_out_head(out, TAG_SEQUENCE, algorithm);
    }
    urdos_der_out_head(out, TAG_SEQUENCE, mark);
    /* Name: one RelativeDistinguishedName of one AttributeTypeAndValue, serialNumber (RFC 5280 clause 4.1.2.6). */
    name = urdos_der_out_mark(out);
    set = urdos_der_out_mark(out);
    mark = urdos_der_out_mark(out);
    urdos_der_out_value(out, TAG_PRINTABLE, digits, sizeof(digits));
    urdos_der_out_value(out, TAG_OID, ID_AT_SERIAL_NUMBER, sizeof(ID_AT_SERIAL_NUMBER));
    urdos_der_out_head(out, TAG_SEQUENCE, mark);
    urdos_der_out_head(out, TAG_SET, set);
    urdos_der_out_head(out, TAG_SEQUENCE, name);
    urdos_der_out_unsigned(out, TAG_INTEGER, 0u);
    urdos_der_out_head(out, TAG_SEQUENCE, whole);
}

/*
 * REQUEST alone in its sequence, in the personalisation state: the curve's pending key (made and kept in the command's
 * transaction when there is none) and the PKCS#10 request over its public key, signed with it, as the answer.
 */
static urdos_sw request(urdos_card *card, const dgi_value *g, uint8_t *scratch, size_t scratch_len, urdos_response *resp)
{
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    uint8_t point[POINT_LEN];
    uint8_t eid[EID_LEN];
    uint8_t sig[URDOS_RSP_SIGNATURE_LEN];
    urdos_der_out out;
    const uint8_t *info;
    const uint8_t *made;
    size_t info_len = 0u;
    size_t made_len = 0u;
    size_t eid_len = 0u;
    size_t mark;
    const uint8_t no_unused = 0x00u;
    uint8_t curve;
    unsigned i;
    bool ok;

    if (g->len != 1u || (g->value[0] != 1u && g->value[0] != 2u)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    curve = g->value[0];
    /* The subject is the card's EID: a card made without one, or with one that is not 32 digits, makes no request. */
    memset(eid, 0, sizeof(eid));
    if (!urdos_platform_get(card->platform, URDOS_PLATFORM_EID, eid, sizeof(eid), &eid_len) || eid_len != EID_LEN) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    for (i = 0u; i < EID_LEN; i++) {
        if ((eid[i] >> 4) > 9u || (eid[i] & 0x0Fu) > 9u) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    if (urdos_platform_key_get(card->platform, (uint8_t)(PENDING | curve), key)) {
        /* The pair made by an earlier REQUEST: its public key again, nothing new made. */
        ok = urdos_rsp_ecka((urdos_rsp_curve)curve, key, NULL, 0u, urdos_isdr_blind, card, point, NULL);
    } else {
        urdos_platform_error e;

        if (!urdos_rsp_one_time_key((urdos_rsp_curve)curve, urdos_isdr_blind, card, key, point)) {
            urdos_wipe(key, sizeof(key));
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        e = urdos_platform_key_put(card->platform, (uint8_t)(PENDING | curve), key);
        if (e != URDOS_PLATFORM_OK) {
            urdos_wipe(key, sizeof(key));
            urdos_tx_doom(&card->platform->tx);
            return (e == URDOS_PLATFORM_ERR_FULL) ? URDOS_SW_NOT_ENOUGH_MEMORY : URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        ok = true;
    }
    urdos_der_out_begin(&out, scratch, scratch_len);
    request_info(&out, curve, eid, point);
    info = urdos_der_out_data(&out, &info_len);
    ok = ok && info != NULL &&
         urdos_rsp_sign((urdos_rsp_curve)curve, key, info, info_len, NULL, 0u, urdos_isdr_blind, card, sig) == URDOS_RSP_OK;
    urdos_wipe(key, sizeof(key));
    if (!ok) {
        urdos_tx_doom(&card->platform->tx);
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* CertificationRequest (RFC 2986 clause 4.2): the information, ecdsa-with-SHA256, the ECDSA-Sig-Value in a BIT STRING. */
    urdos_der_out_begin(&out, resp->buf, URDOS_RESPONSE_MAX);
    mark = urdos_der_out_mark(&out);
    {
        size_t bits = urdos_der_out_mark(&out);
        size_t value = urdos_der_out_mark(&out);

        urdos_der_out_unsigned_octets(&out, TAG_INTEGER, &sig[URDOS_RSP_SIGNATURE_LEN / 2u], URDOS_RSP_SIGNATURE_LEN / 2u);
        urdos_der_out_unsigned_octets(&out, TAG_INTEGER, sig, URDOS_RSP_SIGNATURE_LEN / 2u);
        urdos_der_out_head(&out, TAG_SEQUENCE, value);
        /* The initial octet: no unused bits (X.690 clause 8.6.2.2). */
        urdos_der_out_raw(&out, &no_unused, 1u);
        urdos_der_out_head(&out, TAG_BIT_STRING, bits);
    }
    {
        size_t algorithm = urdos_der_out_mark(&out);

        urdos_der_out_value(&out, TAG_OID, ECDSA_WITH_SHA256, sizeof(ECDSA_WITH_SHA256));
        urdos_der_out_head(&out, TAG_SEQUENCE, algorithm);
    }
    urdos_der_out_raw(&out, info, info_len);
    urdos_der_out_head(&out, TAG_SEQUENCE, mark);
    made = urdos_der_out_data(&out, &made_len);
    urdos_wipe(scratch, scratch_len);
    if (made == NULL) {
        urdos_tx_doom(&card->platform->tx);
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    memmove(resp->buf, made, made_len);
    resp->len = (uint16_t)made_len;
    return URDOS_SW_OK;
}

/* The result written, every part in the command's one transaction; a part that does not hold dooms it whole. */
static urdos_sw apply(urdos_card *card, plan *p, bool closes)
{
    urdos_platform *pf = card->platform;
    urdos_platform_error e = URDOS_PLATFORM_OK;
    unsigned c;

    for (c = 0u; c < CURVES && e == URDOS_PLATFORM_OK; c++) {
        const curve_plan *cp = &p->curves[c];
        const dgi_value *euicc = &p->dgis[row_for(URDOS_ECASD_DGI_CERT_EUICC_NIST, c)];
        const dgi_value *eum = &p->dgis[row_for(URDOS_ECASD_DGI_CERT_EUM_NIST, c)];
        uint8_t curve = (uint8_t)(c + 1u);

        if (eum->given) {
            e = urdos_platform_put(pf, eum_item(c), eum->value, eum->len);
        }
        if (e == URDOS_PLATFORM_OK && euicc->given) {
            e = urdos_platform_put(pf, euicc_item(c), euicc->value, euicc->len);
        }
        if (e == URDOS_PLATFORM_OK && (cp->remove_euicc || cp->key_given || cp->key_pending)) {
            e = urdos_platform_key_remove(pf, curve);
        }
        if (e == URDOS_PLATFORM_OK && (cp->key_given || cp->key_pending)) {
            e = urdos_platform_key_put(pf, curve, cp->key);
        }
        if (e == URDOS_PLATFORM_OK && (cp->key_pending || cp->remove_euicc)) {
            e = urdos_platform_key_remove(pf, (uint8_t)(PENDING | curve));
        }
    }
    /*
     * The end of the personalisation (urdos/ecasd.h): every pending key goes and the ECASD makes itself PERSONALIZED (GPCS
     * v2.4 clause 5.3.2.3, "initiated by the Security Domain itself"), in the same transaction as the identity.
     */
    for (c = 0u; closes && c < CURVES && e == URDOS_PLATFORM_OK; c++) {
        e = urdos_platform_key_remove(pf, (uint8_t)(PENDING | (c + 1u)));
    }
    if (closes && e == URDOS_PLATFORM_OK && !urdos_sd_life_cycle_write(&pf->fs, card->sel.domain, URDOS_SD_PERSONALIZED)) {
        e = URDOS_PLATFORM_ERR_STORAGE;
    }
    if (e == URDOS_PLATFORM_OK && p->ci_changed) {
        e = urdos_platform_put(pf, URDOS_PLATFORM_CI_KEYS, p->ci_records, p->ci_count * URDOS_PLATFORM_CI_RECORD);
        if (e == URDOS_PLATFORM_OK && p->ci_info_kept) {
            p->ci_info[0] = URDOS_CI_INFO_FORMAT;
            e = urdos_platform_put(pf, URDOS_PLATFORM_CI_INFO, p->ci_info, 1u + p->ci_count * URDOS_CI_INFO_RECORD);
        }
    }
    if (e != URDOS_PLATFORM_OK) {
        urdos_tx_doom(&pf->tx);
        return (e == URDOS_PLATFORM_ERR_FULL) ? URDOS_SW_NOT_ENOUGH_MEMORY : URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return URDOS_SW_OK;
}

/* The last block: the stage read whole, the sequence checked against what it leaves, then written. */
static urdos_sw sequence_end(urdos_card *card, const urdos_domain_session *slot, bool case4, urdos_response *resp)
{
    static plan p;
    uint8_t *stage = card->isdr.work;
    uint8_t *held = card->isdr.request;
    size_t len = 0u;
    unsigned c;
    unsigned given = 0u;
    bool any_whole = false;
    bool perso;
    urdos_sw sw;

    memset(&p, 0, sizeof(p));
    /* The buffers of ES10 (urdos/isdr.h): a request being put together is given up, and the RSP session ends below. */
    if (card->isdr.collecting) {
        urdos_isdr_clear(card);
    }
    if (!urdos_platform_get(card->platform, URDOS_PLATFORM_ECASD_STAGE, stage, URDOS_ECASD_STAGE_MOST, &len)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    sw = dgis_read(stage, len, &p);
    for (c = 0u; c < URDOS_ECASD_DGIS; c++) {
        given += p.dgis[c].given ? 1u : 0u;
    }
    if (sw == URDOS_SW_OK && given == 0u) {
        sw = URDOS_SW_INCORRECT_DATA;
    }
    /* SGP.22 v3.1 clause 2.4.2: the security level of the key the operation is on; both curves are 256-bit. */
    if (sw == URDOS_SW_OK && slot->dek_len < URDOS_ECASD_AES_MIN) {
        sw = URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    perso = personalising(card);
    /* REQUEST alone, and only in the personalisation state; once PERSONALIZED, never again. */
    if (sw == URDOS_SW_OK && p.dgis[URDOS_ECASD_DGI_REQUEST].given) {
        /*
         * The request is response data: GPCS v2.4 clause 11.11.3.1, "If the P1 parameter indicates that this command is an
         * ISO case 3 command, then: If the Target Application or Security Domain indicates that response data are
         * available, a '6A86' error status shall be returned" (b1 of Table 11-89). Nothing is made then.
         */
        if (!case4) {
            return URDOS_SW_INCORRECT_P1P2;
        }
        if (given != 1u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        return perso ? request(card, &p.dgis[URDOS_ECASD_DGI_REQUEST], held, URDOS_ISDR_REQUEST_MAX, resp) : URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* In the personalisation state the key pair is the card's own, made once: no other made beside it, none brought in. */
    if (sw == URDOS_SW_OK && perso &&
        (p.dgis[URDOS_ECASD_DGI_KEY_GENERATE].given || p.dgis[URDOS_ECASD_DGI_SK_NIST].given || p.dgis[URDOS_ECASD_DGI_SK_BRP].given)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (sw == URDOS_SW_OK && p.dgis[URDOS_ECASD_DGI_KEY_GENERATE].given) {
        sw = (given == 1u) ? generate(card, &p.dgis[URDOS_ECASD_DGI_KEY_GENERATE], resp) : URDOS_SW_INCORRECT_DATA;
        return sw;
    }
    /* A private key under the session's Key-DEK (UICC Configuration v2.0 chapter 4: "the DEK key of the current SCP session"). */
    for (c = 0u; sw == URDOS_SW_OK && c < CURVES; c++) {
        dgi_value *sk = &p.dgis[row_for(URDOS_ECASD_DGI_SK_NIST, c)];

        if (sk->given) {
            urdos_scp03_keys keys;
            bool ok;

            memset(&keys, 0, sizeof(keys));
            keys.len = slot->dek_len;
            memcpy(keys.dek, slot->dek, slot->dek_len);
            ok = sk->len == URDOS_PLATFORM_KEY_LEN && urdos_scp03_decrypt_sensitive(&keys, (uint8_t *)(uintptr_t)sk->value, sk->len);
            urdos_wipe(&keys, sizeof(keys));
            if (!ok) {
                sw = URDOS_SW_INCORRECT_DATA;
            }
        }
    }
    /* The CI keys of the result. */
    if (sw == URDOS_SW_OK) {
        size_t records_len = 0u;

        p.ci_records = &held[REQUEST_CI_KEYS];
        p.ci_info = &stage[WORK_CI_INFO];
        memset(p.ci_info, 0, URDOS_CI_INFO_MOST);
        if (urdos_platform_get(card->platform, URDOS_PLATFORM_CI_KEYS, p.ci_records, CI_MAX * URDOS_PLATFORM_CI_RECORD, &records_len) &&
            records_len % URDOS_PLATFORM_CI_RECORD == 0u) {
            p.ci_count = records_len / URDOS_PLATFORM_CI_RECORD;
        }
        /* A card made before CI_INFO has none: its keys keep records of no serial number (urdos/ci_info.h). */
        p.ci_info_kept = urdos_ci_info_read(card->platform, p.ci_count, p.ci_info);
        if (!p.ci_info_kept) {
            memset(p.ci_info, 0, URDOS_CI_INFO_MOST);
        }
        sw = ci_plan(&p);
    }
    for (c = 0u; sw == URDOS_SW_OK && c < CURVES; c++) {
        bool whole = false;

        sw = curve_check(card, &p, c, held, &whole);
        any_whole = any_whole || whole;
    }
    if (sw == URDOS_SW_OK && !any_whole) {
        /* The card keeps one curve's key and chain at least: without one it can no longer authenticate itself. */
        sw = URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (sw == URDOS_SW_OK) {
        /* The RSP session under way was signed with what is replaced. */
        urdos_rsp_end(card);
        sw = apply(card, &p, perso);
    }
    for (c = 0u; c < CURVES; c++) {
        urdos_wipe(p.curves[c].key, sizeof(p.curves[c].key));
    }
    urdos_wipe(stage, URDOS_ECASD_STAGE_MOST);
    urdos_wipe(&p, sizeof(p));
    return sw;
}

urdos_sw urdos_ecasd_store_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_domain_session *slot = session_of(card);
    bool first = cmd->p2 == 0u;
    urdos_sw sw;

    if (card->platform == NULL || !urdos_ecasd_selected(&card->sel)) {
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    /* Inside a session of its own key set at C-MAC at least (Amendment D v1.1.2 clause 5.6 holds every command to it). */
    if (slot == NULL || slot->key_domain != card->sel.domain || slot->scp.state != URDOS_SCP03_OPEN ||
        (urdos_scp03_level(&slot->scp) & URDOS_SCP03_C_MAC) == 0u) {
        card->ecasd.collecting = false;
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    if ((cmd->p1 & P1_STRUCTURE) != P1_DGI) {
        card->ecasd.collecting = false;
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* The blocks of one sequence: numbered from 0, on one channel, in one session (INITIALIZE UPDATE ends it, core/src/domain.c). */
    if (!first && (!card->ecasd.collecting || card->ecasd.channel != card->channel || cmd->p2 != card->ecasd.next_block)) {
        card->ecasd.collecting = false;
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data_len == 0u) {
        card->ecasd.collecting = false;
        return URDOS_SW_WRONG_LENGTH;
    }
    sw = stage_append(card->platform, cmd->data, cmd->data_len, first);
    if (sw != URDOS_SW_OK) {
        card->ecasd.collecting = false;
        return sw;
    }
    card->ecasd.collecting = true;
    card->ecasd.channel = card->channel;
    card->ecasd.next_block = (uint8_t)(cmd->p2 + 1u);
    if ((cmd->p1 & P1_LAST_BLOCK) == 0u) {
        return URDOS_SW_OK;
    }
    card->ecasd.collecting = false;
    sw = sequence_end(card, slot, (cmd->p1 & P1_CASE4) != 0u, resp);
    /* The stage goes with the sequence, whatever its end: its octets are wiped where they lay (urdos_platform_put). */
    if (urdos_platform_put(card->platform, URDOS_PLATFORM_ECASD_STAGE, NULL, 0u) != URDOS_PLATFORM_OK && sw == URDOS_SW_OK) {
        sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return sw;
}
