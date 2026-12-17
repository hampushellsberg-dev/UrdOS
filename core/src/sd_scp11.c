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
 * UrdOS: SCP11b on a security domain (A102 first part): INTERNAL AUTHENTICATE (GP Amendment F v1.2 clause 6.6) and
 * the SCP11 certificate store it is announced with (clauses 6.2 and 6.7). The key establishment and the session are
 * urdos/scp11.h's, the ECKA urdos/rsp_pki.h's (TR-03111 v2.1 clause 4.3.1, the checks of the point included, Amd F
 * clause 3.1.1 note), the session's slot core/src/domain.c's (one per domain, two on the card: UICC Configuration
 * v2.0 clause 3.1.2), and every later command is held to it by core/src/scp03.c as an SCP03 session is.
 *
 * The keys (Amd F clause 5.1): SK.SD.ECKA a key record of the domain (urdos/sd.h) at a Key Version Number of CIC v2.1
 * Table 4-1's '18' to '1F' with KID '13', an ECC private key ('B1') and its Key Parameter Reference ('F0', P-256 '00' or
 * brainpoolP256r1 '03'); the optional static Key-DEK KID '14' of the same KVN, an AES key; else S-DEK (Table 5-2).
 * The certificate store: a record of the same KVN with the identifier KID + '80' ("the SCP11 certificate store is linked
 * to the private key SK.SD.ECKA referenced by the CRT", clause 6.7), one component per '7F21' certificate.
 *
 * SCP11a too: PERFORM SECURITY OPERATION (clause 6.4) and MUTUAL AUTHENTICATE (clause
 * 6.5); SCP11c (clause 6.5.2.3, Annex B: 'BF20' kept for the session, ANY_AUTHENTICATED, the commands
 * of core/src/scp11c.c); the CA-KLOC Identifier (clauses 6.3, 6.9), the whitelist (clause 6.8)
 * and certificate chains (b4 1). Not built: PK.OCE.ECKA stored persistently (Table 4-1 b3 0).
 */
#include "sd_scp11.h"
#include "sd_load.h"

#include <string.h>

#include "internal.h"
#include "urdos/der_out.h"
#include "dap.h"
#include "urdos/package.h"
#include "urdos/domain.h"
#include "urdos/rsp_pki.h"
#include "urdos/scp11.h"
#include "urdos/sd.h"
#include "sd_chain.h"
#include "urdos/sd_install.h"
#include "urdos/wipe.h"
#include "scp11c.h"

#define TAG_SIN 0x0042u
#define TAG_SDIN 0x0045u
#define P_RFU 0x80u
#define REFERENCE_P256 0x00u
#define REFERENCE_BRAINPOOL_P256R1 0x03u
#define RESPONSE_LEN (3u + URDOS_SCP11_POINT + 2u + URDOS_SCP11_RECEIPT)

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

bool urdos_scp11_kvn(uint8_t kvn)
{
    return kvn >= URDOS_SCP11_KVN_FIRST && kvn <= URDOS_SCP11_KVN_LAST;
}

/* SK.SD.ECKA of (kvn, kid): its scalar and its curve; false for none, or one that is not an ECC private key of a known curve. */
static bool private_key(const urdos_fs *fs, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t d[URDOS_RSP_PRIVATE_LEN], urdos_rsp_curve *curve,
                        uint8_t *access)
{
    urdos_sd_record r;
    const urdos_sd_component *key;
    const urdos_sd_component *reference;
    bool ok;

    if (!urdos_scp11_kvn(kvn) || !urdos_sd_record_read(fs, domain, kvn, kid, &r)) {
        return false;
    }
    key = component_of(&r, URDOS_KEY_ECC_PRIVATE);
    reference = component_of(&r, URDOS_KEY_ECC_REFERENCE);
    ok = key != NULL && reference != NULL && key->len == URDOS_RSP_PRIVATE_LEN && key->at <= r.values_len &&
         key->len <= r.values_len - key->at && reference->len == 1u && reference->at < r.values_len;
    if (ok) {
        /* Clause 5.1: "All ECC keys shall reference the same curve parameters"; the card has the arithmetic of two (urdos/sd.h). */
        if (r.values[reference->at] == REFERENCE_P256) {
            *curve = URDOS_RSP_CURVE_P256;
        } else if (r.values[reference->at] == REFERENCE_BRAINPOOL_P256R1) {
            *curve = URDOS_RSP_CURVE_BRAINPOOL_P256R1;
        } else {
            ok = false;
        }
    }
    if (ok) {
        memcpy(d, &r.values[key->at], URDOS_RSP_PRIVATE_LEN);
        *access = r.attr.access;
    }
    urdos_wipe(&r, sizeof(r));
    return ok;
}

/*
 * Table 4-1 for the domain's recognition data: b1 SCP11a, b2 SCP11b, b5 SCP11c with b6 its authorization
 * mechanism ('BF20'), each for an SK.SD.ECKA ('11', '13', '15', clause 5.1) the domain holds at a KVN of
 * CIC v2.1 Table 4-1 ('18' to '1F'); b4 certificate chains (Table 6-9) with SCP11a or SCP11c; b3 0, the
 * SD does not store PK.OCE.ECKA persistently (an implementation option, clause 4.2); b7 S16 (v1.4) is
 * urdos_scp11_i_of's, b8 reserved.
 */
uint8_t urdos_scp11_i(const urdos_fs *fs, uint8_t domain)
{
    uint8_t d[URDOS_RSP_PRIVATE_LEN];
    urdos_rsp_curve curve;
    uint8_t access;
    uint8_t version = 0u;
    uint8_t id = 0u;
    uint8_t i = 0u;
    unsigned guard;

    for (guard = 0u; fs != NULL && guard < 256u && urdos_sd_record_next(fs, domain, &version, &id); guard++) {
        uint8_t bits = (id == URDOS_SCP11_KID_SD_A)   ? (uint8_t)(URDOS_SCP11_I_A | URDOS_SCP11_I_CHAINS)
                       : (id == URDOS_SCP11_KID_SD_B) ? (uint8_t)URDOS_SCP11_I_B
                       : (id == URDOS_SCP11_KID_SD_C) ? (uint8_t)(URDOS_SCP11_I_C | URDOS_SCP11_I_BF20 | URDOS_SCP11_I_CHAINS)
                                                      : 0u;

        if (bits != 0u && (i & bits) != bits && private_key(fs, domain, version, id, d, &curve, &access)) {
            i |= bits;
        }
    }
    urdos_wipe(d, sizeof(d));
    return i;
}

uint8_t urdos_scp11_i_of(const urdos_fs *fs, bool platform, uint8_t domain)
{
    uint8_t i = urdos_scp11_i(fs, domain);

    if (i != 0u && (urdos_domain_scp03_i(fs, platform, domain) & URDOS_SCP03_I_S16) != 0u) {
        i |= URDOS_SCP11_I_S16;
    }
    return i;
}

/* The optional static Key-DEK (KID '14' for SCP11b) of the same KVN: an AES key of 16, 24 or 32 octets; false for none. */
static bool static_dek(const urdos_fs *fs, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t *dek, uint8_t *dek_len)
{
    urdos_sd_record r;
    const urdos_sd_component *key;
    bool ok;

    if (!urdos_sd_record_read(fs, domain, kvn, kid, &r)) {
        return false;
    }
    key = component_of(&r, URDOS_SD_AES_TYPE);
    ok = r.count == 1u && key != NULL && (key->len == 16u || key->len == 24u || key->len == 32u) && key->at <= r.values_len &&
         key->len <= r.values_len - key->at;
    if (ok) {
        memcpy(dek, &r.values[key->at], key->len);
        *dek_len = (uint8_t)key->len;
    }
    urdos_wipe(&r, sizeof(r));
    return ok;
}

/*
 * The Card Group ID of SCP11c (clause 6.5.2.3): the value of '5F20' in CERT.SD.ECKA, the last certificate of the store
 * linked to SK.SD.ECKA (KVN, KID; clause 6.7, Table 6-4). False when there is no store or no '5F20' of 1 to 16 octets.
 */
static bool card_group_id(const urdos_fs *fs, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t *out, size_t *out_len)
{
    urdos_sd_record r;
    urdos_der_item cert;
    urdos_der_item item;
    const urdos_sd_component *last;
    size_t at = 0u;
    size_t in = 0u;
    bool found = false;

    if (!urdos_sd_record_read(fs, domain, kvn, (uint8_t)(kid | 0x80u), &r) || r.count == 0u) {
        return false;
    }
    last = &r.c[r.count - 1u];
    if (last->at <= r.values_len && last->len <= r.values_len - last->at &&
        urdos_der_in_next(&r.values[last->at], last->len, &at, &cert) == URDOS_DER_IN_ITEM) {
        while (!found && urdos_der_in_next(cert.value, cert.length, &in, &item) == URDOS_DER_IN_ITEM) {
            if (item.tag == URDOS_DER_TAG(0x40u, 0x20u) && item.length != 0u && item.length <= 16u) {
                memcpy(out, item.value, item.length);
                *out_len = item.length;
                found = true;
            }
        }
    }
    urdos_wipe(&r, sizeof(r));
    return found;
}

/*
 * INTERNAL AUTHENTICATE (SCP11b, clause 6.6) and MUTUAL AUTHENTICATE (SCP11a, clause 6.5): `variant` is Table 6-2's.
 * SCP11a: SK.SD.ECKA KID '11', PK.OCE.ECKA from the PERFORM SECURITY OPERATION before it ('6985' without: "Conditions of
 * use not satisfied"), ShSee || ShSss, the session AUTHENTICATED when the certificate's Subject Identifier ('5F20') is the
 * domain's Application Provider Identifier from INSTALL's 'B6' (clause 4.7), else ANY_AUTHENTICATED, which has no bit here
 * and manages nothing; static Key-DEK KID '12'.
 */
static urdos_sw key_agreement(urdos_card *card, const urdos_command *cmd, urdos_response *resp, uint8_t variant)
{
    urdos_domain_session *slot = NULL;
    bool scp11a = variant == URDOS_SCP11_VARIANT_A;
    bool owner = false;
    urdos_scp11_request r;
    urdos_rsp_curve curve = URDOS_RSP_CURVE_NONE;
    uint8_t d[URDOS_RSP_PRIVATE_LEN];
    uint8_t ephemeral[URDOS_RSP_PRIVATE_LEN];
    uint8_t point[URDOS_SCP11_POINT];
    uint8_t mine[URDOS_RSP_PUBLIC_LEN];
    uint8_t shs[2u * URDOS_SCP11_SECRET];
    uint8_t receipt[URDOS_SCP11_RECEIPT];
    uint8_t sin[URDOS_SD_STORE_VALUE_MAX];
    uint8_t sdin[URDOS_SD_STORE_VALUE_MAX];
    uint8_t s_dek[URDOS_SCP03_KEY_MAX];
    uint8_t dek_len = 0u;
    size_t sin_len = 0u;
    size_t sdin_len = 0u;
    uint8_t access = 0u;
    uint8_t domain;
    uint8_t s;
    bool platform;
    bool with_ids;
    bool ok;
    urdos_fs *fs;
    urdos_sd sd;
    urdos_sw sw;
    bool scp11c = variant == URDOS_SCP11_VARIANT_C;
    uint8_t group[16];
    size_t group_len = 0u;
    uint8_t sd_kid = scp11a ? URDOS_SCP11_KID_SD_A : scp11c ? URDOS_SCP11_KID_SD_C : URDOS_SCP11_KID_SD_B;

    resp->len = 0u;
    if (card->sel.application != URDOS_APPLICATION_SD) {
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    /* Clause 6.6.1: "terminates an ongoing secure channel session (whichever secure channel protocol is currently used)". */
    urdos_domain_session_end(card, card->channel);
    domain = card->sel.domain;
    platform = card->sel.domain_platform;
    fs = urdos_domain_fs(card, platform);
    if (fs == NULL || !urdos_sd_read(fs, domain, &sd)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (!urdos_domain_selectable(sd.life_cycle)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Table 6-22: CLA '80' to '83' or 'C0' to 'CF': no secure messaging. */
    if (urdos_cla_decode(cmd->cla).secure_messaging) {
        return URDOS_SW_SM_NOT_SUPPORTED;
    }
    /* Clauses 6.6.2.1 and 6.6.2.2: "Bit 8 is RFU and set to zero". */
    if ((cmd->p1 & P_RFU) != 0u || (cmd->p2 & P_RFU) != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* Table 6-17: '1C' and '74' "only for SCP11c". */
    sw = urdos_scp11_request_read(cmd->data, cmd->data_len, variant,
                                  (uint8_t)(URDOS_SCP11_TAKES_MAC | URDOS_SCP11_TAKES_ENC |
                                            (scp11c ? (URDOS_SCP11_TAKES_C_DEC | URDOS_SCP11_TAKES_C_DEC_RMAC) : 0u)),
                                  &r);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* Table 6-25: '6A88' for "SK.SD.ECKA / PK.OCE.ECKA / SIN / SDIN" not found; KID '13' is SCP11b's (clause 5.1). */
    if (cmd->p2 != sd_kid || !private_key(fs, domain, cmd->p1, cmd->p2, d, &curve, &access)) {
        urdos_wipe(d, sizeof(d));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Clause 6.5.1: "If no PK.OCE.ECKA has been provided to the SD earlier in a PERFORM SECURITY OPERATION command". */
    if ((scp11a || scp11c) && (!card->scp11_oce.set || card->scp11_oce.channel != card->channel || card->scp11_oce.domain != domain ||
                   card->scp11_oce.platform != platform ||
                   card->scp11_oce.reference != ((curve == URDOS_RSP_CURVE_P256) ? REFERENCE_P256 : REFERENCE_BRAINPOOL_P256R1))) {
        urdos_wipe(d, sizeof(d));
        urdos_wipe(&card->scp11_oce, sizeof(card->scp11_oce));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * Clause 5.3.3: '00' "shall always be accepted", '01' "only if the SD holding the keys is the selected or the targeted
     * application" (it is), '02' "only if an application associated with the SD holding the keys is the selected or the
     * targeted application" (the domain itself is): '6985'.
     */
    if (!urdos_sd_key_access_allows(access, true, false)) {
        urdos_wipe(d, sizeof(d));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Clause 6.5.2.3, SCP11a: "The current CERT.OCE.ECKA must not contain the tag 'BF20'" ('6985'). */
    if (scp11a && card->scp11_oce.authorizations_len != 0u) {
        urdos_wipe(d, sizeof(d));
        urdos_wipe(&card->scp11_oce, sizeof(card->scp11_oce));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    with_ids = (r.parameters & URDOS_SCP11_WITH_IDS) != 0u;
    /*
     * Clause 4.7: "The SD identifies the owner by the Subject Identifier (TLV with tag '5F20') in the OCE certificate
     * matching the Application Provider Identifier of the SD ... which was provided as a parameter (TLV with tag '5F20'
     * within the CRT TLV with tag 'B6') in the INSTALL [for install] command": the identifier INSTALL kept (urdos/sd_install.h).
     * A domain that was not installed by INSTALL with one (the profile's MNO-SD, the ISD-A) has no owner.
     */
    if (scp11a || scp11c) {
        urdos_sd_install_params ip;

        owner = urdos_sd_install_params_read(fs, domain, false, &ip) && ip.kept && ip.provider_len != 0u &&
                ip.provider_len == card->scp11_oce.subject_len && memcmp(ip.provider, card->scp11_oce.subject, ip.provider_len) == 0;
    }
    /* Clause 6.5.2.3, SCP11c: "Card Group ID-LV is the length and the value field of tag '5F20' (subject identifier) in
     * CERT.SD.ECKA", the store's last certificate (Table 6-4); none: '6A88' as for SIN and SDIN. */
    if (with_ids && scp11c && !card_group_id(fs, domain, cmd->p1, cmd->p2, group, &group_len)) {
        urdos_wipe(d, sizeof(d));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (with_ids && !scp11c && (!urdos_sd_store_get(fs, domain, TAG_SIN, sin, sizeof(sin), &sin_len) || sin_len == 0u ||
                     !urdos_sd_store_get(fs, domain, TAG_SDIN, sdin, sizeof(sdin), &sdin_len) || sdin_len == 0u)) {
        urdos_wipe(d, sizeof(d));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* One session per domain and two on the card (as INITIALIZE UPDATE: core/src/domain.c). */
    for (s = 0u; s < URDOS_DOMAIN_SESSIONS; s++) {
        if (card->sessions[s].used && card->sessions[s].domain == domain && card->sessions[s].platform == platform) {
            urdos_wipe(d, sizeof(d));
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (!card->sessions[s].used && slot == NULL) {
            slot = &card->sessions[s];
        }
    }
    if (slot == NULL) {
        urdos_wipe(d, sizeof(d));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * Clause 6.6.2.3: eSK.SD.ECKA and ePK.SD.ECKA made; ShSee from ePK.OCE.ECKA and eSK.SD.ECKA, ShSes from ePK.OCE.ECKA
     * and SK.SD.ECKA, "ShSee and ShSes" concatenated. A point off the curve: '6A80' ("Incorrect values in command data").
     */
    memcpy(point, r.epk_oce, URDOS_SCP11_POINT);
    /*
     * SCP11c (clause 6.5.2.3, "The SD does not create an ephemeral key pair", clause 3.1.1): ShSes from ePK.OCE.ECKA and
     * SK.SD.ECKA, ShSss from PK.OCE.ECKA and SK.SD.ECKA; the card's point in the receipt and the response is PK.SD.ECKA.
     */
    ok = scp11c ? true : urdos_rsp_one_time_key(curve, urdos_isdr_blind, card, ephemeral, mine);
    if (scp11c) {
        if (!urdos_rsp_ecka(curve, d, point, sizeof(point), urdos_isdr_blind, card, mine, shs) ||
            !urdos_rsp_ecka(curve, d, card->scp11_oce.q, URDOS_SCP11_POINT, urdos_isdr_blind, card, point, &shs[URDOS_SCP11_SECRET])) {
            sw = URDOS_SW_INCORRECT_DATA;
        } else if (!urdos_scp11_open(&slot->scp, shs, sizeof(shs), &r, with_ids ? group : NULL, group_len, NULL, 0u, mine, sizeof(mine),
                                     owner, receipt, s_dek)) {
            sw = URDOS_SW_TECHNICAL_PROBLEM;
        } else {
            sw = URDOS_SW_OK;
        }
    } else if (!ok) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    } else if (!urdos_rsp_ecka(curve, ephemeral, point, sizeof(point), urdos_isdr_blind, card, mine, shs) ||
               !urdos_rsp_ecka(curve, d, scp11a ? card->scp11_oce.q : point, URDOS_SCP11_POINT, urdos_isdr_blind, card, point,
                               &shs[URDOS_SCP11_SECRET])) {
        /* ShSes (SCP11b: SK.SD.ECKA with ePK.OCE.ECKA) or ShSss (SCP11a: SK.SD.ECKA with PK.OCE.ECKA, clause 6.5.2.3). */
        sw = URDOS_SW_INCORRECT_DATA;
    } else if (!urdos_scp11_open(&slot->scp, shs, sizeof(shs), &r, with_ids ? sin : NULL, sin_len, with_ids ? sdin : NULL, sdin_len, mine,
                                 sizeof(mine), scp11a && owner, receipt, s_dek)) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    } else {
        sw = URDOS_SW_OK;
    }
    urdos_wipe(d, sizeof(d));
    urdos_wipe(ephemeral, sizeof(ephemeral));
    urdos_wipe(shs, sizeof(shs));
    /* The session's authorizations (Annex B.2) before PK.OCE.ECKA and its certificate go. */
    if (sw == URDOS_SW_OK && scp11c) {
        slot->scp11c = true;
        slot->authorizations_len = card->scp11_oce.authorizations_len;
        memcpy(slot->authorizations, card->scp11_oce.authorizations, card->scp11_oce.authorizations_len);
    }
    /* ANY_AUTHENTICATED: an SCP11a or SCP11c session of an OCE that is not the owner (clause 4.7, Table B-1). */
    if (sw == URDOS_SW_OK && (scp11a || scp11c) && !owner) {
        slot->scp.any_authenticated = true;
    }
    /* A32: Amendment F v1.4 Table 4-1 b7, the domain's mode: C-MAC and R-MAC of 16 octets
     * in S16 mode, the receipt the first MAC chaining value as in S8 (urdos_scp11_i_of). */
    if (sw == URDOS_SW_OK) {
        slot->scp.i = (uint8_t)(slot->scp.i | (urdos_domain_scp03_i(fs, platform, domain) & URDOS_SCP03_I_S16));
    }
    urdos_wipe(group, sizeof(group));
    /* PK.OCE.ECKA is the next MUTUAL AUTHENTICATE's alone (not stored persistently: Table 4-1 b3 0). */
    urdos_wipe(&card->scp11_oce, sizeof(card->scp11_oce));
    if (sw != URDOS_SW_OK) {
        urdos_scp03_terminate(&slot->scp);
        urdos_wipe(slot, sizeof(*slot));
        urdos_wipe(s_dek, sizeof(s_dek));
        return sw;
    }
    /* Table 5-2: the static Key-DEK of the same KVN when there is one, else S-DEK. */
    if (static_dek(fs, domain, cmd->p1, scp11a ? URDOS_SCP11_KID_DEK_A : scp11c ? URDOS_SCP11_KID_DEK_C : URDOS_SCP11_KID_DEK_B, slot->dek,
                   &dek_len)) {
        slot->dek_len = dek_len;
    } else {
        memcpy(slot->dek, s_dek, r.key_len);
        slot->dek_len = r.key_len;
    }
    urdos_wipe(s_dek, sizeof(s_dek));
    slot->used = true;
    slot->channel = card->channel;
    slot->domain = domain;
    slot->platform = platform;
    slot->key_domain = domain;
    slot->key_version = cmd->p1;
    /* Table 6-24 (Table 6-20): '5F49' ePK.SD.ECKA (SCP11c: PK.SD.ECKA), '86' the receipt. */
    resp->buf[0] = 0x5Fu;
    resp->buf[1] = 0x49u;
    resp->buf[2] = (uint8_t)URDOS_SCP11_POINT;
    memcpy(&resp->buf[3], mine, URDOS_SCP11_POINT);
    resp->buf[3u + URDOS_SCP11_POINT] = 0x86u;
    resp->buf[4u + URDOS_SCP11_POINT] = (uint8_t)URDOS_SCP11_RECEIPT;
    memcpy(&resp->buf[5u + URDOS_SCP11_POINT], receipt, URDOS_SCP11_RECEIPT);
    resp->len = (uint16_t)RESPONSE_LEN;
    urdos_wipe(receipt, sizeof(receipt));
    return URDOS_SW_OK;
}

urdos_sw urdos_cmd_internal_authenticate(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    return key_agreement(card, cmd, resp, URDOS_SCP11_VARIANT_B);
}

/*
 * Clause 4.3: "the SD will be able to distinguish between SCP11a and SCP11c by evaluating tag '90' in the command
 * data": '11' in b2 b1 of its second octet is SCP11c (Table 6-2), anything else is read as SCP11a, whose checks refuse it.
 */
static uint8_t mutual_variant(const uint8_t *data, size_t len)
{
    urdos_der_item crt;
    urdos_der_item m;
    size_t at = 0u;
    size_t in = 0u;

    if (data == NULL || urdos_der_in_next(data, len, &at, &crt) != URDOS_DER_IN_ITEM) {
        return URDOS_SCP11_VARIANT_A;
    }
    while (urdos_der_in_next(crt.value, crt.length, &in, &m) == URDOS_DER_IN_ITEM) {
        if (m.tag == URDOS_DER_TAG(URDOS_DER_CONTEXT, 16u) && m.length == 2u &&
            (m.value[1] & URDOS_SCP11_VARIANT_MASK) == URDOS_SCP11_VARIANT_C) {
            return URDOS_SCP11_VARIANT_C;
        }
    }
    return URDOS_SCP11_VARIANT_A;
}

urdos_sw urdos_cmd_mutual_authenticate(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    return key_agreement(card, cmd, resp, mutual_variant(cmd->data, cmd->data_len));
}

/* ---- the SCP11 certificate store (clauses 6.2 and 6.7) ---- */

#define TAG_CRT_KEY 0xA6u
#define TAG_KEY_REFERENCE 0x83u
#define TAG_CERTIFICATE_HI 0x7Fu
#define TAG_CERTIFICATE_LO 0x21u
#define STORE_FLAG 0x80u
#define CERTIFICATE_TYPE 0x21u

bool urdos_scp11_sd_kid(uint8_t kid)
{
    return kid == URDOS_SCP11_KID_SD_A || kid == URDOS_SCP11_KID_SD_B || kid == URDOS_SCP11_KID_SD_C;
}

urdos_sw urdos_scp11_key_reference(const uint8_t *data, size_t len, uint8_t *kid, uint8_t *kvn)
{
    /* Tables 6-3 and 6-26: 'A6' (4) { '83' (2) Key Identifier, Key Version Number }. */
    if (data == NULL || len != 6u || data[0] != TAG_CRT_KEY || data[1] != 4u || data[2] != TAG_KEY_REFERENCE || data[3] != 2u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    *kid = data[4];
    *kvn = data[5];
    return URDOS_SW_OK;
}

urdos_sw urdos_scp11_store_certificates(urdos_fs *fs, uint8_t domain, uint8_t kid, uint8_t kvn, const uint8_t *store, size_t len)
{
    urdos_sd_record r;
    urdos_der_item item;
    urdos_der_item cert;
    size_t at = 0u;
    size_t in = 0u;
    urdos_der_in_status s;
    urdos_fs_error e;

    /* Clause 6.7: "If the referenced SK.SD.ECKA does not exist in the SD, the command shall be rejected with error condition '6A88'". */
    if (!urdos_scp11_sd_kid(kid) || !urdos_scp11_kvn(kvn) || !urdos_sd_record_read(fs, domain, kvn, kid, &r)) {
        urdos_wipe(&r, sizeof(r));
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    urdos_wipe(&r, sizeof(r));
    if (urdos_der_in_next(store, len, &at, &item) != URDOS_DER_IN_ITEM || at != len || item.whole_length < 2u ||
        item.whole[0] != 0xBFu || item.whole[1] != 0x21u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 6-4: '7F21' certificates, CERT.SD.ECKA the last one, "a chain of certificates ending with CERT.SD.ECKA". */
    memset(&r, 0, sizeof(r));
    r.version = kvn;
    r.id = (uint8_t)(kid | STORE_FLAG);
    while ((s = urdos_der_in_next(item.value, item.length, &in, &cert)) == URDOS_DER_IN_ITEM) {
        if (cert.whole_length < 2u || cert.whole[0] != TAG_CERTIFICATE_HI || cert.whole[1] != TAG_CERTIFICATE_LO || r.count == URDOS_SD_COMPONENTS_MAX ||
            cert.whole_length > URDOS_SD_COMPONENT_MAX || cert.whole_length > (size_t)URDOS_SD_VALUES_MAX - r.values_len) {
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
    /* The store before it replaced (Table 6-26 "To store or replace a certificate"): removed, then written new. */
    (void)urdos_sd_record_delete(fs, domain, kvn, (uint8_t)(kid | STORE_FLAG));
    e = urdos_sd_record_write(fs, domain, &r);
    return (e == URDOS_FS_OK) ? URDOS_SW_OK : (e == URDOS_FS_ERR_FULL) ? URDOS_SW_NOT_ENOUGH_MEMORY : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

urdos_sw urdos_scp11_certificates(const urdos_fs *fs, uint8_t domain, const uint8_t *data, size_t len, uint8_t *out, size_t room, size_t *out_len)
{
    urdos_sd_record r;
    uint8_t kid = 0u;
    uint8_t kvn = 0u;
    size_t n = 0u;
    uint8_t k;
    urdos_sw sw = urdos_scp11_key_reference(data, len, &kid, &kvn);

    *out_len = 0u;
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (!urdos_scp11_sd_kid(kid) || !urdos_scp11_kvn(kvn) || !urdos_sd_record_read(fs, domain, kvn, (uint8_t)(kid | STORE_FLAG), &r)) {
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

/* ---- SCP11a: PERFORM SECURITY OPERATION and MUTUAL AUTHENTICATE (A102 second part) ---- */

#define TAG_CERTIFICATE URDOS_DER_TAG(0x60u, 0x21u)        /* '7F21' */
#define TAG_CSN URDOS_DER_TAG(URDOS_DER_CONTEXT, 19u)       /* '93' */
#define TAG_CA_ID URDOS_DER_TAG(0x40u, 2u)                  /* '42' */
#define TAG_SUBJECT URDOS_DER_TAG(0x40u, 0x20u)             /* '5F20' */
#define TAG_USAGE URDOS_DER_TAG(URDOS_DER_CONTEXT, 21u)     /* '95' */
#define TAG_EFFECTIVE URDOS_DER_TAG(0x40u, 0x25u)           /* '5F25' */
#define TAG_EXPIRATION URDOS_DER_TAG(0x40u, 0x24u)          /* '5F24' */
#define TAG_DISCRETIONARY URDOS_DER_TAG(0x40u, 0x13u)       /* '53' */
#define TAG_DISCRETIONARY_TLV URDOS_DER_TAG(0x60u, 0x13u)   /* '73' */
#define TAG_AUTHORIZATIONS URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0x20u) /* 'BF20' */
#define TAG_PUBLIC_KEY URDOS_DER_TAG(0x60u, 0x49u)          /* '7F49' */
#define TAG_SIGNATURE URDOS_DER_TAG(0x40u, 0x37u)           /* '5F37' */
#define TAG_Q URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 16u)  /* 'B0', as Amd A Table 3-8's note keeps it */
#define TAG_REFERENCE URDOS_DER_TAG(0xE0u, 16u)             /* 'F0' */
#define SW_VERIFICATION_FAILED ((urdos_sw)0x6600u)
#define SW_NOT_IN_WHITELIST ((urdos_sw)0x6640u)
#define CHAIN_BIT 0x80u
#define USAGE_SIGNATURE 0x82u

/* A certificate of Table 6-12 read: its key usage, subject, public key (point and reference) and the signed part. */
typedef struct {
    const uint8_t *signed_part; /* its value up to '5F37' (Table 6-13: the TLVs in the order of the certificate) */
    size_t signed_len;
    const uint8_t *signature;
    size_t signature_len;
    uint16_t usage;
    const uint8_t *subject;
    size_t subject_len;
    const uint8_t *q;
    uint8_t reference;
    bool authorizations;
    const uint8_t *authorizations_value;
    size_t authorizations_len;
    const uint8_t *csn;
    size_t csn_len;
} certificate;

static bool certificate_read(const uint8_t *data, size_t len, certificate *c)
{
    urdos_der_item outer;
    urdos_der_item item;
    urdos_der_item k;
    size_t at = 0u;
    size_t in = 0u;
    size_t kin;
    uint32_t seen = 0u;
    unsigned order = 0u;
    bool q_seen;
    bool ref_seen;

    memset(c, 0, sizeof(*c));
    if (urdos_der_in_next(data, len, &at, &outer) != URDOS_DER_IN_ITEM || outer.tag != TAG_CERTIFICATE || at != len) {
        return false;
    }
    c->signed_part = outer.value;
    while (urdos_der_in_next(outer.value, outer.length, &in, &item) == URDOS_DER_IN_ITEM) {
        /* Table 6-12's order: '93', '42', '5F20', '95', '5F25', '5F24', '53' or '73', 'BF20', '7F49', '5F37'. */
        static const urdos_der_tag ORDER[] = { TAG_CSN, TAG_CA_ID, TAG_SUBJECT, TAG_USAGE, TAG_EFFECTIVE, TAG_EXPIRATION, TAG_DISCRETIONARY,
                                               TAG_DISCRETIONARY_TLV, TAG_AUTHORIZATIONS, TAG_PUBLIC_KEY, TAG_SIGNATURE };
        unsigned i;

        for (i = order; i < sizeof(ORDER) / sizeof(ORDER[0]) && ORDER[i] != item.tag; i++) {
        }
        if (i == sizeof(ORDER) / sizeof(ORDER[0]) || ((seen & (1u << i)) != 0u)) {
            return false;
        }
        /* "Tags '53' and '73' are mutually exclusive." */
        if ((item.tag == TAG_DISCRETIONARY_TLV && (seen & (1u << 6)) != 0u)) {
            return false;
        }
        seen |= 1u << i;
        order = i + 1u;
        if (item.tag == TAG_CSN || item.tag == TAG_CA_ID || item.tag == TAG_SUBJECT) {
            if (item.length == 0u || item.length > 16u) {
                return false;
            }
            if (item.tag == TAG_SUBJECT) {
                c->subject = item.value;
                c->subject_len = item.length;
            }
            if (item.tag == TAG_CSN) {
                c->csn = item.value;
                c->csn_len = item.length;
            }
        } else if (item.tag == TAG_USAGE) {
            if (item.length == 1u) {
                c->usage = item.value[0];
            } else if (item.length == 2u) {
                c->usage = (uint16_t)((item.value[0] << 8) | item.value[1]);
            } else {
                return false;
            }
        } else if (item.tag == TAG_EFFECTIVE || item.tag == TAG_EXPIRATION) {
            if (item.length != 4u) {
                return false;
            }
        } else if (item.tag == TAG_AUTHORIZATIONS) {
            c->authorizations = true;
            c->authorizations_value = item.value;
            c->authorizations_len = item.length;
        } else if (item.tag == TAG_PUBLIC_KEY) {
            /* Table 6-14: 'B0' the point, 'F0' the Key Parameter Reference of one or two octets. */
            kin = 0u;
            q_seen = false;
            ref_seen = false;
            while (urdos_der_in_next(item.value, item.length, &kin, &k) == URDOS_DER_IN_ITEM) {
                if (k.tag == TAG_Q && !q_seen && k.length == URDOS_SCP11_POINT && k.value[0] == 0x04u) {
                    c->q = k.value;
                    q_seen = true;
                } else if (k.tag == TAG_REFERENCE && !ref_seen && (k.length == 1u || (k.length == 2u && k.value[0] == 0u))) {
                    c->reference = k.value[k.length - 1u];
                    ref_seen = true;
                } else {
                    return false;
                }
            }
            if (kin != item.length || !q_seen || !ref_seen) {
                return false;
            }
        } else if (item.tag == TAG_SIGNATURE) {
            c->signed_len = (size_t)(item.whole - outer.value);
            c->signature = item.value;
            c->signature_len = item.length;
        }
    }
    /* The mandatory ones, '5F37' last. */
    return in == outer.length && (seen & 0x0001u) && (seen & 0x0002u) && (seen & 0x0004u) && (seen & 0x0008u) && (seen & 0x0020u) &&
           (seen & 0x0200u) && (seen & 0x0400u) && c->signature != NULL && c->signed_len + 2u + 1u <= outer.length;
}


/* ---- the CA-KLOC Identifier (clauses 6.3, 6.9) and the whitelist (clause 6.8) of a PK.CA-KLOC.ECDSA ---- */

#define TYPE_IDENTIFIER 0x42u
#define TYPE_COUNTER 0x92u
#define TYPE_WHITELIST 0x70u
#define COUNTER_MAX 32767u
#define LIST_MAX 256u
#define TAG_KEY_REF URDOS_DER_TAG(URDOS_DER_CONTEXT, 3u) /* '83' */

bool urdos_scp11_ca_kid(uint8_t kid)
{
    return kid == URDOS_SCP11_KID_CA_KLOC || (kid >= 0x20u && kid <= 0x2Fu);
}

/* Whether PK.CA-KLOC.ECDSA (KVN, KID) is a key record of the domain with its point. */
static bool ca_present(const urdos_fs *fs, uint8_t domain, uint8_t kvn, uint8_t kid)
{
    urdos_sd_record r;
    bool ok;

    memset(&r, 0, sizeof(r));
    ok = urdos_scp11_ca_kid(kid) && urdos_scp11_kvn(kvn) && urdos_sd_record_read(fs, domain, kvn, kid, &r) &&
         component_of(&r, URDOS_KEY_ECC_PUBLIC) != NULL;
    urdos_wipe(&r, sizeof(r));
    return ok;
}

urdos_sw urdos_scp11_identifier_reference(const uint8_t *data, size_t len, uint8_t *kid, uint8_t *kvn, const uint8_t **id, size_t *id_len)
{
    urdos_der_item crt;
    urdos_der_item m;
    size_t at = 0u;
    size_t in = 0u;
    bool reference = false;

    *id = NULL;
    *id_len = 0u;
    if (data == NULL || urdos_der_in_next(data, len, &at, &crt) != URDOS_DER_IN_ITEM || at != len || crt.tag != URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 6u)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 6-28: '42' (1 to 16) and '83' (2), each once. */
    while (urdos_der_in_next(crt.value, crt.length, &in, &m) == URDOS_DER_IN_ITEM) {
        if (m.tag == TAG_CA_ID && *id == NULL && m.length >= 1u && m.length <= 16u) {
            *id = m.value;
            *id_len = m.length;
        } else if (m.tag == TAG_KEY_REF && !reference && m.length == 2u) {
            *kid = m.value[0];
            *kvn = m.value[1];
            reference = true;
        } else {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    return (in == crt.length && reference && *id != NULL) ? URDOS_SW_OK : URDOS_SW_INCORRECT_DATA;
}

urdos_sw urdos_scp11_store_identifier(urdos_fs *fs, uint8_t domain, uint8_t kid, uint8_t kvn, const uint8_t *id, size_t id_len)
{
    urdos_sd_record r;
    urdos_fs_error e;

    /* Clause 6.9: "If the referenced PK.CA-KLOC.ECDSA does not exist in the SD, the command shall be rejected with error condition '6A88'". */
    if (!ca_present(fs, domain, kvn, kid)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    memset(&r, 0, sizeof(r));
    r.version = kvn;
    r.id = (uint8_t)(kid | URDOS_SCP11_IDENTIFIER_FLAG);
    r.count = 1u;
    r.c[0].type = TYPE_IDENTIFIER;
    r.c[0].len = (uint16_t)id_len;
    memcpy(r.values, id, id_len);
    r.values_len = (uint16_t)id_len;
    /* "the CA-KLOC Identifier store is linked to the public key": one identifier, the one before replaced. */
    (void)urdos_sd_record_delete(fs, domain, kvn, r.id);
    e = urdos_sd_record_write(fs, domain, &r);
    return (e == URDOS_FS_OK) ? URDOS_SW_OK : (e == URDOS_FS_ERR_FULL) ? URDOS_SW_NOT_ENOUGH_MEMORY : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

urdos_sw urdos_scp11_ca_reference(const urdos_fs *fs, uint8_t domain, const uint8_t *data, size_t len, uint8_t *out, size_t room, size_t *out_len)
{
    urdos_der_item crt;
    urdos_der_item m;
    size_t at = 0u;
    size_t in = 0u;
    uint8_t version = 0u;
    uint8_t id = 0u;

    *out_len = 0u;
    /* Table 6-5: 'A6' { '42' CA-KLOC Identifier }. */
    if (data == NULL || room < 2u || urdos_der_in_next(data, len, &at, &crt) != URDOS_DER_IN_ITEM || at != len ||
        crt.tag != URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 6u) || urdos_der_in_next(crt.value, crt.length, &in, &m) != URDOS_DER_IN_ITEM ||
        in != crt.length || m.tag != TAG_CA_ID || m.length == 0u || m.length > 16u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    while (urdos_sd_record_next(fs, domain, &version, &id)) {
        urdos_sd_record r;
        bool same;

        if ((id & URDOS_SCP11_WHITELIST_FLAG) != URDOS_SCP11_IDENTIFIER_FLAG || !urdos_scp11_kvn(version) ||
            !urdos_scp11_ca_kid((uint8_t)(id & (uint8_t)~URDOS_SCP11_IDENTIFIER_FLAG)) || !urdos_sd_record_read(fs, domain, version, id, &r)) {
            continue;
        }
        same = r.count == 1u && r.c[0].type == TYPE_IDENTIFIER && r.c[0].len == m.length && r.c[0].at == 0u &&
               memcmp(r.values, m.value, m.length) == 0;
        urdos_wipe(&r, sizeof(r));
        if (same) {
            /* Table 6-6: KID KVN, the value of '83' (GET DATA puts the object's tag around it, GPCS v2.4 clause 11.3.3.1). */
            out[0] = (uint8_t)(id & (uint8_t)~URDOS_SCP11_IDENTIFIER_FLAG);
            out[1] = version;
            *out_len = 2u;
            return URDOS_SW_OK;
        }
    }
    return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
}

urdos_sw urdos_scp11_store_whitelist(urdos_fs *fs, uint8_t domain, uint8_t kid, uint8_t kvn, uint8_t session, bool counter_given,
                                     uint16_t counter, const uint8_t *list, size_t list_len)
{
    urdos_sd_record r;
    urdos_der_item item;
    uint16_t kept = 0u;
    size_t at = 0u;
    urdos_der_in_status s;
    urdos_fs_error e;

    if (!ca_present(fs, domain, kvn, kid)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Table 6-27: '70' of '93' CSNs of 1 to 16 octets, "a length of zero" to remove the whitelist. */
    while ((s = urdos_der_in_next(list, list_len, &at, &item)) == URDOS_DER_IN_ITEM) {
        if (item.tag != TAG_CSN || item.length == 0u || item.length > 16u) {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    if ((list_len != 0u && s != URDOS_DER_IN_END) || list_len > LIST_MAX) {
        return (list_len > LIST_MAX) ? URDOS_SW_NOT_ENOUGH_MEMORY : URDOS_SW_INCORRECT_DATA;
    }
    memset(&r, 0, sizeof(r));
    if (urdos_sd_record_read(fs, domain, kvn, (uint8_t)(kid | URDOS_SCP11_WHITELIST_FLAG), &r) && r.count >= 1u && r.c[0].type == TYPE_COUNTER &&
        r.c[0].len == 2u && r.values_len >= 2u && r.c[0].at <= r.values_len - 2u) {
        kept = (uint16_t)((r.values[r.c[0].at] << 8) | r.values[r.c[0].at + 1u]);
    }
    urdos_wipe(&r, sizeof(r));
    /*
     * Clause 6.8: "Tag '92' must be present in the command when updating the whitelist during an SCP11c session, and shall
     * not be present if an SCP11a session is used. If ... The value of the internal counter is higher than or equal to the
     * whitelist counter sent in the command, or The internal counter value has reached its maximum value (32767), or The
     * whitelist counter is missing in the command, ...then an error of '6A80'"; "(2-byte positive integer up to 32767)".
     */
    if ((session == URDOS_SCP11_WHITELIST_BY_SCP11C && !counter_given) || (session == URDOS_SCP11_WHITELIST_BY_SCP11A && counter_given) ||
        (counter_given && (counter == 0u || counter > COUNTER_MAX || kept >= counter || kept >= COUNTER_MAX))) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "the whitelist and the internal counter shall be updated atomically in the same transaction": one record. */
    memset(&r, 0, sizeof(r));
    r.version = kvn;
    r.id = (uint8_t)(kid | URDOS_SCP11_WHITELIST_FLAG);
    r.count = (list_len != 0u) ? 2u : 1u;
    r.c[0].type = TYPE_COUNTER;
    r.c[0].len = 2u;
    r.values[0] = (uint8_t)((counter_given ? counter : kept) >> 8);
    r.values[1] = (uint8_t)(counter_given ? counter : kept);
    r.c[1].type = TYPE_WHITELIST;
    r.c[1].len = (uint16_t)list_len;
    r.c[1].at = 2u;
    if (list_len != 0u) {
        memcpy(&r.values[2], list, list_len);
    }
    r.values_len = (uint16_t)(2u + list_len);
    (void)urdos_sd_record_delete(fs, domain, kvn, r.id);
    e = urdos_sd_record_write(fs, domain, &r);
    urdos_wipe(&r, sizeof(r));
    return (e == URDOS_FS_OK) ? URDOS_SW_OK : (e == URDOS_FS_ERR_FULL) ? URDOS_SW_NOT_ENOUGH_MEMORY : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

/* Whether a certificate's CSN passes the whitelist of PK.CA-KLOC.ECDSA (KVN, KID): no whitelist, or one that names it. */
static bool whitelisted(const urdos_fs *fs, uint8_t domain, uint8_t kvn, uint8_t kid, const uint8_t *csn, size_t csn_len)
{
    urdos_sd_record r;
    urdos_der_item item;
    size_t at = 0u;
    bool found = false;

    if (!urdos_sd_record_read(fs, domain, kvn, (uint8_t)(kid | URDOS_SCP11_WHITELIST_FLAG), &r) || r.count < 2u || r.c[1].len == 0u ||
        r.c[1].at > r.values_len || r.c[1].len > r.values_len - r.c[1].at) {
        return true;
    }
    while (!found && urdos_der_in_next(&r.values[r.c[1].at], r.c[1].len, &at, &item) == URDOS_DER_IN_ITEM) {
        found = item.tag == TAG_CSN && csn != NULL && item.length == csn_len && memcmp(item.value, csn, csn_len) == 0;
    }
    urdos_wipe(&r, sizeof(r));
    return found;
}

/*
 * PERFORM SECURITY OPERATION (clause 6.4): one certificate, CERT.OCE.ECKA, verified with PK.CA-KLOC.ECDSA of (P1, P2)
 * (KID '10' or '20' to '2F'), its key usage '00 80', its public key on the CA key's curve; PK.OCE.ECKA kept in RAM for
 * the MUTUAL AUTHENTICATE that follows (Table 4-1 b3 0: "the MUTUAL AUTHENTICATE command has to immediately follow").
 * Certificate chains (Table 4-1 b4 1), the whitelist (clause 6.8), 'BF20' (Table 6-12, "Authorizations under
 * SCP11c") kept with PK.OCE.ECKA for an SCP11c session (Table 4-1 b6 1: the authorization mechanism supported, so no
 * '6A81'); one that is no BER-TLV or longer than the card keeps '6A80'. The session there is goes on.
 */
static urdos_sw perform_security_operation(urdos_card *card, const urdos_command *cmd)
{
    urdos_sd_record ca;
    certificate c;
    urdos_fs *fs;
    uint8_t kid = (uint8_t)(cmd->p2 & ~CHAIN_BIT);
    uint8_t kvn = (uint8_t)(cmd->p1 & ~CHAIN_BIT);
    urdos_gp_sig v;
    const urdos_sd_component *ref = NULL;
    bool continued;
    bool more;

    fs = urdos_domain_fs(card, card->sel.domain_platform);
    /*
     * A chain (clause 6.4.1, Table 6-9: P2 b8 1 "More certificate(s)" for each CERT.KA-KLOC.ECDSA, 0 for
     * CERT.OCE.ECKA): the first verified with PK.CA-KLOC.ECDSA of P1 and P2, "Each subsequent certificate in
     * the chain ... using the public key extracted from the certificate immediately preceding it", P1 and P2
     * "ignored for subsequent certificates". The chain is the channel's and the domain's; any refusal ends it.
     */
    continued = card->scp11_oce.chain && card->scp11_oce.channel == card->channel && card->scp11_oce.domain == card->sel.domain &&
                card->scp11_oce.platform == card->sel.domain_platform;
    more = (cmd->p2 & CHAIN_BIT) != 0u;
    card->scp11_oce.set = false;
    card->scp11_oce.chain = false;
    if (continued) {
        memset(&ca, 0, sizeof(ca));
        ca.count = 2u;
        ca.c[0].type = URDOS_KEY_ECC_PUBLIC;
        ca.c[0].len = URDOS_SCP11_POINT;
        memcpy(ca.values, card->scp11_oce.chain_q, URDOS_SCP11_POINT);
        ca.c[1].type = URDOS_KEY_ECC_REFERENCE;
        ca.c[1].len = 1u;
        ca.c[1].at = URDOS_SCP11_POINT;
        ca.values[URDOS_SCP11_POINT] = card->scp11_oce.reference;
        ca.values_len = URDOS_SCP11_POINT + 1u;
        ref = &ca.c[1];
    } else if (fs == NULL || !urdos_scp11_kvn(kvn) || !(kid == URDOS_SCP11_KID_CA_KLOC || (kid >= 0x20u && kid <= 0x2Fu)) ||
               !urdos_sd_record_read(fs, card->sel.domain, kvn, kid, &ca) || (ref = component_of(&ca, URDOS_KEY_ECC_REFERENCE)) == NULL ||
               component_of(&ca, URDOS_KEY_ECC_PUBLIC) == NULL) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Table 6-12 Key Usage: '82' for CERT.KA-KLOC.ECDSA, '00 80' for CERT.OCE.ECKA. */
    if (!certificate_read(cmd->data, cmd->data_len, &c) || c.usage != (more ? USAGE_SIGNATURE : 0x0080u)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Clause 6.4.2.4: 'BF20' "shall be absent ... in signature verification certificate(s)". */
    if (c.authorizations && (more || !urdos_scp11c_authorizations_valid(c.authorizations_value, c.authorizations_len))) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Clause 5.1: "All ECC keys shall reference the same curve parameters". */
    if (c.reference != ca.values[ref->at]) {
        return URDOS_SW_INCORRECT_DATA;
    }
    v = urdos_gp_verify(&ca, c.signed_part, c.signed_len, 0u, c.signature, c.signature_len);
    if (v == URDOS_GP_SIG_NOT_CHECKED) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (v != URDOS_GP_SIG_OK) {
        return SW_VERIFICATION_FAILED;
    }
    /*
     * Clause 6.4.1: "If no whitelist is defined for the referenced PK.CA-KLOC.ECDSA (see section 6.8), the CSN of
     * CERT.OCE.ECKA shall not be checked. Otherwise, if this CSN is not referenced in the whitelist, then the certificate
     * shall be rejected": Table 6-15 '6640'. A whitelist of no entries ("a length of zero" removes it) is none.
     */
    /* In a chain the CSN of the first certificate alone: "Other CSNs found in the certificate chain shall not be checked". */
    if (!continued && !whitelisted(fs, card->sel.domain, kvn, kid, c.csn, c.csn_len)) {
        return SW_NOT_IN_WHITELIST;
    }
    if (more) {
        card->scp11_oce.chain = true;
        card->scp11_oce.channel = card->channel;
        card->scp11_oce.domain = card->sel.domain;
        card->scp11_oce.platform = card->sel.domain_platform;
        card->scp11_oce.reference = c.reference;
        memcpy(card->scp11_oce.chain_q, c.q, URDOS_SCP11_POINT);
        return URDOS_SW_OK;
    }
    card->scp11_oce.set = true;
    card->scp11_oce.channel = card->channel;
    card->scp11_oce.domain = card->sel.domain;
    card->scp11_oce.platform = card->sel.domain_platform;
    card->scp11_oce.reference = c.reference;
    memcpy(card->scp11_oce.q, c.q, URDOS_SCP11_POINT);
    card->scp11_oce.subject_len = (uint8_t)c.subject_len;
    memcpy(card->scp11_oce.subject, c.subject, c.subject_len);
    card->scp11_oce.authorizations_len = (uint8_t)(c.authorizations ? c.authorizations_len : 0u);
    if (c.authorizations) {
        memcpy(card->scp11_oce.authorizations, c.authorizations_value, c.authorizations_len);
    }
    return URDOS_SW_OK;
}

/*
 * Table 6-8, "If the certificate doesn't exceed 255 bytes, the command chaining information
 * (b8) shall be set to 0 (Last command). Otherwise, bit 8 shall be set to 1 (More command(s)) until the last block of the
 * certificate": the parts put together by core/src/sd_chain.c as GPCS v2.4 clause 11.1.5.1's chains of DELETE, INSTALL and
 * PUT KEY are (the same header but for P1 b8; '9000' and no data for each part but the last; another header '6985'; under a
 * session at C-MAC the parts as they came and the whole command unwrapped once), the certificate whole processed once with
 * P1 and P2 of its last part (Table 6-10). Up to URDOS_SD_PERSO_BUF octets, '6A86' past them; any other command between
 * the parts ends the chain, a selection or a reset too, and the certificate chain of P2 b8 goes on across it untouched.
 */
urdos_sw urdos_cmd_perform_security_operation(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_sd_call call;
    urdos_command whole;
    urdos_sw sw;

    resp->len = 0u;
    if (card->sel.application != URDOS_APPLICATION_SD) {
        urdos_sd_chain_done(card);
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP03;
    call.domain = card->sel.domain;
    call.platform = card->sel.domain_platform;
    if (urdos_sd_chain_take(card, &call, cmd, &whole, &sw)) {
        return sw;
    }
    sw = perform_security_operation(card, &whole);
    urdos_sd_chain_done(card);
    return sw;
}
