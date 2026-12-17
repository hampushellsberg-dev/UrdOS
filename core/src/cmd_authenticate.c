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
 * UrdOS: AUTHENTICATE, with the even instruction code and the odd one. TS 102 221 v18.4 clause 11.1.16; 3GPP TS
 * 31.102 v19.5 clause 7.1 for a USIM, 3GPP TS 31.103 v19 clause 7.1 for an ISIM; 3GPP TS 31.104 v19.0.0 clause
 * 7.1 for an HPSIM (urdos/hpsim.h). The contexts are urdos/aka.h's table (Tables 7.1.2-1 and 7.1.2-2 of TS
 * 31.102, the two of TS 31.103 clause 7.1.2); GBA_U is urdos/gba.h's (TS 33.220 v19.1 clause 5 and Annex G).
 */
#include <string.h>

#include "internal.h"
#include "urdos/aka.h"
#include "urdos/eap.h"
#include "urdos/bertlv.h"
#include "urdos/gba.h"
#include "urdos/hpsim.h"
#include "urdos/mask.h"
#include "urdos/lke.h"
#include "urdos/mbms.h"
#include "urdos/sqn.h"
#include "urdos/usat_pairing.h"

typedef enum {
    APP_OTHER = 0,
    APP_USIM,
    APP_ISIM,
    APP_HPSIM
} app_kind;

/* Services of EF UST (TS 31.102 v19.5 clause 4.2.8). */
#define SERVICE_GSM_ACCESS 27u
#define SERVICE_GSM_SECURITY_CONTEXT 38u
#define SERVICE_GBA 68u
#define SERVICE_LKE 76u
#define SERVICE_MBMS 69u
/* Services of EF IST (TS 31.103 v19 clause 4.2.7). */
#define ISIM_SERVICE_GBA 2u
#define ISIM_SERVICE_LKE 4u

/* The files of GBA_U: TS 31.102 v19.5 clauses 4.2.79 and 4.2.83, TS 31.103 v19 clauses 4.2.9, 4.2.10 and 4.2.2. */
#define USIM_FID_GBABP 0x6FD6u
#define USIM_FID_GBANL 0x6FDAu
#define ISIM_FID_GBABP 0x6FD5u
#define ISIM_FID_GBANL 0x6FD7u
#define ISIM_FID_IMPI 0x6F02u
/* EF eAKA (TS 31.102 v19.5 clause 4.2.114): byte 1 b1 "enhanced SQN calculation supported". TS 31.103 v19 has none. */
#define USIM_FID_EAKA 0x6F01u
#define EAKA_ENHANCED_SQN 0x01u
#define TAG_NAI 0x80u

#define TAG_SUCCESS 0xDBu
#define TAG_SYNC_FAILURE 0xDCu
/* TS 31.102 v19.5 clauses 7.1.2.3 and 7.1.2.4 (TS 31.103 v19 the same): the first octet of the data says the mode. */
#define TAG_GBA_BOOTSTRAPPING 0xDDu
#define TAG_GBA_NAF_DERIVATION 0xDEu
/*
 * The odd instruction: "encapsulated in BER-TLV objects structured using tag '73' for BER-TLV structured data and tag
 * '53' otherwise" (TS 31.102 v19.5 clause 7.1.2): '53' for MBMS (clause 7.1.2.5), '73' for Local Key Establishment
 * (clauses 7.1.2.6.1 and 7.1.2.6.2; TS 31.103 v19 clause 7.1.2.5).
 */
#define TAG_PLAIN_OBJECT 0x53u
#define TAG_BER_TLV_OBJECT 0x73u
/* TS 31.102 v19.5 clause 7.1.2.6, Table 3: the Local Key Establishment Control TLV and its modes. */
#define TAG_LKE_CONTROL 0x80u
#define LKE_KEY_DERIVATION 0x01u
#define LKE_KEY_AVAILABILITY 0x02u
#define TAG_LKE_KEY_IDENTIFIER 0xA0u
/* Table 4: the Counter Limit and the request MAC; Table 5: the response MAC. */
#define TAG_LKE_COUNTER_LIMIT 0x81u
#define TAG_LKE_MAC 0x82u
#define LKE_SUCCESSFUL 0xDBu
/* EF ICCID under the MF (TS 102 221 v18.4 clause 13.2): P2 of the KDF and a part of the MAC (TS 33.110 v19 Annex A.2). */
#define FID_ICCID 0x2FE2u

/*
 * TS 31.102 v19.5 clause 7.3.1, "in addition to the ones defined in TS 31.101": '98 66' "Authentication error, no memory
 * space available" (TS 31.103 has '98 62' and '98 64' only; the ISIM's GBA answers no room as '6F 00', see below).
 */
#define SW_NO_MEMORY_SPACE ((urdos_sw)0x9866u)
/* The same clause for MBMS: '98 65' "Authentication error, key freshness failure", '98 67' "Authentication
 * error, no memory space available in EFMUK" (TS 31.102 v19.5 clauses 7.1.1.6 and 7.1.1.8). */
#define SW_KEY_FRESHNESS ((urdos_sw)0x9865u)
#define SW_NO_MEMORY_MUK ((urdos_sw)0x9867u)

static app_kind kind_of(const urdos_card *card, urdos_node adf)
{
    switch (urdos_naa_of(card->fs, adf)) {
    case URDOS_NAA_USIM:
        return APP_USIM;
    case URDOS_NAA_ISIM:
        return APP_ISIM;
    case URDOS_NAA_HPSIM:
        return APP_HPSIM;
    case URDOS_NAA_OTHER:
    default:
        return APP_OTHER;
    }
}

/* "the current directory is the USIM ADF or any subdirectory under this ADF" */
static bool inside(const urdos_card *card, urdos_node adf)
{
    urdos_file_info info;
    urdos_node at = card->sel.df;
    unsigned depth;

    for (depth = 0u; depth <= card->fs->node_count; depth++) {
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

/* A service of a table of the application: EF UST of a USIM, EF IST of an ISIM; service 1 is b1 of the first byte. */
static bool table_service(const urdos_card *card, urdos_node adf, uint16_t table_fid, unsigned service)
{
    urdos_file_info info;
    urdos_node table = urdos_fs_child(card->fs, adf, table_fid);
    uint8_t byte;
    uint32_t at = (service - 1u) / 8u;

    if (table == URDOS_NODE_NONE || !urdos_fs_info(card->fs, table, &info) || info.kind != URDOS_FILE_EF_TRANSPARENT ||
        at >= info.size || !urdos_fs_read(card->fs, table, at, &byte, 1u)) {
        return false;
    }
    return (byte & (uint8_t)(1u << ((service - 1u) % 8u))) != 0u;
}

static bool service_available(const urdos_card *card, urdos_node adf, unsigned service)
{
    return table_service(card, adf, URDOS_FID_UST, service);
}

/*
 * "a successful PIN verification procedure has been performed": the application PIN of the
 * ADF, key reference '01' to '08' of Table 9.3 of TS 102 221. A disabled PIN asks for nothing
 * (clause 11.1.11.1), and an application that names none has none to verify.
 */
static bool user_verified(const urdos_card *card, urdos_node adf)
{
    uint8_t refs[URDOS_PIN_REFS_MAX];
    size_t count = urdos_fs_pin_refs(card->fs, adf, refs);
    size_t i;

    for (i = 0u; i < count; i++) {
        urdos_pin_info pin;
        urdos_pin index;

        if (refs[i] < 0x01u || refs[i] > 0x08u) {
            continue;
        }
        index = urdos_fs_pin_find(card->fs, URDOS_SECRET_PIN, refs[i], adf);
        if (index == URDOS_PIN_NONE || !urdos_fs_pin_info(card->fs, index, &pin)) {
            return false;
        }
        if ((pin.flags & URDOS_PIN_ENABLED) != 0u && !urdos_pin_is_verified(card, index)) {
            return false;
        }
    }
    return true;
}

/*
 * Whether the application runs the context: the card function the context needs (urdos/features.h), and the services
 * the clause of the context names. A context of the table whose function the card has but whose procedure this build
 * does not run (VGCS/VBS, HTTP Digest) is not supported either.
 */
static bool context_supported(const urdos_card *card, urdos_node adf, urdos_auth_context context)
{
    const urdos_auth_context_row *row = &urdos_auth_context_rows[context];

    if (row->function != 0u && (card->features->functions & row->function) == 0u) {
        return false;
    }
    switch (context) {
    case URDOS_AUTH_USIM_THREE_G:
    case URDOS_AUTH_ISIM_IMS_AKA:
        return true;
    case URDOS_AUTH_USIM_GSM:
        /* TS 31.102 v19.5 clause 7.1.1.2: "supported if Service n°38 is 'available'". */
        return service_available(card, adf, SERVICE_GSM_SECURITY_CONTEXT);
    case URDOS_AUTH_USIM_GBA:
        /* Clause 7.1.1.4: "supported if service n°68 is 'available'". */
        return service_available(card, adf, SERVICE_GBA);
    case URDOS_AUTH_ISIM_GBA:
        /* TS 31.103 v19 clause 7.1.1.2: "supported if service n°2 is 'available'". */
        return table_service(card, adf, URDOS_FID_IST, ISIM_SERVICE_GBA);
    case URDOS_AUTH_USIM_LKE:
        /* Clauses 7.1.1.11 and 7.1.1.12: "supported if service n°68 and service n°76 are 'available'". */
        return service_available(card, adf, SERVICE_GBA) && service_available(card, adf, SERVICE_LKE);
    case URDOS_AUTH_ISIM_LKE:
        /* TS 31.103 v19 clauses 7.1.1.5 and 7.1.1.6: services 2 and 4. */
        return table_service(card, adf, URDOS_FID_IST, ISIM_SERVICE_GBA) && table_service(card, adf, URDOS_FID_IST, ISIM_SERVICE_LKE);
    case URDOS_AUTH_USIM_VGCS_VBS:
        /* Clause 7.1.1.3: services 57 and 64 (VGCS) or 58 and 65 (VBS); A8_V and the V_Ki are TS 43.020's, not in the library. */
        return false;
    case URDOS_AUTH_ISIM_HTTP_DIGEST:
        /* TS 31.103 v19 clause 7.1.1.4: service 3; its computation is IETF RFC 2617's, not in the library. */
        return false;
    case URDOS_AUTH_USIM_MBMS:
        /* Clauses 7.1.1.6 to 7.1.1.10: "supported if service n°69 is 'available'" (TS 33.246 v19.0.0, urdos/mbms.h). */
        return service_available(card, adf, SERVICE_MBMS);
    case URDOS_AUTH_CONTEXT_COUNT:
    default:
        return false;
    }
}

static void put(urdos_response *resp, const uint8_t *data, uint8_t len)
{
    resp->buf[resp->len++] = len;
    memcpy(&resp->buf[resp->len], data, len);
    resp->len = (uint16_t)(resp->len + len);
}

/* The answer to an accepted challenge: 'DB', then RES, CK, IK and, for a USIM with service 27, Kc. */
static void put_success(const urdos_card *card, urdos_node adf, app_kind app, const urdos_aka_vector *vector, urdos_response *resp)
{
    uint8_t kc[URDOS_AKA_KC_LEN];

    resp->buf[resp->len++] = TAG_SUCCESS;
    put(resp, vector->res, vector->res_len);
    put(resp, vector->ck, sizeof(vector->ck));
    put(resp, vector->ik, sizeof(vector->ik));
    /* "RES, CK, IK, KC if Service n°27 is 'available'": a USIM only. */
    if (app == APP_USIM && service_available(card, adf, SERVICE_GSM_ACCESS)) {
        urdos_aka_c3(vector->ck, vector->ik, kc);
        put(resp, kc, sizeof(kc));
    }
    urdos_wipe(kc, sizeof(kc));
}

/* The answer in the GSM security context: SRES and Kc by the conversion functions (TS 31.102 clause 7.1.1.2). */
static void put_gsm(const urdos_aka_vector *vector, urdos_response *resp)
{
    uint8_t sres[URDOS_AKA_SRES_LEN];
    uint8_t kc[URDOS_AKA_KC_LEN];

    urdos_aka_c2(vector->res, vector->res_len, sres);
    urdos_aka_c3(vector->ck, vector->ik, kc);
    put(resp, sres, sizeof(sres));
    put(resp, kc, sizeof(kc));
    urdos_wipe(sres, sizeof(sres));
    urdos_wipe(kc, sizeof(kc));
}

/*
 * TCA v3.4.1 clause 8.4.2, authCounterMax: "the accumulated number of Authenticate Commands for
 * all the NAA over the complete lifetime of the Profile ... Once the actual number of
 * Authenticate commands reaches the defined value the command should fail and return '6F00'".
 * The object holds the limit and the count, three bytes each; a profile without one is not counted.
 * The odd instruction counts once per operation, at the block that runs it.
 */
static urdos_sw count_command(urdos_card *card)
{
    urdos_object object = urdos_fs_object_find(card->fs, URDOS_OBJECT_AUTH_COUNT, urdos_fs_mf(card->fs));
    uint8_t raw[6];
    uint32_t limit;
    uint32_t count;

    if (object == URDOS_OBJECT_NONE) {
        return URDOS_SW_OK;
    }
    if (!urdos_fs_object_read(card->fs, object, raw, sizeof(raw))) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    limit = ((uint32_t)raw[0] << 16) | ((uint32_t)raw[1] << 8) | raw[2];
    count = ((uint32_t)raw[3] << 16) | ((uint32_t)raw[4] << 8) | raw[5];
    if (count >= limit) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    count++;
    raw[3] = (uint8_t)(count >> 16);
    raw[4] = (uint8_t)(count >> 8);
    raw[5] = (uint8_t)count;
    return urdos_fs_object_write(card->fs, object, 3u, &raw[3], 3u) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

/*
 * The masks of a run come from the card's random numbers, inside the command (urdos/mask.h). The first draw of
 * a card session writes the next seed; what that refusal answered is kept, so that a store that refuses gives
 * the run's answer for a store that refuses (6581), as the entry of an accepted number does, and not 6F00.
 */
typedef struct {
    urdos_card *card;
    urdos_sw sw;
} mask_context;

static bool mask_random(void *context, uint8_t *out, size_t len)
{
    mask_context *mask = context;
    urdos_sw sw = urdos_card_random(mask->card, out, len);

    if (sw != URDOS_SW_OK && mask->sw == URDOS_SW_OK) {
        mask->sw = sw;
    }
    return sw == URDOS_SW_OK;
}

/*
 * One run of the application's algorithm: Milenage or Tuak with the sequence numbers of the profile, or the USIM test
 * algorithm. Without `autn` RES, CK and IK of RAND alone (the GSM context, and IK before a GBA run); with it the
 * challenge and its token, the entry of an accepted number written before the answer is.
 */
static urdos_sw aka_compute(urdos_card *card, const urdos_aka_binding *binding, uint8_t run_flags, const uint8_t rand[URDOS_AKA_RAND_LEN],
                            const uint8_t *autn, urdos_aka_vector *vector, urdos_aka_result *result)
{
    const urdos_object_info *info = &binding->info;
    uint8_t parameters[URDOS_AKA_MILENAGE_SIZE]; /* the larger of the two */
    uint8_t array[URDOS_SQN_ARRAY];
    uint8_t entry[URDOS_SQN_LEN];
    uint8_t index = 0u;
    uint16_t rules_at = 0u;
    bool tuak = info->variant == URDOS_AKA_TUAK;
    uint8_t res_len;
    urdos_sw sw = URDOS_SW_OK;
    mask_context mask = { card, URDOS_SW_OK };
    urdos_mask_saved outer = { NULL, NULL };
    bool armed = false;

    *result = URDOS_AKA_UNUSABLE;
    if ((info->variant == URDOS_AKA_MILENAGE && info->size == URDOS_AKA_MILENAGE_SIZE) ||
        (info->variant == URDOS_AKA_TUAK && info->size == URDOS_AKA_TUAK_SIZE)) {
        if (binding->numbers == URDOS_OBJECT_NONE || info->size > sizeof(parameters) ||
            !urdos_fs_object_read(card->fs, binding->key, parameters, info->size) ||
            !urdos_fs_object_read(card->fs, binding->numbers, array, sizeof(array))) {
            urdos_wipe(parameters, sizeof(parameters));
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        /* A mapped application runs the key of another with the rules of its own object. */
        if (binding->mapped && urdos_aka_rules_at(info->variant, &rules_at)) {
            memcpy(&parameters[rules_at], binding->rules, URDOS_AKA_RULES_LEN);
        }
        /*
         * SGP.25 v2.1 clause 6.1.6 FPT_EMS.1, urdos/mask.h: K and OPc go into the masked AES or Keccak under masks
         * drawn in this command from the card's random numbers; a draw that fails makes the run unusable (6F00).
         */
        if (urdos_mask_enabled()) {
            /* The command frame's source given back after the run (urdos_mask_push). */
            urdos_mask_push(mask_random, &mask, &outer);
            armed = true;
        }
        if (autn == NULL) {
            bool derived = tuak ? urdos_aka_tuak_derive(info->options, parameters, rand, vector) : urdos_aka_milenage_derive(parameters, rand, vector);

            *result = derived ? URDOS_AKA_ACCEPTED : URDOS_AKA_UNUSABLE;
        } else {
            *result = tuak ? urdos_aka_tuak_run(run_flags, info->options, parameters, array, rand, autn, vector, &index, entry)
                           : urdos_aka_milenage_run(run_flags, parameters, array, rand, autn, vector, &index, entry);
            /* TS 33.102 Annex C.2.2 (a): "shall set SEQMS(i) to SEQ". Not stored, no answer. */
            if (*result == URDOS_AKA_ACCEPTED &&
                !urdos_fs_object_write(card->fs, binding->numbers, (uint16_t)((uint16_t)index * URDOS_SQN_LEN), entry, sizeof(entry))) {
                sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
        }
        if (armed) {
            urdos_mask_pop(&outer);
        }
        urdos_wipe(parameters, sizeof(parameters));
        if (*result == URDOS_AKA_UNUSABLE && mask.sw != URDOS_SW_OK && mask.sw != URDOS_SW_TECHNICAL_PROBLEM) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM; /* *result stays unusable; the callers act on the status word alone */
        }
        return (*result == URDOS_AKA_UNUSABLE) ? URDOS_SW_TECHNICAL_PROBLEM : sw;
    }
    res_len = urdos_aka_res_len(info->variant, info->options);
    if (info->variant != URDOS_AKA_USIM_TEST || info->size != URDOS_AKA_KEY_LEN || res_len == 0u ||
        !urdos_fs_object_read(card->fs, binding->key, parameters, URDOS_AKA_KEY_LEN)) {
        /* The image holds parameters this build cannot run: nothing a terminal can put right. */
        urdos_wipe(parameters, sizeof(parameters));
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (autn == NULL) {
        /* TS 31.102 clause 7.1.1.2: RES, CK and IK, then SRES and Kc by the conversion functions. */
        urdos_aka_test_derive(parameters, res_len, rand, vector);
        *result = URDOS_AKA_ACCEPTED;
    } else {
        *result = urdos_aka_test_run(parameters, res_len, rand, autn, vector);
    }
    urdos_wipe(parameters, sizeof(parameters));
    return URDOS_SW_OK;
}

/*
 * What the USIM's files ask of a run with a token: EF eAKA with b1 of byte 1 set makes AUTS SQN_MS xor f5**K(RAND,
 * MAC-S) (TS 31.102 v19.5 clauses 4.2.114 and 7.1.1.1; "internal to the USIM", so its access conditions do not apply
 * to the card's own read). The GBA bootstrapping's AUTS "is computed as in UMTS security context" (clause 7.1.1.4). An
 * ISIM has no such file (TS 31.103 v19 clause 7.1.1.1 keeps f5*), nor has a USIM test algorithm any AUTS.
 */
static uint8_t run_flags_of(const urdos_card *card, urdos_node adf, app_kind app)
{
    uint8_t byte = 0u;
    urdos_node ef;

    if (!URDOS_HAS_EAKA || app != APP_USIM) {
        return 0u;
    }
    ef = urdos_fs_child(card->fs, adf, USIM_FID_EAKA);
    if (ef == URDOS_NODE_NONE || !urdos_fs_read(card->fs, ef, 0u, &byte, 1u)) {
        return 0u;
    }
    return ((byte & EAKA_ENHANCED_SQN) != 0u) ? URDOS_AKA_RUN_ENHANCED_SQN : 0u;
}

/* The result of a run with a token, as the command answers it: 'DB' and what `success` puts, 'DC' and AUTS, '98 62'. */
static urdos_sw answer_run(urdos_aka_result result, const urdos_aka_vector *vector, urdos_response *resp)
{
    switch (result) {
    case URDOS_AKA_SYNC_FAILURE:
        resp->buf[resp->len++] = TAG_SYNC_FAILURE;
        put(resp, vector->auts, sizeof(vector->auts));
        return URDOS_SW_OK;
    case URDOS_AKA_MAC_FAILURE:
        return URDOS_SW_AUTHENTICATION_ERROR;
    case URDOS_AKA_ACCEPTED:
        return URDOS_SW_OK;
    case URDOS_AKA_UNUSABLE:
    default:
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
}

/*
 * GBA_U, bootstrapping mode (TS 31.102 v19.5 clause 7.1.1.4, TS 31.103 v19 clause 7.1.1.2): IK = f4K(RAND) first, "MAC
 * (by performing the MAC modification function described in TS 33.220)", then AUTN with that MAC checked "as in UMTS
 * security context". Accepted: Ks kept and RAND in EF GBABP, "RES is included in the command response after flipping
 * the least significant bit".
 */
static urdos_sw gba_bootstrap(urdos_card *card, urdos_node adf, app_kind app, const urdos_aka_binding *binding, const uint8_t *data,
                              urdos_response *resp)
{
    const uint8_t *rand = &data[2];
    urdos_node gbabp = urdos_fs_child(card->fs, adf, (app == APP_USIM) ? USIM_FID_GBABP : ISIM_FID_GBABP);
    uint8_t autn[URDOS_AKA_AUTN_LEN];
    urdos_aka_vector vector;
    urdos_aka_result result;
    urdos_gba_result kept;
    urdos_sw sw;

    switch (urdos_gba_ready(card->fs, adf, gbabp)) {
    case URDOS_GBA_OK:
        break;
    case URDOS_GBA_NO_FILES:
        /* Service 68 (2): EF GBABP "shall be present". */
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    case URDOS_GBA_NO_ROOM:
        return (app == APP_USIM) ? SW_NO_MEMORY_SPACE : URDOS_SW_TECHNICAL_PROBLEM;
    case URDOS_GBA_NO_KEY:
    case URDOS_GBA_STORAGE:
    default:
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    memcpy(autn, &data[3u + URDOS_AKA_RAND_LEN], sizeof(autn));
    sw = aka_compute(card, binding, 0u, rand, NULL, &vector, &result);
    /* AUTN* = SQN XOR AK || AMF || MAC* (TS 33.220 v19.1 clause 5.3.2 step 3): the MAC is its last eight octets. */
    if (sw == URDOS_SW_OK && !urdos_gba_mac(vector.ik, &autn[8], &autn[8])) {
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_wipe(&vector, sizeof(vector));
    if (sw == URDOS_SW_OK) {
        sw = aka_compute(card, binding, run_flags_of(card, adf, app), rand, autn, &vector, &result);
    }
    if (sw == URDOS_SW_OK) {
        sw = answer_run(result, &vector, resp);
    }
    if (sw == URDOS_SW_OK && result == URDOS_AKA_ACCEPTED) {
        kept = urdos_gba_bootstrapped(card->fs, adf, gbabp, vector.ck, vector.ik, rand);
        if (kept != URDOS_GBA_OK) {
            sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
        } else {
            vector.res[vector.res_len - 1u] ^= 0x01u;
            resp->buf[resp->len++] = TAG_SUCCESS;
            put(resp, vector.res, vector.res_len);
        }
    }
    urdos_wipe(&vector, sizeof(vector));
    urdos_wipe(autn, sizeof(autn));
    return sw;
}

/* The IMPI of an ISIM: EF IMPI, a NAI TLV data object (TS 31.103 v19 clause 4.2.2). False when it does not read. */
static bool isim_impi(const urdos_card *card, urdos_node adf, uint8_t out[255], size_t *len)
{
    urdos_node ef = urdos_fs_child(card->fs, adf, ISIM_FID_IMPI);
    urdos_file_info info;
    uint8_t head[3];
    size_t value_len = 0u;
    size_t at;

    if (ef == URDOS_NODE_NONE || !urdos_fs_info(card->fs, ef, &info) || info.kind != URDOS_FILE_EF_TRANSPARENT || info.size < 2u ||
        !urdos_fs_read(card->fs, ef, 0u, head, (info.size < 3u) ? 2u : 3u) || head[0] != TAG_NAI) {
        return false;
    }
    at = urdos_gba_tlv_length(&head[1], (info.size < 3u) ? 1u : 2u, &value_len);
    if (at == 0u || value_len == 0u || 1u + at + value_len > info.size || !urdos_fs_read(card->fs, ef, (uint32_t)(1u + at), out, value_len)) {
        return false;
    }
    *len = value_len;
    return true;
}

/*
 * GBA_U, NAF derivation mode (TS 31.102 v19.5 clause 7.1.1.5, TS 31.103 v19 clause 7.1.1.3): Ks_ext_NAF answered,
 * Ks_int_NAF kept with EF GBANL. A USIM is given the IMPI; an ISIM takes "the IMPI value from EF IMPI".
 */
static urdos_sw gba_naf(urdos_card *card, urdos_node adf, app_kind app, const urdos_command *cmd, urdos_response *resp)
{
    uint8_t ks_ext[URDOS_GBA_NAF_KEY_LEN];
    uint8_t impi_file[255];
    const uint8_t *naf_id = &cmd->data[2];
    size_t naf_id_len = cmd->data[1];
    const uint8_t *impi;
    size_t impi_len;
    urdos_gba_result result;

    if (app == APP_USIM) {
        impi = &cmd->data[3u + naf_id_len];
        impi_len = cmd->data[2u + naf_id_len];
    } else if (isim_impi(card, adf, impi_file, &impi_len)) {
        impi = impi_file;
    } else {
        /* EF IMPI is mandatory (TS 31.103 v19 clause 4.2.2): a file that does not read is no configuration to derive with. */
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    result = urdos_gba_naf(card->fs, adf, urdos_fs_child(card->fs, adf, (app == APP_USIM) ? USIM_FID_GBABP : ISIM_FID_GBABP),
                           urdos_fs_child(card->fs, adf, (app == APP_USIM) ? USIM_FID_GBANL : ISIM_FID_GBANL), naf_id, naf_id_len, impi, impi_len,
                           ks_ext);
    if (result == URDOS_GBA_OK) {
        resp->buf[resp->len++] = TAG_SUCCESS;
        put(resp, ks_ext, sizeof(ks_ext));
    }
    urdos_wipe(ks_ext, sizeof(ks_ext));
    urdos_wipe(impi_file, sizeof(impi_file));
    switch (result) {
    case URDOS_GBA_OK:
        return URDOS_SW_OK;
    case URDOS_GBA_NO_KEY:
        /* "If no key material is available this is considered as a GBA Bootstrapping failure ... '6985'". */
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    case URDOS_GBA_NO_FILES:
        /* EF GBABP and EF GBANL: "If service n°68 is 'available', this file shall be present" (clauses 4.2.79, 4.2.83). */
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    case URDOS_GBA_NO_ROOM:
        return (app == APP_USIM) ? SW_NO_MEMORY_SPACE : URDOS_SW_TECHNICAL_PROBLEM;
    case URDOS_GBA_STORAGE:
    default:
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
}

/* The data of a GBA context: 'DD' L1 RAND L2 AUTN; 'DE' L1 NAF_ID, then for a USIM L2 IMPI. Nothing else. */
static bool gba_data_shaped(const urdos_command *cmd, app_kind app)
{
    const uint8_t *d = cmd->data;
    uint16_t n = cmd->data_len;

    if (n >= 1u && d[0] == TAG_GBA_BOOTSTRAPPING) {
        return n == 3u + URDOS_AKA_RAND_LEN + URDOS_AKA_AUTN_LEN && d[1] == URDOS_AKA_RAND_LEN && d[2u + URDOS_AKA_RAND_LEN] == URDOS_AKA_AUTN_LEN;
    }
    if (n >= 2u && d[0] == TAG_GBA_NAF_DERIVATION && d[1] != 0u) {
        if (app == APP_ISIM) {
            return n == 2u + d[1];
        }
        return n > 2u + d[1] && d[2u + d[1]] != 0u && n == 3u + d[1] + d[2u + d[1]];
    }
    return false;
}

/* The conditions both instructions ask first: a USIM or an ISIM selected and the current directory in it (clause 7.1.1). */
static urdos_sw application_in_use(const urdos_card *card, urdos_node *adf, app_kind *app)
{
    *adf = card->sel.adf;
    /* "shall not be executable unless the USIM application has been selected and activated" */
    if (!urdos_card_has_files(card) || *adf == URDOS_NODE_NONE || !inside(card, *adf)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    *app = kind_of(card, *adf);
    if (*app == APP_OTHER) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Service 102: "The UICC shall respond to any AUTHENTICATE command with error status words SW1 SW2 = '69 85'" until paired (TS 31.102 v19.5 clause 5.4.13). */
    return (*app == APP_USIM && !urdos_usat_pairing_allows(card, *adf)) ? URDOS_SW_CONDITIONS_NOT_SATISFIED : URDOS_SW_OK;
}

urdos_sw urdos_cmd_authenticate(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_node adf;
    urdos_aka_binding binding;
    urdos_aka_vector vector;
    urdos_aka_result result;
    urdos_auth_context context;
    app_kind app = APP_OTHER;
    urdos_sw sw;

    urdos_node eap_df;
    uint8_t eap_type;

    /*
     * STAND-IN: in a DF EAP the command is TS 102 310 v9.1's EAP Authenticate ("the current
     * directory is a DFEAP corresponding to a specific EAP method", clause 6.1.1), core/src/eap.c.
     */
    if (urdos_eap_df_current(card, &eap_df, &eap_type)) {
        return urdos_eap_authenticate(card, cmd, resp);
    }
    /* P1 '00': no information on the algorithm. P2: specific reference data, b7 to b4 zero, a context. */
    if (cmd->p1 != 0u || (cmd->p2 & 0xF8u) != 0x80u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    sw = application_in_use(card, &adf, &app);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (app == APP_HPSIM) {
        /*
         * TS 31.104 v19.0.0 clause 7.1.2: "001 AKA ... All other codings are RFU", its column (clause 7.1.3.2) without
         * '98 64'. The AKA context is computed as the USIM's 3G one, with no Kc (put_success: a USIM's only).
         */
        if (!urdos_hpsim_context(cmd->p2)) {
            return URDOS_SW_INCORRECT_P1P2;
        }
        context = URDOS_AUTH_USIM_THREE_G;
    } else {
        context = urdos_auth_context_of(app == APP_ISIM, false, cmd->p2);
    }
    if (context == URDOS_AUTH_CONTEXT_COUNT) {
        /* "All other codings are RFU": for an ISIM '000' is "Reserved", and the odd instruction's contexts are the odd one's. */
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (!context_supported(card, adf, context)) {
        return URDOS_SW_AUTH_CONTEXT_NOT_SUPPORTED;
    }
    /* The data field: a length and RAND, and in a 3G context a length and AUTN; a GBA context's tag and its fields. */
    if (context == URDOS_AUTH_USIM_GBA || context == URDOS_AUTH_ISIM_GBA) {
        if (!gba_data_shaped(cmd, app)) {
            return URDOS_SW_WRONG_LENGTH;
        }
    } else if (context != URDOS_AUTH_USIM_GSM) {
        if (cmd->data_len != 2u + URDOS_AKA_RAND_LEN + URDOS_AKA_AUTN_LEN || cmd->data[0] != URDOS_AKA_RAND_LEN ||
            cmd->data[1u + URDOS_AKA_RAND_LEN] != URDOS_AKA_AUTN_LEN) {
            return URDOS_SW_WRONG_LENGTH;
        }
    } else if (cmd->data_len != 1u + URDOS_AKA_RAND_LEN || cmd->data[0] != URDOS_AKA_RAND_LEN) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (!user_verified(card, adf)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* NAF derivation runs no algorithm of the application: its keys come from the bootstrapping before. */
    if ((context == URDOS_AUTH_USIM_GBA || context == URDOS_AUTH_ISIM_GBA) && cmd->data[0] == TAG_GBA_NAF_DERIVATION) {
        sw = count_command(card);
        return (sw != URDOS_SW_OK) ? sw : gba_naf(card, adf, app, cmd, resp);
    }
    if (urdos_fs_object_find(card->fs, URDOS_OBJECT_AKA, adf) == URDOS_OBJECT_NONE) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    sw = count_command(card);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* The parameters are the application's own or, through a mapping, those of another (TCA v3.4.1 clause 8.4.2). */
    if (!urdos_aka_resolve(card->fs, adf, &binding)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (context == URDOS_AUTH_USIM_GBA || context == URDOS_AUTH_ISIM_GBA) {
        return gba_bootstrap(card, adf, app, &binding, cmd->data, resp);
    }
    if (context == URDOS_AUTH_USIM_GSM) {
        sw = aka_compute(card, &binding, 0u, &cmd->data[1], NULL, &vector, &result);
        if (sw == URDOS_SW_OK) {
            put_gsm(&vector, resp);
        }
    } else {
        sw = aka_compute(card, &binding, run_flags_of(card, adf, app), &cmd->data[1], &cmd->data[2u + URDOS_AKA_RAND_LEN], &vector, &result);
        if (sw == URDOS_SW_OK) {
            sw = answer_run(result, &vector, resp);
        }
        if (sw == URDOS_SW_OK && result == URDOS_AKA_ACCEPTED) {
            put_success(card, adf, app, &vector, resp);
        }
    }
    urdos_wipe(&vector, sizeof(vector));
    return sw;
}

/*
 * ---- the odd instruction (TS 102 221 v18.4 clause 11.1.16, TS 31.102 v19.5 Table 7.1.2-2, TS 31.103 v19 Table 1) ----
 */

/* The tag a context's object has. */
static uint8_t object_tag(urdos_auth_context context)
{
    return (context == URDOS_AUTH_USIM_MBMS) ? TAG_PLAIN_OBJECT : TAG_BER_TLV_OBJECT;
}

/* A primitive TLV of `tag` at value[*at] of exactly `want` octets (0: any), *at past it. */
static bool lke_take(const uint8_t *value, uint16_t len, size_t *at, uint8_t tag, size_t want, const uint8_t **out, size_t *out_len)
{
    uint32_t l = 0u;
    size_t head;

    if (*at + 2u > len || value[*at] != tag) {
        return false;
    }
    head = urdos_bertlv_length_parse(&value[*at + 1u], (size_t)len - *at - 1u, &l);
    if (head == 0u || (size_t)l > (size_t)len - *at - 1u - head || (want != 0u && l != want)) {
        return false;
    }
    *out = &value[*at + 1u + head];
    *out_len = l;
    *at += 1u + head + l;
    return true;
}

/*
 * Local Key Establishment (TS 31.102 v19.5 clauses 7.1.1.11, 7.1.1.12, 7.1.2.6 with Tables 3 to 7; TS
 * 31.103 v19 clauses 7.1.1.5, 7.1.1.6, 7.1.2.5 the same for the ISIM). The object's value: the Control
 * TLV '80' with the mode, then for Key Derivation the Counter Limit '81' (16 octets, TS 33.110 v19 clause
 * 4.4.6), the request MAC '82' (16 octets, clause 4.5.2 step 11) and the Key Identifier 'A0', for Key
 * Availability Check the Key Identifier alone; nothing after. The response goes into the chain: '73' with
 * '80 01 DB' (and '82 10' and the response MAC after a derivation). A field that is not as the tables
 * have it is '67 00'. No local policy can be given to this card (no element of the profile format carries
 * one), so the '69 85' of an association "not authorized by the local UICC policy" is never answered.
 */
static urdos_sw run_lke(urdos_card *card, urdos_node adf, app_kind app, urdos_auth_chain *chain, const uint8_t *value, uint16_t len)
{
    const uint8_t *control;
    const uint8_t *counter_limit = NULL;
    const uint8_t *request_mac = NULL;
    const uint8_t *key_id;
    size_t control_len = 0u;
    size_t n = 0u;
    size_t key_len = 0u;
    size_t at = 0u;
    urdos_lke_identifier id;
    uint8_t cl[URDOS_LKE_COUNTER_LIMIT_LEN];
    uint8_t mac[URDOS_LKE_MAC_LEN];
    uint8_t response_mac[URDOS_LKE_MAC_LEN];
    uint8_t iccid[URDOS_LKE_ICCID_MAX];
    urdos_file_info info;
    urdos_node ef;
    urdos_lke_result result;
    uint16_t out;

    if (!lke_take(value, len, &at, TAG_LKE_CONTROL, 1u, &control, &control_len) ||
        (control[0] != LKE_KEY_DERIVATION && control[0] != LKE_KEY_AVAILABILITY)) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (control[0] == LKE_KEY_DERIVATION &&
        (!lke_take(value, len, &at, TAG_LKE_COUNTER_LIMIT, URDOS_LKE_COUNTER_LIMIT_LEN, &counter_limit, &n) ||
         !lke_take(value, len, &at, TAG_LKE_MAC, URDOS_LKE_MAC_LEN, &request_mac, &n))) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (!lke_take(value, len, &at, TAG_LKE_KEY_IDENTIFIER, 0u, &key_id, &key_len) || at != len ||
        !urdos_lke_identifier_parse(key_id, key_len, &id)) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (control[0] == LKE_KEY_AVAILABILITY) {
        result = urdos_lke_available(card->fs, adf, &id);
        if (result != URDOS_LKE_OK) {
            return (result == URDOS_LKE_NO_KEY) ? URDOS_SW_REFERENCED_DATA_NOT_FOUND : URDOS_SW_TECHNICAL_PROBLEM;
        }
        /* Table 7: '73' 03 '80 01 DB'. */
        chain->buf[0] = TAG_BER_TLV_OBJECT;
        chain->buf[1] = 3u;
        chain->buf[2] = TAG_LKE_CONTROL;
        chain->buf[3] = 1u;
        chain->buf[4] = LKE_SUCCESSFUL;
        urdos_auth_chain_respond(chain, 5u);
        return URDOS_SW_OK;
    }
    /* The ICCID as EF ICCID holds it; the chain's buffer, which the values point into, is taken apart before it is written. */
    ef = urdos_fs_child(card->fs, urdos_fs_mf(card->fs), FID_ICCID);
    if (ef == URDOS_NODE_NONE || !urdos_fs_info(card->fs, ef, &info) || info.kind != URDOS_FILE_EF_TRANSPARENT || info.size == 0u ||
        info.size > sizeof(iccid) || !urdos_fs_read(card->fs, ef, 0u, iccid, info.size)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    memcpy(cl, counter_limit, sizeof(cl));
    memcpy(mac, request_mac, sizeof(mac));
    result = urdos_lke_derive(card->fs, adf, urdos_fs_child(card->fs, adf, (app == APP_USIM) ? USIM_FID_GBANL : ISIM_FID_GBANL), iccid,
                              info.size, &id, cl, mac, response_mac);
    switch (result) {
    case URDOS_LKE_OK:
        break;
    case URDOS_LKE_NO_KEY:
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    case URDOS_LKE_BAD_MAC:
        return URDOS_SW_AUTHENTICATION_ERROR;
    case URDOS_LKE_NO_ROOM:
        return (app == APP_USIM) ? SW_NO_MEMORY_SPACE : URDOS_SW_TECHNICAL_PROBLEM;
    case URDOS_LKE_STORAGE:
    default:
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    /* Table 5: '73' 15 '80 01 DB' '82 10' and the response MAC. */
    out = 0u;
    chain->buf[out++] = TAG_BER_TLV_OBJECT;
    chain->buf[out++] = (uint8_t)(3u + 2u + URDOS_LKE_MAC_LEN);
    chain->buf[out++] = TAG_LKE_CONTROL;
    chain->buf[out++] = 1u;
    chain->buf[out++] = LKE_SUCCESSFUL;
    chain->buf[out++] = TAG_LKE_MAC;
    chain->buf[out++] = (uint8_t)URDOS_LKE_MAC_LEN;
    memcpy(&chain->buf[out], response_mac, URDOS_LKE_MAC_LEN);
    out = (uint16_t)(out + URDOS_LKE_MAC_LEN);
    urdos_wipe(response_mac, sizeof(response_mac));
    urdos_auth_chain_respond(chain, out);
    return URDOS_SW_OK;
}

/*
 * MBMS (TS 31.102 v19.5 clauses 7.1.1.6 to 7.1.1.10 and 7.1.2.5): the value of '53' is the MBMS Security Context
 * Mode and the MIKEY message, or the Key Domain ID and Key Group part, or the MUK ID TLV (urdos/mbms.h). The
 * response goes into the chain: '53' with "Successful MBMS operation" 'DB' and the MIKEY verification message or
 * MTK || Salt after it, or "53 01 DB" alone. A mode the coding does not have, or data not as the mode's, is '67
 * 00'; EF MSK or EF MUK missing, which service 69 says "shall be present" (clauses 4.2.80, 4.2.81), '6F 00'.
 */
static urdos_sw run_mbms(urdos_card *card, urdos_node adf, urdos_auth_chain *chain, const uint8_t *value, uint16_t len)
{
    /* The answer's own data is built behind the longest head of '53' (tag, '82' and two length octets, 'DB'), then moved. */
    enum { HEAD_MAX = 5u };
    urdos_mbms_files files;
    urdos_mbms_result result = URDOS_MBMS_MALFORMED;
    size_t got = 0u;
    size_t head;
    uint16_t out;

    files.fs = card->fs;
    files.adf = adf;
    files.msk = urdos_fs_child(card->fs, adf, URDOS_MBMS_FID_MSK);
    files.muk = urdos_fs_child(card->fs, adf, URDOS_MBMS_FID_MUK);
    files.gbabp = urdos_fs_child(card->fs, adf, USIM_FID_GBABP);
    files.gbanl = urdos_fs_child(card->fs, adf, USIM_FID_GBANL);
    if (len == 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (files.msk == URDOS_NODE_NONE || files.muk == URDOS_NODE_NONE) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    switch (value[0]) {
    case URDOS_MBMS_MSK_UPDATE:
        result = urdos_mbms_msk_update(&files, &value[1], (size_t)len - 1u, &chain->buf[HEAD_MAX], sizeof(chain->buf) - HEAD_MAX, &got);
        break;
    case URDOS_MBMS_MTK_GENERATION:
        result = urdos_mbms_mtk_generate(&files, &value[1], (size_t)len - 1u, &chain->buf[HEAD_MAX], sizeof(chain->buf) - HEAD_MAX, &got);
        break;
    case URDOS_MBMS_MSK_DELETION:
        result = urdos_mbms_msk_delete(&files, &value[1], (size_t)len - 1u);
        break;
    case URDOS_MBMS_MUK_DELETION:
        result = urdos_mbms_muk_delete(&files, &value[1], (size_t)len - 1u);
        break;
    default:
        break;
    }
    switch (result) {
    case URDOS_MBMS_OK:
        break;
    case URDOS_MBMS_MALFORMED:
        return URDOS_SW_WRONG_LENGTH;
    case URDOS_MBMS_CONDITIONS:
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    case URDOS_MBMS_NOT_FOUND:
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    case URDOS_MBMS_BAD_MAC:
        return URDOS_SW_AUTHENTICATION_ERROR;
    case URDOS_MBMS_FRESHNESS:
        return SW_KEY_FRESHNESS;
    case URDOS_MBMS_NO_ROOM_MSK:
        return SW_NO_MEMORY_SPACE;
    case URDOS_MBMS_NO_ROOM_MUK:
        return SW_NO_MEMORY_MUK;
    case URDOS_MBMS_STORAGE:
    default:
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    /* '53', its length "as defined in TS 31.101 for BER-TLV data object", 'DB', then what the mode gives. */
    head = 1u + urdos_bertlv_length_octets((uint32_t)(1u + got)) + 1u;
    out = 0u;
    chain->buf[out++] = TAG_PLAIN_OBJECT;
    out = (uint16_t)(out + urdos_bertlv_length_put((uint32_t)(1u + got), &chain->buf[out]));
    chain->buf[out++] = TAG_SUCCESS;
    if (got != 0u) {
        memmove(&chain->buf[head], &chain->buf[HEAD_MAX], got);
        urdos_wipe(&chain->buf[head + got], HEAD_MAX - head);
    }
    urdos_auth_chain_respond(chain, (uint16_t)(head + got));
    return URDOS_SW_OK;
}

urdos_sw urdos_cmd_authenticate_odd(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_auth_chain *chain = &card->auth_chain;
    uint8_t block = (uint8_t)(cmd->p1 & URDOS_AUTH_BLOCK_MASK);
    urdos_auth_context context;
    urdos_node adf;
    app_kind app = APP_OTHER;
    uint16_t at = 0u;
    uint16_t len = 0u;
    urdos_sw sw;

    /*
     * TS 31.104 v19.0.0 clause 7.1.2, "Editor's note : HPSIM does not need to support ODD
     * instruction code": with the HPSIM the current application the instruction is not one it has.
     */
    if (urdos_card_has_files(card) && card->sel.adf != URDOS_NODE_NONE && kind_of(card, card->sel.adf) == APP_HPSIM) {
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    /* Table 11.18a: b5 to b1 "Reserved for information on the algorithm", which no context here has; b8 to b6 one of six. */
    if ((cmd->p1 & 0x1Fu) != 0u ||
        (block != URDOS_AUTH_FIRST_DATA && block != URDOS_AUTH_NEXT_DATA && block != URDOS_AUTH_AGAIN_DATA && block != URDOS_AUTH_FIRST_RESPONSE &&
         block != URDOS_AUTH_NEXT_RESPONSE && block != URDOS_AUTH_AGAIN_RESPONSE)) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* P2 as for the even code: specific reference data, b7 to b4 zero. */
    if ((cmd->p2 & 0xF8u) != 0x80u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    sw = application_in_use(card, &adf, &app);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    context = urdos_auth_context_of(app == APP_ISIM, true, cmd->p2);
    if (context == URDOS_AUTH_CONTEXT_COUNT) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (!context_supported(card, adf, context)) {
        return URDOS_SW_AUTH_CONTEXT_NOT_SUPPORTED;
    }
    if (!user_verified(card, adf)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    if ((block & 0x20u) == 0u) {
        /* "with a maximum size of 255 bytes each": Lc is one octet. */
        if (cmd->data_len == 0u) {
            return URDOS_SW_WRONG_LENGTH;
        }
        switch (urdos_auth_chain_take(chain, block, card->channel, adf, cmd->p2, object_tag(context), cmd->data, cmd->data_len)) {
        case URDOS_AUTH_CHAIN_MORE:
            return URDOS_SW_WARN_MORE_EXPECTED;
        case URDOS_AUTH_CHAIN_WHOLE:
            return URDOS_SW_WARN_RESPONSE_AVAILABLE;
        case URDOS_AUTH_CHAIN_BAD:
            return URDOS_SW_WRONG_LENGTH;
        case URDOS_AUTH_CHAIN_REFUSED:
        default:
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    /* "When the UICC receives this first AUTHENTICATE APDU with P1 indicating 'First block of authentication response data', it shall perform the command" */
    if (block == URDOS_AUTH_FIRST_RESPONSE && chain->state == URDOS_AUTH_CHAIN_TAKEN && chain->channel == card->channel && chain->adf == adf &&
        chain->p2 == cmd->p2) {
        const uint8_t *value;
        uint16_t value_len;

        if (!urdos_auth_chain_value(chain, &value, &value_len)) {
            urdos_auth_chain_clear(chain);
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        sw = count_command(card);
        if (sw == URDOS_SW_OK) {
            sw = (context == URDOS_AUTH_USIM_LKE || context == URDOS_AUTH_ISIM_LKE) ? run_lke(card, adf, app, chain, value, value_len)
                 : (context == URDOS_AUTH_USIM_MBMS)                                ? run_mbms(card, adf, chain, value, value_len)
                                                                                   : URDOS_SW_AUTH_CONTEXT_NOT_SUPPORTED;
        }
        /* A context that ends in a status word ends the chain with it; one with a response gives its first block below. */
        if (sw != URDOS_SW_OK || chain->state != URDOS_AUTH_CHAIN_GIVING) {
            urdos_auth_chain_clear(chain);
            return (sw == URDOS_SW_OK) ? URDOS_SW_TECHNICAL_PROBLEM : sw;
        }
    }
    switch (urdos_auth_chain_give(chain, block, card->channel, adf, cmd->p2, (uint16_t)((cmd->p3 == 0u) ? 256u : cmd->p3), &at, &len)) {
    case URDOS_AUTH_CHAIN_GIVEN_MORE:
        sw = URDOS_SW_WARN_MORE_DATA;
        break;
    case URDOS_AUTH_CHAIN_GIVEN_LAST:
        sw = URDOS_SW_OK;
        break;
    case URDOS_AUTH_CHAIN_GIVE_REFUSED:
    default:
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    memcpy(resp->buf, &chain->buf[at], len);
    resp->len = len;
    return sw;
}

/* ---- the same conditions for the other command of a USIM, GET IDENTITY ---- */
bool urdos_usim_in_use(const urdos_card *card, urdos_node *adf)
{
    *adf = card->sel.adf;
    return urdos_card_has_files(card) && *adf != URDOS_NODE_NONE && inside(card, *adf) && kind_of(card, *adf) == APP_USIM;
}

bool urdos_naa_user_verified(const urdos_card *card, urdos_node adf)
{
    return user_verified(card, adf);
}

bool urdos_naa_service(const urdos_card *card, urdos_node adf, unsigned service)
{
    return service_available(card, adf, service);
}
