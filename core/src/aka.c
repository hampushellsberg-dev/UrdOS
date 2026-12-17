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
 * UrdOS: what the card keeps for authentication and the steps it runs with it: the USIM test
 * algorithm (3GPP TS 34.108 v15.2 clause 8.1.2), and Milenage and Tuak with the sequence numbers
 * of the profile (3GPP TS 33.102 v19.1 clause 6.3.3).
 */
#include <string.h>

#include "urdos/aka.h"
#include "urdos/crypto.h"
#include "urdos/milenage.h"
#include "urdos/sqn.h"
#include "urdos/tuak.h"

const urdos_aka_algorithm_row urdos_aka_algorithm_rows[] = {
#define URDOS_AKA_ROW(name, id, built) { (id), (built) },
    URDOS_AKA_ALGORITHM_TABLE(URDOS_AKA_ROW)
#undef URDOS_AKA_ROW
};
const unsigned urdos_aka_algorithm_row_count = sizeof(urdos_aka_algorithm_rows) / sizeof(urdos_aka_algorithm_rows[0]);

/* "AMF RESYNCH": the value that makes the test USIM start the re-synchronisation (clause 8.1.2.2). */
#define AMF_RESYNCH 0xFFu
#define AK_LEN 6u
#define AMF_LEN 2u
#define MAC_LEN 8u

void urdos_wipe(void *memory, size_t len)
{
    volatile uint8_t *at = (volatile uint8_t *)memory;

    while (len > 0u) {
        *at = 0u;
        at++;
        len--;
    }
}

uint8_t urdos_aka_res_len(uint8_t algorithm, uint8_t options)
{
    /*
     * TCA v3.4.1 clause 8.4.2: b3 to b1 of algorithmOptions, 0: 32 bits, 1: 64 bits, 2: 128 bits,
     * 3: 256 bits. "For the USIM test algorithm, RES size can be set to 32, 64 or 128 bits".
     */
    if (algorithm == URDOS_AKA_MILENAGE) {
        /* "In case of Milenage algorithm, RES, MAC-A, MAC-S, CK and IK size are fixed": the bits are ignored. */
        return URDOS_AKA_MILENAGE_RES_LEN;
    }
    if (algorithm != URDOS_AKA_USIM_TEST && algorithm != URDOS_AKA_TUAK) {
        return 0u;
    }
    /* Tuak has a RES of 256 bits as well; TS 33.102 v19.1 clause 6.3.7 has none longer than 16 octets. */
    switch (options & 0x07u) {
    case 0u:
        return 4u;
    case 1u:
        return 8u;
    case 2u:
        return 16u;
    default:
        return 0u;
    }
}

urdos_fs_error urdos_aka_create(urdos_fs *fs, urdos_node adf, uint8_t algorithm, uint8_t options, const uint8_t *key,
                                uint16_t key_len)
{
    urdos_object_info info;
    unsigned i;
    bool built = false;

    for (i = 0u; i < urdos_aka_algorithm_row_count; i++) {
        if (urdos_aka_algorithm_rows[i].id == algorithm) {
            built = urdos_aka_algorithm_rows[i].built;
        }
    }
    /*
     * "The key ... shall have a length of 16 bytes in case of the Milenage or usim-test-algorithm".
     * Milenage and Tuak bring more than a key and are stored by their own functions.
     */
    if (!built || algorithm != URDOS_AKA_USIM_TEST || key == NULL || key_len != URDOS_AKA_KEY_LEN ||
        urdos_aka_res_len(algorithm, options) == 0u) {
        return URDOS_FS_ERR_PARAMETER;
    }
    info.kind = URDOS_OBJECT_AKA;
    info.variant = algorithm;
    info.options = options;
    info.owner = adf;
    info.size = key_len;
    return urdos_fs_object_create(fs, &info, key);
}

/* Step 1: XDOUT = K XOR RAND. */
static void xdout_of(const uint8_t *key, const uint8_t *rand, uint8_t *xdout)
{
    unsigned i;

    for (i = 0u; i < URDOS_AKA_RAND_LEN; i++) {
        xdout[i] = (uint8_t)(key[i] ^ rand[i]);
    }
}

/* Step 2: RES is the start of XDOUT, CK is XDOUT from bit 8 on and IK from bit 16 on, each wrapping round. */
static void derive(const uint8_t *xdout, uint8_t res_len, urdos_aka_vector *out)
{
    unsigned i;

    memset(out, 0, sizeof(*out));
    out->res_len = (res_len > URDOS_AKA_RES_MAX) ? (uint8_t)URDOS_AKA_RES_MAX : res_len;
    memcpy(out->res, xdout, out->res_len);
    for (i = 0u; i < URDOS_AKA_CK_LEN; i++) {
        out->ck[i] = xdout[(i + 1u) % URDOS_AKA_RAND_LEN];
        out->ik[i] = xdout[(i + 2u) % URDOS_AKA_RAND_LEN];
    }
}

void urdos_aka_test_derive(const uint8_t key[URDOS_AKA_KEY_LEN], uint8_t res_len, const uint8_t rand[URDOS_AKA_RAND_LEN],
                           urdos_aka_vector *out)
{
    uint8_t xdout[URDOS_AKA_RAND_LEN];

    xdout_of(key, rand, xdout);
    derive(xdout, res_len, out);
    urdos_wipe(xdout, sizeof(xdout));
}

urdos_aka_result urdos_aka_test_run(const uint8_t key[URDOS_AKA_KEY_LEN], uint8_t res_len, const uint8_t rand[URDOS_AKA_RAND_LEN],
                                    const uint8_t autn[URDOS_AKA_AUTN_LEN], urdos_aka_vector *out)
{
    uint8_t xdout[URDOS_AKA_RAND_LEN];
    uint8_t cdout[AK_LEN + AMF_LEN];
    const uint8_t *amf = &autn[AK_LEN];
    const uint8_t *mac = &autn[AK_LEN + AMF_LEN];
    uint8_t diff = 0u;
    unsigned i;
    urdos_aka_result result = URDOS_AKA_ACCEPTED;

    xdout_of(key, rand, xdout);
    derive(xdout, res_len, out);
    /*
     * AK is XDOUT from bit 24 to bit 71. Step 3: CDOUT = SQN || AMF, with SQN = AUTN[0..47] XOR AK.
     * Step 4: XMAC = XDOUT[0..63] XOR CDOUT.
     */
    for (i = 0u; i < AK_LEN; i++) {
        cdout[i] = (uint8_t)(autn[i] ^ xdout[3u + i]);
    }
    cdout[AK_LEN] = amf[0];
    cdout[AK_LEN + 1u] = amf[1];
    for (i = 0u; i < MAC_LEN; i++) {
        diff |= (uint8_t)((uint8_t)(xdout[i] ^ cdout[i]) ^ mac[i]);
    }
    if (diff != 0u) {
        /* TS 31.102 v19.5 clause 7.1.1.1: "If they are different, the USIM abandons the function." */
        result = URDOS_AKA_MAC_FAILURE;
    } else if (amf[0] == AMF_RESYNCH && amf[1] == AMF_RESYNCH) {
        /*
         * Clause 8.1.2.2: MAC-S = XDOUT[0..63] XOR (SQN_MS || AMF*), AMF* all zeros;
         * AUTS = (SQN_MS XOR AK) || MAC-S, and SQN_MS XOR AK is what AUTN began with.
         */
        cdout[AK_LEN] = 0u;
        cdout[AK_LEN + 1u] = 0u;
        memcpy(out->auts, autn, AK_LEN);
        for (i = 0u; i < MAC_LEN; i++) {
            out->auts[AK_LEN + i] = (uint8_t)(xdout[i] ^ cdout[i]);
        }
        result = URDOS_AKA_SYNC_FAILURE;
    }
    if (result != URDOS_AKA_ACCEPTED) {
        /* Nothing of the keys leaves the function unless the network was accepted. */
        memset(out->res, 0, sizeof(out->res));
        memset(out->ck, 0, sizeof(out->ck));
        memset(out->ik, 0, sizeof(out->ik));
        out->res_len = 0u;
    }
    urdos_wipe(xdout, sizeof(xdout));
    urdos_wipe(cdout, sizeof(cdout));
    return result;
}

void urdos_aka_c2(const uint8_t *res, uint8_t res_len, uint8_t sres[URDOS_AKA_SRES_LEN])
{
    uint8_t padded[URDOS_AKA_RES_MAX];
    unsigned i;

    /* XRES* is XRES filled with zeros to 16 octets; SRES is the XOR of its four parts of 4 octets. */
    memset(padded, 0, sizeof(padded));
    memcpy(padded, res, (res_len > URDOS_AKA_RES_MAX) ? URDOS_AKA_RES_MAX : res_len);
    for (i = 0u; i < URDOS_AKA_SRES_LEN; i++) {
        sres[i] = (uint8_t)(padded[i] ^ padded[4u + i] ^ padded[8u + i] ^ padded[12u + i]);
    }
    urdos_wipe(padded, sizeof(padded));
}

void urdos_aka_c3(const uint8_t ck[URDOS_AKA_CK_LEN], const uint8_t ik[URDOS_AKA_IK_LEN], uint8_t kc[URDOS_AKA_KC_LEN])
{
    unsigned i;

    /* Kc = CK1 XOR CK2 XOR IK1 XOR IK2, the halves of 64 bits. */
    for (i = 0u; i < URDOS_AKA_KC_LEN; i++) {
        kc[i] = (uint8_t)(ck[i] ^ ck[8u + i] ^ ik[i] ^ ik[8u + i]);
    }
}

/*
 * ---- algorithms that keep sequence numbers ----
 * What the command needs of one: the functions f1 to f5* on its key and operator value, the
 * rules for sequence numbers and the length of RES. The steps of TS 33.102 v19.1 clause 6.3.3
 * are written once below and run on such a set.
 */
typedef struct {
    uint8_t algorithm;
    const uint8_t *k;
    const uint8_t *opc;                 /* OPc of Milenage, TOPc of Tuak */
    urdos_milenage_constants constants; /* Milenage */
    urdos_tuak_sizes sizes;             /* Tuak */
    urdos_sqn_rules rules;
    uint8_t res_len;
} aka_set;

static bool set_valid(const aka_set *set)
{
    if (!urdos_sqn_rules_valid(&set->rules)) {
        return false;
    }
    if (set->algorithm == URDOS_AKA_TUAK) {
        /* The lengths of TS 33.102 v19.1 clause 6.3.7; the answer and the token have room for no other. */
        return urdos_tuak_sizes_valid(&set->sizes) && set->sizes.mac_len == MAC_LEN && set->sizes.res_len <= URDOS_AKA_RES_MAX &&
               set->sizes.ck_len == URDOS_AKA_CK_LEN && set->sizes.ik_len == URDOS_AKA_IK_LEN;
    }
    return urdos_milenage_constants_valid(&set->constants);
}

static bool set_f1(const aka_set *set, const uint8_t *rand, const uint8_t *sqn, const uint8_t *amf, uint8_t *mac_a, uint8_t *mac_s)
{
    if (set->algorithm == URDOS_AKA_TUAK) {
        return urdos_tuak_f1(&set->sizes, set->k, set->opc, rand, sqn, amf, mac_a, mac_s);
    }
    return urdos_milenage_f1(set->k, set->opc, &set->constants, rand, sqn, amf, mac_a, mac_s);
}

static bool set_f2345(const aka_set *set, const uint8_t *rand, uint8_t *res, uint8_t *ck, uint8_t *ik, uint8_t *ak, uint8_t *ak_resync)
{
    if (set->algorithm == URDOS_AKA_TUAK) {
        return urdos_tuak_f2345(&set->sizes, set->k, set->opc, rand, res, ck, ik, ak, ak_resync);
    }
    return urdos_milenage_f2345(set->k, set->opc, &set->constants, rand, res, ck, ik, ak, ak_resync);
}

/* f5** of TS 35.249 v19.1 (clauses 8.2.2 and 9.2.2): the AK of AUTS from RAND and MAC-S. */
static bool set_f5_star_star(const aka_set *set, const uint8_t *rand, const uint8_t *mac_s, uint8_t *ak)
{
    if (set->algorithm == URDOS_AKA_TUAK) {
        return urdos_tuak_f5_star_star(&set->sizes, set->k, set->opc, rand, mac_s, ak);
    }
    return urdos_milenage_f5_star_star(set->k, set->opc, &set->constants, rand, mac_s, ak);
}

/* The array the sequence numbers start from: "maximum for any values within sqnInit is '07FFFFFFFFFF'H". */
static bool array_valid(const uint8_t *sqn_array)
{
    unsigned i;

    for (i = 0u; i < URDOS_SQN_ENTRIES; i++) {
        if (urdos_seq_read(&sqn_array[i * URDOS_SQN_LEN]) > URDOS_SEQ_MAX) {
            return false;
        }
    }
    return true;
}

/* The parameters as the AKA object of the application, and the sequence numbers as a second object. */
static urdos_fs_error set_create(urdos_fs *fs, urdos_node adf, uint8_t algorithm, uint8_t options, const uint8_t *parameters,
                                 uint16_t size, const uint8_t *sqn_array)
{
    urdos_object_info info;
    urdos_fs_error error;

    info.kind = URDOS_OBJECT_AKA;
    info.variant = algorithm;
    info.options = options;
    info.owner = adf;
    info.size = size;
    error = urdos_fs_object_create(fs, &info, parameters);
    if (error != URDOS_FS_OK) {
        return error;
    }
    info.kind = URDOS_OBJECT_SQN;
    info.variant = 0u;
    info.options = 0u;
    info.size = URDOS_SQN_ARRAY;
    return urdos_fs_object_create(fs, &info, sqn_array);
}

static bool set_derive(const aka_set *set, const uint8_t rand[URDOS_AKA_RAND_LEN], urdos_aka_vector *out)
{
    if (!set_valid(set)) {
        return false;
    }
    out->res_len = set->res_len;
    return set_f2345(set, rand, out->res, out->ck, out->ik, NULL, NULL);
}

static urdos_aka_result set_run(const aka_set *set, uint8_t run_flags, const uint8_t *sqn_array, const uint8_t rand[URDOS_AKA_RAND_LEN],
                                const uint8_t autn[URDOS_AKA_AUTN_LEN], urdos_aka_vector *out, uint8_t *index, uint8_t seq_entry[6])
{
    static const uint8_t amf_resync[AMF_LEN] = { 0u, 0u };
    urdos_sqn_verdict verdict;
    uint8_t ak[AK_LEN];
    uint8_t sqn[URDOS_SQN_LEN];
    uint8_t mac[MAC_LEN];
    urdos_aka_result result = URDOS_AKA_UNUSABLE;
    unsigned i;

    if (!set_valid(set)) {
        return URDOS_AKA_UNUSABLE;
    }
    out->res_len = set->res_len;
    /*
     * TS 33.102 clause 6.3.3: AK = f5K(RAND), then SQN = (SQN xor AK) xor AK. A profile can leave the anonymity key
     * out (TCA v3.4.1 clause 8.4.2 sqnOptions b1): the HE's "f5 = 0 (AK = 0)" of clause 6.3.2, which names f5 only.
     */
    if (!set_f2345(set, rand, out->res, out->ck, out->ik, ak, NULL)) {
        return URDOS_AKA_UNUSABLE;
    }
    if ((set->rules.options & URDOS_SQN_AK_NOT_USED) != 0u) {
        memset(ak, 0, sizeof(ak));
    }
    for (i = 0u; i < URDOS_SQN_LEN; i++) {
        sqn[i] = (uint8_t)(autn[i] ^ ak[i]);
    }
    /* XMAC = f1K(SQN || RAND || AMF), and the token's MAC has to be it. */
    if (!set_f1(set, rand, sqn, &autn[URDOS_SQN_LEN], mac, NULL)) {
        result = URDOS_AKA_UNUSABLE;
    } else if (!urdos_same_octets(mac, &autn[URDOS_SQN_LEN + AMF_LEN], MAC_LEN)) {
        result = URDOS_AKA_MAC_FAILURE;
    } else {
        /* Then the sequence number: fresh, or the highest one accepted goes back in AUTS. */
        urdos_sqn_check(sqn_array, &set->rules, sqn, &verdict);
        if (verdict.fresh) {
            *index = verdict.index;
            urdos_seq_write(seq_entry, verdict.seq);
            result = URDOS_AKA_ACCEPTED;
        } else {
            /*
             * AUTS = Conc(SQN_MS) || MAC-S, Conc(SQN_MS) = SQN_MS xor f5*K(RAND), MAC-S =
             * f1*K(SQN_MS || RAND || AMF) with "a dummy value of all zeros" for the AMF. f5* has no
             * "= 0" in TS 33.102 v19.1 clause 6.3.3 nor in TS 31.102 v19.5 clause 7.1.1.1, and the
             * HE/AuC opens AUTS with f5* (clause 6.3.5 step 1): sqnOptions b1 does not reach it. With the
             * enhanced SQN calculation of EF eAKA, Conc(SQN_MS) = SQN_MS xor f5**K(RAND, MAC-S) instead
             * (TS 31.102 v19.5 clause 7.1.1.1, TS 33.102 v19.1 Annex J.1).
             */
            if (set_f1(set, rand, verdict.highest, amf_resync, NULL, &out->auts[URDOS_SQN_LEN]) &&
                (((run_flags & URDOS_AKA_RUN_ENHANCED_SQN) != 0u) ? set_f5_star_star(set, rand, &out->auts[URDOS_SQN_LEN], ak)
                                                                  : set_f2345(set, rand, NULL, NULL, NULL, NULL, ak))) {
                for (i = 0u; i < URDOS_SQN_LEN; i++) {
                    out->auts[i] = (uint8_t)(verdict.highest[i] ^ ak[i]);
                }
                result = URDOS_AKA_SYNC_FAILURE;
            }
        }
    }
    urdos_wipe(ak, sizeof(ak));
    urdos_wipe(sqn, sizeof(sqn));
    urdos_wipe(mac, sizeof(mac));
    if (result != URDOS_AKA_ACCEPTED) {
        /* Nothing of the keys leaves with a refusal. */
        urdos_wipe(out->res, sizeof(out->res));
        urdos_wipe(out->ck, sizeof(out->ck));
        urdos_wipe(out->ik, sizeof(out->ik));
    }
    return result;
}

/* ---- Milenage: where each parameter stands in the AKA object ---- */
#define M_K 0u
#define M_OPC 16u
#define M_R 32u
#define M_C 37u
#define M_SQN_OPTIONS URDOS_AKA_MILENAGE_AT_SQN_OPTIONS
#define M_DELTA (M_SQN_OPTIONS + 1u)
#define M_AGE_LIMIT (M_SQN_OPTIONS + 7u)

static void milenage_set(const uint8_t *parameters, aka_set *set)
{
    set->algorithm = URDOS_AKA_MILENAGE;
    set->k = &parameters[M_K];
    set->opc = &parameters[M_OPC];
    memcpy(set->constants.r, &parameters[M_R], sizeof(set->constants.r));
    memcpy(set->constants.c, &parameters[M_C], sizeof(set->constants.c));
    set->rules.options = parameters[M_SQN_OPTIONS];
    set->rules.delta = urdos_seq_read(&parameters[M_DELTA]);
    set->rules.age_limit = urdos_seq_read(&parameters[M_AGE_LIMIT]);
    set->res_len = URDOS_AKA_MILENAGE_RES_LEN;
}

bool urdos_aka_milenage_valid(const uint8_t parameters[URDOS_AKA_MILENAGE_SIZE])
{
    aka_set set;

    milenage_set(parameters, &set);
    return set_valid(&set);
}

urdos_fs_error urdos_aka_create_milenage(urdos_fs *fs, urdos_node adf, uint8_t options, const uint8_t parameters[URDOS_AKA_MILENAGE_SIZE],
                                         const uint8_t *sqn_array)
{
    if (parameters == NULL || sqn_array == NULL || !urdos_aka_milenage_valid(parameters) || !array_valid(sqn_array)) {
        return URDOS_FS_ERR_PARAMETER;
    }
    return set_create(fs, adf, URDOS_AKA_MILENAGE, options, parameters, URDOS_AKA_MILENAGE_SIZE, sqn_array);
}

bool urdos_aka_milenage_derive(const uint8_t parameters[URDOS_AKA_MILENAGE_SIZE], const uint8_t rand[URDOS_AKA_RAND_LEN],
                               urdos_aka_vector *out)
{
    aka_set set;

    milenage_set(parameters, &set);
    return set_derive(&set, rand, out);
}

urdos_aka_result urdos_aka_milenage_run(uint8_t run_flags, const uint8_t parameters[URDOS_AKA_MILENAGE_SIZE], const uint8_t *sqn_array,
                                        const uint8_t rand[URDOS_AKA_RAND_LEN], const uint8_t autn[URDOS_AKA_AUTN_LEN],
                                        urdos_aka_vector *out, uint8_t *index, uint8_t seq_entry[6])
{
    aka_set set;

    milenage_set(parameters, &set);
    return set_run(&set, run_flags, sqn_array, rand, autn, out, index, seq_entry);
}

/* ---- Tuak ---- */
/*
 * algorithmOptions (TCA v3.4.1 clause 8.4.2): b3 to b1 the size of RES (0: 32 bits, 1: 64 bits,
 * 2: 128 bits, 3: 256 bits), b6 to b4 the size of MAC-A and MAC-S (0: 64 bits, 1: 128 bits,
 * 2: 256 bits), b7 the size of CK and IK (0: 128 bits, 1: 256 bits), b8 RFU.
 */
#define OPTION_RES 0x07u
#define OPTION_MAC_SHIFT 3u
#define OPTION_MAC 0x07u
#define OPTION_KEYS_256 0x40u
#define OPTION_RFU 0x80u

static void tuak_set(uint8_t options, const uint8_t *parameters, aka_set *set)
{
    static const uint8_t res_sizes[4] = { 4u, 8u, 16u, 32u };
    static const uint8_t mac_sizes[3] = { 8u, 16u, 32u };
    uint8_t res = options & OPTION_RES;
    uint8_t mac = (uint8_t)((options >> OPTION_MAC_SHIFT) & OPTION_MAC);

    memset(set, 0, sizeof(*set));
    set->algorithm = URDOS_AKA_TUAK;
    set->k = &parameters[URDOS_AKA_TUAK_AT_K];
    set->opc = &parameters[URDOS_AKA_TUAK_AT_TOPC];
    set->rules.options = parameters[URDOS_AKA_TUAK_AT_SQN_OPTIONS];
    set->rules.delta = urdos_seq_read(&parameters[URDOS_AKA_TUAK_AT_DELTA]);
    set->rules.age_limit = urdos_seq_read(&parameters[URDOS_AKA_TUAK_AT_AGE_LIMIT]);
    /* A code the table does not have, or the RFU bit: the lengths stay zero, and such a set is not valid. */
    if ((options & OPTION_RFU) != 0u || res >= sizeof(res_sizes) || mac >= sizeof(mac_sizes)) {
        return;
    }
    set->sizes.key_len = parameters[URDOS_AKA_TUAK_AT_KEY_LEN];
    set->sizes.mac_len = mac_sizes[mac];
    set->sizes.res_len = res_sizes[res];
    set->sizes.ck_len = ((options & OPTION_KEYS_256) != 0u) ? 32u : 16u;
    set->sizes.ik_len = set->sizes.ck_len;
    set->sizes.iterations = parameters[URDOS_AKA_TUAK_AT_ITERATIONS];
    set->res_len = set->sizes.res_len;
}

bool urdos_aka_tuak_valid(uint8_t options, const uint8_t parameters[URDOS_AKA_TUAK_SIZE])
{
    aka_set set;

    tuak_set(options, parameters, &set);
    return set_valid(&set);
}

urdos_fs_error urdos_aka_create_tuak(urdos_fs *fs, urdos_node adf, uint8_t options, const uint8_t parameters[URDOS_AKA_TUAK_SIZE],
                                     const uint8_t *sqn_array)
{
    if (parameters == NULL || sqn_array == NULL || !urdos_aka_tuak_valid(options, parameters) || !array_valid(sqn_array)) {
        return URDOS_FS_ERR_PARAMETER;
    }
    return set_create(fs, adf, URDOS_AKA_TUAK, options, parameters, URDOS_AKA_TUAK_SIZE, sqn_array);
}

bool urdos_aka_tuak_derive(uint8_t options, const uint8_t parameters[URDOS_AKA_TUAK_SIZE], const uint8_t rand[URDOS_AKA_RAND_LEN],
                           urdos_aka_vector *out)
{
    aka_set set;

    tuak_set(options, parameters, &set);
    return set_derive(&set, rand, out);
}

urdos_aka_result urdos_aka_tuak_run(uint8_t run_flags, uint8_t options, const uint8_t parameters[URDOS_AKA_TUAK_SIZE], const uint8_t *sqn_array,
                                    const uint8_t rand[URDOS_AKA_RAND_LEN], const uint8_t autn[URDOS_AKA_AUTN_LEN],
                                    urdos_aka_vector *out, uint8_t *index, uint8_t seq_entry[6])
{
    aka_set set;

    tuak_set(options, parameters, &set);
    return set_run(&set, run_flags, sqn_array, rand, autn, out, index, seq_entry);
}

/* ---- parameters mapped from another application ---- */
#define MAP_KEY_APP 0u
#define MAP_ARRAY_APP 2u
#define MAP_RULES 4u

static urdos_node node_read(const uint8_t *at)
{
    return (urdos_node)(((unsigned)at[0] << 8) | at[1]);
}

static void node_write(uint8_t *at, urdos_node node)
{
    at[0] = (uint8_t)(node >> 8);
    at[1] = (uint8_t)node;
}

bool urdos_aka_maps_into(const urdos_fs *fs, urdos_node root)
{
    urdos_object_info info;
    uint8_t content[URDOS_AKA_MAPPED_SIZE];
    urdos_object object;

    for (object = 0u; object < fs->object_count; object++) {
        if (!urdos_fs_object_info(fs, object, &info) || info.kind != URDOS_OBJECT_AKA || info.variant != URDOS_AKA_MAPPED ||
            urdos_fs_in_tree(fs, info.owner, root)) {
            continue;
        }
        /* A mapping that does not read is taken to name the tree: the deletion is refused rather than guessed. */
        if (!urdos_fs_object_read(fs, object, content, sizeof(content)) || urdos_fs_in_tree(fs, node_read(&content[MAP_KEY_APP]), root) ||
            urdos_fs_in_tree(fs, node_read(&content[MAP_ARRAY_APP]), root)) {
            return true;
        }
    }
    return false;
}

bool urdos_aka_rules_at(uint8_t algorithm, uint16_t *offset)
{
    if (algorithm == URDOS_AKA_MILENAGE) {
        *offset = URDOS_AKA_MILENAGE_AT_SQN_OPTIONS;
        return true;
    }
    if (algorithm == URDOS_AKA_TUAK) {
        *offset = URDOS_AKA_TUAK_AT_SQN_OPTIONS;
        return true;
    }
    return false;
}

bool urdos_aka_resolve(const urdos_fs *fs, urdos_node adf, urdos_aka_binding *binding)
{
    uint8_t content[URDOS_AKA_MAPPED_SIZE];
    urdos_object own = urdos_fs_object_find(fs, URDOS_OBJECT_AKA, adf);
    urdos_node array_app;

    memset(binding, 0, sizeof(*binding));
    binding->key = URDOS_OBJECT_NONE;
    binding->numbers = URDOS_OBJECT_NONE;
    if (own == URDOS_OBJECT_NONE || !urdos_fs_object_info(fs, own, &binding->info)) {
        return false;
    }
    if (binding->info.variant != URDOS_AKA_MAPPED) {
        binding->key = own;
        binding->numbers = urdos_fs_object_find(fs, URDOS_OBJECT_SQN, adf);
        return true;
    }
    if (binding->info.size != URDOS_AKA_MAPPED_SIZE || !urdos_fs_object_read(fs, own, content, sizeof(content))) {
        return false;
    }
    /* One step: the object names the application with the key, never another mapping. */
    binding->key = urdos_fs_object_find(fs, URDOS_OBJECT_AKA, node_read(&content[MAP_KEY_APP]));
    if (binding->key == URDOS_OBJECT_NONE || !urdos_fs_object_info(fs, binding->key, &binding->info) ||
        binding->info.variant == URDOS_AKA_MAPPED) {
        binding->key = URDOS_OBJECT_NONE;
        return false;
    }
    array_app = node_read(&content[MAP_ARRAY_APP]);
    if (array_app != URDOS_NODE_NONE) {
        binding->numbers = urdos_fs_object_find(fs, URDOS_OBJECT_SQN, array_app);
    }
    binding->mapped = true;
    memcpy(binding->rules, &content[MAP_RULES], URDOS_AKA_RULES_LEN);
    return true;
}

urdos_fs_error urdos_aka_create_mapping(urdos_fs *fs, urdos_node adf, uint8_t mapping_options, urdos_node source,
                                        const uint8_t rules[URDOS_AKA_RULES_LEN], const uint8_t *sqn_array)
{
    uint8_t content[URDOS_AKA_MAPPED_SIZE];
    uint8_t beside_key[URDOS_AKA_MILENAGE_SIZE];
    uint8_t array[URDOS_SQN_ARRAY];
    urdos_aka_binding from;
    urdos_object_info info;
    urdos_object source_object = urdos_fs_object_find(fs, URDOS_OBJECT_AKA, source);
    urdos_node key_app = source;
    urdos_node array_app = source;
    uint8_t code = mapping_options & URDOS_AKA_MAP_SHARE;
    uint16_t rules_at = 0u;
    bool numbered;
    bool own_array;
    urdos_fs_error error;

    if ((mapping_options & URDOS_AKA_MAP_RFU) != 0u || source == adf || source_object == URDOS_OBJECT_NONE ||
        !urdos_fs_object_info(fs, source_object, &info) || !urdos_aka_resolve(fs, source, &from)) {
        return URDOS_FS_ERR_PARAMETER;
    }
    memset(content, 0, sizeof(content));
    if (info.variant == URDOS_AKA_MAPPED) {
        /* The source is mapped itself: this application uses the key, the rules and the array that one uses. */
        uint8_t mapped[URDOS_AKA_MAPPED_SIZE];

        if (!urdos_fs_object_read(fs, source_object, mapped, sizeof(mapped))) {
            return URDOS_FS_ERR_PARAMETER;
        }
        key_app = node_read(&mapped[MAP_KEY_APP]);
        array_app = node_read(&mapped[MAP_ARRAY_APP]);
    }
    numbered = urdos_aka_rules_at(from.info.variant, &rules_at);
    if (numbered) {
        if (from.mapped) {
            memcpy(&content[MAP_RULES], from.rules, URDOS_AKA_RULES_LEN);
        } else if (from.info.size > sizeof(beside_key) || !urdos_fs_object_read(fs, from.key, beside_key, from.info.size)) {
            return URDOS_FS_ERR_PARAMETER;
        } else {
            memcpy(&content[MAP_RULES], &beside_key[rules_at], URDOS_AKA_RULES_LEN);
            urdos_wipe(beside_key, sizeof(beside_key));
        }
        if (code == URDOS_AKA_MAP_OWN) {
            /* Its own rules: as valid as those of an application with its own key have to be. */
            urdos_sqn_rules own;

            if (rules == NULL) {
                return URDOS_FS_ERR_PARAMETER;
            }
            own.options = rules[0];
            own.delta = urdos_seq_read(&rules[1]);
            own.age_limit = urdos_seq_read(&rules[7]);
            if (!urdos_sqn_rules_valid(&own)) {
                return URDOS_FS_ERR_PARAMETER;
            }
            memcpy(&content[MAP_RULES], rules, URDOS_AKA_RULES_LEN);
        }
    } else {
        /* The USIM test algorithm keeps no sequence numbers: nothing of them is shared or kept. */
        array_app = URDOS_NODE_NONE;
    }
    own_array = numbered && code != URDOS_AKA_MAP_RULES_AND_ARRAY;
    if (own_array) {
        if (code == URDOS_AKA_MAP_START_AND_RULES) {
            /* "share sqnInit": the source's array as it stands, which at installation is its start values. */
            if (from.numbers == URDOS_OBJECT_NONE || !urdos_fs_object_read(fs, from.numbers, array, sizeof(array))) {
                return URDOS_FS_ERR_PARAMETER;
            }
        } else if (sqn_array == NULL || !array_valid(sqn_array)) {
            return URDOS_FS_ERR_PARAMETER;
        } else {
            memcpy(array, sqn_array, sizeof(array));
        }
        array_app = adf;
    }
    node_write(&content[MAP_KEY_APP], key_app);
    node_write(&content[MAP_ARRAY_APP], array_app);
    info.kind = URDOS_OBJECT_AKA;
    info.variant = URDOS_AKA_MAPPED;
    info.options = mapping_options;
    info.owner = adf;
    info.size = URDOS_AKA_MAPPED_SIZE;
    error = urdos_fs_object_create(fs, &info, content);
    if (error != URDOS_FS_OK || !own_array) {
        return error;
    }
    info.kind = URDOS_OBJECT_SQN;
    info.variant = 0u;
    info.options = 0u;
    info.size = URDOS_SQN_ARRAY;
    return urdos_fs_object_create(fs, &info, array);
}
