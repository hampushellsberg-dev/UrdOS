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
 * UrdOS: USAT Application Pairing (urdos/usat_pairing.h). 3GPP TS 31.102 v19.5 clauses 4.2.100 to 4.2.102 and 5.4.13;
 * TS 33.187 v19 clause 8.1; TS 102 223 v18.3 clause 8.20 (the IMEI object); TS 101 220 v19 Table 7.23 (its tag).
 */
#include "urdos/usat_pairing.h"

#include <string.h>

#include "internal.h"
#include "urdos/cat.h"
#include "urdos/features.h"
#include "urdos/tx.h"

/* EF IAL, EF IPS, EF IPD of the USIM (TS 31.102 v19.5 clauses 4.2.100, 4.2.101, 4.2.102). */
#define FID_IAL 0x6FF0u
#define FID_IPS 0x6FF1u
#define FID_IPD 0x6FF2u
#define TAG_IMEI_RANGE 0x80u /* EF IAL; '81' is an IMEISV range */
#define TAG_IMEI 0x80u       /* EF IPD */
#define IPS_RECORD 4u
#define UNUSED 0xFFu
/* TS 101 220 v19 Table 7.23: "'14' or '94' IMEI tag". */
#define CTLV_IMEI 0x14u
/* PROVIDE LOCAL INFORMATION's qualifier for the IMEI (TS 102 223 v18.3 clause 8.6; urdos/cat.h). */
#define PLI_IMEI 0x01u
/* The Mobile Identity's 15 digits of an IMEI: digit 1 in the high nibble of octet 1, then two a octet, low nibble first (TS 24.008). */
#define IMEI_DIGITS 15u

static uint8_t digit(const uint8_t imei[URDOS_PAIRING_IMEI_LEN], unsigned n)
{
    if (n == 0u) {
        return (uint8_t)(imei[0] >> 4);
    }
    return (n % 2u == 1u) ? (uint8_t)(imei[(n + 1u) / 2u] & 0x0Fu) : (uint8_t)(imei[n / 2u] >> 4);
}

/* The two IMEIs digit by digit, the Check Digit (the fifteenth) left out: below 0, equal 0, above 0. */
static int compare(const uint8_t *a, const uint8_t *b)
{
    unsigned n;

    for (n = 0u; n + 1u < IMEI_DIGITS; n++) {
        uint8_t x = digit(a, n);
        uint8_t y = digit(b, n);

        if (x != y) {
            return (x < y) ? -1 : 1;
        }
    }
    return 0;
}

bool urdos_usat_pairing_allowed(const urdos_fs *fs, urdos_node ial, const uint8_t imei[URDOS_PAIRING_IMEI_LEN])
{
    uint8_t record[URDOS_RECORD_LENGTH_MAX];
    urdos_file_info info;
    uint8_t n;

    if (ial == URDOS_NODE_NONE || !urdos_fs_info(fs, ial, &info) || info.kind != URDOS_FILE_EF_LINEAR_FIXED || info.record_length > sizeof(record)) {
        return false;
    }
    for (n = 1u; n <= info.record_count; n++) {
        if (!urdos_fs_read_record(fs, ial, n, record)) {
            return false;
        }
        /* "[lower value][higher value]", each an IMEI: a value of 16 octets in a record of 18 at least (X >= 16). */
        if (info.record_length >= 2u + 2u * URDOS_PAIRING_IMEI_LEN && record[0] == TAG_IMEI_RANGE && record[1] == 2u * URDOS_PAIRING_IMEI_LEN &&
            compare(&record[2], imei) <= 0 && compare(imei, &record[2u + URDOS_PAIRING_IMEI_LEN]) <= 0) {
            return true;
        }
    }
    return false;
}

/* The function is the card's (its features, URDOS_HAS_USAT_PAIRING in the build's): else service 102 is cleared at installation. */
static bool has_function(const urdos_card *card)
{
    return card->features != NULL && (card->features->functions & URDOS_FUNCTION_USAT_PAIRING) != 0u;
}

/* The USIM of the card session that asks for the pairing: the first with service 102. */
static urdos_node paired_usim(const urdos_card *card)
{
    urdos_node adf;

    if (!urdos_card_has_files(card)) {
        return URDOS_NODE_NONE;
    }
    for (adf = urdos_fs_next_adf(card->fs, URDOS_NODE_NONE); adf != URDOS_NODE_NONE; adf = urdos_fs_next_adf(card->fs, adf)) {
        if (urdos_naa_of(card->fs, adf) == URDOS_NAA_USIM && urdos_naa_service(card, adf, URDOS_SERVICE_USAT_PAIRING)) {
            return adf;
        }
    }
    return URDOS_NODE_NONE;
}

bool urdos_usat_pairing_allows(const urdos_card *card, urdos_node adf)
{
    if (!has_function(card) || !urdos_naa_service(card, adf, URDOS_SERVICE_USAT_PAIRING)) {
        return true;
    }
    return card->usat_pairing == (uint8_t)URDOS_PAIRING_PAIRED;
}

/*
 * EF IPD: the record that holds this IMEI already, else the first unused one, else record
 * 1 (the clause says nothing of a full file). Its number, 0 when none could be written.
 */
static uint8_t keep_imei(urdos_fs *fs, urdos_node ipd, const uint8_t imei[URDOS_PAIRING_IMEI_LEN])
{
    uint8_t record[URDOS_RECORD_LENGTH_MAX];
    uint8_t wanted[URDOS_RECORD_LENGTH_MAX];
    urdos_file_info info;
    uint8_t chosen = 0u;
    uint8_t n;

    if (ipd == URDOS_NODE_NONE || !urdos_fs_info(fs, ipd, &info) || info.kind != URDOS_FILE_EF_LINEAR_FIXED || info.record_count == 0u ||
        info.record_length < 2u + URDOS_PAIRING_IMEI_LEN || info.record_length > sizeof(record)) {
        return 0u;
    }
    /* "IMEI TLV object": '80' 08 and the value, "Unused bytes are set to 'FF'". */
    memset(wanted, UNUSED, sizeof(wanted));
    wanted[0] = TAG_IMEI;
    wanted[1] = URDOS_PAIRING_IMEI_LEN;
    memcpy(&wanted[2], imei, URDOS_PAIRING_IMEI_LEN);
    for (n = 1u; n <= info.record_count && chosen == 0u; n++) {
        if (urdos_fs_read_record(fs, ipd, n, record) && memcmp(record, wanted, info.record_length) == 0) {
            chosen = n;
        }
    }
    for (n = 1u; n <= info.record_count && chosen == 0u; n++) {
        if (urdos_fs_read_record(fs, ipd, n, record) && record[0] == UNUSED) {
            chosen = n;
        }
    }
    if (chosen == 0u) {
        chosen = 1u;
    }
    return urdos_fs_write_record(fs, ipd, chosen, wanted) ? chosen : 0u;
}

/*
 * The result kept: EF IPS takes a record ("O" "K" or "K" "O" in the SMS default alphabet, the link to EF IPD, RFU) in
 * its oldest one (a cyclic EF), EF IPD the IMEI the terminal gave. In a transaction of its own: the outcome comes after
 * the TERMINAL RESPONSE's own was committed (core/src/toolkit.c).
 */
static void keep_result(urdos_card *card, urdos_node usim, bool paired, const uint8_t *imei)
{
    uint8_t ips[IPS_RECORD] = { paired ? (uint8_t)'O' : (uint8_t)'K', paired ? (uint8_t)'K' : (uint8_t)'O', UNUSED, UNUSED };
    urdos_node ef;

    if (!urdos_tx_begin(urdos_card_tx(card))) {
        return;
    }
    if (imei != NULL) {
        uint8_t link = keep_imei(card->fs, urdos_fs_child(card->fs, usim, FID_IPD), imei);

        if (link != 0u) {
            ips[2] = link;
        }
    }
    ef = urdos_fs_child(card->fs, usim, FID_IPS);
    if (ef != URDOS_NODE_NONE) {
        (void)urdos_fs_cyclic_write(card->fs, ef, ips);
    }
    if (!urdos_tx_commit(urdos_card_tx(card))) {
        urdos_tx_abort(urdos_card_tx(card));
    }
}

static void on_profile(urdos_card *card)
{
    card->usat_pairing = (uint8_t)((has_function(card) && paired_usim(card) != URDOS_NODE_NONE) ? URDOS_PAIRING_OWED : URDOS_PAIRING_NONE);
}

/* "the UICC shall start the UICC proactive session immediately after TERMINAL PROFILE and the first proactive command shall be PROVIDE LOCAL INFORMATION". */
static void run(urdos_card *card)
{
    if (card->usat_pairing == (uint8_t)URDOS_PAIRING_OWED && urdos_cat_provide_local_information(card, URDOS_USAT_PAIRING_ID, PLI_IMEI)) {
        card->usat_pairing = (uint8_t)URDOS_PAIRING_ASKED;
    }
}

/* "the UICC shall respond to any AUTHENTICATE ... if IMEI or IMEISV provided by the ME is not in the corresponding allowed list ... ME has not provided any IMEI". */
static void on_outcome(urdos_card *card, const uint8_t *response, uint16_t len)
{
    const uint8_t *imei = NULL;
    uint16_t imei_len = 0u;
    urdos_node usim = paired_usim(card);
    bool paired;

    if (card->usat_pairing != (uint8_t)URDOS_PAIRING_ASKED) {
        return;
    }
    if (response == NULL || !card->proactive.outcome.has_result || card->proactive.outcome.general != 0x00u || !urdos_cat_object_defined(response, len, CTLV_IMEI, &imei, &imei_len) ||
        imei_len != URDOS_PAIRING_IMEI_LEN) {
        imei = NULL;
    }
    paired = imei != NULL && usim != URDOS_NODE_NONE && urdos_usat_pairing_allowed(card->fs, urdos_fs_child(card->fs, usim, FID_IAL), imei);
    card->usat_pairing = (uint8_t)(paired ? URDOS_PAIRING_PAIRED : URDOS_PAIRING_REFUSED);
    if (usim != URDOS_NODE_NONE) {
        keep_result(card, usim, paired, imei);
    }
}

const urdos_toolkit_application urdos_usat_pairing_application = {
    URDOS_USAT_PAIRING_ID, NULL, 0u, 0u, on_profile, on_outcome, NULL, NULL, run, NULL,
    NULL,
};
