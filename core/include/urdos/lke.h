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
 * UrdOS: Local Key Establishment in a USIM or an ISIM. The UICC's side of 3GPP TS 33.110 v19 clause 4.5.2 (steps
 * 11 to 13), Annex A (the key derivation) and Annex B, as TS 31.102 v19.5 clauses 7.1.1.11, 7.1.1.12, 7.1.2.6
 * and TS 31.103 v19 clauses 7.1.1.5, 7.1.1.6, 7.1.2.5 give the command (the odd AUTHENTICATE, P2 context '110').
 * Ks_local comes from the Ks_int_NAF that GBA_U kept for the NAF Key Center's NAF_ID (urdos/gba.h).
 */
#ifndef URDOS_LKE_H
#define URDOS_LKE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"

#define URDOS_LKE_KEY_LEN 32u           /* HMAC-SHA-256 of the KDF of TS 33.220 Annex B.2.0 */
#define URDOS_LKE_COUNTER_LIMIT_LEN 16u /* "a 16 octet Counter Limit value" (TS 33.110 v19 clause 4.4.6; Annex A.2 L6) */
#define URDOS_LKE_MAC_LEN 16u           /* "HMAC-SHA-256 ... truncated to 16 octets" (clause 4.5.2 steps 11 and 13) */
/* Annex A.2: "not greater than" these. The NAF_ID is TS 33.220's; the card takes one of 255 octets at most, as GBA does. */
#define URDOS_LKE_NAF_ID_MAX 255u
#define URDOS_LKE_TERMINAL_ID_MAX 10u
#define URDOS_LKE_TERMINAL_APPLI_ID_MAX 32u
#define URDOS_LKE_UICC_APPLI_ID_MAX 16u
#define URDOS_LKE_RANDX_MAX 16u
#define URDOS_LKE_ICCID_MAX 10u

/*
 * The Key Identifier TLV 'A0' of TS 31.102 v19.5 Table 4 (Note 2: "a constructed TLV containing the following
 * primitive TLVs: NAF_ID, Terminal_ID, Terminal_appli_ID, UICC_appli_ID and RANDx"), each value where the command has it.
 */
typedef struct {
    const uint8_t *naf_id;
    size_t naf_id_len;
    const uint8_t *terminal_id;
    size_t terminal_id_len;
    const uint8_t *terminal_appli_id;
    size_t terminal_appli_id_len;
    const uint8_t *uicc_appli_id;
    size_t uicc_appli_id_len;
    const uint8_t *randx;
    size_t randx_len;
} urdos_lke_identifier;

/*
 * The value of a Key Identifier TLV: '83' to '87' once each in that order, each length of ISO/IEC 8825-1, nothing after
 * them, each within the bounds above (a NAF_ID of one octet at least). False otherwise.
 */
bool urdos_lke_identifier_parse(const uint8_t *value, size_t len, urdos_lke_identifier *id);

/*
 * How many Ks_local an application keeps: "The minimum number of Local keys that can be stored by the USIM
 * shall be defined by the service provider at the pre-issuance of the card" (TS 31.102 v19.5 clause 7.1.1.11);
 * no element of the profile format carries it, so this build keeps that many per application. Each is an
 * object URDOS_OBJECT_LKE on the ADF with its slot as variant, made at the first derivation into the slot.
 */
#define URDOS_LKE_SLOTS 4u

/*
 * A slot: a flag, the place in the order of last use or derivation (1 the newest, 0 for a slot that holds nothing),
 * Ks_local, the Counter Limit, the SHA-256 of the identifier (its five values, each after one octet of its length) to
 * find it again, then "associated parameters Terminal_ID, Terminal_appli_ID, UICC_appli_ID, RANDx", each after one
 * octet of its length, for the secure channel that uses the key (TS 102 484).
 */
#define URDOS_LKE_AT_FLAGS 0u
#define URDOS_LKE_AT_ORDER 1u
#define URDOS_LKE_AT_KEY 2u
#define URDOS_LKE_AT_COUNTER_LIMIT (URDOS_LKE_AT_KEY + URDOS_LKE_KEY_LEN)
#define URDOS_LKE_AT_DIGEST (URDOS_LKE_AT_COUNTER_LIMIT + URDOS_LKE_COUNTER_LIMIT_LEN)
#define URDOS_LKE_AT_PARAMETERS (URDOS_LKE_AT_DIGEST + 32u)
#define URDOS_LKE_OBJECT_SIZE                                                                                                   \
    (URDOS_LKE_AT_PARAMETERS + 4u + URDOS_LKE_TERMINAL_ID_MAX + URDOS_LKE_TERMINAL_APPLI_ID_MAX + URDOS_LKE_UICC_APPLI_ID_MAX + \
     URDOS_LKE_RANDX_MAX)
#define URDOS_LKE_VALID 0x01u

typedef enum {
    URDOS_LKE_OK = 0,
    URDOS_LKE_NO_KEY,  /* no valid Ks_int_NAF for the NAF_ID, or no Ks_local of the identifier: '6A 88' */
    URDOS_LKE_BAD_MAC, /* "If the verification is unsuccessful ... '9862'" */
    URDOS_LKE_NO_ROOM, /* no slot and no room for one: '98 66' (USIM), '6F 00' (ISIM) */
    URDOS_LKE_STORAGE  /* the storage or the hash failed */
} urdos_lke_result;

/*
 * Key Derivation mode (TS 33.110 v19 clause 4.5.2 step 12, Annex A.2): Ks_local = KDF(Ks_int_NAF; FC 0x01, B-TID,
 * Terminal_ID, ICCID, Terminal_appli_ID, UICC_appli_ID, RANDx, Counter Limit), the request MAC checked as HMAC-SHA-256
 * (Ks_local, NAF_ID || Terminal_ID || ICCID || Term_appli_ID || UICC_appli_ID || RANDx || Counter Limit) truncated to 16
 * octets, then Ks_local kept (step 13: the slot of the same identifier, else a free one, else the last of the order)
 * and `response_mac` the MAC of "verification successful". `iccid` is the content of EF ICCID.
 */
urdos_lke_result urdos_lke_derive(urdos_fs *fs, urdos_node adf, urdos_node gbanl, const uint8_t *iccid, size_t iccid_len,
                                  const urdos_lke_identifier *id, const uint8_t counter_limit[URDOS_LKE_COUNTER_LIMIT_LEN],
                                  const uint8_t request_mac[URDOS_LKE_MAC_LEN], uint8_t response_mac[URDOS_LKE_MAC_LEN]);

/* Key Availability Check mode: URDOS_LKE_OK when the application keeps a Ks_local of this identifier. */
urdos_lke_result urdos_lke_available(const urdos_fs *fs, urdos_node adf, const urdos_lke_identifier *id);

/*
 * For the secure channel that uses Ks_local (TS 102 484): the key and its Counter Limit by identifier, the
 * key put first in the order of last use ("the Ks_local identifier of the last used or derived Ks_local").
 */
urdos_lke_result urdos_lke_use(urdos_fs *fs, urdos_node adf, const urdos_lke_identifier *id, uint8_t ks_local[URDOS_LKE_KEY_LEN],
                               uint8_t counter_limit[URDOS_LKE_COUNTER_LIMIT_LEN]);

#endif
