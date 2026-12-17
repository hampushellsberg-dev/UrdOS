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
 * UrdOS: a profile's Connectivity Parameters.
 *
 * SGP.32 v1.3 clause 2.4.4: "the Connectivity Parameters MAY be included in the Profile" as DGI '3A07' whose content is
 * 'A1', the "Connectivity parameters for HTTP and CoAP protocol" (Table 2), coded as COMPREHENSION-TLVs of ETSI TS 102
 * 223 whose "Comprehension Required (CR) bit ... SHALL be set to zero" (Table 3: Bearer description, Network Access
 * Name, User Login, User Password). They reach the card two ways: in the profile package's ProfileHeader
 * (connectivityParameters, "as defined in GSMA in [GS RPT], in table 93, not including '3A07' DGI": TCA eUICC Profile
 * Package v3.4.1 clause 8.3, page 23; SGP.02 v4.2 Table 93 has 'A0' SMS, 'A1' HTTP, 'A2' CAT_TP), and by ES6
 * ConnectivityParametersUpdateByOperator (SGP.32 v1.3 clause 5.4.1: STORE DATA P1 '88' to the ISD-P with DGI '3A07').
 * ES10b.GetConnectivityParameters (clause 5.9.24) hands the IPA those "of the currently enabled Profile, if available"
 * as httpParams, "identical to that described in table 3".
 *
 * The card keeps the content of 'A1' (the COMPREHENSION-TLVs) per slot, one file of the platform's file system
 * (URDOS_CONNECTIVITY_FILE), gone with the profile (core/src/platform.c drops it with the profile's metadata). A user
 * password is a credential: the file system wipes what it cuts or frees.
 */
#ifndef URDOS_CONNECTIVITY_H
#define URDOS_CONNECTIVITY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/der_out.h"
#include "urdos/platform.h"
#include "urdos/sw.h"

/* The slot's file, beside its metadata ('7200' + slot) and the eIM's files ('74xx'). */
#define URDOS_CONNECTIVITY_FILE(slot) ((uint16_t)(0x7500u + (slot)))
/*
 * The most octets of 'A1''s content the card keeps: no clause bounds it; a Network Access Name is at most 100 octets
 * (3GPP TS 23.003 clause 9.1) and two Text strings of the rest fit, and the content stays one short length octet of
 * DER ('81' xx) in httpParams.
 */
#define URDOS_CONNECTIVITY_MAX 255u

/*
 * Table 3 of SGP.32 v1.3 clause 2.4.4, whole, in its order: X(name, COMPREHENSION-TLV tag with the CR bit clear). The
 * tags are those of ETSI TS 101 220 v19 Table 7.23 (pages 19 and 20): Bearer description '35', Network Access Name
 * '47', and Text string '0D' for both the login and the password. Each at most once, in this order.
 */
#define URDOS_CONNECTIVITY_TABLE(X)          \
    X(BEARER_DESCRIPTION, 0x35u)             \
    X(NETWORK_ACCESS_NAME, 0x47u)            \
    X(USER_LOGIN, 0x0Du)                     \
    X(USER_PASSWORD, 0x0Du)

typedef enum {
#define URDOS_CONNECTIVITY_ENUM(name, tag) URDOS_CONNECTIVITY_##name,
    URDOS_CONNECTIVITY_TABLE(URDOS_CONNECTIVITY_ENUM)
#undef URDOS_CONNECTIVITY_ENUM
    URDOS_CONNECTIVITY_ROWS
} urdos_connectivity_row;

/*
 * The COMPREHENSION-TLVs of 'A1' checked: each tag of Table 3 in its order, at most once (the two Text strings the login
 * and then the password), its CR bit clear, a length of one octet ('00' to '7F') or '81' and one ('80' to 'FF'), no
 * empty value, nothing behind the last; within URDOS_CONNECTIVITY_MAX. No octet is a value too: no parameter.
 */
bool urdos_connectivity_valid(const uint8_t *params, size_t len);

/*
 * The 'A1' of a content: DGI '3A07''s value (`legacy` false: 'A1' alone, Table 2), or the ProfileHeader's
 * connectivityParameters (`legacy` true: 'A0' and 'A2' of SGP.02 v4.2 Table 93 passed over, and of several 'A1' "the
 * eUICC SHALL use the first TLV for this protocol"). `params` NULL and `params_len` 0 when there is no 'A1'. False for a
 * content that is no run of BER-TLVs, a tag the table does not have, or an 'A1' that does not read.
 */
bool urdos_connectivity_parse(const uint8_t *data, size_t len, bool legacy, const uint8_t **params, size_t *params_len);

/* The slot's parameters replaced; none (len 0) removes them. Inside the transaction; the slot holds a profile. */
urdos_platform_error urdos_connectivity_store(urdos_platform *platform, uint16_t slot, const uint8_t *params, size_t len);
/* The slot's parameters into `out`; false when it has none (or they do not read). */
bool urdos_connectivity_load(const urdos_platform *platform, uint16_t slot, uint8_t *out, size_t cap, size_t *len);

/*
 * At installation (core/src/pkg_install.c, the ProfileHeader): the header's connectivityParameters value kept for the
 * slot being installed. URDOS_PLATFORM_ERR_PARAMETER for a value that does not read (the installer refuses the header as
 * a bad value); ERR_FULL when the platform has no room.
 */
urdos_platform_error urdos_connectivity_from_header(urdos_platform *platform, uint16_t slot, const uint8_t *value, size_t len);

/*
 * ES6 ConnectivityParametersUpdateByOperator (SGP.32 v1.3 clause 5.4.1) for the ISD-P of `slot`, the STORE DATA's data
 * field whole, the secure channel's protection taken off (core/src/sd_metadata.c, after INSTALL [for personalisation]):
 * DGI '3A07' with its length (GPCS v2.4 clause 11.1.12: "a single byte for length < 255 and ... three bytes with a leading 0xFF for length >= 255"), and nothing
 * behind it. Its 'A1' replaces the parameters the slot had; a '3A07' with no 'A1' removes them. Answers as GPCS v2.4
 * clause 11.11.3.2 has them: '90 00', '6A 80' for data that does not read, '6A 88' for another DGI, '6A 84' when the
 * platform has no room. Inside the transaction.
 */
#define URDOS_CONNECTIVITY_DGI 0x3A07u
urdos_sw urdos_connectivity_update(urdos_platform *platform, uint16_t slot, const uint8_t *data, size_t len);

/* ES10b.GetConnectivityParameters ('BF5F', SGP.32 v1.3 clause 5.9.24) in the shape of isdr.c's functions. */
urdos_sw urdos_isdr_get_connectivity(urdos_card *card, size_t request_len, urdos_der_out *out);

#endif
