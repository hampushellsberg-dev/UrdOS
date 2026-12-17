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
 * UrdOS: what the card keeps of each CI certificate beside
 * its key (platform item CI_INFO '7018', rows A321 and A344).
 *
 * SGP.22 v2.7 clause 2.4.2 (page 27): "Each PK.CI.ECDSA SHALL be stored with information coming from the
 * CERT.CI.ECDSA the key is included in, at least: Certificate serial number ...; GSMA Certificate Issuer
 * identifier: GSMA CI OID; Subject Key Identifier". SGP.22 v3.1 clause 2.4.2 (page 32): "eSIM Certificate
 * Issuer OID; Subject Key Identifier". The curve, the key identifier and the key stay CI_KEYS's 87-octet
 * records, which ten readers take as they are; this item holds the rest, one record per CI_KEYS record in
 * the same order, so that no reader of CI_KEYS changes and a card made before the item reads as it did.
 *
 * The item: URDOS_CI_INFO_FORMAT, then per CI key URDOS_CI_INFO_RECORD octets: [0] the serial number's length (1 to
 * 20, RFC 5280 clause 4.1.2.2), [1..20] the contents octets of its INTEGER, zeroes after; [21] the CI OID's length (1
 * to 32, URDOS_RSP_OID_MAX), [22..53] the contents octets of the one registeredID of the CI certificate's
 * subjectAltName (SGP.22 v2.7 clause 4.5.2.1.0.1, Table 9a), zeroes after; [54..85] SHA-256 of the certificate's
 * subject Name with its tag and length, which an issuer name below it is held to (RFC 5280 clause 6.1.1 (d): the trust
 * anchor's name; clause 6.1.3 (a)(4)). A record of serial length 0, all zeroes, is a key the card held before the item
 * was made (a CI key added by the ECASD to a card made without CI_INFO starts the item, urdos/ecasd.h): nothing is
 * known of it, and nothing is held to it.
 */
#ifndef URDOS_CI_INFO_H
#define URDOS_CI_INFO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/platform.h"
#include "urdos/rsp_pki.h"

#define URDOS_CI_INFO_FORMAT 1u
#define URDOS_CI_INFO_RECORD 86u
#define URDOS_CI_INFO_KEYS_MAX 4u
#define URDOS_CI_INFO_MOST (1u + URDOS_CI_INFO_KEYS_MAX * URDOS_CI_INFO_RECORD)
#define URDOS_CI_INFO_SERIAL_MAX 20u
#define URDOS_CI_INFO_OID_AT 21u
#define URDOS_CI_INFO_OID_MAX 32u
#define URDOS_CI_INFO_NAME_AT 54u

/*
 * The record of a CI certificate: its serial number, its one registeredID and the hash of its subject. False, nothing
 * written, for octets that are not a certificate (urdos_rsp_certificate_fields), a serial number of no octet or more
 * than 20, or a subjectAltName without exactly one registeredID of 1 to 32 octets.
 */
bool urdos_ci_info_record(urdos_rsp_span ci_certificate, uint8_t out[URDOS_CI_INFO_RECORD]);

/*
 * The item read for a card with `ci_count` CI keys into `scratch` (URDOS_CI_INFO_MOST octets): true when it is there,
 * of this format and with one record per key. False for a card without it, which holds its CI keys as before.
 */
bool urdos_ci_info_read(const urdos_platform *platform, size_t ci_count, uint8_t scratch[URDOS_CI_INFO_MOST]);
/* The record of CI key `index` in an item urdos_ci_info_read took. */
const uint8_t *urdos_ci_info_at(const uint8_t *item, size_t index);

/*
 * RFC 5280 clause 6.1.3 (a)(4) at the top of a chain: the issuer name of the certificate CI key `index` signed is the
 * CI's subject. True when it is, when the card holds no CI_INFO and when the key's record is of serial length 0 (a card
 * made before it: the key and its identifier are all it has of the CI).
 */
bool urdos_ci_name_holds(const urdos_platform *platform, size_t ci_count, size_t index, urdos_rsp_span issuer,
                         uint8_t scratch[URDOS_CI_INFO_MOST]);

#endif
