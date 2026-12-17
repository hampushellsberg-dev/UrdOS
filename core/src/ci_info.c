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
 * UrdOS: what the card keeps of each CI certificate beside its key (core/include/urdos/ci_info.h).
 */
#include "urdos/ci_info.h"

#include <string.h>

#include "urdos/crypto.h"

_Static_assert(URDOS_CI_INFO_NAME_AT + URDOS_SHA256_LEN == URDOS_CI_INFO_RECORD, "a record ends with the subject's hash");
_Static_assert(URDOS_CI_INFO_OID_AT + 1u + URDOS_CI_INFO_OID_MAX == URDOS_CI_INFO_NAME_AT, "the OID's room before the hash");
_Static_assert(URDOS_CI_INFO_OID_MAX == URDOS_RSP_OID_MAX, "the CI OID is held to the card's bound of an OID");

bool urdos_ci_info_record(urdos_rsp_span ci_certificate, uint8_t out[URDOS_CI_INFO_RECORD])
{
    urdos_rsp_fields f;
    uint8_t record[URDOS_CI_INFO_RECORD];

    if (!urdos_rsp_certificate_fields(ci_certificate, &f) || f.serial.len == 0u || f.serial.len > URDOS_CI_INFO_SERIAL_MAX ||
        f.oid.len == 0u || f.oid.len > URDOS_CI_INFO_OID_MAX) {
        return false;
    }
    memset(record, 0, sizeof(record));
    record[0] = (uint8_t)f.serial.len;
    memcpy(&record[1], f.serial.data, f.serial.len);
    record[URDOS_CI_INFO_OID_AT] = (uint8_t)f.oid.len;
    memcpy(&record[URDOS_CI_INFO_OID_AT + 1u], f.oid.data, f.oid.len);
    if (!urdos_sha256(f.subject.data, f.subject.len, &record[URDOS_CI_INFO_NAME_AT])) {
        return false;
    }
    memcpy(out, record, sizeof(record));
    return true;
}

bool urdos_ci_info_read(const urdos_platform *platform, size_t ci_count, uint8_t scratch[URDOS_CI_INFO_MOST])
{
    size_t len = 0u;

    return platform != NULL && ci_count <= URDOS_CI_INFO_KEYS_MAX &&
           urdos_platform_get(platform, URDOS_PLATFORM_CI_INFO, scratch, URDOS_CI_INFO_MOST, &len) && len >= 1u &&
           scratch[0] == URDOS_CI_INFO_FORMAT && len == 1u + ci_count * URDOS_CI_INFO_RECORD;
}

const uint8_t *urdos_ci_info_at(const uint8_t *item, size_t index)
{
    return &item[1u + index * URDOS_CI_INFO_RECORD];
}

bool urdos_ci_name_holds(const urdos_platform *platform, size_t ci_count, size_t index, urdos_rsp_span issuer,
                         uint8_t scratch[URDOS_CI_INFO_MOST])
{
    uint8_t hash[URDOS_SHA256_LEN];

    if (index >= ci_count || !urdos_ci_info_read(platform, ci_count, scratch)) {
        return true;
    }
    /* A record of no serial number is a key the card held before CI_INFO: nothing is known of its name. */
    if (urdos_ci_info_at(scratch, index)[0] == 0u) {
        return true;
    }
    if (issuer.data == NULL || issuer.len == 0u || !urdos_sha256(issuer.data, issuer.len, hash)) {
        return false;
    }
    return memcmp(hash, &urdos_ci_info_at(scratch, index)[URDOS_CI_INFO_NAME_AT], URDOS_SHA256_LEN) == 0;
}
