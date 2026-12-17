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
 * UrdOS: the privileges of a security domain (core/include/urdos/privilege.h): what each needs, what a domain of each
 * kind may hold, and the one-octet form extended.
 */
#include <stddef.h>

#include "urdos/privilege.h"

#define MASK(name) ((uint32_t)URDOS_PRIV_##name)

/* SGP.02 v4.2 Annex C (pages 435 and 437): "not applicable and SHALL NOT be assigned to any security domain/Application". */
#define FORBIDDEN_ON_AN_EUICC (MASK(CARD_LOCK) | MASK(CARD_TERMINATE) | MASK(FINAL_APPLICATION))
/*
 * UICC Configuration v2.0 Table 3-2 (page 11): "M" in both the ISD and the SSD column, "the privilege shall be
 * assigned (if supported by the implementation)"; Table 3-1 has both mandatory.
 */
#define EVERY_DOMAIN (MASK(SECURITY_DOMAIN) | MASK(TRUSTED_PATH))
/* GPCS v2.4 clause 6.6.2 (page 79): each "and Delegated Management privileges are mutually exclusive". */
#define EXCLUSIVE_WITH_DELEGATED (MASK(AUTHORIZED_MANAGEMENT) | MASK(TOKEN_VERIFICATION) | MASK(RECEIPT_GENERATION))
/*
 * SGP.02 v4.3 Annex C, Table 233 (pages 439 and 440), the MNO-SD's column. A tick is "the presence
 * of the indicated privilege and its assignment": Security Domain, Trusted Path (EVERY_DOMAIN) and Authorized
 * Management always, and the "**" ticks, "mandatory for cards compliant to GlobalPlatform Card Specification UICC
 * Configuration", which this card claims. A black cell "denotes that the privilege cannot be assigned". The "***" ticks,
 * Token Verification and Receipt Generation "if the Delegated Management privilege is used in the Profile", are a rule
 * across the profile's domains (core/src/pkg_sd.c).
 */
#define MNO_SD_REQUIRED \
    (MASK(AUTHORIZED_MANAGEMENT) | MASK(CVM_MANAGEMENT) | MASK(GLOBAL_DELETE) | MASK(GLOBAL_LOCK) | MASK(GLOBAL_REGISTRY))
#define MNO_SD_BLACK (MASK(DELEGATED_MANAGEMENT) | MASK(CONTACTLESS_ACTIVATION) | MASK(CONTACTLESS_SELF_ACTIVATION))

uint32_t urdos_privileges_value(const uint8_t privileges[URDOS_PRIVILEGES_LEN])
{
    return ((uint32_t)privileges[0] << 16) | ((uint32_t)privileges[1] << 8) | privileges[2];
}

bool urdos_privilege_held(const uint8_t privileges[URDOS_PRIVILEGES_LEN], uint32_t mask)
{
    return (urdos_privileges_value(privileges) & mask) == mask;
}

uint32_t urdos_privilege_needs(uint32_t privilege)
{
    switch (privilege) {
    /* Table 6-1 (pages 77 and 78): "Security Domain privilege shall also be set"; Table 11-7 codes both with b8. */
    case MASK(DAP_VERIFICATION):
    case MASK(DELEGATED_MANAGEMENT):
    case MASK(AUTHORIZED_MANAGEMENT):
    case MASK(SELF_REMOVAL):
        return MASK(SECURITY_DOMAIN);
    /* Table 6-1: "Security Domain privilege and DAP Verification privilege shall also be set"; Table 11-7 b8, b7, b1. */
    case MASK(MANDATED_DAP_VERIFICATION):
        return MASK(SECURITY_DOMAIN) | MASK(DAP_VERIFICATION);
    /*
     * UICC Configuration v2.0 clause 3.1.1 (page 12): "Only a Security Domain with the Authorized Management privilege
     * shall be assigned the Token Verification and Receipt Generation privileges"; CIC v2.1 clause 5.8.4.4 (pages 56
     * and 57): both "reserved for Security Domains".
     */
    case MASK(TOKEN_VERIFICATION):
    case MASK(RECEIPT_GENERATION):
        return MASK(SECURITY_DOMAIN) | MASK(AUTHORIZED_MANAGEMENT);
    /* CIC v2.1 clause 5.8.4.4: "This privilege is reserved for Security Domains". */
    case MASK(GLOBAL_DELETE):
    case MASK(GLOBAL_LOCK):
    case MASK(CIPHERED_LOAD_FILE_DATA_BLOCK):
        return MASK(SECURITY_DOMAIN);
    default:
        return 0u;
    }
}

bool urdos_privilege_row(unsigned number, urdos_privilege_info *info)
{
#define ROW(row_number, name, octet, bit, row_moc, row_state, row_now, row_owed) \
    if (number == (row_number)) {                                                \
        info->mask = MASK(name);                                                 \
        info->moc = (row_moc);                                                   \
        info->state = (row_state);                                               \
        info->now = (row_now);                                                   \
        info->owed = (row_owed);                                                 \
        return true;                                                             \
    }
    URDOS_PRIVILEGE_TABLE(ROW)
#undef ROW
    return false;
}

/* The privileges the card does not support (state NOT_SUPPORTED of the table). */
static uint32_t not_supported(void)
{
    uint32_t mask = 0u;

#define ROW(number, name, octet, bit, moc, state, now, owed) \
    if ((state) == URDOS_PRIV_NOT_SUPPORTED) {     \
        mask |= MASK(name);                        \
    }
    URDOS_PRIVILEGE_TABLE(ROW)
#undef ROW
    return mask;
}

urdos_privilege_verdict urdos_privileges_check(urdos_privilege_kind kind, const uint8_t privileges[URDOS_PRIVILEGES_LEN], uint32_t *unsupported)
{
    uint32_t value = urdos_privileges_value(privileges);
    uint32_t held;

    if (unsupported != NULL) {
        *unsupported = 0u;
    }
    if ((value & (uint32_t)URDOS_PRIV_RFU) != 0u) {
        return URDOS_PRIV_RFU_SET;
    }
    /*
     * An applet: CIC v2.1 clause 5.8.4.4 (pages 54 to 57) has the Security Domain privilege make the new Application a
     * domain, so the caller names the kind by it; the privileges "reserved for Security Domains" without it are what
     * urdos_privilege_needs answers below. Table 3-2's "M" cells are the domains' columns only.
     */
    if (kind == URDOS_PRIV_KIND_APPLICATION) {
        if ((value & MASK(SECURITY_DOMAIN)) != 0u) {
            return URDOS_PRIV_FORBIDDEN;
        }
    } else if ((value & EVERY_DOMAIN) != EVERY_DOMAIN || (kind == URDOS_PRIV_KIND_MNO_SD && (value & MNO_SD_REQUIRED) != MNO_SD_REQUIRED)) {
        return URDOS_PRIV_MISSING;
    }
    for (held = 1u; held <= (uint32_t)MASK(SECURITY_DOMAIN); held <<= 1) {
        uint32_t needs = urdos_privilege_needs(held);

        if ((value & held) != 0u && (value & needs) != needs) {
            return URDOS_PRIV_INCOMPLETE;
        }
    }
    if ((value & MASK(DELEGATED_MANAGEMENT)) != 0u && (value & EXCLUSIVE_WITH_DELEGATED) != 0u) {
        return URDOS_PRIV_EXCLUSIVE;
    }
    /* Table 3-2's black ISD cell and Table 233's black MNO-SD cells: Delegated Management and the two contactless ones. */
    if ((value & FORBIDDEN_ON_AN_EUICC) != 0u || (kind == URDOS_PRIV_KIND_MNO_SD && (value & MNO_SD_BLACK) != 0u)) {
        return URDOS_PRIV_FORBIDDEN;
    }
    if ((value & not_supported()) != 0u) {
        if (unsupported != NULL) {
            *unsupported = value & not_supported();
        }
        return URDOS_PRIV_UNSUPPORTED;
    }
    return URDOS_PRIV_OK;
}

void urdos_privileges_extend(urdos_privilege_kind kind, uint8_t first, uint8_t out[URDOS_PRIVILEGES_LEN])
{
    /*
     * Table 6-2, privileges 8 to 21: the Issuer Security Domain "yes" for Trusted Path, Authorized Management, Token
     * Verification, Global Delete, Global Lock, Global Registry, Final Application and Receipt Generation; a
     * Supplementary Security Domain "yes" for Trusted Path alone.
     */
    uint32_t defaults = (kind == URDOS_PRIV_KIND_MNO_SD)
                            ? (MASK(TRUSTED_PATH) | MASK(AUTHORIZED_MANAGEMENT) | MASK(TOKEN_VERIFICATION) | MASK(GLOBAL_DELETE) |
                               MASK(GLOBAL_LOCK) | MASK(GLOBAL_REGISTRY) | MASK(RECEIPT_GENERATION))
                            : (kind == URDOS_PRIV_KIND_APPLICATION) ? 0u : MASK(TRUSTED_PATH);

    /* Table 6-2's "Other Application" column is "no" for 8 to 21 (CIC v2.1 page 55: "not assigned"). */
    out[0] = first;
    out[1] = (uint8_t)(defaults >> 8);
    out[2] = (uint8_t)defaults;
}

/* UICC Configuration v2.0 clause 3.1.1 (page 12): "any of the privileges listed below that it does not have itself". */
#define GRANTED_ONLY_IF_HELD (MASK(GLOBAL_DELETE) | MASK(GLOBAL_LOCK) | MASK(GLOBAL_REGISTRY) | MASK(CARD_TERMINATE) | MASK(CARD_LOCK))
/* "Only the ISD shall be permitted to assign the Authorized Management privilege" and "... the Mandated DAP Verification privilege". */
#define GRANTED_BY_ISD_ONLY (MASK(AUTHORIZED_MANAGEMENT) | MASK(MANDATED_DAP_VERIFICATION))

urdos_privilege_verdict urdos_privileges_grantable(const uint8_t grantor[URDOS_PRIVILEGES_LEN], bool grantor_is_isd,
                                                   const uint8_t granted[URDOS_PRIVILEGES_LEN])
{
    uint32_t has = urdos_privileges_value(grantor);
    uint32_t gives = urdos_privileges_value(granted);

    if ((gives & GRANTED_ONLY_IF_HELD & ~has) != 0u) {
        return URDOS_PRIV_FORBIDDEN;
    }
    if (!grantor_is_isd && (gives & GRANTED_BY_ISD_ONLY) != 0u) {
        return URDOS_PRIV_FORBIDDEN;
    }
    return URDOS_PRIV_OK;
}
