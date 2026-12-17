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
 * UrdOS: the privileges of a security domain, the one home of their table.
 *
 * The coding is GlobalPlatform Card Specification v2.4 clause 11.1.2, Tables 11-7 to 11-9 (page 160): 22 privileges on
 * three octets and two RFU bits; what each means is Table 6-1 (clause 6.6.1, pages 77 and 78). Which a card supports is
 * the UICC Configuration v2.0 Table 3-1 (clause 3.1.1, page 10). Which a domain of an eUICC may hold is SGP.02 v4.2 Annex
 * C (pages 433 to 439), which SGP.22 v2.7 Annex A makes applicable to the ISD-R, the ECASD, the ISD-P, the MNO-SD and
 * a profile's applications, and SGP.32 v1.3 clauses 2.4.2 to 2.4.5 take from SGP.22 v2.7. The map of privilege by
 * domain kind and command is in core/src/sd_privilege.c.
 */
#ifndef URDOS_PRIVILEGE_H
#define URDOS_PRIVILEGE_H

#include <stdbool.h>
#include <stdint.h>

#define URDOS_PRIVILEGES_LEN 3u

/* A bit of the three octets as one number, octet 1 the highest (Tables 11-7 to 11-9: byte 1, byte 2, byte 3). */
#define URDOS_PRIV_BIT(octet, bit) ((uint32_t)(bit) << (8u * (2u - (unsigned)(octet))))

/* Support by UICC Configuration v2.0 Table 3-1; NONE: the privilege is newer than the table (20 and 21 of GPCS v2.4). */
typedef enum {
    URDOS_PRIV_MOC_M = 1,
    URDOS_PRIV_MOC_C1, /* "If the implementation supports Delegated Management" */
    URDOS_PRIV_MOC_C2, /* "If the implementation supports Contactless Services" */
    URDOS_PRIV_MOC_O,
    URDOS_PRIV_MOC_NONE
} urdos_privilege_moc;

/*
 * What this card does with a privilege:
 * - ENFORCED: the installer of a profile (PE-SecurityDomain) or a command of the card consults it now, and a test has
 *   both answers;
 * - NOT_SUPPORTED: the card does not have the function; a profile that grants it is answered feature-not-supported
 *   (TCA v3.4.1 clause 8.11), aborted when the element is mandated, else the privilege is not stored;
 * - WAITS_G5: stored as granted; what consults it comes with the applet runtime or the org.globalplatform API
 *   , named in core/src/sd_privilege.c.
 */
typedef enum {
    URDOS_PRIV_ENFORCED = 1,
    URDOS_PRIV_NOT_SUPPORTED,
    URDOS_PRIV_WAITS_G5
} urdos_privilege_state;

/*
 * Of an ENFORCED privilege, what is consulted now: its own function (LIVE: Global Lock at SET STATUS, Global Registry at
 * GET STATUS, Trusted Path at INSTALL [for personalization], the refusal that is all Card Lock, Card Terminate and Final
 * Application are on an eUICC, Security Domain at the installer), or only a condition beside it (SIDE: a rule of
 * installation or of PERSONALIZED, while the function itself waits or does not exist here). NONE for the other states.
 */
typedef enum {
    URDOS_PRIV_NOW_NONE = 0,
    URDOS_PRIV_NOW_LIVE,
    URDOS_PRIV_NOW_SIDE
} urdos_privilege_now;

/* What the privilege still waits for: nothing, the applet runtime, or the org.globalplatform API. */
typedef enum {
    URDOS_PRIV_OWES_NOTHING = 0,
    URDOS_PRIV_OWES_G5,
    URDOS_PRIV_OWES_G9
} urdos_privilege_owed;

/*
 * X(number, NAME, octet, bit, moc, state, now, owed): GPCS v2.4 Tables 11-7 to 11-9 whole, 22 rows, by privilege
 * number, and the RFU bits b2 and b1 of byte 3 (URDOS_PRIV_RFU) beside them. DAP Verification and Mandated DAP
 * Verification live (core/src/sd_load.c verifies the DAP Blocks), Ciphered Load File Data Block live (LOAD deciphers
 * 'D4'), Delegated Management supported and live with Token Verification and Receipt Generation (core/src/token.c).
 * Security Domain, Authorized Management and Global Delete live and owed nothing (INSTALL makes supplementary
 * domains, INSTALL, LOAD and DELETE consult Authorized Management, DELETE Global Delete); Self-Removal built (DELETE
 * P2 '20', GPCS v2.4 clause 9.5.5). Table 11-8 names privilege 10 "Token Management" where Table 6-1, the UICC
 * Configuration and SGP.02 v4.2 say "Token Verification": one privilege, the latter name kept. Table 11-7 codes DAP
 * Verification with b8 and b7 set and Mandated DAP Verification with b8, b7 and b1; here each row is its own bit,
 * and what it needs besides (Table 6-1: "Security Domain privilege shall also be set") is urdos_privilege_needs.
 */
#define URDOS_PRIVILEGE_TABLE(X)                                                        \
    X(0u, SECURITY_DOMAIN, 0u, 0x80u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_NOTHING) \
    X(1u, DAP_VERIFICATION, 0u, 0x40u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_NOTHING) \
    X(2u, DELEGATED_MANAGEMENT, 0u, 0x20u, URDOS_PRIV_MOC_C1, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_NOTHING) \
    X(3u, CARD_LOCK, 0u, 0x10u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_NOTHING) \
    X(4u, CARD_TERMINATE, 0u, 0x08u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_NOTHING) \
    X(5u, CARD_RESET, 0u, 0x04u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_SIDE, URDOS_PRIV_OWES_G5) \
    X(6u, CVM_MANAGEMENT, 0u, 0x02u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_SIDE, URDOS_PRIV_OWES_G9) \
    X(7u, MANDATED_DAP_VERIFICATION, 0u, 0x01u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_NOTHING) \
    X(8u, TRUSTED_PATH, 1u, 0x80u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_G5) \
    X(9u, AUTHORIZED_MANAGEMENT, 1u, 0x40u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_NOTHING) \
    X(10u, TOKEN_VERIFICATION, 1u, 0x20u, URDOS_PRIV_MOC_C1, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_NOTHING) \
    X(11u, GLOBAL_DELETE, 1u, 0x10u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_NOTHING) \
    X(12u, GLOBAL_LOCK, 1u, 0x08u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_G5) \
    X(13u, GLOBAL_REGISTRY, 1u, 0x04u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_G5) \
    X(14u, FINAL_APPLICATION, 1u, 0x02u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_NOTHING) \
    X(15u, GLOBAL_SERVICE, 1u, 0x01u, URDOS_PRIV_MOC_O, URDOS_PRIV_WAITS_G5, URDOS_PRIV_NOW_NONE, URDOS_PRIV_OWES_G9) \
    X(16u, RECEIPT_GENERATION, 2u, 0x80u, URDOS_PRIV_MOC_C1, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_NOTHING) \
    X(17u, CIPHERED_LOAD_FILE_DATA_BLOCK, 2u, 0x40u, URDOS_PRIV_MOC_M, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_NOTHING) \
    X(18u, CONTACTLESS_ACTIVATION, 2u, 0x20u, URDOS_PRIV_MOC_C2, URDOS_PRIV_NOT_SUPPORTED, URDOS_PRIV_NOW_NONE, URDOS_PRIV_OWES_NOTHING) \
    X(19u, CONTACTLESS_SELF_ACTIVATION, 2u, 0x10u, URDOS_PRIV_MOC_C2, URDOS_PRIV_NOT_SUPPORTED, URDOS_PRIV_NOW_NONE, URDOS_PRIV_OWES_NOTHING) \
    X(20u, PRIVACY_TRUSTED, 2u, 0x08u, URDOS_PRIV_MOC_NONE, URDOS_PRIV_NOT_SUPPORTED, URDOS_PRIV_NOW_NONE, URDOS_PRIV_OWES_NOTHING) \
    X(21u, SELF_REMOVAL, 2u, 0x04u, URDOS_PRIV_MOC_NONE, URDOS_PRIV_ENFORCED, URDOS_PRIV_NOW_LIVE, URDOS_PRIV_OWES_NOTHING)

typedef enum {
#define URDOS_PRIV_ROW_MASK(number, name, octet, bit, moc, state, now, owed) URDOS_PRIV_##name = (int32_t)URDOS_PRIV_BIT(octet, bit),
    URDOS_PRIVILEGE_TABLE(URDOS_PRIV_ROW_MASK)
#undef URDOS_PRIV_ROW_MASK
    /* Table 11-9: b2 and b1 of byte 3 are RFU. */
    URDOS_PRIV_RFU = (int32_t)URDOS_PRIV_BIT(2u, 0x03u)
} urdos_privilege;

#define URDOS_PRIVILEGE_COUNT 22u

/* The three octets as one number, octet 1 the highest. */
uint32_t urdos_privileges_value(const uint8_t privileges[URDOS_PRIVILEGES_LEN]);
/* Whether the octets hold every bit of `mask` (a privilege, or several or'ed). */
bool urdos_privilege_held(const uint8_t privileges[URDOS_PRIVILEGES_LEN], uint32_t mask);
/* What a privilege needs besides itself (GPCS v2.4 Table 6-1 and Table 11-7; UICC Configuration v2.0 clause 3.1.1). */
uint32_t urdos_privilege_needs(uint32_t privilege);
/* The row of a privilege by its number, 0 to 21: its support, state, what is consulted now, what is owed; false for none. */
typedef struct {
    uint32_t mask;
    urdos_privilege_moc moc;
    urdos_privilege_state state;
    urdos_privilege_now now;
    urdos_privilege_owed owed;
} urdos_privilege_info;
bool urdos_privilege_row(unsigned number, urdos_privilege_info *info);

/*
 * The kinds of domain the card makes a record of (urdos/sd.h). The ISD-R, the ECASD and the ISD-P are native and have
 * none: no command of the card reads their privileges.
 */
typedef enum {
    URDOS_PRIV_KIND_MNO_SD = 0, /* a profile's first domain, its Issuer Security Domain (TCA v3.4.1 clause 8.6.2) */
    URDOS_PRIV_KIND_SSD,        /* a profile's supplementary domain */
    URDOS_PRIV_KIND_ISD_A,      /* the platform's ISD-A, a supplementary domain at the eUICC's level */
    /*
     * An applet instance, an "Application inside a Profile" of SGP.02 v4.3 Table 233
     * (or of the ISD-A): no Security Domain privilege and none reserved for domains
     * (CIC v2.1 clause 5.8.4.4), black Card Lock, Card Terminate and Final Application.
     */
    URDOS_PRIV_KIND_APPLICATION
} urdos_privilege_kind;

/* What urdos_privileges_check finds, in the order it looks. */
typedef enum {
    URDOS_PRIV_OK = 0,
    URDOS_PRIV_RFU_SET,        /* an RFU bit of Table 11-9 */
    URDOS_PRIV_MISSING,        /* Security Domain or Trusted Path absent: UICC Configuration Table 3-2 "M" for every domain */
    URDOS_PRIV_INCOMPLETE,     /* a privilege held without one it needs (urdos_privilege_needs) */
    URDOS_PRIV_EXCLUSIVE,      /* two that GPCS v2.4 clause 6.6.2 makes mutually exclusive */
    URDOS_PRIV_FORBIDDEN,      /* SGP.02 v4.2 Annex C "SHALL NOT be assigned", or a black cell of Table 3-2 for the kind */
    URDOS_PRIV_UNSUPPORTED     /* well formed, with privileges this card does not support: `*unsupported` names them */
} urdos_privilege_verdict;

/*
 * The privileges of a domain of `kind` as a profile package or the image tool gives them. `*unsupported` gets the
 * NOT_SUPPORTED privileges held (0 for any verdict but URDOS_PRIV_UNSUPPORTED); may be NULL.
 */
urdos_privilege_verdict urdos_privileges_check(urdos_privilege_kind kind, const uint8_t privileges[URDOS_PRIVILEGES_LEN], uint32_t *unsupported);

/*
 * Privileges of one octet extended to three (GPCS v2.4 clause 11.5.2.3.2, page 191: "When receiving Privileges coded
 * on one byte ... the OPEN shall extend the privileges to 3 bytes and assign the second and third bytes with the
 * default values defined in section 6.6.2", Table 6-2, page 80): an MNO-SD as the profile's Issuer Security Domain, any
 * other domain as a Supplementary Security Domain. Final Application, a default of the Issuer Security Domain there, is
 * left out for the MNO-SD: on an eUICC it "SHALL NOT be assigned to any security domain" (SGP.02 v4.2 Annex C).
 */
void urdos_privileges_extend(urdos_privilege_kind kind, uint8_t first, uint8_t out[URDOS_PRIVILEGES_LEN]);

/*
 * The UICC Configuration v2.0 clause 3.1.1 "Additional Privilege Assignment Rules" (page 12) for
 * privileges one domain grants another at INSTALL: none of Global Delete, Global Lock, Global
 * Registry, Card Terminate and Card Lock "that it does not have itself"; Authorized Management
 * and Mandated DAP Verification by the ISD alone. The grantor's privileges and whether it is the
 * Issuer Security Domain (the profile's MNO-SD); URDOS_PRIV_FORBIDDEN or URDOS_PRIV_OK.
 */
urdos_privilege_verdict urdos_privileges_grantable(const uint8_t grantor[URDOS_PRIVILEGES_LEN], bool grantor_is_isd,
                                                   const uint8_t granted[URDOS_PRIVILEGES_LEN]);

/* SGP.02 v4.2 Annex C: "this privilege SHALL be unique within a Profile". */
#define URDOS_PRIV_UNIQUE_IN_PROFILE \
    ((uint32_t)URDOS_PRIV_CARD_RESET | (uint32_t)URDOS_PRIV_CVM_MANAGEMENT | (uint32_t)URDOS_PRIV_MANDATED_DAP_VERIFICATION | \
     (uint32_t)URDOS_PRIV_CONTACTLESS_ACTIVATION)

/* The ISD-A's privileges: Security Domain, Trusted Path, Authorized Management. */
#define URDOS_PRIV_ISD_A { 0x80u, 0xC0u, 0x00u }

#endif
