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
 * UrdOS: the Secure Element Management Service (GP Amendment I v1.2, "Amd I", October 2024; rows A444 to A459
 * of design/coverage.tsv). core/src/sems.c (the application: SELECT, GET DATA, STORE DATA, its records),
 * core/src/sems_cert.c (CERT.SP.AUT and its chain, the Card Content Management rights), core/src/sems_script.c
 * (PROCESS SCRIPT COMMAND: the Authentication Frame, the key K, the chain of keys and hashes),
 * core/src/sems_cmd.c (the SEMS commands of Table 7-2 the core needs: SEMS_GET_DATA and SEMS_PULL_KEY).
 *
 * The SEMS Application is a native application of the platform (Amd I clause 4.3, "an on-card Application that can
 * process SEMS commands"), associated with the ISD-A, on the platform's file system: its credentials (clause 4.5.1)
 * in a record of its own, the certificates of the CASD keys it signs with (clause 4.5.3) beside it, the owner of
 * every entity a script creates (clauses 4.7.1.1 and 4.11) and the script's execution status (clause 4.14) in
 * records of their own. The store's pages are ciphered, and every key taken out of a record is wiped after its use.
 */
#ifndef URDOS_SEMS_H
#define URDOS_SEMS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"
#include "urdos/sw.h"

struct urdos_card;

/* ---- Annex A, Table A-1 (page 111): the identifiers ---- */

#define URDOS_SEMS_RID 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u
#define URDOS_SEMS_NAME 0x53u, 0x45u, 0x4Du, 0x53u /* "SEMS" */
/* "GP RID || SEMS || 00 || version (2 bytes)": the ELF, its version '01 00'. */
#define URDOS_SEMS_ELF_AID { URDOS_SEMS_RID, URDOS_SEMS_NAME, 0x00u, 0x01u, 0x00u }
/* "ELF AID with masked version set to '00 00'". */
#define URDOS_SEMS_MODULE_AID { URDOS_SEMS_RID, URDOS_SEMS_NAME, 0x00u, 0x00u, 0x00u }
/* "EM AID || 01": thirteen octets, as Table 6-11's '84' "13" has it. */
#define URDOS_SEMS_INSTANCE_AID { URDOS_SEMS_RID, URDOS_SEMS_NAME, 0x00u, 0x00u, 0x00u, 0x01u }
/* The SEMS Updater: "GP RID || SEMS || FF || version", its module the version masked to 'FF FF', its instance "|| 01". */
#define URDOS_SEMS_UPDATER_ELF_AID { URDOS_SEMS_RID, URDOS_SEMS_NAME, 0xFFu, 0x01u, 0x00u }
#define URDOS_SEMS_UPDATER_INSTANCE_AID { URDOS_SEMS_RID, URDOS_SEMS_NAME, 0xFFu, 0xFFu, 0xFFu, 0x01u }
#define URDOS_SEMS_ELF_AID_LEN 12u
#define URDOS_SEMS_INSTANCE_AID_LEN 13u

/* Table A-2: the two states of the SEMS Application. */
#define URDOS_SEMS_SELECTABLE 0x5Au
#define URDOS_SEMS_PERSONALIZED 0xA5u

/* Table 6-11 '9F08': the version of the SEMS Application, the ELF's ('01 00'). */
#define URDOS_SEMS_VERSION_HI 0x01u
#define URDOS_SEMS_VERSION_LO 0x00u

/* ---- the lengths of clause 4.5 and Tables 6-3, 4-2 ---- */

#define URDOS_SEMS_CA_ID_LEN 16u       /* '42' CA-SEMS Identifier */
#define URDOS_SEMS_KEY_ID_LEN 8u       /* '45' CA-SEMS signature verification key identifier */
#define URDOS_SEMS_ENC_ID_LEN 24u      /* '43' SK.CA-SEMS.ENC Identifier */
#define URDOS_SEMS_HOLDER_LEN 16u      /* '5F20' certificate holder */
#define URDOS_SEMS_SERIAL_LEN 16u      /* '93' certificate serial number */
#define URDOS_SEMS_POINT_LEN 65u       /* '04' || X || Y */
#define URDOS_SEMS_SCALAR_LEN 32u      /* "ECC key lengths of 256 bits" (clause 4.6.3.1) */
#define URDOS_SEMS_SIGNATURE_LEN 64u   /* '5F37': r || s */
#define URDOS_SEMS_AES_LEN 16u         /* "the key size of this AES key K is 128 bits" (clause 4.6.1) */
#define URDOS_SEMS_HASH_LEN 32u        /* SHA-256 */
/* Clause 4.5.2: "a maximum length of 512 bytes for the SP certificate shall be supported". */
#define URDOS_SEMS_CERT_MAX 512u
/* A certificate's whole TLV: '7F21', a length of three octets, 512 octets of value. */
#define URDOS_SEMS_IN_MAX (URDOS_SEMS_CERT_MAX + 5u)
/* Clause 5.1.1: "The maximum length of any (single) plaintext SEMS command ... is 192 bytes", 208 of ciphertext. */
#define URDOS_SEMS_COMMAND_MAX 192u
#define URDOS_SEMS_CIPHERTEXT_MAX 208u
/* Clause 7.16.4: "The command returns at maximum the next 245 bytes". */
#define URDOS_SEMS_GET_DATA_CHUNK 245u
/*
 * SEMS_PULL_KEY_GP's data and response. The response of scenario #1 (Table 7-28) with an RSA
 * key of 2048 bits, the largest the card takes: the signature with its length (3 + 256) and
 * the Remainder Data with its length (3 + Table 3-20 of Amd A: 1 + 16 + 1 + 127 + 3 + 256).
 * The data of Table 7-23 is shorter: 35 octets before 'A6', 'A6' of 129, '7F49' of 270.
 */
#define URDOS_SEMS_GP_MAX (3u + 256u + 3u + 1u + 16u + 1u + 127u + 3u + 256u)
/*
 * Table 7-24 (page 95), the members of SEMS_PULL_KEY_GP's 'A6' as read: X(tag, name, least, most,
 * mandatory), each once. '91' is "Var.", '45' and '84' "1-n" (up to what 'A6' of 127 octets holds); '84'
 * is Conditional (scenario #3 with b3) and read as Optional by the table, its condition by the scenario.
 */
#define URDOS_SEMS_GP_CRT_ROWS(X)        \
    X(0x90u, MODE, 1u, 2u, true)         \
    X(0x95u, USAGE, 1u, 1u, true)        \
    X(0x96u, ACCESS, 1u, 1u, false)      \
    X(0x80u, TYPE, 1u, 1u, true)         \
    X(0x81u, LENGTH, 1u, 1u, true)       \
    X(0x82u, ID, 1u, 1u, false)          \
    X(0x83u, VERSION, 1u, 1u, false)     \
    X(0x91u, COUNTER, 1u, 127u, false)   \
    X(0x45u, SDIN, 1u, 127u, false)      \
    X(0x84u, HOST_ID, 1u, 127u, false)
/* The certificates of a chain whose '53' the card keeps (the chain is three deep at most: a root, one CA, the SP). */
#define URDOS_SEMS_CHAIN_MAX 3u
#define URDOS_SEMS_RIGHTS_MAX 320u
#define URDOS_SEMS_DEVICE_ID_MAX 255u

/* ---- the status words of Amd I beside Table 10.16 (Tables 6-8, 6-12, 7-1) ---- */

#define URDOS_SEMS_SW_FORWARD ((urdos_sw)0x6310u)    /* Table 7-1: "the data response field contains an APDU to be forwarded" */
#define URDOS_SEMS_SW_UPDATER ((urdos_sw)0x6320u)    /* Table 6-8: "SEMS Updater shall be selected" */
#define URDOS_SEMS_SW_NO_SM_DO ((urdos_sw)0x6987u)   /* Table 6-8: "Expected secure messaging data object missing" */
#define URDOS_SEMS_SW_NOT_SUPPORTED ((urdos_sw)0x6F12u) /* Table 6-8: "SEMS command not supported" */
#define URDOS_SEMS_SW_NOT_SELECTED ((urdos_sw)0x6999u)  /* clause 4.7.1.2, Table 6-12 */

/*
 * Table 7-2 whole (page 76): X(tag, name, built, why). `built` says whether this card executes the command;
 * the others answer '6F12' ("SEMS command not supported", Table 6-8), each for the reason beside it (the
 * virtual I/O, the PERSO block, the loading, installing and deleting commands built). The rest of the table
 * (core/src/sems_keys.c, core/src/sems_elf.c); the two commands of GP Amendment H's ELF Upgrade are
 * executed only while the ELF Upgrade Process is switched on (urdos/elf_upgrade.h urdos_elf_upgrade_on),
 * '6F12' otherwise, as a domain answers MANAGE ELF UPGRADE '6D00' then (urdos_sems_command_built).
 */
#define URDOS_SEMS_COMMAND_ROWS(X)                                                                                   \
    X(0x49u, SELECT, true, "")                                                                                       \
    X(0x4Au, APDU, true, "")                                                                                         \
    X(0x4Eu, BEGIN_PERSO, true, "")                                                                                  \
    X(0x4Fu, END_PERSO, true, "")                                                                                    \
    X(0x51u, INSTALL_FOR_LOAD, true, "")                                                                             \
    X(0x52u, LOAD, true, "")                                                                                         \
    X(0x53u, INSTALL_FOR_INSTALL, true, "")                                                                          \
    X(0x54u, DELETE, true, "")                                                                                       \
    X(0x56u, PULL_KEY, true, "")                                                                                     \
    X(0x57u, GET_DATA, true, "")                                                                                     \
    X(0x58u, BINDING_SE, true, "")                                                                                   \
    X(0x59u, KEY_ROTATION, true, "")                                                                                 \
    X(0x5Bu, STORE_KEY, true, "")                                                                                    \
    X(0x5Du, PULL_KEY_GP, true, "")                                                                                  \
    X(0x5Eu, BEGIN_MANAGE_ELF_UPGRADE, true, "with the ELF Upgrade Process switched on (urdos_elf_upgrade_on)")      \
    X(0x5Fu, END_MANAGE_ELF_UPGRADE, true, "with the ELF Upgrade Process switched on (urdos_elf_upgrade_on)")

/*
 * Clause 7.4.2 whole (page 78), what SEMS_APDU does with a CAPDU it is given: X(name, ins, p1 mask, p1 value, rule).
 * The rows are read in their order and the first whose INS and P1 (under the mask; b8, the chaining bit, is never in a
 * mask) match decides; a CAPDU no row names goes to the Target "but may further be rejected because of the current
 * security level". The INSTALL roles by GPCS v2.4 Table 11-41 (b2 [for load], b3 [for install], b4 [for make
 * selectable], b5 [for extradition], b6 [for personalization], b7 [for registry update]); MANAGE ELF UPGRADE's start by
 * Amd H v1.1 Table 4-3 (b1).
 */
typedef enum {
    URDOS_SEMS_APDU_REFUSED = 1,  /* "shall not be a SELECT command": '6985' at any Target */
    URDOS_SEMS_APDU_NOT_AT_SD,    /* "shall not be one of the following ... [when] the selected Application is a Security Domain" */
    URDOS_SEMS_APDU_INSTALL_RIGHT, /* allowed for an Application of the holder, or with the Install privilege of a '4D' */
    URDOS_SEMS_APDU_STATUS_RIGHT, /* allowed for an Application of the holder, or with the Get/Set Status privilege of a '4D' */
    URDOS_SEMS_APDU_AFTER_BEGIN   /* "the previous command ... shall be a SEMS_BEGIN_MANAGE_ELF_UPGRADE; otherwise ... '6985'" */
} urdos_sems_apdu_rule;

#define URDOS_SEMS_APDU_ROWS(X)                                                                  \
    X(SELECT, 0xA4u, 0x00u, 0x00u, URDOS_SEMS_APDU_REFUSED)                                      \
    X(INSTALL_FOR_LOAD, 0xE6u, 0x02u, 0x02u, URDOS_SEMS_APDU_NOT_AT_SD)                          \
    X(INSTALL_FOR_INSTALL, 0xE6u, 0x04u, 0x04u, URDOS_SEMS_APDU_NOT_AT_SD)                       \
    X(DELETE, 0xE4u, 0x00u, 0x00u, URDOS_SEMS_APDU_NOT_AT_SD)                                    \
    X(INSTALL_FOR_PERSONALIZATION, 0xE6u, 0x7Fu, 0x20u, URDOS_SEMS_APDU_INSTALL_RIGHT)           \
    X(INSTALL_FOR_EXTRADITION, 0xE6u, 0x7Fu, 0x10u, URDOS_SEMS_APDU_INSTALL_RIGHT)               \
    X(INSTALL_FOR_REGISTRY_UPDATE, 0xE6u, 0x7Fu, 0x40u, URDOS_SEMS_APDU_INSTALL_RIGHT)           \
    X(GET_STATUS, 0xF2u, 0x00u, 0x00u, URDOS_SEMS_APDU_STATUS_RIGHT)                             \
    X(SET_STATUS, 0xF0u, 0x00u, 0x00u, URDOS_SEMS_APDU_STATUS_RIGHT)                             \
    X(MANAGE_ELF_UPGRADE_START, 0xEAu, 0x01u, 0x01u, URDOS_SEMS_APDU_AFTER_BEGIN)

typedef enum {
#define X(name, ins, mask, value, rule) URDOS_SEMS_APDU_##name,
    URDOS_SEMS_APDU_ROWS(X)
#undef X
    URDOS_SEMS_APDU_COUNT
} urdos_sems_apdu_row;

/* The row of clause 7.4.2 a CAPDU's INS and P1 match, URDOS_SEMS_APDU_COUNT for none; its rule. */
urdos_sems_apdu_row urdos_sems_apdu_row_of(uint8_t ins, uint8_t p1);
urdos_sems_apdu_rule urdos_sems_apdu_rule_of(urdos_sems_apdu_row row);

typedef enum {
#define X(tag, name, built, why) URDOS_SEMS_CMD_##name,
    URDOS_SEMS_COMMAND_ROWS(X)
#undef X
    URDOS_SEMS_CMD_COUNT
} urdos_sems_command;

/* The row of a command tag; URDOS_SEMS_CMD_COUNT for a tag Table 7-2 does not have. */
urdos_sems_command urdos_sems_command_of(uint8_t tag);
uint8_t urdos_sems_command_tag(urdos_sems_command row);
/* Whether the card executes the command now (Table 7-2's `built`, and for '5E' and '5F' the ELF Upgrade Process switched on). */
bool urdos_sems_command_built(urdos_sems_command row);

/*
 * Table 4-2 whole (pages 32-33), the members of '7F21' in their order: X(tag, name, min, max, mandatory). '53' is
 * "Conditional" (at least once in the chain, clause 4.5.2.1's page 35) and its length is the certificate's to bound.
 */
#define URDOS_SEMS_CERT_ROWS(X)                       \
    X(0x93u, SERIAL, 16u, 16u, true)                  \
    X(0x42u, CA_ID, 16u, 16u, true)                   \
    X(0x5F20u, HOLDER, 16u, 16u, true)                \
    X(0x95u, KEY_USAGE, 1u, 1u, true)                 \
    X(0x5F25u, EFFECTIVE, 4u, 4u, false)              \
    X(0x5F24u, EXPIRATION, 4u, 4u, false)             \
    X(0x45u, KEY_ID, 8u, 8u, true)                    \
    X(0x53u, PERMISSIONS, 10u, URDOS_SEMS_CERT_MAX, false) \
    X(0x5F37u, SIGNATURE, 64u, 64u, true)             \
    X(0x7F49u, PUBLIC_KEY, 67u, 71u, true)

typedef enum {
#define X(tag, name, min, max, mandatory) URDOS_SEMS_MEMBER_##name,
    URDOS_SEMS_CERT_ROWS(X)
#undef X
    URDOS_SEMS_MEMBER_COUNT
} urdos_sems_cert_member;

/*
 * The members of '53' (Table 4-2, any order: "The tag order shall be as described in Table 4-2 except for the sub-tags of
 * tag '53'"): X(tag, name, min, max, many). '48' is mandatory in a '53'.
 */
#define URDOS_SEMS_PERMISSION_ROWS(X)     \
    X(0x48u, RIGHTS, 8u, 8u, false)       \
    X(0xC9u, ASP, 0u, 30u, false)         \
    X(0xC5u, SD_PRIVILEGES, 1u, 3u, false) \
    X(0xC6u, APP_PRIVILEGES, 1u, 3u, false) \
    X(0x4Bu, LICENSE, 6u, 17u, true)      \
    X(0x4Cu, SEMS_PRIVILEGES, 1u, 1u, false) \
    X(0x4Du, POLICY, 6u, 17u, true)

/* Table 4-2: "If tag 'C5' is not present, then 'C5' is equal to 'FF EF F0'"; 'C6' "equal to '1E 87 30'". */
#define URDOS_SEMS_C5_DEFAULT { 0xFFu, 0xEFu, 0xF0u }
#define URDOS_SEMS_C6_DEFAULT { 0x1Eu, 0x87u, 0x30u }

/* Table 4-4: the four counters of '48', two octets each. */
typedef enum {
    URDOS_SEMS_RIGHT_AMSD = 0,  /* "Number of SDs with AM that may be created" */
    URDOS_SEMS_RIGHT_SD,        /* "Number of SDs without AM that may be created" */
    URDOS_SEMS_RIGHT_ELF,       /* "Number of ELFs that may be loaded" */
    URDOS_SEMS_RIGHT_APP,       /* "Number of Application instances (i.e. excluding SD) that may be created" */
    URDOS_SEMS_RIGHT_COUNT
} urdos_sems_right;

/* Table 4-5: '4C', b2 and b3; b8 to b4 and b1 RFU. */
#define URDOS_SEMS_PRIV_CA_SEMS 0x02u
#define URDOS_SEMS_PRIV_PROVIDER 0x04u
#define URDOS_SEMS_PRIV_RFU 0xF9u
/* Table 4-8: the policy byte of '4D', b1 to b4; b8 to b5 RFU. */
#define URDOS_SEMS_POLICY_INSTALL 0x01u
#define URDOS_SEMS_POLICY_DELETE 0x02u
#define URDOS_SEMS_POLICY_ELF_UPDATE 0x04u
#define URDOS_SEMS_POLICY_STATUS 0x08u
#define URDOS_SEMS_POLICY_RFU 0xF0u

/* Table 4-6, the members of 'C9': X(tag, the lengths it may have). */
#define URDOS_SEMS_ASP_ROWS(X) \
    X(0x82u, 4u, 8u)           \
    X(0x83u, 4u, 4u)           \
    X(0x87u, 4u, 8u)

/*
 * GPCS v2.4 Table B-2 whole (page 247), the Key Parameter Reference of '8F': X(reference, name, sems). Clause 4.6.3.1:
 * "supports only curves with ECC key lengths of 256 bits", and of those this card computes on P-256 and brainpoolP256r1
 * (urdos/rsp_pki.h); brainpoolP256t1 and sm2p256v1 are curves of 256 bits the card has no arithmetic for, the others
 * are longer. '0A' to '3F' RFU, '40' to '7F' proprietary and local: none taken.
 */
#define URDOS_SEMS_CURVE_ROWS(X)       \
    X(0x00u, P256, true)               \
    X(0x01u, P384, false)              \
    X(0x02u, P521, false)              \
    X(0x03u, BRAINPOOL_P256R1, true)   \
    X(0x04u, BRAINPOOL_P256T1, false)  \
    X(0x05u, BRAINPOOL_P384R1, false)  \
    X(0x06u, BRAINPOOL_P384T1, false)  \
    X(0x07u, BRAINPOOL_P512R1, false)  \
    X(0x08u, BRAINPOOL_P512T1, false)  \
    X(0x09u, SM2P256V1, false)
#define URDOS_SEMS_CURVE_DEFAULT 0x03u /* clause 4.6.3.1: "shall be based on the ECC curve brainpoolP256r" */
/* The curve of urdos/rsp_pki.h for a reference of Table B-2 SEMS takes; URDOS_RSP_CURVE_NONE (0) for any other. */
uint8_t urdos_sems_curve(uint8_t reference);

/* ---- CERT.SP.AUT (clause 4.5.2) ---- */

typedef struct {
    const uint8_t *whole;        /* the '7F21' TLV */
    size_t whole_len;
    const uint8_t *signed_head;  /* Table 4-3: the members '93' up to the one before '5F37' */
    size_t signed_head_len;
    const uint8_t *public_key;   /* '7F49' whole: the second part of what is signed */
    size_t public_key_len;
    const uint8_t *serial;
    const uint8_t *ca_id;
    const uint8_t *holder;
    const uint8_t *key_id;
    const uint8_t *permissions;  /* the value of '53', NULL without one */
    size_t permissions_len;
    const uint8_t *signature;    /* r || s */
    const uint8_t *point;        /* '86': '04' || X || Y */
    uint8_t curve_reference;     /* '8F', or URDOS_SEMS_CURVE_DEFAULT */
} urdos_sems_cert;

/*
 * Why a certificate is refused, each with the status word clause 6.2.5.1 gives it ('6A80' for the format, '6982' for the
 * signature): the reason is kept so a test reaches the check it names.
 */
typedef enum {
    URDOS_SEMS_CERT_OK = 0,
    URDOS_SEMS_CERT_NOT_7F21,      /* "The length of a TLV including tag '7F21' is incorrect" */
    URDOS_SEMS_CERT_TOO_LONG,      /* clause 4.5.2: longer than 512 bytes, "may reject" */
    URDOS_SEMS_CERT_MEMBER_LENGTH, /* a member of a length Table 4-2 does not give */
    URDOS_SEMS_CERT_ORDER,         /* "The tag order of CERT.SP.AUT is incorrect" (or a tag twice, or one the table lacks) */
    URDOS_SEMS_CERT_MISSING,       /* "A mandatory tag of CERT.SP.AUT is missing" */
    URDOS_SEMS_CERT_USAGE,         /* "The data field of tag '95' is other than '82'" */
    URDOS_SEMS_CERT_KEY_FORMAT,    /* "The format of PK.SP.AUT is incorrect; e.g. leading '04' is missing" */
    URDOS_SEMS_CERT_CURVE,         /* '8F' names a curve clause 4.6.3.1 or this card does not take */
    URDOS_SEMS_CERT_PERMISSIONS,   /* a '53' whose members do not hold to Table 4-2 */
    URDOS_SEMS_CERT_CA_ID,         /* "Tag '42' ... does not match the CA-SEMS identifier stored"; a child's not its parent's '5F20' */
    URDOS_SEMS_CERT_KEY_ID,        /* "Tag '45' ... does not match the CA-SEMS signature verification key identifier stored" */
    URDOS_SEMS_CERT_SIGNATURE,     /* "If the signature is incorrect, SW '6982' shall be returned" */
    URDOS_SEMS_CERT_NOT_CHECKED    /* the crypto library failed: nothing decided ('6F00') */
} urdos_sems_cert_verdict;

/* The members of a certificate read and held to Table 4-2 and to the members of '53' (no signature checked). */
urdos_sems_cert_verdict urdos_sems_cert_read(const uint8_t *data, size_t len, urdos_sems_cert *cert);
/*
 * The signature of a read certificate with an issuer's key (`curve` of urdos/rsp_pki.h, `point` '04' || X || Y), over
 * Table 4-3: the members before '5F37' followed by '7F49' (ECDSA of GPCS v2.4 B.4.3, SHA-256, r || s).
 */
urdos_sems_cert_verdict urdos_sems_cert_verify(const urdos_sems_cert *cert, uint8_t curve, const uint8_t point[URDOS_SEMS_POINT_LEN]);
/* The status word of clause 6.2.5.1 for a verdict. */
urdos_sw urdos_sems_cert_sw(urdos_sems_cert_verdict verdict);

/* ---- the Card Content Management rights of the chain (clauses 4.4, 4.5.2, Tables 4-4 to 4-8) ---- */

/*
 * The '53' values of the certificates of the chain, in their order. Clause 4.5.2: "The most constrained permission over
 * the CERT.SP.AUT certificate of the chain is considered"; a certificate without '53' constrains nothing.
 */
typedef struct {
    uint8_t count;
    const uint8_t *value[URDOS_SEMS_CHAIN_MAX];
    size_t len[URDOS_SEMS_CHAIN_MAX];
} urdos_sems_rights;

/* The lowest counter of Table 4-4 over the chain (0 when no '53' is there). */
uint16_t urdos_sems_right_limit(const urdos_sems_rights *r, urdos_sems_right right);
/*
 * Whether the holder may create one more of `right`, having `already` of them on the card (clause 4.4 and clause 7.9.2:
 * the SD, ELF and Application counters are "not applicable if the same certificate allows the instantiation of an AMSD").
 */
bool urdos_sems_right_allows(const urdos_sems_rights *r, urdos_sems_right right, uint16_t already);
/* 'C5' (`sd` true) or 'C6' over the chain, three octets, the defaults where a '53' has none; each octet the AND of the chain's. */
void urdos_sems_allowed_privileges(const urdos_sems_rights *r, bool sd, uint8_t out[3]);
/* Whether the privileges of an INSTALL (1 or 3 octets, GPCS v2.4 clause 11.1.2) are within 'C5' or 'C6' (clause 7.9.2). */
bool urdos_sems_privileges_allowed(const urdos_sems_rights *r, bool sd, const uint8_t *privileges, size_t len);
/* '4C' over the chain: the bits every '53' sets (0 when one has no '4C'). */
uint8_t urdos_sems_privileges(const urdos_sems_rights *r);
/* '4B': the lowest number of instances over the chain for the ELF `aid`; false when a '53' of the chain has no licence for it. */
bool urdos_sems_license(const urdos_sems_rights *r, const uint8_t *aid, size_t aid_len, uint8_t *count);
/* '4D': the policy bits (Table 4-8) every '53' of the chain gives `aid`; 0 when one gives none. */
uint8_t urdos_sems_policy(const urdos_sems_rights *r, const uint8_t *aid, size_t aid_len);
/*
 * Table 4-7 (page 37): the bit of a mask of 'C9' for a value of an Application Specific Parameter: "the position of tag
 * '82' of the ASP shifted by 3 to the right". `mask` big-endian of 4 or 8 octets; `asp` of 1 or 2 octets (two: the low
 * octet against the 32 least significant bits, the high one against the 32 most significant). False for any other length.
 */
bool urdos_sems_asp_bit(const uint8_t *mask, size_t mask_len, const uint8_t *asp, size_t asp_len);
/*
 * The members '82', '83' and '87' of an install's Application Specific Parameters (`asp`, the TLVs) held to 'C9' of every
 * '53' of the chain: "If tag 'C9' is not present, no restrictions apply"; a member the 'C9' does not name is free too.
 */
bool urdos_sems_asp_allowed(const urdos_sems_rights *r, const uint8_t *asp, size_t asp_len);

/* ---- the key derivation and the chain of the script (clauses 4.6.1 to 4.6.3) ---- */

/* Clause 4.6.3.5: K, "the most significant 128 bits" of SHA-256 over the shared secret. */
bool urdos_sems_kdf(const uint8_t *shared, size_t shared_len, uint8_t key[URDOS_SEMS_AES_LEN]);

/* ---- the application's records (on the platform's file system, object kinds 26 to 29) ---- */

/* What the image personalizes (clause 4.5.1: "The process of provisioning ... is out of scope"). */
typedef struct {
    uint8_t ca_id[URDOS_SEMS_CA_ID_LEN];
    uint8_t key_id[URDOS_SEMS_KEY_ID_LEN];
    uint8_t enc_id[URDOS_SEMS_ENC_ID_LEN];
    uint8_t enc_curve;                         /* Table B-2 reference of SK.CA-SEMS.ENC */
    uint8_t enc_private[URDOS_SEMS_SCALAR_LEN]; /* SK.CA-SEMS.ENC */
    uint8_t aut_curve;                         /* of PK.CA-SEMS.AUT */
    uint8_t aut_public[URDOS_SEMS_POINT_LEN];  /* PK.CA-SEMS.AUT */
    uint8_t casd_curve;                        /* of SK.CASD.ECDSA */
    uint8_t casd_private[URDOS_SEMS_SCALAR_LEN]; /* SK.CASD.ECDSA */
} urdos_sems_credentials;

/* The SEMS Application made on the platform's file system, SELECTABLE, associated with the domain at `associated`. */
urdos_fs_error urdos_sems_make(urdos_fs *fs, uint8_t associated);
/* Whether `fs` has a SEMS Application; its state and associated domain. */
bool urdos_sems_present(const urdos_fs *fs, uint8_t *state, uint8_t *associated);
/*
 * Its credentials written (every key checked on its curve: '6A80' otherwise) and, with CERT.CASD.ECDSA given, the state
 * PERSONALIZED (Table A-2: "personalized with all needed credentials defined in section 4.5").
 */
urdos_sw urdos_sems_personalize(urdos_fs *fs, const urdos_sems_credentials *c);
/*
 * A certificate of the CASD keys (`which` the search criterion of Table 7-36: 'A0' CERT.CASD.ECDSA, '01' CERT.CASD.AUT,
 * '03' CERT.CASD.ECKA), the '7F21' TLV whole; CERT.CASD.ECDSA read against Table 4-9 first ('6A80').
 */
urdos_sw urdos_sems_put_certificate(urdos_fs *fs, uint8_t which, const uint8_t *cert, size_t len);
/* Its length, and `len` octets of it from `at`. */
bool urdos_sems_certificate(const urdos_fs *fs, uint8_t which, uint16_t at, uint8_t *out, uint16_t len, uint16_t *total);
/* Clause 7.17.2: "the concatenation of the CERT.CASD.ECDSA CA identifier, set in tag '42', with ... tag '93'". */
bool urdos_sems_serial_number(const urdos_fs *fs, uint8_t *out, size_t room, size_t *len);

/* What a script created, for the OPEN and the deletion rules (clauses 4.7.1.1, 4.9, 4.11). */
typedef enum {
    URDOS_SEMS_OWNED_ELF = 1,
    URDOS_SEMS_OWNED_APP = 2,
    URDOS_SEMS_OWNED_SD = 3,
    URDOS_SEMS_OWNED_AMSD = 4
} urdos_sems_owned;

typedef struct {
    uint8_t aid_len;
    uint8_t aid[16];
    uint8_t what;                                /* urdos_sems_owned */
    uint8_t holder[URDOS_SEMS_HOLDER_LEN];       /* '5F20' of the script that created it */
    uint8_t device[URDOS_SEMS_HASH_LEN];         /* SHA-256 of the SP Device Application identifier (STORE DATA '4F') */
    /* Of an ELF, the License byte of its SEMS_INSTALL_FOR_LOAD (Table 7-10) and its version (major, minor). */
    uint8_t license;
    uint8_t version[2];
} urdos_sems_owner;

/* An entity a script created recorded ('6A84' without room), or its record replaced. */
urdos_sw urdos_sems_owner_put(urdos_fs *fs, const urdos_sems_owner *o);
bool urdos_sems_owner_find(const urdos_fs *fs, const uint8_t *aid, size_t aid_len, urdos_sems_owner *o);
bool urdos_sems_owner_drop(urdos_fs *fs, const uint8_t *aid, size_t aid_len);
/* How many entities of `what` the holder created (Table 4-4's counters, clause 4.4 "on an SE"). */
uint16_t urdos_sems_owner_count(const urdos_fs *fs, const uint8_t holder[URDOS_SEMS_HOLDER_LEN], uint8_t what);
/* Whether a record of `aid` can be written (its own record, or a free slot), asked before the Target acts. */
bool urdos_sems_owner_room(const urdos_fs *fs, const uint8_t *aid, size_t aid_len);

/* ---- the OPEN's virtual I/O (clause 4.7.1) ---- */

/* What the OPEN knows of a CAPDU forwarded on the virtual I/O, for the checks of clause 4.7.1.2. */
typedef struct {
    bool from_sems;          /* "The Receiving Entity ... is either SEMS Application or SEMS Updater" */
    bool selected;           /* a Target selected through SEMS_SELECT */
    bool registered;         /* "The Target Application exists in the GlobalPlatform Registry" */
    bool selectable;         /* "its Application Life Cycle state equals SELECTABLE" */
    bool security_domain;    /* "If the Target Application has the Security Domain privilege" */
    bool created_by_script;  /* "it shall have been created by a SEMS script" */
    bool associated;         /* "it shall be the Security Domain associated with the SEMS Application" */
} urdos_sems_forward;

/* Clause 4.7.1.2 whole: '6999' without a selection, '6985' for any other check that fails, '9000' to pass. */
urdos_sw urdos_sems_forward_check(const urdos_sems_forward *f);
/*
 * Clause 4.7.1.1: whether the Target `aid` trusts the script now running: the domain the SEMS Application is associated
 * with, or an entity whose recorded holder is the running certificate's '5F20'.
 */
bool urdos_sems_trusts(struct urdos_card *card, const uint8_t *aid, size_t aid_len);
/*
 * Clause 4.7.1.2 and GPCS v2.4 Table 10-1: the Security Level the Target reads (getSecurityLevel), AUTHENTICATED ||
 * C_MAC || C_DECRYPTION ('83') for a trusting one while a script is authenticated, NO_SECURITY_LEVEL ('00') otherwise.
 */
uint8_t urdos_sems_security_level(struct urdos_card *card, const uint8_t *aid, size_t aid_len);
#define URDOS_SEMS_LEVEL_AUTHENTICATED 0x80u
#define URDOS_SEMS_LEVEL_C_DECRYPTION 0x02u
#define URDOS_SEMS_LEVEL_C_MAC 0x01u

/* ---- the card's RAM (urdos/card.h) ---- */

/* What the last command the SEMS Application processed was (clauses 6.2.5.1 to 6.2.5.3, 7.16.2). */
typedef enum {
    URDOS_SEMS_PREVIOUS_NONE = 0,
    URDOS_SEMS_PREVIOUS_DEVICE_ID,   /* a STORE DATA with '4F' */
    URDOS_SEMS_PREVIOUS_CERT,        /* a PROCESS SCRIPT COMMAND with a CERT.SP.AUT */
    URDOS_SEMS_PREVIOUS_FRAME,       /* with an Authentication Frame */
    URDOS_SEMS_PREVIOUS_COMMAND,     /* with a secured SEMS command */
    URDOS_SEMS_PREVIOUS_GET_DATA     /* with a SEMS_GET_DATA that left octets to send */
} urdos_sems_previous;

typedef struct {
    uint8_t previous;            /* urdos_sems_previous */
    bool open;                   /* the authentication state (clause 6.2.5.2: "shall set the authentication state") */
    bool bound_elsewhere;        /* SEMS_BINDING_SE named another SE (clause 7.17.1) */
    uint8_t chain;               /* certificates of the chain verified */
    uint8_t curve;               /* urdos_rsp_curve of `point` */
    uint8_t point[URDOS_SEMS_POINT_LEN];     /* PK.SP.AUT of the last certificate */
    uint8_t holder[URDOS_SEMS_HOLDER_LEN];   /* its '5F20' */
    uint8_t rights_count;
    uint16_t rights_len[URDOS_SEMS_CHAIN_MAX];
    uint8_t rights[URDOS_SEMS_CHAIN_MAX][URDOS_SEMS_RIGHTS_MAX];
    uint8_t key[URDOS_SEMS_AES_LEN];         /* Ki: the key of the next secured command */
    uint8_t hash[URDOS_SEMS_HASH_LEN];       /* Hi: the hash the next secured command has */
    bool device_given;
    uint8_t device[URDOS_SEMS_HASH_LEN];     /* SHA-256 of the SP Device Application identifier */
    uint8_t installed_len;                   /* the Application AID of the last SEMS_INSTALL_FOR_INSTALL (clause 7.11.2) */
    uint8_t installed[16];
    uint8_t get_data_which;                  /* the certificate a SEMS_GET_DATA is sending */
    uint16_t get_data_at;
    uint16_t in_len;                         /* a PROCESS SCRIPT COMMAND under chaining (P1 b1) */
    uint8_t in[URDOS_SEMS_IN_MAX];
    /* The Target on the virtual I/O (clause 4.7.1), a Security Domain SEMS_SELECT selected (UD-10). */
    bool target;
    bool target_platform;                    /* on the platform's file system, else on the enabled profile's */
    uint8_t target_index;                    /* its index (urdos/sd.h) */
    uint8_t target_aid_len;
    uint8_t target_aid[16];
    uint8_t last;                            /* the urdos_sems_command that last succeeded; URDOS_SEMS_CMD_COUNT for none */
    uint8_t load;                            /* urdos_sems_load_state: SEMS_INSTALL_FOR_LOAD for the SEMS_LOADs (clauses 7.7, 7.8) */
    uint8_t load_aid_len;
    uint8_t load_aid[16];
    uint8_t load_license;
    uint8_t load_version[2];
    bool perso;                              /* inside a PERSO block (clause 4.10) */
    bool perso_skip;                         /* "parsed but not executed" (clause 7.5.1) */
    /*
     * SEMS_PULL_KEY_GP (clauses 7.12 and 7.13). The data of the commands with Command Control MORE gathered,
     * then, in the same buffer, the response that the commands of length 0 send 245 octets at a time.
     */
    uint8_t gp_state;                        /* urdos_sems_gp_state */
    uint16_t gp_len;
    uint16_t gp_at;
    uint8_t gp[URDOS_SEMS_GP_MAX];
    /* A SEMS_BEGIN_MANAGE_ELF_UPGRADE block (clauses 7.19, 7.20; urdos_sems_elf_block). */
    uint8_t elf_block;
    bool elf_start_more;                     /* the last command was a SEMS_APDU of MANAGE ELF UPGRADE [start], more requests expected */
} urdos_sems_ram;

/* Where a SEMS_PULL_KEY_GP stands. */
typedef enum {
    URDOS_SEMS_GP_NONE = 0,
    URDOS_SEMS_GP_GATHERING,                 /* Command Control '00' ("MORE") received: gp holds the data so far */
    URDOS_SEMS_GP_ANSWERING                  /* gp holds the response, gp_at octets of it sent */
} urdos_sems_gp_state;

/* A SEMS_BEGIN_MANAGE_ELF_UPGRADE block and what Table 7-43 makes of the SEMS_APDUs of MANAGE ELF UPGRADE in it. */
typedef enum {
    URDOS_SEMS_ELF_NONE = 0,
    URDOS_SEMS_ELF_EXECUTE,                  /* a higher version, or Action EXECUTE: they go to the Target */
    URDOS_SEMS_ELF_IGNORE                    /* Action IGNORE: "silently ignored" */
} urdos_sems_elf_block;

/* What SEMS_INSTALL_FOR_LOAD left for the SEMS_LOADs that follow it. */
typedef enum {
    URDOS_SEMS_LOAD_NONE = 0,
    URDOS_SEMS_LOAD_RUNNING,                 /* INSTALL [for load] taken by the Target */
    URDOS_SEMS_LOAD_IGNORED                  /* clause 7.7.2: "silently ignored" (the ELF there at the same or a higher version) */
} urdos_sems_load_state;

/* The session's keys and chain wiped (clause 4.6.2.1: "clear session keys and chaining data"); the rest kept. */
void urdos_sems_session_end(struct urdos_card *card);
/* Everything of the RAM gone: a reset, a power-up, a change of profile. */
void urdos_sems_clear(struct urdos_card *card);
/* What rests on writes a command's transaction did not keep. */
void urdos_sems_undo(struct urdos_card *card);
/* The rights of the running script's chain, pointing into the card's RAM. */
void urdos_sems_rights_of(const struct urdos_card *card, urdos_sems_rights *r);
/* SEMS_INSTALL_FOR_INSTALL (clause 7.11.2): the Application AID it installed, for SEMS_PULL_KEY. */
void urdos_sems_installed(struct urdos_card *card, const uint8_t *aid, size_t aid_len);

/* ---- the PERSO block's Current Personalized Application AID (clause 4.10, object kind 34) ---- */

/* The AID kept (its length, 0 when empty or without the record); false when the record cannot be read. */
bool urdos_sems_perso_aid(const urdos_fs *fs, uint8_t aid[16], uint8_t *aid_len);
/* The AID written (`aid_len` 0: cleared); false when the store refused. */
bool urdos_sems_perso_put(urdos_fs *fs, const uint8_t *aid, uint8_t aid_len);

#endif
