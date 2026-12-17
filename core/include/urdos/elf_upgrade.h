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
 * UrdOS: the Executable Load File upgrade of GlobalPlatform Card Specification v2.3 Amendment H v1.1 (March 2018, "Amd H";
 * rows A112 and A481 to A494): MANAGE ELF UPGRADE (clause 4.1, pages 22 to 29), the ELF Upgrade Session (clauses
 * 3.1 to 3.4, pages 10 to 20), its record on the store, and the Card Capability Information tag '89' (clause
 * 3.5, page 21). The command is core/src/elf_upgrade.c's; the phases that run applets are elf_upgrade_run.c's.
 *
 * Every table of the amendment's chapters 3 and 4 is one X-macro list here (Tables 3-1, 3-2 and 4-1 to 4-10),
 * transcribed a second time in tests/test_elf_upgrade.c and compared row by row. Where a refusal of clauses 3.2.1
 * or 4.1.2.3 has no word in Table 4-10, the choice is a row of URDOS_ELF_CHOICES with its reason (decision).
 *
 * The feature is switched: urdos_elf_upgrade_on() is URDOS_ELF_UPGRADE (meson option elf_upgrade, off by
 * default) until the Restore Phase runs on the card's runtime; the tests switch it on. With it off INS 'EA' is
 * no command of a domain ('6D00') and '67' carries no '89' (Amd H clause 3.5: "shall not be present otherwise").
 */
#ifndef URDOS_ELF_UPGRADE_H
#define URDOS_ELF_UPGRADE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/rfm.h"

#ifndef URDOS_ELF_UPGRADE
#define URDOS_ELF_UPGRADE 0
#endif
/*
 * Whether the code of the ELF Upgrade Process is in the build at all (meson.build: the workstation's builds
 * have it, the cross builds only with the option elf_upgrade). Without it core/src/elf_upgrade.c and
 * core/src/elf_upgrade_run.c are the answers of the switch off (URDOS_ELF_UPGRADE 0) and nothing else: no
 * record buffer, no pending requests, no response, so the board spends no RAM on a process it does not offer.
 */
#ifndef URDOS_HAS_ELF_UPGRADE
#define URDOS_HAS_ELF_UPGRADE 0
#endif

struct urdos_card;

/* ---- Table 4-1: MANAGE ELF UPGRADE Command Message (page 22) ---- */

/* X(code, low, high, meaning): CLA "'80' - '8F', 'C0' - 'CF', or 'E0' - 'EF'" (GPCS clause 11.1.4), INS 'EA', Le '00'. */
#define URDOS_ELF_COMMAND_TABLE(X)                                            \
    X(CLA, 0x80u, 0x8Fu, "See [GPCS] section 11.1.4")                         \
    X(CLA, 0xC0u, 0xCFu, "See [GPCS] section 11.1.4")                         \
    X(CLA, 0xE0u, 0xEFu, "See [GPCS] section 11.1.4")                         \
    X(INS, 0xEAu, 0xEAu, "MANAGE ELF UPGRADE")                                \
    X(P1, 0x00u, 0xFFu, "Reference control parameter P1")                    \
    X(P2, 0x00u, 0xFFu, "Reference control parameter P2")                    \
    X(LC, 0x00u, 0xFFu, "Length of data field")                              \
    X(DATA, 0x00u, 0xFFu, "Upgrade Session Data (and C-MAC if present)")      \
    X(LE, 0x00u, 0x00u, "")

#define URDOS_ELF_INS 0xEAu
/* The domain's row of card->domain_row for MANAGE ELF UPGRADE: past TS 102 226 v19 Table 8.1's rows and its "none". */
#define URDOS_DOMAIN_ROW_ELF_UPGRADE ((uint8_t)((unsigned)URDOS_RAM_COUNT + 1u))

/* ---- Table 4-2: Reference Control Parameter P1 (page 23) ---- */

/* X(name, mask, value, meaning): P1 & mask == value. b8 is the chaining; b7 and b6 RFU. */
#define URDOS_ELF_P1_TABLE(X)                                                                   \
    X(LAST_COMMAND, 0x80u, 0x00u, "Last (or only) command")                                    \
    X(MORE_COMMANDS, 0x80u, 0x80u, "More commands")                                            \
    X(START_LAST, 0x1Fu, 0x01u, "Start New Upgrade Session - Last (or only) ELF Upgrade Request") \
    X(START_MORE, 0x1Fu, 0x11u, "Start New Upgrade Session - More ELF Upgrade Requests expected") \
    X(RESUME, 0x0Fu, 0x02u, "Resume Current Upgrade Session")                                  \
    X(RECOVERY, 0x0Fu, 0x03u, "Start Recovery Procedure")                                      \
    X(ABORT, 0x0Fu, 0x04u, "Abort Current Upgrade Session")                                    \
    X(STATUS, 0x0Fu, 0x08u, "Get Upgrade Session Status")                                      \
    X(RFU, 0x60u, 0x60u, "RFU")

typedef enum {
#define URDOS_ELF_P1_ENUM(name, mask, value, meaning) URDOS_ELF_P1_##name,
    URDOS_ELF_P1_TABLE(URDOS_ELF_P1_ENUM)
#undef URDOS_ELF_P1_ENUM
    URDOS_ELF_P1_COUNT
} urdos_elf_p1_row;

#define URDOS_ELF_P1_CHAIN 0x80u
#define URDOS_ELF_P1_RFU 0x60u
#define URDOS_ELF_P1_START 0x01u      /* b1: Start New Upgrade Session */
#define URDOS_ELF_P1_MORE_REQUESTS 0x10u /* b5 with b1: More ELF Upgrade Requests expected */

/* The role of a P1 (Table 4-2's rows START_LAST to STATUS), or URDOS_ELF_P1_COUNT for a P1 the table does not have. */
urdos_elf_p1_row urdos_elf_p1_role(uint8_t p1);

/* ---- Table 4-3: MANAGE ELF UPGRADE Command Data Field (page 24) ---- */

/* X(name, tag, parent tag (0 for the top), least length, most length (0: "1-n" or "Var."), presence) */
#define URDOS_ELF_DATA_TABLE(X)                                                         \
    X(REQUEST, 0xA1u, 0x00u, 0u, 0u, "Conditional")      /* ELF Upgrade Request */        \
    X(OLD_AID, 0x4Fu, 0xA1u, 5u, 16u, "Mandatory")       /* AID of old ELF version */     \
    X(NEW_AID, 0x4Fu, 0xA1u, 5u, 16u, "Optional")        /* AID of new ELF version */     \
    X(OPTIONS, 0x80u, 0xA1u, 1u, 1u, "Optional")         /* Upgrade Options (Table 4-4) */ \
    X(MIN_VERSION, 0x81u, 0xA1u, 2u, 2u, "Optional")     /* Minimum ELF version number */ \
    X(VOLATILE, 0xC7u, 0xA1u, 2u, 4u, "Optional")        /* "2 or 4" */                    \
    X(NON_VOLATILE, 0xC8u, 0xA1u, 2u, 4u, "Optional")    /* "2 or 4" */                    \
    X(DIGEST, 0x82u, 0x00u, 32u, 32u, "Conditional")     /* Upgrade Session Digest */     \
    X(CRT, 0xB6u, 0x00u, 0u, 0u, "Conditional")          /* CRT for Digital Signature */  \
    X(SD_ID, 0x42u, 0xB6u, 1u, 0u, "Optional")                                           \
    X(SD_IMAGE, 0x45u, 0xB6u, 1u, 0u, "Optional")                                        \
    X(PROVIDER, 0x5F20u, 0xB6u, 1u, 0u, "Optional")                                      \
    X(TOKEN_ID, 0x93u, 0xB6u, 1u, 0u, "Conditional")                                     \
    X(TOKEN, 0x9Eu, 0x00u, 1u, 0u, "Conditional")        /* Upgrade Token */

/* ---- Table 4-4: Coding of Upgrade Options TLV (page 25) ---- */

/* X(name, bits, value, meaning): options & bits == value is the row; LEGACY "Shall be set to 0". */
#define URDOS_ELF_OPTIONS_TABLE(X)                                        \
    X(LEGACY, 0x01u, 0x00u, "Legacy. Shall be set to 0.")                 \
    X(RFU_B2, 0x02u, 0x02u, "RFU")                                       \
    X(AUTO_RESTORE, 0x04u, 0x04u, "Trigger Restore Phase automatically") \
    X(AUTO_RESUME, 0x80u, 0x80u, "Automatically resume after power loss") \
    X(RFU_B7_B4, 0x78u, 0x78u, "RFU")

#define URDOS_ELF_OPTION_AUTO_RESTORE 0x04u
#define URDOS_ELF_OPTION_AUTO_RESUME 0x80u
/* The bits a request may set: b3 and b8 (b1 is 0, the rest RFU). */
#define URDOS_ELF_OPTIONS_KNOWN (URDOS_ELF_OPTION_AUTO_RESTORE | URDOS_ELF_OPTION_AUTO_RESUME)

/* ---- Table 4-5: Input Data for Upgrade Token Computation (page 26) ---- */

/* X(name, length (0: "Var.")) */
#define URDOS_ELF_TOKEN_TABLE(X)                                                                    \
    X(P1, 1u, "Reference control parameter P1")                                                    \
    X(P2, 1u, "Reference control parameter P2")                                                    \
    X(LC, 1u, "Length of the following data fields (value of the Lc field prior to a Token being added)") \
    X(REQUEST, 0u, "Last (or only) ELF Upgrade Request (tag 'A1' / full TLV structure)")            \
    X(DIGEST, 0u, "Upgrade Session Digest (tag '82' / full TLV structure)")                         \
    X(CRT, 0u, "Control Reference Template for Digital Signature (tag 'B6' / full TLV structure)")

/* ---- Table 4-6: MANAGE ELF UPGRADE Response Data Field (page 27) ---- */

/* X(name, least length, most length (0: "Var." or "0-n"), presence) */
#define URDOS_ELF_RESPONSE_TABLE(X)                                         \
    X(CONFIRMATION_LENGTH, 1u, 2u, "Mandatory")                             \
    X(CONFIRMATION, 0u, 0u, "Conditional")                                  \
    X(INFO_LENGTH, 1u, 3u, "Mandatory")                                     \
    X(INFO, 0u, 0u, "Mandatory")

/* ---- Table 4-7: Structure of ELF Upgrade Session Info (page 27) ---- */

/* X(name, tag, parent, least, most, presence) */
#define URDOS_ELF_INFO_TABLE(X)                                  \
    X(INFORMATION, 0xA1u, 0x00u, 0u, 0u, "Mandatory")            \
    X(STATUS, 0x90u, 0xA1u, 1u, 1u, "Mandatory")                 \
    X(OLD_AID, 0x4Fu, 0xA1u, 5u, 16u, "Conditional")             \
    X(NEW_AID, 0x4Fu, 0xA1u, 5u, 16u, "Conditional")             \
    X(OPTIONS, 0x80u, 0xA1u, 1u, 1u, "Conditional")              \
    X(MORE_INFORMATION, 0xA1u, 0x00u, 0u, 0u, "Conditional")

/* ---- Table 4-8: Coding of ELF Upgrade Session Status (page 28) ---- */

/* X(name, value): the eleven statuses; b4 is RFU and an INTERRUPTED status has b4 to b1 zero and b8 to b5 not. */
#define URDOS_ELF_STATUS_TABLE(X)              \
    X(NO_UPGRADE_SESSION, 0x00u)               \
    X(UPGRADE_COMPLETED, 0x01u)                \
    X(WAITING_EXECUTABLE_LOAD_FILE, 0x02u)     \
    X(WAITING_RESTORE, 0x03u)                  \
    X(WAITING_RESTORE_FAILED, 0x04u)           \
    X(INTERRUPTED_SAVING, 0x10u)               \
    X(INTERRUPTED_CLEANUP, 0x20u)              \
    X(INTERRUPTED_DELETE, 0x30u)               \
    X(INTERRUPTED_INSTALL, 0x40u)              \
    X(INTERRUPTED_RESTORE, 0x50u)              \
    X(INTERRUPTED_CONSOLIDATE, 0x60u)

typedef enum {
#define URDOS_ELF_STATUS_ENUM(name, value) URDOS_ELF_##name = value,
    URDOS_ELF_STATUS_TABLE(URDOS_ELF_STATUS_ENUM)
#undef URDOS_ELF_STATUS_ENUM
} urdos_elf_status;

#define URDOS_ELF_STATUS_RFU 0x08u
/* Whether a status is one of the INTERRUPTED family (Table 4-8: "x x x x 0 0 0 0"). */
bool urdos_elf_interrupted(uint8_t status);

/* ---- Table 4-9: Input Data for Upgrade Receipt Computation (page 28) ---- */

#define URDOS_ELF_RECEIPT_TABLE(X)                                                  \
    X(CONFIRMATION_DATA, 1u, 0u, "Confirmation Data as defined in [GPCS] section 11.1.6") \
    X(DIGEST_LENGTH, 1u, 1u, "Length of Upgrade Session Digest")                    \
    X(DIGEST, 32u, 32u, "Upgrade Session Digest")

/* ---- Table 4-10: MANAGE ELF UPGRADE Error Conditions (page 29) ---- */

/* X(name, word, meaning) */
#define URDOS_ELF_ERROR_TABLE(X)                                                                           \
    X(UNKNOWN_ABORTED, 0x6400u, "Unknown execution error - Upgrade process aborted")                       \
    X(VERSION_TOO_LOW, 0x6401u, "ELF version number lower than specified minimum - Upgrade process aborted") \
    X(WRONG_DOMAIN, 0x6402u, "Incorrect Security Domain for new ELF version - Upgrade process aborted")    \
    X(MISSING_MODULES, 0x6403u, "Missing modules in new ELF version - Upgrade process aborted")             \
    X(CUSTOM_OBJECTS, 0x6410u, "Attempt to save custom objects - Upgrade process aborted")                  \
    X(SESSION_ONGOING, 0x6900u, "Cannot start ELF Upgrade Session - Upgrade session already ongoing")      \
    X(WARN_UNKNOWN_RECOVERY, 0x6200u, "(Warning) Unknown execution error - Upgrade Recovery Procedure started") \
    X(WARN_RECOVERED, 0x6201u, "(Warning) Upgrade process completed using Recovery Procedure")              \
    X(WARN_DOMAIN_RECOVERY, 0x6202u, "(Warning) Incorrect Security Domain for new ELF version - Upgrade Recovery Procedure started") \
    X(WARN_MODULES_RECOVERY, 0x6203u, "(Warning) Missing modules in new ELF version - Upgrade Recovery Procedure started")

typedef enum {
#define URDOS_ELF_ERROR_ENUM(name, word, meaning) URDOS_ELF_SW_##name = word,
    URDOS_ELF_ERROR_TABLE(URDOS_ELF_ERROR_ENUM)
#undef URDOS_ELF_ERROR_ENUM
} urdos_elf_sw;

/*
 * The words a refusal is given where Table 4-10 has none, from GPCS v2.4 clause 11.1.3's general
 * conditions (Table 11-10, page 162) as the other commands of a domain answer them. X(name, word, reason)
 */
#define URDOS_ELF_CHOICES(X)                                                                                         \
    X(P1P2, 0x6A86u, "P1 RFU bits b7 b6 set, a P1 Table 4-2 does not have, or P2 other than '00' (clause 4.1.2.2)")     \
    X(DATA, 0x6A80u, "a data field that breaks a presence rule of page 24 or 25, or Upgrade Options not alike (page 26)") \
    X(MEMORY, 0x6A84u, "'C7' or 'C8' asks for more than the card has (page 25), or more requests than the record holds") \
    X(NOT_FOUND, 0x6A88u, "no Executable Load File of the old AID in the owner's registry")                           \
    X(CONDITIONS, 0x6985u, "a check of clause 3.2.1 (page 11) with no word of its own, an [abort] or [recovery] in a status that has none") \
    X(SECURITY, 0x6982u, "outside an authenticated Secure Channel Session (clause 4.1.1), or a Token that does not verify")

/* ---- Tables 3-1 and 3-2: Card Capability Information '89' (page 21) ---- */

#define URDOS_ELF_CAPABILITY_TAG 0x89u
#define URDOS_ELF_CAPABILITY_VERSION 0x01u
/* X(name, bit, value, meaning) of Table 3-2 */
#define URDOS_ELF_CAPABILITY_TABLE(X)                                                                  \
    X(SINGLE_ELF, 0x01u, 0x00u, "Only a single ELF may be upgraded within an ELF Upgrade Session")     \
    X(SEVERAL_ELF, 0x01u, 0x01u, "Several ELFs may be upgraded within the same ELF Upgrade Session")   \
    X(RFU, 0xFEu, 0x00u, "RFU")

/* This card's options byte: several ELFs per session (CIC v2.1 clause 3.5: "optional", the row's reading). */
#define URDOS_ELF_CAPABILITY_OPTIONS 0x01u

/* ---- the session record ---- */

/* The ELF Upgrade Requests one session records (Amd H clause 4.1.2.1: "at least one subsequent ... [start]"). */
#define URDOS_ELF_REQUESTS_MAX 4u
/* The Application modules a request keeps of the old ELF version (clause 3.2.4.1: "at least the same Application modules"). */
#define URDOS_ELF_MODULES_MAX 8u
/* The Application instances a session saves: the owner's whole table (the runtime's most, URDOS_APPLET_INSTANCES_MAX). */
#define URDOS_ELF_SAVED_MAX 8u
#define URDOS_ELF_AID_MAX 16u
#define URDOS_ELF_DIGEST_LEN 32u
#define URDOS_ELF_TOKEN_ID_MAX 32u
#define URDOS_ELF_SYSTEM_MAX 240u
#define URDOS_ELF_PROVIDER_MAX 16u
#define URDOS_ELF_IMPLICIT_MAX 4u

/* Where a session stands inside a phase (the sequences of clauses 3.2.2 and 3.2.4), with the instance it reached. */
typedef enum {
    URDOS_ELF_STEP_NONE = 0,
    URDOS_ELF_STEP_SAVING,       /* Data Saving Sequence */
    URDOS_ELF_STEP_CLEANUP,      /* Cleanup Sequence */
    URDOS_ELF_STEP_DELETE,       /* Deletion Sequence */
    URDOS_ELF_STEP_LOADING,      /* the Loading Phase: WAITING_* */
    URDOS_ELF_STEP_INSTALL,      /* Installation Sequence */
    URDOS_ELF_STEP_RESTORE,      /* Restore Sequence */
    URDOS_ELF_STEP_CONSOLIDATE,  /* Consolidation Sequence */
    URDOS_ELF_STEP_COMPLETED
} urdos_elf_step;

typedef struct {
    uint8_t old_aid_len;
    uint8_t old_aid[URDOS_ELF_AID_MAX];
    uint8_t new_aid_len;          /* the old AID's length when the second '4F' was absent (page 25) */
    uint8_t new_aid[URDOS_ELF_AID_MAX];
    bool min_given;
    uint8_t min_major;
    uint8_t min_minor;
    uint8_t old_major;            /* the old ELF version's version (GPCS v2.4 Table 11-37 'CE'): the recovery's reload check */
    uint8_t old_minor;
    uint8_t sd_aid_len;           /* the old ELF version's Security Domain (clause 3.2.4.1) */
    uint8_t sd_aid[URDOS_ELF_AID_MAX];
    uint8_t modules;              /* its Application modules, URDOS_ELF_MODULES_MAX at most */
    uint8_t module_len[URDOS_ELF_MODULES_MAX];
    uint8_t module[URDOS_ELF_MODULES_MAX][URDOS_ELF_AID_MAX];
    bool loaded;                  /* the expected ELF (new, or old in WAITING_RESTORE_FAILED) is in the registry */
} urdos_elf_request;

/* An Application instance of an old ELF version: its Registry Data (clause 3.2.2: "the OPEN shall automatically save"). */
typedef struct {
    uint8_t request;              /* the request whose old ELF it was made from */
    uint16_t sequence;            /* its installation's number (urdos_applet_rt_applet_sequence): clause 3.2.2's historical order */
    uint8_t aid_len;
    uint8_t aid[URDOS_ELF_AID_MAX];
    uint8_t module_len;
    uint8_t module[URDOS_ELF_AID_MAX];
    uint8_t sd_aid_len;
    uint8_t sd_aid[URDOS_ELF_AID_MAX];
    uint8_t life_cycle;
    uint8_t privileges[3];
    uint8_t implicit_count;
    uint8_t implicit[URDOS_ELF_IMPLICIT_MAX];
    uint32_t quota;
    uint32_t volatile_quota;
    uint8_t provider_len;
    uint8_t provider[URDOS_ELF_PROVIDER_MAX];
    uint16_t system_len;
    uint8_t system[URDOS_ELF_SYSTEM_MAX];
    uint16_t root;                /* the root Element its onSave() returned (a reference of the owner's heap), 0 for none */
    uint8_t flags;                /* URDOS_ELF_SAVED_* */
} urdos_elf_saved;

#define URDOS_ELF_SAVED_DONE 0x01u      /* the sequence the session is in has passed this instance */
#define URDOS_ELF_SAVED_INSTALLED 0x02u /* the new instance exists (Installation Sequence) */

typedef struct {
    uint8_t status;               /* Table 4-8 */
    uint8_t step;                 /* urdos_elf_step */
    uint8_t index;                /* the instance of `saved` the step reached */
    uint8_t options;              /* Table 4-4, alike in every request */
    uint8_t flags;                /* URDOS_ELF_RECORD_* */
    uint8_t requests;
    uint8_t saved_count;
    uint8_t domain;               /* the domain that started the session (urdos/sd.h index) and its file system */
    bool platform;
    uint16_t owner;               /* the package area's owner: a profile's slot or URDOS_AREA_ISDA */
    uint8_t outcome;              /* the word the last phase ended with, low octet of Table 4-10's (0 for '9000') */
    uint8_t outcome_high;
    uint8_t digest[URDOS_ELF_DIGEST_LEN];   /* SHA-256 of the 'A1' TLVs so far, then the last [start]'s '82' (Table 4-9) */
    uint8_t token_id_len;
    uint8_t token_id[URDOS_ELF_TOKEN_ID_MAX];
    urdos_elf_request request[URDOS_ELF_REQUESTS_MAX];
    urdos_elf_saved saved[URDOS_ELF_SAVED_MAX];
} urdos_elf_record;

#define URDOS_ELF_RECORD_RECOVERY 0x01u    /* the Recovery Procedure has been entered (clause 3.2.4.2: "only once") */
#define URDOS_ELF_RECORD_DELEGATED 0x02u   /* started by a domain with Delegated Management: a confirmation at completion */
#define URDOS_ELF_RECORD_DIGEST 0x04u      /* '82' was given at the last [start] (Table 4-9's digest) */
#define URDOS_ELF_RECORD_RESUME_DUE 0x08u  /* b8: a resumption scheduled at power-up (RAM only, never written) */
#define URDOS_ELF_RECORD_STARTING 0x10u    /* requests recorded, the last [start] not yet received (page 23) */

/* The record's octets on the store (its encoding, core/src/elf_upgrade.c), the platform item's most. */
#define URDOS_ELF_REQUEST_OCTETS (1u + URDOS_ELF_AID_MAX + 1u + URDOS_ELF_AID_MAX + 5u + 1u + URDOS_ELF_AID_MAX + 1u + \
                                  URDOS_ELF_MODULES_MAX * (1u + URDOS_ELF_AID_MAX) + 1u)
#define URDOS_ELF_SAVED_OCTETS (3u + 1u + URDOS_ELF_AID_MAX + 1u + URDOS_ELF_AID_MAX + 1u + URDOS_ELF_AID_MAX + 4u + 1u + \
                                URDOS_ELF_IMPLICIT_MAX + 8u + 1u + URDOS_ELF_PROVIDER_MAX + 2u + URDOS_ELF_SYSTEM_MAX + 2u + 1u)
#define URDOS_ELF_HEADER_OCTETS (4u + 13u + URDOS_ELF_DIGEST_LEN + 1u + URDOS_ELF_TOKEN_ID_MAX)
#define URDOS_ELF_RECORD_OCTETS (URDOS_ELF_HEADER_OCTETS + URDOS_ELF_REQUESTS_MAX * URDOS_ELF_REQUEST_OCTETS + \
                                 URDOS_ELF_SAVED_MAX * URDOS_ELF_SAVED_OCTETS)

/* ---- the card's calls ---- */

/* Whether ELF upgrade is switched on, and the tests' switch. */
bool urdos_elf_upgrade_on(void);
void urdos_elf_upgrade_switch(bool on);

/*
 * The session record as the store holds it (all zero, NO_UPGRADE_SESSION, when there is none or the card has no
 * platform). False when it does not read (a record of another format): the card then answers as for no session.
 */
bool urdos_elf_record_read(struct urdos_card *card, urdos_elf_record *out);
/* The record written in the open transaction (NO_UPGRADE_SESSION removes it); false when the store refused. */
bool urdos_elf_record_write(struct urdos_card *card, const urdos_elf_record *in);

/*
 * The involved-in-the-upgrade predicates of clauses 3.2.1 (page 11) and 3.4 (page 20) that card content management and
 * the runtime ask: an Executable Load File of `owner` (old or new version of a request), an Application instance AID (one
 * of the old ELFs' instances, saved or still there, or one to be created), a module of an ELF involved, a Security Domain
 * (associated with an ELF or instance involved). False with no session.
 */
bool urdos_elf_involved_load_file(struct urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len);
bool urdos_elf_involved_instance(struct urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len);
bool urdos_elf_involved_domain(struct urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len);
/* An instance AID the Restore Phase is to create (saved, not yet installed): page 20's INSTALL refusals. */
bool urdos_elf_expected_instance(struct urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len);
/* Whether an instance to be created in the Restore Phase is to have Card Reset or Final Application (page 20). */
bool urdos_elf_involved_privileges(struct urdos_card *card, uint16_t owner, const uint8_t privileges[3]);
/*
 * LOAD of a load file of `aid` (major.minor) by `owner` (clause 3.4, page 20): false when it is an attempt to reload an old
 * ELF version outside WAITING_RESTORE_FAILED, or a load file with the AID of an instance to be created; the module AIDs
 * of an expected ELF are let through the uniqueness check (clause 3.2.4.1 NOTE): urdos_elf_module_expected.
 */
bool urdos_elf_load_allowed(struct urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, uint8_t major, uint8_t minor);
/*
 * Whether the module AID `aid` of the load file `elf_aid` being loaded for the domain `sd_aid` is let through the
 * uniqueness of AIDs (clause 3.2.4.1 NOTE, page 18; Annex B.5, page 46; register UD-17): another load file of the owner,
 * of the same domain, defines it and only that one's instances carry it; inside a session, only for the load file a
 * request expects and a module its old version defined. False with the switch off and for the AID of a load file.
 */
bool urdos_elf_module_expected(struct urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, const uint8_t *elf_aid,
                               uint8_t elf_len, const uint8_t *sd_aid, uint8_t sd_len);
/*
 * After a load file of `owner` was linked (core/src/sd_load.c, the last LOAD): an expected ELF found (clause 3.2.3). With
 * option b3 and every expected ELF there, the Restore Phase runs before the LOAD answers; *sw is then the word of Table
 * 4-10 it ended with (or '9000'). False when nothing of the session changed.
 */
bool urdos_elf_after_load(struct urdos_card *card, uint16_t owner, unsigned *sw);

/*
 * GP Amendment I v1.2 Annex A.1: the status of the session on the card (Table 4-8,
 * NO_UPGRADE_SESSION without one or without the ELF Upgrade Process in the build), and
 * in *names whether one of its requests names `aid` as its old or its new ELF version.
 */
uint8_t urdos_elf_session_of(struct urdos_card *card, const uint8_t *aid, uint8_t aid_len, bool *names);
/* Power-up (Amd H clause 3.2.2, page 14; option b8, page 26): an irreversible deletion begun is completed; b8 scheduled. */
void urdos_elf_power_up(struct urdos_card *card);
/* Before each command (core/src/card.c): a resumption b8 scheduled runs, unless the command is MANAGE ELF UPGRADE. */
void urdos_elf_before_command(struct urdos_card *card, uint8_t ins);
/* Whether b8 scheduled a resumption at the last power-up that no command has taken yet; a MANAGE ELF UPGRADE drops it. */
bool urdos_elf_resumption_due(void);
void urdos_elf_discard_resumption(void);
/*
 * For the Upgrade API's natives (the runtime's, Annex A.1.1): while the Restore Phase runs an instance's
 * install(), onRestore() or onConsolidate(), the version and AID of the old ELF version it replaces; false otherwise.
 */
bool urdos_elf_upgrade_context(uint8_t *major, uint8_t *minor, const uint8_t **aid, uint8_t *aid_len);
/*
 * Annex A.1.1, A.1.3, the javadoc of org.globalplatform.upgrade 1.1: the phase of the session whose listener or
 * install() the runtime runs, and the instance it runs for (0: the instance being installed, whose id is not yet
 * known); URDOS_ELF_PHASE_NONE outside them. The Saving Phase for onSave() and onCleanup(), the Restore Phase for
 * install(), onRestore() and onConsolidate() (clause 3.2.4: the Installation, Restore and Consolidation Sequences).
 */
#define URDOS_ELF_PHASE_NONE 0u
#define URDOS_ELF_PHASE_SAVING 1u
#define URDOS_ELF_PHASE_RESTORE 2u
uint8_t urdos_elf_upgrade_phase(uint16_t *instance);
/*
 * Clause 3.2.2, page 12, "The OPEN shall not delete an object that was saved during the Saving Phase": the k-th root
 * Element the session of `owner` keeps (none past the last, or with no session of that owner), for the runtime's holders
 * (the runtime's, as it collects). k 0 reads the record's roots afresh; the next ones are read from that reading. Both
 * are defined only with the ELF Upgrade Process in the build (URDOS_HAS_ELF_UPGRADE), the only code that calls them.
 */
bool urdos_elf_saved_root(struct urdos_card *card, uint16_t owner, uint16_t k, uint16_t *ref);

#endif
