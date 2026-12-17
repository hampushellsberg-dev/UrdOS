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

/* UrdOS: access rules of a file. TS 102 221 v18.4 clauses 9.2, 9.3 and 9.5. */
#ifndef URDOS_ACCESS_H
#define URDOS_ACCESS_H

#include "urdos/fs.h"

/*
 * The EF.ARR a file's security attributes reference (clause 9.2.7): for an EF it is looked for
 * in its directory and then upwards, for a DF from its parent upwards, each until it is found
 * or an ADF or the MF has been searched; for the MF and an ADF it is looked for under the MF.
 * URDOS_NODE_NONE when there is none, or when the file found is no linear fixed EF.
 */
urdos_node urdos_access_arr(const urdos_fs *fs, urdos_node file);

/*
 * Access modes of an EF as the AM byte codes them. TS 102 221 v18.4 takes the byte from
 * ISO/IEC 7816-4 and shows these four bits in its own examples (Annex F, Table F.1).
 */
#define URDOS_ACCESS_READ 0x01u       /* READ BINARY, READ RECORD, SEARCH RECORD */
#define URDOS_ACCESS_UPDATE 0x02u     /* UPDATE BINARY, UPDATE RECORD */
#define URDOS_ACCESS_DEACTIVATE 0x08u
#define URDOS_ACCESS_ACTIVATE 0x10u
/*
 * ISO/IEC 7816-4:2005 Tables 16 and 17 as pySim reads them (pySim/ts_102_221.py _AM_DO_DF, _AM_DO_EF; the standard is
 * not in the library): b7 is DELETE FILE of an EF and DELETE FILE (self) of a DF (TS 102 222 v17.1 clause 6.4.1); of a
 * DF, b3 is CREATE FILE of a DF and b2 of an EF, and b1 DELETE FILE (child), which TS 102 222 says "shall not be used".
 * RESIZE FILE has no bit: its rule names its instruction 'D4' in an AM_DO '84' (clause 6.10.1).
 */
#define URDOS_ACCESS_DELETE 0x40u
#define URDOS_ACCESS_CREATE_DF 0x04u
#define URDOS_ACCESS_CREATE_EF 0x02u
#define URDOS_ACCESS_DELETE_CHILD 0x01u
#define URDOS_INS_RESIZE_FILE 0xD4u
/*
 * Clause 9.2.5: with b8 of an AM byte set "the usage of bits b7 to b4 is proprietary"; b3 to b1 keep their meaning.
 * Clause 9.2.2: "The security conditions for bits not set to '1' in the AM byte are set to NEVer by default."
 */
#define URDOS_AM_PROPRIETARY 0x80u
#define URDOS_AM_PROPRIETARY_BITS 0x78u

/*
 * The data objects of a security attribute in expanded format, ETSI TS 101 220 v19 clause 7.2, Table 7.10 (the tags
 * TS 102 221 v18.4 clauses 9.2.2, 9.2.6 and Annex E.3 take from ISO/IEC 7816-4, which is not in the library), and the
 * NOT template: pySim's ts_102_221.py names 'A7' and 'AF' its AND and NOT templates;
 * TS 101 220 gives 'AF' to AND, so 'A7' is the other. X(tag, name, kind): kind 'A' an access mode data object, 'S' a
 * security condition data object, 'T' a template of conditions. The tests transcribe the table a second time.
 */
#define URDOS_ACCESS_TABLE_7_10(X)                                         \
    X(0x80u, AM_GENERIC, 'A')         /* Access Mode - Generic Command */ \
    X(0x81u, AM_COMMAND_FIRST, 'A')   /* '81' - '8F' Command Description */ \
    X(0x8Fu, AM_COMMAND_LAST, 'A')                                         \
    X(0x9Cu, AM_STATE_MACHINE, 'A')   /* Proprietary State Machine */      \
    X(0x90u, SC_ALWAYS, 'S')                                               \
    X(0x97u, SC_NEVER, 'S')                                                \
    X(0x9Eu, SC_BYTE, 'S')            /* Security Condition Byte */        \
    X(0xA4u, SC_CRT, 'S')             /* Control reference Template */     \
    X(0xA0u, SC_OR, 'T')                                                   \
    X(0xAFu, SC_AND, 'T')                                                  \
    X(0xA7u, SC_NOT, 'T')
#define URDOS_ACCESS_TAG(tag, name, kind) URDOS_ACCESS_TAG_##name = (tag),
enum { URDOS_ACCESS_TABLE_7_10(URDOS_ACCESS_TAG) };
#undef URDOS_ACCESS_TAG
/* Table 7.11: what a control reference template 'A4' holds. Table 7.12 adds '90' for the PS template DO. */
#define URDOS_CRT_KEY_REFERENCE 0x83u
#define URDOS_CRT_USAGE_QUALIFIER 0x95u
#define URDOS_PS_DO 0x90u
#define URDOS_PS_TEMPLATE 0xC6u

/*
 * TS 102 221 v18.4 Table 9.2 (access condition levels) and Table 9.3 (PIN mapping into key references), one row per
 * key reference or range: X(first, last, level, name). Level 3 to 4 and the 'XX' rows are RFU; a key reference in no
 * row is none at all. Table 9.3 gives every CRT the usage qualifier '08' and lists ALW ('90', level 0) and NEV ('97',
 * level 7) as the two security conditions that are no CRT.
 */
#define URDOS_ACCESS_TABLE_9_3(X)                    \
    X(0x01u, 0x08u, 1u, PIN_APPLICATION)             \
    X(0x09u, 0x09u, 0u, RFU)                         \
    X(0x0Au, 0x0Eu, 5u, ADM_GLOBAL)                  \
    X(0x11u, 0x11u, 1u, UNIVERSAL_PIN)               \
    X(0x12u, 0x1Eu, 3u, RFU_GLOBAL)                  \
    X(0x81u, 0x88u, 2u, SECOND_PIN_APPLICATION)      \
    X(0x89u, 0x89u, 0u, RFU)                         \
    X(0x8Au, 0x8Eu, 6u, ADM_LOCAL)                   \
    X(0x90u, 0x9Eu, 4u, RFU_LOCAL)
/* The level of Table 9.2 a key reference has by Table 9.3, 0 for an RFU one or none (level 0 is ALW, never a key). */
uint8_t urdos_access_key_level(uint8_t key_ref);
/* Table 11.15: b8 of a key reference is '0' for global reference data and '1' for specific (local) reference data. */
#define URDOS_KEY_REF_LOCAL 0x80u

/* Table 9.4: usage qualifier coding for the PS_DO; '08' is "use the PIN for verification", '00' "not used". */
#define URDOS_USAGE_USE_PIN 0x08u
#define URDOS_USAGE_NOT_USED 0x00u

/*
 * Security environments, clause 9.3.1, Table 9.0d. URDOS_SE_ANY: an asker in no
 * security environment (an RFM instance, the image tool); a file whose '8B'
 * names records by SE is granted only what the rule of each SE it names grants.
 */
#define URDOS_SE_00 0x00u
#define URDOS_SE_01 0x01u
#define URDOS_SE_ANY 0xFFu

/*
 * TS 102 221 v18.4 Table 9.1, PIN mapping into SE: X(application PIN enabled, universal PIN used, universal PIN
 * enabled, PIN to verify, SE). "used" is the usage qualifier of the universal PIN (UUP '08', DUUP '00'); while the
 * application PIN is enabled the table has one cell for both. PIN to verify: 'A' APPL_PIN, 'U' Universal_PIN, '-' NO PIN.
 */
#define URDOS_ACCESS_TABLE_9_1(X)       \
    X(true, false, true, 'A', 0x01u)    \
    X(true, true, true, 'A', 0x01u)     \
    X(true, false, false, 'A', 0x01u)   \
    X(true, true, false, 'A', 0x01u)    \
    X(false, true, true, 'U', 0x00u)    \
    X(false, true, false, '-', 0x00u)   \
    X(false, false, true, '-', 0x01u)   \
    X(false, false, false, '-', 0x00u)
/* The SE and the PIN to verify of Table 9.1. */
uint8_t urdos_access_se_of(bool application_enabled, bool universal_used, bool universal_enabled, char *pin_to_verify);

/*
 * A bit of urdos_pin_info.flags beside fs.h's three (fs.c keeps a PIN's flags byte whole): this application PIN is
 * replaced by the universal PIN, DISABLE PIN with P1 '91' (clause 11.1.11.1, Table 11.16). It stands for the usage
 * qualifier '08' of the universal PIN in the application's PS template DO (clause 9.5.2), and ENABLE PIN clears it
 * (clause 11.1.12.1).
 */
#define URDOS_PIN_UNIVERSAL_REPLACES 0x08u

/* Is the key reference of a security condition satisfied? Asked by the rule evaluation. */
typedef bool urdos_key_satisfied(void *ctx, uint8_t key_ref);

/*
 * Does an access rule (one record of an EF.ARR, expanded format, clauses 9.2.4 and 9.2.6) allow
 * an operation? `mode` is one URDOS_ACCESS_* bit; or 0, and `ins` is the instruction code of a
 * command that rules list by code in an AM_DO with tag '84' (INCREASE, clause 11.1.8).
 * A rule that cannot be read grants nothing (clause 9.2.0).
 */
bool urdos_access_rule_allows(const uint8_t *rule, size_t len, uint8_t mode, uint8_t ins, urdos_key_satisfied *satisfied,
                              void *ctx);

/* The same for a file: its EF.ARR is located, the record read, the rule evaluated. */
bool urdos_access_allowed(const urdos_fs *fs, urdos_node file, uint8_t mode, uint8_t ins, urdos_key_satisfied *satisfied,
                          void *ctx);

/*
 * Who asks: the state of each key reference, and whether ALWays holds for them. For the terminal it does; for an RFM
 * instance it is its access domain's to say (TS 102 226 v19 clause 8.2.1.3.2.5.2, urdos/rfm.h). The two functions
 * above ask for the terminal.
 */
typedef struct {
    urdos_key_satisfied *satisfied;
    void *ctx;
    bool always;
} urdos_access_asker;

bool urdos_access_rule_allows_for(const uint8_t *rule, size_t len, uint8_t mode, uint8_t ins, const urdos_access_asker *asker);
bool urdos_access_allowed_for(const urdos_fs *fs, urdos_node file, uint8_t mode, uint8_t ins, const urdos_access_asker *asker);

/*
 * The asker in a security environment. `replaced`: bit n - 1 for each application PIN 'n' ('01' to '08') the
 * universal PIN replaces (clause 11.1.11.1: "the access condition for files containing only a reference to the
 * disabled PIN is the alternative global key reference"; with more than one global key reference in the condition the
 * disabled one stays ALWAYS). The functions above are these with URDOS_SE_ANY and no replacement.
 */
typedef struct {
    urdos_access_asker asker;
    uint8_t se;
    uint8_t replaced;
} urdos_access_context;

bool urdos_access_rule_allows_in(const uint8_t *rule, size_t len, uint8_t mode, uint8_t ins, const urdos_access_context *in);
bool urdos_access_allowed_in(const urdos_fs *fs, urdos_node file, uint8_t mode, uint8_t ins, const urdos_access_context *in);

/*
 * The record of the EF.ARR a file's '8B' names for a security environment (clause 9.2.7, Table 9.0c): the record of the
 * plain form whatever the SE; with SE IDs the record of the pair of that SE, 0 when the reference names none.
 */
uint8_t urdos_access_record_for(const urdos_file_info *info, uint8_t se);

/*
 * A security attribute in compact format, tag '8C' (clause 9.2.5): AM bytes, each followed by one SC byte per bit set
 * in b7 to b1 (b7 first). A SC byte '00' is ALWays and 'FF' NEVer (Annex E.2.3; pySim's SecCondByte_DO); any other
 * names secure messaging, external or user authentication with a key reference "implicitly known" (Annex E.2.3), which
 * the card cannot determine: it grants nothing (clause 9.2.0). Several AM byte sets are an OR (clause 9.2.5).
 */
bool urdos_access_compact_allows(const uint8_t *value, size_t len, uint8_t mode, const urdos_access_asker *asker);

#endif
