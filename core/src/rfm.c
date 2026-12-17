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
 * UrdOS: Remote File Management, the command sessions of the RFM instances a profile installs (urdos/rfm.h).
 * TS 102 226 v19 clauses 4 to 7; the format of a TAR from TS 101 220 v19 Annex D (Table D.1), the tags from its clause 7
 * (Tables 7.18 to 7.20).
 *
 * A session (clause 4, item 3) runs the commands of a script one after the other through the card's own handlers, with
 * a selection of its own and a channel number of its own, and ends at the first command whose SW1 is an error; warnings
 * and procedure bytes do not end it. What the commands before an error did stands: the script is not undone, and it is
 * in the transaction of the command that brought the secured packet, with the packet's counter (core/src/ota.c).
 *
 * Script Chaining (clause 5.2.1.4, Table 5.9a) is taken: the chain's context is RAM of the card session, so a chain
 * kept across a card reset ('11') is "unable to process" ('03', Table 5.16) until it has a place on the storage. A
 * session's REFRESH follows TS 31.111 v19.4 clause 6.4.7: none of the four modes 6.4.7.1 and 6.4.7.7 forbid after a
 * change of EF IMSI or EF SUPI_NAI, and one of File Change Notification after an update of EF Routing Indicator
 * (6.4.7.6). The same sessions run for an Administration Session over HTTP (urdos_rfm_run_https, urdos/scp81.h).
 */
#include <string.h>

#include "internal.h"
#include "sd_metadata.h"
#include "urdos/access.h"
#include "urdos/bip.h"
#include "urdos/cat.h"
#include "urdos/cla.h"
#include "urdos/ctlv.h"
#include "urdos/domain.h"
#include "urdos/mask.h"
#include "urdos/ota_counter.h"
#include "urdos/rfm.h"
#include "urdos/scp03.h"
#include "urdos/scp81.h"
#include "urdos/sd.h"
#include "urdos/tdea.h"
#include "urdos/toolkit.h"
#include "urdos/wipe.h"

/* TS 101 220 v19 Tables 7.18 to 7.20. */
#define TAG_COMMAND_DEFINITE 0xAAu
#define TAG_RESPONSE_DEFINITE 0xABu
#define TAG_COMMAND_INDEFINITE 0xAEu
#define TAG_RESPONSE_INDEFINITE 0xAFu
#define TAG_C_APDU 0x22u
/* RETRIEVE DATA's P2 b8 b7 (TS 102 221 v18.4 Table 11.35): '01' sends the previous block again. */
#define RETRIEVE_BLOCK 0xC0u
#define RETRIEVE_AGAIN 0x40u
/* A158: a command that asks for all its response data (session.asks). */
#define ASKS_ALL 0xFFFFu
#define TAG_IMMEDIATE_ACTION 0x81u
#define TAG_ERROR_ACTION 0x82u
#define TAG_SCRIPT_CHAINING 0x83u
#define TAG_R_APDU 0x23u
#define TAG_EXECUTED 0x80u
#define TAG_CHAINING_RESPONSE 0x83u
#define TAG_BAD_FORMAT 0x90u
#define INDEFINITE 0x80u
/* Table 5.12 and Table 5.16. */
#define BAD_UNKNOWN_TAG 0x01u
#define BAD_WRONG_LENGTH 0x02u
#define BAD_LENGTH_NOT_FOUND 0x03u
#define CHAINING_NO_PREVIOUS 0x01u
#define CHAINING_NOT_SUPPORTED 0x02u
#define CHAINING_UNABLE 0x03u
/* Table 5.4: the values of a referenced Immediate Action besides a record; Table 5.14's tag (TS 101 220 v19) and value. */
#define IMMEDIATE_INDICATION 0x81u
#define IMMEDIATE_EARLY 0x82u
#define TAG_IMMEDIATE_RESPONSE 0x81u
#define SUSPENSION_ERROR 0x01u
/* EF.RMA under DF.TELECOM (TS 102 222 v17.1 clause 7.2). */
#define FID_TELECOM 0x7F10u
#define FID_RMA 0x6F53u
/* An access domain's parameter (clause 8.2.1.3.2.5.1). */
#define ADP_FULL 0x00u
#define ADP_UICC_ACCESS 0x02u
#define ADP_NONE 0xFFu
/* SELECT by DF name (TS 102 221 v18.4 Table 11.1), which clause 7.1 leaves out. */
#define SELECT_BY_NAME 0x04u
/* An R-APDU at its smallest: tag, length and the status word. */
#define R_APDU_MIN 4u
/* TS 31.102 v19.5: EF IMSI '6F07' of the ADF (clause 4.2.2), DF 5GS '5FC0' with EF SUPI_NAI '4F09' (4.4.11.10). */
#define FID_IMSI 0x6F07u
#define FID_DF_5GS 0x5FC0u
#define FID_SUPI_NAI 0x4F09u
/* TS 102 223 v18.3 clause 8.18 (File List, '12') and 8.60 (AID, '2F'); '3F007FFF' the relevant NAA's ADF. */
#define TAG_FILE_LIST 0x92u
#define TAG_AID 0x2Fu
/* The files of the notification table one session keeps track of. */
#define URDOS_RFM_NOTIFY_MAX 4u

_Static_assert(sizeof(urdos_selection) <= URDOS_OTA_CHAIN_SELECTION_MAX, "a file context fits the chain's room");
_Static_assert(sizeof(((urdos_card *)0)->pin_verified) <= URDOS_OTA_CHAIN_PINS_MAX, "the PIN status fits the chain's room");

/* The checksum and ciphering of the packet's first SPI octet (TS 102 225 v19 clause 5.1.1): CC and DS are integrity. */
#define SPI1_CHECKSUM_CC 0x02u
#define SPI1_CHECKSUM_DS 0x03u
#define SPI1_CIPHERED 0x04u
/* b2 b1 of SPI1: none, a redundancy check, a cryptographic checksum, a digital signature. */
#define SPI1_CHECKSUM_MASK 0x03u

static void run_session(urdos_card *card, const urdos_rfm *instance, const uint8_t tar[3], bool domain, bool platform, const urdos_rfm_https *https,
                        uint8_t key_domain, bool trusted, const uint8_t *script, uint16_t len, uint8_t *answer, uint16_t cap,
                        uint16_t *answer_len);

/* ---- the tables ---- */

static bool in_row(uint32_t value, uint32_t first, uint32_t last)
{
    return value >= first && value <= last;
}

urdos_rfm_tar_format urdos_rfm_format_of(const uint8_t tar[3])
{
    uint32_t value = ((uint32_t)tar[0] << 16) | ((uint32_t)tar[1] << 8) | tar[2];

#define ROW(first, last, name, format) \
    if (in_row(value, (first), (last))) { \
        return (format);                  \
    }
    URDOS_RFM_TAR_TABLE(ROW)
#undef ROW
    return URDOS_RFM_AUTOMATIC;
}

static bool add_bit(const urdos_access_domain *domain, unsigned byte, unsigned bit)
{
    return domain->len == 4u && domain->value[0] == ADP_UICC_ACCESS && (domain->value[byte] & (1u << (bit - 1u))) != 0u;
}

bool urdos_rfm_grants_key(const urdos_access_domain *domain, uint8_t key_ref, bool in_adf)
{
    if (domain->len == 1u && domain->value[0] == ADP_FULL) {
        return true;
    }
#define ROW(first, last, name, byte, bit)                                                                      \
    if (in_row(key_ref, (first), (last))) {                                                                    \
        if ((byte) == 0u || ((byte) == URDOS_RFM_ADD_LOCAL_BYTE && (bit) == URDOS_RFM_ADD_LOCAL_BIT && !in_adf)) { \
            return false;                                                                                      \
        }                                                                                                      \
        return add_bit(domain, (byte), (bit));                                                                 \
    }
    URDOS_RFM_KEY_REFERENCE_TABLE(ROW)
#undef ROW
    /* A key reference Table 9.3 does not have is granted by no access domain. */
    return false;
}

bool urdos_rfm_grants_always(const urdos_access_domain *domain)
{
    return (domain->len == 1u && domain->value[0] == ADP_FULL) || add_bit(domain, URDOS_RFM_ADD_ALWAYS_BYTE, URDOS_RFM_ADD_ALWAYS_BIT);
}

uint8_t urdos_rfm_actions_issued = URDOS_RFM_ISSUE_ALL;

bool urdos_rfm_action_allowed(uint8_t type, uint8_t qualifier, bool immediate)
{
    unsigned row = 0u;
    bool table30 = false;
    bool mode = false;

#define MODE30(code, name) table30 = table30 || qualifier == (code);
    URDOS_CAT_REFRESH_MODES(MODE30)
#undef MODE30
#define MODE(code, name, byte, bit) mode = mode || qualifier == (code);
    URDOS_RFM_REFRESH_MODES(MODE)
#undef MODE
    if (!table30 && (urdos_rfm_actions_issued & URDOS_RFM_ISSUE_REFRESH_ANY_MODE) == 0u) {
        mode = false;
    }
#define ROW(name, code, in_immediate, in_error, byte, bit)                                                                     \
    if (type == (code)) {                                                                                                    \
        return (immediate ? (in_immediate) : (in_error)) && (urdos_rfm_actions_issued & (1u << row)) != 0u                    \
               && (type != URDOS_CAT_REFRESH || mode);                                                                       \
    }                                                                                                                        \
    row++;
    URDOS_RFM_ACTION_TABLE(ROW)
#undef ROW
    return false;
}

bool urdos_rfm_action_offered(const urdos_card *card, uint8_t type, uint8_t qualifier)
{
    bool mode = true;

#define MODE(code, name, byte, bit)                                                                                            \
    if (type == URDOS_CAT_REFRESH && qualifier == (code) && (byte) != 0u) {                                                  \
        mode = urdos_terminal_offers(card, (byte), (bit));                                                                   \
    }
    URDOS_RFM_REFRESH_MODES(MODE)
#undef MODE
#define ROW(name, code, in_immediate, in_error, byte, bit)                                                                     \
    if (type == (code)) {                                                                                                    \
        return mode && urdos_terminal_offers(card, (byte), (bit));                                                           \
    }
    URDOS_RFM_ACTION_TABLE(ROW)
#undef ROW
    return false;
}

bool urdos_rfm_identity_refresh_allowed(uint8_t mode)
{
#define ROW(code, name, issued) \
    if (mode == (code)) {       \
        return (issued);        \
    }
    URDOS_RFM_IDENTITY_REFRESH_TABLE(ROW)
#undef ROW
    return true;
}

/* ---- the access domain in place of the terminal's PINs ---- */

/* The MF or the ADF a file is in, URDOS_NODE_NONE when the tree does not say. */
static urdos_node top_of(const urdos_fs *fs, urdos_node file)
{
    urdos_file_info info;
    uint32_t depth;

    for (depth = 0u; depth <= fs->node_count; depth++) {
        if (!urdos_fs_info(fs, file, &info)) {
            return URDOS_NODE_NONE;
        }
        if (info.kind == URDOS_FILE_MF || info.kind == URDOS_FILE_ADF) {
            return file;
        }
        file = info.parent;
    }
    return URDOS_NODE_NONE;
}

typedef struct {
    const urdos_access_domain *domain;
    bool in_adf;
} asker_ctx;

static bool domain_key(void *ctx, uint8_t key_ref)
{
    const asker_ctx *asker = ctx;

    return urdos_rfm_grants_key(asker->domain, key_ref, asker->in_adf);
}

/*
 * The access domain that holds for a file: the UICC's for the MF's tree, the instance's ADF's for its tree,
 * else none; for CREATE, DELETE and RESIZE FILE the administrative one of each (TCA v2.3.1 clause 8.8:
 * uiccAccessDomain "for non administrative operations", uiccAdminAccessDomain for "administrative operations").
 */
static const urdos_access_domain *domain_of(const urdos_card *card, urdos_node file, bool *in_adf)
{
    const urdos_rfm_session *session = card->rfm;
    urdos_node top = top_of(card->fs, file);

    *in_adf = false;
    if (top != URDOS_NODE_NONE && top == urdos_fs_mf(card->fs)) {
        return session->administrative ? &session->instance->uicc_admin : &session->instance->uicc_access;
    }
    if (top != URDOS_NODE_NONE && top == session->adf) {
        *in_adf = true;
        return session->administrative ? &session->instance->adf_admin : &session->instance->adf_access;
    }
    return NULL;
}

urdos_sw urdos_rfm_condition(const urdos_card *card, urdos_node file, uint8_t mode, uint8_t ins)
{
    asker_ctx ctx;
    urdos_access_asker asker;
    const urdos_access_domain *domain = domain_of(card, file, &ctx.in_adf);

    /* "No access to the File System" ('FF'), and what no access domain of the instance names. */
    if (domain == NULL || domain->len == 0u || domain->value[0] == ADP_NONE) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    ctx.domain = domain;
    asker.satisfied = domain_key;
    asker.ctx = &ctx;
    asker.always = urdos_rfm_grants_always(domain);
    return urdos_access_allowed_for(card->fs, file, mode, ins, &asker) ? URDOS_SW_OK : URDOS_SW_SECURITY_NOT_SATISFIED;
}

/* ---- one command ---- */

typedef struct {
    urdos_card *card;
    urdos_rfm_session public;
    bool usable;               /* a channel number was free and the ADF is there */
    urdos_sw sw;               /* of the last command run */
    uint16_t data_len;         /* its response data, at `data` */
    const uint8_t *data;       /* card->pending, or the long read of a READ BINARY with P3 '00' */
    bool data_out;             /* the data goes out with it: a case 2 command, or GET RESPONSE */
    uint16_t pending_len;      /* compact: what a case 4 command left for GET RESPONSE, at pending_data */
    const uint8_t *pending_data; /* card->pending, or the long read of a RETRIEVE DATA (A158) */
    urdos_sw pending_sw;       /* compact: the status the GET RESPONSE that takes the last of it gives (row A163) */
    /*
     * A158: how much response data the command asks for, 0 where it says nothing (no Le, a case 2
     * command's P3 of '01' to 'FF' in the compact format, which its handler takes as it is), ASKS_ALL for
     * "all available response parameters/data" (TS 102 226 v19 clauses 5.1.1 and 5.2.1.1): P3 '00' of a
     * case 2 command and every case 4 command in the compact format (its data waits for a GET RESPONSE
     * whose P3 '00' may ask for all of it), Le '00' in the expanded one; else the expanded format's Le.
     */
    uint16_t asks;
    /* A158: the session's long buffer cut the command's data ('62 F1'): in the expanded format that ends the script. */
    bool cut;
    bool ongoing;              /* a proactive session was ongoing as the ENVELOPE came */
    const uint8_t *error;      /* the value of the script's last Error Action, NULL for none */
    uint16_t error_len;
    bool ram;                  /* the MNO-SD's session: its commands are Table 8.1's */
    urdos_sd_call call;        /* with it: how its commands came (urdos_sd_call, core/src/internal.h) */
    const urdos_rfm_https *https; /* an Administration Session's string (urdos/scp81.h), NULL for a secured packet's */
    /* TS 31.111 v19.4 clause 6.4.7: the script changed EF IMSI or EF SUPI_NAI, or updated EF Routing Indicator (its ADF). */
    bool identity_written;
    /* The files of URDOS_RFM_NOTIFY_FILE_TABLE the script changed: their ADF, the DF in it (0: none) and the EF. */
    uint8_t notify_count;
    urdos_node notify_adf[URDOS_RFM_NOTIFY_MAX];
    uint16_t notify_df[URDOS_RFM_NOTIFY_MAX];
    uint16_t notify_ef[URDOS_RFM_NOTIFY_MAX];
    uint8_t owed_from;         /* the first action this session owes (card->owed) */
    /* Script Chaining: the chain's value of this script, 0 for none, and the receiver's key (TAR or AID). */
    uint8_t chaining;
    bool chain_error;
    uint8_t key_len;
    uint8_t key[16];
    /*
     * A233: the Multiplexing Application's session (TS 102 226 v19 clause 9.2.3), whose command is PUSH alone; a
     * PUSH of the session waits for the terminal (push_any), and the command just run was that PUSH (push_waits).
     */
    bool multiplexing;
    bool push_any;
    bool push_waits;
    bool compact;
} session;

/*
 * What a command of the session wrote of the files of TS 31.111 v19.4 clause 6.4.7, in an ADF of a USIM: EF IMSI (6.4.7.1),
 * EF SUPI_NAI (6.4.7.7) and EF Routing Indicator (6.4.7.6), the latter two in DF 5GS.
 */
static void note_written(session *s, urdos_node ef)
{
    const urdos_fs *fs = s->card->fs;
    urdos_file_info info;
    urdos_file_info parent;
    urdos_file_info grand;
    urdos_node adf = URDOS_NODE_NONE;
    uint16_t df = 0u;
    urdos_naa naa;
    uint8_t kind = 0u;
    uint8_t i;
    bool listed = false;

    if (ef == URDOS_NODE_NONE || !urdos_fs_info(fs, ef, &info) || !urdos_fs_info(fs, info.parent, &parent)) {
        return;
    }
    if (parent.kind == URDOS_FILE_ADF) {
        adf = info.parent;
    } else if (parent.kind == URDOS_FILE_DF && urdos_fs_info(fs, parent.parent, &grand) && grand.kind == URDOS_FILE_ADF) {
        adf = parent.parent;
        df = parent.fid;
    } else {
        return;
    }
    naa = urdos_naa_of(fs, adf);
    kind = (naa == URDOS_NAA_USIM) ? URDOS_RFM_NAA_USIM : ((naa == URDOS_NAA_ISIM) ? URDOS_RFM_NAA_ISIM : 0u);
    /* TS 31.111 v19.4 6.4.7.1 and 6.4.7.7: EF IMSI of the ADF, EF SUPI_NAI of its DF 5GS. */
    if (kind == URDOS_RFM_NAA_USIM && ((df == 0u && info.fid == FID_IMSI) || (df == FID_DF_5GS && info.fid == FID_SUPI_NAI))) {
        s->identity_written = true;
        return;
    }
#define ROW(naa_, df_, ef_, name)                                                   \
    listed = listed || (kind == (naa_) && df == (df_) && info.fid == (ef_));
    URDOS_RFM_NOTIFY_FILE_TABLE(ROW)
#undef ROW
    if (!listed) {
        return;
    }
    for (i = 0u; i < s->notify_count; i++) {
        if (s->notify_adf[i] == adf && s->notify_df[i] == df && s->notify_ef[i] == info.fid) {
            return;
        }
    }
    if (s->notify_count < URDOS_RFM_NOTIFY_MAX) {
        s->notify_adf[s->notify_count] = adf;
        s->notify_df[s->notify_count] = df;
        s->notify_ef[s->notify_count] = info.fid;
        s->notify_count++;
    }
}

/* Clause 4: an error ends the session; normal processing, warnings and procedure bytes do not. */
static bool ends(urdos_sw sw)
{
    uint8_t sw1 = (uint8_t)(sw >> 8);

    return !(sw1 == 0x90u || sw1 == 0x91u || sw1 == 0x92u || sw1 == 0x61u || sw1 == 0x62u || sw1 == 0x63u || sw1 == 0x6Cu ||
             sw1 == 0x9Fu);
}

/*
 * '61 xx' for what waits for GET RESPONSE in the compact format: "xx" is a length of one octet, '00' for 256
 * (TS 102 221 v18.4 clause 10.1.6); a longer response of a session (A158) says '00' too, and GET RESPONSE with P3 '00'
 * takes all of it (TS 102 226 v19 clause 5.1.1).
 */
static urdos_sw waiting(unsigned len)
{
    return (len >= URDOS_RESPONSE_MAX) ? URDOS_SW_RESPONSE_LENGTH(0u) : URDOS_SW_RESPONSE_LENGTH(len);
}

/*
 * A163: a case 4 command's data in the compact format waits behind '61 xx' for GET RESPONSE (clause
 * 5.1.1), also when the command ended with a warning: the GET RESPONSE that takes the last of it gives
 * the warning, as the card's channels do (core/src/card.c: GET STATUS's '63 10', GPCS v2.4 clause
 * 11.4.3.2), so that a sender learns of a next occurrence with the data; RETRIEVE DATA's '62 F1' the
 * same. Called with data only (resp.len > 0) and a status no error (ends(): the data is dropped before).
 */
static void wait_for_get_response(session *s, uint16_t len)
{
    s->pending_sw = s->sw;
    s->sw = waiting(len);
}

/* The row of Table 7.1 of a command of the card's table, and whether it is taken. */
static bool taken(int index)
{
#define ROW(name, command, use)                    \
    if ((int)(command) == index && (command) != URDOS_CMD_COUNT) { \
        return (use);                              \
    }
    URDOS_RFM_COMMAND_TABLE(ROW)
#undef ROW
    return false;
}

/* ---- remote application management (TS 102 226 v19 clause 8.2) ---- */

urdos_ram_command urdos_ram_command_of(uint8_t ins, uint8_t p1, uint8_t p2)
{
    /* Clause 8.2.1.7.0: 'FF 1F' and 'FF 20' are the menu parameters of TS 123 048, GET DATA as a case 4 command. */
    bool menu = p1 == 0xFFu && (p2 == 0x1Fu || p2 == 0x20u);
    /*
     * 10, 12: GET DATA 'BF21' and '0083' carry their 'A6' (GP Amendment F v1.2 Tables 6-3 and 6-5), 'BF30'
     * its '5C' (GP Amendment A v1.2 clause 3.3.4, retrieved in secured packets by TS 102 226 v19 clause
     * 10.3): case 4 in a script as over SCP03 (core/src/card.c sd_row_of had the rule, now this one home).
     */
    bool with_data = (p1 == 0xBFu && (p2 == 0x21u || p2 == 0x30u)) || (p1 == 0x00u && p2 == 0x83u) ||
                     /* 'E1' carries 'D0' and 'D2' (GPCS v2.4 clause 11.3.3.1.2, core/src/sd_cmd.c). */
                     (p1 == 0x00u && p2 == 0xE1u) ||
                     /*
                      * A232: "For retrieving a list of Applications present on the card (P1-P2 set to '2F 00')
                      * a tag list shall be present and coded as '5C 00'" (GPCS v2.4 clause 11.3.2.2, page 176).
                      */
                     (p1 == 0x2Fu && p2 == 0x00u);

    if (ins == 0xCAu) {
        return (menu || with_data) ? URDOS_RAM_GET_DATA_CASE_4 : URDOS_RAM_GET_DATA_CASE_2;
    }
#define ROW(name, code, le)            \
    if (ins == (code)) {               \
        return URDOS_RAM_##name;       \
    }
    URDOS_RAM_COMMAND_TABLE(ROW)
#undef ROW
    return URDOS_RAM_COUNT;
}

bool urdos_push_command_of(uint8_t ins, uint8_t *cla)
{
#define ROW(name, class_byte, code) \
    if (ins == (code)) {            \
        *cla = (class_byte);        \
        return true;                \
    }
    URDOS_PUSH_COMMAND_TABLE(ROW)
#undef ROW
    return false;
}

/*
 * A233: a row of Table 9.1 that this build takes. Table 9.1 is for "applications supporting BIP and/or CAT_TP"
 * (TS 102 226 v19 clause 9.2.0), here the BIP agent: in a build whose toolkit applications
 * (urdos_toolkit_applications, the port's list) do not have it, PUSH is an instruction the session does not
 * know, '6D 00' where the session answers so for any other, its P3 not taken as Lc, and the agent never asked.
 */
static bool push_taken(uint8_t ins, uint8_t *cla)
{
    const urdos_toolkit_application *const *app;

    if (!urdos_push_command_of(ins, cla)) {
        return false;
    }
    for (app = urdos_toolkit_applications; *app != NULL; app++) {
        if (*app == &urdos_bip_agent_application) {
            return true;
        }
    }
    return false;
}

/*
 * A233: PUSH (TS 102 226 v19 clause 9.2; urdos_bip_push of core/src/cattp_link.c). Its status now: '6A 80', '6A 86',
 * '6F 00', or '90 00' once the agent took it; an answer already final (the terminal offers no OPEN CHANNEL: '6F 00'
 * with the Result TLV, clause 9.2.1) is the command's, with its additional response data; else the answer comes with
 * the terminal's (clauses 9.1.1, 9.1.2) and the session leaves it to the Proof of Receipt (core/src/ota.c).
 */
static void push_command(session *s, const urdos_command *cmd, uint8_t cla)
{
    urdos_card *card = s->card;
    urdos_sw sw = URDOS_SW_OK;
    uint8_t n = 0u;

    if (cmd->cla != cla) {
        s->sw = URDOS_SW_CLA_NOT_SUPPORTED;
        return;
    }
    s->sw = urdos_bip_push(card, cmd->p1, cmd->p2, cmd->data, cmd->data_len);
    if (s->sw != URDOS_SW_OK) {
        return;
    }
    if (urdos_bip_push_result(card, &sw, card->pending, URDOS_BIP_PUSH_ANSWER_MAX, &n)) {
        s->sw = sw;
        s->data = card->pending;
        s->data_len = n;
        s->data_out = n > 0u;
        return;
    }
    s->push_any = true;
    s->push_waits = true;
}

bool urdos_ram_p3_is_le(urdos_ram_command c)
{
    static const bool le[URDOS_RAM_COUNT] = {
#define ROW(name, code, is_le) is_le,
        URDOS_RAM_COMMAND_TABLE(ROW)
#undef ROW
    };

    return c < URDOS_RAM_COUNT && le[c];
}

/*
 * Key-DEK under SCP80 (TS 102 226 v19 clause 8.2.1.5.0): key '03' of the packet's key version of the
 * domain whose keys opened it for a new key set; key '03' of the changed set's own version of the domain addressed when
 * keys are replaced; AES only (clause 8.2.1.5.1: "CBC mode ... with initial chaining value set to zero"; triple DES is
 * deprecated, clause 8.2.1.5.2, and the card has none). False for a key that is not there or a length it cannot take.
 */
static bool scp80_dek(void *ctx, uint8_t key_version, uint8_t *data, size_t len)
{
    const session *s = ctx;
    urdos_sd_keyset set;
    uint8_t owner = (key_version == s->call.key_version) ? s->call.key_domain : s->call.domain;
    bool ok;

    /* The ISD-R's keys are on the platform's file system (core/src/sd_isdr.c). */
    if (len == 0u || (len % URDOS_TDEA_BLOCK) != 0u || urdos_domain_fs(s->card, s->call.platform) == NULL ||
        !urdos_sd_keyset_read(urdos_domain_fs(s->card, s->call.platform), owner, key_version, &set)) {
        return false;
    }
    /*
     * An AES Key-DEK in CBC (TS 102 226 v19 clause 8.2.1.5.1), or a triple DES one in ECB (TS 102 226 v12.0.0
     * clause 8.2.1.5: "If a DES key is used to cipher a key value, the ciphering mode shall be ECB").
     */
    ok = (set.keys[2].type == URDOS_SD_AES_TYPE && (len % URDOS_AES_BLOCK) == 0u &&
          urdos_mask_aes_cbc(set.keys[2].data, set.keys[2].len, true, data, len, data)) || /* A424, masked */
         (set.keys[2].type == URDOS_SD_DES_TYPE && urdos_tdea_bundle_valid(set.keys[2].data, set.keys[2].len) &&
          urdos_tdea_ecb(set.keys[2].data, set.keys[2].len, true, data, len, data));
    urdos_wipe(&set, sizeof(set));
    return ok;
}

/*
 * Under SCP81 the DEK of the session's SCP81 key set deciphers whatever sensitive data a command brings, whatever key
 * version it names (GP Amendment B v1.2 clauses 3.3.3.1 and 3.9.3: "the DEK key ... having the same Key Version Number
 * (KVN) and a Key Identifier (KID) incremented by one with respect to the key described in the Security Parameters").
 */
static bool scp81_dek(void *ctx, uint8_t key_version, uint8_t *data, size_t len)
{
    const session *s = ctx;

    (void)key_version;
    return urdos_scp81_dek(s->card, s->https->domain, s->https->kvn, s->https->kid, data, len);
}

/*
 * A command of the MNO-SD's session: clause 8.2's commands in the class of GlobalPlatform ('80'), and
 * GET DATA in the ISO class as well (clause 8.2.1.7.0: "The value '80' for the CLA byte shall be
 * supported. The value '00' for the CLA byte is optional", taken, A104: the object's value alone, as on
 * a channel, CIC v2.1 clause 5.5.2.4), its response data left in card->pending as run_command leaves it.
 */
static void ram_command(session *s, const urdos_command *cmd, bool compact)
{
    urdos_ram_command c = urdos_ram_command_of(cmd->ins, cmd->p1, cmd->p2);
    urdos_response resp;
    bool get_data = c == URDOS_RAM_GET_DATA_CASE_2 || c == URDOS_RAM_GET_DATA_CASE_4;

    /*
     * ota.c, sd_load.c: GPCS v2.4 clause 11.1.5.1, "All the commands of the sequence shall
     * directly follow each other", inside a script as card.c holds it for APDUs: any other
     * command, INSTALL, LOAD and DELETE included, ends a STORE DATA sequence or a PUT KEY chain.
     */
    urdos_sd_perso_command(s->card, s->card->channel, (int)c);
    {
        uint8_t push_cla;

        /* Not in the eUICC platform's domains' sessions (the ISD-R, the ISD-A): no application there supports BIP. */
        if (!s->call.platform && push_taken(cmd->ins, &push_cla)) {
            urdos_sd_status_forget(s->card, s->call.domain, s->call.platform);
            push_command(s, cmd, push_cla);
            return;
        }
    }
    /* The Multiplexing Application's commands are Table 9.1's alone (A233). */
    if (s->multiplexing) {
        s->sw = (cmd->cla == 0x80u || cmd->cla == 0x00u) ? URDOS_SW_INS_NOT_SUPPORTED : URDOS_SW_CLA_NOT_SUPPORTED;
        return;
    }
    if (cmd->cla != 0x80u && !(cmd->cla == 0x00u && get_data)) {
        s->sw = URDOS_SW_CLA_NOT_SUPPORTED;
        return;
    }
    if (c == URDOS_RAM_COUNT || urdos_domain_handler((int)c) == NULL) {
        s->sw = URDOS_SW_INS_NOT_SUPPORTED;
        return;
    }
    if (c != URDOS_RAM_GET_STATUS) {
        urdos_sd_status_forget(s->card, s->call.domain, s->call.platform);
    }
    resp.buf = s->card->pending;
    resp.len = 0u;
    s->sw = urdos_domain_handler((int)c)(s->card, &s->call, cmd, &resp);
    s->data_len = resp.len;
    if (resp.len == 0u || ends(s->sw)) {
        s->data_len = 0u;
        return;
    }
    if (urdos_ram_p3_is_le(c)) {
        s->data_out = true;
        return;
    }
    if (compact) {
        s->pending_len = resp.len;
        s->pending_data = s->card->pending;
        s->data_len = 0u;
        wait_for_get_response(s, resp.len);
        return;
    }
    s->data_out = true;
}

/*
 * One command: the class, Table 7.1, then the card's handler, its response data left in card->pending. `le` is Le as
 * clause 5 reads it: 0 for "all that is available"; `with_le` whether the command has one (expanded format).
 */
static void run_command(session *s, const urdos_command *cmd, int index, bool compact)
{
    urdos_card *card = s->card;
    urdos_response resp;
    urdos_cla cla = urdos_cla_decode(cmd->cla);
    urdos_command copy = *cmd;
    urdos_selection before = card->sel;

    s->data_len = 0u;
    s->data_out = false;
    s->data = card->pending;
    s->cut = false;
    s->push_waits = false;
    if (!s->usable) {
        s->sw = URDOS_SW_CONDITIONS_NOT_SATISFIED;
        return;
    }
    /*
     * The class as the card reads it: remote management uses no logical channel (clause 5.3, its note), and the card
     * takes no secure messaging inside a secured packet either.
     */
    if (cla.group == URDOS_CLA_GROUP_NONE || cla.group == URDOS_CLA_GROUP_AX) {
        s->sw = URDOS_SW_CLA_NOT_SUPPORTED;
        return;
    }
    if (cla.secure_messaging) {
        s->sw = URDOS_SW_SM_NOT_SUPPORTED;
        return;
    }
    if (cla.channel != 0u) {
        s->sw = URDOS_SW_CHANNEL_NOT_SUPPORTED;
        return;
    }
    if (index == (int)URDOS_CMD_GET_RESPONSE && compact) {
        /* Clause 5.1.1: what the case 4 command before it left; P3 '00' asks for all of it. */
        uint16_t want = (cmd->p3 == 0u) ? s->pending_len : cmd->p3;

        if (s->pending_len == 0u) {
            s->sw = URDOS_SW_CONDITIONS_NOT_SATISFIED;
            return;
        }
        if (want > s->pending_len) {
            s->sw = URDOS_SW_REPEAT_WITH_LE(s->pending_len);
            return;
        }
        s->data = s->pending_data;
        s->data_len = want;
        s->data_out = true;
        s->sw = (want < s->pending_len) ? waiting(s->pending_len - want) : s->pending_sw;
        /* A158: what this GET RESPONSE leaves waits for the next one ('61 xx' says it is there). */
        s->pending_data = &s->pending_data[want];
        s->pending_len = (uint16_t)(s->pending_len - want);
        return;
    }
    s->pending_len = 0u;
    s->pending_data = card->pending;
    s->pending_sw = URDOS_SW_OK;
    if (s->ram) {
        ram_command(s, cmd, compact);
        return;
    }
    /* A command of Remote File Management is no command of a domain's sequence either (URDOS_RAM_COUNT). */
    urdos_sd_perso_command(card, card->channel, (int)URDOS_RAM_COUNT);
    if (index < 0 || !taken(index) || urdos_cmd_impls[index].handler == NULL) {
        s->sw = URDOS_SW_INS_NOT_SUPPORTED;
        return;
    }
    if (index == (int)URDOS_CMD_SELECT && cmd->p1 == SELECT_BY_NAME) {
        /* Clause 7.1: "The SELECT command shall not include the selection by DF name" (kept: C16's item withdrawn). */
        s->sw = URDOS_SW_INCORRECT_P1P2;
        return;
    }
    /* DELETE FILE: what it names, before it is gone (TS 31.111 v19.4 clause 6.4.7: a file of the identity deleted is changed). */
    if (index == (int)URDOS_CMD_DELETE_FILE && cmd->data_len == 2u) {
        urdos_node named = urdos_fs_child(card->fs, card->sel.df, (uint16_t)(((unsigned)cmd->data[0] << 8) | cmd->data[1]));

        if (named != URDOS_NODE_NONE) {
            urdos_sw deleted;
            urdos_tk_update gone;
            bool known = urdos_file_event_path(card, named, &gone);

            resp.buf = card->pending;
            resp.len = 0u;
            s->public.administrative = true;
            deleted = urdos_cmd_impls[index].handler(card, &copy, &resp);
            s->public.administrative = false;
            if (!ends(deleted)) {
                note_written(s, named);
                /* The string's updates of the file and under it leave EVENT_REMOTE_FILE_UPDATE (TS 102 241 v18.1 6.2). */
                if (known) {
                    urdos_file_event_drop(card, &gone);
                }
            }
            s->sw = deleted;
            s->data_len = 0u;
            return;
        }
    }
    resp.buf = card->pending;
    resp.len = 0u;
    s->public.administrative = index == (int)URDOS_CMD_CREATE_FILE || index == (int)URDOS_CMD_DELETE_FILE ||
                               index == (int)URDOS_CMD_RESIZE_FILE;
    /* Row A169: the scratch cleared before either way, so that an abort a RETRIEVE DATA of either way makes is its own. */
    urdos_file_event_begin(card);
    if (index == (int)URDOS_CMD_RETRIEVE_DATA && s->asks != 0u && (cmd->p2 & RETRIEVE_BLOCK) != RETRIEVE_AGAIN) {
        /*
         * A158: "If P3/Le = '00' in the RETRIEVE DATA command, then the UICC shall send back all data until
         * the end of the data object" (clause 7.1, page 21), past 256 octets (clauses 5.1.1, 5.2.1.1), into
         * the session's long buffer as a long READ BINARY's; the answer's room then cuts with '62 F1'. An Le
         * of the expanded format reads that much, so that the tag pointer moves by what the R-APDU carries.
         */
        size_t n = 0u;
        size_t cap = (s->asks < sizeof(card->ota_octets.input)) ? s->asks : sizeof(card->ota_octets.input);

        s->sw = urdos_retrieve_data_all(card, &copy, card->ota_octets.input, cap, &n);
        s->data = card->ota_octets.input;
        resp.len = (uint16_t)n;
        s->cut = s->asks == ASKS_ALL && s->sw == URDOS_SW_WARN_MORE_DATA;
        /* Row A169: a SET DATA transfer of the channel this first block aborted (TS 102 221 v18.4 clause 11.3.0). */
        urdos_file_event_take_abort(card, true);
    } else {
        s->sw = urdos_cmd_impls[index].handler(card, &copy, &resp);
        /*
         * An update of the string (TS 102 241 v18.1 clause 6.2), its EVENT_REMOTE_FILE_UPDATE after the command.
         * Row A169: a transfer the command aborted (a SELECT, an SFI, a RETRIEVE DATA), whatever it answers, first;
         * and a first block of SET DATA that answers '63 F1' with the abort of another tag's transfer (NOTE 2 (3)).
         */
        urdos_file_event_take_abort(card, true);
        if (s->sw == URDOS_SW_OK || (s->sw == URDOS_SW_WARN_MORE_EXPECTED && index == (int)URDOS_CMD_SET_DATA)) {
            urdos_file_event_take(card, true);
        }
    }
    s->public.administrative = false;
    if (!ends(s->sw) && (index == (int)URDOS_CMD_UPDATE_BINARY || index == (int)URDOS_CMD_UPDATE_RECORD || index == (int)URDOS_CMD_INCREASE
                         || index == (int)URDOS_CMD_RESIZE_FILE || index == (int)URDOS_CMD_CREATE_FILE || index == (int)URDOS_CMD_SET_DATA)) {
        note_written(s, card->sel.ef);
    }
    /*
     * READ BINARY with P3 (Le) '00': "all data until the end of the file" (clauses 5.1.1, 7.1), "The limitation of 256 bytes
     * does not apply": the rest of the file past the handler's 256 octets is read into the session's long buffer (the
     * packet's checksum input, free while the script runs), as far as it goes; the answer's room then cuts with '62 F1'.
     */
    if (index == (int)URDOS_CMD_READ_BINARY && cmd->p3 == 0u && s->sw == URDOS_SW_OK && resp.len == URDOS_RESPONSE_MAX) {
        urdos_file_info info;
        uint32_t offset = ((cmd->p1 & 0x80u) != 0u) ? cmd->p2 : ((((uint32_t)cmd->p1 & 0x7Fu) << 8) | cmd->p2);
        uint8_t *big = card->ota_octets.input;
        size_t room = sizeof(card->ota_octets.input);

        if (card->sel.ef != URDOS_NODE_NONE && urdos_fs_info(card->fs, card->sel.ef, &info) && info.kind == URDOS_FILE_EF_TRANSPARENT
            && info.size > offset + resp.len) {
            size_t rest = info.size - offset;
            size_t take = (rest < room) ? rest : room;

            if (urdos_fs_read(card->fs, card->sel.ef, offset, big, take)) {
                s->data = big;
                resp.len = (uint16_t)take;
                if (take < rest) {
                    s->sw = URDOS_SW_WARN_MORE_DATA;
                    s->cut = true;
                }
            }
        }
    }
    /* READ RECORD answers a P3 of '00', all of the record in clause 7.1, with its length: it is asked again with that. */
    if (index == (int)URDOS_CMD_READ_RECORD && cmd->p3 == 0u && (s->sw & 0xFF00u) == 0x6C00u) {
        copy.p3 = (uint8_t)(s->sw & 0xFFu);
        resp.len = 0u;
        s->sw = urdos_cmd_impls[index].handler(card, &copy, &resp);
    }
    /* A SELECT that reaches a file no access domain of the instance lets it touch is taken back (clause 8.2.1.3.2.5.1, 'FF'). */
    if (index == (int)URDOS_CMD_SELECT && !ends(s->sw)) {
        urdos_node now = (card->sel.ef != URDOS_NODE_NONE) ? card->sel.ef : card->sel.df;
        bool in_adf;
        const urdos_access_domain *domain = domain_of(card, now, &in_adf);

        if (domain == NULL || domain->len == 0u || domain->value[0] == ADP_NONE) {
            card->sel = before;
            resp.len = 0u;
            s->sw = URDOS_SW_SECURITY_NOT_SATISFIED;
        }
    }
    s->data_len = resp.len;
    if (resp.len == 0u || ends(s->sw)) {
        s->data_len = 0u;
        return;
    }
    if (urdos_p3_is_le(urdos_cmd_impls[index].p3_use, cmd->p2)) {
        s->data_out = true;
        return;
    }
    /* A case 4 command: in the compact format its data waits for GET RESPONSE behind '61 xx' (clause 5.1.1). */
    if (compact) {
        s->pending_len = resp.len;
        s->pending_data = s->data;
        s->data_len = 0u;
        wait_for_get_response(s, resp.len);
        return;
    }
    s->data_out = true;
}

/* ---- the compact format, clause 5.1 ---- */

static uint16_t run_compact(session *s, const uint8_t *script, uint16_t len, uint8_t *answer, uint16_t cap)
{
    uint16_t at = 0u;
    uint16_t count = 0u;
    uint16_t room;

    s->sw = URDOS_SW_OK;
    while (at < len) {
        urdos_command cmd;
        urdos_cla cla;
        int index;
        uint16_t data = 0u;

        count++;
        if ((unsigned)(len - at) < 5u) {
            /* A command cut short: '67 00', and the script ends. */
            s->sw = URDOS_SW_WRONG_LENGTH;
            s->data_len = 0u;
            s->data_out = false;
            break;
        }
        memset(&cmd, 0, sizeof(cmd));
        cmd.cla = script[at];
        cmd.ins = script[at + 1u];
        cmd.p1 = script[at + 2u];
        cmd.p2 = script[at + 3u];
        cmd.has_p3 = true;
        cmd.p3 = script[at + 4u];
        cla = urdos_cla_decode(cmd.cla);
        index = urdos_find_command(cla, cmd.cla, cmd.ins);
        /*
         * The fifth byte is Lc where the card's table says so (T=0, TS 102 221 v18.4 clause 7.3.1.1), in the MNO-SD's
         * session where Table 8.1 says so; GET RESPONSE is the card's in both.
         */
        if (s->ram && index != (int)URDOS_CMD_GET_RESPONSE) {
            urdos_ram_command c = urdos_ram_command_of(cmd.ins, cmd.p1, cmd.p2);
            uint8_t push_cla;

            /* Row A233: PUSH of Table 9.1 has its Lc and data field too, where the build takes it. */
            index = ((c != URDOS_RAM_COUNT && !urdos_ram_p3_is_le(c)) || push_taken(cmd.ins, &push_cla)) ? (int)URDOS_CMD_STORE_DATA : -1;
        }
        if (index >= 0 && !(index == (int)URDOS_CMD_GET_RESPONSE) && !urdos_p3_is_le(urdos_cmd_impls[index].p3_use, cmd.p2)) {
            data = cmd.p3;
            if (len - at - 5u < data) {
                s->sw = URDOS_SW_WRONG_LENGTH;
                s->data_len = 0u;
                s->data_out = false;
                break;
            }
            cmd.data = &script[at + 5u];
            cmd.data_len = data;
        }
        /* A158: P3 '00' of a case 2 command asks for all; a case 4 command's data waits for GET RESPONSE, which may. */
        s->asks = (!(index >= 0 && urdos_p3_is_le(urdos_cmd_impls[index].p3_use, cmd.p2)) || cmd.p3 == 0u) ? ASKS_ALL : 0u;
        run_command(s, &cmd, index, true);
        at = (uint16_t)(at + 5u + data);
        if (ends(s->sw)) {
            break;
        }
    }
    if (count == 0u) {
        /* No command at all: the count alone. */
        if (cap < 1u) {
            return 0u;
        }
        answer[0] = 0u;
        return 1u;
    }
    if (cap < 3u) {
        return 0u;
    }
    /* Table 5.1: the count, the status of the last command, and its data when it gives some out. */
    answer[0] = (uint8_t)count;
    room = (uint16_t)(cap - 3u);
    if (s->data_out && s->data_len > room) {
        /* "In case the data is truncated in the response, the remaining bytes are lost": '62 F1'. */
        s->data_len = room;
        s->sw = URDOS_SW_WARN_MORE_DATA;
    }
    answer[1] = (uint8_t)(s->sw >> 8);
    answer[2] = (uint8_t)s->sw;
    if (s->data_out) {
        memcpy(&answer[3], s->data, s->data_len);
        return (uint16_t)(3u + s->data_len);
    }
    return 3u;
}

/* ---- the expanded format, clause 5.2 ---- */

/* A BER-TLV length (TS 101 220 v19): its value and how many octets it took, false when it does not read. */
static bool ber_length(const uint8_t *data, uint16_t len, uint16_t at, uint16_t *value, uint16_t *octets)
{
    if (at >= len) {
        return false;
    }
    if (data[at] < 0x80u) {
        *value = data[at];
        *octets = 1u;
        return true;
    }
    if (data[at] == 0x81u && (unsigned)(len - at) >= 2u && data[at + 1u] >= 0x80u) {
        *value = data[at + 1u];
        *octets = 2u;
        return true;
    }
    if (data[at] == 0x82u && (unsigned)(len - at) >= 3u && data[at + 1u] != 0u) {
        *value = (uint16_t)(((unsigned)data[at + 1u] << 8) | data[at + 2u]);
        *octets = 3u;
        return true;
    }
    return false;
}

/* The octets put_length writes for a value. */
static uint16_t length_size(uint16_t value)
{
    return (value < 0x80u) ? 1u : ((value <= 0xFFu) ? 2u : 3u);
}

static uint16_t put_length(uint8_t *out, uint16_t value)
{
    if (value < 0x80u) {
        out[0] = (uint8_t)value;
        return 1u;
    }
    if (value <= 0xFFu) {
        out[0] = 0x81u;
        out[1] = (uint8_t)value;
        return 2u;
    }
    out[0] = 0x82u;
    out[1] = (uint8_t)(value >> 8);
    out[2] = (uint8_t)value;
    return 3u;
}

/* An INTEGER of ISO/IEC 8825-1 in its fewest octets, a leading '00' where the first would read as negative. */
static uint16_t put_integer(uint8_t *out, uint16_t value)
{
    uint16_t n = 0u;

    if (value >= 0x8000u) {
        out[n++] = 0x00u;
    }
    if (value >= 0x80u) {
        if (value < 0x100u) {
            out[n++] = 0x00u;
        } else {
            out[n++] = (uint8_t)(value >> 8);
        }
    }
    out[n++] = (uint8_t)value;
    return n;
}

typedef struct {
    uint8_t *body;   /* the R-APDUs and what ends the script, built here first */
    uint16_t cap;
    uint16_t len;
    bool full;       /* the buffer took an R-APDU's data only in part: processing ends (clause 5.2.1.1) */
    bool frozen;     /* an early response fixed the answer: nothing more goes in it */
} body;

/* An R-APDU TLV (TS 102 223 v18.3 R-APDU, tag '23' with the CR flag clear): the data, then the status. */
static void put_r_apdu(body *b, const uint8_t *data, uint16_t data_len, urdos_sw sw)
{
    uint16_t left;
    uint16_t head;

    if (b->frozen) {
        return;
    }
    if ((unsigned)(b->cap - b->len) < R_APDU_MIN) {
        b->full = true;
        return;
    }
    left = (uint16_t)(b->cap - b->len);
    /*
     * The tag, the length (TS 101 220 v19 clause 7.1.2: one octet below 128, two below 256, three from 256 on), the data
     * and the status word have to fit; else as much of the data as fits with the length it then takes.
     */
    if (1u + length_size((uint16_t)(data_len + 2u)) + data_len + 2u > left) {
        if (data_len > left - 4u) {
            data_len = (uint16_t)(left - 4u);
        }
        while (data_len > 0u && 1u + length_size((uint16_t)(data_len + 2u)) + data_len + 2u > left) {
            data_len--;
        }
        sw = URDOS_SW_WARN_MORE_DATA;
        b->full = true;
    }
    b->body[b->len] = TAG_R_APDU;
    head = (uint16_t)(1u + put_length(&b->body[b->len + 1u], (uint16_t)(data_len + 2u)));
    /* memcpy takes no null pointer even for no octets (UBSan: an R-APDU with no data). */
    if (data_len > 0u) {
        memcpy(&b->body[b->len + head], data, data_len);
    }
    b->body[(unsigned)b->len + head + data_len] = (uint8_t)(sw >> 8);
    b->body[(unsigned)b->len + head + data_len + 1u] = (uint8_t)sw;
    b->len = (uint16_t)((unsigned)b->len + head + data_len + 2u);
    /*
     * Clause 5.2.1.1: "If a R-APDU fills the response buffer so that no further R-APDU can be
     * included in the response scripting template, this shall terminate the processing of the command
     * list": one that leaves less than the smallest R-APDU ends it too.
     */
    if ((unsigned)(b->cap - b->len) < R_APDU_MIN) {
        b->full = true;
    }
}

/* A Bad format TLV (Table 5.12) or a Script Chaining Response TLV (Table 5.16): three octets. */
static void put_three(body *b, uint8_t tag, uint8_t value)
{
    if (b->frozen) {
        return;
    }
    if ((unsigned)(b->cap - b->len) < 3u) {
        b->full = true;
        return;
    }
    b->body[b->len] = tag;
    b->body[b->len + 1u] = 1u;
    b->body[b->len + 2u] = value;
    b->len = (uint16_t)(b->len + 3u);
}

/*
 * A C-APDU's value as a short command APDU (ISO/IEC 7816-4 cases 1 to 4): header, then Lc and data, then Le. Its Le is
 * 0 for "all that is available" (clause 5.2.1.1); `has_le` says whether it has one. False when it does not read.
 */
static bool c_apdu(const uint8_t *value, uint16_t len, urdos_command *cmd, int *index, bool *has_le, uint8_t *le)
{
    uint16_t rest = (uint16_t)(len - 4u);
    urdos_cla cla;

    memset(cmd, 0, sizeof(*cmd));
    cmd->cla = value[0];
    cmd->ins = value[1];
    cmd->p1 = value[2];
    cmd->p2 = value[3];
    cla = urdos_cla_decode(cmd->cla);
    *index = urdos_find_command(cla, cmd->cla, cmd->ins);
    *has_le = false;
    *le = 0u;
    if (rest == 0u) {
        return true;
    }
    if (rest == 1u) {
        /* Case 2: Le; for a command whose fifth byte is Lc the byte is an Lc with no data, which does not read. */
        if (*index >= 0 && !urdos_p3_is_le(urdos_cmd_impls[*index].p3_use, cmd->p2)) {
            return false;
        }
        cmd->has_p3 = true;
        cmd->p3 = value[4];
        *has_le = true;
        *le = value[4];
        return true;
    }
    if (value[4] == 0u || rest < 1u + value[4]) {
        return false;
    }
    cmd->has_p3 = true;
    cmd->p3 = value[4];
    cmd->data = &value[5];
    cmd->data_len = value[4];
    if (rest == 1u + value[4]) {
        return true;
    }
    if (rest == 2u + value[4]) {
        *has_le = true;
        *le = value[len - 1u];
        return true;
    }
    return false;
}

/* The Response Scripting template around what was built: Tables 5.10 and 5.10a, with Table 5.11 in the first. */
static uint16_t wrap(uint8_t *answer, const body *b, uint16_t count, bool indefinite, uint16_t reserve)
{
    if (indefinite) {
        answer[0] = TAG_RESPONSE_INDEFINITE;
        answer[1] = INDEFINITE;
        memmove(&answer[2], b->body, b->len);
        answer[2u + b->len] = 0x00u;
        answer[3u + b->len] = 0x00u;
        return (uint16_t)(4u + b->len);
    }
    {
        uint8_t head[9];
        uint8_t number[3];
        uint16_t number_len = put_integer(number, count);
        uint16_t inner = (uint16_t)(2u + number_len + b->len);
        uint16_t head_len = 0u;

        head[head_len++] = TAG_RESPONSE_DEFINITE;
        head_len = (uint16_t)(head_len + put_length(&head[head_len], inner));
        head[head_len++] = TAG_EXECUTED;
        head[head_len++] = (uint8_t)number_len;
        memcpy(&head[head_len], number, number_len);
        head_len = (uint16_t)(head_len + number_len);
        if (head_len > reserve) {
            /* Never with the reserve above; a header that would not fit gives no answer rather than one past the room. */
            return 0u;
        }
        memmove(&answer[head_len], b->body, b->len);
        memcpy(answer, head, head_len);
        return (uint16_t)(head_len + b->len);
    }
}

/* The set of an action: a Command details first, a Device identities second, then objects that read. */
static bool action_set(const uint8_t *set, uint16_t len, uint8_t *type, uint8_t *qualifier, uint8_t *source, uint8_t *destination,
                       uint16_t *rest)
{
    uint16_t at = 0u;
    urdos_ctlv item;
    urdos_ctlv_status status;

    if (urdos_ctlv_next(set, len, &at, &item) != URDOS_CTLV_OK || item.three_byte || item.tag != URDOS_CAT_TAG_COMMAND_DETAILS
        || item.len != 3u) {
        return false;
    }
    *type = item.value[1];
    *qualifier = item.value[2];
    if (urdos_ctlv_next(set, len, &at, &item) != URDOS_CTLV_OK || item.three_byte || item.tag != URDOS_CAT_TAG_DEVICE_IDENTITIES
        || item.len != 2u) {
        return false;
    }
    *destination = item.value[1];
    *source = item.value[0];
    *rest = at;
    do {
        status = urdos_ctlv_next(set, len, &at, &item);
    } while (status == URDOS_CTLV_OK);
    return status == URDOS_CTLV_END;
}

/* TS 102 223 v18.3 clause 10: a command of URDOS_RFM_ACTION_DEVICE_TABLE from the UICC to its one destination. */
static bool devices_allowed(uint8_t type, uint8_t source, uint8_t destination)
{
#define ROW(code, device)                                          \
    if (type == (code)) {                                          \
        return source == URDOS_CAT_DEVICE_UICC && destination == (device); \
    }
    URDOS_RFM_ACTION_DEVICE_TABLE(ROW)
#undef ROW
    return false;
}

/* An action of the script for the owed list, or nothing when it is not performable (choices 209, 210, 212, 215). */
static void owe(session *s, const uint8_t *set, uint16_t len, bool immediate)
{
    uint8_t type = 0u;
    uint8_t qualifier = 0u;
    uint8_t source = 0u;
    uint8_t destination = 0u;
    uint16_t rest = 0u;

    if (s->ongoing || !action_set(set, len, &type, &qualifier, &source, &destination, &rest) || !urdos_rfm_action_allowed(type, qualifier, immediate)
        || !devices_allowed(type, source, destination)) {
        return;
    }
    (void)urdos_ota_owe_action(s->card, type, qualifier, destination, &set[rest], (uint16_t)(len - rest));
}

/* Record n of EF.RMA: its BER length, then the set; a record that does not give one is not performable. */
static void owe_record(session *s, uint8_t number, bool immediate)
{
    const urdos_fs *fs = s->card->fs;
    urdos_node telecom = urdos_fs_child(fs, urdos_fs_mf(fs), FID_TELECOM);
    urdos_node rma = (telecom != URDOS_NODE_NONE) ? urdos_fs_child(fs, telecom, FID_RMA) : URDOS_NODE_NONE;
    urdos_file_info info;
    uint8_t record[255];
    uint16_t value_len = 0u;
    uint16_t octets = 0u;

    if (rma == URDOS_NODE_NONE || !urdos_fs_info(fs, rma, &info) || info.kind != URDOS_FILE_EF_LINEAR_FIXED || number > info.record_count
        || info.record_length > sizeof(record) || !urdos_fs_read_record(fs, rma, number, record)) {
        return;
    }
    if (!ber_length(record, info.record_length, 0u, &value_len, &octets) || octets + value_len > info.record_length) {
        return;
    }
    owe(s, &record[octets], value_len, immediate);
}

/*
 * A Script Chaining TLV as the first Command TLV (clause 5.2.1.4, Table 5.9a): 0 when the script goes on (a first script with
 * the default context, a subsequent one with the context its chain left, clause 7.0), else the result of Table 5.16.
 */
static uint8_t chain_begin(session *s, uint8_t value)
{
    urdos_card *card = s->card;
    bool known = false;
    bool taken = false;
    bool first = false;
    bool kept = false;

#define ROW(v, name, for_rfm, for_ram, is_first, is_kept)  \
    if (value == (v)) {                                     \
        known = true;                                       \
        taken = s->ram ? (for_ram) : (for_rfm);             \
        first = (is_first);                                 \
        kept = (is_kept);                                   \
    }
    URDOS_RFM_CHAINING_VALUE_TABLE(ROW)
#undef ROW
    /* A value of no row, or one this application does not take ('11' is "valid for RFM only"). */
    if (!known) {
        return CHAINING_UNABLE;
    }
    if (!taken) {
        return CHAINING_NOT_SUPPORTED;
    }
    if (kept) {
        /* A context kept across a card reset needs the storage, which the chain does not have yet. */
        return CHAINING_UNABLE;
    }
    if (!first) {
        /*
         * Clause 5.2.2: a chaining error when "The previous script did not contain a Script Chaining TLV indicating first
         * script ... or subsequent script(s) will follow" (for this receiver), or the first was "processed in an earlier card
         * session" (the chain is RAM of the card session: none then).
         */
        if (!card->ota.chain_open || card->ota.chain_ram != s->ram || card->ota.chain_key_len != s->key_len
            || memcmp(card->ota.chain_key, s->key, s->key_len) != 0) {
            return CHAINING_NO_PREVIOUS;
        }
        if (!s->ram) {
            /* "the remembered file context and PIN verification status shall be restored" (clause 7.0). */
            urdos_selection kept_sel;
            urdos_file_info info;

            memcpy(&kept_sel, card->ota.chain_selection, sizeof(kept_sel));
            /*
             * A file of it that is gone, or a non-shareable one another channel holds now ("the mechanisms ... limiting
             * the access to non-shareable files shall apply"): the default context stays.
             */
            if (urdos_fs_info(card->fs, kept_sel.df, &info) && (kept_sel.ef == URDOS_NODE_NONE || urdos_fs_info(card->fs, kept_sel.ef, &info))
                && !urdos_exclusive_elsewhere(card, kept_sel.df) && (kept_sel.ef == URDOS_NODE_NONE || !urdos_exclusive_elsewhere(card, kept_sel.ef))) {
                card->sel = kept_sel;
            }
            memcpy(card->pin_verified, card->ota.chain_pins, sizeof(card->pin_verified));
        }
    }
    s->chaining = value;
    return 0u;
}

static uint16_t run_expanded(session *s, const uint8_t *script, uint16_t len, bool indefinite, uint8_t *answer, uint16_t cap)
{
    body b;
    uint16_t at;
    uint16_t end;
    uint16_t value_len;
    uint16_t octets;
    uint16_t count = 0u;
    uint16_t frozen_out = 0u;
    /* The status of a C-APDU whose R-APDU the definite form has not given yet: owed if it stays the last (Table 5.10). */
    bool owed = false;
    urdos_sw owed_sw = URDOS_SW_OK;
    /*
     * Room for the template around the body: 'AF 80' and '00 00'; or 'AB', its length and the number executed,
     * which take five octets while the answer is shorter than 130 (one octet of length) and the script than 256
     * (fewer than 128 TLVs, two octets each at least), and nine at most (three of length, an INTEGER of three).
     */
    uint16_t reserve = indefinite ? 4u : ((cap < 130u && len < 256u) ? 5u : 9u);
    bool done = false;

    b.body = &answer[reserve];
    b.cap = (cap > reserve) ? (uint16_t)(cap - reserve) : 0u;
    b.len = 0u;
    b.full = false;
    b.frozen = false;
    if (cap <= reserve) {
        return 0u;
    }
    /* The Command Scripting template: definite, or '80' and up to '00 00' (Tables 5.2 and 5.2a). */
    if (indefinite) {
        if (len < 2u || script[1] != INDEFINITE) {
            count = 1u;
            put_three(&b, TAG_BAD_FORMAT, BAD_WRONG_LENGTH);
            done = true;
        }
        at = 2u;
        end = len;
    } else if (!ber_length(script, len, 1u, &value_len, &octets) || 1u + octets + value_len > len) {
        count = 1u;
        put_three(&b, TAG_BAD_FORMAT, (len < 2u) ? BAD_LENGTH_NOT_FOUND : BAD_WRONG_LENGTH);
        done = true;
        at = len;
        end = len;
    } else {
        at = (uint16_t)(1u + octets);
        end = (uint16_t)(at + value_len);
    }
    while (!done && !b.full) {
        uint8_t tag;
        urdos_command cmd;
        int index;
        bool has_le;
        uint8_t le;

        if (indefinite && (unsigned)(end - at) >= 2u && script[at] == 0x00u && script[at + 1u] == 0x00u) {
            break;
        }
        if (at >= end) {
            if (indefinite) {
                /* No end of contents: as a length that is not found. */
                count++;
                put_three(&b, TAG_BAD_FORMAT, BAD_LENGTH_NOT_FOUND);
            } else if (owed) {
                /* Table 5.10: the R-APDU of the last executed C-APDU, whatever its case, when an action came after it. */
                put_r_apdu(&b, s->card->pending, 0u, owed_sw);
            }
            break;
        }
        tag = script[at];
        count++;
        if (!ber_length(script, end, (uint16_t)(at + 1u), &value_len, &octets)) {
            put_three(&b, TAG_BAD_FORMAT, (at + 1u >= end) ? BAD_LENGTH_NOT_FOUND : BAD_WRONG_LENGTH);
            break;
        }
        if (at + 1u + octets + value_len > end) {
            /* "length of Command TLV exceeding end of Command Scripting template". */
            put_three(&b, TAG_BAD_FORMAT, BAD_WRONG_LENGTH);
            break;
        }
        if (tag == TAG_C_APDU) {
            const uint8_t *value = &script[at + 1u + octets];
            bool last;

            if (value_len < 4u) {
                put_three(&b, TAG_BAD_FORMAT, BAD_WRONG_LENGTH);
                break;
            }
            if (!c_apdu(value, value_len, &cmd, &index, &has_le, &le)) {
                s->sw = URDOS_SW_WRONG_LENGTH;
                s->data_len = 0u;
                s->data_out = false;
            } else {
                /* A158: Le '00' asks for "all available response parameters/data" (clause 5.2.1.1). */
                s->asks = !has_le ? 0u : ((le == 0u) ? ASKS_ALL : le);
                run_command(s, &cmd, index, false);
            }
            at = (uint16_t)(at + 1u + octets + value_len);
            last = ends(s->sw) || at >= end || (indefinite && (unsigned)(end - at) >= 2u && script[at] == 0x00u && script[at + 1u] == 0x00u);
            /*
             * Which commands get an R-APDU: in the definite form those with an Le, and the last one; in the indefinite
             * form every one (Tables 5.10 and 5.10a). Le '00' gives all that is available; a shorter Le gives that much
             * and '62 F1' when there is more.
             */
            if (indefinite || has_le || last) {
                uint16_t give = (has_le && s->data_out) ? s->data_len : 0u;
                urdos_sw sw = s->sw;

                if (has_le && s->data_out && le != 0u && le < give) {
                    give = le;
                    sw = URDOS_SW_WARN_MORE_DATA;
                }
                put_r_apdu(&b, s->data, give, sw);
                owed = false;
                /*
                 * A158: "In case the data is truncated in the response of a C-APDU, the status words for this C-APDU shall
                 * be set to '62 F1' ... This shall terminate the processing of the command list" (clause 5.2.1.1, page 13):
                 * the long buffer's cut as the room's.
                 */
                if (s->cut && give == s->data_len) {
                    b.full = true;
                }
            } else {
                owed = true;
                owed_sw = s->sw;
            }
            if (ends(s->sw)) {
                /* Clause 5.2.1.3: the last Error Action before the C-APDU that failed. */
                if (s->error_len == 1u) {
                    owe_record(s, s->error[0], false);
                } else if (s->error_len > 1u) {
                    owe(s, s->error, s->error_len, false);
                }
                break;
            }
            continue;
        }
        if (tag == TAG_IMMEDIATE_ACTION || tag == TAG_ERROR_ACTION) {
            const uint8_t *value = &script[at + 1u + octets];
            bool immediate = tag == TAG_IMMEDIATE_ACTION;

            at = (uint16_t)(at + 1u + octets + value_len);
            if (value_len == 0u && !immediate) {
                /* Table 5.8: no action from here on. */
                s->error = NULL;
                s->error_len = 0u;
                continue;
            }
            if (value_len == 0u) {
                /* Tables 5.3 and 5.4: an Immediate Action has a value. */
                put_three(&b, TAG_BAD_FORMAT, BAD_WRONG_LENGTH);
                break;
            }
            if (immediate && value_len == 1u && value[0] == IMMEDIATE_INDICATION) {
                /*
                 * Proactive session indication: "The first Command TLV in the script if
                 * there is no script chaining. The second Command TLV in the script if there
                 * is script chaining"; a session ongoing, and this card does not suspend.
                 */
                if ((count == 1u || (count == 2u && s->chaining != 0u)) && s->ongoing) {
                    put_three(&b, TAG_IMMEDIATE_RESPONSE, SUSPENSION_ERROR);
                    break;
                }
                continue;
            }
            if (immediate && value_len == 1u && value[0] == IMMEDIATE_EARLY) {
                /* Early response: the answer as it stands now, the R-APDU of the last C-APDU with it. */
                if (!b.frozen) {
                    if (owed) {
                        put_r_apdu(&b, s->card->pending, 0u, owed_sw);
                        owed = false;
                    }
                    frozen_out = wrap(answer, &b, count, indefinite, reserve);
                    b.frozen = true;
                    urdos_ota_owe_response_here(s->card);
                }
                continue;
            }
            if (value_len == 1u && (value[0] == 0x00u || value[0] > 0x7Fu)) {
                /* An RFU value of Table 5.4 or 5.7: malformed. */
                put_three(&b, TAG_BAD_FORMAT, BAD_UNKNOWN_TAG);
                break;
            }
            if (value_len > 1u) {
                uint8_t type;
                uint8_t qualifier;
                uint8_t source;
                uint8_t destination;
                uint16_t rest;

                /* A normal-format set that does not read as a proactive command's: malformed. */
                if (!action_set(value, value_len, &type, &qualifier, &source, &destination, &rest)) {
                    put_three(&b, TAG_BAD_FORMAT, BAD_UNKNOWN_TAG);
                    break;
                }
            }
            if (!immediate) {
                s->error = value;
                s->error_len = value_len;
            } else if (value_len == 1u) {
                owe_record(s, value[0], true);
            } else {
                owe(s, value, value_len, true);
            }
            continue;
        }
        if (tag == TAG_SCRIPT_CHAINING && count == 1u) {
            uint8_t result;

            /* Table 5.9a: "Script Chaining Length = 1". */
            if (value_len != 1u) {
                put_three(&b, TAG_BAD_FORMAT, BAD_WRONG_LENGTH);
                break;
            }
            result = chain_begin(s, script[at + 1u + octets]);
            at = (uint16_t)(at + 1u + octets + value_len);
            if (result != 0u) {
                /* Tables 5.15 and 5.16: the Script Chaining Response, and nothing of the script runs. */
                s->chain_error = true;
                put_three(&b, TAG_CHAINING_RESPONSE, result);
                break;
            }
            continue;
        }
        /* An unknown tag, '22' with the CR flag set among them, or Script Chaining that is not the first: a Bad format TLV ends it. */
        put_three(&b, TAG_BAD_FORMAT, BAD_UNKNOWN_TAG);
        break;
    }
    return b.frozen ? frozen_out : wrap(answer, &b, count, indefinite, reserve);
}

/* ---- the receiver of the store ---- */

#define AES_TYPE URDOS_SD_AES_TYPE
#define KIC 0u /* key '01' */
#define KID 1u /* key '02' */
/* The MSL Parameter of the Minimum SPI1 (TS 102 226 v19 clause 8.2.1.3.2.4.1). */
#define MSL_MINIMUM_SPI1 0x01u

static const urdos_rfm_receiver *receiver_of(const urdos_ota_receiver *self)
{
    return (const urdos_rfm_receiver *)self;
}

void urdos_ota_keys_from_set(const urdos_sd_keyset *set, urdos_ota_keys *out)
{
    memset(out, 0, sizeof(*out));
    if (set == NULL) {
        return;
    }
    if ((set->keys[KIC].type == AES_TYPE || set->keys[KIC].type == URDOS_SD_DES_TYPE) && set->keys[KIC].len <= sizeof(out->kic)) {
        out->kic_len = set->keys[KIC].len;
        out->kic_tdea = set->keys[KIC].type == URDOS_SD_DES_TYPE;
        memcpy(out->kic, set->keys[KIC].data, set->keys[KIC].len);
    }
    if ((set->keys[KID].type == AES_TYPE || set->keys[KID].type == URDOS_SD_DES_TYPE) && set->keys[KID].len <= sizeof(out->kid)) {
        out->kid_len = set->keys[KID].len;
        out->kid_tdea = set->keys[KID].type == URDOS_SD_DES_TYPE;
        memcpy(out->kid, set->keys[KID].data, set->keys[KID].len);
        /* TS 102 226 v19 clause 8.2.1.5.1's MAC length is an AES key's; triple DES makes its whole last block. */
        out->cc_len = out->kid_tdea ? (uint8_t)URDOS_TDEA_BLOCK : set->keys[KID].mac_len;
    }
}

static bool store_keys(const urdos_ota_receiver *self, urdos_card *card, uint8_t version, urdos_ota_keys *out)
{
    urdos_sd_keyset set;
    bool found;

    memset(out, 0, sizeof(*out));
    if (receiver_of(self)->key_domain == URDOS_RFM_NO_KEY_DOMAIN) {
        card->ota.last_status = URDOS_OTA_UNIDENTIFIED_SECURITY_ERROR;
        return false;
    }
    found = urdos_sd_keyset_read(card->fs, receiver_of(self)->key_domain, version, &set);
    /* AES keys or triple DES ones; a key that is not there leaves its length 0. */
    urdos_ota_keys_from_set(found ? &set : NULL, out);
    urdos_wipe(&set, sizeof(set));
    return found;
}

/*
 * LW-D6 turned: the counter of the receiver's own TAR under the key set that opens its packets
 * (the receiving entity, TS 102 226 v19 clause 6.1 NOTE), never one another TAR or domain shares
 * (urdos/ota_counter.h). The LwM2M UICC Application and the SCWS take theirs through these too.
 */
static bool counter_ref(const urdos_ota_receiver *self, uint8_t version, urdos_ota_counter_ref *ref)
{
    /* URDOS_RFM_NO_KEY_DOMAIN is no domain's index: no key set, so no counter (urdos_ota_counter_read). */
    ref->holder = (uint8_t)URDOS_OTA_HOLDER_PROFILE;
    ref->domain = receiver_of(self)->key_domain;
    memcpy(ref->tar, self->tar, 3u);
    ref->version = version;
    return true;
}

static bool store_counter(const urdos_ota_receiver *self, urdos_card *card, uint8_t version, uint8_t value[URDOS_OTA_COUNTER])
{
    urdos_ota_counter_ref ref;

    return counter_ref(self, version, &ref) && urdos_ota_counter_read(card, &ref, value);
}

static bool store_set_counter(const urdos_ota_receiver *self, urdos_card *card, uint8_t version, const uint8_t value[URDOS_OTA_COUNTER])
{
    urdos_ota_counter_ref ref;

    return counter_ref(self, version, &ref) && urdos_ota_counter_write(card, &ref, value);
}

static void store_process(const urdos_ota_receiver *self, urdos_card *card, const uint8_t *message, uint16_t len, uint8_t *answer,
                          uint16_t cap, uint16_t *answer_len)
{
    const urdos_rfm_receiver *r = receiver_of(self);

    run_session(card, &r->instance, r->base.tar, r->domain, false, NULL, r->key_domain, r->trusted, message, len, answer, cap, answer_len);
}

bool urdos_rfm_receiver_find(const urdos_fs *fs, const uint8_t tar[3], urdos_rfm_receiver *out)
{
    uint8_t index;

    memset(out, 0, sizeof(*out));
    if (!urdos_rfm_by_tar(fs, tar, &index, &out->instance)) {
        return false;
    }
    memcpy(out->base.tar, tar, 3u);
    out->key_domain = out->instance.sd;
    out->trusted = true;
    out->base.msl_len = 2u;
    out->base.msl[0] = MSL_MINIMUM_SPI1;
    out->base.msl[1] = out->instance.msl;
    out->base.keys = store_keys;
    out->base.counter = store_counter;
    out->base.set_counter = store_set_counter;
    out->base.process = store_process;
    return true;
}

/* Whether a domain has an SCP80 key set (TS 102 225 v19 Annex A: key versions '1' to 'F'). */
static bool has_scp80_keys(const urdos_fs *fs, uint8_t domain)
{
    uint8_t v;

    for (v = URDOS_SD_SCP80_FIRST; v <= URDOS_SD_SCP80_LAST; v++) {
        if (urdos_sd_keyset_present(fs, domain, v)) {
            return true;
        }
    }
    return false;
}

/*
 * GP UICC Configuration v2.0 (its requirement UICCC-02, TS 102 226 v19 clause 6.1 NOTE: "if the Receiving
 * Application is a Security Domain which has no own secure channel key set, then the security will be processed
 * by the closest ascendant Security Domain (= Receiving Entity) that has a suitable secure channel key set"): the
 * domain itself when it has SCP80 keys, else the first of its associated domains up the hierarchy that has; false
 * when none has: the receiver then has URDOS_RFM_NO_KEY_DOMAIN, and its packet is "rejected with the status code
 * 'unidentified security error'" (3.1.2.1.3), the response of TS 102 225 rule 4, which SMS-PP does not send (nor
 * TCP/IP). The hierarchy is the record's `associated` (urdos/sd.h); a domain associated with itself ends it.
 */
static bool key_domain_of(const urdos_fs *fs, uint8_t domain, uint8_t *key_domain)
{
    uint8_t k = domain;
    unsigned steps;

    /* Up the recorded association through urdos_domain_associated, bounded. */
    for (steps = 0u; steps < URDOS_SD_MAX; steps++) {
        uint8_t up;

        if (has_scp80_keys(fs, k)) {
            *key_domain = k;
            return true;
        }
        if (!urdos_domain_associated(fs, k, &up)) {
            return false;
        }
        k = up;
    }
    return false;
}

/*
 * The MNO-SD of the enabled profile (domain 0, urdos/sd.h) at the Issuer Security Domain's TARs. Its keys
 * and counters are its SCP80 key sets', as an RFM instance's are its domain's; its minimum security level
 * is integrity, a CC or a DS (TS 102 226 v19 clause 8.2: "The Minimum Security Level of a RAM Application
 * shall require at least integrity using CC or DS"); it reaches no file. A domain that is not selectable
 * (LOCKED: "it shall reject all received commands", GPCS v2.4 clause 5.3.2.4; INSTALLED) is no receiver.
 */
bool urdos_rfm_domain_receiver_find(const urdos_fs *fs, const uint8_t tar[3], urdos_rfm_receiver *out)
{
    uint32_t value = ((uint32_t)tar[0] << 16) | ((uint32_t)tar[1] << 8) | tar[2];
    bool listed = false;
    urdos_sd sd;

    memset(out, 0, sizeof(*out));
#define ROW(code, name, format) listed = listed || value == (code);
    URDOS_DOMAIN_TAR_TABLE(ROW)
#undef ROW
    uint8_t index = 0u;

    if (!listed) {
        /*
         * A supplementary domain at a TAR of its own (TCA v3.4.1 clause 8.6.5): the TAR Value(s) of its UICC
         * Toolkit Application specific parameters ("TAR List within SD install parameters", urdos/sd.h),
         * else "Bytes 13-15 of the SD instance AID" (TS 102 226 v19 clause 8.2.1.3.2.7: "If the length of
         * TAR Value(s) is zero, the TAR may be taken out of the AID"); two domains at one TAR: the first
         * made has it. Its data format is detected (TS 102 226 v19 clause 5.3, urdos_rfm_format_of).
         */
        for (index = 1u; index < URDOS_SD_MAX; index++) {
            bool at_tar = false;

            if (!urdos_sd_read(fs, index, &sd)) {
                continue;
            }
            for (uint8_t k = 0u; k < sd.tar_count; k++) {
                at_tar = at_tar || memcmp(sd.tars[k], tar, 3u) == 0;
            }
            if (sd.tar_count == 0u && sd.aid_len >= URDOS_SD_AID_TAR_END) {
                at_tar = memcmp(&sd.aid[URDOS_SD_AID_TAR_END - 3u], tar, 3u) == 0;
            }
            if (at_tar) {
                break;
            }
        }
        if (index == URDOS_SD_MAX && value == URDOS_RFM_MULTIPLEXING_TAR) {
            /* A233: the Multiplexing Application, with the MNO-SD's keys, where no domain is. */
            index = 0u;
            if (!urdos_sd_read(fs, 0u, &sd) || !urdos_domain_selectable(sd.life_cycle)) {
                return false;
            }
        } else if (index == URDOS_SD_MAX || !urdos_domain_selectable(sd.life_cycle)) {
            return false;
        }
    } else if (!urdos_sd_read(fs, 0u, &sd) || !urdos_domain_selectable(sd.life_cycle)) {
        return false;
    }
    out->instance.aid_len = sd.aid_len;
    memcpy(out->instance.aid, sd.aid, sd.aid_len);
    out->instance.sd = index;
    out->instance.tar_count = 1u;
    memcpy(out->instance.tars[0], tar, 3u);
    /*
     * Its Minimum SPI1 where its parameters give one, else integrity by CC; and never less than integrity ("The Minimum
     * Security Level of a RAM Application shall require at least integrity using CC or DS", TS 102 226 v19 clause 8.2.1).
     */
    out->instance.msl = (index != 0u && sd.msl_len == URDOS_SD_MSL_MAX) ? sd.msl[1] : SPI1_CHECKSUM_CC;
    if ((out->instance.msl & SPI1_CHECKSUM_MASK) < SPI1_CHECKSUM_CC) {
        out->instance.msl = (uint8_t)((out->instance.msl & (uint8_t)~SPI1_CHECKSUM_MASK) | SPI1_CHECKSUM_CC);
    }
    out->domain = true;
    if (!key_domain_of(fs, index, &out->key_domain)) {
        out->key_domain = URDOS_RFM_NO_KEY_DOMAIN;
    }
    /* "If the closest ascendant ... is the directly associated Security Domain ..., the remote APDU command string is trusted". */
    out->trusted = out->key_domain == index || out->key_domain == sd.associated;
    memcpy(out->base.tar, tar, 3u);
    out->base.msl_len = 2u;
    out->base.msl[0] = MSL_MINIMUM_SPI1;
    out->base.msl[1] = out->instance.msl;
    out->base.keys = store_keys;
    out->base.counter = store_counter;
    out->base.set_counter = store_set_counter;
    out->base.process = store_process;
    return true;
}

bool urdos_rfm_applet_receiver(const urdos_fs *fs, const uint8_t *aid, uint8_t aid_len, const uint8_t tar[3], const uint8_t *msl,
                               uint8_t msl_len, urdos_rfm_receiver *out)
{
    urdos_sd sd;
    uint8_t index = 0u;

    memset(out, 0, sizeof(*out));
    if (fs == NULL || (msl_len != 0u && msl_len != 2u) || !urdos_sd_by_aid(fs, aid, aid_len, &index) || !urdos_sd_read(fs, index, &sd) ||
        !urdos_domain_selectable(sd.life_cycle) || !key_domain_of(fs, index, &out->key_domain)) {
        return false;
    }
    out->instance.aid_len = sd.aid_len;
    memcpy(out->instance.aid, sd.aid, sd.aid_len);
    out->instance.sd = index;
    out->instance.tar_count = 1u;
    memcpy(out->instance.tars[0], tar, 3u);
    memcpy(out->base.tar, tar, 3u);
    out->base.msl_len = msl_len;
    if (msl_len != 0u) {
        memcpy(out->base.msl, msl, msl_len);
    }
    out->base.keys = store_keys;
    out->base.counter = store_counter;
    out->base.set_counter = store_set_counter;
    return true;
}

/* ---- the session ---- */

/* The node of the ADF whose name is the instance's adfAID, URDOS_NODE_NONE when there is none. */
static urdos_node adf_named(const urdos_fs *fs, const uint8_t *aid, uint8_t aid_len)
{
    uint8_t name[URDOS_DF_NAME_MAX];
    urdos_node node;

    for (node = urdos_fs_next_adf(fs, URDOS_NODE_NONE); node != URDOS_NODE_NONE; node = urdos_fs_next_adf(fs, node)) {
        if (urdos_fs_df_name(fs, node, name) == aid_len && memcmp(name, aid, aid_len) == 0) {
            return node;
        }
    }
    return URDOS_NODE_NONE;
}

void urdos_rfm_run(urdos_card *card, const urdos_rfm *instance, const uint8_t tar[3], const uint8_t *script, uint16_t len,
                   uint8_t *answer, uint16_t cap, uint16_t *answer_len)
{
    run_session(card, instance, tar, false, false, NULL, instance->sd, true, script, len, answer, cap, answer_len);
}

/* A secured packet to the ISD-R's TAR, its commands the ISD-R's (core/src/sd_isdr.c). */
void urdos_rfm_run_platform_domain(urdos_card *card, const urdos_rfm *instance, const uint8_t tar[3], uint8_t key_domain,
                                   const uint8_t *script, uint16_t len, uint8_t *answer, uint16_t cap, uint16_t *answer_len)
{
    run_session(card, instance, tar, true, true, NULL, key_domain, true, script, len, answer, cap, answer_len);
}

bool urdos_rfm_domain_instance(const urdos_fs *fs, uint8_t index, urdos_rfm *out)
{
    urdos_sd sd;

    memset(out, 0, sizeof(*out));
    if (index >= URDOS_SD_MAX || !urdos_sd_read(fs, index, &sd) || !urdos_domain_selectable(sd.life_cycle)) {
        return false;
    }
    out->aid_len = sd.aid_len;
    memcpy(out->aid, sd.aid, sd.aid_len);
    out->sd = index;
    return true;
}

void urdos_rfm_run_https(urdos_card *card, const urdos_rfm_https *https, const urdos_rfm *instance, bool ram, const uint8_t *script,
                         uint16_t len, uint8_t *answer, uint16_t cap, uint16_t *answer_len)
{
    /* A domain of the platform's file system (the ISD-R's record) when the session's domain octet says so. */
    run_session(card, instance, NULL, ram, ram && URDOS_SCP81_DOMAIN_ON_PLATFORM(https->domain), https, instance->sd, true, script, len,
                answer, cap, answer_len);
}

/*
 * After the script (TS 31.111 v19.4 clause 6.4.7): a change of EF IMSI or EF SUPI_NAI drops the session's REFRESH in the
 * four modes 6.4.7.1 and 6.4.7.7 forbid; an update of EF Routing Indicator owes a REFRESH of File Change Notification naming
 * it (6.4.7.6, "Upon successfully processing the Routing Indicator data ... the UICC shall issue a File Change
 * Notification REFRESH"), unless the session owes one that covers it already.
 */
/* Whether the session owes a REFRESH that covers the file '7FFF' [df] ef of an NAA's ADF. */
static bool covered(const session *s, uint16_t df, uint16_t ef)
{
    const urdos_card *card = s->card;
    uint8_t path[6] = { 0x7Fu, 0xFFu };
    uint8_t n = 2u;
    uint8_t i;

    if (df != 0u) {
        path[n++] = (uint8_t)(df >> 8);
        path[n++] = (uint8_t)df;
    }
    path[n++] = (uint8_t)(ef >> 8);
    path[n++] = (uint8_t)ef;
    for (i = s->owed_from; i < card->ota.owed_count; i++) {
        const urdos_ota_action *a = &card->owed[i];
        uint8_t k;

        if (a->type != URDOS_CAT_REFRESH) {
            continue;
        }
        /* A full notification or a reset of the NAA covers every file; a notification the files of its list. */
        if (a->qualifier == 0x00u || a->qualifier == 0x04u || a->qualifier == 0x05u || a->qualifier == 0x06u) {
            return true;
        }
        for (k = 0u; (a->qualifier == 0x01u || a->qualifier == 0x02u) && k + n <= a->len; k++) {
            if (memcmp(&a->objects[k], path, n) == 0) {
                return true;
            }
        }
    }
    return false;
}

/*
 * After the script: a change of EF IMSI or EF SUPI_NAI drops the session's REFRESH in the four modes TS 31.111 v19.4
 * 6.4.7.1 and 6.4.7.7 forbid; a change of a file of URDOS_RFM_NOTIFY_FILE_TABLE owes, per ADF, one REFRESH of File Change
 * Notification naming the files no REFRESH of the session covers, with the application's AID (TS 102 223 v18.3 clauses
 * 8.18, 8.60; TS 31.111 6.4.7.6: "Upon successfully processing the Routing Indicator data ... the UICC shall issue a File
 * Change Notification REFRESH").
 */
static void identity_rules(session *s)
{
    urdos_card *card = s->card;
    uint8_t i;
    uint8_t j;

    if (s->identity_written) {
        for (i = s->owed_from; i < card->ota.owed_count;) {
            if (card->owed[i].type == URDOS_CAT_REFRESH && !urdos_rfm_identity_refresh_allowed(card->owed[i].qualifier)) {
                urdos_ota_drop_owed(card, i);
            } else {
                i++;
            }
        }
        /* After a change of the identity a File Change Notification is one of the four modes that "shall not be used". */
        return;
    }
    for (i = 0u; i < s->notify_count; i++) {
        uint8_t list[2u + URDOS_RFM_NOTIFY_MAX * 8u];
        uint8_t objects[2u + sizeof(list) + 2u + URDOS_DF_NAME_MAX];
        uint8_t name[URDOS_DF_NAME_MAX];
        uint16_t n = 0u;
        uint8_t files = 0u;
        uint16_t at = 1u;
        size_t name_len;
        bool first = true;

        /* One REFRESH per ADF, at its first file of the list. */
        for (j = 0u; j < i; j++) {
            first = first && s->notify_adf[j] != s->notify_adf[i];
        }
        if (!first) {
            continue;
        }
        for (j = i; j < s->notify_count; j++) {
            if (s->notify_adf[j] != s->notify_adf[i] || covered(s, s->notify_df[j], s->notify_ef[j])) {
                continue;
            }
            list[at++] = 0x3Fu;
            list[at++] = 0x00u;
            list[at++] = 0x7Fu;
            list[at++] = 0xFFu;
            if (s->notify_df[j] != 0u) {
                list[at++] = (uint8_t)(s->notify_df[j] >> 8);
                list[at++] = (uint8_t)s->notify_df[j];
            }
            list[at++] = (uint8_t)(s->notify_ef[j] >> 8);
            list[at++] = (uint8_t)s->notify_ef[j];
            files++;
        }
        if (files == 0u) {
            continue;
        }
        list[0] = files;
        name_len = urdos_fs_df_name(card->fs, s->notify_adf[i], name);
        if (!urdos_ctlv_put(objects, sizeof(objects), &n, TAG_FILE_LIST, list, at)
            || (name_len != 0u && !urdos_ctlv_put(objects, sizeof(objects), &n, TAG_AID, name, (uint16_t)name_len))) {
            continue;
        }
        if (urdos_rfm_action_allowed(URDOS_CAT_REFRESH, 0x01u, true)) {
            (void)urdos_ota_owe_action(card, URDOS_CAT_REFRESH, 0x01u, URDOS_CAT_DEVICE_TERMINAL, objects, n);
        }
    }
}

/* The chain after the script: opened or kept by '01' and '02' with the context it leaves, ended by '03' and by a script without it. */
static void chain_end(session *s)
{
    urdos_card *card = s->card;
    bool mine = card->ota.chain_open && card->ota.chain_ram == s->ram && card->ota.chain_key_len == s->key_len
                && memcmp(card->ota.chain_key, s->key, s->key_len) == 0;

    if (s->chain_error) {
        return;
    }
    if (s->chaining == 0x01u || s->chaining == 0x02u) {
        card->ota.chain_open = true;
        card->ota.chain_ram = s->ram;
        card->ota.chain_key_len = s->key_len;
        memcpy(card->ota.chain_key, s->key, s->key_len);
        memset(card->ota.chain_selection, 0, sizeof(card->ota.chain_selection));
        memcpy(card->ota.chain_selection, &card->sel, sizeof(card->sel));
        memcpy(card->ota.chain_pins, card->pin_verified, sizeof(card->pin_verified));
        return;
    }
    if (s->chaining == 0x03u || mine) {
        card->ota.chain_open = false;
        urdos_wipe(card->ota.chain_selection, sizeof(card->ota.chain_selection));
        urdos_wipe(card->ota.chain_pins, sizeof(card->ota.chain_pins));
    }
}

static void run_session(urdos_card *card, const urdos_rfm *instance, const uint8_t tar[3], bool domain, bool platform, const urdos_rfm_https *https,
                        uint8_t key_domain, bool trusted, const uint8_t *script, uint16_t len, uint8_t *answer, uint16_t cap,
                        uint16_t *answer_len)
{
    session s;
    urdos_selection terminal = card->sel;
    uint8_t channel = card->channel;
    urdos_selection slot = card->channels[channel];
    uint8_t pins[sizeof(card->pin_verified)];
    urdos_pin pin;
    uint8_t own = 0u;
    uint8_t n;

    memset(&s, 0, sizeof(s));
    /*
     * GP Amendment B v1.2 clause 3.7 (SGP.02 v4.3 clause 2.4.3.1): a secured packet to a domain's TAR whose
     * secured data is the Administration Session Triggering Parameters ('81', never the class of a compact
     * command: b2b1 '01' names a logical channel, which remote management does not use). Its response is
     * nothing when the session is taken, else '6A 80' as TS 102 226 v19 clause 9.2.1 answers a PUSH it rejects.
     */
    if (domain && https == NULL && len != 0u && script[0] == 0x81u) {
        *answer_len = 0u;
        if (urdos_scp81_trigger_on(card, platform, instance->sd, script, len) != URDOS_SCP81_TAKEN && cap >= 2u) {
            answer[0] = 0x6Au;
            answer[1] = 0x80u;
            *answer_len = 2u;
        }
        return;
    }
    s.https = https;
    s.owed_from = card->ota.owed_count;
    s.multiplexing = domain && https == NULL && tar != NULL && instance->sd == 0u &&
                     (((uint32_t)tar[0] << 16) | ((uint32_t)tar[1] << 8) | tar[2]) == URDOS_RFM_MULTIPLEXING_TAR;
    if (https != NULL) {
        s.key_len = instance->aid_len;
        memcpy(s.key, instance->aid, instance->aid_len);
    } else {
        s.key_len = 3u;
        memcpy(s.key, tar, 3u);
    }
    /* Whether a proactive session is ongoing as the packet's ENVELOPE comes. */
    s.ongoing = card->proactive.state != URDOS_PROACTIVE_IDLE;
    /* The PIN commands of the session change the PINs themselves, never what the terminal has verified (clause 4). */
    memcpy(pins, card->pin_verified, sizeof(pins));
    s.card = card;
    s.public.instance = instance;
    s.public.terminal = &terminal;
    s.public.slot = &slot;
    s.public.adf = (instance->adf_aid_len != 0u) ? adf_named(card->fs, instance->adf_aid, instance->adf_aid_len) : URDOS_NODE_NONE;
    /* A channel number of its own: the lowest that is closed. */
    for (n = 1u; n < URDOS_CHANNELS_MAX && own == 0u; n++) {
        if (!urdos_channel_is_open(card, n)) {
            own = n;
        }
    }
    s.usable = own != 0u && (instance->adf_aid_len == 0u || s.public.adf != URDOS_NODE_NONE);
    if (domain) {
        uint8_t checksum = (uint8_t)(card->ota.packet_spi1 & 0x03u);

        /* The MNO-SD's commands need no channel of their own: they touch no file. */
        s.usable = true;
        s.ram = true;
        s.call.domain = instance->sd;
        /* The ISD-R's record on the platform's file system (urdos_rfm_run_platform_domain). */
        s.call.platform = platform;
        s.call.ctx = &s;
        if (https != NULL) {
            /*
             * Under SCP81 the PSK TLS session protects the string (GP Amendment B v1.2 clause 3.3.3.1): its level, and the DEK
             * of its key set (urdos_sd_transport's SCP81 row, core/src/internal.h).
             */
            s.call.transport = URDOS_SD_BY_SCP81;
            /* The session's domain octet (urdos/scp81.h URDOS_SCP81_DOMAIN_PLATFORM): its index; `platform` above. */
            s.call.key_domain = URDOS_SCP81_DOMAIN_INDEX(https->domain);
            s.call.key_version = https->kvn;
            s.call.level = https->level;
            s.call.decrypt_sensitive = scp81_dek;
        } else {
            s.call.transport = URDOS_SD_BY_SCP80;
            /* The domain whose SCP80 keys opened the packet: the target's, or its closest ascendant's that has keys. */
            s.call.key_domain = key_domain;
            /* One key version for the packet (TS 102 225 v19 Annex A.2): the KID's, or the KIc's when the KID names none. */
            s.call.key_version = (uint8_t)(((card->ota.packet_kid >> 4) != 0u) ? (card->ota.packet_kid >> 4) : (card->ota.packet_kic >> 4));
            s.call.level = (uint8_t)(((checksum == SPI1_CHECKSUM_CC || checksum == SPI1_CHECKSUM_DS) ? (URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC) : 0u) |
                                     (((card->ota.packet_spi1 & SPI1_CIPHERED) != 0u) ? URDOS_SCP03_C_DECRYPTION : 0u));
            /*
             * GP UICC Configuration v2.0 3.1.2.1.3: a string unwrapped by an ascendant farther than the target's directly
             * associated domain is not trusted: its commands are each to be secured by that associated domain's SCP03
             * channel (C15's SCP03 inside a secured packet, not built: a NEW row), so nothing the packet carries protects
             * them for the target and a command that needs a Security Level is refused ('69 82').
             */
            if (!trusted) {
                s.call.level = 0u;
            }
            s.call.decrypt_sensitive = scp80_dek;
        }
        /* What a response holds after the format's own octets: the count and a status word, or a TLV head. */
        s.call.response_room = (uint16_t)((cap > 8u) ? (((cap - 8u) < URDOS_RESPONSE_MAX) ? (cap - 8u) : URDOS_RESPONSE_MAX) : 0u);
    }
    /*
     * The terminal's selection goes to its channel's place, where the checks of other channels look (non-shareable files,
     * BER-TLV transfers); the session starts at the MF or at its ADF (clauses 7.2 and 7.3).
     */
    card->channels[channel] = terminal;
    card->channel = own;
    memset(&card->sel, 0, sizeof(card->sel));
    card->sel.df = (s.public.adf != URDOS_NODE_NONE) ? s.public.adf : urdos_fs_mf(card->fs);
    card->sel.adf = s.public.adf;
    card->sel.ef = URDOS_NODE_NONE;
    card->rfm = &s.public;
    /*
     * Clause 5.3: in a compact TAR the format is compact; else b2b1 of the first byte '00' says compact, 'AA' and 'AE'
     * expanded. The Issuer Security Domain's '00 00 00' is compact (TS 101 220 v19 Table D.1). Over HTTPS the expanded
     * format alone (GP Amendment B v1.2 clause 3.4.2).
     */
    if (https == NULL
        && (urdos_rfm_format_of(tar) == URDOS_RFM_COMPACT || (domain && tar[0] == 0u && tar[1] == 0u && tar[2] == 0u) || len == 0u ||
            (script[0] & 0x03u) == 0u)) {
        s.compact = true;
        *answer_len = run_compact(&s, script, len, answer, cap);
    } else if (len != 0u && (script[0] == TAG_COMMAND_DEFINITE || script[0] == TAG_COMMAND_INDEFINITE)) {
        *answer_len = run_expanded(&s, script, len, script[0] == TAG_COMMAND_INDEFINITE, answer, cap);
    } else {
        /* A first byte that names no format of the instance: as the expanded format's unknown tag. */
        static const uint8_t unknown[] = { TAG_RESPONSE_DEFINITE, 6u, TAG_EXECUTED, 1u, 1u, TAG_BAD_FORMAT, 1u, BAD_UNKNOWN_TAG };

        *answer_len = 0u;
        if (cap >= sizeof(unknown)) {
            memcpy(answer, unknown, sizeof(unknown));
            *answer_len = sizeof(unknown);
        }
    }
    /*
     * A233: a PUSH that waits leaves its answer to the OTA side, and when it was the script's last command the Proof
     * of Receipt waits for it (core/src/ota.c; TS 31.116 v19 clause 7.1). Over HTTPS the answer has gone already.
     */
    if (s.push_any) {
        card->ota.push_ours = true;
    }
    card->ota.push_format = (uint8_t)((s.push_waits && s.sw == URDOS_SW_OK && https == NULL) ? (s.compact ? 1u : 2u) : 0u);
    identity_rules(&s);
    chain_end(&s);
    /* The session's context is deleted (clause 4, item 3): what the terminal had is as it was. */
    card->rfm = NULL;
    card->sel = terminal;
    card->channel = channel;
    card->channels[channel] = slot;
    memcpy(card->pin_verified, pins, sizeof(pins));
    /*
     * A PIN the session blocked is not verified for the terminal either: "The access condition can
     * never be fulfilled until the UNBLOCK PIN function has been successfully performed" (TS 102 221
     * v18.4 clause 11.1.9.1.1). Nor is one a DELETE FILE of the session took away with its directory:
     * its slot is free and may be another PIN's next; no command of a session makes a PIN.
     */
    for (pin = 0u; pin < URDOS_PIN_SLOTS; pin++) {
        urdos_pin_info info;

        if (urdos_pin_is_verified(card, pin) && (!urdos_fs_pin_info(card->fs, pin, &info) || info.tries_left == 0u)) {
            urdos_pin_set_verified(card, pin, false);
        }
    }
    urdos_wipe(card->pending, sizeof(card->pending));
    /* A long READ BINARY's octets in the packet's checksum input, which the Response Packet's checksum takes next. */
    urdos_wipe(card->ota_octets.input, sizeof(card->ota_octets.input));
    urdos_pending_clear(card);
}
