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
 * UrdOS: SUSPEND UICC. TS 102 221 v18.4 clause 11.1.22 (Tables 11.34a), clause 14.5.6 and EF UMPC (clause 13.6).
 *
 * "When the UICC receives the command to suspend, it stores the complete UICC status to a non-volatile memory" (clause
 * 11.1.22.2.2): here the platform's item URDOS_PLATFORM_SUSPENDED, written in the command's transaction like any other
 * item, so that a power cut leaves the status whole or not there. What it holds is what this card keeps in RAM for a
 * card session and the clause names: the selection of every logical channel (the current directory, EF, application,
 * record pointer and tag pointer with its transfer: "the current operation ..., current tag pointer (including the
 * current offset in the data object), the offset and length of data which was transferred in the previous block"),
 * which channels are open, the verification state of every PIN ("the security context related to PIN verification
 * status"), what the terminal declared in TERMINAL CAPABILITY and TERMINAL PROFILE, and the toolkit runtime's events
 * ("the status of toolkit applications"). The random generator, the SCP03 sessions, an RSP session, the IPAe's session
 * and a load in progress are not kept: a session the card refuses to suspend in (a secure channel, an open BIP channel)
 * or one that a reset ends anyway and the terminal starts again (an RSP session, SGP.22 v2.7 clause 5.7.7).
 *
 * The card has no clock while unpowered, so no duration can be checked: the duration it negotiates is the
 * terminal's maximum up to URDOS_SUSPEND_CEILING_SECONDS, a figure of this build, and the stored status
 * stays valid until clause 14.5.6 ends it: a resume, a command outside the four it lists, a new suspension.
 */
#include <string.h>

#include "admin.h"
#include "urdos/atr.h"
#include "urdos/crypto.h"
#include "urdos/platform.h"
#include "urdos/wipe.h"

#define P1_SUSPEND 0x00u
#define P1_RESUME 0x01u
#define TOKEN_LEN 8u
#define DURATION_LEN 2u
/* The units of a duration (clause 11.1.22.2.3): seconds, minutes, hours, days, 10 days. */
#define UNIT_LAST 4u
/* Thirty days, the longest suspension this card negotiates. */
#define URDOS_SUSPEND_CEILING_SECONDS (30ul * 86400ul)
#define CEILING_UNIT 3u
#define CEILING_LENGTH 30u

/* The stored status, version 1: a header that ties it to this build's layout and to the profile, then the state. */
#define STATUS_VERSION 0x01u
#define H_VERSION 0u
#define H_SEL_SIZE 1u
#define H_TERMINAL_SIZE 3u
#define H_TOOLKIT_SIZE 5u
#define H_TOKEN 7u
#define H_SLOT 15u
#define H_CHANNELS_OPEN 17u
#define H_SIZE 21u
#define STATUS_SIZE                                                                                                         \
    (H_SIZE + URDOS_CHANNELS_MAX * sizeof(urdos_selection) + sizeof(((urdos_card *)0)->pin_verified) + sizeof(urdos_terminal) + \
     sizeof(urdos_toolkit))

typedef char suspended_item_fits[(STATUS_SIZE <= URDOS_PLATFORM_SUSPENDED_MOST) ? 1 : -1];

static const uint32_t unit_seconds[UNIT_LAST + 1u] = { 1ul, 60ul, 3600ul, 86400ul, 864000ul };

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

/* A duration of clause 11.1.22.2.3 in seconds; false for a unit the table does not have. */
static bool seconds_of(const uint8_t duration[DURATION_LEN], uint32_t *seconds)
{
    if (duration[0] > UNIT_LAST) {
        return false;
    }
    *seconds = unit_seconds[duration[0]] * duration[1];
    return true;
}

/* The status is gone: the item removed (a length of nothing, urdos/platform.h) and the session knows it. */
static bool forget(urdos_card *card)
{
    card->suspended = URDOS_SUSPENDED_NONE;
    return urdos_platform_put(card->platform, URDOS_PLATFORM_SUSPENDED, NULL, 0u) == URDOS_PLATFORM_OK;
}

/*
 * Clause 11.1.22.2.2: "The UICC shall reject the command with status word '6985' during an active proactive UICC session,
 * or if there is any open BIP channel, or if a secure channel ... is in use."
 */
static bool may_suspend(const urdos_card *card)
{
    unsigned i;

    if (card->proactive.state != (uint8_t)URDOS_PROACTIVE_IDLE) {
        return false;
    }
    /* The card's BIP channels are the IPAe's (core/src/ipae.c): one assigned, or an OPEN CHANNEL out. */
    if (card->ipae.channel != 0u || card->ipae.issued) {
        return false;
    }
    /*
     * Also a toolkit application's or applet's, assigned by a performed OPEN CHANNEL
     * (urdos_toolkit.channel_owner) or still awaited (an OPEN CHANNEL sent and not answered).
     */
    for (i = 0u; i < URDOS_TK_CHANNELS; i++) {
        if (card->toolkit.channel_owner[i] != 0u) {
            return false;
        }
    }
    for (i = 0u; i < URDOS_TK_ENTRIES_MAX; i++) {
        if (card->toolkit.session[i].opened != 0u || card->toolkit.session[i].channels != 0u) {
            return false;
        }
    }
    for (i = 0u; i < URDOS_DOMAIN_SESSIONS; i++) {
        if (card->sessions[i].used) {
            return false;
        }
    }
    /* A command session of remote file management is a secured packet's, inside its ENVELOPE: never this command's. */
    return card->rfm == NULL;
}

static urdos_sw suspend(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    uint8_t status[STATUS_SIZE];
    uint32_t least;
    uint32_t most;
    uint16_t slot = 0u;
    bool enabled = false;
    size_t at = H_SIZE;
    uint8_t n;
    urdos_sw sw;

    if (cmd->data_len != 2u * DURATION_LEN) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (!seconds_of(&cmd->data[0], &least) || !seconds_of(&cmd->data[DURATION_LEN], &most) || least > most) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "The UICC may use the status word '6985' to reject the command due to internal reasons": no platform, no store for it. */
    if (card->platform == NULL || !urdos_card_has_files(card) || !urdos_platform_current(card->platform, &slot, &enabled) ||
        !may_suspend(card)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* "The UICC shall reject the command with status word '9864' if the minimum duration ... is too large to be accepted." */
    if (least > URDOS_SUSPEND_CEILING_SECONDS) {
        return URDOS_SW_SUSPENSION_TIME_TOO_LONG;
    }
    memset(status, 0, sizeof(status));
    status[H_VERSION] = STATUS_VERSION;
    put16(&status[H_SEL_SIZE], (uint16_t)sizeof(urdos_selection));
    put16(&status[H_TERMINAL_SIZE], (uint16_t)sizeof(urdos_terminal));
    put16(&status[H_TOOLKIT_SIZE], (uint16_t)sizeof(urdos_toolkit));
    /* "The UICC generates a random Resume token of 8 bytes and stores it with the complete status". */
    sw = urdos_card_random(card, &status[H_TOKEN], TOKEN_LEN);
    if (sw != URDOS_SW_OK) {
        urdos_wipe(status, sizeof(status));
        return sw;
    }
    put16(&status[H_SLOT], slot);
    status[H_CHANNELS_OPEN] = (uint8_t)(card->channels_open >> 24);
    status[H_CHANNELS_OPEN + 1u] = (uint8_t)(card->channels_open >> 16);
    status[H_CHANNELS_OPEN + 2u] = (uint8_t)(card->channels_open >> 8);
    status[H_CHANNELS_OPEN + 3u] = (uint8_t)card->channels_open;
    for (n = 0u; n < URDOS_CHANNELS_MAX; n++) {
        /* card->sel is the channel of this command; the others wait in card->channels (urdos/card.h). */
        memcpy(&status[at], (n == card->channel) ? &card->sel : &card->channels[n], sizeof(urdos_selection));
        at += sizeof(urdos_selection);
    }
    memcpy(&status[at], card->pin_verified, sizeof(card->pin_verified));
    at += sizeof(card->pin_verified);
    memcpy(&status[at], &card->terminal, sizeof(card->terminal));
    at += sizeof(card->terminal);
    memcpy(&status[at], &card->toolkit, sizeof(card->toolkit));
    /* A suspension stored before is replaced: clause 14.5.6's NOTE, "causes the UICC to delete the previously stored status". */
    if (urdos_platform_put(card->platform, URDOS_PLATFORM_SUSPENDED, status, sizeof(status)) != URDOS_PLATFORM_OK) {
        urdos_wipe(status, sizeof(status));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    card->suspended = URDOS_SUSPENDED_STORED;
    /* "a value between the minimum and the maximum proposed by the terminal": the maximum, or the ceiling below it. */
    if (most <= URDOS_SUSPEND_CEILING_SECONDS) {
        resp->buf[0] = cmd->data[DURATION_LEN];
        resp->buf[1] = cmd->data[DURATION_LEN + 1u];
    } else {
        resp->buf[0] = CEILING_UNIT;
        resp->buf[1] = CEILING_LENGTH;
    }
    memcpy(&resp->buf[DURATION_LEN], &status[H_TOKEN], TOKEN_LEN);
    resp->len = DURATION_LEN + TOKEN_LEN;
    urdos_wipe(status, sizeof(status));
    return URDOS_SW_OK;
}

/* A selection read back names nothing outside the file system and only states the card makes. */
static bool selection_valid(const urdos_card *card, const urdos_selection *sel)
{
    const urdos_fs *fs = card->fs;

    return (sel->df == URDOS_NODE_NONE || sel->df < fs->node_count) && (sel->ef == URDOS_NODE_NONE || sel->ef < fs->node_count) &&
           (sel->adf == URDOS_NODE_NONE || sel->adf < fs->node_count) && sel->application <= (uint8_t)URDOS_APPLICATION_SD &&
           sel->tag.mode <= (uint8_t)URDOS_TAG_SET;
}

static urdos_sw resume(urdos_card *card, const urdos_command *cmd)
{
    uint8_t status[STATUS_SIZE];
    urdos_selection sel;
    size_t len = 0u;
    size_t at = H_SIZE;
    uint16_t slot = 0u;
    bool enabled = false;
    bool valid;
    uint32_t open;
    uint8_t n;

    if (cmd->data_len != TOKEN_LEN) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (card->platform == NULL || !urdos_card_has_files(card)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* "The UICC rejects the resume operation ... if it does not have a valid status to resume returning status word '6985'." */
    if (!urdos_platform_get(card->platform, URDOS_PLATFORM_SUSPENDED, status, sizeof(status), &len)) {
        card->suspended = URDOS_SUSPENDED_NONE;
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* "The UICC shall delete the stored UICC status after execution of the command, irrespective of the result." */
    if (!forget(card)) {
        urdos_wipe(status, sizeof(status));
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    /* Valid: this build's layout, and the profile that was enabled then is the one enabled now. */
    valid = len == sizeof(status) && status[H_VERSION] == STATUS_VERSION && get16(&status[H_SEL_SIZE]) == sizeof(urdos_selection) &&
            get16(&status[H_TERMINAL_SIZE]) == sizeof(urdos_terminal) && get16(&status[H_TOOLKIT_SIZE]) == sizeof(urdos_toolkit) &&
            urdos_platform_current(card->platform, &slot, &enabled) && get16(&status[H_SLOT]) == slot;
    if (!valid) {
        urdos_wipe(status, sizeof(status));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* "The UICC responds with an error if the Resume token passed by the terminal does not match, returning status word '6982'." */
    if (!urdos_same_octets(&status[H_TOKEN], cmd->data, TOKEN_LEN)) {
        urdos_wipe(status, sizeof(status));
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    open = ((uint32_t)status[H_CHANNELS_OPEN] << 24) | ((uint32_t)status[H_CHANNELS_OPEN + 1u] << 16) |
           ((uint32_t)status[H_CHANNELS_OPEN + 2u] << 8) | status[H_CHANNELS_OPEN + 3u];
    for (n = 0u; n < URDOS_CHANNELS_MAX; n++) {
        memcpy(&sel, &status[at + (size_t)n * sizeof(urdos_selection)], sizeof(sel));
        if (!selection_valid(card, &sel)) {
            valid = false;
        }
    }
    /* The basic channel is always open; no other bit than the channels this card has. */
    if (!valid || (open & 1u) == 0u || (open >> URDOS_CHANNELS_MAX) != 0u || (open & (1ul << card->channel)) == 0u) {
        urdos_wipe(status, sizeof(status));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* "The UICC restores the previous status and return '9000'": the parameters of the ATR and PPS stay this session's. */
    card->channels_open = open;
    for (n = 0u; n < URDOS_CHANNELS_MAX; n++) {
        memcpy(&card->channels[n], &status[at], sizeof(urdos_selection));
        at += sizeof(urdos_selection);
    }
    card->sel = card->channels[card->channel];
    memcpy(card->pin_verified, &status[at], sizeof(card->pin_verified));
    at += sizeof(card->pin_verified);
    memcpy(&card->terminal, &status[at], sizeof(card->terminal));
    at += sizeof(card->terminal);
    memcpy(&card->toolkit, &status[at], sizeof(card->toolkit));
    urdos_wipe(status, sizeof(status));
    return URDOS_SW_OK;
}

urdos_sw urdos_cmd_suspend_uicc(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    /* Table 11.34a: b1 the function, b8 to b2 "RFU (shall be set to 0)"; P2 '00' for both. */
    if (cmd->p2 != 0u || (cmd->p1 != P1_SUSPEND && cmd->p1 != P1_RESUME)) {
        return URDOS_SW_WRONG_P1P2;
    }
    /* "A UICC supporting LSEs shall not indicate support for the UICC suspension mechanism" (clause 11.1.22.1): EF UMPC says it. */
    if (!card->features->uicc_suspension) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Agreed by S: a card whose ATR offers LSIs supports LSEs, so it does not suspend. */
    if ((card->interfaces & URDOS_ATR_LSI) != 0u) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    return (cmd->p1 == P1_SUSPEND) ? suspend(card, cmd, resp) : resume(card, cmd);
}

/*
 * Clause 14.5.6: "When the UICC is suspended, after UICC activation and before the UICC being resumed ..., only the
 * following commands can be issued by the terminal ...: SELECT with P1 != '04', READ BINARY, READ RECORD, TERMINAL
 * CAPABILITY. When the UICC is suspended, if the UICC receives any other command, it deletes the stored status, processes
 * the incoming command and continues with its current status." GET RESPONSE goes with them: over T = 0 it is how a
 * SELECT's FCP and a READ's data reach the terminal (clause 7.3.1.1.4). SUSPEND UICC itself is its handler's.
 */
urdos_sw urdos_suspend_before(urdos_card *card, int index, const urdos_command *cmd)
{
    if (card->platform == NULL) {
        return URDOS_SW_OK;
    }
    if (card->suspended == URDOS_SUSPENDED_UNKNOWN) {
        /* The item is a file of the platform's MF (urdos/platform.h): there or not, without reading it. */
        card->suspended = (urdos_fs_child(&card->platform->fs, urdos_fs_mf(&card->platform->fs), URDOS_PLATFORM_SUSPENDED_FID) !=
                           URDOS_NODE_NONE)
                              ? URDOS_SUSPENDED_STORED
                              : URDOS_SUSPENDED_NONE;
    }
    if (card->suspended != URDOS_SUSPENDED_STORED) {
        return URDOS_SW_OK;
    }
    switch (index) {
    case URDOS_CMD_SELECT:
        if (cmd->p1 != 0x04u) {
            return URDOS_SW_OK;
        }
        break;
    case URDOS_CMD_READ_BINARY:
    case URDOS_CMD_READ_RECORD:
    case URDOS_CMD_TERMINAL_CAPABILITY:
    case URDOS_CMD_GET_RESPONSE:
    case URDOS_CMD_SUSPEND_UICC:
        return URDOS_SW_OK;
    default:
        break;
    }
    /*
     * '64 00': every column of Table 10.16 has it; TS 102 222 v17.1's commands (contiguous in urdos/ins.h) have '65 81'
     * instead, as card.c answers them.
     */
    if (forget(card)) {
        return URDOS_SW_OK;
    }
    return (index >= (int)URDOS_CMD_CREATE_FILE && index <= (int)URDOS_CMD_RESIZE_FILE) ? URDOS_SW_EXEC_MEMORY_PROBLEM
                                                                                       : URDOS_SW_EXEC_MEMORY_UNCHANGED;
}
