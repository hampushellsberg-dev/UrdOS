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
 * UrdOS: the proactive session. One command at a time: issued, fetched, answered.
 * TS 102 223 v18.3 clauses 6.2, 6.3, 6.5.1, 6.6, 6.8 and 6.10; TS 102 221 v18.4 clauses 7.4.2.1,
 * 11.2.3 and 11.2.4.
 */
#include <string.h>

#include "internal.h"
#include "urdos/cat.h"
#include "urdos/ctlv.h"

/* The BER-TLV tag of a proactive command (TS 102 223 v18.3 clause 9.2). */
#define TAG_PROACTIVE_COMMAND 0xD0u
/* The card sets "comprehension required" on the two objects every command has. */
#define CR 0x80u

void urdos_proactive_clear(urdos_card *card)
{
    memset(&card->proactive, 0, sizeof(card->proactive));
}

void urdos_proactive_save(const urdos_card *card, urdos_proactive_mark *mark)
{
    mark->state = card->proactive.state;
    mark->len = card->proactive.len;
    mark->waited = card->proactive.waited;
    mark->outcome_due = card->proactive.outcome_due;
    mark->outcome = card->proactive.outcome;
    mark->toolkit = card->toolkit;
}

void urdos_proactive_restore(urdos_card *card, const urdos_proactive_mark *mark)
{
    /* The command bytes stay in the slot while it is not idle, so state and length give it back. */
    card->proactive.state = mark->state;
    card->proactive.len = mark->len;
    card->proactive.waited = mark->waited;
    card->proactive.outcome_due = mark->outcome_due;
    card->proactive.outcome = mark->outcome;
    card->toolkit = mark->toolkit;
}

bool urdos_proactive_issue(urdos_card *card, uint8_t owner, uint8_t type, uint8_t qualifier, uint8_t destination,
                           const uint8_t *objects, uint16_t objects_len)
{
    urdos_proactive *p = &card->proactive;
    uint8_t body[URDOS_PROACTIVE_MAX];
    uint16_t body_len = 0u;
    uint8_t details[3];
    uint8_t devices[2];
    uint8_t number;
    uint16_t at;

    /* Clause 6.2: no command to a terminal that has not sent its TERMINAL PROFILE in this card session. */
    if (!card->terminal.profile_received || p->state != URDOS_PROACTIVE_IDLE) {
        return false;
    }
    /* Clause 6.5.1: '01' to 'FE', each command of the card session its own. */
    number = (uint8_t)((p->last_number >= 0xFEu) ? 0x01u : p->last_number + 1u);
    details[0] = number;
    details[1] = type;
    details[2] = qualifier;
    devices[0] = URDOS_CAT_DEVICE_UICC;
    devices[1] = destination;
    if (!urdos_ctlv_put(body, sizeof(body), &body_len, CR | URDOS_CAT_TAG_COMMAND_DETAILS, details, 3u)
        || !urdos_ctlv_put(body, sizeof(body), &body_len, CR | URDOS_CAT_TAG_DEVICE_IDENTITIES, devices, 2u)
        || objects_len > sizeof(body) - body_len) {
        return false;
    }
    /* A command of the two objects alone has none to copy, and memcpy takes no null pointer even for no bytes. */
    if (objects_len > 0u) {
        memcpy(&body[body_len], objects, objects_len);
        body_len = (uint16_t)(body_len + objects_len);
    }
    /* The 'D0' object with a length of one byte, or '81' and one (TS 101 220 v19 Table 7.6). */
    at = 0u;
    if (body_len > URDOS_PROACTIVE_MAX - ((body_len < 0x80u) ? 2u : 3u)) {
        return false;
    }
    p->command[at++] = TAG_PROACTIVE_COMMAND;
    if (body_len >= 0x80u) {
        p->command[at++] = 0x81u;
    }
    p->command[at++] = (uint8_t)body_len;
    memcpy(&p->command[at], body, body_len);
    p->len = (uint8_t)(at + body_len);
    p->number = number;
    p->type = type;
    p->qualifier = qualifier;
    p->last_number = number;
    p->owner = owner;
    p->destination = destination;
    p->waited = 0u;
    p->state = URDOS_PROACTIVE_PENDING;
    return true;
}

bool urdos_proactive_issue_list(urdos_card *card, uint8_t owner, const uint8_t *list, uint16_t len)
{
    urdos_proactive *p = &card->proactive;
    urdos_ctlv obj;
    uint16_t at = 0u;

    /* Clause 6.2, as for the card's own commands. */
    if (!card->terminal.profile_received || p->state != URDOS_PROACTIVE_IDLE || list == NULL ||
        len > URDOS_PROACTIVE_MAX - ((len < 0x80u) ? 2u : 3u)) {
        return false;
    }
    if (urdos_ctlv_next(list, len, &at, &obj) != URDOS_CTLV_OK || obj.three_byte || obj.tag != URDOS_CAT_TAG_COMMAND_DETAILS ||
        obj.len < 3u) {
        return false;
    }
    /* TS 102 241 v18.1 clause 6.4: sent "as constructed by the Toolkit applet without any check". */
    at = 0u;
    p->command[at++] = TAG_PROACTIVE_COMMAND;
    if (len >= 0x80u) {
        p->command[at++] = 0x81u;
    }
    p->command[at++] = (uint8_t)len;
    memcpy(&p->command[at], list, len);
    p->len = (uint8_t)(at + len);
    p->number = obj.value[0];
    p->type = obj.value[1];
    p->qualifier = obj.value[2];
    p->last_number = obj.value[0];
    p->owner = owner;
    p->destination = 0u;
    p->waited = 0u;
    p->state = URDOS_PROACTIVE_PENDING;
    return true;
}

bool urdos_proactive_f2_form(int index)
{
    /*
     * Row A132 (its column): TS 102 221 v18.4 Table 10.16 gives AUTHENTICATE (both instruction codes,
     * one column) and MANAGE SECURE CHANNEL '62 F1' and '63 F1' and neither '62 F2' nor '63 F2'. Every
     * other command that answers '62 F1' or '63 F1' has the F2 form in its column (RETRIEVE DATA, SET
     * DATA, TRANSACT DATA); a command of no column (an applet's) keeps the form that tells the terminal
     * a command waits. tests/test_proactive.c holds this to every column of urdos/sw_by_command.h.
     */
    return index != (int)URDOS_CMD_AUTHENTICATE && index != (int)URDOS_CMD_AUTHENTICATE_ODD && index != (int)URDOS_CMD_MANAGE_SECURE_CHANNEL;
}

urdos_sw urdos_proactive_status(const urdos_card *card, int index, urdos_sw sw)
{
    /* Clause 6.3 and TS 102 221 v18.4 Tables 10.7 and 10.9: the forms of a status that say a command waits. */
    if (card->proactive.state != URDOS_PROACTIVE_PENDING || !card->terminal.profile_received) {
        return sw;
    }
    switch (sw) {
    case URDOS_SW_OK:
        return (urdos_sw)(URDOS_SW_OK_PROACTIVE | card->proactive.len);
    case URDOS_SW_WARN_MORE_DATA:
        return urdos_proactive_f2_form(index) ? URDOS_SW_WARN_MORE_DATA_PROACTIVE : sw;
    case URDOS_SW_WARN_MORE_EXPECTED:
        return urdos_proactive_f2_form(index) ? URDOS_SW_WARN_MORE_EXPECTED_PROACTIVE : sw;
    default:
        return sw;
    }
}

void urdos_proactive_fetched(urdos_card *card)
{
    if (card->proactive.state == URDOS_PROACTIVE_PENDING) {
        card->proactive.state = URDOS_PROACTIVE_FETCHED;
        card->proactive.waited = 0u;
    }
}

static void finish(urdos_card *card, uint8_t kind)
{
    urdos_proactive *p = &card->proactive;

    p->outcome.kind = kind;
    p->outcome.owner = p->owner;
    p->outcome.number = p->number;
    p->outcome.type = p->type;
    p->outcome.qualifier = p->qualifier;
    p->outcome.destination = p->destination;
    p->state = URDOS_PROACTIVE_IDLE;
    p->len = 0u;
    p->waited = 0u;
    p->outcome_due = true;
}

void urdos_proactive_waited(urdos_card *card)
{
    urdos_proactive *p = &card->proactive;

    if (p->state != URDOS_PROACTIVE_FETCHED) {
        return;
    }
    p->waited++;
    if (p->waited >= URDOS_PROACTIVE_PATIENCE) {
        memset(&p->outcome, 0, sizeof(p->outcome));
        finish(card, URDOS_OUTCOME_UNANSWERED);
    }
}

urdos_sw urdos_cmd_fetch(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_proactive *p = &card->proactive;

    if (cmd->p1 != 0u || cmd->p2 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /*
     * Nothing issued: a FETCH the card did not ask for (clause 6.3, NOTE 2). A
     * command fetched already and not yet answered is handed out again; card.c
     * moves a pending one to fetched once the response really carries it.
     */
    if (p->state == URDOS_PROACTIVE_IDLE) {
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    memcpy(resp->buf, p->command, p->len);
    resp->len = p->len;
    return URDOS_SW_OK;
}

/* The pieces of a TERMINAL RESPONSE the card reads, first instance of each (clause 6.10.5). */
typedef struct {
    bool has_details;
    bool details_short;
    uint8_t details[3];
    bool has_result;
    uint8_t general;
    const uint8_t *additional;
    uint16_t additional_len;
} response_parts;

/* Clauses 6.8.0, 6.10.2 to 6.10.8: false when the response is one the card does not understand. */
static bool read_response(const urdos_command *cmd, response_parts *parts)
{
    uint16_t at = 0u;
    urdos_ctlv obj;
    urdos_ctlv_status status;

    memset(parts, 0, sizeof(*parts));
    for (;;) {
        status = urdos_ctlv_next(cmd->data, cmd->data_len, &at, &obj);
        if (status == URDOS_CTLV_END || status == URDOS_CTLV_SHORT) {
            /* Clause 6.10.2: what is not a complete tag and length is ignored. */
            break;
        }
        if (status != URDOS_CTLV_OK) {
            /* A length past the end (clause 6.10.6) or a tag or length Table 7.2 or 7.6 does not have. */
            return false;
        }
        if (obj.three_byte || !urdos_cat_is_response_object(obj.tag)) {
            /* Clause 6.10.4: an object the card does not know; its flag decides. */
            if (obj.cr) {
                return false;
            }
            continue;
        }
        switch (obj.tag) {
        case URDOS_CAT_TAG_COMMAND_DETAILS:
            if (!parts->has_details) {
                parts->has_details = true;
                /* Clause 6.10.8: a longer object is read to its known end. */
                if (obj.len < 3u) {
                    parts->details_short = true;
                } else {
                    memcpy(parts->details, obj.value, 3u);
                }
            }
            break;
        case URDOS_CAT_TAG_DEVICE_IDENTITIES:
            /*
             * Min = N in the table of clause 6.8.0: neither its
             * absence nor another pair than terminal to UICC (clause
             * 6.8.2) keeps the card from going on (clause 6.10.1).
             */
            break;
        case URDOS_CAT_TAG_RESULT:
            if (!parts->has_result) {
                if (obj.len < 1u) {
                    /* A Result without a general result is one the card cannot read. */
                    return false;
                }
                parts->has_result = true;
                parts->general = obj.value[0];
                parts->additional = &obj.value[1];
                parts->additional_len = (uint16_t)(obj.len - 1u);
            }
            break;
        default:
            /* Clause 6.8.0: a conditional object where it does not apply is ignored, whatever its flag. */
            break;
        }
    }
    /* Clause 6.10.3: the minimum set is Command details and Result. */
    if (!parts->has_details || parts->details_short || !parts->has_result) {
        return false;
    }
    return true;
}

urdos_sw urdos_cmd_terminal_response(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_proactive *p = &card->proactive;
    response_parts parts;
    bool understood;

    (void)resp;
    if (cmd->p1 != 0u || cmd->p2 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data_len == 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* A response to a proactive command, and none was fetched. */
    if (p->state != URDOS_PROACTIVE_FETCHED) {
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    understood = read_response(cmd, &parts);
    if (understood) {
        /*
         * Clause 6.8.1: the Command details of the command answered,
         * or a command number '00', which the card reads as the last
         * command it sent. The flag of the tag is not compared.
         */
        if (parts.details[0] != 0x00u
            && (parts.details[0] != p->number || parts.details[1] != p->type || parts.details[2] != p->qualifier)) {
            understood = false;
        }
        /* Clause 6.10.1: a general result of no row of clause 8.12.0, or reserved for future usage. */
        if (urdos_cat_result_class_of(parts.general) == 0u
            || urdos_cat_result_class_of(parts.general) == URDOS_CAT_RESULT_FUTURE) {
            understood = false;
        }

    }
    memset(&p->outcome, 0, sizeof(p->outcome));
    if (parts.has_result) {
        p->outcome.has_result = true;
        /*
         * Clause 6.11, Tables 6.1 to 6.3 (A85): whether the command can have this general result. Clause 6.10
         * names what makes a response one the card does not understand, and an unexpected result is none of it,
         * so the answer stands; the runtime counts a result the tables do not mark as no performance of the
         * command (a channel is assigned, a service declared, a poll interval taken only on a possible '0X').
         */
        p->outcome.possible = urdos_cat_result_possible(p->type, parts.general);
        p->outcome.general = parts.general;
        p->outcome.additional_len = (uint8_t)((parts.additional_len > 0xFFu) ? 0xFFu : parts.additional_len);
        memcpy(p->outcome.additional, parts.additional,
               (parts.additional_len < URDOS_RESULT_ADDITIONAL_MAX) ? parts.additional_len : URDOS_RESULT_ADDITIONAL_MAX);
    }
    /* Either way the transaction is complete (clause 6.10.1). */
    finish(card, understood ? URDOS_OUTCOME_ANSWERED : URDOS_OUTCOME_NOT_UNDERSTOOD);
    return understood ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}
