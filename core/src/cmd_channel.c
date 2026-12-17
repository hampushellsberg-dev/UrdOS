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

/* UrdOS: logical channels and MANAGE CHANNEL. TS 102 221 v18.4 clauses 8.7, 8.8, 10.3 and 11.1.17. */
#include <string.h>

#include "internal.h"
#include "urdos/applet_rt.h"

/* Table 11.19. */
#define P1_OPEN 0x00u
#define P1_CLOSE 0x80u
/* Channels 0 to 3 have their number in a class byte of Table 10.3; 4 to 19 need the classes of Table 10.4a. */
#define STANDARD_CHANNELS 4u

static uint32_t bit(uint8_t channel)
{
    return (uint32_t)1u << channel;
}

bool urdos_channel_is_open(const urdos_card *card, uint8_t channel)
{
    return channel < URDOS_CHANNELS_MAX && channel < card->features->logical_channels && (card->channels_open & bit(channel)) != 0u;
}

void urdos_channel_enter(urdos_card *card, uint8_t channel)
{
    if (channel != card->channel) {
        card->channels[card->channel] = card->sel;
        card->sel = card->channels[channel];
        card->channel = channel;
    }
}

void urdos_channels_reset(urdos_card *card)
{
    /* Clause 8.7: a channel stays open until it is closed "or if the UICC is deactivated"; the basic one is always there. */
    card->channel = 0u;
    card->channels_open = bit(0u);
}

static bool shareable(const urdos_card *card, urdos_node node)
{
    urdos_file_info info;

    return urdos_fs_info(card->fs, node, &info) && (info.flags & URDOS_FILE_SHAREABLE) != 0u;
}

/* The node that holds the content: a linked file, or a DF link, is another name of the file it links to. */
static urdos_node content_of(const urdos_card *card, urdos_node node)
{
    urdos_file_info info;

    if (node == URDOS_NODE_NONE || !urdos_fs_info(card->fs, node, &info)) {
        return URDOS_NODE_NONE;
    }
    return ((info.flags & URDOS_FILE_LINK) != 0u) ? info.link : node;
}

bool urdos_exclusive_elsewhere(const urdos_card *card, urdos_node file)
{
    urdos_node content;
    uint8_t n;

    if (file == URDOS_NODE_NONE || !urdos_card_has_files(card) || shareable(card, file)) {
        return false;
    }
    content = content_of(card, file);
    for (n = 0u; n < URDOS_CHANNELS_MAX; n++) {
        const urdos_selection *other = &card->channels[n];

        if (n == card->channel || !urdos_channel_is_open(card, n)) {
            continue;
        }
        /* A DF link is another name of the DF it names, as a linked EF is of its content (register UX-94). */
        if (other->adf == file || (other->df != URDOS_NODE_NONE && content_of(card, other->df) == content) ||
            (other->ef != URDOS_NODE_NONE && content_of(card, other->ef) == content)) {
            return true;
        }
    }
    /*
     * An applet's FileView that has it current holds it too (TS 102 268 v7.3 5.1.5.1 CRRN4:
     * "another application cannot perform any operation on the file"; TS 102 221 v18.4 clause 8.8).
     */
    return urdos_applet_rt_holds_file(card, file);
}

urdos_sw urdos_cmd_manage_channel(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_selection fresh;
    uint8_t supported;
    uint8_t limit;
    uint8_t n;

    /*
     * TS 102 221 v18.4 clause 11.1.17 names no status word for its errors, and every word
     * below is in the command's column of Table 10.16; where the clause leaves the choice
     * the card answers with the word of GP CIC v2.1 clause 5.10.2. A TERMINATED card never
     * gets here: it answers '6E 00', not CIC's '6D00', which the column does not have.
     */
    if (card->features->logical_channels <= 1u) {
        /* CIC v2.1 clause 5.10.2: "If the implementation supports the Basic Logical Channel only, a response of '6881'". */
        return URDOS_SW_CHANNEL_NOT_SUPPORTED;
    }
    /* Table 11.19 has two values of P1, "All other values are RFU"; CIC v2.1 clause 5.10.2.1: '6A81'. */
    if (cmd->p1 != P1_OPEN && cmd->p1 != P1_CLOSE) {
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    /* The numbers this card has: its ATR's count, the basic channel included (clause 8.7: up to 19 more). */
    supported = card->features->logical_channels;
    if (supported > URDOS_CHANNELS_MAX) {
        supported = URDOS_CHANNELS_MAX;
    }
    if (cmd->p1 == P1_CLOSE) {
        /*
         * Table 11.20: '01' to '13' name the channel to close. '00' is reserved with this P1, so the basic channel,
         * which "cannot be closed", is not even named. CIC v2.1 clause 5.10.2.2: "an invalid logical channel number or
         * one that is not supported by the implementation", '6A81'.
         */
        if (cmd->p2 == 0u || cmd->p2 >= supported) {
            return URDOS_SW_FUNCTION_NOT_SUPPORTED;
        }
        /* Clause 11.1.17.2: Lc, data and Le "not present". */
        if (cmd->has_p3 && cmd->p3 != 0u) {
            return URDOS_SW_WRONG_LENGTH;
        }
        /* CIC v2.1 clause 5.10.2.2: "a logical channel that is not currently open, a response of '6200'". */
        if (!urdos_channel_is_open(card, cmd->p2)) {
            return URDOS_SW_WARN_NO_INFO;
        }
        /* A stand-in: its applet deselected first, before the channel closes. */
        urdos_applet_rt_channel_closing(card, cmd->p2);
        /* Row A169: a SET DATA transfer of the channel that was not complete is aborted with it. */
        urdos_tag_pointer_end(card, (cmd->p2 == card->channel) ? &card->sel : &card->channels[cmd->p2]);
        /* "When a channel has been successfully closed, the channel can be reassigned." What it had selected is free. */
        card->channels_open &= ~bit(cmd->p2);
        /* GPCS v2.4 clause 10.2.3: "The associated logical channel is explicitly closed". */
        urdos_domain_session_end(card, cmd->p2);
        return URDOS_SW_OK;
    }
    /*
     * With P1 = '00' the UICC assigns the number, P2 = '00' (Table 11.20, note 2: '01' to '13' "are valid only with
     * P1='80'"). Neither TS 102 221 nor CIC v2.1 names a word for another P2 here; CIC v2.1 clause 5.10.1 leaves a number
     * the terminal chooses "out of scope", so the card answers as for a function it does not have, '6A81', the word
     * CIC v2.1 clause 5.10.2.2 gives a channel number it cannot take.
     */
    if (cmd->p2 != 0u) {
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    /* The number comes back in one byte: nothing is opened for a header that does not ask for exactly that. */
    if (!cmd->has_p3) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (cmd->p3 != 1u) {
        return URDOS_SW_REPEAT_WITH_LE(1u);
    }
    if (!urdos_card_has_files(card)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /*
     * Table 8.3. Opened from the basic channel, the new channel has the MF as its current
     * directory and no application; opened from another channel, that channel's current
     * directory and application. "In both cases, no current EF is selected in the new logical
     * channel." The security environment (clause 9.3.2) follows without a state of its own:
     * it is read from the application of the channel and the PINs, which are the card's.
     */
    memset(&fresh, 0, sizeof(fresh));
    if (card->channel == 0u) {
        fresh.df = urdos_fs_mf(card->fs);
        fresh.adf = URDOS_NODE_NONE;
        fresh.application = URDOS_APPLICATION_NONE;
    } else {
        fresh.df = card->sel.df;
        fresh.adf = card->sel.adf;
        /* A security domain selected there is an application of that channel too (urdos/isdr.h). */
        fresh.application = card->sel.application;
        fresh.domain = card->sel.domain;
    }
    fresh.ef = URDOS_NODE_NONE;
    fresh.record = 0u;
    fresh.application_initialized = false;
    urdos_tag_pointer_clear(&fresh);
    /*
     * Clause 8.7: "If the MANAGE CHANNEL command is performed on a DF or ADF that is not
     * shareable, the card shall respond with an appropriate error message. The response shall
     * indicate that the command is not allowed. No new channel is opened." The clause names the class of the word
     * (Table 10.13, "Command not allowed"), not the word; '6985' is the word CIC v2.1 clause 5.10.2 gives an
     * application that cannot be selected on a second channel, and TS 102 221 v18.4 clause 8.8 a file that is not shareable.
     */
    if (!shareable(card, fresh.df) || (fresh.adf != URDOS_NODE_NONE && !shareable(card, fresh.adf))) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * Clause 11.1.17.1: numbers 1 to 3 first, then 4 to 19; and no more than 3 besides the
     * basic channel for a terminal that did not send TERMINAL CAPABILITY with tag '81'.
     */
    limit = supported;
    if (limit > STANDARD_CHANNELS && !card->terminal.extended_channels) {
        limit = STANDARD_CHANNELS;
    }
    for (n = 1u; n < limit; n++) {
        if ((card->channels_open & bit(n)) == 0u) {
            break;
        }
    }
    if (n >= limit) {
        /* Every channel this terminal can have is open: CIC v2.1 clause 5.10.2.2, '6A81'. */
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    card->channels[n] = fresh;
    card->channels_open |= bit(n);
    /*
     * A stand-in: the applet the new channel is to hold selected there (the runtime's
     * selection on a new channel), or the channel closed again with the answer.
     */
    {
        urdos_sw selected = urdos_applet_rt_channel_opened(card, n);

        if (selected != URDOS_SW_OK) {
            card->channels_open &= ~bit(n);
            return selected;
        }
    }
    resp->buf[0] = n;
    resp->len = 1u;
    return URDOS_SW_OK;
}
