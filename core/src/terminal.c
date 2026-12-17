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
 * UrdOS: TERMINAL CAPABILITY, TERMINAL PROFILE and ENVELOPE. TS 102 221 v18.4 clauses 11.1.19,
 * 11.2 and 14.6; FETCH and TERMINAL RESPONSE are in core/src/proactive.c.
 */
#include <string.h>

#include "internal.h"
#include "urdos/e4e.h"

const urdos_envelope_row urdos_envelope_rows[] = {
#define URDOS_ENVELOPE_ROW(tag, name, kind) { (tag), (uint8_t)(kind) },
    URDOS_ENVELOPE_TABLE(URDOS_ENVELOPE_ROW)
#undef URDOS_ENVELOPE_ROW
};
const unsigned urdos_envelope_row_count = sizeof(urdos_envelope_rows) / sizeof(urdos_envelope_rows[0]);

/* The template of clause 11.1.19.2.0 and its objects, TS 101 220 v19 Table 7.16. */
#define TAG_TERMINAL_CAPABILITY 0xA9u
#define TAG_POWER_SUPPLY 0x80u
#define TAG_EXTENDED_CHANNELS 0x81u
#define TAG_INTERFACES 0x82u
#define TAG_EUICC_SGP22 0x83u
#define TAG_EUICC_SGP32 0x84u

static uint8_t keep(uint8_t *to, const uint8_t *from, uint8_t len)
{
    uint8_t kept = (len > URDOS_EUICC_CAPABILITY_MAX) ? (uint8_t)URDOS_EUICC_CAPABILITY_MAX : len;

    memcpy(to, from, kept);
    return kept;
}

urdos_sw urdos_cmd_terminal_capability(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_terminal seen;
    const uint8_t *value;
    uint16_t len;
    uint16_t at = 0u;

    (void)resp;
    if (cmd->p1 != 0u || cmd->p2 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data_len == 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* One constructed object, tag 'A9', that is the whole data field; its length is one byte (clause 11.1.19.2.0). */
    if (cmd->data_len < 2u || cmd->data[0] != TAG_TERMINAL_CAPABILITY || cmd->data[1] != cmd->data_len - 2u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    value = &cmd->data[2];
    len = (uint16_t)(cmd->data_len - 2u);
    seen = card->terminal;
    seen.has_power_supply = false;
    seen.extended_channels = false;
    seen.has_interfaces = false;
    seen.has_sgp22 = false;
    seen.has_sgp32 = false;
    while (at < len) {
        uint8_t tag;
        uint8_t object_len;
        const uint8_t *object;

        if (at + 2u > len || value[at + 1u] > len - at - 2u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        tag = value[at];
        object_len = value[at + 1u];
        object = &value[at + 2u];
        switch (tag) {
        case TAG_POWER_SUPPLY:
            /* Clause 11.1.19.2.1: supply voltage class, maximum power, clock frequency. */
            if (object_len != 3u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            seen.has_power_supply = true;
            seen.supply_class = object[0];
            seen.supply_ma = object[1];
            seen.clock = object[2];
            break;
        case TAG_EXTENDED_CHANNELS:
            /* Clause 11.1.19.2.2: whatever its length, it is read as if it had none. */
            seen.extended_channels = true;
            break;
        case TAG_INTERFACES:
            /* Clause 11.1.19.2.3: one byte; further bytes are ignored. */
            if (object_len < 1u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            seen.has_interfaces = true;
            seen.interfaces = object[0];
            break;
        case TAG_EUICC_SGP22:
            seen.has_sgp22 = true;
            seen.sgp22_len = keep(seen.sgp22, object, object_len);
            break;
        case TAG_EUICC_SGP32:
            seen.has_sgp32 = true;
            seen.sgp32_len = keep(seen.sgp32, object, object_len);
            break;
        default:
            /* Private objects may follow, and later releases may add more: they are passed over. */
            break;
        }
        at = (uint16_t)(at + 2u + object_len);
    }
    /* Nothing of a template that cannot be read is kept. */
    seen.capability_received = true;
    card->terminal = seen;
    /* TS 102 241 v18.1 clause 6.2: "store the terminal capability and trigger all the Toolkit applet(s) registered". */
    urdos_toolkit_capability(card, cmd->data, cmd->data_len);
    return URDOS_SW_OK;
}

urdos_sw urdos_cmd_terminal_profile(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    (void)resp;
    if (cmd->p1 != 0u || cmd->p2 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data_len == 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    card->terminal.profile_len = (cmd->data_len > URDOS_TERMINAL_PROFILE_MAX) ? (uint8_t)URDOS_TERMINAL_PROFILE_MAX : (uint8_t)cmd->data_len;
    memcpy(card->terminal.profile, cmd->data, card->terminal.profile_len);
    card->terminal.profile_received = true;
    urdos_toolkit_profile(card);
    /* Clause 14.6.1: '90 00', or '91 XX' when a proactive command waits, which card.c puts in its place. */
    return URDOS_SW_OK;
}

urdos_sw urdos_cmd_envelope(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    unsigned i;
    uint16_t header;

    if (cmd->p1 != 0u || cmd->p2 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /*
     * One BER-TLV object and nothing after it. TS 101 220 v19 Table 7.6: a length up to 127 on one
     * byte, 128 to 255 as '81' and one byte; the longer forms do not fit a short command.
     */
    if (cmd->data_len < 2u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (cmd->data[1] < 0x80u) {
        header = 2u;
        if (cmd->data[1] != cmd->data_len - header) {
            return URDOS_SW_WRONG_LENGTH;
        }
    } else {
        header = 3u;
        if (cmd->data[1] != 0x81u || cmd->data_len < header || cmd->data[2] < 0x80u || cmd->data[2] != cmd->data_len - header) {
            return URDOS_SW_WRONG_LENGTH;
        }
    }
    /* The Envelope Container and the Profile Container events go to eCAT when the build has it. */
    if (urdos_ecat_takes(card, cmd->data[0], &cmd->data[header], (uint16_t)(cmd->data_len - header))) {
        uint16_t n = 0u;
        urdos_sw sw = urdos_ecat_envelope(card, cmd->data[0], &cmd->data[header], (uint16_t)(cmd->data_len - header), resp->buf, &n);

        resp->len = n;
        return sw;
    }
    /* An E4ERequest goes to the LPAe using E4E when the Device activated it (SGP.22 v3.1 clause 5.11.3; core/src/e4e.c). */
    if (urdos_e4e_takes(card, cmd->data[0], &cmd->data[header], (uint16_t)(cmd->data_len - header))) {
        resp->len = 0u;
        return urdos_e4e_envelope(card, &cmd->data[header], (uint16_t)(cmd->data_len - header));
    }
    for (i = 0u; i < urdos_envelope_row_count; i++) {
        uint16_t taken;
        uint16_t out_len = 0u;

        if (urdos_envelope_rows[i].tag != cmd->data[0]) {
            continue;
        }
        /*
         * TS 102 241 v18.1 clause 6.2: every envelope goes first to the CAT runtime, whose C applications
         * and Toolkit applets may take it (CALL CONTROL to EVENT_CALL_CONTROL_BY_NAA, USSD, MMS, MO SM
         * control and the ProSe reports to EVENT_UNRECOGNIZED_ENVELOPE); what nobody takes is answered by
         * its kind below. An SMS-PP, USSD or Cell Broadcast download the runtime leaves (formatted, or
         * unformatted with no applet registered: TS 31.130 v19.2.0 clause 6.2) goes to the OTA side.
         */
        taken = urdos_toolkit_take_envelope(card, cmd->data[0], &cmd->data[header], (uint16_t)(cmd->data_len - header), resp->buf,
                                            URDOS_RESPONSE_MAX, &out_len);
        if (taken != URDOS_TK_NOT_TAKEN) {
            resp->len = out_len;
            return (urdos_sw)taken;
        }
        switch ((urdos_envelope_kind)urdos_envelope_rows[i].kind) {
        case URDOS_ENVELOPE_REPORT:
            return URDOS_SW_OK;
        case URDOS_ENVELOPE_DECISION:
            return URDOS_SW_OK;
        case URDOS_ENVELOPE_SECURED_PACKET:
            /*
             * The secured packets of core/src/ota.c: SMS-PP data download (TS 31.111 v19.4 clause 7.1.1), Cell Broadcast
             * data download (clause 7.1.2.2, "Response parameters/data: None") and USSD data download (clause 7.6.2;
             * TS 31.115 v19 clause 6).
             */
            if (cmd->data[0] == 0xD2u) {
                return urdos_ota_cell_broadcast(card, &cmd->data[header], (uint16_t)(cmd->data_len - header), resp);
            }
            if (cmd->data[0] == 0xD9u) {
                return urdos_ota_ussd(card, &cmd->data[header], (uint16_t)(cmd->data_len - header), resp);
            }
            return urdos_ota_sms_pp(card, &cmd->data[header], (uint16_t)(cmd->data_len - header), resp);
        case URDOS_ENVELOPE_DATA:
            return URDOS_SW_TECHNICAL_PROBLEM;
        case URDOS_ENVELOPE_NOT_SUPPORTED:
        default:
            return URDOS_SW_FUNCTION_NOT_SUPPORTED;
        }
    }
    /* A tag Table 7.17 of TS 101 220 v19 does not have. */
    return URDOS_SW_FUNCTION_NOT_SUPPORTED;
}
