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
 * UrdOS: the PIN commands. TS 102 221 v18.4 clauses 9.4, 9.5 and 11.1.9 to 11.1.13, the universal PIN '11' with them
 * (clause 9.4.1): it is a PIN of the MF, found from any directory like every global key reference.
 *
 * A presentation is counted before it is compared: the attempts left are written down by one
 * first and restored only after the value proved right. Cutting the power between the two
 * costs the attacker an attempt instead of winning one.
 */
#include <string.h>

#include "internal.h"
#include "urdos/crypto.h"

#define PIN_LEN URDOS_PIN_VALUE_SIZE

/* Table 11.16: P1 b8 "use reference data number as verification replacement", b7 b6 '00', b5 to b1 the number. */
#define P1_REPLACEMENT 0x80u
#define P1_RFU 0x60u
#define P1_NUMBER 0x1Fu

bool urdos_pin_is_verified(const urdos_card *card, urdos_pin pin)
{
    return pin < URDOS_PIN_SLOTS && (card->pin_verified[pin / 8u] & (uint8_t)(1u << (pin % 8u))) != 0u;
}

void urdos_pin_set_verified(urdos_card *card, urdos_pin pin, bool verified)
{
    if (pin >= URDOS_PIN_SLOTS) {
        return;
    }
    if (verified) {
        card->pin_verified[pin / 8u] |= (uint8_t)(1u << (pin % 8u));
    } else {
        card->pin_verified[pin / 8u] &= (uint8_t)~(1u << (pin % 8u));
    }
}

/* Table 11.15: P2 is the key reference; '00' is not supported and b7 b6 are '00'. */
static urdos_sw find_pin(const urdos_card *card, uint8_t p2, urdos_pin *pin, urdos_pin_info *info)
{
    if (!urdos_card_has_files(card)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (p2 == 0u || (p2 & 0x60u) != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* A local key reference is the PIN of the current directory, or of the nearest one above it. */
    *pin = urdos_fs_pin_find(card->fs, URDOS_SECRET_PIN, p2, card->sel.df);
    if (*pin == URDOS_PIN_NONE || !urdos_fs_pin_info(card->fs, *pin, info)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    return URDOS_SW_OK;
}

/*
 * One presentation of a value against a PIN or an UNBLOCK PIN. URDOS_SW_OK when it is right;
 * '63 CX' with the attempts left when it is wrong; '69 83' when no attempt is left to make.
 */
static urdos_sw present(urdos_card *card, urdos_pin index, urdos_pin_info *secret, const uint8_t *value)
{
    if (secret->tries_left == 0u) {
        return URDOS_SW_AUTH_METHOD_BLOCKED;
    }
    secret->tries_left--;
    /*
     * The attempt is counted and on the storage before the value is looked at: a card that
     * loses power during the comparison has not given the attempt away.
     */
    if (!urdos_fs_pin_update(card->fs, index, secret) || !urdos_tx_checkpoint(urdos_card_tx(card))) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    card->part_committed = true;
    /* The same time whatever the values are. */
    if (!urdos_same_octets(secret->value, value, PIN_LEN)) {
        return URDOS_SW_RETRIES_LEFT(secret->tries_left);
    }
    secret->tries_left = secret->tries_max;
    if (!urdos_fs_pin_update(card->fs, index, secret)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return URDOS_SW_OK;
}

urdos_sw urdos_cmd_verify_pin(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_pin_info pin;
    urdos_pin index;
    urdos_sw sw;

    (void)resp;
    if (cmd->p1 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    sw = find_pin(card, cmd->p2, &index, &pin);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (cmd->data_len == 0u) {
        /* Clause 11.1.9.1.2: the retry counter, whether or not the PIN is disabled or blocked. */
        return URDOS_SW_RETRIES_LEFT(pin.tries_left);
    }
    if (cmd->data_len != PIN_LEN) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if ((pin.flags & URDOS_PIN_ENABLED) == 0u) {
        /* "The verification process is subject to: PIN is not disabled." */
        return URDOS_SW_REFERENCED_DATA_INVALIDATED;
    }
    sw = present(card, index, &pin, cmd->data);
    urdos_pin_set_verified(card, index, sw == URDOS_SW_OK);
    return sw;
}

urdos_sw urdos_cmd_change_pin(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_pin_info pin;
    urdos_pin index;
    urdos_sw sw;

    (void)resp;
    if (cmd->p1 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    sw = find_pin(card, cmd->p2, &index, &pin);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (cmd->data_len != 2u * PIN_LEN) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if ((pin.flags & URDOS_PIN_CHANGE_ALLOWED) == 0u) {
        /* The profile made this PIN one that is not changed (TCA v3.4.1 clause 8.5.1, PINAttributes). */
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    if ((pin.flags & URDOS_PIN_ENABLED) == 0u) {
        return URDOS_SW_REFERENCED_DATA_INVALIDATED;
    }
    sw = present(card, index, &pin, cmd->data);
    urdos_pin_set_verified(card, index, sw == URDOS_SW_OK);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    memcpy(pin.value, &cmd->data[PIN_LEN], PIN_LEN);
    if (!urdos_fs_pin_update(card->fs, index, &pin)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return URDOS_SW_OK;
}

/*
 * DISABLE PIN's P1 (Table 11.16): '00', or the universal PIN as replacement of an application PIN. TS 31.122
 * v18.6 clause 8.3.2 CR4 (from TS 31.101 clause 7): "Only the Universal PIN is allowed as a replacement"; a card
 * without one cannot replace (its answer is '6A 81'), nor can a PIN that is no application PIN be replaced.
 */
static urdos_sw replacement_of(const urdos_card *card, uint8_t p1, uint8_t p2, bool *replace)
{
    urdos_pin universal;

    *replace = false;
    if (p1 == 0u) {
        return URDOS_SW_OK;
    }
    if ((p1 & P1_REPLACEMENT) == 0u || (p1 & P1_RFU) != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    universal = urdos_card_has_files(card) ? urdos_fs_pin_find(card->fs, URDOS_SECRET_PIN, URDOS_KEY_REF_UNIVERSAL_PIN, urdos_fs_mf(card->fs))
                                          : URDOS_PIN_NONE;
    if ((p1 & P1_NUMBER) != URDOS_KEY_REF_UNIVERSAL_PIN || universal == URDOS_PIN_NONE || p2 < 0x01u || p2 > 0x08u) {
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    *replace = true;
    return URDOS_SW_OK;
}

static urdos_sw change_state(urdos_card *card, const urdos_command *cmd, bool enable)
{
    urdos_pin_info pin;
    urdos_pin index;
    urdos_sw sw;
    bool enabled;
    bool replace = false;

    if (enable && cmd->p1 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (!enable && (cmd->p1 & P1_REPLACEMENT) == 0u && cmd->p1 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    sw = find_pin(card, cmd->p2, &index, &pin);
    if (sw == URDOS_SW_OK && !enable) {
        sw = replacement_of(card, cmd->p1, cmd->p2, &replace);
    }
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (cmd->data_len != PIN_LEN) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if ((pin.flags & URDOS_PIN_STATE_CHANGE_ALLOWED) == 0u) {
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    enabled = (pin.flags & URDOS_PIN_ENABLED) != 0u;
    if (enabled == enable) {
        /* "Shall not be executed when PIN is already disabled", and the same for enabling an enabled one. */
        return enable ? URDOS_SW_NOT_ALLOWED_NO_INFO : URDOS_SW_REFERENCED_DATA_INVALIDATED;
    }
    sw = present(card, index, &pin, cmd->data);
    urdos_pin_set_verified(card, index, sw == URDOS_SW_OK);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /*
     * The state, and with it the usage qualifier of the universal PIN in this application (clause 9.5.2): '08' when
     * DISABLE named it as replacement (clause 11.1.11.1), '00' when DISABLE did not, and '00' again at ENABLE
     * (clause 11.1.12.1). The SE follows from both at the next access (core/src/se.c: "a validation of the SE").
     */
    pin.flags &= (uint8_t)~(URDOS_PIN_ENABLED | URDOS_PIN_UNIVERSAL_REPLACES);
    if (enable) {
        pin.flags |= URDOS_PIN_ENABLED;
    } else if (replace) {
        pin.flags |= URDOS_PIN_UNIVERSAL_REPLACES;
    }
    if (!urdos_fs_pin_update(card->fs, index, &pin)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    return URDOS_SW_OK;
}

urdos_sw urdos_cmd_disable_pin(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    (void)resp;
    return change_state(card, cmd, false);
}

urdos_sw urdos_cmd_enable_pin(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    (void)resp;
    return change_state(card, cmd, true);
}

urdos_sw urdos_cmd_unblock_pin(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_pin_info pin;
    urdos_pin_info puk;
    urdos_pin index;
    urdos_pin puk_index;
    urdos_sw sw;

    (void)resp;
    if (cmd->p1 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    sw = find_pin(card, cmd->p2, &index, &pin);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (cmd->data_len != 0u && cmd->data_len != 2u * PIN_LEN) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* The UNBLOCK PIN of this PIN, where the PIN is or above it. A PIN may have none. */
    puk_index = (pin.unblock_ref == 0u) ? URDOS_PIN_NONE : urdos_fs_pin_find(card->fs, URDOS_SECRET_PUK, pin.unblock_ref, pin.context);
    if (puk_index == URDOS_PIN_NONE || !urdos_fs_pin_info(card->fs, puk_index, &puk)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (cmd->data_len == 0u) {
        /* Clause 11.1.13.1.2: the UNBLOCK PIN retry counter. */
        return URDOS_SW_RETRIES_LEFT(puk.tries_left);
    }
    sw = present(card, puk_index, &puk, cmd->data);
    if (sw != URDOS_SW_OK) {
        /* "A false UNBLOCK PIN shall have no effect on the status of the respective PIN itself." */
        return sw;
    }
    /* The new value, a full retry counter, and the PIN enabled and its access condition satisfied. */
    memcpy(pin.value, &cmd->data[PIN_LEN], PIN_LEN);
    pin.tries_left = pin.tries_max;
    /* Enabled, as ENABLE PIN leaves it: no replacement by the universal PIN any more (clause 11.1.12.1). */
    pin.flags = (uint8_t)((pin.flags & ~URDOS_PIN_UNIVERSAL_REPLACES) | URDOS_PIN_ENABLED);
    if (!urdos_fs_pin_update(card->fs, index, &pin)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    urdos_pin_set_verified(card, index, true);
    return URDOS_SW_OK;
}
