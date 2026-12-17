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
 * UrdOS: the transaction of an SCP11c session (A102). GP Amendment F v1.2 Annex B.3 and B.4: PERFORM
 * TRANSACTION OPERATION ('80 12', Table B-4) begins, commits or rolls back; "If a Security Domain
 * receives an INSTALL command during an ongoing transaction, it shall mark Security Domains, installed
 * packages, and applet instances created by commands received through SCP11c internally as 'pending
 * completion'"; they are deleted when the SCP11c secure channel is closed, at a card reset or power on,
 * at an attempt to open a new SCP11c session on the same logical channel (clause 6.5.2.3: "The SD shall
 * remove all associated objects that have the 'pending completion' mark"), and at ROLLBACK TRANSACTION.
 *
 * The marks are a key record of the domain (scp11c.h URDOS_SCP11C_PENDING_*), so that they outlast a power cut; their
 * removal is a DELETE of each by the domain itself (core/src/sd_delete.c), the last made first, an Executable Load File
 * with its related objects (P2 '80').
 */
#include <string.h>

#include "internal.h"
#include "scp11c.h"
#include "sd_load.h"
#include "sd_scp11.h"
#include "urdos/domain.h"
#include "urdos/sd.h"
#include "urdos/wipe.h"

#define P1_NONE 0x00u
#define P2_BEGIN 0x80u
#define P2_COMMIT 0x81u
#define P2_ROLLBACK 0x82u
#define INSTALL_FOR_LOAD 0x02u
#define INSTALL_FOR_INSTALL 0x04u
#define DELETE_RELATED 0x80u
#define AID_MIN 5u
#define AID_MAX 16u

/* One DELETE of `aid` by `domain` itself, AUTHENTICATED: its answer is not looked at (an object a later command deleted is '6A88'). */
static void delete_one(urdos_card *card, uint8_t domain, uint8_t type, const uint8_t *aid, size_t len)
{
    uint8_t data[2u + AID_MAX];
    uint8_t answer[8];
    urdos_sd_call call;
    urdos_command cmd;
    urdos_response resp;

    data[0] = 0x4Fu;
    data[1] = (uint8_t)len;
    memcpy(&data[2], aid, len);
    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP03;
    call.domain = domain;
    call.key_domain = domain;
    call.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    call.ctx = card;
    call.response_room = (uint16_t)sizeof(answer);
    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = 0xE4u;
    cmd.p1 = 0x00u;
    cmd.p2 = (type == URDOS_SCP11C_PENDING_ELF) ? DELETE_RELATED : 0x00u;
    cmd.has_p3 = true;
    cmd.p3 = (uint8_t)(2u + len);
    cmd.data = data;
    cmd.data_len = (uint16_t)(2u + len);
    resp.buf = answer;
    resp.len = 0u;
    (void)urdos_sd_delete(card, &call, &cmd, &resp);
}

void urdos_scp11c_pending_remove(urdos_card *card, uint8_t domain)
{
    urdos_fs *fs = urdos_domain_fs(card, false);
    urdos_sd_record r;
    uint8_t i;

    if (fs == NULL || domain >= URDOS_SD_MAX || !urdos_sd_record_read(fs, domain, URDOS_SCP11C_PENDING_VERSION, URDOS_SCP11C_PENDING_ID, &r)) {
        return;
    }
    /* The marks go first: a DELETE that finds its object gone, or any other, does not bring the removal back here. */
    if (urdos_sd_record_delete(fs, domain, URDOS_SCP11C_PENDING_VERSION, URDOS_SCP11C_PENDING_ID) != URDOS_FS_OK) {
        urdos_tx_doom(urdos_card_tx(card));
        urdos_wipe(&r, sizeof(r));
        return;
    }
    for (i = r.count; i > 0u; i--) {
        const urdos_sd_component *c = &r.c[i - 1u];

        if (c->len >= AID_MIN && c->len <= AID_MAX && c->at <= r.values_len && c->len <= r.values_len - c->at) {
            delete_one(card, domain, c->type, &r.values[c->at], c->len);
        }
    }
    urdos_wipe(&r, sizeof(r));
}

void urdos_scp11c_pending_sweep(urdos_card *card, uint32_t domains)
{
    uint8_t d;

    for (d = 0u; d < URDOS_SD_MAX && d < 32u; d++) {
        if ((domains & ((uint32_t)1u << d)) != 0u) {
            urdos_scp11c_pending_remove(card, d);
        }
    }
}

/* The INSTALL's object: [for load] the Load File AID (GPCS v2.4 Table 11-42), [for install] the Application AID (Table 11-43). */
static bool installed_aid(const urdos_command *cmd, uint8_t *type, const uint8_t **aid, size_t *len)
{
    size_t at = 0u;
    unsigned field;
    unsigned want;

    if ((cmd->p1 & INSTALL_FOR_INSTALL) != 0u) {
        *type = URDOS_SCP11C_PENDING_INSTANCE;
        want = 2u;
    } else if ((cmd->p1 & INSTALL_FOR_LOAD) != 0u) {
        *type = URDOS_SCP11C_PENDING_ELF;
        want = 0u;
    } else {
        return false;
    }
    for (field = 0u; field <= want; field++) {
        if (at >= cmd->data_len || cmd->data[at] > cmd->data_len - at - 1u) {
            return false;
        }
        *aid = &cmd->data[at + 1u];
        *len = cmd->data[at];
        at += 1u + cmd->data[at];
    }
    return *len >= AID_MIN && *len <= AID_MAX;
}

urdos_sw urdos_scp11c_install_room(urdos_card *card, uint8_t domain)
{
    urdos_fs *fs = urdos_domain_fs(card, false);
    urdos_sd_record r;
    bool full;

    if (fs == NULL || !urdos_sd_record_read(fs, domain, URDOS_SCP11C_PENDING_VERSION, URDOS_SCP11C_PENDING_ID, &r)) {
        return URDOS_SW_OK;
    }
    full = r.count >= URDOS_SD_COMPONENTS_MAX || r.values_len > URDOS_SD_VALUES_MAX - AID_MAX;
    urdos_wipe(&r, sizeof(r));
    /* No more marks than a record holds; the INSTALL is refused before it makes anything. */
    return full ? URDOS_SW_NOT_ENOUGH_MEMORY : URDOS_SW_OK;
}

urdos_sw urdos_scp11c_install_mark(urdos_card *card, uint8_t domain, const urdos_command *cmd)
{
    urdos_fs *fs = urdos_domain_fs(card, false);
    urdos_sd_record r;
    const uint8_t *aid = NULL;
    size_t len = 0u;
    uint8_t type = 0u;
    urdos_sw sw = URDOS_SW_OK;

    if (fs == NULL || !installed_aid(cmd, &type, &aid, &len)) {
        return URDOS_SW_OK;
    }
    if (!urdos_sd_record_read(fs, domain, URDOS_SCP11C_PENDING_VERSION, URDOS_SCP11C_PENDING_ID, &r)) {
        memset(&r, 0, sizeof(r));
        r.version = URDOS_SCP11C_PENDING_VERSION;
        r.id = URDOS_SCP11C_PENDING_ID;
    }
    if (r.count >= URDOS_SD_COMPONENTS_MAX || r.values_len > URDOS_SD_VALUES_MAX - len) {
        sw = URDOS_SW_NOT_ENOUGH_MEMORY;
    } else {
        r.c[r.count].type = type;
        r.c[r.count].len = (uint16_t)len;
        r.c[r.count].at = r.values_len;
        memcpy(&r.values[r.values_len], aid, len);
        r.values_len = (uint16_t)(r.values_len + len);
        r.count++;
        if (urdos_sd_record_write(fs, domain, &r) != URDOS_FS_OK) {
            sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    /* An object made that no mark covers would outlast a failed script: the INSTALL does not hold (urdos/tx.h). */
    if (sw != URDOS_SW_OK) {
        urdos_tx_doom(urdos_card_tx(card));
    }
    urdos_wipe(&r, sizeof(r));
    return sw;
}

/*
 * PERFORM TRANSACTION OPERATION (Annex B.4, Tables B-4 and B-5) in the SCP11c session of the channel (a command
 * of the session, with its secure messaging; outside one '6985'): P1 '00'; P2 '80' BEGIN, '81' COMMIT ('6985' "without a
 * prior BEGIN TRANSACTION"), '82' ROLLBACK, others '6A86'; no data ('6700').
 */
urdos_sw urdos_cmd_perform_transaction(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_domain_session *s = urdos_domain_slot_of(card, card->channel);
    urdos_fs_error e;

    resp->len = 0u;
    if (card->sel.application != URDOS_APPLICATION_SD) {
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    if (cmd->p1 != P1_NONE || (cmd->p2 != P2_BEGIN && cmd->p2 != P2_COMMIT && cmd->p2 != P2_ROLLBACK)) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->data_len != 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (s == NULL || !s->scp11c || s->scp.state != URDOS_SCP03_OPEN || s->platform) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (cmd->p2 == P2_BEGIN) {
        /* "the Security Domain shall start marking newly installed objects as 'pending completion'". */
        s->transaction = true;
        return URDOS_SW_OK;
    }
    if (cmd->p2 == P2_COMMIT) {
        if (!s->transaction) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        /* "remove the 'pending completion' mark from all objects created by commands received through SCP11c". */
        e = urdos_sd_record_delete(urdos_domain_fs(card, false), s->domain, URDOS_SCP11C_PENDING_VERSION, URDOS_SCP11C_PENDING_ID);
        s->transaction = false;
        if (e != URDOS_FS_OK && e != URDOS_FS_ERR_PARAMETER) {
            urdos_tx_doom(urdos_card_tx(card));
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        return URDOS_SW_OK;
    }
    /* "remove all newly installed objects (see section B.3)". */
    s->transaction = false;
    urdos_scp11c_pending_remove(card, s->domain);
    return URDOS_SW_OK;
}
