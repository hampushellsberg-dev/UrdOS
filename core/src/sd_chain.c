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
 * UrdOS: GlobalPlatform command chaining of DELETE, INSTALL and PUT KEY; see sd_chain.h.
 *
 * GPCS v2.4 clause 11.1.5.1 (pages 163 and 164), CIC v2.1 clauses 5.1 (page
 * 39), 5.3.2.1 (page 40), 5.8.2.1 (page 50) and 5.11.2.1 (page 69). The
 * chain is the three commands' (A108), and under SCP03 the security covers
 * the non-segmented command (a PUT KEY chain over 255 octets under a C-MAC).
 */
#include "sd_chain.h"

#include <string.h>

#include "sd_metadata.h"
#include "urdos/sd_perso.h"
#include "urdos/wipe.h"

#define INS_DELETE 0xE4u
#define INS_INSTALL 0xE6u
#define INS_PUT_KEY 0xD8u
/* PERFORM SECURITY OPERATION's certificate over several commands (GP Amendment F v1.2 Table 6-8, P1 b8). */
#define INS_PERFORM_SECURITY_OPERATION 0x2Au
#define P1_CHAIN_INFO 0x7Fu
/* Short command APDU: CLA INS P1 P2 Lc, then Lc octets and an optional Le (TS 102 221 v18.4 Table 10.2). */
#define HEADER 5u

bool urdos_sd_chain_ins(uint8_t ins)
{
    /* MANAGE ELF UPGRADE, "P1.b8 ... More commands" (GP Amendment H v1.1 Table 4-2). */
    return ins == INS_DELETE || ins == INS_INSTALL || ins == INS_PUT_KEY || ins == INS_PERFORM_SECURITY_OPERATION || ins == 0xEAu;
}

bool urdos_sd_chain_pso(const urdos_sd_perso *ctx, uint8_t ins)
{
    return ins == INS_PERFORM_SECURITY_OPERATION && (ctx->kind == URDOS_SD_PERSO_CHAIN || ctx->kind == URDOS_SD_PERSO_WHOLE) &&
           ctx->ins == INS_PERFORM_SECURITY_OPERATION;
}

void urdos_sd_chain_done(urdos_card *card)
{
    urdos_sd_perso *ctx = urdos_sd_perso_of(card);

    if (ctx->kind == URDOS_SD_PERSO_CHAIN || ctx->kind == URDOS_SD_PERSO_WHOLE) {
        urdos_sd_perso_end(ctx);
    }
}

/* The header the chain keeps ("the same command header, except for Lc and the chaining information in P1"). */
static void keep_header(urdos_sd_perso *ctx, uint8_t channel, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2)
{
    ctx->kind = URDOS_SD_PERSO_CHAIN;
    ctx->channel = channel;
    ctx->cla = cla;
    ctx->ins = ins;
    ctx->p1 = (uint8_t)(p1 & P1_CHAIN_INFO);
    ctx->p2 = p2;
}

static bool same_header(const urdos_sd_perso *ctx, uint8_t channel, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2)
{
    return ctx->channel == channel && ctx->cla == cla && ctx->ins == ins && ctx->p1 == (uint8_t)(p1 & P1_CHAIN_INFO) && ctx->p2 == p2;
}

bool urdos_sd_chain_take(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_command *whole, urdos_sw *sw)
{
    urdos_sd_perso *ctx = urdos_sd_perso_of(card);
    bool more = (cmd->p1 & URDOS_SD_CHAIN_MORE) != 0u;

    *whole = *cmd;
    *sw = URDOS_SW_OK;
    /* The non-segmented command urdos_sd_chain_wire made of a chain under SCP03: its data is the chain's. */
    if (ctx->kind == URDOS_SD_PERSO_WHOLE) {
        if (!more && call->transport == URDOS_SD_BY_SCP03 && ctx->channel == card->channel && ctx->ins == cmd->ins &&
            ctx->domain == call->domain && ctx->platform == call->platform) {
            whole->data = ctx->buf;
            whole->data_len = ctx->used;
            whole->has_p3 = ctx->used != 0u;
            whole->p3 = (uint8_t)ctx->used;
            return false;
        }
        urdos_sd_perso_end(ctx);
    }
    if (ctx->kind == URDOS_SD_PERSO_CHAIN) {
        /* A chain under SCP03 is the card's path's to continue; another domain's, another channel's or another header is no continuation. */
        if (ctx->wrapped || ctx->domain != call->domain || ctx->platform != call->platform ||
            !same_header(ctx, card->channel, cmd->cla, cmd->ins, cmd->p1, cmd->p2)) {
            urdos_sd_perso_end(ctx);
            *sw = URDOS_SW_CONDITIONS_NOT_SATISFIED;
            return true;
        }
    } else if (ctx->kind != URDOS_SD_PERSO_NONE) {
        /* A STORE DATA sequence: any other command ends it (GPCS v2.4 clause 11.11.1). */
        urdos_sd_perso_end(ctx);
    }
    if (!more && ctx->kind != URDOS_SD_PERSO_CHAIN) {
        return false;
    }
    if (cmd->data_len > (size_t)ctx->cap - ctx->used || (cmd->data_len > 0u && cmd->data == NULL)) {
        urdos_sd_perso_end(ctx);
        *sw = URDOS_SW_INCORRECT_P1P2;
        return true;
    }
    if (cmd->data_len > 0u) {
        memcpy(&ctx->buf[ctx->used], cmd->data, cmd->data_len);
        ctx->used = (uint16_t)(ctx->used + cmd->data_len);
    }
    if (more) {
        keep_header(ctx, card->channel, cmd->cla, cmd->ins, cmd->p1, cmd->p2);
        ctx->domain = call->domain;
        ctx->platform = call->platform;
        ctx->wrapped = false;
        return true;
    }
    /* The last part: the non-segmented command, P1 and P2 "as for the last command of the sequence". */
    ctx->kind = URDOS_SD_PERSO_WHOLE;
    whole->data = ctx->buf;
    whole->data_len = ctx->used;
    whole->has_p3 = ctx->used != 0u;
    whole->p3 = (uint8_t)ctx->used;
    return false;
}

urdos_sd_chain_step urdos_sd_chain_wire(urdos_card *card, urdos_scp03 *scp, uint8_t channel, const uint8_t *apdu, size_t len,
                                        uint8_t header[4], urdos_sw *sw)
{
    urdos_sd_perso *ctx = urdos_sd_perso_of(card);
    bool pending = ctx->kind == URDOS_SD_PERSO_CHAIN && ctx->wrapped;
    bool chaining = len >= 4u && (apdu[0] & 0x80u) != 0u && urdos_sd_chain_ins(apdu[1]);
    bool at_c_mac = scp != NULL && scp->state == URDOS_SCP03_OPEN && (urdos_scp03_level(scp) & URDOS_SCP03_C_MAC) != 0u;
    size_t lc;
    size_t n;

    *sw = URDOS_SW_OK;
    if (!chaining) {
        /*
         * GPCS v2.4 page 164: a command that does not support the 'more commands' bit after a part: "the chaining
         * session shall be aborted. However, it is implementation dependent whether the received command is regularly
         * processed or rejected": processed.
         */
        if (pending) {
            urdos_sd_perso_end(ctx);
        }
        return URDOS_SD_CHAIN_PASS;
    }
    if (!pending && !((apdu[2] & URDOS_SD_CHAIN_MORE) != 0u && at_c_mac)) {
        return URDOS_SD_CHAIN_PASS;
    }
    if (pending && !same_header(ctx, channel, apdu[0], apdu[1], apdu[2], apdu[3])) {
        urdos_sd_perso_end(ctx);
        *sw = URDOS_SW_CONDITIONS_NOT_SATISFIED;
        return URDOS_SD_CHAIN_ANSWERED;
    }
    if (!pending) {
        /* The first part: whatever went on before (a STORE DATA sequence, a plain chain) ends. */
        urdos_sd_perso_end(ctx);
    }
    /* A part carries data: Lc and that many octets, an Le after them or not (Table 10.2, cases 3 and 4). */
    lc = (len > HEADER) ? apdu[4] : 0u;
    if (lc == 0u || (len != HEADER + lc && len != HEADER + lc + 1u)) {
        urdos_sd_perso_end(ctx);
        *sw = URDOS_SW_WRONG_LENGTH;
        return URDOS_SD_CHAIN_ANSWERED;
    }
    if (!at_c_mac || lc > (size_t)ctx->cap - URDOS_SCP03_WHOLE_HEAD - ctx->used) {
        urdos_sd_perso_end(ctx);
        *sw = at_c_mac ? URDOS_SW_INCORRECT_P1P2 : URDOS_SW_SECURITY_NOT_SATISFIED;
        return URDOS_SD_CHAIN_ANSWERED;
    }
    memcpy(&ctx->buf[URDOS_SCP03_WHOLE_HEAD + ctx->used], &apdu[HEADER], lc);
    ctx->used = (uint16_t)(ctx->used + lc);
    if ((apdu[2] & URDOS_SD_CHAIN_MORE) != 0u) {
        const urdos_selection *sel = (channel == card->channel) ? &card->sel : &card->channels[channel];

        keep_header(ctx, channel, apdu[0], apdu[1], apdu[2], apdu[3]);
        ctx->domain = sel->domain;
        ctx->platform = sel->domain_platform;
        ctx->wrapped = true;
        return URDOS_SD_CHAIN_ANSWERED;
    }
    /* The last part: the non-segmented command, checked and deciphered as one command of the session. */
    memcpy(header, apdu, 4u);
    n = ctx->used;
    *sw = urdos_scp03_unwrap_whole(scp, header, ctx->buf, &n);
    if (*sw != URDOS_SW_OK) {
        urdos_sd_perso_end(ctx);
        return URDOS_SD_CHAIN_ANSWERED;
    }
    memmove(ctx->buf, &ctx->buf[URDOS_SCP03_WHOLE_HEAD], n);
    urdos_wipe(&ctx->buf[n], (size_t)ctx->cap - n);
    ctx->used = (uint16_t)n;
    ctx->kind = URDOS_SD_PERSO_WHOLE;
    return URDOS_SD_CHAIN_WHOLE;
}
