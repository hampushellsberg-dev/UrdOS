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
 * UrdOS: TRANSACT DATA (TS 102 221 v18.4 clause 11.1.21, pages 131 to 134) and the encrypted data coding of ETSI TS 102
 * 484 v11.2 clause 10 (pages 24 to 28). The encrypted blob of an APDU is put together from blocks of the endpoint data
 * container size, opened and checked as clause 7.4 has it ("Re-assemble ... Decrypt ... Verify ... Check that the
 * counter is valid"), the APDU handed to card.c, which runs it as a command of its own, and its response sealed and
 * handed out in blocks of the same size. The levels of clause 5.2 (an application's channel passing through the
 * platform's) nest two deep.
 */
#include <string.h>

#include "internal.h"
#include "urdos/bertlv.h"
#include "urdos/crypto.h"
#include "urdos/sc484.h"
#include "urdos/wipe.h"

/* Tables 10.2 and 10.5 of TS 102 484 v11.2: the APDU BER-TLV and the APDU Response BER-TLV, TS 101 220 v19 Table 7.22. */
#define TAG_DATA 0x80u
#define TAG_BLOB 0x81u
#define TAG_COMMAND 0x82u
#define TAG_RESPONSE 0x83u
/* A command APDU: a header, and data of up to 255 octets with Lc and Le (clause 7.4). */
#define APDU_MIN 4u

static uint64_t get64(const uint8_t *p)
{
    uint64_t v = 0u;
    unsigned i;

    for (i = 0u; i < 8u; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

static void put64(uint8_t *p, uint64_t v)
{
    unsigned i;

    for (i = 0u; i < 8u; i++) {
        p[7u - i] = (uint8_t)(v >> (8u * i));
    }
}

static int session_csa(const urdos_sc484 *sc, uint8_t session)
{
    uint8_t i;

    for (i = 0u; i < URDOS_SC484_CONNECTION_SAS; i++) {
        if (sc->csa[i].state == URDOS_SC484_CSA_STARTED && sc->csa[i].session == session) {
            return (int)i;
        }
    }
    return -1;
}

static void transfer_drop(urdos_sc484_csa *csa)
{
    urdos_wipe(csa->blob, sizeof(csa->blob));
    csa->phase = URDOS_SC484_IDLE;
    csa->total = 0u;
    csa->at = 0u;
    csa->previous = 0u;
    csa->left = 0u;
}

/* '92 XX' of Table 11.33: the session number, whether data waits, whether a proactive command does. */
static urdos_sw ongoing(const urdos_card *card, const urdos_sc484_csa *csa, bool more)
{
    uint8_t sw2 = (uint8_t)(URDOS_SC484_92_SESSION(csa->session) | (more ? URDOS_SC484_92_MORE : 0u));

    if (card->proactive.state == URDOS_PROACTIVE_PENDING && card->terminal.profile_received) {
        sw2 = (uint8_t)(sw2 | URDOS_SC484_92_PROACTIVE);
    }
    return (urdos_sw)(URDOS_SW_OK_DATA_TRANSFER | sw2);
}

/*
 * The blob put together, opened (Table 10.1: nonce, counter, the APDU BER-TLV '82', padding, the checksum over all
 * before it) and checked. "If the message is invalid then the ... UICC application that has decoded the message shall
 * not action the APDU": the transfer is dropped and the TRANSACT DATA answers '6A 80'.
 */
static urdos_sw open_blob(urdos_card *card, uint8_t index)
{
    urdos_sc484 *sc = &card->sc484;
    urdos_sc484_csa *csa = &sc->csa[index];
    const urdos_sc484_csa *via = (sc->depth > 0u) ? &sc->csa[sc->level[sc->depth - 1u].csa] : NULL;
    uint8_t plain[URDOS_SC484_BLOB_MAX];
    uint8_t sum[URDOS_SC484_CHECKSUM];
    urdos_sc484_level *level;
    uint32_t value = 0u;
    uint32_t apdu = 0u;
    uint64_t counter;
    size_t n;
    size_t h;
    bool valid;
    urdos_sw sw;

    /* Table 10.3: tag '81', a length of 1, 2 or 3 octets. */
    n = urdos_bertlv_length_parse(&csa->blob[1], (size_t)csa->total - 1u, &value);
    valid = csa->blob[0] == TAG_BLOB && n != 0u && 1u + n + value == csa->total && value % URDOS_AES_BLOCK == 0u &&
            value >= 2u * URDOS_AES_BLOCK;
    valid = valid && urdos_aes_cbc(csa->kic, URDOS_SC484_KEY_LEN, true, &csa->blob[1u + n], value, plain);
    valid = valid && urdos_sc484_checksum(csa->uim, csa->kid, plain, value - URDOS_SC484_CHECKSUM, sum) &&
            urdos_same_octets(sum, &plain[value - URDOS_SC484_CHECKSUM], URDOS_SC484_CHECKSUM);
    h = 0u;
    if (valid) {
        /* Table 10.2: '82', a length of 1 or 2 octets, the APDU; padding up to the checksum. */
        h = urdos_bertlv_length_parse(&plain[2u * URDOS_SC484_NONCE + 1u], value - 2u * URDOS_SC484_NONCE - 1u, &apdu);
        valid = plain[2u * URDOS_SC484_NONCE] == TAG_COMMAND && h != 0u && h <= 2u &&
                apdu <= value - URDOS_SC484_CHECKSUM - 2u * URDOS_SC484_NONCE - 1u - h && apdu >= APDU_MIN &&
                apdu <= sizeof(sc->level[0].command);
    }
    /* "Each encrypted message ... shall have its own 8 bytes transaction counter value": one not past the last is a replay (D2). */
    counter = valid ? get64(&plain[URDOS_SC484_NONCE]) : 0u;
    valid = valid && counter > csa->counter;
    if (!valid) {
        urdos_wipe(plain, sizeof(plain));
        urdos_wipe(sum, sizeof(sum));
        transfer_drop(csa);
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * TS 102 484 v11.2 clause 5.1.4.5: "Once this limit is reached the Connection SA shall be terminated by the UICC";
     * clause 7.5: "Security session or association expired". Two levels at most, and the inner one an application's
     * channel inside the platform's (clause 5.2).
     */
    if (csa->done >= csa->limit) {
        sc->expired = (uint8_t)(sc->expired | (1u << csa->session));
        urdos_wipe(plain, sizeof(plain));
        urdos_wipe(csa, sizeof(*csa));
        return URDOS_SW_SECURITY_SESSION_EXPIRED;
    }
    if (sc->depth >= URDOS_SC484_DEPTH ||
        (via != NULL && (via->endpoint != URDOS_SC484_ENDPOINT_PLATFORM || csa->endpoint != URDOS_SC484_ENDPOINT_APPLICATION))) {
        urdos_wipe(plain, sizeof(plain));
        transfer_drop(csa);
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    level = &sc->level[sc->depth];
    memset(level, 0, sizeof(*level));
    sw = urdos_card_random(card, level->random, sizeof(level->random));
    if (sw != URDOS_SW_OK) {
        urdos_wipe(plain, sizeof(plain));
        transfer_drop(csa);
        return sw;
    }
    /* "This transaction counter is incremented regardless of execution errors or aborted transactions" (clause 7.4). */
    csa->counter = counter;
    csa->done++;
    level->csa = index;
    level->command_len = (uint16_t)apdu;
    memcpy(level->command, &plain[2u * URDOS_SC484_NONCE + 1u + h], apdu);
    level->ready = true;
    urdos_wipe(plain, sizeof(plain));
    urdos_wipe(csa->blob, sizeof(csa->blob));
    csa->phase = URDOS_SC484_RUNNING;
    sc->depth++;
    return ongoing(card, csa, true);
}

/* A block of the command's blob (Table 11.32: '80', its length, the container's octets). */
static urdos_sw receive(urdos_card *card, uint8_t index, const urdos_command *cmd)
{
    urdos_sc484_csa *csa = &card->sc484.csa[index];
    const uint8_t *chunk;
    uint32_t length = 0u;
    uint16_t take;
    uint16_t i;
    size_t n;

    /* "The length of the TLV objects shall be coded one or two bytes" (page 133). */
    n = (cmd->data_len >= 2u) ? urdos_bertlv_length_parse(&cmd->data[1], cmd->data_len - 1u, &length) : 0u;
    if (n == 0u || n > 2u || cmd->data[0] != TAG_DATA) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (1u + n + length != cmd->data_len) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* "each of the APDUs, including the last one, shall contain the same fixed number of bytes of data" (clause 10.0). */
    if (length != csa->container) {
        return URDOS_SW_INCORRECT_DATA;
    }
    chunk = &cmd->data[1u + n];
    /* "Once P2 has reached zero the terminal shall not start sending more data in the same session as long as the UICC is producing response data." */
    if (csa->phase == URDOS_SC484_RUNNING || (csa->phase == URDOS_SC484_ANSWERING && csa->at < csa->total)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (csa->phase != URDOS_SC484_RECEIVING) {
        uint32_t value = 0u;
        size_t b = (length >= 2u) ? urdos_bertlv_length_parse(&chunk[1], length - 1u, &value) : 0u;
        uint32_t total = (uint32_t)(1u + b + value);

        transfer_drop(csa);
        /* The tag and length are only present in the first message (clause 10.1.3). */
        if (chunk[0] != TAG_BLOB || b == 0u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        /* "The session is aborted by the UICC if status words '6A 84' - Not enough memory space is returned." */
        if (total > URDOS_SC484_BLOB_MAX) {
            return URDOS_SW_NOT_ENOUGH_MEMORY;
        }
        /* P2: "Remaining data blocks from terminal to UICC" (Table 11.31). */
        if (cmd->p2 + 1u != (total + csa->container - 1u) / csa->container) {
            return URDOS_SW_INCORRECT_P1P2;
        }
        csa->total = (uint16_t)total;
        csa->phase = URDOS_SC484_RECEIVING;
    } else if (cmd->p2 + 1u == csa->left) {
        csa->previous = csa->at;
    } else if (cmd->p2 == csa->left) {
        /* The block before, again: it takes its place. */
        csa->at = csa->previous;
    } else {
        transfer_drop(csa);
        return URDOS_SW_INCORRECT_P1P2;
    }
    take = (uint16_t)(csa->total - csa->at);
    if (take > csa->container) {
        take = csa->container;
    }
    /* "the remaining bytes of the last TRANSACT DATA command data shall be padded with '00'" (clause 10.1.3). */
    for (i = take; i < csa->container; i++) {
        if (chunk[i] != 0x00u) {
            transfer_drop(csa);
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    memcpy(&csa->blob[csa->at], chunk, take);
    csa->at = (uint16_t)(csa->at + take);
    csa->left = cmd->p2;
    if (cmd->p2 != 0u) {
        /* "If the UICC successfully receives an encrypted block that is not the last block then the UICC may respond with ... '92 XX'". */
        return ongoing(card, csa, false);
    }
    if (csa->at != csa->total) {
        transfer_drop(csa);
        return URDOS_SW_INCORRECT_P1P2;
    }
    return open_blob(card, index);
}

/* A block of the response's blob, to a TRANSACT DATA with P1 b3 '0'. */
static urdos_sw send(urdos_card *card, uint8_t index, const urdos_command *cmd, urdos_response *resp)
{
    urdos_sc484_csa *csa = &card->sc484.csa[index];
    uint16_t le = (cmd->p3 == 0u) ? 256u : cmd->p3;
    uint16_t block = (uint16_t)(1u + urdos_bertlv_length_octets(csa->container) + csa->container);
    uint16_t from;
    uint16_t take;

    if (csa->phase != URDOS_SC484_ANSWERING) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    from = ((cmd->p1 & URDOS_SC484_TD_AGAIN) != 0u) ? csa->previous : csa->at;
    if (from >= csa->total) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* "the response data shall always be the same fixed number of bytes": an Le that differs is told it (clause 7.3.1.1.5.1). */
    if (le != block) {
        return URDOS_SW_REPEAT_WITH_LE(block);
    }
    take = (uint16_t)(csa->total - from);
    if (take > csa->container) {
        take = csa->container;
    }
    resp->buf[0] = TAG_DATA;
    resp->len = (uint16_t)(1u + urdos_bertlv_length_put(csa->container, &resp->buf[1]));
    memcpy(&resp->buf[resp->len], &csa->blob[from], take);
    memset(&resp->buf[resp->len + take], 0, (size_t)(csa->container - take));
    resp->len = (uint16_t)(resp->len + csa->container);
    csa->previous = from;
    csa->at = (uint16_t)(from + take);
    return ongoing(card, csa, csa->at < csa->total);
}

urdos_sw urdos_cmd_transact_data(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_sc484 *sc = &card->sc484;
    uint8_t session = URDOS_SC484_TD_SESSION(cmd->p1);
    int index = session_csa(sc, session);

    if (!urdos_card_has_files(card)) {
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    if (index < 0) {
        return ((sc->expired & (1u << session)) != 0u) ? URDOS_SW_SECURITY_SESSION_EXPIRED : URDOS_SW_INCORRECT_P1P2;
    }
    /* The session is the channel's that Start Secure Channel secured (TS 102 221 v18.4 clause 11.1.20.5.1). */
    if (sc->csa[index].channel != card->channel) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if ((cmd->p1 & URDOS_SC484_TD_ABORT) != 0u) {
        /* "Upon session abort by the terminal, the Connection SA remains open and all data related to the current transaction are lost." */
        if (cmd->data_len != 0u) {
            return URDOS_SW_WRONG_LENGTH;
        }
        transfer_drop(&sc->csa[index]);
        return URDOS_SW_OK;
    }
    if ((cmd->p1 & URDOS_SC484_TD_DATA) != 0u) {
        return receive(card, (uint8_t)index, cmd);
    }
    /* "If P2 is different from 0 then the APDU shall contain data." */
    if (cmd->p2 != 0u) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    return send(card, (uint8_t)index, cmd, resp);
}

/* ---- the APDUs in hand (card.c runs them) ---- */

size_t urdos_sc484_next(urdos_card *card, uint8_t *command, size_t cap)
{
    urdos_sc484 *sc = &card->sc484;
    urdos_sc484_level *top;

    if (sc->depth == 0u) {
        return 0u;
    }
    top = &sc->level[sc->depth - 1u];
    if (!top->ready || top->command_len > cap) {
        return 0u;
    }
    memcpy(command, top->command, top->command_len);
    top->ready = false;
    sc->running = (uint8_t)(sc->depth - 1u);
    return top->command_len;
}

/* The class of GET RESPONSE on the logical channel of a command's class (TS 102 221 v18.4 Tables 10.3 and 10.4a). */
static uint8_t get_response_class(uint8_t cla)
{
    return ((cla & 0x40u) != 0u) ? (uint8_t)(0x40u | (cla & 0x0Fu)) : (uint8_t)(cla & 0x03u);
}

/*
 * The response of a level sealed (Table 10.4: nonce, counter, '83' and the R-APDU, padding, checksum) and encrypted into
 * its Connection SA's blob, which TRANSACT DATA then hands out. The counter is the last one plus one: "The same
 * transaction counter shall be used for both directions of communication" (clause 7.4).
 */
static void seal(urdos_card *card, urdos_sc484_level *level, const uint8_t *response, size_t len)
{
    urdos_sc484_csa *csa = &card->sc484.csa[level->csa];
    uint8_t plain[URDOS_SC484_BLOB_MAX];
    size_t ln = urdos_bertlv_length_octets((uint32_t)len);
    size_t base = 2u * URDOS_SC484_NONCE + 1u + ln + len + URDOS_SC484_CHECKSUM;
    size_t pad = (URDOS_AES_BLOCK - base % URDOS_AES_BLOCK) % URDOS_AES_BLOCK;
    size_t body = base + pad;
    size_t at = 0u;
    size_t h;
    bool ok;

    memcpy(plain, level->random, URDOS_SC484_NONCE);
    at += URDOS_SC484_NONCE;
    put64(&plain[at], csa->counter + 1u);
    at += URDOS_SC484_NONCE;
    plain[at++] = TAG_RESPONSE;
    at += urdos_bertlv_length_put((uint32_t)len, &plain[at]);
    memcpy(&plain[at], response, len);
    at += len;
    /* "non deterministic padding data", up to the block size of AES with the checksum. */
    memcpy(&plain[at], &level->random[URDOS_SC484_NONCE], pad);
    at += pad;
    h = 1u + urdos_bertlv_length_octets((uint32_t)body);
    ok = h + body <= sizeof(csa->blob) && urdos_sc484_checksum(csa->uim, csa->kid, plain, at, &plain[at]);
    if (ok) {
        csa->blob[0] = TAG_BLOB;
        (void)urdos_bertlv_length_put((uint32_t)body, &csa->blob[1]);
        ok = urdos_aes_cbc(csa->kic, URDOS_SC484_KEY_LEN, false, plain, body, &csa->blob[h]);
    }
    urdos_wipe(plain, sizeof(plain));
    csa->counter++;
    csa->total = ok ? (uint16_t)(h + body) : 0u;
    csa->at = 0u;
    csa->previous = 0u;
    csa->phase = ok ? URDOS_SC484_ANSWERING : URDOS_SC484_IDLE;
}

void urdos_sc484_answer(urdos_card *card, const uint8_t *response, size_t len)
{
    urdos_sc484 *sc = &card->sc484;
    uint8_t status[2];
    uint8_t l = sc->running;
    unsigned guard;

    sc->running = URDOS_SC484_DEPTH;
    /* The command pushed a level of its own: its answer is that level's, when it ends. */
    if (l >= sc->depth || sc->depth > l + 1u) {
        return;
    }
    for (guard = 0u; guard < URDOS_SC484_DEPTH; guard++) {
        urdos_sc484_level *level = &sc->level[l];
        urdos_sw sw = (len >= 2u) ? (urdos_sw)(((unsigned)response[len - 2u] << 8) | response[len - 1u]) : URDOS_SW_TECHNICAL_PROBLEM;
        uint8_t sw1 = (uint8_t)(sw >> 8);
        bool case4 = level->command_len >= 6u && level->command[4] != 0u && level->command_len == 6u + level->command[4];
        urdos_sw done;

        if (len < 2u) {
            status[0] = 0x6Fu;
            status[1] = 0x00u;
            response = status;
            len = 2u;
        }
        /*
         * An APDU is answered whole, its data with its status (TS 102 484 v11.2 clause 10.0: "C-APDUs and R-APDUs"): what
         * T = 0 leaves to the transport is done here, clause 7.3.1.1.5 of TS 102 221 v18.4: '61 XX' is GET RESPONSE,
         * '6C XX' the command again with that Le, and a case 4 command's warning brings its data by GET RESPONSE.
         */
        if (sw1 == 0x61u || (case4 && len == 2u && level->warning == 0u && (sw1 == 0x62u || sw1 == 0x63u))) {
            if (sw1 != 0x61u) {
                level->warning = sw;
            }
            level->command[0] = get_response_class(level->command[0]);
            level->command[1] = urdos_ins_rows[URDOS_CMD_GET_RESPONSE].ins;
            level->command[2] = 0x00u;
            level->command[3] = 0x00u;
            level->command[4] = (sw1 == 0x61u) ? (uint8_t)sw : 0x00u;
            level->command_len = 5u;
            level->ready = true;
            return;
        }
        if (sw1 == 0x6Cu && level->command_len >= 5u) {
            level->command[level->command_len - 1u] = (uint8_t)sw;
            level->ready = true;
            return;
        }
        /* The case 4 command's warning goes out with the data its GET RESPONSE brought (clause 7.3.1.1.5.2). */
        if (level->warning != 0u && sw == URDOS_SW_OK && len > 2u) {
            sw = level->warning;
        }
        /*
         * TS 102 484 v11.2 clause 10.0: in an application's channel the status words of the R-APDU "are only destined for
         * the receiving terminal applications ... status words 91 XX are meaningless as status words in an encrypted
         * R-APDU": the pending proactive command is the physical interface's, which '92 XX' b4 tells (Table 11.33). The
         * platform's and the CAT's channels carry the proactive session (TS 102 221 v18.4 clause 8.9; clause 9.2).
         */
        if (sc->csa[level->csa].endpoint == URDOS_SC484_ENDPOINT_APPLICATION) {
            sw = (sw1 == 0x91u) ? URDOS_SW_OK
                 : (sw == URDOS_SW_WARN_MORE_DATA_PROACTIVE) ? URDOS_SW_WARN_MORE_DATA
                 : (sw == URDOS_SW_WARN_MORE_EXPECTED_PROACTIVE) ? URDOS_SW_WARN_MORE_EXPECTED
                                                                : sw;
        }
        {
            uint8_t whole[URDOS_RESPONSE_MAX + 2u];

            memcpy(whole, response, len - 2u);
            whole[len - 2u] = (uint8_t)(sw >> 8);
            whole[len - 1u] = (uint8_t)sw;
            seal(card, level, whole, len);
            urdos_wipe(whole, sizeof(whole));
        }
        done = (sc->csa[level->csa].phase == URDOS_SC484_ANSWERING) ? ongoing(card, &sc->csa[level->csa], true) : URDOS_SW_TECHNICAL_PROBLEM;
        urdos_wipe(level, sizeof(*level));
        sc->depth = l;
        if (l == 0u) {
            sc->finished = true;
            sc->final_sw = done;
            return;
        }
        /* The TRANSACT DATA of this level was the command of the level below: its status is that command's answer. */
        status[0] = (uint8_t)(done >> 8);
        status[1] = (uint8_t)done;
        response = status;
        len = 2u;
        l = (uint8_t)(l - 1u);
    }
}

size_t urdos_sc484_finish(urdos_card *card, uint8_t *out, size_t cap)
{
    urdos_sc484 *sc = &card->sc484;
    urdos_sw sw;
    uint8_t l;

    if (!sc->finished && sc->depth == 0u) {
        return 0u;
    }
    if (sc->finished) {
        sw = sc->final_sw;
    } else {
        /* The steps ran out with APDUs in hand: they are dropped, none of their responses goes out. */
        for (l = 0u; l < sc->depth; l++) {
            transfer_drop(&sc->csa[sc->level[l].csa]);
            urdos_wipe(&sc->level[l], sizeof(sc->level[l]));
        }
        sw = URDOS_SW_TECHNICAL_PROBLEM;
    }
    sc->depth = 0u;
    sc->running = URDOS_SC484_DEPTH;
    sc->finished = false;
    if (cap < 2u) {
        return 0u;
    }
    out[0] = (uint8_t)(sw >> 8);
    out[1] = (uint8_t)sw;
    return 2u;
}
