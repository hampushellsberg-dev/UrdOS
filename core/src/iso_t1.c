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
 * UrdOS: the card's side of T = 1 (urdos/iso_t1.h). ETSI TS 102 221 v18.4 clause 7.2.3 (pages 42 to 49: the block
 * frame of Tables 7.3 to 7.9, error free operation, error handling, chaining) and clause 7.3.2 (pages 54 and 55: the
 * APDU in the INF of I-blocks).
 */
#include "urdos/iso_t1.h"

#include <string.h>

#include "urdos/cla.h"
#include "urdos/lsi.h"
#include "urdos/sw.h"
#include "urdos/wipe.h"

enum {
    T1_CHAIN_NONE = 0,
    T1_CHAIN_IN,  /* the terminal sends a C-APDU in chained I-blocks; the card acknowledges each with an R-block */
    T1_CHAIN_OUT  /* the card sends an R-APDU in chained I-blocks; the terminal acknowledges each with an R-block */
};

/* Table 7.7: bits b4 to b1 of an R-block. */
#define R_OK 0x00u
#define R_EDC 0x01u   /* "EDC and/or parity error" */
#define R_OTHER 0x02u /* "Other errors" */
/* Table 7.9: bits b5 to b1 of an S-block; b6, a response. */
#define S_RESYNCH 0x00u
#define S_IFS 0x01u
#define S_ABORT 0x02u
#define S_WTX 0x03u
#define S_RESPONSE 0x20u
/* Clause 7.2.3.2.1.3: "the value 'FF' is RFU". */
#define LEN_RFU 0xFFu
#define GET_RESPONSE_INS 0xC0u

uint8_t urdos_t1_lrc(const uint8_t *octets, size_t len)
{
    uint8_t x = 0u;
    size_t i;

    for (i = 0u; i < len; i++) {
        x ^= octets[i];
    }
    return x;
}

bool urdos_t1_start(urdos_t1 *t1, struct urdos_card *card, struct urdos_lsi *lsi, uint8_t *apdu, size_t apdu_cap, uint8_t *response,
                    size_t response_cap)
{
    memset(t1, 0, sizeof(*t1));
    if (card == NULL || apdu == NULL || response == NULL || apdu_cap < URDOS_COMMAND_MAX || response_cap < URDOS_RESPONSE_MAX + 2u) {
        return false;
    }
    t1->card = card;
    t1->lsi = lsi;
    t1->apdu = apdu;
    t1->apdu_cap = apdu_cap;
    t1->response = response;
    t1->response_cap = response_cap;
    /* Clause 7.2.3.3: "The first I-block of each sender shall use N(S) = 0"; clause 7.2.3.1.1: IFSD 32 by default. */
    t1->ifsd = URDOS_T1_IFSD_DEFAULT;
    if (lsi != NULL) {
        lsi->t1 = true;
    }
    return true;
}

bool urdos_t1_ready(const urdos_t1 *t1)
{
    return t1->ready;
}

bool urdos_t1_running(const urdos_t1 *t1)
{
    return t1->running;
}

bool urdos_t1_between(const urdos_t1 *t1)
{
    return t1->rx_len == 0u && t1->chain == T1_CHAIN_NONE && !t1->ready && !t1->held && t1->wtx == 0u;
}

/* The NAD of the card's blocks on an LSI: '00' unless the NAD names LSIs (Table 7.4a, NOTE 2). */
static uint8_t nad_on(const urdos_t1 *t1, uint8_t lsi_number)
{
    return (t1->lsi != NULL && t1->lsi->nad) ? urdos_lsi_nad_of(lsi_number) : 0x00u;
}

/* A block of the card into send. */
static size_t frame(uint8_t nad, uint8_t pcb, const uint8_t *inf, uint8_t len, uint8_t *send)
{
    size_t n = 0u;

    send[n++] = nad;
    send[n++] = pcb;
    send[n++] = len;
    if (len > 0u) {
        memcpy(&send[n], inf, len);
        n += len;
    }
    send[n] = urdos_t1_lrc(send, n);
    return n + 1u;
}

/* The same, kept as the last one sent. */
static size_t emit(urdos_t1 *t1, uint8_t nad, uint8_t pcb, const uint8_t *inf, uint8_t len, uint8_t *send)
{
    size_t n = frame(nad, pcb, inf, len, send);

    memcpy(t1->last, send, n);
    t1->last_len = (uint16_t)n;
    t1->last_i = (pcb & 0x80u) == 0u;
    return n;
}

/* R(N(R)) with N(R) the N(S) of the I-block the card expects (Table 7.6). */
static size_t r_block(urdos_t1 *t1, uint8_t code, uint8_t *send)
{
    return emit(t1, nad_on(t1, t1->lsi_of_apdu), (uint8_t)(0x80u | (uint8_t)(t1->nr << 4) | code), NULL, 0u, send);
}

static size_t again(urdos_t1 *t1, uint8_t *send)
{
    memcpy(send, t1->last, t1->last_len);
    return t1->last_len;
}

/* The next I-block of the R-APDU (clause 7.2.3.5.1: "When the UICC is the sender, all I-blocks of a chain shall have LEN <= IFSD"). */
static size_t next_i(urdos_t1 *t1, uint8_t *send)
{
    size_t left = t1->resp_len - t1->resp_off;
    uint8_t chunk = (uint8_t)((left > t1->ifsd) ? t1->ifsd : left);
    bool more = left > chunk;
    size_t n = emit(t1, nad_on(t1, t1->lsi_of_apdu), (uint8_t)((uint8_t)(t1->ns << 6) | (more ? 0x20u : 0x00u)), &t1->response[t1->resp_off],
                    chunk, send);

    t1->ns ^= 1u;
    t1->resp_off += chunk;
    t1->chain = more ? (uint8_t)T1_CHAIN_OUT : (uint8_t)T1_CHAIN_NONE;
    return n;
}

static void drop_response(urdos_t1 *t1)
{
    urdos_wipe(t1->response, t1->resp_len);
    t1->resp_len = 0u;
    t1->resp_off = 0u;
}

static void drop_command(urdos_t1 *t1)
{
    urdos_wipe(t1->apdu, (t1->apdu_len < t1->apdu_cap) ? t1->apdu_len : t1->apdu_cap);
    t1->apdu_len = 0u;
    t1->overrun = false;
}

/* The command whole: run, and the first block of its R-APDU (held while an S(WTX request) has no response yet). */
static size_t run_now(urdos_t1 *t1, uint8_t *send)
{
    uint8_t number = (t1->lsi != NULL && t1->lsi->nad) ? t1->lsi_of_apdu : URDOS_LSI_SELECTED;
    size_t n;

    t1->running = true;
    if (t1->overrun) {
        /* Longer than the card's memory for one APDU: "wrong length", as the applet runtime answers what it does not support. */
        n = 0u;
    } else {
        n = urdos_t1_apdu(t1->card, t1->lsi, number, t1->apdu, t1->apdu_len, t1->response, t1->response_cap);
    }
    t1->running = false;
    if (n < 2u) {
        urdos_sw sw = t1->overrun ? URDOS_SW_WRONG_LENGTH : URDOS_SW_TECHNICAL_PROBLEM;

        t1->response[0] = (uint8_t)(sw >> 8);
        t1->response[1] = (uint8_t)(sw & 0xFFu);
        n = 2u;
    }
    t1->done = true;
    t1->done_len = t1->overrun ? 0u : t1->apdu_len;
    t1->apdu_len = 0u;
    t1->overrun = false;
    t1->resp_len = n;
    t1->resp_off = 0u;
    n = next_i(t1, send);
    if (t1->wtx != 0u) {
        /* The block is made and kept in `last`; it goes when the S(WTX response) is taken. */
        t1->held = true;
        return 0u;
    }
    return n;
}

size_t urdos_t1_run(urdos_t1 *t1, uint8_t *send, size_t cap)
{
    if (!t1->ready || cap < URDOS_T1_BLOCK_MAX) {
        return 0u;
    }
    t1->ready = false;
    return run_now(t1, send);
}

size_t urdos_t1_wtx(urdos_t1 *t1, uint8_t multiplier, uint8_t *send, size_t cap)
{
    if ((!t1->running && !t1->ready) || multiplier == 0u || t1->wtx != 0u || cap < URDOS_T1_BLOCK_MAX) {
        return 0u;
    }
    t1->wtx = multiplier;
    /* Clause 7.2.3.3: "S(WTX ...) blocks shall be exchanged on the same LSI as the previously received block". */
    return emit(t1, nad_on(t1, t1->lsi_of_apdu), (uint8_t)(0xC0u | S_WTX), &multiplier, 1u, send);
}

/* An invalid block (clause 7.2.3.4.0): the R-block that asks for the I-block expected, R(0) when it is the first block. */
static size_t invalid(urdos_t1 *t1, uint8_t code, uint8_t *send)
{
    /* While an S(WTX request) waits: "the received response is not an S(... response), the S(... request) shall be resent". */
    if (t1->wtx != 0u && !t1->held) {
        return again(t1, send);
    }
    if (t1->held) {
        /* The response block waits in `last` for the S(WTX response): the request goes again, not kept over it. */
        uint8_t m = t1->wtx;

        return frame(nad_on(t1, t1->lsi_of_apdu), (uint8_t)(0xC0u | S_WTX), &m, 1u, send);
    }
    return r_block(t1, code, send);
}

static size_t s_block(urdos_t1 *t1, uint8_t pcb, uint8_t number, uint8_t len, uint8_t *send)
{
    uint8_t code = pcb & 0x1Fu;
    const uint8_t *inf = &t1->rx[3];

    if ((pcb & S_RESPONSE) != 0u) {
        /* The one response the card waits for is S(WTX response), with the multiplier it asked (clause 7.2.3.3). */
        if (code != S_WTX || t1->wtx == 0u || len != 1u || inf[0] != t1->wtx) {
            return invalid(t1, R_OTHER, send);
        }
        t1->wtx = 0u;
        if (t1->held) {
            /* The held block: the response's first I-block, made when the command ended. */
            t1->held = false;
            return again(t1, send);
        }
        return 0u;
    }
    /* A request. While a response is owed for a command, only S(WTX response) is expected. */
    if (t1->ready || t1->held || t1->wtx != 0u) {
        return invalid(t1, R_OTHER, send);
    }
    switch (code) {
    case S_RESYNCH:
        /* "S(RESYNCH ...) blocks shall be exchanged on LSI 0" (clause 7.2.3.4.0); INF absent (Table 7.10). */
        if (len != 0u || number != 0u) {
            return invalid(t1, R_OTHER, send);
        }
        /* "Resynchronisation affects sequence numbers Ns and Nr": both 0 again, whatever was under way dropped. */
        t1->ns = 0u;
        t1->nr = 0u;
        t1->chain = T1_CHAIN_NONE;
        drop_command(t1);
        drop_response(t1);
        t1->lsi_of_apdu = 0u;
        (void)emit(t1, nad_on(t1, 0u), (uint8_t)(0xC0u | S_RESPONSE | S_RESYNCH), NULL, 0u, send);
        /* The response is no I-block to send again. */
        t1->last_i = false;
        return t1->last_len;
    case S_IFS:
        /*
         * "INF shall be present (single byte) to adjust IFS"; IFSD at most 254 (clause 7.2.3.1.1), so '00' and 'FF' are
         * refused with an R-block of "other errors" (TS 102 230-2 v17.5 clause 6.5.2.3.1.2.3 step 9); on LSI 0 (clause 7.2.3.3).
         */
        if (len != 1u || inf[0] == 0u || inf[0] > URDOS_T1_INF_MAX || number != 0u) {
            return invalid(t1, R_OTHER, send);
        }
        t1->ifsd = inf[0];
        {
            uint8_t value = inf[0];
            bool keep_i = t1->last_i;
            uint8_t last[URDOS_T1_BLOCK_MAX];
            uint16_t last_len = t1->last_len;
            size_t n;

            /* The S(IFS response) goes out, and an R-block asking again still gets the last I-block (clause 7.2.3.4.2). */
            memcpy(last, t1->last, last_len);
            n = emit(t1, nad_on(t1, 0u), (uint8_t)(0xC0u | S_RESPONSE | S_IFS), &value, 1u, send);
            if (keep_i) {
                memcpy(t1->last, last, last_len);
                t1->last_len = last_len;
                t1->last_i = true;
            }
            return n;
        }
    case S_ABORT:
        /* "To abort a chain an S(ABORT request) can be sent by either the sender or the receiver" (clause 7.2.3.5.0). */
        if (len != 0u || (t1->lsi != NULL && t1->lsi->nad && t1->chain != T1_CHAIN_NONE && number != t1->lsi_of_apdu)) {
            return invalid(t1, R_OTHER, send);
        }
        if (t1->chain == T1_CHAIN_IN) {
            /* The chained C-APDU is dropped: what the terminal sent of it does not count, and N(R) stays as it was acknowledged. */
            drop_command(t1);
        } else if (t1->chain == T1_CHAIN_OUT) {
            drop_response(t1);
        }
        t1->chain = T1_CHAIN_NONE;
        (void)emit(t1, nad_on(t1, number), (uint8_t)(0xC0u | S_RESPONSE | S_ABORT), NULL, 0u, send);
        t1->last_i = false;
        return t1->last_len;
    default:
        /* S(WTX request) is the UICC's to send; '4', error on VPP state, "Not used"; the others RFU. */
        return invalid(t1, R_OTHER, send);
    }
}

static size_t i_block(urdos_t1 *t1, uint8_t pcb, uint8_t number, uint8_t len, uint8_t *send)
{
    uint8_t ns = (uint8_t)((pcb >> 6) & 1u);
    bool more = (pcb & 0x20u) != 0u;

    /* Table 7.5: b5 to b1 RFU. While the card sends a chain the terminal answers with R-blocks; while it owes a response, with none. */
    if ((pcb & 0x1Fu) != 0u || t1->chain == T1_CHAIN_OUT || t1->ready || t1->held || t1->wtx != 0u) {
        return invalid(t1, R_OTHER, send);
    }
    /* Not the N(S) expected: invalid, the R-block asks for the one expected (clause 7.2.3.4.2). */
    if (ns != t1->nr) {
        return invalid(t1, R_OTHER, send);
    }
    /* "When the UICC is the receiver and receives block with LEN > IFSC, the block shall be rejected" with '2' (clause 7.2.3.5.1). */
    if (len > URDOS_T1_IFSC) {
        return invalid(t1, R_OTHER, send);
    }
    /* "all I-blocks and R-blocks related to the transfer of one APDU shall be sent on the same LSI" (clause 7.2.3.3). */
    if (t1->chain == T1_CHAIN_IN && t1->lsi != NULL && t1->lsi->nad && number != t1->lsi_of_apdu) {
        return invalid(t1, R_OTHER, send);
    }
    if (t1->chain == T1_CHAIN_NONE) {
        /* A new APDU: the response of the one before is no longer asked for again. */
        drop_response(t1);
        t1->lsi_of_apdu = (t1->lsi != NULL && t1->lsi->nad) ? number : 0u;
    }
    if (!t1->overrun && t1->apdu_len + len <= t1->apdu_cap) {
        memcpy(&t1->apdu[t1->apdu_len], &t1->rx[3], len);
        t1->apdu_len += len;
    } else {
        /* Taken and dropped: the chain goes on, and the answer at its end is '67 00'. */
        t1->overrun = true;
    }
    t1->nr ^= 1u;
    if (more) {
        /* "When a receiver receives a more-data I-block, an R(N(R)) shall be sent. N(R) = N(S) of the expected I-block." */
        t1->chain = T1_CHAIN_IN;
        return r_block(t1, R_OK, send);
    }
    t1->chain = T1_CHAIN_NONE;
    if (t1->hold_commands) {
        t1->ready = true;
        return 0u;
    }
    return run_now(t1, send);
}

static size_t r_in(urdos_t1 *t1, uint8_t pcb, uint8_t len, uint8_t *send)
{
    uint8_t nr = (uint8_t)((pcb >> 4) & 1u);
    uint8_t code = pcb & 0x0Fu;

    /* Table 7.6: b6 is '0'; Table 7.7: '0', '1' and '2', the others RFU; Table 7.10: no INF. */
    if ((pcb & 0x20u) != 0u || code > R_OTHER || len != 0u || t1->ready || t1->held || t1->wtx != 0u) {
        return invalid(t1, R_OTHER, send);
    }
    if (t1->chain == T1_CHAIN_OUT) {
        /* N(R) the N(S) of the next block: the last one arrived, the next goes; else the last one again (clause 7.2.3.4.2). */
        if (nr == t1->ns && code == R_OK) {
            return next_i(t1, send);
        }
        return again(t1, send);
    }
    if (t1->chain == T1_CHAIN_IN) {
        /* The terminal asks again for the card's acknowledgement of its last I-block. */
        return again(t1, send);
    }
    /*
     * Between APDUs an R-block asks for the last I-block again (TS 102 230-2 v17.5 clauses 6.5.2.3.4.1.3 steps 3 to 6 and
     * 6.5.2.3.4.2.1.3 steps 3 to 6); before any, the card's own R-block, R(0) at the start (clause 7.2.3.4.1).
     */
    if (t1->last_len > 0u && t1->last_i) {
        return again(t1, send);
    }
    return r_block(t1, R_OK, send);
}

/* A whole block in rx: what the card sends back. */
static size_t block(urdos_t1 *t1, uint8_t *send)
{
    uint8_t nad = t1->rx[0];
    uint8_t pcb = t1->rx[1];
    uint8_t len = t1->rx[2];
    uint8_t number = 0u;

    /* EDC and parity first: "R-block ... '1' - EDC and/or parity error" (Table 7.7; TS 102 230-2 v17.5 clause 6.5.2.3.2.4.3 step 4). */
    if (t1->rx_parity || t1->rx_xor != 0u) {
        return invalid(t1, R_EDC, send);
    }
    if (len == LEN_RFU) {
        return invalid(t1, R_OTHER, send);
    }
    /* The NAD: '00' without LSIs named by it, else an LSI of the session (clauses 7.2.3.2.1.1 and 7.2.3.4.2). */
    if (!urdos_lsi_nad_valid(t1->lsi, nad)) {
        return invalid(t1, R_OTHER, send);
    }
    if (t1->lsi != NULL && t1->lsi->nad) {
        number = urdos_lsi_of_nad(nad);
    }
    if ((pcb & 0x80u) == 0u) {
        return i_block(t1, pcb, number, len, send);
    }
    if ((pcb & 0x40u) == 0u) {
        return r_in(t1, pcb, len, send);
    }
    t1->s_lsi = number;
    return s_block(t1, pcb, number, len, send);
}

static void rx_clear(urdos_t1 *t1)
{
    t1->rx_len = 0u;
    t1->rx_need = 0u;
    t1->rx_xor = 0u;
    t1->rx_parity = false;
}

size_t urdos_t1_take(urdos_t1 *t1, uint8_t octet, bool parity_error, uint8_t *send, size_t cap)
{
    size_t n;

    t1->done = false;
    if (cap < URDOS_T1_BLOCK_MAX || t1->card == NULL) {
        return 0u;
    }
    /* What does not fit (a LEN of 'FF', RFU) is counted and checked, not kept: the block is invalid all the same. */
    if (t1->rx_len < URDOS_T1_BLOCK_MAX) {
        t1->rx[t1->rx_len] = octet;
    }
    t1->rx_len++;
    t1->rx_xor ^= octet;
    t1->rx_parity = t1->rx_parity || parity_error;
    if (t1->rx_len == 3u) {
        /* Prologue, LEN octets of INF, the EDC (Table 7.3). */
        t1->rx_need = (uint16_t)(4u + t1->rx[2]);
    }
    if (t1->rx_len < 3u || t1->rx_len < t1->rx_need) {
        return 0u;
    }
    n = block(t1, send);
    rx_clear(t1);
    return n;
}

size_t urdos_t1_cut(urdos_t1 *t1, uint8_t *send, size_t cap)
{
    bool parity;

    if (cap < URDOS_T1_BLOCK_MAX || t1->rx_len == 0u) {
        return 0u;
    }
    parity = t1->rx_parity;
    rx_clear(t1);
    return invalid(t1, parity ? R_EDC : R_OTHER, send);
}

/* ---- The APDU in the INF: TS 102 221 v18.4 clause 7.3.2 over the card's answer at APDU level. ---- */

typedef struct {
    bool le;       /* the C-APDU has Le: case 2 or 4 */
    bool extended; /* its lengths are extended (the runtime's extended form: a three-octet Lc; a Le of two octets after it) */
    uint32_t ne;   /* the most it asks for: Le, '00' 256, an extended '0000' 65536 */
} t1_case_form;

/*
 * Table 10.2 (page 79) gives the four cases of a short C-APDU; the extended forms are those the applet runtime takes
 * ('00' and two octets of Lc at offset 4), with Le of two octets ('00 00' for the most),
 * three for a case 2 with no Lc. A form that is none of them has no Le: the card answers it '67 00'.
 */
static t1_case_form case_of(const uint8_t *a, size_t len)
{
    t1_case_form c = { false, false, 0u };
    uint32_t lc;
    uint32_t le;

    if (len <= 4u) {
        return c;
    }
    if (len == 5u) {
        c.le = true;
        c.ne = (a[4] != 0u) ? a[4] : 256u;
        return c;
    }
    if (a[4] != 0u) {
        lc = a[4];
        if (len == 6u + lc) {
            c.le = true;
            c.ne = (a[len - 1u] != 0u) ? a[len - 1u] : 256u;
        }
        return c;
    }
    c.extended = true;
    if (len == 7u) {
        le = ((uint32_t)a[5] << 8) | a[6];
        c.le = true;
        c.ne = (le != 0u) ? le : 65536u;
        return c;
    }
    lc = ((uint32_t)a[5] << 8) | a[6];
    if (lc != 0u && len == 9u + lc) {
        le = ((uint32_t)a[len - 2u] << 8) | a[len - 1u];
        c.le = true;
        c.ne = (le != 0u) ? le : 65536u;
    }
    return c;
}

static size_t run_apdu(struct urdos_card *card, struct urdos_lsi *lsi, uint8_t number, const uint8_t *apdu, size_t len, uint8_t *out, size_t cap)
{
    return (lsi != NULL) ? urdos_lsi_apdu(lsi, number, apdu, len, out, cap) : urdos_card_apdu(card, apdu, len, out, cap);
}

static bool waiting(const struct urdos_card *card, const struct urdos_lsi *lsi, uint8_t channel)
{
    if (lsi != NULL) {
        return urdos_lsi_waiting(lsi, channel);
    }
    return card->pending_channel == channel &&
           (card->pending_len > card->pending_off || card->pending_more_len > 0u || card->pending_again != NULL);
}

/* GET RESPONSE on the command's channel: CLA '0X' for 0 to 3 (Table 10.3), '01x0 xxxx' with the number less four (Table 10.4a). */
static size_t get_response(struct urdos_card *card, struct urdos_lsi *lsi, uint8_t number, uint8_t channel, uint16_t le, uint8_t *out, size_t cap)
{
    uint8_t header[5];

    header[0] = (channel < 4u) ? channel : (uint8_t)(0x40u | (uint8_t)(channel - 4u));
    header[1] = GET_RESPONSE_INS;
    header[2] = 0u;
    header[3] = 0u;
    header[4] = (uint8_t)(le & 0xFFu); /* 256 is '00' (clause 10.1.6) */
    return run_apdu(card, lsi, number, header, sizeof(header), out, cap);
}

/* Clause 7.3.2.0: data goes with "a warning ('62XX' or '63XX'), an application condition ('9XXX') or ... '9000'". */
static bool with_data(uint16_t sw)
{
    uint8_t sw1 = (uint8_t)(sw >> 8);

    return sw1 == 0x62u || sw1 == 0x63u || (sw1 & 0xF0u) == 0x90u;
}

/* The pieces of a long response dropped for its final status: one per 256 octets, more than any the card makes. */
#define DRAIN_MAX 512u

size_t urdos_t1_apdu(struct urdos_card *card, struct urdos_lsi *lsi, uint8_t lsi_number, const uint8_t *apdu, size_t apdu_len, uint8_t *out,
                     size_t out_cap)
{
    t1_case_form c;
    urdos_cla cla;
    size_t got;
    size_t data;
    uint16_t sw;
    uint16_t kept = 0u;
    unsigned round;

    if (card == NULL || apdu == NULL || out_cap < URDOS_RESPONSE_MAX + 2u) {
        return 0u;
    }
    got = run_apdu(card, lsi, lsi_number, apdu, apdu_len, out, out_cap);
    if (got < 2u || apdu_len < 4u) {
        return got;
    }
    c = case_of(apdu, apdu_len);
    cla = urdos_cla_decode(apdu[0]);
    if (cla.group == URDOS_CLA_GROUP_NONE) {
        return got;
    }
    /*
     * What T = 0's procedure leaves to the terminal's transport layer (clause 7.3.1.1.4 step 4, clause 7.3.1.1.5) is done
     * here: '61 XX' and '6C XX' fetch the data waiting with GET RESPONSE; a warning or an application status with data
     * waiting (a case 4 command, step 4 b) fetches it and goes out with it (Annex C, C.1.7). The card is both ends of
     * this: no terminal sees these GET RESPONSEs, and the data is not made twice.
     */
    for (round = 0u; round < 3u && got == 2u; round++) {
        uint8_t sw1 = out[0];
        uint8_t sw2 = out[1];
        uint16_t le;

        sw = (uint16_t)((sw1 << 8) | sw2);
        if (sw1 == 0x61u || sw1 == 0x6Cu) {
            le = (sw2 != 0u) ? sw2 : 256u;
        } else if (kept == 0u && sw != URDOS_SW_OK && with_data(sw) && waiting(card, lsi, cla.channel)) {
            kept = sw;
            le = 256u;
        } else {
            break;
        }
        if (c.le && !c.extended && c.ne < le) {
            le = (uint16_t)c.ne;
        }
        got = get_response(card, lsi, lsi_number, cla.channel, le, out, out_cap);
    }
    if (got < 2u) {
        return got;
    }
    data = got - 2u;
    sw = (uint16_t)((out[data] << 8) | out[data + 1u]);
    /*
     * No Le (case 1 or 3), or a short Le below 256 with data left over: the terminal wants none of it, or no more of it
     * (TS 102 230-2 v17.5 clause 6.9.1.7.6 steps 6 and 10: no data with an empty Le; Le '01' gives one octet and '90 00').
     * What is left is fetched and dropped for the command's final status ('91 XX' among them). A Le of '00' keeps '61 XX':
     * the ISO/IEC 7816-4 chain of a response over 256 octets that SGP.22 v2.7 clause 5.7.2 names.
     */
    if ((!c.le || (!c.extended && c.ne < 256u)) && (sw >> 8) == 0x61u) {
        uint8_t scratch[URDOS_RESPONSE_MAX + 2u];

        for (round = 0u; round < DRAIN_MAX && (sw >> 8) == 0x61u; round++) {
            size_t g = get_response(card, lsi, lsi_number, cla.channel, ((sw & 0xFFu) != 0u) ? (uint16_t)(sw & 0xFFu) : 256u, scratch,
                                    sizeof(scratch));

            if (g < 2u) {
                sw = URDOS_SW_TECHNICAL_PROBLEM;
                break;
            }
            sw = (uint16_t)((scratch[g - 2u] << 8) | scratch[g - 1u]);
        }
        urdos_wipe(scratch, sizeof(scratch));
        if ((sw >> 8) == 0x61u) {
            sw = URDOS_SW_TECHNICAL_PROBLEM;
        }
    }
    if (kept != 0u && (sw == URDOS_SW_OK || (sw >> 8) == 0x91u)) {
        sw = kept;
    }
    if (!c.le) {
        urdos_wipe(out, data);
        data = 0u;
    } else if (data > c.ne) {
        urdos_wipe(&out[c.ne], data - c.ne);
        data = c.ne;
    }
    /* "No data shall be returned with any other status" (clause 7.3.2.0), the chain's '61 XX' of a Le '00' apart. */
    if (!with_data(sw) && (sw >> 8) != 0x61u) {
        urdos_wipe(out, data);
        data = 0u;
    }
    out[data] = (uint8_t)(sw >> 8);
    out[data + 1u] = (uint8_t)(sw & 0xFFu);
    return data + 2u;
}
