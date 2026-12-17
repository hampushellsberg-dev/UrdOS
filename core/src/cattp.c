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
 * UrdOS: CAT_TP (ETSI TS 102 127 V15.0.0). One connection record, its PDUs and its events, each as the figures of
 * clause 5.4 draw it; the figure is named at the code that follows it. Clause 5.4.0: "Only the peer to peer behaviour
 * between the protocols implemented in the CAT_TP entities is normative", so where the card queues an SDU the window
 * does not let out yet (clause 5.4.1.4) or keeps a whole SDU until it is read, what the peer sees is the figures'.
 */
#include <string.h>

#include "urdos/cattp.h"

/* Offsets of the fixed header (Figure 38). */
#define AT_FLAGS 0u
#define AT_HEADER_LEN 3u
#define AT_SOURCE 4u
#define AT_DESTINATION 6u
#define AT_DATA_LEN 8u
#define AT_SEQ 10u
#define AT_ACK 12u
#define AT_WINDOW 14u
#define AT_CHECKSUM 16u
/* Figure 40: the SYN's variable header area, Max PDU size, Max SDU size, then the identification LV (clause 5.5). */
#define SYN_FIXED 5u
/* Figure 43: the RST's one octet of reason code. */
#define RST_HEADER (URDOS_CATTP_HEADER + 1u)

#define CONTROL (URDOS_CATTP_SYN | URDOS_CATTP_ACK | URDOS_CATTP_EACK | URDOS_CATTP_RST | URDOS_CATTP_NUL)

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((unsigned)p[0] << 8) | p[1]);
}

static void put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

/* a < x <= b on the 16-bit cycle of clause 5.6.5. */
static bool after_upto(uint16_t a, uint16_t x, uint16_t b)
{
    uint16_t dx = (uint16_t)(x - a);

    return dx != 0u && dx <= (uint16_t)(b - a);
}

/* a <= x < b on the cycle. */
static bool from_before(uint16_t a, uint16_t x, uint16_t b)
{
    return (uint16_t)(x - a) < (uint16_t)(b - a);
}

uint16_t urdos_cattp_checksum(const uint8_t *octets, uint16_t len)
{
    uint32_t sum = 0u;
    uint16_t i;

    /* Clause 5.3.2.2: 16-bit words, an odd last octet padded on the right with zeros, the checksum field as zeros. */
    for (i = 0u; i < len; i = (uint16_t)(i + 2u)) {
        unsigned high = (i == AT_CHECKSUM || i == AT_CHECKSUM + 1u) ? 0u : octets[i];
        unsigned low = 0u;

        if (i + 1u < len) {
            low = (i + 1u == AT_CHECKSUM || i + 1u == AT_CHECKSUM + 1u) ? 0u : octets[i + 1u];
        }
        sum += (high << 8) | low;
    }
    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

bool urdos_cattp_combination_valid(uint8_t flags)
{
    uint8_t control = (uint8_t)(flags & CONTROL);

#define URDOS_COMBINATION(value) \
    if (control == (uint8_t)(value)) { \
        return true;              \
    }
    URDOS_CATTP_COMBINATION_TABLE(URDOS_COMBINATION)
#undef URDOS_COMBINATION
    return false;
}

urdos_cattp_validity urdos_cattp_parse(const uint8_t *octets, uint16_t len, uint16_t rcv_pdu_size_max, urdos_cattp_pdu *pdu)
{
    uint8_t flags;
    uint16_t expected;

    memset(pdu, 0, sizeof(*pdu));
    if (octets == NULL || len < URDOS_CATTP_HEADER) {
        return URDOS_CATTP_INVALID_SHORT;
    }
    flags = (uint8_t)(octets[AT_FLAGS] & (uint8_t)~URDOS_CATTP_VERSION_MASK);
    pdu->flags = flags;
    pdu->version = (uint8_t)(octets[AT_FLAGS] & URDOS_CATTP_VERSION_MASK);
    pdu->header_len = octets[AT_HEADER_LEN];
    pdu->source = get16(&octets[AT_SOURCE]);
    pdu->destination = get16(&octets[AT_DESTINATION]);
    pdu->data_len = get16(&octets[AT_DATA_LEN]);
    pdu->seq = get16(&octets[AT_SEQ]);
    pdu->ack = get16(&octets[AT_ACK]);
    pdu->window = get16(&octets[AT_WINDOW]);
    pdu->checksum = get16(&octets[AT_CHECKSUM]);
    /* Clause 5.4.2.0: "Incompatible PDU parameters (e.g. SYN and RST both set)", by the rows of Figure 45. */
    if (!urdos_cattp_combination_valid(flags)) {
        return URDOS_CATTP_INVALID_FLAGS;
    }
    if (pdu->header_len < URDOS_CATTP_HEADER || pdu->header_len > len) {
        return URDOS_CATTP_INVALID_SHORT;
    }
    /* Clause 5.6.1: SYN, RST and NUL carry no data; SEG only on a PDU with data. */
    if ((flags & (URDOS_CATTP_SYN | URDOS_CATTP_RST | URDOS_CATTP_NUL)) != 0u && pdu->data_len != 0u) {
        return URDOS_CATTP_INVALID_DATA_LEN;
    }
    if ((flags & URDOS_CATTP_SEG) != 0u && pdu->data_len == 0u) {
        return URDOS_CATTP_INVALID_FLAGS;
    }
    /* The header length of each kind: the SYN's with its identification LV, the RST's reason, the EACK's pairs. */
    if ((flags & URDOS_CATTP_SYN) != 0u) {
        if (pdu->header_len < URDOS_CATTP_HEADER + SYN_FIXED) {
            return URDOS_CATTP_INVALID_HEADER_LEN;
        }
        pdu->max_pdu = get16(&octets[URDOS_CATTP_HEADER]);
        pdu->max_sdu = get16(&octets[URDOS_CATTP_HEADER + 2u]);
        pdu->ident_len = octets[URDOS_CATTP_HEADER + 4u];
        if (pdu->header_len != URDOS_CATTP_HEADER + SYN_FIXED + pdu->ident_len) {
            return URDOS_CATTP_INVALID_HEADER_LEN;
        }
        pdu->ident = &octets[URDOS_CATTP_HEADER + SYN_FIXED];
    } else if ((flags & URDOS_CATTP_RST) != 0u) {
        if (pdu->header_len != RST_HEADER) {
            return URDOS_CATTP_INVALID_HEADER_LEN;
        }
        pdu->reason = octets[URDOS_CATTP_HEADER];
    } else if ((flags & URDOS_CATTP_EACK) != 0u) {
        uint16_t area = (uint16_t)(pdu->header_len - URDOS_CATTP_HEADER);

        /* "odd number of bytes for EACK information"; an EACK names at least one PDU (clause 5.9.0). */
        if (area == 0u || (area & 1u) != 0u) {
            return URDOS_CATTP_INVALID_HEADER_LEN;
        }
        pdu->eack_count = (uint8_t)(area / 2u);
        pdu->eack = &octets[URDOS_CATTP_HEADER];
    } else if (pdu->header_len != URDOS_CATTP_HEADER) {
        return URDOS_CATTP_INVALID_HEADER_LEN;
    }
    expected = (uint16_t)(pdu->header_len + pdu->data_len);
    if ((uint32_t)pdu->header_len + pdu->data_len != len || expected != len) {
        return URDOS_CATTP_INVALID_LENGTH;
    }
    if (urdos_cattp_checksum(octets, len) != pdu->checksum) {
        return URDOS_CATTP_INVALID_CHECKSUM;
    }
    if (rcv_pdu_size_max != 0u && len > rcv_pdu_size_max) {
        return URDOS_CATTP_INVALID_SIZE;
    }
    pdu->data = &octets[pdu->header_len];
    return URDOS_CATTP_VALID;
}

/* ---- the PDUs the entity sends ---- */

static void emit(urdos_cattp_conn *conn, const uint8_t *octets, uint16_t len)
{
    if (conn->outbox_count >= URDOS_CATTP_OUTBOX) {
        conn->outbox_dropped++;
        return;
    }
    memcpy(conn->outbox[conn->outbox_count].octets, octets, len);
    conn->outbox[conn->outbox_count].len = len;
    conn->outbox_count++;
}

/* A PDU into out (at least header, area and data long): the fields of Figure 38, the RFU field '00 00' (clause 3.4). */
static uint16_t build(uint8_t *out, uint8_t flags, uint16_t source, uint16_t destination, uint16_t seq, uint16_t ack,
                      uint16_t window, const uint8_t *area, uint16_t area_len, const uint8_t *data, uint16_t data_len)
{
    uint16_t header_len = (uint16_t)(URDOS_CATTP_HEADER + area_len);
    uint16_t len = (uint16_t)(header_len + data_len);

    memset(out, 0, URDOS_CATTP_HEADER);
    out[AT_FLAGS] = (uint8_t)(flags | URDOS_CATTP_VERSION);
    out[AT_HEADER_LEN] = (uint8_t)header_len;
    put16(&out[AT_SOURCE], source);
    put16(&out[AT_DESTINATION], destination);
    put16(&out[AT_DATA_LEN], data_len);
    put16(&out[AT_SEQ], seq);
    put16(&out[AT_ACK], ack);
    put16(&out[AT_WINDOW], window);
    if (area_len > 0u) {
        memcpy(&out[URDOS_CATTP_HEADER], area, area_len);
    }
    if (data_len > 0u) {
        memcpy(&out[header_len], data, data_len);
    }
    put16(&out[AT_CHECKSUM], urdos_cattp_checksum(out, len));
    return len;
}

/* A control PDU of the connection: ACK, EACK, RST or RST/ACK, no data. */
static void send_control(urdos_cattp_conn *conn, uint8_t flags, uint16_t seq, uint16_t ack, uint16_t window,
                         const uint8_t *area, uint16_t area_len)
{
    uint8_t out[URDOS_CATTP_HEADER + 2u * URDOS_CATTP_WINDOW + 1u];

    emit(conn, out, build(out, flags, conn->local_port, conn->remote_port, seq, ack, window, area, area_len, NULL, 0u));
}

/*
 * RST, with ACK when the figure has one; "SEQ = non significant" goes as SND_NXT_SEQ_NB. Clause 5.6.6
 * has the ACK bit "always set" once the connection is established, where Figures 12, 26 and 36 send
 * <RST> without it from OPEN: the figures are followed, clause 5.4.0 making "the peer to peer behaviour"
 * they draw the normative part (row A177; site-docs/register/ud-27-cattp-figures-and-text.md).
 */
static void send_reset(urdos_cattp_conn *conn, bool with_ack, uint16_t seq, uint16_t ack, uint8_t reason)
{
    conn->sent_reason = reason;
    send_control(conn, with_ack ? (uint8_t)(URDOS_CATTP_RST | URDOS_CATTP_ACK) : URDOS_CATTP_RST, seq,
                 with_ack ? ack : 0u, 0u, &reason, 1u);
}

/* The answer to a PDU of no connection (Figure 24, and the CLOSED state of clause 5.3.1.3.1's NOTE): ports swapped. */
static void send_reset_to(urdos_cattp_conn *conn, const urdos_cattp_pdu *pdu, bool with_ack, uint16_t seq, uint8_t reason)
{
    uint8_t out[RST_HEADER];

    emit(conn, out,
         build(out, with_ack ? (uint8_t)(URDOS_CATTP_RST | URDOS_CATTP_ACK) : URDOS_CATTP_RST, pdu->destination,
               pdu->source, seq, with_ack ? pdu->seq : 0u, 0u, &reason, 1u, NULL, 0u));
}

static unsigned held_count(const urdos_cattp_conn *conn)
{
    unsigned i;
    unsigned n = 0u;

    for (i = 0u; i < URDOS_CATTP_WINDOW; i++) {
        n += conn->held[i].used ? 1u : 0u;
    }
    return n;
}

/*
 * "Recalculate RCV_WIN_SIZE" (Figures 17, 28, 34): the PDUs the card can take now, a free slot each while the SDU
 * being reassembled has room for a whole PDU's data; none while a complete SDU waits for the upper layer. "A right
 * window border shall never be reduced once it was announced" (clause 5.3.3): the border stays where it was.
 */
static void recalc_window(urdos_cattp_conn *conn)
{
    uint16_t data_max = (uint16_t)(conn->rcv_pdu_size_max - URDOS_CATTP_HEADER);
    unsigned room = 0u;
    unsigned window;

    if (!conn->sdu_complete && data_max > 0u) {
        room = (unsigned)(conn->rcv_sdu_size_max - conn->sdu_len) / data_max;
    }
    window = URDOS_CATTP_WINDOW - held_count(conn);
    if (room < window) {
        window = room;
    }
    if (conn->rcv_border_set) {
        uint16_t kept = (uint16_t)(conn->rcv_border - conn->rcv_cur_seq_nb);

        if (kept <= URDOS_CATTP_WINDOW && kept > window) {
            window = kept;
        }
    }
    conn->rcv_win_size = (uint16_t)window;
    conn->rcv_border = (uint16_t)(conn->rcv_cur_seq_nb + window);
    conn->rcv_border_set = true;
}

/*
 * RCV_OUT_OF_SEQ_PDU_SEQ_NBs as an EACK's variable header area (clause 5.9.1.4): each held number lies within the
 * window, after RCV_CUR_SEQ_NB, so "greater than the acknowledgement number" holds on the cycle.
 */
static uint16_t eack_area(const urdos_cattp_conn *conn, uint8_t area[2u * URDOS_CATTP_WINDOW])
{
    uint16_t area_len = 0u;
    unsigned i;

    for (i = 0u; i < URDOS_CATTP_WINDOW; i++) {
        if (conn->held[i].used) {
            put16(&area[area_len], conn->held[i].seq);
            area_len = (uint16_t)(area_len + 2u);
        }
    }
    return area_len;
}

/* Send <ACK> or <ACK + EACK> with the out-of-sequence list (Figure 28's last steps). */
static void send_ack(urdos_cattp_conn *conn)
{
    uint8_t area[2u * URDOS_CATTP_WINDOW];
    uint16_t area_len = eack_area(conn, area);

    send_control(conn, (area_len > 0u) ? (uint8_t)(URDOS_CATTP_ACK | URDOS_CATTP_EACK) : URDOS_CATTP_ACK,
                 conn->snd_nxt_seq_nb, conn->rcv_cur_seq_nb, conn->rcv_win_size, area, area_len);
}

/* "Deallocate connection record": back to CLOSED, the parameters kept for the next Open request. */
static void deallocate(urdos_cattp_conn *conn)
{
    urdos_cattp_config config = conn->config;
    uint8_t signals = conn->signals;
    uint8_t outbox_count = conn->outbox_count;
    urdos_cattp_buffer outbox[URDOS_CATTP_OUTBOX];
    uint16_t dropped = conn->outbox_dropped;
    uint8_t peer_reason = conn->peer_reason;
    uint8_t sent_reason = conn->sent_reason;

    memcpy(outbox, conn->outbox, sizeof(outbox));
    memset(conn, 0, sizeof(*conn));
    conn->config = config;
    conn->signals = signals;
    conn->outbox_count = outbox_count;
    memcpy(conn->outbox, outbox, sizeof(outbox));
    conn->outbox_dropped = dropped;
    conn->peer_reason = peer_reason;
    conn->sent_reason = sent_reason;
    conn->state = URDOS_CATTP_CLOSED;
}

/* CLOSE-WAIT with its timer started (Figures 12, 25, 36); clause 5.10.0: no more PDUs, un-serviced requests aborted. */
static void enter_close_wait(urdos_cattp_conn *conn)
{
    memset(conn->queue, 0, sizeof(conn->queue));
    memset(&conn->syn, 0, sizeof(conn->syn));
    conn->state = URDOS_CATTP_CLOSE_WAIT;
    conn->close_timer = 0u;
}

/*
 * Figure 36's "Deallocate connection record" and then CLOSE_WAIT: the record's variables, queues and data
 * go; the two ports that name the connection (clause 5.3.1.0: "A connection is uniquely identified with the
 * two 16-bit source and destination port identifiers", p015) stay, so that what the peer sends meanwhile is
 * discarded as Figure 35 and clause 5.3.1.5 have it ("CAT_TP shall discard PDUs received from the other
 * side of the connection") and not answered as a PDU for no connection (Figure 24). Figure 37 ends it.
 */
static void deallocate_to_close_wait(urdos_cattp_conn *conn)
{
    uint16_t local = conn->local_port;
    uint16_t remote = conn->remote_port;

    deallocate(conn);
    conn->local_port = local;
    conn->remote_port = remote;
    enter_close_wait(conn);
}

/*
 * Figure 29's "Deallocate connection record" after a refused SYN, and then LISTEN: what the refused SYN left
 * goes; what the passive open made stays (clause 5.3.1.3.2: "A connection record is created" by it), its
 * local port, the client port it named or none (clause 5.3.1.1) and its initial sequence number (Figure 11).
 */
static void open_record(urdos_cattp_conn *conn, uint16_t iss);

static void deallocate_to_listen(urdos_cattp_conn *conn, uint16_t named)
{
    uint16_t local = conn->local_port;
    uint16_t iss = conn->snd_ini_seq_nb;

    deallocate(conn);
    open_record(conn, iss);
    conn->local_port = local;
    conn->remote_port = named;
    conn->state = URDOS_CATTP_LISTEN;
}

bool urdos_cattp_init(urdos_cattp_conn *conn, const urdos_cattp_config *config)
{
    memset(conn, 0, sizeof(*conn));
    if (config->pdu_max < URDOS_CATTP_MIN_PDU_LENGTH || config->pdu_max > URDOS_CATTP_PDU_MAX || config->sdu_max == 0u
        || config->sdu_max > URDOS_CATTP_SDU_MAX || config->retries < 1u || config->retransmit == 0u
        || config->close_wait == 0u) {
        return false;
    }
    conn->config = *config;
    conn->state = URDOS_CATTP_CLOSED;
    return true;
}

/* ---- the upper layer's requests (clause 5.4.1) ---- */

/* Figures 9 and 10: the states where an Open request is refused. */
static urdos_cattp_return open_refused(const urdos_cattp_conn *conn)
{
    if (conn->state == URDOS_CATTP_CLOSE_WAIT) {
        return URDOS_CATTP_ERROR_CLOSING;
    }
    if (conn->state != URDOS_CATTP_CLOSED) {
        return URDOS_CATTP_ERROR_ALREADY_OPENED;
    }
    /* Figure 11: "New Connection Record available": the record's buffers are the card's; a config is needed. */
    if (conn->config.pdu_max == 0u) {
        return URDOS_CATTP_ERROR_INSUFFICIENT_RESOURCES;
    }
    return URDOS_CATTP_DONE;
}

/* Figure 11's common steps: SND_INI_SEQ_NB, SND_NXT_SEQ_NB = + 1, SND_UNA_PDU_SEQ_NB, the receive sizes. */
static void open_record(urdos_cattp_conn *conn, uint16_t iss)
{
    conn->snd_ini_seq_nb = iss;
    conn->snd_nxt_seq_nb = (uint16_t)(iss + 1u);
    conn->snd_una_pdu_seq_nb = iss;
    conn->rcv_pdu_size_max = conn->config.pdu_max;
    conn->rcv_sdu_size_max = conn->config.sdu_max;
}

urdos_cattp_return urdos_cattp_open_passive(urdos_cattp_conn *conn, uint16_t local, uint16_t remote, uint16_t iss)
{
    urdos_cattp_return refused = open_refused(conn);

    if (refused != URDOS_CATTP_DONE) {
        return refused;
    }
    /* Clause 5.3.1.1: "The CAT_TP server ... shall specify its own port"; ports 1 to 65 535 (clause 5.3.1.2). */
    if (local == 0u) {
        return URDOS_CATTP_ERROR_LOCAL_PORT;
    }
    open_record(conn, iss);
    conn->local_port = local;
    conn->remote_port = remote;
    conn->state = URDOS_CATTP_LISTEN;
    return URDOS_CATTP_DONE;
}

/*
 * The SYN or SYN/ACK (Figures 11 and 29), kept for its retransmission, which sends the identification data again with
 * it. The SYN carries the application's identification as given (clause 5.5); the card's SYN/ACK carries none (TS 102
 * 226 v19 clause 9.2.2: "The SYN/ACK PDU sent from the remote entity shall have a null identification data field").
 */
static void send_syn(urdos_cattp_conn *conn, bool with_ack, const uint8_t *ident, uint8_t ident_len)
{
    uint8_t area[SYN_FIXED + URDOS_CATTP_IDENT_MAX];

    put16(&area[0], conn->rcv_pdu_size_max);
    put16(&area[2], conn->rcv_sdu_size_max);
    area[4] = ident_len;
    if (ident_len > 0u) {
        memcpy(&area[SYN_FIXED], ident, ident_len);
    }
    memset(&conn->syn, 0, sizeof(conn->syn));
    conn->syn.used = true;
    conn->syn.sent = true;
    conn->syn.seq = conn->snd_ini_seq_nb;
    /* SYN: "ACK = non significant", "WIN_SIZE = non significant"; the SYN/ACK acknowledges and announces. */
    conn->syn.pdu.len = build(conn->syn.pdu.octets, with_ack ? (uint8_t)(URDOS_CATTP_SYN | URDOS_CATTP_ACK) : URDOS_CATTP_SYN,
                              conn->local_port, conn->remote_port, conn->snd_ini_seq_nb, with_ack ? conn->rcv_cur_seq_nb : 0u,
                              with_ack ? conn->rcv_win_size : 0u, area, (uint16_t)(SYN_FIXED + ident_len), NULL, 0u);
    emit(conn, conn->syn.pdu.octets, conn->syn.pdu.len);
}

urdos_cattp_return urdos_cattp_open_active(urdos_cattp_conn *conn, uint16_t local, uint16_t remote, uint16_t allocate,
                                           uint16_t iss, const uint8_t *ident, uint8_t ident_len)
{
    urdos_cattp_return refused = open_refused(conn);

    if (refused != URDOS_CATTP_DONE) {
        return refused;
    }
    if (remote == 0u) {
        return URDOS_CATTP_ERROR_DESTINATION_PORT;
    }
    /*
     * Figure 11 "Local Port valid", and the SYN with its identification has to fit the card's own
     * PDU size: the identification is the application's (clause 5.5) and goes whole or not at all.
     */
    if (ident_len > URDOS_CATTP_IDENT_MAX || (ident_len > 0u && ident == NULL)
        || (uint16_t)(URDOS_CATTP_MIN_PDU_LENGTH + ident_len) > conn->config.pdu_max) {
        return URDOS_CATTP_ERROR_LOCAL_PORT;
    }
    if (local == 0u) {
        /* "a dynamic allocation, in the "allocable" range, shall be done" (clause 5.3.1.1). */
        local = (uint16_t)(URDOS_CATTP_ALLOCABLE_FIRST + (allocate % (0x10000u - URDOS_CATTP_ALLOCABLE_FIRST)));
    }
    open_record(conn, iss);
    conn->local_port = local;
    conn->remote_port = remote;
    send_syn(conn, false, ident, ident_len);
    conn->state = URDOS_CATTP_SYN_SENT;
    return URDOS_CATTP_DONE;
}

urdos_cattp_return urdos_cattp_close(urdos_cattp_conn *conn)
{
    switch (conn->state) {
    case URDOS_CATTP_OPEN:
        /* Figure 12: RST reason '00' SEQ = SND_NXT_SEQ_NB, CLOSE-WAIT and its timer. */
        send_reset(conn, false, conn->snd_nxt_seq_nb, 0u, URDOS_CATTP_REASON_NORMAL_ENDING);
        enter_close_wait(conn);
        return URDOS_CATTP_DONE;
    case URDOS_CATTP_SYN_SENT:
    case URDOS_CATTP_SYN_RCVD:
        /* Figure 15. */
        send_reset(conn, false, conn->snd_nxt_seq_nb, 0u, URDOS_CATTP_REASON_NORMAL_ENDING);
        deallocate(conn);
        return URDOS_CATTP_DONE;
    case URDOS_CATTP_LISTEN:
        /* Figure 16. */
        deallocate(conn);
        return URDOS_CATTP_DONE;
    case URDOS_CATTP_CLOSE_WAIT:
        /* Figure 14. */
        return URDOS_CATTP_ERROR_CLOSING;
    default:
        /* Figure 13. */
        return URDOS_CATTP_ERROR_NOT_OPENED;
    }
}

/* The largest data of one PDU to the peer: its SND_PDU_SIZE_MAX and the card's buffer. */
static uint16_t send_data_max(const urdos_cattp_conn *conn)
{
    uint16_t pdu = conn->snd_pdu_size_max;

    /* Clause 5.2.2: the lower layer's limit (the terminal's buffer) is the entity's own pdu_max too. */
    if (pdu > conn->config.pdu_max) {
        pdu = conn->config.pdu_max;
    }
    return (pdu > URDOS_CATTP_HEADER) ? (uint16_t)(pdu - URDOS_CATTP_HEADER) : 0u;
}

/* Figure 21 for each PDU of the queue the window lets out: <ACK, Data> SEQ = SND_NXT_SEQ_NB, then + 1. */
static void transmit_queue(urdos_cattp_conn *conn)
{
    unsigned i;

    for (i = 0u; i < URDOS_CATTP_QUEUE; i++) {
        urdos_cattp_queued *q = &conn->queue[i];
        uint8_t flags;
        uint16_t data_len;

        if (!q->used || q->sent) {
            continue;
        }
        if (!from_before(conn->snd_una_pdu_seq_nb, conn->snd_nxt_seq_nb,
                         (uint16_t)(conn->snd_una_pdu_seq_nb + conn->snd_win_size))) {
            return;
        }
        /* The queued entry holds its data and SEG until sent; the PDU is built at its turn with the current fields. */
        flags = q->pdu.octets[0];
        data_len = q->pdu.len;
        {
            uint8_t data[URDOS_CATTP_PDU_MAX];

            memcpy(data, &q->pdu.octets[1], data_len);
            q->seq = conn->snd_nxt_seq_nb;
            q->pdu.len = build(q->pdu.octets, flags, conn->local_port, conn->remote_port, q->seq, conn->rcv_cur_seq_nb,
                               conn->rcv_win_size, NULL, 0u, data, data_len);
        }
        q->sent = true;
        q->timer = 0u;
        q->retries = 0u;
        conn->snd_nxt_seq_nb = (uint16_t)(conn->snd_nxt_seq_nb + 1u);
        emit(conn, q->pdu.octets, q->pdu.len);
    }
}

static unsigned queue_free(const urdos_cattp_conn *conn)
{
    unsigned i;
    unsigned n = 0u;

    for (i = 0u; i < URDOS_CATTP_QUEUE; i++) {
        n += conn->queue[i].used ? 0u : 1u;
    }
    return n;
}

/* An unsent PDU into the next free entry: the first octet its flags, the data after it (built at transmission). */
static void enqueue(urdos_cattp_conn *conn, uint8_t flags, const uint8_t *data, uint16_t len)
{
    unsigned i;

    for (i = 0u; i < URDOS_CATTP_QUEUE; i++) {
        if (!conn->queue[i].used) {
            memset(&conn->queue[i], 0, sizeof(conn->queue[i]));
            conn->queue[i].used = true;
            conn->queue[i].pdu.octets[0] = flags;
            if (len > 0u) {
                memcpy(&conn->queue[i].pdu.octets[1], data, len);
            }
            conn->queue[i].pdu.len = len;
            return;
        }
    }
}

/* Figures 22 and 23: the states where a Send request is refused. */
static urdos_cattp_return send_refused(const urdos_cattp_conn *conn)
{
    if (conn->state == URDOS_CATTP_CLOSE_WAIT) {
        return URDOS_CATTP_ERROR_CLOSING;
    }
    if (conn->state != URDOS_CATTP_OPEN) {
        return URDOS_CATTP_ERROR_NOT_OPENED;
    }
    return URDOS_CATTP_DONE;
}

urdos_cattp_return urdos_cattp_send(urdos_cattp_conn *conn, const uint8_t *sdu, uint16_t len)
{
    urdos_cattp_return refused = send_refused(conn);
    uint16_t chunk;
    unsigned count;
    uint16_t at = 0u;

    if (refused != URDOS_CATTP_DONE) {
        return refused;
    }
    chunk = send_data_max(conn);
    /* Clause 5.7.1.5: no SDU larger than the peer takes; and an empty one would be an ACK without data. */
    if (len == 0u || sdu == NULL || len > conn->snd_sdu_size_max || chunk == 0u) {
        return URDOS_CATTP_ERROR_SDU_SIZE;
    }
    count = ((unsigned)len + chunk - 1u) / chunk;
    if (count > queue_free(conn)) {
        return URDOS_CATTP_ERROR_INSUFFICIENT_RESOURCES_NOW;
    }
    /* Clause 5.2.2: all PDUs of one SDU the same length but the last; SEG = 1 on every one but the last (5.2.3). */
    while (at < len) {
        uint16_t n = (uint16_t)((len - at < chunk) ? len - at : chunk);
        uint8_t flags = (uint8_t)(URDOS_CATTP_ACK | ((at + n < len) ? URDOS_CATTP_SEG : 0u));

        enqueue(conn, flags, &sdu[at], n);
        at = (uint16_t)(at + n);
    }
    transmit_queue(conn);
    return URDOS_CATTP_DONE;
}

urdos_cattp_return urdos_cattp_send_nul(urdos_cattp_conn *conn)
{
    urdos_cattp_return refused = send_refused(conn);
    unsigned i;

    if (refused != URDOS_CATTP_DONE) {
        return refused;
    }
    /* Figure 21a: SND_NXT_SEQ_NB < SND_UNA_PDU_SEQ_NB + SND_WIN_SIZE + 1. */
    if (!from_before(conn->snd_una_pdu_seq_nb, conn->snd_nxt_seq_nb,
                     (uint16_t)(conn->snd_una_pdu_seq_nb + conn->snd_win_size + 1u))) {
        return URDOS_CATTP_ERROR_INSUFFICIENT_RESOURCES_NOW;
    }
    for (i = 0u; i < URDOS_CATTP_QUEUE; i++) {
        urdos_cattp_queued *q = &conn->queue[i];

        if (!q->used) {
            /*
             * Clause 5.3.2.4: a NUL PDU is retransmitted until acknowledged, as SYN and data are; clause 5.11.0: with an
             * EACK when PDUs out of sequence are held.
             */
            uint8_t area[2u * URDOS_CATTP_WINDOW];
            uint16_t area_len = eack_area(conn, area);

            memset(q, 0, sizeof(*q));
            q->used = true;
            q->sent = true;
            q->seq = conn->snd_nxt_seq_nb;
            q->pdu.len = build(q->pdu.octets,
                               (uint8_t)(URDOS_CATTP_NUL | URDOS_CATTP_ACK | ((area_len > 0u) ? URDOS_CATTP_EACK : 0u)),
                               conn->local_port, conn->remote_port, q->seq, conn->rcv_cur_seq_nb, conn->rcv_win_size, area,
                               area_len, NULL, 0u);
            conn->snd_nxt_seq_nb = (uint16_t)(conn->snd_nxt_seq_nb + 1u);
            emit(conn, q->pdu.octets, q->pdu.len);
            return URDOS_CATTP_DONE;
        }
    }
    return URDOS_CATTP_ERROR_INSUFFICIENT_RESOURCES_NOW;
}

/*
 * The PDUs held out of sequence that now follow RCV_CUR_SEQ_NB, moved into the SDU being reassembled while it takes them
 * ("Set RCV_CUR_SEQ_NB = max 'in sequence' sequence number", Figure 28); a whole SDU stops it until it is read.
 */
static void pull_held(urdos_cattp_conn *conn)
{
    bool moved = true;

    while (moved && !conn->sdu_complete) {
        unsigned i;

        moved = false;
        for (i = 0u; i < URDOS_CATTP_WINDOW; i++) {
            urdos_cattp_held *h = &conn->held[i];

            if (h->used && h->seq == (uint16_t)(conn->rcv_cur_seq_nb + 1u)
                && (unsigned)conn->sdu_len + h->len <= conn->rcv_sdu_size_max) {
                memcpy(&conn->sdu[conn->sdu_len], h->data, h->len);
                conn->sdu_len = (uint16_t)(conn->sdu_len + h->len);
                /* A held NUL (len 0, seg false) takes its number and ends no SDU. */
                if (h->len > 0u && !h->seg) {
                    conn->sdu_complete = true;
                    conn->signals |= URDOS_CATTP_SIGNAL_SDU;
                }
                conn->rcv_cur_seq_nb = h->seq;
                h->used = false;
                moved = true;
                break;
            }
        }
    }
}

urdos_cattp_return urdos_cattp_receive(urdos_cattp_conn *conn, uint8_t *out, uint16_t cap, uint16_t *len)
{
    uint16_t old_window;

    *len = 0u;
    if (conn->state == URDOS_CATTP_CLOSED) {
        /* Figure 18. */
        return URDOS_CATTP_ERROR_NOT_OPENED;
    }
    if (conn->state == URDOS_CATTP_CLOSE_WAIT) {
        /* Figure 19. */
        return URDOS_CATTP_ERROR_CLOSING;
    }
    /* Figure 20 for LISTEN, SYN-SENT, SYN-RCVD; Figure 17 "Data available" No for OPEN. */
    if (!conn->sdu_complete) {
        return URDOS_CATTP_ERROR_NO_DATA;
    }
    if (conn->sdu_len > cap) {
        return URDOS_CATTP_ERROR_INSUFFICIENT_RESOURCES;
    }
    memcpy(out, conn->sdu, conn->sdu_len);
    *len = conn->sdu_len;
    conn->sdu_len = 0u;
    conn->sdu_complete = false;
    if (conn->state != URDOS_CATTP_OPEN) {
        return URDOS_CATTP_DONE;
    }
    pull_held(conn);
    /* Figure 17: a new RCV_WIN_SIZE is announced, by a NUL when the window was closed (clause 5.3.3), else by an ACK. */
    old_window = conn->rcv_win_size;
    recalc_window(conn);
    if (conn->rcv_win_size != old_window) {
        if (old_window == 0u) {
            (void)urdos_cattp_send_nul(conn);
        } else {
            send_ack(conn);
        }
    }
    return URDOS_CATTP_DONE;
}

/* ---- arriving PDUs (clause 5.4.2) ---- */

/* Whether the PDU is for this record: its destination port, and its source when the record names one. */
static bool for_record(const urdos_cattp_conn *conn, const urdos_cattp_pdu *pdu)
{
    if (conn->state == URDOS_CATTP_CLOSED || pdu->destination != conn->local_port) {
        return false;
    }
    return conn->remote_port == 0u || pdu->source == conn->remote_port;
}

/* Figure 24: the CLOSED state, or a PDU for no record (clause 5.3.1.3.1, NOTE). */
static void arrival_closed(urdos_cattp_conn *conn, const urdos_cattp_pdu *pdu)
{
    if ((pdu->flags & URDOS_CATTP_RST) != 0u) {
        return;
    }
    if ((pdu->flags & URDOS_CATTP_ACK) != 0u) {
        send_reset_to(conn, pdu, false, (uint16_t)(pdu->ack + 1u), URDOS_CATTP_REASON_UNEXPECTED_PDU);
        return;
    }
    if ((pdu->flags & URDOS_CATTP_SYN) != 0u) {
        bool in_use = conn->state != URDOS_CATTP_CLOSED && pdu->destination == conn->local_port;

        send_reset_to(conn, pdu, true, conn->snd_nxt_seq_nb,
                      in_use ? URDOS_CATTP_REASON_TEMPORARILY_UNABLE : URDOS_CATTP_REASON_PORT_NOT_AVAILABLE);
        return;
    }
    send_reset_to(conn, pdu, true, conn->snd_nxt_seq_nb, URDOS_CATTP_REASON_UNEXPECTED_PDU);
}

/* The identification data of the peer's SYN or SYN/ACK, kept as they came for the application (clause 5.5, p047). */
static void keep_peer_ident(urdos_cattp_conn *conn, const urdos_cattp_pdu *pdu)
{
    /* urdos_cattp_parse held the LV to the PDU's header length, which is one octet: at most URDOS_CATTP_IDENT_MAX. */
    conn->peer_ident_len = pdu->ident_len;
    if (pdu->ident_len > 0u) {
        memcpy(conn->peer_ident, pdu->ident, pdu->ident_len);
    }
}

/* Figure 29. */
static void arrival_listen(urdos_cattp_conn *conn, const urdos_cattp_pdu *pdu)
{
    if ((pdu->flags & URDOS_CATTP_RST) != 0u) {
        return;
    }
    if ((pdu->flags & URDOS_CATTP_ACK) != 0u) {
        send_reset(conn, false, (uint16_t)(pdu->ack + 1u), 0u, URDOS_CATTP_REASON_UNEXPECTED_PDU);
        return;
    }
    if ((pdu->flags & URDOS_CATTP_SYN) == 0u) {
        return;
    }
    if (pdu->max_pdu < URDOS_CATTP_MIN_PDU_LENGTH) {
        /* <RST, ACK> reason '01' to the SYN's sender, "Deallocate connection record", "Discard PDU", LISTEN. */
        uint16_t named = conn->remote_port;

        conn->remote_port = pdu->source;
        send_reset(conn, true, conn->snd_nxt_seq_nb, pdu->seq, URDOS_CATTP_REASON_SET_UP_FAILED_ILLEGAL_PARAMETERS);
        deallocate_to_listen(conn, named);
        return;
    }
    conn->remote_port = pdu->source;
    keep_peer_ident(conn, pdu);
    conn->rcv_cur_seq_nb = pdu->seq;
    conn->rcv_ini_seq_nb = pdu->seq;
    conn->snd_pdu_size_max = pdu->max_pdu;
    conn->snd_sdu_size_max = pdu->max_sdu;
    recalc_window(conn);
    /* <SYN, ACK> SEQ = SND_INI_SEQ_NB, ACK = RCV_CUR_SEQ_NB, the receive sizes, WIN, VRS_NB = SUP_VRS_NB. */
    send_syn(conn, true, NULL, 0u);
    conn->state = URDOS_CATTP_SYN_RCVD;
}

/* Figure 30. */
static void arrival_syn_sent(urdos_cattp_conn *conn, const urdos_cattp_pdu *pdu)
{
    if ((pdu->flags & URDOS_CATTP_RST) != 0u) {
        if ((pdu->flags & URDOS_CATTP_ACK) != 0u) {
            conn->peer_reason = pdu->reason;
            conn->signals |= URDOS_CATTP_SIGNAL_REFUSED;
            deallocate(conn);
        }
        return;
    }
    if ((pdu->flags & URDOS_CATTP_SYN) != 0u) {
        if ((pdu->flags & URDOS_CATTP_ACK) == 0u) {
            conn->signals |= URDOS_CATTP_SIGNAL_RESET;
            send_reset(conn, true, conn->snd_nxt_seq_nb, pdu->seq, URDOS_CATTP_REASON_UNEXPECTED_PDU);
            deallocate(conn);
            return;
        }
        if (pdu->ack != conn->snd_ini_seq_nb) {
            return;
        }
        if (pdu->version != URDOS_CATTP_VERSION) {
            /* Clause 5.3.1.7: "version not supported". */
            conn->signals |= URDOS_CATTP_SIGNAL_RESET;
            send_reset(conn, false, conn->snd_nxt_seq_nb, 0u, URDOS_CATTP_REASON_VERSION_NOT_SUPPORTED);
            deallocate(conn);
            return;
        }
        if (pdu->max_pdu < URDOS_CATTP_MIN_PDU_LENGTH) {
            send_reset(conn, false, (uint16_t)(pdu->ack + 1u), 0u, URDOS_CATTP_REASON_SET_UP_FAILED_ILLEGAL_PARAMETERS);
            deallocate(conn);
            return;
        }
        keep_peer_ident(conn, pdu);
        conn->rcv_cur_seq_nb = pdu->seq;
        conn->rcv_ini_seq_nb = pdu->seq;
        conn->snd_win_size = pdu->window;
        conn->snd_pdu_size_max = pdu->max_pdu;
        conn->snd_sdu_size_max = pdu->max_sdu;
        conn->snd_una_pdu_seq_nb = (uint16_t)(pdu->ack + 1u);
        recalc_window(conn);
        send_ack(conn);
        memset(&conn->syn, 0, sizeof(conn->syn));
        conn->state = URDOS_CATTP_OPEN;
        conn->signals |= URDOS_CATTP_SIGNAL_OPENED;
        return;
    }
    if ((pdu->flags & URDOS_CATTP_ACK) != 0u && pdu->ack != conn->snd_ini_seq_nb) {
        send_reset(conn, false, (uint16_t)(pdu->ack + 1u), 0u, URDOS_CATTP_REASON_UNEXPECTED_PDU);
        deallocate(conn);
    }
}

/*
 * The data or NUL of an acceptable PDU (Figures 28 and 34): copied in sequence or held out of sequence, then the
 * window and the acknowledgement. False when the card has no room for it now (it is discarded unacknowledged and the
 * peer sends it again, clause 5.3.2.3).
 */
static bool take_data(urdos_cattp_conn *conn, const urdos_cattp_pdu *pdu)
{
    bool nul = (pdu->flags & URDOS_CATTP_NUL) != 0u;
    bool seg = (pdu->flags & URDOS_CATTP_SEG) != 0u;
    unsigned i;

    if (pdu->seq == (uint16_t)(conn->rcv_cur_seq_nb + 1u)) {
        if (!nul && (conn->sdu_complete || (unsigned)conn->sdu_len + pdu->data_len > conn->rcv_sdu_size_max)) {
            return false;
        }
        if (!nul) {
            memcpy(&conn->sdu[conn->sdu_len], pdu->data, pdu->data_len);
            conn->sdu_len = (uint16_t)(conn->sdu_len + pdu->data_len);
            if (!seg) {
                conn->sdu_complete = true;
                conn->signals |= URDOS_CATTP_SIGNAL_SDU;
            }
        }
        conn->rcv_cur_seq_nb = pdu->seq;
        /* "Remove from the array out-of-sequence PDUs those having a sequence number <= RCV_CUR_SEQ_NB". */
        for (i = 0u; i < URDOS_CATTP_WINDOW; i++) {
            if (conn->held[i].used && !after_upto(conn->rcv_cur_seq_nb, conn->held[i].seq,
                                                  (uint16_t)(conn->rcv_cur_seq_nb + 0x7FFFu))) {
                conn->held[i].used = false;
            }
        }
        pull_held(conn);
        return true;
    }
    /* "Update list of out of sequence PDUs": once each. */
    for (i = 0u; i < URDOS_CATTP_WINDOW; i++) {
        if (conn->held[i].used && conn->held[i].seq == pdu->seq) {
            return true;
        }
    }
    for (i = 0u; i < URDOS_CATTP_WINDOW; i++) {
        urdos_cattp_held *h = &conn->held[i];

        if (!h->used) {
            if (pdu->data_len > sizeof(h->data)) {
                return false;
            }
            h->used = true;
            h->seq = pdu->seq;
            h->seg = seg;
            h->len = nul ? 0u : pdu->data_len;
            if (h->len > 0u) {
                memcpy(h->data, pdu->data, h->len);
            }
            return true;
        }
    }
    return false;
}

/* Figure 27: the ACK and EACK of a PDU, for the sending activity. */
static void process_ack(urdos_cattp_conn *conn, const urdos_cattp_pdu *pdu)
{
    unsigned i;

    if ((pdu->flags & URDOS_CATTP_ACK) != 0u) {
        uint16_t una = conn->snd_una_pdu_seq_nb;

        if ((uint16_t)(una - 1u) == pdu->ack) {
            /* Nothing new acknowledged: a larger window is taken. */
            if (conn->snd_win_size < pdu->window) {
                conn->snd_win_size = pdu->window;
            }
        } else if (from_before(una, pdu->ack, conn->snd_nxt_seq_nb)) {
            /* SND_UNA_PDU_SEQ_NB <= CUR_PDU_ACK_NB < SND_NXT_SEQ_NB: the border never goes back (clause 5.3.3). */
            uint16_t border = (uint16_t)(una - 1u + conn->snd_win_size);
            uint16_t offered = (uint16_t)(pdu->ack + pdu->window);

            if ((uint16_t)(offered - border) != 0u && (uint16_t)(offered - border) < 0x8000u) {
                conn->snd_win_size = pdu->window;
            } else {
                conn->snd_win_size = (uint16_t)(border - pdu->ack);
            }
            conn->snd_una_pdu_seq_nb = (uint16_t)(pdu->ack + 1u);
            /* Flush acknowledged PDUs. */
            for (i = 0u; i < URDOS_CATTP_QUEUE; i++) {
                if (conn->queue[i].used && conn->queue[i].sent && from_before(una, conn->queue[i].seq, conn->snd_una_pdu_seq_nb)) {
                    conn->queue[i].used = false;
                }
            }
        }
    }
    if ((pdu->flags & URDOS_CATTP_EACK) != 0u) {
        unsigned k;

        /* Flush E-acknowledged PDUs. */
        for (k = 0u; k < pdu->eack_count; k++) {
            uint16_t seq = get16(&pdu->eack[2u * k]);

            for (i = 0u; i < URDOS_CATTP_QUEUE; i++) {
                if (conn->queue[i].used && conn->queue[i].sent && conn->queue[i].seq == seq) {
                    conn->queue[i].used = false;
                }
            }
        }
    }
}

/* Figures 26 and 32: a SYN in OPEN or SYN-RCVD resets the connection. */
static void reset_on_syn(urdos_cattp_conn *conn, const urdos_cattp_pdu *pdu)
{
    if ((pdu->flags & URDOS_CATTP_ACK) != 0u) {
        send_reset(conn, false, (uint16_t)(pdu->ack + 1u), 0u, URDOS_CATTP_REASON_UNEXPECTED_PDU);
    } else {
        send_reset(conn, true, conn->snd_nxt_seq_nb, pdu->seq, URDOS_CATTP_REASON_UNEXPECTED_PDU);
    }
    conn->signals |= URDOS_CATTP_SIGNAL_RESET;
    deallocate(conn);
}

/* Figures 25 to 28. */
static void arrival_open(urdos_cattp_conn *conn, const urdos_cattp_pdu *pdu)
{
    /* Figure 25: RCV_CUR_SEQ_NB < CUR_PDU_SEQ_NB <= RCV_CUR_SEQ_NB + RCV_WIN_SIZE + 1. */
    if (!after_upto(conn->rcv_cur_seq_nb, pdu->seq, (uint16_t)(conn->rcv_cur_seq_nb + conn->rcv_win_size + 1u))) {
        send_ack(conn);
        return;
    }
    if ((pdu->flags & URDOS_CATTP_RST) != 0u) {
        conn->peer_reason = pdu->reason;
        conn->signals |= URDOS_CATTP_SIGNAL_RESET;
        enter_close_wait(conn);
        return;
    }
    /* Figure 26. */
    if ((pdu->flags & URDOS_CATTP_SYN) != 0u) {
        reset_on_syn(conn, pdu);
        return;
    }
    process_ack(conn, pdu);
    /* Figure 28. */
    if (pdu->data_len > 0u) {
        if (!after_upto(conn->rcv_cur_seq_nb, pdu->seq, (uint16_t)(conn->rcv_cur_seq_nb + conn->rcv_win_size))) {
            send_ack(conn);
            transmit_queue(conn);
            return;
        }
    } else if ((pdu->flags & URDOS_CATTP_NUL) == 0u) {
        /* An ACK without data: nothing to acknowledge; the window it opened may let queued PDUs out. */
        transmit_queue(conn);
        return;
    }
    if (take_data(conn, pdu)) {
        recalc_window(conn);
        send_ack(conn);
    }
    transmit_queue(conn);
}

/* Figures 31 to 34. */
static void arrival_syn_rcvd(urdos_cattp_conn *conn, const urdos_cattp_pdu *pdu)
{
    /* Figure 31: RCV_INI_SEQ_NB < CUR_PDU_SEQ_NB <= RCV_CUR_SEQ_NB + RCV_WIN_SIZE. */
    if (!after_upto(conn->rcv_ini_seq_nb, pdu->seq, (uint16_t)(conn->rcv_cur_seq_nb + conn->rcv_win_size))) {
        send_ack(conn);
        return;
    }
    if ((pdu->flags & URDOS_CATTP_RST) != 0u) {
        conn->peer_reason = pdu->reason;
        conn->signals |= URDOS_CATTP_SIGNAL_RESET;
        deallocate(conn);
        return;
    }
    /* Figure 32. */
    if ((pdu->flags & URDOS_CATTP_SYN) != 0u) {
        reset_on_syn(conn, pdu);
        return;
    }
    /* Figure 33. */
    if ((pdu->flags & URDOS_CATTP_EACK) != 0u) {
        send_reset(conn, false, (uint16_t)(pdu->ack + 1u), 0u, URDOS_CATTP_REASON_UNEXPECTED_PDU);
        deallocate(conn);
        return;
    }
    if ((pdu->flags & URDOS_CATTP_ACK) == 0u) {
        return;
    }
    if (pdu->ack != conn->snd_ini_seq_nb) {
        send_reset(conn, false, (uint16_t)(pdu->ack + 1u), 0u, URDOS_CATTP_REASON_UNEXPECTED_PDU);
        deallocate(conn);
        return;
    }
    /* Figure 34: flush the SYN/ACK; SND_UNA_PDU_SEQ_NB past it (clause 5.3.1.4.2), SND_WIN_SIZE = CUR_PDU_WIN_SIZE. */
    memset(&conn->syn, 0, sizeof(conn->syn));
    conn->snd_una_pdu_seq_nb = (uint16_t)(conn->snd_ini_seq_nb + 1u);
    conn->snd_win_size = pdu->window;
    /*
     * Figure 34 ends the branch with data or NUL in CLOSE (PDF p044); Figure 8 has "Receive ACK" lead
     * from SYN-RCVD to OPEN, clause 5.3.1.3.5 has the three way handshake end in OPEN and the branch
     * without data ends there: where the figure and the text disagree the text holds, and the card
     * goes to OPEN on both branches (row A175; site-docs/register/ud-27-cattp-figures-and-text.md).
     */
    conn->state = URDOS_CATTP_OPEN;
    conn->signals |= URDOS_CATTP_SIGNAL_OPENED;
    if (pdu->data_len > 0u || (pdu->flags & URDOS_CATTP_NUL) != 0u) {
        if (take_data(conn, pdu)) {
            recalc_window(conn);
            send_ack(conn);
        }
    }
}

void urdos_cattp_arrival(urdos_cattp_conn *conn, const uint8_t *octets, uint16_t len)
{
    urdos_cattp_pdu pdu;
    uint16_t limit = (conn->state == URDOS_CATTP_CLOSED || conn->rcv_pdu_size_max == 0u) ? conn->config.pdu_max
                                                                                            : conn->rcv_pdu_size_max;

    /* Clause 5.4.2.0: an invalid PDU is discarded in every state (the first test of each figure). */
    if (urdos_cattp_parse(octets, len, limit, &pdu) != URDOS_CATTP_VALID) {
        return;
    }
    if (!for_record(conn, &pdu)) {
        /* A LISTEN that names a client port answers another client's SYN as a port in use (clause 5.3.1.1). */
        arrival_closed(conn, &pdu);
        return;
    }
    switch (conn->state) {
    case URDOS_CATTP_LISTEN:
        arrival_listen(conn, &pdu);
        break;
    case URDOS_CATTP_SYN_SENT:
        arrival_syn_sent(conn, &pdu);
        break;
    case URDOS_CATTP_SYN_RCVD:
        arrival_syn_rcvd(conn, &pdu);
        break;
    case URDOS_CATTP_OPEN:
        arrival_open(conn, &pdu);
        break;
    default:
        /* Figure 35: CLOSE-WAIT discards every PDU. */
        break;
    }
}

/* Figure 36 for one PDU: sent again with its counter, or the connection reset when the retries are spent. */
static bool retransmit(urdos_cattp_conn *conn, urdos_cattp_queued *q, uint16_t ticks)
{
    if (!q->used || !q->sent) {
        return true;
    }
    q->timer = (uint16_t)((q->timer + ticks > 0xFFFFu) ? 0xFFFFu : q->timer + ticks);
    if (q->timer < conn->config.retransmit) {
        return true;
    }
    /*
     * "retransmission counter > maximum of retries": the counter counts the PDU's retransmissions, so a PDU
     * is sent again `retries` times and the next timeout resets (clause 5.3.2.4: "at least one retry").
     */
    if (q->retries >= conn->config.retries) {
        /* Send <RST> SEQ = SND_NXT_SEQ_NB reason '05', "Deallocate connection record", signal, CLOSE_WAIT. */
        send_reset(conn, false, conn->snd_nxt_seq_nb, 0u, URDOS_CATTP_REASON_MAXIMUM_RETRIES_EXCEEDED);
        conn->signals |= URDOS_CATTP_SIGNAL_RESET;
        deallocate_to_close_wait(conn);
        return false;
    }
    q->retries++;
    q->timer = 0u;
    emit(conn, q->pdu.octets, q->pdu.len);
    return true;
}

void urdos_cattp_tick(urdos_cattp_conn *conn, uint16_t ticks)
{
    unsigned i;

    if (conn->state == URDOS_CATTP_CLOSE_WAIT) {
        /* Figure 37. */
        conn->close_timer = (uint16_t)((conn->close_timer + ticks > 0xFFFFu) ? 0xFFFFu : conn->close_timer + ticks);
        if (conn->close_timer >= conn->config.close_wait) {
            deallocate(conn);
        }
        return;
    }
    if (conn->state != URDOS_CATTP_OPEN && conn->state != URDOS_CATTP_SYN_SENT && conn->state != URDOS_CATTP_SYN_RCVD) {
        return;
    }
    if (!retransmit(conn, &conn->syn, ticks)) {
        return;
    }
    for (i = 0u; i < URDOS_CATTP_QUEUE; i++) {
        if (!retransmit(conn, &conn->queue[i], ticks)) {
            return;
        }
    }
}

bool urdos_cattp_take(urdos_cattp_conn *conn, uint8_t *out, uint16_t cap, uint16_t *len)
{
    uint8_t i;

    *len = 0u;
    if (conn->outbox_count == 0u || conn->outbox[0].len > cap) {
        return false;
    }
    memcpy(out, conn->outbox[0].octets, conn->outbox[0].len);
    *len = conn->outbox[0].len;
    for (i = 1u; i < conn->outbox_count; i++) {
        conn->outbox[i - 1u] = conn->outbox[i];
    }
    conn->outbox_count--;
    return true;
}

uint8_t urdos_cattp_signals(urdos_cattp_conn *conn)
{
    uint8_t signals = conn->signals;

    conn->signals = 0u;
    return signals;
}

const uint8_t *urdos_cattp_peer_identification(const urdos_cattp_conn *conn, uint8_t *len)
{
    *len = conn->peer_ident_len;
    return conn->peer_ident;
}

bool urdos_cattp_all_acknowledged(const urdos_cattp_conn *conn)
{
    unsigned i;

    for (i = 0u; i < URDOS_CATTP_QUEUE; i++) {
        if (conn->queue[i].used) {
            return false;
        }
    }
    return !conn->syn.used;
}
