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
 * UrdOS: CAT_TP, the transport protocol for CAT applications (ETSI TS 102 127 V15.0.0), one connection record.
 *
 * The engine is the protocol alone: the PDUs (clauses 5.6 to 5.12), the connection record (clause 5.3.1.4), the
 * events of the upper layer, of an arriving PDU and of the timers, each processed as Figures 9 to 37 of clause 5.4
 * draw it, and segmentation (clause 5.2). It holds no lower layer: what it sends waits in an outbox for the BIP side
 * (core/src/bip.c, clause 6: one PDU is one packet SDU on the channel), and a timer is a count of ticks the caller
 * gives it, since the card has no clock (clause 6.2 leaves the accuracy to the implementation). Its state is RAM of
 * the card session, in urdos_card.bip.
 */
#ifndef URDOS_CATTP_H
#define URDOS_CATTP_H

#include <stdbool.h>
#include <stdint.h>

/* Clause 5.6.2: the header length of a PDU without a variable header area, '12'. */
#define URDOS_CATTP_HEADER 18u
/* Clause 5.4.2.3: MIN_PDU_LENGTH, the size of a SYN PDU without identification data, '17'. */
#define URDOS_CATTP_MIN_PDU_LENGTH 0x17u
/* Clause 5.3.1.7: SUP_VRS_NB, the one version this entity supports. */
#define URDOS_CATTP_VERSION 0x00u
/* Clause 5.3.1.2: well-known ports 1 to 1 023, allocable ones 1 024 to 65 535. */
#define URDOS_CATTP_ALLOCABLE_FIRST 1024u

/* What the card accepts and holds, its RCV_PDU_SIZE_MAX and RCV_SDU_SIZE_MAX at most (clauses 5.7.1.4, 5.7.1.5). */
#define URDOS_CATTP_PDU_MAX 256u
#define URDOS_CATTP_SDU_MAX 1024u
/* PDUs held out of sequence, and the most the card's window ever announces (clause 5.3.3). */
#define URDOS_CATTP_WINDOW 4u
/* PDUs of the transmission queue: sent and not acknowledged, or waiting for the window (clause 5.4.1.4). */
#define URDOS_CATTP_QUEUE 4u
/* PDUs that wait for the lower layer. */
#define URDOS_CATTP_OUTBOX 4u
/*
 * The most identification data a SYN PDU carries (clause 5.5: an LV in the variable header area): the 8-bit
 * Header Length (Figure 38) of 'FF' less the SYN's header without identification, MIN_PDU_LENGTH '17'
 * (clause 5.4.2.3). "It is up to the application to specify the syntax and semantics of the identification
 * data" (clause 5.5): the engine sends the application's whole and keeps the peer's whole for it.
 */
#define URDOS_CATTP_IDENT_MAX (0xFFu - URDOS_CATTP_MIN_PDU_LENGTH)

/* Clause 5.6.1, Figure 39: the bits of the first octet. */
#define URDOS_CATTP_SYN 0x80u
#define URDOS_CATTP_ACK 0x40u
#define URDOS_CATTP_EACK 0x20u
#define URDOS_CATTP_RST 0x10u
#define URDOS_CATTP_NUL 0x08u
#define URDOS_CATTP_SEG 0x04u
#define URDOS_CATTP_VERSION_MASK 0x03u

/* X(value, name): the reason codes of clause 5.10.1.4 whole; '07' to 'FF' are RFU. */
#define URDOS_CATTP_REASON_TABLE(X)              \
    X(0x00u, NORMAL_ENDING)                      \
    X(0x01u, SET_UP_FAILED_ILLEGAL_PARAMETERS)   \
    X(0x02u, TEMPORARILY_UNABLE)                 \
    X(0x03u, PORT_NOT_AVAILABLE)                 \
    X(0x04u, UNEXPECTED_PDU)                     \
    X(0x05u, MAXIMUM_RETRIES_EXCEEDED)           \
    X(0x06u, VERSION_NOT_SUPPORTED)
#define URDOS_CATTP_REASON_NAME(value, name) URDOS_CATTP_REASON_##name = (value),
enum { URDOS_CATTP_REASON_TABLE(URDOS_CATTP_REASON_NAME) };
#undef URDOS_CATTP_REASON_NAME
/* The first RFU reason code. */
#define URDOS_CATTP_REASON_RFU 0x07u

/*
 * X(flags): Figure 45 whole, the combinations of SYN, ACK, EACK, RST and NUL a PDU may carry (SEG apart, clause 5.6.1:
 * "only for PDUs containing data"); any other combination makes the PDU invalid (clause 5.4.2.0). 9 rows.
 */
#define URDOS_CATTP_COMBINATION_TABLE(X)                                    \
    X(URDOS_CATTP_SYN)                                                      \
    X(URDOS_CATTP_SYN | URDOS_CATTP_ACK)                                    \
    X(URDOS_CATTP_ACK)                                                      \
    X(URDOS_CATTP_ACK | URDOS_CATTP_EACK)                                   \
    X(URDOS_CATTP_RST)                                                      \
    X(URDOS_CATTP_RST | URDOS_CATTP_ACK)                                    \
    X(URDOS_CATTP_NUL | URDOS_CATTP_ACK)                                    \
    X(URDOS_CATTP_NUL | URDOS_CATTP_ACK | URDOS_CATTP_EACK)
/* Figure 45 lists ACK with data unsegmented and segmented, and ACK/EACK with data unsegmented: data rides on ACK. */

/* Clause 5.3.1.4.1: the states of a connection. */
typedef enum {
    URDOS_CATTP_CLOSED = 0,
    URDOS_CATTP_LISTEN,
    URDOS_CATTP_SYN_SENT,
    URDOS_CATTP_SYN_RCVD,
    URDOS_CATTP_OPEN,
    URDOS_CATTP_CLOSE_WAIT
} urdos_cattp_state;

/* The returns of an upper layer request (clause 5.4.1, Figures 9 to 23; Annex B). */
typedef enum {
    URDOS_CATTP_DONE = 0,
    URDOS_CATTP_ERROR_ALREADY_OPENED,
    URDOS_CATTP_ERROR_CLOSING,
    URDOS_CATTP_ERROR_NOT_OPENED,
    URDOS_CATTP_ERROR_INSUFFICIENT_RESOURCES,
    URDOS_CATTP_ERROR_LOCAL_PORT,
    URDOS_CATTP_ERROR_DESTINATION_PORT,
    URDOS_CATTP_ERROR_NO_DATA,
    /* Figure 21: the window is full now; and an SDU larger than the peer takes (clause 5.7.1.5). */
    URDOS_CATTP_ERROR_INSUFFICIENT_RESOURCES_NOW,
    URDOS_CATTP_ERROR_SDU_SIZE
} urdos_cattp_return;

/* The signals to the upper layer (clause 5.4.0: "signal"), a bit each, gathered until read. */
#define URDOS_CATTP_SIGNAL_RESET 0x01u
#define URDOS_CATTP_SIGNAL_REFUSED 0x02u
#define URDOS_CATTP_SIGNAL_SDU 0x04u
/* Annex B.1: "Signal the application once a connection was established"; and for the active side the same. */
#define URDOS_CATTP_SIGNAL_OPENED 0x08u

/* A PDU as read by urdos_cattp_parse; pointers into the octets it was read from. */
typedef struct {
    uint8_t flags;   /* SYN to SEG */
    uint8_t version; /* bits 1 and 2 */
    uint8_t header_len;
    uint16_t source;
    uint16_t destination;
    uint16_t data_len;
    uint16_t seq;
    uint16_t ack;
    uint16_t window;
    uint16_t checksum;
    /* SYN: clauses 5.7.1.4 to 5.7.1.6. */
    uint16_t max_pdu;
    uint16_t max_sdu;
    uint8_t ident_len;
    const uint8_t *ident;
    /* EACK: clause 5.9.1.4, the count of 16-bit sequence numbers. */
    uint8_t eack_count;
    const uint8_t *eack;
    /* RST: clause 5.10.1.4. */
    uint8_t reason;
    const uint8_t *data;
} urdos_cattp_pdu;

/* Why urdos_cattp_parse refused a PDU (clause 5.4.2.0, the checks of the pre-treatment). */
typedef enum {
    URDOS_CATTP_VALID = 0,
    URDOS_CATTP_INVALID_SHORT,       /* less than a header, or than its header length */
    URDOS_CATTP_INVALID_FLAGS,       /* a combination outside Figure 45, or SEG without data */
    URDOS_CATTP_INVALID_HEADER_LEN,  /* not the length of its kind, odd EACK information */
    URDOS_CATTP_INVALID_DATA_LEN,    /* data on SYN, RST or NUL */
    URDOS_CATTP_INVALID_LENGTH,      /* the lower layer's length is not header and data */
    URDOS_CATTP_INVALID_CHECKSUM,
    URDOS_CATTP_INVALID_SIZE         /* more than RCV_PDU_SIZE_MAX */
} urdos_cattp_validity;

/* A PDU the engine sends or holds for retransmission. */
typedef struct {
    uint16_t len;
    uint8_t octets[URDOS_CATTP_PDU_MAX];
} urdos_cattp_buffer;

/* A PDU of the transmission queue (clauses 5.3.2.4, 5.4.1.4): its data until sent, then the PDU and its timer. */
typedef struct {
    bool used;
    bool sent;
    uint16_t seq;
    uint8_t retries;
    uint16_t timer;
    urdos_cattp_buffer pdu;
} urdos_cattp_queued;

/* A data PDU received out of sequence (clause 5.3.1.4.3, RCV_OUT_OF_SEQ_PDU_SEQ_NBs), its data kept. */
typedef struct {
    bool used;
    uint16_t seq;
    bool seg;
    uint16_t len;
    uint8_t data[URDOS_CATTP_PDU_MAX - URDOS_CATTP_HEADER];
} urdos_cattp_held;

/* The parameters of an entity, the caller's choice (clause 5.3.2.4: "configurable"). */
typedef struct {
    uint16_t pdu_max;      /* RCV_PDU_SIZE_MAX, at most URDOS_CATTP_PDU_MAX, at least URDOS_CATTP_MIN_PDU_LENGTH */
    uint16_t sdu_max;      /* RCV_SDU_SIZE_MAX, at most URDOS_CATTP_SDU_MAX */
    uint8_t retries;       /* the maximum number of retries, at least 1 */
    uint16_t retransmit;   /* ticks before a PDU is sent again */
    uint16_t close_wait;   /* ticks of the CLOSE-WAIT state */
} urdos_cattp_config;

/* The connection record (clause 5.3.1.4) and what the engine keeps around it. */
typedef struct {
    uint8_t state; /* urdos_cattp_state */
    urdos_cattp_config config;
    uint16_t local_port;
    uint16_t remote_port;      /* 0: any client port (a passive open that named none) */
    /* Clause 5.3.1.4.2. */
    uint16_t snd_ini_seq_nb;
    uint16_t snd_nxt_seq_nb;
    uint16_t snd_una_pdu_seq_nb;
    uint16_t snd_pdu_size_max;
    uint16_t snd_sdu_size_max;
    uint16_t snd_win_size;
    /* Clause 5.3.1.4.3. */
    uint16_t rcv_ini_seq_nb;
    uint16_t rcv_cur_seq_nb;
    uint16_t rcv_pdu_size_max;
    uint16_t rcv_sdu_size_max;
    uint16_t rcv_win_size;
    /* The right border last announced, which never goes back (clause 5.3.3). */
    uint16_t rcv_border;
    bool rcv_border_set;
    urdos_cattp_held held[URDOS_CATTP_WINDOW];
    /* The SDU being reassembled, and whether it is complete and waits for a Receive request. */
    uint16_t sdu_len;
    bool sdu_complete;
    uint8_t sdu[URDOS_CATTP_SDU_MAX];
    /* The SYN or SYN/ACK the entity sent, which a timeout sends again until it is acknowledged. */
    urdos_cattp_queued syn;
    urdos_cattp_queued queue[URDOS_CATTP_QUEUE];
    urdos_cattp_buffer outbox[URDOS_CATTP_OUTBOX];
    uint8_t outbox_count;
    /* PDUs that found the outbox full: none goes missing unnoticed. */
    uint16_t outbox_dropped;
    /* The identification data of the peer's SYN or SYN/ACK (clause 5.5), kept whole for the application. */
    uint8_t peer_ident_len;
    uint8_t peer_ident[URDOS_CATTP_IDENT_MAX];
    uint16_t close_timer;
    uint8_t signals;
    /* The reason of the last RST the peer sent, and of the last the entity sent (for the PUSH's report). */
    uint8_t peer_reason;
    uint8_t sent_reason;
} urdos_cattp_conn;

/* Clause 5.3.2.2: the 16-bit TCP checksum of the octets (the checksum field as zeros), no pseudo header. */
uint16_t urdos_cattp_checksum(const uint8_t *octets, uint16_t len);
/* The pre-treatment of clause 5.4.2.0 for a PDU of `len` octets from the lower layer; `rcv_pdu_size_max` 0 skips the size check. */
urdos_cattp_validity urdos_cattp_parse(const uint8_t *octets, uint16_t len, uint16_t rcv_pdu_size_max, urdos_cattp_pdu *pdu);
/* Whether a flag combination (SEG apart) is a row of Figure 45. */
bool urdos_cattp_combination_valid(uint8_t flags);

/* A record in the CLOSED state with the given parameters; false when they are outside what the card holds. */
bool urdos_cattp_init(urdos_cattp_conn *conn, const urdos_cattp_config *config);
/*
 * The Open request (Figures 9 to 11). Passive: `local` is the server's own port, `remote` a client port to accept
 * only, or 0. Active: `remote` the server's port, `local` the card's own or 0 to allocate one from `allocate` (any
 * value, folded into the allocable range); `ident` the identification data of the SYN (clause 5.5), sent as given,
 * refused (URDOS_CATTP_ERROR_LOCAL_PORT) when the SYN with it would exceed the record's PDU size. `iss` is the initial
 * sequence number (clause 5.3.2.1), which the caller draws.
 */
urdos_cattp_return urdos_cattp_open_passive(urdos_cattp_conn *conn, uint16_t local, uint16_t remote, uint16_t iss);
urdos_cattp_return urdos_cattp_open_active(urdos_cattp_conn *conn, uint16_t local, uint16_t remote, uint16_t allocate,
                                           uint16_t iss, const uint8_t *ident, uint8_t ident_len);
/* The Close request (Figures 12 to 16). */
urdos_cattp_return urdos_cattp_close(urdos_cattp_conn *conn);
/* The Send request of an SDU (Figures 21 to 23, segmentation of clause 5.2.3). */
urdos_cattp_return urdos_cattp_send(urdos_cattp_conn *conn, const uint8_t *sdu, uint16_t len);
/* The Send NUL request (Figure 21a; Annex B.5, Status). */
urdos_cattp_return urdos_cattp_send_nul(urdos_cattp_conn *conn);
/* The Receive request (Figures 17 to 20): the next whole SDU into out (cap octets), its length in *len. */
urdos_cattp_return urdos_cattp_receive(urdos_cattp_conn *conn, uint8_t *out, uint16_t cap, uint16_t *len);
/* A PDU from the lower layer (Figures 24 to 35). */
void urdos_cattp_arrival(urdos_cattp_conn *conn, const uint8_t *octets, uint16_t len);
/* Ticks of the timers (Figures 36 and 37). */
void urdos_cattp_tick(urdos_cattp_conn *conn, uint16_t ticks);
/* The next PDU for the lower layer, removed from the outbox; false when none waits. */
bool urdos_cattp_take(urdos_cattp_conn *conn, uint8_t *out, uint16_t cap, uint16_t *len);
/* The signals raised since the last call, cleared. */
uint8_t urdos_cattp_signals(urdos_cattp_conn *conn);
/*
 * The identification data of the peer's SYN (a passive open) or SYN/ACK (an active one), as they came (clause 5.5);
 * *len 0 when the peer gave none or no connection was set up. Valid until the record is deallocated.
 */
const uint8_t *urdos_cattp_peer_identification(const urdos_cattp_conn *conn, uint8_t *len);
/* Whether every PDU of the transmission queue is acknowledged (clause 5.3.1.5, NOTE: before a Close request). */
bool urdos_cattp_all_acknowledged(const urdos_cattp_conn *conn);

#endif
