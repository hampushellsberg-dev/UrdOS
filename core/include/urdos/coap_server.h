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
 * UrdOS: the CoAP server of eIM Package Injection over CoAP with DTLS (GSMA SGP.32 v1.3 clauses 3.1.1.2, 3.1.2.2,
 * 4.1 ipaInjectCoaps, 5.14.4 and 6.2, row A404). The eIM calls ESipa.TransferEimPackage on the IPA ("Function
 * Provider Entity: IPA", clause 5.14.4), so on this association the IPAe is the CoAP server, while it stays the
 * DTLS client that authenticates the eIM ("The DTLS secure connection mode is used with server authentication. This
 * means that only the eIM is authenticated by the IPA", clause 3.1.2.2; "The client (e.g., IPA) either directly
 * trusts the server (i.e., eIM) Certificate or public key", clause 2.6.3.2): the IPAe opens the UDP channel and the
 * DTLS session as for a retrieval, and then waits for the eIM's requests on it (register page UX-43).
 *
 * Sans-IO as the client of urdos/coap.h, whose message reader and option writer it uses: the caller hands each message that
 * came over DTLS (one record, one message: RFC 7252 clause 9.1), takes the pieces of the request body in order, answers the
 * whole request with a code and a body it keeps in place, and writes the messages this server owes (urdos_coap_server_next).
 *
 * What it holds a request to, and where (SGP.32 v1.3 clause 6.2: "The ESipa interface binding over
 * CoAP SHALL follow the ESipa interface binding over HTTP"; clause 6.1.1: "POST /gsma/rsp2/asn1"):
 *   - POST alone (RFC 7252 clause 5.8.2), Uri-Path gsma / rsp2 / asn1 and no Uri-Query (clause 6.2, "URI-Query
 *     is not used"); Uri-Host and Uri-Port are taken as they come (the association names the server already);
 *   - Content-Format absent or 42 (clause 6.2: "If the Content-Format option is included, it SHALL be set to 42");
 *   - a critical option it does not know: 4.02 (RFC 7252 clause 5.4.1), SCP82-Params among them (no option of ESipa);
 *   - block-wise (RFC 7959 clauses 2.3 to 2.5): Block1 collected in order with 2.31 Continue, its size lowered
 *     to what one message of the eIM may carry into the reader's buffer; a block out of order, or a Request-Tag
 *     other than the operation's (RFC 9175 clause 3.3), 4.08; a body past the caller's room 4.13 with Size1
 *     (RFC 7252 clause 5.10.9); the response in Block2 blocks when it does not fit one message, Size2 with the
 *     first (RFC 7959 clause 4), the later blocks served from the kept body to requests without payload;
 *   - freshness by the Echo option (clause 6.2: "The CoAP Echo Option SHALL be used to enable
 *     lightweight freshness verifications as defined in RFC 9175"): the association's first request
 *     without the server's Echo gets 4.01 with a fresh Echo of the card's random numbers (RFC 9175
 *     clause 2.3); one request that returns it makes the association fresh for its lifetime;
 *   - X-Admin-Protocol (option 2056, '01 03 00') in every response (clause 6.2: "the highest
 *     version of SGP.32 supported by the sender"); no Content-Format (SHOULD be omitted).
 * Messages (RFC 7252 clauses 4 and 5.2): a Confirmable request is answered in its ACK when the answer is ready at the
 * next write, else by an empty ACK and a Confirmable separate response retransmitted on ACK_TIMEOUT doubled up to
 * MAX_RETRANSMIT (clause 4.2); a Non-confirmable request by a Non-confirmable response (clause 5.2.3); a duplicate of the
 * last request (its Message ID again, clause 4.5) gets the same reply again and never runs the function twice; a Reset or
 * a message format error in a Confirmable message is answered with a Reset (clause 4.2), in any other silently dropped.
 */
#ifndef URDOS_COAP_SERVER_H
#define URDOS_COAP_SERVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/coap.h"

/* The longest reply the server keeps for a duplicate (the IPAe's datagram room, URDOS_IPAE_COAP_MESSAGE, fits it). */
#define URDOS_COAP_SERVER_REPLY_MAX 200u
/* The Echo value it issues (RFC 9175 clause 2.2.1: 1 to 40 octets; 8 of the card's random numbers). */
#define URDOS_COAP_SERVER_ECHO_LEN 8u

/*
 * X(name, class, detail, clause): the refusals this server answers with, whole (RFC 7252 clause 12.1.2's codes it uses, RFC
 * 7959 clause 2.9, RFC 9175 clause 2.3). Each one ends the operation under way; the association stays.
 */
#define URDOS_COAP_SERVER_REFUSALS(X)                                                        \
    X(BAD_REQUEST, 4u, 0u, "RFC 7959 clause 2.4: a Block2 request past the kept response")   \
    X(UNAUTHORIZED, 4u, 1u, "RFC 9175 clause 2.3: no fresh Echo, one sent")                   \
    X(BAD_OPTION, 4u, 2u, "RFC 7252 clause 5.4.1: an unrecognized critical option")          \
    X(NOT_FOUND, 4u, 4u, "SGP.32 v1.3 clause 6.2: Uri-Path other than gsma/rsp2/asn1, or Uri-Query") \
    X(METHOD_NOT_ALLOWED, 4u, 5u, "SGP.32 v1.3 clause 6.1.1: POST only")                      \
    X(INCOMPLETE, 4u, 8u, "RFC 7959 clause 2.9.2: a Block1 out of order or of another Request-Tag") \
    X(TOO_LARGE, 4u, 13u, "RFC 7959 clause 2.9.3: the body past the room, Size1 given")       \
    X(UNSUPPORTED_FORMAT, 4u, 15u, "SGP.32 v1.3 clause 6.2: Content-Format other than 42")    \
    X(UNAVAILABLE, 5u, 3u, "RFC 7252 clause 5.9.3.4: a request while the last one is answered, or the session ends")

typedef enum {
#define URDOS_COAP_SERVER_REFUSAL_ENUM(name, cls, detail, clause) URDOS_COAP_SERVER_REFUSE_##name,
    URDOS_COAP_SERVER_REFUSALS(URDOS_COAP_SERVER_REFUSAL_ENUM)
#undef URDOS_COAP_SERVER_REFUSAL_ENUM
    URDOS_COAP_SERVER_REFUSALS_COUNT
} urdos_coap_server_refusal;

/* The code of a refusal (c << 5 | dd); 0 for a number outside the table. */
uint8_t urdos_coap_server_refusal_code(unsigned refusal);

/*
 * What a message that came gives the caller: octets of the request body, in order (`piece`, valid until the next call),
 * whether they are the first of a new request (`begin`: the caller makes room, its earlier answer is gone) and whether the
 * request is whole with them (`whole`: urdos_coap_server_respond follows).
 */
typedef struct urdos_coap_server_got {
    bool body;
    bool begin;
    bool whole;
    const uint8_t *piece;
    size_t piece_len;
} urdos_coap_server_got;

typedef enum {
    URDOS_COAP_SERVER_IDLE = 0, /* no operation under way */
    URDOS_COAP_SERVER_COLLECT,  /* a Block1 request is being collected */
    URDOS_COAP_SERVER_ANSWER,   /* the request is whole and its answer owed (urdos_coap_server_respond) */
    URDOS_COAP_SERVER_CONFIRM,  /* a Confirmable separate response is out and waits for its ACK */
    URDOS_COAP_SERVER_SERVED    /* answered; later Block2 blocks of the kept body may be asked */
} urdos_coap_server_state;

typedef struct urdos_coap_server {
    uint16_t message_max;  /* the longest message the server writes */
    uint16_t room;         /* the longest request body the caller takes */
    uint8_t szx_in;        /* the Block1 size it asks for (the largest the reader takes whole) */
    uint8_t szx_out;       /* the largest Block2 size whose message fits message_max */
    uint16_t next_mid;     /* of its own Confirmable and Non-confirmable messages */
    uint8_t echo[URDOS_COAP_SERVER_ECHO_LEN];
    bool fresh;            /* a request returned the Echo: the association is fresh */
    uint8_t state;         /* urdos_coap_server_state */
    /* The request under way: its message's type, Message ID and token, its Request-Tag, what came of its body. */
    uint8_t type;
    uint16_t mid;
    uint8_t token_len;
    uint8_t token[8];
    bool has_tag;
    uint8_t tag_len;
    uint8_t tag[8];
    uint32_t received;
    uint8_t block1_szx;    /* the request's Block1 size once lowered, and its last NUM, for the response's Block1 */
    uint32_t block1_num;
    bool blockwise_in;
    uint8_t szx2;          /* the response's block size (the client's Block2 or smaller) */
    /* The answer, kept in place by the caller until the next BEGIN. */
    uint8_t code;
    const uint8_t *body;
    size_t body_len;
    /* A reply owed now (an ACK, a refusal, a block), and the last reply kept for a duplicate of its request. */
    bool reply_due;
    bool empty_ack_due;    /* the request is whole and its answer not ready at the write: an empty ACK (clause 5.2.2) */
    bool separate;         /* that empty ACK went: the answer goes as a separate response */
    bool reset_due;
    uint16_t reset_mid;
    uint16_t empty_ack_mid;
    uint8_t reply[URDOS_COAP_SERVER_REPLY_MAX];
    uint16_t reply_len;
    bool has_last;
    uint16_t last_mid;     /* the Message ID of the request the kept reply answers */
    /* The separate response's retransmission (RFC 7252 clause 4.2). */
    uint16_t confirm_mid;
    uint32_t timeout_ms;
    uint8_t retransmits;
    bool timer_runs;
    bool confirm_due;      /* the separate response is to be written (first time or again) */
    /* Counters for the caller and the tests. */
    uint16_t requests;     /* requests that came whole */
    uint16_t refusals;
    uint16_t duplicates;
    bool gave_up;          /* a separate response not acknowledged after MAX_RETRANSMIT */
} urdos_coap_server;

/*
 * A new association: its Message IDs start at `mid` (RFC 7252 clause 4.4, randomized), its Echo value is `echo` (the card's
 * random numbers), the longest message it writes `message_max`, the longest message it reads whole `read_max` (the Block1
 * size it asks for follows from it) and the longest body the caller takes `room`. False: a bound too small for one block.
 */
bool urdos_coap_server_init(urdos_coap_server *s, uint16_t mid, const uint8_t echo[URDOS_COAP_SERVER_ECHO_LEN], uint16_t message_max,
                            uint16_t read_max, uint16_t room);
/*
 * One message that came (in, len); *got says what it gives the caller (got->body false: nothing). A message longer than the
 * reader's buffer is given by its first octets and `cut` true: refused with 4.13 and the Block1 size the server reads (RFC
 * 7959 clause 2.9.3).
 */
void urdos_coap_server_take(urdos_coap_server *s, const uint8_t *in, size_t len, bool cut, urdos_coap_server_got *got);
/*
 * The answer to the whole request: `code` (2.04 with the TransferEimPackageResponse, clause 6.2 after 6.1.1's 200) and the
 * body, kept in place by the caller until the next BEGIN. False out of turn.
 */
bool urdos_coap_server_respond(urdos_coap_server *s, uint8_t code, const uint8_t *body, size_t body_len);
/*
 * The caller cannot take the request (its session ends, or its room is gone): the operation is refused with `refusal`.
 */
void urdos_coap_server_refuse(urdos_coap_server *s, urdos_coap_server_refusal refusal);
/*
 * The next message owed, into out (at most cap octets): a Reset, a reply, an empty ACK, the separate response. 0: none.
 * `random` gives the separate response's timer its random part (RFC 7252 clause 4.2), as urdos_coap_next does.
 */
size_t urdos_coap_server_next(urdos_coap_server *s, uint8_t *out, size_t cap, uint16_t random);
/* The separate response's timer in milliseconds (0: none runs); its expiry, which sends it again or gives up. */
uint32_t urdos_coap_server_timer(const urdos_coap_server *s);
void urdos_coap_server_expire(urdos_coap_server *s);
/* No operation under way and nothing owed: the association may end (the IPAe's wait for a next request ran out). */
bool urdos_coap_server_idle(const urdos_coap_server *s);

#endif
