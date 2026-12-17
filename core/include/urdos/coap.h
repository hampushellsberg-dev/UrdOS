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
 * UrdOS: the CoAP client of ESipa over CoAP (SGP.32 v1.3 clause 6.2, A45 and A75's ipaRetrieveCoaps),
 * sans-IO like the TLS client: it writes the messages to send into the caller's buffer and reads the
 * messages that came, one datagram each (RFC 7252 clause 3: "each CoAP message occupies the data
 * section of one UDP datagram"; over DTLS one record each, clause 9.1), and keeps one exchange: one
 * ESipa request (a POST to /gsma/rsp2/asn1, SGP.32 v1.3 clause 6.1.1) and its response.
 *
 * What clause 6.2 asks of the binding, and where it is:
 *   - the HTTP path as Uri-Path options, no Uri-Query; Uri-Host only for a name, Uri-Port only for another port than
 *     5684 (RFC 7252 clause 6.2, "coaps");
 *   - X-Admin-Protocol as option 2056, opaque, 3 octets '01 03 00' (v1.3.0); no User Agent; no Content-Format (SHOULD be
 *     omitted); no Content-Length;
 *   - block-wise transfer (RFC 7959) when the payload does not fit one message, with Request-Tag (RFC 9175 clause 3) on
 *     every message of the operation, the Block2 phase included (clause 3.4);
 *   - the Echo option (RFC 9175 clause 2): a 4.01 with Echo makes the request go again with it; an Echo in any other
 *     response is echoed in the next request (clause 2.3, both SHOULD).
 * Messages: Confirmable requests (RFC 7252 clause 4.2) with ACK_TIMEOUT 2 s, ACK_RANDOM_FACTOR 1.5 and MAX_RETRANSMIT 4
 * (clause 4.8), a piggybacked response in the ACK or an empty ACK and a separate response (clause 5.2), which is
 * acknowledged (a Confirmable one) or rejected with a Reset (one that matches no request, clause 4.2).
 *
 * The caller keeps the request body until the exchange is done (urdos_coap_begin), runs the retransmission timer on its
 * own clock (urdos_coap_timer, urdos_coap_expire), and takes the response's payload as it comes, block by block and in
 * order (urdos_coap_take): nothing of it is kept here.
 */
#ifndef URDOS_COAP_H
#define URDOS_COAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* RFC 7252 clause 6.2: the default port of "coaps". */
#define URDOS_COAP_PORT 5684u
/* RFC 7252 clause 4.8, Table 2. */
#define URDOS_COAP_ACK_TIMEOUT_MS 2000u
#define URDOS_COAP_MAX_RETRANSMIT 4u
/* RFC 9175 clause 2.2.1: the Echo option's value, 1 to 40 octets. */
#define URDOS_COAP_ECHO_MAX 40u
/*
 * The block size of the request's blocks and the one asked for the response's (RFC 7959 clause 2.2, SZX: 2^(SZX+4)): 512
 * octets a request block, so that a message with its options stays within the DTLS client's 1024-octet record
 * (MBEDTLS_SSL_OUT_CONTENT_LEN); 1024 a response block, within the input buffer and the terminal's 1400-octet channel
 * buffer (URDOS_IPAE_BUFFER) with DTLS's overhead.
 */
#define URDOS_COAP_SZX_REQUEST 5u
#define URDOS_COAP_SZX_RESPONSE 6u
/* The longest message the client writes: the DTLS client's record (a request whose message is longer goes in blocks). */
#define URDOS_COAP_MESSAGE_MAX 1024u
/* The most Echo challenges one exchange answers before it gives up (a server that never takes its own Echo). */
#define URDOS_COAP_ECHO_ROUNDS 2u

/*
 * SCP82, GP Card Specification v2.3 Amendment M v1.0 clause 3.4, page 11: the
 * longest SCP82-Params option the client reads or writes. Table 3-5 bounds '81' (16)
 * and '83' (1) and leaves '80' and '82' "1-n"; two TLVs of 255 with the rest fit.
 */
#define URDOS_COAP_SCP82_PARAMS_MAX 540u
/*
 * X(number, name, critical, repeatable, min, max): the options the client writes or reads (RFC 7252 clause 5.10 Table 4,
 * RFC 7959 clause 4 Table 1 and Table 3, RFC 9175 Tables 1 and 2, SGP.32 v1.3 clause 6.2). An option of a response not
 * in the table: elective (an even number) is passed over; critical (odd, RFC 7252 clause 5.4.1) rejects the response.
 * Amendment M v1.0 Table 3-3 (Uri-Host, Location-Path, Uri-Path, Uri-Query, Location-Query) and Table 3-4 (SCP82-Params,
 * "Critical and Unsafe-to-Forward", "shall occur once"), for an exchange of SCP82 only: an ESipa exchange still rejects
 * a response with Uri-Query or SCP82-Params as it rejected every critical option it did not know.
 */
#define URDOS_COAP_OPTION_TABLE(X)                           \
    X(3u, URI_HOST, true, false, 1u, 255u)                   \
    X(7u, URI_PORT, true, false, 0u, 2u)                     \
    X(8u, LOCATION_PATH, false, true, 0u, 255u)              \
    X(11u, URI_PATH, true, true, 0u, 255u)                   \
    X(12u, CONTENT_FORMAT, false, false, 0u, 2u)             \
    X(14u, MAX_AGE, false, false, 0u, 4u)                    \
    X(15u, URI_QUERY, true, true, 0u, 255u)                  \
    X(20u, LOCATION_QUERY, false, true, 0u, 255u)            \
    X(23u, BLOCK2, true, false, 0u, 3u)                      \
    X(27u, BLOCK1, true, false, 0u, 3u)                      \
    X(28u, SIZE2, false, false, 0u, 4u)                      \
    X(60u, SIZE1, false, false, 0u, 4u)                      \
    X(252u, ECHO, false, false, 1u, 40u)                     \
    X(292u, REQUEST_TAG, false, true, 0u, 8u)                \
    X(2055u, SCP82_PARAMS, true, false, 0u, URDOS_COAP_SCP82_PARAMS_MAX) \
    X(2056u, X_ADMIN_PROTOCOL, false, false, 3u, 3u)

enum {
#define URDOS_COAP_OPTION_ENUM(number, name, critical, repeatable, min, max) URDOS_COAP_OPTION_##name = (number),
    URDOS_COAP_OPTION_TABLE(URDOS_COAP_OPTION_ENUM)
#undef URDOS_COAP_OPTION_ENUM
    URDOS_COAP_OPTION_END
};

/* RFC 7252 clause 3: the message types; clause 12.1: the codes the client sends or reads by name ("c.dd" as c << 5 | dd). */
#define URDOS_COAP_CON 0u
#define URDOS_COAP_NON 1u
#define URDOS_COAP_ACK 2u
#define URDOS_COAP_RST 3u
#define URDOS_COAP_CODE(c, dd) ((uint8_t)(((c) << 5) | (dd)))
#define URDOS_COAP_EMPTY URDOS_COAP_CODE(0u, 0u)
#define URDOS_COAP_POST URDOS_COAP_CODE(0u, 2u)
#define URDOS_COAP_CONTINUE URDOS_COAP_CODE(2u, 31u)      /* RFC 7959 clause 2.9.1 */
#define URDOS_COAP_UNAUTHORIZED URDOS_COAP_CODE(4u, 1u)   /* RFC 9175 clause 2.3, with Echo */
#define URDOS_COAP_INCOMPLETE URDOS_COAP_CODE(4u, 8u)     /* RFC 7959 clause 2.9.2 */
#define URDOS_COAP_TOO_LARGE URDOS_COAP_CODE(4u, 13u)     /* RFC 7959 clause 2.9.3 */

/* A message as read (urdos_coap_parse): its header, token, the options of the table, the payload. */
typedef struct urdos_coap_message {
    uint8_t type;
    uint8_t code;
    uint16_t mid;
    uint8_t token_len;
    uint8_t token[8];
    bool has_block1, has_block2, has_echo, has_size2;
    uint32_t block1;      /* the option's value (NUM << 4 | M << 3 | SZX) */
    uint32_t block2;
    uint32_t size2;
    uint8_t echo_len;
    uint8_t echo[URDOS_COAP_ECHO_MAX];
    bool unknown_critical; /* a critical option the client does not know: the response is rejected */
    bool bad_option;       /* an option of the table out of its length, or repeated where it is not repeatable */
    /*
     * Amendment M v1.0 clause 3.4: Uri-Query or SCP82-Params seen (an ESipa exchange rejects
     * such a response); the SCP82-Params option's value; how many Location-Path and
     * Location-Query options came (urdos_coap_option_next walks them in order, from `options`).
     */
    bool scp82_only;
    bool has_scp82;
    const uint8_t *scp82;
    uint16_t scp82_len;
    uint8_t location_paths;
    uint8_t location_queries;
    const uint8_t *options; /* the options' octets, from the first option's header to the marker or the end */
    size_t options_len;
    const uint8_t *payload;
    size_t payload_len;
} urdos_coap_message;

typedef enum {
    URDOS_COAP_PARSED = 0,
    URDOS_COAP_NOT_COAP,      /* shorter than the header, or a version other than 1: "silently ignored" (clause 3) */
    URDOS_COAP_FORMAT_ERROR   /* a message format error of clause 3 or 3.1 (TKL 9-15, a delta or length nibble of 15,
                                 an option past the end, a marker with no payload, an Empty message with bytes) */
} urdos_coap_parse_result;

urdos_coap_parse_result urdos_coap_parse(const uint8_t *in, size_t len, urdos_coap_message *m);

/* Where the exchange stands. */
typedef enum {
    URDOS_COAP_IDLE = 0,
    URDOS_COAP_SEND,      /* a message waits to be written (urdos_coap_next) */
    URDOS_COAP_WAIT,      /* the request is out: a message of the server, or the timer */
    URDOS_COAP_DONE,      /* the response is whole: urdos_coap_code; its payload was handed out by urdos_coap_take */
    URDOS_COAP_FAILED     /* urdos_coap_why says why */
} urdos_coap_state;

typedef enum {
    URDOS_COAP_WHY_NONE = 0,
    URDOS_COAP_WHY_TIMEOUT,   /* no ACK nor response after MAX_RETRANSMIT retransmissions (clause 4.2) */
    URDOS_COAP_WHY_RESET,     /* the server reset the request (clause 4.2) */
    URDOS_COAP_WHY_PROTOCOL,  /* a response that breaks RFC 7959 (a block out of order, a size that does not match) */
    URDOS_COAP_WHY_ECHO,      /* the server asked for its Echo more than URDOS_COAP_ECHO_ROUNDS times */
    URDOS_COAP_WHY_CALLER     /* the caller broke the contract: no body, a buffer too small, a message out of turn */
} urdos_coap_why;

/*
 * The client: what is kept over the exchanges of one association (the next Message ID and token, the Request-Tag counter,
 * the last Echo of the server) and the exchange under way.
 */
typedef struct urdos_coap {
    uint16_t message_max; /* the longest message the client writes, URDOS_COAP_MESSAGE_MAX or less (urdos_coap_limit) */
    uint8_t szx_response; /* the response block size asked, URDOS_COAP_SZX_RESPONSE or less */
    uint16_t next_mid;
    uint16_t next_token;
    uint16_t next_tag;
    uint8_t echo_len;
    uint8_t echo[URDOS_COAP_ECHO_MAX];
    /* The target, read in place until the exchange ends. */
    const char *host;
    uint8_t host_len;     /* 0: an address, no Uri-Host */
    uint16_t port;
    /*
     * An exchange of SCP82 (Amendment M v1.0 clauses 3.3, 3.4; urdos_coap_begin_scp82): the URI as the 'AC' value of
     * Table 3-6 ('8C' Uri-Path and '8D' Uri-Query TLVs, read in place), the SCP82-Params option's value (written even
     * when empty), no X-Admin-Protocol, no Uri-Port, no Block2 before the server asks for one, a body that may be empty.
     */
    bool scp82;
    const uint8_t *uri;
    uint16_t uri_len;
    const uint8_t *params;
    uint16_t params_len;
    /* The exchange. */
    const uint8_t *body;
    size_t body_len;
    uint8_t state;        /* urdos_coap_state */
    uint8_t why;          /* urdos_coap_why */
    uint8_t code;         /* the final response's code */
    uint8_t szx1;         /* the request's block size, as the server may have lowered it */
    uint8_t szx2;         /* the response's */
    bool blockwise;       /* the request goes in Block1 blocks, with a Request-Tag */
    bool block2_phase;    /* the response comes in Block2 blocks: the requests carry no payload */
    bool acked;           /* an empty ACK came: a separate response follows, no retransmission */
    bool ack_due;         /* an empty ACK (or a Reset) to a Confirmable message of the server waits to be written */
    bool reset_due;
    uint8_t echo_rounds;
    uint8_t retransmits;
    uint16_t mid;         /* of the request message out */
    uint16_t token;
    uint16_t tag;
    uint16_t answer_mid;  /* of the server's message to acknowledge, and of the last one acknowledged */
    uint16_t acked_con_mid;
    bool any_con_acked;
    uint32_t block1;      /* the request block out (its NUM) */
    uint32_t block2;      /* the response block wanted next */
    uint32_t received;    /* response octets handed out */
    uint32_t timeout_ms;  /* the timer of the request out, 0: none */
    uint32_t sent;        /* request messages written in this exchange, retransmissions included */
} urdos_coap;

/*
 * A new association (a new DTLS session): the Message ID and the token begin at `mid` and `token` (the card's random
 * numbers: clause 4.4, "the initial Message ID SHOULD be randomized"), no Echo.
 */
void urdos_coap_init(urdos_coap *c, uint16_t mid, uint16_t token);
/*
 * A new exchange: POST /gsma/rsp2/asn1 to `host` (a name, or an address: then no Uri-Host) and `port` with `body`. False:
 * no body, a host longer than 255, an exchange under way.
 */
bool urdos_coap_begin(urdos_coap *c, const char *host, size_t host_len, bool host_is_address, uint16_t port, const uint8_t *body,
                      size_t body_len);
/*
 * Amendment M v1.0 clauses 3.3, 3.4: a new exchange of SCP82, a POST to `host` (Uri-Host when given,
 * as the Administration Host of Table 3-3 is; Annex A.1 writes "172.96.0.1" so) with the Uri-Path and
 * Uri-Query of `uri` (an 'AC' value of Table 3-6: '8C' and '8D' TLVs of one-octet tags, '8C'
 * first; an empty one is the path "/"), the SCP82-Params option of `params` (Table 3-4, "shall occur once in
 * each SCP82 CoAP request ... (even if empty)") and the body, which may be empty (Annex A.1's first
 * request has none). False: a URI that does not read, a host or URI too long, an exchange under way.
 */
bool urdos_coap_begin_scp82(urdos_coap *c, const char *host, size_t host_len, const uint8_t *uri, size_t uri_len, const uint8_t *params,
                            size_t params_len, const uint8_t *body, size_t body_len);
/*
 * The association's bounds (after urdos_coap_init): the longest message to write (the DTLS record's room: the IPAe's
 * datagrams of one SEND DATA each) and the response block size to ask (the reader's buffer). A request block is then the
 * largest of RFC 7959 clause 2.2's sizes, at most URDOS_COAP_SZX_REQUEST, whose message fits; none fits: the exchange
 * fails with CALLER at its first message.
 */
void urdos_coap_limit(urdos_coap *c, uint16_t message_max, uint8_t szx_response);
/*
 * The next message to send into out (at most cap octets): an empty ACK or Reset that is due, else the request message
 * when the state is SEND (which then becomes WAIT and starts the timer). 0: nothing to send now (or cap too small: the
 * exchange fails with CALLER). `random` gives the timer its random part (clause 4.2: between ACK_TIMEOUT and
 * ACK_TIMEOUT * ACK_RANDOM_FACTOR); NULL takes ACK_TIMEOUT.
 */
size_t urdos_coap_next(urdos_coap *c, uint8_t *out, size_t cap, uint16_t random);
/*
 * One message that came. *payload and *payload_len: a piece of the response's payload, the next in order, valid until
 * the next call (none: NULL, 0). The state after it.
 */
urdos_coap_state urdos_coap_take(urdos_coap *c, const uint8_t *in, size_t len, const uint8_t **payload, size_t *payload_len);
/*
 * The same, and the message as read into *response when it was taken as a response to
 * the request out (its code 0 otherwise), so that an SCP82 session reads the response's
 * Location-Path, Location-Query and SCP82-Params; its pointers are into `in`.
 */
urdos_coap_state urdos_coap_take_message(urdos_coap *c, const uint8_t *in, size_t len, const uint8_t **payload, size_t *payload_len,
                                         urdos_coap_message *response);
/* The next option of a parsed message after *at (0 for the first): its number and value; false at the end. */
bool urdos_coap_option_next(const urdos_coap_message *m, size_t *at, uint16_t *number, const uint8_t **value, size_t *len);
/* The timer of the request out, in milliseconds (0: none runs); its expiry, which sends again or fails. */
uint32_t urdos_coap_timer(const urdos_coap *c);
urdos_coap_state urdos_coap_expire(urdos_coap *c);
urdos_coap_state urdos_coap_state_of(const urdos_coap *c);
/* The final response's code (2.04, 4.04, ...), 0 before one came. */
uint8_t urdos_coap_code(const urdos_coap *c);
urdos_coap_why urdos_coap_why_of(const urdos_coap *c);
/* The exchange is over (done or failed): the next urdos_coap_begin may come; the association's numbers stay. */
void urdos_coap_finish(urdos_coap *c);

/* ---- the codec's parts, public for their tests ---- */
/* The Block option's value (RFC 7959 clause 2.2): NUM << 4 | M << 3 | SZX. */
#define URDOS_COAP_BLOCK(num, more, szx) ((uint32_t)(((uint32_t)(num) << 4) | ((more) ? 8u : 0u) | ((szx) & 7u)))
/* One option at `number` after `previous` into out (RFC 7252 clause 3.1: delta and length, each 0-12, 13+8 bits, 14+16
 * bits). Its length, 0 when it does not fit or the order is wrong. */
size_t urdos_coap_put_option(uint8_t *out, size_t cap, uint16_t previous, uint16_t number, const uint8_t *value, size_t len);
/* A uint option's value in as few octets as possible (RFC 7252 clause 3.2); its length (0 for the value 0). */
size_t urdos_coap_uint(uint32_t value, uint8_t out[4]);

#endif
