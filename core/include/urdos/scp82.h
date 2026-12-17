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
 * UrdOS: Remote Application Management over CoAP, GlobalPlatform Card Specification v2.3 Amendment M v1.0 (GPC_SPE_207,
 * SCP82): the Administration Session of Amendment B v1.2 (urdos/scp81.h) with CoAP (RFC 7252, urdos/coap.h) in the place of
 * HTTP and DTLS 1.2 with a pre-shared key (RFC 6347, urdos/tls_client.h urdos_tls_begin_psk) in the place of TLS, on a UDP
 * channel of the Bearer Independent Protocol (clause 3: "This specification is derived from [GPCS-B] by replacing the HTTP
 * protocol with the CoAP protocol ... and replacing the TLS protocol with the DTLS protocol").
 *
 * What is the same as SCP81 is SCP81's code: the triggering message and the domain's parameters with their completion
 * (clauses 3.7 and 3.8 change '84' and '89' only), the retry policies (clause 3.5), the command session (clause 3.6), the
 * DNS resolution (clause 3.10), the PSK keys and their loading (clauses 3.1 and 3.9). This header has what Amendment M
 * adds: its tables, the SCP82 Parameter TLVs' codec, the 'AC' URI, the "i" of SCP82 and the session's CoAP layer
 * (core/src/scp82.c, core/src/scp82_session.c).
 */
#ifndef URDOS_SCP82_H
#define URDOS_SCP82_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/coap.h"
#include "urdos/scp81.h"

/* The Secure Channel Protocol identifier (clause 3: "Secure Channel Protocol '82' (SCP82)"). */
#define URDOS_SCP82_IDENTIFIER 0x82u

/*
 * X(bit, name, use): Table 3-2 whole (clause 3.2.1, page 9), the "i" parameter of SCP82, 8 rows by bit. Built: DTLS 1.2.
 * DTLS 1.3 (RFC 9147) is not in the crypto library (urdos/tls_client.h), so b4 is never claimed nor taken.
 */
typedef enum {
    URDOS_SCP82_I_BUILT = 1,
    URDOS_SCP82_I_NOT_BUILT,
    URDOS_SCP82_I_RFU,
    URDOS_SCP82_I_RESERVED
} urdos_scp82_i_use;

#define URDOS_SCP82_I_TABLE(X)                          \
    X(1u, RFU_1, URDOS_SCP82_I_RFU)                     \
    X(2u, RFU_2, URDOS_SCP82_I_RFU)                     \
    X(3u, DTLS_1_2, URDOS_SCP82_I_BUILT)                \
    X(4u, DTLS_1_3, URDOS_SCP82_I_NOT_BUILT)            \
    X(5u, RFU_5, URDOS_SCP82_I_RFU)                     \
    X(6u, RFU_6, URDOS_SCP82_I_RFU)                     \
    X(7u, RFU_7, URDOS_SCP82_I_RFU)                     \
    X(8u, RESERVED_8, URDOS_SCP82_I_RESERVED)

/* The "i" values the card supports: DTLS 1.2 alone. */
#define URDOS_SCP82_I_SUPPORTED 0x04u

/*
 * Clause 3.2.2 (Amendment B v1.2 clause 3.2.2 with SCP82 and DTLS): whether DGI 'C981' may change a domain's SCP82 "i" from
 * `old_i` to `new_i`: a value the card supports, and neither its lowest nor its highest DTLS version lower than before.
 */
bool urdos_scp82_options_update_allowed(uint8_t old_i, uint8_t new_i);
/* Whether an "i" given with SCP '82' at a domain's installation (CIC v2.1 Table 3-4 '81') is one the card takes. */
bool urdos_scp82_options_taken(uint8_t i);

/*
 * X(tag, name, min, max, in_request, in_response): Table 3-5 whole (clause 3.4, page 12), the SCP82 Parameter TLVs
 * in the order a message carries them ("If included it must be included in the order listed in Table 3-5"), 5 rows.
 * "1-n" is read 1 to 255, its length in the BER form of the tables of Amendment B ('81' and one octet from 128 on).
 */
#define URDOS_SCP82_PARAMETER_TABLE(X)                                    \
    X(0x80u, ADMIN_FROM, 1u, 255u, true, false)                           \
    X(0x81u, TARGETED_APPLICATION, 5u, 16u, false, true)                  \
    X(0x82u, CONTENT_TYPE, 1u, 255u, true, true)                          \
    X(0x83u, ADMIN_SCRIPT_STATUS, 1u, 1u, true, false)                    \
    X(0x84u, RESUME, 0u, 0u, true, false)

/*
 * X(value, name): the SCP82-Content-Type values Table 3-5 accepts (4 rows) and, of the ETSI range '80' to '8F', the two of
 * ETSI TS 102 267 v19 clause 5.6.1 (page 15: "SCP82-Content-Type of the CoAP request shall be set to the value '80'", page
 * 16: "... of the CoAP response shall be set to the value '81'"), 6 rows.
 */
#define URDOS_SCP82_CONTENT_TABLE(X)                \
    X(0x00u, RAM)                                   \
    X(0x01u, RAM_RESPONSE)                          \
    X(0x02u, RFM)                                   \
    X(0x03u, RFM_RESPONSE)                          \
    X(0x80u, CONNECTION_REQUEST)                    \
    X(0x81u, CONNECTION_RESPONSE)

enum {
#define URDOS_SCP82_CONTENT_ENUM(value, name) URDOS_SCP82_CONTENT_##name = (value),
    URDOS_SCP82_CONTENT_TABLE(URDOS_SCP82_CONTENT_ENUM)
#undef URDOS_SCP82_CONTENT_ENUM
    URDOS_SCP82_CONTENT_END
};

/*
 * X(first, last, owner): the reserved ranges of SCP82-Content-Type values (Table 3-5, page 12), one octet; "All other
 * values (encoded on 2 bytes or more) are reserved for proprietary usage". 4 rows.
 */
#define URDOS_SCP82_CONTENT_RANGE_TABLE(X)          \
    X(0x04u, 0x7Fu, GLOBALPLATFORM)                 \
    X(0x80u, 0x8Fu, ETSI)                           \
    X(0x90u, 0x9Fu, GSMA)                           \
    X(0xA0u, 0xFFu, GLOBALPLATFORM_A0)

/* The SCP82-Admin-Script-Status values (Table 3-5 '83'), the X-Admin-Script-Status values of SCP81 one up (4 rows). */
#define URDOS_SCP82_STATUS_OK 0x01u
#define URDOS_SCP82_STATUS_UNKNOWN_APPLICATION 0x02u
#define URDOS_SCP82_STATUS_NOT_A_SECURITY_DOMAIN 0x03u
#define URDOS_SCP82_STATUS_SECURITY_ERROR 0x04u

/*
 * X(tag, parent, name): Table 3-6 whole (clause 3.7, page 13), the CoAP POST parameters that replace Amendment B's HTTP
 * POST parameters, 6 rows: '8A' and '8B' as in Amendment B, 'AC' the URI split into '8C' Uri-Path and '8D' Uri-Query,
 * each "<Repeat ... as required>".
 */
#define URDOS_SCP82_POST_TABLE(X)                   \
    X(0x89u, 0x00u, COAP_POST)                      \
    X(0x8Au, 0x89u, ADMINISTRATION_HOST)            \
    X(0x8Bu, 0x89u, AGENT_ID)                       \
    X(0xACu, 0x89u, COAP_URI)                       \
    X(0x8Cu, 0xACu, URI_PATH)                       \
    X(0x8Du, 0xACu, URI_QUERY)

#define URDOS_SCP82_TAG_URI 0xACu
#define URDOS_SCP82_TAG_URI_PATH 0x8Cu
#define URDOS_SCP82_TAG_URI_QUERY 0x8Du

/*
 * Whether an 'AC' value reads as Table 3-6 has it: '8C' TLVs then '8D' TLVs, each of 1 to 255 octets ("1-n"), none of
 * another tag. Empty is a URI of the path "/" with no query (Table 3-3: "May be empty if the path is "/"").
 */
bool urdos_scp82_uri_sound(const uint8_t *value, size_t len);

/* The SCP82 Parameter TLVs of one message, as read or to write (Table 3-5). */
typedef struct {
    bool has_admin_from;
    const uint8_t *admin_from;
    uint8_t admin_from_len;
    bool has_target;
    uint8_t target_len;
    uint8_t target[16];
    bool has_content;
    uint8_t content_len;       /* 1 for the values of URDOS_SCP82_CONTENT_TABLE, 2 or more: proprietary */
    uint8_t content;           /* the first octet */
    bool has_status;
    uint8_t status;
    bool resume;
} urdos_scp82_params;

typedef enum {
    URDOS_SCP82_READ_OK = 0,
    URDOS_SCP82_READ_MALFORMED, /* a TLV that does not read (a length past the end, a long form), or a tag of no row */
    URDOS_SCP82_READ_ORDER,     /* a TLV out of Table 3-5's order, or one twice */
    URDOS_SCP82_READ_LENGTH,    /* a TLV of a length outside its row's ('81' of 4 or 17 octets, '83' of 2, '84' of 1) */
    URDOS_SCP82_READ_VALUE      /* '83' of a value outside 1 to 4 */
} urdos_scp82_read;

/*
 * The SCP82-Params option's value read (clause 3.4: "assume the default value of the parameter TLV if omitted"): an empty
 * value is every default; a request's TLVs in a response and the reverse are read and left to the reader of *out.
 */
urdos_scp82_read urdos_scp82_params_read(const uint8_t *value, size_t len, urdos_scp82_params *out);
/* The option's value written in Table 3-5's order into out (at most cap); its length, or 0 with *ok false when it does not fit. */
size_t urdos_scp82_params_write(const urdos_scp82_params *p, uint8_t *out, size_t cap, bool *ok);

/*
 * The content type of a response (clause 3.4: "If not present in a response, a default value of 0x00 (RAM) shall be
 * assumed"), as Amendment B's session reads it: URDOS_SCP81_CONTENT_RAM for '00', URDOS_SCP81_CONTENT_ETSI for '02' (RFM,
 * whose receiving applications TS 102 225 v19 clause 8 gives), URDOS_SCP81_CONTENT_OTHER for any other.
 */
uint8_t urdos_scp82_response_content(const urdos_scp82_params *p);

/*
 * ---- the session's CoAP layer (core/src/scp82_session.c) ----
 *
 * The datagram budget: a datagram the card sends goes as SEND DATA pieces stored in the terminal's Tx buffer and a
 * last one sent immediately (TS 102 223 v18.3 clause 6.4.30: "it shall consider the data presently and previously
 * concatenated in its Tx buffer as one SDU, and send it in only one PDU"), so a datagram is not held to one command.
 * The DTLS session asks for the maximum fragment length of 512 (RFC 6066 clause 4, code 1), the length clause 3.3
 * has the server support ("The server shall support a maximum fragment length negotiated down to 512 bytes"), which
 * binds both directions: a CoAP message of either side is at most 512 octets, a datagram at most 512 and a record's
 * protection (13 of header, 16 of IV, 32 of MAC, at most 16 of padding: TLS_PSK_WITH_AES_128_CBC_SHA256). The
 * request blocks are what fits (RFC 7959 SZX 4, 256 octets, with the options of a long the 88 octets of
 * TCA PE-SecurityDomain-MNO-SD-12 ride in '80' in every request); a response's blocks are the server's choice up to
 * SZX 4 (no Block2 is offered first; a block of 512 and its options would not fit a record of 512).
 */
#define URDOS_SCP82_FRAGMENT 512u
#define URDOS_SCP82_FRAGMENT_CODE 1u
#define URDOS_SCP82_DATAGRAM_MAX (URDOS_SCP82_FRAGMENT + 13u + 16u + 32u + 16u)
#define URDOS_SCP82_COAP_MESSAGE URDOS_SCP82_FRAGMENT
#define URDOS_SCP82_SZX_RESPONSE 4u
/* The longest SCP82-Params the card writes: '80' with an Agent ID of URDOS_SCP81_AGENT_MAX (BER length '81' xx), '82', '83', '84'. */
#define URDOS_SCP82_PARAMS_OUT_MAX (3u + URDOS_SCP81_AGENT_MAX + 3u + 3u + 2u)
/* Where the session's tx buffer holds the request's SCP82-Params and the CoAP message to send. */
#define URDOS_SCP82_TX_MESSAGE 256u

/*
 * The SCP82-Params of the session's next request (Table 3-5): '80' the Agent ID ('8B' of '89', "Mandatory"), '82'
 * '03' after a string of RFM (a request's default is '01', RAM response), '83' when the last string's status was not
 * "ok" (`status` urdos_scp81_script_status, written one up: '01' ok to '04' security-error), '84' when the dialog resumes
 * after a breakdown (clause 3.5 with Amendment B v1.2 clause 3.5's X-Admin-Resume). Its length into out, 0 when it does
 * not fit.
 */
size_t urdos_scp82_request_params(const char *agent, size_t agent_len, bool has_status, uint8_t status, bool rfm, bool resume, uint8_t *out,
                                  size_t cap);
/*
 * The next URI of a response (Table 3-3: Location-Path and Location-Query "correspond to the X-Admin-Next-URI header"; the
 * next request's Uri-Path and Uri-Query "are copied from" them) as an 'AC' value ('8C' per Location-Path, then '8D' per
 * Location-Query) into out. *has_next false for a response with neither (the final response, as one without
 * X-Admin-Next-URI is). False: one of length 0 or more than 255, or more than cap.
 */
bool urdos_scp82_next_uri(const urdos_coap_message *m, uint8_t *out, size_t cap, size_t *len, bool *has_next);

/*
 * The DTLS client of an SCP82 session: Amendment B's TLS contract (urdos_scp81_tls_ops, its begin given the PSK with
 * max_fragment URDOS_SCP82_FRAGMENT_CODE) and the datagram's of urdos/tls_client.h. By default the card's DTLS client
 * (urdos_tls_begin_psk); a test hands in another.
 */
typedef struct urdos_scp82_tls_ops {
    urdos_scp81_tls_ops base;
    void (*datagram_end)(urdos_tls *tls);
    uint32_t (*timer)(const urdos_tls *tls);
    void (*expire)(urdos_tls *tls);
    size_t (*output_left)(const urdos_tls *tls);
    size_t (*record_left)(const urdos_tls *tls);
} urdos_scp82_tls_ops;

extern const urdos_scp82_tls_ops urdos_scp82_dtls_psk;
extern const urdos_scp82_tls_ops *urdos_scp82_tls;
/*
 * The default store's SCP82 "i" of a domain: the '81' with SCP '82' of its install parameters (CIC v2.1 Table 3-4; TCA
 * test specification v3.4 PE-SecurityDomain-MNO-SD-12 '81 02 82 04'); false for a domain without.
 */
bool urdos_scp82_domain_options(const struct urdos_card *card, uint8_t domain, uint8_t *i);
/*
 * What SCP82 reads of a domain beside Amendment B's store (urdos_scp81_stored, whose parameters and keys SCP82 shares,
 * clauses 3.1 and 3.7): its SCP82 "i" (Table 3-2), false for a domain without SCP82. By default
 * urdos_scp82_domain_options; a test or the port gives its own.
 */
typedef struct urdos_scp82_store {
    bool (*options)(const struct urdos_card *card, uint8_t domain, uint8_t *i);
} urdos_scp82_store;
extern const urdos_scp82_store *urdos_scp82_stored;
extern const urdos_scp82_store urdos_scp82_default_store;

#endif
