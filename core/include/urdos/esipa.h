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
 * UrdOS: ESipa in the IPAe: the HTTP binding, the ASN.1 of the messages, and the client that
 * fills the IPAe's urdos_ipae_esipa contract (urdos/ipae.h).
 *
 * The binding (GSMA SGP.32 v1.3 clauses 6.1 and 6.1.1, after GSMA SGP.22 v2.7 clauses 6.2, 6.3 and 6.6.1): one
 * EsipaMessageFromIpaToEim in the body of `POST /gsma/rsp2/asn1 HTTP/1.1` with the headers clause 6.1.1 prints and
 * `User-Agent: gsma-rsp-ipae`; one EsipaMessageFromEimToIpa in the body of the response, '200' for a function's answer
 * whatever it says, '204' with no body for HandleNotification (SGP.22 v2.7 clause 6.3). The framing of a response is RFC
 * 9112's, read octet by octet as the pieces come (no part of the header section is kept but what the fields this
 * client reads need).
 *
 * The client (SGP.32 v1.3 clauses 3.1.1.1 and 3.3.1): each session first delivers what the eUICC keeps for this eIM, in
 * the order of the sequence numbers (eUICC Package Results by ESipa.ProvideEimPackageResult, Notifications by
 * ESipa.HandleNotification), then asks ESipa.GetEimPackage until the eIM has none. A package runs in process through
 * LoadEuiccPackage (core/src/eim_package.c, in a transaction of the card's own); when it leaves a profile marked, the
 * session ends there, and its result, kept by the notifications (urdos/notify.h), goes to the eIM at the next session,
 * after the REFRESH and the switch (clause 3.3.1 steps 8a and 8b before step 10). An attempt that cannot reach the eIM
 * while a result that a rollback was granted for waits counts; at URDOS_ESIPA_ROLLBACK_AFTER of them in a row the IPAe
 * calls ProfileRollback (clauses 3.3.2 and 5.9.16).
 *
 * Its state is RAM of the card session (card->ipae.esipa) beside the IPAe's; what survives a power cut is the store's.
 */
#ifndef URDOS_ESIPA_H
#define URDOS_ESIPA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/der_out.h"
#include "urdos/es10_rsp.h"

struct urdos_card;
struct urdos_ipae_esipa;

/* ---- sizes ---- */

/* The head of a request at the most: its fixed lines (about 170 octets), a host of URDOS_IPAE_HOST_MAX (222) and a port. */
#define URDOS_ESIPA_HEAD_MAX 448u
/*
 * A body, either way: a GetEimPackageResponse around the largest EuiccPackageRequest the ISD-R takes (URDOS_ISDR_REQUEST_MAX,
 * 1,536 octets, and a head of 5), and a HandleNotificationEsipa around the largest RetrieveNotificationsList answer of one
 * notification (URDOS_ISDR_RESPONSE_MAX, 2,048, whose own heads are as long as the request's).
 */
#define URDOS_ESIPA_BODY_MAX 2048u
#define URDOS_ESIPA_BUFFER (URDOS_ESIPA_HEAD_MAX + URDOS_ESIPA_BODY_MAX)
/* The header section of a response at the most: a longer one is refused. */
#define URDOS_ESIPA_FIELDS_MAX 2048u
/* The port when the eIM's address names none: HTTPS. */
#define URDOS_ESIPA_PORT 443u
/* Packages one session runs at the most; the next poll asks for the rest. */
#define URDOS_ESIPA_PACKAGES_MAX 8u
/* Attempts in a row that did not reach the eIM, while a result a rollback was granted for waits, before ProfileRollback (D13). */
#define URDOS_ESIPA_ROLLBACK_AFTER 5u /* 5, the same as the loss count */
/* X-Admin-Protocol: the highest version of SGP.32 the IPA supports (SGP.32 v1.3 clause 6.1). */
#define URDOS_ESIPA_ADMIN_PROTOCOL "gsma/rsp/v1.3.0"
/* SGP.32 v1.3 clause 6.1: "User-Agent header (<User Agent>) SHALL be set to either gsma-rsp-ipad or gsma-rsp-ipae". */
#define URDOS_ESIPA_USER_AGENT "gsma-rsp-ipae"
/* SGP.22 v2.7 clause 6.2: "An ASN-1 binding SHALL be indicated by the value application/x-gsma-rsp-asn1". */
#define URDOS_ESIPA_CONTENT_TYPE "application/x-gsma-rsp-asn1"
#define URDOS_ESIPA_PATH "/gsma/rsp2/asn1"
/*
 * C23's direct download: ES9+ toward the SM-DP+ in the ASN.1 binding, on the same path (SGP.22 v2.7
 * clause 6.6.1, page 251: "Any function execution request using ASN.1 binding SHALL be sent to the
 * generic HTTP path '/gsma/rsp2/asn1'"), and the fields of clause 6.2 (page 237): "<User Agent> is either
 * gsma-rsp-lpad or gsma-rsp-lpae", and X-Admin-Protocol "<x.y.z> indicates the highest version of SGP.22
 * [This document] supported by the sender. When the sender is the Device, this indicates the highest
 * version supported by the LPA". The IPAe plays the role of the LPA (SGP.32 v1.3 clause 2.6.3.1) inside
 * the eUICC: lpae, and SGP.22 v2.7, the version the card's ES10 is built to (E1's D1 may raise it).
 */
#define URDOS_ESIPA_RSP_USER_AGENT "gsma-rsp-lpae"
#define URDOS_ESIPA_RSP_ADMIN_PROTOCOL "gsma/rsp/v2.7.0"

/* ---- the HTTP binding ---- */

/*
 * The head of one request (SGP.32 v1.3 clause 6.1.1) for a body of `body_len` octets, into `out`: its length, 0 when it
 * does not fit or the host is empty. The port is written behind the host when it is not URDOS_ESIPA_PORT (RFC 9110
 * clause 7.2: Host is uri-host [ ":" port ]).
 */
size_t urdos_esipa_http_head(const char *host, size_t host_len, uint16_t port, size_t body_len, uint8_t *out, size_t cap);
/* The same toward an RSP server (ES9+, ES11): the User-Agent and X-Admin-Protocol of SGP.22 v2.7 clause 6.2. */
size_t urdos_esipa_http_head_rsp(const char *host, size_t host_len, uint16_t port, size_t body_len, uint8_t *out, size_t cap);

/* What a response's reading says. */
typedef enum {
    URDOS_ESIPA_HTTP_MORE = 0, /* more octets are needed */
    URDOS_ESIPA_HTTP_DONE,     /* a final response is whole: its status, and its body when it has one */
    URDOS_ESIPA_HTTP_FAILED    /* not a response this client takes: `error` says why */
} urdos_esipa_http_state;

/* Why a response was refused. X(name, text): read in a test, each row provoked. */
#define URDOS_ESIPA_HTTP_ERRORS(X)                                                                      \
    X(NONE, "nothing")                                                                                  \
    X(VERSION, "the status line does not begin with HTTP/1.0 or HTTP/1.1 (RFC 9112 clause 2.3)")        \
    X(STATUS_LINE, "the status line is no status-line of RFC 9112 clause 4")                            \
    X(LINE_END, "a bare CR, or a control octet in a line (RFC 9112 clause 2.2)")                        \
    X(FIELD, "a field line is no field-line of RFC 9112 clause 5 (whitespace before the colon, no name)") \
    X(LEADING_SPACE, "whitespace between the status line and the first field (RFC 9112 clause 2.2)")    \
    X(FIELDS_TOO_LONG, "the header section is longer than URDOS_ESIPA_FIELDS_MAX")                      \
    X(SWITCHING, "101 Switching Protocols, which nothing here asked for")                               \
    X(LENGTH, "a Content-Length that is no length, or several that differ (RFC 9112 clause 6.3 item 5)") \
    X(NO_LENGTH, "a 200 response without Content-Length, whose end would be the connection's")          \
    X(TRANSFER_CODING, "Transfer-Encoding: not supported")                                              \
    X(BODY_TOO_LONG, "a body longer than the buffer")                                                   \
    X(CONTENT_TYPE, "a 200 response whose Content-Type is not the ASN.1 binding's (SGP.22 v2.7 clause 6.2)")

typedef enum {
#define URDOS_ESIPA_HTTP_ERROR_ENUM(name, text) URDOS_ESIPA_HTTP_ERROR_##name,
    URDOS_ESIPA_HTTP_ERRORS(URDOS_ESIPA_HTTP_ERROR_ENUM)
#undef URDOS_ESIPA_HTTP_ERROR_ENUM
    URDOS_ESIPA_HTTP_ERROR_COUNT
} urdos_esipa_http_error;

/* The names of the fields this client reads; any other is passed over. */
#define URDOS_ESIPA_HTTP_NAME_MAX 24u
#define URDOS_ESIPA_HTTP_VALUE_MAX 64u

/* The reader of one response, octet by octet. */
typedef struct urdos_esipa_http {
    uint8_t state;
    uint8_t error;       /* urdos_esipa_http_error */
    uint8_t version_at;  /* octets of "HTTP/1." matched */
    bool minor_zero;     /* HTTP/1.0: the connection does not persist (RFC 9112 clause 9.3) */
    uint8_t digits;      /* of the status code */
    uint16_t status;
    bool after_status;   /* the line that ended was the status line */
    uint8_t name_len;
    char name[URDOS_ESIPA_HTTP_NAME_MAX];
    bool name_long;
    uint8_t field;       /* the field whose value is being read */
    uint8_t value_len;
    char value[URDOS_ESIPA_HTTP_VALUE_MAX];
    bool value_long;
    bool has_length;
    uint32_t length;
    bool has_type;
    bool type_ok;
    bool chunked;        /* Transfer-Encoding was there */
    bool close;          /* Connection: close, or HTTP/1.0 */
    uint32_t fields;     /* octets of the header section read */
    uint32_t body;       /* octets of the body taken */
} urdos_esipa_http;

void urdos_esipa_http_begin(urdos_esipa_http *h);
/*
 * Octets of the response: those of the body go into body[0 .. cap) at their place. *used: how many of `in` were taken
 * (all of them with MORE; with DONE what is behind the response is not taken, and is no part of it: RFC 9112 clause 6.3,
 * the last paragraph). A response of the class 1xx (but 101) is passed over and the next one read (RFC 9112 clause 6.3
 * item 1); a final response is DONE once its header section is read when its status is no 200, and once its body is
 * whole when it is.
 */
urdos_esipa_http_state urdos_esipa_http_feed(urdos_esipa_http *h, const uint8_t *in, size_t len, uint8_t *body, size_t cap, size_t *used);
/*
 * The same reading for a body longer than any buffer (the bound profile package): the body is not copied, its octets
 * among those taken are handed out where they stand in `in` (*piece, *piece_len; none when 0). `cap` is the longest body
 * taken.
 */
urdos_esipa_http_state urdos_esipa_http_feed_piece(urdos_esipa_http *h, const uint8_t *in, size_t len, size_t cap, const uint8_t **piece,
                                                   size_t *piece_len, size_t *used);
const char *urdos_esipa_http_error_name(uint8_t error);
/*
 * The reader set to read the header section and body of a REQUEST, its request line read by
 * the caller (core/src/esipa_inject.c): the rules of a 200 response hold (Content-Length,
 * no transfer coding, the body within cap, the ASN.1 binding's Content-Type).
 */
void urdos_esipa_http_begin_fields(urdos_esipa_http *h);

/*
 * A75 ipaInjectHttps, core/src/esipa_inject.c: the HTTP server side of eIM Package Injection (SGP.32
 * v1.3 clauses 3.1.1.2, 5.14.4, 6.1.1). X(name, status, text): why a request is refused and the
 * status it is answered with (RFC 9110 clause 15, RFC 9112, RFC 6585 clause 5); NONE: not refused.
 */
#define URDOS_ESIPA_REQUEST_REFUSALS(X)                                                                              \
    X(NONE, 0, "nothing")                                                                                            \
    X(LINE, 400, "the request line is no request-line of RFC 9112 clause 3 (a bare CR, octets after the version)")    \
    X(METHOD, 405, "the method is not POST (SGP.32 v1.3 clause 6.1.1)")                                             \
    X(TARGET, 404, "the request-target is not /gsma/rsp2/asn1 in origin-form (clause 6.1.1, RFC 9112 clause 3.2.1)") \
    X(VERSION, 505, "the HTTP-version is not HTTP/1.1 (clause 6.1.1)")                                               \
    X(FIELDS, 400, "a field line that is none, a bare CR or control octet, whitespace before the first field")       \
    X(FIELDS_TOO_LONG, 431, "the header section is longer than URDOS_ESIPA_FIELDS_MAX (RFC 6585 clause 5)")           \
    X(LENGTH, 400, "a Content-Length that is no length, or several that differ (RFC 9112 clause 6.3 item 5)")         \
    X(NO_LENGTH, 411, "no Content-Length: the TransferEimPackageRequest would be empty (RFC 9112 clause 6.3 item 7)") \
    X(TRANSFER_CODING, 501, "a Transfer-Encoding (RFC 9112 clause 6.1: 501 for a coding not understood)")             \
    X(BODY_TOO_LONG, 413, "a body longer than the buffer")                                                           \
    X(CONTENT_TYPE, 415, "a Content-Type that is not the ASN.1 binding's (clause 6.1.1)")

typedef enum {
#define URDOS_ESIPA_REFUSAL_ENUM(name, status, text) URDOS_ESIPA_REFUSAL_##name,
    URDOS_ESIPA_REQUEST_REFUSALS(URDOS_ESIPA_REFUSAL_ENUM)
#undef URDOS_ESIPA_REFUSAL_ENUM
    URDOS_ESIPA_REFUSAL_COUNT
} urdos_esipa_refusal;

/* The reader of one request: the request line matched here, then the field reader. */
typedef struct urdos_esipa_request {
    uint8_t line_at;   /* octets of the request line matched (one more once its CR is read) */
    bool line_done;
    bool leading_cr;   /* a CR before the request line: its LF has to follow */
    bool leading_seen; /* the one empty line allowed before the request line is behind */
    uint8_t refusal;   /* urdos_esipa_refusal */
    urdos_esipa_http h;
} urdos_esipa_request;

void urdos_esipa_request_begin(urdos_esipa_request *r);
/* As urdos_esipa_http_feed: the body into body[0 .. cap), *used the octets of `in` taken; FAILED with r->refusal. */
urdos_esipa_http_state urdos_esipa_request_feed(urdos_esipa_request *r, const uint8_t *in, size_t len, uint8_t *body, size_t cap,
                                                size_t *used);
/* The status a refused request is answered with; 0 while it is not refused. */
uint16_t urdos_esipa_request_status(const urdos_esipa_request *r);
const char *urdos_esipa_request_refusal_name(uint8_t refusal);
/*
 * The head of the IPA's response (clause 6.1.1: "HTTP/1.1 <HTTP Status Code>", X-Admin-Protocol, Content-Type,
 * Content-Length): 200 with the body's length; 204 without Content-Type or Content-Length (RFC 9110 clause 8.6); a
 * refusal's status with Content-Length 0, Connection: close, and Allow for 405. 0 when it does not fit, for a status
 * of no row, or a body with any status but 200.
 */
size_t urdos_esipa_http_response_head(uint16_t status, size_t body_len, uint8_t *out, size_t cap);

/* ---- the messages (SGP.32 v1.3 clauses 2.11, 6.3.2.4, 6.3.2.6 and 6.3.2.7) ---- */

/* X(name, value): GetEimPackageResponse.eimPackageError (clause 6.3.2.6), whole. */
#define URDOS_ESIPA_PACKAGE_ERRORS(X) \
    X(NO_EIM_PACKAGE_AVAILABLE, 1)    \
    X(EID_NOT_FOUND, 2)               \
    X(INVALID_EID, 3)                 \
    X(MISSING_EID, 4)                 \
    X(UNDEFINED_ERROR, 127)
/* X(name, value): ProvideEimPackageResultResponse.provideEimPackageResultError (clause 6.3.2.7), whole. */
#define URDOS_ESIPA_PROVIDE_ERRORS(X) \
    X(EID_NOT_FOUND, 2)               \
    X(INVALID_EID, 3)                 \
    X(MISSING_EID, 4)                 \
    X(UNDEFINED_ERROR, 127)
/* X(name, value): EimPackageResultErrorCode (clause 6.3.2.7), whole. */
#define URDOS_ESIPA_RESULT_ERRORS(X) \
    X(INVALID_PACKAGE_FORMAT, 1)     \
    X(UNKNOWN_PACKAGE, 2)            \
    X(UNDEFINED_ERROR, 127)
/*
 * X(name, value): IpaEuiccDataErrorCode (clause 2.11.2.2), whole: incorrectTagList, euiccCiPKIdNotFound
 * (a euiccCiPKIdentifierToBeUsed that names no CI of the card, or more than one), undefinedError (the
 * items asked for do not fit the ESipa body); ecallActive with the Emergency Profile (C22).
 */
#define URDOS_ESIPA_DATA_ERRORS(X) \
    X(INCORRECT_TAG_LIST, 1)       \
    X(EUICC_CI_PKID_NOT_FOUND, 5)  \
    X(ECALL_ACTIVE, 104)           \
    X(UNDEFINED_ERROR, 127)

enum {
#define URDOS_ESIPA_ENUM(name, value) URDOS_ESIPA_PACKAGE_ERROR_##name = (value),
    URDOS_ESIPA_PACKAGE_ERRORS(URDOS_ESIPA_ENUM)
#undef URDOS_ESIPA_ENUM
#define URDOS_ESIPA_ENUM(name, value) URDOS_ESIPA_PROVIDE_ERROR_##name = (value),
    URDOS_ESIPA_PROVIDE_ERRORS(URDOS_ESIPA_ENUM)
#undef URDOS_ESIPA_ENUM
#define URDOS_ESIPA_ENUM(name, value) URDOS_ESIPA_RESULT_ERROR_##name = (value),
    URDOS_ESIPA_RESULT_ERRORS(URDOS_ESIPA_ENUM)
#undef URDOS_ESIPA_ENUM
#define URDOS_ESIPA_ENUM(name, value) URDOS_ESIPA_DATA_ERROR_##name = (value),
    URDOS_ESIPA_DATA_ERRORS(URDOS_ESIPA_ENUM)
#undef URDOS_ESIPA_ENUM
    URDOS_ESIPA_CODES_END
};

/*
 * X(tag, name, built): the items of IpaEuiccDataRequest's tagList (clause 2.11.1.2), whole, every one built: the
 * notifications and the eUICC Package Results by ES10b.RetrieveNotificationsList with the request's criteria,
 * eUICCInfo1 and eUICCInfo2 by ES10b.GetEUICCInfo, the Root SM-DS address of ES10a.GetEuiccConfiguredAddresses, the two
 * certificates by ES10b.GetCerts of the CI euiccCiPKIdentifierToBeUsed names (whole or its leading octets), the first
 * CI when it names none; each in process (clause 2.11.1.2: "IPA uses the following functions to obtain eUICC data").
 */
#define URDOS_ESIPA_DATA_ITEMS(X)                     \
    X(0xA0u, NOTIFICATIONS_LIST, true)                \
    X(0x81u, DEFAULT_SMDP_ADDRESS, true)              \
    X(0xA2u, EUICC_PACKAGE_RESULTS, true)             \
    X(0xBF20u, EUICC_INFO1, true)                     \
    X(0xBF22u, EUICC_INFO2, true)                     \
    X(0x83u, ROOT_SMDS_ADDRESS, true)                 \
    X(0x84u, ASSOCIATION_TOKEN, true)                 \
    X(0xA5u, EUM_CERTIFICATE, true)                   \
    X(0xA6u, EUICC_CERTIFICATE, true)                 \
    X(0xA8u, IPA_CAPABILITIES, true)                  \
    X(0xA9u, DEVICE_INFO, true)

/* The octets of a value inside the caller's buffer; data NULL: not there. */
typedef struct urdos_esipa_octets {
    const uint8_t *data;
    size_t len;
} urdos_esipa_octets;

/* What the eIM answered to GetEimPackage. */
typedef enum {
    URDOS_ESIPA_GOT_PACKAGE = 1, /* euiccPackageRequest: `item` is the EuiccPackageRequest whole ('BF51' ...) */
    URDOS_ESIPA_GOT_DATA_REQUEST, /* ipaEuiccDataRequest, read: `tags`, `transaction_id` */
    URDOS_ESIPA_GOT_TRIGGER,      /* profileDownloadTriggerRequest: `transaction_id` (the indirect download runs it) */
    URDOS_ESIPA_GOT_ERROR,        /* eimPackageError: `error` */
    URDOS_ESIPA_GOT_UNKNOWN,      /* an alternative of a later version (EXTENSIBILITY IMPLIED): unknownPackage */
    URDOS_ESIPA_GOT_DAMAGED,      /* a known alternative that does not read: invalidPackageFormat, `transaction_id` when it read */
    URDOS_ESIPA_GOT_BAD,          /* no GetEimPackageResponse at all */
    /* eimAcknowledgements, which only TransferEimPackageRequest carries (clause 5.14.4): `acks`. */
    URDOS_ESIPA_GOT_ACKS
} urdos_esipa_got;

typedef struct urdos_esipa_package_answer {
    uint8_t got;   /* urdos_esipa_got */
    urdos_esipa_octets item;
    urdos_esipa_octets tags;           /* tagList */
    urdos_esipa_octets transaction_id; /* eimTransactionId */
    /* IpaEuiccDataRequest's euiccCiPKIdentifierToBeUsed and the content of its two criteria [1] and [2] (data NULL: absent). */
    urdos_esipa_octets ci_pkid;
    urdos_esipa_octets criteria_notification;
    urdos_esipa_octets criteria_result;
    /* A trigger's profileDownloadData: the one alternative of the CHOICE whole (data NULL: the trigger is empty). */
    urdos_esipa_octets download;
    bool error_named;                  /* eimPackageError is one of URDOS_ESIPA_PACKAGE_ERRORS */
    urdos_esipa_octets acks;           /* EimAcknowledgements' content: SequenceNumbers (urdos_esipa_next_ack) */
    int64_t error;
} urdos_esipa_package_answer;

/* GetEimPackageResponse, all of `body`. */
void urdos_esipa_read_package_answer(const uint8_t *body, size_t len, urdos_esipa_package_answer *answer);
/*
 * A75 ipaInjectHttps: ESipa.TransferEimPackage, whose provider is the IPA (SGP.32 v1.3 clause 5.14.4). The
 * request's body (TransferEimPackageRequest 'BF4E', the bare alternative of EsipaMessageFromEimToIpa, clause
 * 6.1.1) read into the answer GetEimPackage's reader fills: PACKAGE, DATA_REQUEST, TRIGGER as there, ACKS for
 * eimAcknowledgements (Table 18, 4 of 4); DAMAGED for a known alternative that does not read; UNKNOWN for any
 * other alternative ("a data object other than those defined in table 18": unknownPackage); BAD for no 'BF4E'.
 */
void urdos_esipa_read_transfer(const uint8_t *body, size_t len, urdos_esipa_package_answer *answer);

/* What the eIM answered to ProvideEimPackageResult. */
typedef enum {
    URDOS_ESIPA_ACKED = 1, /* eimAcknowledgements: `acks`, the content of the SEQUENCE OF */
    URDOS_ESIPA_EMPTY,     /* emptyResponse */
    URDOS_ESIPA_REFUSED,   /* provideEimPackageResultError: `error` */
    URDOS_ESIPA_NOT_ONE    /* no ProvideEimPackageResultResponse */
} urdos_esipa_provided;

typedef struct urdos_esipa_provide_answer {
    uint8_t provided; /* urdos_esipa_provided */
    urdos_esipa_octets acks;
    bool error_named;
    int64_t error;
} urdos_esipa_provide_answer;

void urdos_esipa_read_provide_answer(const uint8_t *body, size_t len, urdos_esipa_provide_answer *answer);
/*
 * The next sequence number of eimAcknowledgements' content (SequenceNumber ::= [0] INTEGER, clause 2.11.1.4); *at is 0
 * before the first. 1: one read; 0: the end; -1: what stands there is not one (the rest is not read).
 */
int urdos_esipa_next_ack(const urdos_esipa_octets *acks, size_t *at, uint32_t *seq, bool *in_range);

/*
 * The writers, each into a writer from its end (urdos/der_out.h). The EID is always given:
 * the IPAe has no underlying transport that names it (clause 5.14.6 Table 23 NOTE 1).
 */
/* GetEimPackageRequest: eidValue alone. */
void urdos_esipa_write_get_package(urdos_der_out *out, const uint8_t eid[16]);
/*
 * GetEimPackageRequest whole (SGP.32 v1.3 clause 5.14.5 Table 20, clause 6.3.2.6): eidValue, then notifyStateChange with
 * stateChangeCause when `cause` is one (URDOS_IPAE_CAUSE_NONE, 0xFF: no change notified; Table 20 NOTE 1: the cause is
 * "mandatory if NotifyStateChange is present"), then rPLMN when `rplmn` is given ("MCC and MNC of the last registered
 * PLMN, coded as defined in 3GPP TS 24.008", the module's comment; NULL: none).
 */
void urdos_esipa_write_get_package_with(urdos_der_out *out, const uint8_t eid[16], uint8_t cause, const uint8_t *rplmn);
/*
 * ProvideEimPackageResult around an EimPackageResult that is already written behind `mark` (one of its alternatives
 * whole: 'BF51', 'BF52', 'A0'): the EID, then the head.
 */
void urdos_esipa_write_provide(urdos_der_out *out, size_t mark, const uint8_t eid[16]);
/* eimPackageResultResponseError, the alternative [0] of EimPackageResult. */
void urdos_esipa_write_result_error(urdos_der_out *out, const urdos_esipa_octets *transaction_id, uint8_t code);
/*
 * TransferEimPackageResponse ('BF4E', clause 5.14.4 Table 19). X(name, value): its eimPackageError's
 * EimPackageResultErrorCode, whole (the same numbers as URDOS_ESIPA_RESULT_ERRORS). transfer_result: 'BF4E'
 * around what was written since `mark` (an EuiccPackageResult, the SEQUENCE ePRAndNotifications, an
 * IpaEuiccDataResponse). transfer_received and transfer_error: eimPackageReceivedWithCid [96] and
 * eimPackageErrorWithCid [97] with the correlationId the clause recommends: the eimTransactionId when the
 * package had one (transaction_id non-NULL with data), else the EID (`eid`, 16 octets; NULL: no correlationId).
 */
#define URDOS_ESIPA_TRANSFER_ERRORS(X) \
    X(INVALID_PACKAGE_FORMAT, 1)       \
    X(UNKNOWN_PACKAGE, 2)              \
    X(UNDEFINED_ERROR, 127)
void urdos_esipa_write_transfer_result(urdos_der_out *out, size_t mark);
void urdos_esipa_write_transfer_received(urdos_der_out *out, const urdos_esipa_octets *transaction_id, const uint8_t *eid);
void urdos_esipa_write_transfer_error(urdos_der_out *out, const urdos_esipa_octets *transaction_id, const uint8_t *eid, uint8_t code);
/* HandleNotificationEsipa around a PendingNotification already written behind `mark` ('30' or 'BF37'). */
void urdos_esipa_write_notification(urdos_der_out *out, size_t mark);
/*
 * IpaEuiccDataResponse (clause 2.11.2.2) to a request's tagList: the items of URDOS_ESIPA_DATA_ITEMS that are built and
 * asked for, the association token when one is configured (`token` NULL: none), the eimTransactionId when the request had
 * one. A tag list that does not read as tags is answered ipaEuiccDataResponseError incorrectTagList.
 */
void urdos_esipa_write_data_response(urdos_der_out *out, const urdos_esipa_octets *tags, const urdos_esipa_octets *transaction_id,
                                     const uint32_t *token);
/* The same with the items of the indirect download, each when it is asked for and given (NULL or data NULL: none): defaultSmdpAddress '81'
 * (the address's octets), euiccInfo1 'BF20' (GetEUICCInfo1's answer whole),
 * and deviceInfo 'A9' from the terminal's IMEI (`tac`: 4 octets, urdos_ipae_tac; NULL: none). */
void urdos_esipa_write_data_items(urdos_der_out *out, const urdos_esipa_octets *tags, const urdos_esipa_octets *transaction_id,
                                  const uint32_t *token, const urdos_esipa_octets *default_dp, const urdos_esipa_octets *info1,
                                  const uint8_t *tac);
/*
 * The items an IPAe fetches from the eUICC while the response is written: `write` puts the item of `tag`
 * (one of 'A0', 'A2', 'BF22', '83', 'A5', 'A6') whole into `out` when it has one, nothing when it has
 * none; called in the order of IpaEuiccData's members, last first, each when the tagList asks for it.
 */
typedef struct urdos_esipa_data_more {
    void *context;
    void (*write)(void *context, uint32_t tag, urdos_der_out *out);
} urdos_esipa_data_more;
void urdos_esipa_write_data_items_with(urdos_der_out *out, const urdos_esipa_octets *tags, const urdos_esipa_octets *transaction_id,
                                       const uint32_t *token, const urdos_esipa_octets *default_dp, const urdos_esipa_octets *info1,
                                       const uint8_t *tac, const urdos_esipa_data_more *more);
/* ipaEuiccDataResponseError with `code` (clause 2.11.2.2), the eimTransactionId when the request had one. */
void urdos_esipa_write_data_error(urdos_der_out *out, const urdos_esipa_octets *transaction_id, uint8_t code);
/*
 * X(bit, name, built): IpaCapabilities.ipaFeatures (clause 4.1, page 105), whole. Built: the indirect download
 * (clause 3.2.3.2) with the eIM generating ctxParams1 and verifying the Profile Metadata. Not: the direct
 * download, eimDownloadDataHandling (the IPAe handles the Activation Code and the default SM-DP+ itself), and
 * minimizeEsipaBytes: the compact forms of clauses 5.14.1 to 5.14.8 are built (core/src/esipa_compact.c, A74)
 * and used when the bit is declared, which this build does not do by default (the capability octets three vector
 * generators of others write change with it; URDOS_ESIPA_MINIMIZE true declares it, as a build of the IPAe may).
 */
#ifndef URDOS_ESIPA_MINIMIZE
#define URDOS_ESIPA_MINIMIZE false
#endif
/*
 * The IPAe builds ctxParams1 and verifies the Profile Metadata itself (clause 3.2.3.2 steps 11 and 15,
 * core/src/esipa_own.c); URDOS_ESIPA_IPA_CHECKS true clears eimCtxParams1Generation and eimProfileMetadataVerification.
 * False by default: the capability octets of others' vector generators change with it, as with URDOS_ESIPA_MINIMIZE.
 */
#ifndef URDOS_ESIPA_IPA_CHECKS
#define URDOS_ESIPA_IPA_CHECKS false
#endif
#define URDOS_ESIPA_FEATURES(X)                      \
    X(0u, DIRECT_RSP_SERVER_COMMUNICATION, URDOS_ESIPA_DIRECT) \
    X(1u, INDIRECT_RSP_SERVER_COMMUNICATION, true)   \
    X(2u, EIM_DOWNLOAD_DATA_HANDLING, false)         \
    X(3u, EIM_CTX_PARAMS1_GENERATION, !URDOS_ESIPA_IPA_CHECKS)        \
    X(4u, EIM_PROFILE_METADATA_VERIFICATION, !URDOS_ESIPA_IPA_CHECKS) \
    X(5u, MINIMIZE_ESIPA_BYTES, URDOS_ESIPA_MINIMIZE)
/*
 * X(bit, name, built): IpaCapabilities.ipaSupportedProtocols (clause 4.1), whole: retrieval over
 * HTTPS; injection over HTTPS ("ipaInjectHttps set to 1 indicates support for eIM Package injection
 * (see section 3.1.1.2) using HTTPs over TCP"; the listening IPAe, tests/test_ipae_inject.py; it
 * listens when platform item EIM_INJECT_PORT is set); injection over CoAP with DTLS ("ipaInjectCoaps
 * set to 1 indicates support for eIM Package injection (see section 3.1.1.2) using CoAP/DTLS over
 * UDP", clause 4.1 page 106; the IPAe as the DTLS client and the CoAP server on the association it
 * opens to an eIM of eimInjectCoaps; tests/test_ipae_coap_inject.py); retrieval over CoAP with DTLS
 * ("ipaRetrieveCoaps set to 1 indicates support for eIM Package retrieval (see section 3.1.1.1)
 * using CoAP/DTLS over UDP as described in section 3.1.2.2", page 106), held to clauses 3.1.1.1,
 * 3.1.2.2 and 6.2 by tests/test_ipae_coaps.py, with the session resumption of clause 3.1.2.2.
 */
#define URDOS_ESIPA_PROTOCOLS(X)        \
    X(0u, IPA_RETRIEVE_HTTPS, true)     \
    X(1u, IPA_RETRIEVE_COAPS, true)     \
    X(2u, IPA_INJECT_HTTPS, true)       \
    X(3u, IPA_INJECT_COAPS, true)       \
    X(4u, IPA_PROPRIETARY, false)
/* IpaCapabilities of this IPAe (clause 4.1): the bits of the two tables above that are built. */
void urdos_esipa_write_capabilities(urdos_der_out *out);

/*
 * The compact forms of ESipa (clauses 5.14.2, 5.14.3, 5.14.7, 5.14.8; core/src/esipa_compact.c). Each reads the eUICC's
 * value whole and writes its compact form, the eUICC's signature unchanged; false, and nothing written, when the value is
 * not the one alternative that has a compact form (or not in the shape it compacts): it is then sent as it is.
 *  - authenticate: AuthenticateServerResponse 'BF38' whole -> 'BF38' with compactAuthenticateResponseOk [2];
 *  - prepare: PrepareDownloadResponse 'BF21' whole -> 'BF21' with compactDownloadResponseOk [2]; hashCc left out when the
 *    eIM gave it (`hash_cc_from_eim`);
 *  - cancel: CancelSessionResponse 'BF41' whole -> its alternative compactCancelSessionResponseOk [2] (CancelSessionRequestEsipa
 *    carries the alternative under [1]);
 *  - notification: a ProfileInstallationResult 'BF37' or an OtherSignedNotification -> the PendingNotification alternative
 *    compactProfileInstallationResult [0] or compactOtherSignedNotification [1] (with the EID when `eid` is not NULL).
 */
bool urdos_esipa_compact_authenticate(const uint8_t *response, size_t len, urdos_der_out *out);
/* The same with ctxParams1 [2] in compactEuiccSigned1 when `with_ctx` (the IPA built it: the eIM cannot restore it; r7). */
bool urdos_esipa_compact_authenticate_ctx(const uint8_t *response, size_t len, bool with_ctx, urdos_der_out *out);

/*
 * core/src/esipa_own.c: what an IPA without eimCtxParams1Generation
 * and eimProfileMetadataVerification does itself.
 *  - ac_token: the AC_Token of an Activation Code (SGP.22 v2.7 clause 4.1, Table 8),
 *    which may be empty; false for text that is not AC_Format "1", "$", an address, "$".
 *  - write_ctx_params1: CtxParams1's ctxParamsForCommonAuthentication [0] whole, the matchingId when `matching_id`
 *    has data, the deviceInfo of `tac` (the capabilities empty, no imei, as the IPA data item 'A9').
 *  - metadata_check: SGP.22 v2.7 clause 3.1.3 steps 7a to 8 on a StoreMetadataRequest 'BF25'
 *    whole against the card's RAT and installed profiles: 0 when verified, URDOS_ESIPA_CANCEL_PPR
 *    (pprNotAllowed), URDOS_ESIPA_CANCEL_UNDEFINED for metadata that does not read.
 */
bool urdos_esipa_ac_token(const uint8_t *text, size_t len, urdos_esipa_octets *token);
void urdos_esipa_write_ctx_params1(urdos_der_out *out, const urdos_esipa_octets *matching_id, const uint8_t tac[4]);
struct urdos_card;
uint8_t urdos_esipa_metadata_check(struct urdos_card *card, const uint8_t *metadata, size_t len);
bool urdos_esipa_compact_prepare(const uint8_t *response, size_t len, bool hash_cc_from_eim, urdos_der_out *out);
bool urdos_esipa_compact_cancel(const uint8_t *response, size_t len, urdos_der_out *out);
bool urdos_esipa_compact_notification(const uint8_t *notification, size_t len, const uint8_t *eid, urdos_der_out *out);
/*
 * euiccCiPKIdentifierToBeUsed in truncated form (clause 5.14.1) located in EUICCInfo1 'BF20' (whole): the one entry of
 * euiccCiPKIdListForSigning that begins with `id` (an empty `id`: the list's only entry). False: none, or more than one.
 */
bool urdos_esipa_ci_restore(const uint8_t *info1, size_t len, const uint8_t *id, size_t id_len, const uint8_t **full, size_t *full_len);

/* What a kept EuiccPackageResult says of itself: its eimId and, when it is signed with a result, its sequence number. */
bool urdos_esipa_result_about(const uint8_t *result, size_t len, urdos_esipa_octets *eim_id, bool *has_seq, uint32_t *seq);

/*
 * ---- the indirect profile download (SGP.32 v1.3 clause 3.2.3.2, core/src/esipa_download.c) ----
 *
 * A profileDownloadTriggerRequest runs the card's own RSP session in process: GetEUICCInfo1 and GetEUICCChallenge to
 * ESipa.InitiateAuthentication (clause 5.14.1), AuthenticateServer to ESipa.AuthenticateClient (5.14.3), PrepareDownload to
 * ESipa.GetBoundProfilePackage (5.14.2), whose package goes to LoadBoundProfilePackage segment by segment as it comes
 * (SGP.22 v2.7 clause 2.5.5), CancelSession and ESipa.CancelSession (5.14.8) where clause 3.2.3.3 has them. The Profile
 * Installation Result is kept by the eUICC and goes by ESipa.HandleNotification (step 23) as every kept record does; a
 * download that ends with none is answered by a ProfileDownloadTriggerResult (clause 2.11.2.3) by ESipa.HandleNotification.
 */

/* X(name, value): initiateAuthenticationErrorEsipa (clause 6.3.2.1), whole. No RSP session is authenticated yet: the
 * eUICC's challenge is given up, nothing is cancelled (clause 3.2.3.3 names no case before ESipa.AuthenticateClient). */
#define URDOS_ESIPA_INITIATE_ERRORS(X)          \
    X(INVALID_DP_ADDRESS, 1)                    \
    X(EUICC_VERSION_NOT_SUPPORTED_BY_DP, 2)     \
    X(CI_PK_ID_NOT_SUPPORTED, 3)                 \
    X(SMDP_ADDRESS_MISMATCH, 50)                \
    X(SMDP_OID_MISMATCH, 51)                    \
    X(INVALID_EIM_TRANSACTION_ID, 52)           \
    X(UNDEFINED_ERROR, 127)
/* X(name, value): authenticateClientErrorEsipa (clause 6.3.2.2), whole: pprNotAllowed cancels with pprNotAllowed, any other
 * with undefinedReason (clause 3.2.3.3, Start Conditions: "Reasons in the response to ESipa.AuthenticateClient"). */
#define URDOS_ESIPA_AUTHENTICATE_ERRORS(X) \
    X(EUM_CERTIFICATE_INVALID, 1)          \
    X(EUM_CERTIFICATE_EXPIRED, 2)          \
    X(EUICC_CERTIFICATE_INVALID, 3)        \
    X(EUICC_CERTIFICATE_EXPIRED, 4)        \
    X(EUICC_SIGNATURE_INVALID, 5)          \
    X(MATCHING_ID_REFUSED, 6)              \
    X(EID_MISMATCH, 7)                     \
    X(NO_ELIGIBLE_PROFILE, 8)              \
    X(CI_PK_UNKNOWN, 9)                    \
    X(INVALID_TRANSACTION_ID, 10)          \
    X(INSUFFICIENT_MEMORY, 11)             \
    X(DOWNLOAD_ORDER_EXPIRED, 18)          \
    X(PPR_NOT_ALLOWED, 50)                 \
    X(EVENT_ID_UNKNOWN, 56)                \
    X(UNDEFINED_ERROR, 127)
/* X(name, value): getBoundProfilePackageErrorEsipa (clause 6.3.2.3), whole: metadataMismatch cancels with metadataMismatch
 * (clause 3.2.3.3, "Reasons in the response to ESipa.GetBoundProfilePackage"), any other with undefinedReason. */
#define URDOS_ESIPA_BPP_ERRORS(X)           \
    X(EUICC_SIGNATURE_INVALID, 1)           \
    X(CONFIRMATION_CODE_MISSING, 2)         \
    X(CONFIRMATION_CODE_REFUSED, 3)         \
    X(CONFIRMATION_CODE_RETRIES_EXCEEDED, 4) \
    X(BPP_REBINDING_REFUSED, 5)             \
    X(DEPRECATED, 6)                        \
    X(METADATA_MISMATCH, 50)                \
    X(INVALID_TRANSACTION_ID, 95)           \
    X(UNDEFINED_ERROR, 127)
/* X(name, value): cancelSessionError (clause 6.3.2.5), whole: whatever it says, the ProfileDownloadTriggerResult follows. */
#define URDOS_ESIPA_CANCEL_ERRORS(X) \
    X(INVALID_TRANSACTION_ID, 1)     \
    X(EUICC_SIGNATURE_INVALID, 2)    \
    X(UNDEFINED_ERROR, 127)
/* X(name, value, built): profileDownloadErrorReason (clause 2.11.2.3), whole; ecallActive needs an Emergency Profile. */
#define URDOS_ESIPA_DOWNLOAD_ERRORS(X) \
    X(ECALL_ACTIVE, 104, false)        \
    X(UNDEFINED_ERROR, 127, true)
/* X(tag, name, built): the alternatives of ProfileDownloadData (clause 2.11.1.3), and the empty trigger,
 * whole. contactSmds is Event Retrieval (clause 3.9.2): built by the IPA on C23's direct route behind
 * URDOS_ESIPA_DIRECT (A106), so `built` stays false while the option is off; else and from an eIM that
 * indicates indirectProfileDownload it is "not supported by the IPA" (Table 19a, unknownPackage). */
#define URDOS_ESIPA_TRIGGERS(X)              \
    X(0x00u, EMPTY, true)                    \
    X(0x80u, ACTIVATION_CODE, true)          \
    X(0x81u, CONTACT_DEFAULT_SMDP, true)     \
    X(0xA2u, CONTACT_SMDS, false)

enum {
#define URDOS_ESIPA_ENUM(name, value) URDOS_ESIPA_INITIATE_ERROR_##name = (value),
    URDOS_ESIPA_INITIATE_ERRORS(URDOS_ESIPA_ENUM)
#undef URDOS_ESIPA_ENUM
#define URDOS_ESIPA_ENUM(name, value) URDOS_ESIPA_AUTHENTICATE_ERROR_##name = (value),
    URDOS_ESIPA_AUTHENTICATE_ERRORS(URDOS_ESIPA_ENUM)
#undef URDOS_ESIPA_ENUM
#define URDOS_ESIPA_ENUM(name, value) URDOS_ESIPA_BPP_ERROR_##name = (value),
    URDOS_ESIPA_BPP_ERRORS(URDOS_ESIPA_ENUM)
#undef URDOS_ESIPA_ENUM
#define URDOS_ESIPA_ENUM(name, value) URDOS_ESIPA_CANCEL_ERROR_##name = (value),
    URDOS_ESIPA_CANCEL_ERRORS(URDOS_ESIPA_ENUM)
#undef URDOS_ESIPA_ENUM
#define URDOS_ESIPA_ENUM(name, value, built) URDOS_ESIPA_DOWNLOAD_ERROR_##name = (value),
    URDOS_ESIPA_DOWNLOAD_ERRORS(URDOS_ESIPA_ENUM)
#undef URDOS_ESIPA_ENUM
    URDOS_ESIPA_DOWNLOAD_CODES_END
};

typedef enum {
#define URDOS_ESIPA_ENUM(tag, name, built) URDOS_ESIPA_TRIGGER_##name,
    URDOS_ESIPA_TRIGGERS(URDOS_ESIPA_ENUM)
#undef URDOS_ESIPA_ENUM
    URDOS_ESIPA_TRIGGER_DAMAGED /* a profileDownloadData that is none of the alternatives, or an Activation Code that does not read */
} urdos_esipa_trigger;

/*
 * The kind of a trigger's profileDownloadData (the alternative whole, or data NULL for none), and for an Activation Code
 * (SGP.22 v2.7 clause 4.1, Table 8: AC_Format "1", "$", the SM-DP+ Address, "$", AC_Token, then optional parameters) the
 * SM-DP+ Address inside it. A value that is no Activation Code of that table is DAMAGED (clause 3.2.3.2 step 4:
 * invalidPackageFormat).
 */
uint8_t urdos_esipa_trigger_of(const urdos_esipa_octets *download, urdos_esipa_octets *address);

/* What the IPAe does after an error answer of the eIM (or an error of its own), by the clauses' cases. */
typedef enum {
    URDOS_ESIPA_STOP = 1,           /* nothing to cancel: the eUICC's session is ended, the result follows */
    URDOS_ESIPA_CANCEL_UNDEFINED,   /* ES10b.CancelSession undefinedReason, its response ignored (clause 3.2.3.3 step 3) */
    URDOS_ESIPA_CANCEL_PPR,         /* ES10b.CancelSession pprNotAllowed, then ESipa.CancelSession */
    URDOS_ESIPA_CANCEL_METADATA,    /* metadataMismatch */
    URDOS_ESIPA_CANCEL_LOAD         /* loadBppExecutionError */
} urdos_esipa_reaction;

/* The reaction to an answer's error code: kind 1 InitiateAuthentication, 2 AuthenticateClient, 3 GetBoundProfilePackage. */
uint8_t urdos_esipa_reaction_of(uint8_t answer, int64_t code);
/* The CancelSessionReason of a reaction (urdos/es10_rsp.h), 0xFF for STOP. */
uint8_t urdos_esipa_cancel_reason(uint8_t reaction);

/*
 * The cutter of the bound profile package as it comes (SGP.22 v2.7 clause 2.5.5): a GetBoundProfilePackageResponseEsipa
 * read from the octets at hand, which hands out each segment of the list of clause 2.5.5 whole, so that the IPAe gives
 * it to LoadBoundProfilePackage in STORE DATA blocks of 255 as a device would, one segment a slice.
 */
/* A segment at the most: a TLV the card takes (URDOS_ES10_BPP_SEGMENT, 1,020 with its tag and length) and the head of the
 * sequence or package it is the first of (8 octets at the most: a tag of three, a length of five). */
#define URDOS_ESIPA_SEGMENT_MAX (URDOS_ES10_BPP_SEGMENT + 8u)
/* The octets the client keeps at hand while the package comes: a segment and one piece of what TLS hands out after it. */
#define URDOS_ESIPA_HELD_MAX 1280u
/* The longest response to ESipa.GetBoundProfilePackage the client reads. */
#define URDOS_ESIPA_PACKAGE_BODY_MAX 0x00100000u
/* An error response a ProfileDownloadTriggerResult carries at the most (errorResponse): a longer one is left out (it is OPTIONAL). */
#define URDOS_ESIPA_ERROR_MAX 40u

typedef enum {
    URDOS_ESIPA_CUT_NEED = 0, /* more octets are needed; *take of them are done with all the same */
    URDOS_ESIPA_CUT_HEAD,     /* *take octets of heads (and members that are no segment) were read */
    URDOS_ESIPA_CUT_SEGMENT,  /* the first *take octets are a segment whole */
    URDOS_ESIPA_CUT_ERROR,    /* getBoundProfilePackageErrorEsipa: *error; *take octets read */
    URDOS_ESIPA_CUT_DONE,     /* the response is whole */
    URDOS_ESIPA_CUT_BAD       /* the octets are no GetBoundProfilePackageResponseEsipa of a package cut as clause 2.5.5 has it */
} urdos_esipa_cut_result;

typedef struct urdos_esipa_cut {
    uint8_t where;
    uint8_t sequence;       /* the tag of the open sequence ('A0' to 'A3'), 0 for none */
    bool first;             /* the next TLV is the first of its sequence: it joins the sequence's head ('A0', 'A2') */
    bool package_seen;
    bool tid_seen;
    uint8_t error_len;
    uint32_t response_left; /* of the content of 'BF3A' */
    uint32_t ok_left;       /* of getBoundProfilePackageOkEsipa */
    uint32_t package_left;  /* of the content of 'BF36' not in a segment yet */
    uint32_t sequence_left; /* of the open sequence */
    uint32_t skip_left;     /* of a member behind the package passed over (EXTENSIBILITY IMPLIED, clause 6.3) */
    uint32_t segments;      /* handed out */
    /*
     * The response comes in RemoteProfileProvisioningResponse 'A2' (ES9+, SGP.22 v2.7 clause 6.6.1):
     * `wrapped` set by the caller after urdos_esipa_cut_begin, the wrapper's content left in `wrapper_left`.
     */
    bool wrapped;
    bool in_wrapper;
    uint32_t wrapper_left;
} urdos_esipa_cut;

void urdos_esipa_cut_begin(urdos_esipa_cut *cut);
/*
 * The next thing at the start of `data` (`held` octets, the stream from where the last call stopped). *take: how many of
 * them are done with (for SEGMENT the segment). transaction_id: the response's transactionId, when it had one ('80').
 */
urdos_esipa_cut_result urdos_esipa_cut_next(urdos_esipa_cut *cut, const uint8_t *data, size_t held, size_t *take, int64_t *error,
                                            urdos_esipa_octets *transaction_id);

/* Where a download stands. */
typedef enum {
    URDOS_ESIPA_DL_NONE = 0,
    URDOS_ESIPA_DL_LIVE,     /* the eUICC's RSP session is the IPAe's */
    URDOS_ESIPA_DL_ENDED,    /* the eUICC's session ended with a Profile Installation Result: it goes as a kept record */
    URDOS_ESIPA_DL_FAILED    /* it ended without one: a ProfileDownloadTriggerResult goes */
} urdos_esipa_dl_state;

/* The AC_Token the IPAe keeps for its own ctxParams1, at the most. */
#define URDOS_ESIPA_MATCHING_MAX 64u

typedef struct urdos_esipa_download {
    uint8_t state;           /* urdos_esipa_dl_state */
    bool installing;         /* the package's segments go to the card */
    bool backlog;            /* octets at hand that may make a segment: the next turn takes them before new ones */
    bool sent_address;       /* InitiateAuthentication named the SM-DP+: serverAddress has to be that one (SGP.22 v2.7 clause 3.1.2 step 10) */
    bool from_default;       /* the SM-DP+ is the default one (contactDefaultSmdp, or an Activation Code naming its address): step 21 */
    uint8_t reaction;        /* urdos_esipa_reaction, of the failure being handled */
    uint8_t eim_tid_len;     /* the trigger's eimTransactionId, 0 for none */
    uint8_t eim_tid[16];
    uint8_t tid_len;         /* the SM-DP+'s TransactionID (serverSigned1) */
    uint8_t tid[16];
    uint8_t challenge[16];   /* the eUICC's challenge: the RSP session that has it is the IPAe's */
    uint8_t address_digest[32];
    /*
     * The AC_Token of the trigger's Activation Code, the MatchingID of the IPA's own ctxParams1 (clause 3.2.3.1
     * step 5); `matching_lost`: one longer than URDOS_ESIPA_MATCHING_MAX (the eIM's matchingId, or none).
     */
    bool has_matching;
    bool matching_lost;
    bool own_ctx;            /* AuthenticateServer had the IPA's own ctxParams1 */
    uint8_t matching_len;
    uint8_t matching[URDOS_ESIPA_MATCHING_MAX];
    uint8_t error_len;       /* errorResponse of the ProfileDownloadTriggerResult, 0 for none */
    uint8_t error[URDOS_ESIPA_ERROR_MAX];
    bool answered_error;     /* the answer to ESipa.GetBoundProfilePackage was getBoundProfilePackageErrorEsipa: */
    int32_t error_code;      /* its code (clamped to the INTEGER's 32 bits) */
    uint16_t held;           /* octets of the package's stream at hand, buffer[0 .. held) */
    uint16_t pending;        /* a segment cut and not given yet (the first `pending` octets held), for the next slice */
    urdos_esipa_cut cut;
} urdos_esipa_download;

/* ---- the client ---- */

/* What the exchange under way is. */
typedef enum {
    URDOS_ESIPA_IDLE = 0,
    URDOS_ESIPA_PROVIDE, /* ProvideEimPackageResult: a kept result, or the answer to the package just run */
    URDOS_ESIPA_NOTIFY,  /* HandleNotification: a pending Notification */
    URDOS_ESIPA_GET,     /* GetEimPackage */
    URDOS_ESIPA_INITIATE,     /* ESipa.InitiateAuthentication */
    URDOS_ESIPA_AUTHENTICATE, /* ESipa.AuthenticateClient */
    URDOS_ESIPA_PACKAGE,      /* ESipa.GetBoundProfilePackage: its answer streams */
    URDOS_ESIPA_CANCEL,       /* ESipa.CancelSession */
    URDOS_ESIPA_REPORT,       /* ESipa.HandleNotification with a ProfileDownloadTriggerResult */
    /* C23: ES9+.HandleNotification of the Profile Installation Result, on the SM-DP+'s session. */
    URDOS_ESIPA_DP_NOTIFY,
    /* The eIM's session after a direct download: ESipa.HandleNotification with its ProfileDownloadTriggerResult. */
    URDOS_ESIPA_DIRECT_RESULT,
    /*
     * A75 ipaInjectHttps: an injected session, ESipa.TransferEimPackage with the IPA as its provider (SGP.32
     * v1.3 clause 5.14.4): the eIM's request read (`inject_request`), then the IPA's response written.
     */
    URDOS_ESIPA_INJECT_READ,
    URDOS_ESIPA_INJECT_RESPOND,
    /* ES9+.HandleNotification of an Other Notification on its SM-DP+'s session (HOP_NOTIFY). */
    URDOS_ESIPA_DP_OTHER
} urdos_esipa_phase;

/*
 * ---- C23's direct download (SGP.32 v1.3 clause 3.2.3.1) ----
 *
 * Built behind URDOS_ESIPA_DIRECT (on by default: ipaFeatures bit 0 directRspServerCommunication declared,
 * SGP.32 v1.3 clause 4.1; the tests' seam urdos_esipa.direct_on): a trigger from an eIM whose entry does not
 * indicate indirectProfileDownload runs the download toward the SM-DP+ itself, ES9+ in the ASN.1 binding over
 * the IPAe's TLS with the CI-key policy, the IPA's own ctxParams1 and Profile Metadata check, the SM-DP+ OID
 * of the Activation Code held to CERT.DPauth.ECDSA's (step 5); the ProfileDownloadTriggerResult goes to the
 * eIM after it (step 13). "This includes direct delivery of Notifications to the SM-DP+" (clause 4.1): the
 * Other Notifications go to their SM-DP+ (HOP_NOTIFY) with an eIM whose entry lacks indirectProfileDownload.
 */
#ifndef URDOS_ESIPA_DIRECT
#define URDOS_ESIPA_DIRECT true
#endif

/* The fields of an Activation Code the IPA needs (SGP.22 v2.7 clause 4.1, Table 8), each in place, empty when absent. */
typedef struct urdos_esipa_ac {
    urdos_esipa_octets address;
    urdos_esipa_octets token;
    urdos_esipa_octets oid;      /* the dotted text */
    bool cc_required;
} urdos_esipa_ac;
bool urdos_esipa_ac_read(const uint8_t *text, size_t len, urdos_esipa_ac *ac);
/* The dotted form of an OBJECT IDENTIFIER as its content octets (X.690 (02/2021) clause 8.19). */
bool urdos_esipa_oid_encode(const uint8_t *text, size_t len, uint8_t *out, size_t cap, size_t *out_len);
/* The one registeredID of a certificate's subjectAltName, its content octets in place (SGP.22 v2.7 Table 13). */
bool urdos_esipa_certificate_oid(const uint8_t *certificate, size_t len, urdos_esipa_octets *oid);

/* Where a direct download stands across the IPAe's attempts: the eIM's session, the SM-DP+'s, the eIM's for the result. */
typedef enum {
    URDOS_ESIPA_HOP_NONE = 0,
    URDOS_ESIPA_HOP_SMDP,   /* the trigger was taken: the next attempt is the SM-DP+'s */
    URDOS_ESIPA_HOP_RESULT, /* the SM-DP+'s part is over: the result is owed to the trigger's eIM */
    /* A106: Event Retrieval by the IPA first (contactSmds): the next attempt is the SM-DS's (ES11). */
    URDOS_ESIPA_HOP_SMDS,
    /*
     * The Other Notifications go to their SM-DP+ (SGP.32 v1.3 clause 3.7 step 2a,
     * "ES9+.HandleNotification function as described in section 5.6.4 of SGP.22"): the
     * next attempt is the SM-DP+'s of the oldest one, which takes every one of that
     * address (SGP.22 v2.7 clause 3.5: "sort the Notifications and group them by SM-DP+").
     */
    URDOS_ESIPA_HOP_NOTIFY
} urdos_esipa_hop;
#define URDOS_ESIPA_ADDRESS_MAX 255u
#define URDOS_ESIPA_OID_MAX 32u

/*
 * What a direct download keeps from the trigger to the result, over the attempts (RAM of the card session, about 400
 * octets; a reset or a REFRESH loses it with the IPAe's state, and the eIM, which gets no result, may trigger again).
 */
typedef struct urdos_esipa_direct {
    uint8_t hop;              /* urdos_esipa_hop */
    bool route;               /* the session under way is the SM-DP+'s: ES9+ in the ASN.1 binding */
    bool owed_now;            /* an attempt ended and the next part follows at once (urdos_ipae_esipa.hop_owed) */
    bool started;             /* ES9+.InitiateAuthentication was composed on this route */
    bool done;                /* the SM-DP+'s part is over (result or failure) */
    bool from_default;        /* the SM-DP+ is the default one */
    bool has_matching;        /* an Activation Code: its AC_Token is the MatchingID (step 5) */
    bool has_oid;             /* the Activation Code had an SM-DP+ OID */
    bool to_ds;               /* the route under way is the SM-DS's (ES11, A106) */
    bool chain_smdp;          /* the SM-DS gave an Event Record: the SM-DP+'s session follows with its EventID */
    bool notify;              /* the route under way delivers Other Notifications (HOP_NOTIFY) */
    uint8_t eim_index;        /* the entry of the trigger's eIM */
    uint8_t eim_tid_len;
    uint8_t eim_tid[16];
    uint8_t oid_len;
    uint8_t oid[URDOS_ESIPA_OID_MAX];
    uint8_t matching_len;
    uint8_t matching[URDOS_ESIPA_MATCHING_MAX];
    uint8_t address_len;
    uint8_t address[URDOS_ESIPA_ADDRESS_MAX];
    uint32_t result_seq;      /* the record of the Profile Installation Result, 0 for none */
    uint8_t error_len;        /* errorResponse of a failed download's result, 0 for none */
    uint8_t error[URDOS_ESIPA_ERROR_MAX];
} urdos_esipa_direct;

/*
 * An ESipa.CancelSession the eIM has not answered (SGP.32 v1.3 clause 3.2.3.3 step 4): kept from the eUICC's
 * cancelSessionResponseOk until the eIM's answer, so that a link lost in the middle of a bound profile package (clause
 * 3.2.3.2 step 20), or under the cancellation itself, leaves it owed. It goes first in that eIM's next session, and the
 * ProfileDownloadTriggerResult after it. One cancellation, the newest; RAM of the card session, as the direct download's
 * state: a reset or a REFRESH loses it.
 */
#define URDOS_ESIPA_CANCEL_MAX 192u  /* the request whole: two TransactionIDs, the SM-DP+ OID, the signature, their heads */
#define URDOS_ESIPA_CANCEL_TRIES 3u  /* sessions it is sent again in at the most: an eIM that never answers it is polled on */
typedef struct urdos_esipa_cancel {
    uint8_t len;              /* of the request, 0 for none owed */
    uint8_t tries;            /* sessions it was sent again in */
    uint8_t eim_index;        /* the entry of the trigger's eIM */
    uint8_t eim_tid_len;
    uint8_t eim_tid[16];
    uint8_t error_len;        /* errorResponse of the result that follows */
    uint8_t error[URDOS_ESIPA_ERROR_MAX];
    uint8_t request[URDOS_ESIPA_CANCEL_MAX];
} urdos_esipa_cancel;

/* The client's state (card->ipae.esipa). */
typedef struct urdos_esipa {
    uint8_t phase;          /* urdos_esipa_phase */
    bool live;              /* a session: target() gave one, ended() not yet */
    bool reached;           /* an answer of the eIM was read in this attempt */
    bool drained;           /* GetEimPackage was answered with no package */
    bool close_after;       /* the last response closed the connection: the session ends */
    bool remove_on_ack;     /* the record of this exchange is removed by the eIM's acknowledgement (or its 204) */
    uint8_t eim_index;      /* the entry of the session's eIM */
    uint8_t next_index;     /* the entry the next attempt begins its search at (kept over a TERMINAL PROFILE sent again) */
    uint8_t packages;       /* packages run in this session */
    /* The GetEimPackage under way carries notifyStateChange: its answer tells the eIM, and the change is told. */
    bool telling;
    /* The session's eIM is reached over CoAP (urdos_ipae_target.coaps): no HTTP head; the answer's end is the CoAP client's. */
    bool coaps;
    bool coap_done;
    bool told;              /* the change owed to the session's eIM was told in this session */
    /*
     * Attempts in a row that did not reach the eIM while a granted rollback waits, and
     * the ProfileRollback calls made: RAM of the card session, kept over a TERMINAL
     * PROFILE sent again; a REFRESH and a reset clear them with the IPAe's state.
     */
    uint8_t unreached;
    uint8_t rollbacks;
    /* The highest sequence number of a result the eIM answered with no error (sent, acknowledged or not), same lifetime. */
    uint32_t delivered;
    uint32_t cursor;        /* records up to this sequence number were offered in this session */
    uint32_t record;        /* the sequence number of the record this exchange delivers, 0 for none */
    uint16_t at;            /* the request: buffer[at .. end) */
    uint16_t end;
    uint16_t body_len;      /* of the answer, in buffer[0 ..) */
    /*
     * The reader of the eIM's response, or of the eIM's request in an
     * injected session: never both in one session, so they share their RAM.
     */
    union {
        urdos_esipa_http http;
        urdos_esipa_request inject_request;
    };
    /* The session is an injected one (urdos_ipae_esipa.inject_target): the eIM called, the IPA answers. */
    bool inject;
    /*
     * A74: the compact forms are used (minimizeEsipaBytes declared, or set by
     * a test before the session: the tests' seam, kept over session_clear).
     */
    bool compact;
    /* The IPAe's own ctxParams1 and metadata check (URDOS_ESIPA_IPA_CHECKS, or this seam). */
    bool own_checks;
    /* C23: the direct download (URDOS_ESIPA_DIRECT, or this seam), kept over session_clear. */
    bool direct_on;
    /*
     * The tests' seam the other way (URDOS_ESIPA_DIRECT is on): the behaviour of a build without
     * the direct download (unknownPackage for a trigger of an eIM without indirectProfileDownload)
     * kept under test. Kept over session_clear; nothing of the card sets it.
     */
    bool direct_off;
    urdos_esipa_download download; /* kept before the buffer, so that session_clear clears it */
    /* The direct download's state over the attempts; session_clear stops before it. */
    urdos_esipa_direct direct;
    urdos_esipa_cancel cancel; /* kept over session_clear as `direct` is */
    uint8_t buffer[URDOS_ESIPA_BUFFER];
} urdos_esipa;

/* The client as the IPAe's ESipa side: a build that has the IPAe sets urdos_ipae_esipa_ops to it (ports/host, ports/pico2). */
extern const struct urdos_ipae_esipa urdos_esipa_client;
/* The IPAe alone as the build's toolkit applications, with this client: what a port lists. */
extern const struct urdos_toolkit_application *const urdos_esipa_applications[];

/*
 * Whether an attempt that ended with this reason (urdos_ipae_reason) is one that "fails sending the eIM Package Result
 * to the eIM due to a lack of connectivity" (SGP.32 v1.3 clause 3.3.2) when no answer of the eIM was read in it.
 */
bool urdos_esipa_unreachable(uint8_t reason);

#endif
