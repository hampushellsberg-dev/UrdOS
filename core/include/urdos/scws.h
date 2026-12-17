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
 * UrdOS: the Smartcard Web Server of OMA-TS-Smartcard_Web_Server-V1_2_1-20130913-A (OMA SCWS V1.2.1), the server part
 * that no transport touches: the HTTP/1.1 request reader and response writer of clause 9 (RFC 2616, the document's
 * [HTTP/1.1]), the URL rules of clause 5, the methods of clause 9.2, the resources with what clause 14.1.1 keeps of a
 * PUT, the protection sets, URI links, users and mappings of clause 14.1.6, the admin-body of clause 14.1.6 with the
 * responses and error strings of clause 14.2, Basic authentication (clause 11, RFC 2617 clause 2) and the ETag
 * validators of clause 9.5.1.
 *
 * What the server keeps lives in one store of octets (urdos_scws_store: on the card a file of the
 * platform; in the tests RAM), as records that name the profile (its slot: one SCWS per profile, owned
 * by its MNO-SD) and the card administration agent that owns them (a security domain's
 * index), so that what each agent holds is counted against its Granted Memory (clause 3.2).
 */
#ifndef URDOS_SCWS_H
#define URDOS_SCWS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/sc484_tls.h"

/* Clause 8.1: "The HTTP BIP channel shall be opened to listen on TCP port 3516. The HTTP over TLS BIP channel ... 4116." */
#define URDOS_SCWS_PORT_HTTP 3516u
#define URDOS_SCWS_PORT_HTTPS 4116u

/*
 * X(name, code, versions, built): the cipher suites of clause 12.1.1.1 (PSK-TLS, page 29) whole, 5 rows, and of clause
 * 12.1.2.1 (public key, page 30) whole, 3 rows: the suite's name, its code point (RFC 4279 clause 6, RFC 4785 clause 5, RFC
 * 5487 clause 3.1, RFC 5246 Appendix A.5), the versions the clause wants it in (a row of "When using TLS 1.0 [TLS 1.0] or
 * TLS 1.1" is wanted in TLS 1.2 too, since there "the SCWS MUST support in addition" the 1.2 rows: 0x0E; a 1.2 row 0x08),
 * and the bit of core/src/sc484_tls.c's suite table that builds it, 0 for the two 3DES rows (excluded: X7 of the coverage
 * sheet, no triple DES on the card).
 */
#define URDOS_SCWS_TLS_1_0 0x02u
#define URDOS_SCWS_TLS_1_1 0x04u
#define URDOS_SCWS_TLS_1_2 0x08u
#define URDOS_SCWS_PSK_SUITE_TABLE(X)                                \
    X(TLS_PSK_WITH_3DES_EDE_CBC_SHA, 0x008Bu, 0x0Eu, 0x00u)          \
    X(TLS_PSK_WITH_AES_128_CBC_SHA, 0x008Cu, 0x0Eu, 0x01u)           \
    X(TLS_PSK_WITH_NULL_SHA, 0x002Cu, 0x0Eu, 0x10u)                  \
    X(TLS_PSK_WITH_AES_128_CBC_SHA256, 0x00AEu, 0x08u, 0x20u)        \
    X(TLS_PSK_WITH_NULL_SHA256, 0x00B0u, 0x08u, 0x40u)
#define URDOS_SCWS_PK_SUITE_TABLE(X)                                 \
    X(TLS_RSA_WITH_3DES_EDE_CBC_SHA, 0x000Au, 0x0Eu, 0x00u)          \
    X(TLS_RSA_WITH_AES_128_CBC_SHA, 0x002Fu, 0x0Eu, 0x02u)           \
    X(TLS_RSA_WITH_AES_128_CBC_SHA256, 0x003Cu, 0x08u, 0x80u)
#define URDOS_SCWS_SUITE_BIT(name, code, versions, bit) | (bit)
/* The local HTTPS server's public key suites (clause 12.1.2.1), every built row. */
#define URDOS_SCWS_PK_SUITES (0u URDOS_SCWS_PK_SUITE_TABLE(URDOS_SCWS_SUITE_BIT))
/* The suites of the card administration agent (clause 12.1: "on top of [TLS 1.0] using [PSK-TLS]"), every built row. */
#define URDOS_SCWS_AGENT_SUITES (0u URDOS_SCWS_PSK_SUITE_TABLE(URDOS_SCWS_SUITE_BIT))
/* The local HTTPS server's (clause 12.1: public key "and MAY implement ... [PSK-TLS]"): both tables' built rows. */
#define URDOS_SCWS_SERVER_SUITES (0u URDOS_SCWS_PSK_SUITE_TABLE(URDOS_SCWS_SUITE_BIT) URDOS_SCWS_PK_SUITE_TABLE(URDOS_SCWS_SUITE_BIT))

/* Clause 5: URLs of at least 1024 characters, abs_path of at least 128; clause 14.1.6: an admin-body of at least 1024 octets. */
#define URDOS_SCWS_URL_MAX 1024u
#define URDOS_SCWS_PATH_MAX 255u
#define URDOS_SCWS_ADMIN_BODY_MIN 1024u
/* The minimum supported lengths of clause 14.1.6's tables: 32 characters for an identifier, 128 for a URI or a path. */
#define URDOS_SCWS_ID_MAX 32u
#define URDOS_SCWS_URI_MAX 128u
/* What a stored header value may hold (Content-Type and the three others of clause 14.1.1). */
#define URDOS_SCWS_HEADER_VALUE_MAX 64u

/*
 * X(name, text, support, body): clause 9.2's table whole, 8 rows: every method the table lists, whether the
 * SCWS takes it (Mandatory rows always; OPTIONS and TRACE, Optional, built; CONNECT, Optional, answered 405 as
 * the table's "Specific actions" give for a method the server does not support: the card is no proxy, RFC 2616
 * clause 9.9 reserves it for one), and whether a request of the method may carry a body the server reads.
 */
#define URDOS_SCWS_METHOD_TABLE(X)             \
    X(OPTIONS, "OPTIONS", true, false)         \
    X(GET, "GET", true, false)                 \
    X(HEAD, "HEAD", true, false)               \
    X(POST, "POST", true, true)                \
    X(PUT, "PUT", true, true)                  \
    X(DELETE, "DELETE", true, false)           \
    X(TRACE, "TRACE", true, false)             \
    X(CONNECT, "CONNECT", false, false)
typedef enum {
    URDOS_SCWS_M_NONE = 0,
#define URDOS_SCWS_METHOD_ENUM(name, text, support, body) URDOS_SCWS_M_##name,
    URDOS_SCWS_METHOD_TABLE(URDOS_SCWS_METHOD_ENUM)
#undef URDOS_SCWS_METHOD_ENUM
    URDOS_SCWS_M_OTHER /* a token no row names: 405 (clause 9.2) */
} urdos_scws_method;
const char *urdos_scws_method_text(urdos_scws_method m);
bool urdos_scws_method_supported(urdos_scws_method m);

/*
 * X(code, name, text, context): clause 14.2.2's error table whole, 7 rows, the result string of a rejected administrative
 * command "<error_code> [<error_text>[: <error context>]]".
 */
#define URDOS_SCWS_ERROR_TABLE(X)                                                  \
    X(0x0001u, COMMAND, "command not supported", "<cmd>")                          \
    X(0x0002u, PARAMETER, "wrong parameter", "<param>")                            \
    X(0x0003u, VALUE, "wrong value", "<param>=<val>")                              \
    X(0x0004u, NOT_FOUND, "referenced data not found", "<param>=<val>")            \
    X(0x0005u, MISSING, "missing parameter or value", "<param>")                   \
    X(0x0006u, RESOURCE, "no resource", "")                                        \
    X(0x00FFu, UNKNOWN, "unknown error", "<cmd and parameters>")
typedef enum {
    URDOS_SCWS_OK = 0,
#define URDOS_SCWS_ERROR_ENUM(code, name, text, context) URDOS_SCWS_E_##name = (code),
    URDOS_SCWS_ERROR_TABLE(URDOS_SCWS_ERROR_ENUM)
#undef URDOS_SCWS_ERROR_ENUM
} urdos_scws_error;
const char *urdos_scws_error_text(urdos_scws_error e);

/*
 * X(code, reason): the status codes the server sends, each with its Reason-Phrase of RFC 2616 clause 6.1.1 (and 590 of
 * clause 9.4.1.1: "The server is currently unable to handle the request because the card memory is full").
 */
#define URDOS_SCWS_STATUS_TABLE(X)                                                             \
    X(200u, "OK") X(201u, "Created") X(204u, "No Content") X(301u, "Moved Permanently")         \
    X(304u, "Not Modified") X(400u, "Bad Request") X(401u, "Unauthorized") X(403u, "Forbidden") \
    X(404u, "Not Found") X(405u, "Method Not Allowed") X(411u, "Length Required")               \
    X(412u, "Precondition Failed") X(413u, "Request Entity Too Large") X(414u, "Request-URI Too Large") \
    X(415u, "Unsupported Media Type") X(500u, "Internal Server Error") X(501u, "Not Implemented") \
    X(503u, "Service Unavailable") X(505u, "HTTP Version not supported") X(590u, "Memory Full")
const char *urdos_scws_reason(uint16_t status);

/* ---- the store ---- */

/* The octets the server keeps; on the card a file of the platform (D1), in the tests RAM. Every call inside the command's transaction. */
typedef struct urdos_scws_store {
    void *context;
    bool (*read)(void *context, uint32_t at, uint8_t *out, size_t len);
    bool (*write)(void *context, uint32_t at, const uint8_t *data, size_t len);
    uint32_t (*size)(void *context);
    bool (*resize)(void *context, uint32_t size); /* false: no room, nothing changed */
} urdos_scws_store;

/* The most a store takes (the platform's file is at most 0xFFFF octets). */
#define URDOS_SCWS_STORE_MOST 0xFFFFu

/*
 * X(value, name): the kinds of record. A record: kind, slot, owner, flags, its whole length (two octets big-endian), then
 * its strings (a length octet and the octets) and, for a resource, its body. Its whole length is what it costs the
 * owner's Granted Memory ("including the system data overhead", clause 14.1).
 */
#define URDOS_SCWS_RECORD_TABLE(X)                                                         \
    X(1u, CONFIG)   /* http, https, the default page (clause 14.1.6.1), the ETag counter (9.5.1) */ \
    X(2u, AGENT)    /* a card administration agent's Granted Memory (clause 3.2) */      \
    X(3u, RESOURCE) /* a page with its stored headers (clause 14.1.1) */                 \
    X(4u, PSET)     /* a protection set (clause 14.1.6.2) */                             \
    X(5u, PROTECT)  /* a URI or sub-tree linked to a protection set (clause 14.1.6.3) */ \
    X(6u, USER)     /* a user (clause 14.1.6.5) */                                       \
    X(7u, MEMBER)   /* a user added to a protection set (clause 14.1.6.7) */            \
    X(8u, MAP)      /* a path mapped to an application (clause 14.1.6.9) */            \
    X(9u, APP)      /* an application registered to an agent (TS 102 588 v17 clause 4.2) */
enum {
#define URDOS_SCWS_RECORD_ENUM(value, name) URDOS_SCWS_R_##name = (value),
    URDOS_SCWS_RECORD_TABLE(URDOS_SCWS_RECORD_ENUM)
#undef URDOS_SCWS_RECORD_ENUM
};
#define URDOS_SCWS_RECORD_HEAD 6u

/* Protection set protocols (clause 14.1.6.2) and authentication. */
typedef enum { URDOS_SCWS_P_HTTP = 1, URDOS_SCWS_P_HTTPS = 2, URDOS_SCWS_P_ADMIN = 3 } urdos_scws_protocol;
typedef enum { URDOS_SCWS_AUTH_NONE = 0, URDOS_SCWS_AUTH_BASIC = 1, URDOS_SCWS_AUTH_DIGEST = 2 } urdos_scws_auth;

/* Who sends a request: the terminal over HTTP or HTTPS, or a card administration agent (the owner it acts for). */
typedef enum { URDOS_SCWS_VIA_HTTP = 1, URDOS_SCWS_VIA_HTTPS = 2, URDOS_SCWS_VIA_ADMIN = 3 } urdos_scws_via;

/* The issuer's agent: the profile's MNO-SD, owner of "/" and its own files, "/config" and "/scws-admin-agent". */
#define URDOS_SCWS_ISSUER 0u
/* No owner: the lightweight protocol runs with the rights of the domain whose keys secured the packet; this is none. */
#define URDOS_SCWS_NOBODY 0xFFu

/* One SCWS: the store, the profile's slot, the room its agents may have when no quota names theirs. */
typedef struct urdos_scws {
    const urdos_scws_store *store;
    uint8_t slot;
    uint32_t share; /* the SCWS's whole share of the store, the Granted Memory of an agent with no quota */
} urdos_scws;

/* The store made empty (its header written) when it holds nothing. */
bool urdos_scws_init(const urdos_scws_store *store);

/* The configuration of clause 14.1.6.1, the defaults when none was set: http on, https off, no default page. */
typedef struct urdos_scws_config {
    bool http;
    bool https;
    uint8_t uri_len;
    char uri[URDOS_SCWS_URI_MAX];
    uint16_t etag; /* the counter clause 9.5.1 suggests, raised at each PUT */
} urdos_scws_config;
bool urdos_scws_config_get(const urdos_scws *s, urdos_scws_config *config);

/* An agent's Granted Memory: set from its domain's non-volatile quota ('C8') when its INSTALL gave one. */
bool urdos_scws_grant(const urdos_scws *s, uint8_t owner, uint32_t octets);
/* What the owner's records take, and what its Granted Memory leaves. */
uint32_t urdos_scws_used(const urdos_scws *s, uint8_t owner);
uint32_t urdos_scws_free(const urdos_scws *s, uint8_t owner);
/* Every record of the slot removed (its profile deleted, R6). */
bool urdos_scws_drop_slot(const urdos_scws_store *store, uint8_t slot);

/* ---- HTTP ---- */

/* A header field of a request the server reads: X(name, text). RFC 2616 clause 4.2: names compared without case. */
#define URDOS_SCWS_HEADER_TABLE(X)                                 \
    X(HOST, "Host") X(CONTENT_LENGTH, "Content-Length")            \
    X(CONTENT_TYPE, "Content-Type") X(CONTENT_ENCODING, "Content-Encoding") \
    X(CONTENT_LANGUAGE, "Content-Language") X(CACHE_CONTROL, "Cache-Control") \
    X(AUTHORIZATION, "Authorization") X(IF_MATCH, "If-Match")      \
    X(IF_NONE_MATCH, "If-None-Match") X(TRANSFER_ENCODING, "Transfer-Encoding") \
    X(CONNECTION, "Connection") X(EXPECT, "Expect")
typedef enum {
#define URDOS_SCWS_HEADER_ENUM(name, text) URDOS_SCWS_H_##name,
    URDOS_SCWS_HEADER_TABLE(URDOS_SCWS_HEADER_ENUM)
#undef URDOS_SCWS_HEADER_ENUM
    URDOS_SCWS_H_COUNT
} urdos_scws_header;

/* A request read from octets: every pointer into the caller's buffer. */
typedef struct urdos_scws_request {
    urdos_scws_method method;
    uint8_t major, minor;          /* HTTP-Version */
    const char *target;            /* the Request-URI as sent */
    size_t target_len;
    const char *path;              /* its abs_path, from an absoluteURI too (RFC 2616 clause 5.1.2) */
    size_t path_len;
    const char *query;
    size_t query_len;
    const char *value[URDOS_SCWS_H_COUNT];
    size_t value_len[URDOS_SCWS_H_COUNT];
    bool has_length;
    uint32_t content_length;
    bool chunked;
    const uint8_t *head;           /* the request's first octet */
    size_t head_len;               /* the octets of the request line and the header fields with the empty line */
} urdos_scws_request;

typedef enum {
    URDOS_SCWS_READ_OK = 0,
    URDOS_SCWS_READ_MORE,     /* the header is not whole yet */
    URDOS_SCWS_READ_BAD,      /* 400 */
    URDOS_SCWS_READ_LONG_URI, /* 414 */
    URDOS_SCWS_READ_VERSION,  /* 505 */
    URDOS_SCWS_READ_LENGTH,   /* a body without Content-Length or chunked coding: 411 */
    URDOS_SCWS_READ_LARGE     /* a body longer than the server holds: 413 */
} urdos_scws_read;

/* The request line and header fields at the start of `in` (RFC 2616 clauses 5 and 4.2). */
urdos_scws_read urdos_scws_read_request(const uint8_t *in, size_t len, urdos_scws_request *rq);
/*
 * A chunked body (RFC 2616 clause 3.6.1) at the start of `in`, its data joined into out; *consumed the octets it took.
 * With out NULL it is only measured: whether it is whole (READ_OK), not yet (READ_MORE) or broken, and its data's length.
 */
urdos_scws_read urdos_scws_chunked(const uint8_t *in, size_t len, uint8_t *out, size_t cap, size_t *consumed, size_t *out_len);
/* A header's value, its leading and trailing white space removed; NULL when the request had none. */
const char *urdos_scws_header_value(const urdos_scws_request *rq, urdos_scws_header h, size_t *len);

/* A response being written into the caller's buffer. */
typedef struct urdos_scws_response {
    uint8_t *out;
    size_t cap;
    size_t len;
    bool overflow;
    /* Set by the caller: a page's body is not copied but named (its store offset and length), for the transport to stream. */
    bool defer;
    uint32_t body_at;
    uint32_t body_len;
} urdos_scws_response;

/* The answer to one request, written into `rsp`. `body` is the request's body (Content-Length octets, chunks joined). */
typedef struct urdos_scws_call {
    urdos_scws_via via;
    uint8_t owner;          /* the agent for VIA_ADMIN; ignored otherwise */
    bool full_protocol;     /* the full administration protocol (clause 14.3.2): the agent's ownership is checked */
    const urdos_scws_request *rq;
    const uint8_t *body;
    size_t body_len;
} urdos_scws_call;

/* Clause 14.2.2: the commands taken before one was refused (Pragma: cmd=N) and the status. */
typedef struct urdos_scws_result {
    uint16_t status;
    uint16_t done;          /* administrative commands executed */
    urdos_scws_error error; /* the refused command's code, URDOS_SCWS_OK when none */
} urdos_scws_result;

urdos_scws_result urdos_scws_serve(const urdos_scws *s, const urdos_scws_call *call, urdos_scws_response *rsp);

/* A response of a status line and no body (Content-Length: 0) into out; its length, 0 when it does not fit. */
size_t urdos_scws_status_only(uint16_t status, uint8_t *out, size_t cap);

/*
 * The card's SCWS (core/src/scws_card.c): the enabled profile's (one SCWS per profile) on its store, a file of
 * the platform (URDOS_SCWS_FILE). False when the card has no platform or no profile is enabled. Inside the transaction.
 */
struct urdos_card;
#define URDOS_SCWS_FILE 0x7438u
/* The whole share of the store an agent without a quota of its own may take. */
#define URDOS_SCWS_SHARE_DEFAULT 16384u
bool urdos_scws_card(struct urdos_card *card, urdos_scws *s, urdos_scws_store *store);

/* A resource's body and whether its stored Content-Type is `type` (case-insensitive, parameters ignored). */
bool urdos_scws_resource_body(const urdos_scws *s, const char *path, size_t len, const char *type, uint8_t *out, size_t cap,
                              size_t *out_len, bool *type_ok);

/* ---- applications (TS 102 588 v17 clause 4; OMA SCWS V1.2.1 clauses 6.2, 6.3, 14.1.6.9) ---- */

/*
 * The SCWS Runtime Environment's side (the applet runtime's uicc.scws): whether an application can be
 * invoked now ("Only an Applet that is in selectable state can be invoked", 4.3), an interception application's call
 * (6.2.2: it reads the request and answers nothing), and a content providing application's (6.3.2): its response
 * written whole into rsp, false when it threw (4.4: "an error status code ... is sent").
 */
typedef struct urdos_scws_apps {
    bool (*selectable)(const urdos_scws *s, const char *appid, size_t len);
    void (*intercept)(const urdos_scws *s, const char *appid, size_t len, const urdos_scws_request *rq);
    bool (*provide)(const urdos_scws *s, const char *appid, size_t len, const urdos_scws_request *rq, const uint8_t *body, size_t body_len,
                    urdos_scws_response *rsp);
} urdos_scws_apps;
/* NULL: no runtime on this card; a request mapped to an application is then 503 (A183 (b)). */
extern const urdos_scws_apps *urdos_scws_applications;

/* 4.2: a name registered for an applet whose agent is `owner`; false when the name is taken ("not possible to register several Applets under the same name") or no room. */
bool urdos_scws_register(const urdos_scws *s, uint8_t owner, const char *appid, size_t len);
/* 4.2: the name and every mapping to it gone ("the mapping information is deleted"); false when it was not registered. */
bool urdos_scws_deregister(const urdos_scws *s, const char *appid, size_t len);

/* ---- the card administration agent (core/src/scws_agent.c, OMA SCWS V1.2.1 clause 14.3) ---- */

/*
 * X(tag, name): clause 14.3.2.10's table whole, 14 rows ('81' to '8E'). A tag is read by its value with the
 * comprehension flag ignored ('01' is '81'), and written as the table has it.
 */
#define URDOS_SCWS_TAG_TABLE(X)                                                   \
    X(0x81u, REMOTE_ADMINISTRATION_REQUEST) X(0x82u, CONFIGURATION_RESOURCE_URL)  \
    X(0x83u, AGENT_CONFIGURATION) X(0x84u, CONNECTION) X(0x85u, SECURITY)         \
    X(0x86u, RETRY_POLICY) X(0x87u, RETRY_FAILURE_REPORT) X(0x88u, FAILURE_REPORT) \
    X(0x89u, HTTP_POST) X(0x8Au, ADMINISTRATION_HOST) X(0x8Bu, AGENT_ID)          \
    X(0x8Cu, ADMINISTRATION_URI) X(0x8Du, TP_DESTINATION_ADDRESS) X(0x8Eu, CONTEXTUAL_MESSAGE)
enum {
#define URDOS_SCWS_TAG_ENUM(tag, name) URDOS_SCWS_TAG_##name = (tag),
    URDOS_SCWS_TAG_TABLE(URDOS_SCWS_TAG_ENUM)
#undef URDOS_SCWS_TAG_ENUM
};
/* Clause 14.3.2.3: the configuration resources' content type and the default one's URL. */
#define URDOS_SCWS_CONFIG_TYPE "application/vnd.oma-scws-config"
#define URDOS_SCWS_DEFAULT_RESOURCE "/scws-admin-agent/default-resource"
/* The merged parameters as SCP81's '81' takes them: one octet of length for each of its levels (core/src/scp81.c). */
#define URDOS_SCWS_MERGED_MAX 255u

typedef enum {
    URDOS_SCWS_TRIGGER_OK = 0,
    URDOS_SCWS_TRIGGER_MALFORMED,   /* not a Remote administration request, or its TLVs do not read */
    URDOS_SCWS_TRIGGER_NO_RESOURCE, /* the named configuration resource is not there or not of the type */
    URDOS_SCWS_TRIGGER_TOO_LONG     /* the merged parameters are longer than the session takes */
} urdos_scws_trigger_result;

/*
 * Clause 14.3.2.4: a triggering message's '81', its '83' merged with the configuration resource it names ('82') and the
 * default one, each TLV from the first that has it (the trigger, the named resource, the default), into out in SCP81's form.
 */
urdos_scws_trigger_result urdos_scws_merge(const urdos_scws *s, const uint8_t *message, size_t len, uint8_t *out, size_t cap,
                                           size_t *out_len);

/* A triggering message for the agent of `domain` (clause 14.3.2.4.1): merged and handed to the SCP81 session. */
urdos_scws_trigger_result urdos_scws_trigger(struct urdos_card *card, uint8_t domain, const uint8_t *message, size_t len);
/*
 * The same with what the triggering SMS-MT carried (urdos/scp81.h urdos_scp81_origin: TP-OA, TP-PID, TP-DCS,
 * the Service Centre address, the TAR), for the failure report of clause 14.3.2.9.7; NULL: nothing known.
 */
struct urdos_scp81_origin;
urdos_scws_trigger_result urdos_scws_trigger_from(struct urdos_card *card, uint8_t domain, const uint8_t *message, size_t len,
                                                  const struct urdos_scp81_origin *origin);

/*
 * Clause 14.3.1: the secured data of an SMS-PP to the SCWS's TAR, decided by its first octet: a Remote administration
 * request ('81' or '01') starts the full protocol; anything else is an HTTP administration command of the lightweight
 * protocol, run with the rights of the domain whose keys secured the packet, its HTTP response into `response` (the
 * proof of execution). The length of the response; 0 with nothing to answer.
 */
size_t urdos_scws_ota(struct urdos_card *card, uint8_t domain, const uint8_t *data, size_t len, uint8_t *response, size_t cap);
/* The same with the triggering SMS-MT's origin (core/src/ota.c knows it). */
size_t urdos_scws_ota_from(struct urdos_card *card, uint8_t domain, const struct urdos_scp81_origin *origin, const uint8_t *data, size_t len,
                           uint8_t *response, size_t cap);

/* ---- the local server (core/src/scws_local.c, clause 8.1) ---- */

/*
 * The SCWS as a toolkit application of the build: the HTTP channel opened in UICC Server Mode on port 3516 while the
 * configuration has http on (clause 14.1.6.1), each request read with RECEIVE DATA, answered with SEND DATA, the channel
 * then closed back to LISTEN (TS 102 223 v18.3 clause 6.4.28) since the server keeps no persistent connection (9.5.2).
 */
#define URDOS_SCWS_OWNER 0x57u
#define URDOS_SCWS_LOCAL_IN 1536u
#define URDOS_SCWS_LOCAL_OUT 1024u
#define URDOS_SCWS_LOCAL_BUFFER 1400u
#define URDOS_SCWS_LOCAL_SEND 200u
/*
 * The device certificate of the local HTTPS server (clause 12.1.2.2, [WAPCert]: its successor in
 * the library, OMA-Security-CertProf-V1_1-20040615-C clause 5.4), X(rule, clause, what): every rule
 * of the clause a certificate can break, checked before the server uses it (core/src/scws_cert.c).
 */
#define URDOS_SCWS_CERT_RULE_TABLE(X)                                                              \
    X(DER, "5.1", "a Certificate of RFC 5280 clause 4.1 in DER, at most URDOS_SCWS_CERT_MAX octets") \
    X(SERIAL, "5.4.2", "a serial number of at most 20 octets")                                     \
    X(SIGNATURE, "5.4.3", "sha1WithRSAEncryption or ecdsa-with-SHA1 (sha256WithRSAEncryption: D16)") \
    X(ISSUER, "5.4.4", "an issuer that is not empty")                                              \
    X(SUBJECT, "5.4.5", "a subject that is not empty")                                             \
    X(KEY, "5.4.6", "an rsaEncryption or id-ecPublicKey key")                                      \
    X(KEY_USAGE, "5.4.7", "keyUsage, when present, with keyEncipherment for an RSA key (RFC 2246 7.4.2)") \
    X(EXT_KEY_USAGE, "5.4.7", "extKeyUsage, when present, with id-kp-serverAuth")
typedef enum {
    URDOS_SCWS_CERT_OK = 0,
#define URDOS_SCWS_CERT_ENUM(rule, clause, what) URDOS_SCWS_CERT_##rule,
    URDOS_SCWS_CERT_RULE_TABLE(URDOS_SCWS_CERT_ENUM)
#undef URDOS_SCWS_CERT_ENUM
    URDOS_SCWS_CERT_NO_MATCH, /* conforms, but its key is not the card's (the server would not be the certificate's) */
    URDOS_SCWS_CERT_NOT_LOOKED /* the crypto arena had no room for the key's numbers: no statement about the certificate */
} urdos_scws_cert_verdict;
/*
 * The longest certificate the server sends: its Certificate message is made in core/src/sc484_tls.c's 1100 octets, the
 * certificate list's and the certificate's lengths (6) before it.
 */
#define URDOS_SCWS_CERT_MAX 1094u
/* What the check read of a certificate: its RSA key, and what of its extensions and algorithm it found. */
typedef struct {
    bool rsa;
    const uint8_t *modulus;
    size_t modulus_len;
    const uint8_t *exponent;
    size_t exponent_len;
    bool key_usage;
    bool key_encipherment;
    bool ext_key_usage;
    bool server_auth;
    bool outside_profile; /* signed with sha256WithRSAEncryption, taken (D16) */
} urdos_scws_cert_view;
urdos_scws_cert_verdict urdos_scws_cert_check(const uint8_t *der, size_t len, urdos_scws_cert_view *view);
/*
 * Whether the certificate's RSA modulus is p * q of the card's private key (`half` octets each, big-endian): MATCH, NO_MATCH,
 * or NOT_LOOKED when the library's numbers found no room in the crypto arena.
 */
typedef enum { URDOS_SCWS_KEY_MATCH = 0, URDOS_SCWS_KEY_NO_MATCH, URDOS_SCWS_KEY_NOT_LOOKED } urdos_scws_key_match;
urdos_scws_key_match urdos_scws_cert_matches(const urdos_scws_cert_view *view, const uint8_t *p, const uint8_t *q, size_t half);

/*
 * The public key pair and device certificate of the local HTTPS server (clause 12.1.2: "stored in a secure area ... the
 * usage of these keys only to the TLS implementation or to authorized card applications"; "The device certificate shall be
 * provisioned by the card issuer"). Where the issuer provisions them is not in the document (D15): the source is a seam,
 * read for the enabled profile's SCWS at each connection; the build's default has none, and then the HTTPS channel is not
 * opened. The private key in the CRT form of the card's one RSA (urdos/crypto.h), `half` octets each part.
 */
#define URDOS_SCWS_RSA_HALF_MAX (URDOS_RSA_MODULUS_MAX / 2u)
typedef struct {
    uint8_t certificate[URDOS_SCWS_CERT_MAX];
    uint16_t certificate_len;
    uint8_t p[URDOS_SCWS_RSA_HALF_MAX];
    uint8_t q[URDOS_SCWS_RSA_HALF_MAX];
    uint8_t pq[URDOS_SCWS_RSA_HALF_MAX];
    uint8_t dp[URDOS_SCWS_RSA_HALF_MAX];
    uint8_t dq[URDOS_SCWS_RSA_HALF_MAX];
    uint16_t half;
} urdos_scws_credential;
/*
 * The local server's PSK-TLS (clause 12.1: the local HTTPS server "MAY implement [HTTP over TLS] on top of
 * [TLS 1.0] or [TLS 1.1] using [PSK-TLS]", and on TLS 1.2; clause 12.1.1: "How shared keys are provisioned
 * in the Smart Card and the connecting principle is beyond the scope of this specification"): `psk` gives
 * the key of an identity for the enabled profile's SCWS, NULL for a source without PSK. A client that comes
 * in by PSK is a terminal's client like any other (URDOS_SCWS_VIA_HTTPS), never an administration agent.
 */
typedef struct urdos_scws_credentials {
    bool (*read)(struct urdos_card *card, uint8_t slot, urdos_scws_credential *out);
    bool (*psk)(struct urdos_card *card, uint8_t slot, const uint8_t *identity, uint16_t identity_len, uint8_t *key, uint8_t *key_len);
} urdos_scws_credentials;
extern const urdos_scws_credentials urdos_scws_no_credentials;
extern const urdos_scws_credentials *urdos_scws_credential_source;

/*
 * The HTTPS channel on port 4116 (clause 8.1), its TLS on the card's layer as
 * server (TLS 1.2; 1.0 to 1.2 with URDOS_SCWS_TLS_LEGACY, the public key suites
 * of clause 12.1.2.1, records of 2^14 by default, clause 12.1.3), its session
 * and record buffer card RAM while the build has it (URDOS_SCWS_HTTPS).
 */
#ifndef URDOS_SCWS_HTTPS
#define URDOS_SCWS_HTTPS 1
#endif
typedef struct {
    uint8_t step;            /* core/src/scws_https.c */
    uint8_t channel;
    uint8_t available;
    bool listening;
    bool tls_begun;
    bool responding;         /* a response is in `out` (and the store) for this connection */
    bool answered;           /* the response is all in TLS records, close_notify after it */
    uint8_t verdict;         /* urdos_scws_cert_verdict of the last credential read */
    uint16_t chunk_len;      /* the SEND DATA in flight */
    uint16_t requests;
    uint8_t chunk[URDOS_SCWS_LOCAL_SEND];
#if URDOS_SCWS_HTTPS
    urdos_tls11_rsa rsa;
    urdos_scws_credential credential;
    /*
     * The session a next connection can resume (clause 12.1.4), RAM only and gone with the card session; the
     * profile it was made for and the SHA-256 of the certificate it was made under (all zero for PSK alone).
     */
    urdos_tls11_session resume;
    uint8_t resume_slot;
    uint8_t resume_cert[32];
    uint8_t cert_digest[32];
    uint16_t resumed;        /* connections that resumed a session */
    urdos_tls11 tls;
    uint8_t buffer[URDOS_TLS11_BUFFER_FOR(URDOS_TLS11_FRAGMENT_LARGE)];
#endif
} urdos_scws_https;

typedef struct urdos_scws_local {
    uint8_t step;       /* core/src/scws_local.c */
    uint8_t channel;    /* the channel the terminal assigned, 0 for none */
    uint8_t available;  /* what waits in the terminal's buffer */
    bool listening;
    uint16_t in_len;
    uint16_t out_len;
    uint16_t out_at;
    uint32_t body_at;   /* a page's body still to go, from the store */
    uint32_t body_left;
    uint16_t requests;  /* answered in this card session */
    /* Which channel's request has in and out (0 none, 1 HTTP, 2 HTTPS), and whose command is outstanding. */
    uint8_t busy;
    bool https_pending;
    uint8_t in[URDOS_SCWS_LOCAL_IN];
    uint8_t out[URDOS_SCWS_LOCAL_OUT];
    urdos_scws_https https;
} urdos_scws_local;
struct urdos_toolkit_application;
extern const struct urdos_toolkit_application urdos_scws_application;
/*
 * The local server is a build option (meson scws_local, the Pico 2's CMake URDOS_SCWS_LOCAL), off in
 * the release. Its RAM (urdos_scws_local above) is the port's, given after urdos_card_init by
 * urdos_scws_local_attach (wiped there; NULL takes it back). Without it the application refuses to
 * start: urdos_scws_local_refused gives the reason (NULL: none), it is not active (no event download
 * reaches it), and it opens no channel and issues nothing. The SCWS's remote administration (SCP81,
 * core/src/scp81_tls_scws.c, scws_agent.c) uses none of this RAM and is in every build.
 */
#define URDOS_SCWS_LOCAL_NO_MEMORY "the SCWS local server has no memory: the port gives it only in a build with the option scws_local"
void urdos_scws_local_attach(struct urdos_card *card, urdos_scws_local *place);
const char *urdos_scws_local_refused(const struct urdos_card *card);
/* The local server's state cleared (a card reset). */
void urdos_scws_local_clear(struct urdos_card *card);
/* What the HTTP and HTTPS channels share (core/src/scws_local.c): a request whole in `in`, served into `out`. */
urdos_scws_read urdos_scws_local_whole(const urdos_scws_local *l, urdos_scws_request *rq, size_t *body_len);
void urdos_scws_local_serve(struct urdos_card *card, urdos_scws_via via);
/* The HTTPS channel's part of the application (core/src/scws_https.c): begun after a TERMINAL PROFILE, its turn when the
 * HTTP channel has no command to send, the outcome of a command it sent, its channel's events (true when the event was its). */
void urdos_scws_https_start(struct urdos_card *card);
void urdos_scws_https_run(struct urdos_card *card);
void urdos_scws_https_outcome(struct urdos_card *card, const uint8_t *response, uint16_t len);
bool urdos_scws_https_event(struct urdos_card *card, uint8_t event, const uint8_t *objects, uint16_t len);
void urdos_scws_channel_record(struct urdos_card *card, uint8_t channel, bool open, uint8_t status, uint8_t further);

/*
 * The one form of a path every comparison uses: a "%" HEX HEX of an unreserved octet decoded (RFC 3986 clauses
 * 2.3 and 6.2.2.2; OMA SCWS 6.2.1), any other escape kept with its hexadecimal digits upper case (clause 6.2.2.1). False
 * for a path that does not start with "/", a broken escape, a "." or ".." segment (clause 3.3), or no room.
 */
bool urdos_scws_path_normal(const char *in, size_t len, char *out, size_t cap, size_t *out_len);

/*
 * X(name, p0, p1, p2, p3, mandatory): the commands of clauses 14.1.6.1 to 14.1.6.10, ten, each with its parameters in
 * the table's order (names as the examples write them; "All attributes names and values are case sensitive") and the
 * mask of the mandatory ones. rmvusr is also taken as "rmusr", its example's spelling.
 */
#define URDOS_SCWS_COMMAND_TABLE(X)                                     \
    X(set, "http", "https", "uri", NULL, 0x0u)                          \
    X(dps, "psid", "protocol", "realm", "auth", 0x3u)                   \
    X(pr, "uri", "psid", NULL, NULL, 0x1u)                              \
    X(delps, "psid", NULL, NULL, NULL, 0x1u)                            \
    X(dusr, "user", "pwd", "user-admin", NULL, 0x3u)                    \
    X(delusr, "user", NULL, NULL, NULL, 0x1u)                           \
    X(addusr, "user", "psid", NULL, NULL, 0x3u)                         \
    X(rmvusr, "user", "psid", NULL, NULL, 0x3u)                         \
    X(map, "appid", "path", "intercept", NULL, 0x3u)                    \
    X(unmap, "appid", "path", NULL, NULL, 0x1u)

/* The card's SCWS bound for reading only: no file is made, no transaction needed. */
bool urdos_scws_card_read(struct urdos_card *card, urdos_scws *s, urdos_scws_store *store);

/* ---- pieces the tests reach ---- */

/* RFC 3986 clause 2.1 and HTML 4.01 clause 17.13.4: '+' a space, '%HH' an octet; false for a broken escape or no room. */
bool urdos_scws_form_decode(const char *in, size_t len, char *out, size_t cap, size_t *out_len);
/* RFC 4648 clause 4: base64 to octets; false for anything that is not whole base64 or longer than cap. */
bool urdos_scws_base64_decode(const char *in, size_t len, uint8_t *out, size_t cap, size_t *out_len);
/* The URL rules of clause 6.2.1: an octet outside RFC 2396's reserved and unsafe sets matches its "%" HEX HEX form. */
bool urdos_scws_path_equal(const char *a, size_t a_len, const char *b, size_t b_len);
/* Whether `pattern` (an exact path, or a prefix ending in a slash and an asterisk, clauses 14.1.6.3 and 14.1.6.9) matches `path`; the depth of the match. */
bool urdos_scws_pattern_matches(const char *pattern, size_t pattern_len, const char *path, size_t path_len, size_t *depth);

#endif
