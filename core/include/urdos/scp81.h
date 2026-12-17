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
 * UrdOS: Remote Application Management over HTTP, GlobalPlatform Card Specification Amendment B v1.2 (SCP81): an
 * Administration Session that a Security Domain of the profile opens as an HTTP client over PSK TLS on a BIP channel to a
 * Remote Administration Server (RAS), the remote APDU format strings of TS 102 226 v19 it fetches there and the responses
 * it posts back, the retry policies, and the DNS resolution of a RAS FQDN (clauses 3.10 and 3.11).
 *
 * The session is a toolkit application of the build (urdos/toolkit.h): it waits for nothing, each of its turns issues at
 * most one proactive command, and the work between two commands is a bounded slice. Its state is RAM of the card session
 * (urdos_card.scp81). It is started by an Administration Session Triggering Message (clause 3.7), which comes as the
 * secured data of a secured packet to the domain's TAR (SGP.02 v4.3 clause 2.4.3.1: "The SMS SHALL comply with the format
 * described in GlobalPlatform Card Specification Amendment B [8], section Administration session triggering parameters";
 * core/src/rfm.c hands it over), or by an application through urdos_scp81_trigger.
 *
 * What the domains store (their Administration Session Parameters and DNS Resolution Parameters, written by
 * STORE DATA or the profile's sdPersoData, and their SCP81 key sets) is read through urdos_scp81_stored.
 * TLS is reached through urdos_scp81_tls (a TLS client with a PSK mode, core/src/scp81_tls.c).
 */
#ifndef URDOS_SCP81_H
#define URDOS_SCP81_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/coap.h"
#include "urdos/ras_poll.h"
#include "urdos/sc484_tls.h"
#include "urdos/sw.h"
#include "urdos/tls_client.h"

struct urdos_card;

/*
 * X(bit, name, use): Table 3-1 whole, the "i" parameter of SCP81 (clause 3.2.1), 8 rows by
 * bit. Built: TLS 1.2, and TLS 1.3 (on the IPAe's TLS 1.3 and its PSA core). TLS 1.0 and 1.1
 * are DEPRECATED in the table and not built; b5 to b7 RFU, b8 reserved by ISO/IEC 8825-1.
 */
typedef enum {
    URDOS_SCP81_I_BUILT = 1,
    URDOS_SCP81_I_DEPRECATED,
    URDOS_SCP81_I_NOT_BUILT,
    URDOS_SCP81_I_RFU,
    URDOS_SCP81_I_RESERVED
} urdos_scp81_i_use;

#define URDOS_SCP81_I_TABLE(X)                          \
    X(1u, TLS_1_0, URDOS_SCP81_I_DEPRECATED)            \
    X(2u, TLS_1_1, URDOS_SCP81_I_DEPRECATED)            \
    X(3u, TLS_1_2, URDOS_SCP81_I_BUILT)                 \
    X(4u, TLS_1_3, URDOS_SCP81_I_BUILT)                 \
    X(5u, RFU_5, URDOS_SCP81_I_RFU)                     \
    X(6u, RFU_6, URDOS_SCP81_I_RFU)                     \
    X(7u, RFU_7, URDOS_SCP81_I_RFU)                     \
    X(8u, RESERVED_8, URDOS_SCP81_I_RESERVED)

/* The "i" values the card implementation supports: TLS 1.2 and TLS 1.3 (GPCS section H.4 lists them, clause 3.2.2). */
#define URDOS_SCP81_I_SUPPORTED 0x0Cu

/*
 * X(code, name, tls, use, encrypting): Table 3-2 whole, 7 suites, their codes from RFC 4279 clause 2, RFC 4785
 * clause 3, RFC 5487 clause 3.2 and RFC 8446 Appendix B.4; `tls` the row's version (0x0A: 1.0 and 1.1, 0x12:
 * 1.2, 0x13: 1.3), and whether the suite enciphers (the security level of clause 3.3.3.1). Built: the two of
 * TLS 1.2 and, the two of TLS 1.3 in PSK mode. Those of 1.0 and 1.1 are DEPRECATED (3DES besides is excluded).
 */
typedef enum {
    URDOS_SCP81_SUITE_BUILT = 1,
    URDOS_SCP81_SUITE_DEPRECATED,
    URDOS_SCP81_SUITE_NOT_BUILT
} urdos_scp81_suite_use;

#define URDOS_SCP81_SUITE_TABLE(X)                                                             \
    X(0x008Bu, TLS_PSK_WITH_3DES_EDE_CBC_SHA, 0x0Au, URDOS_SCP81_SUITE_DEPRECATED, true)       \
    X(0x008Cu, TLS_PSK_WITH_AES_128_CBC_SHA, 0x0Au, URDOS_SCP81_SUITE_DEPRECATED, true)        \
    X(0x002Cu, TLS_PSK_WITH_NULL_SHA, 0x0Au, URDOS_SCP81_SUITE_DEPRECATED, false)              \
    X(0x00AEu, TLS_PSK_WITH_AES_128_CBC_SHA256, 0x12u, URDOS_SCP81_SUITE_BUILT, true)          \
    X(0x00B0u, TLS_PSK_WITH_NULL_SHA256, 0x12u, URDOS_SCP81_SUITE_BUILT, false)                \
    X(0x1304u, TLS_AES_128_CCM_SHA256, 0x13u, URDOS_SCP81_SUITE_BUILT, true)                   \
    X(0x1301u, TLS_AES_128_GCM_SHA256, 0x13u, URDOS_SCP81_SUITE_BUILT, true)

/*
 * The security level of clause 3.3.3.1 for a suite, in the bits of urdos/scp03.h: AUTHENTICATED | C_MAC | C_DECRYPTION |
 * R_MAC | R_ENCRYPTION for one that enciphers, AUTHENTICATED | C_MAC | R_MAC for a NULL one, 0 (NO_SECURITY_LEVEL) for
 * none or a suite of no row.
 */
uint8_t urdos_scp81_suite_level(uint16_t suite);
/* Whether a suite is one the card offers (a BUILT row). */
bool urdos_scp81_suite_built(uint16_t suite);

/*
 * X(tag, parent, name, size): the parameter TLVs whole, by where they stand: Table 3-3 (the triggering message), Table 3-4
 * (a domain's Administration Session Parameters, with '8A' and '8B' of its own level, the RAS IP Retry Policy and the
 * Inactivity Timeout), Table 3-16 (a domain's DNS Resolution Parameters) and the triggering message's 'B3' (Table 3-3:
 * 'D6' and 'FA'). `parent` the tag the row sits in ('00' the outermost), `size` its fixed length or 0 for "1-n". 30 rows.
 */
#define URDOS_SCP81_PARAMETER_TABLE(X)                                                        \
    X(0x81u, 0x00u, TRIGGERING_PARAMETERS, 0u)                                                \
    X(0x83u, 0x81u, TRIGGER_SESSION_PARAMETERS, 0u)                                           \
    X(0x84u, 0x83u, TRIGGER_RAS_CONNECTION, 0u)                                               \
    X(0x85u, 0x83u, TRIGGER_SECURITY, 0u)                                                     \
    X(0xA5u, 0x83u, TRIGGER_EXTENDED_SECURITY, 0u)                                            \
    X(0x86u, 0x83u, TRIGGER_SESSION_RETRY, 0u)                                                \
    X(0x89u, 0x83u, TRIGGER_HTTP_POST, 0u)                                                    \
    X(0x8Au, 0x89u, ADMINISTRATION_HOST, 0u)                                                  \
    X(0x8Bu, 0x89u, AGENT_ID, 0u)                                                             \
    X(0x8Cu, 0x89u, ADMINISTRATION_URI, 0u)                                                   \
    X(0xB3u, 0x81u, TRIGGER_DNS_RESOLUTION, 0u)                                               \
    X(0xD6u, 0xB3u, TRIGGER_RAS_FQDN, 0u)                                                     \
    X(0xFAu, 0xB3u, TRIGGER_DNS_CONNECTION, 0u)                                               \
    X(0x85u, 0x00u, SD_SESSION_PARAMETERS, 0u)                                                \
    X(0xA5u, 0x00u, SD_SESSION_PARAMETERS_UPDATE, 0u)                                         \
    X(0x84u, 0x85u, SD_RAS_CONNECTION, 0u)                                                    \
    X(0x85u, 0x85u, SD_SECURITY, 0u)                                                          \
    X(0xA5u, 0x85u, SD_EXTENDED_SECURITY, 0u)                                                 \
    X(0x86u, 0x85u, SD_SESSION_RETRY, 0u)                                                     \
    X(0x89u, 0x85u, SD_HTTP_POST, 0u)                                                         \
    X(0x8Au, 0x85u, SD_RAS_IP_RETRY, 7u)                                                      \
    X(0x8Bu, 0x85u, SD_INACTIVITY_TIMEOUT, 5u)                                                \
    X(0xD0u, 0xF4u, FORCE_DNS_RESOLUTION, 1u)                                                 \
    X(0xD1u, 0xF4u, DNS_FROM_ME_RETRY, 7u)                                                    \
    X(0xD2u, 0xF4u, DNS_IP_RETRY, 7u)                                                         \
    X(0xD6u, 0xF4u, RAS_FQDN, 0u)                                                             \
    X(0xF7u, 0xF4u, RAS_IP_LIST_CACHE, 0u)                                                    \
    X(0xF9u, 0xF4u, DNS_IP_LIST_CACHE, 0u)                                                    \
    X(0xFAu, 0xF4u, DNS_CONNECTION, 0u)                                                       \
    X(0xFBu, 0xF4u, FALLBACK_RAS_IP_LIST, 0u)                                                 \
    X(0xFCu, 0xF4u, FALLBACK_DNS_IP_LIST, 0u)

/*
 * X(tag, name, default): Table 3-22 (10 rows, '8A' and '8B' twice: inside '89' and at the domain's own level) and Table
 * 3-23 (8 rows) whole: what applies when neither the triggered domain nor the ISD gives a parameter. NONE: a required
 * parameter without a value rejects the triggering message (clause 3.12); the others are a value.
 */
typedef enum {
    URDOS_SCP81_DEFAULT_NONE = 1,
    URDOS_SCP81_DEFAULT_NO_RETRY,
    URDOS_SCP81_DEFAULT_NO_TIMEOUT,
    URDOS_SCP81_DEFAULT_FALSE,
    URDOS_SCP81_DEFAULT_EMPTY_LIST
} urdos_scp81_default;

#define URDOS_SCP81_DEFAULT_TABLE(X)                                    \
    X(0x84u, RAS_CONNECTION, URDOS_SCP81_DEFAULT_NONE)                  \
    X(0x85u, SECURITY, URDOS_SCP81_DEFAULT_NONE)                        \
    X(0xA5u, EXTENDED_SECURITY, URDOS_SCP81_DEFAULT_NONE)               \
    X(0x86u, SESSION_RETRY, URDOS_SCP81_DEFAULT_NO_RETRY)               \
    X(0x89u, HTTP_POST, URDOS_SCP81_DEFAULT_NONE)                       \
    X(0x8Au, ADMINISTRATION_HOST, URDOS_SCP81_DEFAULT_NONE)             \
    X(0x8Bu, AGENT_ID, URDOS_SCP81_DEFAULT_NONE)                        \
    X(0x8Cu, ADMINISTRATION_URI, URDOS_SCP81_DEFAULT_NONE)              \
    X(0x8Au, RAS_IP_RETRY, URDOS_SCP81_DEFAULT_NO_RETRY)                \
    X(0x8Bu, INACTIVITY_TIMEOUT, URDOS_SCP81_DEFAULT_NO_TIMEOUT)        \
    X(0xD0u, FORCE_DNS_RESOLUTION, URDOS_SCP81_DEFAULT_FALSE)           \
    X(0xD1u, DNS_FROM_ME_RETRY, URDOS_SCP81_DEFAULT_NO_RETRY)           \
    X(0xD2u, DNS_IP_RETRY, URDOS_SCP81_DEFAULT_NO_RETRY)                \
    X(0xD6u, RAS_FQDN, URDOS_SCP81_DEFAULT_NONE)                        \
    X(0xF7u, RAS_IP_LIST_CACHE, URDOS_SCP81_DEFAULT_EMPTY_LIST)         \
    X(0xF9u, DNS_IP_LIST_CACHE, URDOS_SCP81_DEFAULT_EMPTY_LIST)         \
    X(0xFAu, DNS_CONNECTION, URDOS_SCP81_DEFAULT_NONE)                  \
    X(0xFBu, FALLBACK_RAS_IP_LIST, URDOS_SCP81_DEFAULT_EMPTY_LIST)

/*
 * X(name, text, sends_response): the X-Admin-Script-Status values of clause 3.4.1 whole, 4 rows, and whether a response
 * string goes with each. "security-error" is optional; the card uses it where it cannot verify a protection (clause
 * 3.3.3.2) and nowhere else.
 */
#define URDOS_SCP81_SCRIPT_STATUS_TABLE(X)                              \
    X(OK, "ok", true)                                                   \
    X(UNKNOWN_APPLICATION, "unknown-application", false)                \
    X(NOT_A_SECURITY_DOMAIN, "not-a-security-domain", false)            \
    X(SECURITY_ERROR, "security-error", false)

typedef enum {
#define URDOS_SCP81_STATUS_ENUM(name, text, response) URDOS_SCP81_STATUS_##name,
    URDOS_SCP81_SCRIPT_STATUS_TABLE(URDOS_SCP81_STATUS_ENUM)
#undef URDOS_SCP81_STATUS_ENUM
    URDOS_SCP81_STATUS_COUNT
} urdos_scp81_script_status;

/* The value of the "X-Admin-Protocol" header (clauses 3.4.1 and 3.4.2) and the content types of the bodies. */
#define URDOS_SCP81_PROTOCOL "globalplatform-remote-admin/1.0"
/* RAM (clauses 3.4.1 and 3.4.2), and RFM and the other receiving applications (TS 102 225 v19 clause 8). */
#define URDOS_SCP81_TYPE_RAM_COMMAND "application/vnd.globalplatform.card-content-mgt;version=1.0"
#define URDOS_SCP81_TYPE_RAM_RESPONSE "application/vnd.globalplatform.card-content-mgt-response;version=1.0"
#define URDOS_SCP81_TYPE_ETSI_COMMAND "application/vnd.etsi.scp.command-data;version=1.0"
#define URDOS_SCP81_TYPE_ETSI_RESPONSE "application/vnd.etsi.scp.response-data;version=1.0"
/*
 * A117: the SCWS administration session of OMA SCWS V1.2.1 clause 14.3.2.6.1 and 14.3.2.7.1: the agent's
 * protocol and version ("current scws-admin-version is 1.1.1"), the server's, and the two content types.
 */
#define URDOS_SCP81_SCWS_PROTOCOL "oma-scws-admin-agent/1.1.1"
#define URDOS_SCP81_SCWS_REMOTE "oma-scws-remote-admin/"
#define URDOS_SCP81_TYPE_SCWS_REQUEST "application/vnd.oma-scws-http-request"
#define URDOS_SCP81_TYPE_SCWS_RESPONSE "application/vnd.oma-scws-http-response"

/* ---- the sizes the card holds ---- */

/* Clause 3.8.2: "The administration agent shall support a PSK Identity length of at least 32 bytes." */
#define URDOS_SCP81_IDENTITY_MAX 64u
#define URDOS_SCP81_PSK_MAX 64u
#define URDOS_SCP81_OBJECTS_MAX 96u
/* The Retry report failure the session keeps for the SCWS (Table 3-7, Var.; OMA SCWS 13.3.2.9.7 codes it). */
#define URDOS_SCP81_REPORT_MAX 64u

#define URDOS_SCP81_HOST_MAX 64u
#define URDOS_SCP81_AGENT_MAX 128u
#define URDOS_SCP81_URI_MAX 128u
#define URDOS_SCP81_FQDN_MAX 128u
/* An IP list of Table 3-20: at most this many addresses, IPv4 or IPv6. */
#define URDOS_SCP81_IP_MAX 4u
/* A domain's stored parameters ('85' or 'F4' value), and a triggering message the card holds for later (clause 3.3.1). */
#define URDOS_SCP81_STORED_MAX 512u
#define URDOS_SCP81_TRIGGER_MAX 255u
/* A remote APDU format string the card takes in one HTTP response, and the response string it makes of it. */
#define URDOS_SCP81_SCRIPT_MAX 1024u
#define URDOS_SCP81_RESPONSE_MAX 1024u
/* An HTTP message's head the card reads, and the most it holds of one response before its body is whole. */
#define URDOS_SCP81_HEAD_MAX 640u
#define URDOS_SCP81_HTTP_IN_MAX (URDOS_SCP81_HEAD_MAX + URDOS_SCP81_SCRIPT_MAX + 64u)
#define URDOS_SCP81_HTTP_OUT_MAX (URDOS_SCP81_HEAD_MAX + URDOS_SCP81_RESPONSE_MAX)

/* An IP address of Table 3-20 ('3E' or 'BE', '21' IPv4 or '57' IPv6, TS 102 223 v18.3 clause 8.58). */
typedef struct {
    uint8_t type; /* '21' or '57' */
    uint8_t octets[16];
} urdos_scp81_ip;

typedef struct {
    uint8_t count;
    urdos_scp81_ip ip[URDOS_SCP81_IP_MAX];
} urdos_scp81_ip_list;

/* A retry policy (Tables 3-7, 3-11, 3-17, 3-18): the counter, and the delay of its Timer Value in seconds. */
typedef struct {
    bool set;
    uint16_t counter;
    uint32_t seconds;
} urdos_scp81_retry;

/*
 * The parameters of one Administration Session after the completion rules of clause 3.7 (the trigger's, else the
 * triggered domain's, else the ISD's, else Table 3-22's and 3-23's defaults).
 */
typedef struct {
    uint8_t domain; /* the triggered domain: its index in urdos/sd.h */
    /*
     * A session of SCP82 (GP Amendment M v1.0 clause 3.7: '84' names "UDP, UICC in client mode,
     * remote connection"), CoAP over DTLS in the place of HTTP over TLS; `uri` then holds the
     * 'AC' value of Table 3-6 ('8C' and '8D' TLVs, urdos/scp82.h), not the text of '8C'.
     */
    bool coap;
    /* '84' (Table 3-5) and its Data Destination Address, which decides between clauses 3.3.1.1 and 3.3.1.2. */
    uint8_t ras_len;
    uint8_t ras[URDOS_SCP81_OBJECTS_MAX];
    bool has_ras_ip;
    /* '85' (Table 3-6), or the first '85' of 'A5' for TLS 1.2 (clause 3.8.2). */
    uint8_t identity_len;
    uint8_t identity[URDOS_SCP81_IDENTITY_MAX];
    uint8_t kvn;
    uint8_t kid;
    uint8_t sha_type; /* 0: not given (SHA-256); read for TLS 1.3 only */
    urdos_scp81_retry session_retry;   /* '86' */
    bool has_report;                    /* '86' carried a Retry report failure (OMA SCWS 13.3.2.9.7: urdos_scp81_scws) */
    uint8_t report_len;                 /* its octets, 0 when longer than URDOS_SCP81_REPORT_MAX */
    uint8_t report[URDOS_SCP81_REPORT_MAX];
    uint8_t host_len;
    char host[URDOS_SCP81_HOST_MAX];   /* '8A' in '89' */
    uint8_t agent_len;
    char agent[URDOS_SCP81_AGENT_MAX]; /* '8B' in '89' */
    uint8_t uri_len;
    char uri[URDOS_SCP81_URI_MAX];     /* '8C' in '89' */
    urdos_scp81_retry ras_ip_retry;    /* '8A' of the domain's level (Table 3-11) */
    bool has_timeout;
    uint32_t timeout_seconds;          /* '8B' of the domain's level (Table 3-12) */
    /* DNS Resolution Parameters (Table 3-16, and the trigger's 'B3'). */
    bool force_dns;
    urdos_scp81_retry dns_me_retry;
    urdos_scp81_retry dns_ip_retry;
    uint8_t fqdn_len;
    uint8_t fqdn[URDOS_SCP81_FQDN_MAX]; /* QNAME format (RFC 1035 clause 4.1.2) */
    urdos_scp81_ip_list ras_cache;
    urdos_scp81_ip_list dns_cache;
    uint8_t dns_len;
    uint8_t dns[URDOS_SCP81_OBJECTS_MAX];
    bool has_dns_ip;
    urdos_scp81_ip_list ras_fallback;
    urdos_scp81_ip_list dns_fallback;
} urdos_scp81_params;

/* Why a triggering message or a parameter TLV is refused. */
typedef enum {
    URDOS_SCP81_TAKEN = 0,
    URDOS_SCP81_MALFORMED,       /* a TLV that does not read, a tag of no row where the table has a row, a fixed length broken */
    URDOS_SCP81_BOTH_SECURITY,   /* '85' and 'A5' together (clause 3.7: "mutually exclusive") */
    URDOS_SCP81_MISSING,         /* a required parameter no one gives (clause 3.12: "shall be rejected") */
    URDOS_SCP81_TOO_LONG,        /* a value longer than the card holds (URDOS_SCP81_*_MAX) */
    URDOS_SCP81_NO_SCP81,        /* the domain has no SCP81 key set of the parameters' KVN, or no SCP81 at all */
    URDOS_SCP81_BUSY             /* a session runs and one trigger already waits */
} urdos_scp81_check;

/*
 * What the domains store, read for a session: the value of a domain's '85' (Table 3-4) or 'F4' (Table 3-16) as
 * STORE DATA or the profile's sdPersoData left it; a key of its SCP81 key set (KVN '40' to '4F', clause 3.3.2),
 * the PSK TLS key (type '85') or the DEK; and its SCP81 "i" (Table 3-1), false for a domain without SCP81.
 */
typedef struct urdos_scp81_store {
    bool (*parameters)(const struct urdos_card *card, uint8_t domain, uint8_t tag, uint8_t *out, uint16_t cap, uint16_t *len);
    bool (*key)(const struct urdos_card *card, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t *type, uint8_t *out, uint8_t cap,
                uint8_t *len);
    bool (*options)(const struct urdos_card *card, uint8_t domain, uint8_t *i);
} urdos_scp81_store;

/* The build's store; by default core/src/scp81.c's stand-in, which reads the domains' Data Store (urdos/sd.h). */
extern const urdos_scp81_store *urdos_scp81_stored;
/* That default, for a test that has given its own (its keys the domain's records, urdos_sd_scp81_key). */
extern const urdos_scp81_store urdos_scp81_default_store;

/* What a PSK TLS session is begun with (clause 3.3.2): the PSK Identity and the PSK TLS key, and the domain's "i". */
typedef struct {
    const uint8_t *identity;
    size_t identity_len;
    const uint8_t *key;
    size_t key_len;
    uint8_t versions;
    /* RFC 6066 clause 4: the maximum fragment length the card asks for, 512 (code 1); 0 for none. */
    uint8_t max_fragment;
    /* The session of core/src/sc484_tls.c the SCWS agent's TLS works in (urdos_scp81_tls_scws); NULL otherwise. */
    urdos_tls11 *layer;
} urdos_scp81_psk;

/*
 * The TLS client the session uses: the contract of urdos/tls_client.h with
 * a PSK begin and the suite agreed; core/src/scp81_tls.c is that client.
 */
typedef struct urdos_scp81_tls_ops {
    bool (*begin)(urdos_tls *tls, const urdos_scp81_psk *psk, const urdos_tls_hooks *hooks);
    urdos_tls_state (*step)(urdos_tls *tls);
    size_t (*put_input)(urdos_tls *tls, const uint8_t *in, size_t len);
    size_t (*take_output)(urdos_tls *tls, uint8_t *out, size_t cap);
    size_t (*write)(urdos_tls *tls, const uint8_t *data, size_t len);
    size_t (*read)(urdos_tls *tls, uint8_t *data, size_t cap);
    void (*close)(urdos_tls *tls);
    urdos_tls_reason (*why)(const urdos_tls *tls, uint8_t *alert, uint16_t *rule);
    uint16_t (*suite)(const urdos_tls *tls);
    void (*end)(urdos_tls *tls);
} urdos_scp81_tls_ops;

extern const urdos_scp81_tls_ops urdos_scp81_tls_psk;
extern const urdos_scp81_tls_ops *urdos_scp81_tls;
/*
 * OMA SCWS V1.2.1 clause 12.1: the TLS of a session an SCWS trigger started, on the card's own layer
 * (core/src/scp81_tls_scws.c over core/src/sc484_tls.c): one ClientHello of TLS 1.2 that takes the server's 1.1
 * or 1.0 (RFC 5246 Appendix E.1), the PSK suites of clause 12.1.1.1 (urdos/scws.h URDOS_SCWS_AGENT_SUITES). A
 * session that Amendment B's trigger started keeps urdos_scp81_tls, which never offers less than TLS 1.2.
 */
extern const urdos_scp81_tls_ops urdos_scp81_tls_layer;
extern const urdos_scp81_tls_ops *urdos_scp81_tls_scws;

/* ---- the parameters ---- */

/*
 * A domain's stored '85' or 'F4' value as STORE DATA writes it, held to its table (Table 3-4 or
 * 3-16): every sub-TLV known, at most once, of its fixed length, '85' and 'A5' not both, 'F7'
 * and 'FB' only with 'D6' (clause 3.11). For STORE DATA, and for what the card reads back.
 */
urdos_scp81_check urdos_scp81_check_stored(uint8_t tag, const uint8_t *value, uint16_t len);
/*
 * The value of 'A5' (or 'F5') applied to a stored '85' (or 'F4') value (clauses 3.8 and 3.11): a sub-TLV present replaces
 * its own, one of length 0 removes it, the others stay. The result into out (at most cap); its length, or false.
 */
bool urdos_scp81_update_stored(const uint8_t *stored, uint16_t stored_len, const uint8_t *update, uint16_t update_len, uint8_t *out,
                               uint16_t cap, uint16_t *out_len);
/* GET DATA '00 A5' / '00 F5' of one tag (clause 3.8): the TLV of that sub-parameter of a stored value, wrapped; false for none. */
bool urdos_scp81_get_one(uint8_t wrapper, const uint8_t *stored, uint16_t stored_len, uint8_t tag, uint8_t *out, uint16_t cap,
                         uint16_t *out_len);
/*
 * Clause 3.2.2: whether DGI 'C981' may change a domain's "i" from `old_i` to `new_i`: a value the card supports, and
 * neither its lowest nor its highest TLS version lower than before.
 */
bool urdos_scp81_options_update_allowed(uint8_t old_i, uint8_t new_i);
/*
 * The Key Check Value of a PSK TLS key (clauses 3.9.1 and 3.9.2): '10' the three most significant octets of SHA-1 over
 * the key, '11' the AES KCV (GPCS v2.4 clause B.8; Amendment B cites v2.3.1 section B.6) of the 16 most significant octets of SHA-256 over it. False for
 * another algorithm.
 */
bool urdos_scp81_kcv(uint8_t algorithm, const uint8_t *key, size_t len, uint8_t kcv[3]);
/* A Timer Value TLV of five octets ('25' or 'A5', length 3, hours, minutes, seconds in swapped BCD, TS 102 223 v18.3 8.38) in seconds. */
bool urdos_scp81_timer_seconds(const uint8_t value[5], uint32_t *seconds);
/* An IP list of Table 3-20; false for one that does not read or holds more than the card keeps. */
bool urdos_scp81_ip_list_read(const uint8_t *value, uint16_t len, urdos_scp81_ip_list *list);
/*
 * The checks of a triggering message that need no domain (Table 3-3's form: one '81', its rows, '85'
 * and 'A5' not both, the objects of '84' and 'FA', a Session Retry Policy, the rows of '89'); TAKEN
 * or why not. The RAS Polling Parameters' '81' is held to them when it is stored (urdos/ras_poll.h).
 */
urdos_scp81_check urdos_scp81_check_trigger(const uint8_t *message, uint16_t len);
/* The parameters of a triggering message for `domain`, completed (clause 3.7); TAKEN or why not. */
urdos_scp81_check urdos_scp81_params_of(struct urdos_card *card, uint8_t domain, const uint8_t *message, uint16_t len,
                                        urdos_scp81_params *out);

/* ---- HTTP (core/src/scp81_http.c) ---- */

/* A POST request of clause 3.4.1. */
typedef struct {
    const char *uri;
    size_t uri_len;
    const char *host;
    size_t host_len;
    const char *agent;
    size_t agent_len;
    bool resume;              /* "X-Admin-Resume: true" */
    bool has_status;          /* "X-Admin-Script-Status" */
    uint8_t status;           /* urdos_scp81_script_status */
    bool etsi;                /* the body is TS 102 225's response-data, not Amendment B's card-content-mgt-response */
    bool scws;                /* an SCWS administration session (OMA SCWS 14.3.2.6.1): its protocol, the SCWS's response as body */
    const uint8_t *body;      /* with the "ok" status: the response string */
    size_t body_len;
} urdos_scp81_request;

/* The request into out; its length, 0 when it does not fit or a value would break the header's line. */
size_t urdos_scp81_http_request(const urdos_scp81_request *rq, uint8_t *out, size_t cap);

typedef enum {
    URDOS_SCP81_HTTP_MORE = 1,    /* the response is not whole yet */
    URDOS_SCP81_HTTP_WHOLE,       /* read: the fields below */
    URDOS_SCP81_HTTP_MALFORMED,   /* not an HTTP/1.1 response of RFC 2616 clause 6 (a chunk or length that does not read) */
    URDOS_SCP81_HTTP_TOO_LARGE    /* a head or a body longer than the card takes */
} urdos_scp81_http_result;

typedef enum {
    URDOS_SCP81_CONTENT_NONE = 0,
    URDOS_SCP81_CONTENT_RAM,
    URDOS_SCP81_CONTENT_ETSI,
    URDOS_SCP81_CONTENT_OTHER,
    URDOS_SCP81_CONTENT_SCWS   /* OMA SCWS 14.3.2.7.1: an HTTP command for the SCWS */
} urdos_scp81_content;

/* A POST response of clause 3.4.2, read: the values point into the octets read, the body into the caller's buffer. */
typedef struct {
    uint16_t status;          /* 200, 204, or another */
    bool protocol;            /* X-Admin-Protocol present with the value of URDOS_SCP81_PROTOCOL */
    bool protocol_present;
    bool scws;                /* X-Admin-Protocol oma-scws-remote-admin/<version> (OMA SCWS 14.3.2.7.1) */
    uint8_t content;          /* urdos_scp81_content */
    bool has_next;            /* X-Admin-Next-URI or SCWS-Next-URI */
    const char *next;
    size_t next_len;
    bool has_target;          /* X-Admin-Targeted-Application */
    const char *target;
    size_t target_len;
    size_t body_len;
    size_t consumed;          /* the octets the response took */
} urdos_scp81_response;

/*
 * OMA SCWS (row A117). The seam where the card's Smartcard Web Server administration agent takes the
 * HTTP traffic of an Administration Session (clause 3.2: "the SD implements the OMA SCWS administration
 * agent"; clause 3.4.3: the switch between RAM over HTTP and SCWS administration in one session).
 * core/src/scp81.c stands in with urdos_scp81_scws_none: nothing is taken (the session closes as clause
 * 3.4.2 says). The Retry report failure of the Session Retry Policy (clause 3.8.3, coded as OMA SCWS
 * V1.2.1 clause 14.3.2.9.7 says) is not this seam's: the session makes and sends it itself (below).
 */
/*
 * The failure report of an abandoned SCWS administration session (OMA SCWS V1.2.1 clause 14.3.2.8: "If the administration
 * session is abandoned (fatal error or maximum number of retry attempts is reached) and if the triggering event has required a
 * failure report (see 14.3.2.9.7) than an SMS-MO SHALL be emitted"; core/src/scws_report.c).
 *
 * The tags are clause 14.3.2.10's table in urdos/scws.h (URDOS_SCWS_TAG_TABLE, read with b8 masked, written as 8xh).
 *
 * Clause 14.3.2.9.8's error codes with clause 14.3.2.9.14's contextual message of each, X(value, name, context), whole (4
 * rows): the Terminal Response of the Open Channel, none, the Channel Status, the HTTP error code.
 */
#define URDOS_SCWS_CONTEXT_NONE 0u
#define URDOS_SCWS_CONTEXT_OPEN_RESPONSE 1u
#define URDOS_SCWS_CONTEXT_CHANNEL_STATUS 2u
#define URDOS_SCWS_CONTEXT_HTTP_CODE 3u
#define URDOS_SCWS_FAILURE_TABLE(X)                                                                          \
    X(0x01u, ESTABLISHMENT, URDOS_SCWS_CONTEXT_OPEN_RESPONSE) X(0x02u, TLS, URDOS_SCWS_CONTEXT_NONE)          \
    X(0x03u, CONNECTION_LOST, URDOS_SCWS_CONTEXT_CHANNEL_STATUS) X(0x04u, SERVER, URDOS_SCWS_CONTEXT_HTTP_CODE)
enum {
#define URDOS_SCWS_FAILURE_ENUM(value, name, context) URDOS_SCWS_FAILURE_##name = (value),
    URDOS_SCWS_FAILURE_TABLE(URDOS_SCWS_FAILURE_ENUM)
#undef URDOS_SCWS_FAILURE_ENUM
    URDOS_SCWS_FAILURE_NONE = 0
};
/* The contextual message the card keeps: a Result data object of a TERMINAL RESPONSE, a Channel status, three digits. */
#define URDOS_SCWS_CONTEXT_MAX 8u
/*
 * The SEND SHORT MESSAGE's objects: an Alpha identifier of the '87' TLV (at most URDOS_SCP81_REPORT_MAX octets with it),
 * an Address of 12, and the SMS TPDU of a whole SM (TS 23.040 v19 clause 9.2.2.2: 4 + 12 octets before 140 of TP-UD).
 */
#define URDOS_SCWS_REPORT_OBJECTS_MAX 240u
/*
 * The room the report TLV has in one SM: 140 octets of TP-UD less the UDH of TS 31.115 v19 clause 4.2 (UDHL, IEI '70',
 * IEIDL '00'), the CPL (2) and CHL (1) of its Table 1, and the 13 octets of TS 102 225 v19 Table 1 from the SPI to the
 * PCNTR with no RC/CC/DS: 121. ("In order to avoid concatenation of SMS-MO the card administration agent may truncate the
 * value of the URI", clause 14.3.2.9.8.)
 */
#define URDOS_SCWS_REPORT_ROOM (140u - 3u - 2u - 1u - 13u)
/*
 * What the SMS-MT that triggered the session carried (clause 14.3.2.9.7: "it SHALL be extracted from the TP-Originating
 * Address of the triggering message when available", "All the other parameters ... SHALL be extracted from the triggering
 * message when available"): TP-OA in its TS 23.040 address form, TP-PID, TP-DCS, the Service Centre address as an Address
 * object's value (TS 102 223 v18.3 clause 8.1), the Command Packet's TAR.
 */
typedef struct urdos_scp81_origin {
    bool known;
    uint8_t oa_len;
    uint8_t oa[12];
    uint8_t pid;
    uint8_t dcs;
    uint8_t sc_len;
    uint8_t sc[12];
    uint8_t tar[3];
} urdos_scp81_origin;
/*
 * Clause 14.3.2.9.8: the Card administration agent failure report TLV ('88': the error code, a Failure Report Contextual
 * message '8E' when there is one, the Current Administration URI '8C' cut to what `room` leaves); its length, 0 when it does
 * not fit `cap` or `room`.
 */
size_t urdos_scws_failure_report(uint8_t code, const uint8_t *context, uint8_t context_len, const char *uri, size_t uri_len, size_t room,
                                 uint8_t *out, size_t cap);
/* Why urdos_scws_failure_sms made no objects (a test asks for the reason, not only for nothing). */
typedef enum {
    URDOS_SCWS_SMS_OK = 0,
    URDOS_SCWS_SMS_MALFORMED,      /* `tlv87` is not a Retry failure report SMS-MO TLV of clause 14.3.2.9.7 */
    URDOS_SCWS_SMS_NO_DESTINATION, /* no '8D' in it and no TP-OA of the triggering message */
    URDOS_SCWS_SMS_TOO_LONG        /* the report is longer than URDOS_SCWS_REPORT_ROOM or the objects than `cap` */
} urdos_scws_sms_result;
/*
 * The SEND SHORT MESSAGE objects of the report (TS 102 223 v18.3 clause 6.6.9): the Alpha identifier of the Retry failure
 * report SMS-MO TLV `tlv87` (clause 14.3.2.9.7; a null one without, so the terminal does not show the report), its
 * Service Center Address or the origin's, and an SMS-SUBMIT (TS 23.040 v19 clause 9.2.2.2) to its TP-Destination Address
 * or the origin's TP-OA, whose TP-UD is a Command Packet of TS 31.115 v19 clause 4.2 with the report as its secured data
 * and no security (D22). Their length in *out_len (0 unless URDOS_SCWS_SMS_OK).
 */
urdos_scws_sms_result urdos_scws_failure_sms(const uint8_t *tlv87, size_t len87, const urdos_scp81_origin *origin, const uint8_t *report,
                                             size_t report_len, uint8_t *objects, size_t cap, size_t *out_len);

typedef struct urdos_scp81_scws_ops {
    /*
     * A 200 or 204 response this domain does not run itself (an X-Admin-Protocol of another value or none, or a body of
     * neither content type of clause 3.4.2): true when the SCWS administration agent took it; the domain then keeps the
     * dialog, to the response's next URI with no body, or to its end.
     */
    bool (*take)(struct urdos_card *card, const urdos_scp81_response *response, const uint8_t *body, size_t body_len);
    /*
     * (The session builds the Retry report failure itself,
     * core/src/scp81.c finish(), and sends it from scp81_run.)
     */
} urdos_scp81_scws_ops;

extern const urdos_scp81_scws_ops urdos_scp81_scws_none;
extern const urdos_scp81_scws_ops *urdos_scp81_scws;

/* The response at the start of `in`, its body (Content-Length or chunked, RFC 2616 clause 3.6.1) into body (at most cap). */
urdos_scp81_http_result urdos_scp81_http_response(const uint8_t *in, size_t len, uint8_t *body, size_t cap, urdos_scp81_response *out);
/* "//aid/<RID>/<PIX>" (clause 3.4.2): the AID's octets; false when it is not that form (10 hex digits, then 0 to 22, even). */
bool urdos_scp81_aid_of(const char *text, size_t len, uint8_t *aid, uint8_t *aid_len);
/* The same form of an AID of 5 to 16 octets into out; its length, 0 when it does not fit. */
size_t urdos_scp81_aid_text(const uint8_t *aid, uint8_t aid_len, char *out, size_t cap);

/* ---- DNS (core/src/scp81_dns.c, RFC 1035) ---- */

#define URDOS_SCP81_QTYPE_A 1u
#define URDOS_SCP81_QTYPE_AAAA 28u
/* A query of `qtype` in class IN for a QNAME (labels with their lengths, the root's 0 at the end); its length, or 0. */
size_t urdos_scp81_dns_query(uint16_t id, uint16_t qtype, const uint8_t *qname, size_t qname_len, uint8_t *out, size_t cap);
typedef enum {
    URDOS_SCP81_DNS_ANSWERED = 1, /* the addresses of the answer's records of qtype (none is an answer too) */
    URDOS_SCP81_DNS_MALFORMED,    /* "any of the responses is malformed" (clause 3.10.4) */
    URDOS_SCP81_DNS_MISMATCH,     /* no answer to this query */
    URDOS_SCP81_DNS_ERROR         /* TC set, or an RCODE other than 0 and 3 (clause 4.1.1) */
} urdos_scp81_dns_result;
/* The answer to that query: the addresses of its records of qtype for the name (after CNAMEs) appended to list. */
urdos_scp81_dns_result urdos_scp81_dns_answer(const uint8_t *m, size_t len, uint16_t id, uint16_t qtype, const uint8_t *qname,
                                              size_t qname_len, urdos_scp81_ip_list *list);

/* ---- the session ---- */

/* Where the session is (core/src/scp81.c). */
typedef enum {
    URDOS_SCP81_IDLE = 0,
    URDOS_SCP81_DNS_ASK,        /* OPEN CHANNEL that asks the terminal for DNS server addresses (clause 3.10.2) */
    URDOS_SCP81_DNS_ASK_CLOSE,
    URDOS_SCP81_DNS_OPEN,       /* OPEN CHANNEL, UDP, to the DNS server in turn (clause 3.10.4) */
    URDOS_SCP81_DNS_SEND,
    URDOS_SCP81_DNS_RECEIVE,
    URDOS_SCP81_DNS_WAIT,       /* the answer awaited (Data available) */
    URDOS_SCP81_DNS_CLOSE,
    URDOS_SCP81_OPEN,           /* OPEN CHANNEL, TCP, to the RAS IP in turn */
    URDOS_SCP81_RUN,            /* TLS and HTTP between commands */
    URDOS_SCP81_SEND,
    URDOS_SCP81_RECEIVE,
    URDOS_SCP81_WAIT,           /* octets from the RAS awaited (Data available) */
    URDOS_SCP81_CLOSE,          /* CLOSE CHANNEL */
    URDOS_SCP81_ARM,            /* TIMER MANAGEMENT for a retry's waiting delay, then RETRY_WAIT */
    URDOS_SCP81_RETRY_WAIT,
    URDOS_SCP81_TIMEOUT_ARM,    /* TIMER MANAGEMENT for the inactivity timeout, then RUN */
    URDOS_SCP81_RTX_ARM         /* TIMER MANAGEMENT for a DTLS or CoAP retransmission, then WAIT */
} urdos_scp81_step;

/*
 * Who asked for a session through the GP API (GPC API v1.7, HTTPAdministration.requestHTTPAdministrationSession,
 * native row 920): an applet instance, its id (urdos_applet_record instance) and its AID, so that a place given
 * to another instance meanwhile is not told; instance 0 for a session no applet asked for (an SMS trigger, the
 * HPSIM, the SCWS agent, the RAS polling of core/src/ras_poll.c).
 */
typedef struct {
    uint16_t instance;
    uint8_t aid_len;
    uint8_t aid[16];
} urdos_scp81_requester;
/* The reports of ended sessions that wait for the next free turn (the session's end, and a queued trigger refused at its turn). */
#define URDOS_SCP81_REPORTS_DUE 2u

/* How a session ended, for the tests and a port's display. */
typedef enum {
    URDOS_SCP81_END_NONE = 0,
    URDOS_SCP81_END_DONE,          /* the RAS's final response (clause 3.3.4) */
    URDOS_SCP81_END_SECURITY,      /* a failure of the TLS session: no retry (clauses 3.3.1.1, 3.5) */
    URDOS_SCP81_END_HTTP,          /* an error status, or Content-Type and X-Admin-Protocol inconsistent (clause 3.4.2) */
    URDOS_SCP81_END_RETRIES,       /* all retry policies applied and exhausted */
    URDOS_SCP81_END_NO_ADDRESS,    /* neither a RAS IP nor a resolution to one */
    URDOS_SCP81_END_RESOURCES      /* the arena, or a message larger than the card takes */
} urdos_scp81_end;

/*
 * The owner of the session's proactive commands, and its two timers (TIMER MANAGEMENT, '07' and '08'):
 * '53' ("S"), outside the owners the CAT runtime gives its Toolkit applets' entries ('80' to '8F',
 * urdos/toolkit.h URDOS_TK_OWNER_ENTRY), whose answers go to the applet's entry, not to this session.
 */
#define URDOS_SCP81_OWNER 0x53u
#define URDOS_SCP81_TIMER_RETRY 0x07u
#define URDOS_SCP81_TIMER_IDLE 0x08u
/* RECEIVE DATA asks for at most this much (TS 102 223 v18.3 clause 6.6.29), SEND DATA carries at most this much. */
#define URDOS_SCP81_RECEIVE_MAX 200u
#define URDOS_SCP81_SEND_MAX 200u
#define URDOS_SCP81_BUFFER 1400u

typedef struct {
    uint8_t step;            /* urdos_scp81_step */
    uint8_t after_wait;      /* the step a waiting delay leads to (0xFF: the connection from its start) */
    uint8_t then;            /* what follows the CLOSE CHANNEL under way (core/src/scp81.c) */
    uint8_t ended;           /* urdos_scp81_end of the last session */
    uint32_t wait_seconds;
    bool final;              /* the RAS's final response came: the session ends once TLS and the channel are closed */
    bool request_ready;      /* the next request is in tx */
    bool ras_cache_tried;    /* the RAS IP List Cache was tried in this attempt (clause 3.10.1) */
    bool dns_tried;          /* the DNS Resolution procedure ran in this attempt */
    bool dns_me_tried;
    bool dns_cache_tried;
    bool dns_fallback_tried;
    uint16_t idle_for;       /* the request the Inactivity Timeout was started for */
    bool tls_begun;
    bool tls_open;
    bool http_sent;          /* the first request of the session went out (clause 3.5: the Session Retry Policy from here) */
    bool closing;            /* the session ends once the channel is closed */
    bool resume;             /* the next request repeats with "X-Admin-Resume: true" */
    bool have_next;          /* a next URI was given with the last complete string */
    bool waiting_response;   /* a request is out and its response awaited (Inactivity Timeout) */
    bool data_pending;       /* Data available came */
    uint8_t available;       /* what the terminal said waits in its buffer */
    uint8_t channel;
    urdos_scp81_params p;
    /* The retry counters left (Annex B, C: each policy its own). */
    uint16_t session_left;
    uint16_t ras_ip_left;
    uint16_t dns_me_left;
    uint16_t dns_ip_left;
    /* The RAS IP list in use and where the walk over it started and stands (clause 3.3.1.2), and whether it is the fallback. */
    urdos_scp81_ip_list ras;
    uint8_t ras_first;
    uint8_t ras_at;
    bool ras_fallback;
    bool ras_from_dns;
    urdos_scp81_ip_list dns;
    uint8_t dns_first;
    uint8_t dns_at;
    bool dns_fallback;
    uint16_t dns_id;
    uint8_t dns_phase;       /* 0 the AAAA query, 1 the A query (clause 3.10.4) */
    urdos_scp81_ip_list resolved;
    /* The command session (clause 3.6): the target of the last response and its content type. */
    bool target_set;
    uint8_t target_aid_len;
    uint8_t target_aid[16];
    uint8_t target_content;
    /* The next request's URI and what it carries. */
    uint8_t uri_len;
    char uri[URDOS_SCP81_URI_MAX];
    uint8_t status;          /* urdos_scp81_script_status of the last string */
    bool has_status;
    bool status_etsi;
    /* A117: the session is the SCWS's (OMA SCWS 14.3.2.1), and `response` holds the SCWS's HTTP response to forward. */
    bool scws;
    /* An SCWS trigger started the session, so its TLS is urdos_scp81_tls_scws, in `layer`. */
    bool scws_agent;
    bool scws_response;
    uint16_t response_len;
    /* The octets of TLS and HTTP between turns. */
    uint16_t out_len;
    uint16_t out_at;
    uint16_t tx_len;
    uint16_t tx_at;
    uint16_t rx_len;
    uint16_t in_len;
    uint8_t out[URDOS_SCP81_SEND_MAX + 56u];
    uint8_t rx[256];
    uint8_t in[URDOS_SCP81_HTTP_IN_MAX];
    uint8_t tx[URDOS_SCP81_HTTP_OUT_MAX];
    uint8_t script[URDOS_SCP81_SCRIPT_MAX];
    uint8_t response[URDOS_SCP81_RESPONSE_MAX];
    uint8_t psk[URDOS_SCP81_PSK_MAX];
    urdos_tls tls;
    urdos_tls11 layer;
    /*
     * SCP82, GP Amendment M v1.0: the session runs CoAP over DTLS (x->p.coap at its start); the CoAP
     * association of its DTLS session and whether an exchange of it is under way; the datagram that came ends
     * with what rx holds; a retransmission timer runs at the terminal (URDOS_SCP81_TIMER_RETRY); the piece in
     * `out` is stored in the terminal's Tx buffer, the datagram goes on (TS 102 223 v18.3 clause 6.4.30).
     */
    bool coaps;
    bool coap_begun;
    bool datagram_ends;
    bool rtx_armed;
    bool out_store;
    uint16_t rtx_seconds;
    urdos_coap coap;
    /* A trigger that came while the session ran (clause 3.3.1: "the SD shall store the new ... request"): one. */
    bool queued;
    uint8_t queued_domain;
    uint8_t queued_len;
    uint8_t queued_message[URDOS_SCP81_TRIGGER_MAX];
    /* What the tests and a port read: sessions begun and ended, strings processed, requests sent. */
    uint16_t sessions;
    uint16_t strings;
    uint16_t requests;
    /*
     * OMA SCWS V1.2.1 clauses 14.3.2.8, 14.3.2.9.7, 14.3.2.9.8: the SMS that triggered the SCWS session, the last
     * error of the session (its layer and contextual message), and the failure report's SEND SHORT MESSAGE waiting for
     * the proactive slot (built when the session was abandoned, so that a trigger queued behind it cannot change it).
     */
    urdos_scp81_origin origin;
    uint8_t fail_code;
    uint8_t fail_context_len;
    uint8_t fail_context[URDOS_SCWS_CONTEXT_MAX];
    bool report_pending;
    bool report_sending;
    uint8_t report_len;
    uint8_t report_objects[URDOS_SCWS_REPORT_OBJECTS_MAX];
    uint16_t reports;        /* failure reports issued */
    /* The polls of the domains' RAS (urdos/ras_poll.h, core/src/ras_poll.c). */
    urdos_ras_poll poll;
    /*
     * The requester of the running session and of the queued trigger, the one a trigger in progress
     * carries (urdos_scp81_trigger_for), and the reports owed: finish() notes them and the next
     * free turn (scp81_run, no applet code on the stack) hands each to urdos_scp81_report.
     * urdos_scp81_clear wipes them with the rest, so a reset or a profile switch reports nothing.
     */
    urdos_scp81_requester requester;
    urdos_scp81_requester queued_requester;
    urdos_scp81_requester next_requester;
    uint8_t reports_due;
    urdos_scp81_requester report_to[URDOS_SCP81_REPORTS_DUE];
    uint8_t report_end[URDOS_SCP81_REPORTS_DUE];
} urdos_scp81;

/*
 * A triggering message for `domain` (clause 3.7): its parameters completed, and the session started at the next free turn,
 * or held when one runs. TAKEN, or why it is rejected.
 */
urdos_scp81_check urdos_scp81_trigger(struct urdos_card *card, uint8_t domain, const uint8_t *message, uint16_t len);
/*
 * The domain octet of a session (urdos_scp81_params.domain, the `domain` the store's members and
 * urdos_scp81_dek are given): b8 set for a domain of the platform's file system (the ISD-R's record,
 * urdos/ sd_isdr.h), its index in b7 to b1; else a domain of the enabled profile, the octet its index.
 */
#define URDOS_SCP81_DOMAIN_PLATFORM 0x80u
#define URDOS_SCP81_DOMAIN_INDEX(d) ((uint8_t)((d) & 0x7Fu))
#define URDOS_SCP81_DOMAIN_ON_PLATFORM(d) (((d) & URDOS_SCP81_DOMAIN_PLATFORM) != 0u)
/*
 * The same for a domain of the platform's file system when
 * `platform` (its octet as above), else urdos_scp81_trigger.
 */
urdos_scp81_check urdos_scp81_trigger_on(struct urdos_card *card, bool platform, uint8_t domain, const uint8_t *message, uint16_t len);
/*
 * A117: the same for an SCWS administration session (OMA SCWS 14.3.2.4): `message` is the parameters as core/src/scws_agent.c
 * merged them from the triggering message and the configuration resources, in this file's '81' form.
 */
urdos_scp81_check urdos_scp81_trigger_scws(struct urdos_card *card, uint8_t domain, const uint8_t *message, uint16_t len);
/* The same with what the triggering SMS-MT carried for a failure report (NULL: nothing known). */
urdos_scp81_check urdos_scp81_trigger_scws_from(struct urdos_card *card, uint8_t domain, const uint8_t *message, uint16_t len,
                                                const urdos_scp81_origin *origin);
/*
 * urdos_scp81_trigger_on for an applet instance (`requester`, NULL or instance 0: none), so that the end
 * of the session it starts, or of the queued one it becomes, is reported to it (urdos_scp81_report).
 */
urdos_scp81_check urdos_scp81_trigger_for(struct urdos_card *card, bool platform, uint8_t domain, const uint8_t *message, uint16_t len,
                                          const urdos_scp81_requester *requester);
/*
 * The report hook, defined by the applet runtime: a session asked for by `requester`
 * ended (`end`: urdos_scp81_end, URDOS_SCP81_END_NONE for a queued trigger refused when
 * its turn came). Called from the session's own turn, never while applet code runs.
 */
void urdos_scp81_report(struct urdos_card *card, const urdos_scp81_requester *requester, uint8_t end);
/* The DEK of a domain's SCP81 key set (KVN, KID + 1) over sensitive data in place (clause 3.9.3); false when it cannot. */
bool urdos_scp81_dek(const struct urdos_card *card, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t *data, size_t len);
/* The session ended, its TLS session with it, the queue emptied (a card reset: clause 3.6, "A Card Reset occurs"). */
void urdos_scp81_clear(struct urdos_card *card);
/* Whether a session runs or waits. */
bool urdos_scp81_active(const struct urdos_card *card);

/* The session as a toolkit application of the build: the port lists it with the others (urdos_toolkit_applications). */
struct urdos_toolkit_application;
extern const struct urdos_toolkit_application urdos_scp81_application;

#endif
