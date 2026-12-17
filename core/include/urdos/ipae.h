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
 * UrdOS: the IPA in the eUICC (IPAe), a toolkit application in C.
 *
 * Activation (SGP.32 v1.3 clause 3.8.4): the ISD-R's SELECT answer says ipaeSupported in its 'E1' template when the build
 * has the IPAe; an IoT Device that declares no IPAd in TERMINAL CAPABILITY (tag '84' b1, clause 3.8.2 Table 6) gets the
 * IPAe by itself, one that declares an IPAd gets it only by IpaeActivationRequest ('BF42').
 *
 * The chain: a trigger (a STATUS command, the Location status event, the expiration of its timer:
 * clause 3.8.5), the date and time from the terminal, the name of the eIM resolved over UDP
 * through BIP with the DNS servers the first OPEN CHANNEL that asks for them returned (TS 102 223
 * v18.3 clauses 6.4.27.2 and 6.8.31), a TCP channel to the eIM, TLS through urdos/tls_client.h,
 * the ESipa exchange handed to the functions below, the channel closed, the timer armed again. It
 * never waits: each command is issued from its turn and the next one follows from its outcome.
 * Its state is RAM of the card session (card->ipae); nothing of it survives a power cut.
 */
#ifndef URDOS_IPAE_H
#define URDOS_IPAE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/coap.h"
#include "urdos/coap_server.h"
#include "urdos/der_out.h"
#include "urdos/esipa.h"
#include "urdos/bip.h"
#include "urdos/platform.h"
#include "urdos/sw.h"
#include "urdos/tls_client.h"
#include "urdos/tls_policy.h"

struct urdos_card;

/* The owner of its proactive commands among the toolkit applications of a build ('01' to 'FF', urdos/toolkit.h). */
#define URDOS_IPAE_OWNER 0x49u
/* Its timer of TIMER MANAGEMENT ('01' to '08', TS 102 223 v18.3 clause 8.37). */
#define URDOS_IPAE_TIMER 0x01u
/* The poll interval, and the wait after a failed attempt (doubled at each next failure, never beyond the interval). */
#define URDOS_IPAE_POLL_SECONDS 3600u
#define URDOS_IPAE_RETRY_SECONDS 60u
/*
 * The longest eIM name: its DNS query (RFC 1035 clause 4.1: a 12-octet header, the name in labels, 2 more than its
 * characters, then QTYPE and QCLASS) is one datagram, so it goes in one SEND DATA, whose Channel data is at most 240
 * octets in a proactive command of 255 (TS 102 223 v18.3 clause 6.6.30 with core/src/proactive.c). 240 - 12 - 2 - 4.
 */
#define URDOS_IPAE_HOST_MAX 222u
/* The most octets of Channel data one SEND DATA carries, and one RECEIVE DATA asks for (its TERMINAL RESPONSE has the rest). */
#define URDOS_IPAE_SEND_MAX 240u
#define URDOS_IPAE_RECEIVE_MAX 237u
/* DNS servers kept from the answer to the OPEN CHANNEL that asked for them; a DNS message over UDP (RFC 1035 clause 4.2.1). */
#define URDOS_IPAE_DNS_SERVERS 2u
#define URDOS_IPAE_DNS_MAX 512u
/* The buffer each OPEN CHANNEL asks the terminal for (clause 8.55). */
#define URDOS_IPAE_BUFFER 1400u
/* The port of a DNS server (RFC 1035 clause 4.2.1). */
#define URDOS_IPAE_DNS_PORT 53u
/*
 * The IPAe takes no turn from STATUS: it polls by timer management, not by STATUS and a poll interval. Its
 * turns are the TERMINAL RESPONSEs of its own commands and its envelopes. Its second timer is the watchdog of
 * an attempt: started with URDOS_IPAE_WAIT_SECONDS at each wait for data and at each yield (a TIMER MANAGEMENT
 * that only gives the next slice its turn), which restarts it (TS 102 223 v18.3 clause 6.4.21: the terminal
 * starts a timer "even if this timer is already running"; 1 s to 24 h, resolution 1 s). Its expiry ends a wait
 * whose start was answered as no-data. The first attempt of a CAT session is owed to the first Location status
 * with normal service, or to the poll timer started with URDOS_IPAE_FIRST_SECONDS at the session's start.
 */
#define URDOS_IPAE_WATCH_TIMER 0x02u
#define URDOS_IPAE_WAIT_SECONDS 30u
#define URDOS_IPAE_FIRST_SECONDS 30u
/* The links of a CNAME chain followed before the answer counts as having no address. */
#define URDOS_IPAE_CNAME_MAX 8u
/*
 * The most octets of the eIM's trustedPublicKeyDataTls the IPAe keeps for a session, the alternative's own tag and length
 * among them (urdos_tls_policy_trust_data reads it whole and rewrites its tag in place, so it works on a copy in RAM):
 * a certificate of up to 1020 octets. An entry beyond it is no trust.
 */
#define URDOS_IPAE_TRUST_MAX 1024u
/*
 * The most octets of CRLs the check reads from platform item EIM_TLS_CRL (its most, urdos/platform.h): read for the check
 * only, onto the stack, and given to the policy (A107; SGP.32 v1.3 clause 2.7.3).
 */
#define URDOS_IPAE_CRL_MAX 1024u
/*
 * Whether the IPAe offers TLS 1.3 beside 1.2 (urdos_tls_peer.offer_tls13; SGP.32 v1.3 clause 2.6.3.2,
 * a MAY). Off: 1.3's curve work is not sliced (its key share alone is made in the ClientHello's step
 * of every session), and no Pico 2 figure says the unsliced steps fit the slice budget.
 */
#define URDOS_IPAE_OFFER_TLS13 false
/*
 * ESipa over CoAP with DTLS (SGP.32 v1.3 clauses 3.1.2.2 and 6.2). Each datagram of the IPAe's is one SEND DATA (send
 * immediately), so its DTLS session's MTU is URDOS_IPAE_SEND_MAX (the handshake's messages cut to fit, RFC 6347
 * clause 4.2.3), and a CoAP message has what a record of it leaves: the DTLS header 13, the GCM explicit nonce 8 and
 * tag 16, the eIM's Connection ID of up to 8 (MBEDTLS_SSL_CID_OUT_LEN_MAX). A message of the eIM is read whole into
 * URDOS_IPAE_COAP_IN, so the client asks for blocks of 256 (SZX 4) of the response: a block with its options fits.
 */
#define URDOS_IPAE_COAP_MESSAGE (URDOS_IPAE_SEND_MAX - 13u - 8u - 16u - 8u)
#define URDOS_IPAE_COAP_SZX_RESPONSE 4u
#define URDOS_IPAE_COAP_IN 384u

/*
 * The TLS client the IPAe drives: the card's own (urdos_ipae_tls_client, the functions of urdos/tls_client.h), or a test
 * double (tests/ only), so that the state machine's tests can run on plain octets in the same program as the client's.
 * `random`: the random numbers given to the session; NULL for the card's own (urdos_card_random). Whatever the ops, the
 * check is always the card's certificate policy (urdos_tls_policy_hook) on the eIM's entry.
 */
typedef struct urdos_ipae_tls_ops {
    bool (*begin)(urdos_tls *tls, const urdos_tls_peer *peer, const urdos_tls_hooks *hooks);
    urdos_tls_state (*step)(urdos_tls *tls);
    size_t (*put_input)(urdos_tls *tls, const uint8_t *in, size_t len);
    size_t (*take_output)(urdos_tls *tls, uint8_t *out, size_t cap);
    size_t (*write)(urdos_tls *tls, const uint8_t *data, size_t len);
    size_t (*read)(urdos_tls *tls, uint8_t *data, size_t cap);
    void (*close)(urdos_tls *tls);
    urdos_tls_reason (*why)(const urdos_tls *tls, uint8_t *alert, uint16_t *rule);
    void (*end)(urdos_tls *tls);
    urdos_bytes_source *random;
    void *random_context;
} urdos_ipae_tls_ops;

/* Where the IPAe stands. */
typedef enum {
    URDOS_IPAE_IDLE = 0,
    URDOS_IPAE_CLOCK,         /* PROVIDE LOCAL INFORMATION (date, time and time zone) */
    URDOS_IPAE_DNS_ASK,       /* OPEN CHANNEL that asks for the DNS servers */
    URDOS_IPAE_DNS_ASK_CLOSE, /* the channel of that OPEN CHANNEL closed again */
    URDOS_IPAE_DNS_OPEN,      /* OPEN CHANNEL, UDP to a DNS server */
    URDOS_IPAE_DNS_SEND,      /* SEND DATA, the query */
    URDOS_IPAE_DNS_WAIT,      /* the Data available event */
    URDOS_IPAE_DNS_RECEIVE,   /* RECEIVE DATA, the answer */
    URDOS_IPAE_DNS_CLOSE,
    URDOS_IPAE_EIM_OPEN,      /* OPEN CHANNEL, TCP to the eIM */
    URDOS_IPAE_EIM_RUN,       /* the TLS session and ESipa: no command, a step of urdos_tls_step */
    URDOS_IPAE_EIM_SEND,
    URDOS_IPAE_EIM_WAIT,
    URDOS_IPAE_EIM_RECEIVE,
    URDOS_IPAE_EIM_CLOSE,     /* the channel closed: after the session, or after a failure while it was open */
    URDOS_IPAE_ARM,           /* TIMER MANAGEMENT at the start of an attempt: the timer runs for the next one */
    URDOS_IPAE_REARM,         /* the same after a failed attempt, with the wait of URDOS_IPAE_RETRY_SECONDS */
    URDOS_IPAE_YIELD,         /* TIMER MANAGEMENT of the watchdog: its TERMINAL RESPONSE is the next slice's turn */
    URDOS_IPAE_ARM_FIRST,     /* TIMER MANAGEMENT at the start of a CAT session: the first attempt's timer */
    URDOS_IPAE_CLOSED,        /* closed for this CAT session: card->ipae.closure says why */
    /*
     * PROVIDE LOCAL INFORMATION (IMEI), once per CAT session at its first attempt, between ARM and CLOCK: the
     * IMEI's TAC is the deviceInfo the IPA gives the eIM (IPA data item 'A9', SGP.32 v1.3 clause 2.11.1.2).
     */
    URDOS_IPAE_IMEI,
    /*
     * A75 ipaInjectHttps, SGP.32 v1.3 clause 3.1.1.2, eIM Package Injection: OPEN CHANNEL related to UICC Server Mode
     * on the port of platform item EIM_INJECT_PORT (TS 102 223 v18.3 clause 6.4.27.5), once per CAT session after its
     * first attempt; and the CLOSE CHANNEL of a listening channel the terminal reported "TCP in CLOSED state" (clause
     * 6.4.27.5: it could not fall back to LISTEN). An injected session runs on that channel with the steps of a session
     * (CLOCK, EIM_RUN, EIM_SEND, EIM_WAIT, EIM_RECEIVE) and ends with EIM_CLOSE back to LISTEN (clause 6.4.28).
     */
    URDOS_IPAE_LISTEN_OPEN,
    URDOS_IPAE_LISTEN_CLOSE,
    /*
     * PROVIDE LOCAL INFORMATION (location information, Command Qualifier '00', TS 102 223 v18.3 clause
     * 6.4.15), once per CAT session at its first attempt, after IMEI and before CLOCK, when no Location status
     * of the session gave the location yet: its MCC is held against the last one kept (urdos/ipae_settings.h).
     */
    URDOS_IPAE_PLACE
} urdos_ipae_step;

/*
 * The attempts counted as failed while the network is lost, in RAM only: kept in non-volatile
 * memory they would consume write cycles on a real card. In card->ipae_loss beside
 * card->ipae: kept over a warm reset (urdos_card_reset), lost at power-off and power-on.
 */
typedef struct urdos_ipae_loss {
    uint8_t count;
    uint8_t acted; /* times the count reached loss_attempts since power-on (for the tests and the register) */
} urdos_ipae_loss;

/*
 * The DTLS session kept for resumption (SGP.32 v1.3 clause 3.1.2.2, page 50: "IPA SHOULD implement both ... The Session
 * Identifiers as defined in RFC 5246 [8], or The Session Tickets as defined in RFC 5077 [20]"), RAM only, in
 * card->ipae_resume beside card->ipae: kept over a warm reset and over a TERMINAL PROFILE, lost at power-off and power-on.
 * One session, of the last eIM reached over CoAP with DTLS: `key` is the digest of its port, host and TLS trust
 * (urdos_tls_keep's form in `kept`, `len` octets). It is offered by the next DTLS association of that eIM begun within
 * URDOS_IPAE_RESUME_SECONDS of the time it was kept, by the terminal's clock (RFC 5246 Appendix F.1.4: "An upper limit of
 * 24 hours is suggested for session ID lifetimes"); without the terminal's time it is not offered. It is forgotten (wiped:
 * it holds the master secret) when an attempt ends for its TLS (a fatal alert received or sent, the policy's refusal, the
 * handshake's failure; RFC 5246 clause 7.2.2: "any connection terminated with a fatal alert MUST NOT be resumed"), but for
 * a timeout, and when another eIM's session is kept. `offered` and `resumed` count since power-on, for the tests.
 */
#define URDOS_IPAE_RESUME_SECONDS 86400u
/*
 * The longest ticket kept (RFC 5077 clause 3.3). The IPAe's ClientHello is 140 octets in its record with the SessionTicket
 * extension empty (tests/test_ipae_coap_inject.py measures it), 172 with the session ID of 32 octets the library makes
 * when it offers a ticket (RFC 5077 clause 3.4), and the second ClientHello carries the server's cookie (RFC 6347 clause
 * 4.2.1; 32 octets are kept room for it here). A ClientHello longer than a datagram of URDOS_IPAE_SEND_MAX is sent in
 * fragments, which a server that reads the ClientHello before it keeps any state does not take: a longer ticket is not
 * kept, and the next association makes a full handshake.
 */
#define URDOS_IPAE_TICKET_MAX (URDOS_IPAE_SEND_MAX - 172u - 32u)
typedef struct urdos_ipae_resume {
    bool held;
    uint8_t key[32];
    uint32_t since; /* the terminal's time when it was kept (urdos_ipae.now) */
    uint16_t len;
    uint8_t offered;
    uint8_t resumed;
    uint8_t kept[URDOS_TLS_KEPT_MAX];
} urdos_ipae_resume;

/* The service state of the terminal as the Location status event gave it (TS 102 223 v18.3 clause 8.27); unknown before. */
typedef enum {
    URDOS_IPAE_SERVICE_UNKNOWN = 0,
    URDOS_IPAE_SERVICE_NORMAL,
    URDOS_IPAE_SERVICE_LIMITED,
    URDOS_IPAE_SERVICE_NONE
} urdos_ipae_service;

/*
 * X(bit, name, byte, bit_of_byte): the CAT mechanisms SGP.32 v1.3 Annex A.2 Table 30 marks for the IPAe, each with the bit of
 * the TERMINAL PROFILE that offers it (TS 102 223 v18.3 clause 5.2), and what the chain needs besides them: the transports
 * of clause 8.59 (byte 17) and a channel at all (byte 13 bits 6 to 8, read apart). TERMINAL PROFILE itself is a profile
 * received in this card session. tests/test_ipae.c enumerates the rows against its own reading of the table.
 */
#define URDOS_IPAE_MECHANISM_TABLE(X)                                                         \
    X(0u, SET_UP_EVENT_LIST, 5u, 1u)                                                          \
    X(1u, REFRESH, 3u, 8u)                                                                    \
    X(2u, PROVIDE_LOCAL_INFORMATION_IMEI, 4u, 7u)                                             \
    X(3u, PROVIDE_LOCAL_INFORMATION_LOCATION_INFORMATION, 4u, 7u)                             \
    X(4u, EVENT_DOWNLOAD_LOCATION_STATUS, 5u, 5u)                                             \
    X(5u, PROVIDE_LOCAL_INFORMATION_DATE_TIME_AND_TIME_ZONE, 8u, 3u)                          \
    X(6u, SEND_SHORT_MESSAGE, 4u, 2u)                                                         \
    X(7u, ENVELOPE_SMS_PP_DOWNLOAD, 1u, 2u)                                                   \
    X(8u, TIMER_MANAGEMENT, 8u, 1u)                                                           \
    X(9u, ENVELOPE_TIMER_EXPIRATION, 1u, 6u)                                                  \
    X(10u, OPEN_CHANNEL_PACKET_DATA_SERVICE_BEARER, 13u, 2u)                                  \
    X(11u, OPEN_CHANNEL, 12u, 1u)                                                             \
    X(12u, CLOSE_CHANNEL, 12u, 2u)                                                            \
    X(13u, RECEIVE_DATA, 12u, 3u)                                                             \
    X(14u, SEND_DATA, 12u, 4u)                                                                \
    X(15u, GET_CHANNEL_STATUS, 12u, 5u)                                                       \
    X(16u, EVENT_DOWNLOAD_DATA_AVAILABLE, 6u, 3u)                                             \
    X(17u, EVENT_DOWNLOAD_CHANNEL_STATUS, 6u, 4u)                                             \
    X(18u, TCP_UICC_IN_CLIENT_MODE_REMOTE_CONNECTION, 17u, 1u)                                \
    X(19u, UDP_UICC_IN_CLIENT_MODE_REMOTE_CONNECTION, 17u, 2u)
/* Bit 20 of the mask: no channel (byte 13 bits 6 to 8 are 0); bit 21: no TERMINAL PROFILE in this card session. */
#define URDOS_IPAE_MISSING_CHANNELS (1ul << 20)
#define URDOS_IPAE_MISSING_PROFILE (1ul << 21)

/* Why the IPAe is closed, or why its last attempt ended. A table of names, so that every one can be read. */
#define URDOS_IPAE_REASON_TABLE(X)                                                            \
    X(NONE, "nothing")                                                                        \
    X(DONE, "the session with the eIM ended as ESipa said")                                   \
    X(MISSING_MECHANISM, "the terminal's profile lacks a CAT mechanism of SGP.32 Annex A.2")  \
    X(EVENT_LIST, "the terminal did not take the events of SET UP EVENT LIST")            \
    X(NO_EIM, "no eIM to reach")                                                              \
    X(HOST_TOO_LONG, "the eIM's name does not fit one DNS query in one SEND DATA")            \
    X(HOST_INVALID, "the eIM's name is no name of RFC 1035")                                  \
    X(NO_DNS_SOURCE, "no DNS server, and the terminal offers no DNS server request")          \
    X(NO_DNS_SERVER, "the OPEN CHANNEL that asked for DNS servers returned none")             \
    X(DNS_ANSWER, "the DNS answer gave no address")                                           \
    X(REFUSED_RETRY, "the terminal refused a command; worth trying again later")              \
    X(REFUSED_PERMANENT, "the terminal refused a command; not worth trying again")            \
    X(NO_SERVICE, "the terminal has no service")                                              \
    X(NOT_UNDERSTOOD, "the TERMINAL RESPONSE was not understood")                             \
    X(UNANSWERED, "no TERMINAL RESPONSE came")                                                \
    X(MISSING_DATA, "a TERMINAL RESPONSE lacked an object its command owes")                  \
    X(LINK_DROPPED, "the channel's link dropped")                                             \
    X(NO_DATA, "no data came on the channel within URDOS_IPAE_WAIT_SECONDS seconds")          \
    X(TLS, "the TLS session failed")                                                          \
    X(ESIPA, "the ESipa exchange failed")                                                     \
    X(REFRESH, "a REFRESH ended the CAT session")

typedef enum {
#define URDOS_IPAE_REASON_ENUM(name, text) URDOS_IPAE_REASON_##name,
    URDOS_IPAE_REASON_TABLE(URDOS_IPAE_REASON_ENUM)
#undef URDOS_IPAE_REASON_ENUM
    URDOS_IPAE_REASON_COUNT
} urdos_ipae_reason;

/* A reason with what it rests on: the command it was, the terminal's result, the DNS answer's code, the TLS reason. */
typedef struct urdos_ipae_why {
    uint8_t reason;     /* urdos_ipae_reason */
    uint8_t type;       /* the type of command whose answer it was, 0 for none */
    uint8_t general;    /* its general result (TS 102 223 v18.3 clause 8.12.0) */
    uint8_t additional; /* the first octet of its additional information, as read by the clause of the general result */
    uint8_t detail;     /* the DNS answer's urdos_ipae_dns_result, or the TLS reason */
    uint32_t missing;   /* MISSING_MECHANISM: bit n of URDOS_IPAE_MECHANISM_TABLE, and the two above */
} urdos_ipae_why;

/* What the IPAe does with the answer to one of its commands (urdos_ipae_judge). */
typedef enum {
    URDOS_IPAE_GO_ON = 1,  /* performed: the next step */
    URDOS_IPAE_RETRY,      /* the attempt ends; the next trigger tries again */
    URDOS_IPAE_NO_SERVICE, /* the attempt ends as with RETRY, its reason the terminal's "no service" (clause 8.12.2 '04') */
    URDOS_IPAE_CLOSE       /* the terminal cannot do what the chain needs: closed for the CAT session */
} urdos_ipae_verdict;

/* The state, in the card's RAM (card->ipae). */
typedef struct urdos_ipae {
    /* An IpaeActivationRequest asked for the IPAe in this card session (kept over a REFRESH, not over a reset). */
    bool requested;
    uint8_t step;    /* urdos_ipae_step */
    bool issued;     /* the command of the step is out, its outcome not yet in */
    uint8_t channel; /* the channel the terminal assigned, 1 to 7, 0 for none */
    uint8_t service; /* urdos_ipae_service */
    bool owed;        /* a Location status or timer trigger came and no attempt began since */
    bool first_pending; /* no attempt yet in this CAT session: the first Location status or the first timer starts one */
    bool first_asked;   /* the first attempt's timer was asked for in this CAT session (once, whatever the answer) */
    bool armed;       /* the timer runs in this CAT session */
    bool failing;     /* the attempt failed and its channel is being closed */
    bool shutting;    /* the IPAe closes, after the CLOSE CHANNEL of the channel it still has */
    bool watching;      /* the watchdog's start was answered in the wait that is on */
    bool watch_expired; /* the watchdog expired (noted by the envelope, acted on at the next turn) */
    uint8_t failures;
    bool dns_asked;
    uint8_t dns_count;
    uint8_t dns_next;
    uint8_t dns[URDOS_IPAE_DNS_SERVERS][4];
    bool resolved;
    uint8_t address[4];
    uint16_t port;
    uint8_t host_len;
    char host[URDOS_IPAE_HOST_MAX + 1u];
    uint16_t query_id;
    /* Octets the terminal said wait in its buffer: Data available or the Channel data length of a RECEIVE DATA ('FF': more than 255). */
    uint8_t available;
    bool data_pending;
    bool link_dropped;
    uint32_t now;    /* the terminal's date and time as seconds since 1970-01-01 00:00 UTC; 0 when it gave none */
    /*
     * The terminal's IMEI (TS 102 223 v18.3 clause 8.20: the value part of TS 24.008's Mobile Identity), asked for once per
     * CAT session; `imei_known` only when the TERMINAL RESPONSE carried one that reads as an IMEI (urdos_ipae_tac).
     */
    bool imei_asked;
    bool imei_known;
    uint8_t imei[8];
    /*
     * The registered PLMN (GetEimPackage's rPLMN): MCC and MNC, the first 3 octets of the Location information of a
     * Location status event with normal service (TS 102 223 v18.3 clause 7.5.4: "if the Location status indicates normal
     * service", the Location information; TS 31.111 v19.4 clause 8.19, each access technology: bytes 3 to 5 "Mobile Country
     * & Network Codes (MCC & MNC)", coded as in TS 24.008). Kept over limited or no service: it is the last registered one.
     */
    bool rplmn_known;
    uint8_t rplmn[3];
    /* The location was asked for in this CAT session (URDOS_IPAE_PLACE); the lost poll's timer is owed. */
    bool place_asked;
    bool lost_timer_due;
    uint16_t rx_len;
    uint8_t rx[URDOS_IPAE_DNS_MAX];
    uint16_t out_len;
    uint8_t out[URDOS_IPAE_SEND_MAX];
    bool tls_live;
    /*
     * SGP.32 v1.3 clause 2.6.5 (page 26, "also applicable to the IPAe"): the handshake of this attempt reached no OPEN yet
     * (`tls_opened` false), a fatal alert of the eIM other than unrecognized_name(112) ends it, and the attempt runs the
     * handshake once more without the server_name extension (`sni_retry`: the channel is being closed for that;
     * `sni_dropped`: the handshake under way sends none). Cleared at each attempt's start.
     */
    bool tls_opened;
    bool sni_retry;
    bool sni_dropped;
    /*
     * The session failed or was closed with octets still to go (a fatal alert, the close_notify that answers the
     * eIM's): one SEND DATA of them, then the end; `drain` is why a FAILED session ended.
     */
    bool draining;
    urdos_ipae_why drain;
    bool request_whole; /* the ESipa request is all handed to TLS: its answer is read now */
    /*
     * The attempt reaches its eIM over CoAP with DTLS (urdos_ipae_target.coaps): a UDP channel, the session's
     * datagrams; `datagram_ends`: the octets in rx end the datagram (the RECEIVE DATA that brought them left
     * nothing in the terminal's buffer, TS 102 223 v18.3 clause 6.4.29: one SDU at a time). The CoAP
     * exchange, the piece of a response's payload not yet handed to ESipa (in coap_in), and the watchdog of
     * the wait that is on, in seconds (DTLS's or CoAP's retransmission timer; 0: URDOS_IPAE_WAIT_SECONDS).
     */
    bool coaps;
    bool datagram_ends;
    bool coap_begun;
    uint16_t piece_at;
    uint16_t piece_len;
    uint16_t wait_seconds;
    urdos_coap coap;
    uint8_t coap_in[URDOS_IPAE_COAP_IN];
    /*
     * A404, ipaInjectCoaps: the attempt's eIM injects over CoAP (urdos_ipae_target.coap_inject): the IPAe is the
     * CoAP server on the association (core/src/coap_server.c), `server`; `inject_gone`: ESipa takes no further
     * request (a direct download comes next, or the session ends), so the association ends once the server is idle.
     */
    bool coap_inject;
    bool inject_gone;
    urdos_coap_server server;
    uint16_t request_octets; /* of the request of this exchange handed to TLS so far */
    bool ending;        /* ESipa said the session ends: close_notify, then the channel */
    urdos_ipae_why closure; /* why it is closed (step CLOSED) */
    urdos_ipae_why last;    /* how the last attempt ended */
    uint16_t attempts;      /* attempts begun in this CAT session */
    uint16_t successes;
    /* The client of the live session (set at its begin, so that its end is reached from wherever the state is cleared). */
    const urdos_ipae_tls_ops *tls_ops;
    /* The check's context and its anchor: the eIM's entry as the policy reads it, for the whole session. */
    urdos_tls_policy policy;
    uint16_t trust_len;     /* the alternative with its tag and length in `trust` */
    uint16_t trust_content; /* where its content begins */
    uint8_t trust_kind;     /* urdos_eim_key_kind */
    uint8_t trust[URDOS_IPAE_TRUST_MAX];
    urdos_tls tls;
    /*
     * The listening IPAe (A75 ipaInjectHttps). The channel in UICC Server Mode (0: none), its port
     * (platform item EIM_INJECT_PORT), whether its OPEN CHANNEL went out in this CAT session (once:
     * refused, there is no listening until the next CAT session), a TCP connection ESTABLISHED on it
     * that no injected session took yet, the session under way being an injected one (`injecting`, on
     * listen_channel), its request read and its response composed (`inject_read`), the terminal's "TCP
     * in CLOSED state" for it (`listen_closed`), and the injected sessions begun in this CAT session.
     */
    uint8_t listen_channel;
    uint16_t listen_port;
    bool listen_asked;
    bool inject_owed;
    bool injecting;
    bool inject_read;
    bool listen_closed;
    bool side_trip;     /* the attempt under way is urdos_ipae_target.side_trip's */
    uint8_t holds_seen; /* Turns with something owed that the terminal's RSP session held (to 255) */
    uint16_t injections;
    /* The ESipa client's state (urdos/esipa.h): its session, and what it keeps over a TERMINAL PROFILE (ipae_profile). */
    urdos_esipa esipa;
} urdos_ipae;

/*
 * ---- what the ESipa side fills: the eIM, the ESipa request and its answer ----
 *
 * target.trust is trustedPublicKeyDataTls of the eIM's entry as the codec holds it (urdos_eim_config.tls with tls_kind,
 * urdos/eim_codec.h): the CONTENT of the alternative, without its tag [0] or [1] and its length; trust_kind says which
 * (URDOS_EIM_KEY_PUBLIC, URDOS_EIM_KEY_CERTIFICATE). The IPAe puts tag and length back in front of a copy for the policy.
 *
 * The chain ends here: a request's octets are sent and an answer's octets received, nothing of HTTP or ASN.1 is
 * read. target: the eIM to reach (its name or a dotted IPv4 address, the port, the trust anchor of its TLS);
 * false: none. The pointers need to stay valid only until target returns: the IPAe copies the host and the trust
 * at once. request: the next octets of the request into `out` (at most `cap`), 0 once it is whole; a first 0 means
 * nothing is to be asked and the session ends. answer: octets of the answer as they came. ended: the attempt is
 * over, `ok` when the session closed as ESipa said; card->ipae.last says why it ended, and ended may come for an
 * attempt that never asked for a target (a REFRESH in a wait): it holds what it needs to tell the two apart.
 *
 * Both may be NULL: ready says whether the ESipa side can take a turn now (its work runs in the ISD-R's buffers,
 * which a device's IPAd may hold between its commands); while it says no, the session yields instead of handing
 * octets either way. pressing is asked when a trigger comes while the terminal has no service: true makes that
 * trigger an attempt that failed for lack of service (its timer armed again as after any failed attempt), which the
 * ESipa side counts towards a Profile Rollback (SGP.32 v1.3 clause 3.3.2); false leaves it waiting for service.
 */
typedef enum {
    URDOS_IPAE_ANSWER_MORE = 1, /* more of the answer to come */
    URDOS_IPAE_ANSWER_NEXT,     /* the answer is whole; another request follows on the same session */
    URDOS_IPAE_ANSWER_END,      /* the answer is whole; the session ends */
    URDOS_IPAE_ANSWER_FAILED,   /* the answer is not one: the session ends as failed */
    /*
     * As MORE and NEXT, after a slice of work (an ES10 function in process, a segment of a bound profile
     * package): the turn yields before anything else is done, so that the terminal has the card in between.
     */
    URDOS_IPAE_ANSWER_MORE_YIELD,
    URDOS_IPAE_ANSWER_NEXT_YIELD
} urdos_ipae_answer;

typedef struct urdos_ipae_target {
    const char *host;
    size_t host_len;
    uint16_t port;
    const uint8_t *trust;
    size_t trust_len;
    uint8_t trust_kind;
    /*
     * A45 / A75 ipaRetrieveCoaps: the eIM is reached over CoAP with DTLS (SGP.32 v1.3 clause 3.1.2.2): a UDP
     * channel, a DTLS session, ESipa through the CoAP binding of clause 6.2 (request_body, answer_coap below).
     */
    bool coaps;
    /*
     * A404, ipaInjectCoaps: with coaps, the eIM injects (SGP.32 v1.3 clause 3.1.1.2): on the association
     * the IPAe opens it is the CoAP server of the eIM's ESipa.TransferEimPackage calls (inject_coap below).
     */
    bool coap_inject;
    /*
     * C23's direct download: with trust_kind URDOS_IPAE_TRUST_CI_KEYS the target is an RSP server,
     * the SM-DP+ (ES9+) or the SM-DS (ES11), whose TLS certificate chains to a GSMA CI (SGP.32
     * v1.3 clause 2.6.3.1); `trust` is then platform item CI_KEYS as it is stored (records of
     * URDOS_PLATFORM_CI_RECORD octets) and rsp_role the server's role (urdos_tls_rsp_role).
     */
    uint8_t rsp_role;
    /*
     * An attempt that is no poll of the eIM (the Other Notifications to their SM-DP+, HOP_NOTIFY):
     * its failure leaves the failures, the retry timer and the poll as they were (as an injected
     * session's end does), so that an SM-DP+ out of reach never shortens the eIM's poll.
     */
    bool side_trip;
} urdos_ipae_target;

/* trust_kind of a target that is an RSP server (beside urdos_eim_key_kind's ABSENT, PUBLIC and CERTIFICATE). */
#define URDOS_IPAE_TRUST_CI_KEYS URDOS_TLS_PEER_TRUST_CI_KEYS

typedef struct urdos_ipae_esipa {
    bool (*target)(struct urdos_card *card, urdos_ipae_target *target);
    size_t (*request)(struct urdos_card *card, uint8_t *out, size_t cap);
    urdos_ipae_answer (*answer)(struct urdos_card *card, const uint8_t *in, size_t len);
    void (*ended)(struct urdos_card *card, bool ok);
    /* The TLS client: NULL for the card's own (urdos_ipae_tls_client); a test double in tests/ only. */
    const urdos_ipae_tls_ops *tls;
    bool (*ready)(struct urdos_card *card);
    bool (*pressing)(struct urdos_card *card);
    /*
     * May be NULL: how many octets of the answer the next call of answer takes at the most (SIZE_MAX: any;
     * 0: none, call answer with nothing so that it works on what it holds). The bound profile package is cut into its
     * segments as it comes, one a slice: the IPAe reads no more from TLS than the ESipa side can hold.
     */
    size_t (*want)(struct urdos_card *card);
    /*
     * Added, may be NULL (then a coaps target is not reached): ESipa over CoAP (SGP.32 v1.3 clause 6.2).
     * request_body: the whole request body in place (no HTTP head: the IPAe's CoAP client, core/src/coap.c,
     * frames it), valid until its answer is whole; NULL when nothing is to be asked (the session ends as ESipa
     * says). answer_coap: a piece of the response's payload, the next in order; `done` once the response is
     * whole, with its CoAP code (RFC 7252 clause 12.1); the piece may then be empty. It answers as `answer` does.
     */
    const uint8_t *(*request_body)(struct urdos_card *card, size_t *len);
    urdos_ipae_answer (*answer_coap)(struct urdos_card *card, const uint8_t *in, size_t len, bool done, uint8_t code);
    /*
     * For C23's direct download, may be NULL: asked once an attempt has ended (after `ended`); true
     * makes the next attempt start at the next turn, without waiting for a trigger: the SM-DP+'s
     * session after the eIM's that carried the trigger, the eIM's that gets the result after the
     * SM-DP+'s (SGP.32 v1.3 clause 3.2.3.1 steps 2 to 13 in the IPAe's one connection at a time).
     */
    bool (*hop_owed)(struct urdos_card *card);
    /*
     * For A75 ipaInjectHttps, both may be NULL (then nothing is listened for): eIM Package Injection (SGP.32 v1.3
     * clauses 3.1.1.2 and 5.14.4) on a TCP connection the terminal accepted on the IPAe's listening channel.
     * inject_target: the eIM whose TLS the injected session holds (as target(); host and trust only), and its ESipa side
     * begun for an injected request; with target NULL only whether an entry takes injection at all (nothing begun).
     * inject_request: octets of the eIM's HTTP request as they came (after the IPAe's TLS handshake as the client);
     * MORE: more to come; NEXT: the response is composed and `request` gives its octets, after which the session ends;
     * END: nothing is answered and the session ends (a package whose REFRESH comes first); FAILED as for `answer`.
     */
    bool (*inject_target)(struct urdos_card *card, urdos_ipae_target *target);
    urdos_ipae_answer (*inject_request)(struct urdos_card *card, const uint8_t *in, size_t len);
    /*
     * Added, may be NULL: the network stayed lost for the attempts the settings name. With
     * URDOS_IPAE_SET_LOSS_ROLLBACK in `flags` the Profile Rollback when one is granted (SGP.32 v1.3 clause 5.9.16),
     * else with URDOS_IPAE_SET_LOSS_FALLBACK the Fallback Mechanism when a Fallback Profile is there (clause
     * 5.9.20); true when one ran. Since then `pressing` is asked no more: the lost network's count is this one.
     */
    bool (*lost)(struct urdos_card *card, uint32_t flags);
    /*
     * For A404 (ipaInjectCoaps), may be NULL (then a coap_inject target is not reached): the eIM's
     * TransferEimPackageRequest over CoAP as the IPAe's CoAP server collects it (core/src/coap_server.c). `begin`: a new
     * request on the association (END: none is taken any more); pieces in order; `done`: whole, run; NEXT then means the
     * answer's body is composed and request_body gives it; END: nothing is answered and the association ends (a package
     * whose REFRESH comes first). With nothing and neither flag: whether another request may follow (MORE) or not (END).
     */
    urdos_ipae_answer (*inject_coap)(struct urdos_card *card, const uint8_t *in, size_t len, bool begin, bool done);
} urdos_ipae_esipa;

/*
 * The ESipa side of the build, set by the port as urdos_toolkit_applications is. The default has
 * no eIM: the IPAe then ends each attempt with NO_EIM before it issues anything.
 */
extern const urdos_ipae_esipa *urdos_ipae_esipa_ops;

/* The card's TLS client as the IPAe drives it (core/src/ipae.c: urdos/tls_client.h's functions, the card's random numbers). */
extern const urdos_ipae_tls_ops urdos_ipae_tls_client;

/* The IPAe as a toolkit application: a build that lists it has an IPAe (core/src/ipae.c). */
extern const struct urdos_toolkit_application urdos_ipae_application;

/*
 * ---- activation (core/src/ipae_activation.c, which nothing of the chain is in, so the ISD-R links without TLS) ----
 */
/* The build lists the IPAe and the card is an eUICC: ipaeSupported. */
bool urdos_ipae_supported(const struct urdos_card *card);
/* Supported, and either asked for by IpaeActivationRequest or no IPAd declared (SGP.32 v1.3 clause 3.8.4). */
bool urdos_ipae_active(const struct urdos_card *card);
/*
 * The IPAe's own session is open: an attempt from its start (start(), or an injected session's) to its end (finish, a
 * failure, its watchdog, close_ipae, a reset), with the next part of a direct download that its end owed at once
 * (SGP.32 v1.3 clause 3.2.3.1, the eIM's, the SM-DP+'s and the eIM's again in one connection at a time). While it is,
 * the terminal's functions of URDOS_ISDR_HELD are held (core/src/isdr.c). RAM of the card session only (card->ipae).
 */
bool urdos_ipae_holds(const struct urdos_card *card);
/* IpaeActivationRequest ('BF42'), in the ES10 shape of core/src/isdr.c: the request in card->isdr.request. */
urdos_sw urdos_ipae_activation(struct urdos_card *card, size_t request_len, urdos_der_out *out);
/*
 * What a new card session or CAT session leaves of the state: all of it after a reset, `requested` after a REFRESH. A
 * TLS session that is live is ended first (its memory back to the arena), through the client it was begun with, so that
 * this file links no TLS client in a build without the IPAe.
 */
void urdos_ipae_clear(struct urdos_card *card, bool keep_request);
/* The name of a reason, never NULL. */
const char *urdos_ipae_reason_name(uint8_t reason);

/*
 * ---- the pieces of the chain, public for their tests (core/src/ipae.c) ----
 */
/* The answer to a command of the IPAe: its type, its general result and the first octet of its additional information. */
urdos_ipae_verdict urdos_ipae_judge(uint8_t type, uint8_t general, bool has_additional, uint8_t additional);
/* The mechanisms of URDOS_IPAE_MECHANISM_TABLE the terminal's profile lacks (0: all offered), with the two extra bits. */
uint32_t urdos_ipae_missing(const struct urdos_card *card);
/* Date-Time and Time zone (TS 102 223 v18.3 clause 8.39) as seconds since 1970-01-01 00:00 UTC; false when it reads as none. */
bool urdos_ipae_time(const uint8_t value[7], uint32_t *seconds);

/* RFC 1035: one query of type A in class IN, and the reading of its answer. */
typedef enum {
    URDOS_IPAE_DNS_ADDRESS = 1, /* an address of the name, after the CNAME chain */
    URDOS_IPAE_DNS_MALFORMED,   /* not a message of clause 4.1, or a name of clause 4.1.4 that does not end */
    URDOS_IPAE_DNS_MISMATCH,    /* no answer to this query: ID, QR, OPCODE or the question differ */
    URDOS_IPAE_DNS_TRUNCATED,   /* TC set (clause 4.2.1): the answer is not whole over UDP */
    URDOS_IPAE_DNS_RCODE,       /* an RCODE other than 0 (clause 4.1.1) */
    URDOS_IPAE_DNS_NO_ADDRESS   /* no A record of the name (or of the end of its chain within URDOS_IPAE_CNAME_MAX) */
} urdos_ipae_dns_result;
/* X(value, name): RCODE of RFC 1035 clause 4.1.1 whole; 6 to 15 are "Reserved for future use". */
#define URDOS_IPAE_RCODE_TABLE(X) \
    X(0u, NO_ERROR)               \
    X(1u, FORMAT_ERROR)           \
    X(2u, SERVER_FAILURE)         \
    X(3u, NAME_ERROR)             \
    X(4u, NOT_IMPLEMENTED)        \
    X(5u, REFUSED)
/* The query for `name` (dots between labels, no trailing dot) with this ID and RD set; its length, 0 when it is no name or does not fit. */
size_t urdos_ipae_dns_query(uint16_t id, const char *name, size_t name_len, uint8_t *out, size_t cap);
/* The answer to that query; *rcode is the answer's RCODE whenever the header was read. */
urdos_ipae_dns_result urdos_ipae_dns_answer(const uint8_t *message, size_t len, uint16_t id, const char *name, size_t name_len,
                                            uint8_t address[4], uint8_t *rcode);
/*
 * The TAC of an IMEI as the terminal gives it (TS 102 223 v18.3 clause 8.20: "coded in the same manner as the value part of
 * the Mobile Identity information element" of TS 24.008 v19.5 clause 10.5.1.4: octet 3 holds identity digit 1 in bits 5 to 8,
 * the odd/even indication in bit 4 and the type of identity in bits 1 to 3, '010' for IMEI; then two digits an octet, digit p
 * in bits 1 to 4 and digit p+1 in bits 5 to 8, Table 10.5.4), as DeviceInfo's tac has it: the IMEI's first 8 digits (TS
 * 23.003 v19.7 clause 6.2.1, "Type Allocation Code (TAC). Its length is 8 digits"), 4 octets in Telephony BCD (SGP.22 v2.7
 * clause 4.2; two digits an octet, the first in bits 1 to 4). False: not an IMEI of 15 decimal digits.
 */
bool urdos_ipae_tac(const uint8_t imei[8], uint8_t tac[4]);
/* A dotted IPv4 address (four decimal numbers 0 to 255): the eIM's name may be one, which needs no DNS. */
bool urdos_ipae_ipv4_literal(const char *name, size_t len, uint8_t address[4]);
/*
 * The check hook of the IPAe's TLS sessions (urdos/tls_client.h), `context` the card: the policy of card->ipae with the
 * CRLs of platform item EIM_TLS_CRL, as urdos_tls_policy_hook answers (A107; SGP.32 v1.3 clause 2.7.3).
 */
urdos_tls_check_answer urdos_ipae_tls_check(void *context, const urdos_tls_peer *peer, const urdos_tls_der *chain, size_t count,
                                            uint8_t *alert, uint16_t *rule);

/*
 * ---- what the IPAe keeps over a power cut: the state changes owed to each eIM, the device last seen ----
 *
 * GetEimPackage (SGP.32 v1.3 clause 5.14.5, page 169): "The IPA MAY notify the eIM that one or several changes occurred in
 * the eUICC (e.g. list of Profiles, Profiles states, ...)", with notifyStateChange and stateChangeCause, "mandatory if
 * NotifyStateChange is present" (Table 20). A change is owed to each Associated eIM (the entry's index of urdos/eim.h)
 * that did not order it, until that eIM has answered a GetEimPackage that carried it; a REFRESH or a reset between does
 * not lose it, so it is the store's (platform item IPAE_STATE): a version octet, one cause per entry (NONE: nothing owed),
 * whether a device was seen and its IMEI (TS 102 223 v18.3 clause 8.20).
 */
#define URDOS_IPAE_STATE_VERSION 1u
#define URDOS_IPAE_STATE_OCTETS 14u
#define URDOS_IPAE_CAUSE_NONE 0xFFu
/* Owed to every entry (no eIM ordered the change). */
#define URDOS_IPAE_EIM_NONE 0xFFu

/*
 * X(name, value, made): StateChangeCause (SGP.32 v1.3 clause 6.3.2.6, the module's named numbers), whole. made:
 * the card has the change that gives the cause. otherEim: a package of one eIM enabled, disabled or deleted a
 * profile (core/src/esipa.c); fallback: the IPAe's ExecuteFallbackMechanism or
 * ReturnFromFallback; immediateEnableProfile: its ImmediateEnable (clause 3.2.3.2 step 24); deviceChange: another IMEI than the device
 * last seen ("detected by IPAe following a IoT Device change"). reset and emergencyProfile are owed by their
 * callers through urdos_ipae_change_owe (the memory reset, core/src/isdr.c, and the Emergency Profile, C22). local
 * is "RFU, not supported in this version" and undefined is "unknown cause": the card never sends either.
 */
#define URDOS_IPAE_CAUSES(X)               \
    X(OTHER_EIM, 0u, true)                 \
    X(FALLBACK, 1u, true)                  \
    X(EMERGENCY_PROFILE, 2u, true)         \
    X(LOCAL, 3u, false)                    \
    X(RESET, 4u, true)                     \
    X(IMMEDIATE_ENABLE_PROFILE, 5u, true)  \
    X(DEVICE_CHANGE, 6u, true)             \
    X(UNDEFINED, 127u, false)

enum {
#define URDOS_IPAE_CAUSE_ENUM(name, value, made) URDOS_IPAE_CAUSE_##name = (value),
    URDOS_IPAE_CAUSES(URDOS_IPAE_CAUSE_ENUM)
#undef URDOS_IPAE_CAUSE_ENUM
    URDOS_IPAE_CAUSES_END
};

/* The item as it stands; an absent or damaged one reads as nothing owed and no device seen. */
void urdos_ipae_state_read(const urdos_platform *platform, uint8_t state[URDOS_IPAE_STATE_OCTETS]);
/*
 * A change with `cause` (a made one of URDOS_IPAE_CAUSES; any other is refused, PARAMETER) owed to every entry but `except`
 * (URDOS_IPAE_EIM_NONE: to all). A later change replaces the cause of one still owed: the eIM is told the latest. Inside the
 * caller's transaction.
 */
urdos_platform_error urdos_ipae_change_owe(urdos_platform *platform, uint8_t cause, uint8_t except);
/* The cause owed to entry `index`, URDOS_IPAE_CAUSE_NONE for none. */
uint8_t urdos_ipae_change_owed(const urdos_platform *platform, uint8_t index);
/* The eIM of entry `index` was told. Inside the caller's transaction. */
urdos_platform_error urdos_ipae_change_told(urdos_platform *platform, uint8_t index);
/*
 * The IMEI of this CAT session: another one than the device last seen owes deviceChange to every entry; the first one owes
 * nothing. `*changed`: it was another. Inside the caller's transaction.
 */
urdos_platform_error urdos_ipae_device_seen(urdos_platform *platform, const uint8_t imei[8], bool *changed);

#endif
