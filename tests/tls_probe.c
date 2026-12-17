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
 * UrdOS tests: the IPAe's TLS client (core/src/tls_client.c) against a TLS server on the loopback, for the peers that are
 * not ours (tools/vectors/tls_flights.py: OpenSSL's s_server, Python's ssl, and the scripted server of that script).
 *
 *   urdos-tls-probe <port> <host> <trust> [options]
 *
 * <trust> is a file with the DER the stand-in check holds the leaf to ("-" for none: every chain is accepted). Options:
 *   --seed <n>        the card's generator is seeded from n (a test value: the session is reproducible)
 *   --chunk <n>       at most n octets per urdos_tls_put_input and urdos_tls_take_output (default 4096)
 *   --request <text>  sent once the session is open ("\n" stands for CR LF)
 *   --refuse <alert>  the check refuses every chain with this alert description
 *   --close           urdos_tls_close once the answer to the request has come
 *   --policy <kind>   the card's certificate policy (urdos_tls_policy_hook) instead of the stand-in, with <trust> as
 *                     its anchor: "key" (a SubjectPublicKeyInfo), "cert" (the eIM's certificate) or "ca"
 *   --log <file>      every octet that went out ("C") and that the client took in ("S"), in hex, one chunk a line
 *   --crl <file>      with --policy: the CRLs the policy holds (DER CertificateLists one after another, A107)
 *   --tls13           TLS 1.3 offered beside 1.2 (urdos_tls_peer.offer_tls13)
 *   --dtls            DTLS 1.2 over UDP (urdos_tls_peer.datagram): a datagram in is put whole and
 *                     ended, what goes out until urdos_tls_output_left is 0 is one datagram, and the retransmission timer
 *                     (urdos_tls_timer) is the poll's wait, urdos_tls_expire when it ran out
 *   --fast-timer      with --dtls: the poll waits a hundredth of the timer (a test of the retransmissions' end)
 *   --coap <file> <port> [n]  with --dtls: once open, n exchanges (default 1) of the CoAP client (core/src/coap.c) that
 *                     POST the file's octets to /gsma/rsp2/asn1 with <port> as the Uri-Port's; each response's payload
 *                     to stdout, its code and the client's figures on the result line; the CoAP timer is the poll's wait
 *
 * It prints one line: the state, the reason, the alert, the suite, the steps, the longest step in nanoseconds of
 * thread time, the steps that paused, the arena's peak, and the octets of application data read.
 */
#ifdef __APPLE__
/* INADDR_LOOPBACK is beside POSIX there. */
#define _DARWIN_C_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "urdos/coap.h"
#include "urdos/random.h"
#include "urdos/tls_alert.h"
#include "urdos/tls_client.h"
#include "urdos/tls_hooks.h"
#include "urdos/tls_policy.h"

#define BUFFER 16384u

typedef struct {
    uint8_t der[4096];
    size_t len;
    int refuse;
    unsigned calls;
} pin;

static bool card_random(void *context, uint8_t *out, size_t len)
{
    return urdos_random_bytes(context, out, len);
}

static urdos_tls_check_answer stand_in(void *context, const urdos_tls_peer *peer, const urdos_tls_der *chain, size_t count,
                                       uint8_t *alert, uint16_t *rule)
{
    pin *p = context;

    (void)peer;
    p->calls++;
    if (p->refuse >= 0) {
        *alert = (uint8_t)p->refuse;
        *rule = 1u;
        return URDOS_TLS_CHECK_REFUSED;
    }
    if (p->len == 0u || (count >= 1u && chain[0].len == p->len && memcmp(chain[0].der, p->der, p->len) == 0)) {
        return URDOS_TLS_CHECK_ACCEPTED;
    }
    *alert = URDOS_TLS_AD_BAD_CERTIFICATE;
    *rule = 2u;
    return URDOS_TLS_CHECK_REFUSED;
}

static void log_hex(FILE *log, char side, const uint8_t *data, size_t len)
{
    size_t i;

    if (log == NULL || len == 0u) {
        return;
    }
    fputc(side, log);
    fputc(' ', log);
    for (i = 0u; i < len; i++) {
        fprintf(log, "%02x", data[i]);
    }
    fputc('\n', log);
}

static uint64_t now_ns(void)
{
    struct timespec t;

    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

static bool send_all(int fd, const uint8_t *data, size_t len)
{
    while (len != 0u) {
        /* A server that closed after an alert: an error to see, never a SIGPIPE that ends the probe without its line. */
        ssize_t n = send(fd, data, len, MSG_NOSIGNAL);

        if (n <= 0) {
            return false;
        }
        data += n;
        len -= (size_t)n;
    }
    return true;
}

int main(int argc, char **argv)
{
    static urdos_tls tls;
    static urdos_random generator;
    static pin check;
    static uint8_t in[BUFFER];
    static uint8_t out[BUFFER];
    urdos_tls_peer peer;
    urdos_tls_hooks hooks;
    urdos_tls_figures figures;
    struct sockaddr_in to;
    uint8_t seed[URDOS_RANDOM_SEED_LEN];
    size_t chunk = 4096u;
    size_t in_len = 0u;
    size_t in_at = 0u;
    size_t app = 0u;
    char request[1024];
    size_t request_len = 0u;
    bool requested = false;
    bool close_after = false;
    bool closed_asked = false;
    bool eof = false;
    bool use_policy = false;
    bool offer_tls13 = false;
    bool dtls = false;
    static uint8_t coap_body[8192];
    static uint8_t coap_message[URDOS_COAP_MESSAGE_MAX];
    static urdos_coap coap;
    size_t coap_body_len = 0u;
    unsigned coap_port = 0u;
    unsigned coap_exchanges = 0u;
    unsigned coap_done = 0u;
    unsigned coap_expiries = 0u;
    unsigned coap_sent = 0u;
    bool coap_begun = false;
    unsigned coap_codes[4] = { 0u, 0u, 0u, 0u };
    int coap_failed = -1;
    unsigned timer_divisor = 1u;
    unsigned expiries = 0u;
    size_t datagrams_out = 0u;
    size_t datagrams_in = 0u;
    static uint8_t datagram[BUFFER];
    size_t datagram_len = 0u;
    static urdos_tls_policy policy;
    static uint8_t crls[4096];
    unsigned long seed_value = 1u;
    uint64_t longest = 0u;
    FILE *log = NULL;
    /* Session resumption (urdos_tls_offer, urdos_tls_keep): the kept session read from and written to files. */
    const char *keep_path = NULL;
    static uint8_t offered[URDOS_TLS_KEPT_MAX];
    size_t offered_len = 0u;
    bool tickets = false;
    bool offered_any = false;
    bool kept_done = false;
    size_t kept_len = 0u;
    size_t arena_open = 0u;
    urdos_tls_state state = URDOS_TLS_WANT_STEP;
    uint8_t alert;
    uint16_t rule;
    urdos_tls_reason reason;
    size_t blocks = 0u;
    size_t peak;
    int fd;
    int i;

    if (argc < 4) {
        fprintf(stderr, "usage: urdos-tls-probe <port> <host> <trust> [options]\n");
        return 2;
    }
    check.refuse = -1;
    if (strcmp(argv[3], "-") != 0) {
        FILE *f = fopen(argv[3], "rb");

        if (f == NULL) {
            perror(argv[3]);
            return 2;
        }
        check.len = fread(check.der, 1u, sizeof(check.der), f);
        fclose(f);
    }
    for (i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            seed_value = strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--chunk") == 0 && i + 1 < argc) {
            chunk = strtoul(argv[++i], NULL, 0);
            if (chunk == 0u || chunk > BUFFER) {
                chunk = BUFFER;
            }
        } else if (strcmp(argv[i], "--request") == 0 && i + 1 < argc) {
            const char *r = argv[++i];

            for (request_len = 0u; *r != '\0' && request_len + 2u < sizeof(request); r++) {
                if (r[0] == '\\' && r[1] == 'n') {
                    request[request_len++] = '\r';
                    request[request_len++] = '\n';
                    r++;
                } else {
                    request[request_len++] = *r;
                }
            }
        } else if (strcmp(argv[i], "--refuse") == 0 && i + 1 < argc) {
            check.refuse = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--policy") == 0 && i + 1 < argc) {
            const char *kind = argv[++i];

            use_policy = true;
            policy.trust = strcmp(kind, "key") == 0 ? URDOS_TLS_TRUST_PUBLIC_KEY
                           : strcmp(kind, "cert") == 0 ? URDOS_TLS_TRUST_CERTIFICATE : URDOS_TLS_TRUST_CA;
        } else if (strcmp(argv[i], "--close") == 0) {
            close_after = true;
        } else if (strcmp(argv[i], "--tls13") == 0) {
            offer_tls13 = true;
        } else if (strcmp(argv[i], "--dtls") == 0) {
            dtls = true;
        } else if (strcmp(argv[i], "--coap") == 0 && i + 2 < argc) {
            FILE *f = fopen(argv[++i], "rb");

            if (f == NULL) {
                perror(argv[i]);
                return 2;
            }
            coap_body_len = fread(coap_body, 1u, sizeof(coap_body), f);
            fclose(f);
            coap_port = (unsigned)strtoul(argv[++i], NULL, 0);
            coap_exchanges = 1u;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                coap_exchanges = (unsigned)strtoul(argv[++i], NULL, 0);
            }
        } else if (strcmp(argv[i], "--keep") == 0 && i + 1 < argc) {
            keep_path = argv[++i];
        } else if (strcmp(argv[i], "--tickets") == 0) {
            tickets = true;
        } else if (strcmp(argv[i], "--offer") == 0 && i + 1 < argc) {
            FILE *f = fopen(argv[++i], "rb");

            tickets = true;
            if (f != NULL) {
                offered_len = fread(offered, 1u, sizeof(offered), f);
                fclose(f);
            }
        } else if (strcmp(argv[i], "--fast-timer") == 0) {
            timer_divisor = 100u;
        } else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
            log = fopen(argv[++i], "w");
        } else if (strcmp(argv[i], "--crl") == 0 && i + 1 < argc) {
            FILE *f = fopen(argv[++i], "rb");

            if (f == NULL) {
                perror(argv[i]);
                return 2;
            }
            policy.crls = crls;
            policy.crls_len = fread(crls, 1u, sizeof(crls), f);
            fclose(f);
        } else {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 2;
        }
    }

    urdos_crypto_arena_init();
    memset(seed, 0, sizeof(seed));
    for (i = 0; i < 8; i++) {
        seed[i] = (uint8_t)(seed_value >> (8 * i));
    }
    if (!urdos_random_seed(&generator, seed, sizeof(seed))) {
        fprintf(stderr, "no generator\n");
        return 2;
    }
    memset(&peer, 0, sizeof(peer));
    peer.host = argv[2];
    peer.host_len = strlen(argv[2]);
    peer.trust = check.len != 0u ? check.der : (const uint8_t *)"\x30";
    peer.trust_len = check.len != 0u ? check.len : 1u;
    peer.trust_kind = 2u;
    peer.offer_tls13 = offer_tls13;
    peer.datagram = dtls;
    hooks.random = card_random;
    hooks.random_context = &generator;
    hooks.check = stand_in;
    hooks.check_context = &check;
    if (use_policy) {
        policy.anchor = check.der;
        policy.anchor_len = check.len;
        policy.identity = URDOS_TLS_IDENTITY_RFC2818;
        peer.trust_kind = policy.trust == URDOS_TLS_TRUST_PUBLIC_KEY ? 1u : 2u;
        hooks.check = urdos_tls_policy_hook;
        hooks.check_context = &policy;
    }
    if (!urdos_tls_begin_with(&tls, &peer, &hooks)) {
        fprintf(stderr, "begin refused\n");
        return 1;
    }
    if (tickets) {
        offered_any = urdos_tls_offer(&tls, offered_len != 0u ? offered : NULL, offered_len);
    }

    fd = socket(AF_INET, dtls ? SOCK_DGRAM : SOCK_STREAM, 0);
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons((uint16_t)atoi(argv[1]));
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || connect(fd, (struct sockaddr *)&to, sizeof(to)) != 0) {
        perror("connect");
        return 1;
    }

    for (;;) {
        uint64_t t0 = now_ns();
        uint64_t spent;

        state = urdos_tls_step(&tls);
        spent = now_ns() - t0;
        if (spent > longest) {
            longest = spent;
        }
        if (dtls && (state == URDOS_TLS_WANT_OUTPUT || state == URDOS_TLS_FAILED || state == URDOS_TLS_CLOSED)) {
            /* One datagram: its pieces of at most `chunk`, sent once urdos_tls_output_left says it is whole. */
            size_t n;

            while ((n = urdos_tls_take_output(&tls, datagram + datagram_len,
                                              chunk < BUFFER - datagram_len ? chunk : BUFFER - datagram_len)) != 0u) {
                datagram_len += n;
                if (urdos_tls_output_left(&tls) == 0u) {
                    log_hex(log, 'C', datagram, datagram_len);
                    (void)send(fd, datagram, datagram_len, MSG_NOSIGNAL);
                    datagrams_out++;
                    datagram_len = 0u;
                    break;
                }
            }
            if (state != URDOS_TLS_WANT_OUTPUT) {
                break;
            }
            continue;
        }
        if (state == URDOS_TLS_WANT_OUTPUT || state == URDOS_TLS_FAILED || state == URDOS_TLS_CLOSED) {
            size_t n;

            while ((n = urdos_tls_take_output(&tls, out, chunk)) != 0u) {
                log_hex(log, 'C', out, n);
                if (!send_all(fd, out, n)) {
                    break;
                }
            }
            if (state != URDOS_TLS_WANT_OUTPUT) {
                break;
            }
            continue;
        }
        if (state == URDOS_TLS_WANT_STEP) {
            continue;
        }
        if (state == URDOS_TLS_OPEN && !kept_done) {
            /* The arena while the session is open (a resumed DTLS client keeps its last flight until the server speaks). */
            kept_done = true;
            arena_open = urdos_crypto_arena_used();
            if (keep_path != NULL) {
                static uint8_t kept[URDOS_TLS_KEPT_MAX];
                FILE *f;

                kept_len = urdos_tls_keep(&tls, SIZE_MAX, kept, sizeof(kept));
                f = fopen(keep_path, "wb");
                if (f != NULL) {
                    fwrite(kept, 1u, kept_len, f);
                    fclose(f);
                }
            }
        }
        if (state == URDOS_TLS_OPEN && coap_exchanges != 0u) {
            /* The CoAP client over the DTLS session: each record read is one message (RFC 7252 clause 9.1). */
            size_t n;
            bool wrote = false;

            while ((n = urdos_tls_read(&tls, out, sizeof(out))) != 0u) {
                const uint8_t *piece;
                size_t piece_len;

                (void)urdos_coap_take(&coap, out, n, &piece, &piece_len);
                if (piece_len != 0u) {
                    fwrite(piece, 1u, piece_len, stdout);
                    app += piece_len;
                }
            }
            if (!coap_begun && coap_done < coap_exchanges) {
                if (coap_done == 0u) {
                    urdos_coap_init(&coap, 0x1000u, 0x0100u);
                }
                coap_begun = urdos_coap_begin(&coap, argv[2], strlen(argv[2]), false, (uint16_t)coap_port, coap_body, coap_body_len);
            }
            n = urdos_coap_next(&coap, coap_message, sizeof(coap_message), (uint16_t)(seed_value * 7919u + coap_sent));
            if (n != 0u) {
                coap_sent++;
                wrote = urdos_tls_write(&tls, coap_message, n) == n;
                if (!wrote) {
                    fprintf(stderr, "write refused\n");
                    break;
                }
                continue;
            }
            if (coap_begun && (urdos_coap_state_of(&coap) == URDOS_COAP_DONE || urdos_coap_state_of(&coap) == URDOS_COAP_FAILED)) {
                if (coap_done < 4u) {
                    coap_codes[coap_done] = urdos_coap_code(&coap);
                }
                if (urdos_coap_state_of(&coap) == URDOS_COAP_FAILED) {
                    coap_failed = (int)urdos_coap_why_of(&coap);
                }
                coap_done++;
                coap_begun = false;
                urdos_coap_finish(&coap);
                if (coap_done == coap_exchanges || coap_failed >= 0) {
                    coap_exchanges = 0u;
                    urdos_tls_close(&tls);
                }
                continue;
            }
        }
        if (state == URDOS_TLS_OPEN) {
            size_t n;

            while ((n = urdos_tls_read(&tls, out, sizeof(out))) != 0u) {
                fwrite(out, 1u, n, stdout);
                app += n;
            }
            if (!requested && request_len != 0u) {
                requested = urdos_tls_write(&tls, (const uint8_t *)request, request_len) == request_len;
                continue;
            }
            if (close_after && app != 0u && !closed_asked) {
                closed_asked = true;
                urdos_tls_close(&tls);
                continue;
            }
        }
        if (dtls && in_at < in_len) {
            /* The datagram in pieces of at most `chunk`, then its end: the session reads it whole at the next step. */
            size_t n = urdos_tls_put_input(&tls, in + in_at, (in_len - in_at) < chunk ? (in_len - in_at) : chunk);

            if (n == 0u) {
                if (state == URDOS_TLS_OPEN && !urdos_tls_waits_datagram(&tls)) {
                    /* Open: a step reads the next record; it asks for a datagram once the one before is read. */
                    state = urdos_tls_step(&tls);
                }
                if (!urdos_tls_waits_datagram(&tls) && state == URDOS_TLS_OPEN) {
                    fprintf(stderr, "stuck\n");
                    break;
                }
                continue;
            }
            in_at += n;
            if (in_at == in_len) {
                log_hex(log, 'S', in, in_len);
                urdos_tls_datagram_end(&tls);
                datagrams_in++;
            }
            continue;
        }
        if (in_at < in_len) {
            size_t n = urdos_tls_put_input(&tls, in + in_at, (in_len - in_at) < chunk ? (in_len - in_at) : chunk);

            /*
             * The server's octets are logged as the client takes them, not as recv gives them: what one recv
             * brings depends on how the loopback cut the server's writes, and a client that stops at a record
             * leaves the rest unread (the "tls flights" check failed now and then on that, under load).
             */
            log_hex(log, 'S', in + in_at, n);
            in_at += n;
            continue;
        }
        if (eof) {
            break;
        }
        {
            struct pollfd p = { fd, POLLIN, 0 };
            ssize_t n;

            uint32_t timer = dtls ? urdos_tls_timer(&tls) : 0u;
            uint32_t coap_timer = coap_begun ? urdos_coap_timer(&coap) : 0u;
            int ready = poll(&p, 1, timer != 0u ? (int)(timer / timer_divisor)
                                    : coap_timer != 0u ? (int)(coap_timer / timer_divisor) : 10000);

            if (ready == 0 && timer == 0u && coap_timer != 0u) {
                /* RFC 7252 clause 4.2: the request again, or the exchange's end after MAX_RETRANSMIT. */
                (void)urdos_coap_expire(&coap);
                coap_expiries++;
                continue;
            }
            if (ready == 0 && timer != 0u) {
                /* The retransmission timer ran out with no datagram: the next step sends the last flight again. */
                urdos_tls_expire(&tls);
                expiries++;
                continue;
            }
            if (ready <= 0) {
                fprintf(stderr, "timeout\n");
                break;
            }
            n = recv(fd, in, sizeof(in), 0);
            if (n <= 0) {
                eof = true;
                continue;
            }
            in_len = (size_t)n;
            in_at = 0u;
        }
    }
    close(fd);
    reason = urdos_tls_why(&tls, &alert, &rule);
    peak = urdos_crypto_arena_peak(&blocks);
    urdos_tls_figures_of(&tls, &figures);
    fprintf(stderr, "result state=%d reason=%d alert=%u rule=%u library=-0x%04X suite=%04x steps=%lu paused=%lu longest_ns=%llu "
                    "arena_peak=%zu blocks=%zu app=%zu calls=%u eof=%d mfl=%d version=%04x datagram=%d cid=%d cid_out=%u expiries=%u "
                    "datagrams_out=%zu datagrams_in=%zu dropped=%lu\n",
            (int)state, (int)reason, alert, rule, (unsigned)(-urdos_tls_library_error(&tls)), figures.suite,
            (unsigned long)figures.steps, (unsigned long)figures.paused, (unsigned long long)longest,
            peak, blocks, app, check.calls, eof ? 1 : 0, figures.fragment_agreed ? 1 : 0, figures.version, figures.datagram ? 1 : 0,
            figures.cid_used ? 1 : 0, (unsigned)figures.cid_out, expiries, datagrams_out, datagrams_in,
            (unsigned long)figures.datagrams_dropped);
    fprintf(stderr, "resumption offered=%d resumed=%d kept=%zu arena_open=%zu\n", offered_any ? 1 : 0, figures.resumed ? 1 : 0, kept_len,
            arena_open);
    if (coap_port != 0u) {
        fprintf(stderr, "coap done=%u codes=%02x,%02x,%02x,%02x failed=%d expiries=%u sent=%u next_mid=%04x\n", coap_done,
                coap_codes[0], coap_codes[1], coap_codes[2], coap_codes[3], coap_failed, coap_expiries, coap_sent,
                (unsigned)coap.next_mid);
    }
    urdos_tls_end(&tls);
    urdos_random_clear(&generator);
    if (log != NULL) {
        fclose(log);
    }
    return state == URDOS_TLS_CLOSED || state == URDOS_TLS_OPEN ? 0 : 1;
}
