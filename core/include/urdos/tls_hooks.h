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
 * UrdOS: the TLS client's parts beside its contract (urdos/tls_client.h,
 * which has the hooks): the card's certificate policy (urdos/tls_policy.h) as
 * the check, and the figures of a session for the size report and the tests.
 */
#ifndef URDOS_TLS_HOOKS_H
#define URDOS_TLS_HOOKS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/crypto.h"
#include "urdos/tls_client.h"

/*
 * The check of the card's certificate policy (urdos/tls_policy.h) as a hook: `context` is a urdos_tls_policy the
 * IPAe filled from the eIM's entry (its trust and anchor through urdos_tls_policy_trust_data on a copy of the stored
 * alternative, the identity mode, the eimId). Its host, when NULL, is the peer's; its time, when has_time is false, is
 * the peer's `now` when that is not 0. The refusal's alert is urdos_tls_policy_alert of the verdict, `rule` the verdict.
 */
urdos_tls_check_answer urdos_tls_policy_hook(void *context, const urdos_tls_peer *peer, const urdos_tls_der *chain,
                                             size_t count, uint8_t *alert, uint16_t *rule);

/* The crypto library's return code of the failure, 0 when there is none: for a log line beside urdos_tls_why. */
int urdos_tls_library_error(const urdos_tls *tls);

/*
 * The figures of a session for the size report and the tests: how many steps it took, how many of them stopped a piece
 * of elliptic curve work in the middle, whether the server took the maximum fragment length (RFC 6066 clause 4), and the
 * suite agreed.
 */
typedef struct urdos_tls_figures {
    uint32_t steps;
    uint32_t paused;
    bool fragment_agreed;
    uint16_t suite; /* the suite's code (RFC 5289 clause 3; RFC 8446 clause B.4), 0 before the ServerHello */
    uint16_t version; /* the version agreed, 0x0303 TLS 1.2 or 0x0304 TLS 1.3 (RFC 8446 clause 4.2.1); 0 before the ServerHello */
    bool datagram;    /* DTLS: version 0x0303 is DTLS 1.2 then (the library's numbering) */
    bool cid_used;    /* DTLS: the server took the Connection ID (RFC 9146 clause 3) */
    uint8_t cid_out;  /* the length of the server's Connection ID, carried in the client's records */
    uint32_t datagrams_dropped; /* DTLS: datagrams longer than the input buffer, dropped */
    bool resumed;     /* The abbreviated handshake of a session offered (urdos_tls_offer) */
} urdos_tls_figures;
void urdos_tls_figures_of(const urdos_tls *tls, urdos_tls_figures *figures);

#endif
