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
 * UrdOS: a link probe of the IPAe's TLS client for the MCU build: the core and the TLS client with the card's
 * policy as its check, so that the linker keeps what a session needs and tools/size_report.py (or arm-none-eabi-size)
 * gives its share. It is never flashed and never run: the octets it moves stand for a channel that is not there.
 */
#include <stddef.h>
#include <stdint.h>

#include "urdos/coap.h"
#include "urdos/random.h"
#include "urdos/tls_client.h"
#include "urdos/tls_hooks.h"
#include "urdos/tls_policy.h"

static urdos_tls session;
static urdos_random generator;
static urdos_tls_policy policy;
/* A45, A75: the CoAP client over a DTLS session, so that the linker keeps both. */
static urdos_coap coap;
uint8_t probe_channel[1024];
volatile size_t probe_channel_len;

static bool probe_random(void *context, uint8_t *out, size_t len)
{
    return urdos_random_bytes(context, out, len);
}

int main(void)
{
    static const uint8_t seed[URDOS_RANDOM_SEED_LEN] = { 1 };
    uint8_t buffer[256];
    urdos_tls_peer peer = { "eim.example.test", 16u, probe_channel, 64u, 2u, 0u, false, true, false, 0u };
    urdos_tls_hooks hooks = { probe_random, &generator, urdos_tls_policy_hook, &policy };
    uint8_t alert;
    uint16_t rule;
    size_t n;

    urdos_crypto_arena_init();
    (void)urdos_random_seed(&generator, seed, sizeof(seed));
    policy.trust = URDOS_TLS_TRUST_CA;
    policy.anchor = probe_channel;
    policy.anchor_len = probe_channel_len;
    /* A107: the CRLs, so that the linker keeps the policy's revocation check. */
    policy.crls = probe_channel;
    policy.crls_len = probe_channel_len;
    /* A datagram session when the channel says so (never known at link time): DTLS's paths are kept. */
    peer.datagram = probe_channel_len == 7u;
    urdos_coap_init(&coap, 1u, 1u);
    (void)urdos_coap_begin(&coap, peer.host, peer.host_len, false, URDOS_COAP_PORT, probe_channel, sizeof(probe_channel));
    if (!urdos_tls_begin_with(&session, &peer, &hooks)) {
        return 1;
    }
    for (;;) {
        urdos_tls_state state = urdos_tls_step(&session);

        n = urdos_tls_take_output(&session, buffer, sizeof(buffer));
        probe_channel_len = n;
        n = urdos_tls_put_input(&session, probe_channel, probe_channel_len);
        if (peer.datagram) {
            urdos_tls_datagram_end(&session);
            if (urdos_tls_timer(&session) != 0u && urdos_tls_output_left(&session) == 0u) {
                urdos_tls_expire(&session);
            }
        }
        if (state == URDOS_TLS_OPEN) {
            static uint8_t message[URDOS_COAP_MESSAGE_MAX];
            const uint8_t *piece;
            size_t piece_len;
            size_t m = urdos_coap_next(&coap, message, sizeof(message), (uint16_t)n);

            n += urdos_tls_write(&session, m != 0u ? message : buffer, m != 0u ? m : sizeof(buffer));
            n += urdos_tls_read(&session, buffer, sizeof(buffer));
            (void)urdos_coap_take(&coap, buffer, n, &piece, &piece_len);
            if (urdos_coap_timer(&coap) != 0u) {
                (void)urdos_coap_expire(&coap);
            }
            n += piece_len + urdos_coap_code(&coap);
            urdos_tls_close(&session);
        }
        if (state == URDOS_TLS_FAILED || state == URDOS_TLS_CLOSED) {
            break;
        }
    }
    probe_channel_len = n + (size_t)urdos_tls_why(&session, &alert, &rule) + alert + rule;
    urdos_tls_end(&session);
    return 0;
}
