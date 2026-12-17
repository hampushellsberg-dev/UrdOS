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
 * UrdOS tests: every cut of the server's octets (tests/tls_replay.h). For each flight that opens a session, the server's
 * octets go in as two pieces cut at every offset from 0 to the last, and as one octet at a time; the client has to send
 * what it sent live and end as it ended, the stack overwritten between every two steps. A program of its own (the meson
 * test "tls cuts"): a full handshake for each offset is more than the unit suite takes.
 *
 *   urdos-tls-cuts [flight ...]    the flights named, or five that between them have both curves, both suites, the
 *                                  chain, the card's policy on a CA, records of 61 octets and a HelloRequest
 *   urdos-tls-cuts --all           every flight that opens a session
 */
#include <stdio.h>
#include <string.h>

#include "tls_replay.h"

int main(int argc, char **argv)
{
    size_t i;
    size_t at;
    unsigned long sessions = 0u;
    unsigned long failed = 0u;

    for (i = 0u; i < tls_flight_count(); i++) {
        const tls_flight *f = tls_flight_at(i);
        tls_schedule s = { 0u, 0u, 0u, 0u, true, false, 0u, false };
        tls_outcome o;
        static const char *const usual[] = { "p256_128", "bp256_256", "fragmented", "policy_ca_bp256_256", "hello_request" };
        bool all = argc > 1 && strcmp(argv[1], "--all") == 0;
        bool named = all && f->state == 5;
        int a;

        for (a = 1; a < argc; a++) {
            named = named || strcmp(argv[a], f->name) == 0;
        }
        for (a = 0; argc <= 1 && a < (int)(sizeof(usual) / sizeof(usual[0])); a++) {
            named = named || strcmp(usual[a], f->name) == 0;
        }
        if (!named) {
            continue;
        }
        for (at = 0u; at <= f->server_len + 1u; at++) {
            if (at <= f->server_len) {
                s.cut = at;
                s.piece_max = 0u;
            } else {
                s.piece_max = 1u;
            }
            s.out_cap = (at % 5u == 0u) ? 1u : 0u;
            if (!tls_replay(f, &s, &o) || o.mismatch != (size_t)-1 || o.sent != f->client_len || (int)o.state != f->state ||
                (int)o.reason != f->reason || (int)o.alert != f->alert || (int)o.app != f->app) {
                if (failed < 20u) {
                    printf("FAILED %s cut %zu: sent %zu of %zu, first difference %zu, state %d reason %d alert %u\n", f->name, at,
                           o.sent, f->client_len, o.mismatch, (int)o.state, (int)o.reason, o.alert);
                }
                failed++;
            }
            sessions++;
        }
        printf("%s: %zu octets of the server's, every cut and one octet at a time\n", f->name, f->server_len);
    }
    printf("%lu sessions, %lu failed\n", sessions, failed);
    return failed == 0u ? 0 : 1;
}
