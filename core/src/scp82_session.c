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
 * UrdOS: what an SCP82 session (GP Amendment M v1.0) needs beside Amendment B's session machine of core/src/scp81.c: its
 * DTLS client, the card's of core/src/tls_client.c in its PSK mode (urdos_tls_begin_psk), and the default store's SCP82
 * "i" of a domain, read from the domain's install parameters.
 */
#include <string.h>

#include "internal.h"
#include "urdos/scp82.h"
#include "urdos/sd_install.h"
#include "urdos/tls_client.h"

/*
 * Clause 3.3: "The cipher suites defined in [GPCS-B] section 3.3.2 for TLS 1.2 and TLS 1.3 apply respectively to DTLS 1.2
 * and DTLS 1.3"; "The server shall support a maximum fragment length negotiated down to 512 bytes". The datagram the
 * session sends holds one record of at most that fragment and its protection (URDOS_SCP82_DATAGRAM_MAX), so the MTU given
 * to the client is that; the pieces of SEND DATA are the session's (core/src/scp81.c).
 */
static bool dtls_begin(urdos_tls *tls, const urdos_scp81_psk *psk, const urdos_tls_hooks *hooks)
{
    urdos_tls_peer peer;
    urdos_tls_psk key;

    memset(&peer, 0, sizeof(peer));
    peer.datagram = true;
    peer.mtu = (uint16_t)URDOS_SCP82_DATAGRAM_MAX;
    memset(&key, 0, sizeof(key));
    if (psk == NULL || (psk->versions & URDOS_SCP82_I_SUPPORTED) == 0u) {
        /* Table 3-2: a domain whose "i" names no DTLS version the card has begins nothing. */
        return false;
    }
    key.identity = psk->identity;
    key.identity_len = psk->identity_len;
    key.key = psk->key;
    key.key_len = psk->key_len;
    key.max_fragment = psk->max_fragment;
    return urdos_tls_begin_psk(tls, &peer, &key, hooks);
}

const urdos_scp82_tls_ops urdos_scp82_dtls_psk = {
    { dtls_begin, urdos_tls_step, urdos_tls_put_input, urdos_tls_take_output, urdos_tls_write, urdos_tls_read, urdos_tls_close, urdos_tls_why,
      urdos_tls_suite, urdos_tls_end },
    urdos_tls_datagram_end,
    urdos_tls_timer,
    urdos_tls_expire,
    urdos_tls_output_left,
    urdos_tls_record_left,
};

const urdos_scp82_tls_ops *urdos_scp82_tls = &urdos_scp82_dtls_psk;

bool urdos_scp82_domain_options(const struct urdos_card *card, uint8_t domain, uint8_t *i)
{
    urdos_sd_install_params p;
    bool platform = URDOS_SCP81_DOMAIN_ON_PLATFORM(domain);
    uint8_t index = URDOS_SCP81_DOMAIN_INDEX(domain);
    const urdos_fs *fs;
    uint8_t n;

    if (card == NULL || i == NULL) {
        return false;
    }
    fs = platform ? ((card->platform != NULL) ? &card->platform->fs : NULL) : (urdos_card_has_files(card) ? card->fs : NULL);
    /* CIC v2.1 Table 3-4 '81': "SCP identifier and SCP implementation option", "0 to N" occurrences (the MNO-SD: index 0). */
    if (fs == NULL || !urdos_sd_install_params_read(fs, index, !platform && index == 0u, &p)) {
        return false;
    }
    for (n = 0u; n < p.scp_count && n < URDOS_SD_INSTALL_SCP_MAX; n++) {
        if (p.scp[n][0] == URDOS_SCP82_IDENTIFIER) {
            *i = p.scp[n][1];
            return true;
        }
    }
    return false;
}

const urdos_scp82_store urdos_scp82_default_store = { urdos_scp82_domain_options };
const urdos_scp82_store *urdos_scp82_stored = &urdos_scp82_default_store;
