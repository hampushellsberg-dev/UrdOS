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
 * UrdOS host port: what urdos-build's [ipae] section and its isd_r.eim key put into an image: the IPAe's
 * settings as made (platform item IPAE_SETTINGS_INITIAL, urdos/ipae_settings.h) and the initial eIM
 * configuration as AddInitialEim makes it (SGP.32 v1.3 clause 5.9.4, urdos_eim_add_initial_made), each from a
 * file of the identity folder, after the identity, in one transaction. A file that is not there makes nothing.
 */
#include <stdio.h>
#include <string.h>

#include "slot.h"
#include "urdos/eim.h"
#include "urdos/ipae_settings.h"
#include "urdos/tx.h"

/* The identity folder's file `name` into `out`: its length, 0 when there is no such file, -1 when it does not fit or read. */
static long ipae_file(const char *folder, const char *name, uint8_t *out, size_t cap)
{
    char path[1024];
    FILE *file;
    size_t got;
    int more;

    if (snprintf(path, sizeof(path), "%s/%s", folder, name) >= (int)sizeof(path)) {
        return -1;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    got = fread(out, 1, cap, file);
    more = fgetc(file);
    (void)fclose(file);
    return (more == EOF) ? (long)got : -1;
}

int host_slot_ipae(host_slot *slot, const char *folder)
{
    static uint8_t octets[4096];
    urdos_ipae_settings settings;
    long len;
    bool ok = urdos_tx_begin(&slot->platform.tx);

    /* The settings: the record of URDOS_IPAE_SETTINGS_OCTETS the card reads, every value in its range, or nothing. */
    len = ipae_file(folder, "ipae_settings", octets, sizeof(octets));
    if (ok && len != 0) {
        if (len < 0 || !urdos_ipae_settings_decode(octets, (size_t)len, &settings)) {
            fprintf(stderr, "the identity's ipae_settings is no record of the IPAe's settings the card reads (urdos/ipae_settings.h)\n");
            ok = false;
        } else if (urdos_platform_put(&slot->platform, URDOS_PLATFORM_IPAE_SETTINGS_INITIAL, octets, (size_t)len) != URDOS_PLATFORM_OK) {
            fprintf(stderr, "the identity's ipae_settings does not go into the platform\n");
            ok = false;
        }
    }
    /* The initial eIM configuration: an AddInitialEimRequest that AddInitialEim's own checks take (after the CI keys). */
    len = ipae_file(folder, "eim_initial.der", octets, sizeof(octets));
    if (ok && len != 0) {
        uint8_t code = (len < 0) ? 0xFFu : urdos_eim_add_initial_made(&slot->platform, octets, (size_t)len);

        if (code != 0u) {
            fprintf(stderr, "the identity's eim_initial.der is refused: %s %u (SGP.32 v1.3 clause 5.9.4)\n",
                    code == 0xFFu ? "no AddInitialEimRequest, code" : "AddInitialEim's addInitialEimError", (unsigned)code);
            ok = false;
        }
    }
    if (!ok) {
        urdos_tx_abort(&slot->platform.tx);
        return -1;
    }
    return urdos_tx_commit(&slot->platform.tx) ? 0 : -1;
}
