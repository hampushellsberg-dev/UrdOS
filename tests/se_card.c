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
 * UrdOS tests: the multi-verification card of tests/test_se.c for a host that is not ours
 * (tests/test_se_pysim.py, pySim's decoders). It builds the image of TEST_IMAGE_UNIVERSAL, or
 * the reference image with the argument "plain", and reads one line at a time from the standard
 * input: a command APDU in hex is answered with one line, the response data and the status word
 * in hex, each answer held to TS 102 221 v18.4 Table 10.16 as the unit tests hold it; "reset"
 * resets the card and answers "ok". It ends at the end of the input, with 1 when a check failed.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"

int urdos_test_failures;
int urdos_test_checks;

int main(int argc, char **argv)
{
    static char line[2u * URDOS_COMMAND_MAX + 16u];
    uint8_t apdu[URDOS_COMMAND_MAX];

    fresh_with((argc > 1 && strcmp(argv[1], "plain") == 0) ? 0u : TEST_IMAGE_UNIVERSAL);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t n;
        size_t i;

        if (strncmp(line, "reset", 5u) == 0) {
            urdos_card_reset(&card);
            printf("ok\n");
            fflush(stdout);
            continue;
        }
        n = hex_bytes(line, apdu, sizeof(apdu));
        if (n < 4u) {
            printf("?\n");
            fflush(stdout);
            continue;
        }
        (void)run(apdu, n);
        for (i = 0u; i < out_len; i++) {
            printf("%02X", out[i]);
        }
        printf("\n");
        fflush(stdout);
    }
    return urdos_test_failures == 0 ? 0 : 1;
}
