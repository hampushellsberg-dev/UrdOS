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
 * UrdOS tests: the dummy runtime's own test, a test of the subproject registered by its meson.build and
 * built against the dependency urdos-test: the card fixture of tests/support.h reached from the subproject.
 * The dummy says it is built and gives a place in which nothing runs; the card around it answers.
 */
#include <stdio.h>

#include "check.h"
#include "support.h"
#include "urdos/applet_rt.h"

bool urdos_rt_dummy_ready(void);

int main(void)
{
    urdos_applet_rt *place;

    fresh();
    CHECK(urdos_applet_rt_built());
    CHECK(urdos_rt_dummy_ready());
    place = urdos_applet_rt_port(false);
    CHECK(place != NULL);
    CHECK(!urdos_applet_rt_runs(place));
    CHECK(urdos_applet_rt_probe(NULL, NULL, 0u) > 0u);
    /* The card's own SELECT of the MF through the fixture: its FCP waits ('61 xx'). */
    CHECK_EQ_U(run_hex("00A40004023F00") & 0xFF00u, 0x6100u);
    printf("urdos-rt dummy: %d checks, %d failed\n", urdos_test_checks, urdos_test_failures);
    return urdos_test_failures == 0 ? 0 : 1;
}
