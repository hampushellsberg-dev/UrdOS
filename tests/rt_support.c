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
 * UrdOS tests: the counters and the skip of tests/check.h for a test program of the applet
 * runtime of subprojects/urdos-rt. The library urdos-test-support holds them with the card
 * fixture of tests/support.h; the subproject's program, built against the dependency
 * urdos-test, gives only main(). Its exit status is its own: 0 when urdos_test_failures is 0.
 */
#include <stdio.h>

#include "check.h"

int urdos_test_failures;
int urdos_test_checks;

void urdos_test_skip(const char *what)
{
    printf("skipped: %s\n", what);
}

void urdos_test_skip_sgp26(const char *what)
{
    printf("skipped, no SGP.26 vector files: %s\n", what);
}
