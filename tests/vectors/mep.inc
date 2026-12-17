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

/* UrdOS tests: the vectors of tests/test_mep.c. Written by tools/vectors/mep.py from pySim's SGP.22 modules; not edited by hand. */

typedef struct { const char *name; unsigned port; const char *hex; } vec_enable;
static const vec_enable VEC_ENABLE_REQUESTS[] = {
    { "V3_PORT_1", 1u, "BF3114A00C5A0A988802214365870931F1810100820101" },
    { "V3_PORT_254", 254u, "BF3115A00C5A0A988802214365870931F1810100820200FE" },
    { "V3_NO_PORT", 255u, "BF3111A00C5A0A988802214365870931F1810100" },
    { "V2", 255u, "BF3111A00C5A0A988802214365870931F1810100" },
};
static const unsigned VEC_ENABLE_REQUESTS_COUNT = 4u;
