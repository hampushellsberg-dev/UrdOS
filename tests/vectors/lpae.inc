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
 * UrdOS tests: the vectors of tests/test_lpae.c. Written by tools/vectors/lpae.py; not edited by hand.
 *
 * The octets are asn1tools' own, from pySim's SGP.22 module and the ASN.1 module of GSMA SGP.32 v1.3, each value
 * decoded again and compared with what went in.
 */

typedef struct { const char *name; unsigned mask; const char *hex; } vec_lpae;
static const vec_lpae VEC_LPAE_REQUESTS[] = {
    { "NONE", 0u, "BF4203800100" },
    { "CAT", 1u, "BF420480020780" },
    { "SCWS", 2u, "BF420480020640" },
    { "BOTH", 3u, "BF4204800206C0" },
};
static const unsigned VEC_LPAE_REQUESTS_COUNT = 4u;

static const char VEC_IPAE_REQUEST[] = "BF420480020780";
typedef struct { const char *name; unsigned value; const char *hex; } vec_lpae_answer;
static const vec_lpae_answer VEC_LPAE_ANSWERS[] = {
    { "ok", 0u, "BF4203800100" },
    { "notSupported", 1u, "BF4203800101" },
};
static const unsigned VEC_LPAE_ANSWERS_COUNT = 2u;

static const char VEC_E0_PLAIN[] = "E0058203020700";
static const char VEC_E0_CAT[] = "E009820302070003020780";

/* 9 values encoded and read back. */
