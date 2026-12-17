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
 * UrdOS tests: the vectors of tests/test_emergency.c. Written by tools/vectors/emergency.py; not edited by hand.
 *
 * The octets are asn1tools' own, from the ASN.1 module of GSMA SGP.32 v1.3 and the modules it imports from (SGP.22
 * version 2 and PKIX, as pySim has them), each value decoded again and compared with what went in.
 */

typedef struct { const char *name; const char *hex; } vec_request;
static const vec_request VEC_REQUESTS[] = {
    { "ENABLE_NOW", "BF5B03800100" },
    { "ENABLE_REFRESH", "BF5B038001FF" },
    { "DISABLE_NOW", "BF5C03800100" },
    { "DISABLE_REFRESH", "BF5C038001FF" },
};
static const unsigned VEC_REQUESTS_COUNT = 4u;

typedef struct { const char *set; const char *name; unsigned value; const char *hex; } vec_answer;
static const vec_answer VEC_ANSWERS[] = {
    { "ENABLE", "ok", 0u, "BF5B03800100" },
    { "ENABLE", "profileNotInDisabledState", 2u, "BF5B03800102" },
    { "ENABLE", "catBusy", 5u, "BF5B03800105" },
    { "ENABLE", "ecallNotAvailable", 8u, "BF5B03800108" },
    { "ENABLE", "undefinedError", 127u, "BF5B0380017F" },
    { "DISABLE", "ok", 0u, "BF5C03800100" },
    { "DISABLE", "profileNotInEnabledState", 2u, "BF5C03800102" },
    { "DISABLE", "catBusy", 5u, "BF5C03800105" },
    { "DISABLE", "ecallNotAvailable", 8u, "BF5C03800108" },
    { "DISABLE", "undefinedError", 127u, "BF5C0380017F" },
};
static const unsigned VEC_ANSWERS_COUNT = 10u;

static const vec_request VEC_OTHER_REQUESTS[] = {
    { "IMMEDIATE_NOW", "BF5A03800100" },
    { "ROLLBACK_NOW", "BF5803800100" },
    { "CONFIGURE_ALL", "BF591B8000810488370A018211736D64702E6578616D706C652E74657374" },
    { "ENABLE_ICCID_2", "BF3111A00C5A0A988802214365870931F1810100" },
    { "ENABLE_ICCID_1", "BF3111A00C5A0A988802214365870921F3810100" },
    { "DISABLE_ICCID_2", "BF3211A00C5A0A988802214365870931F1810100" },
};
static const unsigned VEC_OTHER_REQUESTS_COUNT = 6u;

typedef struct { const char *set; const char *name; const char *hex; } vec_other;
static const vec_other VEC_OTHER_ANSWERS[] = {
    { "IMMEDIATE", "undefinedError", "BF5A0380017F" },
    { "IMMEDIATE", "ok", "BF5A03800100" },
    { "CONFIGURE", "ok", "BF5903800100" },
    { "ENABLE_PROFILE", "ok", "BF3103800100" },
    { "ENABLE_PROFILE", "disallowedByPolicy", "BF3103800103" },
    { "ENABLE_PROFILE", "undefinedError", "BF310380017F" },
    { "DISABLE_PROFILE", "undefinedError", "BF320380017F" },
};
static const unsigned VEC_OTHER_ANSWERS_COUNT = 7u;
static const char VEC_OID_CONTENT[] = "88370A01";
static const char VEC_ADDRESS[] = "smdp.example.test";

static const char VEC_RESET_REQUEST[] = "BF640482020780";
static const char VEC_RESET_ECALL_ACTIVE[] = "BF6403800168";

/* 30 values encoded and read back. */
