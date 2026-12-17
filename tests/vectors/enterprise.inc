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

/* UrdOS tests: the vectors of tests/test_enterprise.c. Written by tools/vectors/enterprise.py from pySim's SGP.22 v3 module; not edited by hand. */

typedef struct { const char *name; bool has_rules; unsigned bits; unsigned long count; unsigned oid_len; const char *hex; } vec_enterprise;
static const vec_enterprise VEC_ENTERPRISE[] = {
    { "PLAIN_A", false, 0u, 0ul, 9u, "BD1F80092B0601040181FD590181124578616D706C6520456E7465727072697365" },
    { "PLAIN_B", false, 0u, 0ul, 9u, "BD1D80092B0601040181FD590281104F7468657220456E7465727072697365" },
    { "RULES_A_NONE", true, 0u, 2ul, 9u, "BD2780092B0601040181FD590181124578616D706C6520456E7465727072697365A206800100810102" },
    { "RULES_A_REFERENCE", true, 1u, 0ul, 9u, "BD2880092B0601040181FD590181124578616D706C6520456E7465727072697365A20780020780810100" },
    { "RULES_A_REFERENCE_ONE", true, 1u, 1ul, 9u, "BD2880092B0601040181FD590181124578616D706C6520456E7465727072697365A20780020780810101" },
    { "RULES_A_REFERENCE_ONLY", true, 5u, 0ul, 9u, "BD2880092B0601040181FD590181124578616D706C6520456E7465727072697365A207800205A0810100" },
    { "RULES_A_REFERENCE_PRIORITY", true, 3u, 5ul, 9u, "BD2880092B0601040181FD590181124578616D706C6520456E7465727072697365A207800206C0810105" },
    { "RULES_A_PRIORITY", true, 2u, 70000ul, 9u, "BD5880092B0601040181FD5901814045454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545A209800206408103011170" },
};
static const unsigned VEC_ENTERPRISE_COUNT = 8u;

typedef struct { const char *hex; const char *why; } vec_enterprise_refused;
static const vec_enterprise_refused VEC_ENTERPRISE_REFUSED[] = {
    { "", "nothing" },
    { "BD1F80092B0601040181FD590181124578616D706C6520456E74657270726973", "cut short" },
    { "BC1F80092B0601040181FD590181124578616D706C6520456E7465727072697365", "another tag" },
    { "BD1F80092B0601040181FD590181124578616D706C6520456E746572707269736500", "an octet behind it (asn1tools reads it)" },
    { "BD4E80092B0601040181FD590181414545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545", "a name of 65 characters (asn1tools reads it)" },
    { "BD0A810341424380032A0304", "the members out of their order (asn1tools reads it)" },
    { "BD058103414243", "no OID" },
    { "BD0580032A0304", "no name" },
    { "BD0780022A83810141", "an OID whose last subidentifier is cut (asn1tools reads it)" },
    { "BD1180032A0304810141A20780020410810100", "a fourth named bit (asn1tools reads it)" },
    { "BD1180032A0304810141A207800207808101FF", "a negative count (asn1tools reads it)" },
    { "BD1080032A0304810141A206800207808100", "a count of no octet (asn1tools reads it)" },
    { "BD0D80032A0304810141A203800207", "rules cut" },
    { "BD1180032A0304810141A20780020600810100", "a trailing zero bit (asn1tools reads it)" },
    { "BD0980032A03048102C0AF", "a name that is no UTF-8" },
    { "BD0D80032A0304810141A203810100", "rules without their bits" },
    { "BD4680412A01010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101810141", "an OID of 65 octets (asn1tools reads it)" },
};
static const unsigned VEC_ENTERPRISE_REFUSED_COUNT = 17u;
