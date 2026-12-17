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
 * UrdOS tests: profile packages written as text, and a small profile of the tests' own.
 *
 * The text is hex octets, with spaces and line ends between them as one likes, and a tag
 * followed by braces for a value whose length is worked out. Tags and numbers are those of the
 * format's module (TCA eUICC Profile Package v3.4.1 clause 7, generated into
 * urdos/saip_schema.h).
 */
#ifndef URDOS_TEST_PKG_TEXT_H
#define URDOS_TEST_PKG_TEXT_H

#include <stddef.h>
#include <stdint.h>

/* The octets of a text; 0 for a text that does not read or does not fit into cap octets. */
size_t pkg_text(const char *text, uint8_t *into, size_t cap);

/*
 * The small profile, element by element in the order clause 8.1.3 asks for, each element in
 * parts so that a test can change one. Its identifiers are of the test ranges: the ICCID
 * 8988201234567890123, the IMSI 001010000000001, the Milenage key and OPc of 3GPP TS 35.208
 * v19 clause 4.3, test set 1. The elements are numbered 1 to 8 in their headers.
 *
 * The profile header: version 2.3, USIM and Milenage among the services, the templates of the
 * MF and of the USIM (clause 8.2.1).
 */
#define PKG_SMALL_HEADER                                                                                              \
    "A0{ 80 01 02 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{ 81 00 84 00 }"                                    \
    " A6{ 06 06 67 81 0F 01 02 01 06 06 67 81 0F 01 02 04 } } "

/*
 * The MF (template 2.23.143.1.2.1), element 1: its PIN status template names PIN 1 and ADM 1;
 * the ICCID; EF.DIR with two records of 32 octets and the USIM's entry in the first; EF.ARR with
 * three records of 16 octets and rules in the first two. EF.PL and EF.UMPC are left out and made
 * as the template has them.
 */
#define PKG_MF_OPEN "B0{ A0{ 80 00 81 01 01 } 81 06 67 81 0F 01 02 01 "
#define PKG_MF_MF "A2{ A1{ C6 02 01 0A } } "
#define PKG_MF_ICCID "A4{ 83 0A 98 88 02 21 43 65 87 09 21 F3 } "
#define PKG_MF_DIR                                                                                                    \
    "A5{ A1{ 82 04 42 21 00 20 80 01 40 } 83 1A 61 18 4F 10 A0 00 00 00 87 10 02 FF FF FF FF 89 00 00 01 00"         \
    " 50 04 55 53 49 4D } "
#define PKG_MF_ARR                                                                                                    \
    "A6{ A1{ 82 04 42 21 00 10 80 01 30 } 83 10 80 01 01 90 00 80 01 02 A4 06 83 01 0A 95 01 08"                     \
    " 83 10 80 01 03 A4 06 83 01 01 95 01 08 FF FF FF FF FF } "
#define PKG_SMALL_MF PKG_MF_OPEN PKG_MF_MF PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR "} "

/* PUK 1 (clause 8.5.2), at the MF: element 2. */
#define PKG_SMALL_PUK "A3{ A0{ 80 00 81 01 02 } A1{ 30{ 80 01 01 81 08 31 32 33 34 35 36 37 38 } } } "
/* The MF's PIN codes (clause 8.5.1), element 3: PIN 1, unblocked by PUK 1, and ADM 1. */
#define PKG_PIN_MF_OPEN "A2{ A0{ 80 00 81 01 03 } A1{ A0{ "
#define PKG_PIN_1 "30{ 80 01 01 81 08 31 32 33 34 FF FF FF FF 82 01 01 } "
#define PKG_PIN_ADM1 "30{ 80 01 0A 81 08 35 35 35 35 35 35 35 35 } "
#define PKG_SMALL_PIN_MF PKG_PIN_MF_OPEN PKG_PIN_1 PKG_PIN_ADM1 "} } } "

/*
 * Generic file management (clause 8.3.5), element 4: a DF '7FF0' under the MF with the MF's
 * PINs, then in it a transparent EF '6F01' of 16 octets written at 0 and, after an offset of 4,
 * at 8, and a linear fixed EF '6F02' of two records of 8 octets with the first written.
 */
#define PKG_GFM_OPEN "A1{ A0{ 81 01 04 } A1{ 30{ "
#define PKG_GFM_DF "62{ 82 02 78 21 83 02 7F F0 8B 03 2F 06 01 C6 02 01 0A } "
#define PKG_GFM_EF1 "62{ 82 02 41 21 83 02 6F 01 8B 03 2F 06 01 80 01 10 } 81 04 01 02 03 04 02 01 04 81 02 AA BB "
#define PKG_GFM_EF2 "62{ 82 04 42 21 00 08 83 02 6F 02 8B 03 2F 06 01 80 01 10 } 81 08 11 22 33 44 55 66 77 88 "
#define PKG_GFM_CLOSE "} } } "
#define PKG_SMALL_GFM PKG_GFM_OPEN PKG_GFM_DF PKG_GFM_EF1 PKG_GFM_EF2 PKG_GFM_CLOSE

/*
 * The USIM (template 2.23.143.1.2.4), element 5: the ADF with the identifier '7FF1' for paths,
 * its name and a PIN status template with PIN 1, the local PIN '81' and ADM 1; EF.IMSI; EF.ARR
 * with two records; content for EF.UST, EF.SPN, EF.EST, EF.ACC and EF.ECC. The template's
 * optional files are left out and made as it has them.
 */
#define PKG_USIM_AID "A0 00 00 00 87 10 02 FF FF FF FF 89 00 00 01 00"
#define PKG_USIM_OPEN "B3{ A0{ 80 00 81 01 05 } 81 06 67 81 0F 01 02 04 "
#define PKG_USIM_ADF "A2{ A1{ 83 02 7F F1 84 10 " PKG_USIM_AID " C6 03 01 81 0A } } "
#define PKG_USIM_IMSI "A3{ 83 09 08 09 10 10 00 00 00 00 10 } "
#define PKG_USIM_ARR "A4{ A1{ 82 04 42 21 00 10 80 01 20 } 83 10 80 01 01 90 00 80 01 02 A4 06 83 01 0A 95 01 08 } "
#define PKG_USIM_UST "A8{ 83 0E 02 00 00 00 00 00 00 00 00 00 00 00 00 00 } "
#define PKG_USIM_REST "AD{ 83 05 00 54 45 53 54 } AE{ 83 01 00 } B2{ 83 02 00 01 } B6{ 83 04 11 F2 FF 00 } "
#define PKG_SMALL_USIM PKG_USIM_OPEN PKG_USIM_ADF PKG_USIM_IMSI PKG_USIM_ARR PKG_USIM_UST PKG_USIM_REST "} "

/* The USIM's PIN codes, element 6: the local PIN '81', unblocked by PUK 1. */
#define PKG_PIN_USIM_OPEN "A2{ A0{ 80 00 81 01 06 } A1{ A0{ "
#define PKG_PIN_LOCAL "30{ 80 02 00 81 81 08 31 32 33 34 FF FF FF FF 82 01 01 } "
#define PKG_SMALL_PIN_USIM PKG_PIN_USIM_OPEN PKG_PIN_LOCAL "} } } "

/* The USIM's authentication (clause 8.4.2), element 7: Milenage with the profile's limit on authentications. */
#define PKG_MILENAGE_K "46 5B 5C E8 B1 99 B4 9F AA 5F 0A 2E E2 38 A6 BC"
#define PKG_MILENAGE_OPC "CD 63 CB 71 95 4A 9F 4E 48 A5 99 4E 37 A0 2B AF"
#define PKG_AKA_OPEN "A4{ A0{ 80 00 81 01 07 } A1{ "
#define PKG_AKA_MILENAGE "A1{ 80 01 01 81 01 01 82 10 " PKG_MILENAGE_K " 83 10 " PKG_MILENAGE_OPC " 86 03 01 00 00 } "
#define PKG_AKA_CLOSE "} } "
#define PKG_SMALL_AKA PKG_AKA_OPEN PKG_AKA_MILENAGE PKG_AKA_CLOSE

/* The end, element 8 (clause 8.10). */
#define PKG_SMALL_END "AA{ A0{ 80 00 81 01 08 } } "

#define PKG_SMALL                                                                                                     \
    PKG_SMALL_HEADER PKG_SMALL_MF PKG_SMALL_PUK PKG_SMALL_PIN_MF PKG_SMALL_GFM PKG_SMALL_USIM PKG_SMALL_PIN_USIM      \
        PKG_SMALL_AKA PKG_SMALL_END

/* What the small profile makes: 6 files of the MF, 3 of generic file management, 24 of the USIM. */
#define PKG_SMALL_FILES 33u
#define PKG_SMALL_PINS 4u    /* PIN 1, ADM 1 and the local PIN, PUK 1 */
#define PKG_SMALL_OBJECTS 3u /* Milenage, its sequence numbers, and the limit on authentications */

#endif
