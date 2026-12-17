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
 * UrdOS tests: USAT Application Pairing. TS 31.102 v19.5 clauses 4.2.100 to 4.2.102 and 5.4.13, TS
 * 33.187 v19 clause 8.1: PROVIDE LOCAL INFORMATION (IMEI) first after TERMINAL PROFILE, EF IAL's ranges,
 * EF IPS and EF IPD written, AUTHENTICATE '69 85' until the pairing succeeded. The IMEIs are coded here
 * from their digits, as TS 24.008's Mobile Identity value part has them (digit 1 and the odd flag and
 * type '010' in octet 1, then two digits an octet, the lower first), with nothing of the card's code.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "naa_image.h"
#include "support.h"
#include "urdos/usat_pairing.h"

#define USIM "A0000000871002FF49FF0589"
#define AUTHENTICATE_3G "00 88 00 81 22 10 23553cbe9637a89d218ae64dae47bf35 10 00000000000000000000000000000000"

static const urdos_toolkit_application *const pairing_apps[] = { &urdos_usat_pairing_application, NULL };

static void imei_of(const char *digits, uint8_t imei[8])
{
    uint8_t d[15];

    for (size_t i = 0; i < 15u; i++) {
        d[i] = (uint8_t)(digits[i] - '0');
    }
    imei[0] = (uint8_t)(((unsigned)d[0] << 4) | 0x08u | 0x02u);
    for (size_t k = 1; k < 8u; k++) {
        imei[k] = (uint8_t)(((unsigned)d[2u * k] << 4) | d[2u * k - 1u]);
    }
}

static void hex_of(const uint8_t *bytes, size_t n, char *text)
{
    for (size_t i = 0; i < n; i++) {
        (void)snprintf(&text[2u * i], 3u, "%02X", bytes[i]);
    }
}

/* An EF IAL record of one IMEI range, as hex: '80 10' [lower][higher]. */
static void range(const char *lower, const char *higher, char text[40])
{
    uint8_t value[16];

    imei_of(lower, value);
    imei_of(higher, &value[8]);
    text[0] = '8';
    text[1] = '0';
    text[2] = '1';
    text[3] = '0';
    hex_of(value, 16u, &text[4]);
}

static char ranges[3][40];
static urdos_features features;

/* An image with the pairing's files, EF UST with service 102 (byte 13 b6) when `service`, and the function when `function`. */
static void start(bool service, bool function)
{
    naa_spec_default();
    naa_spec.options = NAA_IMAGE_PAIRING;
    naa_spec.ust = service ? "0000000420000000000000002000000000000000" : "0000000420000000000000000000000000000000";
    range("490154203237510", "490154203237519", ranges[0]);
    range("352099001761480", "352099001761489", ranges[1]);
    naa_spec.ial[0] = ranges[0];
    naa_spec.ial[1] = NULL;
    naa_spec.ial[2] = ranges[1];
    features = naa_features((uint16_t)(function ? (URDOS_FUNCTIONS_BUILT | URDOS_FUNCTION_USAT_PAIRING) : (URDOS_FUNCTIONS_BUILT & ~URDOS_FUNCTION_USAT_PAIRING)));
    naa_fresh(&features);
    urdos_toolkit_applications = pairing_apps;
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
}

static size_t octets(const char *hex)
{
    size_t digits = 0u;

    for (; *hex != '\0'; hex++) {
        digits += (*hex != ' ') ? 1u : 0u;
    }
    return digits / 2u;
}

/* TERMINAL PROFILE, FETCH of what it announces, and its TERMINAL RESPONSE with `result` and `objects` (hex). */
static void pair(const char *result, const char *objects)
{
    char text[200];
    unsigned sw = run_hex("80 10 00 00 04 FF FF FF FF");
    size_t len;

    CHECK_EQ_U(sw & 0xFF00u, 0x9100u);
    (void)snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
    CHECK_EQ_U(run_hex(text), 0x9000);
    /* "the first proactive command shall be PROVIDE LOCAL INFORMATION with IMEI": type '26', qualifier '01'. */
    CHECK(out_len >= 2u + 11u && out[0] == 0xD0u && out[2] == 0x81u && out[3] == 0x03u && out[5] == 0x26u && out[6] == 0x01u);
    len = 5u + 4u + octets(result) + octets(objects);
    (void)snprintf(text, sizeof(text), "80 14 00 00 %02X 81 03 %02X 26 01 82 02 82 81 %s %s", (unsigned)len, out[4], result, objects);
    CHECK_EQ_U(run_hex(text), 0x9000);
}

static bool ips_is(const char *hex)
{
    uint8_t want[4];
    uint8_t have[4];

    return hex_bytes(hex, want, 4u) == 4u && urdos_fs_read_record(&ref_fs, naa_tree.ips, 1u, have) && memcmp(want, have, 4u) == 0;
}

static bool ipd_is(uint8_t record, const char *digits)
{
    uint8_t want[10] = { 0x80u, 0x08u };
    uint8_t have[10];

    imei_of(digits, &want[2]);
    return urdos_fs_read_record(&ref_fs, naa_tree.ipd, record, have) && memcmp(want, have, sizeof(want)) == 0;
}

static unsigned authenticate(void)
{
    return run_hex(AUTHENTICATE_3G);
}

static void test_ranges(void)
{
    static const struct {
        const char *imei;
        bool allowed;
    } cases[] = {
        { "490154203237518", true },  { "490154203237510", true }, { "490154203237519", true },
        { "490154203237500", false }, { "490154203237609", false }, { "352099001761483", true },
        { "352099001761470", false }, { "999999999999999", false }, { "000000000000000", false },
    };
    uint8_t imei[8];

    start(true, true);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        imei_of(cases[i].imei, imei);
        CHECK(urdos_usat_pairing_allowed(&ref_fs, naa_tree.ial, imei) == cases[i].allowed);
    }
    /* "For an IMEI, the Check Digit is not considered": a range of one IMEI takes it with any fifteenth digit. */
    {
        char one[40];
        uint8_t record[18];

        range("490154203237518", "490154203237518", one);
        CHECK_EQ_U(hex_bytes(one, record, sizeof(record)), 18u);
        CHECK(urdos_fs_write_record(&ref_fs, naa_tree.ial, 1u, record));
        imei_of("490154203237511", imei);
        CHECK(urdos_usat_pairing_allowed(&ref_fs, naa_tree.ial, imei));
        imei_of("490154203237528", imei);
        CHECK(!urdos_usat_pairing_allowed(&ref_fs, naa_tree.ial, imei));
        /* An IMEISV range ('81') and a range of another length are passed over. */
        record[0] = 0x81u;
        CHECK(urdos_fs_write_record(&ref_fs, naa_tree.ial, 1u, record));
        imei_of("490154203237518", imei);
        CHECK(!urdos_usat_pairing_allowed(&ref_fs, naa_tree.ial, imei));
        record[0] = 0x80u;
        record[1] = 0x0Fu;
        CHECK(urdos_fs_write_record(&ref_fs, naa_tree.ial, 1u, record));
        CHECK(!urdos_usat_pairing_allowed(&ref_fs, naa_tree.ial, imei));
    }
    /* No EF IAL, or one that is not linear fixed. */
    CHECK(!urdos_usat_pairing_allowed(&ref_fs, URDOS_NODE_NONE, imei));
    CHECK(!urdos_usat_pairing_allowed(&ref_fs, naa_tree.ust, imei));
}

static void test_procedure(void)
{
    uint8_t imei[8];
    char object[40];

    /* Paired: AUTHENTICATE '69 85' before, its own answer after; EF IPS "OK" with the link to record 1 of EF IPD. */
    start(true, true);
    CHECK_EQ_U(authenticate(), 0x6985);
    imei_of("490154203237518", imei);
    (void)snprintf(object, sizeof(object), "14 08 ");
    hex_of(imei, 8u, &object[6]);
    pair("83 01 00", object);
    CHECK(authenticate() != 0x6985u);
    CHECK(ips_is("4F 4B 01 FF"));
    CHECK(ipd_is(1u, "490154203237518"));
    /* A new card session pairs anew: "immediately after TERMINAL PROFILE". */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(authenticate(), 0x6985);
    /* The same IMEI keeps its record of EF IPD; EF IPS takes a record more (cyclic: the newest is record 1). */
    pair("83 01 00", object);
    CHECK(authenticate() != 0x6985u);
    CHECK(ipd_is(1u, "490154203237518"));
    {
        uint8_t second[4];

        CHECK(urdos_fs_read_record(&ref_fs, naa_tree.ips, 2u, second));
        CHECK(second[0] == 'O' && second[1] == 'K');
    }

    /* An IMEI outside EF IAL: "KO", the IMEI of the unauthorized ME in EF IPD, AUTHENTICATE '69 85'. */
    start(true, true);
    imei_of("352099001761499", imei);
    hex_of(imei, 8u, &object[6]);
    pair("83 01 00", object);
    CHECK_EQ_U(authenticate(), 0x6985);
    CHECK(ips_is("4B 4F 01 FF"));
    CHECK(ipd_is(1u, "352099001761499"));
    /* Another ME in the next card session: the first unused record of EF IPD, and EF IPS links to it. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    imei_of("490154203237518", imei);
    hex_of(imei, 8u, &object[6]);
    pair("83 01 00", object);
    CHECK(authenticate() != 0x6985u);
    CHECK(ips_is("4F 4B 02 FF"));
    CHECK(ipd_is(2u, "490154203237518") && ipd_is(1u, "352099001761499"));
    /* "ME has not provided any IMEI": no object, or a result other than success. */
    start(true, true);
    pair("83 01 00", "");
    CHECK_EQ_U(authenticate(), 0x6985);
    CHECK(ips_is("4B 4F FF FF"));
    start(true, true);
    imei_of("490154203237518", imei);
    hex_of(imei, 8u, &object[6]);
    pair("83 01 30", object);
    CHECK_EQ_U(authenticate(), 0x6985);
    /* An IMEI object of another length is none. */
    start(true, true);
    pair("83 01 00", "14 07 4A095124303257");
    CHECK_EQ_U(authenticate(), 0x6985);
    /*
     * A151: TS 102 223 v18.3 clause 6.10.8, "If a COMPREHENSION-TLV data object has a length longer than expected
     * ... the receiver shall ignore this extra information": an IMEI of nine octets is the IMEI of its first eight.
     */
    start(true, true);
    imei_of("490154203237518", imei);
    (void)snprintf(object, sizeof(object), "14 09 ");
    hex_of(imei, 8u, &object[6]);
    (void)snprintf(&object[22], sizeof(object) - 22u, "5A");
    pair("83 01 00", object);
    CHECK(authenticate() != 0x6985u);
    CHECK(ips_is("4F 4B 01 FF"));
    CHECK(ipd_is(1u, "490154203237518"));
    /* No terminal profile at all: no IMEI either. */
    start(true, true);
    CHECK_EQ_U(authenticate(), 0x6985);

    /* Without service 102 nothing is asked and nothing held back; without the function neither (the service is cleared at installation then). */
    start(false, true);
    CHECK_EQ_U(run_hex("80 10 00 00 04 FF FF FF FF"), 0x9000);
    CHECK(authenticate() != 0x6985u);
    start(true, false);
    CHECK_EQ_U(run_hex("80 10 00 00 04 FF FF FF FF"), 0x9000);
    CHECK(authenticate() != 0x6985u);
}

void test_usat_pairing(void)
{
    const urdos_toolkit_application *const *before = urdos_toolkit_applications;

    test_ranges();
    test_procedure();
    urdos_toolkit_applications = before;
}
