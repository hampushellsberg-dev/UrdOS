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
 * UrdOS tests: the LPAe's activation and declaration (core/src/lpae.c; GSMA SGP.22 v2.7 clause 5.7.1) and the reading of
 * 'BF42' by the Device's declarations (SGP.32 v1.3 clauses 3.8.2 and 3.8.4). The octets are asn1tools'
 * (tools/vectors/lpae.py, tests/vectors/lpae.inc).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/isdr.h"
#include "urdos/lpae.h"

#include "vectors/lpae.inc"

/* Called by tests/test_main.c. */
void test_lpae(void);

#define ISD_R "A0000005591010FFFFFFFF8900000100"

static const char *lpae_answer(unsigned value)
{
    unsigned i;

    for (i = 0u; i < VEC_LPAE_ANSWERS_COUNT; i++) {
        if (VEC_LPAE_ANSWERS[i].value == value) {
            return VEC_LPAE_ANSWERS[i].hex;
        }
    }
    CHECK(false);
    return "";
}

/* The codec: each request of the module read to its mask; nothing, one octet, a cut head, an over-claiming length, the wrong tag. */
static void test_codec(void)
{
    static const char *const refused[] = { "", "BF", "BF42", "BF4205800207", "BF430480020780", "BF420481020780",
                                           "BF420480020781", "BF42028000", "BF4200" };
    uint8_t request[16];
    uint8_t buffer[16];
    uint8_t expected[16];
    unsigned i;

    for (i = 0u; i < VEC_LPAE_REQUESTS_COUNT; i++) {
        size_t n = hex_bytes(VEC_LPAE_REQUESTS[i].hex, request, sizeof(request));
        uint8_t options = 0xFFu;

        CHECK(urdos_lpae_decode(request, n, &options));
        CHECK_EQ_U(options, VEC_LPAE_REQUESTS[i].mask);
    }
    for (i = 0u; i < sizeof(refused) / sizeof(refused[0]); i++) {
        size_t n = hex_bytes(refused[i], request, sizeof(request));
        uint8_t options = 0xFFu;

        if (urdos_lpae_decode(request, n, &options) || options != 0u) {
            CHECK(false);
            printf("  LpaeActivationRequest %s read\n", refused[i]);
        }
    }
    {
        /* A bit beyond the two named ones ('BF42 04 80 02 05 20': bit 2) is no option of the type: asked, so never supported. */
        size_t n = hex_bytes("BF420480020520", request, sizeof(request));
        uint8_t options = 0u;

        CHECK(urdos_lpae_decode(request, n, &options));
        CHECK((options & 0x80u) != 0u && (options & (URDOS_LPAE_CAT | URDOS_LPAE_SCWS)) == 0u);
    }
    CHECK(!urdos_lpae_decode(NULL, 0u, &(uint8_t){ 0u }));
    for (i = 0u; i < VEC_LPAE_ANSWERS_COUNT; i++) {
        size_t n = hex_bytes(VEC_LPAE_ANSWERS[i].hex, expected, sizeof(expected));
        const uint8_t *data;
        size_t len = 0u;
        urdos_der_out w;

        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        urdos_lpae_encode(&w, (uint8_t)VEC_LPAE_ANSWERS[i].value);
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == n && memcmp(data, expected, n) == 0);
    }
    {
        urdos_der_out w;

        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        urdos_lpae_encode(&w, 2u);
        CHECK(!w.ok);
    }
    /*
     * lpaeSupport: nothing while no option is built; the form it will take, the universal BIT STRING after svn, is the
     * module's (VEC_E0_CAT against VEC_E0_PLAIN).
     */
    {
        urdos_der_out w;
        size_t len = 0u;
        size_t n = hex_bytes(VEC_E0_CAT, expected, sizeof(expected));
        const uint8_t *data;

        fresh_on(TEST_ON_SLICE_PAGE, 0u);
        CHECK_EQ_U(urdos_lpae_support(&card), 0u);
        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        urdos_lpae_support_encode(&w, &card);
        CHECK(urdos_der_out_data(&w, &len) != NULL && len == 0u);
        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        urdos_der_out_bits_mask(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 3u), URDOS_LPAE_CAT);
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == 4u && n == 11u && memcmp(data, &expected[7], 4u) == 0);
    }
}

/* Which document a 'BF42' is, by what the Device declared: SGP.22's for '83' without the IPAd, SGP.32's otherwise. */
static void test_reading(void)
{
    static const struct {
        const char *capability;
        bool sgp22;
    } cases[] = {
        { NULL, false },                                 /* no TERMINAL CAPABILITY: nothing declared */
        { "80AA000005A903830107", true },                /* LUId, LPDd, LDSd */
        { "80AA000005A903830101", true },                /* LUId alone */
        { "80AA000005A903840101", false },               /* the IPAd */
        { "80AA000005A903840100", false },               /* '84' without the IPAd: nothing of '83' either */
        { "80AA000008A906830107840101", false },         /* both */
    };
    unsigned i;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        fresh_on(TEST_ON_SLICE_PAGE, 0u);
        if (cases[i].capability != NULL) {
            CHECK_EQ_U(run_hex(cases[i].capability), 0x9000u);
        }
        CHECK(urdos_lpae_request_is_sgp22(&card) == cases[i].sgp22);
    }
}

/* Through the card: an SGP.22 Device asking for the LPAe gets notSupported, the IPAe untouched; every option the same. */
static void test_activation(void)
{
    unsigned i;
    char text[64];

    for (i = 0u; i < VEC_LPAE_REQUESTS_COUNT; i++) {
        size_t n = strlen(VEC_LPAE_REQUESTS[i].hex) / 2u;

        fresh_on(TEST_ON_SLICE_PAGE, 0u);
        CHECK_EQ_U(run_hex("80AA000005A903830107"), 0x9000u);
        CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
        CHECK_EQ_U(run_hex("01A4040010" ISD_R) & 0xFF00u, 0x6100u);
        (void)snprintf(text, sizeof(text), "81E29100%02X%s", (unsigned)n, VEC_LPAE_REQUESTS[i].hex);
        CHECK_EQ_U(run_hex(text), 0x6106u);
        CHECK_EQ_U(run_hex("01C0000006"), 0x9000u);
        CHECK(data_is(lpae_answer(URDOS_LPAE_NOT_SUPPORTED)));
        CHECK(!card.ipae.requested);
        CHECK(!urdos_lpae_active(&card, URDOS_LPAE_CAT) && !urdos_lpae_active(&card, URDOS_LPAE_SCWS));
    }
    /* A request that does not read: '6A 80'. */
    CHECK_EQ_U(run_hex("81E2910005BF42028000"), 0x6A80u);
    /* A new card session forgets an activation. */
    card.lpae_active = URDOS_LPAE_CAT;
    CHECK(power_cycle());
    CHECK(!urdos_lpae_active(&card, URDOS_LPAE_CAT));
    printf("LpaeActivation: 'BF42' of an SGP.22 Device answered notSupported for each of %u option sets, the IPAe untouched\n",
           VEC_LPAE_REQUESTS_COUNT);
}

void test_lpae(void)
{
    test_codec();
    test_reading();
    test_activation();
    CHECK(power_cycle());
}
