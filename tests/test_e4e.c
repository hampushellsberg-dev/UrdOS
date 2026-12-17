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
 * UrdOS tests: the LPAe with its LUIe using E4E (core/src/e4e.c; GSMA SGP.22 v3.1 clause 5.11.3). The requests and the
 * responses are asn1tools' on pySim's v3 module (tools/vectors/enterprise.py, tests/vectors/e4e.inc). The card is
 * tests/test_psmo.c's: the image's profile enabled in slot 0 (TEST_ICCID), the second disabled in slot 2.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/der_out.h"
#include "urdos/e4e.h"
#include "urdos/es10_profile.h"
#include "urdos/platform.h"

#include "vectors/e4e.inc"

/* Called by tests/test_main.c. */
void test_e4e(void);

#define SLOT_2 TEST_SLOT_SECOND
/* TERMINAL CAPABILITY '83' 40: "LUIe using E4E supported" alone ("SHALL NOT set bits 1 to 6"); and '83' 07, an LPAd. */
#define DECLARE_E4E "80AA000005A903830140"
#define DECLARE_LPAD "80AA000005A903830107"

static const uint8_t ICCID_1[URDOS_PROFILE_ICCID_LEN] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0xF3 };
static const uint8_t ICCID_2[URDOS_PROFILE_ICCID_LEN] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x31, 0xF1 };

static const char *request_of(const char *name)
{
    unsigned i;

    for (i = 0u; i < VEC_E4E_REQUESTS_COUNT; i++) {
        if (strcmp(VEC_E4E_REQUESTS[i].name, name) == 0) {
            return VEC_E4E_REQUESTS[i].hex;
        }
    }
    CHECK(false);
    printf("  no request %s\n", name);
    return "";
}

static uint8_t state_of(uint16_t slot)
{
    urdos_profile_about about;

    return urdos_platform_profile_about(test_card_platform(), slot, &about) ? about.state : 0u;
}

static void drain(void);

/* The card with a Device of `declare` and the maximal TERMINAL PROFILE (byte 35 b4: REFRESH "Application Update"). */
static void card_with(const char *declare, const char *profile)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(card.platform != NULL);
    CHECK_EQ_U(run_hex(declare), 0x9000u);
    CHECK_EQ_U(run_hex(profile), 0x9000u);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_describe(test_card_platform(), 0u, ICCID_1, URDOS_ES10_CLASS_OPERATIONAL, 0u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_profile_describe(test_card_platform(), SLOT_2, ICCID_2, URDOS_ES10_CLASS_OPERATIONAL, 0u), URDOS_PLATFORM_OK);
    test_work_ends();
    drain();
}

/* ENVELOPE with an E4ERequest as asn1tools writes it, 'E4' L and the alternative: the status word. */
static unsigned envelope(const char *request_hex)
{
    static char text[2 * 255 + 32];
    uint8_t request[255];
    size_t n = hex_bytes(request_hex, request, sizeof(request));
    int w = snprintf(text, sizeof(text), "80C20000%02X", (unsigned)n);
    size_t i;

    for (i = 0u; i < n && w > 0; i++) {
        w += snprintf(text + w, sizeof(text) - (size_t)w, "%02X", request[i]);
    }
    return run_hex(text);
}

/* FETCH of the command '91 XX' announced, and its TERMINAL RESPONSE "performed successfully". */
static bool fetched(unsigned sw, uint8_t *command, size_t cap, size_t *len)
{
    char text[64];

    if ((sw & 0xFF00u) != 0x9100u) {
        return false;
    }
    (void)snprintf(text, sizeof(text), "80120000%02X", sw & 0xFFu);
    /* out holds the status word behind the command: the command is what comes before it. */
    if (run_hex(text) != 0x9000u || out_len < 2u || out_len - 2u > cap) {
        return false;
    }
    memcpy(command, out, out_len - 2u);
    *len = out_len - 2u;
    return true;
}

static void answer(const uint8_t *command)
{
    char text[64];

    /* Command details as they came ('81 03' number type qualifier at octets 2 or 3 of the command). */
    size_t at = (command[1] == 0x81u) ? 3u : 2u;

    (void)snprintf(text, sizeof(text), "801400000C8103%02X%02X%02X82028281830100", command[at + 2u], command[at + 3u], command[at + 4u]);
    CHECK_EQ_U(run_hex(text), 0x9000u);
}

/* What the runtime issues of its own after a TERMINAL PROFILE (menu, event list, polling): fetched and answered, at most 8. */
static void drain(void)
{
    uint8_t command[256];
    size_t len = 0u;
    unsigned k;

    for (k = 0u; k < 8u; k++) {
        unsigned sw = run_hex("80F2000C00");

        if (!fetched(sw, command, sizeof(command), &len)) {
            return;
        }
        answer(command);
    }
    CHECK(false);
}

static void dump(const char *what, unsigned sw, const uint8_t *command, size_t len)
{
    size_t i;

    printf("  %s: status %04X, command", what, sw);
    for (i = 0u; i < len && i < 64u; i++) {
        printf(" %02X", command[i]);
    }
    printf("\n");
}

/*
 * The E4EResponse of a REFRESH "Application Update": its octets into `e4e`. The command: Command details '01' '0A', Device
 * identities UICC to terminal, the ISD-R's AID, the Application specific refresh data '3B'.
 */
static size_t refresh_response(const uint8_t *command, size_t len, uint8_t *e4e, size_t cap)
{
    static const uint8_t isd_r[16] = { 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x01, 0x00 };
    size_t at = (command[1] == 0x81u) ? 3u : 2u;
    size_t n;

    if (len < at + 9u + 18u + 2u || command[0] != 0xD0u || command[at] != 0x81u || command[at + 3u] != 0x01u || command[at + 4u] != 0x0Au ||
        command[at + 5u] != 0x82u || command[at + 7u] != 0x81u || command[at + 8u] != 0x82u) {
        return 0u;
    }
    at += 9u;
    if (command[at] != 0xAFu || command[at + 1u] != 16u || memcmp(&command[at + 2u], isd_r, 16u) != 0) {
        return 0u;
    }
    at += 18u;
    if (command[at] != 0x3Bu) {
        return 0u;
    }
    n = command[at + 1u];
    at += 2u;
    if (n == 0x81u) {
        n = command[at];
        at++;
    }
    if (at + n != len || n > cap) {
        return 0u;
    }
    memcpy(e4e, &command[at], n);
    return n;
}

/* The response a function gets: the E4EResponse with its result code alone, or with listProfilesResponse. */
static unsigned result_of(const uint8_t *e4e, size_t len)
{
    urdos_der_item whole;
    urdos_der_item item;
    urdos_der_walk w;
    int64_t value = -1;

    if (urdos_der_in_whole(e4e, len, URDOS_DER_TAG(0xE0u, 4u), &whole) != URDOS_DER_FITS) {
        return 0xFFFFu;
    }
    urdos_der_walk_begin(&w, whole.value, whole.length);
    if (!urdos_der_walk_take(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), &item) ||
        urdos_der_in_integer(item.value, item.length, &value) != URDOS_DER_INTEGER_VALUE) {
        return 0xFFFFu;
    }
    return (unsigned)value;
}

/* The codec: every request of the module read as its function; values that are no E4ERequest refused. */
static void test_codec(void)
{
    static const char *const refused[] = {
        "",                               /* nothing */
        "820100",                         /* listProfiles with content */
        "A300",                           /* enableProfile without its ICCID */
        "A30B5A09988802214365870931",     /* an ICCID of nine octets */
        "8703313233",                     /* changeConfirmationPin of three characters */
        "88020000",                       /* a BOOLEAN of two octets */
        "AC00",                           /* an alternative [12] the type does not have */
        "A000",                           /* startDownload without its activationCode */
        "A5115A0A988802214365870931F18103313233", /* deleteProfile with a pinCode of three characters */
        "82008B00",                       /* two alternatives */
        "A2 00",                          /* listProfiles constructed */
        "0100",                           /* SGP.02's first octets */
    };
    uint8_t value[255];
    unsigned i;

    for (i = 0u; i < VEC_E4E_REQUESTS_COUNT; i++) {
        urdos_e4e_request r;
        size_t n = hex_bytes(VEC_E4E_REQUESTS[i].hex, value, sizeof(value));

        /* asn1tools writes the whole 'E4' CHOICE: the ENVELOPE's value is what follows 'E4' L. */
        CHECK(n >= 2u && value[0] == 0xE4u && value[1] == n - 2u);
        if (!urdos_e4e_decode(&value[2], n - 2u, &r) || r.function != VEC_E4E_REQUESTS[i].function) {
            CHECK(false);
            printf("  E4ERequest %s not read as function %u\n", VEC_E4E_REQUESTS[i].name, VEC_E4E_REQUESTS[i].function);
        }
    }
    for (i = 0u; i < sizeof(refused) / sizeof(refused[0]); i++) {
        urdos_e4e_request r;
        size_t n = hex_bytes(refused[i], value, sizeof(value));

        if (urdos_e4e_decode(value, n, &r)) {
            CHECK(false);
            printf("  E4ERequest %s read\n", refused[i]);
        }
    }
    printf("E4ERequest: %u requests of the module read, %u refused\n", (unsigned)VEC_E4E_REQUESTS_COUNT, (unsigned)(sizeof(refused) / sizeof(refused[0])));
}

/* E4EResponse: each result code alone and the list as asn1tools writes them; the tables against the module and Table 56a. */
static void e4e_tables(void)
{
    static const unsigned codes[] = {
#define ROW(value, name) (value),
        URDOS_E4E_RESULTS(ROW)
#undef ROW
    };
    /* Table 56a's third column, a second time (pages 383 and 384): the response of each function in a later command. */
    static const unsigned later[12] = { 0u, 5u, 3u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 4u, 0xFFu, 0xFFu };
    static const unsigned table[] = {
#define ROW(number, name, at_once, later_one, built) (later_one),
        URDOS_E4E_FUNCTIONS(ROW)
#undef ROW
    };
    static const unsigned numbers[] = {
#define ROW(number, name, at_once, later_one, built) (number),
        URDOS_E4E_FUNCTIONS(ROW)
#undef ROW
    };
    uint8_t want[255];
    uint8_t got[255];
    unsigned i;

    CHECK_EQ_U(sizeof(codes) / sizeof(codes[0]), VEC_E4E_RESULT_CODES_COUNT);
    for (i = 0u; i < VEC_E4E_RESULT_CODES_COUNT && i < sizeof(codes) / sizeof(codes[0]); i++) {
        CHECK_EQ_U(codes[i], VEC_E4E_RESULT_CODES[i]);
    }
    CHECK_EQ_U(sizeof(table) / sizeof(table[0]), 12u);
    for (i = 0u; i < 12u; i++) {
        CHECK_EQ_U(numbers[i], i);
        CHECK_EQ_U(table[i], later[i]);
    }
    for (i = 0u; i < VEC_E4E_RESPONSES_COUNT; i++) {
        size_t n = hex_bytes(VEC_E4E_RESPONSES[i].hex, want, sizeof(want));
        size_t m;

        if (VEC_E4E_RESPONSES[i].response == URDOS_E4E_NO_RESPONSE) {
            m = urdos_e4e_encode((uint8_t)VEC_E4E_RESPONSES[i].result, URDOS_E4E_NO_RESPONSE, NULL, 0u, got, sizeof(got));
        } else {
            /* The list's entries: what follows 'A3' L in the vector ('E4' L '80 01 00' 'A1' L 'A3' L, lengths of one octet here). */
            size_t at = 2u + 3u + 2u;

            CHECK(n >= at + 2u && want[at] == 0xA3u);
            m = urdos_e4e_encode((uint8_t)VEC_E4E_RESPONSES[i].result, (uint8_t)VEC_E4E_RESPONSES[i].response, &want[at + 2u], n - at - 2u, got,
                                 sizeof(got));
        }
        if (m != n || memcmp(got, want, n) != 0) {
            CHECK(false);
            printf("  E4EResponse %s not written as asn1tools writes it\n", VEC_E4E_RESPONSES[i].hex);
        }
    }
    /* A code the type does not have, and a resultData alternative that is none, are refused. */
    CHECK_EQ_U(urdos_e4e_encode(14u, URDOS_E4E_NO_RESPONSE, NULL, 0u, got, sizeof(got)), 0u);
    CHECK_EQ_U(urdos_e4e_encode(0u, 2u, NULL, 0u, got, sizeof(got)), 0u);
    CHECK_EQ_U(urdos_e4e_encode(0u, URDOS_E4E_NO_RESPONSE, NULL, 0u, got, 4u), 0u);
    printf("E4EResponse: %u written as asn1tools writes them; E4EResultCode 15 of 15, Table 56a 12 of 12\n", (unsigned)VEC_E4E_RESPONSES_COUNT);
}

/* Through the ENVELOPE: which Device and which value is E4E's, and each built function's answer. */
static void test_envelope(void)
{
    uint8_t command[256];
    uint8_t e4e[256];
    size_t len = 0u;
    size_t n;
    unsigned sw;

    /* An LPAd's Device: 'E4' is not E4E's, and answered as the tag's row has it. */
    card_with(DECLARE_LPAD, TEST_MAXIMAL_PROFILE);
    CHECK(!urdos_e4e_active(&card));
    CHECK_EQ_U(envelope(request_of("LIST_PROFILES")), 0x6A81u);
    /* An E4E Device whose TERMINAL PROFILE has no REFRESH "Application Update": not taken either. */
    card_with(DECLARE_E4E, "8010000022" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" "20");
    CHECK(!urdos_e4e_active(&card));
    CHECK_EQ_U(envelope(request_of("LIST_PROFILES")), 0x6A81u);
    card_with(DECLARE_E4E, TEST_MAXIMAL_PROFILE);
    CHECK(urdos_e4e_active(&card));
    /* SGP.02's 'E4' ("the first byte of the value part ... '00' to '03'") and a value that is no E4ERequest: not E4E's. */
    CHECK_EQ_U(run_hex("80C2000004E4020100"), 0x6A81u);
    CHECK_EQ_U(run_hex("80C2000004E402AC00"), 0x6A81u);

    /* listProfiles: '90 00', then the list in REFRESH "Application Update", both profiles in the slots' order. */
    sw = envelope(request_of("LIST_PROFILES"));
    CHECK(fetched(sw, command, sizeof(command), &len));
    n = refresh_response(command, len, e4e, sizeof(e4e));
    if (!(n > 0u && result_of(e4e, n) == URDOS_E4E_SUCCESS)) {
        CHECK(false);
        dump("listProfiles", sw, command, len);
    }
    {
        static const uint8_t iccid_1[10] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0xF3 };
        static const uint8_t iccid_2[10] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x31, 0xF1 };
        size_t k;
        size_t first = 0u;
        size_t second = 0u;

        for (k = 0u; k + 12u <= n; k++) {
            if (e4e[k] == 0x5Au && e4e[k + 1u] == 10u && memcmp(&e4e[k + 2u], iccid_1, 10u) == 0 && first == 0u) {
                first = k;
            }
            if (e4e[k] == 0x5Au && e4e[k + 1u] == 10u && memcmp(&e4e[k + 2u], iccid_2, 10u) == 0 && second == 0u) {
                second = k;
            }
        }
        CHECK(first > 0u && second > first);
        /* profileState '9F70' 01 enabled behind the first ICCID, 00 disabled behind the second. */
        CHECK(e4e[first + 12u] == 0x9Fu && e4e[first + 13u] == 0x70u && e4e[first + 15u] == 0x01u);
        CHECK(e4e[second + 12u] == 0x9Fu && e4e[second + 13u] == 0x70u && e4e[second + 15u] == 0x00u);
    }
    /* The slot is taken until the terminal answers: '93 00', and the terminal sends it again. */
    CHECK_EQ_U(envelope(request_of("LIST_PROFILES")), 0x9300u);
    answer(command);

    /* Each failure of a function without a response in Table 56a: its code alone. */
    {
        static const struct {
            const char *request;
            unsigned result;
        } failures[] = {
            { "ENABLE_PROFILE_NONE", URDOS_E4E_ERROR_PROFILE_REF },
            { "ENABLE_PROFILE_1", URDOS_E4E_ERROR_ALREADY_ENABLED },
            { "DISABLE_PROFILE_2", URDOS_E4E_ERROR_ALREADY_DISABLED },
            { "DELETE_PROFILE_1", URDOS_E4E_UNDEFINED_ERROR },
            { "CHANGE_CONFIRMATION_PIN", URDOS_E4E_ERROR_PIN },
            { "START_DOWNLOAD", URDOS_E4E_UNDEFINED_ERROR },
            { "CONFIRM_DOWNLOAD", URDOS_E4E_UNDEFINED_ERROR },
            { "SET_RPM_ALLOW", URDOS_E4E_UNDEFINED_ERROR },
            { "POLL_RPM_PACKAGE", URDOS_E4E_UNDEFINED_ERROR },
            { "CONFIRM_RPM_PACKAGE", URDOS_E4E_UNDEFINED_ERROR },
        };
        unsigned i;

        for (i = 0u; i < sizeof(failures) / sizeof(failures[0]); i++) {
            sw = envelope(request_of(failures[i].request));
            if (!fetched(sw, command, sizeof(command), &len) || (n = refresh_response(command, len, e4e, sizeof(e4e))) == 0u ||
                result_of(e4e, n) != failures[i].result) {
                CHECK(false);
                printf("  %s: not answered %u\n", failures[i].request, failures[i].result);
                dump(failures[i].request, sw, command, len);
                if ((sw & 0xFF00u) == 0x9100u) {
                    answer(command);
                }
                continue;
            }
            answer(command);
        }
    }
    /* cancelSession with nothing pending: '90 00' and no command. */
    CHECK_EQ_U(envelope(request_of("CANCEL_SESSION")), 0x9000u);

    /* enableProfile of the disabled profile: the ISD-R's EnableProfile with refreshFlag, so its REFRESH of the change follows. */
    sw = envelope(request_of("ENABLE_PROFILE_2"));
    CHECK(fetched(sw, command, sizeof(command), &len));
    CHECK(len > 7u && command[0] == 0xD0u && command[5] == 0x01u && (command[6] == 0x04u || command[6] == 0x09u));
    {
        uint16_t off = 0u;
        uint16_t on = 0u;

        CHECK(urdos_platform_marked(test_card_platform(), &off, &on) && off == 0u && on == SLOT_2);
    }
    answer(command);
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);

    /*
     * A terminal that offers "Application Update" but no REFRESH of its own kind (byte 3 b8): the enabling is marked and
     * waits for the reset (SGP.22 v2.7, a v2 peer); meanwhile a function that changes profiles is errorBusy, as the
     * ISD-R's dispatch answers '69 85'.
     */
    card_with(DECLARE_E4E, "80 10 00 00 27 FFFF7FFFFFFF1FFFFF03FEFFFF9FFFEFFFFF00000FFFFF0FFF03003F7FFFFFBFFF7F3FFF0F0001");
    CHECK_EQ_U(envelope(request_of("ENABLE_PROFILE_2")), 0x9000u);
    {
        uint16_t off = 0u;
        uint16_t on = 0u;

        CHECK(urdos_platform_marked(test_card_platform(), &off, &on) && on == SLOT_2);
    }
    sw = envelope(request_of("DELETE_PROFILE_2"));
    CHECK(fetched(sw, command, sizeof(command), &len) && (n = refresh_response(command, len, e4e, sizeof(e4e))) > 0u &&
          result_of(e4e, n) == URDOS_E4E_ERROR_BUSY);
    answer(command);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);

    /* disableProfile of the enabled profile, then enableProfile of it again with no profile enabled between. */
    card_with(DECLARE_E4E, TEST_MAXIMAL_PROFILE);
    sw = envelope(request_of("DISABLE_PROFILE_1"));
    CHECK(fetched(sw, command, sizeof(command), &len));
    CHECK(len > 7u && command[0] == 0xD0u && command[5] == 0x01u);
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(run_hex(DECLARE_E4E), 0x9000u);
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9000u);
    drain();
    sw = envelope(request_of("ENABLE_PROFILE_1"));
    if (!fetched(sw, command, sizeof(command), &len) || command[5] != 0x01u || (command[6] != 0x04u && command[6] != 0x09u)) {
        CHECK(false);
        printf("  enableProfile with no profile enabled: no REFRESH of the change (status %04X)\n", sw);
    }
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);

    /* deleteProfile of the disabled profile: gone, '90 00' and no command. */
    card_with(DECLARE_E4E, TEST_MAXIMAL_PROFILE);
    CHECK_EQ_U(envelope(request_of("DELETE_PROFILE_2")), 0x9000u);
    CHECK_EQ_U(state_of(SLOT_2), 0u);
    /* euiccMemReset: the operational profiles deleted, the enabled one with them, and the ISD-R's REFRESH "UICC Reset". */
    sw = envelope(request_of("EUICC_MEM_RESET"));
    CHECK(fetched(sw, command, sizeof(command), &len));
    CHECK(len > 7u && command[0] == 0xD0u && command[5] == 0x01u && command[6] == 0x04u);
    CHECK_EQ_U(state_of(0u), 0u);
    printf("ENVELOPE (E4E): listProfiles in REFRESH \"Application Update\", 10 failures with their codes, enable, delete, memory reset\n");
}

void test_e4e(void)
{
    test_codec();
    e4e_tables();
    test_envelope();
}
