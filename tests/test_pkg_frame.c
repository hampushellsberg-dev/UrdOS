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
 * UrdOS tests: the frame of a profile package installation (core/src/pkg_install.c): the
 * profile header and what it is checked for (TCA eUICC Profile Package v3.4.1 clause 8.2.1),
 * the header of every element (clause 8.1.3), the end element (clause 8.10), the status list
 * and its coding (clause 8.11), and the transaction round it all.
 *
 * Packages are written here as text: hex octets, and a tag followed by braces for a value
 * whose length the test works out. Each is installed twice, whole and octet by octet, and both
 * have to end the same.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "pkg_text.h"
#include "support.h"
#include "urdos/package.h"

/* ---- packages as text (pkg_text.h) ---- */

static uint8_t package[8192];
static size_t package_len;

/* ---- a file system that counts what the installation does with its transaction ---- */

static urdos_fs fs;
static unsigned begins, commits, aborts;
static bool begin_refused, commit_refused;

static bool counted_begin(void *ctx)
{
    (void)ctx;
    begins++;
    return !begin_refused;
}

static bool counted_commit(void *ctx)
{
    (void)ctx;
    commits++;
    return !commit_refused;
}

static void counted_abort(void *ctx)
{
    (void)ctx;
    aborts++;
}

static void empty_card(void)
{
    test_storage_reset(&test_store, TEST_STORAGE_SIZE);
    test_store.api.begin = NULL;
    test_store.api.commit = NULL;
    test_store.api.abort = NULL;
    CHECK_EQ_U(urdos_fs_format(&fs, &test_store.api, 16u, 4u, 4u), URDOS_FS_OK);
    test_store.api.begin = counted_begin;
    test_store.api.commit = counted_commit;
    test_store.api.abort = counted_abort;
    begins = commits = aborts = 0;
}

static urdos_install installation;
static urdos_install_report report;
static bool installed;
static uint8_t response[URDOS_INSTALL_RESPONSE_MAX];
static size_t response_len;

/*
 * The installation is given an applet runtime (never used by these packages, which
 * have no PE-Application; the header's eUICC-Mandatory-AIDs ask whether there is one).
 */
static bool with_runtime;
static uint8_t runtime_stand_in[1];

static void run_in(size_t piece)
{
    size_t at = 0;
    bool goes_on = true;

    empty_card();
    urdos_install_begin(&installation, &fs);
    if (with_runtime) {
        installation.apps.rt = (urdos_applet_rt *)(void *)runtime_stand_in;
    }
    CHECK_EQ_U(begins, 1);
    while (at < package_len && goes_on) {
        size_t take = (piece == 0u || piece > package_len - at) ? package_len - at : piece;

        goes_on = urdos_install_feed(&installation, &package[at], take);
        at += take;
    }
    if (!goes_on) {
        /* Given up: nothing more is taken, and the answer is there before the package has ended. */
        CHECK(!urdos_install_feed(&installation, package, 1));
        CHECK(urdos_install_result(&installation)->aborted);
    }
    installed = urdos_install_finish(&installation);
    /* Asking again changes nothing. */
    CHECK(urdos_install_finish(&installation) == installed);
    CHECK(!urdos_install_feed(&installation, package, 1));
    CHECK(installed == urdos_install_result(&installation)->installed);
    CHECK(installed != urdos_install_result(&installation)->aborted);
    /* One transaction: committed once when installed, given up once when not. */
    CHECK_EQ_U(commits, (installed || commit_refused) ? 1 : 0);
    CHECK_EQ_U(aborts, (installed || commit_refused || begin_refused) ? 0 : 1);
    response_len = urdos_install_response(&installation, response, sizeof(response));
    CHECK(response_len > 0u);
}

/* Install the package of the text, whole and octet by octet. */
static void install(const char *text)
{
    static urdos_install_report whole;
    static uint8_t whole_response[URDOS_INSTALL_RESPONSE_MAX];
    size_t whole_len;
    bool whole_installed;

    package_len = pkg_text(text, package, sizeof(package));
    CHECK(package_len > 0u);
    run_in(0);
    whole = *urdos_install_result(&installation);
    whole_installed = installed;
    whole_len = response_len;
    memcpy(whole_response, response, response_len);
    run_in(1);
    report = *urdos_install_result(&installation);
    CHECK(installed == whole_installed);
    CHECK(memcmp(&report, &whole, sizeof(report)) == 0);
    CHECK(response_len == whole_len && memcmp(response, whole_response, response_len) == 0);
}

/* The installation ended with this status as its last, and not installed unless it is ok. */
static void ended(unsigned status)
{
    CHECK(report.count > 0u);
    if (report.count == 0u) {
        return;
    }
    CHECK_EQ_U(report.status[report.count - 1u].status, status);
    CHECK(installed == (status == URDOS_PE_OK));
    CHECK(report.aborted == (status != URDOS_PE_OK));
    if (status == URDOS_PE_OK) {
        /* "the eUICC shall not indicate any identification of a PE", and there is no place to point at. */
        CHECK(!report.status[report.count - 1u].identified && !report.status[report.count - 1u].with_offset);
    } else {
        /* "In case the eUICC aborts the Profile installation, it shall return an offset." */
        CHECK(report.status[report.count - 1u].with_offset);
        CHECK(report.status[report.count - 1u].offset <= package_len);
    }
}

static bool response_is(const char *hex)
{
    uint8_t want[URDOS_INSTALL_RESPONSE_MAX];
    size_t want_len = hex_bytes(hex, want, sizeof(want));

    return want_len == response_len && memcmp(want, response, want_len) == 0;
}

/* A header with everything it has to have and nothing else; and the same with one more member, or one less. */
#define MAJOR "80{03}"
#define MINOR "81{04}"
#define ICCID "83{89882000000123456789}"
#define NO_SERVICES "A5{}"
#define NO_TEMPLATES "A6{}"
#define HEADER "A0{" MAJOR MINOR ICCID NO_SERVICES NO_TEMPLATES "}"
#define END "AA{ A0{ 80{} 81{1F} } }"

static void test_whole(void)
{
    /* The smallest package there is. */
    install(HEADER END);
    ended(URDOS_PE_OK);
    CHECK_EQ_U(report.count, 1);
    CHECK(response_is("30 07 A0 05 30 03 80 01 00"));
    /* An end element that is not mandated ends a package as well. */
    install(HEADER "AA{ A0{ 81{00} } }");
    ended(URDOS_PE_OK);
    /* Every optional member of the header that the card reads over. */
    /* connectivityParameters as SGP.32 v1.3 Table 2 has them ('A1' and comprehension TLVs). */
    install("A0{" MAJOR MINOR "82{47534D41}" ICCID "84{0102}" NO_SERVICES NO_TEMPLATES "87{A1 05 35 01 03 47 00} A8{} }" END);
    ended(URDOS_PE_OK);
}

static void test_versions(void)
{
    char text[256];

    /* Major versions 2 and 3 are taken; any other ends the installation with the status the format has for it. */
    for (unsigned major = 0; major <= 255u; major++) {
        (void)snprintf(text, sizeof(text), "A0{ 80{%s%02X} " MINOR ICCID NO_SERVICES NO_TEMPLATES "}" END, (major > 127u) ? "00" : "", major);
        install(text);
        ended((major == 2u || major == 3u) ? URDOS_PE_OK : URDOS_PE_UNSUPPORTED_PROFILE_VERSION);
        if (major == 4u) {
            /* The place is where the member begins; no element is named, the header has no number. */
            CHECK_EQ_U(report.status[0].offset, 2);
            CHECK(!report.status[0].identified);
            CHECK(response_is("30 0C A0 08 30 06 80 01 1F 83 01 02 81 00"));
        }
    }
    /* The minor version is "only informative". */
    for (unsigned minor = 0; minor <= 255u; minor += 51u) {
        (void)snprintf(text, sizeof(text), "A0{" MAJOR "81{%s%02X} " ICCID NO_SERVICES NO_TEMPLATES "}" END, (minor > 127u) ? "00" : "", minor);
        install(text);
        ended(URDOS_PE_OK);
    }
    /* A version that is no UInt8. */
    install("A0{ 80{0100} " MINOR ICCID NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_BAD_VALUES);
    install("A0{ 80{} " MINOR ICCID NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_BAD_VALUES);
    install("A0{ 80{0003} " MINOR ICCID NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_BAD_VALUES);
    install("A0{ 80{83} " MINOR ICCID NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_BAD_VALUES);
    install("A0{" MAJOR "81{FF} " ICCID NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_BAD_VALUES);
}

static void test_header_members(void)
{
    static char long_type[1024];
    char text[2048];

    /* Each member that has to be there, left out. The fault shows where the header ends, and is the header's as a whole. */
    install("A0{" MINOR ICCID NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    CHECK_EQ_U(report.status[0].offset, 0);
    install("A0{" MAJOR ICCID NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{" MAJOR MINOR NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{" MAJOR MINOR ICCID NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{" MAJOR MINOR ICCID NO_SERVICES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    /* Out of the order of the module, and twice. */
    install("A0{" MINOR MAJOR ICCID NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{" MAJOR MINOR ICCID NO_TEMPLATES NO_SERVICES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{" MAJOR MAJOR MINOR ICCID NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    /* A member in the other form: a list that is no list, a number that is one. */
    install("A0{" MAJOR MINOR ICCID "85{}" NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{ A0{} " MINOR ICCID NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    /* A tag the module does not have in the header: the code is invalid-parameter, and for a header that is the end. */
    install("A0{" MAJOR MINOR ICCID NO_SERVICES NO_TEMPLATES "8A{00} }" END);
    ended(URDOS_PE_INVALID_PARAMETER);
    install("A0{" MAJOR MINOR ICCID NO_SERVICES NO_TEMPLATES "AA{} }" END);
    ended(URDOS_PE_INVALID_PARAMETER);
    install("A0{ 02{03} " MINOR ICCID NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_PARAMETER);
    install("A0{ C0{03} " MINOR ICCID NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_PARAMETER);
    /* The profile type is 1 to 100 octets. */
    for (unsigned size = 0; size <= 300u; size += (size < 2u || size == 99u || size == 100u) ? 1u : ((size < 99u) ? 97u : 199u)) {
        memset(long_type, 0, sizeof(long_type));
        for (unsigned i = 0; i < size; i++) {
            (void)strcat(long_type, "41");
        }
        (void)snprintf(text, sizeof(text), "A0{" MAJOR MINOR "82{%s} " ICCID NO_SERVICES NO_TEMPLATES "}" END, long_type);
        install(text);
        ended((size >= 1u && size <= 100u) ? URDOS_PE_OK : URDOS_PE_BAD_VALUES);
    }
    /* The ICCID is ten octets. */
    install("A0{" MAJOR MINOR "83{898820000001234567}" NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_BAD_VALUES);
    install("A0{" MAJOR MINOR "83{8988200000012345678900}" NO_SERVICES NO_TEMPLATES "}" END);
    ended(URDOS_PE_BAD_VALUES);
    /* The policy rules are for another kind of card: of any size, read over. */
    memset(long_type, 0, sizeof(long_type));
    for (unsigned i = 0; i < 400u; i++) {
        (void)strcat(long_type, "5A");
    }
    (void)snprintf(text, sizeof(text), "A0{" MAJOR MINOR ICCID "84{%s}" NO_SERVICES NO_TEMPLATES "87{A1053501034700} }" END, long_type);
    install(text);
    ended(URDOS_PE_OK);
    /* The connectivity parameters are kept for the card (SGP.32 v1.3 Table 2): ones that do not read end the header. */
    (void)snprintf(text, sizeof(text), "A0{" MAJOR MINOR ICCID "84{}" NO_SERVICES NO_TEMPLATES "87{%s} }" END, long_type);
    install(text);
    ended(URDOS_PE_BAD_VALUES);
    install("A0{" MAJOR MINOR ICCID "84{}" NO_SERVICES NO_TEMPLATES "87{} }" END);
    ended(URDOS_PE_BAD_VALUES);
    /* The header of an IoT minimal profile is taken; a package with it and no PE-IoT is no IoT Minimal Profile. */
    install("A0{" MAJOR MINOR ICCID NO_SERVICES NO_TEMPLATES "A9{ 80{01020304050607} } }" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
}

/* The test's own list of the services this build has, by the tag numbers of the module's ServicesList. */
static bool service_expected(unsigned number)
{
    static const uint8_t built[] = {
        1,  /* usim */
        2,  /* isim */
        4,  /* milenage */
        10, /* eap */
        5,  /* tuak128 */
        7,  /* gba-usim */
        9,  /* mbms */
        8,  /* gba-isim */
        16, /* tuak256 */
        17, /* usim-test-algorithm */
        18, /* ber-tlv */
        19, /* dfLink */
        21, /* get-identity */
        22, /* profile-a-x25519 */
        23, /* profile-b-p256 */
        29, /* eaka */
        30, /* suci-nswo */
        31, /* network-id */
        36, /* ssim-Eap-Aka-prime */
    };

    for (size_t i = 0; i < sizeof(built); i++) {
        if (built[i] == number) {
            return true;
        }
    }
    return false;
}

static void test_services(void)
{
    char text[512];
    unsigned in_module = 0;

#define X(NAME, NUMBER) in_module++;
    URDOS_SAIP_SERVICE_TABLE(X)
#undef X
    CHECK_EQ_U(in_module, 38);
    /* One service at a time: installed with a service the card has; with any other, and with one the module does not have, the installation ends. */
    for (unsigned number = 0; number <= 45u; number++) {
        char tag[8];

        if (number < 31u) {
            (void)snprintf(tag, sizeof(tag), "%02X", 0x80u | number);
        } else {
            (void)snprintf(tag, sizeof(tag), "9F%02X", number);
        }
        (void)snprintf(text, sizeof(text), "A0{" MAJOR MINOR ICCID "A5{ %s{} }" NO_TEMPLATES "}" END, tag);
        install(text);
        /* A runtime environment the card lacks has a status of its own (11 and 12 in the module's list of services). */
        ended((service_expected(number) || number == 11u) ? URDOS_PE_OK /* 11, javacard, is read over in a header (UX-97) */
                                       : ((number == 12u) ? URDOS_PE_RUNTIME_NOT_SUPPORTED : URDOS_PE_FEATURE_NOT_SUPPORTED));
        CHECK(urdos_saip_service_built(number) == service_expected(number));
        if (number == 3u) {
            /* The CSIM, which the GSMA test profile asks for: named by where the list stands in the header. */
            CHECK_EQ_U(report.status[0].offset, 22);
            CHECK(!report.status[0].identified);
            CHECK(response_is("30 0C A0 08 30 06 80 01 0A 83 01 16 81 00"));
        }
    }
    /* A place beyond 127 takes a second octet in the answer, as any INTEGER does. */
    install("A0{" MAJOR MINOR
            "82{41414141414141414141 41414141414141414141 41414141414141414141 41414141414141414141 41414141414141414141"
            "   41414141414141414141 41414141414141414141 41414141414141414141 41414141414141414141 41414141414141414141}" ICCID
            "84{5A5A5A5A5A5A5A5A5A5A 5A5A5A5A5A5A5A5A5A5A 5A5A5A5A5A5A5A5A5A5A 5A5A5A5A5A5A5A5A5A5A 5A5A5A5A5A5A5A5A5A5A}"
            "A5{ 83{} }" NO_TEMPLATES "}" END);
    ended(URDOS_PE_FEATURE_NOT_SUPPORTED);
    CHECK_EQ_U(report.status[0].offset, 177);
    CHECK(response_is("30 0D A0 09 30 07 80 01 0A 83 02 00 B1 81 00"));
    /* All the card has, in one list; and the same with one it lacks at the end. */
    install("A0{" MAJOR MINOR ICCID "A5{ 81{} 82{} 84{} 85{} 90{} 91{} 95{} 96{} 97{} }" NO_TEMPLATES "}" END);
    ended(URDOS_PE_OK);
    install("A0{" MAJOR MINOR ICCID "A5{ 81{} 82{} 84{} 85{} 90{} 91{} 95{} 96{} 97{} 9F25{} }" NO_TEMPLATES "}" END);
    ended(URDOS_PE_FEATURE_NOT_SUPPORTED);
    /* A list that is not what the module says: out of order, twice, a service with content, something that is no service. */
    install("A0{" MAJOR MINOR ICCID "A5{ 82{} 81{} }" NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{" MAJOR MINOR ICCID "A5{ 81{} 81{} }" NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{" MAJOR MINOR ICCID "A5{ 81{00} }" NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{" MAJOR MINOR ICCID "A5{ A1{} }" NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{" MAJOR MINOR ICCID "A5{ 05{} }" NO_TEMPLATES "}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
}

/* The test's own list of the templates this build has: the last arcs of each identifier, the version 1 for none. */
static bool template_expected(unsigned arc, unsigned version)
{
    static const uint8_t built[][2] = {
        { 1, 1 },                                 /* mf */
        { 2, 1 },                                 /* cd */
        { 3, 1 },  { 3, 2 },  { 3, 3 },           /* telecom */
        { 4, 1 },  { 4, 2 },                      /* usim */
        { 5, 1 },  { 5, 2 },  { 5, 3 }, { 5, 4 }, /* opt-usim */
        { 6, 1 },                                 /* phonebook */
        { 7, 1 },                                 /* gsm-access */
        { 8, 1 },                                 /* isim */
        { 9, 1 },  { 9, 2 },  { 9, 3 },           /* opt-isim */
        { 13, 1 }, { 13, 2 }, { 13, 3 }, { 13, 4 }, /* df-5gs */
        { 14, 1 },                                /* df-saip */
        { 15, 1 }, { 15, 2 },                     /* df-snpn */
        { 16, 1 }, { 16, 2 },                     /* df-5gprose */
        /* C17: eap, iot, opt-iot, ssim. */
        { 12, 1 }, { 17, 1 }, { 18, 1 }, { 19, 1 },
    };

    for (size_t i = 0; i < sizeof(built) / sizeof(built[0]); i++) {
        if (built[i][0] == arc && built[i][1] == version) {
            return true;
        }
    }
    return false;
}

static void test_templates(void)
{
    char text[512];
    unsigned in_annex = 0, in_build = 0;

#define X(NAME, ARC, VERSION, BUILT) \
    in_annex++;                      \
    in_build += (BUILT) ? 1u : 0u;
    URDOS_SAIP_TEMPLATE_TABLE(X)
#undef X
    CHECK_EQ_U(in_annex, 34);
    CHECK_EQ_U(in_build, 30);
    /* One identifier at a time: a template the card has is taken; any other of Annex B, and every other, ends the installation. */
    for (unsigned arc = 0; arc <= 21u; arc++) {
        for (unsigned version = 1; version <= 5u; version++) {
            if (version == 1u) {
                (void)snprintf(text, sizeof(text), "A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 06{67810F0102%02X} } }" END, arc);
            } else {
                (void)snprintf(text, sizeof(text), "A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 06{67810F0102%02X%02X} } }" END, arc, version);
            }
            install(text);
            ended(template_expected(arc, version) ? URDOS_PE_OK : URDOS_PE_TEMPLATE_NOT_SUPPORTED);
            CHECK(urdos_saip_template_built(arc, version) == template_expected(arc, version));
            if (arc == 10u && version == 1u) {
                /* The CSIM's template, which the GSMA test profile names: the place is the identifier in the list. */
                CHECK_EQ_U(report.status[0].offset, 24);
                CHECK(response_is("30 0C A0 08 30 06 80 01 09 83 01 18 81 00"));
            }
        }
    }
    /* All of one profile's templates in one list; and the same with one the card lacks in the middle. */
    install("A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 06{67810F010201} 06{67810F010203} 06{67810F010204} 06{67810F010205} 06{67810F010207} "
            "06{67810F010208} 06{67810F010209} 06{67810F01020D} 06{67810F01020E} } }" END);
    ended(URDOS_PE_OK);
    install("A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 06{67810F010201} 06{67810F010203} 06{67810F01020A} 06{67810F010204} } }" END);
    ended(URDOS_PE_TEMPLATE_NOT_SUPPORTED);
    /* An identifier from elsewhere, one that is too short, one with a version arc and more, one with a long arc. */
    install("A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 06{2A0304} } }" END);
    ended(URDOS_PE_TEMPLATE_NOT_SUPPORTED);
    install("A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 06{2A0304050607} } }" END);
    ended(URDOS_PE_TEMPLATE_NOT_SUPPORTED);
    install("A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 06{67810F0102} } }" END);
    ended(URDOS_PE_TEMPLATE_NOT_SUPPORTED);
    install("A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 06{67810F010204020101} } }" END);
    ended(URDOS_PE_TEMPLATE_NOT_SUPPORTED);
    install("A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 06{67810F01028104} } }" END);
    ended(URDOS_PE_TEMPLATE_NOT_SUPPORTED);
    install("A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 06{67810F01020482} } }" END);
    ended(URDOS_PE_TEMPLATE_NOT_SUPPORTED);
    install("A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 06{} } }" END);
    ended(URDOS_PE_TEMPLATE_NOT_SUPPORTED);
    /* What is no identifier at all. */
    install("A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 04{67810F010204} } }" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 30{} } }" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
}

/* A profile header whose eUICC-Mandatory-AIDs is the one entry given. */
static void libraries(const char *entry)
{
    char text[512];

    (void)snprintf(text, sizeof(text), "A0{" MAJOR MINOR ICCID NO_SERVICES NO_TEMPLATES "A8{ %s } }" END, entry);
    install(text);
}

/*
 * The version the card gives a resident library, by the same call the installation asks
 * (urdos_applet_rt_library_version); false for an AID the card does not have. The resident libraries are
 * no list of this test's: the applet runtime's resident set (subprojects/urdos-rt) is what the build's
 * tables give. A build without the export sets the user brings has no resident package and answers false
 * for every AID, and the stub of a build without an applet runtime answers false as well. So the test
 * holds the header's check to whatever the card answers, at the card's own version, for each AID below.
 */
static bool resident_version(const char *aid_hex, uint8_t *major, uint8_t *minor)
{
    uint8_t aid[16];
    size_t aid_len = hex_bytes(aid_hex, aid, sizeof(aid));

    CHECK(aid_len >= 5u && aid_len <= 16u);
    return urdos_applet_rt_library_version(aid, (uint8_t)aid_len, major, minor);
}

static void test_libraries(void)
{
    /*
     * A resident library at its version and at a lower minor; a higher minor, another major and an AID of none:
     * lib-not-supported (TCA v3.4.1 clause 8.2.1). The AIDs asked: the java and javacard libraries, uicc.toolkit,
     * uicc.access, uicc.system, uicc.usim.access and uicc.usim.toolkit (ETSI TS 102 241 v18.1 Annex C, 3GPP TS
     * 31.130 v19.2.0 Annex C), each with the version a profile asks for when the card does not have it.
     */
    static const struct {
        const char *aid;
        uint8_t major;
        uint8_t minor;
    } asked[] = {
        { "A0000000620001", 1u, 0u },
        { "A0000000620101", 1u, 5u },
        { "A0000000090005FFFFFFFF8912000000", 1u, 0u },
        { "A0000000090005FFFFFFFF8911000000", 1u, 0u },
        { "A0000000620102", 1u, 0u },
        { "A0000000620201", 1u, 0u },
        { "A0000000090005FFFFFFFF8913000000", 1u, 0u },
        { "A0000000871005FFFFFFFF8913100000", 1u, 0u },
        { "A0000000871005FFFFFFFF8913200000", 1u, 0u },
    };
    char entry[128];
    unsigned known = 0;
    uint8_t major = 0, minor = 0, major2 = 0, minor2 = 0;
    bool first, second;

    with_runtime = true;
    for (size_t i = 0; i < sizeof(asked) / sizeof(asked[0]); i++) {
        if (!resident_version(asked[i].aid, &major, &minor)) {
            /* Not resident on this card: lib-not-supported at any version. */
            (void)snprintf(entry, sizeof(entry), "30{ 80{%s} 81{%02X%02X} }", asked[i].aid, asked[i].major, asked[i].minor);
            libraries(entry);
            ended(URDOS_PE_LIB_NOT_SUPPORTED);
            continue;
        }
        known++;
        (void)snprintf(entry, sizeof(entry), "30{ 80{%s} 81{%02X%02X} }", asked[i].aid, major, minor);
        libraries(entry);
        ended(URDOS_PE_OK);
        if (minor != 0u) {
            (void)snprintf(entry, sizeof(entry), "30{ 80{%s} 81{%02X%02X} }", asked[i].aid, major, minor - 1u);
            libraries(entry);
            ended(URDOS_PE_OK);
        }
        if (minor != 0xFFu) {
            (void)snprintf(entry, sizeof(entry), "30{ 80{%s} 81{%02X%02X} }", asked[i].aid, major, minor + 1u);
            libraries(entry);
            ended(URDOS_PE_LIB_NOT_SUPPORTED);
        }
        if (major != 0xFFu) {
            (void)snprintf(entry, sizeof(entry), "30{ 80{%s} 81{%02X%02X} }", asked[i].aid, major + 1u, minor);
            libraries(entry);
            ended(URDOS_PE_LIB_NOT_SUPPORTED);
        }
    }
    printf("pkg frame: %u of %zu libraries asked are resident in this build\n", known, sizeof(asked) / sizeof(asked[0]));
    /* Two entries: both resident, or refused at the first that is not; '620003' is no library of any card's. */
    first = resident_version("A0000000620001", &major, &minor);
    second = resident_version("A0000000620101", &major2, &minor2);
    (void)snprintf(entry, sizeof(entry), "30{ 80{A0000000620001} 81{%02X%02X} } 30{ 80{A0000000620101} 81{%02X%02X} }",
                   first ? major : 1u, first ? minor : 0u, second ? major2 : 1u, second ? minor2 : 0u);
    libraries(entry);
    ended(first && second ? URDOS_PE_OK : URDOS_PE_LIB_NOT_SUPPORTED);
    libraries("30{ 80{A0000000620001} 81{0100} } 30{ 80{A0000000620003} 81{0100} }");
    ended(URDOS_PE_LIB_NOT_SUPPORTED);
    /* The shapes: an AID of 4 or 17 octets and a version of one or three are bad-values; a version missing or first is the */
    /* format's; a third member is invalid-parameter (clause 7.3); a constructed member and an empty entry the format's. */
    libraries("30{ 80{A0000000} 81{0100} }");
    ended(URDOS_PE_BAD_VALUES);
    libraries("30{ 80{A000000062000102030405060708091011} 81{0100} }");
    ended(URDOS_PE_BAD_VALUES);
    libraries("30{ 80{A0000000620001} 81{01} }");
    ended(URDOS_PE_BAD_VALUES);
    libraries("30{ 80{A0000000620001} 81{010000} }");
    ended(URDOS_PE_BAD_VALUES);
    libraries("30{ 80{A0000000620001} }");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    libraries("30{ 81{0100} 80{A0000000620001} }");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    libraries("30{ 80{A0000000620001} 81{0100} 82{00} }");
    /* The version before the third member is checked first; a card without that library (no applet runtime, or */
    /* no tables in the build) refuses it there. */
    ended(first && major == 1u ? URDOS_PE_INVALID_PARAMETER : URDOS_PE_LIB_NOT_SUPPORTED);
    libraries("30{ A0{ 80{A0000000620001} } 81{0100} }");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    libraries("30{}");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    with_runtime = false;
    /* A library the profile cannot do without, and no applet runtime in this installation: it knows no library. */
    install("A0{" MAJOR MINOR ICCID NO_SERVICES NO_TEMPLATES "A8{ 30{ 80{A0000000620001} 81{0100} } } }" END);
    ended(URDOS_PE_LIB_NOT_SUPPORTED);
    /* The offset is the version's, the member whose check failed. */
    CHECK(response_is("30 0C A0 08 30 06 80 01 08 83 01 25 81 00"));
    /* What is no entry of that list. */
    install("A0{" MAJOR MINOR ICCID NO_SERVICES NO_TEMPLATES "A8{ 80{A0000000620001} } }" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{" MAJOR MINOR ICCID NO_SERVICES NO_TEMPLATES "A8{ A0{} } }" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
}

static void test_elements(void)
{
    /* A package begins with its header and has one. */
    install(END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    CHECK(!report.status[0].identified);
    install(HEADER HEADER END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("80{}" HEADER END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER "81{00}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    /* It ends with its end element: not before, not without, and nothing follows. */
    install(HEADER);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER END END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER END "00 00");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER END "00");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER "AA 09 A0 05 80 00 81 01 1F");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    /* What is not DER: a length in the long form that the short form holds, and the indefinite form. */
    install(HEADER "AA 81 07 A0 05 80 00 81 01 1F");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER "AA 80 A0 05 80 00 81 01 1F 00 00");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER "AA{ A0 06 80 00 81 01 1F }");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
}

static void test_element_headers(void)
{
    /* An element without its header, or with something else where the header belongs. */
    install(HEADER "AA{}");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER "AA{ 81{1F} }");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER "AA{ 30{ 81{1F} } }");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    /* A header without the number of its element; with a number that is no UInt15. */
    install(HEADER "AA{ A0{ 80{} } }");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER "AA{ A0{} }");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER "AA{ A0{ 81{008000} } }");
    ended(URDOS_PE_BAD_VALUES);
    install(HEADER "AA{ A0{ 81{} } }");
    ended(URDOS_PE_BAD_VALUES);
    install(HEADER "AA{ A0{ 81{7FFF} } }");
    ended(URDOS_PE_OK);
    /* The flag is a NULL; the two come in the module's order, each once. */
    install(HEADER "AA{ A0{ 80{00} 81{1F} } }");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER "AA{ A0{ 81{1F} 80{} } }");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER "AA{ A0{ 81{1F} 81{1F} } }");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    /* A tag the module does not have, in the header and behind it: invalid-parameter, with the element's number once that was read. */
    install(HEADER "AA{ A0{ 81{1F} 82{00} } }");
    ended(URDOS_PE_INVALID_PARAMETER);
    CHECK(report.status[0].identified);
    CHECK_EQ_U(report.status[0].identification, 0x1F);
    install(HEADER "AA{ A0{ A2{} 81{1F} } }");
    ended(URDOS_PE_INVALID_PARAMETER);
    CHECK(!report.status[0].identified);
    install(HEADER "AA{ A0{ 81{1F} } 81{00} }");
    ended(URDOS_PE_INVALID_PARAMETER);
    CHECK_EQ_U(report.status[0].identification, 0x1F);
    CHECK_EQ_U(report.status[0].offset, 7);
    CHECK(response_is("30 0F A0 0B 30 09 80 01 06 81 01 1F 83 01 07 81 00"));
    install(HEADER "AA{ A0{ 81{1F} } A1{} }");
    ended(URDOS_PE_INVALID_PARAMETER);
}

/* An element this build lacks, with its header: mandated or not. */
static void lacking(const char *tag, bool mandated, const char *rest)
{
    char text[1024];

    (void)snprintf(text, sizeof(text), HEADER "%s{ A0{ %s 81{0123} } %s }" END, tag, mandated ? "80{}" : "", rest);
    install(text);
}

static void test_lacking(void)
{
    static const struct {
        const char *tag;
        unsigned status;
        bool ends_unmandated; /* the table of clause 8.11 ends the installation for this status whether mandated or not */
    } rows[] = {
        { "A5", URDOS_PE_PE_NOT_SUPPORTED, false },      /* cdmaParameter: the card has no CSIM */
        { "B9", URDOS_PE_PE_NOT_SUPPORTED, false },      /* csim */
        { "BA", URDOS_PE_PE_NOT_SUPPORTED, false },      /* opt-csim */
        { "AB", URDOS_PE_PE_NOT_SUPPORTED, false },      /* ssimEapTLSParameters */
        { "A9", URDOS_PE_PE_NOT_SUPPORTED, false },      /* nonStandard */
        /* Iot and opt-iot are not allowed in a Full Profile (TCA v3.4.1 clause 7.4). */
        { "BF20", URDOS_PE_INVALID_REQUEST_FORMAT, true },
        { "BF21", URDOS_PE_INVALID_REQUEST_FORMAT, true },
        { "A8", URDOS_PE_RUNTIME_NOT_SUPPORTED, true },  /* application: "should be aborted" */
        { "AC", URDOS_PE_PE_NOT_SUPPORTED, false },      /* a reserved alternative */
        { "AF", URDOS_PE_PE_NOT_SUPPORTED, false },
        /* A tag the module does not have is invalid-parameter, an error or a warning (clause 7.3). */
        { "BF23", URDOS_PE_INVALID_PARAMETER, false },    /* a tag the module does not have */
        { "BF8100", URDOS_PE_INVALID_PARAMETER, false },
        { "E0", URDOS_PE_INVALID_PARAMETER, false },      /* not even a context tag */
        { "30", URDOS_PE_INVALID_PARAMETER, false },
    };

    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        /* Mandated: the installation ends, and the element is named. */
        lacking(rows[i].tag, true, "");
        ended(rows[i].status);
        CHECK_EQ_U(report.count, 1);
        CHECK(report.status[0].identified);
        CHECK_EQ_U(report.status[0].identification, 0x0123);
        /* Not mandated: a warning, the element is passed over whatever it holds, and the package goes on to its end. */
        lacking(rows[i].tag, false, "81{0102} A2{ A0{ A0{ A0{ A0{ A0{ A0{ A0{ A0{ 80{} } } } } } } } } } A3{ FF FF FF } 9F7F{}");
        if (rows[i].ends_unmandated) {
            ended(rows[i].status);
            CHECK_EQ_U(report.count, 1);
        } else {
            ended(URDOS_PE_OK);
            CHECK_EQ_U(report.count, 2);
            CHECK_EQ_U(report.status[0].status, rows[i].status);
            CHECK(report.status[0].identified && report.status[0].with_offset);
            CHECK_EQ_U(report.status[0].identification, 0x0123);
        }
    }
    /* A warning in the answer: status, number of the element, place; then ok. */
    lacking("A9", false, "");
    ended(URDOS_PE_OK);
    CHECK(response_is("30 13 A0 11 30 0A 80 01 01 81 02 01 23 83 01 02 30 03 80 01 00"));
    /* An end element inside what is passed over ends nothing; a reserved alternative as the module has it, empty, has no header. */
    /* Behind an issuer, which is answered and then passed over with what follows (clause 8.9). */
    install(HEADER "A9{ A0{ 81{05} } 81{2B06} AA{ A0{ 81{06} } } }");
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(HEADER "AC{}" END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    /* More warnings than the answer keeps: the first ones stay, the rest are counted, the last status is still the end. */
    /* C30: fifteen are kept now, over two EUICCResponses (tests/test_pkg_t20.c holds the answer). */
    install(HEADER "A9{A0{81{01}}} A9{A0{81{02}}} A9{A0{81{03}}} A9{A0{81{04}}} A9{A0{81{05}}} A9{A0{81{06}}} A9{A0{81{07}}} A9{A0{81{08}}} A9{A0{81{09}}}"
                   " A9{A0{81{0A}}} A9{A0{81{0B}}} A9{A0{81{0C}}} A9{A0{81{0D}}} A9{A0{81{0E}}} A9{A0{81{0F}}} A9{A0{81{10}}} A9{A0{81{11}}}" END);
    ended(URDOS_PE_OK);
    CHECK_EQ_U(report.count, URDOS_INSTALL_WARNINGS + 1u);
    CHECK_EQ_U(report.warnings_dropped, 2);
    CHECK_EQ_U(report.status[URDOS_INSTALL_WARNINGS - 1u].identification, 15);
    CHECK(response_len <= URDOS_INSTALL_RESPONSE_MAX);
    install(HEADER "A9{A0{81{01}}} A9{A0{81{02}}} A9{A0{81{03}}} A9{A0{81{04}}} A9{A0{81{05}}} A9{A0{81{06}}} A9{A0{81{07}}} A9{A0{81{08}}}"
                   " A9{A0{81{09}}} A9{A0{81{0A}}} A9{A0{81{0B}}} A9{A0{81{0C}}} A9{A0{81{0D}}} A9{A0{81{0E}}} A9{A0{81{0F}}} A9{A0{81{10}}} A9{A0{80{} 81{7FFF}}}" END);
    ended(URDOS_PE_PE_NOT_SUPPORTED);
    CHECK_EQ_U(report.count, URDOS_INSTALL_WARNINGS + 1u);
    CHECK_EQ_U(report.status[URDOS_INSTALL_WARNINGS].identification, 0x7FFF);
    /* The longest answer there is fits where it is written, and one octet less does not. */
    CHECK(response_len > 0u && response_len <= URDOS_INSTALL_RESPONSE_MAX);
    CHECK_EQ_U(urdos_install_response(&installation, response, response_len - 1u), 0);
    CHECK_EQ_U(urdos_install_response(&installation, response, response_len), response_len);
}

static void test_table(void)
{
    unsigned rows = 0;

    /* Thirteen statuses, 29 elements, one cell each. */
#define X(NAME, CELLS)                \
    CHECK_EQ_U(strlen(CELLS), 13);    \
    CHECK(strspn(CELLS, "-*ACc2O") == 13u); \
    CHECK(CELLS[0] == '*');           \
    rows++;
    URDOS_SAIP_VERDICT_TABLE(X)
#undef X
    CHECK_EQ_U(rows, 29);
    /* Cells as the page has them. */
    CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_HEADER, URDOS_PE_UNSUPPORTED_PROFILE_VERSION) == 'A');
    CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_HEADER, URDOS_PE_PE_NOT_SUPPORTED) == '-');
    CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_MF, URDOS_PE_TEMPLATE_NOT_SUPPORTED) == 'A');
    CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_USIM, URDOS_PE_TEMPLATE_NOT_SUPPORTED) == 'C');
    CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_CSIM, URDOS_PE_PE_NOT_SUPPORTED) == 'c');
    CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_IOT, URDOS_PE_PE_NOT_SUPPORTED) == 'A');
    CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_NON_STANDARD, URDOS_PE_PE_NOT_SUPPORTED) == 'C');
    CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_APPLICATION, URDOS_PE_LIB_NOT_SUPPORTED) == '2');
    CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_GENERIC_FILE_MANAGEMENT, URDOS_PE_INVALID_REQUEST_FORMAT) == 'O');
    CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_END, URDOS_PE_PIN_CODE_MISSING) == 'A');
    CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_END, URDOS_PE_BAD_VALUES) == '-');
    CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_PUK_CODES, URDOS_PE_OK) == '*');
    /* The elements the table has no row for, and what is no element or no status at all. */
    for (unsigned status = 0; status <= 40u; status++) {
        CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_SSIM, status) == urdos_saip_verdict(URDOS_SAIP_ELEMENT_ISIM, status));
        CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_SSIM_EAP_TLSPARAMETERS, status) == urdos_saip_verdict(URDOS_SAIP_ELEMENT_AKA_PARAMETER, status));
        CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_RFU2, status) == urdos_saip_verdict(URDOS_SAIP_ELEMENT_NON_STANDARD, status));
        CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_UNKNOWN, status) == urdos_saip_verdict(URDOS_SAIP_ELEMENT_NON_STANDARD, status));
        if (status > 11u && status != 31u) {
            CHECK(urdos_saip_verdict(URDOS_SAIP_ELEMENT_HEADER, status) == '-');
        }
    }
}

/* A value of 300 octets where the module has a number, a flag, a service or an identifier: it comes in pieces, and no piece is taken for the value. */
static void test_long_values(void)
{
    static char long_value[700];
    char text[2048];

    for (unsigned i = 0; i < 300u; i++) {
        (void)strcat(long_value, (i == 0u) ? "03" : "00");
    }
    (void)snprintf(text, sizeof(text), "A0{ 80{%s} " MINOR ICCID NO_SERVICES NO_TEMPLATES "}" END, long_value);
    install(text);
    ended(URDOS_PE_BAD_VALUES);
    (void)snprintf(text, sizeof(text), "A0{" MAJOR "81{%s} " ICCID NO_SERVICES NO_TEMPLATES "}" END, long_value);
    install(text);
    ended(URDOS_PE_BAD_VALUES);
    (void)snprintf(text, sizeof(text), "A0{" MAJOR MINOR ICCID "A5{ 81{%s} }" NO_TEMPLATES "}" END, long_value);
    install(text);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    (void)snprintf(text, sizeof(text), "A0{" MAJOR MINOR ICCID NO_SERVICES "A6{ 06{67810F0102%s} } }" END, long_value);
    install(text);
    ended(URDOS_PE_TEMPLATE_NOT_SUPPORTED);
    (void)snprintf(text, sizeof(text), HEADER "AA{ A0{ 81{%s} } }", long_value);
    install(text);
    ended(URDOS_PE_BAD_VALUES);
    (void)snprintf(text, sizeof(text), HEADER "AA{ A0{ 80{%s} 81{1F} } }", long_value);
    install(text);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    (void)snprintf(text, sizeof(text), HEADER "AA{ A0{ 81{1F} 82{%s} } }", long_value);
    install(text);
    ended(URDOS_PE_INVALID_PARAMETER);
}

static void test_transaction(void)
{
    const char *text = HEADER END;

    package_len = pkg_text(text, package, sizeof(package));
    CHECK(package_len > 0u);
    /* A storage that does not open a transaction: nothing is installed into it, and not one octet of the package is taken. */
    begin_refused = true;
    empty_card();
    urdos_install_begin(&installation, &fs);
    CHECK(!urdos_install_feed(&installation, package, package_len));
    run_in(0);
    begin_refused = false;
    CHECK(!installed);
    CHECK_EQ_U(urdos_install_result(&installation)->count, 1);
    CHECK_EQ_U(urdos_install_result(&installation)->status[0].status, URDOS_PE_MEMORY_FAILURE);
    CHECK(urdos_install_result(&installation)->aborted);
    /* An abort returns an offset (clause 8.11, page 67), 0 here, and names no PE (none was read). */
    CHECK(urdos_install_result(&installation)->status[0].with_offset && urdos_install_result(&installation)->status[0].offset == 0u);
    CHECK(!urdos_install_result(&installation)->status[0].identified);
    CHECK(response_is("30 0C A0 08 30 06 80 01 02 83 01 00 81 00"));
    CHECK_EQ_U(commits, 0);
    /* A commit that fails: the profile is not there, and the answer says so. */
    commit_refused = true;
    run_in(0);
    commit_refused = false;
    CHECK(!installed);
    CHECK_EQ_U(urdos_install_result(&installation)->count, 1);
    CHECK_EQ_U(urdos_install_result(&installation)->status[0].status, URDOS_PE_MEMORY_FAILURE);
    CHECK(urdos_install_result(&installation)->aborted && !urdos_install_result(&installation)->installed);
    /* With PE-End's number and the offset of its beginning. */
    CHECK(urdos_install_result(&installation)->status[0].with_offset && urdos_install_result(&installation)->status[0].offset == 0u);
    CHECK(urdos_install_result(&installation)->status[0].identified);
    CHECK(response_is("30 0F A0 0B 30 09 80 01 02 81 01 1F 83 01 00 81 00"));
}

/*
 * A315: ApplicationInstance and the sequences in it (TCA eUICC Profile Package v3.4.1 clause 8.7.3,
 * page 060 to 062), transcribed a second time from the module's text and held to the generated tables
 * row by row: the name, the class and form of the tag, its number and whether the member is OPTIONAL.
 */
typedef struct {
    const char *name;
    unsigned form;
    unsigned number;
    bool optional;
} member_transcribed;

static void rows_held(const char *what, const member_transcribed *generated, unsigned n_generated, const member_transcribed *by_hand,
                      unsigned n_by_hand)
{
    CHECK_EQ_U(n_generated, n_by_hand);
    for (unsigned i = 0u; i < n_generated && i < n_by_hand; i++) {
        bool same = strcmp(generated[i].name, by_hand[i].name) == 0 && generated[i].form == by_hand[i].form &&
                    generated[i].number == by_hand[i].number && generated[i].optional == by_hand[i].optional;

        CHECK(same);
        if (!same) {
            printf("  pkg frame: %s row %u: %s %02X %u, transcribed %s %02X %u\n", what, i, generated[i].name, generated[i].form, generated[i].number,
                   by_hand[i].name, by_hand[i].form, by_hand[i].number);
        }
    }
}

static void test_instance_tables(void)
{
#define X(NAME, FORM, NUMBER, OPTIONAL) { #NAME, FORM, NUMBER, OPTIONAL },
    static const member_transcribed instance[] = { URDOS_SAIP_INSTANCE_TABLE(X) };
    static const member_transcribed system[] = { URDOS_SAIP_SYSTEM_PARAMETERS_TABLE(X) };
    static const member_transcribed uicc[] = { URDOS_SAIP_UICC_PARAMETERS_TABLE(X) };
    static const member_transcribed crt[] = { URDOS_SAIP_CONTROL_REFERENCE_TABLE(X) };
#undef X
    /* ApplicationInstance ::= SEQUENCE { applicationLoadPackageAID [APPLICATION 15] ApplicationIdentifier, ... }. */
    static const member_transcribed instance_hand[] = {
        { "APPLICATION_LOAD_PACKAGE_AID", 0x40u, 15u, false },
        { "CLASS_AID", 0x40u, 15u, false },
        { "INSTANCE_AID", 0x40u, 15u, false },
        { "EXTRADITE_SECURITY_DOMAIN_AID", 0x40u, 15u, true },
        { "APPLICATION_PRIVILEGES", 0x80u, 2u, false },
        { "LIFE_CYCLE_STATE", 0x80u, 3u, true },
        { "APPLICATION_SPECIFIC_PARAMETERS_C9", 0xC0u, 9u, false },
        { "SYSTEM_SPECIFIC_PARAMETERS", 0xE0u, 15u, true },
        { "APPLICATION_PARAMETERS", 0xE0u, 10u, true },
        { "PROCESS_DATA", 0x20u, 16u, true },
        { "CONTROL_REFERENCE_TEMPLATE", 0xA0u, 16u, true },
    };
    /* ApplicationSystemParameters ::= SEQUENCE { volatileMemoryQuotaC7 [PRIVATE 7] ..., ... }. */
    static const member_transcribed system_hand[] = {
        { "VOLATILE_MEMORY_QUOTA_C7", 0xC0u, 7u, true },
        { "NON_VOLATILE_MEMORY_QUOTA_C8", 0xC0u, 8u, true },
        { "GLOBAL_SERVICE_PARAMETERS", 0xC0u, 11u, true },
        { "IMPLICIT_SELECTION_PARAMETER", 0xC0u, 15u, true },
        { "VOLATILE_RESERVED_MEMORY", 0xC0u, 23u, true },
        { "NON_VOLATILE_RESERVED_MEMORY", 0xC0u, 24u, true },
        { "TS102226_SIMFILE_ACCESS_TOOLKIT_PARAMETER", 0xC0u, 10u, true },
        { "TS102226_ADDITIONAL_CONTACTLESS_PARAMETERS", 0xA0u, 0u, true },
        { "CONTACTLESS_PROTOCOL_PARAMETERS", 0xC0u, 25u, true },
        { "USER_INTERACTION_CONTACTLESS_PARAMETERS", 0xC0u, 26u, true },
        { "CUMULATIVE_GRANTED_VOLATILE_MEMORY", 0x80u, 2u, true },
        { "CUMULATIVE_GRANTED_NON_VOLATILE_MEMORY", 0x80u, 3u, true },
    };
    /* UICCApplicationParameters ::= SEQUENCE { uiccToolkitApplicationSpecificParametersField [0] ..., [1] ..., [2] ... }. */
    static const member_transcribed uicc_hand[] = {
        { "UICC_TOOLKIT_APPLICATION_SPECIFIC_PARAMETERS_FIELD", 0x80u, 0u, true },
        { "UICC_ACCESS_APPLICATION_SPECIFIC_PARAMETERS_FIELD", 0x80u, 1u, true },
        { "UICC_ADMINISTRATIVE_ACCESS_APPLICATION_SPECIFIC_PARAMETERS_FIELD", 0x80u, 2u, true },
    };
    /* ControlReferenceTemplate ::= SEQUENCE { applicationProviderIdentifier [APPLICATION 32] ... }. */
    static const member_transcribed crt_hand[] = { { "APPLICATION_PROVIDER_IDENTIFIER", 0x40u, 32u, false } };

    rows_held("ApplicationInstance", instance, (unsigned)(sizeof(instance) / sizeof(instance[0])), instance_hand,
              (unsigned)(sizeof(instance_hand) / sizeof(instance_hand[0])));
    rows_held("ApplicationSystemParameters", system, (unsigned)(sizeof(system) / sizeof(system[0])), system_hand,
              (unsigned)(sizeof(system_hand) / sizeof(system_hand[0])));
    rows_held("UICCApplicationParameters", uicc, (unsigned)(sizeof(uicc) / sizeof(uicc[0])), uicc_hand, (unsigned)(sizeof(uicc_hand) / sizeof(uicc_hand[0])));
    rows_held("ControlReferenceTemplate", crt, (unsigned)(sizeof(crt) / sizeof(crt[0])), crt_hand, (unsigned)(sizeof(crt_hand) / sizeof(crt_hand[0])));
}

void test_pkg_frame(void)
{
    test_instance_tables();
    test_whole();
    test_versions();
    test_header_members();
    test_services();
    test_templates();
    test_libraries();
    test_elements();
    test_element_headers();
    test_lacking();
    test_table();
    test_long_values();
    test_transaction();
    test_store.api.begin = NULL;
    test_store.api.commit = NULL;
    test_store.api.abort = NULL;
}
