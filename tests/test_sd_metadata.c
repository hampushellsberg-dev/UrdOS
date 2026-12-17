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
 * UrdOS tests: ES6 UpdateMetadata through the MNO-SD of
 * the enabled profile (core/src/sd_metadata.h).
 *
 * The reference is outside the card: tests/vectors/sd_metadata.inc holds what asn1tools encodes from pySim's module of
 * SGP.22 version 2 and from the module of SGP.32 v1.3 (tools/vectors/sd_metadata.py): the requests of SGP.23 v1.16
 * Annex D.5.1, which SGP.33-1 v1.2 clause 4.2.2 names for its eleven sequences, #METADATA_WITH_PPRS_AND_ICON, and the
 * answers of GetProfilesInfo that each sequence expects. The commands are handed to the handlers as a transport would
 * hand them, with a urdos_sd_call filled in; GetProfilesInfo goes to the ISD-R as the terminal sends it.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "sd_metadata.h"
#include "support.h"
#include "urdos/metadata.h"
#include "urdos/platform.h"
#include "urdos/rsp_pki.h"
#include "urdos/scp03.h"

#include "vectors/sd_metadata.inc"

#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define DECLARE_IPAD "80AA000005A903840101"
/* SGP.23 v1.16 page 844, INSTALL_PERSO_RES_ISDP: '00' '00', '10' and the reserved ISD-P AID, '00' '00' '00'. */
static const uint8_t INSTALL_DATA[] = { 0x00, 0x00, 0x10, 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF,
                                        0xFF, 0xFF, 0x89, 0x00, 0x00, 0x0F, 0x00, 0x00, 0x00, 0x00 };

static urdos_sd_call call;
static uint8_t resp_buf[URDOS_RESPONSE_MAX];
static urdos_response resp;
static uint8_t request[1600];
static uint8_t got[1600];
static size_t got_len;

/* What the secured-packet receiver hands the MNO-SD for a packet whose cryptographic checksum verified. */
static void es6_call(void)
{
    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP80;
    call.domain = 0u;
    call.key_domain = 0u;
    call.key_version = 0x02u;
    /* AUTHENTICATED with the C-MAC, as core/src/rfm.c sets it for a verified checksum (GPCS v2.4 Table 11-2). */
    call.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    call.response_room = 255u;
}

typedef urdos_sw handler(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);

static urdos_sw command(handler *h, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    urdos_command cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = ins;
    cmd.p1 = p1;
    cmd.p2 = p2;
    cmd.has_p3 = true;
    cmd.p3 = (uint8_t)len;
    cmd.data = (len > 0u) ? data : NULL;
    cmd.data_len = (uint16_t)len;
    resp.buf = resp_buf;
    resp.len = 0xFFFFu;
    return h(&card, &call, &cmd, &resp);
}

/* A supplementary domain at `index`, SELECTABLE, with Security Domain and this second privilege octet. */
static void domain_with(uint8_t index, uint8_t second)
{
    urdos_sd sd;

    memset(&sd, 0, sizeof(sd));
    sd.aid_len = 8u;
    CHECK_EQ_U(hex_bytes("A000000151000000", sd.aid, sizeof(sd.aid)), 8u);
    sd.aid[7] = index;
    sd.privileges[0] = 0x80u;
    sd.privileges[1] = second;
    sd.life_cycle = 0x07u;
    test_work_begins();
    CHECK_EQ_U(urdos_sd_create(card.fs, index, &sd), URDOS_FS_OK);
    test_work_ends();
}

/* The MNO-SD's Trusted Path privilege (b8 of the second octet, the record's octet 18: urdos/sd.h) set or cleared. */
static void mno_trusted_path(bool set)
{
    urdos_object object = urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_SD, urdos_fs_mf(card.fs), 0u);
    uint8_t second = set ? 0xDCu : 0x5Cu;

    test_work_begins();
    CHECK(object != URDOS_OBJECT_NONE && urdos_fs_object_write(card.fs, object, 18u, &second, 1u));
    test_work_ends();
}

static urdos_sw install(void)
{
    return command(urdos_sd_install_personalisation, 0xE6u, 0x20u, 0x00u, INSTALL_DATA, sizeof(INSTALL_DATA));
}

static urdos_sw store(uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    return command(urdos_sd_store_data, 0xE2u, p1, p2, data, len);
}

/* SGP.23 v1.16 MTD_STORE_DATA_SCRIPT (page 709) with paramCase4Command FALSE: blocks of 255, P1 '10' then '90'. */
static urdos_sw script(const uint8_t *data, size_t len)
{
    size_t at = 0u;
    uint8_t block = 0u;
    urdos_sw sw = URDOS_SW_OK;

    while (sw == URDOS_SW_OK) {
        size_t n = (len - at > 255u) ? 255u : len - at;
        bool last = at + n == len;

        sw = store(last ? 0x90u : 0x10u, block, &data[at], n);
        CHECK_EQ_U(resp.len, 0u);
        if (last) {
            break;
        }
        at += n;
        block++;
    }
    return sw;
}

/* One secured packet: INSTALL [for personalization] and the script, in the one transaction of its ENVELOPE. */
static urdos_sw es6(const uint8_t *data, size_t len)
{
    urdos_sw sw;

    test_work_begins();
    sw = install();
    if (sw == URDOS_SW_OK) {
        CHECK(resp.len == 1u && resp_buf[0] == 0x00u);
        sw = script(data, len);
    }
    test_work_ends();
    CHECK(!urdos_sd_personalising(&card));
    return sw;
}

/* GetProfilesInfo #GET_NEW_METADATA to the ISD-R on the basic channel, the answer whole into `got`. */
static bool get_new_metadata(void)
{
    uint8_t apdu[5u + V_GET_NEW_METADATA_LEN];
    unsigned sw;

    got_len = 0u;
    /* The selection's answer says whether a profile is enabled ('E1'): its length is not this test's. */
    if (run_hex(DECLARE_IPAD) != 0x9000u || (run_hex("00A4040010" ISD_R) & 0xFF00u) != 0x6100u) {
        return false;
    }
    apdu[0] = 0x80u;
    apdu[1] = 0xE2u;
    apdu[2] = 0x91u;
    apdu[3] = 0x00u;
    apdu[4] = (uint8_t)V_GET_NEW_METADATA_LEN;
    memcpy(&apdu[5], V_GET_NEW_METADATA, V_GET_NEW_METADATA_LEN);
    sw = run(apdu, sizeof(apdu));
    while ((sw & 0xFF00u) == 0x6100u) {
        uint8_t get[5] = { 0x00u, 0xC0u, 0x00u, 0x00u, (uint8_t)sw };

        sw = run(get, sizeof(get));
        if (out_len < 2u || got_len + out_len - 2u > sizeof(got)) {
            return false;
        }
        memcpy(&got[got_len], out, out_len - 2u);
        got_len += out_len - 2u;
    }
    return sw == 0x9000u;
}

static bool metadata_is(const uint8_t *want, size_t want_len)
{
    bool same = get_new_metadata() && got_len == want_len && memcmp(got, want, want_len) == 0;

    if (!same) {
        size_t i;

        printf("  GetProfilesInfo gave %zu octets:", got_len);
        for (i = 0u; i < got_len && i < 48u; i++) {
            printf(" %02X", got[i]);
        }
        printf("%s\n", (got_len > 48u) ? " ..." : "");
    }
    return same;
}

/*
 * SGP.23 v1.16 says "profilePolicyRules SHALL not be present" in R_GET_UPDATE_N3, N4 and N6;
 * GetProfilesInfo of core/src/isdr.c writes the rules of every described profile, so with none set it
 * writes '99 01 00' (the open question). Either answer is taken; which one came is counted for the report.
 */
static unsigned empty_rules_written;
static bool metadata_is_without_rules(const uint8_t *want, size_t want_len, const uint8_t *with_empty, size_t with_empty_len)
{
    if (!get_new_metadata()) {
        return false;
    }
    if (got_len == with_empty_len && memcmp(got, with_empty, with_empty_len) == 0) {
        empty_rules_written++;
        return true;
    }
    return got_len == want_len && memcmp(got, want, want_len) == 0;
}

/* #METADATA_WITH_PPRS_AND_ICON on the image's profile: its StoreMetadataRequest as the download stores it (core/src/rsp_session.c). */
static void profile_operational1(test_backing backing)
{
    urdos_es10_metadata m;

    fresh_on(backing, TEST_IMAGE_RFM);
    es6_call();
    CHECK(card.platform != NULL);
    CHECK_EQ_U(urdos_es10_metadata_decode(V_METADATA_WITH_PPRS_AND_ICON, V_METADATA_WITH_PPRS_AND_ICON_LEN, &m), URDOS_ES10_FINE);
    test_work_begins();
    CHECK_EQ_U(urdos_metadata_store(card.platform, 0u, &m.profile, (uint8_t)URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_profile_describe(card.platform, 0u, m.profile.iccid, URDOS_ES10_CLASS_OPERATIONAL, (uint8_t)m.profile.ppr),
               URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(metadata_is(V_R_METADATA_UNCHANGED, V_R_METADATA_UNCHANGED_LEN));
}

/* The registry's rules and the curve of slot 0, which no update may touch. */
static uint8_t rules(void)
{
    urdos_profile_about about;

    CHECK(urdos_platform_profile_about(card.platform, 0u, &about));
    return about.ppr;
}

/* ---- the codec ---- */

static urdos_sw decode_hex(const char *hex, urdos_es6_update *u)
{
    size_t n = hex_bytes(hex, request, sizeof(request));

    return urdos_es6_update_decode(request, n, u);
}

static void test_decode(void)
{
    urdos_es6_update u;
    size_t i;
    /* The tags the operator may not change, each as a member out of its place: behind the last member and between two. */
    static const char *const REFUSED[] = { "5A0A98880221436587092 1F3", "4F10A0000005591010FFFFFFFF8900001000", "9F700101", "900141", "950102",
                                           "B70580030 0F110", "B8058003 2A0304", "BF2300", "9F7B01FF", "9F2601FF", "BF6400" };

    /* SGP.23 v1.16 Annex D.5.1, as both modules write it. */
    CHECK_EQ_U(urdos_es6_update_decode(V_REMOVE_PPR1, V_REMOVE_PPR1_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == 0u && u.remove == 0u && u.has_ppr && u.ppr == URDOS_ES10_BIT(URDOS_ES10_PPR2));
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_ICON_REM_PPR2, V_UPD_ICON_REM_PPR2_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == (URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON) && u.values.icon_type == URDOS_ES10_ICON_JPG && u.values.icon_len == 600u &&
          u.ppr == URDOS_ES10_BIT(URDOS_ES10_PPR1));
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_NAMES_REM_PPRS, V_UPD_NAMES_REM_PPRS_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == (URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME) && u.has_ppr && u.ppr == 0u && u.values.provider_len == 9u &&
          memcmp(u.values.provider, "SP Name 2", 9u) == 0 && u.values.name_len == 26u);
    /* An empty value deletes ("If a field is present with an empty value, the eUICC SHALL delete the actual value"). */
    CHECK_EQ_U(urdos_es6_update_decode(V_REMOVE_NAMES_PPRS, V_REMOVE_NAMES_PPRS_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == 0u && u.remove == (URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME) && u.has_ppr && u.ppr == 0u);
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_PPR_CONTROL, V_UPD_PPR_CONTROL_LEN, &u), URDOS_SW_FUNCTION_NOT_SUPPORTED);
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_NO_METADATA, V_UPD_NO_METADATA_LEN, &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_ICON_NO_TYPE, V_UPD_ICON_NO_TYPE_LEN, &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_ICON_TYPE_ONLY, V_UPD_ICON_TYPE_ONLY_LEN, &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_PROVIDER, V_UPD_PROVIDER_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == URDOS_ES10_HAS_PROVIDER && !u.has_ppr && u.values.present == URDOS_ES10_HAS_PROVIDER);
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_NAME, V_UPD_NAME_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == URDOS_ES10_HAS_NAME);
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_ICON_PNG, V_UPD_ICON_PNG_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == (URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON) && u.values.icon_type == URDOS_ES10_ICON_PNG && u.values.icon_len == 4u);
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_PPR_NONE_UNSET, V_UPD_PPR_NONE_UNSET_LEN, &u), URDOS_SW_OK);
    CHECK(u.ppr == (URDOS_ES10_BIT(URDOS_ES10_PPR1) | URDOS_ES10_BIT(URDOS_ES10_PPR2)));
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_ALL_FIVE, V_UPD_ALL_FIVE_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == (URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON) && u.values.icon_len == 300u);
    /* The members of SGP.32 v1.3 clause 5.4.2 that pySim's module does not have. */
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_SERVICE_DATA, V_UPD_SERVICE_DATA_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == URDOS_ES10_HAS_SERVICE_DATA && u.values.service_data_len == V_UPD_SERVICE_DATA_LEN - 6u);
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_SERVICE_DATA_EMPTY, V_UPD_SERVICE_DATA_EMPTY_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == 0u && u.remove == URDOS_ES10_HAS_SERVICE_DATA);
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_SERVICE_DATA_LONG, V_UPD_SERVICE_DATA_LONG_LEN, &u), URDOS_SW_NOT_ENOUGH_MEMORY);
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_FALLBACK_TRUE, V_UPD_FALLBACK_TRUE_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == URDOS_ES10_HAS_FALLBACK_ALLOWED && u.values.fallback_allowed);
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_FALLBACK_FALSE, V_UPD_FALLBACK_FALSE_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == URDOS_ES10_HAS_FALLBACK_ALLOWED && !u.values.fallback_allowed);
    CHECK_EQ_U(urdos_es6_update_decode(V_UPD_ALL_SEVEN, V_UPD_ALL_SEVEN_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == (URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON | URDOS_ES10_HAS_SERVICE_DATA |
                    URDOS_ES10_HAS_FALLBACK_ALLOWED) &&
          u.ppr == URDOS_ES10_BIT(URDOS_ES10_PPR1));
    /* The icon's deletion, by hand: both empty. */
    CHECK_EQ_U(urdos_es6_update_decode(V_DELETE_ICON, V_DELETE_ICON_LEN, &u), URDOS_SW_OK);
    CHECK(u.set == 0u && u.remove == (URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON));

    /* Nothing, one octet, a cut header, a length that claims more than there is, octets behind the request. */
    CHECK_EQ_U(urdos_es6_update_decode(NULL, 0u, &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A81", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A05910141", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A0391014100", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A06910541", &u), URDOS_SW_INCORRECT_DATA);
    /* One value under another tag: no request of the ISD-P's. */
    CHECK_EQ_U(decode_hex("BF2500", &u), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(decode_hex("3000", &u), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(decode_hex("9F2A00", &u), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    /* The strings: SIZE in characters, UTF-8 whole. 32 characters of four octets are a provider; 33 are not. */
    {
        char hex[1200];
        size_t at;

        at = (size_t)snprintf(hex, sizeof(hex), "BF2A8183918180");
        for (i = 0u; i < 32u; i++) {
            at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "F09F9880");
        }
        CHECK_EQ_U(decode_hex(hex, &u), URDOS_SW_OK);
        CHECK(u.values.provider_len == 128u);
        at = (size_t)snprintf(hex, sizeof(hex), "BF2A23" "9121");
        for (i = 0u; i < 33u; i++) {
            at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "41");
        }
        CHECK_EQ_U(decode_hex(hex, &u), URDOS_SW_INCORRECT_DATA);
        at = (size_t)snprintf(hex, sizeof(hex), "BF2A43" "9241");
        for (i = 0u; i < 65u; i++) {
            at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "41");
        }
        CHECK_EQ_U(decode_hex(hex, &u), URDOS_SW_INCORRECT_DATA);
        at = (size_t)snprintf(hex, sizeof(hex), "BF2A42" "9240");
        for (i = 0u; i < 64u; i++) {
            at += (size_t)snprintf(&hex[at], sizeof(hex) - at, "41");
        }
        CHECK_EQ_U(decode_hex(hex, &u), URDOS_SW_OK);
    }
    CHECK_EQ_U(decode_hex("BF2A03" "9101FF", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A04" "9202C080", &u), URDOS_SW_INCORRECT_DATA);
    /* The icon and its type: both or neither, both empty or both not; a type of the two; an INTEGER of DER; 1024 octets at most. */
    CHECK_EQ_U(decode_hex("BF2A05" "930100" "9400", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A05" "9300" "940100", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A02" "9300", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A02" "9400", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A06" "930102" "940100", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A06" "9301FF" "940100", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A07" "93020001" "940100", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A06" "930101" "940100", &u), URDOS_SW_OK);
    CHECK_EQ_U(decode_hex("BF2A06" "930100" "940100", &u), URDOS_SW_OK);
    {
        size_t n;

        for (n = 1024u; n <= 1025u; n++) {
            size_t at = 0u;

            request[at++] = 0xBFu;
            request[at++] = 0x2Au;
            request[at++] = 0x82u;
            request[at++] = (uint8_t)((n + 7u) >> 8);
            request[at++] = (uint8_t)(n + 7u);
            request[at++] = 0x93u;
            request[at++] = 0x01u;
            request[at++] = 0x01u;
            request[at++] = 0x94u;
            request[at++] = 0x82u;
            request[at++] = (uint8_t)(n >> 8);
            request[at++] = (uint8_t)n;
            memset(&request[at], 0x5A, n);
            CHECK_EQ_U(urdos_es6_update_decode(request, at + n, &u), (n == 1024u) ? URDOS_SW_OK : URDOS_SW_INCORRECT_DATA);
        }
    }
    /* PprIds: DER of a BIT STRING with named bits, no trailing 0 bit; pprUpdateControl alone is 6A81 too. */
    CHECK_EQ_U(decode_hex("BF2A02" "9900", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A04" "99020540", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A04" "99020841", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A04" "99020780", &u), URDOS_SW_FUNCTION_NOT_SUPPORTED);
    CHECK_EQ_U(decode_hex("BF2A04" "99020640", &u), URDOS_SW_OK);
    CHECK(u.ppr == URDOS_ES10_BIT(URDOS_ES10_PPR1));
    /* A rule behind the first 32 bits: named by no document, ANDed it changes nothing. */
    CHECK_EQ_U(decode_hex("BF2A08" "9906076000000080", &u), URDOS_SW_OK);
    CHECK(u.ppr == (URDOS_ES10_BIT(URDOS_ES10_PPR1) | URDOS_ES10_BIT(URDOS_ES10_PPR2)));
    /* fallbackAllowed: a BOOLEAN of DER, never empty (SGP.32 v1.3 page 118). */
    CHECK_EQ_U(decode_hex("BF2A03" "9F6700", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A04" "9F670101", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A05" "9F670200FF", &u), URDOS_SW_INCORRECT_DATA);
    /* Service data beyond the 128 octets the card keeps, empty, or of another type (checked where it is kept). */
    CHECK_EQ_U(decode_hex("BF2A05" "BF2202" "0400", &u), URDOS_SW_OK);
    /* The members out of their order, or twice, or in the other form. */
    CHECK_EQ_U(decode_hex("BF2A06" "920141" "910141", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A06" "910141" "910142", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A02" "B100", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A04" "BF670100", &u), URDOS_SW_INCORRECT_DATA);
    /* The other form behind a member that is there: that member all the same, out of its place, never one nobody names. */
    CHECK_EQ_U(decode_hex("BF2A05" "910141" "B200", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A07" "910141" "BF670100", &u), URDOS_SW_INCORRECT_DATA);
    /* A member no document names: passed over behind the last one, refused where a named one follows it. */
    CHECK_EQ_U(decode_hex("BF2A06" "910141" "9F7F00", &u), URDOS_SW_OK);
    CHECK(u.set == URDOS_ES10_HAS_PROVIDER);
    CHECK_EQ_U(decode_hex("BF2A03" "9F7F00", &u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(decode_hex("BF2A06" "9F7F00" "910141", &u), URDOS_SW_INCORRECT_DATA);
    /* The members the operator may not change, each behind a member and between two. */
    for (i = 0u; i < sizeof(REFUSED) / sizeof(REFUSED[0]); i++) {
        uint8_t member[64];
        size_t m = hex_bytes(REFUSED[i], member, sizeof(member));
        size_t at = 0u;

        CHECK(m > 0u);
        request[at++] = 0xBFu;
        request[at++] = 0x2Au;
        request[at++] = (uint8_t)(3u + m);
        request[at++] = 0x91u;
        request[at++] = 0x01u;
        request[at++] = 0x41u;
        memcpy(&request[at], member, m);
        CHECK_EQ_U(urdos_es6_update_decode(request, at + m, &u), URDOS_SW_INCORRECT_DATA);
        request[2] = (uint8_t)(6u + m);
        request[at + m] = 0x92u;
        request[at + m + 1u] = 0x01u;
        request[at + m + 2u] = 0x42u;
        CHECK_EQ_U(urdos_es6_update_decode(request, at + m + 3u, &u), URDOS_SW_INCORRECT_DATA);
    }
}

/* ---- INSTALL [for personalization] ---- */

static void test_install(void)
{
    uint8_t data[32];
    unsigned v;

    profile_operational1(TEST_ON_SLICE_PAGE);
    /* GPCS v2.4 Table 11-41: P1 '20' alone is this command; Table 11-40 and SGP.02 v4.2 Table 65: P2 '00'. */
    for (v = 0u; v < 256u; v++) {
        CHECK_EQ_U(command(urdos_sd_install_personalisation, 0xE6u, (uint8_t)v, 0x00u, INSTALL_DATA, sizeof(INSTALL_DATA)),
                   (v == 0x20u) ? URDOS_SW_OK : URDOS_SW_INCORRECT_P1P2);
        CHECK_EQ_U(urdos_sd_personalising(&card), v == 0x20u);
        CHECK_EQ_U(command(urdos_sd_install_personalisation, 0xE6u, 0x20u, (uint8_t)v, INSTALL_DATA, sizeof(INSTALL_DATA)),
                   (v == 0x00u) ? URDOS_SW_OK : URDOS_SW_INCORRECT_P1P2);
        CHECK_EQ_U(urdos_sd_personalising(&card), v == 0x00u);
    }
    /* The answer: a single '00' (clause 11.5.3.1). */
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK(resp.len == 1u && resp_buf[0] == 0x00u && urdos_sd_personalising(&card));
    /* The level: a secured packet with a cryptographic checksum, whatever else; never an SCP03 session. */
    for (v = 0u; v < 256u; v++) {
        call.level = (uint8_t)v;
        call.transport = URDOS_SD_BY_SCP80;
        CHECK_EQ_U(install(), ((v & URDOS_SCP03_C_MAC) != 0u) ? URDOS_SW_OK : URDOS_SW_SECURITY_NOT_SATISFIED);
        call.transport = URDOS_SD_BY_SCP03;
        CHECK_EQ_U(install(), URDOS_SW_SECURITY_NOT_SATISFIED);
        CHECK(!urdos_sd_personalising(&card) && resp.len == 0u);
    }
    es6_call();
    /* Table 11-47 field by field: each length octet of '00' set, the AID's length 4 and 17, the data cut and too long. */
    for (v = 0u; v < sizeof(INSTALL_DATA); v++) {
        if (v >= 3u && v < 19u) {
            continue;
        }
        memcpy(data, INSTALL_DATA, sizeof(INSTALL_DATA));
        data[v] = (uint8_t)(data[v] + 1u);
        CHECK_EQ_U(command(urdos_sd_install_personalisation, 0xE6u, 0x20u, 0x00u, data, sizeof(INSTALL_DATA)), URDOS_SW_INCORRECT_DATA);
        CHECK(!urdos_sd_personalising(&card));
    }
    for (v = 0u; v < sizeof(INSTALL_DATA); v++) {
        CHECK_EQ_U(command(urdos_sd_install_personalisation, 0xE6u, 0x20u, 0x00u, INSTALL_DATA, v), URDOS_SW_INCORRECT_DATA);
    }
    memcpy(data, INSTALL_DATA, sizeof(INSTALL_DATA));
    data[sizeof(INSTALL_DATA)] = 0x00u;
    CHECK_EQ_U(command(urdos_sd_install_personalisation, 0xE6u, 0x20u, 0x00u, data, sizeof(INSTALL_DATA) + 1u), URDOS_SW_INCORRECT_DATA);
    {
        static const uint8_t SHORT[] = { 0x00, 0x00, 0x04, 0xA0, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00 };
        static const uint8_t PARTIAL[] = { 0x00, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x05, 0x59, 0x00, 0x00, 0x00 };
        static const uint8_t LONG[] = { 0x00, 0x00, 0x11, 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF,
                                        0xFF, 0x89, 0x00, 0x00, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00 };

        CHECK_EQ_U(command(urdos_sd_install_personalisation, 0xE6u, 0x20u, 0x00u, SHORT, sizeof(SHORT)), URDOS_SW_INCORRECT_DATA);
        CHECK_EQ_U(command(urdos_sd_install_personalisation, 0xE6u, 0x20u, 0x00u, LONG, sizeof(LONG)), URDOS_SW_INCORRECT_DATA);
        /* A partial AID of the reserved one is no AID of the ISD-P: the whole AID is named. */
        CHECK_EQ_U(command(urdos_sd_install_personalisation, 0xE6u, 0x20u, 0x00u, PARTIAL, sizeof(PARTIAL)), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    }
    /* Another application: every octet of the reserved AID changed in turn (the ISD-R's and an ISD-P's own among them). */
    for (v = 3u; v < 19u; v++) {
        memcpy(data, INSTALL_DATA, sizeof(INSTALL_DATA));
        data[v] ^= 0x01u;
        CHECK_EQ_U(command(urdos_sd_install_personalisation, 0xE6u, 0x20u, 0x00u, data, sizeof(INSTALL_DATA)), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
        CHECK(!urdos_sd_personalising(&card));
    }
    /* A supplementary domain: the exception of clause 5.4.1 is the MNO-SD's. */
    for (v = 1u; v < URDOS_SD_MAX; v++) {
        call.domain = (uint8_t)v;
        CHECK_EQ_U(install(), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    }
    es6_call();
    /* No room for its one octet. */
    call.response_room = 0u;
    CHECK_EQ_U(install(), URDOS_SW_TECHNICAL_PROBLEM);
    CHECK(!urdos_sd_personalising(&card));
    es6_call();
    /* A refused INSTALL [for personalization] ends the session that was open; a new one begins it again. */
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(command(urdos_sd_install_personalisation, 0xE6u, 0x20u, 0x00u, INSTALL_DATA, 5u), URDOS_SW_INCORRECT_DATA);
    CHECK(!urdos_sd_personalising(&card));
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK(urdos_sd_personalising(&card) && card.isdr.request_len == 0u && card.isdr.next_block == 0u);
    urdos_sd_personalisation_end(&card);
    CHECK(!urdos_sd_personalising(&card));
    /*
     * A change of the enabled profile ends the old profile's personalization session by itself
     * (urdos_card_after_switch). Every switch a command makes also ends it on the
     * way (urdos_isdr_notify_switch, the ISD-R's first block), so a planted fault, "domain: glue: a profile switch
     * keeps a half-made ES6 request" survived through the commands: the card's own step is held here directly.
     */
    es6_call();
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK(urdos_sd_personalising(&card));
    urdos_card_after_switch(&card);
    CHECK(!urdos_sd_personalising(&card));
    /* An eUICC with no profile enabled, and a card that is a file system alone: no ISD-P to personalise. */
    CHECK(test_disable_profile());
    es6_call();
    CHECK_EQ_U(install(), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    fresh_with(TEST_IMAGE_RFM);
    es6_call();
    CHECK_EQ_U(install(), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    /*
     * Out of a session the domain's own STORE DATA (GPCS v2.4 clause 11.11.1, core/src/sd_perso.c):
     * P1 '90' is the BER-TLV format, and 'BF2A' an object its Data Store keeps.
     */
    CHECK_EQ_U(store(0x90u, 0x00u, V_REMOVE_PPR1, V_REMOVE_PPR1_LEN), URDOS_SW_OK);
    /*
     * The Trusted Path privilege of the domain that processes the command (CIC v2.1 clause 5.8.8),
     * before the AID: a supplementary domain with it is answered for the AID (the exception of clause
     * 5.4.1 is the MNO-SD's), one without it '69 85'; the MNO-SD without it '69 85', with it again
     * '90 00'; a domain with no record is answered for the AID. The data field's format comes first.
     */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    /* The image's two RFM instances, which this case does not address, make room for the counters' objects of the two domains below. */
    test_work_begins();
    CHECK_EQ_U(urdos_rfm_remove(card.fs, 0u), URDOS_FS_OK);
    CHECK_EQ_U(urdos_rfm_remove(card.fs, 1u), URDOS_FS_OK);
    test_work_ends();
    es6_call();
    CHECK_EQ_U(install(), URDOS_SW_OK);
    urdos_sd_personalisation_end(&card);
    for (v = 1u; v < URDOS_SD_MAX; v++) {
        call.domain = (uint8_t)v;
        CHECK_EQ_U(install(), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
        /* The image has room for two more domains (tests/support.c, and the RFM instances removed above). */
        if (v <= 2u) {
            domain_with((uint8_t)v, (v == 1u) ? 0x80u : 0x00u);
            CHECK_EQ_U(install(), (v == 1u) ? URDOS_SW_REFERENCED_DATA_NOT_FOUND : URDOS_SW_CONDITIONS_NOT_SATISFIED);
            CHECK_EQ_U(command(urdos_sd_install_personalisation, 0xE6u, 0x20u, 0x00u, INSTALL_DATA, 5u), URDOS_SW_INCORRECT_DATA);
        }
    }
    es6_call();
    mno_trusted_path(false);
    CHECK_EQ_U(install(), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK(!urdos_sd_personalising(&card));
    mno_trusted_path(true);
    CHECK_EQ_U(install(), URDOS_SW_OK);
    urdos_sd_personalisation_end(&card);
}

/* ---- STORE DATA's blocks ---- */

static void test_blocks(void)
{
    unsigned v;

    profile_operational1(TEST_ON_SLICE_SECTOR);
    /* Out of a personalization session the domain's own STORE DATA: the request kept as a Data Store object, the metadata as it was. */
    test_work_begins();
    CHECK_EQ_U(store(0x90u, 0x00u, V_REMOVE_PPR1, V_REMOVE_PPR1_LEN), URDOS_SW_OK);
    test_work_ends();
    CHECK_EQ_U(rules(), 0x06u);
    /* SGP.22 v2.7 Table 34 whole: of the 256 P1, '10' (more blocks) and '90' (last block) alone. Each other ends the session. */
    for (v = 0u; v < 256u; v++) {
        test_work_begins();
        CHECK_EQ_U(install(), URDOS_SW_OK);
        /* A100: '88' is SGP.32's ConnectivityParametersUpdateByOperator, whose DGI '3A07' this request is not. */
        CHECK_EQ_U(store((uint8_t)v, 0x00u, V_REMOVE_PPR1, V_REMOVE_PPR1_LEN),
                   (v == 0x10u || v == 0x90u) ? URDOS_SW_OK : (v == 0x88u) ? URDOS_SW_REFERENCED_DATA_NOT_FOUND : URDOS_SW_INCORRECT_P1P2);
        CHECK_EQ_U(urdos_sd_personalising(&card), v == 0x10u);
        urdos_sd_personalisation_end(&card);
        test_work_ends();
        /* The one P1 that is a whole request unset PPR1; nothing else changed anything. */
        CHECK_EQ_U(rules(), (v < 0x90u) ? 0x06u : 0x04u);
    }
    profile_operational1(TEST_ON_SLICE_SECTOR);
    /* Each block at the level of the packet that brings it; a refusal ends the session. */
    for (v = 0u; v < 256u; v++) {
        es6_call();
        CHECK_EQ_U(install(), URDOS_SW_OK);
        call.level = (uint8_t)v;
        CHECK_EQ_U(store(0x10u, 0x00u, V_REMOVE_PPR1, 3u), ((v & URDOS_SCP03_C_MAC) != 0u) ? URDOS_SW_OK : URDOS_SW_SECURITY_NOT_SATISFIED);
        call.transport = URDOS_SD_BY_SCP03;
        /* In the session refused for its transport; out of one (the first refused) the domain's own, which asks a C-MAC. */
        CHECK_EQ_U(store(0x90u, 0x01u, &V_REMOVE_PPR1[3], 4u), URDOS_SW_SECURITY_NOT_SATISFIED);
        CHECK(!urdos_sd_personalising(&card));
    }
    es6_call();
    CHECK_EQ_U(rules(), 0x06u);
    /* A supplementary domain's STORE DATA leaves the MNO-SD's session where it was. */
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(store(0x10u, 0x00u, V_REMOVE_PPR1, 3u), URDOS_SW_OK);
    call.domain = 1u;
    /* Out of the session the domain's own STORE DATA, whose first block is '00' (CIC v2.1 clause 5.14.2.2). */
    CHECK_EQ_U(store(0x90u, 0x01u, &V_REMOVE_PPR1[3], 4u), URDOS_SW_INCORRECT_P1P2);
    call.domain = 0u;
    CHECK(urdos_sd_personalising(&card));
    /* Blocks in order: one out of it is refused, and ends the session. */
    CHECK_EQ_U(store(0x90u, 0x02u, &V_REMOVE_PPR1[3], 4u), URDOS_SW_INCORRECT_P1P2);
    CHECK(!urdos_sd_personalising(&card));
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(store(0x90u, 0x01u, V_REMOVE_PPR1, V_REMOVE_PPR1_LEN), URDOS_SW_INCORRECT_P1P2);
    /* A block number again, or one behind: refused as one ahead is. */
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(store(0x10u, 0x00u, V_REMOVE_PPR1, 2u), URDOS_SW_OK);
    CHECK_EQ_U(store(0x10u, 0x01u, &V_REMOVE_PPR1[2], 1u), URDOS_SW_OK);
    CHECK_EQ_U(store(0x90u, 0x01u, &V_REMOVE_PPR1[3], 4u), URDOS_SW_INCORRECT_P1P2);
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(store(0x10u, 0x00u, V_REMOVE_PPR1, 3u), URDOS_SW_OK);
    CHECK_EQ_U(store(0x90u, 0x00u, &V_REMOVE_PPR1[3], 4u), URDOS_SW_INCORRECT_P1P2);
    CHECK(!urdos_sd_personalising(&card));
    CHECK_EQ_U(rules(), 0x06u);
    /* No data: '67 00'. */
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(store(0x90u, 0x00u, NULL, 0u), URDOS_SW_WRONG_LENGTH);
    CHECK(!urdos_sd_personalising(&card));
    /* A request over seven blocks of one octet and a last one: the same as in one block. */
    test_work_begins();
    CHECK_EQ_U(install(), URDOS_SW_OK);
    for (v = 0u; v < V_REMOVE_PPR1_LEN - 1u; v++) {
        CHECK_EQ_U(store(0x10u, (uint8_t)v, &V_REMOVE_PPR1[v], 1u), URDOS_SW_OK);
        CHECK(urdos_sd_personalising(&card));
    }
    CHECK_EQ_U(store(0x90u, (uint8_t)v, &V_REMOVE_PPR1[v], 1u), URDOS_SW_OK);
    test_work_ends();
    CHECK(!urdos_sd_personalising(&card));
    CHECK_EQ_U(rules(), 0x04u);
    CHECK(metadata_is(V_R_GET_UPDATE_N1, V_R_GET_UPDATE_N1_LEN));
    /* The block number is one octet: 'FF' with more to come is a 257th block. */
    CHECK_EQ_U(install(), URDOS_SW_OK);
    for (v = 0u; v < 255u; v++) {
        CHECK_EQ_U(store(0x10u, (uint8_t)v, V_REMOVE_PPR1, 1u), URDOS_SW_OK);
    }
    CHECK_EQ_U(store(0x10u, 0xFFu, V_REMOVE_PPR1, 1u), URDOS_SW_INCORRECT_P1P2);
    CHECK(!urdos_sd_personalising(&card));
    CHECK_EQ_U(install(), URDOS_SW_OK);
    for (v = 0u; v < 255u; v++) {
        CHECK_EQ_U(store(0x10u, (uint8_t)v, V_REMOVE_PPR1, 1u), URDOS_SW_OK);
    }
    /* 256 octets of 'BF' repeated are no request: '6A 80', the last block taken. */
    CHECK_EQ_U(store(0x90u, 0xFFu, V_REMOVE_PPR1, 1u), URDOS_SW_INCORRECT_DATA);
    /* A request longer than the card's buffer: '6A 84' at the block that does not fit. */
    memset(request, 0x41, 255u);
    CHECK_EQ_U(install(), URDOS_SW_OK);
    for (v = 0u; v * 255u + 255u <= URDOS_ISDR_REQUEST_MAX; v++) {
        CHECK_EQ_U(store(0x10u, (uint8_t)v, request, 255u), URDOS_SW_OK);
    }
    CHECK_EQ_U(store(0x10u, (uint8_t)v, request, 255u), URDOS_SW_NOT_ENOUGH_MEMORY);
    CHECK(!urdos_sd_personalising(&card));
    /* Up to the last octet of the buffer it is taken: 1,536 octets, which are no request ('6A 80'). */
    CHECK_EQ_U(install(), URDOS_SW_OK);
    for (v = 0u; v < URDOS_ISDR_REQUEST_MAX / 256u; v++) {
        CHECK_EQ_U(store(0x10u, (uint8_t)v, request, 255u), URDOS_SW_OK);
    }
    CHECK_EQ_U(store(0x90u, (uint8_t)v, request, URDOS_ISDR_REQUEST_MAX - 255u * v), URDOS_SW_INCORRECT_DATA);
    /* A request over two packets, each its own transaction: the session lasts until the last block (TS 102 226 v19 clause 8.2.1.3.0). */
    test_work_begins();
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(store(0x10u, 0x00u, V_UPD_NAMES_REM_PPRS, 20u), URDOS_SW_OK);
    test_work_ends();
    test_work_begins();
    CHECK_EQ_U(store(0x90u, 0x01u, &V_UPD_NAMES_REM_PPRS[20], V_UPD_NAMES_REM_PPRS_LEN - 20u), URDOS_SW_OK);
    test_work_ends();
    CHECK_EQ_U(rules(), 0x00u);
    /* The profile no longer enabled by the time the last block comes: no ISD-P of an enabled profile to change. */
    profile_operational1(TEST_ON_SLICE_SECTOR);
    test_work_begins();
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(store(0x10u, 0x00u, V_REMOVE_PPR1, 3u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_platform_profile_set_state(card.platform, 0u, URDOS_PROFILE_DISABLED), URDOS_PLATFORM_OK);
    CHECK_EQ_U(store(0x90u, 0x01u, &V_REMOVE_PPR1[3], 4u), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(urdos_platform_profile_set_state(card.platform, 0u, URDOS_PROFILE_ENABLED), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK_EQ_U(rules(), 0x06u);
    /* A reset ends it, as a new card session does every half-made request. */
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(store(0x10u, 0x00u, V_REMOVE_PPR1, 3u), URDOS_SW_OK);
    urdos_card_reset(&card);
    CHECK(!urdos_sd_personalising(&card));
    /* Out of the session the domain's own STORE DATA, whose first block is '00' (CIC v2.1 clause 5.14.2.2). */
    CHECK_EQ_U(store(0x90u, 0x01u, &V_REMOVE_PPR1[3], 4u), URDOS_SW_INCORRECT_P1P2);
}

/* The ISD-R's request and the MNO-SD's share the card's one buffer: neither ever takes a block of the other. */
static void test_with_the_isdr(void)
{
    uint8_t piece[8];

    profile_operational1(TEST_ON_SLICE_PAGE);
    CHECK_EQ_U(run_hex(DECLARE_IPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    /* An ES6 request half there; the ISD-R's next block on the basic channel is no block of it, and ends both. */
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(store(0x10u, 0x00u, V_REMOVE_PPR1, 3u), URDOS_SW_OK);
    CHECK_EQ_U(run_hex("80E29101" "04" "99020520"), 0x6A86u);
    CHECK(!urdos_sd_personalising(&card));
    /* Out of the session the domain's own STORE DATA, whose first block is '00' (CIC v2.1 clause 5.14.2.2). */
    CHECK_EQ_U(store(0x90u, 0x01u, &V_REMOVE_PPR1[3], 4u), URDOS_SW_INCORRECT_P1P2);
    /* Not in the form of the alternative Case 3 command either: a block of the ISD-R's is never one of the MNO-SD's. */
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(store(0x10u, 0x00u, V_REMOVE_PPR1, 3u), URDOS_SW_OK);
    CHECK_EQ_U(run_hex("80E29001" "04" "99020520"), 0x6A86u);
    CHECK(!urdos_sd_personalising(&card));
    /* The ISD-R's first block begins its own request: the MNO-SD's session is over. */
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(store(0x10u, 0x00u, V_REMOVE_PPR1, 3u), URDOS_SW_OK);
    CHECK_EQ_U(run_hex("80E21100" "03" "BF3E03"), 0x9000u);
    CHECK(!urdos_sd_personalising(&card));
    /* Out of the session the domain's own STORE DATA, whose first block is '00' (CIC v2.1 clause 5.14.2.2). */
    CHECK_EQ_U(store(0x90u, 0x01u, &V_REMOVE_PPR1[3], 4u), URDOS_SW_INCORRECT_P1P2);
    /* The ISD-R's request half there: an INSTALL ends it, and its next block is refused. */
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(run_hex("80E29101" "03" "5C015A"), 0x6A86u);
    /* The ISD-R's request, then the MNO-SD's in the middle of it: the ISD-R's next block is refused, the MNO-SD's goes on. */
    CHECK_EQ_U(run_hex("80E21100" "03" "BF3E03"), 0x9000u);
    CHECK_EQ_U(install(), URDOS_SW_OK);
    CHECK_EQ_U(store(0x10u, 0x00u, V_REMOVE_PPR1, 3u), URDOS_SW_OK);
    memcpy(piece, &V_REMOVE_PPR1[3], 4u);
    test_work_begins();
    CHECK_EQ_U(store(0x90u, 0x01u, piece, 4u), URDOS_SW_OK);
    test_work_ends();
    CHECK_EQ_U(rules(), 0x04u);
    /* And GetEID whole after it, as before. */
    CHECK_EQ_U(run_hex("80E29100" "06" "BF3E035C015A"), 0x6115u);
}

/* ---- SGP.33-1 v1.2 clause 4.2.2: the eleven sequences ---- */

static void test_sequences(void)
{
    unsigned b;

    for (b = 2u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        test_backing backing = test_stored_backing(b);

        /* #01 Nominal: Unset PPR1. */
        profile_operational1(backing);
        CHECK_EQ_U(es6(V_REMOVE_PPR1, V_REMOVE_PPR1_LEN), URDOS_SW_OK);
        CHECK(metadata_is(V_R_GET_UPDATE_N1, V_R_GET_UPDATE_N1_LEN));
        /* #02 Nominal: Unset PPR2 and update icon (600 octets of icon: three blocks). */
        profile_operational1(backing);
        CHECK_EQ_U(es6(V_UPD_ICON_REM_PPR2, V_UPD_ICON_REM_PPR2_LEN), URDOS_SW_OK);
        CHECK(metadata_is(V_R_GET_UPDATE_N2, V_R_GET_UPDATE_N2_LEN));
        /* #03 Nominal: Unset PPR1 and PPR2 and update Profile name and Service Provider name. */
        profile_operational1(backing);
        CHECK_EQ_U(es6(V_UPD_NAMES_REM_PPRS, V_UPD_NAMES_REM_PPRS_LEN), URDOS_SW_OK);
        CHECK(metadata_is_without_rules(V_R_GET_UPDATE_N3, V_R_GET_UPDATE_N3_LEN, V_R_GET_UPDATE_N3_EMPTY_RULES, V_R_GET_UPDATE_N3_EMPTY_RULES_LEN));
        /* #04 Nominal: Delete PPRs, Service Provider and Profile names: the names gone, not empty. */
        profile_operational1(backing);
        CHECK_EQ_U(es6(V_REMOVE_NAMES_PPRS, V_REMOVE_NAMES_PPRS_LEN), URDOS_SW_OK);
        CHECK(metadata_is_without_rules(V_R_GET_UPDATE_N4, V_R_GET_UPDATE_N4_LEN, V_R_GET_UPDATE_N4_EMPTY_RULES, V_R_GET_UPDATE_N4_EMPTY_RULES_LEN));
        /*
         * #05 Nominal: Delete icon: "not applicable for this version of the specification because is indicated for FFS in
         * SGP.23" (SGP.33-1 v1.2 page 27). The clause's own case instead: both empty, both gone.
         */
        profile_operational1(backing);
        CHECK_EQ_U(es6(V_DELETE_ICON, V_DELETE_ICON_LEN), URDOS_SW_OK);
        CHECK(metadata_is(V_R_ICON_DELETED, V_R_ICON_DELETED_LEN));
        /* #06 Nominal: Delete Unset PPRs: IC2 deletes the names and the rules, step 1 sets the names again. */
        profile_operational1(backing);
        CHECK_EQ_U(es6(V_REMOVE_NAMES_PPRS, V_REMOVE_NAMES_PPRS_LEN), URDOS_SW_OK);
        CHECK_EQ_U(es6(V_UPD_NAMES_REM_PPRS, V_UPD_NAMES_REM_PPRS_LEN), URDOS_SW_OK);
        CHECK(metadata_is_without_rules(V_R_GET_UPDATE_N6, V_R_GET_UPDATE_N6_LEN, V_R_GET_UPDATE_N6_EMPTY_RULES, V_R_GET_UPDATE_N6_EMPTY_RULES_LEN));
        /* #07 Error: pprUpdateControl set: '6A 81' in the PoR, nothing changed. */
        profile_operational1(backing);
        CHECK_EQ_U(es6(V_UPD_PPR_CONTROL, V_UPD_PPR_CONTROL_LEN), URDOS_SW_FUNCTION_NOT_SUPPORTED);
        CHECK(metadata_is(V_R_METADATA_UNCHANGED, V_R_METADATA_UNCHANGED_LEN));
        /*
         * #08 Error: Update Metadata on a Disabled Profile. The packet's TAR names a domain of no mounted file system, so
         * the receiver answers it (status '06' or '09' in the PoR, SGP.23 v1.16 page 58) and the handler is never called;
         * called all the same, it finds no enabled profile and changes nothing.
         */
        profile_operational1(backing);
        CHECK(test_disable_profile());
        es6_call();
        CHECK_EQ_U(es6(V_REMOVE_PPR1, V_REMOVE_PPR1_LEN), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
        CHECK(metadata_is(V_R_METADATA_UNCHANGED, V_R_METADATA_UNCHANGED_LEN));
        /* #09 Error: Empty request. */
        profile_operational1(backing);
        CHECK_EQ_U(es6(V_UPD_NO_METADATA, V_UPD_NO_METADATA_LEN), URDOS_SW_INCORRECT_DATA);
        CHECK(metadata_is(V_R_METADATA_UNCHANGED, V_R_METADATA_UNCHANGED_LEN));
        /* #10 Error: Update Icon without Icon Type field. */
        profile_operational1(backing);
        CHECK_EQ_U(es6(V_UPD_ICON_NO_TYPE, V_UPD_ICON_NO_TYPE_LEN), URDOS_SW_INCORRECT_DATA);
        CHECK(metadata_is(V_R_METADATA_UNCHANGED, V_R_METADATA_UNCHANGED_LEN));
        /* #11 Error: Update Icon Type without Icon field. */
        profile_operational1(backing);
        CHECK_EQ_U(es6(V_UPD_ICON_TYPE_ONLY, V_UPD_ICON_TYPE_ONLY_LEN), URDOS_SW_INCORRECT_DATA);
        CHECK(metadata_is(V_R_METADATA_UNCHANGED, V_R_METADATA_UNCHANGED_LEN));
        /* Beside them: every member of pySim's five at once, and a rule list that unsets nothing. */
        profile_operational1(backing);
        CHECK_EQ_U(es6(V_UPD_PPR_NONE_UNSET, V_UPD_PPR_NONE_UNSET_LEN), URDOS_SW_OK);
        CHECK(metadata_is(V_R_METADATA_UNCHANGED, V_R_METADATA_UNCHANGED_LEN));
        CHECK_EQ_U(es6(V_UPD_ALL_FIVE, V_UPD_ALL_FIVE_LEN), URDOS_SW_OK);
        CHECK(metadata_is(V_R_ALL_FIVE, V_R_ALL_FIVE_LEN));
        /* And from the storage alone, after a power cycle. */
        CHECK(power_cycle());
        CHECK(metadata_is(V_R_ALL_FIVE, V_R_ALL_FIVE_LEN));
    }
    printf("ES6 UpdateMetadata: SGP.33-1 v1.2 clause 4.2.2, 11 sequences (#05 FFS, the clause's icon deletion in its place) on 2 backings; "
           "'99 01 00' where SGP.23 v1.16 has no profilePolicyRules: %u of 6\n",
           empty_rules_written);
}

/* ---- what is kept, and what never changes ---- */

static void test_members_kept(void)
{
    urdos_es10_profile p;
    uint8_t buffer[URDOS_METADATA_MOST];
    uint8_t curve = 0u;

    profile_operational1(TEST_ON_SLICE_PAGE);
    /* All seven of SGP.32 v1.3: the ones that are not ES6's (owner, class, the ICCID, the curve) stay as they were. */
    CHECK_EQ_U(es6(V_UPD_ALL_SEVEN, V_UPD_ALL_SEVEN_LEN), URDOS_SW_OK);
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(card.platform, 0u, URDOS_ES10_HAS_EVERY, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
    CHECK_EQ_U(p.present, URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON | URDOS_ES10_HAS_OWNER |
                              URDOS_ES10_HAS_SERVICE_DATA | URDOS_ES10_HAS_FALLBACK_ALLOWED);
    CHECK(p.provider_len == 9u && memcmp(p.provider, "SP Name 1", 9u) == 0 && p.name_len == 26u && p.icon_len == 300u && p.icon_type == 1u);
    CHECK(p.owner_len == 5u && memcmp(p.owner, "\x80\x03\x00\xF1\x10", 5u) == 0);
    CHECK(p.service_data_len == V_UPD_SERVICE_DATA_LEN - 6u && memcmp(p.service_data, &V_UPD_SERVICE_DATA[6], p.service_data_len) == 0);
    CHECK(p.fallback_allowed);
    CHECK(urdos_metadata_curve(card.platform, 0u, &curve) && curve == (uint8_t)URDOS_RSP_CURVE_P256);
    CHECK_EQ_U(rules(), 0x02u);
    {
        urdos_profile_about about;
        uint8_t iccid[URDOS_PROFILE_ICCID_LEN];

        CHECK(urdos_platform_profile_about(card.platform, 0u, &about) && about.described && about.profile_class == URDOS_ES10_CLASS_OPERATIONAL &&
              about.preinstalled);
        CHECK(hex_bytes(TEST_ICCID, iccid, sizeof(iccid)) == sizeof(iccid) && memcmp(about.iccid, iccid, sizeof(iccid)) == 0);
    }
    /* The service data deleted, then a value of another type than VendorSpecificExtension: '6A 80', nothing changed. */
    CHECK_EQ_U(es6(V_UPD_SERVICE_DATA_EMPTY, V_UPD_SERVICE_DATA_EMPTY_LEN), URDOS_SW_OK);
    CHECK_EQ_U(es6((const uint8_t *)"\xBF\x2A\x05\xBF\x22\x02\x04\x00", 8u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(es6(V_UPD_SERVICE_DATA_LONG, V_UPD_SERVICE_DATA_LONG_LEN), URDOS_SW_NOT_ENOUGH_MEMORY);
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(card.platform, 0u, URDOS_ES10_HAS_EVERY, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
    CHECK((p.present & URDOS_ES10_HAS_SERVICE_DATA) == 0u && (p.present & URDOS_ES10_HAS_OWNER) != 0u);
    /* A rule once unset is not set again: ANDed, never ORed ("The setting of a PPR in the eUICC is for further study", page 56). */
    CHECK_EQ_U(es6(V_UPD_PPR_NONE_UNSET, V_UPD_PPR_NONE_UNSET_LEN), URDOS_SW_OK);
    CHECK_EQ_U(rules(), 0x02u);

    /* A profile made with the card, with no metadata file: it gets one with what is set, and the registry's ICCID stays. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    es6_call();
    CHECK(!urdos_metadata_curve(card.platform, 0u, &curve));
    CHECK_EQ_U(es6(V_REMOVE_NAMES_PPRS, V_REMOVE_NAMES_PPRS_LEN), URDOS_SW_OK);
    CHECK(metadata_is_without_rules((const uint8_t *)"\xBF\x2D\x04\xA0\x02\xE3\x00", 7u, (const uint8_t *)"\xBF\x2D\x07\xA0\x05\xE3\x03\x99\x01\x00", 10u));
    CHECK_EQ_U(es6(V_UPD_ALL_FIVE, V_UPD_ALL_FIVE_LEN), URDOS_SW_OK);
    CHECK_EQ_U(rules(), 0x00u);
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(card.platform, 0u, URDOS_ES10_HAS_EVERY, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
    CHECK_EQ_U(p.present, URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON);
    CHECK(!urdos_metadata_curve(card.platform, 0u, &curve));
}

/* SGP.32 v1.3 clause 5.4.2: fallbackAllowed against the profile's ecallIndication and fallbackAttribute. */
static void fallback_case(bool ecall, bool allowed, bool attribute, const uint8_t *req, size_t len, urdos_sw want, bool after)
{
    urdos_es10_profile p;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    es6_call();
    memset(&p, 0, sizeof(p));
    p.present = URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_ECALL | URDOS_ES10_HAS_FALLBACK_ALLOWED |
                URDOS_ES10_HAS_FALLBACK_ATTRIBUTE;
    p.provider = (const uint8_t *)"P";
    p.provider_len = 1u;
    p.name = (const uint8_t *)"N";
    p.name_len = 1u;
    p.ecall = ecall;
    p.fallback_allowed = allowed;
    p.fallback_attribute = attribute;
    test_work_begins();
    CHECK_EQ_U(urdos_metadata_store(card.platform, 0u, &p, (uint8_t)URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK_EQ_U(es6(req, len), want);
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(card.platform, 0u, URDOS_ES10_HAS_ECALL | URDOS_ES10_HAS_FALLBACK_ALLOWED | URDOS_ES10_HAS_FALLBACK_ATTRIBUTE, &p,
                                   NULL, 0u),
               URDOS_PLATFORM_OK);
    CHECK(p.fallback_allowed == after && p.ecall == ecall && p.fallback_attribute == attribute);
}

static void test_fallback(void)
{
    unsigned k;

    /* Every one of the eight states of the three booleans, with TRUE and with FALSE. */
    for (k = 0u; k < 8u; k++) {
        bool ecall = (k & 1u) != 0u;
        bool allowed = (k & 2u) != 0u;
        bool attribute = (k & 4u) != 0u;

        fallback_case(ecall, allowed, attribute, V_UPD_FALLBACK_TRUE, V_UPD_FALLBACK_TRUE_LEN, ecall ? URDOS_SW_INCORRECT_DATA : URDOS_SW_OK,
                      ecall ? allowed : true);
        fallback_case(ecall, allowed, attribute, V_UPD_FALLBACK_FALSE, V_UPD_FALLBACK_FALSE_LEN,
                      (allowed && attribute) ? URDOS_SW_FALLBACK_ATTRIBUTE_SET : URDOS_SW_OK, allowed && attribute);
    }
    /* A refused fallbackAllowed takes the rest of the request with it. */
    fallback_case(true, false, false, V_UPD_ALL_SEVEN, V_UPD_ALL_SEVEN_LEN, URDOS_SW_INCORRECT_DATA, false);
    CHECK_EQ_U(rules(), 0x00u);
}

/* ---- the change whole or not at all ---- */

static void test_atomic(void)
{
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long total;
    unsigned long cut;
    unsigned before = 0u;
    unsigned after = 0u;

    profile_operational1(TEST_ON_SLICE_PAGE);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    card_flash.ops = 0u;
    CHECK_EQ_U(es6(V_UPD_ALL_FIVE, V_UPD_ALL_FIVE_LEN), URDOS_SW_OK);
    total = card_flash.ops;
    CHECK(total >= 1u);
    for (cut = 1u; cut <= total * 3u; cut++) {
        bool old;
        bool now;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        es6_call();
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        if (urdos_tx_begin(urdos_card_tx(&card))) {
            if (install() == URDOS_SW_OK) {
                (void)script(V_UPD_ALL_FIVE, V_UPD_ALL_FIVE_LEN);
            }
            (void)urdos_tx_commit(urdos_card_tx(&card));
        }
        card_flash.cut_at = 0u;
        if (!power_cycle() || !get_new_metadata()) {
            CHECK(false);
            return;
        }
        old = got_len == V_R_METADATA_UNCHANGED_LEN && memcmp(got, V_R_METADATA_UNCHANGED, got_len) == 0 && rules() == 0x06u;
        now = got_len == V_R_ALL_FIVE_LEN && memcmp(got, V_R_ALL_FIVE, got_len) == 0 && rules() == 0x04u;
        if (old == now) {
            CHECK(false);
            printf("  UpdateMetadata cut at operation %lu: neither the metadata before nor the one after\n", cut);
            return;
        }
        before += old ? 1u : 0u;
        after += now ? 1u : 0u;
        CHECK(!card_flash.violation);
    }
    CHECK(before > 0u && after > 0u);
    CHECK_EQ_U(before + after, total * 3u);
    printf("ES6 UpdateMetadata, the power cut at each of its %lu flash operations in 3 styles: %u times the metadata before, %u times after\n", total,
           before, after);

    /* The storage refusing from each operation on: the transaction is doomed, and the metadata as it was. */
    for (cut = 1u; cut <= total; cut++) {
        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        es6_call();
        card_flash.ops = 0u;
        card_flash.refuse_from = cut;
        if (urdos_tx_begin(urdos_card_tx(&card))) {
            if (install() == URDOS_SW_OK) {
                (void)script(V_UPD_ALL_FIVE, V_UPD_ALL_FIVE_LEN);
            }
            CHECK(!urdos_tx_commit(urdos_card_tx(&card)));
        }
        card_flash.refuse_from = 0u;
        CHECK(power_cycle());
        CHECK(metadata_is(V_R_METADATA_UNCHANGED, V_R_METADATA_UNCHANGED_LEN));
        CHECK_EQ_U(rules(), 0x06u);
    }

    /* No room for the growth: '6A 84', the metadata and the rules as they were, the transaction kept. */
    memcpy(card_flash.bytes, image, card_flash.api.size);
    CHECK(power_cycle());
    es6_call();
    {
        uint32_t lo = 0u;
        uint32_t hi = 0xFFFFu;

        test_work_begins();
        while (lo + 1u < hi) {
            uint32_t mid = lo + (hi - lo) / 2u;

            if (urdos_platform_file_resize(card.platform, 0x72F0u, mid) == URDOS_PLATFORM_OK) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        CHECK(lo > 0u && urdos_platform_file_resize(card.platform, 0x72F0u, lo) == URDOS_PLATFORM_OK);
        test_work_ends();
    }
    CHECK_EQ_U(es6(V_UPD_ICON_REM_PPR2, V_UPD_ICON_REM_PPR2_LEN), URDOS_SW_NOT_ENOUGH_MEMORY);
    CHECK(metadata_is(V_R_METADATA_UNCHANGED, V_R_METADATA_UNCHANGED_LEN));
    CHECK_EQ_U(rules(), 0x06u);
    /* What needs no more room goes through on the same full platform. */
    CHECK_EQ_U(es6(V_REMOVE_PPR1, V_REMOVE_PPR1_LEN), URDOS_SW_OK);
    CHECK_EQ_U(rules(), 0x04u);
}

/* ---- urdos_metadata_update alone: every member moved both ways ---- */

static void test_update_in_place(void)
{
    static const uint32_t STRINGS[] = { URDOS_ES10_HAS_PROVIDER, URDOS_ES10_HAS_NAME, URDOS_ES10_HAS_ICON, URDOS_ES10_HAS_NOTIFICATIONS,
                                        URDOS_ES10_HAS_OWNER,    URDOS_ES10_HAS_DP_DATA, URDOS_ES10_HAS_SERVICE_DATA, URDOS_ES10_HAS_NICKNAME };
    static const uint8_t NOTIFICATIONS[] = { 0x30, 0x0B, 0x80, 0x02, 0x07, 0x80, 0x81, 0x05, 0x61, 0x2E, 0x74, 0x65, 0x73 };
    static const uint8_t OWNER[] = { 0x80, 0x03, 0x00, 0xF1, 0x10 };
    static const uint8_t DP_DATA[] = { 0x80, 0x03, 0x2A, 0x03, 0x04 };
    uint8_t buffer[URDOS_METADATA_MOST];
    uint8_t text[300];
    urdos_es10_profile base;
    urdos_es10_profile p;
    unsigned s;
    unsigned grow;

    for (s = 0u; s < sizeof(text); s++) {
        text[s] = (uint8_t)('a' + s % 26u);
    }
    memset(&base, 0, sizeof(base));
    base.present = URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON | URDOS_ES10_HAS_NOTIFICATIONS |
                   URDOS_ES10_HAS_OWNER | URDOS_ES10_HAS_DP_DATA | URDOS_ES10_HAS_SERVICE_DATA | URDOS_ES10_HAS_NICKNAME;
    base.provider = text;
    base.provider_len = 20u;
    base.name = &text[1];
    base.name_len = 40u;
    base.icon_type = 1u;
    base.icon = &text[2];
    base.icon_len = 200u;
    base.notifications = NOTIFICATIONS;
    base.notifications_len = sizeof(NOTIFICATIONS);
    base.owner = OWNER;
    base.owner_len = sizeof(OWNER);
    base.dp_data = DP_DATA;
    base.dp_data_len = sizeof(DP_DATA);
    base.service_data = &V_UPD_SERVICE_DATA[6];
    base.service_data_len = V_UPD_SERVICE_DATA_LEN - 6u;
    base.nickname = &text[3];
    base.nickname_len = 30u;
    /* Each string member replaced by a shorter and by a longer value, and deleted: every other member read back as it was. */
    for (s = 0u; s < sizeof(STRINGS) / sizeof(STRINGS[0]); s++) {
        for (grow = 0u; grow < 3u; grow++) {
            urdos_es10_profile change;
            urdos_platform_error error;
            uint32_t bit = STRINGS[s];
            bool string = bit == URDOS_ES10_HAS_PROVIDER || bit == URDOS_ES10_HAS_NAME || bit == URDOS_ES10_HAS_ICON || bit == URDOS_ES10_HAS_NICKNAME;

            fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
            test_work_begins();
            CHECK_EQ_U(urdos_metadata_store(card.platform, 0u, &base, (uint8_t)URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
            change = base;
            if (string) {
                const uint8_t *value = &text[10];
                /* Longer than the base value and within the member's SIZE in characters (32 for the provider). */
                uint16_t len = (uint16_t)((grow == 0u) ? 5u : (bit == URDOS_ES10_HAS_PROVIDER) ? 31u : 60u);

                if (bit == URDOS_ES10_HAS_PROVIDER) {
                    change.provider = value;
                    change.provider_len = len;
                } else if (bit == URDOS_ES10_HAS_NAME) {
                    change.name = value;
                    change.name_len = len;
                } else if (bit == URDOS_ES10_HAS_ICON) {
                    change.icon = value;
                    change.icon_len = (uint16_t)((grow == 0u) ? 5u : 290u);
                } else {
                    change.nickname = value;
                    change.nickname_len = len;
                }
            }
            if (grow == 2u || !string) {
                error = urdos_metadata_update(card.platform, 0u, &change, 0u, bit);
            } else {
                error = urdos_metadata_update(card.platform, 0u, &change, bit, 0u);
            }
            CHECK_EQ_U(error, URDOS_PLATFORM_OK);
            test_work_ends();
            memset(&p, 0, sizeof(p));
            CHECK_EQ_U(urdos_metadata_read(card.platform, 0u, URDOS_ES10_HAS_EVERY, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
            if (grow == 2u || !string) {
                CHECK_EQ_U(p.present, base.present & ~bit);
            } else {
                CHECK_EQ_U(p.present, base.present);
            }
            CHECK(((p.present & URDOS_ES10_HAS_PROVIDER) == 0u) ||
                  (p.provider_len == change.provider_len && memcmp(p.provider, change.provider, p.provider_len) == 0));
            CHECK(((p.present & URDOS_ES10_HAS_NAME) == 0u) || (p.name_len == change.name_len && memcmp(p.name, change.name, p.name_len) == 0));
            CHECK(((p.present & URDOS_ES10_HAS_ICON) == 0u) || (p.icon_len == change.icon_len && memcmp(p.icon, change.icon, p.icon_len) == 0));
            CHECK(((p.present & URDOS_ES10_HAS_NICKNAME) == 0u) ||
                  (p.nickname_len == change.nickname_len && memcmp(p.nickname, change.nickname, p.nickname_len) == 0));
            CHECK(((p.present & URDOS_ES10_HAS_NOTIFICATIONS) == 0u) ||
                  (p.notifications_len == sizeof(NOTIFICATIONS) && memcmp(p.notifications, NOTIFICATIONS, sizeof(NOTIFICATIONS)) == 0));
            CHECK(((p.present & URDOS_ES10_HAS_OWNER) == 0u) || (p.owner_len == sizeof(OWNER) && memcmp(p.owner, OWNER, sizeof(OWNER)) == 0));
            CHECK(((p.present & URDOS_ES10_HAS_DP_DATA) == 0u) || (p.dp_data_len == sizeof(DP_DATA) && memcmp(p.dp_data, DP_DATA, sizeof(DP_DATA)) == 0));
            CHECK(((p.present & URDOS_ES10_HAS_SERVICE_DATA) == 0u) ||
                  (p.service_data_len == base.service_data_len && memcmp(p.service_data, base.service_data, p.service_data_len) == 0));
            CHECK(p.icon_type == 1u || (p.present & URDOS_ES10_HAS_ICON_TYPE) == 0u);
            /* The file as long as what it holds: a member deleted takes its octets with it. */
            {
                uint32_t size = 0u;
                uint32_t want = URDOS_METADATA_HEADER + p.provider_len + p.name_len + p.icon_len + p.notifications_len + p.owner_len +
                                p.dp_data_len + p.service_data_len + p.nickname_len;

                CHECK(urdos_platform_file_size(card.platform, URDOS_PLATFORM_FILE_METADATA(0u), &size) && size == want);
            }
        }
    }
    /* Several at once, growing and shrinking: the provider longer, the icon shorter, the nickname gone, the icon type changed. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    test_work_begins();
    CHECK_EQ_U(urdos_metadata_store(card.platform, 0u, &base, (uint8_t)URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
    p = base;
    p.provider = &text[100];
    p.provider_len = 32u;
    p.icon = &text[7];
    p.icon_len = 3u;
    p.icon_type = 0u;
    CHECK_EQ_U(urdos_metadata_update(card.platform, 0u, &p, URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_ICON | URDOS_ES10_HAS_ICON_TYPE,
                                     URDOS_ES10_HAS_NICKNAME | URDOS_ES10_HAS_NAME),
               URDOS_PLATFORM_OK);
    test_work_ends();
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(card.platform, 0u, URDOS_ES10_HAS_EVERY, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
    CHECK_EQ_U(p.present, base.present & ~(uint32_t)(URDOS_ES10_HAS_NICKNAME | URDOS_ES10_HAS_NAME));
    CHECK(p.provider_len == 32u && memcmp(p.provider, &text[100], 32u) == 0 && p.icon_len == 3u && memcmp(p.icon, &text[7], 3u) == 0 &&
          p.icon_type == 0u && p.owner_len == sizeof(OWNER) && p.notifications_len == sizeof(NOTIFICATIONS));
    /* Its refusals: no transaction, a member outside the file, one both set and removed, no profile, a value beyond its bound. */
    CHECK_EQ_U(urdos_metadata_update(card.platform, 0u, &base, URDOS_ES10_HAS_PROVIDER, 0u), URDOS_PLATFORM_ERR_STATE);
    test_work_begins();
    CHECK_EQ_U(urdos_metadata_update(card.platform, 0u, &base, URDOS_ES10_HAS_PPR, 0u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_metadata_update(card.platform, 0u, &base, URDOS_ES10_HAS_NAME, URDOS_ES10_HAS_NAME), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_metadata_update(card.platform, 2u, &base, URDOS_ES10_HAS_NAME, 0u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_metadata_update(card.platform, 1u, &base, URDOS_ES10_HAS_NAME, 0u), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_metadata_update(NULL, 0u, &base, URDOS_ES10_HAS_NAME, 0u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_metadata_update(card.platform, 0u, NULL, URDOS_ES10_HAS_NAME, 0u), URDOS_PLATFORM_ERR_PARAMETER);
    p = base;
    p.name_len = URDOS_METADATA_NAME_MAX + 1u;
    CHECK_EQ_U(urdos_metadata_update(card.platform, 0u, &p, URDOS_ES10_HAS_NAME, 0u), URDOS_PLATFORM_ERR_PARAMETER);
    test_work_ends();
}

/*
 * A346: SGP.22 v3.1 clause 5.4.1 (pages 283 to 288): tagsForDeletion '5C' and notificationConfigurationInfo
 * 'B6', read for every sender (ES6 has no peer version); a refusal leaves the metadata as it was.
 */
static uint32_t members_now(void)
{
    static uint8_t buffer[2048];
    urdos_es10_profile p;

    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(card.platform, 0u, URDOS_METADATA_MEMBERS, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
    return p.present;
}

static void test_v3_members(void)
{
    urdos_es6_update u;
    uint8_t req[64];
    size_t n;
    static const char *const NOT_DELETED[] = { "BF2A03" "5C0191", "BF2A03" "5C0192", "BF2A03" "5C015A", "BF2A04" "5C02BF23", "BF2A04" "5C029F70",
                                               "BF2A03" "5C0195", "BF2A03" "5C01B7", "BF2A03" "5C01BF", "BF2A05" "5C03BF8080",
                                               /* a tag both set and listed */
                                               "BF2A09" "930100" "9401FF" "5C0193", "BF2A07" "99020520" "5C0199" };
    size_t i;

    /* The icon's two tags: both deleted. '9B', 'BC', 'BF20': objects this card never holds, ignored as absent. */
    CHECK_EQ_U(decode_hex("BF2A04" "5C029394", &u), URDOS_SW_OK);
    CHECK(u.set == 0u && u.remove == (URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON) && !u.has_ppr);
    CHECK_EQ_U(decode_hex("BF2A06" "5C049BBCBF20", &u), URDOS_SW_OK);
    CHECK(u.set == 0u && u.remove == 0u && !u.has_ppr && !u.drop_rpm && !u.drop_enterprise);
    CHECK_EQ_U(decode_hex("BF2A02" "5C00", &u), URDOS_SW_OK);
    /* '99': every rule unset; 'BF22', 'B6'; 'BA' and 'BD' kept beside the metadata. */
    CHECK_EQ_U(decode_hex("BF2A03" "5C0199", &u), URDOS_SW_OK);
    CHECK(u.has_ppr && u.ppr == 0u && u.remove == 0u);
    CHECK_EQ_U(decode_hex("BF2A05" "5C03BF22B6", &u), URDOS_SW_OK);
    CHECK(u.remove == (URDOS_ES10_HAS_SERVICE_DATA | URDOS_ES10_HAS_NOTIFICATIONS));
    CHECK_EQ_U(decode_hex("BF2A04" "5C02BABD", &u), URDOS_SW_OK);
    CHECK(u.drop_rpm && u.drop_enterprise && u.remove == 0u);
    /* deleteNotAllowed ('6A 80'): the provider, the name, a non-updateable object, a tag cut or too long, one also set. */
    for (i = 0u; i < sizeof(NOT_DELETED) / sizeof(NOT_DELETED[0]); i++) {
        CHECK_EQ_U(decode_hex(NOT_DELETED[i], &u), URDOS_SW_INCORRECT_DATA);
    }
    /* 'B6' replaced whole; empty, none configured; out of its place, refused. */
    CHECK_EQ_U(decode_hex("BF2A16" "B614" "3012" "80020780" "810C6578616D706C652E74657374", &u), URDOS_SW_OK);
    CHECK(u.set == URDOS_ES10_HAS_NOTIFICATIONS && u.values.notifications_len == 20u);
    CHECK_EQ_U(decode_hex("BF2A02" "B600", &u), URDOS_SW_OK);
    CHECK(u.set == 0u && u.remove == URDOS_ES10_HAS_NOTIFICATIONS);
    CHECK_EQ_U(decode_hex("BF2A08" "910141" "B600" "920142", &u), URDOS_SW_INCORRECT_DATA);

    /* Through the ISD-P: the icon deleted, the notifications set; a deleteNotAllowed changes nothing. */
    profile_operational1(TEST_ON_SLICE_SECTOR);
    CHECK((members_now() & (URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON)) == (URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON));
    n = hex_bytes("BF2A07" "5C0191" "910141", req, sizeof(req));
    CHECK_EQ_U(es6(req, n), URDOS_SW_INCORRECT_DATA);
    CHECK(metadata_is(V_R_METADATA_UNCHANGED, V_R_METADATA_UNCHANGED_LEN));
    n = hex_bytes("BF2A04" "5C029394", req, sizeof(req));
    CHECK_EQ_U(es6(req, n), URDOS_SW_OK);
    CHECK((members_now() & (URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ICON | URDOS_ES10_HAS_PROVIDER)) == URDOS_ES10_HAS_PROVIDER);
    CHECK_EQ_U(rules(), 0x06u);
    n = hex_bytes("BF2A16" "B614" "3012" "80020780" "810C6578616D706C652E74657374", req, sizeof(req));
    CHECK_EQ_U(es6(req, n), URDOS_SW_OK);
    CHECK((members_now() & URDOS_ES10_HAS_NOTIFICATIONS) != 0u);
    n = hex_bytes("BF2A03" "5C01B6", req, sizeof(req));
    CHECK_EQ_U(es6(req, n), URDOS_SW_OK);
    CHECK((members_now() & URDOS_ES10_HAS_NOTIFICATIONS) == 0u);
    /* '99' listed: the rules all unset. */
    n = hex_bytes("BF2A03" "5C0199", req, sizeof(req));
    CHECK_EQ_U(es6(req, n), URDOS_SW_OK);
    CHECK_EQ_U(rules(), 0x00u);
    printf("A346: UpdateMetadata's tagsForDeletion and notificationConfigurationInfo of SGP.22 v3.1, deleteNotAllowed with the metadata unchanged\n");
}

void test_sd_metadata(void)
{
    test_decode();
    test_install();
    test_blocks();
    test_with_the_isdr();
    test_sequences();
    test_members_kept();
    test_fallback();
    test_atomic();
    test_update_in_place();
    test_v3_members();
}
