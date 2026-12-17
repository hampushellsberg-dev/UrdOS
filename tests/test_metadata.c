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
 * UrdOS tests: a profile's metadata in the platform (urdos/metadata.h)
 * and the files of the platform's that hold it (urdos_platform_file_*).
 *
 * The reference is outside the card: tests/vectors/metadata.inc and notify_profiles.inc hold what asn1tools encodes from
 * the module of SGP.32 v1.3 (StoreMetadataRequest of its clause 5.5, ProfileInfo of its clause 4.4) and from pySim's
 * (SetNickname, ConfigureISDP), by tools/vectors/notify.py. A StoreMetadataRequest is decoded by the codec, stored,
 * read back member by member with the registry's members beside it, and the ProfileInfo the codec makes of that is held
 * to the module's octets whole.
 */
#include <string.h>

#include "check.h"
#include "notify_support.h"
#include "support.h"
#include "urdos/der_out.h"
#include "urdos/metadata.h"
#include "urdos/rsp_pki.h"

#include "vectors/metadata.inc"

static uint8_t buffer[URDOS_METADATA_MOST];
static uint8_t encoded[4096];

/* The ProfileInfo of a slot with `members`: the registry's (ICCID, AID, state, class, rules) and the metadata's. */
static bool info_of(uint16_t slot, uint32_t members, const uint8_t **data, size_t *len)
{
    urdos_profile_about about;
    urdos_es10_profile p;
    urdos_der_out w;

    memset(&p, 0, sizeof(p));
    if (!urdos_platform_profile_about(&ns_platform, slot, &about)) {
        return false;
    }
    p.present = URDOS_ES10_HAS_AID | URDOS_ES10_HAS_STATE;
    p.aid = about.aid;
    p.aid_len = URDOS_PROFILE_AID_LEN;
    p.state = (about.state == (uint8_t)URDOS_PROFILE_ENABLED) ? URDOS_ES10_STATE_ENABLED : URDOS_ES10_STATE_DISABLED;
    if (about.described) {
        p.present |= URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_CLASS | URDOS_ES10_HAS_PPR;
        p.iccid = about.iccid;
        p.profile_class = about.profile_class;
        p.ppr = about.ppr;
    }
    if (urdos_metadata_read(&ns_platform, slot, members, &p, buffer, sizeof(buffer)) != URDOS_PLATFORM_OK) {
        return false;
    }
    urdos_der_out_begin(&w, encoded, sizeof(encoded));
    urdos_es10_profiles_add(&w, &p, members);
    *data = urdos_der_out_data(&w, len);
    return *data != NULL;
}

static bool info_is(uint16_t slot, uint32_t members, const uint8_t *want, size_t want_len)
{
    const uint8_t *data = NULL;
    size_t len = 0u;

    return info_of(slot, members, &data, &len) && len == want_len && memcmp(data, want, len) == 0;
}

static urdos_sw nickname(const uint8_t *request, size_t len, const uint8_t *want, size_t want_len)
{
    uint8_t out_buffer[64];
    urdos_der_out w;
    size_t got = 0u;
    const uint8_t *data;
    urdos_sw sw;

    urdos_der_out_begin(&w, out_buffer, sizeof(out_buffer));
    sw = urdos_metadata_nickname_function(&ns_platform, request, len, &w);
    if (sw == URDOS_SW_OK) {
        data = urdos_der_out_data(&w, &got);
        CHECK(data != NULL && got == want_len && memcmp(data, want, got) == 0);
    }
    return sw;
}

/* Every member of profile A, stored from its StoreMetadataRequest, read back whole and one by one; profile B with the least. */
static void test_round_trip(bool by_page)
{
    const uint8_t *data = NULL;
    size_t len = 0u;
    unsigned member;

    CHECK(ns_fresh_with_profiles(by_page, NS_ROOM));
    CHECK(ns_begin());
    CHECK_EQ_U(nickname(V_NICK_SET, V_NICK_SET_LEN, V_NICK_OK, V_NICK_OK_LEN), URDOS_SW_OK);
    CHECK_EQ_U(urdos_metadata_set_fallback(&ns_platform, 0u, true), URDOS_PLATFORM_OK);
    CHECK(ns_commit());
    /* All 18 members of ProfileInfo (SGP.32 v1.3 clause 4.4), against the module's octets; and again from the storage alone. */
    CHECK(info_is(0u, URDOS_ES10_HAS_EVERY, V_INFO_A, V_INFO_A_LEN));
    CHECK(ns_mount());
    CHECK(info_is(0u, URDOS_ES10_HAS_EVERY, V_INFO_A, V_INFO_A_LEN));
    /* Each member alone: the ProfileInfo of it holds its octets as the whole one has them. */
    for (member = 0u; member < URDOS_ES10_MEMBER_COUNT; member++) {
        urdos_der_tag tag = 0u;
        uint32_t content = 0u;
        size_t head;

        CHECK(info_of(0u, 1u << member, &data, &len));
        head = urdos_der_in_head(data, len, &tag, &content);
        CHECK(head > 0u && head + content == len && content > 0u && ns_holds(V_INFO_A, V_INFO_A_LEN, &data[head], content));
    }
    /* fallbackAttribute cleared again: fallbackAllowed, a bit of its own, stays TRUE. */
    {
        urdos_es10_profile p;

        CHECK(ns_begin());
        CHECK_EQ_U(urdos_metadata_set_fallback(&ns_platform, 0u, false), URDOS_PLATFORM_OK);
        CHECK(ns_commit());
        memset(&p, 0, sizeof(p));
        CHECK_EQ_U(urdos_metadata_read(&ns_platform, 0u, URDOS_ES10_HAS_FALLBACK_ATTRIBUTE | URDOS_ES10_HAS_FALLBACK_ALLOWED | URDOS_ES10_HAS_ECALL, &p,
                                       NULL, 0u),
                   URDOS_PLATFORM_OK);
        CHECK(p.present == (URDOS_ES10_HAS_FALLBACK_ATTRIBUTE | URDOS_ES10_HAS_FALLBACK_ALLOWED | URDOS_ES10_HAS_ECALL) && !p.fallback_attribute &&
              p.fallback_allowed && !p.ecall);
    }
    /* B: the two strings empty, no icon, no owner, no rules; what the module wrote for it and nothing more. */
    CHECK(info_is(1u, URDOS_ES10_HAS_ICCID | URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_CLASS | URDOS_ES10_HAS_NOTIFICATIONS,
                  V_INFO_B, V_INFO_B_LEN));
    {
        urdos_es10_profile p;
        uint8_t curve = 0u;

        memset(&p, 0, sizeof(p));
        CHECK_EQ_U(urdos_metadata_read(&ns_platform, 1u, URDOS_ES10_HAS_EVERY, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
        CHECK_EQ_U(p.present, URDOS_ES10_HAS_PROVIDER | URDOS_ES10_HAS_NAME | URDOS_ES10_HAS_NOTIFICATIONS);
        CHECK(urdos_metadata_curve(&ns_platform, 1u, &curve) && curve == (uint8_t)URDOS_RSP_CURVE_BRAINPOOL_P256R1);
        CHECK(urdos_metadata_curve(&ns_platform, 0u, &curve) && curve == (uint8_t)URDOS_RSP_CURVE_P256);
        /* A slot with no profile and no metadata: nothing, and no failure. */
        memset(&p, 0, sizeof(p));
        CHECK_EQ_U(urdos_metadata_read(&ns_platform, 2u, URDOS_ES10_HAS_EVERY, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
        CHECK_EQ_U(p.present, 0u);
        CHECK(!urdos_metadata_curve(&ns_platform, 2u, &curve) && curve == 0u);
        CHECK_EQ_U(urdos_metadata_read(&ns_platform, NS_SLOTS, URDOS_ES10_HAS_EVERY, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_ERR_PARAMETER);
    }
}

/* What a read needs of the caller's buffer: every octet asked for, and one short is refused. */
static void test_read_room(void)
{
    urdos_es10_profile p;
    uint32_t total = 0u;
    size_t cap;

    CHECK(ns_fresh_with_profiles(true, NS_ROOM));
    memset(&p, 0, sizeof(p));
    CHECK(urdos_platform_file_size(&ns_platform, URDOS_PLATFORM_FILE_METADATA(0u), &total));
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 0u, URDOS_ES10_HAS_EVERY, &p, buffer, total - URDOS_METADATA_HEADER), URDOS_PLATFORM_OK);
    for (cap = 0u; cap < 3u; cap++) {
        memset(&p, 0, sizeof(p));
        CHECK_EQ_U(urdos_metadata_read(&ns_platform, 0u, URDOS_ES10_HAS_EVERY, &p, buffer, cap), URDOS_PLATFORM_ERR_PARAMETER);
    }
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 0u, URDOS_ES10_HAS_EVERY, &p, buffer, total - URDOS_METADATA_HEADER - 1u), URDOS_PLATFORM_ERR_PARAMETER);
    /* The icon alone takes its 1,024 octets and no more. */
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 0u, URDOS_ES10_HAS_ICON, &p, buffer, URDOS_ES10_ICON_MAX), URDOS_PLATFORM_OK);
    CHECK(p.present == URDOS_ES10_HAS_ICON && p.icon_len == URDOS_ES10_ICON_MAX && p.icon == buffer);
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 0u, URDOS_ES10_HAS_ICON, &p, buffer, URDOS_ES10_ICON_MAX - 1u), URDOS_PLATFORM_ERR_PARAMETER);
    /* The scalars need no room at all. */
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 0u, URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ECALL | URDOS_ES10_HAS_FALLBACK_ALLOWED, &p, NULL, 0u),
               URDOS_PLATFORM_OK);
    CHECK(p.present == (URDOS_ES10_HAS_ICON_TYPE | URDOS_ES10_HAS_ECALL | URDOS_ES10_HAS_FALLBACK_ALLOWED) && p.icon_type == URDOS_ES10_ICON_PNG &&
          !p.ecall && p.fallback_allowed);
}

/* SetNickname (SGP.22 v2.7 clause 5.7.21): its three results, the lengths of the type, and what is not a request. */
static void test_set_nickname(void)
{
    static const uint8_t cut[] = { 0xBF, 0x29 };
    static const uint8_t claims[] = { 0xBF, 0x29, 0x20, 0x5A, 0x0A };
    static const uint8_t one[] = { 0xBF };
    uint8_t out_buffer[8];
    urdos_der_out w;
    urdos_es10_profile p;
    uint8_t curve = 0u;

    CHECK(ns_fresh_with_profiles(true, NS_ROOM));
    CHECK(ns_begin());
    CHECK_EQ_U(nickname(V_NICK_SET, V_NICK_SET_LEN, V_NICK_OK, V_NICK_OK_LEN), URDOS_SW_OK);
    /* 64 characters of four octets each, the longest the type has: the nickname as the module encodes it alone. */
    CHECK_EQ_U(nickname(V_NICK_LONGEST, V_NICK_LONGEST_LEN, V_NICK_OK, V_NICK_OK_LEN), URDOS_SW_OK);
    CHECK(info_is(0u, URDOS_ES10_HAS_NICKNAME, V_INFO_NICK_LONGEST, V_INFO_NICK_LONGEST_LEN));
    /* The rest of the metadata is where it was. */
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 0u, URDOS_ES10_HAS_ICON | URDOS_ES10_HAS_NAME, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
    CHECK(p.icon_len == URDOS_ES10_ICON_MAX && p.name_len == 22u && memcmp(p.name, "Profile A of the tests", 22u) == 0);
    /* An empty string removes it; removing one that is not there is no error. */
    CHECK_EQ_U(nickname(V_NICK_EMPTY, V_NICK_EMPTY_LEN, V_NICK_OK, V_NICK_OK_LEN), URDOS_SW_OK);
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 0u, URDOS_ES10_HAS_NICKNAME, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
    CHECK_EQ_U(p.present, 0u);
    CHECK_EQ_U(nickname(V_NICK_EMPTY, V_NICK_EMPTY_LEN, V_NICK_OK, V_NICK_OK_LEN), URDOS_SW_OK);
    /* An ICCID no installed profile has. */
    CHECK_EQ_U(nickname(V_NICK_UNKNOWN, V_NICK_UNKNOWN_LEN, V_NICK_NOT_FOUND, V_NICK_NOT_FOUND_LEN), URDOS_SW_OK);
    /* 65 characters are no value of the type: '6A 80' (SGP.22 v2.7 clause 5.7.2). */
    CHECK_EQ_U(nickname(V_NICK_TOO_LONG, V_NICK_TOO_LONG_LEN, NULL, 0u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(nickname(NULL, 0u, NULL, 0u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(nickname(one, sizeof(one), NULL, 0u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(nickname(cut, sizeof(cut), NULL, 0u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(nickname(claims, sizeof(claims), NULL, 0u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(nickname(V_NICK_SET, V_NICK_SET_LEN - 1u, NULL, 0u), URDOS_SW_INCORRECT_DATA);
    CHECK(ns_commit());
    /* Outside a transaction the platform takes nothing: undefinedError, and the nickname is as it was. */
    CHECK_EQ_U(nickname(V_NICK_SET, V_NICK_SET_LEN, V_NICK_UNDEFINED, V_NICK_UNDEFINED_LEN), URDOS_SW_OK);
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 0u, URDOS_ES10_HAS_NICKNAME, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
    CHECK_EQ_U(p.present, 0u);
    /* A profile being installed is not yet "present on the eUICC"; a profile from an image (no metadata) gets a file of the nickname. */
    CHECK(ns_begin());
    CHECK_EQ_U(urdos_platform_profile_create(&ns_platform, 2u, NS_PROFILE_ROOM), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_profile_describe(&ns_platform, 2u, &V_NICK_UNKNOWN[5], 2u, 0u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(nickname(V_NICK_UNKNOWN, V_NICK_UNKNOWN_LEN, V_NICK_NOT_FOUND, V_NICK_NOT_FOUND_LEN), URDOS_SW_OK);
    CHECK_EQ_U(urdos_platform_profile_set_state(&ns_platform, 2u, URDOS_PROFILE_DISABLED), URDOS_PLATFORM_OK);
    CHECK_EQ_U(nickname(V_NICK_UNKNOWN, V_NICK_UNKNOWN_LEN, V_NICK_OK, V_NICK_OK_LEN), URDOS_SW_OK);
    CHECK(ns_commit());
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 2u, URDOS_ES10_HAS_EVERY, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
    CHECK(p.present == URDOS_ES10_HAS_NICKNAME && p.nickname_len == 10u && memcmp(p.nickname, "Work phone", 10u) == 0);
    CHECK(!urdos_metadata_curve(&ns_platform, 2u, &curve));
    /* A response that does not fit is no answer. */
    CHECK(ns_begin());
    urdos_der_out_begin(&w, out_buffer, 4u);
    CHECK_EQ_U(urdos_metadata_nickname_function(&ns_platform, V_NICK_SET, V_NICK_SET_LEN, &w), URDOS_SW_TECHNICAL_PROBLEM);
    CHECK(ns_commit());
}

/* A notification configuration of `entries` entries, each an address of `address_len` octets: the content of 'B6'. */
static size_t configuration(uint8_t *into, size_t cap, unsigned entries, size_t address_len)
{
    uint8_t address[300];
    urdos_der_out w;
    const uint8_t *data;
    size_t len = 0u;
    unsigned i;

    memset(address, 'a', sizeof(address));
    urdos_der_out_begin(&w, into, cap);
    for (i = 0u; i < entries; i++) {
        size_t mark = urdos_der_out_mark(&w);

        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 1u), address, address_len);
        urdos_der_out_bits_mask(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), URDOS_ES10_BIT(URDOS_ES10_EVENT_ENABLE));
        urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE), mark);
    }
    data = urdos_der_out_data(&w, &len);
    if (data == NULL) {
        return 0u;
    }
    memmove(into, data, len);
    return len;
}

/* Every member at its bound is taken, one octet beyond is refused, and a refusal changes nothing. */
static void test_bounds(void)
{
    static uint8_t text[URDOS_METADATA_ICON_MAX + 1u];
    static uint8_t notifications[1024];
    static const uint8_t owner_long[] = { 0x80, 0x03, 0x00, 0xF1, 0x10, 0x81, 0x11, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17 };
    static const uint8_t owner_most[] = { 0x80, 0x03, 0x00, 0xF1, 0x10, 0x81, 0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                          0x82, 0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    static const uint8_t bad_utf8[] = { 0xC0, 0x80 };
    static const uint8_t no_oid[] = { 0x80, 0x00 };
    urdos_es10_profile p;
    urdos_es10_profile q;
    uint32_t before = 0u;
    uint32_t after = 0u;
    size_t notifications_len;
    size_t len;

    CHECK(ns_fresh_with_profiles(true, NS_ROOM));
    CHECK(ns_metadata_of('A', &p));
    memset(text, 'x', sizeof(text));
    CHECK(urdos_platform_file_size(&ns_platform, URDOS_PLATFORM_FILE_METADATA(0u), &before));
    CHECK(ns_begin());
    /* The strings in characters (SGP.22 v2.7 clause 5.7.15): at the bound, and one beyond. */
    q = p;
    q.provider = text;
    q.provider_len = URDOS_ES10_PROVIDER_CHARACTERS;
    q.name = text;
    q.name_len = URDOS_ES10_NAME_CHARACTERS;
    q.icon = text;
    q.icon_len = URDOS_METADATA_ICON_MAX;
    q.owner = owner_most;
    q.owner_len = sizeof(owner_most);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
    q.provider_len = URDOS_ES10_PROVIDER_CHARACTERS + 1u;
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    q = p;
    q.name = text;
    q.name_len = URDOS_ES10_NAME_CHARACTERS + 1u;
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    q = p;
    q.icon = text;
    q.icon_len = URDOS_METADATA_ICON_MAX + 1u;
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    q = p;
    q.provider = bad_utf8;
    q.provider_len = sizeof(bad_utf8);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    q = p;
    q.present |= URDOS_ES10_HAS_NICKNAME;
    q.nickname = text;
    q.nickname_len = URDOS_ES10_NICKNAME_CHARACTERS + 1u;
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    q.nickname_len = URDOS_ES10_NICKNAME_CHARACTERS;
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
    q = p;
    q.icon_type = 2u;
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    /* The configuration (its entries are [0] and [1] under AUTOMATIC TAGS): an address of 255 octets is in, one of 256 is not. */
    notifications_len = configuration(notifications, sizeof(notifications), 1u, URDOS_METADATA_ADDRESS_MAX);
    CHECK(notifications_len > 0u && notifications_len <= URDOS_METADATA_NOTIFICATIONS_MAX);
    q = p;
    q.notifications = notifications;
    q.notifications_len = (uint32_t)notifications_len;
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
    q.notifications_len = (uint32_t)configuration(notifications, sizeof(notifications), 1u, URDOS_METADATA_ADDRESS_MAX + 1u);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    q.notifications_len = (uint32_t)configuration(notifications, sizeof(notifications), URDOS_METADATA_CONFIGURATIONS_MAX, 40u);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
    q.notifications_len = (uint32_t)configuration(notifications, sizeof(notifications), URDOS_METADATA_CONFIGURATIONS_MAX + 1u, 40u);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    q.notifications_len = (uint32_t)configuration(notifications, sizeof(notifications), 2u, 200u);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
    q.notifications_len = (uint32_t)configuration(notifications, sizeof(notifications), 3u, 200u);
    CHECK(q.notifications_len > URDOS_METADATA_NOTIFICATIONS_MAX);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    q.notifications_len = 3u;
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    /* The owner's gid of 17 octets; DpProprietaryData of 127; a dpOid that is none; service data beyond 128. */
    q = p;
    q.owner = owner_long;
    q.owner_len = sizeof(owner_long);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    q = p;
    q.dp_data_len = URDOS_METADATA_DP_DATA_MAX + 1u;
    q.dp_data = text;
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    q.dp_data = no_oid;
    q.dp_data_len = sizeof(no_oid);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    q = p;
    q.service_data = text;
    q.service_data_len = URDOS_METADATA_SERVICE_DATA_MAX + 1u;
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    q.service_data_len = 4u;
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    q = p;
    q.provider = NULL;
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    /* A curve the card does not compute on, a slot with no profile, a slot beyond the registry. */
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &p, URDOS_RSP_CURVE_END), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &p, URDOS_RSP_CURVE_NONE), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 2u, &p, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, NS_SLOTS, &p, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_metadata_set_nickname(&ns_platform, 2u, (const uint8_t *)"x", 1u), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_metadata_set_nickname(&ns_platform, 0u, text, URDOS_ES10_NICKNAME_CHARACTERS + 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_metadata_set_nickname(&ns_platform, 0u, NULL, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_metadata_set_fallback(&ns_platform, 2u, true), URDOS_PLATFORM_ERR_STATE);
    CHECK(ns_commit());
    /* Profile A's file is as it was: no refusal touched it. */
    CHECK(urdos_platform_file_size(&ns_platform, URDOS_PLATFORM_FILE_METADATA(0u), &after) && after == before);
    /* Outside a transaction, nothing. */
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 0u, &p, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_metadata_set_nickname(&ns_platform, 0u, (const uint8_t *)"x", 1u), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_metadata_set_fallback(&ns_platform, 0u, true), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_metadata_delete(&ns_platform, 0u), URDOS_PLATFORM_ERR_STATE);
    /* The largest file: every string member at its bound is URDOS_METADATA_MOST octets. */
    CHECK(ns_begin());
    q = p;
    q.present |= URDOS_ES10_HAS_NICKNAME;
    q.nickname = text;
    q.nickname_len = URDOS_METADATA_NICKNAME_MAX;
    {
        /* Four-octet characters: 'F0 9F 98 80', U+1F600, as many as each bound in characters allows. */
        size_t i;

        for (i = 0u; i + 4u <= URDOS_METADATA_NAME_MAX; i += 4u) {
            text[i] = 0xF0u;
            text[i + 1u] = 0x9Fu;
            text[i + 2u] = 0x98u;
            text[i + 3u] = 0x80u;
        }
    }
    q.provider = text;
    q.provider_len = URDOS_METADATA_PROVIDER_MAX;
    q.name = text;
    q.name_len = URDOS_METADATA_NAME_MAX;
    q.icon = text;
    q.icon_len = URDOS_METADATA_ICON_MAX;
    len = configuration(notifications, sizeof(notifications), 2u, 240u);
    q.notifications = notifications;
    q.notifications_len = (uint32_t)len;
    q.owner = owner_most;
    q.owner_len = sizeof(owner_most);
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &q, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
    CHECK(urdos_platform_file_size(&ns_platform, URDOS_PLATFORM_FILE_METADATA(1u), &after));
    CHECK_EQ_U(after, URDOS_METADATA_HEADER + URDOS_METADATA_NICKNAME_MAX + URDOS_METADATA_PROVIDER_MAX + URDOS_METADATA_NAME_MAX +
                          URDOS_METADATA_ICON_MAX + len + sizeof(owner_most) + p.dp_data_len + p.service_data_len);
    CHECK(after <= URDOS_METADATA_MOST);
    CHECK(ns_commit());
    memset(&q, 0, sizeof(q));
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 1u, URDOS_ES10_HAS_EVERY, &q, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
    CHECK(q.nickname_len == URDOS_METADATA_NICKNAME_MAX && q.provider_len == URDOS_METADATA_PROVIDER_MAX && q.icon_len == URDOS_METADATA_ICON_MAX);
}

/* Deleted with its profile: gone whole, no failure when there is none, and a slot takes metadata again. */
static void test_delete(void)
{
    urdos_es10_profile p;
    uint32_t size = 0u;

    CHECK(ns_fresh_with_profiles(false, NS_ROOM));
    CHECK(ns_begin());
    CHECK_EQ_U(urdos_metadata_delete(&ns_platform, 0u), URDOS_PLATFORM_OK);
    CHECK(!urdos_platform_file_size(&ns_platform, URDOS_PLATFORM_FILE_METADATA(0u), &size));
    CHECK_EQ_U(urdos_metadata_delete(&ns_platform, 0u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_metadata_delete(&ns_platform, NS_SLOTS), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK(ns_commit());
    CHECK(ns_mount());
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 0u, URDOS_ES10_HAS_EVERY, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
    CHECK_EQ_U(p.present, 0u);
    CHECK(ns_metadata_of('A', &p));
    CHECK(ns_begin());
    CHECK_EQ_U(urdos_metadata_store(&ns_platform, 0u, &p, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_OK);
    CHECK(ns_commit());
    CHECK(urdos_platform_file_size(&ns_platform, URDOS_PLATFORM_FILE_METADATA(0u), &size) && size > URDOS_METADATA_HEADER);
}

/* A file this code did not write is refused, never read as metadata. */
static void test_not_ours(void)
{
    static const uint8_t version[1] = { 2u };
    static const uint8_t length[2] = { 0x00u, 0x01u };
    urdos_es10_profile p;
    uint8_t curve = 0u;

    CHECK(ns_fresh_with_profiles(true, NS_ROOM));
    CHECK(ns_begin());
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, URDOS_PLATFORM_FILE_METADATA(1u), 8u, length, sizeof(length)), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, URDOS_PLATFORM_FILE_METADATA(0u), 0u, version, sizeof(version)), URDOS_PLATFORM_OK);
    memset(&p, 0, sizeof(p));
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 0u, URDOS_ES10_HAS_EVERY, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_ERR_STORAGE);
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 1u, URDOS_ES10_HAS_EVERY, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_ERR_STORAGE);
    CHECK_EQ_U(p.present, 0u);
    CHECK(!urdos_metadata_curve(&ns_platform, 0u, &curve));
    CHECK_EQ_U(urdos_metadata_set_nickname(&ns_platform, 0u, (const uint8_t *)"x", 1u), URDOS_PLATFORM_ERR_STORAGE);
    CHECK_EQ_U(urdos_metadata_set_fallback(&ns_platform, 1u, true), URDOS_PLATFORM_ERR_STORAGE);
    /* A file shorter than a header. */
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, URDOS_PLATFORM_FILE_METADATA(1u), URDOS_METADATA_HEADER - 1u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_metadata_read(&ns_platform, 1u, URDOS_ES10_HAS_EVERY, &p, buffer, sizeof(buffer)), URDOS_PLATFORM_ERR_STORAGE);
    CHECK(ns_commit());
}

/* The platform without room for a metadata file: FULL, nothing changed, and the transaction is kept as it was. */
static void test_full(bool by_page)
{
    static uint8_t icon[URDOS_METADATA_ICON_MAX];
    urdos_es10_profile p;
    uint32_t size = 0u;
    uint16_t room;
    bool made = false;

    for (room = 12u; room <= NS_ROOM && !made; room++) {
        made = ns_fresh_with_profiles(by_page, room);
    }
    CHECK(made);
    memset(icon, 0x11, sizeof(icon));
    CHECK(ns_metadata_of('A', &p));
    p.icon = icon;
    CHECK(urdos_platform_file_size(&ns_platform, URDOS_PLATFORM_FILE_METADATA(1u), &size));
    CHECK(ns_begin());
    /* Grown by the icon and every string at its bound, the file needs more than the platform has: FULL, again and again. */
    {
        uint8_t text[URDOS_METADATA_NAME_MAX];
        unsigned i;
        urdos_platform_error error = URDOS_PLATFORM_OK;

        memset(text, 'n', sizeof(text));
        p.name = text;
        p.name_len = URDOS_ES10_NAME_CHARACTERS;
        for (i = 0u; i < 8u && error == URDOS_PLATFORM_OK; i++) {
            error = urdos_metadata_store(&ns_platform, (uint16_t)(i % 2u), &p, URDOS_RSP_CURVE_P256);
            if (error == URDOS_PLATFORM_OK) {
                /* Room was there for one more: take some away with a file of the platform's of its own. */
                error = urdos_platform_file_resize(&ns_platform, (uint16_t)(URDOS_PLATFORM_FILE_NOTIFICATIONS + 1u + i), 2048u);
                if (error == URDOS_PLATFORM_OK) {
                    error = urdos_platform_file_write(&ns_platform, (uint16_t)(URDOS_PLATFORM_FILE_NOTIFICATIONS + 1u + i), 0u, icon, sizeof(icon));
                }
                error = (error == URDOS_PLATFORM_ERR_FULL) ? URDOS_PLATFORM_OK : error;
            }
        }
        CHECK_EQ_U(urdos_metadata_store(&ns_platform, 1u, &p, URDOS_RSP_CURVE_P256), URDOS_PLATFORM_ERR_FULL);
    }
    CHECK(!ns_platform.tx.lost);
    CHECK(urdos_platform_file_size(&ns_platform, URDOS_PLATFORM_FILE_METADATA(1u), &size) && size >= URDOS_METADATA_HEADER);
    CHECK(ns_commit());
    /* What was kept reads back the same from the storage alone. */
    {
        uint32_t again = 0u;
        urdos_es10_profile q;

        CHECK(ns_mount());
        CHECK(urdos_platform_file_size(&ns_platform, URDOS_PLATFORM_FILE_METADATA(1u), &again) && again == size);
        memset(&q, 0, sizeof(q));
        CHECK_EQ_U(urdos_metadata_read(&ns_platform, 1u, URDOS_ES10_HAS_EVERY, &q, buffer, sizeof(buffer)), URDOS_PLATFORM_OK);
    }
}

/* The platform's files for other modules (urdos_platform_file_*): made, grown, cut, removed; every refusal. */
static void test_platform_files(void)
{
    uint8_t data[16];
    uint8_t got[16];
    uint32_t size = 0u;
    const uint16_t fid = URDOS_PLATFORM_FILE_FIRST + 0x0123u;

    CHECK(ns_fresh(true, NS_ROOM));
    memset(data, 0x3C, sizeof(data));
    /* The platform's own files and anything below '7200' are not reached. */
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, 0x7000u, 8u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, URDOS_PLATFORM_FILE_FIRST - 1u, 8u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK(!urdos_platform_file_size(&ns_platform, 0x7000u, &size) && size == 0u);
    CHECK(!urdos_platform_file_read(&ns_platform, 0x7000u, 0u, got, 1u));
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, 0x7000u, 0u, data, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, fid, 8u), URDOS_PLATFORM_ERR_STATE);
    CHECK(ns_begin());
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, fid, 0x10000u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, fid, 0u), URDOS_PLATFORM_OK);
    CHECK(!urdos_platform_file_size(&ns_platform, fid, &size));
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, fid, 0u, data, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, fid, 8u), URDOS_PLATFORM_OK);
    CHECK(urdos_platform_file_size(&ns_platform, fid, &size) && size == 8u);
    CHECK(urdos_platform_file_read(&ns_platform, fid, 0u, got, 8u) && got[0] == 0xFFu && got[7] == 0xFFu);
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, fid, 2u, data, 6u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, fid, 3u, data, 6u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, fid, 9u, data, 0u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, fid, 8u, data, 0u), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, fid, 0u, NULL, 1u), URDOS_PLATFORM_ERR_PARAMETER);
    CHECK(!urdos_platform_file_read(&ns_platform, fid, 1u, got, 8u));
    CHECK(!urdos_platform_file_read(&ns_platform, fid, 9u, got, 0u));
    CHECK(!urdos_platform_file_read(&ns_platform, fid, 0u, NULL, 1u));
    CHECK(urdos_platform_file_read(&ns_platform, fid, 8u, NULL, 0u));
    /* Grown: the new octets read 'FF'; cut: what is left is what was there. */
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, fid, 12u), URDOS_PLATFORM_OK);
    CHECK(urdos_platform_file_read(&ns_platform, fid, 0u, got, 12u) && got[1] == 0xFFu && got[2] == 0x3Cu && got[7] == 0x3Cu && got[8] == 0xFFu);
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, fid, 4u), URDOS_PLATFORM_OK);
    CHECK(urdos_platform_file_read(&ns_platform, fid, 0u, got, 4u) && got[3] == 0x3Cu && !urdos_platform_file_read(&ns_platform, fid, 0u, got, 5u));
    /* No room for a growth: FULL, the file and the transaction as they were. */
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, fid, 0xFFFFu), URDOS_PLATFORM_ERR_FULL);
    CHECK(!ns_platform.tx.lost && urdos_platform_file_size(&ns_platform, fid, &size) && size == 4u);
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, (uint16_t)(fid + 1u), 0xFFFFu), URDOS_PLATFORM_ERR_FULL);
    CHECK(!urdos_platform_file_size(&ns_platform, (uint16_t)(fid + 1u), &size));
    CHECK(ns_commit());
    CHECK_EQ_U(urdos_platform_file_write(&ns_platform, fid, 0u, data, 1u), URDOS_PLATFORM_ERR_STATE);
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, fid, 0u), URDOS_PLATFORM_ERR_STATE);
    CHECK(ns_mount());
    CHECK(urdos_platform_file_size(&ns_platform, fid, &size) && size == 4u);
    CHECK(urdos_platform_file_read(&ns_platform, fid, 0u, got, 4u) && got[2] == 0x3Cu && got[3] == 0x3Cu);
    CHECK(ns_begin());
    CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, fid, 0u), URDOS_PLATFORM_OK);
    CHECK(ns_commit());
    CHECK(ns_mount());
    CHECK(!urdos_platform_file_size(&ns_platform, fid, &size));
    /*
     * An item put where the platform has no room for it: FULL, the old value and the transaction as
     * they were, so that the command can answer for it; once there is room it is replaced in place.
     */
    {
        uint8_t big[200];
        uint8_t back[200];
        size_t len = 0u;
        uint32_t lo = 0u;
        uint32_t hi = 0xFFFFu;

        memset(big, 0x41, sizeof(big));
        CHECK(ns_begin());
        CHECK_EQ_U(urdos_platform_put(&ns_platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, big, 8u), URDOS_PLATFORM_OK);
        /* The largest module file that fits: then fewer than 200 octets of room are left. */
        while (lo + 1u < hi) {
            uint32_t mid = lo + (hi - lo) / 2u;

            if (urdos_platform_file_resize(&ns_platform, fid, mid) == URDOS_PLATFORM_OK) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        CHECK(lo > 0u && urdos_platform_file_resize(&ns_platform, fid, lo) == URDOS_PLATFORM_OK);
        memset(big, 0x42, sizeof(big));
        CHECK_EQ_U(urdos_platform_put(&ns_platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, big, sizeof(big)), URDOS_PLATFORM_ERR_FULL);
        CHECK(!ns_platform.tx.lost);
        CHECK(urdos_platform_get(&ns_platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, back, sizeof(back), &len) && len == 8u && back[0] == 0x41u);
        CHECK_EQ_U(urdos_platform_put(&ns_platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS_INITIAL, big, sizeof(big)), URDOS_PLATFORM_ERR_FULL);
        /* Room again: the longer value in place of the shorter, and a shorter one after it. */
        CHECK_EQ_U(urdos_platform_file_resize(&ns_platform, fid, 0u), URDOS_PLATFORM_OK);
        CHECK_EQ_U(urdos_platform_put(&ns_platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, big, sizeof(big)), URDOS_PLATFORM_OK);
        CHECK(urdos_platform_get(&ns_platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, back, sizeof(back), &len) && len == 200u && back[199] == 0x42u);
        CHECK_EQ_U(urdos_platform_put(&ns_platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, big, 3u), URDOS_PLATFORM_OK);
        CHECK(urdos_platform_get(&ns_platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, back, sizeof(back), &len) && len == 3u);
        CHECK(ns_commit());
        CHECK(ns_mount());
        CHECK(urdos_platform_get(&ns_platform, URDOS_PLATFORM_DEFAULT_DP_ADDRESS, back, sizeof(back), &len) && len == 3u && back[2] == 0x42u);
    }
}

/* SetNickname in the shape of isdr.c's functions, on the card of the tests (its profile's ICCID is not the vector's) and on one that is no eUICC. */
static void test_card_function(void)
{
    urdos_der_out writer;
    const uint8_t *data;
    size_t len = 0u;

    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    CHECK(card.platform != NULL);
    test_work_begins();
    memcpy(card.isdr.request, V_NICK_UNKNOWN, V_NICK_UNKNOWN_LEN);
    urdos_der_out_begin(&writer, card.isdr.response, sizeof(card.isdr.response));
    CHECK_EQ_U(urdos_isdr_set_nickname(&card, V_NICK_UNKNOWN_LEN, &writer), URDOS_SW_OK);
    data = urdos_der_out_data(&writer, &len);
    CHECK(data != NULL && len == V_NICK_NOT_FOUND_LEN && memcmp(data, V_NICK_NOT_FOUND, len) == 0);
    test_work_ends();
    fresh();
    urdos_der_out_begin(&writer, card.isdr.response, sizeof(card.isdr.response));
    CHECK_EQ_U(urdos_isdr_set_nickname(&card, V_NICK_UNKNOWN_LEN, &writer), URDOS_SW_TECHNICAL_PROBLEM);
}

void test_metadata(void)
{
    test_round_trip(true);
    test_round_trip(false);
    test_read_room();
    test_set_nickname();
    test_bounds();
    test_delete();
    test_not_ours();
    test_full(true);
    test_full(false);
    test_platform_files();
    test_card_function();
}
