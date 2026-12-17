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
 * UrdOS: a profile's metadata in the platform (urdos/metadata.h).
 *
 * Nothing here is secret: every member is what GetProfilesInfo hands any terminal the gate lets in, so nothing is
 * wiped beyond what the file system wipes of a body it cuts or frees.
 */
#include <string.h>

#include "urdos/metadata.h"
#include "urdos/rsp_pki.h"

/* The header (URDOS_METADATA_HEADER octets): version, curve, icon type, the booleans, the members there (4), a length for each string (2 each). */
#define H_VERSION 0u
#define H_CURVE 1u
#define H_ICON_TYPE 2u
#define H_FLAGS 3u
#define H_PRESENT 4u
#define H_LENGTHS 8u
#define F_ECALL 0x01u
#define F_FALLBACK_ATTRIBUTE 0x02u
#define F_FALLBACK_ALLOWED 0x04u

/* The string and nested members in the order the file has them; the nickname last (urdos/metadata.h). */
enum { S_PROVIDER = 0, S_NAME, S_ICON, S_NOTIFICATIONS, S_OWNER, S_DP_DATA, S_SERVICE_DATA, S_NICKNAME, S_COUNT };

static const uint32_t STRING_BIT[S_COUNT] = {
    URDOS_ES10_HAS_PROVIDER, URDOS_ES10_HAS_NAME,    URDOS_ES10_HAS_ICON,         URDOS_ES10_HAS_NOTIFICATIONS,
    URDOS_ES10_HAS_OWNER,    URDOS_ES10_HAS_DP_DATA, URDOS_ES10_HAS_SERVICE_DATA, URDOS_ES10_HAS_NICKNAME,
};

static const uint16_t STRING_MAX[S_COUNT] = {
    URDOS_METADATA_PROVIDER_MAX, URDOS_METADATA_NAME_MAX,    URDOS_METADATA_ICON_MAX,         URDOS_METADATA_NOTIFICATIONS_MAX,
    URDOS_METADATA_OWNER_MAX,    URDOS_METADATA_DP_DATA_MAX, URDOS_METADATA_SERVICE_DATA_MAX, URDOS_METADATA_NICKNAME_MAX,
};

static void put16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* Whether the slot holds a profile: being installed, disabled or enabled. The default file system is none. */
static bool has_profile(const urdos_platform *platform, uint16_t slot)
{
    urdos_profile_about about;

    return urdos_platform_profile_about(platform, slot, &about);
}

/* The string members of a profile as two arrays, absent ones of no octets. */
static void strings_of(const urdos_es10_profile *p, const uint8_t *data[S_COUNT], uint32_t len[S_COUNT])
{
    data[S_PROVIDER] = p->provider;
    len[S_PROVIDER] = p->provider_len;
    data[S_NAME] = p->name;
    len[S_NAME] = p->name_len;
    data[S_ICON] = p->icon;
    len[S_ICON] = p->icon_len;
    data[S_NOTIFICATIONS] = p->notifications;
    len[S_NOTIFICATIONS] = p->notifications_len;
    data[S_OWNER] = p->owner;
    len[S_OWNER] = p->owner_len;
    data[S_DP_DATA] = p->dp_data;
    len[S_DP_DATA] = p->dp_data_len;
    data[S_SERVICE_DATA] = p->service_data;
    len[S_SERVICE_DATA] = p->service_data_len;
    data[S_NICKNAME] = p->nickname;
    len[S_NICKNAME] = p->nickname_len;
}

static void string_into(urdos_es10_profile *p, unsigned which, const uint8_t *data, uint16_t len)
{
    switch (which) {
    case S_PROVIDER:
        p->provider = data;
        p->provider_len = len;
        break;
    case S_NAME:
        p->name = data;
        p->name_len = len;
        break;
    case S_ICON:
        p->icon = data;
        p->icon_len = len;
        break;
    case S_NOTIFICATIONS:
        p->notifications = data;
        p->notifications_len = len;
        break;
    case S_OWNER:
        p->owner = data;
        p->owner_len = len;
        break;
    case S_DP_DATA:
        p->dp_data = data;
        p->dp_data_len = len;
        break;
    case S_SERVICE_DATA:
        p->service_data = data;
        p->service_data_len = len;
        break;
    default:
        p->nickname = data;
        p->nickname_len = len;
        break;
    }
}

static bool utf8_within(const uint8_t *s, size_t len, size_t characters)
{
    size_t count = 0u;

    return (len == 0u || s != NULL) && urdos_utf8(s, len, &count) && count <= characters;
}

/* notificationConfigurationInfo within the card's bounds: a value of its type, eight entries, each address an FQDN's length. */
static bool notifications_within(const uint8_t *content, size_t len)
{
    size_t at = 0u;
    unsigned entries = 0u;
    uint32_t events = 0u;
    const uint8_t *address = NULL;
    uint32_t address_len = 0u;
    urdos_der_in_status status;

    for (;;) {
        status = urdos_es10_notification_config_next(content, len, &at, &events, &address, &address_len);
        if (status != URDOS_DER_IN_ITEM) {
            return status == URDOS_DER_IN_END;
        }
        if (++entries > URDOS_METADATA_CONFIGURATIONS_MAX || address_len > URDOS_METADATA_ADDRESS_MAX) {
            return false;
        }
    }
}

static bool owner_within(const uint8_t *content, size_t len)
{
    urdos_es10_operator_id id;

    return urdos_es10_operator_id_decode(content, len, &id) && id.gid1_len <= URDOS_METADATA_GID_MAX && id.gid2_len <= URDOS_METADATA_GID_MAX;
}

/*
 * A nested member the codec has no public reader for (DpProprietaryData, VendorSpecificExtension): a ProfileInfo of that
 * member alone, encoded by the codec, which writes a member only when it is a value of its type.
 */
static bool encodes(const urdos_es10_profile *p, uint32_t member)
{
    uint8_t buffer[URDOS_METADATA_SERVICE_DATA_MAX + 8u];
    urdos_der_out out;
    size_t len = 0u;

    urdos_der_out_begin(&out, buffer, sizeof(buffer));
    urdos_es10_profiles_add(&out, p, member);
    return urdos_der_out_data(&out, &len) != NULL;
}

/* Every member there within its bound and a value of its type. */
static bool within(const urdos_es10_profile *p, uint32_t present)
{
    const uint8_t *data[S_COUNT];
    uint32_t len[S_COUNT];
    unsigned i;

    strings_of(p, data, len);
    for (i = 0u; i < S_COUNT; i++) {
        if ((present & STRING_BIT[i]) != 0u && (len[i] > STRING_MAX[i] || (len[i] > 0u && data[i] == NULL))) {
            return false;
        }
    }
    if (((present & URDOS_ES10_HAS_NICKNAME) != 0u && !utf8_within(p->nickname, p->nickname_len, URDOS_ES10_NICKNAME_CHARACTERS)) ||
        ((present & URDOS_ES10_HAS_PROVIDER) != 0u && !utf8_within(p->provider, p->provider_len, URDOS_ES10_PROVIDER_CHARACTERS)) ||
        ((present & URDOS_ES10_HAS_NAME) != 0u && !utf8_within(p->name, p->name_len, URDOS_ES10_NAME_CHARACTERS)) ||
        ((present & URDOS_ES10_HAS_ICON_TYPE) != 0u && p->icon_type > URDOS_ES10_ICON_PNG) ||
        ((present & URDOS_ES10_HAS_NOTIFICATIONS) != 0u && !notifications_within(p->notifications, p->notifications_len)) ||
        ((present & URDOS_ES10_HAS_OWNER) != 0u && !owner_within(p->owner, p->owner_len)) ||
        ((present & URDOS_ES10_HAS_DP_DATA) != 0u && !encodes(p, URDOS_ES10_HAS_DP_DATA)) ||
        ((present & URDOS_ES10_HAS_SERVICE_DATA) != 0u && !encodes(p, URDOS_ES10_HAS_SERVICE_DATA))) {
        return false;
    }
    return true;
}

/* The header of the slot's file, checked against the file's size; false with `exists` clear when there is none. */
static bool header_of(const urdos_platform *platform, uint16_t slot, uint8_t header[URDOS_METADATA_HEADER], bool *exists, uint32_t *size)
{
    uint32_t total = URDOS_METADATA_HEADER;
    unsigned i;

    *exists = urdos_platform_file_size(platform, URDOS_PLATFORM_FILE_METADATA(slot), size);
    if (!*exists || *size < URDOS_METADATA_HEADER ||
        !urdos_platform_file_read(platform, URDOS_PLATFORM_FILE_METADATA(slot), 0u, header, URDOS_METADATA_HEADER) ||
        header[H_VERSION] != URDOS_METADATA_VERSION) {
        return false;
    }
    for (i = 0u; i < S_COUNT; i++) {
        total += get16(&header[H_LENGTHS + 2u * i]);
    }
    return total == *size;
}

/* The header and the strings of `p` written over the whole file, which is first made the size they take. */
static urdos_platform_error write_whole(urdos_platform *platform, uint16_t slot, const urdos_es10_profile *p, uint32_t present, uint8_t curve)
{
    const uint16_t fid = URDOS_PLATFORM_FILE_METADATA(slot);
    uint8_t header[URDOS_METADATA_HEADER];
    const uint8_t *data[S_COUNT];
    uint32_t len[S_COUNT];
    uint32_t at = URDOS_METADATA_HEADER;
    urdos_platform_error error;
    unsigned i;

    strings_of(p, data, len);
    memset(header, 0, sizeof(header));
    header[H_VERSION] = URDOS_METADATA_VERSION;
    header[H_CURVE] = curve;
    header[H_ICON_TYPE] = ((present & URDOS_ES10_HAS_ICON_TYPE) != 0u) ? p->icon_type : 0u;
    header[H_FLAGS] = (uint8_t)((((present & URDOS_ES10_HAS_ECALL) != 0u && p->ecall) ? F_ECALL : 0u) |
                                (((present & URDOS_ES10_HAS_FALLBACK_ATTRIBUTE) != 0u && p->fallback_attribute) ? F_FALLBACK_ATTRIBUTE : 0u) |
                                (((present & URDOS_ES10_HAS_FALLBACK_ALLOWED) != 0u && p->fallback_allowed) ? F_FALLBACK_ALLOWED : 0u));
    put32(&header[H_PRESENT], present);
    for (i = 0u; i < S_COUNT; i++) {
        if ((present & STRING_BIT[i]) == 0u) {
            len[i] = 0u;
        }
        put16(&header[H_LENGTHS + 2u * i], len[i]);
        at += len[i];
    }
    /* Resized, never removed and made again: a growth the platform cannot promise leaves the file as it was. */
    error = urdos_platform_file_resize(platform, fid, at);
    at = URDOS_METADATA_HEADER;
    for (i = 0u; error == URDOS_PLATFORM_OK && i < S_COUNT; i++) {
        error = urdos_platform_file_write(platform, fid, at, data[i], len[i]);
        at += len[i];
    }
    if (error == URDOS_PLATFORM_OK) {
        error = urdos_platform_file_write(platform, fid, 0u, header, sizeof(header));
    }
    return error;
}

urdos_platform_error urdos_metadata_store(urdos_platform *platform, uint16_t slot, const urdos_es10_profile *profile, uint8_t curve)
{
    uint32_t present;

    if (platform == NULL || profile == NULL || slot >= platform->shape.slots || !urdos_rsp_curve_built((urdos_rsp_curve)curve)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    present = profile->present & URDOS_METADATA_MEMBERS;
    if (!within(profile, present)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (!has_profile(platform, slot)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    return write_whole(platform, slot, profile, present, curve);
}

urdos_platform_error urdos_metadata_read(const urdos_platform *platform, uint16_t slot, uint32_t members, urdos_es10_profile *profile,
                                         uint8_t *buffer, size_t cap)
{
    uint8_t header[URDOS_METADATA_HEADER];
    uint32_t size = 0u;
    uint32_t present;
    uint32_t at = URDOS_METADATA_HEADER;
    size_t used = 0u;
    bool exists = false;
    unsigned i;

    if (platform == NULL || profile == NULL || slot >= platform->shape.slots) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!header_of(platform, slot, header, &exists, &size)) {
        return exists ? URDOS_PLATFORM_ERR_STORAGE : URDOS_PLATFORM_OK;
    }
    present = get32(&header[H_PRESENT]) & URDOS_METADATA_MEMBERS & members;
    for (i = 0u; i < S_COUNT; i++) {
        uint16_t len = get16(&header[H_LENGTHS + 2u * i]);

        if ((present & STRING_BIT[i]) != 0u) {
            if (len > cap - used || (len > 0u && buffer == NULL)) {
                return URDOS_PLATFORM_ERR_PARAMETER;
            }
            if (!urdos_platform_file_read(platform, URDOS_PLATFORM_FILE_METADATA(slot), at, (len > 0u) ? &buffer[used] : NULL, len)) {
                return URDOS_PLATFORM_ERR_STORAGE;
            }
            string_into(profile, i, (len > 0u) ? &buffer[used] : buffer, len);
            used += len;
        }
        at += len;
    }
    if ((present & URDOS_ES10_HAS_ICON_TYPE) != 0u) {
        profile->icon_type = header[H_ICON_TYPE];
    }
    if ((present & URDOS_ES10_HAS_ECALL) != 0u) {
        profile->ecall = (header[H_FLAGS] & F_ECALL) != 0u;
    }
    if ((present & URDOS_ES10_HAS_FALLBACK_ATTRIBUTE) != 0u) {
        profile->fallback_attribute = (header[H_FLAGS] & F_FALLBACK_ATTRIBUTE) != 0u;
    }
    if ((present & URDOS_ES10_HAS_FALLBACK_ALLOWED) != 0u) {
        profile->fallback_allowed = (header[H_FLAGS] & F_FALLBACK_ALLOWED) != 0u;
    }
    profile->present |= present;
    return URDOS_PLATFORM_OK;
}

bool urdos_metadata_curve(const urdos_platform *platform, uint16_t slot, uint8_t *curve)
{
    uint8_t header[URDOS_METADATA_HEADER];
    uint32_t size = 0u;
    bool exists = false;

    *curve = 0u;
    if (platform == NULL || slot >= platform->shape.slots || !header_of(platform, slot, header, &exists, &size) ||
        !urdos_rsp_curve_built((urdos_rsp_curve)header[H_CURVE])) {
        return false;
    }
    *curve = header[H_CURVE];
    return true;
}

/* The strings before the nickname stay where they are; the nickname is the file's tail, cut or grown to its new length. */
urdos_platform_error urdos_metadata_set_nickname(urdos_platform *platform, uint16_t slot, const uint8_t *nickname, size_t len)
{
    const uint16_t fid = URDOS_PLATFORM_FILE_METADATA(slot);
    uint8_t header[URDOS_METADATA_HEADER];
    uint32_t size = 0u;
    uint32_t tail;
    uint32_t present;
    bool exists = false;
    urdos_platform_error error;

    if (platform == NULL || slot >= platform->shape.slots || len > URDOS_METADATA_NICKNAME_MAX ||
        !utf8_within(nickname, len, URDOS_ES10_NICKNAME_CHARACTERS)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open || !has_profile(platform, slot)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (!header_of(platform, slot, header, &exists, &size)) {
        urdos_es10_profile none;

        if (exists) {
            return URDOS_PLATFORM_ERR_STORAGE;
        }
        if (len == 0u) {
            return URDOS_PLATFORM_OK;
        }
        /* A profile with no metadata (one from an image): a file of the nickname alone, on no curve. */
        memset(&none, 0, sizeof(none));
        none.nickname = nickname;
        none.nickname_len = (uint16_t)len;
        return write_whole(platform, slot, &none, URDOS_ES10_HAS_NICKNAME, 0u);
    }
    tail = size - get16(&header[H_LENGTHS + 2u * S_NICKNAME]);
    present = get32(&header[H_PRESENT]);
    present = (len > 0u) ? (present | URDOS_ES10_HAS_NICKNAME) : (present & ~(uint32_t)URDOS_ES10_HAS_NICKNAME);
    put32(&header[H_PRESENT], present);
    put16(&header[H_LENGTHS + 2u * S_NICKNAME], (uint32_t)len);
    error = urdos_platform_file_resize(platform, fid, tail + (uint32_t)len);
    if (error == URDOS_PLATFORM_OK) {
        error = urdos_platform_file_write(platform, fid, tail, nickname, len);
    }
    if (error == URDOS_PLATFORM_OK) {
        error = urdos_platform_file_write(platform, fid, 0u, header, sizeof(header));
    }
    return error;
}

urdos_platform_error urdos_metadata_set_fallback(urdos_platform *platform, uint16_t slot, bool fallback)
{
    uint8_t header[URDOS_METADATA_HEADER];
    uint32_t size = 0u;
    bool exists = false;

    if (platform == NULL || slot >= platform->shape.slots) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open || !has_profile(platform, slot)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (!header_of(platform, slot, header, &exists, &size)) {
        urdos_es10_profile none;

        if (exists) {
            return URDOS_PLATFORM_ERR_STORAGE;
        }
        memset(&none, 0, sizeof(none));
        none.fallback_attribute = fallback;
        return write_whole(platform, slot, &none, URDOS_ES10_HAS_FALLBACK_ATTRIBUTE, 0u);
    }
    header[H_FLAGS] = (uint8_t)(fallback ? (header[H_FLAGS] | F_FALLBACK_ATTRIBUTE) : (header[H_FLAGS] & ~F_FALLBACK_ATTRIBUTE));
    put32(&header[H_PRESENT], get32(&header[H_PRESENT]) | URDOS_ES10_HAS_FALLBACK_ATTRIBUTE);
    return urdos_platform_file_write(platform, URDOS_PLATFORM_FILE_METADATA(slot), 0u, header, sizeof(header));
}

urdos_platform_error urdos_metadata_delete(urdos_platform *platform, uint16_t slot)
{
    if (platform == NULL || slot >= platform->shape.slots) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    return urdos_platform_file_resize(platform, URDOS_PLATFORM_FILE_METADATA(slot), 0u);
}

/* The installed profile of an ICCID: enabled or disabled, its ICCID in the registry. */
static bool installed_by_iccid(const urdos_platform *platform, const uint8_t *iccid, uint16_t *slot)
{
    uint16_t i;

    for (i = 0u; i < platform->shape.slots; i++) {
        urdos_profile_about about;

        if (urdos_platform_profile_about(platform, i, &about) && about.described &&
            (about.state == (uint8_t)URDOS_PROFILE_ENABLED || about.state == (uint8_t)URDOS_PROFILE_DISABLED) &&
            memcmp(about.iccid, iccid, URDOS_PROFILE_ICCID_LEN) == 0) {
            *slot = i;
            return true;
        }
    }
    return false;
}

urdos_sw urdos_metadata_nickname_function(urdos_platform *platform, const uint8_t *request, size_t request_len, urdos_der_out *out)
{
    urdos_es10_nickname_request nickname;
    uint32_t result = URDOS_ES10_NICKNAME_OK;
    uint16_t slot = 0u;
    size_t written = 0u;

    /* Not DER, or no value of the type (a nickname of more than 64 characters among them): '6A 80' (SGP.22 v2.7 clause 5.7.2). */
    if (urdos_es10_nickname_decode(request, request_len, &nickname) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Clause 5.7.21: "Verify that the target Profile is present on the eUICC", then "Update the target Profile nickname". */
    if (!installed_by_iccid(platform, nickname.iccid, &slot)) {
        result = URDOS_ES10_NICKNAME_ICCID_NOT_FOUND;
    } else if (urdos_metadata_set_nickname(platform, slot, nickname.nickname, nickname.nickname_len) != URDOS_PLATFORM_OK) {
        result = URDOS_ES10_NICKNAME_UNDEFINED_ERROR;
    }
    urdos_es10_nickname_response(out, result);
    return (urdos_der_out_data(out, &written) != NULL) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

urdos_sw urdos_isdr_set_nickname(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    if (card->platform == NULL) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    return urdos_metadata_nickname_function(card->platform, card->isdr.request, request_len, out);
}

/* ---- members replaced and deleted where they lie, for ES6 UpdateMetadata ---- */

/* The octets one copy inside the file moves at a time. */
#define MOVE_CHUNK 64u

/*
 * `len` octets of the file moved from `from` to `to`: towards the start chunk by chunk from the first octet, towards
 * the end from the last back, so that no octet is written over before it was read.
 */
static urdos_platform_error move_within(urdos_platform *platform, uint16_t fid, uint32_t from, uint32_t to, uint32_t len)
{
    uint8_t chunk[MOVE_CHUNK];
    uint32_t done = 0u;
    urdos_platform_error error = URDOS_PLATFORM_OK;

    while (error == URDOS_PLATFORM_OK && done < len) {
        uint32_t n = (len - done > MOVE_CHUNK) ? MOVE_CHUNK : len - done;
        uint32_t at = (to < from) ? done : len - done - n;

        if (!urdos_platform_file_read(platform, fid, from + at, chunk, n)) {
            return URDOS_PLATFORM_ERR_STORAGE;
        }
        error = urdos_platform_file_write(platform, fid, to + at, chunk, n);
        done += n;
    }
    return error;
}

/*
 * The members laid out again: each kept member where its new offset is, the replaced ones written from `p`, the
 * header last. The file is the larger of its two sizes while this runs, cut to the new one at the end.
 */
static urdos_platform_error update_in_place(urdos_platform *platform, uint16_t slot, uint8_t header[URDOS_METADATA_HEADER], uint32_t size,
                                            const urdos_es10_profile *p, uint32_t set, uint32_t remove)
{
    const uint16_t fid = URDOS_PLATFORM_FILE_METADATA(slot);
    const uint8_t *data[S_COUNT];
    uint32_t len[S_COUNT];
    uint32_t old_at[S_COUNT];
    uint32_t new_at[S_COUNT];
    uint32_t new_len[S_COUNT];
    uint32_t old_offset = URDOS_METADATA_HEADER;
    uint32_t total = URDOS_METADATA_HEADER;
    uint32_t changed = set | remove;
    uint32_t present = (get32(&header[H_PRESENT]) | set) & ~remove;
    urdos_platform_error error = URDOS_PLATFORM_OK;
    unsigned i;

    strings_of(p, data, len);
    for (i = 0u; i < S_COUNT; i++) {
        uint32_t old_len = get16(&header[H_LENGTHS + 2u * i]);

        new_len[i] = ((set & STRING_BIT[i]) != 0u) ? len[i] : ((remove & STRING_BIT[i]) != 0u) ? 0u : old_len;
        old_at[i] = old_offset;
        new_at[i] = total;
        old_offset += old_len;
        total += new_len[i];
    }
    /* A growth before any write: what the platform cannot promise leaves the file and the transaction as they were. */
    if (total > size) {
        error = urdos_platform_file_resize(platform, fid, total);
        if (error != URDOS_PLATFORM_OK) {
            return error;
        }
    }
    /*
     * The kept members that move towards the start, first to last, then those that move towards the end, last to first:
     * a kept member never lands on the octets of one that has still to move, since their order stays the same.
     */
    for (i = 0u; error == URDOS_PLATFORM_OK && i < S_COUNT; i++) {
        if ((changed & STRING_BIT[i]) == 0u && new_at[i] < old_at[i]) {
            error = move_within(platform, fid, old_at[i], new_at[i], new_len[i]);
        }
    }
    for (i = S_COUNT; error == URDOS_PLATFORM_OK && i > 0u; i--) {
        if ((changed & STRING_BIT[i - 1u]) == 0u && new_at[i - 1u] > old_at[i - 1u]) {
            error = move_within(platform, fid, old_at[i - 1u], new_at[i - 1u], new_len[i - 1u]);
        }
    }
    for (i = 0u; error == URDOS_PLATFORM_OK && i < S_COUNT; i++) {
        if ((set & STRING_BIT[i]) != 0u) {
            error = urdos_platform_file_write(platform, fid, new_at[i], data[i], new_len[i]);
        }
        put16(&header[H_LENGTHS + 2u * i], new_len[i]);
    }
    if ((changed & URDOS_ES10_HAS_ICON_TYPE) != 0u) {
        header[H_ICON_TYPE] = ((set & URDOS_ES10_HAS_ICON_TYPE) != 0u) ? p->icon_type : 0u;
    }
    if ((changed & URDOS_ES10_HAS_ECALL) != 0u) {
        header[H_FLAGS] = (uint8_t)(((set & URDOS_ES10_HAS_ECALL) != 0u && p->ecall) ? (header[H_FLAGS] | F_ECALL) : (header[H_FLAGS] & ~F_ECALL));
    }
    if ((changed & URDOS_ES10_HAS_FALLBACK_ATTRIBUTE) != 0u) {
        header[H_FLAGS] = (uint8_t)(((set & URDOS_ES10_HAS_FALLBACK_ATTRIBUTE) != 0u && p->fallback_attribute) ? (header[H_FLAGS] | F_FALLBACK_ATTRIBUTE)
                                                                                                                : (header[H_FLAGS] & ~F_FALLBACK_ATTRIBUTE));
    }
    if ((changed & URDOS_ES10_HAS_FALLBACK_ALLOWED) != 0u) {
        header[H_FLAGS] = (uint8_t)(((set & URDOS_ES10_HAS_FALLBACK_ALLOWED) != 0u && p->fallback_allowed) ? (header[H_FLAGS] | F_FALLBACK_ALLOWED)
                                                                                                            : (header[H_FLAGS] & ~F_FALLBACK_ALLOWED));
    }
    put32(&header[H_PRESENT], present);
    if (error == URDOS_PLATFORM_OK) {
        error = urdos_platform_file_write(platform, fid, 0u, header, URDOS_METADATA_HEADER);
    }
    if (error == URDOS_PLATFORM_OK && total < size) {
        error = urdos_platform_file_resize(platform, fid, total);
    }
    return error;
}

urdos_platform_error urdos_metadata_update(urdos_platform *platform, uint16_t slot, const urdos_es10_profile *profile, uint32_t set, uint32_t remove)
{
    uint8_t header[URDOS_METADATA_HEADER];
    uint32_t size = 0u;
    bool exists = false;
    urdos_platform_error error;

    if (platform == NULL || profile == NULL || slot >= platform->shape.slots || ((set | remove) & ~(uint32_t)URDOS_METADATA_MEMBERS) != 0u ||
        (set & remove) != 0u || !within(profile, set)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!platform->tx.open || !has_profile(platform, slot)) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    if (!header_of(platform, slot, header, &exists, &size)) {
        if (exists) {
            return URDOS_PLATFORM_ERR_STORAGE;
        }
        /* A profile with no metadata (one from an image) gets a file of the members set alone, on no curve; nothing is there to delete. */
        if (set == 0u) {
            return URDOS_PLATFORM_OK;
        }
        error = write_whole(platform, slot, profile, set, 0u);
    } else {
        error = update_in_place(platform, slot, header, size, profile, set, remove);
    }
    /* Once a write was made, the half of a change cannot stand: the transaction goes with it (urdos/tx.h). */
    if (error != URDOS_PLATFORM_OK && error != URDOS_PLATFORM_ERR_FULL) {
        urdos_tx_doom(&platform->tx);
    }
    return error;
}
