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
 * UrdOS: the access rule applications of a profile and their rules on its file system (urdos/ara.h), GPD_SPE_013
 * v1.1.0.10 ("SEAC"): the records, the pages, the Command Message Data Objects that change rules (clause 5.1.1.1, pages
 * 53 to 60), the refresh tag (Table 4-4, page 36) and the responses that read them (clauses 4.1.2.1 and 5.1.2.1). No
 * card in here: the image tool runs the same functions on a script (ports/host/provision.c), the card on its commands
 * (core/src/ara.c). Every write is inside the caller's transaction of the store.
 */
#include <string.h>

#include "ara_internal.h"
#include "urdos/sd.h"
#include "urdos/store.h"

#define FORMAT 1u
/* The record's octets (URDOS_ARA_RECORD). */
#define R_FORMAT 0u
#define R_KIND 1u
#define R_LIFE_CYCLE 2u
#define R_SD 3u
#define R_PRIVILEGES 4u
#define R_PAGES 7u
#define R_FLAGS 8u
#define R_AID_LEN 9u
#define R_AID 10u
#define R_USED 42u
#define F_REGISTERED 0x01u
/* Draws of a new tag before one differs from the old (Table 4-4: "The ARA-M shall ensure that the new value is different"). */
#define TAG_DRAWS 4u
/* The applications of the consolidated set in their order: the profile's (0 to URDOS_ARA_APPS - 1), then the ISD-A's ARA-Cs. */
#define SET_SIZE (2u * URDOS_ARA_APPS)
/* The head of a rule the walks read: its tag and length, the REF-DO's tag and length and the REF-DO (URDOS_ARA_REF_MAX). */
#define HEAD 64u
#define CHUNK 64u

#define TAG_AID_REF 0x4Fu
#define TAG_REF_AR_DO 0xE2u
#define TAG_REF_DO 0xE1u
#define TAG_DEVICE_APP_ID 0xC1u
#define TAG_AR_DO 0xE3u
#define TAG_APDU_AR 0xD0u
#define TAG_NFC_AR 0xD1u
#define NEVER 0x00u
#define ALWAYS 0x01u

static const uint8_t ARA_M_AID[URDOS_ARA_M_AID_LEN] = URDOS_ARA_M_AID;
static const uint8_t ZERO_PAGE[URDOS_ARA_PAGE];

static urdos_object record_of(const urdos_fs *fs, uint8_t index)
{
    return urdos_fs_object_find_variant(fs, URDOS_OBJECT_ARA, urdos_fs_mf(fs), index);
}

static urdos_object page_of(const urdos_fs *fs, uint8_t index, uint8_t page)
{
    return urdos_fs_object_find_variant(fs, URDOS_OBJECT_ARA_RULES, urdos_fs_mf(fs), (uint8_t)(index * URDOS_ARA_PAGES_MAX + page));
}

bool urdos_ara_read(const urdos_fs *fs, uint8_t index, urdos_ara *out)
{
    uint8_t raw[URDOS_ARA_RECORD];
    urdos_object object;

    memset(out, 0, sizeof(*out));
    if (fs == NULL || index >= URDOS_ARA_APPS) {
        return false;
    }
    object = record_of(fs, index);
    if (object == URDOS_OBJECT_NONE || !urdos_fs_object_read(fs, object, raw, sizeof(raw)) || raw[R_FORMAT] != FORMAT ||
        (raw[R_KIND] != URDOS_ARA_KIND_M && raw[R_KIND] != URDOS_ARA_KIND_C) || raw[R_PAGES] == 0u || raw[R_PAGES] > URDOS_ARA_PAGES_MAX ||
        raw[R_AID_LEN] < URDOS_ARA_AID_MIN || raw[R_AID_LEN] > URDOS_ARA_AID_MAX) {
        return false;
    }
    out->kind = raw[R_KIND];
    out->life_cycle = raw[R_LIFE_CYCLE];
    out->sd = raw[R_SD];
    memcpy(out->privileges, &raw[R_PRIVILEGES], 3u);
    out->pages = raw[R_PAGES];
    out->registered = (raw[R_FLAGS] & F_REGISTERED) != 0u;
    out->aid_len = raw[R_AID_LEN];
    memcpy(out->aid, &raw[R_AID], out->aid_len);
    out->used = (uint16_t)(((uint16_t)raw[R_USED] << 8) | raw[R_USED + 1u]);
    /* A record that claims more rules than its pages hold is no record. */
    return out->used <= (uint32_t)out->pages * URDOS_ARA_PAGE;
}

static void encode(const urdos_ara *a, uint8_t raw[URDOS_ARA_RECORD])
{
    memset(raw, 0, URDOS_ARA_RECORD);
    raw[R_FORMAT] = FORMAT;
    raw[R_KIND] = a->kind;
    raw[R_LIFE_CYCLE] = a->life_cycle;
    raw[R_SD] = a->sd;
    memcpy(&raw[R_PRIVILEGES], a->privileges, 3u);
    raw[R_PAGES] = a->pages;
    raw[R_FLAGS] = (uint8_t)(a->registered ? F_REGISTERED : 0u);
    raw[R_AID_LEN] = a->aid_len;
    memcpy(&raw[R_AID], a->aid, a->aid_len);
    raw[R_USED] = (uint8_t)(a->used >> 8);
    raw[R_USED + 1u] = (uint8_t)a->used;
}

static bool record_write(urdos_fs *fs, uint8_t index, const urdos_ara *a)
{
    uint8_t raw[URDOS_ARA_RECORD];
    urdos_object object = record_of(fs, index);

    encode(a, raw);
    return object != URDOS_OBJECT_NONE && urdos_fs_object_write(fs, object, 0u, raw, sizeof(raw));
}

bool urdos_ara_find(const urdos_fs *fs, const uint8_t *aid, size_t aid_len, uint8_t *index)
{
    urdos_ara a;
    uint8_t i;

    for (i = 0u; fs != NULL && i < URDOS_ARA_APPS; i++) {
        if (urdos_ara_read(fs, i, &a) && a.aid_len == aid_len && memcmp(a.aid, aid, aid_len) == 0) {
            *index = i;
            return true;
        }
    }
    return false;
}

/* ---- an index of the calls: its file system and its place there ---- */

static urdos_fs *fs_of(const urdos_ara_env *env, uint8_t index)
{
    return ((index & URDOS_ARA_ON_PLATFORM) != 0u) ? env->platform : env->fs;
}

static uint8_t place_of(uint8_t index)
{
    return (uint8_t)(index & (uint8_t)~URDOS_ARA_ON_PLATFORM);
}

/* The i-th of the consolidated set's places as an index of the calls (the profile's, then the ISD-A's). */
static uint8_t set_index(uint8_t i)
{
    return (i < URDOS_ARA_APPS) ? i : (uint8_t)(URDOS_ARA_ON_PLATFORM | (i - URDOS_ARA_APPS));
}

bool urdos_ara_read_at(const urdos_ara_env *env, uint8_t index, urdos_ara *out)
{
    return urdos_ara_read(fs_of(env, index), place_of(index), out);
}

bool urdos_ara_locate(const urdos_ara_env *env, const uint8_t *aid, size_t aid_len, uint8_t *index)
{
    uint8_t i;

    if (urdos_ara_find(env->fs, aid, aid_len, &i)) {
        *index = i;
        return true;
    }
    if (urdos_ara_find(env->platform, aid, aid_len, &i)) {
        *index = (uint8_t)(URDOS_ARA_ON_PLATFORM | i);
        return true;
    }
    return false;
}

bool urdos_ara_aid_taken(const urdos_ara_env *env, const uint8_t *aid, size_t aid_len)
{
    uint8_t i;

    /* The OS ARA-M is at its AID on every card. */
    return (aid_len == URDOS_ARA_M_AID_LEN && memcmp(aid, ARA_M_AID, URDOS_ARA_M_AID_LEN) == 0) || urdos_ara_locate(env, aid, aid_len, &i);
}

/* ---- the pages of an application: one run of octets ---- */

static bool space_read(const urdos_fs *fs, uint8_t index, uint32_t at, uint8_t *out, size_t len)
{
    while (len != 0u) {
        uint8_t page = (uint8_t)(at / URDOS_ARA_PAGE);
        uint16_t off = (uint16_t)(at % URDOS_ARA_PAGE);
        size_t n = URDOS_ARA_PAGE - off;
        urdos_object object;

        if (n > len) {
            n = len;
        }
        if (page >= URDOS_ARA_PAGES_MAX) {
            return false;
        }
        object = page_of(fs, index, page);
        if (object == URDOS_OBJECT_NONE || !urdos_fs_object_read_at(fs, object, off, out, (uint16_t)n)) {
            return false;
        }
        out += n;
        at += (uint32_t)n;
        len -= n;
    }
    return true;
}

static bool space_write(urdos_fs *fs, uint8_t index, uint32_t at, const uint8_t *data, size_t len)
{
    while (len != 0u) {
        uint8_t page = (uint8_t)(at / URDOS_ARA_PAGE);
        uint16_t off = (uint16_t)(at % URDOS_ARA_PAGE);
        size_t n = URDOS_ARA_PAGE - off;
        urdos_object object;

        if (n > len) {
            n = len;
        }
        if (page >= URDOS_ARA_PAGES_MAX) {
            return false;
        }
        object = page_of(fs, index, page);
        if (object == URDOS_OBJECT_NONE || !urdos_fs_object_write(fs, object, off, data, (uint16_t)n)) {
            return false;
        }
        data += n;
        at += (uint32_t)n;
        len -= n;
    }
    return true;
}

/* The `n` octets at `at` taken out: what follows moves down, a chunk at a time, and `used` shrinks. */
static bool space_remove(urdos_fs *fs, uint8_t index, urdos_ara *a, uint32_t at, uint32_t n)
{
    uint8_t chunk[CHUNK];
    uint32_t from = at + n;

    while (from < a->used) {
        size_t k = a->used - from;

        if (k > sizeof(chunk)) {
            k = sizeof(chunk);
        }
        if (!space_read(fs, index, from, chunk, k) || !space_write(fs, index, from - n, chunk, k)) {
            return false;
        }
        from += (uint32_t)k;
    }
    a->used = (uint16_t)(a->used - n);
    return true;
}

/*
 * The size of the rule at `at`, from its tag and length, read into `head` (its first HEAD octets or fewer); 0 for octets
 * that are no rule within `used` (a record the walk cannot trust stops it).
 */
static size_t rule_head(const urdos_fs *fs, uint8_t index, uint32_t at, uint32_t used, uint8_t head[HEAD], size_t *head_len)
{
    size_t k = (used - at < HEAD) ? (size_t)(used - at) : HEAD;
    size_t size;

    *head_len = 0u;
    if (at >= used || k < 2u || !space_read(fs, index, at, head, k) || head[0] != TAG_REF_AR_DO) {
        return 0u;
    }
    if (head[1] < 0x80u) {
        size = 2u + head[1];
    } else if (head[1] == 0x81u && k >= 3u) {
        size = 3u + head[2];
    } else if (head[1] == 0x82u && k >= 4u) {
        size = 4u + (((size_t)head[2] << 8) | head[3]);
    } else {
        return 0u;
    }
    if (size > URDOS_ARA_RULE_MAX || size > used - at) {
        return 0u;
    }
    *head_len = (k < size) ? k : size;
    return size;
}

/* The REF-DO value of a rule from its head: where it lies in `head` and its length; false when the head lacks it. */
static bool head_ref(const uint8_t *head, size_t head_len, const uint8_t **ref, size_t *ref_len)
{
    size_t at = 0u;
    uint32_t tag;
    const uint8_t *value;
    size_t len;

    /* The REF-AR-DO's value runs past the head; only its first member, the REF-DO, has to be in it. */
    if (head_len < 2u) {
        return false;
    }
    at = (head[1] < 0x80u) ? 2u : (head[1] == 0x81u ? 3u : 4u);
    if (!urdos_ara_tlv(head, head_len, &at, &tag, &value, &len) || tag != TAG_REF_DO) {
        return false;
    }
    *ref = value;
    *ref_len = len;
    return true;
}

/* The length of a REF-DO's DeviceAppID, from its value (an AID-REF-DO then 'C1'). */
static size_t ref_device_len(const uint8_t *ref, size_t ref_len)
{
    size_t at = 0u;
    uint32_t tag;
    const uint8_t *value;
    size_t len;

    if (!urdos_ara_tlv(ref, ref_len, &at, &tag, &value, &len) || !urdos_ara_tlv(ref, ref_len, &at, &tag, &value, &len)) {
        return 0u;
    }
    return len;
}

/* The AID-REF-DO's length whole in a REF-DO's value. */
static size_t ref_aid_len(const uint8_t *ref, size_t ref_len)
{
    size_t at = 0u;
    uint32_t tag;
    const uint8_t *value;
    size_t len;

    return urdos_ara_tlv(ref, ref_len, &at, &tag, &value, &len) ? at : 0u;
}

/* The rule of application `index` whose REF-DO is `ref`: where it is and its size; false for none. */
static bool find_rule(const urdos_fs *fs, uint8_t index, uint32_t used, const uint8_t *ref, size_t ref_len, uint32_t *at_out, size_t *size_out)
{
    uint8_t head[HEAD];
    uint32_t at = 0u;

    while (at < used) {
        size_t head_len;
        size_t size = rule_head(fs, index, at, used, head, &head_len);
        const uint8_t *r;
        size_t r_len;

        if (size == 0u) {
            return false;
        }
        if (head_ref(head, head_len, &r, &r_len) && r_len == ref_len && memcmp(r, ref, ref_len) == 0) {
            *at_out = at;
            *size_out = size;
            return true;
        }
        at += (uint32_t)size;
    }
    return false;
}

/*
 * Whether an application's rules are in the consolidated set: the profile's ARA-M instance's,
 * and an ARA-C's that is not LOCKED (SEAC clause 2.2.1, page 20: "If an ARA-C is locked ...
 * the ARA-M shall ignore all rules stored to that ARA-C"). The OS ARA-M finds every ARA-C by
 * itself, registered or not. A LOCKED ARA-M instance is left out the same way.
 */
static bool consolidated(const urdos_ara *a)
{
    return (a->life_cycle & URDOS_ARA_LOCKED_BIT) == 0u;
}

/* ---- the applications ---- */

static bool life_cycle_valid(uint8_t lc)
{
    uint8_t state = (uint8_t)(lc & (uint8_t)~URDOS_ARA_LOCKED_BIT);

    return state == URDOS_ARA_INSTALLED || state == URDOS_ARA_SELECTABLE;
}

urdos_sw urdos_ara_create(const urdos_ara_env *env, const urdos_ara_spec *spec, uint8_t *index)
{
    urdos_fs *fs = spec->platform ? env->platform : env->fs;
    urdos_object_info info;
    urdos_sd sd;
    urdos_ara a;
    uint8_t i;
    uint8_t at = URDOS_ARA_APPS;
    uint8_t p;
    uint8_t pages = (spec->pages == 0u) ? (uint8_t)URDOS_ARA_PAGES_DEFAULT : spec->pages;
    uint8_t found;

    if (fs == NULL || (spec->kind != URDOS_ARA_KIND_M && spec->kind != URDOS_ARA_KIND_C) || spec->aid_len < URDOS_ARA_AID_MIN ||
        spec->aid_len > URDOS_ARA_AID_MAX || pages > URDOS_ARA_PAGES_MAX || !life_cycle_valid(spec->life_cycle)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * SEAC clause 2.1 (page 18): the ARA-M's Application AID is 'A00000015141434C00'; an
     * ARA-C's is any other. The ISD-A has no ARA-M instance: the OS ARA-M is the card's.
     */
    if ((spec->kind == URDOS_ARA_KIND_M) != (spec->aid_len == URDOS_ARA_M_AID_LEN && memcmp(spec->aid, ARA_M_AID, URDOS_ARA_M_AID_LEN) == 0) ||
        (spec->kind == URDOS_ARA_KIND_M && spec->platform)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!urdos_sd_read(fs, spec->sd, &sd)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* An AID once among the applications the OS ARA-M gathers, on either file system. */
    if (urdos_ara_find(env->fs, spec->aid, spec->aid_len, &found) || urdos_ara_find(env->platform, spec->aid, spec->aid_len, &found)) {
        return URDOS_SW_FILE_ID_EXISTS;
    }
    if (spec->kind == URDOS_ARA_KIND_M) {
        /* Page 19: "The ARA-M application is unique": one instance of it in a profile. */
        if (record_of(fs, URDOS_ARA_M) != URDOS_OBJECT_NONE) {
            return URDOS_SW_FILE_ID_EXISTS;
        }
        at = URDOS_ARA_M;
    } else {
        for (i = 1u; i < URDOS_ARA_APPS && at == URDOS_ARA_APPS; i++) {
            if (record_of(fs, i) == URDOS_OBJECT_NONE) {
                at = i;
            }
        }
        if (at == URDOS_ARA_APPS) {
            return URDOS_SW_NOT_ENOUGH_MEMORY;
        }
    }
    memset(&a, 0, sizeof(a));
    a.kind = spec->kind;
    a.life_cycle = spec->life_cycle;
    a.sd = spec->sd;
    memcpy(a.privileges, spec->privileges, 3u);
    a.pages = pages;
    a.aid_len = spec->aid_len;
    memcpy(a.aid, spec->aid, spec->aid_len);
    /* Clause 2.2.2 (page 20): "This registration process can be performed by the ARA-C itself"; the OS ARA-M is always there. */
    a.registered = spec->kind == URDOS_ARA_KIND_C;
    memset(&info, 0, sizeof(info));
    info.owner = urdos_fs_mf(fs);
    info.kind = URDOS_OBJECT_ARA_RULES;
    info.size = URDOS_ARA_PAGE;
    for (p = 0u; p < pages; p++) {
        info.variant = (uint8_t)(at * URDOS_ARA_PAGES_MAX + p);
        if (urdos_fs_object_create(fs, &info, ZERO_PAGE) != URDOS_FS_OK) {
            return URDOS_SW_NOT_ENOUGH_MEMORY;
        }
    }
    {
        uint8_t raw[URDOS_ARA_RECORD];

        encode(&a, raw);
        info.kind = URDOS_OBJECT_ARA;
        info.variant = at;
        info.size = URDOS_ARA_RECORD;
        if (urdos_fs_object_create(fs, &info, raw) != URDOS_FS_OK) {
            return URDOS_SW_NOT_ENOUGH_MEMORY;
        }
    }
    *index = (uint8_t)(spec->platform ? (URDOS_ARA_ON_PLATFORM | at) : at);
    return URDOS_SW_OK;
}

urdos_sw urdos_ara_delete(const urdos_ara_env *env, uint8_t index)
{
    urdos_fs *fs = fs_of(env, index);
    uint8_t place = place_of(index);
    urdos_ara a;
    uint8_t p;

    if (!urdos_ara_read(fs, place, &a)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    for (p = 0u; p < a.pages; p++) {
        urdos_object object = page_of(fs, place, p);

        if (object == URDOS_OBJECT_NONE || urdos_fs_object_delete(fs, object) != URDOS_FS_OK) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    /* The ARA-Cs stay registered: the OS ARA-M finds them whether or not the profile has an ARA-M instance. */
    return (urdos_fs_object_delete(fs, record_of(fs, place)) == URDOS_FS_OK) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

urdos_sw urdos_ara_set_life_cycle(const urdos_ara_env *env, uint8_t index, uint8_t life_cycle)
{
    urdos_ara a;

    if (!urdos_ara_read_at(env, index, &a)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (!life_cycle_valid(life_cycle)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    a.life_cycle = life_cycle;
    return record_write(fs_of(env, index), place_of(index), &a) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

/* ---- the Command Message Data Objects (SEAC clause 5.1.1.1) ---- */

urdos_sw urdos_ara_store_rule(const urdos_ara_env *env, uint8_t index, const uint8_t *ref_ar_do, size_t len)
{
    urdos_fs *fs = fs_of(env, index);
    uint8_t place = place_of(index);
    uint8_t *mine = &env->scratch[URDOS_ARA_RULE_MAX];
    uint8_t *other = env->scratch;
    uint8_t saved_ref[URDOS_ARA_REF_MAX];
    uint8_t saved_nfc[3];
    urdos_ara_parts parts;
    urdos_ara a;
    urdos_ara o;
    size_t n = 0u;
    size_t ref_len;
    size_t old_size = 0u;
    size_t merged = 0u;
    uint32_t old_at = 0u;
    uint32_t at;
    uint8_t i;
    bool found;
    urdos_sw sw;

    /*
     * Page 55, "ARA-M not available", has an ARA-C refuse a rule when "an ARA-M does not exist in the
     * SE, or an existing ARA-M is disabled, or the ARA-C is not connected to an existing ARA-M": the
     * OS ARA-M always exists, is never disabled, and finds every ARA-C, so no ARA-C refuses for it.
     */
    if (!urdos_ara_read(fs, place, &a)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* The rule as the card keeps it, in the upper half of the scratch (the command's octets may lie in the lower). */
    sw = urdos_ara_rule_normalise(ref_ar_do, len, mine, URDOS_ARA_RULE_MAX, &n);
    if (sw != URDOS_SW_OK && sw != (urdos_sw)0x6382u) {
        return sw;
    }
    if (!urdos_ara_rule_parts(mine, n, &parts) || parts.ref_len > sizeof(saved_ref)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    ref_len = parts.ref_len;
    memcpy(saved_ref, parts.ref, ref_len);
    /*
     * Page 55, "Conflict detection between ARA instances": "a REF-DO which exactly corresponds to the REF-DO
     * of an access rule already defined in another ARA ... is rejected with SW '6A 89'". Every other ARA the
     * OS ARA-M gathers, the profile's and the ISD-A's, LOCKED or not: a rule there is defined there.
     */
    for (i = 0u; i < SET_SIZE; i++) {
        uint8_t other_index = set_index(i);
        urdos_fs *other_fs = fs_of(env, other_index);
        uint32_t x;
        size_t y;

        if (other_index != index && urdos_ara_read(other_fs, place_of(other_index), &o) &&
            find_rule(other_fs, place_of(other_index), o.used, saved_ref, ref_len, &x, &y)) {
            return URDOS_SW_FILE_ID_EXISTS;
        }
    }
    found = find_rule(fs, place, a.used, saved_ref, ref_len, &old_at, &old_size);
    if (found && (parts.apdu_len == 0u || parts.nfc_len == 0u)) {
        /*
         * Page 54, "Rule overwrites in the current ARA", Table 5-3 (page 55): what the stored rule has and the new one
         * lacks stays, what the new one has replaces. The rule kept is read into the lower half and rebuilt where the
         * larger part is not.
         */
        urdos_ara_parts old;

        if (!space_read(fs, place, old_at, other, old_size) || !urdos_ara_rule_parts(other, old_size, &old)) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        if (parts.apdu_len == 0u && old.apdu_len != 0u) {
            /* The new rule is an NFC-AR-DO alone: the old APDU-AR-DO (lower half) and the new NFC-AR-DO into the upper half. */
            memcpy(saved_nfc, parts.nfc, 3u);
            merged = urdos_ara_rule_build(saved_ref, ref_aid_len(saved_ref, ref_len), &saved_ref[ref_aid_len(saved_ref, ref_len)],
                                          ref_len - ref_aid_len(saved_ref, ref_len), old.apdu, old.apdu_len, saved_nfc, 3u, mine,
                                          URDOS_ARA_RULE_MAX);
            if (merged == 0u) {
                return URDOS_SW_NOT_ENOUGH_MEMORY;
            }
            n = merged;
        } else if (parts.nfc_len == 0u && old.nfc_len != 0u) {
            /* The new rule is an APDU-AR-DO alone: the new one (upper half) and the old NFC-AR-DO into the lower half. */
            memcpy(saved_nfc, old.nfc, 3u);
            merged = urdos_ara_rule_build(parts.aid_ref, parts.aid_ref_len, parts.dev_ref, parts.dev_ref_len, parts.apdu, parts.apdu_len,
                                          saved_nfc, 3u, other, URDOS_ARA_RULE_MAX);
            if (merged == 0u) {
                return URDOS_SW_NOT_ENOUGH_MEMORY;
            }
            memcpy(mine, other, merged);
            n = merged;
        }
    }
    if ((uint32_t)a.used - (found ? old_size : 0u) + n > (uint32_t)a.pages * URDOS_ARA_PAGE) {
        /* Table 5-15: "Not enough memory space". */
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    if (found && !space_remove(fs, place, &a, old_at, (uint32_t)old_size)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    at = a.used;
    if (!space_write(fs, place, at, mine, n)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    a.used = (uint16_t)(a.used + n);
    if (!record_write(fs, place, &a)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    /*
     * Page 54, "Atomicity": the rule in the caller's transaction; the refresh tag follows the set's digest, so the first
     * read after the command commits answers a new one, and one that is not committed answers the old.
     */
    return sw;
}

urdos_sw urdos_ara_delete_rules(const urdos_ara_env *env, uint8_t index, const uint8_t *value, size_t len)
{
    urdos_fs *fs = fs_of(env, index);
    uint8_t place = place_of(index);
    uint8_t ref[URDOS_ARA_REF_MAX];
    uint8_t head[HEAD];
    size_t ref_len = 0u;
    bool apdu = false;
    bool nfc = false;
    bool changed = false;
    int kind = urdos_ara_delete_parse(value, len, ref, &ref_len, &apdu, &nfc);
    urdos_ara a;
    uint32_t at = 0u;

    if (!urdos_ara_read(fs, place, &a)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (kind < 0) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (kind == URDOS_ARA_DELETE_ALL) {
        changed = a.used != 0u;
        a.used = 0u;
    } else if (kind == URDOS_ARA_DELETE_AID || kind == URDOS_ARA_DELETE_REF) {
        while (at < a.used) {
            size_t head_len;
            size_t size = rule_head(fs, place, at, a.used, head, &head_len);
            const uint8_t *r;
            size_t r_len;
            bool match;

            if (size == 0u || !head_ref(head, head_len, &r, &r_len)) {
                return URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
            match = (kind == URDOS_ARA_DELETE_REF) ? (r_len == ref_len && memcmp(r, ref, ref_len) == 0)
                                                  : (ref_aid_len(r, r_len) == ref_len && memcmp(r, ref, ref_len) == 0);
            if (match) {
                if (!space_remove(fs, place, &a, at, (uint32_t)size)) {
                    return URDOS_SW_EXEC_MEMORY_PROBLEM;
                }
                changed = true;
            } else {
                at += (uint32_t)size;
            }
        }
    } else {
        /* Table 5-5 (page 56): the parts the REF-AR-DO names go; a rule left with neither goes whole. */
        uint8_t *rule = env->scratch;
        uint8_t *rebuilt = &env->scratch[URDOS_ARA_RULE_MAX];
        urdos_ara_parts p;
        size_t size = 0u;
        size_t n;
        bool keep_apdu;
        bool keep_nfc;

        if (find_rule(fs, place, a.used, ref, ref_len, &at, &size)) {
            if (!space_read(fs, place, at, rule, size) || !urdos_ara_rule_parts(rule, size, &p)) {
                return URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
            keep_apdu = p.apdu_len != 0u && !apdu;
            keep_nfc = p.nfc_len != 0u && !nfc;
            changed = (apdu && p.apdu_len != 0u) || (nfc && p.nfc_len != 0u);
            if (changed) {
                if (!space_remove(fs, place, &a, at, (uint32_t)size)) {
                    return URDOS_SW_EXEC_MEMORY_PROBLEM;
                }
                if (keep_apdu || keep_nfc) {
                    n = urdos_ara_rule_build(p.aid_ref, p.aid_ref_len, p.dev_ref, p.dev_ref_len, keep_apdu ? p.apdu : NULL,
                                             keep_apdu ? p.apdu_len : 0u, keep_nfc ? p.nfc : NULL, keep_nfc ? p.nfc_len : 0u, rebuilt,
                                             URDOS_ARA_RULE_MAX);
                    if (n == 0u || !space_write(fs, place, a.used, rebuilt, n)) {
                        return URDOS_SW_EXEC_MEMORY_PROBLEM;
                    }
                    a.used = (uint16_t)(a.used + n);
                }
            }
        }
    }
    /* Page 56: "If the Command-Delete refers to a rule already deleted, then the response shall be SW '6A 88'". */
    if (!changed) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    return record_write(fs, place, &a) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

urdos_sw urdos_ara_update_tag(const urdos_ara_env *env)
{
    /* Table 5-6: "Request the ARA-M to update the refresh tag": the next use draws one unlike it (Table 4-4). */
    if (env->tag != NULL) {
        env->tag->stale = true;
    }
    return URDOS_SW_OK;
}

urdos_sw urdos_ara_register(const urdos_ara_env *env, const uint8_t *value, size_t len)
{
    bool valid = true;
    const uint8_t *aid;
    size_t aid_len;
    unsigned i;

    for (i = 0u; urdos_ara_register_aid(value, len, i, &aid, &aid_len, &valid); i++) {
        urdos_ara c;
        uint8_t index;

        /* Page 57: "If a provided AID does not correspond to an installed ARA-C, then this AID shall be ignored". */
        if (!urdos_ara_locate(env, aid, aid_len, &index) || !urdos_ara_read_at(env, index, &c) || c.kind != URDOS_ARA_KIND_C || c.registered) {
            continue;
        }
        c.registered = true;
        if (!record_write(fs_of(env, index), place_of(index), &c)) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    return valid ? URDOS_SW_OK : URDOS_SW_INCORRECT_DATA;
}

/* ---- the responses ---- */

/* The octets of a response that fall in the window [offset, offset + len) go to `out`; `pos` counts every one. */
typedef struct {
    uint32_t pos;
    uint32_t offset;
    uint8_t *out;
    uint16_t len;
    uint16_t got;
} sink;

static void sink_put(sink *s, const uint8_t *data, size_t n)
{
    uint32_t end = s->offset + s->len;

    if (s->out != NULL && s->pos + n > s->offset && s->pos < end) {
        uint32_t from = (s->pos < s->offset) ? s->offset - s->pos : 0u;
        uint32_t to = (s->pos + n > end) ? end - s->pos : (uint32_t)n;

        memcpy(&s->out[s->pos + from - s->offset], &data[from], to - from);
        s->got = (uint16_t)(s->got + (to - from));
    }
    s->pos += (uint32_t)n;
}

/* Whether a sink wants octets between `pos` and `pos + n`. */
static bool sink_wants(const sink *s, size_t n)
{
    return s->out != NULL && s->pos + n > s->offset && s->pos < s->offset + s->len;
}

/* The rules of an application into the sink, those with a SHA-256 DeviceAppID left out unless `sha256`. */
static bool own_rules(const urdos_fs *fs, uint8_t index, const urdos_ara *a, bool sha256, sink *s)
{
    uint8_t head[HEAD];
    uint8_t chunk[CHUNK];
    uint32_t at = 0u;

    while (at < a->used) {
        size_t head_len;
        size_t size = rule_head(fs, index, at, a->used, head, &head_len);
        const uint8_t *r;
        size_t r_len;
        size_t done;

        if (size == 0u || !head_ref(head, head_len, &r, &r_len)) {
            return false;
        }
        if (!sha256 && ref_device_len(r, r_len) == 32u) {
            at += (uint32_t)size;
            continue;
        }
        if (!sink_wants(s, size)) {
            s->pos += (uint32_t)size;
            at += (uint32_t)size;
            continue;
        }
        for (done = 0u; done < size;) {
            size_t k = (size - done < sizeof(chunk)) ? size - done : sizeof(chunk);

            if (!space_read(fs, index, at + (uint32_t)done, chunk, k)) {
                return false;
            }
            sink_put(s, chunk, k);
            done += k;
        }
        at += (uint32_t)size;
    }
    return true;
}

typedef struct {
    sink *s;
    bool sha256;
} arf_sink;

static bool arf_to_sink(void *ctx, const uint8_t *rule, size_t len)
{
    arf_sink *a = ctx;
    urdos_ara_parts p;

    if (!a->sha256 && urdos_ara_rule_parts(rule, len, &p) && ref_device_len(p.ref, p.ref_len) == 32u) {
        return true;
    }
    sink_put(a->s, rule, len);
    return true;
}

/*
 * The ARF's rules through `emit` (URDOS_ARA_ARF_NONE without a profile). The OS ARA-M reads the enabled profile's
 * Access Rule Files always; SEAC clause 2.3 (page 22) leaves "the ARF reading capability" to the issuer.
 */
static urdos_ara_arf arf(const urdos_ara_env *env, bool (*emit)(void *ctx, const uint8_t *rule, size_t len), void *ctx, bool dodf2,
                         uint64_t *digest)
{
    *digest = 0u;
    if (env->fs == NULL) {
        return URDOS_ARA_ARF_NONE;
    }
    return urdos_ara_arf_walk(env->fs, env->scratch, emit, ctx, dodf2, digest);
}

/*
 * Every rule of the set into the sink, in this order: the profile's ARA-M instance's, its ARA-Cs', the ISD-A's
 * ARA-Cs', then the ARF's (SEAC clause 4.1, page 32: "The ARA-M shall consolidate all the access rules present in
 * the SE (including access rules stored in the file system and the ARA-C)"). Or one application's own (Command-Get).
 */
static urdos_sw all_rules(const urdos_ara_env *env, bool sha256, bool dodf2, bool own_only, uint8_t own, sink *s)
{
    urdos_ara a;
    uint8_t i;
    uint64_t digest = 0u;
    arf_sink as;

    if (own_only) {
        if (!urdos_ara_read_at(env, own, &a) || !own_rules(fs_of(env, own), place_of(own), &a, sha256, s)) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        return URDOS_SW_OK;
    }
    for (i = 0u; i < SET_SIZE; i++) {
        uint8_t index = set_index(i);

        if (urdos_ara_read_at(env, index, &a) && consolidated(&a) && !own_rules(fs_of(env, index), place_of(index), &a, sha256, s)) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    as.s = s;
    as.sha256 = sha256;
    if (arf(env, arf_to_sink, &as, dodf2, &digest) == URDOS_ARA_ARF_ERROR) {
        /* Clause 7.3 (page 85): "All other cases shall be treated as parsing error cases". */
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    return URDOS_SW_OK;
}

/* A response's tag (two octets) and length into the sink. */
static void header(sink *s, uint16_t tag, uint32_t len)
{
    uint8_t h[5];
    size_t n;

    h[0] = (uint8_t)(tag >> 8);
    h[1] = (uint8_t)tag;
    n = urdos_ara_length(len, &h[2]);
    sink_put(s, h, 2u + n);
}

/* ---- GET DATA [Specific]: the rules of one REF-DO merged (clauses 3.4.1 and 4.2.3) ---- */

#define APDU_NONE 0u
#define APDU_ALWAYS 1u
#define APDU_FILTER 2u
#define APDU_NEVER 3u
#define NFC_NONE 0u
#define NFC_ALWAYS 1u
#define NFC_NEVER 2u
#define FILTERS_MAX (URDOS_ARA_RULE_MAX - 8u)

typedef struct {
    const uint8_t *ref;
    size_t ref_len;
    size_t ref_aid_len;
    bool generic_device;
    bool sha256;
    uint8_t apdu;
    uint8_t nfc;
    bool matched;
    bool never;      /* B-1 or D-1: a specific rule associates another device application */
    bool overflow;
    uint8_t *filters; /* the APDU filters ORed (page 30), in the upper half of the scratch */
    size_t filters_len;
} merge;

static void merge_rule(merge *m, const uint8_t *rule, size_t len)
{
    urdos_ara_parts p;

    if (!urdos_ara_rule_parts(rule, len, &p) || (!m->sha256 && ref_device_len(p.ref, p.ref_len) == 32u)) {
        return;
    }
    if (p.ref_len == m->ref_len && memcmp(p.ref, m->ref, m->ref_len) == 0) {
        m->matched = true;
        /* Page 30: "NEVER (APDU) > APDU filter > ALWAYS (APDU)", "NEVER (NFC) > ALWAYS (NFC)", filters combined per OR. */
        if (p.apdu_len == 3u) {
            uint8_t v = (p.apdu[2] == NEVER) ? APDU_NEVER : APDU_ALWAYS;

            m->apdu = (v > m->apdu) ? v : m->apdu;
        } else if (p.apdu_len != 0u) {
            size_t hl = (p.apdu[1] < 0x80u) ? 2u : (p.apdu[1] == 0x81u ? 3u : 4u);
            size_t fl = p.apdu_len - hl;

            if (m->apdu < APDU_FILTER) {
                m->apdu = APDU_FILTER;
            }
            if (m->filters_len + fl > FILTERS_MAX) {
                m->overflow = true;
            } else {
                memcpy(&m->filters[m->filters_len], &p.apdu[hl], fl);
                m->filters_len += fl;
            }
        }
        if (p.nfc_len != 0u) {
            uint8_t v = (p.nfc[2] == NEVER) ? NFC_NEVER : NFC_ALWAYS;

            m->nfc = (v > m->nfc) ? v : m->nfc;
        }
        return;
    }
    /*
     * Clause 4.2.3 B-1 and D-1 (pages 43 and 44): asked for all device applications and an AID (or all Applets), a rule
     * of the same AID-REF-DO for another device application's DeviceAppID makes the result NEVER: "the ARA-M (when using
     * GET DATA [Specific] (deprecated)) ... shall set the result ... to NEVER".
     */
    if (m->generic_device && p.aid_ref_len == m->ref_aid_len && memcmp(p.aid_ref, m->ref, m->ref_aid_len) == 0 && p.dev_ref_len > 2u) {
        m->never = true;
    }
}

static bool merge_from_arf(void *ctx, const uint8_t *rule, size_t len)
{
    merge_rule(ctx, rule, len);
    return true;
}

static urdos_sw specific(const urdos_ara_env *env, const urdos_ara_query *q, sink *s)
{
    uint8_t ref[URDOS_ARA_REF_MAX];
    uint8_t h[12];
    size_t ref_len = 0u;
    merge m;
    urdos_ara a;
    uint8_t i;
    uint64_t digest = 0u;
    size_t ar_len;
    size_t apdu_len = 0u;
    size_t hn = 0u;

    if (q->ref_do == NULL || !urdos_ara_ref_canonical(q->ref_do, q->ref_do_len, ref, &ref_len)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    memset(&m, 0, sizeof(m));
    m.ref = ref;
    m.ref_len = ref_len;
    m.ref_aid_len = ref_aid_len(ref, ref_len);
    m.generic_device = ref_len == m.ref_aid_len + 2u;
    m.sha256 = q->sha256;
    m.filters = &env->scratch[2u * URDOS_ARA_RULE_MAX];
    for (i = 0u; i < SET_SIZE; i++) {
        uint8_t index = set_index(i);
        urdos_fs *fs = fs_of(env, index);
        uint32_t at = 0u;

        if (!urdos_ara_read(fs, place_of(index), &a) || !consolidated(&a)) {
            continue;
        }
        while (at < a.used) {
            uint8_t head[HEAD];
            size_t head_len;
            size_t size = rule_head(fs, place_of(index), at, a.used, head, &head_len);

            if (size == 0u || !space_read(fs, place_of(index), at, env->scratch, size)) {
                return URDOS_SW_EXEC_MEMORY_PROBLEM;
            }
            merge_rule(&m, env->scratch, size);
            at += (uint32_t)size;
        }
    }
    /* Page 76: DODF(2) for an ACE of v1.2 or later alone, whatever DeviceAppID the [Specific] names. */
    if (arf(env, merge_from_arf, &m, q->dodf2, &digest) == URDOS_ARA_ARF_ERROR) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (m.never) {
        m.apdu = APDU_NEVER;
        m.nfc = NFC_NONE;
        m.matched = true;
    }
    /* Clause 4.1.2.2 (page 38): "If no access rule is available, return ... SW '6A 88'" (Figure E-3's answer). */
    if (!m.matched) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* Table 4-6 "Memory problem": filters ORed past what the card can hold are never cut (a cut would grant less, or more). */
    if (m.overflow && m.apdu == APDU_FILTER) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    if (m.apdu == APDU_FILTER) {
        apdu_len = 1u + urdos_ara_length(m.filters_len, h) + m.filters_len;
    } else if (m.apdu != APDU_NONE) {
        apdu_len = 3u;
    }
    ar_len = apdu_len + ((m.nfc != NFC_NONE) ? 3u : 0u);
    /* Table 4-3: 'FF 50', the full length, the AR-DO ('E3'). */
    header(s, 0xFF50u, (uint32_t)(1u + urdos_ara_length(ar_len, h) + ar_len));
    h[hn++] = TAG_AR_DO;
    hn += urdos_ara_length(ar_len, &h[hn]);
    if (m.apdu == APDU_FILTER) {
        h[hn++] = TAG_APDU_AR;
        hn += urdos_ara_length(m.filters_len, &h[hn]);
        sink_put(s, h, hn);
        sink_put(s, m.filters, m.filters_len);
        hn = 0u;
    } else if (m.apdu != APDU_NONE) {
        h[hn++] = TAG_APDU_AR;
        h[hn++] = 0x01u;
        h[hn++] = (uint8_t)((m.apdu == APDU_NEVER) ? NEVER : ALWAYS);
    }
    if (m.nfc != NFC_NONE) {
        h[hn++] = TAG_NFC_AR;
        h[hn++] = 0x01u;
        h[hn++] = (uint8_t)((m.nfc == NFC_NEVER) ? NEVER : ALWAYS);
    }
    sink_put(s, h, hn);
    return URDOS_SW_OK;
}

/* Table 5-13: the AID-REF-DOs of the registered ARA-Cs, the profile's then the ISD-A's. */
static void clients(const urdos_ara_env *env, sink *s)
{
    urdos_ara c;
    uint8_t i;

    for (i = 0u; i < SET_SIZE; i++) {
        if (urdos_ara_read_at(env, set_index(i), &c) && c.kind == URDOS_ARA_KIND_C && c.registered) {
            uint8_t h[2] = { TAG_AID_REF, c.aid_len };

            sink_put(s, h, 2u);
            sink_put(s, c.aid, c.aid_len);
        }
    }
}

urdos_sw urdos_ara_response(const urdos_ara_env *env, const urdos_ara_query *q, uint32_t offset, uint8_t *out, uint16_t len,
                            uint16_t *got, uint32_t *total)
{
    sink count;
    sink s;
    urdos_sw sw = URDOS_SW_OK;
    uint16_t tag;

    *got = 0u;
    *total = 0u;
    memset(&count, 0, sizeof(count));
    memset(&s, 0, sizeof(s));
    s.offset = offset;
    s.out = out;
    s.len = len;
    if (q->what == URDOS_ARA_SPECIFIC) {
        sw = specific(env, q, &s);
        *got = s.got;
        *total = s.pos;
        return sw;
    }
    /* Two walks: the first counts the value, whose full length the first block announces (clause 4.1.1.1, page 34). */
    switch (q->what) {
    case URDOS_ARA_ALL:
    case URDOS_ARA_OWN:
        sw = all_rules(env, q->sha256, q->dodf2, q->what == URDOS_ARA_OWN, q->app, &count);
        tag = 0xFF40u;
        break;
    case URDOS_ARA_CLIENTS:
        clients(env, &count);
        tag = 0xFF70u;
        break;
    case URDOS_ARA_CONFIGS:
        count.pos = (uint32_t)q->configs_len;
        tag = 0xFF7Fu;
        break;
    default:
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    header(&s, tag, count.pos);
    switch (q->what) {
    case URDOS_ARA_CLIENTS:
        clients(env, &s);
        break;
    case URDOS_ARA_CONFIGS:
        sink_put(&s, q->configs, q->configs_len);
        break;
    default:
        sw = all_rules(env, q->sha256, q->dodf2, q->what == URDOS_ARA_OWN, q->app, &s);
        break;
    }
    *got = s.got;
    *total = s.pos;
    return sw;
}

/*
 * The digest of the set the OS ARA-M answers: each application of it by its place, its rules and how many octets they
 * are, then the ARF's digest and whether it parses. Any rule stored, deleted, locked out or let in moves it; so does an
 * RFM update of an ARF file.
 */
static uint64_t set_digest(const urdos_ara_env *env)
{
    uint8_t chunk[CHUNK];
    uint64_t crc = 0u;
    uint64_t arf_digest = 0u;
    uint8_t mark[3];
    uint8_t i;
    int k;

    for (i = 0u; i < SET_SIZE; i++) {
        uint8_t index = set_index(i);
        urdos_ara a;
        uint32_t at;

        if (!urdos_ara_read_at(env, index, &a) || !consolidated(&a)) {
            continue;
        }
        mark[0] = index;
        mark[1] = (uint8_t)(a.used >> 8);
        mark[2] = (uint8_t)a.used;
        crc = urdos_crc64(crc, mark, sizeof(mark));
        for (at = 0u; at < a.used;) {
            size_t n = (a.used - at < sizeof(chunk)) ? (size_t)(a.used - at) : sizeof(chunk);

            /* A page that does not read moves the digest too: nothing is answered from it either. */
            if (!space_read(fs_of(env, index), place_of(index), at, chunk, n)) {
                memset(chunk, 0xFF, n);
            }
            crc = urdos_crc64(crc, chunk, n);
            at += (uint32_t)n;
        }
    }
    mark[0] = (uint8_t)arf(env, NULL, NULL, true, &arf_digest);
    crc = urdos_crc64(crc, mark, 1u);
    for (k = 7; k >= 0; k--) {
        uint8_t d = (uint8_t)(arf_digest >> (8 * k));

        crc = urdos_crc64(crc, &d, 1u);
    }
    return crc;
}

urdos_sw urdos_ara_refresh_tag(const urdos_ara_env *env, uint8_t tag[URDOS_ARA_TAG_LEN])
{
    urdos_ara_tag *t = env->tag;
    uint64_t digest;
    uint8_t drawn[URDOS_ARA_TAG_LEN];
    unsigned i;

    if (t == NULL || env->random == NULL) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    digest = set_digest(env);
    if (!t->set || t->stale || t->digest != digest) {
        /* Table 4-4: "The ARA-M shall ensure that the new value is different from the previous one". */
        for (i = 0u; i < TAG_DRAWS; i++) {
            if (!env->random(env->ctx, drawn, sizeof(drawn))) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
            if (!t->set || memcmp(drawn, t->value, sizeof(drawn)) != 0) {
                break;
            }
        }
        if (i == TAG_DRAWS) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        memcpy(t->value, drawn, sizeof(drawn));
        t->set = true;
        t->stale = false;
        t->digest = digest;
    }
    memcpy(tag, t->value, URDOS_ARA_TAG_LEN);
    return URDOS_SW_OK;
}
