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
 * UrdOS: the USAT Interpreter's variables (3GPP TS 31.113 v8.0.0 clauses 6, 7.5;
 * core/include/urdos/usat_machine.h): the four usage areas, the substitution of clause 6.3 and the conversions of clause 7.5.
 */
#include <stddef.h>
#include <string.h>

#include "internal.h"
#include "urdos/crypto.h"
#include "urdos/usat_admin.h"
#include "urdos/usat_machine.h"
#include "urdos/wipe.h"

#define FID_ICCID 0x2FE2u

/* ---- clause 7.5 and TS 23.038 v19 clause 6.2.1 --------------------------------------------------------------------- */

static const struct {
    uint8_t from;
    uint8_t to;
    uint8_t rule;
} conversion_rows[] = {
#define URDOS_UI_CONVERSION_ROW(from, to, rule) { from, to, rule },
    URDOS_UI_CONVERSION_TABLE(URDOS_UI_CONVERSION_ROW)
#undef URDOS_UI_CONVERSION_ROW
};

urdos_ui_conversion urdos_ui_conversion_of(uint8_t from, uint8_t to)
{
    size_t i;

    for (i = 0u; i < sizeof(conversion_rows) / sizeof(conversion_rows[0]); i++) {
        if (conversion_rows[i].from == from && conversion_rows[i].to == to) {
            return (urdos_ui_conversion)conversion_rows[i].rule;
        }
    }
    return URDOS_UI_CONV_REFUSED;
}

static const uint16_t gsm7[128] = {
#define URDOS_UI_GSM7_ROW(code, ucs2) [code] = ucs2,
    URDOS_UI_GSM7_TABLE(URDOS_UI_GSM7_ROW)
#undef URDOS_UI_GSM7_ROW
};

static const struct {
    uint8_t code;
    uint16_t ucs2;
} gsm7_extension[] = {
#define URDOS_UI_GSM7_EXTENSION_ROW(code, ucs2) { code, ucs2 },
    URDOS_UI_GSM7_EXTENSION_TABLE(URDOS_UI_GSM7_EXTENSION_ROW)
#undef URDOS_UI_GSM7_EXTENSION_ROW
};

uint16_t urdos_ui_gsm7_ucs2(uint8_t code)
{
    return gsm7[code & 0x7Fu];
}

bool urdos_ui_gsm7_extension_ucs2(uint8_t code, uint16_t *ucs2)
{
    size_t i;

    for (i = 0u; i < sizeof(gsm7_extension) / sizeof(gsm7_extension[0]); i++) {
        if (gsm7_extension[i].code == (code & 0x7Fu)) {
            *ucs2 = gsm7_extension[i].ucs2;
            return true;
        }
    }
    return false;
}

bool urdos_ui_sms_to_ucs2(const uint8_t *in, uint16_t len, uint8_t *out, uint16_t cap, uint16_t *out_len)
{
    uint16_t i;
    uint16_t n = 0u;

    for (i = 0u; i < len; i++) {
        uint16_t c = urdos_ui_gsm7_ucs2(in[i]);

        /* '1B' escapes to the extension table; a code it does not hold is the main table's character. */
        if ((in[i] & 0x7Fu) == 0x1Bu && i + 1u < len) {
            i++;
            if (!urdos_ui_gsm7_extension_ucs2(in[i], &c)) {
                c = urdos_ui_gsm7_ucs2(in[i]);
            }
        }
        if ((uint32_t)n + 2u > cap) {
            return false;
        }
        out[n++] = (uint8_t)(c >> 8);
        out[n++] = (uint8_t)c;
    }
    *out_len = n;
    return true;
}

/* ---- the current page ---------------------------------------------------------------------------------------------- */

static bool current_page(const urdos_card *card, urdos_ui_page *pg)
{
    return card->ota.ui.page_len > 0u && urdos_ui_page_parse(card->ota_octets.ui->ui_page, card->ota.ui.page_len, pg);
}

/* ---- the temporary area -------------------------------------------------------------------------------------------- */

typedef struct {
    uint16_t at;
    uint16_t octets;
    uint8_t flags;
    uint16_t len;
} temp_rec;

/* The record at `*at` of the temporary area; false at its end or at octets that are no record (never written so). */
static bool temp_next(const urdos_card *card, uint16_t *at, temp_rec *r)
{
    const uint8_t *t = card->ota_octets.ui->ui_temp;
    uint16_t len = card->ota.ui.temp_len;

    if (*at >= len || (uint32_t)*at + URDOS_UI_TEMP_HEAD > len) {
        return false;
    }
    r->at = *at;
    r->flags = t[*at + 1u];
    r->len = (uint16_t)((t[*at + 2u] << 8) | t[*at + 3u]);
    if ((uint32_t)*at + URDOS_UI_TEMP_HEAD + r->len > len) {
        return false;
    }
    r->octets = (uint16_t)(URDOS_UI_TEMP_HEAD + r->len);
    *at = (uint16_t)(*at + r->octets);
    return true;
}

static bool temp_find(const urdos_card *card, uint8_t id, temp_rec *r)
{
    uint16_t at = 0u;

    while (temp_next(card, &at, r)) {
        if (card->ota_octets.ui->ui_temp[r->at] == id) {
            return true;
        }
    }
    return false;
}

static void temp_drop(urdos_card *card, const temp_rec *r)
{
    uint8_t *t = card->ota_octets.ui->ui_temp;
    uint16_t len = card->ota.ui.temp_len;

    memmove(&t[r->at], &t[r->at + r->octets], (size_t)(len - r->at - r->octets));
    urdos_wipe(&t[len - r->octets], r->octets);
    card->ota.ui.temp_len = (uint16_t)(len - r->octets);
}

void urdos_ui_temp_clear(urdos_card *card)
{
    urdos_wipe(card->ota_octets.ui->ui_temp, sizeof(card->ota_octets.ui->ui_temp));
    card->ota.ui.temp_len = 0u;
}

static bool listed(const uint8_t *list, uint8_t n, uint8_t id)
{
    uint8_t i;

    for (i = 0u; i < n; i++) {
        if (list[i] == id) {
            return true;
        }
    }
    return false;
}

void urdos_ui_temp_leave(urdos_card *card)
{
    urdos_ui_page pg;
    const uint8_t *buf = card->ota_octets.ui->ui_page;
    uint16_t at = 0u;
    temp_rec r;
    bool protect = false;
    urdos_ui_keep keep = URDOS_UI_KEEP_NONE;
    unsigned guard;

    card->ota.ui.otp_len = 0u;
    urdos_wipe(card->ota_octets.ui->ui_otp, sizeof(card->ota_octets.ui->ui_otp));
    if (current_page(card, &pg)) {
        keep = urdos_ui_keep_of((pg.attributes & URDOS_UI_PAGE_KEEP_ALL) != 0u, pg.has_otp, pg.has_keep, &protect);
    }
    if (keep == URDOS_UI_KEEP_NONE) {
        urdos_ui_temp_clear(card);
        return;
    }
    if (protect) {
        memcpy(card->ota_octets.ui->ui_otp, &buf[pg.otp_at], pg.otp_len);
        card->ota.ui.otp_len = pg.otp_len;
    }
    /* Each record is dropped or marked once: the area's records bound the walk. */
    for (guard = 0u; guard < URDOS_UI_TEMP_MOST && temp_next(card, &at, &r); guard++) {
        uint8_t id = card->ota_octets.ui->ui_temp[r.at];

        /* A Keep Alive List entry that is no temporary ID keeps nothing (no temporary variable has that ID). */
        if (keep == URDOS_UI_KEEP_LIST && !listed(&buf[pg.keep_at], pg.keep_len, id)) {
            temp_drop(card, &r);
            at = r.at;
            continue;
        }
        card->ota_octets.ui->ui_temp[r.at + 1u] =
            (uint8_t)((r.flags & URDOS_UI_TYPE_MASK) | URDOS_UI_TEMP_KEPT | (protect ? URDOS_UI_TEMP_PROTECTED : 0u));
    }
}

void urdos_ui_temp_enter(urdos_card *card)
{
    urdos_ui_page pg;
    const uint8_t *buf = card->ota_octets.ui->ui_page;
    bool unlocked = false;
    uint16_t at = 0u;
    temp_rec r;
    unsigned guard;

    if (current_page(card, &pg) && pg.has_unlock && card->ota.ui.otp_len > 0u && pg.unlock_len == card->ota.ui.otp_len
        && memcmp(&buf[pg.unlock_at], card->ota_octets.ui->ui_otp, pg.unlock_len) == 0) {
        unlocked = true;
    }
    for (guard = 0u; guard < URDOS_UI_TEMP_MOST && temp_next(card, &at, &r); guard++) {
        if ((r.flags & URDOS_UI_TEMP_PROTECTED) != 0u && !unlocked) {
            /* Clause 6.1.3.3: "the protected variables are deleted before processing the current page". */
            temp_drop(card, &r);
            at = r.at;
            continue;
        }
        card->ota_octets.ui->ui_temp[r.at + 1u] = (uint8_t)(r.flags & URDOS_UI_TYPE_MASK);
    }
    card->ota.ui.otp_len = 0u;
    urdos_wipe(card->ota_octets.ui->ui_otp, sizeof(card->ota_octets.ui->ui_otp));
}

static uint16_t temp_set(urdos_card *card, uint8_t id, uint8_t type, const uint8_t *value, uint16_t len)
{
    uint8_t *t = card->ota_octets.ui->ui_temp;
    temp_rec r;
    uint32_t without = card->ota.ui.temp_len;
    uint16_t at;

    if (temp_find(card, id, &r)) {
        without -= r.octets;
    }
    /* Clause 6.1.3: "not able to create a new temporary variable due to the limits ...": "Problem in memory management". */
    if (without + URDOS_UI_TEMP_HEAD + len > URDOS_UI_TEMP_MOST) {
        return URDOS_UI_ERR_MEMORY_MANAGEMENT;
    }
    if (temp_find(card, id, &r)) {
        /* The value may come from this very record: it is moved to the end, then written over. */
        uint8_t keep[URDOS_UI_TEMP_MOST];

        if (len > 0u) {
            memcpy(keep, value, len);
        }
        temp_drop(card, &r);
        value = keep;
        at = card->ota.ui.temp_len;
        t[at] = id;
        t[at + 1u] = (uint8_t)(type & URDOS_UI_TYPE_MASK);
        t[at + 2u] = (uint8_t)(len >> 8);
        t[at + 3u] = (uint8_t)len;
        if (len > 0u) {
            memcpy(&t[at + URDOS_UI_TEMP_HEAD], value, len);
        }
        urdos_wipe(keep, sizeof(keep));
    } else {
        at = card->ota.ui.temp_len;
        t[at] = id;
        t[at + 1u] = (uint8_t)(type & URDOS_UI_TYPE_MASK);
        t[at + 2u] = (uint8_t)(len >> 8);
        t[at + 3u] = (uint8_t)len;
        if (len > 0u) {
            memmove(&t[at + URDOS_UI_TEMP_HEAD], value, len);
        }
    }
    card->ota.ui.temp_len = (uint16_t)(at + URDOS_UI_TEMP_HEAD + len);
    return URDOS_UI_ERR_NO_ERROR;
}

/* ---- the permanent area -------------------------------------------------------------------------------------------- */

/* The record key of a permanent variable: the page's service ID and the variable ID (clause 6.1.2: "the couple"). */
static uint8_t permanent_key(const urdos_card *card, const urdos_ui_page *pg, uint8_t id, uint8_t key[URDOS_UI_SERVICE_ID_MAX + 1u])
{
    memcpy(key, &card->ota_octets.ui->ui_page[pg->service_at], pg->service_len);
    key[pg->service_len] = id;
    return (uint8_t)(pg->service_len + 1u);
}

static uint16_t permanent_get(urdos_card *card, const urdos_ui_page *pg, uint8_t id, uint8_t *scratch, uint16_t cap,
                              urdos_ui_value *out)
{
    uint8_t key[URDOS_UI_SERVICE_ID_MAX + 1u];
    uint8_t key_len;
    uint8_t *buf;
    uint16_t len;
    urdos_ui_record r;

    /* Clause 6.1.2.2: a page without a Service ID TLV that accesses one: "security error". */
    if (!pg->has_service) {
        return URDOS_UI_ERR_SECURITY_PROBLEM;
    }
    key_len = permanent_key(card, pg, id, key);
    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &len)) {
        return URDOS_UI_ERR_MEMORY_MANAGEMENT;
    }
    if (!urdos_ui_record_find(buf, len, URDOS_UI_REC_PERMANENT, key, key_len, &r) || r.value_len < 1u) {
        /* "never been initialised by the service the page belongs to": "reference to undefined". */
        return URDOS_UI_ERR_REFERENCE_TO_UNDEFINED;
    }
    if (r.value_len - 1u > cap) {
        return URDOS_UI_ERR_MEMORY_MANAGEMENT;
    }
    out->type = (uint8_t)(buf[r.value_at] & URDOS_UI_TYPE_MASK);
    memcpy(scratch, &buf[r.value_at + 1u], (size_t)r.value_len - 1u);
    out->value = scratch;
    out->len = (uint16_t)(r.value_len - 1u);
    return URDOS_UI_ERR_NO_ERROR;
}

/* The octets the permanent records of an item take. */
static uint16_t permanent_octets(const uint8_t *buf, uint16_t len)
{
    urdos_ui_record r;
    uint16_t at = 1u;
    uint32_t n = 0u;

    while (urdos_ui_record_next(buf, len, &at, &r)) {
        if (r.kind == URDOS_UI_REC_PERMANENT) {
            n += r.octets;
        }
    }
    return (uint16_t)n;
}

static uint16_t permanent_set(urdos_card *card, const urdos_ui_page *pg, uint8_t id, uint8_t type, const uint8_t *value, uint16_t len)
{
    uint8_t key[URDOS_UI_SERVICE_ID_MAX + 1u];
    uint8_t key_len;
    uint8_t head = (uint8_t)(type & URDOS_UI_TYPE_MASK);
    uint8_t *buf;
    uint16_t n;
    uint32_t need;
    unsigned guard;

    if (!pg->has_service) {
        return URDOS_UI_ERR_SECURITY_PROBLEM;
    }
    key_len = permanent_key(card, pg, id, key);
    need = URDOS_UI_RECORD_HEAD + (uint32_t)key_len + 1u + len;
    if (need > URDOS_UI_PERMANENT_MOST) {
        return URDOS_UI_ERR_MEMORY_MANAGEMENT;
    }
    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &n)) {
        return URDOS_UI_ERR_MEMORY_MANAGEMENT;
    }
    (void)urdos_ui_record_remove(buf, &n, URDOS_UI_REC_PERMANENT, key, key_len);
    /* Clause 6.1.2: "If the buffer is full, a new entry shall delete the oldest entries until enough space is made available". */
    for (guard = 0u; guard < URDOS_UI_PERMANENT_MOST && permanent_octets(buf, n) + need > URDOS_UI_PERMANENT_MOST; guard++) {
        urdos_ui_record r;
        uint16_t at = 1u;
        bool found = false;

        while (!found && urdos_ui_record_next(buf, n, &at, &r)) {
            found = r.kind == URDOS_UI_REC_PERMANENT;
        }
        uint8_t oldest[URDOS_UI_SERVICE_ID_MAX + 1u];
        uint8_t oldest_len;

        if (!found || r.key_len > sizeof(oldest)) {
            break;
        }
        /* The key leaves the item before the record that holds it is removed. */
        oldest_len = r.key_len;
        memcpy(oldest, r.key, oldest_len);
        (void)urdos_ui_record_remove(buf, &n, URDOS_UI_REC_PERMANENT, oldest, oldest_len);
    }
    if (!urdos_ui_record_put_parts(buf, &n, URDOS_UI_DATA_MOST, URDOS_UI_REC_PERMANENT, key, key_len, &head, 1u, value, len)) {
        return URDOS_UI_ERR_MEMORY_MANAGEMENT;
    }
    return urdos_ui_item_save(card, URDOS_UI_ITEM_DATA, buf, n) == URDOS_UI_STORE_OK ? URDOS_UI_ERR_NO_ERROR
                                                                                    : URDOS_UI_ERR_MEMORY_MANAGEMENT;
}

/* ---- the environment area ------------------------------------------------------------------------------------------ */

static uint16_t give(const uint8_t *src, uint16_t len, uint8_t type, uint8_t *scratch, uint16_t cap, urdos_ui_value *out)
{
    if (len > cap) {
        return URDOS_UI_ERR_MEMORY_MANAGEMENT;
    }
    if (len > 0u) {
        memmove(scratch, src, len);
    }
    out->type = type;
    out->value = scratch;
    out->len = len;
    return URDOS_UI_ERR_NO_ERROR;
}

/* A list of a configuration (TS 31.114 v8.0.0 clauses 6.1.2.10.3.7, 6.1.2.10.3.8) without the '00' octets at its end. */
static uint16_t list_len(const uint8_t *list, uint16_t most)
{
    while (most > 1u && list[most - 1u] == 0u) {
        most--;
    }
    return most;
}

/*
 * A record of the item '7036' whose value is an Inline Value UI-TLV (a variable '14'-'28', '29', '2A'): its Length - Value
 * pairs joined, read where the item lies. "A variable value shall not contain a variable substitution" (clause 6.3): an
 * indicator in it is "Syntax error", so nothing else is loaded into the item while it is read.
 */
static uint16_t stored_inline(urdos_card *card, uint8_t kind, const uint8_t *key, uint8_t key_len, uint8_t *scratch, uint16_t cap,
                              urdos_ui_value *out)
{
    uint8_t *buf;
    uint16_t len;
    uint16_t at = 0u;
    uint16_t n = 0u;
    urdos_ui_record r;
    urdos_ui_tlv t;
    uint8_t type;

    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &len)) {
        return URDOS_UI_ERR_MEMORY_MANAGEMENT;
    }
    if (!urdos_ui_record_find(buf, len, kind, key, key_len, &r)) {
        return URDOS_UI_ERR_REFERENCE_TO_UNDEFINED;
    }
    if (urdos_ui_tlv_next(&buf[r.value_at], r.value_len, &at, &t) != URDOS_UI_TLV_OK || t.tag != URDOS_UI_TAG_INLINE_VALUE
        || (t.attributes & URDOS_UI_TYPE_MASK) >= URDOS_UI_TYPES) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    type = (uint8_t)(t.attributes & URDOS_UI_TYPE_MASK);
    at = 0u;
    while (at < t.data_len) {
        uint16_t l = 0u;

        if ((t.data[at] & URDOS_UI_INDICATOR_MASK) == URDOS_UI_INDICATOR || !urdos_ui_length_read(t.data, t.data_len, &at, &l)
            || (uint32_t)at + l > t.data_len) {
            return URDOS_UI_ERR_SYNTAX_ERROR;
        }
        if ((uint32_t)n + l > cap) {
            return URDOS_UI_ERR_MEMORY_MANAGEMENT;
        }
        memcpy(&scratch[n], &t.data[at], l);
        n = (uint16_t)(n + l);
        at = (uint16_t)(at + l);
    }
    out->type = type;
    out->value = scratch;
    out->len = n;
    return URDOS_UI_ERR_NO_ERROR;
}

static uint16_t environment_get(urdos_card *card, uint8_t id, uint8_t *scratch, uint16_t cap, urdos_ui_value *out)
{
    uint8_t v[32];
    urdos_ui_config config;
    bool have = card->ota.ui.current && urdos_ui_config_get(card, card->ota.ui.current_tar, &config);

    switch (id) {
    case URDOS_UI_VAR_ICCID: {
        urdos_node ef;
        urdos_file_info info;

        /* "Binary coding as for EFICCID specified in TS 31.101". */
        if (card->fs == NULL) {
            return URDOS_UI_ERR_REFERENCE_TO_UNDEFINED;
        }
        ef = urdos_fs_child(card->fs, urdos_fs_mf(card->fs), FID_ICCID);
        if (ef == URDOS_NODE_NONE || !urdos_fs_info(card->fs, ef, &info) || info.size != 10u || !urdos_fs_read(card->fs, ef, 0u, v, 10u)) {
            return URDOS_UI_ERR_REFERENCE_TO_UNDEFINED;
        }
        return give(v, 10u, URDOS_UI_TYPE_BINARY, scratch, cap, out);
    }
    case URDOS_UI_VAR_VERSION:
        /* Byte 1 the issuer's version; bytes 2-3 this TS (8.0) and 4-5 TS 31.114 (8.0), BCD (the example '22 05 02 05 12'). */
        v[0] = URDOS_UI_ISSUER_VERSION;
        v[1] = 0x08u;
        v[2] = 0x00u;
        v[3] = 0x08u;
        v[4] = 0x00u;
        return give(v, 5u, URDOS_UI_TYPE_BINARY, scratch, cap, out);
    case URDOS_UI_VAR_USAT_COMMAND_FILTER:
        /* "Content is dynamic, i.e. it is impacted by the current configuration": empty without one. */
        return have ? give(config.usat_commands, list_len(config.usat_commands, URDOS_UI_COMMAND_LIST_MAX), URDOS_UI_TYPE_BINARY, scratch,
                           cap, out)
                    : give(v, 0u, URDOS_UI_TYPE_BINARY, scratch, cap, out);
    case URDOS_UI_VAR_NATIVE_COMMANDS: {
        uint16_t n = urdos_ui_native_list(v, (uint16_t)sizeof(v));

        return give(v, n, URDOS_UI_TYPE_BINARY, scratch, cap, out);
    }
    case URDOS_UI_VAR_TERMINAL_PROFILE:
        return give(card->terminal.profile, card->terminal.profile_received ? card->terminal.profile_len : 0u, URDOS_UI_TYPE_BINARY, scratch,
                    cap, out);
    case URDOS_UI_VAR_ERROR_CODE:
        v[0] = (uint8_t)(card->ota.ui.error >> 8);
        v[1] = (uint8_t)card->ota.ui.error;
        return give(v, 2u, URDOS_UI_TYPE_BINARY, scratch, cap, out);
    case URDOS_UI_VAR_MAXIMUM_PAGE_SIZE:
        v[0] = (uint8_t)(URDOS_UI_PAGE_MAX >> 8);
        v[1] = (uint8_t)URDOS_UI_PAGE_MAX;
        return give(v, 2u, URDOS_UI_TYPE_BINARY, scratch, cap, out);
    case URDOS_UI_VAR_ISSUER_IDENTIFICATION:
    case URDOS_UI_VAR_ISSUER_IDENTIFICATION_HASH: {
        uint8_t *buf;
        uint16_t len;
        urdos_ui_record r;
        uint8_t digest[URDOS_SHA1_LEN];
        uint16_t code;

        if (!urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &len)) {
            return URDOS_UI_ERR_MEMORY_MANAGEMENT;
        }
        if (!urdos_ui_record_find(buf, len, URDOS_UI_REC_ISSUER_URL, NULL, 0u, &r)) {
            return URDOS_UI_ERR_REFERENCE_TO_UNDEFINED;
        }
        if (id == URDOS_UI_VAR_ISSUER_IDENTIFICATION) {
            return give(&buf[r.value_at], r.value_len, URDOS_UI_TYPE_SMS_DEFAULT, scratch, cap, out);
        }
        /* '08': "4 most significant (left most) bytes of SHA-1 hash of the content of variable '07'" (UI-D1). */
        if (!urdos_sha1(&buf[r.value_at], r.value_len, digest)) {
            return URDOS_UI_ERR_GENERAL_UNSPECIFIC;
        }
        code = give(digest, 4u, URDOS_UI_TYPE_BINARY, scratch, cap, out);
        urdos_wipe(digest, sizeof(digest));
        return code;
    }
    case URDOS_UI_VAR_RECEPTION_BUFFER_SIZE:
        /* The reassembly buffer of the receiver: transport headers, security and concatenation included. */
        v[0] = (uint8_t)(URDOS_OTA_PACKET_MAX >> 8);
        v[1] = (uint8_t)URDOS_OTA_PACKET_MAX;
        return give(v, 2u, URDOS_UI_TYPE_BINARY, scratch, cap, out);
    case URDOS_UI_VAR_BYTE_CODE_FILTER:
        return have ? give(config.byte_codes, list_len(config.byte_codes, URDOS_UI_BYTE_CODE_LIST_MAX), URDOS_UI_TYPE_BINARY, scratch, cap,
                           out)
                    : give(v, 0u, URDOS_UI_TYPE_BINARY, scratch, cap, out);
    case URDOS_UI_VAR_TRANSMISSION_BUFFER_SIZE:
        /* The buffer the card makes its Command Packet and SMS-SUBMITs in (core/src/ota.c urdos_ota_send_packet). */
        v[0] = (uint8_t)(URDOS_OTA_RESPONSE_MAX >> 8);
        v[1] = (uint8_t)URDOS_OTA_RESPONSE_MAX;
        return give(v, 2u, URDOS_UI_TYPE_BINARY, scratch, cap, out);
    default:
        break;
    }
    switch (urdos_ui_partition_of(id)) {
    case URDOS_UI_PARTITION_ISSUER:
        return stored_inline(card, URDOS_UI_REC_VARIABLE, &id, 1u, scratch, cap, out);
    case URDOS_UI_PARTITION_END_USER:
        return stored_inline(card, URDOS_UI_REC_USER, &id, 1u, scratch, cap, out);
    default:
        /* '0C' to '13' and '2B' to '3F' are RFU: no such variable. */
        return URDOS_UI_ERR_REFERENCE_TO_UNDEFINED;
    }
}

/* ---- clause 6.1.4: the page string elements ------------------------------------------------------------------------ */

static uint16_t pool_get(urdos_card *card, const urdos_ui_page *pg, uint8_t id, uint8_t *scratch, uint16_t cap, urdos_ui_value *out)
{
    const uint8_t *buf = card->ota_octets.ui->ui_page;
    uint16_t at = pg->pool_at;
    uint16_t end = (uint16_t)(pg->pool_at + pg->pool_len);
    uint8_t want = URDOS_UI_VARIABLE_OF(id);
    uint8_t n;

    if (!pg->has_pool) {
        return URDOS_UI_ERR_REFERENCE_TO_UNDEFINED;
    }
    /* "The first string element ... 'C0', the next with 'C1' and so on": LV values, the L of 1 to 3 octets (clause 7.1.7). */
    for (n = 0u; n <= want; n++) {
        uint16_t l = 0u;

        if (at >= end || !urdos_ui_length_read(buf, end, &at, &l) || (uint32_t)at + l > end) {
            return URDOS_UI_ERR_REFERENCE_TO_UNDEFINED;
        }
        if (n == want) {
            /* "coded in with the alphabet indicated in the DCS attribute used within the page". */
            return give(&buf[at], l, ((pg->attributes & URDOS_UI_PAGE_DCS_UCS2) != 0u) ? URDOS_UI_TYPE_UCS2 : URDOS_UI_TYPE_SMS_DEFAULT,
                        scratch, cap, out);
        }
        at = (uint16_t)(at + l);
    }
    return URDOS_UI_ERR_REFERENCE_TO_UNDEFINED;
}

/* ---- the variable as a page reads and writes it -------------------------------------------------------------------- */

uint16_t urdos_ui_var_get(urdos_card *card, uint8_t id, uint8_t *scratch, uint16_t cap, urdos_ui_value *out)
{
    urdos_ui_page pg;
    bool page = current_page(card, &pg);
    temp_rec r;

    memset(out, 0, sizeof(*out));
    switch (URDOS_UI_AREA_OF(id)) {
    case URDOS_UI_AREA_ENVIRONMENT:
        return environment_get(card, URDOS_UI_VARIABLE_OF(id), scratch, cap, out);
    case URDOS_UI_AREA_PERMANENT:
        if (!page) {
            return URDOS_UI_ERR_SECURITY_PROBLEM;
        }
        return permanent_get(card, &pg, id, scratch, cap, out);
    case URDOS_UI_AREA_TEMPORARY:
        if (!temp_find(card, id, &r) || (r.flags & URDOS_UI_TEMP_KEPT) != 0u) {
            return URDOS_UI_ERR_REFERENCE_TO_UNDEFINED;
        }
        return give(&card->ota_octets.ui->ui_temp[r.at + URDOS_UI_TEMP_HEAD], r.len, (uint8_t)(r.flags & URDOS_UI_TYPE_MASK), scratch, cap,
                    out);
    default:
        if (!page) {
            return URDOS_UI_ERR_REFERENCE_TO_UNDEFINED;
        }
        return pool_get(card, &pg, id, scratch, cap, out);
    }
}

uint16_t urdos_ui_var_set(urdos_card *card, uint8_t id, uint8_t type, const uint8_t *value, uint16_t len)
{
    urdos_ui_page pg;

    switch (URDOS_UI_AREA_OF(id)) {
    case URDOS_UI_AREA_TEMPORARY:
        return temp_set(card, id, type, value, len);
    case URDOS_UI_AREA_PERMANENT: {
        urdos_tx *tx = urdos_card_tx(card);
        bool own = !tx->open;
        bool seeded = card->random.seeded;
        uint16_t code;

        if (!current_page(card, &pg)) {
            return URDOS_UI_ERR_SECURITY_PROBLEM;
        }
        /*
         * The machine's byte codes run after the command's commit: the write goes in a transaction of its own, as the sender's
         * counter does (core/src/usat_admin.c ui_send); a write that does not hold is "Problem in memory management".
         */
        if (own && (!urdos_card_has_files(card) || !urdos_tx_begin(tx))) {
            return URDOS_UI_ERR_MEMORY_MANAGEMENT;
        }
        code = permanent_set(card, &pg, id, type, value, len);
        if (own) {
            if (code != URDOS_UI_ERR_NO_ERROR || !urdos_tx_commit(tx)) {
                if (tx->open) {
                    urdos_tx_abort(tx);
                }
                if (!seeded) {
                    urdos_random_clear(&card->random);
                }
                code = (code != URDOS_UI_ERR_NO_ERROR) ? code : URDOS_UI_ERR_MEMORY_MANAGEMENT;
            }
        }
        return code;
    }
    default:
        /*
         * The environment area: the system partition is the interpreter's own (6.1.1.1.1), the issuer's is written by
         * administration (6.1.1.2.1), the end user's by the end user (6.1.1.3.1); the String Pool is read only (6.1.4.1). A
         * page that writes one: "Security problem".
         */
        return URDOS_UI_ERR_SECURITY_PROBLEM;
    }
}

/* ---- clause 6.3: variable substitution ----------------------------------------------------------------------------- */

static bool put(uint8_t *out, uint16_t cap, uint16_t *n, const uint8_t *src, uint16_t len)
{
    if ((uint32_t)*n + len > cap) {
        return false;
    }
    if (len > 0u) {
        memmove(&out[*n], src, len);
    }
    *n = (uint16_t)(*n + len);
    return true;
}

uint16_t urdos_ui_substitute(urdos_card *card, const uint8_t *in, uint16_t len, bool method2, uint8_t type, uint8_t *out, uint16_t cap,
                             uint16_t *out_len)
{
    uint16_t at = 0u;
    uint16_t n = 0u;
    uint8_t value[URDOS_UI_TEMP_MOST];
    uint16_t code = URDOS_UI_ERR_NO_ERROR;

    *out_len = 0u;
    /* Each pair moves `at` on by at least one octet: the text's length bounds the walk. */
    while (at < len && code == URDOS_UI_ERR_NO_ERROR) {
        uint8_t first = in[at];

        if ((first & URDOS_UI_INDICATOR_MASK) == URDOS_UI_INDICATOR) {
            uint8_t indicated = (uint8_t)(first & URDOS_UI_TYPE_MASK);
            urdos_ui_value v;

            /* 'C5' to 'C7' are RFU: "Syntax error"; a pair is two octets. */
            if (indicated >= URDOS_UI_TYPES || (uint32_t)at + 2u > len) {
                code = URDOS_UI_ERR_SYNTAX_ERROR;
                break;
            }
            code = urdos_ui_var_get(card, in[at + 1u], value, (uint16_t)sizeof(value), &v);
            if (code != URDOS_UI_ERR_NO_ERROR) {
                break;
            }
            /* "If the type of the value is different from the indicated type ... "Type mismatch" unless ... 'C0'". */
            if (indicated != URDOS_UI_TYPE_UNKNOWN && indicated != v.type) {
                code = URDOS_UI_ERR_TYPE_MISMATCH;
                break;
            }
            if (method2) {
                uint8_t head[4];
                uint8_t h;

                /* The indicator kept, 'C0' set to the value's type; the ID replaced by the length and the value. */
                head[0] = (uint8_t)(URDOS_UI_INDICATOR | ((indicated == URDOS_UI_TYPE_UNKNOWN) ? v.type : indicated));
                h = urdos_ui_length_put(v.len, &head[1]);
                if (!put(out, cap, &n, head, (uint16_t)(1u + h)) || !put(out, cap, &n, v.value, v.len)) {
                    code = URDOS_UI_ERR_MEMORY_MANAGEMENT;
                }
            } else {
                switch (urdos_ui_conversion_of(v.type, type)) {
                case URDOS_UI_CONV_SAME:
                case URDOS_UI_CONV_CAST:
                    if (!put(out, cap, &n, v.value, v.len)) {
                        code = URDOS_UI_ERR_MEMORY_MANAGEMENT;
                    }
                    break;
                case URDOS_UI_CONV_CONVERT: {
                    uint16_t w = 0u;

                    if (!urdos_ui_sms_to_ucs2(v.value, v.len, &out[n], (uint16_t)(cap - n), &w)) {
                        code = URDOS_UI_ERR_MEMORY_MANAGEMENT;
                    }
                    n = (uint16_t)(n + w);
                    break;
                }
                default:
                    code = URDOS_UI_ERR_TYPE_MISMATCH;
                    break;
                }
            }
            at = (uint16_t)(at + 2u);
        } else {
            uint16_t from = at;
            uint16_t l = 0u;

            /* A Length - Value pair, the length BER of 1, 2 or 3 octets ('00' none). */
            if (!urdos_ui_length_read(in, len, &at, &l) || (uint32_t)at + l > len) {
                code = URDOS_UI_ERR_SYNTAX_ERROR;
                break;
            }
            if (!put(out, cap, &n, method2 ? &in[from] : &in[at], method2 ? (uint16_t)(at - from + l) : l)) {
                code = URDOS_UI_ERR_MEMORY_MANAGEMENT;
                break;
            }
            at = (uint16_t)(at + l);
        }
    }
    urdos_wipe(value, sizeof(value));
    if (code != URDOS_UI_ERR_NO_ERROR) {
        urdos_wipe(out, n);
        return code;
    }
    *out_len = n;
    return code;
}

uint16_t urdos_ui_inline_value(urdos_card *card, const urdos_ui_tlv *tlv, uint8_t *out, uint16_t cap, uint16_t *out_len, uint8_t *type)
{
    urdos_ui_page pg;
    uint8_t t = (uint8_t)(tlv->attributes & URDOS_UI_TYPE_MASK);

    *out_len = 0u;
    if (t >= URDOS_UI_TYPES) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    /* Clause 7.5: "If the value type information indicates "unknown", then the DCS attribute of the page shall be applied." */
    if (t == URDOS_UI_TYPE_UNKNOWN) {
        t = (current_page(card, &pg) && (pg.attributes & URDOS_UI_PAGE_DCS_UCS2) != 0u) ? URDOS_UI_TYPE_UCS2 : URDOS_UI_TYPE_SMS_DEFAULT;
    }
    *type = t;
    return urdos_ui_substitute(card, tlv->data, tlv->data_len, false, t, out, cap, out_len);
}
