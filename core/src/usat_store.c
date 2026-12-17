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
 * UrdOS: the USAT Interpreter's store (3GPP TS 31.114 v8.0.0 clauses 5.3.1 and 6.1.2). Four platform items
 * ('7034' to '7037', core/include/urdos/platform.h), each a version octet and records (urdos/usat_admin.h),
 * read and written whole through RAM of the card session inside the command's transaction: a change an ADM
 * command or a packet's counter makes is kept or undone with the command that brought it.
 */
#include <stddef.h>
#include <string.h>

#include "internal.h"
#include "urdos/card.h"
#include "urdos/platform.h"
#include "urdos/usat_admin.h"
#include "urdos/wipe.h"

/* The platform register names the mosts these items are written to (core/include/urdos/platform.h). */
#define UI_MOST_OF(name, fid, most)                                                                                    \
    +((URDOS_PLATFORM_##name == URDOS_PLATFORM_UI_CONFIGS && (most) == URDOS_UI_CONFIGS_MOST)                          \
      || (URDOS_PLATFORM_##name == URDOS_PLATFORM_UI_KEYS && (most) == URDOS_UI_KEYS_MOST)                             \
      || (URDOS_PLATFORM_##name == URDOS_PLATFORM_UI_DATA && (most) == URDOS_UI_DATA_MOST)                             \
      || (URDOS_PLATFORM_##name == URDOS_PLATFORM_UI_PAGES && (most) == URDOS_UI_PAGES_MOST))
_Static_assert((0 URDOS_PLATFORM_ITEMS(UI_MOST_OF)) == 4, "the platform register holds the interpreter's items at their mosts");
#undef UI_MOST_OF
_Static_assert(URDOS_UI_CONFIGS_MOST <= URDOS_UI_ITEM_MAX && URDOS_UI_DATA_MOST <= URDOS_UI_ITEM_MAX && URDOS_UI_PAGES_MOST <= URDOS_UI_ITEM_MAX,
               "one RAM buffer takes each item but the keys");
_Static_assert(URDOS_UI_CONFIG_OCTETS == 143u, "Table 5.2's record as core/src/usat_store.c lays it out");

bool urdos_ui_record_next(const uint8_t *buf, uint16_t len, uint16_t *at, urdos_ui_record *out)
{
    uint16_t pos = *at;
    uint16_t value_len;

    memset(out, 0, sizeof(*out));
    if (buf == NULL || pos == 0u || (uint32_t)pos + URDOS_UI_RECORD_HEAD > len) {
        return false;
    }
    out->kind = buf[pos];
    out->key_len = buf[pos + 1u];
    if ((uint32_t)pos + URDOS_UI_RECORD_HEAD + out->key_len > len) {
        return false;
    }
    out->key = &buf[pos + 2u];
    value_len = (uint16_t)((buf[pos + 2u + out->key_len] << 8) | buf[pos + 3u + out->key_len]);
    if ((uint32_t)pos + URDOS_UI_RECORD_HEAD + out->key_len + value_len > len) {
        return false;
    }
    out->record_at = pos;
    out->value_at = (uint16_t)(pos + URDOS_UI_RECORD_HEAD + out->key_len);
    out->value_len = value_len;
    out->octets = (uint16_t)(URDOS_UI_RECORD_HEAD + out->key_len + value_len);
    *at = (uint16_t)(pos + out->octets);
    return true;
}

bool urdos_ui_records_sound(const uint8_t *buf, uint16_t len)
{
    urdos_ui_record r;
    uint16_t at = 1u;

    if (buf == NULL || len == 0u || buf[0] != URDOS_UI_ITEM_VERSION) {
        return false;
    }
    /* Each record moves `at` on by four octets at least: the loop ends within `len` steps. */
    while (at < len) {
        if (!urdos_ui_record_next(buf, len, &at, &r) || r.kind == 0u) {
            return false;
        }
    }
    return true;
}

bool urdos_ui_record_find(const uint8_t *buf, uint16_t len, uint8_t kind, const uint8_t *key, uint8_t key_len, urdos_ui_record *out)
{
    uint16_t at = 1u;

    while (urdos_ui_record_next(buf, len, &at, out)) {
        if (out->kind == kind && out->key_len == key_len && (key_len == 0u || memcmp(out->key, key, key_len) == 0)) {
            return true;
        }
    }
    return false;
}

bool urdos_ui_record_remove(uint8_t *buf, uint16_t *len, uint8_t kind, const uint8_t *key, uint8_t key_len)
{
    urdos_ui_record r;
    uint16_t tail;

    if (!urdos_ui_record_find(buf, *len, kind, key, key_len, &r)) {
        return false;
    }
    tail = (uint16_t)(*len - r.record_at - r.octets);
    memmove(&buf[r.record_at], &buf[r.record_at + r.octets], tail);
    *len = (uint16_t)(*len - r.octets);
    /* What moved down leaves its old octets behind: wiped, so that a key that moved is not left twice in RAM. */
    urdos_wipe(&buf[*len], r.octets);
    return true;
}

bool urdos_ui_record_put_parts(uint8_t *buf, uint16_t *len, uint16_t cap, uint8_t kind, const uint8_t *key, uint8_t key_len,
                               const uint8_t *head, uint16_t head_len, const uint8_t *value, uint16_t value_len)
{
    urdos_ui_record r;
    uint32_t without = *len;
    uint32_t total = (uint32_t)head_len + value_len;
    uint16_t at;

    if (kind == 0u || total > 0xFFFFu || (key_len > 0u && key == NULL) || (head_len > 0u && head == NULL) || (value_len > 0u && value == NULL)) {
        return false;
    }
    if (urdos_ui_record_find(buf, *len, kind, key, key_len, &r)) {
        without -= r.octets;
    }
    if (without + URDOS_UI_RECORD_HEAD + key_len + total > cap) {
        return false;
    }
    (void)urdos_ui_record_remove(buf, len, kind, key, key_len);
    at = *len;
    buf[at] = kind;
    buf[at + 1u] = key_len;
    if (key_len > 0u) {
        memmove(&buf[at + 2u], key, key_len);
    }
    buf[at + 2u + key_len] = (uint8_t)(total >> 8);
    buf[at + 3u + key_len] = (uint8_t)total;
    if (head_len > 0u) {
        memmove(&buf[at + URDOS_UI_RECORD_HEAD + key_len], head, head_len);
    }
    if (value_len > 0u) {
        memmove(&buf[at + URDOS_UI_RECORD_HEAD + key_len + head_len], value, value_len);
    }
    *len = (uint16_t)(at + URDOS_UI_RECORD_HEAD + key_len + total);
    return true;
}

bool urdos_ui_record_put(uint8_t *buf, uint16_t *len, uint16_t cap, uint8_t kind, const uint8_t *key, uint8_t key_len,
                         const uint8_t *value, uint16_t value_len)
{
    return urdos_ui_record_put_parts(buf, len, cap, kind, key, key_len, NULL, 0u, value, value_len);
}

static const struct {
    urdos_platform_item item;
    uint16_t most;
} items[] = {
    [URDOS_UI_ITEM_CONFIGS] = { URDOS_PLATFORM_UI_CONFIGS, URDOS_UI_CONFIGS_MOST },
    [URDOS_UI_ITEM_KEYS] = { URDOS_PLATFORM_UI_KEYS, URDOS_UI_KEYS_MOST },
    [URDOS_UI_ITEM_DATA] = { URDOS_PLATFORM_UI_DATA, URDOS_UI_DATA_MOST },
    [URDOS_UI_ITEM_PAGES] = { URDOS_PLATFORM_UI_PAGES, URDOS_UI_PAGES_MOST },
};

static uint8_t *ram_of(urdos_card *card, urdos_ui_item item)
{
    return (item == URDOS_UI_ITEM_KEYS) ? card->ota_octets.ui->ui_keys : card->ota_octets.ui->ui_item;
}

bool urdos_ui_item_load(urdos_card *card, urdos_ui_item item, uint8_t **buf, uint16_t *len)
{
    uint8_t *ram;
    size_t got = 0u;

    *len = 0u;
    /* No memory, no item read (urdos_ui_refused). */
    if (card->platform == NULL || (unsigned)item > URDOS_UI_ITEM_PAGES || urdos_ui_refused(card) != NULL) {
        return false;
    }
    ram = ram_of(card, item);
    *buf = ram;
    if (!urdos_platform_get(card->platform, items[item].item, ram, items[item].most, &got)) {
        /* Not there (or not readable, which a sound store never is): no records. */
        ram[0] = URDOS_UI_ITEM_VERSION;
        *len = 1u;
        return true;
    }
    *len = (uint16_t)got;
    /* An item that does not hold its records is none the card wrote: nothing in it is taken. */
    return urdos_ui_records_sound(ram, *len);
}

urdos_ui_store_result urdos_ui_item_save(urdos_card *card, urdos_ui_item item, const uint8_t *buf, uint16_t len)
{
    urdos_platform_error error;

    if (card->platform == NULL || (unsigned)item > URDOS_UI_ITEM_PAGES || len > items[item].most) {
        return URDOS_UI_STORE_FULL;
    }
    error = urdos_platform_put(card->platform, items[item].item, buf, (len <= 1u) ? 0u : len);
    if (error == URDOS_PLATFORM_OK) {
        return URDOS_UI_STORE_OK;
    }
    return (error == URDOS_PLATFORM_ERR_FULL) ? URDOS_UI_STORE_FULL : URDOS_UI_STORE_FAILED;
}

uint16_t urdos_ui_item_room(urdos_card *card, urdos_ui_item item, uint16_t len)
{
    uint16_t low = 0u;
    uint16_t high;

    if (card->platform == NULL || (unsigned)item > URDOS_UI_ITEM_PAGES || len >= items[item].most) {
        return 0u;
    }
    /*
     * Within the most, what the platform's own file system can still take (its region ends before the store's pages do),
     * and of that what the platform still promises, by halves: sixteen questions at most.
     */
    high = (uint16_t)(items[item].most - len);
    if (urdos_fs_room(&card->platform->fs) < high) {
        high = (uint16_t)urdos_fs_room(&card->platform->fs);
    }
    while (low < high) {
        uint16_t mid = (uint16_t)(low + (high - low + 1u) / 2u);

        if (urdos_platform_fits(card->platform, &card->platform->slice, mid)) {
            low = mid;
        } else {
            high = (uint16_t)(mid - 1u);
        }
    }
    return low;
}

/* ---- Table 5.2's record -------------------------------------------------------------------------------------------- */

static uint8_t *row_at(uint8_t *out, urdos_ui_config_row row)
{
    return &out[urdos_ui_row_offset(row)];
}

static const uint8_t *row_in(const uint8_t *in, urdos_ui_config_row row)
{
    return &in[urdos_ui_row_offset(row)];
}

void urdos_ui_config_new(urdos_ui_config *config, uint8_t tar)
{
    memset(config, 0, sizeof(*config));
    config->tar = tar;
    config->counter_terminated[4] = 0x31u;
    config->counter_originated[4] = 0x31u;
}

void urdos_ui_config_encode(const urdos_ui_config *config, uint8_t out[URDOS_UI_CONFIG_OCTETS])
{
    uint8_t *p;

    memset(out, 0, URDOS_UI_CONFIG_OCTETS);
    *row_at(out, URDOS_UI_ROW_TAR_VALUE) = config->tar;
    memcpy(row_at(out, URDOS_UI_ROW_COUNTER_TERMINATED), config->counter_terminated, 5u);
    memcpy(row_at(out, URDOS_UI_ROW_COUNTER_ORIGINATED), config->counter_originated, 5u);
    p = row_at(out, URDOS_UI_ROW_ORIGINATED_SECURITY);
    p[0] = config->originated ? 1u : 0u;
    memcpy(&p[1], config->originated_security, 4u);
    p = row_at(out, URDOS_UI_ROW_TERMINATED_LIST);
    p[0] = (config->terminated_count > URDOS_UI_TERMINATED_ENTRIES_MAX) ? URDOS_UI_TERMINATED_ENTRIES_MAX : config->terminated_count;
    memcpy(&p[1], config->terminated, (size_t)p[0] * 3u);
    memcpy(row_at(out, URDOS_UI_ROW_USAT_COMMAND_LIST), config->usat_commands, URDOS_UI_COMMAND_LIST_MAX);
    memcpy(row_at(out, URDOS_UI_ROW_BYTE_CODE_LIST), config->byte_codes, URDOS_UI_BYTE_CODE_LIST_MAX);
    memcpy(row_at(out, URDOS_UI_ROW_ADMINISTRATION_COMMANDS), config->adm_commands, 2u);
    memcpy(row_at(out, URDOS_UI_ROW_CONFIGURATION_MODIFICATION), config->modifiable_configs, 4u);
    memcpy(row_at(out, URDOS_UI_ROW_BEARER_MODIFICATION), config->modifiable_bearers, 32u);
    p = row_at(out, URDOS_UI_ROW_LINKED_PULL_TAR);
    p[0] = config->linked ? 1u : 0u;
    p[1] = config->linked_pull_tar;
    p = row_at(out, URDOS_UI_ROW_BEARER_REFERENCE);
    p[0] = config->bearer ? 1u : 0u;
    p[1] = config->bearer_index;
}

bool urdos_ui_config_decode(const uint8_t *in, uint16_t len, urdos_ui_config *config)
{
    const uint8_t *p;

    memset(config, 0, sizeof(*config));
    if (in == NULL || len != URDOS_UI_CONFIG_OCTETS) {
        return false;
    }
    config->tar = *row_in(in, URDOS_UI_ROW_TAR_VALUE);
    memcpy(config->counter_terminated, row_in(in, URDOS_UI_ROW_COUNTER_TERMINATED), 5u);
    memcpy(config->counter_originated, row_in(in, URDOS_UI_ROW_COUNTER_ORIGINATED), 5u);
    p = row_in(in, URDOS_UI_ROW_ORIGINATED_SECURITY);
    config->originated = p[0] != 0u;
    memcpy(config->originated_security, &p[1], 4u);
    p = row_in(in, URDOS_UI_ROW_TERMINATED_LIST);
    if (p[0] > URDOS_UI_TERMINATED_ENTRIES_MAX) {
        return false;
    }
    config->terminated_count = p[0];
    memcpy(config->terminated, &p[1], (size_t)p[0] * 3u);
    memcpy(config->usat_commands, row_in(in, URDOS_UI_ROW_USAT_COMMAND_LIST), URDOS_UI_COMMAND_LIST_MAX);
    memcpy(config->byte_codes, row_in(in, URDOS_UI_ROW_BYTE_CODE_LIST), URDOS_UI_BYTE_CODE_LIST_MAX);
    memcpy(config->adm_commands, row_in(in, URDOS_UI_ROW_ADMINISTRATION_COMMANDS), 2u);
    memcpy(config->modifiable_configs, row_in(in, URDOS_UI_ROW_CONFIGURATION_MODIFICATION), 4u);
    memcpy(config->modifiable_bearers, row_in(in, URDOS_UI_ROW_BEARER_MODIFICATION), 32u);
    p = row_in(in, URDOS_UI_ROW_LINKED_PULL_TAR);
    config->linked = p[0] != 0u;
    config->linked_pull_tar = p[1];
    p = row_in(in, URDOS_UI_ROW_BEARER_REFERENCE);
    config->bearer = p[0] != 0u;
    config->bearer_index = p[1];
    return true;
}

bool urdos_ui_config_get(urdos_card *card, uint8_t tar, urdos_ui_config *config)
{
    uint8_t *buf;
    uint16_t len;
    urdos_ui_record r;

    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_CONFIGS, &buf, &len) || !urdos_ui_record_find(buf, len, URDOS_UI_REC_CONFIG, &tar, 1u, &r)) {
        return false;
    }
    /* The record's TAR is its key: one that says another is no record the card wrote. */
    return urdos_ui_config_decode(&buf[r.value_at], r.value_len, config) && config->tar == tar;
}

urdos_ui_store_result urdos_ui_config_put(urdos_card *card, const urdos_ui_config *config)
{
    uint8_t record[URDOS_UI_CONFIG_OCTETS];
    uint8_t *buf;
    uint16_t len;
    urdos_ui_record r;
    uint16_t at = 1u;
    unsigned count = 0u;
    bool there;

    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_CONFIGS, &buf, &len)) {
        return URDOS_UI_STORE_FAILED;
    }
    there = urdos_ui_record_find(buf, len, URDOS_UI_REC_CONFIG, &config->tar, 1u, &r);
    while (urdos_ui_record_next(buf, len, &at, &r)) {
        count += (r.kind == URDOS_UI_REC_CONFIG) ? 1u : 0u;
    }
    if (!there && count >= URDOS_UI_CONFIGS_MAX) {
        return URDOS_UI_STORE_FULL;
    }
    urdos_ui_config_encode(config, record);
    if (!urdos_ui_record_put(buf, &len, URDOS_UI_CONFIGS_MOST, URDOS_UI_REC_CONFIG, &config->tar, 1u, record, sizeof(record))) {
        return URDOS_UI_STORE_FULL;
    }
    return urdos_ui_item_save(card, URDOS_UI_ITEM_CONFIGS, buf, len);
}

/* ---- keys ---------------------------------------------------------------------------------------------------------- */

/* The keys' item out of RAM; a card without the interpreter's memory has none there. */
static void keys_wipe(urdos_card *card)
{
    if (card->ota_octets.ui != NULL) {
        urdos_wipe(card->ota_octets.ui->ui_keys, sizeof(card->ota_octets.ui->ui_keys));
    }
}

bool urdos_ui_key_get(urdos_card *card, uint8_t tar, bool kid, uint8_t index, uint8_t *out, uint8_t *len)
{
    uint8_t key[3] = { tar, kid ? 1u : 0u, index };
    uint8_t *buf;
    uint16_t item_len;
    urdos_ui_record r;

    *len = 0u;
    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_KEYS, &buf, &item_len) || !urdos_ui_record_find(buf, item_len, URDOS_UI_REC_KEY, key, 3u, &r)
        || (r.value_len != 16u && r.value_len != 24u && r.value_len != 32u)) {
        keys_wipe(card);
        return false;
    }
    memcpy(out, &buf[r.value_at], r.value_len);
    *len = (uint8_t)r.value_len;
    /* The item's copy of every key goes as soon as the one asked for is out. */
    keys_wipe(card);
    return true;
}

urdos_ui_store_result urdos_ui_key_put(urdos_card *card, uint8_t tar, bool kid, uint8_t index, const uint8_t *value, uint8_t len)
{
    uint8_t key[3] = { tar, kid ? 1u : 0u, index };
    uint8_t *buf;
    uint16_t item_len;
    urdos_ui_record r;
    uint16_t at = 1u;
    unsigned count = 0u;
    urdos_ui_store_result result;

    if (index >= URDOS_UI_KEY_INDEXES || (len != 16u && len != 24u && len != 32u)) {
        return URDOS_UI_STORE_FAILED;
    }
    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_KEYS, &buf, &item_len)) {
        keys_wipe(card);
        return URDOS_UI_STORE_FAILED;
    }
    while (urdos_ui_record_next(buf, item_len, &at, &r)) {
        count += (r.kind == URDOS_UI_REC_KEY) ? 1u : 0u;
    }
    if ((!urdos_ui_record_find(buf, item_len, URDOS_UI_REC_KEY, key, 3u, &r) && count >= URDOS_UI_KEYS_MAX)
        || !urdos_ui_record_put(buf, &item_len, URDOS_UI_KEYS_MOST, URDOS_UI_REC_KEY, key, 3u, value, len)) {
        keys_wipe(card);
        return URDOS_UI_STORE_FULL;
    }
    result = urdos_ui_item_save(card, URDOS_UI_ITEM_KEYS, buf, item_len);
    keys_wipe(card);
    return result;
}

/* ---- bearer specific data ------------------------------------------------------------------------------------------ */

bool urdos_ui_bearer_get(urdos_card *card, uint8_t index, urdos_ui_bearer *bearer)
{
    uint8_t *buf;
    uint16_t len;
    urdos_ui_record r;

    memset(bearer, 0, sizeof(*bearer));
    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &len) || !urdos_ui_record_find(buf, len, URDOS_UI_REC_BEARER, &index, 1u, &r)
        || r.value_len != 2u + URDOS_UI_SMS_ACCESS_OCTETS) {
        return false;
    }
    bearer->type = buf[r.value_at];
    bearer->sms = buf[r.value_at + 1u] != 0u;
    memcpy(bearer->sms_access, &buf[r.value_at + 2u], URDOS_UI_SMS_ACCESS_OCTETS);
    return true;
}

urdos_ui_store_result urdos_ui_bearer_put(urdos_card *card, uint8_t index, const urdos_ui_bearer *bearer)
{
    uint8_t value[2u + URDOS_UI_SMS_ACCESS_OCTETS];
    uint8_t *buf;
    uint16_t len;

    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &len)) {
        return URDOS_UI_STORE_FAILED;
    }
    value[0] = bearer->type;
    value[1] = bearer->sms ? 1u : 0u;
    memcpy(&value[2], bearer->sms_access, URDOS_UI_SMS_ACCESS_OCTETS);
    if (!urdos_ui_record_put(buf, &len, URDOS_UI_DATA_MOST, URDOS_UI_REC_BEARER, &index, 1u, value, sizeof(value))) {
        return URDOS_UI_STORE_FULL;
    }
    return urdos_ui_item_save(card, URDOS_UI_ITEM_DATA, buf, len);
}

urdos_ui_store_result urdos_ui_data_put(urdos_card *card, uint8_t kind, const uint8_t *key, uint8_t key_len, const uint8_t *value,
                                        uint16_t len)
{
    uint8_t *buf;
    uint16_t n;

    if (kind < URDOS_UI_REC_USER || kind > URDOS_UI_REC_PLUG_IN_TEXT) {
        return URDOS_UI_STORE_FULL;
    }
    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &n)) {
        return URDOS_UI_STORE_FAILED;
    }
    if (!urdos_ui_record_put(buf, &n, URDOS_UI_DATA_MOST, kind, key, key_len, value, len)) {
        return URDOS_UI_STORE_FULL;
    }
    return urdos_ui_item_save(card, URDOS_UI_ITEM_DATA, buf, n);
}
