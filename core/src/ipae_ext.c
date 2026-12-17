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
 * UrdOS: the UrdOS alternatives of the eUICC Package, "poll now" and the capability
 * element (urdos/ipae_ext.h). The module is asn1/urdos-sgp32-extensions.asn.
 *
 * Nothing here checks a signature or a counter: the alternatives are operations of an eUICC Package, which
 * core/src/eim_package.c verifies before the first of them (SGP.32 v1.3 clause 5.9.1), whichever way it came.
 */
#include <string.h>

#include "internal.h"
#include "urdos/ipae.h"
#include "urdos/ipae_ext.h"
#include "urdos/ipae_settings.h"

#define PRIVATE_C(n) URDOS_DER_TAG(URDOS_DER_PRIVATE | 0x20u, (n))
#define PRIVATE(n) URDOS_DER_TAG(URDOS_DER_PRIVATE, (n))
#define CONTEXT(n) URDOS_DER_TAG(URDOS_DER_CONTEXT, (n))
#define CONTEXT_C(n) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (n))
/* ipaeSetSettings' members: [0] to [6] INTEGER, [7] the flags as a BIT STRING with named bits. */
#define FLAGS_MEMBER 7u
/* A value the settings cannot have: what a member out of every range is read as (urdos_eim_operation.settings). */
#define BEYOND 0xFFFFFFFFu

_Static_assert(URDOS_IPAE_SETTING_COUNT == 8, "ipaeSetSettings names eight settings, urdos_eim_operation.settings holds them");
_Static_assert(URDOS_IPAE_SETTING_FLAGS == FLAGS_MEMBER, "the flags are the last member");

static const struct {
    uint8_t number;
    bool eco;
    uint8_t bit;
} rows[] = {
#define ECO true
#define PSMO false
#define X(NAME, NUMBER, LIST, BIT) { (NUMBER), LIST, (BIT) },
    URDOS_EXT_OPERATION_TABLE(X)
#undef X
#undef ECO
#undef PSMO
};
#define ROWS (sizeof(rows) / sizeof(rows[0]))

static const struct {
    uint8_t set; /* 0 ipaeSetSettingsResult, 1 PollNowResponse */
    uint8_t value;
} codes[] = {
#define SET_SETTINGS 0u
#define POLL_NOW 1u
#define X(SET, NAME, VALUE) { SET, (VALUE) },
    URDOS_EXT_CODE_TABLE(X)
#undef X
};

static bool in_set(uint8_t set, uint8_t code)
{
    size_t i;

    for (i = 0u; i < sizeof(codes) / sizeof(codes[0]); i++) {
        if (codes[i].set == set && codes[i].value == code) {
            return true;
        }
    }
    return false;
}

/* The codes each result alternative takes: its own set, or the SGP.32 set it borrows (urdos_eim_code_known). */
bool urdos_ext_code_known(uint8_t kind, uint8_t code)
{
    switch (kind) {
    case URDOS_EXT_RESULT_SET_SETTINGS:
        return in_set(SET_SETTINGS, code);
    case URDOS_EXT_RESULT_EXECUTE_FALLBACK:
        return urdos_eim_code_known(URDOS_EIM_SET_EXECUTE_FALLBACK, code);
    case URDOS_EXT_RESULT_PROFILE_ROLLBACK:
        return urdos_eim_code_known(URDOS_EIM_SET_PROFILE_ROLLBACK, code);
    default:
        return false;
    }
}

/* ---- reading an operation ---- */

/* An empty SEQUENCE's content; members of a later version of the module are passed over (EXTENSIBILITY IMPLIED). */
static bool empty(const urdos_der_item *item)
{
    urdos_der_walk w;

    urdos_der_walk_begin(&w, item->value, item->length);
    return urdos_der_walk_end(&w, NULL, 0u, URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_FITS;
}

/* ipaeSetSettings ::= [PRIVATE 17] UrdosIpaeSettings: every member OPTIONAL, in its order, each once. */
static bool settings_read(const urdos_der_item *item, urdos_eim_operation *operation)
{
    static const urdos_der_tag own[] = { CONTEXT(0u), CONTEXT(1u), CONTEXT(2u), CONTEXT(3u),
                                         CONTEXT(4u), CONTEXT(5u), CONTEXT(6u), CONTEXT(7u) };
    urdos_der_walk w;
    urdos_der_item member;
    uint8_t n;

    urdos_der_walk_begin(&w, item->value, item->length);
    for (n = 0u; n < (uint8_t)URDOS_IPAE_SETTING_COUNT; n++) {
        if (!urdos_der_walk_take(&w, CONTEXT(n), &member)) {
            continue;
        }
        operation->settings_present = (uint8_t)(operation->settings_present | (1u << n));
        if (n == FLAGS_MEMBER) {
            urdos_der_bits bits;
            bool beyond = false;
            uint32_t mask;

            if (!urdos_der_in_bits(member.value, member.length, true, &bits)) {
                return false;
            }
            mask = urdos_der_bits_mask(bits, &beyond);
            operation->settings[n] = beyond ? BEYOND : mask;
        } else {
            int64_t value = 0;
            urdos_der_integer got = urdos_der_in_integer(member.value, member.length, &value);

            if (got == URDOS_DER_INTEGER_NOT_DER) {
                return false;
            }
            /* In DER and beyond the settings: the executor names it, as it names one beyond its range. */
            operation->settings[n] = (got == URDOS_DER_INTEGER_BEYOND || value < 0 || value > (int64_t)0xFFFFFFFEu) ? BEYOND : (uint32_t)value;
        }
    }
    return urdos_der_walk_end(&w, own, sizeof(own) / sizeof(own[0]), URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_FITS;
}

bool urdos_ext_read(const urdos_der_item *item, bool eco, urdos_eim_operation *operation, urdos_eim_status *status)
{
    size_t i;
    bool fine;

    if (URDOS_DER_FORM(item->tag) != (URDOS_DER_PRIVATE | 0x20u)) {
        return false;
    }
    for (i = 0u; i < ROWS; i++) {
        if (rows[i].number == URDOS_DER_NUMBER(item->tag) && rows[i].eco == eco) {
            break;
        }
    }
    if (i == ROWS) {
        return false;
    }
    fine = (rows[i].number == 17u) ? settings_read(item, operation) : empty(item);
    operation->kind = (uint16_t)(URDOS_EXT_KIND | rows[i].number);
    *status = fine ? URDOS_EIM_FINE : URDOS_EIM_DAMAGED;
    return true;
}

/* ---- the results ---- */

/* UrdosIpaeSettings, every member, last to first. */
static void put_settings(urdos_der_out *out, const urdos_ipae_settings *s)
{
    int n;

    for (n = (int)URDOS_IPAE_SETTING_COUNT - 1; n >= 0; n--) {
        uint32_t v = 0u;

        (void)urdos_ipae_setting_get(s, (uint8_t)n, &v);
        if (n == (int)FLAGS_MEMBER) {
            urdos_der_out_bits_mask(out, CONTEXT((uint32_t)n), v);
        } else {
            urdos_der_out_unsigned(out, CONTEXT((uint32_t)n), v);
        }
    }
}

void urdos_ext_put_result(urdos_der_out *out, const urdos_eim_result *result)
{
    size_t mark = urdos_der_out_mark(out);

    switch (result->kind) {
    case URDOS_EXT_RESULT_READ_SETTINGS:
        /* ipaeReadSettingsResult [PRIVATE 16] UrdosIpaeSettings: the content made by the executor, every member there. */
        if (!result->with_data || result->content.data == NULL) {
            urdos_der_out_refuse(out);
            return;
        }
        urdos_der_out_raw(out, result->content.data, result->content.length);
        urdos_der_out_head(out, PRIVATE_C(16u), mark);
        return;
    case URDOS_EXT_RESULT_SET_SETTINGS:
        /* ipaeSetSettingsResult [PRIVATE 17] SEQUENCE { setSettingsResult [0] INTEGER, refusedSetting [1] INTEGER OPTIONAL }. */
        if (!urdos_ext_code_known(result->kind, result->code) || (result->with_data && result->token >= URDOS_IPAE_SETTING_COUNT)) {
            urdos_der_out_refuse(out);
            return;
        }
        if (result->with_data) {
            urdos_der_out_unsigned(out, CONTEXT(1u), result->token);
        }
        urdos_der_out_unsigned(out, CONTEXT(0u), result->code);
        urdos_der_out_head(out, PRIVATE_C(17u), mark);
        return;
    case URDOS_EXT_RESULT_EXECUTE_FALLBACK:
    case URDOS_EXT_RESULT_PROFILE_ROLLBACK:
        /* ipaeExecuteFallbackResult [PRIVATE 18] and ipaeProfileRollbackResult [PRIVATE 19]: an INTEGER under the tag. */
        if (result->with_data || !urdos_ext_code_known(result->kind, result->code)) {
            urdos_der_out_refuse(out);
            return;
        }
        urdos_der_out_unsigned(out, PRIVATE(result->kind == URDOS_EXT_RESULT_EXECUTE_FALLBACK ? 18u : 19u), result->code);
        return;
    default:
        urdos_der_out_refuse(out);
        return;
    }
}

/* ---- the executors ---- */

static urdos_eim_step answer(urdos_eim_result *result, uint8_t kind, uint8_t code)
{
    result->kind = kind;
    result->code = code;
    /* As every operation of clause 5.9.1: ok goes on with the next, any other code ends the package there. */
    return (code == 0u) ? URDOS_EIM_STEP_DONE : URDOS_EIM_STEP_STOP;
}

static urdos_eim_step read_settings(urdos_card *card, urdos_eim_run *run, urdos_eim_result *result)
{
    uint8_t buffer[64];
    urdos_ipae_settings s;
    urdos_der_out w;
    const uint8_t *data;
    size_t len = 0u;

    urdos_ipae_settings_read(card->platform, &s);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    put_settings(&w, &s);
    data = urdos_der_out_data(&w, &len);
    if (data == NULL || run->scratch == NULL || run->scratch_used + len > run->scratch_len) {
        result->kind = URDOS_EIM_RESULT_PROCESSING_TERMINATED;
        result->code = URDOS_EIM_TERMINATED_UNDEFINED_ERROR;
        return URDOS_EIM_STEP_STOP;
    }
    memcpy(&run->scratch[run->scratch_used], data, len);
    result->kind = URDOS_EXT_RESULT_READ_SETTINGS;
    result->with_data = true;
    result->content.data = &run->scratch[run->scratch_used];
    result->content.length = len;
    run->scratch_used += len;
    return URDOS_EIM_STEP_DONE;
}

/*
 * ipaeSetSettings: the current settings with the members sent put in, each in its range and the ranges between
 * them (urdos_ipae_settings_valid); a refusal names the setting. Written only when they change something.
 */
static urdos_eim_step set_settings(urdos_card *card, const urdos_eim_operation *operation, urdos_eim_result *result)
{
    const uint8_t kind = URDOS_EXT_RESULT_SET_SETTINGS;
    urdos_ipae_settings before;
    urdos_ipae_settings s;
    urdos_ipae_settings_verdict verdict;
    urdos_platform_error error;
    uint8_t setting = 0u;
    uint8_t n;

    if (operation->settings_present == 0u) {
        return answer(result, kind, URDOS_EXT_SET_SETTINGS_NOTHING_TO_SET);
    }
    urdos_ipae_settings_read(card->platform, &before);
    s = before;
    for (n = 0u; n < (uint8_t)URDOS_IPAE_SETTING_COUNT; n++) {
        if ((operation->settings_present & (1u << n)) != 0u) {
            (void)urdos_ipae_setting_set(&s, n, operation->settings[n]);
        }
    }
    verdict = urdos_ipae_settings_valid(&s, &setting);
    if (verdict != URDOS_IPAE_SETTINGS_FINE) {
        result->with_data = true;
        result->token = setting;
        return answer(result, kind, verdict == URDOS_IPAE_SETTINGS_OUT_OF_RANGE ? URDOS_EXT_SET_SETTINGS_OUT_OF_RANGE
                                                                                 : URDOS_EXT_SET_SETTINGS_NOT_CONSISTENT);
    }
    if (memcmp(&s, &before, sizeof(s)) == 0) {
        return answer(result, kind, URDOS_EXT_SET_SETTINGS_OK);
    }
    error = urdos_ipae_settings_put(card->platform, &s);
    if (error == URDOS_PLATFORM_OK) {
        return answer(result, kind, URDOS_EXT_SET_SETTINGS_OK);
    }
    if (card->platform->tx.lost) {
        return URDOS_EIM_STEP_FAILED;
    }
    return answer(result, kind, URDOS_EXT_SET_SETTINGS_UNDEFINED_ERROR);
}

urdos_eim_step urdos_ext_execute(urdos_card *card, urdos_eim_run *run, const urdos_eim_operation *operation, urdos_eim_result *result)
{
    memset(result, 0, sizeof(*result));
    switch (operation->kind) {
    case URDOS_EXT_OP_READ_SETTINGS:
        return read_settings(card, run, result);
    case URDOS_EXT_OP_SET_SETTINGS:
        return set_settings(card, operation, result);
    case URDOS_EXT_OP_EXECUTE_FALLBACK:
        return urdos_psmo_ipae_fallback(card, run, result);
    case URDOS_EXT_OP_PROFILE_ROLLBACK:
        return urdos_psmo_ipae_rollback(card, run, result);
    default:
        result->kind = URDOS_EIM_RESULT_PROCESSING_TERMINATED;
        result->code = URDOS_EIM_TERMINATED_UNKNOWN_OR_DAMAGED_COMMAND;
        return URDOS_EIM_STEP_STOP;
    }
}

/* ---- the capability element ---- */

uint32_t urdos_ext_operations(const urdos_card *card)
{
    uint32_t operations = 0u;
    size_t i;

    if (urdos_ipae_supported(card)) {
        for (i = 0u; i < ROWS; i++) {
            operations |= 1u << rows[i].bit;
        }
    }
    return operations;
}

/* ---- poll now ---- */

static uint8_t poll_now(urdos_card *card)
{
    urdos_ipae *p = &card->ipae;

    if (!card->terminal.profile_received || !urdos_ipae_active(card)) {
        return URDOS_EXT_POLL_NOW_IPAE_NOT_ACTIVE;
    }
    if (p->step == URDOS_IPAE_CLOSED) {
        return URDOS_EXT_POLL_NOW_IPAE_CLOSED;
    }
    /* Between attempts: idle, or a timer of the next attempt being started. */
    if (p->step != URDOS_IPAE_IDLE && p->step != URDOS_IPAE_ARM_FIRST && p->step != URDOS_IPAE_REARM && p->step != URDOS_IPAE_ARM) {
        return URDOS_EXT_POLL_NOW_ATTEMPT_UNDER_WAY;
    }
    /* With the network lost an attempt only counts as failed: none is owed by hand. */
    if (p->service == URDOS_IPAE_SERVICE_LIMITED || p->service == URDOS_IPAE_SERVICE_NONE) {
        return URDOS_EXT_POLL_NOW_NO_SERVICE;
    }
    p->owed = true;
    return URDOS_EXT_POLL_NOW_OK;
}

urdos_sw urdos_ipae_poll_now(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_der_item item;
    size_t mark;

    if (urdos_der_in_whole(card->isdr.request, request_len, PRIVATE_C(URDOS_EXT_POLL_NOW_TAG), &item) != URDOS_DER_FITS || !empty(&item)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    mark = urdos_der_out_mark(out);
    urdos_der_out_unsigned(out, CONTEXT(0u), poll_now(card));
    urdos_der_out_head(out, PRIVATE_C(URDOS_EXT_POLL_NOW_TAG), mark);
    return URDOS_SW_OK;
}
