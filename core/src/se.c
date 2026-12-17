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
 * UrdOS: the security environment and the universal PIN. TS 102 221 v18.4 clauses 9.3, 9.4 and 9.5.2.
 *
 * The SE is not kept: it is worked out from what it depends on whenever it is asked for. Clause 9.3.2 sets it at
 * the activation of an application on a channel and again when "the application or universal PIN status has been
 * changed from disabled to enabled or vice versa"; the PIN states are global (clause 9.4.4) and the application of a
 * channel is in its selection, which a channel opened from another inherits (clause 11.1.17), so evaluating Table 9.1
 * at each access gives what keeping it would, with nothing to lose at a power cut.
 */
#include "internal.h"

/* A PIN's record by key reference, from a directory upwards (clauses 9.4.2 and 9.4.3). */
static bool pin_record(const urdos_fs *fs, uint8_t key_ref, urdos_node directory, urdos_pin *index, urdos_pin_info *info)
{
    *index = urdos_fs_pin_find(fs, URDOS_SECRET_PIN, key_ref, directory);
    return *index != URDOS_PIN_NONE && urdos_fs_pin_info(fs, *index, info);
}

/* Clause 9.4.2: an application PIN is a level 1 global key reference of Table 9.3, '01' to '08'. */
static bool is_application_pin(uint8_t key_ref)
{
    return key_ref >= 0x01u && key_ref <= 0x08u;
}

uint8_t urdos_se_application_pin(const urdos_fs *fs, urdos_node adf)
{
    uint8_t refs[URDOS_PIN_REFS_MAX];
    size_t count = urdos_fs_pin_refs(fs, adf, refs);
    size_t i;

    /* Clause 9.4.3: "An ADF shall use one application PIN". */
    for (i = 0u; i < count; i++) {
        if (is_application_pin(refs[i])) {
            return refs[i];
        }
    }
    return 0u;
}

/* The ADF a file is in, or URDOS_NODE_NONE for the MF and the files outside every ADF. */
static urdos_node adf_of(const urdos_fs *fs, urdos_node node)
{
    urdos_file_info info;
    unsigned depth;

    /* A tree is never deeper than its node count: the bound ends the walk on a damaged table. */
    for (depth = 0u; depth <= fs->node_count; depth++) {
        if (!urdos_fs_info(fs, node, &info)) {
            return URDOS_NODE_NONE;
        }
        if (info.kind == URDOS_FILE_ADF) {
            return node;
        }
        if (info.kind == URDOS_FILE_MF) {
            return URDOS_NODE_NONE;
        }
        node = info.parent;
    }
    return URDOS_NODE_NONE;
}

static bool universal_enabled(const urdos_fs *fs)
{
    urdos_pin index;
    urdos_pin_info info;

    return pin_record(fs, URDOS_KEY_REF_UNIVERSAL_PIN, urdos_fs_mf(fs), &index, &info) && (info.flags & URDOS_PIN_ENABLED) != 0u;
}

/*
 * The application PINs "assigned on the UICC" (clause 9.3.1): those of the MF's context, '01' to '08'. Whether all are
 * enabled, the replaced ones as a set (bit n - 1 for 'n'), and the default usage qualifier of the universal PIN after
 * the ATR (clause 9.5.2): "do not use" if all application PINs are enabled or if at least one of the applications
 * where the application PIN is disabled has "do not use".
 */
static bool all_applications(const urdos_fs *fs, uint8_t *replaced, bool *universal_used)
{
    urdos_node mf = urdos_fs_mf(fs);
    urdos_pin pin;
    urdos_pin_info info;
    bool all_enabled = true;
    bool any_not_using = false;

    *replaced = 0u;
    for (pin = 0u; pin < fs->pin_count && pin < URDOS_PIN_SLOTS; pin++) {
        if (!urdos_fs_pin_info(fs, pin, &info) || info.kind != URDOS_SECRET_PIN || info.context != mf ||
            !is_application_pin(info.key_ref) || (info.flags & URDOS_PIN_ENABLED) != 0u) {
            continue;
        }
        all_enabled = false;
        if ((info.flags & URDOS_PIN_UNIVERSAL_REPLACES) != 0u) {
            *replaced = (uint8_t)(*replaced | (1u << (info.key_ref - 1u)));
        } else {
            any_not_using = true;
        }
    }
    *universal_used = !all_enabled && !any_not_using;
    return all_enabled;
}

/* What Table 9.1 is asked with for an application, or for none (clause 9.3.1, SE_No_Active_Application). */
static void application_state(const urdos_fs *fs, urdos_node adf, bool *enabled, bool *used, uint8_t *replaced)
{
    uint8_t key_ref;
    urdos_pin index;
    urdos_pin_info info;

    if (adf == URDOS_NODE_NONE) {
        *enabled = all_applications(fs, replaced, used);
        return;
    }
    *enabled = false;
    *used = false;
    *replaced = 0u;
    key_ref = urdos_se_application_pin(fs, adf);
    if (key_ref == 0u || !pin_record(fs, key_ref, adf, &index, &info)) {
        return;
    }
    *enabled = (info.flags & URDOS_PIN_ENABLED) != 0u;
    /* The usage qualifier of the universal PIN in this application: '08' once DISABLE PIN named it as replacement. */
    *used = !*enabled && (info.flags & URDOS_PIN_UNIVERSAL_REPLACES) != 0u;
    if (*used) {
        *replaced = (uint8_t)(1u << (key_ref - 1u));
    }
}

uint8_t urdos_se_for(const urdos_fs *fs, urdos_node adf)
{
    bool enabled;
    bool used;
    uint8_t replaced;

    application_state(fs, adf, &enabled, &used, &replaced);
    return urdos_access_se_of(enabled, used, universal_enabled(fs), NULL);
}

uint8_t urdos_se_current(const urdos_card *card)
{
    return urdos_se_for(card->fs, card->sel.adf);
}

uint8_t urdos_se_usage_qualifier(const urdos_card *card, urdos_node directory)
{
    bool enabled;
    bool used;
    uint8_t replaced;
    urdos_node adf = adf_of(card->fs, directory);

    /* Above every ADF it is that of the channel's application, and "evaluated as after the ATR" without one. */
    if (adf == URDOS_NODE_NONE) {
        adf = card->sel.adf;
    }
    application_state(card->fs, adf, &enabled, &used, &replaced);
    return used ? URDOS_USAGE_USE_PIN : URDOS_USAGE_NOT_USED;
}

typedef struct {
    const urdos_card *card;
    urdos_node directory;
} key_ctx;

/* A key reference of a rule, as it stands for a file in a given directory. */
static bool key_satisfied(void *ctx, uint8_t key_ref)
{
    const key_ctx *k = ctx;
    urdos_pin_info pin;
    urdos_pin index;

    if (!pin_record(k->card->fs, key_ref, k->directory, &index, &pin)) {
        return false;
    }
    if ((pin.flags & URDOS_PIN_ENABLED) == 0u) {
        /*
         * Clause 11.1.11.1: what a disabled PIN protects is accessible as if marked ALWAYS; clause 11.1.12.1: "If the
         * PIN is blocked and "disabled", the access condition shall remain granted."
         */
        return true;
    }
    return urdos_pin_is_verified(k->card, index);
}

urdos_sw urdos_se_access_check(const urdos_card *card, urdos_node file, uint8_t mode, uint8_t ins)
{
    urdos_file_info info;
    urdos_access_context in;
    key_ctx ctx;
    bool enabled;
    bool used;

    if (!urdos_fs_info(card->fs, file, &info)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* A local key reference means the PIN of the directory the file is in (clause 9.4.3). */
    ctx.card = card;
    ctx.directory = urdos_fs_is_directory(info.kind) ? file : info.parent;
    in.asker.satisfied = key_satisfied;
    in.asker.ctx = &ctx;
    in.asker.always = true;
    /* Clause 9.3.1: "In case the referenced format contains SEID as the referencing method ... evaluate the SEID". */
    application_state(card->fs, card->sel.adf, &enabled, &used, &in.replaced);
    in.se = urdos_access_se_of(enabled, used, universal_enabled(card->fs), NULL);
    return urdos_access_allowed_in(card->fs, file, mode, ins, &in) ? URDOS_SW_OK : URDOS_SW_SECURITY_NOT_SATISFIED;
}
