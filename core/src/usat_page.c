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
 * UrdOS: the USAT Interpreter's pages, history list and terminal response handler (3GPP TS
 * 31.113 v8.0.0 clauses 4.3, 4.6, 7.1, 7.2, 7.3 and
 * 7.1.8; core/include/urdos/usat_machine.h). Pure code over the page's octets: no card, no store.
 */
#include <stddef.h>
#include <string.h>

#include "urdos/usat_machine.h"

/* A TLV of the page at `*at` within `[*at, end)`: OK, END, or MALFORMED for octets that do not hold one, or b8 set on a tag
 * that takes no attribute bytes (clause 13 gives those tags one form only). */
static urdos_ui_tlv_result next_tlv(const uint8_t *buf, uint16_t end, uint16_t *at, urdos_ui_tlv *out)
{
    urdos_ui_tlv_result r = urdos_ui_tlv_next(buf, end, at, out);

    if (r == URDOS_UI_TLV_OK && out->has_attributes && !urdos_ui_tag_takes_attributes(out->tag)) {
        return URDOS_UI_TLV_MALFORMED;
    }
    return r;
}

static uint16_t offset_of(const uint8_t *buf, const uint8_t *p)
{
    return (uint16_t)(p - buf);
}

/* ---- clause 7.1: the page ------------------------------------------------------------------------------------------ */

/* The rows of clause 7.1's table after the attributes, in their order. */
enum {
    STAGE_ID = 1,
    STAGE_UNLOCK,
    STAGE_OTP,
    STAGE_KEEP,
    STAGE_SERVICE,
    STAGE_POOL,
    STAGE_MODIFIERS,
    STAGE_UNITS
};

static uint8_t stage_of(uint8_t tag)
{
    switch (tag) {
    case URDOS_UI_TAG_PAGE_IDENTIFICATION:
        return STAGE_ID;
    case URDOS_UI_TAG_PAGE_UNLOCK_CODE:
        return STAGE_UNLOCK;
    case URDOS_UI_TAG_ONE_TIME_PASSWORD:
        return STAGE_OTP;
    case URDOS_UI_TAG_KEEP_ALIVE_LIST:
        return STAGE_KEEP;
    case URDOS_UI_TAG_SERVICE_ID:
        return STAGE_SERVICE;
    case URDOS_UI_TAG_STRING_POOL:
        return STAGE_POOL;
    case URDOS_UI_TAG_TRH_MODIFIER:
        return STAGE_MODIFIERS;
    case URDOS_UI_TAG_NAVIGATION_UNIT:
        return STAGE_UNITS;
    default:
        return 0u;
    }
}

bool urdos_ui_page_parse(const uint8_t *buf, uint16_t len, urdos_ui_page *page)
{
    urdos_ui_tlv t;
    urdos_ui_tlv v;
    uint16_t at = 0u;
    uint16_t end;
    uint8_t stage = 0u;

    memset(page, 0, sizeof(*page));
    if (next_tlv(buf, len, &at, &t) != URDOS_UI_TLV_OK || t.tag != URDOS_UI_TAG_PAGE) {
        return false;
    }
    page->octets = t.octets;
    page->attributes = t.attributes;
    end = at;
    at = offset_of(buf, t.data);
    page->end = end;
    while (at < end) {
        uint16_t from = at;
        uint8_t s;

        if (next_tlv(buf, end, &at, &v) != URDOS_UI_TLV_OK) {
            return false;
        }
        s = stage_of(v.tag);
        if (s == 0u) {
            /* Clause 5: "TLVs not supported by the USAT Interpreter shall be ignored". */
            continue;
        }
        /* Clause 5: "TLVs shall appear in the order given"; only modifiers and units repeat. */
        if (s < stage || (s == stage && s != STAGE_MODIFIERS && s != STAGE_UNITS)) {
            return false;
        }
        if (s != STAGE_ID && stage == 0u) {
            /* The Page Identification is mandatory and first. */
            return false;
        }
        stage = s;
        switch (s) {
        case STAGE_ID:
            page->id_at = offset_of(buf, v.data);
            page->id_len = v.data_len;
            break;
        case STAGE_UNLOCK:
            /* Clause 7.1.3: "Length (up to 1+8 bytes)", an octet the interpreter ignores, then the code. */
            if (v.data_len < 1u || v.data_len > 1u + URDOS_UI_OTP_MAX) {
                return false;
            }
            page->has_unlock = true;
            page->unlock_at = (uint16_t)(offset_of(buf, v.data) + 1u);
            page->unlock_len = (uint8_t)(v.data_len - 1u);
            break;
        case STAGE_OTP:
            if (v.data_len > URDOS_UI_OTP_MAX) {
                return false;
            }
            page->has_otp = true;
            page->otp_at = offset_of(buf, v.data);
            page->otp_len = (uint8_t)v.data_len;
            break;
        case STAGE_KEEP:
            /* Clause 7.1.5: "up to 64 variables". */
            if (v.data_len > 64u) {
                return false;
            }
            page->has_keep = true;
            page->keep_at = offset_of(buf, v.data);
            page->keep_len = (uint8_t)v.data_len;
            break;
        case STAGE_SERVICE:
            if (v.data_len > URDOS_UI_SERVICE_ID_MAX) {
                return false;
            }
            page->has_service = true;
            page->service_at = offset_of(buf, v.data);
            page->service_len = (uint8_t)v.data_len;
            break;
        case STAGE_POOL:
            page->has_pool = true;
            page->pool_at = offset_of(buf, v.data);
            page->pool_len = v.data_len;
            break;
        case STAGE_MODIFIERS:
            if (page->modifiers_at == 0u) {
                page->modifiers_at = from;
            }
            page->modifiers_end = at;
            break;
        default:
            if (page->units_at == 0u) {
                page->units_at = from;
            }
            break;
        }
    }
    /* Clause 7.1: the Page Identification and the Navigation Units are mandatory. */
    return stage >= STAGE_ID && page->id_len > 0u && page->units_at != 0u;
}

bool urdos_ui_unit_parse(const uint8_t *buf, const urdos_ui_page *page, uint16_t at, urdos_ui_unit *unit)
{
    urdos_ui_tlv t;
    urdos_ui_tlv v;
    uint16_t pos = at;
    uint16_t end;
    /* Clause 7.2's rows: anchor, modifiers, byte codes. */
    uint8_t stage = 0u;

    memset(unit, 0, sizeof(*unit));
    if (at < page->units_at || next_tlv(buf, page->end, &pos, &t) != URDOS_UI_TLV_OK || t.tag != URDOS_UI_TAG_NAVIGATION_UNIT) {
        return false;
    }
    unit->at = at;
    unit->end = pos;
    unit->attributes = t.attributes;
    end = pos;
    pos = offset_of(buf, t.data);
    unit->codes_at = end;
    while (pos < end) {
        uint16_t from = pos;
        uint8_t s;

        if (next_tlv(buf, end, &pos, &v) != URDOS_UI_TLV_OK) {
            return false;
        }
        if (v.tag == URDOS_UI_TAG_ANCHOR) {
            s = 1u;
        } else if (v.tag == URDOS_UI_TAG_TRH_MODIFIER) {
            s = 2u;
        } else if (urdos_ui_tag_kind_of(v.tag) == URDOS_UI_BYTE_CODE || urdos_ui_tag_kind_of(v.tag) == URDOS_UI_RFU_COMMAND) {
            /* Clause 7.2.4: from the first byte code on, the executable part (an RFU byte code is the machine's to refuse). */
            unit->codes_at = from;
            return stage <= 2u;
        } else {
            continue;
        }
        if (s < stage || (s == 1u && stage == 1u)) {
            return false;
        }
        stage = s;
        if (s == 1u) {
            unit->has_anchor = true;
            unit->anchor_at = offset_of(buf, v.data);
            unit->anchor_len = v.data_len;
        } else {
            if (unit->modifiers_at == 0u) {
                unit->modifiers_at = from;
            }
            unit->modifiers_end = pos;
        }
    }
    return true;
}

bool urdos_ui_unit_next(const uint8_t *buf, const urdos_ui_page *page, const urdos_ui_unit *unit, urdos_ui_unit *next)
{
    uint16_t at = unit->end;
    urdos_ui_tlv t;

    /* The next Navigation Unit TLV after this one; other TLVs between are ignored (clause 5). */
    while (at < page->end) {
        uint16_t from = at;

        if (next_tlv(buf, page->end, &at, &t) != URDOS_UI_TLV_OK) {
            return false;
        }
        if (t.tag == URDOS_UI_TAG_NAVIGATION_UNIT) {
            return urdos_ui_unit_parse(buf, page, from, next);
        }
    }
    return false;
}

bool urdos_ui_unit_find(const uint8_t *buf, const urdos_ui_page *page, const uint8_t *anchor, uint16_t anchor_len, urdos_ui_unit *unit)
{
    urdos_ui_unit u;
    unsigned guard;

    if (!urdos_ui_unit_parse(buf, page, page->units_at, &u)) {
        return false;
    }
    /* Each unit is at least two octets: the page's length bounds the walk. */
    for (guard = 0u; guard < URDOS_UI_PAGE_MAX; guard++) {
        if (anchor_len == 0u || (u.has_anchor && u.anchor_len == anchor_len && memcmp(&buf[u.anchor_at], anchor, anchor_len) == 0)) {
            *unit = u;
            return true;
        }
        if (!urdos_ui_unit_next(buf, page, &u, &u)) {
            return false;
        }
    }
    return false;
}

bool urdos_ui_anchor_ref_parse(const uint8_t *name, uint16_t len, urdos_ui_anchor_ref *out)
{
    uint16_t i;
    uint16_t hash = len;

    memset(out, 0, sizeof(*out));
    if (len == 0u || name == NULL) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (name[i] == URDOS_UI_ANCHOR_SEPARATOR) {
            if (hash != len) {
                /* Neither a page identification nor an anchor contains "#" (clauses 7.1.2, 7.2.2). */
                return false;
            }
            hash = i;
        }
    }
    out->page = name;
    out->page_len = hash;
    if (hash < len) {
        out->anchor = &name[hash + 1u];
        out->anchor_len = (uint16_t)(len - hash - 1u);
    }
    /* "Either the page identification part or the anchor part (including "#"), but not both, can be omitted." */
    return out->page_len > 0u || out->anchor_len > 0u;
}

/* ---- clause 4.6: the history list ---------------------------------------------------------------------------------- */

void urdos_ui_history_reset(urdos_ui_history *h)
{
    h->count = 0u;
    h->pointer = 0u;
}

bool urdos_ui_history_push(urdos_ui_history *h, urdos_ui_history_octets *o, const uint8_t *ref, uint16_t ref_len,
                           const uint8_t *submit, uint16_t submit_len)
{
    urdos_ui_history_entry *e;

    /* "If N=0, the history list mechanism and related navigation actions become deactivated." */
    if (URDOS_UI_HISTORY_N == 0u || ref_len == 0u || ref_len > URDOS_UI_HISTORY_REF) {
        return false;
    }
    /* The entries between the pointer and the top are deleted: the pointed entry becomes the top-most. */
    if (h->pointer < h->count) {
        h->count = h->pointer;
    }
    if (h->count >= URDOS_UI_HISTORY_N) {
        /* "If the history list is full, the bottom-most entry is removed". */
        memmove(&o->entries[0], &o->entries[1], sizeof(o->entries[0]) * (URDOS_UI_HISTORY_N - 1u));
        h->count = (uint8_t)(URDOS_UI_HISTORY_N - 1u);
    }
    e = &o->entries[h->count];
    memset(e, 0, sizeof(*e));
    e->ref_len = (uint8_t)ref_len;
    memcpy(e->ref, ref, ref_len);
    if (submit != NULL && submit_len > 0u && submit_len <= URDOS_UI_HISTORY_SUBMIT) {
        e->submit_len = (uint8_t)submit_len;
        memcpy(e->submit, submit, submit_len);
    }
    h->count = (uint8_t)(h->count + 1u);
    h->pointer = h->count;
    return true;
}

bool urdos_ui_history_back(urdos_ui_history *h, const urdos_ui_history_octets *o, const urdos_ui_history_entry **entry)
{
    if (h->pointer == 0u || h->pointer > h->count) {
        return false;
    }
    *entry = &o->entries[h->pointer - 1u];
    /* "the anchor reference pointer is immediately moved down in the list"; the list itself is not changed. */
    h->pointer = (uint8_t)(h->pointer - 1u);
    return true;
}

/* ---- clause 6.1.3.1: what a page leaves to the next ---------------------------------------------------------------- */

static const struct {
    bool keep_all;
    bool otp;
    bool list;
    uint8_t keep;
    bool protect;
} keep_rows[] = {
#define URDOS_UI_KEEP_ROW(keep_all, otp, list, keep, protect) { keep_all, otp, list, keep, protect },
    URDOS_UI_KEEP_TABLE(URDOS_UI_KEEP_ROW)
#undef URDOS_UI_KEEP_ROW
};

urdos_ui_keep urdos_ui_keep_of(bool keep_all, bool otp, bool list, bool *protect)
{
    size_t i;

    for (i = 0u; i < sizeof(keep_rows) / sizeof(keep_rows[0]); i++) {
        if (keep_rows[i].keep_all == keep_all && keep_rows[i].otp == otp && keep_rows[i].list == list) {
            *protect = keep_rows[i].protect;
            return (urdos_ui_keep)keep_rows[i].keep;
        }
    }
    *protect = false;
    return URDOS_UI_KEEP_NONE;
}

/* ---- clause 9: the native commands ------------------------------------------------------------------------------- */

static const struct {
    uint16_t first;
    uint16_t last;
    uint8_t status;
} nci_rows[] = {
#define URDOS_UI_NCI_ROW(first, last, name, status) { first, last, status },
    URDOS_UI_NCI_TABLE(URDOS_UI_NCI_ROW)
#undef URDOS_UI_NCI_ROW
};

urdos_ui_nci_status urdos_ui_nci_status_of(uint16_t nci)
{
    size_t i;

    for (i = 0u; i < sizeof(nci_rows) / sizeof(nci_rows[0]); i++) {
        if (nci >= nci_rows[i].first && nci <= nci_rows[i].last) {
            return (urdos_ui_nci_status)nci_rows[i].status;
        }
    }
    return URDOS_UI_NCI_RFU;
}

uint16_t urdos_ui_native_list(uint8_t *out, uint16_t cap)
{
    size_t i;
    uint16_t n = 0u;

    for (i = 0u; i < sizeof(nci_rows) / sizeof(nci_rows[0]); i++) {
        if (nci_rows[i].status == URDOS_UI_NCI_BUILT && nci_rows[i].first == nci_rows[i].last && (uint32_t)n + 2u <= cap) {
            out[n++] = (uint8_t)(nci_rows[i].first >> 8);
            out[n++] = (uint8_t)nci_rows[i].first;
        }
    }
    return n;
}

/* ---- clauses 4.3, 7.1.8: the terminal response handler ------------------------------------------------------------- */

static const struct {
    uint8_t first;
    uint8_t last;
    uint8_t kind;
} after_rows[] = {
#define URDOS_UI_AFTER_ROW(first, last, kind) { first, last, kind },
    URDOS_UI_AFTER_TABLE(URDOS_UI_AFTER_ROW)
#undef URDOS_UI_AFTER_ROW
};

uint8_t urdos_ui_after_of(uint8_t gr)
{
    size_t i;

    for (i = 0u; i < sizeof(after_rows) / sizeof(after_rows[0]); i++) {
        if (gr >= after_rows[i].first && gr <= after_rows[i].last) {
            return after_rows[i].kind;
        }
    }
    return 0u;
}

/* Clause 7.1.8.4.3: what a service action may perform: a navigation, or one of five byte codes. */
static bool performable(uint8_t tag)
{
    switch (tag) {
    case URDOS_UI_TAG_PAGE_REFERENCE:
    case URDOS_UI_TAG_ANCHOR_REFERENCE:
    case URDOS_UI_TAG_DISPLAY_TEXT:
    case URDOS_UI_TAG_GET_INPUT:
    case URDOS_UI_TAG_SET_VARIABLE:
    case URDOS_UI_TAG_EXECUTE_USAT_COMMAND:
    case URDOS_UI_TAG_EXECUTE_NATIVE_COMMAND:
        return true;
    default:
        return false;
    }
}

bool urdos_ui_action_parse(const uint8_t *buf, uint16_t at, uint16_t len, urdos_ui_action_tlv *out)
{
    urdos_ui_tlv t;
    urdos_ui_tlv v;
    uint16_t pos = at;
    uint16_t end;

    memset(out, 0, sizeof(*out));
    if (next_tlv(buf, len, &pos, &t) != URDOS_UI_TLV_OK || t.tag != URDOS_UI_TAG_ACTION || t.data_len < 1u) {
        return false;
    }
    out->attributes = t.attributes;
    out->id = t.data[0];
    end = pos;
    pos = (uint16_t)(offset_of(buf, t.data) + 1u);
    /* "Action to be performed" (C), then the Inline Value of its description (C): in this order (clause 7.1.8.4). */
    while (pos < end) {
        uint16_t from = pos;

        if (next_tlv(buf, end, &pos, &v) != URDOS_UI_TLV_OK) {
            return false;
        }
        if (v.tag == URDOS_UI_TAG_INLINE_VALUE && !out->has_description) {
            out->has_description = true;
            out->description_at = from;
        } else if (performable(v.tag) && !out->has_perform && !out->has_description) {
            out->has_perform = true;
            out->perform_at = from;
        } else if (performable(v.tag) || v.tag == URDOS_UI_TAG_INLINE_VALUE) {
            /* A second of either, or a perform after the description. */
            return false;
        }
    }
    return true;
}

bool urdos_ui_modifier_parse(const uint8_t *buf, uint16_t at, uint16_t len, urdos_ui_modifier *out)
{
    urdos_ui_tlv t;
    urdos_ui_tlv v;
    urdos_ui_action_tlv a;
    uint16_t pos = at;
    uint16_t end;
    uint16_t actions = 0u;

    memset(out, 0, sizeof(*out));
    if (next_tlv(buf, len, &pos, &t) != URDOS_UI_TLV_OK || t.tag != URDOS_UI_TAG_TRH_MODIFIER || t.data_len < 2u) {
        return false;
    }
    out->end = pos;
    end = pos;
    /* Clause 7.1.8.1: the modification type in b2 b1. */
    out->type = (uint8_t)(t.attributes & 0x03u);
    out->first = t.data[0];
    out->last = t.data[1];
    /* Clause 7.1.8.2: the first octet the lowest value of the range (any other order is not applied). */
    if (out->first != 0xFFu && out->first > out->last) {
        return false;
    }
    pos = (uint16_t)(offset_of(buf, t.data) + 2u);
    while (pos < end) {
        uint16_t from = pos;

        if (next_tlv(buf, end, &pos, &v) != URDOS_UI_TLV_OK) {
            return false;
        }
        if (v.tag == URDOS_UI_TAG_INLINE_VALUE && actions == 0u && !out->has_text) {
            out->has_text = true;
            out->text_at = from;
        } else if (v.tag == URDOS_UI_TAG_ACTION) {
            if (!urdos_ui_action_parse(buf, from, end, &a)) {
                return false;
            }
            /*
             * Clause 7.1.8.4's table: for Replace and Add a service action has its action to be performed and its description;
             * a system action is "indicated ... by a predefined system action ID only" (7.1.8.4.3).
             */
            if ((out->type == URDOS_UI_MODIFY_REPLACE || out->type == URDOS_UI_MODIFY_ADD) && a.id >= URDOS_UI_SERVICE_ACTION_FIRST
                && (!a.has_perform || !a.has_description)) {
                return false;
            }
            if (actions == 0u) {
                out->actions_at = from;
            }
            actions++;
        } else if (v.tag == URDOS_UI_TAG_INLINE_VALUE) {
            return false;
        }
    }
    /* Clause 7.1.8's table: the Action TLVs "shall be present" for Replace and Add / Append. */
    if ((out->type == URDOS_UI_MODIFY_REPLACE || out->type == URDOS_UI_MODIFY_ADD) && actions == 0u) {
        return false;
    }
    return true;
}

static bool in_range(const urdos_ui_modifier *m, bool exception, uint8_t gr)
{
    if (m->first == 0xFFu) {
        /* 'FF FF': every exception; 'FF xx': the one exception xx (clause 7.1.8.2). */
        return exception && (m->last == 0xFFu || m->last == gr);
    }
    return !exception && gr >= m->first && gr <= m->last;
}

/* Whether an action may stand in a set: the four system actions, or a service action with something to do. */
static bool usable(const urdos_ui_action_tlv *a)
{
    if (a->id < URDOS_UI_SERVICE_ACTION_FIRST) {
        return a->id <= URDOS_UI_ACTION_RETRY;
    }
    return a->has_perform;
}

static void set_remove(urdos_ui_agr *agr, uint8_t id)
{
    uint8_t i;

    for (i = 0u; i < agr->count; i++) {
        if (agr->actions[i].id == id) {
            memmove(&agr->actions[i], &agr->actions[i + 1u], sizeof(agr->actions[0]) * (size_t)(agr->count - i - 1u));
            agr->count = (uint8_t)(agr->count - 1u);
            return;
        }
    }
}

/* Clause 7.1.8.1's Add / Append: an action of the same ID replaced where it stands, any other appended (Annex C, C.2). */
static void set_add(urdos_ui_agr *agr, const urdos_ui_action *a)
{
    uint8_t i;

    for (i = 0u; i < agr->count; i++) {
        if (agr->actions[i].id == a->id) {
            agr->actions[i] = *a;
            return;
        }
    }
    if (agr->count < URDOS_UI_ACTIONS_MAX) {
        agr->actions[agr->count] = *a;
        agr->count = (uint8_t)(agr->count + 1u);
    }
}

/* One modifier applied to the AGR of one general result (clause 7.1.8.1); `system` is the system configuration's AGR. */
static void apply(const uint8_t *buf, uint16_t at, uint16_t len, uint8_t from, bool exception, uint8_t gr,
                  const urdos_ui_agr *system, urdos_ui_agr *agr)
{
    urdos_ui_modifier m;
    urdos_ui_agr next;
    uint16_t pos;
    urdos_ui_tlv t;

    if (!urdos_ui_modifier_parse(buf, at, len, &m) || !in_range(&m, exception, gr)) {
        return;
    }
    next = *agr;
    if (m.type == URDOS_UI_MODIFY_RESTORE) {
        /* The system configuration's actions and text; a text given in the modifier is ignored. */
        *agr = *system;
        return;
    }
    if (m.type == URDOS_UI_MODIFY_REPLACE) {
        next.count = 0u;
    }
    if (m.type == URDOS_UI_MODIFY_REMOVE && m.actions_at == 0u) {
        /* "If no Action TLV is provided ... remove all existing actions". */
        next.count = 0u;
    }
    pos = m.actions_at;
    while (m.actions_at != 0u && pos < m.end) {
        uint16_t here = pos;
        urdos_ui_action_tlv a;

        if (urdos_ui_tlv_next(buf, m.end, &pos, &t) != URDOS_UI_TLV_OK) {
            break;
        }
        if (t.tag != URDOS_UI_TAG_ACTION || !urdos_ui_action_parse(buf, here, m.end, &a)) {
            continue;
        }
        if (m.type == URDOS_UI_MODIFY_REMOVE) {
            /* "If the given action(s) to be removed do not exist ... the requested modification shall be ignored". */
            set_remove(&next, a.id);
        } else if (usable(&a)) {
            urdos_ui_action act;

            act.id = a.id;
            act.from = from;
            act.at = here;
            set_add(&next, &act);
        }
    }
    if (m.has_text) {
        /* Clause 7.1.8.3: the text replaced for the range; an empty one removes it. */
        uint16_t tp = m.text_at;

        if (urdos_ui_tlv_next(buf, m.end, &tp, &t) == URDOS_UI_TLV_OK && t.data_len == 0u) {
            next.text_from = URDOS_UI_FROM_NONE;
            next.text_at = 0u;
        } else {
            next.text_from = from;
            next.text_at = m.text_at;
        }
    }
    *agr = next;
}

/* Every modifier TLV of `[at, end)` applied in order; other TLVs between are not modifiers and are skipped. */
static void apply_all(const uint8_t *buf, uint16_t at, uint16_t end, uint8_t from, bool exception, uint8_t gr,
                      const urdos_ui_agr *system, urdos_ui_agr *agr)
{
    urdos_ui_tlv t;

    while (at < end) {
        uint16_t here = at;

        if (urdos_ui_tlv_next(buf, end, &at, &t) != URDOS_UI_TLV_OK) {
            return;
        }
        if (t.tag == URDOS_UI_TAG_TRH_MODIFIER) {
            apply(buf, here, end, from, exception, gr, system, agr);
        }
    }
}

void urdos_ui_trh_evaluate(const uint8_t *system, uint16_t system_len, const uint8_t *page, const urdos_ui_page *pg,
                           const urdos_ui_unit *unit, bool exception, uint8_t gr, urdos_ui_agr *out)
{
    urdos_ui_agr base;
    uint32_t bits;
    uint8_t id;

    memset(&base, 0, sizeof(base));
    /* Table 4.1: the default configuration, its system actions in the order of their IDs. */
    bits = urdos_ui_default_actions(gr, exception);
    for (id = 0u; id <= URDOS_UI_ACTION_RETRY; id++) {
        if ((bits & URDOS_UI_ACTION_BIT(id)) != 0u) {
            base.actions[base.count].id = id;
            base.actions[base.count].from = URDOS_UI_FROM_SYSTEM;
            base.actions[base.count].at = 0xFFFFu;
            base.count = (uint8_t)(base.count + 1u);
        }
    }
    /*
     * Clause 4.3.2: "The proposed default terminal response handler configuration may be modified at personalization stage":
     * the personalised modifiers make the system configuration, which Restore goes back to.
     */
    if (system != NULL && system_len > 0u) {
        urdos_ui_agr def = base;

        apply_all(system, 0u, system_len, URDOS_UI_FROM_SYSTEM, exception, gr, &def, &base);
    }
    *out = base;
    if (pg == NULL) {
        return;
    }
    /* Clause 7.2.1: "1: do not inherit terminal response handler configuration from page but only from default system". */
    if ((unit == NULL || (unit->attributes & URDOS_UI_NU_SYSTEM_TRH_ONLY) == 0u) && pg->modifiers_at != 0u) {
        apply_all(page, pg->modifiers_at, pg->modifiers_end, URDOS_UI_FROM_PAGE, exception, gr, &base, out);
    }
    if (unit != NULL && unit->modifiers_at != 0u) {
        apply_all(page, unit->modifiers_at, unit->modifiers_end, URDOS_UI_FROM_PAGE, exception, gr, &base, out);
    }
}
