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
 * UrdOS: the USAT Interpreter's machine (3GPP TS 31.113 v8.0.0 clauses 4, 7, 8 and 12; TS
 * 31.114 v8.0.0 clauses 5.3.1.2, 5.3.1.3, 5.4.1, 5.6; core/include/urdos/usat_machine.h).
 *
 * The interpreter is a toolkit application of the build (owner URDOS_UI_OWNER): it gets the proactive slot when
 * it is free (`run`) and the end of each command it issued (`on_outcome`). `on_outcome` takes what the TERMINAL
 * RESPONSE carries for the byte code that issued the command (its variables) and leaves the general result for
 * the next turn; `run` does everything else, after the command's commit, one byte code after another until one
 * issues a command, the page waits, or the interpreter is idle again. Its RAM is urdos_ui_session (urdos_ota,
 * taken back with a command that does not hold) and the octets of urdos_ui_octets that the session's lengths
 * make valid: the port's (urdos_ui_attach), and without them the interpreter does not start (urdos_ui_refused).
 */
#include <stddef.h>
#include <string.h>

#include "internal.h"
#include "urdos/cat.h"
#include "urdos/ctlv.h"
#include "urdos/toolkit.h"
#include "urdos/usat_admin.h"
#include "urdos/usat_machine.h"
#include "urdos/usat_plugin.h"
#include "urdos/wipe.h"

/* TS 101 220 v19 Table 7.23: the tags of the objects the interpreter builds and reads; b8 the comprehension required flag. */
#define CR 0x80u
#define TAG_ALPHA 0x05u
#define TAG_TEXT_STRING 0x0Du
#define TAG_ITEM 0x0Fu
#define TAG_ITEM_IDENTIFIER 0x10u
#define TAG_RESPONSE_LENGTH 0x11u
#define TAG_DEFAULT_TEXT 0x17u
/* TS 102 223 v18.3 clause 9.4: the commands the interpreter builds itself. */
#define CMD_DISPLAY_TEXT 0x21u
#define CMD_GET_INPUT 0x23u
#define CMD_SELECT_ITEM 0x24u
/* TS 102 223 v18.3 clause 8.7: the display. */
#define DEVICE_DISPLAY 0x02u
/* TS 102 223 v18.3 clause 8.6, DISPLAY TEXT: bit 1 high priority, bit 8 wait for user to clear. */
#define DT_HIGH 0x01u
#define DT_WAIT_FOR_USER 0x80u
/* TS 102 223 v18.3 clause 8.15: the Data coding scheme of a Text string, '00' packed, '04' unpacked, '08' UCS2. */
#define DCS_PACKED 0x00u
#define DCS_UNPACKED 0x04u
#define DCS_UCS2 0x08u
/* TS 102 221 v18.4 Annex A, form 1: an alpha field of UCS2 characters. */
#define ALPHA_UCS2 0x80u
/* Clause 8.7.3: '00' marks a Simple TLV Indicator. */
#define SIMPLE_TLV_INDICATOR 0x00u
/* Room for the objects of a command the interpreter builds: what urdos_proactive_issue can wrap in the 'D0' object. */
#define OBJECTS_MAX 240u
/* Clause 8.7.5.2: the general result for a command the terminal never answered or that was not understood. */
#define GR_NO_ANSWER 0x20u
/* Clause 4.2.3: the two general results after which the wait state goes on. */
#define GR_OK_LAST 0x0Fu
#define GR_NO_RESPONSE 0x12u
#define GR_BACKWARD 0x11u
#define GR_TERMINATED 0x10u

/* What the interpreter's command in the proactive slot is for (urdos_ui_session.await). */
enum {
    AW_NONE = 0,
    AW_CODE,      /* a byte code's command, the byte code at cmd_pc */
    AW_ACTION,    /* a single byte code action's (clause 7.1.8.4.3), the byte code at act_at */
    AW_NOTIFY,    /* the text for user notification of a general result (clause 7.1.8.3) */
    AW_CHOICE,    /* the SELECT ITEM of several actions (clause 7.1.8.4.4) */
    AW_ERROR,     /* the error message of a stop (clause 12.2) */
    AW_WAIT,      /* the wait state's DISPLAY TEXT (clause 4.2.3) */
    AW_PUSH,      /* "ask user to execute received Push page" (TS 31.114 v8.0.0 clause 5.6) */
    AW_PLUGIN     /* a command of the running plug-in (core/src/usat_plugin.c) */
};

/* What the machine's next turn does (urdos_ui_session.pending). */
enum {
    P_NONE = 0,
    P_STEP,       /* the byte code at pc */
    P_HANDLER,    /* the general result `gr` (or the exception) through the terminal response handler */
    P_ACTIONS,    /* the actions of `gr` after its text was shown */
    P_CHOSEN,     /* the action `item` of `gr`'s set, chosen by the user */
    P_ITEM,       /* the item `item` of the Assign and Branch at cmd_pc */
    P_RETRY,      /* the byte code at cmd_pc again (system action '03') */
    P_SENDING,    /* a UIO Pull Request waits for the bearer; then the next byte code or the wait state */
    P_WAITING,    /* the wait state: its DISPLAY TEXT again when no page has come */
    P_STOP,       /* clause 12.2: the error message of `error`, then quit */
    P_QUIT,
    P_PLUGIN      /* the running plug-in's next step (core/src/usat_plugin.c) */
};

/* ---- tables -------------------------------------------------------------------------------------------------------- */

static const struct {
    uint8_t tag;
    uint16_t code;
    uint8_t action;
} error_rows[] = {
#define URDOS_UI_ERROR_ROW(tag, code, action) { tag, code, action },
    URDOS_UI_BYTE_CODE_ERROR_TABLE(URDOS_UI_ERROR_ROW)
#undef URDOS_UI_ERROR_ROW
};

urdos_ui_on_error urdos_ui_on_error_of(uint8_t tag, uint16_t code)
{
    size_t i;

    for (i = 0u; i < sizeof(error_rows) / sizeof(error_rows[0]); i++) {
        if (error_rows[i].tag == (tag & URDOS_UI_TAG_MASK) && error_rows[i].code == code) {
            return (urdos_ui_on_error)error_rows[i].action;
        }
    }
    return code == URDOS_UI_ERR_NO_ERROR ? URDOS_UI_ON_CONTINUE : URDOS_UI_ON_STOP;
}

static const struct {
    uint8_t value;
    urdos_ui_behaviour b;
} behaviour_rows[] = {
#define URDOS_UI_BEHAVIOUR_ROW(value, gr_variable, stop_temporary, stop_fatal, handler) { value, { gr_variable, stop_temporary, stop_fatal, handler } },
    URDOS_UI_BEHAVIOUR_TABLE(URDOS_UI_BEHAVIOUR_ROW)
#undef URDOS_UI_BEHAVIOUR_ROW
};

urdos_ui_behaviour urdos_ui_behaviour_of(uint8_t value)
{
    return behaviour_rows[value & 0x03u].b;
}

static const struct {
    bool iv2;
    bool iv;
    bool ref;
    uint8_t kind;
} assign_rows[] = {
#define URDOS_UI_ASSIGN_ROW(iv2, iv, ref, kind) { iv2, iv, ref, kind },
    URDOS_UI_ASSIGN_TABLE(URDOS_UI_ASSIGN_ROW)
#undef URDOS_UI_ASSIGN_ROW
};

urdos_ui_ab_case urdos_ui_ab_case_of(bool inline_value_2, bool inline_value, bool page_reference)
{
    size_t i;

    for (i = 0u; i < sizeof(assign_rows) / sizeof(assign_rows[0]); i++) {
        if (assign_rows[i].iv2 == inline_value_2 && assign_rows[i].iv == inline_value && assign_rows[i].ref == page_reference) {
            return (urdos_ui_ab_case)assign_rows[i].kind;
        }
    }
    return URDOS_UI_AB_NOT_VALID;
}

/* ---- the page and its parts ---------------------------------------------------------------------------------------- */

#define PAGE (card->ota_octets.ui->ui_page)
#define UI (card->ota.ui)

static bool page_now(const urdos_card *card, urdos_ui_page *pg)
{
    return card->ota.ui.page_len > 0u && urdos_ui_page_parse(card->ota_octets.ui->ui_page, card->ota.ui.page_len, pg);
}

static bool unit_now(const urdos_card *card, const urdos_ui_page *pg, urdos_ui_unit *unit)
{
    return urdos_ui_unit_parse(card->ota_octets.ui->ui_page, pg, card->ota.ui.unit_at, unit);
}

/* The TLV at `at` of the page; false at the end or at octets that are no TLV. */
static bool tlv_at(const urdos_card *card, uint16_t at, uint16_t end, urdos_ui_tlv *t)
{
    uint16_t pos = at;

    return urdos_ui_tlv_next(card->ota_octets.ui->ui_page, end, &pos, t) == URDOS_UI_TLV_OK;
}

/* ---- leaving and stopping ------------------------------------------------------------------------------------------ */

void urdos_ui_machine_quit(urdos_card *card)
{
    /* Clause 6.1.3.3: what the page does not keep is deleted after it is processed. */
    if (UI.page_len > 0u) {
        urdos_ui_temp_leave(card);
    }
    urdos_wipe(PAGE, sizeof(PAGE));
    UI.page_len = 0u;
    /* A plug-in that ran in it: its PIN entries go, and a verified PIN with them (TS 31.113 v8.0.0 E.3.2 item 5). */
    urdos_ui_plugin_clear(card);
    UI.await = AW_NONE;
    UI.pending = P_NONE;
    UI.resume = P_NONE;
    UI.waiting = false;
    UI.waits = 0u;
    UI.wait_text_at = 0u;
    UI.target_len = 0u;
    UI.submit_len = 0u;
    if (UI.state != URDOS_UI_STATE_ADMINISTRATION) {
        UI.state = URDOS_UI_STATE_IDLE;
    }
}

static void stop(urdos_card *card, uint16_t code)
{
    UI.error = code;
    UI.pending = P_STOP;
}

/* ---- the proactive commands the interpreter builds ----------------------------------------------------------------- */

static bool issue(urdos_card *card, uint8_t await, uint8_t type, uint8_t qualifier, uint8_t destination, const uint8_t *objects,
                  uint16_t len)
{
    /*
     * A223: only a command the TERMINAL PROFILE offers (TS 102 223 v18.3 clause 5.2; urdos/cat.h
     * URDOS_CAT_COMMAND_PROFILE). One it does not "could not be delivered to UE" (TS 31.113 v8.0.0 clause 8.7, '6F09').
     */
    if (!urdos_toolkit_offers_command(card, type)
        || !urdos_proactive_issue(card, URDOS_UI_OWNER, type, qualifier, destination, objects, len)) {
        return false;
    }
    UI.await = await;
    return true;
}

/* The Data coding scheme of a Text string for a variable type (TS 102 223 v18.3 clause 8.15; binary goes as unpacked). */
static uint8_t dcs_of(uint8_t type)
{
    switch (type) {
    case URDOS_UI_TYPE_SMS_PACKED:
        return DCS_PACKED;
    case URDOS_UI_TYPE_UCS2:
        return DCS_UCS2;
    default:
        return DCS_UNPACKED;
    }
}

/* The variable type of a Data coding scheme the terminal answered with; "unknown" for any other. */
static uint8_t type_of_dcs(uint8_t dcs)
{
    switch (dcs) {
    case DCS_PACKED:
        return URDOS_UI_TYPE_SMS_PACKED;
    case DCS_UNPACKED:
        return URDOS_UI_TYPE_SMS_DEFAULT;
    case DCS_UCS2:
        return URDOS_UI_TYPE_UCS2;
    default:
        return URDOS_UI_TYPE_UNKNOWN;
    }
}

/* A Text string object of `text` in the coding of `type`. */
static bool put_text(uint8_t *objects, uint16_t *at, uint8_t tag, uint8_t type, const uint8_t *text, uint16_t len)
{
    uint8_t v[OBJECTS_MAX];

    if (len + 1u > sizeof(v)) {
        return false;
    }
    v[0] = dcs_of(type);
    if (len > 0u) {
        memcpy(&v[1], text, len);
    }
    return urdos_ctlv_put(objects, OBJECTS_MAX, at, tag, v, (uint16_t)(len + 1u));
}

/* An alpha identifier or an item's text: unpacked SMS default as it is, UCS2 in TS 102 221 v18.4 Annex A's '80' form. */
static uint16_t alpha_of(uint8_t type, const uint8_t *text, uint16_t len, uint8_t *out, uint16_t cap)
{
    uint16_t n = 0u;

    if (type == URDOS_UI_TYPE_UCS2) {
        if (cap < 1u) {
            return 0xFFFFu;
        }
        out[n++] = ALPHA_UCS2;
    }
    if ((uint32_t)n + len > cap) {
        return 0xFFFFu;
    }
    if (len > 0u) {
        memcpy(&out[n], text, len);
    }
    return (uint16_t)(n + len);
}

/* An Inline Value TLV at `at` of `buf` rendered (method 1, clause 7.5) into `text`; its error code. */
static uint16_t render_inline(urdos_card *card, const uint8_t *buf, uint16_t at, uint16_t end, uint8_t *text, uint16_t cap,
                              uint16_t *len, uint8_t *type)
{
    urdos_ui_tlv t;
    uint16_t pos = at;
    /* A copy: rendering may load an item into ui_item, where `buf` may lie. */
    uint8_t copy[OBJECTS_MAX];

    if (urdos_ui_tlv_next(buf, end, &pos, &t) != URDOS_UI_TLV_OK
        || (t.tag != URDOS_UI_TAG_INLINE_VALUE && t.tag != URDOS_UI_TAG_INLINE_VALUE_2) || t.octets > sizeof(copy)) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    memcpy(copy, &buf[at], t.octets);
    pos = 0u;
    (void)urdos_ui_tlv_next(copy, t.octets, &pos, &t);
    return urdos_ui_inline_value(card, &t, text, cap, len, type);
}

/* A DISPLAY TEXT of a text the interpreter shows (clauses 4.2.3, 7.1.8.3, 12.2; TS 31.114 v8.0.0 clause 5.6). */
static bool display(urdos_card *card, uint8_t await, uint8_t qualifier, uint8_t type, const uint8_t *text, uint16_t len)
{
    uint8_t objects[OBJECTS_MAX];
    uint16_t at = 0u;

    return put_text(objects, &at, CR | TAG_TEXT_STRING, type, text, len)
           && issue(card, await, CMD_DISPLAY_TEXT, qualifier, DEVICE_DISPLAY, objects, at);
}

/* A personalised text of the item '7036' (an Inline Value TLV), rendered; false when there is none. */
static bool stored_text(urdos_card *card, uint8_t kind, const uint8_t *key, uint8_t key_len, uint8_t *text, uint16_t cap, uint16_t *len,
                        uint8_t *type)
{
    uint8_t *buf;
    uint16_t n;
    urdos_ui_record r;
    uint8_t copy[OBJECTS_MAX];
    uint16_t value_len;

    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &n) || !urdos_ui_record_find(buf, n, kind, key, key_len, &r)
        || r.value_len > sizeof(copy)) {
        return false;
    }
    value_len = r.value_len;
    memcpy(copy, &buf[r.value_at], value_len);
    return render_inline(card, copy, 0u, value_len, text, cap, len, type) == URDOS_UI_ERR_NO_ERROR;
}

bool urdos_ui_stored_text(urdos_card *card, uint8_t kind, const uint8_t *key, uint8_t key_len, uint8_t *text, uint16_t cap, uint16_t *len,
                          uint8_t *type)
{
    return stored_text(card, kind, key, key_len, text, cap, len, type);
}

/* ---- navigation ---------------------------------------------------------------------------------------------------- */

/* The current navigation unit's anchor reference (clause 7.3: the page's identification, "#", the anchor). */
static uint16_t current_ref(const urdos_card *card, const urdos_ui_page *pg, const urdos_ui_unit *unit, uint8_t *out, uint16_t cap)
{
    uint32_t n = (uint32_t)pg->id_len + 1u + unit->anchor_len;

    if (!unit->has_anchor || unit->anchor_len == 0u || n > cap) {
        return 0u;
    }
    memcpy(out, &card->ota_octets.ui->ui_page[pg->id_at], pg->id_len);
    out[pg->id_len] = URDOS_UI_ANCHOR_SEPARATOR;
    memcpy(&out[pg->id_len + 1u], &card->ota_octets.ui->ui_page[unit->anchor_at], unit->anchor_len);
    return (uint16_t)n;
}

/*
 * Clause 4.6: the navigation unit just rendered goes on top of the history list when another is rendered, unless its
 * DoNotHistorize attribute is set or it has no anchor name.
 */
static void historize(urdos_card *card)
{
    urdos_ui_page pg;
    urdos_ui_unit unit;
    uint8_t ref[URDOS_UI_HISTORY_REF];
    uint16_t n;

    if (!page_now(card, &pg) || !unit_now(card, &pg, &unit) || (unit.attributes & URDOS_UI_NU_DO_NOT_HISTORIZE) != 0u) {
        return;
    }
    n = current_ref(card, &pg, &unit, ref, sizeof(ref));
    if (n > 0u) {
        (void)urdos_ui_history_push(&UI.history, &card->ota_octets.ui->ui_history, ref, n, card->ota_octets.ui->ui_submit, UI.submit_len);
    }
}

/* The unit entered (clause 7.2.1: ResetVar), its byte codes next. */
static void enter_unit(urdos_card *card, const urdos_ui_unit *unit)
{
    UI.unit_at = unit->at;
    UI.pc = unit->codes_at;
    if ((unit->attributes & URDOS_UI_NU_RESET_VAR) != 0u) {
        urdos_ui_temp_clear(card);
    }
    UI.pending = P_STEP;
}

/*
 * A page of the store (core/src/usat_admin.c install_page's record: the access attribute, a link flag and the TAR's low
 * octet, the Page UI-TLV) as the current page: the one before left (clause 6.1.3.1), the configuration its link names the
 * current one (TS 31.114 v8.0.0 clause 5.3.1.2). A page whose access attribute is 0 "may be accessed by internal resources
 * only" (TS 31.114 v8.0.0 clause 6.1.2.1.2): from a page that came from outside it is "Security problem".
 */
#define STORED_HEAD 3u
static uint16_t load_stored(urdos_card *card, const uint8_t *id, uint16_t id_len, bool from_page)
{
    uint8_t *buf;
    uint16_t n;
    urdos_ui_record r;
    urdos_ui_page pg;
    uint16_t value_at;
    uint16_t value_len;

    if (id_len == 0u || id_len > 0xFFu || !urdos_ui_item_load(card, URDOS_UI_ITEM_PAGES, &buf, &n)
        || !urdos_ui_record_find(buf, n, URDOS_UI_REC_PAGE, id, (uint8_t)id_len, &r) || r.value_len < STORED_HEAD + 2u
        || r.value_len - STORED_HEAD > URDOS_UI_PAGE_MAX
        || !urdos_ui_page_parse(&buf[r.value_at + STORED_HEAD], (uint16_t)(r.value_len - STORED_HEAD), &pg)) {
        return URDOS_UI_ERR_JUMP_TO_UNDEFINED;
    }
    if (from_page && !UI.resident && (buf[r.value_at] & 0x01u) == 0u) {
        return URDOS_UI_ERR_SECURITY_PROBLEM;
    }
    value_at = r.value_at;
    value_len = r.value_len;
    if (UI.page_len > 0u) {
        urdos_ui_temp_leave(card);
    }
    urdos_wipe(PAGE, sizeof(PAGE));
    memcpy(PAGE, &buf[value_at + STORED_HEAD], pg.octets);
    UI.page_len = pg.octets;
    (void)value_len;
    if (buf[value_at + 1u] == 1u) {
        UI.current = true;
        UI.current_tar = buf[value_at + 2u];
    }
    /* Its link's lists; without a link the current configuration's, when there is one (clause 5.3.1.2). */
    UI.filter_set = UI.current;
    UI.filter_tar = UI.current_tar;
    urdos_ui_temp_enter(card);
    UI.submit_len = 0u;
    UI.resident = true;
    UI.state = URDOS_UI_STATE_RESIDENT_PAGES;
    return URDOS_UI_ERR_NO_ERROR;
}

/*
 * The navigation to an anchor reference name (clauses 7.3, 7.9.1): a unit of the current page, or of a page of the store.
 * '6F02' "Jump to undefined" when there is none (clause 7.9).
 */
static uint16_t go_to(urdos_card *card, const uint8_t *name, uint16_t len, bool history)
{
    urdos_ui_anchor_ref ref;
    urdos_ui_page pg;
    urdos_ui_unit unit;
    uint8_t copy[URDOS_UI_HISTORY_REF + URDOS_UI_PAGE_MAX / 8u];

    if (len > sizeof(copy) || !urdos_ui_anchor_ref_parse(name, len, &ref)) {
        return URDOS_UI_ERR_JUMP_TO_UNDEFINED;
    }
    /* The name may lie in the page about to be replaced. */
    memcpy(copy, name, len);
    (void)urdos_ui_anchor_ref_parse(copy, len, &ref);
    if (!page_now(card, &pg)) {
        return URDOS_UI_ERR_JUMP_TO_UNDEFINED;
    }
    if (ref.page_len == 0u || (ref.page_len == pg.id_len && memcmp(ref.page, &PAGE[pg.id_at], pg.id_len) == 0)) {
        if (!urdos_ui_unit_find(PAGE, &pg, ref.anchor, ref.anchor_len, &unit)) {
            return URDOS_UI_ERR_JUMP_TO_UNDEFINED;
        }
        if (history) {
            historize(card);
        }
        enter_unit(card, &unit);
        return URDOS_UI_ERR_NO_ERROR;
    }
    if (history) {
        historize(card);
    }
    {
        uint16_t code = load_stored(card, ref.page, ref.page_len, true);

        if (code != URDOS_UI_ERR_NO_ERROR) {
            return code;
        }
    }
    if (!page_now(card, &pg) || !urdos_ui_unit_find(PAGE, &pg, ref.anchor, ref.anchor_len, &unit)) {
        return URDOS_UI_ERR_JUMP_TO_UNDEFINED;
    }
    enter_unit(card, &unit);
    return URDOS_UI_ERR_NO_ERROR;
}

static uint16_t submit(urdos_card *card, const uint8_t *config, uint16_t config_len, const uint8_t *target, uint16_t target_len);

/*
 * A Page Reference TLV at `at` (clause 7.9): an Anchor Reference, a Variable Identifier List naming a variable that holds one
 * (the first ID only), or a Submit Configuration; the first of these in the order of 7.9.
 */
static uint16_t page_reference(urdos_card *card, uint16_t at, uint16_t end)
{
    urdos_ui_tlv ref;
    urdos_ui_tlv t;
    uint16_t pos;
    uint16_t ref_end;
    bool anchor = false;
    bool list = false;
    bool conf = false;
    uint16_t anchor_at = 0u;
    uint16_t list_at = 0u;
    uint16_t conf_at = 0u;

    if (!tlv_at(card, at, end, &ref) || ref.tag != URDOS_UI_TAG_PAGE_REFERENCE) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    pos = (uint16_t)(ref.data - PAGE);
    ref_end = (uint16_t)(pos + ref.data_len);
    while (pos < ref_end) {
        uint16_t here = pos;

        if (urdos_ui_tlv_next(PAGE, ref_end, &pos, &t) != URDOS_UI_TLV_OK) {
            return URDOS_UI_ERR_SYNTAX_ERROR;
        }
        if (t.tag == URDOS_UI_TAG_ANCHOR_REFERENCE && !anchor) {
            anchor = true;
            anchor_at = here;
        } else if (t.tag == URDOS_UI_TAG_VARIABLE_IDENTIFIER_LIST && !list) {
            list = true;
            list_at = here;
        } else if (t.tag == URDOS_UI_TAG_SUBMIT_CONFIGURATION && !conf) {
            conf = true;
            conf_at = here;
        }
    }
    if (anchor) {
        (void)tlv_at(card, anchor_at, ref_end, &t);
        return go_to(card, t.data, t.data_len, true);
    }
    if (list) {
        uint8_t name[URDOS_UI_HISTORY_REF + URDOS_UI_PAGE_MAX / 8u];
        urdos_ui_value v;
        uint16_t code;

        (void)tlv_at(card, list_at, ref_end, &t);
        if (t.data_len < 1u) {
            return URDOS_UI_ERR_SYNTAX_ERROR;
        }
        code = urdos_ui_var_get(card, t.data[0], name, sizeof(name), &v);
        if (code != URDOS_UI_ERR_NO_ERROR) {
            return code == URDOS_UI_ERR_MEMORY_MANAGEMENT ? URDOS_UI_ERR_JUMP_TO_UNDEFINED : code;
        }
        return go_to(card, v.value, v.len, true);
    }
    if (conf) {
        (void)tlv_at(card, conf_at, ref_end, &t);
        return submit(card, &PAGE[conf_at], t.octets, NULL, 0u);
    }
    return URDOS_UI_ERR_SYNTAX_ERROR;
}

/* ---- the outgoing data: Submit and the UIO Pull Request (clauses 4.2.2, 4.2.3, 7.9.3, 7.10; TS 31.114 v8.0.0 5.4.1) --- */

static bool box_put(uint8_t *box, uint16_t *n, uint8_t tag, const uint8_t *v, uint16_t len)
{
    return urdos_ui_tlv_put(box, URDOS_UI_OUTBOX_MAX, n, tag, NULL, 0u, v, len);
}

/*
 * The UIO Pull Request of a Submit Configuration (its TLV whole in `config`): the Submit TLV (clause 7.10) of the Submit Data
 * made by method 2 and the page's identification when SendReferer is set, the RequestID unless ProcessingBehaviour says
 * post (TS 31.114 v8.0.0 clause 5.4.1.2), the Gateway Address and the Additional Information when the Current Gateway Address
 * changes (5.4.1.3, 5.4.1.4), in the outbox under the current configuration. '6F0B' when it cannot be sent: no current
 * configuration (clause 5.3.1.2, 5.8), a UIO message still waiting, more than the outbox takes.
 */
static uint16_t submit(urdos_card *card, const uint8_t *config, uint16_t config_len, const uint8_t *target, uint16_t target_len)
{
    urdos_ui_tlv conf;
    urdos_ui_tlv t;
    urdos_ui_page pg;
    uint8_t copy[URDOS_UI_HISTORY_SUBMIT + 128u];
    uint8_t body[URDOS_UI_OUTBOX_MAX];
    uint8_t inner[URDOS_UI_OUTBOX_MAX];
    uint8_t data[URDOS_UI_OUTBOX_MAX];
    uint16_t pos = 0u;
    uint16_t end;
    uint16_t n = 0u;
    uint16_t in = 0u;
    uint16_t data_len = 0u;
    uint16_t code;
    bool post;
    bool have_data = false;
    bool have_gateway = false;
    uint16_t gateway_at = 0u;
    uint16_t wait_at = 0u;
    bool have_page = page_now(card, &pg);

    if (config_len > sizeof(copy)) {
        return URDOS_UI_ERR_TRANSMISSION_ERROR;
    }
    memcpy(copy, config, config_len);
    if (urdos_ui_tlv_next(copy, config_len, &pos, &conf) != URDOS_UI_TLV_OK || conf.tag != URDOS_UI_TAG_SUBMIT_CONFIGURATION) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    post = (conf.attributes & 0x02u) != 0u;
    pos = (uint16_t)(conf.data - copy);
    end = (uint16_t)(pos + conf.data_len);
    /* Clause 7.9.3: the Submit Data (M), then the Inline Value of the wait text (O), then the Gateway Address (O). */
    while (pos < end) {
        uint16_t here = pos;

        if (urdos_ui_tlv_next(copy, end, &pos, &t) != URDOS_UI_TLV_OK) {
            return URDOS_UI_ERR_SYNTAX_ERROR;
        }
        if (t.tag == URDOS_UI_TAG_SUBMIT_DATA && !have_data) {
            have_data = true;
            code = urdos_ui_substitute(card, t.data, t.data_len, true, URDOS_UI_TYPE_UNKNOWN, data, sizeof(data), &data_len);
            if (code != URDOS_UI_ERR_NO_ERROR) {
                return code;
            }
        } else if (t.tag == URDOS_UI_TAG_INLINE_VALUE && have_data && wait_at == 0u) {
            wait_at = here;
        } else if (t.tag == URDOS_UI_TAG_GATEWAY_ADDRESS && have_data && !have_gateway) {
            have_gateway = true;
            gateway_at = here;
        }
    }
    if (!have_data) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    if (!UI.current || UI.outbox_len != 0u) {
        return URDOS_UI_ERR_TRANSMISSION_ERROR;
    }
    /* The Submit TLV: the Submit Data, then the Page Identification when SendReferer (b1) is set (clause 7.10.2). */
    if (!urdos_ui_tlv_put(inner, sizeof(inner), &in, URDOS_UI_TAG_SUBMIT_DATA, NULL, 0u, data, data_len)
        || ((conf.attributes & 0x01u) != 0u && have_page
            && !urdos_ui_tlv_put(inner, sizeof(inner), &in, URDOS_UI_TAG_PAGE_IDENTIFICATION, NULL, 0u, &PAGE[pg.id_at], pg.id_len))
        || !box_put(body, &n, URDOS_UI_TAG_SUBMIT, inner, in)) {
        return URDOS_UI_ERR_TRANSMISSION_ERROR;
    }
    if (!post) {
        /* Clause 4.2.3: "incrementing the RequestID value ... the RequestID value shall start at 0 again". */
        uint8_t id = (uint8_t)(UI.request_id + 1u);

        if (!box_put(body, &n, URDOS_UI_TLV_REQUEST_ID, &id, 1u)) {
            return URDOS_UI_ERR_TRANSMISSION_ERROR;
        }
        UI.request_id = id;
    }
    if (have_gateway) {
        urdos_ui_tlv g;
        uint16_t gp = gateway_at;

        (void)urdos_ui_tlv_next(copy, end, &gp, &g);
        /* Table 5.4: sent only when it differs from the Current Gateway Address, which it then becomes. */
        if (!UI.gateway_set || UI.gateway_len != g.data_len || memcmp(card->ota_octets.ui->ui_gateway, g.data, g.data_len) != 0) {
            static const uint8_t additional_ids[5] = { 0x01u, 0x02u, 0x08u, 0x09u, 0x0Bu };

            if (!urdos_ui_tlv_put(body, sizeof(body), &n, URDOS_UI_TAG_GATEWAY_ADDRESS, NULL, 0u, g.data, g.data_len)) {
                return URDOS_UI_ERR_TRANSMISSION_ERROR;
            }
            /*
             * Clause 5.4.1.4: with SendAdditionalInformation (b1), the variables '01', '02', '08', '09', '0B' in
             * this order. A225: "see 31.113 [3]" read as TS 31.113 ([3] is TS 23.048), and its "'02' USAT
             * Interpreter profile" as that document's '02', the USAT Command Filter of the page's configuration.
             */
            if ((g.attributes & 0x01u) != 0u) {
                uint8_t list[URDOS_UI_OUTBOX_MAX];
                uint16_t l = 0u;
                size_t i;

                for (i = 0u; i < sizeof(additional_ids); i++) {
                    uint8_t v[64];
                    urdos_ui_value val;
                    uint8_t len_octets[3];
                    uint8_t k;

                    if (urdos_ui_var_get(card, additional_ids[i], v, sizeof(v), &val) != URDOS_UI_ERR_NO_ERROR) {
                        val.len = 0u;
                        val.value = v;
                    }
                    k = urdos_ui_length_put(val.len, len_octets);
                    if ((uint32_t)l + 1u + k + val.len > sizeof(list)) {
                        return URDOS_UI_ERR_TRANSMISSION_ERROR;
                    }
                    list[l++] = additional_ids[i];
                    memcpy(&list[l], len_octets, k);
                    l = (uint16_t)(l + k);
                    memcpy(&list[l], val.value, val.len);
                    l = (uint16_t)(l + val.len);
                }
                if (!box_put(body, &n, URDOS_UI_TLV_ADDITIONAL_INFORMATION, list, l)) {
                    return URDOS_UI_ERR_TRANSMISSION_ERROR;
                }
            }
            if (g.data_len <= URDOS_UI_GATEWAY_MAX) {
                memcpy(card->ota_octets.ui->ui_gateway, g.data, g.data_len);
                UI.gateway_len = (uint8_t)g.data_len;
                UI.gateway_set = true;
            } else {
                UI.gateway_set = false;
            }
        }
    }
    /*
     * The UIO BER-TLV 'C0' (TS 31.114 v8.0.0 clause 5.4.1) by hand: its tag is a BER-TLV tag, not a UI-TLV of TS 31.113
     * clause 5, whose b8 would be the attribute flag.
     */
    {
        uint8_t head[3];
        uint8_t k = urdos_ui_length_put(n, head);

        if ((uint32_t)1u + k + n > URDOS_UI_OUTBOX_MAX) {
            return URDOS_UI_ERR_TRANSMISSION_ERROR;
        }
        card->ota_octets.ui->ui_outbox[0] = URDOS_UI_MSG_UIO_PULL_REQUEST;
        memcpy(&card->ota_octets.ui->ui_outbox[1], head, k);
        memcpy(&card->ota_octets.ui->ui_outbox[1u + k], body, n);
        in = (uint16_t)(1u + k + n);
    }
    UI.outbox_tag = URDOS_UI_MSG_UIO_PULL_REQUEST;
    UI.outbox_tar = UI.current_tar;
    UI.outbox_len = in;
    UI.sent = URDOS_UI_SENT_NONE;
    /* Clause 4.6: the Submit TLV that fetches the page, for "go back" to it. */
    UI.submit_len = 0u;
    if (config_len <= URDOS_UI_HISTORY_SUBMIT) {
        memcpy(card->ota_octets.ui->ui_submit, copy, config_len);
        UI.submit_len = (uint8_t)config_len;
    }
    UI.target_len = 0u;
    if (target != NULL && target_len > 0u && target_len <= URDOS_UI_HISTORY_REF) {
        memcpy(card->ota_octets.ui->ui_target, target, target_len);
        UI.target_len = (uint8_t)target_len;
    }
    /* The wait text is the current page's TLV when the configuration lies in it; else the default (clause 7.9.3.3). */
    UI.wait_text_at = 0u;
    if (wait_at != 0u && config >= PAGE && config < PAGE + URDOS_UI_PAGE_MAX) {
        UI.wait_text_at = (uint16_t)((config - PAGE) + wait_at);
    }
    UI.waiting = !post;
    UI.pending = P_SENDING;
    return URDOS_UI_ERR_NO_ERROR;
}

/* ---- the terminal response handler (clauses 4.3, 7.1.8) ------------------------------------------------------------ */

/* The system configuration's personalised modifiers (clause 4.3.2), into `out`; 0 when none. */
static uint16_t system_modifiers(urdos_card *card, uint8_t *out, uint16_t cap)
{
    uint8_t *buf;
    uint16_t n;
    urdos_ui_record r;

    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &n) || !urdos_ui_record_find(buf, n, URDOS_UI_REC_SYSTEM_TRH, NULL, 0u, &r)
        || r.value_len > cap) {
        return 0u;
    }
    memcpy(out, &buf[r.value_at], r.value_len);
    return r.value_len;
}

static void agr_of(urdos_card *card, uint8_t *sys, uint16_t *sys_len, urdos_ui_agr *agr)
{
    urdos_ui_page pg;
    urdos_ui_unit unit;
    bool page = page_now(card, &pg);
    bool have_unit = page && unit_now(card, &pg, &unit);

    *sys_len = system_modifiers(card, sys, URDOS_UI_DATA_MOST);
    urdos_ui_trh_evaluate(sys, *sys_len, PAGE, page ? &pg : NULL, have_unit ? &unit : NULL, UI.gr_exception, UI.gr, agr);
}

/* The text of an action for the SELECT ITEM of several (clause 7.1.8.4.4): its description, or the system action's text. */
static uint16_t action_text(urdos_card *card, const uint8_t *sys, const urdos_ui_action *a, uint8_t *text, uint16_t cap, uint8_t *type)
{
    urdos_ui_action_tlv t;
    const uint8_t *buf = (a->from == URDOS_UI_FROM_PAGE) ? PAGE : sys;
    uint16_t len = 0u;

    if (a->at != 0xFFFFu && buf != NULL && urdos_ui_action_parse(buf, a->at, (a->from == URDOS_UI_FROM_PAGE) ? URDOS_UI_PAGE_MAX : URDOS_UI_DATA_MOST, &t)
        && t.has_description
        && render_inline(card, buf, t.description_at, (a->from == URDOS_UI_FROM_PAGE) ? URDOS_UI_PAGE_MAX : URDOS_UI_DATA_MOST, text, cap,
                         &len, type) == URDOS_UI_ERR_NO_ERROR) {
        return len;
    }
    /* Clause 4.3.2: "For each of the system actions a text shall be assigned ... provided by personalisation". */
    if (stored_text(card, URDOS_UI_REC_ACTION_TEXT, &a->id, 1u, text, cap, &len, type)) {
        return len;
    }
    /* Without one: the action ID in digits, so that the items differ. */
    *type = URDOS_UI_TYPE_SMS_DEFAULT;
    text[0] = (uint8_t)('0' + (a->id >> 4) % 10u);
    text[1] = (uint8_t)('0' + (a->id & 0x0Fu) % 10u);
    return 2u;
}

static void perform(urdos_card *card, const uint8_t *sys, const urdos_ui_action *a);

/* The actions of `gr` (clause 4.3.1.2): none, the 'FF 00' exception; one, done; more, a SELECT ITEM of their texts. */
static void act(urdos_card *card)
{
    uint8_t sys[URDOS_UI_DATA_MOST];
    uint16_t sys_len;
    urdos_ui_agr agr;
    uint8_t objects[OBJECTS_MAX];
    uint16_t at = 0u;
    uint8_t i;

    agr_of(card, sys, &sys_len, &agr);
    if (agr.count == 0u) {
        /* "After the execution of a USAT command, there is no action (a) in AGR": 'FF 00'; none there either: quit. */
        if (UI.gr_exception) {
            UI.pending = P_QUIT;
            return;
        }
        UI.gr = URDOS_UI_EXCEPTION_NO_MATCHING_GRR;
        UI.gr_exception = true;
        UI.pending = P_HANDLER;
        return;
    }
    if (agr.count == 1u) {
        perform(card, sys, &agr.actions[0]);
        return;
    }
    /* Clause 7.1.8.4.4: SELECT ITEM, qualifier '03', no alpha identifier, the actions' texts as items in their order. */
    for (i = 0u; i < agr.count; i++) {
        uint8_t text[OBJECTS_MAX];
        uint8_t item[OBJECTS_MAX];
        uint8_t type = URDOS_UI_TYPE_SMS_DEFAULT;
        uint16_t len = action_text(card, sys, &agr.actions[i], text, sizeof(text) - 1u, &type);
        uint16_t alen = alpha_of(type, text, len, &item[1], (uint16_t)(sizeof(item) - 1u));

        item[0] = (uint8_t)(i + 1u);
        if (alen == 0xFFFFu || !urdos_ctlv_put(objects, sizeof(objects), &at, CR | TAG_ITEM, item, (uint16_t)(alen + 1u))) {
            stop(card, URDOS_UI_ERR_USAT_COMMAND_FAILED);
            return;
        }
    }
    if (!issue(card, AW_CHOICE, CMD_SELECT_ITEM, 0x03u, URDOS_CAT_DEVICE_TERMINAL, objects, at)) {
        stop(card, URDOS_UI_ERR_USAT_COMMAND_FAILED);
        return;
    }
    UI.state = URDOS_UI_STATE_TRH;
    UI.pending = P_NONE;
}

/* The general result through the handler: its text for user notification first when it has one (clause 7.1.8.3). */
static void handle(urdos_card *card)
{
    uint8_t sys[URDOS_UI_DATA_MOST];
    uint16_t sys_len;
    urdos_ui_agr agr;
    uint8_t text[OBJECTS_MAX];
    uint16_t len = 0u;
    uint8_t type = URDOS_UI_TYPE_SMS_DEFAULT;

    agr_of(card, sys, &sys_len, &agr);
    if (agr.text_from != URDOS_UI_FROM_NONE
        && render_inline(card, (agr.text_from == URDOS_UI_FROM_PAGE) ? PAGE : sys, agr.text_at,
                         (agr.text_from == URDOS_UI_FROM_PAGE) ? URDOS_UI_PAGE_MAX : sys_len, text, sizeof(text), &len, &type)
               == URDOS_UI_ERR_NO_ERROR) {
        /* "The command qualifier ... shall be '81' ("wait for user to clear message" and "high priority")". */
        if (display(card, AW_NOTIFY, DT_WAIT_FOR_USER | DT_HIGH, type, text, len)) {
            UI.state = URDOS_UI_STATE_TRH;
            UI.pending = P_NONE;
            return;
        }
    }
    act(card);
}

/* The exception 'FF xx' (clause 7.1.8.2) through the handler. */
static void exception(urdos_card *card, uint8_t which)
{
    UI.gr = which;
    UI.gr_exception = true;
    UI.pending = P_HANDLER;
}

static void run_action_code(urdos_card *card, uint16_t at);

/* "go back one entry in history list" (clause 4.6), from system action '02' or the Go Back byte code. */
static void go_back(urdos_card *card)
{
    const urdos_ui_history_entry *e = NULL;
    uint8_t ref[URDOS_UI_HISTORY_REF] = { 0 };
    uint8_t sub[URDOS_UI_HISTORY_SUBMIT] = { 0 };
    uint8_t ref_len;
    uint8_t sub_len;
    uint16_t code;

    if (!urdos_ui_history_back(&UI.history, &card->ota_octets.ui->ui_history, &e)) {
        /* '05' "Jump to undefined", and the exception 'FF 03' of clause 4.6. */
        UI.error = URDOS_UI_ERR_JUMP_TO_UNDEFINED;
        exception(card, URDOS_UI_EXCEPTION_HISTORY_EMPTY);
        return;
    }
    ref_len = e->ref_len;
    memcpy(ref, e->ref, ref_len);
    sub_len = e->submit_len;
    memcpy(sub, e->submit, sub_len);
    code = go_to(card, ref, ref_len, false);
    if (code == URDOS_UI_ERR_NO_ERROR) {
        return;
    }
    /* "If the USAT Interpreter does not find the requested anchor locally ... an outgoing message ... formatted in the same way". */
    if (sub_len > 0u) {
        urdos_ui_anchor_ref r;

        (void)urdos_ui_anchor_ref_parse(ref, ref_len, &r);
        code = submit(card, sub, sub_len, r.anchor, r.anchor_len);
        if (code == URDOS_UI_ERR_NO_ERROR) {
            return;
        }
    }
    UI.error = URDOS_UI_ERR_JUMP_TO_UNDEFINED;
    exception(card, URDOS_UI_EXCEPTION_HISTORY_EMPTY);
}

/* One action of the set (clause 7.1.8.4.3). */
static void perform(urdos_card *card, const uint8_t *sys, const urdos_ui_action *a)
{
    urdos_ui_action_tlv t;
    urdos_ui_tlv p;
    uint16_t code;

    UI.state = (UI.page_len > 0u) ? URDOS_UI_STATE_BYTE_CODE : URDOS_UI_STATE_IDLE;
    switch (a->id) {
    case URDOS_UI_ACTION_PROCESS_NEXT_BYTE_CODE:
        UI.pending = UI.waiting ? P_WAITING : P_STEP;
        return;
    case URDOS_UI_ACTION_QUIT:
        UI.pending = P_QUIT;
        return;
    case URDOS_UI_ACTION_GO_BACK:
        UI.waiting = false;
        go_back(card);
        return;
    case URDOS_UI_ACTION_RETRY:
        UI.pending = P_RETRY;
        return;
    default:
        break;
    }
    (void)sys;
    if (a->from != URDOS_UI_FROM_PAGE || !urdos_ui_action_parse(PAGE, a->at, URDOS_UI_PAGE_MAX, &t) || !t.has_perform
        || !tlv_at(card, t.perform_at, URDOS_UI_PAGE_MAX, &p)) {
        UI.pending = P_QUIT;
        return;
    }
    UI.waiting = false;
    switch (p.tag) {
    case URDOS_UI_TAG_PAGE_REFERENCE:
        code = page_reference(card, t.perform_at, URDOS_UI_PAGE_MAX);
        break;
    case URDOS_UI_TAG_ANCHOR_REFERENCE:
        code = go_to(card, p.data, p.data_len, true);
        break;
    default:
        /* A single byte code (Display Text, Get Input, Set Variable, Execute USAT or Native Command). */
        UI.act_at = t.perform_at;
        run_action_code(card, (uint16_t)(t.attributes & URDOS_UI_ACTION_AGAIN));
        return;
    }
    if (code != URDOS_UI_ERR_NO_ERROR) {
        stop(card, code);
    }
}

/* ---- the byte codes (clause 8) ------------------------------------------------------------------------------------- */

typedef struct {
    uint8_t tag;
    uint16_t at;        /* the byte code's first octet */
    uint16_t end;       /* past it */
    urdos_ui_tlv t;
    bool action;        /* run as a single byte code action (clause 7.1.8.4.3) */
} code_ctx;

/* A byte code's result (clause 12.1), and what follows it (clause 12.2). */
static void done(urdos_card *card, const code_ctx *c, uint16_t code)
{
    UI.error = code;
    switch (urdos_ui_on_error_of(c->tag, code)) {
    case URDOS_UI_ON_CONTINUE:
        if (UI.pending == P_NONE && UI.await == AW_NONE) {
            UI.pending = P_STEP;
        }
        return;
    case URDOS_UI_ON_EXIT:
        return;
    case URDOS_UI_ON_EXCEPTION:
        exception(card, URDOS_UI_EXCEPTION_PLUG_IN_ERROR);
        return;
    default:
        stop(card, code);
        return;
    }
}

/* A Variable Identifier List TLV's IDs at `*at` (clause 7.4): false when the next TLV is no such list. */
static bool id_list(const uint8_t *buf, uint16_t end, uint16_t *at, const uint8_t **ids, uint16_t *count)
{
    urdos_ui_tlv t;

    if (urdos_ui_tlv_next(buf, end, at, &t) != URDOS_UI_TLV_OK || t.tag != URDOS_UI_TAG_VARIABLE_IDENTIFIER_LIST || t.data_len > 64u) {
        return false;
    }
    *ids = t.data;
    *count = t.data_len;
    return true;
}

/* Clause 8.1: Set Variable. */
static uint16_t set_variable(urdos_card *card, const code_ctx *c)
{
    const uint8_t *v = c->t.data;
    uint16_t len = c->t.data_len;
    uint16_t at = 0u;
    unsigned pairs = 0u;
    uint8_t value[URDOS_UI_TEMP_MOST];
    uint16_t code = URDOS_UI_ERR_NO_ERROR;

    while (at < len && code == URDOS_UI_ERR_NO_ERROR) {
        uint8_t dest = v[at++];
        uint16_t here = at;
        urdos_ui_tlv t;
        uint16_t n = 0u;
        uint8_t type = URDOS_UI_TYPE_UNKNOWN;

        if (urdos_ui_tlv_next(v, len, &at, &t) != URDOS_UI_TLV_OK) {
            code = URDOS_UI_ERR_SYNTAX_ERROR;
            break;
        }
        if (t.tag == URDOS_UI_TAG_INLINE_VALUE) {
            code = urdos_ui_inline_value(card, &t, value, sizeof(value), &n, &type);
        } else if (t.tag == URDOS_UI_TAG_VARIABLE_IDENTIFIER_LIST) {
            /* The contents of the listed variables joined; the type the first's when all are of one type, else "unknown". */
            uint16_t i;
            uint16_t pos = here;
            const uint8_t *ids = NULL;
            uint16_t count = 0u;

            if (!id_list(v, len, &pos, &ids, &count)) {
                code = URDOS_UI_ERR_SYNTAX_ERROR;
            }
            for (i = 0u; i < count && code == URDOS_UI_ERR_NO_ERROR; i++) {
                urdos_ui_value one;

                code = urdos_ui_var_get(card, ids[i], &value[n], (uint16_t)(sizeof(value) - n), &one);
                if (code == URDOS_UI_ERR_NO_ERROR) {
                    if (one.value != &value[n] && one.len > 0u) {
                        memmove(&value[n], one.value, one.len);
                    }
                    type = (i == 0u) ? one.type : (type == one.type ? type : URDOS_UI_TYPE_UNKNOWN);
                    n = (uint16_t)(n + one.len);
                }
            }
        } else {
            code = URDOS_UI_ERR_SYNTAX_ERROR;
        }
        if (code == URDOS_UI_ERR_NO_ERROR) {
            code = urdos_ui_var_set(card, dest, type, value, n);
        }
        pairs++;
    }
    urdos_wipe(value, sizeof(value));
    /* "At least one pair ... shall be present". */
    if (code == URDOS_UI_ERR_NO_ERROR && pairs == 0u) {
        code = URDOS_UI_ERR_SYNTAX_ERROR;
    }
    return code;
}

/* Clause 8.3: Extract. */
static uint16_t extract(urdos_card *card, const code_ctx *c)
{
    uint8_t value[URDOS_UI_TEMP_MOST];
    urdos_ui_value v;
    uint16_t code;
    uint16_t count = 0u;
    const uint8_t *d = c->t.data;

    if (c->t.data_len != 4u) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    code = urdos_ui_var_get(card, d[1], value, sizeof(value), &v);
    if (code != URDOS_UI_ERR_NO_ERROR) {
        return code;
    }
    /* "Zero based start index in the byte array": an index at or past the end is "Index out of range". */
    if (d[2] >= v.len) {
        return URDOS_UI_ERR_OUT_OF_RANGE;
    }
    count = (uint16_t)(v.len - d[2]);
    if (d[3] != 0u && d[3] < count) {
        count = d[3];
    }
    if (v.value != value) {
        memmove(value, v.value, v.len);
    }
    /* The extracted octets keep the source's type: a cast (clause 7.5's "no change of sequence of bytes"). */
    code = urdos_ui_var_set(card, d[0], v.type, &value[d[2]], count);
    urdos_wipe(value, sizeof(value));
    return code;
}

/* Clause 8.9: Get Length, the sum as a BER length in binary. */
static uint16_t get_length(urdos_card *card, const code_ctx *c)
{
    uint8_t scratch[URDOS_UI_TEMP_MOST];
    const uint8_t *ids = NULL;
    uint16_t count = 0u;
    uint16_t at = 1u;
    uint32_t sum = 0u;
    uint8_t out[3];
    uint8_t k;
    uint16_t i;

    if (c->t.data_len < 1u || !id_list(c->t.data, c->t.data_len, &at, &ids, &count)) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    for (i = 0u; i < count; i++) {
        urdos_ui_value v;
        uint16_t code = urdos_ui_var_get(card, ids[i], scratch, sizeof(scratch), &v);

        if (code != URDOS_UI_ERR_NO_ERROR) {
            return code;
        }
        sum += v.len;
    }
    if (sum > URDOS_UI_LENGTH_MAX) {
        return URDOS_UI_ERR_MEMORY_MANAGEMENT;
    }
    k = urdos_ui_length_put((uint16_t)sum, out);
    return urdos_ui_var_set(card, c->t.data[0], URDOS_UI_TYPE_BINARY, out, k);
}

/*
 * Clause 8.10: Get TLV Value. The variables in their order, each a list of COMPREHENSION-TLVs; the first object whose tag
 * equals the one asked for, b8 ignored; none: the variable set empty; a list that does not read: "Syntax error".
 */
static uint16_t get_tlv_value(urdos_card *card, const code_ctx *c)
{
    uint8_t scratch[URDOS_UI_TEMP_MOST];
    const uint8_t *ids = NULL;
    uint16_t count = 0u;
    uint16_t at = 2u;
    uint16_t i;

    if (c->t.data_len < 2u || !id_list(c->t.data, c->t.data_len, &at, &ids, &count)) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    for (i = 0u; i < count; i++) {
        urdos_ui_value v;
        uint16_t pos = 0u;
        urdos_ctlv obj;
        urdos_ctlv_status st;
        uint16_t code = urdos_ui_var_get(card, ids[i], scratch, sizeof(scratch), &v);

        if (code != URDOS_UI_ERR_NO_ERROR) {
            return code;
        }
        while ((st = urdos_ctlv_next(v.value, v.len, &pos, &obj)) == URDOS_CTLV_OK) {
            if (!obj.three_byte && (obj.tag & 0x7Fu) == (c->t.data[1] & 0x7Fu)) {
                return urdos_ui_var_set(card, c->t.data[0], URDOS_UI_TYPE_UNKNOWN, obj.value, obj.len);
            }
        }
        if (st != URDOS_CTLV_END) {
            return URDOS_UI_ERR_SYNTAX_ERROR;
        }
    }
    return urdos_ui_var_set(card, c->t.data[0], URDOS_UI_TYPE_UNKNOWN, scratch, 0u);
}

/* Clause 8.11: Display Text; "High Priority shall always be used". */
static uint16_t display_text(urdos_card *card, const code_ctx *c, uint8_t await)
{
    uint8_t text[OBJECTS_MAX];
    uint16_t len = 0u;
    uint8_t type = URDOS_UI_TYPE_SMS_DEFAULT;
    uint16_t at = (uint16_t)(c->t.data - PAGE);
    uint16_t code = render_inline(card, PAGE, at, c->end, text, sizeof(text), &len, &type);
    /* UserInteraction (b1): 0 "Wait for user to clear message", 1 "Clear message after delay". */
    uint8_t qualifier = (uint8_t)(DT_HIGH | (((c->t.attributes & 0x01u) == 0u) ? DT_WAIT_FOR_USER : 0u));

    if (code != URDOS_UI_ERR_NO_ERROR) {
        return code;
    }
    /* Row A223: a terminal without DISPLAY TEXT (clause 5.2 byte 3 bit 1) cannot be given the text. */
    if (!urdos_toolkit_offers_command(card, CMD_DISPLAY_TEXT)) {
        return URDOS_UI_ERR_USAT_COMMAND_FAILED;
    }
    if (!display(card, await, qualifier, type, text, len)) {
        return URDOS_UI_ERR_MEMORY_MANAGEMENT;
    }
    return URDOS_UI_ERR_NO_ERROR;
}

/* Clause 8.12: Get Input; response length minimum from the attributes, maximum 'FF'; echo, unpacked, no help. */
static uint16_t get_input(urdos_card *card, const code_ctx *c, uint8_t await)
{
    uint8_t objects[OBJECTS_MAX];
    uint8_t text[OBJECTS_MAX];
    uint16_t len = 0u;
    uint16_t at = 0u;
    uint8_t type = URDOS_UI_TYPE_SMS_DEFAULT;
    uint16_t pos;
    uint16_t code;
    uint8_t length[2];
    urdos_ui_tlv t;
    /* b1 requested character set (UCS2), b2 input mode (alphabet), b3-b6 the minimum length. */
    uint8_t qualifier = (uint8_t)((((c->t.attributes & 0x02u) != 0u) ? 0x01u : 0x00u) | (((c->t.attributes & 0x01u) != 0u) ? 0x02u : 0x00u));

    if (c->t.data_len < 1u) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    pos = (uint16_t)((size_t)(c->t.data - PAGE) + 1u);
    code = render_inline(card, PAGE, pos, c->end, text, sizeof(text), &len, &type);
    if (code != URDOS_UI_ERR_NO_ERROR) {
        return code;
    }
    if (!put_text(objects, &at, CR | TAG_TEXT_STRING, type, text, len)) {
        return URDOS_UI_ERR_MEMORY_MANAGEMENT;
    }
    length[0] = (uint8_t)((c->t.attributes >> 2) & 0x0Fu);
    length[1] = 0xFFu;
    if (!urdos_ctlv_put(objects, sizeof(objects), &at, CR | TAG_RESPONSE_LENGTH, length, 2u)) {
        return URDOS_UI_ERR_MEMORY_MANAGEMENT;
    }
    /* The Inline Value 2 of the default text (O). */
    (void)urdos_ui_tlv_next(PAGE, c->end, &pos, &t);
    if (pos < c->end && tlv_at(card, pos, c->end, &t) && t.tag == URDOS_UI_TAG_INLINE_VALUE_2) {
        code = render_inline(card, PAGE, pos, c->end, text, sizeof(text), &len, &type);
        if (code != URDOS_UI_ERR_NO_ERROR) {
            return code;
        }
        if (!put_text(objects, &at, CR | TAG_DEFAULT_TEXT, type, text, len)) {
            return URDOS_UI_ERR_MEMORY_MANAGEMENT;
        }
    }
    /* Row A223: GET INPUT only where clause 5.2 byte 3 bit 3 offers it. */
    if (!urdos_toolkit_offers_command(card, CMD_GET_INPUT)) {
        return URDOS_UI_ERR_USAT_COMMAND_FAILED;
    }
    if (!issue(card, await, CMD_GET_INPUT, qualifier, URDOS_CAT_DEVICE_TERMINAL, objects, at)) {
        return URDOS_UI_ERR_MEMORY_MANAGEMENT;
    }
    return URDOS_UI_ERR_NO_ERROR;
}

/*
 * TS 31.114 v8.0.0 clause 6.1.2.10.3.7's USAT command list of the current configuration: b1 of byte 1 "all commands allowed",
 * else a bit per type of command. A page with no configuration has none to obey. The toolkit runtime's own system
 * commands (TS 102 241 v18.1 clause 6.7.1: SET UP MENU, SET UP EVENT LIST, POLL INTERVAL, POLLING OFF) are never the
 * interpreter's.
 */
/*
 * The configuration whose lists apply: none for a resident page without a link and without a current configuration (no lists
 * to obey); a page from outside without one obeys nothing and is allowed nothing (fail closed).
 */
static int filter_of(urdos_card *card, urdos_ui_config *config)
{
    if (UI.filter_set && urdos_ui_config_get(card, UI.filter_tar, config)) {
        return 1;
    }
    return UI.resident ? 0 : -1;
}

static bool command_allowed(urdos_card *card, uint8_t type)
{
    urdos_ui_config config;
    size_t i;
    int f;

    for (i = 0u; i < urdos_cat_command_row_count; i++) {
        if (type >= urdos_cat_command_rows[i].first && type <= urdos_cat_command_rows[i].last) {
            if (urdos_cat_command_rows[i].use == URDOS_CAT_SYSTEM || type == URDOS_CAT_SET_UP_EVENT_LIST) {
                return false;
            }
        }
    }
    f = filter_of(card, &config);
    if (f <= 0) {
        return f == 0;
    }
    return (config.usat_commands[0] & 0x01u) != 0u || (config.usat_commands[type / 8u] & (1u << (type % 8u))) != 0u;
}

/* TS 31.114 v8.0.0 clause 6.1.2.10.3.8: the byte code list, a bit per tag '40' to '5F'; no configuration, none to obey. */
static bool byte_code_allowed(urdos_card *card, uint8_t tag)
{
    urdos_ui_config config;
    uint8_t n = (uint8_t)(tag - URDOS_UI_TAG_SET_VARIABLE);
    int f = filter_of(card, &config);

    if (f <= 0) {
        return f == 0;
    }
    return n < 32u && (config.byte_codes[n / 8u] & (1u << (n % 8u))) != 0u;
}

/* Clause 8.7: Execute USAT Command, the Simple TLV Indicators made Simple TLVs (method 1, NEW 3 (n): one-octet tags). */
static uint16_t execute_usat(urdos_card *card, const code_ctx *c, uint8_t await)
{
    const uint8_t *d = c->t.data;
    uint16_t len = c->t.data_len;
    uint16_t at = 0u;
    urdos_ui_behaviour b = urdos_ui_behaviour_of((uint8_t)((c->t.attributes >> 1) & 0x03u));
    bool output = (c->t.attributes & 0x08u) != 0u;
    uint8_t objects[OBJECTS_MAX];
    uint16_t n = 0u;
    uint8_t type;
    uint8_t qualifier;
    uint8_t destination;

    /* The General Result code variable ID "if and only if" the Behaviour says, the output variable ID by its bit. */
    at = (uint16_t)((b.gr_variable ? 1u : 0u) + (output ? 1u : 0u));
    if (len < at + 3u) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    type = d[at];
    qualifier = d[at + 1u];
    destination = d[at + 2u];
    at = (uint16_t)(at + 3u);
    if (!command_allowed(card, type)) {
        return URDOS_UI_ERR_USAT_COMMAND_NOT_ALLOWED;
    }
    while (at < len) {
        if (d[at] == SIMPLE_TLV_INDICATOR) {
            uint8_t content[OBJECTS_MAX];
            uint16_t content_len = 0u;
            uint16_t code;
            uint8_t l;

            /* '00', its length, the Result Tag, the content (clause 8.7.3). */
            if ((uint32_t)at + 3u > len || d[at + 1u] < 1u || (uint32_t)at + 2u + d[at + 1u] > len) {
                return URDOS_UI_ERR_SYNTAX_ERROR;
            }
            l = d[at + 1u];
            code = urdos_ui_substitute(card, &d[at + 3u], (uint16_t)(l - 1u), false, URDOS_UI_TYPE_UNKNOWN, content, sizeof(content),
                                       &content_len);
            if (code != URDOS_UI_ERR_NO_ERROR) {
                return code;
            }
            if (!urdos_ctlv_put(objects, sizeof(objects), &n, d[at + 2u], content, content_len)) {
                return URDOS_UI_ERR_MEMORY_MANAGEMENT;
            }
            at = (uint16_t)(at + 2u + l);
        } else {
            urdos_ctlv obj;
            uint16_t from = at;

            if (urdos_ctlv_next(d, len, &at, &obj) != URDOS_CTLV_OK) {
                return URDOS_UI_ERR_SYNTAX_ERROR;
            }
            if ((uint32_t)n + (at - from) > sizeof(objects)) {
                return URDOS_UI_ERR_MEMORY_MANAGEMENT;
            }
            memcpy(&objects[n], &d[from], (size_t)(at - from));
            n = (uint16_t)(n + (at - from));
        }
    }
    if (!issue(card, await, type, qualifier, destination, objects, n)) {
        return URDOS_UI_ERR_USAT_COMMAND_FAILED;
    }
    return URDOS_UI_ERR_NO_ERROR;
}

/*
 * Clause 8.8: Execute Native Command. A plug-in of the build runs (core/src/usat_plugin.c), in the turns after this one;
 * any other NCI is "Jump to undefined" ("Execute element does not exist"). ExitFlag (b1) set: the interpreter quits after it
 * (this card's reading).
 */
static uint16_t execute_native(urdos_card *card, const code_ctx *c)
{
    uint16_t nci;
    uint16_t code;

    if (c->t.data_len < 2u) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    nci = (uint16_t)((c->t.data[0] << 8) | c->t.data[1]);
    if (urdos_ui_nci_status_of(nci) != URDOS_UI_NCI_BUILT) {
        return URDOS_UI_ERR_JUMP_TO_UNDEFINED;
    }
    UI.plug_at = c->at;
    UI.plug_action = c->action;
    code = urdos_ui_plugin_start(card, c->at);
    if (code == URDOS_UI_ERR_NO_ERROR) {
        UI.pending = P_PLUGIN;
    }
    return code;
}

/*
 * The plug-in ended with the error code `code` (clause 8.8's table): "No error" goes on as the byte code's would, or quits
 * on ExitFlag; an error is the stop or the 'FF 04' exception of the table, as an Execute Native Command's own.
 */
static void plugin_done(urdos_card *card, uint16_t code)
{
    code_ctx c;

    memset(&c, 0, sizeof(c));
    urdos_ui_plugin_clear(card);
    if (!tlv_at(card, UI.plug_at, URDOS_UI_PAGE_MAX, &c.t)) {
        UI.pending = P_QUIT;
        return;
    }
    c.tag = c.t.tag;
    c.at = UI.plug_at;
    c.end = (uint16_t)(UI.plug_at + c.t.octets);
    c.action = UI.plug_action;
    UI.pending = P_NONE;
    if (code == URDOS_UI_ERR_NO_ERROR && (c.t.attributes & 0x01u) != 0u) {
        UI.error = code;
        UI.pending = P_QUIT;
        return;
    }
    if (c.action) {
        UI.error = code;
        if (code == URDOS_UI_ERR_NO_ERROR) {
            UI.pending = UI.waiting ? P_WAITING : P_STEP;
        } else if (urdos_ui_on_error_of(c.tag, code) == URDOS_UI_ON_EXCEPTION) {
            exception(card, URDOS_UI_EXCEPTION_PLUG_IN_ERROR);
        } else {
            stop(card, code);
        }
        return;
    }
    done(card, &c, code);
}

/* The Ordered TLV Lists of an Assign and Branch: the n-th (1-based) that counts as an item, and its case (clause 8.2.3). */
typedef struct {
    uint16_t iv2_at;
    uint16_t iv_at;
    uint16_t ref_at;
    urdos_ui_ab_case kind;
} ab_item;

static bool ab_list(urdos_card *card, uint16_t at, uint16_t end, ab_item *it)
{
    urdos_ui_tlv list;
    urdos_ui_tlv t;
    uint16_t pos;
    uint16_t lend;
    uint8_t seen = 0u;

    memset(it, 0, sizeof(*it));
    if (!tlv_at(card, at, end, &list) || list.tag != URDOS_UI_TAG_ORDERED_TLV_LIST) {
        return false;
    }
    pos = (uint16_t)(list.data - PAGE);
    lend = (uint16_t)(pos + list.data_len);
    /* Inline Value 2, Inline Value, Page Reference, each optional, in this order. */
    while (pos < lend) {
        uint16_t here = pos;

        if (urdos_ui_tlv_next(PAGE, lend, &pos, &t) != URDOS_UI_TLV_OK) {
            return false;
        }
        if (t.tag == URDOS_UI_TAG_INLINE_VALUE_2 && seen < 1u) {
            it->iv2_at = here;
            seen = 1u;
        } else if (t.tag == URDOS_UI_TAG_INLINE_VALUE && seen < 2u) {
            it->iv_at = here;
            seen = 2u;
        } else if (t.tag == URDOS_UI_TAG_PAGE_REFERENCE && seen < 3u) {
            it->ref_at = here;
            seen = 3u;
        }
    }
    it->kind = urdos_ui_ab_case_of(it->iv2_at != 0u, it->iv_at != 0u, it->ref_at != 0u);
    return true;
}

/* The lists of the Assign and Branch at `at` that make its items (clause 8.2.3's two rules); their count, the n-th in `it`. */
static unsigned ab_items(urdos_card *card, const code_ctx *c, unsigned n, ab_item *it, bool *menu)
{
    uint16_t pos = (uint16_t)((size_t)(c->t.data - PAGE) + 1u);
    unsigned with = 0u;
    unsigned lists = 0u;
    urdos_ui_tlv t;
    ab_item one;
    unsigned pass;

    *menu = false;
    for (pass = 0u; pass < 2u; pass++) {
        uint16_t p = pos;
        unsigned k = 0u;

        while (p < c->end && tlv_at(card, p, c->end, &t)) {
            uint16_t here = p;

            p = (uint16_t)(p + t.octets);
            if (t.tag != URDOS_UI_TAG_ORDERED_TLV_LIST || !ab_list(card, here, c->end, &one)) {
                continue;
            }
            if (pass == 0u) {
                lists++;
                with += (one.iv2_at != 0u) ? 1u : 0u;
            } else if (with > 0u ? one.iv2_at != 0u : k == 0u) {
                k++;
                if (k == n) {
                    *it = one;
                }
            }
        }
        if (pass == 1u) {
            *menu = with > 0u;
            return with > 0u ? with : (lists > 0u ? 1u : 0u);
        }
    }
    return 0u;
}

/* The action of an Assign and Branch item (clause 8.2.3). */
static uint16_t ab_perform(urdos_card *card, const code_ctx *c, const ab_item *it)
{
    uint8_t value[OBJECTS_MAX];
    uint16_t len = 0u;
    uint8_t type = URDOS_UI_TYPE_UNKNOWN;
    uint16_t code;

    switch (it->kind) {
    case URDOS_UI_AB_DISPLAY_ASSIGN_BRANCH:
    case URDOS_UI_AB_SET_VARIABLE_SELECTED:
    case URDOS_UI_AB_ASSIGN_BRANCH:
    case URDOS_UI_AB_SET_VARIABLE:
        code = render_inline(card, PAGE, it->iv_at, c->end, value, sizeof(value), &len, &type);
        if (code == URDOS_UI_ERR_NO_ERROR) {
            code = urdos_ui_var_set(card, c->t.data[0], type, value, len);
        }
        if (code != URDOS_UI_ERR_NO_ERROR) {
            return code;
        }
        break;
    case URDOS_UI_AB_NOT_VALID:
        return URDOS_UI_ERR_SYNTAX_ERROR;
    default:
        /* "A destination variable identifier shall be ignored for this case." */
        break;
    }
    if (it->ref_at != 0u) {
        return page_reference(card, it->ref_at, c->end);
    }
    UI.pending = P_STEP;
    return URDOS_UI_ERR_NO_ERROR;
}

/* Clause 8.2: Assign and Branch. */
static uint16_t assign_and_branch(urdos_card *card, const code_ctx *c)
{
    uint8_t objects[OBJECTS_MAX];
    uint16_t at = 0u;
    ab_item it;
    bool menu = false;
    unsigned count;
    unsigned i;
    uint16_t pos;
    urdos_ui_tlv t;

    if (c->t.data_len < 1u) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    count = ab_items(card, c, 1u, &it, &menu);
    if (count == 0u) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    /* One item (or no Inline Value 2 at all): its action at once, no SELECT ITEM. */
    if (count == 1u) {
        return ab_perform(card, c, &it);
    }
    /* SELECT ITEM, qualifier '03': the title of the Inline Value after the destination ID (O), an item per list. */
    pos = (uint16_t)((size_t)(c->t.data - PAGE) + 1u);
    if (tlv_at(card, pos, c->end, &t) && t.tag == URDOS_UI_TAG_INLINE_VALUE) {
        uint8_t text[OBJECTS_MAX];
        uint8_t alpha[OBJECTS_MAX];
        uint16_t len = 0u;
        uint8_t type = URDOS_UI_TYPE_SMS_DEFAULT;
        uint16_t code = render_inline(card, PAGE, pos, c->end, text, sizeof(text), &len, &type);
        uint16_t alen;

        if (code != URDOS_UI_ERR_NO_ERROR) {
            return code;
        }
        alen = alpha_of(type, text, len, alpha, sizeof(alpha));
        if (alen == 0xFFFFu || !urdos_ctlv_put(objects, sizeof(objects), &at, CR | TAG_ALPHA, alpha, alen)) {
            return URDOS_UI_ERR_USAT_COMMAND_FAILED;
        }
    }
    for (i = 1u; i <= count; i++) {
        uint8_t text[OBJECTS_MAX];
        uint8_t item[OBJECTS_MAX];
        uint16_t len = 0u;
        uint8_t type = URDOS_UI_TYPE_SMS_DEFAULT;
        uint16_t code;
        uint16_t alen;

        (void)ab_items(card, c, i, &it, &menu);
        code = render_inline(card, PAGE, it.iv2_at, c->end, text, sizeof(text), &len, &type);
        if (code != URDOS_UI_ERR_NO_ERROR) {
            return code;
        }
        item[0] = (uint8_t)i;
        alen = alpha_of(type, text, len, &item[1], (uint16_t)(sizeof(item) - 1u));
        if (alen == 0xFFFFu || !urdos_ctlv_put(objects, sizeof(objects), &at, CR | TAG_ITEM, item, (uint16_t)(alen + 1u))) {
            return URDOS_UI_ERR_USAT_COMMAND_FAILED;
        }
    }
    if (!issue(card, AW_CODE, CMD_SELECT_ITEM, 0x03u, URDOS_CAT_DEVICE_TERMINAL, objects, at)) {
        return URDOS_UI_ERR_USAT_COMMAND_FAILED;
    }
    return URDOS_UI_ERR_NO_ERROR;
}

/* Clause 8.5: Branch On Variable Value; "match" is byte equality after clause 7.5's conversion. */
static uint16_t branch_on_value(urdos_card *card, const code_ctx *c)
{
    uint8_t value[URDOS_UI_TEMP_MOST];
    uint8_t other[URDOS_UI_TEMP_MOST];
    urdos_ui_value v;
    uint16_t code;
    uint16_t pos;
    urdos_ui_tlv t;
    uint16_t fallback = 0u;

    if (c->t.data_len < 1u) {
        return URDOS_UI_ERR_SYNTAX_ERROR;
    }
    code = urdos_ui_var_get(card, c->t.data[0], value, sizeof(value), &v);
    if (code != URDOS_UI_ERR_NO_ERROR) {
        return code;
    }
    if (v.value != value) {
        memmove(value, v.value, v.len);
    }
    pos = (uint16_t)((size_t)(c->t.data - PAGE) + 1u);
    while (pos < c->end && tlv_at(card, pos, c->end, &t)) {
        uint16_t here = pos;

        pos = (uint16_t)(pos + t.octets);
        if (t.tag == URDOS_UI_TAG_PAGE_REFERENCE) {
            /* "the first Page Reference after the Ordered TLV List shall be used to branch". */
            if (fallback == 0u) {
                fallback = here;
            }
            continue;
        }
        if (t.tag == URDOS_UI_TAG_ORDERED_TLV_LIST) {
            urdos_ui_tlv m;
            uint16_t mp = (uint16_t)(t.data - PAGE);
            uint16_t mend = (uint16_t)(mp + t.data_len);
            uint16_t other_len = 0u;
            uint16_t ref_at;

            if (!tlv_at(card, mp, mend, &m)) {
                return URDOS_UI_ERR_SYNTAX_ERROR;
            }
            if (m.tag == URDOS_UI_TAG_VARIABLE_IDENTIFIER_LIST) {
                urdos_ui_value o;

                if (m.data_len < 1u) {
                    return URDOS_UI_ERR_SYNTAX_ERROR;
                }
                code = urdos_ui_var_get(card, m.data[0], other, sizeof(other), &o);
                if (code != URDOS_UI_ERR_NO_ERROR) {
                    return code;
                }
                if (urdos_ui_conversion_of(o.type, v.type) == URDOS_UI_CONV_REFUSED) {
                    return URDOS_UI_ERR_TYPE_MISMATCH;
                }
                other_len = o.len;
                if (o.value != other) {
                    memmove(other, o.value, o.len);
                }
            } else if (m.tag == URDOS_UI_TAG_INLINE_VALUE) {
                code = urdos_ui_substitute(card, m.data, m.data_len, false, v.type, other, sizeof(other), &other_len);
                if (code != URDOS_UI_ERR_NO_ERROR) {
                    return code;
                }
            } else {
                return URDOS_UI_ERR_SYNTAX_ERROR;
            }
            ref_at = (uint16_t)(mp + m.octets);
            if (!tlv_at(card, ref_at, mend, &m) || m.tag != URDOS_UI_TAG_PAGE_REFERENCE) {
                return URDOS_UI_ERR_SYNTAX_ERROR;
            }
            if (other_len == v.len && memcmp(other, value, v.len) == 0) {
                return page_reference(card, ref_at, mend);
            }
        }
    }
    if (fallback != 0u) {
        return page_reference(card, fallback, c->end);
    }
    UI.pending = P_STEP;
    return URDOS_UI_ERR_NO_ERROR;
}

/* Clause 8.6: Exit; the Variable Identifier List's variables must be there, their values are not used. */
static uint16_t exit_code(urdos_card *card, const code_ctx *c)
{
    uint8_t scratch[URDOS_UI_TEMP_MOST];
    uint16_t pos = (uint16_t)(c->t.data - PAGE);
    urdos_ui_tlv t;

    if (pos < c->end && tlv_at(card, pos, c->end, &t) && t.tag == URDOS_UI_TAG_VARIABLE_IDENTIFIER_LIST) {
        uint16_t i;

        for (i = 0u; i < t.data_len; i++) {
            urdos_ui_value v;

            if (urdos_ui_var_get(card, t.data[i], scratch, sizeof(scratch), &v) != URDOS_UI_ERR_NO_ERROR) {
                return URDOS_UI_ERR_REFERENCE_TO_UNDEFINED;
            }
        }
    }
    if ((c->t.attributes & 0x01u) != 0u) {
        /* TerminateSession: the interpreter ends at once and issues nothing more. */
        UI.pending = P_QUIT;
    } else {
        /* As the handler does for "Proactive SIM session terminated by the user" ('10'). */
        UI.gr = GR_TERMINATED;
        UI.gr_exception = false;
        UI.pending = P_HANDLER;
    }
    return URDOS_UI_ERR_NO_ERROR;
}

/*
 * One byte code at `at`. `action`: a single byte code action of the handler, whose command's end is clause 7.1.8.4.3's.
 * A byte code that issues a command leaves `pending` none; the outcome brings the next.
 */
static void execute(urdos_card *card, uint16_t at, uint16_t end, bool action)
{
    code_ctx c;
    uint16_t code;
    uint8_t await = action ? AW_ACTION : AW_CODE;

    memset(&c, 0, sizeof(c));
    c.at = at;
    c.action = action;
    if (!tlv_at(card, at, end, &c.t)) {
        stop(card, URDOS_UI_ERR_SYNTAX_ERROR);
        return;
    }
    c.tag = c.t.tag;
    c.end = (uint16_t)(at + c.t.octets);
    UI.pending = P_NONE;
    if (!action) {
        UI.pc = c.end;
    }
    if (urdos_ui_tag_kind_of(c.tag) != URDOS_UI_BYTE_CODE) {
        /* Clause 5: "TLVs not supported by the USAT Interpreter shall be ignored": an RFU byte code, or no byte code. */
        UI.pending = P_STEP;
        return;
    }
    if (!byte_code_allowed(card, c.tag)) {
        stop(card, URDOS_UI_ERR_USAT_COMMAND_NOT_ALLOWED);
        return;
    }
    UI.cmd_pc = action ? UI.cmd_pc : at;
    switch (c.tag) {
    case URDOS_UI_TAG_SET_VARIABLE:
        code = set_variable(card, &c);
        break;
    case URDOS_UI_TAG_ASSIGN_AND_BRANCH:
        code = assign_and_branch(card, &c);
        break;
    case URDOS_UI_TAG_EXTRACT:
        code = extract(card, &c);
        break;
    case URDOS_UI_TAG_GO_BACK:
        /* RestartCurrentNU (b1): the unit from its first byte code, the history list ignored. */
        if ((c.t.attributes & 0x01u) != 0u) {
            urdos_ui_page pg;
            urdos_ui_unit unit;

            if (page_now(card, &pg) && unit_now(card, &pg, &unit)) {
                enter_unit(card, &unit);
            }
            code = URDOS_UI_ERR_NO_ERROR;
        } else {
            go_back(card);
            if (UI.gr_exception && UI.gr == URDOS_UI_EXCEPTION_HISTORY_EMPTY && UI.pending == P_HANDLER) {
                /* '05' set to "Jump to undefined", the exception run instead of the stop. */
                return;
            }
            code = URDOS_UI_ERR_NO_ERROR;
        }
        break;
    case URDOS_UI_TAG_BRANCH_ON_VARIABLE_VALUE:
        code = branch_on_value(card, &c);
        break;
    case URDOS_UI_TAG_EXIT:
        code = exit_code(card, &c);
        break;
    case URDOS_UI_TAG_EXECUTE_USAT_COMMAND:
        code = execute_usat(card, &c, await);
        break;
    case URDOS_UI_TAG_EXECUTE_NATIVE_COMMAND:
        code = execute_native(card, &c);
        break;
    case URDOS_UI_TAG_GET_LENGTH:
        code = get_length(card, &c);
        break;
    case URDOS_UI_TAG_GET_TLV_VALUE:
        code = get_tlv_value(card, &c);
        break;
    case URDOS_UI_TAG_DISPLAY_TEXT:
        code = display_text(card, &c, await);
        break;
    default:
        code = get_input(card, &c, await);
        break;
    }
    if (action && code == URDOS_UI_ERR_NO_ERROR && UI.await == AW_NONE && UI.pending == P_NONE) {
        /* An action of no command (Set Variable, a plug-in): as an "ok" result, on to the next byte code. */
        UI.pending = UI.waiting ? P_WAITING : P_STEP;
    }
    if (action && code != URDOS_UI_ERR_NO_ERROR) {
        UI.error = code;
        if (urdos_ui_on_error_of(c.tag, code) == URDOS_UI_ON_EXCEPTION) {
            exception(card, URDOS_UI_EXCEPTION_PLUG_IN_ERROR);
        } else {
            stop(card, code);
        }
        return;
    }
    done(card, &c, code);
}

static void run_action_code(urdos_card *card, uint16_t again)
{
    UI.item = (uint8_t)again;
    execute(card, UI.act_at, URDOS_UI_PAGE_MAX, true);
}

/* ---- one step: the next byte code, or the end of the unit -------------------------------------------------------- */

static void step(urdos_card *card)
{
    urdos_ui_page pg;
    urdos_ui_unit unit;
    urdos_ui_unit next;

    if (!page_now(card, &pg) || !unit_now(card, &pg, &unit)) {
        UI.pending = P_QUIT;
        return;
    }
    if (UI.pc < unit.end) {
        execute(card, UI.pc, unit.end, false);
        return;
    }
    /* Clause 7.2.1 ChainNextNU: the next unit of the page; else, and after the page's last, "No more byte code" ('FF 01'). */
    if ((unit.attributes & URDOS_UI_NU_CHAIN_NEXT) != 0u && urdos_ui_unit_next(PAGE, &pg, &unit, &next)) {
        historize(card);
        enter_unit(card, &next);
        return;
    }
    exception(card, URDOS_UI_EXCEPTION_NO_MORE_BYTE_CODE);
}

/* ---- the page in: from the receiver, the store, an event ---------------------------------------------------------- */

bool urdos_ui_machine_incoming(urdos_card *card, uint8_t kind, const uint8_t *value, uint16_t len)
{
    /* A requested page not rendered yet is not written over by a push. */
    if (len > URDOS_UI_INCOMING_MAX || (kind == URDOS_UI_INCOMING_PUSH && UI.incoming_len > 0u && UI.incoming_kind == URDOS_UI_INCOMING_PULL)) {
        return false;
    }
    memcpy(card->ota_octets.ui->ui_incoming, value, len);
    UI.incoming_len = len;
    UI.incoming_kind = kind;
    return true;
}

/* The page of the incoming GO message made the current page, at `anchor` (or its first unit). */
static bool start_incoming(urdos_card *card, const uint8_t *anchor, uint16_t anchor_len)
{
    urdos_ui_page pg;
    urdos_ui_unit unit;
    uint8_t name[URDOS_UI_HISTORY_REF] = { 0 };
    uint16_t n = (anchor_len <= sizeof(name)) ? anchor_len : 0u;

    if (n > 0u) {
        memcpy(name, anchor, n);
    }
    if (!urdos_ui_page_parse(card->ota_octets.ui->ui_incoming, UI.incoming_len, &pg) || pg.octets > URDOS_UI_PAGE_MAX) {
        UI.incoming_len = 0u;
        return false;
    }
    if (UI.page_len > 0u) {
        urdos_ui_temp_leave(card);
    }
    urdos_wipe(PAGE, sizeof(PAGE));
    memcpy(PAGE, card->ota_octets.ui->ui_incoming, pg.octets);
    UI.page_len = pg.octets;
    urdos_ui_temp_enter(card);
    UI.resident = false;
    /* A pulled page: the current configuration's lists (clause 5.3.1.2); start_push sets a pushed page's afterwards. */
    UI.filter_set = UI.current;
    UI.filter_tar = UI.current_tar;
    UI.incoming_len = 0u;
    urdos_wipe(card->ota_octets.ui->ui_incoming, sizeof(card->ota_octets.ui->ui_incoming));
    if (!page_now(card, &pg) || !urdos_ui_unit_find(PAGE, &pg, name, n, &unit)) {
        stop(card, URDOS_UI_ERR_JUMP_TO_UNDEFINED);
        return true;
    }
    UI.state = URDOS_UI_STATE_BYTE_CODE;
    enter_unit(card, &unit);
    return true;
}

/* A pushed page made current: the current configuration the push configuration's linked Pull TAR (clause 5.3.1.3). */
static void start_push(urdos_card *card)
{
    urdos_ui_config config;

    urdos_ui_machine_quit(card);
    UI.current = false;
    if (UI.pushed && urdos_ui_config_get(card, UI.push_tar, &config) && config.linked) {
        UI.current = true;
        UI.current_tar = config.linked_pull_tar;
    }
    UI.submit_len = 0u;
    (void)start_incoming(card, NULL, 0u);
    /* Table 5.2 gives the USAT command and byte code lists to the Push set: the push configuration's apply. */
    UI.filter_set = UI.pushed;
    UI.filter_tar = UI.push_tar;
}

/* The Push Information Text of the incoming GO Push (TS 31.114 v8.0.0 clause 5.5.1), shown with '81' (clause 5.6). */
static bool ask_push(urdos_card *card)
{
    uint8_t text[OBJECTS_MAX];
    uint16_t len = 0u;
    uint8_t type = URDOS_UI_TYPE_SMS_DEFAULT;
    uint16_t at = 0u;
    urdos_ui_tlv t;

    if (urdos_ui_tlv_next(card->ota_octets.ui->ui_incoming, UI.incoming_len, &at, &t) != URDOS_UI_TLV_OK
        || render_inline(card, card->ota_octets.ui->ui_incoming, at, UI.incoming_len, text, sizeof(text), &len, &type) != URDOS_UI_ERR_NO_ERROR) {
        return false;
    }
    return display(card, AW_PUSH, DT_WAIT_FOR_USER | DT_HIGH, type, text, len);
}

bool urdos_ui_activate_page(urdos_card *card, const uint8_t *id, uint16_t len)
{
    urdos_ui_page pg;
    urdos_ui_unit unit;

    if (UI.state != URDOS_UI_STATE_IDLE || UI.pending != P_NONE || UI.await != AW_NONE) {
        return false;
    }
    if (load_stored(card, id, len, false) != URDOS_UI_ERR_NO_ERROR || !page_now(card, &pg) || !urdos_ui_unit_find(PAGE, &pg, NULL, 0u, &unit)) {
        /* "If the referenced local page does not exist the USAT Interpreter shall generate a "Jump to undefined" error". */
        UI.state = URDOS_UI_STATE_RESIDENT_PAGES;
        stop(card, URDOS_UI_ERR_JUMP_TO_UNDEFINED);
        return true;
    }
    enter_unit(card, &unit);
    return true;
}

/* The page linked to an event (TS 31.114 v8.0.0 clause 6.1.2.6's records); false when none. */
static bool event_page(urdos_card *card, uint8_t event, uint8_t *id, uint16_t *len)
{
    uint8_t *buf;
    uint16_t n;
    urdos_ui_record r;

    if (!urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &n) || !urdos_ui_record_find(buf, n, URDOS_UI_REC_EVENT, &event, 1u, &r)
        || r.value_len > 0xFFu) {
        return false;
    }
    memcpy(id, &buf[r.value_at], r.value_len);
    *len = r.value_len;
    return true;
}

uint16_t urdos_ui_activate_event(urdos_card *card, uint8_t event)
{
    uint8_t id[0x100];
    uint16_t len = 0u;

    /* "If an event is received not referencing to a page, the event shall be ignored". */
    if (!event_page(card, event, id, &len)) {
        return URDOS_SW_OK;
    }
    if (UI.state == URDOS_UI_STATE_IDLE && UI.pending == P_NONE && UI.await == AW_NONE && UI.event_count == 0u) {
        (void)urdos_ui_activate_page(card, id, len);
        return URDOS_SW_OK;
    }
    /* Queued in their order; with the queue full the terminal is asked to send it again (TS 102 221 v18.4 '93 00'). */
    if (UI.event_count >= URDOS_UI_EVENTS_MAX) {
        return URDOS_SW_TOOLKIT_BUSY;
    }
    UI.events[UI.event_count] = event;
    UI.event_count = (uint8_t)(UI.event_count + 1u);
    return URDOS_SW_OK;
}

/* ---- the toolkit application ----------------------------------------------------------------------------------------- */

/* The general result of the command that ended; GR_NO_ANSWER when none was read. */
static uint8_t result_of(const urdos_card *card)
{
    const urdos_proactive_outcome *o = &card->proactive.outcome;

    return (o->kind == URDOS_OUTCOME_ANSWERED && o->has_result) ? o->general : GR_NO_ANSWER;
}

/* Clause 8.7.5: what the TERMINAL RESPONSE of an Execute USAT Command carries into its variables. */
static void usat_outcome(urdos_card *card, const code_ctx *c, uint8_t gr, const uint8_t *response, uint16_t len)
{
    urdos_ui_behaviour b = urdos_ui_behaviour_of((uint8_t)((c->t.attributes >> 1) & 0x03u));
    bool output = (c->t.attributes & 0x08u) != 0u;
    uint8_t at = 0u;

    if (b.gr_variable) {
        (void)urdos_ui_var_set(card, c->t.data[0], URDOS_UI_TYPE_BINARY, &gr, 1u);
        at = 1u;
    }
    if (output && c->t.data_len > at) {
        uint8_t dest = c->t.data[at];

        if (response == NULL) {
            (void)urdos_ui_var_set(card, dest, URDOS_UI_TYPE_UNKNOWN, NULL, 0u);
        } else if ((c->t.attributes & 0x01u) != 0u) {
            /* 8.7.5.1 "optimisation not required": the whole structure from the tag of the Command Details. */
            (void)urdos_ui_var_set(card, dest, URDOS_UI_TYPE_UNKNOWN, response, len);
        } else {
            /* 8.7.5.2: the first object after the Result; a Text string without its DCS, typed by it. */
            uint16_t pos = 0u;
            urdos_ctlv obj;
            bool after = false;
            bool set = false;

            while (urdos_ctlv_next(response, len, &pos, &obj) == URDOS_CTLV_OK) {
                if (after) {
                    if (!obj.three_byte && obj.tag == TAG_TEXT_STRING && obj.len >= 1u) {
                        (void)urdos_ui_var_set(card, dest, type_of_dcs(obj.value[0]), &obj.value[1], (uint16_t)(obj.len - 1u));
                    } else {
                        (void)urdos_ui_var_set(card, dest, URDOS_UI_TYPE_UNKNOWN, obj.value, obj.len);
                    }
                    set = true;
                    break;
                }
                after = !obj.three_byte && obj.tag == URDOS_CAT_TAG_RESULT;
            }
            if (!set) {
                /* No object after the Result: the variable empty, typed "unknown". */
                (void)urdos_ui_var_set(card, dest, URDOS_UI_TYPE_UNKNOWN, NULL, 0u);
            }
        }
    }
    /* Clause 8.7.1's Behaviour: temporary '20'-'2F', fatal '30'-'3F'. */
    if ((b.stop_temporary && gr >= 0x20u && gr <= 0x2Fu) || (b.stop_fatal && gr >= 0x30u && gr <= 0x3Fu)) {
        stop(card, URDOS_UI_ERR_USAT_COMMAND_FAILED);
    } else if (!b.handler) {
        UI.pending = P_STEP;
    } else {
        UI.pending = P_HANDLER;
    }
}

/* The end of a byte code's command (`await` AW_CODE or AW_ACTION): what its TERMINAL RESPONSE carries, then what follows. */
static void code_outcome(urdos_card *card, uint16_t at, uint8_t gr, const uint8_t *response, uint16_t len)
{
    code_ctx c;
    const uint8_t *v;
    uint16_t n;

    memset(&c, 0, sizeof(c));
    if (!tlv_at(card, at, URDOS_UI_PAGE_MAX, &c.t)) {
        UI.pending = P_QUIT;
        return;
    }
    c.tag = c.t.tag;
    c.end = (uint16_t)(at + c.t.octets);
    UI.gr = gr;
    UI.gr_exception = false;
    UI.pending = P_HANDLER;
    switch (c.tag) {
    case URDOS_UI_TAG_GET_INPUT:
        /* The entered text into the variable, typed by the DCS the terminal gave, the DCS not stored (clause 8.12). */
        if (gr <= GR_OK_LAST && response != NULL && urdos_cat_object(response, len, TAG_TEXT_STRING, &v, &n) && c.t.data_len >= 1u) {
            uint16_t code = (n == 0u) ? urdos_ui_var_set(card, c.t.data[0], URDOS_UI_TYPE_SMS_DEFAULT, NULL, 0u)
                                      : urdos_ui_var_set(card, c.t.data[0], type_of_dcs(v[0]), &v[1], (uint16_t)(n - 1u));

            if (code != URDOS_UI_ERR_NO_ERROR) {
                stop(card, code);
            }
        }
        break;
    case URDOS_UI_TAG_EXECUTE_USAT_COMMAND:
        usat_outcome(card, &c, gr, response, len);
        break;
    case URDOS_UI_TAG_ASSIGN_AND_BRANCH:
        /* The item the user selected; an "ok" result performs it, any other goes to the handler. */
        if (gr <= GR_OK_LAST && response != NULL && urdos_cat_object(response, len, TAG_ITEM_IDENTIFIER, &v, &n) && n >= 1u) {
            UI.item = v[0];
            UI.pending = P_ITEM;
        }
        break;
    default:
        break;
    }
}

static void ui_on_outcome(urdos_card *card, const uint8_t *response, uint16_t len)
{
    uint8_t gr = result_of(card);
    uint8_t await = UI.await;
    uint8_t kind;
    const uint8_t *v;
    uint16_t n;

    UI.await = AW_NONE;
    switch (await) {
    case AW_CODE:
        code_outcome(card, UI.cmd_pc, gr, response, len);
        return;
    case AW_ACTION:
        if (gr <= GR_OK_LAST) {
            /* Clause 7.1.8.4.3: the action's attribute: the next byte code, or the current proactive command again. */
            code_outcome(card, UI.act_at, gr, response, len);
            if (UI.pending != P_STOP) {
                UI.pending = (UI.item != 0u) ? P_RETRY : (UI.waiting ? P_WAITING : P_STEP);
            }
            return;
        }
        kind = urdos_ui_after_of(gr);
        UI.pending = (kind == URDOS_UI_AFTER_AGAIN) ? (UI.waiting ? P_WAITING : P_RETRY) : (kind == 0u ? P_HANDLER : P_QUIT);
        if (kind == 0u) {
            UI.gr = URDOS_UI_EXCEPTION_NO_MATCHING_GRR;
            UI.gr_exception = true;
        }
        return;
    case AW_NOTIFY:
        /* "the actions defined for the general result are to be handled regardless of the general result of the DISPLAY TEXT". */
        UI.pending = P_ACTIONS;
        return;
    case AW_CHOICE:
        kind = urdos_ui_after_of(gr);
        if (kind == URDOS_UI_AFTER_OK && response != NULL && urdos_cat_object(response, len, TAG_ITEM_IDENTIFIER, &v, &n) && n >= 1u) {
            UI.item = v[0];
            UI.pending = P_CHOSEN;
        } else if (kind == URDOS_UI_AFTER_AGAIN) {
            UI.pending = UI.waiting ? P_WAITING : P_RETRY;
        } else if (kind == 0u && !UI.gr_exception) {
            UI.gr = URDOS_UI_EXCEPTION_NO_MATCHING_GRR;
            UI.gr_exception = true;
            UI.pending = P_HANDLER;
        } else {
            UI.pending = P_QUIT;
        }
        return;
    case AW_ERROR:
        /* Clause 12.2: "for any general result of the terminal response, the USAT Interpreter shall quit". */
        UI.pending = P_QUIT;
        return;
    case AW_WAIT:
        /* Figure 4.1: "ok" or "no response from user": still waiting; any other through the handler. */
        if (gr <= GR_OK_LAST || gr == GR_NO_RESPONSE) {
            UI.pending = P_WAITING;
        } else {
            UI.gr = gr;
            UI.gr_exception = false;
            UI.pending = P_HANDLER;
        }
        return;
    case AW_PLUGIN:
        urdos_ui_plugin_outcome(card, gr, response, len);
        UI.pending = P_PLUGIN;
        return;
    case AW_PUSH:
        /* Figure 5.4: "ok" or "no response from user" renders the push; anything else discards it, the current state goes on. */
        if (gr <= GR_OK_LAST || gr == GR_NO_RESPONSE) {
            UI.pending = P_NONE;
            UI.resume = P_NONE;
            start_push(card);
        } else {
            UI.incoming_len = 0u;
            UI.pending = UI.resume;
            UI.resume = P_NONE;
        }
        return;
    default:
        return;
    }
}

/* The error message of clause 12.2: the personalised text of the code, else "Error" and the code in hexadecimal digits. */
static void show_error(urdos_card *card)
{
    uint8_t text[OBJECTS_MAX];
    uint16_t len = 0u;
    uint8_t type = URDOS_UI_TYPE_SMS_DEFAULT;
    uint8_t key[2];
    static const char hex[] = "0123456789ABCDEF";

    key[0] = (uint8_t)(UI.error >> 8);
    key[1] = (uint8_t)UI.error;
    if (!stored_text(card, URDOS_UI_REC_ERROR_TEXT, key, 2u, text, sizeof(text), &len, &type)) {
        memcpy(text, "Error ", 6u);
        text[6] = (uint8_t)hex[key[0] >> 4];
        text[7] = (uint8_t)hex[key[0] & 0x0Fu];
        text[8] = (uint8_t)hex[key[1] >> 4];
        text[9] = (uint8_t)hex[key[1] & 0x0Fu];
        len = 10u;
        type = URDOS_UI_TYPE_SMS_DEFAULT;
    }
    /* "the command qualifier options: "wait for use to clear message"". */
    if (!display(card, AW_ERROR, DT_WAIT_FOR_USER, type, text, len)) {
        UI.pending = P_QUIT;
        return;
    }
    UI.pending = P_NONE;
}

/* The wait state's DISPLAY TEXT, "clear message after delay" (clause 4.2.3), with the page's text or the default one. */
static void show_wait(urdos_card *card)
{
    uint8_t text[OBJECTS_MAX];
    uint16_t len = 0u;
    uint8_t type = URDOS_UI_TYPE_SMS_DEFAULT;
    bool have = false;

    if (UI.waits >= URDOS_UI_WAITS_MAX) {
        UI.waiting = false;
        UI.waits = 0u;
        UI.error = URDOS_UI_ERR_TRANSMISSION_ERROR;
        exception(card, URDOS_UI_EXCEPTION_TRANSPORT_ERROR);
        return;
    }
    if (UI.wait_text_at != 0u) {
        have = render_inline(card, PAGE, UI.wait_text_at, UI.page_len, text, sizeof(text), &len, &type) == URDOS_UI_ERR_NO_ERROR;
    }
    /*
     * Row A223: without DISPLAY TEXT in the TERMINAL PROFILE the wait state cannot hold the proactive session (clause
     * 4.2.3): it ends as when its texts run out.
     */
    if (!urdos_toolkit_offers_command(card, CMD_DISPLAY_TEXT)) {
        UI.waiting = false;
        UI.waits = 0u;
        UI.error = URDOS_UI_ERR_TRANSMISSION_ERROR;
        exception(card, URDOS_UI_EXCEPTION_TRANSPORT_ERROR);
        return;
    }
    if (!have && !stored_text(card, URDOS_UI_REC_WAIT_TEXT, NULL, 0u, text, sizeof(text), &len, &type)) {
        /* No default text personalised: an empty text keeps the session alive all the same. */
        len = 0u;
        type = URDOS_UI_TYPE_SMS_DEFAULT;
    }
    if (!display(card, AW_WAIT, 0x00u, type, text, len)) {
        UI.pending = P_WAITING;
        return;
    }
    UI.waits = (uint8_t)(UI.waits + 1u);
    UI.state = URDOS_UI_STATE_WAIT_STATE;
    UI.pending = P_NONE;
}

/* One pending thing done; false when the turn is over (a command issued, or nothing to do). */
static bool turn(urdos_card *card)
{
    urdos_ui_agr agr;
    uint8_t sys[URDOS_UI_DATA_MOST];
    uint16_t sys_len;

    switch (UI.pending) {
    case P_STEP:
        step(card);
        return true;
    case P_HANDLER:
        handle(card);
        return true;
    case P_ACTIONS:
        act(card);
        return true;
    case P_CHOSEN:
        agr_of(card, sys, &sys_len, &agr);
        if (UI.item >= 1u && UI.item <= agr.count) {
            perform(card, sys, &agr.actions[UI.item - 1u]);
        } else {
            UI.pending = P_QUIT;
        }
        return true;
    case P_ITEM: {
        code_ctx c;
        ab_item it;
        bool menu = false;
        uint16_t code;

        memset(&c, 0, sizeof(c));
        if (!tlv_at(card, UI.cmd_pc, URDOS_UI_PAGE_MAX, &c.t)) {
            UI.pending = P_QUIT;
            return true;
        }
        c.tag = c.t.tag;
        c.end = (uint16_t)(UI.cmd_pc + c.t.octets);
        if (UI.item < 1u || UI.item > ab_items(card, &c, UI.item, &it, &menu)) {
            stop(card, URDOS_UI_ERR_SYNTAX_ERROR);
            return true;
        }
        UI.pending = P_NONE;
        code = ab_perform(card, &c, &it);
        if (code != URDOS_UI_ERR_NO_ERROR) {
            done(card, &c, code);
        } else if (UI.pending == P_NONE) {
            UI.pending = P_STEP;
        }
        return true;
    }
    case P_RETRY:
        /* System action '03': "the command which generated the current general result", its byte code again. */
        execute(card, UI.cmd_pc, URDOS_UI_PAGE_MAX, false);
        return true;
    case P_SENDING:
        if (UI.outbox_len != 0u && UI.outbox_tag == URDOS_UI_MSG_UIO_PULL_REQUEST) {
            /* The bearer has not taken it yet: the next free turn sees what became of it. */
            return false;
        }
        if (UI.sent != URDOS_UI_SENT_OK) {
            UI.waiting = false;
            UI.error = URDOS_UI_ERR_TRANSMISSION_ERROR;
            exception(card, URDOS_UI_EXCEPTION_TRANSPORT_ERROR);
            return true;
        }
        UI.sent = URDOS_UI_SENT_NONE;
        if (UI.waiting) {
            /* The wait state from here: the receiver takes the GO Pull Response of this RequestID only in it. */
            UI.waits = 0u;
            UI.state = URDOS_UI_STATE_WAIT_STATE;
            UI.pending = P_WAITING;
        } else {
            UI.pending = P_STEP;
        }
        return true;
    case P_WAITING:
        show_wait(card);
        return true;
    case P_STOP:
        show_error(card);
        return true;
    case P_QUIT:
        urdos_ui_machine_quit(card);
        return true;
    case P_PLUGIN: {
        uint16_t code = URDOS_UI_ERR_NO_ERROR;
        urdos_ui_plugin_step r;

        UI.pending = P_NONE;
        r = urdos_ui_plugin_turn(card, &code);
        if (r == URDOS_UI_PLUGIN_ISSUED) {
            UI.await = AW_PLUGIN;
        } else if (r == URDOS_UI_PLUGIN_AGAIN) {
            UI.pending = P_PLUGIN;
        } else {
            plugin_done(card, code);
        }
        return true;
    }
    default:
        break;
    }
    /* Queued events, in their order, once the interpreter is idle again (clause 4.4). */
    if (UI.page_len == 0u && UI.state == URDOS_UI_STATE_IDLE && UI.incoming_len == 0u && UI.event_count > 0u) {
        uint8_t event = UI.events[0];
        uint8_t id[0x100];
        uint16_t len = 0u;

        memmove(&UI.events[0], &UI.events[1], (size_t)(URDOS_UI_EVENTS_MAX - 1u));
        UI.event_count = (uint8_t)(UI.event_count - 1u);
        UI.events[URDOS_UI_EVENTS_MAX - 1u] = 0u;
        if (event_page(card, event, id, &len)) {
            (void)urdos_ui_activate_page(card, id, len);
        }
        return true;
    }
    return false;
}

static void ui_run(urdos_card *card)
{
    unsigned steps;

    /*
     * Row A227: an ADM Request's refresh (TS 31.114 v8.0.0 clause 6.1.1 b1 menu, b2 events), once the request is done;
     * before the first TERMINAL PROFILE the initialisation publishes everything.
     */
    if ((UI.menu_refresh_due || UI.events_refresh_due) && UI.initialised && UI.state != URDOS_UI_STATE_ADMINISTRATION) {
        bool menu = UI.menu_refresh_due;
        bool events = UI.events_refresh_due;

        UI.menu_refresh_due = false;
        UI.events_refresh_due = false;
        urdos_ui_publish(card, menu, events);
    }

    if (UI.await != AW_NONE) {
        /* A command of ours that ended without its outcome reaching us (a new card session of the terminal): it is gone. */
        UI.await = AW_NONE;
        if (UI.pending == P_NONE) {
            UI.pending = P_QUIT;
        }
    }
    /*
     * The page a UIO Pull Request asked for (the receiver took it only in the wait state, with its RequestID): the wait state
     * ends and it is rendered, at the anchor "go back" asked for (clause 4.2.3, Figure 4.1).
     */
    if (UI.incoming_len > 0u && UI.incoming_kind == URDOS_UI_INCOMING_PULL) {
        uint8_t target[URDOS_UI_HISTORY_REF] = { 0 };
        uint8_t target_len = UI.target_len;

        memcpy(target, card->ota_octets.ui->ui_target, target_len);
        UI.waiting = false;
        UI.waits = 0u;
        UI.target_len = 0u;
        UI.pending = P_NONE;
        (void)start_incoming(card, target, target_len);
    }
    /* A push (TS 31.114 v8.0.0 Table 5.5): idle, rendered; while an Administration Message's answer waits, after it; else asked. */
    if (UI.incoming_len > 0u && UI.incoming_kind == URDOS_UI_INCOMING_PUSH && UI.pending != P_WAITING) {
        if (UI.state == URDOS_UI_STATE_ADMINISTRATION) {
            return;
        }
        if (UI.page_len == 0u && UI.pending == P_NONE) {
            start_push(card);
        } else if (UI.resume == P_NONE) {
            UI.resume = UI.pending;
            if (ask_push(card)) {
                UI.pending = P_NONE;
                return;
            }
            UI.pending = UI.resume;
            UI.resume = P_NONE;
            UI.incoming_len = 0u;
        }
    }
    if (UI.incoming_len > 0u && UI.incoming_kind == URDOS_UI_INCOMING_PUSH && UI.pending == P_WAITING) {
        UI.resume = UI.pending;
        if (ask_push(card)) {
            UI.pending = P_NONE;
            return;
        }
        UI.pending = UI.resume;
        UI.resume = P_NONE;
        UI.incoming_len = 0u;
    }
    /* Bounded: a page that issues nothing for URDOS_UI_STEPS_MAX turns is stopped. */
    for (steps = 0u; steps < URDOS_UI_STEPS_MAX; steps++) {
        if (card->proactive.state != URDOS_PROACTIVE_IDLE || UI.await != AW_NONE || !turn(card)) {
            return;
        }
    }
    stop(card, URDOS_UI_ERR_GENERAL_UNSPECIFIC);
    (void)turn(card);
}

/*
 * Row A223, A227: the menu entries and events published (urdos/usat_machine.h). The menu: the records of clause
 * 6.1.2.4 in their order, each one's page identification kept first and its text rendered after (rendering reads the store
 * again); a record whose identification or text does not fit its slot, or whose text does not render, is not published
 * (register page UX-56, Limits). The events: the event identifiers of clause 6.1.2.6's records that the toolkit runtime
 * knows (clause 8.25's '00' to '3F'); 'A0' is the interpreter's own.
 */
void urdos_ui_publish(urdos_card *card, bool menu, bool events)
{
    uint8_t *buf;
    uint16_t n = 0u;
    uint16_t at = 1u;
    urdos_ui_record r;
    uint8_t count = 0u;
    uint8_t i;
    bool loaded = urdos_ui_item_load(card, URDOS_UI_ITEM_DATA, &buf, &n);

    if (events) {
        uint64_t set = 0u;

        while (loaded && urdos_ui_record_next(buf, n, &at, &r)) {
            if (r.kind == URDOS_UI_REC_EVENT && r.key_len == 1u && r.key[0] < 64u) {
                set |= (uint64_t)1u << r.key[0];
            }
        }
        UI.published_events = set;
    }
    if (menu) {
        at = 1u;
        while (loaded && count < URDOS_UI_MENU_MAX && urdos_ui_record_next(buf, n, &at, &r)) {
            uint8_t *slot = card->ota_octets.ui->ui_menu[count];

            if (r.kind != URDOS_UI_REC_MENU_TEXT || r.key_len == 0u || r.key_len > URDOS_UI_MENU_ID_MAX) {
                continue;
            }
            urdos_wipe(slot, URDOS_UI_MENU_SLOT);
            slot[0] = r.key_len;
            memcpy(&slot[2], r.key, r.key_len);
            count++;
        }
        UI.menu_count = 0u;
        for (i = 0u; i < count; i++) {
            uint8_t id[URDOS_UI_MENU_ID_MAX];
            uint8_t text[OBJECTS_MAX];
            uint8_t type = URDOS_UI_TYPE_SMS_DEFAULT;
            uint16_t len = 0u;
            uint16_t alen;
            uint8_t id_len = card->ota_octets.ui->ui_menu[i][0];
            uint8_t *slot = card->ota_octets.ui->ui_menu[UI.menu_count];

            memcpy(id, &card->ota_octets.ui->ui_menu[i][2], id_len);
            if (!stored_text(card, URDOS_UI_REC_MENU_TEXT, id, id_len, text, sizeof(text), &len, &type)) {
                continue;
            }
            alen = alpha_of(type, text, len, &slot[2u + URDOS_UI_MENU_ID_MAX], URDOS_UI_MENU_TEXT_MAX);
            if (alen == 0xFFFFu) {
                continue;
            }
            slot[0] = id_len;
            slot[1] = (uint8_t)alen;
            memmove(&slot[2], id, id_len);
            UI.menu_count = (uint8_t)(UI.menu_count + 1u);
        }
        for (i = UI.menu_count; i < URDOS_UI_MENU_MAX; i++) {
            urdos_wipe(card->ota_octets.ui->ui_menu[i], URDOS_UI_MENU_SLOT);
        }
        /* While the runtime shows a profile being installed it takes no change: published again at a later turn. */
        if (!urdos_toolkit_menu_changed(card)) {
            UI.menu_refresh_due = true;
        }
    }
    if (events) {
        urdos_toolkit_events_changed(card);
    }
}

void urdos_ui_attach(urdos_card *card, urdos_ui_octets *place)
{
    if (place != NULL) {
        urdos_wipe(place, sizeof(*place));
    }
    card->ota_octets.ui = place;
}

const char *urdos_ui_refused(const urdos_card *card)
{
    return (card->ota_octets.ui == NULL) ? URDOS_UI_NO_MEMORY : NULL;
}

/* A new card session of the terminal (TERMINAL PROFILE): a page being rendered has lost its proactive session. */
static void ui_on_profile(urdos_card *card)
{
    /* No memory, no start (urdos_ui_refused). */
    if (urdos_ui_refused(card) != NULL) {
        return;
    }
    if (UI.page_len > 0u || UI.await != AW_NONE || UI.pending != P_NONE) {
        urdos_ui_machine_quit(card);
    }
    /*
     * Row A227: the initialisation is the card session's first TERMINAL PROFILE (a card reset clears the RAM,
     * core/src/card.c, and so does a profile switch without REFRESH: register page UX-56). Its menu and events are published
     * then and stay until an ADM Request's refresh or the next reset (TS 31.114 v8.0.0 clause 6.1.1); a later TERMINAL
     * PROFILE of the same session is sent the same (the runtime's SET UP MENU and SET UP EVENT LIST) and no 'A0'.
     */
    if (UI.initialised) {
        return;
    }
    UI.initialised = true;
    UI.menu_refresh_due = false;
    UI.events_refresh_due = false;
    urdos_ui_publish(card, true, true);
    /* TS 31.114 v8.0.0 clause 6.1.2.6: the event 'A0', "USAT Interpreter initialisation", "Issued once per initialisation". */
    (void)urdos_ui_activate_event(card, URDOS_UI_EVENT_INITIALISATION);
}

static urdos_sw ui_on_event(urdos_card *card, uint8_t event, const uint8_t *objects, uint16_t len)
{
    (void)objects;
    (void)len;
    return (urdos_sw)urdos_ui_activate_event(card, event);
}

/* Row A223: the runtime's hooks for what the interpreter published. */
static uint64_t ui_events(const urdos_card *card)
{
    return card->ota.ui.published_events;
}

static bool ui_menu_item(const urdos_card *card, uint8_t index, uint8_t *text, uint16_t cap, uint16_t *len)
{
    const uint8_t *slot;

    if (index >= card->ota.ui.menu_count || index >= URDOS_UI_MENU_MAX) {
        return false;
    }
    slot = card->ota_octets.ui->ui_menu[index];
    if (slot[1] > cap) {
        return false;
    }
    memcpy(text, &slot[2u + URDOS_UI_MENU_ID_MAX], slot[1]);
    *len = slot[1];
    return true;
}

/*
 * TS 31.113 v8.0.0 clause 4.4: a menu item's page rendered when the interpreter is idle. While it is not, the terminal is
 * asked to send MENU SELECTION again ('93 00', TS 102 221 v18.4 clause 10.2.1.2 Table 10.8; register page UX-56). The entries offer no
 * help (the Help request is answered '90 00' and does nothing).
 */
static urdos_sw ui_on_menu(urdos_card *card, uint8_t index, bool help)
{
    uint8_t id[URDOS_UI_MENU_ID_MAX];
    uint8_t id_len;

    if (help || index >= UI.menu_count || index >= URDOS_UI_MENU_MAX) {
        return URDOS_SW_OK;
    }
    if (UI.page_len > 0u || UI.incoming_len > 0u || UI.event_count > 0u || UI.state != URDOS_UI_STATE_IDLE || UI.pending != P_NONE
        || UI.await != AW_NONE) {
        return URDOS_SW_TOOLKIT_BUSY;
    }
    id_len = card->ota_octets.ui->ui_menu[index][0];
    memcpy(id, &card->ota_octets.ui->ui_menu[index][2], id_len);
    (void)urdos_ui_activate_page(card, id, id_len);
    return URDOS_SW_OK;
}

static const urdos_toolkit_dynamic ui_dynamic = { ui_events, ui_menu_item, ui_on_menu };

const urdos_toolkit_application urdos_ui_application = {
    URDOS_UI_OWNER, NULL, 0u, 0u, ui_on_profile, ui_on_outcome, ui_on_event, NULL, ui_run, NULL, &ui_dynamic,
};
