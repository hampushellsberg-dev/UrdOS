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
 * UrdOS: the toolkit runtime. The applications of a build, the event list and the timers they share,
 * and the commands the card issues for them: SET UP EVENT LIST, TIMER MANAGEMENT, PROVIDE LOCAL
 * INFORMATION and REFRESH. TS 102 223 v18.3 clauses 6.4.7, 6.4.15, 6.4.16, 6.4.21, 7.4 and 7.5;
 * which of them the card issues is SGP.32 v1.3 Annex A.2 Table 30.
 *
 * The CAT runtime of TS 102 241 v18.1 clause 6 (pages 14 to 29) beside them. The Toolkit applets are
 * entries of the Toolkit Registry (clause 6.3), their records kept by the port (urdos_tk_store), and
 * share the proactive session and the event table with the C applications: an event goes to the C
 * applications that asked for it first, then to the applets registered to it by priority and newest
 * installation (clause 6.1); the system proactive commands SET UP MENU, SET UP EVENT LIST, POLL INTERVAL
 * and POLLING OFF are the runtime's (clause 6.7.1), issued when no proactive session is ongoing.
 */
#include <string.h>

#include "internal.h"
#include "urdos/cat.h"
#include "urdos/ctlv.h"
#include "urdos/bip.h"
#include "urdos/ipae.h"
#include "urdos/platform.h"
#include "urdos/usim_toolkit.h"

/* The owner of the runtime's own commands (its SET UP EVENT LIST). */
#define OWNER_RUNTIME URDOS_OWNER_RUNTIME
/* The card sets "comprehension required" on the objects its commands have to carry. */
#define CR 0x80u
/* The events of clause 8.25 are '00' to '22'. */
#define EVENTS 35u
/* No entry. */
#define NO_ENTRY 0xFFu

/* TS 101 220 v19 Table 7.23 tags the runtime writes or reads (bits 1 to 7). */
#define TAG_DURATION 0x04u
#define TAG_ALPHA 0x05u
#define TAG_ITEM 0x0Fu
#define TAG_ITEM_IDENTIFIER 0x10u
#define TAG_RESULT_OF_CONTROL 0x11u /* "Call control result tag", 8.97: the Poll Interval Negotiation result too */
#define TAG_FILE_LIST 0x12u
#define TAG_HELP_REQUEST 0x15u
#define TAG_ITEMS_NEXT_ACTION 0x18u
#define TAG_ICON 0x1Eu
#define TAG_ITEM_ICON_LIST 0x1Fu
#define TAG_C_APDU 0x22u
#define TAG_AID 0x2Fu
#define TAG_CHANNEL_STATUS 0x38u
#define TAG_FILE_UPDATE 0x3Bu
#define TAG_SERVICE_RECORD 0x41u
#define TAG_TEXT_ATTRIBUTE 0x50u
#define TAG_ITEM_TEXT_ATTRIBUTE_LIST 0x51u
/* The commands of clause 9.4 the runtime adds (cat.h has the others). */
#define CMD_POLL_INTERVAL 0x03u
#define CMD_POLLING_OFF 0x04u
#define CMD_SET_UP_MENU 0x25u
#define CMD_DECLARE_SERVICE 0x47u

/* The default image has no toolkit application (the IPAe comes with G8). */
static const urdos_toolkit_application *const no_applications[] = { NULL };
const urdos_toolkit_application *const *urdos_toolkit_applications = no_applications;

void urdos_toolkit_set_applets(urdos_card *card, const urdos_tk_applets *applets, const urdos_tk_store *store)
{
    card->toolkit.applets = applets;
    card->toolkit.store = store;
}

void urdos_toolkit_clear(urdos_card *card)
{
    const urdos_tk_applets *applets = card->toolkit.applets;
    const urdos_tk_store *store = card->toolkit.store;

    /* An applet that waits in send() is not resumed in the new card session (TS 102 223 v18.3 clause 6.5.1). */
    if (applets != NULL && applets->drop != NULL) {
        applets->drop(card, NO_ENTRY);
    }
    memset(&card->toolkit, 0, sizeof(card->toolkit));
    /* The Terminal capability template belongs to the card session that sent it (TS 102 221 v18.4 clause 11.1.19.2.1). */
    memset(&card->terminal_capability, 0, sizeof(card->terminal_capability));
    card->toolkit.applets = applets;
    card->toolkit.store = store;
    card->toolkit.suspended = NO_ENTRY;
    card->toolkit.pha_last = NO_ENTRY;
    /* TS 102 241 v18.1 clause 6.2: the first APDU of the new card session triggers EVENT_FIRST_COMMAND_AFTER_ATR. */
    card->toolkit.first_due = true;
    /*
     * The IPAe's state goes with the toolkit's; an IpaeActivationRequest stays while the terminal's TERMINAL CAPABILITY does
     * (a change of profiles without REFRESH), not over a reset, which clears the capability first (card.c).
     */
    urdos_ipae_clear(card, card->terminal.capability_received);
}

bool urdos_terminal_offers(const urdos_card *card, uint8_t byte, uint8_t bit)
{
    if (!card->terminal.profile_received || byte == 0u || byte > card->terminal.profile_len || bit == 0u || bit > 8u) {
        return false;
    }
    return (card->terminal.profile[byte - 1u] & (uint8_t)(1u << (bit - 1u))) != 0u;
}

/* The bit of the profile an event needs (clause 5.2): URDOS_TK_EVENT_PROFILE_TABLE; no event outside it is listed. */
static bool event_offered(const urdos_card *card, uint8_t event)
{
#define URDOS_TK_EVENT_BIT(code, byte, bit)                \
    if (event == (code)) {                                 \
        return urdos_terminal_offers(card, (byte), (bit)) && \
               (event != 0x14u || urdos_terminal_offers(card, 25u, 8u)) && \
               (event != 0x1Bu || urdos_terminal_offers(card, 31u, 8u)); \
    }
    URDOS_TK_EVENT_PROFILE_TABLE(URDOS_TK_EVENT_BIT)
#undef URDOS_TK_EVENT_BIT
    {
        /* TS 31.130's Event downloads, offered by any of their bits (TS 31.111 v19.4 clause 5.2). */
        bool any = false;

#define URDOS_USAT_EVENT_BIT(code, byte, bit) any = any || (event == (code) && urdos_terminal_offers(card, (byte), (bit)));
        URDOS_USAT_EVENT_PROFILE_TABLE(URDOS_USAT_EVENT_BIT)
#undef URDOS_USAT_EVENT_BIT
        return any;
    }
}

static bool asks(const urdos_card *card, const urdos_toolkit_application *app, uint8_t event)
{
    uint8_t i;

    for (i = 0u; i < app->event_count; i++) {
        if (app->events[i] == event) {
            return true;
        }
    }
    /* Row A223: and the events it asks for at run time (the USAT Interpreter's Install Event, TS 31.114 6.1.2.6). */
    return app->dynamic != NULL && app->dynamic->events != NULL && event < 64u && ((app->dynamic->events(card) >> event) & 1u) != 0u;
}

bool urdos_toolkit_offers_command(const urdos_card *card, uint8_t type)
{
    return card->terminal.profile_received && urdos_cat_profile_offers_command(card->terminal.profile, card->terminal.profile_len, type);
}

static const urdos_toolkit_application *application(uint8_t id)
{
    const urdos_toolkit_application *const *app;

    for (app = urdos_toolkit_applications; *app != NULL; app++) {
        if ((*app)->id == id) {
            return *app;
        }
    }
    return NULL;
}

static bool active(const urdos_card *card, const urdos_toolkit_application *app)
{
    return app->active == NULL || app->active(card);
}

/* ---- the registry's records (clause 6.3) ------------------------------------------------------------------------ */

#define AT(field) ((uint16_t)offsetof(urdos_tk_record, field))

bool urdos_toolkit_record_read(urdos_card *card, uint8_t entry, uint16_t at, uint8_t *out, uint16_t len)
{
    const urdos_tk_store *st = card->toolkit.store;

    if (st == NULL || st->read == NULL || entry >= URDOS_TK_ENTRIES_MAX || at > sizeof(urdos_tk_record) ||
        len > sizeof(urdos_tk_record) - at) {
        return false;
    }
    return st->read(st->ctx, entry, at, out, len);
}

bool urdos_toolkit_record_write(urdos_card *card, uint8_t entry, uint16_t at, const uint8_t *data, uint16_t len)
{
    const urdos_tk_store *st = card->toolkit.store;

    if (st == NULL || st->write == NULL || entry >= URDOS_TK_ENTRIES_MAX || at > sizeof(urdos_tk_record) ||
        len > sizeof(urdos_tk_record) - at) {
        return false;
    }
    return st->write(st->ctx, entry, at, data, len);
}

static uint8_t rec_u8(urdos_card *card, uint8_t entry, uint16_t at)
{
    uint8_t v = 0u;

    return urdos_toolkit_record_read(card, entry, at, &v, 1u) ? v : 0u;
}

static uint16_t rec_u16(urdos_card *card, uint8_t entry, uint16_t at)
{
    uint8_t v[2] = { 0u, 0u };

    (void)urdos_toolkit_record_read(card, entry, at, v, 2u);
    return (uint16_t)((uint16_t)(v[0] << 8) | v[1]);
}

static bool rec_put_u8(urdos_card *card, uint8_t entry, uint16_t at, uint8_t v)
{
    return urdos_toolkit_record_write(card, entry, at, &v, 1u);
}

static bool rec_put_u16(urdos_card *card, uint8_t entry, uint16_t at, uint16_t v)
{
    uint8_t b[2];

    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)v;
    return urdos_toolkit_record_write(card, entry, at, b, 2u);
}

static bool used(urdos_card *card, uint8_t entry)
{
    return rec_u8(card, entry, AT(used)) == URDOS_TK_RECORD_USED;
}

static uint16_t menu_at(uint8_t i)
{
    return (uint16_t)(AT(menu) + (uint16_t)i * sizeof(urdos_tk_menu));
}

static uint16_t file_at(uint8_t i)
{
    return (uint16_t)(AT(files) + (uint16_t)i * sizeof(urdos_tk_file));
}

/* Whether a positive event of Table 1 is set in the record (its bit; -1 and the test events in the flags). */
static bool event_bit(urdos_card *card, uint8_t entry, int16_t event)
{
    uint8_t b;

    if (event == URDOS_TK_EVENT_UNRECOGNIZED_ENVELOPE) {
        return (rec_u8(card, entry, AT(flags)) & URDOS_TK_REC_UNRECOGNIZED) != 0u;
    }
    if (event == URDOS_TK_EVENT_TEST_EXTERNAL_FILE_READ) {
        return (rec_u8(card, entry, AT(flags)) & URDOS_TK_REC_TEST_READ) != 0u;
    }
    if (event == URDOS_TK_EVENT_TEST_RX_APDU) {
        return (rec_u8(card, entry, AT(flags)) & URDOS_TK_REC_TEST_RX) != 0u;
    }
    if (event <= 0 || event >= URDOS_TK_EVENT_BITS) {
        return false;
    }
    b = rec_u8(card, entry, (uint16_t)(AT(events) + (uint16_t)event / 8u));
    return (((unsigned)b >> ((unsigned)event % 8u)) & 1u) != 0u;
}

static bool event_bit_put(urdos_card *card, uint8_t entry, int16_t event, bool on)
{
    uint16_t at;
    uint8_t b;
    uint8_t mask;

    if (event == URDOS_TK_EVENT_UNRECOGNIZED_ENVELOPE || event == URDOS_TK_EVENT_TEST_EXTERNAL_FILE_READ ||
        event == URDOS_TK_EVENT_TEST_RX_APDU) {
        mask = event == URDOS_TK_EVENT_UNRECOGNIZED_ENVELOPE ? URDOS_TK_REC_UNRECOGNIZED
               : event == URDOS_TK_EVENT_TEST_EXTERNAL_FILE_READ ? URDOS_TK_REC_TEST_READ
                                                                 : URDOS_TK_REC_TEST_RX;
        at = AT(flags);
    } else if (event > 0 && event < URDOS_TK_EVENT_BITS) {
        mask = (uint8_t)(1u << ((uint16_t)event % 8u));
        at = (uint16_t)(AT(events) + (uint16_t)event / 8u);
    } else {
        return false;
    }
    b = rec_u8(card, entry, at);
    b = on ? (uint8_t)(b | mask) : (uint8_t)(b & ~mask);
    return rec_put_u8(card, entry, at, b);
}

/* The applet of an entry is selectable (clause 6.1: "only trigger a Toolkit applet if it is in the selectable state"). */
static bool selectable(urdos_card *card, uint8_t entry)
{
    const urdos_tk_applets *a = card->toolkit.applets;

    return used(card, entry) && a != NULL && a->selectable != NULL && a->selectable(card, entry);
}

/*
 * Whether entry a comes before entry b: the higher priority ('01' the highest, 8.2.1.3.2.6), then the newer installation
 * (clause 6.1: "the most recent applet is activated first").
 */
static bool before(urdos_card *card, uint8_t a, uint8_t b)
{
    uint8_t pa = rec_u8(card, a, AT(priority));
    uint8_t pb = rec_u8(card, b, AT(priority));

    if (pa != pb) {
        return pa < pb;
    }
    return rec_u16(card, a, AT(installed)) > rec_u16(card, b, AT(installed));
}

/* The entries of `set` (bit e: entry e) in the order of triggering; how many. */
static uint8_t in_order(urdos_card *card, uint16_t set, uint8_t *order)
{
    uint8_t n = 0u;
    uint8_t e;

    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if ((set & (1u << e)) != 0u) {
            uint8_t k = n;

            /* Insertion: at most 16, and no recursion. */
            while (k > 0u && before(card, e, order[k - 1u])) {
                order[k] = order[k - 1u];
                k--;
            }
            order[k] = e;
            n++;
        }
    }
    return n;
}

bool urdos_toolkit_entry_of(urdos_card *card, uint16_t instance, uint8_t *entry)
{
    uint8_t e;

    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (used(card, e) && rec_u16(card, e, AT(instance)) == instance) {
            *entry = e;
            return true;
        }
    }
    return false;
}

/* Bit `n` of an event set, for an event of clause 8.25 ('00' to '22'). */
static uint64_t bit64(uint8_t n)
{
    return (uint64_t)1u << (n & 0x3Fu);
}

/* The events of clause 8.25 the selectable applets' registrations ask the terminal for (clause 6.7.1.2). */
static uint64_t applets_ask(urdos_card *card)
{
    uint64_t asked = 0u;
    uint8_t e;

    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (!selectable(card, e)) {
            continue;
        }
#define URDOS_TK_ASKED_ROW(first, last, name, raised, detail)                                             \
        if ((raised) == URDOS_TK_BY_EVENT_DOWNLOAD && (first) == (last) && event_bit(card, e, (first)) && \
            (detail) < EVENTS) {                                                                         \
            asked |= bit64((uint8_t)(detail));                                                            \
        }
        URDOS_TK_EVENT_TABLE(URDOS_TK_ASKED_ROW)
#undef URDOS_TK_ASKED_ROW
        /* TS 31.130 v19.2.0 clause 6.7: "the EVENT_EVENT_DOWNLOAD_* defined in this specification" as well. */
#define URDOS_USAT_ASKED_ROW(event, name, raised, detail)                                                   \
        if ((raised) == URDOS_TK_BY_EVENT_DOWNLOAD && event_bit(card, e, (event)) && (detail) < EVENTS) { \
            asked |= bit64((uint8_t)(detail));                                                            \
        }
        URDOS_USAT_EVENT_TABLE(URDOS_USAT_ASKED_ROW)
#undef URDOS_USAT_ASKED_ROW
    }
    return asked;
}

/* The events the active applications and the selectable applets ask for, as far as the profile offers them. */
/*
 * Data available and Channel status are the OS's own session trigger events, asked in
 * every list of a card that runs toolkit applications (a build whose list is empty
 * opens no channel of its own), whichever of them is in the build and whether or not
 * the IPAe is active; as every event, only as far as the TERMINAL PROFILE offers it
 * (TS 102 223 v18.3 clause 6.4.16). One the OS alone asked for, on a channel nobody
 * owns, is answered '90 00' and goes no further (applications_envelope).
 */
#define OS_SESSION_EVENTS (((uint64_t)1u << URDOS_CAT_EVENT_DATA_AVAILABLE) | ((uint64_t)1u << URDOS_CAT_EVENT_CHANNEL_STATUS))

static uint64_t events_asked(urdos_card *card)
{
    const urdos_toolkit_application *const *app;
    uint64_t asked = applets_ask(card) | ((*urdos_toolkit_applications != NULL) ? OS_SESSION_EVENTS : 0u);
    uint64_t offered = 0u;
    uint8_t event;

    for (event = 0u; event < EVENTS; event++) {
        for (app = urdos_toolkit_applications; *app != NULL; app++) {
            if (asks(card, *app, event) && active(card, *app)) {
                asked |= (uint64_t)1u << event;
            }
        }
        if (event_offered(card, event)) {
            offered |= (uint64_t)1u << event;
        }
    }
    return asked & offered;
}

void urdos_toolkit_events_changed(urdos_card *card)
{
    uint64_t asked = events_asked(card);

    if (!card->terminal.profile_received || asked == card->toolkit.asked) {
        return;
    }
    card->toolkit.asked = asked;
    /*
     * Clause 6.4.16: a new list whenever the set changes; an empty set is the null Event list that
     * removes the one the terminal holds (clause 6.6.16, page 87), owed only when the terminal holds one.
     */
    card->toolkit.list_owed = (asked != 0u || card->toolkit.listed != 0u || card->toolkit.registered != 0u) &&
                              urdos_terminal_offers(card, 5u, 1u);
}

/* ---- system proactive commands (clause 6.7.1) --------------------------------------------------------------------- */

static void raise_plain(urdos_card *card, int16_t event, uint8_t tag, const uint8_t *value, uint16_t len);

/* Row A223: whether an active C application of the list has a menu entry now (urdos_toolkit_dynamic.menu_item). */
static bool app_has_items(const urdos_card *card)
{
    const urdos_toolkit_application *const *app;
    uint8_t text[URDOS_TK_MENU_TEXT_MAX];
    uint16_t len = 0u;

    for (app = urdos_toolkit_applications; *app != NULL; app++) {
        if ((*app)->dynamic != NULL && (*app)->dynamic->menu_item != NULL && active(card, *app)
            && (*app)->dynamic->menu_item(card, 0u, text, sizeof(text), &len)) {
            return true;
        }
    }
    return false;
}

/* Whether some selectable applet has an enabled, initialised menu entry, or a C application one. */
static bool menu_has_items(urdos_card *card)
{
    uint8_t e;
    uint8_t i;

    if (app_has_items(card)) {
        return true;
    }

    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (!selectable(card, e)) {
            continue;
        }
        for (i = 0u; i < URDOS_TK_MENU_PER_ENTRY; i++) {
            uint8_t f = rec_u8(card, e, (uint16_t)(menu_at(i) + offsetof(urdos_tk_menu, flags)));

            if ((f & (URDOS_TK_MENU_INITIALIZED | URDOS_TK_MENU_ENABLED)) == (URDOS_TK_MENU_INITIALIZED | URDOS_TK_MENU_ENABLED) &&
                rec_u8(card, e, (uint16_t)(menu_at(i) + offsetof(urdos_tk_menu, rank))) != 0u) {
                return true;
            }
        }
    }
    return false;
}

/* The system poll interval (clause 6.7.1.3): the shortest duration the applets registered to EVENT_STATUS_COMMAND asked. */
static uint16_t poll_wanted(urdos_card *card)
{
    uint16_t best = 0u;
    uint8_t e;

    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        uint16_t d;

        if (!selectable(card, e) || !event_bit(card, e, URDOS_TK_EVENT_STATUS_COMMAND)) {
            continue;
        }
        d = rec_u16(card, e, AT(poll));
        /* POLL_SYSTEM_DURATION: the runtime chooses; the negotiated duration, else 30 s. */
        if (d == URDOS_TK_POLL_SYSTEM) {
            d = card->toolkit.poll_negotiated != 0u ? card->toolkit.poll_negotiated : 30u;
        }
        if (d != 0u && (best == 0u || d < best)) {
            best = d;
        }
    }
    return best;
}

/* What the runtime owes of its system commands now (at the start of a CAT session and on every change). */
/* The records shown are a dormant profile's (urdos_tk_store.dormant): nothing is owed to the terminal for them. */
static bool dormant(const urdos_card *card)
{
    return card->toolkit.store != NULL && card->toolkit.store->dormant != NULL && card->toolkit.store->dormant(card->toolkit.store->ctx);
}

static void system_recompute(urdos_card *card, bool session_start)
{
    uint16_t poll;

    if (!card->terminal.profile_received) {
        return;
    }
    urdos_toolkit_events_changed(card);
    /* SET UP MENU: at the start when there is an item, then on every change (the caller says so). */
    if (session_start) {
        card->toolkit.menu_owed = menu_has_items(card) && urdos_terminal_offers(card, 4u, 6u);
    }
    poll = poll_wanted(card);
    if (session_start) {
        card->toolkit.poll_owed = poll != 0u && urdos_terminal_offers(card, 3u, 6u);
    } else if (poll != card->toolkit.poll_sent) {
        card->toolkit.poll_owed = urdos_terminal_offers(card, 3u, poll != 0u ? 6u : 7u) ||
                                  (poll == 0u && urdos_terminal_offers(card, 3u, 6u));
    }
}

/* A menu entry changed, was added or removed, or EF.SUME was updated: SET UP MENU again (clause 6.7.1.1). */
static void menu_changed(urdos_card *card)
{
    if (dormant(card)) {
        return;
    }
    if (card->terminal.profile_received && urdos_terminal_offers(card, 4u, 6u) && (card->toolkit.menu_sent || menu_has_items(card))) {
        card->toolkit.menu_owed = true;
    }
}

bool urdos_toolkit_menu_changed(urdos_card *card)
{
    if (dormant(card)) {
        return false;
    }
    menu_changed(card);
    return true;
}

void urdos_toolkit_profile(urdos_card *card)
{
    const urdos_toolkit_application *const *app;
    uint64_t asked;

    /*
     * A new CAT session of the terminal, which keeps no event list from before it (a polling terminal
     * forgets it at every bring-up): the list the applications ask for, as far as the profile offers
     * its events, is owed again (clause 6.4.16), if the profile offers SET UP EVENT LIST at all.
     */
    asked = events_asked(card);
    card->toolkit.asked = asked;
    card->toolkit.listed = 0u;
    card->toolkit.registered = 0u;
    card->toolkit.list_owed = asked != 0u && urdos_terminal_offers(card, 5u, 1u);
    card->toolkit.menu_sent = false;
    card->toolkit.poll_sent = 0u;
    /* A new CAT session holds none of the C applications' channels (the applets' are entry_outcome's). */
    {
        unsigned t;

        for (t = 0u; t < URDOS_TK_CHANNELS; t++) {
            if (card->toolkit.channel_owner[t] != 0u && !URDOS_TK_OWNER_IS_ENTRY(card->toolkit.channel_owner[t])) {
                card->toolkit.channel_owner[t] = 0u;
            }
        }
    }
    system_recompute(card, true);
    for (app = urdos_toolkit_applications; *app != NULL; app++) {
        if ((*app)->on_profile != NULL) {
            (*app)->on_profile(card);
        }
    }
    /* TS 102 241 v18.1 clause 6.2: "store the terminal profile and trigger all the Toolkit applet(s) registered". */
    raise_plain(card, URDOS_TK_EVENT_PROFILE_DOWNLOAD, 0u, NULL, 0u);
}

/* SET UP EVENT LIST (clause 6.6.16): the Event list, one byte per event, none twice (clause 8.25); empty to remove it. */
static bool issue_event_list(urdos_card *card)
{
    uint8_t events[EVENTS];
    uint8_t objects[2u + EVENTS];
    uint16_t at = 0u;
    uint16_t n = 0u;
    uint8_t event;

    for (event = 0u; event < EVENTS; event++) {
        if (((card->toolkit.asked >> event) & 1u) != 0u) {
            events[n++] = event;
        }
    }
    if (!urdos_ctlv_put(objects, sizeof(objects), &at, CR | URDOS_CAT_TAG_EVENT_LIST, events, n)
        || !urdos_proactive_issue(card, OWNER_RUNTIME, URDOS_CAT_SET_UP_EVENT_LIST, 0x00u, URDOS_CAT_DEVICE_TERMINAL, objects, at)) {
        return false;
    }
    card->toolkit.listed = card->toolkit.asked;
    return true;
}

/* An item of the Menu Entries' list, for the command: its entry and its menu slot. */
typedef struct {
    uint8_t entry;
    uint8_t slot;
    uint8_t rank;
} menu_item;

/* The items of SET UP MENU in the order of the list (clause 6.7.1.1): initialised, enabled, of a selectable applet. */
static uint8_t menu_items(urdos_card *card, menu_item *items)
{
    uint8_t n = 0u;
    uint8_t e;
    uint8_t i;

    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (!selectable(card, e)) {
            continue;
        }
        for (i = 0u; i < URDOS_TK_MENU_PER_ENTRY; i++) {
            uint16_t at = menu_at(i);
            uint8_t f = rec_u8(card, e, (uint16_t)(at + offsetof(urdos_tk_menu, flags)));
            uint8_t rank = rec_u8(card, e, (uint16_t)(at + offsetof(urdos_tk_menu, rank)));
            uint8_t k;

            if ((f & (URDOS_TK_MENU_INITIALIZED | URDOS_TK_MENU_ENABLED)) != (URDOS_TK_MENU_INITIALIZED | URDOS_TK_MENU_ENABLED) ||
                rank == 0u) {
                continue;
            }
            k = n;
            while (k > 0u && items[k - 1u].rank > rank) {
                items[k] = items[k - 1u];
                k--;
            }
            items[k].entry = e;
            items[k].slot = i;
            items[k].rank = rank;
            n++;
        }
    }
    return n;
}

/* EF.SUME under DF.TELECOM (TS 102 222 v17.1 clause 7.1): the title's COMPREHENSION-TLVs, in `out`; 0 when absent. */
static uint16_t sume(urdos_card *card, uint8_t *out, uint16_t cap)
{
    urdos_file_info info;
    urdos_node telecom;
    urdos_node ef;
    uint16_t len;
    uint16_t at = 0u;
    urdos_ctlv obj;

    if (!urdos_card_has_files(card)) {
        return 0u;
    }
    telecom = urdos_fs_child(card->fs, urdos_fs_mf(card->fs), 0x7F10u);
    ef = telecom == URDOS_NODE_NONE ? URDOS_NODE_NONE : urdos_fs_child(card->fs, telecom, 0x6F54u);
    if (ef == URDOS_NODE_NONE || !urdos_fs_info(card->fs, ef, &info)) {
        return 0u;
    }
    len = (uint16_t)(info.size < cap ? info.size : cap);
    if (!urdos_fs_read(card->fs, ef, 0u, out, len)) {
        return 0u;
    }
    /* What is whole of Alpha identifier, Icon identifier and Text Attribute; the 'FF' padding ends it. */
    while (at < len && out[at] != 0xFFu && urdos_ctlv_next(out, len, &at, &obj) == URDOS_CTLV_OK) {
    }
    return (at <= len) ? at : 0u;
}

/* The title objects of EF.SUME: its Alpha identifier, Icon identifier and Text Attribute, each where 6.6.7 puts it. */
static const uint8_t *sume_object(const uint8_t *t, uint16_t len, uint8_t tag, uint16_t *whole)
{
    uint16_t at = 0u;
    uint16_t start;
    urdos_ctlv obj;

    for (;;) {
        start = at;
        if (urdos_ctlv_next(t, len, &at, &obj) != URDOS_CTLV_OK) {
            return NULL;
        }
        if (!obj.three_byte && obj.tag == tag) {
            *whole = (uint16_t)(at - start);
            return &t[start];
        }
    }
}

/*
 * Row A223: the entries of the active C applications (urdos_toolkit_dynamic.menu_item) a SET UP MENU carries, after
 * the applets', in the order of the list: each its item identifier, from 'FF' down, its application and its index there.
 * No applet holds one of these: applets ask for '01' to '7F' and are given the first free value from '80' up (TS 102 226
 * v19 clause 8.2.1.3.2.3, urdos_toolkit_install), and the registry has fewer entries than the values between.
 */
_Static_assert(0x80u + URDOS_TK_ENTRIES_MAX * URDOS_TK_MENU_PER_ENTRY <= 0x100u - URDOS_TK_APP_ITEMS_MAX,
               "the applets' automatic item identifiers stay below the C applications'");
static uint8_t app_items(urdos_card *card, uint8_t map[URDOS_TK_APP_ITEMS_MAX][3])
{
    const urdos_toolkit_application *const *app;
    uint8_t text[URDOS_TK_MENU_TEXT_MAX];
    uint16_t len = 0u;
    uint8_t n = 0u;

    for (app = urdos_toolkit_applications; *app != NULL && n < URDOS_TK_APP_ITEMS_MAX; app++) {
        uint8_t index;

        if ((*app)->dynamic == NULL || (*app)->dynamic->menu_item == NULL || !active(card, *app)) {
            continue;
        }
        for (index = 0u; n < URDOS_TK_APP_ITEMS_MAX && (*app)->dynamic->menu_item(card, index, text, sizeof(text), &len); index++) {
            map[n][0] = (uint8_t)(0xFFu - n);
            map[n][1] = (*app)->id;
            map[n][2] = index;
            n++;
        }
    }
    return n;
}

/*
 * SET UP MENU's objects (clause 6.6.7, TS 102 241 v18.1 clause 6.7.1.1): the applets' `n` items, then `c` entries of the C
 * applications (`map`), which offer no help, no icon and no next action, and the default text attribute. False when they
 * do not fit `cap`.
 */
static bool menu_objects(urdos_card *card, const menu_item *items, uint8_t n, const uint8_t map[URDOS_TK_APP_ITEMS_MAX][3], uint8_t c,
                         uint8_t *objects, uint16_t cap, uint16_t *len, bool *help_out)
{
    static const uint8_t DEFAULT_ATTRIBUTE[4] = { 0x00u, 0x00u, 0x03u, 0x90u };
    uint8_t title[64];
    uint8_t value[URDOS_TK_MENU_TEXT_MAX + 1u];
    uint8_t list[1u + (URDOS_TK_ENTRIES_MAX * URDOS_TK_MENU_PER_ENTRY + URDOS_TK_APP_ITEMS_MAX) * 4u];
    uint16_t title_len = sume(card, title, sizeof(title));
    uint16_t at = 0u;
    uint16_t whole = 0u;
    const uint8_t *obj;
    uint8_t i;
    bool help = false;
    bool next = false;
    bool icons = n > 0u && c == 0u;
    bool not_self = false;
    bool attributes = false;

    /* Alpha identifier (M): EF.SUME's, else a null one (EF.SUME is optional, the object is not). */
    obj = sume_object(title, title_len, TAG_ALPHA, &whole);
    if (obj != NULL) {
        if (whole > cap) {
            return false;
        }
        memcpy(objects, obj, whole);
        objects[0] = (uint8_t)(objects[0] | CR);
        at = whole;
    } else if (!urdos_ctlv_put(objects, cap, &at, CR | TAG_ALPHA, NULL, 0u)) {
        return false;
    }
    if (n == 0u && c == 0u) {
        /* "If the Item data object for item 1 is a null data object ... remove the existing menu" (6.6.7). */
        if (!urdos_ctlv_put(objects, cap, &at, CR | TAG_ITEM, NULL, 0u)) {
            return false;
        }
    }
    for (i = 0u; i < n; i++) {
        uint16_t m = menu_at(items[i].slot);
        uint8_t l = rec_u8(card, items[i].entry, (uint16_t)(m + offsetof(urdos_tk_menu, text_len)));
        uint8_t f = rec_u8(card, items[i].entry, (uint16_t)(m + offsetof(urdos_tk_menu, flags)));

        if (l > URDOS_TK_MENU_TEXT_MAX) {
            return false;
        }
        value[0] = rec_u8(card, items[i].entry, (uint16_t)(m + offsetof(urdos_tk_menu, id)));
        if (!urdos_toolkit_record_read(card, items[i].entry, (uint16_t)(m + offsetof(urdos_tk_menu, text)), &value[1], l) ||
            !urdos_ctlv_put(objects, cap, &at, CR | TAG_ITEM, value, (uint16_t)(1u + l))) {
            return false;
        }
        help = help || (f & URDOS_TK_MENU_HELP) != 0u;
        next = next || rec_u8(card, items[i].entry, (uint16_t)(m + offsetof(urdos_tk_menu, next_action))) != 0u;
        icons = icons && rec_u8(card, items[i].entry, (uint16_t)(m + offsetof(urdos_tk_menu, icon_id))) != 0u;
        not_self = not_self || rec_u8(card, items[i].entry, (uint16_t)(m + offsetof(urdos_tk_menu, icon_qualifier))) != 0u;
        attributes = attributes || (f & URDOS_TK_MENU_ATTRIBUTE) != 0u;
    }
    for (i = 0u; i < c; i++) {
        const urdos_toolkit_application *owner = application(map[i][1]);
        uint16_t l = 0u;

        value[0] = map[i][0];
        if (owner == NULL || owner->dynamic == NULL || owner->dynamic->menu_item == NULL
            || !owner->dynamic->menu_item(card, map[i][2], &value[1], URDOS_TK_MENU_TEXT_MAX, &l) || l > URDOS_TK_MENU_TEXT_MAX
            || !urdos_ctlv_put(objects, cap, &at, CR | TAG_ITEM, value, (uint16_t)(1u + l))) {
            return false;
        }
    }
    /* Items Next Action Indicator (O): its comprehension required flag '0' (6.6.7); '00' for a C application's entry. */
    if (next) {
        for (i = 0u; i < n; i++) {
            list[i] = rec_u8(card, items[i].entry, (uint16_t)(menu_at(items[i].slot) + offsetof(urdos_tk_menu, next_action)));
        }
        memset(&list[n], 0, c);
        if (!urdos_ctlv_put(objects, cap, &at, TAG_ITEMS_NEXT_ACTION, list, (uint16_t)(n + c))) {
            return false;
        }
    }
    /* Icon identifier (O): the title's, from EF.SUME. */
    obj = sume_object(title, title_len, TAG_ICON, &whole);
    if (obj != NULL) {
        if (whole > cap - at) {
            return false;
        }
        memcpy(&objects[at], obj, whole);
        at = (uint16_t)(at + whole);
    }
    /* Item Icon identifier list (O): "if all the applets registered to the EVENT_MENU_SELECTION provide it" (Annex A). */
    if (icons) {
        list[0] = not_self ? 0x01u : 0x00u;
        for (i = 0u; i < n; i++) {
            list[1u + i] = rec_u8(card, items[i].entry, (uint16_t)(menu_at(items[i].slot) + offsetof(urdos_tk_menu, icon_id)));
        }
        if (!urdos_ctlv_put(objects, cap, &at, CR | TAG_ITEM_ICON_LIST, list, (uint16_t)(1u + n))) {
            return false;
        }
    }
    /* Text Attribute (O): the title's. */
    obj = sume_object(title, title_len, TAG_TEXT_ATTRIBUTE, &whole);
    if (obj != NULL) {
        if (whole > cap - at) {
            return false;
        }
        memcpy(&objects[at], obj, whole);
        at = (uint16_t)(at + whole);
    }
    /* Item Text Attribute List: "if a text attribute different from the default format is provided" (6.7.1.1). */
    if (attributes) {
        for (i = 0u; i < n; i++) {
            uint16_t m = menu_at(items[i].slot);

            if ((rec_u8(card, items[i].entry, (uint16_t)(m + offsetof(urdos_tk_menu, flags))) & URDOS_TK_MENU_ATTRIBUTE) != 0u) {
                (void)urdos_toolkit_record_read(card, items[i].entry, (uint16_t)(m + offsetof(urdos_tk_menu, attribute)), &list[4u * i], 4u);
            } else {
                memcpy(&list[4u * i], DEFAULT_ATTRIBUTE, 4u);
            }
        }
        for (i = 0u; i < c; i++) {
            memcpy(&list[4u * (n + i)], DEFAULT_ATTRIBUTE, 4u);
        }
        if (!urdos_ctlv_put(objects, cap, &at, CR | TAG_ITEM_TEXT_ATTRIBUTE_LIST, list, (uint16_t)(4u * (n + c)))) {
            return false;
        }
    }
    *len = at;
    *help_out = help;
    return true;
}

/*
 * SET UP MENU (clause 6.6.7, TS 102 241 v18.1 clause 6.7.1.1). Row A223: the C applications' entries that do not fit
 * the command beside the applets' are left out, from the last (register page UX-56, Limits).
 */
static bool issue_menu(urdos_card *card)
{
    menu_item items[URDOS_TK_ENTRIES_MAX * URDOS_TK_MENU_PER_ENTRY];
    uint8_t map[URDOS_TK_APP_ITEMS_MAX][3];
    uint8_t objects[URDOS_PROACTIVE_MAX];
    uint8_t n = menu_items(card, items);
    uint8_t c = app_items(card, map);
    uint16_t at = 0u;
    bool help = false;

    /* Clause 6.2 and the one slot: no round of shortening while no command can go. */
    if (!card->terminal.profile_received || card->proactive.state != URDOS_PROACTIVE_IDLE) {
        return false;
    }
    for (;;) {
        if (menu_objects(card, items, n, (const uint8_t (*)[3])map, c, objects, sizeof(objects), &at, &help)
            && urdos_proactive_issue(card, OWNER_RUNTIME, CMD_SET_UP_MENU, help ? 0x80u : 0x00u, URDOS_CAT_DEVICE_TERMINAL, objects, at)) {
            break;
        }
        /* Clause 8.6: bit 8 of the qualifier, help information available. A slot that is taken fails every round. */
        if (c == 0u) {
            return false;
        }
        c--;
    }
    card->toolkit.menu_sent = n > 0u || c > 0u;
    memcpy(card->toolkit.app_items, map, sizeof(map));
    card->toolkit.app_item_count = c;
    return true;
}

/* POLL INTERVAL (clause 6.6.6) with the system poll interval, or POLLING OFF (6.6.?) when no applet asks for one. */
static bool issue_poll(urdos_card *card)
{
    uint16_t poll = poll_wanted(card);
    uint8_t duration[2];
    uint8_t objects[4];
    uint16_t at = 0u;

    if (poll == 0u) {
        if (!urdos_terminal_offers(card, 3u, 7u)) {
            /* No POLLING OFF in the profile: a POLL INTERVAL does it (clause 6.7.1.3 allows either). */
            card->toolkit.poll_sent = 0u;
            return true;
        }
        if (!urdos_proactive_issue(card, OWNER_RUNTIME, CMD_POLLING_OFF, 0x00u, URDOS_CAT_DEVICE_TERMINAL, NULL, 0u)) {
            return false;
        }
        card->toolkit.poll_sent = 0u;
        return true;
    }
    /* Clause 8.8: seconds while they fit 255 units, else minutes. */
    if (poll <= 255u) {
        duration[0] = 0x01u;
        duration[1] = (uint8_t)poll;
    } else {
        duration[0] = 0x00u;
        duration[1] = (uint8_t)((poll + 59u) / 60u > 255u ? 255u : (poll + 59u) / 60u);
    }
    if (!urdos_ctlv_put(objects, sizeof(objects), &at, CR | TAG_DURATION, duration, 2u) ||
        !urdos_proactive_issue(card, OWNER_RUNTIME, CMD_POLL_INTERVAL, 0x00u, URDOS_CAT_DEVICE_TERMINAL, objects, at)) {
        return false;
    }
    card->toolkit.poll_sent = poll;
    return true;
}

/* A Duration object (clause 8.8) in seconds; 0 for one that is not. */
static uint16_t seconds_of(const uint8_t *v, uint16_t len)
{
    if (len < 2u || v[1] == 0u) {
        return 0u;
    }
    switch (v[0]) {
    case 0x00u:
        return (uint16_t)(v[1] * 60u);
    case 0x01u:
        return v[1];
    case 0x02u:
        return (uint16_t)((v[1] + 9u) / 10u);
    default:
        return 0u;
    }
}

/* ---- triggering (clause 6.1, Table 2) ----------------------------------------------------------------------------- */

typedef struct {
    int16_t event;
    bool reply_busy;
    bool envelope;
    bool envelope_response;
    bool proactive;
    uint8_t how_many;
} handler_row;

static const handler_row HANDLERS[] = {
#define URDOS_TK_HANDLER_ROW(event, busy, env, env_resp, proactive, how) { (event), (busy), (env), (env_resp), (proactive), (uint8_t)(how) },
    URDOS_TK_HANDLER_TABLE(URDOS_TK_HANDLER_ROW)
    /* TS 31.130 v19.2.0 Table 2 after TS 102 241's, and the CSG row it lacks (urdos/toolkit.h). */
    URDOS_USAT_HANDLER_TABLE(URDOS_TK_HANDLER_ROW)
    URDOS_USAT_CSG_ROW(URDOS_TK_HANDLER_ROW)
#undef URDOS_TK_HANDLER_ROW
};

static const handler_row *handlers_of(int16_t event)
{
    size_t i;

    for (i = 0u; i < sizeof(HANDLERS) / sizeof(HANDLERS[0]); i++) {
        if (HANDLERS[i].event == event) {
            return &HANDLERS[i];
        }
    }
    return NULL;
}

/* The current event's row while its applets run (urdos_tk_proactive_available reads it); NULL outside a trigger. */
static const handler_row *current_row(const urdos_card *card)
{
    return card->toolkit.pending.event != 0 ? handlers_of(card->toolkit.pending.event) : NULL;
}

bool urdos_tk_proactive_available(const urdos_card *card)
{
    const handler_row *row = current_row(card);

    /* Clause 6.6: not before the TERMINAL PROFILE, not while a command is pending; the event's text decides the rest. */
    return card->terminal.profile_received && card->proactive.state == URDOS_PROACTIVE_IDLE &&
           card->toolkit.suspended == NO_ENTRY && (row == NULL || row->proactive);
}

/* Whether the menu item `item` is one of the entry's (initialised). */
static bool owns_item(urdos_card *card, uint8_t entry, uint8_t item, bool help)
{
    uint8_t i;

    for (i = 0u; i < URDOS_TK_MENU_PER_ENTRY; i++) {
        uint16_t m = menu_at(i);
        uint8_t f = rec_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, flags)));

        if ((f & URDOS_TK_MENU_INITIALIZED) != 0u && rec_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, id))) == item) {
            /* "triggered by the EVENT_MENU_SELECTION_HELP_REQUEST event only if help is available" (clause 6.2). */
            return !help || (f & URDOS_TK_MENU_HELP) != 0u;
        }
    }
    return false;
}

/* Whether a TAR is one of the entry's (8.2.1.3.2.7, the TAR Value(s) given at INSTALL). */
static bool has_tar(urdos_card *card, uint8_t entry, const uint8_t tar[3])
{
    uint8_t tars[3u * URDOS_TK_TARS_MAX];
    uint8_t n = rec_u8(card, entry, AT(tar_count));
    uint8_t i;

    if (n > URDOS_TK_TARS_MAX || !urdos_toolkit_record_read(card, entry, AT(tars), tars, (uint16_t)(3u * n))) {
        return false;
    }
    for (i = 0u; i < n; i++) {
        if (memcmp(&tars[3u * i], tar, 3u) == 0) {
            return true;
        }
    }
    return false;
}

/* The entries an event triggers now (Table 2's last column), as a set. */
static uint16_t triggered_set(urdos_card *card, const urdos_tk_cause *cause, const handler_row *row)
{
    uint16_t set = 0u;
    uint8_t e;

    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        bool take;

        if (!selectable(card, e)) {
            continue;
        }
        switch (row->how_many) {
        case URDOS_TK_PER_ITEM:
            take = event_bit(card, e, cause->event) && owns_item(card, e, cause->item, cause->event == URDOS_TK_EVENT_MENU_SELECTION_HELP_REQUEST);
            break;
        case URDOS_TK_PER_TIMER:
            take = cause->timer >= 1u && cause->timer <= URDOS_TK_TIMERS &&
                   (rec_u8(card, e, AT(timers)) & (1u << (cause->timer - 1u))) != 0u;
            break;
        case URDOS_TK_PER_CHANNEL:
            take = event_bit(card, e, cause->event) && cause->channel >= 1u && cause->channel <= URDOS_TK_CHANNELS &&
                   (card->toolkit.session[e].channels & (1u << (cause->channel - 1u))) != 0u;
            break;
        case URDOS_TK_PER_TAR:
            /* TS 31.130 v19.2.0 clause 6.2: "trigger the toolkit applet registered with the corresponding TAR". */
            take = event_bit(card, e, cause->event) && has_tar(card, e, cause->tar);
            break;
        case URDOS_TK_PER_SERVICE:
            take = cause->service < URDOS_TK_SERVICES && (card->toolkit.session[e].declared & (1u << cause->service)) != 0u;
            break;
        default:
            take = event_bit(card, e, cause->event);
            break;
        }
        if (take) {
            set |= (uint16_t)(1u << e);
        }
    }
    return set;
}

/*
 * The applets of `set` triggered in order, from where the pending event left off: the next on the return of the one
 * before (clause 6.1), until one waits in send(), which keeps the rest pending. True with REPLY_BUSY of the only one.
 */
static bool run_triggers(urdos_card *card, uint16_t set, bool only_one, bool reply_busy_allowed)
{
    const urdos_tk_applets *a = card->toolkit.applets;
    uint8_t order[URDOS_TK_ENTRIES_MAX];
    uint8_t n = in_order(card, set, order);
    uint8_t i;
    bool busy = false;

    for (i = 0u; i < n; i++) {
        urdos_tk_trigger r;

        card->toolkit.pending_left = (uint16_t)(card->toolkit.pending_left & ~(1u << order[i]));
        r = a->trigger(card, order[i], card->toolkit.pending.event);
        if (r == URDOS_TK_SUSPENDED) {
            card->toolkit.suspended = order[i];
            return false;
        }
        /* Clause 6.1.1: REPLY_BUSY reaches the terminal only from the one applet the event triggers. */
        if (r == URDOS_TK_REPLY_BUSY && only_one && reply_busy_allowed) {
            busy = true;
        }
    }
    card->toolkit.pending.event = 0;
    card->toolkit.pending_left = 0u;
    return busy;
}

/* An event raised for the applets (clause 6.2); '93 00' when the one applet answered REPLY_BUSY, else '90 00'. */
static urdos_sw raise(urdos_card *card, const urdos_tk_cause *cause)
{
    const urdos_tk_applets *a = card->toolkit.applets;
    const handler_row *row = handlers_of(cause->event);
    uint16_t set;
    uint8_t count = 0u;
    uint8_t e;
    urdos_tk_cause saved;
    uint16_t saved_left;

    if (a == NULL || a->trigger == NULL || row == NULL) {
        return URDOS_SW_OK;
    }
    set = triggered_set(card, cause, row);
    if (set == 0u) {
        return URDOS_SW_OK;
    }
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        count = (uint8_t)(count + ((((unsigned)set >> e) & 1u) != 0u ? 1u : 0u));
    }
    /* An event raised while another waits for its suspended applet runs now; the one pending is kept for after. */
    saved = card->toolkit.pending;
    saved_left = card->toolkit.pending_left;
    card->toolkit.pending = *cause;
    card->toolkit.pending.value = NULL;
    card->toolkit.pending.len = 0u;
    card->toolkit.pending_left = set;
    if (a->begin_event != NULL) {
        a->begin_event(card, cause, row->envelope_response);
    }
    if (run_triggers(card, set, count == 1u, row->reply_busy)) {
        if (saved.event != 0) {
            card->toolkit.pending = saved;
            card->toolkit.pending_left = saved_left;
        }
        return URDOS_SW_TOOLKIT_BUSY;
    }
    if (card->toolkit.pending.event == 0 && saved.event != 0) {
        card->toolkit.pending = saved;
        card->toolkit.pending_left = saved_left;
    }
    return URDOS_SW_OK;
}

/* ---- after a command: outcomes, system commands, turns ------------------------------------------------------------- */

/* EVENT_PROACTIVE_HANDLER_AVAILABLE (clause 6.2, page 19): the next applet by the re-evaluated list; false for none. */
static bool pha_next(urdos_card *card, uint8_t *next)
{
    uint16_t set = 0u;
    uint8_t order[URDOS_TK_ENTRIES_MAX];
    uint8_t n;
    uint8_t e;
    uint8_t last = card->toolkit.pha_last;
    uint8_t i;

    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (selectable(card, e) && event_bit(card, e, URDOS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE)) {
            set |= (uint16_t)(1u << e);
        }
    }
    n = in_order(card, set, order);
    if (n == 0u) {
        return false;
    }
    if (last == NO_ENTRY || !used(card, last)) {
        *next = order[0];
        return true;
    }
    {
        uint8_t lp = rec_u8(card, last, AT(priority));
        uint16_t li = rec_u16(card, last, AT(installed));

        /* A higher priority than the one that returned: the highest. */
        if (rec_u8(card, order[0], AT(priority)) < lp) {
            *next = order[0];
            return true;
        }
        /* The same priority: the next older one, cyclic to the newest of that priority. */
        for (i = 0u; i < n; i++) {
            if (rec_u8(card, order[i], AT(priority)) == lp && rec_u16(card, order[i], AT(installed)) < li) {
                *next = order[i];
                return true;
            }
        }
        for (i = 0u; i < n; i++) {
            if (rec_u8(card, order[i], AT(priority)) == lp) {
                *next = order[i];
                return true;
            }
        }
    }
    /* Only lower priorities left: the next highest, newest first (the list's order). */
    *next = order[0];
    return true;
}

static void run_pha(urdos_card *card)
{
    const urdos_tk_applets *a = card->toolkit.applets;
    uint8_t tried;

    if (a == NULL || a->trigger == NULL) {
        return;
    }
    for (tried = 0u; tried < URDOS_TK_ENTRIES_MAX && urdos_tk_proactive_available(card) && card->toolkit.pending.event == 0; tried++) {
        uint8_t e;
        urdos_tk_cause cause;
        urdos_tk_trigger r;
        bool seeded = false;
        bool own;

        if (!pha_next(card, &e)) {
            return;
        }
        /* "When a Toolkit applet is triggered, it is automatically deregistered" (clause 6.2), in the trigger's transaction. */
        own = card->platform != NULL && !card->platform->tx.open && urdos_card_own_begin(card, &seeded);
        (void)event_bit_put(card, e, URDOS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE, false);
        if (own) {
            (void)urdos_card_own_commit(card, seeded, true);
        }
        card->toolkit.pha_last = e;
        memset(&cause, 0, sizeof(cause));
        cause.event = URDOS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE;
        card->toolkit.pending = cause;
        card->toolkit.pending_left = 0u;
        if (a->begin_event != NULL) {
            a->begin_event(card, &cause, false);
        }
        r = a->trigger(card, e, cause.event);
        if (r == URDOS_TK_SUSPENDED) {
            card->toolkit.suspended = e;
            return;
        }
        card->toolkit.pending.event = 0;
    }
}

void urdos_toolkit_after_command(urdos_card *card, const uint8_t *response, uint16_t len)
{
    unsigned count = 0u;
    unsigned tried;

    if (card->proactive.outcome_due) {
        card->proactive.outcome_due = false;
        if (card->proactive.outcome.kind == URDOS_OUTCOME_ANSWERED) {
            urdos_toolkit_outcome(card, response, len);
        } else {
            urdos_toolkit_outcome(card, NULL, 0u);
        }
    }
    /* The applets still to trigger on the event a send() interrupted, once its applet returned (clause 6.1). */
    if (card->toolkit.suspended == NO_ENTRY && card->toolkit.pending.event != 0 && card->toolkit.pending_left != 0u &&
        card->toolkit.applets != NULL && card->toolkit.applets->trigger != NULL) {
        const handler_row *row = handlers_of(card->toolkit.pending.event);

        (void)run_triggers(card, card->toolkit.pending_left, false, row != NULL && row->reply_busy);
    }
    /*
     * An event whose last applet waited in send() and has returned is over (run_triggers ends it only when it triggered
     * the last applet itself); then the file updates and stored short messages the command noted (clause 6.2).
     */
    if (card->toolkit.suspended == NO_ENTRY && card->toolkit.pending.event != 0 && card->toolkit.pending_left == 0u) {
        card->toolkit.pending.event = 0;
    }
    urdos_toolkit_raise_updates(card);
    /*
     * TS 102 241 v18.1 clause 6.2: EVENT_MEMORY_FAILURE "when the card operating system has detected an irrecoverable
     * memory failure in any location of the persistent memory", once no other event waits; once per applet in the
     * card's life (urdos_toolkit_memory_failure's flag in its record, which a flash that refuses cannot take).
     */
    if (card->memory_due && card->toolkit.suspended == NO_ENTRY && card->toolkit.pending.event == 0 && card->toolkit.updates == 0u) {
        card->memory_due = false;
        urdos_toolkit_memory_failure(card);
    }
    /* Clause 6.2: "Upon reception of an STATUS APDU command ... trigger all the Toolkit applet(s) registered to this event". */
    if (card->toolkit.status) {
        raise_plain(card, URDOS_TK_EVENT_STATUS_COMMAND, 0u, NULL, 0u);
    }
    if (card->proactive.state != URDOS_PROACTIVE_IDLE || !card->terminal.profile_received || card->toolkit.suspended != NO_ENTRY) {
        return;
    }
    /* The ISD-R's REFRESH that found the slot taken: before anything else, so that no application's chain holds it off. */
    if (card->toolkit.refresh_owed) {
        card->toolkit.refresh_owed = !urdos_isdr_issue_refresh(card);
        if (!card->toolkit.refresh_owed) {
            return;
        }
    }
    /* The runtime's own commands first (clause 6.7.1.0): the list an application's next command may already need. */
    if (card->toolkit.list_owed) {
        card->toolkit.list_owed = !issue_event_list(card);
        return;
    }
    if (card->toolkit.menu_owed) {
        card->toolkit.menu_owed = !issue_menu(card);
        if (!card->toolkit.menu_owed) {
            return;
        }
    }
    if (card->toolkit.poll_owed) {
        card->toolkit.poll_owed = !issue_poll(card);
        if (!card->toolkit.poll_owed && card->proactive.state != URDOS_PROACTIVE_IDLE) {
            return;
        }
    }
    /* Then a Proof of Receipt by SEND SHORT MESSAGE that waits (core/src/ota.c). */
    if (urdos_ota_issue_owed(card)) {
        return;
    }
    while (urdos_toolkit_applications[count] != NULL) {
        count++;
    }
    /* One application's turn after another until one issues: at most one command for each command of the terminal. */
    for (tried = 0u; tried < count && card->proactive.state == URDOS_PROACTIVE_IDLE; tried++) {
        const urdos_toolkit_application *app = urdos_toolkit_applications[card->toolkit.next % count];

        card->toolkit.next = (uint8_t)((card->toolkit.next + 1u) % count);
        if (app->run != NULL) {
            app->run(card);
        }
    }
    /* Then the applets registered to EVENT_PROACTIVE_HANDLER_AVAILABLE, the native applications before them (D11). */
    if (card->proactive.state == URDOS_PROACTIVE_IDLE) {
        run_pha(card);
    }
}

/* The channel identifier of a Channel status object (clause 8.56: byte 1 bits 1 to 3); 0 for none. */
static uint8_t channel_of(const uint8_t *objects, uint16_t len)
{
    const uint8_t *v;
    uint16_t n;

    if (!urdos_cat_object(objects, len, TAG_CHANNEL_STATUS, &v, &n) || n < 1u) {
        return 0u;
    }
    return (uint8_t)(v[0] & 0x07u);
}

/* What a performed command of an applet changes of its resources (clause 6.2: channels and services). */
static void entry_outcome(urdos_card *card, uint8_t entry, bool performed, const uint8_t *response, uint16_t len)
{
    urdos_tk_session *s = &card->toolkit.session[entry];
    const urdos_proactive_outcome *o = &card->proactive.outcome;
    uint8_t ch;

    if (o->type == URDOS_CAT_OPEN_CHANNEL) {
        if (s->opened > 0u) {
            s->opened--;
        }
        /* "receives a TERMINAL RESPONSE with General Result = '0X' ... assign the channel identifier to the calling" applet. */
        ch = performed ? channel_of(response, len) : 0u;
        if (ch >= 1u && ch <= URDOS_TK_CHANNELS) {
            s->channels = (uint8_t)(s->channels | (1u << (ch - 1u)));
            card->toolkit.channel_owner[ch - 1u] = URDOS_TK_OWNER_ENTRY(entry);
        }
    } else if (o->type == URDOS_CAT_CLOSE_CHANNEL) {
        /* Released on '0X', unless the qualifier said "TCP in LISTEN state" (bit 1, UICC server mode, clause 6.2). */
        ch = s->closing;
        s->closing = 0u;
        if (performed && ch >= 1u && ch <= URDOS_TK_CHANNELS && (o->qualifier & 0x01u) == 0u) {
            s->channels = (uint8_t)(s->channels & ~(1u << (ch - 1u)));
            card->toolkit.channel_owner[ch - 1u] = 0u;
        }
    } else if (o->type == CMD_DECLARE_SERVICE) {
        /* LOCAL_CONNECTION is effective from a performed DECLARE SERVICE (add) to one of (delete) (clause 6.2, page 18). */
        if (performed && s->service < URDOS_TK_SERVICES) {
            s->declared = (uint8_t)((s->service_action == 0x00u) ? (s->declared | (1u << s->service)) : (s->declared & ~(1u << s->service)));
        }
        s->service = 0xFFu;
    }
}

/*
 * The channels of the C applications, as entry_outcome keeps the applets': a performed OPEN CHANNEL assigns the
 * channel the terminal gave to the application that sent it, an answered CLOSE CHANNEL of its channel (the command's
 * destination, '21' to '27') gives it back. The events of a channel go to its owner (applications_envelope).
 */
static void application_channels(urdos_card *card, const urdos_proactive_outcome *o, const uint8_t *response, uint16_t len)
{
    uint8_t ch;

    if (o->owner == OWNER_RUNTIME || URDOS_TK_OWNER_IS_ENTRY(o->owner) || o->kind != URDOS_OUTCOME_ANSWERED) {
        return;
    }
    if (o->type == URDOS_CAT_OPEN_CHANNEL && o->has_result && urdos_cat_result_class_of(o->general) == URDOS_CAT_RESULT_PERFORMED) {
        ch = channel_of(response, len);
        if (ch >= 1u && ch <= URDOS_TK_CHANNELS) {
            card->toolkit.channel_owner[ch - 1u] = o->owner;
        }
    } else if (o->type == URDOS_CAT_CLOSE_CHANNEL && o->destination >= 0x21u && o->destination < 0x21u + URDOS_TK_CHANNELS
               && card->toolkit.channel_owner[o->destination - 0x21u] == o->owner) {
        card->toolkit.channel_owner[o->destination - 0x21u] = 0u;
    }
}

void urdos_toolkit_outcome(urdos_card *card, const uint8_t *response, uint16_t len)
{
    const urdos_proactive_outcome *outcome = &card->proactive.outcome;
    const urdos_toolkit_application *owner;
    bool performed = outcome->kind == URDOS_OUTCOME_ANSWERED && outcome->has_result
                     && urdos_cat_result_class_of(outcome->general) == URDOS_CAT_RESULT_PERFORMED;
    /*
     * An applet's resources (its channels and services) are assigned only on a result Tables 6.1 to 6.3 allow for the
     * command (A85); the C applications read the class alone, as they did before (the IPAe's suites hold it).
     */
    bool held = performed && outcome->possible;

    if (outcome->owner == OWNER_RUNTIME && outcome->type == URDOS_CAT_SET_UP_EVENT_LIST) {
        /* Clause 6.4.16: the list stands when the terminal took it; with any other result no event is reported. */
        card->toolkit.registered = performed ? card->toolkit.listed : 0u;
        return;
    }
    if (outcome->owner == OWNER_RUNTIME && outcome->type == CMD_SET_UP_MENU) {
        /* A menu the terminal did not take is sent again at the next change; nothing else depends on it. */
        if (!performed) {
            card->toolkit.menu_sent = false;
        }
        return;
    }
    if (outcome->owner == OWNER_RUNTIME && (outcome->type == CMD_POLL_INTERVAL || outcome->type == CMD_POLLING_OFF)) {
        const uint8_t *v;
        uint16_t n;

        /* The terminal answers with the interval it uses (clause 6.4.6): getPollInterval's "adjusted duration". */
        if (outcome->type == CMD_POLL_INTERVAL && performed && response != NULL &&
            urdos_cat_object(response, len, TAG_DURATION, &v, &n)) {
            card->toolkit.poll_adjusted = seconds_of(v, n);
        } else if (outcome->type == CMD_POLLING_OFF && performed) {
            card->toolkit.poll_adjusted = 0u;
        } else if (!performed) {
            card->toolkit.poll_sent = 0u;
        }
        return;
    }
    if (outcome->type == URDOS_CAT_REFRESH && outcome->qualifier == 0x09u && performed) {
        /*
         * Clause 6.4.7: after an eUICC Profile State Change no proactive session before the next
         * TERMINAL PROFILE, whose profile the card waits for (the one it had is void; the terminal's
         * power supply of TERMINAL CAPABILITY stays, as the clause allows), and the terminal has dropped
         * the event list (clause 6.4.16) and its timers (clause 6.4.21). The card's own state change
         * behind it is the profile switch of G6.
         */
        card->terminal.profile_received = false;
        card->terminal.profile_len = 0u;
        memset(card->terminal.profile, 0, sizeof(card->terminal.profile));
        card->toolkit.registered = 0u;
        card->toolkit.listed = 0u;
        card->toolkit.list_owed = false;
        card->toolkit.menu_owed = false;
        card->toolkit.poll_owed = false;
        /* TS 102 241 v18.1 clause 6.2: the first APDU after this TERMINAL RESPONSE triggers EVENT_FIRST_COMMAND_AFTER_ATR. */
        card->toolkit.first_due = true;
    }
    /* The runtime's REFRESH is the ISD-R's, for a change of the enabled profile (core/src/isdr.c). */
    if (outcome->owner == OWNER_RUNTIME && outcome->type == URDOS_CAT_REFRESH) {
        urdos_isdr_refresh_ended(card, performed, outcome->qualifier);
        return;
    }
    if (URDOS_TK_OWNER_IS_ENTRY(outcome->owner)) {
        uint8_t entry = (uint8_t)(outcome->owner - 0x80u);
        const urdos_tk_applets *a = card->toolkit.applets;

        entry_outcome(card, entry, held, response, len);
        if (card->toolkit.suspended == entry) {
            card->toolkit.suspended = NO_ENTRY;
            if (a != NULL && a->resume != NULL && a->resume(card, entry, response, len) == URDOS_TK_SUSPENDED) {
                card->toolkit.suspended = entry;
            }
        }
        return;
    }
    application_channels(card, outcome, response, len);
    owner = application(outcome->owner);
    if (owner != NULL && owner->on_outcome != NULL) {
        owner->on_outcome(card, response, len);
    }
}

/* ---- the ToolkitRegistry (TS 102 241 v18.1 Annex A, uicc.toolkit.ToolkitRegistry) ------------------------------- */

/* Whether v lies in [first, last] (a function of its own: the rows' bounds are the whole range of a short). */
static bool in_range(int32_t v, int32_t first, int32_t last)
{
    return v >= first && v <= last;
}

/* The row of Table 1 for a value: how it is raised; URDOS_TK_NOT_AN_EVENT for any value of no named row. */
static uint8_t raised_of(int16_t event)
{
    /* TS 31.130 v19.2.0 Table 1 first, in the values TS 102 241 reserves for 3GPP. */
#define URDOS_USAT_RAISED_ROW(value, name, raised, detail) \
    if (event == (value)) {                                \
        return (uint8_t)(raised);                          \
    }
    URDOS_USAT_EVENT_TABLE(URDOS_USAT_RAISED_ROW)
#undef URDOS_USAT_RAISED_ROW
#define URDOS_TK_RAISED_ROW(first, last, name, raised, detail) \
    if (in_range(event, (first), (last))) {                     \
        return (uint8_t)(raised);                              \
    }
    URDOS_TK_EVENT_TABLE(URDOS_TK_RAISED_ROW)
#undef URDOS_TK_RAISED_ROW
    return URDOS_TK_NOT_AN_EVENT;
}

/* setEvent's EVENT_NOT_ALLOWED: the events that come with an allocation or a registration of their own (Annex A). */
static bool set_not_allowed(int16_t event)
{
    return event == URDOS_TK_EVENT_MENU_SELECTION || event == URDOS_TK_EVENT_MENU_SELECTION_HELP_REQUEST ||
           event == URDOS_TK_EVENT_TIMER_EXPIRATION || event == URDOS_TK_EVENT_STATUS_COMMAND ||
           event == URDOS_TK_EVENT_LOCAL_CONNECTION || event == URDOS_TK_EVENT_EXTERNAL_FILE_UPDATE ||
           event == URDOS_TK_EVENT_REMOTE_FILE_UPDATE;
}

/* clearEvent's EVENT_NOT_ALLOWED (Annex A): the file events may be cleared, which clears every file of them. */
static bool clear_not_allowed(int16_t event)
{
    return event == URDOS_TK_EVENT_MENU_SELECTION || event == URDOS_TK_EVENT_MENU_SELECTION_HELP_REQUEST ||
           event == URDOS_TK_EVENT_TIMER_EXPIRATION || event == URDOS_TK_EVENT_STATUS_COMMAND ||
           event == URDOS_TK_EVENT_LOCAL_CONNECTION;
}

/* Whether another entry holds the event that one applet at a time may have (clause 6.2: CALL_CONTROL_BY_NAA). */
static bool held_elsewhere(urdos_card *card, uint8_t entry, int16_t event)
{
    uint8_t e;

    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        /* "Regardless of the Toolkit applet state": selectable or not, an entry that has it holds it. */
        if (e != entry && used(card, e) && event_bit(card, e, event)) {
            return true;
        }
    }
    return false;
}

/* The checks of setEvent for one value; URDOS_TK_OK when it may be set. */
static uint8_t settable(urdos_card *card, uint8_t entry, int16_t event)
{
    uint8_t raised = raised_of(event);

    if (!used(card, entry)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    if (raised == URDOS_TK_NOT_AN_EVENT || raised == URDOS_TK_BY_TEST) {
        /* The test events are registered through uicc.toolkit.test only (Annex E.3). */
        return URDOS_TK_EVENT_NOT_SUPPORTED;
    }
    if (set_not_allowed(event)) {
        return URDOS_TK_EVENT_NOT_ALLOWED;
    }
    /* TS 31.130 v19.2.0 clause 6.2 and 6.3: one applet at a time for MO SHORT MESSAGE CONTROL too. */
    if ((event == URDOS_TK_EVENT_CALL_CONTROL_BY_NAA || event == URDOS_USAT_EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA) &&
        held_elsewhere(card, entry, event)) {
        return URDOS_TK_EVENT_ALREADY_REGISTERED;
    }
    /* Clause 6.3: TAR_NOT_DEFINED "if a Toolkit Applet has no TAR defined and registers to" a formatted event. */
    if ((event == URDOS_USAT_EVENT_FORMATTED_SMS_PP_ENV || event == URDOS_USAT_EVENT_FORMATTED_SMS_PP_UPD ||
         event == URDOS_USAT_EVENT_FORMATTED_SMS_CB || event == URDOS_USAT_EVENT_FORMATTED_USSD) &&
        rec_u8(card, entry, AT(tar_count)) == 0u) {
        return URDOS_TK_TAR_NOT_DEFINED;
    }
    return URDOS_TK_OK;
}

/* A registration changed: SET UP EVENT LIST and POLL INTERVAL as they now are owed (clause 6.7.1). */
static void registration_changed(urdos_card *card)
{
    if (dormant(card)) {
        return;
    }
    system_recompute(card, false);
}

uint8_t urdos_tk_set_event(urdos_card *card, uint8_t entry, int16_t event)
{
    uint8_t why = settable(card, entry, event);

    if (why != URDOS_TK_OK) {
        return why;
    }
    if (!event_bit_put(card, entry, event, true)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    registration_changed(card);
    return URDOS_TK_OK;
}

uint8_t urdos_tk_set_events(urdos_card *card, uint8_t entry, const int16_t *events, uint16_t count)
{
    uint16_t i;
    uint16_t j;

    /* "In case of any exception the state of the registry is unchanged": every value checked before any is set. */
    for (i = 0u; i < count; i++) {
        uint8_t why = settable(card, entry, events[i]);

        if (why != URDOS_TK_OK) {
            return why;
        }
        /* Two applets for CALL_CONTROL_BY_NAA cannot come from one list; the same value twice is one registration. */
        for (j = 0u; j < i; j++) {
            (void)j;
        }
    }
    for (i = 0u; i < count; i++) {
        if (!event_bit_put(card, entry, events[i], true)) {
            return URDOS_TK_REGISTRY_ERROR;
        }
    }
    registration_changed(card);
    return URDOS_TK_OK;
}

uint8_t urdos_tk_clear_event(urdos_card *card, uint8_t entry, int16_t event)
{
    uint8_t i;

    if (!used(card, entry)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    if (clear_not_allowed(event)) {
        return URDOS_TK_EVENT_NOT_ALLOWED;
    }
    if (raised_of(event) == URDOS_TK_NOT_AN_EVENT) {
        return URDOS_TK_OK;
    }
    if (event == URDOS_TK_EVENT_EXTERNAL_FILE_UPDATE || event == URDOS_TK_EVENT_REMOTE_FILE_UPDATE) {
        /* "the applet is no longer triggered when a file which was previously registered is updated" (clause 6.2). */
        uint8_t mask = event == URDOS_TK_EVENT_EXTERNAL_FILE_UPDATE ? URDOS_TK_FILE_EXTERNAL : URDOS_TK_FILE_REMOTE;

        for (i = 0u; i < URDOS_TK_FILES_PER_ENTRY; i++) {
            uint16_t at = (uint16_t)(file_at(i) + offsetof(urdos_tk_file, events));
            uint8_t f = rec_u8(card, entry, at);

            if ((f & mask) != 0u && !rec_put_u8(card, entry, at, (uint8_t)(f & ~mask))) {
                return URDOS_TK_REGISTRY_ERROR;
            }
        }
    }
    if (!event_bit_put(card, entry, event, false)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    registration_changed(card);
    return URDOS_TK_OK;
}

bool urdos_tk_is_event_set(urdos_card *card, uint8_t entry, int16_t event)
{
    return used(card, entry) && event_bit(card, entry, event);
}

/* The menu slot of an identifier the entry initialised; false for none. */
static bool menu_slot(urdos_card *card, uint8_t entry, uint8_t id, uint8_t *slot)
{
    uint8_t i;

    for (i = 0u; i < URDOS_TK_MENU_PER_ENTRY && i < rec_u8(card, entry, AT(menu_count)); i++) {
        uint16_t m = menu_at(i);

        if ((rec_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, flags))) & URDOS_TK_MENU_INITIALIZED) != 0u &&
            rec_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, id))) == id) {
            *slot = i;
            return true;
        }
    }
    return false;
}

uint8_t urdos_tk_menu_enable(urdos_card *card, uint8_t entry, uint8_t id, bool enable)
{
    uint8_t slot;
    uint16_t at;
    uint8_t f;

    if (!used(card, entry) || !menu_slot(card, entry, id, &slot)) {
        return URDOS_TK_MENU_ENTRY_NOT_FOUND;
    }
    at = (uint16_t)(menu_at(slot) + offsetof(urdos_tk_menu, flags));
    f = rec_u8(card, entry, at);
    f = enable ? (uint8_t)(f | URDOS_TK_MENU_ENABLED) : (uint8_t)(f & ~URDOS_TK_MENU_ENABLED);
    if (!rec_put_u8(card, entry, at, f)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    menu_changed(card);
    return URDOS_TK_OK;
}

/* Every menu entry of every record at or after list place `rank` moved by `delta` (one up or one down). */
static bool ranks_shift(urdos_card *card, uint8_t rank, int delta)
{
    uint8_t e;
    uint8_t i;

    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (!used(card, e)) {
            continue;
        }
        for (i = 0u; i < URDOS_TK_MENU_PER_ENTRY; i++) {
            uint16_t at = (uint16_t)(menu_at(i) + offsetof(urdos_tk_menu, rank));
            uint8_t r = rec_u8(card, e, at);

            if (r != 0u && r >= rank && !rec_put_u8(card, e, at, (uint8_t)(r + delta))) {
                return false;
            }
        }
    }
    return true;
}

/* The entries in the Menu Entries' list now. */
static uint8_t list_length(urdos_card *card)
{
    uint8_t n = 0u;
    uint8_t e;
    uint8_t i;

    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        for (i = 0u; used(card, e) && i < URDOS_TK_MENU_PER_ENTRY; i++) {
            n = (uint8_t)(n + (rec_u8(card, e, (uint16_t)(menu_at(i) + offsetof(urdos_tk_menu, rank))) != 0u ? 1u : 0u));
        }
    }
    return n;
}

uint8_t urdos_tk_menu_set(urdos_card *card, uint8_t entry, bool change, uint8_t *id, const uint8_t *text, uint16_t len,
                          uint8_t next_action, bool help, uint8_t icon_qualifier, uint8_t icon_id)
{
    uint8_t slot = 0u;
    uint16_t m;
    uint8_t f;
    uint8_t one;

    if (!used(card, entry)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    if (change) {
        if (!menu_slot(card, entry, *id, &slot)) {
            return URDOS_TK_MENU_ENTRY_NOT_FOUND;
        }
    } else {
        /* "Initialises the next menu entry allocated at loading": the first one not yet initialised. */
        for (slot = 0u; slot < rec_u8(card, entry, AT(menu_count)) && slot < URDOS_TK_MENU_PER_ENTRY; slot++) {
            if ((rec_u8(card, entry, (uint16_t)(menu_at(slot) + offsetof(urdos_tk_menu, flags))) & URDOS_TK_MENU_INITIALIZED) == 0u) {
                break;
            }
        }
        if (slot >= rec_u8(card, entry, AT(menu_count)) || slot >= URDOS_TK_MENU_PER_ENTRY) {
            return URDOS_TK_REGISTRY_ERROR;
        }
    }
    /* ALLOWED_LENGTH_EXCEEDED: "bigger than the allocated space", the Maximum text length of 8.2.1.3.2.2.1. */
    if (len > rec_u8(card, entry, AT(max_text)) || len > URDOS_TK_MENU_TEXT_MAX) {
        return URDOS_TK_ALLOWED_LENGTH_EXCEEDED;
    }
    m = menu_at(slot);
    one = (uint8_t)len;
    f = (uint8_t)(rec_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, flags))) & URDOS_TK_MENU_ATTRIBUTE);
    /* "The default state of the menu entry is 'enabled'" for both. */
    f = (uint8_t)(f | URDOS_TK_MENU_INITIALIZED | URDOS_TK_MENU_ENABLED | (help ? URDOS_TK_MENU_HELP : 0u));
    if (!urdos_toolkit_record_write(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, text)), text, (uint16_t)len) ||
        !rec_put_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, text_len)), one) ||
        !rec_put_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, next_action)), next_action) ||
        !rec_put_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, icon_qualifier)), icon_qualifier) ||
        !rec_put_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, icon_id)), icon_id) ||
        !rec_put_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, flags)), f)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    if (!change) {
        /* Clause 6.7.1.1: into the list at the position asked at INSTALL, the ones there shifted; past the end or '00': last. */
        uint8_t want = rec_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, position)));
        uint8_t n = list_length(card);
        uint8_t rank = (want == 0u || want > n) ? (uint8_t)(n + 1u) : want;

        if (!ranks_shift(card, rank, 1) || !rec_put_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, rank)), rank)) {
            return URDOS_TK_REGISTRY_ERROR;
        }
        *id = rec_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, id)));
        /* "The applet is registered to the EVENT_MENU_SELECTION." */
        if (!event_bit_put(card, entry, URDOS_TK_EVENT_MENU_SELECTION, true)) {
            return URDOS_TK_REGISTRY_ERROR;
        }
    }
    /* helpSupported "defines the registration status of the applet to the event EVENT_MENU_SELECTION_HELP_REQUEST". */
    {
        bool any_help = false;
        uint8_t i;

        for (i = 0u; i < URDOS_TK_MENU_PER_ENTRY; i++) {
            any_help = any_help || (rec_u8(card, entry, (uint16_t)(menu_at(i) + offsetof(urdos_tk_menu, flags))) &
                                    (URDOS_TK_MENU_INITIALIZED | URDOS_TK_MENU_HELP)) == (URDOS_TK_MENU_INITIALIZED | URDOS_TK_MENU_HELP);
        }
        if (!event_bit_put(card, entry, URDOS_TK_EVENT_MENU_SELECTION_HELP_REQUEST, any_help)) {
            return URDOS_TK_REGISTRY_ERROR;
        }
    }
    menu_changed(card);
    return URDOS_TK_OK;
}

uint8_t urdos_tk_menu_attribute(urdos_card *card, uint8_t entry, uint8_t id, const uint8_t attribute[4])
{
    uint8_t slot;
    uint16_t m;

    if (!used(card, entry) || !menu_slot(card, entry, id, &slot)) {
        return URDOS_TK_MENU_ENTRY_NOT_FOUND;
    }
    m = menu_at(slot);
    if (!urdos_toolkit_record_write(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, attribute)), attribute, 4u) ||
        !rec_put_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, flags)),
                    (uint8_t)(rec_u8(card, entry, (uint16_t)(m + offsetof(urdos_tk_menu, flags))) | URDOS_TK_MENU_ATTRIBUTE))) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    menu_changed(card);
    return URDOS_TK_OK;
}

/* The timers a C application of the build owns (its static mask), which no applet is given. */
static uint8_t native_timers(void)
{
    const urdos_toolkit_application *const *app;
    uint8_t mask = 0u;

    for (app = urdos_toolkit_applications; *app != NULL; app++) {
        mask = (uint8_t)(mask | (*app)->timers);
    }
    return mask;
}

static unsigned bits(uint8_t v)
{
    unsigned n = 0u;

    while (v != 0u) {
        n += v & 1u;
        v = (uint8_t)(v >> 1);
    }
    return n;
}

uint8_t urdos_tk_timer_allocate(urdos_card *card, uint8_t entry, uint8_t *timer)
{
    uint8_t taken = native_timers();
    uint8_t mine;
    uint8_t e;
    uint8_t t;

    if (!used(card, entry)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    mine = rec_u8(card, entry, AT(timers));
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (used(card, e)) {
            taken = (uint8_t)(taken | rec_u8(card, e, AT(timers)));
        }
    }
    /* NO_TIMER_AVAILABLE: "all the timers are allocated or the maximum number of timers have been allocated to this applet". */
    if (bits(mine) >= rec_u8(card, entry, AT(max_timers))) {
        return URDOS_TK_NO_TIMER_AVAILABLE;
    }
    for (t = 1u; t <= URDOS_TK_TIMERS; t++) {
        if ((taken & (1u << (t - 1u))) == 0u) {
            if (!rec_put_u8(card, entry, AT(timers), (uint8_t)(mine | (1u << (t - 1u))))) {
                return URDOS_TK_REGISTRY_ERROR;
            }
            /* "By calling this method the applet is registered to the EVENT_TIMER_EXPIRATION of the allocated timer." */
            (void)event_bit_put(card, entry, URDOS_TK_EVENT_TIMER_EXPIRATION, true);
            *timer = t;
            return URDOS_TK_OK;
        }
    }
    return URDOS_TK_NO_TIMER_AVAILABLE;
}

uint8_t urdos_tk_timer_release(urdos_card *card, uint8_t entry, uint8_t timer)
{
    uint8_t mine;

    if (!used(card, entry)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    mine = rec_u8(card, entry, AT(timers));
    if (timer < 1u || timer > URDOS_TK_TIMERS || (mine & (1u << (timer - 1u))) == 0u) {
        return URDOS_TK_INVALID_TIMER_ID;
    }
    mine = (uint8_t)(mine & ~(1u << (timer - 1u)));
    if (!rec_put_u8(card, entry, AT(timers), mine) || !event_bit_put(card, entry, URDOS_TK_EVENT_TIMER_EXPIRATION, mine != 0u)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    return URDOS_TK_OK;
}

uint8_t urdos_tk_service_allocate(urdos_card *card, uint8_t entry, uint8_t *service)
{
    uint8_t taken = 0u;
    uint8_t mine;
    uint8_t e;
    uint8_t s;

    if (!used(card, entry)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    mine = rec_u8(card, entry, AT(services));
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (used(card, e)) {
            taken = (uint8_t)(taken | rec_u8(card, e, AT(services)));
        }
    }
    if (bits(mine) >= rec_u8(card, entry, AT(max_services))) {
        return URDOS_TK_NO_SERVICE_ID_AVAILABLE;
    }
    /* Clause 8.63: a service identifier is '00' to '07' of the services of the terminal's database. */
    for (s = 0u; s < URDOS_TK_SERVICES; s++) {
        if ((taken & (1u << s)) == 0u) {
            if (!rec_put_u8(card, entry, AT(services), (uint8_t)(mine | (1u << s))) ||
                !event_bit_put(card, entry, URDOS_TK_EVENT_LOCAL_CONNECTION, true)) {
                return URDOS_TK_REGISTRY_ERROR;
            }
            *service = s;
            return URDOS_TK_OK;
        }
    }
    return URDOS_TK_NO_SERVICE_ID_AVAILABLE;
}

uint8_t urdos_tk_service_release(urdos_card *card, uint8_t entry, uint8_t service)
{
    uint8_t mine;

    if (!used(card, entry)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    mine = rec_u8(card, entry, AT(services));
    if (service >= URDOS_TK_SERVICES || (mine & (1u << service)) == 0u) {
        return URDOS_TK_INVALID_SERVICE_ID;
    }
    mine = (uint8_t)(mine & ~(1u << service));
    card->toolkit.session[entry].declared = (uint8_t)(card->toolkit.session[entry].declared & ~(1u << service));
    if (!rec_put_u8(card, entry, AT(services), mine) || !event_bit_put(card, entry, URDOS_TK_EVENT_LOCAL_CONNECTION, mine != 0u)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    return URDOS_TK_OK;
}

uint8_t urdos_tk_poll_request(urdos_card *card, uint8_t entry, int16_t duration)
{
    uint16_t d;

    if (!used(card, entry)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    /* POLL_NO_DURATION (0) deregisters, POLL_SYSTEM_DURATION (-1) lets the runtime choose, else 1 to 15300 seconds. */
    if (duration == -1) {
        d = URDOS_TK_POLL_SYSTEM;
    } else if (duration < 0 || (uint16_t)duration > URDOS_TK_POLL_MAX) {
        return URDOS_TK_REGISTRY_ERROR;
    } else {
        d = (uint16_t)duration;
    }
    /* "invoked during the processing of the event EVENT_POLL_INTERVAL_NEGOTIATION ... longer ... shall be ignored". */
    if (card->toolkit.negotiating && d != 0u && d != URDOS_TK_POLL_SYSTEM && d > card->toolkit.negotiation_offer) {
        return URDOS_TK_OK;
    }
    if (!rec_put_u16(card, entry, AT(poll), d) || !event_bit_put(card, entry, URDOS_TK_EVENT_STATUS_COMMAND, d != 0u)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    registration_changed(card);
    return URDOS_TK_OK;
}

int16_t urdos_tk_poll_interval(urdos_card *card, uint8_t entry)
{
    uint16_t d;

    if (!used(card, entry) || !event_bit(card, entry, URDOS_TK_EVENT_STATUS_COMMAND)) {
        return 0;
    }
    /* The adjusted duration: what the terminal took, else the negotiated one, else what the card sent. */
    d = card->toolkit.poll_adjusted != 0u ? card->toolkit.poll_adjusted
        : card->toolkit.poll_negotiated != 0u ? card->toolkit.poll_negotiated
                                               : card->toolkit.poll_sent;
    return (int16_t)(d > URDOS_TK_POLL_MAX ? URDOS_TK_POLL_MAX : d);
}

/* One File List (clause 8.18: the number of files, then each path from '3F00') into file registrations. */
static uint8_t files_change(urdos_card *card, uint8_t entry, uint8_t mask, bool add, const uint8_t *list, uint16_t list_len,
                            const uint8_t *aid, uint8_t aid_len)
{
    uint16_t at = 1u;
    uint8_t count;
    uint8_t k;

    if (list == NULL || list_len < 1u) {
        return URDOS_TK_BAD_INPUT_PARAMETER;
    }
    count = list[0];
    for (k = 0u; k < count; k++) {
        uint16_t start = at;
        uint8_t i;
        uint8_t slot = 0xFFu;
        uint8_t path[16];
        uint8_t path_len;

        /* A path is file identifiers from '3F00' to the next '3F00' or the end; its length a multiple of two. */
        if (at + 2u > list_len || list[at] != 0x3Fu || list[at + 1u] != 0x00u) {
            return URDOS_TK_BAD_INPUT_PARAMETER;
        }
        at = (uint16_t)(at + 2u);
        while (at + 2u <= list_len && !(list[at] == 0x3Fu && list[at + 1u] == 0x00u)) {
            at = (uint16_t)(at + 2u);
        }
        path_len = (uint8_t)(at - start);
        if (path_len > sizeof(path)) {
            return URDOS_TK_BAD_INPUT_PARAMETER;
        }
        memcpy(path, &list[start], path_len);
        for (i = 0u; i < URDOS_TK_FILES_PER_ENTRY; i++) {
            urdos_tk_file f;

            if (!urdos_toolkit_record_read(card, entry, file_at(i), (uint8_t *)&f, (uint16_t)sizeof(f))) {
                return URDOS_TK_REGISTRY_ERROR;
            }
            if (f.events != 0u && f.aid_len == aid_len && (aid_len == 0u || memcmp(f.aid, aid, aid_len) == 0) &&
                f.path_len == path_len && memcmp(f.path, path, path_len) == 0) {
                slot = i;
                break;
            }
            if (f.events == 0u && slot == 0xFFu && add) {
                slot = (uint8_t)(0x80u | i);
            }
        }
        if (slot == 0xFFu) {
            if (add) {
                return URDOS_TK_REGISTRY_ERROR; /* no room for another file */
            }
            continue; /* deregistering a file not registered changes nothing */
        }
        {
            urdos_tk_file f;
            uint8_t i2 = (uint8_t)(slot & 0x7Fu);

            if (!urdos_toolkit_record_read(card, entry, file_at(i2), (uint8_t *)&f, (uint16_t)sizeof(f))) {
                return URDOS_TK_REGISTRY_ERROR;
            }
            if ((slot & 0x80u) != 0u) {
                memset(&f, 0, sizeof(f));
                f.aid_len = aid_len;
                if (aid_len > 0u) {
                    memcpy(f.aid, aid, aid_len);
                }
                f.path_len = path_len;
                memcpy(f.path, path, path_len);
            }
            f.events = add ? (uint8_t)(f.events | mask) : (uint8_t)(f.events & ~mask);
            if (!urdos_toolkit_record_write(card, entry, file_at(i2), (const uint8_t *)&f, (uint16_t)sizeof(f))) {
                return URDOS_TK_REGISTRY_ERROR;
            }
        }
    }
    return URDOS_TK_OK;
}

static bool any_file(urdos_card *card, uint8_t entry, uint8_t mask)
{
    uint8_t i;

    for (i = 0u; i < URDOS_TK_FILES_PER_ENTRY; i++) {
        if ((rec_u8(card, entry, (uint16_t)(file_at(i) + offsetof(urdos_tk_file, events))) & mask) != 0u) {
            return true;
        }
    }
    return false;
}

uint8_t urdos_tk_file_event(urdos_card *card, uint8_t entry, int16_t event, bool add, const uint8_t *list, uint16_t list_len,
                            const uint8_t *aid, uint8_t aid_len)
{
    uint8_t mask;
    uint8_t why;

    if (!used(card, entry)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    if (event == URDOS_TK_EVENT_MENU_SELECTION || event == URDOS_TK_EVENT_MENU_SELECTION_HELP_REQUEST ||
        event == URDOS_TK_EVENT_TIMER_EXPIRATION || event == URDOS_TK_EVENT_STATUS_COMMAND) {
        return URDOS_TK_EVENT_NOT_ALLOWED;
    }
    if (event != URDOS_TK_EVENT_EXTERNAL_FILE_UPDATE && event != URDOS_TK_EVENT_REMOTE_FILE_UPDATE) {
        return URDOS_TK_EVENT_NOT_SUPPORTED;
    }
    mask = event == URDOS_TK_EVENT_EXTERNAL_FILE_UPDATE ? URDOS_TK_FILE_EXTERNAL : URDOS_TK_FILE_REMOTE;
    why = files_change(card, entry, mask, add, list, list_len, aid, aid_len);
    if (why != URDOS_TK_OK) {
        return why;
    }
    return event_bit_put(card, entry, event, any_file(card, entry, mask)) ? URDOS_TK_OK : URDOS_TK_REGISTRY_ERROR;
}

bool urdos_tk_prioritized_pha(urdos_card *card, uint8_t entry)
{
    uint8_t mine = rec_u8(card, entry, AT(priority));
    uint8_t e;

    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (e != entry && used(card, e) && event_bit(card, e, URDOS_TK_EVENT_PROACTIVE_HANDLER_AVAILABLE) &&
            rec_u8(card, e, AT(priority)) <= mine) {
            return true;
        }
    }
    return false;
}

/* ---- uicc.toolkit.test (Annex E) ---- */

/* Annex E.2: the INS codes EVENT_TEST_RX_APDU takes at least: the five PIN commands, AUTHENTICATE and GET IDENTITY. */
static bool test_ins_listed(uint8_t ins)
{
    /* TS 102 221 v18.4 Table 10.5: VERIFY '20', CHANGE '24', DISABLE '26', ENABLE '28', UNBLOCK '2C', AUTHENTICATE '88' and
     * '89', GET IDENTITY '78'. The READ commands of EVENT_TEST_EXTERNAL_FILE_READ "shall not be supported by this event". */
    return ins == 0x20u || ins == 0x24u || ins == 0x26u || ins == 0x28u || ins == 0x2Cu || ins == 0x88u || ins == 0x89u || ins == 0x78u;
}

uint8_t urdos_tk_test_file_read(urdos_card *card, uint8_t entry, bool add, const uint8_t *list, uint16_t list_len,
                                const uint8_t *aid, uint8_t aid_len)
{
    uint8_t why;

    if (!used(card, entry)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    /* E.3: "The test toolkit events registration shall be successful only if the test configuration state is active". */
    if (add && !urdos_test_configuration_active(card)) {
        return URDOS_TK_EVENT_NOT_SUPPORTED;
    }
    why = files_change(card, entry, URDOS_TK_FILE_TEST_READ, add, list, list_len, aid, aid_len);
    if (why != URDOS_TK_OK) {
        return why;
    }
    return event_bit_put(card, entry, URDOS_TK_EVENT_TEST_EXTERNAL_FILE_READ, any_file(card, entry, URDOS_TK_FILE_TEST_READ))
               ? URDOS_TK_OK
               : URDOS_TK_REGISTRY_ERROR;
}

uint8_t urdos_tk_test_rx_apdu(urdos_card *card, uint8_t entry, bool add, const uint8_t *ins, uint16_t count)
{
    uint8_t list[URDOS_TK_TEST_INS_MAX];
    uint16_t i;
    uint8_t k;
    bool any = false;

    if (!used(card, entry) || !urdos_toolkit_record_read(card, entry, AT(test_ins), list, (uint16_t)sizeof(list))) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    if (add && !urdos_test_configuration_active(card)) {
        return URDOS_TK_EVENT_NOT_SUPPORTED;
    }
    /* "Any attempt to register for this event with an INS which is not part of the list ... shall fail." */
    for (i = 0u; i < count; i++) {
        if (add && !test_ins_listed(ins[i])) {
            return URDOS_TK_BAD_INPUT_PARAMETER;
        }
    }
    for (i = 0u; i < count; i++) {
        bool have = false;

        for (k = 0u; k < URDOS_TK_TEST_INS_MAX; k++) {
            if (list[k] == ins[i] && ins[i] != 0u) {
                have = true;
                if (!add) {
                    list[k] = 0u;
                }
            }
        }
        if (add && !have) {
            for (k = 0u; k < URDOS_TK_TEST_INS_MAX && list[k] != 0u; k++) {
            }
            if (k == URDOS_TK_TEST_INS_MAX) {
                return URDOS_TK_REGISTRY_ERROR;
            }
            list[k] = ins[i];
        }
    }
    for (k = 0u; k < URDOS_TK_TEST_INS_MAX; k++) {
        any = any || list[k] != 0u;
    }
    if (!urdos_toolkit_record_write(card, entry, AT(test_ins), list, (uint16_t)sizeof(list)) ||
        !event_bit_put(card, entry, URDOS_TK_EVENT_TEST_RX_APDU, any)) {
        return URDOS_TK_REGISTRY_ERROR;
    }
    return URDOS_TK_OK;
}

void urdos_toolkit_test_state_inactive(urdos_card *card)
{
    uint8_t list[URDOS_TK_TEST_INS_MAX];
    uint8_t e;
    uint8_t i;

    /* E.3: "When the test configuration state becomes inactive all events shall be deregistered." */
    memset(list, 0, sizeof(list));
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (!used(card, e)) {
            continue;
        }
        for (i = 0u; i < URDOS_TK_FILES_PER_ENTRY; i++) {
            uint16_t at = (uint16_t)(file_at(i) + offsetof(urdos_tk_file, events));

            (void)rec_put_u8(card, e, at, (uint8_t)(rec_u8(card, e, at) & ~URDOS_TK_FILE_TEST_READ));
        }
        (void)urdos_toolkit_record_write(card, e, AT(test_ins), list, (uint16_t)sizeof(list));
        (void)event_bit_put(card, e, URDOS_TK_EVENT_TEST_EXTERNAL_FILE_READ, false);
        (void)event_bit_put(card, e, URDOS_TK_EVENT_TEST_RX_APDU, false);
    }
}

/* ---- INSTALL's toolkit parameters (TS 102 226 v19 8.2.1.3.2.2.1 to 8.2.1.3.2.7) ---------------------------------- */

urdos_tk_params_status urdos_tk_params_read(const uint8_t *value, uint16_t len, urdos_tk_params *out)
{
    uint16_t at = 0u;
    uint8_t i;

    memset(out, 0, sizeof(*out));
    if (value == NULL || len < 4u) {
        return URDOS_TK_PARAMS_SHORT;
    }
    out->priority = value[at++];
    out->max_timers = value[at++];
    out->max_text = value[at++];
    out->menu_count = value[at++];
    /* 8.2.1.3.2.6: '00' is RFU. */
    if (out->priority == 0x00u) {
        return URDOS_TK_PARAMS_PRIORITY;
    }
    /* 8.2.1.3.2.3. */
    if (out->max_timers > URDOS_TK_TIMERS) {
        return URDOS_TK_PARAMS_TIMERS;
    }
    if (out->menu_count > URDOS_TK_MENU_PER_ENTRY || out->max_text > URDOS_TK_MENU_TEXT_MAX) {
        if ((uint32_t)at + 2u * out->menu_count > len) {
            return URDOS_TK_PARAMS_SHORT;
        }
        return URDOS_TK_PARAMS_MEMORY;
    }
    if ((uint32_t)at + 2u * out->menu_count + 2u > len) {
        return URDOS_TK_PARAMS_SHORT;
    }
    for (i = 0u; i < out->menu_count; i++) {
        out->positions[i] = value[at++];
        out->identifiers[i] = value[at++];
        /* "If the requested item identifier is ... in the range [128...255], then the card shall reject the INSTALL". */
        if (out->identifiers[i] >= 0x80u) {
            return URDOS_TK_PARAMS_ITEM_RANGE;
        }
    }
    out->max_channels = value[at++];
    if (out->max_channels > URDOS_TK_CHANNELS) {
        return URDOS_TK_PARAMS_CHANNELS;
    }
    out->msl_len = value[at++];
    if ((uint32_t)at + out->msl_len + 1u > len) {
        return URDOS_TK_PARAMS_SHORT;
    }
    if (out->msl_len > URDOS_TK_MSL_MAX) {
        return URDOS_TK_PARAMS_MSL;
    }
    /* 8.2.1.3.2.4.1: Minimum SPI1 ('01', one octet of data) is the one MSL parameter defined; the RFU ones are refused. */
    if (out->msl_len > 0u && (value[at] != 0x01u || out->msl_len != 2u)) {
        return URDOS_TK_PARAMS_MSL;
    }
    memcpy(out->msl, &value[at], out->msl_len);
    at = (uint16_t)(at + out->msl_len);
    {
        uint8_t tar_len = value[at++];

        /* 8.2.1.3.2.7: "if the length of TAR Value(s) field is incorrect" ('6A 80'). */
        if (tar_len % 3u != 0u) {
            return URDOS_TK_PARAMS_TAR_LENGTH;
        }
        if ((uint32_t)at + tar_len > len) {
            return URDOS_TK_PARAMS_SHORT;
        }
        if (tar_len / 3u > URDOS_TK_TARS_MAX) {
            return URDOS_TK_PARAMS_MEMORY;
        }
        out->tar_count = (uint8_t)(tar_len / 3u);
        memcpy(out->tars, &value[at], tar_len);
        at = (uint16_t)(at + tar_len);
    }
    /* The Maximum number of services is the last field; "Any additional parameters shall be ignored by the card". */
    if (at >= len) {
        return URDOS_TK_PARAMS_SHORT;
    }
    out->max_services = value[at];
    if (out->max_services > URDOS_TK_SERVICES) {
        return URDOS_TK_PARAMS_SERVICES;
    }
    return URDOS_TK_PARAMS_OK;
}

/* Whether a menu identifier is given to an entry already (or `taken` of this INSTALL). */
static bool item_taken(urdos_card *card, uint8_t id, const uint8_t *taken, uint8_t count)
{
    uint8_t e;
    uint8_t i;

    for (i = 0u; i < count; i++) {
        if (taken[i] == id) {
            return true;
        }
    }
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        for (i = 0u; used(card, e) && i < URDOS_TK_MENU_PER_ENTRY && i < rec_u8(card, e, AT(menu_count)); i++) {
            if (rec_u8(card, e, (uint16_t)(menu_at(i) + offsetof(urdos_tk_menu, id))) == id) {
                return true;
            }
        }
    }
    return false;
}

static urdos_tk_params_status install_entry(urdos_card *card, uint16_t instance, const urdos_tk_params *params, uint8_t *entry, bool live);

urdos_tk_params_status urdos_toolkit_install(urdos_card *card, uint16_t instance, const urdos_tk_params *params, uint8_t *entry)
{
    return install_entry(card, instance, params, entry, true);
}

urdos_tk_params_status urdos_toolkit_install_record(urdos_card *card, uint16_t instance, const urdos_tk_params *params, uint8_t *entry)
{
    return install_entry(card, instance, params, entry, false);
}

static urdos_tk_params_status install_entry(urdos_card *card, uint16_t instance, const urdos_tk_params *params, uint8_t *entry, bool live)
{
    uint8_t ids[URDOS_TK_MENU_PER_ENTRY];
    uint8_t free_entry = NO_ENTRY;
    uint16_t newest = 0u;
    uint8_t e;
    uint8_t i;
    urdos_tk_record r;

    if (params->priority == 0u) {
        return URDOS_TK_PARAMS_PRIORITY;
    }
    if (params->max_timers > URDOS_TK_TIMERS) {
        return URDOS_TK_PARAMS_TIMERS;
    }
    if (params->max_channels > URDOS_TK_CHANNELS) {
        return URDOS_TK_PARAMS_CHANNELS;
    }
    if (params->max_services > URDOS_TK_SERVICES) {
        return URDOS_TK_PARAMS_SERVICES;
    }
    if (params->menu_count > URDOS_TK_MENU_PER_ENTRY || params->max_text > URDOS_TK_MENU_TEXT_MAX ||
        params->tar_count > URDOS_TK_TARS_MAX || params->msl_len > URDOS_TK_MSL_MAX) {
        return URDOS_TK_PARAMS_MEMORY;
    }
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (!used(card, e)) {
            if (free_entry == NO_ENTRY) {
                free_entry = e;
            }
            continue;
        }
        if (rec_u16(card, e, AT(installed)) > newest) {
            newest = rec_u16(card, e, AT(installed));
        }
        /* 8.2.1.3.2.7: "If a TAR Value(s) is already assigned on the card for a Toolkit Application instance". */
        {
            uint8_t tars[3u * URDOS_TK_TARS_MAX];
            uint8_t n = rec_u8(card, e, AT(tar_count));
            uint8_t a;
            uint8_t b;

            if (n > URDOS_TK_TARS_MAX || !urdos_toolkit_record_read(card, e, AT(tars), tars, (uint16_t)(3u * n))) {
                return URDOS_TK_PARAMS_STORE;
            }
            for (a = 0u; a < params->tar_count; a++) {
                for (b = 0u; b < n; b++) {
                    if (memcmp(&params->tars[3u * a], &tars[3u * b], 3u) == 0) {
                        return URDOS_TK_PARAMS_TAR_TAKEN;
                    }
                }
            }
        }
    }
    for (i = 0u; i < params->tar_count; i++) {
        uint8_t j;

        for (j = 0u; j < i; j++) {
            if (memcmp(&params->tars[3u * i], &params->tars[3u * j], 3u) == 0) {
                return URDOS_TK_PARAMS_TAR_TAKEN;
            }
        }
    }
    /* A store that keeps the record beside the instance names its entry (urdos_tk_store.entry_for). */
    if (card->toolkit.store != NULL && card->toolkit.store->entry_for != NULL) {
        uint8_t tied = NO_ENTRY;

        free_entry = (card->toolkit.store->entry_for(card->toolkit.store->ctx, instance, &tied) && tied < URDOS_TK_ENTRIES_MAX && !used(card, tied))
                         ? tied
                         : NO_ENTRY;
    }
    if (free_entry == NO_ENTRY || newest == 0xFFFFu) {
        return URDOS_TK_PARAMS_MEMORY;
    }
    /* 8.2.1.3.2.3: a requested identifier taken or of [128..255] refused; '00' the first free value of [128..255]. */
    for (i = 0u; i < params->menu_count; i++) {
        uint8_t id = params->identifiers[i];

        if (id >= 0x80u) {
            return URDOS_TK_PARAMS_ITEM_RANGE;
        }
        if (id != 0u && item_taken(card, id, ids, i)) {
            return URDOS_TK_PARAMS_ITEM_TAKEN;
        }
        if (id == 0u) {
            unsigned v;

            for (v = 0x80u; v <= 0xFFu && item_taken(card, (uint8_t)v, ids, i); v++) {
            }
            if (v > 0xFFu) {
                return URDOS_TK_PARAMS_MEMORY;
            }
            id = (uint8_t)v;
        }
        ids[i] = id;
    }
    memset(&r, 0, sizeof(r));
    r.used = URDOS_TK_RECORD_USED;
    r.instance[0] = (uint8_t)(instance >> 8);
    r.instance[1] = (uint8_t)instance;
    r.installed[0] = (uint8_t)((newest + 1u) >> 8);
    r.installed[1] = (uint8_t)(newest + 1u);
    r.priority = params->priority;
    r.max_timers = params->max_timers;
    r.max_text = params->max_text;
    r.menu_count = params->menu_count;
    r.max_channels = params->max_channels;
    r.max_services = params->max_services;
    r.msl_len = params->msl_len;
    memcpy(r.msl, params->msl, params->msl_len);
    r.tar_count = params->tar_count;
    memcpy(r.tars, params->tars, 3u * params->tar_count);
    r.flags = URDOS_TK_REC_TOOLKIT;
    for (i = 0u; i < params->menu_count; i++) {
        r.menu[i].position = params->positions[i];
        r.menu[i].id = ids[i];
    }
    /* The used octet last: a record cut off before it is no entry. */
    if (!urdos_toolkit_record_write(card, free_entry, 1u, &((const uint8_t *)&r)[1], (uint16_t)(sizeof(r) - 1u)) ||
        !urdos_toolkit_record_write(card, free_entry, 0u, &r.used, 1u)) {
        return URDOS_TK_PARAMS_STORE;
    }
    /* A dormant record leaves the entry's session, a live applet's, as it is. */
    if (live) {
        memset(&card->toolkit.session[free_entry], 0, sizeof(card->toolkit.session[free_entry]));
        card->toolkit.session[free_entry].service = 0xFFu;
    }
    *entry = free_entry;
    return URDOS_TK_PARAMS_OK;
}

void urdos_toolkit_undo_suspension(urdos_card *card, uint8_t suspended_now)
{
    const urdos_tk_applets *a = card->toolkit.applets;

    /* The one it left waiting, when it is not the one that waited before it (untouched: it waits on). */
    if (suspended_now != NO_ENTRY && suspended_now != card->toolkit.suspended && a != NULL && a->drop != NULL) {
        a->drop(card, suspended_now);
    }
}

bool urdos_toolkit_uninstall(urdos_card *card, uint8_t entry)
{
    static const uint8_t ZERO[16] = { 0 };
    uint8_t i;
    uint8_t t;

    if (!used(card, entry)) {
        return false;
    }
    /* Clause 6.7.1.1: the list is modified "when an applet is successfully deleted": the entries below move up (D.10). */
    for (i = 0u; i < URDOS_TK_MENU_PER_ENTRY; i++) {
        uint8_t rank = rec_u8(card, entry, (uint16_t)(menu_at(i) + offsetof(urdos_tk_menu, rank)));

        if (rank != 0u) {
            if (!rec_put_u8(card, entry, (uint16_t)(menu_at(i) + offsetof(urdos_tk_menu, rank)), 0u) || !ranks_shift(card, (uint8_t)(rank + 1u), -1)) {
                return false;
            }
        }
    }
    for (t = 0u; t < URDOS_TK_CHANNELS; t++) {
        if (card->toolkit.channel_owner[t] == URDOS_TK_OWNER_ENTRY(entry)) {
            card->toolkit.channel_owner[t] = 0u;
        }
    }
    if (card->toolkit.suspended == entry) {
        card->toolkit.suspended = NO_ENTRY;
    }
    memset(&card->toolkit.session[entry], 0, sizeof(card->toolkit.session[entry]));
    if (!urdos_toolkit_record_write(card, entry, 0u, ZERO, 1u)) {
        return false;
    }
    menu_changed(card);
    registration_changed(card);
    return true;
}

/* ---- an applet's proactive command (clause 6.4) ---- */

uint8_t urdos_tk_next_number(const urdos_card *card)
{
    /* As urdos_proactive_issue numbers its commands (TS 102 223 v18.3 clause 6.5.1). */
    return (uint8_t)((card->proactive.last_number >= 0xFEu) ? 0x01u : card->proactive.last_number + 1u);
}

uint8_t urdos_tk_send(urdos_card *card, uint8_t entry, const uint8_t *list, uint16_t len)
{
    urdos_tk_session *s = &card->toolkit.session[entry];
    urdos_ctlv obj;
    uint16_t at = 0u;
    uint8_t type;
    uint8_t qualifier;
    uint8_t destination = 0u;
    const uint8_t *v;
    uint16_t n;

    if (entry >= URDOS_TK_ENTRIES_MAX || !used(card, entry)) {
        return URDOS_TK_COMMAND_NOT_ALLOWED;
    }
    /* The Command details come first (init); without them nothing can be checked or numbered. */
    if (urdos_ctlv_next(list, len, &at, &obj) != URDOS_CTLV_OK || obj.three_byte || obj.tag != URDOS_CAT_TAG_COMMAND_DETAILS || obj.len < 3u) {
        return URDOS_TK_COMMAND_NOT_ALLOWED;
    }
    type = obj.value[1];
    qualifier = obj.value[2];
    if (urdos_cat_object(list, len, URDOS_CAT_TAG_DEVICE_IDENTITIES, &v, &n) && n >= 2u) {
        destination = v[1];
    }
    /* "prevent the Toolkit applet from sending the following system proactive commands" */
    if (!urdos_cat_applet_may_send(type)) {
        return URDOS_TK_COMMAND_NOT_ALLOWED;
    }
    if (type == URDOS_CAT_TIMER_MANAGEMENT) {
        uint8_t mine = rec_u8(card, entry, AT(timers));

        if (!urdos_cat_object(list, len, URDOS_CAT_TAG_TIMER_IDENTIFIER, &v, &n) || n < 1u || v[0] < 1u || v[0] > URDOS_TK_TIMERS ||
            (mine & (1u << (v[0] - 1u))) == 0u) {
            return URDOS_TK_COMMAND_NOT_ALLOWED;
        }
    }
    s->service = 0xFFu;
    if (type == CMD_DECLARE_SERVICE) {
        /* Clause 8.63: the Service Record's second octet is the service identifier. */
        if (!urdos_cat_object(list, len, TAG_SERVICE_RECORD, &v, &n) || n < 2u || v[1] >= URDOS_TK_SERVICES ||
            (rec_u8(card, entry, AT(services)) & (1u << v[1])) == 0u) {
            return URDOS_TK_COMMAND_NOT_ALLOWED;
        }
        s->service = v[1];
        s->service_action = qualifier;
    }
    if (type == URDOS_CAT_SEND_DATA || type == URDOS_CAT_RECEIVE_DATA || type == URDOS_CAT_CLOSE_CHANNEL) {
        uint8_t ch = (uint8_t)(destination - 0x20u);

        if (destination < 0x21u || destination > 0x27u || (s->channels & (1u << (ch - 1u))) == 0u) {
            return URDOS_TK_COMMAND_NOT_ALLOWED;
        }
        s->closing = type == URDOS_CAT_CLOSE_CHANNEL ? ch : 0u;
    }
    if (type == URDOS_CAT_OPEN_CHANNEL && bits(s->channels) + s->opened >= rec_u8(card, entry, AT(max_channels))) {
        return URDOS_TK_COMMAND_NOT_ALLOWED;
    }
    if (!urdos_proactive_issue_list(card, URDOS_TK_OWNER_ENTRY(entry), list, len)) {
        return URDOS_TK_HANDLER_NOT_AVAILABLE;
    }
    if (type == URDOS_CAT_OPEN_CHANNEL) {
        s->opened++;
    }
    return URDOS_TK_OK;
}

/* ---- the envelopes and the other triggers (clause 6.2) ------------------------------------------------------------ */

/* Clause 6.2 (page 19): a BER-TLV tag that ToolkitConstants does not define, or that TS 101 220 v19 Table 7.17 reserves for 3GPP. */
static bool unrecognized_tag(uint8_t tag)
{
    /* ToolkitConstants' BTAGs are 'D0', 'D3', 'D4', 'D6', 'D7'; 'DC' has an event of its own (EVENT_TERMINAL_APPLICATIONS);
     * 'D1' is the card's own (core/src/ota.c) and 'D8' never comes over the interface (Table 7.17). */
    /* 'D2', 'D5' and 'D9' have TS 31.130's events (uicc.usim.toolkit.ToolkitConstants' BTAGs). */
    return !(tag == 0xD0u || tag == 0xD3u || tag == 0xD4u || tag == 0xD6u || tag == 0xD7u || tag == 0xDCu || tag == 0xD1u || tag == 0xD8u ||
             tag == 0xD2u || tag == 0xD5u || tag == 0xD9u);
}

/* The Table 1 event of an Event download's event of clause 8.25; 0 for one Table 1 does not have (3GPP's, eCAT's). */
static int16_t event_of_download(uint8_t code)
{
#define URDOS_TK_DOWNLOAD_ROW(first, last, name, raised, detail)        \
    if ((raised) == URDOS_TK_BY_EVENT_DOWNLOAD && (detail) == code) {   \
        return (int16_t)(first);                                        \
    }
    URDOS_TK_EVENT_TABLE(URDOS_TK_DOWNLOAD_ROW)
#undef URDOS_TK_DOWNLOAD_ROW
    /* TS 31.130 v19.2.0's Event downloads (TS 31.111 v19.4 clause 8.25). */
#define URDOS_USAT_DOWNLOAD_ROW(value, name, raised, detail)          \
    if ((raised) == URDOS_TK_BY_EVENT_DOWNLOAD && (detail) == code) { \
        return (int16_t)(value);                                      \
    }
    URDOS_USAT_EVENT_TABLE(URDOS_USAT_DOWNLOAD_ROW)
#undef URDOS_USAT_DOWNLOAD_ROW
    return 0;
}

/*
 * Clause 6.10.6 (sweep NEW-3 of ts_102223v18.3-2): "If the total lengths of the COMPREHENSION-TLV data objects are not
 * consistent with the length given in the BER-TLV data object, then the whole BER-TLV data object shall be rejected";
 * an object of an unknown tag with comprehension required rejects it too (clause 6.10.4), one without is passed over.
 * The envelope is walked whole before anything acts on it.
 */
static bool envelope_whole(const uint8_t *value, uint16_t len)
{
    uint16_t at = 0u;
    urdos_ctlv obj;
    urdos_ctlv_status st;
    unsigned guard;

    for (guard = 0u; guard <= len; guard++) {
        st = urdos_ctlv_next(value, len, &at, &obj);
        /* Clause 6.10.2: what is not a whole tag and length is ignored; a tag Table 7.2 does not have ends the reading. */
        if (st == URDOS_CTLV_END || st == URDOS_CTLV_SHORT || st == URDOS_CTLV_BAD_TAG) {
            return true;
        }
        if (st != URDOS_CTLV_OK) {
            return false;
        }
    }
    return false;
}

/* The poll interval negotiation's answer (clause 6.7.1.4; TS 102 223 v18.3 clause 7.5.22.2 and 8.97). */
static uint16_t negotiation_answer(urdos_card *card, uint16_t offer, uint8_t *out, uint16_t cap, uint16_t *out_len)
{
    uint16_t want = poll_wanted(card);
    uint8_t result[1];
    uint8_t duration[2];
    uint16_t at = 0u;

    *out_len = 0u;
    if (want != 0u && want < offer) {
        /* "Modified", with the lowest duration the applets asked for. */
        result[0] = 0x02u;
        duration[0] = want <= 255u ? 0x01u : 0x00u;
        duration[1] = (uint8_t)(want <= 255u ? want : ((want + 59u) / 60u > 255u ? 255u : (want + 59u) / 60u));
        if (!urdos_ctlv_put(out, cap, &at, CR | TAG_RESULT_OF_CONTROL, result, 1u) ||
            !urdos_ctlv_put(out, cap, &at, CR | TAG_DURATION, duration, 2u)) {
            return URDOS_SW_OK;
        }
        card->toolkit.poll_negotiated = want;
    } else {
        /* "Accepted", without the Duration: Rel-12 to Rel-14 terminals do not expect it (clause 6.7.1.4 NOTE). */
        result[0] = 0x00u;
        if (!urdos_ctlv_put(out, cap, &at, CR | TAG_RESULT_OF_CONTROL, result, 1u)) {
            return URDOS_SW_OK;
        }
        card->toolkit.poll_negotiated = offer;
    }
    *out_len = at;
    return URDOS_SW_OK;
}

/* The C applications' Event download and Timer expiration (TS 102 223 v18.3 clauses 7.5 and 7.4.2). */
static urdos_sw applications_envelope(urdos_card *card, uint8_t tag, const uint8_t *value, uint16_t len, uint8_t *timer_taken)
{
    const urdos_toolkit_application *const *app;
    urdos_ctlv obj;
    uint16_t at = 0u;

    if (tag == 0xD6u) {
        uint8_t event;
        uint8_t only = 0u;

        /* Clause 7.5.x: the Event list comes first and "shall contain only one event": two are no event (REPORT D5). */
        if (urdos_ctlv_next(value, len, &at, &obj) != URDOS_CTLV_OK || obj.three_byte || obj.tag != URDOS_CAT_TAG_EVENT_LIST
            || obj.len != 1u) {
            return URDOS_SW_OK;
        }
        event = obj.value[0];
        if (event >= EVENTS || ((card->toolkit.registered >> event) & 1u) == 0u) {
            return URDOS_SW_OK;
        }
        /*
         * A session event is the runtime's first (the channel table, urdos_bip_note_event), then its channel's
         * owner's alone: an applet's channel is none of the C applications', one of theirs goes to that one. A
         * channel nobody owns goes to the applications that asked for the event, each reading only its own channel.
         */
        if (event == URDOS_CAT_EVENT_DATA_AVAILABLE || event == URDOS_CAT_EVENT_CHANNEL_STATUS) {
            uint8_t ch = channel_of(&value[at], (uint16_t)(len - at));

            urdos_bip_note_event(card, event, &value[at], (uint16_t)(len - at));
            if (ch >= 1u && ch <= URDOS_TK_CHANNELS) {
                only = card->toolkit.channel_owner[ch - 1u];
            }
            if (URDOS_TK_OWNER_IS_ENTRY(only)) {
                return URDOS_SW_OK;
            }
            /* An owner that is no application of the list (one that sends for another): every one that asked, as before. */
            if (only != 0u && application(only) == NULL) {
                only = 0u;
            }
        }
        for (app = urdos_toolkit_applications; *app != NULL; app++) {
            if (only != 0u && (*app)->id != only) {
                continue;
            }
            /* Only an application active in this card session hears of it (sweep NEW-3 of ts_102223v18.3-1). */
            if (asks(card, *app, event) && (*app)->on_event != NULL && active(card, *app)) {
                urdos_sw sw = (*app)->on_event(card, event, &value[at], (uint16_t)(len - at));

                if (sw != URDOS_SW_OK) {
                    return sw;
                }
            }
        }
        return URDOS_SW_OK;
    }
    if (tag == 0xD7u) {
        uint8_t timer = 0u;
        const uint8_t *timer_value = NULL;

        /* Clause 7.4.2: Device identities, Timer identifier, Timer value; the two the card needs are read by their tags. */
        while (urdos_ctlv_next(value, len, &at, &obj) == URDOS_CTLV_OK) {
            if (obj.three_byte) {
                continue;
            }
            /* Clause 6.10.8: an object longer than defined is read to its defined length. */
            if (obj.tag == URDOS_CAT_TAG_TIMER_IDENTIFIER && obj.len >= 1u && timer == 0u) {
                timer = obj.value[0];
            } else if (obj.tag == URDOS_CAT_TAG_TIMER_VALUE && obj.len >= 3u && timer_value == NULL) {
                timer_value = obj.value;
            }
        }
        *timer_taken = timer;
        /* Clause 8.37: timers '01' to '08'. */
        if (timer < 1u || timer > 8u || timer_value == NULL) {
            return URDOS_SW_OK;
        }
        for (app = urdos_toolkit_applications; *app != NULL; app++) {
            if (((*app)->timers & (1u << (timer - 1u))) != 0u && (*app)->on_timer != NULL) {
                *timer_taken = 0xFFu;
                return (*app)->on_timer(card, timer, timer_value);
            }
        }
        return URDOS_SW_OK;
    }
    return URDOS_SW_OK;
}

/* The response an applet posted, as the ENVELOPE's (clause 6.5); its status, or URDOS_TK_NOT_TAKEN for none. */
static uint16_t posted_response(urdos_card *card, uint8_t *out, uint16_t cap, uint16_t *out_len)
{
    const urdos_tk_applets *a = card->toolkit.applets;
    uint16_t sw = URDOS_TK_NOT_TAKEN;

    *out_len = 0u;
    if (a != NULL && a->posted != NULL) {
        *out_len = a->posted(card, out, cap, &sw);
        if (sw == 0u) {
            return URDOS_TK_NOT_TAKEN;
        }
    }
    return sw;
}

uint16_t urdos_toolkit_take_envelope(urdos_card *card, uint8_t tag, const uint8_t *value, uint16_t len, uint8_t *out, uint16_t cap,
                                     uint16_t *out_len)
{
    urdos_tk_cause cause;
    urdos_ctlv obj;
    uint16_t at = 0u;
    urdos_sw sw = URDOS_SW_OK;
    uint16_t posted;
    bool any = false;
    uint8_t e;
    uint8_t timer = 0u;

    *out_len = 0u;
    memset(&cause, 0, sizeof(cause));
    cause.tag = tag;
    cause.value = value;
    cause.len = len;
    /*
     * A formatted SMS-PP, Cell Broadcast or USSD download is the OTA's (core/src/ota.c, which triggers the applet of
     * its TAR through core/src/usim_toolkit.c); an unformatted one is TS 31.130's event for every applet registered,
     * and nobody's when none is (core/src/terminal.c then gives it to the OTA, which takes nothing of it).
     */
    if ((tag == 0xD1u || tag == 0xD2u || tag == 0xD9u) && urdos_usat_formatted(tag, value, len)) {
        return URDOS_TK_NOT_TAKEN;
    }
    if (!envelope_whole(value, len)) {
        /* Rejected whole: TS 102 221 v18.4 Table 10.16's ENVELOPE column has '67 00' for a length that is wrong. */
        return URDOS_SW_WRONG_LENGTH;
    }
    switch (tag) {
    case 0xD1u: /* TS 31.130 v19.2.0 clause 6.2: EVENT_UNFORMATTED_SMS_PP_ENV, every applet registered */
        cause.event = URDOS_USAT_EVENT_UNFORMATTED_SMS_PP_ENV;
        break;
    case 0xD2u: /* EVENT_UNFORMATTED_SMS_CB */
        cause.event = URDOS_USAT_EVENT_UNFORMATTED_SMS_CB;
        break;
    case 0xD9u: /* EVENT_UNFORMATTED_USSD */
        cause.event = URDOS_USAT_EVENT_UNFORMATTED_USSD;
        break;
    case 0xD5u: /* EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA: the one applet registered (clause 6.2) */
        cause.event = URDOS_USAT_EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA;
        break;
    case 0xD3u: { /* MENU SELECTION (clause 7.2): Item identifier, and Help request when help is asked */
        const uint8_t *v;
        uint16_t n;

        if (!urdos_cat_object(value, len, TAG_ITEM_IDENTIFIER, &v, &n) || n < 1u) {
            return URDOS_SW_OK;
        }
        cause.item = v[0];
        cause.event = urdos_cat_object(value, len, TAG_HELP_REQUEST, &v, &n) ? URDOS_TK_EVENT_MENU_SELECTION_HELP_REQUEST
                                                                             : URDOS_TK_EVENT_MENU_SELECTION;
        {
            /* Row A223: an entry of a C application in the last SET UP MENU is that application's. */
            uint8_t k;

            for (k = 0u; k < card->toolkit.app_item_count && k < URDOS_TK_APP_ITEMS_MAX; k++) {
                const urdos_toolkit_application *owner = application(card->toolkit.app_items[k][1]);

                if (card->toolkit.app_items[k][0] != cause.item) {
                    continue;
                }
                if (owner == NULL || owner->dynamic == NULL || owner->dynamic->on_menu == NULL || !active(card, owner)) {
                    return URDOS_SW_OK;
                }
                return owner->dynamic->on_menu(card, card->toolkit.app_items[k][2],
                                               cause.event == URDOS_TK_EVENT_MENU_SELECTION_HELP_REQUEST);
            }
        }
        break;
    }
    case 0xD4u: /* CALL CONTROL: the one applet registered (clause 6.2) */
        cause.event = URDOS_TK_EVENT_CALL_CONTROL_BY_NAA;
        break;
    case 0xD6u: {
        sw = applications_envelope(card, tag, value, len, &timer);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        if (urdos_ctlv_next(value, len, &at, &obj) != URDOS_CTLV_OK || obj.three_byte || obj.tag != URDOS_CAT_TAG_EVENT_LIST ||
            obj.len != 1u) {
            return URDOS_SW_OK;
        }
        cause.event = event_of_download(obj.value[0]);
        if (cause.event == 0) {
            return URDOS_SW_OK;
        }
        cause.channel = channel_of(value, len);
        if (cause.event == URDOS_TK_EVENT_LOCAL_CONNECTION) {
            const uint8_t *v;
            uint16_t n;

            /* Clause 7.5.13: the Service Record's service identifier names the applet. */
            if (urdos_cat_object(value, len, TAG_SERVICE_RECORD, &v, &n) && n >= 2u) {
                cause.service = v[1];
            } else {
                cause.service = 0xFFu;
            }
        }
        if (cause.event == URDOS_TK_EVENT_POLL_INTERVAL_NEGOTIATION) {
            const uint8_t *v;
            uint16_t n;
            uint16_t offer = urdos_cat_object(value, len, TAG_DURATION, &v, &n) ? seconds_of(v, n) : 0u;

            card->toolkit.negotiating = true;
            card->toolkit.negotiation_offer = offer;
            (void)raise(card, &cause);
            card->toolkit.negotiating = false;
            if (offer == 0u) {
                return URDOS_SW_OK;
            }
            {
                urdos_sw r = negotiation_answer(card, offer, out, cap, out_len);

                /* A changed system poll interval goes out as POLL INTERVAL as well (clause 6.7.1.3). */
                registration_changed(card);
                return r;
            }
        }
        break;
    }
    case 0xD7u:
        sw = applications_envelope(card, tag, value, len, &timer);
        if (timer == 0xFFu || sw != URDOS_SW_OK) {
            return sw;
        }
        cause.event = URDOS_TK_EVENT_TIMER_EXPIRATION;
        cause.timer = timer;
        break;
    case 0xDCu:
        cause.event = URDOS_TK_EVENT_TERMINAL_APPLICATIONS;
        break;
    default:
        if (!unrecognized_tag(tag)) {
            return URDOS_TK_NOT_TAKEN;
        }
        cause.event = URDOS_TK_EVENT_UNRECOGNIZED_ENVELOPE;
        break;
    }
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        any = any || (used(card, e) && event_bit(card, e, cause.event));
    }
    if (!any) {
        /* No applet takes it: Event download and Timer expiration were the applications' or nobody's ('90 00'). */
        return (tag == 0xD6u || tag == 0xD7u || tag == 0xD3u) ? URDOS_SW_OK : URDOS_TK_NOT_TAKEN;
    }
    sw = raise(card, &cause);
    posted = posted_response(card, out, cap, out_len);
    if (sw == URDOS_SW_TOOLKIT_BUSY) {
        *out_len = 0u;
        return sw;
    }
    if (posted != URDOS_TK_NOT_TAKEN) {
        return posted;
    }
    return URDOS_SW_OK;
}

/* urdos/usim_toolkit.h. TS 31.130 v19.2.0 clause 6.2, the formatted events, "1 / n (per TAR)". */
uint16_t urdos_usat_trigger_tar(urdos_card *card, int16_t event, const uint8_t tar[3], uint8_t tag, const uint8_t *value,
                                uint16_t len, uint8_t *out, uint16_t cap, uint16_t *out_len)
{
    const handler_row *row = handlers_of(event);
    urdos_tk_cause cause;
    uint16_t posted;
    urdos_sw sw;

    *out_len = 0u;
    if (row == NULL || row->how_many != URDOS_TK_PER_TAR) {
        return URDOS_TK_NOT_TAKEN;
    }
    memset(&cause, 0, sizeof(cause));
    cause.event = event;
    memcpy(cause.tar, tar, 3u);
    cause.tag = tag;
    cause.value = value;
    cause.len = len;
    if (triggered_set(card, &cause, row) == 0u) {
        return URDOS_TK_NOT_TAKEN;
    }
    card->toolkit.iso_status = 0u;
    sw = raise(card, &cause);
    posted = posted_response(card, out, cap, out_len);
    /* Clause 6.1.1: the exception with reason code '6F XX' that an applet triggered by EVENT_FORMATTED_SMS_PP_ENV throws is sent. */
    if (event == URDOS_USAT_EVENT_FORMATTED_SMS_PP_ENV && (card->toolkit.iso_status & 0xFF00u) == 0x6F00u) {
        *out_len = 0u;
        return card->toolkit.iso_status;
    }
    if (sw == URDOS_SW_TOOLKIT_BUSY) {
        *out_len = 0u;
        return sw;
    }
    return posted != URDOS_TK_NOT_TAKEN ? posted : URDOS_SW_OK;
}

bool urdos_usat_tar_applet(urdos_card *card, int16_t event, const uint8_t tar[3], uint8_t *msl, uint8_t *msl_len, uint8_t *aid,
                           uint8_t *aid_len)
{
    const urdos_tk_applets *a = card->toolkit.applets;
    const handler_row *row = handlers_of(event);
    uint8_t e;

    *msl_len = 0u;
    *aid_len = 0u;
    if (row == NULL || row->how_many != URDOS_TK_PER_TAR || a == NULL || a->associated == NULL) {
        return false;
    }
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (!selectable(card, e) || !event_bit(card, e, event) || !has_tar(card, e, tar)) {
            continue;
        }
        *msl_len = rec_u8(card, e, AT(msl_len));
        if (*msl_len > URDOS_TK_MSL_MAX || !urdos_toolkit_record_read(card, e, AT(msl), msl, *msl_len)) {
            *msl_len = 0u;
            return false;
        }
        return a->associated(card, e, aid, aid_len) && *aid_len >= 5u && *aid_len <= 16u;
    }
    return false;
}

/* urdos/usim_toolkit.h. */
bool urdos_usat_registered(urdos_card *card, int16_t event)
{
    uint8_t e;

    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (selectable(card, e) && event_bit(card, e, event)) {
            return true;
        }
    }
    return false;
}

/* urdos/usim_toolkit.h; TS 31.130 v19.2.0 clause 6.2, the unformatted events "n/n" (Table 2), a linked message. */
uint16_t urdos_usat_raise_linked(urdos_card *card, int16_t event, uint8_t tag, const uint8_t *value, uint16_t len, uint8_t *out,
                                 uint16_t cap, uint16_t *out_len)
{
    urdos_tk_cause cause;
    uint16_t posted;
    urdos_sw sw;

    *out_len = 0u;
    memset(&cause, 0, sizeof(cause));
    cause.event = event;
    cause.tag = tag;
    cause.value = value;
    cause.len = len;
    sw = raise(card, &cause);
    posted = posted_response(card, out, cap, out_len);
    if (sw == URDOS_SW_TOOLKIT_BUSY) {
        *out_len = 0u;
        return sw;
    }
    return posted != URDOS_TK_NOT_TAKEN ? posted : URDOS_SW_OK;
}

urdos_sw urdos_toolkit_envelope(urdos_card *card, uint8_t tag, const uint8_t *value, uint16_t len)
{
    uint8_t out[1];
    uint16_t n = 0u;
    uint16_t sw = urdos_toolkit_take_envelope(card, tag, value, len, out, 0u, &n);

    return sw == URDOS_TK_NOT_TAKEN ? URDOS_SW_OK : (urdos_sw)sw;
}

/* An event of no envelope for every applet registered to it (Table 2's n/n rows). */
static void raise_plain(urdos_card *card, int16_t event, uint8_t tag, const uint8_t *value, uint16_t len)
{
    urdos_tk_cause cause;

    memset(&cause, 0, sizeof(cause));
    cause.event = event;
    cause.tag = tag;
    cause.value = value;
    cause.len = len;
    (void)raise(card, &cause);
}

void urdos_toolkit_first_command(urdos_card *card)
{
    if (!card->toolkit.first_due) {
        return;
    }
    card->toolkit.first_due = false;
    /* Clause 6.2 (page 18): before the first APDU's status, and before any event that APDU raises. */
    raise_plain(card, URDOS_TK_EVENT_FIRST_COMMAND_AFTER_ATR, 0u, NULL, 0u);
}

void urdos_toolkit_capability(urdos_card *card, const uint8_t *tlv, uint16_t len)
{
    /*
     * The template's value kept as sent for uicc.system's TerminalCapabilityHandler
     * (TS 102 241 v18.1 Annex A). core/src/terminal.c has read the template: 'A9' and
     * a length of one octet that is the rest (TS 102 221 v18.4 clause 11.1.19.2.0).
     */
    memset(&card->terminal_capability, 0, sizeof(card->terminal_capability));
    if (len >= 2u && tlv[1] == len - 2u && tlv[1] <= URDOS_TERMINAL_CAPABILITY_MAX) {
        memcpy(card->terminal_capability.value, &tlv[2], tlv[1]);
        card->terminal_capability.len = tlv[1];
        card->terminal_capability.kept = true;
    }
    /* The handler of TERMINAL CAPABILITY's event is the TerminalCapabilityHandler of v18.1 (not in uicc.toolkit 1.9). */
    raise_plain(card, URDOS_TK_EVENT_TERMINAL_CAPABILITY, 0u, tlv, len);
}

void urdos_toolkit_application_deselect(urdos_card *card, const uint8_t *aid, uint8_t aid_len)
{
    uint8_t list[2u + 16u];
    uint16_t at = 0u;

    /* "The AID of the deselected application is available ... in the EnvelopeHandler, as an AID Simple TLV" (clause 6.2). */
    if (aid_len > 16u || !urdos_ctlv_put(list, sizeof(list), &at, CR | TAG_AID, aid, aid_len)) {
        return;
    }
    raise_plain(card, URDOS_TK_EVENT_APPLICATION_DESELECT, 0u, list, at);
}

/* Whether a registration of `entry` covers the updated file: the file itself, or its parent DF (Annex A). */
static bool file_watched(urdos_card *card, uint8_t entry, uint8_t mask, const uint8_t *aid, uint8_t aid_len, const uint8_t *path,
                         uint8_t path_len)
{
    uint8_t i;

    for (i = 0u; i < URDOS_TK_FILES_PER_ENTRY; i++) {
        urdos_tk_file f;

        if (!urdos_toolkit_record_read(card, entry, file_at(i), (uint8_t *)&f, (uint16_t)sizeof(f)) || (f.events & mask) == 0u ||
            f.aid_len != aid_len || (aid_len > 0u && memcmp(f.aid, aid, aid_len) != 0) || f.path_len > sizeof(f.path)) {
            continue;
        }
        if (f.path_len == path_len && memcmp(f.path, path, path_len) == 0) {
            return true;
        }
        /* "If the path provided indicates a dedicated file (DF), the Applet shall be triggered when an elementary file that
         * is an immediate child of the DF is updated." */
        if (path_len >= 2u && f.path_len == path_len - 2u && memcmp(f.path, path, f.path_len) == 0) {
            return true;
        }
    }
    return false;
}

void urdos_toolkit_file_updated(urdos_card *card, bool remote, const uint8_t *aid, uint8_t aid_len, const uint8_t *path, uint8_t path_len,
                                const uint8_t *info, uint16_t info_len)
{
    uint8_t list[96];
    uint8_t files[1u + 16u];
    uint8_t devices[2];
    uint16_t at = 0u;
    uint16_t set = 0u;
    uint8_t mask = remote ? URDOS_TK_FILE_REMOTE : URDOS_TK_FILE_EXTERNAL;
    int16_t event = remote ? URDOS_TK_EVENT_REMOTE_FILE_UPDATE : URDOS_TK_EVENT_EXTERNAL_FILE_UPDATE;
    urdos_tk_cause cause;
    uint8_t e;

    if (path_len > 16u || aid_len > 16u || info_len > sizeof(list) / 2u) {
        return;
    }
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (selectable(card, e) && event_bit(card, e, event) && file_watched(card, e, mask, aid, aid_len, path, path_len)) {
            set |= (uint16_t)(1u << e);
        }
    }
    if (set == 0u) {
        return;
    }
    /* Clause 6.2 (page 20): Device Identity (terminal, or network for RFM, to UICC), File List of one file, the AID, the
     * File Update Information. */
    devices[0] = remote ? URDOS_CAT_DEVICE_NETWORK : URDOS_CAT_DEVICE_TERMINAL;
    devices[1] = URDOS_CAT_DEVICE_UICC;
    files[0] = 1u;
    memcpy(&files[1], path, path_len);
    if (!urdos_ctlv_put(list, sizeof(list), &at, CR | URDOS_CAT_TAG_DEVICE_IDENTITIES, devices, 2u) ||
        !urdos_ctlv_put(list, sizeof(list), &at, CR | TAG_FILE_LIST, files, (uint16_t)(1u + path_len)) ||
        (aid_len > 0u && !urdos_ctlv_put(list, sizeof(list), &at, CR | TAG_AID, aid, aid_len)) ||
        info_len > sizeof(list) - at) {
        return;
    }
    /* `info` is the File Update Information object(s) whole (tag, length, value), as the caller built them. */
    memcpy(&list[at], info, info_len);
    at = (uint16_t)(at + info_len);
    memset(&cause, 0, sizeof(cause));
    cause.event = event;
    cause.value = list;
    cause.len = at;
    {
        const urdos_tk_applets *a = card->toolkit.applets;

        if (a == NULL || a->trigger == NULL) {
            return;
        }
        card->toolkit.pending = cause;
        card->toolkit.pending.value = NULL;
        card->toolkit.pending_left = set;
        if (a->begin_event != NULL) {
            a->begin_event(card, &cause, false);
        }
        (void)run_triggers(card, set, false, false);
    }
}

void urdos_toolkit_test_read(urdos_card *card, const uint8_t *aid, uint8_t aid_len, const uint8_t *path, uint8_t path_len,
                             const uint8_t *apdu, uint16_t apdu_len)
{
    uint8_t list[2u + 4u + 2u + 17u + 2u + 16u + 2u + 255u];
    uint8_t files[1u + 16u];
    uint8_t devices[2];
    uint16_t at = 0u;
    uint16_t set = 0u;
    urdos_tk_cause cause;
    const urdos_tk_applets *a = card->toolkit.applets;
    uint8_t e;

    /* Annex E.2: only while the test configuration state is active; never for a remote script. */
    if (!urdos_test_configuration_active(card) || path_len > 16u || aid_len > 16u || apdu_len > 255u || a == NULL || a->trigger == NULL) {
        return;
    }
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (selectable(card, e) && event_bit(card, e, URDOS_TK_EVENT_TEST_EXTERNAL_FILE_READ) &&
            file_watched(card, e, URDOS_TK_FILE_TEST_READ, aid, aid_len, path, path_len)) {
            set |= (uint16_t)(1u << e);
        }
    }
    if (set == 0u) {
        return;
    }
    devices[0] = URDOS_CAT_DEVICE_TERMINAL;
    devices[1] = URDOS_CAT_DEVICE_UICC;
    files[0] = 1u;
    memcpy(&files[1], path, path_len);
    if (!urdos_ctlv_put(list, sizeof(list), &at, CR | URDOS_CAT_TAG_DEVICE_IDENTITIES, devices, 2u) ||
        !urdos_ctlv_put(list, sizeof(list), &at, CR | TAG_FILE_LIST, files, (uint16_t)(1u + path_len)) ||
        (aid_len > 0u && !urdos_ctlv_put(list, sizeof(list), &at, CR | TAG_AID, aid, aid_len)) ||
        !urdos_ctlv_put(list, sizeof(list), &at, CR | TAG_C_APDU, apdu, apdu_len)) {
        return;
    }
    memset(&cause, 0, sizeof(cause));
    cause.event = URDOS_TK_EVENT_TEST_EXTERNAL_FILE_READ;
    cause.value = list;
    cause.len = at;
    card->toolkit.pending = cause;
    card->toolkit.pending.value = NULL;
    card->toolkit.pending_left = set;
    if (a->begin_event != NULL) {
        a->begin_event(card, &cause, false);
    }
    /* "Any exception raised by the applet ... shall have no effect on the command execution." */
    (void)run_triggers(card, set, false, false);
}

void urdos_toolkit_test_apdu(urdos_card *card, const uint8_t *aid, uint8_t aid_len, const uint8_t *apdu, uint16_t apdu_len)
{
    uint8_t list[2u + 4u + 2u + 16u + 2u + 255u];
    uint8_t devices[2];
    uint8_t ins[URDOS_TK_TEST_INS_MAX];
    uint16_t at = 0u;
    uint16_t set = 0u;
    urdos_tk_cause cause;
    const urdos_tk_applets *a = card->toolkit.applets;
    uint8_t e;
    uint8_t k;

    if (!urdos_test_configuration_active(card) || apdu_len < 4u || apdu_len > 255u || aid_len > 16u || a == NULL || a->trigger == NULL) {
        return;
    }
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (!selectable(card, e) || !event_bit(card, e, URDOS_TK_EVENT_TEST_RX_APDU) ||
            !urdos_toolkit_record_read(card, e, AT(test_ins), ins, (uint16_t)sizeof(ins))) {
            continue;
        }
        for (k = 0u; k < URDOS_TK_TEST_INS_MAX; k++) {
            if (ins[k] != 0u && ins[k] == apdu[1]) {
                set |= (uint16_t)(1u << e);
            }
        }
    }
    if (set == 0u) {
        return;
    }
    devices[0] = URDOS_CAT_DEVICE_TERMINAL;
    devices[1] = URDOS_CAT_DEVICE_UICC;
    if (!urdos_ctlv_put(list, sizeof(list), &at, CR | URDOS_CAT_TAG_DEVICE_IDENTITIES, devices, 2u) ||
        (aid_len > 0u && !urdos_ctlv_put(list, sizeof(list), &at, CR | TAG_AID, aid, aid_len)) ||
        !urdos_ctlv_put(list, sizeof(list), &at, CR | TAG_C_APDU, apdu, apdu_len)) {
        return;
    }
    memset(&cause, 0, sizeof(cause));
    cause.event = URDOS_TK_EVENT_TEST_RX_APDU;
    cause.value = list;
    cause.len = at;
    card->toolkit.pending = cause;
    card->toolkit.pending.value = NULL;
    card->toolkit.pending_left = set;
    if (a->begin_event != NULL) {
        a->begin_event(card, &cause, false);
    }
    (void)run_triggers(card, set, false, false);
}

void urdos_toolkit_memory_failure(urdos_card *card)
{
    const urdos_tk_applets *a = card->toolkit.applets;
    uint16_t due = 0u;
    uint16_t set = 0u;
    urdos_tk_cause cause;
    uint8_t e;
    bool seeded = false;
    bool own;

    if (a == NULL || a->trigger == NULL) {
        return;
    }
    /*
     * Clause 6.2: "The event is reported once per applet, during the lifecycle of the card." The flags in a
     * transaction of the card's own when the command's is over (as PROACTIVE_HANDLER_AVAILABLE's deregistration).
     */
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if (selectable(card, e) && event_bit(card, e, URDOS_TK_EVENT_MEMORY_FAILURE) &&
            (rec_u8(card, e, AT(flags)) & URDOS_TK_REC_MEMORY_TOLD) == 0u) {
            due |= (uint16_t)(1u << e);
        }
    }
    if (due == 0u) {
        return;
    }
    own = card->platform != NULL && !card->platform->tx.open && urdos_card_own_begin(card, &seeded);
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if ((due & (1u << e)) != 0u && rec_put_u8(card, e, AT(flags), (uint8_t)(rec_u8(card, e, AT(flags)) | URDOS_TK_REC_MEMORY_TOLD))) {
            set |= (uint16_t)(1u << e);
        }
    }
    /* A flag the store did not keep tells nobody: the event is not sent (clause 6.7.2, "no guarantee"). */
    if (own && !urdos_card_own_commit(card, seeded, true)) {
        set = 0u;
    }
    if (set == 0u) {
        return;
    }
    memset(&cause, 0, sizeof(cause));
    cause.event = URDOS_TK_EVENT_MEMORY_FAILURE;
    card->toolkit.pending = cause;
    card->toolkit.pending_left = set;
    if (a->begin_event != NULL) {
        a->begin_event(card, &cause, false);
    }
    (void)run_triggers(card, set, false, false);
}

/* ---- the queue of file updates and stored short messages (urdos/toolkit.h, core/src/file_events.c) ---- */

#define TAG_ADDRESS 0x06u
#define TAG_SMS_TPDU 0x0Bu
/* A list of the runtime's, as the EnvelopeHandler holds one (TS 102 241 v18.1). */
#define URDOS_TK_LIST_MAX 255u

/*
 * EVENT_REMOTE_FILE_UPDATE of one RFM command string, the queue's first `n` entries, for each applet registered to one of
 * their files at least (clause 6.2, pages 21 and 22): Device Identity network to UICC; the AID when one of its files is in
 * an ADF; a File List of its files alone, one per successful update, in order; their File Update Information objects in
 * the same order. A list that does not fit the runtime's is cut after the last file that fits (NOTE 5). False while an
 * applet it triggered waits in send(): the others follow after its TERMINAL RESPONSE (updates_remote_done).
 */
static bool raise_remote(urdos_card *card, uint8_t n)
{
    const urdos_tk_applets *a = card->toolkit.applets;
    uint8_t order[URDOS_TK_ENTRIES_MAX];
    uint16_t set = 0u;
    uint8_t count;
    uint8_t i;
    uint8_t e;

    if (a == NULL || a->trigger == NULL) {
        return true;
    }
    for (e = 0u; e < URDOS_TK_ENTRIES_MAX; e++) {
        if ((card->toolkit.updates_remote_done & (1u << e)) == 0u && selectable(card, e) &&
            event_bit(card, e, URDOS_TK_EVENT_REMOTE_FILE_UPDATE)) {
            set |= (uint16_t)(1u << e);
        }
    }
    count = in_order(card, set, order);
    for (i = 0u; i < count; i++) {
        uint8_t list[URDOS_TK_LIST_MAX];
        uint8_t files[1u + URDOS_TK_UPDATES_MAX * 16u];
        uint8_t infos[URDOS_TK_UPDATES_MAX * URDOS_TK_UPDATE_INFO_MAX];
        uint8_t devices[2];
        const urdos_tk_update *aid = NULL;
        uint16_t files_len = 1u;
        uint16_t infos_len = 0u;
        uint16_t at = 0u;
        uint8_t k;
        urdos_tk_cause cause;

        e = order[i];
        card->toolkit.updates_remote_done = (uint16_t)(card->toolkit.updates_remote_done | (1u << e));
        files[0] = 0u;
        for (k = 0u; k < n; k++) {
            const urdos_tk_update *u = &card->file_updates[k];
            /* The objects before this one: Device Identity, the AID, the File List's tag and length (two octets past 127). */
            uint16_t head = (uint16_t)(4u + ((aid != NULL || u->aid_len != 0u) ? 2u + (aid != NULL ? aid->aid_len : u->aid_len) : 0u) + 3u);

            if (!file_watched(card, e, URDOS_TK_FILE_REMOTE, u->aid, u->aid_len, u->path, u->path_len)) {
                continue;
            }
            /* One ADF per list: a file of another ADF than the first's is not this list's. */
            if (u->aid_len != 0u && aid != NULL && (aid->aid_len != u->aid_len || memcmp(aid->aid, u->aid, u->aid_len) != 0)) {
                continue;
            }
            if ((size_t)head + files_len + u->path_len + infos_len + u->info_len > sizeof(list)) {
                break;
            }
            if (u->aid_len != 0u && aid == NULL) {
                aid = u;
            }
            memcpy(&files[files_len], u->path, u->path_len);
            files_len = (uint16_t)(files_len + u->path_len);
            files[0]++;
            memcpy(&infos[infos_len], u->info, u->info_len);
            infos_len = (uint16_t)(infos_len + u->info_len);
        }
        if (files[0] == 0u) {
            continue;
        }
        devices[0] = URDOS_CAT_DEVICE_NETWORK;
        devices[1] = URDOS_CAT_DEVICE_UICC;
        if (!urdos_ctlv_put(list, sizeof(list), &at, CR | URDOS_CAT_TAG_DEVICE_IDENTITIES, devices, 2u) ||
            (aid != NULL && !urdos_ctlv_put(list, sizeof(list), &at, CR | TAG_AID, aid->aid, aid->aid_len)) ||
            !urdos_ctlv_put(list, sizeof(list), &at, CR | TAG_FILE_LIST, files, files_len) || infos_len > sizeof(list) - at) {
            continue;
        }
        memcpy(&list[at], infos, infos_len);
        at = (uint16_t)(at + infos_len);
        memset(&cause, 0, sizeof(cause));
        cause.event = URDOS_TK_EVENT_REMOTE_FILE_UPDATE;
        cause.value = list;
        cause.len = at;
        card->toolkit.pending = cause;
        card->toolkit.pending.value = NULL;
        card->toolkit.pending_left = (uint16_t)(1u << e);
        if (a->begin_event != NULL) {
            a->begin_event(card, &cause, false);
        }
        (void)run_triggers(card, (uint16_t)(1u << e), false, false);
        if (card->toolkit.suspended != NO_ENTRY) {
            return false;
        }
    }
    return true;
}

/* The octets of TP-UD of TP-UDL `udl` under TP-DCS `dcs` (TS 23.038 v19 clause 4): septets for the GSM 7 bit default alphabet. */
static uint16_t user_data_octets(uint8_t dcs, uint8_t udl)
{
    bool septets = ((dcs & 0xC0u) == 0x00u && (dcs & 0x0Cu) == 0x00u) || (dcs & 0xE0u) == 0xC0u || ((dcs & 0xF0u) == 0xF0u && (dcs & 0x04u) == 0u);

    return septets ? (uint16_t)(((unsigned)udl * 7u + 7u) / 8u) : udl;
}

/*
 * EVENT_UNFORMATTED_SMS_PP_UPD (TS 31.130 v19.2.0 clause 6.2, pages 11 and 12): the record of EF SMS the
 * terminal updated, if it holds a short message received from the network (TS 31.102 v19.5 clause 4.2.25:
 * status b3 b1 '0 1') that is an SMS-DELIVER, as a COMPREHENSION-TLV list: Device Identities of length 2 (the
 * absolute record number and the record status), Address (the TS-Service-Centre-Address, its length octet left
 * out), SMS TPDU (to the end of its TP-UD), and the AID of an EF SMS of an ADF; the USATEnvelopeHandler's tag
 * is BTAG_SMS_PP_DOWNLOAD ('D1'). A formatted message (TS 31.115) is not raised here: it is the OTA's
 * EVENT_FORMATTED_SMS_PP_UPD (core/src/ota.c urdos_ota_sms_upd; A235), and so is a concatenated one of TP-PID
 * '7F' (formatted or not: the slot joins its records and tells which it is), in a transaction of the card's
 * own, as its counter moves after the command's has ended: what an applet did in it, and the invocation it
 * suspended in send(), go with a commit that fails, as with a command's (core/src/card.c). False while the OTA
 * waits on a packet's actions or Proof of Receipt: the update then stays queued.
 */
static bool raise_sms(urdos_card *card, const urdos_tk_update *u)
{
    uint8_t record[255];
    uint8_t list[URDOS_TK_LIST_MAX];
    uint8_t devices[2];
    uint16_t at = 0u;
    uint16_t tp;
    uint16_t ud;
    urdos_file_info info;
    urdos_tk_cause cause;

    if (!urdos_fs_info(card->fs, u->node, &info) || info.record_length < 2u || info.record_length > sizeof(record) ||
        !urdos_fs_read_record(card->fs, u->node, u->info[0], record) || (record[0] & 0x05u) != 0x01u) {
        return true;
    }
    /* TS 24.011's RP-OA: its length (octets, the type of number included), then the address; then the TPDU (TS 23.040). */
    tp = (uint16_t)(2u + record[1]);
    if (record[1] < 1u || record[1] > 11u || tp + 2u > info.record_length || (record[tp] & 0x03u) != 0x00u || record[tp + 1u] > 20u) {
        return true;
    }
    ud = (uint16_t)(tp + 2u + 1u + (record[tp + 1u] + 1u) / 2u); /* TP-PID */
    if (ud + 10u > info.record_length) {
        return true;
    }
    ud = (uint16_t)(ud + 10u + user_data_octets(record[ud + 1u], record[ud + 9u])); /* past TP-PID, TP-DCS, TP-SCTS, TP-UDL, TP-UD */
    if (ud > info.record_length) {
        return true;
    }
    devices[0] = u->info[0];
    devices[1] = record[0];
    if (!urdos_ctlv_put(list, sizeof(list), &at, CR | URDOS_CAT_TAG_DEVICE_IDENTITIES, devices, 2u) ||
        !urdos_ctlv_put(list, sizeof(list), &at, CR | TAG_ADDRESS, &record[2], record[1]) ||
        !urdos_ctlv_put(list, sizeof(list), &at, CR | TAG_SMS_TPDU, &record[tp], (uint16_t)(ud - tp)) ||
        (u->aid_len != 0u && !urdos_ctlv_put(list, sizeof(list), &at, CR | TAG_AID, u->aid, u->aid_len))) {
        return true;
    }
    if (urdos_usat_formatted(0xD1u, list, at)) {
        urdos_proactive_mark before;
        bool seeded = false;
        bool own = card->platform != NULL && !card->platform->tx.open && urdos_card_own_begin(card, &seeded);
        bool done;

        urdos_proactive_save(card, &before);
        done = urdos_ota_sms_upd(card, u->info[0], record[0], &record[2], record[1], &record[tp], (uint16_t)(ud - tp), u->aid, u->aid_len);
        if (own && !urdos_card_own_commit(card, seeded, true)) {
            uint8_t suspended_now = card->toolkit.suspended;

            urdos_proactive_restore(card, &before);
            urdos_toolkit_undo_suspension(card, suspended_now);
        }
        return done;
    }
    memset(&cause, 0, sizeof(cause));
    cause.event = URDOS_USAT_EVENT_UNFORMATTED_SMS_PP_UPD;
    cause.tag = 0xD1u;
    cause.value = list;
    cause.len = at;
    (void)raise(card, &cause);
    return true;
}

void urdos_toolkit_raise_updates(urdos_card *card)
{
    unsigned guard;

    for (guard = 0u; guard < URDOS_TK_UPDATES_MAX && card->toolkit.updates > 0u; guard++) {
        const urdos_tk_update *u = &card->file_updates[0];
        uint8_t n = 1u;

        /* One event at a time: while an applet waits in send() or an event still has applets to trigger, the queue waits. */
        if (card->toolkit.suspended != NO_ENTRY || card->toolkit.pending.event != 0) {
            break;
        }
        if (u->kind == URDOS_TK_UPDATE_REMOTE) {
            while (n < card->toolkit.updates && card->file_updates[n].kind == URDOS_TK_UPDATE_REMOTE &&
                   card->file_updates[n].command == u->command) {
                n++;
            }
            if (!raise_remote(card, n)) {
                break;
            }
        } else if (u->kind == URDOS_TK_UPDATE_SMS) {
            /* A stored Command Packet waits while the OTA's slot owes a packet's actions or Proof of Receipt. */
            if (!raise_sms(card, u)) {
                break;
            }
        } else {
            urdos_toolkit_file_updated(card, false, u->aid, u->aid_len, u->path, u->path_len, u->info, u->info_len);
        }
        memmove(&card->file_updates[0], &card->file_updates[n], (size_t)(card->toolkit.updates - n) * sizeof(urdos_tk_update));
        card->toolkit.updates = (uint8_t)(card->toolkit.updates - n);
        card->toolkit.updates_remote_done = 0u;
    }
    card->toolkit.updates_command++;
}

/* ---- the commands, for the applications ---- */

/* Clause 8.38: hour, minute and second, each as the TP-Service-Centre-Time-Stamp of TS 23.040 codes it (semi-octets, low digit first). */
static uint8_t semi_octets(unsigned value)
{
    return (uint8_t)(((value % 10u) << 4) | (value / 10u));
}

bool urdos_cat_timer(urdos_card *card, uint8_t owner, uint8_t action, uint8_t timer, uint32_t seconds)
{
    const urdos_toolkit_application *app = application(owner);
    uint8_t objects[3u + 5u];
    uint16_t at = 0u;
    uint8_t value[3];
    bool offered = false;

#define URDOS_TIMER_ACTION(code, name, byte, bit)            \
    if (action == (code)) {                                  \
        offered = urdos_terminal_offers(card, (byte), (bit)); \
    }
    URDOS_CAT_TIMER_ACTIONS(URDOS_TIMER_ACTION)
#undef URDOS_TIMER_ACTION
    /* Clause 8.37: timers '01' to '08', and only one the application owns. */
    if (!offered || timer < 1u || timer > 8u || app == NULL || (app->timers & (1u << (timer - 1u))) == 0u) {
        return false;
    }
    if (!urdos_ctlv_put(objects, sizeof(objects), &at, CR | URDOS_CAT_TAG_TIMER_IDENTIFIER, &timer, 1u)) {
        return false;
    }
    if (action == 0x00u) {
        /*
         * Clause 6.4.21: a duration from 1 s to 24 h, and a terminal that can
         * report the expiry, the ENVELOPE (TIMER EXPIRATION) of byte 1 bit 6.
         */
        if (seconds < 1u || seconds > 24u * 3600u || !urdos_terminal_offers(card, 1u, 6u)) {
            return false;
        }
        value[0] = semi_octets(seconds / 3600u);
        value[1] = semi_octets((seconds / 60u) % 60u);
        value[2] = semi_octets(seconds % 60u);
        if (!urdos_ctlv_put(objects, sizeof(objects), &at, CR | URDOS_CAT_TAG_TIMER_VALUE, value, 3u)) {
            return false;
        }
    }
    return urdos_proactive_issue(card, owner, URDOS_CAT_TIMER_MANAGEMENT, action, URDOS_CAT_DEVICE_TERMINAL, objects, at);
}

bool urdos_cat_provide_local_information(urdos_card *card, uint8_t owner, uint8_t qualifier)
{
    bool offered = false;

#define URDOS_PLI(code, name, byte, bit)                     \
    if (qualifier == (code)) {                               \
        offered = urdos_terminal_offers(card, (byte), (bit)); \
    }
    URDOS_CAT_PLI_QUALIFIERS(URDOS_PLI)
#undef URDOS_PLI
    if (!offered || application(owner) == NULL) {
        return false;
    }
    return urdos_proactive_issue(card, owner, URDOS_CAT_PROVIDE_LOCAL_INFORMATION, qualifier, URDOS_CAT_DEVICE_TERMINAL, NULL, 0u);
}

bool urdos_cat_refresh(urdos_card *card, uint8_t owner, uint8_t mode)
{
    bool known = false;

#define URDOS_REFRESH_MODE(code, name) known = known || mode == (code);
    URDOS_CAT_REFRESH_MODES(URDOS_REFRESH_MODE)
#undef URDOS_REFRESH_MODE
    /* Byte 3 bit 8 for REFRESH, and byte 34 bit 6 for the mode "eUICC Profile State Change". */
    if (!known || !urdos_terminal_offers(card, 3u, 8u) || (mode == 0x09u && !urdos_terminal_offers(card, 34u, 6u))
        || application(owner) == NULL) {
        return false;
    }
    return urdos_proactive_issue(card, owner, URDOS_CAT_REFRESH, mode, URDOS_CAT_DEVICE_TERMINAL, NULL, 0u);
}

const urdos_toolkit_application *urdos_toolkit_application_of(uint8_t id)
{
    return application(id);
}
