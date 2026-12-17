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
 * UrdOS: periodic polling of the Remote Administration Server (urdos/ras_poll.h,
 * GP Amendment B v1.2 clause 3.7: "An internal event, for example a timer").
 *
 * The schedule is RAM of the card session (card->scp81.poll): what is left of each domain's interval, counted from the
 * start of the one timer that runs. A timer's expiry takes the seconds it was started with from every domain counting
 * (the terminal's Timer value of the envelope is not relied on: "The precision of the returned value cannot be relied
 * upon", TS 102 223 v18.3 clause 6.4.21); a change of the settings while it runs deactivates it, and the value its
 * TERMINAL RESPONSE gives ("the duration that remains before the timer elapses") says how much of it ran.
 */
#include "urdos/ras_poll.h"

#include <string.h>

#include "internal.h"
#include "urdos/cat.h"
#include "urdos/domain.h"
#include "urdos/hpsim.h"
#include "urdos/ipae.h"
#include "urdos/scp81.h"
#include "urdos/sd.h"
#include "urdos/toolkit.h"

_Static_assert(URDOS_RAS_POLL_DOMAINS == URDOS_SD_MAX, "a schedule for every domain a profile holds");
_Static_assert(URDOS_RAS_POLL_FIRST_SECONDS < URDOS_RAS_POLL_MIN_SECONDS, "the first poll of a CAT session comes before a whole interval");
_Static_assert(URDOS_RAS_POLL_TIMER >= 1u && URDOS_RAS_POLL_TIMER <= 8u && URDOS_RAS_POLL_TIMER != URDOS_SCP81_TIMER_RETRY &&
                   URDOS_RAS_POLL_TIMER != URDOS_SCP81_TIMER_IDLE,
               "a timer of clause 8.37 the session does not use");
/* Nor one of the other core applications' (the IPAe's two, the HPSIM's). */
_Static_assert(URDOS_RAS_POLL_TIMER != URDOS_IPAE_TIMER && URDOS_RAS_POLL_TIMER != URDOS_IPAE_WATCH_TIMER &&
                   URDOS_RAS_POLL_TIMER != URDOS_HPSIM_TIMER,
               "a timer no other application of the core owns");

/* TIMER MANAGEMENT's Command Qualifier (TS 102 223 v18.3 clause 8.6): '00' start, '01' deactivate. */
#define TIMER_START 0x00u
#define TIMER_DEACTIVATE 0x01u
/* Table 3-3: the Administration Session Triggering Parameters' tag; the poll's message when the object has none. */
#define TRIGGER_TAG 0x81u
/* `last` of a domain whose trigger was refused: this bit and the urdos_scp81_check. */
#define LAST_REFUSED 0x80u

static urdos_ras_poll *poll_of(urdos_card *card)
{
    return &card->scp81.poll;
}

/* ---- the object ---- */

typedef struct {
    uint8_t tag;
    const uint8_t *value;
    uint16_t len;
    const uint8_t *whole;
    uint16_t whole_len;
} item;

/* One BER-TLV of a one-octet tag and a length of one or two octets ('81 xx'): the only forms the object's 252 octets need. */
static bool next_item(const uint8_t *data, uint16_t len, uint16_t *at, item *out)
{
    uint16_t head = 2u;
    uint16_t n;

    if (*at >= len || (uint16_t)(len - *at) < 2u || (data[*at] & 0x1Fu) == 0x1Fu) {
        return false;
    }
    n = data[*at + 1u];
    if (n == 0x81u) {
        if ((uint16_t)(len - *at) < 3u || data[*at + 2u] < 0x80u) {
            return false;
        }
        n = data[*at + 2u];
        head = 3u;
    } else if (n > 0x7Fu) {
        return false;
    }
    if ((uint16_t)(len - *at - head) < n) {
        return false;
    }
    out->tag = data[*at];
    out->value = &data[*at + head];
    out->len = n;
    out->whole = &data[*at];
    out->whole_len = (uint16_t)(head + n);
    *at = (uint16_t)(*at + head + n);
    return true;
}

typedef struct {
    bool has_state;
    uint8_t state;
    bool has_interval;
    uint32_t interval;
    const uint8_t *trigger; /* the '81' TLV whole */
    uint16_t trigger_len;
} setting;

static urdos_ras_poll_result read_setting(const uint8_t *value, uint16_t len, setting *s)
{
    uint16_t at = 0u;
    item it;
    uint8_t seen = 0u;

    memset(s, 0, sizeof(*s));
    while (at < len) {
        uint8_t bit;
        uint8_t size = 0u;
        bool known = false;

        if (!next_item(value, len, &at, &it)) {
            return URDOS_RAS_POLL_MALFORMED;
        }
#define URDOS_RAS_POLL_ROW(row_tag, name, fixed, presence) \
        if (it.tag == (row_tag)) {                         \
            known = true;                              \
            size = (fixed);                            \
        }
        URDOS_RAS_POLL_TABLE(URDOS_RAS_POLL_ROW)
#undef URDOS_RAS_POLL_ROW
        if (!known) {
            return URDOS_RAS_POLL_UNKNOWN_TAG;
        }
        bit = (uint8_t)(1u << (it.tag & 0x07u));
        if ((seen & bit) != 0u) {
            return URDOS_RAS_POLL_TWICE;
        }
        seen = (uint8_t)(seen | bit);
        if (size != 0u && it.len != size) {
            return URDOS_RAS_POLL_WRONG_LENGTH;
        }
        if (it.tag == 0x80u) {
            s->has_state = true;
            s->state = it.value[0];
        } else if (it.tag == 0x82u) {
            s->has_interval = true;
            s->interval = ((uint32_t)it.value[0] << 24) | ((uint32_t)it.value[1] << 16) | ((uint32_t)it.value[2] << 8) | it.value[3];
        } else {
            s->trigger = it.whole;
            s->trigger_len = it.whole_len;
        }
    }
    if (!s->has_state) {
        return URDOS_RAS_POLL_NO_STATE;
    }
    if (s->state != URDOS_RAS_POLL_OFF && s->state != URDOS_RAS_POLL_ON) {
        return URDOS_RAS_POLL_BAD_STATE;
    }
    if (s->state == URDOS_RAS_POLL_ON && !s->has_interval) {
        return URDOS_RAS_POLL_NO_INTERVAL;
    }
    if (s->has_interval && s->interval < URDOS_RAS_POLL_MIN_SECONDS) {
        return URDOS_RAS_POLL_SHORT_INTERVAL;
    }
    if (s->trigger != NULL && urdos_scp81_check_trigger(s->trigger, s->trigger_len) != URDOS_SCP81_TAKEN) {
        return URDOS_RAS_POLL_BAD_TRIGGER;
    }
    return URDOS_RAS_POLL_OK;
}

urdos_ras_poll_result urdos_ras_poll_check(const uint8_t *value, uint16_t len)
{
    setting s;

    return read_setting(value, len, &s);
}

/* A selectable domain's object as its Data Store holds it, read: false for none, or one that does not hold (never written so). */
static bool stored_setting(const urdos_card *card, uint8_t domain, uint8_t *raw, uint16_t cap, setting *s)
{
    size_t n = 0u;
    urdos_sd sd;

    /*
     * A domain that is not selectable (LOCKED: "it shall reject all received commands", GPCS v2.4 clause
     * 5.3.2.4; INSTALLED) does not poll, as it is no receiver of a triggering message (core/src/rfm.c).
     */
    return urdos_card_has_files(card) && urdos_sd_read(card->fs, domain, &sd) && urdos_domain_selectable(sd.life_cycle) &&
           urdos_sd_store_get(card->fs, domain, URDOS_RAS_POLL_TAG, raw, cap, &n) &&
           read_setting(raw, (uint16_t)n, s) == URDOS_RAS_POLL_OK;
}

/* ---- the schedule ---- */

static bool counting(const urdos_ras_poll *p, uint8_t i)
{
    return (p->d[i].flags & (URDOS_RAS_POLL_F_ON | URDOS_RAS_POLL_F_DUE)) == URDOS_RAS_POLL_F_ON && i + 1u != p->running;
}

/* `seconds` of the timer passed: taken from every domain counting since its start; one at 0 is due. */
static void elapse(urdos_ras_poll *p, uint32_t seconds)
{
    uint8_t i;

    for (i = 0u; i < URDOS_RAS_POLL_DOMAINS; i++) {
        if (counting(p, i) && (p->d[i].flags & URDOS_RAS_POLL_F_FRESH) == 0u) {
            p->d[i].left = (p->d[i].left > seconds) ? p->d[i].left - seconds : 0u;
            if (p->d[i].left == 0u) {
                p->d[i].flags = (uint8_t)(p->d[i].flags | URDOS_RAS_POLL_F_DUE);
            }
        }
        p->d[i].flags = (uint8_t)(p->d[i].flags & ~URDOS_RAS_POLL_F_FRESH);
    }
    p->armed = 0u;
}

/*
 * A domain's interval starts now. While a timer runs the others count from its start: this one is marked to count from
 * now, and the timer is deactivated to learn how much of it ran (its TERMINAL RESPONSE), then started anew.
 */
static void interval_from_now(urdos_ras_poll *p, urdos_ras_poll_domain *d)
{
    d->left = d->interval;
    if (p->step == URDOS_RAS_POLL_ARMED || p->step == URDOS_RAS_POLL_STOP) {
        d->flags = (uint8_t)(d->flags | URDOS_RAS_POLL_F_FRESH);
        p->step = URDOS_RAS_POLL_STOP;
    }
}

/* The settings read again: a domain whose setting is new or changed starts its interval now. */
static void scan(urdos_card *card)
{
    urdos_ras_poll *p = poll_of(card);
    uint8_t raw[URDOS_SD_STORE_VALUE_MAX];
    uint8_t i;

    for (i = 0u; i < URDOS_RAS_POLL_DOMAINS; i++) {
        urdos_ras_poll_domain *d = &p->d[i];
        setting s;
        bool on = stored_setting(card, i, raw, (uint16_t)sizeof(raw), &s) && s.state == URDOS_RAS_POLL_ON;

        if (!on) {
            d->flags = 0u;
            d->interval = 0u;
            d->left = 0u;
            continue;
        }
        if (p->first) {
            d->flags = URDOS_RAS_POLL_F_ON;
            d->interval = s.interval;
            d->left = URDOS_RAS_POLL_FIRST_SECONDS;
        } else if ((d->flags & URDOS_RAS_POLL_F_ON) == 0u || d->interval != s.interval) {
            d->flags = URDOS_RAS_POLL_F_ON;
            d->interval = s.interval;
            interval_from_now(p, d);
        }
    }
    p->first = false;
    p->scan = false;
}

/* The soonest a counting domain is due; 0 for none. */
static uint32_t soonest(const urdos_ras_poll *p)
{
    uint32_t s = 0u;
    uint8_t i;

    for (i = 0u; i < URDOS_RAS_POLL_DOMAINS; i++) {
        if (counting(p, i) && (s == 0u || p->d[i].left < s)) {
            s = p->d[i].left;
        }
    }
    return s;
}

void urdos_ras_poll_profile(urdos_card *card)
{
    urdos_ras_poll *p = poll_of(card);

    /* "When the terminal is switched off or a reset is performed ... all timers are deactivated in the terminal." */
    p->step = URDOS_RAS_POLL_IDLE;
    p->out = false;
    p->armed = 0u;
    p->scan = true;
    p->first = true;
}

void urdos_ras_poll_changed(urdos_card *card)
{
    poll_of(card)->scan = true;
}

bool urdos_ras_poll_start(urdos_card *card)
{
    urdos_ras_poll *p = poll_of(card);
    uint8_t raw[URDOS_SD_STORE_VALUE_MAX];
    uint8_t k;

    if (p->scan && !p->out) {
        scan(card);
    }
    if (p->running > URDOS_RAS_POLL_DOMAINS) {
        p->running = 0u;
    }
    if (p->running != 0u || urdos_scp81_active(card)) {
        return false;
    }
    for (k = 0u; k < URDOS_RAS_POLL_DOMAINS; k++) {
        uint8_t i = (uint8_t)((p->next + k) % URDOS_RAS_POLL_DOMAINS);
        urdos_ras_poll_domain *d = &p->d[i];
        setting s;
        urdos_scp81_check check;

        if ((d->flags & URDOS_RAS_POLL_F_DUE) == 0u) {
            continue;
        }
        p->next = (uint8_t)((i + 1u) % URDOS_RAS_POLL_DOMAINS);
        d->flags = (uint8_t)(d->flags & ~(URDOS_RAS_POLL_F_DUE | URDOS_RAS_POLL_F_REFUSED));
        if (!stored_setting(card, i, raw, (uint16_t)sizeof(raw), &s) || s.state != URDOS_RAS_POLL_ON) {
            /* Turned off since: the next reading of the settings drops it. */
            p->scan = true;
            return false;
        }
        /*
         * "as if a triggering message had come": the object's '81', else '81 00' (all of it by completion). The
         * domain is the running one before the trigger: a session may end inside it (urdos_ras_poll_ended).
         */
        p->running = (uint8_t)(i + 1u);
        check = (s.trigger != NULL) ? urdos_scp81_trigger(card, i, s.trigger, s.trigger_len)
                                    : urdos_scp81_trigger(card, i, (const uint8_t *)"\x81\x00", 2u);
        if (check != URDOS_SCP81_TAKEN) {
            /* Refused (clause 3.12: "the triggering message shall be rejected"): the next interval. */
            p->running = 0u;
            interval_from_now(p, d);
            d->flags = (uint8_t)(d->flags | URDOS_RAS_POLL_F_REFUSED);
            d->last = (uint8_t)(LAST_REFUSED | (uint8_t)check);
            return false;
        }
        d->polls++;
        return true;
    }
    return false;
}

bool urdos_ras_poll_issue(urdos_card *card)
{
    urdos_ras_poll *p = poll_of(card);
    uint32_t s;

    if (p->out || card->proactive.state != URDOS_PROACTIVE_IDLE) {
        return false;
    }
    if (p->scan) {
        scan(card);
    }
    if (p->step == URDOS_RAS_POLL_STOP) {
        if (urdos_cat_timer(card, URDOS_SCP81_OWNER, TIMER_DEACTIVATE, URDOS_RAS_POLL_TIMER, 0u)) {
            p->out = true;
            return true;
        }
        /* No deactivation offered: what ran of the timer is not known; the new settings count from now, the others lose nothing. */
        elapse(p, 0u);
        p->step = URDOS_RAS_POLL_IDLE;
    }
    if (p->step != URDOS_RAS_POLL_IDLE) {
        return false;
    }
    s = soonest(p);
    if (s == 0u) {
        return false;
    }
    if (s > URDOS_RAS_POLL_LEG_MAX) {
        s = URDOS_RAS_POLL_LEG_MAX;
    }
    if (!urdos_cat_timer(card, URDOS_SCP81_OWNER, TIMER_START, URDOS_RAS_POLL_TIMER, s)) {
        /* The terminal's profile offers no TIMER MANAGEMENT or no TIMER EXPIRATION: no polls in this CAT session. */
        p->step = URDOS_RAS_POLL_UNABLE;
        return false;
    }
    p->armed = s;
    p->step = URDOS_RAS_POLL_ARM;
    p->out = true;
    p->starts++;
    return true;
}

/* The Timer value of a TERMINAL RESPONSE (clause 8.38: hours, minutes, seconds in semi-octets, low digit first) in seconds. */
static bool timer_value(const uint8_t *response, uint16_t len, uint32_t *seconds)
{
    const uint8_t *v;
    uint16_t n;
    uint8_t tlv[5];

    if (response == NULL || !urdos_cat_object_defined(response, len, URDOS_CAT_TAG_TIMER_VALUE, &v, &n) || n != 3u) {
        return false;
    }
    tlv[0] = URDOS_CAT_TAG_TIMER_VALUE;
    tlv[1] = 3u;
    memcpy(&tlv[2], v, 3u);
    return urdos_scp81_timer_seconds(tlv, seconds);
}

bool urdos_ras_poll_outcome(urdos_card *card, const uint8_t *response, uint16_t len)
{
    urdos_ras_poll *p = poll_of(card);
    const urdos_proactive_outcome *o = &card->proactive.outcome;
    bool performed = o->kind == URDOS_OUTCOME_ANSWERED && o->has_result && urdos_cat_result_class_of(o->general) == URDOS_CAT_RESULT_PERFORMED;
    uint32_t remains = 0u;

    if (!p->out) {
        return false;
    }
    p->out = false;
    if (p->step == URDOS_RAS_POLL_ARM) {
        /* A timer the terminal did not start: none in this CAT session (as an offer the profile does not make). */
        p->step = performed ? URDOS_RAS_POLL_ARMED : URDOS_RAS_POLL_UNABLE;
        if (!performed) {
            p->armed = 0u;
        }
    } else if (p->step == URDOS_RAS_POLL_STOP) {
        /* "the terminal shall pass the current value of the timer (i.e. the duration that remains before the timer elapses)". */
        if (performed && timer_value(response, len, &remains) && remains <= p->armed) {
            elapse(p, p->armed - remains);
        } else {
            elapse(p, 0u);
        }
        p->step = URDOS_RAS_POLL_IDLE;
    }
    return true;
}

void urdos_ras_poll_expired(urdos_card *card)
{
    urdos_ras_poll *p = poll_of(card);

    if (p->step == URDOS_RAS_POLL_ARMED || p->step == URDOS_RAS_POLL_STOP) {
        elapse(p, p->armed);
        p->step = URDOS_RAS_POLL_IDLE;
    }
}

void urdos_ras_poll_ended(urdos_card *card, uint8_t why)
{
    urdos_ras_poll *p = poll_of(card);
    urdos_ras_poll_domain *d;

    if (p->running == 0u || p->running > URDOS_RAS_POLL_DOMAINS) {
        p->running = 0u;
        return;
    }
    d = &p->d[p->running - 1u];
    p->running = 0u;
    /* The Session Retry Policy is spent or the session ended otherwise: a whole interval from now. */
    d->last = why;
    if ((d->flags & URDOS_RAS_POLL_F_ON) != 0u) {
        interval_from_now(p, d);
    }
}
