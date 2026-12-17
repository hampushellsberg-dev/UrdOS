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
 * UrdOS: periodic polling of the Remote Administration Server.
 *
 * GP Amendment B v1.2 clause 3.7 lets an Administration Session start on "An internal event, for example a timer" and
 * defines nothing more: what follows is UrdOS's own design, its labels UrdOS's, that clause cited as the permission.
 *
 * - Each security domain of the enabled profile may poll its RAS. Its setting is one object of its Data Store, the
 *   RAS Polling Parameters (tag URDOS_RAS_POLL_TAG), written by STORE DATA to that domain or by the profile's
 *   sdPersoData (both reach urdos_sd_store_put, core/src/sd.c, which holds the value to urdos_ras_poll_check). There
 *   is no other switch: no build option, no port flag, no firmware-level key (tests/test_ras_poll_switches.py).
 * - The polls run on the card's own TIMER MANAGEMENT (TS 102 223 v18.3 clause 6.4.21), as the IPAe polls its eIM
 *   (core/src/ipae.c): the terminal has eight timers and a profile up to URDOS_SD_MAX domains, so one timer of the SCP81
 *   application (URDOS_RAS_POLL_TIMER) is started for the domain due soonest, at most 24 h at a time ("The possible
 *   duration of a timer is between 1 s and 24 h"), and the card keeps what is left of each domain's interval.
 * - On a domain's expiry it starts an Administration Session "as if a triggering message had come": the message is the
 *   object's own Administration Session Triggering Parameters ('81', Table 3-3), or '81 00' when it has none, given to
 *   urdos_scp81_trigger, so clause 3.7's completion (the domain's parameters, then the ISD's, then clause 3.12's defaults)
 *   and every check of a trigger apply unchanged. A trigger refused waits for the next interval.
 * - A failed session follows the Session Retry Policy of clause 3.8.3 inside the session (core/src/scp81.c); once that is
 *   spent (or the session ends in any way) the domain waits a whole interval from the session's end.
 * - One session at a time (core/src/scp81.c): a poll that falls due while any session runs or one waits is held due and
 *   started when the card is idle ("it may not always be possible to retry immediately, e.g. if another session is being
 *   processed", clause 3.8.3, read for the poll too); due domains go in turn from the one after the last started.
 */
#ifndef URDOS_RAS_POLL_H
#define URDOS_RAS_POLL_H

#include <stdbool.h>
#include <stdint.h>

struct urdos_card;

/* The Data Store object of a domain's RAS Polling Parameters: a private-class constructed tag of UrdOS (ITU-T X.690 8.1.2). */
#define URDOS_RAS_POLL_TAG 0xFF50u
/*
 * The timer of TIMER MANAGEMENT the polls run on ('01' to '08'; '01' and '02' are the IPAe's, '06' the
 * HPSIM's, '07' and '08' the session's): '05', beside the HPSIM's '06' (urdos/hpsim.h
 * URDOS_HPSIM_TIMER; tests/test_hpsim.c test_hpsim_register holds the core's applications' timers apart), so that a Toolkit
 * applet allocates from '03' and '04' in a build that lists the SCP81 application.
 */
#define URDOS_RAS_POLL_TIMER 0x05u
/* The longest a timer runs (TS 102 223 v18.3 clause 6.4.21): a longer interval is several legs. */
#define URDOS_RAS_POLL_LEG_MAX (24u * 3600u)
/* The shortest interval taken (RS-D2), and the first poll of a CAT session after its TERMINAL PROFILE (RS-D1, as the IPAe's). */
#define URDOS_RAS_POLL_MIN_SECONDS 60u
#define URDOS_RAS_POLL_FIRST_SECONDS 30u
/* The domains the card keeps a schedule for: the domains of a profile (urdos/sd.h URDOS_SD_MAX, asserted in ras_poll.c). */
#define URDOS_RAS_POLL_DOMAINS 16u

/*
 * X(tag, name, size, presence): the rows of the RAS Polling Parameters, UrdOS's own, whole, 3 rows. `size` the fixed
 * length, 0 for "1-n". '80' Polling state: '00' off, '01' on. '82' Polling interval: seconds, four octets, most
 * significant first, at least URDOS_RAS_POLL_MIN_SECONDS; required when the state is on. '81' the Administration Session
 * Triggering Parameters the poll's message carries (GP Amendment B v1.2 Table 3-3, the same tag, held to the trigger's
 * own checks): the RAS to poll and how, else the domain's own Administration Session Parameters apply (clause 3.7).
 */
typedef enum {
    URDOS_RAS_POLL_MANDATORY = 1,
    URDOS_RAS_POLL_CONDITIONAL, /* required when '80' is '01' */
    URDOS_RAS_POLL_OPTIONAL
} urdos_ras_poll_presence;

#define URDOS_RAS_POLL_TABLE(X)                                    \
    X(0x80u, STATE, 1u, URDOS_RAS_POLL_MANDATORY)                  \
    X(0x81u, TRIGGERING_PARAMETERS, 0u, URDOS_RAS_POLL_OPTIONAL)   \
    X(0x82u, INTERVAL, 4u, URDOS_RAS_POLL_CONDITIONAL)

#define URDOS_RAS_POLL_OFF 0x00u
#define URDOS_RAS_POLL_ON 0x01u

/* Why a value of the object is refused (STORE DATA answers '6A 80' for each). */
typedef enum {
    URDOS_RAS_POLL_OK = 0,
    URDOS_RAS_POLL_MALFORMED,     /* a TLV that does not read, or bytes after the last */
    URDOS_RAS_POLL_UNKNOWN_TAG,   /* a tag of no row */
    URDOS_RAS_POLL_TWICE,         /* a row given twice */
    URDOS_RAS_POLL_WRONG_LENGTH,  /* a fixed length broken */
    URDOS_RAS_POLL_NO_STATE,      /* no '80' */
    URDOS_RAS_POLL_BAD_STATE,     /* '80' neither '00' nor '01' */
    URDOS_RAS_POLL_NO_INTERVAL,   /* on, and no '82' */
    URDOS_RAS_POLL_SHORT_INTERVAL,/* '82' below URDOS_RAS_POLL_MIN_SECONDS */
    URDOS_RAS_POLL_BAD_TRIGGER    /* '81' that urdos_scp81_check_trigger refuses */
} urdos_ras_poll_result;

/* The value of a RAS Polling Parameters object held to the table: OK, or the first reason it is refused. */
urdos_ras_poll_result urdos_ras_poll_check(const uint8_t *value, uint16_t len);

/* One domain's schedule, RAM of the card session (12 octets). */
typedef struct {
    uint8_t flags;      /* URDOS_RAS_POLL_F_* */
    uint8_t last;       /* the urdos_scp81_check of its last trigger refused, or the urdos_scp81_end of its last session */
    uint16_t polls;     /* sessions its polls started */
    uint32_t interval;  /* seconds, 0 when off */
    uint32_t left;      /* seconds until it is due, counted from the start of the timer that runs */
} urdos_ras_poll_domain;

#define URDOS_RAS_POLL_F_ON 0x01u
#define URDOS_RAS_POLL_F_DUE 0x02u
#define URDOS_RAS_POLL_F_FRESH 0x04u /* set while the timer ran: its `left` counts from now, not from the timer's start */
#define URDOS_RAS_POLL_F_REFUSED 0x08u

/* Where the timer is. */
typedef enum {
    URDOS_RAS_POLL_IDLE = 0, /* no timer runs; one is started when a domain is on and not due */
    URDOS_RAS_POLL_ARM,      /* TIMER MANAGEMENT (start) is out */
    URDOS_RAS_POLL_ARMED,    /* the timer runs for `armed` seconds */
    URDOS_RAS_POLL_STOP,     /* the schedule changed while it ran: TIMER MANAGEMENT (deactivate) owed or out */
    URDOS_RAS_POLL_UNABLE    /* the terminal does not run the timer: no poll until the next TERMINAL PROFILE */
} urdos_ras_poll_step;

typedef struct {
    uint8_t step;     /* urdos_ras_poll_step */
    bool out;         /* its TIMER MANAGEMENT is out */
    bool scan;        /* the Data Stores are read again at the next turn */
    bool first;       /* that reading is a new CAT session's: a domain on is due after URDOS_RAS_POLL_FIRST_SECONDS */
    uint8_t running;  /* 1 + the domain whose poll's session runs, 0 for none (a wiped state has none) */
    uint8_t next;     /* the domain looked at first for the next poll */
    uint16_t starts;  /* timers started (the tests read it) */
    uint32_t armed;   /* the seconds the running timer was started with */
    urdos_ras_poll_domain d[URDOS_RAS_POLL_DOMAINS];
} urdos_ras_poll;

/* The hooks of the SCP81 application (core/src/scp81.c), and the Data Store's writers (core/src/sd_perso.c). */
/* A TERMINAL PROFILE: the terminal's timers are gone; the settings are read again as a new CAT session's. */
void urdos_ras_poll_profile(struct urdos_card *card);
/* A STORE DATA wrote a domain's Data Store: the settings are read again at the next turn. */
void urdos_ras_poll_changed(struct urdos_card *card);
/* No session runs and none waits: a domain due starts its poll's session. True when one was started. */
bool urdos_ras_poll_start(struct urdos_card *card);
/* The proactive slot is free after the session's own turn: the timer's command, when one is owed. True when issued. */
bool urdos_ras_poll_issue(struct urdos_card *card);
/* The TERMINAL RESPONSE of a command: true when it was the poll's (and taken). */
bool urdos_ras_poll_outcome(struct urdos_card *card, const uint8_t *response, uint16_t len);
/* The ENVELOPE (TIMER EXPIRATION) of URDOS_RAS_POLL_TIMER. */
void urdos_ras_poll_expired(struct urdos_card *card);
/* A session ended (`why`: urdos_scp81_end): the domain whose poll it was waits a whole interval from now. */
void urdos_ras_poll_ended(struct urdos_card *card, uint8_t why);

#endif
