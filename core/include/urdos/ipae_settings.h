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
 * UrdOS: the IPAe's settings, kept on the platform.
 *
 * What were constants of urdos/ipae.h and urdos/esipa.h (the first attempt, the poll interval, the retry wait, the
 * watchdog of a wait, the attempts before ProfileRollback) and what decides when the IPAe runs the Profile Rollback
 * and the Fallback Mechanism on its own (SGP.32 v1.3 clauses 5.9.16 and 5.9.20) are settings: made with the image
 * (urdos-build's [ipae], platform item IPAE_SETTINGS_INITIAL), set later by the eIM's ipaeSetSettings in a signed
 * eUICC Package (core/src/ipae_ext.c, platform item IPAE_SETTINGS), and by nothing else. They survive a reset; a
 * profile switch does not touch them. An absent or damaged item reads as the one below it: IPAE_SETTINGS, then
 * IPAE_SETTINGS_INITIAL, then the defaults (today's constants), so an image made before them is the card of before.
 *
 * The ranges, each checked by urdos_ipae_settings_valid (the card's set command and urdos-mkimage alike):
 *   first, poll, retry, wait, lost_poll  1 to 86400 seconds: TIMER MANAGEMENT's "1 second to 24 hours" (TS 102 223 v18.3
 *                                        clause 6.4.21; core/src/toolkit.c urdos_cat_timer); SGP.32 v1.3 names no interval
 *                                        (clause 3.8.5 only names the timer's expiration as a trigger).
 *   retry <= poll                        the wait after a failure is never beyond the interval (core/src/ipae.c).
 *   lost_poll <= poll                    the poll while the network is lost is the shorter one.
 *   rollback_after 0 to 255              attempts in a row that did not reach the eIM while a granted rollback waits, before
 *                                        ProfileRollback (clause 3.3.1 step 10 "SHOULD apply"; 0: never, the SHOULD left).
 *   loss_attempts 0 to 255               failed attempts while the network is lost before the Profile Rollback, else the
 *                                        Fallback Mechanism (SGP.32 leaves the detection
 *                                        to the Device, clause 2.11.1.1.3 NOTE; 0: never).
 *   flags                                URDOS_IPAE_SET_* below; any other bit is refused.
 */
#ifndef URDOS_IPAE_SETTINGS_H
#define URDOS_IPAE_SETTINGS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/platform.h"

/* The record's version, and its octets: version, five 3-octet second counts big-endian, rollback_after, loss_attempts, flags. */
#define URDOS_IPAE_SETTINGS_VERSION 1u
#define URDOS_IPAE_SETTINGS_OCTETS 19u
/* TS 102 223 v18.3 clause 6.4.21: "from 1 second to 24 hours". */
#define URDOS_IPAE_SECONDS_MIN 1u
#define URDOS_IPAE_SECONDS_MAX 86400u

/* flags: what the IPAe does after loss_attempts failed attempts, and whether a new MCC polls ((9)). */
#define URDOS_IPAE_SET_LOSS_ROLLBACK 0x01u /* the Profile Rollback, when one is granted (clause 5.9.16) */
#define URDOS_IPAE_SET_LOSS_FALLBACK 0x02u /* else the Fallback Mechanism, when a Fallback Profile is set (clause 5.9.20) */
#define URDOS_IPAE_SET_MCC_POLL 0x04u      /* a mobile country code other than the last one seen starts a poll */
#define URDOS_IPAE_SET_FLAGS_ALL 0x07u

/*
 * X(number, name, member, min, max, default): the settings in their order, with the context tag number each carries in
 * UrdosIpaeSettings (asn1/urdos-sgp32-extensions.asn) and its key in urdos-build's [ipae] (tools/urdos_build/ipae.py). The defaults
 * are those of urdos/ipae.h (30, 3600, 60, 30) and urdos/esipa.h (URDOS_ESIPA_ROLLBACK_AFTER, 5), with a poll of one minute while
 * the network is lost and 5 failed attempts before the IPAe acts. tests/test_ipae_settings.c transcribes the table a second time.
 */
#define URDOS_IPAE_SETTINGS_TABLE(X)                                             \
    X(0u, FIRST_SECONDS, first_seconds, 1u, 86400u, 30u)                         \
    X(1u, POLL_SECONDS, poll_seconds, 1u, 86400u, 3600u)                         \
    X(2u, RETRY_SECONDS, retry_seconds, 1u, 86400u, 60u)                         \
    X(3u, WAIT_SECONDS, wait_seconds, 1u, 86400u, 30u)                           \
    X(4u, LOST_POLL_SECONDS, lost_poll_seconds, 1u, 86400u, 60u)                 \
    X(5u, ROLLBACK_AFTER, rollback_after, 0u, 255u, 5u)                          \
    X(6u, LOSS_ATTEMPTS, loss_attempts, 0u, 255u, 5u)                            \
    X(7u, FLAGS, flags, 0u, URDOS_IPAE_SET_FLAGS_ALL, URDOS_IPAE_SET_FLAGS_ALL)

enum {
#define URDOS_IPAE_SETTING_ENUM(number, name, member, min, max, def) URDOS_IPAE_SETTING_##name = (number),
    URDOS_IPAE_SETTINGS_TABLE(URDOS_IPAE_SETTING_ENUM)
#undef URDOS_IPAE_SETTING_ENUM
    URDOS_IPAE_SETTING_COUNT
};

typedef struct urdos_ipae_settings {
    uint32_t first_seconds;     /* the timer of a CAT session's first attempt */
    uint32_t poll_seconds;      /* the poll interval */
    uint32_t retry_seconds;     /* the wait after a failed attempt, doubled at each next failure up to the interval */
    uint32_t wait_seconds;      /* the watchdog of a wait for data and of a yield */
    uint32_t lost_poll_seconds; /* the poll while the network is lost */
    uint32_t rollback_after;    /* 4 */
    uint32_t loss_attempts;     /* failed attempts while the network is lost before the IPAe acts (flags) */
    uint32_t flags;             /* URDOS_IPAE_SET_* */
} urdos_ipae_settings;

/* Why a set of settings is refused: the setting's number (URDOS_IPAE_SETTING_*), and how. */
typedef enum {
    URDOS_IPAE_SETTINGS_FINE = 0,
    URDOS_IPAE_SETTINGS_OUT_OF_RANGE = 1, /* the value is outside its own range */
    URDOS_IPAE_SETTINGS_NOT_CONSISTENT = 2 /* the value is in range and against another setting (retry or lost_poll over poll) */
} urdos_ipae_settings_verdict;

/* The defaults: the constants of urdos/ipae.h and urdos/esipa.h, a poll of one minute while the network is lost and 5 attempts. */
void urdos_ipae_settings_default(urdos_ipae_settings *s);
/* The settings the IPAe runs with: IPAE_SETTINGS, else IPAE_SETTINGS_INITIAL, else the defaults (one that does not read is passed over). */
void urdos_ipae_settings_read(const urdos_platform *platform, urdos_ipae_settings *s);
/* Each value in its range and the ranges between them; *setting names the first refused (in the table's order). */
urdos_ipae_settings_verdict urdos_ipae_settings_valid(const urdos_ipae_settings *s, uint8_t *setting);
/* The record of URDOS_IPAE_SETTINGS_OCTETS, and its reading (false: not one of this version, or a value out of range). */
void urdos_ipae_settings_encode(const urdos_ipae_settings *s, uint8_t out[URDOS_IPAE_SETTINGS_OCTETS]);
bool urdos_ipae_settings_decode(const uint8_t *in, size_t len, urdos_ipae_settings *s);
/* The settings written as the current ones (IPAE_SETTINGS), checked first; inside the caller's transaction. */
urdos_platform_error urdos_ipae_settings_put(urdos_platform *platform, const urdos_ipae_settings *s);
/* The value of setting `number`, and its setting (false: no such number). */
bool urdos_ipae_setting_get(const urdos_ipae_settings *s, uint8_t number, uint32_t *value);
bool urdos_ipae_setting_set(urdos_ipae_settings *s, uint8_t number, uint32_t value);

/*
 * ---- the last mobile country code seen, kept over a power cut (platform item IPAE_MCC) ----
 *
 * A version octet, whether a code was seen, and the last one (two octets as the Location information's
 * first two: MCC digit 2 and 1, then MNC digit 3 and MCC digit 3; TS 24.008 v19.5 clause 10.5.1.3 as TS 102
 * 223 v18.3 clause 8.19 takes it; only the MCC's nibbles are kept, the MNC's set to 0). Written only when
 * the code changes, so that a power cycle under the same country writes nothing and starts no poll. The
 * count of failed attempts while the network is lost is RAM only, as kept in non-volatile memory it would
 * consume write cycles on a real card: card->ipae_loss, kept over a warm reset and lost at power-off.
 */
#define URDOS_IPAE_MCC_VERSION 1u
#define URDOS_IPAE_MCC_OCTETS 4u

/* The last code as the item stands; false when none was seen (an absent or damaged item). */
bool urdos_ipae_mcc_last(const urdos_platform *platform, uint8_t mcc[2]);
/* Written whole; inside the caller's transaction. */
urdos_platform_error urdos_ipae_mcc_put(urdos_platform *platform, const uint8_t mcc[2]);
/* The MCC of a Location information's first octets (len >= 2) in the form kept; false: too short. */
bool urdos_ipae_mcc_of(const uint8_t *place, size_t len, uint8_t mcc[2]);

#endif
