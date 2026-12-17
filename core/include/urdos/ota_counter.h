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
 * UrdOS: the counters of the secured packets (TS 102 225 v19 clause 5.1.4 and Annex
 * A.1), one for each security domain, key version AND receiving application (TAR):
 * the domains of each ISD-P have theirs, the ISD-R its own and the ISD-A its own.
 *
 * Annex A.1 gives each Security Domain "a dedicated counter ... associated to each key version"; TS 102 226 v19 clause 6.1
 * makes the processing of the security "one of the tasks of a Security Domain", the closest ascendant one with a key set
 * (its NOTE), so the domain of a counter is the one whose key set opened the packet (urdos_rfm_receiver.key_domain). The
 * decision splits that counter once more by the TAR of the receiving application: two applications under one domain's
 * key set never share a counter, and a packet to one moves no other's.
 *
 * Where a counter is kept, so that what removes its domain or its key set removes it with no other code taking part:
 *   - a profile's domains (the ISD-P's MNO-SD and its supplementary domains): an object
 *     URDOS_OBJECT_OTA_COUNTERS of the profile's own file system, on its MF, its variant the domain's index,
 *     beside the domain's key sets. A profile's deletion ("the eUICC SHALL delete the ISD-P containing the
 *     target Profile", SGP.22 v2.7 clause 5.7.18; SGP.32 v1.3 clauses 3.4.3 and 5.13.3), eUICCMemoryReset
 *     and a failed download free the profile's slice and these with it: a profile installed again in that
 *     slot starts from its own key sets' counters. An update with "retain profiles" keeps them as they are.
 *   - the domains of the eUICC's level (the ISD-A, urdos/card.h; the
 *     ISD-R's record, urdos/sd_isdr.h): the same object on the platform's
 *     file system. (The ISD-R's record has an index like any domain.)
 * The object is made with its domain, in the same transaction (urdos_ota_counters_make, called by
 * urdos_sd_create only): nothing made after the domain takes its room, so a full object table never refuses a
 * domain's first counter. A domain whose object cannot be made is not made. A record is (TAR, key version,
 * counter); a counter with no record yet has the value of its key set's counter (the profile's
 * keyCounterValue, SAIP "the initial counter associated for that keyset", core/src/pkg_sd.c). A key set
 * cleared (DELETE KEY, a set replaced whole by the CASD) takes its records with it (core/src/sd.c), and so
 * does a domain removed: the next set of that version starts from its own counter again. PUT KEY that replaces
 * a key keeps them, as it keeps the set's counter (core/src/sd_key.c: "SCP80's replay counter is kept").
 *
 * "When the counter value reaches its maximum value the counter is blocked" (clause 5.1.4): no value is written
 * past 'FF FF FF FF FF', and nothing is sent on a blocked counter. A counter is only ever written higher ("It
 * shall only be incremented"). No firmware-level key or switch reaches a counter: these functions are the only
 * writers, and only the processing of a packet (core/src/ota.c through the receivers' set_counter) and a card-sent
 * packet (urdos_ota_counter_next) call them; tests/test_ota_counter.c holds the callers by a scan of the sources.
 */
#ifndef URDOS_OTA_COUNTER_H
#define URDOS_OTA_COUNTER_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/fs.h"
#include "urdos/ota.h"

struct urdos_card;

/* A record: TAR (3), key version (1), counter (5). A version of 0 marks a free record (versions are '01' to '0F'). */
#define URDOS_OTA_COUNTER_RECORD 9u
/* The records of one domain (one object of at most URDOS_OBJECT_SIZE_MAX octets). */
#define URDOS_OTA_COUNTER_RECORDS 28u
#define URDOS_OTA_COUNTER_OCTETS (URDOS_OTA_COUNTER_RECORD * URDOS_OTA_COUNTER_RECORDS)

/* Whose file system holds a counter. */
typedef enum {
    URDOS_OTA_HOLDER_PROFILE = 0, /* a domain of the enabled profile (card->fs) */
    URDOS_OTA_HOLDER_PLATFORM     /* a domain of the eUICC's level: the ISD-A, the ISD-R's record (the platform's file system) */
} urdos_ota_holder;

typedef struct {
    uint8_t holder;  /* urdos_ota_holder */
    uint8_t domain;  /* the domain's index in its file system, below URDOS_SD_MAX */
    uint8_t tar[3];  /* the receiving application */
    uint8_t version; /* the key version, '01' to '0F' (Annex A.1) */
} urdos_ota_counter_ref;

/*
 * The counter of `ref` into value: its record's, else its key set's. False when it has none: no key set of that version,
 * no file system or platform, a reference out of range, or a store that could not be read (an object there whose
 * content is not one this module wrote is refused, never read as empty).
 */
bool urdos_ota_counter_read(const struct urdos_card *card, const urdos_ota_counter_ref *ref, uint8_t value[URDOS_OTA_COUNTER]);

/*
 * The counter of `ref` set to value, in the transaction of the command that brought the packet (clause 5.1.4: "The RE
 * shall update the counter to its next value upon receipt of a Command Packet after the corresponding security checks
 * ... have been passed"). False, nothing written: no counter (urdos_ota_counter_read), a value not higher than the one
 * kept ("It shall only be incremented"; a blocked counter takes none), no free record (URDOS_OTA_COUNTER_RECORDS of the
 * domain taken), no room for the object, or a store that refused.
 */
bool urdos_ota_counter_write(struct urdos_card *card, const urdos_ota_counter_ref *ref, const uint8_t value[URDOS_OTA_COUNTER]);

/*
 * Whether urdos_ota_counter_write of `ref` finds a record: the one of its TAR and version, or a free one. False also
 * when the domain's records could not be read. Asked before a toolkit applet runs, whose counter is written after it.
 */
bool urdos_ota_counter_room(const struct urdos_card *card, const urdos_ota_counter_ref *ref);

/*
 * The counter a packet the card sends under `ref` carries: the one kept plus one, into value; not written (the caller
 * writes it with urdos_ota_counter_write once the packet is owed). False when there is none or it is blocked.
 */
bool urdos_ota_counter_next(const struct urdos_card *card, const urdos_ota_counter_ref *ref, uint8_t value[URDOS_OTA_COUNTER]);

/*
 * The object of `domain`'s records on `fs`, every record free, in the transaction that is open. Called by
 * urdos_sd_create alone, before the domain's record, where no record of `domain` is: an object found there
 * belongs to no domain (a store damaged, never one this code left) and is made again empty. URDOS_FS_ERR_FULL
 * for no entry or room, as urdos_fs_object_create; URDOS_FS_ERR_PARAMETER for a domain out of range.
 */
urdos_fs_error urdos_ota_counters_make(urdos_fs *fs, uint8_t domain);

/*
 * Lifetime, in the transaction that is open (core/src/sd.c): the records of a key version of `domain` on `fs` removed (its
 * key set cleared), and every record of `domain` (the domain removed). True, or URDOS_FS_OK, when there was nothing.
 */
bool urdos_ota_counters_drop_version(urdos_fs *fs, uint8_t domain, uint8_t version);
urdos_fs_error urdos_ota_counters_drop_domain(urdos_fs *fs, uint8_t domain);

/* The records of `domain` on `fs` in use, for the tests and the fuzz target's invariants (a counter per (TAR, version)). */
unsigned urdos_ota_counters_in_use(const urdos_fs *fs, uint8_t domain);

#endif
