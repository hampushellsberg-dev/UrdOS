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
 * UrdOS: key sets of the ISD-R, an UrdOS extension
 * beyond SGP.22 and SGP.32. core/src/sd_isdr.c.
 *
 * SGP.22 v2.7 clause 2.4.3 gives the ISD-R no key set ("The ISD-R SHALL be installed and personalized by the EUM during
 * eUICC manufacturing"; its ES10 functions run without a secure channel), and SGP.32 v1.3 takes it as SGP.22 has it. An
 * image built with ISD-R key lines (urdos-build's `[[isd_r.keys]]`, provisioning lines `key owner=isdr sd=0 ...`) gets a
 * security domain record for the ISD-R on the platform's file system, beside the ISD-A's (index 0) and never at index 0,
 * holding those key sets: SCP03 ('30' to '3F'), SCP80 ('01' to '0F') and SCP81 key records ('40' to '4F'). With it the
 * card takes secured sessions to the ISD-R for the administration the ISD-A offers (core/src/domain.c ISD_A_ROWS); an
 * image without it is SGP.32's keyless ISD-R, unchanged, and nothing below finds a record.
 *
 * What stays fixed ("The ISD-R's AID, privileges, life cycle and install parameters stay fixed"): the AID of
 * SGP.02 v4.3 clause 2.2.3 (urdos/isdr.h URDOS_ISD_R_AID), the privileges of SGP.02 v4.3 Annex C Table 233's ISD-R
 * column (Security Domain and Trusted Path; every other privilege a black cell but Global Service, which the table
 * leaves to the owner and the card does not grant), the life cycle PERSONALIZED (clause 2.4.3: "installed and
 * personalized"), associated with itself (clause 2.4.3: "The ISD-R SHALL be associated with itself"), no install
 * parameters. The record is the ISD-R's and is never a second domain: SELECT of the ISD-R's AID stays the ISD-R's
 * (core/src/isdr.c), no lookup by AID returns the record (core/src/sd.c urdos_sd_by_aid), and the walks of GET
 * STATUS, SET STATUS and DELETE over the platform's domains pass it over (core/src/sd_status.c, sd_delete.c).
 */
#ifndef URDOS_SD_ISDR_H
#define URDOS_SD_ISDR_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/rfm.h"
#include "urdos/sd.h"

/* SGP.02 v4.3 Annex C Table 233, the ISD-R's column: Security Domain (privilege 0) and Trusted Path (8). */
#define URDOS_SD_ISDR_PRIVILEGES { 0x80u, 0x80u, 0x00u }
/* SGP.02 v4.2 Annex H: "'00 00 01' ISD-R Application. Used as the TAR" (the AID's octets 13 to 15). */
#define URDOS_SD_ISDR_TAR { 0x00u, 0x00u, 0x01u }

/* Whether `aid` is the ISD-R's, whole. */
bool urdos_sd_isdr_aid(const uint8_t *aid, uint8_t aid_len);
/* The index of the ISD-R's record on the platform's file system `fs`; false when the image made none. Never 0. */
bool urdos_sd_isdr_find(const urdos_fs *fs, uint8_t *index);
/* Whether `index` on the platform's file system is the ISD-R's record. */
bool urdos_sd_isdr_is(const urdos_fs *fs, uint8_t index);
/*
 * The ISD-R's record made on the platform's file system `fs` at the first free index after the ISD-A's, or found when it
 * is there: its index in *index. Only the image tool makes it (ports/host/slot.c host_slot_isdr), and only for key lines.
 */
urdos_fs_error urdos_sd_isdr_make(urdos_fs *fs, uint8_t *index);
/* Whether the card has the ISD-R's record: its platform's file system holds one. */
bool urdos_sd_isdr_keyed(const urdos_card *card);
/* Whether the selection is the ISD-R with its record, a domain for its secure channel (core/src/isdr.c urdos_isdr_select). */
bool urdos_sd_isdr_selected(const urdos_selection *sel);

/*
 * The ISD-R as the receiving application of secured packets at its TAR '00 00 01' (SGP.02 v4.2 Annex H), SCP80 with its
 * own key sets and their counters: false for another TAR, a card without the record, or one without an enabled profile
 * (no network reaches a card without one: TS 31.115's SMS-PP comes over the profile's network access). Its commands are
 * TS 102 226 v19 Table 8.1's, run as the ISD-R's (core/src/rfm.c urdos_rfm_run_platform_domain).
 */
bool urdos_sd_isdr_receiver_find(urdos_card *card, const uint8_t tar[3], urdos_rfm_receiver *out);

#endif
