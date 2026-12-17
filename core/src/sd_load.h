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
 * UrdOS: INSTALL and LOAD of a security domain (core/src/sd_load.c), and the step both the LOAD commands and a profile's
 * PE-Application (core/src/pkg_app.c) end in: a load file kept in its owner's package area linked into the registry,
 * its static field image made in the owner's heap, and the room it was kept in given back.
 */
#ifndef URDOS_SD_LOAD_INTERNAL_H
#define URDOS_SD_LOAD_INTERNAL_H

#include "internal.h"
#include "urdos/area.h"
#include "urdos/applet_rt.h"
#include "urdos/sd_load.h"
#include "urdos/package.h"
#include "urdos/der_out.h"


/*
 * INSTALL (GPCS v2.4 clause 11.5): every role of Table 11-41 by core/src/sd_install.c, [for load] by
 * urdos_sd_install_for_load here, [for personalization] of the ISD-P by urdos_sd_install_personalisation. LOAD
 * (clause 11.6). DELETE (clause 11.2) by core/src/sd_delete.c. All written against urdos_sd_call for SCP03 and SCP80.
 */
urdos_sw urdos_sd_install(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);
urdos_sw urdos_sd_install_for_load(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);
urdos_sw urdos_sd_load(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);
urdos_sw urdos_sd_delete(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);
/* A load file and its instances deleted for an ELF upgrade (GP Amendment H v1.1 clause 3.2.2; core/src/sd_delete.c). */
urdos_sw urdos_sd_delete_for_upgrade(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, bool quiet);

/* ---- what INSTALL, LOAD and DELETE share (core/src/sd_load.c unless said) ---- */

/* GPCS v2.4 Table 11-2 (page 157): the command needs AUTHENTICATED. */
bool urdos_sd_authenticated(const urdos_sd_call *call);
/* The owner of a domain's package area: the ISD-A (`platform`), or the enabled profile's slot; false for none. */
bool urdos_sd_load_owner(const urdos_card *card, bool platform, uint16_t *owner);
/* The octets an owner's area of `kind` can still take (its room past its extent, or `default_room` units for none). */
uint32_t urdos_sd_load_room_left(const urdos_card *card, uint16_t owner, urdos_area_kind kind, uint16_t default_room);
/* A length of Tables 11-42 to 11-46 of one to three octets ('00' to '80', '81 80' to '81 FF', '82 01 00' to '82 FF FF'). */
bool urdos_sd_long_length(const uint8_t *d, size_t len, size_t *at, uint16_t *value);
/* A Memory Management data object of Tables 11-48 and 11-49: two octets up to 32767, four above it. */
bool urdos_sd_memory_value(const urdos_der_item *item, uint32_t *value);
/*
 * core/src/sd_install.c: whether an AID is already on the card for the owner as an Executable Load File or an
 * Application (GPCS v2.4 clauses 9.3.5 and 9.3.6): one of the eUICC's own, a domain of the owner's file system or the
 * ISD-A, a load file of the owner's registry, an applet instance of the owner (urdos/applet_rt.h).
 */
bool urdos_sd_aid_taken(urdos_card *card, uint16_t owner, bool platform, const uint8_t *aid, uint8_t aid_len);
/*
 * core/src/sd_install.c: the security domain hierarchy of one file system (GPCS v2.4 clause 7.2), every walk bounded by
 * URDOS_SD_MAX: the root of a domain (the one associated with itself), and whether `a` is an ancestor of `d`.
 */
uint8_t urdos_sd_root_of(const urdos_fs *fs, uint8_t index);
bool urdos_sd_is_ancestor(const urdos_fs *fs, uint8_t a, uint8_t d);
/*
 * core/src/sd_install.c: whether the domain `owner_index` accepts an operation that domain `requester` asks for on what
 * is associated with it, by its policy octet (CIC v2.1 clause 3.3.1.3, Table 3-5): the domain that triggers it always.
 */
bool urdos_sd_accepts(const urdos_fs *fs, bool platform, uint8_t owner_index, uint8_t requester, uint8_t policy);
/*
 * core/src/domain.c (SCP03D-01): the "i" of a domain's SCP03 (Amendment D v1.1.2
 * Table 5-1) from its install parameters' '81', '60' when they name none.
 */
uint8_t urdos_domain_scp03_i(const urdos_fs *fs, bool platform, uint8_t domain);
/*
 * core/src/domain.c (SCP03D-02): BEGIN R-MAC SESSION ('7A') and END R-MAC SESSION ('78') of the domain
 * selected on the channel, through its session (urdos_scp03_begin_rmac, urdos_scp03_end_rmac); '69 85'
 * without one (Amendment D v1.1.2 clause 7.1.3.1: "may only be issued to the card within a secure channel").
 */
urdos_handler urdos_cmd_rmac_session;
/* The load context deleted (a card reset, a command whose transaction did not hold, a change of the enabled profile). */
void urdos_sd_load_clear(urdos_card *card);
/* The SCP03 session on `channel` ended: a load context it began ends with it. */
void urdos_sd_load_session_end(urdos_card *card, uint8_t channel);


/*
 * The load file of `size` octets kept at `at` of the package area: its SHA-256 (into `digest`, GPCS v2.4 section C.2)
 * held to `hash` when one is given, its CAP file's package AID to `aid`, then linked into the registry associated with
 * `sd_aid`, its static field image made, and everything above the images given back. On anything but URDOS_LOADED,
 * URDOS_LOADED_STATICS and URDOS_LOADED_STORAGE the area is as it was before the load file was kept, so nothing of it
 * stays (CIC v2.1 clause 5.9.2, page 64: "no trace of the load process remains"). Inside the transaction.
 */
urdos_loaded urdos_load_link(const urdos_load_target *target, uint32_t at, uint32_t size, const uint8_t *aid, uint8_t aid_len,
                             const uint8_t *sd_aid, uint8_t sd_aid_len, const uint8_t *hash, uint8_t digest[URDOS_SHA256_LEN],
                             urdos_load_file_record *entry, urdos_load_link_error *link_error);

/*
 * What a download's installation loads the application of a PE-Application with (urdos/package.h urdos_install_apps): the
 * platform, the profile's slot, the card's runtime, its rows, its linker's set. None for a card without a runtime.
 */
void urdos_sd_load_install_apps(urdos_card *card, struct urdos_install *install, uint16_t slot);

#endif
