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
 * UrdOS on the workstation: the platform on a flash file's store, and the profile of slot 0 (urdos/platform.h).
 * The image tool makes both and fills the profile; the card program mounts them.
 */
#ifndef URDOS_HOST_SLOT_H
#define URDOS_HOST_SLOT_H

#include "flash.h"
#include "urdos/card.h"
#include "urdos/package.h"
#include "urdos/platform.h"

/* The platform's room in units, at most (2,048 units, a boot table of 4,096 octets). */
#define HOST_PLATFORM_ROOM_MAX 2048u
/*
 * The platform's profile slots, the default file system's among them (the last): a parameter of
 * the image (urdos-mkimage --slots), 16 unless given, at most 64. The image's platform header
 * carries it to the card and the board (core/src/platform.c B_SLOTS), which take it from there.
 */
#define HOST_PLATFORM_SLOTS_DEFAULT 16u
#define HOST_PLATFORM_SLOTS_MAX 64u

typedef struct host_slot {
    urdos_platform platform;
    urdos_profile profile;
    uint16_t platform_table[HOST_PLATFORM_ROOM_MAX];
    uint8_t bitmap[(HOST_FLASH_LOGICAL_MAX + 7u) / 8u];
    uint16_t profile_table[HOST_FLASH_LOGICAL_MAX];
    /* The default file system, while the image tool makes it. */
    urdos_profile fallback;
    uint16_t fallback_table[8];
    urdos_fs fallback_fs;
    /* A profile being downloaded, beside the card's (urdos/card.h, urdos_install_place). */
    urdos_profile install_profile;
    uint16_t install_table[HOST_FLASH_LOGICAL_MAX];
    urdos_fs install_fs;
    urdos_install install;
    urdos_install_place place;
} host_slot;

/*
 * A platform of `slots` profile slots (2 to HOST_PLATFORM_SLOTS_MAX) made on the flash's store, its default file system
 * in the last slot, and an empty profile in slot 0, opened (the card's seed comes with the script, into the platform). The
 * storage a file system is written to, or NULL with a message on stderr. The profile's state is "installing" until
 * host_slot_enable.
 */
const urdos_storage *host_slot_create(host_slot *slot, host_flash *flash, uint16_t slots);
/*
 * The eUICC's own identity from a folder of files as tools/identity_pack.py writes them (the EID, the certificates,
 * the CI keys, the private keys): each file that is there goes into the platform. 0, or -1 with a message on stderr.
 */
int host_slot_identity(host_slot *slot, const char *folder);
/*
 * ports/host/slot_ipae.c: the IPAe's settings as made (file `ipae_settings`) and the initial eIM configuration (file
 * `eim_initial.der`, an AddInitialEimRequest) of the identity folder, in one transaction. 0, or -1 with a message.
 */
int host_slot_ipae(host_slot *slot, const char *folder);
/*
 * The ISD-R's record on the platform's file system (urdos/sd_isdr.h), made for the
 * first ISD-R key line of a script (ports/host/provision.c) and only then, in the
 * transaction that is open; its index in *index. 0, or -1 when it does not go in.
 */
int host_slot_isdr(urdos_platform *platform, uint8_t *index);
/* The profile is filled: described to the registry by the ICCID its file system has (operational, no rule), and enabled. 0, or -1. */
int host_slot_enable(host_slot *slot, const urdos_fs *fs);
/* The platform of a flash file mounted; the card mounts its file system on it (urdos_card_set_platform). 0, or -1. */
int host_slot_open(host_slot *slot, host_flash *flash);

#endif
