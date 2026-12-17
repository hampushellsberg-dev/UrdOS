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

/* UrdOS on the workstation: a card's files and PINs from a provisioning script. */
#ifndef URDOS_HOST_PROVISION_H
#define URDOS_HOST_PROVISION_H

#include <stdio.h>

#include "urdos/fs.h"
#include "urdos/platform.h"

/*
 * Formats the storage and creates what the script lists, through the core's own functions.
 * After the last line it checks that every reference inside the image resolves.
 * Messages go to `report`. Returns 0, or -1 after the first error.
 */
/* `platform`: the platform the file system is a profile of, which then keeps the card's seed; NULL for a file system alone. */
int host_provision(const char *script_path, urdos_fs *fs, const urdos_storage *storage, FILE *report, urdos_platform *platform);

/*
 * The script's loadfile lines of the ISD-A (owner=isda), linked into the ISD-A's registry of load files (urdos/applet_rt.h)
 * in one transaction of the platform, after the eUICC's identity made the ISD-A and its two areas (ports/host/slot.c).
 * A script without such a line changes nothing. 0, or -1 with a message on `report`.
 */
int host_provision_isda(const char *script_path, urdos_platform *platform, FILE *report);

#endif
