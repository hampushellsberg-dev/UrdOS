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

/* UrdOS on the workstation: a card image from a profile package, and a listing of an image. */
#ifndef URDOS_HOST_PACKAGE_H
#define URDOS_HOST_PACKAGE_H

#include <stdio.h>

#include "urdos/fs.h"

/*
 * Formats the storage and hands the package file to the card's own interpreter
 * (urdos/package.h), in pieces of the size a segment of a bound profile package has. What the
 * interpreter answers goes to `report`. A card whose profile was installed gets its seed for
 * random numbers from the operating system, as an image from a provisioning script gets it from
 * the script. Returns 0 for installed, -1 otherwise.
 */
int host_package(const char *package_path, urdos_fs *fs, const urdos_storage *storage, FILE *report);

/*
 * Everything a file system holds, one line each: files with their attributes and content, then
 * PINs and PUKs, then the objects that are no files. For comparing two images; it prints keys
 * and PIN values.
 */
void host_list(const urdos_fs *fs, FILE *out);

#endif
