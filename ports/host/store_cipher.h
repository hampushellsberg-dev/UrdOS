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
 * UrdOS host port: the cipher of the store's pages on the workstation, under a test key that is
 * written here and so protects nothing; it stands in for the board's key, which comes with sealing.
 */
#ifndef URDOS_HOST_STORE_CIPHER_H
#define URDOS_HOST_STORE_CIPHER_H

#include "urdos/store.h"

extern const urdos_store_cipher urdos_host_store_cipher;

#endif
