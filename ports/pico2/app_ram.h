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
 * UrdOS on the Pico 2: the RAM of the build's optional toolkit applications. The SCWS local server, the USAT
 * Interpreter and the eCAT client are build options (CMake URDOS_SCWS_LOCAL, URDOS_USAT_INTERPRETER, URDOS_ECAT,
 * on with URDOS_EVERY_OPTION, off in the release): a firmware with one lists it (main.c every_application) and
 * gives it its RAM here; a firmware without it carries none of that RAM, and the card's layout is the same.
 */
#ifndef URDOS_PICO2_APP_RAM_H
#define URDOS_PICO2_APP_RAM_H

#include "urdos/card.h"

/* After urdos_card_init: each application of the build given its RAM (wiped), the contacts served between them. */
void pico2_give_applications(urdos_card *card);

#endif
