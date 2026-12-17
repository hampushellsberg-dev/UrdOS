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

/* UrdOS on the Pico 2: the RAM of the build's optional toolkit applications (app_ram.h). */
#include "app_ram.h"

#include "pico.h"

#include "contact.h"
#include "urdos/ecat.h"
#include "urdos/scws.h"
#include "urdos/usat_machine.h"

#ifndef URDOS_SCWS_LOCAL
#define URDOS_SCWS_LOCAL 0
#endif
#ifndef URDOS_USAT_INTERPRETER
#define URDOS_USAT_INTERPRETER 0
#endif
#ifndef URDOS_ECAT
#define URDOS_ECAT 0
#endif

/* In .uninitialized_data as g_card is (main.c): not cleared before main; the attach wipes each before use. */
#if URDOS_SCWS_LOCAL
static urdos_scws_local __uninitialized_ram(g_scws_local);
#endif
#if URDOS_USAT_INTERPRETER
static urdos_ui_octets __uninitialized_ram(g_ui);
#endif
#if URDOS_ECAT
static urdos_ecat __uninitialized_ram(g_ecat);
#endif

void pico2_give_applications(urdos_card *card)
{
#if URDOS_SCWS_LOCAL
    urdos_scws_local_attach(card, &g_scws_local);
    urdos_contact_poll();
#endif
#if URDOS_USAT_INTERPRETER
    urdos_ui_attach(card, &g_ui);
    urdos_contact_poll();
#endif
#if URDOS_ECAT
    urdos_ecat_attach(card, &g_ecat);
#endif
    (void)card;
}
