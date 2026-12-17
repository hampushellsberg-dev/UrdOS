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
 * UrdOS: stand-ins for what the toolkit takes from elsewhere in the card.
 *
 * The test configuration state of TS 102 221 v18.4 Annex N (the MF's FCP '8A', clause 11.1.1.4.6.11, and its
 * transitions of Table N.1) is not kept here: no card has the state active, so the test toolkit events of TS 102
 * 241 v18.1 Annex E are refused at registration (E.3). The tests reach the active state through the hook below.
 */
#include "urdos/toolkit.h"

/* Set by tests/test_cat_runtime.c only: the stand-in's state. */
bool urdos_toolkit_standin_test_state = false;

bool urdos_test_configuration_active(const struct urdos_card *card)
{
    (void)card;
    return urdos_toolkit_standin_test_state;
}
