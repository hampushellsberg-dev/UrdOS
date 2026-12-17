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
 * UrdOS tests: a second object of the dummy applet runtime. A call between the runtime's own objects is
 * not a call into UrdOS: tools/applet_rt_seam.py reads it from the compiled library as a name one object
 * leaves undefined and another defines, and does not count it among the runtime's calls of the table.
 */

#include <stdbool.h>

#include "urdos/applet_rt.h"

bool urdos_rt_dummy_ready(void);

bool urdos_rt_dummy_ready(void)
{
    return urdos_applet_rt_built() && urdos_applet_rt_port(false) != NULL;
}
