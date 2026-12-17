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
 * UrdOS tests: the test load files a build's applet runtime gives the tests of UrdOS that load, install,
 * upgrade and delete applets. Those tests reach the runtime itself only through urdos/applet_rt.h; the load
 * files, which are in the runtime's own format, and what a test reads of one (its AID, a copy at another
 * version) come from here, with the rows of the resident API the tests' loads link against. Implemented
 * beside the runtime and linked only into a build that has one (meson.build rt_fixture_src).
 */
#ifndef URDOS_TEST_RT_FIXTURE_H
#define URDOS_TEST_RT_FIXTURE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "support.h"
#include "urdos/applet_rt.h"

/* The test load files. */
typedef enum {
    FX_OBJECTS = 1,       /* an applet's: one module, whose AID its instance takes */
    FX_LIB = 2,           /* a library, no module, of more than 256 octets */
    FX_SERVER = 3,        /* an applet's that imports FX_LIB */
    FX_CLIENT = 4,        /* an applet's that imports FX_SERVER */
    FX_UPG_LIB,           /* the upgrade tests' library at 1.0 */
    FX_UPG_LIB_11,        /* the same library at 1.1 */
    FX_UPG_SRV,           /* the upgrade tests' second applet at 1.0, importing FX_UPG_LIB */
    FX_UPG_OLD,           /* the upgrade test applet at 1.0, importing FX_UPG_LIB and FX_UPG_SRV */
    FX_UPG_NEW,           /* the same applet at 1.1 */
    FX_UPG_SRV_B5,        /* FX_UPG_SRV at 1.1 under another load file AID */
    FX_UPG_LIB_AT_MODULE, /* FX_UPG_LIB under the AID of a module of FX_UPG_SRV */
    FX_SEMS_OLD,          /* the upgrade test applet at 1.0 without imports (the SEMS update tests) */
    FX_SEMS_NEW,          /* the same at 1.1 */
    FX_FILES
} fx_id;

/* The octets of a test load file and their count; NULL and 0 for one this runtime does not have. */
const uint8_t *fx_octets(fx_id id);
uint32_t fx_size(fx_id id);
/* The two arguments a function of (octets, size) takes for a test load file. */
#define FX(name) fx_octets(FX_##name), fx_size(FX_##name)
/* The AID a load file of `size` octets names itself by, into `aid` (16 octets of room): its length, 0 when it names none. */
uint8_t fx_aid(const uint8_t *octets, size_t size, uint8_t *aid);
/* A copy of a load file in `dest` with its minor version raised by `up`; false when it does not fit `room`. */
bool fx_version_up(const uint8_t *octets, size_t size, uint8_t up, uint8_t *dest, size_t room);
/* A copy of a load file in `dest` that the runtime's reader refuses (one octet of its format changed); false past `room`. */
bool fx_spoiled(const uint8_t *octets, size_t size, uint8_t *dest, size_t room);
/* A copy of a load file in `dest` whose own AID's last octet is XORed with `x`; false past `room`. */
bool fx_renamed(const uint8_t *octets, size_t size, uint8_t x, uint8_t *dest, size_t room);
/* Small libraries built for a test, in `dest`: their octets (0 past `room`), their AID in `aid` and its length in *aid_len. */
typedef enum {
    FXL_NUMBERED,       /* the n-th of libraries that differ by their AIDs alone */
    FXL_IMPORT_TOO_NEW, /* one that imports a resident library at a version the card's does not satisfy */
    FXL_RESIDENT_AID    /* one under the AID of a resident library */
} fx_library_kind;
size_t fx_library(fx_library_kind kind, uint8_t n, uint8_t *dest, size_t room, uint8_t *aid, uint8_t *aid_len);
/* The number the runtime gives the first applet instance of `owner` (urdos/applet_rt.h urdos_applet_record instance). */
uint16_t fx_instance_first(uint16_t owner);
/* Where a package area's first load file image may start: the octets the runtime's registry keeps before the images. */
uint32_t fx_images_floor(void);

/* The rows of the resident API the tests' loads link against, and the card's own rows but the one an applet's registration needs. */
bool fx_api_stub(void *ctx, uint16_t row);
bool fx_api_but_register(void *ctx, uint16_t row);

/*
 * The card given a fresh test runtime (urdos/applet_rt.h urdos_applet_rt_for_test, its place 0) with `built` as the rows
 * of the resident API its loads link against (NULL: the runtime's own), as a port gives one. What the runtime the card had
 * held open on the platform is closed first: the platform keeps a pointer to every area it has open, and the new runtime's
 * areas are made in the same memory. On UrdOS's side, through the header alone.
 */
static inline void fx_runtime_give(bool (*built)(void *ctx, uint16_t row))
{
    unsigned kind;
    unsigned owner;

    for (kind = 0u; kind < URDOS_AREA_KINDS; kind++) {
        for (owner = 0u; owner <= URDOS_AREA_ISDA; owner++) {
            urdos_area *a = urdos_applet_rt_area(&card, (uint16_t)owner, (urdos_area_kind)kind);

            if (a != NULL) {
                urdos_platform_area_close(a);
            }
        }
    }
    urdos_card_set_applet_rt(&card, urdos_applet_rt_for_test(0u, true, URDOS_APPLET_RT_UNITS, built, NULL, false));
}

#endif
