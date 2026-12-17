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

/* UrdOS tests: a NOR flash that counts its operations, can lose power at any of them, and forgives nothing. */
#ifndef URDOS_FLASH_MODEL_H
#define URDOS_FLASH_MODEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/store.h"

/*
 * The largest flash a model holds (its array). A tool that is a program of its own may build the model with
 * a size of its own (meson.build: urdos-pkgstore 131,072, urdos-store-board 1,572,864). MAIN-L2: 81,920 to
 * 196,608, 48 sectors of 4096, so that the bench's slice of up to TEST_SLICE_LOGICAL_PAGES_MAX logical pages
 * (tests/support.h test_slice_logical_pages) has its flash: 38 sectors of 4096 for 256 on the sector store
 * (155,648 octets). It is never set per target otherwise: struct flash_model is shared by every object of a
 * test program, so a program whose objects disagree on it would read and write past each other's model.
 */
#ifndef FLASH_MODEL_BYTES
#define FLASH_MODEL_BYTES 196608u
#endif
/*
 * MAIN-L2: the size of the flash a test makes when it asks for "the model's flash" rather than a geometry of its own,
 * the 81,920 octets the array had before; the tests that make it keep their stores as they were.
 */
#define FLASH_MODEL_DEFAULT_SIZE 81920u
#define FLASH_MODEL_UNITS (FLASH_MODEL_BYTES / 128u)

/* What an operation leaves behind when the power goes during it. */
typedef enum {
    CUT_NOTHING = 0, /* it had not started */
    CUT_ALL,         /* it was complete, only its end was not reported */
    CUT_PART         /* any part of it */
} cut_style;

typedef struct flash_model {
    uint8_t bytes[FLASH_MODEL_BYTES];
    urdos_flash api;
    unsigned long ops;         /* programs and erases started while powered */
    unsigned long cut_at;      /* the operation during which the power goes; 0: never */
    cut_style style;
    unsigned long bad_program; /* a program that reports success and leaves a bit unprogrammed; 0: never */
    unsigned long refuse_from; /* from this operation on, every program and erase is refused; 0: never */
    bool dead;                 /* the power is off: nothing is done, everything is refused */
    int cut_kind;              /* what the power cut interrupted: -1 an erase, else the first byte of the page programmed */
    bool violation;            /* the store did what flash does not allow */
    uint32_t rng;
    unsigned long programs;
    unsigned long erases;
    unsigned long working_calls;
    unsigned long erase_count[FLASH_MODEL_UNITS];
} flash_model;

/* A size above FLASH_MODEL_BYTES stops the program (MAIN-L2): the model has no room for it. */
void flash_model_init(flash_model *m, uint32_t size, uint16_t program_unit, uint32_t erase_unit);
/* Power back on: no cut pending. */
void flash_model_power_on(flash_model *m);

#endif
