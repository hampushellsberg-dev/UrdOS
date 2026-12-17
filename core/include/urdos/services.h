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
 * UrdOS: who wrote the service tables of an installation, and which tables the build's functions took a service from. TCA eUICC
 * Profile Package v3.4.1 clause 8.3.5 (createFCP, page 45): a file that needs a feature the card lacks, "e.g. EF_UST, EF_IST",
 * may be made as the package has it, and then "feature-not-supported shall be returned by the eUICC"; a warning, "and the
 * feature shall be ignored by the eUICC" (clause 8.11, pages 66 to 68: the bit is cleared, urdos_services_settle, and the
 * installation goes on). It is an error only for a feature "indicated as mandatory in the eUICC-Mandatory-services", which the
 * header refused before any file was made; the element being "mandated" does not decide it (this card's reading of page
 * 45). The tables are EF UST, EF PST and EF 5G_PROSE_ST of a USIM and EF IST of an ISIM; which service waits for which function
 * is the one table tools/data/uicc_services.tsv (core/src/uicc_services.inc).
 */
#ifndef URDOS_SERVICES_H
#define URDOS_SERVICES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/features.h"
#include "urdos/fs.h"

/* The element that made or last wrote a table: what its PEStatus names (clause 8.11: identification, offset). */
typedef struct {
    urdos_node table;
    uint8_t element; /* the element's tag number (urdos/saip_schema.h) */
    bool identified;
    bool mandated; /* the element's flag, kept with its PEStatus fields; it does not decide the status (D17) */
    uint16_t identification;
    uint32_t place; /* bytes from the beginning of the element to the part that made or wrote the table */
} urdos_service_writer;

/* A USIM's three tables and an ISIM's one, for two applications of each kind; a table beyond them is answered unnamed. */
#define URDOS_SERVICE_WRITERS 8u

typedef struct {
    urdos_service_writer writer[URDOS_SERVICE_WRITERS];
    uint8_t count;
} urdos_service_writers;

/* `ef` was made or written by the element described: kept when it is a service table, the last writer winning. */
void urdos_services_note_writer(urdos_service_writers *writers, const urdos_fs *fs, urdos_node ef, uint8_t element, uint16_t identification,
                                bool identified, bool mandated, uint32_t place);
/* The writer kept for a table, NULL when none was. */
const urdos_service_writer *urdos_services_writer_of(const urdos_service_writers *writers, urdos_node table);

/*
 * urdos_services_settle, and the tables in which it cleared a bit the content had set: at most `cap` of them in
 * `cleared`, `*count` the number of such tables (which can be more than cap). False when the storage refused.
 */
bool urdos_services_settle_tables(urdos_fs *fs, const urdos_features *features, urdos_node *cleared, size_t cap, size_t *count);

#endif
