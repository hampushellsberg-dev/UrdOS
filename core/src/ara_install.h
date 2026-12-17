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
 * UrdOS: the resident access rule application as a load file of the registry.
 *
 * The card holds the ARA's Executable Load File 'A00000015141434C' and its Executable Module 'A00000015141434C00'
 * (GPD_SPE_013 v1.1.0.10 clause 2.1, page 18) as its own, beside the runtime's resident libraries: no profile loads them and no
 * profile deletes them. An instance of the module is made by a PE-Application's ApplicationInstance without a load block
 * (TCA v3.4.1 clause 8.7.3: a preloaded application needs only its instance; core/src/pkg_app.c), and by INSTALL [for
 * install] through a security domain of the enabled profile or through the ISD-A (core/src/sd_install.c). The instance
 * named by the module's AID is the profile's ARA-M instance; any other AID makes an ARA-C. Its rules come by the
 * processData of the element, in STORE DATA commands as SEAC Table 5-1 gives them, and by INSTALL [for personalization].
 */
#ifndef URDOS_ARA_INSTALL_H
#define URDOS_ARA_INSTALL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/ara.h"

/* Whether an AID is the resident ARA's load file, or its module (which is also the ARA-M's application AID). */
bool urdos_ara_is_load_file(const uint8_t *aid, size_t aid_len);
bool urdos_ara_is_module(const uint8_t *aid, size_t aid_len);

typedef struct {
    bool platform;               /* an instance of the ISD-A, on the platform's file system */
    const uint8_t *module;       /* the Executable Module named (INSTALL's, the element's classAID) */
    size_t module_len;
    const uint8_t *aid;          /* the instance's AID */
    size_t aid_len;
    uint8_t sd;                  /* the index of its associated domain on its file system */
    uint8_t privileges[3];       /* GPCS v2.4 Tables 11-7 to 11-9, as INSTALL takes them */
    uint8_t life_cycle;          /* INSTALLED '03' or SELECTABLE '07', b8 LOCKED over either */
} urdos_ara_instance_spec;

/*
 * An instance of the resident module, made on the file system the spec names (env's profile or platform).
 * '6A 88' for a module that is not the ARA's (CIC v2.1 clause 5.8.4.2); '69 85' for the Security Domain
 * privilege (CIC v2.1 clause 5.8.4.4) or an AID one of the applications the OS ARA-M gathers has (page
 * 19's "unique" ARA-M among them); '6A 80' for privileges that do not code (GPCS v2.4 Tables 11-7 to
 * 11-9), Card Reset (an ARA takes no basic channel from anyone), a life cycle state of none of the four,
 * an ARA-M instance of the ISD-A; '6A 84' without room. Its index (urdos/ara.h) in *index.
 */
urdos_sw urdos_ara_instance_make(const urdos_ara_env *env, const urdos_ara_instance_spec *spec, uint8_t *index);

/*
 * A processData string of the instance (TCA v3.4.1 clause 8.7.3, "sent as-is"): one STORE DATA of SEAC Table 5-1
 * that carries one whole Command-Store-REF-AR-DO (Table 5-2), stored as urdos_ara_store_rule stores it (a rule over
 * several commands, in Block-DOs, or another command type is refused, never dropped). '6E 00' for a class other than
 * '80' to '83', '6D 00' for another instruction, '67 00' for an Lc that is not the data field, '6A 86' for a P1 that
 * is not the last block of BER-TLV data without a response, '6A 80' for a Command_Type other than 'F0' or a value
 * that does not read, '6A 84' for a rule past URDOS_ARA_RULE_MAX; otherwise what urdos_ara_store_rule answers.
 */
urdos_sw urdos_ara_process_data(const urdos_ara_env *env, uint8_t index, const uint8_t *command, size_t len);

#endif
