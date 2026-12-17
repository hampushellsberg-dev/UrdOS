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
 * UrdOS: USAT Application Pairing. 3GPP TS 31.102 v19.5 clause 5.4.13 and EF IAL, EF IPS, EF IPD (clauses
 * 4.2.100 to 4.2.102); TS 33.187 v19 clause 8.1. With service 102 in a USIM's EF UST the card's first proactive
 * command after TERMINAL PROFILE is PROVIDE LOCAL INFORMATION (IMEI); the IMEI the terminal gives is held to the
 * ranges of EF IAL, the result written to EF IPS and EF IPD, and until a pairing succeeded AUTHENTICATE answers
 * '69 85'. A C toolkit application of the runtime (urdos/toolkit.h); its state is RAM of the card session.
 */
#ifndef URDOS_USAT_PAIRING_H
#define URDOS_USAT_PAIRING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"
#include "urdos/toolkit.h"

/* Its owner id among the toolkit applications (urdos/toolkit.h: '01' to 'FF'; the IPAe is '49', the echo test 'EC'). */
#define URDOS_USAT_PAIRING_ID 0x50u

/* Service n°102 of EF UST (TS 31.102 v19.5 clause 4.2.8). */
#define URDOS_SERVICE_USAT_PAIRING 102u

typedef enum {
    URDOS_PAIRING_NONE = 0, /* no USIM of the card session has service 102: AUTHENTICATE is not held back */
    URDOS_PAIRING_OWED,     /* a TERMINAL PROFILE came: PROVIDE LOCAL INFORMATION goes at the first free turn */
    URDOS_PAIRING_ASKED,    /* issued, its TERMINAL RESPONSE awaited */
    URDOS_PAIRING_PAIRED,   /* "OK" */
    URDOS_PAIRING_REFUSED   /* "KO": an IMEI not in EF IAL, or none given */
} urdos_pairing_state;

/* The value part of the Mobile Identity of an IMEI (TS 102 223 v18.3 clause 8.20: "Length = '08'"). */
#define URDOS_PAIRING_IMEI_LEN 8u

/*
 * Whether an IMEI (as TS 102 223 v18.3 clause 8.20 codes it, the value part of TS 24.008's Mobile Identity) is in a
 * range of EF IAL: a record whose '80' TLV holds [lower value][higher value] in the same coding, the bounds included,
 * the Check Digit "not considered in the evaluation". Records of '81' (IMEISV ranges) and unused records ('FF') are
 * passed over. False also for a file that is not linear fixed.
 */
bool urdos_usat_pairing_allowed(const urdos_fs *fs, urdos_node ial, const uint8_t imei[URDOS_PAIRING_IMEI_LEN]);

struct urdos_card;

/* AUTHENTICATE in this application may go on (TS 31.102 v19.5 clause 5.4.13: else '69 85'). */
bool urdos_usat_pairing_allows(const struct urdos_card *card, urdos_node adf);

/* The application, for the build's list of toolkit applications (urdos_toolkit_applications). */
extern const urdos_toolkit_application urdos_usat_pairing_application;

#endif
