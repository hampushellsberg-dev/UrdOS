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
 * UrdOS: the logical secure element interfaces (ETSI TS 102 221 v18.4 clauses 7.5, 8.10, 9.6 and 11.1.25). The LSE base
 * above the logical secure elements a port gives, each a card of its own (urdos/card.h: its own file system,
 * applications, AIDs, security status, CAT session and runtime, clause 8.10 and the isolation of clause 9.6), on one
 * physical interface. MANAGE LSI is the base's and never an LSE's (clause 7.0: "The provisions of clause 7 apply to the
 * LSE base"): it chooses the LSE the commands after it go to, resets one, and agrees the configuration of the card
 * session. Pure code: the ports and the T = 0 and T = 1 layers pass every APDU through urdos_lsi_apdu.
 */
#ifndef URDOS_LSI_H
#define URDOS_LSI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/atr.h"
#include "urdos/card.h"

/* LSIs '00' to '1F' (clause 7.5: "The maximum value for the LSI is '1F'"). */
#define URDOS_LSI_MAX 32u
/* For urdos_lsi_apdu: the LSI MANAGE LSI (select LSI) chose, not one a NAD byte names. */
#define URDOS_LSI_SELECTED 0xFFu
/* Retrieve SWP's answer when no LSE has the UICC-CLF interface (clause 11.1.25.2). */
#define URDOS_LSI_SWP_NONE 0xFFu

/* Table 11.34c: the operation in P1. */
#define URDOS_LSI_SELECT 0x00u
#define URDOS_LSI_RESET 0x01u
#define URDOS_LSI_ASSIGN_SWP 0x02u
#define URDOS_LSI_RETRIEVE_SWP 0x03u
#define URDOS_LSI_CONFIGURE 0x04u
/* Table 11.34d: b1, LSI indication via the NAD byte. */
#define URDOS_LSI_OPTION_NAD 0x01u

typedef struct urdos_lsi {
    struct urdos_card *lse[URDOS_LSI_MAX];
    uint8_t count;    /* LSEs the port gives: LSIs 0 to count - 1 */
    bool used;        /* the terminal indicated LSIs for this card session (PPS2, clause 7.5), or the port says so */
    bool preagreed;   /* the port's: the configuration is agreed beforehand (clause 7.5, a non-removable UICC) */
    bool t1;          /* T = 1 is in use: the NAD byte can name the LSI (clause 7.2.3.2.1.1) */
    bool configured;  /* MANAGE LSI (configure LSIs) answered in this card session (once only, clause 11.1.25.1) */
    uint8_t highest;  /* the highest LSI of the card session */
    bool nad;         /* the NAD byte names the LSI (both sides support it, clause 11.1.25.2) */
    uint8_t selected; /* the LSI the commands go to */
    uint8_t swp;      /* the LSE the UICC-CLF interface is assigned to, URDOS_LSI_SWP_NONE: none */
    /* MANAGE LSI's own response, waiting under '61 XX' or '6C XX' (clause 7.3.1.1.5) for GET RESPONSE on channel 0. */
    uint8_t pending[2u + URDOS_ATR_MAX];
    uint8_t pending_len;
    uint8_t pending_off;
    uint16_t pending_sw;
    uint8_t last;     /* the LSE that answered the last command, URDOS_LSI_SELECTED for the base itself */
} urdos_lsi;

/*
 * The base over `count` LSEs (1 to URDOS_LSI_MAX), each an initialised card; the first is the one the physical ATR is
 * of. Each LSE's ATR says LSIs are supported (Table 6.7 b8 and b1). False: a count out of range or a missing LSE.
 */
bool urdos_lsi_init(urdos_lsi *lsi, struct urdos_card *const *lses, uint8_t count);
/*
 * A reset of the physical interface (clause 8.10: "A cold reset or a warm reset of the physical interface results in
 * resetting all LSEs"): every LSE powered on (cold) or reset (warm), the configuration of the card session forgotten,
 * LSI 0 selected; `used` as the terminal's PPS2 said (or the port's pre-agreement).
 */
void urdos_lsi_power(urdos_lsi *lsi, bool cold, bool used);
void urdos_lsi_power_off(urdos_lsi *lsi);
/*
 * One C-APDU on LSI `lsi_number` (a NAD byte's, clause 7.2.3.2.1.1) or URDOS_LSI_SELECTED: MANAGE LSI the base's own, any
 * other command the LSE's. The answer is at APDU level as urdos_card_apdu gives it (T = 0's '61 XX' and '6C XX').
 */
size_t urdos_lsi_apdu(urdos_lsi *lsi, uint8_t lsi_number, const uint8_t *apdu, size_t apdu_len, uint8_t *out, size_t out_cap);
/* For a T = 0 port: whether P3 of this header is Le, as the LSE (or the base, for MANAGE LSI) takes it. */
bool urdos_lsi_p3_is_le(const urdos_lsi *lsi, const uint8_t header[5]);
/* Response data of the last command waits for GET RESPONSE on this channel (for urdos_t1_apdu). */
bool urdos_lsi_waiting(const urdos_lsi *lsi, uint8_t channel);
/* The LSI a NAD byte names (Table 7.4a), URDOS_LSI_SELECTED for a NAD that names none; and the NAD of the UICC's block on an LSI. */
uint8_t urdos_lsi_of_nad(uint8_t nad);
uint8_t urdos_lsi_nad_of(uint8_t lsi_number);
/* Whether the card owes nothing to this NAD: it names an LSI of the session (with the NAD in use), or is '00' (without). */
bool urdos_lsi_nad_valid(const urdos_lsi *lsi, uint8_t nad);

#endif
