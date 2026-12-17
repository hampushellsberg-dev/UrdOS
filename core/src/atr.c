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

/* UrdOS: the Answer To Reset, built from the feature table. TS 102 221 v18.4 clause 6.3. */
#include "urdos/atr.h"

#include <stdbool.h>

/*
 * Historical bytes, clause 6.3.1: category indicator '80', then the card data service
 * object (tag '31') and the card capabilities object (tag '73').
 *
 * The bits inside those two objects are ISO/IEC 7816-4, which the library does not hold.
 * They are coded as in the example ATRs of TS 102 221 v18.4 Annex D, each from one feature.
 */
static uint8_t card_data_service(const urdos_features *f)
{
    uint8_t value = 0u;

    if (f->select_by_aid) {
        value |= 0x80u; /* application selection by full DF name */
    }
    if (f->select_by_partial_aid) {
        value |= 0x40u; /* by partial DF name (clause 8.5.1.2 has the card indicate it here) */
    }
    if (f->ef_dir) {
        value |= 0x20u; /* data objects available in EF.DIR, read with READ RECORD */
    }
    return value;
}

static uint8_t selection_methods(const urdos_features *f)
{
    uint8_t value = 0u;

    if (f->select_by_aid) {
        value |= 0x80u; /* DF selection by full DF name */
    }
    if (f->select_by_partial_aid) {
        value |= 0x40u; /* by partial DF name */
    }
    if (f->select_by_path) {
        value |= 0x20u; /* by path */
    }
    if (f->select_by_file_id) {
        value |= 0x10u; /* by file identifier */
    }
    if (f->sfi) {
        value |= 0x04u; /* short EF identifier supported */
    }
    if (f->record_number) {
        value |= 0x02u; /* record number supported */
    }
    return value;
}

static uint8_t channel_capability(const urdos_features *f)
{
    /* No command chaining, no extended Lc and Le. One channel: no logical channel bits. */
    if (f->logical_channels <= 1u) {
        return 0x00u;
    }
    /* Channel number assigned by the card; b3 to b1 hold the maximum number minus one, up to eight. */
    if (f->logical_channels <= 8u) {
        return (uint8_t)(0x10u | (uint8_t)(f->logical_channels - 1u));
    }
    /* Eight or more (Annex D example 2 codes '17' for "more than 8"). */
    return 0x17u;
}

/*
 * The first TB for T = 1: BWI in b8 to b5, CWI in b4 to b1. BWI 4, the longest block waiting time the test specification
 * lets a card ask (TS 102 230-1 v17.3 clause 7.3.2.2.1, page 100: "in the range from 0 to 4", BWT = 11 + 2^BWI x 960 x
 * 372/f etu, 1.6 s at 3.57 MHz), so that a port needs S(WTX request) least; CWI 5, the longest CWT of TS 102 221 v18.4
 * clause 7.2.3.1.2 ("in the range from 0 to 5", CWT = 11 + 2^CWI etu: 43), for a port that moves characters in software.
 */
#define T1_TB URDOS_ATR_T1_TB
/* The first TA for T = 1: the IFSC, 254 octets (clause 7.2.3.1.1; Annex D example 2 'FE'). No TC: LRC (clause 7.2.3.1.7). */
#define T1_TA 0xFEu

size_t urdos_atr_build(const urdos_features *f, uint8_t *out, size_t cap)
{
    return urdos_atr_build_offer(f, 0u, out, cap);
}

/*
 * The first TB after T = 15, Table 6.7: b8 with b2 (eUICC-related functions), b1 (LSIs, clause 7.5),
 * b4 ("Secure Channel supported as defined in ETSI TS 102 484") and b3 beside it ("Secured APDU -
 * Platform to Platform required"; TS 102 484 v11.2 clauses 5.1.1 and 9.1). 0: the ATR has none.
 */
uint8_t urdos_atr_global_tb(const urdos_features *f, uint8_t interfaces)
{
    bool lsi = (interfaces & URDOS_ATR_LSI) != 0u;

    return (uint8_t)((f->euicc_functions ? 0x82u : 0x00u) | (lsi ? 0x81u : 0x00u) | (f->secure_channel ? 0x88u : 0x00u) |
                     ((f->secure_channel && f->secure_channel_required) ? 0x84u : 0x00u));
}

size_t urdos_atr_build_offer(const urdos_features *f, uint8_t interfaces, uint8_t *out, size_t cap)
{
    uint8_t atr[URDOS_ATR_MAX];
    size_t n = 0u;
    size_t i;
    uint8_t tck = 0u;
    bool t1 = (interfaces & URDOS_ATR_T1) != 0u;
    bool terminated = (interfaces & URDOS_ATR_TERMINATED) != 0u;
    uint8_t global_tb = urdos_atr_global_tb(f, interfaces);
    /* TA and, with a global TB, TB follow T = 15 (clause 6.3.0: "T = 15 global interface parameters shall be returned"). */
    uint8_t td_t15 = (global_tb != 0u) ? 0x3Fu : 0x1Fu;

    atr[n++] = 0x3Bu; /* TS: direct convention */
    /* T0: TA1 and TD1 follow; seven historical bytes, nine with the status indicator of a terminated card. */
    atr[n++] = terminated ? 0x99u : 0x97u;
    atr[n++] = f->ta1;
    atr[n++] = 0x80u; /* TD1: TD2 follows, protocol T=0 */
    if (t1) {
        /* TD2: TA3, TB3 and TD3 follow, protocol T = 1 (Annex D example 2, 'B1'); TD3: T = 15. */
        atr[n++] = 0xB1u;
        atr[n++] = T1_TA;
        atr[n++] = T1_TB;
    }
    /* T = 15, global interface bytes follow. */
    atr[n++] = td_t15;
    /* The first TA after T = 15: clock stop indicator in b8 b7, voltage classes in b6 to b1. */
    atr[n++] = (uint8_t)((uint8_t)(f->clock_stop << 6) | (f->voltage_classes & 0x3Fu));
    if (global_tb != 0u) {
        atr[n++] = global_tb;
    }
    atr[n++] = 0x80u;
    atr[n++] = 0x31u;
    atr[n++] = card_data_service(f);
    atr[n++] = 0x73u;
    atr[n++] = selection_methods(f);
    atr[n++] = 0x21u; /* data coding byte, as clause 11.1.1.4.3 fixes it for the FCP */
    atr[n++] = channel_capability(f);
    if (terminated) {
        /*
         * Row A143. TS 102 222 v17.1 clause 6.9.1 (page 21): "The termination state should be indicated in the ATR
         * (see ISO/IEC 7816-4 [2]) using the coding shown in ISO/IEC 7816-4"; TS 102 221 v18.4 clause 6.3.1 (page
         * 36): after '31' and '73' "The other data objects are optional". The object, as read from ISO/IEC 7816-4
         * (not in the library): the status indicator, COMPACT-TLV tag '8' with length 1, its one byte the life cycle
         * status. The value is the one TS 102 221 v18.4 Table 11.7b (page 99) codes the termination state with, '0C'.
         */
        atr[n++] = 0x81u;
        atr[n++] = 0x0Cu;
    }
    /* TCK: present because a protocol other than T=0 is indicated; XOR of T0 to the last byte. */
    for (i = 1u; i < n; i++) {
        tck ^= atr[i];
    }
    atr[n++] = tck;

    if (cap < n) {
        return 0u;
    }
    for (i = 0u; i < n; i++) {
        out[i] = atr[i];
    }
    return n;
}
