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
 * UrdOS tests: a small image of a USIM and an ISIM for the authentication contexts and the service
 * tables, built on the tests' plain storage (test_store) with its own capacities, and a card on it.
 *
 * The MF holds EF ARR '2F06' (record 1: READ and UPDATE always) and no PIN: AUTHENTICATE and GET IDENTITY find the
 * user verified (TS 31.102 v19.5 clause 7.1.1). The USIM ('A0000000871002...') holds EF UST '6F38' as `ust` gives it,
 * Milenage with K and OPc of test set 1 of TS 35.208 v19 clause 4.3 (TEST_MILENAGE_K, TEST_MILENAGE_OPC), the
 * constants of TS 35.206, the profile's default rules for sequence numbers and an array of zeros; with
 * NAA_IMAGE_GBA EF GBABP '6FD6' (50 octets, 'FF') and EF GBANL '6FDA' (`gbanl_records` of `gbanl_record_len`). The ISIM
 * ('A0000000871004...') holds EF IMPI '6F02' (`impi`, a NAI TLV '80'), EF IST '6F07' as `ist` gives it, Milenage with
 * TEST_ISIM_MILENAGE_K and _OPC, and with NAA_IMAGE_GBA its own EF GBABP '6FD5' and EF GBANL '6FD7'.
 */
#ifndef URDOS_TEST_NAA_IMAGE_H
#define URDOS_TEST_NAA_IMAGE_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/features.h"
#include "urdos/fs.h"

#define NAA_IMAGE_GBA 0x01u
/* EF MSK '6FD7' (2 records of 20) and EF MUK '6FD8' (2 records of 40) in the USIM: TS 31.102 v19.5 clauses 4.2.80, 4.2.81. */
#define NAA_IMAGE_MBMS 0x02u
/* EF IMSI, EF AD, DF 5GS with EF Routing_Indicator, DF SAIP with EF SUCI_Calc_Info_USIM (`suci_info`), and DF SNPN '5FE0' with EF NID '4F02' (`nid`). */
#define NAA_IMAGE_SUCI 0x04u
/* No ISIM. */
#define NAA_IMAGE_NO_ISIM 0x08u
/* The GBA object kind left out of the capacity: room for the AKA objects and the seed only. */
#define NAA_IMAGE_NO_ROOM 0x10u
/* DF ProSe '5F90' with EF PST '4F10' (`pst`) and DF 5G_ProSe '5FF0' with EF 5G_PROSE_ST '4F01' (`prose5g_st`). */
#define NAA_IMAGE_PROSE 0x20u
/* EF eAKA '6F01' in the USIM (`eaka`, hex of its content): TS 31.102 v19.5 clause 4.2.114. */
#define NAA_IMAGE_EAKA 0x40u
/* EF ICCID '2FE2' under the MF (`iccid`), for Local Key Establishment (TS 33.110 v19 Annex A.2 P2). */
#define NAA_IMAGE_ICCID 0x80u
/* EF IAL '6FF0' (`ial`, records of 18), EF IPS '6FF1' (cyclic, 4 records of 4), EF IPD '6FF2' (2 records of 10) in the USIM. */
#define NAA_IMAGE_PAIRING 0x100u

typedef struct {
    unsigned options;
    const char *ust;            /* hex */
    const char *ist;            /* hex */
    const char *impi;           /* hex of EF IMPI */
    uint8_t gbanl_records;
    uint8_t gbanl_record_len;
    const char *imsi;           /* hex of EF IMSI */
    const char *routing;        /* hex of EF Routing_Indicator */
    const char *suci_info;      /* hex of EF SUCI_Calc_Info_USIM, its size the content's */
    const char *nid;            /* hex of record 1 of EF NID (6 octets) */
    const char *pst;            /* hex of EF PST */
    const char *prose5g_st;     /* hex of EF 5G_PROSE_ST */
    const char *eaka;           /* hex of EF eAKA */
    const char *iccid;          /* hex of EF ICCID */
    const char *ial[3];         /* hex of EF IAL's records, NULL for 'FF' */
    uint8_t objects;            /* the object table's capacity, 0 for the default (8, or 5 with NAA_IMAGE_NO_ROOM) */
} naa_image_spec;

extern naa_image_spec naa_spec;
/* What the image holds, by name. */
typedef struct {
    urdos_node mf, usim, isim, ust, ist, gbabp, gbanl, isim_gbabp, isim_gbanl, msk, muk, impi, nid, pst, prose5g_st, eaka, ial, ips, ipd;
} naa_tree_t;
extern naa_tree_t naa_tree;

/* naa_spec as the default: GBA files, 3 records of 64 in EF GBANL, services 68 (UST) and 2 (IST), an IMPI. */
void naa_spec_default(void);
/* The image built and a card on it with these features, powered. */
void naa_fresh(const urdos_features *features);
/* The build's features with these functions in the place of its own. */
urdos_features naa_features(uint16_t functions);

/* The tests that use the image (tests/test_main.c calls them). */
void test_service_rules(void);
void test_auth_contexts(void);
void test_conf_nswo(void);
void test_aka_resync(void);
void test_lke(void);
void test_usat_pairing(void);
/* MIKEY and the MBMS security context (tests/test_mbms.c). */
void test_mbms(void);

#endif
