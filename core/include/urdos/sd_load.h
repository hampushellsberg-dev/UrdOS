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
 * urdos/sd_load.h: the load context of card content management (section 3.3): what an INSTALL [for
 * load] establishes and the LOAD commands after it go on with, kept in RAM across commands and across command sessions
 * (TS 102 226 v19 clause 8.2.1.3.0, page 24: "the context established by INSTALL [for load] shall be saved across
 * command sessions until the last LOAD command"; clause 8.2.1.4, page 32) and deleted at a card reset (clause 8.2.1.0,
 * page 23). One context on the card: "The implementation is not required to support more than one card content loading
 * session at a time" (CIC v2.1 clause 5.8.3, page 52).
 *
 * The Load File Data Block itself is not here: its octets are kept in the owner's package area as they come
 * (urdos_applet_rt_load_file_keep), and the last LOAD links them from there (core/src/sd_load.c).
 */
#ifndef URDOS_SD_LOAD_H
#define URDOS_SD_LOAD_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/crypto.h"
#include "urdos/applet_rt.h"

/* Where the reader of the Load File (GPCS v2.4 Table 11-58, page 202) stands between two LOAD commands. */
typedef enum {
    URDOS_LOAD_AT_TAG = 0, /* before the tag of the next data object */
    URDOS_LOAD_AT_LENGTH,  /* inside the length octets of 'C4' */
    URDOS_LOAD_AT_VALUE,   /* inside the Load File Data Block */
    URDOS_LOAD_AT_END,     /* the Load File Data Block whole: nothing may follow */
    /* Inside the length or the value of a DAP Block ('E2') or of the ICV ('D3'), kept whole in RAM. */
    URDOS_LOAD_AT_SMALL_LENGTH,
    URDOS_LOAD_AT_SMALL_VALUE
} urdos_load_part;

/*
 * The longest DAP Block the card takes whole in RAM (CIC v2.1 clause 5.9.2: "shall allow DAP block values to
 * span over several consecutive LOAD commands"): '4F' with an AID of 16 octets and 'C3' with the longest
 * signature a key of the card verifies, an RSA modulus of 2048 bits, each with a three-octet length at most.
 */
#define URDOS_LOAD_DAP_BLOCK_MAX (2u + 16u + 4u + 256u)
/* The longest Load File Data Block Hash (UICC Configuration v2.0 clause 3.1.7: SHA-512). */
#define URDOS_LOAD_HASH_MAX 64u

typedef struct urdos_sd_load_context {
    bool active;
    /* Who began it, and where: the transport (urdos_sd_transport), the SCP03 session's channel, the domain performing it. */
    uint8_t transport;
    uint8_t channel;
    uint8_t domain;
    bool platform;   /* the domain is the ISD-A */
    uint16_t owner;  /* the owner of the package area: the enabled profile's slot, or URDOS_AREA_ISDA */
    uint8_t next_block; /* the block number the next LOAD carries (GPCS v2.4 clause 11.6.2.2) */
    /* What INSTALL [for load] named (GPCS v2.4 Table 11-42, page 190). */
    uint8_t aid_len;
    uint8_t aid[URDOS_APPLET_AID_MAX];
    uint8_t sd_aid_len; /* the associated domain: the one named, or the domain performing the load */
    uint8_t sd_aid[URDOS_APPLET_AID_MAX];
    uint8_t sd_index;
    bool hash_given;
    uint8_t hash_len; /* UICCC-06: 32, 48 or 64 octets, SHA-256, SHA-384 or SHA-512 */
    uint8_t hash[URDOS_LOAD_HASH_MAX];
    /* The hash the card computed over the Load File Data Block at the last LOAD, kept for B5's DAP (GPCS v2.4 C.3). */
    bool computed;
    uint8_t digest[URDOS_SHA256_LEN];
    /*
     * The DAP Blocks verified so far, one bit per domain index of the owner's file system (GPCS v2.4 clause 9.3.5,
     * page 111: "Ensure that the above Security Domain has successfully verified a DAP", the associated domain and
     * every domain with Mandated DAP Verification each for itself); the small object ('E2' or 'D3') being read.
     */
    uint32_t dap_verified;
    uint8_t small_tag;
    uint16_t small_size;
    uint16_t small_have;
    uint8_t small[URDOS_LOAD_DAP_BLOCK_MAX];
    /*
     * A Ciphered Load File Data Block ('D4', GPCS v2.4 section C.6): the ICV of 'D3', the cipher
     * block chained to, the cipher block being gathered, and the last clear block held back until
     * the next one shows it is no padding; `clear` the clear octets written to the area so far.
     */
    bool ciphered;
    bool icv_given;
    uint8_t icv[16];
    uint8_t chain[16];
    uint8_t gather[16];
    uint8_t gathered;
    bool held_full;
    uint8_t held[16];
    uint32_t clear;
    /*
     * A load by a domain with Delegated Management, whose last LOAD answers the Load Confirmation with a receipt
     * (CIC v2.1 clause 5.9.2.4) by the generator found at INSTALL [for load], and the token's identifier.
     */
    bool delegated;
    bool receipt_any;
    uint8_t receipt_generator;
    uint8_t token_id_len;
    uint8_t token_id[32];
    /* The reader of the Load File. */
    uint8_t part;          /* urdos_load_part */
    uint8_t length_octets; /* of 'C4''s length still to come */
    uint32_t size;         /* the Load File Data Block's octets, once its length is read */
    uint32_t staged;       /* of them in the area */
    uint32_t at;           /* where they are kept in the area */
    uint32_t extent;       /* the area's extent once they are: a LOAD whose command was not kept finds another */
    bool made_package;     /* the load made the owner's package area, and a refusal takes it away again */
    bool made_heap;        /* the same for the heap, which the last LOAD makes for a package with static fields */
    /*
     * The personalization session INSTALL [for personalization] of a supplementary domain begins
     * (GPCS v2.4 clause 11.5.2.3.6, clause 11.11.1): the domain that received it, on which
     * transport and channel, and the domain the STORE DATA commands after it are for. Any INSTALL
     * ends it (clause 11.11.1), and so does what ends a load (a reset, the session's end).
     */
    struct {
        bool active;
        uint8_t transport;
        uint8_t channel;
        uint8_t domain;
        uint8_t target;
        bool platform;
        /* A252: the Target Application is an applet instance, `instance` of `owner` (GPCS v2.4 Annex A.1.11). */
        bool applet;
        uint16_t owner;
        uint16_t instance;
        /* The Target Application is an access rule application of the profile, `target` its index (urdos/ara.h). */
        bool ara;
    } perso;
    /* The linker's set and the deletion's scan storage are the runtime's (urdos/applet_rt.h). */
} urdos_sd_load_context;

#endif
