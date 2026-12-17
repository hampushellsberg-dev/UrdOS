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
 * UrdOS: the HPSIM of 3GPP TS 31.104 v19.0.0 (Hosting Party
 * Subscription Identity Module for an H(e)NB), row A120.
 *
 * An application whose AID has the RID 'A000000087' and the 3G application code '100A' (clause 5.1.1.1; TS 101 220 v19
 * Table E.1), a kind of its own (urdos_naa_of, core/src/services.c). What the card does for it:
 * - its files are a profile's (clause 4; TCA v3.4.1 has no HPSIM template, so PE-GenericFileManagement or an image script
 *   makes them); URDOS_HPSIM_FILES is clause 4.2 whole, and urdos_hpsim_files_check holds an ADF to it;
 * - AUTHENTICATE '88' runs the AKA context only (clause 7.1.2, URDOS_HPSIM_CONTEXTS), with the key of the AKA parameters
 *   bound to its ADF (core/src/cmd_authenticate.c); the odd instruction '89' is not supported while it is the current
 *   application ("HPSIM does not need to support ODD instruction code");
 * - the registration poll of clauses 8.3 and 8.5: a toolkit application of the build (urdos_hpsim_application) that opens
 *   an Administration Session of GP Amendment B v1.2 (core/src/scp81.c, as clause 8.2 makes HPSIM remote management RAM/RFM
 *   over HTTP) once the H(e)NB told the end of the HPSIM's initialisation with STATUS P1 '01' (clause 5.1.1.2), and again
 *   at each expiry of its TIMER MANAGEMENT timer;
 * - Location Information acquisition of clause 5.3.1 as a capability: urdos_hpsim_locate for a C toolkit application of
 *   the build, and the reader of the answers; the card's own HPSIM asks for none (the pages give it no use for one).
 */
#ifndef URDOS_HPSIM_H
#define URDOS_HPSIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"

struct urdos_card;
struct urdos_toolkit_application;

/* Clause 5.1.1.1: "a PIX value starting with '3G application code' ='100A'". */
#define URDOS_HPSIM_APP_CODE 0x100Au

/* Access conditions of clause 4.2 as the page writes them. */
#define URDOS_HPSIM_ALW 1u
#define URDOS_HPSIM_PIN 2u
#define URDOS_HPSIM_ADM 3u

/*
 * X(fid, name, structure, sfi, size, read, update, deactivate, activate): clause 4.2 whole (pages 10 and 11), the three EFs
 * of Figure 1, all Mandatory; Annex C.1 lists the same SFIs. `size` is the least the page allows (EF ARR "X bytes" per
 * record: 0; EF AD "4+X"). EF AD's SFI '03' is not the five low bits of '6FAD' ('0D'), so it is given explicitly.
 * tests/test_hpsim.c holds the table to its own transcription and tests/hpsim_files_table.py to the library's page.
 */
#define URDOS_HPSIM_FILES(X)                                                                                              \
    X(0x6F06u, ARR, URDOS_FILE_EF_LINEAR_FIXED, 0x06u, 0u, URDOS_HPSIM_ALW, URDOS_HPSIM_ADM, URDOS_HPSIM_ADM, URDOS_HPSIM_ADM) \
    X(0x6F07u, IMSI, URDOS_FILE_EF_TRANSPARENT, 0x07u, 9u, URDOS_HPSIM_PIN, URDOS_HPSIM_ADM, URDOS_HPSIM_ADM, URDOS_HPSIM_ADM) \
    X(0x6FADu, AD, URDOS_FILE_EF_TRANSPARENT, 0x03u, 4u, URDOS_HPSIM_ALW, URDOS_HPSIM_ADM, URDOS_HPSIM_ADM, URDOS_HPSIM_ADM)

typedef enum {
#define URDOS_HPSIM_FILE_ENUM(fid, name, structure, sfi, size, read, update, deactivate, activate) URDOS_HPSIM_EF_##name,
    URDOS_HPSIM_FILES(URDOS_HPSIM_FILE_ENUM)
#undef URDOS_HPSIM_FILE_ENUM
    URDOS_HPSIM_FILE_COUNT
} urdos_hpsim_file;

typedef struct {
    uint16_t fid;
    uint8_t structure; /* urdos_file_kind */
    uint8_t sfi;
    uint8_t size;      /* the least */
    uint8_t read, update, deactivate, activate;
} urdos_hpsim_file_row;

extern const urdos_hpsim_file_row urdos_hpsim_file_rows[URDOS_HPSIM_FILE_COUNT];

/*
 * An ADF held to clause 4.2: URDOS_HPSIM_FILE_COUNT when every EF is there with its structure, its SFI (implicit or
 * explicit, as the card answers a READ by SFI) and at least its size; else the row of the first that is not.
 */
unsigned urdos_hpsim_files_check(const urdos_fs *fs, urdos_node adf);

/*
 * X(code, name): the authentication contexts of AUTHENTICATE '88' for the HPSIM, P2 b3 to b1 (clause 7.1.2, page 16):
 * "001 AKA ... All other codings are RFU. ... Parameter P2 is set to '81'." The column of clause 7.1.3.2 has no '98 64',
 * so an RFU context is '6A 86'.
 */
#define URDOS_HPSIM_CONTEXTS(X) X(1u, AKA)

/* Whether P2 names a context of the HPSIM: '1' specific reference data, '0000', a code of URDOS_HPSIM_CONTEXTS. */
bool urdos_hpsim_context(uint8_t p2);

/* Whether `adf` is an HPSIM (by its name, TS 101 220 v19 Table E.1). */
bool urdos_hpsim_is(const urdos_fs *fs, urdos_node adf);
/*
 * Whether the H(e)NB ended the HPSIM's initialisation in this card session: an open channel has an HPSIM selected and
 * STATUS P1 '01' was sent on it (clause 5.1.1.2: "the H(e)NB shall indicate this to the HPSIM by sending a particular
 * STATUS command"; TS 102 221 v18.4 clause 11.1.2, the card's mark core/src/cmd_status.c).
 */
bool urdos_hpsim_initialised(const struct urdos_card *card);

/* ---- the registration poll (clauses 8.3 and 8.5) ---- */

/* The owner of its commands ('H') and its timer of TIMER MANAGEMENT; IPAe '01' '02' and the SCP81 session '07' '08' are taken. */
#define URDOS_HPSIM_OWNER 0x48u
#define URDOS_HPSIM_TIMER 0x06u
/* The domain whose Administration Session is the poll: the profile's MNO-SD, the ISD to the network (core/src/scp81.c). */
#define URDOS_HPSIM_DOMAIN 0u
/* "The possible duration of a timer is between 1 s and 24 h" (TS 102 223 v18.3 clause 6.4.21, urdos_cat_timer): chained past it. */
#define URDOS_HPSIM_TIMER_MOST 86400u

typedef enum {
    URDOS_HPSIM_POLL_IDLE = 0, /* not registered in this card session: waits for the end of the initialisation */
    URDOS_HPSIM_POLL_RUNNING,  /* the session of a poll runs */
    URDOS_HPSIM_POLL_ARM,      /* TIMER MANAGEMENT for the next poll owed */
    URDOS_HPSIM_POLL_ARMED,    /* the timer runs */
    URDOS_HPSIM_POLL_DUE,      /* the timer expired: the next poll owed */
    URDOS_HPSIM_POLL_OFF       /* no more polls in this card session */
} urdos_hpsim_poll_step;

/* RAM of the card session (urdos_card.hpsim), cleared at every reset. */
typedef struct {
    uint8_t step;      /* urdos_hpsim_poll_step */
    uint8_t refused;   /* the urdos_scp81_check of a trigger the session refused, 0 for none */
    uint16_t polls;    /* sessions triggered in this card session */
    uint32_t left;     /* seconds of the interval still to wait after the timer that runs */
    uint32_t armed;    /* seconds of the timer that runs (a new TERMINAL PROFILE starts it again whole) */
} urdos_hpsim_poll;

/*
 * The interval between two polls for a domain, in seconds; false (or 0) for none, and then the poll is
 * not repeated. Clause 8.5 gives no value ("appropriate value"); the HPSIM has an item of its own on the
 * platform, set in the image, default one registration and no repeat: urdos_hpsim_interval_platform, the
 * seam's default. urdos_hpsim_interval_none says none whatever the card holds (a test's stand-in).
 */
typedef bool urdos_hpsim_interval_fn(const struct urdos_card *card, uint8_t domain, uint32_t *seconds);
extern urdos_hpsim_interval_fn *urdos_hpsim_interval;
bool urdos_hpsim_interval_none(const struct urdos_card *card, uint8_t domain, uint32_t *seconds);
/* The platform's item HPSIM_POLL_INTERVAL ('706C', urdos/platform.h) for URDOS_HPSIM_DOMAIN; false (0) when it gives none. */
bool urdos_hpsim_interval_platform(const struct urdos_card *card, uint8_t domain, uint32_t *seconds);

/* The poll as a toolkit application of the build: the port lists it after urdos_scp81_application. */
extern const struct urdos_toolkit_application urdos_hpsim_application;

/* ---- Location Information acquisition (clause 5.3.1) ---- */

/*
 * X(type, qualifier, name, byte, bit, class, required): the mechanisms of clause 5.3.1 (page 14) whole, with the TERMINAL
 * PROFILE bit that offers each (TS 31.111 v19.4 clause 5.2 page 28, byte 32 b2 and b3; TS 102 223 v18.3 clause 5.2 page
 * 31, byte 23 b5, and page 33, byte 32, "Reserved by 3GPP" there). `required`: "shall support" for an HPSIM that supports
 * the procedure; the other two "may". GEOGRAPHICAL LOCATION REQUEST ('16', TS 31.111 v19.4 clause 6.4.40) is an applet's
 * command (core/include/urdos/cat.h: URDOS_CAT_AS_BUILT); urdos_hpsim_locate issues the two PROVIDE LOCAL INFORMATION.
 */
#define URDOS_HPSIM_LOCATION(X)                                                     \
    X(0x26u, 0x12u, HENB_IP_ADDRESS, 32u, 2u, 'v', true)                            \
    X(0x26u, 0x13u, HENB_SURROUNDING_MACROCELLS, 32u, 3u, 'w', false)               \
    X(0x16u, 0x00u, GEOGRAPHICAL_LOCATION_REQUEST, 23u, 5u, 'n', false)

/*
 * PROVIDE LOCAL INFORMATION '12' or '13' for a toolkit application `owner` of the build: false when the HPSIM's
 * initialisation has not ended (clause 5.3.1: "only ... after HPSIM initialisation procedure"), the profile does not offer
 * it, the qualifier is neither, the owner is no application, or the slot is taken.
 */
bool urdos_hpsim_locate(struct urdos_card *card, uint8_t owner, uint8_t qualifier);

#define URDOS_HPSIM_ADDRESSES_MAX 8u
#define URDOS_HPSIM_CELLS_MAX 8u
/* What a TERMINAL RESPONSE to '12' or '13' carries (TS 31.111 v19.4 clause 6.8, page 58), pointing into its objects. */
typedef struct {
    /* '12': "a sequence of "Other Address" Data Objects" (TS 102 223 v18.3 clause 8.58: '21' IPv4, '57' IPv6). */
    uint8_t address_count;
    uint8_t address_type[URDOS_HPSIM_ADDRESSES_MAX];
    const uint8_t *address[URDOS_HPSIM_ADDRESSES_MAX];
    uint8_t address_len[URDOS_HPSIM_ADDRESSES_MAX];
    /* '13': the Access Technology object's technologies, then "one location information data object for each ... in the
     * same sequence, up to the limit of the TERMINAL RESPONSE APDU" (fewer when cut there), each of length 0 or more. */
    uint8_t technology_count;
    const uint8_t *technologies;
    uint8_t cell_count;
    const uint8_t *cell[URDOS_HPSIM_CELLS_MAX];
    uint8_t cell_len[URDOS_HPSIM_CELLS_MAX];
} urdos_hpsim_location;

typedef enum {
    URDOS_HPSIM_LOCATION_READ = 1,
    URDOS_HPSIM_LOCATION_MALFORMED,  /* an object that does not read, or of the wrong shape */
    URDOS_HPSIM_LOCATION_TOO_MANY,   /* more than the card keeps, or more cells than technologies */
    URDOS_HPSIM_LOCATION_NONE        /* none of what the qualifier asks for ('12': no address, '13': no Access Technology) */
} urdos_hpsim_location_result;

/* The objects of a TERMINAL RESPONSE to PROVIDE LOCAL INFORMATION `qualifier` ('12' or '13'), read whole. */
urdos_hpsim_location_result urdos_hpsim_location_read(uint8_t qualifier, const uint8_t *objects, uint16_t len, urdos_hpsim_location *out);

#endif
