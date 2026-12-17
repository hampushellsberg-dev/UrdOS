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
 * UrdOS: what a security domain keeps between the commands of one of its sequences: a STORE DATA sequence it
 * processes itself (GPCS v2.4 clause 11.11; CIC v2.1 clause 5.14), with the keys DGI '00B9' announced and a DGI
 * whose value spans commands, or a chain of PUT KEY commands (GPCS v2.4 clause 11.1.5.1, P1 b8 "More PUT KEY
 * commands"). RAM only: the card keeps one (urdos_card.perso), cleared at a reset, at the end of the domain's
 * selection or secure channel, and by any command that does not continue it; the profile package interpreter
 * keeps one for the processData of one domain (core/src/pkg_sd.c). Secrets in it are wiped when it ends.
 */
#ifndef URDOS_SD_PERSO_H
#define URDOS_SD_PERSO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/sd.h"

/* What goes on. */
/*
 * A chain is any of the three commands GPCS v2.4 clause 11.1.5.1 (page 164) gives the 'more
 * commands' bit, DELETE, INSTALL and PUT KEY (it was PUT KEY's alone); its parts are plain, or
 * (`wrapped`) as they came on the wire under an SCP03 session at C-MAC, whose security covers the
 * non-segmented command (core/src/sd_chain.c). WHOLE: the buffer holds the plain data field of the
 * non-segmented command its last part made, for the one command being dispatched; ended after it.
 */
typedef enum {
    URDOS_SD_PERSO_NONE = 0,
    URDOS_SD_PERSO_STORE_DATA,
    URDOS_SD_PERSO_CHAIN,
    URDOS_SD_PERSO_WHOLE,
    /* INITIALIZE SECURITY's parts (GP Amendment A v1.2 clause 6.1.2.1), in the buffer until the last. */
    URDOS_SD_PERSO_INIT_SECURITY
} urdos_sd_perso_kind;

/*
 * One key component DGI '00B9' announced (a CRT 'B9' of Tables 11-92 to 11-104, with what 'B7' gave all of them): the
 * key's version and identifier, its type and length, its check value (an AES key's, Table 11-92 '84'), its curve (a
 * 'F0' component's reference '85'), its attributes; and once its DGI came, where its value is in the buffer.
 */
typedef struct {
    uint8_t version;
    uint8_t id;
    uint8_t type;
    uint16_t len;
    bool has_kcv;
    uint8_t kcv[3];
    uint16_t reference;
    bool access_given;
    urdos_sd_key_attributes attr;
    bool filled;
    uint16_t at;
} urdos_sd_plan_item;

typedef struct {
    uint8_t count;
    uint8_t filled;
    bool symmetric; /* each item a key of its own (Table 11-92), else the components of one key */
    urdos_sd_plan_item item[URDOS_SD_COMPONENTS_MAX];
} urdos_sd_plan;

typedef struct {
    uint8_t kind;
    /* The command header the sequence keeps (GPCS v2.4 clause 11.1.5.1: "the same command header, except for Lc and the chaining information in P1"). */
    uint8_t channel;
    uint8_t domain;
    bool platform;
    uint8_t cla;
    uint8_t ins;
    uint8_t p1;
    uint8_t p2;
    bool wrapped;
    /* STORE DATA: the block number the next command has (clause 11.11.2.2). */
    uint8_t next_block;
    /* STORE DATA: the keys announced, and a DGI (or TLV) whose value goes on in the next command. */
    urdos_sd_plan plan;
    bool in_part;
    bool part_tlv;
    uint16_t part_id;
    uint16_t part_len;
    uint16_t part_have;
    bool part_ciphered;
    /*
     * A101: the domain is the CASD (KVN '74' and DGI '7F21' are its alone), and GP Amendment A v1.2's DGI
     * '00A6' that waits for the DGI it is followed by ('7F49' of scenario #3): its 'A6' whole as it came.
     */
    bool casd;
    uint8_t kat_len;
    uint8_t kat[129];
    /* The octets: the values of the plan from 0, a value in part after them; a chain's data from 0. */
    uint8_t *buf;
    uint16_t cap;
    uint16_t used;
} urdos_sd_perso;

/* The card's: the context with its buffer, large enough for an RSA key of 2048 bits in CRT form or a chain carrying it. */
#define URDOS_SD_PERSO_BUF 960u
typedef struct {
    urdos_sd_perso ctx;
    uint8_t buf[URDOS_SD_PERSO_BUF];
} urdos_sd_perso_place;

/* A context made ready on its buffer, and one ended: its secrets wiped, nothing going on. */
void urdos_sd_perso_init(urdos_sd_perso *ctx, uint8_t *buf, uint16_t cap);
void urdos_sd_perso_end(urdos_sd_perso *ctx);

#endif
