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
 * UrdOS: the USIM's MBMS security context: the MBMS key Generation and Validation Function of 3GPP TS 33.246
 * v19.0.0 clause 6.5 and Annex D on the UICC, as TS 31.102 v19.5 clauses 7.1.1.6 (MSK Update Mode), 7.1.1.8
 * (MTK Generation Mode), 7.1.1.9 (MSK Deletion Mode), 7.1.1.10 (MUK Deletion Mode) and 7.1.2.5 give the
 * command, with EF MSK and EF MUK (clauses 4.2.80, 4.2.81). The MUK is GBA_U's Ks_int_NAF (TS 33.246 clause 6.1;
 * urdos/gba.h); the messages are MIKEY's (urdos/mikey.h). The command around it is core/src/cmd_authenticate.c's.
 */
#ifndef URDOS_MBMS_H
#define URDOS_MBMS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"
#include "urdos/gba.h"
#include "urdos/mikey.h"

/* TS 31.102 v19.5 clause 7.1.2.5, "Coding of MBMS Security Context Mode". */
#define URDOS_MBMS_MODES(X)    \
    X(MSK_UPDATE, 0x01u)       \
    X(MTK_GENERATION, 0x02u)   \
    X(MSK_DELETION, 0x03u)     \
    X(MUK_DELETION, 0x04u)
#define URDOS_MBMS_MODE_ENUM(name, value) URDOS_MBMS_##name = value,
enum { URDOS_MBMS_MODES(URDOS_MBMS_MODE_ENUM) URDOS_MBMS_MODE_END };
#undef URDOS_MBMS_MODE_ENUM

/* The files of the context: TS 31.102 v19.5 clauses 4.2.80 and 4.2.81. */
#define URDOS_MBMS_FID_MSK 0x6FD7u
#define URDOS_MBMS_FID_MUK 0x6FD8u

/*
 * An object URDOS_OBJECT_MBMS_MUK, one for each record of EF MUK the card wrote a MUK ID into (`variant` the record's
 * number): "the USIM shall store the last bootstrapped Ks_int_NAF as the last generated MUK" and "internally stores the
 * last successfully used MUK ... along with its MUK ID" (clause 7.1.1.6). A flag, the two keys, each with the SHA-256 of
 * its Idr (the B-TID), and the SHA-256 of the Idi the record holds. The keys are the card's own copies: "in case a
 * Ks_int_NAF was put into use as an MBMS MUK key, the MUK key shall continue to be available" (clause 7.1.1.5).
 */
#define URDOS_MBMS_MUK_GENERATED 0x01u
#define URDOS_MBMS_MUK_USED 0x02u
#define URDOS_MBMS_MUK_AT_FLAGS 0u
#define URDOS_MBMS_MUK_AT_GEN_KEY 1u
#define URDOS_MBMS_MUK_AT_GEN_IDR (URDOS_MBMS_MUK_AT_GEN_KEY + URDOS_GBA_NAF_KEY_LEN)
#define URDOS_MBMS_MUK_AT_USED_KEY (URDOS_MBMS_MUK_AT_GEN_IDR + 32u)
#define URDOS_MBMS_MUK_AT_USED_IDR (URDOS_MBMS_MUK_AT_USED_KEY + URDOS_GBA_NAF_KEY_LEN)
#define URDOS_MBMS_MUK_AT_IDI (URDOS_MBMS_MUK_AT_USED_IDR + 32u)
#define URDOS_MBMS_MUK_SIZE (URDOS_MBMS_MUK_AT_IDI + 32u)

/*
 * An object URDOS_OBJECT_MBMS_MSK for each MSK kept (`variant` its slot, 0 to URDOS_MBMS_MSK_SLOTS - 1): "the USIM
 * stores the received credentials (e.g. MSK and/or Key Validity data)" (clause 7.1.1.6), with what MTK Generation needs
 * of it, "MSK, MIKEY-RAND, SEQl and SEQu" (TS 33.246 v19.0.0 clause 6.5.4). A flag, the Key Domain ID, the MSK ID, the
 * key with its length, the MIKEY-RAND with its length, SEQl and SEQu. The Time Stamp Counter of the MSK is EF MSK's.
 * How many a USIM keeps is the number of slots and the room for objects; one more is '98 66' (no memory space).
 */
#define URDOS_MBMS_MSK_SLOTS 16u
#define URDOS_MBMS_MSK_VALID 0x01u
#define URDOS_MBMS_MSK_AT_FLAGS 0u
#define URDOS_MBMS_MSK_AT_DOMAIN 1u
#define URDOS_MBMS_MSK_AT_ID 4u
#define URDOS_MBMS_MSK_AT_KEY_LEN 8u
#define URDOS_MBMS_MSK_AT_KEY 9u
#define URDOS_MBMS_MSK_AT_RAND_LEN (URDOS_MBMS_MSK_AT_KEY + URDOS_MIKEY_KEY_MAX)
#define URDOS_MBMS_MSK_AT_RAND (URDOS_MBMS_MSK_AT_RAND_LEN + 1u)
#define URDOS_MBMS_MSK_AT_SEQL (URDOS_MBMS_MSK_AT_RAND + URDOS_MIKEY_RAND_MAX)
#define URDOS_MBMS_MSK_AT_SEQU (URDOS_MBMS_MSK_AT_SEQL + 4u)
#define URDOS_MBMS_MSK_SIZE (URDOS_MBMS_MSK_AT_SEQU + 4u)

/* The Time Stamp Counter of EF MUK: "The length value is defined in TS 33.246", a 32-bit counter (clause 6.4.3). */
#define URDOS_MBMS_TS_LEN 4u

typedef enum {
    URDOS_MBMS_OK = 0,
    URDOS_MBMS_MALFORMED,     /* the data is not as clause 7.1.2.5 and the message's figure have it: '67 00' */
    URDOS_MBMS_CONDITIONS,    /* '69 85': no Ks_int_NAF to check the Idi against (7.1.1.6), an invalidated MSK (7.1.1.8) */
    URDOS_MBMS_NOT_FOUND,     /* '6A 88': an incorrect MUK, no such MSK, no such record (7.1.1.6, 7.1.1.8 to 7.1.1.10) */
    URDOS_MBMS_BAD_MAC,       /* '98 62': the integrity validation of the message failed */
    URDOS_MBMS_FRESHNESS,     /* '98 65': the last successfully used MUK (7.1.1.6), the MTK ID, or a replayed counter */
    URDOS_MBMS_NO_ROOM_MSK,   /* '98 66': no empty record in EF MSK, or no room for the MSK */
    URDOS_MBMS_NO_ROOM_MUK,   /* '98 67': no empty record in EF MUK */
    URDOS_MBMS_STORAGE        /* a file is missing or misshapen, a write or the hash failed */
} urdos_mbms_result;

/* The application and its files: EF MSK and EF MUK, and GBA_U's EF GBABP and EF GBANL (TS 31.102 v19.5 4.2.79, 4.2.83). */
typedef struct {
    urdos_fs *fs;
    urdos_node adf;
    urdos_node msk;
    urdos_node muk;
    urdos_node gbabp;
    urdos_node gbanl;
} urdos_mbms_files;

/*
 * Whether `now` comes after `before` as two 32-bit counters of RFC 1982 (TS 33.246 v19.0.0 clause 6.4.3: "Less than or
 * equal is to be taken in the meaning of RFC1982 ... If the less than or equal relation is undefined ... the message
 * should be considered as being replayed"): their difference modulo 2^32 is 1 to 2^31 - 1.
 */
bool urdos_mbms_counter_after(uint32_t now, uint32_t before);

/*
 * MSK Update Mode (clause 7.1.1.6): the MIKEY message of `len` octets at `msg`. On URDOS_MBMS_OK `*out_len` is 0, or the
 * length of the MSK Verification message written to `out` (which may be where `msg` is) when the V-bit was set.
 */
urdos_mbms_result urdos_mbms_msk_update(const urdos_mbms_files *files, const uint8_t *msg, size_t len, uint8_t *out, size_t cap, size_t *out_len);

/* MTK Generation Mode (clause 7.1.1.8): on URDOS_MBMS_OK, MTK || Salt (if there is one) in `out`, its length in `*out_len`. */
urdos_mbms_result urdos_mbms_mtk_generate(const urdos_mbms_files *files, const uint8_t *msg, size_t len, uint8_t *out, size_t cap, size_t *out_len);

/* MSK Deletion Mode (clause 7.1.1.9): `data` the Key Domain ID (3 octets) || the Key Group part (2 octets). */
urdos_mbms_result urdos_mbms_msk_delete(const urdos_mbms_files *files, const uint8_t *data, size_t len);

/* MUK Deletion Mode (clause 7.1.1.10): `data` the MUK ID TLV of clause 4.2.81, "containing the MUK Idr and MUK Idi only". */
urdos_mbms_result urdos_mbms_muk_delete(const urdos_mbms_files *files, const uint8_t *data, size_t len);

#endif
