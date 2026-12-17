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
 * UrdOS: the protection of the Bound Profile Package as the eUICC runs it: the session keys, and a segment unprotected.
 *
 * SGP.22 v2.7 clause 2.6.4 takes the protection from SCP03t of SGP.02 v4.2 clause 4.1.3.3, which takes its C-MAC and
 * its C-DECRYPTION from GlobalPlatform Amendment D v1.1.2 clauses 6.2.4 and 6.2.6. The keys come from the shared secret
 * of the one-time key agreement by Annex G of SGP.22 v2.7. A package is a run of segments (clause 2.5.4): '87' ciphered
 * and MACed (ConfigureISDP, then optionally ReplaceSessionKeys), '88' MACed only (StoreMetadata), '86' ciphered and MACed
 * (the profile elements), each at most 1020 octets with its tag, length and MAC (clause 2.5.3).
 *
 * What this module does not know: which ES8+ function a segment belongs to (the first and the second run of '87', and
 * the first and the second '88', look alike here), so the bppCommandId of a failure is the caller's, and a segment that
 * the package's structure does not expect is the caller's to answer with the status words of clause 5.7.6. The key
 * agreement itself is urdos/crypto.h's; the shared secret is handed in.
 */
#ifndef URDOS_BSP_H
#define URDOS_BSP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* SGP.22 v2.7 clause 2.5.3: S-ENC, S-MAC, PPK-ENC and PPK-MAC are 128 bits; a chaining value is one block. */
#define URDOS_BSP_KEY_LEN 16u
/* Amendment D v1.1.2 clause 6.2.4: the eight most significant octets of the CMAC. */
#define URDOS_BSP_MAC_LEN 8u
/* SGP.22 v2.7 clause 2.5.3: a segment with its tag, its length field and its MAC, and what it holds of the package. */
#define URDOS_BSP_SEGMENT_MAX 1020u
#define URDOS_BSP_PLAIN_MAX 1007u
/*
 * Room the caller leaves in front of a segment. The MAC is made over the chaining value and the segment as one
 * message, and the tree's CMAC takes one piece: the chaining value is laid here for the computation and wiped again.
 */
#define URDOS_BSP_HEAD 16u
/*
 * The shared secret value is the x coordinate of the shared point (BSI TR-03111 v2.1 clause 4.3.1), 32 octets on the
 * curves of 256 bits of SGP.22 v2.7 clause 2.6.5; a hostId is 1 to 16 octets (clause 5.5.1).
 */
#define URDOS_BSP_SHARED_LEN 32u
#define URDOS_BSP_HOST_ID_MAX 16u
#define URDOS_BSP_EID_LEN 16u
/* Clause 5.5.1, ControlRefTemplate: key type AES '88', key length '10'; the eUICC verifies both. */
#define URDOS_BSP_KEY_TYPE_AES 0x88u

/* The tags of clause 2.5.4. */
#define URDOS_BSP_TAG_ELEMENTS 0x86u
#define URDOS_BSP_TAG_CIPHERED 0x87u
#define URDOS_BSP_TAG_MACED 0x88u

/*
 * Each check has its own result. Every result but OK ends the session: the keys and the chaining value are wiped, and
 * the context answers NOT_OPEN from then on (clause 5.5.4 and procedure 3.1.3.3 step 6: the loading is aborted).
 */
typedef enum {
    URDOS_BSP_OK = 0,
    URDOS_BSP_NOT_OPEN,        /* no keys: never opened, closed, or ended by a failure */
    URDOS_BSP_ARGUMENT,        /* the caller's own: a missing pointer, no room for the head, a secret, hostId or EID of no possible length */
    URDOS_BSP_CRT,             /* open: a key type that is not AES or a key length that is not 16 (clause 5.5.1) */
    URDOS_BSP_LENGTH,          /* a segment of more than 1020 octets (clause 2.5.3) */
    URDOS_BSP_ENCODING,        /* no tag and length of DER, a value that ends elsewhere than the segment does */
    URDOS_BSP_TAG,             /* a tag that is not '86', '87' or '88' (clause 2.5.4) */
    URDOS_BSP_NO_MAC,          /* a value shorter than a MAC */
    URDOS_BSP_BLOCKS,          /* a ciphered data field that is not whole blocks (Amendment D clause 6.2.6) */
    URDOS_BSP_COUNTER,         /* more segments than the counter of this card counts */
    URDOS_BSP_MAC,             /* the MAC is not the one of this segment at this place of the chain */
    URDOS_BSP_PADDING,         /* under a right MAC, a data field that does not end '80', '00'... (GP Card Specification v2.4 clause B.2.3) */
    URDOS_BSP_KEY_LENGTH,      /* replace: a new key that is not as long as the old (clause 5.5.4) */
    URDOS_BSP_CHAINING_LENGTH, /* replace: a new chaining value that is not one block */
    URDOS_BSP_CRYPTO,          /* the crypto library failed */
    URDOS_BSP_RESULTS
} urdos_bsp_result;

/*
 * What a result is in the words of SGP.22 v2.7 Table 4a (clause 2.5.6.1), for the caller that writes the Profile
 * Installation Result. The numbers of the ErrorReason and the table itself have their home with the result's codec;
 * these are the rows this module can cause:
 *
 *   STRUCTURE  scp03tStructureError(7): authorised for ConfigureISDP, StoreMetadata, ReplaceSessionKeys and
 *              LoadProfileElements. SGP.02 v4.2 clause 4.1.3.3 names it "error in length or structure of command data".
 *   SECURITY   scp03tSecurityError(8): the same four functions. A wrong MAC; so also a segment replayed, two segments
 *              swapped, a segment of another key set or of another eUICC.
 *   CRT        unsupportedCrtValues(4): InitialiseSecureChannel only.
 *   INPUT      incorrectInputValues(1): every function; here the keys of a ReplaceSessionKeys.
 *   INTERNAL   no row of its own: nothing the SM-DP+ sent is at fault (installFailedDueToUnknownError(127) is authorised
 *              for every function).
 *
 * The documents give no row for a padding that is wrong under a right MAC, nor for a chaining value of another length:
 * the first is STRUCTURE here (the padding "becomes part of the data field", Amendment D clause 6.2.6), the second INPUT.
 */
typedef enum {
    URDOS_BSP_ERROR_NONE = 0,
    URDOS_BSP_ERROR_STRUCTURE,
    URDOS_BSP_ERROR_SECURITY,
    URDOS_BSP_ERROR_CRT,
    URDOS_BSP_ERROR_INPUT,
    URDOS_BSP_ERROR_INTERNAL
} urdos_bsp_error;

urdos_bsp_error urdos_bsp_error_of(urdos_bsp_result result);

/* The session: every octet of it is a secret or says where the chain stands. Zero when it is not open. */
typedef struct urdos_bsp {
    uint8_t enc[URDOS_BSP_KEY_LEN];   /* S-ENC, or PPK-ENC after a replacement */
    uint8_t mac[URDOS_BSP_KEY_LEN];   /* S-MAC, or PPK-MAC */
    uint8_t chain[URDOS_BSP_KEY_LEN]; /* the MAC chaining value for the next segment */
    uint32_t counter;                 /* the encryption counter of the next segment, from 1 */
    bool open;
} urdos_bsp;

/* A segment unprotected: its tag and its plaintext, which lies in the caller's buffer where the data field was. */
typedef struct urdos_bsp_segment {
    uint8_t tag;
    uint8_t *data;
    size_t len;
} urdos_bsp_segment;

/*
 * The session keys of Annex G: KeyData of the X9.63 key derivation function with SHA-256 (BSI TR-03111 v2.1 clause
 * 4.3.3) over the shared secret and SharedInfo = key type, key length, hostId with its length octet, EID with its
 * length octet; its octets 1 to 16 the initial MAC chaining value, 17 to 32 S-ENC, 33 to 48 S-MAC. The key type and
 * length are those of the ControlRefTemplate as received; the counter starts at 1. A context that was open is closed
 * first, whatever follows.
 */
urdos_bsp_result urdos_bsp_open(urdos_bsp *bsp, const uint8_t *shared, size_t shared_len, uint8_t key_type, uint8_t key_len,
                                const uint8_t *host_id, size_t host_id_len, const uint8_t *eid, size_t eid_len);

/*
 * One segment, in place. `buffer` holds URDOS_BSP_HEAD octets that are the module's to write (they are zero
 * afterwards), and behind them the segment whole, tag and length and MAC: `len` counts both. The checks in their
 * order: the length, the encoding, the tag, the MAC's room, whole blocks, the counter, then the MAC in constant time,
 * and only under a MAC that is right the decryption ('86', '87') and the padding. A data field of no octets is not
 * ciphered (Amendment D clause 6.2.6). Every segment that passes its MAC counts the counter up, '88' as well (SGP.22
 * v2.7 clause 2.5.4). After a wrong MAC the segment is as it came; after a wrong padding its data field is wiped. On
 * OK the plaintext of a ReplaceSessionKeys is the caller's to wipe when its keys are taken.
 */
urdos_bsp_result urdos_bsp_unprotect(urdos_bsp *bsp, uint8_t *buffer, size_t len, urdos_bsp_segment *out);

/*
 * ReplaceSessionKeys (SGP.22 v2.7 clause 5.5.4), with the three values of the request as they were decoded: PPK-ENC
 * and PPK-MAC take the place of both session keys, the new initial MAC chaining value that of the chain, and the
 * encryption counter is back at 1 (clause 2.5.3). Nothing else there is to reset: the session stays open. Keys of
 * another length than the old end the session.
 */
urdos_bsp_result urdos_bsp_replace_keys(urdos_bsp *bsp, const uint8_t *chaining, size_t chaining_len, const uint8_t *enc, size_t enc_len,
                                        const uint8_t *mac, size_t mac_len);

/* The keys are deleted "latest at the end of the process" (clause 2.5.3): the context is wiped. */
void urdos_bsp_close(urdos_bsp *bsp);

#endif
