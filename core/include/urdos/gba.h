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
 * UrdOS: GBA_U in a USIM or an ISIM, the UICC's side of 3GPP TS 33.220 v19.1 clause 5 and Annex G, as TS 31.102 v19.5
 * clauses 7.1.1.4, 7.1.1.5, 7.1.2.3, 7.1.2.4 (USIM) and TS 31.103 v19 clauses 7.1.1.2, 7.1.1.3, 7.1.2.3, 7.1.2.4 (ISIM)
 * give the commands. The AKA run itself is the command's (core/src/cmd_authenticate.c); here are the MAC modification
 * function, the key derivation function of Annex B, and what the application keeps: Ks with its RAND, the Ks_int_NAF
 * keys, EF GBABP and EF GBANL.
 */
#ifndef URDOS_GBA_H
#define URDOS_GBA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"

#define URDOS_GBA_RAND_LEN 16u
#define URDOS_GBA_KS_LEN 32u     /* Ks = CK || IK (TS 33.220 v19.1 clause 5.3.2 step 4) */
#define URDOS_GBA_NAF_KEY_LEN 32u /* HMAC-SHA-256 (Annex B.2.0 step 3) */
#define URDOS_GBA_MAC_LEN 8u

/* Annex B.2.2: "FC values in the range 0x00 - 0x0F are allocated for use in this specification"; B.3: "FC = 0x01". */
#define URDOS_GBA_FC 0x01u

/*
 * TS 33.220 v19.1 clause 5.3.2 step 4: "MAC= MAC* XOR Trunc(SHA-256(IK)) if the UICC supports SHA-256,
 * otherwise ... Trunc(SHA-1(IK))", NOTE 1: "the 64 bits numbered as [0] to [63]", and "The usage of
 * SHA-256 for MAC* computation at BSF and MAC calculation at UICC is recommended" (NOTE 2a: "SHA-1 is only
 * for backward compatibility"). This card supports SHA-256 and runs it only. False when the hash failed.
 */
bool urdos_gba_mac(const uint8_t ik[16], const uint8_t mac_star[URDOS_GBA_MAC_LEN], uint8_t mac[URDOS_GBA_MAC_LEN]);

/*
 * Annex B.2.0: derived key = HMAC-SHA-256(Key, S), S = FC || P0 || L0 || ... || Pn || Ln with each Li the two octets of
 * Pi's length. S is at most URDOS_GBA_KDF_S_MAX octets. False when it would be longer or the hash failed.
 */
/* GBA's S at its longest: FC, "gba-me", RAND, an IMPI and a NAF_Id of 255 octets, each with its two length octets (541). */
#define URDOS_GBA_KDF_S_MAX 541u
bool urdos_gba_kdf_parts(const uint8_t *key, size_t key_len, uint8_t fc, const uint8_t *const *p, const size_t *len, size_t n,
                         uint8_t out[URDOS_GBA_NAF_KEY_LEN]);

/*
 * Annex B.2.0 and B.3: derived key = HMAC-SHA-256(Ks, S), S = FC || P0 || L0 || P1 || L1 || P2 || L2 || P3 || L3 with
 * P0 "gba-me" for Ks_ext_NAF or "gba-u" for Ks_int_NAF (`internal`), P1 RAND, P2 the IMPI and P3 the NAF_Id, each Li
 * two octets of its length. The IMPI and the NAF_Id are taken as the octets the terminal or EF IMPI gave (B.2.1.2: UTF-8
 * with NFKC; the card applies no normalisation). False when the hash failed.
 */
bool urdos_gba_kdf(const uint8_t ks[URDOS_GBA_KS_LEN], bool internal, const uint8_t rand[URDOS_GBA_RAND_LEN], const uint8_t *impi,
                   size_t impi_len, const uint8_t *naf_id, size_t naf_id_len, uint8_t out[URDOS_GBA_NAF_KEY_LEN]);

/*
 * What an application keeps (an object of kind URDOS_OBJECT_GBA on its ADF, made at its first bootstrapping): a flag,
 * Ks, the RAND it came from, the order of the records of EF GBANL by their last derivation (TS 31.102 v19.5 clause
 * 7.1.1.5: "the record number of the last used ... or derived Ks_int_NAF" first), and one Ks_int_NAF for each of the
 * first URDOS_GBA_NAF_SLOTS records. A record beyond them is never written by the card: the UICC's room for
 * Ks_int_NAF keys is that many (TS 33.220 v19.1 Annex G.2: "In case that the UICC does not have enough storage
 * available ... shall overwrite an existing Ks_int_NAF entry").
 */
#define URDOS_GBA_NAF_SLOTS 6u
#define URDOS_GBA_AT_FLAGS 0u
#define URDOS_GBA_AT_KS 1u
#define URDOS_GBA_AT_RAND (URDOS_GBA_AT_KS + URDOS_GBA_KS_LEN)
#define URDOS_GBA_AT_ORDER (URDOS_GBA_AT_RAND + URDOS_GBA_RAND_LEN)
#define URDOS_GBA_AT_SLOTS (URDOS_GBA_AT_ORDER + URDOS_GBA_NAF_SLOTS)
#define URDOS_GBA_SLOT_LEN (1u + URDOS_GBA_NAF_KEY_LEN)
#define URDOS_GBA_OBJECT_SIZE (URDOS_GBA_AT_SLOTS + URDOS_GBA_NAF_SLOTS * URDOS_GBA_SLOT_LEN)
#define URDOS_GBA_KS_VALID 0x01u

/* The shortest EF GBABP the card writes a RAND into: the three length octets and RAND (TS 31.102 v19.5 clause 4.2.79). */
#define URDOS_GBA_BP_MIN (3u + URDOS_GBA_RAND_LEN)

typedef enum {
    URDOS_GBA_OK = 0,
    URDOS_GBA_NO_KEY,   /* "If no key material is available": '69 85' */
    URDOS_GBA_NO_FILES, /* EF GBABP or EF GBANL missing or misshapen, which service 68 (2) says "shall be present": '6A 88' */
    URDOS_GBA_NO_ROOM,  /* no object for the keys, or a record too short for the NAF_ID and B-TID: '98 66' */
    URDOS_GBA_STORAGE   /* the storage or the hash failed */
} urdos_gba_result;

/*
 * Before an AKA run in bootstrapping mode: EF GBABP is a transparent EF of URDOS_GBA_BP_MIN octets or more, and the
 * application has its object, made now if it has none. Nothing else is written.
 */
urdos_gba_result urdos_gba_ready(urdos_fs *fs, urdos_node adf, urdos_node gbabp);

/*
 * After an accepted run: "derives and stores GBA_U bootstrapped key material from CK, IK values" (Ks = CK || IK) and
 * "stores RAND in the RAND field of EF GBABP". The B-TID and the key lifetime of the run before are emptied (lengths 0,
 * the rest 'FF'): TS 33.220 v19.1 Annex G.1, "A new bootstrapping procedure replaces Ks, B-TID, Key LifeTime and RAND
 * values of the previous", the ME writing the new ones. The Ks_int_NAF keys stay ("NAF-specific keys ... are not
 * affected by this bootstrapping operation").
 */
urdos_gba_result urdos_gba_bootstrapped(urdos_fs *fs, urdos_node adf, urdos_node gbabp, const uint8_t ck[16], const uint8_t ik[16],
                                        const uint8_t rand[URDOS_GBA_RAND_LEN]);

/*
 * NAF derivation (TS 31.102 v19.5 clause 7.1.1.5, TS 31.103 v19 clause 7.1.1.3): Ks_ext_NAF into `ks_ext` and
 * Ks_int_NAF kept with the B-TID of EF GBABP and the NAF_ID in EF GBANL: the record with this NAF_ID, else an empty
 * one, else the last of the order (a record that holds a NAF_ID the card derived no key for going first).
 */
urdos_gba_result urdos_gba_naf(urdos_fs *fs, urdos_node adf, urdos_node gbabp, urdos_node gbanl, const uint8_t *naf_id, size_t naf_id_len,
                               const uint8_t *impi, size_t impi_len, uint8_t ks_ext[URDOS_GBA_NAF_KEY_LEN]);

/*
 * The Ks_int_NAF the card derived for a NAF_ID (the record of EF GBANL that holds it, and that record's slot of the
 * object), with the B-TID of the record: what Local Key Establishment derives Ks_local from (TS 33.110 v19 clause 4.5.2
 * step 12, "retrieves the Ks_int_NAF and B-TID associated with the received NAF_ID"). URDOS_GBA_NO_KEY when none is kept.
 */
urdos_gba_result urdos_gba_naf_key(const urdos_fs *fs, urdos_node adf, urdos_node gbanl, const uint8_t *naf_id, size_t naf_id_len,
                                   uint8_t ks_int[URDOS_GBA_NAF_KEY_LEN], uint8_t b_tid[255], size_t *b_tid_len);

/* A BER-TLV length of ISO/IEC 8825-1 in one octet or '81' and one: the octets it takes, 0 when it is neither or runs past `cap`. */
size_t urdos_gba_tlv_length(const uint8_t *at, size_t cap, size_t *value_len);

/*
 * MBMS: "the Ks_int_NAF corresponding with" a MUK ID (TS 31.102 v19.5 clause 7.1.1.6). The MUK ID is "the combination
 * of B-TID and NAF-ID (without the Ua security protocol identifier)" (TS 33.246 v19.0.0 clause 6.1), its Idi the FQDN
 * of the BM-SC; EF GBANL keeps the NAF_ID whole, "The FQDN of the NAF, concatenated with the Ua security protocol
 * identifier" (TS 33.220 v19.1 clause 3.1). The record whose NAF_ID is `fqdn` followed by one of MBMS's two identifiers
 * of Annex H.3 (page 53: (0x01,0x00,0x00,0x00,0x03) HTTP-based and (0x01,0x00,0x00,0x00,0x04) SIP-based security
 * procedures for MBMS user services), and that the card derived a key for: its Ks_int_NAF and the B-TID it holds.
 */
#define URDOS_GBA_UA_ID_LEN 5u
urdos_gba_result urdos_gba_mbms_key(const urdos_fs *fs, urdos_node adf, urdos_node gbanl, const uint8_t *fqdn, size_t fqdn_len,
                                    uint8_t ks_int[URDOS_GBA_NAF_KEY_LEN], uint8_t b_tid[255], size_t *b_tid_len);

/*
 * MUK Deletion (TS 31.102 v19.5 clause 7.1.1.10): "If a corresponding Ks_int_NAF key is present (i.e. with the same
 * NAF_ID), it shall be deleted and its corresponding record in EFGBANL shall be set to 'FF'. In case the corresponding Ks
 * key is present (i.e. with the same B-TID), it shall be deleted and the content of EFGBABP shall be set to 'FF'." The
 * NAF_ID as urdos_gba_mbms_key matches it; the Ks whose B-TID (EF GBABP's) is `b_tid`. URDOS_GBA_OK whether or not
 * either was there; URDOS_GBA_STORAGE when a write fails.
 */
urdos_gba_result urdos_gba_mbms_forget(urdos_fs *fs, urdos_node adf, urdos_node gbabp, urdos_node gbanl, const uint8_t *fqdn, size_t fqdn_len,
                                       const uint8_t *b_tid, size_t b_tid_len);

#endif
