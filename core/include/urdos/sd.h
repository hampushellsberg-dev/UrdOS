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
 * UrdOS: a profile's security domains, their key sets and its RFM instances as the store
 * holds them. The package interpreter makes them of PE-SecurityDomain and PE-RFM (TCA v3.4.1
 * clauses 8.6 and 8.8); the secured packets and remote file management read them. Each is an
 * object of the file system on the profile's MF (urdos/fs.h), its variant telling it from
 * the others of its kind; the layouts below are written octet by octet (core/src/sd.c).
 */
#ifndef URDOS_SD_H
#define URDOS_SD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/fs.h"
#include "urdos/sw.h"

#define URDOS_SD_AID_MAX 16u
/* A profile's security domains: a key set's variant holds the index in its upper four bits. */
#define URDOS_SD_MAX 16u
/*
 * The key versions of the secure channel protocols this card has (CIC v2.1 Table 4-1): SCP80 '01' to '0F', SCP03 '30'
 * to '3F', each with key identifiers '01' to '03'. Of the table's other rows SCP02 ('20' to '2F') is a protocol the
 * card does not have; SCP11 ('18' to '1F') has key records (A102: SCP11b), and so has SCP81 ('40' to '4F': the PSK TLS
 * key and its DEK, GP Amendment B v1.2 clauses 3.3.2 and 3.9); '10', '11', '12' to '17' and '50' to '6F' are reserved.
 */
#define URDOS_SD_SCP81_FIRST 0x40u
#define URDOS_SD_SCP81_LAST 0x4Fu
#define URDOS_SD_SCP80_FIRST 0x01u
#define URDOS_SD_SCP80_LAST 0x0Fu
#define URDOS_SD_SCP03_FIRST 0x30u
/* The AES key type of Table 11-16. */
#define URDOS_SD_AES_TYPE 0x88u
/*
 * "DES - mode (ECB/CBC) implicitly known (DEPRECATED)" of Table 11-16, a triple DES key
 * of 16 or 24 octets (urdos/tdea.h) and nowhere else than urdos_sd_des_key_allowed says.
 */
#define URDOS_SD_DES_TYPE 0x80u
#define URDOS_SD_SCP03_LAST 0x3Fu
/*
 * The issuer domain's DAP key set: "Key identifier '02' of Key Version number '11' in the Issuer Security
 * Domain" computes the UICC toolkit parameters DAP (TS 102 226 v19 clause 8.2.1.3.2.2.3), found by TCA v3.4
 * test cases 8.2.6.15 and 8.2.6.16, whose MNO-SD carries it. Kept as a key set of its own; no transport chooses
 * it (a secured packet's KIc and KID name versions '1' to 'F'), and the DAP it serves is the one of INSTALL.
 */
#define URDOS_SD_DAP_VERSION 0x11u
/*
 * Key identifiers '01' to '03' of a key version: KIc, KID and DEK for SCP80 (TS 102 225
 * v19 Annex A.1); Key-ENC, Key-MAC and Key-DEK, in that order, for SCP03 (Amendment D
 * v1.1.2 Table 6-1 names the keys and no identifiers; the order is UrdOS's choice).
 */
#define URDOS_SD_KEYS 3u
#define URDOS_SD_KEY_MAX 32u
#define URDOS_SD_COUNTER 5u
#define URDOS_RFM_MAX 16u
#define URDOS_RFM_TARS 4u
/* An access domain: its parameter and up to three octets of data (TS 102 226 v19 clause 8.2.1.3.2.5). */
#define URDOS_ACCESS_DOMAIN_MAX 4u

/*
 * X(first, last, name, use): GlobalPlatform Card Specification v2.4 Table 11-16 whole, 38 rows (clause 11.1.8, pages
 * 165 and 166). What a key of the type does here:
 * - used: AES ('88', the secured packets, SCP03 and the keys of CIC v2.1 Table 4-2); RSA ('A0' to 'A8',
 *   core/src/crypto_rsa.c: TCA test specification v3.4 option O_RSA_1024, GPCS clauses 11.8.2.3.6 and
 *   11.11.4.2.1); ECC public and private keys ('B0', 'B1') on a curve of Table B-2 that the card knows, named by its reference
 *   ('F0'); the PSK TLS key of SCP81 ('85': at the key versions '40' to '4F' alone, GP Amendment B v1.2 clause 3.9,
 *   core/src/sd_key.c urdos_sd_key_check);
 * - used: DES ('80') as triple DES alone, of 16 or 24 octets in a bundle SP 800-67 Rev. 2 clause 3.1 allows,
 *   at the secured packets' key versions '01' to '0F' and the DAP key set '11' (TS 102 225 v18.0.0 clauses
 *   5.1.2 and 5.1.3.1; TS 102 226 v12.0.0 clauses 8.2.1.3.2.2.3 and 8.2.1.3.2.5.3) and of 16 octets as the DAP
 *   Verification key '73' (GPCS v2.4 clauses B.1 and C.3); single DES stays refused (urdos_sd_des_key_allowed,
 *   register page UX-38);
 * - refused, with the reason in the row's name: single DES and SCP02 built on it (coverage.md X7);
 *   SM2 and SM4 (X5, a regional family); ECC curve parameters loaded into a domain ('B2' to 'B7':
 *   "the ability to load specific ECC Curve Parameters for a Security Domain remains optional",
 *   CIC v2.1 clauses 5.11.2.3.3 and 5.14.4.2); the private, historical and RFU rows.
 * A profile that brings a refused type is not installed: "If "keyType" or any other "KeyObject"
 * parameters are not supported by the eUICC, the error code "feature-not-supported" shall be returned
 * and the installation of the Profile Package shall be aborted" (TCA v3.4.1 clause 8.6.3, page 57).
 */
typedef enum {
    URDOS_KEY_TYPE_USED = 1,
    URDOS_KEY_TYPE_REFUSED
} urdos_key_type_use;

#define URDOS_GP_KEY_TYPE_TABLE(X)                                                   \
    X(0x00u, 0x7Fu, PRIVATE_USE, URDOS_KEY_TYPE_REFUSED)                             \
    X(0x80u, 0x80u, DES_TRIPLE, URDOS_KEY_TYPE_USED)                                 \
    X(0x81u, 0x81u, HISTORICAL_81, URDOS_KEY_TYPE_REFUSED)                           \
    X(0x82u, 0x82u, HISTORICAL_82, URDOS_KEY_TYPE_REFUSED)                           \
    X(0x83u, 0x83u, HISTORICAL_83, URDOS_KEY_TYPE_REFUSED)                           \
    X(0x84u, 0x84u, HISTORICAL_84, URDOS_KEY_TYPE_REFUSED)                           \
    X(0x85u, 0x85u, TLS_PSK, URDOS_KEY_TYPE_USED)                                    \
    X(0x86u, 0x87u, RFU_SYMMETRIC_86, URDOS_KEY_TYPE_REFUSED)                        \
    X(0x88u, 0x88u, AES, URDOS_KEY_TYPE_USED)                                        \
    X(0x89u, 0x89u, SM4_X5, URDOS_KEY_TYPE_REFUSED)                                  \
    X(0x8Au, 0x8Fu, RFU_SYMMETRIC_8A, URDOS_KEY_TYPE_REFUSED)                        \
    X(0x90u, 0x90u, HISTORICAL_90, URDOS_KEY_TYPE_REFUSED)                           \
    X(0x91u, 0x91u, HISTORICAL_91, URDOS_KEY_TYPE_REFUSED)                           \
    X(0x92u, 0x9Fu, RFU_SYMMETRIC_92, URDOS_KEY_TYPE_REFUSED)                        \
    X(0xA0u, 0xA0u, RSA_PUBLIC_E, URDOS_KEY_TYPE_USED)                               \
    X(0xA1u, 0xA1u, RSA_PUBLIC_N, URDOS_KEY_TYPE_USED)                               \
    X(0xA2u, 0xA2u, RSA_PRIVATE_N, URDOS_KEY_TYPE_USED)                              \
    X(0xA3u, 0xA3u, RSA_PRIVATE_D, URDOS_KEY_TYPE_USED)                              \
    X(0xA4u, 0xA4u, RSA_PRIVATE_P, URDOS_KEY_TYPE_USED)                              \
    X(0xA5u, 0xA5u, RSA_PRIVATE_Q, URDOS_KEY_TYPE_USED)                              \
    X(0xA6u, 0xA6u, RSA_PRIVATE_PQ, URDOS_KEY_TYPE_USED)                             \
    X(0xA7u, 0xA7u, RSA_PRIVATE_DP1, URDOS_KEY_TYPE_USED)                            \
    X(0xA8u, 0xA8u, RSA_PRIVATE_DQ1, URDOS_KEY_TYPE_USED)                            \
    X(0xA9u, 0xAFu, RFU_ASYMMETRIC_A9, URDOS_KEY_TYPE_REFUSED)                       \
    X(0xB0u, 0xB0u, ECC_PUBLIC, URDOS_KEY_TYPE_USED)                                 \
    X(0xB1u, 0xB1u, ECC_PRIVATE, URDOS_KEY_TYPE_USED)                                \
    X(0xB2u, 0xB2u, ECC_FIELD_P_OPTIONAL, URDOS_KEY_TYPE_REFUSED)                    \
    X(0xB3u, 0xB3u, ECC_FIELD_A_OPTIONAL, URDOS_KEY_TYPE_REFUSED)                    \
    X(0xB4u, 0xB4u, ECC_FIELD_B_OPTIONAL, URDOS_KEY_TYPE_REFUSED)                    \
    X(0xB5u, 0xB5u, ECC_FIELD_G_OPTIONAL, URDOS_KEY_TYPE_REFUSED)                    \
    X(0xB6u, 0xB6u, ECC_FIELD_N_OPTIONAL, URDOS_KEY_TYPE_REFUSED)                    \
    X(0xB7u, 0xB7u, ECC_FIELD_K_OPTIONAL, URDOS_KEY_TYPE_REFUSED)                    \
    X(0xB8u, 0xB8u, SM2_PUBLIC_X5, URDOS_KEY_TYPE_REFUSED)                           \
    X(0xB9u, 0xB9u, SM2_PRIVATE_X5, URDOS_KEY_TYPE_REFUSED)                          \
    X(0xBAu, 0xEFu, RFU_ASYMMETRIC_BA, URDOS_KEY_TYPE_REFUSED)                       \
    X(0xF0u, 0xF0u, ECC_PARAMETERS_REFERENCE, URDOS_KEY_TYPE_USED)                   \
    X(0xF1u, 0xFEu, RFU_ASYMMETRIC_F1, URDOS_KEY_TYPE_REFUSED)                       \
    X(0xFFu, 0xFFu, EXTENDED_FORMAT, URDOS_KEY_TYPE_REFUSED)

/* The key types by name (Table 11-16). */
#define URDOS_KEY_TLS_PSK 0x85u
#define URDOS_KEY_RSA_E 0xA0u
#define URDOS_KEY_RSA_N 0xA1u
#define URDOS_KEY_RSA_N_PRIVATE 0xA2u
#define URDOS_KEY_RSA_D 0xA3u
#define URDOS_KEY_RSA_P 0xA4u
#define URDOS_KEY_RSA_Q 0xA5u
#define URDOS_KEY_RSA_PQ 0xA6u
#define URDOS_KEY_RSA_DP1 0xA7u
#define URDOS_KEY_RSA_DQ1 0xA8u
#define URDOS_KEY_ECC_PUBLIC 0xB0u
#define URDOS_KEY_ECC_PRIVATE 0xB1u
#define URDOS_KEY_ECC_REFERENCE 0xF0u

/*
 * X(reference, name, known): GPCS v2.4 Table B-2 (page 247) whole, its ten curves and its three ranges; known: a
 * key on it is taken, its point (or scalar) checked by the crypto library. CIC v2.1 Table 5-2 (page 70) makes '00',
 * '03' and '04' mandatory: '00' and '03' are checked (urdos_p256_public_check and the library's brainpoolP256r1);
 * '04', brainpoolP256t1, has no arithmetic in the library and is taken with its lengths checked alone.
 * The others are curves the card has no arithmetic for, or regional (sm2p256v1, X5): refused as the key types are.
 */
typedef enum {
    URDOS_CURVE_REFUSED = 0,
    URDOS_CURVE_CHECKED,
    URDOS_CURVE_LENGTHS_ONLY
} urdos_curve_use;
#define URDOS_GP_CURVE_TABLE(X)                                  \
    X(0x00u, P256, URDOS_CURVE_CHECKED)                          \
    X(0x01u, P384, URDOS_CURVE_REFUSED)                          \
    X(0x02u, P521, URDOS_CURVE_REFUSED)                          \
    X(0x03u, BRAINPOOL_P256R1, URDOS_CURVE_CHECKED)              \
    X(0x04u, BRAINPOOL_P256T1, URDOS_CURVE_LENGTHS_ONLY)         \
    X(0x05u, BRAINPOOL_P384R1, URDOS_CURVE_REFUSED)              \
    X(0x06u, BRAINPOOL_P384T1, URDOS_CURVE_REFUSED)              \
    X(0x07u, BRAINPOOL_P512R1, URDOS_CURVE_REFUSED)              \
    X(0x08u, BRAINPOOL_P512T1, URDOS_CURVE_REFUSED)              \
    X(0x09u, SM2P256V1_X5, URDOS_CURVE_REFUSED)
/* The three ranges of the table, one octet and two: RFU, proprietary global, local; none is a curve the card knows. */
#define URDOS_GP_CURVE_RANGES(X)                                 \
    X(0x0Au, 0x3Fu, RFU)                                         \
    X(0x40u, 0x5Fu, PROPRIETARY_GLOBAL)                          \
    X(0x60u, 0x7Fu, LOCAL)                                       \
    X(0x8000u, 0xBFFFu, RFU_LONG)                                \
    X(0xC000u, 0xDFFFu, PROPRIETARY_GLOBAL_LONG)                 \
    X(0xE000u, 0xFFFFu, LOCAL_LONG)
urdos_curve_use urdos_gp_curve_use(uint16_t reference);

/*
 * X(first, last, name, data length, taken): the Access Domain Parameter of TS 102 226 v19 clause 8.2.1.3.2.5.1 whole,
 * 6 rows. Taken: the three the clause makes mandatory; any other is refused as "feature-not-supported" (the clause
 * gives an INSTALL '6A80', and a package has no INSTALL).
 */
#define URDOS_ACCESS_DOMAIN_TABLE(X)                                                 \
    X(0x00u, 0x00u, FULL_ACCESS, 0u, true)                                           \
    X(0x01u, 0x01u, APDU_ACCESS_RESERVED, 0u, false)                                 \
    X(0x02u, 0x02u, UICC_ACCESS_MECHANISM, 3u, true)                                 \
    X(0x03u, 0x7Fu, RFU, 0u, false)                                                  \
    X(0x80u, 0xFEu, PROPRIETARY, 0u, false)                                          \
    X(0xFFu, 0xFFu, NO_ACCESS, 0u, true)

/* The use of a key type by Table 11-16, and whether an access domain is one this card takes and well formed. */
urdos_key_type_use urdos_gp_key_type_use(uint8_t type);
/*
 * Whether a DES key (Table 11-16 '80') of `len` octets may be held as key `id` of key version `version`:
 * a triple DES bundle (urdos_tdea_bundle_valid) of 16 or 24 octets as KIc, KID or DEK of an SCP80 key set
 * ('01' to '0F'), as key '02' of the DAP key set '11', or of 16 octets (keying option 2, GPCS v2.4 clause
 * B.1) as the DAP Verification key of version '73'. Never at SCP03's, SCP81's or any other version.
 */
bool urdos_sd_des_key_allowed(uint8_t version, uint8_t id, const uint8_t *key, size_t len);
typedef enum {
    URDOS_ACCESS_DOMAIN_TAKEN = 0,
    URDOS_ACCESS_DOMAIN_NOT_TAKEN,   /* a parameter this card does not take */
    URDOS_ACCESS_DOMAIN_MALFORMED    /* no parameter, or data of another length than its parameter's */
} urdos_access_domain_check;
urdos_access_domain_check urdos_access_domain_check_of(const uint8_t *value, uint8_t len);

/*
 * A security domain: its AID, privileges and life cycle state (TCA v3.4.1 clause 8.7.3); the domain it is
 * associated with, by index (its extraditeSecurityDomainAID, itself for a domain extradited to itself, the
 * MNO-SD's 0 without one; GPCS v2.4 clause 7.2); and as a receiving application of secured packets the
 * Minimum Security Level and the TAR Value(s) of its UICC Toolkit Application specific parameters (TS 102
 * 226 v19 clauses 8.2.1.3.2.2.1, 8.2.1.3.2.4 and 8.2.1.3.2.7; TCA v3.4.1 clause 8.6.5: "TAR List within SD
 * install parameters"), none when it has none. The record: AID length, AID (16), privileges (3), life cycle
 * state, the associated index, the MSL's length and MSL (2), the number of TARs and the TARs (4 times 3).
 */
#define URDOS_SD_MSL_MAX 2u
#define URDOS_SD_TARS 4u
typedef struct {
    uint8_t aid_len;
    uint8_t aid[URDOS_SD_AID_MAX];
    uint8_t privileges[3];
    uint8_t life_cycle;
    uint8_t associated;
    uint8_t msl_len;
    uint8_t msl[URDOS_SD_MSL_MAX];
    uint8_t tar_count;
    uint8_t tars[URDOS_SD_TARS][3];
} urdos_sd;
#define URDOS_SD_SIZE 38u
/* Where in the record the life cycle state is: SET STATUS writes it alone. */
#define URDOS_SD_LIFE_CYCLE_AT 20u
/* PERSONALIZED of a domain (GPCS v2.4 Table 11-5). */
#define URDOS_SD_PERSONALIZED 0x0Fu

/*
 * A99: the attributes a key keeps besides its value (GPCS v2.4 clauses 11.1.9, 11.1.10 and 11.1.13, pages 167 to 170),
 * as PUT KEY's Extended Format (Table 11-69) and the CRTs of DGI '00B9' (Tables 11-92 to 11-104) give them, and as GET
 * DATA 'E1' returns them (Table 11-29b): the Key Usage Qualifier (deprecated, "may be ignored"; kept and returned by
 * nothing, since 'E1' has no tag for it), the Key Access Condition (Table 11-19; "If not explicitly provided at key
 * creation: For Secure Channel Protocol Keys ... '00'. For other keys ... '01'"), the Key Purpose (Table 11-19b) and
 * its details. A key whose attributes were never given has zeroes: access '00', the default of the key sets.
 */
#define URDOS_SD_PURPOSE_DETAILS_MAX 16u
typedef struct {
    uint8_t usage_len;
    uint8_t usage[2];
    uint8_t access;
    /* 1 when the access condition was given at loading: GET DATA 'E1' shows '96' then alone (GPCS v2.4 page 180). */
    uint8_t access_given;
    uint8_t purpose_len; /* 0 or 2 */
    uint8_t purpose[2];
    uint8_t details_len;
    uint8_t details[URDOS_SD_PURPOSE_DETAILS_MAX];
} urdos_sd_key_attributes;
#define URDOS_SD_ATTRIBUTES_SIZE (9u + URDOS_SD_PURPOSE_DETAILS_MAX)
/* Table 11-19: the access conditions a key may have; '03' to 'FE' are RFU or proprietary, 'FF' "Not available". */
#define URDOS_SD_ACCESS_ANY 0x00u
#define URDOS_SD_ACCESS_DOMAIN 0x01u
#define URDOS_SD_ACCESS_APPLICATIONS 0x02u
/* Table 11-19b: SCP03 and SCP80 as Key Purpose, and the mechanisms of the keys of CIC v2.1 Table 4-2. */
#define URDOS_SD_PURPOSE_TOKEN 0x7000u
#define URDOS_SD_PURPOSE_RECEIPT 0x7001u
#define URDOS_SD_PURPOSE_DAP 0x7003u
#define URDOS_SD_PURPOSE_CASD 0x7004u
#define URDOS_SD_PURPOSE_LFDB 0x7005u

/* A key of a key set: its type (Table 11-16), length, MAC length (an AES KID key's, TS 102 226 v19), value and attributes; type 0: none. */
typedef struct {
    uint8_t type;
    uint8_t len;
    uint8_t mac_len;
    uint8_t data[URDOS_SD_KEY_MAX];
    urdos_sd_key_attributes attr;
} urdos_sd_key;

/* The key set of one key version: its counter (TS 102 225 v19 Annex A.1) and keys '01' to '03'. */
typedef struct {
    uint8_t counter[URDOS_SD_COUNTER];
    urdos_sd_key keys[URDOS_SD_KEYS];
} urdos_sd_keyset;
#define URDOS_SD_KEY_SLOT_SIZE (3u + URDOS_SD_KEY_MAX + URDOS_SD_ATTRIBUTES_SIZE)
#define URDOS_SD_KEYSET_SIZE (URDOS_SD_COUNTER + URDOS_SD_KEYS * URDOS_SD_KEY_SLOT_SIZE)

typedef struct {
    uint8_t len;
    uint8_t value[URDOS_ACCESS_DOMAIN_MAX];
} urdos_access_domain;

/* An RFM instance (TCA v3.4.1 clause 8.8). */
typedef struct {
    uint8_t aid_len;
    uint8_t aid[URDOS_SD_AID_MAX];
    uint8_t sd; /* the index of its security domain */
    uint8_t tar_count;
    uint8_t tars[URDOS_RFM_TARS][3];
    uint8_t msl; /* the Minimum SPI1 (TS 102 226 v19 clause 8.2.1.3.2.4.2): the element's one octet */
    urdos_access_domain uicc_access;
    urdos_access_domain uicc_admin;
    uint8_t adf_aid_len; /* 0: the MF is the default selection */
    uint8_t adf_aid[URDOS_SD_AID_MAX];
    urdos_access_domain adf_access;
    urdos_access_domain adf_admin;
} urdos_rfm;
#define URDOS_RFM_SIZE (1u + URDOS_SD_AID_MAX + 1u + 1u + 3u * URDOS_RFM_TARS + 1u + 4u * (1u + URDOS_ACCESS_DOMAIN_MAX) + 1u + URDOS_SD_AID_MAX)

/*
 * The profile's MF owns them all. Create fails as the file system does; the readers say false for none. A
 * domain is made with the object of its OTA counters (urdos/ota_counter.h), two object entries and their
 * octets, or not at all: URDOS_FS_ERR_DUPLICATE_FID for an index taken, URDOS_FS_ERR_FULL for no room for both.
 */
urdos_fs_error urdos_sd_create(urdos_fs *fs, uint8_t index, const urdos_sd *sd);
bool urdos_sd_read(const urdos_fs *fs, uint8_t index, urdos_sd *sd);
/*
 * The record of a domain that is there written over whole (INSTALL [for make selectable], [for
 * extradition], [for registry update]: privileges, association; STORE DATA '4F' its AID, CIC v2.1
 * clause 5.14.3), false when there is none or the storage refused; and a domain removed with
 * everything of it the file system holds (its key sets, its key records, every part of its Data
 * Store, its install parameters, then the record), for DELETE. In the transaction that is open.
 */
bool urdos_sd_write(urdos_fs *fs, uint8_t index, const urdos_sd *sd);
urdos_fs_error urdos_sd_remove(urdos_fs *fs, uint8_t index);
urdos_fs_error urdos_rfm_remove(urdos_fs *fs, uint8_t index);
/* The index of the security domain of this AID, false for none. */
bool urdos_sd_by_aid(const urdos_fs *fs, const uint8_t *aid, uint8_t aid_len, uint8_t *index);
/*
 * A key into the key set of (security domain, key version), the set made with `counter` (or zeros, NULL) when it is
 * not there yet; URDOS_FS_ERR_DUPLICATE_FID for a key identifier the set has already.
 */
/* Whether a key version is one of SCP03's, and whether it is a key set's of this card at all. */
bool urdos_sd_scp03_version(uint8_t version);
bool urdos_sd_keyset_version(uint8_t version);
urdos_fs_error urdos_sd_key_put(urdos_fs *fs, uint8_t sd, uint8_t version, uint8_t id, const urdos_sd_key *key, const uint8_t *counter);
bool urdos_sd_keyset_read(const urdos_fs *fs, uint8_t sd, uint8_t version, urdos_sd_keyset *set);
bool urdos_sd_counter_write(urdos_fs *fs, uint8_t sd, uint8_t version, const uint8_t counter[URDOS_SD_COUNTER]);
urdos_fs_error urdos_rfm_create(urdos_fs *fs, uint8_t index, const urdos_rfm *rfm);
bool urdos_rfm_read(const urdos_fs *fs, uint8_t index, urdos_rfm *rfm);
/* The RFM instance that answers to a TAR, false for none. */
bool urdos_rfm_by_tar(const urdos_fs *fs, const uint8_t tar[3], uint8_t *index, urdos_rfm *rfm);

/* The life cycle state of a domain written, in the transaction that is open (SET STATUS). */
bool urdos_sd_life_cycle_write(urdos_fs *fs, uint8_t index, uint8_t life_cycle);

/*
 * A key set as PUT KEY changes it (core/src/sd_cmd.c), whole, in one write.
 * - present: the set's object is there and holds a key. One whose keys were all cleared (a set that PUT KEY moved to
 *   another key version, since an object keeps its variant) is no key set.
 * - write: the set of (domain, version) becomes `set`, counter and keys: the object made when it is not there, else
 *   written over. An SCP03 version takes AES keys alone; a key of type 0 is an empty slot. URDOS_FS_ERR_FULL when a new
 *   object finds no room (nothing is written then but what a compaction moved).
 * - clear: counter and keys zeroes, in place.
 * - room: whether the file system has an object entry and the content for one more key set. What the storage's owner
 *   can still give (a slice) is asked by the creation itself.
 */
bool urdos_sd_keyset_present(const urdos_fs *fs, uint8_t sd, uint8_t version);
urdos_fs_error urdos_sd_keyset_write(urdos_fs *fs, uint8_t sd, uint8_t version, const urdos_sd_keyset *set);
bool urdos_sd_keyset_clear(urdos_fs *fs, uint8_t sd, uint8_t version);
bool urdos_sd_keyset_room(const urdos_fs *fs);

/*
 * A security domain's Data Store (GPCS v2.4 clause 11.11.2.3, pages 222 and 223; CIC v2.1 clause 5.14.3,
 * page 78): the BER-TLV data objects a personalisation wrote to it, each "written to the end of the Data
 * Store, i.e. the tag, the length and the value", the length it first came with "recorded as the maximum
 * length for this data object" (a later value as long or shorter written over it, a longer one '6A80').
 * Written from the domain's sdPersoData and processData (TCA v3.4.1 clauses 8.6.4 and 8.7.3) and, by
 * STORE DATA processed by the domain itself; GET DATA returns what it holds (GPCS v2.4 clause 11.3.2.1).
 *
 * Its room (A109): what the objects take as GlobalPlatform counts them, the tag, the length as BER writes it
 * for the recorded maximum, and that many octets of value. The Issuer Security Domain's (the MNO-SD, the
 * profile's ISD) at least 250 octets ("shall reserve or shall be able to allocate at least 250 bytes of space",
 * CIC v2.1 clause 3.2.1, page 22), a supplementary domain's at least 128 (clause 3.3.4, page 32); "data objects
 * with a length up to 127 bytes" on both, read as a value of 127 octets under a two-octet tag, 130 octets of
 * room. What the card keeps besides is outside the room: each object's present length, the count, and the
 * Default Key Set's version '7F0D' names (GPCS v2.4 clause 11.11.4.3). Spread over records of the file system
 * (an object is at most 255 octets, urdos/fs.h): variant the part times 16 plus the domain's index.
 */
#define URDOS_SD_STORE_ROOM_ISD 256u
#define URDOS_SD_STORE_ROOM_SSD 136u
/* The longest value an object can have: the ISD's room less a two-octet tag and a two-octet length ('81 xx'). */
#define URDOS_SD_STORE_VALUE_MAX 252u
/* The record: count, Default Key Set version, used room (2), the present lengths (one octet per object), the room. */
#define URDOS_SD_STORE_HEAD 4u
#define URDOS_SD_STORE_OBJECTS(room) ((room) / 2u)
#define URDOS_SD_STORE_SIZE(room) (URDOS_SD_STORE_HEAD + URDOS_SD_STORE_OBJECTS(room) + (room))
#define URDOS_SD_STORE_PART 200u
#define URDOS_SD_STORE_PARTS(room) ((URDOS_SD_STORE_SIZE(room) + URDOS_SD_STORE_PART - 1u) / URDOS_SD_STORE_PART)
#define URDOS_SD_STORE_MAX URDOS_SD_STORE_SIZE(URDOS_SD_STORE_ROOM_ISD)

typedef enum {
    URDOS_SD_STORE_OK = 0,
    URDOS_SD_STORE_MALFORMED,     /* a DGI or TLV that does not read, or runs past its data */
    URDOS_SD_STORE_REFUSED,       /* an object the domain makes itself (clause 11.11.2.3's list, CIC 5.14.3's, this card's own) */
    URDOS_SD_STORE_NOT_SUPPORTED, /* an object of a feature this card does not have */
    URDOS_SD_STORE_FULL,          /* no room left ('6A84') */
    URDOS_SD_STORE_STORAGE,       /* the file system failed */
    URDOS_SD_STORE_TOO_LONG       /* a value longer than its object's recorded maximum ('6A80', CIC v2.1 page 78) */
} urdos_sd_store_result;

/* The room of a domain's store: the ISD's for index 0 of a profile (the MNO-SD), a supplementary domain's for any other. */
uint16_t urdos_sd_store_room(uint8_t domain);

/* A domain's store in RAM, as read, changed and written whole by the commands that write it (one transaction). */
typedef struct {
    uint8_t domain;
    uint16_t room;
    bool changed;
    uint8_t raw[URDOS_SD_STORE_MAX];
} urdos_sd_store;
bool urdos_sd_store_load(const urdos_fs *fs, uint8_t domain, urdos_sd_store *store);
urdos_sd_store_result urdos_sd_store_save(urdos_fs *fs, const urdos_sd_store *store);
/* One object into the store in RAM: written over its own room, or put at its end; a tag the domain makes itself refused. */
urdos_sd_store_result urdos_sd_store_put(urdos_sd_store *store, uint16_t tag, const uint8_t *value, size_t len);
/* The same with no refusal of the domain's own tags: '00CF' writes 'CF' (CIC v2.1 clause 5.14.3). */
urdos_sd_store_result urdos_sd_store_put_own(urdos_sd_store *store, uint16_t tag, const uint8_t *value, size_t len);
/*
 * An object of the domain's own put with `reserve` octets of room recorded as its maximum when it is new (the
 * Token Identifier Deny List grows: GPCS v2.4 clause 11.11.5), and the value of an object of the store in RAM.
 */
urdos_sd_store_result urdos_sd_store_put_room(urdos_sd_store *store, uint16_t tag, const uint8_t *value, size_t len, size_t reserve);
bool urdos_sd_store_value(const urdos_sd_store *store, uint16_t tag, uint8_t *out, size_t max, size_t *len);
/* The BER-TLV objects of a run into the store in RAM, all or none (DGI '0070' and the TLV format of STORE DATA). */
urdos_sd_store_result urdos_sd_store_put_tlvs(urdos_sd_store *store, const uint8_t *data, size_t len, bool issuer);
/* The Default Key Set version '7F0D' set (0: none set, the lowest complete SCP03 set is the default). */
uint8_t urdos_sd_store_default_kvn(const urdos_sd_store *store);
void urdos_sd_store_set_default_kvn(urdos_sd_store *store, uint8_t kvn);

/* The objects of a run of BER-TLV data, all of them or none (clause 11.11.2.3: "unsuccessful completion indicates that no data has been modified"). */
urdos_sd_store_result urdos_sd_store_tlvs(urdos_fs *fs, uint8_t domain, const uint8_t *data, size_t len);
/*
 * A run of DGIs as one STORE DATA of one block in DGI format to the domain, in clear (core/src/sd_perso.c): what the image
 * tool's provisioning writes (ports/host/provision.c). A value longer than its object's maximum is URDOS_SD_STORE_FULL here.
 */
urdos_sd_store_result urdos_sd_store_dgis(urdos_fs *fs, uint8_t domain, const uint8_t *data, size_t len);
/* The value of an object the store holds: true and its length, or false. */
bool urdos_sd_store_get(const urdos_fs *fs, uint8_t domain, uint16_t tag, uint8_t *out, size_t max, size_t *len);
/* The Default Key Set version '7F0D' named for the domain, 0 for none (core/src/domain.c takes it for INITIALIZE UPDATE P1 '00'). */
uint8_t urdos_sd_default_kvn(const urdos_fs *fs, uint8_t domain);

/*
 * ---- A23, A98, A99: the keys that are no key set's ----
 *
 * The key sets above hold the AES keys of the secure channels (SCP80 '01' to '0F', the DAP set '11', SCP03 '30' to
 * '3F'). Every other key a domain holds is a key record: the keys of CIC v2.1 Table 4-2 (page 38: '70' Token
 * Verification, '71' Receipt Generation, '73' DAP Verification, '75' Ciphered Load File Data Block; '72' and '76' to
 * '7F' "Reserved for other configurations", taken too: UICC Configuration v2.0 page 29, "A specific card
 * implementation is not required to reject (but may do so) the loading of keys that are not defined in Chapter 4"),
 * AES, RSA or ECC, of one or several components (Table 11-16), with their attributes. '74' (CASD and Confidential Setup,
 * Amendment A, row A101) and the protocols the card does not have are refused. One record per (domain, version,
 * identifier), spread over objects of the file system of their own kind (urdos/fs.h URDOS_OBJECT_SD_KEY), each with
 * the domain, version, identifier, its place and the count of places before its share of the record.
 */
#define URDOS_SD_RECORD_FIRST 0x70u
#define URDOS_SD_RECORD_LAST 0x7Fu
#define URDOS_SD_RECORD_CASD 0x74u
/* A102: SCP11's key versions (CIC v2.1 Table 4-1), whose keys (GP Amendment F v1.2 clause 5.1) are records. */
#define URDOS_SD_SCP11_FIRST 0x18u
#define URDOS_SD_SCP11_LAST 0x1Fu
#define URDOS_SD_COMPONENTS_MAX 5u
/* The longest component: an RSA modulus or private exponent of 2048 bits (CIC v2.1 Table 4-2: "a 2048-bit RSA public key"). */
#define URDOS_SD_COMPONENT_MAX 256u
#define URDOS_SD_RSA_MIN 128u
#define URDOS_SD_VALUES_MAX 660u
typedef struct {
    uint8_t type;
    uint16_t len;
    uint16_t at; /* where its value begins in `values`; for 'F0' the reference is the value */
} urdos_sd_component;
typedef struct {
    uint8_t version;
    uint8_t id;
    urdos_sd_key_attributes attr;
    uint8_t count;
    urdos_sd_component c[URDOS_SD_COMPONENTS_MAX];
    uint16_t values_len;
    uint8_t values[URDOS_SD_VALUES_MAX];
} urdos_sd_record;
/* Whether a key version is one of the records' (Table 4-2 and the other configurations' versions, '74' aside). */
bool urdos_sd_record_version(uint8_t version);
/* The record of (domain, version, identifier): true and the record, or false for none. */
bool urdos_sd_record_read(const urdos_fs *fs, uint8_t domain, uint8_t version, uint8_t id, urdos_sd_record *record);
/*
 * The record written: over the record of the same (domain, version, identifier) when there is one and of the same
 * size (a replacement keeps type and length, GPCS v2.4 clause 11.8.2.3.3), else made new (URDOS_FS_ERR_FULL when it
 * finds no room; URDOS_FS_ERR_PARAMETER for one of another size where one is).
 */
urdos_fs_error urdos_sd_record_write(urdos_fs *fs, uint8_t domain, const urdos_sd_record *record);
/* A record moved to another version (PUT KEY with P1 a version and a new one in the data field): its objects relabelled in place. */
bool urdos_sd_record_move(urdos_fs *fs, uint8_t domain, uint8_t version, uint8_t id, uint8_t new_version);
/* Whether a domain holds a record of a version (any identifier). */
bool urdos_sd_record_any(const urdos_fs *fs, uint8_t domain, uint8_t version);
/* The records of a domain one at a time, by (version, identifier) ascending after (*version, *id): false at the end. */
bool urdos_sd_record_next(const urdos_fs *fs, uint8_t domain, uint8_t *version, uint8_t *id);
/* Whether the file system has `entries` object entries free and `octets` of room for their content. */
bool urdos_sd_objects_room(const urdos_fs *fs, uint8_t entries, uint32_t octets);
/* Whether the file system has the objects and the room a record of `values_len` octets of values needs. */
bool urdos_sd_record_room(const urdos_fs *fs, uint16_t values_len);
/* The object entries a record of `values_len` octets of values (at most URDOS_SD_VALUES_MAX) takes. */
uint8_t urdos_sd_record_places(uint16_t values_len);
/* A key record removed whole (DELETE [key]); URDOS_FS_ERR_PARAMETER when there is none. */
urdos_fs_error urdos_sd_record_delete(urdos_fs *fs, uint8_t domain, uint8_t version, uint8_t id);

/* Whether an access condition lets the key serve here (CIC v2.1 clause 5.14.4.1): its holder selected or targeted, or an application associated with it. */
bool urdos_sd_key_access_allows(uint8_t access, bool holder_targeted, bool associated_targeted);
/*
 * A key record the domain itself uses (its DAP, Token, Receipt or Ciphered Load File Data
 * Block key, CIC v2.1 Table 4-2): read, and false as for none when its Key Access keeps it
 * from its holder ('02', the associated applications alone; 'FF' and the RFU values, nobody).
 */
bool urdos_sd_record_for_holder(const urdos_fs *fs, uint8_t domain, uint8_t version, uint8_t id, urdos_sd_record *record);

/*
 * A key record of a profile's KeyObject (TCA v3.4.1 clause 8.6.3) written by the image tool's provisioning
 * (ports/host/provision.c, the 'key' line of a record's version), under the rules the card's own installer applies to
 * the same KeyObject (core/src/pkg_sd.c record_ends): the access always given (keyAccess "DEFAULT '00'"), at SCP81's
 * versions the default access and no usage (clause 8.6.3: "shall be ignored by the eUICC when the KeyObject
 * transports such keys"); a version that is no record's or a key identifier outside '01' to '7F' (CIC v2.1 Table 4-1)
 * '6A88'; the components (urdos_sd_key_check) and attributes (urdos_sd_key_attributes_check) as PUT KEY checks them;
 * kept as a new key (a key there already '6A80'). URDOS_SW_OK or the status word that refused it; in the open transaction.
 */
urdos_sw urdos_sd_record_profile(urdos_fs *fs, uint8_t domain, urdos_sd_record *record);

#endif
