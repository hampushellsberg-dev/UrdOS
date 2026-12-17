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
 * UrdOS: the Controlling Authority Security Domain and the confidential setup of a
 * domain's secure channel keys (row A101; GP Amendment A v1.2, "Amd A"). core/src/casd.c.
 *
 * One CASD on the card, a domain of the platform's file system made with the image (row CASDA-01: Amd A clause 3.1, "The
 * installation of a CASD instance shall fail if attempted when the card is in the SECURED life cycle state", and this
 * card is always SECURED), associated with the ISD-A ("The CASD Executable Load File is associated with the Issuer
 * Security Domain"). Its keys are key records of version '74' (clause 3.3.2), its certificate store the record of KID
 * '7F' of that version (a value of the proprietary range '70' to '7F', clause 3.3.2), written by the image's STORE DATA
 * alone: the CASD answers SELECT and GET DATA and nothing else (clause 3.1, "procedures preserving the confidentiality of
 * such credentials with respect to the Card Issuer").
 *
 * Scenarios (clause 3.2): #2.B (Push Model without AP certificate) with RSA of 2048 bits or more (TS 102 226 v19 clause
 * 10.3: "RSA key sizes less than 2048 bits shall not be used"), #3 (ECKA, One-Pass Diffie-Hellman) and #4 (ECKA, Full
 * Unified Model, INITIALIZE SECURITY) on P-256 and brainpoolP256r1. Not built: #1 symmetric (Triple DES, X7), #1
 * asymmetric and #2.A (ISO/IEC 9796-2 certificates with message recovery, X9), the curves of 384 bits and more (the
 * card's arithmetic), the Authority and AuthoritySignature interfaces of chapters 4 and 5 (the runtime's global services).
 */
#ifndef URDOS_CASD_H
#define URDOS_CASD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "internal.h"
#include "urdos/crypto.h"
#include "urdos/sd.h"

/* Amd A clause 3.1: the Application AID of the CASD (its Executable Module's is the same). */
#define URDOS_CASD_AID_LEN 12u
#define URDOS_CASD_AID { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x53u, 0x50u, 0x43u, 0x41u, 0x53u, 0x44u, 0x00u }

/* Amd A clauses 3.3.2, 3.3.3 and 5.2.2: the key identities of the CASD, all of Key Version Number '74'. */
#define URDOS_CASD_KVN 0x74u
#define URDOS_CASD_KID_CA_AUT 0x01u       /* PK.CA.AUT, Key Usage '82' (#1 asymmetric, #2.A: X9) */
#define URDOS_CASD_KID_AUT 0x02u          /* SK.CASD.AUT or KS.CASD.AUT, Key Usage '42' (#1: X7, X9) */
#define URDOS_CASD_KID_CT 0x03u           /* SK.CASD.CT or KS.CASD.CT, Key Usage '48' (#2.B: SK.CASD.CT) */
#define URDOS_CASD_KID_ECKA 0x04u         /* SK.CASD.ECKA, Key Usage '00 80' (#3, #4) */
#define URDOS_CASD_KID_CA_ECDSA 0x05u     /* PK.CA.ECDSA, Key Usage '82' (#4) */
#define URDOS_CASD_KID_SIGN 0x10u         /* SK.CASD-SIGN.AUT, Key Usage '42' (the signature service of chapter 5) */
#define URDOS_CASD_KID_PROPRIETARY 0x70u  /* '70' to '7F': "reserved for proprietary usage" */
#define URDOS_CASD_KID_STORE 0x7Fu        /* the CASD certificate store (DGI '7F21'), this card's use of the range */

/* Amd A Table 3-17 '90' byte 1, the Scenario identifier, whole: '06' to '2F' reserved, '30' and up RFU or proprietary. */
#define URDOS_CASD_SCENARIO_TABLE(X)                     \
    X(0x01u, PULL, false)              /* X7, X9 */      \
    X(0x02u, PUSH_AP_CERTIFICATE, false) /* X9 */        \
    X(0x03u, KEY_AGREEMENT, true)                        \
    X(0x04u, PUSH, true)                                 \
    X(0x05u, KEY_AGREEMENT_NO_CHANNEL, true)
#define URDOS_CASD_SCENARIO_COUNT 5u
bool urdos_casd_scenario_built(uint8_t scenario);

/* Amd A Table 3-19, the Scenario parameters of #3 and #4 (byte 2 of '90'): b1, b2, b3; b4 "Reserved for use by GSMA". */
#define URDOS_CASD_KEEP_KEYS 0x01u
#define URDOS_CASD_WITH_DR 0x02u
#define URDOS_CASD_WITH_IDS 0x04u
#define URDOS_CASD_GSMA 0x08u
#define URDOS_CASD_PARAMETERS_RFU 0xF0u

/* Amd A Tables 3-2 and 3-3: the CASD Capability Information, two octets, the bits this card can set. */
#define URDOS_CASD_B1_SCENARIO3_ECC256 0x08u
#define URDOS_CASD_B2_SCENARIO2B_RSA_LONG 0x08u
#define URDOS_CASD_B2_SCENARIO4_ECC256 0x10u

#define URDOS_CASD_KAT_MAX 127u
#define URDOS_CASD_HOST_ID_MAX 64u

/* The CASD of the card: its index on the platform's file system. False when the card has no platform or no CASD. */
bool urdos_casd_find(const urdos_card *card, uint8_t *index);
/* Whether (`platform`, `domain`) is the CASD. */
bool urdos_casd_is(const urdos_card *card, bool platform, uint8_t domain);
/*
 * An RSA private key of the CASD in CRT form (KVN '74', `kid`), its parts
 * pointing into `r`; false for none or another form. The caller wipes `r`.
 */
bool urdos_casd_rsa_private(const urdos_fs *fs, uint8_t index, uint8_t kid, urdos_sd_record *r, urdos_rsa_crt_key *key);
/* Whether `aid` is the CASD's AID. */
bool urdos_casd_aid(const uint8_t *aid, uint8_t aid_len);

/*
 * The CASD made at `index` of the platform's file system `fs` (the image's work, CASDA-01): privileges Security Domain,
 * PERSONALIZED, associated with the domain at `associated` (the ISD-A). Its keys and store follow with STORE DATA
 * (urdos_sd_store_dgis), which takes KVN '74' and DGI '7F21' at the CASD alone.
 */
urdos_fs_error urdos_casd_make(urdos_fs *fs, uint8_t index, uint8_t associated);

/* Whether STORE DATA may give the CASD a key of (KVN '74', `kid`): the identities above and the proprietary range. */
bool urdos_casd_kid(uint8_t kid);

/*
 * The CASD Capability Information (Amd A Tables 3-1 to 3-3) from the keys the CASD holds, the scenarios this card has
 * built: B1 b4 #3 with SK.CASD.ECKA of 256 bits, B2 b4 #2.B with SK.CASD.CT an RSA key above 1024 bits, B2 b5 #4 with
 * SK.CASD.ECKA and PK.CA.ECDSA.
 */
void urdos_casd_capability(const urdos_fs *fs, uint8_t index, uint8_t out[2]);

/* DGI '7F21' (Amd A clause 3.3.2): one or more '7F21' certificates, the store replaced whole. '6A80' for another value. */
urdos_sw urdos_casd_store_certificates(urdos_fs *fs, uint8_t index, const uint8_t *value, size_t len);
/* The store as it was given ('6A88' for none). */
urdos_sw urdos_casd_certificates(const urdos_fs *fs, uint8_t index, uint8_t *out, size_t room, size_t *out_len);

/*
 * GET DATA 'BF30', Forwarded CASD Data (Amd A clause 3.3.4) at any domain: '5C 01 66' or '5C 02 7F21' and nothing else
 * ('6A80'), '6A88' without a CASD or the data; the object, in 'BF30' when `wrapped` (a GlobalPlatform class).
 */
urdos_sw urdos_casd_forwarded(const urdos_card *card, const uint8_t *data, size_t len, bool wrapped, uint8_t *out, size_t room,
                              size_t *out_len);

/* ---- the APSD's side (Amd A clause 3.5) ---- */

/* One key of the KAT: Table 3-17 gives all of them alike, Table 3-18 one 'B9' each. */
typedef struct {
    uint8_t qualifier;
    uint8_t type;
    uint8_t len;
    bool access_given;
    uint8_t access;
} urdos_casd_key;

/* DGI '00A6' (Tables 3-16 to 3-19) as read, and the 'A6' whole as it came (the receipt is over it, Tables 3-32, 3-36). */
typedef struct {
    uint8_t crt[2u + URDOS_CASD_KAT_MAX];
    uint8_t crt_len;
    uint8_t scenario;
    uint8_t parameters;
    bool by_b9; /* Table 3-18 */
    uint8_t version;
    uint8_t first_id;
    uint8_t count;
    urdos_casd_key key[URDOS_SD_KEYS];
    uint8_t counter[URDOS_SD_COUNTER];
    uint8_t counter_len;
    uint8_t host_id[URDOS_CASD_HOST_ID_MAX];
    uint8_t host_id_len;
    bool host_id_given;
} urdos_casd_kat;

/*
 * The 'A6' TLV whole (`data`, `len`) of DGI '00A6' or of CERT.AP.ECKA's '73': read and held to Tables 3-17 to 3-19 and
 * to this card's key sets ('6A80' for what does not hold: "If the specified key information ... or the number of keys is
 * not consistent with the intended Secure Channel Protocol, an error should be returned").
 */
urdos_sw urdos_casd_kat_read(const uint8_t *data, size_t len, urdos_casd_kat *kat);

/* Where the APSD's work writes and what it answers. */
typedef struct {
    urdos_card *card;
    urdos_fs *fs;
    uint8_t domain;
    bool platform;
    /* The key set of the session STORE DATA came in (scenario #2.B replaces it): its domain and version; 0 for none. */
    uint8_t session_key_domain;
    uint8_t session_key_version;
    uint8_t *out;
    size_t room;
    size_t out_len;
} urdos_casd_target;

/* Scenario #3 (Amd A clause 3.5.4): ePK.AP.ECKA of DGI '7F49'; the keys made and kept, '85' DR and '86' the receipt out. */
urdos_sw urdos_casd_key_agreement(urdos_casd_target *t, const urdos_casd_kat *kat, const uint8_t *epk, size_t epk_len);

/*
 * Scenario #2.B (Amd A clause 3.5.3): DGI '8010' deciphered by the CASD with SK.CASD.CT (RSAES-OAEP of GPCS v2.4 B.3.2.2,
 * a key above 1024 bits: TS 102 226 v19 clause 10.3), its plain text the three keys of Table 3-23, kept with the KAT's
 * attributes; "the temporary Secure Channel keys are replaced by the received keys": the session's key set of the domain,
 * when it is another version, deleted.
 */
urdos_sw urdos_casd_push(urdos_casd_target *t, const urdos_casd_kat *kat, const uint8_t *ciphered, size_t len);

/*
 * INITIALIZE SECURITY '80 2E' (Amd A clause 6.1, scenario #4 of clause 3.5.5) at the selected domain: CERT.AP.ECKA and
 * ePK.AP.ECKA, over several commands by P1 b8; answered '7F49' ePK.SD.ECKA and '86' the receipt (Table 3-37).
 */
#define URDOS_CASD_INS_INITIALIZE_SECURITY 0x2Eu
urdos_sw urdos_cmd_initialize_security(urdos_card *card, const urdos_command *cmd, urdos_response *resp);

/*
 * After an EXTERNAL AUTHENTICATE that opened a session on `channel`: the key set scenario #4 made, when it is the
 * session's, is confirmed and the mechanism disabled ("the first time a Secure Channel session is successfully
 * established between the AP and the APSD using the derived keys", clause 3.2.4).
 */
void urdos_casd_confirm(urdos_card *card, uint8_t channel);

#endif
