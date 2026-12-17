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
 * UrdOS: Secure Channel Protocol '11', the card's side of the key establishment (A102). GlobalPlatform Card
 * Specification v2.3 Amendment F v1.2 ("Amd F" below): the request of MUTUAL and INTERNAL AUTHENTICATE
 * (Tables 6-17 and 6-23), the shared secret's KeyData by the X9.63 key derivation with SHA-256 (clause
 * 3.1.2, TR-03111 v2.1 clause 4.3.3) over the SharedInfo of clause 6.5.2.3, its assignment to the receipt
 * key and the session keys (Table 6-18), the receipt (Table 6-19), and the session that follows: Amendment
 * D's secure messaging (clause 4.4) with the receipt as the first MAC chaining value (clause 5.3.2), held
 * in an urdos_scp03 so that core/src/scp03.c checks and protects every later command as it does for SCP03.
 *
 * A library over buffers, as urdos/scp03.h: the ECKA (the shared secrets) is the caller's (urdos/rsp_pki.h
 * urdos_rsp_ecka), and so are the keys, the certificates and the card.
 */
#ifndef URDOS_SCP11_H
#define URDOS_SCP11_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/scp03.h"
#include "urdos/sw.h"

/* Amd F clause 6.1.1: the SCP identifier, and Table 6-2's parameters. */
#define URDOS_SCP11_IDENTIFIER 0x11u
#define URDOS_SCP11_VARIANT_MASK 0x03u
#define URDOS_SCP11_VARIANT_B 0x00u
#define URDOS_SCP11_VARIANT_A 0x01u
#define URDOS_SCP11_VARIANT_C 0x03u
#define URDOS_SCP11_WITH_IDS 0x04u

/* Table 6-17: the key usage qualifiers (GPCS v2.4 Table 11-17); '1C' and '74' are SCP11c's alone. */
#define URDOS_SCP11_QUALIFIER_MAC 0x34u
#define URDOS_SCP11_QUALIFIER_ENC 0x3Cu
#define URDOS_SCP11_QUALIFIER_C_DEC 0x1Cu
#define URDOS_SCP11_QUALIFIER_C_DEC_RMAC 0x74u

/* Amd F clause 5.1: the Key Identifiers. */
#define URDOS_SCP11_KID_CA_KLOC 0x10u
#define URDOS_SCP11_KID_SD_A 0x11u
#define URDOS_SCP11_KID_DEK_A 0x12u
#define URDOS_SCP11_KID_SD_B 0x13u
#define URDOS_SCP11_KID_DEK_B 0x14u
#define URDOS_SCP11_KID_SD_C 0x15u
#define URDOS_SCP11_KID_DEK_C 0x16u
/* CIC v2.1 Table 4-1 (page 37): "'18' to '1F' ... Reserved for SCP11". */
#define URDOS_SCP11_KVN_FIRST 0x18u
#define URDOS_SCP11_KVN_LAST 0x1Fu

/* Clause 5.1: an uncompressed point of a 256-bit curve ('04' X Y); the shared secrets are x coordinates. */
#define URDOS_SCP11_POINT 65u
#define URDOS_SCP11_SECRET 32u
/* Table 6-24: the receipt, a full AES CMAC. */
#define URDOS_SCP11_RECEIPT 16u
#define URDOS_SCP11_HOST_ID_MAX 64u
/* The value of 'BF20' (Amd F Table B-2) a card keeps for an SCP11c session; a longer one is '6A80'. */
#define URDOS_SCP11_AUTHORIZATIONS_MAX 128u

/* A MUTUAL or INTERNAL AUTHENTICATE's data field as read: the 'A6' template whole and what is in it, and ePK.OCE.ECKA. */
typedef struct {
    const uint8_t *crt;      /* the 'A6' TLV as received (Table 6-19 takes it whole) */
    size_t crt_len;
    uint8_t parameters;      /* '90' byte 2 */
    uint8_t qualifier;       /* '95' */
    uint8_t key_type;        /* '80' */
    uint8_t key_len;         /* '81' */
    const uint8_t *host_id;  /* '84', NULL when absent */
    size_t host_id_len;
    const uint8_t *epk_oce;  /* the value of '5F49' */
    size_t epk_oce_len;
} urdos_scp11_request;

/*
 * The data field of Table 6-17 or 6-23: 'A6' with '90' (2 octets, the identifier '11'), '95', '80', '81' and an optional
 * '84', then '5F49'; nothing else. `variant` the one the command is for (Table 6-2's b2 b1), `qualifiers` a mask of the
 * qualifiers the command takes (bit 0 '34', bit 1 '3C', bit 2 '1C', bit 3 '74'). '6A80' ("Incorrect values in command
 * data", Tables 6-21 and 6-25) for anything else: another identifier or variant, an RFU bit of the parameters, a
 * qualifier not taken, a key type other than AES ('88'), a key length other than 16, 24 or 32, '84' present without b3
 * or absent with it (clause 6.5.2.3: "an error shall be returned"), a point that is not '04' and 64 octets.
 */
#define URDOS_SCP11_TAKES_MAC 0x01u
#define URDOS_SCP11_TAKES_ENC 0x02u
#define URDOS_SCP11_TAKES_C_DEC 0x04u
#define URDOS_SCP11_TAKES_C_DEC_RMAC 0x08u
urdos_sw urdos_scp11_request_read(const uint8_t *data, size_t len, uint8_t variant, uint8_t qualifiers, urdos_scp11_request *r);

/*
 * The session from the shared secret ShS (`shs`, ShSee || ShSes for SCP11b, ShSee || ShSss for SCP11a, ShSes || ShSss for
 * SCP11c): KeyData over SharedInfo (the qualifier, the key type and length, and with b3 HostID-LV, then `id1` and `id2`
 * with their lengths: SIN and SDIN for SCP11a and b, the Card Group ID alone for SCP11c with `id2` NULL), assigned by
 * Table 6-18; the receipt over the 'A6' TLV, '5F49' with ePK.OCE.ECKA and '5F49' with `card_point` (ePK.SD.ECKA, or
 * PK.SD.ECKA for SCP11c), into `receipt`; `channel` open on the session keys, its MAC chaining value the receipt, its
 * counter at 0, its level C-MAC and R-MAC, with C-DECRYPTION and R-ENCRYPTION for '3C' (clause 4.7), C-DECRYPTION
 * without R-MAC for '1C', and AUTHENTICATED or not as `authenticated` says (SCP11b's is not: clause 4.7, "C_MAC and R_MAC
 * after a successful processing of an INTERNAL AUTHENTICATE command"). `s_dek`: S-DEK (KeyData 4L+1 to 5L), written when
 * not NULL. The receipt key and KeyData are wiped. False when an argument is out of its range or the library fails.
 */
bool urdos_scp11_open(urdos_scp03 *channel, const uint8_t *shs, size_t shs_len, const urdos_scp11_request *r, const uint8_t *id1, size_t id1_len,
                      const uint8_t *id2, size_t id2_len, const uint8_t *card_point, size_t card_point_len, bool authenticated,
                      uint8_t receipt[URDOS_SCP11_RECEIPT], uint8_t *s_dek);

#endif
