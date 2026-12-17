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
 * UrdOS: the subscription concealed identifier (SUCI) of a USIM, for a SUPI that is an IMSI and
 * for one in the form of a NAI. What goes into it and how it is laid out: 3GPP TS 23.003 v19.7
 * clauses 2.2B, 28.7.3, 28.15.5 and 28.16.5, TS 24.501 v19.7 Figures 9.11.3.4.3 and 9.11.3.4.4
 * with their table, TS 31.102 v19.5 clauses 4.4.11.8, 4.4.11.10, 4.4.11.11 and 7.5, IETF RFC 7542
 * clause 2.2, TCA Profile Package v3.4.1 clause 12.2 and Annex E. These are the parts that need no file system and no
 * key: finding the card's files and drawing the ephemeral key is the command's
 * (core/src/cmd_identity.c).
 */
#ifndef URDOS_SUCI_H
#define URDOS_SUCI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/features.h"

/*
 * X(P2, name, in this build): the identity contexts of GET IDENTITY, whole (TS 31.102 v19.5
 * Table 7.5.2-1; "All other codings are RFU"). tests/test_suci.c has its own copy.
 */
#define URDOS_IDENTITY_CONTEXT_TABLE(X) \
    X(0x01u, SUCI, true)                \
    X(0x02u, SUCI_NSWO, true)

/*
 * The identity context of a P2: b7 to b1. Table 7.5.2-1 writes b8 '-', and TS 102 221 v18.4 Table 11.34b (page 137)
 * gives b8 its generic meaning ("0 Global reference data", "1 Specific reference data"): both name the same context.
 */
#define URDOS_IDENTITY_CONTEXT_OF(p2) ((uint8_t)((p2) & 0x7Fu))

#define URDOS_IDENTITY_SUCI 0x01u
#define URDOS_IDENTITY_SUCI_NSWO 0x02u

/* Whether P2 names an identity context at all, and whether this build has it. */
bool urdos_identity_context_known(uint8_t p2);
bool urdos_identity_context_built(uint8_t p2);

/*
 * X(byte 1 of the SUCI value, name, in this build): the SUPI formats a SUCI is returned for,
 * whole (TS 31.102 v19.5 clause 7.5.2.1: the value of "octet 4" of the 5GS mobile identity).
 * The three in the form of a NAI belong to a USIM with service 130.
 */
#define URDOS_SUCI_SUPI_FORMAT_TABLE(X)      \
    X(0x01u, IMSI, true)                     \
    X(0x11u, NETWORK_SPECIFIC, true)         \
    X(0x21u, GLOBAL_CABLE, true)             \
    X(0x31u, GLOBAL_LINE, true)

#define URDOS_SUCI_FORMAT_IMSI 0x01u

bool urdos_suci_supi_format_built(uint8_t first_byte);

/*
 * X(tag in EF.SUPI_NAI, type in the NAI, byte 1 of the SUCI value, name): the SUPIs in the form of
 * a NAI, whole. Three numberings of the same three things: the tag of TS 31.102 v19.5 clause
 * 4.4.11.10, the SUPI type the NAI writes as "type<t>" (TS 23.003 v19.7 clause 2.2B), and octet 4
 * of the 5GS mobile identity (TS 31.102 v19.5 clause 7.5.2.1).
 */
#define URDOS_SUPI_NAI_TABLE(X)               \
    X(0x80u, 1u, 0x11u, NETWORK_SPECIFIC)     \
    X(0x81u, 2u, 0x31u, GLOBAL_LINE)          \
    X(0x82u, 3u, 0x21u, GLOBAL_CABLE)

#define URDOS_SUPI_TYPE_NETWORK_SPECIFIC 1u

/* The type and byte 1 for a tag of EF.SUPI_NAI; false for a tag that is none of the three. */
bool urdos_supi_nai_kind(uint8_t tag, uint8_t *type, uint8_t *first_byte);

/* RFC 7542 clause 2.3: "Devices SHOULD support an NAI length of 253 octets". */
#define URDOS_SUPI_NAI_MAX 253u
/* The longest SUCI NAI a response holds: 256 octets less the tag 'A1', a length of two octets and byte 1. */
#define URDOS_SUCI_NAI_MAX 252u

/*
 * Whether `nai` is username@realm by the grammar of IETF RFC 7542 clause 2.2: a username of
 * strings of utf8-atext joined by dots, one "@", a realm of two labels or more, each of
 * letters, digits and characters beyond ASCII with hyphens only inside; a character beyond ASCII
 * is a whole UTF-8 sequence of RFC 3629 clause 4. `at` is the place of the "@". A NAI without a
 * username or without a realm is no SUPI (TS 23.003 v19.7 clause 28.7.2: "username@realm").
 */
bool urdos_nai_split(const uint8_t *nai, size_t len, size_t *at);

/* The parts of a SUCI in the form of a NAI. */
typedef struct {
    uint8_t type;                /* 1, 2 or 3 (URDOS_SUPI_NAI_TABLE) */
    const char *routing;         /* the Routing Indicator's digits */
    uint8_t scheme;              /* the Protection Scheme Identifier */
    uint8_t key_id;              /* the Home Network Public Key Identifier */
    const uint8_t *username;     /* the null scheme's output */
    size_t username_len;
    const uint8_t *eph_public;   /* profiles A and B: the scheme output's three parts */
    size_t eph_public_len;
    const uint8_t *cipher;
    size_t cipher_len;
    const uint8_t *mac;
    size_t mac_len;
    const uint8_t *realm;
    size_t realm_len;
} urdos_suci_nai_parts;

/*
 * The SUCI as a NAI (TS 23.003 v19.7 clause 28.7.3): "type<t>.rid<routing indicator>.schid<scheme>."
 * then "userid<username>" for the null scheme, or for a scheme of Annex C of TS 33.501
 * "hnkey<key id>.ecckey<..>.cip<..>.mac<..>" in upper-case hexadecimal digits, as Annex C.4.3.2
 * of TS 33.501 v19.7 writes them; then "@" and the realm. Its length; 0 when it does not fit `cap`.
 */
size_t urdos_suci_nai(const urdos_suci_nai_parts *parts, uint8_t *out, size_t cap);

/* The digits of a Routing Indicator that urdos_routing_indicator took, as text: "0" to "9999". */
void urdos_routing_digits(const uint8_t routing[2], char out[5]);


/*
 * X(first, last, name, in this build): the Protection Scheme Identifiers, 0 to 15, whole (TS 33.501
 * v19.7 Annex C.1; TS 24.501 v19.7 Table 9.11.3.4.1, octet 10). tests/test_suci.c has its own copy.
 */
#define URDOS_SUCI_SCHEME_TABLE(X)             \
    X(0x0u, 0x0u, NULL_SCHEME, true)           \
    X(0x1u, 0x1u, PROFILE_A, true)             \
    X(0x2u, 0x2u, PROFILE_B, true)             \
    X(0x3u, 0xBu, RESERVED, false)             \
    X(0xCu, 0xCu, HYBRID, URDOS_HAS_SUCI_HYBRID != 0) \
    X(0xDu, 0xFu, OPERATOR_SPECIFIC, false)

#define URDOS_SUCI_NULL_SCHEME 0x0u
#define URDOS_SUCI_PROFILE_A 0x1u
#define URDOS_SUCI_PROFILE_B 0x2u
/*
 * 0xC, the first of Annex C.1's identifiers "reserved for proprietary protection schemes specified by the home
 * operator", is this project's X25519 and ML-KEM-768 scheme (urdos/suci_hybrid.h). Built, and taken only where
 * a build has it on (URDOS_HAS_SUCI_HYBRID and the port's urdos_card.suci_hybrid) for an IMSI
 * (urdos_suci_choose_with); otherwise it is a scheme the card does not have and the next of the list is taken.
 */
#define URDOS_SUCI_HYBRID_SCHEME 0xCu

/* Whether the card can run a protection scheme. */
bool urdos_suci_scheme_supported(uint8_t scheme);

/* What the scheme list and the key list of EF.SUCI_Calc_Info_USIM give the card to work with. */
typedef enum {
    URDOS_SUCI_USE_NULL = 0,  /* the null scheme: configured, or no key associated with the scheme that was */
    URDOS_SUCI_USE_ECIES,     /* `scheme` with the key in `key` */
    URDOS_SUCI_USE_HYBRID,    /* scheme 0xC: its key of key_full octets at key_offset of the file (too long for `key`) */
    URDOS_SUCI_NOT_CONFIGURED /* no scheme the card has, or a file that is not one: the command answers with an error */
} urdos_suci_use;

/* The longest key a scheme of this build takes: a point of P-256, not compressed. */
#define URDOS_SUCI_KEY_MAX 65u

typedef struct {
    urdos_suci_use use;
    uint8_t scheme;                      /* URDOS_SUCI_PROFILE_A or _B when use is URDOS_SUCI_USE_ECIES */
    uint8_t key_id;                      /* the Home Network Public Key Identifier */
    uint8_t key[URDOS_SUCI_KEY_MAX];
    uint8_t key_len;
    /* Where the chosen entry's key lies in the file and its length, whatever its length. */
    uint32_t key_offset;
    uint32_t key_full;
} urdos_suci_choice;

/* `len` bytes of the file from `offset`; false when they cannot be had. */
typedef bool urdos_suci_reader(void *context, uint32_t offset, uint8_t *out, size_t len);

/*
 * Choose from the content of EF.SUCI_Calc_Info_USIM, a file of `size` bytes read through `read`
 * (TCA v3.4.1 clause 12.2, which takes the coding from TS 31.102 v19.5 clause 4.4.11.8):
 *
 * - "The USIM application shall select the protection scheme from its supported schemes that
 *   has the highest priority". A scheme the card does not have is passed over.
 * - The null scheme "only" when it is the one selected, or when "no Home Network Public Key is
 *   associated to the selected protection scheme (i.e. if the KeyIndex is "0", no key list is
 *   provided or the index is pointing to a non existing key)".
 * - Not configured, and an error for the command, when there is "no supported protection
 *   scheme" or the file is not what the two clauses describe: no scheme list, a list that is
 *   not pairs or has a scheme twice ("maximum one Key Index entry per protection scheme"), a key
 *   list without an entry ("shall contain at least one"), entries that are not an identifier of
 *   one byte and a key, a length beyond the file, something other than the key list or bytes
 *   never written ('FF') after the scheme list, a selected key longer than any scheme takes.
 *
 * Whether the key is one its profile can use is the caller's to check: it needs the curve.
 */
void urdos_suci_choose(urdos_suci_reader *read, void *context, uint32_t size, urdos_suci_choice *choice);
/* The same, with scheme 0xC among those the card has when `hybrid` (urdos_suci_choose: false). */
void urdos_suci_choose_with(urdos_suci_reader *read, void *context, uint32_t size, urdos_suci_choice *choice, bool hybrid);

#define URDOS_IMSI_FILE_LEN 9u
#define URDOS_IMSI_DIGITS_MAX 15u
#define URDOS_MSIN_BCD_MAX 5u
#define URDOS_SUCI_HEADER_LEN 8u
#define URDOS_ROUTING_INDICATOR_LEN 2u

typedef struct {
    uint8_t network[3];                  /* MCC and MNC as octets 5 to 7 of the 5GS mobile identity */
    uint8_t msin[URDOS_MSIN_BCD_MAX];    /* the scheme input: the MSIN in packed BCD, 'F' in the last high nibble for an odd count */
    uint8_t msin_len;
} urdos_supi_imsi;

/*
 * The parts of an IMSI from the content of EF.IMSI (TS 31.102 v19.5 clause 4.2.2) and the
 * number of digits of its MNC from byte 4 of EF.AD (clause 4.2.18: 2 or 3). False for content
 * that is no IMSI: a length byte that does not fit, a type that is not IMSI, a nibble that is
 * no digit, fewer digits than MCC, MNC and one of the MSIN, a filler before the end.
 */
bool urdos_supi_from_imsi(const uint8_t imsi[URDOS_IMSI_FILE_LEN], uint8_t mnc_digits, urdos_supi_imsi *supi);

/*
 * The two octets of the Routing Indicator from bytes 1 and 2 of EF.Routing_Indicator: one to
 * four digits, the first in the low nibble of the first byte, '1111' where no digit is. False
 * for bytes that are none: no digit at all ("This EF shall contain at least one valid digit",
 * TS 31.102 v19.5 clause 4.4.11.11), a nibble that is no digit, a digit after a filler.
 */
bool urdos_routing_indicator(const uint8_t file[URDOS_ROUTING_INDICATOR_LEN], uint8_t out[URDOS_ROUTING_INDICATOR_LEN]);

/*
 * The first eight octets of a SUCI for an IMSI: '01', MCC and MNC, the Routing Indicator, the
 * Protection Scheme Identifier, the Home Network Public Key Identifier. The scheme output follows.
 */
void urdos_suci_header(const urdos_supi_imsi *supi, const uint8_t routing[URDOS_ROUTING_INDICATOR_LEN], uint8_t scheme, uint8_t key_id,
                       uint8_t out[URDOS_SUCI_HEADER_LEN]);

/*
 * ---- the SUCI 5G NSWO context (TS 31.102 v19.5 clauses 7.5.1.2 and 7.5.2.2, TS 23.003 v19.7 clause 28.7.12) ----
 *
 * The NID of a record of EF NID (TS 31.102 v19.5 clause 4.4.12.3, page 229) as the eleven hexadecimal digits of TS
 * 23.003 v19.7 clause 12.7.1: the assignment mode (b4 to b1 of byte 1; "The 4 most significant bits of the Assignment
 * mode byte shall be set to 0", clause 7.5.2.2), then NID value digits 1 to 10, digit 1 in the low nibble of byte 2.
 * Upper-case digits, as the TCA test specification v3.4 case 8.2.12.13 writes "nid121436587A9" for the record
 * '01123456789A'. False for an assignment mode the table does not have ('00', '01', '02'; "All other values are
 * reserved").
 */
#define URDOS_NID_RECORD_LEN 6u
#define URDOS_NID_DIGITS 11u
bool urdos_nid_digits(const uint8_t record[URDOS_NID_RECORD_LEN], char out[URDOS_NID_DIGITS]);

/* The MSIN of an IMSI as decimal digits (the null scheme's "userid<MSIN>", TS 23.003 v19.7 clause 28.7.3 a)); their count. */
#define URDOS_MSIN_DIGITS_MAX 10u
size_t urdos_msin_digits(const urdos_supi_imsi *supi, char out[URDOS_MSIN_DIGITS_MAX]);

/*
 * The realm of the 5G NSWO NAI, TS 23.003 v19.7 clause 28.7.12: "5gc-nswo.mnc<MNC>.mcc<MCC>.3gppnetwork.org", or with
 * a NID "5gc-nswo.nid<NID>.mnc<MNC>.mcc<MCC>.3gppnetwork.org"; MNC and MCC "3 digits long", a "0" on the left of an
 * MNC of two (clause 28.2). `nid` the eleven digits or NULL. Its length; 0 when it does not fit `cap`.
 */
size_t urdos_suci_nswo_realm(const urdos_supi_imsi *supi, const char *nid, uint8_t *out, size_t cap);

#endif
