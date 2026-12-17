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
 * UrdOS: the ECASD's EUM key set and the renewal of the eUICC's keys,
 * certificates and CI keys under it (row A322). core/src/ecasd.c.
 *
 * SGP.22 v2.7 clause 2.4.2 (page 27): "The ECASD SHOULD also contain: eUICC Manufacturer's (EUMs) keyset for key/
 * certificate renewal: Renew eUICC's Private Key(s) and Certificate(s); Renew EUM Certificate(s); Renew CI public
 * key(s). The means by which the EUM SHOULD perform key/certificate renewal is out of scope of this specification
 * but, if provided, it SHALL be a GlobalPlatform [8] mechanism with a minimum security level corresponding to the AES
 * algorithm using a minimum key length of 128 bits. EUM MAY also do GSMA CI Certificate revocation on eUICC (e.g. by
 * deleting the related public key)". SGP.22 v3.1 clause 2.4.2 (page 33) lists nine functions (renew, add and remove
 * the eUICC's keys and certificates and the EUM's, add and remove CI RootCA keys, "Generate a new Public/Private Key
 * pair to support a new curve") at "a minimum security level corresponding to the security level of the key/
 * Certificate on which the operation is performed". SGP.32 v1.3 clause 2.4.2 (page 18) takes the ECASD "as defined in
 * SGP.22". SGP.02 v4.2 has no renewal clause (searched whole): clause 2.2.1.2 (page 26) makes the ECASD a CASD of
 * GlobalPlatform's UICC Configuration "except: ... Support of SCP 02 is not required", and that is all it adds.
 *
 * The mechanism, GlobalPlatform's as the clauses ask: an SCP03 key set of the ECASD (GPC Amendment D v1.1.2), the
 * EUM's, made with the image (identity file `ecasd_keys`, platform item ECASD_KEYS) and kept as made: no command of
 * the card changes it, so the set a factory reset puts back is the set in use. In a session of that set, opened by
 * INITIALIZE UPDATE and EXTERNAL AUTHENTICATE to the ECASD selected on its channel and held at C-MAC at least, STORE
 * DATA (GPCS v2.4 clause 11.11) carries the renewal as data grouping identifiers in the manner of GP Amendment A
 * v1.2 clause 3.3.2 (page 30: a CASD's certificates and keys are stored "using the STORE DATA command"), each DGI
 * one of URDOS_ECASD_DGI_ROWS, UrdOS's own numbers since no document gives the eUICC's. The blocks of a sequence are
 * staged in the platform item ECASD_STAGE as they come, each in its command's transaction; at the last block the
 * whole is checked against the state it leaves (below) and written in that command's one transaction, the stage
 * removed with it: a power cut leaves the identity as it was or as the sequence made it, never between. A private
 * key comes ciphered under the session's Key-DEK (GPCS v2.4 clause 11.8.2.3 for PUT KEY's key data).
 *
 * What the last block holds the result to, per curve (1 NIST P-256, 2 brainpoolP256r1, the platform's two certificate
 * pairs): SK.EUICC, CERT.EUICC and CERT.EUM all three or none; CERT.EUICC's subject serialNumber is the card's EID
 * (SGP.22 v2.7 clause 4.5.2.1.0.2, Table 11: the EID is never renewed), its key is the public key of SK.EUICC, it is
 * signed with CERT.EUM's key and its authority key identifier is CERT.EUM's subject key identifier; CERT.EUM is signed
 * by a CI key the card holds after the sequence, on the same curve, named by its authority key identifier; the two
 * certificates together fit URDOS_ISDR_CERTIFICATES_MAX; one curve at least keeps its three. A CI key added is a
 * self-signed CI certificate's (its key on curve 1 or 2, its subject key identifier at most 20 octets, its serial
 * number and its one registeredID kept in CI_INFO, urdos/ci_info.h), four at most, none twice; a CI key removed is one
 * no CERT.EUM of the result names. The session's key length is at least URDOS_ECASD_AES_MIN for every curve the
 * sequence touches (v3.1: the security level of the key; both curves are 256-bit, so AES-128). Any change ends the RSP
 * session under way (its signatures were the old key's).
 *
 * Register page UX-93: the identity born on the card. GPCS v2.4 clause 5.3.2.2 (page 59): a Security Domain in
 * SELECTABLE "is able to receive commands (specifically personalization commands)"; clause 5.3.2.3: PERSONALIZED
 * means it "has all the necessary personalization data and keys", and "The transition from SELECTABLE to
 * PERSONALIZED (initiated by the Security Domain itself) is irreversible". SGP.22 v3.1 clause 2.4.2 (page 32):
 * "After eUICC manufacturing, the ECASD SHALL be in life-cycle state PERSONALIZED". The ECASD's record is made
 * SELECTABLE on a card that holds no SK.EUICC on either curve (an image made with `identity.form = "card"`),
 * PERSONALIZED otherwise. While it is SELECTABLE (the card's personalisation state), in its session as above:
 *   - REQUEST, alone in its sequence and its block an ISO case 4 command (P1 b1 of GPCS v2.4 Table 11-89; '6A 86' and
 *     nothing made otherwise, clause 11.11.3.1), makes the curve's key pair with urdos_card_random's numbers and
 *     keeps the private key as the curve's pending key, in the command's transaction, when the curve has none; with
 *     one pending it makes nothing (a cut after the key was kept and before the answer is resumed so). It answers a
 *     PKCS#10 CertificationRequest (RFC 2986 clauses 4.1 and 4.2): version 0, the subject one serialNumber, the EID
 *     as 32 decimal digits in a PrintableString (SGP.22 v3.1 clause 4.5.2.1.0.2, Table 11, page 238), the public key
 *     under id-ecPublicKey with the curve's named OID (RFC 5480 clause 2.1.1), no attributes, signed with the pending
 *     key by ecdsa-with-SHA256 (RFC 5758 clause 3.2). The private key is never answered and no command reads it.
 *   - KEY_GENERATE and the SK DGIs are refused '69 85': a key pair is never made twice for one request, nor brought in.
 *   - A sequence with the certificates is held as above; the eUICC certificate's key has to be a pending key. Its last
 *     block makes the ECASD PERSONALIZED and removes every pending key, in the same transaction, so one sequence ends
 *     the personalisation: a curve left without its certificate then has none, and a later key of it is the renewal's.
 * Once PERSONALIZED, REQUEST is refused '69 85', for good: only an OS order's factory reset
 * (UX-07) gives a card in personalisation its state again (it keeps no pending key, so the next
 * REQUEST makes a new pair); one that was PERSONALIZED keeps its keys through it and stays so.
 */
#ifndef URDOS_ECASD_H
#define URDOS_ECASD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/platform.h"
#include "urdos/sd.h"

/* GPCS v2.4 Tables 11-7 and 11-8: Security Domain (privilege 0) and Trusted Path (8), UICC Configuration Table 3-2's "M". */
#define URDOS_ECASD_PRIVILEGES { 0x80u, 0x80u, 0x00u }
/* The item ECASD_KEYS: format, key version ('30' to '3F', SCP03), key length (16, 24 or 32), Key-ENC, Key-MAC, Key-DEK. */
#define URDOS_ECASD_ITEM_FORMAT 1u
#define URDOS_ECASD_ITEM_MOST (3u + 3u * 32u)
/* The stage of a sequence's blocks (platform item ECASD_STAGE) at its most, and where it lies in the ISD-R's work buffer. */
#define URDOS_ECASD_STAGE_MOST 1600u
/* STORE DATA (GPCS v2.4 clause 11.11). */
#define URDOS_ECASD_INS_STORE_DATA 0xE2u
/* SGP.22 v3.1 clause 2.4.2: an AES key "of 128 bits" for the renewal of an ECC key of 256 bits; both curves are 256-bit. */
#define URDOS_ECASD_AES_MIN 16u

/*
 * X(name, dgi, curve, what): the data grouping identifiers of the ECASD's STORE DATA, whole. `curve` 0: none of its own.
 * An empty certificate DGI removes; a key DGI is never empty.
 */
#define URDOS_ECASD_DGI_ROWS(X)                                                                                          \
    X(SK_NIST, 0x8F01u, 1u, "SK.EUICC.ECDSA on NIST P-256: 32 octets ciphered under the session's Key-DEK")            \
    X(SK_BRP, 0x8F02u, 2u, "SK.EUICC.ECDSA on brainpoolP256r1: 32 octets ciphered under the session's Key-DEK")        \
    X(CERT_EUICC_NIST, 0x0F11u, 1u, "CERT.EUICC.ECDSA in DER; empty: the curve's eUICC certificate and key removed")   \
    X(CERT_EUICC_BRP, 0x0F12u, 2u, "CERT.EUICC.ECDSA in DER; empty: the curve's eUICC certificate and key removed")    \
    X(CERT_EUM_NIST, 0x0F21u, 1u, "CERT.EUM.ECDSA in DER; empty: removed, the curve's eUICC certificate with it")      \
    X(CERT_EUM_BRP, 0x0F22u, 2u, "CERT.EUM.ECDSA in DER; empty: removed, the curve's eUICC certificate with it")       \
    X(CI_ADD, 0x0F30u, 0u, "a self-signed CI certificate in DER: its key, identifier, serial number, OID and subject")  \
    X(CI_REMOVE, 0x0F31u, 0u, "the subject key identifier of a CI key the card holds: that key removed")              \
    X(KEY_GENERATE, 0x0F40u, 0u, "one octet, a curve: a key pair made on the card, the public key answered ('7F49')")    \
    X(REQUEST, 0x0F41u, 0u, "one octet, a curve: in personalisation, the curve's key pair made once, a PKCS#10 request answered")

typedef enum {
#define X(name, dgi, curve, what) URDOS_ECASD_DGI_##name,
    URDOS_ECASD_DGI_ROWS(X)
#undef X
    URDOS_ECASD_DGIS
} urdos_ecasd_dgi;

/* The DGI's number of a row, and the row of a number (URDOS_ECASD_DGIS for none). */
uint16_t urdos_ecasd_dgi_number(urdos_ecasd_dgi row);
urdos_ecasd_dgi urdos_ecasd_dgi_of(uint16_t number);

/* Whether `aid` is the ECASD's, whole (SGP.02 v4.2 clause 2.2.3, urdos/isdr.h URDOS_ECASD_AID). */
bool urdos_ecasd_aid(const uint8_t *aid, uint8_t aid_len);
/* The index of the ECASD's record on the platform's file system; false for an image made without the EUM key set. Never 0. */
bool urdos_ecasd_find(const urdos_fs *fs, uint8_t *index);
bool urdos_ecasd_is(const urdos_fs *fs, uint8_t index);
/* Whether the selection is the ECASD with its record, a domain for its secure channel (core/src/isdr.c urdos_isdr_select). */
bool urdos_ecasd_selected(const urdos_selection *sel);
/* Whether an item ECASD_KEYS decodes: its format, a key version '30' to '3F', a key length of 16, 24 or 32, the length whole. */
bool urdos_ecasd_item_valid(const uint8_t *item, size_t len);

/*
 * At the factory (the image tool), in the transaction that is open: the item written and the ECASD's record made with
 * its key set on the platform's file system. False for an item that does not decode or a platform without room.
 */
bool urdos_ecasd_make(urdos_platform *platform, const uint8_t *item, size_t len);
/* Whether the platform holds SK.EUICC on either curve: the ECASD's record is made PERSONALIZED then, SELECTABLE else. */
bool urdos_ecasd_holds_key(const urdos_platform *platform);
/* At a factory reset, in the transaction that is open, after the ISD-A's and before the ISD-R's: the record made again from the item; true with no item. */
bool urdos_ecasd_put_back(urdos_platform *platform);

/* The handler of the renewal, STORE DATA in the ECASD's session, is urdos_ecasd_store_data (core/src/internal.h). */

#endif
