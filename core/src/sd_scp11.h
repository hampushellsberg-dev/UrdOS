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

/* UrdOS: SCP11 on a security domain (A102; core/src/sd_scp11.c). */
#ifndef URDOS_SD_SCP11_H
#define URDOS_SD_SCP11_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "internal.h"

/* GP Amendment F v1.2 Table 6-22: INTERNAL AUTHENTICATE, the instruction of the GlobalPlatform class. */
#define URDOS_SCP11_INS_INTERNAL_AUTHENTICATE 0x88u

/* Whether a Key Version Number is one of SCP11's (CIC v2.1 Table 4-1, '18' to '1F'). */
bool urdos_scp11_kvn(uint8_t kvn);

/*
 * INTERNAL AUTHENTICATE (Amd F clause 6.6) to the domain selected on the channel: the SCP11b session made, '5F49'
 * ePK.SD.ECKA and '86' the receipt answered; '6A88', '6A80', '6A86', '6985', '6882' as the clause and Table 6-25 have it.
 */
urdos_sw urdos_cmd_internal_authenticate(urdos_card *card, const urdos_command *cmd, urdos_response *resp);

/* GP Amendment F v1.2 Tables 6-7 and 6-16: PERFORM SECURITY OPERATION and MUTUAL AUTHENTICATE (P2 not '00'). */
#define URDOS_SCP11_INS_PERFORM_SECURITY_OPERATION 0x2Au
#define URDOS_SCP11_INS_MUTUAL_AUTHENTICATE 0x82u

/* PERFORM SECURITY OPERATION (clause 6.4): CERT.OCE.ECKA verified, PK.OCE.ECKA kept for MUTUAL AUTHENTICATE (card.h). */
urdos_sw urdos_cmd_perform_security_operation(urdos_card *card, const urdos_command *cmd, urdos_response *resp);

/* MUTUAL AUTHENTICATE (clause 6.5): the SCP11a session made, '5F49' ePK.SD.ECKA and '86' the receipt answered. */
urdos_sw urdos_cmd_mutual_authenticate(urdos_card *card, const urdos_command *cmd, urdos_response *resp);

/* Whether a KID is one of SK.SD.ECKA's ('11', '13', '15'; Amd F clause 5.1). */
bool urdos_scp11_sd_kid(uint8_t kid);

/* Tables 6-3 and 6-26: 'A6' (4) { '83' (2) KID KVN } read; '6A80' for anything else. */
urdos_sw urdos_scp11_key_reference(const uint8_t *data, size_t len, uint8_t *kid, uint8_t *kvn);

/*
 * STORE DATA (ECKA Certificate) (clause 6.7): `store` the 'BF21' TLV whole, its '7F21' certificates kept as a record of
 * (kvn, kid + '80') beside SK.SD.ECKA, the store before it replaced. '6A88' with no SK.SD.ECKA at (kvn, kid); '6A80' for
 * a store that is not '7F21' objects (at most URDOS_SD_COMPONENTS_MAX of URDOS_SD_COMPONENT_MAX octets); '6A84' no room.
 */
urdos_sw urdos_scp11_store_certificates(urdos_fs *fs, uint8_t domain, uint8_t kid, uint8_t kvn, const uint8_t *store, size_t len);

/* GET DATA 'BF21' (clause 6.2): the certificates of the store `data` ('A6' with '83') names, into `out`; '6A88' for none. */
urdos_sw urdos_scp11_certificates(const urdos_fs *fs, uint8_t domain, const uint8_t *data, size_t len, uint8_t *out, size_t room, size_t *out_len);

/*
 * The transaction of an SCP11c session (GP Amendment F v1.2 Annex B.3,
 * B.4; core/src/scp11c_tx.c). PERFORM TRANSACTION OPERATION, Table B-4.
 */
#define URDOS_SCP11_INS_PERFORM_TRANSACTION 0x12u
urdos_sw urdos_cmd_perform_transaction(urdos_card *card, const urdos_command *cmd, urdos_response *resp);
/* The domain session bound to a channel, NULL for none (core/src/domain.c). */
urdos_domain_session *urdos_domain_slot_of(urdos_card *card, uint8_t channel);
/* Before an INSTALL in a transaction: '6A84' when no further object can be marked. */
urdos_sw urdos_scp11c_install_room(urdos_card *card, uint8_t domain);
/* After an INSTALL in a transaction that held: its Load File or instance marked "pending completion". */
urdos_sw urdos_scp11c_install_mark(urdos_card *card, uint8_t domain, const urdos_command *cmd);
/* The objects of `domain` (of the profile) pending completion deleted, and their marks; those of the domains of the bits of `domains`. */
void urdos_scp11c_pending_remove(urdos_card *card, uint8_t domain);
void urdos_scp11c_pending_sweep(urdos_card *card, uint32_t domains);

/*
 * The CA-KLOC Identifier of a PK.CA-KLOC.ECDSA (GP Amendment F v1.2 clauses 6.3 and 6.9) and its whitelist (clause
 * 6.8), each a record of the domain beside the key: (KVN, KID + '80') and (KVN, KID + 'C0') (core/src/sd.c removes
 * them with the key: the identifier when the key is deleted or replaced, the whitelist when it is deleted).
 */
#define URDOS_SCP11_IDENTIFIER_FLAG 0x80u
#define URDOS_SCP11_WHITELIST_FLAG 0xC0u
/* KID '10' or '20' to '2F' (clause 5.1). */
bool urdos_scp11_ca_kid(uint8_t kid);

/*
 * The SCP11 implementation option "i" of a domain (GP Amendment F v1.2 Table 4-1) for the '64' of its
 * recognition data ({globalPlatform 4 scp i}, GPCS v2.4 Table H-4, scp '11'); 0 when the domain holds no SK.SD.ECKA.
 */
#define URDOS_SCP11_I_A 0x01u
#define URDOS_SCP11_I_B 0x02u
#define URDOS_SCP11_I_CHAINS 0x08u
#define URDOS_SCP11_I_C 0x10u
#define URDOS_SCP11_I_BF20 0x20u
/*
 * A32: GP Amendment F v1.4 Table 4-1 (page 23) b7, "Secure messaging using S16 mode (see [Amd
 * D])". The domain has one secure messaging mode, its SCP03 "i" b1 (Amendment D v1.2 Table 5-1,
 * from the '81' of its install parameters): urdos_scp11_i_of sets b7 beside urdos_scp11_i's bits
 * when the domain has SCP11 at all and S16, and an SCP11 session of the domain runs in that mode.
 */
#define URDOS_SCP11_I_S16 0x40u
uint8_t urdos_scp11_i_of(const urdos_fs *fs, bool platform, uint8_t domain);
uint8_t urdos_scp11_i(const urdos_fs *fs, uint8_t domain);
/* Table 6-28: 'A6' { '42' CA-KLOC Identifier (1 to 16), '83' KID KVN }; '6A80' for anything else. */
urdos_sw urdos_scp11_identifier_reference(const uint8_t *data, size_t len, uint8_t *kid, uint8_t *kvn, const uint8_t **id, size_t *id_len);
/* Clause 6.9: the identifier linked to PK.CA-KLOC.ECDSA (KVN, KID); '6A88' when the key is not there. */
urdos_sw urdos_scp11_store_identifier(urdos_fs *fs, uint8_t domain, uint8_t kid, uint8_t kvn, const uint8_t *id, size_t id_len);
/* GET DATA '0083' (clause 6.3, Tables 6-5 and 6-6): KID KVN (the value of '83') of the key the 'A6' names; '6A88' for none. */
urdos_sw urdos_scp11_ca_reference(const urdos_fs *fs, uint8_t domain, const uint8_t *data, size_t len, uint8_t *out, size_t room, size_t *out_len);
/*
 * Clause 6.8: the whitelist linked to PK.CA-KLOC.ECDSA (KVN, KID), the value of '70' (CSNs '93'), with the counter '92'
 * when `counter_given`. `session`: URDOS_SCP11_WHITELIST_BY_SCP11C ('92' required and above the card's), _BY_SCP11A ('92'
 * not allowed), _BY_OTHER (an SCP03 session or the image: '92' optional, held to the card's counter when given).
 */
#define URDOS_SCP11_WHITELIST_BY_OTHER 0u
#define URDOS_SCP11_WHITELIST_BY_SCP11A 1u
#define URDOS_SCP11_WHITELIST_BY_SCP11C 2u
urdos_sw urdos_scp11_store_whitelist(urdos_fs *fs, uint8_t domain, uint8_t kid, uint8_t kvn, uint8_t session, bool counter_given,
                                     uint16_t counter, const uint8_t *list, size_t list_len);

#endif
