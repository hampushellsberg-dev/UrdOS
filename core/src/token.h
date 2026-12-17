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
 * UrdOS: Delegated Management's tokens and receipts (core/src/token.c). GPCS v2.4 clauses 9.1.3.1 to 9.1.3.3 and
 * 9.1.3.6 (pages 102 to 104), 9.2.3 (page 105), sections C.4 (tokens, pages 256 to 263) and C.5 (receipts, pages
 * 264 to 270), clause 11.1.6 (the confirmation, Tables 11-13 and 11-14, page 164) and the Token Identifier Deny
 * List of clause 11.11.5 (pages 236 and 237); CIC v2.1 clauses 3.1.4, 5.8.3.5, 5.8.4.6, 5.8.7.4 and 5.9.2.4 for
 * who verifies and who generates: "the closest Security Domain having the Token Verification privilege up in the
 * hierarchy", "the closest Security Domain having the Receipt Generation privilege up in the hierarchy".
 */
#ifndef URDOS_TOKEN_H
#define URDOS_TOKEN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "internal.h"
#include "urdos/fs.h"
#include "urdos/sd.h"
#include "urdos/sd_perso.h"

/* The longest token identifier ('93') the card keeps in a confirmation: the Data Store's longest value. */
#define URDOS_TOKEN_ID_MAX 32u
/* The longest data field a token is over: a chain's (urdos/sd_perso.h, core/src/sd_chain.c). */
#define URDOS_TOKEN_DATA_MAX URDOS_SD_PERSO_BUF
/* Table 11-13: the longest confirmation the card answers: the receipt's length, a 16-octet AES receipt, the data. */
#define URDOS_CONFIRMATION_MAX (1u + 16u + 1u + 2u + 1u + 2u * URDOS_SD_STORE_VALUE_MAX + 1u + URDOS_TOKEN_ID_MAX)
/* GPCS v2.4 section C.5: "a 16-bit value"; "When reaching its maximum value, the Confirmation Counter shall not be reset to zero". */
#define URDOS_CONFIRMATION_COUNTER_MAX 0xFFFFu
/* GPCS v2.4 clause 11.3.1: the Confirmation Counter's tag, kept in the receipt generator's Data Store as the domain's own. */
#define URDOS_TAG_CONFIRMATION_COUNTER 0x00C2u
/* Clause 11.11.5 and 11.3.3.1.5: the Token Identifier Deny List ('A0'), its removals ('A1'), each identifier '93'. */
#define URDOS_TAG_DENY_LIST 0x00A0u
#define URDOS_TAG_DENY_REMOVE 0x00A1u
#define URDOS_TAG_TOKEN_ID 0x93u

/*
 * The domain closest up the hierarchy from `from` (itself first) that holds every privilege of `mask`: walks the
 * recorded associations (GPCS v2.4 clause 7.2) to the root, bounded by URDOS_SD_MAX; false for none (core/src/domain.c).
 */
bool urdos_sd_closest_up(const urdos_fs *fs, uint8_t from, uint32_t mask, uint8_t *index);

/*
 * Whether a command of `requester` needs a token (GPCS v2.4 clauses 9.1.3.2 and 9.1.3.3): the domain has Delegated
 * Management, or it has Authorized Management and the off-card entity is not its Security Domain Provider (a session on
 * another domain's keys, ANY_AUTHENTICATED of clause 10.4).
 */
bool urdos_token_needed(const urdos_sd *requester, bool provider);

/*
 * A token verified (section C.4) over P1, P2, the length of the data fields before the token's own length field (one
 * octet up to 255, three above: '00' and two, page 256's non-segmented command), and those `before` octets of `data`, by the closest domain with Token Verification up from
 * `requester`, with its key '70' '01'. `token_id`: the identifier of the command's 'B6' ('93'), checked against that
 * domain's deny list (NULL for none). `lfdbh_len`: a Load Token's hash length (Table C-3), else 0. '6982' for a token
 * that does not verify, no verifier, no key, or an identifier on the deny list (clause 9.2.3: "the Content Management
 * command shall be rejected"); '6F00' when the library failed.
 */
urdos_sw urdos_token_verify(const urdos_fs *fs, uint8_t requester, uint8_t p1, uint8_t p2, const uint8_t *data, size_t before, const uint8_t *token,
                            size_t token_len, const uint8_t *token_id, size_t token_id_len, size_t lfdbh_len);

/*
 * What a receipt will need, looked at before the operation changes anything (section C.1.1.2: "Receipt generation and
 * the corresponding delegated management operation shall fail if the Receipt generation key is not present"): the
 * closest domain with Receipt Generation up from `requester` (*generator, false in *any for none: no receipt then, CIC
 * v2.1 clause 5.9.2.4), its AES key '71' '01' (UICC Configuration v2.0 clause 3.1.4: "the AES scheme shall be
 * supported"), its Security Domain Unique Data ('42' and '45' of its Data Store, clause 11.1.6) and a Confirmation
 * Counter below its maximum. '6985' when one of them is missing.
 */
urdos_sw urdos_receipt_ready(const urdos_fs *fs, uint8_t requester, bool *any, uint8_t *generator);

/*
 * The confirmation of Table 11-13 into `out`: the receipt's length, the receipt (AES CMAC with a zero ICV of B.2.2 over
 * the Confirmation Data of Table 11-14 followed by `data`, the function's own elements of Tables C-11 to C-16), the
 * Confirmation Data; the generator's counter written one higher in the open transaction. With no generator, the single
 * '00'. '6A84' or '6581' when the store refuses the counter.
 */
urdos_sw urdos_receipt_confirm(urdos_fs *fs, bool any, uint8_t generator, const uint8_t *data, size_t len, const uint8_t *token_id,
                               size_t token_id_len, uint8_t *out, size_t room, size_t *out_len);

/*
 * The token identifier ('93') of a Control Reference Template 'B6' found in `params` (a Load Parameters or Install
 * Parameters field of Tables 11-48 to 11-50, or DELETE's data field of Table 11-23): its value and length, or false.
 */
bool urdos_token_id_of(const uint8_t *params, size_t len, const uint8_t **id, size_t *id_len);

/*
 * STORE DATA of 'A0' (add) or 'A1' (remove) to a domain (clause 11.11.5) into its store in RAM: '6985' for a domain
 * without Token Verification ("shall be rejected"), '6A80' for a value that is not '93' objects or a removal of an
 * identifier not in the list ("the entire operation shall fail"), '6A84' when the store has no room.
 */
urdos_sw urdos_deny_list_update(urdos_sd_store *store, const urdos_sd *domain, uint16_t tag, const uint8_t *value, size_t len);

#endif
