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
 * UrdOS: the SSIM, 3GPP TS 31.105 v19.2 (the application of the NSSAA procedure), with EAP-AKA' (IETF RFC 9048)
 * as its EAP method (TCA v3.4.1 C17, the option O_SSIM_EAP_AKA_PRIME of the TCA test specification v3.4).
 *
 * A profile makes the SSIM (PE-SSIM, TCA v3.4.1 clause 8.3.4.9) and gives its AKA parameters (PE-AKAParameter, with
 * ssimParameters: clause 8.4.2). The ME hands it EAP packets in AUTHENTICATE with the odd instruction code (TS 31.105
 * clause 7.2): the first block of authentication data with P1 '80' (b8b7b6 '100'), its response with P1 'A0' ('101').
 */
#ifndef URDOS_SSIM_H
#define URDOS_SSIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/eap.h"
#include "urdos/fs.h"

/* The application code of the SSIM: AID 'A000000087' '100C' (TS 101 220 v19.0 Annex E, Table E.1; TS 31.105 Annex E). */
#define URDOS_SSIM_APP_CODE 0x100Cu

/*
 * The SSIM's EAP-AKA' parameters (TCA v3.4.1 clause 8.4.2, ssimParameters), an object of kind URDOS_OBJECT_SSIM_EAP on its
 * ADF: [0] flags (b1: networkName given), [1] the number of KDFs, then the KDFs (AT_KDF values, one octet each), then the
 * length of networkName and its octets.
 */
#define URDOS_SSIM_NAME_GIVEN 0x01u
#define URDOS_SSIM_KDFS_MAX 8u
#define URDOS_SSIM_NAME_MAX 200u
#define URDOS_SSIM_EAP_OBJECT_MAX (2u + URDOS_SSIM_KDFS_MAX + 1u + URDOS_SSIM_NAME_MAX)

/*
 * The card's EAP conversation, kept between AUTHENTICATE commands (urdos_card.ssim): the SSIM's of an S-NSSAI, or
 * a DF EAP's of TS 102 310 (urdos/eap.h); the method's state (identity, keys, rounds, core/src/eap_aka.c);
 * and the chain of TS 102 221 v18.4 clause 11.1.16 for the odd instruction: the command data gathered, then the
 * response data sent. One conversation at a time: another application, DF EAP or S-NSSAI starts afresh.
 */
#define URDOS_SSIM_IDENTITY_MAX URDOS_EAP_IDENTITY_MAX
#define URDOS_SSIM_DATA_MAX 512u
#define URDOS_SSIM_SNSSAI_LEN 4u

typedef struct urdos_ssim_session {
    bool open;              /* a conversation with `adf` */
    urdos_node adf;
    urdos_node df;          /* the DF EAP of the conversation; URDOS_NODE_NONE for the SSIM's */
    uint8_t snssai[URDOS_SSIM_SNSSAI_LEN]; /* the SSIM's S-NSSAI of the conversation */
    urdos_eap_conversation eap;
    uint8_t phase;          /* the chain: none, receiving, received, sending */
    uint16_t len;           /* octets in data */
    uint16_t want;          /* receiving: the octets the '53' object has, its header included */
    uint16_t at;            /* sending: the next octet to send */
    uint16_t last;          /* the size of the last block, for "retransmit previous block" */
    uint8_t data[URDOS_SSIM_DATA_MAX];
} urdos_ssim_session;

/* Whether an ADF is an SSIM (by its name: RID 'A000000087', application code '100C'). */
bool urdos_ssim_is(const urdos_fs *fs, urdos_node adf);

/* The object's octets for a set of parameters. Returns their number, or 0 when they do not fit. */
size_t urdos_ssim_eap_encode(bool name_given, const uint8_t *name, uint8_t name_len, const uint8_t *kdfs, uint8_t kdf_count,
                             uint8_t out[URDOS_SSIM_EAP_OBJECT_MAX]);

struct urdos_card;

/*
 * One EAP packet of the NSSAA procedure (TS 31.105 v19.2 clause 7.2): `in` is the '53' object's content (the S-NSSAI and
 * the EAP command data, Table 7.2.2-3), `out` receives the response's content (the S-NSSAI and the EAP response,
 * Table 7.2.3-1), or nothing when there is none ("if authentication successful: EAP success packet received"). The
 * status word of the command: '90 00', '62 00' for a packet silently ignored, '98 62' for EAP Failure, or an error.
 */
uint16_t urdos_ssim_eap(struct urdos_card *card, urdos_node adf, const uint8_t *in, size_t in_len, uint8_t *out, size_t max, size_t *out_len);

/*
 * AUTHENTICATE with the odd instruction code (TS 102 221 v18.4 clause 11.1.16): the SSIM's
 * (TS 31.105 v19.2 clause 7.2), and EAP Authenticate in a DF EAP ("Depending on the length
 * of the EAP input data, the EAP Authenticate may be used with an EVEN or ODD INS code", TS
 * 102 310 v9.1 clause 6.1.1) with the same chain and '53'. Declared in core/src/internal.h.
 */

/* The conversation ends: at a reset, and when another application is selected on the channel (TS 31.105 clause 7.2.1). */
void urdos_ssim_end(urdos_ssim_session *session);

#endif
