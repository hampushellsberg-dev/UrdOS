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
 * UrdOS: ES6 UpdateMetadata, the operator's change of
 * the enabled profile's metadata through its MNO-SD.
 *
 * SGP.22 v2.7 clause 5.4.1 (pages 174 to 176): the function is the ISD-P's, and its STORE DATA "has to be preceded by an
 * INSTALL [for personalisation]" naming "the reserved AID value for Profile's ISD-P", which "the eUICC SHALL allow the
 * MNO-SD to receive"; GlobalPlatform Card Specification v2.4 clause 11.11.1 (page 219) calls what follows a
 * personalization session, which a STORE DATA with the last block ends, and so does one that is refused. SGP.32 v1.3
 * clause 5.4.2 (pages 116 to 118) renames reserved103 fallbackAllowed and adds its two errors.
 *
 * ES6 is "a secure channel, as defined in ETSI TS 102 225 [38] and ETSI TS 102 226 [39], established between the
 * Operator and the MNO-SD of the Enabled Profile" (SGP.22 v2.7 clause 5.4, page 173; Figure 32: "ES6 (SCP80 or
 * SCP81)"). The card has no SCP81: both commands come in a secured packet whose checksum authenticated it, and a
 * command that reached the MNO-SD by an SCP03 session or without that checksum is '69 82' (the choice of the level).
 *
 * The request is put together in the ISD-R's request buffer (urdos/isdr.h: "one for the card"), under a channel number
 * no channel has, so that the ISD-R never takes a block of it as one of its own; the personalization session is that
 * request, begun with no octet by the INSTALL. A first block of the ISD-R's, and a reset, end it (urdos_isdr_clear).
 *
 * The commands come plain and their responses go plain: the transport protects them. Every write is in the transaction
 * the caller began, and a change is the whole of it or nothing (clause 5.4.1: "the Profile Metadata SHALL remain
 * unchanged").
 */
#ifndef URDOS_SD_METADATA_H
#define URDOS_SD_METADATA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "internal.h"
#include "urdos/es10_profile.h"

/*
 * SGP.02 v4.2 Annex H (page 446): an ISD-P's AID is 'A0 00 00 05 59 10 10', 'FF FF FF FF', '89', the application
 * provider's field and '00'; "'00 00 0F' Reserved value for the Profile's ISD-P". SGP.22 v2.7 Annex D (page 265) codes
 * the AIDs as SGP.02 does.
 */
#define URDOS_ISD_P_RESERVED_AID { 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x0F, 0x00 }

/* The channel number the personalization session's request is kept under: none of TS 102 221's twenty channels. */
#define URDOS_SD_PERSONALISATION_CHANNEL 0xFFu

/*
 * '6A 89' of SGP.32 v1.3 clause 5.4.2 (page 117), "Fallback attribute set": the same octets as TS 102 222's "File ID
 * already exists" of urdos/sw.h, another meaning.
 */
#define URDOS_SW_FALLBACK_ATTRIBUTE_SET ((urdos_sw)0x6A89u)

/* An UpdateMetadataRequest taken apart: what it replaces, what it deletes, and the rules it keeps. */
typedef struct urdos_es6_update {
    uint32_t set;    /* URDOS_ES10_HAS_*: present with a value, which `values` holds */
    uint32_t remove; /* present with an empty value: "the eUICC SHALL delete the actual value" */
    bool has_ppr;
    uint32_t ppr;    /* profilePolicyRules, bit n as named bit n of PprIds (the first 32 bits) */
    urdos_es10_profile values; /* provider, name, icon type, icon, service data, fallbackAllowed; pointers into the request */
    /*
     * A346: SGP.22 v3.1 clause 5.4.1's tagsForDeletion '5C' (pages 285 and 286) beside the members
     * above: the members it deletes are in `remove` (its '99' an AND with no rule), and these two
     * objects kept beside the metadata (core/src/rpm.c, core/src/enterprise.c) are deleted with it.
     */
    bool drop_rpm;
    bool drop_enterprise;
} urdos_es6_update;

/*
 * UpdateMetadataRequest 'BF2A' on the request's octets, with the checks the request alone decides, in the order of the
 * text (SGP.22 v2.7 clause 5.4.1, SGP.32 v1.3 clause 5.4.2): URDOS_SW_OK, '6A 88' for one value under another tag, '6A
 * 80' for one that is not DER or not the type (a member the operator may not change among them), for no member at all
 * and for the icon and its type not both there, or both empty, or both absent; '6A 84' for service data beyond what the
 * card keeps; '6A 81' for pprUpdateControl set.
 */
urdos_sw urdos_es6_update_decode(const uint8_t *data, size_t len, urdos_es6_update *update);

/*
 * INSTALL [for personalization] (GPCS v2.4 clause 11.5, Tables 11-41 and 11-47; SGP.02 v4.2 clause 4.1.2.1 Table 65)
 * to the MNO-SD with the reserved ISD-P AID: the personalization session begun, '00' answered (clause 11.5.3.1). Any
 * other INSTALL [for personalization] ends a session that was there.
 */
urdos_sw urdos_sd_install_personalisation(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);

/*
 * STORE DATA 'E2' to a security domain of the enabled profile (GPCS v2.4 clause 11.11; SGP.22 v2.7 clause
 * 5.4.1, Tables 33 and 34): in the MNO-SD's personalization session the blocks of an UpdateMetadataRequest,
 * and with the last one the change and the end of the session. Out of a session, and to any other domain,
 * "Any STORE DATA command received out of such a personalization session shall be processed by the Security
 * Domain itself" (clause 11.11.1): the domain's own DGIs and BER-TLV objects (core/src/sd_perso.c).
 */
urdos_sw urdos_sd_store_data(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp);

/* Whether the MNO-SD's personalization session is open, and its end (GPCS v2.4 clause 11.11.1), for the transports' own end events. */
bool urdos_sd_personalising(const urdos_card *card);
void urdos_sd_personalisation_end(urdos_card *card);

/*
 * The card's STORE DATA sequence or PUT KEY chain (urdos/sd_perso.h). The context, made ready on the card's
 * buffer at its first use; its end at a reset, a failed commit and the end of the domain's selection or
 * secure channel on `channel`; and the end of a chain that a command does not continue (GPCS v2.4 clause
 * 11.1.5.1: "All the commands of the sequence shall directly follow each other"), called by the card for
 * every command with the domain's row of TS 102 226 v19 Table 8.1 it is, URDOS_RAM_COUNT for none.
 */
urdos_sd_perso *urdos_sd_perso_of(urdos_card *card);
/*
 * A83: the '73' of a domain's Card or Security Domain Recognition Data (CIC v2.1 Tables 3-3 and
 * 3-6, UICC-C v2.0 Tables 3-3 and 3-4) into a writer, for GET DATA '66' and the SELECT response's
 * 'A5' (CIC v2.1 Table 5-3: "'73' ... Mandatory"; core/src/domain.c). False when it does not fit.
 */
struct urdos_der_out;
bool urdos_sd_write_recognition(struct urdos_der_out *w, const urdos_card *card, uint8_t domain, bool platform);
/*
 * Row A9: GET DATA '66' at the keyless ISD-R and at the ECASD without its EUM key set
 * (core/src/isdr.c urdos_isdr_get_data): '66' with its '73' into out (the '73' alone when gp is false, an ISO class),
 * its length, 0 when it does not fit.
 */
size_t urdos_sd_write_keyless_recognition(uint8_t *out, size_t cap, bool gp);
void urdos_sd_perso_clear(urdos_card *card);
void urdos_sd_perso_channel_end(urdos_card *card, uint8_t channel);
void urdos_sd_perso_command(urdos_card *card, uint8_t channel, int row);
/* The same with the command's instruction: GET RESPONSE ('C0') on the sequence's channel fetches a block's answer (an R-MAC under T = 0) and goes on. */
void urdos_sd_perso_apdu(urdos_card *card, uint8_t channel, uint8_t ins, int row);
/*
 * Whether a PERFORM SECURITY OPERATION goes on a certificate over several commands (GP Amendment F v1.2
 * Table 6-8, P1 b8) that core/src/sd_chain.c keeps; the command is no row of the domain's table, so urdos_sd_perso_apdu
 * lets it through and its handler answers '6985' for one that is no continuation (another channel or header).
 */
bool urdos_sd_chain_pso(const urdos_sd_perso *ctx, uint8_t ins);

#endif
