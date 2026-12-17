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
 * UrdOS: what an IPA that does not leave them to the eIM does itself in the indirect Profile
 * download (GSMA SGP.32 v1.3 clause 3.2.3.2 steps 11 and 15; clause 4.1, IPA Capabilities
 * eimCtxParams1Generation and eimProfileMetadataVerification cleared): ctxParams1 built by the IPA
 * (clause 3.2.3.1 step 5), and the Profile Metadata verified by the IPA "according to steps 7a, b,
 * c and 8 of section 3.1.3 (Profile Download and Installation) of SGP.22" (clause 3.2.3.1 step 10).
 *
 * The IPAe is in the card: ES10b.GetRAT and ES10b.GetProfilesInfo are the card's own reads of the same records here
 * (urdos_rat_load, urdos_isdr_operational_installed), "previously fetched" or not makes no difference.
 */

#include <string.h>

#include "esipa_internal.h"
#include "urdos/der_out.h"
#include "urdos/es10_profile.h"
#include "urdos/rat.h"

#define CTX(n) URDOS_DER_TAG(URDOS_DER_CONTEXT, (n))
#define CTX_C(n) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (n))

bool urdos_esipa_ac_token(const uint8_t *text, size_t len, urdos_esipa_octets *token)
{
    size_t at = 0u;
    size_t start;
    unsigned delimiters = 0u;

    token->data = NULL;
    token->len = 0u;
    /* SGP.22 v2.7 clause 4.1, Table 8: AC_Format "1" "$" SM-DP+ Address "$" AC_Token ["$" SM-DP+ OID ["$" CCRF]]. */
    if (text == NULL || len < 4u || text[0] != '1' || text[1] != '$') {
        return false;
    }
    for (at = 2u; at < len && delimiters < 1u; at++) {
        if (text[at] == '$') {
            delimiters++;
        }
    }
    if (delimiters < 1u || at == 3u) {
        /* No delimiter after the address, or no address. */
        return false;
    }
    start = at;
    while (at < len && text[at] != '$') {
        at++;
    }
    token->data = &text[start];
    token->len = at - start;
    return true;
}

/*
 * CtxParams1 (SGP.22 v2.7 clause 5.7.13; the module's AUTOMATIC TAGS): ctxParamsForCommonAuthentication [0] SEQUENCE {
 * matchingId [0] UTF8String OPTIONAL, deviceInfo [1] DeviceInfo }, DeviceInfo ::= SEQUENCE { tac [0] Octet4,
 * deviceCapabilities [1] DeviceCapabilities, imei [2] Octet8 OPTIONAL } (clause 4.2). The deviceInfo is the
 * one the IPAe gives as IPA data item 'A9' (core/src/esipa.c: the TAC, the capabilities empty, no imei).
 */
void urdos_esipa_write_ctx_params1(urdos_der_out *out, const urdos_esipa_octets *matching_id, const uint8_t tac[4])
{
    size_t whole = urdos_der_out_mark(out);
    size_t device = urdos_der_out_mark(out);
    size_t capabilities = urdos_der_out_mark(out);

    urdos_der_out_head(out, CTX_C(1u), capabilities);
    urdos_der_out_value(out, CTX(0u), tac, 4u);
    urdos_der_out_head(out, CTX_C(1u), device);
    if (matching_id != NULL && matching_id->data != NULL) {
        urdos_der_out_value(out, CTX(0u), matching_id->data, matching_id->len);
    }
    urdos_der_out_head(out, CTX_C(0u), whole);
}

uint8_t urdos_esipa_metadata_check(urdos_card *card, const uint8_t *metadata, size_t len)
{
    urdos_es10_metadata m;
    urdos_es10_operator_id owner;
    urdos_es10_status status = urdos_es10_metadata_decode(metadata, len, &m);
    size_t rat_len = 0u;
    unsigned n;
    unsigned ppr;

    if (status == URDOS_ES10_RESULT && m.result == URDOS_ES10_REASON_PPR_NOT_ALLOWED) {
        /* A rule the metadata's own codec refuses (PPR1 or PPR2 on a profile of class test, clause 2.9.1). */
        return URDOS_ESIPA_CANCEL_PPR;
    }
    if (status != URDOS_ES10_FINE && status != URDOS_ES10_RESULT) {
        /* Metadata that does not read as a StoreMetadataRequest cannot be verified (undefinedReason). */
        return URDOS_ESIPA_CANCEL_UNDEFINED;
    }
    /* Step 7: "the LPAd SHALL check if the ProfileMetadata contains PPR(s)"; none (pprUpdateControl is no rule): verified. */
    if ((m.profile.present & URDOS_ES10_HAS_PPR) == 0u ||
        (m.profile.ppr & ((1u << URDOS_ES10_PPR1) | (1u << URDOS_ES10_PPR2))) == 0u) {
        return 0u;
    }
    /*
     * Step 7a: a removable eUICC and an LPAd that "does not support download of Profiles with PPRs regardless of the RAT":
     * not this IPAe, which takes the card's RAT. Step 8 needs the Profile Owner the RAT's rules are read against (clause
     * 2.9.2.1), one Profile Owner without wildcard digits ("the mccMnc field SHALL not specify any wildcard ('E') digits",
     * SGP.22 v2.7 page 181), as the eUICC's Profile Policy Enabler holds it (core/src/rsp_session.c policy_enabler).
     */
    if (m.profile.owner == NULL || !urdos_es10_operator_id_decode(m.profile.owner, m.profile.owner_len, &owner)) {
        return URDOS_ESIPA_CANCEL_PPR;
    }
    for (n = 0u; n < URDOS_ES10_MCC_MNC; n++) {
        if ((owner.mcc_mnc[n] & 0x0Fu) == 0x0Eu || (owner.mcc_mnc[n] >> 4) == 0x0Eu) {
            return URDOS_ESIPA_CANCEL_PPR;
        }
    }
    /* Step 7b: "the LPAd SHALL request the Rules Authorisation Table from the eUICC by calling ES10b.GetRAT". */
    if (!urdos_rat_load(card->platform, card->isdr.work, sizeof(card->isdr.work), &rat_len)) {
        return URDOS_ESIPA_CANCEL_PPR;
    }
    /* Step 8: "If one or more PPR(s) are not allowed, the LPAd SHALL continue ... with reason code 'PPR not allowed'". */
    for (ppr = URDOS_ES10_PPR1; ppr <= URDOS_ES10_PPR2; ppr++) {
        if ((m.profile.ppr & (1u << ppr)) != 0u && !urdos_rat_allows(card->isdr.work, rat_len, ppr, &owner)) {
            return URDOS_ESIPA_CANCEL_PPR;
        }
    }
    /* Step 7c: "If the ProfileMetadata contains PPR1 and an Operational Profile is installed ... 'PPR not allowed'". */
    if ((m.profile.ppr & (1u << URDOS_ES10_PPR1)) != 0u && urdos_isdr_operational_installed(card, URDOS_PROFILE_SLOT_NONE)) {
        return URDOS_ESIPA_CANCEL_PPR;
    }
    return 0u;
}

bool urdos_esipa_own_checks_on(const urdos_card *card)
{
    /*
     * On C23's route the IPA builds ctxParams1 and verifies the Profile Metadata whatever the build
     * declares: "the IPA SHALL build the ctxParams1 data object" (SGP.32 v1.3 clause 3.2.3.1
     * step 5) and "SHALL verify the Profile Metadata" (step 10); no eIM stands between to do either.
     */
    return URDOS_ESIPA_IPA_CHECKS || card->ipae.esipa.own_checks || card->ipae.esipa.direct.route;
}
