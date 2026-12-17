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
 * UrdOS: the LPA in the eUICC (LPAe) as the ISD-R meets it: its activation and its
 * declaration (GSMA SGP.22 v2.7 clauses 2.4.8, 5.7.1, 5.11 and Annex C.4; coverage row A93).
 *
 * SGP.22 v2.7 clause 5.7.1 (page 197): 'E0' of the ISD-R's FCI carries lpaeSupport { lpaeUsingCat(0), lpaeUsingScws(1) }
 * OPTIONAL, and "If the Device supports the requirements for an option of the LPAe ... and the eUICC indicated support for
 * that option ..., the Device MAY activate this option by sending an LpaeActivationRequest to the ISD-R", tag 'BF42'.
 * SGP.32 v1.3 clause 3.8.4 (pages 99 and 100) gives the same tag to IpaeActivationRequest. The two are told apart by what
 * the Device declared in TERMINAL CAPABILITY (SGP.22 v2.7 clause 3.4.2 tag '83', SGP.32 v1.3 clause 3.8.2 tag '84';
 * urdos_lpae_request_is_sgp22).
 *
 * What the LPAe itself is (LPDe, LDSe, LUIe: "The technical implementation of LPAe is
 * up to the EUM", clause 2.4.8) is not built: the LUIe on the toolkit runtime needs
 * the proactive commands and the envelope of Annex C.4, which the C toolkit runtime
 * does not issue, and the SCWS option a Smartcard Web Server, which nothing in the
 * card has. The card declares no option and answers every activation notSupported(1).
 */
#ifndef URDOS_LPAE_H
#define URDOS_LPAE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/der_out.h"
#include "urdos/sw.h"

/* The named bits of lpaeSupport and of lpaeOption, as a mask: bit n of the BIT STRING is 1 << n. */
#define URDOS_LPAE_CAT 0x01u  /* lpaeUsingCat(0), activateCatBasedLpae(0) */
#define URDOS_LPAE_SCWS 0x02u /* lpaeUsingScws(1), activateScwsBasedLpae(1) */

/* X(name, value): lpaeActivationResult (clause 5.7.1), whole. */
#define URDOS_LPAE_RESULTS(X) \
    X(OK, 0u)                 \
    X(NOT_SUPPORTED, 1u)

typedef enum {
#define URDOS_LPAE_RESULT_ENUM(name, value) URDOS_LPAE_##name = (value),
    URDOS_LPAE_RESULTS(URDOS_LPAE_RESULT_ENUM)
#undef URDOS_LPAE_RESULT_ENUM
} urdos_lpae_result;

/* The options of the LPAe this card has, as a mask (none in this version): lpaeSupport of 'E0' and what an activation may ask. */
uint8_t urdos_lpae_support(const urdos_card *card);
/*
 * lpaeSupport for 'E0' (SGP.22 v2.7 clause 5.7.1): the BIT STRING with its named bits and no trailing zero
 * bit, under the universal tag '03', as asn1tools writes the type from pySim's module (tests/vectors/lpae.inc
 * VEC_E0_CAT); nothing when the card has no option ("OPTIONAL"). core/src/isdr.c fci() writes it.
 */
void urdos_lpae_support_encode(urdos_der_out *out, const urdos_card *card);

/*
 * Whether a 'BF42' is SGP.22 v2.7's LpaeActivationRequest: the Device declared one of LUId, LPDd and LDSd ('83') and not the
 * IPAd ('84' b1). A Device that declared the IPAd, or nothing, sends SGP.32 v1.3's IpaeActivationRequest.
 */
bool urdos_lpae_request_is_sgp22(const urdos_card *card);

/* LpaeActivationRequest ::= [66] SEQUENCE { lpaeOption BIT STRING {...} }: the options asked, as a mask. False: not the type whole. */
bool urdos_lpae_decode(const uint8_t *request, size_t len, uint8_t *options);
/* LpaeActivationResponse ::= [66] SEQUENCE { lpaeActivationResult INTEGER {ok(0), notSupported(1)} }; another value is refused. */
void urdos_lpae_encode(urdos_der_out *out, uint8_t result);

/*
 * LpaeActivation, 'BF42' read as SGP.22's (core/src/isdr.c hands it here when urdos_lpae_request_is_sgp22,
 * else to urdos_ipae_activation). ok(0) when the card has every option asked, which is then active for the
 * card session; notSupported(1) and nothing activated otherwise. The IPAe is never touched by it.
 */
urdos_sw urdos_lpae_activation(urdos_card *card, size_t request_len, urdos_der_out *out);
/* Whether an option was activated in this card session. */
bool urdos_lpae_active(const urdos_card *card, uint8_t option);
/* A new card session: nothing activated (card.c, beside urdos_ipae's own start). */
void urdos_lpae_start(urdos_card *card);

#endif
