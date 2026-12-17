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
 * UrdOS: the activation and the declaration of the LPAe (GSMA SGP.22 v2.7
 * clause 5.7.1; coverage row A93). urdos/lpae.h says what each call is.
 */
#include <string.h>

#include "internal.h"
#include "urdos/isdr.h"
#include "urdos/lpae.h"

uint8_t urdos_lpae_support(const urdos_card *card)
{
    /*
     * No option is built (urdos/lpae.h): the LUIe using CAT waits for the toolkit runtime's
     * proactive commands of Annex C.4, the one using SCWS for a Smartcard Web Server.
     */
    (void)card;
    return 0u;
}

void urdos_lpae_support_encode(urdos_der_out *out, const urdos_card *card)
{
    uint8_t support = urdos_lpae_support(card);

    if (support != 0u) {
        urdos_der_out_bits_mask(out, URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 3u), support);
    }
}

bool urdos_lpae_request_is_sgp22(const urdos_card *card)
{
    uint8_t declared = urdos_isdr_declared(card);

    /*
     * SGP.22 v2.7 clause 5.7.1: "If the Device indicates support for LUId, LPDd and LDSd and it does not send an
     * LpaeActivationRequest, the eUICC SHALL not activate the LPAe"; SGP.32 v1.3 clause 3.8.4: "If the IoT Device indicates
     * that IPAd is not supported, the eUICC SHALL activate the IPAe". An SGP.22 Device declares '83' and has no '84'; an
     * IoT Device declares '84' (SGP.32 v1.3 clause 3.8.2: "the tag '84' is used for indicating the IoT Device's support").
     */
    return (declared & (URDOS_DEVICE_LUID | URDOS_DEVICE_LPDD | URDOS_DEVICE_LDSD)) != 0u && (declared & URDOS_DEVICE_IPAD) == 0u;
}

bool urdos_lpae_decode(const uint8_t *request, size_t len, uint8_t *options)
{
    static const urdos_der_tag members[] = { URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u) };
    urdos_der_item top;
    urdos_der_item option;
    urdos_der_walk walk;
    urdos_der_bits bits;
    bool beyond = false;
    uint32_t mask;

    *options = 0u;
    if (request == NULL || urdos_der_in_whole(request, len, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0x42u), &top) != URDOS_DER_FITS) {
        return false;
    }
    /* The module has AUTOMATIC TAGS and EXTENSIBILITY IMPLIED: lpaeOption is [0], a later member is passed over. */
    urdos_der_walk_begin(&walk, top.value, top.length);
    if (!urdos_der_walk_take(&walk, members[0], &option) || !urdos_der_in_bits(option.value, option.length, true, &bits) ||
        urdos_der_walk_end(&walk, members, 1u, URDOS_DER_AGAIN_BY_TAG, NULL) != URDOS_DER_FITS) {
        return false;
    }
    mask = urdos_der_bits_mask(bits, &beyond);
    /* A bit beyond the two the type names is no option of the type (and none of the card): taken as asked, so that it is notSupported. */
    *options = (uint8_t)((mask & (URDOS_LPAE_CAT | URDOS_LPAE_SCWS)) | ((beyond || (mask & ~(uint32_t)(URDOS_LPAE_CAT | URDOS_LPAE_SCWS)) != 0u) ? 0x80u : 0u));
    return true;
}

void urdos_lpae_encode(urdos_der_out *out, uint8_t result)
{
    size_t mark;

    if (result != URDOS_LPAE_OK && result != URDOS_LPAE_NOT_SUPPORTED) {
        urdos_der_out_refuse(out);
        return;
    }
    mark = urdos_der_out_mark(out);
    urdos_der_out_unsigned(out, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), result);
    urdos_der_out_head(out, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0x42u), mark);
}

urdos_sw urdos_lpae_activation(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    uint8_t asked = 0u;
    uint8_t support = urdos_lpae_support(card);
    uint8_t result;

    if (!urdos_lpae_decode(card->isdr.request, request_len, &asked)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /*
     * "the eUICC indicated support for that option": every option asked has to be one the card declared, or nothing is
     * activated (an answer of ok for a part would leave the Device not knowing which). A card with no option answers every
     * request notSupported, an empty one too: it has no LPAe to activate.
     */
    if (support == 0u || (asked & (uint8_t)~support) != 0u) {
        result = URDOS_LPAE_NOT_SUPPORTED;
    } else {
        card->lpae_active = (uint8_t)(card->lpae_active | asked);
        result = URDOS_LPAE_OK;
    }
    urdos_lpae_encode(out, result);
    return out->ok ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

bool urdos_lpae_active(const urdos_card *card, uint8_t option)
{
    return (card->lpae_active & option) != 0u;
}

void urdos_lpae_start(urdos_card *card)
{
    card->lpae_active = 0u;
}
