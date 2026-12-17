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
 * UrdOS: the activation of the IPAe (SGP.32 v1.3 clause 3.8.4) and what a new session leaves of its state.
 *
 * Kept apart from the chain (core/src/ipae.c) so that the ISD-R and the toolkit runtime, which call these, do not pull
 * the chain and its TLS client into a build that does not list the IPAe.
 */
#include <string.h>

#include "internal.h"
#include "urdos/ipae.h"
#include "urdos/wipe.h"

bool urdos_ipae_supported(const urdos_card *card)
{
    /*
     * The IPAe is the ISD-R's: a card that is a file system alone has neither. MEP: the IPAe runs on eSIM
     * Port 0 alone; SGP.32 v1.3 has one IPA for the IoT Device and no eSIM Port.
     */
    return card->platform != NULL && card->mep_port == 0u && urdos_toolkit_application_of(URDOS_IPAE_OWNER) != NULL;
}

bool urdos_ipae_active(const urdos_card *card)
{
    /*
     * Clause 3.8.4: "If the IoT Device indicates that IPAd is not supported, the eUICC SHALL activate the IPAe, if
     * supported by the eUICC", and when it indicates IPAd support "and the IPAd does not send an IpaeActivationRequest, the
     * eUICC SHALL NOT activate the IPAe". A terminal that sent no TERMINAL CAPABILITY, or one without tag '84', indicates
     * no IPAd (clause 3.8.2 Table 6).
     */
    if (!urdos_ipae_supported(card)) {
        return false;
    }
    return card->ipae.requested || (urdos_isdr_declared(card) & URDOS_DEVICE_IPAD) == 0u;
}

bool urdos_ipae_holds(const urdos_card *card)
{
    const urdos_ipae *p = &card->ipae;

    if (!urdos_ipae_active(card)) {
        return false;
    }
    /* An injected session (SGP.32 v1.3 clause 3.1.1.2) is one of the IPAe's own from its connection on. */
    if (p->injecting) {
        return true;
    }
    switch (p->step) {
    case URDOS_IPAE_IDLE:
    case URDOS_IPAE_REARM:
    case URDOS_IPAE_ARM_FIRST:
    case URDOS_IPAE_CLOSED:
    case URDOS_IPAE_LISTEN_OPEN:
    case URDOS_IPAE_LISTEN_CLOSE:
        /*
         * Between attempts: no session, unless the attempt that ended owed the next part of a direct download at once
         * (urdos_ipae_esipa.hop_owed set `owed`, and the hop says which part): that part belongs to the session that owes it.
         */
        return p->owed && p->esipa.direct.hop != (uint8_t)URDOS_ESIPA_HOP_NONE;
    default:
        /* ARM (an attempt's start), IMEI, PLACE, CLOCK, the DNS and eIM steps, YIELD: the attempt runs. */
        return true;
    }
}

void urdos_ipae_clear(urdos_card *card, bool keep_request)
{
    bool requested = keep_request && card->ipae.requested;

    /*
     * A live TLS session ends before its state goes (a reset, a change of profiles, the TERMINAL PROFILE after a REFRESH):
     * urdos_tls_end gives its memory back to the arena, which a wipe alone would leave taken. The
     * session's client is reached through the pointer its begin left, so that this file needs no TLS client in a build
     * without the IPAe.
     */
    if (card->ipae.tls_live && card->ipae.tls_ops != NULL && card->ipae.tls_ops->end != NULL) {
        card->ipae.tls_ops->end(&card->ipae.tls);
    }
    /*
     * The eUICC's RSP session of a download of the IPAe's own (known by its challenge, core/src/esipa_download.c) ends
     * with the state that owns it: a change of profiles without REFRESH clears the IPAe and leaves the ISD-R alone, and that
     * session would stay with nobody to end it. An ISD-P it was making goes at the next start's recovery (urdos_rsp_end).
     */
    if (card->ipae.esipa.download.state == (uint8_t)URDOS_ESIPA_DL_LIVE && card->isdr.session.state != (uint8_t)URDOS_RSP_IDLE &&
        memcmp(card->isdr.session.challenge, card->ipae.esipa.download.challenge, sizeof(card->ipae.esipa.download.challenge)) == 0) {
        urdos_rsp_end(card);
    }
    /* The rest, the keys of a session that was ended among it, wiped (urdos/tls_client.h). */
    urdos_wipe(&card->ipae, sizeof(card->ipae));
    card->ipae.requested = requested;
}

/*
 * IpaeActivationRequest ::= [66] SEQUENCE { ipaeOption BIT STRING { activateIpae(0) } }, and its response
 * IpaeActivationResponse ::= [66] SEQUENCE { ipaeActivationResult INTEGER { ok(0), notSupported(1) } } (clause 3.8.4; the
 * module has AUTOMATIC TAGS and EXTENSIBILITY IMPLIED, so the members are [0] and a later member is passed over).
 */
urdos_sw urdos_ipae_activation(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    static const urdos_der_tag members[] = { URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u) };
    urdos_der_item request;
    urdos_der_item option;
    urdos_der_walk walk;
    urdos_der_bits bits;
    uint32_t mask;
    bool supported = urdos_ipae_supported(card);
    size_t mark;

    if (urdos_der_in_whole(card->isdr.request, request_len, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0x42u), &request) != URDOS_DER_FITS) {
        return URDOS_SW_INCORRECT_DATA;
    }
    urdos_der_walk_begin(&walk, request.value, request.length);
    if (!urdos_der_walk_take(&walk, members[0], &option) || !urdos_der_in_bits(option.value, option.length, true, &bits)
        || urdos_der_walk_end(&walk, members, 1u, URDOS_DER_AGAIN_BY_TAG, NULL) != URDOS_DER_FITS) {
        return URDOS_SW_INCORRECT_DATA;
    }
    mask = urdos_der_bits_mask(bits, NULL);
    /*
     * The IPAe is activated when the request asks for it and the eUICC has one. A request without activateIpae asks for
     * nothing and changes nothing; the clause gives no way to deactivate it but a new card session
     * (its NOTE). The events the IPAe asks for are owed to the terminal at once when the activation changed them.
     */
    if (supported && (mask & 1u) != 0u && !card->ipae.requested) {
        card->ipae.requested = true;
        urdos_toolkit_events_changed(card);
    }
    mark = urdos_der_out_mark(out);
    urdos_der_out_unsigned(out, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), supported ? 0u : 1u);
    urdos_der_out_head(out, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0x42u), mark);
    return out->ok ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

const char *urdos_ipae_reason_name(uint8_t reason)
{
    static const char *const names[] = {
#define URDOS_IPAE_REASON_NAME(name, text) text,
        URDOS_IPAE_REASON_TABLE(URDOS_IPAE_REASON_NAME)
#undef URDOS_IPAE_REASON_NAME
    };

    return (reason < URDOS_IPAE_REASON_COUNT) ? names[reason] : "no reason of this build";
}
