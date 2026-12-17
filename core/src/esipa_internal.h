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
 * UrdOS: what core/src/esipa.c (the ESipa client) and core/src/esipa_download.c (its indirect profile download)
 * share: the in-process call of an ES10 function, the composing of a request in the client's buffer, and the client's turns
 * that the download takes.
 */
#ifndef URDOS_ESIPA_INTERNAL_H
#define URDOS_ESIPA_INTERNAL_H

#include "internal.h"
#include "urdos/esipa.h"
#include "urdos/ipae.h"

/*
 * One ES10 function of the ISD-R run in process, in a transaction of the card's own (core/src/esipa.c): the request in
 * card->isdr.request, the response into card->isdr.response through `out`. False: the transaction could not be begun, or
 * the storage did not keep what the function answered '90 00' for.
 */
bool urdos_esipa_in_process(urdos_card *card, urdos_sw (*function)(urdos_card *, size_t, urdos_der_out *), uint32_t tag_number, size_t len,
                            urdos_der_out *out, urdos_sw *sw);
/* A writer over the body's part of the client's buffer, and the request composed around what it wrote (`phase` the exchange). */
void urdos_esipa_body_begin(urdos_esipa *s, urdos_der_out *w);
bool urdos_esipa_compose(urdos_card *card, const urdos_der_out *body, uint8_t phase);
bool urdos_esipa_card_eid(const urdos_card *card, uint8_t eid[16]);
/* The ISD-R's buffers are the IPAe's now (no command chain, no RSP session of a device's IPAd). */
bool urdos_esipa_isdr_free(const urdos_card *card);
/* A change's marks stand (a switch waits for its REFRESH). */
bool urdos_esipa_switch_waits(const urdos_card *card);
/* The marks stand: the REFRESH goes out, or is owed when the slot is taken. */
void urdos_esipa_refresh_follows(urdos_card *card);
/* A state change owed (cause) to every entry but `index`, or entry `index` told (URDOS_IPAE_CAUSE_NONE), in an own transaction. */
bool urdos_esipa_own_change(urdos_card *card, uint8_t cause, uint8_t index);
/* The entry of the session's eIM (core/src/eim_codec.c), read into the ISD-R's work buffer. */
struct urdos_eim_stored;
bool urdos_esipa_session_entry(urdos_card *card, struct urdos_eim_stored *stored);
/* What follows a whole answer: the next request of the session, or its end. */
urdos_ipae_answer urdos_esipa_then(urdos_card *card);
/* ProvideEimPackageResult with eimPackageResultResponseError `code`. */
/* A74: the compact forms of clause 5.14 are used (minimizeEsipaBytes declared, or the tests' seam). */
bool urdos_esipa_compact_on(const urdos_card *card);
/* The IPAe builds ctxParams1 and verifies the Profile Metadata (URDOS_ESIPA_IPA_CHECKS, or the seam). */
bool urdos_esipa_own_checks_on(const urdos_card *card);
urdos_ipae_answer urdos_esipa_provide_error(urdos_card *card, const urdos_esipa_octets *transaction_id, uint8_t code);

/* ---- the download (core/src/esipa_download.c) ---- */

/* A profileDownloadTriggerRequest from GetEimPackage (the answer in the client's buffer). */
urdos_ipae_answer urdos_esipa_download_start(urdos_card *card, const urdos_esipa_package_answer *got);
/* A whole answer to one of the download's exchanges but the package's (phases INITIATE, AUTHENTICATE, CANCEL, REPORT). */
urdos_ipae_answer urdos_esipa_download_answered(urdos_card *card);
/* Octets of the answer to ESipa.GetBoundProfilePackage (none: work on what is held). */
urdos_ipae_answer urdos_esipa_download_stream(urdos_card *card, const uint8_t *in, size_t len);
size_t urdos_esipa_download_want(const urdos_card *card);
/* The eUICC's RSP session is the download's. */
bool urdos_esipa_download_ours(const urdos_card *card);
/* The attempt ended: the download's RSP session, when it is still there, is ended in a transaction of the card's own. */
void urdos_esipa_download_ended(urdos_card *card);
/*
 * The link lost under the download (SGP.32 v1.3 clause 3.2.3.2 step 20): a package that had begun is cancelled in the eUICC
 * and its ESipa.CancelSession kept (urdos_esipa_cancel). Only with the ISD-R's buffers free: it runs a function in process.
 */
void urdos_esipa_download_lost(urdos_card *card);
/* The kept ESipa.CancelSession composed as the session's first request; false when none is owed to this eIM. */
bool urdos_esipa_cancel_again(urdos_card *card);
/* C23: the direct download is built in (URDOS_ESIPA_DIRECT or the seam); its first request on the route. */
bool urdos_esipa_direct_on(const urdos_card *card);
bool urdos_esipa_direct_initiate(urdos_card *card);

#endif
