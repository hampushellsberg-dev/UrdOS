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
 * UrdOS: the UrdOS alternatives of SGP.32 v1.3's eUICC Package, the terminal's "poll now",
 * and the capability element of EUICCInfo2. The module is asn1/urdos-sgp32-extensions.asn;
 * the register page eim-integration.md says how an eIM uses them.
 *
 * SGP.32 v1.3's module is EXTENSIBILITY IMPLIED (pages 15 and 203), so its CHOICE types Eco, Psmo and EuiccResultData take
 * further alternatives. Each UrdOS alternative bears a PRIVATE-class tag, which no GSMA alternative of those types bears
 * (the module's own PRIVATE tags are [PRIVATE 1] and [PRIVATE 3], outside them), so no later GSMA tag can meet one:
 *
 *   Eco  ipaeReadSettings     [PRIVATE 16] 'F0'   EuiccResultData ipaeReadSettingsResult     [PRIVATE 16] 'F0'
 *   Eco  ipaeSetSettings      [PRIVATE 17] 'F1'   EuiccResultData ipaeSetSettingsResult      [PRIVATE 17] 'F1'
 *   Psmo ipaeExecuteFallback  [PRIVATE 18] 'F2'   EuiccResultData ipaeExecuteFallbackResult  [PRIVATE 18] 'D2'
 *   Psmo ipaeProfileRollback  [PRIVATE 19] 'F3'   EuiccResultData ipaeProfileRollbackResult  [PRIVATE 19] 'D3'
 *   EUICCInfo2 urdosExtensions [PRIVATE 20] 'F4'  (the capability element)
 *   STORE DATA to the ISD-R: PollNowRequest / PollNowResponse [PRIVATE 96] 'FF60' (unsigned, the terminal's only)
 *
 * The alternatives are signed, counted and verified as every eUICC Package is (clause 5.9.1, core/src/eim_package.c), and
 * come either way the package comes: ESipa's GetEimPackage to the IPAe, or ES10b LoadEuiccPackage ('BF51') from an IPAd.
 * A card built without the IPAe reads them as any alternative it does not know: processingTerminated with
 * unknownOrDamagedCommand (clause 5.9.1).
 */
#ifndef URDOS_IPAE_EXT_H
#define URDOS_IPAE_EXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/der_out.h"
#include "urdos/eim.h"
#include "urdos/eim_codec.h"
#include "urdos/sw.h"

struct urdos_card;

/* The module's version (asn1/urdos-sgp32-extensions.asn: the V1 of its name, UrdosSgp32ExtensionsV1; it has no OID) and the capability's. */
#define URDOS_EXT_MODULE_VERSION 1u

/* X(NAME, the PRIVATE tag number, ECO or PSMO, the bit in the capability element's operations): every alternative. */
#define URDOS_EXT_OPERATION_TABLE(X)          \
    X(READ_SETTINGS, 16u, ECO, 0u)            \
    X(SET_SETTINGS, 17u, ECO, 1u)             \
    X(EXECUTE_FALLBACK, 18u, PSMO, 2u)        \
    X(PROFILE_ROLLBACK, 19u, PSMO, 3u)

/* An operation's kind (urdos_eim_operation.kind): 0x200 and the tag number; a result's (urdos_eim_result.kind): 0x80 on. */
#define URDOS_EXT_KIND 0x200u
#define URDOS_EXT_RESULT 0x80u
enum {
#define X(NAME, NUMBER, LIST, BIT) URDOS_EXT_OP_##NAME = (int)(URDOS_EXT_KIND | (NUMBER)),
    URDOS_EXT_OPERATION_TABLE(X)
#undef X
};
enum {
#define X(NAME, NUMBER, LIST, BIT) URDOS_EXT_RESULT_##NAME = (int)(URDOS_EXT_RESULT + (BIT)),
    URDOS_EXT_OPERATION_TABLE(X)
#undef X
};
#define URDOS_EXT_CAPABILITY_TAG 20u
#define URDOS_EXT_POLL_NOW_TAG 96u

/*
 * X(SET, NAME, VALUE): the result codes of the alternatives. ipaeExecuteFallbackResult takes ExecuteFallbackMechanism's
 * (clause 5.9.20) and ipaeProfileRollbackResult ProfileRollback's cmdResult (clause 5.9.16), so that an eIM reads each as
 * SGP.32 has it; ipaeSetSettingsResult and PollNowResponse are UrdOS's.
 */
#define URDOS_EXT_CODE_TABLE(X)                         \
    X(SET_SETTINGS, OK, 0)                              \
    X(SET_SETTINGS, OUT_OF_RANGE, 1)                    \
    X(SET_SETTINGS, NOT_CONSISTENT, 2)                  \
    X(SET_SETTINGS, NOTHING_TO_SET, 3)                  \
    X(SET_SETTINGS, UNDEFINED_ERROR, 127)               \
    X(POLL_NOW, OK, 0)                                  \
    X(POLL_NOW, IPAE_NOT_ACTIVE, 1)                     \
    X(POLL_NOW, IPAE_CLOSED, 2)                         \
    X(POLL_NOW, ATTEMPT_UNDER_WAY, 3)                   \
    X(POLL_NOW, NO_SERVICE, 4)                          \
    X(POLL_NOW, UNDEFINED_ERROR, 127)
enum {
#define X(SET, NAME, VALUE) URDOS_EXT_##SET##_##NAME = (VALUE),
    URDOS_EXT_CODE_TABLE(X)
#undef X
};

/*
 * An alternative of Psmo (eco false) or Eco (eco true), when `item` bears one of the PRIVATE tags above: true, with
 * *status FINE or DAMAGED and the operation filled. False: no UrdOS alternative (the caller reads it as SGP.32's).
 */
bool urdos_ext_read(const urdos_der_item *item, bool eco, urdos_eim_operation *operation, urdos_eim_status *status);
/* A UrdOS result alternative (result->kind from URDOS_EXT_RESULT on): its encoding; the output is void for a code it does not have. */
void urdos_ext_put_result(urdos_der_out *out, const urdos_eim_result *result);
/* One UrdOS operation of a package (core/src/eim_package.c), its result into `result`. */
urdos_eim_step urdos_ext_execute(struct urdos_card *card, urdos_eim_run *run, const urdos_eim_operation *operation, urdos_eim_result *result);
/* Whether a result code is one of the set (the encoder's check). */
bool urdos_ext_code_known(uint8_t kind, uint8_t code);

/*
 * EUICCInfo2's urdosExtensions [PRIVATE 20] (core/src/es10_info.c writes it): present on an eUICC with the IPAe (absent
 * without it, core/src/isdr.c), in the answer to GetEUICCInfo2 and so to IpaEuiccDataRequest's 'BF22'; the operations the
 * card has (bit n of the table above); pollNow.
 */
uint32_t urdos_ext_operations(const struct urdos_card *card);

/*
 * STORE DATA 'FF60' to the ISD-R: PollNowRequest ::= [PRIVATE 96] SEQUENCE {}; the answer PollNowResponse
 * ::= [PRIVATE 96] SEQUENCE { pollNowResult [0] INTEGER }. On ok the IPAe owes an attempt, and its next
 * proactive command follows the answer ('91 XX'). The caller answers '6A88' on a card without the IPAe.
 */
urdos_sw urdos_ipae_poll_now(struct urdos_card *card, size_t request_len, urdos_der_out *out);

#endif
