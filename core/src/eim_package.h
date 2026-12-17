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
 * UrdOS: what LoadEuiccPackage (core/src/eim_package.c) bounds. Inside core/src:
 * the tests and the ISD-R read it, nothing outside the core does. Its calls for
 * the other pieces (urdos_eim_result_issue, the rollback basis) are urdos/eim.h's.
 */
#ifndef URDOS_EIM_PACKAGE_H
#define URDOS_EIM_PACKAGE_H

#include <stdbool.h>

#include "urdos/card.h"
#include "urdos/eim.h"
#include "urdos/eim_codec.h"
#include "urdos/isdr.h"
#include "urdos/sw.h"

/* URDOS_EIM_PACKAGE_OPERATIONS_MAX is urdos/eim.h's. */

/*
 * The longest eUICC Package Result the card makes: the room RetrieveNotificationsList reads a kept result into (the
 * request buffer, core/src/notify.c), so that every result kept can be "retrieved at any time by the IPA" (SGP.32
 * v1.3 clause 2.11.2.1). Below URDOS_ISDR_RESPONSE_MAX, so the response is handed out whole from the ISD-R's buffer
 * and never made again. A result that would be longer stops with processingTerminated resultSizeOverflow.
 */
#define URDOS_EIM_PACKAGE_RESULT_MAX URDOS_ISDR_REQUEST_MAX
_Static_assert(URDOS_EIM_PACKAGE_RESULT_MAX <= URDOS_ISDR_RESPONSE_MAX, "a package result fits the ISD-R's response buffer");

/*
 * What every result but a list's takes at the most: addEimResult with an associationToken of 32 bits, 'A8 07 84 05' and
 * five octets (SGP.32 v1.3 clause 2.11.2.1). The room kept for each operation not yet run, so that only an operation
 * that hands out a list can meet the bound.
 */
#define URDOS_EIM_SMALL_RESULT_MAX 9u
/* What the heads of the result can grow by while the list grows: four lengths of one octet becoming three. */
#define URDOS_EIM_RESULT_HEADS_GROWTH 8u

/*
 * X(SET, NAME, provoked, why): the codes of the package's own answers, whole (SGP.32 v1.3 clause 2.11.2.1:
 * EuiccPackageErrorCode, EuiccPackageUnsignedErrorCode, processingTerminated), each answered by the card in the case
 * beside it or named not supported with the reason. tests/test_eim_package.c holds the list to the codec's table
 * (urdos/eim_codec.h) and provokes every row that is answered.
 */
#define URDOS_EIM_PACKAGE_CODES(X)                                                                                              \
    X(PACKAGE_ERROR, INVALID_EID, true, "the eidValue is not the card's EID (clause 5.9.1)")                                  \
    X(PACKAGE_ERROR, REPLAY_ERROR, true, "the counterValue is not above the one stored (clause 5.9.1)")                       \
    X(PACKAGE_ERROR, COUNTER_VALUE_OUT_OF_RANGE, true, "a counterValue beyond 32 bits or below 0 (clause 2.11.1.1.1)")        \
    X(PACKAGE_ERROR, SIZE_OVERFLOW, false, "no step of clause 5.9.1 answers it signed: the size is answered unsigned, first") \
    X(PACKAGE_ERROR, ECALL_ACTIVE, false, "answered while the Emergency Profile is enabled: tests/test_emergency.c (E3-4)")    \
    X(PACKAGE_ERROR, UNDEFINED_ERROR, true, "every sequence number spent, or a store that is not one the card wrote")         \
    X(PACKAGE_UNSIGNED_ERROR, SIZE_OVERFLOW, true, "more operations than URDOS_EIM_PACKAGE_OPERATIONS_MAX (clause 5.9.1)")    \
    X(PACKAGE_UNSIGNED_ERROR, UNDEFINED_ERROR, true, "no key of the card for the eIM's CI, or its entry does not read")      \
    X(TERMINATED, RESULT_SIZE_OVERFLOW, true, "a list beyond URDOS_EIM_PACKAGE_RESULT_MAX (clause 5.9.1)")                    \
    X(TERMINATED, UNKNOWN_OR_DAMAGED_COMMAND, true, "an operation that is unknown or does not read (clause 5.9.1)")          \
    X(TERMINATED, INTERRUPTION, false, "a power loss undoes the package and leaves no result (clause 5.9.1, page 125)")       \
    X(TERMINATED, UNDEFINED_ERROR, true, "behind an operation's own error, while operations are left")

/*
 * ProfileRollback's basis for `answer` (its results, eimId and transaction identifier, the sequence number issue gave it)
 * written whole on the platform, inside the caller's transaction: what LoadEuiccPackage does when an enable with
 * rollbackFlag was done in the package. URDOS_PLATFORM_ERR_FULL: no room for it. The unit tests of the PSMOs keep one the
 * same way after their own run of a package's operations.
 */
urdos_platform_error urdos_eim_rollback_basis_keep(urdos_card *card, const urdos_eim_answer *answer, uint8_t eim_index);

/* The ISD-R's room for a package's results' content and for ProfileRollback's basis (urdos/isdr.h, isdr.results). */
_Static_assert(URDOS_ISDR_RESULTS_MAX >= URDOS_EIM_PACKAGE_RESULT_MAX, "every content a result can carry fits the results' room");

#endif
