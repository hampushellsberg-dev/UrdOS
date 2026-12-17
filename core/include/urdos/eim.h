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
 * UrdOS: the eIM's side of the eUICC (GSMA SGP.32 v1.3): the eIM configuration it
 * keeps, the eUICC Packages it runs, and the IPA's own functions. The CONTRACT
 * between the three pieces; each piece implements its part in a file of its own:
 *
 *   core/src/eim_config.c  the configuration: AddInitialEim, GetEimConfigurationData, the eIM part of
 *                                        eUICCMemoryReset, and the four eCOs
 *   core/src/eim_package.c  LoadEuiccPackage: the envelope, the checks in the order of clause 5.9.1, the
 *                                        atomic package, the signed result, its delivery
 *   core/src/psmo.c  the nine PSMOs, and the IPA's functions ImmediateEnable, ProfileRollback,
 *                                        ConfigureImmediateProfileEnabling, ExecuteFallbackMechanism,
 *                                        ReturnFromFallback, GetConnectivityParameters
 *
 * The codec is core/src/eim_codec.c (urdos/eim_codec.h): every
 * request is decoded and every response encoded there, so none
 * of the three pieces reads or writes DER of these types itself.
 *
 * This header also holds: processingTerminated behind a STOP only when an operation is
 * left (urdos_eim_step), the run's disabled_one and counter_set, urdos_psmo_rollback_reset
 * and urdos_eim_result_issue, and each buffer of a package its own (urdos_eim_run).
 */
#ifndef URDOS_EIM_H
#define URDOS_EIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/der_out.h"
#include "urdos/eim_codec.h"
#include "urdos/platform.h"
#include "urdos/sw.h"

/*
 * ---- the ES10 functions (one shape: the ISD-R's dispatch in core/src/isdr.c, `built()`) ----
 *
 * Each takes the request in card->isdr.request, request_len octets of it, and writes its response into `out`, as every
 * function of that table does. They go into `built()`; a build may do so on its own to test
 * through APDUs, and hands that change back as a diff.
 */
urdos_sw urdos_eim_add_initial(urdos_card *card, size_t request_len, urdos_der_out *out);        /* 'BF57' */
urdos_sw urdos_eim_get_configuration(urdos_card *card, size_t request_len, urdos_der_out *out);  /* 'BF55' */
urdos_sw urdos_eim_load_package(urdos_card *card, size_t request_len, urdos_der_out *out);       /* 'BF51' */
urdos_sw urdos_eim_immediate_enable(urdos_card *card, size_t request_len, urdos_der_out *out);   /* 'BF5A' */
urdos_sw urdos_eim_rollback(urdos_card *card, size_t request_len, urdos_der_out *out);           /* 'BF58' */
urdos_sw urdos_eim_configure_immediate(urdos_card *card, size_t request_len, urdos_der_out *out); /* 'BF59' */
urdos_sw urdos_eim_execute_fallback(urdos_card *card, size_t request_len, urdos_der_out *out);   /* 'BF5D' */
urdos_sw urdos_eim_return_from_fallback(urdos_card *card, size_t request_len, urdos_der_out *out); /* 'BF5E' */

/*
 * eUICCMemoryReset ('BF64', clause 5.9.5) is the ISD-R's today (isdr.c memory_reset_sgp32). Its resetEimConfigData
 * part is the eIM configuration's: this is called from there, inside the reset's transaction. The association token's
 * counter is not reset (clause 2.11.1.1.1). False: the storage refused.
 */
bool urdos_eim_config_reset(urdos_platform *platform);
/* Whether any eIM is configured: resetEimResult (clause 5.9.5, ok or nothingToDelete) and clause 5.9.17's first check. */
bool urdos_eim_config_any(const urdos_platform *platform);

/*
 * ---- the eIM configuration, read by the package ----
 *
 * Stored on the platform (urdos/platform.h items EIM_CONFIG 0x700C and EIM_TOKEN 0x700D, sized by), each entry
 * with its index. Every write is made inside the caller's transaction of the platform and kept or undone with it.
 */
/*
 * The eIMs the card holds. SGP.31 v1.3 EUICCF32 asks that the eUICC can be associated with "zero, only one, or
 * multiple eIMs"; SGP.33-1 v1.2 4.2.30.2 #03 has two at once; two more leave room to add the successor of each before
 * it is deleted (SGP.32 v1.3 clause 2.10.1 NOTE1).
 */
#define URDOS_EIM_CONFIGS_MAX 4u

/* One entry as stored, its octets in the caller's buffer (urdos_eim_config_read). */
typedef struct urdos_eim_stored {
    uint8_t index;
    urdos_eim_config config; /* as urdos/eim_codec.h has it; its octets point into the caller's buffer */
} urdos_eim_stored;

/* The index of the entry whose eimId is these octets; false when there is none. */
bool urdos_eim_config_find(const urdos_platform *platform, const uint8_t *eim_id, size_t len, uint8_t *index);
/* The entry at `index` into `buffer` (`cap` octets: URDOS_EIM_STORED_MAX holds any). False: no entry, or it does not fit. */
/*
 * The octets of one entry's strings at the most (core/src/eim_config.h has each member's bound): what the ISD-R's
 * response of 2048 octets leaves for them beside the 48 octets of heads of a GetEimConfigurationData that answers it.
 */
#define URDOS_EIM_STORED_MAX 2000u
bool urdos_eim_config_read(const urdos_platform *platform, uint8_t index, urdos_eim_stored *stored, uint8_t *buffer, size_t cap);
/* The entry's counterValue set (clause 5.9.1: "set last", inside the package's transaction). */
bool urdos_eim_counter_write(urdos_platform *platform, uint8_t index, uint32_t counter);

/*
 * ---- the operations of a package (the loader calls, the functions do) ----
 */

/* What one operation did. */
typedef enum {
    URDOS_EIM_STEP_DONE = 0, /* its result is filled; the package goes on with the next */
    /*
     * Its result is filled with an error the text has the package stop at: the operations after it are
     * not done (clause 5.9.1: "terminate processing of the remaining command sequence and generate
     * euiccResultData containing processingTerminated"). core/src/eim_package.c writes
     * processingTerminated undefinedError behind it only when an operation is left after the stopped
     * one, and not behind a result that is processingTerminated itself (SGP.33-1 v1.2's
     * MTD_EUICC_PKG_TERMINATED is that result, and a single failing operation has its own result alone).
     */
    URDOS_EIM_STEP_STOP,
    URDOS_EIM_STEP_FAILED /* the storage refused: the whole package is undone, the counter with it (clause 5.9.1) */
} urdos_eim_step;

/*
 * The operations one package may carry: a result for each is held while the package runs. A package with more exceeds
 * "the eUICC capacity" and is answered euiccPackageErrorUnsigned with sizeOverflow (GSMA SGP.32 v1.3 clause 5.9.1).
 */
#define URDOS_EIM_PACKAGE_OPERATIONS_MAX 16u

/* What a package's operations share. core/src/eim_package.c makes it, the executors read and change it. */
typedef struct urdos_eim_run {
    uint8_t eim_index;     /* the entry of the eIM that signed the package */
    bool enabled_one;      /* an enable was done in this package: a second fails */
    bool disabled_one;     /* a disable was done in this package: its mark "to be disabled" is this package's own */
    /*
     * A mark that needs REFRESH was made: "to be disabled", "to be enabled", "to be disabled and deleted" (clause 3.3.1
     * step 8a). A delete alone marks "to be deleted" without it (step 8b) and leaves this clear.
     */
    bool changed_state;
    /*
     * An updateEim set the signing eIM's own counterValue: it keeps that value,
     * and the package's last write of the counter (clause 5.9.1) is not made.
     */
    bool counter_set;
    /*
     * Room for a result's content (listProfileInfo's ProfileInfo values, getRAT's rules, listEim's list), handed out by
     * card->isdr.results, a buffer no other part of a package writes, so that each content stays until the
     * result is signed. An executor writes from scratch_used on and adds what it took; its other reads (metadata, the
     * RAT, an entry) go to card->isdr.work, which holds nothing across operations.
     */
    uint8_t *scratch;
    size_t scratch_len;
    size_t scratch_used;
    /*
     * ipaeProfileRollback, urdos/ipae_ext.h: the rollback grant as it stood when the package came,
     * before clause 5.9.1's "Reset any authorisation previously granted", and the profile it returns to.
     */
    bool rollback_granted;
    uint8_t rollback_iccid[URDOS_PROFILE_ICCID_LEN];
} urdos_eim_run;

/* One PSMO, its result into `result`. */
urdos_eim_step urdos_psmo_execute(urdos_card *card, urdos_eim_run *run, const urdos_eim_operation *operation, urdos_eim_result *result);
/*
 * The UrdOS PSMOs ipaeExecuteFallback and ipaeProfileRollback (urdos/ipae_ext.h): the switch
 * marked as an enable marks it (clause 3.3.1 step 8a), under ExecuteFallbackMechanism's conditions
 * (clause 5.9.20) and ProfileRollback's (clause 5.9.16) with the grant of run->rollback_granted.
 */
urdos_eim_step urdos_psmo_ipae_fallback(urdos_card *card, urdos_eim_run *run, urdos_eim_result *result);
urdos_eim_step urdos_psmo_ipae_rollback(urdos_card *card, urdos_eim_run *run, urdos_eim_result *result);
/* One eCO, its result into `result`. */
urdos_eim_step urdos_eco_execute(urdos_card *card, urdos_eim_run *run, const urdos_eim_operation *operation, urdos_eim_result *result);

/*
 * "Reset any authorisation previously granted to use the Profile Rollback Mechanism (and any related data)" (SGP.32 v1.3
 * clause 5.9.1): the loader calls it after the counter is checked and before the first operation of any package, PSMOs or
 * eCOs, inside the package's transaction (core/src/psmo.c). False: the storage refused (the package is undone).
 */
bool urdos_psmo_rollback_reset(urdos_card *card);

/*
 * The one way to make a signed eUICC Package Result (core/src/eim_package.c): the next sequence number into
 * `answer`, signed with the card's key for the eIM's CI and its associationToken, kept among the notifications (or,
 * with no room, returned only), into `out`. ProfileRollback's new result (clause 5.9.16) is made by it. The eIM's
 * configuration is read into card->isdr.work, so nothing of the answer and nothing of `out` may lie there. Inside the
 * transaction; a storage that refuses dooms it.
 */
urdos_sw urdos_eim_result_issue(urdos_card *card, uint8_t eim_index, urdos_eim_answer *answer, urdos_der_out *out);

/*
 * What ProfileRollback needs of the package that granted it (clause 5.9.16: "the same eimId, counterValue,
 * eimTransactionId as the result generated for the previous eUICC Package ... eUICCResultData with the same PSMO results
 * ... followed by an additional RollbackProfileResult"): kept by LoadEuiccPackage on the platform when an enable with
 * rollbackFlag was done (core/src/eim_package.c), read back into card->isdr.results by urdos_eim_rollback_basis.
 */
typedef struct urdos_eim_basis {
    uint8_t eim_index;
    uint32_t previous_seq; /* the sequence number of the result it replaces ("remove the previous eUICC Package Result") */
    urdos_eim_answer answer;
    /* the package's results, and one more place for the RollbackProfileResult behind them */
    urdos_eim_result results[URDOS_EIM_PACKAGE_OPERATIONS_MAX + 1u];
} urdos_eim_basis;
/*
 * The initial eIM configuration of an AddInitialEimRequest made on the platform by AddInitialEim's
 * own checks and writes (clause 5.9.4), for urdos-mkimage; inside the caller's transaction. 0:
 * made; else AddInitialEim's error code, or 0xFF for a request that does not read.
 */
uint8_t urdos_eim_add_initial_made(urdos_platform *platform, const uint8_t *request, size_t len);
/* The basis of the last package that granted the rollback; false when there is none or it does not read. */
bool urdos_eim_rollback_basis(urdos_card *card, urdos_eim_basis *basis);
/* The basis dropped, once ProfileRollback used it. False: the storage refused. Inside the transaction. */
bool urdos_eim_rollback_basis_drop(urdos_platform *platform);

#endif
