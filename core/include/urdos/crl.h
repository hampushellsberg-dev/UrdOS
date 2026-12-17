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
 * UrdOS: certificate revocation lists as an eUICC of SGP.22 v3.1 checks them (clauses 4.6 and 5.7.13), and the lower
 * time reference the CRLs of the eSIM CA give it (clause 4.6.3).
 *
 * A version 3 server that says crlStaplingV3Used (sessionContext of AuthenticateServer) hands the card, in crlList,
 * the CRLs of the certificates of its chain that carry a cRLDistributionPoints extension. The card verifies each CRL's
 * signature with the key its authorityKeyIdentifier names (a certificate of the chain, or a CI key it holds), raises
 * its lower time reference with the thisUpdate of the CRLs of the eSIM CA (RootCA and SubCA), holds the time window of
 * every certificate and CRL against it, and for each certificate with distribution points finds the CRL whose scope
 * holds it and looks for its serial number there.
 *
 * LoadCRL of SGP.22 v2.7 (clause 5.7.12), for a v2 peer, is at the end.
 *
 * Everything here works on octets the caller holds; nothing is kept. The lower time reference is the caller's to keep
 * in the store (it "SHALL be updated ... independently of the result of the time checks", clause 4.6.3.1).
 */
#ifndef URDOS_CRL_H
#define URDOS_CRL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/rsp_pki.h"

/*
 * A time of a certificate or a CRL as the number YYYYMMDDHHMMSS (RFC 5280 clause 4.1.2.5: UTCTime YYMMDDHHMMSSZ with
 * YY of 50 and more 19YY, else 20YY; GeneralizedTime YYYYMMDDHHMMSSZ; both in Z and without fractions). False for any
 * other form, and for a month, day, hour, minute or second out of its range.
 */
bool urdos_crl_time(urdos_rsp_span time, uint64_t *out);

/* The most CRLs a crlList is taken with: one for each certificate of a chain of Variant C and one more. */
#define URDOS_CRL_MAX 4u

/*
 * X(NAME, value): what the check answers, the codes of AuthenticateErrorCode it can give (SGP.22 v3.1 clause 5.7.13),
 * and OK. tests/test_rsp_v3.c walks them.
 */
#define URDOS_CRL_RESULTS(X)                       \
    X(OK, 0)                                       \
    X(MISSING_CRL, 9)                              \
    X(INVALID_CRL_SIGNATURE, 10)                   \
    X(REVOKED_CERT, 11)                            \
    X(INVALID_CERT_OR_CRL_TIME, 12)                \
    X(INVALID_CERT_OR_CRL_CONFIGURATION, 13)       \
    X(UNDEFINED_ERROR, 127)

typedef enum {
#define X(NAME, VALUE) URDOS_CRL_##NAME = VALUE,
    URDOS_CRL_RESULTS(X)
#undef X
} urdos_crl_result;

/* The times of one check. `ltr` goes in as the card holds it and comes out raised; the window is TWL and TWH. */
typedef struct {
    uint64_t ltr;
    uint64_t window_low;
    uint64_t window_high;
    bool ltr_raised;
} urdos_crl_times;

/*
 * Clause 5.7.13's checks "If RSP Server indicates crlStaplingV3Used", in its order: the CRLs there (missingCrl), each
 * CRL's signature (invalidCrlSignature), the lower time reference raised, the time window of the chain's certificates
 * and the CRLs (invalidCertOrCrlTime), and for each certificate with distribution points its CRL (missingCrl), the
 * configuration of that CRL (invalidCertOrCrlConfiguration) and its serial number (revokedCert). `chain` is the
 * server's certificate first and otherCertsInChain behind it, each verified before (urdos_rsp_chain_verify).
 */
urdos_crl_result urdos_crl_staple_check(const urdos_rsp_span *chain, size_t chain_count, const urdos_rsp_span *crls, size_t crl_count,
                                        const urdos_rsp_ci_key *trusted, size_t trusted_count, urdos_crl_times *times);

/*
 * Clause 4.6.3.2 without CRLs, for a session of a version 3 server that staples none: the window of the chain's
 * certificates and the lower time reference (OK, or URDOS_CRL_INVALID_CERT_OR_CRL_TIME; URDOS_CRL_UNDEFINED_ERROR for
 * octets that are no certificates).
 */
urdos_crl_result urdos_crl_time_check(const urdos_rsp_span *chain, size_t chain_count, urdos_crl_times *times);

/*
 * The time window of one more certificate of the transaction, held against the window a check made (clause 4.6.3.2:
 * "all Certificates and CRLs of one transaction"): false when it closes the window.
 */
bool urdos_crl_window_holds(urdos_rsp_span certificate, uint64_t window_low, uint64_t window_high);

/*
 * ---- LoadCRL of SGP.22 v2.7 (clause 5.7.12), for a peer of SGP.22 v2 ----
 *
 * The CRL a GSMA CI issues (clause 4.6, Tables 17 and 18), complete, in segments (clause 4.6.1) or a delta CRL, loaded
 * through ES10b. What the card keeps of it is one record (URDOS_CRL_KEPT_LEN octets, laid out below): the internal
 * time reference of clause 4.6.3, per CI key a state (the last CRL number processed, the number of the last complete
 * CRL whole, the parts of the CRL at hand processed) and the revoked certificates as entries of serial number and
 * expiration date. The caller keeps the record: one write of it is steps 3 and 4 of the clause at once ("either both
 * steps SHALL be performed or none of them"). The time reference is LoadCRL's own, apart from the lower time reference
 * of a version 3 server's session (E1's D5, E1b D10).
 *
 * X(NAME, value): LoadCRLResponseError of v2.7 clause 5.7.12 whole, and OK (loadCRLResponseOk). tests/test_rsp_v3.c walks them.
 */
#define URDOS_CRL_LOAD_RESULTS(X)              \
    X(LOAD_OK, 0)                              \
    X(LOAD_INVALID_SIGNATURE, 1)               \
    X(LOAD_INVALID_CRL_FORMAT, 2)              \
    X(LOAD_NOT_ENOUGH_MEMORY_SPACE, 3)         \
    X(LOAD_VERIFICATION_KEY_NOT_FOUND, 4)      \
    X(LOAD_FRESHER_CRL_ALREADY_LOADED, 5)      \
    X(LOAD_BASE_CRL_MISSING, 6)                \
    X(LOAD_UNDEFINED_ERROR, 127)

typedef enum {
#define X(NAME, VALUE) URDOS_CRL_##NAME = VALUE,
    URDOS_CRL_LOAD_RESULTS(X)
#undef X
} urdos_crl_load_result;

/* RFC 5280 clause 5.2.3: "CRL verifiers MUST be able to handle CRLNumber values up to 20 octets"; clause 4.1.2.2 the same for a serial number. */
#define URDOS_CRL_NUMBER_MAX 20u
/* One state per CI key the card holds (URDOS_PLATFORM_CI_KEYS has four records); the entries kept; the parts of one CRL. */
#define URDOS_CRL_KEPT_CIS 4u
#define URDOS_CRL_KEPT_ENTRIES 16u
#define URDOS_CRL_PARTS_MAX 32u
/*
 * The record: [0..7] the time reference YYYYMMDDHHMMSS big-endian (0: none), then the states, then the entries.
 * A state: [0] in use, [1] key identifier length, [2..21] the key identifier, [22] a number processed, [23] its
 * length, [24..43] its magnitude, [44] a complete CRL processed whole, [45] its length, [46..65] its magnitude, [66]
 * id-rsp-totalPartialCrlNumber of the number processed (0: not segmented), [67..70] the parts processed, part p bit
 * p - 1 of the four octets in order from the first.
 * An entry: [0] the state it belongs to, [1] the serial number's length (0: the entry is free), [2..21] its magnitude, [22..29]
 * the expiration date YYYYMMDDHHMMSS big-endian (0 when the segment left it out, clause 4.6 Table 18 NOTE 1).
 */
#define URDOS_CRL_STATE_LEN 71u
#define URDOS_CRL_ENTRY_LEN 30u
#define URDOS_CRL_KEPT_TIME 8u
#define URDOS_CRL_KEPT_LEN (URDOS_CRL_KEPT_TIME + URDOS_CRL_KEPT_CIS * URDOS_CRL_STATE_LEN + URDOS_CRL_KEPT_ENTRIES * URDOS_CRL_ENTRY_LEN)

/* What one LoadCRL leaves: the parts still missing (missingParts), and whether the record and the time reference changed. */
typedef struct {
    uint8_t missing[URDOS_CRL_PARTS_MAX];
    size_t missing_count;
    bool kept_changed;
    bool time_raised;
} urdos_crl_loaded;

/*
 * Clause 5.7.12 on the octets of `crl`, the members of CertificateList (LoadCRLRequest's crl, [0] under AUTOMATIC
 * TAGS): its signature under the CI key its Authority Key Identifier names, its format (clause 4.6), its CRL number
 * against the last one processed, a delta CRL's base; then steps 1 to 4 on `kept` (a record as above; all zero is a
 * card that holds nothing). `kept` is the caller's copy of what it stores, changed in place: it is stored again when the
 * answer is URDOS_CRL_LOAD_OK. On another answer with `time_raised`, step 1 stands and steps 3 and 4 do not: the caller
 * stores its earlier record with the time reference of urdos_crl_kept_time(kept) (urdos_crl_kept_set_time).
 */
urdos_crl_load_result urdos_crl_load(urdos_rsp_span crl, const urdos_rsp_ci_key *trusted, size_t trusted_count, uint8_t kept[URDOS_CRL_KEPT_LEN],
                                     urdos_crl_loaded *loaded);

/* The record's time reference (0: none) and setting it. */
uint64_t urdos_crl_kept_time(const uint8_t kept[URDOS_CRL_KEPT_LEN]);
void urdos_crl_kept_set_time(uint8_t kept[URDOS_CRL_KEPT_LEN], uint64_t time);

/* Whether `kept` lists the certificate of this serial number (an INTEGER's content) issued under the CI key `issuer_key_id`. */
bool urdos_crl_kept_revoked(const uint8_t kept[URDOS_CRL_KEPT_LEN], urdos_rsp_span issuer_key_id, urdos_rsp_span serial);

#endif
