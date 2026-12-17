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
 * UrdOS tests: the compact forms of ESipa (GSMA SGP.32 v1.3 clauses 5.14.1 to 5.14.3, 5.14.7, 5.14.8;
 * minimizeEsipaBytes), core/src/esipa_compact.c, against tests/vectors/esipa_compact.inc (asn1tools on the SGP.32 v1.3
 * module, each compact form restored there the way the eIM restores it and held to the eUICC's original). Row A74.
 */

#include <stdint.h>
#include <string.h>

#include "check.h"
#include "urdos/der_out.h"
#include "urdos/esipa.h"

#include "vectors/esipa_compact.inc"

static uint8_t buffer[2048];

/* The writer's output for one value: its length, 0 when it wrote nothing (or wrote while answering false). */
typedef bool (*compactor)(const uint8_t *in, size_t len, urdos_der_out *out);

static void same(const urdos_der_out *out, const uint8_t *expected, size_t expected_len)
{
    size_t len = 0u;
    const uint8_t *data = urdos_der_out_data(out, &len);

    CHECK(data != NULL);
    CHECK_EQ_U(len, expected_len);
    CHECK(data != NULL && len == expected_len && memcmp(data, expected, len) == 0);
}

static void nothing(const urdos_der_out *out)
{
    CHECK_EQ_U(urdos_der_out_length(out), 0u);
}

static bool auth(const uint8_t *in, size_t len, urdos_der_out *out)
{
    return urdos_esipa_compact_authenticate(in, len, out);
}

static bool cancel(const uint8_t *in, size_t len, urdos_der_out *out)
{
    return urdos_esipa_compact_cancel(in, len, out);
}

static bool prepare_no_cc(const uint8_t *in, size_t len, urdos_der_out *out)
{
    return urdos_esipa_compact_prepare(in, len, false, out);
}

static bool note_no_eid(const uint8_t *in, size_t len, urdos_der_out *out)
{
    return urdos_esipa_compact_notification(in, len, NULL, out);
}

/* Each cut of a value, each octet of it changed to '00' in its first 12, and the value with an octet behind: nothing written. */
static void damaged(compactor f, const uint8_t *in, size_t len)
{
    uint8_t copy[1500];
    urdos_der_out w;
    size_t n;

    CHECK(len + 1u <= sizeof(copy));
    for (n = 0u; n < len; n++) {
        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        CHECK(!f(in, n, &w));
        nothing(&w);
    }
    memcpy(copy, in, len);
    copy[len] = 0x00u;
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(!f(copy, len + 1u, &w));
    nothing(&w);
    for (n = 0u; n < 12u && n < len; n++) {
        memcpy(copy, in, len);
        copy[n] ^= 0xFFu;
        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        if (!f(copy, len, &w)) {
            nothing(&w);
        }
    }
}

static void test_authenticate(void)
{
    urdos_der_out w;

    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(urdos_esipa_compact_authenticate(C_AUTH_OK, C_AUTH_OK_LEN, &w));
    same(&w, C_AUTH_COMPACT, C_AUTH_COMPACT_LEN);
    CHECK(C_AUTH_COMPACT_LEN * 5u < C_AUTH_OK_LEN);
    /* An error alternative has no compact form. */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(!urdos_esipa_compact_authenticate(C_AUTH_ERROR, C_AUTH_ERROR_LEN, &w));
    nothing(&w);
    /* The compact form is not compacted again; another tag is not this. */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(!urdos_esipa_compact_authenticate(C_AUTH_COMPACT, C_AUTH_COMPACT_LEN, &w));
    CHECK(!urdos_esipa_compact_authenticate(C_PREPARE_CC, C_PREPARE_CC_LEN, &w));
    nothing(&w);
    /* Too small a buffer: false, as the writer refuses. */
    urdos_der_out_begin(&w, buffer, C_AUTH_COMPACT_LEN - 1u);
    CHECK(!urdos_esipa_compact_authenticate(C_AUTH_OK, C_AUTH_OK_LEN, &w));
    damaged(auth, C_AUTH_OK, C_AUTH_OK_LEN);
}

static void test_prepare(void)
{
    urdos_der_out w;

    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(urdos_esipa_compact_prepare(C_PREPARE_CC, C_PREPARE_CC_LEN, false, &w));
    same(&w, C_PREPARE_CC_COMPACT, C_PREPARE_CC_COMPACT_LEN);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(urdos_esipa_compact_prepare(C_PREPARE_CC, C_PREPARE_CC_LEN, true, &w));
    same(&w, C_PREPARE_CC_COMPACT_EIM_CC, C_PREPARE_CC_COMPACT_EIM_CC_LEN);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(urdos_esipa_compact_prepare(C_PREPARE_NO_CC, C_PREPARE_NO_CC_LEN, false, &w));
    same(&w, C_PREPARE_NO_CC_COMPACT, C_PREPARE_NO_CC_COMPACT_LEN);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(urdos_esipa_compact_prepare(C_PREPARE_NO_CC, C_PREPARE_NO_CC_LEN, true, &w));
    same(&w, C_PREPARE_NO_CC_COMPACT, C_PREPARE_NO_CC_COMPACT_LEN);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(!urdos_esipa_compact_prepare(C_PREPARE_ERROR, C_PREPARE_ERROR_LEN, false, &w));
    CHECK(!urdos_esipa_compact_prepare(C_PREPARE_CC_COMPACT, C_PREPARE_CC_COMPACT_LEN, false, &w));
    nothing(&w);
    damaged(prepare_no_cc, C_PREPARE_CC, C_PREPARE_CC_LEN);
}

static void test_cancel(void)
{
    urdos_der_out w;

    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(urdos_esipa_compact_cancel(C_CANCEL_OK, C_CANCEL_OK_LEN, &w));
    same(&w, C_CANCEL_COMPACT, C_CANCEL_COMPACT_LEN);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(!urdos_esipa_compact_cancel(C_CANCEL_ERROR, C_CANCEL_ERROR_LEN, &w));
    nothing(&w);
    damaged(cancel, C_CANCEL_OK, C_CANCEL_OK_LEN);
}

static void test_notifications(void)
{
    static const struct {
        const uint8_t *in;
        size_t len;
        const uint8_t *expected;
        size_t expected_len;
    } rows[] = {
        { C_PIR_OK, C_PIR_OK_LEN, C_PIR_OK_COMPACT, C_PIR_OK_COMPACT_LEN },
        { C_PIR_SIMA, C_PIR_SIMA_LEN, C_PIR_SIMA_COMPACT, C_PIR_SIMA_COMPACT_LEN },
        { C_PIR_ERROR, C_PIR_ERROR_LEN, C_PIR_ERROR_COMPACT, C_PIR_ERROR_COMPACT_LEN },
        { C_OTHER, C_OTHER_LEN, C_OTHER_COMPACT, C_OTHER_COMPACT_LEN },
    };
    urdos_der_out w;
    size_t k;

    for (k = 0u; k < sizeof(rows) / sizeof(rows[0]); k++) {
        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        CHECK(urdos_esipa_compact_notification(rows[k].in, rows[k].len, NULL, &w));
        same(&w, rows[k].expected, rows[k].expected_len);
        damaged(note_no_eid, rows[k].in, rows[k].len);
    }
    /* The EID goes into compactOtherSignedNotification when given; a ProfileInstallationResult has no place for it. */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(urdos_esipa_compact_notification(C_OTHER, C_OTHER_LEN, C_EID, &w));
    same(&w, C_OTHER_COMPACT_EID, C_OTHER_COMPACT_EID_LEN);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(urdos_esipa_compact_notification(C_PIR_OK, C_PIR_OK_LEN, C_EID, &w));
    same(&w, C_PIR_OK_COMPACT, C_PIR_OK_COMPACT_LEN);
    /* An AID that is not 16 octets: sent whole. A compact form, or anything else, is not compacted. */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    CHECK(!urdos_esipa_compact_notification(C_PIR_SHORT_AID, C_PIR_SHORT_AID_LEN, NULL, &w));
    CHECK(!urdos_esipa_compact_notification(C_PIR_OK_COMPACT, C_PIR_OK_COMPACT_LEN, NULL, &w));
    CHECK(!urdos_esipa_compact_notification(C_OTHER_COMPACT, C_OTHER_COMPACT_LEN, NULL, &w));
    CHECK(!urdos_esipa_compact_notification(C_CANCEL_OK, C_CANCEL_OK_LEN, NULL, &w));
    CHECK(!urdos_esipa_compact_notification(NULL, 0u, NULL, &w));
    nothing(&w);
}

static void test_ci(void)
{
    const uint8_t *full = NULL;
    size_t full_len = 0u;
    size_t n;

    /* Every leading run of either identifier that tells the two apart (they differ in the first octet), and the whole. */
    for (n = 1u; n <= C_CI1_LEN; n++) {
        CHECK(urdos_esipa_ci_restore(C_INFO1_TWO, C_INFO1_TWO_LEN, C_CI1, n, &full, &full_len));
        CHECK(full_len == C_CI1_LEN && full != NULL && memcmp(full, C_CI1, C_CI1_LEN) == 0);
        CHECK(urdos_esipa_ci_restore(C_INFO1_TWO, C_INFO1_TWO_LEN, C_CI2, n, &full, &full_len));
        CHECK(full_len == C_CI2_LEN && full != NULL && memcmp(full, C_CI2, C_CI2_LEN) == 0);
    }
    /* Zero length: the only entry of a list of one; none of a list of two. */
    CHECK(urdos_esipa_ci_restore(C_INFO1_ONE, C_INFO1_ONE_LEN, NULL, 0u, &full, &full_len));
    CHECK(full_len == C_CI2_LEN && memcmp(full, C_CI2, C_CI2_LEN) == 0);
    CHECK(!urdos_esipa_ci_restore(C_INFO1_TWO, C_INFO1_TWO_LEN, NULL, 0u, &full, &full_len));
    CHECK(full == NULL && full_len == 0u);
    /* An identifier the list of one does not have, one longer than any, a mangled EUICCInfo1. */
    CHECK(!urdos_esipa_ci_restore(C_INFO1_ONE, C_INFO1_ONE_LEN, C_CI1, 1u, &full, &full_len));
    {
        uint8_t longer[21];

        memcpy(longer, C_CI1, 20u);
        longer[20] = 0x00u;
        CHECK(!urdos_esipa_ci_restore(C_INFO1_TWO, C_INFO1_TWO_LEN, longer, sizeof(longer), &full, &full_len));
    }
    for (n = 0u; n < C_INFO1_TWO_LEN; n++) {
        CHECK(!urdos_esipa_ci_restore(C_INFO1_TWO, n, C_CI1, 4u, &full, &full_len));
    }
    CHECK(!urdos_esipa_ci_restore(C_AUTH_OK, C_AUTH_OK_LEN, C_CI1, 4u, &full, &full_len));
}

/* The capability is declared with the build's URDOS_ESIPA_MINIMIZE (false in this copy). */
static void test_declared(void)
{
    unsigned rows = 0u;

#define ROW(bit, name, built)                                     \
    if ((bit) == 5u) {                                            \
        CHECK_EQ_U((built) ? 1u : 0u, URDOS_ESIPA_MINIMIZE ? 1u : 0u); \
        rows++;                                                   \
    }
    URDOS_ESIPA_FEATURES(ROW)
#undef ROW
    CHECK_EQ_U(rows, 1u);
}

void test_esipa_compact(void);
void test_esipa_compact(void)
{
    test_authenticate();
    test_prepare();
    test_cancel();
    test_notifications();
    test_ci();
    test_declared();
}
