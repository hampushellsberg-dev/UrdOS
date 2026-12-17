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

/* UrdOS tests: a minimal check harness. */
#ifndef URDOS_TEST_CHECK_H
#define URDOS_TEST_CHECK_H

#include <limits.h>
#include <stdio.h>

extern int urdos_test_failures;
extern int urdos_test_checks;
/* A suite or case not run in this build (the applet runtime off), counted and named (tests/test_main.c). */
void urdos_test_skip(const char *what);
/* A suite that reads the vector files of SGP.26 test material, in a build that has none (meson.build: URDOS_TEST_SGP26 0),
 * counted and named (tests/test_main.c). */
void urdos_test_skip_sgp26(const char *what);
#ifndef URDOS_TEST_SGP26
#define URDOS_TEST_SGP26 1
#endif
#if URDOS_TEST_SGP26
#define SGP26_SUITE(suite) suite()
#else
#define SGP26_SUITE(suite) urdos_test_skip_sgp26(#suite)
#endif

/*
 * A fault that fails a check inside a loop that no longer ends would print until the test's timeout,
 * gigabytes in a mutation run: the first failures say where, the rest are counted. The count stops
 * at INT_MAX: a count that wrapped past 2^31 failures would print every failure after again.
 */
#define URDOS_TEST_PRINTED_MAX 200

static inline int urdos_test_print_failure(void)
{
    if (urdos_test_failures == URDOS_TEST_PRINTED_MAX + 1) {
        printf("FAILED more than %d times: the rest are counted, not printed\n", URDOS_TEST_PRINTED_MAX);
    }
    return urdos_test_failures <= URDOS_TEST_PRINTED_MAX;
}

/* A failure with a line of its own: counted, and printed while under the cap. */
#define URDOS_TEST_FAIL(...)                                                    \
    do {                                                                        \
        if (urdos_test_failures < INT_MAX) {                                    \
            urdos_test_failures++;                                              \
        }                                                                       \
        if (urdos_test_print_failure()) {                                       \
            printf(__VA_ARGS__);                                                \
        }                                                                       \
    } while (0)

#define CHECK(cond)                                                             \
    do {                                                                        \
        urdos_test_checks++;                                                    \
        if (!(cond)) {                                                          \
            URDOS_TEST_FAIL("FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
        }                                                                       \
    } while (0)

#define CHECK_EQ_U(actual, expected)                                            \
    do {                                                                        \
        unsigned long urdos_a = (unsigned long)(actual);                        \
        unsigned long urdos_e = (unsigned long)(expected);                      \
        urdos_test_checks++;                                                    \
        if (urdos_a != urdos_e) {                                               \
            URDOS_TEST_FAIL("FAILED %s:%d: %s = 0x%lX, expected 0x%lX\n",       \
                            __FILE__, __LINE__, #actual, urdos_a, urdos_e);     \
        }                                                                       \
    } while (0)

/* The test's own transcription of TS 102 221 v18.4 Table 10.5 (tests/test_tables.c). */
typedef struct {
    const char *command;
    unsigned char ins;
    char klass; /* 'I' = '0X' or '4X' or '6X'; 'P' = '8X' or 'CX' or 'EX'; '8' = '80' */
} urdos_test_ins_row;

extern const urdos_test_ins_row SPEC_INS[];
extern const unsigned long SPEC_INS_ROWS;
/* TS 102 222 v17.1 Table 1, as tests/test_tables.c transcribes it. */
extern const urdos_test_ins_row SPEC_INS_102222[];
extern const unsigned long SPEC_INS_102222_ROWS;

void test_tables(void);
void test_fs(void);
void test_slice(void);
void test_platform(void);
void test_der_out(void);
void test_sd_status(void);
/* The privileges of a security domain (tests/test_privileges.c). */
void test_privileges(void);
/* A profile's metadata and the notifications */
void test_metadata(void);
void test_notify(void);
/* ES6 UpdateMetadata through the MNO-SD */
void test_sd_metadata(void);
void test_es10_info(void);
void test_rat(void);
void test_es10_profile(void);
void test_es10_rsp(void);
void test_eim_codec(void);
/* The eIM configuration and the eCOs, LoadEuiccPackage, the PSMOs and the IPA's own functions. */
void test_eim_config(void);
void test_eim_package(void);
void test_psmo(void);
void test_es10_family(void);
void test_place(void);
void test_isdr(void);
void test_es10c(void);
void test_bsp(void);
void test_card(void);
void test_files(void);
void test_security(void);
void test_terminal(void);
void test_ctlv(void);
void test_cat_tables(void);
void test_proactive(void);
void test_toolkit(void);
void test_bip(void);
void test_ipae(void);
void test_esipa_g84(void);
/* The indirect profile download's tables, triggers, cutter and pieces (tests/test_esipa_download.c). */
void test_esipa_g85(void);
void test_aes_modes(void);
void test_ota(void);
void test_lwm2m(void);
void test_wipe(void);
void test_aka(void);
void test_lifecycle(void);
void test_channels(void);
void test_conf_commands(void);
void test_conf_security(void);
void test_conf_pins(void);
void test_conf_atr(void);
void test_milenage(void);
void test_sqn(void);
void test_aka_milenage(void);
void test_tuak(void);
/* Ed25519 (RFC 8032, RFC 8410) and the masked AES and Keccak (SGP.25 FPT_EMS.1). */
void test_ed25519(void);
void test_mask(void);
void test_mask_users(void);
void test_tls_ed25519(void);
/* Triple DES (urdos/tdea.h), SCP80 and the DAPs with it, S16 of SCP03 and SCP11. */
void test_tdea(void);
void test_scp03_s16(void);
void test_aka_tuak(void);
void test_aka_mapping(void);
void test_random(void);
void test_challenge(void);
void test_ecies(void);
void test_rsp_pki(void);
void test_rsp_v3(void);
void test_suci(void);
void test_identity(void);
void test_bertlv(void);
void test_conf_bertlv(void);
void test_pkg_der(void);
void test_pkg_frame(void);
void test_pkg_files(void);
void test_pkg_sd(void);
void test_sd(void);
void test_rfm(void);
void test_ts103481_622(void);
void test_ts103481_64(void);
void test_admin(void);
void test_admin19(void);
void test_link(void);
void test_conf_files(void);
void test_conf_usim(void);
void test_flash_store(void);
void test_card_store(void);
void test_host_flash(void);
void test_display_text(void);
void test_iso_t0(void);
/* The SCP03 library. */
void test_scp03(void);
void test_domain(void);
void test_sd_cmd(void);

#endif
