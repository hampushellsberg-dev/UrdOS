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

/* UrdOS tests: entry point. */
#include <stdlib.h>
#include <string.h>

#include "urdos/mask.h"
#include "check.h"

int urdos_test_failures;
int urdos_test_checks;

/*
 * The suites of the applet runtime, and those of UrdOS that need one, run only in a build
 * with it (meson option applet_runtime); without it each is counted and named as skipped.
 */
static int urdos_test_skips;
static int urdos_test_skips_sgp26;

/* A suite that reads the vector files of SGP.26 test material (tools/vectors/sgp26_vectors.py), in a build that has none:
 * the files are not part of the source, and meson.build leaves the suites out where it could not make them. */
void urdos_test_skip_sgp26(const char *what)
{
    urdos_test_skips_sgp26++;
    printf("skipped, no SGP.26 vector files in this build (URDOS_SGP26_CERTS): %s\n", what);
}

void urdos_test_skip(const char *what)
{
    urdos_test_skips++;
#if URDOS_APPLET_RUNTIME
    /* A runtime whose test load files (tests/rt_fixture.h) this build has no fixture for. */
    printf("skipped, no test load files of this build's applet runtime: %s\n", what);
#else
    printf("skipped, no applet runtime in this build: %s\n", what);
#endif
}

/*
 * The suites of the SCWS local server, the USAT Interpreter and the eCAT client run only in a build with their
 * option (meson scws_local, usat_interpreter, ecat; urdos/features.h); without it each is counted and named.
 */
static int urdos_test_option_skips;

static void option_skip(const char *option, const char *what)
{
    urdos_test_option_skips++;
    printf("skipped, the meson option %s is off in this build: %s\n", option, what);
}

#define OPTION_SUITE(on, option, suite) \
    do {                                \
        if (on) {                       \
            suite();                    \
        } else {                        \
            option_skip(option, #suite); \
        }                               \
    } while (0)
#define SCWS_LOCAL_SUITE(suite) OPTION_SUITE(URDOS_HAS_SCWS_LOCAL, "scws_local", suite)
#define UI_SUITE(suite) OPTION_SUITE(URDOS_HAS_USAT_INTERPRETER, "usat_interpreter", suite)
#define ECAT_SUITE(suite) OPTION_SUITE(URDOS_HAS_ECAT, "ecat", suite)

/* The end of a run: the skipped suites counted, then the checks; the exit status. */
static int finish(void)
{
    if (urdos_test_skips != 0) {
        printf("%d skipped without the applet runtime\n", urdos_test_skips);
    }
    if (urdos_test_option_skips != 0) {
        printf("%d skipped without their build option\n", urdos_test_option_skips);
    }
    if (urdos_test_skips_sgp26 != 0) {
        printf("%d skipped without the SGP.26 vector files\n", urdos_test_skips_sgp26);
    }
    printf("%d checks, %d failed\n", urdos_test_checks, urdos_test_failures);
    return urdos_test_failures == 0 ? 0 : 1;
}

/*
 * URDOS_TEST_RT_FIXTURE is 1 where meson.build links the runtime's test load files (tests/rt_fixture.h),
 * which UrdOS's suites that load applets take.
 */
#ifndef URDOS_TEST_RT_FIXTURE
#define URDOS_TEST_RT_FIXTURE URDOS_APPLET_RUNTIME
#endif
#if URDOS_APPLET_RUNTIME && URDOS_TEST_RT_FIXTURE
#define RUNTIME_SUITE(suite) suite()
#else
#define RUNTIME_SUITE(suite) urdos_test_skip(#suite)
#endif

/* The universal PIN, the security environment, the access conditions (tests/test_se.c). */
void test_se(void);
/* The USAT Interpreter (tests/test_usat_interp.c). */
void test_usat_interp(void);
/* The USAT Interpreter's store, receiver and administration (tests/test_usat_admin.c). */
void test_usat_admin(void);
/* The USAT Interpreter's machine (tests/test_usat_machine.c). */
void test_usat_machine(void);

/* The TLS certificate policy library (tests/test_tls_policy.c). */
void test_tls_policy(void);
/* The CAT runtime (tests/test_cat_runtime.c). */
void test_cat_runtime(void);
/* The (U)SAT Framework of TS 31.130 (tests/test_usat_runtime.c). */
void test_usat_runtime(void);
/* A111: the toolkit conformance sequences with the card as the UICC (tests/test_conf_cat.c). */
void test_conf_cat(void);

void test_isdr_claims(void);
void test_connectivity(void);
void test_rpm(void);
/* Review H of the library, its two parts (tests/test_tls_policy_review.c). */
void test_tls_policy_review_holds(void);
void test_tls_policy_review_findings(void);
/* The Local eIM's leaf matrix, rebuilt and held to OpenSSL (tests/test_tls_policy_matrix.c). */
void test_tls_policy_matrix(void);
/* The policy's CI-key anchor for an RSP server's TLS (tests/test_tls_policy_ci.c). */
void test_tls_policy_ci(void);
/* The IPAe's TLS client (tests/test_tls_client.c). */
void test_tls_client(void);
/* T = 1, the LSE base and their conformance procedures (tests/test_iso_t1.c, test_lsi.c, test_conf_t1.c). */
void test_iso_t1(void);
void test_lsi(void);
void test_conf_t1(void);
/* Wrapped commands over T = 0 (tests/test_t0_wrapped.c). */
void test_t0_wrapped(void);
/* A107: the policy's revocation check on CRLs (tests/test_tls_crl.c). */
void test_tls_crl(void);
/* A45, A75: DTLS 1.2 of the IPAe's TLS client (tests/test_dtls_client.c). */
void test_dtls_client(void);
/* The CoAP client of ESipa over CoAP (tests/test_coap.c). */
void test_coap(void);
/* A404: the CoAP server of eIM Package Injection (tests/test_coap_server.c). */
void test_coap_server(void);
void test_esipa_coap_inject(void);
/* A404: session resumption of the IPAe's DTLS client (tests/test_tls_resume.c). */
void test_tls_resume(void);
/* SCP82 (GP Amendment M v1.0). */
void test_scp82(void);
/* A74: the compact forms of ESipa (tests/test_esipa_compact.c). */
void test_esipa_compact(void);
/* A75: eIM Package Injection, the IPA's side (tests/test_esipa_inject.c). */
void test_esipa_inject(void);
/* The IPAe's own ctxParams1 and Profile Metadata check (tests/test_esipa_own.c). */
void test_esipa_own(void);
/* C23: the direct download's Activation Code and SM-DP+ OID (tests/test_esipa_direct.c). */
void test_esipa_direct(void);
/* The IPAe's state changes and GetEimPackage's members (tests/test_ipae_w20.c). */
void test_ipae_w20(void);
/* The negative suite over the IPAe (tests/test_negative_ipae.c). */
void test_negative_ipae(void);
/* The Emergency Mechanism and the rules in core/src/psmo.c (tests/test_emergency.c). */
void test_emergency(void);
void test_lpae(void);
void test_mep(void);
/* Two eSIM Ports, a profile enabled on each (tests/test_mep_ports.c). */
void test_mep_ports(void);
/* Enterprise Profiles and the LPAe using E4E (tests/test_enterprise.c, tests/test_e4e.c). */
void test_enterprise(void);
void test_e4e(void);
void test_profiles_v3(void);

/* INSTALL [for load] and LOAD, and the profile's PE-Application (tests/test_sd_load.c). */
void test_sd_load(void);
/* No page is lost by a refused load (tests/test_sd_load.c). */
void test_sd_load_leak1(void);
void test_scp11(void);
/* A101: the CASD and the confidential setup of GP Amendment A v1.2 (tests/test_casd.c). */
void test_casd(void);
/* The SEMS Application of GP Amendment I v1.2 (tests/test_sems.c). */
void test_sems(void);
/* The virtual I/O and the SEMS commands of Card Content Management. */
void test_sems_ccm(void);
void test_sems_k47(void);
/* The Supplementary Security Domains a SEMS script makes under the ISD-A (tests/test_sems_k47.c). */
void test_sems_k52(void);
/* The ISD-R's record and key sets (tests/test_isdr_keys.c). */
void test_isdr_keys(void);
/* A322: the ECASD's EUM key set and the renewal under it (tests/test_ecasd.c). */
void test_ecasd(void);
void test_sd_install(void);
void test_elf_upgrade(void);
void test_elf_upgrade_api(void);
/* What rows A481 to A494 left of the ELF Upgrade Process. */
void test_elf_upgrade_k48(void);
/* The card's TERMINATED state and its wipe (tests/test_terminate.c). */
void test_terminate(void);
/* The seam to the applet runtime, in both builds (tests/test_applet_rt.c). */
void test_applet_rt(void);
/* The secure channel of TS 102 484 v11.2 (tests/test_sc484.c). */
void test_sc484(void);
/* And eCAT (tests/test_ecat.c). */
void test_ecat(void);
/* And TLS 1.1 of TS 102 484 v11.2 (tests/test_sc484_tls.c). */
void test_sc484_tls(void);
/* The Smartcard Web Server, OMA SCWS V1.2.1 (tests/test_scws.c). */
void test_scws(void);
/* And its local transport over UICC Server Mode (tests/test_scws_local.c). */
void test_scws_local(void);
/* The SCWS's TLS, the card administration agent's and the layer's versions (tests/test_scws_tls.c). */
void test_scws_tls(void);
/* The local HTTPS server, its device certificate and channel (tests/test_scws_https.c). */
void test_scws_https(void);
/* The optional applications refuse to start without their RAM (tests/test_app_ram.c). */
void test_app_ram(void);
/* The cryptography the runtime's security classes use, against outside implementations. */
void test_crypto_ext(void);
/* A security domain's data and keys (tests/test_sd_perso.c). */
void test_sd_perso(void);
void test_ara(void);
void test_ara_resident(void);
void test_ara_status(void);
/* Every bearer of OPEN CHANNEL, PUSH and CAT_TP over BIP. */
void test_bip_channels(void);
void test_ipae_settings(void);

/* The rows of remote management (tests/test_rfm_rows.c) and SCP81 (tests/test_scp81.c). */
void test_rfm_rows(void);
/* The counters of the secured packets per domain, key version and TAR (tests/test_ota_counter.c). */
void test_ota_counter(void);
void test_scp81(void);
/* The RAS polling (tests/test_ras_poll.c). */
void test_ras_poll(void);

/* The services cleared with another (tests/test_service_rules.c). */
void test_service_rules(void);
/* The contexts of AUTHENTICATE, GBA_U, the odd instruction, the SUCI 5G NSWO context (tests/test_auth_contexts.c). */
void test_auth_contexts(void);
/* TS 31.122 v18.6 clause 7.3.4 (tests/test_conf_nswo.c). */
void test_conf_nswo(void);
/* AUTS, f5** of TS 35.249 and EF eAKA (tests/test_aka_resync.c). */
void test_aka_resync(void);
/* Local Key Establishment, TS 33.110 v19 (tests/test_lke.c). */
void test_lke(void);
/* USAT Application Pairing (tests/test_usat_pairing.c). */
void test_usat_pairing(void);
/* MIKEY (RFC 3830, RFC 4563) and the USIM's MBMS security context (TS 33.246 v19.0.0; tests/test_mbms.c). */
void test_mbms(void);
/* The HPSIM of TS 31.104 v19.0.0 (tests/test_hpsim.c). */
void test_hpsim(void);
/* The package and heap areas (tests/test_areas.c, tests/test_areas_card.c). */
void test_areas(void);
void test_areas_card(void);
/* The eUICC OS Update. */
void test_osupdate(void);

/* The profile package's every element and every warning (tests/test_pkg_t20.c). */
void test_pkg_t20(void);
/* The SSIM's AUTHENTICATE with EAP-AKA' (tests/test_ssim.c). */
void test_ssim(void);
/* SHA-1, HMAC over pieces and the PRF of RFC 4187 (tests/test_crypto_sha1.c). */
void test_crypto_sha1(void);
/* The UICC EAP client of TS 102 310 v9.1 with EAP-AKA and EAP-AKA' (tests/test_eap.c). */
void test_eap(void);

/* SHAKE, ML-DSA's verification, ML-KEM's encapsulation (tests/test_pq.c). */
void test_pq(void);
void test_osupdate_pq(void);
void test_suci_hybrid(void);

/* The rows of remote management and OTA (tests/test_ota_gaps.c). */
void test_ota_gaps(void);

/* The entropy source (NIST SP 800-90B) and the generator's health test (tests/test_entropy.c). */
void test_entropy(void);
/* UX-92: the card's self-test (tests/test_selftest.c). */
void test_selftest(void);

/*
 * The HPSIM's poll interval as a platform item (tests/test_hpsim_interval.c), and the Pico 2's
 * description against what it sends and its silence after termination (tests/test_pico2_board.c).
 */
void test_hpsim_interval(void);
void test_pico2_board(void);
/* The Pico 2's start and its answer to a reset on a model of the contacts (tests/test_pico2_start.c). */
void test_pico2_start(void);
/* T = 1 on the Pico 2's contacts, the port's part on a model of the line (tests/test_pico2_t1.c). */
void test_pico2_t1(void);

/* UX-57: the power bench command, its logic in every build and through the card with the option (tests/test_bench_power.c). */
void test_bench_power(void);

/* The tests of rows A143 and A186 alone (tests/test_conf_atr.c, tests/test_conf_t1.c). */
void test_conf_atr_o5(void);
void test_conf_t1_o5(void);

int main(void)
{
    /* URDOS_TEST_MASKING=1 runs every suite with AUTHENTICATE under masks (the option `masking` on, urdos/mask.h). */
    if (getenv("URDOS_TEST_MASKING") != NULL && strcmp(getenv("URDOS_TEST_MASKING"), "1") == 0) {
        urdos_mask_set_enabled(true);
    }
    /*
     * URDOS_TEST_ONLY=ram2 runs the refusals of the optional applications without
     * their RAM and the suites of the three applications, for the planted faults.
     */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "ram2") == 0) {
        test_app_ram();
        SCWS_LOCAL_SUITE(test_scws_local);
        SCWS_LOCAL_SUITE(test_scws_https);
        UI_SUITE(test_usat_admin);
        UI_SUITE(test_usat_machine);
        ECAT_SUITE(test_ecat);
        test_terminate();
        return finish();
    }
    /* URDOS_TEST_ONLY=s1 runs the suites the seam to the applet runtime touches in both builds. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "s1") == 0) {
        test_applet_rt();
        test_pkg_frame();
        test_pkg_t20();
        test_terminate();
        /* The Card Recognition Data, the MNO-SD's FCI and GET DATA '66', which differ without the runtime (UD-24). */
        test_domain();
        test_sd_cmd();
        test_sd_perso();
        /* The load's link, its set closed after the registry, the static data and the CAP file deletion. */
        RUNTIME_SUITE(test_sd_load);
        return finish();
    }
    /* URDOS_TEST_ONLY=leak1 runs the refused loads' room alone. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "leak1") == 0) {
        RUNTIME_SUITE(test_sd_load_leak1);
        return finish();
    }
    /* URDOS_TEST_ONLY=bench runs the power bench's suite alone (the gate's bench build, tools/check.sh). */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "bench") == 0) {
        test_bench_power();
        test_pico2_board();
        return finish();
    }
    /* URDOS_TEST_ONLY=k30 runs test_hpsim_interval, test_pico2_board, test_hpsim, test_terminate, test_platform and test_osupdate. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k30") == 0) {
        test_hpsim_interval();
        test_pico2_board();
        test_hpsim();
        test_terminate();
        test_platform();
        test_osupdate();
        return finish();
    }
    /* COV1's increment I2: URDOS_TEST_ONLY=i2 runs the suites of what I2 touches (rows A123, A132, A136, A161, A169, A237). */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "i2") == 0) {
        test_ctlv();
        test_proactive();
        test_toolkit();
        test_bip();
        test_cat_runtime();
        test_usat_runtime();
        test_admin();
        test_admin19();
        test_sc484();
        test_sd_cmd();
        RUNTIME_SUITE(test_sd_install);
        test_bertlv();
        test_conf_bertlv();
        test_files();
        test_rfm();
        test_ota();
        return finish();
    }
    /* URDOS_TEST_ONLY=pw1 runs the suites of what pw1 touches. */
    /* URDOS_TEST_ONLY=t1b runs the suites of what T1B touches. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "t1b") == 0) {
        test_pico2_board();
        test_pico2_start();
        test_pico2_t1();
        test_iso_t0();
        test_iso_t1();
        test_conf_t1();
        test_conf_atr();
        return finish();
    }
    /* URDOS_TEST_ONLY=gap5 runs the suites of what GAP5 touches. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "gap5") == 0) {
        test_domain();
        test_isdr();
        test_sd_status();
        test_sd_cmd();
        test_sd_perso();
        RUNTIME_SUITE(test_sd_install);
        test_cat_tables();
        test_bip_channels();
        test_scp81();
        test_ras_poll();
        SCWS_LOCAL_SUITE(test_scws_local);
        SCWS_LOCAL_SUITE(test_scws_https);
        test_usat_pairing();
        RUNTIME_SUITE(test_sems_ccm);
        return finish();
    }
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "pw1") == 0) {
        test_pico2_board();
        test_pico2_start();
        test_pico2_t1();
        test_iso_t0();
        test_conf_atr_o5();
        test_flash_store();
        test_card_store();
        return finish();
    }
    /* URDOS_TEST_ONLY=mep1 runs the suites Multiple Enabled Profiles touches. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "mep1") == 0) {
        test_mep();
        test_mep_ports();
        test_lsi();
        test_platform();
        SGP26_SUITE(test_es10c); /* test_es10c.c is built only with the SGP.26 vector files */
        test_enterprise();
        test_es10_profile();
        test_profiles_v3();
        test_isdr();
        return finish();
    }
    /* URDOS_TEST_ONLY=k12 runs the suites of the ISD-R's v3.1 rows alone (metadata, ES10c, MEP, the RSP chain). */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k12") == 0) {
        SGP26_SUITE(test_metadata);
        test_sd_metadata();
        test_es10_profile();
        SGP26_SUITE(test_es10c);
        test_connectivity();
        test_mep();
        SGP26_SUITE(test_rsp_pki);
        SGP26_SUITE(test_rsp_v3);
        return finish();
    }
    /* URDOS_TEST_ONLY=k34 runs the suites of the ARA and its STORE DATA through the domain. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k34") == 0) {
        test_ara();
        test_sd_perso();
        return finish();
    }
    /* URDOS_TEST_ONLY=k35 runs the suites of the events of the card's files, downloads and memory. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k35") == 0) {
        test_cat_runtime();
        test_usat_runtime();
        test_rfm();
        test_rfm_rows();
        test_ota();
        test_bertlv();
        test_files();
        test_conf_bertlv();
        test_conf_files();
        test_card_store();
        test_flash_store();
        return finish();
    }
    /* URDOS_TEST_ONLY=k36 runs the suites of one RSP session at a time. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k36") == 0) {
        test_esipa_g84();
        test_isdr();
        test_ipae();
        return finish();
    }
    /* URDOS_TEST_ONLY=k37 runs the suites of the Upgrade API, the ELF upgrade and the runtime's packages. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k37") == 0) {
        RUNTIME_SUITE(test_elf_upgrade_api);
        RUNTIME_SUITE(test_elf_upgrade);
        return finish();
    }
    /* URDOS_TEST_ONLY=k38 runs the suites of the SEMS Application and the CASD beside it. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k38") == 0) {
        test_sems();
        test_casd();
        return finish();
    }
    /* URDOS_TEST_ONLY=k39 runs the suites of Ed25519, the masked AES and Keccak, Milenage and Tuak. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k39") == 0) {
        test_ed25519();
        test_mask();
        test_milenage();
        test_tuak();
        test_aka_milenage();
        test_aka_tuak();
        return finish();
    }
    /* URDOS_TEST_ONLY=k40 runs the suites of SCP82, CoAP, SCP81's session and the DTLS client. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k40") == 0) {
        test_coap();
        test_scp82();
        test_scp81();
        test_dtls_client();
        test_ras_poll();
        RUNTIME_SUITE(test_sd_install);
        return finish();
    }
    /* URDOS_TEST_ONLY=f22 runs the suite of installation (INSTALL [for install]). */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "f22") == 0) {
        RUNTIME_SUITE(test_sd_install);
        return finish();
    }
    /* URDOS_TEST_ONLY=k41 runs the suites of the SEMS Application's virtual I/O and CCM commands. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k41") == 0) {
        RUNTIME_SUITE(test_sems_ccm);
        test_sems();
        return finish();
    }
    /* URDOS_TEST_ONLY=k42 runs the suites of triple DES, SCP80, the DAPs, SCP03 and SCP11. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k42") == 0) {
        test_tdea();
        test_scp03_s16();
        test_ota();
        test_ota_gaps();
        test_rfm();
        test_rfm_rows();
        test_sd();
        test_sd_cmd();
        test_pkg_sd();
        test_isdr_keys();
        RUNTIME_SUITE(test_sd_load);
        RUNTIME_SUITE(test_sd_install);
        test_domain();
        test_lwm2m();
        test_scp03();
        test_scp11();
        return finish();
    }
    /* URDOS_TEST_ONLY=k43 runs the suites of the ARF's PKCS#15 directory (tests/test_ara.c). */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k43") == 0) {
        test_ara();
        return finish();
    }
    /* URDOS_TEST_ONLY=k44 runs the suites of MIKEY, MBMS, GBA_U, the contexts and the service tables. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k44") == 0) {
        test_mbms();
        test_lke();
        test_auth_contexts();
        test_service_rules();
        test_pkg_files();
        return finish();
    }
    /* URDOS_TEST_ONLY=k46 runs the suites of CoAP injection, ESipa, the IPAe, SCP81 and SCP82. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k46") == 0) {
        test_coap_server();
        test_coap();
        test_scp82();
        test_scp81();
        test_ipae();
        test_esipa_g84();
        test_ipae_w20();
        SGP26_SUITE(test_esipa_g85);
        SGP26_SUITE(test_esipa_compact);
        test_esipa_inject();
        SGP26_SUITE(test_esipa_direct);
        test_esipa_coap_inject();
        return finish();
    }
    /* URDOS_TEST_ONLY=k45 runs the suites of the resident ARA and the OS ARA-M. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k45") == 0) {
        test_ara_resident();
        test_ara();
        test_sd_perso();
        return finish();
    }
    /* URDOS_TEST_ONLY=k48 runs the suites of the ELF Upgrade Process and of DELETE and LOAD of the domains. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k48") == 0) {
        RUNTIME_SUITE(test_elf_upgrade_k48);
        RUNTIME_SUITE(test_elf_upgrade_api);
        RUNTIME_SUITE(test_elf_upgrade);
        return finish();
    }
    /* URDOS_TEST_ONLY=k47 runs the suites of the SEMS commands of keys and binding and of the ELF Upgrade. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k47") == 0) {
        test_sems();
        RUNTIME_SUITE(test_sems_ccm);
        RUNTIME_SUITE(test_sems_k47);
        return finish();
    }
    /*
     * URDOS_TEST_ONLY=k49 runs the suites of the masked modes and their users: AUTHENTICATE,
     * the secured packets, SCP03, the DAPs, RFM, EAP-AKA, the TLS policy's Ed25519 refusals.
     */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k49") == 0) {
        test_mask();
        test_mask_users();
        test_ota();
        test_scp03();
        test_rfm();
        SGP26_SUITE(test_tls_policy);
        test_tls_ed25519();
        test_eap();
        return finish();
    }
    /*
     * URDOS_TEST_ONLY=k50 runs the suites of the resident ARA's instances in GET
     * STATUS and SET STATUS and of the ARA-M per interface (core/src/sd_status.c).
     */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k50") == 0) {
        test_ara_status();
        test_ara_resident();
        test_ara();
        test_sd_status();
        RUNTIME_SUITE(test_sd_install);
        return finish();
    }
    /*
     * URDOS_TEST_ONLY=k51 runs the suites of the DTLS client's resumption, the IPAe, ESipa's injection
     * with its Notifications, and the TLS clients whose ClientHello the library's tickets could change.
     */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k51") == 0) {
        test_tls_resume();
        test_dtls_client();
        test_tls_client();
        test_scp82();
        test_scp81();
        test_ipae();
        test_esipa_g84();
        test_ipae_w20();
        SGP26_SUITE(test_esipa_g85);
        SGP26_SUITE(test_esipa_compact);
        test_esipa_inject();
        SGP26_SUITE(test_esipa_direct);
        test_esipa_coap_inject();
        test_coap_server();
        test_coap();
        return finish();
    }
    /* URDOS_TEST_ONLY=k53 runs the suites of the formatted and linked messages for applets. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k53") == 0) {
        test_ota();
        test_ota_gaps();
        test_rfm_rows();
        test_usat_runtime();
        test_cat_runtime();
        test_terminal();
        return finish();
    }
    /* URDOS_TEST_ONLY=k52s runs tests/test_sems_k47.c's test_sems_k52 alone (for tests/sems_reference.py). */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k52s") == 0) {
        RUNTIME_SUITE(test_sems_k52);
        return finish();
    }
    /* URDOS_TEST_ONLY=k52 runs the suites of the domains a SEMS script makes. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k52") == 0) {
        RUNTIME_SUITE(test_sems_k52);
        test_sems();
        RUNTIME_SUITE(test_sems_ccm);
        test_sd_status();
        test_domain();
        return finish();
    }
    /* URDOS_TEST_ONLY=k33 runs the suites of the CAT runtime bound to the card's applets. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k33") == 0) {
        test_cat_runtime();
        return finish();
    }
    /* URDOS_TEST_ONLY=k32 runs the suites of the cuts through a PE-Application and processData. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k32") == 0) {
        RUNTIME_SUITE(test_sd_install);
        test_sd_metadata();
        test_domain();
        return finish();
    }
    /* URDOS_TEST_ONLY=k29 runs the suites of the third space, the package frame and the domains' installs. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k29") == 0) {
        test_pkg_frame();
        RUNTIME_SUITE(test_sd_install);
        test_sd_metadata();
        return finish();
    }
    /* URDOS_TEST_ONLY=selftest runs the self-test's tests alone. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "selftest") == 0) {
        test_selftest();
        return finish();
    }
    /* URDOS_TEST_ONLY=entropy runs the random numbers' tests alone. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "entropy") == 0) {
        test_random();
        test_challenge();
        test_entropy();
        return finish();
    }
    /* URDOS_TEST_ONLY=k18a runs tests/test_ota_gaps.c alone, =k18 the tests of the OTA paths with it (RFM, the domains, the BIP channels, SCP81, BER-TLV files). */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k18a") == 0) {
        test_ota_gaps();
        return finish();
    }
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k18") == 0) {
        test_ota_gaps();
        test_rfm();
        test_rfm_rows();
        test_domain();
        test_sd_status();
        test_bip_channels();
        RUNTIME_SUITE(test_sd_install);
        test_scp81();
        test_bertlv();
        return finish();
    }
    /* URDOS_TEST_ONLY=pq runs tests/test_pq.c alone, =posu tests/test_osupdate_pq.c alone. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "psuci") == 0) {
        test_suci_hybrid();
        return finish();
    }
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "posu") == 0) {
        test_osupdate_pq();
        return finish();
    }
    if (getenv("URDOS_TEST_ONLY") != NULL && getenv("URDOS_TEST_ONLY")[0] == 'p') {
        test_pq();
        return finish();
    }
    /* URDOS_TEST_ONLY=scp11 runs tests/test_scp11.c alone (the fault rows of SCP11). */
    if (getenv("URDOS_TEST_ONLY") != NULL && getenv("URDOS_TEST_ONLY")[0] == 's') {
        test_scp11();
        return finish();
    }
    /* URDOS_TEST_ONLY=elf runs tests/test_elf_upgrade.c alone (its fault rows). */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "elf") == 0) {
        RUNTIME_SUITE(test_elf_upgrade);
        return finish();
    }
    /* URDOS_TEST_ONLY=k15 runs the tests of the ECASD, the carry and the platform. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "k15") == 0) {
        test_platform();
        test_ecasd();
        test_osupdate();
        return finish();
    }
    /*
     * Row A11: URDOS_TEST_ONLY=rc1g runs the suites of GET DATA at the domains, of
     * TS 102 484 and of the default file system's MF.
     */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "rc1g") == 0) {
        test_isdr();
        test_isdr_keys();
        test_ecasd();
        test_sc484();
        test_domain();
        return finish();
    }
    /* URDOS_TEST_ONLY=ecasd runs tests/test_ecasd.c alone. */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "ecasd") == 0) {
        test_ecasd();
        return finish();
    }
    /*
     * URDOS_TEST_ONLY=k27s runs the store's suites alone (format version 3, A403),
     * =k27 the suites of the store, the platform, ES10c's marks, ELF upgrade and PUSH.
     */
    if (getenv("URDOS_TEST_ONLY") != NULL && strncmp(getenv("URDOS_TEST_ONLY"), "k27", 3u) == 0) {
        test_flash_store();
        test_card_store();
        test_host_flash();
        if (strcmp(getenv("URDOS_TEST_ONLY"), "k27") == 0) {
            test_platform();
            SGP26_SUITE(test_es10c);
            RUNTIME_SUITE(test_elf_upgrade);
            test_ota_gaps();
        }
        return finish();
    }
    /*
     * URDOS_TEST_ONLY=o1 runs tests/test_admin.c and tests/test_admin19.c (rows A137, A138, A141). Before
     * the block that takes every value that begins with 'o'.
     */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "o1") == 0) {
        test_admin();
        test_admin19();
        return finish();
    }
    /*
     * URDOS_TEST_ONLY=o2 runs tests/test_bip_channels.c alone (the CAT_TP link of a
     * PUSH: the agent's maximum of retries, the identification data whole). Before
     * the osupdate block below, whose test of the first letter 'o' would take "o2".
     */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "o2") == 0) {
        test_bip_channels();
        return finish();
    }
    /*
     * URDOS_TEST_ONLY=o5 runs the suites of rows A143 (the ATR of a terminated card), A186 (MANAGE LSI
     * procedures 8 and 9), A154 (the eCAT sequence number) and A189 (TS 103 481 6.6.2.3), and those that read the ATR;
     * =o5n the tests of A143 and A186 and the eCAT suite (A154), for the planted faults. Before the block below,
     * whose test takes every name that begins with 'o'.
     */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "o5n") == 0) {
        test_conf_atr_o5();
        test_conf_t1_o5();
        ECAT_SUITE(test_ecat);
        return finish();
    }
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "o5") == 0) {
        test_conf_atr();
        test_channels();
        test_link();
        test_iso_t1();
        test_lsi();
        test_conf_t1();
        test_t0_wrapped();
        test_terminate();
        test_sc484();
        ECAT_SUITE(test_ecat);
        test_bip_channels();
        test_ota_gaps();
        return finish();
    }
    /*
     * URDOS_TEST_ONLY=o6 runs the suites of the USAT Interpreter in the toolkit runtime (sheet rows A223,
     * A225, A226, A227) and of the runtime's tables. Before the block below, whose test of the first letter alone takes "o6".
     */
    if (getenv("URDOS_TEST_ONLY") != NULL && strcmp(getenv("URDOS_TEST_ONLY"), "o6") == 0) {
        test_cat_tables();
        test_toolkit();
        test_cat_runtime();
        test_usat_interp();
        UI_SUITE(test_usat_admin);
        UI_SUITE(test_usat_machine);
        return finish();
    }
    /* URDOS_TEST_ONLY=osupdate runs tests/test_osupdate.c alone (its fault rows). */
    if (getenv("URDOS_TEST_ONLY") != NULL && getenv("URDOS_TEST_ONLY")[0] == 'o') {
        test_osupdate();
        return finish();
    }
    test_tables();
    test_fs();
    test_slice();
    test_platform();
    /* The package and heap areas of a profile and of the ISD-A (tests/test_areas.c). */
    test_areas();
    test_der_out();
    /* A profile's metadata and the notifications */
    SGP26_SUITE(test_metadata);
    SGP26_SUITE(test_notify);
    /* ES6 UpdateMetadata through the MNO-SD */
    test_sd_metadata();
    test_sd_perso();
    /* Secure Element Access Control, the ARA-M, ARA-C and ARF (tests/test_ara.c). */
    test_ara();
    /* The resident ARA and the OS ARA-M (tests/test_ara_resident.c). */
    test_ara_resident();
    /* The resident ARA's instances in GET STATUS and SET STATUS, the ARA-M per interface (tests/test_ara_resident.c). */
    test_ara_status();
    SGP26_SUITE(test_es10_info);
    test_rat();
    test_es10_profile();
    test_es10_rsp();
    test_eim_codec();
    /* The eIM configuration and the eCOs, LoadEuiccPackage. */
    test_eim_config();
    SGP26_SUITE(test_eim_package);
    test_es10_family();
    test_place();
    test_isdr();
    SGP26_SUITE(test_es10c);
    SGP26_SUITE(test_isdr_claims);
    test_connectivity();
    test_rpm();
    test_areas_card();
    /* The PSMOs and the IPA's own functions (its session ends with a power cycle). */
    SGP26_SUITE(test_psmo);
    SGP26_SUITE(test_emergency);
    test_lpae();
    test_mep();
    test_mep_ports();
    test_enterprise();
    test_e4e();
    test_profiles_v3();
    test_bsp();
    test_card();
    test_files();
    test_security();
    test_terminal();
    test_ctlv();
    test_cat_tables();
    test_proactive();
    test_toolkit();
    test_cat_runtime();
    test_usat_runtime();
    test_conf_cat();
    test_bip();
    test_bip_channels();
    test_ipae_settings();
    test_ipae();
    test_esipa_g84();
    test_ipae_w20();
    SGP26_SUITE(test_esipa_g85);
    SGP26_SUITE(test_esipa_compact);
    test_esipa_inject();
    SGP26_SUITE(test_esipa_own);
    SGP26_SUITE(test_esipa_direct);
    test_esipa_coap_inject();
    test_negative_ipae();
    test_aes_modes();
    test_ota();
    test_lwm2m();
    test_usat_interp();
    UI_SUITE(test_usat_admin);
    UI_SUITE(test_usat_machine);
    test_wipe();
    test_aka();
    test_lifecycle();
    test_channels();
    test_conf_commands();
    test_conf_security();
    test_se();
    test_conf_pins();
    test_conf_atr();
    test_milenage();
    test_sqn();
    test_aka_milenage();
    test_tuak();
    test_ed25519();
    test_mask();
    test_mask_users();
    test_tls_ed25519();
    test_tdea();
    test_scp03_s16();
    test_aka_tuak();
    test_aka_mapping();
    test_random();
    test_challenge();
    test_entropy();
    test_selftest();
    test_ecies();
    SGP26_SUITE(test_rsp_pki);
    SGP26_SUITE(test_rsp_v3);
    test_suci();
    test_identity();

    test_service_rules();
    test_auth_contexts();
    test_conf_nswo();
    test_aka_resync();
    test_lke();
    test_mbms();
    test_usat_pairing();
    test_hpsim();
    test_hpsim_interval();
    test_pico2_board();
    test_pico2_start();
    test_pico2_t1();
    test_bertlv();
    test_conf_bertlv();
    test_pkg_der();
    test_pkg_frame();
    test_pkg_files();
    test_pkg_sd();
    /* Every element and every warning of the profile package. */
    test_pkg_t20();
    test_ssim();
    test_crypto_sha1();
    test_eap();
    test_sd();
    test_rfm();
    test_ts103481_622();
    test_ts103481_64();

    test_rfm_rows();
    test_ota_gaps();
    test_ota_counter();
    test_scp81();
    test_ras_poll();
    test_admin();
    test_admin19();
    test_link();
    test_conf_files();
    test_conf_usim();
    test_flash_store();
    test_card_store();
    test_host_flash();
    /* The Pico 2's display text. */
    test_display_text();
    /* T=0 on the contacts. */
    test_iso_t0();
    /* T = 1 and the LSIs. */
    test_iso_t1();
    test_lsi();
    test_conf_t1();
    /* A domain's SCP03 session over T = 0, its wrapped commands' P3 as Lc. */
    test_t0_wrapped();
    /* The SCP03 library. */
    test_scp03();
    test_domain();
    test_sd_cmd();
    test_sd_status();
    /* The privileges of a security domain. */
    test_privileges();
    /* Assignment last, since it ends the card session and sets the crypto arena up anew for itself. */
    SGP26_SUITE(test_tls_policy);
    SGP26_SUITE(test_tls_policy_review_holds);
    SGP26_SUITE(test_tls_policy_review_findings);
    test_tls_policy_matrix();
    SGP26_SUITE(test_tls_policy_ci);
    test_tls_crl();
    test_dtls_client();
    test_tls_resume();
    test_coap();
    test_coap_server();
    test_scp82();
    /* After the policy's, which ended the card session; it sets the arena up anew for each session it plays. */
    test_tls_client();
    test_crypto_ext();
    test_terminate();
    RUNTIME_SUITE(test_sd_load);
    test_scp11();
    test_casd();
    test_sems();
    RUNTIME_SUITE(test_sems_ccm);
    RUNTIME_SUITE(test_sems_k47);
    RUNTIME_SUITE(test_sems_k52);
    test_isdr_keys();
    test_ecasd();
    RUNTIME_SUITE(test_sd_install);
    test_applet_rt();
    RUNTIME_SUITE(test_elf_upgrade);
    RUNTIME_SUITE(test_elf_upgrade_api);
    RUNTIME_SUITE(test_elf_upgrade_k48);
    test_sc484();
    ECAT_SUITE(test_ecat);
    test_sc484_tls();
    test_osupdate();
    test_pq();
    test_osupdate_pq();
    test_suci_hybrid();
    test_scws();
    SCWS_LOCAL_SUITE(test_scws_local);
    test_scws_tls();
    SCWS_LOCAL_SUITE(test_scws_https);
    test_app_ram();
    return finish();
}
