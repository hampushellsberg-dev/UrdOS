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
 * UrdOS tests: the UICC EAP client of ETSI TS 102 310 v9.1 (core/src/eap.c) and the method engine
 * (core/src/eap_aka.c) through the card's commands. The outside references: the TCA test specification v3.4's
 * test case 8.2.4.21 (pages 500 to 502), whose EAP-AKA' packets are those of a DF EAP too (the S-NSSAI is
 * outside the packet), and whose keys and identity are RFC 9048 Appendix D's Case 1: the card's EF EAPKEYS after
 * EAP-Success is held to Case 1's MSK. The EF DIR record of PE-MF-by-Template-4 (page 103) and the DF EAP of
 * PE-EAP-by-Template-1 (pages 155 and 156). Every table the document gives the card's side is enumerated: Tables
 * 5.1 to 5.3 (the record's objects), 6.1 (all 256 P2 values), 6.4 and 6.5 (the status words), 7.1 to 7.7 (the
 * files), Annex A.1; and RFC 4187 clause 10.1's and RFC 9048's attribute tables against a second transcription.
 * tests/test_eap.py runs the methods whole against a server of Python's hashlib, hmac and cryptography.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "pkg_text.h"
#include "support.h"
#include "urdos/eap.h"
#include "urdos/package.h"
#include "urdos/ssim.h"

void test_eap(void);

static uint8_t memory[65536];

static bool memory_read(void *ctx, uint32_t at, uint8_t *into, size_t len)
{
    (void)ctx;
    if (at > sizeof(memory) || len > sizeof(memory) - at) {
        return false;
    }
    memcpy(into, &memory[at], len);
    return true;
}

static bool memory_write(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    (void)ctx;
    if (at > sizeof(memory) || len > sizeof(memory) - at) {
        return false;
    }
    memcpy(&memory[at], data, len);
    return true;
}

static const urdos_storage plain = { NULL, sizeof(memory), memory_read, memory_write, NULL, NULL, NULL, NULL, NULL };
static urdos_fs eap_fs;

/*
 * The profile: the small package's header, PUK and PINs; the MF with an EF DIR whose USIM record carries the EAP objects
 * of Table 5.1 to 5.3 ('80' EAP-AKA and EAP-AKA', '81' DF '6D35' and '6D36', '82' "EAP-AKA"); the USIM with the keys of
 * PE-AKAParameters-16 (TCA test specification 6.14.9.18: Milenage of 3GPP TS 35.208 test set 19, sqnOptions '0E'); a
 * DF EAP '6D35' for EAP-AKA with PE-EAP-by-Template-1's files, and one '6D36' for EAP-AKA' whose EF PUId is RFC 9048
 * Case 1's identity "0555444333222111", no realm.
 */
#define EAP_DIR_RECORD                                                                                                \
    "61 2F 4F 10 " PKG_USIM_AID " 50 04 55 53 49 4D 73 15 A0 13 80 02 17 32 81 04 6D 35 6D 36 82 07 45 41 50 2D 41 4B 41"
#define EAP_MF                                                                                                        \
    PKG_MF_OPEN PKG_MF_MF PKG_MF_ICCID "A5{ A1{ 82 04 42 21 00 40 80 01 80 } 83 31 " EAP_DIR_RECORD " } " PKG_MF_ARR "} "
#define EAP_AKA_16                                                                                                    \
    "A4{ A0{ 80 00 81 01 07 } A1{ A1{ 80 01 01 81 01 01 82 10 51 22 25 02 14 C3 3E 72 3A 5D D5 23 FC 14 5F C0"       \
    " 83 10 98 1D 46 4C 7C 52 EB 6E 50 36 23 49 84 AD 0B CF 86 03 01 02 03 } } 82 01 0E } "
/* PE-EAP-by-Template-1 (pages 155 and 156): DF '6D35', EF EAPKEYS of '84' with the MSK and EMSK it gives, EF PUId, EF Ps, EF CurID, EF ReID, EF Realm. */
#define EAP_DF_AKA                                                                                                    \
    "BB{ A0{ 80 00 81 01 09 } 81 06 67 81 0F 01 02 0C A2{ A1{ 83 02 6D 35 C6 02 01 0A } }"                            \
    " A3{ A1{ 80 01 84 } 83 04 80 40 39 D4 } A4{}"                                                                    \
    " A5{ A1{ 80 01 64 } 83 10 31 31 32 33 34 35 36 37 38 39 30 39 38 37 36 35 }"                                     \
    " A6{ A1{ 80 01 64 } 83 09 33 73 37 61 68 36 6E 39 71 } A7{ A1{ 80 01 64 } }"                                     \
    " A8{ A1{ 80 01 64 } 83 1D 80 17 35 33 39 35 33 37 35 34 00 6D 79 6F 70 65 72 61 74 6F 72 2E 63 6F 6D 81 02 00 01 }" \
    " A9{ A1{ 80 01 0F } 83 0F 0E 6D 79 6F 70 65 72 61 74 6F 72 2E 63 6F 6D } } "
#define EAP_DF_PRIME                                                                                                  \
    "BB{ A0{ 80 00 81 01 0A } 81 06 67 81 0F 01 02 0C A2{ A1{ 83 02 6D 36 C6 02 01 0A } }"                            \
    " A3{ A1{ 80 01 84 } } A4{} A5{ A1{ 80 01 20 } 83 10 30 35 35 35 34 34 34 33 33 33 32 32 32 31 31 31 }"         \
    " A6{ A1{ 80 01 20 } } A7{ A1{ 80 01 40 } } A8{ A1{ 80 01 40 } } A9{ A1{ 80 01 10 } } } "
#define EAP_PROFILE                                                                                                   \
    PKG_SMALL_HEADER EAP_MF PKG_SMALL_PUK PKG_SMALL_PIN_MF PKG_SMALL_GFM PKG_SMALL_USIM PKG_SMALL_PIN_USIM EAP_AKA_16 \
        EAP_DF_AKA EAP_DF_PRIME PKG_SMALL_END

static bool installed_with(const char *text)
{
    static uint8_t package[8192];
    static urdos_install install;
    size_t len = pkg_text(text, package, sizeof(package));
    urdos_fs empty;

    memset(memory, 0, sizeof(memory));
    CHECK_EQ_U(urdos_fs_format(&empty, &plain, 128, 24, 24), URDOS_FS_OK);
    CHECK_EQ_U(urdos_fs_mount(&eap_fs, &plain), URDOS_FS_OK);
    urdos_install_begin_in_place(&install, &eap_fs);
    (void)urdos_install_feed(&install, package, len);
    if (len == 0u || !urdos_install_finish(&install)) {
        return false;
    }
    /*
     * A424: the card's seed under the MF, as the reference image has one
     * (tests/support.c). With masking on, EAP-AKA's run of Milenage draws its masks from
     * the card's generator, which a card without a seed cannot instantiate ('6F 00').
     */
    {
        urdos_object_info info = { URDOS_OBJECT_SEED, 0u, 0u, 0u, URDOS_RANDOM_SEED_LEN };
        uint8_t seed[URDOS_RANDOM_SEED_LEN];

        info.owner = urdos_fs_mf(&eap_fs);
        CHECK_EQ_U(hex_bytes(TEST_SEED, seed, sizeof(seed)), URDOS_RANDOM_SEED_LEN);
        return urdos_fs_object_create(&eap_fs, &info, seed) == URDOS_FS_OK;
    }
}

/* The card on the profile, the USIM selected and PIN 1 verified, then the DF given (by its FID under the ADF). */
static void card_in(const char *df)
{
    char text[64];

    urdos_card_init(&card, &urdos_build_features, &eap_fs);
    urdos_card_power_on(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 10 " PKG_USIM_AID), 0x9000u);
    CHECK_EQ_U(run_hex("00 20 00 01 08 31 32 33 34 FF FF FF FF"), 0x9000u);
    if (df != NULL) {
        (void)snprintf(text, sizeof(text), "00 A4 00 0C 02 %s", df);
        CHECK_EQ_U(run_hex(text), 0x9000u);
    }
}

/* EAP Authenticate with the even code: CLA '00', INS '88', P1 '00', P2 '00', the packet; the response fetched. */
static unsigned eap(const char *packet)
{
    uint8_t apdu[5u + 255u];
    size_t n = hex_bytes(packet, &apdu[5], 255u);
    unsigned sw;

    apdu[0] = 0x00u;
    apdu[1] = 0x88u;
    apdu[2] = 0x00u;
    apdu[3] = 0x00u;
    apdu[4] = (uint8_t)n;
    sw = run(apdu, 5u + n);
    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

static urdos_node usim(void)
{
    urdos_node node = URDOS_NODE_NONE;

    while ((node = urdos_fs_next_adf(&eap_fs, node)) != URDOS_NODE_NONE) {
        uint8_t name[URDOS_DF_NAME_MAX];

        if (urdos_fs_df_name(&eap_fs, node, name) == 16u && name[5] == 0x10u && name[6] == 0x02u) {
            return node;
        }
    }
    return URDOS_NODE_NONE;
}

/* A file of a DF EAP: `hex` at its beginning, 'FF' to its end. */
static bool file_is(uint16_t df_fid, uint16_t fid, const char *hex)
{
    uint8_t want[256];
    uint8_t got[256];
    size_t n = hex_bytes(hex, want, sizeof(want));
    urdos_node df = urdos_fs_child(&eap_fs, usim(), df_fid);
    urdos_node ef = urdos_fs_child(&eap_fs, df, fid);
    urdos_file_info info;

    if (ef == URDOS_NODE_NONE || !urdos_fs_info(&eap_fs, ef, &info) || info.size > sizeof(got) || info.size < n ||
        !urdos_fs_read(&eap_fs, ef, 0u, got, info.size)) {
        return false;
    }
    for (size_t i = n; i < info.size; i++) {
        if (got[i] != 0xFFu) {
            return false;
        }
    }
    return memcmp(got, want, n) == 0;
}

/* The steps of test case 8.2.4.21 (pages 501 and 502) as EAP packets. */
#define TCA_STEP_6 "01 01 00 0C 32 05 00 00 0A 01 00 00"
#define TCA_STEP_9 "02 01 00 1C 32 05 00 00 0E 05 00 10 30 35 35 35 34 34 34 33 33 33 32 32 32 31 31 31"
#define TCA_STEP_10                                                                                                   \
    "01 02 00 50 32 01 00 00 01 05 00 00 81 e9 2b 6c 0e e0 e1 2e bc eb a8 d9 2a 99 df a5"                             \
    " 02 05 00 00 BB 52 E9 1C 74 7A c3 ab 2A 5C 23 D1 5E E3 51 D5 18 01 00 01 17 02 00 04 57 4C 41 4E"                \
    " 0B 05 00 00 E9 C8 CD AA 72 E7 E2 E6 F4 2B D1 2D 4E 5D 34 9D"
#define TCA_STEP_13 "02 02 00 28 32 01 00 00 03 03 00 40 28 D7 B0 F2 A2 EC 3D E5 0B 05 00 00 EF FC 74 0F 48 B6 A3 35 10 94 9F 8A 9F 7D 53 75"
#define TCA_STEP_14 "03 03 00 04"
/* RFC 9048 Appendix D, Case 1: the MSK. */
#define CASE_1_MSK                                                                                                    \
    "67c42d9aa56c1b79e295e3459fc3d187d42be0bf818d3070e362c5e967a4d544e8ecfe19358ab3039aff03b7c930588c055babee58a02650b067ec4e9347c75a"

/* EAP-AKA' in DF '6D36': 8.2.4.21's packets, EF EAPKEYS with Case 1's MSK, EF EAPSTATUS, EF CurID. */
static void test_aka_prime_vectors(void)
{
    CHECK(installed_with(EAP_PROFILE));
    card_in("6D36");
    CHECK(file_is(0x6D36u, URDOS_EAP_FID_STATUS, "00"));
    CHECK_EQ_U(eap(TCA_STEP_6), 0x9000u);
    CHECK(data_is(TCA_STEP_9));
    /* The method has started: "Authenticating"; no keys and no current identity of an authentication not there. */
    CHECK(file_is(0x6D36u, URDOS_EAP_FID_STATUS, "01"));
    CHECK(file_is(0x6D36u, URDOS_EAP_FID_KEYS, ""));
    CHECK(file_is(0x6D36u, URDOS_EAP_FID_CURID, ""));
    CHECK_EQ_U(eap(TCA_STEP_10), 0x9000u);
    CHECK(data_is(TCA_STEP_13));
    /* EAP-Success: no response data (clause 6.1.1, "Either none"), the MSK in EF EAPKEYS, the EMSK not (E7), "Authenticated". */
    CHECK_EQ_U(eap(TCA_STEP_14), 0x9000u);
    CHECK_EQ_U(out_len, 2u);
    CHECK(file_is(0x6D36u, URDOS_EAP_FID_KEYS, "80 40 " CASE_1_MSK));
    CHECK(file_is(0x6D36u, URDOS_EAP_FID_STATUS, "02"));
    CHECK(file_is(0x6D36u, URDOS_EAP_FID_CURID, "00 10 30 35 35 35 34 34 34 33 33 33 32 32 32 31 31 31"));
    /* The same challenge again in a new conversation: the SEQ was taken, a synchronisation failure with AT_AUTS and AT_KDF's copy. */
    CHECK_EQ_U(eap(TCA_STEP_10), 0x9000u);
    CHECK(out_len == 2u + 8u + 16u + 4u && out[4] == 0x32u && out[5] == 0x04u && out[8] == 0x04u && out[9] == 0x04u);
    CHECK(memcmp(&out[out_len - 6u], "\x18\x01\x00\x01", 4) == 0);
    /* EAP-Failure now (after a method round): '98 62', "Held", the keys and current identity gone. */
    CHECK_EQ_U(eap("04 04 00 04"), 0x9862u);
    CHECK(file_is(0x6D36u, URDOS_EAP_FID_STATUS, "03"));
    CHECK(file_is(0x6D36u, URDOS_EAP_FID_KEYS, ""));
    CHECK(file_is(0x6D36u, URDOS_EAP_FID_CURID, ""));
}

/* TS 102 310 clause 6.1: where the command runs, P1 and P2 (Table 6.1, all 256 values), Lc, PIN, the method's DF. */
static void test_command(void)
{
    char text[64];
    unsigned taken = 0;

    CHECK(installed_with(EAP_PROFILE));
    /* Outside a DF EAP the even code is the USIM's: P2 '00' is no context of it. */
    card_in(NULL);
    CHECK_EQ_U(eap(TCA_STEP_6), 0x6A86u);
    /* In DF '6D35', before PIN 1: "may require ... user PIN verification". */
    urdos_card_init(&card, &urdos_build_features, &eap_fs);
    urdos_card_power_on(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 10 " PKG_USIM_AID), 0x9000u);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6D 35"), 0x9000u);
    CHECK_EQ_U(eap("01 07 00 05 01"), 0x6982u);
    card_in("6D35");
    /* Table 6.1: P2 '00' alone, as no application here defines a reference data number; every other value '6A 86'. */
    for (unsigned p2 = 0; p2 <= 0xFFu; p2++) {
        unsigned sw;

        (void)snprintf(text, sizeof(text), "00 88 00 %02X 05 01 07 00 05 01", p2);
        sw = run_hex(text);
        if (sw == 0x6A86u) {
            continue;
        }
        CHECK_EQ_U(p2, 0u);
        CHECK_EQ_U(sw & 0xFF00u, 0x6100u);
        taken++;
    }
    CHECK_EQ_U(taken, 1u);
    /* P1 as TS 102 221's even code: '00'. Lc: an EAP header at least. */
    CHECK_EQ_U(run_hex("00 88 01 00 05 01 07 00 05 01"), 0x6A86u);
    CHECK_EQ_U(run_hex("00 88 00 00 03 01 07 00"), 0x6700u);
    CHECK_EQ_U(run_hex("00 88 00 00 01 01"), 0x6700u);
}

/* RFC 3748 clauses 4 and 5 as the card's side has them, in DF '6D35' (EAP-AKA). */
static void test_eap_layer(void)
{
    CHECK(installed_with(EAP_PROFILE));
    card_in("6D35");
    /*
     * EAP-Request/Identity: the pseudonym of EF Ps with EF Realm's realm (RFC 4187 clause 4.1.3: "if the peer has a
     * pseudonym username available"); EF ReID's identity has no state beside it, so it is not offered.
     */
    CHECK_EQ_U(eap("01 07 00 05 01"), 0x9000u);
    CHECK(data_is("02 07 00 1D 01 33 73 37 61 68 36 6E 39 71 40 6D 79 6F 70 65 72 61 74 6F 72 2E 63 6F 6D"));
    /* Notification: a Response with no Type-Data (clause 5.2). */
    CHECK_EQ_U(eap("01 08 00 09 02 48 69 21 21"), 0x9000u);
    CHECK(data_is("02 08 00 05 02"));
    /* Another authentication type, the Expanded Type among them: a legacy Nak naming EAP-AKA (clause 5.3.1). */
    CHECK_EQ_U(eap("01 09 00 06 0D 20"), 0x9000u);
    CHECK(data_is("02 09 00 06 03 17"));
    CHECK_EQ_U(eap("01 0A 00 0C FE 00 00 00 00 00 00 17"), 0x9000u);
    CHECK(data_is("02 0A 00 06 03 17"));
    /* A Nak in a Request; a Length beyond the packet; a Length below the header; a Code EAP does not have: silently discarded ('62 00'). */
    CHECK_EQ_U(eap("01 0B 00 06 03 17"), 0x6200u);
    CHECK_EQ_U(eap("01 0C 00 09 01"), 0x6200u);
    CHECK_EQ_U(eap("01 0C 00 03 01"), 0x6200u);
    CHECK_EQ_U(eap("05 0C 00 04"), 0x6200u);
    /* A "canned" Success and a Success before the challenge round: discarded (RFC 3748 clause 4.2, RFC 4187 clause 6.3.4). */
    CHECK_EQ_U(eap("03 0D 00 04"), 0x6200u);
    /* The method: AKA-Identity with AT_PERMANENT_ID_REQ, the permanent identity of EF PUId and EF Realm. */
    CHECK_EQ_U(eap("01 0E 00 0C 17 05 00 00 0A 01 00 00"), 0x9000u);
    CHECK(data_is("02 0E 00 2C 17 05 00 00 0E 09 00 1F 31 31 32 33 34 35 36 37 38 39 30 39 38 37 36 35 40 6D 79 6F 70 65 72 61 74 6F 72 2E 63 6F 6D 00"));
    /* After a method Response, no Nak (clause 4.1): another type is discarded. */
    CHECK_EQ_U(eap("01 0F 00 06 0D 20"), 0x6200u);
    /* A second AT_PERMANENT_ID_REQ in the exchange: unexpected (RFC 4187 clause 9.1), AKA-Client-Error code 0. */
    CHECK_EQ_U(eap("01 10 00 0C 17 05 00 00 0A 01 00 00"), 0x9000u);
    CHECK(data_is("02 10 00 0C 17 0E 00 00 16 01 00 00"));
    /* A Success after a Client-Error is still discarded; the Failure is taken: '98 62' (Table 6.5), "Held". */
    CHECK_EQ_U(eap("03 11 00 04"), 0x6200u);
    CHECK_EQ_U(eap("04 11 00 04"), 0x9862u);
    CHECK(file_is(0x6D35u, URDOS_EAP_FID_STATUS, "03"));
    /* EAP-Response/Identity from the terminal (clause 6.1.1's NOTE): taken, no response; any other Response discarded. */
    CHECK_EQ_U(eap("02 12 00 09 01 61 62 63 64"), 0x9000u);
    CHECK_EQ_U(out_len, 2u);
    CHECK_EQ_U(eap("02 12 00 06 03 17"), 0x6200u);
    /* The rounds' rules (RFC 4187 clauses 4.1.5 and 9.1): AT_ANY_ID_REQ first, then AT_FULLAUTH_ID_REQ, then AT_PERMANENT_ID_REQ, and no fourth. */
    CHECK_EQ_U(eap("01 13 00 05 01"), 0x9000u);
    CHECK_EQ_U(eap("01 14 00 0C 17 05 00 00 0D 01 00 00"), 0x9000u);
    CHECK(out_len > 12u && out[5] == 0x05u && out[8] == 0x0Eu);
    CHECK_EQ_U(eap("01 15 00 0C 17 05 00 00 11 01 00 00"), 0x9000u);
    CHECK(out_len > 12u && out[5] == 0x05u && out[8] == 0x0Eu);
    CHECK_EQ_U(eap("01 16 00 0C 17 05 00 00 0A 01 00 00"), 0x9000u);
    CHECK(out_len > 12u && out[5] == 0x05u && out[8] == 0x0Eu);
    CHECK_EQ_U(eap("01 17 00 0C 17 05 00 00 0A 01 00 00"), 0x9000u);
    CHECK(data_is("02 17 00 0C 17 0E 00 00 16 01 00 00"));
    /* AT_ANY_ID_REQ after the first round; two identity requests in one; none: Client-Error. */
    CHECK_EQ_U(eap("01 18 00 05 01"), 0x9000u);
    CHECK_EQ_U(eap("01 19 00 0C 17 05 00 00 0A 01 00 00"), 0x9000u);
    CHECK_EQ_U(eap("01 1A 00 0C 17 05 00 00 0D 01 00 00"), 0x9000u);
    CHECK(data_is("02 1A 00 0C 17 0E 00 00 16 01 00 00"));
    CHECK_EQ_U(eap("01 1B 00 05 01"), 0x9000u);
    CHECK_EQ_U(eap("01 1C 00 10 17 05 00 00 0A 01 00 00 11 01 00 00"), 0x9000u);
    CHECK(data_is("02 1C 00 0C 17 0E 00 00 16 01 00 00"));
    CHECK_EQ_U(eap("01 1D 00 05 01"), 0x9000u);
    CHECK_EQ_U(eap("01 1E 00 08 17 05 00 00"), 0x9000u);
    CHECK(data_is("02 1E 00 0C 17 0E 00 00 16 01 00 00"));
    /* An unknown Subtype; a Notification whose S and P bits are both set; a Reauthentication with no fast re-authentication identity sent. */
    CHECK_EQ_U(eap("01 1F 00 05 01"), 0x9000u);
    CHECK_EQ_U(eap("01 20 00 08 17 63 00 00"), 0x9000u);
    CHECK(data_is("02 20 00 0C 17 0E 00 00 16 01 00 00"));
    CHECK_EQ_U(eap("01 21 00 05 01"), 0x9000u);
    CHECK_EQ_U(eap("01 22 00 0C 17 0C 00 00 0C 01 C0 00"), 0x9000u);
    CHECK(data_is("02 22 00 0C 17 0E 00 00 16 01 00 00"));
    CHECK_EQ_U(eap("01 23 00 05 01"), 0x9000u);
    CHECK_EQ_U(eap("01 24 00 1C 17 0D 00 00 0B 05 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"), 0x9000u);
    CHECK(data_is("02 24 00 0C 17 0E 00 00 16 01 00 00"));
    /* A notification before the challenge round (P bit 1, "General failure" 16384): acknowledged without AT_MAC, then the Failure. */
    CHECK_EQ_U(eap("01 25 00 05 01"), 0x9000u);
    CHECK_EQ_U(eap("01 26 00 0C 17 0C 00 00 0C 01 40 00"), 0x9000u);
    CHECK(data_is("02 26 00 08 17 0C 00 00"));
    CHECK_EQ_U(eap("01 27 00 0C 17 0C 00 00 0C 01 40 00"), 0x9000u);
    CHECK(data_is("02 27 00 0C 17 0E 00 00 16 01 00 00"));
    CHECK_EQ_U(eap("04 27 00 04"), 0x9862u);
    /*
     * Every notification code (clause 10.19, all 65536) before a challenge round, each the one round of an exchange: the
     * P bit set and S clear answered without AT_MAC ("the peer MUST respond ... even if the peer did not recognize the
     * notification code"); P and S both set ("if the P bit is set to one, then the S bit MUST be set to zero") and P clear
     * (only "after a successful EAP/AKA-Challenge round") refused with Client-Error.
     */
    {
        unsigned answered = 0;
        unsigned refused = 0;

        for (unsigned code = 0; code <= 0xFFFFu; code++) {
            char text[64];

            CHECK_EQ_U(eap("01 28 00 05 01"), 0x9000u);
            (void)snprintf(text, sizeof(text), "01 29 00 0C 17 0C 00 00 0C 01 %02X %02X", code >> 8, code & 0xFFu);
            CHECK_EQ_U(eap(text), 0x9000u);
            if (out_len == 2u + 8u) {
                answered++;
                CHECK((code & 0x4000u) != 0u && (code & 0x8000u) == 0u);
            } else {
                refused++;
                CHECK(data_is("02 29 00 0C 17 0E 00 00 16 01 00 00"));
            }
        }
        CHECK_EQ_U(answered, 16384u);
        CHECK_EQ_U(refused, 49152u);
    }
}

/*
 * Tables 5.1 to 5.3: PE-MF-by-Template-4's record (page 103: EAP-AKA in '6D35'), lists with an expanded type, lists of
 * unequal length, a missing object.
 */
static void test_dir_record(void)
{
    static const char *const tca = "61 2C 4F 10 A0 00 00 00 87 10 02 FF 33 FF 01 89 00 00 01 00 50 04 55 53 49 4D 73 12 A0 10 80 01 17 81 02 6D 35"
                                   " 82 07 45 41 50 2D 41 4B 41";
    uint8_t record[128];
    size_t n = hex_bytes(tca, record, sizeof(record));
    uint8_t type = 0xEEu;

    CHECK(urdos_eap_dir_method(record, n, 0x6D35u, &type) && type == URDOS_EAP_TYPE_AKA);
    CHECK(!urdos_eap_dir_method(record, n, 0x6D36u, &type));
    CHECK(urdos_eap_dir_lists(record, n, URDOS_EAP_TYPE_AKA) && !urdos_eap_dir_lists(record, n, URDOS_EAP_TYPE_AKA_PRIME));
    /* Every length cut short: none reads. */
    for (size_t len = 0; len < n; len++) {
        CHECK(!urdos_eap_dir_method(record, len, 0x6D35u, &type));
    }
    /* An expanded type first (eight octets), EAP-AKA' second: the second DF is EAP-AKA', the first no type (0). */
    n = hex_bytes("61 1E 4F 05 A0 00 00 00 87 73 15 A0 13 80 09 FE 00 00 00 00 00 00 17 32 81 04 6D 35 6D 36 82 00", record, sizeof(record));
    CHECK(urdos_eap_dir_method(record, n, 0x6D36u, &type) && type == URDOS_EAP_TYPE_AKA_PRIME);
    CHECK(urdos_eap_dir_method(record, n, 0x6D35u, &type) && type == 0u);
    /* Two types and one DF; an odd DF list; an expanded type cut short; '82' missing; 'A0' not first. */
    n = hex_bytes("61 13 4F 05 A0 00 00 00 87 73 0A A0 08 80 02 17 32 81 02 6D 35 82 00", record, sizeof(record));
    CHECK(!urdos_eap_dir_method(record, n, 0x6D35u, &type));
    n = hex_bytes("61 13 4F 05 A0 00 00 00 87 73 0A A0 08 80 01 17 81 03 6D 35 00 82 00", record, sizeof(record));
    CHECK(!urdos_eap_dir_method(record, n, 0x6D35u, &type));
    n = hex_bytes("61 13 4F 05 A0 00 00 00 87 73 0A A0 08 80 02 17 FE 81 02 6D 35 82 00", record, sizeof(record));
    CHECK(!urdos_eap_dir_method(record, n, 0x6D35u, &type));
    n = hex_bytes("61 11 4F 05 A0 00 00 00 87 73 08 A0 06 80 01 17 81 02 6D 35", record, sizeof(record));
    CHECK(!urdos_eap_dir_method(record, n, 0x6D35u, &type));
    n = hex_bytes("61 13 4F 05 A0 00 00 00 87 73 0A A1 08 80 01 17 81 02 6D 35 82 00", record, sizeof(record));
    CHECK(!urdos_eap_dir_method(record, n, 0x6D35u, &type));
    /* The methods this card has clients of: EAP-AKA and EAP-AKA', of the 256 one-octet types. */
    {
        unsigned built = 0;

        for (unsigned t = 0; t <= 0xFFu; t++) {
            built += urdos_eap_method_built((uint8_t)t) ? 1u : 0u;
        }
        CHECK_EQ_U(built, 2u);
        CHECK(urdos_eap_method_built(URDOS_EAP_TYPE_AKA) && urdos_eap_method_built(URDOS_EAP_TYPE_AKA_PRIME));
    }
}

/* A DF EAP for a method this card has no client of (EAP-MD5, the document's example): '69 85', with either code. */
static void test_method_without_client(void)
{
    static const char *const md5 = "BB{ A0{ 80 00 81 01 0B } 81 06 67 81 0F 01 02 0C A2{ A1{ 83 02 6D 37 C6 02 01 0A } } A4{} } ";
    char text[8192];

    (void)snprintf(text, sizeof(text), "%s", PKG_SMALL_HEADER PKG_MF_OPEN PKG_MF_MF PKG_MF_ICCID
                   "A5{ A1{ 82 04 42 21 00 40 80 01 80 } 83 31 61 2F 4F 10 " PKG_USIM_AID " 50 04 55 53 49 4D 73 15 A0 13 80 02 17 04"
                   " 81 04 6D 35 6D 37 82 07 45 41 50 2D 4D 44 35 } " PKG_MF_ARR "} " PKG_SMALL_PUK PKG_SMALL_PIN_MF PKG_SMALL_GFM
                   PKG_SMALL_USIM PKG_SMALL_PIN_USIM EAP_AKA_16 EAP_DF_AKA);
    (void)snprintf(&text[strlen(text)], sizeof(text) - strlen(text), "%s%s", md5, PKG_SMALL_END);
    CHECK(installed_with(text));
    card_in("6D37");
    CHECK_EQ_U(eap("01 07 00 05 01"), 0x6985u);
    {
        urdos_command cmd;
        urdos_response resp;
        static const uint8_t data[] = { 0x53u, 0x05u, 0x01u, 0x07u, 0x00u, 0x05u, 0x01u };

        memset(&cmd, 0, sizeof(cmd));
        cmd.ins = 0x89u;
        cmd.p1 = 0x80u;
        cmd.has_p3 = true;
        cmd.data = data;
        cmd.data_len = sizeof(data);
        cmd.p3 = sizeof(data);
        resp.buf = out;
        resp.len = 0;
        CHECK_EQ_U(urdos_ssim_authenticate(&card, &cmd, &resp), 0x6985u);
    }
}

/* The odd instruction in a DF EAP: the same chain as the SSIM's, '53' objects (TS 102 310 clause 6.1.1). */
static void test_odd(void)
{
    static uint8_t data[300];
    urdos_command cmd;
    urdos_response resp;
    uint8_t want[64];
    size_t n;

    CHECK(installed_with(EAP_PROFILE));
    card_in("6D36");
    memset(&cmd, 0, sizeof(cmd));
    cmd.ins = 0x89u;
    cmd.p1 = 0x80u;
    cmd.has_p3 = true;
    cmd.data_len = (uint16_t)hex_bytes("53 0C " TCA_STEP_6, data, sizeof(data));
    cmd.data = data;
    cmd.p3 = (uint8_t)cmd.data_len;
    resp.buf = out;
    resp.len = 0;
    CHECK_EQ_U(urdos_ssim_authenticate(&card, &cmd, &resp), 0x62F3u);
    memset(&cmd, 0, sizeof(cmd));
    cmd.ins = 0x89u;
    cmd.p1 = 0xA0u;
    cmd.has_p3 = true;
    resp.len = 0;
    CHECK_EQ_U(urdos_ssim_authenticate(&card, &cmd, &resp), 0x9000u);
    n = hex_bytes("53 1C " TCA_STEP_9, want, sizeof(want));
    CHECK(resp.len == n && memcmp(resp.buf, want, n) == 0);
}

/*
 * RFC 4187 clause 10.1's table and RFC 9048's Tables 1 and 2, transcribed a second time from the pages: each row the
 * card has against this one, row by row, and the count of rows (22 and 23).
 */
static void test_attribute_tables(void)
{
    /* The cells of the eleven messages as the pages print them, "0", "1", "0-1", "0*", "0+", "1+", then E. */
    static const struct {
        uint8_t type;
        const char *cells;
    } aka[] = {
        { 10u, "0-1 0 0 0 0 0 0 0 0 0 0 N" }, { 13u, "0-1 0 0 0 0 0 0 0 0 0 0 N" }, { 17u, "0-1 0 0 0 0 0 0 0 0 0 0 N" },
        { 14u, "0 0-1 0 0 0 0 0 0 0 0 0 N" }, { 1u, "0 0 1 0 0 0 0 0 0 0 0 N" },     { 2u, "0 0 1 0 0 0 0 0 0 0 0 N" },
        { 3u, "0 0 0 1 0 0 0 0 0 0 0 N" },    { 4u, "0 0 0 0 0 0 0 0 0 0 1 N" },     { 132u, "0 0 0-1 0 0 0 0 0 0 0 0 Y" },
        { 133u, "0 0 0-1 0 0 0 0 0-1 0 0 0 Y" }, { 129u, "0 0 0-1 0* 0-1 0-1 0 1 1 0 0 N" }, { 130u, "0 0 0-1 0* 0-1 0-1 0 1 1 0 0 N" },
        { 6u, "0 0 0-1 0* 0-1 0-1 0 0-1 0-1 0 0 Y" }, { 134u, "0 0 0-1 0-1 0 0 0 0-1 0-1 0 0 N" }, { 135u, "0 0 0-1 0-1 0 0 0 0-1 0-1 0 0 N" },
        { 11u, "0 0 1 1 0-1 0-1 0 1 1 0 0 N" }, { 19u, "0 0 0 0 0-1 0-1 0 1 1 0 0 Y" }, { 20u, "0 0 0 0 0 0 0 0 0-1 0 0 Y" },
        { 21u, "0 0 0 0 0 0 0 1 0 0 0 Y" },     { 12u, "0 0 0 0 1 0 0 0 0 0 0 N" },     { 22u, "0 0 0 0 0 0 1 0 0 0 0 N" },
        { 136u, "0 0 1 0 0 0 0 0 0 0 0 N" },
    };
    static const struct {
        uint8_t type;
        const char *cells;
    } prime[] = {
        { 10u, "0-1 0 0 0 0 0 0 0 0 0 0 N" }, { 13u, "0-1 0 0 0 0 0 0 0 0 0 0 N" }, { 17u, "0-1 0 0 0 0 0 0 0 0 0 0 N" },
        { 14u, "0 0-1 0 0 0 0 0 0 0 0 0 N" }, { 1u, "0 0 1 0 0 0 0 0 0 0 0 N" },     { 2u, "0 0 1 0 0 0 0 0 0 0 0 N" },
        { 3u, "0 0 0 1 0 0 0 0 0 0 0 N" },    { 4u, "0 0 0 0 0 0 0 0 0 0 1 N" },     { 132u, "0 0 0-1 0 0 0 0 0 0 0 0 Y" },
        { 133u, "0 0 0-1 0 0 0 0 0-1 0 0 0 Y" }, { 129u, "0 0 0-1 0* 0-1 0-1 0 1 1 0 0 N" }, { 130u, "0 0 0-1 0* 0-1 0-1 0 1 1 0 0 N" },
        { 6u, "0 0 0-1 0* 0-1 0-1 0 0-1 0-1 0 0 Y" }, { 134u, "0 0 0-1 0-1 0 0 0 0-1 0-1 0 0 N" }, { 135u, "0 0 0-1 0-1 0 0 0 0-1 0-1 0 0 N" },
        { 11u, "0 0 1 0-1 0-1 0-1 0 1 1 0 0 N" }, { 19u, "0 0 0 0 0-1 0-1 0 1 1 0 0 Y" }, { 20u, "0 0 0 0 0 0 0 0 0-1 0 0 Y" },
        { 21u, "0 0 0 0 0 0 0 1 0 0 0 Y" },     { 12u, "0 0 0 0 1 0 0 0 0 0 0 N" },     { 22u, "0 0 0 0 0 0 1 0 0 0 0 N" },
        { 24u, "0 0 1+ 0+ 0 0 0 0 0 0 1+ N" },  { 23u, "0 0 1 0 0 0 0 0 0 0 0 N" },
    };
    static const char *const names[] = { "0", "1", "0-1", "0*", "0+", "1+" };
    const urdos_eap_attribute_row *rows;
    size_t count = 0;

    for (unsigned t = 0; t < 2u; t++) {
        size_t want = t == 0u ? sizeof(aka) / sizeof(aka[0]) : sizeof(prime) / sizeof(prime[0]);

        rows = urdos_eap_attributes(t == 0u ? URDOS_EAP_TYPE_AKA : URDOS_EAP_TYPE_AKA_PRIME, &count);
        CHECK(rows != NULL);
        CHECK_EQ_U(count, want);
        for (size_t i = 0; rows != NULL && i < count && i < want; i++) {
            char cells[96];
            size_t at = 0;
            uint8_t type = t == 0u ? aka[i].type : prime[i].type;
            const char *page = t == 0u ? aka[i].cells : prime[i].cells;

            for (unsigned m = 0; m < URDOS_EAP_MESSAGES; m++) {
                at += (size_t)snprintf(&cells[at], sizeof(cells) - at, "%s ", names[rows[i].quantity[m]]);
            }
            (void)snprintf(&cells[at], sizeof(cells) - at, "%s", rows[i].nested ? "Y" : "N");
            CHECK_EQ_U(rows[i].type, type);
            CHECK(strcmp(cells, page) == 0);
        }
    }
    CHECK(urdos_eap_attributes(0x04u, &count) == NULL && count == 0u);
}

void test_eap(void)
{
    test_attribute_tables();
    test_dir_record();
    test_aka_prime_vectors();
    test_command();
    test_eap_layer();
    test_method_without_client();
    test_odd();
}
