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
 * UrdOS tests: the CASD and scenario #3 of GP Amendment A v1.2 (A101; core/src/casd.c). The receipts and keys
 * are Python's `cryptography` (tools/vectors/casd.py: ECDH, X963KDF, CMAC), which shares no code with the
 * card; the case with a DR, whose value the card draws, is held to this file's own X9.63 loop over SHA-256.
 */
#include <stdio.h>
#include <string.h>

#include "casd.h"
#include "check.h"
#include "internal.h"
#include "sd_key.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/domain.h"
#include "urdos/platform.h"
#include "urdos/rsp_pki.h"
#include "urdos/scp03.h"
#include "urdos/sd.h"
#include "urdos/sd_perso.h"
#include "urdos/wipe.h"

#include "vectors/casd.inc"

#define MNO 0u
#define SSD 1u
#define CASD_INDEX 1u
#define CASD_AID_HEX "A00000015153504341534400"
/* P1 of STORE DATA: last block, DGI format, case 4 (GPCS v2.4 Table 11-89). */
#define P1_LAST_DGI_CASE4 0x89u

static const uint8_t CASD_AID_OCTETS[URDOS_CASD_AID_LEN] = URDOS_CASD_AID;

/* The off-card side's blinding of a point multiplication (it changes no result: urdos/rsp_pki.h); the card's needs a command. */
static bool test_blind(void *context, uint8_t *into, size_t len)
{
    size_t i;

    (void)context;
    for (i = 0u; i < len; i++) {
        into[i] = (uint8_t)(0x3Cu + 11u * i);
    }
    return true;
}

static void work_begins(void)
{
    test_work_begins();
    if (card.platform != NULL && &card.platform->tx != urdos_card_tx(&card)) {
        CHECK(urdos_tx_begin(&card.platform->tx));
    }
}

static void work_ends(void)
{
    if (card.platform != NULL && &card.platform->tx != urdos_card_tx(&card)) {
        CHECK(urdos_tx_commit(&card.platform->tx));
    }
    test_work_ends();
}

/* DGI '00B9' for SK.CASD.ECKA (KVN '74', KID '04', Key Usage '00 80'), its 'F0' `reference`, then DGI '8137' with `d`. */
static size_t ecka_dgis(uint8_t *dgis, uint8_t reference, const char *d)
{
    static const uint8_t head[] = { 0x00u, 0xB9u, 0x1Cu, 0xB7u, 0x06u, 0x82u, 0x01u, 0x04u, 0x83u, 0x01u, 0x74u,
                                    0xB9u, 0x0Au, 0x95u, 0x02u, 0x00u, 0x80u, 0x80u, 0x01u, 0xB1u, 0x81u, 0x01u, 0x20u,
                                    0xB9u, 0x06u, 0x80u, 0x01u, 0xF0u, 0x85u, 0x01u, 0x00u, 0x81u, 0x37u, 0x20u };

    memcpy(dgis, head, sizeof(head));
    dgis[30] = reference;
    CHECK_EQ_U(hex_bytes(d, &dgis[sizeof(head)], 32u), 32u);
    return sizeof(head) + 32u;
}

/*
 * The card with the CASD at index 1 of the platform's file system, made as the image makes it: SK.CASD.ECKA of the curve
 * (`reference` '00' P-256, '03' brainpoolP256r1) and a store by STORE DATA DGIs; the MNO-SD's IIN and CIN.
 */
static unsigned image_extra = TEST_IMAGE_SD_CMD;

static void casd_card_ids(uint8_t reference, bool with_casd, bool with_ids)
{
    static const uint8_t ids[] = { 0x42u, 0x03u, 0x4Du, 0x4Eu, 0x4Fu, 0x45u, 0x02u, 0x01u, 0x02u };
    uint8_t dgis[80];
    size_t n;

    /* The three-slot platform: its file system has the object entries the CASD's records take (support.c CARD_SHAPE_THREE). */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | image_extra | TEST_IMAGE_SD_PERSO | TEST_IMAGE_SECOND_PROFILE);
    CHECK(card.platform != NULL);
    if (with_casd && card.platform != NULL && (unsigned)card.platform->fs.object_capacity < (unsigned)card.platform->fs.object_count + 3u) {
        printf("casd: the platform has %u of %u object entries taken\n", (unsigned)card.platform->fs.object_count,
               (unsigned)card.platform->fs.object_capacity);
    }
    work_begins();
    if (with_ids) {
        CHECK_EQ_U(urdos_sd_store_tlvs(card.fs, MNO, ids, sizeof(ids)), URDOS_SD_STORE_OK);
    }
    if (with_casd) {
        CHECK_EQ_U(urdos_casd_make(&card.platform->fs, CASD_INDEX, URDOS_ISD_A_INDEX), URDOS_FS_OK);
        n = ecka_dgis(dgis, reference, reference == 0x00u ? CASD_SK_P256 : CASD_SK_BRP256);
        CHECK_EQ_U(urdos_sd_store_dgis(&card.platform->fs, CASD_INDEX, dgis, n), URDOS_SD_STORE_OK);
    }
    work_ends();
}

static void casd_card(uint8_t reference, bool with_casd)
{
    casd_card_ids(reference, with_casd, true);
}

static unsigned apdu_get(const char *hex)
{
    unsigned sw = run_hex(hex);

    /* '6C XX': the same command again with Le XX (TS 102 221 v18.4 clause 7.3.1.1.4). */
    if ((sw & 0xFF00u) == 0x6C00u) {
        char again[64];
        size_t n = strlen(hex);

        if (n >= 2u && n < sizeof(again)) {
            memcpy(again, hex, n - 2u);
            snprintf(&again[n - 2u], sizeof(again) - (n - 2u), "%02X", sw & 0xFFu);
            sw = run_hex(again);
        }
    }

    if ((sw & 0xFF00u) == 0x6100u) {
        char get[16];

        snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    return sw;
}

static bool cmac_session(uint8_t s_mac[16], uint8_t chaining[16]);

/* ---- the CASD: its AID, its selection, its data, its keys, Forwarded CASD Data ---- */

static void test_casd_domain(void)
{
    static const uint8_t store_only[] = { 0x7Fu, 0x21u, 0x0Au, 0x7Fu, 0x21u, 0x03u, 0x93u, 0x01u, 0x01u, 0x7Fu, 0x21u, 0x01u, 0x05u };
    uint8_t dgis[80];
    uint8_t store[64];
    size_t n;
    size_t got = 0u;
    uint8_t cap[2];
    uint8_t index = 0xFFu;

    /* Clause 3.1: no INSTALL, profile or '4F' takes the CASD's AID. */
    CHECK(urdos_domain_aid_reserved(CASD_AID_OCTETS, URDOS_CASD_AID_LEN));
    CHECK(urdos_casd_aid(CASD_AID_OCTETS, URDOS_CASD_AID_LEN));
    CHECK(!urdos_casd_aid(CASD_AID_OCTETS, URDOS_CASD_AID_LEN - 1u));
    for (n = 0u; n < 16u; n++) {
        CHECK_EQ_U(urdos_casd_scenario_built((uint8_t)n), n >= 3u && n <= 5u);
    }
    /* No CASD: Forwarded CASD Data '6A88' (clause 3.3.4), and every request '6A88' or '6A80' as its form is. */
    casd_card(0x00u, false);
    CHECK(!urdos_casd_find(&card, &index));
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(apdu_get("80CABF30045C027F2100"), 0x6A88u);
    CHECK_EQ_U(apdu_get("80CABF30035C016600"), 0x6A88u);
    CHECK_EQ_U(apdu_get("80CABF30035C016700"), 0x6A80u);
    /* The CASD as the image makes it, its capability from its keys (Tables 3-2, 3-3): #3 with ECC-256 alone. */
    casd_card(0x00u, true);
    CHECK(urdos_casd_find(&card, &index) && index == CASD_INDEX);
    CHECK(urdos_casd_is(&card, true, CASD_INDEX) && !urdos_casd_is(&card, false, CASD_INDEX) && !urdos_casd_is(&card, true, 0u));
    urdos_casd_capability(&card.platform->fs, CASD_INDEX, cap);
    CHECK(cap[0] == URDOS_CASD_B1_SCENARIO3_ECC256 && cap[1] == 0x00u);
    /* Its store, by DGI '7F21' (clause 3.3.2), the CASD's alone; replaced whole. */
    work_begins();
    CHECK_EQ_U(urdos_sd_store_dgis(&card.platform->fs, CASD_INDEX, store_only, sizeof(store_only)), URDOS_SD_STORE_OK);
    CHECK_EQ_U(urdos_sd_store_dgis(card.fs, MNO, store_only, sizeof(store_only)), URDOS_SD_STORE_NOT_SUPPORTED);
    work_ends();
    CHECK_EQ_U(urdos_casd_certificates(&card.platform->fs, CASD_INDEX, store, sizeof(store), &got), URDOS_SW_OK);
    CHECK(got == 10u && memcmp(store, &store_only[3], 10u) == 0);
    /* An object that is no certificate; a store of another size replacing it whole (then the first again). */
    {
        static const uint8_t not_cert[] = { 0x7Fu, 0x21u, 0x03u, 0x93u, 0x01u, 0x01u };
        static const uint8_t longer[] = { 0x7Fu, 0x21u, 0x08u, 0x7Fu, 0x21u, 0x05u, 0x93u, 0x03u, 0x01u, 0x02u, 0x03u };

        work_begins();
        CHECK_EQ_U(urdos_sd_store_dgis(&card.platform->fs, CASD_INDEX, not_cert, sizeof(not_cert)), URDOS_SD_STORE_MALFORMED);
        CHECK_EQ_U(urdos_sd_store_dgis(&card.platform->fs, CASD_INDEX, longer, sizeof(longer)), URDOS_SD_STORE_OK);
        work_ends();
        CHECK_EQ_U(urdos_casd_certificates(&card.platform->fs, CASD_INDEX, store, sizeof(store), &got), URDOS_SW_OK);
        CHECK(got == 8u && memcmp(store, &longer[3], 8u) == 0);
        work_begins();
        CHECK_EQ_U(urdos_sd_store_dgis(&card.platform->fs, CASD_INDEX, store_only, sizeof(store_only)), URDOS_SD_STORE_OK);
        work_ends();
    }
    /* KVN '74' (clause 3.3.2; UICC Configuration v2.0 chapter 4) at the CASD alone, with its identities. */
    n = ecka_dgis(dgis, 0x00u, CASD_SK_P256);
    work_begins();
    CHECK_EQ_U(urdos_sd_store_dgis(card.fs, MNO, dgis, n), URDOS_SD_STORE_MALFORMED);
    dgis[7] = 0x06u; /* KID '06': no identity of clause 3.3.2 */
    CHECK_EQ_U(urdos_sd_store_dgis(&card.platform->fs, CASD_INDEX, dgis, n), URDOS_SD_STORE_MALFORMED);
    dgis[7] = 0x04u;
    dgis[10] = 0x73u; /* another version at the CASD */
    CHECK_EQ_U(urdos_sd_store_dgis(&card.platform->fs, CASD_INDEX, dgis, n), URDOS_SD_STORE_MALFORMED);
    work_ends();
    /* SELECT: the CASD after the ISD-A; its '66' with '65' and the capability; '7F21' its store, '6A88' elsewhere. */
    CHECK_EQ_U(run_hex("00A404000C" CASD_AID_HEX "00") & 0xFF00u, 0x6100u);
    CHECK(card.sel.domain_platform && card.sel.domain == CASD_INDEX);
    CHECK_EQ_U(apdu_get("80CA7F2100"), 0x9000u);
    CHECK(data_is("7F210393010" "17F210105"));
    CHECK_EQ_U(apdu_get("80CA006600"), 0x9000u);
    CHECK(data_is("6630732E06072A864886FC6B01600B06092A864886FC6B020203630906072A864886FC6B03650B06092A864886FC6B050800"));
    /* Nothing else at the CASD: no secure channel, no key, no STORE DATA. */
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x6985u);
    CHECK_EQ_U(run_hex("80D800000430010203"), 0x6985u);
    CHECK_EQ_U(run_hex("80E2880004" "9F700107"), 0x6985u);
    CHECK_EQ_U(apdu_get("80CA00E000"), 0x9000u);
    /* The commands the card routes before urdos_cmd_domain: no session at the CASD by SCP11 either. */
    CHECK(run_hex("8088181301" "00") != 0x9000u && urdos_domain_session_of(&card, 0u) == NULL);
    CHECK(run_hex("8082181101" "00") != 0x9000u && urdos_domain_session_of(&card, 0u) == NULL);
    CHECK(run_hex("802A181001" "00") != 0x9000u && urdos_domain_session_of(&card, 0u) == NULL);
    CHECK_EQ_U(run_hex("802E000001" "00"), 0x6985u);
    /* DELETE of the CASD from the MNO-SD in a session: not one of its profile's domains ('6A88'); the CASD stays. */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    {
        uint8_t s_mac[16] = { 0u };
        uint8_t chaining[16] = { 0u };
        uint8_t apdu[32] = { 0x84u, 0xE4u, 0x00u, 0x00u, 0x16u, 0x4Fu, 0x0Cu };
        uint8_t msg[16u + 19u];
        uint8_t mac[16];

        CHECK(cmac_session(s_mac, chaining));
        memcpy(&apdu[7], CASD_AID_OCTETS, URDOS_CASD_AID_LEN);
        memcpy(msg, chaining, 16u);
        memcpy(&msg[16], apdu, 19u);
        CHECK(urdos_aes_cmac(s_mac, 16u, msg, sizeof(msg), mac, sizeof(mac)));
        memcpy(&apdu[19], mac, 8u);
        apdu[27] = 0x00u;
        CHECK_EQ_U(run(apdu, 28u), 0x6A88u);
        CHECK(urdos_casd_find(&card, &index) && index == CASD_INDEX);
    }
    /* Forwarded CASD Data at the MNO-SD (clause 3.3.4): 'BF30' around the object with a GlobalPlatform class, alone with ISO. */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(apdu_get("80CABF30045C027F2100"), 0x9000u);
    CHECK(data_is("BF300A7F21039301017F210105"));
    /*
     * The ISO class: the object alone (urdos_casd_forwarded); on the card's own APDU path a domain takes the
     * GlobalPlatform class alone (core/src/card.c, TS 102 221 v18.4 Table 10.5), the ISO form comes in RAM scripts.
     */
    {
        static const uint8_t list[] = { 0x5Cu, 0x02u, 0x7Fu, 0x21u };
        uint8_t forwarded[64];
        size_t got_iso = 0u;

        CHECK_EQ_U(urdos_casd_forwarded(&card, list, sizeof(list), false, forwarded, sizeof(forwarded), &got_iso), URDOS_SW_OK);
        CHECK(got_iso == 10u && forwarded[0] == 0x7Fu && forwarded[1] == 0x21u && forwarded[2] == 0x03u);
    }
    CHECK_EQ_U(apdu_get("80CABF30035C016600"), 0x9000u);
    CHECK(data_is("BF30326630732E06072A864886FC6B01600B06092A864886FC6B020203630906072A864886FC6B03650B06092A864886FC6B050800"));
    CHECK_EQ_U(apdu_get("80CABF30055C027F210100"), 0x6A80u);
    CHECK_EQ_U(apdu_get("80CABF30045C027F2000"), 0x6A80u);
    CHECK_EQ_U(apdu_get("80CABF30045C017F2100"), 0x6A80u);
    CHECK_EQ_U(apdu_get("80CABF3000"), 0x6A80u);
    /* '7F21' at another domain: "(CASD only)". */
    CHECK_EQ_U(apdu_get("80CA7F2100"), 0x6A88u);
    printf("casd: one CASD of the platform (clause 3.1), KVN '74' and DGI '7F21' its own, '66' with its capability, GET DATA "
           "'7F21', Forwarded CASD Data 'BF30' in both classes and its four refusals, nothing else at the CASD\n");
}

/* ---- scenario #3 through the domain's STORE DATA ---- */

static urdos_sd_perso_place perso;
static uint8_t answer[URDOS_RESPONSE_MAX];
static size_t answer_len;

/* One STORE DATA of DGIs at `domain` of the profile, as a session of `level` brings it (the handler's checks aside). */
static unsigned store_at(uint8_t domain, uint8_t p1, const uint8_t *data, size_t len, bool session, bool first)
{
    urdos_sd_perso_target t;
    urdos_sd_call call;
    urdos_sw sw;

    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP03;
    call.domain = domain;
    call.key_domain = domain;
    call.key_version = 0x30u;
    call.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    call.response_room = URDOS_RESPONSE_MAX;
    memset(&t, 0, sizeof(t));
    t.card = &card;
    t.fs = card.fs;
    t.domain = domain;
    t.issuer = domain == MNO;
    t.call = session ? &call : NULL;
    answer_len = 0u;
    t.out = answer;
    t.out_room = sizeof(answer);
    t.out_len = &answer_len;
    t.case4 = (p1 & 0x01u) != 0u;
    if (first) {
        urdos_sd_perso_init(&perso.ctx, perso.buf, (uint16_t)sizeof(perso.buf));
    }
    work_begins();
    sw = urdos_sd_perso_data(&perso.ctx, &t, p1, data, len);
    if (sw == URDOS_SW_OK) {
        work_ends();
    } else {
        urdos_tx_abort(urdos_card_tx(&card));
    }
    if (sw != URDOS_SW_OK || (p1 & 0x80u) != 0u) {
        urdos_sd_perso_end(&perso.ctx);
    }
    return (unsigned)sw;
}

/* DGI '00A6' with the CRT of `crt_hex` then DGI '7F49' with `epk_hex` (NULL: none) in one command. */
static size_t kat_command(uint8_t *c, const char *crt_hex, const char *epk_hex)
{
    size_t n = 3u;
    size_t crt = hex_bytes(crt_hex, &c[3], 200u);

    c[0] = 0x00u;
    c[1] = 0xA6u;
    c[2] = (uint8_t)crt;
    n += crt;
    if (epk_hex != NULL) {
        c[n] = 0x7Fu;
        c[n + 1u] = 0x49u;
        c[n + 2u] = 0x41u;
        CHECK_EQ_U(hex_bytes(epk_hex, &c[n + 3u], 65u), 65u);
        n += 3u + 65u;
    }
    return n;
}

static bool keys_are(uint8_t domain, uint8_t version, const char *keys_hex, const uint8_t *lengths)
{
    urdos_sd_keyset set;
    uint8_t keys[96];
    size_t n = hex_bytes(keys_hex, keys, sizeof(keys));
    size_t at = 0u;
    uint8_t k;
    bool ok = urdos_sd_keyset_read(card.fs, domain, version, &set);

    for (k = 0u; ok && k < URDOS_SD_KEYS; k++) {
        ok = set.keys[k].type == URDOS_SD_AES_TYPE && set.keys[k].len == lengths[k] && at + lengths[k] <= n &&
             memcmp(set.keys[k].data, &keys[at], lengths[k]) == 0;
        at += lengths[k];
    }
    return ok && at == n;
}

static bool receipt_is(const char *hex, size_t at)
{
    uint8_t r[16];

    return hex_bytes(hex, r, sizeof(r)) == 16u && answer_len == at + 18u && answer[at] == 0x86u && answer[at + 1u] == 0x10u &&
           memcmp(&answer[at + 2u], r, 16u) == 0;
}

static void test_casd_scenario3(void)
{
    static const uint8_t L16[3] = { 16u, 16u, 16u };
    static const uint8_t L32[3] = { 32u, 32u, 32u };
    static const uint8_t LMIX[3] = { 24u, 16u, 32u };
    uint8_t cmd[300];
    size_t n;
    urdos_sd_keyset set;

    /* A: Table 3-17, AES-128 at '30' of the MNO-SD, no parameters: the receipt and keys Python's, every other key gone. */
    casd_card(0x00u, true);
    CHECK(urdos_sd_keyset_present(card.fs, MNO, 0x02u));
    {
        urdos_sd_record r;

        memset(&r, 0, sizeof(r));
        r.version = 0x70u;
        r.id = 0x01u;
        r.count = 1u;
        r.c[0].type = URDOS_SD_AES_TYPE;
        r.c[0].len = 16u;
        r.values_len = 16u;
        work_begins();
        CHECK_EQ_U(urdos_sd_record_write(card.fs, MNO, &r), URDOS_FS_OK);
        work_ends();
    }
    n = kat_command(cmd, CASD_A_CRT, CASD_A_EPK);
    CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, cmd, n, true, true), 0x9000u);
    CHECK(receipt_is(CASD_A_RECEIPT, 0u));
    CHECK(keys_are(MNO, 0x30u, CASD_A_KEYS, L16));
    CHECK(!urdos_sd_keyset_present(card.fs, MNO, 0x02u) && !urdos_sd_record_any(card.fs, MNO, 0x70u));
    CHECK(urdos_sd_keyset_read(card.fs, MNO, 0x30u, &set) && set.keys[0].attr.access == URDOS_SD_ACCESS_ANY && set.counter[2] == 0u);
    /* B: brainpoolP256r1, AES-256 at '31' with HostID, IIN, CIN, the counter '000005' and access '01'; '30' kept (b1). */
    casd_card(0x03u, true);
    n = kat_command(cmd, CASD_B_CRT, CASD_B_EPK);
    CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, cmd, n, true, true), 0x9000u);
    CHECK(receipt_is(CASD_B_RECEIPT, 0u));
    CHECK(keys_are(MNO, 0x31u, CASD_B_KEYS, L32));
    CHECK(urdos_sd_keyset_present(card.fs, MNO, 0x30u) && urdos_sd_keyset_present(card.fs, MNO, 0x02u));
    CHECK(urdos_sd_keyset_read(card.fs, MNO, 0x31u, &set) && set.keys[1].attr.access == URDOS_SD_ACCESS_DOMAIN && set.counter[2] == 5u);
    /* C: Table 3-18, three lengths at '32' of the first supplementary domain (Table 3-31), the usages kept. */
    casd_card(0x00u, true);
    n = kat_command(cmd, CASD_C_CRT, CASD_C_EPK);
    CHECK_EQ_U(store_at(SSD, P1_LAST_DGI_CASE4, cmd, n, true, true), 0x9000u);
    CHECK(receipt_is(CASD_C_RECEIPT, 0u));
    CHECK(keys_are(SSD, 0x32u, CASD_C_KEYS, LMIX));
    CHECK(urdos_sd_keyset_read(card.fs, SSD, 0x32u, &set) && set.keys[0].attr.usage[0] == 0x34u && set.keys[2].attr.usage[0] == 0xC8u);
    /* D: an SCP80 key set '02' with its counter of five, KID '02' of MAC length 8 (UICC Configuration v2.0 chapter 4). */
    casd_card(0x00u, true);
    n = kat_command(cmd, CASD_D_CRT, CASD_D_EPK);
    CHECK_EQ_U(store_at(SSD, P1_LAST_DGI_CASE4, cmd, n, true, true), 0x9000u);
    CHECK(receipt_is(CASD_D_RECEIPT, 0u));
    CHECK(keys_are(SSD, 0x02u, CASD_D_KEYS, L16));
    CHECK(urdos_sd_keyset_read(card.fs, SSD, 0x02u, &set) && set.keys[1].mac_len == 8u && set.keys[0].mac_len == 0u && set.counter[4] == 9u);
    /* '00A6' in one command and '7F49' in the next (clause 3.5.4: "It shall follow DGI '00A6'"). */
    casd_card(0x00u, true);
    n = kat_command(cmd, CASD_A_CRT, NULL);
    CHECK_EQ_U(store_at(MNO, 0x09u, cmd, n, true, true), 0x9000u);
    CHECK_EQ_U(answer_len, 0u);
    cmd[0] = 0x7Fu;
    cmd[1] = 0x49u;
    cmd[2] = 0x41u;
    CHECK_EQ_U(hex_bytes(CASD_A_EPK, &cmd[3], 65u), 65u);
    CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, cmd, 68u, true, false), 0x9000u);
    CHECK(receipt_is(CASD_A_RECEIPT, 0u));
    printf("casd: scenario #3 (clause 3.5.4) as Python's ECDH, X963KDF and CMAC: Table 3-17 on P-256 and brainpoolP256r1, "
           "AES-128 and -256, HostID-IIN-CIN, the counter, access; Table 3-18 of three lengths; an SCP80 set; '7F49' in the next command\n");
}

/* ---- the same through the card: STORE DATA case 4 in an SCP03 session at C-MAC, '61 XX' and GET RESPONSE ---- */

/*
 * INITIALIZE UPDATE of key set '30' and EXTERNAL AUTHENTICATE at C-MAC on the domain selected on channel 0; the host's
 * keys are the card's session keys (as tests/test_sd_load.c's chain_session takes them). The C-MAC chaining value out.
 */
static bool cmac_session(uint8_t s_mac[16], uint8_t chaining[16])
{
    uint8_t ea[21] = { 0x84u, 0x82u, 0x01u, 0x00u, 0x10u };
    uint8_t input[16u + 13u];
    uint8_t mac[16];
    urdos_scp03 *keys;
    char get[16];
    unsigned sw = run_hex("8050300008" "0102030405060708");

    if ((sw & 0xFF00u) != 0x6100u) {
        return false;
    }
    snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
    if (run_hex(get) != 0x9000u || (keys = urdos_domain_session_of(&card, 0u)) == NULL || keys->key_len != 16u) {
        return false;
    }
    memcpy(s_mac, keys->s_mac, 16u);
    memcpy(&ea[5], keys->host_cryptogram, 8u);
    memset(input, 0, 16u);
    memcpy(&input[16], ea, 13u);
    CHECK(urdos_aes_cmac(s_mac, 16u, input, sizeof(input), mac, sizeof(mac)));
    memcpy(chaining, mac, 16u);
    memcpy(&ea[13], mac, 8u);
    return run(ea, sizeof(ea)) == 0x9000u;
}

static void test_casd_scenario3_apdu(void)
{
    uint8_t s_mac[16] = { 0u };
    uint8_t chaining[16] = { 0u };
    uint8_t apdu[5u + 255u];
    uint8_t msg[16u + 5u + 255u];
    uint8_t mac[16];
    size_t n;
    unsigned sw;

    casd_card(0x00u, true);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK(cmac_session(s_mac, chaining));
    n = kat_command(&apdu[5], CASD_A_CRT, CASD_A_EPK);
    apdu[0] = 0x84u;
    apdu[1] = 0xE2u;
    apdu[2] = P1_LAST_DGI_CASE4;
    apdu[3] = 0x00u;
    apdu[4] = (uint8_t)(n + 8u);
    memcpy(msg, chaining, 16u);
    memcpy(&msg[16], apdu, 5u + n);
    CHECK(urdos_aes_cmac(s_mac, 16u, msg, 16u + 5u + n, mac, sizeof(mac)));
    memcpy(&apdu[5u + n], mac, 8u);
    apdu[13u + n] = 0x00u;
    sw = run(apdu, 14u + n);
    CHECK_EQ_U(sw, 0x6112u);
    CHECK_EQ_U(run_hex("00C0000012"), 0x9000u);
    CHECK(data_is("8610" CASD_A_RECEIPT));
    printf("casd: scenario #3 through the card: STORE DATA case 4 at C-MAC, '61 12', the receipt Python's\n");
}

/* The AP's side of #3 with a DR, this file's own X9.63 loop over SHA-256: ShS of case A's key pair, KeyData of 64, the receipt. */
static void own_dr_side(const uint8_t dr[16], const char *crt_hex, uint8_t receipt[16], uint8_t key_data[64])
{
    uint8_t d[32];
    uint8_t epk[65];
    uint8_t pk[65];
    uint8_t shs[32];
    uint8_t input[32 + 4 + 3 + 16];
    uint8_t mac_input[64];
    uint8_t counter;
    size_t m;

    /* The CASD's private key stands for the AP's ephemeral one (ECDH is symmetric). */
    CHECK_EQ_U(hex_bytes(CASD_SK_P256, d, 32u), 32u);
    CHECK_EQ_U(hex_bytes(CASD_A_EPK, epk, 65u), 65u);
    CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_P256, d, epk, 65u, test_blind, NULL, pk, shs));
    memcpy(input, shs, 32u);
    input[36] = 0x10u;
    input[37] = 0x88u;
    input[38] = 0x10u;
    memcpy(&input[39], dr, 16u);
    for (counter = 1u; counter <= 2u; counter++) {
        input[32] = 0u;
        input[33] = 0u;
        input[34] = 0u;
        input[35] = counter;
        CHECK(urdos_sha256(input, sizeof(input), &key_data[(counter - 1u) * 32u]));
    }
    m = hex_bytes(crt_hex, mac_input, sizeof(mac_input));
    mac_input[m++] = 0x85u;
    mac_input[m++] = 0x10u;
    memcpy(&mac_input[m], dr, 16u);
    m += 16u;
    CHECK(urdos_aes_cmac(key_data, 16u, mac_input, m, receipt, 16u));
}

/* The DR case: the test's own side held to Python's (CASD_G, a DR Python picks), then the card held to it with the DR it drew. */
static void test_casd_scenario3_dr(void)
{
    uint8_t cmd[200];
    uint8_t dr[16];
    uint8_t key_data[64];
    uint8_t receipt[16];
    uint8_t expected[48];
    size_t n;

    CHECK_EQ_U(hex_bytes(CASD_G_DR, dr, sizeof(dr)), 16u);
    own_dr_side(dr, CASD_G_CRT, receipt, key_data);
    CHECK_EQ_U(hex_bytes(CASD_G_KEYS, expected, sizeof(expected)), 48u);
    CHECK(memcmp(&key_data[16], expected, 48u) == 0);
    CHECK_EQ_U(hex_bytes(CASD_G_RECEIPT, expected, 16u), 16u);
    CHECK(memcmp(receipt, expected, 16u) == 0);
    casd_card(0x00u, true);
    n = kat_command(cmd, CASD_G_CRT, CASD_G_EPK);
    CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, cmd, n, true, true), 0x9000u);
    CHECK(answer_len == 36u && answer[0] == 0x85u && answer[1] == 0x10u && answer[18] == 0x86u && answer[19] == 0x10u);
    own_dr_side(&answer[2], CASD_G_CRT, receipt, key_data);
    CHECK(memcmp(receipt, &answer[20], 16u) == 0);
    {
        urdos_sd_keyset set;

        CHECK(urdos_sd_keyset_read(card.fs, MNO, 0x30u, &set) && memcmp(set.keys[0].data, &key_data[16], 16u) == 0 &&
              memcmp(set.keys[2].data, &key_data[48], 16u) == 0);
        urdos_wipe(&set, sizeof(set));
    }
    printf("casd: scenario #3 with a DR (Table 3-27: 16 octets): the test's KDF held to Python's with a DR Python picks, the "
           "card's receipt over 'A6' and '85' held to it with the DR the card drew\n");
}

/* Each refusal reaches its own check: '00A6' forms of Tables 3-17 to 3-19, the order of the DGIs, the CASD, the case. */
static void test_casd_scenario3_refusals(void)
{
    static const struct {
        const char *crt;
        const char *why;
    } bad[] = {
        { "A61090020100950110800188810110830130", "scenario #1 (X7, X9)" },
        { "A61090020200950110800188810110830130", "scenario #2.A (X9)" },
        { "A61090020500950110800188810110830130", "scenario #4 in '00A6'" },
        { "A60F900103950110800188810110830130", "'90' of #3 without its parameters" },
        { "A61090020304950110800188810110830130", "b3 without '84'" },
        { "A6149002030095011080018881011083013084021234", "'84' without b3" },
        { "A61090020308950110800188810110830130", "b4, GSMA's" },
        { "A61090020310950110800188810110830130", "an RFU bit" },
        { "A6109002030095015C800188810110830130", "'95' '5C', one base key" },
        { "A61090020300950110800180810110830130", "type '80', Triple DES" },
        { "A61090020300950110800188810111830130", "a length of 17" },
        { "A60D90020300950110800188810110", "no '83'" },
        { "A61090020300950110800188810110830111", "'83' the DAP set" },
        { "A61090020300950110800188810110830170", "'83' a record's version" },
        { "A61390020300950110800188810110830130820102", "'82' '02'" },
        { "A6149002030095011080018881011083013091020005", "'91' of two octets for SCP03" },
        { "A61390020300950110800188810110830130990100", "a tag no table has" },
        { "A62890020301830132B909950110800188810110B909950134800188810118B9099501C8800188810120", "a 'B9' of '10'" },
        { "A61290020301830132B90995013C800188810110", "one 'B9'" },
        { "A627900104830132B90995013C800188810110B909950134800188810118B9099501C8800188810120", "Table 3-18 for #2.B" },
    };
    uint8_t cmd[300];
    uint8_t point[65];
    size_t n;
    size_t i;

    casd_card(0x00u, true);
    for (i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++) {
        n = kat_command(cmd, bad[i].crt, CASD_A_EPK);
        if (store_at(MNO, P1_LAST_DGI_CASE4, cmd, n, true, true) != 0x6A80u) {
            printf("casd: '00A6' with %s not refused '6A80'\n", bad[i].why);
            CHECK(false);
        }
    }
    /* '7F49' without its '00A6', another DGI between, '00A6' left waiting at the last block. */
    n = kat_command(cmd, CASD_A_CRT, CASD_A_EPK);
    CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, &cmd[3u + cmd[2]], 68u, true, true), 0x6A80u);
    {
        uint8_t between[200];
        size_t m = kat_command(between, CASD_A_CRT, NULL);

        memcpy(&between[m], "\x9F\x70\x01\x07", 4u);
        m += 4u;
        CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, between, m, true, true), 0x6A80u);
        m = kat_command(between, CASD_A_CRT, NULL);
        CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, between, m, true, true), 0x6A80u);
    }
    /* The point: a compressed form, a short one, one not on the curve. */
    n = kat_command(cmd, CASD_A_CRT, CASD_A_EPK);
    cmd[n - 65u] = 0x02u;
    CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, cmd, n, true, true), 0x6A80u);
    n = kat_command(cmd, CASD_A_CRT, CASD_A_EPK);
    cmd[n - 66u] = 0x40u;
    CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, cmd, n - 1u, true, true), 0x6A80u);
    n = kat_command(cmd, CASD_A_CRT, CASD_A_EPK);
    CHECK_EQ_U(hex_bytes(CASD_A_EPK, point, sizeof(point)), 65u);
    cmd[n - 1u] ^= 0x01u;
    CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, cmd, n, true, true), 0x6A80u);
    CHECK(urdos_sd_keyset_present(card.fs, MNO, 0x02u));
    /* The case 3 form: no room for Table 3-33 ('6A86'); the profile package's path and the CASD itself: no such DGI ('6A88'). */
    n = kat_command(cmd, CASD_A_CRT, CASD_A_EPK);
    CHECK_EQ_U(store_at(MNO, 0x88u, cmd, n, true, true), 0x6A86u);
    CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, cmd, n, false, true), 0x6A88u);
    {
        urdos_sd_perso_target t;
        urdos_sd_call call;

        memset(&call, 0, sizeof(call));
        call.transport = URDOS_SD_BY_SCP03;
        call.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
        memset(&t, 0, sizeof(t));
        t.card = &card;
        t.fs = &card.platform->fs;
        t.domain = CASD_INDEX;
        t.platform = true;
        t.call = &call;
        t.out = answer;
        t.out_room = sizeof(answer);
        t.out_len = &answer_len;
        t.case4 = true;
        urdos_sd_perso_init(&perso.ctx, perso.buf, (uint16_t)sizeof(perso.buf));
        work_begins();
        CHECK_EQ_U(urdos_sd_perso_data(&perso.ctx, &t, P1_LAST_DGI_CASE4, cmd, n), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
        urdos_tx_abort(urdos_card_tx(&card));
        urdos_sd_perso_end(&perso.ctx);
    }
    /* With the IDs and no IIN or CIN stored at the issuer domain: '6A88'. */
    casd_card_ids(0x00u, true, false);
    n = kat_command(cmd, "A6149002030495011080018881011083013084021234", CASD_A_EPK);
    CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, cmd, n, true, true), 0x6A88u);
    /* No CASD, or none with SK.CASD.ECKA: '6A88'. */
    casd_card(0x00u, false);
    n = kat_command(cmd, CASD_A_CRT, CASD_A_EPK);
    CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, cmd, n, true, true), 0x6A88u);
    work_begins();
    CHECK_EQ_U(urdos_casd_make(&card.platform->fs, CASD_INDEX, URDOS_ISD_A_INDEX), URDOS_FS_OK);
    work_ends();
    CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, cmd, n, true, true), 0x6A88u);
    CHECK(urdos_sd_keyset_present(card.fs, MNO, 0x02u));
    printf("casd: scenario #3 refused '6A80' for %u forms of '00A6' and the DGIs' order, the point, '6A86' as case 3, '6A88' "
           "without a session, at the CASD, without the IIN, without a CASD or its key\n",
           (unsigned)(sizeof(bad) / sizeof(bad[0])));
}

/* ---- scenario #2.B: DGI '8010' deciphered by the CASD with SK.CASD.CT ---- */

/* SK.CASD.CT of `bits` (KVN '74', KID '03', CRT form) by the image's STORE DATA: '00B9' and the five key DGIs. */
static void ct_key(unsigned bits)
{
    static const uint16_t dgis[5] = { 0x8125u, 0x8124u, 0x8121u, 0x8123u, 0x8122u };
    const char *parts[5];
    uint8_t d[5u + 63u + 5u * (3u + 128u)];
    uint8_t half = (uint8_t)(bits / 16u);
    size_t n = 0u;
    unsigned k;

    if (bits == 2048u) {
        parts[0] = CASD_CT2048_P;
        parts[1] = CASD_CT2048_Q;
        parts[2] = CASD_CT2048_PQ;
        parts[3] = CASD_CT2048_DP;
        parts[4] = CASD_CT2048_DQ;
    } else {
        parts[0] = CASD_CT1024_P;
        parts[1] = CASD_CT1024_Q;
        parts[2] = CASD_CT1024_PQ;
        parts[3] = CASD_CT1024_DP;
        parts[4] = CASD_CT1024_DQ;
    }
    d[n++] = 0x00u;
    d[n++] = 0xB9u;
    d[n++] = 0x3Fu;
    memcpy(&d[n], "\xB7\x06\x82\x01\x03\x83\x01\x74", 8u);
    n += 8u;
    for (k = 0u; k < 5u; k++) {
        memcpy(&d[n], "\xB9\x09\x95\x01\x48\x80\x01", 7u);
        n += 7u;
        d[n++] = (uint8_t)(0xA4u + k);
        d[n++] = 0x81u;
        d[n++] = 0x01u;
        d[n++] = half;
    }
    for (k = 0u; k < 5u; k++) {
        d[n++] = (uint8_t)(dgis[k] >> 8);
        d[n++] = (uint8_t)dgis[k];
        d[n++] = half;
        CHECK_EQ_U(hex_bytes(parts[k], &d[n], half), half);
        n += half;
    }
    work_begins();
    CHECK_EQ_U(urdos_sd_store_dgis(&card.platform->fs, CASD_INDEX, d, n), URDOS_SD_STORE_OK);
    work_ends();
}

/* The card with a CASD that holds SK.CASD.CT alone (the platform's eight object entries do not take it beside SK.CASD.ECKA). */
static void ct_card(unsigned bits)
{
    casd_card(0x00u, false);
    work_begins();
    CHECK_EQ_U(urdos_casd_make(&card.platform->fs, CASD_INDEX, URDOS_ISD_A_INDEX), URDOS_FS_OK);
    work_ends();
    if (bits != 0u) {
        ct_key(bits);
    }
}

/* '00A6' of `crt_hex`, then '8010' of `ciphered_hex` (NULL: none) in one command. */
static size_t push_command(uint8_t *c, const char *crt_hex, const char *ciphered_hex)
{
    size_t n = kat_command(c, crt_hex, NULL);

    if (ciphered_hex != NULL) {
        c[n] = 0x80u;
        c[n + 1u] = 0x10u;
        c[n + 2u] = 0xFFu;
        c[n + 3u] = 0x01u;
        c[n + 4u] = 0x00u;
        CHECK_EQ_U(hex_bytes(ciphered_hex, &c[n + 5u], 256u), 256u);
        n += 5u + 256u;
    }
    return n;
}

static void test_casd_scenario2b(void)
{
    static const uint8_t L16[3] = { 16u, 16u, 16u };
    uint8_t cmd[600];
    uint8_t cap[2];
    size_t n;

    /* The keys of Table 3-23 replace the session's '30' (clause 3.2.2.2); '02' stays; the capability has B2 b4. */
    ct_card(2048u);
    urdos_casd_capability(&card.platform->fs, CASD_INDEX, cap);
    CHECK(cap[0] == 0x00u && cap[1] == URDOS_CASD_B2_SCENARIO2B_RSA_LONG);
    n = push_command(cmd, CASD_E_CRT, CASD_E_CIPHERED);
    CHECK_EQ_U(store_at(MNO, 0xA8u, cmd, n, true, true), 0x9000u);
    CHECK_EQ_U(answer_len, 0u);
    CHECK(keys_are(MNO, 0x31u, CASD_E_KEYS, L16));
    CHECK(!urdos_sd_keyset_present(card.fs, MNO, 0x30u) && urdos_sd_keyset_present(card.fs, MNO, 0x02u));
    /* '8010' in the next command, with P1 b7 b6 '11', at the first supplementary domain: its own '30' replaced. */
    ct_card(2048u);
    n = kat_command(cmd, CASD_E_CRT, NULL);
    CHECK_EQ_U(store_at(SSD, 0x28u, cmd, n, true, true), 0x9000u);
    n = push_command(cmd, CASD_E_CRT, CASD_E_CIPHERED);
    n -= 3u + cmd[2];
    memmove(cmd, &cmd[3u + cmd[2]], n);
    CHECK_EQ_U(store_at(SSD, 0xE8u, cmd, n, true, false), 0x9000u);
    CHECK(keys_are(SSD, 0x31u, CASD_E_KEYS, L16));
    CHECK(!urdos_sd_keyset_present(card.fs, SSD, 0x30u) && urdos_sd_keyset_present(card.fs, MNO, 0x30u));
    /* Refusals: '8010' in clear ('6A80', a secret in clear), a cipher text altered, a plain text short of the three keys. */
    ct_card(2048u);
    n = push_command(cmd, CASD_E_CRT, CASD_E_CIPHERED);
    CHECK_EQ_U(store_at(MNO, 0x88u, cmd, n, true, true), 0x6A80u);
    cmd[n - 1u] ^= 0x01u;
    CHECK_EQ_U(store_at(MNO, 0xA8u, cmd, n, true, true), 0x6A80u);
    n = push_command(cmd, CASD_E_CRT, CASD_E_CIPHERED_SHORT);
    CHECK_EQ_U(store_at(MNO, 0xA8u, cmd, n, true, true), 0x6A80u);
    CHECK(urdos_sd_keyset_present(card.fs, MNO, 0x30u) && !urdos_sd_keyset_present(card.fs, MNO, 0x31u));
    /* The followers crossed: '8010' after #3's '00A6', '7F49' after #2.B's. */
    n = push_command(cmd, CASD_A_CRT, CASD_E_CIPHERED);
    CHECK_EQ_U(store_at(MNO, 0xA9u, cmd, n, true, true), 0x6A80u);
    n = kat_command(cmd, CASD_E_CRT, CASD_A_EPK);
    CHECK_EQ_U(store_at(MNO, P1_LAST_DGI_CASE4, cmd, n, true, true), 0x6A80u);
    /* Without SK.CASD.CT, and with one of 1024 bits (TS 102 226 v19 clause 10.3): '6A88'. */
    ct_card(0u);
    n = push_command(cmd, CASD_E_CRT, CASD_E_CIPHERED);
    CHECK_EQ_U(store_at(MNO, 0xA8u, cmd, n, true, true), 0x6A88u);
    ct_card(1024u);
    urdos_casd_capability(&card.platform->fs, CASD_INDEX, cap);
    CHECK(cap[0] == 0x00u && cap[1] == 0x00u);
    CHECK_EQ_U(store_at(MNO, 0xA8u, cmd, n, true, true), 0x6A88u);
    CHECK(urdos_sd_keyset_present(card.fs, MNO, 0x30u));
    printf("casd: scenario #2.B (clause 3.5.3): '8010' by RSAES-OAEP of 2048 bits (Python's cipher text), the session's key set "
           "replaced, '8010' in the next command; in clear, altered, short, crossed followers, no key, 1024 bits refused\n");
}

/* ---- scenario #4: INITIALIZE SECURITY with no secure channel ---- */

#define APSD_HEX "A000000151000001"

/* The card for #4: the first supplementary domain without keys of its own, the CASD with SK.CASD.ECKA and PK.CA.ECDSA. */
static void casd4_card(bool ca_key, bool ids)
{
    static const uint8_t head[] = { 0x00u, 0xB9u, 0x1Bu, 0xB7u, 0x06u, 0x82u, 0x01u, 0x05u, 0x83u, 0x01u, 0x74u,
                                    0xB9u, 0x09u, 0x95u, 0x01u, 0x82u, 0x80u, 0x01u, 0xB0u, 0x81u, 0x01u, 0x41u,
                                    0xB9u, 0x06u, 0x80u, 0x01u, 0xF0u, 0x85u, 0x01u, 0x00u, 0x00u, 0x36u, 0x41u };
    uint8_t d[sizeof(head) + 65u];

    image_extra = 0u;
    casd_card_ids(0x00u, true, ids);
    image_extra = TEST_IMAGE_SD_CMD;
    if (ca_key) {
        memcpy(d, head, sizeof(head));
        CHECK_EQ_U(hex_bytes(CASD_CA4_Q, &d[sizeof(head)], 65u), 65u);
        work_begins();
        CHECK_EQ_U(urdos_sd_store_dgis(&card.platform->fs, CASD_INDEX, d, sizeof(d)), URDOS_SD_STORE_OK);
        work_ends();
    }
}

static uint8_t init_data[400];
static size_t init_len;

/* CERT.AP.ECKA of `cert_hex` and ePK.AP.ECKA (Table 6-3) into init_data. */
static void init_data_of(const char *cert_hex)
{
    init_len = hex_bytes(cert_hex, init_data, sizeof(init_data) - 68u);
    init_data[init_len++] = 0x7Fu;
    init_data[init_len++] = 0x49u;
    init_data[init_len++] = 0x41u;
    CHECK_EQ_U(hex_bytes(CASD_AP4_EPK, &init_data[init_len], 65u), 65u);
    init_len += 65u;
}

/* INITIALIZE SECURITY with init_data in parts of `part` octets (P1 b8 on all but the last): the last status word, after GET RESPONSE. */
static unsigned initialize_security(size_t part, uint8_t p2)
{
    uint8_t apdu[5u + 255u];
    size_t at = 0u;
    unsigned sw = 0u;

    while (at < init_len) {
        size_t n = (init_len - at < part) ? init_len - at : part;

        apdu[0] = 0x80u;
        apdu[1] = 0x2Eu;
        apdu[2] = (at + n < init_len) ? 0x80u : 0x00u;
        apdu[3] = p2;
        apdu[4] = (uint8_t)n;
        memcpy(&apdu[5], &init_data[at], n);
        sw = run(apdu, 5u + n);
        at += n;
        if (at < init_len && sw != 0x9000u) {
            return sw;
        }
    }
    if ((sw & 0xFF00u) == 0x6100u) {
        char get[16];

        snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    return sw;
}

/* The AP's side of clause 3.5.5 from the response in `out`: ShSss (Python's), ShSee, KeyData, the receipt; the keys out. */
static bool ap_side(uint8_t keys[48])
{
    uint8_t esk[32];
    uint8_t pk[65];
    uint8_t z[64];
    uint8_t input[64 + 4 + 3];
    uint8_t key_data[64];
    uint8_t mac_input[2 + 8 + 18 + 3 + 65];
    uint8_t receipt[16];
    size_t m = 0u;
    uint8_t counter;

    if (out_len != 86u + 2u || out[0] != 0x7Fu || out[1] != 0x49u || out[2] != 0x41u || out[68] != 0x86u || out[69] != 0x10u) {
        return false;
    }
    CHECK_EQ_U(hex_bytes(CASD_AP4_ESK, esk, 32u), 32u);
    CHECK_EQ_U(hex_bytes(CASD_F_SHSS, z, 32u), 32u);
    if (!urdos_rsp_ecka(URDOS_RSP_CURVE_P256, esk, &out[3], 65u, test_blind, NULL, pk, &z[32])) {
        return false;
    }
    memcpy(input, z, 64u);
    input[68] = 0x10u;
    input[69] = 0x88u;
    input[70] = 0x10u;
    for (counter = 1u; counter <= 2u; counter++) {
        input[64] = 0u;
        input[65] = 0u;
        input[66] = 0u;
        input[67] = counter;
        CHECK(urdos_sha256(input, sizeof(input), &key_data[(counter - 1u) * 32u]));
    }
    mac_input[m++] = 0x4Fu;
    mac_input[m++] = 0x08u;
    m += hex_bytes(CASD_F_AID, &mac_input[m], 8u);
    m += hex_bytes(CASD_F_CRT, &mac_input[m], 18u);
    memcpy(&mac_input[m], out, 68u);
    m += 68u;
    CHECK(urdos_aes_cmac(key_data, 16u, mac_input, m, receipt, sizeof(receipt)));
    memcpy(keys, &key_data[16], 48u);
    return memcmp(receipt, &out[70], 16u) == 0;
}

static void test_casd_scenario4(void)
{
    uint8_t keys[48];
    uint8_t s_mac[16] = { 0u };
    uint8_t chaining[16] = { 0u };
    urdos_sd_keyset set;
    char hex[100];
    size_t i;

    casd4_card(true, true);
    /* The AP's side held to Python's on a response of a fixed eSK.SD.ECKA (CASD_F_EPK_SD, _RECEIPT, _KEYS). */
    {
        uint8_t python_keys[48];

        out_len = 0u;
        out[out_len++] = 0x7Fu;
        out[out_len++] = 0x49u;
        out[out_len++] = 0x41u;
        out_len += hex_bytes(CASD_F_EPK_SD, &out[out_len], 65u);
        out[out_len++] = 0x86u;
        out[out_len++] = 0x10u;
        out_len += hex_bytes(CASD_F_RECEIPT, &out[out_len], 16u);
        out[out_len++] = 0x90u;
        out[out_len++] = 0x00u;
        CHECK(ap_side(keys));
        CHECK_EQ_U(hex_bytes(CASD_F_KEYS, python_keys, sizeof(python_keys)), 48u);
        CHECK(memcmp(keys, python_keys, 48u) == 0);
    }
    CHECK(!urdos_sd_keyset_present(card.fs, SSD, 0x30u));
    CHECK_EQ_U(run_hex("00A4040008" APSD_HEX) & 0xFF00u, 0x6100u);
    /* Two commands (Table 6-2 b8), the receipt as the AP computes it with Python's ShSss, the keys at '30'. */
    init_data_of(CASD_F_CERT);
    CHECK(init_len > 255u);
    CHECK_EQ_U(initialize_security(200u, 0x00u), 0x9000u);
    CHECK(ap_side(keys));
    CHECK(urdos_sd_keyset_read(card.fs, SSD, 0x30u, &set) && memcmp(set.keys[0].data, keys, 16u) == 0 &&
          memcmp(set.keys[1].data, &keys[16], 16u) == 0 && memcmp(set.keys[2].data, &keys[32], 16u) == 0);
    /* Replayed before a session: the keys made again (another ephemeral key), the response still the AP's. */
    CHECK_EQ_U(initialize_security(250u, 0x00u), 0x9000u);
    CHECK(ap_side(keys));
    CHECK(urdos_sd_keyset_read(card.fs, SSD, 0x30u, &set) && memcmp(set.keys[0].data, keys, 16u) == 0);
    /* Replayed at '31': "the previous key set shall be discarded"; then again at '30', '31' discarded in turn. */
    init_data_of(CASD_F_CERT_31);
    CHECK_EQ_U(initialize_security(250u, 0x00u), 0x9000u);
    CHECK(urdos_sd_keyset_present(card.fs, SSD, 0x31u) && !urdos_sd_keyset_present(card.fs, SSD, 0x30u));
    init_data_of(CASD_F_CERT);
    CHECK_EQ_U(initialize_security(250u, 0x00u), 0x9000u);
    CHECK(ap_side(keys));
    CHECK(urdos_sd_keyset_present(card.fs, SSD, 0x30u) && !urdos_sd_keyset_present(card.fs, SSD, 0x31u));
    /* A session on the key set: "At this point the mechanism is disabled" ('6985' after the session ends). */
    CHECK(cmac_session(s_mac, chaining));
    /* In the session an unprotected command is "rejected with a security error" (Amendment D v1.1.2 clause 5.6, '6982'). */
    CHECK_EQ_U(initialize_security(250u, 0x00u), 0x6982u);
    CHECK_EQ_U(run_hex("00A4040008" APSD_HEX) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(initialize_security(250u, 0x00u), 0x6985u);
    urdos_wipe(&set, sizeof(set));
    urdos_wipe(keys, sizeof(keys));
    /* A replay that is refused ('6A88': the IDs and no IIN or CIN) leaves the pending '30' where it was. */
    casd4_card(true, false);
    CHECK_EQ_U(run_hex("00A4040008" APSD_HEX) & 0xFF00u, 0x6100u);
    init_data_of(CASD_F_CERT);
    CHECK_EQ_U(initialize_security(250u, 0x00u), 0x9000u);
    init_data_of(CASD_F_CERT_31_IDS);
    CHECK_EQ_U(initialize_security(250u, 0x00u), 0x6A88u);
    CHECK(urdos_sd_keyset_present(card.fs, SSD, 0x30u) && !urdos_sd_keyset_present(card.fs, SSD, 0x31u));
    /* Refusals, each by its check: the signature '6600' (Table 6-4), the AID, the key usage, the scenario, the DR, a
     * key set of SCP80 '6A80'; P1 and P2 '6A86'; a part alone, a compressed ePK.AP.ECKA '6A80'; a domain with keys '6985'. */
    {
        static const struct {
            const char *cert;
            unsigned sw;
        } bad[] = { { CASD_F_CERT_BAD, 0x6600u },          { CASD_F_CERT_OTHER_AID, 0x6A80u }, { CASD_F_CERT_USAGE, 0x6A80u },
                    { CASD_F_CERT_SCENARIO3, 0x6A80u },    { CASD_F_CERT_DR, 0x6A80u },        { CASD_F_CERT_SCP80, 0x6A80u },
                    { CASD_F_CERT_BRAINPOOL, 0x6A80u },    { CASD_F_CERT_53, 0x6A80u } };

        casd4_card(true, true);
        CHECK_EQ_U(run_hex("00A4040008" APSD_HEX) & 0xFF00u, 0x6100u);
        for (i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++) {
            init_data_of(bad[i].cert);
            CHECK_EQ_U(initialize_security(250u, 0x00u), bad[i].sw);
        }
    }
    init_data_of(CASD_F_CERT);
    CHECK_EQ_U(initialize_security(250u, 0x01u), 0x6A86u);
    snprintf(hex, sizeof(hex), "802E0100047F210100");
    CHECK_EQ_U(run_hex(hex), 0x6A86u);
    /* The first part, then another command: the chain is gone, the last part alone does not read. */
    {
        uint8_t apdu[5u + 255u] = { 0x80u, 0x2Eu, 0x80u, 0x00u, 200u };

        memcpy(&apdu[5], init_data, 200u);
        CHECK_EQ_U(run(apdu, 205u), 0x9000u);
        CHECK_EQ_U(apdu_get("80CA006600"), 0x9000u);
        apdu[2] = 0x00u;
        apdu[4] = (uint8_t)(init_len - 200u);
        memcpy(&apdu[5], &init_data[200], init_len - 200u);
        CHECK_EQ_U(run(apdu, 5u + init_len - 200u), 0x6A80u);
    }
    init_data[init_len - 65u] = 0x02u;
    CHECK_EQ_U(initialize_security(250u, 0x00u), 0x6A80u);
    CHECK(!urdos_sd_keyset_present(card.fs, SSD, 0x30u));
    init_data_of(CASD_F_CERT);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(initialize_security(250u, 0x00u), 0x6985u);
    /* At the CASD, and without PK.CA.ECDSA ('6A88'). */
    CHECK_EQ_U(run_hex("00A404000C" CASD_AID_HEX "00") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(initialize_security(250u, 0x00u), 0x6985u);
    casd4_card(false, true);
    CHECK_EQ_U(run_hex("00A4040008" APSD_HEX) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(initialize_security(250u, 0x00u), 0x6A88u);
    printf("casd: scenario #4 (clause 3.5.5): INITIALIZE SECURITY over two commands, the receipt as the AP computes it with "
           "Python's ShSss and certificate, replayed (at another version too), disabled by the first session; 14 refusals each by its check\n");
}

/*
 * SET STATUS at the ISD-A (GPCS v2.4 Table 11-1; clause 11.10.2.2): the platform's CASD, associated
 * with it, locked and back ('69 85' for a lock of a LOCKED one, an unlock of one that is not); the
 * profile's domains are not reached from it ('6A 88' for the MNO-SD's and SSD 1's AIDs, their states
 * untouched); P1 '80' '69 85' as at every domain; the ISD-A itself is no target ('6A 88'). Through
 * the command table the row is the ISD-A's (ISD_A_ROWS), which tests/test_isd_a.py drives over SCP03.
 */
static unsigned isd_a_set_status(uint8_t p1, uint8_t p2, const uint8_t *aid, uint8_t aid_len)
{
    urdos_sd_call call;
    urdos_command cmd;
    urdos_response resp;
    uint8_t answer_buf[8];
    unsigned sw;

    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP03;
    call.domain = URDOS_ISD_A_INDEX;
    call.platform = true;
    call.key_domain = URDOS_ISD_A_INDEX;
    call.key_version = 0x30u;
    call.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    call.response_room = URDOS_RESPONSE_MAX;
    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = 0xF0u;
    cmd.p1 = p1;
    cmd.p2 = p2;
    cmd.data = aid;
    cmd.data_len = aid_len;
    resp.buf = answer_buf;
    resp.len = 0u;
    work_begins();
    sw = urdos_sd_set_status(&card, &call, &cmd, &resp);
    work_ends();
    return sw;
}

static void test_casd_set_status_isd_a(void)
{
    static const uint8_t ssd1[8] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x00u, 0x00u, 0x01u };
    urdos_sd sd;
    urdos_sd mno;
    urdos_sd isd_a;

    casd_card(0x00u, true);
    CHECK(urdos_sd_read(card.fs, MNO, &mno));
    /* The ISD-A's record, as tests/test_sd_cmd.c makes it (the unit image has none): Authorized Management, PERSONALIZED. */
    if (card.platform != NULL && !urdos_sd_read(&card.platform->fs, URDOS_ISD_A_INDEX, &isd_a)) {
        static const uint8_t aid[] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x49u, 0x53u, 0x44u, 0x41u };

        memset(&isd_a, 0, sizeof(isd_a));
        isd_a.aid_len = sizeof(aid);
        memcpy(isd_a.aid, aid, sizeof(aid));
        isd_a.privileges[0] = 0x80u;
        isd_a.privileges[1] = 0xC0u;
        isd_a.life_cycle = URDOS_SD_PERSONALIZED;
        work_begins();
        CHECK_EQ_U(urdos_sd_create(&card.platform->fs, URDOS_ISD_A_INDEX, &isd_a), URDOS_FS_OK);
        work_ends();
    }
    CHECK(card.platform != NULL && urdos_sd_read(&card.platform->fs, URDOS_ISD_A_INDEX, &isd_a));
    CHECK_EQ_U(isd_a_set_status(0x40u, 0x80u, CASD_AID_OCTETS, URDOS_CASD_AID_LEN), 0x9000u);
    CHECK(urdos_sd_read(&card.platform->fs, CASD_INDEX, &sd) && (sd.life_cycle & 0x83u) == 0x83u);
    CHECK_EQ_U(isd_a_set_status(0x40u, 0x80u, CASD_AID_OCTETS, URDOS_CASD_AID_LEN), 0x6985u);
    CHECK_EQ_U(isd_a_set_status(0x40u, 0x00u, CASD_AID_OCTETS, URDOS_CASD_AID_LEN), 0x9000u);
    CHECK(urdos_sd_read(&card.platform->fs, CASD_INDEX, &sd) && (sd.life_cycle & 0x80u) == 0u);
    CHECK_EQ_U(isd_a_set_status(0x40u, 0x00u, CASD_AID_OCTETS, URDOS_CASD_AID_LEN), 0x6985u);
    CHECK_EQ_U(isd_a_set_status(0x60u, 0x80u, CASD_AID_OCTETS, URDOS_CASD_AID_LEN), 0x9000u);
    CHECK_EQ_U(isd_a_set_status(0x60u, 0x00u, CASD_AID_OCTETS, URDOS_CASD_AID_LEN), 0x9000u);
    CHECK_EQ_U(isd_a_set_status(0x40u, 0x80u, mno.aid, mno.aid_len), 0x6A88u);
    CHECK_EQ_U(isd_a_set_status(0x40u, 0x80u, ssd1, sizeof(ssd1)), 0x6A88u);
    CHECK(urdos_sd_read(card.fs, 1u, &sd) && (sd.life_cycle & 0x80u) == 0u);
    CHECK_EQ_U(isd_a_set_status(0x40u, 0x80u, isd_a.aid, isd_a.aid_len), 0x6A88u);
    CHECK_EQ_U(isd_a_set_status(0x80u, 0x7Fu, NULL, 0u), 0x6985u);
    printf("casd: SET STATUS at the ISD-A locks and unlocks the platform's CASD and reaches no profile's domain\n");
}

void test_casd(void);
void test_casd(void)
{
    test_casd_set_status_isd_a();
    test_casd_domain();
    test_casd_scenario3();
    test_casd_scenario3_apdu();
    test_casd_scenario3_dr();
    test_casd_scenario3_refusals();
    test_casd_scenario2b();
    test_casd_scenario4();
}
