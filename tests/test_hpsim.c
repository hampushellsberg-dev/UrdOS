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
 * UrdOS tests: the HPSIM of 3GPP TS 31.104 v19.0.0 (core/src/hpsim.c, urdos/hpsim.h).
 *
 * The image: the MF with EF DIR '2F00' (a USIM and the HPSIM), EF ARR '2F06' (record 1: READ and UPDATE always), PIN1
 * '01' (enabled, "1234") and ADM1 '0A'; a USIM ('A0000000871002...') with Milenage and no PIN of its own; the HPSIM
 * ('A000000087100A...', its PS_DO naming PIN1) with the three EFs of clause 4.2 under an EF ARR of its own (record 1: READ
 * ALW, the rest ADM1; record 2: READ PIN1, the rest ADM1, usage qualifier '08' as clause 6.1 has it), EF AD's SFI '03'
 * given explicitly, and Milenage with K and OPc of TS 35.208 v19 test set 1. The challenges are tests/data/hpsim_custom.inc,
 * made by tests/hpsim_reference.py with the second Milenage.
 */
#include <stdio.h>
#include <string.h>

#include "admin.h"
#include "check.h"
#include "internal.h"
#include "scp81_terminal.h"
#include "support.h"
#include "urdos/aka.h"
#include "urdos/bip.h"
#include "urdos/e4e.h"
#include "urdos/ecat.h"
#include "urdos/ipae.h"
#include "urdos/scws.h"
#include "urdos/usat_machine.h"
#include "urdos/usat_pairing.h"
#include "urdos/cat.h"
#include "urdos/card.h"
#include "urdos/hpsim.h"
#include "urdos/random.h"
#include "urdos/scp81.h"
#include "urdos/sqn.h"
#include "urdos/toolkit.h"

#define HPSIM "A000000087100AFF49FF0589"
#define USIM "A0000000871002FF49FF0589"
#define VERIFY_PIN1 "00 20 00 01 08 31323334FFFFFFFF"

/* The image's variants. */
#define HP_PIN_DISABLED 0x01u
#define HP_AD_SFI_FROM_FID 0x02u
#define HP_NO_IMSI 0x04u
#define HP_IMSI_TEN 0x08u
#define HP_TEST_ALGORITHM 0x10u /* the USIM with the USIM test algorithm */
#define HP_TEST_HPSIM 0x80u     /* the HPSIM with it */
#define HP_NO_AKA 0x20u
#define HP_ARR_CYCLIC 0x40u

typedef struct {
    const char *rand, *autn, *res, *ck, *ik, *auts;
} hpsim_vector;

static const hpsim_vector VECTORS[] = {
#include "data/hpsim_custom.inc"
};

static struct {
    urdos_node mf, usim, hpsim, arr, imsi, ad;
} ht;

static urdos_node node(uint8_t kind, uint16_t fid, urdos_node parent, uint32_t size, uint16_t record_length, uint8_t records,
                       const uint8_t *name, uint8_t name_len, uint16_t arr_fid, uint8_t arr_record, uint8_t sfi_mode, uint8_t sfi,
                       const uint8_t *pin_refs, uint8_t pin_ref_count, const char *content)
{
    static uint8_t bytes[256];
    urdos_file_spec spec;
    urdos_node made = URDOS_NODE_NONE;

    memset(&spec, 0, sizeof(spec));
    spec.kind = kind;
    spec.shareable = true;
    spec.fid = fid;
    spec.parent = parent;
    spec.sfi_mode = sfi_mode;
    spec.sfi = sfi;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = arr_fid;
    spec.arr_record = arr_record;
    spec.size = size;
    spec.record_length = record_length;
    spec.record_count = records;
    spec.df_name = name;
    spec.df_name_len = name_len;
    spec.pin_refs = pin_refs;
    spec.pin_ref_count = pin_ref_count;
    spec.link = URDOS_NODE_NONE;
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &made), URDOS_FS_OK);
    if (content != NULL) {
        size_t n = hex_bytes(content, bytes, sizeof(bytes));

        CHECK(urdos_fs_write(&ref_fs, made, 0u, bytes, (uint32_t)n));
    }
    return made;
}

static void secret(uint8_t key_ref, uint8_t flags, const char *value)
{
    urdos_pin_info pin;

    memset(&pin, 0, sizeof(pin));
    pin.kind = URDOS_SECRET_PIN;
    pin.key_ref = key_ref;
    pin.context = ht.mf;
    pin.flags = flags;
    pin.tries_max = 3u;
    pin.tries_left = 3u;
    CHECK_EQ_U(hex_bytes(value, pin.value, sizeof(pin.value)), URDOS_PIN_VALUE_SIZE);
    CHECK_EQ_U(urdos_fs_pin_create(&ref_fs, &pin), URDOS_FS_OK);
}

static void milenage(urdos_node adf)
{
    static const uint8_t zeros[URDOS_SQN_ARRAY];
    uint8_t parameters[URDOS_AKA_MILENAGE_SIZE];

    /* K, OPc, the constants of TS 35.206, the profile's default rules for sequence numbers (as tests/naa_image.c has them). */
    CHECK_EQ_U(hex_bytes(TEST_MILENAGE_K TEST_MILENAGE_OPC, parameters, 32u), 32u);
    CHECK_EQ_U(hex_bytes("4000204060"
                         "00000000000000000000000000000000" "00000000000000000000000000000001"
                         "00000000000000000000000000000002" "00000000000000000000000000000004"
                         "00000000000000000000000000000008",
                         &parameters[32], 85u),
               85u);
    CHECK_EQ_U(hex_bytes("02" "000010000000" "000010000000", &parameters[URDOS_AKA_MILENAGE_AT_SQN_OPTIONS], URDOS_AKA_RULES_LEN),
               URDOS_AKA_RULES_LEN);
    CHECK_EQ_U(urdos_aka_create_milenage(&ref_fs, adf, 0x00u, parameters, zeros), URDOS_FS_OK);
}

static void test_algorithm(urdos_node adf)
{
    uint8_t key[16];

    CHECK_EQ_U(hex_bytes(TEST_ISIM_KEY, key, sizeof(key)), sizeof(key));
    CHECK_EQ_U(urdos_aka_create(&ref_fs, adf, URDOS_AKA_USIM_TEST, 0x02u, key, sizeof(key)), URDOS_FS_OK);
}

static void hpsim_fresh(unsigned o)
{
    static const uint8_t usim_aid[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
    static const uint8_t hpsim_aid[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x0A, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
    static const uint8_t pin1[] = { 0x01u };
    urdos_object_info info = { URDOS_OBJECT_SEED, 0u, 0u, 0u, URDOS_RANDOM_SEED_LEN };
    uint8_t seed[URDOS_RANDOM_SEED_LEN];
    urdos_node dir;

    memset(&ht, 0xFF, sizeof(ht));
    test_storage_reset(&test_store, TEST_STORAGE_SIZE);
    CHECK_EQ_U(urdos_fs_format(&ref_fs, &test_store.api, 32u, 4u, 8u), URDOS_FS_OK);
    ht.mf = node(URDOS_FILE_MF, 0x3F00u, URDOS_NODE_NONE, 0u, 0u, 0u, NULL, 0u, 0x2F06u, 1u, URDOS_SFI_NONE, 0u, NULL, 0u, NULL);
    (void)node(URDOS_FILE_EF_LINEAR_FIXED, 0x2F06u, ht.mf, 0u, 8u, 1u, NULL, 0u, 0x2F06u, 1u, URDOS_SFI_FROM_FID, 0u, NULL, 0u,
               "8001039000FFFFFF");
    /* EFDIR (TS 102 221 v18.4 clause 13.1): an application template '61' with its AID '4F' each; clause 5.0 of TS 31.104. */
    dir = node(URDOS_FILE_EF_LINEAR_FIXED, 0x2F00u, ht.mf, 0u, 20u, 2u, NULL, 0u, 0x2F06u, 1u, URDOS_SFI_FROM_FID, 0u, NULL, 0u,
               "610E4F0C" USIM "FFFFFF" "FF" "610E4F0C" HPSIM "FFFFFFFF");
    (void)dir;
    secret(0x01u, (uint8_t)(((o & HP_PIN_DISABLED) != 0u ? 0u : URDOS_PIN_ENABLED) | URDOS_PIN_CHANGE_ALLOWED | URDOS_PIN_STATE_CHANGE_ALLOWED),
           "31323334FFFFFFFF");
    secret(0x0Au, URDOS_PIN_ENABLED, "3838383838383838");
    ht.usim = node(URDOS_FILE_ADF, 0u, ht.mf, 0u, 0u, 0u, usim_aid, sizeof(usim_aid), 0x2F06u, 1u, URDOS_SFI_NONE, 0u, NULL, 0u, NULL);
    ht.hpsim = node(URDOS_FILE_ADF, 0u, ht.mf, 0u, 0u, 0u, hpsim_aid, sizeof(hpsim_aid), 0x2F06u, 1u, URDOS_SFI_NONE, 0u, pin1,
                    sizeof(pin1), NULL);
    /* EF ARR of the HPSIM (clause 4.2.1): record 1 READ ALW, UPDATE DEACTIVATE ACTIVATE ADM1; record 2 READ PIN1, the same. */
    if ((o & HP_ARR_CYCLIC) != 0u) {
        /* Records as clause 4.2.1 has them, the structure not: only the check of the structure refuses it. */
        ht.arr = node(URDOS_FILE_EF_CYCLIC, 0x6F06u, ht.hpsim, 0u, 22u, 2u, NULL, 0u, 0x2F06u, 1u, URDOS_SFI_FROM_FID, 0u, NULL, 0u, NULL);
    } else {
        ht.arr = node(URDOS_FILE_EF_LINEAR_FIXED, 0x6F06u, ht.hpsim, 0u, 22u, 2u, NULL, 0u, 0x6F06u, 1u, URDOS_SFI_FROM_FID, 0u, NULL,
                      0u, "8001019000" "80011AA40683010A950108" "FFFFFFFFFFFF" "800101A406830101950108" "80011AA40683010A950108");
    }
    if ((o & HP_NO_IMSI) == 0u) {
        /* IMSI 001 01 0123456789 (a test identifier), as TS 31.102 codes EF IMSI. */
        ht.imsi = node(URDOS_FILE_EF_TRANSPARENT, 0x6F07u, ht.hpsim, (o & HP_IMSI_TEN) != 0u ? 10u : 9u, 0u, 0u, NULL, 0u, 0x6F06u, 2u,
                       URDOS_SFI_FROM_FID, 0u, NULL, 0u, "080910101032547698");
    }
    ht.ad = node(URDOS_FILE_EF_TRANSPARENT, 0x6FADu, ht.hpsim, 4u, 0u, 0u, NULL, 0u, 0x6F06u, 1u,
                 (o & HP_AD_SFI_FROM_FID) != 0u ? URDOS_SFI_FROM_FID : URDOS_SFI_EXPLICIT, 0x03u, NULL, 0u, "00000002");
    if ((o & HP_TEST_ALGORITHM) != 0u) {
        test_algorithm(ht.usim);
    } else {
        milenage(ht.usim);
    }
    if ((o & HP_TEST_HPSIM) != 0u) {
        test_algorithm(ht.hpsim);
    } else if ((o & HP_NO_AKA) == 0u) {
        milenage(ht.hpsim);
    }
    info.owner = ht.mf;
    CHECK_EQ_U(hex_bytes(test_image_seed, seed, sizeof(seed)), sizeof(seed));
    CHECK_EQ_U(urdos_fs_object_create(&ref_fs, &info, seed), URDOS_FS_OK);
    urdos_card_init(&card, &urdos_build_features, &ref_fs);
    (void)urdos_card_set_platform(&card, NULL, NULL, NULL, 0u);
    urdos_card_power_on(&card);
}

static unsigned with_response(const char *hex)
{
    unsigned sw = run_hex(hex);

    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

static unsigned authenticate(uint8_t p2, const hpsim_vector *v)
{
    char apdu[200];

    (void)snprintf(apdu, sizeof(apdu), "00 88 00 %02X 22 10 %s 10 %s", p2, v->rand, v->autn);
    return with_response(apdu);
}

/* ---- the tables, each against this file's own transcription ---- */

static void test_hpsim_tables(void)
{
    /* Clause 4.2 (pages 10 and 11): FID, structure, SFI, least size, READ, UPDATE, DEACTIVATE, ACTIVATE. */
    static const struct {
        uint16_t fid;
        uint8_t structure, sfi, size, read, update, deactivate, activate;
    } FILES[] = {
        { 0x6F06u, URDOS_FILE_EF_LINEAR_FIXED, 0x06u, 0u, URDOS_HPSIM_ALW, URDOS_HPSIM_ADM, URDOS_HPSIM_ADM, URDOS_HPSIM_ADM },
        { 0x6F07u, URDOS_FILE_EF_TRANSPARENT, 0x07u, 9u, URDOS_HPSIM_PIN, URDOS_HPSIM_ADM, URDOS_HPSIM_ADM, URDOS_HPSIM_ADM },
        { 0x6FADu, URDOS_FILE_EF_TRANSPARENT, 0x03u, 4u, URDOS_HPSIM_ALW, URDOS_HPSIM_ADM, URDOS_HPSIM_ADM, URDOS_HPSIM_ADM },
    };
    /* Clause 5.3.1 (page 14) with the bits of TS 31.111 v19.4 page 28 and TS 102 223 v18.3 pages 31 and 33. */
    static const struct {
        uint8_t type, qualifier, byte, bit;
        char klass;
        bool required;
    } LOCATION[] = {
        { 0x26u, 0x12u, 32u, 2u, 'v', true },
        { 0x26u, 0x13u, 32u, 3u, 'w', false },
        { 0x16u, 0x00u, 23u, 5u, 'n', false },
    };
    unsigned i = 0u;
    unsigned p2;

    CHECK_EQ_U(URDOS_HPSIM_FILE_COUNT, sizeof(FILES) / sizeof(FILES[0]));
    for (i = 0u; i < URDOS_HPSIM_FILE_COUNT; i++) {
        const urdos_hpsim_file_row *r = &urdos_hpsim_file_rows[i];

        CHECK(r->fid == FILES[i].fid && r->structure == FILES[i].structure && r->sfi == FILES[i].sfi && r->size == FILES[i].size &&
              r->read == FILES[i].read && r->update == FILES[i].update && r->deactivate == FILES[i].deactivate &&
              r->activate == FILES[i].activate);
    }
    /* EF AD's SFI is not its FID's: the reason it is given explicitly. */
    CHECK_EQ_U(0x6FADu & 0x1Fu, 0x0Du);
    i = 0u;
#define ROW(t_, q_, name_, byte_, bit_, klass_, required_)                                                         \
    CHECK(i < 3u && LOCATION[i].type == (t_) && LOCATION[i].qualifier == (q_) && LOCATION[i].byte == (byte_) &&     \
          LOCATION[i].bit == (bit_) && LOCATION[i].klass == (klass_) && LOCATION[i].required == (required_));       \
    i++;
    URDOS_HPSIM_LOCATION(ROW)
#undef ROW
    CHECK_EQ_U(i, 3u);
    /* Clause 7.1.2: '81' alone of the 256 values of P2. */
    for (p2 = 0u; p2 < 256u; p2++) {
        CHECK(urdos_hpsim_context((uint8_t)p2) == (p2 == 0x81u));
    }
}

/* ---- the kind, the files and their access ---- */

static void test_hpsim_files(void)
{
    static const unsigned VARIANTS[][2] = {
        { 0u, URDOS_HPSIM_FILE_COUNT },
        { HP_AD_SFI_FROM_FID, URDOS_HPSIM_EF_AD },
        { HP_NO_IMSI, URDOS_HPSIM_EF_IMSI },
        { HP_IMSI_TEN, URDOS_HPSIM_EF_IMSI },
        { HP_ARR_CYCLIC, URDOS_HPSIM_EF_ARR },
    };
    size_t v;

    for (v = 0u; v < sizeof(VARIANTS) / sizeof(VARIANTS[0]); v++) {
        hpsim_fresh(VARIANTS[v][0]);
        CHECK_EQ_U(urdos_hpsim_files_check(&ref_fs, ht.hpsim), VARIANTS[v][1]);
    }
    hpsim_fresh(0u);
    CHECK(urdos_hpsim_is(&ref_fs, ht.hpsim) && !urdos_hpsim_is(&ref_fs, ht.usim) && !urdos_hpsim_is(&ref_fs, ht.mf) &&
          !urdos_hpsim_is(&ref_fs, URDOS_NODE_NONE));
    CHECK_EQ_U(urdos_naa_of(&ref_fs, ht.hpsim), URDOS_NAA_HPSIM);
    /* A USIM has no HPSIM files. */
    CHECK_EQ_U(urdos_hpsim_files_check(&ref_fs, ht.usim), URDOS_HPSIM_EF_ARR);

    /* Clause 5.0: selected by its AID, which EF DIR holds; P2 '04' answers its FCP, '0C' nothing. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2F00"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 02 04 14"), 0x9000);
    CHECK(data_is("610E4F0C" HPSIM "FFFFFFFF"));
    CHECK_EQ_U(run_hex("00 A4 04 0C 07 A000000087100A"), 0x9000);
    CHECK_EQ_U(with_response("00 A4 04 04 0C " HPSIM), 0x9000);
    CHECK(out_len > 2u && out[0] == 0x62u);
    /* Clause 5.1.1.2: no language preference, no EF LI. Figure 1 has three EFs. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F05"), 0x6A82);
    /* EF AD by its SFI '03', READ ALW; '0D' (the FID's own five bits) finds nothing. */
    CHECK_EQ_U(run_hex("00 B0 83 00 04"), 0x9000);
    CHECK(data_is("00000002"));
    CHECK_EQ_U(run_hex("00 B0 8D 00 04"), 0x6A82);
    /* EF ARR by SFI '06', READ ALW. */
    CHECK_EQ_U(run_hex("00 B2 01 34 16"), 0x9000);
    /* EF IMSI: READ PIN (clause 4.2.2), by SFI '07'; UPDATE ADM. */
    CHECK_EQ_U(run_hex("00 B0 87 00 09"), 0x6982);
    CHECK_EQ_U(run_hex(VERIFY_PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 87 00 09"), 0x9000);
    CHECK(data_is("080910101032547698"));
    CHECK_EQ_U(run_hex("00 D6 00 00 01 FF"), 0x6982);
    /* With PIN1 disabled (clause 6.1: "the PIN may be enabled") nothing is asked. */
    hpsim_fresh(HP_PIN_DISABLED);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " HPSIM), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 87 00 09"), 0x9000);
}

/* Clause 5.1.1.1: the last selected application across a deactivation; "last" with each partial name. */
static void test_hpsim_last(void)
{
    hpsim_fresh(0u);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " HPSIM), 0x9000);
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    /* P2 b2 b1 '01': the last occurrence. */
    CHECK_EQ_U(run_hex("00 A4 04 0D 07 A000000087100A"), 0x9000);
    CHECK_EQ_U(run_hex("80 F2 00 01 0E"), 0x9000);
    CHECK(data_is("840C" HPSIM));
    CHECK_EQ_U(run_hex("00 A4 04 0D 07 A0000000871002"), 0x9000);
    CHECK_EQ_U(run_hex("80 F2 00 01 0E"), 0x9000);
    CHECK(data_is("840C" USIM));
    /* The RID alone: the most recent of the two, the USIM (selected after the HPSIM before this cycle). */
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0D 05 A000000087"), 0x9000);
    CHECK_EQ_U(run_hex("80 F2 00 01 0E"), 0x9000);
    CHECK(data_is("840C" USIM));
}

/* ---- AUTHENTICATE (clause 7.1) ---- */

static void test_hpsim_authenticate(void)
{
    char apdu[220];
    unsigned p2;

    hpsim_fresh(0u);
    /* "shall not be executable unless the HPSIM application has been selected": from the MF nothing. */
    CHECK_EQ_U(authenticate(0x81u, &VECTORS[0]), 0x6985);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " HPSIM), 0x9000);
    /* "and a successful PIN verification procedure has been performed" */
    CHECK_EQ_U(authenticate(0x81u, &VECTORS[0]), 0x6982);
    CHECK_EQ_U(run_hex(VERIFY_PIN1), 0x9000);
    /* Every P2 of the even code but '81' is RFU for the HPSIM: '6A 86', never the USIM's GSM context or '98 64'. */
    for (p2 = 0x80u; p2 <= 0x87u; p2++) {
        if (p2 != 0x81u) {
            CHECK_EQ_U(authenticate((uint8_t)p2, &VECTORS[0]), 0x6A86);
        }
    }
    CHECK_EQ_U(authenticate(0x01u, &VECTORS[0]), 0x6A86);
    CHECK_EQ_U(authenticate(0x89u, &VECTORS[0]), 0x6A86);
    CHECK_EQ_U(run_hex("00 88 01 81 22 10 5A17C3E90B44D2F18E6037AC91F5B20D 10 00000000000000000000000000000000"), 0x6A86);
    /* The data: L1 RAND L2 AUTN, nothing else. */
    CHECK_EQ_U(run_hex("00 88 00 81 11 10 5A17C3E90B44D2F18E6037AC91F5B20D"), 0x6700);
    (void)snprintf(apdu, sizeof(apdu), "00 88 00 81 22 10 %s 0F %s", VECTORS[0].rand, VECTORS[0].autn);
    CHECK_EQ_U(with_response(apdu), 0x6700);
    /* Accepted: 'DB', RES, CK, IK, and no Kc (that is a USIM's with service 27). */
    CHECK_EQ_U(authenticate(0x81u, &VECTORS[0]), 0x9000);
    (void)snprintf(apdu, sizeof(apdu), "DB 08 %s 10 %s 10 %s", VECTORS[0].res, VECTORS[0].ck, VECTORS[0].ik);
    CHECK(data_is(apdu));
    /* The same number again: "considered as a synchronisation failure", 'DC' and AUTS. */
    CHECK_EQ_U(authenticate(0x81u, &VECTORS[0]), 0x9000);
    (void)snprintf(apdu, sizeof(apdu), "DC 0E %s", VECTORS[0].auts);
    CHECK(data_is(apdu));
    CHECK_EQ_U(authenticate(0x81u, &VECTORS[1]), 0x9000);
    (void)snprintf(apdu, sizeof(apdu), "DB 08 %s 10 %s 10 %s", VECTORS[1].res, VECTORS[1].ck, VECTORS[1].ik);
    CHECK(data_is(apdu));
    CHECK_EQ_U(authenticate(0x81u, &VECTORS[1]), 0x9000);
    (void)snprintf(apdu, sizeof(apdu), "DC 0E %s", VECTORS[1].auts);
    CHECK(data_is(apdu));
    /* A MAC that is not f1: '98 62'. */
    (void)snprintf(apdu, sizeof(apdu), "00 88 00 81 22 10 %s 10 %.28s0000", VECTORS[0].rand, VECTORS[0].autn);
    CHECK_EQ_U(with_response(apdu), 0x9862);
    /* From a file under the ADF, still the HPSIM's. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6FAD"), 0x9000);
    CHECK_EQ_U(authenticate(0x81u, &VECTORS[0]), 0x9000);
    /* With PIN1 disabled the challenge runs without VERIFY. */
    hpsim_fresh(HP_PIN_DISABLED);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " HPSIM), 0x9000);
    CHECK_EQ_U(authenticate(0x81u, &VECTORS[0]), 0x9000);
    /* An HPSIM without AKA parameters: the referenced data is not there. */
    hpsim_fresh(HP_PIN_DISABLED | HP_NO_AKA);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " HPSIM), 0x9000);
    CHECK_EQ_U(authenticate(0x81u, &VECTORS[0]), 0x6A88);
    /* The USIM beside it keeps its own contexts: P2 '81' runs its key, which is the same here, so 'DB' with Kc absent (no EF UST). */
    hpsim_fresh(0u);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(authenticate(0x81u, &VECTORS[0]), 0x9000);
    CHECK_EQ_U(out[0], 0xDBu);
}

/* Clause 7.1.2: "HPSIM does not need to support ODD instruction code": '89' answers '6D 00' while the HPSIM is current. */
static void test_hpsim_odd(void)
{
    static const char *const ODD[] = {
        "00 89 00 81 05 0102030405", "00 89 80 81 05 0102030405", "00 89 A0 81 00", "00 89 00 86 05 0102030405", "00 89 1F 81 05 0102030405",
    };
    size_t i;

    hpsim_fresh(0u);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " HPSIM), 0x9000);
    for (i = 0u; i < sizeof(ODD) / sizeof(ODD[0]); i++) {
        CHECK_EQ_U(run_hex(ODD[i]), 0x6D00);
    }
    CHECK_EQ_U(run_hex(VERIFY_PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6FAD"), 0x9000);
    CHECK_EQ_U(run_hex(ODD[0]), 0x6D00);
    /* On the USIM the odd instruction is the USIM's: not '6D 00'. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK(run_hex(ODD[0]) != 0x6D00);
    /* With nothing selected: the conditions, not the instruction. */
    hpsim_fresh(0u);
    CHECK_EQ_U(run_hex(ODD[0]), 0x6985);
}

/* The test configuration criterion (TS 102 221 v18.4 Annex N): the HPSIM authenticates, so its algorithm counts (REPORT D1). */
static void test_hpsim_test_config(void)
{
    hpsim_fresh(HP_TEST_ALGORITHM | HP_TEST_HPSIM);
    CHECK(urdos_test_config_criterion(&card));
    /* The USIM on the test algorithm, the HPSIM on Milenage: not a test configuration. */
    hpsim_fresh(HP_TEST_ALGORITHM);
    CHECK(!urdos_test_config_criterion(&card));
    hpsim_fresh(0u);
    CHECK(!urdos_test_config_criterion(&card));
}

/* ---- the registration poll (clauses 8.3 and 8.5) through the SCP81 session on the scripted terminal ---- */

/* PE-SecurityDomain-MNO-SD-5's '85' of Table 3-4 (tests/test_scp81.c MNO_SD_5_PERSO without its DGI and '85' heads). */
#define MNO_SD_5_85                                                                                                          \
    "842535070200000300000239020578470A0947534D4165554943433C03021F413E05217F000001850A0650534B49443102400189778A096C"         \
    "6F63616C686F73748B582F2F73652D69642F6569642F30303633363835363030303030303030303030303030303030303030303737373B2F2F61612D69" \
    "642F6169642F413030303030303031382F34333444303830393041304230433030303030308C102F67736D612F61646D696E6167656E74"
#define MNO_SD_5_PSK "F0C0FAAC0EF1364A3E5EB4229CF797A3752CD0C8277844576B3E05D505A03F21"

static struct {
    bool params;
    uint32_t interval;
    unsigned asked;
} pst;

static bool pst_parameters(const urdos_card *c, uint8_t domain, uint8_t tag, uint8_t *buf, uint16_t cap, uint16_t *len)
{
    size_t n;

    (void)c;
    if (!pst.params || domain != 0u || tag != 0x85u) {
        return false;
    }
    n = hex_bytes(MNO_SD_5_85, buf, cap);
    *len = (uint16_t)n;
    return n != 0u;
}

static bool pst_key(const urdos_card *c, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t *type, uint8_t *buf, uint8_t cap, uint8_t *len)
{
    (void)c;
    (void)domain;
    if (kvn != 0x40u || cap < 32u || (kid != 0x01u && kid != 0x02u)) {
        return false;
    }
    /* Key 1 the PSK, key 2 the DEK (tests/test_scp81.c's). */
    *type = (kid == 0x01u) ? 0x85u : 0x88u;
    *len = (uint8_t)hex_bytes((kid == 0x01u) ? MNO_SD_5_PSK : "11223344556677889910111213141516", buf, cap);
    return true;
}

static bool pst_options(const urdos_card *c, uint8_t domain, uint8_t *i)
{
    (void)c;
    (void)domain;
    *i = 0x04u;
    return true;
}

static const urdos_scp81_store poll_store = { pst_parameters, pst_key, pst_options };

static bool pst_interval(const urdos_card *c, uint8_t domain, uint32_t *seconds)
{
    (void)c;
    pst.asked++;
    *seconds = pst.interval;
    return domain == URDOS_HPSIM_DOMAIN && pst.interval != 0u;
}

/* A TLS double that passes the octets through (as tests/test_scp81.c's; not TLS). */
static struct {
    bool open, closing, closed;
    uint8_t buf[2048];
    size_t buf_len;
    uint8_t in[2048];
    size_t in_len;
} pt;

static bool pt_begin(urdos_tls *tls, const urdos_scp81_psk *psk, const urdos_tls_hooks *hooks)
{
    (void)tls;
    (void)psk;
    (void)hooks;
    memset(&pt, 0, sizeof(pt));
    pt.open = true;
    return true;
}

static urdos_tls_state pt_step(urdos_tls *tls)
{
    (void)tls;
    if (pt.buf_len != 0u) {
        return URDOS_TLS_WANT_OUTPUT;
    }
    if (pt.closing) {
        pt.closed = true;
        pt.open = false;
    }
    return pt.closed ? URDOS_TLS_CLOSED : URDOS_TLS_OPEN;
}

static size_t pt_put_input(urdos_tls *tls, const uint8_t *in, size_t len)
{
    (void)tls;
    len = (len < sizeof(pt.in) - pt.in_len) ? len : sizeof(pt.in) - pt.in_len;
    memcpy(&pt.in[pt.in_len], in, len);
    pt.in_len += len;
    return len;
}

static size_t pt_take_output(urdos_tls *tls, uint8_t *buf, size_t cap)
{
    size_t n = (pt.buf_len < cap) ? pt.buf_len : cap;

    (void)tls;
    memcpy(buf, pt.buf, n);
    memmove(pt.buf, &pt.buf[n], pt.buf_len - n);
    pt.buf_len -= n;
    return n;
}

static size_t pt_write(urdos_tls *tls, const uint8_t *data, size_t len)
{
    (void)tls;
    if (!pt.open || pt.buf_len != 0u) {
        return 0u;
    }
    len = (len < 1024u) ? len : 1024u;
    memcpy(pt.buf, data, len);
    pt.buf_len = len;
    return len;
}

static size_t pt_read(urdos_tls *tls, uint8_t *data, size_t cap)
{
    size_t n = (pt.in_len < cap) ? pt.in_len : cap;

    (void)tls;
    memcpy(data, pt.in, n);
    memmove(pt.in, &pt.in[n], pt.in_len - n);
    pt.in_len -= n;
    return n;
}

static void pt_close(urdos_tls *tls)
{
    (void)tls;
    pt.closing = true;
}

static urdos_tls_reason pt_why(const urdos_tls *tls, uint8_t *alert, uint16_t *rule)
{
    (void)tls;
    (void)alert;
    (void)rule;
    return URDOS_TLS_REASON_PROTOCOL;
}

static uint16_t pt_suite(const urdos_tls *tls)
{
    (void)tls;
    return 0x00AEu;
}

static void pt_end(urdos_tls *tls)
{
    (void)tls;
    pt.open = false;
}

static const urdos_scp81_tls_ops pt_ops = { pt_begin, pt_step, pt_put_input, pt_take_output, pt_write, pt_read, pt_close, pt_why, pt_suite, pt_end };

/* The RAS: each whole POST taken (its first line kept), answered "204 No Content" with X-Admin-Protocol, a final response (core/src/scp81.c URDOS_SCP81_END_DONE). */
static struct {
    uint8_t req[2048];
    size_t req_len;
    unsigned posts;
    char first[160];
} ras;

static size_t ras_exchange(void *ctx, bool udp, const uint8_t *sent, size_t len, uint8_t *reply, size_t cap)
{
    static const char answer[] = "HTTP/1.1 204 No Content\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n\r\n";
    size_t i;

    (void)ctx;
    if (udp || len > sizeof(ras.req) - ras.req_len) {
        return 0u;
    }
    memcpy(&ras.req[ras.req_len], sent, len);
    ras.req_len += len;
    /* A request of the card has no body before its first string is fetched: whole at the empty line. */
    for (i = 0u; i + 3u < ras.req_len; i++) {
        if (memcmp(&ras.req[i], "\r\n\r\n", 4u) == 0) {
            size_t keep = (i < sizeof(ras.first) - 1u) ? i : sizeof(ras.first) - 1u;

            memcpy(ras.first, ras.req, keep);
            ras.first[keep] = '\0';
            ras.req_len = 0u;
            ras.posts++;
            if (sizeof(answer) - 1u > cap) {
                return 0u;
            }
            memcpy(reply, answer, sizeof(answer) - 1u);
            return sizeof(answer) - 1u;
        }
    }
    return 0u;
}

static bool ras_opened(void *ctx, bool udp, const uint8_t *address, uint8_t address_len, uint16_t port)
{
    (void)ctx;
    (void)udp;
    (void)address;
    (void)address_len;
    (void)port;
    ras.req_len = 0u;
    return true;
}

static const urdos_toolkit_application *const with_hpsim[] = { &urdos_hpsim_application, &urdos_scp81_application, NULL };
static const urdos_toolkit_application *const after_scp81[] = { &urdos_scp81_application, &urdos_hpsim_application, NULL };

static bool settled(void)
{
    return card.scp81.step == URDOS_SCP81_IDLE && card.proactive.state == URDOS_PROACTIVE_IDLE &&
           (card.hpsim.step == URDOS_HPSIM_POLL_ARMED || card.hpsim.step == URDOS_HPSIM_POLL_OFF ||
            card.hpsim.step == URDOS_HPSIM_POLL_IDLE);
}

static bool polled_again(void)
{
    return card.hpsim.polls >= 2u && settled();
}

static void poll_fresh_with(unsigned o, uint32_t interval, const char *profile)
{
    hpsim_fresh(o);
    memset(&pst, 0, sizeof(pst));
    memset(&ras, 0, sizeof(ras));
    pst.params = true;
    pst.interval = interval;
    urdos_scp81_stored = &poll_store;
    urdos_scp81_tls = &pt_ops;
    urdos_hpsim_interval = pst_interval;
    urdos_toolkit_applications = with_hpsim;
    memset(&srig, 0, sizeof(srig));
    srig.exchange = ras_exchange;
    srig.opened = ras_opened;
    scp81_rig_reset();
    if (profile != NULL) {
        srig.last_sw = run_profile(profile);
    }
}

static void poll_fresh(uint32_t interval, const char *profile)
{
    poll_fresh_with(HP_PIN_DISABLED, interval, profile);
}

/* The H(e)NB's initialisation (clause 5.1.1): the HPSIM selected, EF AD and EF IMSI read, STATUS P1 '01'. */
static void initialise(void)
{
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " HPSIM), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 83 00 04"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 87 00 09"), 0x9000);
    srig.last_sw = run_hex("80 F2 01 0C");
}

static void test_hpsim_poll(void)
{
    const urdos_toolkit_application *const *apps = urdos_toolkit_applications;
    const urdos_scp81_store *store = urdos_scp81_stored;
    const urdos_scp81_tls_ops *tls = urdos_scp81_tls;
    char profile[200];
    unsigned i;

    /* Nothing before the end of the initialisation: the HPSIM selected alone is not it. */
    poll_fresh(3600u, NULL);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " HPSIM), 0x9000);
    (void)scp81_rig_run(20u, NULL);
    CHECK(srig.opens == 0u && card.hpsim.polls == 0u && card.hpsim.step == URDOS_HPSIM_POLL_IDLE);
    /* STATUS P1 '01': OPEN CHANNEL, the POST of the registration, its final response, CLOSE CHANNEL, TIMER MANAGEMENT. */
    srig.last_sw = run_hex("80 F2 01 0C");
    (void)scp81_rig_run(400u, settled);
    CHECK(card.hpsim.polls == 1u && srig.opens == 1u && srig.closes == 1u && ras.posts == 1u && card.scp81.ended == URDOS_SCP81_END_DONE);
    CHECK(strncmp(ras.first, "POST /gsma/adminagent HTTP/1.1", 30u) == 0);
    CHECK(card.hpsim.step == URDOS_HPSIM_POLL_ARMED && srig.timer_starts[URDOS_HPSIM_TIMER] == 1u &&
          srig.timer_value[URDOS_HPSIM_TIMER] == 3600u);
    /* The expiry: the next poll, and the timer again. */
    (void)scp81_rig_run(400u, polled_again);
    CHECK(card.hpsim.polls == 2u && srig.opens == 2u && ras.posts == 2u && srig.timer_starts[URDOS_HPSIM_TIMER] == 2u &&
          card.hpsim.step == URDOS_HPSIM_POLL_ARMED);
    /* A new TERMINAL PROFILE (clause 8.1: several are allowed) is a new CAT session: the timer again, no poll for it. */
    srig.last_sw = run_profile(TEST_MAXIMAL_PROFILE);
    CHECK(card.hpsim.step == URDOS_HPSIM_POLL_ARM || card.hpsim.step == URDOS_HPSIM_POLL_ARMED);
    (void)scp81_rig_run(40u, settled);
    CHECK(card.hpsim.polls == 2u && srig.timer_starts[URDOS_HPSIM_TIMER] == 3u && card.hpsim.step == URDOS_HPSIM_POLL_ARMED);
    /* The whole interval again, not the rest of nothing. */
    CHECK(srig.timer_value[URDOS_HPSIM_TIMER] == 3600u && card.hpsim.left == 0u);
    /* A reset ends it all; the registration waits for the next initialisation. */
    urdos_card_reset(&card);
    CHECK_EQ_U(card.hpsim.step, URDOS_HPSIM_POLL_IDLE);
    CHECK_EQ_U(card.hpsim.polls, 0u);

    /* No interval written: the registration alone, no TIMER MANAGEMENT. */
    poll_fresh(0u, NULL);
    initialise();
    (void)scp81_rig_run(400u, settled);
    CHECK(card.hpsim.polls == 1u && ras.posts == 1u && srig.timer_starts[URDOS_HPSIM_TIMER] == 0u && card.hpsim.step == URDOS_HPSIM_POLL_OFF &&
          pst.asked == 1u);

    /* More than 24 hours: chained, 86400 s then the rest, then the poll. */
    poll_fresh(90000u, NULL);
    initialise();
    (void)scp81_rig_run(400u, settled);
    CHECK(srig.timer_value[URDOS_HPSIM_TIMER] == 86400u && card.hpsim.left == 3600u);
    (void)scp81_rig_run(400u, polled_again);
    CHECK(card.hpsim.polls == 2u && srig.timer_starts[URDOS_HPSIM_TIMER] == 3u);

    /* No BIP client in the profile (byte 12 b1 OPEN CHANNEL; byte 17 b1 TCP client): no poll. */
    test_profile_with(profile, sizeof(profile), 12u, 0x01u, 0x00u);
    poll_fresh(3600u, profile);
    initialise();
    (void)scp81_rig_run(40u, NULL);
    CHECK(card.hpsim.polls == 0u && srig.opens == 0u && card.hpsim.step == URDOS_HPSIM_POLL_IDLE);
    test_profile_with(profile, sizeof(profile), 17u, 0x01u, 0x00u);
    poll_fresh(3600u, profile);
    initialise();
    (void)scp81_rig_run(40u, NULL);
    CHECK(card.hpsim.polls == 0u && srig.opens == 0u && card.hpsim.step == URDOS_HPSIM_POLL_IDLE);

    /* PIN1 enabled and not verified: "the HPSIM session shall not start" (clause 5.1.1.2), nor its registration. */
    poll_fresh_with(0u, 3600u, NULL);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " HPSIM), 0x9000);
    srig.last_sw = run_hex("80 F2 01 0C");
    (void)scp81_rig_run(40u, NULL);
    CHECK(card.hpsim.polls == 0u && srig.opens == 0u && card.hpsim.step == URDOS_HPSIM_POLL_IDLE && !urdos_hpsim_initialised(&card));
    /* VERIFY PIN completes the two: the registration starts at its end (its OPEN CHANNEL waits, '91 XX'). */
    srig.last_sw = run_hex(VERIFY_PIN1);
    CHECK_EQ_U(srig.last_sw & 0xFF00u, 0x9100u);
    (void)scp81_rig_run(400u, settled);
    CHECK(card.hpsim.polls == 1u && ras.posts == 1u && card.hpsim.step == URDOS_HPSIM_POLL_ARMED);

    /* The order of the ports' list: the session's application first. No TIMER MANAGEMENT while it runs. */
    poll_fresh(3600u, NULL);
    urdos_toolkit_applications = after_scp81;
    initialise();
    for (i = 0u; i < 400u && !settled(); i++) {
        if (urdos_scp81_active(&card)) {
            CHECK_EQ_U(srig.timer_starts[URDOS_HPSIM_TIMER], 0u);
        }
        scp81_rig_step();
    }
    CHECK(card.hpsim.polls == 1u && ras.posts == 1u && srig.closes == 1u && srig.timer_starts[URDOS_HPSIM_TIMER] == 1u &&
          card.hpsim.step == URDOS_HPSIM_POLL_ARMED);

    /* No TIMER MANAGEMENT in the profile (byte 8 b1): the registration, then no repeat. */
    test_profile_with(profile, sizeof(profile), 8u, 0x01u, 0x00u);
    poll_fresh(3600u, profile);
    initialise();
    (void)scp81_rig_run(400u, settled);
    CHECK(card.hpsim.polls == 1u && srig.timer_starts[URDOS_HPSIM_TIMER] == 0u && card.hpsim.step == URDOS_HPSIM_POLL_OFF);

    /* The domain gives no parameters: the session refuses the trigger, nothing is polled. */
    poll_fresh(3600u, NULL);
    pst.params = false;
    initialise();
    (void)scp81_rig_run(40u, settled);
    CHECK(card.hpsim.polls == 0u && srig.opens == 0u && card.hpsim.step == URDOS_HPSIM_POLL_OFF && card.hpsim.refused != 0u);

    /* The terminal answers TIMER MANAGEMENT with "command beyond terminal's capabilities": no repeat. */
    poll_fresh(3600u, NULL);
    initialise();
    (void)scp81_rig_run(400u, settled);
    CHECK_EQ_U(card.hpsim.step, URDOS_HPSIM_POLL_ARMED);
    card.proactive.outcome.kind = URDOS_OUTCOME_ANSWERED;
    card.proactive.outcome.type = URDOS_CAT_TIMER_MANAGEMENT;
    card.proactive.outcome.has_result = true;
    card.proactive.outcome.general = 0x30u;
    urdos_hpsim_application.on_outcome(&card, NULL, 0u);
    CHECK_EQ_U(card.hpsim.step, URDOS_HPSIM_POLL_OFF);
    /* A timer of another owner does not move it. */
    poll_fresh(3600u, NULL);
    initialise();
    (void)scp81_rig_run(400u, settled);
    CHECK_EQ_U(urdos_hpsim_application.on_timer(&card, URDOS_SCP81_TIMER_RETRY, (const uint8_t[3]){ 0u, 0u, 0u }), 0x9000);
    CHECK_EQ_U(card.hpsim.step, URDOS_HPSIM_POLL_ARMED);
    CHECK_EQ_U(urdos_hpsim_application.on_timer(&card, URDOS_HPSIM_TIMER, (const uint8_t[3]){ 0u, 0u, 0u }), 0x9000);
    CHECK_EQ_U(card.hpsim.step, URDOS_HPSIM_POLL_DUE);

    /* The stand-in for none says none; the build's default is the platform's item (tests/test_hpsim_interval.c). */
    CHECK(!urdos_hpsim_interval_none(&card, 0u, &pst.interval) && pst.interval == 0u);
    urdos_hpsim_interval = urdos_hpsim_interval_platform;
    urdos_toolkit_applications = apps;
    urdos_scp81_stored = store;
    urdos_scp81_tls = tls;
}

/* ---- Location Information acquisition (clause 5.3.1) ---- */

/* An application of the build standing in for the applet that asks: it keeps what its command's end hands it. */
static struct {
    unsigned outcomes;
    urdos_hpsim_location_result read;
    urdos_hpsim_location got;
} lst;

static void locator_outcome(urdos_card *c, const uint8_t *response, uint16_t len)
{
    static uint8_t kept[256];

    lst.outcomes++;
    if (response == NULL || len > sizeof(kept) || c->proactive.outcome.kind != URDOS_OUTCOME_ANSWERED) {
        lst.read = URDOS_HPSIM_LOCATION_MALFORMED;
        return;
    }
    memcpy(kept, response, len);
    lst.read = urdos_hpsim_location_read(c->proactive.outcome.qualifier, kept, len, &lst.got);
}

static const urdos_toolkit_application locator = { 0x70u, NULL, 0u, 0u, NULL, locator_outcome, NULL, NULL, NULL, NULL, NULL };
static const urdos_toolkit_application *const with_locator[] = { &locator, NULL };

static void test_hpsim_locate(void)
{
    const urdos_toolkit_application *const *apps = urdos_toolkit_applications;
    char profile[200];
    char tr[200];

    hpsim_fresh(HP_PIN_DISABLED);
    urdos_toolkit_applications = with_locator;
    CHECK_EQ_U(run_profile(TEST_MAXIMAL_PROFILE), 0x9000);
    /* Before the initialisation ends: refused. */
    CHECK(!urdos_hpsim_locate(&card, 0x70u, 0x12u));
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " HPSIM), 0x9000);
    CHECK(!urdos_hpsim_locate(&card, 0x70u, 0x12u));
    CHECK_EQ_U(run_hex("80 F2 01 0C"), 0x9000);
    /* Not a qualifier of the clause, nor an application of the build. */
    CHECK(!urdos_hpsim_locate(&card, 0x70u, 0x00u));
    CHECK(!urdos_hpsim_locate(&card, 0x70u, 0x16u));
    CHECK(!urdos_hpsim_locate(&card, 0x71u, 0x12u));
    /* '12': PROVIDE LOCAL INFORMATION to the terminal. */
    CHECK(urdos_hpsim_locate(&card, 0x70u, 0x12u));
    CHECK_EQ_U(card.proactive.type, 0x26u);
    CHECK_EQ_U(card.proactive.qualifier, 0x12u);
    CHECK(!urdos_hpsim_locate(&card, 0x70u, 0x13u));
    /* The round trip: FETCH, the TERMINAL RESPONSE with two addresses (RFC 5737, RFC 3849), the applet's outcome read. */
    memset(&lst, 0, sizeof(lst));
    CHECK_EQ_U(run_hex("80 F2 00 0C"), 0x910B);
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    CHECK(out_len == 13u && out[0] == 0xD0u && out[5] == 0x26u && out[6] == 0x12u);
    (void)snprintf(tr, sizeof(tr), "80 14 00 00 26 81 03 %02X 26 12 82 02 82 81 83 01 00 3E 05 21 C0000201 3E 11 57 20010DB8000000000000000000000001",
                   out[4]);
    CHECK_EQ_U(run_hex(tr), 0x9000);
    CHECK(lst.outcomes == 1u && lst.read == URDOS_HPSIM_LOCATION_READ && lst.got.address_count == 2u &&
          lst.got.address_type[1] == 0x57u && lst.got.address[0][3] == 0x01u);
    /* '13' with a profile that offers '13' and not '12'. */
    hpsim_fresh(HP_PIN_DISABLED);
    test_profile_with(profile, sizeof(profile), 32u, 0x02u, 0x00u);
    CHECK_EQ_U(run_profile(profile), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " HPSIM), 0x9000);
    CHECK_EQ_U(run_hex("80 F2 01 0C"), 0x9000);
    CHECK(!urdos_hpsim_locate(&card, 0x70u, 0x12u));
    CHECK(urdos_hpsim_locate(&card, 0x70u, 0x13u));
    CHECK_EQ_U(card.proactive.qualifier, 0x13u);
    hpsim_fresh(HP_PIN_DISABLED);
    test_profile_with(profile, sizeof(profile), 32u, 0x04u, 0x00u);
    CHECK_EQ_U(run_profile(profile), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " HPSIM), 0x9000);
    CHECK_EQ_U(run_hex("80 F2 01 0C"), 0x9000);
    CHECK(!urdos_hpsim_locate(&card, 0x70u, 0x13u));
    /* STATUS P1 '02', the termination: the initialisation is no longer there. */
    CHECK_EQ_U(run_hex("80 F2 02 0C"), 0x9000);
    CHECK(!urdos_hpsim_locate(&card, 0x70u, 0x12u));
    urdos_toolkit_applications = apps;
}

static urdos_hpsim_location_result read_hex(uint8_t qualifier, const char *hex, urdos_hpsim_location *got)
{
    uint8_t objects[256];
    static uint8_t kept[256];
    size_t n = hex_bytes(hex, objects, sizeof(objects));

    memcpy(kept, objects, n);
    return urdos_hpsim_location_read(qualifier, kept, (uint16_t)n, got);
}

static void test_hpsim_location_read(void)
{
    urdos_hpsim_location l;
    char nine[200];
    size_t i;

    /* '12': IPv4 192.0.2.1 and IPv6 2001:db8::1 (RFC 5737, RFC 3849). */
    CHECK_EQ_U(read_hex(0x12u, "3E 05 21 C0000201 3E 11 57 20010DB8000000000000000000000001", &l), URDOS_HPSIM_LOCATION_READ);
    CHECK(l.address_count == 2u && l.address_type[0] == 0x21u && l.address_len[0] == 4u && l.address[0][0] == 0xC0u &&
          l.address_type[1] == 0x57u && l.address_len[1] == 16u && l.address[1][15] == 0x01u);
    /* With the comprehension flag, and other objects passed over. */
    CHECK_EQ_U(read_hex(0x12u, "BE 05 21 C0000201 13 00", &l), URDOS_HPSIM_LOCATION_READ);
    CHECK_EQ_U(l.address_count, 1u);
    CHECK_EQ_U(read_hex(0x12u, "", &l), URDOS_HPSIM_LOCATION_NONE);
    CHECK_EQ_U(read_hex(0x12u, "3E", &l), URDOS_HPSIM_LOCATION_MALFORMED);
    CHECK_EQ_U(read_hex(0x12u, "3E 05 21 C000", &l), URDOS_HPSIM_LOCATION_MALFORMED);
    CHECK_EQ_U(read_hex(0x12u, "3E 7F 21 C0000201", &l), URDOS_HPSIM_LOCATION_MALFORMED);
    CHECK_EQ_U(read_hex(0x12u, "3E 00", &l), URDOS_HPSIM_LOCATION_MALFORMED);
    CHECK_EQ_U(read_hex(0x12u, "3E 04 21 C00002", &l), URDOS_HPSIM_LOCATION_MALFORMED);
    CHECK_EQ_U(read_hex(0x12u, "3E 05 57 C0000201", &l), URDOS_HPSIM_LOCATION_MALFORMED);
    CHECK_EQ_U(read_hex(0x12u, "3E 05 22 C0000201", &l), URDOS_HPSIM_LOCATION_MALFORMED);
    nine[0] = '\0';
    for (i = 0u; i < URDOS_HPSIM_ADDRESSES_MAX + 1u; i++) {
        strcat(nine, "3E0521C0000201");
    }
    CHECK_EQ_U(read_hex(0x12u, nine, &l), URDOS_HPSIM_LOCATION_TOO_MANY);
    /* '13': two technologies, the second with no location; one location (cut by the APDU's size); three for two. */
    CHECK_EQ_U(read_hex(0x13u, "3F 02 03 08 13 07 00F110 0001 0002 13 00", &l), URDOS_HPSIM_LOCATION_READ);
    CHECK(l.technology_count == 2u && l.technologies[1] == 0x08u && l.cell_count == 2u && l.cell_len[0] == 7u && l.cell_len[1] == 0u);
    CHECK_EQ_U(read_hex(0x13u, "3F 02 03 08 13 07 00F110 0001 0002", &l), URDOS_HPSIM_LOCATION_READ);
    CHECK_EQ_U(l.cell_count, 1u);
    CHECK_EQ_U(read_hex(0x13u, "3F 02 03 08 13 00 13 00 13 00", &l), URDOS_HPSIM_LOCATION_TOO_MANY);
    CHECK_EQ_U(read_hex(0x13u, "13 00 3F 01 03", &l), URDOS_HPSIM_LOCATION_MALFORMED);
    CHECK_EQ_U(read_hex(0x13u, "3F 01 03 3F 01 08", &l), URDOS_HPSIM_LOCATION_MALFORMED);
    CHECK_EQ_U(read_hex(0x13u, "3F 00", &l), URDOS_HPSIM_LOCATION_MALFORMED);
    CHECK_EQ_U(read_hex(0x13u, "3E 05 21 C0000201", &l), URDOS_HPSIM_LOCATION_NONE);
    CHECK_EQ_U(read_hex(0x13u, "3F", &l), URDOS_HPSIM_LOCATION_MALFORMED);
    CHECK_EQ_U(read_hex(0x13u, "3F 03 03 08", &l), URDOS_HPSIM_LOCATION_MALFORMED);
    CHECK_EQ_U(read_hex(0x00u, "3F 01 03", &l), URDOS_HPSIM_LOCATION_MALFORMED);
}

/*
 * The register of toolkit owners and native timers. Every C toolkit application of the core has an owner of its
 * own, '00' (the runtime's) and '80' to '8F' (the applets' entries) taken by none, and no timer of TIMER
 * MANAGEMENT two applications own; the E4E's REFRESH goes out under an owner of its own as well. A build that
 * lists the HPSIM beside the SCP81 application, the IPAe or any other then never mixes their commands or timers.
 */
static void test_hpsim_register(void)
{
    static const urdos_toolkit_application *const apps[] = {
        &urdos_hpsim_application, &urdos_ipae_application, &urdos_scp81_application, &urdos_ui_application,
        &urdos_scws_application, &urdos_ecat_application, &urdos_usat_pairing_application, &urdos_bip_agent_application,
    };
    const size_t n = sizeof(apps) / sizeof(apps[0]);
    uint8_t timers = 0u;
    size_t i;
    size_t j;

    CHECK_EQ_U(urdos_hpsim_application.id, URDOS_HPSIM_OWNER);
    CHECK_EQ_U(urdos_hpsim_application.timers, 1u << (URDOS_HPSIM_TIMER - 1u));
    for (i = 0u; i < n; i++) {
        CHECK(apps[i]->id != 0x00u && !URDOS_TK_OWNER_IS_ENTRY(apps[i]->id) && apps[i]->id != URDOS_E4E_OWNER);
        CHECK_EQ_U(timers & apps[i]->timers, 0u);
        timers = (uint8_t)(timers | apps[i]->timers);
        for (j = i + 1u; j < n; j++) {
            CHECK(apps[i]->id != apps[j]->id);
        }
    }
    CHECK(URDOS_E4E_OWNER != 0x00u && !URDOS_TK_OWNER_IS_ENTRY(URDOS_E4E_OWNER));
    printf("hpsim: owner '48' and timer '06' are the HPSIM's alone among the core's %u toolkit applications\n", (unsigned)n);
}

void test_hpsim(void); /* tests/test_main.c */

void test_hpsim(void)
{
    test_hpsim_register();
    test_hpsim_tables();
    test_hpsim_files();
    test_hpsim_last();
    test_hpsim_authenticate();
    test_hpsim_odd();
    test_hpsim_test_config();
    test_hpsim_poll();
    test_hpsim_locate();
    test_hpsim_location_read();
}
