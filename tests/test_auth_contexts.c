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
 * UrdOS tests: the authentication contexts of AUTHENTICATE (TS 31.102 v19.5 Tables 7.1.2-1 and 7.1.2-2, TS
 * 31.103 v19 clause 7.1.2), GBA_U (TS 33.220 v19.1 clause 5 and Annex G against tests/gba_reference.py), the odd
 * instruction's chaining (TS 102 221 v18.4 clause 11.1.16, Table 11.18a, Annex M), and the SUCI 5G NSWO context
 * of GET IDENTITY with the NID (TS 31.102 v19.5 clauses 7.5.1.2 and 7.5.2.2, TS 23.003 v19.7 clause 28.7.12).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "naa_image.h"
#include "support.h"
#include "urdos/aka.h"
#include "urdos/gba.h"
#include "urdos/suci.h"

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"

typedef struct {
    const char *app, *rand, *autn, *plain_autn, *res, *ck, *ik, *naf_id, *impi, *ks_ext, *ks_int;
} gba_vector;

static const gba_vector VECTORS[] = {
#include "data/gba_custom.inc"
};

static urdos_features features;

static unsigned with_response(const char *hex)
{
    unsigned sw = run_hex(hex);

    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

static void start(uint16_t functions, unsigned options)
{
    naa_spec_default();
    naa_spec.options = options;
    features = naa_features(functions);
    naa_fresh(&features);
}

static void select_app(bool isim)
{
    CHECK_EQ_U(run_hex(isim ? "00 A4 04 0C 0C " ISIM : "00 A4 04 0C 0C " USIM), 0x9000);
}

static size_t bytes_of(const char *hex, uint8_t *bytes, size_t cap)
{
    return hex_bytes(hex, bytes, cap);
}

/* ---- the context table: this file's own transcription of the four tables, whole ---- */
static void test_context_table(void)
{
    static const struct {
        bool isim, odd;
        uint8_t code;
        urdos_auth_context context;
        uint16_t function;
    } rows[] = {
        /* TS 31.102 v19.5 Table 7.1.2-1: 000 GSM, 001 3G/EPS/5G, 010 VGCS/VBS, 100 GBA. */
        { false, false, 0u, URDOS_AUTH_USIM_GSM, 0u },
        { false, false, 1u, URDOS_AUTH_USIM_THREE_G, 0u },
        { false, false, 2u, URDOS_AUTH_USIM_VGCS_VBS, URDOS_FUNCTION_AKA_VGCS },
        { false, false, 4u, URDOS_AUTH_USIM_GBA, URDOS_FUNCTION_AKA_GBA },
        /* Table 7.1.2-2: 101 MBMS, 110 Local Key Establishment. */
        { false, true, 5u, URDOS_AUTH_USIM_MBMS, URDOS_FUNCTION_AKA_MBMS },
        { false, true, 6u, URDOS_AUTH_USIM_LKE, URDOS_FUNCTION_AKA_LKE },
        /* TS 31.103 v19 clause 7.1.2: 000 Reserved, 001 IMS AKA, 010 HTTP Digest, 100 GBA; Table 1: 110 LKE. */
        { true, false, 1u, URDOS_AUTH_ISIM_IMS_AKA, 0u },
        { true, false, 2u, URDOS_AUTH_ISIM_HTTP_DIGEST, URDOS_FUNCTION_AKA_HTTP },
        { true, false, 4u, URDOS_AUTH_ISIM_GBA, URDOS_FUNCTION_AKA_GBA },
        { true, true, 6u, URDOS_AUTH_ISIM_LKE, URDOS_FUNCTION_AKA_LKE },
    };
    unsigned found = 0u;

    CHECK_EQ_U(URDOS_AUTH_CONTEXT_COUNT, sizeof(rows) / sizeof(rows[0]));
    for (unsigned app = 0u; app < 2u; app++) {
        for (unsigned odd = 0u; odd < 2u; odd++) {
            for (unsigned p2 = 0u; p2 < 256u; p2++) {
                urdos_auth_context want = URDOS_AUTH_CONTEXT_COUNT;

                for (unsigned i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
                    /* "'1-------' Specific reference data", b7 to b4 '0000'. */
                    if (rows[i].isim == (app == 1u) && rows[i].odd == (odd == 1u) && (p2 & 0xF8u) == 0x80u && rows[i].code == (p2 & 0x07u)) {
                        want = rows[i].context;
                    }
                }
                CHECK_EQ_U(urdos_auth_context_of(app == 1u, odd == 1u, (uint8_t)p2), want);
                found += (want != URDOS_AUTH_CONTEXT_COUNT);
            }
        }
    }
    CHECK_EQ_U(found, 10u);
    for (unsigned i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        const urdos_auth_context_row *row = &urdos_auth_context_rows[rows[i].context];

        CHECK(row->isim == rows[i].isim && row->odd == rows[i].odd && row->code == rows[i].code && row->function == rows[i].function);
    }
}

/* ---- the key derivation function and the MAC modification on their own ---- */
static void test_gba_functions(void)
{
    uint8_t ks[32];
    uint8_t rand[16];
    uint8_t naf[255];
    uint8_t impi[255];
    uint8_t derived[32];
    uint8_t want[32];

    for (size_t v = 0u; v < sizeof(VECTORS) / sizeof(VECTORS[0]); v++) {
        size_t naf_len = bytes_of(VECTORS[v].naf_id, naf, sizeof(naf));
        size_t impi_len = bytes_of(VECTORS[v].impi, impi, sizeof(impi));

        CHECK_EQ_U(bytes_of(VECTORS[v].ck, ks, 16u), 16u);
        CHECK_EQ_U(bytes_of(VECTORS[v].ik, &ks[16], 16u), 16u);
        CHECK_EQ_U(bytes_of(VECTORS[v].rand, rand, sizeof(rand)), 16u);
        CHECK(urdos_gba_kdf(ks, false, rand, impi, impi_len, naf, naf_len, derived));
        CHECK_EQ_U(bytes_of(VECTORS[v].ks_ext, want, sizeof(want)), 32u);
        CHECK(memcmp(derived, want, 32u) == 0);
        CHECK(urdos_gba_kdf(ks, true, rand, impi, impi_len, naf, naf_len, derived));
        CHECK_EQ_U(bytes_of(VECTORS[v].ks_int, want, sizeof(want)), 32u);
        CHECK(memcmp(derived, want, 32u) == 0);
        {
            uint8_t autn[16];
            uint8_t plain[16];
            uint8_t mac[8];

            CHECK_EQ_U(bytes_of(VECTORS[v].autn, autn, sizeof(autn)), 16u);
            CHECK_EQ_U(bytes_of(VECTORS[v].plain_autn, plain, sizeof(plain)), 16u);
            CHECK(urdos_gba_mac(&ks[16], &autn[8], mac));
            CHECK(memcmp(mac, &plain[8], 8u) == 0);
        }
    }
    /* Empty parameters are octet strings of length 0 (Annex B.1); a parameter past the one octet of the command is refused. */
    CHECK(urdos_gba_kdf(ks, false, rand, impi, 0u, naf, 0u, derived));
    CHECK(!urdos_gba_kdf(ks, false, rand, impi, 256u, naf, 1u, derived));
    CHECK(!urdos_gba_kdf(ks, false, rand, impi, 1u, naf, 256u, derived));
    /* ISO/IEC 8825-1 lengths of one or two octets, nothing else. */
    {
        size_t len = 0u;

        CHECK_EQ_U(urdos_gba_tlv_length((const uint8_t[]){ 0x7F }, 1u, &len), 1u);
        CHECK_EQ_U(len, 0x7Fu);
        CHECK_EQ_U(urdos_gba_tlv_length((const uint8_t[]){ 0x81, 0x80 }, 2u, &len), 2u);
        CHECK_EQ_U(len, 0x80u);
        CHECK_EQ_U(urdos_gba_tlv_length((const uint8_t[]){ 0x81, 0x7F }, 2u, &len), 0u);
        CHECK_EQ_U(urdos_gba_tlv_length((const uint8_t[]){ 0x81 }, 1u, &len), 0u);
        CHECK_EQ_U(urdos_gba_tlv_length((const uint8_t[]){ 0x82, 0x01, 0x00 }, 3u, &len), 0u);
        CHECK_EQ_U(urdos_gba_tlv_length((const uint8_t[]){ 0x00 }, 0u, &len), 0u);
    }
}

/* The bootstrapping of a vector on a fresh card, and what it leaves. */
static void bootstrap(const gba_vector *v)
{
    char apdu[256];
    char want[128];
    bool isim = v->app[0] == 'I';
    uint8_t gbabp[50];
    uint8_t rand[16];
    uint8_t ks[32];
    urdos_object object;

    select_app(isim);
    /* The token as the BSF sends it (AUTN* with MAC*): accepted, RES with its last bit flipped. */
    (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 23 DD 10 %s 10 %s", v->rand, v->autn);
    CHECK_EQ_U(with_response(apdu), 0x9000);
    (void)snprintf(want, sizeof(want), "DB 08 %s", v->res);
    CHECK(data_is(want));
    /* EF GBABP: '10', RAND, the lengths of B-TID and key lifetime 0, 'FF' after (TS 31.102 v19.5 clause 4.2.79). */
    CHECK(urdos_fs_read(&ref_fs, isim ? naa_tree.isim_gbabp : naa_tree.gbabp, 0u, gbabp, 19u + 3u));
    CHECK_EQ_U(bytes_of(v->rand, rand, sizeof(rand)), 16u);
    CHECK(gbabp[0] == 0x10u && memcmp(&gbabp[1], rand, 16u) == 0 && gbabp[17] == 0u && gbabp[18] == 0u && gbabp[19] == 0xFFu && gbabp[21] == 0xFFu);
    /* Ks = CK || IK, kept in the application's object with RAND. */
    object = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_GBA, isim ? naa_tree.isim : naa_tree.usim);
    CHECK(object != URDOS_OBJECT_NONE);
    {
        uint8_t head[URDOS_GBA_AT_ORDER];
        uint8_t ck[16];
        uint8_t ik[16];

        CHECK(urdos_fs_object_read(&ref_fs, object, head, sizeof(head)));
        CHECK_EQ_U(bytes_of(v->ck, ck, 16u), 16u);
        CHECK_EQ_U(bytes_of(v->ik, ik, 16u), 16u);
        memcpy(ks, ck, 16u);
        memcpy(&ks[16], ik, 16u);
        CHECK(head[0] == URDOS_GBA_KS_VALID && memcmp(&head[URDOS_GBA_AT_KS], ks, 32u) == 0 && memcmp(&head[URDOS_GBA_AT_RAND], rand, 16u) == 0);
    }
}

/* The ME writes the B-TID and the key lifetime into EF GBABP after the bootstrapping (TS 33.220 v19.1 Annex G.1). */
static void write_b_tid(bool isim, const char *after_rand_hex)
{
    uint8_t bytes[32];
    size_t n = hex_bytes(after_rand_hex, bytes, sizeof(bytes));

    CHECK(urdos_fs_write(&ref_fs, isim ? naa_tree.isim_gbabp : naa_tree.gbabp, 17u, bytes, n));
}

static unsigned naf_derive(bool isim, const char *naf_hex, const char *impi_hex)
{
    char apdu[700];
    size_t naf_len = strlen(naf_hex) / 2u;
    size_t impi_len = (impi_hex != NULL) ? strlen(impi_hex) / 2u : 0u;

    if (isim) {
        (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 %02X DE %02X %s", (unsigned)(2u + naf_len), (unsigned)naf_len, naf_hex);
    } else {
        (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 %02X DE %02X %s %02X %s", (unsigned)(3u + naf_len + impi_len), (unsigned)naf_len, naf_hex,
                       (unsigned)impi_len, impi_hex);
    }
    return with_response(apdu);
}

/* The vectors of tests/gba_reference.py: bootstrapping, the ME's B-TID, NAF derivation, EF GBANL and the kept Ks_int_NAF. */
static void test_gba_vectors(void)
{
    char want[200];

    for (size_t i = 0u; i < sizeof(VECTORS) / sizeof(VECTORS[0]); i++) {
        const gba_vector *v = &VECTORS[i];
        bool isim = v->app[0] == 'I';
        uint8_t record[64];
        uint8_t naf[64];
        size_t naf_len = bytes_of(v->naf_id, naf, sizeof(naf));
        urdos_object object;

        start(URDOS_FUNCTIONS_BUILT, NAA_IMAGE_GBA);
        bootstrap(v);
        /* B-TID "b@t" (3 octets) and a key lifetime of 2: '03 62 40 74 02 00 01'. */
        write_b_tid(isim, "03624074020001");
        CHECK_EQ_U(naf_derive(isim, v->naf_id, isim ? NULL : v->impi), 0x9000);
        (void)snprintf(want, sizeof(want), "DB 20 %s", v->ks_ext);
        CHECK(data_is(want));
        /* EF GBANL record 1: '80' NAF_ID '81' B-TID, 'FF' after. */
        CHECK(urdos_fs_read_record(&ref_fs, isim ? naa_tree.isim_gbanl : naa_tree.gbanl, 1u, record));
        CHECK(record[0] == 0x80u && record[1] == naf_len && memcmp(&record[2], naf, naf_len) == 0);
        CHECK(record[2u + naf_len] == 0x81u && record[3u + naf_len] == 3u && memcmp(&record[4u + naf_len], "b@t", 3u) == 0);
        CHECK(record[7u + naf_len] == 0xFFu && record[63] == 0xFFu);
        /* Ks_int_NAF in the first slot, and the order with record 1 first. */
        object = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_GBA, isim ? naa_tree.isim : naa_tree.usim);
        {
            uint8_t all[URDOS_GBA_OBJECT_SIZE];
            uint8_t ks_int[32];

            CHECK(urdos_fs_object_read(&ref_fs, object, all, sizeof(all)));
            CHECK_EQ_U(bytes_of(v->ks_int, ks_int, sizeof(ks_int)), 32u);
            CHECK(all[URDOS_GBA_AT_ORDER] == 1u && all[URDOS_GBA_AT_SLOTS] == 1u && memcmp(&all[URDOS_GBA_AT_SLOTS + 1u], ks_int, 32u) == 0);
        }
        /* The same token again: its sequence number is used, a synchronisation failure ('DC' and AUTS). */
        {
            char apdu[160];

            (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 23 DD 10 %s 10 %s", v->rand, v->autn);
            CHECK_EQ_U(with_response(apdu), 0x9000);
            CHECK(out_len == 2u + 16u && out[0] == 0xDCu && out[1] == 0x0Eu);
        }
        /* The token without the MAC modification is no GBA token: '98 62', and Ks stays. */
        {
            char apdu[160];

            (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 23 DD 10 %s 10 %s", v->rand, v->plain_autn);
            CHECK_EQ_U(with_response(apdu), 0x9862);
        }
    }
}

/* Every refusal of the GBA context, each reaching its own check. */
static void test_gba_refusals(void)
{
    const gba_vector *v = &VECTORS[0];
    const gba_vector *iv = &VECTORS[3];
    char apdu[200];
    char long_naf[2u * 200u + 1u];

    (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 23 DD 10 %s 10 %s", v->rand, v->autn);
    /* The build without GBA: '98 64' ("security context not supported"), the services as they are. */
    start((uint16_t)(URDOS_FUNCTIONS_BUILT & ~URDOS_FUNCTION_AKA_GBA), NAA_IMAGE_GBA);
    select_app(false);
    CHECK_EQ_U(run_hex(apdu), 0x9864);
    /* Service 68 not available: '98 64'. */
    start(URDOS_FUNCTIONS_BUILT, NAA_IMAGE_GBA);
    CHECK(urdos_fs_write(&ref_fs, naa_tree.ust, 8u, (const uint8_t[]){ 0x00 }, 1u));
    select_app(false);
    CHECK_EQ_U(run_hex(apdu), 0x9864);
    /* Nor service 2 of the ISIM. */
    CHECK(urdos_fs_write(&ref_fs, naa_tree.ist, 0u, (const uint8_t[]){ 0x00 }, 1u));
    select_app(true);
    (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 23 DD 10 %s 10 %s", iv->rand, iv->autn);
    CHECK_EQ_U(run_hex(apdu), 0x9864);

    /* NAF derivation before any bootstrapping: "If no key material is available ... '6985'". */
    start(URDOS_FUNCTIONS_BUILT, NAA_IMAGE_GBA);
    select_app(false);
    CHECK_EQ_U(naf_derive(false, v->naf_id, v->impi), 0x6985);
    select_app(true);
    CHECK_EQ_U(naf_derive(true, iv->naf_id, NULL), 0x6985);

    /* The data: the tag of a mode, then the lengths of its fields, and nothing else ('67 00'). */
    select_app(false);
    CHECK_EQ_U(run_hex("00 88 00 84 01 DD"), 0x6700);
    CHECK_EQ_U(run_hex("00 88 00 84 01 DE"), 0x6700);
    CHECK_EQ_U(run_hex("00 88 00 84 01 DB"), 0x6700);
    (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 23 DC 10 %s 10 %s", v->rand, v->autn);
    CHECK_EQ_U(run_hex(apdu), 0x6700);
    (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 23 DD 0F %s 10 %s", v->rand, v->autn);
    CHECK_EQ_U(run_hex(apdu), 0x6700);
    (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 23 DD 10 %s 11 %s", v->rand, v->autn);
    CHECK_EQ_U(run_hex(apdu), 0x6700);
    (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 24 DD 10 %s 10 %s 00", v->rand, v->autn);
    CHECK_EQ_U(run_hex(apdu), 0x6700);
    (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 22 10 %s 10 %s", v->rand, v->autn); /* the 3G context's data */
    CHECK_EQ_U(run_hex(apdu), 0x6700);
    CHECK_EQ_U(run_hex("00 88 00 84 04 DE 01 41 02"), 0x6700);       /* the IMPI's length beyond the data */
    CHECK_EQ_U(run_hex("00 88 00 84 05 DE 01 41 00 00"), 0x6700);    /* an empty IMPI, and an octet after */
    CHECK_EQ_U(run_hex("00 88 00 84 04 DE 01 41 00"), 0x6700);       /* an empty IMPI */
    CHECK_EQ_U(run_hex("00 88 00 84 04 DE 00 01 41"), 0x6700);       /* an empty NAF_ID */
    CHECK_EQ_U(run_hex("00 88 00 84 06 DE 01 41 01 42 43"), 0x6700); /* an octet after the IMPI */
    select_app(true);
    CHECK_EQ_U(run_hex("00 88 00 84 04 DE 01 41 42"), 0x6700);       /* the ISIM takes no IMPI */
    CHECK_EQ_U(run_hex("00 88 00 84 02 DE 00"), 0x6700);

    /* EF GBABP missing (service 68: "this file shall be present"): '6A 88', before the run, the SQN not used. */
    start(URDOS_FUNCTIONS_BUILT, 0u);
    select_app(false);
    (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 23 DD 10 %s 10 %s", v->rand, v->autn);
    CHECK_EQ_U(run_hex(apdu), 0x6A88);
    CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_GBA, naa_tree.usim) == URDOS_OBJECT_NONE);

    /* No object left for the keys: '98 66' for a USIM ("no memory space available"), '6F 00' for an ISIM. */
    start(URDOS_FUNCTIONS_BUILT, NAA_IMAGE_GBA | NAA_IMAGE_NO_ROOM);
    select_app(false);
    CHECK_EQ_U(run_hex(apdu), 0x9866);
    select_app(true);
    (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 23 DD 10 %s 10 %s", iv->rand, iv->autn);
    CHECK_EQ_U(run_hex(apdu), 0x6F00);

    /* A NAF_ID too long for a record of EF GBANL (64 octets): '98 66', nothing written. */
    start(URDOS_FUNCTIONS_BUILT, NAA_IMAGE_GBA);
    bootstrap(v);
    memset(long_naf, '4', sizeof(long_naf) - 1u);
    long_naf[sizeof(long_naf) - 1u] = '\0';
    CHECK_EQ_U(naf_derive(false, long_naf, v->impi), 0x9866);
    {
        uint8_t record[64];

        CHECK(urdos_fs_read_record(&ref_fs, naa_tree.gbanl, 1u, record) && record[0] == 0xFFu);
    }
    /* EF GBANL missing: '6A 88'. */
    start(URDOS_FUNCTIONS_BUILT, NAA_IMAGE_GBA);
    bootstrap(v);
    CHECK(urdos_fs_delete(&ref_fs, naa_tree.gbanl) == URDOS_FS_OK);
    CHECK_EQ_U(naf_derive(false, v->naf_id, v->impi), 0x6A88);
    /* The ISIM's EF IMPI that is no NAI TLV: '6A 88'. */
    start(URDOS_FUNCTIONS_BUILT, NAA_IMAGE_GBA);
    bootstrap(iv);
    CHECK(urdos_fs_write(&ref_fs, naa_tree.impi, 0u, (const uint8_t[]){ 0x81 }, 1u));
    CHECK_EQ_U(naf_derive(true, iv->naf_id, NULL), 0x6A88);
    CHECK(urdos_fs_write(&ref_fs, naa_tree.impi, 0u, (const uint8_t[]){ 0x80, 0x7F }, 2u));
    CHECK_EQ_U(naf_derive(true, iv->naf_id, NULL), 0x6A88);
    /* And the PIN: the application's, as for every context. */
}

/* EF GBANL's records: the one with the NAF_ID, an empty one, then the last of the order (TS 31.102 v19.5 clause 7.1.1.5). */
static void test_gba_records(void)
{
    static const char *const NAFS[] = { "41", "42", "43", "44", "45" };
    const gba_vector *v = &VECTORS[0];
    uint8_t record[64];
    uint8_t all[URDOS_GBA_OBJECT_SIZE];
    urdos_object object;

    start(URDOS_FUNCTIONS_BUILT, NAA_IMAGE_GBA);
    bootstrap(v);
    for (unsigned i = 0u; i < 3u; i++) {
        CHECK_EQ_U(naf_derive(false, NAFS[i], "55"), 0x9000);
    }
    object = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_GBA, naa_tree.usim);
    CHECK(urdos_fs_object_read(&ref_fs, object, all, sizeof(all)));
    CHECK(all[URDOS_GBA_AT_ORDER] == 3u && all[URDOS_GBA_AT_ORDER + 1u] == 2u && all[URDOS_GBA_AT_ORDER + 2u] == 1u);
    /* 'B' again: its record is updated and goes first; then 'D' takes the last of the order, record 1 ('A'). */
    CHECK_EQ_U(naf_derive(false, NAFS[1], "55"), 0x9000);
    CHECK_EQ_U(naf_derive(false, NAFS[3], "55"), 0x9000);
    CHECK(urdos_fs_read_record(&ref_fs, naa_tree.gbanl, 1u, record) && record[0] == 0x80u && record[1] == 1u && record[2] == 0x44u);
    CHECK(urdos_fs_object_read(&ref_fs, object, all, sizeof(all)));
    CHECK(all[URDOS_GBA_AT_ORDER] == 1u && all[URDOS_GBA_AT_ORDER + 1u] == 2u && all[URDOS_GBA_AT_ORDER + 2u] == 3u);
    /* 'E' overwrites 'C' (record 3), now the oldest. */
    CHECK_EQ_U(naf_derive(false, NAFS[4], "55"), 0x9000);
    CHECK(urdos_fs_read_record(&ref_fs, naa_tree.gbanl, 3u, record) && record[2] == 0x45u);
    CHECK(urdos_fs_read_record(&ref_fs, naa_tree.gbanl, 2u, record) && record[2] == 0x42u);
    /* A record the administrator wrote, with no key the card derived, goes before any of the order. */
    start(URDOS_FUNCTIONS_BUILT, NAA_IMAGE_GBA);
    bootstrap(v);
    memset(record, 0xFF, sizeof(record));
    memcpy(record, (const uint8_t[]){ 0x80, 0x01, 0x5A, 0x81, 0x00 }, 5u);
    CHECK(urdos_fs_write_record(&ref_fs, naa_tree.gbanl, 2u, record));
    CHECK_EQ_U(naf_derive(false, NAFS[0], "55"), 0x9000); /* record 1, empty */
    CHECK_EQ_U(naf_derive(false, NAFS[1], "55"), 0x9000); /* record 3, empty */
    CHECK_EQ_U(naf_derive(false, NAFS[2], "55"), 0x9000); /* record 2, the administrator's */
    CHECK(urdos_fs_read_record(&ref_fs, naa_tree.gbanl, 2u, record) && record[2] == 0x43u);
    CHECK(urdos_fs_read_record(&ref_fs, naa_tree.gbanl, 3u, record) && record[2] == 0x42u);
    /* A NAF_ID of 128 octets and more takes the two-octet length ('81' 'xx'). */
    naa_spec_default();
    naa_spec.gbanl_record_len = 200u;
    features = naa_features(URDOS_FUNCTIONS_BUILT);
    naa_fresh(&features);
    bootstrap(v);
    {
        char naf[2u * 130u + 1u];
        uint8_t wide[200];

        memset(naf, '4', sizeof(naf) - 1u);
        naf[sizeof(naf) - 1u] = '\0';
        CHECK_EQ_U(naf_derive(false, naf, "55"), 0x9000);
        CHECK(urdos_fs_read_record(&ref_fs, naa_tree.gbanl, 1u, wide) && wide[0] == 0x80u && wide[1] == 0x81u && wide[2] == 130u &&
              wide[3] == 0x44u && wide[3u + 130u] == 0x81u && wide[4u + 130u] == 0u);
    }
    /* A new bootstrapping keeps the Ks_int_NAF keys ("not affected by this bootstrapping operation"). */
    start(URDOS_FUNCTIONS_BUILT, NAA_IMAGE_GBA);
    bootstrap(v);
    CHECK_EQ_U(naf_derive(false, NAFS[0], "55"), 0x9000);
    object = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_GBA, naa_tree.usim);
    CHECK(urdos_fs_object_read(&ref_fs, object, all, sizeof(all)));
    {
        uint8_t slot[URDOS_GBA_SLOT_LEN];
        char apdu[160];

        memcpy(slot, &all[URDOS_GBA_AT_SLOTS], sizeof(slot));
        (void)snprintf(apdu, sizeof(apdu), "00 88 00 84 23 DD 10 %s 10 %s", VECTORS[1].rand, VECTORS[1].autn);
        CHECK_EQ_U(with_response(apdu), 0x9000);
        CHECK(urdos_fs_object_read(&ref_fs, object, all, sizeof(all)));
        CHECK(memcmp(slot, &all[URDOS_GBA_AT_SLOTS], sizeof(slot)) == 0);
    }
}

/* ---- the odd instruction's chain on its own (urdos_auth_chain_*): Annex M's two examples and the refusals ---- */
static void test_chain_module(void)
{
    static urdos_auth_chain chain;
    uint8_t block[255];
    const uint8_t *value;
    uint16_t len;
    uint16_t at;

    urdos_auth_chain_clear(&chain);
    /* Table M.1: 200 octets in one block, '53 81 C8'. */
    block[0] = 0x53u;
    block[1] = 0x81u;
    block[2] = 0xC8u;
    memset(&block[3], 0xA5, 200u);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_FIRST_DATA, 0u, 7u, 0x85u, 0x53u, block, 203u), URDOS_AUTH_CHAIN_WHOLE);
    CHECK(urdos_auth_chain_value(&chain, &value, &len) && len == 200u && value[0] == 0xA5u);
    /* Table M.2: 700 octets ('53 82 02 BC') in blocks of 255, 255 and 194. */
    block[1] = 0x82u;
    block[2] = 0x02u;
    block[3] = 0xBCu;
    memset(&block[4], 0x11, 251u);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_FIRST_DATA, 0u, 7u, 0x85u, 0x53u, block, 255u), URDOS_AUTH_CHAIN_MORE);
    CHECK(!urdos_auth_chain_value(&chain, &value, &len));
    memset(block, 0x22, 255u);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 7u, 0x85u, 0x53u, block, 255u), URDOS_AUTH_CHAIN_MORE);
    /* The block retransmitted replaces itself. */
    memset(block, 0x33, 255u);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_AGAIN_DATA, 0u, 7u, 0x85u, 0x53u, block, 255u), URDOS_AUTH_CHAIN_MORE);
    /* Another channel, application or P2 is not this chain's. */
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 1u, 7u, 0x85u, 0x53u, block, 194u), URDOS_AUTH_CHAIN_REFUSED);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 8u, 0x85u, 0x53u, block, 194u), URDOS_AUTH_CHAIN_REFUSED);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 7u, 0x86u, 0x53u, block, 194u), URDOS_AUTH_CHAIN_REFUSED);
    memset(block, 0x44, 194u);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 7u, 0x85u, 0x53u, block, 194u), URDOS_AUTH_CHAIN_WHOLE);
    CHECK(urdos_auth_chain_value(&chain, &value, &len) && len == 700u && value[0] == 0x11u && value[251] == 0x33u && value[699] == 0x44u);
    /* After the whole object a next block has no place: refused. */
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 7u, 0x85u, 0x53u, block, 1u), URDOS_AUTH_CHAIN_REFUSED);
    /* The response of Table M.2: 600 octets ('53 82 02 58'), given as 256, 256 and 92 with Le '00', '00', '5C'. */
    chain.buf[0] = 0x53u;
    chain.buf[1] = 0x82u;
    chain.buf[2] = 0x02u;
    chain.buf[3] = 0x54u;
    memset(&chain.buf[4], 0x66, 596u);
    urdos_auth_chain_respond(&chain, 600u);
    /* What the request left behind the response is gone (the object of 700 octets reached past 600). */
    for (size_t i = 600u; i < sizeof(chain.buf); i++) {
        CHECK(chain.buf[i] == 0u);
    }
    CHECK_EQ_U(urdos_auth_chain_give(&chain, URDOS_AUTH_FIRST_RESPONSE, 0u, 7u, 0x85u, 256u, &at, &len), URDOS_AUTH_CHAIN_GIVEN_MORE);
    CHECK(at == 0u && len == 256u);
    CHECK_EQ_U(urdos_auth_chain_give(&chain, URDOS_AUTH_NEXT_RESPONSE, 0u, 7u, 0x85u, 256u, &at, &len), URDOS_AUTH_CHAIN_GIVEN_MORE);
    CHECK(at == 256u && len == 256u);
    /* Le beyond what is left: all of it pointed at, nothing given ('6C 58' over it); then the same block with Le '58'. */
    CHECK_EQ_U(urdos_auth_chain_give(&chain, URDOS_AUTH_NEXT_RESPONSE, 0u, 7u, 0x85u, 256u, &at, &len), URDOS_AUTH_CHAIN_GIVEN_LAST);
    CHECK(at == 512u && len == 88u);
    CHECK_EQ_U(urdos_auth_chain_give(&chain, URDOS_AUTH_NEXT_RESPONSE, 0u, 7u, 0x85u, 89u, &at, &len), URDOS_AUTH_CHAIN_GIVEN_LAST);
    CHECK(at == 512u && len == 88u);
    CHECK_EQ_U(urdos_auth_chain_give(&chain, URDOS_AUTH_NEXT_RESPONSE, 0u, 7u, 0x85u, 88u, &at, &len), URDOS_AUTH_CHAIN_GIVEN_LAST);
    CHECK(at == 512u && len == 88u);
    /* Everything given: a next block has none; the last one retransmitted, or the response from its start, are there. */
    CHECK_EQ_U(urdos_auth_chain_give(&chain, URDOS_AUTH_NEXT_RESPONSE, 0u, 7u, 0x85u, 1u, &at, &len), URDOS_AUTH_CHAIN_GIVE_REFUSED);
    CHECK_EQ_U(urdos_auth_chain_give(&chain, URDOS_AUTH_AGAIN_RESPONSE, 0u, 7u, 0x85u, 88u, &at, &len), URDOS_AUTH_CHAIN_GIVEN_LAST);
    CHECK(at == 512u && len == 88u);
    CHECK_EQ_U(urdos_auth_chain_give(&chain, URDOS_AUTH_FIRST_RESPONSE, 0u, 7u, 0x85u, 100u, &at, &len), URDOS_AUTH_CHAIN_GIVEN_MORE);
    CHECK(at == 0u && len == 100u);
    CHECK_EQ_U(urdos_auth_chain_give(&chain, URDOS_AUTH_FIRST_RESPONSE, 1u, 7u, 0x85u, 100u, &at, &len), URDOS_AUTH_CHAIN_GIVE_REFUSED);
    CHECK_EQ_U(urdos_auth_chain_give(&chain, URDOS_AUTH_FIRST_DATA, 0u, 7u, 0x85u, 100u, &at, &len), URDOS_AUTH_CHAIN_GIVE_REFUSED);
    /* A response is given only by a chain that has one. */
    urdos_auth_chain_clear(&chain);
    CHECK_EQ_U(urdos_auth_chain_give(&chain, URDOS_AUTH_FIRST_RESPONSE, 0u, URDOS_NODE_NONE, 0u, 100u, &at, &len), URDOS_AUTH_CHAIN_GIVE_REFUSED);
    /* Objects this card does not take: another tag, a length form of none or more than four octets, a length beyond the buffer, more data than the object. */
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_FIRST_DATA, 0u, 7u, 0x85u, 0x53u, (const uint8_t[]){ 0x73, 0x01, 0x00 }, 3u), URDOS_AUTH_CHAIN_BAD);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_FIRST_DATA, 0u, 7u, 0x85u, 0x53u, (const uint8_t[]){ 0x53, 0x80, 0x00 }, 3u), URDOS_AUTH_CHAIN_BAD);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_FIRST_DATA, 0u, 7u, 0x85u, 0x53u, (const uint8_t[]){ 0x53, 0x85, 0, 0, 0, 0, 1 }, 7u),
               URDOS_AUTH_CHAIN_BAD);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_FIRST_DATA, 0u, 7u, 0x85u, 0x53u, (const uint8_t[]){ 0x53, 0x82, 0x03, 0x01 }, 4u),
               URDOS_AUTH_CHAIN_BAD);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_FIRST_DATA, 0u, 7u, 0x85u, 0x53u, (const uint8_t[]){ 0x53, 0x01, 0x00, 0x00 }, 4u),
               URDOS_AUTH_CHAIN_BAD);
    /* A length of four octets that fits; a head cut across two blocks ('53' then '82 00 02 ...'). */
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_FIRST_DATA, 0u, 7u, 0x85u, 0x53u, (const uint8_t[]){ 0x53, 0x84, 0, 0, 0, 1, 9 }, 7u),
               URDOS_AUTH_CHAIN_WHOLE);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_FIRST_DATA, 0u, 7u, 0x85u, 0x53u, (const uint8_t[]){ 0x53 }, 1u), URDOS_AUTH_CHAIN_MORE);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 7u, 0x85u, 0x53u, (const uint8_t[]){ 0x82, 0x00 }, 2u), URDOS_AUTH_CHAIN_MORE);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 7u, 0x85u, 0x53u, (const uint8_t[]){ 0x02, 0xAB, 0xCD }, 3u),
               URDOS_AUTH_CHAIN_WHOLE);
    CHECK(urdos_auth_chain_value(&chain, &value, &len) && len == 2u && value[0] == 0xABu && value[1] == 0xCDu);
    /* More than the buffer in blocks: the fourth block of 255 is past 768. */
    block[0] = 0x53u;
    block[1] = 0x82u;
    block[2] = 0x03u;
    block[3] = 0x00u;
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_FIRST_DATA, 0u, 7u, 0x85u, 0x53u, block, 255u), URDOS_AUTH_CHAIN_BAD);
    block[2] = 0x02u;
    block[3] = 0xFCu;
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_FIRST_DATA, 0u, 7u, 0x85u, 0x53u, block, 255u), URDOS_AUTH_CHAIN_MORE);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 7u, 0x85u, 0x53u, block, 255u), URDOS_AUTH_CHAIN_MORE);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 7u, 0x85u, 0x53u, block, 255u), URDOS_AUTH_CHAIN_MORE);
    /* 768 octets: the last three; then the buffer is full and the object whole. */
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 7u, 0x85u, 0x53u, block, 4u), URDOS_AUTH_CHAIN_BAD);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_FIRST_DATA, 0u, 7u, 0x85u, 0x53u, block, 255u), URDOS_AUTH_CHAIN_MORE);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 7u, 0x85u, 0x53u, block, 255u), URDOS_AUTH_CHAIN_MORE);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 7u, 0x85u, 0x53u, block, 255u), URDOS_AUTH_CHAIN_MORE);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 7u, 0x85u, 0x53u, block, 3u), URDOS_AUTH_CHAIN_WHOLE);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_NEXT_DATA, 0u, 7u, 0x85u, 0x53u, block, 1u), URDOS_AUTH_CHAIN_REFUSED);
    CHECK_EQ_U(urdos_auth_chain_take(&chain, URDOS_AUTH_FIRST_RESPONSE, 0u, 7u, 0x85u, 0x53u, block, 1u), URDOS_AUTH_CHAIN_REFUSED);
    urdos_auth_chain_clear(&chain);
    for (size_t i = 0u; i < sizeof(chain.buf); i++) {
        CHECK(chain.buf[i] == 0u);
    }
}

/* ---- the odd instruction through the card: P1 and P2, the blocks, the conditions ---- */
static void test_odd_instruction(void)
{
    char apdu[600];
    /* Table 6: Local Key Establishment Control '80 01 02', Key Identifier 'A0' with NAF_ID, Terminal_ID, Terminal_appli_ID, UICC_appli_ID, RANDx. */
    static const char CHECK_OBJECT[] = "73 1A 80 01 02 A0 15 83 03 6E6166 84 02 0102 85 02 0304 86 02 0506 87 02 0708";

    /* The build: no Local Key Establishment, no MBMS: '98 64' at the first block. */
    start(URDOS_FUNCTIONS_BUILT, NAA_IMAGE_GBA);
    select_app(false);
    (void)snprintf(apdu, sizeof(apdu), "00 89 80 86 1C %s", CHECK_OBJECT);
    CHECK_EQ_U(run_hex(apdu), 0x9864);
    (void)snprintf(apdu, sizeof(apdu), "00 89 80 85 1C %s", CHECK_OBJECT);
    CHECK_EQ_U(run_hex(apdu), 0x9864);
    select_app(true);
    (void)snprintf(apdu, sizeof(apdu), "00 89 80 86 1C %s", CHECK_OBJECT);
    CHECK_EQ_U(run_hex(apdu), 0x9864);
    /* Table 7.1.2-2 and TS 31.103 Table 1: the even contexts are RFU with the odd code; '000' to '100' and '111'. */
    for (unsigned code = 0u; code < 8u; code++) {
        (void)snprintf(apdu, sizeof(apdu), "00 89 80 %02X 1C %s", 0x80u | code, CHECK_OBJECT);
        if (code != 6u) {
            CHECK_EQ_U(run_hex(apdu), 0x6A86);
        }
    }
    /* P1: b5 to b1 carry no algorithm information here; b8 to b6 '110' and '111' are none of Table 11.18a's. */
    select_app(false);
    (void)snprintf(apdu, sizeof(apdu), "00 89 81 86 1C %s", CHECK_OBJECT);
    CHECK_EQ_U(run_hex(apdu), 0x6A86);
    (void)snprintf(apdu, sizeof(apdu), "00 89 90 86 1C %s", CHECK_OBJECT); /* b5 */
    CHECK_EQ_U(run_hex(apdu), 0x6A86);
    (void)snprintf(apdu, sizeof(apdu), "00 89 C0 86 1C %s", CHECK_OBJECT);
    CHECK_EQ_U(run_hex(apdu), 0x6A86);
    CHECK_EQ_U(run_hex("00 89 E0 86 00"), 0x6A86);
    /* P2 b8 '0' and b7 to b4 not '0000'. */
    (void)snprintf(apdu, sizeof(apdu), "00 89 80 06 1C %s", CHECK_OBJECT);
    CHECK_EQ_U(run_hex(apdu), 0x6A86);
    (void)snprintf(apdu, sizeof(apdu), "00 89 80 96 1C %s", CHECK_OBJECT);
    CHECK_EQ_U(run_hex(apdu), 0x6A86);
    /* No application selected: '69 85'. */
    start(URDOS_FUNCTIONS_BUILT, NAA_IMAGE_GBA);
    (void)snprintf(apdu, sizeof(apdu), "00 89 80 86 1C %s", CHECK_OBJECT);
    CHECK_EQ_U(run_hex(apdu), 0x6985);

    /* With the function and services 68 and 76: the chain runs, and the availability check finds no Ks_local ('6A 88'). */
    start(URDOS_FUNCTIONS_ALL, NAA_IMAGE_GBA);
    CHECK(urdos_fs_write(&ref_fs, naa_tree.ust, 9u, (const uint8_t[]){ 0x08 }, 1u)); /* service 76: byte 10 b4 */
    select_app(false);
    (void)snprintf(apdu, sizeof(apdu), "00 89 80 86 1C %s", CHECK_OBJECT);
    CHECK_EQ_U(run_hex(apdu), 0x62F3);
    CHECK_EQ_U(run_hex("00 89 A0 86 00"), 0x6A88);
    /* The chain is over with its status: another response block has nothing to give. */
    CHECK_EQ_U(run_hex("00 89 20 86 00"), 0x6985);
    /* In two blocks, the first '63 F1'; a block retransmitted. */
    CHECK_EQ_U(run_hex("00 89 80 86 05 73 1A 80 01 02"), 0x63F1);
    CHECK_EQ_U(run_hex("00 89 00 86 05 A0 15 83 03 6E"), 0x63F1);
    CHECK_EQ_U(run_hex("00 89 40 86 05 A0 15 83 03 6E"), 0x63F1);
    CHECK_EQ_U(run_hex("00 89 00 86 12 6166 84 02 0102 85 02 0304 86 02 0506 87 02 0708"), 0x62F3);
    CHECK_EQ_U(run_hex("00 89 A0 86 00"), 0x6A88);
    /* Key Derivation mode without its Counter Limit and MAC (Table 4: the mode is built, tests/test_lke.c): '67 00'. */
    CHECK_EQ_U(run_hex("00 89 80 86 07 73 05 80 01 01 A0 00"), 0x62F3);
    CHECK_EQ_U(run_hex("00 89 A0 86 00"), 0x6700);
    /* An object that does not read: '67 00' at the response; at the first block one with another tag or too long. */
    CHECK_EQ_U(run_hex("00 89 80 86 07 73 05 80 01 03 A0 00"), 0x62F3);
    CHECK_EQ_U(run_hex("00 89 A0 86 00"), 0x6700);
    CHECK_EQ_U(run_hex("00 89 80 86 07 73 05 80 01 02 A0 01"), 0x62F3);
    CHECK_EQ_U(run_hex("00 89 A0 86 00"), 0x6700);
    CHECK_EQ_U(run_hex("00 89 80 86 08 73 06 80 01 02 A0 00 FF"), 0x62F3); /* an octet after the Key Identifier */
    CHECK_EQ_U(run_hex("00 89 A0 86 00"), 0x6700);
    CHECK_EQ_U(run_hex("00 89 80 86 07 73 05 81 01 02 A0 00"), 0x62F3);
    CHECK_EQ_U(run_hex("00 89 A0 86 00"), 0x6700);
    CHECK_EQ_U(run_hex("00 89 80 86 03 53 01 00"), 0x6700);
    CHECK_EQ_U(run_hex("00 89 80 86 04 73 85 01 00"), 0x6700);
    CHECK_EQ_U(run_hex("00 89 80 86 04 73 01 00 00"), 0x6700);
    /* A next block without a first, the response before the whole object, a block on another P2: '69 85'. */
    CHECK_EQ_U(run_hex("00 89 00 86 03 73 01 00"), 0x6985);
    CHECK_EQ_U(run_hex("00 89 80 86 02 73 1A"), 0x63F1);
    CHECK_EQ_U(run_hex("00 89 A0 86 00"), 0x6985);
    CHECK_EQ_U(run_hex("00 89 00 85 01 80"), 0x9864);
    /* A data block with no data: '67 00'. */
    CHECK_EQ_U(run_hex("00 89 80 86"), 0x6700);
    /* The PIN of the application, as the even code asks it. */
    /* A reset ends the chain. */
    CHECK_EQ_U(run_hex("00 89 80 86 02 73 1A"), 0x63F1);
    urdos_card_reset(&card);
    select_app(false);
    CHECK_EQ_U(run_hex("00 89 00 86 03 80 01 02"), 0x6985);
    for (size_t i = 0u; i < sizeof(card.auth_chain.buf); i++) {
        CHECK(card.auth_chain.buf[i] == 0u);
    }
    /* The ISIM's Local Key Establishment: services 2 and 4. */
    CHECK(urdos_fs_write(&ref_fs, naa_tree.ist, 0u, (const uint8_t[]){ 0x0A }, 1u));
    select_app(true);
    (void)snprintf(apdu, sizeof(apdu), "00 89 80 86 1C %s", CHECK_OBJECT);
    CHECK_EQ_U(run_hex(apdu), 0x62F3);
    CHECK_EQ_U(run_hex("00 89 A0 86 00"), 0x6A88);
    CHECK(urdos_fs_write(&ref_fs, naa_tree.ist, 0u, (const uint8_t[]){ 0x02 }, 1u));
    (void)snprintf(apdu, sizeof(apdu), "00 89 80 86 1C %s", CHECK_OBJECT);
    CHECK_EQ_U(run_hex(apdu), 0x9864);
    /* Over T = 0 the header alone of a response block is read as Le (P1 b6), of a data block as Lc. */
    {
        uint8_t header[5] = { 0x00, 0x89, 0xA0, 0x86, 0x00 };

        CHECK(urdos_card_p3_is_le(&card, header));
        header[2] = 0x20u;
        CHECK(urdos_card_p3_is_le(&card, header));
        header[2] = 0x60u;
        CHECK(urdos_card_p3_is_le(&card, header));
        header[2] = 0x80u;
        CHECK(!urdos_card_p3_is_le(&card, header));
        header[2] = 0x00u;
        CHECK(!urdos_card_p3_is_le(&card, header));
        header[2] = 0x40u;
        CHECK(!urdos_card_p3_is_le(&card, header));
    }
}

/* ---- GET IDENTITY: P2 b8, the SUCI 5G NSWO context, the NID ---- */
static unsigned identity(uint8_t p2)
{
    unsigned sw = RUN(0x80, 0x78, 0x00, p2, 0x00);

    if ((sw & 0xFF00u) == 0x6C00u) {
        sw = RUN(0x80, 0x78, 0x00, p2, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

static bool nai_is(const char *text)
{
    size_t n = strlen(text);
    size_t head = (out[1] == 0x81u) ? 3u : 2u;

    if (out_len < head + 1u + 2u || out[0] != 0xA1u || out[head] != 0x01u || out_len - 2u - head - 1u != n || memcmp(&out[head + 1u], text, n) != 0) {
        printf("  NAI: %.*s\n  expected %s\n", (int)(out_len > head + 3u ? out_len - head - 3u : 0u), (const char *)&out[head + 1u], text);
        return false;
    }
    return (head == 2u) ? out[1] == 1u + n : out[2] == 1u + n;
}

static void test_nswo(void)
{
    /* Services 124, 125 (byte 16 b4, b5), 142 (byte 18 b6), 146 (byte 19 b2) beside 27, 38 and 68. */
    const char *with_nid = "0000000420000000080000000000001800200200";
    const char *without_nid = "0000000420000000080000000000001800200000";

    naa_spec_default();
    naa_spec.options = NAA_IMAGE_GBA | NAA_IMAGE_SUCI;
    naa_spec.ust = without_nid;
    features = naa_features(URDOS_FUNCTIONS_BUILT);
    naa_fresh(&features);
    select_app(false);
    /* The null scheme: TS 23.003 v19.7 clause 28.7.12 with clause 28.7.3 a), the IMSI 001 01 0123456789, an MNC of two digits made three. */
    CHECK_EQ_U(identity(0x02u), 0x9000);
    CHECK(nai_is("type0.rid0.schid0.userid0123456789@5gc-nswo.mnc001.mcc001.3gppnetwork.org"));
    /* b8 of P2 is '-' (Table 7.5.2-1): '82' the same context, '81' the SUCI context; '83' and '80' none. */
    CHECK_EQ_U(identity(0x82u), 0x9000);
    CHECK(nai_is("type0.rid0.schid0.userid0123456789@5gc-nswo.mnc001.mcc001.3gppnetwork.org"));
    CHECK_EQ_U(identity(0x81u), 0x9000);
    CHECK(out_len == 2u + 2u + 13u && out[0] == 0xA1u && out[2] == 0x01u);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x83, 0x00), 0x6A86);
    CHECK_EQ_U(RUN(0x80, 0x78, 0x00, 0x80, 0x00), 0x6A86);
    /* With service 146: the NID of EF NID's first record, "nid121436587A9" for '01 12 34 56 78 9A' (TCA v3.4 8.2.12.15). */
    CHECK(urdos_fs_write(&ref_fs, naa_tree.ust, 18u, (const uint8_t[]){ 0x02 }, 1u));
    CHECK_EQ_U(identity(0x02u), 0x9000);
    CHECK(nai_is("type0.rid0.schid0.userid0123456789@5gc-nswo.nid121436587A9.mnc001.mcc001.3gppnetwork.org"));
    /* The SUCI context with an IMSI is no NAI: the NID changes nothing there. */
    CHECK_EQ_U(identity(0x01u), 0x9000);
    CHECK(out_len == 2u + 2u + 13u);
    /* An assignment mode the table does not have, and its four high bits ignored. */
    CHECK(urdos_fs_write_record(&ref_fs, naa_tree.nid, 1u, (const uint8_t[]){ 0x03, 0x12, 0x34, 0x56, 0x78, 0x9A }));
    CHECK_EQ_U(identity(0x02u), 0x6A88);
    CHECK(urdos_fs_write_record(&ref_fs, naa_tree.nid, 1u, (const uint8_t[]){ 0xF2, 0xFE, 0xDC, 0xBA, 0x98, 0x76 }));
    CHECK_EQ_U(identity(0x02u), 0x9000);
    CHECK(nai_is("type0.rid0.schid0.userid0123456789@5gc-nswo.nid2EFCDAB8967.mnc001.mcc001.3gppnetwork.org"));
    /* EF NID gone: "not correctly configured". */
    CHECK(urdos_fs_delete(&ref_fs, naa_tree.nid) == URDOS_FS_OK);
    CHECK_EQ_U(identity(0x02u), 0x6A88);
    /* A build without the NID function: the service set again after the installation, '6A 81'. */
    features = naa_features((uint16_t)(URDOS_FUNCTIONS_BUILT & ~URDOS_FUNCTION_NETWORK_ID));
    CHECK_EQ_U(identity(0x02u), 0x6A81);
    /* A build without the NSWO function: '6A 81'; without service 142: '69 85'. */
    features = naa_features((uint16_t)(URDOS_FUNCTIONS_BUILT & ~URDOS_FUNCTION_SUCI_NSWO));
    CHECK_EQ_U(identity(0x02u), 0x6A81);
    features = naa_features(URDOS_FUNCTIONS_BUILT);
    CHECK(urdos_fs_write(&ref_fs, naa_tree.ust, 17u, (const uint8_t[]){ 0x00 }, 1u));
    CHECK_EQ_U(identity(0x02u), 0x6985);
    /* A SUPI that is a NAI (service 130, byte 17 b2): the NSWO context is defined for an IMSI only, '6A 88'. */
    CHECK(urdos_fs_write(&ref_fs, naa_tree.ust, 16u, (const uint8_t[]){ 0x02, 0x20 }, 2u));
    CHECK_EQ_U(identity(0x02u), 0x6A88);
    /* An MNC of three digits (EF AD byte 4 '03'): the same IMSI read as 001 010 123456789. */
    naa_spec_default();
    naa_spec.options = NAA_IMAGE_GBA | NAA_IMAGE_SUCI;
    naa_spec.ust = without_nid;
    features = naa_features(URDOS_FUNCTIONS_BUILT);
    naa_fresh(&features);
    CHECK(urdos_fs_write(&ref_fs, urdos_fs_child(&ref_fs, naa_tree.usim, 0x6FADu), 3u, (const uint8_t[]){ 0x03 }, 1u));
    select_app(false);
    CHECK_EQ_U(identity(0x02u), 0x9000);
    CHECK(nai_is("type0.rid0.schid0.userid123456789@5gc-nswo.mnc010.mcc001.3gppnetwork.org"));
    /* The routing indicator's digits as the SUCI has them: "rid17". */
    naa_spec.routing = "71FFFFFF";
    naa_fresh(&features);
    CHECK(urdos_fs_write(&ref_fs, urdos_fs_child(&ref_fs, naa_tree.usim, 0x6FADu), 3u, (const uint8_t[]){ 0x03 }, 1u));
    select_app(false);
    CHECK_EQ_U(identity(0x02u), 0x9000);
    CHECK(nai_is("type0.rid17.schid0.userid123456789@5gc-nswo.mnc010.mcc001.3gppnetwork.org"));
    (void)with_nid;
}

/* The helpers of the NSWO realm on their own. */
static void test_nswo_parts(void)
{
    urdos_supi_imsi supi;
    uint8_t imsi[9];
    uint8_t realm[64];
    char msin[URDOS_MSIN_DIGITS_MAX];
    char nid[URDOS_NID_DIGITS];
    size_t n;

    CHECK_EQ_U(hex_bytes("082943010000000010", imsi, sizeof(imsi)), 9u); /* 234 10 0000000001: the TCA cases' IMSI shape */
    CHECK(urdos_supi_from_imsi(imsi, 3u, &supi));
    n = urdos_suci_nswo_realm(&supi, NULL, realm, sizeof(realm));
    CHECK(n == strlen("5gc-nswo.mnc100.mcc234.3gppnetwork.org") && memcmp(realm, "5gc-nswo.mnc100.mcc234.3gppnetwork.org", n) == 0);
    CHECK(urdos_supi_from_imsi(imsi, 2u, &supi));
    n = urdos_suci_nswo_realm(&supi, NULL, realm, sizeof(realm));
    CHECK(n == strlen("5gc-nswo.mnc010.mcc234.3gppnetwork.org") && memcmp(realm, "5gc-nswo.mnc010.mcc234.3gppnetwork.org", n) == 0);
    CHECK_EQ_U(urdos_msin_digits(&supi, msin), 10u);
    CHECK(memcmp(msin, "0000000001", 10u) == 0);
    CHECK(urdos_nid_digits((const uint8_t[]){ 0x01, 0x12, 0x34, 0x56, 0x78, 0x9A }, nid));
    CHECK(memcmp(nid, "121436587A9", 11u) == 0);
    n = urdos_suci_nswo_realm(&supi, nid, realm, sizeof(realm));
    CHECK(n == strlen("5gc-nswo.nid121436587A9.mnc010.mcc234.3gppnetwork.org") &&
          memcmp(realm, "5gc-nswo.nid121436587A9.mnc010.mcc234.3gppnetwork.org", n) == 0);
    /* The three assignment modes of the table and none other. */
    for (unsigned mode = 0u; mode < 16u; mode++) {
        CHECK_EQ_U(urdos_nid_digits((const uint8_t[]){ (uint8_t)(0xA0u | mode), 0, 0, 0, 0, 0 }, nid), mode <= 2u);
    }
    /* A buffer too short for the realm: 0, nothing past it. */
    memset(realm, 0xEE, sizeof(realm));
    CHECK_EQ_U(urdos_suci_nswo_realm(&supi, nid, realm, 20u), 0u);
    CHECK(realm[20] == 0xEEu);
}

void test_auth_contexts(void)
{
    test_context_table();
    test_gba_functions();
    test_gba_vectors();
    test_gba_refusals();
    test_gba_records();
    test_chain_module();
    test_odd_instruction();
    test_nswo_parts();
    test_nswo();
}
