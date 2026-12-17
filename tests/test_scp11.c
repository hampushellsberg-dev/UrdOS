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
 * UrdOS tests: SCP11b on a security domain (A102; core/src/scp11.c, core/src/sd_scp11.c). GP Amendment F v1.2
 * clauses 3.1, 4.7, 5.1, 5.3, 6.5.2.3, 6.6. The off-card entity here computes with the card's crypto library
 * (ECKA, SHA-256, AES CMAC) and its own KDF, SharedInfo, receipt and C-MAC; tests/test_scp11.py holds the same
 * against Python's cryptography (ECDH, X963KDF, CMAC) and pySim's secure messaging, sharing no code with the card.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "sd_key.h"
#include "sd_load.h"
#include "sd_metadata.h"
#include "sd_scp11.h"
#include "scp11c.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/der_out.h"
#include "urdos/rsp_pki.h"
#include "urdos/scp03.h"
#include "urdos/scp11.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/wipe.h"

#define MNO 0u
#define KVN 0x18u

/* TEST KEY: SK.SD.ECKA, invented for these tests and published with the source; it protects nothing. */
static const uint8_t SK_SD[32] = { 0x1Fu, 0x2Eu, 0x3Du, 0x4Cu, 0x5Bu, 0x6Au, 0x79u, 0x88u, 0x97u, 0xA6u, 0xB5u, 0xC4u, 0xD3u, 0xE2u, 0xF1u, 0x01u,
                                   0x12u, 0x23u, 0x34u, 0x45u, 0x56u, 0x67u, 0x78u, 0x89u, 0x9Au, 0xABu, 0xBCu, 0xCDu, 0xDEu, 0xEFu, 0x10u, 0x21u };
static const uint8_t ESK_OCE[32] = { 0x0Au, 0x1Bu, 0x2Cu, 0x3Du, 0x4Eu, 0x5Fu, 0x60u, 0x71u, 0x82u, 0x93u, 0xA4u, 0xB5u, 0xC6u, 0xD7u, 0xE8u, 0xF9u,
                                     0x01u, 0x13u, 0x25u, 0x37u, 0x49u, 0x5Bu, 0x6Du, 0x7Fu, 0x80u, 0x92u, 0xA4u, 0xB6u, 0xC8u, 0xDAu, 0xECu, 0xFEu };
static const uint8_t SIN[3] = { 0x4Du, 0x4Eu, 0x4Fu };
static const uint8_t SDIN[2] = { 0x01u, 0x02u };
/* PK.SD.ECKA of SK_SD, and the Card Group ID SCP11c's SharedInfo takes instead of SIN and SDIN (NULL: none). */
static uint8_t PK_SD_C[65];
static const uint8_t *oce_group;
static size_t oce_group_len;

/* Blinding of the point multiplications (it does not change a result: urdos/rsp_pki.h). */
static bool blind(void *context, uint8_t *into, size_t len)
{
    size_t i;

    (void)context;
    for (i = 0u; i < len; i++) {
        into[i] = (uint8_t)(0x5Au + 7u * i);
    }
    return true;
}

/* SK.SD.ECKA at (KVN, '13') of the MNO-SD: 'B1' and 'F0' '00' (P-256), access `access`; its SIN and SDIN in the Data Store when `ids`. */
/* The card's backing; a store with transactions where a test needs a doomed one undone (test_scp11_store_full). */
static test_backing scp11_backing = TEST_ON_BUFFER;

static void scp11_card_ids(uint8_t access, bool ids_stored)
{
    urdos_sd_record r;
    static const uint8_t ids[] = { 0x42u, 0x03u, 0x4Du, 0x4Eu, 0x4Fu, 0x45u, 0x02u, 0x01u, 0x02u };

    fresh_on(scp11_backing, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD);
    memset(&r, 0, sizeof(r));
    r.version = KVN;
    r.id = URDOS_SCP11_KID_SD_B;
    r.attr.access = access;
    r.count = 2u;
    memcpy(r.values, SK_SD, sizeof(SK_SD));
    r.c[0].type = URDOS_KEY_ECC_PRIVATE;
    r.c[0].len = 32u;
    r.c[0].at = 0u;
    r.values[32] = 0x00u;
    r.c[1].type = URDOS_KEY_ECC_REFERENCE;
    r.c[1].len = 1u;
    r.c[1].at = 32u;
    r.values_len = 33u;
    test_work_begins();
    CHECK_EQ_U(urdos_sd_record_write(card.fs, MNO, &r), URDOS_FS_OK);
    if (ids_stored) {
        CHECK_EQ_U(urdos_sd_store_tlvs(card.fs, MNO, ids, sizeof(ids)), URDOS_SD_STORE_OK);
    }
    test_work_ends();
}

static void scp11_card(uint8_t access)
{
    scp11_card_ids(access, true);
}

typedef struct {
    uint8_t qualifier;
    uint8_t key_len;
    bool ids;
    uint8_t crt[32];
    size_t crt_len;
    uint8_t epk_oce[URDOS_SCP11_POINT];
    uint8_t data[128];
    size_t data_len;
    /* The session as the OCE has it. */
    uint8_t s_enc[32];
    uint8_t s_mac[32];
    uint8_t s_rmac[32];
    uint8_t chaining[16];
    uint8_t receipt[16];
} oce;

static void oce_request_of(oce *o, uint8_t variant, uint8_t qualifier, uint8_t key_len, bool ids);

static void oce_request(oce *o, uint8_t qualifier, uint8_t key_len, bool ids)
{
    oce_request_of(o, URDOS_SCP11_VARIANT_B, qualifier, key_len, ids);
}

static void oce_request_of(oce *o, uint8_t variant, uint8_t qualifier, uint8_t key_len, bool ids)
{
    size_t n = 0u;
    uint8_t inner[24];
    size_t i = 0u;

    memset(o, 0, sizeof(*o));
    o->qualifier = qualifier;
    o->key_len = key_len;
    o->ids = ids;
    CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_P256, ESK_OCE, NULL, 0u, blind, NULL, o->epk_oce, NULL));
    inner[i++] = 0x90u;
    inner[i++] = 0x02u;
    inner[i++] = 0x11u;
    inner[i++] = (uint8_t)(variant | (ids ? 0x04u : 0x00u));
    inner[i++] = 0x95u;
    inner[i++] = 0x01u;
    inner[i++] = qualifier;
    inner[i++] = 0x80u;
    inner[i++] = 0x01u;
    inner[i++] = 0x88u;
    inner[i++] = 0x81u;
    inner[i++] = 0x01u;
    inner[i++] = key_len;
    if (ids) {
        inner[i++] = 0x84u;
        inner[i++] = 0x02u;
        inner[i++] = 0xABu;
        inner[i++] = 0xCDu;
    }
    o->crt[n++] = 0xA6u;
    o->crt[n++] = (uint8_t)i;
    memcpy(&o->crt[n], inner, i);
    n += i;
    o->crt_len = n;
    memcpy(o->data, o->crt, n);
    o->data[n++] = 0x5Fu;
    o->data[n++] = 0x49u;
    o->data[n++] = 0x41u;
    memcpy(&o->data[n], o->epk_oce, URDOS_SCP11_POINT);
    o->data_len = n + URDOS_SCP11_POINT;
}

/* INTERNAL AUTHENTICATE '80 88 p1 p2' with `data`: its status word, the answer in out (GET RESPONSE after '61 xx'). */
static unsigned internal_authenticate(uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    uint8_t apdu[5u + 255u];
    unsigned sw;

    apdu[0] = 0x80u;
    apdu[1] = 0x88u;
    apdu[2] = p1;
    apdu[3] = p2;
    apdu[4] = (uint8_t)len;
    memcpy(&apdu[5], data, len);
    sw = run(apdu, 5u + len);
    if ((sw & 0xFF00u) == 0x6100u) {
        char get[16];

        snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    return sw;
}

/* The OCE's side of clause 6.6.2.3 from the response: the shared secrets, KeyData by X9.63 with SHA-256, the receipt. */
static bool oce_session_with(oce *o, const uint8_t *response, size_t len, const uint8_t *second);

static bool oce_session(oce *o, const uint8_t *response, size_t len)
{
    return oce_session_with(o, response, len, ESK_OCE);
}

/* `second`: the OCE's private key of the second secret, eSK.OCE.ECKA (ShSes, SCP11b) or SK.OCE.ECKA (ShSss, SCP11a). */
static bool oce_session_with(oce *o, const uint8_t *response, size_t len, const uint8_t *second)
{
    uint8_t shs[64];
    uint8_t pk_sd[65];
    uint8_t mine[65];
    uint8_t input[64 + 4 + 3 + 3 * 9];
    uint8_t key_data[160];
    uint8_t mac_input[64 + 2u * 68u];
    size_t n;
    size_t m = 0u;
    uint32_t counter;

    if (len != 86u || response[0] != 0x5Fu || response[1] != 0x49u || response[2] != 0x41u || response[68] != 0x86u || response[69] != 0x10u) {
        return false;
    }
    CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_P256, SK_SD, NULL, 0u, blind, NULL, pk_sd, NULL));
    /* ShSee: eSK.OCE with ePK.SD; ShSes: eSK.OCE with PK.SD. */
    if (!urdos_rsp_ecka(URDOS_RSP_CURVE_P256, ESK_OCE, &response[3], 65u, blind, NULL, mine, shs) ||
        !urdos_rsp_ecka(URDOS_RSP_CURVE_P256, second, pk_sd, 65u, blind, NULL, mine, &shs[32])) {
        return false;
    }
    memcpy(input, shs, 64u);
    n = 68u;
    input[n++] = o->qualifier;
    input[n++] = 0x88u;
    input[n++] = o->key_len;
    if (o->ids && oce_group != NULL) {
        /* Clause 6.5.2.3, SCP11c: HostID-LV and Card Group ID-LV. */
        input[n++] = 0x02u;
        input[n++] = 0xABu;
        input[n++] = 0xCDu;
        input[n++] = (uint8_t)oce_group_len;
        memcpy(&input[n], oce_group, oce_group_len);
        n += oce_group_len;
    } else if (o->ids) {
        input[n++] = 0x02u;
        input[n++] = 0xABu;
        input[n++] = 0xCDu;
        input[n++] = (uint8_t)sizeof(SIN);
        memcpy(&input[n], SIN, sizeof(SIN));
        n += sizeof(SIN);
        input[n++] = (uint8_t)sizeof(SDIN);
        memcpy(&input[n], SDIN, sizeof(SDIN));
        n += sizeof(SDIN);
    }
    for (counter = 1u; counter <= 5u; counter++) {
        input[64] = 0u;
        input[65] = 0u;
        input[66] = 0u;
        input[67] = (uint8_t)counter;
        CHECK(urdos_sha256(input, n, &key_data[(counter - 1u) * 32u]));
    }
    memcpy(mac_input, o->crt, o->crt_len);
    m = o->crt_len;
    mac_input[m++] = 0x5Fu;
    mac_input[m++] = 0x49u;
    mac_input[m++] = 0x41u;
    memcpy(&mac_input[m], o->epk_oce, 65u);
    m += 65u;
    memcpy(&mac_input[m], response, 68u);
    m += 68u;
    CHECK(urdos_aes_cmac(key_data, o->key_len, mac_input, m, o->receipt, 16u));
    memcpy(o->s_enc, &key_data[o->key_len], o->key_len);
    memcpy(o->s_mac, &key_data[2u * o->key_len], o->key_len);
    memcpy(o->s_rmac, &key_data[3u * o->key_len], o->key_len);
    memcpy(o->chaining, o->receipt, 16u);
    return memcmp(o->receipt, &response[70], 16u) == 0;
}

/* A command of the session without data ('84' CLA INS P1 P2), its C-MAC over the OCE's chaining value: the status word. */
static unsigned oce_command(oce *o, uint8_t ins, uint8_t p1, uint8_t p2)
{
    uint8_t apdu[14] = { 0x84u, 0x00u, 0x00u, 0x00u, 0x08u };
    uint8_t input[16 + 5];
    uint8_t mac[16];

    apdu[1] = ins;
    apdu[2] = p1;
    apdu[3] = p2;
    memcpy(input, o->chaining, 16u);
    memcpy(&input[16], apdu, 5u);
    CHECK(urdos_aes_cmac(o->s_mac, o->key_len, input, sizeof(input), mac, sizeof(mac)));
    memcpy(o->chaining, mac, 16u);
    memcpy(&apdu[5], mac, 8u);
    apdu[13] = 0x00u;
    return run(apdu, sizeof(apdu));
}

static void test_scp11b_session(void)
{
    static const uint8_t qualifiers[2] = { URDOS_SCP11_QUALIFIER_MAC, URDOS_SCP11_QUALIFIER_ENC };
    static const uint8_t lengths[3] = { 16u, 24u, 32u };
    oce o;
    unsigned q;
    unsigned l;
    unsigned ids;

    for (q = 0u; q < 2u; q++) {
        for (l = 0u; l < 3u; l++) {
            for (ids = 0u; ids < 2u; ids++) {
                urdos_scp03 *s;

                scp11_card(URDOS_SD_ACCESS_ANY);
                CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
                oce_request(&o, qualifiers[q], lengths[l], ids != 0u);
                CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, o.data, o.data_len), 0x9000u);
                CHECK(oce_session(&o, out, out_len - 2u));
                s = urdos_domain_session_of(&card, 0u);
                CHECK(s != NULL);
                if (s == NULL) {
                    continue;
                }
                /* Clause 4.7: C_MAC and R_MAC (and with '3C' C_DECRYPTION and R_ENCRYPTION), never AUTHENTICATED. */
                CHECK_EQ_U(urdos_scp03_level(s),
                           (q == 0u) ? (URDOS_SCP03_C_MAC | URDOS_SCP03_R_MAC)
                                     : (URDOS_SCP03_C_MAC | URDOS_SCP03_C_DECRYPTION | URDOS_SCP03_R_MAC | URDOS_SCP03_R_ENCRYPTION));
                CHECK(memcmp(s->s_mac, o.s_mac, o.key_len) == 0 && memcmp(s->s_enc, o.s_enc, o.key_len) == 0 &&
                      memcmp(s->s_rmac, o.s_rmac, o.key_len) == 0);
                /* Clause 5.3.2: the first command's C-MAC over the receipt: GET DATA 'E0' taken, twice. */
                CHECK_EQ_U(oce_command(&o, 0xCAu, 0x00u, 0xE0u) & 0xFF00u, 0x6100u);
                CHECK_EQ_U(oce_command(&o, 0xCAu, 0x00u, 0xE0u) & 0xFF00u, 0x6100u);
                /*
                 * The session authenticates the card alone: GPCS v2.4 Table 11-2's AUTHENTICATED commands refused ('6982')
                 * though their C-MAC verifies: PUT KEY, STORE DATA, INSTALL, DELETE; SET STATUS, GET STATUS and LOAD not taken.
                 */
                if (l == 0u && ids == 0u) {
                    unsigned sw;

                    CHECK_EQ_U(oce_command(&o, 0xD8u, 0x00u, 0x81u), 0x6982u);
                    CHECK_EQ_U(oce_command(&o, 0xE2u, 0x90u, 0x00u), 0x6982u);
                    CHECK_EQ_U(oce_command(&o, 0xE6u, 0x0Cu, 0x00u), 0x6982u);
                    CHECK_EQ_U(oce_command(&o, 0xE4u, 0x00u, 0x00u), 0x6982u);
                    sw = oce_command(&o, 0xF0u, 0x80u, 0x0Fu);
                    CHECK(sw != 0x9000u && (sw & 0xFF00u) != 0x6100u);
                    sw = oce_command(&o, 0xF2u, 0x80u, 0x00u);
                    CHECK(sw != 0x9000u && (sw & 0xFF00u) != 0x6100u);
                    sw = oce_command(&o, 0xE8u, 0x80u, 0x00u);
                    CHECK(sw != 0x9000u && (sw & 0xFF00u) != 0x6100u);
                    /* The session goes on. */
                    CHECK_EQ_U(oce_command(&o, 0xCAu, 0x00u, 0xE0u) & 0xFF00u, 0x6100u);
                }
                /* Clause 4.4: no BEGIN R-MAC SESSION in SCP11 ('69 85'); a command without the C-MAC aborts it. */
                CHECK_EQ_U(urdos_scp03_begin_rmac(s, 0x10u, 0x01u, (const uint8_t[]){ 0x00u }, 1u), 0x6985u);
                CHECK_EQ_U(run_hex("80CA00E000"), 0x6982u);
            }
        }
    }
    printf("scp11: SCP11b sessions at '34' and '3C', AES-128, -192, -256, with and without the Host and Card IDs: the receipt, "
           "the session keys, the level without AUTHENTICATED, two commands on the receipt's chaining value, PUT KEY, STORE DATA, INSTALL, DELETE, SET STATUS, GET STATUS, LOAD refused\n");
}

/*
 * A32: GP Amendment F v1.4 Table 4-1 (page 23) b7, S16 mode. The MNO-SD given '81' { '03' '61' } (Amendment D v1.2 Table
 * 5-1 b1) has one mode for its secure channels: its SCP11 "i" in the recognition data carries b7, and an SCP11b session
 * takes commands with all 16 octets of the C-MAC over the receipt (Amendment D v1.2 clause 6.2.4) and its responses carry
 * an R-MAC of 16 (clause 6.2.5); a C-MAC of 8, S8's, is a security error. Without the parameter the same session is S8.
 */
static unsigned oce_command_s16(oce *o, uint8_t ins, uint8_t p1, uint8_t p2)
{
    uint8_t apdu[22] = { 0x84u, 0x00u, 0x00u, 0x00u, 0x10u };
    uint8_t input[16 + 5];
    uint8_t mac[16];

    apdu[1] = ins;
    apdu[2] = p1;
    apdu[3] = p2;
    memcpy(input, o->chaining, 16u);
    memcpy(&input[16], apdu, 5u);
    CHECK(urdos_aes_cmac(o->s_mac, o->key_len, input, sizeof(input), mac, sizeof(mac)));
    memcpy(o->chaining, mac, 16u);
    memcpy(&apdu[5], mac, 16u);
    apdu[21] = 0x00u;
    return run(apdu, sizeof(apdu));
}

static void test_scp11b_s16(void)
{
    oce o;
    unsigned mode;

    for (mode = 0u; mode < 2u; mode++) {
        urdos_sd_install_params p;
        urdos_scp03 *s;

        scp11_card(URDOS_SD_ACCESS_ANY);
        if (mode == 1u) {
            CHECK(urdos_sd_install_params_read(card.fs, 0u, true, &p));
            p.kept = true;
            p.scp_count = 1u;
            p.scp[0][0] = 0x03u;
            p.scp[0][1] = 0x61u;
            test_work_begins();
            CHECK_EQ_U(urdos_sd_install_params_write(card.fs, 0u, &p), URDOS_FS_OK);
            test_work_ends();
        }
        CHECK_EQ_U(urdos_scp11_i_of(card.fs, false, 0u), (unsigned)(urdos_scp11_i(card.fs, 0u) | (mode == 1u ? URDOS_SCP11_I_S16 : 0u)));
        CHECK(urdos_scp11_i(card.fs, 0u) != 0u);
        CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
        oce_request(&o, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
        CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, o.data, o.data_len), 0x9000u);
        CHECK(oce_session(&o, out, out_len - 2u));
        s = urdos_domain_session_of(&card, 0u);
        CHECK(s != NULL);
        if (s == NULL) {
            continue;
        }
        CHECK_EQ_U(urdos_scp03_s_len(s->i), mode == 1u ? 16u : 8u);
        if (mode == 1u) {
            uint8_t input[16 + 64];
            uint8_t rmac[16];
            size_t n;

            /* GET DATA 'E0' with a C-MAC of 16: taken, its response ('61xx', fetched) R-MACed with all 16 octets. */
            n = oce_command_s16(&o, 0xCAu, 0x00u, 0xE0u);
            CHECK_EQ_U(n & 0xFF00u, 0x6100u);
            n &= 0xFFu;
            {
                char get[16];

                (void)snprintf(get, sizeof(get), "00C00000%02X", (unsigned)n);
                CHECK_EQ_U(run_hex(get), 0x9000u);
            }
            CHECK(out_len >= 2u + 16u && out_len - 2u - 16u <= 62u);
            if (out_len >= 2u + 16u && out_len - 2u - 16u <= 62u) {
                n = out_len - 2u - 16u;
                memcpy(input, o.chaining, 16u);
                memcpy(&input[16], out, n);
                input[16u + n] = 0x90u;
                input[17u + n] = 0x00u;
                CHECK(urdos_aes_cmac(o.s_rmac, o.key_len, input, 18u + n, rmac, sizeof(rmac)));
                CHECK(memcmp(rmac, &out[n], 16u) == 0);
            }
            /* S8's C-MAC of 8 in an S16 session: '6982', the session aborted. */
            CHECK_EQ_U(oce_command(&o, 0xCAu, 0x00u, 0xE0u), 0x6982u);
        } else {
            CHECK_EQ_U(oce_command(&o, 0xCAu, 0x00u, 0xE0u) & 0xFF00u, 0x6100u);
        }
    }
    printf("scp11: Amendment F v1.4 Table 4-1 b7, an SCP11b session of an S16 domain ('81' '03' '61'): C-MAC and R-MAC of 16, a C-MAC of 8 "
           "refused; the same domain without the parameter in S8\n");
}

static void test_scp11b_refusals(void)
{
    oce o;
    uint8_t bad[128];

    scp11_card(URDOS_SD_ACCESS_ANY);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    oce_request(&o, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    /* Table 6-25 '6A88': no SK.SD.ECKA at the KVN, KID '11' (SCP11a's), a KVN that is no SCP11 one. */
    CHECK_EQ_U(internal_authenticate(0x19u, URDOS_SCP11_KID_SD_B, o.data, o.data_len), 0x6A88u);
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x6A88u);
    CHECK_EQ_U(internal_authenticate(0x30u, URDOS_SCP11_KID_SD_B, o.data, o.data_len), 0x6A88u);
    /* P1 or P2 b8: '6A86'. */
    CHECK_EQ_U(internal_authenticate(0x98u, URDOS_SCP11_KID_SD_B, o.data, o.data_len), 0x6A86u);
    CHECK_EQ_U(internal_authenticate(KVN, 0x93u, o.data, o.data_len), 0x6A86u);
    /* Table 6-23: the values the SD verifies ('6A80'). */
    memcpy(bad, o.data, o.data_len);
    bad[8] = URDOS_SCP11_QUALIFIER_C_DEC;
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, bad, o.data_len), 0x6A80u);
    memcpy(bad, o.data, o.data_len);
    bad[11] = 0x80u;
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, bad, o.data_len), 0x6A80u);
    memcpy(bad, o.data, o.data_len);
    bad[14] = 20u;
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, bad, o.data_len), 0x6A80u);
    memcpy(bad, o.data, o.data_len);
    bad[4] = 0x03u;
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, bad, o.data_len), 0x6A80u);
    memcpy(bad, o.data, o.data_len);
    bad[5] = 0x01u;
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, bad, o.data_len), 0x6A80u);
    memcpy(bad, o.data, o.data_len);
    bad[5] = 0x04u; /* b3 without '84' */
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, bad, o.data_len), 0x6A80u);
    memcpy(bad, o.data, o.data_len);
    bad[o.data_len - 1u] ^= 0x01u; /* a point off the curve */
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, bad, o.data_len), 0x6A80u);
    memcpy(bad, o.data, o.data_len);
    bad[o.crt_len + 3u] = 0x02u; /* not uncompressed */
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, bad, o.data_len), 0x6A80u);
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, o.data, o.data_len - 1u), 0x6A80u);
    oce_request(&o, URDOS_SCP11_QUALIFIER_MAC, 16u, true);
    memcpy(bad, o.data, o.data_len);
    bad[5] = 0x00u; /* '84' without b3 */
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, bad, o.data_len), 0x6A80u);
    CHECK(urdos_domain_session_of(&card, 0u) == NULL);
    /* Clause 5.3.3: access '02' ("only if an application associated with the SD ... is the selected"): the SD itself is not. */
    scp11_card(URDOS_SD_ACCESS_APPLICATIONS);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    oce_request(&o, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, o.data, o.data_len), 0x6985u);
    /* Access '01' (the SD holding the keys is the one selected): taken. With the IDs and no SIN or SDIN stored: '6A88'
     * (Table 6-25: "SK.SD.ECKA / PK.OCE.ECKA / SIN / SDIN"); without the IDs nothing is missing. */
    scp11_card_ids(URDOS_SD_ACCESS_DOMAIN, false);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    oce_request(&o, URDOS_SCP11_QUALIFIER_MAC, 16u, true);
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, o.data, o.data_len), 0x6A88u);
    oce_request(&o, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, o.data, o.data_len), 0x9000u);
    printf("scp11: INTERNAL AUTHENTICATE's refusals: '6A88' for the key, '6A86' for b8, '6A80' for nine values of the request, "
           "'6985' for an access condition, '6A88' for the identifiers\n");
}

/* Clause 6.6.1: INTERNAL AUTHENTICATE ends the SCP03 session on the channel; a secured class '84' 88 is no command of it. */
static void test_scp11b_ends_scp03(void)
{
    oce o;
    urdos_scp03 *s;

    scp11_card(URDOS_SD_ACCESS_ANY);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    /* An SCP03 session at C-MAC, open: INITIALIZE UPDATE, then EXTERNAL AUTHENTICATE with its C-MAC (Amendment D v1.1.2 6.2.3). */
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    CHECK_EQ_U(run_hex("00C000001D"), 0x9000u);
    s = urdos_domain_session_of(&card, 0u);
    CHECK(s != NULL);
    if (s != NULL) {
        uint8_t ea[21] = { 0x84u, 0x82u, 0x01u, 0x00u, 0x10u };
        uint8_t input[16u + 13u];
        uint8_t mac[16];

        memcpy(&ea[5], s->host_cryptogram, 8u);
        memset(input, 0, 16u);
        memcpy(&input[16], ea, 13u);
        CHECK(urdos_aes_cmac(s->s_mac, s->key_len, input, sizeof(input), mac, sizeof(mac)));
        memcpy(&ea[13], mac, 8u);
        CHECK_EQ_U(run(ea, sizeof(ea)), 0x9000u);
        CHECK_EQ_U(urdos_scp03_level(s), URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    }
    /* INTERNAL AUTHENTICATE without a C-MAC in it: the SCP03 session is terminated first, not checked against. */
    oce_request(&o, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, o.data, o.data_len), 0x9000u);
    CHECK(oce_session(&o, out, out_len - 2u));
    s = urdos_domain_session_of(&card, 0u);
    CHECK(s != NULL && s->protocol == URDOS_SCP11_IDENTIFIER);
    CHECK_EQ_U(oce_command(&o, 0xCAu, 0x00u, 0xE0u) & 0xFF00u, 0x6100u);
    /* A second INTERNAL AUTHENTICATE ends the first session and makes a new one. */
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, o.data, o.data_len), 0x9000u);
    CHECK(oce_session(&o, out, out_len - 2u));
    CHECK_EQ_U(oce_command(&o, 0xCAu, 0x00u, 0xE0u) & 0xFF00u, 0x6100u);
    /* With no domain selected (the USIM by name, which ends the session) the instruction is none ('6D00'). */
    CHECK_EQ_U(run_hex("00A4040C0CA0000000871002FF49FF0589"), 0x9000u);
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, o.data, o.data_len), 0x6D00u);
    printf("scp11: INTERNAL AUTHENTICATE ends an open SCP03 session and an SCP11b session before it; none without a domain selected\n");
}

/*
 * The SCP11 certificate store (clauses 6.2 and 6.7): kept beside SK.SD.ECKA, given back by GET DATA 'BF21' through the
 * card (a case 4 command), '6A88' for a key that is not there, '6A80' for what is not '7F21' objects; not in 'E0'; gone
 * when its SK.SD.ECKA is replaced.
 */
static void test_scp11_certificates(void)
{
    uint8_t store[3u + 3u + 40u];
    uint8_t apdu[12] = { 0x80u, 0xCAu, 0xBFu, 0x21u, 0x06u, 0xA6u, 0x04u, 0x83u, 0x02u, URDOS_SCP11_KID_SD_B, KVN, 0x00u };
    urdos_sd_record r;
    unsigned sw;
    size_t i;

    store[0] = 0xBFu;
    store[1] = 0x21u;
    store[2] = 43u;
    store[3] = 0x7Fu;
    store[4] = 0x21u;
    store[5] = 40u;
    for (i = 0u; i < 40u; i++) {
        store[6u + i] = (uint8_t)(0x30u + i);
    }
    scp11_card(URDOS_SD_ACCESS_ANY);
    test_work_begins();
    CHECK_EQ_U(urdos_scp11_store_certificates(card.fs, MNO, URDOS_SCP11_KID_SD_B, KVN, store, sizeof(store)), URDOS_SW_OK);
    CHECK_EQ_U(urdos_scp11_store_certificates(card.fs, MNO, URDOS_SCP11_KID_SD_A, KVN, store, sizeof(store)), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    store[3] = 0x7Eu;
    CHECK_EQ_U(urdos_scp11_store_certificates(card.fs, MNO, URDOS_SCP11_KID_SD_B, KVN, store, sizeof(store)), URDOS_SW_INCORRECT_DATA);
    store[3] = 0x7Fu;
    test_work_ends();
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    sw = run(apdu, sizeof(apdu));
    CHECK_EQ_U(sw, 0x6100u | (unsigned)sizeof(store));
    CHECK_EQ_U(run_hex("00C000002E"), 0x9000u);
    CHECK(out_len == sizeof(store) + 2u && memcmp(out, store, sizeof(store)) == 0);
    apdu[10] = 0x19u;
    CHECK_EQ_U(run(apdu, sizeof(apdu)), 0x6A88u);
    /* 'E0': SK.SD.ECKA listed ('C0' with '13' '18'), the store (KID + '80') not. */
    /* A case 2 command out of a session: '6C xx', then again with that Le. */
    sw = run_hex("80CA00E000");
    CHECK_EQ_U(sw & 0xFF00u, 0x6C00u);
    {
        char get[16];
        bool key = false;
        bool other = false;

        snprintf(get, sizeof(get), "80CA00E0%02X", sw & 0xFFu);
        CHECK_EQ_U(run_hex(get), 0x9000u);
        for (i = 0u; i + 3u < out_len; i++) {
            if (out[i] == 0xC0u && out[i + 3u] == KVN) {
                key = key || out[i + 2u] == URDOS_SCP11_KID_SD_B;
                other = other || out[i + 2u] == (URDOS_SCP11_KID_SD_B | 0x80u);
            }
        }
        CHECK(key && !other);
    }
    /* Clause 6.7: "When the SK.SD.ECKA is deleted or replaced, the SCP11 certificate store shall be automatically deleted". */
    test_work_begins();
    CHECK(urdos_sd_record_read(card.fs, MNO, KVN, URDOS_SCP11_KID_SD_B, &r));
    CHECK_EQ_U(urdos_sd_record_write(card.fs, MNO, &r), URDOS_FS_OK);
    test_work_ends();
    apdu[10] = KVN;
    CHECK_EQ_U(run(apdu, sizeof(apdu)), 0x6A88u);
    test_work_begins();
    CHECK_EQ_U(urdos_scp11_store_certificates(card.fs, MNO, URDOS_SCP11_KID_SD_B, KVN, store, sizeof(store)), URDOS_SW_OK);
    CHECK_EQ_U(urdos_sd_record_delete(card.fs, MNO, KVN, URDOS_SCP11_KID_SD_B), URDOS_FS_OK);
    test_work_ends();
    CHECK(!urdos_sd_record_read(card.fs, MNO, KVN, (uint8_t)(URDOS_SCP11_KID_SD_B | 0x80u), &r));
    urdos_wipe(&r, sizeof(r));
    printf("scp11: the certificate store kept, GET DATA 'BF21' through the card, '6A88' and '6A80', not in 'E0', gone with its key\n");
}

/* ---- SCP11a: PERFORM SECURITY OPERATION and MUTUAL AUTHENTICATE (clauses 6.4, 6.5) ---- */

/* The CA's key, the OCE's static key and its certificates: Python's cryptography (tools/vectors/scp11.py). */
#include "vectors/scp11.inc"

static const uint8_t SD_ELF[7] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x53u, 0x50u };
static const uint8_t SD_MODULE[8] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x53u, 0x50u, 0x41u };
static const uint8_t OWNED_SD[8] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x00u, 0x00u, 0x0Bu };

/* A key record of `domain`: one ECC key ('B0' point or 'B1' scalar) and 'F0' '00'. */
static void ecc_record(uint8_t domain, uint8_t version, uint8_t id, uint8_t type, const uint8_t *value, size_t len)
{
    urdos_sd_record r;

    memset(&r, 0, sizeof(r));
    r.version = version;
    r.id = id;
    r.count = 2u;
    memcpy(r.values, value, len);
    r.c[0].type = type;
    r.c[0].len = (uint16_t)len;
    r.c[1].type = URDOS_KEY_ECC_REFERENCE;
    r.c[1].len = 1u;
    r.c[1].at = (uint16_t)len;
    r.values[len] = 0x00u;
    r.values_len = (uint16_t)(len + 1u);
    test_work_begins();
    CHECK_EQ_U(urdos_sd_record_write(card.fs, domain, &r), URDOS_FS_OK);
    test_work_ends();
}

static unsigned scp11_apdu(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    uint8_t apdu[5u + 255u];
    unsigned sw;

    apdu[0] = 0x80u;
    apdu[1] = ins;
    apdu[2] = p1;
    apdu[3] = p2;
    apdu[4] = (uint8_t)len;
    memcpy(&apdu[5], data, len);
    sw = run(apdu, 5u + len);
    if ((sw & 0xFF00u) == 0x6100u) {
        char get[16];

        snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    return sw;
}

/* A certificate of the vectors submitted with PERFORM SECURITY OPERATION to PK.CA-KLOC.ECDSA at (KVN, `kid`). */
static unsigned pso(const char *hex, uint8_t p1, uint8_t p2)
{
    uint8_t cert[255];
    size_t n = hex_bytes(hex, cert, sizeof(cert));

    return scp11_apdu(0x2Au, p1, p2, cert, n);
}

/*
 * An SSD installed by the MNO-SD (INSTALL [for install and make selectable], GPCS v2.4 Table 11-49) whose 'B6' carries the
 * Application Provider Identifier '5F20' of the owner's certificate (clause 4.7); its SK.SD.ECKA '11' and PK.CA-KLOC.ECDSA
 * '10' at KVN '18'; selected on channel 0. Its index, or 0xFF.
 */
static uint8_t owned_card(void)
{
    uint8_t d[96];
    uint8_t provider[16];
    uint8_t ca_q[65];
    uint8_t answer[URDOS_RESPONSE_MAX];
    size_t pl = hex_bytes(SCP11_OWNER, provider, sizeof(provider));
    size_t n = 0u;
    urdos_sd_call call;
    urdos_command cmd;
    urdos_response resp;
    urdos_sd sd;
    uint8_t index;
    uint8_t found = 0xFFu;
    char select[40];

    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD | TEST_IMAGE_SECOND_PROFILE);
    d[n++] = (uint8_t)sizeof(SD_ELF);
    memcpy(&d[n], SD_ELF, sizeof(SD_ELF));
    n += sizeof(SD_ELF);
    d[n++] = (uint8_t)sizeof(SD_MODULE);
    memcpy(&d[n], SD_MODULE, sizeof(SD_MODULE));
    n += sizeof(SD_MODULE);
    d[n++] = (uint8_t)sizeof(OWNED_SD);
    memcpy(&d[n], OWNED_SD, sizeof(OWNED_SD));
    n += sizeof(OWNED_SD);
    d[n++] = 1u;
    d[n++] = 0x80u;
    /* Install parameters: 'C9' empty, 'B6' { '5F20' the provider }. */
    d[n++] = (uint8_t)(2u + 2u + 3u + pl);
    d[n++] = 0xC9u;
    d[n++] = 0x00u;
    d[n++] = 0xB6u;
    d[n++] = (uint8_t)(3u + pl);
    d[n++] = 0x5Fu;
    d[n++] = 0x20u;
    d[n++] = (uint8_t)pl;
    memcpy(&d[n], provider, pl);
    n += pl;
    d[n++] = 0x00u;
    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP80;
    call.key_version = 0x02u;
    call.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    call.response_room = URDOS_RESPONSE_MAX;
    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = 0xE6u;
    cmd.p1 = 0x0Cu;
    cmd.has_p3 = true;
    cmd.p3 = (uint8_t)n;
    cmd.data = d;
    cmd.data_len = (uint16_t)n;
    resp.buf = answer;
    resp.len = 0u;
    test_work_begins();
    CHECK_EQ_U(urdos_sd_install(&card, &call, &cmd, &resp), URDOS_SW_OK);
    test_work_ends();
    for (index = 1u; index < URDOS_SD_MAX; index++) {
        if (urdos_sd_read(card.fs, index, &sd) && sd.aid_len == sizeof(OWNED_SD) && memcmp(sd.aid, OWNED_SD, sizeof(OWNED_SD)) == 0) {
            found = index;
        }
    }
    CHECK(found != 0xFFu);
    if (found == 0xFFu) {
        return found;
    }
    CHECK_EQ_U(hex_bytes(SCP11_CA_Q, ca_q, sizeof(ca_q)), 65u);
    ecc_record(found, KVN, URDOS_SCP11_KID_SD_A, URDOS_KEY_ECC_PRIVATE, SK_SD, sizeof(SK_SD));
    ecc_record(found, KVN, URDOS_SCP11_KID_CA_KLOC, URDOS_KEY_ECC_PUBLIC, ca_q, sizeof(ca_q));
    snprintf(select, sizeof(select), "00A4040008A00000015100000B");
    CHECK_EQ_U(run_hex(select) & 0xFF00u, 0x6100u);
    return found;
}

static void test_scp11a(void)
{
    uint8_t oce_d[32];
    uint8_t cert[255];
    size_t n;
    oce o;
    urdos_scp03 *s;
    uint8_t ca_q[65];

    CHECK_EQ_U(hex_bytes(SCP11_OCE_D, oce_d, sizeof(oce_d)), 32u);
    /* The owner's certificate ('5F20' the Application Provider Identifier INSTALL kept): AUTHENTICATED, C_MAC and R_MAC. */
    if (owned_card() == 0xFFu) {
        return;
    }
    CHECK_EQ_U(pso(SCP11_CERT_OWNER, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    oce_request_of(&o, URDOS_SCP11_VARIANT_A, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x9000u);
    CHECK(oce_session_with(&o, out, out_len - 2u, oce_d));
    s = urdos_domain_session_of(&card, 0u);
    CHECK(s != NULL && urdos_scp03_level(s) == (URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC | URDOS_SCP03_R_MAC));
    CHECK_EQ_U(oce_command(&o, 0xCAu, 0x00u, 0xE0u) & 0xFF00u, 0x6100u);
    /* An AUTHENTICATED session reaches DELETE's own checks (no data '6A80'), not '6982'. */
    CHECK_EQ_U(oce_command(&o, 0xE4u, 0x00u, 0x00u), 0x6A80u);
    /* PK.OCE.ECKA was the MUTUAL AUTHENTICATE's alone: a second one '6985' ("Conditions of use not satisfied"). */
    oce_request_of(&o, URDOS_SCP11_VARIANT_A, URDOS_SCP11_QUALIFIER_ENC, 32u, false);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x6985u);
    /* At '3C' AES-256 after a new PERFORM SECURITY OPERATION. */
    CHECK_EQ_U(pso(SCP11_CERT_OWNER, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x9000u);
    CHECK(oce_session_with(&o, out, out_len - 2u, oce_d));
    /* Another subject: ANY_AUTHENTICATED (its bit, GPCS v2.4 Table 10-1), which no command of Table 11-2 takes: DELETE '6982'. */
    CHECK_EQ_U(run_hex("00A4040008A00000015100000B") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(pso(SCP11_CERT_OTHER, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    oce_request_of(&o, URDOS_SCP11_VARIANT_A, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x9000u);
    CHECK(oce_session_with(&o, out, out_len - 2u, oce_d));
    s = urdos_domain_session_of(&card, 0u);
    CHECK(s != NULL && urdos_scp03_level(s) == (URDOS_SCP03_ANY_AUTHENTICATED | URDOS_SCP03_C_MAC | URDOS_SCP03_R_MAC));
    CHECK_EQ_U(oce_command(&o, 0xE4u, 0x00u, 0x00u), 0x6982u);
    /* The MNO-SD, made with the image and not by INSTALL, keeps no Application Provider Identifier: no owner. */
    scp11_card(URDOS_SD_ACCESS_ANY);
    CHECK_EQ_U(hex_bytes(SCP11_CA_Q, ca_q, sizeof(ca_q)), 65u);
    ecc_record(MNO, KVN, URDOS_SCP11_KID_SD_A, URDOS_KEY_ECC_PRIVATE, SK_SD, sizeof(SK_SD));
    ecc_record(MNO, KVN, URDOS_SCP11_KID_CA_KLOC, URDOS_KEY_ECC_PUBLIC, ca_q, sizeof(ca_q));
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(pso(SCP11_CERT_OWNER, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x9000u);
    CHECK(oce_session_with(&o, out, out_len - 2u, oce_d));
    s = urdos_domain_session_of(&card, 0u);
    CHECK(s != NULL && urdos_scp03_level(s) == (URDOS_SCP03_ANY_AUTHENTICATED | URDOS_SCP03_C_MAC | URDOS_SCP03_R_MAC));
    /* Table 6-15, out of a session (a selection ends the one above): a signature that does not verify '6600'; Key Usage '82'
     * '6A80'; 'BF20' taken since SCP11c is built ('6A81' is for a card without the authorization mechanism, clause
     * 6.4.2.4); no CA key '6A88'; b8 '6A86'. */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(pso(SCP11_CERT_BAD, KVN, URDOS_SCP11_KID_CA_KLOC), 0x6600u);
    CHECK_EQ_U(pso(SCP11_CERT_USAGE_82, KVN, URDOS_SCP11_KID_CA_KLOC), 0x6A80u);
    CHECK_EQ_U(pso(SCP11_CERT_BF20, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    CHECK_EQ_U(pso(SCP11_CERT_OWNER, KVN, 0x20u), 0x6A88u);
    /* GP5: P2 b8 is a chain now (Table 4-1 b4): CERT.OCE.ECKA's usage '00 80' as an intermediate certificate '6A80'. */
    CHECK_EQ_U(pso(SCP11_CERT_OWNER, KVN, URDOS_SCP11_KID_CA_KLOC | 0x80u), 0x6A80u);
    /* P1 b8 is a certificate's first part now (Table 6-8; test_scp11_certificate_parts): kept, '9000', nothing done. */
    CHECK_EQ_U(pso(SCP11_CERT_OWNER, KVN | 0x80u, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    CHECK_EQ_U(out_len, 2u);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u); /* the selection ends that chain */
    n = hex_bytes(SCP11_CERT_OWNER, cert, sizeof(cert));
    cert[n - 80u] ^= 0x01u; /* inside the point Q: the signature no longer verifies */
    CHECK_EQ_U(scp11_apdu(0x2Au, KVN, URDOS_SCP11_KID_CA_KLOC, cert, n), 0x6600u);
    /* MUTUAL AUTHENTICATE with nothing before it '6985'; with SCP11b's KID '6A88'; with SCP11b's variant '6A80'. */
    oce_request_of(&o, URDOS_SCP11_VARIANT_A, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x6985u);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_B, o.data, o.data_len), 0x6A88u);
    oce_request_of(&o, URDOS_SCP11_VARIANT_B, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x6A80u);
    /* A selection between them drops PK.OCE.ECKA. */
    CHECK_EQ_U(pso(SCP11_CERT_OWNER, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    oce_request_of(&o, URDOS_SCP11_VARIANT_A, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x6985u);
    printf("scp11: SCP11a: CERT.OCE.ECKA of Python's cryptography verified, the receipt over ShSee || ShSss, AUTHENTICATED for the "
           "subject INSTALL's 'B6' named and not for another or at the MNO-SD, PK.OCE.ECKA used once and dropped at a selection, "
           "'6600', '6A80', '6A88', '6A86', '6985'\n");
}

/*
 * A certificate over several commands, GP Amendment F v1.2 Table 6-8 ("If the certificate
 * doesn't exceed 255 bytes ... b8 ... 0 (Last command). Otherwise, bit 8 shall be set to 1 (More command(s)) until the last
 * block of the certificate") and Table 6-10. `cuts` the lengths of the parts but the last (0 ends the list).
 */
static unsigned pso_parts(const uint8_t *cert, size_t n, uint8_t kvn, uint8_t kid, const size_t *cuts)
{
    size_t at = 0u;
    unsigned sw;
    unsigned guard;

    for (guard = 0u; guard < 16u && cuts[guard] != 0u; guard++) {
        sw = scp11_apdu(0x2Au, (uint8_t)(kvn | 0x80u), kid, &cert[at], cuts[guard]);
        if (sw != 0x9000u || out_len != 2u) {
            return sw | 0x10000u; /* a part answered other than '90 00' with no data */
        }
        at += cuts[guard];
    }
    return scp11_apdu(0x2Au, kvn, kid, &cert[at], n - at);
}

/*
 * The same inside a session at C-MAC: the non-segmented command's C-MAC over the MAC chaining value, the header with P1 of
 * the last part, Lc of the data with its C-MAC (on three octets above 255, GPCS v2.4 clause 11.1.5.1 and Amendment D
 * v1.1.2 as core/src/sd_chain.c has them) and the data; its data field and C-MAC cut into parts of `first` and the rest.
 */
static unsigned pso_parts_wrapped(oce *o, const uint8_t *cert, size_t n, uint8_t kvn, uint8_t kid, size_t first)
{
    static uint8_t whole[600];
    static uint8_t input[16u + 7u + 600u];
    uint8_t apdu[5u + 255u + 1u];
    uint8_t mac[16];
    size_t in = 0u;
    size_t total = n + 8u;
    unsigned sw;

    if (n + 8u > sizeof(whole) || first == 0u || first >= total || first > 255u || total - first > 255u) {
        return 0u;
    }
    memcpy(input, o->chaining, 16u);
    in = 16u;
    input[in++] = 0x84u;
    input[in++] = 0x2Au;
    input[in++] = kvn;
    input[in++] = kid;
    if (total > 255u) {
        input[in++] = 0x00u;
        input[in++] = (uint8_t)(total >> 8);
    }
    input[in++] = (uint8_t)total;
    memcpy(&input[in], cert, n);
    CHECK(urdos_aes_cmac(o->s_mac, o->key_len, input, in + n, mac, sizeof(mac)));
    memcpy(o->chaining, mac, 16u);
    memcpy(whole, cert, n);
    memcpy(&whole[n], mac, 8u);
    apdu[0] = 0x84u;
    apdu[1] = 0x2Au;
    apdu[2] = (uint8_t)(kvn | 0x80u);
    apdu[3] = kid;
    apdu[4] = (uint8_t)first;
    memcpy(&apdu[5], whole, first);
    sw = run(apdu, 5u + first);
    if (sw != 0x9000u) {
        return sw | 0x10000u;
    }
    apdu[2] = kvn;
    apdu[4] = (uint8_t)(total - first);
    memcpy(&apdu[5], &whole[first], total - first);
    apdu[5u + total - first] = 0x00u;
    return run(apdu, 6u + total - first);
}

/*
 * The '64' of SCP11 in the domain's recognition data (GET DATA '66'), GP Amendment F v1.2 Table 4-1 in the OID's
 * last octet: the owned SSD with SK.SD.ECKA '11' '09' (SCP11a, chains); with '13' and '15' too '3B'; the SCP03 and SCP80
 * '64' before it as they were.
 */
static bool taken(unsigned sw);

/* The domain's recognition data as GET DATA '66' answers it (core/src/sd_cmd.c urdos_sd_write_recognition): its length, 0 for none. */
static size_t recognition_of(uint8_t domain, uint8_t *buf, size_t cap, const uint8_t **data)
{
    urdos_der_out w;
    size_t len = 0u;

    urdos_der_out_begin(&w, buf, cap);
    if (!urdos_sd_write_recognition(&w, &card, domain, false)) {
        return 0u;
    }
    *data = urdos_der_out_data(&w, &len);
    return (*data == NULL) ? 0u : len;
}

/* Whether `want` is in the recognition data; *before, whether `first` comes ahead of it. */
static bool recognition_has(uint8_t domain, const uint8_t *want, size_t want_len, const uint8_t *first, size_t first_len, bool *before)
{
    uint8_t buf[300];
    const uint8_t *data = NULL;
    size_t len = recognition_of(domain, buf, sizeof(buf), &data);
    size_t i;
    bool found = false;

    *before = false;
    for (i = 0u; data != NULL && i + want_len <= len && !found; i++) {
        found = memcmp(&data[i], want, want_len) == 0;
        *before = *before || (!found && i + first_len <= len && memcmp(&data[i], first, first_len) == 0);
    }
    return found;
}

static void test_scp11_recognition(void)
{
    static const uint8_t scp03[] = { 0x64u, 0x0Bu, 0x06u, 0x09u, 0x2Au, 0x86u, 0x48u, 0x86u, 0xFCu, 0x6Bu, 0x04u, 0x03u };
    uint8_t want[13] = { 0x64u, 0x0Bu, 0x06u, 0x09u, 0x2Au, 0x86u, 0x48u, 0x86u, 0xFCu, 0x6Bu, 0x04u, 0x11u, 0x09u };
    uint8_t domain = owned_card();
    bool scp03_first = false;
    unsigned sw;

    if (domain == 0xFFu) {
        return;
    }
    CHECK_EQ_U(urdos_scp11_i(urdos_domain_fs(&card, false), domain), 0x09u);
    CHECK(recognition_has(domain, want, sizeof(want), scp03, sizeof(scp03), &scp03_first));
    CHECK(scp03_first);
    /* The MNO-SD holds no SK.SD.ECKA: no '64' of SCP11, its recognition data as before. */
    CHECK_EQ_U(urdos_scp11_i(urdos_domain_fs(&card, false), MNO), 0u);
    CHECK(!recognition_has(MNO, want, 12u, scp03, sizeof(scp03), &scp03_first));
    ecc_record(domain, KVN, URDOS_SCP11_KID_SD_B, URDOS_KEY_ECC_PRIVATE, SK_SD, sizeof(SK_SD));
    ecc_record(domain, KVN, URDOS_SCP11_KID_SD_C, URDOS_KEY_ECC_PRIVATE, SK_SD, sizeof(SK_SD));
    want[12] = 0x3Bu;
    CHECK_EQ_U(urdos_scp11_i(urdos_domain_fs(&card, false), domain), 0x3Bu);
    CHECK(recognition_has(domain, want, sizeof(want), scp03, sizeof(scp03), &scp03_first));
    sw = run_hex("80CA006600");
    printf("scp11: the '64' of SCP11 in the recognition data with the domain's \"i\" ('09', then '3B'); GET DATA '66' at the owned "
           "SSD outside a session %04X\n", sw);
}

static void test_scp11_certificate_parts(void)
{
    static uint8_t cert[600];
    static uint8_t other[600];
    static const size_t two[] = { 100u, 0u };
    static const size_t three[] = { 60u, 60u, 0u };
    static const size_t big[] = { 250u, 250u, 250u, 250u, 0u };
    size_t n;
    size_t m;
    uint8_t oce_d[32];
    oce o;
    urdos_scp03 *s;

    CHECK_EQ_U(hex_bytes(SCP11_OCE_D, oce_d, sizeof(oce_d)), 32u);
    if (owned_card() == 0xFFu) {
        return;
    }
    n = hex_bytes(SCP11_CERT_OWNER, cert, sizeof(cert));
    /* In two parts and in three: '9000' for each, and MUTUAL AUTHENTICATE then opens the owner's session. */
    CHECK_EQ_U(pso_parts(cert, n, KVN, URDOS_SCP11_KID_CA_KLOC, two), 0x9000u);
    oce_request_of(&o, URDOS_SCP11_VARIANT_A, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x9000u);
    CHECK(oce_session_with(&o, out, out_len - 2u, oce_d));
    s = urdos_domain_session_of(&card, 0u);
    CHECK(s != NULL && urdos_scp03_level(s) == (URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC | URDOS_SCP03_R_MAC));
    /*
     * Inside that session at C-MAC ("This command does not terminate an ongoing secure channel session", clause 6.4.1):
     * the certificate over 255 octets (its '73') in two wrapped parts, the C-MAC over the whole; then a new
     * MUTUAL AUTHENTICATE with it.
     */
    m = hex_bytes(SCP11_CERT_LONG, other, sizeof(other));
    CHECK(m > 255u);
    CHECK(taken(pso_parts_wrapped(&o, other, m, KVN, URDOS_SCP11_KID_CA_KLOC, 200u)));
    oce_request_of(&o, URDOS_SCP11_VARIANT_A, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x9000u);
    CHECK(oce_session_with(&o, out, out_len - 2u, oce_d));
    /* Out of a session: the long one in three parts of 200, 100 and the rest; the short one in three. */
    CHECK_EQ_U(run_hex("00A4040008A00000015100000B") & 0xFF00u, 0x6100u);
    {
        static const size_t long_cuts[] = { 200u, 100u, 0u };

        CHECK_EQ_U(pso_parts(other, m, KVN, URDOS_SCP11_KID_CA_KLOC, long_cuts), 0x9000u);
    }
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x9000u);
    CHECK(oce_session_with(&o, out, out_len - 2u, oce_d));
    CHECK_EQ_U(run_hex("00A4040008A00000015100000B") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(pso_parts(cert, n, KVN, URDOS_SCP11_KID_CA_KLOC, three), 0x9000u);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x9000u);
    CHECK(oce_session_with(&o, out, out_len - 2u, oce_d));
    /* A certificate in parts, then another one whole: the whole one is the one taken (another subject, ANY_AUTHENTICATED). */
    CHECK_EQ_U(run_hex("00A4040008A00000015100000B") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(pso_parts(cert, n, KVN, URDOS_SCP11_KID_CA_KLOC, two), 0x9000u);
    CHECK_EQ_U(pso(SCP11_CERT_OTHER, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x9000u);
    CHECK(oce_session_with(&o, out, out_len - 2u, oce_d));
    s = urdos_domain_session_of(&card, 0u);
    CHECK(s != NULL && urdos_scp03_level(s) == (URDOS_SCP03_ANY_AUTHENTICATED | URDOS_SCP03_C_MAC | URDOS_SCP03_R_MAC));
    CHECK_EQ_U(run_hex("00A4040008A00000015100000B") & 0xFF00u, 0x6100u);
    /* The long one sent whole is no certificate of one command's data: Lc cannot carry it. Its last part alone '6A80'. */
    CHECK_EQ_U(scp11_apdu(0x2Au, KVN, URDOS_SCP11_KID_CA_KLOC, &other[200], m - 200u), 0x6A80u);
    /* A part, then one of another header (P2): '6985' (GPCS v2.4 clause 11.1.5.1), the chain ended; the rest alone '6A80'. */
    CHECK_EQ_U(scp11_apdu(0x2Au, KVN | 0x80u, URDOS_SCP11_KID_CA_KLOC, cert, 100u), 0x9000u);
    CHECK_EQ_U(scp11_apdu(0x2Au, KVN, 0x20u, &cert[100], n - 100u), 0x6985u);
    CHECK_EQ_U(scp11_apdu(0x2Au, KVN, URDOS_SCP11_KID_CA_KLOC, &cert[100], n - 100u), 0x6A80u);
    /* A part, then another command (GET DATA '66'): the chain ended; the rest alone '6A80', no PK.OCE.ECKA ('6985' after). */
    CHECK_EQ_U(scp11_apdu(0x2Au, KVN | 0x80u, URDOS_SCP11_KID_CA_KLOC, cert, 100u), 0x9000u);
    CHECK((run_hex("80CA006600") & 0xFF00u) != 0x6900u);
    CHECK_EQ_U(scp11_apdu(0x2Au, KVN, URDOS_SCP11_KID_CA_KLOC, &cert[100], n - 100u), 0x6A80u);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x6985u);
    /* A part, then a selection: the same. */
    CHECK_EQ_U(scp11_apdu(0x2Au, KVN | 0x80u, URDOS_SCP11_KID_CA_KLOC, cert, 100u), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040008A00000015100000B") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(scp11_apdu(0x2Au, KVN, URDOS_SCP11_KID_CA_KLOC, &cert[100], n - 100u), 0x6A80u);
    /* Past the room (URDOS_SD_PERSO_BUF, 960 octets): the part that does not fit '6A86', the chain ended. */
    {
        static uint8_t filler[1100];

        memset(filler, 0x55, sizeof(filler));
        CHECK_EQ_U(pso_parts(filler, sizeof(filler), KVN, URDOS_SCP11_KID_CA_KLOC, big), 0x16A86u);
    }
    /* A certificate chain (P2 b8) with each certificate in parts: the KA's then the OCE's. */
    m = hex_bytes(SCP11_CERT_KA, other, sizeof(other));
    CHECK_EQ_U(pso_parts(other, m, KVN, URDOS_SCP11_KID_CA_KLOC | 0x80u, two), 0x9000u);
    m = hex_bytes(SCP11_CERT_OCE_BY_KA, other, sizeof(other));
    CHECK_EQ_U(pso_parts(other, m, KVN, URDOS_SCP11_KID_CA_KLOC, three), 0x9000u);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x9000u);
    CHECK(oce_session_with(&o, out, out_len - 2u, oce_d));
    printf("scp11: a certificate over several commands (Table 6-8): two and three parts, one of %u octets in parts in and out of a "
           "session at C-MAC, in a certificate chain; another header '6985', a command or a selection between parts ends it, past "
           "960 octets '6A86'\n", (unsigned)hex_bytes(SCP11_CERT_LONG, cert, sizeof(cert)));
}

/*
 * The routing of 'A6' + 'BF21' in STORE DATA of the BER-TLV format (core/src/sd_perso.c one_tlv), GP
 * Amendment F v1.2 clause 6.7, Table 6-26: "the data field of the command message shall contain two
 * BER-TLVs", the key's 'A6' then the store 'BF21'. The command's data as the domain's own STORE DATA handler
 * gets it, in an AUTHENTICATED SCP03 session's call; the written store read back by GET DATA 'BF21'.
 */
static urdos_sd_perso_place store_place;
static bool store_open;

static unsigned store_data_tlv(const uint8_t *data, size_t len, uint8_t p1)
{
    urdos_sd_perso_target t;
    urdos_sd_call call;
    urdos_sw sw;

    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP03;
    call.key_version = 0x30u;
    call.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    call.response_room = URDOS_RESPONSE_MAX;
    memset(&t, 0, sizeof(t));
    t.card = &card;
    t.fs = card.fs;
    t.domain = MNO;
    t.issuer = true;
    t.call = &call;
    /* One sequence of STORE DATA commands is one context, as the handler keeps it, until its last command. */
    if (!store_open) {
        urdos_sd_perso_init(&store_place.ctx, store_place.buf, (uint16_t)sizeof(store_place.buf));
        store_open = true;
    }
    CHECK(urdos_tx_begin(urdos_card_tx(&card)));
    sw = urdos_sd_perso_data(&store_place.ctx, &t, p1, data, len);
    if (sw == URDOS_SW_OK) {
        CHECK(urdos_tx_commit(urdos_card_tx(&card)));
    } else {
        urdos_tx_abort(urdos_card_tx(&card));
    }
    if (sw != URDOS_SW_OK || (p1 & 0x80u) != 0u) {
        urdos_sd_perso_end(&store_place.ctx);
        store_open = false;
    }
    return (unsigned)sw;
}

/* GET DATA 'BF21' of the store of SK.SD.ECKA (KVN, `kid`): its status word after GET RESPONSE, the store in `out`. */
static unsigned get_store(uint8_t kid)
{
    uint8_t apdu[12] = { 0x80u, 0xCAu, 0xBFu, 0x21u, 0x06u, 0xA6u, 0x04u, 0x83u, 0x02u, 0x00u, KVN, 0x00u };
    unsigned sw;

    apdu[9] = kid;
    sw = run(apdu, sizeof(apdu));
    if ((sw & 0xFF00u) == 0x6100u) {
        char get[16];

        snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    return sw;
}

/* Up to three objects one after the other in `d` (an absent one NULL): their length. */
static size_t objects_of(uint8_t *d, const uint8_t *a, size_t al, const uint8_t *b, size_t bl, const uint8_t *c, size_t cl)
{
    size_t n = 0u;

    memcpy(&d[n], a, al);
    n += al;
    if (b != NULL) {
        memcpy(&d[n], b, bl);
        n += bl;
    }
    if (c != NULL) {
        memcpy(&d[n], c, cl);
        n += cl;
    }
    return n;
}

static void test_scp11_store_routing(void)
{
    /* 'A6' { '83' KID '13' KVN '18' }, 'BF21' { '7F21' of 8 octets }, '42' (a Data Store object). */
    static const uint8_t a6[] = { 0xA6u, 0x04u, 0x83u, 0x02u, URDOS_SCP11_KID_SD_B, KVN };
    static const uint8_t bf21[] = { 0xBFu, 0x21u, 0x0Bu, 0x7Fu, 0x21u, 0x08u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u };
    static const uint8_t other[] = { 0x42u, 0x03u, 0x4Du, 0x4Eu, 0x4Fu };
    static const uint8_t a6_none[] = { 0xA6u, 0x04u, 0x83u, 0x02u, URDOS_SCP11_KID_SD_B, 0x19u };
    uint8_t d[64];
    size_t n;

    scp11_card(URDOS_SD_ACCESS_ANY);
    /* Each refused alone, nothing stored: 'BF21' without 'A6'; 'A6' without 'BF21'; an object before 'A6'; one after 'BF21';
     * 'A6' twice; 'BF21' twice. */
    n = objects_of(d, bf21, sizeof(bf21), NULL, 0u, NULL, 0u);
    CHECK_EQ_U(store_data_tlv(d, n, 0x90u), 0x6A80u);
    n = objects_of(d, a6, sizeof(a6), NULL, 0u, NULL, 0u);
    CHECK_EQ_U(store_data_tlv(d, n, 0x90u), 0x6A80u);
    n = objects_of(d, other, sizeof(other), a6, sizeof(a6), bf21, sizeof(bf21));
    CHECK_EQ_U(store_data_tlv(d, n, 0x90u), 0x6A80u);
    n = objects_of(d, a6, sizeof(a6), bf21, sizeof(bf21), other, sizeof(other));
    CHECK_EQ_U(store_data_tlv(d, n, 0x90u), 0x6A80u);
    n = objects_of(d, a6, sizeof(a6), a6, sizeof(a6), bf21, sizeof(bf21));
    CHECK_EQ_U(store_data_tlv(d, n, 0x90u), 0x6A80u);
    n = objects_of(d, a6, sizeof(a6), bf21, sizeof(bf21), bf21, sizeof(bf21));
    CHECK_EQ_U(store_data_tlv(d, n, 0x90u), 0x6A80u);
    /* GP4: an object that begins after 'BF21' and would end in the next command (P1 b8 0): '6A80' already in this one. */
    {
        static const uint8_t begun[] = { 0x42u, 0x05u, 0x01u };

        n = objects_of(d, a6, sizeof(a6), bf21, sizeof(bf21), begun, sizeof(begun));
        CHECK_EQ_U(store_data_tlv(d, n, 0x10u), 0x6A80u);
    }
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(get_store(URDOS_SCP11_KID_SD_B), 0x6A88u);
    /* An 'A6' naming no SK.SD.ECKA (KVN '19'): '6A88'. */
    n = objects_of(d, a6_none, sizeof(a6_none), bf21, sizeof(bf21), NULL, 0u);
    CHECK_EQ_U(store_data_tlv(d, n, 0x90u), 0x6A88u);
    /*
     * A 'BF21' that spans two commands: the first part already '6A80' (its command ends with 'A6' alone), the
     * rest, now no sequence's continuation, '6A80', nothing stored.
     */
    n = objects_of(d, a6, sizeof(a6), bf21, sizeof(bf21), NULL, 0u);
    CHECK_EQ_U(store_data_tlv(d, n - 4u, 0x10u), 0x6A80u);
    CHECK_EQ_U(store_data_tlv(&d[n - 4u], 4u, 0x90u), 0x6A80u);
    CHECK_EQ_U(get_store(URDOS_SCP11_KID_SD_B), 0x6A88u);
    /* 'A6' then 'BF21', alone in the command: '90 00', and GET DATA 'BF21' gives the store back. */
    CHECK_EQ_U(store_data_tlv(d, n, 0x90u), 0x9000u);
    CHECK_EQ_U(get_store(URDOS_SCP11_KID_SD_B), 0x9000u);
    CHECK(out_len == sizeof(bf21) + 2u && memcmp(out, bf21, sizeof(bf21)) == 0);
    /* The routing is the BER-TLV format's alone: the same octets as DGIs are none the domain takes. */
    CHECK(store_data_tlv(d, n, 0x88u) != 0x9000u);
    printf("scp11: STORE DATA 'A6' + 'BF21' routed to the certificate store, alone and in that order ('6A80' otherwise), '6A88' for no key\n");
}

/*
 * A102: SCP11c. GP Amendment F v1.2 clause 4.6, 6.5.2.3, Annex B.1, B.2 (Tables B-1 to B-3). First what
 * core/src/scp11c.c lets through, Table B-3 row by row under one 'BF20' (Table B-2: 'E3' with '8A' and
 * 'C5', 'EF' with '8B', '8C', '8D', '8E', '8F' and a tag the card ignores); then sessions on the card.
 */
static const uint8_t AUTHORIZATIONS[] = {
    0xE3u, 0x0Cu, 0x8Au, 0x05u, 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0xC5u, 0x03u, 0x80u, 0x00u, 0x00u,
    0xEFu, 0x21u, 0x8Bu, 0x04u, 0x7Fu, 0x21u, 0x00u, 0xA6u, 0x8Cu, 0x02u, 0x42u, 0x45u, 0x8Du, 0x02u, 0x80u, 0x50u,
    0x8Eu, 0x07u, 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x53u, 0x50u, 0x8Fu, 0x05u, 0xA0u, 0x00u, 0x00u, 0x01u, 0x52u,
    0x99u, 0x01u, 0x00u
};

static bool gate(bool authenticated, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const char *hex)
{
    uint8_t d[64];
    size_t n = (hex != NULL) ? hex_bytes(hex, d, sizeof(d)) : 0u;

    return urdos_scp11c_allows(authenticated, AUTHORIZATIONS, sizeof(AUTHORIZATIONS), cla, ins, p1, p2, d, n);
}

static void test_scp11c_gate(void)
{
    static const uint8_t no_registry[] = { 0xEFu, 0x04u, 0x8Bu, 0x02u, 0x00u, 0x70u };
    uint8_t long_one[URDOS_SCP11C_AUTHORIZATIONS_MAX + 3u];

    /* Clause 4.6: PUT KEY and SET STATUS at either level. */
    CHECK(!gate(true, 0x84u, 0xD8u, 0x00u, 0x81u, NULL) && !gate(false, 0x84u, 0xD8u, 0x00u, 0x81u, NULL));
    CHECK(!gate(true, 0x84u, 0xF0u, 0x80u, 0x0Fu, NULL) && !gate(false, 0x84u, 0xF0u, 0x80u, 0x0Fu, NULL));
    /* Annex B.1: AUTHENTICATED takes the rest as Table 11-2 does (an INSTALL no '8A' names, GET STATUS). */
    CHECK(gate(true, 0x84u, 0xE6u, 0x0Cu, 0x00u, "0000" "05A000000999" "0100" "0200" "00"));
    CHECK(gate(true, 0x84u, 0xF2u, 0x80u, 0x00u, NULL));
    CHECK(gate(false, 0x84u, 0x12u, 0x00u, 0x80u, NULL));
    /* Table B-3 at ANY_AUTHENTICATED: GET DATA always; GET STATUS never. */
    CHECK(gate(false, 0x84u, 0xCAu, 0x00u, 0xE0u, NULL) && gate(false, 0x84u, 0xCBu, 0xBFu, 0x21u, NULL));
    CHECK(!gate(false, 0x84u, 0xF2u, 0x80u, 0x00u, NULL));
    /* INSTALL: '8A' prefix of the Load File AID [for load], of the Application AID otherwise; privileges within 'C5'. */
    CHECK(gate(false, 0x84u, 0xE6u, 0x02u, 0x00u, "07A0000001515350" "00" "00" "00" "00"));
    CHECK(!gate(false, 0x84u, 0xE6u, 0x02u, 0x00u, "05A000000999" "00" "00" "00" "00"));
    CHECK(gate(false, 0x84u, 0xE6u, 0x0Cu, 0x00u, "07A0000001515350" "08A000000151535041" "07A0000001510102" "03800000" "02C900" "00"));
    CHECK(gate(false, 0x84u, 0xE6u, 0x0Cu, 0x00u, "07A0000001515350" "08A000000151535041" "07A0000001510102" "0100" "02C900" "00"));
    CHECK(!gate(false, 0x84u, 0xE6u, 0x0Cu, 0x00u, "07A0000001515350" "08A000000151535041" "07A0000001510102" "03C00000" "02C900" "00"));
    CHECK(!gate(false, 0x84u, 0xE6u, 0x0Cu, 0x00u, "07A0000001515350" "08A000000151535041" "07A0000001520102" "03800000" "02C900" "00"));
    CHECK(gate(false, 0x84u, 0xE6u, 0x08u, 0x00u, "00" "00" "07A0000001510102" "03800000" "00" "00"));
    CHECK(!gate(false, 0x84u, 0xE6u, 0x08u, 0x00u, "00" "00" "07A0000001510102" "01FF" "00" "00"));
    CHECK(gate(false, 0x84u, 0xE6u, 0x40u, 0x00u, "07A0000001510103" "00" "00" "00" "00" "00"));
    CHECK(!gate(false, 0x84u, 0xE6u, 0x40u, 0x00u, "07A0000009990103" "00" "00" "00" "00" "00"));
    CHECK(gate(false, 0x84u, 0xE6u, 0x20u, 0x00u, "00" "00" "07A0000001510102" "00" "00" "00"));
    CHECK(gate(false, 0x84u, 0xE6u, 0x10u, 0x00u, "08A000000151000000" "00" "07A0000001510102" "00" "00" "00"));
    CHECK(!gate(false, 0x84u, 0xE6u, 0x00u, 0x00u, "00" "00" "07A0000001510102" "00" "00" "00"));
    CHECK(!urdos_scp11c_allows(false, no_registry, sizeof(no_registry), 0x84u, 0xE6u, 0x02u, 0x00u,
                               (const uint8_t[]){ 0x07u, 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x53u, 0x50u, 0u, 0u, 0u, 0u }, 12u));
    /* LOAD: '8A' there. */
    CHECK(gate(false, 0x84u, 0xE8u, 0x80u, 0x00u, "C4020102"));
    CHECK(!urdos_scp11c_allows(false, no_registry, sizeof(no_registry), 0x84u, 0xE8u, 0x80u, 0x00u, NULL, 0u));
    /* DELETE: every '4F' within '8E' (Cumulative DELETE, P2 b7, too); none named, a shorter AID, self-deletion (P2 b6) no. */
    CHECK(gate(false, 0x84u, 0xE4u, 0x00u, 0x80u, "4F08A000000151535041"));
    CHECK(!gate(false, 0x84u, 0xE4u, 0x00u, 0x00u, "4F05A000000151"));
    CHECK(!gate(false, 0x84u, 0xE4u, 0x00u, 0x00u, "4F08A000000151535041" "4F05A000000999"));
    CHECK(!gate(false, 0x84u, 0xE4u, 0x00u, 0x00u, NULL));
    CHECK(gate(false, 0x84u, 0xE4u, 0x00u, 0x40u, "4F08A000000151535041"));
    CHECK(!gate(false, 0x84u, 0xE4u, 0x00u, 0x40u, "4F05A000000999"));
    CHECK(!gate(false, 0x84u, 0xE4u, 0x00u, 0x20u, "4F08A000000151535041"));
    /* MANAGE ELF UPGRADE: '8F'. */
    CHECK(gate(false, 0x84u, 0xEAu, 0x00u, 0x00u, "4F06A00000015201"));
    CHECK(!gate(false, 0x84u, 0xEAu, 0x00u, 0x00u, "4F06A00000099901"));
    /* STORE DATA: the BER-TLV format's tags in '8C', the DGIs in '8B'; another format, or a list that is not there, no. */
    CHECK(gate(false, 0x84u, 0xE2u, 0x90u, 0x00u, "420101" "45020102"));
    CHECK(!gate(false, 0x84u, 0xE2u, 0x90u, 0x00u, "420101" "4F0101"));
    CHECK(gate(false, 0x84u, 0xE2u, 0x88u, 0x00u, "7F2103010203" "00A60100"));
    CHECK(!gate(false, 0x84u, 0xE2u, 0x88u, 0x00u, "0070020000"));
    CHECK(!gate(false, 0x84u, 0xE2u, 0x80u, 0x00u, "420101"));
    CHECK(!gate(false, 0x84u, 0xE2u, 0x80u, 0x00u, "7F2103010203"));
    CHECK(!urdos_scp11c_allows(false, no_registry, sizeof(no_registry), 0x84u, 0xE2u, 0x90u, 0x00u, (const uint8_t[]){ 0x42u, 0x01u, 0x01u }, 3u));
    /* A value that goes on in the next command: its head is what this one is held to. */
    CHECK(gate(false, 0x84u, 0xE2u, 0x10u, 0x00u, "4220010203"));
    /* Any other command by '8D' (CLA without its channel and secure messaging bits). */
    CHECK(gate(false, 0x84u, 0x50u, 0x00u, 0x00u, NULL) && gate(false, 0x81u, 0x50u, 0x00u, 0x00u, NULL));
    CHECK(!gate(false, 0x84u, 0x52u, 0x00u, 0x00u, NULL) && !gate(false, 0x04u, 0x50u, 0x00u, 0x00u, NULL));
    /* No 'BF20': GET DATA alone. */
    CHECK(urdos_scp11c_allows(false, NULL, 0u, 0x84u, 0xCAu, 0x00u, 0xE0u, NULL, 0u));
    CHECK(!urdos_scp11c_allows(false, NULL, 0u, 0x84u, 0xE4u, 0x00u, 0x00u, (const uint8_t[]){ 0x4Fu, 0x05u, 0xA0u, 0u, 0u, 1u, 0x51u }, 7u));
    /* The value of 'BF20': BER-TLV, the members of 'E3' and 'EF' too; not longer than the card keeps. */
    CHECK(urdos_scp11c_authorizations_valid(AUTHORIZATIONS, sizeof(AUTHORIZATIONS)));
    CHECK(!urdos_scp11c_authorizations_valid((const uint8_t[]){ 0xE3u, 0x03u, 0x8Au, 0x05u, 0x01u }, 5u));
    CHECK(!urdos_scp11c_authorizations_valid((const uint8_t[]){ 0xEFu, 0x03u, 0x8Bu, 0x02u, 0x01u }, 5u));
    /* A BER-TLV of 131 octets ('99' '81 80' and 128): one the card would read, longer than it keeps. */
    memset(long_one, 0, sizeof(long_one));
    long_one[0] = 0x99u;
    long_one[1] = 0x81u;
    long_one[2] = 0x80u;
    CHECK(!urdos_scp11c_authorizations_valid(long_one, sizeof(long_one)));
    long_one[1] = 0x7Eu;
    CHECK(urdos_scp11c_authorizations_valid(long_one, URDOS_SCP11C_AUTHORIZATIONS_MAX));
    printf("scp11c: Table B-3 row by row under one 'BF20' (DELETE, Cumulative DELETE, GET DATA, GET STATUS, INSTALL in its seven roles "
           "with 'C5', LOAD, MANAGE ELF UPGRADE, PUT KEY, SET STATUS, STORE DATA of both formats, '8D'), clause 4.6 at both levels, "
           "the 'BF20' checks\n");
}

/* A command of the session with data at a level without C-DECRYPTION, its C-MAC over the OCE's chaining value. */
static unsigned oce_command_data(oce *o, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    uint8_t apdu[5u + 247u + 8u + 1u];
    uint8_t input[16u + 5u + 247u];
    uint8_t mac[16];

    if (len > 247u) {
        return 0u;
    }
    apdu[0] = 0x84u;
    apdu[1] = ins;
    apdu[2] = p1;
    apdu[3] = p2;
    apdu[4] = (uint8_t)(len + 8u);
    memcpy(&apdu[5], data, len);
    memcpy(input, o->chaining, 16u);
    memcpy(&input[16], apdu, 5u + len);
    CHECK(urdos_aes_cmac(o->s_mac, o->key_len, input, 16u + 5u + len, mac, sizeof(mac)));
    memcpy(o->chaining, mac, 16u);
    memcpy(&apdu[5u + len], mac, 8u);
    apdu[13u + len] = 0x00u;
    return run(apdu, 14u + len);
}

/* PERFORM SECURITY OPERATION and MUTUAL AUTHENTICATE of SCP11c ('11' in Table 6-2) at the selected domain: the session. */
/* Whether a command of a session was taken: '90 00', or '61 XX' for its data or R-MAC. */
static bool taken(unsigned sw)
{
    return sw == 0x9000u || (sw & 0xFF00u) == 0x6100u;
}

/*
 * PERFORM SECURITY OPERATION and MUTUAL AUTHENTICATE of SCP11c. In a session at a level without C-DECRYPTION that is open on
 * the channel, PERFORM SECURITY OPERATION goes in it with its C-MAC (clause 6.4.1: "This command does not terminate an
 * ongoing secure channel session"; Table 6-7's CLA range), and MUTUAL AUTHENTICATE then ends it (clause 6.5.1).
 */
static urdos_scp03 *scp11c_session(oce *o, const char *cert, uint8_t qualifier, bool ids, const uint8_t *oce_d)
{
    if (urdos_domain_session_of(&card, 0u) != NULL) {
        uint8_t c[255];
        size_t n = hex_bytes(cert, c, sizeof(c));

        CHECK(taken(oce_command_data(o, 0x2Au, KVN, URDOS_SCP11_KID_CA_KLOC, c, n)));
    } else {
        CHECK_EQ_U(pso(cert, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    }
    oce_request_of(o, URDOS_SCP11_VARIANT_C, qualifier, 16u, ids);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_C, o->data, o->data_len), 0x9000u);
    CHECK(out_len == 88u && memcmp(&out[3], PK_SD_C, 65u) == 0);
    CHECK(oce_session_with(o, out, out_len - 2u, oce_d));
    return urdos_domain_session_of(&card, 0u);
}

static void test_scp11c_sessions(void)
{
    static const uint8_t group_store[] = { 0xA6u, 0x04u, 0x83u, 0x02u, URDOS_SCP11_KID_SD_C, KVN, 0xBFu, 0x21u, 0x0Cu,
                                           0x7Fu, 0x21u, 0x09u, 0x93u, 0x01u, 0x01u, 0x5Fu, 0x20u, 0x03u, 0x47u, 0x52u, 0x50u };
    static const uint8_t delete_listed[] = { 0x4Fu, 0x08u, 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x53u, 0x50u, 0x41u };
    static const uint8_t delete_other[] = { 0x4Fu, 0x05u, 0xA0u, 0x00u, 0x00u, 0x09u, 0x99u };
    uint8_t oce_d[32];
    uint8_t ca_q[65];
    uint8_t found;
    urdos_scp03 *s;
    oce o;

    CHECK_EQ_U(hex_bytes(SCP11_OCE_D, oce_d, sizeof(oce_d)), 32u);
    CHECK_EQ_U(hex_bytes(SCP11_CA_Q, ca_q, sizeof(ca_q)), 65u);
    CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_P256, SK_SD, NULL, 0u, blind, NULL, PK_SD_C, NULL));
    scp11_card(URDOS_SD_ACCESS_ANY);
    ecc_record(MNO, KVN, URDOS_SCP11_KID_SD_C, URDOS_KEY_ECC_PRIVATE, SK_SD, sizeof(SK_SD));
    ecc_record(MNO, KVN, URDOS_SCP11_KID_SD_A, URDOS_KEY_ECC_PRIVATE, SK_SD, sizeof(SK_SD));
    ecc_record(MNO, KVN, URDOS_SCP11_KID_CA_KLOC, URDOS_KEY_ECC_PUBLIC, ca_q, sizeof(ca_q));
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    /* Table B-1 at the MNO-SD (no owner): ANY_AUTHENTICATED with each of the four qualifiers. */
    s = scp11c_session(&o, SCP11_CERT_C_ANY, URDOS_SCP11_QUALIFIER_MAC, false, oce_d);
    CHECK(s != NULL && urdos_scp03_level(s) == (URDOS_SCP03_ANY_AUTHENTICATED | URDOS_SCP03_C_MAC | URDOS_SCP03_R_MAC));
    /* GET DATA; a DELETE '8E' allows reaches its handler (whose own answer is no '6982'); one it does not '6982' and the
     * session closed. */
    CHECK_EQ_U(oce_command(&o, 0xCAu, 0x00u, 0xE0u) & 0xFF00u, 0x6100u);
    CHECK(oce_command_data(&o, 0xE4u, 0x00u, 0x00u, delete_listed, sizeof(delete_listed)) != 0x6982u);
    CHECK(urdos_domain_session_of(&card, 0u) != NULL);
    CHECK_EQ_U(oce_command_data(&o, 0xE4u, 0x00u, 0x00u, delete_other, sizeof(delete_other)), 0x6982u);
    CHECK(urdos_domain_session_of(&card, 0u) == NULL);
    s = scp11c_session(&o, SCP11_CERT_C_ANY, URDOS_SCP11_QUALIFIER_C_DEC, false, oce_d);
    CHECK(s != NULL && urdos_scp03_level(s) == (URDOS_SCP03_ANY_AUTHENTICATED | URDOS_SCP03_C_MAC | URDOS_SCP03_C_DECRYPTION));
    CHECK_EQ_U(oce_command(&o, 0xF2u, 0x80u, 0x00u), 0x6982u);
    CHECK(urdos_domain_session_of(&card, 0u) == NULL);
    s = scp11c_session(&o, SCP11_CERT_C_ANY, URDOS_SCP11_QUALIFIER_C_DEC_RMAC, false, oce_d);
    CHECK(s != NULL &&
          urdos_scp03_level(s) == (URDOS_SCP03_ANY_AUTHENTICATED | URDOS_SCP03_C_MAC | URDOS_SCP03_C_DECRYPTION | URDOS_SCP03_R_MAC));
    CHECK_EQ_U(oce_command(&o, 0xD8u, 0x00u, 0x81u), 0x6982u);
    CHECK(urdos_domain_session_of(&card, 0u) == NULL);
    s = scp11c_session(&o, SCP11_CERT_C_ANY, URDOS_SCP11_QUALIFIER_ENC, false, oce_d);
    CHECK(s != NULL && urdos_scp03_level(s) == (URDOS_SCP03_ANY_AUTHENTICATED | URDOS_SCP03_C_MAC | URDOS_SCP03_C_DECRYPTION |
                                                URDOS_SCP03_R_MAC | URDOS_SCP03_R_ENCRYPTION));
    /* A selection ends it (its commands would have to be ciphered). */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    /* A certificate without 'BF20': GET DATA alone. */
    s = scp11c_session(&o, SCP11_CERT_OTHER, URDOS_SCP11_QUALIFIER_MAC, false, oce_d);
    CHECK(s != NULL);
    CHECK_EQ_U(oce_command(&o, 0xCAu, 0x00u, 0xE0u) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(oce_command_data(&o, 0xE4u, 0x00u, 0x00u, delete_listed, sizeof(delete_listed)), 0x6982u);
    /* With the Card Group ID (b3): '6A88' without CERT.SD.ECKA; with it, its '5F20' in SharedInfo (clause 6.5.2.3). */
    CHECK_EQ_U(pso(SCP11_CERT_C_ANY, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    oce_request_of(&o, URDOS_SCP11_VARIANT_C, URDOS_SCP11_QUALIFIER_MAC, 16u, true);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_C, o.data, o.data_len), 0x6A88u);
    CHECK_EQ_U(store_data_tlv(group_store, sizeof(group_store), 0x90u), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    oce_group = (const uint8_t *)"GRP";
    oce_group_len = 3u;
    s = scp11c_session(&o, SCP11_CERT_C_ANY, URDOS_SCP11_QUALIFIER_MAC, true, oce_d);
    oce_group = NULL;
    oce_group_len = 0u;
    CHECK(s != NULL);
    /* The refusals: no PERFORM SECURITY OPERATION (a selection drops it) '6985'; SCP11a's KID '6A88'; '1C' in SCP11a
     * '6A80'; SCP11a with a 'BF20' certificate '6985' (clause 6.5.2.3); a 'BF20' that is no BER-TLV '6A80'. */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    oce_request_of(&o, URDOS_SCP11_VARIANT_C, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_C, o.data, o.data_len), 0x6985u);
    CHECK_EQ_U(pso(SCP11_CERT_C_ANY, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x6A88u);
    CHECK_EQ_U(pso(SCP11_CERT_C_ANY, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    oce_request_of(&o, URDOS_SCP11_VARIANT_A, URDOS_SCP11_QUALIFIER_C_DEC, 16u, false);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x6A80u);
    CHECK_EQ_U(pso(SCP11_CERT_C_ANY, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    oce_request_of(&o, URDOS_SCP11_VARIANT_A, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x6985u);
    CHECK_EQ_U(pso(SCP11_CERT_BF20_BAD, KVN, URDOS_SCP11_KID_CA_KLOC), 0x6A80u);
    /* The owner (clause 4.7, Table B-1): AUTHENTICATED; Table 11-2 reaches DELETE's own '6A80'; PUT KEY '6982' (clause 4.6). */
    found = owned_card();
    if (found == 0xFFu) {
        return;
    }
    ecc_record(found, KVN, URDOS_SCP11_KID_SD_C, URDOS_KEY_ECC_PRIVATE, SK_SD, sizeof(SK_SD));
    CHECK_EQ_U(run_hex("00A4040008A00000015100000B") & 0xFF00u, 0x6100u);
    s = scp11c_session(&o, SCP11_CERT_C_OWNER, URDOS_SCP11_QUALIFIER_MAC, false, oce_d);
    CHECK(s != NULL && urdos_scp03_level(s) == (URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC | URDOS_SCP03_R_MAC));
    CHECK_EQ_U(oce_command(&o, 0xE4u, 0x00u, 0x00u), 0x6A80u);
    CHECK_EQ_U(oce_command(&o, 0xD8u, 0x00u, 0x81u), 0x6982u);
    CHECK(urdos_domain_session_of(&card, 0u) == NULL);
    printf("scp11c: sessions at '34', '1C', '74', '3C' (Table B-1's levels), PK.SD.ECKA and the receipt over ShSes || ShSss, "
           "the Card Group ID, a command Table B-3 refuses closes the session, the owner AUTHENTICATED, PUT KEY refused at it, "
           "'6A88', '6985', '6A80'\n");
}

/* Whether a security domain of the profile has `aid`. */
static bool sd_present(const uint8_t *aid, size_t len)
{
    urdos_sd sd;
    uint8_t index;

    for (index = 0u; index < URDOS_SD_MAX; index++) {
        if (urdos_sd_read(card.fs, index, &sd) && sd.aid_len == len && memcmp(sd.aid, aid, len) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * A102: GP Amendment F v1.2 Annex B.3 and B.4, PERFORM TRANSACTION OPERATION and the objects "pending
 * completion": an SSD installed in a transaction of an SCP11c session at ANY_AUTHENTICATED ('8A' allows
 * its AID, 'C5' its privilege) is deleted at the session's close, at ROLLBACK, at a reset, at the next
 * SCP11c session on the channel; kept after COMMIT, and one installed outside a transaction is kept.
 */
static void test_scp11c_transaction(void)
{
    /* INSTALL [for install and make selectable] of an SSD A00000015100000C, privilege '80', params 'C9 00' (Table 11-43). */
    static const uint8_t ssd[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x00u, 0x00u, 0x0Cu };
    static const uint8_t install[] = { 0x07u, 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x53u, 0x50u, 0x08u, 0xA0u, 0x00u, 0x00u, 0x01u,
                                       0x51u, 0x53u, 0x50u, 0x41u, 0x08u, 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x00u, 0x00u, 0x0Cu,
                                       0x01u, 0x80u, 0x02u, 0xC9u, 0x00u, 0x00u };
    uint8_t oce_d[32];
    uint8_t ca_q[65];
    unsigned round;
    unsigned sw;
    oce o;

    CHECK_EQ_U(hex_bytes(SCP11_OCE_D, oce_d, sizeof(oce_d)), 32u);
    CHECK_EQ_U(hex_bytes(SCP11_CA_Q, ca_q, sizeof(ca_q)), 65u);
    CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_P256, SK_SD, NULL, 0u, blind, NULL, PK_SD_C, NULL));
    /* Rounds: 0 the session closed (a selection), 1 ROLLBACK, 2 a reset, 3 a new SCP11c session, 4 COMMIT, 5 no BEGIN. */
    for (round = 0u; round < 6u; round++) {
        /* On the store of pages: the deletions are held to its transactions (a buffer has none to undo). */
        scp11_backing = TEST_ON_STORE_PAGE;
        scp11_card(URDOS_SD_ACCESS_ANY);
        scp11_backing = TEST_ON_BUFFER;
        ecc_record(MNO, KVN, URDOS_SCP11_KID_SD_C, URDOS_KEY_ECC_PRIVATE, SK_SD, sizeof(SK_SD));
        ecc_record(MNO, KVN, URDOS_SCP11_KID_CA_KLOC, URDOS_KEY_ECC_PUBLIC, ca_q, sizeof(ca_q));
        CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
        (void)scp11c_session(&o, SCP11_CERT_C_ANY, URDOS_SCP11_QUALIFIER_MAC, false, oce_d);
        if (round == 4u) {
            /* Table B-5: COMMIT without a BEGIN '6985'. */
            CHECK_EQ_U(oce_command(&o, 0x12u, 0x00u, 0x81u), 0x6985u);
            CHECK(urdos_domain_session_of(&card, 0u) != NULL);
        }
        if (round != 5u) {
            CHECK(taken(oce_command(&o, 0x12u, 0x00u, 0x80u)));
        }
        sw = oce_command_data(&o, 0xE6u, 0x0Cu, 0x00u, install, sizeof(install));
        CHECK(sw == 0x9000u || (sw & 0xFF00u) == 0x6100u);
        CHECK(sd_present(ssd, sizeof(ssd)));
        switch (round) {
        case 0u:
            CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
            break;
        case 1u:
            CHECK(taken(oce_command(&o, 0x12u, 0x00u, 0x82u)));
            break;
        case 2u:
            CHECK(power_cycle());
            CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
            break;
        case 3u:
            (void)scp11c_session(&o, SCP11_CERT_C_ANY, URDOS_SCP11_QUALIFIER_MAC, false, oce_d);
            break;
        default:
            if (round == 4u) {
                CHECK(taken(oce_command(&o, 0x12u, 0x00u, 0x81u)));
            }
            CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
            break;
        }
        CHECK(sd_present(ssd, sizeof(ssd)) == (round >= 4u));
    }
    /*
     * Table B-4: P1 not '00', P2 '83' '6A86'; in a session that is no SCP11c one (SCP11b) '6985'. '80 12' with no
     * session is TS 102 221's FETCH (core/src/card.c routes '12' to PERFORM TRANSACTION OPERATION only protected).
     */
    scp11_card(URDOS_SD_ACCESS_ANY);
    ecc_record(MNO, KVN, URDOS_SCP11_KID_SD_C, URDOS_KEY_ECC_PRIVATE, SK_SD, sizeof(SK_SD));
    ecc_record(MNO, KVN, URDOS_SCP11_KID_CA_KLOC, URDOS_KEY_ECC_PUBLIC, ca_q, sizeof(ca_q));
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    oce_request(&o, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(internal_authenticate(KVN, URDOS_SCP11_KID_SD_B, o.data, o.data_len), 0x9000u);
    CHECK(oce_session(&o, out, out_len - 2u));
    CHECK_EQ_U(oce_command(&o, 0x12u, 0x00u, 0x80u), 0x6985u);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    /* With no session '80 12' is FETCH's (its answer held to FETCH's column of Table 10.16 by run()), never this '6985'. */
    CHECK(run_hex("80120080") != 0x6985u);
    (void)scp11c_session(&o, SCP11_CERT_C_ANY, URDOS_SCP11_QUALIFIER_MAC, false, oce_d);
    CHECK_EQ_U(oce_command(&o, 0x12u, 0x01u, 0x80u), 0x6A86u);
    CHECK_EQ_U(oce_command(&o, 0x12u, 0x00u, 0x83u), 0x6A86u);
    /* Five marks a domain's record holds; with five the next INSTALL is '6A84' before it runs, and a sixth mark too. */
    {
        static const uint8_t load[12] = { 0x07u, 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x02u, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u };
        urdos_sd_record r;
        urdos_command c;
        unsigned i;

        memset(&r, 0, sizeof(r));
        r.version = URDOS_SCP11C_PENDING_VERSION;
        r.id = URDOS_SCP11C_PENDING_ID;
        for (i = 0u; i < 5u; i++) {
            r.c[i].type = URDOS_SCP11C_PENDING_ELF;
            r.c[i].len = 7u;
            r.c[i].at = (uint16_t)(7u * i);
            memcpy(&r.values[7u * i], &load[1], 7u);
            r.values[7u * i + 6u] = (uint8_t)i;
        }
        r.count = 5u;
        r.values_len = 35u;
        memset(&c, 0, sizeof(c));
        c.cla = 0x80u;
        c.ins = 0xE6u;
        c.p1 = 0x02u;
        c.data = load;
        c.data_len = (uint16_t)sizeof(load);
        test_work_begins();
        CHECK_EQ_U(urdos_scp11c_install_room(&card, MNO), 0x9000u);
        CHECK_EQ_U(urdos_sd_record_write(card.fs, MNO, &r), URDOS_FS_OK);
        CHECK_EQ_U(urdos_scp11c_install_room(&card, MNO), 0x6A84u);
        CHECK_EQ_U(urdos_scp11c_install_mark(&card, MNO, &c), 0x6A84u);
        urdos_tx_abort(urdos_card_tx(&card));
    }
    printf("scp11c: PERFORM TRANSACTION OPERATION: an SSD installed in a transaction deleted at the session's close, ROLLBACK, a "
           "reset, a new SCP11c session; kept after COMMIT and without BEGIN; '6985' COMMIT without BEGIN and outside SCP11c, "
           "'6A86', five marks and '6A84'\n");
}

/* GET DATA '0083' (GP Amendment F v1.2 Table 6-5) for the CA-KLOC Identifier `id`: its status word, '83' KID KVN in out. */
static unsigned get_ca_reference(const char *id)
{
    uint8_t apdu[32] = { 0x80u, 0xCAu, 0x00u, 0x83u };
    size_t n = strlen(id);
    unsigned sw;

    apdu[4] = (uint8_t)(4u + n);
    apdu[5] = 0xA6u;
    apdu[6] = (uint8_t)(2u + n);
    apdu[7] = 0x42u;
    apdu[8] = (uint8_t)n;
    memcpy(&apdu[9], id, n);
    apdu[9u + n] = 0x00u;
    sw = run(apdu, 10u + n);
    if ((sw & 0xFF00u) == 0x6100u) {
        char get[16];

        snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    return sw;
}

static unsigned store_hex(const char *hex)
{
    uint8_t d[96];
    size_t n = hex_bytes(hex, d, sizeof(d));

    return store_data_tlv(d, n, 0x90u);
}

/*
 * A102: GP Amendment F v1.2 clauses 6.3, 6.9 (the CA-KLOC Identifier, GET DATA '0083') and 6.8 (the
 * whitelist of a PK.CA-KLOC.ECDSA, its counter '92', '6640' in PERFORM SECURITY OPERATION, Table 6-15).
 */
static void test_scp11_ca_identifier_whitelist(void)
{
    uint8_t ca_q[65];
    urdos_sd_record r;

    CHECK_EQ_U(hex_bytes(SCP11_CA_Q, ca_q, sizeof(ca_q)), 65u);
    scp11_card(URDOS_SD_ACCESS_ANY);
    ecc_record(MNO, KVN, URDOS_SCP11_KID_CA_KLOC, URDOS_KEY_ECC_PUBLIC, ca_q, sizeof(ca_q));
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    /* Table 6-28 and Table 6-6. */
    CHECK_EQ_U(store_hex("A609" "4203434131" "83021018"), 0x9000u);
    CHECK_EQ_U(get_ca_reference("CA1"), 0x9000u);
    CHECK(out_len == 6u && out[0] == 0x83u && out[1] == 0x02u && out[2] == 0x10u && out[3] == KVN);
    CHECK_EQ_U(get_ca_reference("CA9"), 0x6A88u);
    /* Table 6-29: no PK.CA-KLOC.ECDSA at KID '20' '6A88'; no identifier, '42' twice, anything beside it '6A80'. */
    CHECK_EQ_U(store_hex("A609" "4203434132" "83022018"), 0x6A88u);
    CHECK_EQ_U(store_hex("A604" "83021018" "8301"), 0x6A80u);
    CHECK_EQ_U(store_hex("A60E" "4203434131" "4203434131" "83021018"), 0x6A80u);
    CHECK_EQ_U(store_hex("A609" "4203434131" "83021018" "420101"), 0x6A80u);
    /* "When PK.CA-KLOC.ECDSA is deleted or replaced, the CA-KLOC Identifier store shall be automatically deleted". */
    ecc_record(MNO, KVN, URDOS_SCP11_KID_CA_KLOC, URDOS_KEY_ECC_PUBLIC, ca_q, sizeof(ca_q));
    CHECK_EQ_U(get_ca_reference("CA1"), 0x6A88u);

    /* Table 6-27: a whitelist without CSN '01' (the certificates' '93'): PERFORM SECURITY OPERATION '6640'; with it '9000'. */
    CHECK_EQ_U(store_hex("A604" "83021018" "70039301" "02"), 0x9000u);
    CHECK_EQ_U(pso(SCP11_CERT_OWNER, KVN, URDOS_SCP11_KID_CA_KLOC), 0x6640u);
    CHECK_EQ_U(store_hex("A604" "83021018" "7006" "930102" "930101"), 0x9000u);
    CHECK_EQ_U(pso(SCP11_CERT_OWNER, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    /* "When a whitelist is newly stored or replaced, a stored PK.OCE.ECKA shall be deleted by the SD." */
    CHECK(card.scp11_oce.set);
    CHECK_EQ_U(store_hex("A604" "83021018" "70039301" "02"), 0x9000u);
    CHECK(!card.scp11_oce.set);
    /* "To remove a whitelist, the whitelist TLV of the command shall have a length of zero." */
    CHECK_EQ_U(store_hex("A604" "83021018" "7000"), 0x9000u);
    CHECK_EQ_U(pso(SCP11_CERT_OWNER, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    /* The rule of the session (direct): SCP11c '92' required, SCP11a '92' not allowed. */
    test_work_begins();
    CHECK_EQ_U(urdos_scp11_store_whitelist(card.fs, MNO, URDOS_SCP11_KID_CA_KLOC, KVN, URDOS_SCP11_WHITELIST_BY_SCP11C, false, 0u, NULL, 0u),
               0x6A80u);
    CHECK_EQ_U(urdos_scp11_store_whitelist(card.fs, MNO, URDOS_SCP11_KID_CA_KLOC, KVN, URDOS_SCP11_WHITELIST_BY_SCP11A, true, 5u, NULL, 0u),
               0x6A80u);
    CHECK_EQ_U(urdos_scp11_store_whitelist(card.fs, MNO, URDOS_SCP11_KID_CA_KLOC, KVN, URDOS_SCP11_WHITELIST_BY_SCP11A, false, 0u, NULL, 0u),
               0x9000u);
    test_work_ends();
    /* The form: '92' without '70', '92' after '70', '70' twice, a member that is no CSN, a CSN of 17 octets: '6A80'. */
    CHECK_EQ_U(store_hex("A604" "83021018" "92020009"), 0x6A80u);
    CHECK_EQ_U(store_hex("A604" "83021018" "7000" "92020009"), 0x6A80u);
    CHECK_EQ_U(store_hex("A604" "83021018" "7000" "7000"), 0x6A80u);
    CHECK_EQ_U(store_hex("A604" "83021018" "7003940101"), 0x6A80u);
    CHECK_EQ_U(store_hex("A604" "83021018" "7013" "9311" "0102030405060708090A0B0C0D0E0F1011"), 0x6A80u);
    CHECK_EQ_U(store_hex("A604" "83022018" "7000"), 0x6A88u);
    /* The counter '92': above the card's, up to 32767; then none taken. */
    CHECK_EQ_U(store_hex("A604" "83021018" "92020005" "7000"), 0x9000u);
    CHECK_EQ_U(store_hex("A604" "83021018" "92020005" "7000"), 0x6A80u);
    CHECK_EQ_U(store_hex("A604" "83021018" "92020004" "7000"), 0x6A80u);
    CHECK_EQ_U(store_hex("A604" "83021018" "92020006" "7000"), 0x9000u);
    CHECK_EQ_U(store_hex("A604" "83021018" "92028000" "7000"), 0x6A80u);
    CHECK_EQ_U(store_hex("A604" "83021018" "92027FFF" "7000"), 0x9000u);
    CHECK_EQ_U(store_hex("A604" "83021018" "92027FFF" "7000"), 0x6A80u);
    /* An update of the key keeps the whitelist; its deletion takes it. */
    CHECK(urdos_sd_record_read(card.fs, MNO, KVN, (uint8_t)(URDOS_SCP11_KID_CA_KLOC | URDOS_SCP11_WHITELIST_FLAG), &r));
    ecc_record(MNO, KVN, URDOS_SCP11_KID_CA_KLOC, URDOS_KEY_ECC_PUBLIC, ca_q, sizeof(ca_q));
    CHECK(urdos_sd_record_read(card.fs, MNO, KVN, (uint8_t)(URDOS_SCP11_KID_CA_KLOC | URDOS_SCP11_WHITELIST_FLAG), &r));
    test_work_begins();
    CHECK_EQ_U(urdos_sd_record_delete(card.fs, MNO, KVN, URDOS_SCP11_KID_CA_KLOC), URDOS_FS_OK);
    test_work_ends();
    CHECK(!urdos_sd_record_read(card.fs, MNO, KVN, (uint8_t)(URDOS_SCP11_KID_CA_KLOC | URDOS_SCP11_WHITELIST_FLAG), &r));
    printf("scp11: the CA-KLOC Identifier (STORE DATA, GET DATA '0083', gone with its key), the whitelist ('6640', removed by "
           "an empty '70', PK.OCE.ECKA dropped, the counter '92' to 32767, the rules of SCP11a and SCP11c, kept at an update of "
           "the key and gone with it)\n");
}

/*
 * A102: GP Amendment F v1.2 clause 6.4.1, a chain: CERT.KA-KLOC.ECDSA ('82', CSN '02') signed by the CA,
 * CERT.OCE.ECKA ('00 80', CSN '01') signed by the KA, both made by Python's cryptography (tools/vectors/scp11.py).
 */
static void test_scp11_chain(void)
{
    uint8_t oce_d[32];
    uint8_t ca_q[65];
    oce o;

    CHECK_EQ_U(hex_bytes(SCP11_OCE_D, oce_d, sizeof(oce_d)), 32u);
    CHECK_EQ_U(hex_bytes(SCP11_CA_Q, ca_q, sizeof(ca_q)), 65u);
    scp11_card(URDOS_SD_ACCESS_ANY);
    ecc_record(MNO, KVN, URDOS_SCP11_KID_SD_A, URDOS_KEY_ECC_PRIVATE, SK_SD, sizeof(SK_SD));
    ecc_record(MNO, KVN, URDOS_SCP11_KID_CA_KLOC, URDOS_KEY_ECC_PUBLIC, ca_q, sizeof(ca_q));
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    /* The chain, then MUTUAL AUTHENTICATE with PK.OCE.ECKA of its last certificate. */
    CHECK_EQ_U(pso(SCP11_CERT_KA, KVN, URDOS_SCP11_KID_CA_KLOC | 0x80u), 0x9000u);
    CHECK_EQ_U(pso(SCP11_CERT_OCE_BY_KA, 0x7Fu, 0x7Fu), 0x9000u);
    oce_request_of(&o, URDOS_SCP11_VARIANT_A, URDOS_SCP11_QUALIFIER_MAC, 16u, false);
    CHECK_EQ_U(scp11_apdu(0x82u, KVN, URDOS_SCP11_KID_SD_A, o.data, o.data_len), 0x9000u);
    CHECK(oce_session_with(&o, out, out_len - 2u, oce_d));
    /* Without the chain the KA's certificate does not verify with the CA's key: '6600'. */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(pso(SCP11_CERT_OCE_BY_KA, KVN, URDOS_SCP11_KID_CA_KLOC), 0x6600u);
    /* A KA certificate whose signature does not verify; one with usage '00 80' as intermediate; one with '82' as the last. */
    CHECK_EQ_U(pso(SCP11_CERT_KA_BAD, KVN, URDOS_SCP11_KID_CA_KLOC | 0x80u), 0x6600u);
    CHECK_EQ_U(pso(SCP11_CERT_OWNER, KVN, URDOS_SCP11_KID_CA_KLOC | 0x80u), 0x6A80u);
    CHECK_EQ_U(pso(SCP11_CERT_KA, KVN, URDOS_SCP11_KID_CA_KLOC), 0x6A80u);
    /* A refusal and a selection each end the chain: the OCE certificate is then verified with the CA's key ('6600'). */
    CHECK_EQ_U(pso(SCP11_CERT_KA, KVN, URDOS_SCP11_KID_CA_KLOC | 0x80u), 0x9000u);
    CHECK_EQ_U(pso(SCP11_CERT_KA, KVN, URDOS_SCP11_KID_CA_KLOC), 0x6A80u);
    CHECK_EQ_U(pso(SCP11_CERT_OCE_BY_KA, KVN, URDOS_SCP11_KID_CA_KLOC), 0x6600u);
    CHECK_EQ_U(pso(SCP11_CERT_KA, KVN, URDOS_SCP11_KID_CA_KLOC | 0x80u), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(pso(SCP11_CERT_OCE_BY_KA, KVN, URDOS_SCP11_KID_CA_KLOC), 0x6600u);
    /* 'BF20' in a KA certificate (clause 6.4.2.4: absent "in signature verification certificate(s)"): '6A80'. */
    CHECK_EQ_U(pso(SCP11_CERT_KA_BF20, KVN, URDOS_SCP11_KID_CA_KLOC | 0x80u), 0x6A80u);
    /* The chain is the channel's: one begun on the basic channel is none on channel 1 ('6600' there). */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(pso(SCP11_CERT_KA, KVN, URDOS_SCP11_KID_CA_KLOC | 0x80u), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    {
        uint8_t apdu[5u + 255u];
        size_t n = hex_bytes(SCP11_CERT_OCE_BY_KA, &apdu[5], 255u);

        apdu[0] = 0x81u;
        apdu[1] = 0x2Au;
        apdu[2] = KVN;
        apdu[3] = URDOS_SCP11_KID_CA_KLOC;
        apdu[4] = (uint8_t)n;
        CHECK_EQ_U(run(apdu, 5u + n), 0x6600u);
    }
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    /* The whitelist holds the first certificate's CSN alone ('02'): the chain taken, the CA's own OCE certificate (CSN '01') '6640'. */
    CHECK_EQ_U(store_hex("A604" "83021018" "70039301" "02"), 0x9000u);
    CHECK_EQ_U(pso(SCP11_CERT_KA, KVN, URDOS_SCP11_KID_CA_KLOC | 0x80u), 0x9000u);
    CHECK_EQ_U(pso(SCP11_CERT_OCE_BY_KA, KVN, URDOS_SCP11_KID_CA_KLOC), 0x9000u);
    CHECK_EQ_U(pso(SCP11_CERT_OWNER, KVN, URDOS_SCP11_KID_CA_KLOC), 0x6640u);
    CHECK_EQ_U(store_hex("A604" "83021018" "70039301" "01"), 0x9000u);
    CHECK_EQ_U(pso(SCP11_CERT_KA, KVN, URDOS_SCP11_KID_CA_KLOC | 0x80u), 0x6640u);
    printf("scp11: a certificate chain (CERT.KA-KLOC.ECDSA then CERT.OCE.ECKA) of Python's cryptography: MUTUAL AUTHENTICATE "
           "after it, '6600' without it, the usages, a refusal and a selection end it, the whitelist on its first certificate, 'BF20' in a KA certificate, the chain the channel's\n");
}

/*
 * A store that replaces another and finds no room after the old one was removed: the transaction is doomed
 * (urdos/tx.h), so the card keeps the old store (Amd F v1.2 clause 6.7, Table 6-26 "To store or replace").
 */
static void test_scp11_store_full(void)
{
    static const uint8_t a6[] = { 0xA6u, 0x04u, 0x83u, 0x02u, URDOS_SCP11_KID_SD_B, KVN };
    static const uint8_t small[] = { 0xBFu, 0x21u, 0x0Bu, 0x7Fu, 0x21u, 0x08u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u };
    /* 'A6', then 'BF21' (5 octets of tag and length) of three certificates of 200 octets: 6 + 5 + 600. */
    static uint8_t big[6u + 5u + 600u];
    urdos_sd_perso ctx;
    urdos_sd_perso_target t;
    urdos_sd_call call;
    urdos_sd_record r;
    unsigned i;
    unsigned sw;
    size_t at;

    /* On the store of pages, whose transaction a power cycle undoes (urdos/tx.h). */
    scp11_backing = TEST_ON_STORE_PAGE;
    scp11_card(URDOS_SD_ACCESS_ANY);
    scp11_backing = TEST_ON_BUFFER;
    memcpy(big, a6, sizeof(a6));
    at = sizeof(a6);
    big[at++] = 0xBFu;
    big[at++] = 0x21u;
    big[at++] = 0x82u;
    big[at++] = 0x02u;
    big[at++] = 0x58u;
    for (i = 0u; i < 3u; i++) {
        big[at++] = 0x7Fu;
        big[at++] = 0x21u;
        big[at++] = 0x81u;
        big[at++] = 196u;
        memset(&big[at], (int)(0x10u + i), 196u);
        at += 196u;
    }
    CHECK_EQ_U(at, sizeof(big));
    {
        uint8_t d[sizeof(a6) + sizeof(small)];

        memcpy(d, a6, sizeof(a6));
        memcpy(&d[sizeof(a6)], small, sizeof(small));
        CHECK_EQ_U(store_data_tlv(d, sizeof(d), 0x90u), 0x9000u);
    }
    /* The object table filled with records of one value each (bounded by the table's size). */
    test_work_begins();
    for (i = 0u; i < URDOS_OBJECT_SLOTS; i++) {
        memset(&r, 0, sizeof(r));
        r.version = (uint8_t)(0x19u + (i >> 6));
        r.id = (uint8_t)(0x01u + (i & 0x3Fu));
        r.count = 1u;
        r.c[0].type = URDOS_KEY_ECC_REFERENCE;
        r.c[0].len = 1u;
        r.values_len = 1u;
        if (urdos_sd_record_write(card.fs, MNO, &r) != URDOS_FS_OK) {
            break;
        }
    }
    test_work_ends();
    CHECK(i < URDOS_OBJECT_SLOTS);
    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP03;
    call.key_version = 0x30u;
    call.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    call.response_room = URDOS_RESPONSE_MAX;
    memset(&t, 0, sizeof(t));
    t.card = &card;
    t.fs = card.fs;
    t.domain = MNO;
    t.issuer = true;
    t.call = &call;
    urdos_sd_perso_init(&ctx, store_place.buf, (uint16_t)sizeof(store_place.buf));
    CHECK(urdos_tx_begin(urdos_card_tx(&card)));
    sw = urdos_sd_perso_data(&ctx, &t, 0x90u, big, sizeof(big));
    CHECK(sw == 0x6A84u || sw == 0x6581u);
    /* Doomed: the commit refused, and after a power cycle the old store is the card's. */
    CHECK(!urdos_tx_commit(urdos_card_tx(&card)));
    urdos_sd_perso_end(&ctx);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD) & 0xFF00u, 0x6100u);
    CHECK_EQ_U(get_store(URDOS_SCP11_KID_SD_B), 0x9000u);
    CHECK(out_len == sizeof(small) + 2u && memcmp(out, small, sizeof(small)) == 0);
    printf("scp11: a store that replaces another and finds no room: '6A84' or '6581', the transaction doomed, the old store kept\n");
}

/*
 * The image tool's STORE DATA of DGIs (urdos_sd_store_dgis) keeps PK.CA-KLOC.ECDSA, a 65-octet '0036'
 * after its '00B9' (GPCS v2.4 Tables 11-104, 11-105), which its parse buffer of an AES key's size refused.
 */
static void test_scp11_image_dgis(void)
{
    static const uint8_t head[] = { 0x00u, 0xB9u, 0x1Bu, 0xB7u, 0x06u, 0x82u, 0x01u, URDOS_SCP11_KID_CA_KLOC, 0x83u, 0x01u, KVN,
                                    0xB9u, 0x09u, 0x95u, 0x01u, 0x82u, 0x80u, 0x01u, 0xB0u, 0x81u, 0x01u, 0x41u,
                                    0xB9u, 0x06u, 0x80u, 0x01u, 0xF0u, 0x85u, 0x01u, 0x00u, 0x00u, 0x36u, 0x41u };
    uint8_t d[sizeof(head) + 65u];
    urdos_sd_record r;

    scp11_card(URDOS_SD_ACCESS_ANY);
    memcpy(d, head, sizeof(head));
    CHECK_EQ_U(hex_bytes(SCP11_CA_Q, &d[sizeof(head)], 65u), 65u);
    test_work_begins();
    CHECK_EQ_U(urdos_sd_store_dgis(card.fs, MNO, d, sizeof(d)), URDOS_SD_STORE_OK);
    test_work_ends();
    CHECK(urdos_sd_record_read(card.fs, MNO, KVN, URDOS_SCP11_KID_CA_KLOC, &r));
    CHECK(r.count == 2u && r.c[0].type == URDOS_KEY_ECC_PUBLIC && r.c[0].len == 65u && memcmp(&r.values[r.c[0].at], &d[sizeof(head)], 65u) == 0);
    CHECK_EQ_U(urdos_sd_record_places(0u), 1u);
    CHECK_EQ_U(urdos_sd_record_places(URDOS_SD_VALUES_MAX), 3u);
    printf("scp11: the image tool's DGIs keep a 65-octet PK.CA-KLOC.ECDSA\n");
}

void test_scp11(void);
void test_scp11(void)
{
    test_scp11a();
    test_scp11_store_routing();
    test_scp11_image_dgis();
    test_scp11_store_full();
    test_scp11c_gate();
    test_scp11c_sessions();
    test_scp11c_transaction();
    test_scp11_ca_identifier_whitelist();
    test_scp11_chain();
    test_scp11_certificate_parts();
    test_scp11_recognition();
    test_scp11_certificates();
    test_scp11b_session();
    test_scp11b_s16();
    test_scp11b_refusals();
    test_scp11b_ends_scp03();
}
