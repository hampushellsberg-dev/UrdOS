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
 * UrdOS tests: the secure channel of ETSI TS 102 484 v11.2 over MANAGE SECURE CHANNEL and TRANSACT DATA (TS 102 221 v18.4
 * clauses 11.1.20 and 11.1.21). A terminal endpoint of the test's own, written from the clauses and sharing nothing with
 * core/src/sc484*.c but the primitives of urdos/crypto.h; tests/sc484_terminal.py holds both to Python's cryptography.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/atr.h"
#include "urdos/crypto.h"
#include "urdos/sc484.h"

#define USIM_AID "A0000000871002FF49FF0589"
#define RN_AID "A0000000871009FF49FF0589"
/* tests/support.c: ICCID 8988201234567890123 as EF ICCID holds it. */
static const uint8_t ICCID[10] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0xF3 };
static const uint8_t TERMINAL_ID[8] = { 0x35, 0x00, 0x10, 0x10, 0x12, 0x34, 0x56, 0x78 };
static const uint8_t TERMINAL_APPLI[] = { 'r', 'e', 'l', 'a', 'y', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't' };
static const uint8_t PLATFORM[] = { 'p', 'l', 'a', 't', 'f', 'o', 'r', 'm' };
static const uint8_t CAT[] = { 'C', 'A', 'T' };

/* The keys of the image, test values that protect nothing. */
static const uint8_t PSK_PLATFORM[32] = { 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
                                          0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F };
static const uint8_t PSK_CAT[16] = { 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F };
static const uint8_t PSK_USIM[16] = { 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F };
static const uint8_t PSK_RN[16] = { 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F };

/* Key Counter Limit of clause 5.1.4: RFU, Master SAs, Connection SAs per Master SA, transactions per Connection SA. */
static void limits_of(uint8_t dst[16], unsigned masters, unsigned connections, unsigned transactions)
{
    memset(dst, 0, 16u);
    dst[2] = (uint8_t)(masters >> 8);
    dst[3] = (uint8_t)masters;
    dst[4] = (uint8_t)(connections >> 24);
    dst[5] = (uint8_t)(connections >> 16);
    dst[6] = (uint8_t)(connections >> 8);
    dst[7] = (uint8_t)connections;
    dst[12] = (uint8_t)(transactions >> 24);
    dst[13] = (uint8_t)(transactions >> 16);
    dst[14] = (uint8_t)(transactions >> 8);
    dst[15] = (uint8_t)transactions;
}

static size_t hex(const char *text, uint8_t *dst, size_t cap)
{
    return hex_bytes(text, dst, cap);
}

static urdos_fs_error make_key(uint8_t index, uint8_t endpoint, const uint8_t *psk, uint8_t psk_len, const uint8_t *tapp, uint8_t tapp_len,
                               const uint8_t *uapp, uint8_t uapp_len, bool required, bool weak, const uint8_t limits[16])
{
    urdos_sc484_key key;

    memset(&key, 0, sizeof(key));
    key.endpoint = endpoint;
    key.weak = weak;
    key.required = required;
    key.key_len = psk_len;
    memcpy(key.key, psk, psk_len);
    key.terminal_id_len = sizeof(TERMINAL_ID);
    memcpy(key.terminal_id, TERMINAL_ID, sizeof(TERMINAL_ID));
    key.terminal_appli_len = tapp_len;
    memcpy(key.terminal_appli, tapp, tapp_len);
    key.uicc_appli_len = uapp_len;
    memcpy(key.uicc_appli, uapp, uapp_len);
    memcpy(key.limits, limits, 16u);
    return urdos_sc484_key_create(&ref_fs, index, &key);
}

static urdos_node rn_adf;
static urdos_node rn_imsi;

/* What the image is made with. */
#define WITH_PLATFORM 0x01u
#define WITH_CAT 0x02u
#define WITH_USIM 0x04u
#define WITH_RN 0x08u
#define PLATFORM_REQUIRED 0x10u
#define CAT_REQUIRED 0x20u
#define USIM_REQUIRED 0x40u
#define RN_WITHOUT_KEY 0x80u

static void image(unsigned with, const uint8_t limits[16])
{
    uint8_t usim[16];
    uint8_t rn[16];
    size_t usim_len = hex(USIM_AID, usim, sizeof(usim));
    size_t rn_len = hex(RN_AID, rn, sizeof(rn));

    fresh_with(TEST_IMAGE_SC484);
    test_work_begins();
    if ((with & (WITH_RN | RN_WITHOUT_KEY)) != 0u) {
        /* A USIM-RN beside the USIM (TS 31.102 v19.5 Annex L.1: "at least all mandatory files defined for a USIM"; one here). */
        urdos_file_spec spec;
        static const uint8_t imsi[9] = { 0x08, 0x09, 0x10, 0x10, 0x10, 0x32, 0x54, 0x76, 0x98 };

        memset(&spec, 0, sizeof(spec));
        spec.kind = URDOS_FILE_ADF;
        spec.shareable = true;
        spec.parent = tree.mf;
        spec.lcs = URDOS_LCS_ACTIVATED;
        spec.arr_fid = 0x2F06u;
        spec.arr_record = 1u;
        spec.df_name = rn;
        spec.df_name_len = (uint8_t)rn_len;
        spec.link = URDOS_NODE_NONE;
        CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &rn_adf), URDOS_FS_OK);
        /* Its EF ARR: READ always, UPDATE with ADM1, as the USIM's record 1 (tests/support.c). */
        {
            static const uint8_t rule[16] = { 0x80, 0x01, 0x01, 0x90, 0x00, 0x80, 0x01, 0x02, 0xA4, 0x06, 0x83, 0x01, 0x0A, 0x95, 0x01, 0x08 };
            urdos_node arr = URDOS_NODE_NONE;

            memset(&spec, 0, sizeof(spec));
            spec.kind = URDOS_FILE_EF_LINEAR_FIXED;
            spec.shareable = true;
            spec.fid = 0x6F06u;
            spec.parent = rn_adf;
            spec.lcs = URDOS_LCS_ACTIVATED;
            spec.arr_fid = 0x6F06u;
            spec.arr_record = 1u;
            spec.record_length = sizeof(rule);
            spec.record_count = 1u;
            spec.link = URDOS_NODE_NONE;
            CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &arr), URDOS_FS_OK);
            CHECK(urdos_fs_write_record(&ref_fs, arr, 1u, rule));
        }
        memset(&spec, 0, sizeof(spec));
        spec.kind = URDOS_FILE_EF_TRANSPARENT;
        spec.shareable = true;
        spec.fid = 0x6F07u;
        spec.parent = rn_adf;
        spec.lcs = URDOS_LCS_ACTIVATED;
        spec.arr_fid = 0x6F06u;
        spec.arr_record = 1u;
        spec.size = sizeof(imsi);
        spec.link = URDOS_NODE_NONE;
        CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &rn_imsi), URDOS_FS_OK);
        CHECK(urdos_fs_write(&ref_fs, rn_imsi, 0u, imsi, sizeof(imsi)));
    }
    if ((with & WITH_PLATFORM) != 0u) {
        CHECK_EQ_U(make_key(0u, URDOS_SC484_ENDPOINT_PLATFORM, PSK_PLATFORM, sizeof(PSK_PLATFORM), PLATFORM, sizeof(PLATFORM), PLATFORM,
                            sizeof(PLATFORM), (with & PLATFORM_REQUIRED) != 0u, false, limits),
                   URDOS_FS_OK);
    }
    if ((with & WITH_CAT) != 0u) {
        CHECK_EQ_U(make_key(1u, URDOS_SC484_ENDPOINT_CAT, PSK_CAT, sizeof(PSK_CAT), CAT, sizeof(CAT), CAT, sizeof(CAT),
                            (with & CAT_REQUIRED) != 0u, false, limits),
                   URDOS_FS_OK);
    }
    if ((with & WITH_USIM) != 0u) {
        CHECK_EQ_U(make_key(2u, URDOS_SC484_ENDPOINT_APPLICATION, PSK_USIM, sizeof(PSK_USIM), TERMINAL_APPLI, sizeof(TERMINAL_APPLI), usim,
                            (uint8_t)usim_len, (with & USIM_REQUIRED) != 0u, false, limits),
                   URDOS_FS_OK);
    }
    if ((with & WITH_RN) != 0u) {
        CHECK_EQ_U(make_key(3u, URDOS_SC484_ENDPOINT_APPLICATION, PSK_RN, sizeof(PSK_RN), TERMINAL_APPLI, sizeof(TERMINAL_APPLI), rn,
                            (uint8_t)rn_len, false, false, limits),
                   URDOS_FS_OK);
    }
    test_work_ends();
    /* A new card session on the image as made. */
    urdos_card_reset(&card);
}

static void plain_limits(uint8_t dst[16])
{
    limits_of(dst, 100u, 100u, 1000u);
}

/* ---- the test's terminal: TS 102 221 v18.4 clause 11.1.20 and TS 102 484 v11.2 clauses 7, 10 and 11 ---- */

typedef struct {
    uint8_t channel;
    uint8_t msa_id[16];
    uint8_t ms[32];
    uint8_t tnonce[16];
    uint8_t unonce[16];
    uint8_t csa_id[16];
    uint8_t csamac[16];
    uint8_t k_mac[16];
    uint8_t kic[16];
    uint8_t kid[16];
    uint8_t tsca;
    uint8_t tsim;
    uint8_t uca;
    uint8_t uim;
    uint8_t session;
    uint8_t container;
    uint64_t counter;
    uint8_t nonce_seed;
} terminal;

static uint8_t cla_of(uint8_t channel, uint8_t base)
{
    if (channel < 4u) {
        return (uint8_t)(base | channel);
    }
    return (uint8_t)(((base & 0x80u) != 0u ? 0xC0u : 0x40u) | (uint8_t)(channel - 4u));
}

/*
 * The terminal's commands go to the card as they are, or through a channel (the platform's, clause 5.2): then each is
 * an APDU of that channel's TRANSACT DATA, and `out` holds its R-APDU.
 */
static terminal *carrier;
static unsigned secured_bytes(terminal *t, const uint8_t *command, size_t len, uint8_t *r, size_t *r_len);

/* A command APDU; le < 0 for none. */
static unsigned apdu(uint8_t channel, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, int le)
{
    uint8_t a[300];
    size_t n = 0u;

    a[n++] = cla_of(channel, 0x00u);
    a[n++] = ins;
    a[n++] = p1;
    a[n++] = p2;
    if (len != 0u) {
        a[n++] = (uint8_t)len;
        memcpy(&a[n], data, len);
        n += len;
    }
    if (le >= 0) {
        a[n++] = (uint8_t)le;
    }
    if (carrier != NULL) {
        terminal *via = carrier;
        uint8_t r[300];
        size_t r_len = 0u;
        unsigned sw;

        const char *name = command_name(a[0], a[1]);

        carrier = NULL;
        sw = secured_bytes(via, a, n, r, &r_len);
        carrier = via;
        memcpy(out, r, r_len);
        out_len = r_len;
        /* The APDU inside is held to Table 10.16 as one outside is (tests/support.c run()). */
        if (name != NULL && (sw & 0xFF00u) != 0x6C00u && (sw & 0xFF00u) != 0x6100u && !table_10_16_allows(name, sw)) {
            CHECK(false);
            printf("  %s answered %04X inside, which its column does not have\n", name, sw);
        }
        return sw;
    }
    return run(a, n);
}

static void tlv(uint8_t *dst, size_t *at, uint8_t tag, const uint8_t *value, size_t len)
{
    dst[(*at)++] = tag;
    if (len >= 0x80u) {
        dst[(*at)++] = 0x81u;
    }
    dst[(*at)++] = (uint8_t)len;
    memcpy(&dst[*at], value, len);
    *at += len;
}

/* The command data of an operation, '73' around its objects, sent in blocks of `block` octets (clause 11.1.20.1). */
static unsigned msc_send(uint8_t channel, uint8_t p1, const uint8_t *objects, size_t len, size_t block)
{
    uint8_t data[600];
    size_t at = 0u;
    size_t sent = 0u;
    unsigned sw = 0u;

    tlv(data, &at, 0x73u, objects, len);
    while (sent < at) {
        size_t take = (at - sent > block) ? block : at - sent;

        sw = apdu(channel, 0x73u, p1, (sent == 0u) ? 0x80u : 0x00u, &data[sent], take, -1);
        sent += take;
        if (sent < at && sw != 0x63F1u) {
            return sw;
        }
    }
    return sw;
}

/* The response data, block by block with P2 'A0' and '20', each to the Le the card names. */
static unsigned msc_fetch(uint8_t channel, uint8_t p1, uint8_t *dst, size_t *len)
{
    unsigned sw;
    uint8_t p2 = 0xA0u;
    unsigned guard;

    *len = 0u;
    for (guard = 0u; guard < 8u; guard++) {
        sw = apdu(channel, 0x73u, p1, p2, NULL, 0u, 0x00);
        if ((sw & 0xFF00u) == 0x6C00u) {
            sw = apdu(channel, 0x73u, p1, p2, NULL, 0u, (int)(sw & 0xFFu));
        }
        if (sw != 0x9000u && sw != 0x62F1u) {
            return sw;
        }
        memcpy(&dst[*len], out, out_len - 2u);
        *len += out_len - 2u;
        if (sw == 0x9000u) {
            return sw;
        }
        p2 = 0x20u;
    }
    return 0u;
}

/* The value of the one object of `tag` inside a '73' or '53' response. */
static const uint8_t *object(const uint8_t *data, size_t len, uint8_t tag, size_t *value_len)
{
    size_t at = 2u;

    if (len < 2u) {
        return NULL;
    }
    if (data[1] == 0x81u) {
        at = 3u;
    }
    while (at + 2u <= len) {
        size_t l = data[at + 1u];
        size_t head = 2u;

        if (l == 0x81u) {
            l = data[at + 2u];
            head = 3u;
        }
        if (data[at] == tag) {
            *value_len = l;
            return &data[at + head];
        }
        at += head + l;
    }
    return NULL;
}

/* Clause 11: Kexp(K, str) = T1 || T2 || ..., T1 = HMAC(K, str || 01), Tn = HMAC(K, Tn-1 || str || n). */
static void kexp(const uint8_t *k, size_t k_len, const uint8_t *str, size_t str_len, uint8_t *dst, size_t len)
{
    uint8_t in[32 + 64 + 1];
    uint8_t t[32];
    size_t done = 0u;
    unsigned n = 1u;

    while (done < len) {
        size_t at = 0u;
        size_t take = (len - done > 32u) ? 32u : len - done;

        if (n > 1u) {
            memcpy(in, t, 32u);
            at = 32u;
        }
        memcpy(&in[at], str, str_len);
        at += str_len;
        in[at++] = (uint8_t)n;
        CHECK(urdos_hmac_sha256(k, k_len, in, at, t));
        memcpy(&dst[done], t, take);
        done += take;
        n++;
    }
}

static void mac16(const uint8_t *k, size_t k_len, const uint8_t *in, size_t len, uint8_t dst[16])
{
    uint8_t full[32];

    CHECK(urdos_hmac_sha256(k, k_len, in, len, full));
    memcpy(dst, full, 16u);
}

/* Establish SA - Master SA (Table 11.23) with a strong pre-shared key; the response's MSA_ID and MS = HMAC(PSK, MSA_ID). */
static unsigned master(terminal *t, uint8_t channel, uint8_t mechanisms, const uint8_t *tapp, size_t tapp_len, const uint8_t *uapp,
                       size_t uapp_len, const uint8_t *psk, size_t psk_len)
{
    uint8_t objects[128];
    uint8_t response[64];
    size_t at = 0u;
    size_t n = 0u;
    size_t v = 0u;
    const uint8_t *p;
    unsigned sw;

    memset(t, 0, sizeof(*t));
    t->channel = channel;
    tlv(objects, &at, 0x87u, &mechanisms, 1u);
    tlv(objects, &at, 0x83u, TERMINAL_ID, sizeof(TERMINAL_ID));
    tlv(objects, &at, 0x84u, tapp, tapp_len);
    tlv(objects, &at, 0x85u, ICCID, sizeof(ICCID));
    tlv(objects, &at, 0x86u, uapp, uapp_len);
    sw = msc_send(channel, 0x01u, objects, at, 255u);
    if (sw != 0x62F3u) {
        return sw;
    }
    sw = msc_fetch(channel, 0x01u, response, &n);
    CHECK_EQ_U(sw, 0x9000);
    CHECK_EQ_U(response[0], 0x73);
    p = object(response, n, 0x87u, &v);
    CHECK(p != NULL && v == 1u && p[0] == 0x82u);
    p = object(response, n, 0x88u, &v);
    CHECK(p != NULL && v == 16u);
    if (p != NULL && v == 16u) {
        memcpy(t->msa_id, p, 16u);
        CHECK(urdos_hmac_sha256(psk, psk_len, t->msa_id, 16u, t->ms));
    }
    return sw;
}

/* Establish SA - Connection SA (Table 11.25), then Start Secure Channel (Table 11.27), the MACs checked both ways. */
static unsigned connection(terminal *t, uint8_t tsca, uint8_t tsim, uint8_t container)
{
    uint8_t objects[128];
    uint8_t response[128];
    uint8_t str[32];
    uint8_t material[58];
    uint8_t in[80];
    uint8_t expected[16];
    size_t at = 0u;
    size_t n = 0u;
    size_t v = 0u;
    const uint8_t *p;
    unsigned sw;
    unsigned i;

    t->tsca = tsca;
    t->tsim = tsim;
    for (i = 0u; i < 16u; i++) {
        t->tnonce[i] = (uint8_t)(0xA0u + i + t->nonce_seed);
    }
    t->nonce_seed++;
    in[0] = tsca;
    in[1] = tsim;
    tlv(objects, &at, 0x89u, in, 2u);
    tlv(objects, &at, 0x88u, t->msa_id, 16u);
    tlv(objects, &at, 0x8Au, t->tnonce, 16u);
    sw = msc_send(t->channel, 0x02u, objects, at, 255u);
    if (sw != 0x62F3u) {
        return sw;
    }
    CHECK_EQ_U(msc_fetch(t->channel, 0x02u, response, &n), 0x9000);
    p = object(response, n, 0x89u, &v);
    CHECK(p != NULL && v == 2u);
    if (p == NULL || v != 2u) {
        return 0u;
    }
    t->uca = p[0];
    t->uim = p[1];
    p = object(response, n, 0x8Bu, &v);
    CHECK(p != NULL && v == 16u);
    memcpy(t->csa_id, p, 16u);
    p = object(response, n, 0x8Cu, &v);
    CHECK(p != NULL && v == 16u);
    memcpy(t->unonce, p, 16u);
    p = object(response, n, 0x8Fu, &v);
    CHECK(p != NULL && v == 16u);
    memcpy(t->csamac, p, 16u);
    /* Clause 7.3: the terminal's own KMaterial, and CSAMAC' against CSAMAC. */
    memcpy(str, t->unonce, 16u);
    memcpy(&str[16], t->tnonce, 16u);
    kexp(t->ms, 32u, str, 32u, material, sizeof(material));
    memcpy(t->k_mac, material, 16u);
    memcpy(t->kic, &material[16], 16u);
    memcpy(t->kid, &material[32], 16u);
    at = 0u;
    memcpy(&in[at], t->msa_id, 16u);
    at += 16u;
    memcpy(&in[at], t->tnonce, 16u);
    at += 16u;
    in[at++] = tsca;
    in[at++] = tsim;
    memcpy(&in[at], t->csa_id, 16u);
    at += 16u;
    memcpy(&in[at], t->unonce, 16u);
    at += 16u;
    in[at++] = t->uca;
    in[at++] = t->uim;
    mac16(t->k_mac, 16u, in, at, expected);
    CHECK(memcmp(expected, t->csamac, 16u) == 0);
    /* Start Secure Channel, SSCMAC = HMAC(K_MAC, CSA_ID || Unonce || UCA || UIM || CSAMAC). */
    at = 0u;
    memcpy(&in[at], t->csa_id, 16u);
    at += 16u;
    memcpy(&in[at], t->unonce, 16u);
    at += 16u;
    in[at++] = t->uca;
    in[at++] = t->uim;
    memcpy(&in[at], t->csamac, 16u);
    at += 16u;
    mac16(t->k_mac, 16u, in, at, expected);
    at = 0u;
    in[0] = t->uca;
    in[1] = t->uim;
    tlv(objects, &at, 0x89u, in, 2u);
    tlv(objects, &at, 0x8Bu, t->csa_id, 16u);
    tlv(objects, &at, 0x8Du, expected, 16u);
    tlv(objects, &at, 0x8Eu, &container, 1u);
    sw = msc_send(t->channel, 0x03u, objects, at, 255u);
    if (sw != 0x62F3u) {
        return sw;
    }
    CHECK_EQ_U(msc_fetch(t->channel, 0x03u, response, &n), 0x9000);
    CHECK(n == 3u && response[0] == 0x53u && response[1] == 0x01u && (response[2] & 0x3Fu) == 0u);
    t->session = (uint8_t)(response[2] >> 6);
    t->container = container;
    t->counter = 0u;
    return 0x9000u;
}

static void checksum(const terminal *t, const uint8_t *data, size_t len, uint8_t dst[8])
{
    if (t->uim == 0x04u) {
        CHECK(urdos_aes_cmac(t->kid, 16u, data, len, dst, 8u));
    } else {
        /* TS 102 225 v19 clause 5.1.3.2: CRC 32, its register highest octet first, then four '00'. */
        uint32_t crc = 0xFFFFFFFFu;
        size_t i;
        unsigned bit;

        for (i = 0u; i < len; i++) {
            crc ^= data[i];
            for (bit = 0u; bit < 8u; bit++) {
                crc = (crc & 1u) ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
            }
        }
        crc ^= 0xFFFFFFFFu;
        dst[0] = (uint8_t)(crc >> 24);
        dst[1] = (uint8_t)(crc >> 16);
        dst[2] = (uint8_t)(crc >> 8);
        dst[3] = (uint8_t)crc;
        memset(&dst[4], 0, 4u);
    }
}

static void put64(uint8_t *p, uint64_t v)
{
    unsigned i;

    for (i = 0u; i < 8u; i++) {
        p[i] = (uint8_t)(v >> (56u - 8u * i));
    }
}

static uint64_t get64(const uint8_t *p)
{
    uint64_t v = 0u;
    unsigned i;

    for (i = 0u; i < 8u; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

/* Table 10.1 and 10.3: the encrypted blob TLV of an APDU at a counter, with `extra` blocks of padding. */
static size_t blob_of(const terminal *t, const uint8_t *command, size_t len, uint64_t counter, uint8_t *blob, bool corrupt)
{
    uint8_t plain[400];
    size_t at = 0u;
    size_t pad;
    size_t h = 0u;

    memset(plain, 0x5A, 8u);
    at = 8u;
    put64(&plain[at], counter);
    at += 8u;
    plain[at++] = 0x82u;
    if (len >= 0x80u) {
        plain[at++] = 0x81u;
    }
    plain[at++] = (uint8_t)len;
    memcpy(&plain[at], command, len);
    at += len;
    pad = (16u - (at + 8u) % 16u) % 16u;
    memset(&plain[at], 0xA5, pad);
    at += pad;
    checksum(t, plain, at, &plain[at]);
    if (corrupt) {
        plain[at] ^= 0x01u;
    }
    at += 8u;
    blob[h++] = 0x81u;
    if (at >= 0x100u) {
        blob[h++] = 0x82u;
        blob[h++] = (uint8_t)(at >> 8);
    } else if (at >= 0x80u) {
        blob[h++] = 0x81u;
    }
    blob[h++] = (uint8_t)at;
    CHECK(urdos_aes_cbc(t->kic, 16u, false, plain, at, &blob[h]));
    return h + at;
}

/* The blob sent in TRANSACT DATA blocks of the container size, '80' each (Table 11.32); the last status returned. */
static unsigned td_send(const terminal *t, const uint8_t *blob, size_t len)
{
    size_t blocks = (len + t->container - 1u) / t->container;
    size_t i;
    unsigned sw = 0u;

    for (i = 0u; i < blocks; i++) {
        uint8_t data[260];
        size_t at = 0u;
        size_t take = (len - i * t->container > t->container) ? t->container : len - i * t->container;

        data[at++] = 0x80u;
        if (t->container >= 0x80u) {
            data[at++] = 0x81u;
        }
        data[at++] = t->container;
        memset(&data[at], 0, t->container);
        memcpy(&data[at], &blob[i * t->container], take);
        at += t->container;
        sw = apdu(t->channel, 0x75u, (uint8_t)(((unsigned)t->session << 6) | 0x04u), (uint8_t)(blocks - 1u - i), data, at, -1);
        if (i + 1u < blocks && (sw & 0xFF01u) != 0x9200u) {
            return sw;
        }
    }
    return sw;
}

/* The response blob, block by block, and opened: the R-APDU into out. */
static unsigned td_receive(terminal *t, uint8_t *dst, size_t *dst_len)
{
    uint8_t blob[400];
    uint8_t plain[400];
    uint8_t sum[8];
    size_t at = 0u;
    size_t h;
    size_t total = 0u;
    size_t value;
    size_t l;
    size_t lh;
    unsigned guard;
    unsigned sw = 0u;
    uint8_t block = (uint8_t)(1u + ((t->container >= 0x80u) ? 2u : 1u) + t->container);

    for (guard = 0u; guard < 8u; guard++) {
        const uint8_t *d = out;

        sw = apdu(t->channel, 0x75u, (uint8_t)(t->session << 6), 0x00u, NULL, 0u, block);
        if ((sw & 0xFF00u) != 0x9200u || out_len != (size_t)block + 2u) {
            return sw;
        }
        CHECK_EQ_U(sw & 0x06u, (unsigned)(t->session << 1));
        memcpy(&blob[at], &d[block - t->container], t->container);
        at += t->container;
        if ((sw & 0x01u) == 0u) {
            break;
        }
    }
    h = (blob[1] == 0x82u) ? 4u : (blob[1] == 0x81u) ? 3u : 2u;
    value = (h == 4u) ? ((size_t)blob[2] << 8 | blob[3]) : (h == 3u) ? blob[2] : blob[1];
    total = h + value;
    CHECK(blob[0] == 0x81u && total <= at && value % 16u == 0u);
    CHECK(urdos_aes_cbc(t->kic, 16u, true, &blob[h], value, plain));
    checksum(t, plain, value - 8u, sum);
    CHECK(memcmp(sum, &plain[value - 8u], 8u) == 0);
    /* Clause 7.4: the counter of the response is the one of the command plus one. */
    CHECK(get64(&plain[8]) == t->counter + 1u);
    t->counter = get64(&plain[8]);
    CHECK_EQ_U(plain[16], 0x83);
    lh = (plain[17] == 0x81u) ? 2u : 1u;
    l = (lh == 2u) ? plain[18] : plain[17];
    memcpy(dst, &plain[17u + lh], l);
    *dst_len = l;
    return sw;
}

/* One APDU through the channel: its R-APDU, data and status. */
static unsigned secured(terminal *t, const char *command_hex, uint8_t *r, size_t *r_len)
{
    uint8_t command[300];
    size_t len = hex(command_hex, command, sizeof(command));

    return secured_bytes(t, command, len, r, r_len);
}

static unsigned secured_bytes(terminal *t, const uint8_t *command, size_t len, uint8_t *r, size_t *r_len)
{
    uint8_t blob[400];
    size_t n;
    unsigned sw;

    t->counter++;
    n = blob_of(t, command, len, t->counter, blob, false);
    sw = td_send(t, blob, n);
    if ((sw & 0xFF00u) != 0x9200u || (sw & 0x01u) == 0u) {
        return sw;
    }
    sw = td_receive(t, r, r_len);
    if ((sw & 0xFF00u) != 0x9200u || *r_len < 2u) {
        return 0u;
    }
    return ((unsigned)r[*r_len - 2u] << 8) | r[*r_len - 1u];
}

/* ---- the tables, each held to a transcription of the page ---- */

static void sc484_tables(void)
{
    static const struct { uint8_t v; const char *n; } p1[] = { { 0x00, "RETRIEVE_ENDPOINTS" }, { 0x01, "MASTER_SA" }, { 0x02, "CONNECTION_SA" },
                                                            { 0x03, "START_SECURE_CHANNEL" }, { 0x04, "TERMINATE_SA" } };
    static const struct { uint8_t v; bool r; } p2[] = { { 0x80, false }, { 0x00, false }, { 0x40, false }, { 0xA0, true }, { 0x20, true }, { 0x60, true } };
    static const uint8_t tags[] = { 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F };
    static const uint8_t data_tags[] = { 0x80, 0x81, 0x82, 0x83 };
    static const struct { uint8_t bit; uint8_t use; } agreement[] = { { 0x01, URDOS_SC484_NEEDS_GBA }, { 0x02, URDOS_SC484_BUILT },
                                                                       { 0x04, URDOS_SC484_NEEDS_TLS }, { 0x08, URDOS_SC484_NEEDS_TLS } };
    static const struct { uint8_t bit; uint8_t use; } cipher[] = { { 0x01, URDOS_SC484_RESERVED }, { 0x02, URDOS_SC484_EXCLUDED_DES },
                                                                    { 0x04, URDOS_SC484_BUILT }, { 0x80, URDOS_SC484_NO_PROPRIETARY } };
    static const struct { uint8_t bit; uint8_t use; } integrity[] = { { 0x01, URDOS_SC484_BUILT }, { 0x02, URDOS_SC484_RESERVED },
                                                                       { 0x04, URDOS_SC484_BUILT }, { 0x80, URDOS_SC484_NO_PROPRIETARY } };
    static const struct { uint8_t bit; uint8_t use; } transport[] = { { 0x01, URDOS_SC484_BUILT }, { 0x02, URDOS_SC484_NEEDS_USB }, { 0x04, URDOS_SC484_NEEDS_TLS } };
    static const struct { uint8_t bit; uint8_t use; } types[] = { { 0x01, URDOS_SC484_NEEDS_TLS }, { 0x02, URDOS_SC484_NEEDS_USB },
                                                                   { 0x04, URDOS_SC484_BUILT }, { 0x08, URDOS_SC484_NO_PROPRIETARY } };
    static const int outside[] = { URDOS_CMD_GET_RESPONSE, URDOS_CMD_MANAGE_SECURE_CHANNEL, URDOS_CMD_TRANSACT_DATA };
    static const int inside[] = { URDOS_CMD_TERMINAL_PROFILE, URDOS_CMD_ENVELOPE, URDOS_CMD_FETCH, URDOS_CMD_TERMINAL_RESPONSE };
    unsigned n;

    /* TS 102 221 v18.4 Table 11.21a: 5 values. */
    n = 0u;
#define ROW(value, name) CHECK(n < 5u && p1[n].v == (value) && strcmp(p1[n].n, #name) == 0); n++;
    URDOS_SC484_P1_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(n, 5);
    /* Table 11.21b: 6 values. */
    n = 0u;
#define ROW(value, name, response) CHECK(n < 6u && p2[n].v == (value) && p2[n].r == (response)); n++;
    URDOS_SC484_P2_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(n, 6);
    /* TS 101 220 v19 Tables 7.21 (15 tags) and 7.22 (4). */
    n = 0u;
#define ROW(tag, name) CHECK(n < sizeof(tags) && tags[n] == (tag)); n++;
    URDOS_SC484_TAG_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(n, sizeof(tags));
    n = 0u;
#define ROW(tag, name) CHECK(n < sizeof(data_tags) && data_tags[n] == (tag)); n++;
    URDOS_SC484_DATA_TAG_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(n, sizeof(data_tags));
#define BITS(table, list, count)                                                         \
    n = 0u;                                                                              \
    table(ROW)                                                                           \
    CHECK_EQ_U(n, count);
#define ROW(b_, n_, u_) CHECK(n < 4u && agreement[n].bit == (b_) && agreement[n].use == (u_)); n++;
    BITS(URDOS_SC484_KEY_AGREEMENT_TABLE, agreement, 4)
#undef ROW
#define ROW(b_, n_, u_) CHECK(n < 4u && cipher[n].bit == (b_) && cipher[n].use == (u_)); n++;
    BITS(URDOS_SC484_CIPHER_TABLE, cipher, 4)
#undef ROW
#define ROW(b_, n_, u_) CHECK(n < 4u && integrity[n].bit == (b_) && integrity[n].use == (u_)); n++;
    BITS(URDOS_SC484_INTEGRITY_TABLE, integrity, 4)
#undef ROW
#define ROW(b_, n_, u_) CHECK(n < 3u && transport[n].bit == (b_) && transport[n].use == (u_)); n++;
    BITS(URDOS_SC484_TRANSPORT_TABLE, transport, 3)
#undef ROW
#define ROW(b_, n_, u_) CHECK(n < 4u && types[n].bit == (b_) && types[n].use == (u_)); n++;
    BITS(URDOS_SC484_TYPE_TABLE, types, 4)
#undef ROW
#undef BITS
    n = 0u;
#define ROW(value, name) CHECK((value) == n + 1u); n++;
    URDOS_SC484_ENDPOINT_TYPE_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(n, 2);
    /* TS 102 484 v11.2 Tables 9.1 (3 rows) and 9.2 (4). */
    n = 0u;
#define ROW(name) CHECK(n < 3u && outside[n] == (int)URDOS_CMD_##name); n++;
    URDOS_SC484_OUTSIDE_PLATFORM(ROW)
#undef ROW
    CHECK_EQ_U(n, 3);
    n = 0u;
#define ROW(name) CHECK(n < 4u && inside[n] == (int)URDOS_CMD_##name); n++;
    URDOS_SC484_INSIDE_CAT(ROW)
#undef ROW
    CHECK_EQ_U(n, 4);
    /* Byte 2 b6 b5 of the capability: no information, two, three, four. */
    CHECK_EQ_U(URDOS_SC484_CONCURRENT(0u), 0x00);
    CHECK_EQ_U(URDOS_SC484_CONCURRENT(1u), 0x00);
    CHECK_EQ_U(URDOS_SC484_CONCURRENT(2u), 0x10);
    CHECK_EQ_U(URDOS_SC484_CONCURRENT(3u), 0x20);
    CHECK_EQ_U(URDOS_SC484_CONCURRENT(4u), 0x30);
}

/* Every refusal of the policy is in its command's column of Table 10.16 (and TS 31.102 v19.5 clause 7.3.2 for a USIM's). */
static void sc484_refusals_in_their_columns(void)
{
    static const struct { int index; const char *column; } rows[] = {
        { URDOS_CMD_SELECT, "SELECT" }, { URDOS_CMD_STATUS, "STATUS" }, { URDOS_CMD_READ_BINARY, "READ_BINARY" },
        { URDOS_CMD_UPDATE_BINARY, "UPDATE_BINARY" }, { URDOS_CMD_READ_RECORD, "READ_RECORD" }, { URDOS_CMD_UPDATE_RECORD, "UPDATE_RECORD" },
        { URDOS_CMD_SEARCH_RECORD, "SEARCH_RECORD" }, { URDOS_CMD_INCREASE, "INCREASE" }, { URDOS_CMD_VERIFY_PIN, "VERIFY_PIN" },
        { URDOS_CMD_CHANGE_PIN, "CHANGE_PIN" }, { URDOS_CMD_DISABLE_PIN, "DISABLE_PIN" }, { URDOS_CMD_ENABLE_PIN, "ENABLE_PIN" },
        { URDOS_CMD_UNBLOCK_PIN, "UNBLOCK_PIN" }, { URDOS_CMD_DEACTIVATE_FILE, "DEACTIVATE_FILE" }, { URDOS_CMD_ACTIVATE_FILE, "ACTIVATE_FILE" },
        { URDOS_CMD_AUTHENTICATE, "AUTHENTICATE" }, { URDOS_CMD_GET_CHALLENGE, "GET_CHALLENGE" }, { URDOS_CMD_TERMINAL_PROFILE, "TERMINAL_PROFILE" },
        { URDOS_CMD_ENVELOPE, "ENVELOPE" }, { URDOS_CMD_FETCH, "FETCH" }, { URDOS_CMD_TERMINAL_RESPONSE, "TERMINAL_RESPONSE" },
        { URDOS_CMD_MANAGE_CHANNEL, "MANAGE_CHANNEL" }, { URDOS_CMD_RETRIEVE_DATA, "RETRIEVE_DATA" }, { URDOS_CMD_SET_DATA, "SET_DATA" },
        { URDOS_CMD_TERMINAL_CAPABILITY, "TERMINAL_CAPABILITY" }, { URDOS_CMD_MANAGE_SECURE_CHANNEL, "MANAGE_SECURE_CHANNEL" },
        { URDOS_CMD_TRANSACT_DATA, "TRANSACT_DATA" }, { URDOS_CMD_SUSPEND_UICC, "SUSPEND_UICC" }, { URDOS_CMD_GET_IDENTITY, "GET_IDENTITY" },
        { URDOS_CMD_MANAGE_LSI, "MANAGE_LSI" }, { URDOS_CMD_CREATE_FILE, "CREATE_FILE" }, { URDOS_CMD_DELETE_FILE, "DELETE_FILE" },
        { URDOS_CMD_RESIZE_FILE, "RESIZE_FILE" },
    };
    unsigned i;

    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        urdos_sw sw = urdos_sc484_refusal(rows[i].index);

        if (!table_10_16_allows(rows[i].column, sw)) {
            CHECK(false);
            printf("  %s refused %04X, not in its column\n", rows[i].column, sw);
        }
    }
    /* TS 31.102 v19.5 clause 7.3.2 has neither '69 89' nor '69 00' for AUTHENTICATE and GET IDENTITY. */
    CHECK_EQ_U(urdos_sc484_refusal(URDOS_CMD_AUTHENTICATE), 0x6985);
    CHECK_EQ_U(urdos_sc484_refusal(URDOS_CMD_GET_IDENTITY), 0x6985);
    CHECK_EQ_U(urdos_sc484_refusal((int)URDOS_CMD_COUNT), 0x6985);
}

/* Clause 11's Kexp and the derivations against the test's own and against values from Python's cryptography. */
static void sc484_derivations(void)
{
    /*
     * Kexp(K = '00'..'1F', str = 'A0'..'BF') for 100 octets, from Python's cryptography (HMAC-SHA-256); tests/sc484_terminal.py
     * computes it again from this file at every run.
     */
    static const char KEXP_VECTOR[] =
        "9dd590e54ceb1bafffcf5b84ee3cde0755f34d81a3f392a158bc3a75062372a2792b79e2d3f7b2d035e2c022f23264a3a7ce93e0208b11e89c15"
        "cc0e0312b021505f88ffe7b4b6a1c214a5faa8f09624c7e39c8edade32e48736e95b382153824cb878e2";
    uint8_t key[32];
    uint8_t str[32];
    uint8_t expected[100];
    uint8_t card_out[100];
    uint8_t test_out[100];
    unsigned i;

    CHECK_EQ_U(hex(KEXP_VECTOR, expected, sizeof(expected)), 100);
    for (i = 0u; i < 32u; i++) {
        key[i] = (uint8_t)i;
        str[i] = (uint8_t)(0xA0u + i);
    }
    /* Every length up to four iterations, so that the boundaries at 32, 64 and 96 octets are crossed; 58 is KMaterial. */
    for (i = 0u; i <= 100u; i++) {
        memset(card_out, 0, sizeof(card_out));
        CHECK(urdos_sc484_kexp(key, 32u, str, 32u, card_out, i));
        kexp(key, 32u, str, 32u, test_out, i);
        CHECK(i == 0u || (memcmp(card_out, test_out, i) == 0 && memcmp(card_out, expected, i) == 0));
    }
    /* A str longer than the card's bound is refused, not truncated. */
    {
        uint8_t long_str[65];

        memset(long_str, 1, sizeof(long_str));
        CHECK(!urdos_sc484_kexp(key, 32u, long_str, sizeof(long_str), card_out, 32u));
    }
    /* The choices of the card among what the terminal offers. */
    CHECK_EQ_U(urdos_sc484_choose_cipher(0x87u), 0x04);
    CHECK_EQ_U(urdos_sc484_choose_cipher(0x83u), 0x00);
    CHECK_EQ_U(urdos_sc484_choose_integrity(0x05u), 0x04);
    CHECK_EQ_U(urdos_sc484_choose_integrity(0x83u), 0x01);
    CHECK_EQ_U(urdos_sc484_choose_integrity(0x82u), 0x00);
    {
        uint8_t sum[8];
        static const uint8_t five[5] = { 1, 2, 3, 4, 5 };

        /* TS 102 225 v19 Annex B: '47 0B 99 F4' for '01 02 03 04 05'. */
        CHECK(urdos_sc484_checksum(0x01u, key, five, sizeof(five), sum));
        CHECK(sum[0] == 0x47u && sum[1] == 0x0Bu && sum[2] == 0x99u && sum[3] == 0xF4u && sum[4] == 0u && sum[7] == 0u);
        CHECK(!urdos_sc484_checksum(0x02u, key, five, sizeof(five), sum));
        CHECK(!urdos_sc484_checksum(0x00u, key, five, sizeof(five), sum));
    }
}

/* ---- the platform's channel, whole (TS 102 484 v11.2 clauses 7 and 9.1) ---- */

static void sc484_platform_channel(void)
{
    uint8_t limits[16];
    uint8_t response[300];
    uint8_t r[300];
    size_t n = 0u;
    size_t v = 0u;
    const uint8_t *p;
    terminal t;
    unsigned sw;

    plain_limits(limits);
    image(WITH_PLATFORM | WITH_USIM, limits);
    /* Retrieve UICC Endpoints: UICC_ID and the two endpoints (Table 11.22). */
    CHECK_EQ_U(msc_fetch(0u, 0x00u, response, &n), 0x9000);
    CHECK_EQ_U(response[0], 0x73);
    p = object(response, n, 0x81u, &v);
    CHECK(p != NULL && v == 10u && memcmp(p, ICCID, 10u) == 0);
    p = object(response, n, 0x82u, &v);
    CHECK(p != NULL && v == 7u + sizeof(PLATFORM) && p[0] == 0x01u && p[1] == 0x01u && (p[2] & 0x0Fu) == 0x04u && p[3] == 0x02u &&
          p[4] == URDOS_SC484_CONTAINER_MAX && p[5] == 0xFFu && p[6] == 0xFFu && memcmp(&p[7], PLATFORM, sizeof(PLATFORM)) == 0);
    /* A response block Le cannot take is told its length, and the block is the same when asked again. */
    CHECK_EQ_U(apdu(0u, 0x73u, 0x00u, 0xA0u, NULL, 0u, 0x10) & 0xFFFFu, 0x62F1);
    CHECK_EQ_U(out_len, 0x12u);
    CHECK_EQ_U(apdu(0u, 0x73u, 0x00u, 0x20u, NULL, 0u, 0x10), 0x62F1);
    CHECK(memcmp(out, &response[0x10], 0x10u) == 0);
    CHECK_EQ_U(apdu(0u, 0x73u, 0x00u, 0x60u, NULL, 0u, 0x10), 0x62F1);
    CHECK(memcmp(out, &response[0x10], 0x10u) == 0);

    /* Master SA, Connection SA, Start (clauses 7.2, 7.3), the MACs checked by the terminal's side. */
    CHECK_EQ_U(master(&t, 0u, 0x0Au, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), PSK_PLATFORM, sizeof(PSK_PLATFORM)), 0x9000);
    CHECK_EQ_U(connection(&t, 0x84u, 0x05u, 64u), 0x9000);
    CHECK_EQ_U(t.uca, 0x04);
    CHECK_EQ_U(t.uim, 0x04);
    /* Clause 9.1: only Table 9.1 outside, and nothing on another channel. */
    CHECK_EQ_U(run_hex("00A40004022FE2"), 0x6989);
    CHECK_EQ_U(run_hex("00B0000002"), 0x6989);
    CHECK_EQ_U(run_hex("80F2000000"), 0x6900);
    CHECK_EQ_U(run_hex("0070000001"), 0x6989);
    /* Inside: SELECT EF ICCID and READ BINARY, the R-APDU whole. */
    sw = secured(&t, "00A4000C022FE2", r, &n);
    CHECK_EQ_U(sw, 0x9000);
    CHECK_EQ_U(n, 2);
    sw = secured(&t, "00B000000A", r, &n);
    CHECK_EQ_U(sw, 0x9000);
    CHECK(n == 12u && memcmp(r, ICCID, 10u) == 0);
    /* A case 4 command: SELECT with the FCP, its data by the GET RESPONSE the card does itself. */
    sw = secured(&t, "00A4000402" "2FE2" "00", r, &n);
    CHECK_EQ_U(sw, 0x9000);
    CHECK(n > 2u && r[0] == 0x62u);
    /* Logical channels inside the platform's channel (clause 9.1: "It shall be possible to use logical channels in the encrypted APDU payload"). */
    sw = secured(&t, "0070000001", r, &n);
    CHECK_EQ_U(sw, 0x9000);
    CHECK(n == 3u && r[0] == 0x01u);
    sw = secured(&t, "01A4000C022FE2", r, &n);
    CHECK_EQ_U(sw, 0x9000);
    sw = secured(&t, "01B0000002", r, &n);
    CHECK(sw == 0x9000u && n == 4u && r[0] == 0x98u && r[1] == 0x88u);
    /* An error of the APDU is the APDU's: inside the R-APDU, the TRANSACT DATA itself normal. */
    sw = secured(&t, "00A4000C027F7F", r, &n);
    CHECK_EQ_U(sw, 0x6A82);
    /* Logical channel 0 is the platform's: the card refuses another channel outside. */
    CHECK_EQ_U(apdu(1u, 0xB0u, 0x00u, 0x00u, NULL, 0u, 2), 0x6881);
    /* Terminate the Connection SA: a wrong MAC is '98 62' and ends nothing; the right one ends it. */
    {
        uint8_t objects[40];
        uint8_t value[32];
        size_t at = 0u;

        memcpy(value, t.csa_id, 16u);
        mac16(t.k_mac, 16u, t.csa_id, 16u, &value[16]);
        value[31] ^= 0x01u;
        tlv(objects, &at, 0x8Bu, value, 32u);
        CHECK_EQ_U(msc_send(0u, 0x04u, objects, at, 255u), 0x9862);
        sw = secured(&t, "00B000000A", r, &n);
        CHECK_EQ_U(sw, 0x9000);
        value[31] ^= 0x01u;
        at = 0u;
        tlv(objects, &at, 0x8Bu, value, 32u);
        CHECK_EQ_U(msc_send(0u, 0x04u, objects, at, 255u), 0x9000);
        /* Terminated: the session names nothing, and commands outside are taken again. */
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)((unsigned)t.session << 6), 0x00u, NULL, 0u, 0x00), 0x6A86);
        CHECK_EQ_U(run_hex("00A4000C022FE2"), 0x9000);
        /* A non-existing SA is terminated with success (clause 11.1.20.6.1). */
        CHECK_EQ_U(msc_send(0u, 0x04u, objects, at, 255u), 0x9000);
    }
    /* A new Connection SA from the same Master SA resumes the channel (clause 7.5), its counter new. */
    CHECK_EQ_U(connection(&t, 0x04u, 0x01u, 100u), 0x9000);
    CHECK_EQ_U(t.uim, 0x01);
    sw = secured(&t, "00A4000C022FE2", r, &n);
    CHECK_EQ_U(sw, 0x9000);
    sw = secured(&t, "00B000000A", r, &n);
    CHECK(sw == 0x9000u && n == 12u);
    /* Terminate the Master SA: its Connection SAs go with it (clause 5.1.3.3). */
    {
        uint8_t objects[40];
        uint8_t value[32];
        size_t at = 0u;

        memcpy(value, t.msa_id, 16u);
        mac16(t.ms, 32u, t.msa_id, 16u, &value[16]);
        tlv(objects, &at, 0x88u, value, 32u);
        CHECK_EQ_U(msc_send(0u, 0x04u, objects, at, 255u), 0x9000);
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)((unsigned)t.session << 6), 0x00u, NULL, 0u, 0x00), 0x6A86);
        CHECK_EQ_U(connection(&t, 0x04u, 0x04u, 64u), 0x6A80);
    }
}

/* Clause 7.4 and clause 10: a message that does not verify is not actioned; a replayed counter neither; blocks again. */
static void sc484_messages_checked(void)
{
    uint8_t limits[16];
    uint8_t blob[400];
    uint8_t r[300];
    size_t n;
    terminal t;
    unsigned sw;

    plain_limits(limits);
    image(WITH_PLATFORM, limits);
    CHECK_EQ_U(master(&t, 0u, 0x02u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), PSK_PLATFORM, sizeof(PSK_PLATFORM)), 0x9000);
    CHECK_EQ_U(connection(&t, 0x04u, 0x04u, 32u), 0x9000);
    /* A checksum that fails: '6A 80', and the APDU (an UPDATE that would change the file) is not run. */
    t.counter++;
    n = blob_of(&t, (const uint8_t *)"\x00\xA4\x00\x0C\x02\x2F\xE2", 7u, t.counter, blob, true);
    CHECK_EQ_U(td_send(&t, blob, n), 0x6A80);
    /* The counter of a message that failed is not the last successful one: the same counter is taken. */
    n = blob_of(&t, (const uint8_t *)"\x00\xA4\x00\x0C\x02\x2F\xE2", 7u, t.counter, blob, false);
    sw = td_send(&t, blob, n);
    CHECK_EQ_U(sw & 0xFF01u, 0x9201);
    CHECK_EQ_U(td_receive(&t, r, &n) & 0xFF01u, 0x9200);
    CHECK(n == 2u && r[0] == 0x90u);
    /* The same message again: its counter is not past the last, a replay. */
    n = blob_of(&t, (const uint8_t *)"\x00\xA4\x00\x0C\x02\x2F\xE2", 7u, t.counter - 1u, blob, false);
    CHECK_EQ_U(td_send(&t, blob, n), 0x6A80);
    /* A counter that jumps ahead is valid (D2): it is past the last. */
    t.counter += 5u;
    n = blob_of(&t, (const uint8_t *)"\x00\xB0\x00\x00\x02", 5u, t.counter, blob, false);
    CHECK_EQ_U(td_send(&t, blob, n) & 0xFF01u, 0x9201);
    CHECK_EQ_U(td_receive(&t, r, &n) & 0xFF01u, 0x9200);
    CHECK(n == 4u && r[0] == 0x98u);
    /* A block of another size, one that is not '80', and padding that is not '00' (clause 10.1.3). */
    {
        uint8_t data[40];

        memset(data, 0, sizeof(data));
        /* The first 16 octets of a real blob in a block of 16 where the container is 32. */
        n = blob_of(&t, (const uint8_t *)"\x00\xB0\x00\x00\x02", 5u, t.counter + 1u, blob, false);
        data[0] = 0x80u;
        data[1] = 16u;
        memcpy(&data[2], blob, 16u);
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)(((unsigned)t.session << 6) | 0x04u), (uint8_t)((n + 31u) / 32u - 1u), data, 18u, -1), 0x6A80);
        memset(data, 0, sizeof(data));
        data[0] = 0x81u;
        data[1] = 32u;
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)(((unsigned)t.session << 6) | 0x04u), 0x00u, data, 34u, -1), 0x6A80);
        data[0] = 0x80u;
        data[1] = 40u;
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)(((unsigned)t.session << 6) | 0x04u), 0x00u, data, 34u, -1), 0x6700);
        /* Nothing, one octet, a cut header, and a length over what comes. */
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)(((unsigned)t.session << 6) | 0x04u), 0x00u, data, 1u, -1), 0x6A80);
        data[0] = 0x80u;
        data[1] = 0x81u;
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)(((unsigned)t.session << 6) | 0x04u), 0x00u, data, 2u, -1), 0x6A80);
        data[1] = 0x7Fu;
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)(((unsigned)t.session << 6) | 0x04u), 0x00u, data, 34u, -1), 0x6700);
        /* The blob's own TLV over the card's room: '6A 84', and the session aborted (page 133). */
        data[1] = 32u;
        data[2] = 0x81u;
        data[3] = 0x82u;
        data[4] = 0x02u;
        data[5] = 0x00u;
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)(((unsigned)t.session << 6) | 0x04u), 16u, data, 34u, -1), 0x6A84);
        /* A first block whose P2 does not count the blocks the blob needs. */
        n = blob_of(&t, (const uint8_t *)"\x00\xB0\x00\x00\x02", 5u, t.counter + 1u, blob, false);
        memcpy(&data[2], blob, 32u);
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)(((unsigned)t.session << 6) | 0x04u), 0x05u, data, 34u, -1), 0x6A86);
    }
    /* A long APDU over several blocks, one of them sent again, then a session abort, then the transfer again whole. */
    {
        char command[600];
        uint8_t data[40];
        unsigned i;
        size_t blocks;

        strcpy(command, "00D6000004 01020304");
        t.counter++;
        n = blob_of(&t, (const uint8_t *)"\x00\xB0\x00\x00\x02", 5u, t.counter, blob, false);
        blocks = (n + 31u) / 32u;
        data[0] = 0x80u;
        data[1] = 32u;
        memset(&data[2], 0, 32u);
        memcpy(&data[2], blob, 32u);
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)(((unsigned)t.session << 6) | 0x04u), (uint8_t)(blocks - 1u), data, 34u, -1) & 0xFF01u, 0x9200);
        /* The same block again (P2 unchanged) takes its own place. */
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)(((unsigned)t.session << 6) | 0x04u), (uint8_t)(blocks - 1u), data, 34u, -1) & 0xFF01u, 0x9200);
        for (i = 1u; i < blocks; i++) {
            memset(&data[2], 0, 32u);
            memcpy(&data[2], &blob[i * 32u], (n - i * 32u > 32u) ? 32u : n - i * 32u);
            sw = apdu(0u, 0x75u, (uint8_t)(((unsigned)t.session << 6) | 0x04u), (uint8_t)(blocks - 1u - i), data, 34u, -1);
        }
        CHECK_EQ_U(sw & 0xFF01u, 0x9201);
        /* The terminal aborts: the response is lost, the Connection SA remains (TS 102 221 v18.4 clause 11.1.21.1). */
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)(((unsigned)t.session << 6) | 0x02u), 0x00u, NULL, 0u, -1), 0x9000);
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)((unsigned)t.session << 6), 0x00u, NULL, 0u, 34), 0x6985);
        t.counter++;
        sw = secured(&t, "00B0000002", r, &n);
        CHECK(sw == 0x9000u && n == 4u);
        (void)command;
    }
    /* The response block: an Le that is not the block is told its length; a block asked again with P1 b1 (Table 11.30). */
    {
        t.counter++;
        n = blob_of(&t, (const uint8_t *)"\x00\xB0\x00\x00\x0A", 5u, t.counter, blob, false);
        CHECK_EQ_U(td_send(&t, blob, n) & 0xFF01u, 0x9201);
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)((unsigned)t.session << 6), 0x00u, NULL, 0u, 0x00), 0x6C22);
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)((unsigned)t.session << 6), 0x00u, NULL, 0u, 34) & 0xFF01u, 0x9201);
        memcpy(blob, out, 34u);
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)(((unsigned)t.session << 6) | 0x01u), 0x00u, NULL, 0u, 34) & 0xFF01u, 0x9201);
        CHECK(memcmp(blob, out, 34u) == 0);
        /* Data while the response is not taken whole: "the terminal shall not start sending more data". */
        CHECK_EQ_U(td_send(&t, blob, 32u), 0x6985);
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)((unsigned)t.session << 6), 0x00u, NULL, 0u, 34) & 0xFF01u, 0x9200);
        /* A P2 that is not zero without data, and a session number no channel has. */
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)((unsigned)t.session << 6), 0x01u, NULL, 0u, 34), 0x6A86);
        CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)(((t.session + 1u) & 3u) << 6), 0x00u, NULL, 0u, 34), 0x6A86);
    }
}

/* ---- MANAGE SECURE CHANNEL's blocks and refusals (clause 11.1.20.1) ---- */

static void sc484_msc_blocks(void)
{
    uint8_t limits[16];
    uint8_t objects[300];
    uint8_t response[300];
    size_t at = 0u;
    size_t n;
    terminal t;
    uint8_t mechanisms = 0x02u;
    unsigned sw;

    plain_limits(limits);
    image(WITH_PLATFORM, limits);
    /* The command data in blocks of 20: '63 F1' until the last, then '62 F3' (RQ11_01117 of TS 102 230-2 v17.5). */
    tlv(objects, &at, 0x87u, &mechanisms, 1u);
    tlv(objects, &at, 0x83u, TERMINAL_ID, sizeof(TERMINAL_ID));
    tlv(objects, &at, 0x84u, PLATFORM, sizeof(PLATFORM));
    tlv(objects, &at, 0x85u, ICCID, sizeof(ICCID));
    tlv(objects, &at, 0x86u, PLATFORM, sizeof(PLATFORM));
    {
        uint8_t data[300];
        size_t d = 0u;

        tlv(data, &d, 0x73u, objects, at);
        CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0x80u, data, 20u, -1), 0x63F1);
        CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0x00u, &data[20], 10u, -1), 0x63F1);
        /* The block before, again (P2 '40'): it takes its place. */
        CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0x40u, &data[20], 10u, -1), 0x63F1);
        /* Another operation's block in the middle is refused and drops the chain. */
        CHECK_EQ_U(apdu(0u, 0x73u, 0x02u, 0x00u, &data[30], 10u, -1), 0x6985);
        CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0x00u, &data[30], 10u, -1), 0x6985);
        CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0x80u, data, 20u, -1), 0x63F1);
        CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0x00u, &data[20], d - 20u, -1), 0x62F3);
        /* RFU bits of P1 and P2 are ignored. */
        CHECK_EQ_U(apdu(0u, 0x73u, 0xF1u, 0xBFu, NULL, 0u, 0x00) & 0xFF00u, 0x6C00);
        CHECK_EQ_U(msc_fetch(0u, 0x01u, response, &n), 0x9000);
        CHECK(n == 2u + 3u + 18u && response[0] == 0x73u);
        /* More data than the TLV said. */
        data[1] = (uint8_t)(data[1] - 1u);
        CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0x80u, data, d, -1), 0x6A80);
    }
    /* P1 and P2 the table does not have; command data for Retrieve UICC Endpoints; a response block with nothing waiting. */
    CHECK_EQ_U(apdu(0u, 0x73u, 0x05u, 0x80u, objects, 3u, -1), 0x6A86);
    CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0xC0u, objects, 3u, -1), 0x6A86);
    CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0xE0u, NULL, 0u, 0x00), 0x6A86);
    CHECK_EQ_U(apdu(0u, 0x73u, 0x00u, 0x80u, objects, 3u, -1), 0x6A86);
    CHECK_EQ_U(apdu(0u, 0x73u, 0x02u, 0xA0u, NULL, 0u, 0x00), 0x6985);
    /* A first block that is no '73', one octet, a cut length, a length over the card's room. */
    CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0x80u, (const uint8_t *)"\x53\x01\x00", 3u, -1), 0x6A80);
    CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0x80u, (const uint8_t *)"\x73", 1u, -1), 0x6A80);
    CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0x80u, (const uint8_t *)"\x73\x82\x01", 3u, -1), 0x6A80);
    CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0x80u, (const uint8_t *)"\x73\x82\x04\x00\x87", 5u, -1), 0x6A80);
    /* A whole value whose objects do not read, one that misses an object, one with an object twice. */
    CHECK_EQ_U(msc_send(0u, 0x01u, (const uint8_t *)"\x87\x05\x02", 3u, 255u), 0x6A80);
    CHECK_EQ_U(msc_send(0u, 0x01u, objects, at - 10u, 255u), 0x6A80);
    {
        uint8_t twice[300];

        memcpy(twice, objects, at);
        memcpy(&twice[at], objects, 3u);
        CHECK_EQ_U(msc_send(0u, 0x01u, twice, at + 3u, 255u), 0x6A80);
    }
    /* No mechanism in common (GBA, weak, certificates offered): '64 00' (clause 7.2). */
    objects[2] = 0x0Du;
    CHECK_EQ_U(msc_send(0u, 0x01u, objects, at, 255u), 0x6400);
    objects[2] = 0x02u;
    /* Labels of no key: another Terminal_ID, another UICC_ID. */
    objects[5] ^= 0x01u;
    CHECK_EQ_U(msc_send(0u, 0x01u, objects, at, 255u), 0x6400);
    objects[5] ^= 0x01u;
    objects[25] ^= 0x01u;
    CHECK_EQ_U(msc_send(0u, 0x01u, objects, at, 255u), 0x6400);
    objects[25] ^= 0x01u;
    /* The platform's on another channel than 0 (TS 102 221 v18.4 clause 8.9). */
    CHECK_EQ_U(run_hex("0070000001"), 0x9000);
    CHECK_EQ_U(msc_send(1u, 0x01u, objects, at, 255u), 0x6400);
    /* Connection SA and Start whose objects are wrong: a Master SA unknown, a Tnonce short, an SSCMAC wrong ('98 62'). */
    CHECK_EQ_U(master(&t, 0u, 0x02u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), PSK_PLATFORM, sizeof(PSK_PLATFORM)), 0x9000);
    {
        uint8_t o[80];
        uint8_t alg[2] = { 0x04u, 0x04u };
        size_t k = 0u;

        tlv(o, &k, 0x89u, alg, 2u);
        tlv(o, &k, 0x88u, t.tnonce, 16u);
        tlv(o, &k, 0x8Au, t.tnonce, 16u);
        CHECK_EQ_U(msc_send(0u, 0x02u, o, k, 255u), 0x6A80);
        k = 0u;
        tlv(o, &k, 0x89u, alg, 2u);
        tlv(o, &k, 0x88u, t.msa_id, 16u);
        tlv(o, &k, 0x8Au, t.tnonce, 15u);
        CHECK_EQ_U(msc_send(0u, 0x02u, o, k, 255u), 0x6A80);
        /* Algorithms the card has not: 3DES (out with DES), proprietary, the reserved DES MAC. */
        alg[0] = 0x83u;
        k = 0u;
        tlv(o, &k, 0x89u, alg, 2u);
        tlv(o, &k, 0x88u, t.msa_id, 16u);
        tlv(o, &k, 0x8Au, t.tnonce, 16u);
        CHECK_EQ_U(msc_send(0u, 0x02u, o, k, 255u), 0x6400);
        alg[0] = 0x04u;
        alg[1] = 0x82u;
        k = 0u;
        tlv(o, &k, 0x89u, alg, 2u);
        tlv(o, &k, 0x88u, t.msa_id, 16u);
        tlv(o, &k, 0x8Au, t.tnonce, 16u);
        CHECK_EQ_U(msc_send(0u, 0x02u, o, k, 255u), 0x6400);
    }
    {
        uint8_t o[80];
        uint8_t alg[2];
        uint8_t wrong[16];
        uint8_t size = 32u;
        size_t k = 0u;

        sw = connection(&t, 0x04u, 0x04u, 0u);
        /* A container size of 0 is outside what the endpoint said. */
        CHECK_EQ_U(sw, 0x6A80);
        memset(wrong, 0, sizeof(wrong));
        alg[0] = t.uca;
        alg[1] = t.uim;
        tlv(o, &k, 0x89u, alg, 2u);
        tlv(o, &k, 0x8Bu, t.csa_id, 16u);
        tlv(o, &k, 0x8Du, wrong, 16u);
        tlv(o, &k, 0x8Eu, &size, 1u);
        CHECK_EQ_U(msc_send(0u, 0x03u, o, k, 255u), 0x9862);
        /* The establishment is over: the CSA_ID names nothing now. */
        CHECK_EQ_U(msc_send(0u, 0x03u, o, k, 255u), 0x6A80);
        /* A container over the endpoint's most. */
        CHECK_EQ_U(connection(&t, 0x04u, 0x04u, URDOS_SC484_CONTAINER_MAX + 1u), 0x6A80);
    }
    /* Terminate with an MSA and a CSA together, with neither, with an object of another length. */
    {
        uint8_t o[80];
        uint8_t value[32];
        size_t k = 0u;

        memset(value, 0, sizeof(value));
        tlv(o, &k, 0x88u, value, 32u);
        tlv(o, &k, 0x8Bu, value, 32u);
        CHECK_EQ_U(msc_send(0u, 0x04u, o, k, 255u), 0x6A80);
        k = 0u;
        tlv(o, &k, 0x8Bu, value, 31u);
        CHECK_EQ_U(msc_send(0u, 0x04u, o, k, 255u), 0x6A80);
        CHECK_EQ_U(msc_send(0u, 0x04u, o, 0u, 255u), 0x6A80);
    }
}

/* ---- an application's channel: the USIM-RN of TS 31.102 v19.5 Annex L, inside and outside the platform's ---- */

static void sc484_application_channel(void)
{
    uint8_t limits[16];
    uint8_t rn[16];
    uint8_t usim[16];
    size_t rn_len = hex(RN_AID, rn, sizeof(rn));
    size_t usim_len = hex(USIM_AID, usim, sizeof(usim));
    uint8_t r[300];
    size_t n;
    terminal t;
    terminal u;
    unsigned sw;

    plain_limits(limits);
    image(WITH_RN | WITH_USIM | WITH_PLATFORM, limits);
    /* Annex L.3: a USIM-RN selected in clear (L.2) answers nothing else outside its channel; AUTHENTICATE neither. */
    CHECK_EQ_U(run_hex("0070000001"), 0x9000);
    CHECK_EQ_U(run_on(1u, "00A4040C0C" RN_AID), 0x9000);
    CHECK_EQ_U(run_on(1u, "00A4000C026F07"), 0x6989);
    CHECK_EQ_U(run_on(1u, "00B0000009"), 0x6989);
    CHECK_EQ_U(run_on(1u, "0088008122" "10" "00112233445566778899AABBCCDDEEFF" "10" "00112233445566778899AABBCCDDEEFF"), 0x6985);
    CHECK_EQ_U(run_on(1u, "80F2000000"), 0x6900);
    /* The toolkit's commands are not on the secure channel (Annex L.4): a TERMINAL PROFILE goes through. */
    CHECK_EQ_U(run_hex("801000000101"), 0x9000);
    /* The channel 0 cannot carry it (TS 102 221 v18.4 clause 8.9). */
    CHECK_EQ_U(master(&t, 0u, 0x02u, TERMINAL_APPLI, sizeof(TERMINAL_APPLI), rn, rn_len, PSK_RN, sizeof(PSK_RN)), 0x6400);
    /* Implicit selection (Annex L.2): a fresh channel with the MF current, the Master SA names the USIM-RN. */
    CHECK_EQ_U(run_hex("0070000001"), 0x9000);
    CHECK_EQ_U(master(&t, 2u, 0x02u, TERMINAL_APPLI, sizeof(TERMINAL_APPLI), rn, rn_len, PSK_RN, sizeof(PSK_RN)), 0x9000);
    CHECK(card.channels[2].adf == rn_adf || (card.channel == 2u && card.sel.adf == rn_adf));
    CHECK_EQ_U(connection(&t, 0x04u, 0x04u, 48u), 0x9000);
    /* Inside: the IMSI of the USIM-RN; an APDU on another channel is not this channel's. */
    sw = secured(&t, "02A4000C026F07", r, &n);
    CHECK_EQ_U(sw, 0x9000);
    sw = secured(&t, "02B0000009", r, &n);
    CHECK(sw == 0x9000u && n == 11u && r[0] == 0x08u && r[8] == 0x98u);
    if (sw != 0x9000u || n != 11u) {
        printf("  the USIM-RN's IMSI: %04X, %u octets\n", sw, (unsigned)n);
    }
    sw = secured(&t, "00B0000002", r, &n);
    CHECK_EQ_U(sw, 0x6881);
    /* No channel inside an application's channel. */
    sw = secured(&t, "0273000000", r, &n);
    CHECK_EQ_U(sw, 0x6985);
    /* Outside, the channel takes nothing but the secure channel's commands (clause 5.3). */
    CHECK_EQ_U(run_on(2u, "00B0000009"), 0x6989);
    CHECK_EQ_U(run_on(2u, "00A4040C0C" USIM_AID), 0x6989);
    /* The USIM, whose key does not require its channel, is answered in clear on a channel of its own. */
    CHECK_EQ_U(run_on(1u, "00A4040C0C" USIM_AID), 0x9000);
    CHECK_EQ_U(run_on(1u, "00A4000C026F07"), 0x9000);
    /* Closing the logical channel ends what secures it. */
    CHECK_EQ_U(run_hex("0070800200"), 0x9000);
    CHECK_EQ_U(apdu(2u, 0x75u, (uint8_t)((unsigned)t.session << 6), 0x00u, NULL, 0u, 0x00), 0x6881);

    /* Through the platform's channel (clause 5.2): the application's channel inside it, two levels. */
    CHECK_EQ_U(master(&u, 0u, 0x02u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), PSK_PLATFORM, sizeof(PSK_PLATFORM)), 0x9000);
    CHECK_EQ_U(connection(&u, 0x04u, 0x04u, 200u), 0x9000);
    CHECK_EQ_U(run_on(1u, "00B0000002"), 0x6881);
    sw = secured(&u, "0070000001", r, &n);
    CHECK(sw == 0x9000u && n == 3u);
    {
        uint8_t ch = r[0];
        char cmd[80];

        /* The terminal's application on that channel: the Master SA and the rest inside the platform's channel. */
        snprintf(cmd, sizeof(cmd), "%02XA4040C0C%s", (unsigned)ch, RN_AID);
        sw = secured(&u, cmd, r, &n);
        CHECK_EQ_U(sw, 0x9000);
        carrier = &u;
        CHECK_EQ_U(master(&t, ch, 0x02u, TERMINAL_APPLI, sizeof(TERMINAL_APPLI), rn, rn_len, PSK_RN, sizeof(PSK_RN)), 0x9000);
        CHECK_EQ_U(connection(&t, 0x04u, 0x01u, 40u), 0x9000);
        /* The application's channel, inside the platform's: two levels of TRANSACT DATA, the IMSI at the end. */
        snprintf(cmd, sizeof(cmd), "%02XA4000C026F07", (unsigned)ch);
        sw = secured(&t, cmd, r, &n);
        CHECK_EQ_U(sw, 0x9000);
        snprintf(cmd, sizeof(cmd), "%02XB0000009", (unsigned)ch);
        sw = secured(&t, cmd, r, &n);
        CHECK(sw == 0x9000u && n == 11u && r[0] == 0x08u && r[8] == 0x98u);
        /* Inside the platform's channel, outside the application's: refused as outside (clause 5.3). */
        carrier = NULL;
        sw = secured(&u, cmd, r, &n);
        CHECK_EQ_U(sw, 0x6989);
        /* The USIM, through the platform's channel, on a channel of its own. */
        sw = secured(&u, "0070000001", r, &n);
        CHECK(sw == 0x9000u && n == 3u);
        snprintf(cmd, sizeof(cmd), "%02XA4040C0C%s", (unsigned)r[0], USIM_AID);
        CHECK_EQ_U(secured(&u, cmd, r, &n), 0x9000);
        (void)usim;
        (void)usim_len;
    }
}

/* ---- the limits of clause 5.1.4.5, counted by the card ---- */

static void sc484_counter_limits(void)
{
    uint8_t limits[16];
    uint8_t response[300];
    uint8_t r[300];
    size_t n;
    size_t v;
    terminal t;
    unsigned sw;

    /* One Master SA, two Connection SAs, two transactions each. */
    limits_of(limits, 1u, 2u, 2u);
    image(WITH_PLATFORM, limits);
    CHECK_EQ_U(master(&t, 0u, 0x02u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), PSK_PLATFORM, sizeof(PSK_PLATFORM)), 0x9000);
    CHECK_EQ_U(connection(&t, 0x04u, 0x04u, 64u), 0x9000);
    CHECK_EQ_U(secured(&t, "00A4000C022FE2", r, &n), 0x9000);
    CHECK_EQ_U(secured(&t, "00B0000002", r, &n), 0x9000);
    /* The third transaction: the Connection SA is terminated, and its session says so. */
    CHECK_EQ_U(secured(&t, "00B0000002", r, &n), 0x9863);
    CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)((unsigned)t.session << 6), 0x00u, NULL, 0u, 0x00), 0x9863);
    /* The second Connection SA, then a third: the Master SA is terminated with its limit. */
    CHECK_EQ_U(connection(&t, 0x04u, 0x04u, 64u), 0x9000);
    CHECK_EQ_U(connection(&t, 0x04u, 0x04u, 64u), 0x9863);
    CHECK_EQ_U(connection(&t, 0x04u, 0x04u, 64u), 0x6A80);
    /* A second Master SA from the key that allows one: the key is deleted, and the endpoint is gone. */
    CHECK_EQ_U(master(&t, 0u, 0x02u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), PSK_PLATFORM, sizeof(PSK_PLATFORM)), 0x9863);
    CHECK_EQ_U(master(&t, 0u, 0x02u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), PSK_PLATFORM, sizeof(PSK_PLATFORM)), 0x6400);
    CHECK_EQ_U(msc_fetch(0u, 0x00u, response, &n), 0x9000);
    CHECK(object(response, n, 0x82u, &v) == NULL);
    /* The key's octets are gone from its object too. */
    {
        urdos_object object_of_key = urdos_fs_object_find_variant(&ref_fs, URDOS_OBJECT_SC484_KEY, tree.mf, 0u);
        uint8_t raw[URDOS_SC484_KEY_OCTETS];
        unsigned i;
        bool zero = true;

        CHECK(object_of_key != URDOS_OBJECT_NONE && urdos_fs_object_read(&ref_fs, object_of_key, raw, sizeof(raw)));
        for (i = 1u; i < sizeof(raw); i++) {
            zero = zero && raw[i] == 0u;
        }
        CHECK(zero);
    }
    (void)sw;
}

/* ---- what the store keeps over a reset, and what it does not ---- */

static void sc484_reset(void)
{
    uint8_t limits[16];
    uint8_t r[300];
    size_t n;
    terminal t;

    plain_limits(limits);
    image(WITH_PLATFORM, limits);
    CHECK_EQ_U(master(&t, 0u, 0x02u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), PSK_PLATFORM, sizeof(PSK_PLATFORM)), 0x9000);
    CHECK_EQ_U(connection(&t, 0x04u, 0x04u, 64u), 0x9000);
    CHECK_EQ_U(secured(&t, "00B0000002", r, &n), 0x6986);
    urdos_card_reset(&card);
    /* "Connection SAs shall be active until ... The UICC is reset"; "Master SA's shall exist until they expire or ... are terminated". */
    CHECK_EQ_U(apdu(0u, 0x75u, (uint8_t)((unsigned)t.session << 6), 0x00u, NULL, 0u, 0x00), 0x6A86);
    CHECK_EQ_U(run_hex("00A4000C022FE2"), 0x9000);
    CHECK_EQ_U(connection(&t, 0x04u, 0x04u, 64u), 0x9000);
    CHECK_EQ_U(secured(&t, "00A4000C022FE2", r, &n), 0x9000);
    CHECK_EQ_U(secured(&t, "00B0000002", r, &n), 0x9000);
}

/* ---- a card that requires the platform's channel (clause 9.1), and the ATR that says it ---- */

static void sc484_platform_required(void)
{
    uint8_t limits[16];
    uint8_t atr[40];
    size_t n;
    terminal t;
    urdos_features with = urdos_build_features;

    plain_limits(limits);
    image(WITH_PLATFORM | PLATFORM_REQUIRED, limits);
    CHECK(urdos_sc484_platform_required(&card));
    /* A terminal whose first command is not MANAGE SECURE CHANNEL does not support it: the card allows the others. */
    CHECK_EQ_U(run_hex("00A4000C022FE2"), 0x9000);
    CHECK_EQ_U(run_hex("00B0000002"), 0x9000);
    /* One that negotiates gets nothing else outside until the channel stands. */
    urdos_card_reset(&card);
    CHECK_EQ_U(master(&t, 0u, 0x02u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), PSK_PLATFORM, sizeof(PSK_PLATFORM)), 0x9000);
    CHECK_EQ_U(run_hex("00A4000C022FE2"), 0x6989);
    CHECK_EQ_U(connection(&t, 0x04u, 0x04u, 64u), 0x9000);
    CHECK_EQ_U(run_hex("00A4000C022FE2"), 0x6989);
    /* No mechanism in common: "the UICC shall allow the non-secured APDU commands". */
    urdos_card_reset(&card);
    {
        uint8_t o[80];
        uint8_t none = 0x01u;
        size_t k = 0u;

        tlv(o, &k, 0x87u, &none, 1u);
        tlv(o, &k, 0x83u, TERMINAL_ID, sizeof(TERMINAL_ID));
        tlv(o, &k, 0x84u, PLATFORM, sizeof(PLATFORM));
        tlv(o, &k, 0x85u, ICCID, sizeof(ICCID));
        tlv(o, &k, 0x86u, PLATFORM, sizeof(PLATFORM));
        CHECK_EQ_U(msc_send(0u, 0x01u, o, k, 255u), 0x6400);
        CHECK_EQ_U(run_hex("00A4000C022FE2"), 0x9000);
    }
    /* TS 102 221 v18.4 Table 6.7: TB3 b8 with b4, b3 for "required", b2 for the eUICC's, as the build sets them. */
    with.secure_channel = true;
    with.euicc_functions = false;
    n = urdos_atr_build(&with, atr, sizeof(atr));
    CHECK(n > 7u && atr[4] == 0x3Fu && atr[6] == 0x88u);
    with.secure_channel_required = true;
    n = urdos_atr_build(&with, atr, sizeof(atr));
    CHECK(n > 7u && atr[6] == 0x8Cu);
    with.euicc_functions = true;
    n = urdos_atr_build(&with, atr, sizeof(atr));
    CHECK(n > 7u && atr[6] == 0x8Eu);
    with.secure_channel = false;
    n = urdos_atr_build(&with, atr, sizeof(atr));
    CHECK(n > 7u && atr[6] == 0x82u);
    with.euicc_functions = false;
    n = urdos_atr_build(&with, atr, sizeof(atr));
    CHECK(n > 5u && atr[4] == 0x1Fu && atr[6] == 0x80u);
}

/* ---- the CAT's channel (clause 9.2) and the MF's '89' (TS 102 221 v18.4 clause 11.1.1.4.6.10, row A79) ---- */

static void sc484_cat_channel(void)
{
    uint8_t limits[16];
    uint8_t r[300];
    size_t n;
    size_t i;
    terminal t;
    bool found = false;
    unsigned sw;

    plain_limits(limits);
    image(WITH_CAT | CAT_REQUIRED, limits);
    CHECK(urdos_sc484_cat_requested(&card));
    sw = run_hex("00A40004023F00");
    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    CHECK_EQ_U(sw, 0x9000);
    for (i = 2u; i + 2u < out_len; i += 2u + out[i + 1u]) {
        if (out[i] == 0xA5u) {
            size_t j;

            for (j = i + 2u; j + 2u < i + 2u + out[i + 1u]; j += 2u + out[j + 1u]) {
                found = found || (out[j] == 0x89u && out[j + 1u] == 0x01u && out[j + 2u] == 0x01u);
            }
        }
    }
    CHECK(found);
    /* "the UICC may allow the non-secured CAT commands" until the terminal sets the channel up. */
    CHECK_EQ_U(run_hex("801000000101"), 0x9000);
    CHECK_EQ_U(master(&t, 0u, 0x02u, CAT, sizeof(CAT), CAT, sizeof(CAT), PSK_CAT, sizeof(PSK_CAT)), 0x9000);
    CHECK_EQ_U(connection(&t, 0x04u, 0x04u, 64u), 0x9000);
    /* Clause 5.3: no CAT outside once it stands; Table 9.2 inside, and nothing else there. */
    CHECK_EQ_U(run_hex("801000000101"), 0x6989);
    CHECK_EQ_U(run_hex("80C2000003D60100"), 0x6989);
    CHECK_EQ_U(run_hex("00A4000C022FE2"), 0x9000);
    sw = secured(&t, "801000000101", r, &n);
    CHECK_EQ_U(sw, 0x9000);
    sw = secured(&t, "00A4000C022FE2", r, &n);
    CHECK_EQ_U(sw, 0x6989);
    /* A card that does not request it has no '89' (A79). */
    image(WITH_CAT, limits);
    CHECK(!urdos_sc484_cat_requested(&card));
}

/* ---- the keys an image is made with (clause 5.1.4) ---- */

static void sc484_key_creation(void)
{
    uint8_t limits[16];
    uint8_t rn[16];
    size_t rn_len = hex(RN_AID, rn, sizeof(rn));

    plain_limits(limits);
    fresh_with(TEST_IMAGE_SC484);
    test_work_begins();
    /* "platform" for both identifiers of the platform's key, "CAT" for the CAT's; an application's names an ADF there is. */
    CHECK_EQ_U(make_key(0u, URDOS_SC484_ENDPOINT_PLATFORM, PSK_PLATFORM, 32u, CAT, sizeof(CAT), PLATFORM, sizeof(PLATFORM), false, false, limits),
               URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(make_key(0u, URDOS_SC484_ENDPOINT_CAT, PSK_CAT, 16u, CAT, sizeof(CAT), PLATFORM, sizeof(PLATFORM), false, false, limits),
               URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(make_key(0u, URDOS_SC484_ENDPOINT_APPLICATION, PSK_RN, 16u, TERMINAL_APPLI, sizeof(TERMINAL_APPLI), rn, (uint8_t)rn_len, false,
                        false, limits),
               URDOS_FS_ERR_PARAMETER);
    /* A strong key of fewer than 128 bits; no key; an index past the table; a kind there is none of; a weak key for eCAT. */
    CHECK_EQ_U(make_key(0u, URDOS_SC484_ENDPOINT_PLATFORM, PSK_PLATFORM, 15u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), false,
                        false, limits),
               URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(make_key(0u, URDOS_SC484_ENDPOINT_PLATFORM, PSK_PLATFORM, 0u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), false,
                        true, limits),
               URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(make_key(URDOS_SC484_KEYS, URDOS_SC484_ENDPOINT_PLATFORM, PSK_PLATFORM, 32u, PLATFORM, sizeof(PLATFORM), PLATFORM,
                        sizeof(PLATFORM), false, false, limits),
               URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(make_key(0u, 9u, PSK_PLATFORM, 32u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), false, false, limits),
               URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(make_key(0u, URDOS_SC484_ENDPOINT_ECAT, PSK_CAT, 8u, CAT, sizeof(CAT), CAT, sizeof(CAT), false, true, limits),
               URDOS_FS_ERR_PARAMETER);
    /* A weak key is kept, and the card does not use it without the TLS handshake it needs (clause 7.2). */
    CHECK_EQ_U(make_key(0u, URDOS_SC484_ENDPOINT_PLATFORM, PSK_PLATFORM, 8u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), true,
                        true, limits),
               URDOS_FS_OK);
    /* Twice at one index. */
    CHECK_EQ_U(make_key(0u, URDOS_SC484_ENDPOINT_PLATFORM, PSK_PLATFORM, 32u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), false,
                        false, limits),
               URDOS_FS_ERR_DUPLICATE_FID);
    test_work_ends();
    urdos_card_reset(&card);
    {
        terminal t;

        /* A weak key requires nothing either: the ATR does not say it, a terminal could not take it up. */
        CHECK(!urdos_sc484_platform_required(&card));
        CHECK_EQ_U(master(&t, 0u, 0x02u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), PSK_PLATFORM, 8u), 0x6400);
    }
    /* A card with no key answers its endpoints with UICC_ID alone. */
    {
        uint8_t response[300];
        size_t n;
        size_t v;

        fresh_with(TEST_IMAGE_SC484);
        CHECK_EQ_U(msc_fetch(0u, 0x00u, response, &n), 0x9000);
        CHECK(n == 14u && object(response, n, 0x81u, &v) != NULL && object(response, n, 0x82u, &v) == NULL);
        CHECK_EQ_U(master(&(terminal){ 0 }, 0u, 0x02u, PLATFORM, sizeof(PLATFORM), PLATFORM, sizeof(PLATFORM), PSK_PLATFORM, 32u), 0x6400);
    }
}

/*
 * TS 102 221 v18.4 clause 11.1.21.1: "If the UICC indicates a proactive command the terminal can send a command like
 * STATUS that allows SW1 SW2 to be '91 XX' in a different session. The interrupted transaction is resumed afterwards."
 * (RQ11_01139 of TS 102 230-2 v17.5), and Table 11.33's b4, "Proactive message pending".
 */
static void sc484_proactive(void)
{
    static const uint8_t list[] = { 0x99u, 0x01u, 0x03u };
    uint8_t limits[16];
    uint8_t usim[16];
    size_t usim_len = hex(USIM_AID, usim, sizeof(usim));
    uint8_t blob[400];
    uint8_t r[300];
    size_t n;
    terminal t;
    unsigned sw;

    plain_limits(limits);
    image(WITH_USIM, limits);
    CHECK_EQ_U(run_hex("801000000101"), 0x9000);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000);
    CHECK_EQ_U(run_on(1u, "00A4040C0C" USIM_AID), 0x9000);
    CHECK_EQ_U(master(&t, 1u, 0x02u, TERMINAL_APPLI, sizeof(TERMINAL_APPLI), usim, usim_len, PSK_USIM, sizeof(PSK_USIM)), 0x9000);
    CHECK_EQ_U(connection(&t, 0x04u, 0x04u, 32u), 0x9000);
    /* A proactive command of the runtime's waits (SET UP EVENT LIST, TS 102 223 v18.3 clause 6.6.16). */
    CHECK(urdos_proactive_issue(&card, URDOS_OWNER_RUNTIME, 0x05u, 0x00u, 0x82u, list, sizeof(list)));
    t.counter++;
    n = blob_of(&t, (const uint8_t *)"\x01\xA4\x00\x0C\x02\x6F\x07", 7u, t.counter, blob, false);
    sw = td_send(&t, blob, n);
    /* '92 XX': data pending (b1), and the proactive command (b4). */
    CHECK_EQ_U(sw & 0xFF09u, 0x9209);
    /* STATUS in another session, on the basic channel: '91 XX'. */
    sw = run_hex("80F2000C");
    CHECK_EQ_U(sw & 0xFF00u, 0x9100);
    /* The interrupted transaction resumed: its response, the proactive bit still set while the command waits. */
    sw = td_receive(&t, r, &n);
    CHECK_EQ_U(sw & 0xFF08u, 0x9208);
    CHECK(n == 2u && r[0] == 0x90u && r[1] == 0x00u);
}

/*
 * Rows C8 and D5: with the build's features as they are (no claim of the secure
 * channel, the release's) MANAGE SECURE CHANNEL and TRANSACT DATA are instructions the card does not have, '6D 00' before
 * any length, parameter or policy is looked at, on any channel, and the ATR claims nothing (TB3 b4 clear). With the claim
 * (the TEST_IMAGE_SC484 card's, tests/support.c) the same commands are answered as before. TS 102 484 v11.2 clause 5.1.1:
 * support "shall be indicated in the ATR as defined in ETSI TS 102 221"; TS 102 221 v18.4 clause 8.9.
 */
static void sc484_unclaimed(void)
{
    static const char *const commands[] = { "007300A000", "007307A000", "00750200", "0075040101FF", "007301A0", "007301A00301" };
    static const unsigned claimed[] = { 0x6C0Eu, 0x6A86u, 0x6A86u, 0x6A86u, 0x6700u, 0x6700u };
    uint8_t atr[40];
    size_t n;
    unsigned i;

    static const uint8_t transact_header[5] = { 0x00u, 0x75u, 0x04u, 0x01u, 0x01u };

    fresh_with(TEST_IMAGE_SC484);
    CHECK(card.features->secure_channel);
    for (i = 0u; i < sizeof(commands) / sizeof(commands[0]); i++) {
        CHECK_EQ_U(run_hex(commands[i]), claimed[i]);
    }
    /* Over T=0: TRANSACT DATA with data ('0075040101FF' above) has Lc with the claim; without it the header alone, '6D 00'. */
    CHECK(!urdos_card_p3_is_le(&card, transact_header));
    card.features = &urdos_build_features;
    CHECK(!urdos_build_features.secure_channel);
    for (i = 0u; i < sizeof(commands) / sizeof(commands[0]); i++) {
        CHECK_EQ_U(run_hex(commands[i]), 0x6D00u);
    }
    CHECK(urdos_card_p3_is_le(&card, transact_header));
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("017300A000"), 0x6D00u);
    CHECK_EQ_U(run_hex("01750200"), 0x6D00u);
    CHECK_EQ_U(run_hex("0070800100"), 0x9000u);
    /* The commands around them are the card's as before. */
    CHECK_EQ_U(run_hex("00A4000C022FE2"), 0x9000u);
    n = urdos_atr_build(&urdos_build_features, atr, sizeof(atr));
    CHECK(n > 7u && atr[4] == 0x3Fu && (atr[6] & 0x08u) == 0u);
    /* A card made without the keys of the secure channel starts with the build's features: the same '6D 00'. */
    fresh();
    CHECK(!card.features->secure_channel);
    CHECK_EQ_U(run_hex("007300A000"), 0x6D00u);
    CHECK_EQ_U(run_hex("00750200"), 0x6D00u);
}

void test_sc484(void);
/*
 * Row A132: while a proactive command waits, MANAGE SECURE CHANNEL keeps '63 F1' and '62 F1', its column of
 * TS 102 221 v18.4 Table 10.16 having neither '63 F2' nor '62 F2' (apdu() holds every answer to the column):
 * the status alone (the command blocks) and the status after the data that waited for it (a response block).
 */
static void sc484_msc_proactive_waits(void)
{
    static const uint8_t list[] = { 0x99u, 0x01u, 0x03u };
    uint8_t limits[16];
    uint8_t objects[300];
    uint8_t data[300];
    uint8_t mechanisms = 0x02u;
    size_t at = 0u;
    size_t d = 0u;

    plain_limits(limits);
    image(WITH_PLATFORM, limits);
    CHECK_EQ_U(run_hex("801000000101"), 0x9000);
    CHECK(urdos_proactive_issue(&card, URDOS_OWNER_RUNTIME, 0x05u, 0x00u, 0x82u, list, sizeof(list)));
    /* Retrieve UICC Endpoints, a response block Le cannot take: '62 F1' with the block. */
    CHECK_EQ_U(apdu(0u, 0x73u, 0x00u, 0xA0u, NULL, 0u, 0x10), 0x62F1);
    CHECK_EQ_U(out_len, 0x12u);
    CHECK_EQ_U(apdu(0u, 0x73u, 0x00u, 0x60u, NULL, 0u, 0x10), 0x62F1);
    tlv(objects, &at, 0x87u, &mechanisms, 1u);
    tlv(objects, &at, 0x83u, TERMINAL_ID, sizeof(TERMINAL_ID));
    tlv(objects, &at, 0x84u, PLATFORM, sizeof(PLATFORM));
    tlv(objects, &at, 0x85u, ICCID, sizeof(ICCID));
    tlv(objects, &at, 0x86u, PLATFORM, sizeof(PLATFORM));
    tlv(data, &d, 0x73u, objects, at);
    /* The command data in blocks: '63 F1' until the last. */
    CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0x80u, data, 20u, -1), 0x63F1);
    CHECK_EQ_U(apdu(0u, 0x73u, 0x01u, 0x00u, &data[20], 10u, -1), 0x63F1);
    /* The command still waits; a command of a column with the F2 form announces it ('91 XX' for STATUS). */
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_PENDING);
    CHECK_EQ_U(run_hex("80F2000C") & 0xFF00u, 0x9100);
}

void test_sc484(void)
{
    sc484_msc_proactive_waits();
    sc484_tables();
    sc484_refusals_in_their_columns();
    sc484_derivations();
    sc484_key_creation();
    sc484_platform_channel();
    sc484_messages_checked();
    sc484_msc_blocks();
    sc484_application_channel();
    sc484_counter_limits();
    sc484_reset();
    sc484_platform_required();
    sc484_cat_channel();
    sc484_proactive();
    sc484_unclaimed();
}
