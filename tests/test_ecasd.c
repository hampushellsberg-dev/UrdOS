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
 * UrdOS tests: the ECASD's EUM key set and the renewal under it (A322; urdos/ecasd.h). The
 * certificates are made here (a CI on each curve, an EUM under it, the eUICC's under that), signed
 * with the card's own urdos_rsp_sign off the card's side; the session is opened as tests/test_casd.c
 * opens one, with the card's own session keys read back, and every STORE DATA carries its C-MAC.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/ci_info.h"
#include "urdos/crypto.h"
#include "urdos/ecasd.h"
#include "urdos/isdr.h"
#include "urdos/platform.h"
#include "urdos/rsp_pki.h"
#include "urdos/sd.h"
#include "urdos/sd_isdr.h"

void test_ecasd(void);

#define ECASD_AID_HEX "A0000005591010FFFFFFFF8900000200"
#define KVN 0x31u
#define IMAGE (TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SECOND_PROFILE)
#define P1_MORE 0x08u
#define P1_LAST 0x88u
/* b1 of Table 11-89: an ISO case 4 command, whose answer may carry data (the request's; GPCS v2.4 clause 11.11.3.1). */
#define P1_CASE4 0x01u
/* The data of one block: 255 less the C-MAC. */
#define BLOCK 240u

/* ---- the off-card side ---- */

static bool test_blind(void *context, uint8_t *into, size_t len)
{
    size_t i;

    (void)context;
    for (i = 0u; i < len; i++) {
        into[i] = (uint8_t)(0x5Au + 13u * i);
    }
    return true;
}

static void private_of(uint8_t seed, uint8_t d[URDOS_RSP_PRIVATE_LEN])
{
    unsigned i;

    for (i = 0u; i < URDOS_RSP_PRIVATE_LEN; i++) {
        d[i] = (uint8_t)(seed + 3u * i);
    }
    d[0] = (uint8_t)(0x10u + (seed & 0x3Fu));
}

static size_t put(uint8_t *dst, size_t at, uint8_t tag, const uint8_t *v, size_t len)
{
    dst[at++] = tag;
    if (len < 0x80u) {
        dst[at++] = (uint8_t)len;
    } else if (len < 0x100u) {
        dst[at++] = 0x81u;
        dst[at++] = (uint8_t)len;
    } else {
        dst[at++] = 0x82u;
        dst[at++] = (uint8_t)(len >> 8);
        dst[at++] = (uint8_t)len;
    }
    memmove(&dst[at], v, len);
    return at + len;
}

static size_t integer(uint8_t *dst, size_t at, const uint8_t *v, size_t len)
{
    uint8_t n[40];
    size_t k = 0u;

    while (len > 1u && v[0] == 0u) {
        v++;
        len--;
    }
    if ((v[0] & 0x80u) != 0u) {
        n[k++] = 0u;
    }
    memcpy(&n[k], v, len);
    return put(dst, at, 0x02u, n, k + len);
}

static const uint8_t OID_ATTR_O[] = { 0x55u, 0x04u, 0x0Au };
static const uint8_t OID_ATTR_CN[] = { 0x55u, 0x04u, 0x03u };
static const uint8_t OID_ATTR_SERIAL[] = { 0x55u, 0x04u, 0x05u };
static const uint8_t OID_ECDSA_SHA256[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x02u };
static const uint8_t OID_EC_KEY[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x02u, 0x01u };
static const uint8_t OID_P256[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x03u, 0x01u, 0x07u };
static const uint8_t OID_BRP[] = { 0x2Bu, 0x24u, 0x03u, 0x03u, 0x02u, 0x08u, 0x01u, 0x01u, 0x07u };
/* The tests' CI OID: an arc under 2.999 (X.660's example arc), as SGP.26's test CI has its own. */
static const uint8_t CI_OID[] = { 0x88u, 0x37u, 0x01u, 0x02u };

static size_t attribute(uint8_t *dst, size_t at, const uint8_t *oid, size_t oid_len, uint8_t string_tag, const char *text)
{
    uint8_t seq[80];
    uint8_t set[84];
    size_t n = put(seq, 0u, 0x06u, oid, oid_len);

    n = put(seq, n, string_tag, (const uint8_t *)text, strlen(text));
    n = put(set, 0u, 0x30u, seq, n);
    return put(dst, at, 0x31u, set, n);
}

static size_t name(uint8_t *dst, size_t at, const char *cn, const char *eid)
{
    uint8_t body[200];
    size_t n = attribute(body, 0u, OID_ATTR_O, sizeof(OID_ATTR_O), 0x0Cu, "UrdOS Test");

    n = attribute(body, n, OID_ATTR_CN, sizeof(OID_ATTR_CN), 0x0Cu, cn);
    if (eid != NULL) {
        n = attribute(body, n, OID_ATTR_SERIAL, sizeof(OID_ATTR_SERIAL), 0x13u, eid);
    }
    return put(dst, at, 0x30u, body, n);
}

typedef struct {
    uint8_t curve;          /* of the subject's key */
    uint8_t subject_key;    /* seed of the subject's private key */
    uint8_t issuer_curve;
    uint8_t issuer_key;
    const char *subject;
    const char *issuer;
    const char *eid;        /* the subject's serialNumber, or NULL */
    uint8_t ski;            /* fill of a 20-octet subject key identifier */
    uint8_t aki;            /* fill of the authority key identifier; 0: none */
    bool ca;
    bool oid;               /* a subjectAltName with the CI OID */
    uint8_t serial;
    const uint8_t *point;   /* the subject's public key when no seed gives it (a key the card made), else NULL */
} spec;

static size_t extension(uint8_t *dst, size_t at, uint8_t arc, bool critical, const uint8_t *value, size_t len)
{
    uint8_t oid[3] = { 0x55u, 0x1Du, arc };
    uint8_t ext[160];
    size_t n = put(ext, 0u, 0x06u, oid, sizeof(oid));

    if (critical) {
        static const uint8_t yes = 0xFFu;

        n = put(ext, n, 0x01u, &yes, 1u);
    }
    n = put(ext, n, 0x04u, value, len);
    return put(dst, at, 0x30u, ext, n);
}

/* Octets of an extension of no meaning (2.5.29.9, not critical) the next certificates carry, to reach a length; 0: none. */
static size_t cert_pad;

/* A certificate as RFC 5280 clause 4.1 has it, signed with the issuer's key; its length, 0 when it was not made. */
static size_t certificate(const spec *s, uint8_t *dst)
{
    static uint8_t tbs[1200];
    static uint8_t body[1200];
    static uint8_t part[1100];
    static uint8_t exts[1100];
    uint8_t d[URDOS_RSP_PRIVATE_LEN];
    uint8_t point[URDOS_RSP_PUBLIC_LEN];
    uint8_t sig[URDOS_RSP_SIGNATURE_LEN];
    uint8_t ki[24];
    uint8_t serial[2] = { 0x01u, 0x00u };
    static const uint8_t v3[] = { 0x02u, 0x01u, 0x02u };
    static const char validity[] = "\x17\x0D" "260101000000Z" "\x17\x0D" "491231235959Z";
    size_t n;
    size_t e;
    size_t k;

    private_of(s->subject_key, d);
    if (s->point != NULL) {
        memcpy(point, s->point, sizeof(point));
    } else if (!urdos_rsp_ecka((urdos_rsp_curve)s->curve, d, NULL, 0u, test_blind, NULL, point, NULL)) {
        return 0u;
    }
    serial[1] = s->serial;
    n = put(body, 0u, 0xA0u, v3, sizeof(v3));
    n = integer(body, n, serial, sizeof(serial));
    k = put(part, 0u, 0x06u, OID_ECDSA_SHA256, sizeof(OID_ECDSA_SHA256));
    n = put(body, n, 0x30u, part, k);
    n = name(body, n, s->issuer, NULL);
    n = put(body, n, 0x30u, (const uint8_t *)validity, sizeof(validity) - 1u);
    n = name(body, n, s->subject, s->eid);
    k = put(part, 0u, 0x06u, OID_EC_KEY, sizeof(OID_EC_KEY));
    k = (s->curve == 1u) ? put(part, k, 0x06u, OID_P256, sizeof(OID_P256)) : put(part, k, 0x06u, OID_BRP, sizeof(OID_BRP));
    {
        uint8_t spki[200];
        uint8_t bits[URDOS_RSP_PUBLIC_LEN + 1u];
        size_t m = put(spki, 0u, 0x30u, part, k);

        bits[0] = 0u;
        memcpy(&bits[1], point, sizeof(point));
        m = put(spki, m, 0x03u, bits, sizeof(bits));
        n = put(body, n, 0x30u, spki, m);
    }
    /* The extensions: subjectKeyIdentifier, authorityKeyIdentifier, basicConstraints of a CA, subjectAltName. */
    memset(ki, s->ski, 20u);
    k = put(part, 0u, 0x04u, ki, 20u);
    e = extension(exts, 0u, 0x0Eu, false, part, k);
    if (s->aki != 0u) {
        uint8_t inner[24];
        size_t m;

        memset(ki, s->aki, 20u);
        m = put(inner, 0u, 0x80u, ki, 20u);
        k = put(part, 0u, 0x30u, inner, m);
        e = extension(exts, e, 0x23u, false, part, k);
    }
    if (s->ca) {
        static const uint8_t ca[] = { 0x30u, 0x03u, 0x01u, 0x01u, 0xFFu };

        e = extension(exts, e, 0x13u, true, ca, sizeof(ca));
    }
    if (s->oid) {
        uint8_t names[16];
        size_t m = put(names, 0u, 0x88u, CI_OID, sizeof(CI_OID));

        k = put(part, 0u, 0x30u, names, m);
        e = extension(exts, e, 0x11u, false, part, k);
    }
    if (cert_pad != 0u && cert_pad <= 1000u) {
        static uint8_t pad[1000];
        static uint8_t ext[1010];
        static const uint8_t oid[3] = { 0x55u, 0x1Du, 0x09u };
        size_t m = put(ext, 0u, 0x06u, oid, sizeof(oid));

        memset(pad, 0x5A, cert_pad);
        m = put(ext, m, 0x04u, pad, cert_pad);
        e = put(exts, e, 0x30u, ext, m);
    }
    k = put(part, 0u, 0x30u, exts, e);
    n = put(body, n, 0xA3u, part, k);
    n = put(tbs, 0u, 0x30u, body, n);
    private_of(s->issuer_key, d);
    if (urdos_rsp_sign((urdos_rsp_curve)s->issuer_curve, d, tbs, n, NULL, 0u, test_blind, NULL, sig) != URDOS_RSP_OK) {
        return 0u;
    }
    /* Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING (ECDSA-Sig-Value) }. */
    memcpy(body, tbs, n);
    k = put(part, 0u, 0x06u, OID_ECDSA_SHA256, sizeof(OID_ECDSA_SHA256));
    n = put(body, n, 0x30u, part, k);
    {
        uint8_t rs[80];
        uint8_t bits[90];
        size_t m = integer(rs, 0u, sig, 32u);

        m = integer(rs, m, &sig[32], 32u);
        bits[0] = 0u;
        m = put(&bits[1], 0u, 0x30u, rs, m);
        n = put(body, n, 0x03u, bits, m + 1u);
    }
    return put(dst, 0u, 0x30u, body, n);
}

/* The keys of the tests: a CI on each curve, an EUM under it, the eUICC's under that; and their replacements. */
enum {
    K_CI1 = 0x21u,
    K_CI2 = 0x22u,
    K_EUM1 = 0x31u,
    K_EUM2 = 0x32u,
    K_EUICC1 = 0x41u,
    K_EUICC2 = 0x42u,
    K_CI1_NEW = 0x23u,
    K_EUM1_NEW = 0x33u,
    K_EUICC1_NEW = 0x43u,
    K_STRANGER = 0x55u
};
/* The key identifiers, by the same numbers (20 octets of the fill). */

static size_t ci_cert(uint8_t curve, uint8_t key, uint8_t *dst)
{
    spec s = { curve, key, curve, key, "Test CI", "Test CI", NULL, key, key, true, true, key, NULL };

    return certificate(&s, dst);
}

static size_t eum_cert(uint8_t curve, uint8_t key, uint8_t ci, uint8_t *dst)
{
    spec s = { curve, key, curve, ci, "Test EUM", "Test CI", NULL, key, ci, true, false, 2u, NULL };

    return certificate(&s, dst);
}

static size_t euicc_cert(uint8_t curve, uint8_t key, uint8_t eum, const char *eid, uint8_t *dst)
{
    spec s = { curve, key, curve, eum, "Test eUICC", "Test EUM", eid, key, eum, false, false, 3u, NULL };

    return certificate(&s, dst);
}

static void ci_record(uint8_t curve, uint8_t key, uint8_t *r)
{
    uint8_t d[URDOS_RSP_PRIVATE_LEN];

    memset(r, 0, URDOS_PLATFORM_CI_RECORD);
    r[0] = curve;
    r[1] = 20u;
    memset(&r[2], key, 20u);
    private_of(key, d);
    CHECK(urdos_rsp_ecka((urdos_rsp_curve)curve, d, NULL, 0u, test_blind, NULL, &r[22], NULL));
}

/* ---- the card ---- */

static uint8_t ecasd_keys[3u + 3u * 16u];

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

/*
 * The card with the tests' identity: both curves' chains and keys, the two CI keys (with CI_INFO when `info`), and the
 * ECASD with its EUM key set when `keys`.
 */
static bool identity_card(test_backing backing, bool info, bool keys)
{
    static uint8_t der[900];
    uint8_t records[2u * URDOS_PLATFORM_CI_RECORD];
    uint8_t ci_info[1u + 2u * URDOS_CI_INFO_RECORD];
    uint8_t d[URDOS_RSP_PRIVATE_LEN];
    size_t n;
    unsigned i;
    uint8_t c;
    bool ok = true;

    fresh_on(backing, IMAGE);
    if (card.platform == NULL) {
        CHECK(false);
        return false;
    }
    ecasd_keys[0] = URDOS_ECASD_ITEM_FORMAT;
    ecasd_keys[1] = KVN;
    ecasd_keys[2] = 16u;
    for (i = 3u; i < sizeof(ecasd_keys); i++) {
        ecasd_keys[i] = (uint8_t)(0x40u + i);
    }
    work_begins();
    ci_record(1u, K_CI1, records);
    ci_record(2u, K_CI2, &records[URDOS_PLATFORM_CI_RECORD]);
    ok = urdos_platform_put(card.platform, URDOS_PLATFORM_CI_KEYS, records, sizeof(records)) == URDOS_PLATFORM_OK;
    ci_info[0] = URDOS_CI_INFO_FORMAT;
    for (c = 1u; ok && c <= 2u; c++) {
        n = ci_cert(c, (c == 1u) ? K_CI1 : K_CI2, der);
        ok = n != 0u && urdos_ci_info_record((urdos_rsp_span){ der, n }, &ci_info[1u + (c - 1u) * URDOS_CI_INFO_RECORD]);
        n = eum_cert(c, (c == 1u) ? K_EUM1 : K_EUM2, (c == 1u) ? K_CI1 : K_CI2, der);
        ok = ok && n != 0u &&
             urdos_platform_put(card.platform, (c == 1u) ? URDOS_PLATFORM_CERT_EUM_NIST : URDOS_PLATFORM_CERT_EUM_BRP, der, n) == URDOS_PLATFORM_OK;
        n = euicc_cert(c, (c == 1u) ? K_EUICC1 : K_EUICC2, (c == 1u) ? K_EUM1 : K_EUM2, TEST_EID, der);
        ok = ok && n != 0u &&
             urdos_platform_put(card.platform, (c == 1u) ? URDOS_PLATFORM_CERT_EUICC_NIST : URDOS_PLATFORM_CERT_EUICC_BRP, der, n) ==
                 URDOS_PLATFORM_OK;
        private_of((c == 1u) ? K_EUICC1 : K_EUICC2, d);
        ok = ok && urdos_platform_key_remove(card.platform, c) == URDOS_PLATFORM_OK && urdos_platform_key_put(card.platform, c, d) == URDOS_PLATFORM_OK;
    }
    if (ok && info) {
        ok = urdos_platform_put(card.platform, URDOS_PLATFORM_CI_INFO, ci_info, sizeof(ci_info)) == URDOS_PLATFORM_OK;
    }
    if (ok && keys) {
        ok = urdos_ecasd_make(card.platform, ecasd_keys, sizeof(ecasd_keys));
    }
    work_ends();
    CHECK(ok);
    return ok;
}

/* What the identity is: its items and keys, hashed. */
static void identity_hash_of(uint8_t dst[URDOS_SHA256_LEN], bool pending)
{
    static const urdos_platform_item ITEMS[] = { URDOS_PLATFORM_CERT_EUICC_NIST, URDOS_PLATFORM_CERT_EUICC_BRP, URDOS_PLATFORM_CERT_EUM_NIST,
                                                 URDOS_PLATFORM_CERT_EUM_BRP,    URDOS_PLATFORM_CI_KEYS,        URDOS_PLATFORM_CI_INFO };
    static uint8_t all[6u * 1100u + 4u * 40u];
    size_t at = 0u;
    size_t len;
    unsigned i;
    uint8_t c;

    for (i = 0u; i < sizeof(ITEMS) / sizeof(ITEMS[0]); i++) {
        len = 0u;
        (void)urdos_platform_get(card.platform, ITEMS[i], &all[at + 2u], 1024u, &len);
        all[at] = (uint8_t)(len >> 8);
        all[at + 1u] = (uint8_t)len;
        at += 2u + len;
    }
    for (c = 1u; c <= 2u; c++) {
        all[at] = urdos_platform_key_get(card.platform, c, &all[at + 1u]) ? 1u : 0u;
        at += 1u + 32u;
        if (pending) {
            all[at] = urdos_platform_key_get(card.platform, (uint8_t)(0x10u | c), &all[at + 1u]) ? 1u : 0u;
            at += 1u + 32u;
        }
    }
    CHECK(urdos_sha256(all, at, dst));
}

static void identity_hash(uint8_t dst[URDOS_SHA256_LEN])
{
    identity_hash_of(dst, true);
}

static uint8_t s_mac[16];
static uint8_t chaining[16];
/* The instruction store() sends: STORE DATA but where a test sends another command in the session. */
static uint8_t store_ins = 0xE2u;

/* A session of `kvn` at `level` with the ECASD selected on the basic channel; the last status word. */
static unsigned ecasd_session(uint8_t kvn, uint8_t level)
{
    uint8_t ea[21] = { 0x84u, 0x82u, 0x00u, 0x00u, 0x10u };
    uint8_t input[16u + 13u];
    uint8_t mac[16];
    urdos_scp03 *keys;
    char text[40];
    unsigned sw;

    snprintf(text, sizeof(text), "8050%02X0008" "0102030405060708", kvn);
    sw = run_hex(text);
    if ((sw & 0xFF00u) != 0x6100u) {
        return sw;
    }
    snprintf(text, sizeof(text), "00C00000%02X", sw & 0xFFu);
    if (run_hex(text) != 0x9000u || (keys = urdos_domain_session_of(&card, 0u)) == NULL || keys->key_len != 16u) {
        return 0x6F00u;
    }
    ea[2] = level;
    memcpy(s_mac, keys->s_mac, 16u);
    memcpy(&ea[5], keys->host_cryptogram, 8u);
    memset(input, 0, 16u);
    memcpy(&input[16], ea, 13u);
    CHECK(urdos_aes_cmac(s_mac, 16u, input, sizeof(input), mac, sizeof(mac)));
    memcpy(chaining, mac, 16u);
    memcpy(&ea[13], mac, 8u);
    return run(ea, sizeof(ea));
}

/* The ECASD selected on the basic channel and a session of `kvn` at `level`; the last status word. */
static unsigned ecasd_open(uint8_t kvn, uint8_t level)
{
    unsigned sw = run_hex("00A4040010" ECASD_AID_HEX "00");

    if ((sw & 0xFF00u) != 0x6100u && sw != 0x9000u) {
        return sw;
    }
    return ecasd_session(kvn, level);
}

/* One STORE DATA with its C-MAC (`mac`), Le when `le`. */
static unsigned store(uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, bool mac, bool le)
{
    static uint8_t apdu[5u + 255u + 1u];
    static uint8_t msg[16u + 5u + 255u];
    uint8_t m[16];
    size_t n = 5u + len;

    apdu[0] = mac ? 0x84u : 0x80u;
    apdu[1] = store_ins;
    apdu[2] = p1;
    apdu[3] = p2;
    apdu[4] = (uint8_t)(len + (mac ? 8u : 0u));
    memcpy(&apdu[5], data, len);
    if (mac) {
        memcpy(msg, chaining, 16u);
        memcpy(&msg[16], apdu, n);
        CHECK(urdos_aes_cmac(s_mac, 16u, msg, 16u + n, m, sizeof(m)));
        memcpy(chaining, m, 16u);
        memcpy(&apdu[n], m, 8u);
        n += 8u;
    }
    if (le) {
        apdu[n++] = 0x00u;
    }
    return run(apdu, n);
}

/* A sequence's octets in blocks of BLOCK: each block's status word 9000 but the last's, which is returned. */
static unsigned sequence(const uint8_t *data, size_t len)
{
    size_t at = 0u;
    uint8_t block = 0u;

    while (len - at > BLOCK) {
        unsigned sw = store(P1_MORE, block++, &data[at], BLOCK, true, false);

        if (sw != 0x9000u) {
            return sw;
        }
        at += BLOCK;
    }
    return store(P1_LAST, block, &data[at], len - at, true, false);
}

/* A DGI appended: its number, its length (one octet, or 'FF' and two), its value. */
static size_t dgi(uint8_t *dst, size_t at, uint16_t number, const uint8_t *v, size_t len)
{
    dst[at++] = (uint8_t)(number >> 8);
    dst[at++] = (uint8_t)number;
    if (len < 0xFFu) {
        dst[at++] = (uint8_t)len;
    } else {
        dst[at++] = 0xFFu;
        dst[at++] = (uint8_t)(len >> 8);
        dst[at++] = (uint8_t)len;
    }
    memcpy(&dst[at], v, len);
    return at + len;
}

/* SK.EUICC of a seed ciphered under the item's Key-DEK, as a DGI. */
static size_t sk_dgi(uint8_t *dst, size_t at, uint16_t number, uint8_t key)
{
    uint8_t d[URDOS_RSP_PRIVATE_LEN];
    uint8_t c[URDOS_RSP_PRIVATE_LEN];

    private_of(key, d);
    CHECK(urdos_aes_cbc(&ecasd_keys[3u + 32u], 16u, false, d, sizeof(d), c));
    return dgi(dst, at, number, c, sizeof(c));
}

static bool key_is(uint8_t curve, uint8_t key)
{
    uint8_t d[URDOS_RSP_PRIVATE_LEN];
    uint8_t got[URDOS_RSP_PRIVATE_LEN];

    private_of(key, d);
    return urdos_platform_key_get(card.platform, curve, got) && memcmp(got, d, sizeof(d)) == 0;
}

static bool item_is(urdos_platform_item item, const uint8_t *want, size_t want_len)
{
    static uint8_t got[1100];
    size_t len = 0u;

    return urdos_platform_get(card.platform, item, got, sizeof(got), &len) && len == want_len && memcmp(got, want, len) == 0;
}

/*
 * KEY_GENERATE on brainpoolP256r1 in the open session, then the certificate of the point it answered: true when the key
 * made is the curve's SK.EUICC after, its certificate the item and nothing pending.
 */
static bool generated_and_certified(void)
{
    static uint8_t s[1100];
    static uint8_t cert[900];
    uint8_t point[URDOS_RSP_PUBLIC_LEN];
    uint8_t got[URDOS_RSP_PRIVATE_LEN];
    uint8_t curve = 2u;
    size_t n = dgi(s, 0u, 0x0F40u, &curve, 1u);
    size_t len;

    if (store(P1_LAST, 0u, s, n, true, true) != 0x6149u || run_hex("00C0000049") != 0x9000u || out_len != 0x49u + 2u || out[0] != 0x7Fu ||
        out[1] != 0x49u) {
        return false;
    }
    memcpy(point, &out[5], sizeof(point));
    {
        spec made = { 2u, 0x77u, 2u, K_EUM2, "Test eUICC", "Test EUM", TEST_EID, 0x77u, K_EUM2, false, false, 3u, point };

        len = certificate(&made, cert);
    }
    n = dgi(s, 0u, 0x0F12u, cert, len);
    return len != 0u && sequence(s, n) == 0x9000u && item_is(URDOS_PLATFORM_CERT_EUICC_BRP, cert, len) &&
           !urdos_platform_key_get(card.platform, 0x12u, got) && urdos_platform_key_get(card.platform, 2u, got) && !key_is(2u, K_EUICC2);
}

/*
 * An EUM certificate of NIST P-256 for K_EUM1 under K_CI1 of `low` to `high` octets (cert_pad found by trying: the
 * signature's length moves by up to three octets); 0 if none.
 */
static size_t eum_of_length(size_t low, size_t high, uint8_t *dst)
{
    size_t base;
    size_t pad;
    size_t len = 0u;

    cert_pad = 0u;
    base = eum_cert(1u, K_EUM1, K_CI1, dst);
    for (pad = (low > base + 40u) ? low - base - 40u : 1u; pad + base <= high + 8u && (len < low || len > high); pad++) {
        cert_pad = pad;
        len = eum_cert(1u, K_EUM1, K_CI1, dst);
    }
    cert_pad = 0u;
    return (len >= low && len <= high) ? len : 0u;
}

/* ---- the tests ---- */

static void test_ecasd_table(void)
{
    static const struct {
        uint16_t dgi;
        uint8_t curve;
    } ROWS[] = {
        { 0x8F01u, 1u }, { 0x8F02u, 2u }, { 0x0F11u, 1u }, { 0x0F12u, 2u }, { 0x0F21u, 1u },
        { 0x0F22u, 2u }, { 0x0F30u, 0u }, { 0x0F31u, 0u }, { 0x0F40u, 0u }, { 0x0F41u, 0u },
    };
    static const struct {
        uint16_t dgi;
        uint8_t curve;
    } CODE[] = {
#define X(name, dgi, curve, what) { (dgi), (curve) },
        URDOS_ECASD_DGI_ROWS(X)
#undef X
    };
    unsigned i;

    CHECK_EQ_U(sizeof(ROWS) / sizeof(ROWS[0]), (unsigned)URDOS_ECASD_DGIS);
    CHECK_EQ_U(sizeof(CODE) / sizeof(CODE[0]), (unsigned)URDOS_ECASD_DGIS);
    for (i = 0u; i < sizeof(ROWS) / sizeof(ROWS[0]) && i < (unsigned)URDOS_ECASD_DGIS; i++) {
        CHECK_EQ_U(CODE[i].dgi, ROWS[i].dgi);
        CHECK_EQ_U(CODE[i].curve, ROWS[i].curve);
        CHECK_EQ_U(urdos_ecasd_dgi_number((urdos_ecasd_dgi)i), ROWS[i].dgi);
        CHECK_EQ_U((unsigned)urdos_ecasd_dgi_of(ROWS[i].dgi), i);
    }
    CHECK_EQ_U((unsigned)urdos_ecasd_dgi_of(0x7F21u), (unsigned)URDOS_ECASD_DGIS);
    CHECK_EQ_U(urdos_ecasd_dgi_number(URDOS_ECASD_DGIS), 0u);
    /* The item. */
    {
        uint8_t item[3u + 3u * 32u];

        memset(item, 0x11, sizeof(item));
        item[0] = 1u;
        item[1] = 0x30u;
        item[2] = 16u;
        CHECK(urdos_ecasd_item_valid(item, 3u + 48u));
        CHECK(!urdos_ecasd_item_valid(item, 3u + 47u));
        item[2] = 32u;
        CHECK(urdos_ecasd_item_valid(item, sizeof(item)));
        item[2] = 24u;
        CHECK(urdos_ecasd_item_valid(item, 3u + 72u));
        item[2] = 20u;
        CHECK(!urdos_ecasd_item_valid(item, 3u + 60u));
        item[2] = 16u;
        item[1] = 0x2Fu;
        CHECK(!urdos_ecasd_item_valid(item, 3u + 48u));
        item[1] = 0x40u;
        CHECK(!urdos_ecasd_item_valid(item, 3u + 48u));
        item[1] = 0x3Fu;
        item[0] = 2u;
        CHECK(!urdos_ecasd_item_valid(item, 3u + 48u));
    }
    {
        static const uint8_t aid[URDOS_SD_AID_LEN] = URDOS_ECASD_AID;

        CHECK(urdos_ecasd_aid(aid, sizeof(aid)));
        CHECK(!urdos_ecasd_aid(aid, sizeof(aid) - 1u));
    }
    printf("ecasd: the DGI table transcribed whole, the item's format\n");
}

/* The ECASD as the image makes it, and the card of before without it. */
static void test_ecasd_record(void)
{
    static const uint8_t aid[URDOS_SD_AID_LEN] = URDOS_ECASD_AID;
    urdos_sd sd;
    urdos_sd_keyset set;
    uint8_t index = 0u;
    uint8_t other = 0u;
    unsigned k;

    if (!identity_card(TEST_ON_SLICE_PAGE, true, false)) {
        return;
    }
    CHECK(!urdos_ecasd_find(&card.platform->fs, &index));
    /* Without the key set the ECASD is what it was: no domain, INITIALIZE UPDATE not its command. */
    CHECK_EQ_U(run_hex("00A4040010" ECASD_AID_HEX "00") & 0xFF00u, 0x6100u);
    CHECK(!card.sel.domain_platform);
    CHECK_EQ_U(run_hex("8050310008" "0102030405060708"), 0x6D00u);
    /* The put back of a card without the item makes nothing and is no fault. */
    work_begins();
    CHECK(urdos_ecasd_put_back(card.platform));
    CHECK(!urdos_ecasd_find(&card.platform->fs, &index));
    work_ends();

    if (!identity_card(TEST_ON_SLICE_PAGE, true, true)) {
        return;
    }
    CHECK(urdos_ecasd_find(&card.platform->fs, &index) && index != 0u);
    CHECK(urdos_ecasd_is(&card.platform->fs, index) && !urdos_ecasd_is(&card.platform->fs, 0u));
    CHECK(urdos_sd_read(&card.platform->fs, index, &sd));
    CHECK(sd.associated == index && sd.life_cycle == URDOS_SD_PERSONALIZED && sd.privileges[0] == 0x80u && sd.privileges[1] == 0x80u);
    CHECK(urdos_sd_keyset_read(&card.platform->fs, index, KVN, &set));
    for (k = 0u; k < 3u; k++) {
        CHECK(set.keys[k].type == URDOS_SD_AES_TYPE && set.keys[k].len == 16u && memcmp(set.keys[k].data, &ecasd_keys[3u + 16u * k], 16u) == 0);
    }
    CHECK(item_is(URDOS_PLATFORM_ECASD_KEYS, ecasd_keys, sizeof(ecasd_keys)));
    /* Made once: a second make is refused (the record is there). */
    work_begins();
    CHECK(!urdos_ecasd_make(card.platform, ecasd_keys, sizeof(ecasd_keys)));
    CHECK(!urdos_ecasd_make(card.platform, ecasd_keys, sizeof(ecasd_keys) - 1u));
    work_ends();
    /* Its AID is no profile domain's (core/src/sd.c urdos_sd_by_aid). */
    CHECK(!urdos_sd_by_aid(&card.platform->fs, aid, sizeof(aid), &other));
    /* Selected, a domain on the platform; its key set alone opens a session. */
    CHECK_EQ_U(run_hex("00A4040010" ECASD_AID_HEX "00") & 0xFF00u, 0x6100u);
    CHECK(card.sel.domain_platform && card.sel.domain == index);
    /* A key set '30' of the platform's first record (the ISD-A's place) is not the ECASD's: its own set alone. */
    {
        static const uint8_t counter[URDOS_SD_COUNTER] = { 0u, 0u, 0u, 0u, 5u };
        urdos_sd_key key;
        uint8_t id;

        memset(&key, 0, sizeof(key));
        key.type = URDOS_SD_AES_TYPE;
        key.len = 16u;
        key.mac_len = 8u;
        memset(key.data, 0x3C, 16u);
        work_begins();
        for (id = 1u; id <= 3u; id++) {
            CHECK_EQ_U(urdos_sd_key_put(&card.platform->fs, 0u, 0x30u, id, &key, counter), URDOS_FS_OK);
        }
        work_ends();
        CHECK(urdos_sd_keyset_read(&card.platform->fs, 0u, 0x30u, &set));
    }
    CHECK_EQ_U(run_hex("00A4040010" ECASD_AID_HEX "00") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x6A88u);
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    printf("ecasd: the record from the item (self-associated, PERSONALIZED), none without it, its key set alone\n");
}

/* The renewal refused: without a session at C-MAC, out of order, and each rule of the result; nothing changes. */
static void test_ecasd_refusals(void)
{
    static uint8_t s[1700];
    static uint8_t cert[900];
    uint8_t before[URDOS_SHA256_LEN];
    uint8_t after[URDOS_SHA256_LEN];
    size_t n;
    size_t len;
    uint8_t id[20];
    uint8_t one;

    if (!identity_card(TEST_ON_SLICE_PAGE, true, true)) {
        return;
    }
    identity_hash(before);
    len = euicc_cert(1u, K_EUICC1_NEW, K_EUM1, TEST_EID, cert);
    n = sk_dgi(s, 0u, 0x8F01u, K_EUICC1_NEW);
    n = dgi(s, n, 0x0F11u, cert, len);
    /* No session: STORE DATA is not the ECASD's. */
    CHECK_EQ_U(run_hex("00A4040010" ECASD_AID_HEX "00") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(store(P1_LAST, 0u, s, 40u, false, false), 0x6D00u);
    /* A session without C-MAC is not opened (core/src/domain.c), and STORE DATA is then still not the ECASD's. */
    CHECK_EQ_U(ecasd_open(KVN, 0x00u), 0x6985u);
    CHECK_EQ_U(store(P1_LAST, 0u, s, 40u, false, false), 0x6D00u);
    /* At C-MAC: P1 not the DGI format; a block out of order; a first block of number 1; an empty block. */
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    CHECK_EQ_U(store(0x80u, 0u, s, 40u, true, false), 0x6A86u);
    CHECK_EQ_U(store(P1_MORE, 0u, s, 40u, true, false), 0x9000u);
    CHECK_EQ_U(store(P1_LAST, 2u, &s[40], 40u, true, false), 0x6A86u);
    CHECK_EQ_U(store(P1_LAST, 1u, &s[40], 40u, true, false), 0x6A86u);
    CHECK_EQ_U(store(P1_LAST, 0u, s, 0u, true, false), 0x6700u);
    /* A sequence is one session's: a block after a new session (no new selection) is out of it. */
    CHECK_EQ_U(store(P1_MORE, 0u, s, 40u, true, false), 0x9000u);
    CHECK_EQ_U(ecasd_session(KVN, 0x01u), 0x9000u);
    CHECK_EQ_U(store(P1_LAST, 1u, &s[40], 40u, true, false), 0x6A86u);
    /* A DGI the ECASD does not know; one given twice; one longer than the sequence. */
    {
        uint8_t t[12] = { 0x7Fu, 0x21u, 0x01u, 0x00u };

        CHECK_EQ_U(store(P1_LAST, 0u, t, 4u, true, false), 0x6A80u);
        one = 1u;
        n = dgi(t, 0u, 0x0F40u, &one, 1u);
        n = dgi(t, n, 0x0F40u, &one, 1u);
        CHECK_EQ_U(store(P1_LAST, 0u, t, n, true, false), 0x6A80u);
        t[2] = 9u;
        CHECK_EQ_U(store(P1_LAST, 0u, t, 4u, true, false), 0x6A80u);
        /* KEY_GENERATE with another DGI; of a curve the card has not; of two octets. */
        n = dgi(t, 0u, 0x0F40u, &one, 1u);
        memset(id, K_CI1, sizeof(id));
        n = dgi(t, n, 0x0F31u, id, 1u);
        CHECK_EQ_U(store(P1_LAST, 0u, t, n, true, false), 0x6A80u);
        one = 3u;
        n = dgi(t, 0u, 0x0F40u, &one, 1u);
        CHECK_EQ_U(store(P1_LAST, 0u, t, n, true, false), 0x6A80u);
        n = dgi(t, 0u, 0x0F40u, id, 2u);
        CHECK_EQ_U(store(P1_LAST, 0u, t, n, true, false), 0x6A80u);
    }
    /* The stage's room: more than URDOS_ECASD_STAGE_MOST in blocks. */
    {
        uint8_t block;

        memset(s, 0, sizeof(s));
        for (block = 0u; block < 6u; block++) {
            CHECK_EQ_U(store(P1_MORE, block, s, BLOCK, true, false), 0x9000u);
        }
        CHECK_EQ_U(store(P1_LAST, 6u, s, 200u, true, false), 0x6A84u);
    }
    /* The rules of the result. A key without its certificate; a key that is not the certificate's. */
    n = sk_dgi(s, 0u, 0x8F01u, K_EUICC1_NEW);
    CHECK_EQ_U(sequence(s, n), 0x6985u);
    n = sk_dgi(s, 0u, 0x8F01u, K_EUICC1);
    n = dgi(s, n, 0x0F11u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x6A80u);
    /* A key of another length. */
    n = dgi(s, 0u, 0x8F01u, id, 16u);
    n = dgi(s, n, 0x0F11u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x6A80u);
    /* The certificate alone, its key neither the card's nor a pending one. */
    n = dgi(s, 0u, 0x0F11u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x6A80u);
    /* Another EID. */
    len = euicc_cert(1u, K_EUICC1_NEW, K_EUM1, "89049032858200000100000000000155", cert);
    n = sk_dgi(s, 0u, 0x8F01u, K_EUICC1_NEW);
    n = dgi(s, n, 0x0F11u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x6A80u);
    /* Signed by another key than the EUM's. */
    len = euicc_cert(1u, K_EUICC1_NEW, K_STRANGER, TEST_EID, cert);
    n = sk_dgi(s, 0u, 0x8F01u, K_EUICC1_NEW);
    n = dgi(s, n, 0x0F11u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x6A80u);
    /* On the other curve's DGI. */
    len = euicc_cert(1u, K_EUICC1_NEW, K_EUM1, TEST_EID, cert);
    n = sk_dgi(s, 0u, 0x8F02u, K_EUICC1_NEW);
    n = dgi(s, n, 0x0F12u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x6A80u);
    /* An EUM certificate under a CI the card does not hold; one signed by a stranger in the name of the CI. */
    len = eum_cert(1u, K_EUM1_NEW, K_CI1_NEW, cert);
    n = dgi(s, 0u, 0x0F21u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x6985u);
    {
        spec forged = { 1u, K_EUM1_NEW, 1u, K_STRANGER, "Test EUM", "Test CI", NULL, K_EUM1_NEW, K_CI1, true, false, 2u, NULL };

        static uint8_t below[900];
        size_t below_len;

        /* With an eUICC certificate and key under it, so that only the CI's signature is wrong. */
        len = certificate(&forged, cert);
        below_len = euicc_cert(1u, K_EUICC1_NEW, K_EUM1_NEW, TEST_EID, below);
        n = dgi(s, 0u, 0x0F21u, cert, len);
        n = dgi(s, n, 0x0F11u, below, below_len);
        n = sk_dgi(s, n, 0x8F01u, K_EUICC1_NEW);
        CHECK_EQ_U(sequence(s, n), 0x6A80u);
    }
    /* A new EUM certificate under which the card's eUICC certificate does not verify. */
    len = eum_cert(1u, K_EUM1_NEW, K_CI1, cert);
    n = dgi(s, 0u, 0x0F21u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x6A80u);
    /* Removing: the EUM certificate without the eUICC's; the eUICC's without the EUM's; a curve's three then both curves. */
    n = dgi(s, 0u, 0x0F21u, cert, 0u);
    CHECK_EQ_U(sequence(s, n), 0x6985u);
    n = dgi(s, 0u, 0x0F11u, cert, 0u);
    CHECK_EQ_U(sequence(s, n), 0x6985u);
    n = dgi(s, 0u, 0x0F11u, cert, 0u);
    n = dgi(s, n, 0x0F21u, cert, 0u);
    n = dgi(s, n, 0x0F12u, cert, 0u);
    n = dgi(s, n, 0x0F22u, cert, 0u);
    CHECK_EQ_U(sequence(s, n), 0x6985u);
    /* A key DGI given empty is no key of 32 octets. */
    n = dgi(s, 0u, 0x8F01u, cert, 0u);
    n = dgi(s, n, 0x0F11u, cert, 0u);
    n = dgi(s, n, 0x0F21u, cert, 0u);
    CHECK_EQ_U(sequence(s, n), 0x6A80u);
    /* A valid key with its certificate removed: the key comes with a certificate of it. */
    n = sk_dgi(s, 0u, 0x8F01u, K_EUICC1_NEW);
    n = dgi(s, n, 0x0F11u, cert, 0u);
    n = dgi(s, n, 0x0F21u, cert, 0u);
    CHECK_EQ_U(sequence(s, n), 0x6985u);
    /* CI keys: removing one an EUM certificate names; one the card has not; adding one it has; a fifth. */
    memset(id, K_CI1, sizeof(id));
    n = dgi(s, 0u, 0x0F31u, id, sizeof(id));
    CHECK_EQ_U(sequence(s, n), 0x6985u);
    memset(id, K_CI1_NEW, sizeof(id));
    n = dgi(s, 0u, 0x0F31u, id, sizeof(id));
    CHECK_EQ_U(sequence(s, n), 0x6A88u);
    n = dgi(s, 0u, 0x0F31u, id, 0u);
    CHECK_EQ_U(sequence(s, n), 0x6A80u);
    len = ci_cert(1u, K_CI1, cert);
    n = dgi(s, 0u, 0x0F30u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x6985u);
    /* A CI certificate that is not self-signed; one that is no CA; one without its OID. */
    {
        spec not_self = { 1u, K_CI1_NEW, 1u, K_STRANGER, "Test CI", "Test CI", NULL, K_CI1_NEW, K_CI1_NEW, true, true, 1u, NULL };
        spec no_ca = { 1u, K_CI1_NEW, 1u, K_CI1_NEW, "Test CI", "Test CI", NULL, K_CI1_NEW, K_CI1_NEW, false, true, 1u, NULL };
        spec no_oid = { 1u, K_CI1_NEW, 1u, K_CI1_NEW, "Test CI", "Test CI", NULL, K_CI1_NEW, K_CI1_NEW, true, false, 1u, NULL };
        spec other_aki = { 1u, K_CI1_NEW, 1u, K_CI1_NEW, "Test CI", "Test CI", NULL, K_CI1_NEW, K_CI2, true, true, 1u, NULL };

        len = certificate(&not_self, cert);
        n = dgi(s, 0u, 0x0F30u, cert, len);
        CHECK_EQ_U(sequence(s, n), 0x6A80u);
        len = certificate(&no_ca, cert);
        n = dgi(s, 0u, 0x0F30u, cert, len);
        CHECK_EQ_U(sequence(s, n), 0x6A80u);
        len = certificate(&no_oid, cert);
        n = dgi(s, 0u, 0x0F30u, cert, len);
        CHECK_EQ_U(sequence(s, n), 0x6A80u);
        len = certificate(&other_aki, cert);
        n = dgi(s, 0u, 0x0F30u, cert, len);
        CHECK_EQ_U(sequence(s, n), 0x6A80u);
    }
    /* Every refusal above left the identity as it was. */
    identity_hash(after);
    CHECK(memcmp(before, after, sizeof(before)) == 0);
    /* Two more CI keys go in (the card has two: four then); a fifth is refused, nothing changed. */
    len = ci_cert(1u, 0x60u, cert);
    n = dgi(s, 0u, 0x0F30u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x9000u);
    len = ci_cert(2u, 0x61u, cert);
    n = dgi(s, 0u, 0x0F30u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x9000u);
    identity_hash(after);
    CHECK(memcmp(before, after, sizeof(before)) != 0);
    identity_hash(before);
    len = ci_cert(2u, 0x70u, cert);
    n = dgi(s, 0u, 0x0F30u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x6985u);
    identity_hash(after);
    CHECK(memcmp(before, after, sizeof(before)) == 0);
    /* The stage goes with every end of a sequence. */
    {
        size_t got = 99u;

        CHECK(!urdos_platform_get(card.platform, URDOS_PLATFORM_ECASD_STAGE, s, sizeof(s), &got) && got == 0u);
    }
    printf("ecasd: refused without C-MAC, out of order, and for each rule of the result; the identity untouched\n");
}

/* A renewal of each kind that holds: a key and its certificate; a key the card makes; a new CI, EUM and eUICC chain. */
static void test_ecasd_renewals(void)
{
    static uint8_t s[1700];
    static uint8_t cert[900];
    static uint8_t eum[900];
    static uint8_t ci[900];
    uint8_t records[4u * URDOS_PLATFORM_CI_RECORD];
    uint8_t info[URDOS_CI_INFO_MOST];
    uint8_t point[URDOS_RSP_PUBLIC_LEN];
    uint8_t got[URDOS_RSP_PRIVATE_LEN];
    uint8_t mine[URDOS_RSP_PUBLIC_LEN];
    uint8_t id[20];
    uint8_t curve = 2u;
    size_t n;
    size_t len;
    size_t eum_len;
    size_t ci_len;

    if (!identity_card(TEST_ON_SLICE_PAGE, true, true)) {
        return;
    }
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    /* SK.EUICC and CERT.EUICC of NIST P-256, under the EUM certificate the card holds. */
    len = euicc_cert(1u, K_EUICC1_NEW, K_EUM1, TEST_EID, cert);
    n = sk_dgi(s, 0u, 0x8F01u, K_EUICC1_NEW);
    n = dgi(s, n, 0x0F11u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x9000u);
    CHECK(key_is(1u, K_EUICC1_NEW) && key_is(2u, K_EUICC2));
    CHECK(item_is(URDOS_PLATFORM_CERT_EUICC_NIST, cert, len));
    /* A key pair made on the card for brainpoolP256r1: '7F49' with the point and the reference '03', the key pending. */
    n = dgi(s, 0u, 0x0F40u, &curve, 1u);
    CHECK_EQ_U(store(P1_LAST, 0u, s, n, true, true), 0x6149u);
    CHECK_EQ_U(run_hex("00C0000049"), 0x9000u);
    CHECK(out_len == 0x49u + 2u && out[0] == 0x7Fu && out[1] == 0x49u && out[2] == 0x46u && out[3] == 0xB0u && out[4] == 0x41u &&
          out[70] == 0xF0u && out[71] == 0x01u && out[72] == 0x03u);
    memcpy(point, &out[5], sizeof(point));
    CHECK(urdos_platform_key_get(card.platform, 0x12u, got) && key_is(2u, K_EUICC2));
    CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_BRAINPOOL_P256R1, got, NULL, 0u, test_blind, NULL, mine, NULL) && memcmp(mine, point, sizeof(point)) == 0);
    /* Its certificate alone makes it SK.EUICC; the pending one goes. */
    {
        spec made = { 2u, 0x77u, 2u, K_EUM2, "Test eUICC", "Test EUM", TEST_EID, 0x77u, K_EUM2, false, false, 3u, point };

        len = certificate(&made, cert);
    }
    n = dgi(s, 0u, 0x0F12u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x9000u);
    CHECK(urdos_platform_key_get(card.platform, 2u, mine) && memcmp(mine, got, sizeof(got)) == 0);
    CHECK(!urdos_platform_key_get(card.platform, 0x12u, mine));
    CHECK(item_is(URDOS_PLATFORM_CERT_EUICC_BRP, cert, len));
    /* A new CI, an EUM under it and an eUICC under that, in blocks; then the old CI removed. */
    ci_len = ci_cert(1u, K_CI1_NEW, ci);
    eum_len = eum_cert(1u, K_EUM1_NEW, K_CI1_NEW, eum);
    len = euicc_cert(1u, K_EUICC1, K_EUM1_NEW, TEST_EID, cert);
    n = dgi(s, 0u, 0x0F30u, ci, ci_len);
    n = dgi(s, n, 0x0F21u, eum, eum_len);
    n = dgi(s, n, 0x0F11u, cert, len);
    n = sk_dgi(s, n, 0x8F01u, K_EUICC1);
    CHECK(n > 3u * BLOCK);
    CHECK_EQ_U(sequence(s, n), 0x9000u);
    CHECK(key_is(1u, K_EUICC1) && item_is(URDOS_PLATFORM_CERT_EUM_NIST, eum, eum_len) && item_is(URDOS_PLATFORM_CERT_EUICC_NIST, cert, len));
    memset(id, K_CI1, sizeof(id));
    n = dgi(s, 0u, 0x0F31u, id, sizeof(id));
    CHECK_EQ_U(sequence(s, n), 0x9000u);
    ci_record(2u, K_CI2, records);
    ci_record(1u, K_CI1_NEW, &records[URDOS_PLATFORM_CI_RECORD]);
    CHECK(item_is(URDOS_PLATFORM_CI_KEYS, records, 2u * URDOS_PLATFORM_CI_RECORD));
    /* CI_INFO beside them, in their order: the new CI's serial number, its OID, its subject's hash. */
    CHECK(urdos_ci_info_read(card.platform, 2u, info));
    {
        const uint8_t *r = urdos_ci_info_at(info, 1u);
        urdos_rsp_fields f;
        uint8_t hash[URDOS_SHA256_LEN];

        CHECK(urdos_rsp_certificate_fields((urdos_rsp_span){ ci, ci_len }, &f));
        CHECK(urdos_sha256(f.subject.data, f.subject.len, hash));
        CHECK(r[0] == 2u && r[1] == 0x01u && r[2] == K_CI1_NEW && r[URDOS_CI_INFO_OID_AT] == sizeof(CI_OID) &&
              memcmp(&r[URDOS_CI_INFO_OID_AT + 1u], CI_OID, sizeof(CI_OID)) == 0 && memcmp(&r[URDOS_CI_INFO_NAME_AT], hash, sizeof(hash)) == 0);
        /* The name check of RFC 5280 clause 6.1.3 (a)(4) at the top of a chain: the EUM certificate's issuer is the CI's subject. */
        CHECK(urdos_rsp_certificate_fields((urdos_rsp_span){ eum, eum_len }, &f));
        CHECK(urdos_ci_name_holds(card.platform, 2u, 1u, f.issuer, info));
        CHECK(!urdos_ci_name_holds(card.platform, 2u, 1u, f.subject, info));
        CHECK(!urdos_ci_name_holds(card.platform, 2u, 1u, (urdos_rsp_span){ NULL, 0u }, info));
        CHECK(urdos_ci_name_holds(card.platform, 2u, 2u, f.subject, info));
        /* A count that is not the item's: read as none. */
        CHECK(!urdos_ci_info_read(card.platform, 3u, info));
        CHECK(urdos_ci_name_holds(card.platform, 3u, 1u, f.subject, info));
    }
    /* A curve's three removed while the other keeps its own. */
    n = dgi(s, 0u, 0x0F12u, cert, 0u);
    n = dgi(s, n, 0x0F22u, cert, 0u);
    CHECK_EQ_U(sequence(s, n), 0x9000u);
    CHECK(!urdos_platform_key_get(card.platform, 2u, mine) && key_is(1u, K_EUICC1));
    {
        size_t got_len = 99u;

        CHECK(!urdos_platform_get(card.platform, URDOS_PLATFORM_CERT_EUICC_BRP, s, sizeof(s), &got_len) && got_len == 0u);
    }
    printf("ecasd: a key with its certificate, a key made on the card ('7F49'), a CI with its chain, a CI and a curve removed\n");
}

/* A card made before CI_INFO (the old form): its keys stand, unknown; a CI added starts the item. */
static void test_ecasd_old_card(void)
{
    static uint8_t s[700];
    static uint8_t ci[700];
    uint8_t info[URDOS_CI_INFO_MOST];
    urdos_rsp_fields f;
    size_t n;
    size_t ci_len;

    if (!identity_card(TEST_ON_SLICE_PAGE, false, true)) {
        return;
    }
    CHECK(!urdos_ci_info_read(card.platform, 2u, info));
    ci_len = ci_cert(1u, K_CI1_NEW, ci);
    CHECK(urdos_rsp_certificate_fields((urdos_rsp_span){ ci, ci_len }, &f));
    CHECK(urdos_ci_name_holds(card.platform, 2u, 0u, f.subject, info));
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    n = dgi(s, 0u, 0x0F30u, ci, ci_len);
    CHECK_EQ_U(sequence(s, n), 0x9000u);
    CHECK(urdos_ci_info_read(card.platform, 3u, info));
    CHECK(urdos_ci_info_at(info, 0u)[0] == 0u && urdos_ci_info_at(info, 1u)[0] == 0u && urdos_ci_info_at(info, 2u)[0] == 2u);
    /* The old keys' names are not known, and hold whatever they are; the new key's is its own. */
    CHECK(urdos_ci_name_holds(card.platform, 3u, 0u, f.serial, info));
    CHECK(urdos_ci_name_holds(card.platform, 3u, 2u, f.subject, info));
    CHECK(!urdos_ci_name_holds(card.platform, 3u, 2u, f.serial, info));
    printf("ecasd: a card without CI_INFO keeps its CI keys unknown; a CI added starts the item\n");
}

/*
 * A power cut at every flash operation of each phase that writes, on both slice geometries: a block staged, the last
 * block that writes the result, KEY_GENERATE. The identity after is the one before or the one the sequence makes.
 */
static void cut_phase(test_backing backing, unsigned what)
{
    static const cut_style styles[] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static uint8_t image[FLASH_MODEL_BYTES];
    static uint8_t s[1700];
    static uint8_t cert[900];
    uint8_t before[URDOS_SHA256_LEN];
    uint8_t made[URDOS_SHA256_LEN];
    uint8_t now[URDOS_SHA256_LEN];
    unsigned long total = 0u;
    unsigned long cut;
    unsigned olds = 0u;
    unsigned news = 0u;
    uint8_t curve = 2u;
    size_t n;
    size_t len;
    size_t last;

    if (!identity_card(backing, true, true)) {
        return;
    }
    len = euicc_cert(1u, K_EUICC1_NEW, K_EUM1, TEST_EID, cert);
    n = sk_dgi(s, 0u, 0x8F01u, K_EUICC1_NEW);
    n = dgi(s, n, 0x0F11u, cert, len);
    if (what == 2u) {
        n = dgi(s, 0u, 0x0F40u, &curve, 1u);
    }
    last = (n > BLOCK) ? BLOCK : n;
    identity_hash_of(before, false);
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    for (cut = 0u; cut == 0u || cut <= 3u * total; cut++) {
        unsigned sw;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || ecasd_open(KVN, 0x01u) != 0x9000u) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0u;
        if (cut != 0u) {
            card_flash.cut_at = (cut - 1u) % total + 1u;
            card_flash.style = styles[(cut - 1u) / total];
            card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        }
        /* What 0: the first of two blocks; 1: the last, after the first; 2: KEY_GENERATE. */
        if (what == 0u) {
            sw = store(P1_MORE, 0u, s, last, true, false);
        } else if (what == 1u) {
            card_flash.cut_at = 0u;
            sw = store(P1_MORE, 0u, s, last, true, false);
            card_flash.ops = 0u;
            if (cut != 0u) {
                card_flash.cut_at = (cut - 1u) % total + 1u;
            }
            sw = (sw == 0x9000u) ? store(P1_LAST, 1u, &s[last], n - last, true, false) : sw;
        } else {
            sw = store(P1_LAST, 0u, s, n, true, true);
        }
        if (cut == 0u) {
            CHECK_EQ_U(sw, (what == 2u) ? 0x6149u : 0x9000u);
            total = card_flash.ops;
            CHECK(total >= 1u);
            identity_hash_of(made, false);
            if (total == 0u) {
                break;
            }
            continue;
        }
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        identity_hash_of(now, false);
        if (memcmp(now, before, sizeof(now)) == 0) {
            olds++;
        } else if (memcmp(now, made, sizeof(now)) == 0) {
            news++;
        } else {
            CHECK(false);
            printf("  ecasd cut %lu of phase %u on %s: the identity is neither the one before nor the one made\n", cut, what,
                   test_backing_name(backing));
        }
        /* A staged block left by a cut is nothing: a whole sequence goes through after it. */
        if (what == 0u && (cut % 7u) == 1u) {
            CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
            CHECK_EQ_U(sequence(s, n), 0x9000u);
            CHECK(key_is(1u, K_EUICC1_NEW));
        }
        /* After a cut in KEY_GENERATE (whose pending key the hash leaves out) a key made again is certified and taken. */
        if (what == 2u && (cut % 3u) == 1u) {
            CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
            CHECK(generated_and_certified());
        }
    }
    CHECK(olds > 0u);
    CHECK(what != 1u || news > 0u);
    printf("ecasd: phase %u cut at each of its %lu flash operations three ways on %s: %u as before, %u as made\n", what, total,
           test_backing_name(backing), olds, news);
}

static void test_ecasd_cuts(void)
{
    unsigned what;

    for (what = 0u; what < 3u; what++) {
        cut_phase(TEST_ON_SLICE_PAGE, what);
        cut_phase(TEST_ON_SLICE_SECTOR, what);
    }
}

/* A curve's two certificates together within URDOS_ISDR_CERTIFICATES_MAX: CERT.EUM renewed alone past it and at it. */
static void test_ecasd_pair(void)
{
    static uint8_t s[1600];
    static uint8_t eum[1100];
    static uint8_t held[1100];
    uint8_t before[URDOS_SHA256_LEN];
    uint8_t after[URDOS_SHA256_LEN];
    size_t held_len = 0u;
    size_t len;
    size_t n;

    if (!identity_card(TEST_ON_SLICE_PAGE, true, true)) {
        return;
    }
    CHECK(urdos_platform_get(card.platform, URDOS_PLATFORM_CERT_EUICC_NIST, held, sizeof(held), &held_len) && held_len > 300u &&
          held_len < 600u);
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    identity_hash(before);
    len = eum_of_length(URDOS_ISDR_CERTIFICATES_MAX - held_len + 1u, URDOS_ISDR_CERTIFICATES_MAX - held_len + 4u, eum);
    CHECK(len != 0u && len <= 1024u);
    n = dgi(s, 0u, 0x0F21u, eum, len);
    CHECK_EQ_U(sequence(s, n), 0x6A84u);
    identity_hash(after);
    CHECK(memcmp(before, after, sizeof(before)) == 0);
    len = eum_of_length(URDOS_ISDR_CERTIFICATES_MAX - held_len, URDOS_ISDR_CERTIFICATES_MAX - held_len, eum);
    CHECK(len != 0u);
    n = dgi(s, 0u, 0x0F21u, eum, len);
    CHECK_EQ_U(sequence(s, n), 0x9000u);
    CHECK(item_is(URDOS_PLATFORM_CERT_EUM_NIST, eum, len) && item_is(URDOS_PLATFORM_CERT_EUICC_NIST, held, held_len));
    printf("ecasd: CERT.EUM renewed alone, its pair with CERT.EUICC at %u octets taken and past it refused '6A84'\n",
           (unsigned)URDOS_ISDR_CERTIFICATES_MAX);
}

/* GET DATA of `cla` for the tag P1 P2, Le '00' first: '6C XX' asked again, '61 XX' fetched. The last status word. */
static unsigned get_data(const char *cla, uint8_t p1, uint8_t p2)
{
    char text[24];
    unsigned sw;

    snprintf(text, sizeof(text), "%sCA%02X%02X00", cla, p1, p2);
    sw = run_hex(text);
    if ((sw & 0xFF00u) == 0x6C00u) {
        snprintf(text, sizeof(text), "%sCA%02X%02X%02X", cla, p1, p2, sw & 0xFFu);
        sw = run_hex(text);
    } else if ((sw & 0xFF00u) == 0x6100u) {
        snprintf(text, sizeof(text), "%sC00000%02X", cla, sw & 0xFFu);
        sw = run_hex(text);
    }
    return sw;
}

/*
 * Row A3: GET DATA at the ECASD with its EUM key set, outside its session and inside one. SGP.22
 * v2.7 clause 2.4.2 makes the ECASD a GlobalPlatform security domain; GPCS v2.4 clause 11.3.2.1 names the tags every one
 * supports, and CIC v2.1 clause 5.5.2: "The GET DATA command can be issued even if no Secure Channel Session was previously
 * established". 'E0' from its record (GPCS v2.4 clause 11.3.3.1.1, Table 11-28: key identifier, version, type, length),
 * '66' its recognition data, '6A 88' for a tag it does not hold (Table 11-31); with an ISO class the value alone (clause
 * 11.3.3.1), 'CB' '6D 00' (CIC v2.1 clause 5.5.2.1). Then with no profile enabled and with no file system at all.
 */
static void test_ecasd_get_data(void)
{
    /* The key set of identity_card: version '31', three AES keys ('88') of 16 octets, identifiers 1 to 3. */
    static const char KEYS[] = "C00401318810" "C00402318810" "C00403318810";
    static uint8_t recognition[URDOS_RESPONSE_MAX];
    size_t recognition_len;
    unsigned sw;

    if (!identity_card(TEST_ON_SLICE_PAGE, true, true)) {
        return;
    }
    CHECK_EQ_U(run_hex("00A4040010" ECASD_AID_HEX "00") & 0xFF00u, 0x6100u);
    CHECK(urdos_ecasd_selected(&card.sel));
    CHECK_EQ_U(get_data("80", 0x00u, 0xE0u), 0x9000u);
    CHECK(data_is("E012" "C00401318810" "C00402318810" "C00403318810"));
    CHECK_EQ_U(get_data("00", 0x00u, 0xE0u), 0x9000u);
    CHECK(data_is(KEYS));
    CHECK_EQ_U(get_data("80", 0x00u, 0x66u), 0x9000u);
    CHECK(out_len > 4u && out[0] == 0x66u && out[1] == out_len - 4u && out[2] == 0x73u);
    recognition_len = out_len - 2u;
    memcpy(recognition, out, recognition_len);
    CHECK_EQ_U(get_data("00", 0x00u, 0x66u), 0x9000u);
    CHECK(out_len == recognition_len && memcmp(out, &recognition[2], recognition_len - 2u) == 0);
    CHECK_EQ_U(run_hex("80CA00FE00"), 0x6A88u);
    CHECK_EQ_U(run_hex("00CA00FE00"), 0x6A88u);
    CHECK_EQ_U(run_hex("00CB00E000"), 0x6D00u);
    /* In its session at C-MAC: the command with its MAC, the answer the same. A second one keeps the MAC chaining. */
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    store_ins = 0xCAu;
    /* An empty data field: store() copies from a non-null pointer (memcpy with NULL is undefined even for 0 octets). */
    sw = store(0x00u, 0xE0u, (const uint8_t *)"", 0u, true, true);
    if ((sw & 0xFF00u) == 0x6100u) {
        char text[16];

        snprintf(text, sizeof(text), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(text);
    }
    CHECK_EQ_U(sw, 0x9000u);
    CHECK(data_is("E012" "C00401318810" "C00402318810" "C00403318810"));
    sw = store(0x00u, 0xFEu, (const uint8_t *)"", 0u, true, true);
    store_ins = 0xE2u;
    CHECK_EQ_U(sw, 0x6A88u);
    /* On a logical channel with an ISO class, as an IPA reaches it. */
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040010" ECASD_AID_HEX "00") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(get_data("01", 0x00u, 0xE0u), 0x9000u);
    CHECK(data_is(KEYS));
    CHECK_EQ_U(get_data("81", 0x00u, 0x66u), 0x9000u);
    CHECK(out_len == recognition_len + 2u && memcmp(out, recognition, recognition_len) == 0);
    CHECK_EQ_U(run_hex("0070800100"), 0x9000u);
    /* No profile enabled, then no file system at all: the record is the platform's (core/src/card.c, isd_a_only). */
    CHECK(test_disable_profile());
    CHECK_EQ_U(run_hex("00A4040010" ECASD_AID_HEX "00") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(get_data("80", 0x00u, 0xE0u), 0x9000u);
    CHECK(data_is("E012" "C00401318810" "C00402318810" "C00403318810"));
    {
        urdos_fs *files = card.fs;

        card.fs = NULL;
        CHECK_EQ_U(run_hex("00A4040010" ECASD_AID_HEX "00") & 0xFF00u, 0x6100u);
        CHECK_EQ_U(get_data("00", 0x00u, 0xE0u), 0x9000u);
        CHECK(data_is(KEYS));
        CHECK_EQ_U(get_data("80", 0x00u, 0x66u), 0x9000u);
        CHECK(out_len == recognition_len + 2u && memcmp(out, recognition, recognition_len) == 0);
        card.fs = files;
    }
    printf("ecasd: GET DATA with the EUM key set, outside and inside its session, ISO and GlobalPlatform classes, 'E0' and '66'\n");
}

/* An eUICC with no enabled profile, then with no file system at all (the platform's transaction alone); PUT KEY is not the ECASD's. */
static void test_ecasd_no_profile(void)
{
    static uint8_t s[1100];
    static uint8_t cert[900];
    uint8_t put[1u + 3u * 23u];
    urdos_sd_keyset set;
    uint8_t index = 0u;
    size_t n;
    size_t len;
    unsigned sw;
    unsigned k;

    if (!identity_card(TEST_ON_SLICE_PAGE, true, true)) {
        return;
    }
    CHECK(test_disable_profile());
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    len = euicc_cert(1u, K_EUICC1_NEW, K_EUM1, TEST_EID, cert);
    n = sk_dgi(s, 0u, 0x8F01u, K_EUICC1_NEW);
    n = dgi(s, n, 0x0F11u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x9000u);
    CHECK(key_is(1u, K_EUICC1_NEW) && item_is(URDOS_PLATFORM_CERT_EUICC_NIST, cert, len));
    CHECK(generated_and_certified());
    /* The EUM key set is fixed as made: PUT KEY of a new set '32' in the ECASD's session is refused, nothing made. */
    put[0] = 0x32u;
    for (k = 0u; k < 3u; k++) {
        put[1u + 23u * k] = 0x88u;
        put[2u + 23u * k] = 0x11u;
        put[3u + 23u * k] = 0x10u;
        memset(&put[4u + 23u * k], 0x66, 16u);
        put[20u + 23u * k] = 0x03u;
        memset(&put[21u + 23u * k], 0x00, 3u);
    }
    store_ins = 0xD8u;
    sw = store(0x00u, 0x81u, put, sizeof(put), true, false);
    store_ins = 0xE2u;
    CHECK(sw != 0x9000u && (sw & 0xFF00u) != 0x6100u);
    CHECK(urdos_ecasd_find(&card.platform->fs, &index));
    CHECK(!urdos_sd_keyset_read(&card.platform->fs, index, 0x32u, &set));
    CHECK(urdos_sd_keyset_read(&card.platform->fs, index, KVN, &set) && memcmp(set.keys[0].data, &ecasd_keys[3], 16u) == 0);
    /* Kept across a restart. */
    CHECK(power_cycle());
    CHECK(key_is(1u, K_EUICC1_NEW) && item_is(URDOS_PLATFORM_CERT_EUICC_NIST, cert, len));
    /*
     * A card with no file system at all (no default one either): nothing but the platform's transaction is there, which
     * core/src/card.c begins for the ECASD's renewal as for the ISD-R's commands (isd_a_only).
     */
    {
        urdos_fs *files = card.fs;

        card.fs = NULL;
        CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
        len = euicc_cert(1u, K_EUICC1, K_EUM1, TEST_EID, cert);
        n = sk_dgi(s, 0u, 0x8F01u, K_EUICC1);
        n = dgi(s, n, 0x0F11u, cert, len);
        CHECK_EQ_U(sequence(s, n), 0x9000u);
        card.fs = files;
        CHECK(key_is(1u, K_EUICC1) && item_is(URDOS_PLATFORM_CERT_EUICC_NIST, cert, len));
    }
    printf("ecasd: a renewal and KEY_GENERATE with no profile enabled; PUT KEY in the ECASD's session refused (%04X)\n", sw);
}

/* ---- register page UX-93: the identity born on the card ---- */

#define LCS_SELECTABLE 0x07u
#define DGI_REQUEST 0x0F41u

/*
 * A card in its personalisation state: the tests' CI keys (with CI_INFO), both EUM certificates and the EID, no eUICC
 * certificate and no SK.EUICC on either curve, then the ECASD with its EUM key set, which is made SELECTABLE so.
 */
static bool perso_card(test_backing backing)
{
    bool ok;

    if (!identity_card(backing, true, false)) {
        return false;
    }
    work_begins();
    ok = urdos_platform_put(card.platform, URDOS_PLATFORM_CERT_EUICC_NIST, NULL, 0u) == URDOS_PLATFORM_OK &&
         urdos_platform_put(card.platform, URDOS_PLATFORM_CERT_EUICC_BRP, NULL, 0u) == URDOS_PLATFORM_OK &&
         urdos_platform_key_remove(card.platform, 1u) == URDOS_PLATFORM_OK && urdos_platform_key_remove(card.platform, 2u) == URDOS_PLATFORM_OK &&
         !urdos_ecasd_holds_key(card.platform) && urdos_ecasd_make(card.platform, ecasd_keys, sizeof(ecasd_keys));
    work_ends();
    CHECK(ok);
    return ok;
}

/* The ECASD's life cycle state on the card, 0 when it has no record. */
static uint8_t ecasd_state(void)
{
    urdos_sd sd;
    uint8_t index = 0u;

    return (urdos_ecasd_find(&card.platform->fs, &index) && urdos_sd_read(&card.platform->fs, index, &sd)) ? sd.life_cycle : 0u;
}

/* REQUEST of `curve` (or of the octets given) in the open session, Le '00', '61 XX' fetched; the status word, the answer in `got`. */
static unsigned request_raw(const uint8_t *value, size_t value_len, uint8_t *got, size_t *got_len)
{
    uint8_t s[16];
    size_t n = dgi(s, 0u, DGI_REQUEST, value, value_len);
    unsigned sw = store(P1_LAST | P1_CASE4, 0u, s, n, true, true);
    char text[16];

    *got_len = 0u;
    if ((sw & 0xFF00u) == 0x6100u) {
        snprintf(text, sizeof(text), "00C00000%02X", sw & 0xFFu);
        sw = run_hex(text);
    }
    if (sw == 0x9000u && out_len >= 2u) {
        memcpy(got, out, out_len - 2u);
        *got_len = out_len - 2u;
    }
    return sw;
}

static unsigned request_of(uint8_t curve, uint8_t *got, size_t *got_len)
{
    return request_raw(&curve, 1u, got, got_len);
}

/* What a request holds, as read here: the CertificationRequestInfo whole, the point, the EID's digits, the signature's BIT STRING whole. */
typedef struct {
    const uint8_t *info;
    size_t info_len;
    uint8_t curve;
    uint8_t point[URDOS_RSP_PUBLIC_LEN];
    char eid[33];
    const uint8_t *signature;
    size_t signature_len;
} request_parts;

/* The next DER item of `tag` (its first octet; every tag here is one octet) in [*at, len), or false. */
static bool take(const uint8_t *d, size_t len, size_t *at, uint8_t tag, urdos_der_item *item)
{
    return urdos_der_in_next(d, len, at, item) == URDOS_DER_IN_ITEM && item->whole[0] == tag;
}

/* RFC 2986 clauses 4.1 and 4.2 read member by member, each value the card is to write held: true when all hold. */
static bool request_read(const uint8_t *csr, size_t len, request_parts *r)
{
    static const uint8_t EC_KEY[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x02u, 0x01u };
    urdos_der_item whole;
    urdos_der_item info;
    urdos_der_item item;
    urdos_der_item inner;
    urdos_der_item sub;
    size_t at = 0u;
    size_t in = 0u;
    size_t k = 0u;
    size_t m = 0u;

    memset(r, 0, sizeof(*r));
    if (!take(csr, len, &at, 0x30u, &whole) || at != len || !take(whole.value, whole.length, &in, 0x30u, &info)) {
        return false;
    }
    r->info = info.whole;
    r->info_len = info.whole_length;
    /* signatureAlgorithm: ecdsa-with-SHA256, its parameters absent (RFC 5758 clause 3.2). */
    if (!take(whole.value, whole.length, &in, 0x30u, &item) || item.length != 10u || memcmp(item.value, "\x06\x08\x2A\x86\x48\xCE\x3D\x04\x03\x02", 10u) != 0) {
        return false;
    }
    if (!take(whole.value, whole.length, &in, 0x03u, &item) || in != whole.length) {
        return false;
    }
    r->signature = item.whole;
    r->signature_len = item.whole_length;
    /* version 0 */
    if (!take(info.value, info.length, &k, 0x02u, &item) || item.length != 1u || item.value[0] != 0u) {
        return false;
    }
    /* subject: SEQUENCE { SET { SEQUENCE { serialNumber, PrintableString of 32 digits } } }, nothing else */
    if (!take(info.value, info.length, &k, 0x30u, &item)) {
        return false;
    }
    m = 0u;
    if (!take(item.value, item.length, &m, 0x31u, &inner) || m != item.length) {
        return false;
    }
    m = 0u;
    if (!take(inner.value, inner.length, &m, 0x30u, &sub) || m != inner.length) {
        return false;
    }
    m = 0u;
    if (!take(sub.value, sub.length, &m, 0x06u, &item) || item.length != 3u || memcmp(item.value, "\x55\x04\x05", 3u) != 0 ||
        !take(sub.value, sub.length, &m, 0x13u, &item) || item.length != 32u || m != sub.length) {
        return false;
    }
    memcpy(r->eid, item.value, 32u);
    /* subjectPKInfo: id-ecPublicKey with the curve's OID, the point uncompressed */
    if (!take(info.value, info.length, &k, 0x30u, &item)) {
        return false;
    }
    m = 0u;
    if (!take(item.value, item.length, &m, 0x30u, &inner) || !take(item.value, item.length, &m, 0x03u, &sub) || m != item.length ||
        sub.length != 1u + URDOS_RSP_PUBLIC_LEN || sub.value[0] != 0u || sub.value[1] != 0x04u) {
        return false;
    }
    memcpy(r->point, &sub.value[1], URDOS_RSP_PUBLIC_LEN);
    m = 0u;
    if (!take(inner.value, inner.length, &m, 0x06u, &sub) || sub.length != sizeof(EC_KEY) || memcmp(sub.value, EC_KEY, sizeof(EC_KEY)) != 0 ||
        !take(inner.value, inner.length, &m, 0x06u, &sub) || m != inner.length) {
        return false;
    }
    if (sub.length == sizeof(OID_P256) && memcmp(sub.value, OID_P256, sizeof(OID_P256)) == 0) {
        r->curve = 1u;
    } else if (sub.length == sizeof(OID_BRP) && memcmp(sub.value, OID_BRP, sizeof(OID_BRP)) == 0) {
        r->curve = 2u;
    } else {
        return false;
    }
    /* attributes [0], empty, and nothing after it */
    if (!take(info.value, info.length, &k, 0xA0u, &item) || item.length != 0u || k != info.length) {
        return false;
    }
    return true;
}

/* Whether the request is signed with the key of its own point (the card's verifier: tests/test_card_identity.py holds it to OpenSSL's). */
static bool request_signed(const request_parts *r)
{
    urdos_rsp_public_key key;

    key.curve = r->curve;
    memcpy(key.point, r->point, sizeof(key.point));
    return urdos_rsp_der_signature_verify(&key, r->info, r->info_len, r->signature, r->signature_len) == URDOS_RSP_OK;
}

/* The public key of the curve's pending key (0x10 | curve), or false when there is none. */
static bool pending_point(uint8_t curve, uint8_t point[URDOS_RSP_PUBLIC_LEN])
{
    uint8_t d[URDOS_RSP_PRIVATE_LEN];
    bool ok = urdos_platform_key_get(card.platform, (uint8_t)(0x10u | curve), d) &&
              urdos_rsp_ecka((urdos_rsp_curve)curve, d, NULL, 0u, test_blind, NULL, point, NULL);

    memset(d, 0, sizeof(d));
    return ok;
}

/* The eUICC certificate over `point` on `curve` under the tests' EUM of that curve, with `eid` (NULL: TEST_EID). */
static size_t cert_over(uint8_t curve, const uint8_t point[URDOS_RSP_PUBLIC_LEN], const char *eid, uint8_t *dst)
{
    uint8_t eum = (curve == 1u) ? K_EUM1 : K_EUM2;
    spec made = { curve, 0x77u, curve, eum, "Test eUICC", "Test EUM", (eid != NULL) ? eid : TEST_EID, 0x77u, eum, false, false, 3u, point };

    return certificate(&made, dst);
}

/* The flow whole: the requests on both curves, their resumption, one curve certified, the state after. */
static void test_ecasd_request_flow(void)
{
    static uint8_t csr[300];
    static uint8_t again[300];
    static uint8_t cert[900];
    static uint8_t s[1100];
    request_parts r;
    request_parts r2;
    uint8_t point[URDOS_RSP_PUBLIC_LEN];
    uint8_t nist[URDOS_RSP_PUBLIC_LEN];
    uint8_t d[URDOS_RSP_PRIVATE_LEN];
    uint8_t got[URDOS_RSP_PRIVATE_LEN];
    size_t len = 0u;
    size_t len2 = 0u;
    size_t n;

    if (!perso_card(TEST_ON_SLICE_PAGE)) {
        return;
    }
    CHECK_EQ_U(ecasd_state(), LCS_SELECTABLE);
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    /* brainpoolP256r1: a pair made, its request. */
    CHECK_EQ_U(request_of(2u, csr, &len), 0x9000u);
    CHECK(len > 200u && len <= URDOS_RESPONSE_MAX);
    CHECK(request_read(csr, len, &r));
    CHECK_EQ_U(r.curve, 2u);
    CHECK(memcmp(r.eid, TEST_EID, 32u) == 0);
    CHECK(request_signed(&r));
    CHECK(pending_point(2u, point) && memcmp(point, r.point, sizeof(point)) == 0);
    CHECK(!urdos_platform_key_get(card.platform, 2u, got));
    /* The private key is nowhere in the answer. */
    CHECK(urdos_platform_key_get(card.platform, 0x12u, d));
    {
        size_t at;
        bool seen = false;

        for (at = 0u; at + sizeof(d) <= len; at++) {
            seen = seen || memcmp(&csr[at], d, sizeof(d)) == 0;
        }
        CHECK(!seen);
    }
    /* Asked again: the same key, nothing new made (a request lost on its way is asked for again). */
    CHECK_EQ_U(request_of(2u, again, &len2), 0x9000u);
    CHECK(request_read(again, len2, &r2) && request_signed(&r2) && memcmp(r2.point, r.point, sizeof(r.point)) == 0);
    CHECK(pending_point(2u, point) && memcmp(point, r.point, sizeof(point)) == 0);
    /* NIST P-256 beside it: a pair of its own. */
    CHECK_EQ_U(request_of(1u, again, &len2), 0x9000u);
    CHECK(request_read(again, len2, &r2) && r2.curve == 1u && request_signed(&r2) && memcmp(r2.eid, TEST_EID, 32u) == 0);
    memcpy(nist, r2.point, sizeof(nist));
    CHECK(pending_point(1u, point) && memcmp(point, nist, sizeof(point)) == 0);
    CHECK(pending_point(2u, point) && memcmp(point, r.point, sizeof(point)) == 0);
    /* Over a power cycle the pending keys stay: a request after it is over the same key. */
    CHECK(power_cycle());
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    CHECK_EQ_U(request_of(2u, again, &len2), 0x9000u);
    CHECK(request_read(again, len2, &r2) && memcmp(r2.point, r.point, sizeof(r.point)) == 0);
    /* The certificate of the brainpool request back: SK.EUICC is the pending key, the ECASD PERSONALIZED, nothing pending. */
    CHECK(urdos_platform_key_get(card.platform, 0x12u, d));
    len2 = cert_over(2u, r.point, NULL, cert);
    n = dgi(s, 0u, 0x0F12u, cert, len2);
    CHECK(len2 != 0u);
    CHECK_EQ_U(sequence(s, n), 0x9000u);
    CHECK(urdos_platform_key_get(card.platform, 2u, got) && memcmp(got, d, sizeof(d)) == 0);
    CHECK(item_is(URDOS_PLATFORM_CERT_EUICC_BRP, cert, len2));
    CHECK(!urdos_platform_key_get(card.platform, 0x12u, got) && !urdos_platform_key_get(card.platform, 0x11u, got));
    CHECK(!urdos_platform_key_get(card.platform, 1u, got));
    CHECK_EQ_U(ecasd_state(), URDOS_SD_PERSONALIZED);
    memset(d, 0, sizeof(d));
    memset(got, 0, sizeof(got));
    /* Once PERSONALIZED: no request on either curve, over a power cycle too; the renewal's KEY_GENERATE is the way on. */
    CHECK_EQ_U(request_of(1u, again, &len2), 0x6985u);
    CHECK_EQ_U(request_of(2u, again, &len2), 0x6985u);
    CHECK(power_cycle());
    CHECK_EQ_U(ecasd_state(), URDOS_SD_PERSONALIZED);
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    CHECK_EQ_U(request_of(1u, again, &len2), 0x6985u);
    CHECK(generated_and_certified());
    CHECK_EQ_U(ecasd_state(), URDOS_SD_PERSONALIZED);
    printf("ecasd: a key pair made on the card per curve and its PKCS#10 request (%u octets), asked again over the same key, "
           "certified, then PERSONALIZED and no request more\n", (unsigned)len);
}

/* Every refusal of the request and of its certificate; the identity, the pending keys and the state stay as they were. */
static void test_ecasd_request_refusals(void)
{
    static uint8_t csr[300];
    static uint8_t cert[900];
    static uint8_t s[1100];
    request_parts r;
    uint8_t before[URDOS_SHA256_LEN];
    uint8_t after[URDOS_SHA256_LEN];
    uint8_t two[2] = { 1u, 1u };
    uint8_t got[URDOS_PLATFORM_KEY_LEN];
    uint8_t bad;
    uint8_t curve = 2u;
    size_t len = 0u;
    size_t n;

    /* The operational state: a card made with its keys. */
    if (!identity_card(TEST_ON_SLICE_PAGE, true, true)) {
        return;
    }
    CHECK_EQ_U(ecasd_state(), URDOS_SD_PERSONALIZED);
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    identity_hash(before);
    CHECK_EQ_U(request_of(1u, csr, &len), 0x6985u);
    CHECK_EQ_U(request_of(2u, csr, &len), 0x6985u);
    identity_hash(after);
    CHECK(memcmp(before, after, sizeof(before)) == 0);

    if (!perso_card(TEST_ON_SLICE_PAGE)) {
        return;
    }
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    identity_hash(before);
    /* The DGI's value: one octet, curve 1 or 2. */
    bad = 0u;
    CHECK_EQ_U(request_raw(&bad, 1u, csr, &len), 0x6A80u);
    bad = 3u;
    CHECK_EQ_U(request_raw(&bad, 1u, csr, &len), 0x6A80u);
    CHECK_EQ_U(request_raw(two, 2u, csr, &len), 0x6A80u);
    CHECK_EQ_U(request_raw(two, 0u, csr, &len), 0x6A80u);
    /* Alone in its sequence. */
    n = dgi(s, 0u, DGI_REQUEST, &curve, 1u);
    n = dgi(s, n, 0x0F31u, two, 1u);
    CHECK_EQ_U(store(P1_LAST | P1_CASE4, 0u, s, n, true, true), 0x6A80u);
    /* As an ISO case 3 command (P1 '88'): the request is response data, so '6A86' and no pair made (clause 11.11.3.1). */
    n = dgi(s, 0u, DGI_REQUEST, &curve, 1u);
    CHECK_EQ_U(store(P1_LAST, 0u, s, n, true, true), 0x6A86u);
    CHECK(!urdos_platform_key_get(card.platform, 0x12u, got));
    /* No other pair made, none brought in, while the ECASD is SELECTABLE. */
    n = dgi(s, 0u, 0x0F40u, &curve, 1u);
    CHECK_EQ_U(store(P1_LAST, 0u, s, n, true, true), 0x6985u);
    n = sk_dgi(s, 0u, 0x8F01u, K_EUICC1);
    len = euicc_cert(1u, K_EUICC1, K_EUM1, TEST_EID, cert);
    n = dgi(s, n, 0x0F11u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x6985u);
    n = sk_dgi(s, 0u, 0x8F02u, K_EUICC2);
    len = euicc_cert(2u, K_EUICC2, K_EUM2, TEST_EID, cert);
    n = dgi(s, n, 0x0F12u, cert, len);
    CHECK_EQ_U(sequence(s, n), 0x6985u);
    /* A certificate with no request before it: no pending key, so no key of the card is the certificate's. */
    CHECK_EQ_U(sequence(s + 0u, dgi(s, 0u, 0x0F12u, cert, len)), 0x6A80u);
    identity_hash(after);
    CHECK(memcmp(before, after, sizeof(before)) == 0);
    CHECK_EQ_U(ecasd_state(), LCS_SELECTABLE);

    /* With a request made: a certificate that does not match it, and one of another EID, refused; the pending key kept. */
    CHECK_EQ_U(request_of(2u, csr, &len), 0x9000u);
    CHECK(request_read(csr, len, &r));
    identity_hash(before);
    len = euicc_cert(2u, K_EUICC2, K_EUM2, TEST_EID, cert);
    CHECK_EQ_U(sequence(s, dgi(s, 0u, 0x0F12u, cert, len)), 0x6A80u);
    len = cert_over(2u, r.point, "89049032858200000100000000000155", cert);
    CHECK(len != 0u);
    CHECK_EQ_U(sequence(s, dgi(s, 0u, 0x0F12u, cert, len)), 0x6A80u);
    /* Over the request's key, signed by a key that is no EUM's of the card. */
    {
        spec stranger = { 2u, 0x77u, 2u, K_STRANGER, "Test eUICC", "Test EUM", TEST_EID, 0x77u, K_EUM2, false, false, 3u, r.point };

        len = certificate(&stranger, cert);
        CHECK(len != 0u);
        CHECK_EQ_U(sequence(s, dgi(s, 0u, 0x0F12u, cert, len)), 0x6A80u);
    }
    /* A sequence that certifies no pending key leaves no curve whole: refused, the state stays. */
    len = cert_over(1u, r.point, NULL, cert);
    CHECK_EQ_U(sequence(s, dgi(s, 0u, 0x0F11u, cert, len)), 0x6A80u);
    identity_hash(after);
    CHECK(memcmp(before, after, sizeof(before)) == 0);
    CHECK_EQ_U(ecasd_state(), LCS_SELECTABLE);
    /* Without a session: STORE DATA is no command of the ECASD then (as test_ecasd_refusals has it), nothing staged. */
    CHECK_EQ_U(run_hex("00A4040010" ECASD_AID_HEX "00") & 0xFF00u, 0x6100u);
    {
        uint8_t plain[8];
        size_t k = dgi(plain, 0u, DGI_REQUEST, &curve, 1u);

        CHECK_EQ_U(store(P1_LAST, 0u, plain, k, false, true), 0x6D00u);
    }
    identity_hash(after);
    CHECK(memcmp(before, after, sizeof(before)) == 0);

    /* A card without an EID makes no request. */
    if (!perso_card(TEST_ON_SLICE_PAGE)) {
        return;
    }
    work_begins();
    CHECK(urdos_platform_put(card.platform, URDOS_PLATFORM_EID, NULL, 0u) == URDOS_PLATFORM_OK);
    work_ends();
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    identity_hash(before);
    CHECK_EQ_U(request_of(1u, csr, &len), 0x6985u);
    identity_hash(after);
    CHECK(memcmp(before, after, sizeof(before)) == 0);
    /* An EID that is not 32 digits, in a low and in a high nibble: the same. */
    {
        uint8_t eid[16];
        unsigned k;

        for (k = 0u; k < 2u; k++) {
            memset(eid, 0x89, sizeof(eid));
            eid[15] = (k == 0u) ? 0x9Au : 0xA9u;
            work_begins();
            CHECK(urdos_platform_put(card.platform, URDOS_PLATFORM_EID, eid, sizeof(eid)) == URDOS_PLATFORM_OK);
            work_ends();
            CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
            CHECK_EQ_U(request_of(1u, csr, &len), 0x6985u);
        }
    }
    /* An EID of another length: the same. */
    work_begins();
    CHECK(urdos_platform_put(card.platform, URDOS_PLATFORM_EID, (const uint8_t *)"\x89\x04\x90\x32", 4u) == URDOS_PLATFORM_OK);
    work_ends();
    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
    CHECK_EQ_U(request_of(1u, csr, &len), 0x6985u);
    identity_hash(after);
    CHECK(memcmp(before, after, sizeof(before)) == 0);
    printf("ecasd: the request refused once PERSONALIZED, for its value, beside another DGI, as a case 3 command, without its session and EID; "
           "KEY_GENERATE and SK DGIs refused in personalisation; a certificate of another key, EID or issuer refused\n");
}

/*
 * A cut at each flash operation of the request (what 0) and of its certificate's sequence (what 1), three ways, on
 * `backing`: after each, the card is as before or as made, and goes on to the end.
 */
static void cut_request(test_backing backing, unsigned what)
{
    static const cut_style styles[] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    static uint8_t image[FLASH_MODEL_BYTES];
    static uint8_t csr[300];
    static uint8_t cert[900];
    static uint8_t s[1100];
    static uint8_t other[1100];
    request_parts r;
    uint8_t point[URDOS_RSP_PUBLIC_LEN];
    uint8_t d[URDOS_RSP_PRIVATE_LEN];
    uint8_t got[URDOS_RSP_PRIVATE_LEN];
    unsigned long total = 0u;
    unsigned long cut;
    unsigned olds = 0u;
    unsigned news = 0u;
    size_t len = 0u;
    size_t n = 0u;

    if (!perso_card(backing)) {
        return;
    }
    memset(d, 0, sizeof(d));
    if (what == 1u) {
        CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
        CHECK_EQ_U(request_of(2u, csr, &len), 0x9000u);
        CHECK(request_read(csr, len, &r));
        CHECK(urdos_platform_key_get(card.platform, 0x12u, d));
        len = cert_over(2u, r.point, NULL, cert);
        n = dgi(s, 0u, 0x0F12u, cert, len);
        CHECK(len != 0u);
    }
    urdos_card_power_off(&card);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    for (cut = 0u; cut == 0u || cut <= 3u * total; cut++) {
        unsigned sw;
        bool pending;
        bool held;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || ecasd_open(KVN, 0x01u) != 0x9000u) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0u;
        if (cut != 0u) {
            card_flash.cut_at = (cut - 1u) % total + 1u;
            card_flash.style = styles[(cut - 1u) / total];
            card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        }
        sw = (what == 0u) ? request_of(2u, csr, &len) : sequence(s, n);
        if (cut == 0u) {
            CHECK_EQ_U(sw, 0x9000u);
            total = card_flash.ops;
            CHECK(total >= 1u);
            if (total == 0u) {
                break;
            }
            continue;
        }
        card_flash.cut_at = 0u;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        pending = urdos_platform_key_get(card.platform, 0x12u, got);
        held = urdos_platform_key_get(card.platform, 2u, got);
        if (what == 0u) {
            /* Before: nothing pending; made: the pending key. Never SK.EUICC, never PERSONALIZED. */
            CHECK(!held && ecasd_state() == LCS_SELECTABLE);
            if (pending) {
                news++;
                CHECK(pending_point(2u, point));
            } else {
                olds++;
            }
            /* The request goes through after the cut, over the key a cut left pending when there is one. */
            if ((cut % 3u) == 1u) {
                CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
                CHECK_EQ_U(request_of(2u, csr, &len), 0x9000u);
                CHECK(request_read(csr, len, &r) && request_signed(&r));
                CHECK(!pending || memcmp(point, r.point, sizeof(point)) == 0);
                len = cert_over(2u, r.point, NULL, cert);
                CHECK_EQ_U(sequence(s, dgi(s, 0u, 0x0F12u, cert, len)), 0x9000u);
                CHECK_EQ_U(ecasd_state(), URDOS_SD_PERSONALIZED);
            }
        } else {
            bool before = pending && !held && ecasd_state() == LCS_SELECTABLE && !urdos_platform_get(card.platform, URDOS_PLATFORM_CERT_EUICC_BRP, other, sizeof(other), &len);
            bool made = !pending && held && ecasd_state() == URDOS_SD_PERSONALIZED && item_is(URDOS_PLATFORM_CERT_EUICC_BRP, cert, cert_over(2u, r.point, NULL, cert));

            if (before) {
                CHECK(urdos_platform_key_get(card.platform, 0x12u, got) && memcmp(got, d, sizeof(d)) == 0);
                olds++;
                if ((cut % 3u) == 1u) {
                    CHECK_EQ_U(ecasd_open(KVN, 0x01u), 0x9000u);
                    n = dgi(s, 0u, 0x0F12u, cert, cert_over(2u, r.point, NULL, cert));
                    CHECK_EQ_U(sequence(s, n), 0x9000u);
                    CHECK_EQ_U(ecasd_state(), URDOS_SD_PERSONALIZED);
                }
                n = dgi(s, 0u, 0x0F12u, cert, cert_over(2u, r.point, NULL, cert));
            } else if (made) {
                CHECK(urdos_platform_key_get(card.platform, 2u, got) && memcmp(got, d, sizeof(d)) == 0);
                news++;
            } else {
                CHECK(false);
                printf("  ecasd cut %lu of the certificate's sequence on %s: neither personalising as before nor PERSONALIZED as made\n", cut,
                       test_backing_name(backing));
            }
        }
    }
    memset(d, 0, sizeof(d));
    memset(got, 0, sizeof(got));
    CHECK(olds > 0u && news > 0u);
    printf("ecasd: the %s cut at each of its %lu flash operations three ways on %s: %u as before, %u as made\n",
           (what == 0u) ? "request" : "certificate's sequence", total, test_backing_name(backing), olds, news);
}

static void test_ecasd_request_cuts(void)
{
    unsigned what;

    for (what = 0u; what < 2u; what++) {
        cut_request(TEST_ON_SLICE_PAGE, what);
        cut_request(TEST_ON_SLICE_SECTOR, what);
    }
}

void test_ecasd(void)
{
    test_ecasd_table();
    test_ecasd_record();
    test_ecasd_get_data();
    test_ecasd_refusals();
    test_ecasd_renewals();
    test_ecasd_pair();
    test_ecasd_no_profile();
    test_ecasd_old_card();
    test_ecasd_cuts();
    test_ecasd_request_flow();
    test_ecasd_request_refusals();
    test_ecasd_request_cuts();
}
