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
 * UrdOS: the signatures of secure content management (core/src/dap.h). One verifier for every key a
 * domain can hold for a mechanism of GPCS v2.4 Annex C (Table C-1, page 252: "a Security Domain shall
 * process signatures in accordance with the Key Type and Key Length of the key loaded for a particular
 * content management operation"): AES, ECC and RSA, and triple DES of 16 octets (register page UX-38).
 * Single DES and SM2 / SM4 (X5) are no key type the card takes (urdos/sd.h's Table 11-16), so no record
 * holds one. The ECDSA is rsp_pki's, the RSA crypto_rsa's: nothing is computed twice in the tree.
 */
#include <string.h>

#include "dap.h"
#include "urdos/crypto.h"
#include "urdos/mask.h"
#include "urdos/rsp_pki.h"
#include "urdos/tdea.h"
#include "urdos/wipe.h"

#define AES_TYPE 0x88u
/* DES, Table 11-16 '80', as triple DES of keying option 2 (GPCS v2.4 clause B.1). */
#define DES_TYPE 0x80u
/* Table B-2: the curves the card computes ECDSA on (rsp_pki's two built curves). */
#define CURVE_P256 0x00u
#define CURVE_BRAINPOOL_P256R1 0x03u
#define RSA_SCHEME_1_MODULUS 128u

static const urdos_sd_component *component_of(const urdos_sd_record *r, uint8_t type)
{
    uint8_t i;

    for (i = 0u; i < r->count && i < URDOS_SD_COMPONENTS_MAX; i++) {
        if (r->c[i].type == type) {
            return &r->c[i];
        }
    }
    return NULL;
}

/* A component's value, NULL when it would run past the record's values. */
static const uint8_t *value_of(const urdos_sd_record *r, const urdos_sd_component *c)
{
    if (c == NULL || c->at > r->values_len || c->len > r->values_len - c->at) {
        return NULL;
    }
    return &r->values[c->at];
}

bool urdos_lfdbh_length(size_t len)
{
    /* Table C-3's SHA-256, SHA-384 and SHA-512; SHA-1 is DEPRECATED and SM3 regional (X5). */
    return len == URDOS_SHA256_LEN || len == URDOS_SHA384_LEN || len == URDOS_SHA512_LEN;
}

bool urdos_gp_hash_meets(const urdos_sd_record *key, size_t lfdbh_len)
{
    const urdos_sd_component *aes = component_of(key, AES_TYPE);

    if (lfdbh_len == 0u) {
        return true;
    }
    /*
     * Table C-3 (page 254), the symmetric column: AES-128 takes SHA-256, SHA-384 or SHA-512; AES-192 SHA-384 or SHA-512;
     * AES-256 SHA-512 alone. The asymmetric column: SHA-256 (ECDSA of 256 bits, Table B-3; RSA scheme 2 up to 2048 bits)
     * takes SHA-256 and up; SHA-1 (RSA scheme 1, DEPRECATED) any, of which the card computes the three above.
     */
    if (aes != NULL) {
        return (aes->len == 16u) ? lfdbh_len >= URDOS_SHA256_LEN : (aes->len == 24u) ? lfdbh_len >= URDOS_SHA384_LEN : lfdbh_len >= URDOS_SHA512_LEN;
    }
    /* The row "Triple DES (16-byte key)" takes SHA-1 (DEPRECATED, not computed here) or SHA-256 and up. */
    return urdos_lfdbh_length(lfdbh_len);
}

static urdos_gp_sig aes_verify(const urdos_sd_record *key, const urdos_sd_component *c, const uint8_t *msg, size_t msg_len,
                               const uint8_t *signature, size_t signature_len)
{
    uint8_t mac[URDOS_GP_AES_SIGNATURE];
    const uint8_t *k = value_of(key, c);
    urdos_gp_sig v;

    if (k == NULL || (c->len != 16u && c->len != 24u && c->len != 32u)) {
        return URDOS_GP_SIG_NO_KEY;
    }
    /* B.2.2: CMAC of NIST SP 800-38B, 16 octets. */
    if (signature_len != URDOS_GP_AES_SIGNATURE) {
        return URDOS_GP_SIG_BAD;
    }
    /* A424: the DAP key is long-term, masked under the command's masks (urdos/mask.h). */
    if (!urdos_mask_aes_cmac(k, c->len, msg, msg_len, mac, sizeof(mac))) {
        return URDOS_GP_SIG_NOT_CHECKED;
    }
    v = urdos_same_octets(mac, signature, sizeof(mac)) ? URDOS_GP_SIG_OK : URDOS_GP_SIG_BAD;
    urdos_wipe(mac, sizeof(mac));
    return v;
}

/*
 * A54: GPCS v2.4 section C.3 (page 255), "(DEPRECATED) If the signing key is a DES key, the Load File Data
 * Block Signature is generated according to section B.1.2.2. Prior to signing, padding of the data (LFDBH) is
 * performed as defined in section B.1.3": the Retail MAC (ISO/IEC 9797-1 MAC algorithm 3, single DES under the
 * first key then the last block by triple DES) with the padding of section B.1.3, over the hash; the key of 16
 * octets of keying option 2 (B.1), its two halves different (NIST SP 800-67 Rev. 2 clause 3.1); 8 octets.
 */
static urdos_gp_sig des_verify(const urdos_sd_record *key, const urdos_sd_component *c, const uint8_t *msg, size_t msg_len,
                               const uint8_t *signature, size_t signature_len)
{
    uint8_t mac[URDOS_TDEA_BLOCK];
    const uint8_t *k = value_of(key, c);
    urdos_gp_sig v;

    if (k == NULL || c->len != URDOS_TDEA_KEY2 || !urdos_tdea_bundle_valid(k, c->len)) {
        return URDOS_GP_SIG_NO_KEY;
    }
    if (signature_len != URDOS_TDEA_BLOCK) {
        return URDOS_GP_SIG_BAD;
    }
    if (!urdos_des_retail_mac(k, c->len, msg, msg_len, mac)) {
        return URDOS_GP_SIG_NOT_CHECKED;
    }
    v = urdos_same_octets(mac, signature, sizeof(mac)) ? URDOS_GP_SIG_OK : URDOS_GP_SIG_BAD;
    urdos_wipe(mac, sizeof(mac));
    return v;
}

static urdos_gp_sig ecc_verify(const urdos_sd_record *key, const uint8_t *msg, size_t msg_len, const uint8_t *signature, size_t signature_len)
{
    const urdos_sd_component *q = component_of(key, URDOS_KEY_ECC_PUBLIC);
    const urdos_sd_component *f0 = component_of(key, URDOS_KEY_ECC_REFERENCE);
    const uint8_t *point = value_of(key, q);
    const uint8_t *ref = value_of(key, f0);
    urdos_rsp_public_key pk;
    urdos_rsp_verdict v;

    if (point == NULL || ref == NULL || f0->len != 1u || q->len != URDOS_RSP_PUBLIC_LEN) {
        return URDOS_GP_SIG_NO_KEY;
    }
    memset(&pk, 0, sizeof(pk));
    if (ref[0] == CURVE_P256) {
        pk.curve = (uint8_t)URDOS_RSP_CURVE_P256;
    } else if (ref[0] == CURVE_BRAINPOOL_P256R1) {
        pk.curve = (uint8_t)URDOS_RSP_CURVE_BRAINPOOL_P256R1;
    } else {
        /* brainpoolP256t1 ('04') is kept with its lengths alone (urdos/sd.h): no arithmetic to verify on. */
        return URDOS_GP_SIG_NO_KEY;
    }
    memcpy(pk.point, point, URDOS_RSP_PUBLIC_LEN);
    /* B.4.3: "the concatenation of the byte string representation of r and s", twice the order length. */
    if (signature_len != URDOS_GP_ECC_SIGNATURE) {
        return URDOS_GP_SIG_BAD;
    }
    v = urdos_rsp_signature_verify(&pk, msg, msg_len, NULL, 0u, signature, signature_len);
    return (v == URDOS_RSP_OK) ? URDOS_GP_SIG_OK : (v == URDOS_RSP_NOT_CHECKED) ? URDOS_GP_SIG_NOT_CHECKED : URDOS_GP_SIG_BAD;
}

static urdos_gp_sig rsa_verify(const urdos_sd_record *key, const uint8_t *msg, size_t msg_len, const uint8_t *signature, size_t signature_len)
{
    const urdos_sd_component *n = component_of(key, URDOS_KEY_RSA_N);
    const urdos_sd_component *e = component_of(key, URDOS_KEY_RSA_E);
    const uint8_t *nv = value_of(key, n);
    const uint8_t *ev = value_of(key, e);
    uint8_t digest[URDOS_SHA256_LEN];
    bool scheme_1;
    bool ok;

    if (nv == NULL || ev == NULL) {
        return URDOS_GP_SIG_NO_KEY;
    }
    if (signature_len != n->len) {
        return URDOS_GP_SIG_BAD;
    }
    /* B.3.1.1 for 1024 bits ("The hash function is SHA-1"); B.3.2.1 above it, SHA-256 up to 2048 bits. */
    scheme_1 = n->len == RSA_SCHEME_1_MODULUS;
    if (scheme_1 ? !urdos_sha1(msg, msg_len, digest) : !urdos_sha256(msg, msg_len, digest)) {
        return URDOS_GP_SIG_NOT_CHECKED;
    }
    ok = urdos_rsa_verify(nv, n->len, ev, e->len, scheme_1 ? URDOS_RSA_SCHEME_1 : URDOS_RSA_SCHEME_2, digest,
                          scheme_1 ? URDOS_SHA1_LEN : URDOS_SHA256_LEN, signature, signature_len);
    urdos_wipe(digest, sizeof(digest));
    return ok ? URDOS_GP_SIG_OK : URDOS_GP_SIG_BAD;
}

urdos_gp_sig urdos_gp_verify(const urdos_sd_record *key, const uint8_t *msg, size_t msg_len, size_t lfdbh_len, const uint8_t *signature,
                             size_t signature_len)
{
    if (key == NULL || (msg == NULL && msg_len != 0u) || (signature == NULL && signature_len != 0u)) {
        return URDOS_GP_SIG_BAD;
    }
    if (key->count == 0u || key->count > URDOS_SD_COMPONENTS_MAX) {
        return URDOS_GP_SIG_NO_KEY;
    }
    if (!urdos_gp_hash_meets(key, lfdbh_len)) {
        return URDOS_GP_SIG_WEAK;
    }
    if (key->count == 1u && component_of(key, AES_TYPE) != NULL) {
        return aes_verify(key, component_of(key, AES_TYPE), msg, msg_len, signature, signature_len);
    }
    if (key->count == 1u && component_of(key, DES_TYPE) != NULL) {
        return des_verify(key, component_of(key, DES_TYPE), msg, msg_len, signature, signature_len);
    }
    if (key->count == 2u && component_of(key, URDOS_KEY_ECC_PUBLIC) != NULL) {
        return ecc_verify(key, msg, msg_len, signature, signature_len);
    }
    if (key->count == 2u && component_of(key, URDOS_KEY_RSA_N) != NULL && component_of(key, URDOS_KEY_RSA_E) != NULL) {
        return rsa_verify(key, msg, msg_len, signature, signature_len);
    }
    /* A private key, or anything else: no key that verifies (C.1.2: "a symmetric key or public asymmetric key"). */
    return URDOS_GP_SIG_NO_KEY;
}

urdos_gp_sig urdos_dap_verify(const urdos_fs *fs, uint8_t domain, const uint8_t *lfdbh, size_t lfdbh_len, const uint8_t *signature,
                              size_t signature_len)
{
    urdos_sd_record key;
    urdos_gp_sig v;

    if (fs == NULL || lfdbh == NULL || !urdos_lfdbh_length(lfdbh_len)) {
        return URDOS_GP_SIG_BAD;
    }
    /* C.1.2: "DAP Verification shall fail if the DAP Verification key is not present". */
    if (!urdos_sd_record_for_holder(fs, domain, URDOS_KVN_DAP, URDOS_KID_MECHANISM, &key)) {
        return URDOS_GP_SIG_NO_KEY;
    }
    /* C.3: the signature is over the Load File Data Block Hash, which the asymmetric schemes hash once more. */
    v = urdos_gp_verify(&key, lfdbh, lfdbh_len, lfdbh_len, signature, signature_len);
    urdos_wipe(&key, sizeof(key));
    return v;
}
