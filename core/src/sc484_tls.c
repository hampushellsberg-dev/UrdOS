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
 * UrdOS: TLS 1.1 of IETF RFC 4346 for ETSI TS 102 484 v11.2 clauses 6 and 7.2 (urdos/sc484_tls.h). The record layer
 * of clause 6.2 with the explicit IV of 6.2.3.2 (its procedure (2)(a): a random block before the data, a fixed mask
 * of zero), the PRF of clause 5, the key calculation of 6.3, the handshake of 7.4 for both ends, the master secret
 * of 8.1, the PSK key exchanges of RFC 4279 clauses 2 to 4, the Maximum Fragment Length of RFC 6066 clause 4. (OMA
 * SCWS V1.2.1 clause 12.1) also TLS 1.0 of RFC 2246 (the IV of clause 6.3's key block, then the last ciphertext
 * block of the record before, clause 6.2.3.2) and TLS 1.2 of RFC 5246 (P_SHA256 for the PRF, clause 5; Finished
 * over SHA-256, clause 7.4.9), HMAC-SHA-256 suites (RFC 5487 clause 3.1) and the NULL cipher (RFC 4785 clause 3).
 */
#include <string.h>

#include "mbedtls/bignum.h"
#include "mbedtls/dhm.h"
#include "mbedtls/md5.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"
#include "urdos/crypto.h"
#include "urdos/sc484_tls.h"
#include "urdos/wipe.h"

_Static_assert(sizeof(mbedtls_md5_context) <= sizeof(((urdos_tls11 *)0)->md5), "the MD5 context fits");
_Static_assert(sizeof(mbedtls_sha1_context) <= sizeof(((urdos_tls11 *)0)->sha1), "the SHA-1 context fits");
_Static_assert(sizeof(mbedtls_sha256_context) <= sizeof(((urdos_tls11 *)0)->sha256), "the SHA-256 context fits");

/*
 * RFC 4346 clause 6.2.1: "TLS Version 1.1, which uses the version { 3, 2 }"; RFC 2246 clause 6.2.1 {3, 1}, RFC 5246 clause
 * 6.2.1 {3, 3}. MINOR is TS 102 484's, the version of a configuration that names none.
 */
#define MAJOR 3u
#define MINOR 2u
/* TLS 1.0's implicit IV, built only with URDOS_SCWS_TLS_LEGACY (urdos/sc484_tls.h). */
#define LEGACY_1_0(t) (URDOS_SCWS_TLS_LEGACY && (t)->version == URDOS_TLS11_VERSION_1_0)
#define HEADER 5u
#define BLOCK 16u
#define MAC_MAX 32u
#define VERIFY 12u
#define CONTENT_CCS 20u
#define CONTENT_ALERT 21u
#define CONTENT_HANDSHAKE 22u
#define CONTENT_APPLICATION 23u
#define HS_HELLO_REQUEST 0u
#define HS_CLIENT_HELLO 1u
#define HS_SERVER_HELLO 2u
#define HS_CERTIFICATE 11u
#define HS_SERVER_KEY_EXCHANGE 12u
#define HS_SERVER_HELLO_DONE 14u
#define HS_CLIENT_KEY_EXCHANGE 16u
#define HS_FINISHED 20u
/* RFC 6066 clause 4: the extension max_fragment_length(1), values 2^9(1) to 2^12(4). */
#define EXT_MAX_FRAGMENT 1u
/*
 * RFC 5746 clause 3: renegotiation_info (0xff01) and TLS_EMPTY_RENEGOTIATION_INFO_SCSV {0x00, 0xFF}. The card renegotiates
 * never (no_renegotiation), so it keeps no verify_data: an initial handshake's empty extension is all it says.
 */
#define EXT_RENEGOTIATION 0xFF01u
#define SCSV_RENEGOTIATION 0x00FFu
/* RFC 4346 clause 7.2: AlertLevel. */
#define WARNING 1u
#define FATAL 2u

/* Where the handshake stands. */
enum {
    STEP_CLIENT_HELLO = 0, /* server: waits for ClientHello */
    STEP_SERVER_HELLO,     /* client: waits for ServerHello */
    STEP_SERVER_KEYS,      /* client: Certificate, ServerKeyExchange or ServerHelloDone */
    STEP_CLIENT_KEYS,      /* server: waits for ClientKeyExchange */
    STEP_CCS,              /* waits for ChangeCipherSpec */
    STEP_FINISHED,         /* waits for Finished */
    STEP_DONE
};

static mbedtls_md5_context *md5_of(urdos_tls11 *t)
{
    return (mbedtls_md5_context *)(void *)t->md5;
}

static mbedtls_sha1_context *sha1_of(urdos_tls11 *t)
{
    return (mbedtls_sha1_context *)(void *)t->sha1;
}

static mbedtls_sha256_context *sha256_of(urdos_tls11 *t)
{
    return (mbedtls_sha256_context *)(void *)t->sha256;
}

static uint16_t get16(const uint8_t *p);

/*
 * The record and handshake buffers: the session's own, or the caller's (urdos_tls11_config.buffer: the record first, then
 * URDOS_TLS11_HANDSHAKE_LARGE octets for the handshake messages). Reached through these, never kept as pointers, so that a
 * copy of a session (the tests resume from one) uses its own.
 */
static uint8_t *rec(urdos_tls11 *t)
{
    return (t->config.buffer != NULL) ? t->config.buffer : t->in;
}

static size_t rec_cap(const urdos_tls11 *t)
{
    return (t->config.buffer != NULL) ? (size_t)t->config.buffer_len - URDOS_TLS11_HANDSHAKE_LARGE : sizeof(t->in);
}

static uint8_t *hsb(urdos_tls11 *t)
{
    return (t->config.buffer != NULL) ? &t->config.buffer[rec_cap(t)] : t->hs;
}

static size_t hs_cap(const urdos_tls11 *t)
{
    return (t->config.buffer != NULL) ? URDOS_TLS11_HANDSHAKE_LARGE : sizeof(t->hs);
}

/* The longest plaintext fragment a record of the buffer can carry (the explicit IV, a SHA-256 MAC, the most padding). */
static size_t fragment_room(const urdos_tls11 *t)
{
    return rec_cap(t) - (5u + 16u + 32u + 256u);
}

/* The longest fragment this end sends: the one agreed, at most what `out` is made for. */
static size_t send_max(const urdos_tls11 *t)
{
    return (t->fragment < URDOS_TLS11_FRAGMENT_MAX) ? t->fragment : URDOS_TLS11_FRAGMENT_MAX;
}

/*
 * Diffie-Hellman of RFC 4346 clause 8.1.2 on the library's numbers (its DHM module grows the TLS 1.2 client's
 * configuration past what tls_client.c holds): this end's exponent of 256 random bits, its public value g^x mod p, and
 * Z = Y^x mod p "with leading zero bytes stripped" (RFC 4279 clause 3), the peer's value checked 1 < Y < p - 1.
 */
static bool dh_public(urdos_tls11 *t, uint8_t *out, size_t cap, size_t *len)
{
    mbedtls_mpi p;
    mbedtls_mpi g;
    mbedtls_mpi x;
    mbedtls_mpi y;
    bool ok;

    mbedtls_mpi_init(&p);
    mbedtls_mpi_init(&g);
    mbedtls_mpi_init(&x);
    mbedtls_mpi_init(&y);
    ok = t->config.random(t->config.context, t->dh_x, sizeof(t->dh_x)) && mbedtls_mpi_read_binary(&p, t->dh_p, t->dh_p_len) == 0 &&
         mbedtls_mpi_read_binary(&g, t->dh_g, t->dh_g_len) == 0 && mbedtls_mpi_read_binary(&x, t->dh_x, sizeof(t->dh_x)) == 0 &&
         mbedtls_mpi_exp_mod(&y, &g, &x, &p, NULL) == 0 && mbedtls_mpi_size(&y) <= cap;
    if (ok) {
        *len = mbedtls_mpi_size(&y);
        ok = mbedtls_mpi_write_binary(&y, out, *len) == 0;
    }
    mbedtls_mpi_free(&p);
    mbedtls_mpi_free(&g);
    mbedtls_mpi_free(&x);
    mbedtls_mpi_free(&y);
    return ok;
}

static bool dh_secret(urdos_tls11 *t, uint8_t *out, size_t cap, size_t *len)
{
    mbedtls_mpi p;
    mbedtls_mpi x;
    mbedtls_mpi y;
    mbedtls_mpi z;
    mbedtls_mpi top;
    bool ok;

    mbedtls_mpi_init(&p);
    mbedtls_mpi_init(&x);
    mbedtls_mpi_init(&y);
    mbedtls_mpi_init(&z);
    mbedtls_mpi_init(&top);
    ok = mbedtls_mpi_read_binary(&p, t->dh_p, t->dh_p_len) == 0 && mbedtls_mpi_read_binary(&x, t->dh_x, sizeof(t->dh_x)) == 0 &&
         mbedtls_mpi_read_binary(&y, t->dh_peer, t->dh_peer_len) == 0 && mbedtls_mpi_sub_int(&top, &p, 1) == 0 &&
         mbedtls_mpi_cmp_int(&y, 1) > 0 && mbedtls_mpi_cmp_mpi(&y, &top) < 0 && mbedtls_mpi_exp_mod(&z, &y, &x, &p, NULL) == 0 &&
         mbedtls_mpi_size(&z) <= cap;
    if (ok) {
        *len = mbedtls_mpi_size(&z);
        ok = mbedtls_mpi_write_binary(&z, out, *len) == 0;
    }
    mbedtls_mpi_free(&p);
    mbedtls_mpi_free(&x);
    mbedtls_mpi_free(&y);
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&top);
    urdos_wipe(t->dh_x, sizeof(t->dh_x));
    return ok;
}

/* opaque value<1..2^16-1> at *p, not past end, into a buffer of cap. */
static bool read_vector(const uint8_t **p, const uint8_t *end, uint8_t *out, size_t cap, size_t *len)
{
    size_t n;

    if (end - *p < 2) {
        return false;
    }
    n = get16(*p);
    if (n < 1u || n > cap || (size_t)(end - *p) < 2u + n) {
        return false;
    }
    memcpy(out, *p + 2, n);
    *len = n;
    *p += 2u + n;
    return true;
}

static void put16(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put24(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

/* ---- RFC 4346 clause 5: HMAC and the PRF ---- */

/*
 * HMAC of RFC 2104 clause 2 on MD5, SHA-1 or SHA-256 (B = 64 for all three): "H(K XOR opad, H(K XOR ipad, text))", ipad
 * the byte 0x36 and opad 0x5C repeated B times, a key longer than B hashed first. On the library's hashes themselves: its
 * md.c is built without MD5 and SHA-1, which keeps the X.509 reading from SHA-1 (core/crypto/urdos_mbedtls_config.h,
 * URDOS_MBEDTLS_RSA).
 */
#define HMAC_BLOCK 64u
#define IPAD 0x36u
#define OPAD 0x5Cu

typedef enum {
    HASH_MD5 = 0,
    HASH_SHA1,
    HASH_SHA256
} hash_kind;

static size_t hash_size(hash_kind kind)
{
    return (kind == HASH_MD5) ? 16u : (kind == HASH_SHA1) ? 20u : 32u;
}

typedef struct {
    hash_kind kind;
    union {
        mbedtls_md5_context md5;
        mbedtls_sha1_context sha1;
        mbedtls_sha256_context sha256;
    } u;
} digest;

static bool digest_start(digest *d, hash_kind kind)
{
    d->kind = kind;
    if (kind == HASH_SHA256) {
        mbedtls_sha256_init(&d->u.sha256);
        return mbedtls_sha256_starts(&d->u.sha256, 0) == 0;
    }
    if (kind == HASH_SHA1) {
        mbedtls_sha1_init(&d->u.sha1);
        return mbedtls_sha1_starts(&d->u.sha1) == 0;
    }
    mbedtls_md5_init(&d->u.md5);
    return mbedtls_md5_starts(&d->u.md5) == 0;
}

static bool digest_update(digest *d, const uint8_t *in, size_t len)
{
    if (d->kind == HASH_SHA256) {
        return mbedtls_sha256_update(&d->u.sha256, in, len) == 0;
    }
    return (d->kind == HASH_SHA1) ? mbedtls_sha1_update(&d->u.sha1, in, len) == 0 : mbedtls_md5_update(&d->u.md5, in, len) == 0;
}

static bool digest_finish(digest *d, uint8_t *out)
{
    bool ok;

    if (d->kind == HASH_SHA256) {
        ok = mbedtls_sha256_finish(&d->u.sha256, out) == 0;
        mbedtls_sha256_free(&d->u.sha256);
    } else if (d->kind == HASH_SHA1) {
        ok = mbedtls_sha1_finish(&d->u.sha1, out) == 0;
        mbedtls_sha1_free(&d->u.sha1);
    } else {
        ok = mbedtls_md5_finish(&d->u.md5, out) == 0;
        mbedtls_md5_free(&d->u.md5);
    }
    return ok;
}

/* The B-octet key block of steps (1) and (2): K (or H(K)) and zeros, XOR ipad. */
static bool hmac_key(hash_kind kind, const uint8_t *key, size_t key_len, uint8_t block[HMAC_BLOCK])
{
    digest d;
    size_t i;
    bool ok = true;

    memset(block, 0, HMAC_BLOCK);
    if (key_len > HMAC_BLOCK) {
        ok = digest_start(&d, kind) && digest_update(&d, key, key_len) && digest_finish(&d, block);
    } else {
        memcpy(block, key, key_len);
    }
    for (i = 0u; i < HMAC_BLOCK; i++) {
        block[i] = (uint8_t)(block[i] ^ IPAD);
    }
    return ok;
}

/* Steps (5) to (7): H(K XOR opad, inner), from the ipad block. */
static bool hmac_outer(hash_kind kind, uint8_t block[HMAC_BLOCK], const uint8_t *inner, uint8_t *out)
{
    digest d;
    size_t i;

    for (i = 0u; i < HMAC_BLOCK; i++) {
        block[i] = (uint8_t)(block[i] ^ IPAD ^ OPAD);
    }
    return digest_start(&d, kind) && digest_update(&d, block, HMAC_BLOCK) && digest_update(&d, inner, hash_size(kind)) &&
           digest_finish(&d, out);
}

static bool hmac(hash_kind kind, const uint8_t *key, size_t key_len, const uint8_t *in, size_t len, uint8_t *out)
{
    uint8_t block[HMAC_BLOCK];
    uint8_t inner[MAC_MAX];
    digest d;
    bool ok = hmac_key(kind, key, key_len, block) && digest_start(&d, kind) && digest_update(&d, block, HMAC_BLOCK) &&
              digest_update(&d, in, len) && digest_finish(&d, inner) && hmac_outer(kind, block, inner, out);

    urdos_wipe(block, sizeof(block));
    urdos_wipe(inner, sizeof(inner));
    return ok;
}

/* P_hash(secret, seed) = HMAC_hash(secret, A(1) + seed) + HMAC_hash(secret, A(2) + seed) + ..., A(i) = HMAC_hash(secret, A(i-1)). */
static bool p_hash(hash_kind kind, const uint8_t *secret, size_t secret_len, const uint8_t *seed, size_t seed_len, uint8_t *out,
                   size_t len)
{
    size_t size = hash_size(kind);
    uint8_t a[MAC_MAX];
    uint8_t in[MAC_MAX + 96u];
    uint8_t block[MAC_MAX];
    size_t done = 0u;
    unsigned guard;
    bool ok = seed_len <= 96u && hmac(kind, secret, secret_len, seed, seed_len, a);

    for (guard = 0u; ok && done < len && guard < 64u; guard++) {
        size_t take = (len - done < size) ? len - done : size;
        size_t i;

        memcpy(in, a, size);
        memcpy(&in[size], seed, seed_len);
        ok = hmac(kind, secret, secret_len, in, size + seed_len, block) && hmac(kind, secret, secret_len, a, size, a);
        for (i = 0u; i < take; i++) {
            out[done + i] ^= block[i];
        }
        done += take;
    }
    urdos_wipe(a, sizeof(a));
    urdos_wipe(in, sizeof(in));
    urdos_wipe(block, sizeof(block));
    return ok && done == len;
}

bool urdos_tls11_prf(const uint8_t *secret, size_t secret_len, const char *label, const uint8_t *seed, size_t seed_len, uint8_t *out,
                     size_t len)
{
    /* "L_S1 = L_S2 = ceil(L_S / 2)"; "S1 taking the first L_S1 bytes, and S2 the last L_S2 bytes". */
    size_t half = (secret_len + 1u) / 2u;
    size_t label_len = strlen(label);
    uint8_t joined[96];
    bool ok = label_len + seed_len <= sizeof(joined);

    if (ok) {
        memcpy(joined, label, label_len);
        memcpy(&joined[label_len], seed, seed_len);
        memset(out, 0, len);
        ok = p_hash(HASH_MD5, secret, half, joined, label_len + seed_len, out, len) &&
             p_hash(HASH_SHA1, &secret[secret_len - half], half, joined, label_len + seed_len, out, len);
    }
    urdos_wipe(joined, sizeof(joined));
    return ok;
}

/* RFC 5246 clause 5: "PRF(secret, label, seed) = P_<hash>(secret, label + seed)", P_SHA256 for every suite here. */
static bool prf12(const uint8_t *secret, size_t secret_len, const char *label, const uint8_t *seed, size_t seed_len, uint8_t *out,
                  size_t len)
{
    size_t label_len = strlen(label);
    uint8_t joined[96];
    bool ok = label_len + seed_len <= sizeof(joined);

    if (ok) {
        memcpy(joined, label, label_len);
        memcpy(&joined[label_len], seed, seed_len);
        memset(out, 0, len);
        ok = p_hash(HASH_SHA256, secret, secret_len, joined, label_len + seed_len, out, len);
    }
    urdos_wipe(joined, sizeof(joined));
    return ok;
}

/* The PRF of the version agreed: RFC 5246's for TLS 1.2, RFC 4346's (and RFC 2246's, the same) before it. */
static bool prf(const urdos_tls11 *t, const uint8_t *secret, size_t secret_len, const char *label, const uint8_t *seed, size_t seed_len,
                uint8_t *out, size_t len)
{
    if (t->version >= URDOS_TLS11_VERSION_1_2) {
        return prf12(secret, secret_len, label, seed, seed_len, out, len);
    }
    return urdos_tls11_prf(secret, secret_len, label, seed, seed_len, out, len);
}

bool urdos_sc484_master_from_tls(const uint8_t ms_tls[URDOS_TLS11_MASTER], const uint8_t *ks_local_ref, size_t ref_len,
                                 const uint8_t msa_id[16], uint8_t ms[32])
{
    uint8_t in[256];
    bool ok = ref_len + 16u <= sizeof(in);

    if (ok) {
        memcpy(in, ks_local_ref, ref_len);
        memcpy(&in[ref_len], msa_id, 16u);
        ok = urdos_hmac_sha256(ms_tls, URDOS_TLS11_MASTER, in, ref_len + 16u, ms);
    }
    urdos_wipe(in, sizeof(in));
    return ok;
}

/* ---- the record layer (RFC 4346 clause 6.2) ---- */

/* 1 when a < b, else 0, without a branch (both below 2^31). */
static uint32_t ct_less(uint32_t a, uint32_t b)
{
    return (a - b) >> 31;
}

/* 1 when the octet a is b, else 0, without a branch. */
static uint32_t ct_equal(uint32_t a, uint32_t b)
{
    return ((a ^ b) - 1u) >> 31;
}

/* 0xFF when bit is 1, 0x00 when it is 0. */
static uint8_t ct_mask(uint32_t bit)
{
    return (uint8_t)(0u - (bit & 1u));
}


/*
 * Clause 6.2.3.1: HMAC_hash(MAC_write_secret, seq_num + type + version + length + fragment), with SHA-1, or SHA-256 for a
 * suite whose name ends in "_SHA256" (RFC 5487 clause 3.1). `most` is the longest fragment the record could hold (no
 * padding): the inner hash then makes as many compressions as that one would, FIPS 180-4 clause 5.1.1 ("SHA-1, SHA-224 and
 * SHA-256", one padding for the three) padding a message of L octets to (L + 8) / 64 + 1 blocks, the
 * ones the length does not need made on a context nobody reads. "Record processing time is essentially the same whether
 * or not the padding is correct" (the Implementation Note of clause 6.2.3.2) down to the compression: what the padding's
 * length still moves is where the MAC is read from, a memory address and no time on a core without a data cache.
 */
#define SHA_BLOCKS(octets) (((octets) + 8u) / 64u + 1u)
#define MAC_HEADER 13u

static bool record_mac(const urdos_tls11_direction *d, uint8_t version, uint8_t type, const uint8_t *content, size_t len, size_t most,
                       uint8_t *out)
{
    hash_kind kind = (d->mac_len == 32u) ? HASH_SHA256 : HASH_SHA1;
    uint8_t header[MAC_HEADER];
    uint8_t block[HMAC_BLOCK];
    uint8_t inner[MAC_MAX];
    digest spare;
    digest h;
    size_t extra;
    size_t i;
    bool ok = most >= len;

    for (i = 0u; i < 8u; i++) {
        header[i] = (uint8_t)(d->sequence >> (56u - 8u * i));
    }
    header[8] = type;
    header[9] = MAJOR;
    header[10] = version;
    put16(&header[11], len);
    extra = ok ? SHA_BLOCKS(HMAC_BLOCK + MAC_HEADER + most) - SHA_BLOCKS(HMAC_BLOCK + MAC_HEADER + len) : 0u;
    ok = ok && hmac_key(kind, d->mac_secret, d->mac_len, block) && digest_start(&h, kind) && digest_update(&h, block, HMAC_BLOCK) &&
         digest_update(&h, header, sizeof(header)) && digest_update(&h, content, len) && digest_finish(&h, inner);
    ok = ok && digest_start(&spare, kind);
    for (i = 0u; ok && i < extra; i++) {
        ok = (kind == HASH_SHA256) ? mbedtls_internal_sha256_process(&spare.u.sha256, block) == 0
                                   : mbedtls_internal_sha1_process(&spare.u.sha1, block) == 0;
    }
    if (kind == HASH_SHA256) {
        mbedtls_sha256_free(&spare.u.sha256);
    } else {
        mbedtls_sha1_free(&spare.u.sha1);
    }
    ok = ok && hmac_outer(kind, block, inner, out);
    urdos_wipe(block, sizeof(block));
    urdos_wipe(inner, sizeof(inner));
    return ok;
}

/* One record of `type` into the output, protected by the write state when it is active. */
static bool emit(urdos_tls11 *t, uint8_t type, const uint8_t *content, size_t len)
{
    uint8_t *r = &t->out[t->out_len];
    size_t room = sizeof(t->out) - t->out_len;

    if (len > send_max(t) || room < HEADER) {
        return false;
    }
    /* TS 102 484 v11.2 clause 6.4: "this total shall not exceed the Transmission counter limit of the connection state". */
    if (t->write.active && t->config.transmission_limit != 0u && t->sent >= t->config.transmission_limit) {
        t->state = URDOS_TLS11_CLOSED;
        return false;
    }
    r[0] = type;
    r[1] = MAJOR;
    r[2] = t->version;
    if (!t->write.active) {
        if (room < HEADER + len) {
            return false;
        }
        put16(&r[3], len);
        memcpy(&r[HEADER], content, len);
        t->out_len = (uint16_t)(t->out_len + HEADER + len);
        return true;
    }
    if (t->write.key_len == 0u) {
        /* RFC 4785 clause 3 (RFC 4346 clause 6.2.3.1): the NULL cipher, the content and its MAC in clear. */
        size_t total = len + t->write.mac_len;

        if (room < HEADER + total) {
            return false;
        }
        memcpy(&r[HEADER], content, len);
        if (!record_mac(&t->write, t->version, type, content, len, len, &r[HEADER + len])) {
            return false;
        }
        put16(&r[3], total);
        t->out_len = (uint16_t)(t->out_len + HEADER + total);
        t->write.sequence++;
        t->sent++;
        return true;
    }
    {
        /*
         * Clause 6.2.3.2: IV, content, MAC, padding, padding_length, a multiple of the block; procedure (2)(a). TLS 1.0
         * (RFC 2246 clause 6.2.3.2) has no IV in the record: "The IV for subsequent records is the last ciphertext block
         * from the previous record", the first from the key block (clause 6.3); it goes into the first block before the
         * chain of zero IV, which is CBC with that IV.
         */
        size_t iv = LEGACY_1_0(t) ? 0u : BLOCK;
        size_t mac = t->write.mac_len;
        size_t body = iv + len + mac + 1u;
        size_t pad = (BLOCK - body % BLOCK) % BLOCK;
        size_t total = body + pad;
        uint8_t *plain = &r[HEADER];
        size_t i;

        if (room < HEADER + total || (iv != 0u && !t->config.random(t->config.context, plain, BLOCK))) {
            return false;
        }
        memcpy(&plain[iv], content, len);
        if (!record_mac(&t->write, t->version, type, content, len, len, &plain[iv + len])) {
            return false;
        }
        for (i = 0u; i <= pad; i++) {
            plain[iv + len + mac + i] = (uint8_t)pad;
        }
#if URDOS_SCWS_TLS_LEGACY
        if (iv == 0u) {
            for (i = 0u; i < BLOCK; i++) {
                plain[i] ^= t->write.iv[i];
            }
        }
#endif
        if (!urdos_aes_cbc(t->write.key, t->write.key_len, false, plain, total, plain)) {
            return false;
        }
#if URDOS_SCWS_TLS_LEGACY
        if (iv == 0u) {
            memcpy(t->write.iv, &plain[total - BLOCK], BLOCK);
        }
#endif
        put16(&r[3], total);
        t->out_len = (uint16_t)(t->out_len + HEADER + total);
        t->write.sequence++;
        t->sent++;
        return true;
    }
}

static void fail(urdos_tls11 *t, uint8_t description)
{
    uint8_t alert[2] = { FATAL, description };

    if (t->state != URDOS_TLS11_FAILED) {
        (void)emit(t, CONTENT_ALERT, alert, sizeof(alert));
        t->alert = description;
    }
    t->state = URDOS_TLS11_FAILED;
    /* Clause 7.2: "the session identifier MUST be invalidated". */
    t->cached_id_len = 0u;
}

/* ---- the handshake messages ---- */

static void hash_message(urdos_tls11 *t, const uint8_t *message, size_t len)
{
    (void)mbedtls_md5_update(md5_of(t), message, len);
    (void)mbedtls_sha1_update(sha1_of(t), message, len);
    (void)mbedtls_sha256_update(sha256_of(t), message, len);
}

/* A handshake message out: hashed, then in records of the fragment (RFC 6066: "including handshake messages"). */
static bool send_handshake(urdos_tls11 *t, uint8_t type, const uint8_t *body, size_t len)
{
    uint8_t message[4u + 1100u];
    size_t at = 0u;
    bool ok = len <= sizeof(message) - 4u;

    if (!ok) {
        return false;
    }
    message[0] = type;
    put24(&message[1], len);
    if (len != 0u) {
        memcpy(&message[4], body, len);
    }
    hash_message(t, message, 4u + len);
    while (ok && at < 4u + len) {
        size_t take = (4u + len - at > send_max(t)) ? send_max(t) : 4u + len - at;

        ok = emit(t, CONTENT_HANDSHAKE, &message[at], take);
        at += take;
    }
    urdos_wipe(message, sizeof(message));
    return ok;
}

/*
 * Clause 7.4.9: PRF(master_secret, finished_label, MD5(handshake_messages) + SHA-1(handshake_messages)) [0..11]; for TLS 1.2
 * (RFC 5246 clause 7.4.9) "PRF(master_secret, finished_label, Hash(handshake_messages)) [0..verify_data_length-1]", the
 * Hash the PRF's (SHA-256) and verify_data_length 12, the default.
 */
static bool finished_value(urdos_tls11 *t, bool from_client, uint8_t out[VERIFY])
{
    const char *label = from_client ? "client finished" : "server finished";
    uint8_t hashes[36];
    bool ok;

    if (t->version >= URDOS_TLS11_VERSION_1_2) {
        mbedtls_sha256_context h;

        mbedtls_sha256_init(&h);
        mbedtls_sha256_clone(&h, sha256_of(t));
        ok = mbedtls_sha256_finish(&h, hashes) == 0 && prf12(t->master, sizeof(t->master), label, hashes, 32u, out, VERIFY);
        mbedtls_sha256_free(&h);
    } else {
        mbedtls_md5_context m;
        mbedtls_sha1_context s;

        mbedtls_md5_init(&m);
        mbedtls_sha1_init(&s);
        mbedtls_md5_clone(&m, md5_of(t));
        mbedtls_sha1_clone(&s, sha1_of(t));
        ok = mbedtls_md5_finish(&m, hashes) == 0 && mbedtls_sha1_finish(&s, &hashes[16]) == 0 &&
             urdos_tls11_prf(t->master, sizeof(t->master), label, hashes, sizeof(hashes), out, VERIFY);
        mbedtls_md5_free(&m);
        mbedtls_sha1_free(&s);
    }
    urdos_wipe(hashes, sizeof(hashes));
    return ok;
}

/* The suite's row of URDOS_TLS11_SUITE_TABLE: its MAC's and key's lengths and the lowest version it may be agreed in. */
static bool suite_row(uint16_t suite, uint8_t *mac, uint8_t *key, uint8_t *lowest)
{
#define URDOS_TLS11_ROW(value, name, bit, kx, mac_, key_, lowest_) \
    if (suite == (value)) {                                        \
        *mac = (mac_);                                             \
        *key = (key_);                                             \
        *lowest = (lowest_);                                       \
        return true;                                               \
    }
    URDOS_TLS11_SUITE_TABLE(URDOS_TLS11_ROW)
#undef URDOS_TLS11_ROW
    return false;
}

/*
 * Clause 6.3: key_block = PRF(master_secret, "key expansion", server_random + client_random), partitioned in order: the
 * client's and the server's MAC secret, write key and, for TLS 1.0 only, write IV (RFC 2246 clause 6.3: "client_write_IV
 * [SecurityParameters.IV_size] server_write_IV"); the NULL cipher's key and IV are empty ("Unused values are empty").
 */
static bool keys(urdos_tls11 *t)
{
    uint8_t seed[64];
    uint8_t block[2u * MAC_MAX + 2u * 16u + 2u * BLOCK];
    bool server = t->config.server;
    uint8_t mac = 0u;
    uint8_t key = 0u;
    uint8_t lowest = 0u;
    size_t iv;
    bool ok = suite_row(t->suite, &mac, &key, &lowest);

    iv = (LEGACY_1_0(t) && key != 0u) ? BLOCK : 0u;
    memcpy(seed, t->server_random, 32u);
    memcpy(&seed[32], t->client_random, 32u);
    ok = ok && prf(t, t->master, sizeof(t->master), "key expansion", seed, sizeof(seed), block, 2u * (mac + key + iv));
    memset(&t->pending_read, 0, sizeof(t->pending_read));
    memset(&t->pending_write, 0, sizeof(t->pending_write));
    if (ok) {
        urdos_tls11_direction *client = server ? &t->pending_read : &t->pending_write;
        urdos_tls11_direction *srv = server ? &t->pending_write : &t->pending_read;
        size_t at = 0u;

        client->mac_len = mac;
        srv->mac_len = mac;
        client->key_len = key;
        srv->key_len = key;
        memcpy(client->mac_secret, &block[at], mac);
        at += mac;
        memcpy(srv->mac_secret, &block[at], mac);
        at += mac;
        memcpy(client->key, &block[at], key);
        at += key;
        memcpy(srv->key, &block[at], key);
        at += key;
        memcpy(client->iv, &block[at], iv);
        at += iv;
        memcpy(srv->iv, &block[at], iv);
        client->active = true;
        srv->active = true;
    }
    urdos_wipe(block, sizeof(block));
    return ok;
}

/* Clause 8.1: master_secret = PRF(pre_master_secret, "master secret", ClientHello.random + ServerHello.random) [0..47]. */
static bool master(urdos_tls11 *t)
{
    uint8_t seed[64];
    bool ok;

    memcpy(seed, t->client_random, 32u);
    memcpy(&seed[32], t->server_random, 32u);
    ok = prf(t, t->premaster, t->premaster_len, "master secret", seed, sizeof(seed), t->master, sizeof(t->master));
    urdos_wipe(t->premaster, sizeof(t->premaster));
    t->premaster_len = 0u;
    return ok && keys(t);
}

/* RFC 4279 clause 2 Note 1: other_secret<0..2^16-1> then psk<0..2^16-1>; other NULL: N zero octets (plain PSK). */
static bool premaster_psk(urdos_tls11 *t, const uint8_t *other, size_t other_len, const uint8_t *psk, size_t psk_len)
{
    if (2u + other_len + 2u + psk_len > sizeof(t->premaster) || other_len > 256u) {
        return false;
    }
    put16(t->premaster, other_len);
    if (other == NULL) {
        memset(&t->premaster[2], 0, other_len);
    } else {
        memcpy(&t->premaster[2], other, other_len);
    }
    put16(&t->premaster[2u + other_len], psk_len);
    memcpy(&t->premaster[4u + other_len], psk, psk_len);
    t->premaster_len = (uint16_t)(4u + other_len + psk_len);
    return true;
}

static bool suite_offered(const uint8_t *list, size_t len, uint16_t suite)
{
    size_t i;

    for (i = 0u; i + 1u < len; i += 2u) {
        if (get16(&list[i]) == suite) {
            return true;
        }
    }
    return false;
}

static uint8_t bit_of(uint16_t suite)
{
#define URDOS_TLS11_BIT_ROW(value, name, bit, kx, mac, key, lowest) \
    if (suite == (value)) {                                         \
        return (bit);                                               \
    }
    URDOS_TLS11_SUITE_TABLE(URDOS_TLS11_BIT_ROW)
#undef URDOS_TLS11_BIT_ROW
    return 0u;
}

static uint8_t kx_of(uint16_t suite)
{
#define URDOS_TLS11_KX_ROW(value, name, bit, kx, mac, key, lowest) \
    if (suite == (value)) {                                        \
        return (kx);                                               \
    }
    URDOS_TLS11_SUITE_TABLE(URDOS_TLS11_KX_ROW)
#undef URDOS_TLS11_KX_ROW
    return 0u;
}

static bool uses_rsa(uint16_t suite)
{
    return kx_of(suite) == URDOS_TLS11_KX_RSA || kx_of(suite) == URDOS_TLS11_KX_RSA_PSK;
}

static bool uses_psk(uint16_t suite)
{
    return kx_of(suite) == URDOS_TLS11_KX_PSK || kx_of(suite) == URDOS_TLS11_KX_RSA_PSK || kx_of(suite) == URDOS_TLS11_KX_DHE_PSK;
}

/* The suite may be agreed in the version agreed (URDOS_TLS11_SUITE_TABLE's lowest version). */
static bool suite_in_version(const urdos_tls11 *t, uint16_t suite)
{
    uint8_t mac = 0u;
    uint8_t key = 0u;
    uint8_t lowest = 0u;

    return suite_row(suite, &mac, &key, &lowest) && t->version >= lowest;
}

/* The configuration's versions, TLS 1.1 alone when it names none. */
static uint8_t lowest_version(const urdos_tls11_config *c)
{
    return (c->version_min == 0u) ? MINOR : c->version_min;
}

static uint8_t highest_version(const urdos_tls11_config *c)
{
    return (c->version_max == 0u) ? MINOR : c->version_max;
}

/* ---- server ---- */

static bool server_hello(urdos_tls11 *t, const uint8_t *body, size_t len)
{
    /*
     * Server preference among the four: PSK, DHE_PSK, RSA_PSK, RSA; the SCWS's each
     * beside its SHA-1 form, the SHA-256 one first, and the NULL cipher last of all.
     */
    static const uint16_t PREFERENCE[] = { URDOS_TLS11_PSK_SHA256, URDOS_TLS11_PSK, URDOS_TLS11_DHE_PSK, URDOS_TLS11_RSA_PSK,
                                           URDOS_TLS11_RSA_SHA256, URDOS_TLS11_RSA, URDOS_TLS11_PSK_NULL_SHA256, URDOS_TLS11_PSK_NULL };
    uint8_t out[1100];
    size_t at = 0u;
    size_t p = 0u;
    size_t sid_len;
    size_t suites_len;
    size_t comp_len;
    const uint8_t *suites;
    const uint8_t *sid;
    uint8_t mfl = 0u;
    bool null_compression = false;
    bool secure_renegotiation;
    size_t i;

    /* Clause 7.4.1.2: client_version, random, session_id<0..32>, cipher_suites<2..2^16-1>, compression_methods<1..2^8-1>. */
    if (len < 2u + 32u + 1u) {
        fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
        return false;
    }
    /*
     * RFC 5246 Appendix E.1: "If a TLS server receives a ClientHello containing a version number greater than the highest
     * version supported by the server, it MUST reply according to the highest version supported by the server"; "If
     * server supports (or is willing to use) only versions greater than client_version, it MUST send a "protocol_version"
     * alert message and close the connection".
     */
    if (body[0] < MAJOR || (body[0] == MAJOR && body[1] < lowest_version(&t->config))) {
        fail(t, URDOS_TLS11_ALERT_PROTOCOL_VERSION);
        return false;
    }
    t->version = (body[0] > MAJOR || body[1] > highest_version(&t->config)) ? highest_version(&t->config) : body[1];
    memcpy(t->client_version, body, 2u);
    memcpy(t->client_random, &body[2], 32u);
    p = 34u;
    sid_len = body[p++];
    if (sid_len > 32u || p + sid_len + 2u > len) {
        fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
        return false;
    }
    sid = &body[p];
    p += sid_len;
    suites_len = get16(&body[p]);
    p += 2u;
    if (suites_len < 2u || suites_len % 2u != 0u || p + suites_len + 1u > len) {
        fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
        return false;
    }
    suites = &body[p];
    /* RFC 5746 clause 3.6: the SCSV, or the extension below, sets the secure_renegotiation flag. */
    secure_renegotiation = suite_offered(suites, suites_len, SCSV_RENEGOTIATION);
    p += suites_len;
    comp_len = body[p++];
    if (comp_len < 1u || p + comp_len > len) {
        fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
        return false;
    }
    for (i = 0u; i < comp_len; i++) {
        null_compression = null_compression || body[p + i] == 0u;
    }
    p += comp_len;
    /* "This vector MUST contain, and all implementations MUST support, CompressionMethod.null." */
    if (!null_compression) {
        fail(t, URDOS_TLS11_ALERT_ILLEGAL_PARAMETER);
        return false;
    }
    /* Extensions after the compression methods (RFC 6066 clause 4: max_fragment_length). */
    if (p < len) {
        size_t ext_len;

        if (p + 2u > len || (ext_len = get16(&body[p])) != len - p - 2u) {
            fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
            return false;
        }
        p += 2u;
        while (p + 4u <= len) {
            uint16_t type = get16(&body[p]);
            size_t l = get16(&body[p + 2u]);

            if (p + 4u + l > len) {
                fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
                return false;
            }
            if (type == EXT_MAX_FRAGMENT) {
                /* "for a value other than the allowed values, it MUST abort the handshake with an illegal_parameter alert". */
                if (l != 1u || body[p + 4u] < 1u || body[p + 4u] > 4u) {
                    fail(t, URDOS_TLS11_ALERT_ILLEGAL_PARAMETER);
                    return false;
                }
                mfl = body[p + 4u];
            }
            if (type == EXT_RENEGOTIATION) {
                /* "The server MUST then verify that the length of the 'renegotiated_connection' field is zero". */
                if (l != 1u || body[p + 4u] != 0u) {
                    fail(t, URDOS_TLS11_ALERT_HANDSHAKE_FAILURE);
                    return false;
                }
                secure_renegotiation = true;
            }
            p += 4u + l;
        }
        if (p != len) {
            fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
            return false;
        }
    }
    t->suite = URDOS_TLS11_SUITE_NONE;
    /* Clause 7.4.1.2: a non-empty session_id asks for resumption; the server takes it when it has the session. */
    t->resumed = sid_len != 0u && sid_len == t->cached_id_len && memcmp(sid, t->cached_id, sid_len) == 0 &&
                 suite_offered(suites, suites_len, t->cached_suite) && t->cached_version == t->version;
    if (t->resumed) {
        t->suite = t->cached_suite;
    }
    for (i = 0u; t->suite == URDOS_TLS11_SUITE_NONE && i < sizeof(PREFERENCE) / sizeof(PREFERENCE[0]); i++) {
        if ((t->config.suites & bit_of(PREFERENCE[i])) != 0u && suite_offered(suites, suites_len, PREFERENCE[i]) &&
            suite_in_version(t, PREFERENCE[i]) && (!uses_rsa(PREFERENCE[i]) || t->config.rsa != NULL) &&
            (!uses_psk(PREFERENCE[i]) || t->config.psk != NULL)) {
            t->suite = PREFERENCE[i];
        }
    }
    if (t->suite == URDOS_TLS11_SUITE_NONE) {
        fail(t, URDOS_TLS11_ALERT_HANDSHAKE_FAILURE);
        return false;
    }
    /*
     * The card's buffer takes 2^9 and 2^10: a length is echoed when the record buffer holds a
     * record of it, all four with a buffer of the caller's of URDOS_TLS11_FRAGMENT_LARGE (OMA
     * SCWS clause 12.1.3); a larger request is not echoed and the predefined length stays.
     */
    t->fragment_code = (mfl != 0u && (256u << mfl) <= fragment_room(t)) ? mfl : 0u;
    /* ServerHello: server_version, random (independently generated), session_id, cipher_suite, compression_method. */
    out[at++] = MAJOR;
    out[at++] = t->version;
    if (!t->config.random(t->config.context, t->server_random, 32u)) {
        fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
        return false;
    }
    memcpy(&out[at], t->server_random, 32u);
    at += 32u;
    if (t->resumed) {
        memcpy(t->session_id, t->cached_id, t->cached_id_len);
        t->session_id_len = t->cached_id_len;
    } else {
        t->session_id_len = 32u;
        if (!t->config.random(t->config.context, t->session_id, 32u)) {
            fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
            return false;
        }
    }
    out[at++] = t->session_id_len;
    memcpy(&out[at], t->session_id, t->session_id_len);
    at += t->session_id_len;
    put16(&out[at], t->suite);
    at += 2u;
    out[at++] = 0u;
    if (t->fragment_code != 0u || secure_renegotiation) {
        size_t list = at;

        at += 2u;
        if (t->fragment_code != 0u) {
            put16(&out[at], EXT_MAX_FRAGMENT);
            put16(&out[at + 2u], 1u);
            out[at + 4u] = t->fragment_code;
            at += 5u;
        }
        if (secure_renegotiation) {
            /* "If the secure_renegotiation flag is set to TRUE, the server MUST include an empty 'renegotiation_info' extension". */
            put16(&out[at], EXT_RENEGOTIATION);
            put16(&out[at + 2u], 1u);
            out[at + 4u] = 0u;
            at += 5u;
        }
        put16(&out[list], at - list - 2u);
    }
    if (!send_handshake(t, HS_SERVER_HELLO, out, at)) {
        fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
        return false;
    }
    if (t->fragment_code != 0u) {
        /* "the client and server MUST immediately begin fragmenting messages" at the negotiated length. */
        t->fragment = (uint16_t)(256u << t->fragment_code);
    }
    if (t->resumed) {
        uint8_t verify[VERIFY];
        static const uint8_t ccs = 1u;

        /* Clause 7.3, the abbreviated handshake: the server's ChangeCipherSpec and Finished follow its hello. */
        memcpy(t->master, t->cached_master, sizeof(t->master));
        if (!keys(t) || !emit(t, CONTENT_CCS, &ccs, 1u)) {
            fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
            return false;
        }
        t->write = t->pending_write;
        t->sent = 0u;
        if (!finished_value(t, false, verify) || !send_handshake(t, HS_FINISHED, verify, sizeof(verify))) {
            fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
            return false;
        }
        t->step = STEP_CCS;
        return true;
    }
    if (uses_rsa(t->suite)) {
        /* Clause 7.4.2: certificate_list<0..2^24-1> of ASN.1Cert<1..2^24-1>; a self-signed one is allowed (TS 102 484 6.2.2). */
        size_t c = t->config.rsa->certificate_len;

        if (c + 6u > sizeof(out)) {
            fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
            return false;
        }
        put24(out, c + 3u);
        put24(&out[3], c);
        memcpy(&out[6], t->config.rsa->certificate, c);
        if (!send_handshake(t, HS_CERTIFICATE, out, c + 6u)) {
            fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
            return false;
        }
    }
    if (kx_of(t->suite) == URDOS_TLS11_KX_DHE_PSK) {
        /* RFC 4279 clause 3: psk_identity_hint<0..2^16-1> and ServerDHParams, "always sent"; the group of RFC 3526 2048. */
        static const unsigned char P[] = MBEDTLS_DHM_RFC3526_MODP_2048_P_BIN;
        static const unsigned char G[] = MBEDTLS_DHM_RFC3526_MODP_2048_G_BIN;
        size_t n = 0u;
        size_t at2 = 2u;

        memcpy(t->dh_p, P, sizeof(P));
        t->dh_p_len = sizeof(P);
        memcpy(t->dh_g, G, sizeof(G));
        t->dh_g_len = sizeof(G);
        t->dh_params = true;
        /* psk_identity_hint (empty), then ServerDHParams: dh_p<1..2^16-1>, dh_g<1..2^16-1>, dh_Ys<1..2^16-1>. */
        put16(out, 0u);
        put16(&out[at2], sizeof(P));
        memcpy(&out[at2 + 2u], P, sizeof(P));
        at2 += 2u + sizeof(P);
        put16(&out[at2], sizeof(G));
        memcpy(&out[at2 + 2u], G, sizeof(G));
        at2 += 2u + sizeof(G);
        if (!dh_public(t, &out[at2 + 2u], 256u, &n)) {
            fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
            return false;
        }
        put16(&out[at2], n);
        at2 += 2u + n;
        if (!send_handshake(t, HS_SERVER_KEY_EXCHANGE, out, at2)) {
            fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
            return false;
        }
    }
    /* RFC 4279 clauses 2 and 4: "If no hint is provided, the ServerKeyExchange message is omitted." */
    if (!send_handshake(t, HS_SERVER_HELLO_DONE, NULL, 0u)) {
        fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
        return false;
    }
    t->step = STEP_CLIENT_KEYS;
    return true;
}

/*
 * Clause 7.4.7.1: the RSA-encrypted PreMasterSecret, "client_version The latest (newest) version supported by the client"
 * and 46 random octets; "The version number in the PreMasterSecret MUST be the version offered by the client in the
 * ClientHello, not the version negotiated for the connection". Built as RFC 5246 clause 7.4.7.1 RECOMMENDS (its note on
 * [KPR03]): R, 46 random octets, drawn first; M decrypted (PKCS #1 block type 2, the card's one RSA, blinded by the
 * library: "implementations that use static RSA keys SHOULD use RSA blinding"); "If the PKCS#1 padding is not correct, or
 * the length of message M is not exactly 48 bytes: pre_master_secret = ClientHello.client_version || R ... else:
 * pre_master_secret = ClientHello.client_version || M[2..47]", which "produces an invalid master_secret if the client has
 * sent the wrong version". No alert and no branch on what the decryption found: the two are joined octet by octet under
 * a mask, and the handshake goes on to fail, if it does, at the client's Finished. False only when no random octets came.
 */
static bool rsa_premaster(urdos_tls11 *t, const uint8_t *encrypted, size_t len, uint8_t pre[48])
{
    uint8_t r[46];
    uint8_t m[48] = { 0u };
    size_t m_len = 0u;
    uint8_t keep;
    size_t i;
    bool drawn = t->config.random(t->config.context, r, sizeof(r));
    uint32_t decrypted = (uint32_t)urdos_rsa_decrypt_pkcs1_v15(&t->config.rsa->key, t->config.random, t->config.context, encrypted, len, m,
                                                               sizeof(m), &m_len);

    /* m_len is at most sizeof(m) (the library's decoding reports what it copied, out_max at most). */
    keep = ct_mask(decrypted & ct_equal((uint32_t)m_len, 48u));
    pre[0] = t->client_version[0];
    pre[1] = t->client_version[1];
    for (i = 0u; i < sizeof(r); i++) {
        pre[2u + i] = (uint8_t)((m[2u + i] & keep) | (r[i] & (uint8_t)~keep));
    }
    urdos_wipe(m, sizeof(m));
    urdos_wipe(r, sizeof(r));
    return drawn;
}

static bool client_keys(urdos_tls11 *t, const uint8_t *body, size_t len)
{
    uint8_t psk[URDOS_TLS11_PSK_MAX];
    uint8_t psk_len = 0u;
    uint8_t other[256];
    size_t other_len = 0u;
    size_t p = 0u;
    bool weak = false;
    bool ok = true;

    if (uses_psk(t->suite)) {
        /* RFC 4279: psk_identity<0..2^16-1> first. */
        size_t id_len = (len >= 2u) ? get16(body) : 0u;

        if (len < 2u || 2u + id_len > len || id_len > URDOS_TLS11_IDENTITY_MAX) {
            fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
            return false;
        }
        if (!t->config.psk(t->config.context, &body[2], (uint16_t)id_len, psk, &psk_len, &weak) || psk_len > URDOS_TLS11_PSK_MAX) {
            /* "If the server does not recognize the PSK identity, it MAY respond with an 'unknown_psk_identity' alert". */
            fail(t, URDOS_TLS11_ALERT_UNKNOWN_PSK_IDENTITY);
            return false;
        }
        /* TS 102 484 v11.2 clause 6.2.2: "TLS_PSK_WITH_AES_128_CBC_SHA shall be used when WeakKey=0". */
        if (weak && kx_of(t->suite) == URDOS_TLS11_KX_PSK) {
            urdos_wipe(psk, sizeof(psk));
            fail(t, URDOS_TLS11_ALERT_INSUFFICIENT_SECURITY);
            return false;
        }
        p = 2u + id_len;
    }
    if (kx_of(t->suite) == URDOS_TLS11_KX_DHE_PSK) {
        /* ClientDiffieHellmanPublic: dh_Yc<1..2^16-1>; Z "with leading zero bytes stripped". */
        size_t y = (p + 2u <= len) ? get16(&body[p]) : 0u;

        ok = y >= 1u && y <= sizeof(t->dh_peer) && p + 2u + y == len && t->dh_params;
        if (ok) {
            memcpy(t->dh_peer, &body[p + 2u], y);
            t->dh_peer_len = (uint16_t)y;
            ok = dh_secret(t, other, sizeof(other), &other_len);
        }
    } else if (uses_rsa(t->suite)) {
        /* "the RSA-encrypted PreMasterSecret in a ClientKeyExchange is preceded by two length bytes" (clause 7.4.7.1). */
        size_t e = (p + 2u <= len) ? get16(&body[p]) : 0u;

        if (p + 2u + e != len) {
            urdos_wipe(psk, sizeof(psk));
            fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
            return false;
        }
        ok = rsa_premaster(t, &body[p + 2u], e, other);
        other_len = 48u;
        if (!ok) {
            urdos_wipe(psk, sizeof(psk));
            urdos_wipe(other, sizeof(other));
            fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
            return false;
        }
    } else {
        ok = p == len;
        other_len = psk_len;
    }
    if (!ok) {
        urdos_wipe(psk, sizeof(psk));
        urdos_wipe(other, sizeof(other));
        fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
        return false;
    }
    if (kx_of(t->suite) == URDOS_TLS11_KX_RSA) {
        memcpy(t->premaster, other, 48u);
        t->premaster_len = 48u;
    } else {
        ok = premaster_psk(t, (kx_of(t->suite) == URDOS_TLS11_KX_PSK) ? NULL : other, other_len, psk, psk_len);
    }
    urdos_wipe(psk, sizeof(psk));
    urdos_wipe(other, sizeof(other));
    if (!ok || !master(t)) {
        fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
        return false;
    }
    t->step = STEP_CCS;
    return true;
}

/* ---- client ---- */

static bool client_hello(urdos_tls11 *t)
{
    uint8_t out[128];
    size_t at = 0u;
    size_t list = 0u;

    /* RFC 5246 Appendix E.1: "a normal TLS 1.2 ClientHello, containing { 3, 3 } (TLS 1.2) in ClientHello.client_version". */
    out[at++] = MAJOR;
    out[at++] = highest_version(&t->config);
    if (!t->config.random(t->config.context, t->client_random, 32u)) {
        return false;
    }
    memcpy(&out[at], t->client_random, 32u);
    at += 32u;
    out[at++] = t->cached_id_len;
    memcpy(&out[at], t->cached_id, t->cached_id_len);
    at += t->cached_id_len;
    /*
     * The client's suites: the PSK ones (it has no certificate check of its own, so no RSA suite; D15), in its order of
     * preference, the NULL cipher last. Each may be agreed in every version (RFC 5487 clause 3.1 for the SHA-256 ones).
     */
    {
        static const uint16_t OFFER[] = { URDOS_TLS11_PSK_SHA256, URDOS_TLS11_PSK, URDOS_TLS11_DHE_PSK, URDOS_TLS11_PSK_NULL_SHA256,
                                          URDOS_TLS11_PSK_NULL };
        size_t i;

        list = at;
        at += 2u;
        for (i = 0u; i < sizeof(OFFER) / sizeof(OFFER[0]); i++) {
            if ((t->config.suites & bit_of(OFFER[i])) != 0u) {
                put16(&out[at], OFFER[i]);
                at += 2u;
            }
        }
    }
    if (at == list + 2u) {
        return false;
    }
    /* RFC 5746 clause 3.4: "The client MUST include either an empty 'renegotiation_info' extension, or the ... SCSV". */
    put16(&out[at], SCSV_RENEGOTIATION);
    at += 2u;
    put16(&out[list], at - list - 2u);
    out[at++] = 1u;
    out[at++] = 0u;
    if (t->config.fragment_request >= 1u && t->config.fragment_request <= 4u) {
        put16(&out[at], 5u);
        put16(&out[at + 2u], EXT_MAX_FRAGMENT);
        put16(&out[at + 4u], 1u);
        out[at + 6u] = t->config.fragment_request;
        at += 7u;
    }
    t->step = STEP_SERVER_HELLO;
    return send_handshake(t, HS_CLIENT_HELLO, out, at);
}

static bool hello_answered(urdos_tls11 *t, const uint8_t *body, size_t len)
{
    size_t p = 34u;
    size_t sid_len;
    uint8_t mfl = 0u;

    /*
     * RFC 5246 Appendix E.1: "If the version chosen by the server is not supported by the client (or not acceptable), the
     * client MUST send a "protocol_version" alert message and close the connection."
     */
    if (len >= 2u && (body[0] != MAJOR || body[1] < lowest_version(&t->config) || body[1] > highest_version(&t->config))) {
        fail(t, URDOS_TLS11_ALERT_PROTOCOL_VERSION);
        return false;
    }
    if (len < 2u + 32u + 1u + 3u) {
        fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
        return false;
    }
    t->version = body[1];
    memcpy(t->server_random, &body[2], 32u);
    sid_len = body[p++];
    if (sid_len > 32u || p + sid_len + 3u > len) {
        fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
        return false;
    }
    t->resumed = sid_len != 0u && sid_len == t->cached_id_len && memcmp(&body[p], t->cached_id, sid_len) == 0;
    /*
     * A session is resumed in the version it was made in: its master secret came from that version's PRF (RFC 5246 clause
     * 5, RFC 4346 clause 5), and the session state of clause 7 names no version to change to.
     */
    if (t->resumed && t->version != t->cached_version) {
        fail(t, URDOS_TLS11_ALERT_ILLEGAL_PARAMETER);
        return false;
    }
    memcpy(t->session_id, &body[p], sid_len);
    t->session_id_len = (uint8_t)sid_len;
    p += sid_len;
    t->suite = get16(&body[p]);
    p += 2u;
    if ((t->config.suites & bit_of(t->suite)) == 0u || uses_rsa(t->suite) || body[p] != 0u ||
        (t->resumed && t->suite != t->cached_suite)) {
        fail(t, URDOS_TLS11_ALERT_ILLEGAL_PARAMETER);
        return false;
    }
    p++;
    if (p < len) {
        if (p + 2u > len || get16(&body[p]) != len - p - 2u) {
            fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
            return false;
        }
        p += 2u;
        while (p + 4u <= len) {
            uint16_t type = get16(&body[p]);
            size_t l = get16(&body[p + 2u]);

            if (p + 4u + l > len) {
                fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
                return false;
            }
            if (type == EXT_MAX_FRAGMENT && l == 1u) {
                mfl = body[p + 4u];
            }
            /* RFC 5746 clause 3.4: an initial handshake's renegotiated_connection is empty, "else ... MUST abort". */
            if (type == EXT_RENEGOTIATION && (l != 1u || body[p + 4u] != 0u)) {
                fail(t, URDOS_TLS11_ALERT_HANDSHAKE_FAILURE);
                return false;
            }
            p += 4u + l;
        }
    }
    /* RFC 6066: "if a client receives a maximum fragment length negotiation response that differs ... illegal_parameter". */
    if ((mfl != 0u && mfl != t->config.fragment_request) || (mfl != 0u && (mfl > 4u || (256u << mfl) > fragment_room(t)))) {
        fail(t, URDOS_TLS11_ALERT_ILLEGAL_PARAMETER);
        return false;
    }
    if (mfl != 0u) {
        t->fragment = (uint16_t)(256u << mfl);
        t->fragment_code = mfl;
    }
    if (t->resumed) {
        memcpy(t->master, t->cached_master, sizeof(t->master));
        if (!keys(t)) {
            fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
            return false;
        }
        t->step = STEP_CCS;
    } else {
        t->step = STEP_SERVER_KEYS;
    }
    return true;
}

static bool server_keys(urdos_tls11 *t, uint8_t type, const uint8_t *body, size_t len)
{
    if (type == HS_SERVER_KEY_EXCHANGE) {
        /* RFC 4279: psk_identity_hint<0..2^16-1>, then for DHE_PSK the ServerDHParams. */
        size_t hint = (len >= 2u) ? get16(body) : 0u;

        if (len < 2u || 2u + hint > len) {
            fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
            return false;
        }
        if (kx_of(t->suite) == URDOS_TLS11_KX_DHE_PSK) {
            const uint8_t *q = &body[2u + hint];
            size_t pl = 0u;
            size_t gl = 0u;
            size_t yl = 0u;

            /* A group of fewer than 1024 bits, or an even modulus, is no group the card takes. */
            if (!read_vector(&q, &body[len], t->dh_p, sizeof(t->dh_p), &pl) || !read_vector(&q, &body[len], t->dh_g, sizeof(t->dh_g), &gl) ||
                !read_vector(&q, &body[len], t->dh_peer, sizeof(t->dh_peer), &yl) || q != &body[len] || pl < 128u ||
                (t->dh_p[pl - 1u] & 1u) == 0u) {
                fail(t, URDOS_TLS11_ALERT_ILLEGAL_PARAMETER);
                return false;
            }
            t->dh_p_len = (uint16_t)pl;
            t->dh_g_len = (uint8_t)gl;
            t->dh_peer_len = (uint16_t)yl;
            t->dh_params = true;
        } else if (2u + hint != len) {
            fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
            return false;
        }
        return true;
    }
    if (type == HS_SERVER_HELLO_DONE && len == 0u) {
        uint8_t out[2u + URDOS_TLS11_IDENTITY_MAX + 2u + 256u];
        uint8_t z[256];
        size_t zlen = 0u;
        size_t at = 0u;
        uint8_t verify[VERIFY];
        static const uint8_t ccs = 1u;
        bool ok = t->config.identity_len <= URDOS_TLS11_IDENTITY_MAX;

        if (kx_of(t->suite) == URDOS_TLS11_KX_DHE_PSK && !t->dh_params) {
            fail(t, URDOS_TLS11_ALERT_UNEXPECTED_MESSAGE);
            return false;
        }
        put16(out, t->config.identity_len);
        memcpy(&out[2], t->config.identity, t->config.identity_len);
        at = 2u + t->config.identity_len;
        if (ok && kx_of(t->suite) == URDOS_TLS11_KX_DHE_PSK) {
            size_t ylen = 0u;

            ok = dh_public(t, &out[at + 2u], 256u, &ylen) && dh_secret(t, z, sizeof(z), &zlen);
            put16(&out[at], ylen);
            at += 2u + ylen;
        }
        ok = ok && premaster_psk(t, (kx_of(t->suite) == URDOS_TLS11_KX_PSK) ? NULL : z,
                                 (kx_of(t->suite) == URDOS_TLS11_KX_PSK) ? t->config.key_len : zlen,
                                 t->config.key, t->config.key_len) &&
             master(t) && send_handshake(t, HS_CLIENT_KEY_EXCHANGE, out, at) && emit(t, CONTENT_CCS, &ccs, 1u);
        urdos_wipe(z, sizeof(z));
        if (ok) {
            t->write = t->pending_write;
            t->sent = 0u;
            ok = finished_value(t, true, verify) && send_handshake(t, HS_FINISHED, verify, sizeof(verify));
        }
        if (!ok) {
            fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
            return false;
        }
        t->step = STEP_CCS;
        return true;
    }
    fail(t, URDOS_TLS11_ALERT_UNEXPECTED_MESSAGE);
    return false;
}

/* ---- the messages in their order (clause 7.4: "sending handshake messages in an unexpected order results in a fatal error") ---- */

static void cache(urdos_tls11 *t)
{
    memcpy(t->cached_id, t->session_id, t->session_id_len);
    t->cached_id_len = t->session_id_len;
    t->cached_suite = t->suite;
    t->cached_version = t->version;
    memcpy(t->cached_master, t->master, sizeof(t->master));
}

static bool finished(urdos_tls11 *t, const uint8_t *body, size_t len)
{
    uint8_t expected[VERIFY];
    bool from_client = t->config.server;
    bool ok = len == VERIFY && finished_value(t, from_client, expected) && urdos_same_octets(expected, body, VERIFY);

    urdos_wipe(expected, sizeof(expected));
    if (!ok) {
        fail(t, URDOS_TLS11_ALERT_DECRYPT_ERROR);
        return false;
    }
    return true;
}

static bool handshake_message(urdos_tls11 *t, const uint8_t *message, size_t len)
{
    uint8_t type = message[0];
    const uint8_t *body = &message[4];
    size_t body_len = len - 4u;
    bool ok;

    if (t->state == URDOS_TLS11_OPEN) {
        /* A renegotiation: refused with a warning (clause 7.2.2, no_renegotiation). */
        uint8_t alert[2] = { WARNING, URDOS_TLS11_ALERT_NO_RENEGOTIATION };

        if (type == HS_HELLO_REQUEST || type == HS_CLIENT_HELLO) {
            return emit(t, CONTENT_ALERT, alert, sizeof(alert));
        }
        fail(t, URDOS_TLS11_ALERT_UNEXPECTED_MESSAGE);
        return false;
    }
    if (type == HS_HELLO_REQUEST) {
        /* "should be ignored by the client if it arrives in the middle of a handshake"; not in the hashes. */
        return body_len == 0u;
    }
    if (type == HS_FINISHED) {
        if (t->step != STEP_FINISHED) {
            fail(t, URDOS_TLS11_ALERT_UNEXPECTED_MESSAGE);
            return false;
        }
        if (!finished(t, body, body_len)) {
            return false;
        }
        hash_message(t, message, len);
        if ((t->config.server && !t->resumed) || (!t->config.server && t->resumed)) {
            uint8_t verify[VERIFY];
            static const uint8_t ccs = 1u;

            ok = emit(t, CONTENT_CCS, &ccs, 1u);
            if (ok) {
                t->write = t->pending_write;
                t->sent = 0u;
                ok = finished_value(t, !t->config.server, verify) && send_handshake(t, HS_FINISHED, verify, sizeof(verify));
            }
            if (!ok) {
                fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
                return false;
            }
        }
        t->step = STEP_DONE;
        t->state = URDOS_TLS11_OPEN;
        cache(t);
        return true;
    }
    hash_message(t, message, len);
    switch (t->step) {
    case STEP_CLIENT_HELLO:
        if (t->config.server && type == HS_CLIENT_HELLO) {
            return server_hello(t, body, body_len);
        }
        break;
    case STEP_SERVER_HELLO:
        if (!t->config.server && type == HS_SERVER_HELLO) {
            return hello_answered(t, body, body_len);
        }
        break;
    case STEP_SERVER_KEYS:
        if (!t->config.server) {
            return server_keys(t, type, body, body_len);
        }
        break;
    case STEP_CLIENT_KEYS:
        if (t->config.server && type == HS_CLIENT_KEY_EXCHANGE) {
            return client_keys(t, body, body_len);
        }
        break;
    default:
        break;
    }
    fail(t, URDOS_TLS11_ALERT_UNEXPECTED_MESSAGE);
    return false;
}

/* One record whole in the record buffer: opened when the read state is active, then given to its protocol. */
static bool record(urdos_tls11 *t)
{
    uint8_t type = rec(t)[0];
    size_t len = get16(&rec(t)[3]);
    uint8_t *content = &rec(t)[HEADER];
    size_t i;

    if (t->read.active && t->read.key_len == 0u) {
        /* RFC 4785: the NULL cipher, the MAC after the content, nothing secret to keep from the timing. */
        uint8_t mac[MAC_MAX];
        size_t m = t->read.mac_len;
        bool good = len >= m;

        if (good) {
            len -= m;
            good = record_mac(&t->read, t->version, type, content, len, len, mac) && urdos_same_octets(mac, &content[len], m);
        }
        urdos_wipe(mac, sizeof(mac));
        if (!good) {
            fail(t, URDOS_TLS11_ALERT_BAD_RECORD_MAC);
            return false;
        }
        t->read.sequence++;
    } else if (t->read.active) {
        /*
         * Clause 6.2.3.2: decrypt, discard the IV block, check padding and MAC alike. "The receiver MUST check this
         * padding and SHOULD use the bad_record_mac alert to indicate padding errors": one alert for both, after both
         * are checked, and nothing between that depends on which failed. The padding is read in the same octets
         * whatever its length (every one of the 255 a padding may have, masked), a length that cannot be is taken as
         * no padding ("assume a zero-length pad and then compute the MAC"), and the MAC is computed as for the longest
         * fragment the record could hold (record_mac).
         */
        uint8_t mac[MAC_MAX];
        uint8_t next_iv[BLOCK];
        size_t m = t->read.mac_len;
        /* TLS 1.0 (RFC 2246 clause 6.2.3.2): no IV block in the record, the chained one instead. */
        size_t iv = LEGACY_1_0(t) ? 0u : BLOCK;
        uint32_t pad;
        uint32_t over;
        uint32_t good;
        size_t content_len;
        size_t most;
        size_t scan;

        /*
         * The shortest record: the IV, then the MAC and padding_length in whole blocks. RFC 4346 clause 1.1: padding errors
         * take "the bad_record_mac alert rather than the decryption_failed alert", in TLS 1.0 as well (RFC 5246 clause
         * 7.2.2: decryption_failed "MUST NOT be sent by compliant implementations").
         */
        if (len < iv + (m + 1u + BLOCK - 1u) / BLOCK * BLOCK || len % BLOCK != 0u) {
            fail(t, URDOS_TLS11_ALERT_BAD_RECORD_MAC);
            return false;
        }
        memcpy(next_iv, &content[len - BLOCK], BLOCK);
        if (!urdos_aes_cbc(t->read.key, t->read.key_len, true, content, len, content)) {
            fail(t, URDOS_TLS11_ALERT_BAD_RECORD_MAC);
            return false;
        }
#if URDOS_SCWS_TLS_LEGACY
        if (iv == 0u) {
            for (i = 0u; i < BLOCK; i++) {
                content[i] ^= t->read.iv[i];
            }
            memcpy(t->read.iv, next_iv, BLOCK);
        }
#endif
        content = &content[iv];
        len -= iv;
        most = len - 1u - m;
        pad = content[len - 1u];
        over = ct_less((uint32_t)most, pad);
        pad &= over - 1u;
        good = over ^ 1u;
        scan = (len - 1u < 255u) ? len - 1u : 255u;
        for (i = 0u; i < scan; i++) {
            /* Octet i of the padding, from its end: counted when i < pad, and then it must be pad. */
            good &= (ct_less((uint32_t)i, pad) ^ 1u) | ct_equal(content[len - 2u - i], pad);
        }
        content_len = most - pad;
        good &= (uint32_t)record_mac(&t->read, t->version, type, content, content_len, most, mac);
        good &= (uint32_t)urdos_same_octets(mac, &content[content_len], m);
        urdos_wipe(mac, sizeof(mac));
        if (good == 0u) {
            fail(t, URDOS_TLS11_ALERT_BAD_RECORD_MAC);
            return false;
        }
        t->read.sequence++;
        len = content_len;
    }
    if (len > t->fragment) {
        fail(t, URDOS_TLS11_ALERT_RECORD_OVERFLOW);
        return false;
    }
    switch (type) {
    case CONTENT_CCS:
        /* Clause 7.1: one byte of value 1, where the handshake expects it. */
        if (len != 1u || content[0] != 1u || t->step != STEP_CCS || t->hs_len != 0u) {
            fail(t, URDOS_TLS11_ALERT_UNEXPECTED_MESSAGE);
            return false;
        }
        t->read = t->pending_read;
        t->step = STEP_FINISHED;
        return true;
    case CONTENT_ALERT:
        if (len != 2u) {
            fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
            return false;
        }
        t->alert = content[1];
        if (content[0] == FATAL) {
            t->state = URDOS_TLS11_FAILED;
            t->cached_id_len = 0u;
            return false;
        }
        if (content[1] == URDOS_TLS11_ALERT_CLOSE_NOTIFY) {
            /* Clause 7.2.1: "The other party MUST respond with a close_notify alert of its own". */
            uint8_t alert[2] = { WARNING, URDOS_TLS11_ALERT_CLOSE_NOTIFY };

            if (!t->peer_closed && t->state != URDOS_TLS11_CLOSED) {
                (void)emit(t, CONTENT_ALERT, alert, sizeof(alert));
            }
            t->peer_closed = true;
            t->state = URDOS_TLS11_CLOSED;
        }
        return true;
    case CONTENT_HANDSHAKE:
        if (t->hs_len + len > hs_cap(t)) {
            fail(t, URDOS_TLS11_ALERT_INTERNAL_ERROR);
            return false;
        }
        memcpy(&hsb(t)[t->hs_len], content, len);
        t->hs_len = (uint16_t)(t->hs_len + len);
        /* The messages whole in what came, one after the other. */
        while (t->hs_len >= 4u) {
            uint8_t *hs = hsb(t);
            size_t message = 4u + (((size_t)hs[1] << 16) | ((size_t)hs[2] << 8) | hs[3]);

            if (message > hs_cap(t)) {
                fail(t, URDOS_TLS11_ALERT_DECODE_ERROR);
                return false;
            }
            if (t->hs_len < message) {
                break;
            }
            if (!handshake_message(t, hs, message)) {
                return false;
            }
            memmove(hs, &hs[message], t->hs_len - message);
            t->hs_len = (uint16_t)(t->hs_len - message);
        }
        return true;
    case CONTENT_APPLICATION:
        if (t->state == URDOS_TLS11_OPEN && t->app_len + len > sizeof(t->app) && t->config.buffer != NULL) {
            /* It waits in the buffer, decrypted, until it is read (urdos_tls11_take stops taking until then). */
            t->held_at = (uint16_t)(content - rec(t));
            t->held_len = (uint16_t)len;
            return true;
        }
        if (t->state != URDOS_TLS11_OPEN || t->app_len + len > sizeof(t->app)) {
            fail(t, URDOS_TLS11_ALERT_UNEXPECTED_MESSAGE);
            return false;
        }
        memcpy(&t->app[t->app_len], content, len);
        t->app_len = (uint16_t)(t->app_len + len);
        return true;
    default:
        /* Clause 6: "If a TLS implementation receives a record type it does not understand, it SHOULD just ignore it." */
        return true;
    }
}

/* ---- the session ---- */

static bool begin(urdos_tls11 *t, const urdos_tls11_config *config)
{
    if (config == NULL || config->random == NULL || (config->server && config->psk == NULL && config->rsa == NULL) ||
        (!config->server && (config->key_len == 0u || config->key_len > URDOS_TLS11_PSK_MAX || config->key == NULL))) {
        return false;
    }
    if (lowest_version(config) < URDOS_TLS11_VERSION_LOWEST || highest_version(config) > URDOS_TLS11_VERSION_1_2 ||
        lowest_version(config) > highest_version(config) ||
        (config->buffer != NULL && (config->buffer_len < URDOS_TLS11_BUFFER_FOR(URDOS_TLS11_FRAGMENT_DEFAULT) ||
                                    config->buffer_len > URDOS_TLS11_BUFFER_FOR(URDOS_TLS11_FRAGMENT_LARGE)))) {
        return false;
    }
    t->config = *config;
    if (config->fragment_default > fragment_room(t)) {
        return false;
    }
    if (config->buffer != NULL) {
        urdos_wipe(config->buffer, config->buffer_len);
    }
    t->state = URDOS_TLS11_HANDSHAKING;
    t->step = config->server ? STEP_CLIENT_HELLO : STEP_SERVER_HELLO;
    t->alert = URDOS_TLS11_ALERT_NONE;
    t->fragment = (config->fragment_default == 0u) ? URDOS_TLS11_FRAGMENT_DEFAULT : config->fragment_default;
    /*
     * The version the records carry until one is agreed: a client's ClientHello the lowest it supports, one of the "Typical
     * values" of RFC 5246 Appendix E.1 (TS 102 484's {3, 2} as before); a server answers in the one it agrees.
     */
    t->version = config->server ? highest_version(config) : lowest_version(config);
    mbedtls_md5_init(md5_of(t));
    mbedtls_sha1_init(sha1_of(t));
    mbedtls_sha256_init(sha256_of(t));
    if (mbedtls_md5_starts(md5_of(t)) != 0 || mbedtls_sha1_starts(sha1_of(t)) != 0 || mbedtls_sha256_starts(sha256_of(t), 0) != 0) {
        return false;
    }
    return config->server || client_hello(t);
}

bool urdos_tls11_start(urdos_tls11 *t, const urdos_tls11_config *config)
{
    memset(t, 0, sizeof(*t));
    return begin(t, config);
}

bool urdos_tls11_resume(urdos_tls11 *t, const urdos_tls11 *previous, const urdos_tls11_config *config)
{
    uint8_t id_len = previous->cached_id_len;
    uint8_t id[32];
    uint8_t secret[URDOS_TLS11_MASTER];
    uint16_t suite = previous->cached_suite;
    uint8_t version = previous->cached_version;
    bool ok;

    memcpy(id, previous->cached_id, sizeof(id));
    memcpy(secret, previous->cached_master, sizeof(secret));
    memset(t, 0, sizeof(*t));
    t->cached_id_len = id_len;
    memcpy(t->cached_id, id, sizeof(id));
    t->cached_suite = suite;
    t->cached_version = version;
    memcpy(t->cached_master, secret, sizeof(secret));
    urdos_wipe(secret, sizeof(secret));
    ok = begin(t, config);
    return ok;
}

bool urdos_tls11_session_get(const urdos_tls11 *t, urdos_tls11_session *out)
{
    memset(out, 0, sizeof(*out));
    /* fail() clears the identifier: "any connection terminated with a fatal alert MUST NOT be resumed" (RFC 5246 clause 7.2.2). */
    if (t->cached_id_len == 0u || t->cached_id_len > sizeof(out->id) || t->state == URDOS_TLS11_FAILED ||
        (t->state != URDOS_TLS11_OPEN && t->state != URDOS_TLS11_CLOSED)) {
        return false;
    }
    out->id_len = t->cached_id_len;
    memcpy(out->id, t->cached_id, t->cached_id_len);
    out->suite = t->cached_suite;
    out->version = t->cached_version;
    memcpy(out->master, t->cached_master, sizeof(out->master));
    return true;
}

bool urdos_tls11_resume_session(urdos_tls11 *t, const urdos_tls11_session *s, const urdos_tls11_config *config)
{
    urdos_tls11_session k;

    if (s == NULL || s->id_len == 0u || s->id_len > sizeof(k.id)) {
        return urdos_tls11_start(t, config);
    }
    /* `s` may lie inside the caller's state that `t` is: copied before `t` is cleared. */
    k = *s;
    memset(t, 0, sizeof(*t));
    t->cached_id_len = k.id_len;
    memcpy(t->cached_id, k.id, k.id_len);
    t->cached_suite = k.suite;
    t->cached_version = k.version;
    memcpy(t->cached_master, k.master, sizeof(k.master));
    urdos_wipe(&k, sizeof(k));
    return begin(t, config);
}

size_t urdos_tls11_take(urdos_tls11 *t, const uint8_t *in, size_t len)
{
    size_t at = 0u;
    unsigned guard;

    for (guard = 0u; at < len && guard < 4096u; guard++) {
        uint8_t *r = rec(t);
        size_t need;
        size_t take;

        if (t->state == URDOS_TLS11_FAILED || t->held_len != 0u) {
            break;
        }
        need = (t->in_len < HEADER) ? HEADER : HEADER + get16(&r[3]);
        take = (len - at < need - t->in_len) ? len - at : need - t->in_len;
        memcpy(&r[t->in_len], &in[at], take);
        t->in_len = (uint16_t)(t->in_len + take);
        at += take;
        if (t->in_len == HEADER) {
            size_t body = get16(&r[3]);

            /* Clause 6.2.1: {3, x}; a record larger than the card can take is record_overflow (clause 7.2.2). */
            if (r[1] != MAJOR || HEADER + body > rec_cap(t)) {
                t->in_len = 0u;
                fail(t, (r[1] != MAJOR) ? URDOS_TLS11_ALERT_PROTOCOL_VERSION : URDOS_TLS11_ALERT_RECORD_OVERFLOW);
                break;
            }
            if (body != 0u) {
                continue;
            }
        }
        if (t->in_len >= HEADER && t->in_len == HEADER + get16(&r[3])) {
            bool ok = record(t);

            /* A held application record keeps the buffer until it is read. */
            if (t->held_len == 0u) {
                t->in_len = 0u;
            }
            if (!ok) {
                break;
            }
        }
    }
    return at;
}

bool urdos_tls11_feed(urdos_tls11 *t, const uint8_t *in, size_t len)
{
    size_t n = urdos_tls11_take(t, in, len);

    return t->state != URDOS_TLS11_FAILED && n == len;
}

size_t urdos_tls11_pull(urdos_tls11 *t, uint8_t *out, size_t cap)
{
    size_t n = (t->out_len < cap) ? t->out_len : cap;

    memcpy(out, t->out, n);
    memmove(t->out, &t->out[n], t->out_len - n);
    t->out_len = (uint16_t)(t->out_len - n);
    return n;
}

bool urdos_tls11_send(urdos_tls11 *t, const uint8_t *data, size_t len)
{
    return t->state == URDOS_TLS11_OPEN && len != 0u && emit(t, CONTENT_APPLICATION, data, len);
}

size_t urdos_tls11_receive(urdos_tls11 *t, uint8_t *out, size_t cap)
{
    size_t n = (t->app_len < cap) ? t->app_len : cap;
    size_t m;

    memcpy(out, t->app, n);
    memmove(t->app, &t->app[n], t->app_len - n);
    t->app_len = (uint16_t)(t->app_len - n);
    /* Then a held record's plaintext, from the buffer; the buffer is free for the next record once it is all read. */
    m = (t->held_len < cap - n) ? t->held_len : cap - n;
    if (m != 0u) {
        memcpy(&out[n], &rec(t)[t->held_at], m);
        t->held_at = (uint16_t)(t->held_at + m);
        t->held_len = (uint16_t)(t->held_len - m);
        if (t->held_len == 0u) {
            t->in_len = 0u;
        }
    }
    return n + m;
}

bool urdos_tls11_close(urdos_tls11 *t)
{
    uint8_t alert[2] = { WARNING, URDOS_TLS11_ALERT_CLOSE_NOTIFY };

    if (t->state != URDOS_TLS11_OPEN) {
        return false;
    }
    t->state = URDOS_TLS11_CLOSED;
    return emit(t, CONTENT_ALERT, alert, sizeof(alert));
}

bool urdos_tls11_master(const urdos_tls11 *t, uint8_t out[URDOS_TLS11_MASTER])
{
    if (t->state != URDOS_TLS11_OPEN && t->state != URDOS_TLS11_CLOSED) {
        return false;
    }
    memcpy(out, t->master, URDOS_TLS11_MASTER);
    return true;
}

void urdos_tls11_wipe(urdos_tls11 *t)
{
    mbedtls_md5_free(md5_of(t));
    mbedtls_sha1_free(sha1_of(t));
    mbedtls_sha256_free(sha256_of(t));
    /* The caller's buffer held records in clear and the handshake's messages. */
    if (t->config.buffer != NULL) {
        urdos_wipe(t->config.buffer, t->config.buffer_len);
    }
    urdos_wipe(t, sizeof(*t));
}
