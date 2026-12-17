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

/* UrdOS: the Diffie-Hellman primitives on Curve25519 and secp256r1 from the pinned crypto library (vendor/README.md). */
#include <string.h>

#include "mbedtls/bignum.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
#include "mbedtls/platform_util.h"

#include "urdos/crypto.h"

typedef struct {
    urdos_bytes_source *source;
    void *context;
} blinding;

/* The library asks for bytes to blind a point multiplication with; without them it does not multiply. */
static int blind_bytes(void *context, unsigned char *out, size_t len)
{
    const blinding *b = (const blinding *)context;

    return (b->source != NULL && b->source(b->context, out, len)) ? 0 : MBEDTLS_ERR_ECP_RANDOM_FAILED;
}

bool urdos_x25519(const uint8_t private_key[URDOS_CURVE_KEY_LEN], const uint8_t their_public[URDOS_CURVE_KEY_LEN],
                  urdos_bytes_source *blind, void *blind_context, uint8_t my_public[URDOS_CURVE_KEY_LEN],
                  uint8_t shared[URDOS_CURVE_KEY_LEN])
{
    blinding b = { blind, blind_context };
    mbedtls_ecp_keypair mine;
    mbedtls_ecp_point theirs;
    mbedtls_mpi z;
    uint8_t public_out[URDOS_CURVE_KEY_LEN];
    uint8_t shared_out[URDOS_CURVE_KEY_LEN];
    size_t written = 0u;
    bool ok;

    mbedtls_ecp_keypair_init(&mine);
    mbedtls_ecp_point_init(&theirs);
    mbedtls_mpi_init(&z);
    /* RFC 7748 clause 5: the scalar is the 32 bytes with three bits cleared and one set; the library does that on reading. */
    ok = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_CURVE25519, &mine, private_key, URDOS_CURVE_KEY_LEN) == 0 &&
         mbedtls_ecp_mul(&mine.MBEDTLS_PRIVATE(grp), &mine.MBEDTLS_PRIVATE(Q), &mine.MBEDTLS_PRIVATE(d), &mine.MBEDTLS_PRIVATE(grp).G, blind_bytes, &b) == 0 &&
         mbedtls_ecp_point_write_binary(&mine.MBEDTLS_PRIVATE(grp), &mine.MBEDTLS_PRIVATE(Q), MBEDTLS_ECP_PF_UNCOMPRESSED, &written, public_out,
                                        sizeof(public_out)) == 0 &&
         written == sizeof(public_out) &&
         mbedtls_ecp_point_read_binary(&mine.MBEDTLS_PRIVATE(grp), &theirs, their_public, URDOS_CURVE_KEY_LEN) == 0 &&
         mbedtls_ecdh_compute_shared(&mine.MBEDTLS_PRIVATE(grp), &z, &theirs, &mine.MBEDTLS_PRIVATE(d), blind_bytes, &b) == 0 &&
         mbedtls_mpi_write_binary_le(&z, shared_out, sizeof(shared_out)) == 0;
    if (ok) {
        memcpy(my_public, public_out, sizeof(public_out));
        memcpy(shared, shared_out, sizeof(shared_out));
    }
    mbedtls_platform_zeroize(shared_out, sizeof(shared_out));
    mbedtls_mpi_free(&z);
    mbedtls_ecp_point_free(&theirs);
    mbedtls_ecp_keypair_free(&mine);
    return ok;
}

bool urdos_p256(const uint8_t private_key[URDOS_CURVE_KEY_LEN], const uint8_t *their_public, size_t their_public_len,
                urdos_bytes_source *blind, void *blind_context, uint8_t my_public[URDOS_P256_COMPRESSED_LEN],
                uint8_t shared[URDOS_CURVE_KEY_LEN])
{
    blinding b = { blind, blind_context };
    mbedtls_ecp_group curve;
    mbedtls_ecp_point mine;
    mbedtls_ecp_point theirs;
    mbedtls_mpi d;
    mbedtls_mpi z;
    uint8_t public_out[URDOS_P256_COMPRESSED_LEN];
    uint8_t shared_out[URDOS_CURVE_KEY_LEN];
    size_t written = 0u;
    bool ok;

    mbedtls_ecp_group_init(&curve);
    mbedtls_ecp_point_init(&mine);
    mbedtls_ecp_point_init(&theirs);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    ok = (their_public_len == URDOS_P256_COMPRESSED_LEN || their_public_len == URDOS_P256_UNCOMPRESSED_LEN) &&
         mbedtls_ecp_group_load(&curve, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
         mbedtls_mpi_read_binary(&d, private_key, URDOS_CURVE_KEY_LEN) == 0 &&
         /* SEC 1 v2 section 3.2.1: a private key is an integer in the interval 1 to n - 1. */
         mbedtls_ecp_check_privkey(&curve, &d) == 0 &&
         mbedtls_ecp_point_read_binary(&curve, &theirs, their_public, their_public_len) == 0 &&
         mbedtls_ecp_check_pubkey(&curve, &theirs) == 0 &&
         mbedtls_ecp_mul(&curve, &mine, &d, &curve.G, blind_bytes, &b) == 0 &&
         mbedtls_ecp_point_write_binary(&curve, &mine, MBEDTLS_ECP_PF_COMPRESSED, &written, public_out, sizeof(public_out)) == 0 &&
         written == sizeof(public_out) &&
         mbedtls_ecdh_compute_shared(&curve, &z, &theirs, &d, blind_bytes, &b) == 0 &&
         mbedtls_mpi_write_binary(&z, shared_out, sizeof(shared_out)) == 0;
    if (ok) {
        memcpy(my_public, public_out, sizeof(public_out));
        memcpy(shared, shared_out, sizeof(shared_out));
    }
    mbedtls_platform_zeroize(shared_out, sizeof(shared_out));
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&theirs);
    mbedtls_ecp_point_free(&mine);
    mbedtls_ecp_group_free(&curve);
    return ok;
}

/* The library's two ways of saying it had no memory, from its numbers and from its curves; any other refusal is about the key. */
static urdos_key_check checked(int result)
{
    if (result == 0) {
        return URDOS_KEY_USABLE;
    }
    return (result == MBEDTLS_ERR_MPI_ALLOC_FAILED || result == MBEDTLS_ERR_ECP_ALLOC_FAILED) ? URDOS_KEY_NOT_CHECKED : URDOS_KEY_NOT_ONE;
}

static urdos_key_check public_check(mbedtls_ecp_group_id curve_id, const uint8_t *key, size_t len)
{
    mbedtls_ecp_group curve;
    mbedtls_ecp_point point;
    int result;

    mbedtls_ecp_group_init(&curve);
    mbedtls_ecp_point_init(&point);
    result = mbedtls_ecp_group_load(&curve, curve_id);
    if (result == 0) {
        result = mbedtls_ecp_point_read_binary(&curve, &point, key, len);
    }
    if (result == 0) {
        /* For Curve25519 this is the list of https://cr.yp.to/ecdh.html#validate below the prime, which the library goes by before it multiplies. */
        result = mbedtls_ecp_check_pubkey(&curve, &point);
    }
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&curve);
    return checked(result);
}

urdos_key_check urdos_p256_public_check(const uint8_t *key, size_t len)
{
    if (key == NULL || (len != URDOS_P256_COMPRESSED_LEN && len != URDOS_P256_UNCOMPRESSED_LEN)) {
        return URDOS_KEY_NOT_ONE;
    }
    return public_check(MBEDTLS_ECP_DP_SECP256R1, key, len);
}

urdos_key_check urdos_x25519_public_check(const uint8_t key[URDOS_CURVE_KEY_LEN])
{
    if (key == NULL) {
        return URDOS_KEY_NOT_ONE;
    }
    return public_check(MBEDTLS_ECP_DP_CURVE25519, key, URDOS_CURVE_KEY_LEN);
}
