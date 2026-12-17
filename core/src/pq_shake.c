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
 * UrdOS: SHAKE128, SHAKE256, SHA3-256 and SHA3-512 (NIST FIPS 202 clauses 4 and 6) on the card's Keccak-f[1600]
 * (core/src/keccak.c, its state the 200 octets of FIPS 202 clause 3.1.2 in their order: lane (x, y) at octet
 * 8 (5y + x), little-endian), for ML-DSA and ML-KEM (urdos/pq.h). The sponge of FIPS 202 clause 4, Algorithm 8, with the
 * input XORed into the state octet by octet and pad10*1 (Algorithm 9) folded into the domain octet and a final 0x80.
 */
#include <string.h>

#include "urdos/pq.h"
#include "urdos/tuak.h"

void urdos_shake_init(urdos_shake *shake, uint8_t rate)
{
    memset(shake, 0, sizeof(*shake));
    shake->rate = rate;
}

void urdos_shake_absorb(urdos_shake *shake, const uint8_t *in, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        shake->state[shake->pos] ^= in[i];
        shake->pos++;
        if (shake->pos == shake->rate) {
            urdos_keccak_f1600(shake->state);
            shake->pos = 0u;
        }
    }
}

void urdos_shake_finish(urdos_shake *shake, uint8_t pad)
{
    /* The domain bits and the first 1 of pad10*1 at the next octet, its last 1 at the rate's last bit (FIPS 202 B.2). */
    shake->state[shake->pos] ^= pad;
    shake->state[shake->rate - 1u] ^= 0x80u;
    urdos_keccak_f1600(shake->state);
    shake->pos = 0u;
    shake->squeezing = true;
}

void urdos_shake_squeeze(urdos_shake *shake, uint8_t *out, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        if (shake->pos == shake->rate) {
            urdos_keccak_f1600(shake->state);
            shake->pos = 0u;
        }
        out[i] = shake->state[shake->pos];
        shake->pos++;
    }
}

static void one_shot(uint8_t rate, uint8_t pad, const uint8_t *in, size_t len, uint8_t *out, size_t out_len)
{
    urdos_shake shake;

    urdos_shake_init(&shake, rate);
    urdos_shake_absorb(&shake, in, len);
    urdos_shake_finish(&shake, pad);
    urdos_shake_squeeze(&shake, out, out_len);
    memset(&shake, 0, sizeof(shake));
}

void urdos_shake128(const uint8_t *in, size_t len, uint8_t *out, size_t out_len)
{
    one_shot((uint8_t)URDOS_SHAKE128_RATE, (uint8_t)URDOS_SHAKE_PAD, in, len, out, out_len);
}

void urdos_shake256(const uint8_t *in, size_t len, uint8_t *out, size_t out_len)
{
    one_shot((uint8_t)URDOS_SHAKE256_RATE, (uint8_t)URDOS_SHAKE_PAD, in, len, out, out_len);
}

void urdos_sha3_256(const uint8_t *in, size_t len, uint8_t out[32])
{
    one_shot((uint8_t)URDOS_SHA3_256_RATE, (uint8_t)URDOS_SHA3_PAD, in, len, out, 32u);
}

void urdos_sha3_512(const uint8_t *in, size_t len, uint8_t out[64])
{
    one_shot((uint8_t)URDOS_SHA3_512_RATE, (uint8_t)URDOS_SHA3_PAD, in, len, out, 64u);
}

bool urdos_pq_buffer_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    const urdos_pq_buffer *buffer = (const urdos_pq_buffer *)ctx;

    if ((size_t)at > buffer->len || len > buffer->len - (size_t)at) {
        return false;
    }
    memcpy(out, &buffer->bytes[at], len);
    return true;
}
