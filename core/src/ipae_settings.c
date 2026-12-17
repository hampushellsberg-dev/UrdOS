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
 * UrdOS: the IPAe's settings and the last mobile country
 * code, kept on the platform (urdos/ipae_settings.h).
 *
 * Kept apart from the chain (core/src/ipae.c) so that urdos-mkimage, the terminal's commands and the ESipa side read them
 * without the IPAe's TLS client.
 */
#include <string.h>

#include "urdos/ipae_settings.h"

static const uint32_t SETTING_MIN[] = {
#define X(number, name, member, min, max, def) (min),
    URDOS_IPAE_SETTINGS_TABLE(X)
#undef X
};
static const uint32_t SETTING_MAX[] = {
#define X(number, name, member, min, max, def) (max),
    URDOS_IPAE_SETTINGS_TABLE(X)
#undef X
};

void urdos_ipae_settings_default(urdos_ipae_settings *s)
{
#define X(number, name, member, min, max, def) s->member = (def);
    URDOS_IPAE_SETTINGS_TABLE(X)
#undef X
}

bool urdos_ipae_setting_get(const urdos_ipae_settings *s, uint8_t number, uint32_t *value)
{
    switch (number) {
#define X(n, name, member, min, max, def) \
    case (n):                             \
        *value = s->member;               \
        return true;
        URDOS_IPAE_SETTINGS_TABLE(X)
#undef X
    default:
        return false;
    }
}

bool urdos_ipae_setting_set(urdos_ipae_settings *s, uint8_t number, uint32_t value)
{
    switch (number) {
#define X(n, name, member, min, max, def) \
    case (n):                             \
        s->member = value;                \
        return true;
        URDOS_IPAE_SETTINGS_TABLE(X)
#undef X
    default:
        return false;
    }
}

urdos_ipae_settings_verdict urdos_ipae_settings_valid(const urdos_ipae_settings *s, uint8_t *setting)
{
    uint8_t n;
    uint32_t v = 0u;

    for (n = 0u; n < (uint8_t)URDOS_IPAE_SETTING_COUNT; n++) {
        (void)urdos_ipae_setting_get(s, n, &v);
        if (v < SETTING_MIN[n] || v > SETTING_MAX[n]) {
            *setting = n;
            return URDOS_IPAE_SETTINGS_OUT_OF_RANGE;
        }
    }
    /* The wait after a failure is never beyond the interval (core/src/ipae.c retry_seconds): a longer one is no setting. */
    if (s->retry_seconds > s->poll_seconds) {
        *setting = (uint8_t)URDOS_IPAE_SETTING_RETRY_SECONDS;
        return URDOS_IPAE_SETTINGS_NOT_CONSISTENT;
    }
    /* The poll while the network is lost is "a small 1min poll timer", shorter than the interval. */
    if (s->lost_poll_seconds > s->poll_seconds) {
        *setting = (uint8_t)URDOS_IPAE_SETTING_LOST_POLL_SECONDS;
        return URDOS_IPAE_SETTINGS_NOT_CONSISTENT;
    }
    return URDOS_IPAE_SETTINGS_FINE;
}

static void put24(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}

static uint32_t get24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}

void urdos_ipae_settings_encode(const urdos_ipae_settings *s, uint8_t out[URDOS_IPAE_SETTINGS_OCTETS])
{
    out[0] = URDOS_IPAE_SETTINGS_VERSION;
    put24(&out[1], s->first_seconds);
    put24(&out[4], s->poll_seconds);
    put24(&out[7], s->retry_seconds);
    put24(&out[10], s->wait_seconds);
    put24(&out[13], s->lost_poll_seconds);
    out[16] = (uint8_t)s->rollback_after;
    out[17] = (uint8_t)s->loss_attempts;
    out[18] = (uint8_t)s->flags;
}

bool urdos_ipae_settings_decode(const uint8_t *in, size_t len, urdos_ipae_settings *s)
{
    urdos_ipae_settings d;
    uint8_t setting = 0u;

    if (in == NULL || len != URDOS_IPAE_SETTINGS_OCTETS || in[0] != URDOS_IPAE_SETTINGS_VERSION) {
        return false;
    }
    d.first_seconds = get24(&in[1]);
    d.poll_seconds = get24(&in[4]);
    d.retry_seconds = get24(&in[7]);
    d.wait_seconds = get24(&in[10]);
    d.lost_poll_seconds = get24(&in[13]);
    d.rollback_after = in[16];
    d.loss_attempts = in[17];
    d.flags = in[18];
    /* A record the card would not have written (a value out of its range) is passed over, as an absent one is. */
    if (urdos_ipae_settings_valid(&d, &setting) != URDOS_IPAE_SETTINGS_FINE) {
        return false;
    }
    *s = d;
    return true;
}

void urdos_ipae_settings_read(const urdos_platform *platform, urdos_ipae_settings *s)
{
    uint8_t record[URDOS_IPAE_SETTINGS_OCTETS];
    size_t len = 0u;

    if (platform != NULL &&
        ((urdos_platform_get(platform, URDOS_PLATFORM_IPAE_SETTINGS, record, sizeof(record), &len) &&
          urdos_ipae_settings_decode(record, len, s)) ||
         (urdos_platform_get(platform, URDOS_PLATFORM_IPAE_SETTINGS_INITIAL, record, sizeof(record), &len) &&
          urdos_ipae_settings_decode(record, len, s)))) {
        return;
    }
    urdos_ipae_settings_default(s);
}

urdos_platform_error urdos_ipae_settings_put(urdos_platform *platform, const urdos_ipae_settings *s)
{
    uint8_t record[URDOS_IPAE_SETTINGS_OCTETS];
    uint8_t setting = 0u;

    if (urdos_ipae_settings_valid(s, &setting) != URDOS_IPAE_SETTINGS_FINE) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    urdos_ipae_settings_encode(s, record);
    return urdos_platform_put(platform, URDOS_PLATFORM_IPAE_SETTINGS, record, sizeof(record));
}

bool urdos_ipae_mcc_of(const uint8_t *place, size_t len, uint8_t mcc[2])
{
    if (place == NULL || len < 2u) {
        return false;
    }
    mcc[0] = place[0];
    mcc[1] = (uint8_t)(place[1] & 0x0Fu);
    return true;
}

bool urdos_ipae_mcc_last(const urdos_platform *platform, uint8_t mcc[2])
{
    uint8_t record[URDOS_IPAE_MCC_OCTETS];
    size_t len = 0u;

    if (platform == NULL || !urdos_platform_get(platform, URDOS_PLATFORM_IPAE_MCC, record, sizeof(record), &len) ||
        len != sizeof(record) || record[0] != URDOS_IPAE_MCC_VERSION || record[1] != 1u) {
        return false;
    }
    mcc[0] = record[2];
    mcc[1] = record[3];
    return true;
}

urdos_platform_error urdos_ipae_mcc_put(urdos_platform *platform, const uint8_t mcc[2])
{
    uint8_t record[URDOS_IPAE_MCC_OCTETS];

    record[0] = URDOS_IPAE_MCC_VERSION;
    record[1] = 1u;
    record[2] = mcc[0];
    record[3] = (uint8_t)(mcc[1] & 0x0Fu);
    return urdos_platform_put(platform, URDOS_PLATFORM_IPAE_MCC, record, sizeof(record));
}
