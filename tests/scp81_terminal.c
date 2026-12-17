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
 * UrdOS tests: the scripted terminal of the SCP81 tests (tests/scp81_terminal.h). The TERMINAL RESPONSEs are coded as TS
 * 102 223 v18.3 has them: Command details as the command had them (clause 6.8), Device identities terminal to UICC, the
 * Result, then for OPEN CHANNEL the Channel status ('38', channel 1 with its link established, clause 8.56), the Bearer
 * description and the Buffer size of the command (clause 6.6.27); for SEND DATA the Channel data length of the room left
 * (clause 6.6.30); for RECEIVE DATA the Channel data and the Channel data length of what is left (clause 6.6.29); for
 * TIMER MANAGEMENT the Timer identifier (clause 6.6.21). The events of clause 7.5: Data available with the Channel status
 * and the Channel data length, Channel status with "link dropped" (clause 8.56 byte 2 '05').
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "scp81_terminal.h"
#include "support.h"
#include "urdos/scp81.h"

scp81_rig srig;

static unsigned send_bytes(const uint8_t *apdu, size_t len)
{
    unsigned sw = run(apdu, len);

    srig.last_sw = sw;
    return sw;
}

/* An ENVELOPE or TERMINAL RESPONSE of `ins` with this data. */
static unsigned send_data(uint8_t ins, const uint8_t *data, size_t len)
{
    uint8_t apdu[300];

    if (len > 255u) {
        return 0u;
    }
    apdu[0] = 0x80u;
    apdu[1] = ins;
    apdu[2] = 0x00u;
    apdu[3] = 0x00u;
    apdu[4] = (uint8_t)len;
    memcpy(&apdu[5], data, len);
    return send_bytes(apdu, 5u + len);
}

static size_t put(uint8_t *into, size_t at, uint8_t tag, const uint8_t *value, size_t len)
{
    /* A151: srig.longer adds an octet of added information to Channel status and Channel data length. */
    size_t extra = (srig.longer && ((tag & 0x7Fu) == 0x37u || (tag & 0x7Fu) == 0x38u)) ? 1u : 0u;

    into[at++] = tag;
    if (len + extra > 0x7Fu) {
        into[at++] = 0x81u;
    }
    into[at++] = (uint8_t)(len + extra);
    memcpy(&into[at], value, len);
    if (extra != 0u) {
        into[at + len] = 0x5Au;
    }
    return at + len + extra;
}

/* The first object of a one-byte tag in a proactive command's objects (from after the Device identities). */
static bool object(const uint8_t *objects, size_t len, uint8_t tag, const uint8_t **value, size_t *value_len)
{
    size_t at = 0u;

    while (at + 2u <= len) {
        uint8_t t = (uint8_t)(objects[at] & 0x7Fu);
        size_t n = objects[at + 1u];
        size_t head = 2u;

        if (n == 0x81u && at + 3u <= len) {
            n = objects[at + 2u];
            head = 3u;
        }
        if (at + head + n > len) {
            return false;
        }
        if (t == tag) {
            *value = &objects[at + head];
            *value_len = n;
            return true;
        }
        at += head + n;
    }
    return false;
}

static unsigned answer_with(const uint8_t details[3], uint8_t result, bool has_additional, uint8_t additional, const uint8_t *more, size_t more_len)
{
    uint8_t data[300];
    size_t n = 0u;
    uint8_t devices[2] = { 0x82u, 0x81u };
    uint8_t res[2] = { result, additional };

    n = put(data, n, 0x81u, details, 3u);
    n = put(data, n, 0x82u, devices, 2u);
    n = put(data, n, 0x83u, res, has_additional ? 2u : 1u);
    if (more_len != 0u) {
        memcpy(&data[n], more, more_len);
        n += more_len;
    }
    return send_data(0x14u, data, n);
}

/* Octets that came from the far end; on a UDP channel one datagram (dropped when the queue is full). */
static void came(size_t got)
{
    if (got == 0u) {
        return;
    }
    if (srig.udp) {
        if (srig.datagrams >= sizeof(srig.datagram) / sizeof(srig.datagram[0])) {
            return;
        }
        srig.datagram[srig.datagrams++] = got;
    }
    srig.rx_len += got;
    srig.told = false;
}

/* What Data available and RECEIVE DATA see: the first datagram on UDP, the whole buffer on TCP. */
static size_t waiting(void)
{
    return (srig.udp && srig.datagrams != 0u) ? srig.datagram[0] : srig.rx_len;
}

static void fill_from_far_end(void)
{
    if (srig.channel != 0u && srig.later != NULL && !srig.silent) {
        came(srig.later(srig.ctx, &srig.rx[srig.rx_len], sizeof(srig.rx) - srig.rx_len));
    }
}

/* The command fetched, answered. */
static void answer(const uint8_t *c, size_t len)
{
    const uint8_t *details;
    const uint8_t *objects;
    size_t objects_len;
    uint8_t type;
    uint8_t more[300];
    size_t m = 0u;
    const uint8_t *v;
    size_t vl;

    /* 'D0' L '81 03' number type qualifier '82 02' source destination, then the objects. */
    if (len < 11u || c[0] != 0xD0u) {
        return;
    }
    details = (c[1] == 0x81u) ? &c[5] : &c[4];
    objects = details + 3u + 4u;
    objects_len = len - (size_t)(objects - c);
    type = details[1];
    srig.commands++;
    srig.of_type[type]++;
    switch (type) {
    case 0x40u: /* OPEN CHANNEL */
        srig.opens++;
        srig.open_len = (uint8_t)((objects_len < sizeof(srig.open_objects)) ? objects_len : sizeof(srig.open_objects));
        memcpy(srig.open_objects, objects, srig.open_len);
        if (srig.refuse_opens > 0u) {
            srig.refuse_opens--;
            (void)answer_with(details, 0x3Au, true, 0x00u, NULL, 0u);
            return;
        }
        if ((details[2] & 0x08u) != 0u) {
            /* A DNS server address request (clause 6.6.27.2): the servers, the channel. */
            static const uint8_t status[2] = { 0x81u, 0x00u };
            uint8_t k;

            m = put(more, m, 0x38u, status, 2u);
            for (k = 0u; k < srig.dns_servers; k++) {
                uint8_t address[5] = { 0x21u, 192u, 0u, 2u, (uint8_t)(53u + k) };

                m = put(more, m, 0x40u, address, 5u);
            }
            srig.channel = 1u;
            srig.udp = true;
            (void)answer_with(details, 0x00u, false, 0u, more, m);
            return;
        }
        {
            static const uint8_t status[2] = { 0x81u, 0x00u };
            const uint8_t *level = NULL;
            size_t level_len = 0u;
            const uint8_t *address = NULL;
            size_t address_len = 0u;

            (void)object(objects, objects_len, 0x3Cu, &level, &level_len);
            (void)object(objects, objects_len, 0x3Eu, &address, &address_len);
            srig.udp = level_len == 3u && level[0] == 0x01u;
            srig.port = (uint16_t)((level_len == 3u) ? (((unsigned)level[1] << 8) | level[2]) : 0u);
            srig.address_len = (uint8_t)((address_len <= sizeof(srig.address)) ? address_len : 0u);
            if (address != NULL && srig.address_len != 0u) {
                memcpy(srig.address, address, srig.address_len);
            }
            if (srig.opened != NULL && !srig.opened(srig.ctx, srig.udp, srig.address, srig.address_len, srig.port)) {
                (void)answer_with(details, 0x3Au, true, 0x00u, NULL, 0u);
                return;
            }
            m = put(more, m, 0x38u, status, 2u);
            if (object(objects, objects_len, 0x35u, &v, &vl)) {
                m = put(more, m, 0x35u, v, vl);
            }
            if (object(objects, objects_len, 0x39u, &v, &vl)) {
                m = put(more, m, 0x39u, v, vl);
            }
            srig.channel = 1u;
            srig.rx_len = 0u;
            srig.datagrams = 0u;
            srig.tx_len = 0u;
            srig.told = false;
            srig.dropped = false;
            srig.sends = 0u;
            (void)answer_with(details, 0x00u, false, 0u, more, m);
        }
        return;
    case 0x41u: /* CLOSE CHANNEL */
        srig.closes++;
        if (srig.channel != 0u && srig.closed != NULL) {
            srig.closed(srig.ctx);
        }
        srig.channel = 0u;
        srig.rx_len = 0u;
        srig.datagrams = 0u;
        srig.tx_len = 0u;
        srig.dropped = false;
        (void)answer_with(details, 0x00u, false, 0u, NULL, 0u);
        return;
    case 0x43u: /* SEND DATA */
        if (srig.channel == 0u || srig.dropped) {
            (void)answer_with(details, 0x3Au, true, 0x03u, NULL, 0u);
            return;
        }
        if (srig.udp && (details[2] & 0x01u) == 0u) {
            /* "store data in Tx buffer" (clause 6.4.30), sent with the next piece sent immediately. */
            if (object(objects, objects_len, 0x36u, &v, &vl) && vl <= sizeof(srig.tx) - srig.tx_len) {
                memcpy(&srig.tx[srig.tx_len], v, vl);
                srig.tx_len += vl;
                srig.stored++;
            }
        } else if (object(objects, objects_len, 0x36u, &v, &vl)) {
            size_t got = 0u;
            const uint8_t *sdu = v;
            size_t sdu_len = vl;

            srig.sends++;
            if (srig.udp && srig.tx_len != 0u && vl <= sizeof(srig.tx) - srig.tx_len) {
                memcpy(&srig.tx[srig.tx_len], v, vl);
                sdu = srig.tx;
                sdu_len = srig.tx_len + vl;
            }
            if (srig.udp) {
                srig.sdus++;
                srig.sdu_max = (sdu_len > srig.sdu_max) ? sdu_len : srig.sdu_max;
            }
            if (srig.exchange != NULL && !srig.silent) {
                got = srig.exchange(srig.ctx, srig.udp, sdu, sdu_len, &srig.rx[srig.rx_len], sizeof(srig.rx) - srig.rx_len);
            }
            srig.tx_len = 0u;
            came(got);
        }
        {
            uint8_t room = 0xFFu;

            m = put(more, m, 0x37u, &room, 1u);
        }
        (void)answer_with(details, 0x00u, false, 0u, more, m);
        if (!srig.udp && srig.drop_after != 0u && srig.sends >= srig.drop_after) {
            srig.drop_after = 0u;
            srig.dropped = true;
        }
        return;
    case 0x42u: /* RECEIVE DATA */
        if (srig.channel == 0u) {
            (void)answer_with(details, 0x3Au, true, 0x03u, NULL, 0u);
            return;
        }
        {
            size_t ask = 0u;
            size_t give;
            uint8_t left;

            if (object(objects, objects_len, 0x37u, &v, &vl) && vl == 1u) {
                ask = v[0];
            }
            /* A151: the card asks what the Data available told it, up to its own most. */
            if (srig.announce_owed) {
                size_t want = (srig.announced == 0u || srig.announced > URDOS_SCP81_RECEIVE_MAX) ? URDOS_SCP81_RECEIVE_MAX : srig.announced;

                srig.asked_checked++;
                if (ask != want) {
                    srig.asked_off++;
                }
                srig.announce_owed = false;
            }
            give = (ask < waiting()) ? ask : waiting();
            m = put(more, m, 0x36u, srig.rx, give);
            memmove(srig.rx, &srig.rx[give], srig.rx_len - give);
            srig.rx_len -= give;
            if (srig.udp && srig.datagrams != 0u) {
                /* What is left of this datagram; the next one is told by its own Data available. */
                srig.datagram[0] -= give;
                if (srig.datagram[0] == 0u) {
                    memmove(&srig.datagram[0], &srig.datagram[1], sizeof(srig.datagram[0]) * (srig.datagrams - 1u));
                    srig.datagrams--;
                    srig.told = false;
                    left = 0u;
                } else {
                    left = (uint8_t)((srig.datagram[0] > 0xFFu) ? 0xFFu : srig.datagram[0]);
                }
            } else {
                left = (uint8_t)((srig.rx_len > 0xFFu) ? 0xFFu : srig.rx_len);
            }
            m = put(more, m, 0x37u, &left, 1u);
            if (srig.rx_len == 0u) {
                srig.told = false;
            }
            (void)answer_with(details, 0x00u, false, 0u, more, m);
        }
        return;
    case 0x13u: /* SEND SHORT MESSAGE (the failure report of OMA SCWS V1.2.1 clause 14.3.2.8) */
        srig.sms_len = (uint8_t)((objects_len < sizeof(srig.sms)) ? objects_len : sizeof(srig.sms));
        memcpy(srig.sms, objects, srig.sms_len);
        srig.sms_destination = details[6];
        (void)answer_with(details, 0x00u, false, 0u, NULL, 0u);
        return;
    case 0x27u: /* TIMER MANAGEMENT */
        if (object(objects, objects_len, 0x24u, &v, &vl) && vl == 1u && v[0] >= 1u && v[0] <= 8u) {
            uint8_t id = v[0];
            const uint8_t *tv;
            size_t tl;

            if ((details[2] & 0x03u) == 0x00u && object(objects, objects_len, 0x25u, &tv, &tl) && tl == 3u) {
                unsigned h = (tv[0] & 0x0Fu) * 10u + (tv[0] >> 4);
                unsigned mi = (tv[1] & 0x0Fu) * 10u + (tv[1] >> 4);
                unsigned se = (tv[2] & 0x0Fu) * 10u + (tv[2] >> 4);

                srig.timer_left[id] = h * 3600u + mi * 60u + se;
                srig.timer_value[id] = srig.timer_left[id];
                srig.timer_starts[id]++;
            } else if ((details[2] & 0x03u) == 0x01u) {
                srig.timer_left[id] = 0u;
            }
            m = put(more, m, 0x24u, &id, 1u);
            (void)answer_with(details, 0x00u, false, 0u, more, m);
            return;
        }
        (void)answer_with(details, 0x32u, false, 0u, NULL, 0u);
        return;
    default:
        (void)answer_with(details, 0x00u, false, 0u, NULL, 0u);
        return;
    }
}

void scp81_rig_reset(void)
{
    scp81_exchange *exchange = srig.exchange;
    scp81_later *later = srig.later;
    scp81_opened *opened = srig.opened;
    scp81_closed *closed = srig.closed;
    void *ctx = srig.ctx;

    memset(&srig, 0, sizeof(srig));
    srig.exchange = exchange;
    srig.later = later;
    srig.opened = opened;
    srig.closed = closed;
    srig.ctx = ctx;
    srig.dns_servers = 1u;
    /* The OS's own SET UP EVENT LIST played as the terminal would (tests/support.h run_profile). */
    srig.last_sw = run_profile(TEST_MAXIMAL_PROFILE);
}

void scp81_rig_step(void)
{
    static const uint8_t devices[2] = { 0x82u, 0x81u };
    uint8_t data[300];
    size_t n = 0u;
    unsigned id = 0u;
    unsigned t;

    if ((srig.last_sw & 0xFF00u) == 0x9100u) {
        uint8_t fetch[5] = { 0x80u, 0x12u, 0x00u, 0x00u, (uint8_t)(srig.last_sw & 0xFFu) };
        uint8_t command[260];
        size_t len;

        if (send_bytes(fetch, sizeof(fetch)) != 0x9000u || out_len <= 2u) {
            srig.last_sw = 0x9000u;
            return;
        }
        len = out_len - 2u;
        memcpy(command, out, len);
        answer(command, len);
        return;
    }
    fill_from_far_end();
    if (srig.channel != 0u && srig.dropped) {
        /* Event download, Channel status (clause 7.5.11): the link dropped. */
        static const uint8_t list[1] = { 0x0Au };
        uint8_t status[2] = { (uint8_t)srig.channel, 0x05u };

        n = put(data, n, 0x99u, list, 1u);
        n = put(data, n, 0x82u, devices, 2u);
        n = put(data, n, 0xB8u, status, 2u);
        srig.events++;
        {
            uint8_t env[64];
            size_t e = put(env, 0u, 0xD6u, data, n);

            (void)send_data(0xC2u, env, e);
        }
        srig.channel = 0u;
        srig.rx_len = 0u;
        srig.datagrams = 0u;
        return;
    }
    if (srig.channel != 0u && srig.rx_len != 0u && !srig.told) {
        /* Event download, Data available (clause 7.5.10). */
        static const uint8_t list[1] = { 0x09u };
        uint8_t status[2] = { (uint8_t)(0x80u | srig.channel), 0x00u };
        uint8_t length = (uint8_t)((waiting() > 0xFFu) ? 0xFFu : waiting());
        uint8_t env[64];
        size_t e;

        n = put(data, n, 0x99u, list, 1u);
        n = put(data, n, 0x82u, devices, 2u);
        n = put(data, n, 0xB8u, status, 2u);
        n = put(data, n, 0xB7u, &length, 1u);
        e = put(env, 0u, 0xD6u, data, n);
        srig.events++;
        srig.told = true;
        srig.announced = length;
        srig.announce_owed = true;
        (void)send_data(0xC2u, env, e);
        return;
    }
    if (card.proactive.state == URDOS_PROACTIVE_IDLE) {
        for (t = 1u; t <= 8u; t++) {
            if (srig.timer_left[t] != 0u && (id == 0u || srig.timer_left[t] < srig.timer_left[id])) {
                id = t;
            }
        }
    }
    if (id != 0u && srig.idle >= 2u) {
        /* Time passes to the soonest timer's end: ENVELOPE (TIMER EXPIRATION), clause 7.4. */
        uint8_t timer = (uint8_t)id;
        uint8_t value[3] = { 0x00u, 0x00u, 0x00u };
        uint8_t env[64];
        size_t e;

        for (t = 1u; t <= 8u; t++) {
            if (t != id && srig.timer_left[t] != 0u) {
                srig.timer_left[t] = (srig.timer_left[t] > srig.timer_left[id]) ? srig.timer_left[t] - srig.timer_left[id] : 1u;
            }
        }
        srig.timer_left[id] = 0u;
        srig.expiries++;
        srig.idle = 0u;
        n = put(data, n, 0x82u, devices, 2u);
        n = put(data, n, 0xA4u, &timer, 1u);
        n = put(data, n, 0xA5u, value, 3u);
        e = put(env, 0u, 0xD7u, data, n);
        (void)send_data(0xC2u, env, e);
        return;
    }
    srig.idle++;
    {
        static const uint8_t status[5] = { 0x80u, 0xF2u, 0x00u, 0x0Cu, 0x00u };

        (void)send_bytes(status, 4u);
    }
}

unsigned scp81_rig_run(unsigned max, bool (*until)(void))
{
    unsigned i;

    for (i = 0u; i < max; i++) {
        if (until != NULL && until()) {
            return i;
        }
        scp81_rig_step();
    }
    return i;
}
