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
 * UrdOS: the IPAe's chain (urdos/ipae.h): trigger, date and time, name, channel, TLS, ESipa, close.
 *
 * One step at a time, each command issued from the IPAe's turn and judged by its outcome (TS 102 223 v18.3 clauses 6.4.15,
 * 6.4.21 and 6.4.27 to 6.4.31): the application never waits. A step whose command cannot be
 * issued because the slot is taken tries again at its next turn. The envelopes only note what came (an event, the
 * expiration of the timer): they run before their command is committed, and what they note is the same when the terminal
 * sends them again. The rest happens from the turns and the outcomes, which come after the commit.
 */
#include <string.h>

#include "internal.h"
#include "urdos/cat.h"
#include "urdos/crypto.h"
#include "urdos/ctlv.h"
#include "urdos/eim_codec.h"
#include "urdos/ipae.h"
#include "urdos/ipae_settings.h"
#include "urdos/package.h"
#include "urdos/tls_alert.h"
#include "urdos/tls_hooks.h"
#include "urdos/wipe.h"

/* Clause 8.27: '00' normal service, '01' limited service, '02' no service. */
#define LOCATION_NORMAL 0x00u
#define LOCATION_LIMITED 0x01u
#define LOCATION_NONE 0x02u
/* Clause 8.12.2: '04' = "No service". */
#define TERMINAL_NO_SERVICE 0x04u
/* Clause 8.12.11: '02' = "Channel closed", '03' = "Channel identifier not valid": the channel is gone. */
#define BIP_CHANNEL_CLOSED 0x02u
#define BIP_CHANNEL_NOT_VALID 0x03u
/* Clause 8.12.0: the general results of a permanent problem that is the terminal not doing the command as it is built. */
#define RESULT_BEYOND_CAPABILITIES 0x30u
#define RESULT_TYPE_NOT_UNDERSTOOD 0x31u
#define RESULT_DATA_NOT_UNDERSTOOD 0x32u
#define RESULT_REQUIRED_VALUES_MISSING 0x36u
#define RESULT_TERMINAL_UNABLE 0x20u
#define RESULT_BIP_PERMANENT 0x3Au
/* TS 101 220 v19 Table 7.23: '40' is the DNS server address tag (TS 102 223 v18.3 clause 8.104), '26' Date-Time and Time zone. */
#define TAG_DNS_SERVER_ADDRESS 0x40u
#define TAG_DATE_TIME 0x26u
/* The IMEI data object (TS 102 223 v18.3 clause 8.20; its tag '14', TS 101 220 v19 clause 7.2). */
#define TAG_IMEI 0x14u
/* Location information (TS 102 223 v18.3 clause 8.19), its tag '13' (TS 101 220 v19 Table 7.23). */
#define TAG_LOCATION_INFORMATION 0x13u
/* Clause 8.56 byte 3: bits 1 to 3 the channel identifier, bit 8 "Link established or Packet data service activated". */
#define CHANNEL_ID(b) ((uint8_t)((b) & 0x07u))
#define LINK_ESTABLISHED 0x80u

/*
 * Network Rejection ('12', TS 31.111 v19.4 clause 7.5.2) beside Location status, the network status event
 * chosen: it says that the network refused the registration, which Location status may not show (the
 * terminal can stay in limited service, or report nothing). Access Technology Change ('0B', clause 7.5.12)
 * is not asked: a change of technology leaves the service as Location status reports it, and nothing the
 * IPAe does turns on it. Data Connection Status Change ('1D', clause 7.5.25) is not asked: it reports PDP
 * and PDN contexts, the IPAe's own BIP channel's among them, which Channel status already gives the IPAe for
 * its channel. The runtime asks only for what the TERMINAL PROFILE offers (core/src/toolkit.c events_asked).
 */
static const uint8_t ipae_events[] = { URDOS_CAT_EVENT_LOCATION_STATUS, URDOS_CAT_EVENT_DATA_AVAILABLE, URDOS_CAT_EVENT_CHANNEL_STATUS,
                                       URDOS_CAT_EVENT_NETWORK_REJECTION };

/* No ESipa side: the default of a build,. */
static bool no_target(urdos_card *card, urdos_ipae_target *target)
{
    (void)card;
    (void)target;
    return false;
}

static const urdos_ipae_esipa no_esipa = { no_target, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
const urdos_ipae_esipa *urdos_ipae_esipa_ops = &no_esipa;

/* The card's TLS client (core/src/tls_client.c), with the card's random numbers (ipae_random below). */
const urdos_ipae_tls_ops urdos_ipae_tls_client = {
    urdos_tls_begin_with, urdos_tls_step, urdos_tls_put_input, urdos_tls_take_output, urdos_tls_write, urdos_tls_read,
    urdos_tls_close,      urdos_tls_why,  urdos_tls_end,       NULL,                  NULL,
};

static const urdos_ipae_tls_ops *tls_of(const urdos_ipae_esipa *e)
{
    return (e != NULL && e->tls != NULL) ? e->tls : &urdos_ipae_tls_client;
}

/*
 * The random numbers of the IPAe's TLS session: the card's generator. Its first draw of a card session replaces the
 * stored seed (card.c, urdos_card_random), and the IPAe's turns come after their command's commit, outside any
 * transaction: the draw goes in a transaction of the IPAe's own then, as the start's work does (urdos_card_own_begin).
 * A seed that is not replaced on the storage gives no random number: the generator goes, and nothing leaves the card.
 */
static bool ipae_random(void *context, uint8_t *out, size_t len)
{
    urdos_card *card = context;
    bool seeded;
    bool ok;

    if (card->random.seeded || card->platform == NULL) {
        return urdos_card_random(card, out, len) == URDOS_SW_OK;
    }
    if (!urdos_card_own_begin(card, &seeded)) {
        return false;
    }
    ok = urdos_card_random(card, out, len) == URDOS_SW_OK;
    if (!urdos_card_own_commit(card, seeded, ok)) {
        urdos_wipe(out, len);
        return false;
    }
    return true;
}

/* ---- the judgement of an answer: TS 102 223 v18.3 clause 8.12 ---- */

/*
 * Clause 8.12.11, row by row (all 17; any other value is read as '00' by urdos_cat_bip_error_of). The IPAe opens UDP and
 * TCP channels in client mode to an IPv4 address on the packet data service bearer: what says that the terminal cannot
 * give it that ('06' the transport level, '13' a channel that cannot be established permanently, '15' IPv6 only) or that
 * its bearer refuses it ('05' an unsuccessful authentication, which the IPAe offers nothing to change) is not worth trying
 * again; what may be different at the next poll is.
 */
static urdos_ipae_verdict bip_error_verdict(uint8_t error)
{
    switch (error) {
    case 0x05u: /* Security error (unsuccessful authentication) */
    case 0x06u: /* Requested UICC/terminal interface transport level not available */
    case 0x13u: /* Reserved by 3GPP (Channel cannot be established permanently) */
    case 0x15u: /* Reserved by 3GPP (IPv6 only allowed) */
        return URDOS_IPAE_CLOSE;
    case 0x00u: /* No specific cause can be given */
    case 0x01u: /* No channel available */
    case 0x02u: /* Channel closed */
    case 0x03u: /* Channel identifier not valid */
    case 0x04u: /* Requested buffer size not available */
    case 0x07u: /* Remote device is not reachable */
    case 0x08u: /* Service error */
    case 0x09u: /* Service identifier unknown */
    case 0x10u: /* Port not available (UICC and Terminal Server Mode, which the IPAe does not use) */
    case 0x11u: /* Launch parameters missing or incorrect (Terminal Server Mode) */
    case 0x12u: /* Application launch failed (Terminal Server Mode) */
    case 0x14u: /* Reserved by 3GPP (IPv4 only allowed): the IPAe asks for IPv4 */
    case 0x16u: /* Reserved by 3GPP (IPv6 not allowed due to IP layer failures) */
    default:
        return URDOS_IPAE_RETRY;
    }
}

urdos_ipae_verdict urdos_ipae_judge(uint8_t type, uint8_t general, bool has_additional, uint8_t additional)
{
    (void)type;
    switch (urdos_cat_result_class_of(general)) {
    case URDOS_CAT_RESULT_PERFORMED:
        return URDOS_IPAE_GO_ON;
    case URDOS_CAT_RESULT_TEMPORARY:
        /* "'2X' ... may be worth re-trying the command at a later opportunity"; with no service, once there is service. */
        if (general == RESULT_TERMINAL_UNABLE && has_additional && urdos_cat_terminal_problem_of(additional) == TERMINAL_NO_SERVICE) {
            return URDOS_IPAE_NO_SERVICE;
        }
        return URDOS_IPAE_RETRY;
    case URDOS_CAT_RESULT_PERMANENT:
        /* "'3X' ... not worth the UICC re-trying with an identical command ... the decision to retry lies with the application." */
        if (general == RESULT_BIP_PERMANENT) {
            return bip_error_verdict(urdos_cat_bip_error_of(has_additional ? additional : 0x00u));
        }
        if (general == RESULT_BEYOND_CAPABILITIES || general == RESULT_TYPE_NOT_UNDERSTOOD || general == RESULT_DATA_NOT_UNDERSTOOD
            || general == RESULT_REQUIRED_VALUES_MISSING) {
            return URDOS_IPAE_CLOSE;
        }
        return URDOS_IPAE_RETRY;
    case URDOS_CAT_RESULT_USER:
        /*
         * '1X' is "performed" by clause 8.12.0, but for a command of the IPAe it says the user ended it: clause 6.4.27.2 has
         * OPEN CHANNEL "aborted" on '10'. The attempt ends.
         */
    default:
        /* Reserved for 3GPP, and values clause 8.12.0 does not have ("All other values are reserved"). */
        return URDOS_IPAE_RETRY;
    }
}

uint32_t urdos_ipae_missing(const urdos_card *card)
{
    uint32_t missing = 0u;
    unsigned channels;

    if (!card->terminal.profile_received) {
        return URDOS_IPAE_MISSING_PROFILE;
    }
#define URDOS_IPAE_MECHANISM(bit, name, byte, offset)        \
    if (!urdos_terminal_offers(card, (byte), (offset))) {    \
        missing |= 1ul << (bit);                             \
    }
    URDOS_IPAE_MECHANISM_TABLE(URDOS_IPAE_MECHANISM)
#undef URDOS_IPAE_MECHANISM
    /* Byte 13 bits 6 to 8: the number of channels the terminal supports. */
    channels = (card->terminal.profile_len >= 13u) ? (unsigned)(card->terminal.profile[12] >> 5) : 0u;
    if (channels == 0u) {
        missing |= URDOS_IPAE_MISSING_CHANNELS;
    }
    return missing;
}

/* ---- time: clause 8.39, the fields of TS 23.040 v19 clause 9.2.3.11 ---- */

/* A semi-octet pair, the low one the first digit; a digit that is not one reads as 0 (clause 9.2.3.11). */
static unsigned semi(uint8_t octet)
{
    unsigned first = octet & 0x0Fu;
    unsigned second = (unsigned)(octet >> 4);

    return ((first > 9u) ? 0u : first) * 10u + ((second > 9u) ? 0u : second);
}

static bool leap(unsigned year)
{
    return (year % 4u == 0u && year % 100u != 0u) || year % 400u == 0u;
}

bool urdos_ipae_time(const uint8_t value[7], uint32_t *seconds)
{
    static const uint16_t before_month[12] = { 0u, 31u, 59u, 90u, 120u, 151u, 181u, 212u, 243u, 273u, 304u, 334u };
    unsigned year = 2000u + semi(value[0]);
    unsigned month = semi(value[1]);
    unsigned day = semi(value[2]);
    unsigned hour = semi(value[3]);
    unsigned minute = semi(value[4]);
    unsigned second = semi(value[5]);
    uint32_t days = 0u;
    int32_t zone = 0;
    unsigned y;
    int64_t total;

    /* The year has two digits: read as 2000 to 2099. */
    if (month < 1u || month > 12u || day < 1u || day > 31u || hour > 23u || minute > 59u || second > 59u) {
        return false;
    }
    for (y = 1970u; y < year; y++) {
        days += leap(y) ? 366u : 365u;
    }
    days += before_month[month - 1u] + (day - 1u);
    if (month > 2u && leap(year)) {
        days++;
    }
    /*
     * The time zone in quarters of an hour; bit 3 of its octet the sign (1: negative), the rest its two semi-octets.
     * 'FF' "indicates an unknown value" (TS 102 223 v18.3 clause 8.39): the time is then taken as UTC.
     */
    if (value[6] != 0xFFu) {
        zone = (int32_t)semi((uint8_t)(value[6] & 0xF7u)) * 15 * 60;
        if ((value[6] & 0x08u) != 0u) {
            zone = -zone;
        }
    }
    /* The time is local; UTC is the local time less the zone's difference. */
    total = (int64_t)days * 86400 + (int64_t)hour * 3600 + (int64_t)minute * 60 + (int64_t)second - zone;
    if (total <= 0 || total > (int64_t)UINT32_MAX) {
        return false;
    }
    *seconds = (uint32_t)total;
    return true;
}

/* ---- DNS: RFC 1035 clause 4.1 ---- */

#define DNS_HEADER 12u
#define DNS_TYPE_A 1u
#define DNS_TYPE_CNAME 5u
#define DNS_CLASS_IN 1u
/* Clause 2.3.4: labels 63 octets or less, names 255 octets or less. */
#define DNS_LABEL_MAX 63u
#define DNS_NAME_MAX 255u
/* The pointers one name may follow; each points before the one before it, so this is only the bound of the loop. */
#define DNS_POINTERS_MAX 32u

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((unsigned)p[0] << 8) | p[1]);
}

/* A name as RFC 1035 clause 3.1 has it (labels of letters, digits and hyphens are what the IPAe sends; any octet but '.' is a label's): the wire form. */
size_t urdos_ipae_dns_query(uint16_t id, const char *name, size_t name_len, uint8_t *out, size_t cap)
{
    size_t at = DNS_HEADER;
    size_t label = 0u;
    size_t i;

    if (name == NULL || out == NULL || name_len == 0u || name_len + 2u > DNS_NAME_MAX || cap < DNS_HEADER + name_len + 2u + 4u) {
        return 0u;
    }
    memset(out, 0, DNS_HEADER);
    out[0] = (uint8_t)(id >> 8);
    out[1] = (uint8_t)id;
    /* QR 0 (a query), OPCODE 0 (QUERY), RD 1 (clause 4.1.1: recursion desired); QDCOUNT 1. */
    out[2] = 0x01u;
    out[5] = 0x01u;
    for (i = 0u; i <= name_len; i++) {
        if (i == name_len || name[i] == '.') {
            size_t n = i - label;

            if (n == 0u || n > DNS_LABEL_MAX) {
                return 0u;
            }
            out[at] = (uint8_t)n;
            memcpy(&out[at + 1u], &name[label], n);
            at += 1u + n;
            label = i + 1u;
        }
    }
    out[at++] = 0x00u;
    out[at++] = 0x00u;
    out[at++] = DNS_TYPE_A;
    out[at++] = 0x00u;
    out[at++] = DNS_CLASS_IN;
    return at;
}

static uint8_t lower(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

/*
 * The name at `at` in the message, read through its pointers (clause 4.1.4) into `name` in wire form (labels and the
 * root's zero octet), its letters made lower case (clause 3.1: "compare labels in a case-insensitive manner"). *next is behind the
 * name where it stands. False when it does not end, points forward or to itself, or is longer than clause 2.3.4 allows.
 */
static bool dns_name(const uint8_t *m, size_t len, size_t at, uint8_t name[DNS_NAME_MAX], size_t *name_len, size_t *next)
{
    size_t n = 0u;
    unsigned pointers = 0u;
    bool jumped = false;
    size_t limit = len;

    while (at < limit) {
        uint8_t octet = m[at];

        if ((octet & 0xC0u) == 0xC0u) {
            size_t target;

            if (at + 1u >= len || pointers++ >= DNS_POINTERS_MAX) {
                return false;
            }
            target = ((size_t)(octet & 0x3Fu) << 8) | m[at + 1u];
            /* "a pointer to a prior occurance": one that does not point before itself cannot end. */
            if (target >= at) {
                return false;
            }
            if (!jumped) {
                *next = at + 2u;
                jumped = true;
            }
            limit = at;
            at = target;
            continue;
        }
        if ((octet & 0xC0u) != 0u) {
            /* "The 10 and 01 combinations are reserved for future use." */
            return false;
        }
        if (octet == 0u) {
            if (n + 1u > DNS_NAME_MAX) {
                return false;
            }
            name[n++] = 0u;
            *name_len = n;
            if (!jumped) {
                *next = at + 1u;
            }
            return true;
        }
        if (at + 1u + octet > limit || n + 1u + octet + 1u > DNS_NAME_MAX) {
            return false;
        }
        name[n++] = octet;
        {
            size_t k;

            for (k = 0u; k < octet; k++) {
                name[n++] = lower(m[at + 1u + k]);
            }
        }
        at += 1u + octet;
    }
    return false;
}

urdos_ipae_dns_result urdos_ipae_dns_answer(const uint8_t *m, size_t len, uint16_t id, const char *qname, size_t qname_len,
                                            uint8_t address[4], uint8_t *rcode)
{
    uint8_t asked[DNS_HEADER + DNS_NAME_MAX + 4u];
    uint8_t target[DNS_NAME_MAX];
    uint8_t owner[DNS_NAME_MAX];
    size_t asked_len = urdos_ipae_dns_query(id, qname, qname_len, asked, sizeof(asked));
    size_t target_len;
    size_t owner_len;
    size_t at;
    size_t next = 0u;
    size_t answers_at;
    unsigned answers;
    unsigned link;
    size_t i;

    if (m == NULL || len < DNS_HEADER || asked_len == 0u) {
        return URDOS_IPAE_DNS_MALFORMED;
    }
    *rcode = (uint8_t)(m[3] & 0x0Fu);
    /* Clause 4.1.1: the ID copied, QR 1, the OPCODE of the query. */
    if (get16(m) != id || (m[2] & 0x80u) == 0u || ((m[2] >> 3) & 0x0Fu) != 0u) {
        return URDOS_IPAE_DNS_MISMATCH;
    }
    if ((m[2] & 0x02u) != 0u) {
        return URDOS_IPAE_DNS_TRUNCATED;
    }
    if (*rcode != 0u) {
        return URDOS_IPAE_DNS_RCODE;
    }
    if (get16(&m[4]) != 1u) {
        return URDOS_IPAE_DNS_MISMATCH;
    }
    /* The question is the query's: its name (case aside), QTYPE A and QCLASS IN. */
    if (!dns_name(m, len, DNS_HEADER, target, &target_len, &next) || next + 4u > len) {
        return URDOS_IPAE_DNS_MALFORMED;
    }
    {
        uint8_t mine[DNS_NAME_MAX];
        size_t mine_len;
        size_t mine_next;

        if (!dns_name(asked, asked_len, DNS_HEADER, mine, &mine_len, &mine_next) || mine_len != target_len
            || memcmp(mine, target, target_len) != 0 || get16(&m[next]) != DNS_TYPE_A || get16(&m[next + 2u]) != DNS_CLASS_IN) {
            return URDOS_IPAE_DNS_MISMATCH;
        }
    }
    answers_at = next + 4u;
    answers = get16(&m[6]);
    /*
     * Every resource record of the answer section is whole (clause 4.1.3), before any is used, and an A record of class IN
     * is "A 32 bit Internet address" (clause 3.4.1): one of another length makes the message none.
     */
    at = answers_at;
    for (i = 0u; i < answers; i++) {
        if (!dns_name(m, len, at, owner, &owner_len, &next) || next + 10u > len || next + 10u + get16(&m[next + 8u]) > len) {
            return URDOS_IPAE_DNS_MALFORMED;
        }
        if (get16(&m[next]) == DNS_TYPE_A && get16(&m[next + 2u]) == DNS_CLASS_IN && get16(&m[next + 8u]) != 4u) {
            return URDOS_IPAE_DNS_MALFORMED;
        }
        at = next + 10u + get16(&m[next + 8u]);
    }
    /* The A record of the name, or of what its CNAME names, within URDOS_IPAE_CNAME_MAX links. */
    for (link = 0u; link <= URDOS_IPAE_CNAME_MAX; link++) {
        bool followed = false;

        at = answers_at;
        for (i = 0u; i < answers; i++) {
            uint16_t type;
            uint16_t klass;
            uint16_t rdlength;

            (void)dns_name(m, len, at, owner, &owner_len, &next);
            type = get16(&m[next]);
            klass = get16(&m[next + 2u]);
            rdlength = get16(&m[next + 8u]);
            if (klass == DNS_CLASS_IN && owner_len == target_len && memcmp(owner, target, target_len) == 0) {
                if (type == DNS_TYPE_A && rdlength == 4u) {
                    memcpy(address, &m[next + 10u], 4u);
                    return URDOS_IPAE_DNS_ADDRESS;
                }
                if (type == DNS_TYPE_CNAME && !followed) {
                    size_t ignored;
                    size_t cname_len;
                    uint8_t cname[DNS_NAME_MAX];

                    if (!dns_name(m, next + 10u + rdlength, next + 10u, cname, &cname_len, &ignored)) {
                        return URDOS_IPAE_DNS_MALFORMED;
                    }
                    memcpy(target, cname, cname_len);
                    target_len = cname_len;
                    followed = true;
                }
            }
            at = next + 10u + rdlength;
        }
        if (!followed) {
            break;
        }
    }
    return URDOS_IPAE_DNS_NO_ADDRESS;
}

bool urdos_ipae_tac(const uint8_t imei[8], uint8_t tac[4])
{
    uint8_t digits[16];
    unsigned i;

    /* Octet 3: type of identity '010' (IMEI) and, for 15 digits, the odd indication (TS 24.008 v19.5 Table 10.5.4). */
    if (imei == NULL || (imei[0] & 0x07u) != 0x02u || (imei[0] & 0x08u) == 0u) {
        return false;
    }
    digits[1] = (uint8_t)(imei[0] >> 4);
    for (i = 1u; i < 8u; i++) {
        digits[2u * i] = (uint8_t)(imei[i] & 0x0Fu);
        digits[2u * i + 1u] = (uint8_t)(imei[i] >> 4);
    }
    /* "each element shall consist of decimal digits only" (TS 23.003 v19.7 clause 6.2.1): TAC, SNR and the check or spare digit. */
    for (i = 1u; i <= 15u; i++) {
        if (digits[i] > 9u) {
            return false;
        }
    }
    for (i = 0u; i < 4u; i++) {
        tac[i] = (uint8_t)((digits[2u * i + 2u] << 4) | digits[2u * i + 1u]);
    }
    return true;
}

bool urdos_ipae_ipv4_literal(const char *name, size_t len, uint8_t address[4])
{
    unsigned part = 0u;
    unsigned value = 0u;
    unsigned digits = 0u;
    size_t i;

    if (name == NULL || len == 0u || len > 15u) {
        return false;
    }
    for (i = 0u; i <= len; i++) {
        if (i == len || name[i] == '.') {
            if (digits == 0u || part > 3u) {
                return false;
            }
            address[part++] = (uint8_t)value;
            value = 0u;
            digits = 0u;
            continue;
        }
        if (name[i] < '0' || name[i] > '9' || digits >= 3u) {
            return false;
        }
        value = value * 10u + (unsigned)(name[i] - '0');
        digits++;
        if (value > 255u) {
            return false;
        }
    }
    return part == 4u;
}

/* ---- the chain ---- */

static urdos_ipae *ipae_of(urdos_card *card)
{
    return &card->ipae;
}

static void why(urdos_ipae_why *w, uint8_t reason, uint8_t type, uint8_t general, uint8_t additional, uint8_t detail)
{
    memset(w, 0, sizeof(*w));
    w->reason = reason;
    w->type = type;
    w->general = general;
    w->additional = additional;
    w->detail = detail;
}

/* The TLS session ends, once, through the client it was begun with (its memory back to the arena). */
static void end_tls(urdos_ipae *p)
{
    if (p->tls_live) {
        p->tls_ops->end(&p->tls);
        p->tls_live = false;
    }
    p->draining = false;
    p->coap_begun = false;
    p->piece_len = 0u;
    p->datagram_ends = false;
    urdos_coap_finish(&p->coap);
}

/*
 * The DTLS session kept for resumption (card->ipae_resume, urdos/ipae.h; SGP.32 v1.3 clause 3.1.2.2). Only the
 * card's own client keeps and offers one (a test's double has no session to resume), only over CoAP with DTLS.
 */
static bool resumable(const urdos_ipae *p)
{
    return p->coaps && p->tls_live && p->tls_ops == &urdos_ipae_tls_client;
}

/* Which eIM a session is of: the digest of its port, its host and its TLS trust as the attempt holds them. */
static bool resume_key(const urdos_ipae *p, uint8_t key[URDOS_SHA256_LEN])
{
    uint8_t whom[3u + URDOS_IPAE_HOST_MAX + 1u + URDOS_SHA256_LEN];
    size_t n = 0u;
    bool ok;

    if (p->host_len > URDOS_IPAE_HOST_MAX || p->trust_len > sizeof(p->trust)) {
        return false;
    }
    whom[n++] = (uint8_t)(p->port >> 8);
    whom[n++] = (uint8_t)p->port;
    whom[n++] = p->host_len;
    memcpy(&whom[n], p->host, p->host_len);
    n += p->host_len;
    whom[n++] = p->trust_kind;
    ok = urdos_sha256(p->trust, p->trust_len, &whom[n]) && urdos_sha256(whom, n + URDOS_SHA256_LEN, key);
    urdos_wipe(whom, sizeof(whom));
    return ok;
}

static void resume_forget(urdos_card *card)
{
    uint8_t offered = card->ipae_resume.offered;
    uint8_t resumed = card->ipae_resume.resumed;

    urdos_wipe(&card->ipae_resume, sizeof(card->ipae_resume));
    card->ipae_resume.offered = offered;
    card->ipae_resume.resumed = resumed;
}

/*
 * At the session's begin: the SessionTicket extension offered (RFC 5077 clause 3.2), and the session kept when it is this
 * eIM's and younger than URDOS_IPAE_RESUME_SECONDS by the terminal's clock; one that is not is forgotten.
 */
static void resume_offer(urdos_card *card, urdos_ipae *p)
{
    urdos_ipae_resume *r = &card->ipae_resume;
    uint8_t key[URDOS_SHA256_LEN];
    bool mine;

    if (!resumable(p)) {
        return;
    }
    mine = r->held && resume_key(p, key) && memcmp(key, r->key, sizeof(key)) == 0;
    urdos_wipe(key, sizeof(key));
    if (mine && (p->now == 0u || r->since == 0u || p->now < r->since || p->now - r->since >= URDOS_IPAE_RESUME_SECONDS)) {
        mine = false;
        resume_forget(card);
    }
    if (urdos_tls_offer(&p->tls, mine ? r->kept : NULL, mine ? r->len : 0u) && r->offered < 0xFFu) {
        r->offered++;
    }
}

/* At the first OPEN of the session: its session kept in place of the one before (whichever eIM's that was). */
static void resume_keep(urdos_card *card, urdos_ipae *p)
{
    urdos_ipae_resume *r = &card->ipae_resume;
    size_t len;

    if (!resumable(p)) {
        return;
    }
    if (urdos_tls_resumed(&p->tls) && r->resumed < 0xFFu) {
        r->resumed++;
    }
    resume_forget(card);
    if (p->now == 0u || !resume_key(p, r->key)) {
        return;
    }
    len = urdos_tls_keep(&p->tls, URDOS_IPAE_TICKET_MAX, r->kept, sizeof(r->kept));
    if (len == 0u) {
        resume_forget(card);
        return;
    }
    r->len = (uint16_t)len;
    r->since = p->now;
    r->held = true;
}

/*
 * An attempt that ends for its TLS forgets the session (RFC 5246 clause 7.2.2: "Servers and clients MUST forget any
 * session-identifiers, keys, and secrets associated with a failed connection"); a timeout, a lost link, a refused OPEN
 * CHANNEL or an ESipa failure over an association closed in order leave it.
 */
static void resume_after(urdos_card *card, const urdos_ipae_why *w)
{
    if (w->reason == URDOS_IPAE_REASON_TLS && w->detail != (uint8_t)URDOS_TLS_REASON_TIMEOUT) {
        resume_forget(card);
    }
}

static void go(urdos_ipae *p, uint8_t step)
{
    p->step = step;
    p->issued = false;
    p->watching = false;
    p->watch_expired = false;
}

/*
 * The IPAe is closed for this CAT session: nothing more is issued until the next TERMINAL PROFILE, but the CLOSE CHANNEL of
 * a channel the terminal still holds for it.
 */
static void close_ipae(urdos_card *card, const urdos_ipae_why *w)
{
    urdos_ipae *p = ipae_of(card);

    resume_after(card, w);
    end_tls(p);
    p->closure = *w;
    p->last = *w;
    /* The listening channel is closed as well; the one of an injected session is that channel. */
    if (p->injecting) {
        p->listen_channel = 0u;
    }
    if (p->channel == 0u && p->listen_channel != 0u) {
        p->channel = p->listen_channel;
        p->listen_channel = 0u;
    }
    if (p->channel != 0u) {
        p->shutting = true;
        p->failing = true;
        go(p, URDOS_IPAE_EIM_CLOSE);
        return;
    }
    if (p->step != URDOS_IPAE_IDLE && p->step != URDOS_IPAE_CLOSED && urdos_ipae_esipa_ops->ended != NULL) {
        urdos_ipae_esipa_ops->ended(card, false);
    }
    go(p, URDOS_IPAE_CLOSED);
}

/*
 * An injected session is over (its channel back to LISTEN, or lost). It is no attempt of the poll: the timer,
 * the failures and the eIM rotation stay as they were (a connection to the listening port is none of the
 * eIM's retrievals); what its trigger owes (a direct download's SM-DP+) starts at once, as after an attempt.
 */
static void inject_end(urdos_card *card, bool ok)
{
    urdos_ipae *p = ipae_of(card);

    end_tls(p);
    p->channel = 0u;
    p->rx_len = 0u;
    p->failing = false;
    p->injecting = false;
    p->inject_read = false;
    if (urdos_ipae_esipa_ops->ended != NULL) {
        urdos_ipae_esipa_ops->ended(card, ok);
    }
    if (urdos_ipae_esipa_ops->hop_owed != NULL && urdos_ipae_esipa_ops->hop_owed(card)) {
        p->owed = true;
    }
    go(p, URDOS_IPAE_IDLE);
}

/* The attempt is over: the wait for the next one (the timer runs from the attempt's start, again after a failure). */
static void finish(urdos_card *card, bool ok)
{
    urdos_ipae *p = ipae_of(card);

    /* An injected session, or an attempt that is no poll (urdos_ipae_target.side_trip): the poll's timer and failures untouched. */
    if (p->injecting || p->side_trip) {
        p->side_trip = false;
        inject_end(card, ok);
        return;
    }
    end_tls(p);
    p->channel = 0u;
    p->rx_len = 0u;
    p->failing = false;
    if (urdos_ipae_esipa_ops->ended != NULL) {
        urdos_ipae_esipa_ops->ended(card, ok);
    }
    /* C23: the next part of a direct download starts at once (urdos_ipae_esipa.hop_owed). */
    if (urdos_ipae_esipa_ops->hop_owed != NULL && urdos_ipae_esipa_ops->hop_owed(card)) {
        p->owed = true;
    }
    if (ok) {
        p->failures = 0u;
        p->successes++;
        go(p, URDOS_IPAE_IDLE);
        return;
    }
    if (p->failures < 0xFFu) {
        p->failures++;
    }
    go(p, URDOS_IPAE_REARM);
}

/* The attempt failed: its channel closed first when there is one. */
static void fail(urdos_card *card, const urdos_ipae_why *w)
{
    urdos_ipae *p = ipae_of(card);

    resume_after(card, w);
    p->last = *w;
    end_tls(p);
    if (p->channel != 0u) {
        p->failing = true;
        go(p, URDOS_IPAE_EIM_CLOSE);
        return;
    }
    finish(card, false);
}

static void fail_reason(urdos_card *card, uint8_t reason, uint8_t type)
{
    urdos_ipae_why w;

    why(&w, reason, type, 0u, 0u, 0u);
    fail(card, &w);
}

/*
 * The IMEI of this CAT session held to the device last seen (urdos_ipae_device_seen), in a transaction of the card's own:
 * another device owes every Associated eIM StateChangeCause deviceChange (SGP.32 v1.3 clause 6.3.2.6). A store that does
 * not keep it changes nothing of the attempt: the notification is a MAY of clause 5.14.5.
 */
static void device_seen(urdos_card *card, const uint8_t imei[8])
{
    bool seeded;
    bool changed = false;
    bool ok;

    if (card->platform == NULL || !urdos_card_own_begin(card, &seeded)) {
        return;
    }
    ok = urdos_ipae_device_seen(card->platform, imei, &changed) == URDOS_PLATFORM_OK;
    (void)urdos_card_own_commit(card, seeded, ok);
}

/* A DNS server that did not give the address: the next one, or the attempt fails (defined with the outcomes below). */
static void dns_failed(urdos_card *card, const urdos_ipae_why *w);

/* The TLS session on the attempt's channel (defined with the outcomes below). */
static void begin_session(urdos_card *card);

/* Where the name is resolved, or how the attempt cannot go on without one. */
static void after_clock(urdos_card *card)
{
    urdos_ipae *p = ipae_of(card);

    /* An injected session has its connection, accepted on the listening channel: TLS at once. */
    if (p->injecting) {
        p->data_pending = false;
        p->available = 0u;
        p->link_dropped = false;
        begin_session(card);
        return;
    }
    if (p->resolved) {
        go(p, URDOS_IPAE_EIM_OPEN);
    } else if (p->dns_count > 0u) {
        p->dns_next = 0u;
        go(p, URDOS_IPAE_DNS_OPEN);
    } else if (!p->dns_asked && urdos_terminal_offers(card, 33u, 1u)) {
        go(p, URDOS_IPAE_DNS_ASK);
    } else {
        fail_reason(card, p->dns_asked ? URDOS_IPAE_REASON_NO_DNS_SERVER : URDOS_IPAE_REASON_NO_DNS_SOURCE, 0u);
    }
}

/*
 * The eIM's trustedPublicKeyDataTls as the policy reads it: the alternative put together again in card->ipae.trust, its
 * tag trustedEimPkTls [0] or trustedCertificateTls [1] (SGP.32 v1.3 clause 2.11.1.1.1, constructed: the PKIX types are
 * SEQUENCEs, and the module's AUTOMATIC TAGS tag them implicitly, X.690 (02/2021) clause 8.14.4) and its length before
 * the content the codec keeps, then urdos_tls_policy_trust_data, which classifies it and rewrites its tag to '30' for the
 * library. NO_TRUST: no entry, another kind, more than URDOS_IPAE_TRUST_MAX, or one the policy cannot use; RESOURCES: the
 * crypto library had no memory to look.
 */
static urdos_tls_reason take_trust(urdos_ipae *p, const urdos_ipae_target *target)
{
    urdos_der_out w;
    const uint8_t *whole;
    size_t len = 0u;
    uint8_t number;

    memset(&p->policy, 0, sizeof(p->policy));
    p->policy.identity = (uint8_t)URDOS_TLS_IDENTITY_RFC2818;
    p->trust_len = 0u;
    p->trust_content = 0u;
    p->trust_kind = (uint8_t)URDOS_EIM_KEY_ABSENT;
    /*
     * An RSP server's TLS: the CI keys the card holds, as their records, kept for the session and read into
     * keys at the check (urdos_ipae_tls_check). No record that the policy can use: no trust, no connection.
     */
    if (target->trust_kind == (uint8_t)URDOS_IPAE_TRUST_CI_KEYS) {
        if (target->trust == NULL || target->trust_len == 0u || target->trust_len > sizeof(p->trust) ||
            target->trust_len % URDOS_PLATFORM_CI_RECORD != 0u || target->rsp_role > (uint8_t)URDOS_TLS_ROLE_DS_TLS) {
            return URDOS_TLS_REASON_NO_TRUST;
        }
        memcpy(p->trust, target->trust, target->trust_len);
        p->trust_len = (uint16_t)target->trust_len;
        p->trust_kind = target->trust_kind;
        p->policy.trust = (uint8_t)URDOS_TLS_TRUST_CI_KEYS;
        p->policy.rsp_role = target->rsp_role;
        return URDOS_TLS_REASON_NONE;
    }
    if (target->trust_kind == (uint8_t)URDOS_EIM_KEY_PUBLIC) {
        number = 0u;
    } else if (target->trust_kind == (uint8_t)URDOS_EIM_KEY_CERTIFICATE) {
        number = 1u;
    } else {
        return URDOS_TLS_REASON_NO_TRUST;
    }
    if (target->trust == NULL || target->trust_len == 0u || target->trust_len > URDOS_IPAE_TRUST_MAX) {
        return URDOS_TLS_REASON_NO_TRUST;
    }
    urdos_der_out_begin(&w, p->trust, sizeof(p->trust));
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, number), target->trust, target->trust_len);
    whole = urdos_der_out_data(&w, &len);
    if (whole == NULL || len <= target->trust_len || len > sizeof(p->trust)) {
        urdos_wipe(p->trust, sizeof(p->trust));
        return URDOS_TLS_REASON_NO_TRUST;
    }
    /* The writer fills the end of its buffer (urdos/der_out.h): the alternative is moved to the front. */
    memmove(p->trust, whole, len);
    p->trust_len = (uint16_t)len;
    p->trust_content = (uint16_t)(len - target->trust_len);
    p->trust_kind = target->trust_kind;
    if (!urdos_tls_policy_trust_data(&p->policy, p->trust, len)) {
        return URDOS_TLS_REASON_RESOURCES;
    }
    return (p->policy.trust == (uint8_t)URDOS_TLS_TRUST_NOTHING) ? URDOS_TLS_REASON_NO_TRUST : URDOS_TLS_REASON_NONE;
}

/*
 * The check of the session: the card's policy with the CRLs the card holds for the eIM's TLS CA, platform item
 * EIM_TLS_CRL (SGP.32 v1.3 clause 2.7.3: "there SHALL be means ... to check the revocation status of this
 * Certificate either through CRL or OCSP", which UrdOS holds the IPAe to). The item is read when the chain is
 * there, onto the stack, and nothing of it is kept: a CRL is public, and one written with the image or a later
 * configuration is the one the next handshake reads. A damaged or absent item is no CRL: revocation not checked.
 */
urdos_tls_check_answer urdos_ipae_tls_check(void *context, const urdos_tls_peer *peer, const urdos_tls_der *chain, size_t count,
                                            uint8_t *alert, uint16_t *rule)
{
    urdos_card *card = context;
    urdos_ipae *p = ipae_of(card);
    urdos_tls_policy policy = p->policy;
    uint8_t crls[URDOS_IPAE_CRL_MAX];
    size_t len = 0u;

    /*
     * An RSP server's chain: the CI keys from their records kept at the attempt's start, as core/src/
     * rsp_session.c reads platform item CI_KEYS (curve, identifier length, identifier of 20 octets, the
     * point); the eIM's CRLs are not the CI's and are not given (the policy reads none under a CI key).
     */
    if (policy.trust == (uint8_t)URDOS_TLS_TRUST_CI_KEYS) {
        urdos_rsp_ci_key keys[URDOS_TLS_CI_KEYS_MAX];
        size_t held = p->trust_len / URDOS_PLATFORM_CI_RECORD;
        size_t i;

        held = (held > URDOS_TLS_CI_KEYS_MAX) ? URDOS_TLS_CI_KEYS_MAX : held;
        for (i = 0u; i < held; i++) {
            const uint8_t *record = &p->trust[i * URDOS_PLATFORM_CI_RECORD];

            memset(&keys[i], 0, sizeof(keys[i]));
            keys[i].key_id = &record[2];
            keys[i].key_id_len = (record[1] <= 20u) ? record[1] : 20u;
            keys[i].key.curve = record[0];
            memcpy(keys[i].key.point, &record[22], URDOS_RSP_PUBLIC_LEN);
        }
        policy.ci_keys = keys;
        policy.ci_count = held;
        return urdos_tls_policy_hook(&policy, peer, chain, count, alert, rule);
    }
    if (card->platform != NULL && urdos_platform_get(card->platform, URDOS_PLATFORM_EIM_TLS_CRL, crls, sizeof(crls), &len) && len != 0u) {
        policy.crls = crls;
        policy.crls_len = len;
    }
    return urdos_tls_policy_hook(&policy, peer, chain, count, alert, rule);
}

/* An attempt begins: the eIM from the ESipa side, then the timer for the next one. */
static void start(urdos_card *card)
{
    urdos_ipae *p = ipae_of(card);
    urdos_ipae_target target;

    memset(&target, 0, sizeof(target));
    p->owed = false;
    p->first_pending = false;
    p->attempts++;
    why(&p->last, URDOS_IPAE_REASON_NONE, 0u, 0u, 0u, 0u);
    p->resolved = false;
    p->rx_len = 0u;
    p->data_pending = false;
    p->available = 0u;
    p->link_dropped = false;
    p->now = 0u;
    p->request_whole = false;
    p->request_octets = 0u;
    p->ending = false;
    p->tls_opened = false;
    p->sni_retry = false;
    p->sni_dropped = false;
    p->side_trip = false;
    if (urdos_ipae_esipa_ops->target == NULL || !urdos_ipae_esipa_ops->target(card, &target) || target.host == NULL) {
        fail_reason(card, URDOS_IPAE_REASON_NO_EIM, 0u);
        return;
    }
    p->side_trip = target.side_trip;
    if (target.host_len == 0u || target.host_len > URDOS_IPAE_HOST_MAX) {
        fail_reason(card, URDOS_IPAE_REASON_HOST_TOO_LONG, 0u);
        return;
    }
    memcpy(p->host, target.host, target.host_len);
    p->host[target.host_len] = '\0';
    p->host_len = (uint8_t)target.host_len;
    p->port = target.port;
    /*
     * Over CoAP: the card's own DTLS client and an ESipa side with the
     * CoAP binding; a test double of the TLS client has no datagrams.
     */
    p->coaps = target.coaps;
    p->coap_begun = false;
    p->piece_len = 0u;
    p->datagram_ends = false;
    /* A404: the eIM injects on the association (urdos_ipae_target.coap_inject); its ESipa side takes it so. */
    p->coap_inject = target.coaps && target.coap_inject;
    p->inject_gone = false;
    if (p->coaps && (urdos_ipae_esipa_ops->request_body == NULL || urdos_ipae_esipa_ops->answer_coap == NULL ||
                     (p->coap_inject && urdos_ipae_esipa_ops->inject_coap == NULL) || tls_of(urdos_ipae_esipa_ops) != &urdos_ipae_tls_client)) {
        fail_reason(card, URDOS_IPAE_REASON_NO_EIM, 0u);
        return;
    }
    /*
     * No connection without server authentication (SGP.32 v1.3 clause 2.6.3.2): the entry's trust is read before any
     * command of the attempt, so that an entry without one opens no channel.
     */
    {
        urdos_tls_reason r = take_trust(p, &target);

        if (r != URDOS_TLS_REASON_NONE) {
            urdos_ipae_why w;

            why(&w, URDOS_IPAE_REASON_TLS, 0u, 0u, 0u, (uint8_t)r);
            fail(card, &w);
            return;
        }
    }
    if (urdos_ipae_ipv4_literal(p->host, p->host_len, p->address)) {
        p->resolved = true;
    } else {
        uint8_t probe[DNS_HEADER + URDOS_IPAE_HOST_MAX + 6u];

        if (urdos_ipae_dns_query(0u, p->host, p->host_len, probe, sizeof(probe)) == 0u) {
            fail_reason(card, URDOS_IPAE_REASON_HOST_INVALID, 0u);
            return;
        }
    }
    /* An attempt that is no poll leaves the poll's timer as it runs (no ARM). */
    go(p, p->side_trip ? URDOS_IPAE_CLOCK : URDOS_IPAE_ARM);
}

/*
 * ---- the listening IPAe (A75 ipaInjectHttps) ----
 *
 * SGP.32 v1.3 clause 3.1.1.2 (eIM Package Injection): "The eIM and IPA establish a secure connection as defined in
 * section 3.1.2", then "The eIM calls ESipa.TransferEimPackage function to the IPA"; "It is implementation specific how
 * this package is transferred from the eIM to the IPA using the underlying transport protocol" (its NOTE). An IPAe on
 * the UICC reaches the network by BIP alone, and BIP lets the UICC be a TCP server in UICC Server Mode only (TS 102 223
 * v18.3 clause 6.4.27.5: "The UICC acts as TCP server for a client application ... in the terminal. The terminal shall
 * listen on the localhost IP address ... at the TCP port given in the command": the eIM's connection reaches the port
 * through the device). The port is platform item EIM_INJECT_PORT: absent or 0, nothing is listened for and no command
 * of this part goes out. Clause 3.1.2.1: "only the eIM is authenticated by the IPA": the IPAe is the TLS client on the
 * accepted connection, the eIM's certificate held to the entry the ESipa side names (urdos_ipae_esipa.inject_target).
 */
static bool listen_port_of(const urdos_card *card, uint16_t *port)
{
    uint8_t v[2];
    size_t len = 0u;

    if (card->platform == NULL || !urdos_platform_get(card->platform, URDOS_PLATFORM_EIM_INJECT_PORT, v, sizeof(v), &len) || len != 2u) {
        return false;
    }
    *port = (uint16_t)(((unsigned)v[0] << 8) | v[1]);
    return *port != 0u;
}

/*
 * Whether the IPAe listens in this CAT session: a port, the terminal's "TCP, UICC in server mode" (TS 102 223 v18.3 clause 5.2
 * byte 17 bit 3) and CLOSE CHANNEL (byte 12 bit 2, for its way back to LISTEN), and an eIM that takes injection over HTTPS.
 */
static bool listen_wanted(urdos_card *card)
{
    const urdos_ipae_esipa *e = urdos_ipae_esipa_ops;
    urdos_ipae *p = ipae_of(card);

    return listen_port_of(card, &p->listen_port) && urdos_terminal_offers(card, 17u, 3u) && urdos_terminal_offers(card, 12u, 2u) &&
           e->inject_target != NULL && e->inject_request != NULL && e->inject_target(card, NULL);
}

/* The listening channel's record (card->bip.channels) set or cleared. */
static void listen_record(urdos_card *card, uint8_t channel, bool open, uint8_t status, uint8_t further)
{
    urdos_bip_channel *c = urdos_bip_channel_of(card, channel);

    if (c == NULL) {
        return;
    }
    memset(c, 0, sizeof(*c));
    if (open) {
        c->open = true;
        c->owner = URDOS_IPAE_OWNER;
        c->kind = (uint8_t)URDOS_BIP_UICC_SERVER;
        c->transport = URDOS_BIP_TRANSPORT_TCP_SERVER;
        c->status = status;
        c->further = further;
        c->buffer = URDOS_IPAE_BUFFER;
    }
}

/* The listening channel is no longer the IPAe's (closed, or the terminal said so). */
static void listen_lost(urdos_card *card)
{
    urdos_ipae *p = ipae_of(card);

    listen_record(card, p->listen_channel, false, 0u, 0u);
    p->listen_channel = 0u;
    p->listen_closed = false;
    p->inject_owed = false;
}

/*
 * An injected session begins on the connection the terminal accepted: the eIM's entry from the ESipa side (its name for the
 * certificate's check, its trust), the date and time for the certificate's validity, then TLS on the listening channel.
 * No entry to hold the connection to: it is closed back to LISTEN at once.
 */
static void start_inject(urdos_card *card)
{
    urdos_ipae *p = ipae_of(card);
    urdos_ipae_target target;
    urdos_tls_reason r;

    memset(&target, 0, sizeof(target));
    p->inject_owed = false;
    p->injecting = true;
    p->inject_read = false;
    p->injections++;
    why(&p->last, URDOS_IPAE_REASON_NONE, 0u, 0u, 0u, 0u);
    p->rx_len = 0u;
    p->data_pending = false;
    p->available = 0u;
    p->link_dropped = false;
    p->now = 0u;
    p->request_whole = false;
    p->request_octets = 0u;
    p->ending = false;
    p->tls_opened = false;
    p->sni_retry = false;
    p->sni_dropped = false;
    p->coaps = false;
    p->coap_inject = false;
    p->coap_begun = false;
    p->piece_len = 0u;
    p->datagram_ends = false;
    p->channel = p->listen_channel;
    if (!urdos_ipae_esipa_ops->inject_target(card, &target) || target.host == NULL || target.host_len == 0u ||
        target.host_len > URDOS_IPAE_HOST_MAX || target.coaps) {
        fail_reason(card, URDOS_IPAE_REASON_NO_EIM, 0u);
        return;
    }
    memcpy(p->host, target.host, target.host_len);
    p->host[target.host_len] = '\0';
    p->host_len = (uint8_t)target.host_len;
    p->port = p->listen_port;
    r = take_trust(p, &target);
    if (r != URDOS_TLS_REASON_NONE) {
        urdos_ipae_why w;

        why(&w, URDOS_IPAE_REASON_TLS, 0u, 0u, 0u, (uint8_t)r);
        fail(card, &w);
        return;
    }
    go(p, URDOS_IPAE_CLOCK);
}

/* The seconds of the wait after `failures` failed attempts: the retry, doubled each time, never beyond the interval. */
static uint32_t retry_seconds(uint8_t failures, const urdos_ipae_settings *set)
{
    uint32_t s = set->retry_seconds;
    uint8_t i;

    for (i = 1u; i < failures && s < set->poll_seconds; i++) {
        s *= 2u;
    }
    return (s > set->poll_seconds) ? set->poll_seconds : s;
}

/* Limited service and no service: the network is lost; a Network Rejection leaves the service limited. */
static bool lost(const urdos_ipae *p)
{
    return p->service == URDOS_IPAE_SERVICE_LIMITED || p->service == URDOS_IPAE_SERVICE_NONE;
}

/*
 * A Location information (a Location status event's, or PROVIDE LOCAL INFORMATION's) whose mobile country code is
 * not the last one kept, or the first one ever: kept on the platform (written only then, so that a power cycle
 * under the same country writes nothing and polls nothing), and an attempt owed when the setting asks for it. Not
 * written (the store refused): nothing is owed, and the next report tries again. Seen within an attempt (`start`
 * false: PROVIDE LOCAL INFORMATION's answer in the chain), that attempt is the poll the country asks for. An event
 * comes in its ENVELOPE's transaction; a proactive command's outcome is heard after its command committed, so the
 * write takes a transaction of the card's own there (urdos_card_own_begin, as the toolkit's own writes do).
 */
static void mcc_seen(urdos_card *card, const uint8_t *place, uint16_t len, bool start)
{
    urdos_ipae *p = ipae_of(card);
    urdos_ipae_settings set;
    uint8_t mcc[2];
    uint8_t last[2];
    urdos_platform_error error;
    bool own;
    bool seeded = false;

    if (card->platform == NULL || !urdos_ipae_mcc_of(place, len, mcc)) {
        return;
    }
    if (urdos_ipae_mcc_last(card->platform, last) && memcmp(last, mcc, sizeof(mcc)) == 0) {
        return;
    }
    own = !card->platform->tx.open;
    if (own && !urdos_card_own_begin(card, &seeded)) {
        return;
    }
    error = urdos_ipae_mcc_put(card->platform, mcc);
    if (own && !urdos_card_own_commit(card, seeded, error == URDOS_PLATFORM_OK)) {
        return;
    }
    if (error != URDOS_PLATFORM_OK) {
        return;
    }
    urdos_ipae_settings_read(card->platform, &set);
    if (start && (set.flags & URDOS_IPAE_SET_MCC_POLL) != 0u) {
        p->owed = true;
    }
}

/* What follows the IMEI at a CAT session's first attempt: the location, when no Location status of the session gave it. */
static uint8_t after_imei(const urdos_card *card, const urdos_ipae *p)
{
    return (!p->place_asked && !p->rplmn_known && urdos_terminal_offers(card, 4u, 7u)) ? (uint8_t)URDOS_IPAE_PLACE : (uint8_t)URDOS_IPAE_CLOCK;
}

/* The command of the step, when it has one and it is not out yet. False: the slot is taken (or the profile refuses it). */
static bool issue(urdos_card *card)
{
    urdos_ipae *p = ipae_of(card);
    const uint8_t owner = URDOS_IPAE_OWNER;
    urdos_ipae_settings set;

    /* The timers' seconds are the settings on the platform, read each time (urdos/ipae_settings.h). */
    urdos_ipae_settings_read(card->platform, &set);
    switch (p->step) {
    case URDOS_IPAE_ARM:
        return urdos_cat_timer(card, owner, 0x00u, URDOS_IPAE_TIMER, set.poll_seconds);
    case URDOS_IPAE_REARM:
        /* While the network is lost the timer is the lost poll's ("a small 1min poll timer"). */
        return urdos_cat_timer(card, owner, 0x00u, URDOS_IPAE_TIMER, lost(p) ? set.lost_poll_seconds : retry_seconds(p->failures, &set));
    case URDOS_IPAE_ARM_FIRST:
        return urdos_cat_timer(card, owner, 0x00u, URDOS_IPAE_TIMER, set.first_seconds);
    case URDOS_IPAE_YIELD:
    case URDOS_IPAE_DNS_WAIT:
        return urdos_cat_timer(card, owner, 0x00u, URDOS_IPAE_WATCH_TIMER, set.wait_seconds);
    case URDOS_IPAE_EIM_WAIT:
        /* Over DTLS and CoAP the wait is their retransmission timer's when one runs. */
        return urdos_cat_timer(card, owner, 0x00u, URDOS_IPAE_WATCH_TIMER, p->wait_seconds != 0u ? p->wait_seconds : set.wait_seconds);
    case URDOS_IPAE_PLACE:
        /* Command Qualifier '00': "Location Information (MCC, MNC, LAC/TAC, Cell ID)" (TS 102 223 v18.3 clause 8.6). */
        return urdos_cat_provide_local_information(card, owner, 0x00u);
    case URDOS_IPAE_CLOCK:
        return urdos_cat_provide_local_information(card, owner, 0x03u);
    case URDOS_IPAE_IMEI:
        /* Command Qualifier '01': "IMEI of the terminal" (TS 102 223 v18.3 clause 8.6). */
        return urdos_cat_provide_local_information(card, owner, 0x01u);
    case URDOS_IPAE_DNS_ASK:
        return urdos_cat_open_channel_dns(card, owner, URDOS_IPAE_BUFFER);
    case URDOS_IPAE_DNS_OPEN:
        return urdos_cat_open_channel(card, owner, URDOS_CAT_TRANSPORT_UDP_CLIENT_REMOTE, p->dns[p->dns_next], URDOS_IPAE_DNS_PORT,
                                      URDOS_IPAE_BUFFER);
    case URDOS_IPAE_DNS_SEND:
    case URDOS_IPAE_EIM_SEND:
        return urdos_cat_send_data(card, owner, p->channel, p->out, p->out_len);
    case URDOS_IPAE_DNS_RECEIVE:
    case URDOS_IPAE_EIM_RECEIVE: {
        uint8_t ask = (p->available == 0u || p->available > URDOS_IPAE_RECEIVE_MAX) ? (uint8_t)URDOS_IPAE_RECEIVE_MAX : p->available;

        return urdos_cat_receive_data(card, owner, p->channel, ask);
    }
    case URDOS_IPAE_EIM_CLOSE:
        /*
         * An injected session's connection is closed and the channel goes "back to TCP in LISTEN
         * state" (TS 102 223 v18.3 clause 6.4.28: "the UICC indicates in the command detail a
         * request to the terminal to close the TCP connection and go back to "TCP in LISTEN
         * state""); closed whole when the IPAe shuts or the terminal said "TCP in CLOSED state".
         */
        if (p->injecting && !p->shutting && !p->listen_closed) {
            return urdos_bip_close_channel(card, owner, p->channel, URDOS_BIP_CLOSE_TO_LISTEN, NULL);
        }
        if (p->injecting || p->channel == p->listen_channel) {
            return urdos_bip_close_channel(card, owner, p->channel, 0x00u, NULL);
        }
        return urdos_cat_close_channel(card, owner, p->channel);
    case URDOS_IPAE_DNS_ASK_CLOSE:
    case URDOS_IPAE_DNS_CLOSE:
        return urdos_cat_close_channel(card, owner, p->channel);
    case URDOS_IPAE_LISTEN_OPEN: {
        /* TS 102 223 v18.3 clause 6.6.27.5: Buffer size and the transport level, "TCP, UICC in server mode", and the port. */
        urdos_bip_open r;

        memset(&r, 0, sizeof(r));
        r.kind = (uint8_t)URDOS_BIP_UICC_SERVER;
        r.buffer = URDOS_IPAE_BUFFER;
        r.has_transport = true;
        r.transport = URDOS_BIP_TRANSPORT_TCP_SERVER;
        r.port = p->listen_port;
        return urdos_bip_open_channel(card, owner, &r);
    }
    case URDOS_IPAE_LISTEN_CLOSE:
        return urdos_bip_close_channel(card, owner, p->listen_channel, 0x00u, NULL);
    case URDOS_IPAE_EIM_OPEN:
        /* TS 102 223 v18.3 clause 8.59: '01' UDP for CoAP (SGP.32 v1.3 clause 3.1.2.2), '02' TCP for HTTPS. */
        return urdos_cat_open_channel(card, owner, p->coaps ? URDOS_CAT_TRANSPORT_UDP_CLIENT_REMOTE : URDOS_CAT_TRANSPORT_TCP_CLIENT_REMOTE,
                                      p->address, p->port, URDOS_IPAE_BUFFER);
    default:
        return false;
    }
}

/* Octets that came for the TLS session, handed to it as far as it takes them; the rest waits in rx. */
static void feed_tls(urdos_ipae *p)
{
    size_t taken;

    if (p->rx_len == 0u) {
        return;
    }
    taken = p->tls_ops->put_input(&p->tls, p->rx, p->rx_len);
    if (taken > p->rx_len) {
        taken = p->rx_len;
    }
    memmove(p->rx, &p->rx[taken], p->rx_len - taken);
    p->rx_len = (uint16_t)(p->rx_len - taken);
    if (p->coaps && p->rx_len == 0u && p->datagram_ends) {
        /* The datagram is all in the session: it reads it whole (urdos/tls_client.h, DTLS). */
        p->datagram_ends = false;
        urdos_tls_datagram_end(&p->tls);
    }
}

/* The seconds of a retransmission timer in milliseconds, at least one (TIMER MANAGEMENT's resolution, clause 8.38). */
static uint16_t timer_seconds(uint32_t ms)
{
    uint32_t s = (ms + 999u) / 1000u;

    return (uint16_t)(s == 0u ? 1u : (s > 3600u ? 3600u : s));
}

/* The session wants octets from the eIM: those that wait first, then RECEIVE DATA, or the wait for Data available. */
static void want_input(urdos_ipae *p)
{
    p->wait_seconds = 0u;
    if (p->coaps) {
        /*
         * DTLS's timer while the handshake waits for a flight (RFC 6347 clause 4.2.4), CoAP's while a Confirmable request
         * waits for its ACK (RFC 7252 clause 4.2): the watchdog runs it, and its expiry sends again (urdos_ipae_coaps_expired).
         */
        uint32_t ms = urdos_tls_timer(&p->tls);

        if (ms == 0u && p->coap_begun) {
            ms = urdos_coap_timer(&p->coap);
        }
        p->wait_seconds = ms != 0u ? timer_seconds(ms) : 0u;
    }
    if (p->data_pending || p->available != 0u) {
        go(p, URDOS_IPAE_EIM_RECEIVE);
    } else {
        go(p, URDOS_IPAE_EIM_WAIT);
    }
}

/* The watchdog of a wait over DTLS and CoAP ran out: the timer it stood for has its expiry. False: none ran (no data). */
static bool coaps_expired(urdos_ipae *p)
{
    if (!p->coaps || !p->tls_live || p->wait_seconds == 0u) {
        return false;
    }
    if (urdos_tls_timer(&p->tls) != 0u) {
        urdos_tls_expire(&p->tls);
        return true;
    }
    if (p->coap_begun && urdos_coap_timer(&p->coap) != 0u) {
        (void)urdos_coap_expire(&p->coap);
        return true;
    }
    return false;
}

/*
 * What ESipa answered (urdos_ipae_esipa.answer or answer_coap), for the slice that called it. True: the turn goes on;
 * false: it ended (a yield, a failure).
 */
static bool answered(urdos_card *card, urdos_ipae *p, urdos_ipae_answer a)
{
    switch (a) {
    case URDOS_IPAE_ANSWER_MORE:
        return true;
    case URDOS_IPAE_ANSWER_NEXT:
        p->request_whole = false;
        p->request_octets = 0u;
        return true;
    case URDOS_IPAE_ANSWER_MORE_YIELD:
        go(p, URDOS_IPAE_YIELD);
        return false;
    case URDOS_IPAE_ANSWER_NEXT_YIELD:
        p->request_whole = false;
        p->request_octets = 0u;
        go(p, URDOS_IPAE_YIELD);
        return false;
    case URDOS_IPAE_ANSWER_END:
        p->ending = true;
        return true;
    default:
        fail_reason(card, URDOS_IPAE_REASON_ESIPA, 0u);
        return false;
    }
}

/*
 * ESipa over CoAP on the open DTLS session (SGP.32 v1.3 clauses 3.1.2.2 and 6.2): one slice. A piece of
 * the response's payload not yet handed on goes first (the next message waits: coap_in holds it); then
 * a message to send (an ACK due, the request's next block: one record, one datagram); then the end of
 * an exchange; then a new request; then a message of the eIM, read whole (a record longer than coap_in
 * is no message of the size asked: RFC 7959 clause 2.4). True: the turn goes on; false: it ended.
 */
static bool coap_slice(urdos_card *card, urdos_ipae *p, const urdos_ipae_esipa *e)
{
    size_t n;
    urdos_coap_state st;

    if (p->piece_len != 0u) {
        size_t wanted = (e->want != NULL) ? e->want(card) : SIZE_MAX;
        size_t give = p->piece_len < wanted ? p->piece_len : wanted;
        urdos_ipae_answer a = e->answer_coap(card, &p->coap_in[p->piece_at], give, false, 0u);

        p->piece_at = (uint16_t)(p->piece_at + give);
        p->piece_len = (uint16_t)(p->piece_len - give);
        return answered(card, p, a);
    }
    n = urdos_coap_next(&p->coap, p->out, sizeof(p->out), (uint16_t)(p->attempts * 7919u + p->request_octets));
    if (n != 0u) {
        p->request_octets = (uint16_t)(p->request_octets + 1u);
        if (urdos_tls_write(&p->tls, p->out, n) != n) {
            urdos_ipae_why w;

            why(&w, URDOS_IPAE_REASON_TLS, 0u, 0u, 0u, (uint8_t)URDOS_TLS_REASON_RESOURCES);
            fail(card, &w);
            return false;
        }
        return true;
    }
    st = urdos_coap_state_of(&p->coap);
    if (p->coap_begun && (st == URDOS_COAP_DONE || st == URDOS_COAP_FAILED)) {
        uint8_t code = urdos_coap_code(&p->coap);

        p->coap_begun = false;
        urdos_coap_finish(&p->coap);
        if (st == URDOS_COAP_FAILED) {
            fail_reason(card, URDOS_IPAE_REASON_ESIPA, 0u);
            return false;
        }
        if (!answered(card, p, e->answer_coap(card, NULL, 0u, true, code))) {
            return false;
        }
        p->request_whole = false;
        return true;
    }
    if (!p->coap_begun) {
        size_t len = 0u;
        const uint8_t *body = e->request_body(card, &len);

        if (body == NULL || len == 0u) {
            /* Nothing is to be asked: the session ends as ESipa says. */
            p->ending = true;
            return true;
        }
        p->coap_begun = urdos_coap_begin(&p->coap, p->host, p->host_len, urdos_ipae_ipv4_literal(p->host, p->host_len, p->address),
                                         p->port, body, len);
        if (!p->coap_begun) {
            fail_reason(card, URDOS_IPAE_REASON_ESIPA, 0u);
            return false;
        }
        p->request_whole = true;
        return true;
    }
    n = urdos_tls_read(&p->tls, p->coap_in, sizeof(p->coap_in));
    if (n != 0u) {
        const uint8_t *piece = NULL;
        size_t piece_len = 0u;

        if (urdos_tls_record_left(&p->tls) != 0u) {
            fail_reason(card, URDOS_IPAE_REASON_ESIPA, 0u);
            return false;
        }
        (void)urdos_coap_take(&p->coap, p->coap_in, n, &piece, &piece_len);
        if (piece_len != 0u) {
            p->piece_at = (uint16_t)(piece - p->coap_in);
            p->piece_len = (uint16_t)piece_len;
        }
        return true;
    }
    if (p->rx_len > 0u) {
        feed_tls(p);
    } else {
        want_input(p);
    }
    return true;
}

/*
 * A404, ipaInjectCoaps, SGP.32 v1.3 clauses 3.1.1.2, 5.14.4, 6.2: a piece of the eIM's request handed to ESipa
 * (urdos_ipae_esipa.inject_coap); the request whole, its answer to the server: 2.04 with the
 * TransferEimPackageResponse, piggybacked when it is composed in this slice. ESipa taking no new request: 5.03, and the
 * association ends once the server is idle (inject_gone). True: the turn goes on; false: it ended (a yield, a failure).
 */
static bool inject_piece(urdos_card *card, urdos_ipae *p, const urdos_ipae_esipa *e, const urdos_coap_server_got *got)
{
    urdos_ipae_answer a;

    if (got->begin && e->inject_coap(card, NULL, 0u, true, false) != URDOS_IPAE_ANSWER_MORE) {
        urdos_coap_server_refuse(&p->server, URDOS_COAP_SERVER_REFUSE_UNAVAILABLE);
        p->inject_gone = true;
        return true;
    }
    a = e->inject_coap(card, got->piece, got->piece_len, false, got->whole);
    switch (a) {
    case URDOS_IPAE_ANSWER_MORE:
        if (got->whole) {
            /* No answer to a whole request: the server refuses it (5.03) and nothing more is taken. */
            urdos_coap_server_refuse(&p->server, URDOS_COAP_SERVER_REFUSE_UNAVAILABLE);
            p->inject_gone = true;
        }
        return true;
    case URDOS_IPAE_ANSWER_NEXT:
    case URDOS_IPAE_ANSWER_NEXT_YIELD: {
        size_t len = 0u;
        const uint8_t *body = (e->request_body != NULL) ? e->request_body(card, &len) : NULL;

        /* Clause 6.2 after 6.1.1: the 200 of the HTTP binding is the 2.04 (Changed) of a POST (RFC 7252 clause 5.9.1.4). */
        if (body == NULL || !urdos_coap_server_respond(&p->server, URDOS_COAP_CODE(2u, 4u), body, len)) {
            fail_reason(card, URDOS_IPAE_REASON_ESIPA, 0u);
            return false;
        }
        if (e->inject_coap(card, NULL, 0u, false, false) != URDOS_IPAE_ANSWER_MORE) {
            p->inject_gone = true;
        }
        if (a == URDOS_IPAE_ANSWER_NEXT_YIELD) {
            go(p, URDOS_IPAE_YIELD);
            return false;
        }
        return true;
    }
    case URDOS_IPAE_ANSWER_END:
        /* Nothing is answered (a package whose REFRESH comes first): the association ends. */
        p->ending = true;
        return true;
    default:
        fail_reason(card, URDOS_IPAE_REASON_ESIPA, 0u);
        return false;
    }
}

/*
 * A404: one slice of the association on which the eIM injects (urdos/coap_server.h). A message the server
 * owes goes first (one record, one datagram); ESipa taking no more and the server idle, the association
 * ends as served; then a message of the eIM, read whole into coap_in: a longer record is read to its end
 * and refused with 4.13 (RFC 7959 clause 2.9.3), its head kept. True: the turn goes on; false: it ended.
 */
static bool server_slice(urdos_card *card, urdos_ipae *p, const urdos_ipae_esipa *e)
{
    urdos_coap_server *s = &p->server;
    urdos_coap_server_got got;
    /*
     * The answer is given in the slice that took the request whole (inject_piece), so it always goes piggybacked or as a
     * Non-confirmable response: the server's separate response, and its timer, are not used here (no random part).
     */
    size_t n = urdos_coap_server_next(s, p->out, sizeof(p->out), 0u);
    bool cut;

    if (n != 0u) {
        if (urdos_tls_write(&p->tls, p->out, n) != n) {
            urdos_ipae_why w;

            why(&w, URDOS_IPAE_REASON_TLS, 0u, 0u, 0u, (uint8_t)URDOS_TLS_REASON_RESOURCES);
            fail(card, &w);
            return false;
        }
        return true;
    }
    if (p->inject_gone && urdos_coap_server_idle(s)) {
        p->ending = true;
        return true;
    }
    n = urdos_tls_read(&p->tls, p->coap_in, sizeof(p->coap_in));
    if (n == 0u) {
        if (p->rx_len > 0u) {
            feed_tls(p);
        } else {
            want_input(p);
        }
        return true;
    }
    cut = urdos_tls_record_left(&p->tls) != 0u;
    while (urdos_tls_record_left(&p->tls) != 0u && urdos_tls_read(&p->tls, p->out, sizeof(p->out)) != 0u) {
        /* The rest of the record passed over: each read takes it nearer its end. */
    }
    urdos_coap_server_take(s, p->coap_in, n, cut, &got);
    return got.body ? inject_piece(card, p, e, &got) : true;
}

/*
 * A session that ended (FAILED, CLOSED) with octets still to go: one SEND DATA of them (as much as one takes; the rest at
 * the next turn the same way), then the end. False when nothing waits. `w`: why a FAILED one ended, kept over the send.
 */
static bool drain(urdos_ipae *p, const urdos_ipae_why *w)
{
    size_t n = p->tls_ops->take_output(&p->tls, p->out, sizeof(p->out));

    if (n == 0u) {
        return false;
    }
    p->out_len = (uint16_t)n;
    p->draining = true;
    if (w != NULL) {
        p->drain = *w;
    } else {
        why(&p->drain, URDOS_IPAE_REASON_NONE, 0u, 0u, 0u, 0u);
    }
    go(p, URDOS_IPAE_EIM_SEND);
    return true;
}

/*
 * The slices of TLS and ESipa that need no command; bounded, and the next turn goes on where this one stopped:
 * a turn whose slices ran out with the session still running yields (no STATUS gives it its next turn).
 */
#define RUN_SLICES 8u

static void run_session(urdos_card *card)
{
    urdos_ipae *p = ipae_of(card);
    const urdos_ipae_esipa *e = urdos_ipae_esipa_ops;
    unsigned slice;

    for (slice = 0u; slice < RUN_SLICES && p->step == URDOS_IPAE_EIM_RUN; slice++) {
        urdos_tls_state state = p->tls_ops->step(&p->tls);
        size_t n;

        switch (state) {
        case URDOS_TLS_WANT_OUTPUT:
            n = p->tls_ops->take_output(&p->tls, p->out, sizeof(p->out));
            if (n > 0u) {
                p->out_len = (uint16_t)n;
                go(p, URDOS_IPAE_EIM_SEND);
            }
            break;
        case URDOS_TLS_WANT_INPUT:
            if (p->rx_len > 0u) {
                feed_tls(p);
            } else {
                want_input(p);
            }
            break;
        case URDOS_TLS_WANT_STEP:
            /*
             * A slice of work was done and more is left: a TIMER MANAGEMENT of the watchdog,
             * whose TERMINAL RESPONSE is the next slice's turn (no STATUS; no MORE TIME).
             */
            go(p, URDOS_IPAE_YIELD);
            return;
        case URDOS_TLS_OPEN:
            if (!p->tls_opened) {
                resume_keep(card, p);
            }
            p->tls_opened = true;
            if (p->ending) {
                p->tls_ops->close(&p->tls);
                break;
            }
            /*
             * The ESipa side works in the ISD-R's buffers: while a device's IPAd holds them, nothing is handed
             * either way, and the session yields; its octets wait in the TLS session.
             */
            if (e->ready != NULL && !e->ready(card)) {
                go(p, URDOS_IPAE_YIELD);
                return;
            }
            if (p->coaps) {
                if (!(p->coap_inject ? server_slice(card, p, e) : coap_slice(card, p, e))) {
                    return;
                }
                break;
            }
            /*
             * An injected session reverses HTTP's roles over the same TLS session: the eIM's request is read
             * first (ESipa.TransferEimPackage, SGP.32 v1.3 clause 5.14.4: "Function Provider Entity: IPA"), then
             * the IPA's response is written as a request is, and the session ends (one function per connection).
             */
            if (p->injecting && !p->inject_read) {
                n = p->tls_ops->read(&p->tls, p->out, sizeof(p->out));
                if (n == 0u) {
                    if (p->rx_len > 0u) {
                        feed_tls(p);
                    } else {
                        want_input(p);
                    }
                    break;
                }
                switch ((e->inject_request != NULL) ? e->inject_request(card, p->out, n) : URDOS_IPAE_ANSWER_FAILED) {
                case URDOS_IPAE_ANSWER_MORE:
                    break;
                case URDOS_IPAE_ANSWER_MORE_YIELD:
                    go(p, URDOS_IPAE_YIELD);
                    return;
                case URDOS_IPAE_ANSWER_NEXT:
                    p->inject_read = true;
                    p->request_whole = false;
                    p->request_octets = 0u;
                    break;
                case URDOS_IPAE_ANSWER_NEXT_YIELD:
                    p->inject_read = true;
                    p->request_whole = false;
                    p->request_octets = 0u;
                    go(p, URDOS_IPAE_YIELD);
                    return;
                case URDOS_IPAE_ANSWER_END:
                    p->ending = true;
                    break;
                default:
                    fail_reason(card, URDOS_IPAE_REASON_ESIPA, 0u);
                    return;
                }
                break;
            }
            if (p->injecting && p->request_whole) {
                /* The response is all handed to TLS: close_notify, then the channel back to LISTEN. */
                p->ending = true;
                break;
            }
            if (!p->request_whole) {
                n = (e->request != NULL) ? e->request(card, p->out, sizeof(p->out)) : 0u;
                if (n == 0u) {
                    p->request_whole = true;
                    /* A request of no octet: nothing is to be asked, and the session ends as ESipa says. */
                    p->ending = p->request_octets == 0u;
                    break;
                }
                p->request_octets = (uint16_t)(p->request_octets + n);
                if (n > sizeof(p->out) || p->tls_ops->write(&p->tls, p->out, n) != n) {
                    urdos_ipae_why w;

                    why(&w, URDOS_IPAE_REASON_TLS, 0u, 0u, 0u, (uint8_t)URDOS_TLS_REASON_RESOURCES);
                    fail(card, &w);
                    return;
                }
                break;
            }
            /*
             * The ESipa side may take less than a record holds (a segment of a bound profile package at a time), or
             * nothing new while it works on what it holds; what TLS keeps waits there for the next slice.
             */
            {
                size_t cap = sizeof(p->out);
                size_t wanted = (e->want != NULL) ? e->want(card) : SIZE_MAX;

                if (wanted == 0u) {
                    n = 0u;
                } else {
                    if (wanted < cap) {
                        cap = wanted;
                    }
                    n = p->tls_ops->read(&p->tls, p->out, cap);
                    if (n == 0u) {
                        if (p->rx_len > 0u) {
                            feed_tls(p);
                        } else {
                            want_input(p);
                        }
                        break;
                    }
                }
            }
            switch ((e->answer != NULL) ? e->answer(card, (n > 0u) ? p->out : NULL, n) : URDOS_IPAE_ANSWER_FAILED) {
            case URDOS_IPAE_ANSWER_MORE:
                break;
            case URDOS_IPAE_ANSWER_NEXT:
                p->request_whole = false;
                p->request_octets = 0u;
                break;
            case URDOS_IPAE_ANSWER_MORE_YIELD:
                go(p, URDOS_IPAE_YIELD);
                return;
            case URDOS_IPAE_ANSWER_NEXT_YIELD:
                p->request_whole = false;
                p->request_octets = 0u;
                go(p, URDOS_IPAE_YIELD);
                return;
            case URDOS_IPAE_ANSWER_END:
                p->ending = true;
                break;
            default:
                fail_reason(card, URDOS_IPAE_REASON_ESIPA, 0u);
                return;
            }
            break;
        case URDOS_TLS_CLOSED:
            /* The close_notify that answers the eIM's (RFC 5246 clause 7.2.1) goes out before the channel closes. */
            if (drain(p, NULL)) {
                return;
            }
            /* An eIM that injected closes when it is done; the server idle, that is the association's end. */
            if (!p->ending && !(p->coap_inject && urdos_coap_server_idle(&p->server))) {
                /* The eIM closed before ESipa had its answer: no session as ESipa has it. */
                fail_reason(card, URDOS_IPAE_REASON_ESIPA, 0u);
                return;
            }
            end_tls(p);
            why(&p->last, URDOS_IPAE_REASON_DONE, 0u, 0u, 0u, 0u);
            go(p, URDOS_IPAE_EIM_CLOSE);
            return;
        case URDOS_TLS_FAILED:
        default: {
            urdos_ipae_why w;
            uint8_t alert = 0u;
            uint16_t rule = 0u;

            why(&w, URDOS_IPAE_REASON_TLS, 0u, 0u, 0u, (uint8_t)p->tls_ops->why(&p->tls, &alert, &rule));
            w.additional = alert;
            /*
             * SGP.32 v1.3 clause 2.6.5: "If the eIM Server replies with a fatal-level alert different from
             * unrecognized_name(112), the IPA SHALL retry the TLS handshake without sending the Server Name indication
             * extension" (page 26). Once in an attempt, in its handshake, and only when the ClientHello carried the
             * extension (a host that is an address literal has none, RFC 6066 clause 3); unrecognized_name ends it.
             */
            if (w.detail == (uint8_t)URDOS_TLS_REASON_ALERT && alert != (uint8_t)URDOS_TLS_AD_UNRECOGNIZED_NAME && !p->tls_opened &&
                !p->sni_dropped && !p->injecting && !urdos_ipae_ipv4_literal(p->host, p->host_len, p->address)) {
                p->sni_retry = true;
            }
            /* The fatal alert that names the cause (RFC 5246 clause 7.2.2) goes out before the channel closes. */
            if (drain(p, &w)) {
                return;
            }
            fail(card, &w);
            return;
        }
        }
    }
    if (p->step == URDOS_IPAE_EIM_RUN) {
        go(p, URDOS_IPAE_YIELD);
    }
}

/* Its turn: the step's command when it has one, the session's slices when it has none. */
static void ipae_run(urdos_card *card)
{
    urdos_ipae *p = ipae_of(card);

    if (!urdos_ipae_active(card) || p->step == URDOS_IPAE_CLOSED) {
        return;
    }
    if (p->step == URDOS_IPAE_IDLE && !card->toolkit.list_owed
        && ((card->toolkit.registered >> URDOS_CAT_EVENT_DATA_AVAILABLE) & 1u) == 0u) {
        /*
         * The terminal did not take the event list (clause 6.4.16: "with any other result no event is reported"): without
         * Data available nothing that comes on a channel would be read. The runtime does not send the list again in this
         * CAT session, so the IPAe closes for it, with the reason.
         */
        urdos_ipae_why w;

        why(&w, URDOS_IPAE_REASON_EVENT_LIST, URDOS_CAT_SET_UP_EVENT_LIST, 0u, 0u, 0u);
        close_ipae(card, &w);
        return;
    }
    if (p->step == URDOS_IPAE_IDLE) {
        /*
         * Clause 3.8.5's triggers: the Location status event and the timer's expiration start an attempt at the next
         * turn, never STATUS. The first one of a CAT session: the first Location status with normal service, or the
         * expiry of the timer started at the session's start. None starts while the terminal has no normal service.
         */
        /*
         * A connection accepted on the listening channel goes first (the eIM waits on
         * it); it needs no service of the network (the terminal's localhost, TS 102 223
         * v18.3 clause 6.4.27.5). A trigger owed meanwhile stays owed for the next turn.
         */
        /*
         * While the terminal's RSP session is open (an LPAd's or an IPAd's, urdos_isdr_terminal_holds) the IPAe
         * starts no session of its own: an injected connection, a trigger and a lost poll stay owed, the timer as it
         * was, and the first turn after the terminal's session ended starts them (the hold is looked at every turn).
         */
        bool held = urdos_isdr_terminal_holds(card);

        if (!held && p->inject_owed && p->listen_channel != 0u) {
            start_inject(card);
        } else if (p->listen_closed && p->listen_channel != 0u) {
            go(p, URDOS_IPAE_LISTEN_CLOSE);
        } else if (held && (p->owed || p->inject_owed)) {
            p->holds_seen = (uint8_t)((p->holds_seen < 0xFFu) ? p->holds_seen + 1u : p->holds_seen);
        } else if (p->owed && p->service != URDOS_IPAE_SERVICE_LIMITED && p->service != URDOS_IPAE_SERVICE_NONE) {
            start(card);
        } else if (p->owed) {
            /*
             * A trigger while the network is lost is an attempt that failed for lack of service, counted
             * in RAM (card->ipae_loss); the timer is armed again with the lost poll's seconds. At
             * loss_attempts of them the ESipa side runs the Profile Rollback when one is granted, else
             * the Fallback Mechanism when a Fallback Profile is there, else nothing and the polls go on.
             */
            urdos_ipae_settings set;

            p->owed = false;
            p->first_pending = false;
            p->attempts++;
            why(&p->last, URDOS_IPAE_REASON_NO_SERVICE, 0u, 0u, 0u, 0u);
            urdos_ipae_settings_read(card->platform, &set);
            if (card->ipae_loss.count < 0xFFu) {
                card->ipae_loss.count++;
            }
            if (set.loss_attempts != 0u && card->ipae_loss.count >= set.loss_attempts) {
                card->ipae_loss.count = 0u;
                if (card->ipae_loss.acted < 0xFFu) {
                    card->ipae_loss.acted++;
                }
                if (urdos_ipae_esipa_ops->lost != NULL) {
                    (void)urdos_ipae_esipa_ops->lost(card, set.flags);
                }
            }
            p->lost_timer_due = false;
            finish(card, false);
        }
        if (p->step == URDOS_IPAE_IDLE && lost(p) && p->lost_timer_due && !p->issued) {
            /* The network just went: the next attempt's timer is the lost poll's. */
            p->lost_timer_due = false;
            go(p, URDOS_IPAE_REARM);
        }
        if (p->step == URDOS_IPAE_IDLE && p->first_pending && !p->first_asked && !p->armed && !p->issued) {
            p->first_asked = true;
            go(p, URDOS_IPAE_ARM_FIRST);
        }
        /*
         * The listening channel: looked at once per CAT session, after its first attempt; no port, no
         * command. Its OPEN CHANNEL refused, or the channel lost, there is none until the next CAT session.
         */
        if (p->step == URDOS_IPAE_IDLE && !p->issued && !p->listen_asked && p->listen_channel == 0u && p->attempts > 0u &&
            !p->first_pending) {
            p->listen_asked = true;
            if (listen_wanted(card)) {
                go(p, URDOS_IPAE_LISTEN_OPEN);
            }
        }
        if (p->step == URDOS_IPAE_IDLE || p->step == URDOS_IPAE_CLOSED) {
            return;
        }
    }
    if (p->issued) {
        return;
    }
    /* A link that dropped ends what runs on it (clause 8.56 byte 4 '05'), once its command is answered. */
    if (p->link_dropped && p->channel != 0u && p->step != URDOS_IPAE_EIM_CLOSE && p->step != URDOS_IPAE_DNS_ASK_CLOSE) {
        p->link_dropped = false;
        if (p->injecting && p->inject_read && p->ending) {
            /* The eIM closed after the whole response was handed to TLS: the session ended as ESipa said. */
            end_tls(p);
            why(&p->last, URDOS_IPAE_REASON_DONE, 0u, 0u, 0u, 0u);
            go(p, URDOS_IPAE_EIM_CLOSE);
        } else {
            fail_reason(card, URDOS_IPAE_REASON_LINK_DROPPED, 0u);
        }
    }
    if (p->step == URDOS_IPAE_EIM_RUN) {
        run_session(card);
    }
    if (p->step == URDOS_IPAE_DNS_WAIT || p->step == URDOS_IPAE_EIM_WAIT) {
        /*
         * Data available ends the wait, even one that came before the watchdog's start was answered; the watchdog's
         * expiry ends one whose start was answered, as no-data; else its start goes out once, and the wait is on.
         */
        if (p->data_pending || p->available != 0u) {
            go(p, (p->step == URDOS_IPAE_DNS_WAIT) ? URDOS_IPAE_DNS_RECEIVE : URDOS_IPAE_EIM_RECEIVE);
        } else if (p->watching && p->watch_expired && p->step == URDOS_IPAE_EIM_WAIT && coaps_expired(p)) {
            /* DTLS's or CoAP's timer ran out: the flight or the request again. */
            go(p, URDOS_IPAE_EIM_RUN);
            run_session(card);
            if (p->step == URDOS_IPAE_EIM_RUN || p->step == URDOS_IPAE_IDLE || p->step == URDOS_IPAE_CLOSED) {
                return;
            }
        } else if (p->watching && p->watch_expired && p->step == URDOS_IPAE_EIM_WAIT && p->coap_inject && p->tls_opened &&
                   urdos_coap_server_idle(&p->server)) {
            /*
             * A404: the eIM's wait for a next request ran out with none under
             * way: the association ends as served, its close_notify first.
             */
            p->ending = true;
            go(p, URDOS_IPAE_EIM_RUN);
            run_session(card);
            if (p->step == URDOS_IPAE_EIM_RUN || p->step == URDOS_IPAE_IDLE || p->step == URDOS_IPAE_CLOSED) {
                return;
            }
        } else if (p->watching && p->watch_expired) {
            urdos_ipae_why w;

            why(&w, URDOS_IPAE_REASON_NO_DATA, 0u, 0u, 0u, 0u);
            if (p->step == URDOS_IPAE_DNS_WAIT) {
                dns_failed(card, &w);
            } else {
                fail(card, &w);
            }
        } else if (p->watching) {
            return;
        }
    }
    if (p->step == URDOS_IPAE_IDLE || p->step == URDOS_IPAE_CLOSED || p->step == URDOS_IPAE_EIM_RUN) {
        return;
    }
    if (issue(card)) {
        p->issued = true;
    } else if ((p->step == URDOS_IPAE_LISTEN_OPEN || p->step == URDOS_IPAE_LISTEN_CLOSE) &&
               card->proactive.state == (uint8_t)URDOS_PROACTIVE_IDLE) {
        /*
         * A listening command refused with the slot free (B's rules for UICC Server Mode, the profile) is
         * given up, so that the IPAe never stays in its step: no listening until the next CAT session.
         */
        if (p->step == URDOS_IPAE_LISTEN_CLOSE) {
            listen_lost(card);
        }
        go(p, URDOS_IPAE_IDLE);
    }
}

/* ---- the outcomes ---- */

/*
 * Every COMPREHENSION-TLV object the IPAe reads below is taken at its defined length at least, the rest of it passed over
 * (TS 102 223 v18.3 clause 6.10.8, page 110: "If a COMPREHENSION-TLV data object has a length longer than expected ... the
 * receiver shall ignore this extra information to the end of the object"); a shorter one is absent.
 */
/* The DNS servers of an OPEN CHANNEL that asked for them (clause 6.8.31: "as many DNS server address data objects as provided"). */
static void take_dns_servers(urdos_ipae *p, const uint8_t *objects, uint16_t len)
{
    uint16_t at = 0u;
    urdos_ctlv item;

    p->dns_count = 0u;
    while (objects != NULL && urdos_ctlv_next(objects, len, &at, &item) == URDOS_CTLV_OK) {
        /* Clause 8.104: the type of address and the address as for Other Address; the IPAe takes IPv4 (clause 8.58 '21'). */
        if (!item.three_byte && item.tag == TAG_DNS_SERVER_ADDRESS && item.len >= 5u && item.value[0] == URDOS_CAT_ADDRESS_IPV4
            && p->dns_count < URDOS_IPAE_DNS_SERVERS) {
            memcpy(p->dns[p->dns_count], &item.value[1], 4u);
            p->dns_count++;
        }
    }
}

/* The channel a TERMINAL RESPONSE to OPEN CHANNEL assigned (clause 8.56); false when it names none. */
static bool take_channel(urdos_ipae *p, const uint8_t *objects, uint16_t len)
{
    const uint8_t *v;
    uint16_t n;

    if (!urdos_cat_object(objects, len, URDOS_CAT_TAG_CHANNEL_STATUS, &v, &n) || n < 2u || CHANNEL_ID(v[0]) == 0u) {
        return false;
    }
    p->channel = CHANNEL_ID(v[0]);
    return true;
}

/* The query of this attempt to the DNS server in turn. */
static bool build_query(urdos_ipae *p)
{
    size_t n;

    p->query_id = (uint16_t)(p->query_id + 1u);
    n = urdos_ipae_dns_query(p->query_id, p->host, p->host_len, p->out, sizeof(p->out));
    p->out_len = (uint16_t)n;
    return n != 0u;
}

/*
 * A DNS server that did not give the address: the next one, before the attempt fails ("The client should try other servers
 * and server addresses before repeating a query to a specific address of a server", RFC 1035 clause 4.2.1). The channel to
 * the one that failed is closed first.
 */
static void dns_next_server(urdos_card *card)
{
    urdos_ipae *p = ipae_of(card);

    if (p->dns_next + 1u < p->dns_count) {
        p->dns_next++;
        go(p, URDOS_IPAE_DNS_OPEN);
        return;
    }
    finish(card, false);
}

static void dns_failed(urdos_card *card, const urdos_ipae_why *w)
{
    urdos_ipae *p = ipae_of(card);

    p->last = *w;
    p->rx_len = 0u;
    if (p->channel != 0u) {
        go(p, URDOS_IPAE_DNS_CLOSE);
        return;
    }
    dns_next_server(card);
}

/* The DNS answer is whole in rx: an address, or the attempt fails with what the answer said. */
static void dns_answered(urdos_card *card)
{
    urdos_ipae *p = ipae_of(card);
    uint8_t rcode = 0u;
    urdos_ipae_dns_result r = urdos_ipae_dns_answer(p->rx, p->rx_len, p->query_id, p->host, p->host_len, p->address, &rcode);

    p->rx_len = 0u;
    if (r == URDOS_IPAE_DNS_ADDRESS) {
        p->resolved = true;
        go(p, URDOS_IPAE_DNS_CLOSE);
        return;
    }
    {
        urdos_ipae_why w;

        why(&w, URDOS_IPAE_REASON_DNS_ANSWER, 0u, 0u, rcode, (uint8_t)r);
        dns_failed(card, &w);
    }
}

/* The received octets of a RECEIVE DATA: kept, and whether more wait in the terminal's buffer. */
static bool take_received(urdos_ipae *p, const uint8_t *objects, uint16_t len)
{
    const uint8_t *v;
    uint16_t n;
    const uint8_t *rest;
    uint16_t rest_len;

    if (!urdos_cat_object(objects, len, URDOS_CAT_TAG_CHANNEL_DATA, &v, &n)) {
        return false;
    }
    if ((size_t)p->rx_len + n > sizeof(p->rx)) {
        return false;
    }
    memcpy(&p->rx[p->rx_len], v, n);
    p->rx_len = (uint16_t)(p->rx_len + n);
    /* Clause 8.54: what is left in the buffer; without the object nothing is. */
    p->available = (urdos_cat_object(objects, len, URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &rest, &rest_len) && rest_len >= 1u) ? rest[0] : 0u;
    p->data_pending = false;
    /* UDP (TS 102 223 v18.3 clause 6.4.29): nothing left in the buffer is the end of the SDU, one datagram. */
    p->datagram_ends = p->coaps && p->available == 0u;
    return true;
}

/*
 * The TLS session on the channel the attempt holds (p->channel): the eIM's, an RSP
 * server's, or the accepted connection of an injected session, where the IPAe is the TLS
 * client too (SGP.32 v1.3 clause 3.1.2.1: "only the eIM is authenticated by the IPA").
 */
static void begin_session(urdos_card *card)
{
    urdos_ipae *p = ipae_of(card);
    urdos_tls_peer peer;
    urdos_tls_hooks hooks;
    const urdos_ipae_tls_ops *ops = tls_of(urdos_ipae_esipa_ops);

    /*
     * The session reads the host, the copy of the entry and the policy where they are, in card->ipae, until its
     * end; the peer and the hooks it copies (urdos/tls_client.h). The check is the card's policy whatever the
     * client; the random numbers the card's unless a test double brings its own.
     */
    memset(&peer, 0, sizeof(peer));
    peer.host = p->host;
    peer.host_len = p->host_len;
    peer.trust = &p->trust[p->trust_content];
    peer.trust_len = (size_t)(p->trust_len - p->trust_content);
    peer.trust_kind = p->trust_kind;
    peer.now = p->now;
    peer.no_server_name = p->sni_dropped;
    peer.offer_tls13 = URDOS_IPAE_OFFER_TLS13;
    /* Over CoAP: DTLS 1.2, every datagram one SEND DATA (URDOS_IPAE_COAP_MESSAGE). */
    peer.datagram = p->coaps;
    peer.mtu = p->coaps ? (uint16_t)URDOS_IPAE_SEND_MAX : 0u;
    if (p->coaps) {
        uint8_t start[4] = { 0u, 0u, 0u, 0u };

        /* RFC 7252 clause 4.4: "the initial Message ID SHOULD be randomized"; the token's counter from there too. */
        (void)ipae_random(card, start, sizeof(start));
        urdos_coap_init(&p->coap, (uint16_t)((start[0] << 8) | start[1]), (uint16_t)((start[2] << 8) | start[3]));
        urdos_coap_limit(&p->coap, (uint16_t)URDOS_IPAE_COAP_MESSAGE, URDOS_IPAE_COAP_SZX_RESPONSE);
        urdos_wipe(start, sizeof(start));
    }
    if (p->coap_inject) {
        /*
         * A404: the server's Message IDs from a random start (RFC 7252 clause 4.4) and
         * its Echo of the card's random numbers (RFC 9175 clause 2.3), a message within
         * one datagram, the eIM's whole in coap_in, a body within ESipa's buffer.
         */
        uint8_t fresh[2u + URDOS_COAP_SERVER_ECHO_LEN];

        (void)ipae_random(card, fresh, sizeof(fresh));
        if (!urdos_coap_server_init(&p->server, (uint16_t)((fresh[0] << 8) | fresh[1]), &fresh[2], (uint16_t)URDOS_IPAE_COAP_MESSAGE,
                                    (uint16_t)URDOS_IPAE_COAP_IN, (uint16_t)URDOS_ESIPA_BODY_MAX)) {
            urdos_wipe(fresh, sizeof(fresh));
            fail_reason(card, URDOS_IPAE_REASON_ESIPA, 0u);
            return;
        }
        urdos_wipe(fresh, sizeof(fresh));
    }
    hooks.random = (ops->random != NULL) ? ops->random : ipae_random;
    hooks.random_context = (ops->random != NULL) ? ops->random_context : (void *)card;
    hooks.check = urdos_ipae_tls_check;
    hooks.check_context = (void *)card;
    p->tls_ops = ops;
    p->tls_live = true;
    if (!ops->begin(&p->tls, &peer, &hooks)) {
        urdos_ipae_why t;
        uint8_t alert = 0u;
        uint16_t rule = 0u;
        urdos_tls_reason r = ops->why(&p->tls, &alert, &rule);

        why(&t, URDOS_IPAE_REASON_TLS, 0u, 0u, 0u, (uint8_t)((r == URDOS_TLS_REASON_NONE) ? URDOS_TLS_REASON_RESOURCES : r));
        fail(card, &t);
        return;
    }
    resume_offer(card, p);
    /* The session's first slice; the command it needs goes out at the turn that follows this outcome. */
    go(p, URDOS_IPAE_EIM_RUN);
    run_session(card);
}

static void ipae_outcome(urdos_card *card, const uint8_t *response, uint16_t len)
{
    urdos_ipae *p = ipae_of(card);
    const urdos_proactive_outcome *o = &card->proactive.outcome;
    const uint8_t *objects = NULL;
    uint16_t objects_len = 0u;
    urdos_ipae_verdict verdict;
    urdos_ipae_why w;
    uint8_t additional = (o->additional_len > 0u) ? o->additional[0] : 0u;
    uint8_t step = p->step;

    if (!p->issued) {
        return;
    }
    p->issued = false;
    /* The objects of the response after Command details, Device identities and Result: what urdos_cat_object reads. */
    if (response != NULL) {
        objects = response;
        objects_len = len;
    }
    if (o->kind != URDOS_OUTCOME_ANSWERED || !o->has_result) {
        why(&w, (o->kind == URDOS_OUTCOME_UNANSWERED) ? URDOS_IPAE_REASON_UNANSWERED : URDOS_IPAE_REASON_NOT_UNDERSTOOD, o->type,
            o->has_result ? o->general : 0u, additional, 0u);
        verdict = URDOS_IPAE_RETRY;
    } else {
        verdict = urdos_ipae_judge(o->type, o->general, o->additional_len > 0u, additional);
        why(&w, (verdict == URDOS_IPAE_NO_SERVICE) ? URDOS_IPAE_REASON_NO_SERVICE
                : (verdict == URDOS_IPAE_CLOSE)  ? URDOS_IPAE_REASON_REFUSED_PERMANENT
                                                 : URDOS_IPAE_REASON_REFUSED_RETRY,
            o->type, o->general, additional, 0u);
    }
    /*
     * The listening channel's OPEN CHANNEL. Performed (clause 6.4.27.5: "TERMINAL RESPONSE with connection
     * status set to "TCP in LISTEN state""), the channel is kept; whatever else the terminal answered
     * (beyond its capabilities, "Port not available", clause 8.12.11 '10'), there is no listening in this
     * CAT session and the IPAe goes on as it was: no attempt fails and nothing closes for it.
     */
    if (step == URDOS_IPAE_LISTEN_OPEN) {
        urdos_bip_opened opened;
        uint8_t tcp;

        if (verdict == URDOS_IPAE_GO_ON && urdos_bip_read_opened(objects, objects_len, &opened) && opened.has_status && opened.channel != 0u) {
            tcp = urdos_bip_status_tcp_state(opened.status);
            p->listen_channel = opened.channel;
            listen_record(card, opened.channel, true, opened.status, opened.further);
            /* A connection already there is taken at the next turn; a channel in CLOSED or a reserved state is closed again. */
            p->inject_owed = tcp == URDOS_BIP_TCP_ESTABLISHED;
            p->listen_closed = tcp != URDOS_BIP_TCP_LISTEN && tcp != URDOS_BIP_TCP_ESTABLISHED;
        }
        go(p, URDOS_IPAE_IDLE);
        return;
    }
    /* Its CLOSE CHANNEL after "TCP in CLOSED state": the channel is gone, whatever the answer (clause 8.12.11 '02', '03' or not). */
    if (step == URDOS_IPAE_LISTEN_CLOSE) {
        listen_lost(card);
        go(p, URDOS_IPAE_IDLE);
        return;
    }
    /*
     * An injected session's CLOSE CHANNEL back to LISTEN: performed, the channel listens again; refused, or a close after
     * "TCP in CLOSED state", the channel is not the IPAe's any more. The session ends as it went (inject_end).
     */
    if (step == URDOS_IPAE_EIM_CLOSE && p->injecting && !p->shutting) {
        if (verdict != URDOS_IPAE_GO_ON || p->listen_closed) {
            listen_lost(card);
        }
        p->channel = 0u;
        inject_end(card, !p->failing && p->last.reason == URDOS_IPAE_REASON_DONE);
        return;
    }
    /* What a CLOSE CHANNEL was answered with, the IPAe has nothing more on that channel. */
    if (step == URDOS_IPAE_EIM_CLOSE || step == URDOS_IPAE_DNS_CLOSE || step == URDOS_IPAE_DNS_ASK_CLOSE) {
        p->channel = 0u;
        if (p->shutting) {
            /* The listening channel the IPAe still holds is closed next. */
            if (p->listen_channel != 0u) {
                listen_record(card, p->listen_channel, false, 0u, 0u);
                p->channel = p->listen_channel;
                p->listen_channel = 0u;
                go(p, URDOS_IPAE_EIM_CLOSE);
                return;
            }
            p->shutting = false;
            if (urdos_ipae_esipa_ops->ended != NULL) {
                urdos_ipae_esipa_ops->ended(card, false);
            }
            go(p, URDOS_IPAE_CLOSED);
            return;
        }
    }
    /* A yield is a turn whatever its answer: the session goes on. */
    if (step == URDOS_IPAE_YIELD) {
        go(p, URDOS_IPAE_EIM_RUN);
        return;
    }
    /*
     * The IMEI is for the IPA data alone ('A9'): whatever the terminal answered, the attempt goes on, and an answer without an
     * IMEI that reads leaves 'A9' out. "Where the UICC has requested the IMEI, TERMINAL RESPONSE shall contain the
     * IMEI data object" (TS 102 223 v18.3 clause 6.8.7). It is not asked for again in this CAT session.
     */
    if (step == URDOS_IPAE_IMEI) {
        const uint8_t *v;
        uint16_t n;
        uint8_t tac[4];

        p->imei_asked = true;
        p->imei_known = false;
        if (verdict == URDOS_IPAE_GO_ON && urdos_cat_object(objects, objects_len, TAG_IMEI, &v, &n) && n >= sizeof(p->imei) &&
            urdos_ipae_tac(v, tac)) {
            memcpy(p->imei, v, sizeof(p->imei));
            p->imei_known = true;
            device_seen(card, p->imei);
        }
        go(p, after_imei(card, p));
        return;
    }
    /* The location of PROVIDE LOCAL INFORMATION, its MCC held against the last one kept. */
    if (step == URDOS_IPAE_PLACE) {
        const uint8_t *v;
        uint16_t n;

        p->place_asked = true;
        if (verdict == URDOS_IPAE_GO_ON && urdos_cat_object(objects, objects_len, TAG_LOCATION_INFORMATION, &v, &n) && n >= 3u) {
            memcpy(p->rplmn, v, 3u);
            p->rplmn_known = true;
            mcc_seen(card, v, n, false);
        }
        go(p, URDOS_IPAE_CLOCK);
        return;
    }
    /*
     * The first attempt's timer refused for now: no timer, and it is not asked for again in this CAT session; the first
     * Location status with normal service is the trigger left. Refused for good: closed, as for any command.
     */
    if (step == URDOS_IPAE_ARM_FIRST) {
        if (verdict == URDOS_IPAE_CLOSE) {
            close_ipae(card, &w);
            return;
        }
        p->armed = verdict == URDOS_IPAE_GO_ON;
        go(p, URDOS_IPAE_IDLE);
        return;
    }
    if (verdict == URDOS_IPAE_CLOSE) {
        close_ipae(card, &w);
        return;
    }
    /* A channel the terminal says is gone (clause 8.12.11 '02', '03') is not closed again. */
    if (verdict != URDOS_IPAE_GO_ON && o->has_result && o->general == RESULT_BIP_PERMANENT
        && (urdos_cat_bip_error_of(additional) == BIP_CHANNEL_CLOSED || urdos_cat_bip_error_of(additional) == BIP_CHANNEL_NOT_VALID)) {
        p->channel = 0u;
        /* The injected session's channel was the listening one: gone too. */
        if (p->injecting) {
            listen_lost(card);
        }
    }
    switch (step) {
    case URDOS_IPAE_ARM:
        /* The timer is the next attempt's: without it the attempt goes on, and the next trigger is an event or a new CAT session. */
        p->armed = verdict == URDOS_IPAE_GO_ON;
        /*
         * The IMEI once per CAT session, if the terminal's profile offers it (byte 4 bit 7, "PROVIDE LOCAL INFORMATION (MCC,
         * MNC, LAC, Cell ID & IMEI)", TS 102 223 v18.3 clause 5.2), in the IPAe's own chain like every command of it.
         */
        go(p, (!p->imei_asked && urdos_terminal_offers(card, 4u, 7u)) ? (uint8_t)URDOS_IPAE_IMEI : after_imei(card, p));
        return;
    case URDOS_IPAE_REARM:
        p->armed = verdict == URDOS_IPAE_GO_ON;
        go(p, URDOS_IPAE_IDLE);
        return;
    case URDOS_IPAE_CLOCK: {
        const uint8_t *v;
        uint16_t n;

        /* The date and time are for the TLS validity check; the attempt goes on without them. */
        if (verdict == URDOS_IPAE_GO_ON && urdos_cat_object(objects, objects_len, TAG_DATE_TIME, &v, &n) && n >= 7u
            && urdos_ipae_time(v, &p->now)) {
            /* taken */
        } else {
            p->now = 0u;
        }
        after_clock(card);
        return;
    }
    case URDOS_IPAE_EIM_CLOSE:
        if (p->sni_retry && !p->shutting) {
            /* Clause 2.6.5's retry: a new connection to the same address, its handshake without server_name. */
            p->sni_retry = false;
            p->sni_dropped = true;
            p->failing = false;
            p->channel = 0u;
            p->rx_len = 0u;
            why(&p->last, URDOS_IPAE_REASON_NONE, 0u, 0u, 0u, 0u);
            go(p, URDOS_IPAE_EIM_OPEN);
            return;
        }
        finish(card, !p->failing && p->last.reason == URDOS_IPAE_REASON_DONE);
        return;
    case URDOS_IPAE_DNS_ASK_CLOSE:
        if (p->failing) {
            finish(card, false);
        } else {
            after_clock(card);
        }
        return;
    case URDOS_IPAE_DNS_CLOSE:
        if (p->resolved) {
            go(p, URDOS_IPAE_EIM_OPEN);
        } else {
            dns_next_server(card);
        }
        return;
    default:
        break;
    }
    /*
     * A SEND DATA of the session refused: when the session itself has failed (the octets were its fatal alert, handed out
     * before or after it said FAILED), the attempt ends with the session's reason, which the refusal does not replace.
     */
    if (step == URDOS_IPAE_EIM_SEND && (p->draining || p->tls_live)) {
        bool draining = p->draining;

        p->draining = false;
        if (verdict != URDOS_IPAE_GO_ON) {
            urdos_ipae_why d = p->drain;
            uint8_t alert = 0u;
            uint16_t rule = 0u;
            urdos_tls_reason r = p->tls_live ? p->tls_ops->why(&p->tls, &alert, &rule) : URDOS_TLS_REASON_NONE;

            if (!(draining && d.reason != URDOS_IPAE_REASON_NONE) && r != URDOS_TLS_REASON_NONE) {
                why(&d, URDOS_IPAE_REASON_TLS, 0u, 0u, 0u, (uint8_t)r);
                d.additional = alert;
            }
            if (d.reason != URDOS_IPAE_REASON_NONE && (draining || r != URDOS_TLS_REASON_NONE)) {
                fail(card, &d);
                return;
            }
        }
    }
    if (verdict != URDOS_IPAE_GO_ON) {
        /* A wait whose watchdog the terminal did not start has none: it ends here, as a refused command does. */
        if (verdict == URDOS_IPAE_RETRY && (step == URDOS_IPAE_DNS_OPEN || step == URDOS_IPAE_DNS_SEND || step == URDOS_IPAE_DNS_WAIT ||
                                            step == URDOS_IPAE_DNS_RECEIVE)) {
            dns_failed(card, &w);
        } else {
            fail(card, &w);
        }
        return;
    }
    switch (step) {
    case URDOS_IPAE_DNS_ASK:
        p->dns_asked = true;
        if (!take_channel(p, objects, objects_len)) {
            fail_reason(card, URDOS_IPAE_REASON_MISSING_DATA, o->type);
            return;
        }
        take_dns_servers(p, objects, objects_len);
        go(p, URDOS_IPAE_DNS_ASK_CLOSE);
        return;
    case URDOS_IPAE_DNS_OPEN:
    case URDOS_IPAE_EIM_OPEN:
        if (!take_channel(p, objects, objects_len)) {
            fail_reason(card, URDOS_IPAE_REASON_MISSING_DATA, o->type);
            return;
        }
        p->data_pending = false;
        p->available = 0u;
        p->link_dropped = false;
        if (step == URDOS_IPAE_DNS_OPEN) {
            if (!build_query(p)) {
                fail_reason(card, URDOS_IPAE_REASON_HOST_INVALID, 0u);
                return;
            }
            go(p, URDOS_IPAE_DNS_SEND);
            return;
        }
        begin_session(card);
        return;
    case URDOS_IPAE_DNS_SEND:
        go(p, URDOS_IPAE_DNS_WAIT);
        return;
    case URDOS_IPAE_EIM_SEND:
        go(p, URDOS_IPAE_EIM_RUN);
        return;
    case URDOS_IPAE_DNS_WAIT:
    case URDOS_IPAE_EIM_WAIT:
        /* The watchdog runs: Data available or its expiry ends the wait. */
        p->watching = true;
        return;
    case URDOS_IPAE_DNS_RECEIVE:
        if (!take_received(p, objects, objects_len)) {
            fail_reason(card, URDOS_IPAE_REASON_MISSING_DATA, o->type);
            return;
        }
        if (p->available != 0u) {
            go(p, URDOS_IPAE_DNS_RECEIVE);
        } else {
            dns_answered(card);
        }
        return;
    case URDOS_IPAE_EIM_RECEIVE:
        if (!take_received(p, objects, objects_len)) {
            fail_reason(card, URDOS_IPAE_REASON_MISSING_DATA, o->type);
            return;
        }
        feed_tls(p);
        go(p, URDOS_IPAE_EIM_RUN);
        return;
    default:
        return;
    }
}

/* ---- the envelopes: noted, nothing issued (they run before their command's commit) ---- */

static urdos_sw ipae_event(urdos_card *card, uint8_t event, const uint8_t *objects, uint16_t len)
{
    urdos_ipae *p = ipae_of(card);
    const uint8_t *v;
    uint16_t n;

    if (event == URDOS_CAT_EVENT_LOCATION_STATUS) {
        /* Clause 7.5.4: the Location status object; a value the clause does not have changes nothing. */
        if (!urdos_cat_object(objects, len, URDOS_CAT_TAG_LOCATION_STATUS, &v, &n) || n < 1u) {
            return URDOS_SW_OK;
        }
        if (v[0] == LOCATION_NORMAL) {
            const uint8_t *place;
            uint16_t place_len;

            if (urdos_cat_object(objects, len, TAG_LOCATION_INFORMATION, &place, &place_len) && place_len >= 3u) {
                memcpy(p->rplmn, place, 3u);
                p->rplmn_known = true;
                /* A country not seen last starts an attempt (mcc_seen). */
                mcc_seen(card, place, place_len, true);
            }
            /* Normal service ends the count of a lost network; the next attempt's timer is the regular one. */
            card->ipae_loss.count = 0u;
            p->lost_timer_due = false;
            /*
             * Normal service after limited or none, or the first report of a CAT session that has had no attempt yet: a
             * trigger (clause 3.8.5) while no attempt runs (an attempt that runs is the poll it would start; the first attempt's
             * timer still waiting for its answer is none). The same report again is not, nor the first report after an attempt
             * the first timer started.
             */
            if ((p->service == URDOS_IPAE_SERVICE_LIMITED || p->service == URDOS_IPAE_SERVICE_NONE
                 || (p->service == URDOS_IPAE_SERVICE_UNKNOWN && p->first_pending))
                && (p->step == URDOS_IPAE_IDLE || p->step == URDOS_IPAE_REARM || p->step == URDOS_IPAE_ARM_FIRST)) {
                p->owed = true;
            }
            p->service = URDOS_IPAE_SERVICE_NORMAL;
        } else if (v[0] == LOCATION_LIMITED || v[0] == LOCATION_NONE) {
            /* The network lost: the lost poll's timer is owed, once at the change. */
            if (!lost(p)) {
                p->lost_timer_due = true;
            }
            p->service = (v[0] == LOCATION_LIMITED) ? (uint8_t)URDOS_IPAE_SERVICE_LIMITED : (uint8_t)URDOS_IPAE_SERVICE_NONE;
        }
        return URDOS_SW_OK;
    }
    if (event == URDOS_CAT_EVENT_NETWORK_REJECTION) {
        /*
         * TS 31.111 v19.4 clause 7.5.2, "the network has rejected" a registration (its Location
         * information or Tracking Area Identification, Access Technology, Update/Attach Type and
         * Rejection Cause Code are not read). The terminal is left without normal service: the network
         * counts as lost, as limited service does, until a Location status with normal service.
         */
        if (!lost(p)) {
            p->lost_timer_due = true;
        }
        p->service = URDOS_IPAE_SERVICE_LIMITED;
        return URDOS_SW_OK;
    }
    if (event == URDOS_CAT_EVENT_DATA_AVAILABLE) {
        /* Clause 7.5.10: Channel status and Channel data length of the channel that has data. */
        if (p->channel != 0u && urdos_cat_object(objects, len, URDOS_CAT_TAG_CHANNEL_STATUS, &v, &n) && n >= 2u
            && CHANNEL_ID(v[0]) == p->channel) {
            const uint8_t *l;
            uint16_t ln;

            p->data_pending = true;
            p->available = (urdos_cat_object(objects, len, URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &l, &ln) && ln >= 1u) ? l[0] : 0u;
        }
        return URDOS_SW_OK;
    }
    if (event == URDOS_CAT_EVENT_CHANNEL_STATUS && p->listen_channel != 0u) {
        uint8_t channel = 0u;
        uint8_t status = 0u;
        uint8_t further = 0u;

        /*
         * The listening channel (TS 102 223 v18.3 clause 7.5.11.1: "a state change in a TCP connection for UICC Server Mode
         * (i.e. a transition to any of these states: TCP in LISTEN state, TCP in CLOSED state, TCP in ESTABLISHED state)";
         * clause 8.56 byte 3 bits 7 and 8). ESTABLISHED: "As soon as a client successfully establishes a connection to the
         * TCP port" (clause 6.4.27.5), an injected session is owed. LISTEN: the client closed (the terminal "shall be ready
         * to accept a new TCP connection"): what ran on it ends as a dropped link. CLOSED: the terminal could not fall back
         * to LISTEN: the channel is closed by the IPAe. The reserved state '11' changes nothing.
         */
        if (urdos_bip_read_channel_status(objects, len, &channel, &status, &further) && channel == p->listen_channel) {
            uint8_t tcp = urdos_bip_status_tcp_state(status);
            urdos_bip_channel *c = urdos_bip_channel_of(card, channel);

            if (tcp == URDOS_BIP_TCP_RESERVED) {
                return URDOS_SW_OK;
            }
            if (c != NULL && c->open) {
                c->status = status;
                c->further = further;
            }
            if (tcp == URDOS_BIP_TCP_CLOSED) {
                p->listen_closed = true;
            }
            if (p->injecting) {
                if (tcp != URDOS_BIP_TCP_ESTABLISHED) {
                    p->link_dropped = true;
                }
            } else {
                p->inject_owed = tcp == URDOS_BIP_TCP_ESTABLISHED;
            }
            return URDOS_SW_OK;
        }
    }
    if (event == URDOS_CAT_EVENT_CHANNEL_STATUS) {
        /* Clause 7.5.11: a link of the IPAe's channel that is no longer established, or dropped (clause 8.56 byte 4 '05'). */
        if (p->channel != 0u && urdos_cat_object(objects, len, URDOS_CAT_TAG_CHANNEL_STATUS, &v, &n) && n >= 2u
            && CHANNEL_ID(v[0]) == p->channel && ((v[0] & LINK_ESTABLISHED) == 0u || v[1] == URDOS_CAT_CHANNEL_LINK_DROPPED)) {
            p->link_dropped = true;
        }
        return URDOS_SW_OK;
    }
    return URDOS_SW_OK;
}

static urdos_sw ipae_timer(urdos_card *card, uint8_t timer, const uint8_t value[3])
{
    urdos_ipae *p = ipae_of(card);

    (void)value;
    if (timer == URDOS_IPAE_TIMER) {
        p->armed = false;
        p->owed = true;
    }
    /* Noted only in a wait whose watchdog start was answered: an expiry left over from a yield or an earlier wait is none. */
    if (timer == URDOS_IPAE_WATCH_TIMER && p->watching && (p->step == URDOS_IPAE_DNS_WAIT || p->step == URDOS_IPAE_EIM_WAIT)) {
        p->watch_expired = true;
    }
    return URDOS_SW_OK;
}

static void ipae_profile(urdos_card *card)
{
    urdos_ipae *p = ipae_of(card);
    uint32_t missing;
    uint8_t failures = p->failures;

    /*
     * A CAT session that ended inside an attempt: the terminal closed the channel (clause 6.4.27.2) and dropped the timer.
     * The reason is set before the ESipa side hears of it, so that it can tell a REFRESH from a failed attempt.
     */
    if (p->step != URDOS_IPAE_IDLE && p->step != URDOS_IPAE_CLOSED) {
        why(&p->last, URDOS_IPAE_REASON_REFRESH, 0u, 0u, 0u, 0u);
        if (urdos_ipae_esipa_ops->ended != NULL) {
            urdos_ipae_esipa_ops->ended(card, false);
        }
    }
    {
        urdos_ipae_why last = p->last;
        uint16_t attempts = p->attempts;
        uint16_t successes = p->successes;
        uint16_t query_id = p->query_id;
        /* What the ESipa side keeps over a TERMINAL PROFILE sent again: the rotation and its count towards a rollback. */
        uint8_t next_index = p->esipa.next_index;
        uint8_t unreached = p->esipa.unreached;
        uint8_t rollbacks = p->esipa.rollbacks;
        uint32_t delivered = p->esipa.delivered;

        urdos_ipae_clear(card, true);
        p->last = last;
        p->attempts = attempts;
        p->successes = successes;
        p->failures = failures;
        p->query_id = query_id;
        p->esipa.next_index = next_index;
        p->esipa.unreached = unreached;
        p->esipa.rollbacks = rollbacks;
        p->esipa.delivered = delivered;
    }
    if (!urdos_ipae_supported(card)) {
        return;
    }
    missing = urdos_ipae_missing(card);
    if (missing != 0u) {
        urdos_ipae_why w;

        why(&w, URDOS_IPAE_REASON_MISSING_MECHANISM, 0u, 0u, 0u, 0u);
        w.missing = missing;
        p->closure = w;
        p->step = URDOS_IPAE_CLOSED;
        return;
    }
    p->first_pending = true;
}

static bool ipae_is_active(const urdos_card *card)
{
    return urdos_ipae_active(card);
}

const urdos_toolkit_application urdos_ipae_application = {
    URDOS_IPAE_OWNER,
    ipae_events,
    (uint8_t)sizeof(ipae_events),
    (uint8_t)((1u << (URDOS_IPAE_TIMER - 1u)) | (1u << (URDOS_IPAE_WATCH_TIMER - 1u))),
    ipae_profile,
    ipae_outcome,
    ipae_event,
    ipae_timer,
    ipae_run,
    ipae_is_active,
    NULL,
};
