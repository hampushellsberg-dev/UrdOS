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
 * UrdOS: the DNS messages of GP Amendment B v1.2 clause 3.10.4 (urdos/scp81.h): "A first query shall be sent to query
 * IPv6 addresses for the FQDN (query type: AAAA). Then a second query shall be sent to query IPv4 addresses for the
 * (same) FQDN (query type: A)", clear text over UDP, "The format of DNS queries and responses is fully described in
 * [DNS]" (RFC 1035 clause 4.1). The RAS FQDN comes in QNAME format already (Table 3-19).
 *
 * The IPAe has a resolver of its own for one A record of a dotted name
 * (core/src/ipae.c, urdos_ipae_dns_answer); this one takes the QNAME of Table 3-19,
 * both types and every address of the answer, which clause 3.3.1.2 tries in turn.
 */
#include <string.h>

#include "urdos/scp81.h"

/* RFC 1035 clause 4.1.1: the header's twelve octets; clause 4.1.4: a pointer's two top bits. */
#define HEADER 12u
#define POINTER 0xC0u
#define CLASS_IN 1u
#define TYPE_CNAME 5u
/* RCODE 3, Name Error: the name does not exist, an answer with no address (clause 4.1.1). */
#define RCODE_NAME_ERROR 3u
/* The most labels and pointers a name is followed through, and the CNAME records followed after the name. */
#define JUMPS_MAX 16u
#define CNAMES_MAX 4u
/* RFC 1035 clause 2.3.4: a name of at most 255 octets. */
#define NAME_MAX 255u

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((unsigned)p[0] << 8) | p[1]);
}

static uint8_t lower(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

/* A QNAME of Table 3-19: labels of 1 to 63 octets to the root's 0, which ends it exactly. */
static bool qname_sound(const uint8_t *qname, size_t len)
{
    size_t at = 0u;

    if (len == 0u || len > NAME_MAX) {
        return false;
    }
    while (at < len && qname[at] != 0u) {
        if (qname[at] > 63u) {
            return false;
        }
        at += 1u + (size_t)qname[at];
    }
    return at == len - 1u && len > 1u;
}

size_t urdos_scp81_dns_query(uint16_t id, uint16_t qtype, const uint8_t *qname, size_t qname_len, uint8_t *out, size_t cap)
{
    if (!qname_sound(qname, qname_len) || cap < HEADER + qname_len + 4u) {
        return 0u;
    }
    memset(out, 0, HEADER);
    out[0] = (uint8_t)(id >> 8);
    out[1] = (uint8_t)id;
    /* QR 0, OPCODE 0 (a standard query), RD 1: the DNS server resolves for the card. */
    out[2] = 0x01u;
    out[5] = 1u; /* QDCOUNT */
    memcpy(&out[HEADER], qname, qname_len);
    out[HEADER + qname_len] = (uint8_t)(qtype >> 8);
    out[HEADER + qname_len + 1u] = (uint8_t)qtype;
    out[HEADER + qname_len + 2u] = 0u;
    out[HEADER + qname_len + 3u] = CLASS_IN;
    return HEADER + qname_len + 4u;
}

/*
 * The name at `at` of the message, uncompressed into name (clause 4.1.4), and where the field after it starts. False for
 * a label of the reserved forms '10' and '01', a pointer that does not point back, more jumps than JUMPS_MAX, or a name
 * longer than NAME_MAX.
 */
static bool read_name(const uint8_t *m, size_t len, size_t at, uint8_t *name, size_t *name_len, size_t *next)
{
    size_t n = 0u;
    size_t limit = at;
    bool jumped = false;
    unsigned jumps = 0u;

    for (;;) {
        uint8_t c;

        if (at >= len) {
            return false;
        }
        c = m[at];
        if ((c & POINTER) == POINTER) {
            size_t target;

            if (at + 1u >= len || jumps == JUMPS_MAX) {
                return false;
            }
            target = ((size_t)(c & 0x3Fu) << 8) | m[at + 1u];
            /* A pointer points to a prior occurrence: earlier than where this name or the last jump began. */
            if (target >= limit) {
                return false;
            }
            if (!jumped) {
                *next = at + 2u;
                jumped = true;
            }
            limit = target;
            at = target;
            jumps++;
            continue;
        }
        if ((c & POINTER) != 0u) {
            return false;
        }
        if (n + 1u + c > NAME_MAX || at + 1u + c > len) {
            return false;
        }
        name[n++] = c;
        if (c == 0u) {
            if (!jumped) {
                *next = at + 1u;
            }
            *name_len = n;
            return true;
        }
        memcpy(&name[n], &m[at + 1u], c);
        n += c;
        at += 1u + (size_t)c;
    }
}

/* Two names in QNAME form, the same in the case-insensitive comparison of RFC 1035 clause 2.3.3. */
static bool same_name(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
    size_t i;

    if (a_len != b_len) {
        return false;
    }
    for (i = 0u; i < a_len; i++) {
        if (lower(a[i]) != lower(b[i])) {
            return false;
        }
    }
    return true;
}

static void add(urdos_scp81_ip_list *list, uint8_t type, const uint8_t *octets, size_t len)
{
    uint8_t i;

    if (list->count >= URDOS_SCP81_IP_MAX) {
        return;
    }
    for (i = 0u; i < list->count; i++) {
        if (list->ip[i].type == type && memcmp(list->ip[i].octets, octets, len) == 0) {
            return;
        }
    }
    memset(&list->ip[list->count], 0, sizeof(list->ip[0]));
    list->ip[list->count].type = type;
    memcpy(list->ip[list->count].octets, octets, len);
    list->count++;
}

urdos_scp81_dns_result urdos_scp81_dns_answer(const uint8_t *m, size_t len, uint16_t id, uint16_t qtype, const uint8_t *qname,
                                              size_t qname_len, urdos_scp81_ip_list *list)
{
    uint8_t name[NAME_MAX];
    uint8_t want[NAME_MAX];
    size_t name_len = 0u;
    size_t want_len;
    size_t at;
    size_t next = 0u;
    uint16_t answers;
    uint16_t i;
    unsigned cnames;
    uint8_t rcode;

    if (!qname_sound(qname, qname_len)) {
        return URDOS_SCP81_DNS_MISMATCH;
    }
    if (len < HEADER) {
        return URDOS_SCP81_DNS_MALFORMED;
    }
    /* ID, QR set, OPCODE 0, QDCOUNT 1 and the question: an answer to this query (clause 4.1.1). */
    if (get16(m) != id || (m[2] & 0x80u) == 0u || (m[2] & 0x78u) != 0u || get16(&m[4]) != 1u) {
        return URDOS_SCP81_DNS_MISMATCH;
    }
    if (!read_name(m, len, HEADER, name, &name_len, &next) || next + 4u > len) {
        return URDOS_SCP81_DNS_MALFORMED;
    }
    if (!same_name(name, name_len, qname, qname_len) || get16(&m[next]) != qtype || get16(&m[next + 2u]) != CLASS_IN) {
        return URDOS_SCP81_DNS_MISMATCH;
    }
    rcode = (uint8_t)(m[3] & 0x0Fu);
    if ((m[2] & 0x02u) != 0u || (rcode != 0u && rcode != RCODE_NAME_ERROR)) {
        return URDOS_SCP81_DNS_ERROR;
    }
    if (rcode == RCODE_NAME_ERROR) {
        return URDOS_SCP81_DNS_ANSWERED;
    }
    answers = get16(&m[6]);
    memcpy(want, qname, qname_len);
    want_len = qname_len;
    /* The records of the name, and after a CNAME of it those of its canonical name, in a few passes over the answers. */
    for (cnames = 0u; cnames <= CNAMES_MAX; cnames++) {
        bool followed = false;

        at = next + 4u;
        for (i = 0u; i < answers; i++) {
            uint16_t type;
            uint16_t rdlength;
            size_t rdata;

            if (!read_name(m, len, at, name, &name_len, &at) || at + 10u > len) {
                return URDOS_SCP81_DNS_MALFORMED;
            }
            type = get16(&m[at]);
            rdlength = get16(&m[at + 8u]);
            rdata = at + 10u;
            if (rdata + rdlength > len) {
                return URDOS_SCP81_DNS_MALFORMED;
            }
            if (get16(&m[at + 2u]) == CLASS_IN && same_name(name, name_len, want, want_len)) {
                if (type == URDOS_SCP81_QTYPE_A && qtype == URDOS_SCP81_QTYPE_A) {
                    if (rdlength != 4u) {
                        return URDOS_SCP81_DNS_MALFORMED;
                    }
                    add(list, 0x21u, &m[rdata], 4u);
                } else if (type == URDOS_SCP81_QTYPE_AAAA && qtype == URDOS_SCP81_QTYPE_AAAA) {
                    if (rdlength != 16u) {
                        return URDOS_SCP81_DNS_MALFORMED;
                    }
                    add(list, 0x57u, &m[rdata], 16u);
                } else if (type == TYPE_CNAME && !followed) {
                    uint8_t target[NAME_MAX];
                    size_t target_len = 0u;
                    size_t after = 0u;

                    if (!read_name(m, len, rdata, target, &target_len, &after) || after != rdata + rdlength) {
                        return URDOS_SCP81_DNS_MALFORMED;
                    }
                    memcpy(want, target, target_len);
                    want_len = target_len;
                    followed = true;
                }
            }
            at = rdata + rdlength;
        }
        if (!followed) {
            break;
        }
    }
    return URDOS_SCP81_DNS_ANSWERED;
}
