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
 * UrdOS: the BIP agent, a toolkit application of the build that runs PUSH (TS 102 226 v19 clause 9; TS 31.116 v19
 * clause 7) and CAT_TP over a BIP channel (TS 102 127 V15.0.0 clause 6), and opens a local bearer's channel on a Local
 * Connection event (TS 102 223 v18.3 clause 7.5.14.1).
 *
 * One channel and one CAT_TP link at a time. A PUSH's answer is final once the terminal has answered what it caused
 * (clauses 9.1.1, 9.1.2): the receiving application of the secured packet takes it with urdos_bip_push_result for
 * the Proof of Receipt by SMS-SUBMIT (TS 31.116 v19 clauses 7.1, 7.2), which is the OTA side's.
 */
#include <string.h>

#include "internal.h"
#include "urdos/bip.h"
#include "urdos/cat.h"
#include "urdos/ctlv.h"
#include "urdos/toolkit.h"

#define AGENT URDOS_BIP_AGENT_ID
/*
 * TS 102 127 V15.0.0 clause 6.2 leaves the timers' accuracy to the implementation; the card has no clock, so a
 * tick is a count of the agent's turns that found nothing to send, as proactive.c counts commands for its
 * patience: no TIMER MANAGEMENT of its own, which the sequence of TS 103 481 v16.6 clause 6.6.2.3 does not expect.
 */
#define TURNS_PER_TICK 1u
/*
 * The CAT_TP parameters of the card's links: PDU and SDU sizes, retries, ticks before a retransmission and of CLOSE-WAIT.
 * The maximum of retries is the agent's setting URDOS_BIP_CATTP_RETRIES (urdos/bip.h).
 */
#define LINK_PDU 256u
#define LINK_SDU 1024u
#define LINK_RETRIES URDOS_BIP_CATTP_RETRIES
#define LINK_RETRANSMIT 8u
#define LINK_CLOSE_WAIT 4u
/* The buffer size the agent asks for, as TS 103 481 v16.6 clause 6.6.2.3 does ('05 78'). */
#define DEFAULT_BUFFER 0x0578u
/* EF ICCID under the MF (TS 102 221 v18.4 clause 13.2), EF NCP-IP of the USIM (TS 31.102 v19.5 clause 4.2.90). */
#define FID_ICCID 0x2FE2u
#define FID_NCP_IP 0x6FE2u

enum { TX_OTHER = 0, TX_SYN, TX_FIRST_ACK, TX_RESPONSE };

static bool own_begin(urdos_card *card, bool *seeded);
static bool own_commit(urdos_card *card, bool seeded);

_Static_assert(URDOS_BIP_STREAM_MAX >= URDOS_CATTP_PDU_MAX + 4u && URDOS_BIP_STREAM_MAX >= URDOS_OTA_RESPONSE_MAX &&
                   URDOS_BIP_STREAM_MAX >= URDOS_OTA_PACKET_MAX + 7u,
               "the agent's buffers hold a PDU, a whole Command Packet and a whole Response Packet");

/*
 * The default Bearer description of the packet data service, as core/src/bip.c's: precedence 3, delay 4, reliability 3,
 * peak 4, mean 31, IP (TS 31.111 v19.4 clause 8.52.2).
 */
static const uint8_t default_bearer[] = { 0x03u, 0x04u, 0x03u, 0x04u, 0x1Fu, 0x02u };

static urdos_bip *bip_of(urdos_card *card)
{
    return &card->bip;
}

/* The part of the outgoing packet SDU one SEND DATA carries. */
static uint16_t remaining_part(const urdos_bip *b)
{
    unsigned left = (unsigned)b->tx_len - b->tx_at;

    return (uint16_t)((left > URDOS_BIP_CHUNK) ? URDOS_BIP_CHUNK : left);
}

/* ---- the PUSH command ---- */

static void answer(urdos_card *card, urdos_sw sw, const uint8_t *data, uint8_t len)
{
    urdos_bip_push_state *p = &bip_of(card)->push;

    if (!p->pending) {
        return;
    }
    p->pending = false;
    p->answered = true;
    p->sw = sw;
    p->answer_len = (uint8_t)((len > URDOS_BIP_PUSH_ANSWER_MAX) ? URDOS_BIP_PUSH_ANSWER_MAX : len);
    if (p->answer_len > 0u) {
        memcpy(p->answer, data, p->answer_len);
    }
}

static void answer_code(urdos_card *card, uint8_t code)
{
    answer(card, URDOS_SW_TECHNICAL_PROBLEM, &code, 1u);
}

bool urdos_bip_push_result(urdos_card *card, urdos_sw *sw, uint8_t *data, uint8_t cap, uint8_t *len)
{
    urdos_bip_push_state *p = &bip_of(card)->push;

    if (!p->answered || cap < p->answer_len) {
        return false;
    }
    *sw = p->sw;
    *len = p->answer_len;
    memcpy(data, p->answer, p->answer_len);
    p->answered = false;
    return true;
}

/* The objects of a PUSH's data field, read once each in their order; two Text strings are the login, then the password. */
typedef struct {
    urdos_bip_bytes bearer, buffer, nan, login, password, transport, local, destination, channel_data, alpha, icon;
    urdos_bip_bytes address, subaddress, duration1, duration2, remote, wlan, text_attribute, frame;
    bool bad;
} push_objects;

static void read_objects(const uint8_t *data, uint16_t len, push_objects *o)
{
    uint16_t at = 0u;
    urdos_ctlv item;
    bool after_transport = false;
    urdos_ctlv_status status;

    memset(o, 0, sizeof(*o));
    if (data == NULL || len == 0u) {
        return;
    }
    while ((status = urdos_ctlv_next(data, len, &at, &item)) == URDOS_CTLV_OK) {
        urdos_bip_bytes *slot = NULL;

        if (item.three_byte || item.len > 0xFFu) {
            o->bad = true;
            return;
        }
        switch (item.tag) {
        case URDOS_CAT_TAG_BEARER_DESCRIPTION:
            slot = &o->bearer;
            break;
        case URDOS_CAT_TAG_BUFFER_SIZE:
            slot = &o->buffer;
            break;
        case URDOS_BIP_TAG_NETWORK_ACCESS_NAME:
            slot = &o->nan;
            break;
        case URDOS_BIP_TAG_TEXT_STRING:
            slot = o->login.present ? &o->password : &o->login;
            break;
        case URDOS_CAT_TAG_TRANSPORT_LEVEL:
            slot = &o->transport;
            after_transport = true;
            break;
        case URDOS_CAT_TAG_OTHER_ADDRESS:
            /* Clause 6.6.27.2's order: the local address comes before the transport level, the destination after it. */
            slot = after_transport ? &o->destination : &o->local;
            break;
        case URDOS_CAT_TAG_CHANNEL_DATA:
            slot = &o->channel_data;
            break;
        case URDOS_BIP_TAG_ALPHA:
            slot = &o->alpha;
            break;
        case URDOS_BIP_TAG_ICON:
            slot = &o->icon;
            break;
        case URDOS_BIP_TAG_ADDRESS:
            slot = &o->address;
            break;
        case URDOS_BIP_TAG_SUBADDRESS:
            slot = &o->subaddress;
            break;
        case URDOS_BIP_TAG_DURATION:
            slot = o->duration1.present ? &o->duration2 : &o->duration1;
            break;
        case URDOS_BIP_TAG_REMOTE_ENTITY_ADDRESS:
            slot = &o->remote;
            break;
        case URDOS_BIP_TAG_I_WLAN_IDENTIFIER:
            slot = &o->wlan;
            break;
        case URDOS_BIP_TAG_TEXT_ATTRIBUTE:
            slot = &o->text_attribute;
            break;
        case URDOS_BIP_TAG_FRAME_IDENTIFIER:
            slot = &o->frame;
            break;
        default:
            /* Any other object of OPEN CHANNEL is the card's to leave out; an object it does not know is bad data. */
            o->bad = o->bad || item.cr;
            break;
        }
        if (slot != NULL) {
            if (slot->present) {
                o->bad = true;
                return;
            }
            slot->present = true;
            slot->len = (uint8_t)item.len;
            slot->value = item.value;
        }
    }
    if (status != URDOS_CTLV_END) {
        o->bad = true;
    }
}

/* EF ICCID's ten octets (the identification data the PUSH falls back on, clauses 9.2.2 and 9.2.4). */
static bool read_iccid(const urdos_card *card, uint8_t out[10])
{
    urdos_node ef = urdos_fs_child(card->fs, urdos_fs_mf(card->fs), FID_ICCID);
    urdos_file_info info;

    return ef != URDOS_NODE_NONE && urdos_fs_info(card->fs, ef, &info) && info.kind == URDOS_FILE_EF_TRANSPARENT && info.size == 10u
           && urdos_fs_read(card->fs, ef, 0u, out, 10u);
}

/*
 * The PUSH's identification data whole (clauses 9.2.2 and 9.2.4; TS 102 127 V15.0.0 clause 5.5: the
 * application's); a SYN they do not fit is not sent (urdos_cattp_open_active refuses it: '01', SYN sent failed).
 */
static void set_ident(urdos_bip *b, const urdos_card *card, const urdos_bip_bytes *data)
{
    if (data->present) {
        b->ident_len = data->len;
        if (b->ident_len > 0u) {
            memcpy(b->ident, data->value, b->ident_len);
        }
    } else {
        b->ident_len = read_iccid(card, b->ident) ? 10u : 0u;
    }
}

/* A BER length (TS 101 220 v19 clause 7.1.2) of an EF NCP-IP TLV, ISO/IEC 8825-1: one octet or '81' and one. */
static bool tlv_at(const uint8_t *record, uint16_t len, uint16_t *at, uint8_t *tag, const uint8_t **value, uint8_t *value_len)
{
    uint16_t n;

    if (*at + 2u > len) {
        return false;
    }
    *tag = record[*at];
    n = record[*at + 1u];
    *at = (uint16_t)(*at + 2u);
    if (n == 0x81u) {
        if (*at + 1u > len) {
            return false;
        }
        n = record[*at];
        *at = (uint16_t)(*at + 1u);
        if (n < 0x80u) {
            return false;
        }
    } else if (n > 0x7Fu) {
        return false;
    }
    if (*at + n > len) {
        return false;
    }
    *value = &record[*at];
    *value_len = (uint8_t)n;
    *at = (uint16_t)(*at + n);
    return true;
}

bool urdos_bip_ncp_record(const uint8_t *record, uint16_t len, uint8_t type, const uint8_t *address, uint8_t address_len,
                          urdos_bip_ncp *out)
{
    uint16_t at = 0u;
    uint8_t tag;
    const uint8_t *v;
    uint8_t n;
    unsigned bits;
    unsigned i;

    memset(out, 0, sizeof(*out));
    /* The Data Destination Address Range TLV '83' first (mandatory): type, prefix length in bits, the prefix. */
    if (record == NULL || !tlv_at(record, len, &at, &tag, &v, &n) || tag != 0x83u || n < 2u) {
        return false;
    }
    if ((v[0] != 0x21u && v[0] != 0x57u) || v[0] != type || (type == 0x21u && address_len != 4u) || (type == 0x57u && address_len != 16u)
        || v[1] > (unsigned)address_len * 8u || n != 2u + (v[1] + 7u) / 8u) {
        return false;
    }
    bits = v[1];
    /* "All addresses where the leftmost N bits match the prefix belong to the address range"; N = 0 matches all. */
    for (i = 0u; i < bits; i++) {
        unsigned mask = 0x80u >> (i % 8u);

        if (((v[2u + i / 8u] ^ address[i / 8u]) & mask) != 0u) {
            return false;
        }
    }
    /* The Access Point Name TLV '80' (mandatory), then Login '81', Password '82', Bearer description '84'. */
    if (!tlv_at(record, len, &at, &tag, &v, &n) || tag != 0x80u) {
        return false;
    }
    out->apn_len = n;
    out->apn = v;
    while (at < len && record[at] != 0xFFu) {
        if (!tlv_at(record, len, &at, &tag, &v, &n)) {
            return false;
        }
        if (tag == 0x81u && !out->has_login) {
            out->has_login = true;
            out->login_len = n;
            out->login = v;
        } else if (tag == 0x82u && out->has_login && !out->has_password) {
            /* "The Password TLV can only be provided in a record if a Login TLV is provided in the same record." */
            out->has_password = true;
            out->password_len = n;
            out->password = v;
        } else if (tag == 0x84u && !out->has_bearer) {
            out->has_bearer = true;
            out->bearer_len = n;
            out->bearer = v;
        } else {
            return false;
        }
    }
    return true;
}

/* The first record of the USIM's EF NCP-IP for the destination, into the request (TS 31.116 v19 clause 7.2). */
static bool ncp_defaults(const urdos_card *card, const urdos_bip_bytes *destination, urdos_bip_open *r, uint8_t *keep, uint16_t cap)
{
    urdos_node adf;
    urdos_node usim = URDOS_NODE_NONE;
    urdos_node ef;
    urdos_file_info info;
    uint8_t number;
    uint16_t used = 0u;

    for (adf = urdos_fs_next_adf(card->fs, URDOS_NODE_NONE); adf != URDOS_NODE_NONE && usim == URDOS_NODE_NONE;
         adf = urdos_fs_next_adf(card->fs, adf)) {
        if (urdos_naa_of(card->fs, adf) == URDOS_NAA_USIM) {
            usim = adf;
        }
    }
    ef = (usim == URDOS_NODE_NONE) ? URDOS_NODE_NONE : urdos_fs_child(card->fs, usim, FID_NCP_IP);
    if (ef == URDOS_NODE_NONE || !urdos_fs_info(card->fs, ef, &info) || info.kind != URDOS_FILE_EF_LINEAR_FIXED
        || info.record_length == 0u || info.record_length > 0xFFu || destination->len < 1u) {
        return false;
    }
    for (number = 1u; number <= info.record_count; number++) {
        uint8_t record[0xFFu];
        urdos_bip_ncp ncp;

        /* "The priority order ... is the same as the order of the record numbers." */
        if (!urdos_fs_read_record(card->fs, ef, number, record)
            || !urdos_bip_ncp_record(record, info.record_length, destination->value[0], &destination->value[1],
                                     (uint8_t)(destination->len - 1u), &ncp)) {
            continue;
        }
        /* Everything the request points at stays in `keep`, since the record buffer goes with this loop. */
        if ((unsigned)used + ncp.apn_len + ncp.login_len + ncp.password_len + 2u > cap) {
            return false;
        }
        memcpy(&keep[used], ncp.apn, ncp.apn_len);
        r->network_access_name = (urdos_bip_bytes){ true, ncp.apn_len, &keep[used] };
        used = (uint16_t)(used + ncp.apn_len);
        if (ncp.has_login) {
            /* A Text string (clause 8.15): the data coding scheme, 8-bit data, then the value. */
            keep[used] = 0x04u;
            memcpy(&keep[used + 1u], ncp.login, ncp.login_len);
            r->login = (urdos_bip_bytes){ true, (uint8_t)(ncp.login_len + 1u), &keep[used] };
            used = (uint16_t)(used + ncp.login_len + 1u);
        }
        if (ncp.has_password) {
            keep[used] = 0x04u;
            memcpy(&keep[used + 1u], ncp.password, ncp.password_len);
            r->password = (urdos_bip_bytes){ true, (uint8_t)(ncp.password_len + 1u), &keep[used] };
        }
        return true;
    }
    return false;
}

/* The agent takes the request only when it has no other: one channel, one PUSH at a time. */
static bool agent_free(const urdos_bip *b)
{
    return !b->push.pending && !b->push.answered && b->state == URDOS_BIP_AGENT_IDLE;
}

/* The objects into the agent's buffer: the OPEN CHANNEL it owes at its next turn. */
static urdos_sw owe_open(urdos_card *card, const urdos_bip_open *r, uint8_t p2)
{
    urdos_bip *b = bip_of(card);
    uint16_t len;

    if (!urdos_bip_open_objects(card, r, b->objects, sizeof(b->objects), &len)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    b->objects_len = len;
    b->qualifier = r->qualifier;
    b->state = URDOS_BIP_AGENT_OPEN_OWED;
    b->push.pending = true;
    b->push.answered = false;
    b->push.p2 = p2;
    b->push.next_p2 = 0u;
    return URDOS_SW_OK;
}

/* Clause 9.2.1: a BIP channel opening, the command's objects over the agent's defaults. */
static urdos_sw push_open(urdos_card *card, const push_objects *o)
{
    urdos_bip_open r;
    uint8_t kind = URDOS_BIP_PACKET;
    uint8_t buffer[2];

    memset(&r, 0, sizeof(r));
    /* "Login" and "Password" both present or absent; no local address for the packet data service bearer. */
    if (o->login.present != o->password.present) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (o->bearer.present) {
        if (o->bearer.len < 1u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (!urdos_bip_bearer_offered(card, o->bearer.value[0], &kind)) {
            /* A bearer of no row or one the terminal does not offer: the card cannot ask for it. */
            return o->bearer.value[0] > 0x10u ? URDOS_SW_INCORRECT_DATA : URDOS_SW_TECHNICAL_PROBLEM;
        }
        r.bearer_type = o->bearer.value[0];
        r.bearer_parameters = (urdos_bip_bytes){ true, (uint8_t)(o->bearer.len - 1u), &o->bearer.value[1] };
    } else {
        r.bearer_type = URDOS_CAT_BEARER_PACKET_DATA;
        r.bearer_parameters = (urdos_bip_bytes){ true, (uint8_t)sizeof(default_bearer), default_bearer };
    }
    if (kind == URDOS_BIP_PACKET && o->local.present) {
        return URDOS_SW_INCORRECT_DATA;
    }
    r.kind = kind;
    r.qualifier = URDOS_BIP_OPEN_IMMEDIATE;
    r.buffer = DEFAULT_BUFFER;
    if (o->buffer.present) {
        if (o->buffer.len != 2u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        memcpy(buffer, o->buffer.value, 2u);
        r.buffer = (uint16_t)(((unsigned)buffer[0] << 8) | buffer[1]);
    }
    r.alpha = o->alpha;
    r.icon = o->icon;
    r.address = o->address;
    r.subaddress = o->subaddress;
    r.duration1 = o->duration1;
    r.duration2 = o->duration2;
    r.remote_entity = o->remote;
    r.wlan_identifier = o->wlan;
    r.text_attribute = o->text_attribute;
    r.frame = o->frame;
    r.network_access_name = o->nan;
    r.local_address = o->local;
    r.login = o->login;
    r.password = o->password;
    r.destination = o->destination;
    if (o->transport.present) {
        if (o->transport.len != 3u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        r.has_transport = true;
        r.transport = o->transport.value[0];
        r.port = (uint16_t)(((unsigned)o->transport.value[1] << 8) | o->transport.value[2]);
    }
    return owe_open(card, &r, URDOS_BIP_PUSH_OPEN);
}

static void start_link(urdos_card *card);

/* Clause 9.2.2: a CAT_TP link on the channel the PUSH '01' before it opened, or opens now. */
static urdos_sw push_cattp(urdos_card *card, const push_objects *o)
{
    urdos_bip *b = bip_of(card);
    uint16_t port;

    if (!o->transport.present || o->transport.len != 3u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* "the transport protocol type is insignificant"; a port of 0 names none (TS 102 127 V15.0.0 clause 5.3.1.2). */
    port = (uint16_t)(((unsigned)o->transport.value[1] << 8) | o->transport.value[2]);
    if (port == 0u || (o->buffer.present && o->buffer.len != 0u && o->buffer.len != 2u)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    b->cattp_port = port;
    /* "If the Max SDU size data object is not present ... or is null ... the UICC shall use another appropriate value." */
    b->cattp_sdu = LINK_SDU;
    if (o->buffer.present && o->buffer.len == 2u) {
        uint16_t asked = (uint16_t)(((unsigned)o->buffer.value[0] << 8) | o->buffer.value[1]);

        if (asked > 0u && asked <= LINK_SDU) {
            b->cattp_sdu = asked;
        }
    }
    set_ident(b, card, &o->channel_data);
    b->cattp_wanted = true;
    if (b->push.pending && b->push.p2 == URDOS_BIP_PUSH_OPEN) {
        /* The '01' of the same script waits for its TERMINAL RESPONSE: the link follows it, and its answer is this one's. */
        b->push.next_p2 = URDOS_BIP_PUSH_CATTP;
        return URDOS_SW_OK;
    }
    if (!agent_free(b) && !(b->state == URDOS_BIP_AGENT_CHANNEL && !b->push.pending)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    b->push.pending = true;
    b->push.answered = false;
    b->push.p2 = URDOS_BIP_PUSH_CATTP;
    if (b->state != URDOS_BIP_AGENT_CHANNEL) {
        /* No channel to establish the link on: the SYN cannot be sent (clause 9.2.2, '01'). */
        b->cattp_wanted = false;
        answer_code(card, URDOS_BIP_PUSH_SYN_SENT_FAILED);
    } else {
        start_link(card);
    }
    return URDOS_SW_OK;
}

/* Clause 9.2.3 and TS 31.116 v19 clause 7.2: a TCP connection, NAN, login and password from the command or EF NCP-IP. */
static urdos_sw push_tcp(urdos_card *card, const push_objects *o)
{
    urdos_bip_open r;
    uint8_t kind = 0u;
    uint8_t keep[3u * 0x100u];

    memset(&r, 0, sizeof(r));
    if (!o->bearer.present || o->bearer.len < 1u || !o->transport.present || o->transport.len != 3u
        || o->transport.value[0] != URDOS_BIP_TRANSPORT_TCP_REMOTE || !o->destination.present || o->destination.len < 1u
        || o->login.present != o->password.present) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!urdos_bip_bearer_offered(card, o->bearer.value[0], &kind)) {
        return o->bearer.value[0] > 0x10u ? URDOS_SW_INCORRECT_DATA : URDOS_SW_TECHNICAL_PROBLEM;
    }
    r.kind = kind;
    r.qualifier = URDOS_BIP_OPEN_IMMEDIATE;
    r.bearer_type = o->bearer.value[0];
    r.bearer_parameters = (urdos_bip_bytes){ true, (uint8_t)(o->bearer.len - 1u), &o->bearer.value[1] };
    r.buffer = DEFAULT_BUFFER;
    r.has_transport = true;
    r.transport = URDOS_BIP_TRANSPORT_TCP_REMOTE;
    r.port = (uint16_t)(((unsigned)o->transport.value[1] << 8) | o->transport.value[2]);
    r.destination = o->destination;
    if (o->nan.present || o->login.present) {
        r.network_access_name = o->nan;
        r.login = o->login;
        r.password = o->password;
    } else {
        /* No match leaves the terminal's own defaults (TS 102 223 v18.3 clause 6.6.27.2), as the command without them would. */
        (void)ncp_defaults(card, &o->destination, &r, keep, sizeof(keep));
    }
    return owe_open(card, &r, URDOS_BIP_PUSH_TCP);
}

/* Clause 9.2.4: the identification packet on the TCP connection. */
static urdos_sw push_identification(urdos_card *card, const push_objects *o)
{
    urdos_bip *b = bip_of(card);
    const urdos_bip_channel *c = urdos_bip_channel_of(card, b->channel);

    set_ident(b, card, &o->channel_data);
    if (b->push.pending && b->push.p2 == URDOS_BIP_PUSH_TCP) {
        b->push.next_p2 = URDOS_BIP_PUSH_IDENTIFICATION;
        b->ident_owed = true;
        return URDOS_SW_OK;
    }
    if (b->push.pending || b->push.answered) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    b->push.pending = true;
    b->push.p2 = URDOS_BIP_PUSH_IDENTIFICATION;
    if (b->state != URDOS_BIP_AGENT_CHANNEL || c == NULL || c->transport != URDOS_BIP_TRANSPORT_TCP_REMOTE) {
        answer(card, URDOS_SW_TECHNICAL_PROBLEM, NULL, 0u);
        return URDOS_SW_OK;
    }
    b->ident_owed = true;
    return URDOS_SW_OK;
}

urdos_sw urdos_bip_push(urdos_card *card, uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t len)
{
    urdos_bip *b = bip_of(card);
    push_objects o;

    /* Table 9.1: CLA '80' INS 'EC', P1 '01' ('80' reserved for application specific usage, of which this card has none). */
    if (p1 != 0x01u || p2 < URDOS_BIP_PUSH_OPEN || p2 > URDOS_BIP_PUSH_IDENTIFICATION) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    read_objects(data, len, &o);
    if (o.bad || (len > 0u && data == NULL)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    switch (p2) {
    case URDOS_BIP_PUSH_OPEN:
    case URDOS_BIP_PUSH_TCP:
        if (!agent_free(b)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        /* The terminal has to offer OPEN CHANNEL at all; else it is the terminal's "beyond capabilities" ('30'). */
        if (!urdos_terminal_offers(card, 12u, 1u)) {
            static const uint8_t beyond[] = { URDOS_CAT_TAG_RESULT, 0x01u, 0x30u };

            b->push.pending = true;
            answer(card, URDOS_SW_TECHNICAL_PROBLEM, beyond, (uint8_t)sizeof(beyond));
            return URDOS_SW_OK;
        }
        return (p2 == URDOS_BIP_PUSH_OPEN) ? push_open(card, &o) : push_tcp(card, &o);
    case URDOS_BIP_PUSH_CATTP:
        return push_cattp(card, &o);
    default:
        return push_identification(card, &o);
    }
}

/* ---- the agent's channel and its link ---- */

static void start_link(urdos_card *card)
{
    urdos_bip *b = bip_of(card);
    urdos_cattp_config config = { LINK_PDU, LINK_SDU, LINK_RETRIES, LINK_RETRANSMIT, LINK_CLOSE_WAIT };
    uint8_t random[4] = { 0 };

    const urdos_bip_channel *c = urdos_bip_channel_of(card, b->channel);

    config.sdu_max = b->cattp_sdu;
    /* TS 102 127 V15.0.0 clause 5.2.2: "the buffer size of the Terminal Equipment ... shall be taken into account". */
    if (c != NULL && c->buffer >= URDOS_CATTP_MIN_PDU_LENGTH && c->buffer < config.pdu_max) {
        config.pdu_max = c->buffer;
    }
    b->cattp_wanted = false;
    /* The initial sequence number and the allocated port from the card's random numbers (TS 102 127 V15.0.0 clauses 5.3.1.1, 5.3.2.1). */
    (void)urdos_card_random(card, random, sizeof(random));
    if (!urdos_cattp_init(&b->cattp, &config)
        || urdos_cattp_open_active(&b->cattp, 0u, b->cattp_port, (uint16_t)(((unsigned)random[0] << 8) | random[1]),
                                   (uint16_t)(((unsigned)random[2] << 8) | random[3]), b->ident, b->ident_len)
               != URDOS_CATTP_DONE) {
        answer_code(card, URDOS_BIP_PUSH_SYN_SENT_FAILED);
    }
}

/* What a CAT_TP event means to the PUSH, the upper layer, and the channel (TS 102 226 v19 9.2.2, 9.3). */
static void after_link_event(urdos_card *card)
{
    urdos_bip *b = bip_of(card);
    uint8_t signals = urdos_cattp_signals(&b->cattp);
    uint8_t sdu[URDOS_CATTP_SDU_MAX];
    uint16_t len = 0u;

    if ((signals & (URDOS_CATTP_SIGNAL_REFUSED | URDOS_CATTP_SIGNAL_RESET)) != 0u && b->push.p2 == URDOS_BIP_PUSH_CATTP) {
        answer_code(card, URDOS_BIP_PUSH_SYN_ACK_NOT_RECEIVED);
    }
    while (urdos_cattp_receive(&b->cattp, sdu, sizeof(sdu), &len) == URDOS_CATTP_DONE) {
        uint8_t response[URDOS_CATTP_SDU_MAX];
        uint16_t response_len = 0u;

        /* TS 102 225 v19 clause 6: a Command Packet to the OTA side, its Response Packet back on the link. */
        if (urdos_bip_command_packet(sdu, len)) {
            b->ota_packets++;
            b->ota_last_len = len;
            bool seeded = false;

            if (own_begin(card, &seeded)) {
                bool taken = urdos_ota_ip_packet(card, sdu, len, response, sizeof(response), &response_len);

                if (own_commit(card, seeded) && taken && response_len > 0u) {
                    (void)urdos_cattp_send(&b->cattp, response, response_len);
                }
            }
        }
    }
    /* Clause 9.3: the channel is closed once its only link has been. */
    if (b->cattp.state == URDOS_CATTP_CLOSED && b->cattp.config.pdu_max != 0u && b->state == URDOS_BIP_AGENT_CHANNEL
        && b->tx_len == 0u && b->cattp.outbox_count == 0u) {
        memset(&b->cattp, 0, sizeof(b->cattp));
        b->state = URDOS_BIP_AGENT_CLOSE_OWED;
    }
}

/*
 * A secured packet reaches the OTA side from a TERMINAL RESPONSE's outcome, which the CAT
 * runtime handles after the command's transaction has been committed (core/src/card.c):
 * its counters and its commands' writes go into a transaction of their own here, the
 * Response Packet given only when that held. With no file system the packet is not taken.
 */
static bool own_begin(urdos_card *card, bool *seeded)
{
    *seeded = card->random.seeded;
    return urdos_card_has_files(card) && urdos_tx_begin(urdos_card_tx(card));
}

static bool own_commit(urdos_card *card, bool seeded)
{
    if (urdos_tx_commit(urdos_card_tx(card))) {
        return true;
    }
    if (!seeded) {
        urdos_random_clear(&card->random);
    }
    return false;
}

/* Whether the agent's channel is a PUSH's TCP connection (TS 102 226 v19 clause 9.2.3), not a CAT_TP link's UDP. */
static bool tcp_channel(urdos_card *card)
{
    const urdos_bip_channel *c = urdos_bip_channel_of(card, bip_of(card)->channel);

    return c != NULL && c->open && c->transport == URDOS_BIP_TRANSPORT_TCP_REMOTE;
}

/*
 * TS 102 225 v19 clause 7 on a PUSH's TCP connection: "One or more generic secured command packets shall be
 * transported from the sending entity as TCP application data", each to urdos_ota_tcp (core/src/ota.c) as it
 * comes whole, "forwarded to the applications based on the TAR"; its Response Packet goes back with SEND DATA
 * before the next packet is taken. What is left waits for the rest of its packet; a stream whose start reads as
 * no packet (another identifier, a length that does not read) or that fills the buffer without one is dropped.
 */
static void tcp_arrival(urdos_card *card)
{
    urdos_bip *b = bip_of(card);
    uint16_t at = 0u;
    uint16_t used = 1u;
    uint16_t out_len = 0u;

    while (b->tx_len == 0u && at < b->rx_len && used != 0u) {
        bool seeded = false;

        if (!own_begin(card, &seeded)) {
            break;
        }
        used = urdos_ota_tcp(card, &b->rx[at], (uint16_t)(b->rx_len - at), &out_len);
        if (!own_commit(card, seeded)) {
            out_len = 0u;
        }
        if (used == 0u) {
            break;
        }
        at = (uint16_t)(at + used);
        b->ota_packets++;
        b->ota_last_len = used;
        if (out_len > 0u && out_len <= sizeof(b->tx)) {
            memcpy(b->tx, card->ota_octets.response, out_len);
            b->tx_len = out_len;
            b->tx_at = 0u;
            b->tx_kind = TX_RESPONSE;
        }
    }
    if (at > 0u) {
        memmove(b->rx, &b->rx[at], (size_t)(b->rx_len - at));
        b->rx_len = (uint16_t)(b->rx_len - at);
    }
    if (b->rx_len > 0u && b->tx_len == 0u && (b->rx[0] != 0x01u || b->rx_len >= sizeof(b->rx))) {
        b->rx_len = 0u;
    }
}

static bool outcome_performed(const urdos_card *card)
{
    const urdos_proactive_outcome *o = &card->proactive.outcome;

    return o->kind == URDOS_OUTCOME_ANSWERED && o->has_result && urdos_cat_result_class_of(o->general) == URDOS_CAT_RESULT_PERFORMED;
}

/* Clause 9.2.1: the Result TLV of the TERMINAL RESPONSE as the additional response data. */
static void answer_result(urdos_card *card)
{
    const urdos_proactive_outcome *o = &card->proactive.outcome;
    uint8_t result[2u + 1u + URDOS_RESULT_ADDITIONAL_MAX];
    uint8_t extra = (uint8_t)((o->additional_len > URDOS_RESULT_ADDITIONAL_MAX) ? URDOS_RESULT_ADDITIONAL_MAX : o->additional_len);

    result[0] = URDOS_CAT_TAG_RESULT;
    result[1] = (uint8_t)(1u + extra);
    result[2] = o->general;
    memcpy(&result[3], o->additional, extra);
    answer(card, URDOS_SW_TECHNICAL_PROBLEM, result, (uint8_t)(3u + extra));
}

static void opened(urdos_card *card, const uint8_t *response, uint16_t len)
{
    urdos_bip *b = bip_of(card);
    urdos_bip_opened o;
    urdos_bip_channel *c;

    if (!outcome_performed(card) || response == NULL || !urdos_bip_read_opened(response, len, &o) || !o.has_status
        || (c = urdos_bip_channel_of(card, o.channel)) == NULL) {
        b->state = URDOS_BIP_AGENT_IDLE;
        b->cattp_wanted = false;
        b->ident_owed = false;
        if (card->proactive.outcome.has_result && b->push.next_p2 != URDOS_BIP_PUSH_CATTP) {
            answer_result(card);
        } else if (b->push.next_p2 == URDOS_BIP_PUSH_CATTP) {
            answer_code(card, URDOS_BIP_PUSH_SYN_SENT_FAILED);
        } else {
            answer(card, URDOS_SW_TECHNICAL_PROBLEM, NULL, 0u);
        }
        return;
    }
    b->channel = o.channel;
    memset(c, 0, sizeof(*c));
    c->open = true;
    c->owner = AGENT;
    c->status = o.status;
    c->further = o.further;
    c->buffer = o.has_buffer ? o.buffer : 0u;
    c->bearer_type = o.bearer_type;
    c->kind = URDOS_BIP_PACKET;
    c->transport = b->push.p2 == URDOS_BIP_PUSH_TCP ? URDOS_BIP_TRANSPORT_TCP_REMOTE : URDOS_BIP_TRANSPORT_UDP_REMOTE;
    b->state = URDOS_BIP_AGENT_CHANNEL;
    /* "general result < '10'": '90 00'; a link or an identification packet the script asked for next goes on first. */
    if (b->push.next_p2 == URDOS_BIP_PUSH_CATTP) {
        b->push.p2 = URDOS_BIP_PUSH_CATTP;
        start_link(card);
    } else if (b->push.next_p2 == URDOS_BIP_PUSH_IDENTIFICATION) {
        b->push.p2 = URDOS_BIP_PUSH_IDENTIFICATION;
    } else {
        answer(card, URDOS_SW_OK, NULL, 0u);
        if (b->cattp_wanted) {
            start_link(card);
        }
    }
}

static void agent_outcome(urdos_card *card, const uint8_t *response, uint16_t len)
{
    urdos_bip *b = bip_of(card);
    const urdos_proactive_outcome *o = &card->proactive.outcome;

    switch (o->type) {
    case URDOS_CAT_OPEN_CHANNEL:
        if (b->state == URDOS_BIP_AGENT_OPEN_ISSUED) {
            opened(card, response, len);
        } else if (b->local_owed) {
            b->local_owed = false;
        }
        return;
    case URDOS_CAT_SEND_DATA: {
        uint16_t sent = remaining_part(b);

        if (!outcome_performed(card)) {
            /* Clause 9.2.2: the SYN, or the first ACK, that could not be sent; the link cannot go on without it. */
            if (b->push.p2 == URDOS_BIP_PUSH_CATTP && b->push.pending) {
                answer_code(card, (b->tx_kind == TX_FIRST_ACK) ? URDOS_BIP_PUSH_ACK_SENT_FAILED : URDOS_BIP_PUSH_SYN_SENT_FAILED);
            } else if (b->push.p2 == URDOS_BIP_PUSH_IDENTIFICATION) {
                answer(card, URDOS_SW_TECHNICAL_PROBLEM, NULL, 0u);
            }
            b->tx_len = 0u;
            b->tx_at = 0u;
            memset(&b->cattp, 0, sizeof(b->cattp));
            b->state = URDOS_BIP_AGENT_CLOSE_OWED;
            return;
        }
        b->tx_at = (uint16_t)(b->tx_at + sent);
        if (b->tx_at >= b->tx_len) {
            bool was_response = b->tx_kind == TX_RESPONSE;

            b->tx_len = 0u;
            b->tx_at = 0u;
            /*
             * Clause 9.1.2: complete "once the link reaches the OPEN state", which for the card is the first ACK sent (TS 102
             * 127 Figure 30), so that "ACK sent failed" can still be its answer; clause 9.2.4: the identification packet sent.
             */
            if (b->push.pending && ((b->push.p2 == URDOS_BIP_PUSH_CATTP && b->tx_kind == TX_FIRST_ACK)
                                    || (b->push.p2 == URDOS_BIP_PUSH_IDENTIFICATION && b->tx_kind == TX_OTHER))) {
                answer(card, URDOS_SW_OK, NULL, 0u);
            }
            /* A Response Packet of the TCP connection sent: the next Command Packet already in, if any (clause 7). */
            if (was_response && b->rx_len > 0u) {
                b->tx_kind = TX_OTHER;
                tcp_arrival(card);
            }
        }
        after_link_event(card);
        return;
    }
    case URDOS_CAT_RECEIVE_DATA: {
        const uint8_t *v;
        uint16_t n;
        bool tcp = tcp_channel(card);

        b->rx_owed = false;
        if (!outcome_performed(card) || response == NULL || !urdos_cat_object(response, len, URDOS_CAT_TAG_CHANNEL_DATA, &v, &n)) {
            b->rx_len = 0u;
            return;
        }
        if (b->rx_len + n > (tcp ? sizeof(b->rx) : URDOS_CATTP_PDU_MAX + 4u)) {
            /* Larger than any PDU the card takes: dropped whole, as an oversized PDU is (TS 102 127 V15.0.0 clause 5.1). */
            b->rx_len = 0u;
        } else {
            memcpy(&b->rx[b->rx_len], v, n);
            b->rx_len = (uint16_t)(b->rx_len + n);
        }
        /* Clause 6.4.29: the bytes still in the channel buffer; none left is the end of the packet SDU (clause 6.4.29). */
        if (urdos_cat_object_defined(response, len, URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &v, &n) && n == 1u && v[0] > 0u) {
            b->rx_owed = true;
            return;
        }
        if (tcp) {
            tcp_arrival(card);
            return;
        }
        if (b->rx_len > 0u) {
            urdos_cattp_arrival(&b->cattp, b->rx, b->rx_len);
        }
        b->rx_len = 0u;
        after_link_event(card);
        return;
    }
    case URDOS_CAT_CLOSE_CHANNEL: {
        urdos_bip_channel *c = urdos_bip_channel_of(card, b->channel);

        if (c != NULL) {
            memset(c, 0, sizeof(*c));
        }
        b->channel = 0u;
        b->state = URDOS_BIP_AGENT_IDLE;
        return;
    }
    default:
        return;
    }
}

static urdos_sw agent_event(urdos_card *card, uint8_t event, const uint8_t *objects, uint16_t len)
{
    urdos_bip *b = bip_of(card);
    uint8_t channel = 0u;
    uint8_t value = 0u;
    uint8_t further = 0u;
    urdos_bip_channel *c;

    switch (event) {
    case URDOS_CAT_EVENT_DATA_AVAILABLE:
        if (!urdos_bip_read_data_available(objects, len, &channel, &value)) {
            return URDOS_SW_OK;
        }
        /* The channel table is the runtime's (urdos_bip_note_event, before this event reached the agent). */
        if (channel == b->channel && b->state == URDOS_BIP_AGENT_CHANNEL && value > 0u) {
            b->rx_owed = true;
        }
        return URDOS_SW_OK;
    case URDOS_CAT_EVENT_CHANNEL_STATUS:
        if (!urdos_bip_read_channel_status(objects, len, &channel, &value, &further)) {
            return URDOS_SW_OK;
        }
        c = urdos_bip_channel_of(card, channel);
        /* The agent's link dropped (clause 8.56, '05'): its CAT_TP link goes with it, and so does a PUSH waiting on it. */
        if (channel == b->channel && b->state == URDOS_BIP_AGENT_CHANNEL && c != NULL
            && !urdos_bip_status_established(c->kind, c->transport, value) && further == URDOS_CAT_CHANNEL_LINK_DROPPED) {
            if (b->push.p2 == URDOS_BIP_PUSH_CATTP) {
                answer_code(card, URDOS_BIP_PUSH_SYN_ACK_NOT_RECEIVED);
            }
            memset(&b->cattp, 0, sizeof(b->cattp));
            b->tx_len = 0u;
            b->state = URDOS_BIP_AGENT_CLOSE_OWED;
        }
        return URDOS_SW_OK;
    case URDOS_BIP_EVENT_LOCAL_CONNECTION: {
        urdos_bip_local_connection lc;
        static const uint8_t bearers[] = { 0x04u, 0x05u, 0x06u, 0x07u, 0x10u };

        /* Clause 7.5.14.1: the terminal waits for an OPEN CHANNEL "with the parameters given in the event". */
        if (!urdos_bip_read_local_connection(objects, len, &lc) || lc.technology >= sizeof(bearers) || b->state != URDOS_BIP_AGENT_IDLE
            || (lc.has_remote && lc.remote_len > sizeof(b->local_remote))) {
            return URDOS_SW_OK;
        }
        b->local_owed = true;
        b->local_bearer = bearers[lc.technology];
        b->local_service = lc.service;
        b->local_remote_len = lc.has_remote ? lc.remote_len : 0u;
        if (lc.has_remote) {
            memcpy(b->local_remote, lc.remote, lc.remote_len);
        }
        return URDOS_SW_OK;
    }
    default:
        return URDOS_SW_OK;
    }
}

/* The OPEN CHANNEL of a local bearer in the server case (clause 6.4.27.3): the event's service, the remote device. */
static bool open_local(urdos_card *card)
{
    urdos_bip *b = bip_of(card);
    urdos_bip_open r;
    uint8_t parameters[3];

    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_LOCAL;
    r.qualifier = URDOS_BIP_OPEN_IMMEDIATE;
    r.bearer_type = b->local_bearer;
    /* Clause 6.6.27.3: as a server, the local Service Identifier and Service Record ('00', "not meaningful", clause 8.63). */
    parameters[0] = b->local_service;
    parameters[1] = 0x00u;
    r.bearer_parameters = (urdos_bip_bytes){ true, 2u, parameters };
    r.buffer = DEFAULT_BUFFER;
    if (b->local_remote_len > 0u) {
        r.remote_entity = (urdos_bip_bytes){ true, b->local_remote_len, b->local_remote };
    }
    return urdos_bip_open_channel(card, AGENT, &r);
}

static void agent_run(urdos_card *card)
{
    urdos_bip *b = bip_of(card);
    uint16_t n;

    if (b->local_owed && b->state == URDOS_BIP_AGENT_IDLE) {
        if (!open_local(card)) {
            b->local_owed = false;
        }
        return;
    }
    switch (b->state) {
    case URDOS_BIP_AGENT_OPEN_OWED:
        if (urdos_proactive_issue(card, AGENT, URDOS_CAT_OPEN_CHANNEL, b->qualifier, URDOS_CAT_DEVICE_TERMINAL, b->objects,
                                  b->objects_len)) {
            b->state = URDOS_BIP_AGENT_OPEN_ISSUED;
        }
        return;
    case URDOS_BIP_AGENT_CLOSE_OWED:
        if (urdos_bip_close_channel(card, AGENT, b->channel, 0x00u, NULL)) {
            b->state = URDOS_BIP_AGENT_CLOSE_ISSUED;
        } else {
            b->state = URDOS_BIP_AGENT_IDLE;
        }
        return;
    case URDOS_BIP_AGENT_CHANNEL:
        break;
    default:
        return;
    }
    if (b->tx_len == 0u && b->ident_owed) {
        b->ident_owed = false;
        b->tx_len = urdos_bip_identification_packet(b->ident, b->ident_len, b->tx, (uint16_t)sizeof(b->tx));
        b->tx_at = 0u;
        b->tx_kind = TX_OTHER;
    }
    if (b->tx_len == 0u && urdos_cattp_take(&b->cattp, b->tx, (uint16_t)sizeof(b->tx), &n)) {
        b->tx_len = n;
        b->tx_at = 0u;
        /* The SYN and the ACK that answers the SYN/ACK, for the PUSH's report (clause 9.2.2). */
        b->tx_kind = ((b->tx[0] & URDOS_CATTP_SYN) != 0u) ? TX_SYN
                     : (b->cattp.state == URDOS_CATTP_OPEN && b->push.pending && b->push.p2 == URDOS_BIP_PUSH_CATTP) ? TX_FIRST_ACK
                                                                                                                      : TX_OTHER;
    }
    if (b->tx_len > 0u) {
        uint16_t part = remaining_part(b);

        /* TS 102 127 V15.0.0 clause 6.1: one PDU is one packet SDU, in "store" parts and the last "send immediately" (6.4.30). */
        (void)urdos_bip_send_data(card, AGENT, b->channel, b->tx_at + part >= b->tx_len, &b->tx[b->tx_at], part, NULL);
        return;
    }
    if (b->rx_owed) {
        uint8_t available = urdos_bip_channel_of(card, b->channel)->available;

        (void)urdos_cat_receive_data(card, AGENT, b->channel, (available == 0u || available > URDOS_BIP_CHUNK) ? URDOS_BIP_CHUNK : available);
        return;
    }
    /* A turn with nothing to send is the link's clock: its retransmissions and its CLOSE-WAIT (TS 102 127 V15.0.0 Figures 36, 37). */
    if (b->cattp.config.pdu_max != 0u && b->cattp.state != URDOS_CATTP_CLOSED) {
        b->idle_turns++;
        if (b->idle_turns >= TURNS_PER_TICK) {
            b->idle_turns = 0u;
            urdos_cattp_tick(&b->cattp, 1u);
            after_link_event(card);
        }
    }
}

static void agent_profile(urdos_card *card)
{
    bip_of(card)->idle_turns = 0u;
}

static const uint8_t agent_events[] = { URDOS_CAT_EVENT_DATA_AVAILABLE, URDOS_CAT_EVENT_CHANNEL_STATUS, URDOS_BIP_EVENT_LOCAL_CONNECTION };

const urdos_toolkit_application urdos_bip_agent_application = {
    AGENT,
    agent_events,
    (uint8_t)sizeof(agent_events),
    0u,
    agent_profile,
    agent_outcome,
    agent_event,
    NULL,
    agent_run,
    NULL,
    NULL,
};
