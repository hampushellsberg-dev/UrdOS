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
 * UrdOS: the commands of the Bearer Independent Protocol (TS 102 223 v18.3 clauses 6.4.27 to 6.4.31) for
 * an application of the build.
 *
 * Each is issued only when the terminal's profile offers it (clause 5.2) and the slot is free. The
 * qualifiers are the rows of core/include/urdos/cat.h; a channel is the one the terminal assigned, '21'
 * to '27' as a destination (clause 8.7). Each object carries the comprehension required flag as the test
 * sequences of TS 31.124 v18.7 code it: clear on the objects of OPEN CHANNEL, set on the Channel data of
 * SEND DATA and the Channel data length of RECEIVE DATA, as on Command details and Device identities.
 */
#include <string.h>

#include "internal.h"
#include "urdos/bip.h"
#include "urdos/cat.h"
#include "urdos/ctlv.h"

#define CR 0x80u
#define QUALIFIER_BIT(bit, value, name) | (uint8_t)((value) << ((bit) - 1u))

/*
 * Bearer type '02' and its parameters (TS 31.111 v19.4 clause 8.52.2): precedence class 3, delay class 4,
 * reliability class 3, peak throughput class 4, mean throughput class 31, packet data protocol '02' (IP),
 * the classes of PROACTIVE COMMAND: OPEN CHANNEL 1.1.1 of TS 31.124 v18.7 clause 27.22.4.30.1.4.2. The
 * clause takes the classes from TS 27.007, which takes them from TS 23.107, not in the library.
 */
static const uint8_t bearer[] = { URDOS_CAT_BEARER_PACKET_DATA, 0x03u, 0x04u, 0x03u, 0x04u, 0x1Fu, 0x02u };

/* A field of the profile; a byte the profile does not carry offers nothing. */
static unsigned profile_field(const urdos_card *card, uint8_t byte, uint8_t bit, uint8_t width)
{
    if (!card->terminal.profile_received || byte == 0u || byte > card->terminal.profile_len) {
        return 0u;
    }
    return ((unsigned)card->terminal.profile[byte - 1u] >> (bit - 1u)) & ((1u << width) - 1u);
}

static bool channel_device(uint8_t channel, uint8_t *device)
{
    if (channel < 1u || channel > 7u) {
        return false;
    }
    *device = URDOS_CAT_DEVICE_CHANNEL(channel);
    return true;
}

bool urdos_cat_open_channel(urdos_card *card, uint8_t owner, uint8_t transport, const uint8_t address[4], uint16_t port,
                            uint16_t buffer)
{
    static const uint8_t qualifier = (uint8_t)(0u URDOS_CAT_OPEN_CHANNEL_QUALIFIER(QUALIFIER_BIT));
    uint8_t objects[32];
    uint16_t at = 0u;
    const uint8_t size[2] = { (uint8_t)(buffer >> 8), (uint8_t)buffer };
    const uint8_t level[3] = { transport, (uint8_t)(port >> 8), (uint8_t)port };
    uint8_t destination[5];
    unsigned channels = 0u;
    bool transport_offered = false;

#define URDOS_FIELD(byte, bit, width, name) channels = profile_field(card, (byte), (bit), (width));
    URDOS_CAT_PROFILE_FIELDS(URDOS_FIELD)
#undef URDOS_FIELD
    /*
     * A transport of clause 6.6.27.2's client mode (UDP or TCP, remote; clause 8.59), with
     * its bit of byte 17. Every transport of the table is used by the card
     * (urdos_bip_open_channel); this OPEN CHANNEL of a remote client keeps to the two it is.
     */
#define URDOS_TRANSPORT(value, name, use, byte, bit)                                   \
    if (transport == (value) && (use) == URDOS_CAT_CODING_USED &&                      \
        ((value) == URDOS_CAT_TRANSPORT_UDP_CLIENT_REMOTE || (value) == URDOS_CAT_TRANSPORT_TCP_CLIENT_REMOTE)) { \
        transport_offered = urdos_terminal_offers(card, (byte), (bit));                \
    }
    URDOS_CAT_TRANSPORT_TABLE(URDOS_TRANSPORT)
#undef URDOS_TRANSPORT
    /* Byte 12 bit 1, the bearer of byte 13 bit 2, a channel at all (byte 13 bits 6 to 8). */
    if (urdos_toolkit_application_of(owner) == NULL || !urdos_terminal_offers(card, 12u, 1u) || !urdos_terminal_offers(card, 13u, 2u)
        || channels == 0u || buffer == 0u || !transport_offered) {
        return false;
    }
    destination[0] = URDOS_CAT_ADDRESS_IPV4;
    memcpy(&destination[1], address, 4u);
    if (!urdos_ctlv_put(objects, sizeof(objects), &at, URDOS_CAT_TAG_BEARER_DESCRIPTION, bearer, sizeof(bearer))
        || !urdos_ctlv_put(objects, sizeof(objects), &at, URDOS_CAT_TAG_BUFFER_SIZE, size, sizeof(size))
        || !urdos_ctlv_put(objects, sizeof(objects), &at, URDOS_CAT_TAG_TRANSPORT_LEVEL, level, sizeof(level))
        || !urdos_ctlv_put(objects, sizeof(objects), &at, URDOS_CAT_TAG_OTHER_ADDRESS, destination, sizeof(destination))) {
        return false;
    }
    return urdos_proactive_issue(card, owner, URDOS_CAT_OPEN_CHANNEL, qualifier, URDOS_CAT_DEVICE_TERMINAL, objects, at);
}

bool urdos_cat_open_channel_dns(urdos_card *card, uint8_t owner, uint16_t buffer)
{
    static const uint8_t qualifier = (uint8_t)(0u URDOS_CAT_OPEN_CHANNEL_DNS_QUALIFIER(QUALIFIER_BIT));
    uint8_t objects[16];
    uint16_t at = 0u;
    const uint8_t size[2] = { (uint8_t)(buffer >> 8), (uint8_t)buffer };
    unsigned channels = 0u;

#define URDOS_FIELD(byte, bit, width, name) channels = profile_field(card, (byte), (bit), (width));
    URDOS_CAT_PROFILE_FIELDS(URDOS_FIELD)
#undef URDOS_FIELD
    /*
     * Clause 6.6.27.2: "If the terminal indicates in its terminal profile that it supports DNS server address request, the
     * UICC may request" them (byte 33 bit 1), and then the transport level and the data destination address "shall not
     * be present". The bearer and the channel count as for any OPEN CHANNEL of the packet data service bearer.
     */
    if (urdos_toolkit_application_of(owner) == NULL || !urdos_terminal_offers(card, 12u, 1u) || !urdos_terminal_offers(card, 13u, 2u)
        || !urdos_terminal_offers(card, 33u, 1u) || channels == 0u || buffer == 0u) {
        return false;
    }
    if (!urdos_ctlv_put(objects, sizeof(objects), &at, URDOS_CAT_TAG_BEARER_DESCRIPTION, bearer, sizeof(bearer))
        || !urdos_ctlv_put(objects, sizeof(objects), &at, URDOS_CAT_TAG_BUFFER_SIZE, size, sizeof(size))) {
        return false;
    }
    return urdos_proactive_issue(card, owner, URDOS_CAT_OPEN_CHANNEL, qualifier, URDOS_CAT_DEVICE_TERMINAL, objects, at);
}

bool urdos_cat_send_data(urdos_card *card, uint8_t owner, uint8_t channel, const uint8_t *data, uint16_t len)
{
    static const uint8_t qualifier = (uint8_t)(0u URDOS_CAT_SEND_DATA_QUALIFIER(QUALIFIER_BIT));
    uint8_t objects[URDOS_PROACTIVE_MAX];
    uint16_t at = 0u;
    uint8_t device;

    if (urdos_toolkit_application_of(owner) == NULL || !urdos_terminal_offers(card, 12u, 4u) || !channel_device(channel, &device)
        || len == 0u) {
        return false;
    }
    if (!urdos_ctlv_put(objects, sizeof(objects), &at, CR | URDOS_CAT_TAG_CHANNEL_DATA, data, len)) {
        return false;
    }
    return urdos_proactive_issue(card, owner, URDOS_CAT_SEND_DATA, qualifier, device, objects, at);
}

bool urdos_cat_receive_data(urdos_card *card, uint8_t owner, uint8_t channel, uint8_t len)
{
    uint8_t objects[3];
    uint16_t at = 0u;
    uint8_t device;

    if (urdos_toolkit_application_of(owner) == NULL || !urdos_terminal_offers(card, 12u, 3u) || !channel_device(channel, &device)
        || len == 0u) {
        return false;
    }
    if (!urdos_ctlv_put(objects, sizeof(objects), &at, CR | URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &len, 1u)) {
        return false;
    }
    /* Clause 8.6: RECEIVE DATA has no qualifier bit that is not RFU. */
    return urdos_proactive_issue(card, owner, URDOS_CAT_RECEIVE_DATA, 0x00u, device, objects, at);
}

bool urdos_cat_close_channel(urdos_card *card, uint8_t owner, uint8_t channel)
{
    static const uint8_t qualifier = (uint8_t)(0u URDOS_CAT_CLOSE_CHANNEL_QUALIFIER(QUALIFIER_BIT));
    uint8_t device;

    if (urdos_toolkit_application_of(owner) == NULL || !urdos_terminal_offers(card, 12u, 2u) || !channel_device(channel, &device)) {
        return false;
    }
    return urdos_proactive_issue(card, owner, URDOS_CAT_CLOSE_CHANNEL, qualifier, device, NULL, 0u);
}

bool urdos_cat_get_channel_status(urdos_card *card, uint8_t owner)
{
    if (urdos_toolkit_application_of(owner) == NULL || !urdos_terminal_offers(card, 12u, 5u)) {
        return false;
    }
    /* Clause 8.6: no qualifier bit of GET CHANNEL STATUS is not RFU. */
    return urdos_proactive_issue(card, owner, URDOS_CAT_GET_CHANNEL_STATUS, 0x00u, URDOS_CAT_DEVICE_TERMINAL, NULL, 0u);
}

bool urdos_cat_object(const uint8_t *objects, uint16_t len, uint8_t tag, const uint8_t **value, uint16_t *value_len)
{
    uint16_t at = 0u;
    urdos_ctlv item;

    while (objects != NULL && urdos_ctlv_next(objects, len, &at, &item) == URDOS_CTLV_OK) {
        if (!item.three_byte && item.tag == tag) {
            *value = item.value;
            *value_len = item.len;
            return true;
        }
    }
    return false;
}

uint8_t urdos_cat_defined_length(uint8_t tag)
{
#define URDOS_CAT_DEFINED(t, length, name) \
    if (tag == (t)) {                      \
        return (length);                   \
    }
    URDOS_CAT_DEFINED_LENGTH_TABLE(URDOS_CAT_DEFINED)
#undef URDOS_CAT_DEFINED
    return 0u;
}

/* TS 102 223 v18.3 clause 6.10.8: "the receiver shall ignore this extra information to the end of the object". */
bool urdos_cat_object_defined(const uint8_t *objects, uint16_t len, uint8_t tag, const uint8_t **value, uint16_t *value_len)
{
    uint8_t defined = urdos_cat_defined_length(tag);

    if (!urdos_cat_object(objects, len, tag, value, value_len)) {
        return false;
    }
    if (defined != 0u && *value_len > defined) {
        *value_len = defined;
    }
    return true;
}

uint8_t urdos_cat_terminal_problem_of(uint8_t additional)
{
#define URDOS_TERMINAL_PROBLEM(value, name) \
    if (additional == (value)) {            \
        return additional;                  \
    }
    URDOS_CAT_TERMINAL_PROBLEM_TABLE(URDOS_TERMINAL_PROBLEM)
#undef URDOS_TERMINAL_PROBLEM
    /* Clause 8.12.2: "All other values shall be interpreted by the UICC as '00'". */
    return 0x00u;
}

uint8_t urdos_cat_bip_error_of(uint8_t additional)
{
#define URDOS_BIP_ERROR(value, name)  \
    if (additional == (value)) {      \
        return additional;            \
    }
    URDOS_CAT_BIP_ERROR_TABLE(URDOS_BIP_ERROR)
#undef URDOS_BIP_ERROR
    /* Clause 8.12.11: "All other values shall be interpreted by the UICC as '00'". */
    return 0x00u;
}

/* ---- every bearer and option: urdos/bip.h ---- */

void urdos_bip_clear(urdos_card *card)
{
    memset(&card->bip, 0, sizeof(card->bip));
}

urdos_bip_channel *urdos_bip_channel_of(urdos_card *card, uint8_t channel)
{
    if (channel < 1u || channel > URDOS_BIP_CHANNELS) {
        return NULL;
    }
    return &card->bip.channels[channel - 1u];
}

/* Whether any local bearer of byte 13 bits 3 to 5 or byte 18 bit 3 is offered (bearer '04'). */
static bool any_local_bearer(const urdos_card *card)
{
    return urdos_terminal_offers(card, 13u, 3u) || urdos_terminal_offers(card, 13u, 4u) || urdos_terminal_offers(card, 13u, 5u)
           || urdos_terminal_offers(card, 18u, 3u);
}

/* The row of a bearer type: its kind, use, profile bit and parameter lengths. */
static bool bearer_row(uint8_t type, uint8_t *kind, uint8_t *use, uint8_t *byte, uint8_t *bit, uint8_t *min, uint8_t *max)
{
#define URDOS_BEARER(value, name, k, u, by, bi, lo, hi) \
    if (type == (value)) {                               \
        *kind = (k);                                     \
        *use = (u);                                      \
        *byte = (by);                                    \
        *bit = (bi);                                     \
        *min = (lo);                                     \
        *max = (hi);                                     \
        return true;                                     \
    }
    URDOS_BIP_BEARER_TABLE(URDOS_BEARER)
#undef URDOS_BEARER
    return false;
}

bool urdos_bip_bearer_offered(const urdos_card *card, uint8_t bearer_type, uint8_t *kind)
{
    uint8_t use, byte, bit, min, max;

    if (!bearer_row(bearer_type, kind, &use, &byte, &bit, &min, &max) || use != URDOS_BIP_ISSUED) {
        return false;
    }
    if (bearer_type == 0x04u) {
        return any_local_bearer(card);
    }
    if (bearer_type == 0x0Au) {
        /* TS 31.111 v19.4: I-WLAN of byte 30 bit 1, or WLAN of byte 33 bit 7. */
        return urdos_terminal_offers(card, byte, bit) || urdos_terminal_offers(card, URDOS_BIP_WLAN_BYTE, URDOS_BIP_WLAN_BIT);
    }
    return urdos_terminal_offers(card, byte, bit);
}

/* The bit of byte 17 that offers a transport, and the kind it belongs to (clause 8.59). */
static bool transport_row(uint8_t transport, uint8_t *byte, uint8_t *bit, uint8_t *kind)
{
#define URDOS_TRANSPORT_ROW(value, name, by, bi, k) \
    if (transport == (value)) {                      \
        *byte = (by);                                \
        *bit = (bi);                                 \
        *kind = (uint8_t)(k);                        \
        return true;                                 \
    }
    URDOS_BIP_TRANSPORT_TABLE(URDOS_TRANSPORT_ROW)
#undef URDOS_TRANSPORT_ROW
    return false;
}

static bool put_bytes(uint8_t *out, uint16_t cap, uint16_t *at, uint8_t tag, const urdos_bip_bytes *b)
{
    return !b->present || urdos_ctlv_put(out, cap, at, tag, b->value, b->len);
}

/* An Other address of clause 8.58: IPv4 (type '21', 4 octets) or IPv6 ('57', 16); a local one may be null (length '00'). */
static bool address_ok(const urdos_bip_bytes *b, bool may_be_null)
{
    if (!b->present) {
        return true;
    }
    if (b->len == 0u) {
        return may_be_null;
    }
    if (b->value == NULL) {
        return false;
    }
    return (b->value[0] == URDOS_CAT_ADDRESS_IPV4 && b->len == 5u) || (b->value[0] == 0x57u && b->len == 17u);
}

/* The objects every kind's table lets in, as a bit set of the request's fields. */
enum {
    F_ALPHA = 1u << 0,
    F_ICON = 1u << 1,
    F_ADDRESS = 1u << 2,
    F_SUBADDRESS = 1u << 3,
    F_DURATION = 1u << 4,
    F_BEARER = 1u << 5,
    F_NAN = 1u << 6,
    F_LOCAL = 1u << 7,
    F_LOGIN = 1u << 8,
    F_PASSWORD = 1u << 9,
    F_TRANSPORT = 1u << 10,
    F_DESTINATION = 1u << 11,
    F_REMOTE = 1u << 12,
    F_WLAN = 1u << 13,
    F_IARI = 1u << 14,
    F_TEXT_ATTRIBUTE = 1u << 15,
    F_FRAME = 1u << 16
};

/* The rows of each kind's table (TS 102 223 v18.3 6.6.27.1 to 6.6.27.6; TS 31.111 v19.4 6.6.27.1, 6.6.27.2). */
static uint32_t kind_fields(uint8_t kind)
{
    switch (kind) {
    case URDOS_BIP_CS:
        return F_ALPHA | F_ICON | F_ADDRESS | F_SUBADDRESS | F_DURATION | F_BEARER | F_LOCAL | F_LOGIN | F_PASSWORD | F_TRANSPORT
               | F_DESTINATION | F_TEXT_ATTRIBUTE | F_FRAME;
    case URDOS_BIP_PACKET:
        return F_ALPHA | F_ICON | F_BEARER | F_NAN | F_LOCAL | F_LOGIN | F_PASSWORD | F_TRANSPORT | F_DESTINATION | F_TEXT_ATTRIBUTE
               | F_FRAME;
    case URDOS_BIP_LOCAL:
        return F_ALPHA | F_ICON | F_DURATION | F_BEARER | F_PASSWORD | F_TRANSPORT | F_DESTINATION | F_REMOTE | F_TEXT_ATTRIBUTE
               | F_FRAME;
    case URDOS_BIP_DEFAULT:
        return F_ALPHA | F_ICON | F_BEARER | F_LOCAL | F_LOGIN | F_PASSWORD | F_TRANSPORT | F_DESTINATION | F_TEXT_ATTRIBUTE | F_FRAME;
    case URDOS_BIP_UICC_SERVER:
        return F_ALPHA | F_ICON | F_TRANSPORT | F_TEXT_ATTRIBUTE | F_FRAME;
    case URDOS_BIP_TERMINAL_SERVER:
        return F_ALPHA | F_ICON | F_TRANSPORT | F_TEXT_ATTRIBUTE | F_FRAME;
    case URDOS_BIP_WLAN:
        return F_ALPHA | F_ICON | F_BEARER | F_WLAN | F_LOCAL | F_TRANSPORT | F_DESTINATION | F_TEXT_ATTRIBUTE | F_FRAME;
    case URDOS_BIP_IMS:
        return F_IARI;
    default:
        return 0u;
    }
}

static uint32_t request_fields(const urdos_bip_open *r)
{
    uint32_t f = 0u;

    f |= r->alpha.present ? F_ALPHA : 0u;
    f |= r->icon.present ? F_ICON : 0u;
    f |= r->address.present ? F_ADDRESS : 0u;
    f |= r->subaddress.present ? F_SUBADDRESS : 0u;
    f |= (r->duration1.present || r->duration2.present) ? F_DURATION : 0u;
    f |= (r->bearer_type != 0u) ? F_BEARER : 0u;
    f |= r->network_access_name.present ? F_NAN : 0u;
    f |= r->local_address.present ? F_LOCAL : 0u;
    f |= r->login.present ? F_LOGIN : 0u;
    f |= r->password.present ? F_PASSWORD : 0u;
    f |= r->has_transport ? F_TRANSPORT : 0u;
    f |= r->destination.present ? F_DESTINATION : 0u;
    f |= r->remote_entity.present ? F_REMOTE : 0u;
    f |= r->wlan_identifier.present ? F_WLAN : 0u;
    f |= r->iari.present ? F_IARI : 0u;
    f |= r->text_attribute.present ? F_TEXT_ATTRIBUTE : 0u;
    f |= r->frame.present ? F_FRAME : 0u;
    return f;
}

/* The qualifier of clause 8.6 each kind allows. */
static bool qualifier_ok(const urdos_card *card, const urdos_bip_open *r)
{
    uint8_t q = r->qualifier;

    switch (r->kind) {
    case URDOS_BIP_PACKET:
        if ((q & URDOS_BIP_OPEN_DNS) != 0u) {
            /* Clause 6.6.27.2: "immediate link establishment" and "no background mode", no transport, no destination. */
            return urdos_terminal_offers(card, 33u, 1u) && (q & URDOS_BIP_OPEN_IMMEDIATE) != 0u
                   && (q & URDOS_BIP_OPEN_BACKGROUND) == 0u && !r->has_transport && !r->destination.present && (q & 0xF0u) == 0u;
        }
        return (q & 0xF0u) == 0u;
    case URDOS_BIP_WLAN:
        /* TS 31.111 v19.4 clause 6.4.27.5: immediately, in background mode or on demand. */
        return (q & 0xF8u) == 0u;
    case URDOS_BIP_CS:
    case URDOS_BIP_LOCAL:
    case URDOS_BIP_DEFAULT:
        /* Clauses 6.4.27.1, 6.4.27.3, 6.4.27.4: immediately or on demand; no background mode, no DNS request. */
        return (q & 0xFCu) == 0u;
    case URDOS_BIP_TERMINAL_SERVER:
        return q == 0u || (q == URDOS_BIP_OPEN_LAUNCH_PARAMETERS && urdos_terminal_offers(card, 32u, 4u));
    default:
        /* UICC Server Mode: "This byte is RFU"; IMS likewise has no qualifier bit. */
        return q == 0u;
    }
}

/* The checks of the kind's table and the profile, before a byte is written. */
static bool open_allowed(const urdos_card *card, const urdos_bip_open *r)
{
    uint32_t fields = request_fields(r);
    uint8_t kind = 0u, use, byte, bit, min, max;
    uint8_t tbyte, tbit, tkind;
    unsigned channels = 0u;

#define URDOS_FIELD(by, bi, width, name) channels = profile_field(card, (by), (bi), (width));
    URDOS_CAT_PROFILE_FIELDS(URDOS_FIELD)
#undef URDOS_FIELD
    if (!urdos_terminal_offers(card, 12u, 1u) || channels == 0u || (fields & ~kind_fields(r->kind)) != 0u || r->buffer == 0u
        || !qualifier_ok(card, r)) {
        return false;
    }
    /* Text Attribute "may be present only if the Alpha Identifier is present"; Duration 1 shall be with Duration 2. */
    if ((r->text_attribute.present && !r->alpha.present) || (r->duration2.present && !r->duration1.present)) {
        return false;
    }
    /* "If only one parameter is present, it is considered as the User Login": no password alone where a login exists. */
    if ((kind_fields(r->kind) & F_LOGIN) != 0u && r->password.present && !r->login.present) {
        return false;
    }
    if (!address_ok(&r->local_address, true) || !address_ok(&r->destination, false)) {
        return false;
    }
    switch (r->kind) {
    case URDOS_BIP_UICC_SERVER:
        /* Clause 6.6.27.5: the transport level is mandatory and "TCP, UICC in server mode". */
        return r->has_transport && r->transport == URDOS_BIP_TRANSPORT_TCP_SERVER && urdos_terminal_offers(card, 17u, 3u);
    case URDOS_BIP_TERMINAL_SERVER:
        /* Clause 6.6.27.6: local TCP, local UDP or the direct channel (byte 32 bit 5); the confirmation objects with 31/3. */
        if (!r->has_transport || !transport_row(r->transport, &tbyte, &tbit, &tkind) || tkind != URDOS_BIP_TERMINAL_SERVER
            || !urdos_terminal_offers(card, tbyte, tbit)) {
            return false;
        }
        if (r->transport == URDOS_BIP_TRANSPORT_DIRECT && !urdos_terminal_offers(card, 32u, 5u)) {
            return false;
        }
        return (fields & (F_ALPHA | F_ICON | F_TEXT_ATTRIBUTE | F_FRAME)) == 0u || urdos_terminal_offers(card, 31u, 3u);
    case URDOS_BIP_IMS:
        /* TS 31.111 v19.4 clause 6.6.27.2: Buffer size and IARI, both mandatory; byte 32 bit 1. */
        return r->iari.present && r->iari.len > 0u && urdos_terminal_offers(card, 32u, 1u);
    default:
        break;
    }
    /* The bearer kinds: the bearer description is mandatory and of the request's kind, offered, its parameters whole. */
    if (r->bearer_type == 0u || !bearer_row(r->bearer_type, &kind, &use, &byte, &bit, &min, &max) || kind != r->kind
        || !urdos_bip_bearer_offered(card, r->bearer_type, &kind) || r->bearer_parameters.len < min || r->bearer_parameters.len > max
        || (r->bearer_parameters.len > 0u && r->bearer_parameters.value == NULL)) {
        return false;
    }
    /* TS 31.111 v19.4 clause 8.52.5: X = 2, 6, 10 or 14. */
    if (r->bearer_type == 0x0Bu && r->bearer_parameters.len != 2u && r->bearer_parameters.len != 6u
        && r->bearer_parameters.len != 10u && r->bearer_parameters.len != 14u) {
        return false;
    }
    /* TS 31.111 v19.4 clause 6.4.27.2, class "ai": a Non-IP PDP type '07' with the Network Access Name and byte 36 bit 3. */
    if (r->bearer_type == URDOS_CAT_BEARER_PACKET_DATA && r->bearer_parameters.value[5] == 0x07u
        && (!r->network_access_name.present || !urdos_terminal_offers(card, 36u, 3u))) {
        return false;
    }
    if (r->kind == URDOS_BIP_CS && !r->address.present) {
        return false;
    }
    if (r->has_transport) {
        /* "shall either be set to UDP ... or to TCP, UICC in client mode, remote connection", offered in byte 17. */
        if ((r->transport != URDOS_BIP_TRANSPORT_UDP_REMOTE && r->transport != URDOS_BIP_TRANSPORT_TCP_REMOTE)
            || !transport_row(r->transport, &tbyte, &tbit, &tkind) || !urdos_terminal_offers(card, tbyte, tbit)) {
            return false;
        }
        /* The Data destination address "is requested when a UICC/terminal interface transport is present". */
        return r->destination.present;
    }
    /* "otherwise it is ignored": the card does not send what the terminal ignores. */
    return !r->destination.present;
}

bool urdos_bip_open_objects(const urdos_card *card, const urdos_bip_open *r, uint8_t *out, uint16_t cap, uint16_t *len)
{
    uint16_t at = 0u;
    uint8_t buffer[2];
    uint8_t level[3];
    bool ok = true;

    *len = 0u;
    if (!open_allowed(card, r)) {
        return false;
    }
    buffer[0] = (uint8_t)(r->buffer >> 8);
    buffer[1] = (uint8_t)r->buffer;
    level[0] = r->transport;
    level[1] = (uint8_t)(r->port >> 8);
    level[2] = (uint8_t)r->port;
    if (r->kind == URDOS_BIP_TERMINAL_SERVER || r->kind == URDOS_BIP_IMS) {
        /* Clause 6.6.27.6: Buffer size and the transport level first; TS 31.111 v19.4 6.6.27.2: Buffer size, IARI. */
        ok = urdos_ctlv_put(out, cap, &at, URDOS_CAT_TAG_BUFFER_SIZE, buffer, 2u);
        if (r->kind == URDOS_BIP_IMS) {
            ok = ok && put_bytes(out, cap, &at, URDOS_BIP_TAG_IARI, &r->iari);
        } else {
            ok = ok && urdos_ctlv_put(out, cap, &at, URDOS_CAT_TAG_TRANSPORT_LEVEL, level, 3u)
                 && put_bytes(out, cap, &at, URDOS_BIP_TAG_ALPHA, &r->alpha) && put_bytes(out, cap, &at, URDOS_BIP_TAG_ICON, &r->icon);
        }
    } else {
        ok = put_bytes(out, cap, &at, URDOS_BIP_TAG_ALPHA, &r->alpha) && put_bytes(out, cap, &at, URDOS_BIP_TAG_ICON, &r->icon)
             && put_bytes(out, cap, &at, URDOS_BIP_TAG_ADDRESS, &r->address)
             && put_bytes(out, cap, &at, URDOS_BIP_TAG_SUBADDRESS, &r->subaddress)
             && put_bytes(out, cap, &at, URDOS_BIP_TAG_DURATION, &r->duration1)
             && put_bytes(out, cap, &at, URDOS_BIP_TAG_DURATION, &r->duration2);
        if (ok && r->bearer_type != 0u) {
            uint8_t description[1u + 240u];

            description[0] = r->bearer_type;
            if (r->bearer_parameters.len > 0u) {
                memcpy(&description[1], r->bearer_parameters.value, r->bearer_parameters.len);
            }
            ok = urdos_ctlv_put(out, cap, &at, URDOS_CAT_TAG_BEARER_DESCRIPTION, description,
                                (uint16_t)(1u + r->bearer_parameters.len));
        }
        if (ok && r->kind != URDOS_BIP_UICC_SERVER) {
            ok = urdos_ctlv_put(out, cap, &at, URDOS_CAT_TAG_BUFFER_SIZE, buffer, 2u);
        }
        ok = ok && put_bytes(out, cap, &at, URDOS_BIP_TAG_NETWORK_ACCESS_NAME, &r->network_access_name)
             && put_bytes(out, cap, &at, URDOS_BIP_TAG_I_WLAN_IDENTIFIER, &r->wlan_identifier)
             && put_bytes(out, cap, &at, URDOS_CAT_TAG_OTHER_ADDRESS, &r->local_address)
             && put_bytes(out, cap, &at, URDOS_BIP_TAG_TEXT_STRING, &r->login)
             && put_bytes(out, cap, &at, URDOS_BIP_TAG_TEXT_STRING, &r->password);
        if (ok && r->kind == URDOS_BIP_UICC_SERVER) {
            ok = urdos_ctlv_put(out, cap, &at, URDOS_CAT_TAG_BUFFER_SIZE, buffer, 2u);
        }
        if (ok && r->has_transport) {
            ok = urdos_ctlv_put(out, cap, &at, URDOS_CAT_TAG_TRANSPORT_LEVEL, level, 3u);
        }
        ok = ok && put_bytes(out, cap, &at, URDOS_CAT_TAG_OTHER_ADDRESS, &r->destination)
             && put_bytes(out, cap, &at, URDOS_BIP_TAG_REMOTE_ENTITY_ADDRESS, &r->remote_entity);
    }
    ok = ok && put_bytes(out, cap, &at, URDOS_BIP_TAG_TEXT_ATTRIBUTE, &r->text_attribute)
         && put_bytes(out, cap, &at, URDOS_BIP_TAG_FRAME_IDENTIFIER, &r->frame);
    if (!ok) {
        return false;
    }
    *len = at;
    return true;
}

bool urdos_bip_open_channel(urdos_card *card, uint8_t owner, const urdos_bip_open *request)
{
    uint8_t objects[URDOS_PROACTIVE_MAX];
    uint16_t len;

    if (urdos_toolkit_application_of(owner) == NULL || !urdos_bip_open_objects(card, request, objects, sizeof(objects), &len)) {
        return false;
    }
    return urdos_proactive_issue(card, owner, URDOS_CAT_OPEN_CHANNEL, request->qualifier, URDOS_CAT_DEVICE_TERMINAL, objects, len);
}

bool urdos_bip_close_channel(urdos_card *card, uint8_t owner, uint8_t channel, uint8_t qualifier, const urdos_bip_bytes *alpha)
{
    uint8_t objects[2u + 240u];
    uint16_t at = 0u;
    uint8_t device;
    const urdos_bip_channel *c = urdos_bip_channel_of(card, channel);

    if (urdos_toolkit_application_of(owner) == NULL || !urdos_terminal_offers(card, 12u, 2u) || !channel_device(channel, &device)
        || (qualifier & 0xFEu) != 0u) {
        return false;
    }
    if (qualifier != 0u) {
        /* Clause 8.6: bit 1 means something for a packet data channel (with byte 33 bit 2) and for UICC Server Mode only. */
        bool packet = c != NULL && c->open && c->kind == URDOS_BIP_PACKET && urdos_terminal_offers(card, 33u, 2u);
        bool server = c != NULL && c->open && c->kind == URDOS_BIP_UICC_SERVER;

        if (!packet && !server) {
            return false;
        }
    }
    if (alpha != NULL && !put_bytes(objects, sizeof(objects), &at, URDOS_BIP_TAG_ALPHA, alpha)) {
        return false;
    }
    return urdos_proactive_issue(card, owner, URDOS_CAT_CLOSE_CHANNEL, qualifier, device, objects, at);
}

bool urdos_bip_send_data(urdos_card *card, uint8_t owner, uint8_t channel, bool immediately, const uint8_t *data, uint16_t len,
                         const urdos_bip_bytes *alpha)
{
    uint8_t objects[URDOS_PROACTIVE_MAX];
    uint16_t at = 0u;
    uint8_t device;

    /* A stored part carries data; "send data immediately" may come with none, to send what the Tx buffer holds. */
    if (urdos_toolkit_application_of(owner) == NULL || !urdos_terminal_offers(card, 12u, 4u) || !channel_device(channel, &device)
        || (len == 0u && !immediately) || (len > 0u && data == NULL)) {
        return false;
    }
    if ((alpha != NULL && !put_bytes(objects, sizeof(objects), &at, URDOS_BIP_TAG_ALPHA, alpha))
        || !urdos_ctlv_put(objects, sizeof(objects), &at, CR | URDOS_CAT_TAG_CHANNEL_DATA, data, len)) {
        return false;
    }
    return urdos_proactive_issue(card, owner, URDOS_CAT_SEND_DATA, immediately ? URDOS_BIP_SEND_IMMEDIATELY : 0x00u, device, objects,
                                 at);
}

bool urdos_bip_declare_service(urdos_card *card, uint8_t owner, bool remove, uint8_t technology, uint8_t service,
                               const uint8_t *record, uint8_t record_len, const uint8_t *transport_level)
{
    uint8_t objects[2u + 2u + 240u + 5u];
    uint8_t value[2u + 238u];
    uint16_t at = 0u;
    bool known = false;

#define URDOS_TECHNOLOGY(v, name) known = known || technology == (v);
    URDOS_BIP_LOCAL_TECHNOLOGY_TABLE(URDOS_TECHNOLOGY)
#undef URDOS_TECHNOLOGY
    /* Clause 8.63: Service Identifier '00' to '07' when declaring; a record that is "not meaningful" is '00'. */
    if (urdos_toolkit_application_of(owner) == NULL || !urdos_terminal_offers(card, 12u, 8u) || !known || service > 0x07u
        || record_len == 0u || record_len > 238u || record == NULL) {
        return false;
    }
    value[0] = technology;
    value[1] = service;
    memcpy(&value[2], record, record_len);
    if (!urdos_ctlv_put(objects, sizeof(objects), &at, URDOS_BIP_TAG_SERVICE_RECORD, value, (uint16_t)(2u + record_len))
        || (transport_level != NULL && !urdos_ctlv_put(objects, sizeof(objects), &at, URDOS_CAT_TAG_TRANSPORT_LEVEL, transport_level, 3u))) {
        return false;
    }
    return urdos_proactive_issue(card, owner, URDOS_BIP_DECLARE_SERVICE, remove ? URDOS_BIP_DECLARE_DELETE : 0x00u,
                                 URDOS_CAT_DEVICE_TERMINAL, objects, at);
}

bool urdos_bip_read_opened(const uint8_t *response, uint16_t len, urdos_bip_opened *opened)
{
    const uint8_t *v;
    uint16_t n;
    uint16_t at = 0u;
    urdos_ctlv item;

    memset(opened, 0, sizeof(*opened));
    if (urdos_cat_object_defined(response, len, URDOS_CAT_TAG_CHANNEL_STATUS, &v, &n)) {
        if (n != 2u) {
            return false;
        }
        opened->has_status = true;
        opened->channel = (uint8_t)(v[0] & 0x07u);
        opened->status = v[0];
        opened->further = v[1];
    }
    if (urdos_cat_object(response, len, URDOS_CAT_TAG_BEARER_DESCRIPTION, &v, &n)) {
        if (n < 1u) {
            return false;
        }
        opened->has_bearer = true;
        opened->bearer_type = v[0];
    }
    if (urdos_cat_object_defined(response, len, URDOS_CAT_TAG_BUFFER_SIZE, &v, &n)) {
        if (n != 2u) {
            return false;
        }
        opened->has_buffer = true;
        opened->buffer = (uint16_t)(((unsigned)v[0] << 8) | v[1]);
    }
    if (urdos_cat_object(response, len, URDOS_CAT_TAG_OTHER_ADDRESS, &v, &n)) {
        if (n > sizeof(opened->local_address)) {
            return false;
        }
        opened->has_local_address = true;
        opened->local_address_len = (uint8_t)n;
        if (n > 0u) {
            memcpy(opened->local_address, v, n);
        }
    }
    while (response != NULL && urdos_ctlv_next(response, len, &at, &item) == URDOS_CTLV_OK) {
        if (!item.three_byte && item.tag == URDOS_CAT_TAG_DNS_SERVER_ADDRESS) {
            opened->dns_count++;
        }
    }
    return true;
}

bool urdos_bip_status_established(uint8_t kind, uint8_t transport, uint8_t status)
{
    switch (kind) {
    case URDOS_BIP_UICC_SERVER:
        return urdos_bip_status_tcp_state(status) == URDOS_BIP_TCP_ESTABLISHED;
    case URDOS_BIP_TERMINAL_SERVER:
        /* Clause 8.56: UDP has no state; TCP and the direct channel are established with "10". */
        return transport == 0x04u || urdos_bip_status_tcp_state(status) == URDOS_BIP_TCP_ESTABLISHED;
    default:
        return (status & 0x80u) != 0u;
    }
}

uint8_t urdos_bip_status_tcp_state(uint8_t status)
{
    return (uint8_t)(status >> 6);
}

/* The objects of an event after its Event list: Device identities, then those of the event. */
bool urdos_bip_read_data_available(const uint8_t *objects, uint16_t len, uint8_t *channel, uint8_t *available)
{
    const uint8_t *v;
    uint16_t n;

    if (!urdos_cat_object_defined(objects, len, URDOS_CAT_TAG_CHANNEL_STATUS, &v, &n) || n != 2u) {
        return false;
    }
    *channel = (uint8_t)(v[0] & 0x07u);
    if (!urdos_cat_object_defined(objects, len, URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &v, &n) || n != 1u) {
        return false;
    }
    *available = v[0];
    return *channel != 0u;
}

bool urdos_bip_read_channel_status(const uint8_t *objects, uint16_t len, uint8_t *channel, uint8_t *status, uint8_t *further)
{
    const uint8_t *v;
    uint16_t n;

    if (!urdos_cat_object_defined(objects, len, URDOS_CAT_TAG_CHANNEL_STATUS, &v, &n) || n != 2u) {
        return false;
    }
    *channel = (uint8_t)(v[0] & 0x07u);
    *status = v[0];
    *further = v[1];
    return *channel != 0u;
}

void urdos_bip_note_event(urdos_card *card, uint8_t event, const uint8_t *objects, uint16_t len)
{
    urdos_bip_channel *c;
    uint8_t channel = 0u;
    uint8_t value = 0u;
    uint8_t further = 0u;

    if (event == URDOS_CAT_EVENT_DATA_AVAILABLE && urdos_bip_read_data_available(objects, len, &channel, &value)) {
        c = urdos_bip_channel_of(card, channel);
        if (c != NULL) {
            c->available = value;
        }
    } else if (event == URDOS_CAT_EVENT_CHANNEL_STATUS && urdos_bip_read_channel_status(objects, len, &channel, &value, &further)) {
        c = urdos_bip_channel_of(card, channel);
        if (c != NULL && c->open) {
            c->status = value;
            c->further = further;
        }
    }
}

bool urdos_bip_read_local_connection(const uint8_t *objects, uint16_t len, urdos_bip_local_connection *event)
{
    const uint8_t *v;
    uint16_t n;

    memset(event, 0, sizeof(*event));
    /* Clause 7.5.14.2: the Service Record is mandatory, a technology and a service identifier at least. */
    if (!urdos_cat_object(objects, len, URDOS_BIP_TAG_SERVICE_RECORD, &v, &n) || n < 2u) {
        return false;
    }
    event->technology = v[0];
    event->service = v[1];
    event->record_len = (uint8_t)(n - 2u);
    event->record = &v[2];
    if (urdos_cat_object(objects, len, URDOS_BIP_TAG_REMOTE_ENTITY_ADDRESS, &v, &n)) {
        if (n < 1u) {
            return false;
        }
        event->has_remote = true;
        event->remote_len = (uint8_t)n;
        event->remote = v;
    }
    if (urdos_cat_object_defined(objects, len, URDOS_CAT_TAG_TRANSPORT_LEVEL, &v, &n)) {
        if (n != 3u) {
            return false;
        }
        event->has_transport = true;
        event->transport = v[0];
        event->port = (uint16_t)(((unsigned)v[1] << 8) | v[2]);
    }
    if (urdos_cat_object(objects, len, URDOS_CAT_TAG_OTHER_ADDRESS, &v, &n)) {
        event->has_remote_transport_address = true;
        event->remote_transport_address_len = (uint8_t)n;
        event->remote_transport_address = v;
    }
    /* "This data destination address shall be included when the UICC/terminal interface transport level is present". */
    return !event->has_transport || event->has_remote_transport_address;
}

/* ---- the services of the local bearers (class "f"): SERVICE SEARCH and GET SERVICE INFORMATION ---- */

static bool technology_known(uint8_t technology)
{
    bool known = false;

#define URDOS_TECHNOLOGY_ROW(v, name) known = known || technology == (v);
    URDOS_BIP_LOCAL_TECHNOLOGY_TABLE(URDOS_TECHNOLOGY_ROW)
#undef URDOS_TECHNOLOGY_ROW
    return known;
}

/* A technology's object: its identifier, then the coding of clauses 8.64 to 8.66. */
static bool put_technology(uint8_t *out, uint16_t cap, uint16_t *at, uint8_t tag, uint8_t technology, const uint8_t *value, uint8_t len)
{
    uint8_t object[1u + 0xFFu];

    object[0] = technology;
    if (len > 0u) {
        memcpy(&object[1], value, len);
    }
    return urdos_ctlv_put(out, cap, at, tag, object, (uint16_t)(1u + len));
}

bool urdos_bip_service_search(urdos_card *card, uint8_t owner, uint8_t technology, const uint8_t *search, uint8_t search_len,
                              const uint8_t *filter, uint8_t filter_len, const urdos_bip_bytes *alpha)
{
    uint8_t objects[URDOS_PROACTIVE_MAX];
    uint16_t at = 0u;

    if (urdos_toolkit_application_of(owner) == NULL || !urdos_terminal_offers(card, 12u, 6u) || !technology_known(technology)
        || (search_len > 0u && search == NULL) || (filter_len > 0u && filter == NULL)) {
        return false;
    }
    /* Clause 8.64: a Device Filter is coded for Bluetooth (pairs of 3 + 3 octets) and IrDA only; RFU for the others. */
    if (filter != NULL && (filter_len == 0u || (technology != 0x01u && technology != 0x02u) || (technology == 0x01u && filter_len % 6u != 0u))) {
        return false;
    }
    if ((alpha != NULL && !put_bytes(objects, sizeof(objects), &at, URDOS_BIP_TAG_ALPHA, alpha))
        || !put_technology(objects, sizeof(objects), &at, URDOS_BIP_TAG_SERVICE_SEARCH, technology, search, search_len)
        || (filter != NULL && !put_technology(objects, sizeof(objects), &at, URDOS_BIP_TAG_DEVICE_FILTER, technology, filter, filter_len))) {
        return false;
    }
    /* Clause 8.6: SERVICE SEARCH's qualifier is RFU. */
    return urdos_proactive_issue(card, owner, URDOS_BIP_SERVICE_SEARCH, 0x00u, URDOS_CAT_DEVICE_TERMINAL, objects, at);
}

bool urdos_bip_get_service_information(urdos_card *card, uint8_t owner, uint8_t technology, const uint8_t *attributes,
                                       uint8_t attributes_len, const urdos_bip_bytes *alpha)
{
    uint8_t objects[URDOS_PROACTIVE_MAX];
    uint16_t at = 0u;

    if (urdos_toolkit_application_of(owner) == NULL || !urdos_terminal_offers(card, 12u, 7u) || !technology_known(technology)
        || (attributes_len > 0u && attributes == NULL)) {
        return false;
    }
    if ((alpha != NULL && !put_bytes(objects, sizeof(objects), &at, URDOS_BIP_TAG_ALPHA, alpha))
        || !put_technology(objects, sizeof(objects), &at, URDOS_BIP_TAG_ATTRIBUTE_INFORMATION, technology, attributes, attributes_len)) {
        return false;
    }
    /* Clause 8.6: GET SERVICE INFORMATION's qualifier is RFU. */
    return urdos_proactive_issue(card, owner, URDOS_BIP_GET_SERVICE_INFORMATION, 0x00u, URDOS_CAT_DEVICE_TERMINAL, objects, at);
}

bool urdos_bip_read_service_availability(const uint8_t *response, uint16_t len, uint8_t technology, uint8_t *count, uint8_t *each,
                                         const uint8_t **services)
{
    const uint8_t *v;
    uint16_t n;
    uint8_t size;

    *count = 0u;
    *each = 0u;
    *services = NULL;
    if (technology == 0x01u) {
        size = URDOS_BIP_SERVICE_BLUETOOTH;
    } else if (technology == 0x02u) {
        size = URDOS_BIP_SERVICE_IRDA;
    } else {
        return false;
    }
    /* "n maxi = 7", each service whole. */
    if (!urdos_cat_object(response, len, URDOS_BIP_TAG_SERVICE_AVAILABILITY, &v, &n) || n % size != 0u
        || n / size > URDOS_BIP_SERVICES_MAX) {
        return false;
    }
    *count = (uint8_t)(n / size);
    *each = size;
    *services = v;
    return true;
}

bool urdos_bip_read_service_record(const uint8_t *response, uint16_t len, uint8_t *technology, uint8_t *service,
                                   const uint8_t **record, uint8_t *record_len)
{
    const uint8_t *v;
    uint16_t n;

    /* Clause 8.63: technology, Service Identifier ('FF' for a remote device's service), the record. */
    if (!urdos_cat_object(response, len, URDOS_BIP_TAG_SERVICE_RECORD, &v, &n) || n < 2u || !technology_known(v[0])) {
        return false;
    }
    *technology = v[0];
    *service = v[1];
    *record = &v[2];
    *record_len = (uint8_t)(n - 2u);
    return true;
}
