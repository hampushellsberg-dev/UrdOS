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
 * UrdOS: eCAT, the card's side of the encapsulated CAT of TS 102 223 v18.3 and the eCAT Secure Channel of ETSI TS 102
 * 484 v11.2 clause 12. A toolkit application of the build: it asks for the Profile Container events (clause 7.5.20),
 * answers them with an eCAT client identity, takes the Envelope Containers (clause 7.9), carries COMMAND CONTAINER and
 * ENCAPSULATED SESSION CONTROL (clauses 6.4.42, 6.4.43, 6.6.42, 6.6.43) and secures them by the agreement of urdos/sc484.h
 * (clauses 8.98 to 8.101). Annex U (pages 244 to 246) is the sequence the tests play.
 */
#include <string.h>

#include "internal.h"
#include "urdos/cat.h"
#include "urdos/crypto.h"
#include "urdos/ctlv.h"
#include "urdos/ecat.h"
#include "urdos/sc484.h"
#include "urdos/wipe.h"

/* The card sets "comprehension required" on the objects its commands carry. */
#define CR 0x80u
#define TAG_TEXT 0x0Du
#define NONE URDOS_ECAT_CLIENTS
/* Clause 8.7 and 9.4. */
#define DEVICE_UICC 0x81u
#define DEVICE_TERMINAL 0x82u
/* The most octets of what one message carries before it is secured. */
#define PLAIN_MAX 200u

static const uint8_t EVENTS[] = { URDOS_ECAT_EVENT_PROFILE_CONTAINER, URDOS_ECAT_EVENT_SECURED_PROFILE_CONTAINER };

/* ---- the secured data (clauses 8.98 to 8.100; TS 102 484 v11.2 clause 12.3) ---- */

bool urdos_ecat_mac(const urdos_sc484_agreement *a, const uint8_t *data, uint16_t len, uint8_t mac[URDOS_SC484_CHECKSUM])
{
    /* TS 102 484 v11.2 clause 12.3: the integrity mechanism is AES-128 CMAC, "truncated to the first 64 bits". */
    return a->uim == 0x04u && urdos_aes_cmac(a->kid, URDOS_SC484_KEY_LEN, data, len, mac, URDOS_SC484_CHECKSUM);
}

bool urdos_ecat_encrypt(const urdos_sc484_agreement *a, const uint8_t *plain, uint16_t len, uint8_t *out, uint16_t cap, uint16_t *out_len)
{
    uint16_t padded = (uint16_t)((len + URDOS_AES_BLOCK - 1u) / URDOS_AES_BLOCK * URDOS_AES_BLOCK);

    if (a->uca != 0x04u || len == 0u || padded > cap) {
        return false;
    }
    /* "padded and encrypted as defined for the encryption method": '00' to the block (TS 102 225 v19 clause 5.1.2), D7. */
    memcpy(out, plain, len);
    memset(&out[len], 0, (size_t)(padded - len));
    *out_len = padded;
    return urdos_aes_cbc(a->kic, URDOS_SC484_KEY_LEN, false, out, padded, out);
}

bool urdos_ecat_decrypt(const urdos_sc484_agreement *a, const uint8_t *data, uint16_t len, uint8_t *out, uint16_t *out_len)
{
    uint16_t at = 0u;
    urdos_ctlv obj;

    if (a->uca != 0x04u || len == 0u || len % URDOS_AES_BLOCK != 0u || !urdos_aes_cbc(a->kic, URDOS_SC484_KEY_LEN, true, data, len, out)) {
        return false;
    }
    /* The objects end where the padding begins: '00' is never a tag (TS 102 223 v18.3 clause 8.0). */
    while (at < len && out[at] != 0x00u && urdos_ctlv_next(out, len, &at, &obj) == URDOS_CTLV_OK) {
    }
    *out_len = at;
    while (at < len) {
        if (out[at++] != 0x00u) {
            return false;
        }
    }
    return true;
}

/* Clause 8.98: byte 3 the command type indicator and the counter's bits 22 to 17, then the lower 16. */
static void sequence(uint8_t out[3], uint8_t indicator, uint32_t counter)
{
    out[0] = (uint8_t)(((uint32_t)indicator << 6) | ((counter >> 16) & 0x3Fu));
    out[1] = (uint8_t)(counter >> 8);
    out[2] = (uint8_t)counter;
}

static bool sequence_of(const uint8_t *value, uint16_t len, uint8_t indicator, uint32_t *counter)
{
    if (len != 3u || (value[0] >> 6) != indicator) {
        return false;
    }
    *counter = ((uint32_t)(value[0] & 0x3Fu) << 16) | ((uint32_t)value[1] << 8) | value[2];
    return true;
}

/* ---- the clients ---- */

void urdos_ecat_attach(urdos_card *card, urdos_ecat *place)
{
    card->ecat = place;
    urdos_ecat_clear(card);
}

const char *urdos_ecat_refused(const urdos_card *card)
{
    return (card->ecat == NULL) ? URDOS_ECAT_NO_MEMORY : NULL;
}

/* Without its memory the client is not there for the terminal (urdos_ecat_refused). */
static bool present(const urdos_card *card)
{
    return card->ecat != NULL && urdos_toolkit_application_of(URDOS_ECAT_OWNER) != NULL && card->terminal.profile_received &&
           urdos_terminal_offers(card, URDOS_ECAT_PROFILE_BYTE_U, URDOS_ECAT_PROFILE_BIT_U);
}

static urdos_ecat_client *client_of(urdos_card *card, uint8_t id)
{
    uint8_t i;

    for (i = 0u; card->ecat != NULL && id != 0u && i < URDOS_ECAT_CLIENTS; i++) {
        if (card->ecat->client[i].id == id) {
            return &card->ecat->client[i];
        }
    }
    return NULL;
}

/* "If the UICC wants to communicate with the eCAT client, it shall assign an eCAT client identity" (clause 7.5.20.1). */
static urdos_ecat_client *client_new(urdos_card *card)
{
    uint8_t id;
    uint8_t i;

    for (id = URDOS_ECAT_DEVICE_FIRST; id <= URDOS_ECAT_DEVICE_LAST; id++) {
        if (client_of(card, id) != NULL) {
            continue;
        }
        for (i = 0u; i < URDOS_ECAT_CLIENTS; i++) {
            if (card->ecat->client[i].id == 0u) {
                memset(&card->ecat->client[i], 0, sizeof(card->ecat->client[i]));
                card->ecat->client[i].id = id;
                return &card->ecat->client[i];
            }
        }
        return NULL;
    }
    return NULL;
}

/* The eCAT secure channel terminated (clause 12.5): its keys gone, the encapsulated command session left. */
static void secure_end(urdos_ecat_client *c)
{
    urdos_wipe(&c->a, sizeof(c->a));
    urdos_wipe(c->limits, sizeof(c->limits));
    c->secure = URDOS_ECAT_PLAIN;
    c->connections = 0u;
    c->transactions = 0u;
    c->commands = 0u;
    c->envelopes = 0u;
}

static void client_end(urdos_ecat_client *c)
{
    urdos_wipe(c, sizeof(*c));
}

void urdos_ecat_clear(urdos_card *card)
{
    if (card->ecat != NULL) {
        urdos_wipe(card->ecat, sizeof(*card->ecat));
        card->ecat->asked = NONE;
    }
}

/* Clause 12.2: "Only the mechanisms required for proprietary pre agreed strong pre-shared keys": the eCAT key of a name. */
static int key_of_name(const urdos_card *card, const urdos_ecat_client *c, uint8_t *uicc_appli, uint8_t *uicc_appli_len);

/* Bytes 9 to 16 of the key's CL: the secured messages of a Connection SA (TS 102 484 v11.2 clause 5.1.4.5). */
static uint64_t urdos_ecat_limit(const urdos_ecat_client *c)
{
    uint64_t v = 0u;
    unsigned i;

    for (i = 8u; i < URDOS_SC484_LIMITS_LEN; i++) {
        v = (v << 8) | c->limits[i];
    }
    return v;
}

/* ---- what arrives: the Profile Container events and the Envelope Container ---- */

typedef struct {
    const uint8_t *data;   /* the value of the BER-TLV, from its first object */
    uint16_t len;
    uint8_t source;
    uint8_t destination;
    uint16_t sequence_at;  /* where the eCAT sequence number begins (the MAC's start), or the length */
    const uint8_t *sequence;
    uint16_t sequence_len;
    const uint8_t *text;
    uint16_t text_len;
    const uint8_t *profile;
    uint16_t profile_len;
    bool has_profile;
    const uint8_t *type;
    uint16_t type_len;
    bool has_type;
    uint16_t encrypted_at;
    const uint8_t *encrypted;
    uint16_t encrypted_len;
    uint16_t mac_at;
    const uint8_t *mac;
    uint16_t mac_len;
    bool devices;
} parts_t;

/* The objects of an envelope or of decrypted data, each read by its tag (TS 102 223 v18.3 clauses 6.10.4 and 6.10.6). */
static bool read_parts(const uint8_t *data, uint16_t len, parts_t *p)
{
    uint16_t at = 0u;
    urdos_ctlv obj;
    urdos_ctlv_status st;

    for (;;) {
        uint16_t begin = at;

        st = urdos_ctlv_next(data, len, &at, &obj);
        if (st != URDOS_CTLV_OK) {
            break;
        }
        if (obj.three_byte) {
            continue;
        }
        switch (obj.tag) {
        case URDOS_CAT_TAG_DEVICE_IDENTITIES:
            /* The first pair is the envelope's; the encapsulated envelope's own follows the type (clause 7.9.2). */
            if (!p->devices && obj.len == 2u) {
                p->devices = true;
                p->source = obj.value[0];
                p->destination = obj.value[1];
            }
            break;
        case URDOS_ECAT_TAG_SEQUENCE:
            p->sequence_at = begin;
            p->sequence = obj.value;
            p->sequence_len = obj.len;
            break;
        case TAG_TEXT:
            p->text = obj.value;
            p->text_len = obj.len;
            break;
        case URDOS_ECAT_TAG_CLIENT_PROFILE:
            p->profile = obj.value;
            p->profile_len = obj.len;
            p->has_profile = true;
            break;
        case URDOS_ECAT_TAG_ENVELOPE_TYPE:
            if (!p->has_type) {
                p->type = obj.value;
                p->type_len = obj.len;
                p->has_type = true;
            }
            break;
        case URDOS_ECAT_TAG_ENCRYPTED:
            p->encrypted_at = begin;
            p->encrypted = obj.value;
            p->encrypted_len = obj.len;
            break;
        case URDOS_ECAT_TAG_MAC:
            p->mac_at = begin;
            p->mac = obj.value;
            p->mac_len = obj.len;
            break;
        default:
            break;
        }
    }
    /* "If the total lengths ... are not consistent with the length given in the BER-TLV data object, then the whole
     * BER-TLV data object shall be rejected" (clause 6.10.6); a MAC is the last object. */
    return st == URDOS_CTLV_END && (p->mac == NULL || p->mac_at + 2u + p->mac_len == len);
}

/* The CAT service list for an eCAT client (clause 8.102, page 204): Terminal Applications not offered, the rest RFU. */
static bool put_service_list(uint8_t *out, uint16_t cap, uint16_t *at)
{
    static const uint8_t list[1] = { 0x00u };

    return urdos_ctlv_put(out, cap, at, URDOS_ECAT_TAG_SERVICE_LIST, list, sizeof(list));
}

static bool wants_list(const uint8_t *profile, uint16_t len)
{
    /* Clause 5.2, byte 32 b7: "CAT service list for eCAT client" (clause 8.94: "indicates a request for the CAT service list"). */
    return len >= URDOS_ECAT_PROFILE_BYTE_X && (profile[URDOS_ECAT_PROFILE_BYTE_X - 1u] & (1u << (URDOS_ECAT_PROFILE_BIT_LIST - 1u))) != 0u;
}

/*
 * A response secured for the client: integrity only, the sequence number, `body` and the MAC over `mac_from` octets of
 * it; or encrypted, the Encrypted TLV list of sequence number and body, and the MAC over that list's object.
 */
static bool secured_response(const urdos_ecat_client *c, uint8_t indicator, uint32_t counter, const uint8_t *body, uint16_t body_len,
                             uint16_t mac_from, uint16_t mac_len, uint8_t *out, uint16_t *out_len)
{
    uint8_t plain[PLAIN_MAX];
    uint8_t secret[PLAIN_MAX];
    uint8_t seq[3];
    uint8_t mac[URDOS_SC484_CHECKSUM];
    uint16_t at = 0u;
    uint16_t n = 0u;
    bool ok;

    sequence(seq, indicator, counter);
    ok = urdos_ctlv_put(plain, sizeof(plain), &at, URDOS_ECAT_TAG_SEQUENCE, seq, sizeof(seq)) && at + body_len <= sizeof(plain);
    if (ok) {
        if (body_len != 0u) {
            memcpy(&plain[at], body, body_len);
        }
        at = (uint16_t)(at + body_len);
    }
    if (ok && c->a.uca == 0x04u) {
        uint16_t list_at = 0u;

        ok = urdos_ecat_encrypt(&c->a, plain, at, secret, sizeof(secret), &n) &&
             urdos_ctlv_put(out, URDOS_RESPONSE_MAX, &list_at, URDOS_ECAT_TAG_ENCRYPTED, secret, n) &&
             urdos_ecat_mac(&c->a, out, list_at, mac) && urdos_ctlv_put(out, URDOS_RESPONSE_MAX, &list_at, URDOS_ECAT_TAG_MAC, mac, sizeof(mac));
        *out_len = list_at;
    } else if (ok) {
        /* The MAC of clause 8.100 over the objects it names, which follow the sequence number. */
        uint16_t from = (mac_len == 0u) ? 0u : (uint16_t)(5u + mac_from);

        ok = at <= sizeof(plain) && urdos_ecat_mac(&c->a, &plain[from], (mac_len == 0u) ? at : mac_len, mac);
        if (ok && at <= sizeof(plain)) {
            memcpy(out, plain, at);
            *out_len = at;
            ok = urdos_ctlv_put(out, URDOS_RESPONSE_MAX, out_len, URDOS_ECAT_TAG_MAC, mac, sizeof(mac));
        }
    }
    urdos_wipe(plain, sizeof(plain));
    urdos_wipe(secret, sizeof(secret));
    return ok;
}

/* The checks of a secured message (clauses 8.98 to 8.100): MAC, then the counter; the parts of the encrypted ones read. */
static bool open_secured(urdos_ecat_client *c, parts_t *p, uint16_t mac_from, uint8_t *inner, uint32_t *counter)
{
    uint8_t mac[URDOS_SC484_CHECKSUM];
    uint16_t inner_len = 0u;

    if (p->mac == NULL || p->mac_len != URDOS_SC484_CHECKSUM) {
        return false;
    }
    if (p->encrypted != NULL) {
        parts_t q;

        /* "For an encrypted encapsulated ... envelope ... the MAC ... across the Encrypted TLV list data object". */
        if (!urdos_ecat_mac(&c->a, &p->data[mac_from == 0u ? p->encrypted_at : 0u], (uint16_t)(p->mac_at - (mac_from == 0u ? p->encrypted_at : 0u)), mac) ||
            !urdos_same_octets(mac, p->mac, sizeof(mac)) || !urdos_ecat_decrypt(&c->a, p->encrypted, p->encrypted_len, inner, &inner_len)) {
            return false;
        }
        memset(&q, 0, sizeof(q));
        if (!read_parts(inner, inner_len, &q)) {
            return false;
        }
        p->sequence = q.sequence;
        p->sequence_len = q.sequence_len;
        p->text = q.text;
        p->text_len = q.text_len;
        p->profile = q.profile;
        p->profile_len = q.profile_len;
        p->has_profile = q.has_profile;
        if (q.has_type) {
            p->type = q.type;
            p->type_len = q.type_len;
            p->has_type = true;
        }
    } else {
        uint16_t from = (mac_from == 0u) ? p->sequence_at : 0u;

        if (p->sequence == NULL || !urdos_ecat_mac(&c->a, &p->data[from], (uint16_t)(p->mac_at - from), mac) ||
            !urdos_same_octets(mac, p->mac, sizeof(mac))) {
            return false;
        }
    }
    /* "The eCAT client shall increment the envelope/profile container events counter before issuing" each: one past the last. */
    return p->sequence != NULL && sequence_of(p->sequence, p->sequence_len, 0x02u, counter) && *counter > c->envelopes &&
           *counter <= URDOS_ECAT_COUNTER_MAX;
}

static urdos_sw profile_container(urdos_card *card, uint8_t event, const uint8_t *value, uint16_t len, uint8_t *out, uint16_t *out_len)
{
    parts_t p;
    uint8_t inner[PLAIN_MAX];
    uint8_t body[16];
    uint16_t at = 0u;
    uint32_t counter = 0u;
    urdos_ecat_client *c;
    bool secured;

    memset(&p, 0, sizeof(p));
    p.data = value;
    p.len = len;
    if (!read_parts(value, len, &p) || !p.devices || p.destination != DEVICE_UICC) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    c = (p.source == DEVICE_TERMINAL) ? NULL : client_of(card, p.source);
    if (p.source != DEVICE_TERMINAL && c == NULL) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    secured = p.sequence != NULL || p.encrypted != NULL || p.mac != NULL;
    if (secured) {
        /* Clause 7.5.20.2: the secured Encapsulated Profile, from client x once the channel is established. */
        if (event != URDOS_ECAT_EVENT_SECURED_PROFILE_CONTAINER || c == NULL ||
            (c->secure != URDOS_ECAT_PROFILE_AWAITED && c->secure != URDOS_ECAT_ACTIVE) || c->transactions >= urdos_ecat_limit(c) ||
            !open_secured(c, &p, 1u, inner, &counter) || p.text == NULL || !p.has_profile) {
            urdos_wipe(inner, sizeof(inner));
            return URDOS_SW_SECURITY_NOT_SATISFIED;
        }
        c->envelopes = counter;
        c->transactions++;
        c->secure = URDOS_ECAT_ACTIVE;
    } else if (c != NULL && (c->secure == URDOS_ECAT_PROFILE_AWAITED || c->secure == URDOS_ECAT_ACTIVE)) {
        /* TS 102 484 v11.2 clause 12.4: "If any other command is sent by the eCAT client ... the UICC shall close the secure connection." */
        secure_end(c);
    }
    if ((event == URDOS_ECAT_EVENT_PROFILE_CONTAINER && !p.has_profile) || p.text == NULL || p.text_len < 2u) {
        urdos_wipe(inner, sizeof(inner));
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (c == NULL) {
        c = client_new(card);
    }
    if (c == NULL) {
        /* "Else the eCAT client identity TLV shall be empty, i.e. its length shall be zero." */
        *out_len = 0u;
        return urdos_ctlv_put(out, URDOS_RESPONSE_MAX, out_len, URDOS_ECAT_TAG_CLIENT_IDENTITY, NULL, 0u) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* The name is the Text string's characters (clause 8.15: its first octet is the data coding scheme). */
    c->name_len = (uint8_t)((p.text_len - 1u > URDOS_ECAT_NAME_MAX) ? URDOS_ECAT_NAME_MAX : p.text_len - 1u);
    memcpy(c->name, &p.text[1], c->name_len);
    if (p.has_profile) {
        c->profile_len = (uint8_t)((p.profile_len > URDOS_ECAT_PROFILE_MAX) ? URDOS_ECAT_PROFILE_MAX : p.profile_len);
        memcpy(c->profile, p.profile, c->profile_len);
    }
    if (!secured && event == URDOS_ECAT_EVENT_SECURED_PROFILE_CONTAINER && c->secure == URDOS_ECAT_PLAIN &&
        urdos_terminal_offers(card, URDOS_ECAT_PROFILE_BYTE_X, URDOS_ECAT_PROFILE_BIT_X)) {
        /*
         * The client asks for the secure channel; "The setup of the eCAT secure channel shall be initiated by the UICC"
         * (12.2). Whether its name has a key is asked once, where the first command needs the key's UICC_appli_ID
         * (issue_session_control): a client without one is back in clear before anything is sent.
         */
        c->secure = URDOS_ECAT_WANTED;
    }
    (void)urdos_ctlv_put(body, sizeof(body), &at, URDOS_ECAT_TAG_CLIENT_IDENTITY, &c->id, 1u);
    /*
     * "If support for the CAT service list for eCAT client is indicated ... and the UICC supports sending the CAT service
     * list in the response, the CAT service list data object shall be provided"; in a secured session the client sets
     * it and "the UICC shall provide" it (clause 8.94).
     */
    if ((p.has_profile && wants_list(p.profile, p.profile_len)) || secured) {
        (void)put_service_list(body, sizeof(body), &at);
    }
    urdos_wipe(inner, sizeof(inner));
    if (secured) {
        /* "the MAC calculated across the comprehension TLV of the eCAT client identity" (clause 8.100). */
        return secured_response(c, 0x03u, counter, body, at, 0u, 3u, out, out_len) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
    }
    memcpy(out, body, at);
    *out_len = at;
    return URDOS_SW_OK;
}

static urdos_sw envelope_container(urdos_card *card, const uint8_t *value, uint16_t len, uint8_t *out, uint16_t *out_len)
{
    parts_t p;
    uint8_t inner[PLAIN_MAX];
    uint32_t counter = 0u;
    urdos_ecat_client *c;
    bool secured;

    memset(&p, 0, sizeof(p));
    p.data = value;
    p.len = len;
    *out_len = 0u;
    /* Clause 7.9.2: "source: eCAT client; destination: UICC". */
    if (!read_parts(value, len, &p) || !p.devices || p.destination != DEVICE_UICC || (c = client_of(card, p.source)) == NULL) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    secured = p.sequence != NULL || p.encrypted != NULL || p.mac != NULL;
    if (c->secure == URDOS_ECAT_PROFILE_AWAITED) {
        /* Clause 12.4: the first command must be the secured Encapsulated Profile; any other closes the secure connection. */
        secure_end(c);
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    if (c->secure == URDOS_ECAT_ACTIVE || c->secure == URDOS_ECAT_CLOSE_DUE) {
        if (!secured || c->transactions >= urdos_ecat_limit(c) || !open_secured(c, &p, 0u, inner, &counter) || !p.has_type) {
            urdos_wipe(inner, sizeof(inner));
            return URDOS_SW_SECURITY_NOT_SATISFIED;
        }
        c->envelopes = counter;
        c->transactions++;
        urdos_wipe(inner, sizeof(inner));
        /*
         * No application of the build takes an encapsulated envelope: its response is empty, "the response data of the
         * Envelope Container is also empty", secured all the same. A zero length type terminates the secure channel, "The
         * UICC's response to this envelope shall be the last data secured by the eCAT secure channel" (clause 7.9.1).
         */
        if (!secured_response(c, 0x03u, counter, NULL, 0u, 0u, 0u, out, out_len)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        if (p.type_len == 0u) {
            secure_end(c);
        }
        return URDOS_SW_OK;
    }
    if (secured || !p.has_type || p.type_len > 1u) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    if (p.type_len == 0u) {
        /* "If an eCAT client wants to end a non-secured encapsulated command session, ... an encapsulated envelope type of zero length." */
        client_end(c);
        return URDOS_SW_OK;
    }
    /* While the secure channel is being set up only its own steps and the end of the session go outside it (clause 12.4). */
    if (c->secure != URDOS_ECAT_PLAIN && c->secure != URDOS_ECAT_WANTED) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    return URDOS_SW_OK;
}

bool urdos_ecat_takes(const urdos_card *card, uint8_t tag, const uint8_t *value, uint16_t len)
{
    urdos_ctlv obj;
    uint16_t at = 0u;

    if (!present(card)) {
        return false;
    }
    if (tag == URDOS_ECAT_ENVELOPE_CONTAINER) {
        return true;
    }
    /* An Event download whose one event is a Profile Container the terminal took in its event list (clause 7.5.20.1). */
    return tag == 0xD6u && urdos_ctlv_next(value, len, &at, &obj) == URDOS_CTLV_OK && !obj.three_byte &&
           obj.tag == URDOS_CAT_TAG_EVENT_LIST && obj.len == 1u &&
           (obj.value[0] == URDOS_ECAT_EVENT_PROFILE_CONTAINER || obj.value[0] == URDOS_ECAT_EVENT_SECURED_PROFILE_CONTAINER) &&
           ((card->toolkit.registered >> obj.value[0]) & 1u) != 0u;
}

urdos_sw urdos_ecat_envelope(urdos_card *card, uint8_t tag, const uint8_t *value, uint16_t len, uint8_t *response, uint16_t *response_len)
{
    *response_len = 0u;
    if (!present(card)) {
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    if (tag == URDOS_ECAT_ENVELOPE_CONTAINER) {
        return envelope_container(card, value, len, response, response_len);
    }
    return profile_container(card, value[2], value, len, response, response_len);
}

/* ---- the keys of eCAT ---- */

static int key_of_name(const urdos_card *card, const urdos_ecat_client *c, uint8_t *uicc_appli, uint8_t *uicc_appli_len)
{
    urdos_object object;
    uint8_t raw[URDOS_SC484_KEY_OCTETS];
    uint8_t index;
    int found = -1;

    /*
     * "Terminal_appli_ID should be set to the UTF-8 encoded eCAT client name" (clause 12.2): the card's eCAT key whose
     * Terminal_appli_ID is the client's name, live and strong (urdos/sc484.h, the key's object as core/src/sc484.c keeps it).
     */
    for (index = 0u; found < 0 && urdos_card_has_files(card) && index < URDOS_SC484_KEYS; index++) {
        object = urdos_fs_object_find_variant(card->fs, URDOS_OBJECT_SC484_KEY, urdos_fs_mf(card->fs), index);
        if (object != URDOS_OBJECT_NONE && urdos_fs_object_read(card->fs, object, raw, sizeof(raw)) && raw[0] == 1u && raw[1] == 1u &&
            raw[2] == URDOS_SC484_ENDPOINT_ECAT && raw[54] == c->name_len && raw[54] <= URDOS_SC484_TERMINAL_APPLI_MAX &&
            memcmp(&raw[55], c->name, c->name_len) == 0 && raw[87] >= 1u && raw[87] <= URDOS_SC484_UICC_APPLI_MAX) {
            found = (int)index;
            if (uicc_appli != NULL) {
                memcpy(uicc_appli, &raw[88], raw[87]);
                *uicc_appli_len = raw[87];
            }
        }
    }
    urdos_wipe(raw, sizeof(raw));
    return found;
}

/* A transaction of eCAT's own for what an outcome writes and draws (the key's count, the nonces): after the command's. */
static bool own_begin(urdos_card *card)
{
    return urdos_card_has_files(card) && urdos_tx_begin(urdos_card_tx(card));
}

static bool own_commit(urdos_card *card, bool ok)
{
    if (ok) {
        return urdos_tx_commit(urdos_card_tx(card));
    }
    urdos_tx_abort(urdos_card_tx(card));
    return false;
}

/* ---- what the card issues ---- */

/* An SA template of BER-TLVs of TS 102 221 v18.4 clause 11.1.20 (clause 8.101): one-octet tags, lengths under 128. */
static void sa_put(uint8_t *out, uint16_t *at, uint8_t tag, const uint8_t *value, uint8_t len)
{
    out[(*at)++] = tag;
    out[(*at)++] = len;
    memcpy(&out[*at], value, len);
    *at = (uint16_t)(*at + len);
}

static bool issue_session_control(urdos_card *card, uint8_t index, uint8_t qualifier)
{
    urdos_ecat_client *c = &card->ecat->client[index];
    uint8_t sa[96];
    uint8_t objects[100];
    uint16_t n = 0u;
    uint16_t at = 0u;
    uint8_t alg[2];

    if (qualifier == 0x01u) {
        uint8_t uapp[URDOS_SC484_UICC_APPLI_MAX];
        uint8_t uapp_len = 0u;

        /* Clause 12.2: "The command data shall include: Term label - UICC_appli_ID". */
        if (key_of_name(card, c, uapp, &uapp_len) < 0) {
            return false;
        }
        sa_put(sa, &n, URDOS_SC484_TAG_UICC_APPLI_ID, uapp, uapp_len);
    } else if (qualifier == 0x02u) {
        /* Clause 12.3: "Key Agreement Mechanism", "MSA_ID". */
        static const uint8_t strong = 0x02u;

        sa_put(sa, &n, URDOS_SC484_TAG_KEY_AGREEMENT, &strong, 1u);
        sa_put(sa, &n, URDOS_SC484_TAG_MSA_ID, c->a.msa_id, URDOS_SC484_ID_LEN);
    } else if (qualifier == 0x03u) {
        /* Clause 12.3: "Algorithm and integrity", "CSA_ID", "Unonce", "CSAMAC". */
        alg[0] = c->a.uca;
        alg[1] = c->a.uim;
        sa_put(sa, &n, URDOS_SC484_TAG_ALGORITHMS, alg, 2u);
        sa_put(sa, &n, URDOS_SC484_TAG_CSA_ID, c->a.csa_id, URDOS_SC484_ID_LEN);
        sa_put(sa, &n, URDOS_SC484_TAG_UNONCE, c->a.unonce, URDOS_SC484_ID_LEN);
        sa_put(sa, &n, URDOS_SC484_TAG_CSAMAC, c->a.csamac, URDOS_SC484_ID_LEN);
    }
    /* Clause 6.6.43: "the SA template comprehension TLV object shall be present; in all other cases, this object shall not be present". */
    if (n != 0u && !urdos_ctlv_put(objects, sizeof(objects), &at, CR | URDOS_ECAT_TAG_SA_TEMPLATE, sa, n)) {
        return false;
    }
    urdos_wipe(sa, sizeof(sa));
    if (!urdos_proactive_issue(card, URDOS_ECAT_OWNER, URDOS_ECAT_SESSION_CONTROL, qualifier, c->id, objects, at)) {
        return false;
    }
    card->ecat->asked = index;
    return true;
}

/*
 * COMMAND CONTAINER (clause 6.6.42): the encapsulated command's details and device identities and its objects; secured,
 * with the command counter incremented first ("The UICC shall increment the command counter before issuing a secured
 * encapsulated command", clause 8.98), the sequence number before them and the MAC after, or all of it encrypted.
 */
static bool issue_container(urdos_card *card, uint8_t index, const uint8_t *inner, uint8_t inner_len)
{
    urdos_ecat_client *c = &card->ecat->client[index];
    uint8_t objects[URDOS_PROACTIVE_MAX];
    uint8_t plain[PLAIN_MAX];
    uint8_t secret[PLAIN_MAX];
    uint8_t seq[3];
    uint8_t mac[URDOS_SC484_CHECKSUM];
    uint16_t at = 0u;
    uint16_t n = 0u;
    bool secured = c->secure == URDOS_ECAT_ACTIVE || c->secure == URDOS_ECAT_CLOSE_DUE;
    bool ok = true;

    if (!secured) {
        memcpy(objects, inner, inner_len);
        at = inner_len;
    } else {
        if (c->commands >= URDOS_ECAT_COUNTER_MAX || c->transactions >= urdos_ecat_limit(c)) {
            return false;
        }
        sequence(seq, 0x00u, c->commands + 1u);
        ok = urdos_ctlv_put(plain, sizeof(plain), &n, URDOS_ECAT_TAG_SEQUENCE, seq, sizeof(seq)) && n + inner_len <= sizeof(plain);
        if (ok) {
            memcpy(&plain[n], inner, inner_len);
            n = (uint16_t)(n + inner_len);
        }
        if (ok && c->a.uca == 0x04u) {
            uint16_t e = 0u;

            ok = urdos_ecat_encrypt(&c->a, plain, n, secret, sizeof(secret), &e) &&
                 urdos_ctlv_put(objects, sizeof(objects), &at, CR | URDOS_ECAT_TAG_ENCRYPTED, secret, e) &&
                 urdos_ecat_mac(&c->a, objects, at, mac);
        } else if (ok) {
            ok = n <= sizeof(objects) && urdos_ecat_mac(&c->a, plain, n, mac);
            if (ok) {
                memcpy(objects, plain, n);
                at = n;
            }
        }
        ok = ok && urdos_ctlv_put(objects, sizeof(objects), &at, URDOS_ECAT_TAG_MAC, mac, sizeof(mac));
    }
    urdos_wipe(plain, sizeof(plain));
    urdos_wipe(secret, sizeof(secret));
    /* "The first pair of command details and device identities refer to the COMMAND CONTAINER and indicate as destination the eCAT client." */
    if (!ok || !urdos_proactive_issue(card, URDOS_ECAT_OWNER, URDOS_ECAT_COMMAND_CONTAINER, 0x00u, c->id, objects, at)) {
        return false;
    }
    if (secured) {
        c->commands++;
        c->transactions++;
    }
    card->ecat->asked = index;
    return true;
}

/* The encapsulated command's own details and device identities (clause 6.6.42), then its objects. */
static uint8_t encapsulate(urdos_ecat_client *c, uint8_t type, uint8_t qualifier, uint8_t destination, const uint8_t *objects,
                           uint8_t len, uint8_t *out)
{
    uint8_t details[3];
    uint8_t devices[2];
    uint16_t at = 0u;

    c->number = (uint8_t)((c->number % 0xFEu) + 1u);
    details[0] = c->number;
    details[1] = type;
    details[2] = qualifier;
    devices[0] = DEVICE_UICC;
    devices[1] = destination;
    if (!urdos_ctlv_put(out, URDOS_ECAT_COMMAND_MAX, &at, CR | URDOS_CAT_TAG_COMMAND_DETAILS, details, 3u) ||
        !urdos_ctlv_put(out, URDOS_ECAT_COMMAND_MAX, &at, CR | URDOS_CAT_TAG_DEVICE_IDENTITIES, devices, 2u) ||
        at + len > URDOS_ECAT_COMMAND_MAX) {
        return 0u;
    }
    if (len != 0u) {
        memcpy(&out[at], objects, len);
    }
    return (uint8_t)(at + len);
}

bool urdos_ecat_command(urdos_card *card, uint8_t id, uint8_t type, uint8_t qualifier, uint8_t destination, const uint8_t *objects, uint8_t len)
{
    urdos_ecat_client *c = client_of(card, id);
    uint8_t n;

    /* "Any CAT command except COMMAND CONTAINER and ENCAPSULATED SESSION CONTROL may be encapsulated" (clause 6.4.42). */
    if (c == NULL || c->command_due || c->command_asked || c->end_due || type == URDOS_ECAT_COMMAND_CONTAINER ||
        type == URDOS_ECAT_SESSION_CONTROL || (c->secure != URDOS_ECAT_PLAIN && c->secure != URDOS_ECAT_ACTIVE)) {
        return false;
    }
    n = encapsulate(c, type, qualifier, destination, objects, len, c->command);
    if (n == 0u) {
        return false;
    }
    c->command_len = n;
    c->command_due = true;
    c->answered = false;
    return true;
}

bool urdos_ecat_answer(const urdos_card *card, uint8_t id, const uint8_t **objects, uint8_t *len)
{
    uint8_t i;

    for (i = 0u; card->ecat != NULL && i < URDOS_ECAT_CLIENTS; i++) {
        if (card->ecat->client[i].id == id && id != 0u && card->ecat->client[i].answered) {
            *objects = card->ecat->client[i].answer;
            *len = card->ecat->client[i].answer_len;
            return true;
        }
    }
    return false;
}

bool urdos_ecat_end(urdos_card *card, uint8_t id)
{
    urdos_ecat_client *c = client_of(card, id);

    if (c == NULL) {
        return false;
    }
    /* "an eCAT secure channel shall be terminated before an encapsulated command session is ended" (clause 7.5.20.1). */
    if (c->secure == URDOS_ECAT_ACTIVE) {
        c->secure = URDOS_ECAT_CLOSE_DUE;
    } else if (c->secure != URDOS_ECAT_CLOSE_DUE && c->secure != URDOS_ECAT_CLOSE_ASKED) {
        secure_end(c);
    }
    c->end_due = true;
    return true;
}

static void run(urdos_card *card)
{
    uint8_t i;

    if (!present(card) || card->ecat->asked != NONE) {
        return;
    }
    for (i = 0u; i < URDOS_ECAT_CLIENTS && card->proactive.state == URDOS_PROACTIVE_IDLE; i++) {
        urdos_ecat_client *c = &card->ecat->client[i];
        uint8_t inner[URDOS_ECAT_COMMAND_MAX];
        uint8_t n;

        if (c->id == 0u) {
            continue;
        }
        switch (c->secure) {
        case URDOS_ECAT_WANTED:
            c->secure = issue_session_control(card, i, 0x01u) ? URDOS_ECAT_MASTER_ASKED : URDOS_ECAT_PLAIN;
            continue;
        case URDOS_ECAT_CONNECTION_DUE:
            if (issue_session_control(card, i, 0x02u)) {
                c->secure = URDOS_ECAT_CONNECTION_ASKED;
            }
            continue;
        case URDOS_ECAT_START_DUE:
            if (issue_session_control(card, i, 0x03u)) {
                c->secure = URDOS_ECAT_START_ASKED;
            }
            continue;
        case URDOS_ECAT_CLOSE_DUE:
            /* Clause 6.4.43: "sent in a secured COMMAND CONTAINER", "close Master and Connection SA, keep encapsulated command session". */
            n = encapsulate(c, URDOS_ECAT_SESSION_CONTROL, 0x04u, c->id, NULL, 0u, inner);
            if (n != 0u && issue_container(card, i, inner, n)) {
                c->secure = URDOS_ECAT_CLOSE_ASKED;
            }
            continue;
        default:
            break;
        }
        if (c->end_due && c->secure == URDOS_ECAT_PLAIN) {
            if (issue_session_control(card, i, 0x00u)) {
                c->end_due = false;
                c->end_asked = true;
            }
        } else if (c->command_due && issue_container(card, i, c->command, c->command_len)) {
            c->command_due = false;
            c->command_asked = true;
        }
    }
}

/* The objects of a TERMINAL RESPONSE after its Command details, Device identities and Result, and the SA template in them. */
static bool sa_template(const uint8_t *response, uint16_t len, const uint8_t **value, uint16_t *value_len)
{
    urdos_ctlv obj;
    uint16_t at = 0u;

    while (urdos_ctlv_next(response, len, &at, &obj) == URDOS_CTLV_OK) {
        if (!obj.three_byte && obj.tag == URDOS_ECAT_TAG_SA_TEMPLATE) {
            *value = obj.value;
            *value_len = obj.len;
            return true;
        }
    }
    return false;
}

/* One BER-TLV of an SA template (TS 102 221 v18.4 clause 11.1.20: one-octet tags, lengths under 128). */
static bool sa_field(const uint8_t *data, uint16_t len, uint8_t tag, const uint8_t **value, uint8_t *value_len)
{
    uint16_t at = 0u;
    unsigned found = 0u;

    while (at + 2u <= len) {
        uint8_t l = data[at + 1u];

        if (l >= 0x80u || at + 2u + l > len) {
            return false;
        }
        if (data[at] == tag) {
            *value = &data[at + 2u];
            *value_len = l;
            found++;
        }
        at = (uint16_t)(at + 2u + l);
    }
    return at == len && found == 1u;
}

static void master_answered(urdos_card *card, urdos_ecat_client *c, const uint8_t *sa, uint16_t sa_len)
{
    const uint8_t *v[5] = { NULL, NULL, NULL, NULL, NULL };
    uint8_t l[5] = { 0u, 0u, 0u, 0u, 0u };
    uint8_t uapp[URDOS_SC484_UICC_APPLI_MAX];
    uint8_t uapp_len = 0u;
    urdos_sc484_labels labels;
    bool ok;

    /* Table 11.23's five: Key Agreement Mechanism, Terminal_ID, Terminal_appli_ID, UICC_Identifier, UICC_appli_ID (clause 12.2). */
    ok = sa_field(sa, sa_len, URDOS_SC484_TAG_KEY_AGREEMENT, &v[0], &l[0]) && l[0] >= 1u && (v[0][0] & 0x02u) != 0u &&
         sa_field(sa, sa_len, URDOS_SC484_TAG_TERMINAL_ID, &v[1], &l[1]) &&
         sa_field(sa, sa_len, URDOS_SC484_TAG_TERMINAL_APPLI_ID, &v[2], &l[2]) &&
         sa_field(sa, sa_len, URDOS_SC484_TAG_UICC_IDENTIFIER, &v[3], &l[3]) &&
         sa_field(sa, sa_len, URDOS_SC484_TAG_UICC_APPLI_ID, &v[4], &l[4]) && key_of_name(card, c, uapp, &uapp_len) >= 0 &&
         l[4] == uapp_len && memcmp(v[4], uapp, uapp_len) == 0;
    if (ok) {
        labels.terminal_id = v[1];
        labels.terminal_id_len = l[1];
        labels.terminal_appli = v[2];
        labels.terminal_appli_len = l[2];
        labels.uicc_id = v[3];
        labels.uicc_id_len = l[3];
        labels.uicc_appli = v[4];
        labels.uicc_appli_len = l[4];
        /* "The UICC shall generate an MSA_ID and calculate the Master Secret MS as defined in clause 7.2." */
        ok = own_begin(card);
        ok = own_commit(card, ok && urdos_sc484_master(card, URDOS_SC484_ENDPOINT_ECAT, &labels, &c->key, c->a.msa_id, c->a.ms, c->limits) ==
                                        URDOS_SW_OK);
    }
    /* "If the values Terminal_ID and Terminal_appli_ID do not match ..., the UICC shall close Master SA." */
    if (ok) {
        c->connections = 0u;
        c->secure = URDOS_ECAT_CONNECTION_DUE;
    } else {
        secure_end(c);
    }
}

static void connection_answered(urdos_card *card, urdos_ecat_client *c, const uint8_t *sa, uint16_t sa_len)
{
    const uint8_t *alg = NULL;
    const uint8_t *msa = NULL;
    const uint8_t *tnonce = NULL;
    uint8_t random[2u * URDOS_SC484_ID_LEN];
    uint8_t n = 0u;
    uint32_t limit = ((uint32_t)c->limits[4] << 24) | ((uint32_t)c->limits[5] << 16) | ((uint32_t)c->limits[6] << 8) | c->limits[7];
    bool ok;

    /* "Algorithm and integrity", "MSA_ID", "Tnonce"; for eCAT "only one Connection SA can exist at any point in time" (12.3). */
    ok = sa_field(sa, sa_len, URDOS_SC484_TAG_ALGORITHMS, &alg, &n) && n == 2u && sa_field(sa, sa_len, URDOS_SC484_TAG_MSA_ID, &msa, &n) &&
         n == URDOS_SC484_ID_LEN && memcmp(msa, c->a.msa_id, URDOS_SC484_ID_LEN) == 0 &&
         sa_field(sa, sa_len, URDOS_SC484_TAG_TNONCE, &tnonce, &n) && n == URDOS_SC484_ID_LEN && c->connections < limit;
    /* "The UICC shall select an integrity mechanism and optionally a ciphering mechanism": CMAC, and AES when offered. */
    if (ok) {
        c->a.uim = ((alg[1] & 0x04u) != 0u) ? 0x04u : 0x00u;
        c->a.uca = urdos_sc484_choose_cipher(alg[0]);
        ok = c->a.uim != 0u;
    }
    if (ok) {
        ok = own_begin(card);
        ok = own_commit(card, ok && urdos_card_random(card, random, sizeof(random)) == URDOS_SW_OK);
    }
    if (ok) {
        memcpy(c->a.tnonce, tnonce, URDOS_SC484_ID_LEN);
        memcpy(c->a.unonce, random, URDOS_SC484_ID_LEN);
        memcpy(c->a.csa_id, &random[URDOS_SC484_ID_LEN], URDOS_SC484_ID_LEN);
        ok = urdos_sc484_keys(&c->a) && urdos_sc484_csamac(&c->a, alg[0], alg[1], c->a.csamac);
    }
    urdos_wipe(random, sizeof(random));
    if (ok) {
        c->connections++;
        c->secure = URDOS_ECAT_START_DUE;
    } else {
        secure_end(c);
    }
}

static void start_answered(urdos_ecat_client *c, const uint8_t *sa, uint16_t sa_len)
{
    const uint8_t *alg = NULL;
    const uint8_t *csa = NULL;
    const uint8_t *mac = NULL;
    const uint8_t *size = NULL;
    uint8_t expected[URDOS_SC484_ID_LEN];
    uint8_t n = 0u;
    bool ok;

    /* "Algorithm and integrity", "CSA_ID", "SSCMAC", "Endpoint data container size shall be empty as it is not used for eCAT". */
    ok = sa_field(sa, sa_len, URDOS_SC484_TAG_ALGORITHMS, &alg, &n) && n == 2u && alg[0] == c->a.uca && alg[1] == c->a.uim &&
         sa_field(sa, sa_len, URDOS_SC484_TAG_CSA_ID, &csa, &n) && n == URDOS_SC484_ID_LEN &&
         memcmp(csa, c->a.csa_id, URDOS_SC484_ID_LEN) == 0 && sa_field(sa, sa_len, URDOS_SC484_TAG_SSCMAC, &mac, &n) &&
         n == URDOS_SC484_ID_LEN && sa_field(sa, sa_len, URDOS_SC484_TAG_CONTAINER_SIZE, &size, &n) && n == 0u &&
         urdos_sc484_sscmac(&c->a, expected) && urdos_same_octets(expected, mac, URDOS_SC484_ID_LEN);
    urdos_wipe(expected, sizeof(expected));
    if (ok) {
        /* "The counters shall be set to zero upon setting up the security for the connection to the eCAT client" (8.98). */
        c->commands = 0u;
        c->envelopes = 0u;
        c->transactions = 0u;
        c->secure = URDOS_ECAT_PROFILE_AWAITED;
    } else {
        secure_end(c);
    }
}

/* The terminal response to a COMMAND CONTAINER: the encapsulated one's objects, opened and checked when secured. */
static void container_answered(urdos_ecat_client *c, const uint8_t *response, uint16_t len, bool secured)
{
    parts_t p;
    uint8_t inner[PLAIN_MAX];
    uint8_t mac[URDOS_SC484_CHECKSUM];
    uint16_t inner_len = 0u;
    uint16_t at = 0u;
    uint16_t from;
    urdos_ctlv obj;
    unsigned outer = 0u;
    uint32_t counter = 0u;
    bool ok = true;

    /* The container's own Command details, Device identities and Result come first (clause 6.8.0, page 103). */
    while (outer < 3u && urdos_ctlv_next(response, len, &at, &obj) == URDOS_CTLV_OK) {
        outer++;
    }
    from = at;
    c->answered = false;
    if (!secured) {
        inner_len = (uint16_t)(len - from);
        ok = inner_len <= sizeof(c->answer);
        if (ok) {
            memcpy(c->answer, &response[from], inner_len);
        }
    } else {
        memset(&p, 0, sizeof(p));
        p.data = &response[from];
        p.len = (uint16_t)(len - from);
        ok = read_parts(p.data, p.len, &p) && p.mac != NULL && p.mac_len == URDOS_SC484_CHECKSUM;
        if (ok && p.encrypted != NULL) {
            ok = urdos_ecat_mac(&c->a, &p.data[p.encrypted_at], (uint16_t)(p.mac_at - p.encrypted_at), mac) &&
                 urdos_same_octets(mac, p.mac, sizeof(mac)) && urdos_ecat_decrypt(&c->a, p.encrypted, p.encrypted_len, inner, &inner_len);
        } else if (ok) {
            ok = p.sequence != NULL && urdos_ecat_mac(&c->a, &p.data[p.sequence_at], (uint16_t)(p.mac_at - p.sequence_at), mac) &&
                 urdos_same_octets(mac, p.mac, sizeof(mac)) && (size_t)(p.mac_at - p.sequence_at) <= sizeof(inner);
            if (ok) {
                inner_len = (uint16_t)(p.mac_at - p.sequence_at);
                memcpy(inner, &p.data[p.sequence_at], inner_len);
            }
        }
        /* "Terminal ... responses shall carry the same counter value as the corresponding command" (clause 8.98). */
        at = 0u;
        ok = ok && urdos_ctlv_next(inner, inner_len, &at, &obj) == URDOS_CTLV_OK && !obj.three_byte && obj.tag == URDOS_ECAT_TAG_SEQUENCE &&
             sequence_of(obj.value, obj.len, 0x01u, &counter) && counter == c->commands && (size_t)(inner_len - at) <= sizeof(c->answer);
        if (ok) {
            inner_len = (uint16_t)(inner_len - at);
            memcpy(c->answer, &inner[at], inner_len);
        }
        urdos_wipe(inner, sizeof(inner));
    }
    if (ok) {
        c->answer_len = (uint8_t)inner_len;
        c->answered = true;
    }
}

static void on_outcome(urdos_card *card, const uint8_t *response, uint16_t len)
{
    const urdos_proactive_outcome *outcome = &card->proactive.outcome;
    uint8_t index = card->ecat->asked;
    urdos_ecat_client *c;
    const uint8_t *sa = NULL;
    uint16_t sa_len = 0u;
    bool performed;

    card->ecat->asked = NONE;
    if (index >= URDOS_ECAT_CLIENTS || card->ecat->client[index].id == 0u) {
        return;
    }
    c = &card->ecat->client[index];
    performed = outcome->kind == URDOS_OUTCOME_ANSWERED && outcome->has_result &&
                urdos_cat_result_class_of(outcome->general) == URDOS_CAT_RESULT_PERFORMED && response != NULL;
    if (outcome->type == URDOS_ECAT_SESSION_CONTROL) {
        if (outcome->qualifier == 0x00u) {
            /* The UICC ended the session; whatever the terminal answers, it is over for the card. */
            client_end(c);
            return;
        }
        /* "the eCAT client shall set the result code ... and shall not include the SA_template ... This shall terminate the secure channel setup." */
        if (!performed || !sa_template(response, len, &sa, &sa_len)) {
            secure_end(c);
            return;
        }
        if (outcome->qualifier == 0x01u && c->secure == URDOS_ECAT_MASTER_ASKED) {
            master_answered(card, c, sa, sa_len);
        } else if (outcome->qualifier == 0x02u && c->secure == URDOS_ECAT_CONNECTION_ASKED) {
            connection_answered(card, c, sa, sa_len);
        } else if (outcome->qualifier == 0x03u && c->secure == URDOS_ECAT_START_ASKED) {
            start_answered(c, sa, sa_len);
        } else {
            secure_end(c);
        }
        return;
    }
    if (outcome->type == URDOS_ECAT_COMMAND_CONTAINER) {
        bool closing = c->secure == URDOS_ECAT_CLOSE_ASKED;

        c->command_asked = false;
        if (performed) {
            container_answered(c, response, len, c->secure == URDOS_ECAT_ACTIVE || closing);
        }
        /* "The TERMINAL RESPONSE to this command shall be the last command secured by the eCAT secure channel" (6.4.43). */
        if (closing) {
            secure_end(c);
        }
    }
}

static void on_profile(urdos_card *card)
{
    /* A new CAT session of the terminal: its eCAT clients register again (Annex U: TERMINAL PROFILE, then the event list). */
    urdos_ecat_clear(card);
}

static bool active(const urdos_card *card)
{
    return card->ecat != NULL && card->terminal.profile_received && urdos_terminal_offers(card, URDOS_ECAT_PROFILE_BYTE_U, URDOS_ECAT_PROFILE_BIT_U);
}

const urdos_toolkit_application urdos_ecat_application = {
    .id = URDOS_ECAT_OWNER,
    .events = EVENTS,
    .event_count = (uint8_t)sizeof(EVENTS),
    .timers = 0u,
    .on_profile = on_profile,
    .on_outcome = on_outcome,
    .on_event = NULL,
    .on_timer = NULL,
    .run = run,
    .active = active,
};
