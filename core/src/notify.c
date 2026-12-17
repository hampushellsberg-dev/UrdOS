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
 * UrdOS: the eUICC's notifications and its one sequence number (urdos/notify.h).
 *
 * What is secret here is SK.EUICC.ECDSA while a notification is signed: it is read from the platform for the signature
 * and wiped when the signature is made. A notification itself goes to the LPA and the SM-DP+ in the clear.
 */
#include <string.h>

#include "urdos/es10_profile.h"
#include "urdos/metadata.h"
#include "urdos/notify.h"
#include "urdos/rsp_pki.h"
#include "urdos/wipe.h"

/* The header: version, 'FF', the last number spent (4), the number of records (2). */
#define H_VERSION 0u
#define H_COUNTER 2u
#define H_RECORDS 6u
/* A record's head: kind, sequence number (4), event, curve, the body's length (2). */
#define R_KIND 0u
#define R_SEQ 1u
#define R_EVENT 5u
#define R_CURVE 6u
#define R_LENGTH 7u
#define SEQ_LAST 0xFFFFFFFFu
/* What a list's end writes around its entries: the function's tag ('BF2B' or 'BF28') and a length of three octets, the alternative's '[0]' or '[2]' and one. */
#define LIST_END_ROOM 9u
/* 'SEQUENCE' around an OtherSignedNotification: its tag and a length of three octets at most. '5F37' with one length octet and the 64 of R || S. */
#define SIGNATURE_TLV (2u + 1u + URDOS_NOTIFY_SIGNATURE_LEN)

static void put16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

typedef struct {
    uint32_t at; /* the head's offset in the file */
    uint32_t seq;
    uint16_t len; /* the body's */
    uint8_t kind;
    uint8_t event;
    uint8_t curve;
} record;

/* The store as it is on the storage, walked whole. */
typedef struct {
    uint8_t header[URDOS_NOTIFY_HEADER];
    uint32_t size;
    bool exists;
    uint16_t count;
    uint16_t others;
    uint16_t results;
    record entries[URDOS_NOTIFY_RECORDS_MAX];
} store;

static bool is_result(uint8_t kind)
{
    return kind == URDOS_NOTIFY_INSTALLATION_RESULT || kind == URDOS_NOTIFY_PACKAGE_RESULT || kind == URDOS_NOTIFY_RPM_RESULT;
}

/* Every record read and held to the header: the count, the places of each kind, the file's size. False: not a store this code wrote. */
static bool walk(const urdos_platform *p, store *s)
{
    const uint16_t fid = URDOS_PLATFORM_FILE_NOTIFICATIONS;
    uint32_t at = URDOS_NOTIFY_HEADER;

    memset(s, 0, sizeof(*s));
    s->exists = urdos_platform_file_size(p, fid, &s->size);
    if (!s->exists) {
        s->size = 0u;
        return true;
    }
    if (s->size < URDOS_NOTIFY_HEADER || !urdos_platform_file_read(p, fid, 0u, s->header, URDOS_NOTIFY_HEADER) ||
        s->header[H_VERSION] != URDOS_NOTIFY_VERSION) {
        return false;
    }
    while (at < s->size) {
        uint8_t head[URDOS_NOTIFY_RECORD_HEAD];
        record *r;

        if (s->count >= URDOS_NOTIFY_RECORDS_MAX || s->size - at < URDOS_NOTIFY_RECORD_HEAD ||
            !urdos_platform_file_read(p, fid, at, head, sizeof(head))) {
            return false;
        }
        r = &s->entries[s->count];
        r->at = at;
        r->kind = head[R_KIND];
        r->seq = get32(&head[R_SEQ]);
        r->event = head[R_EVENT];
        r->curve = head[R_CURVE];
        r->len = get16(&head[R_LENGTH]);
        /* An event is a named bit of NotificationEvent (SGP.22 v2.7 clause 5.5.3): one of four, so a mask of it is never shifted beyond its width. */
        if ((r->kind != URDOS_NOTIFY_OTHER && !is_result(r->kind)) || r->event >= URDOS_ES10_EVENT_COUNT ||
            r->len > s->size - at - URDOS_NOTIFY_RECORD_HEAD) {
            return false;
        }
        if (r->kind == URDOS_NOTIFY_OTHER) {
            s->others++;
        } else {
            s->results++;
        }
        s->count++;
        at += URDOS_NOTIFY_RECORD_HEAD + r->len;
    }
    return s->count == get16(&s->header[H_RECORDS]) && s->others <= URDOS_NOTIFY_OTHER_MAX && s->results <= URDOS_NOTIFY_RESULTS_MAX;
}

static urdos_notify_result from_platform(urdos_platform *p, urdos_platform_error error)
{
    if (error == URDOS_PLATFORM_OK) {
        return URDOS_NOTIFY_OK;
    }
    if (error == URDOS_PLATFORM_ERR_FULL) {
        return URDOS_NOTIFY_FULL;
    }
    urdos_tx_doom(&p->tx);
    return URDOS_NOTIFY_STORAGE;
}

/* The store made when the card has none yet: its header, the counter at nothing spent. */
static urdos_notify_result made(urdos_platform *p, store *s)
{
    urdos_notify_result result;

    if (!walk(p, s)) {
        return URDOS_NOTIFY_STORAGE;
    }
    if (s->exists) {
        return URDOS_NOTIFY_OK;
    }
    memset(s->header, 0, sizeof(s->header));
    s->header[H_VERSION] = URDOS_NOTIFY_VERSION;
    s->header[1] = 0xFFu;
    result = from_platform(p, urdos_platform_file_resize(p, URDOS_PLATFORM_FILE_NOTIFICATIONS, URDOS_NOTIFY_HEADER));
    if (result == URDOS_NOTIFY_OK) {
        result = from_platform(p, urdos_platform_file_write(p, URDOS_PLATFORM_FILE_NOTIFICATIONS, 0u, s->header, URDOS_NOTIFY_HEADER));
    }
    if (result == URDOS_NOTIFY_OK) {
        s->exists = true;
        s->size = URDOS_NOTIFY_HEADER;
    }
    return result;
}

/* Record `i` taken out: what follows moves down over it, the file is cut by its length (the file system wipes the cut). */
static urdos_notify_result cut(urdos_platform *p, store *s, uint16_t i)
{
    const uint16_t fid = URDOS_PLATFORM_FILE_NOTIFICATIONS;
    uint32_t gone = URDOS_NOTIFY_RECORD_HEAD + s->entries[i].len;
    uint32_t from = s->entries[i].at + gone;
    urdos_notify_result result = URDOS_NOTIFY_OK;

    while (result == URDOS_NOTIFY_OK && from < s->size) {
        uint8_t chunk[64];
        uint32_t n = s->size - from;

        n = (n > sizeof(chunk)) ? (uint32_t)sizeof(chunk) : n;
        if (!urdos_platform_file_read(p, fid, from, chunk, n)) {
            urdos_tx_doom(&p->tx);
            return URDOS_NOTIFY_STORAGE;
        }
        result = from_platform(p, urdos_platform_file_write(p, fid, from - gone, chunk, n));
        from += n;
    }
    if (result == URDOS_NOTIFY_OK) {
        result = from_platform(p, urdos_platform_file_resize(p, fid, s->size - gone));
    }
    if (result == URDOS_NOTIFY_OK) {
        put16(&s->header[H_RECORDS], (uint32_t)s->count - 1u);
        result = from_platform(p, urdos_platform_file_write(p, fid, 0u, s->header, URDOS_NOTIFY_HEADER));
    }
    /* A cut that the platform refused is a doomed transaction; FULL cannot come of a shrink. */
    return (result == URDOS_NOTIFY_FULL) ? URDOS_NOTIFY_STORAGE : result;
}

/* The oldest Other Notification: the first in the file, which keeps the order the numbers were spent in. */
static bool oldest_other(const store *s, uint16_t *i)
{
    uint16_t k;

    for (k = 0u; k < s->count; k++) {
        if (s->entries[k].kind == URDOS_NOTIFY_OTHER) {
            *i = k;
            return true;
        }
    }
    return false;
}

/*
 * A record put at the end of the store: its head and its body, and with `spend` the counter moved to its number, in the
 * same transaction. An Other Notification makes room for itself: "When the eUICC needs to store a new Other
 * Notification, if there is not enough room the eUICC SHALL delete one or more of the previously stored Other
 * Notifications in order of their Sequence Number, beginning with the lowest" (SGP.22 v2.7 clause 3.5), whether the
 * room is a place of URDOS_NOTIFY_OTHER_MAX or the platform's pages. A result takes nothing from the others.
 */
static urdos_notify_result append(urdos_platform *p, const uint8_t head[URDOS_NOTIFY_RECORD_HEAD], const uint8_t *body, size_t len, bool spend)
{
    const uint16_t fid = URDOS_PLATFORM_FILE_NOTIFICATIONS;
    bool other = head[R_KIND] == URDOS_NOTIFY_OTHER;
    store s;
    urdos_notify_result result = made(p, &s);
    uint16_t oldest = 0u;

    while (result == URDOS_NOTIFY_OK) {
        if (other && s.others >= URDOS_NOTIFY_OTHER_MAX && oldest_other(&s, &oldest)) {
            result = cut(p, &s, oldest);
        } else if (!other && s.results >= URDOS_NOTIFY_RESULTS_MAX) {
            return URDOS_NOTIFY_FULL;
        } else {
            result = from_platform(p, urdos_platform_file_resize(p, fid, s.size + URDOS_NOTIFY_RECORD_HEAD + (uint32_t)len));
            if (result == URDOS_NOTIFY_OK) {
                break;
            }
            if (result != URDOS_NOTIFY_FULL || !other || !oldest_other(&s, &oldest)) {
                return result;
            }
            result = cut(p, &s, oldest);
        }
        if (result == URDOS_NOTIFY_OK && !walk(p, &s)) {
            result = URDOS_NOTIFY_STORAGE;
        }
    }
    if (result != URDOS_NOTIFY_OK) {
        return result;
    }
    result = from_platform(p, urdos_platform_file_write(p, fid, s.size, head, URDOS_NOTIFY_RECORD_HEAD));
    if (result == URDOS_NOTIFY_OK) {
        result = from_platform(p, urdos_platform_file_write(p, fid, s.size + URDOS_NOTIFY_RECORD_HEAD, body, len));
    }
    put16(&s.header[H_RECORDS], (uint32_t)s.count + 1u);
    if (spend) {
        put32(&s.header[H_COUNTER], get32(&head[R_SEQ]));
    }
    if (result == URDOS_NOTIFY_OK) {
        result = from_platform(p, urdos_platform_file_write(p, fid, 0u, s.header, URDOS_NOTIFY_HEADER));
    }
    return (result == URDOS_NOTIFY_FULL) ? URDOS_NOTIFY_STORAGE : result;
}

urdos_notify_result urdos_notify_take_sequence(urdos_platform *platform, uint32_t *seq)
{
    store s;
    urdos_notify_result result;

    *seq = 0u;
    if (platform == NULL || !platform->tx.open) {
        return URDOS_NOTIFY_PARAMETER;
    }
    result = made(platform, &s);
    if (result != URDOS_NOTIFY_OK) {
        return result;
    }
    /* Clause 3.5 has the number "incremented" and says nothing of its end: the last one is never followed by another, and none is used twice. */
    if (get32(&s.header[H_COUNTER]) == SEQ_LAST) {
        return URDOS_NOTIFY_SPENT;
    }
    put32(&s.header[H_COUNTER], get32(&s.header[H_COUNTER]) + 1u);
    result = from_platform(platform, urdos_platform_file_write(platform, URDOS_PLATFORM_FILE_NOTIFICATIONS, 0u, s.header, URDOS_NOTIFY_HEADER));
    if (result == URDOS_NOTIFY_OK) {
        *seq = get32(&s.header[H_COUNTER]);
    }
    return (result == URDOS_NOTIFY_FULL) ? URDOS_NOTIFY_STORAGE : result;
}

urdos_notify_result urdos_notify_keep(urdos_platform *platform, uint8_t kind, uint32_t seq, uint8_t event, const uint8_t *body, size_t len)
{
    uint8_t head[URDOS_NOTIFY_RECORD_HEAD];
    store s;
    uint16_t i;

    if (platform == NULL || !platform->tx.open || !is_result(kind) || body == NULL || len == 0u || len > 0xFFFFu - URDOS_NOTIFY_HEADER ||
        event >= URDOS_ES10_EVENT_COUNT) {
        return URDOS_NOTIFY_PARAMETER;
    }
    /* A number urdos_notify_take_sequence gave: spent, and held by no other record. */
    if (!walk(platform, &s)) {
        return URDOS_NOTIFY_STORAGE;
    }
    if (!s.exists || seq == 0u || seq > get32(&s.header[H_COUNTER])) {
        return URDOS_NOTIFY_PARAMETER;
    }
    for (i = 0u; i < s.count; i++) {
        if (s.entries[i].seq == seq) {
            return URDOS_NOTIFY_PARAMETER;
        }
    }
    head[R_KIND] = kind;
    put32(&head[R_SEQ], seq);
    head[R_EVENT] = event;
    head[R_CURVE] = 0u;
    put16(&head[R_LENGTH], (uint32_t)len);
    return append(platform, head, body, len, false);
}

urdos_notify_result urdos_notify_keep_result(urdos_platform *platform, uint8_t kind, uint32_t seq, uint8_t event, const uint8_t *body, size_t len)
{
    /* At most one round for each record the store can hold, and one more for the result itself. */
    for (unsigned round = 0u; round <= URDOS_NOTIFY_RECORDS_MAX; round++) {
        urdos_notify_result result = urdos_notify_keep(platform, kind, seq, event, body, len);
        store s;
        uint16_t lowest = 0u;
        uint16_t i;
        bool removed = false;

        if (result != URDOS_NOTIFY_FULL) {
            return result;
        }
        if (!walk(platform, &s)) {
            return URDOS_NOTIFY_STORAGE;
        }
        if (s.count == 0u) {
            return URDOS_NOTIFY_FULL;
        }
        for (i = 1u; i < s.count; i++) {
            if (s.entries[i].seq < s.entries[lowest].seq) {
                lowest = i;
            }
        }
        result = urdos_notify_remove(platform, s.entries[lowest].seq, &removed);
        if (result != URDOS_NOTIFY_OK) {
            return result;
        }
        if (!removed) {
            return URDOS_NOTIFY_FULL;
        }
    }
    return URDOS_NOTIFY_FULL;
}

bool urdos_notify_census_of(const urdos_platform *platform, urdos_notify_census *census)
{
    store s;

    memset(census, 0, sizeof(*census));
    if (platform == NULL || !walk(platform, &s)) {
        return false;
    }
    census->last_seq = s.exists ? get32(&s.header[H_COUNTER]) : 0u;
    census->records = s.count;
    census->others = s.others;
    census->results = s.results;
    census->size = s.size;
    return true;
}

bool urdos_notify_next(const urdos_platform *platform, uint32_t after, uint32_t *seq, uint8_t *kind)
{
    store s;
    uint16_t i;
    bool found = false;

    if (platform == NULL || seq == NULL || kind == NULL || !walk(platform, &s)) {
        return false;
    }
    for (i = 0u; i < s.count; i++) {
        if (s.entries[i].seq > after && (!found || s.entries[i].seq < *seq)) {
            *seq = s.entries[i].seq;
            *kind = s.entries[i].kind;
            found = true;
        }
    }
    return found;
}

urdos_notify_result urdos_notify_remove(urdos_platform *platform, uint32_t seq, bool *removed)
{
    store s;
    uint16_t i;

    *removed = false;
    if (platform == NULL || !platform->tx.open) {
        return URDOS_NOTIFY_PARAMETER;
    }
    if (!walk(platform, &s)) {
        return URDOS_NOTIFY_STORAGE;
    }
    for (i = 0u; i < s.count; i++) {
        if (s.entries[i].seq == seq) {
            urdos_notify_result result = cut(platform, &s, i);

            *removed = result == URDOS_NOTIFY_OK;
            return result;
        }
    }
    return URDOS_NOTIFY_OK;
}

/* The curve of the card's first CI, as GetCerts takes it with no key identifier named: for a profile whose metadata names none. */
static uint8_t first_ci_curve(const urdos_platform *p, uint8_t *scratch, size_t cap)
{
    size_t len = 0u;

    if (!urdos_platform_get(p, URDOS_PLATFORM_CI_KEYS, scratch, cap, &len) || len < URDOS_PLATFORM_CI_RECORD) {
        return 0u;
    }
    return scratch[0];
}

/* One Other Notification: the next number, the metadata in DER, the signature over it with the key of the curve, stored. */
static urdos_notify_result one(urdos_platform *p, const urdos_profile_about *about, uint8_t event, uint8_t curve, const uint8_t *address,
                               uint32_t address_len, urdos_bytes_source *blind, void *blind_context)
{
    uint8_t body[URDOS_NOTIFY_METADATA_MAX + URDOS_NOTIFY_SIGNATURE_LEN];
    uint8_t head[URDOS_NOTIFY_RECORD_HEAD];
    uint8_t key[URDOS_PLATFORM_KEY_LEN];
    urdos_es10_notification n;
    urdos_der_out w;
    urdos_rsp_verdict verdict;
    const uint8_t *metadata;
    size_t metadata_len = 0u;
    store s;
    urdos_notify_result result = made(p, &s);

    if (result != URDOS_NOTIFY_OK) {
        return result;
    }
    if (get32(&s.header[H_COUNTER]) == SEQ_LAST) {
        return URDOS_NOTIFY_SPENT;
    }
    memset(&n, 0, sizeof(n));
    n.seq = get32(&s.header[H_COUNTER]) + 1u;
    n.event = event;
    /* "ICCID SHALL be set if known by the eUICC" (clause 3.5). */
    n.iccid = about->described ? about->iccid : NULL;
    n.address = address;
    n.address_len = address_len;
    urdos_der_out_begin(&w, body, URDOS_NOTIFY_METADATA_MAX);
    urdos_es10_notification_metadata(&w, &n);
    metadata = urdos_der_out_data(&w, &metadata_len);
    if (metadata == NULL) {
        return URDOS_NOTIFY_PARAMETER;
    }
    memmove(body, metadata, metadata_len);
    if (!urdos_platform_key_get(p, curve, key)) {
        urdos_wipe(key, sizeof(key));
        return URDOS_NOTIFY_IDENTITY;
    }
    /* Clause 5.7.10: "euiccNotificationSignature SHALL apply on the tbsOtherNotification data object", in DER (clause 2.6.7.2). */
    verdict = urdos_rsp_sign((urdos_rsp_curve)curve, key, body, metadata_len, NULL, 0u, blind, blind_context, &body[metadata_len]);
    urdos_wipe(key, sizeof(key));
    if (verdict != URDOS_RSP_OK) {
        return URDOS_NOTIFY_IDENTITY;
    }
    head[R_KIND] = URDOS_NOTIFY_OTHER;
    put32(&head[R_SEQ], n.seq);
    head[R_EVENT] = event;
    head[R_CURVE] = curve;
    put16(&head[R_LENGTH], (uint32_t)(metadata_len + URDOS_NOTIFY_SIGNATURE_LEN));
    return append(p, head, body, metadata_len + URDOS_NOTIFY_SIGNATURE_LEN, true);
}

static urdos_notify_result generate(urdos_platform *platform, uint16_t slot, uint8_t event, const uint8_t *last, uint32_t last_len, uint8_t *scratch,
                                    size_t cap, urdos_bytes_source *blind, void *blind_context, unsigned *made_count);

urdos_notify_result urdos_notify_generate(urdos_platform *platform, uint16_t slot, uint8_t event, uint8_t *scratch, size_t cap,
                                          urdos_bytes_source *blind, void *blind_context, unsigned *made_count)
{
    return generate(platform, slot, event, NULL, 0u, scratch, cap, blind, blind_context, made_count);
}

urdos_notify_result urdos_notify_generate_last(urdos_platform *platform, uint16_t slot, uint8_t event, const uint8_t *last, uint32_t last_len,
                                               uint8_t *scratch, size_t cap, urdos_bytes_source *blind, void *blind_context, unsigned *made_count)
{
    if (last == NULL || last_len == 0u) {
        if (made_count != NULL) {
            *made_count = 0u;
        }
        return URDOS_NOTIFY_PARAMETER;
    }
    return generate(platform, slot, event, last, last_len, scratch, cap, blind, blind_context, made_count);
}

static urdos_notify_result generate(urdos_platform *platform, uint16_t slot, uint8_t event, const uint8_t *last, uint32_t last_len, uint8_t *scratch,
                                    size_t cap, urdos_bytes_source *blind, void *blind_context, unsigned *made_count)
{
    urdos_profile_about about;
    urdos_es10_profile profile;
    const uint8_t *address = NULL;
    uint32_t address_len = 0u;
    uint32_t events = 0u;
    size_t at = 0u;
    uint8_t curve = 0u;
    urdos_platform_error error;
    urdos_der_in_status status;

    *made_count = 0u;
    if (platform == NULL || scratch == NULL || event >= URDOS_ES10_EVENT_COUNT || !platform->tx.open ||
        !urdos_platform_profile_about(platform, slot, &about)) {
        return URDOS_NOTIFY_PARAMETER;
    }
    memset(&profile, 0, sizeof(profile));
    error = urdos_metadata_read(platform, slot, URDOS_ES10_HAS_NOTIFICATIONS, &profile, scratch, cap);
    if (error != URDOS_PLATFORM_OK) {
        return (error == URDOS_PLATFORM_ERR_PARAMETER) ? URDOS_NOTIFY_PARAMETER : URDOS_NOTIFY_STORAGE;
    }
    if ((profile.present & URDOS_ES10_HAS_NOTIFICATIONS) == 0u && last == NULL) {
        return URDOS_NOTIFY_OK;
    }
    if (!urdos_metadata_curve(platform, slot, &curve)) {
        /* A profile that came with no download (from an image) has no euiccCiPKIdToBeUsed: the first CI's curve, as GetCerts takes it. */
        curve = first_ci_curve(platform, &scratch[profile.notifications_len], cap - profile.notifications_len);
        if (curve == 0u) {
            return URDOS_NOTIFY_IDENTITY;
        }
    }
    for (;;) {
        if ((profile.present & URDOS_ES10_HAS_NOTIFICATIONS) == 0u) {
            status = URDOS_DER_IN_END;
        } else {
            status = urdos_es10_notification_config_next(profile.notifications, profile.notifications_len, &at, &events, &address, &address_len);
        }
        if (status != URDOS_DER_IN_ITEM) {
            if (status != URDOS_DER_IN_END) {
                return URDOS_NOTIFY_STORAGE;
            }
            if (last != NULL) {
                /*
                 * SGP.22 v3.1 clause 5.7.27: "the eUICC SHALL create the Delete Notification matching with
                 * notificationAddress as the last Notification", whether or not the metadata names that address.
                 */
                urdos_notify_result result = one(platform, &about, event, curve, last, last_len, blind, blind_context);

                if (result != URDOS_NOTIFY_OK) {
                    return result;
                }
                (*made_count)++;
            }
            return URDOS_NOTIFY_OK;
        }
        /* The entry of the address that comes last is made last, once (clause 5.7.27). */
        if (last != NULL && address_len == last_len && address != NULL && memcmp(address, last, last_len) == 0) {
            continue;
        }
        /* "Each of the notificationInstall(0), ... MAY appear several times ... it specifies several recipient addresses" (clause 5.5.3). */
        if ((events & URDOS_ES10_BIT(event)) != 0u) {
            urdos_notify_result result = one(platform, &about, event, curve, address, address_len, blind, blind_context);

            if (result != URDOS_NOTIFY_OK) {
                return result;
            }
            (*made_count)++;
        }
    }
}

/* ---- the three functions ---- */

/* The octets of the NotificationMetadata a record's body begins with (an Other Notification's or a result's). */
static bool metadata_length(const urdos_platform *p, const record *r, uint32_t *len)
{
    uint8_t first[5];
    urdos_der_tag tag = 0u;
    uint32_t length = 0u;
    size_t head;
    size_t n = (r->len < sizeof(first)) ? r->len : sizeof(first);

    if (!urdos_platform_file_read(p, URDOS_PLATFORM_FILE_NOTIFICATIONS, r->at + URDOS_NOTIFY_RECORD_HEAD, first, n)) {
        return false;
    }
    head = urdos_der_in_head(first, n, &tag, &length);
    if (head == 0u || length > URDOS_NOTIFY_METADATA_MAX || head + length > r->len) {
        return false;
    }
    *len = (uint32_t)head + length;
    return *len <= URDOS_NOTIFY_METADATA_MAX && (r->kind != URDOS_NOTIFY_OTHER || *len + URDOS_NOTIFY_SIGNATURE_LEN == r->len);
}

static bool body_of(const urdos_platform *p, const record *r, uint32_t offset, uint8_t *out, uint32_t len)
{
    return urdos_platform_file_read(p, URDOS_PLATFORM_FILE_NOTIFICATIONS, r->at + URDOS_NOTIFY_RECORD_HEAD + offset, out, len);
}

/* The octets of a length's field in DER for `len` (ITU-T X.690 (02/2021) clauses 8.1.3.4 and 8.1.3.5: the short form up to 127). */
static uint32_t length_octets(uint32_t len)
{
    return (len < 0x80u) ? 1u : (len < 0x100u) ? 2u : 3u;
}

urdos_sw urdos_notify_list_function(urdos_platform *platform, const uint8_t *request, size_t request_len, urdos_der_out *out)
{
    uint8_t metadata[URDOS_NOTIFY_METADATA_MAX];
    uint32_t lengths[URDOS_NOTIFY_RECORDS_MAX];
    uint16_t chosen[URDOS_NOTIFY_RECORDS_MAX];
    urdos_es10_list_request filter;
    store s;
    size_t room;
    size_t mark;
    size_t used = 0u;
    size_t written = 0u;
    uint16_t count = 0u;
    uint16_t i;
    bool left_out = false;

    if (urdos_es10_list_decode(request, request_len, &filter) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!walk(platform, &s)) {
        urdos_es10_list_error(out, URDOS_ES10_NOTIFICATIONS_UNDEFINED_ERROR);
        return URDOS_SW_OK;
    }
    mark = urdos_der_out_mark(out);
    room = (mark > LIST_END_ROOM) ? mark - LIST_END_ROOM : 0u;
    /*
     * Clause 5.7.9: no filter, every notification; a filter, those whose type it names, and "notificationInstall SHALL
     * include ProfileInstallationResult"; a filter naming nothing, "an empty list or undefinedError(127)": the empty list.
     */
    for (i = 0u; i < s.count && !left_out; i++) {
        const record *r = &s.entries[i];

        if (r->kind == URDOS_NOTIFY_PACKAGE_RESULT || r->kind == URDOS_NOTIFY_RPM_RESULT ||
            (filter.filtered && (filter.events & URDOS_ES10_BIT(r->event)) == 0u)) {
            continue;
        }
        if (!metadata_length(platform, r, &lengths[count])) {
            urdos_es10_list_error(out, URDOS_ES10_NOTIFICATIONS_UNDEFINED_ERROR);
            return URDOS_SW_OK;
        }
        if (lengths[count] > room - used) {
            /*
             * SGP.22 v2.7 clause 5.7.9 lists every notification the filter names: a list longer than the output holds is refused
             * whole, never cut, and the ISD-R hands it out in pieces it makes again, as RetrieveNotificationsList's
             * (core/src/isdr.c, made_again; a counted pass has room for any).
             */
            left_out = true;
            urdos_der_out_refuse(out);
            return URDOS_SW_OK;
        }
        used += lengths[count];
        chosen[count++] = i;
    }
    /* The entries come out in the reverse of the calls (urdos/es10_profile.h): the highest number first, so the list is the lowest first. */
    for (i = count; i > 0u; i--) {
        const record *r = &s.entries[chosen[i - 1u]];

        if (!body_of(platform, r, 0u, metadata, lengths[i - 1u])) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        urdos_es10_list_add(out, metadata, lengths[i - 1u]);
    }
    urdos_es10_list_end(out, mark);
    /* Whether the output holds (a counted or windowed pass has no data to hand out, core/src/isdr.c). */
    (void)written;
    return out->ok ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

/* CERT.EUICC.ECDSA and CERT.EUM.ECDSA of a curve into `scratch`, one after the other (clause 5.7.10, the two of OtherSignedNotification). */
static bool certificates(const urdos_platform *p, uint8_t curve, uint8_t *scratch, size_t cap, size_t *euicc_len, size_t *eum_len)
{
    urdos_platform_item euicc = (curve == (uint8_t)URDOS_RSP_CURVE_P256) ? URDOS_PLATFORM_CERT_EUICC_NIST : URDOS_PLATFORM_CERT_EUICC_BRP;
    urdos_platform_item eum = (curve == (uint8_t)URDOS_RSP_CURVE_P256) ? URDOS_PLATFORM_CERT_EUM_NIST : URDOS_PLATFORM_CERT_EUM_BRP;

    if (curve != (uint8_t)URDOS_RSP_CURVE_P256 && curve != (uint8_t)URDOS_RSP_CURVE_BRAINPOOL_P256R1) {
        return false;
    }
    return urdos_platform_get(p, euicc, scratch, cap, euicc_len) && *euicc_len > 0u &&
           urdos_platform_get(p, eum, &scratch[*euicc_len], cap - *euicc_len, eum_len) && *eum_len > 0u;
}

/* Which records a RetrieveNotificationsList names (clause 5.7.10, SGP.32 v1.3 clause 5.9.11), and in which of the two lists. */
static bool retrieved(const urdos_es10_retrieve_request *q, const record *r, bool package_list)
{
    if (package_list) {
        return r->kind == URDOS_NOTIFY_PACKAGE_RESULT &&
               (q->by == URDOS_ES10_RETRIEVE_PACKAGE_RESULTS || (q->by == URDOS_ES10_RETRIEVE_SEQ && q->seq_held && q->seq == r->seq));
    }
    if (r->kind == URDOS_NOTIFY_PACKAGE_RESULT || r->kind == URDOS_NOTIFY_RPM_RESULT) {
        return false;
    }
    switch (q->by) {
    case URDOS_ES10_RETRIEVE_ALL:
        return true;
    case URDOS_ES10_RETRIEVE_SEQ:
        return q->seq_held && q->seq == r->seq;
    case URDOS_ES10_RETRIEVE_EVENTS:
        /* "The type notificationInstall SHALL include ProfileInstallationResult": a result's record has the install event. */
        return (q->events & URDOS_ES10_BIT(r->event)) != 0u;
    default:
        return false;
    }
}

urdos_sw urdos_notify_retrieve_function(urdos_platform *platform, const uint8_t *request, size_t request_len, uint8_t *scratch, size_t cap,
                                        urdos_der_out *out)
{
    uint8_t body[URDOS_NOTIFY_METADATA_MAX + URDOS_NOTIFY_SIGNATURE_LEN];
    uint32_t metadata_lens[URDOS_NOTIFY_RECORDS_MAX];
    uint16_t chosen[URDOS_NOTIFY_RECORDS_MAX];
    size_t euicc_lens[3] = { 0u, 0u, 0u };
    size_t eum_lens[3] = { 0u, 0u, 0u };
    urdos_es10_retrieve_request q;
    store s;
    size_t room;
    size_t mark;
    size_t used = 0u;
    size_t written = 0u;
    size_t euicc_len = 0u;
    size_t eum_len = 0u;
    uint8_t loaded = 0u;
    uint16_t count = 0u;
    uint16_t i;
    bool package_list;
    bool left_out = false;

    if (urdos_es10_retrieve_decode(request, request_len, &q) != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* From here the request's octets are not read: `q` holds what it says, and `scratch` may be its buffer. */
    if (!walk(platform, &s)) {
        urdos_es10_retrieve_error(out, URDOS_ES10_NOTIFICATIONS_UNDEFINED_ERROR);
        return URDOS_SW_OK;
    }
    /* A sequence number of an eUICC Package Result is answered in the list of those (SGP.32 v1.3 clause 5.9.11). */
    package_list = q.by == URDOS_ES10_RETRIEVE_PACKAGE_RESULTS;
    for (i = 0u; i < s.count && q.by == URDOS_ES10_RETRIEVE_SEQ; i++) {
        package_list = package_list || retrieved(&q, &s.entries[i], true);
    }
    mark = urdos_der_out_mark(out);
    room = (mark > LIST_END_ROOM) ? mark - LIST_END_ROOM : 0u;
    for (i = 0u; i < s.count && !left_out; i++) {
        const record *r = &s.entries[i];
        size_t size;

        if (!retrieved(&q, r, package_list)) {
            continue;
        }
        if (r->kind == URDOS_NOTIFY_PACKAGE_RESULT) {
            metadata_lens[count] = 0u;
            size = r->len;
        } else if (!metadata_length(platform, r, &metadata_lens[count])) {
            urdos_es10_retrieve_error(out, URDOS_ES10_NOTIFICATIONS_UNDEFINED_ERROR);
            return URDOS_SW_OK;
        } else if (r->kind == URDOS_NOTIFY_INSTALLATION_RESULT) {
            size = r->len - metadata_lens[count];
        } else {
            size_t content;

            if (r->curve > 2u) {
                return URDOS_SW_TECHNICAL_PROBLEM;
            }
            if (euicc_lens[r->curve] == 0u && !certificates(platform, r->curve, scratch, cap, &euicc_lens[r->curve], &eum_lens[r->curve])) {
                /* An eUICC without its certificates was not made whole. */
                return URDOS_SW_TECHNICAL_PROBLEM;
            }
            content = metadata_lens[count] + SIGNATURE_TLV + euicc_lens[r->curve] + eum_lens[r->curve];
            size = 1u + length_octets((uint32_t)content) + content;
        }
        if (size > room - used) {
            /*
             * The list whole is longer than the output can hold: the output is refused, never a part of the list, and the
             * ISD-R hands the whole list out in pieces it makes again (core/src/isdr.c, a counted pass has room for any).
             */
            left_out = true;
            urdos_der_out_refuse(out);
            return URDOS_SW_OK;
        }
        used += size;
        chosen[count++] = i;
    }
    for (i = count; i > 0u; i--) {
        const record *r = &s.entries[chosen[i - 1u]];
        uint32_t metadata_len = metadata_lens[i - 1u];

        if (r->kind == URDOS_NOTIFY_OTHER) {
            if (loaded != r->curve) {
                if (!certificates(platform, r->curve, scratch, cap, &euicc_len, &eum_len)) {
                    return URDOS_SW_TECHNICAL_PROBLEM;
                }
                loaded = r->curve;
            }
            if (!body_of(platform, r, 0u, body, r->len)) {
                return URDOS_SW_TECHNICAL_PROBLEM;
            }
            urdos_es10_retrieve_add_signed(out, body, metadata_len, &body[metadata_len], URDOS_NOTIFY_SIGNATURE_LEN, scratch, euicc_len,
                                           &scratch[euicc_len], eum_len);
        } else {
            /* A result is read into the scratch whole; the certificates there are read again for the next Other Notification. */
            uint32_t len = r->len - metadata_len;

            loaded = 0u;
            if (len > cap || !body_of(platform, r, metadata_len, scratch, len)) {
                return URDOS_SW_TECHNICAL_PROBLEM;
            }
            if (package_list) {
                urdos_es10_retrieve_add_package_result(out, scratch, len);
            } else {
                urdos_es10_retrieve_add(out, scratch, len);
            }
        }
    }
    if (package_list) {
        urdos_es10_retrieve_end_package_results(out, mark);
    } else {
        urdos_es10_retrieve_end(out, mark);
    }
    /* Whether the output holds (a counted or windowed pass has no data to hand out, core/src/isdr.c). */
    (void)written;
    return out->ok ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

urdos_sw urdos_notify_remove_function(urdos_platform *platform, const uint8_t *request, size_t request_len, urdos_der_out *out)
{
    urdos_es10_remove_request q;
    urdos_es10_status status = urdos_es10_remove_decode(request, request_len, &q);
    uint32_t result = URDOS_ES10_REMOVE_OK;
    size_t written = 0u;
    bool removed = false;

    if (status == URDOS_ES10_RESULT) {
        result = q.result;
    } else if (status != URDOS_ES10_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    } else if (urdos_notify_remove(platform, q.seq, &removed) != URDOS_NOTIFY_OK) {
        result = URDOS_ES10_REMOVE_UNDEFINED_ERROR;
    } else if (!removed) {
        /* SGP.22 v2.7 clause 5.7.11 names nothingToDelete(1) for it; SGP.32 v1.3 clause 5.9.12 has the number name a result too. */
        result = URDOS_ES10_REMOVE_NOTHING_TO_DELETE;
    }
    urdos_es10_remove_response(out, result);
    return (urdos_der_out_data(out, &written) != NULL) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

urdos_sw urdos_isdr_list_notification(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    if (card->platform == NULL) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    return urdos_notify_list_function(card->platform, card->isdr.request, request_len, out);
}

urdos_sw urdos_isdr_retrieve_notifications(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    if (card->platform == NULL) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    return urdos_notify_retrieve_function(card->platform, card->isdr.request, request_len, card->isdr.request, URDOS_ISDR_REQUEST_MAX, out);
}

urdos_sw urdos_isdr_remove_notification(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    if (card->platform == NULL) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    return urdos_notify_remove_function(card->platform, card->isdr.request, request_len, out);
}
