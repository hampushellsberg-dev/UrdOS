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
 * UrdOS: the eIM configuration (urdos/eim.h; how it is kept: core/src/eim_config.h). The IPA's AddInitialEim,
 * GetEimConfigurationData and the eIM part of eUICCMemoryReset (GSMA SGP.32 v1.3 clauses 5.9.4, 5.9.18, 5.9.5), the
 * four eCOs a package carries (clauses 5.13.7 to 5.13.10, procedures of clause 3.5.1), and what a package reads of
 * the eIM that signed it.
 *
 * Every request is read and every response written by the codec (urdos/eim_codec.h); what it checks of an entry is
 * not checked again here, and what it leaves to the card is: the room, the card's CI keys, the eIMs already there,
 * the bounds of clause 4.3 and of the stored members. Every write is inside the caller's transaction. A function that
 * answers with a code of the text writes nothing before every check of it has passed, because the command's
 * transaction is committed whatever the answer (core/src/card.c).
 */
#include <stdint.h>
#include <string.h>

#include "eim_config.h"
#include "internal.h"
#include "urdos/eim.h"
#include "urdos/eim_codec.h"
#include "urdos/isdr.h"
#include "urdos/platform.h"

_Static_assert(URDOS_EIM_DIRECTORY == 37u, "the directory is as long as the item EIM_CONFIG's most (urdos/platform.h)");
_Static_assert(URDOS_EIM_CONFIGS_MAX <= 16u, "a slot's two files, '7400' + slot and '7410' + slot, do not meet");
_Static_assert(URDOS_EIM_STORED_MAX + URDOS_EIM_ANSWER_HEADS == URDOS_ISDR_RESPONSE_MAX, "the largest entry is answered whole");
_Static_assert(URDOS_EIM_STORED_ID_MAX <= URDOS_EIM_ID_OCTETS, "the card's eimId bound is inside the module's");
_Static_assert(URDOS_EIM_STORED_MAX <= 0xFFFFu - URDOS_EIM_BODY_HEAD, "an entry's file is within what the platform keeps");

/* The six strings of an entry, in the order they are stored. */
enum { PART_ID = 0, PART_FQDN, PART_KEY, PART_TLS, PART_CI, PART_PROPRIETARY, PARTS };

static const uint16_t PART_MAX[PARTS] = { URDOS_EIM_STORED_ID_MAX,  URDOS_EIM_STORED_FQDN_MAX, URDOS_EIM_STORED_KEY_MAX,
                                          URDOS_EIM_STORED_KEY_MAX, URDOS_EIM_STORED_CI_MAX,   URDOS_EIM_STORED_PROPRIETARY_MAX };

#define NO_SLOT 0xFFu
/* The card's euiccCiPKIdListForSigning: the records of item CI_KEYS, four at most (its most is 4 records). */
#define CI_MAX 4u
/* The piece a stored string is moved or compared in. */
#define CHUNK 64u

/*
 * What a write did. "Full" is no failure of the storage: the platform made nothing for it and the transaction is as
 * it was (urdos_platform_file_resize, urdos_platform_put), so the function answers for the room with what it wrote
 * before undone. Any other refusal ends the transaction (URDOS_EIM_STEP_FAILED, or AddInitialEim's abort).
 */
typedef enum { WROTE = 0, WROTE_FULL, WROTE_NOT } wrote;

static wrote wrote_of(urdos_platform_error error)
{
    return (error == URDOS_PLATFORM_OK) ? WROTE : (error == URDOS_PLATFORM_ERR_FULL) ? WROTE_FULL : WROTE_NOT;
}

/* ---- the directory (item EIM_CONFIG) ---- */

typedef struct {
    uint8_t state; /* URDOS_EIM_SLOT_* */
    uint32_t counter;
    uint32_t token;
} slot_entry;

typedef struct {
    slot_entry slots[URDOS_EIM_CONFIGS_MAX];
} directory;

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void put32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

/* The directory as stored; one that is not there has every slot free. False: what is there is not this layout. */
static bool directory_load(const urdos_platform *platform, directory *d)
{
    uint8_t raw[URDOS_EIM_DIRECTORY];
    size_t len = 0u;
    unsigned i;

    memset(d, 0, sizeof(*d));
    /* The item is never longer than its most (urdos_platform_put), so a refusal here is an item that is not there. */
    if (!urdos_platform_get(platform, URDOS_PLATFORM_EIM_CONFIG, raw, sizeof(raw), &len)) {
        return true;
    }
    if (len != sizeof(raw) || raw[0] != URDOS_EIM_DIRECTORY_VERSION) {
        return false;
    }
    for (i = 0u; i < URDOS_EIM_CONFIGS_MAX; i++) {
        const uint8_t *at = &raw[1u + i * URDOS_EIM_SLOT_OCTETS];

        if ((at[0] & (uint8_t)~(URDOS_EIM_SLOT_USED | URDOS_EIM_SLOT_TOKEN | URDOS_EIM_SLOT_OTHER)) != 0u ||
            (at[0] != 0u && (at[0] & URDOS_EIM_SLOT_USED) == 0u)) {
            return false;
        }
        d->slots[i].state = at[0];
        d->slots[i].counter = get32(&at[1]);
        d->slots[i].token = get32(&at[5]);
    }
    return true;
}

static bool used(const directory *d, unsigned slot)
{
    return (d->slots[slot].state & URDOS_EIM_SLOT_USED) != 0u;
}

static unsigned used_count(const directory *d)
{
    unsigned count = 0u;
    unsigned i;

    for (i = 0u; i < URDOS_EIM_CONFIGS_MAX; i++) {
        count += used(d, i) ? 1u : 0u;
    }
    return count;
}

/*
 * Written whole; with no slot in use the item goes, so a card without an eIM holds nothing of one. Only its making, with
 * the first eIM, can find the platform full: every later write keeps its length.
 */
static wrote directory_put(urdos_platform *platform, const directory *d)
{
    uint8_t raw[URDOS_EIM_DIRECTORY];
    unsigned i;

    if (used_count(d) == 0u) {
        return wrote_of(urdos_platform_put(platform, URDOS_PLATFORM_EIM_CONFIG, NULL, 0u));
    }
    raw[0] = URDOS_EIM_DIRECTORY_VERSION;
    for (i = 0u; i < URDOS_EIM_CONFIGS_MAX; i++) {
        uint8_t *at = &raw[1u + i * URDOS_EIM_SLOT_OCTETS];

        at[0] = d->slots[i].state;
        put32(&at[1], used(d, i) ? d->slots[i].counter : 0u);
        put32(&at[5], used(d, i) ? d->slots[i].token : 0u);
    }
    return wrote_of(urdos_platform_put(platform, URDOS_PLATFORM_EIM_CONFIG, raw, sizeof(raw)));
}

static bool directory_store(urdos_platform *platform, const directory *d)
{
    return directory_put(platform, d) == WROTE;
}

/* The association token counter (item EIM_TOKEN): 0 when it is not there. False: what is there is not four octets. */
static bool token_load(const urdos_platform *platform, uint32_t *counter)
{
    uint8_t raw[4];
    size_t len = 0u;

    *counter = 0u;
    if (!urdos_platform_get(platform, URDOS_PLATFORM_EIM_TOKEN, raw, sizeof(raw), &len)) {
        return true;
    }
    if (len != sizeof(raw)) {
        return false;
    }
    *counter = get32(raw);
    return true;
}

/* The first token makes the item, which the platform may have no room for: WROTE_FULL. */
static wrote token_store(urdos_platform *platform, uint32_t counter)
{
    uint8_t raw[4];

    put32(raw, counter);
    return wrote_of(urdos_platform_put(platform, URDOS_PLATFORM_EIM_TOKEN, raw, sizeof(raw)));
}

/* ---- an entry's octets (file '7400' + slot or '7410' + slot) ---- */

/* What the head of a stored entry says. */
typedef struct {
    uint16_t fid;
    uint8_t id_type;
    uint8_t protocols;
    uint8_t flags; /* URDOS_EIM_BODY_* */
    uint8_t key_kind;
    uint8_t tls_kind;
    uint16_t lengths[PARTS];
    uint32_t offsets[PARTS];
    size_t total; /* of the strings */
} body_head;

static uint16_t body_fid(const directory *d, unsigned slot)
{
    return ((d->slots[slot].state & URDOS_EIM_SLOT_OTHER) != 0u) ? URDOS_PLATFORM_FILE_EIM_OTHER(slot) : URDOS_PLATFORM_FILE_EIM(slot);
}

static bool kind_known(uint8_t kind)
{
    return kind == (uint8_t)URDOS_EIM_KEY_ABSENT || kind == (uint8_t)URDOS_EIM_KEY_PUBLIC || kind == (uint8_t)URDOS_EIM_KEY_CERTIFICATE;
}

bool urdos_eim_config_alternative(const urdos_eim_octets *content, uint8_t kind, urdos_eim_octets *whole)
{
    urdos_der_tag tag = URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (kind == (uint8_t)URDOS_EIM_KEY_PUBLIC) ? 0u : 1u);
    size_t head;

    whole->data = NULL;
    whole->length = 0u;
    if (content->data == NULL || !kind_known(kind) || kind == (uint8_t)URDOS_EIM_KEY_ABSENT) {
        return false;
    }
    /*
     * The tag and one to three octets of length (a value under 65536 octets). The shortest is tried first, so nothing
     * is read before the real head: each longer one begins inside it until it is found.
     */
    for (head = 2u; head <= 4u; head++) {
        urdos_der_item item;

        if (urdos_der_in_single(content->data - head, head + content->length, &item) == URDOS_DER_FITS && item.tag == tag &&
            item.value == content->data && item.length == content->length) {
            whole->data = content->data - head;
            whole->length = head + content->length;
            return true;
        }
    }
    return false;
}

/* The id types the module names (clause 2.11.1.1.1, EimIdType); the codec writes no other. */
static bool id_type_known(uint8_t type)
{
    return urdos_eim_code_known(URDOS_EIM_SET_ID_TYPE, type);
}

/* The head of a used slot's entry, every length within its bound and the file as long as they say. */
static bool head_load(const urdos_platform *platform, const directory *d, unsigned slot, body_head *h)
{
    uint8_t raw[URDOS_EIM_BODY_HEAD];
    uint32_t size = 0u;
    uint32_t at = URDOS_EIM_BODY_HEAD;
    unsigned i;

    memset(h, 0, sizeof(*h));
    h->fid = body_fid(d, slot);
    if (!urdos_platform_file_size(platform, h->fid, &size) || !urdos_platform_file_read(platform, h->fid, 0u, raw, sizeof(raw)) ||
        raw[0] != URDOS_EIM_BODY_VERSION) {
        return false;
    }
    h->id_type = raw[1];
    h->protocols = raw[2];
    h->flags = raw[3];
    h->key_kind = raw[4];
    h->tls_kind = raw[5];
    for (i = 0u; i < PARTS; i++) {
        h->lengths[i] = (uint16_t)(((uint16_t)raw[6u + 2u * i] << 8) | raw[7u + 2u * i]);
        h->offsets[i] = at;
        if (h->lengths[i] > PART_MAX[i]) {
            return false;
        }
        at += h->lengths[i];
    }
    h->total = at - URDOS_EIM_BODY_HEAD;
    return at == size && h->total <= URDOS_EIM_STORED_MAX && h->lengths[PART_ID] > 0u && h->lengths[PART_CI] > 0u &&
           id_type_known(h->id_type) && (h->protocols & (uint8_t)~URDOS_EIM_PROTOCOL_ALL) == 0u &&
           (h->flags & (uint8_t)~(URDOS_EIM_BODY_FQDN | URDOS_EIM_BODY_INDIRECT | URDOS_EIM_BODY_PROPRIETARY)) == 0u && kind_known(h->key_kind) &&
           kind_known(h->tls_kind) && h->key_kind != (uint8_t)URDOS_EIM_KEY_ABSENT;
}

/* Whether a stored string is these octets. */
static bool same_octets(const urdos_platform *platform, uint16_t fid, uint32_t offset, const uint8_t *data, size_t len)
{
    uint8_t chunk[CHUNK];
    size_t done = 0u;

    while (done < len) {
        size_t n = (len - done > CHUNK) ? CHUNK : len - done;

        if (!urdos_platform_file_read(platform, fid, offset + (uint32_t)done, chunk, n) || memcmp(chunk, &data[done], n) != 0) {
            return false;
        }
        done += n;
    }
    return true;
}

/* A string to be written: octets in RAM, or (data NULL) a range of the file the entry lies in now. */
typedef struct {
    const uint8_t *data;
    uint16_t fid;
    uint32_t offset;
    size_t length;
} part;

typedef struct {
    uint8_t id_type;
    uint8_t protocols;
    uint8_t flags;
    uint8_t key_kind;
    uint8_t tls_kind;
    part parts[PARTS];
} body_out;

static size_t body_total(const body_out *b)
{
    size_t total = 0u;
    unsigned i;

    for (i = 0u; i < PARTS; i++) {
        total += b->parts[i].length;
    }
    return total;
}

/* Whether every string is within its bound and all of them within URDOS_EIM_STORED_MAX (the eimId's is a commandError). */
static bool body_fits(const body_out *b)
{
    unsigned i;

    for (i = PART_FQDN; i < PARTS; i++) {
        if (b->parts[i].length > PART_MAX[i]) {
            return false;
        }
    }
    return body_total(b) <= URDOS_EIM_STORED_MAX;
}

/*
 * The entry made as a file of its own, its head first and then each string, from RAM or from the entry it replaces.
 * WROTE_FULL: the platform had no room or no node for the file, and nothing was made.
 */
static wrote body_write(urdos_platform *platform, uint16_t fid, const body_out *b)
{
    wrote made;
    uint8_t head[URDOS_EIM_BODY_HEAD];
    uint32_t at = URDOS_EIM_BODY_HEAD;
    unsigned i;

    head[0] = URDOS_EIM_BODY_VERSION;
    head[1] = b->id_type;
    head[2] = b->protocols;
    head[3] = b->flags;
    head[4] = b->key_kind;
    head[5] = b->tls_kind;
    for (i = 0u; i < PARTS; i++) {
        head[6u + 2u * i] = (uint8_t)(b->parts[i].length >> 8);
        head[7u + 2u * i] = (uint8_t)b->parts[i].length;
    }
    made = wrote_of(urdos_platform_file_resize(platform, fid, (uint32_t)(URDOS_EIM_BODY_HEAD + body_total(b))));
    if (made != WROTE) {
        return made;
    }
    if (urdos_platform_file_write(platform, fid, 0u, head, sizeof(head)) != URDOS_PLATFORM_OK) {
        return WROTE_NOT;
    }
    for (i = 0u; i < PARTS; i++) {
        const part *p = &b->parts[i];
        size_t done = 0u;

        if (p->data != NULL) {
            if (urdos_platform_file_write(platform, fid, at, p->data, p->length) != URDOS_PLATFORM_OK) {
                return WROTE_NOT;
            }
        } else {
            while (done < p->length) {
                uint8_t chunk[CHUNK];
                size_t n = (p->length - done > CHUNK) ? CHUNK : p->length - done;

                if (!urdos_platform_file_read(platform, p->fid, p->offset + (uint32_t)done, chunk, n) ||
                    urdos_platform_file_write(platform, fid, at + (uint32_t)done, chunk, n) != URDOS_PLATFORM_OK) {
                    return WROTE_NOT;
                }
                done += n;
            }
        }
        at += (uint32_t)p->length;
    }
    return WROTE;
}

/* Both of a slot's files gone (the file system wipes what it frees). */
static bool body_drop(urdos_platform *platform, unsigned slot)
{
    return urdos_platform_file_resize(platform, URDOS_PLATFORM_FILE_EIM(slot), 0u) == URDOS_PLATFORM_OK &&
           urdos_platform_file_resize(platform, URDOS_PLATFORM_FILE_EIM_OTHER(slot), 0u) == URDOS_PLATFORM_OK;
}

/* The slot whose eimId is these octets, or NO_SLOT. */
static unsigned slot_of(const urdos_platform *platform, const directory *d, const uint8_t *id, size_t len)
{
    unsigned i;

    if (id == NULL || len == 0u || len > URDOS_EIM_STORED_ID_MAX) {
        return NO_SLOT;
    }
    for (i = 0u; i < URDOS_EIM_CONFIGS_MAX; i++) {
        body_head h;

        if (used(d, i) && head_load(platform, d, i, &h) && h.lengths[PART_ID] == len && same_octets(platform, h.fid, h.offsets[PART_ID], id, len)) {
            return i;
        }
    }
    return NO_SLOT;
}

/* ---- the card's CI keys for signing ---- */

/*
 * euiccCiPKIdListForSigning of EUICCInfo2 on this card: the key identifiers of the CI_KEYS records in their order, as
 * core/src/isdr.c lists them (get_euicc_info2). A record is the curve, the identifier's length and 20 octets of it
 * (urdos/platform.h, URDOS_PLATFORM_CI_RECORD).
 */
typedef struct {
    uint8_t records[CI_MAX * URDOS_PLATFORM_CI_RECORD];
    size_t count;
} ci_list;

static void ci_load(const urdos_platform *platform, ci_list *list)
{
    size_t len = 0u;

    list->count = 0u;
    if (urdos_platform_get(platform, URDOS_PLATFORM_CI_KEYS, list->records, sizeof(list->records), &len) && len % URDOS_PLATFORM_CI_RECORD == 0u) {
        list->count = len / URDOS_PLATFORM_CI_RECORD;
    }
}

static urdos_eim_octets ci_id(const ci_list *list, size_t i)
{
    urdos_eim_octets id;
    const uint8_t *record = &list->records[i * URDOS_PLATFORM_CI_RECORD];

    id.data = &record[2];
    id.length = (record[1] <= URDOS_EIM_STORED_CI_MAX) ? record[1] : URDOS_EIM_STORED_CI_MAX;
    return id;
}

/* "a valid entry within euiccCiPKIdListForSigning in eUICCInfo2" (clauses 5.9.4, 3.5.1.1 f, 3.5.1.3 e). */
static bool ci_known(const ci_list *list, const urdos_eim_octets *id)
{
    size_t i;

    for (i = 0u; i < list->count; i++) {
        urdos_eim_octets known = ci_id(list, i);

        if (known.length > 0u && known.length == id->length && memcmp(known.data, id->data, id->length) == 0) {
            return true;
        }
    }
    return false;
}

/* ---- an entry from a request ---- */

/* A key member to be stored: the whole alternative its content came in. */
static bool key_part(const urdos_eim_octets *content, uint8_t kind, part *p)
{
    urdos_eim_octets whole;

    if (!urdos_eim_config_alternative(content, kind, &whole)) {
        return false;
    }
    p->data = whole.data;
    p->length = whole.length;
    return true;
}

/*
 * The entry as it is stored, with the values the eUICC assigns for what the request left out: eimIdTypeProprietary,
 * eimSupportedProtocol with eimProprietary alone, the first entry of euiccCiPKIdListForSigning (clauses 2.11.1.1.2 and
 * 5.9.4). False: the card has no CI key to assign.
 */
static bool body_from(const urdos_eim_config *c, const ci_list *list, body_out *b)
{
    memset(b, 0, sizeof(*b));
    b->id_type = c->has_id_type ? c->id_type : (uint8_t)URDOS_EIM_ID_TYPE_PROPRIETARY;
    b->protocols = c->has_protocols ? c->protocols : (uint8_t)URDOS_EIM_PROTOCOL_PROPRIETARY;
    b->key_kind = c->key_kind;
    b->tls_kind = c->tls_kind;
    b->parts[PART_ID].data = c->eim_id.data;
    b->parts[PART_ID].length = c->eim_id.length;
    if (c->eim_fqdn.data != NULL) {
        b->flags |= URDOS_EIM_BODY_FQDN;
        b->parts[PART_FQDN].data = c->eim_fqdn.data;
        b->parts[PART_FQDN].length = c->eim_fqdn.length;
    }
    if (c->key_kind != (uint8_t)URDOS_EIM_KEY_ABSENT && !key_part(&c->key, c->key_kind, &b->parts[PART_KEY])) {
        return false;
    }
    if (c->tls_kind != (uint8_t)URDOS_EIM_KEY_ABSENT && !key_part(&c->tls, c->tls_kind, &b->parts[PART_TLS])) {
        return false;
    }
    if (c->indirect_download) {
        b->flags |= URDOS_EIM_BODY_INDIRECT;
    }
    if (c->proprietary.data != NULL) {
        b->flags |= URDOS_EIM_BODY_PROPRIETARY;
        b->parts[PART_PROPRIETARY].data = c->proprietary.data;
        b->parts[PART_PROPRIETARY].length = c->proprietary.length;
    }
    if (c->ci_pkid.data != NULL) {
        b->parts[PART_CI].data = c->ci_pkid.data;
        b->parts[PART_CI].length = c->ci_pkid.length;
    } else {
        urdos_eim_octets first;

        if (list->count == 0u) {
            return false;
        }
        first = ci_id(list, 0u);
        b->parts[PART_CI].data = first.data;
        b->parts[PART_CI].length = first.length;
    }
    return b->parts[PART_CI].length > 0u;
}

/* What the card refuses of an entry to be added beyond the codec's checks. */
typedef struct {
    bool memory;  /* a member beyond what the card stores, or no CI key to assign */
    bool command; /* the eimId beyond 128 octets, no counterValue, no eimPublicKeyData, an eimIdType the module does not name */
    bool ci;      /* an euiccCiPKId that is not one of the card's */
} entry_faults;

static void entry_check(const urdos_eim_config *c, const ci_list *list, body_out *b, entry_faults *f)
{
    memset(f, 0, sizeof(*f));
    f->memory = !body_from(c, list, b) || !body_fits(b);
    f->command = c->eim_id.data == NULL || c->eim_id.length > URDOS_EIM_STORED_ID_MAX || c->counter_state == URDOS_EIM_INTEGER_ABSENT ||
                 c->key_kind == (uint8_t)URDOS_EIM_KEY_ABSENT || (c->has_id_type && !id_type_known(c->id_type));
    f->ci = c->ci_pkid.data != NULL && !ci_known(list, &c->ci_pkid);
}

/* The nodes the platform's file system can still give: those never used, and those a deletion freed (urdos_fs_slot_free). */
static unsigned nodes_free(const urdos_platform *platform)
{
    unsigned count = (unsigned)(platform->fs.node_capacity - platform->fs.node_count);
    urdos_node node;

    for (node = 1u; node < platform->fs.node_count; node++) {
        count += urdos_fs_slot_free(&platform->fs, node) ? 1u : 0u;
    }
    return count;
}

/*
 * Whether the platform can promise these octets in `files` new files, a node for each (urdos_platform_fits). A first
 * answer only: the margin the platform keeps is one command's, so a write may still find it full (WROTE_FULL), and is
 * answered for the room then.
 */
static bool room_for(urdos_platform *platform, uint32_t octets, unsigned files)
{
    return files <= nodes_free(platform) && urdos_platform_fits(platform, &platform->slice, octets);
}

/* ---- what the package reads (urdos/eim.h) ---- */

bool urdos_eim_config_find(const urdos_platform *platform, const uint8_t *eim_id, size_t len, uint8_t *index)
{
    directory d;
    unsigned slot;

    if (!directory_load(platform, &d)) {
        return false;
    }
    slot = slot_of(platform, &d, eim_id, len);
    if (slot == NO_SLOT) {
        return false;
    }
    *index = (uint8_t)slot;
    return true;
}

/*
 * A stored key member, the whole alternative, handed out as the codec hands it out: its content, the tag and length
 * right before it in the caller's buffer (urdos_eim_config_alternative reaches them).
 */
static bool stored_key(const uint8_t *whole, size_t len, uint8_t kind, urdos_eim_octets *content)
{
    urdos_der_item item;

    if (urdos_der_in_single(whole, len, &item) != URDOS_DER_FITS ||
        item.tag != URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (kind == (uint8_t)URDOS_EIM_KEY_PUBLIC) ? 0u : 1u)) {
        return false;
    }
    content->data = item.value;
    content->length = item.length;
    return true;
}

bool urdos_eim_config_read(const urdos_platform *platform, uint8_t index, urdos_eim_stored *stored, uint8_t *buffer, size_t cap)
{
    urdos_eim_config *c = &stored->config;
    directory d;
    body_head h;

    memset(stored, 0, sizeof(*stored));
    if (index >= URDOS_EIM_CONFIGS_MAX || buffer == NULL || !directory_load(platform, &d) || !used(&d, index) || !head_load(platform, &d, index, &h) ||
        h.total > cap || !urdos_platform_file_read(platform, h.fid, URDOS_EIM_BODY_HEAD, buffer, h.total)) {
        return false;
    }
    stored->index = index;
    c->eim_id.data = &buffer[h.offsets[PART_ID] - URDOS_EIM_BODY_HEAD];
    c->eim_id.length = h.lengths[PART_ID];
    if ((h.flags & URDOS_EIM_BODY_FQDN) != 0u) {
        c->eim_fqdn.data = &buffer[h.offsets[PART_FQDN] - URDOS_EIM_BODY_HEAD];
        c->eim_fqdn.length = h.lengths[PART_FQDN];
    }
    c->has_id_type = true;
    c->id_type = h.id_type;
    c->counter_state = URDOS_EIM_INTEGER_VALUE;
    c->counter = d.slots[index].counter;
    if ((d.slots[index].state & URDOS_EIM_SLOT_TOKEN) != 0u) {
        c->token_state = URDOS_EIM_INTEGER_VALUE;
        c->token = d.slots[index].token;
    }
    c->key_kind = h.key_kind;
    if (!stored_key(&buffer[h.offsets[PART_KEY] - URDOS_EIM_BODY_HEAD], h.lengths[PART_KEY], h.key_kind, &c->key)) {
        memset(stored, 0, sizeof(*stored));
        return false;
    }
    if (h.tls_kind != (uint8_t)URDOS_EIM_KEY_ABSENT) {
        c->tls_kind = h.tls_kind;
        if (!stored_key(&buffer[h.offsets[PART_TLS] - URDOS_EIM_BODY_HEAD], h.lengths[PART_TLS], h.tls_kind, &c->tls)) {
            memset(stored, 0, sizeof(*stored));
            return false;
        }
    }
    c->has_protocols = true;
    c->protocols = h.protocols;
    /*
     * euiccCiPKId as the codec hands an absent member out: no octets (urdos/eim_codec.h). An entry without it is signed
     * for with "the first entry of euiccCiPKIdListForSigning" (clause 2.11.1.1.1; core/src/eim_package.c, signing_curve).
     */
    if (h.lengths[PART_CI] > 0u) {
        c->ci_pkid.data = &buffer[h.offsets[PART_CI] - URDOS_EIM_BODY_HEAD];
        c->ci_pkid.length = h.lengths[PART_CI];
    }
    c->indirect_download = (h.flags & URDOS_EIM_BODY_INDIRECT) != 0u;
    if ((h.flags & URDOS_EIM_BODY_PROPRIETARY) != 0u) {
        c->proprietary.data = &buffer[h.offsets[PART_PROPRIETARY] - URDOS_EIM_BODY_HEAD];
        c->proprietary.length = h.lengths[PART_PROPRIETARY];
    }
    return true;
}

/*
 * "Update the counter value stored in the eUICC for the Associated eIM" (clause 5.9.1), last in the package. A slot
 * that is free is one whose eIM deleted itself in this package (clause 3.5.1.2 step 2): there is no counter left to set,
 * and the slot is not given to another eIM in the same package (eco_add), so nothing else is written for it.
 */
bool urdos_eim_counter_write(urdos_platform *platform, uint8_t index, uint32_t counter)
{
    directory d;

    if (index >= URDOS_EIM_CONFIGS_MAX || !directory_load(platform, &d)) {
        return false;
    }
    if (!used(&d, index)) {
        return true;
    }
    d.slots[index].counter = counter;
    return directory_store(platform, &d);
}

bool urdos_eim_config_any(const urdos_platform *platform)
{
    directory d;

    /* What does not read as a directory is there all the same, and a reset removes it. */
    return !directory_load(platform, &d) || used_count(&d) > 0u;
}

uint32_t urdos_eim_token_counter(const urdos_platform *platform)
{
    uint32_t counter = 0u;

    (void)token_load(platform, &counter);
    return counter;
}

/*
 * resetEimConfigData (clause 5.9.5): every slot's files and the directory removed, whatever they hold. The association
 * token counter stays (clause 2.11.1.1.1). Run again after a cut by the reset's carrying on, it finds less to remove.
 */
bool urdos_eim_config_reset(urdos_platform *platform)
{
    bool ok = true;
    unsigned i;

    for (i = 0u; i < URDOS_EIM_CONFIGS_MAX; i++) {
        ok = body_drop(platform, i) && ok;
    }
    return urdos_platform_put(platform, URDOS_PLATFORM_EIM_CONFIG, NULL, 0u) == URDOS_PLATFORM_OK && ok;
}

/* ---- AddInitialEim (clause 5.9.4) ---- */

/* What the list asks, read through once (initial_check). */
typedef struct {
    size_t count;
    uint32_t tokens; /* entries that ask for an association token */
    uint32_t octets; /* of the files and items to be made */
} initial_plan;

/*
 * The checks of clause 5.9.4 in the order of its bullets (clause 3.5.2.1 step 3 lists them in another), each over the
 * whole list: an eIM there already, a counter beyond the card's (the codec's), the memory, the eimId (the codec's and
 * the 128 octets of clause 4.3) with the members the clause has "present in each entry" (counterValue, a key: no code is
 * named for them, so the code of a malformed entry), the CI key, the token (the codec's). 0 when the list passes.
 */
static uint8_t initial_check(urdos_platform *platform, const urdos_eim_octets *list, const ci_list *cis, initial_plan *plan)
{
    urdos_eim_octets ids[URDOS_EIM_CONFIGS_MAX];
    bool counter = false;
    bool memory = false;
    bool command = false;
    bool ci = false;
    bool token = false;
    size_t at = 0u;
    uint32_t stored = 0u;
    directory d;

    memset(plan, 0, sizeof(*plan));
    /* What is there and does not read is "eIM Configuration Data ... already present" all the same. */
    if (urdos_eim_config_any(platform)) {
        return URDOS_EIM_ADD_INITIAL_ASSOCIATED_EIM_ALREADY_EXISTS;
    }
    if (!directory_load(platform, &d) || !token_load(platform, &stored)) {
        return URDOS_EIM_ADD_INITIAL_UNDEFINED_ERROR;
    }
    for (;;) {
        urdos_eim_config c;
        entry_faults f;
        body_out b;
        uint8_t code = 0u;
        urdos_eim_status status = urdos_eim_add_initial_next(list, &at, &c, &code);
        size_t i;

        if (status == URDOS_EIM_END) {
            break;
        }
        if (status != URDOS_EIM_FINE && status != URDOS_EIM_REFUSED) {
            /* The decode read the whole list before: what does not read now is the card's fault. */
            return URDOS_EIM_ADD_INITIAL_UNDEFINED_ERROR;
        }
        entry_check(&c, cis, &b, &f);
        counter = counter || code == URDOS_EIM_ADD_INITIAL_COUNTER_VALUE_OUT_OF_RANGE;
        memory = memory || f.memory;
        command = command || f.command || code == URDOS_EIM_ADD_INITIAL_COMMAND_ERROR;
        ci = ci || f.ci;
        token = token || code == URDOS_EIM_ADD_INITIAL_INVALID_ASSOCIATION_TOKEN;
        if (plan->count < URDOS_EIM_CONFIGS_MAX) {
            /* "the uniqueness of eimId" is the IPA's and the eUICC "is not mandated to check" (5.9.4); clause 4.3 has it unique. */
            for (i = 0u; i < plan->count && c.eim_id.data != NULL; i++) {
                command = command || (ids[i].data != NULL && ids[i].length == c.eim_id.length && memcmp(ids[i].data, c.eim_id.data, c.eim_id.length) == 0);
            }
            ids[plan->count] = c.eim_id;
        }
        plan->count++;
        plan->octets += (uint32_t)(URDOS_EIM_BODY_HEAD + body_total(&b));
        plan->tokens += (c.token_state == URDOS_EIM_INTEGER_MINUS_ONE) ? 1u : 0u;
    }
    /* The directory is made with the first eIM, and the token counter with the first token, unless it is there from before. */
    plan->octets += URDOS_EIM_DIRECTORY + ((plan->tokens > 0u && stored == 0u) ? 4u : 0u);
    memory = memory || plan->count > URDOS_EIM_CONFIGS_MAX ||
             (plan->count > 0u && !room_for(platform, plan->octets, (unsigned)plan->count + 1u + ((plan->tokens > 0u && stored == 0u) ? 1u : 0u)));
    if (counter) {
        return URDOS_EIM_ADD_INITIAL_COUNTER_VALUE_OUT_OF_RANGE;
    }
    if (memory) {
        return URDOS_EIM_ADD_INITIAL_INSUFFICIENT_MEMORY;
    }
    if (command) {
        return URDOS_EIM_ADD_INITIAL_COMMAND_ERROR;
    }
    if (ci) {
        return URDOS_EIM_ADD_INITIAL_CI_PK_UNKNOWN;
    }
    if (token) {
        return URDOS_EIM_ADD_INITIAL_INVALID_ASSOCIATION_TOKEN;
    }
    /* A token is the counter's next value; one that would come round to 0 again is no token (the card's tokens are 32 bits). */
    if (plan->tokens > UINT32_MAX - stored) {
        return URDOS_EIM_ADD_INITIAL_UNDEFINED_ERROR;
    }
    return 0u;
}

/* The list stored, entry n in slot n; the tokens given in the list's order. */
static wrote initial_store(urdos_platform *platform, const urdos_eim_octets *list, const ci_list *cis, urdos_eim_added *added)
{
    wrote made;
    directory d;
    uint32_t token = 0u;
    uint32_t first = 0u;
    size_t at = 0u;
    unsigned slot = 0u;

    memset(&d, 0, sizeof(d));
    if (!token_load(platform, &token)) {
        return WROTE_NOT;
    }
    first = token;
    for (;;) {
        urdos_eim_config c;
        body_out b;
        uint8_t code = 0u;
        urdos_eim_status status = urdos_eim_add_initial_next(list, &at, &c, &code);

        if (status == URDOS_EIM_END) {
            break;
        }
        if (status != URDOS_EIM_FINE || slot >= URDOS_EIM_CONFIGS_MAX || !body_from(&c, cis, &b)) {
            return WROTE_NOT;
        }
        made = body_write(platform, URDOS_PLATFORM_FILE_EIM(slot), &b);
        if (made != WROTE) {
            return made;
        }
        d.slots[slot].state = URDOS_EIM_SLOT_USED;
        d.slots[slot].counter = c.counter;
        added[slot].with_token = c.token_state == URDOS_EIM_INTEGER_MINUS_ONE;
        if (added[slot].with_token) {
            token++;
            d.slots[slot].state |= URDOS_EIM_SLOT_TOKEN;
            d.slots[slot].token = token;
            added[slot].token = token;
        }
        slot++;
    }
    made = (token == first) ? WROTE : token_store(platform, token);
    return (made != WROTE || (made = directory_put(platform, &d)) != WROTE || urdos_platform_reset_given_up(platform)) ? made : WROTE_NOT;
}

urdos_sw urdos_eim_add_initial(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    urdos_eim_added added[URDOS_EIM_CONFIGS_MAX];
    urdos_eim_octets list;
    initial_plan plan;
    ci_list cis;
    wrote made = WROTE;
    uint8_t code = 0u;

    if (urdos_eim_decode_add_initial(card->isdr.request, request_len, &list, &code) == URDOS_EIM_BAD) {
        return URDOS_SW_INCORRECT_DATA;
    }
    ci_load(card->platform, &cis);
    memset(added, 0, sizeof(added));
    code = initial_check(card->platform, &list, &cis, &plan);
    if (code == 0u && (made = initial_store(card->platform, &list, &cis, added)) != WROTE) {
        /*
         * "in case of any error during the function execution, the command SHALL stop and SHALL leave the eIM
         * Configuration Data in their original state": what was written is undone with the command's transaction, which
         * is begun again for what the command still does, as eUICCMemoryReset does (core/src/isdr.c).
         */
        urdos_tx_abort(urdos_card_tx(card));
        if (!urdos_tx_begin(urdos_card_tx(card))) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        if (card->profile != NULL && !card->profile->open) {
            (void)urdos_card_mount_current(card);
        }
        /* A platform full after all, past the room asked first, is insufficientMemory; any other refusal undefinedError. */
        code = (made == WROTE_FULL) ? URDOS_EIM_ADD_INITIAL_INSUFFICIENT_MEMORY : URDOS_EIM_ADD_INITIAL_UNDEFINED_ERROR;
    }
    if (code != 0u) {
        urdos_eim_encode_add_initial_error(out, code);
    } else {
        urdos_eim_encode_add_initial_ok(out, added, plan.count);
    }
    return URDOS_SW_OK;
}

/*
 * The initial eIM configuration made with the image, by the checks and the writes of
 * AddInitialEim itself (clause 5.9.4), inside the caller's transaction. 0: made; else the code
 * AddInitialEim answers (URDOS_EIM_ADD_INITIAL_*), or 0xFF for a request that does not read.
 */
uint8_t urdos_eim_add_initial_made(urdos_platform *platform, const uint8_t *request, size_t len)
{
    urdos_eim_added added[URDOS_EIM_CONFIGS_MAX];
    urdos_eim_octets list;
    initial_plan plan;
    ci_list cis;
    wrote made;
    uint8_t code = 0u;

    if (platform == NULL || urdos_eim_decode_add_initial(request, len, &list, &code) == URDOS_EIM_BAD) {
        return 0xFFu;
    }
    ci_load(platform, &cis);
    memset(added, 0, sizeof(added));
    code = initial_check(platform, &list, &cis, &plan);
    if (code != 0u) {
        return code;
    }
    made = initial_store(platform, &list, &cis, added);
    if (made == WROTE) {
        return 0u;
    }
    return (made == WROTE_FULL) ? (uint8_t)URDOS_EIM_ADD_INITIAL_INSUFFICIENT_MEMORY : (uint8_t)URDOS_EIM_ADD_INITIAL_UNDEFINED_ERROR;
}

/* ---- GetEimConfigurationData (clause 5.9.18) ---- */

/*
 * One entry into the response: eimId, eimFqdn when there is one, eimIdType, the token when one is configured,
 * eimPublicKeyData (which the clause allows), trustedPublicKeyDataTls when there is one, eimSupportedProtocol,
 * euiccCiPKId and the rest as stored; never counterValue ("The eUICC SHALL NOT provide counterValue").
 */
static bool answer_one(urdos_card *card, unsigned slot, urdos_der_out *out)
{
    urdos_eim_stored stored;

    if (!urdos_eim_config_read(card->platform, (uint8_t)slot, &stored, card->isdr.work, sizeof(card->isdr.work))) {
        return false;
    }
    stored.config.counter_state = URDOS_EIM_INTEGER_ABSENT;
    stored.config.counter = 0u;
    urdos_eim_config_add(out, &stored.config);
    return true;
}

/*
 * The entries in their slots' order, each written before those written so far: from the last slot to the first. It
 * changes nothing and answers a request the same while nothing comes between, so a list longer than the ISD-R's
 * response is made again a window at a time (core/src/isdr.c, made_again). An entry that is there and does not read
 * is no answer.
 */
urdos_sw urdos_eim_get_configuration(urdos_card *card, size_t request_len, urdos_der_out *out)
{
    uint8_t wanted[URDOS_EIM_STORED_ID_MAX];
    urdos_eim_octets search;
    size_t wanted_len = 0u;
    directory d;
    size_t mark;
    unsigned slot;

    if (urdos_eim_decode_get_config(card->isdr.request, request_len, &search) != URDOS_EIM_FINE) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!directory_load(card->platform, &d)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* An eimId longer than the card holds is none of its eIMs: the list is empty (clause 5.9.18). */
    if (search.data != NULL && search.length <= sizeof(wanted)) {
        memcpy(wanted, search.data, search.length);
        wanted_len = search.length;
    }
    mark = urdos_der_out_mark(out);
    if (search.data == NULL) {
        for (slot = URDOS_EIM_CONFIGS_MAX; slot > 0u; slot--) {
            if (used(&d, slot - 1u) && !answer_one(card, slot - 1u, out)) {
                return URDOS_SW_TECHNICAL_PROBLEM;
            }
        }
    } else if (wanted_len > 0u) {
        slot = slot_of(card->platform, &d, wanted, wanted_len);
        if (slot != NO_SLOT && !answer_one(card, slot, out)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
    }
    urdos_eim_config_finish(out, mark);
    return URDOS_SW_OK;
}

/* ---- the eCOs (clauses 3.5.1, 5.13.7 to 5.13.10) ---- */

/*
 * A result of one code. An error ends the package (clause 2.11.2.1: "executed sequentially ... until the end is
 * reached or an error is encountered"); lastEimDeleted is the result of a deletion that was done, not an error.
 */
static urdos_eim_step coded(urdos_eim_result *result, urdos_eim_result_kind kind, uint8_t code)
{
    result->kind = (uint8_t)kind;
    result->code = code;
    return (code == 0u || (kind == URDOS_EIM_RESULT_DELETE_EIM && code == URDOS_EIM_DELETE_EIM_LAST_EIM_DELETED)) ? URDOS_EIM_STEP_DONE
                                                                                                                  : URDOS_EIM_STEP_STOP;
}

/* The first free slot that is not the signing eIM's: its slot is not given again in its own package (counter_write). */
static unsigned free_slot(const directory *d, const urdos_eim_run *run)
{
    unsigned i;

    for (i = 0u; i < URDOS_EIM_CONFIGS_MAX; i++) {
        if (!used(d, i) && i != run->eim_index) {
            return i;
        }
    }
    return NO_SLOT;
}

/*
 * addEim, clause 3.5.1.1 step 1 in its order: a. insufficientMemory, b. commandError (the codec's; the 128 octets of
 * clause 4.3, no counterValue or no eimPublicKeyData of clause 2.11.1.1.2, an eimIdType the module does not name),
 * c. associatedEimAlreadyExists, d. counterValueOutOfRange and e. invalidAssociationToken (the codec's), f. ciPKUnknown,
 * g. undefinedError. A refusal of the storage undoes the package (URDOS_EIM_STEP_FAILED).
 */
static urdos_eim_step eco_add(urdos_card *card, const urdos_eim_run *run, const urdos_eim_operation *op, urdos_eim_result *result)
{
    urdos_platform *platform = card->platform;
    const urdos_eim_config *c = &op->config;
    entry_faults f;
    body_out b;
    ci_list cis;
    directory d;
    uint32_t token = 0u;
    bool with_token = c->token_state == URDOS_EIM_INTEGER_MINUS_ONE;
    bool token_new;
    wrote made;
    unsigned slot;

    if (!directory_load(platform, &d) || !token_load(platform, &token)) {
        return coded(result, URDOS_EIM_RESULT_ADD_EIM, URDOS_EIM_ADD_EIM_UNDEFINED_ERROR);
    }
    /* The token counter's item is made with the first token the card gives. */
    token_new = with_token && token == 0u;
    ci_load(platform, &cis);
    entry_check(c, &cis, &b, &f);
    slot = free_slot(&d, run);
    if (slot == NO_SLOT || f.memory ||
        !room_for(platform, (uint32_t)(URDOS_EIM_BODY_HEAD + body_total(&b) + (token_new ? 4u : 0u)), token_new ? 2u : 1u)) {
        return coded(result, URDOS_EIM_RESULT_ADD_EIM, URDOS_EIM_ADD_EIM_INSUFFICIENT_MEMORY);
    }
    if (op->code == URDOS_EIM_ADD_EIM_COMMAND_ERROR || f.command) {
        return coded(result, URDOS_EIM_RESULT_ADD_EIM, URDOS_EIM_ADD_EIM_COMMAND_ERROR);
    }
    if (slot_of(platform, &d, c->eim_id.data, c->eim_id.length) != NO_SLOT) {
        return coded(result, URDOS_EIM_RESULT_ADD_EIM, URDOS_EIM_ADD_EIM_ASSOCIATED_EIM_ALREADY_EXISTS);
    }
    if (op->code != 0u) {
        return coded(result, URDOS_EIM_RESULT_ADD_EIM, op->code);
    }
    if (f.ci) {
        return coded(result, URDOS_EIM_RESULT_ADD_EIM, URDOS_EIM_ADD_EIM_CI_PK_UNKNOWN);
    }
    if (with_token && token == UINT32_MAX) {
        return coded(result, URDOS_EIM_RESULT_ADD_EIM, URDOS_EIM_ADD_EIM_UNDEFINED_ERROR);
    }
    made = body_write(platform, URDOS_PLATFORM_FILE_EIM(slot), &b);
    if (made == WROTE && with_token) {
        made = token_store(platform, token + 1u);
        /* The first token's item found no room: the entry made for it goes again, and the eCO answers for the room. */
        if (made == WROTE_FULL && !body_drop(platform, slot)) {
            made = WROTE_NOT;
        }
    }
    if (made == WROTE_FULL) {
        return coded(result, URDOS_EIM_RESULT_ADD_EIM, URDOS_EIM_ADD_EIM_INSUFFICIENT_MEMORY);
    }
    if (made != WROTE) {
        return URDOS_EIM_STEP_FAILED;
    }
    d.slots[slot].state = (uint8_t)(URDOS_EIM_SLOT_USED | (with_token ? URDOS_EIM_SLOT_TOKEN : 0u));
    d.slots[slot].counter = c->counter;
    d.slots[slot].token = with_token ? token + 1u : 0u;
    if (!directory_store(platform, &d) || !urdos_platform_reset_given_up(platform)) {
        return URDOS_EIM_STEP_FAILED;
    }
    result->kind = (uint8_t)URDOS_EIM_RESULT_ADD_EIM;
    if (with_token) {
        /* "Return the associationToken for each Associated eIM where it is requested": AddEimResult's other alternative. */
        result->with_data = true;
        result->token = token + 1u;
    }
    return URDOS_EIM_STEP_DONE;
}

/*
 * deleteEim, clause 3.5.1.2: no eimId is commandError (1 b, the codec's), one the card does not find eimNotFound (1 a;
 * 1 b first, else it could never be reached). The deletion of the signing eIM itself is made now and kept by the
 * package's transaction, which ends after the result is signed: the package reads what it signs with (the token, the
 * euiccCiPKId) before the first operation.
 * With no eIM left the card takes AddInitialEim again ("lastEimDeleted").
 */
static urdos_eim_step eco_delete(urdos_card *card, const urdos_eim_operation *op, urdos_eim_result *result)
{
    urdos_platform *platform = card->platform;
    directory d;
    unsigned slot;

    if (op->code != 0u) {
        return coded(result, URDOS_EIM_RESULT_DELETE_EIM, op->code);
    }
    if (!directory_load(platform, &d)) {
        return coded(result, URDOS_EIM_RESULT_DELETE_EIM, URDOS_EIM_DELETE_EIM_UNDEFINED_ERROR);
    }
    slot = slot_of(platform, &d, op->eim_id.data, op->eim_id.length);
    if (slot == NO_SLOT) {
        return coded(result, URDOS_EIM_RESULT_DELETE_EIM, URDOS_EIM_DELETE_EIM_EIM_NOT_FOUND);
    }
    memset(&d.slots[slot], 0, sizeof(d.slots[slot]));
    if (!body_drop(platform, slot) || !directory_store(platform, &d) || !urdos_platform_reset_given_up(platform)) {
        return URDOS_EIM_STEP_FAILED;
    }
    return coded(result, URDOS_EIM_RESULT_DELETE_EIM, (used_count(&d) == 0u) ? URDOS_EIM_DELETE_EIM_LAST_EIM_DELETED : URDOS_EIM_DELETE_EIM_OK);
}

/*
 * updateEim, clause 3.5.1.3 step 1 in its order: a. eimNotFound, b. and c. commandError (the codec's; an eimIdType the
 * module does not name), counterValueOutOfRange (the codec's, clause 2.11.1.1.1), d. commandError for a lower
 * counterValue without eimPublicKeyData, e. ciPKUnknown, f. undefinedError (a member beyond what the card stores). The
 * members given replace those stored; the entry is written whole into the slot's other file and the one it replaces goes.
 */
static urdos_eim_step eco_update(urdos_card *card, urdos_eim_run *run, const urdos_eim_operation *op, urdos_eim_result *result)
{
    urdos_platform *platform = card->platform;
    const urdos_eim_config *c = &op->config;
    directory d;
    body_head h;
    body_out b;
    ci_list cis;
    uint16_t fid;
    wrote made;
    unsigned slot;
    unsigned i;

    if (!directory_load(platform, &d)) {
        return coded(result, URDOS_EIM_RESULT_UPDATE_EIM, URDOS_EIM_UPDATE_EIM_UNDEFINED_ERROR);
    }
    slot = (op->code == URDOS_EIM_UPDATE_EIM_EIM_NOT_FOUND) ? NO_SLOT : slot_of(platform, &d, c->eim_id.data, c->eim_id.length);
    if (slot == NO_SLOT) {
        return coded(result, URDOS_EIM_RESULT_UPDATE_EIM, URDOS_EIM_UPDATE_EIM_EIM_NOT_FOUND);
    }
    if (op->code == URDOS_EIM_UPDATE_EIM_COMMAND_ERROR || (c->has_id_type && !id_type_known(c->id_type))) {
        return coded(result, URDOS_EIM_RESULT_UPDATE_EIM, URDOS_EIM_UPDATE_EIM_COMMAND_ERROR);
    }
    if (op->code != 0u) {
        return coded(result, URDOS_EIM_RESULT_UPDATE_EIM, op->code);
    }
    /* "Updating counterValue to a lower value without also updating eimPublicKeyData SHALL NOT be permitted" (2.11.1.1.2). */
    if (c->counter_state == URDOS_EIM_INTEGER_VALUE && c->counter < d.slots[slot].counter && c->key_kind == (uint8_t)URDOS_EIM_KEY_ABSENT) {
        return coded(result, URDOS_EIM_RESULT_UPDATE_EIM, URDOS_EIM_UPDATE_EIM_COMMAND_ERROR);
    }
    ci_load(platform, &cis);
    if (c->ci_pkid.data != NULL && !ci_known(&cis, &c->ci_pkid)) {
        return coded(result, URDOS_EIM_RESULT_UPDATE_EIM, URDOS_EIM_UPDATE_EIM_CI_PK_UNKNOWN);
    }
    if (!head_load(platform, &d, slot, &h)) {
        return coded(result, URDOS_EIM_RESULT_UPDATE_EIM, URDOS_EIM_UPDATE_EIM_UNDEFINED_ERROR);
    }
    /* What is kept comes from the stored entry, what is given from the request. */
    memset(&b, 0, sizeof(b));
    for (i = 0u; i < PARTS; i++) {
        b.parts[i].fid = h.fid;
        b.parts[i].offset = h.offsets[i];
        b.parts[i].length = h.lengths[i];
    }
    b.id_type = c->has_id_type ? c->id_type : h.id_type;
    b.protocols = c->has_protocols ? c->protocols : h.protocols;
    b.flags = h.flags;
    b.key_kind = h.key_kind;
    b.tls_kind = h.tls_kind;
    if (c->eim_fqdn.data != NULL) {
        b.flags |= URDOS_EIM_BODY_FQDN;
        b.parts[PART_FQDN].data = c->eim_fqdn.data;
        b.parts[PART_FQDN].length = c->eim_fqdn.length;
    }
    if ((c->key_kind != (uint8_t)URDOS_EIM_KEY_ABSENT && !key_part(&c->key, c->key_kind, &b.parts[PART_KEY])) ||
        (c->tls_kind != (uint8_t)URDOS_EIM_KEY_ABSENT && !key_part(&c->tls, c->tls_kind, &b.parts[PART_TLS]))) {
        return coded(result, URDOS_EIM_RESULT_UPDATE_EIM, URDOS_EIM_UPDATE_EIM_UNDEFINED_ERROR);
    }
    if (c->key_kind != (uint8_t)URDOS_EIM_KEY_ABSENT) {
        b.key_kind = c->key_kind;
    }
    if (c->tls_kind != (uint8_t)URDOS_EIM_KEY_ABSENT) {
        b.tls_kind = c->tls_kind;
    }
    if (c->ci_pkid.data != NULL) {
        b.parts[PART_CI].data = c->ci_pkid.data;
        b.parts[PART_CI].length = c->ci_pkid.length;
    }
    if (c->indirect_download) {
        b.flags |= URDOS_EIM_BODY_INDIRECT;
    }
    if (c->proprietary.data != NULL) {
        b.flags |= URDOS_EIM_BODY_PROPRIETARY;
        b.parts[PART_PROPRIETARY].data = c->proprietary.data;
        b.parts[PART_PROPRIETARY].length = c->proprietary.length;
    }
    if (!body_fits(&b) || !room_for(platform, (uint32_t)(URDOS_EIM_BODY_HEAD + body_total(&b)), 1u)) {
        return coded(result, URDOS_EIM_RESULT_UPDATE_EIM, URDOS_EIM_UPDATE_EIM_UNDEFINED_ERROR);
    }
    fid = ((d.slots[slot].state & URDOS_EIM_SLOT_OTHER) != 0u) ? URDOS_PLATFORM_FILE_EIM(slot) : URDOS_PLATFORM_FILE_EIM_OTHER(slot);
    if (urdos_platform_file_resize(platform, fid, 0u) != URDOS_PLATFORM_OK) {
        return URDOS_EIM_STEP_FAILED;
    }
    made = body_write(platform, fid, &b);
    if (made == WROTE_FULL) {
        /* Nothing was made; updateEim has no code for memory (clause 2.11.2.1): "any other error". */
        return coded(result, URDOS_EIM_RESULT_UPDATE_EIM, URDOS_EIM_UPDATE_EIM_UNDEFINED_ERROR);
    }
    if (made != WROTE || urdos_platform_file_resize(platform, h.fid, 0u) != URDOS_PLATFORM_OK) {
        return URDOS_EIM_STEP_FAILED;
    }
    d.slots[slot].state ^= URDOS_EIM_SLOT_OTHER;
    if (c->counter_state == URDOS_EIM_INTEGER_VALUE) {
        d.slots[slot].counter = c->counter;
        /*
         * The signing eIM's own counterValue: the value it set stays, and the
         * package does not write its counter over it (urdos_eim_run.counter_set).
         */
        if (slot == run->eim_index) {
            run->counter_set = true;
        }
    }
    if (!directory_store(platform, &d) || !urdos_platform_reset_given_up(platform)) {
        return URDOS_EIM_STEP_FAILED;
    }
    return coded(result, URDOS_EIM_RESULT_UPDATE_EIM, URDOS_EIM_UPDATE_EIM_OK);
}

/*
 * listEim, clause 3.5.1.4: "the eIM identifier(s) of Associated eIM(s)", each with its eimIdType "in case of
 * eimIdTypeOid and eimIdTypeFqdn" (EimIdInfo, clause 2.11.2.1), in the slots' order. The list and its octets go into
 * the package's room for results (urdos_eim_run.scratch); too little room is listEimError undefinedError.
 */
static urdos_eim_step eco_list(urdos_card *card, urdos_eim_run *run, urdos_eim_result *result)
{
    urdos_platform *platform = card->platform;
    urdos_eim_id_info *infos;
    uint8_t *octets;
    size_t align;
    size_t need;
    size_t count;
    directory d;
    unsigned i;

    result->kind = (uint8_t)URDOS_EIM_RESULT_LIST_EIM;
    if (!directory_load(platform, &d) || run->scratch == NULL || run->scratch_used > run->scratch_len) {
        return coded(result, URDOS_EIM_RESULT_LIST_EIM, URDOS_EIM_LIST_EIM_UNDEFINED_ERROR);
    }
    count = used_count(&d);
    align = (size_t)(-(uintptr_t)(run->scratch + run->scratch_used)) % _Alignof(urdos_eim_id_info);
    need = align + count * sizeof(urdos_eim_id_info);
    for (i = 0u; i < URDOS_EIM_CONFIGS_MAX; i++) {
        body_head h;

        if (used(&d, i)) {
            if (!head_load(platform, &d, i, &h)) {
                return coded(result, URDOS_EIM_RESULT_LIST_EIM, URDOS_EIM_LIST_EIM_UNDEFINED_ERROR);
            }
            need += h.lengths[PART_ID];
        }
    }
    if (need > run->scratch_len - run->scratch_used) {
        return coded(result, URDOS_EIM_RESULT_LIST_EIM, URDOS_EIM_LIST_EIM_UNDEFINED_ERROR);
    }
    infos = (urdos_eim_id_info *)(void *)(run->scratch + run->scratch_used + align);
    octets = run->scratch + run->scratch_used + align + count * sizeof(urdos_eim_id_info);
    count = 0u;
    for (i = 0u; i < URDOS_EIM_CONFIGS_MAX; i++) {
        body_head h;

        if (!used(&d, i)) {
            continue;
        }
        if (!head_load(platform, &d, i, &h) || !urdos_platform_file_read(platform, h.fid, h.offsets[PART_ID], octets, h.lengths[PART_ID])) {
            return coded(result, URDOS_EIM_RESULT_LIST_EIM, URDOS_EIM_LIST_EIM_UNDEFINED_ERROR);
        }
        memset(&infos[count], 0, sizeof(infos[count]));
        infos[count].eim_id.data = octets;
        infos[count].eim_id.length = h.lengths[PART_ID];
        infos[count].has_id_type = h.id_type == (uint8_t)URDOS_EIM_ID_TYPE_OID || h.id_type == (uint8_t)URDOS_EIM_ID_TYPE_FQDN;
        infos[count].id_type = h.id_type;
        octets += h.lengths[PART_ID];
        count++;
    }
    run->scratch_used += need;
    result->with_data = true;
    result->eims = (count > 0u) ? infos : NULL;
    result->eim_count = count;
    return URDOS_EIM_STEP_DONE;
}

/*
 * One eCO. An operation the codec refused (URDOS_EIM_REFUSED) comes with its code in operation->code, and the code
 * takes its place among the eCO's own checks; an operation that is no eCO is unknownOrDamagedCommand (clause 5.9.1).
 * The rules of which eIM may change which: any Associated eIM may add, update, delete and list any (clause 3.5.1 names
 * no other); the signing eIM may delete itself, and the last eIM's deletion opens AddInitialEim again (clause 3.5.1.2).
 */
urdos_eim_step urdos_eco_execute(urdos_card *card, urdos_eim_run *run, const urdos_eim_operation *operation, urdos_eim_result *result)
{
    memset(result, 0, sizeof(*result));
    if (card->platform == NULL || run == NULL) {
        result->kind = (uint8_t)URDOS_EIM_RESULT_PROCESSING_TERMINATED;
        result->code = URDOS_EIM_TERMINATED_UNDEFINED_ERROR;
        return URDOS_EIM_STEP_STOP;
    }
    switch (operation->kind) {
    case URDOS_EIM_ECO_ADD_EIM:
        return eco_add(card, run, operation, result);
    case URDOS_EIM_ECO_DELETE_EIM:
        return eco_delete(card, operation, result);
    case URDOS_EIM_ECO_UPDATE_EIM:
        return eco_update(card, run, operation, result);
    case URDOS_EIM_ECO_LIST_EIM:
        return eco_list(card, run, result);
    default:
        result->kind = (uint8_t)URDOS_EIM_RESULT_PROCESSING_TERMINATED;
        result->code = URDOS_EIM_TERMINATED_UNKNOWN_OR_DAMAGED_COMMAND;
        return URDOS_EIM_STEP_STOP;
    }
}
