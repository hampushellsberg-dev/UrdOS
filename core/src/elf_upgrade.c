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
 * UrdOS: MANAGE ELF UPGRADE and the ELF Upgrade Session's record (GP Amendment H v1.1, "Amd H";
 * urdos/elf_upgrade.h). The command (clause 4.1, pages 22 to 29) is a domain's: only inside a Secure Channel Session at
 * AUTHENTICATED (clause 4.1.1: "This command may only be issued within a Secure Channel Session"), chained by P1 b8 through
 * core/src/sd_chain.c (clause 4.1.2.1: "allows for command data to be longer than 255 bytes and to be segmented").
 *
 * The session is one record of the platform's store (urdos_elf_record): one at a time (clause 3.1: "Only a single ELF
 * Upgrade Session shall be processed at a time"), written in the command's transaction, each step of a phase committed
 * with its marker (core/src/elf_upgrade_run.c). The requests of a session that is not yet started (clause 4.1.2.1: "the
 * new ELF Upgrade Session shall only be deemed started after the last MANAGE ELF UPGRADE [start] command has been
 * received and all ELF upgrade requests have been recorded and accepted") are kept in RAM: a reset, a refused request or
 * any other MANAGE ELF UPGRADE command drops them, and nothing of them is on the store.
 */
#include <string.h>

#include "elf_upgrade_internal.h"
#include "sd_chain.h"
#include "sd_load.h"
#include "token.h"
#include "urdos/crypto.h"
#include "urdos/der_out.h"
#include "urdos/domain.h"
#include "urdos/platform.h"
#include "urdos/privilege.h"
#include "urdos/sd.h"
#include "urdos/tx.h"
#include "urdos/wipe.h"

#if URDOS_HAS_ELF_UPGRADE

#define AID_MIN 5u
/* Table 4-3's tags. */
#define TAG_REQUEST URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 1u)   /* 'A1' */
#define TAG_AID URDOS_DER_TAG(0x40u, 15u)                              /* '4F' */
#define TAG_OPTIONS URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u)               /* '80' */
#define TAG_MIN_VERSION URDOS_DER_TAG(URDOS_DER_CONTEXT, 1u)           /* '81' */
#define TAG_VOLATILE URDOS_DER_TAG(URDOS_DER_PRIVATE, 7u)              /* 'C7' */
#define TAG_NON_VOLATILE URDOS_DER_TAG(URDOS_DER_PRIVATE, 8u)          /* 'C8' */
#define TAG_DIGEST URDOS_DER_TAG(URDOS_DER_CONTEXT, 2u)                /* '82' */
#define TAG_CRT URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 22u)      /* 'B6' */
#define TAG_TOKEN URDOS_DER_TAG(URDOS_DER_CONTEXT, 30u)                /* '9E' */
/* Table 4-7's. */
#define TAG_STATUS URDOS_DER_TAG(URDOS_DER_CONTEXT, 16u)               /* '90' */
/* An 'A1' of Table 4-3 whole: its tag and length, two AIDs, '80', '81', 'C7' and 'C8' of four (each once). */
#define REQUEST_MAX (2u + 2u * (2u + URDOS_ELF_AID_MAX) + 3u + 4u + 2u * 6u)
/* The response: Table 4-6 around Table 4-7, room for a confirmation (urdos/token.h) and every request. */
#define RESPONSE_MAX (3u + URDOS_CONFIRMATION_MAX + 3u + URDOS_ELF_REQUESTS_MAX * (2u + 3u + 2u * (2u + URDOS_ELF_AID_MAX) + 3u) + 4u)
#define RECORD_MAGIC0 'E'
#define RECORD_MAGIC1 'L'
#define RECORD_MAGIC2 'F'
#define RECORD_FORMAT 1u

_Static_assert(REQUEST_MAX <= 255u, "an 'A1' has a length of one octet");
_Static_assert(URDOS_ELF_RECORD_OCTETS == 3522u, "the platform item's most (urdos/platform.h ELF_UPGRADE)");

/* ---- the switch ---- */

static bool switched = URDOS_ELF_UPGRADE != 0;

bool urdos_elf_upgrade_on(void)
{
    return switched;
}

void urdos_elf_upgrade_switch(bool on)
{
    switched = on;
}

/* ---- Tables 4-2 and 4-8 ---- */

static const struct {
    uint8_t mask;
    uint8_t value;
} P1_ROWS[] = {
#define URDOS_ELF_P1_ROW(name, mask, value, meaning) { mask, value },
    URDOS_ELF_P1_TABLE(URDOS_ELF_P1_ROW)
#undef URDOS_ELF_P1_ROW
};

urdos_elf_p1_row urdos_elf_p1_role(uint8_t p1)
{
    unsigned row;

    /* Table 4-2: b7 and b6 are RFU. */
    if ((p1 & URDOS_ELF_P1_RFU) != 0u) {
        return URDOS_ELF_P1_COUNT;
    }
    for (row = (unsigned)URDOS_ELF_P1_START_LAST; row <= (unsigned)URDOS_ELF_P1_STATUS; row++) {
        if ((p1 & P1_ROWS[row].mask) == P1_ROWS[row].value) {
            return (urdos_elf_p1_row)row;
        }
    }
    return URDOS_ELF_P1_COUNT;
}

bool urdos_elf_interrupted(uint8_t status)
{
    /* Table 4-8: "x x x x 0 0 0 0" with one of the six sub-states (0x10 to 0x60). */
    return (status & 0x0Fu) == 0u && status >= (uint8_t)URDOS_ELF_INTERRUPTED_SAVING && status <= (uint8_t)URDOS_ELF_INTERRUPTED_CONSOLIDATE;
}

/* ---- the record on the store ---- */

typedef struct {
    uint8_t *buf;
    size_t at;
    size_t len;
    bool ok;
} coder;

static void put8(coder *c, uint8_t v)
{
    if (c->at < c->len) {
        c->buf[c->at] = v;
    } else {
        c->ok = false;
    }
    c->at++;
}

static void put16(coder *c, uint16_t v)
{
    put8(c, (uint8_t)(v >> 8));
    put8(c, (uint8_t)v);
}

static void put32(coder *c, uint32_t v)
{
    put16(c, (uint16_t)(v >> 16));
    put16(c, (uint16_t)v);
}

static void put_n(coder *c, const uint8_t *v, size_t n)
{
    size_t i;

    for (i = 0u; i < n; i++) {
        put8(c, v[i]);
    }
}

/* A length and a fixed room of `room` octets after it, the unused part zero. */
static void put_lv(coder *c, uint8_t len, const uint8_t *v, size_t room)
{
    size_t i;

    put8(c, len);
    for (i = 0u; i < room; i++) {
        put8(c, (i < len) ? v[i] : 0u);
    }
}

static uint8_t get8(coder *c)
{
    uint8_t v = 0u;

    if (c->at < c->len) {
        v = c->buf[c->at];
    } else {
        c->ok = false;
    }
    c->at++;
    return v;
}

static uint16_t get16(coder *c)
{
    uint16_t hi = get8(c);

    return (uint16_t)((hi << 8) | get8(c));
}

static uint32_t get32(coder *c)
{
    uint32_t hi = get16(c);

    return (hi << 16) | get16(c);
}

static void get_n(coder *c, uint8_t *v, size_t n)
{
    size_t i;

    for (i = 0u; i < n; i++) {
        v[i] = get8(c);
    }
}

/* A length no more than `room`, else the record does not read. */
static void get_lv(coder *c, uint8_t *len, uint8_t *v, size_t room)
{
    *len = get8(c);
    get_n(c, v, room);
    if (*len > room) {
        c->ok = false;
    }
}

static void code_request(coder *c, urdos_elf_request *r, bool write)
{
    uint8_t m;

    if (write) {
        put_lv(c, r->old_aid_len, r->old_aid, URDOS_ELF_AID_MAX);
        put_lv(c, r->new_aid_len, r->new_aid, URDOS_ELF_AID_MAX);
        put8(c, r->min_given ? 1u : 0u);
        put8(c, r->min_major);
        put8(c, r->min_minor);
        put8(c, r->old_major);
        put8(c, r->old_minor);
        put_lv(c, r->sd_aid_len, r->sd_aid, URDOS_ELF_AID_MAX);
        put8(c, r->modules);
        for (m = 0u; m < URDOS_ELF_MODULES_MAX; m++) {
            put_lv(c, r->module_len[m], r->module[m], URDOS_ELF_AID_MAX);
        }
        put8(c, r->loaded ? 1u : 0u);
        return;
    }
    get_lv(c, &r->old_aid_len, r->old_aid, URDOS_ELF_AID_MAX);
    get_lv(c, &r->new_aid_len, r->new_aid, URDOS_ELF_AID_MAX);
    r->min_given = get8(c) != 0u;
    r->min_major = get8(c);
    r->min_minor = get8(c);
    r->old_major = get8(c);
    r->old_minor = get8(c);
    get_lv(c, &r->sd_aid_len, r->sd_aid, URDOS_ELF_AID_MAX);
    r->modules = get8(c);
    for (m = 0u; m < URDOS_ELF_MODULES_MAX; m++) {
        get_lv(c, &r->module_len[m], r->module[m], URDOS_ELF_AID_MAX);
    }
    r->loaded = get8(c) != 0u;
    if (r->modules > URDOS_ELF_MODULES_MAX) {
        c->ok = false;
    }
}

static void code_saved(coder *c, urdos_elf_saved *s, bool write)
{
    if (write) {
        put8(c, s->request);
        put16(c, s->sequence);
        put_lv(c, s->aid_len, s->aid, URDOS_ELF_AID_MAX);
        put_lv(c, s->module_len, s->module, URDOS_ELF_AID_MAX);
        put_lv(c, s->sd_aid_len, s->sd_aid, URDOS_ELF_AID_MAX);
        put8(c, s->life_cycle);
        put_n(c, s->privileges, 3u);
        put_lv(c, s->implicit_count, s->implicit, URDOS_ELF_IMPLICIT_MAX);
        put32(c, s->quota);
        put32(c, s->volatile_quota);
        put_lv(c, s->provider_len, s->provider, URDOS_ELF_PROVIDER_MAX);
        put16(c, s->system_len);
        put_n(c, s->system, URDOS_ELF_SYSTEM_MAX);
        put16(c, s->root);
        put8(c, s->flags);
        return;
    }
    s->request = get8(c);
    s->sequence = get16(c);
    get_lv(c, &s->aid_len, s->aid, URDOS_ELF_AID_MAX);
    get_lv(c, &s->module_len, s->module, URDOS_ELF_AID_MAX);
    get_lv(c, &s->sd_aid_len, s->sd_aid, URDOS_ELF_AID_MAX);
    s->life_cycle = get8(c);
    get_n(c, s->privileges, 3u);
    get_lv(c, &s->implicit_count, s->implicit, URDOS_ELF_IMPLICIT_MAX);
    s->quota = get32(c);
    s->volatile_quota = get32(c);
    get_lv(c, &s->provider_len, s->provider, URDOS_ELF_PROVIDER_MAX);
    s->system_len = get16(c);
    get_n(c, s->system, URDOS_ELF_SYSTEM_MAX);
    s->root = get16(c);
    s->flags = get8(c);
    if (s->system_len > URDOS_ELF_SYSTEM_MAX || s->request >= URDOS_ELF_REQUESTS_MAX) {
        c->ok = false;
    }
}

static void code_record(coder *c, urdos_elf_record *r, bool write)
{
    uint8_t i;

    if (write) {
        put8(c, RECORD_MAGIC0);
        put8(c, RECORD_MAGIC1);
        put8(c, RECORD_MAGIC2);
        put8(c, RECORD_FORMAT);
        put8(c, r->status);
        put8(c, r->step);
        put8(c, r->index);
        put8(c, r->options);
        /* The scheduled resumption is RAM's alone (page 26: "scheduled"; a reset schedules it again from b8). */
        put8(c, (uint8_t)(r->flags & (uint8_t)~(URDOS_ELF_RECORD_RESUME_DUE | URDOS_ELF_RECORD_STARTING)));
        put8(c, r->requests);
        put8(c, r->saved_count);
        put8(c, r->domain);
        put8(c, r->platform ? 1u : 0u);
        /* Where the platform reads it when a profile goes (urdos/platform.h URDOS_PLATFORM_ELF_OWNER_AT, A489). */
        if (c->at != URDOS_PLATFORM_ELF_OWNER_AT) {
            c->ok = false;
        }
        put16(c, r->owner);
        put8(c, r->outcome_high);
        put8(c, r->outcome);
        put_n(c, r->digest, URDOS_ELF_DIGEST_LEN);
        put_lv(c, r->token_id_len, r->token_id, URDOS_ELF_TOKEN_ID_MAX);
    } else {
        if (get8(c) != RECORD_MAGIC0 || get8(c) != RECORD_MAGIC1 || get8(c) != RECORD_MAGIC2 || get8(c) != RECORD_FORMAT) {
            c->ok = false;
            return;
        }
        r->status = get8(c);
        r->step = get8(c);
        r->index = get8(c);
        r->options = get8(c);
        r->flags = get8(c);
        r->requests = get8(c);
        r->saved_count = get8(c);
        r->domain = get8(c);
        r->platform = get8(c) != 0u;
        r->owner = get16(c);
        r->outcome_high = get8(c);
        r->outcome = get8(c);
        get_n(c, r->digest, URDOS_ELF_DIGEST_LEN);
        get_lv(c, &r->token_id_len, r->token_id, URDOS_ELF_TOKEN_ID_MAX);
        if (r->requests > URDOS_ELF_REQUESTS_MAX || r->saved_count > URDOS_ELF_SAVED_MAX || r->index > URDOS_ELF_SAVED_MAX) {
            c->ok = false;
            return;
        }
    }
    /* The requests and instances the session has, no more: a record of one request and one instance is a few hundred octets. */
    for (i = 0u; i < r->requests && i < URDOS_ELF_REQUESTS_MAX; i++) {
        code_request(c, &r->request[i], write);
    }
    for (i = 0u; i < r->saved_count && i < URDOS_ELF_SAVED_MAX; i++) {
        code_saved(c, &r->saved[i], write);
    }
}

/* The octets of the record: the store's item is read into and written from here (one at a time, as the card is). */
static uint8_t octets[URDOS_ELF_RECORD_OCTETS];

bool urdos_elf_record_read(urdos_card *card, urdos_elf_record *out)
{
    size_t len = 0u;
    coder c;

    memset(out, 0, sizeof(*out));
    if (card == NULL || card->platform == NULL || !card->platform->mounted) {
        return true;
    }
    if (!urdos_platform_get(card->platform, URDOS_PLATFORM_ELF_UPGRADE, octets, sizeof(octets), &len) || len == 0u) {
        /* No item: no session. */
        return true;
    }
    c.buf = octets;
    c.at = 0u;
    c.len = len;
    c.ok = true;
    code_record(&c, out, false);
    /* Every octet the item has is the record's. */
    c.ok = c.ok && c.at == len;
    urdos_wipe(octets, sizeof(octets));
    if (!c.ok) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    return true;
}

bool urdos_elf_record_write(urdos_card *card, const urdos_elf_record *in)
{
    coder c;
    bool ok;

    if (card == NULL || card->platform == NULL) {
        return false;
    }
    if (in->status == (uint8_t)URDOS_ELF_NO_UPGRADE_SESSION) {
        return urdos_platform_put(card->platform, URDOS_PLATFORM_ELF_UPGRADE, NULL, 0u) == URDOS_PLATFORM_OK;
    }
    c.buf = octets;
    c.at = 0u;
    c.len = sizeof(octets);
    c.ok = true;
    /* Writing, the coder only reads the record (no copy of it on the stack: it is some 4 KB). */
    code_record(&c, (urdos_elf_record *)(uintptr_t)in, true);
    ok = c.ok && urdos_platform_put(card->platform, URDOS_PLATFORM_ELF_UPGRADE, octets, c.at) == URDOS_PLATFORM_OK;
    urdos_wipe(octets, sizeof(octets));
    return ok;
}

/*
 * The roots the record keeps, read from its fixed places (every request and saved instance has its fixed octets, the
 * root the last but one field of a saved instance's, code_saved), so that the runtime's holders read them with no
 * record of their own: the session's record may be in use around the collection that asks (core/src/elf_upgrade_run.c).
 */
static struct {
    uint16_t owner;
    uint8_t count;
    uint16_t root[URDOS_ELF_SAVED_MAX];
} roots_read;

bool urdos_elf_saved_root(urdos_card *card, uint16_t owner, uint16_t k, uint16_t *ref)
{
    if (k == 0u) {
        size_t len = 0u;

        memset(&roots_read, 0, sizeof(roots_read));
        if (card != NULL && card->platform != NULL && card->platform->mounted &&
            urdos_platform_get(card->platform, URDOS_PLATFORM_ELF_UPGRADE, octets, sizeof(octets), &len) && len >= URDOS_ELF_HEADER_OCTETS &&
            octets[0] == RECORD_MAGIC0 && octets[1] == RECORD_MAGIC1 && octets[2] == RECORD_MAGIC2 && octets[3] == RECORD_FORMAT &&
            octets[9] <= URDOS_ELF_REQUESTS_MAX && octets[10] <= URDOS_ELF_SAVED_MAX) {
            size_t first = URDOS_ELF_HEADER_OCTETS + (size_t)octets[9] * URDOS_ELF_REQUEST_OCTETS;
            uint8_t i;

            roots_read.owner = (uint16_t)(((unsigned)octets[URDOS_PLATFORM_ELF_OWNER_AT] << 8) | octets[URDOS_PLATFORM_ELF_OWNER_AT + 1u]);
            for (i = 0u; i < octets[10] && first + ((size_t)i + 1u) * URDOS_ELF_SAVED_OCTETS <= len; i++) {
                size_t at = first + ((size_t)i + 1u) * URDOS_ELF_SAVED_OCTETS - 3u;
                uint16_t r = (uint16_t)(((unsigned)octets[at] << 8) | octets[at + 1u]);

                if (r != 0u) {
                    roots_read.root[roots_read.count++] = r;
                }
            }
        }
        urdos_wipe(octets, sizeof(octets));
    }
    if (roots_read.owner != owner || k >= roots_read.count) {
        return false;
    }
    *ref = roots_read.root[k];
    return true;
}

urdos_tx *urdos_elf_tx(urdos_card *card)
{
    return urdos_card_has_files(card) ? urdos_card_tx(card) : &card->platform->tx;
}

bool urdos_elf_commit_step(urdos_card *card, const urdos_elf_record *rec)
{
    if (!urdos_elf_record_write(card, rec) || !urdos_tx_checkpoint(urdos_elf_tx(card))) {
        return false;
    }
    /* What is committed stays whatever the command answers (core/src/card.c: '65 81' on a later failure). */
    card->part_committed = true;
    return true;
}

/* ---- what the registry and the instances say ---- */

static bool same_aid(const uint8_t *a, uint8_t a_len, const uint8_t *b, uint8_t b_len)
{
    return a_len == b_len && a_len != 0u && memcmp(a, b, a_len) == 0;
}

bool urdos_elf_load_file(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, urdos_load_file_record *out)
{
    urdos_area *pkg = urdos_applet_rt_area(card, owner, URDOS_AREA_PACKAGE);
    uint8_t place;

    for (place = 0u; pkg != NULL && place < URDOS_LOAD_FILES_MAX; place++) {
        if (urdos_applet_rt_load_file_at(pkg, place, out) && same_aid(out->aid, out->aid_len, aid, aid_len)) {
            return true;
        }
    }
    return false;
}

/* ---- the predicates of clauses 3.2.1 and 3.4 ---- */

/* Read for the predicates: a session that is on (deemed started and not completed). */
static bool session_of(urdos_card *card, uint16_t owner, urdos_elf_record *rec)
{
    if (!urdos_elf_upgrade_on() || !urdos_elf_record_read(card, rec)) {
        return false;
    }
    return rec->status != (uint8_t)URDOS_ELF_NO_UPGRADE_SESSION && rec->status != (uint8_t)URDOS_ELF_UPGRADE_COMPLETED && rec->owner == owner;
}

/* One record for the predicates (they are called one at a time, from inside a command). */
static urdos_elf_record probe;

bool urdos_elf_involved_load_file(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len)
{
    uint8_t i;
    bool found = false;

    if (session_of(card, owner, &probe)) {
        for (i = 0u; i < probe.requests && !found; i++) {
            found = same_aid(probe.request[i].old_aid, probe.request[i].old_aid_len, aid, aid_len) ||
                    same_aid(probe.request[i].new_aid, probe.request[i].new_aid_len, aid, aid_len);
        }
    }
    urdos_wipe(&probe, sizeof(probe));
    return found;
}

bool urdos_elf_involved_instance(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len)
{
    urdos_applet_record e;
    uint8_t i;
    uint8_t r;
    bool found = false;

    if (!session_of(card, owner, &probe)) {
        urdos_wipe(&probe, sizeof(probe));
        return false;
    }
    /* An instance of an old or a new ELF version on the card (page 20, DELETE). */
    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX && !found; i++) {
        if (!urdos_applet_rt_applet_at(card, owner, i, &e) || !same_aid(e.aid, e.aid_len, aid, aid_len)) {
            continue;
        }
        for (r = 0u; r < probe.requests && !found; r++) {
            found = same_aid(e.load_file_aid, e.load_file_aid_len, probe.request[r].old_aid, probe.request[r].old_aid_len) ||
                    same_aid(e.load_file_aid, e.load_file_aid_len, probe.request[r].new_aid, probe.request[r].new_aid_len);
        }
    }
    urdos_wipe(&probe, sizeof(probe));
    return found;
}

bool urdos_elf_expected_instance(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len)
{
    uint8_t i;
    bool found = false;

    /* Page 20: "one of the Application instances expected to be created from the new ELF version(s) during the Restore Phase". */
    if (session_of(card, owner, &probe)) {
        for (i = 0u; i < probe.saved_count && !found; i++) {
            found = (probe.saved[i].flags & URDOS_ELF_SAVED_INSTALLED) == 0u && same_aid(probe.saved[i].aid, probe.saved[i].aid_len, aid, aid_len);
        }
    }
    urdos_wipe(&probe, sizeof(probe));
    return found;
}

bool urdos_elf_involved_domain(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len)
{
    urdos_applet_record e;
    uint8_t i;
    uint8_t r;
    bool found = false;

    if (!session_of(card, owner, &probe)) {
        urdos_wipe(&probe, sizeof(probe));
        return false;
    }
    /* Page 11: "a Security Domain that is associated with any of the ELFs and/or Application instances involved". */
    for (r = 0u; r < probe.requests && !found; r++) {
        found = same_aid(probe.request[r].sd_aid, probe.request[r].sd_aid_len, aid, aid_len);
    }
    for (i = 0u; i < probe.saved_count && !found; i++) {
        found = same_aid(probe.saved[i].sd_aid, probe.saved[i].sd_aid_len, aid, aid_len);
    }
    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX && !found; i++) {
        if (!urdos_applet_rt_applet_at(card, owner, i, &e) || !same_aid(e.sd_aid, e.sd_aid_len, aid, aid_len)) {
            continue;
        }
        for (r = 0u; r < probe.requests && !found; r++) {
            found = same_aid(e.load_file_aid, e.load_file_aid_len, probe.request[r].old_aid, probe.request[r].old_aid_len) ||
                    same_aid(e.load_file_aid, e.load_file_aid_len, probe.request[r].new_aid, probe.request[r].new_aid_len);
        }
    }
    urdos_wipe(&probe, sizeof(probe));
    return found;
}

bool urdos_elf_involved_privileges(urdos_card *card, uint16_t owner, const uint8_t privileges[3])
{
    uint8_t i;
    bool found = false;
    /* Page 20: "Card Reset" and "Final Application" (GPCS v2.4 Table 11-7, 11-8). */
    uint32_t asked = (uint32_t)URDOS_PRIV_CARD_RESET | (uint32_t)URDOS_PRIV_FINAL_APPLICATION;

    if (!urdos_privilege_held(privileges, asked) && !urdos_privilege_held(privileges, (uint32_t)URDOS_PRIV_CARD_RESET) &&
        !urdos_privilege_held(privileges, (uint32_t)URDOS_PRIV_FINAL_APPLICATION)) {
        return false;
    }
    if (!session_of(card, owner, &probe)) {
        urdos_wipe(&probe, sizeof(probe));
        return false;
    }
    for (i = 0u; i < probe.saved_count && !found; i++) {
        if (urdos_privilege_held(privileges, (uint32_t)URDOS_PRIV_CARD_RESET) && urdos_privilege_held(probe.saved[i].privileges, (uint32_t)URDOS_PRIV_CARD_RESET)) {
            found = true;
        }
        if (urdos_privilege_held(privileges, (uint32_t)URDOS_PRIV_FINAL_APPLICATION) &&
            urdos_privilege_held(probe.saved[i].privileges, (uint32_t)URDOS_PRIV_FINAL_APPLICATION)) {
            found = true;
        }
    }
    urdos_wipe(&probe, sizeof(probe));
    return found;
}

/* The ELF a request expects now: the new version, or the old one in WAITING_RESTORE_FAILED (pages 18 and 25). */
static void expected_of(const urdos_elf_record *rec, uint8_t r, const uint8_t **aid, uint8_t *aid_len)
{
    if ((rec->flags & URDOS_ELF_RECORD_RECOVERY) != 0u) {
        *aid = rec->request[r].old_aid;
        *aid_len = rec->request[r].old_aid_len;
    } else {
        *aid = rec->request[r].new_aid;
        *aid_len = rec->request[r].new_aid_len;
    }
}

bool urdos_elf_load_allowed(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, uint8_t major, uint8_t minor)
{
    uint8_t r;
    uint8_t i;
    bool allowed = true;

    if (!session_of(card, owner, &probe)) {
        urdos_wipe(&probe, sizeof(probe));
        return true;
    }
    for (r = 0u; r < probe.requests && allowed; r++) {
        const urdos_elf_request *q = &probe.request[r];
        bool old_aid = same_aid(q->old_aid, q->old_aid_len, aid, aid_len);
        bool shared = same_aid(q->old_aid, q->old_aid_len, q->new_aid, q->new_aid_len);
        bool is_old = old_aid && (!shared || (major == q->old_major && minor == q->old_minor));

        /*
         * Page 20: "Attempt to reload (any of) the old ELF version(s), unless the ELF Upgrade Session has entered the
         * WAITING_RESTORE_FAILED session state ... If the old and new ELF version(s) share the same AID(s), then they shall
         * be further distinguished based on their version numbers". In the recovery the reload is the old version only
         * (clause 3.2.4.2: "check that the AID(s) and version number(s) of the loaded ELF(s) match").
         */
        if ((probe.flags & URDOS_ELF_RECORD_RECOVERY) != 0u) {
            if (old_aid && !(major == q->old_major && minor == q->old_minor)) {
                allowed = false;
            }
        } else if (is_old) {
            allowed = false;
        }
    }
    /* Page 20: "INSTALL [for load] command attempting to load an ELF with the same AID as one of the Application instances expected to be created". */
    for (i = 0u; i < probe.saved_count && allowed; i++) {
        if (same_aid(probe.saved[i].aid, probe.saved[i].aid_len, aid, aid_len)) {
            allowed = false;
        }
    }
    urdos_wipe(&probe, sizeof(probe));
    return allowed;
}

/*
 * Clause 3.2.4.1 NOTE (page 18): "[GPCS] section 6.5.1.1 says 'Each Executable Load File or Executable Module is
 * associated with an AID that shall be unique on the card.' This statement is partly superseded by this amendment, as
 * the same Executable Module AIDs shall be defined in the old and new ELF versions". A module AID of the load file
 * `elf` being loaded for the domain `sd_aid` is let through when it is the module of another load file of the owner
 * associated with that same domain (clause 3.2.4.1 bullet 1), and every instance that carries the AID is an instance
 * of that load file. Inside a session the load file has to be the one a request expects now, and the module one the
 * request's old version defined. Outside a session it is Annex B.5's (page 46): "the off-card entity loads the new
 * ELF version in advance ... only ... if the old and new ELF versions do not share the same AID". Register UD-17.
 */
static bool module_of(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, const uint8_t *elf_aid, uint8_t elf_len,
                      const uint8_t *sd_aid, uint8_t sd_len, uint8_t *old, uint8_t *old_len)
{
    urdos_area *pkg = urdos_applet_rt_area(card, owner, URDOS_AREA_PACKAGE);
    urdos_load_file_record e;
    uint8_t place;
    uint8_t m;

    for (place = 0u; pkg != NULL && place < URDOS_LOAD_FILES_MAX; place++) {
        if (!urdos_applet_rt_load_file_at(pkg, place, &e) || same_aid(e.aid, e.aid_len, elf_aid, elf_len) ||
            !same_aid(e.sd_aid, e.sd_aid_len, sd_aid, sd_len)) {
            continue;
        }
        for (m = 0u; m < e.modules; m++) {
            uint8_t module[URDOS_APPLET_AID_MAX];
            uint8_t n = 0u;

            if (urdos_applet_rt_load_file_module(pkg, &e, m, module, &n) && same_aid(module, n, aid, aid_len)) {
                memcpy(old, e.aid, e.aid_len);
                *old_len = e.aid_len;
                return true;
            }
        }
    }
    return false;
}

/* Whether the AID is held on the owner's side by the load file `old` only: no other load file defines it as a module, every instance of it is old's. */
static bool only_of(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, const uint8_t *elf_aid, uint8_t elf_len,
                    const uint8_t *old, uint8_t old_len)
{
    urdos_area *pkg = urdos_applet_rt_area(card, owner, URDOS_AREA_PACKAGE);
    urdos_load_file_record e;
    urdos_applet_record a;
    uint8_t place;
    uint8_t m;
    uint8_t i;

    for (place = 0u; pkg != NULL && place < URDOS_LOAD_FILES_MAX; place++) {
        if (!urdos_applet_rt_load_file_at(pkg, place, &e) || same_aid(e.aid, e.aid_len, old, old_len) || same_aid(e.aid, e.aid_len, elf_aid, elf_len)) {
            continue;
        }
        for (m = 0u; m < e.modules; m++) {
            uint8_t module[URDOS_APPLET_AID_MAX];
            uint8_t n = 0u;

            if (urdos_applet_rt_load_file_module(pkg, &e, m, module, &n) && same_aid(module, n, aid, aid_len)) {
                return false;
            }
        }
    }
    /* An instance named after the module is the old version's only (register UD-17: no other AID of the card). */
    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
        if (urdos_applet_rt_applet_at(card, owner, i, &a) && same_aid(a.aid, a.aid_len, aid, aid_len) &&
            !same_aid(a.load_file_aid, a.load_file_aid_len, old, old_len)) {
            return false;
        }
    }
    return true;
}

bool urdos_elf_module_expected(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, const uint8_t *elf_aid, uint8_t elf_len,
                               const uint8_t *sd_aid, uint8_t sd_len)
{
    urdos_load_file_record e;
    uint8_t old[URDOS_APPLET_AID_MAX];
    uint8_t old_len = 0u;
    uint8_t r;
    uint8_t m;
    bool found = false;

    /* A load file of that AID keeps it taken (INSTALL [for load] asks no module AID, so a load file may carry one). */
    if (!urdos_elf_upgrade_on() || urdos_elf_load_file(card, owner, aid, aid_len, &e)) {
        return false;
    }
    if (session_of(card, owner, &probe)) {
        /* Inside a session: the expected load file of a request, the module its old version defined, the same domain. */
        for (r = 0u; r < probe.requests && !found; r++) {
            const uint8_t *want = NULL;
            uint8_t want_len = 0u;

            expected_of(&probe, r, &want, &want_len);
            if (!same_aid(want, want_len, elf_aid, elf_len) || !same_aid(probe.request[r].sd_aid, probe.request[r].sd_aid_len, sd_aid, sd_len)) {
                continue;
            }
            for (m = 0u; m < probe.request[r].modules && m < URDOS_ELF_MODULES_MAX && !found; m++) {
                found = same_aid(probe.request[r].module[m], probe.request[r].module_len[m], aid, aid_len);
            }
            if (found) {
                memcpy(old, probe.request[r].old_aid, probe.request[r].old_aid_len);
                old_len = probe.request[r].old_aid_len;
            }
        }
        urdos_wipe(&probe, sizeof(probe));
    } else {
        urdos_wipe(&probe, sizeof(probe));
        found = module_of(card, owner, aid, aid_len, elf_aid, elf_len, sd_aid, sd_len, old, &old_len);
    }
    return found && only_of(card, owner, aid, aid_len, elf_aid, elf_len, old, old_len);
}

/* ---- the Loading Phase's look at the registry ---- */

bool urdos_elf_expected_present(urdos_card *card, urdos_elf_record *rec)
{
    urdos_load_file_record e;
    uint8_t r;
    bool all = true;

    for (r = 0u; r < rec->requests; r++) {
        const uint8_t *aid = NULL;
        uint8_t aid_len = 0u;
        bool there;

        expected_of(rec, r, &aid, &aid_len);
        there = urdos_elf_load_file(card, rec->owner, aid, aid_len, &e);
        /* After the Deletion Sequence the old version is gone, so an entry of the AID is the version loaded since. */
        rec->request[r].loaded = there;
        all = all && there;
    }
    return all;
}

void urdos_elf_loading_status(urdos_card *card, urdos_elf_record *rec)
{
    bool all = urdos_elf_expected_present(card, rec);

    rec->step = (uint8_t)URDOS_ELF_STEP_LOADING;
    rec->index = 0u;
    if (all) {
        rec->status = (uint8_t)URDOS_ELF_WAITING_RESTORE;
    } else if ((rec->flags & URDOS_ELF_RECORD_RECOVERY) == 0u || rec->status != (uint8_t)URDOS_ELF_WAITING_RESTORE_FAILED) {
        /* Page 19: in the recovery, a reload started and not done is WAITING_EXECUTABLE_LOAD_FILE again. */
        rec->status = (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE;
    }
}

/* ---- the requests of a session not yet started (RAM) ---- */

static struct {
    bool open;
    uint8_t channel;
    uint8_t domain;
    bool platform;
    uint16_t owner;
    uint8_t count;
    uint8_t options;
    urdos_elf_request request[URDOS_ELF_REQUESTS_MAX];
    /* The 'A1' TLVs as received, for the Upgrade Session Digest (page 25: "the concatenation of all the received"). */
    uint8_t requests[URDOS_ELF_REQUESTS_MAX * REQUEST_MAX];
    uint16_t requests_len;
} pending;

static void pending_drop(void)
{
    urdos_wipe(&pending, sizeof(pending));
}

/* ---- the data field (Table 4-3) ---- */

typedef struct {
    bool request_given;
    const uint8_t *request;          /* the 'A1' TLV whole */
    size_t request_len;
    const uint8_t *old_aid;
    uint8_t old_aid_len;
    const uint8_t *new_aid;
    uint8_t new_aid_len;
    bool options_given;
    uint8_t options;
    bool min_given;
    uint8_t min_major;
    uint8_t min_minor;
    bool volatile_given;
    uint32_t volatile_min;
    bool non_volatile_given;
    uint32_t non_volatile_min;
    bool digest_given;
    const uint8_t *digest;
    const uint8_t *digest_tlv;
    size_t digest_tlv_len;
    const uint8_t *crt;              /* the 'B6' TLV whole */
    size_t crt_len;
    const uint8_t *token_id;
    size_t token_id_len;
    const uint8_t *token;
    size_t token_len;
} elf_data;

/* 'C7' and 'C8': "2 or 4" octets (Table 4-3). */
static bool memory_value(const urdos_der_item *item, uint32_t *v)
{
    uint32_t i;

    if (item->length != 2u && item->length != 4u) {
        return false;
    }
    *v = 0u;
    for (i = 0u; i < item->length; i++) {
        *v = (*v << 8) | item->value[i];
    }
    return true;
}

/* The members of 'A1' (Table 4-3 and page 24: "At least one occurrence of sub-tag '4F'", a second one "may be present"). */
static bool request_read(const urdos_der_item *a1, elf_data *x)
{
    urdos_der_item item;
    size_t at = 0u;
    urdos_der_in_status s;

    while ((s = urdos_der_in_next(a1->value, a1->length, &at, &item)) == URDOS_DER_IN_ITEM) {
        if (item.tag == TAG_AID) {
            if (item.length < AID_MIN || item.length > URDOS_ELF_AID_MAX || x->new_aid != NULL) {
                return false;
            }
            if (x->old_aid == NULL) {
                x->old_aid = item.value;
                x->old_aid_len = (uint8_t)item.length;
            } else {
                x->new_aid = item.value;
                x->new_aid_len = (uint8_t)item.length;
            }
        } else if (item.tag == TAG_OPTIONS) {
            if (item.length != 1u || x->options_given) {
                return false;
            }
            x->options_given = true;
            x->options = item.value[0];
        } else if (item.tag == TAG_MIN_VERSION) {
            if (item.length != 2u || x->min_given) {
                return false;
            }
            x->min_given = true;
            x->min_major = item.value[0];
            x->min_minor = item.value[1];
        } else if (item.tag == TAG_VOLATILE) {
            if (x->volatile_given || !memory_value(&item, &x->volatile_min)) {
                return false;
            }
            x->volatile_given = true;
        } else if (item.tag == TAG_NON_VOLATILE) {
            if (x->non_volatile_given || !memory_value(&item, &x->non_volatile_min)) {
                return false;
            }
            x->non_volatile_given = true;
        } else {
            return false;
        }
    }
    return s == URDOS_DER_IN_END && x->old_aid != NULL;
}

/*
 * Table 4-3 whole, with page 24's and 25's presence rules that the data field alone decides: 'A1' iff P1 b1 ([start]);
 * '9E' only in a [start] whose P1 b5 is 0 (the last request); 'B6' and '82' only beside 'A1'; each top tag once.
 * Whether '9E' has to be there is the domain's (Delegated Management) and is decided by the caller.
 */
static bool data_read(const uint8_t *d, size_t len, bool start, bool last, elf_data *x)
{
    urdos_der_item item;
    size_t at = 0u;
    urdos_der_in_status s;

    memset(x, 0, sizeof(*x));
    if (len == 0u) {
        return !start;
    }
    while ((s = urdos_der_in_next(d, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        if (item.tag == TAG_REQUEST) {
            if (x->request_given || !start || item.whole_length > REQUEST_MAX || !request_read(&item, x)) {
                return false;
            }
            x->request_given = true;
            x->request = item.whole;
            x->request_len = item.whole_length;
        } else if (item.tag == TAG_DIGEST) {
            if (x->digest_given || item.length != URDOS_ELF_DIGEST_LEN || !start) {
                return false;
            }
            x->digest_given = true;
            x->digest = item.value;
            x->digest_tlv = item.whole;
            x->digest_tlv_len = item.whole_length;
        } else if (item.tag == TAG_CRT) {
            const uint8_t *id = NULL;
            size_t id_len = 0u;

            if (x->crt != NULL || !start) {
                return false;
            }
            x->crt = item.whole;
            x->crt_len = item.whole_length;
            if (urdos_token_id_of(item.whole, item.whole_length, &id, &id_len)) {
                x->token_id = id;
                x->token_id_len = id_len;
            }
        } else if (item.tag == TAG_TOKEN) {
            /* Page 25: "Tag '9E' shall be present if P1.b1=1 and P1.b5=0 ... otherwise it shall be absent"; it is last. */
            if (x->token != NULL || !start || !last || item.length == 0u) {
                return false;
            }
            x->token = item.value;
            x->token_len = item.length;
        } else {
            return false;
        }
        /* Nothing follows the token: Table 4-5 is over what precedes it. */
        if (x->token != NULL && at != len) {
            return false;
        }
    }
    return s == URDOS_DER_IN_END && (!start || x->request_given);
}

/* ---- the response (Tables 4-6 and 4-7) ---- */

static uint8_t response[RESPONSE_MAX];

/* A length of Table 4-6: one octet to '7F', '81 xx' to 'FF', '82 xx xx' above (the info's). */
static size_t put_length(uint8_t *out, size_t len)
{
    if (len < 0x80u) {
        out[0] = (uint8_t)len;
        return 1u;
    }
    if (len <= 0xFFu) {
        out[0] = 0x81u;
        out[1] = (uint8_t)len;
        return 2u;
    }
    out[0] = 0x82u;
    out[1] = (uint8_t)(len >> 8);
    out[2] = (uint8_t)len;
    return 3u;
}

/* One 'A1' of Table 4-7, written from the end; `full` with the AIDs and the options. */
static void info_one(urdos_der_out *w, uint8_t status, const urdos_elf_request *q, uint8_t options, bool full)
{
    size_t mark = urdos_der_out_mark(w);

    if (full) {
        urdos_der_out_value(w, TAG_OPTIONS, &options, 1u);
        if (!same_aid(q->new_aid, q->new_aid_len, q->old_aid, q->old_aid_len)) {
            urdos_der_out_value(w, TAG_AID, q->new_aid, q->new_aid_len);
        }
        urdos_der_out_value(w, TAG_AID, q->old_aid, q->old_aid_len);
    }
    urdos_der_out_value(w, TAG_STATUS, &status, 1u);
    urdos_der_out_head(w, TAG_REQUEST, mark);
}

/*
 * The response data of Table 4-6 into `response`: the confirmation (absent: its length '00'), then the session info.
 * Page 27: with [status] and a session, one 'A1' per request with '90', the '4F's and '80'; otherwise one 'A1' with '90'.
 */
static size_t response_of(const urdos_elf_record *rec, bool status_command, const uint8_t *confirmation, size_t confirmation_len)
{
    uint8_t info[URDOS_ELF_REQUESTS_MAX * 64u + 8u];
    urdos_der_out w;
    const uint8_t *data;
    size_t info_len = 0u;
    size_t at = 0u;
    uint8_t r;

    urdos_der_out_begin(&w, info, sizeof(info));
    if (status_command && rec->status != (uint8_t)URDOS_ELF_NO_UPGRADE_SESSION && rec->requests != 0u) {
        for (r = rec->requests; r > 0u; r--) {
            info_one(&w, rec->status, &rec->request[r - 1u], rec->options, true);
        }
    } else {
        info_one(&w, rec->status, NULL, 0u, false);
    }
    data = urdos_der_out_data(&w, &info_len);
    if (data == NULL || confirmation_len > URDOS_CONFIRMATION_MAX) {
        return 0u;
    }
    at += put_length(&response[at], confirmation_len);
    if (confirmation_len != 0u) {
        memcpy(&response[at], confirmation, confirmation_len);
        at += confirmation_len;
    }
    at += put_length(&response[at], info_len);
    memcpy(&response[at], data, info_len);
    at += info_len;
    return at;
}

/*
 * The response of `rec` sent: what fits the transport's room in `resp`, the rest behind it for GET RESPONSE (page 27:
 * "If the response exceeds 256 bytes, it shall be chained as described in section 11.1.5.2 of [GPCS] using the '61xx'
 * status word").
 */
static void respond(urdos_card *card, const urdos_sd_call *call, urdos_response *resp, const urdos_elf_record *rec, bool status_command,
                    const uint8_t *confirmation, size_t confirmation_len)
{
    size_t len = response_of(rec, status_command, confirmation, confirmation_len);
    size_t first = len;

    if (first > call->response_room) {
        first = call->response_room;
    }
    memcpy(resp->buf, response, first);
    resp->len = (uint16_t)first;
    if (len > first) {
        urdos_pending_more(card, &response[first], (uint16_t)(len - first));
    }
}

/* ---- the confirmation (clause 4.1.3.2) ---- */

/*
 * Page 27: "The Upgrade Confirmation shall be present if the Security Domain processing this command has the Delegated
 * Management privilege and the ELF Upgrade Session is in the UPGRADE_COMPLETED state"; Table 4-9: the receipt over the
 * Confirmation Data (urdos_receipt_confirm) followed by the digest's length and the digest of the last [start].
 */
static size_t confirmation_of(urdos_card *card, const urdos_sd_call *call, const urdos_elf_record *rec, uint8_t *out, size_t room)
{
    urdos_fs *fs = urdos_domain_fs(card, call->platform);
    urdos_sd me;
    uint8_t data[1u + URDOS_ELF_DIGEST_LEN];
    uint8_t generator = 0u;
    bool any = false;
    size_t len = 0u;

    if (rec->status != (uint8_t)URDOS_ELF_UPGRADE_COMPLETED || fs == NULL || !urdos_sd_read(fs, call->domain, &me) ||
        !urdos_privilege_held(me.privileges, (uint32_t)URDOS_PRIV_DELEGATED_MANAGEMENT)) {
        return 0u;
    }
    if (urdos_receipt_ready(fs, call->domain, &any, &generator) != URDOS_SW_OK) {
        return 0u;
    }
    data[0] = URDOS_ELF_DIGEST_LEN;
    memcpy(&data[1], rec->digest, URDOS_ELF_DIGEST_LEN);
    if (urdos_receipt_confirm(fs, any, generator, data, sizeof(data), rec->token_id, rec->token_id_len, out, room, &len) != URDOS_SW_OK) {
        return 0u;
    }
    return len;
}

/* ---- [start]: the checks of clause 3.2.1 (page 11) for one request ---- */

/* Whether the load file at `e` is imported by a load file of the owner that is not one of `except` (old AIDs). */
static bool imported_by_other(urdos_card *card, uint16_t owner, const urdos_load_file_record *e, const urdos_elf_request *except, uint8_t n,
                              const uint8_t *extra, uint8_t extra_len, bool *damaged)
{
    urdos_area *pkg = urdos_applet_rt_area(card, owner, URDOS_AREA_PACKAGE);
    urdos_load_file_record other;
    uint16_t importers = 0u;
    uint8_t place = URDOS_LOAD_FILES_MAX;
    uint8_t q;

    *damaged = false;
    /* The entry's place in the owner's registry. */
    for (q = 0u; pkg != NULL && q < URDOS_LOAD_FILES_MAX; q++) {
        if (urdos_applet_rt_load_file_at(pkg, q, &other) && other.id == e->id) {
            place = q;
        }
    }
    /* The runtime's answer (urdos/applet_rt.h): one bit for each load file of the owner that imports it. */
    if (pkg == NULL || place == URDOS_LOAD_FILES_MAX || !urdos_applet_rt_load_file_importers(card, pkg, place, &importers)) {
        *damaged = true;
        return false;
    }
    if ((importers & URDOS_LOAD_FILE_IMPORTER_UNPLACED) != 0u) {
        return true;
    }
    for (q = 0u; q < URDOS_LOAD_FILES_MAX; q++) {
        bool in_session = false;
        uint8_t j;

        if ((importers & (1u << q)) == 0u) {
            continue;
        }
        /* The importer: one being upgraded in the same session goes in the same deletion (page 26, Library ELFs). */
        if (urdos_applet_rt_load_file_at(pkg, q, &other)) {
            for (j = 0u; j < n; j++) {
                in_session = in_session || same_aid(other.aid, other.aid_len, except[j].old_aid, except[j].old_aid_len);
            }
            in_session = in_session || same_aid(other.aid, other.aid_len, extra, extra_len);
        }
        if (!in_session) {
            return true;
        }
    }
    return false;
}

/* The domain's file system and its record; false for none. */
static bool me_of(urdos_card *card, const urdos_sd_call *call, urdos_sd *me)
{
    urdos_fs *fs = urdos_domain_fs(card, call->platform);

    return fs != NULL && urdos_sd_read(fs, call->domain, me);
}

/*
 * The checks of page 11 on one ELF Upgrade Request and its record made: the old ELF version in the owner's registry,
 * the domain allowed to delete it (GPCS v2.4 clause 9.5.3 as DELETE [P2 '80'] asks it), its version against '81', no
 * load file outside the session importing it, no instance of it selected or suspended, a new ELF version already there
 * conforming to clause 3.2.4.1 with no instance, 'C7' and 'C8' against what is free.
 */
static urdos_sw request_check(urdos_card *card, const urdos_sd_call *call, uint16_t owner, const elf_data *x, urdos_elf_request *q)
{
    urdos_load_file_record old;
    urdos_load_file_record fresh;
    urdos_applet_record e;
    urdos_area *pkg = urdos_applet_rt_area(card, owner, URDOS_AREA_PACKAGE);
    urdos_sd me;
    bool damaged = false;
    uint8_t i;
    uint8_t m;

    memset(q, 0, sizeof(*q));
    if (!me_of(card, call, &me) || pkg == NULL) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (!urdos_elf_load_file(card, owner, x->old_aid, x->old_aid_len, &old)) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    /* GPCS v2.4 clause 9.5.3: the domain the ELF is associated with, or one with Global Delete. */
    if (!same_aid(old.sd_aid, old.sd_aid_len, me.aid, me.aid_len) && !urdos_privilege_held(me.privileges, (uint32_t)URDOS_PRIV_GLOBAL_DELETE)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Page 11: "the version number of the old ELF version ... is lower than the specified minimum" ('6401'). */
    if (x->min_given && (old.major < x->min_major || (old.major == x->min_major && old.minor < x->min_minor))) {
        return (urdos_sw)URDOS_ELF_SW_VERSION_TOO_LOW;
    }
    /* Page 11: "Static dependencies exist that would prevent the old ELF version from being deleted". */
    if (imported_by_other(card, owner, &old, pending.request, pending.count, x->old_aid, x->old_aid_len, &damaged) || damaged) {
        return damaged ? URDOS_SW_EXEC_MEMORY_PROBLEM : URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    q->old_aid_len = x->old_aid_len;
    memcpy(q->old_aid, x->old_aid, x->old_aid_len);
    if (x->new_aid != NULL) {
        q->new_aid_len = x->new_aid_len;
        memcpy(q->new_aid, x->new_aid, x->new_aid_len);
    } else {
        /* Page 25: "the ELF Upgrade Session shall assume that the new ELF version will have the same AID". */
        q->new_aid_len = x->old_aid_len;
        memcpy(q->new_aid, x->old_aid, x->old_aid_len);
    }
    q->min_given = x->min_given;
    q->min_major = x->min_major;
    q->min_minor = x->min_minor;
    q->old_major = old.major;
    q->old_minor = old.minor;
    q->sd_aid_len = old.sd_aid_len;
    memcpy(q->sd_aid, old.sd_aid, old.sd_aid_len);
    if (old.modules > URDOS_ELF_MODULES_MAX) {
        return (urdos_sw)URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    q->modules = old.modules;
    for (m = 0u; m < old.modules; m++) {
        if (!urdos_applet_rt_load_file_module(pkg, &old, m, q->module[m], &q->module_len[m])) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    /* Page 11: "Any Application instance created from the old ELF version is currently selected (on any logical channel) or suspended". */
    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
        if (urdos_applet_rt_applet_at(card, owner, i, &e) && same_aid(e.load_file_aid, e.load_file_aid_len, old.aid, old.aid_len) &&
            (urdos_applet_rt_applet_active(card, owner, e.instance, 0xFFu) || urdos_applet_rt_instance_active(card, e.instance))) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
    }
    /* Page 11: "The new ELF version is already present on the card (i.e. with an AID other than the old ELF version)". */
    if (!same_aid(q->new_aid, q->new_aid_len, q->old_aid, q->old_aid_len) && urdos_elf_load_file(card, owner, q->new_aid, q->new_aid_len, &fresh)) {
        /* Clause 3.2.4.1: "associated with the same Security Domain" ('6402'), "at least the same Application modules" ('6403'). */
        if (!same_aid(fresh.sd_aid, fresh.sd_aid_len, old.sd_aid, old.sd_aid_len)) {
            return (urdos_sw)URDOS_ELF_SW_WRONG_DOMAIN;
        }
        for (m = 0u; m < q->modules; m++) {
            uint8_t k;
            bool has = false;

            for (k = 0u; k < fresh.modules && !has; k++) {
                uint8_t aid[URDOS_APPLET_AID_MAX];
                uint8_t aid_len = 0u;

                has = urdos_applet_rt_load_file_module(pkg, &fresh, k, aid, &aid_len) && same_aid(aid, aid_len, q->module[m], q->module_len[m]);
            }
            if (!has) {
                return (urdos_sw)URDOS_ELF_SW_MISSING_MODULES;
            }
        }
        /* "Application instances have already been created from the new ELF version". */
        for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
            if (urdos_applet_rt_applet_at(card, owner, i, &e) && same_aid(e.load_file_aid, e.load_file_aid_len, fresh.aid, fresh.aid_len)) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
        }
    }
    /*
     * Page 25: "'C7' and 'C8' specify the minimum amount of volatile memory and non-volatile memory ... available on the
     * card at the time this command is received": the volatile memory is what the runtime's transient arena still has;
     * the non-volatile memory the owner's package area and heap can still take, each no more than the platform's pages.
     */
    if (x->volatile_given || x->non_volatile_given) {
        uint32_t nv = urdos_sd_load_room_left(card, owner, URDOS_AREA_PACKAGE, 0u) + urdos_sd_load_room_left(card, owner, URDOS_AREA_HEAP, 0u);
        uint32_t pages = (uint32_t)urdos_platform_room_pages(card->platform) * card->platform->unit;
        uint32_t vol = urdos_applet_rt_volatile_available(card);

        if (pages < nv) {
            nv = pages;
        }
        if ((x->volatile_given && vol < x->volatile_min) || (x->non_volatile_given && nv < x->non_volatile_min)) {
            return URDOS_SW_NOT_ENOUGH_MEMORY;
        }
    }
    return URDOS_SW_OK;
}

/* The instances of the requests' old ELF versions, in historical order (clause 3.2.2), into the record with their Registry Data. */
static urdos_sw instances_saved(urdos_card *card, urdos_elf_record *rec)
{
    urdos_applet_record e;
    uint8_t i;
    uint8_t r;
    uint8_t n = 0u;

    for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
        if (!urdos_applet_rt_applet_at(card, rec->owner, i, &e)) {
            continue;
        }
        for (r = 0u; r < rec->requests; r++) {
            urdos_elf_saved *s;

            if (!same_aid(e.load_file_aid, e.load_file_aid_len, rec->request[r].old_aid, rec->request[r].old_aid_len)) {
                continue;
            }
            if (n >= URDOS_ELF_SAVED_MAX || e.system_len > URDOS_ELF_SYSTEM_MAX || e.provider_len > URDOS_ELF_PROVIDER_MAX ||
                e.implicit_count > URDOS_ELF_IMPLICIT_MAX) {
                return URDOS_SW_NOT_ENOUGH_MEMORY;
            }
            s = &rec->saved[n];
            memset(s, 0, sizeof(*s));
            s->request = r;
            s->sequence = urdos_applet_rt_applet_sequence(card, rec->owner, e.instance);
            s->aid_len = e.aid_len;
            memcpy(s->aid, e.aid, e.aid_len);
            s->module_len = e.module_aid_len;
            memcpy(s->module, e.module_aid, e.module_aid_len);
            s->sd_aid_len = e.sd_aid_len;
            memcpy(s->sd_aid, e.sd_aid, e.sd_aid_len);
            s->life_cycle = e.life_cycle;
            memcpy(s->privileges, e.privileges, 3u);
            s->implicit_count = e.implicit_count;
            memcpy(s->implicit, e.implicit, e.implicit_count);
            s->quota = e.quota;
            s->volatile_quota = e.volatile_quota;
            s->provider_len = e.provider_len;
            memcpy(s->provider, e.provider, e.provider_len);
            s->system_len = e.system_len;
            memcpy(s->system, e.system, e.system_len);
            n++;
        }
    }
    /* Historical order: by the sequence of installation (insertion sort, at most URDOS_ELF_SAVED_MAX). */
    for (i = 1u; i < n; i++) {
        uint8_t j = i;

        while (j > 0u && rec->saved[j - 1u].sequence > rec->saved[j].sequence) {
            urdos_elf_saved t = rec->saved[j];

            rec->saved[j] = rec->saved[j - 1u];
            rec->saved[j - 1u] = t;
            j--;
        }
    }
    rec->saved_count = n;
    return URDOS_SW_OK;
}

/* SHA-256 over the 'A1' TLVs kept (page 25). */
static bool requests_read(void *ctx, uint32_t at, uint8_t *out, uint16_t len)
{
    (void)ctx;
    if (at + len > pending.requests_len) {
        return false;
    }
    memcpy(out, &pending.requests[at], len);
    return true;
}

/* Table 4-5's octets: P1, P2, the Lc before the token, the last 'A1', '82' and 'B6' whole, for urdos_token_verify. */
static urdos_sw token_check(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, const elf_data *x)
{
    uint8_t data[REQUEST_MAX + 2u + URDOS_ELF_DIGEST_LEN + 255u];
    size_t len = 0u;
    urdos_fs *fs = urdos_domain_fs(card, call->platform);

    if (x->request_len + x->digest_tlv_len + x->crt_len > sizeof(data) || fs == NULL) {
        return URDOS_SW_INCORRECT_DATA;
    }
    memcpy(&data[len], x->request, x->request_len);
    len += x->request_len;
    if (x->digest_tlv != NULL) {
        memcpy(&data[len], x->digest_tlv, x->digest_tlv_len);
        len += x->digest_tlv_len;
    }
    if (x->crt != NULL) {
        memcpy(&data[len], x->crt, x->crt_len);
        len += x->crt_len;
    }
    return urdos_token_verify(fs, call->domain, (uint8_t)(cmd->p1 & (uint8_t)~URDOS_ELF_P1_CHAIN), cmd->p2, data, len, x->token, x->token_len,
                              x->token_id, x->token_id_len, 0u);
}

/* The status the session ends a command in: a completed one is reported once (page 28) and goes. */
static void reported(urdos_card *card, urdos_elf_record *rec)
{
    if (rec->status == (uint8_t)URDOS_ELF_UPGRADE_COMPLETED && card->platform != NULL) {
        /* NO_UPGRADE_SESSION: the item goes (urdos_elf_record_write). */
        (void)urdos_platform_put(card->platform, URDOS_PLATFORM_ELF_UPGRADE, NULL, 0u);
    }
}

static urdos_sw start(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp, urdos_elf_record *rec)
{
    bool last = (cmd->p1 & URDOS_ELF_P1_MORE_REQUESTS) == 0u;
    urdos_sd me;
    elf_data x;
    uint16_t owner = 0u;
    urdos_sw sw;
    uint8_t options;
    bool delegated;

    if (!me_of(card, call, &me) || !urdos_sd_load_owner(card, call->platform, &owner)) {
        pending_drop();
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* GPCS v2.4 Table 11-1: a domain with Authorized or Delegated Management, as DELETE and LOAD. */
    delegated = urdos_privilege_held(me.privileges, (uint32_t)URDOS_PRIV_DELEGATED_MANAGEMENT);
    if (!delegated && !urdos_privilege_held(me.privileges, (uint32_t)URDOS_PRIV_AUTHORIZED_MANAGEMENT)) {
        pending_drop();
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Page 23: with a session other than NO_UPGRADE_SESSION "an error status shall be returned" ('6900'), but UPGRADE_COMPLETED is closed. */
    if (rec->status == (uint8_t)URDOS_ELF_UPGRADE_COMPLETED) {
        reported(card, rec);
        memset(rec, 0, sizeof(*rec));
    } else if (rec->status != (uint8_t)URDOS_ELF_NO_UPGRADE_SESSION) {
        pending_drop();
        return (urdos_sw)URDOS_ELF_SW_SESSION_ONGOING;
    }
    /* A [start] goes on with the requests of its domain and channel; anything else begins anew. */
    if (pending.open && (pending.channel != card->channel || pending.domain != call->domain || pending.platform != call->platform || pending.owner != owner)) {
        pending_drop();
    }
    if (!data_read(cmd->data, cmd->data_len, true, last, &x)) {
        pending_drop();
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Table 4-4: b1 "Legacy. Shall be set to 0"; the RFU bits zero. Page 26: "the exact same options ... for each". */
    options = x.options_given ? x.options : 0u;
    if ((options & (uint8_t)~URDOS_ELF_OPTIONS_KNOWN) != 0u || (pending.open && pending.count != 0u && pending.options != options)) {
        pending_drop();
        return URDOS_SW_INCORRECT_DATA;
    }
    /* The same old ELF twice in one session is no request of its own. */
    {
        uint8_t i;

        for (i = 0u; i < pending.count; i++) {
            if (same_aid(pending.request[i].old_aid, pending.request[i].old_aid_len, x.old_aid, x.old_aid_len)) {
                pending_drop();
                return URDOS_SW_INCORRECT_DATA;
            }
        }
    }
    if (pending.count >= URDOS_ELF_REQUESTS_MAX || (size_t)pending.requests_len + x.request_len > sizeof(pending.requests)) {
        pending_drop();
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    /*
     * Page 25: "Tag '9E' shall be present if P1.b1=1 and P1.b5=0 ... and the Security Domain processing this command has the
     * Delegated Management privilege; otherwise it shall be absent": a rule of the data field, before the request's checks.
     */
    if (last && (x.token != NULL) != delegated) {
        pending_drop();
        return URDOS_SW_INCORRECT_DATA;
    }
    sw = request_check(card, call, owner, &x, &pending.request[pending.count]);
    if (sw != URDOS_SW_OK) {
        pending_drop();
        return sw;
    }
    pending.open = true;
    pending.channel = card->channel;
    pending.domain = call->domain;
    pending.platform = call->platform;
    pending.owner = owner;
    pending.options = options;
    memcpy(&pending.requests[pending.requests_len], x.request, x.request_len);
    pending.requests_len = (uint16_t)(pending.requests_len + x.request_len);
    pending.count++;
    if (!last) {
        /* Not yet started (page 23): the response reports NO_UPGRADE_SESSION. */
        respond(card, call, resp, rec, false, NULL, 0u);
        return URDOS_SW_OK;
    }
    /*
     * The last request: page 25, "Tag '9E' shall be present if ... the Security Domain processing this command has the
     * Delegated Management privilege; otherwise it shall be absent"; "Tag '82' ... shall be present when tag '9E' is present
     * and more than one ELF is being upgraded"; the digest compared, and a mismatch aborts the session.
     */
    if (x.token != NULL && pending.count > 1u && !x.digest_given) {
        pending_drop();
        return URDOS_SW_INCORRECT_DATA;
    }
    if (x.digest_given) {
        uint8_t digest[URDOS_SHA256_LEN];

        if (!urdos_sha256_read(requests_read, NULL, pending.requests_len, digest)) {
            pending_drop();
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        if (!urdos_same_octets(digest, x.digest, URDOS_SHA256_LEN)) {
            pending_drop();
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    if (delegated) {
        bool any = false;
        uint8_t generator = 0u;
        urdos_fs *fs = urdos_domain_fs(card, call->platform);

        sw = token_check(card, call, cmd, &x);
        /* GPCS v2.4 section C.1.1.2: the operation fails before anything changes when the receipt key is absent. */
        if (sw == URDOS_SW_OK && fs != NULL) {
            sw = urdos_receipt_ready(fs, call->domain, &any, &generator);
        }
        if (sw != URDOS_SW_OK) {
            pending_drop();
            return sw;
        }
    }
    /* Deemed started: the record from the requests, then the Saving Phase. */
    memset(rec, 0, sizeof(*rec));
    rec->status = (uint8_t)URDOS_ELF_INTERRUPTED_SAVING;
    rec->step = (uint8_t)URDOS_ELF_STEP_SAVING;
    rec->options = pending.options;
    rec->requests = pending.count;
    rec->domain = call->domain;
    rec->platform = call->platform;
    rec->owner = owner;
    memcpy(rec->request, pending.request, sizeof(rec->request));
    if (delegated) {
        rec->flags = (uint8_t)(rec->flags | URDOS_ELF_RECORD_DELEGATED);
    }
    if (x.digest_given) {
        /* Table 4-9: "the one read from tag '82' found in the last (or only) MANAGE ELF UPGRADE [start] command". */
        memcpy(rec->digest, x.digest, URDOS_ELF_DIGEST_LEN);
        rec->flags = (uint8_t)(rec->flags | URDOS_ELF_RECORD_DIGEST);
    }
    if (x.token_id != NULL && x.token_id_len <= URDOS_ELF_TOKEN_ID_MAX) {
        rec->token_id_len = (uint8_t)x.token_id_len;
        memcpy(rec->token_id, x.token_id, x.token_id_len);
    }
    pending_drop();
    sw = instances_saved(card, rec);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (!urdos_elf_commit_step(card, rec)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    sw = urdos_elf_run_saving(card, rec);
    if (sw == URDOS_SW_OK && rec->status == (uint8_t)URDOS_ELF_WAITING_RESTORE && (rec->options & URDOS_ELF_OPTION_AUTO_RESTORE) != 0u) {
        /* B.5 with b3: "the entire upgrade session can fit in a single APDU command". */
        sw = urdos_elf_run_restore(card, rec);
    }
    if ((sw & 0xFF00u) == 0x9000u || (sw & 0xFF00u) == 0x6200u) {
        uint8_t confirmation[URDOS_CONFIRMATION_MAX];
        size_t confirmation_len = confirmation_of(card, call, rec, confirmation, sizeof(confirmation));

        respond(card, call, resp, rec, false, confirmation, confirmation_len);
        reported(card, rec);
    }
    return sw;
}

uint8_t urdos_elf_session_of(urdos_card *card, const uint8_t *aid, uint8_t aid_len, bool *names)
{
    uint8_t status;
    uint8_t r;

    *names = false;
    if (!urdos_elf_record_read(card, &probe)) {
        urdos_wipe(&probe, sizeof(probe));
        return (uint8_t)URDOS_ELF_NO_UPGRADE_SESSION;
    }
    status = probe.status;
    for (r = 0u; r < probe.requests && r < URDOS_ELF_REQUESTS_MAX; r++) {
        if (same_aid(probe.request[r].old_aid, probe.request[r].old_aid_len, aid, aid_len) ||
            same_aid(probe.request[r].new_aid, probe.request[r].new_aid_len, aid, aid_len)) {
            *names = true;
        }
    }
    urdos_wipe(&probe, sizeof(probe));
    return status;
}

static urdos_sw resume(urdos_card *card, const urdos_sd_call *call, urdos_response *resp, urdos_elf_record *rec)
{
    urdos_sw sw = URDOS_SW_OK;
    uint8_t confirmation[URDOS_CONFIRMATION_MAX];
    size_t confirmation_len;

    switch (rec->status) {
    case URDOS_ELF_INTERRUPTED_SAVING:
    case URDOS_ELF_INTERRUPTED_CLEANUP:
    case URDOS_ELF_INTERRUPTED_DELETE:
        /* Page 14: "A MANAGE ELF UPGRADE [resume] command may be sent to resume the Saving Phase". */
        sw = urdos_elf_run_saving(card, rec);
        break;
    case URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE:
    case URDOS_ELF_WAITING_RESTORE_FAILED:
        /* Page 15: "If the new ELF version(s) is (are) not present yet, nothing is done"; present: the Restore Phase starts. */
        if (urdos_elf_expected_present(card, rec)) {
            sw = urdos_elf_run_restore(card, rec);
        }
        break;
    case URDOS_ELF_WAITING_RESTORE:
    case URDOS_ELF_INTERRUPTED_INSTALL:
    case URDOS_ELF_INTERRUPTED_RESTORE:
    case URDOS_ELF_INTERRUPTED_CONSOLIDATE:
        /* Page 17 and 18: the Restore Phase from the sequence and instance it reached. */
        sw = urdos_elf_run_restore(card, rec);
        break;
    default:
        /* NO_UPGRADE_SESSION and UPGRADE_COMPLETED: the status alone (Annex C.4). */
        break;
    }
    if ((sw & 0xFF00u) == 0x9000u || (sw & 0xFF00u) == 0x6200u) {
        confirmation_len = confirmation_of(card, call, rec, confirmation, sizeof(confirmation));
        respond(card, call, resp, rec, false, confirmation, confirmation_len);
        reported(card, rec);
    }
    return sw;
}

static urdos_sw dispatch(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp, urdos_elf_p1_row role)
{
    urdos_elf_record *rec = &probe;
    elf_data x;
    urdos_sw sw = URDOS_SW_OK;

    if (!urdos_elf_record_read(card, rec)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* Page 26: any MANAGE ELF UPGRADE before the resumption scheduled by b8 discards it. */
    rec->flags = (uint8_t)(rec->flags & (uint8_t)~URDOS_ELF_RECORD_RESUME_DUE);
    urdos_elf_discard_resumption();
    if (role == URDOS_ELF_P1_START_LAST || role == URDOS_ELF_P1_START_MORE) {
        return start(card, call, cmd, resp, rec);
    }
    /* Any other role ends the requests of a session not yet started. */
    pending_drop();
    if (!data_read(cmd->data, cmd->data_len, false, false, &x)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    switch (role) {
    case URDOS_ELF_P1_RESUME:
        return resume(card, call, resp, rec);
    case URDOS_ELF_P1_RECOVERY:
        /* Page 24: "If the upgrade session status is other than WAITING_EXECUTABLE_LOAD_FILE, then an error status"; once (page 18). */
        if (rec->status != (uint8_t)URDOS_ELF_WAITING_EXECUTABLE_LOAD_FILE || (rec->flags & URDOS_ELF_RECORD_RECOVERY) != 0u) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        sw = urdos_elf_run_recovery(card, rec);
        break;
    case URDOS_ELF_P1_ABORT:
        /* Page 24: "If the upgrade session status is NO_UPGRADE_SESSION or UPGRADE_COMPLETED, then an error status". */
        if (rec->status == (uint8_t)URDOS_ELF_NO_UPGRADE_SESSION || rec->status == (uint8_t)URDOS_ELF_UPGRADE_COMPLETED) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        sw = urdos_elf_run_abort(card, rec);
        break;
    default:
        /* [status]: "At any time" (clause 3.3). */
        if ((sw & 0xFF00u) == 0x9000u) {
            uint8_t confirmation[URDOS_CONFIRMATION_MAX];
            size_t confirmation_len = confirmation_of(card, call, rec, confirmation, sizeof(confirmation));

            respond(card, call, resp, rec, true, confirmation, confirmation_len);
            reported(card, rec);
        }
        return sw;
    }
    if ((sw & 0xFF00u) == 0x9000u || (sw & 0xFF00u) == 0x6200u) {
        respond(card, call, resp, rec, false, NULL, 0u);
    }
    return sw;
}

static bool class_taken(uint8_t cla)
{
    static const struct {
        uint8_t low;
        uint8_t high;
    } rows[] = {
#define URDOS_ELF_CLA_ROW(code, low, high, meaning) { low, high },
        URDOS_ELF_COMMAND_TABLE(URDOS_ELF_CLA_ROW)
#undef URDOS_ELF_CLA_ROW
    };

    /* Table 4-1's three CLA rows (the first three of the list). */
    return (cla >= rows[0].low && cla <= rows[0].high) || (cla >= rows[1].low && cla <= rows[1].high) ||
           (cla >= rows[2].low && cla <= rows[2].high);
}

urdos_sw urdos_sd_manage_elf_upgrade(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    urdos_elf_p1_row role = urdos_elf_p1_role(cmd->p1);
    urdos_command whole;
    urdos_sw sw = URDOS_SW_OK;

    resp->len = 0u;
    if (!urdos_elf_upgrade_on()) {
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    if (!class_taken(cmd->cla)) {
        urdos_sd_chain_done(card);
        return URDOS_SW_CLA_NOT_SUPPORTED;
    }
    /*
     * Clause 4.1.1: "only within a Secure Channel Session"; the level EXTERNAL AUTHENTICATE gave (GPCS v2.4 Table 11-2).
     * Or the virtual I/O of a verified SEMS script, whose level is AUTHENTICATED for a Target that trusts it (GP Amendment
     * I v1.2 clause 4.7.1.2), as SEMS_INSTALL_FOR_LOAD and SEMS_APDU forward MANAGE ELF UPGRADE (clauses 7.4.2, 7.7.1).
     */
    if ((call->transport != URDOS_SD_BY_SCP03 && call->transport != URDOS_SD_BY_SEMS) || !urdos_sd_authenticated(call)) {
        urdos_sd_chain_done(card);
        pending_drop();
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* Clause 4.1.2.2: "P2 shall be set to '00'"; Table 4-2's RFU bits and a P1 it has no row for (GPCS clause 11.1.3: '6A86'). */
    if (cmd->p2 != 0u || role == URDOS_ELF_P1_COUNT) {
        urdos_sd_chain_done(card);
        pending_drop();
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (urdos_sd_chain_take(card, call, cmd, &whole, &sw)) {
        return sw;
    }
    sw = dispatch(card, call, &whole, resp, role);
    urdos_wipe(&probe, sizeof(probe));
    urdos_sd_chain_done(card);
    return sw;
}

/* ---- power-up (pages 14 and 26) ---- */

static bool resumption_due;

void urdos_elf_discard_resumption(void)
{
    resumption_due = false;
}

void urdos_elf_power_up(urdos_card *card)
{
    urdos_elf_record *rec = &probe;

    pending_drop();
    resumption_due = false;
    /*
     * Page 14: "If the deletion ... has already started, then it shall automatically restart and complete upon next
     * power up". The Deletion Sequence is one transaction here (core/src/elf_upgrade_run.c), so a cut leaves it whole
     * or not begun: nothing is left to complete. Page 26, b8: "the ELF Upgrade Process shall try to automatically
     * resume after a power loss": scheduled for the first command after the reset that is not a MANAGE ELF UPGRADE.
     */
    if (urdos_elf_upgrade_on() && urdos_elf_record_read(card, rec) && urdos_elf_interrupted(rec->status) &&
        (rec->options & URDOS_ELF_OPTION_AUTO_RESUME) != 0u) {
        resumption_due = true;
    }
    urdos_wipe(rec, sizeof(*rec));
}

bool urdos_elf_resumption_due(void)
{
    return resumption_due;
}

void urdos_elf_before_command(urdos_card *card, uint8_t ins)
{
    urdos_elf_record *rec = &probe;

    if (!resumption_due) {
        return;
    }
    resumption_due = false;
    if (ins == URDOS_ELF_INS || !urdos_elf_record_read(card, rec) || !urdos_elf_interrupted(rec->status)) {
        urdos_wipe(rec, sizeof(*rec));
        return;
    }
    /* "continue as far as possible (i.e. until completion or next WAITING_XXX state)". */
    if (rec->status == (uint8_t)URDOS_ELF_INTERRUPTED_SAVING || rec->status == (uint8_t)URDOS_ELF_INTERRUPTED_CLEANUP ||
        rec->status == (uint8_t)URDOS_ELF_INTERRUPTED_DELETE) {
        (void)urdos_elf_run_saving(card, rec);
    } else {
        (void)urdos_elf_run_restore(card, rec);
    }
    urdos_wipe(rec, sizeof(*rec));
}

#else /* URDOS_HAS_ELF_UPGRADE */

/*
 * A build without the ELF Upgrade Process. What the rest of the card asks is answered as the
 * switch off answers it (URDOS_ELF_UPGRADE 0): MANAGE ELF UPGRADE is not supported ('6D00', as
 * card.c and core/src/domain.c have it for an instruction they do not know), no session is there,
 * nothing is involved, a LOAD is not refused for it, and nothing is scheduled at power-up.
 */
bool urdos_elf_upgrade_on(void)
{
    return false;
}

uint8_t urdos_elf_session_of(urdos_card *card, const uint8_t *aid, uint8_t aid_len, bool *names)
{
    (void)card;
    (void)aid;
    (void)aid_len;
    *names = false;
    return (uint8_t)URDOS_ELF_NO_UPGRADE_SESSION;
}

void urdos_elf_upgrade_switch(bool on)
{
    (void)on;
}

bool urdos_elf_involved_load_file(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len)
{
    (void)card;
    (void)owner;
    (void)aid;
    (void)aid_len;
    return false;
}

bool urdos_elf_involved_instance(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len)
{
    (void)card;
    (void)owner;
    (void)aid;
    (void)aid_len;
    return false;
}

bool urdos_elf_expected_instance(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len)
{
    (void)card;
    (void)owner;
    (void)aid;
    (void)aid_len;
    return false;
}

bool urdos_elf_involved_domain(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len)
{
    (void)card;
    (void)owner;
    (void)aid;
    (void)aid_len;
    return false;
}

bool urdos_elf_involved_privileges(urdos_card *card, uint16_t owner, const uint8_t privileges[3])
{
    (void)card;
    (void)owner;
    (void)privileges;
    return false;
}

bool urdos_elf_load_allowed(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, uint8_t major, uint8_t minor)
{
    (void)card;
    (void)owner;
    (void)aid;
    (void)aid_len;
    (void)major;
    (void)minor;
    return true;
}

bool urdos_elf_module_expected(urdos_card *card, uint16_t owner, const uint8_t *aid, uint8_t aid_len, const uint8_t *elf_aid, uint8_t elf_len,
                               const uint8_t *sd_aid, uint8_t sd_len)
{
    (void)card;
    (void)owner;
    (void)aid;
    (void)aid_len;
    (void)elf_aid;
    (void)elf_len;
    (void)sd_aid;
    (void)sd_len;
    return false;
}

urdos_sw urdos_sd_manage_elf_upgrade(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    (void)card;
    (void)call;
    (void)cmd;
    resp->len = 0u;
    return URDOS_SW_INS_NOT_SUPPORTED;
}

void urdos_elf_discard_resumption(void)
{
}

void urdos_elf_power_up(urdos_card *card)
{
    (void)card;
}

bool urdos_elf_resumption_due(void)
{
    return false;
}

void urdos_elf_before_command(urdos_card *card, uint8_t ins)
{
    (void)card;
    (void)ins;
}

#endif /* URDOS_HAS_ELF_UPGRADE */
