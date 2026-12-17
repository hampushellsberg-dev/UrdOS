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
 * UrdOS tests: the store, and its behaviour when the power goes at any flash operation; its pages' tag (design row C25),
 * held to tests/store_tag_reference.py, every single-bit change of a page caught, and the card counting what it finds.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "flash_model.h"
#include "store_cipher.h"
#include "support.h"
#include "urdos/store.h"
#include "urdos/wipe.h"

#include "data/store_tag.inc"
#include "data/store_legacy.inc"

#define REF_MAX 8192u
#define MAP_MAX 512u

static flash_model flash;
static uint8_t snapshot[FLASH_MODEL_BYTES];
static uint16_t map[2u * MAP_MAX];
static urdos_store store;

/*
 * A port's cipher with a tag (urdos/store.h): both keys from one key of 256 bits as a chip would hold it, and a value
 * of the format of its own, so that the stream and the tag are not the workstation's.
 */
typedef struct {
    uint8_t key[32];
    uint32_t format;
    bool tag_fails; /* the tag cannot be computed */
} test_seal;

static test_seal seal = {
    { 0x9Au, 0x01u, 0x5Cu, 0x77u, 0xE2u, 0x41u, 0x0Du, 0xB8u, 0x36u, 0xC9u, 0x50u, 0x1Fu, 0xA4u, 0x8Bu, 0x72u, 0x03u,
      0xEEu, 0x19u, 0x64u, 0xD0u, 0x2Bu, 0x95u, 0x48u, 0x7Cu, 0xB1u, 0x0Au, 0xF3u, 0x56u, 0x2Du, 0xC8u, 0x87u, 0x6Eu },
    0x00C25001u, false
};

static bool seal_apply(void *ctx, uint32_t seq, uint16_t ppn, uint16_t lpn, uint8_t *content, uint16_t len)
{
    const test_seal *t = ctx;
    uint8_t key[URDOS_STORE_KEY_LEN];
    bool ok = urdos_store_key(t->key, sizeof(t->key), URDOS_STORE_KEY_CIPHER, key) &&
              urdos_store_aes_ctr(key, sizeof(key), t->format, seq, ppn, lpn, content, len);

    urdos_wipe(key, sizeof(key));
    return ok;
}

static bool seal_tag(void *ctx, uint16_t ppn, const uint8_t *header, const uint8_t *content, uint16_t len, uint8_t *buf)
{
    const test_seal *t = ctx;
    uint8_t key[URDOS_STORE_KEY_LEN];
    bool ok = !t->tag_fails && urdos_store_key(t->key, sizeof(t->key), URDOS_STORE_KEY_TAG, key) &&
              urdos_store_aes_cmac(key, sizeof(key), t->format, ppn, header, content, len, buf);

    urdos_wipe(key, sizeof(key));
    return ok;
}

static const urdos_store_cipher sealed = { &seal, seal_apply, seal_tag };
/* The same cipher without its tag: the pages hidden and not proven. */
static const urdos_store_cipher unproven = { &seal, seal_apply, NULL };

/* The cipher the next geometry's flash is made with: NULL, the pages in clear. */
static const urdos_store_cipher *cipher_now;

/* A plain model of what the store has to hold. */
typedef struct {
    uint8_t committed[REF_MAX];
    uint8_t open[REF_MAX];
    uint32_t size;
    bool in_commit; /* the failure came out of a commit, so the transaction may exist */
} reference;

static uint32_t rng_state;

static uint32_t rng(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}

static bool write_both(reference *ref, uint32_t at, uint32_t len)
{
    uint8_t data[768];
    uint32_t i;

    for (i = 0; i < len; i++) {
        data[i] = (uint8_t)rng();
    }
    memcpy(&ref->open[at], data, len);
    return urdos_store_write(&store, at, data, len);
}

/*
 * Transactions of a few writes each, some with a commit in the middle as a PIN command makes
 * one, some given up, some a single write outside any transaction. False as soon as the store
 * refuses something: with a flash that works that never happens.
 */
static bool workload(reference *ref, uint32_t seed, unsigned transactions)
{
    uint32_t content = store.content;
    unsigned t;

    rng_state = seed | 1u;
    for (t = 0; t < transactions; t++) {
        unsigned kind = rng() % 8u;
        unsigned writes = 1u + rng() % 6u;
        unsigned w;

        ref->in_commit = false;
        memcpy(ref->open, ref->committed, ref->size);
        if (kind == 0u) {
            uint32_t at = rng() % ref->size;
            uint32_t len = 1u + rng() % (3u * content);

            if (len > ref->size - at) {
                len = ref->size - at;
            }
            ref->in_commit = true; /* the write is its own transaction */
            if (!write_both(ref, at, len)) {
                return false;
            }
            memcpy(ref->committed, ref->open, ref->size);
            continue;
        }
        if (!urdos_store_begin(&store)) {
            return false;
        }
        for (w = 0; w < writes; w++) {
            uint32_t at = rng() % ref->size;
            uint32_t len = 1u + rng() % (3u * content);

            if (len > ref->size - at) {
                len = ref->size - at;
            }
            if (!write_both(ref, at, len)) {
                return false;
            }
            if (rng() % 8u == 0u) {
                /* A commit in the middle of a command. */
                ref->in_commit = true;
                if (!urdos_store_commit(&store)) {
                    return false;
                }
                memcpy(ref->committed, ref->open, ref->size);
                ref->in_commit = false;
                if (!urdos_store_begin(&store)) {
                    return false;
                }
            }
        }
        if (kind == 1u) {
            urdos_store_abort(&store);
            continue;
        }
        ref->in_commit = true;
        if (!urdos_store_commit(&store)) {
            return false;
        }
        memcpy(ref->committed, ref->open, ref->size);
    }
    ref->in_commit = false;
    return true;
}

/* Which of the two states the store holds: 0 the one before, 1 the one after, 2 neither. */
static unsigned state_of(const reference *ref)
{
    static uint8_t now[REF_MAX];

    if (!urdos_store_read(&store, 0u, now, ref->size)) {
        return 2u;
    }
    if (memcmp(now, ref->committed, ref->size) == 0) {
        return 0u;
    }
    if (memcmp(now, ref->open, ref->size) == 0) {
        return 1u;
    }
    return 2u;
}

static void geometry(uint16_t program_unit, uint32_t erase_unit, uint32_t units)
{
    flash_model_init(&flash, erase_unit * units, program_unit, erase_unit);
    flash.api.cipher = cipher_now;
}

/* The header of a page of the next geometry's store: format version 3 (A403), eight octets of checksum. */
static uint16_t header_now(void)
{
    return (cipher_now != NULL && cipher_now->tag != NULL) ? URDOS_STORE_HEADER_V3_TAGGED : URDOS_STORE_HEADER_V3;
}

/* What the first part of a run says of itself: whether the pages carry a tag. */
static const char *proof_name(void)
{
    return (cipher_now == NULL) ? "in clear" : (cipher_now->tag == NULL) ? "ciphered" : "ciphered and tagged";
}

/* A power cut is no forgery: a start or a read after one never finds a page whose checksum holds and whose tag does not. */
static bool nothing_forged(const char *what, unsigned long cut, unsigned style)
{
    if (store.forged != 0u || urdos_store_alarm(&store)) {
        CHECK(false);
        printf("  %s: a page whose tag does not hold after a cut at operation %lu, style %u\n", what, cut, style);
        return false;
    }
    return true;
}

/* The version of the format every start of the run under way finds (A403): 3, or a store of before it that stays in its own. */
static uint8_t version_now = URDOS_STORE_VERSION_3;

/* After a power cut: start again without writing, and hold the state before or after the open transaction. */
static bool recover(reference *ref, uint16_t logical, const char *what, unsigned long cut, unsigned style)
{
    unsigned found;

    if (!nothing_forged(what, cut, style)) {
        return false;
    }
    flash_model_power_on(&flash);
    if (urdos_store_mount(&store, &flash.api, map, logical) != URDOS_STORE_OK) {
        CHECK(false);
        printf("  %s: no start after a cut at operation %lu, style %u\n", what, cut, style);
        return false;
    }
    if (store.version != version_now) {
        CHECK(false);
        printf("  %s: a start after a cut at operation %lu, style %u, found version %u of the format\n", what, cut, style, (unsigned)store.version);
        return false;
    }
    /* What a cut leaves, the start recovers: no memory failure (TS 102 241 v18.1 clause 6.2). */
    if (urdos_store_failure(&store)) {
        CHECK(false);
        printf("  %s: a start after a cut at operation %lu, style %u, reported a memory failure\n", what, cut, style);
        return false;
    }
    if (!nothing_forged(what, cut, style)) {
        return false;
    }
    if (flash.ops != 0u) {
        CHECK(false);
        printf("  %s: the start wrote to the flash (cut %lu, style %u)\n", what, cut, style);
    }
    found = state_of(ref);
    if (found == 2u || (found == 1u && !ref->in_commit)) {
        CHECK(false);
        printf("  %s: after a cut at operation %lu, style %u, the store holds %s\n", what, cut, style,
               (found == 2u) ? "neither state" : "a transaction that was never committed");
        return false;
    }
    if (found == 1u) {
        memcpy(ref->committed, ref->open, ref->size);
    }
    return true;
}

/*
 * A403: an image of a store made before format version 3 (tests/data/store_legacy.inc, written by the store of base-w19k)
 * put on the flash of the geometry under way: every page it lists, every other page blank, as its format left them.
 */
static void plant(const uint8_t *image, size_t len)
{
    size_t at;
    uint16_t size = flash.api.program_unit;

    memset(flash.bytes, 0xFF, flash.api.size);
    for (at = 0u; at + 2u + size <= len; at += 2u + (size_t)size) {
        uint32_t ppn = ((uint32_t)image[at] << 8) | image[at + 1u];

        if ((ppn + 1u) * size > flash.api.size) {
            CHECK(false);
            return;
        }
        memcpy(&flash.bytes[ppn * size], &image[at + 2u], size);
    }
    CHECK_EQ_U(at, len);
}

/* ---- the power cut at every operation ---- */
/*
 * On a store formatted here (version 3), or with `image` on a store of an earlier version planted (A403): it is started,
 * written and cut in that version, and every start finds it in it.
 */
static void test_power_cuts_on(const char *what, uint16_t program_unit, uint32_t erase_unit, uint32_t units, unsigned transactions,
                               unsigned laps, const uint8_t *image, size_t image_len, uint8_t version)
{
    static reference ref;
    static reference start;
    uint16_t logical;
    unsigned long total;
    unsigned long cut;
    unsigned long in_erase = 0;
    unsigned long in_cleaning = 0;
    unsigned long in_commit = 0;
    unsigned long in_data = 0;
    unsigned long kept = 0;
    unsigned long second_cuts = 0;
    unsigned long second_unreached = 0;
    unsigned style;

    geometry(program_unit, erase_unit, units);
    logical = urdos_store_max_logical_pages(&flash.api);
    CHECK(logical > 0u && logical <= MAP_MAX);
    version_now = version;
    if (image == NULL) {
        CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, logical), URDOS_STORE_OK);
    } else {
        plant(image, image_len);
        CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
    }
    CHECK_EQ_U(store.version, version);
    memset(&start, 0, sizeof(start));
    start.size = urdos_store_size(&store);
    if (start.size > REF_MAX || store.version != version) {
        CHECK(false);
        version_now = URDOS_STORE_VERSION_3;
        return;
    }
    /* What the store holds as it starts: blank, or what the planted image's transactions wrote. */
    CHECK(urdos_store_read(&store, 0u, start.committed, start.size));
    memcpy(snapshot, flash.bytes, flash.api.size);

    /* Once without a cut: count the operations, and see that the flash is gone round several times. */
    ref = start;
    flash_model_power_on(&flash);
    CHECK(workload(&ref, 0xC0FFEEu, transactions));
    total = flash.ops;
    CHECK(!flash.violation);
    CHECK(flash.erases >= laps * units);
    CHECK_EQ_U(state_of(&ref), 0);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK_EQ_U(state_of(&ref), 0);
    {
        /* Every unit was erased as often as every other, give or take the lap that is under way. */
        unsigned long low = flash.erase_count[0];
        unsigned long high = flash.erase_count[0];
        uint32_t u;

        for (u = 1; u < units; u++) {
            low = (flash.erase_count[u] < low) ? flash.erase_count[u] : low;
            high = (flash.erase_count[u] > high) ? flash.erase_count[u] : high;
        }
        CHECK(high - low <= 1u);
        CHECK_EQ_U(flash.working_calls, flash.erases);
    }

    for (cut = 1; cut <= total; cut++) {
        for (style = 0; style < 3u; style++) {
            unsigned long erases_before;
            unsigned long second;

            memcpy(flash.bytes, snapshot, flash.api.size);
            flash_model_power_on(&flash);
            flash.erases = 0;
            flash.rng = (uint32_t)(cut * 2654435761u + style) | 1u;
            if (urdos_store_mount(&store, &flash.api, map, logical) != URDOS_STORE_OK) {
                CHECK(false);
                return;
            }
            ref = start;
            flash.cut_at = cut;
            flash.style = (cut_style)style;
            erases_before = flash.erases;
            if (workload(&ref, 0xC0FFEEu, transactions) || !flash.dead) {
                CHECK(false);
                printf("  %s: the cut at operation %lu did not stop the workload\n", what, cut);
                return;
            }
            (void)erases_before;
            /* Where the power went: an erase, a page moved by cleaning, a commit page, a page of a transaction. */
            if (flash.cut_kind < 0) {
                in_erase++;
            } else if (flash.cut_kind == 0xA7) {
                in_cleaning++;
            } else if (flash.cut_kind == 0xC0) {
                in_commit++;
            } else {
                in_data++;
            }
            {
                uint8_t was[REF_MAX];

                memcpy(was, ref.committed, ref.size);
                if (!recover(&ref, logical, what, cut, style)) {
                    return;
                }
                /* A transaction whose commit was under way and that is there after the start. */
                kept += memcmp(was, ref.committed, ref.size) != 0;
            }
            /* It has to go on writing; the power goes a second time somewhere in that. */
            second = 1u + (cut * 7u + style * 13u) % 60u;
            flash.cut_at = second;
            flash.style = CUT_PART;
            if (!workload(&ref, (uint32_t)(0xBEEF00u + cut), 12u)) {
                if (!flash.dead) {
                    CHECK(false);
                    printf("  %s: the store refused to write after a cut at operation %lu, style %u\n", what, cut, style);
                    return;
                }
                second_cuts++;
                if (!recover(&ref, logical, what, cut, style + 10u)) {
                    return;
                }
            } else {
                /*
                 * The twelve transactions ended before the operation the second cut was set for: it is taken back here,
                 * or it would fall in the run below, which is the one without a cut.
                 */
                flash.cut_at = 0u;
                second_unreached++;
            }
            /* And once more without a cut: every transaction goes through and is there after a new start. */
            if (!workload(&ref, (uint32_t)(0xFACE00u + cut), 6u) || state_of(&ref) != 0u) {
                CHECK(false);
                printf("  %s: the store does not write after two cuts (first at operation %lu, style %u)\n", what, cut, style);
                return;
            }
            flash_model_power_on(&flash);
            if (urdos_store_mount(&store, &flash.api, map, logical) != URDOS_STORE_OK || state_of(&ref) != 0u || store.version != version) {
                CHECK(false);
                printf("  %s: lost after the last start (first cut at operation %lu, style %u)\n", what, cut, style);
                return;
            }
            if (!nothing_forged(what, cut, style)) {
                return;
            }
            if (flash.violation) {
                CHECK(false);
                printf("  %s: the store broke a rule of the flash (cut %lu, style %u)\n", what, cut, style);
                return;
            }
        }
    }
    /* The cuts fell where it is hard: in erases, in cleaning, in commit pages; and both outcomes of a cut commit were seen. */
    CHECK(in_erase > 0u);
    CHECK(in_cleaning > 0u);
    CHECK(in_commit > 0u);
    CHECK(in_data > 0u);
    CHECK(kept > 0u && kept < in_commit);
    CHECK(second_cuts > total);
    printf("store, %s, %s, format version %u%s: %u logical pages on %lu; %lu operations, a cut at each in 3 styles (%lu in an erase, %lu in "
           "cleaning, %lu in a commit page, %lu in a transaction's page), %lu second cuts (%lu not reached in their run)\n",
           what, proof_name(), (unsigned)version, (image != NULL) ? " (an image the store before version 3 wrote, written on)" : "",
           (unsigned)logical, (unsigned long)(flash.api.size / program_unit), total, in_erase, in_cleaning, in_commit, in_data, second_cuts, second_unreached);
    version_now = URDOS_STORE_VERSION_3;
}

static void test_power_cuts(const char *what, uint16_t program_unit, uint32_t erase_unit, uint32_t units, unsigned transactions,
                            unsigned laps)
{
    test_power_cuts_on(what, program_unit, erase_unit, units, transactions, laps, NULL, 0u, URDOS_STORE_VERSION_3);
}

/* ---- the room the store promises ---- */
static void test_room(const char *what, uint16_t program_unit, uint32_t erase_unit, uint32_t units)
{
    static reference ref;
    uint16_t logical;
    unsigned lap;

    geometry(program_unit, erase_unit, units);
    logical = urdos_store_max_logical_pages(&flash.api);
    CHECK(logical > 0u && logical <= MAP_MAX);
    CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, (uint16_t)(logical + 1u)), URDOS_STORE_ERR_PARAMETER);
    CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, logical), URDOS_STORE_OK);
    memset(&ref, 0, sizeof(ref));
    ref.size = urdos_store_size(&store);
    CHECK_EQ_U(ref.size, (uint32_t)logical * (program_unit - header_now()));
    CHECK_EQ_U(store.header, header_now());
    if (ref.size > REF_MAX) {
        CHECK(false);
        return;
    }
    rng_state = 0x1234567u;
    for (lap = 0; lap < 24u; lap++) {
        uint32_t at;
        bool cut = lap % 4u == 1u;
        bool ok;

        /* Every fourth lap the power goes somewhere inside the transaction that rewrites everything. */
        if (cut) {
            flash.cut_at = flash.ops + 1u + rng() % (2u * (unsigned long)logical);
            flash.style = CUT_PART;
        }
        ok = urdos_store_begin(&store);

        /* The whole range in one transaction; on odd laps page by page from the end, each page twice. */
        memcpy(ref.open, ref.committed, ref.size);
        if ((lap & 1u) == 0u) {
            for (at = 0; ok && at < ref.size; at += 100u) {
                ok = write_both(&ref, at, (ref.size - at < 100u) ? ref.size - at : 100u);
            }
        } else {
            uint32_t content = store.content;
            uint32_t page;

            for (page = logical; ok && page > 0u; page--) {
                ok = write_both(&ref, (page - 1u) * content, content);
            }
            for (page = 0; ok && page < logical; page++) {
                ok = write_both(&ref, page * content, 1u);
            }
        }
        ref.in_commit = ok;
        ok = ok && urdos_store_commit(&store);
        if (cut) {
            if (ok || !flash.dead) {
                CHECK(false);
                printf("  %s: the cut on lap %u did not stop the transaction\n", what, lap);
                return;
            }
            if (!recover(&ref, logical, what, lap, 99u)) {
                return;
            }
            continue;
        }
        if (!ok) {
            CHECK(false);
            printf("  %s: a transaction over the whole range did not fit on lap %u\n", what, lap);
            return;
        }
        memcpy(ref.committed, ref.open, ref.size);
        CHECK_EQ_U(state_of(&ref), 0);
        if (lap % 3u == 2u) {
            flash_model_power_on(&flash);
            CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
            CHECK_EQ_U(state_of(&ref), 0);
        }
    }
    CHECK(!flash.violation);
}

/* ---- the checksum ---- */
static void test_crc(void)
{
    static const uint8_t check[] = { '1', '2', '3', '4', '5', '6', '7', '8', '9' };

    /* The check value of this CRC, as zlib and every table of CRCs has it. */
    CHECK_EQ_U(urdos_crc32(0u, check, sizeof(check)), 0xCBF43926u);
    CHECK_EQ_U(urdos_crc32(urdos_crc32(0u, check, 4u), &check[4], 5u), 0xCBF43926u);
    /* Against the bit-by-bit form of the same polynomial, on 3000 runs of octets of every length up to 300, whole and in two parts. */
    {
        static uint8_t octets[300];
        uint32_t rng = 0x12345u;
        unsigned run;

        for (run = 0u; run < 3000u; run++) {
            size_t len = run % 301u;
            size_t cut = (len == 0u) ? 0u : (size_t)(rng >> 8) % (len + 1u);
            uint32_t start = (run % 7u == 0u) ? 0u : rng;
            uint32_t slow = ~start;
            size_t i;
            unsigned bit;

            for (i = 0u; i < len; i++) {
                rng = rng * 1664525u + 1013904223u;
                octets[i] = (uint8_t)(rng >> 16);
            }
            for (i = 0u; i < len; i++) {
                slow ^= octets[i];
                for (bit = 0u; bit < 8u; bit++) {
                    slow = (slow >> 1) ^ (0xEDB88320u & (0u - (slow & 1u)));
                }
            }
            slow = ~slow;
            CHECK_EQ_U(urdos_crc32(start, octets, len), slow);
            CHECK_EQ_U(urdos_crc32(urdos_crc32(start, octets, cut), &octets[cut], len - cut), slow);
        }
    }
    /*
     * The CRC-64 of format version 3 (A403): the check value of CRC-64/XZ ("123456789"), which the .xz format's own check
     * gives (tests/store_tag_reference.py holds its second implementation to Python's lzma), whole and in two parts.
     */
    CHECK(urdos_crc64(0u, check, sizeof(check)) == 0x995DC9BBDF1939FAULL);
    CHECK(urdos_crc64(urdos_crc64(0u, check, 4u), &check[4], 5u) == 0x995DC9BBDF1939FAULL);
    CHECK(urdos_crc64(0u, check, 0u) == 0u);
    /* Against the bit-by-bit form of ECMA-182's polynomial reflected, on 3000 runs of every length up to 300, whole and in two parts. */
    {
        static uint8_t octets[300];
        uint32_t rng = 0x64C64u;
        unsigned run;
        unsigned wrong = 0u;

        for (run = 0u; run < 3000u; run++) {
            size_t len = run % 301u;
            size_t cut = (len == 0u) ? 0u : (size_t)(rng >> 8) % (len + 1u);
            uint64_t start = (run % 7u == 0u) ? 0u : ((uint64_t)rng << 32) ^ (uint64_t)(rng * 2654435761u);
            uint64_t slow = ~start;
            size_t i;
            unsigned bit;

            for (i = 0u; i < len; i++) {
                rng = rng * 1664525u + 1013904223u;
                octets[i] = (uint8_t)(rng >> 16);
            }
            for (i = 0u; i < len; i++) {
                slow ^= octets[i];
                for (bit = 0u; bit < 8u; bit++) {
                    slow = (slow >> 1) ^ (0xC96C5795D7870F42ULL & (0u - (slow & 1u)));
                }
            }
            slow = ~slow;
            wrong += urdos_crc64(start, octets, len) != slow;
            wrong += urdos_crc64(urdos_crc64(start, octets, cut), &octets[cut], len - cut) != slow;
        }
        CHECK_EQ_U(wrong, 0);
    }
}

/* ---- the plain behaviour ---- */
static void test_basics(void)
{
    static reference ref;
    urdos_flash odd;
    uint8_t buf[64];
    uint16_t logical;
    unsigned long ops;

    /* Pages of 16 octets of content behind the header (36 in clear, 44 with a tag, format version 3): the numbers below are counted in them. */
    uint16_t size = (uint16_t)(header_now() + 16u);

    geometry(size, 4u * size, 12u);
    logical = urdos_store_max_logical_pages(&flash.api);
    CHECK_EQ_U(logical, (48u - 1u - 2u * 4u - 8u) / 2u);
    /* Geometries that are refused. */
    odd = flash.api;
    odd.program_unit = 16u;
    CHECK_EQ_U(urdos_store_max_logical_pages(&odd), 0);
    odd.program_unit = 512u;
    odd.erase_unit = 512u;
    CHECK_EQ_U(urdos_store_max_logical_pages(&odd), 0);
    odd = flash.api;
    odd.erase_unit = 100u;
    CHECK_EQ_U(urdos_store_max_logical_pages(&odd), 0);
    odd.erase_unit = 3u * size / 2u; /* the size is a whole number of these, but they are no whole number of pages */
    odd.size = 32u * odd.erase_unit;
    CHECK_EQ_U(urdos_store_max_logical_pages(&odd), 0);
    odd = flash.api;
    odd.size = 3u * 4u * size;
    CHECK_EQ_U(urdos_store_max_logical_pages(&odd), 0);
    odd = flash.api;
    odd.size = 12u * 4u * size + size;
    CHECK_EQ_U(urdos_store_max_logical_pages(&odd), 0);
    CHECK_EQ_U(urdos_store_max_logical_pages(NULL), 0);
    CHECK_EQ_U(urdos_store_format(&store, &odd, map, 4u), URDOS_STORE_ERR_PARAMETER);
    CHECK_EQ_U(urdos_store_format(&store, &flash.api, NULL, 4u), URDOS_STORE_ERR_PARAMETER);
    CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, 0u), URDOS_STORE_ERR_PARAMETER);
    CHECK(!store.mounted);
    CHECK(!urdos_store_read(&store, 0u, buf, 1u));
    CHECK(!urdos_store_write(&store, 0u, buf, 1u));
    CHECK(!urdos_store_begin(&store));
    CHECK(!urdos_store_commit(&store));
    CHECK_EQ_U(urdos_store_size(&store), 0);

    /* A flash nobody formatted holds no store; neither does a blank one. */
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_ERR_FORMAT);
    memset(flash.bytes, 0xFF, sizeof(flash.bytes));
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_ERR_FORMAT);
    CHECK_EQ_U(flash.ops, 0);

    CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK_EQ_U(flash.erases, 12);
    CHECK_EQ_U(flash.programs, 1);
    CHECK_EQ_U(urdos_store_size(&store), (uint32_t)logical * 16u);
    CHECK_EQ_U(urdos_store_storage(&store)->size, (uint32_t)logical * 16u);
    /* Nothing was written: every byte reads as erased flash does. */
    memset(&ref, 0, sizeof(ref));
    ref.size = urdos_store_size(&store);
    memset(ref.committed, 0xFF, ref.size);
    CHECK_EQ_U(state_of(&ref), 0);
    /* A store made for other parameters is not taken. */
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, (uint16_t)(logical - 1u)), URDOS_STORE_ERR_FORMAT);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);

    /* The range and its edges. */
    CHECK(urdos_store_read(&store, ref.size, buf, 0u));
    CHECK(!urdos_store_read(&store, ref.size, buf, 1u));
    CHECK(!urdos_store_read(&store, ref.size + 1u, buf, 0u));
    CHECK(!urdos_store_write(&store, ref.size - 1u, buf, 2u));
    CHECK(!urdos_store_read(&store, 0u, buf, (size_t)ref.size + 1u));

    /* A write outside a transaction is one; what a transaction wrote is read back inside it and gone after an abort. */
    ops = flash.programs;
    CHECK(urdos_store_write(&store, 5u, (const uint8_t *)"abcdefghijklmnopqrstuvwxyz", 26u));
    CHECK_EQ_U(flash.programs - ops, 3); /* two pages and the commit page */
    CHECK(urdos_store_read(&store, 4u, buf, 28u));
    CHECK(memcmp(buf, "\xFF" "abcdefghijklmnopqrstuvwxyz" "\xFF", 28) == 0);
    CHECK(urdos_store_begin(&store));
    CHECK(!urdos_store_begin(&store));
    CHECK(urdos_store_write(&store, 6u, (const uint8_t *)"BC", 2u));
    CHECK(urdos_store_read(&store, 5u, buf, 4u));
    CHECK(memcmp(buf, "aBCd", 4) == 0);
    urdos_store_abort(&store);
    CHECK(urdos_store_read(&store, 5u, buf, 4u));
    CHECK(memcmp(buf, "abcd", 4) == 0);
    urdos_store_abort(&store); /* nothing open: nothing happens */
    CHECK(!urdos_store_commit(&store));
    /* A transaction that wrote nothing costs no page; one that rewrites a byte a hundred times costs one and its commit. */
    ops = flash.programs;
    CHECK(urdos_store_begin(&store));
    CHECK(urdos_store_commit(&store));
    CHECK_EQ_U(flash.programs, ops);
    CHECK(urdos_store_begin(&store));
    {
        unsigned i;

        for (i = 0; i < 100u; i++) {
            uint8_t value = (uint8_t)i;

            CHECK(urdos_store_write(&store, 40u, &value, 1u));
        }
    }
    CHECK(urdos_store_commit(&store));
    CHECK_EQ_U(flash.programs - ops, 2);
    CHECK(urdos_store_read(&store, 40u, buf, 1u));
    CHECK_EQ_U(buf[0], 99);
    /* More pages in one transaction than are held in RAM: what was written out is still read back, and a part of it rewritten. */
    CHECK(urdos_store_begin(&store));
    {
        unsigned i;

        for (i = 0; i < 7u; i++) {
            uint8_t fill[16];

            memset(fill, (int)(0xA0u + i), sizeof(fill));
            CHECK(urdos_store_write(&store, 96u + 16u * i, fill, sizeof(fill)));
        }
        CHECK(urdos_store_read(&store, 96u, buf, 2u));
        CHECK_EQ_U(buf[0], 0xA0);
        CHECK(urdos_store_write(&store, 97u, (const uint8_t *)"!", 1u));
        for (i = 0; i < 7u; i++) {
            CHECK(urdos_store_read(&store, 96u + 16u * i, buf, 16u));
            CHECK_EQ_U(buf[0], 0xA0u + i);
            CHECK_EQ_U(buf[1], (i == 0u) ? '!' : 0xA0u + i);
            CHECK_EQ_U(buf[15], 0xA0u + i);
        }
    }
    CHECK(urdos_store_commit(&store));
    CHECK(urdos_store_read(&store, 96u, buf, 3u));
    CHECK(memcmp(buf, "\xA0!\xA0", 3) == 0);
    /* Through the view the file system uses. */
    {
        const urdos_storage *view = urdos_store_storage(&store);

        CHECK(view->write(view->ctx, 60u, (const uint8_t *)"view", 4u));
        CHECK(view->read(view->ctx, 60u, buf, 4u));
        CHECK(memcmp(buf, "view", 4) == 0);
        CHECK(!view->read(view->ctx, view->size, buf, 1u));
    }
    /* A new start finds all of it. */
    flash_model_power_on(&flash);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK(urdos_store_read(&store, 5u, buf, 26u));
    CHECK(memcmp(buf, "abcdefghijklmnopqrstuvwxyz", 26) == 0);
    CHECK(urdos_store_read(&store, 40u, buf, 1u));
    CHECK_EQ_U(buf[0], 99);

    /* A page that does not take what was programmed is left behind; the data goes to the next one. */
    flash.bad_program = flash.programs + 1u;
    CHECK(urdos_store_write(&store, 80u, (const uint8_t *)"worn cell", 9u));
    flash.bad_program = 0u;
    CHECK(urdos_store_read(&store, 80u, buf, 9u));
    CHECK(memcmp(buf, "worn cell", 9) == 0);
    /* What the store absorbed is no memory failure (TS 102 241 v18.1 clause 6.2, EVENT_MEMORY_FAILURE). */
    CHECK(!urdos_store_failure(&store));
    flash_model_power_on(&flash);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK(urdos_store_read(&store, 80u, buf, 9u));
    CHECK(memcmp(buf, "worn cell", 9) == 0);

    /* A flash that refuses: the transaction is undone, and the store works again when the flash does. */
    CHECK(urdos_store_begin(&store));
    CHECK(urdos_store_write(&store, 80u, (const uint8_t *)"REFUSED!!", 9u));
    flash.refuse_from = flash.ops + 1u;
    CHECK(!urdos_store_commit(&store));
    flash.refuse_from = 0u;
    CHECK(urdos_store_read(&store, 80u, buf, 9u));
    CHECK(memcmp(buf, "worn cell", 9) == 0);
    CHECK(urdos_store_write(&store, 80u, (const uint8_t *)"works now", 9u));
    CHECK(urdos_store_read(&store, 80u, buf, 9u));
    CHECK(memcmp(buf, "works now", 9) == 0);
    CHECK(!flash.violation);

    /*
     * A commit that fails after its data reached the flash: the page was programmed and the
     * commit page refused. What reads then is what was committed before, also from the cache.
     */
    CHECK(urdos_store_begin(&store));
    CHECK(urdos_store_write(&store, 80u, (const uint8_t *)"NOT THERE", 9u));
    flash.refuse_from = flash.ops + 2u;
    CHECK(!urdos_store_commit(&store));
    flash.refuse_from = 0u;
    CHECK(urdos_store_read(&store, 80u, buf, 9u));
    CHECK(memcmp(buf, "works now", 9) == 0);
    /* The same for a transaction its owner gives up after a page of it went to the flash to make room in the cache. */
    {
        uint32_t page;

        CHECK(urdos_store_begin(&store));
        for (page = 0u; page < 6u; page++) {
            CHECK(urdos_store_write(&store, page * 16u, (const uint8_t *)"GIVEN UP", 8u));
        }
        urdos_store_abort(&store);
        for (page = 0u; page < 6u; page++) {
            CHECK(urdos_store_read(&store, page * 16u, buf, 8u));
            CHECK(memcmp(buf, "GIVEN UP", 8) != 0);
        }
        CHECK(urdos_store_read(&store, 80u, buf, 9u));
        CHECK(memcmp(buf, "works now", 9) == 0);
    }
    CHECK(!flash.violation);

    /*
     * A write that fails inside a transaction: the transaction is gone, and what its owner
     * writes next is not taken as a transaction of its own. Four pages fill the cache; the
     * fifth has to put one of them on the flash, which refuses.
     */
    {
        uint8_t before[96];
        uint8_t after[96];
        uint32_t page;

        CHECK(urdos_store_read(&store, 0u, before, sizeof(before)));
        CHECK(urdos_store_begin(&store));
        for (page = 0u; page < 4u; page++) {
            CHECK(urdos_store_write(&store, page * 16u, (const uint8_t *)"part", 4u));
        }
        flash.refuse_from = flash.ops + 1u;
        CHECK(!urdos_store_write(&store, 4u * 16u, (const uint8_t *)"part", 4u));
        flash.refuse_from = 0u;
        CHECK(store.lost);
        CHECK(!urdos_store_write(&store, 5u * 16u, (const uint8_t *)"LONE", 4u));
        CHECK(!urdos_store_commit(&store));
        CHECK(!store.lost);
        CHECK(urdos_store_read(&store, 0u, after, sizeof(after)));
        CHECK(memcmp(before, after, sizeof(before)) == 0);
        /* The same when the owner gives up, and when it only begins again. */
        CHECK(urdos_store_begin(&store));
        for (page = 0u; page < 4u; page++) {
            CHECK(urdos_store_write(&store, page * 16u, (const uint8_t *)"part", 4u));
        }
        flash.refuse_from = flash.ops + 1u;
        CHECK(!urdos_store_write(&store, 4u * 16u, (const uint8_t *)"part", 4u));
        flash.refuse_from = 0u;
        CHECK(!urdos_store_write(&store, 5u * 16u, (const uint8_t *)"LONE", 4u));
        urdos_store_abort(&store);
        CHECK(!store.lost);
        CHECK(urdos_store_begin(&store));
        CHECK(urdos_store_write(&store, 5u * 16u, (const uint8_t *)"whole", 5u));
        CHECK(urdos_store_commit(&store));
        CHECK(urdos_store_read(&store, 0u, after, sizeof(after)));
        CHECK(memcmp(&after[80], "whole", 5) == 0);
        memcpy(&before[80], "whole", 5);
        CHECK(memcmp(before, after, sizeof(before)) == 0);
        /* A write that is its own transaction and fails leaves nothing waiting. */
        (void)urdos_store_failure(&store);
        flash.refuse_from = flash.ops + 1u;
        CHECK(!urdos_store_write(&store, 0u, (const uint8_t *)"alone", 5u));
        flash.refuse_from = 0u;
        CHECK(!store.lost);
        /* A refusal is reported once (EVENT_MEMORY_FAILURE), and a write the flash takes reports nothing. */
        CHECK(urdos_store_failure(&store));
        CHECK(!urdos_store_failure(&store));
        CHECK(urdos_store_write(&store, 80u, (const uint8_t *)"works now", 9u));
        CHECK(!urdos_store_failure(&store));
        CHECK(!flash.violation);
    }

    /* A page that no longer reads as it was written is an error, not data. */
    {
        uint16_t where = map[80u / 16u];

        CHECK(where != URDOS_STORE_NO_PAGE);
        flash.bytes[(uint32_t)where * size + store.header + 1u] ^= 0x01u;
        store.cache[0].used = store.cache[1].used = store.cache[2].used = store.cache[3].used = false;
        CHECK(!urdos_store_read(&store, 80u, buf, 9u));
        /* Data lost is an irrecoverable memory failure, reported once. */
        CHECK(urdos_store_failure(&store));
        CHECK(urdos_store_read(&store, 5u, buf, 4u));
        CHECK(!urdos_store_failure(&store));
        /* The checksum caught it, as it catches what a power cut leaves: no page was found that the store did not write. */
        CHECK_EQ_U(store.forged, 0);
        CHECK(!urdos_store_alarm(&store));
    }
}

/* ---- the tag and its keys against the second implementation (tests/store_tag_reference.py) ---- */
static void test_tag_vectors(void)
{
    uint8_t key[32];
    uint8_t want[URDOS_STORE_KEY_LEN];
    uint8_t got[URDOS_STORE_KEY_LEN];
    uint8_t page[URDOS_STORE_PAGE_MAX];
    uint8_t tag[URDOS_STORE_TAG];
    unsigned keys = 0u;
    unsigned tags = 0u;
    size_t key_len;
    size_t len;

#define KEY_ROW(k, which, buf)                                                     \
    key_len = hex_bytes((k), key, sizeof(key));                                    \
    CHECK_EQ_U(hex_bytes((buf), want, sizeof(want)), URDOS_STORE_KEY_LEN);         \
    memset(got, 0, sizeof(got));                                                   \
    CHECK(urdos_store_key(key, key_len, (uint8_t)(which), got));                   \
    CHECK(memcmp(got, want, sizeof(want)) == 0);                                   \
    keys++;
    STORE_KEY_VECTORS(KEY_ROW)
#undef KEY_ROW
#define TAG_ROW(k, format, ppn, head, content, buf)                                                                \
    memset(page, 0x5A, sizeof(page));                                                                              \
    key_len = hex_bytes((k), key, sizeof(key));                                                                    \
    CHECK_EQ_U(hex_bytes((head), page, URDOS_STORE_H_TAG), URDOS_STORE_H_TAG);                                     \
    len = hex_bytes((content), &page[URDOS_STORE_HEADER_TAGGED], URDOS_STORE_PAGE_MAX - URDOS_STORE_HEADER_TAGGED); \
    CHECK_EQ_U(hex_bytes((buf), want, sizeof(want)), URDOS_STORE_TAG);                                             \
    CHECK(urdos_store_aes_cmac(key, key_len, (format), (ppn), page, &page[URDOS_STORE_HEADER_TAGGED], (uint16_t)len, tag)); \
    CHECK(memcmp(tag, want, URDOS_STORE_TAG) == 0);                                                                \
    /* What lies between the header and the content (the tag, the checksum) is not in it. */                       \
    memset(&page[URDOS_STORE_H_TAG], 0xA5, URDOS_STORE_HEADER_TAGGED - URDOS_STORE_H_TAG);                         \
    CHECK(urdos_store_aes_cmac(key, key_len, (format), (ppn), page, &page[URDOS_STORE_HEADER_TAGGED], (uint16_t)len, tag)); \
    CHECK(memcmp(tag, want, URDOS_STORE_TAG) == 0);                                                                \
    tags++;
    STORE_TAG_VECTORS(TAG_ROW)
#undef TAG_ROW
    CHECK_EQ_U(keys, 8);
    CHECK_EQ_U(tags, 7);
    /* What is refused: no key, a key of another length, a key that is neither of the two; a content longer than a page's. */
    memset(key, 0x11, sizeof(key));
    CHECK(!urdos_store_key(NULL, 16u, URDOS_STORE_KEY_TAG, got));
    CHECK(!urdos_store_key(key, 16u, URDOS_STORE_KEY_TAG, NULL));
    CHECK(!urdos_store_key(key, 15u, URDOS_STORE_KEY_TAG, got));
    CHECK(!urdos_store_key(key, 0u, URDOS_STORE_KEY_CIPHER, got));
    CHECK(!urdos_store_key(key, 16u, 0u, got));
    CHECK(!urdos_store_key(key, 16u, 3u, got));
    CHECK(urdos_store_key(key, 16u, URDOS_STORE_KEY_TAG, got));
    CHECK(urdos_store_key(key, 16u, URDOS_STORE_KEY_CIPHER, want));
    CHECK(memcmp(got, want, sizeof(got)) != 0);
    CHECK(!urdos_store_aes_cmac(key, 16u, 0u, 0u, page, &page[24], URDOS_STORE_PAGE_MAX - URDOS_STORE_HEADER_TAGGED + 1u, tag));
    CHECK(urdos_store_aes_cmac(key, 16u, 0u, 0u, page, &page[24], URDOS_STORE_PAGE_MAX - URDOS_STORE_HEADER_TAGGED, tag));
    CHECK(urdos_store_aes_cmac(key, 16u, 0u, 0u, page, NULL, 0u, tag));
    CHECK(!urdos_store_aes_cmac(key, 16u, 0u, 0u, page, NULL, 1u, tag));
    CHECK(!urdos_store_aes_cmac(key, 16u, 0u, 0u, NULL, &page[24], 8u, tag));
    CHECK(!urdos_store_aes_cmac(key, 16u, 0u, 0u, page, &page[24], 8u, NULL));
    CHECK(!urdos_store_aes_cmac(key, 15u, 0u, 0u, page, &page[24], 8u, tag));
    /* The place, the format value, each octet of the header before the tag and of the content: each makes another tag. */
    {
        uint8_t base[URDOS_STORE_TAG];
        uint16_t i;

        memset(page, 0x3C, sizeof(page));
        CHECK(urdos_store_aes_cmac(key, 16u, 7u, 40u, page, &page[24], 232u, base));
        CHECK(urdos_store_aes_cmac(key, 16u, 7u, 41u, page, &page[24], 232u, tag));
        CHECK(memcmp(tag, base, sizeof(tag)) != 0);
        CHECK(urdos_store_aes_cmac(key, 16u, 8u, 40u, page, &page[24], 232u, tag));
        CHECK(memcmp(tag, base, sizeof(tag)) != 0);
        CHECK(urdos_store_aes_cmac(key, 16u, 7u, 40u, page, &page[24], 231u, tag));
        CHECK(memcmp(tag, base, sizeof(tag)) != 0);
        for (i = 0u; i < URDOS_STORE_PAGE_MAX; i++) {
            bool in = i < URDOS_STORE_H_TAG || i >= URDOS_STORE_HEADER_TAGGED;

            page[i] ^= 0x10u;
            CHECK(urdos_store_aes_cmac(key, 16u, 7u, 40u, page, &page[24], 232u, tag));
            CHECK_EQ_U((unsigned)(memcmp(tag, base, sizeof(tag)) != 0), (unsigned)in);
            page[i] ^= 0x10u;
        }
    }
    printf("store tags: %u keys and %u tags as tests/store_tag_reference.py gives them; each field of a page in its tag\n", keys, tags);
}

/* The CRC-64 of a page of version 3 written again for its header of `header` octets, big-endian, its last eight. */
static void checksum64_again(uint8_t *page, uint16_t header, uint16_t content)
{
    const uint16_t at = (uint16_t)(header - URDOS_STORE_SUM);
    uint64_t crc = urdos_crc64(urdos_crc64(0u, page, at), &page[header], content);
    unsigned i;

    for (i = URDOS_STORE_SUM; i > 0u; i--) {
        page[at + i - 1u] = (uint8_t)crc;
        crc >>= 8;
    }
}

/* The checksum of a page of a tagged store after it was changed, as anyone who can write the flash can make it. */
static void checksum_again(uint8_t *page, uint16_t content)
{
    checksum64_again(page, URDOS_STORE_HEADER_V3_TAGGED, content);
}

/* The same for a store in clear. */
static void checksum_again_clear(uint8_t *page, uint16_t content)
{
    checksum64_again(page, URDOS_STORE_HEADER_V3, content);
}

/* The CRC-32 of a page of a tagged store of version 2 (before A403), written again. */
static void checksum_again_v2(uint8_t *page, uint16_t content)
{
    const uint16_t at = URDOS_STORE_HEADER_TAGGED - 4u;
    uint32_t crc = urdos_crc32(urdos_crc32(0u, page, at), &page[URDOS_STORE_HEADER_TAGGED], content);

    page[at] = (uint8_t)(crc >> 24);
    page[at + 1u] = (uint8_t)(crc >> 16);
    page[at + 2u] = (uint8_t)(crc >> 8);
    page[at + 3u] = (uint8_t)crc;
}

static bool holds_octets(const uint8_t *data, size_t len, const uint8_t *pattern, size_t n)
{
    size_t i;

    for (i = 0u; i + n <= len; i++) {
        if (memcmp(&data[i], pattern, n) == 0) {
            return true;
        }
    }
    return false;
}

static uint32_t page_seq_of(const uint8_t *p)
{
    return ((uint32_t)p[8] << 24) | ((uint32_t)p[9] << 16) | ((uint32_t)p[10] << 8) | p[11];
}

static uint32_t page_seq(uint16_t ppn)
{
    return page_seq_of(&flash.bytes[(uint32_t)ppn * flash.api.program_unit]);
}

/*
 * ---- every single-bit change of a page caught ----
 * A logical page written twice (A, then B), each a transaction of its own: B's data page and its commit page are the
 * pages changed, one bit at a time, every bit of them. Changed alone, a bit breaks the checksum (a CRC-32 catches every
 * single-bit error): the page reads as one a power cut left, the read refuses it, a start passes over it. Changed and
 * the checksum made again, as a writer of the flash can: the tag does not hold, the read refuses it and counts it, a
 * start counts it and does not take it. Either way the page is never read as data: after the start the logical page
 * is A, the state before B's transaction (that the change of a page loses its transaction is what a checksum cannot
 * tell from a power cut; design row C25's note).
 */
static void test_tag_bits(const char *what, uint16_t program_unit, uint32_t erase_unit, uint32_t units)
{
    static uint8_t keep[FLASH_MODEL_BYTES];
    uint8_t a[URDOS_STORE_PAGE_MAX];
    uint8_t b[URDOS_STORE_PAGE_MAX];
    uint8_t got[URDOS_STORE_PAGE_MAX];
    uint16_t targets[2];
    uint16_t logical;
    uint16_t content;
    uint16_t ppn;
    uint32_t lpn = 2u;
    unsigned long torn = 0u;
    unsigned long forged = 0u;
    unsigned long wrong = 0u;
    unsigned t;

    cipher_now = &sealed;
    geometry(program_unit, erase_unit, units);
    logical = urdos_store_max_logical_pages(&flash.api);
    CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, logical), URDOS_STORE_OK);
    content = store.content;
    memset(a, 0xA1, content);
    memset(b, 0xB2, content);
    CHECK(urdos_store_write(&store, lpn * content, a, content));
    CHECK(urdos_store_write(&store, lpn * content, b, content));
    targets[0] = map[lpn];
    targets[1] = URDOS_STORE_NO_PAGE;
    /* The commit page of B's transaction: the page written last. */
    for (ppn = 0u; ppn < store.pages; ppn++) {
        if (flash.bytes[(uint32_t)ppn * program_unit] == 0xC0u && page_seq(ppn) == page_seq(targets[0]) + 1u) {
            targets[1] = ppn;
        }
    }
    CHECK(targets[0] != URDOS_STORE_NO_PAGE && targets[1] != URDOS_STORE_NO_PAGE);
    if (targets[1] == URDOS_STORE_NO_PAGE) {
        return;
    }
    memcpy(keep, flash.bytes, flash.api.size);
    for (t = 0u; t < 2u; t++) {
        uint32_t bit;

        for (bit = 0u; bit < 8u * (uint32_t)program_unit; bit++) {
            unsigned fixed;

            for (fixed = 0u; fixed < 2u; fixed++) {
                uint8_t *page = &flash.bytes[(uint32_t)targets[t] * program_unit];
                bool in_crc = bit / 8u >= URDOS_STORE_HEADER_V3_TAGGED - URDOS_STORE_SUM && bit / 8u < URDOS_STORE_HEADER_V3_TAGGED;
                bool read;
                bool alarm;

                if (fixed == 1u && in_crc) {
                    continue; /* made again, the checksum is what it was */
                }
                memcpy(flash.bytes, keep, flash.api.size);
                flash_model_power_on(&flash);
                CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
                page[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
                if (fixed == 1u) {
                    checksum_again(page, content);
                }
                /* Read while the store runs: the data page is read from the flash (a start leaves the cache empty). */
                read = urdos_store_read(&store, lpn * content, got, content);
                alarm = urdos_store_alarm(&store);
                if (t == 0u ? (read || alarm != (fixed == 1u)) : (!read || memcmp(got, b, content) != 0 || alarm)) {
                    wrong++;
                    if (wrong <= 5u) {
                        CHECK(false);
                        printf("  %s: the %s page with bit %lu changed%s: read %s, alarm %u\n", what, (t == 0u) ? "data" : "commit",
                               (unsigned long)bit, fixed ? " and its checksum made again" : "", read ? "taken" : "refused", (unsigned)alarm);
                    }
                    continue;
                }
                /* And after a start: the page is not taken, and counted when its checksum holds. */
                flash_model_power_on(&flash);
                if (urdos_store_mount(&store, &flash.api, map, logical) != URDOS_STORE_OK || store.forged != fixed ||
                    urdos_store_alarm(&store) != (fixed == 1u) || !urdos_store_read(&store, lpn * content, got, content) ||
                    memcmp(got, a, content) != 0 || flash.ops != 0u) {
                    wrong++;
                    if (wrong <= 5u) {
                        CHECK(false);
                        printf("  %s: the %s page with bit %lu changed%s: after a start, forged %u\n", what, (t == 0u) ? "data" : "commit",
                               (unsigned long)bit, fixed ? " and its checksum made again" : "", (unsigned)store.forged);
                    }
                    continue;
                }
                if (fixed == 1u) {
                    forged++;
                } else {
                    torn++;
                }
            }
        }
    }
    CHECK_EQ_U(wrong, 0);
    CHECK_EQ_U(torn, 2u * 8u * program_unit);
    CHECK_EQ_U(forged, 2u * 8u * (program_unit - URDOS_STORE_SUM));
    /* Unchanged, the two pages are what a start takes. */
    memcpy(flash.bytes, keep, flash.api.size);
    flash_model_power_on(&flash);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK_EQ_U(store.forged, 0);
    CHECK(urdos_store_read(&store, lpn * content, got, content) && memcmp(got, b, content) == 0);
    printf("store tags, %s: every bit of a data page and of its commit page changed, %lu times alone (the checksum caught it) and "
           "%lu times with the checksum made again (the tag caught it and the store counted it); never read as data\n",
           what, torn, forged);
    cipher_now = NULL;
}

/*
 * ---- a start on a flash someone wrote ----
 * A page planted where the writer would go next, with a running number above every other and a checksum that holds:
 * the start takes the page written last among those that hold their tag, and counts the planted one at every start
 * until its unit is erased. A page that says it is another store's is taken for one only when its tag holds; in clear
 * the store cannot tell and refuses, as before.
 */
static void test_forged_mount(void)
{
    static reference ref;
    uint8_t buf[32];
    uint16_t logical;
    uint16_t newest = 0u;
    uint16_t ppn;
    unsigned tries;
    uint8_t *page;

    cipher_now = &sealed;
    geometry(256u, 4096u, 6u);
    logical = urdos_store_max_logical_pages(&flash.api);
    CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, logical), URDOS_STORE_OK);
    memset(&ref, 0, sizeof(ref));
    ref.size = urdos_store_size(&store);
    memset(ref.committed, 0xFF, ref.size);
    CHECK(workload(&ref, 0xF0F0u, 10u));
    /* The newest page, not the last of its unit: the writer goes on behind it in the same unit. */
    for (tries = 0u; tries < 8u; tries++) {
        newest = 0u;
        for (ppn = 0u; ppn < store.pages; ppn++) {
            if (flash.bytes[(uint32_t)ppn * 256u] != 0xFFu && page_seq(ppn) > page_seq(newest)) {
                newest = ppn;
            }
        }
        if ((newest + 1u) % 16u != 0u) {
            break;
        }
        CHECK(workload(&ref, 0xF0F1u + tries, 1u));
    }
    /* The blank page after the newest: a copy of the newest there, its running number far above, its checksum made again. */
    ppn = (uint16_t)(newest + 1u);
    CHECK(ppn % 16u != 0u);
    CHECK(flash.bytes[(uint32_t)ppn * 256u] == 0xFFu);
    page = &flash.bytes[(uint32_t)ppn * 256u];
    memcpy(page, &flash.bytes[(uint32_t)newest * 256u], 256u);
    page[8] = 0xFFu;
    page[9] = 0xFFu;
    checksum_again(page, store.content);
    flash_model_power_on(&flash);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK_EQ_U(store.forged, 1);
    CHECK(urdos_store_alarm(&store));
    CHECK(!urdos_store_alarm(&store));
    CHECK_EQ_U(state_of(&ref), 0);
    CHECK_EQ_U(store.seq_next, page_seq(newest) + 1u);
    /* The writer passes over it and writes on; the next start counts it again. */
    CHECK(workload(&ref, 0xF1F1u, 3u));
    CHECK_EQ_U(state_of(&ref), 0);
    flash_model_power_on(&flash);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK_EQ_U(store.forged, 1);
    CHECK(urdos_store_alarm(&store));
    CHECK_EQ_U(state_of(&ref), 0);
    /* The writer goes round the ring: the planted page's unit is erased, and then nothing is counted. */
    CHECK(workload(&ref, 0xF2F2u, 80u));
    flash_model_power_on(&flash);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK_EQ_U(store.forged, 0);
    CHECK(!urdos_store_alarm(&store));
    CHECK_EQ_U(state_of(&ref), 0);

    /* A current page that says it is another store's, its checksum made again: counted, not a reason to refuse the store. */
    {
        uint16_t where = map[1];

        CHECK(where != URDOS_STORE_NO_PAGE);
        page = &flash.bytes[(uint32_t)where * 256u];
        page[1] ^= 0x40u;
        checksum_again(page, store.content);
        flash_model_power_on(&flash);
        CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
        CHECK_EQ_U(store.forged, 1);
        CHECK(urdos_store_alarm(&store));
        CHECK(map[1] != where);
    }
    /* The same change in clear makes a page of another store, and a store in clear is refused for it, as before. */
    cipher_now = NULL;
    geometry(256u, 4096u, 6u);
    CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK(urdos_store_write(&store, 300u, (const uint8_t *)"clear", 5u));
    page = &flash.bytes[(uint32_t)map[1] * 256u];
    page[1] ^= 0x40u;
    checksum_again_clear(page, store.content);
    flash_model_power_on(&flash);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_ERR_FORMAT);

    /*
     * A store made under one key does not start under another, nor under the workstation's; nor under its own cipher
     * without the tag: its pages have the tagged layout, which a store without a tag takes for another store's.
     */
    cipher_now = &sealed;
    geometry(256u, 4096u, 6u);
    CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK(urdos_store_write(&store, 300u, (const uint8_t *)"sealed", 6u));
    seal.key[0] ^= 0x01u;
    flash_model_power_on(&flash);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_ERR_FORMAT);
    seal.key[0] ^= 0x01u;
    flash.api.cipher = &urdos_host_store_cipher;
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_ERR_FORMAT);
    flash.api.cipher = &unproven;
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_ERR_FORMAT);
    flash.api.cipher = &sealed;
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK(urdos_store_read(&store, 300u, buf, 6u) && memcmp(buf, "sealed", 6) == 0);
    CHECK_EQ_U(store.forged, 0);
    /* And the other way: a store whose pages carry no tag does not start where they must carry one. */
    flash.api.cipher = &unproven;
    CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK(urdos_store_write(&store, 300u, (const uint8_t *)"hidden", 6u));
    flash.api.cipher = &sealed;
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_ERR_FORMAT);
    cipher_now = NULL;
}

/* ---- a tag that cannot be computed, and a page that does not read back ---- */
static bool read_fails_next;
static bool armed_read(void *ctx, uint32_t at, uint8_t *buf, size_t len)
{
    if (read_fails_next) {
        read_fails_next = false;
        return false;
    }
    return flash.api.read(ctx, at, buf, len);
}

static bool program_then_fail_read(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    bool ok = flash.api.program(ctx, at, data, len);

    /* The page is programmed whole; the read that checks it fails once. */
    read_fails_next = ok;
    return ok;
}

static void test_tag_refusals(void)
{
    urdos_flash odd;
    uint8_t buf[16];
    uint16_t logical;

    cipher_now = &sealed;
    geometry(256u, 4096u, 6u);
    logical = urdos_store_max_logical_pages(&flash.api);
    /* No tag, no page: the format writes nothing. */
    seal.tag_fails = true;
    CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, logical), URDOS_STORE_ERR_FLASH);
    CHECK_EQ_U(flash.programs, 0);
    seal.tag_fails = false;
    CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK(urdos_store_write(&store, 0u, (const uint8_t *)"0123456789", 10u));
    /* A write whose tag cannot be computed: refused, nothing counted, and the store writes when the tag can be had again. */
    seal.tag_fails = true;
    CHECK(!urdos_store_write(&store, 0u, (const uint8_t *)"abcdefghij", 10u));
    seal.tag_fails = false;
    CHECK(urdos_store_read(&store, 0u, buf, 10u) && memcmp(buf, "0123456789", 10) == 0);
    seal.tag_fails = true;
    /* A start where no tag can be checked: the flash does not read, which is no forgery. */
    flash_model_power_on(&flash);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_ERR_FLASH);
    CHECK_EQ_U(store.forged, 0);
    seal.tag_fails = false;
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
    /* A read whose tag cannot be computed refuses the page and counts nothing. */
    seal.tag_fails = true;
    CHECK(!urdos_store_read(&store, 0u, buf, 10u));
    CHECK(!urdos_store_alarm(&store));
    seal.tag_fails = false;
    CHECK(urdos_store_read(&store, 0u, buf, 10u) && memcmp(buf, "0123456789", 10) == 0);
    CHECK(urdos_store_write(&store, 0u, (const uint8_t *)"abcdefghij", 10u));
    CHECK(!urdos_store_alarm(&store));
    CHECK_EQ_U(store.forged, 0);
    CHECK(urdos_store_alarm(NULL) == false);
    CHECK(urdos_store_of(NULL) == NULL);
    CHECK(urdos_store_of(urdos_store_storage(&store)) == &store);
    {
        urdos_storage other = *urdos_store_storage(&store);

        other.read = NULL;
        CHECK(urdos_store_of(&other) == NULL);
    }

    /*
     * A page that is programmed and whose read back fails: the write fails, and the page may be on the flash whole. The
     * next page takes another running number, so that a start finds the ring in the order the store wrote it.
     */
    odd = flash.api;
    odd.read = armed_read;
    odd.program = program_then_fail_read;
    CHECK_EQ_U(urdos_store_mount(&store, &odd, map, logical), URDOS_STORE_OK);
    CHECK(!urdos_store_write(&store, 20u, (const uint8_t *)"first", 5u));
    odd.program = flash.api.program;
    CHECK(urdos_store_write(&store, 40u, (const uint8_t *)"second", 6u));
    flash_model_power_on(&flash);
    CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
    CHECK(urdos_store_read(&store, 40u, buf, 6u) && memcmp(buf, "second", 6) == 0);
    CHECK(urdos_store_read(&store, 0u, buf, 10u) && memcmp(buf, "abcdefghij", 10) == 0);
    CHECK(!flash.violation);
    cipher_now = NULL;
}

/*
 * ---- the card on a store whose pages carry their tag ---- The card's suite on the store
 * (tests/test_card_store.c: the same answers, a cut at every operation, a flash that refuses while
 * the card stays powered) under the workstation's cipher with its tag; then a page changed with its
 * checksum made again, found at the start and found by a command, each counted as a countermeasure's
 * fault in the platform's count with the store's source.
 */
static void test_card_tagged(void)
{
    /* 104, the slice store's logical pages (tests/support.c SLICE_LOGICAL_PAGES). */
    uint16_t before[106]; /* tests/support.c SLICE_LOGICAL_PAGES (104 to 106) */
    uint16_t count = 0u;
    uint8_t source = 0u;
    uint16_t logical;
    uint16_t lpn;
    uint16_t ppn;
    uint16_t changed = 0u;
    unsigned sw;
    unsigned i;

    test_store_cipher = &urdos_host_store_cipher;
    test_card_store();

    fresh_on(TEST_ON_SLICE_SECTOR, 0u);
    CHECK(test_card_platform() != NULL);
    CHECK(!urdos_applet_rt_fault_count(test_card_platform(), &count, &source) || count == 0u);
    logical = card_store.logical_pages;
    CHECK(logical <= sizeof(before) / sizeof(before[0]));
    if (logical > sizeof(before) / sizeof(before[0])) {
        return;
    }
    /* A page that no logical page names any more: changed, its checksum made again. */
    for (ppn = 0u; ppn < card_store.pages; ppn++) {
        uint8_t *page = &card_flash.bytes[(uint32_t)ppn * card_flash.api.program_unit];
        bool named = false;

        for (lpn = 0u; lpn < logical; lpn++) {
            named = named || card_store.map[lpn] == ppn;
        }
        if (!named && (page[0] == 0xD1u || page[0] == 0xA7u)) {
            page[URDOS_STORE_HEADER_V3_TAGGED + 3u] ^= 0x08u;
            checksum_again(page, card_store.content);
            break;
        }
    }
    CHECK(ppn < card_store.pages);
    CHECK(power_cycle());
    CHECK(urdos_applet_rt_fault_count(test_card_platform(), &count, &source));
    CHECK_EQ_U(count, 1);
    CHECK_EQ_U(source, URDOS_FAULT_STORE_TAG);
    CHECK(!urdos_card_terminated(&card));
    /* Every start finds it again until its unit is erased. */
    CHECK(power_cycle());
    CHECK(urdos_applet_rt_fault_count(test_card_platform(), &count, &source) && count == 2u);

    /* A command that reads a page changed while the card runs: refused, and counted before it is answered. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C A0000000871002FF49FF0589"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F20"), 0x9000);
    memcpy(before, card_store.map, logical * sizeof(before[0]));
    CHECK_EQ_U(run_hex("00 D6 00 00 04 C25C25C2"), 0x9000);
    CHECK(urdos_applet_rt_fault_count(test_card_platform(), &count, NULL) && count == 2u);
    for (lpn = 0u; lpn < logical; lpn++) {
        if (card_store.map[lpn] != before[lpn] && card_store.map[lpn] != URDOS_STORE_NO_PAGE) {
            uint8_t *page = &card_flash.bytes[(uint32_t)card_store.map[lpn] * card_flash.api.program_unit];
            uint8_t plain[URDOS_STORE_PAGE_MAX];

            /* Only the logical page that holds the file's first octets. */
            memcpy(plain, &page[URDOS_STORE_HEADER_V3_TAGGED], card_store.content);
            if (urdos_host_store_cipher.apply(NULL, page_seq_of(page), card_store.map[lpn], lpn, plain, card_store.content) &&
                holds_octets(plain, card_store.content, (const uint8_t *)"\xC2\x5C\x25\xC2", 4u)) {
                page[URDOS_STORE_HEADER_V3_TAGGED] ^= 0x01u;
                checksum_again(page, card_store.content);
                changed++;
            }
        }
    }
    CHECK_EQ_U(changed, 1);
    for (i = 0u; i < URDOS_STORE_CACHE_SLOTS; i++) {
        card_store.cache[i].used = false;
    }
    sw = run_hex("00 B0 00 00 04");
    CHECK(sw != 0x9000u);
    CHECK(urdos_applet_rt_fault_count(test_card_platform(), &count, &source) && count == 3u && source == URDOS_FAULT_STORE_TAG);
    CHECK(!urdos_card_terminated(&card));
    printf("store tags, the card: its suite on the store under the workstation's cipher and tag; a changed page counted at "
           "two starts and at the command that read one (status %04X)\n", sw);
    test_store_cipher = NULL;
}

/*
 * ---- a store of the format before version 3 (A403) ---- The images of tests/data/store_legacy.inc
 * were written by the store as it was before version 3 (format versions 1 and 2), each formatted
 * and given the transactions below, which the image's generator runs with the same formula.
 */
#define LEGACY_TRANSACTIONS 10u

static uint8_t legacy_octet(unsigned t, uint32_t i)
{
    return (uint8_t)(0x5Au ^ (t * 31u) ^ (i * 7u));
}

static void legacy_write(unsigned t, uint32_t size, uint32_t *at, uint32_t *len)
{
    uint32_t room;

    *at = (t * 53u + 11u) % size;
    room = size - *at;
    *len = 1u + (t * 29u) % ((room < 120u) ? room : 120u);
}

static void legacy_apply(uint8_t *data, uint32_t size, unsigned t)
{
    uint32_t at;
    uint32_t len;
    uint32_t i;

    legacy_write(t, size, &at, &len);
    for (i = 0u; i < len; i++) {
        data[at + i] = legacy_octet(t, i);
    }
}

/* What the image's store holds: even transactions one write, odd ones two (t and t + 100), the seventh given up. */
static void legacy_transactions(uint8_t *data, uint32_t size)
{
    unsigned t;

    memset(data, 0xFF, size);
    for (t = 0u; t < LEGACY_TRANSACTIONS; t++) {
        if (t == 7u) {
            continue;
        }
        legacy_apply(data, size, t);
        if ((t & 1u) != 0u) {
            legacy_apply(data, size, t + 100u);
        }
    }
}

typedef struct {
    const char *what;
    const uint8_t *image;
    size_t len;
    uint8_t version;
    uint16_t program_unit;
    uint32_t erase_unit;
    uint32_t units;
} legacy_image;

static const legacy_image LEGACY[] = {
    { "erase unit of one page", store_v1_one_page, sizeof(store_v1_one_page), URDOS_STORE_VERSION_CLEAR, 32u, 32u, 48u },
    { "erase unit of eight pages", store_v1_eight_pages, sizeof(store_v1_eight_pages), URDOS_STORE_VERSION_CLEAR, 32u, 256u, 12u },
    { "pages of 256 bytes, sectors of 4096", store_v1_sectors, sizeof(store_v1_sectors), URDOS_STORE_VERSION_CLEAR, 256u, 4096u, 6u },
    { "erase unit of one page", store_v2_one_page, sizeof(store_v2_one_page), URDOS_STORE_VERSION_TAGGED, 32u, 32u, 48u },
    { "erase unit of eight pages", store_v2_eight_pages, sizeof(store_v2_eight_pages), URDOS_STORE_VERSION_TAGGED, 32u, 256u, 12u },
    { "pages of 256 bytes, sectors of 4096", store_v2_sectors, sizeof(store_v2_sectors), URDOS_STORE_VERSION_TAGGED, 256u, 4096u, 6u },
};
#define LEGACY_COUNT (sizeof(LEGACY) / sizeof(LEGACY[0]))

/*
 * Each image: started without a write in its own version (its header, its content, what its transactions left); written on
 * and started again, still in it; with a tag, a page changed and its CRC-32 made again is counted as before. A page of
 * version 3 that does not belong (another store's) makes the flash no store of the version before. Formatted, the store
 * is of version 3. The power cuts on each image are test_power_cuts_on's, below.
 */
static void test_legacy(void)
{
    static uint8_t want[REF_MAX];
    static uint8_t got[REF_MAX];
    static uint8_t keep[FLASH_MODEL_BYTES];
    unsigned i;

    for (i = 0u; i < LEGACY_COUNT; i++) {
        const legacy_image *l = &LEGACY[i];
        bool with_tag = l->version == URDOS_STORE_VERSION_TAGGED;
        uint16_t header = with_tag ? URDOS_STORE_HEADER_TAGGED : URDOS_STORE_HEADER;
        uint16_t logical;
        uint32_t size;
        uint16_t ppn;
        uint16_t foreign = URDOS_STORE_NO_PAGE;
        uint8_t commit[URDOS_STORE_PAGE_MAX];
        uint16_t current[MAP_MAX];

        cipher_now = with_tag ? &sealed : NULL;
        geometry(l->program_unit, l->erase_unit, l->units);
        logical = urdos_store_max_logical_pages(&flash.api);
        plant(l->image, l->len);
        memcpy(keep, flash.bytes, flash.api.size);
        flash_model_power_on(&flash);
        CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
        CHECK_EQ_U(flash.ops, 0);
        CHECK_EQ_U(store.version, l->version);
        CHECK_EQ_U(store.header, header);
        CHECK_EQ_U(store.content, l->program_unit - header);
        CHECK_EQ_U(store.forged, 0);
        size = urdos_store_size(&store);
        CHECK_EQ_U(size, (uint32_t)logical * (l->program_unit - header));
        if (size > REF_MAX) {
            CHECK(false);
            continue;
        }
        legacy_transactions(want, size);
        CHECK(urdos_store_read(&store, 0u, got, size) && memcmp(got, want, size) == 0);
        memcpy(current, map, (size_t)logical * sizeof(current[0]));
        /* Written on: the pages it adds are of its version, and a start takes them in it. */
        CHECK(urdos_store_write(&store, 3u, (const uint8_t *)"on and on", 9u));
        memcpy(&want[3], "on and on", 9u);
        flash_model_power_on(&flash);
        CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
        CHECK_EQ_U(store.version, l->version);
        CHECK(urdos_store_read(&store, 0u, got, size) && memcmp(got, want, size) == 0);
        if (with_tag) {
            /* The current page of logical page 0 changed and its CRC-32 made again: its tag does not hold, it is counted. */
            uint8_t *page = &flash.bytes[(uint32_t)map[0] * l->program_unit];

            page[URDOS_STORE_HEADER_TAGGED] ^= 0x01u;
            checksum_again_v2(page, store.content);
            store.cache[0].used = store.cache[1].used = store.cache[2].used = store.cache[3].used = false;
            CHECK(!urdos_store_read(&store, 0u, got, 4u));
            CHECK(urdos_store_alarm(&store));
            flash_model_power_on(&flash);
            CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
            CHECK_EQ_U(store.version, l->version);
            CHECK_EQ_U(store.forged, 1);
        }
        /* Formatted in a version: the version before 3 is this flash's own (1 in clear, 2 with a tag) and no other. */
        CHECK_EQ_U(urdos_store_format_version(&store, &flash.api, map, logical,
                                              with_tag ? URDOS_STORE_VERSION_CLEAR : URDOS_STORE_VERSION_TAGGED), URDOS_STORE_ERR_PARAMETER);
        CHECK_EQ_U(urdos_store_format_version(&store, &flash.api, map, logical, 4u), URDOS_STORE_ERR_PARAMETER);
        CHECK_EQ_U(urdos_store_format_version(&store, &flash.api, map, logical, l->version), URDOS_STORE_OK);
        CHECK_EQ_U(store.version, l->version);
        CHECK(urdos_store_write(&store, 1u, (const uint8_t *)"again", 5u));
        flash_model_power_on(&flash);
        CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
        CHECK_EQ_U(store.version, l->version);
        CHECK(urdos_store_read(&store, 0u, got, 6u) && memcmp(&got[1], "again", 5u) == 0 && got[0] == 0xFFu);
        /* Formatted again: version 3, four octets less content a page, nothing of before. */
        CHECK_EQ_U(urdos_store_format(&store, &flash.api, map, logical), URDOS_STORE_OK);
        CHECK_EQ_U(store.version, URDOS_STORE_VERSION_3);
        CHECK_EQ_U(store.header, header + 4u);
        flash_model_power_on(&flash);
        CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
        CHECK_EQ_U(store.version, URDOS_STORE_VERSION_3);
        CHECK_EQ_U(urdos_store_size(&store), (uint32_t)logical * (l->program_unit - header - 4u));
        CHECK(urdos_store_read(&store, 0u, got, 12u) && got[3] == 0xFFu);
        /* The commit page of that format, made another store's (its id changed, its CRC-64 made again), among the old image's pages. */
        for (ppn = 0u; ppn < store.pages; ppn++) {
            if (flash.bytes[(uint32_t)ppn * l->program_unit] == 0xC0u) {
                memcpy(commit, &flash.bytes[(uint32_t)ppn * l->program_unit], l->program_unit);
                break;
            }
        }
        CHECK(ppn < store.pages);
        commit[1] ^= 0x40u;
        if (with_tag) {
            checksum_again(commit, (uint16_t)(l->program_unit - URDOS_STORE_HEADER_V3_TAGGED));
        } else {
            checksum_again_clear(commit, (uint16_t)(l->program_unit - URDOS_STORE_HEADER_V3));
        }
        /* In place of a page the image's start took for nothing: blank, or a data page no logical page names. */
        memcpy(flash.bytes, keep, flash.api.size);
        for (ppn = 0u; ppn < store.pages && foreign == URDOS_STORE_NO_PAGE; ppn++) {
            uint8_t kind = flash.bytes[(uint32_t)ppn * l->program_unit];
            bool named = false;
            uint16_t k;

            for (k = 0u; k < logical; k++) {
                named = named || current[k] == ppn;
            }
            if (!named && (kind == 0xFFu || kind == 0xD1u || kind == 0xA7u)) {
                foreign = ppn;
            }
        }
        CHECK(foreign != URDOS_STORE_NO_PAGE);
        if (foreign != URDOS_STORE_NO_PAGE) {
            memcpy(&flash.bytes[(uint32_t)foreign * l->program_unit], commit, l->program_unit);
            flash_model_power_on(&flash);
            CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_ERR_FORMAT);
            /* Without it, the image starts in its version as before. */
            memcpy(flash.bytes, keep, flash.api.size);
            CHECK_EQ_U(urdos_store_mount(&store, &flash.api, map, logical), URDOS_STORE_OK);
            CHECK_EQ_U(store.version, l->version);
            legacy_transactions(want, size);
            CHECK(urdos_store_read(&store, 0u, got, size) && memcmp(got, want, size) == 0);
        }
        CHECK(!flash.violation);
    }
    cipher_now = NULL;
    printf("store, format version 3 (A403): %u images of versions 1 and 2 made by the store before it, each started in its own "
           "version, read, written on, formatted to version 3; a page of version 3 among them makes no store of the version before\n",
           (unsigned)LEGACY_COUNT);
}

void test_flash_store(void)
{
    static const urdos_store_cipher *const proofs[] = { NULL, &sealed };
    unsigned p;

    test_crc();
    test_tag_vectors();
    /* Each part in clear, then with the pages ciphered and tagged (design row C25), the same results. */
    for (p = 0u; p < sizeof(proofs) / sizeof(proofs[0]); p++) {
        cipher_now = proofs[p];
        test_basics();
        /* The erase unit is the page, as on the SAM3S4B; then several pages in an erase unit, as on the Pico 2. */
        test_room("erase unit of one page", 32u, 32u, 48u);
        test_room("erase unit of eight pages", 32u, 256u, 12u);
        test_room("pages of 256 bytes, sectors of 4096", 256u, 4096u, 6u);
        test_power_cuts("erase unit of one page", 32u, 32u, 48u, 60u, 3u);
        test_power_cuts("erase unit of eight pages", 32u, 256u, 12u, 60u, 3u);
        test_power_cuts("pages of 256 bytes, sectors of 4096", 256u, 4096u, 6u, 24u, 2u);
        /* Board B2's geometry (draft): pages of 256 in erase units of 8 KB, 32 pages a unit. */
        test_room("pages of 256 bytes, erase units of 8192", 256u, 8192u, 5u);
        test_power_cuts("pages of 256 bytes, erase units of 8192", 256u, 8192u, 5u, 40u, 2u);
    }
    cipher_now = NULL;
    test_tag_bits("pages of 32 bytes", 32u, 32u, 48u);
    test_tag_bits("pages of 256 bytes, sectors of 4096", 256u, 4096u, 6u);
    test_forged_mount();
    test_tag_refusals();
    test_card_tagged();
    /* A403: stores of the versions before 3, as the store before it wrote them, started, written on and cut in their version. */
    test_legacy();
    {
        unsigned i;

        for (i = 0u; i < LEGACY_COUNT; i++) {
            const legacy_image *l = &LEGACY[i];

            cipher_now = (l->version == URDOS_STORE_VERSION_TAGGED) ? &sealed : NULL;
            test_power_cuts_on(l->what, l->program_unit, l->erase_unit, l->units, (l->program_unit == 256u) ? 24u : 60u,
                               (l->program_unit == 256u) ? 2u : 3u, l->image, l->len, l->version);
        }
        cipher_now = NULL;
    }
}
