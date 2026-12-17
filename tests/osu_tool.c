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
 * UrdOS tests: the eUICC OS Update's check and boot code on image files, for tests/test_os_image.py, which signs the
 * images with Python's cryptography (urdos/osupdate.h).
 *
 *   urdos-osu-tool check <image> <target>[:<roots>] <floor> <public key hex>... (roots:
 *       the root key indexes as bits; 0 when not given) the image as a file: the verdict's
 *       name and words; exit 0 when it passes, 1 when refused, 2 for a usage error
 *   urdos-osu-tool boot <slot 0 image|-> <slot 1 image|-> <absent|0|1> <floor> <named -|0|1> <public key hex>... a region on
 *       the flash model with the images in its two slots and a record: none ("absent": no OS installed), or an installed OS
 *       idle (0) or with an update armed (1) in the slot that does not run, its floor, and the running image named by its slot
 *       (its identity, version and rollback version from its header; bound to its key, key 0 when "-"; installation 1); no
 *       carry. Started once: RUN with the running image's version and its slot ("trial" for a trial start), or NONE with the
 *       check's verdict, then the record's outcome, verdict and floor; exit 0 / 1 / 2
 *
 * The target is "workstation" or "pico2"; a key is '04' X Y on NIST P-256, by its index on the command line.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "flash_model.h"
#include "urdos/crypto.h"
#include "urdos/osupdate.h"
#include "urdos/random.h"

static const char *const NAMES[] = {
#define X(name, words) #name,
    URDOS_OSU_VERDICT_ROWS(X)
#undef X
};
static const char *const OUTCOMES[] = {
#define X(name, value, words) #name,
    URDOS_OSU_OUTCOME_ROWS(X)
#undef X
};

/* The region of the tool: two records, a carry, and room for an image of 15 KB in each slot. */
#define PROGRAM 256u
#define ERASE 1024u
#define SLOT 16384u
#define CARRY 2048u
#define SLOT0 4096u
#define SLOT1 (SLOT0 + SLOT)
#define PAYLOAD_AT ERASE
#define REGION (SLOT1 + SLOT)
#define FILE_MAX (URDOS_OSU_HEADER_LEN + SLOT)

static uint8_t file_bytes[FILE_MAX + 1u];
static flash_model model;
static urdos_rsp_public_key keys[URDOS_OSU_KEYS_MAX];
/* A key given as <point>/<set>/<ML-DSA public key> makes the check's boot code a hybrid one. */
static urdos_osu_pq_key pq_keys[URDOS_OSU_KEYS_MAX];
static bool hybrid;
static uint8_t ml_public[2592];

typedef struct {
    const uint8_t *bytes;
    size_t len;
} file_image;

static bool file_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    const file_image *image = (const file_image *)ctx;

    if (at > image->len || len > image->len - at) {
        return false;
    }
    memcpy(out, &image->bytes[at], len);
    return true;
}

static int hex_value(int c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

static bool parse_keys(int count, char **args)
{
    int k;

    if (count < 1 || count > (int)URDOS_OSU_KEYS_MAX) {
        return false;
    }
    memset(keys, 0, sizeof(keys));
    memset(pq_keys, 0, sizeof(pq_keys));
    hybrid = false;
    for (k = 0; k < count; k++) {
        size_t i;
        const char *half = strchr(args[k], '/');

        if (half != NULL) {
            /* <set>/<public key>: the set's digit, then the key in hex, hashed as the boot code holds it. */
            size_t pk_len = urdos_mldsa_public_len((uint8_t)(half[1] - '0'));
            const char *pk = &half[2];

            if (pk_len == 0u || *pk != '/' || strlen(pk + 1) != 2u * pk_len) {
                return false;
            }
            for (i = 0u; i < pk_len; i++) {
                int hi = hex_value(pk[1u + 2u * i]);
                int lo = hex_value(pk[2u + 2u * i]);

                if (hi < 0 || lo < 0) {
                    return false;
                }
                ml_public[i] = (uint8_t)((hi << 4) | lo);
            }
            pq_keys[k].set = (uint8_t)(half[1] - '0');
            if (!urdos_sha256(ml_public, pk_len, pq_keys[k].hash)) {
                return false;
            }
            hybrid = true;
        }
        if ((half != NULL ? (size_t)(half - args[k]) : strlen(args[k])) != 2u * URDOS_RSP_PUBLIC_LEN) {
            return false;
        }
        for (i = 0u; i < URDOS_RSP_PUBLIC_LEN; i++) {
            int hi = hex_value(args[k][2u * i]);
            int lo = hex_value(args[k][2u * i + 1u]);

            if (hi < 0 || lo < 0) {
                return false;
            }
            keys[k].point[i] = (uint8_t)((hi << 4) | lo);
        }
        keys[k].curve = (uint8_t)URDOS_RSP_CURVE_P256;
    }
    return true;
}

static bool parse_target(const char *name, uint8_t *target)
{
    if (strncmp(name, "workstation:", 12u) == 0 || strncmp(name, "pico2:", 6u) == 0) {
        char base[16];
        size_t n = (size_t)(strchr(name, ':') - name);

        memcpy(base, name, n);
        base[n] = '\0';
        return parse_target(base, target);
    }
    if (strcmp(name, "workstation") == 0) {
        *target = URDOS_OSU_TARGET_WORKSTATION;
        return true;
    }
    if (strcmp(name, "pico2") == 0) {
        *target = URDOS_OSU_TARGET_PICO2;
        return true;
    }
    return false;
}

/* A file whole into `file_bytes`; its length, or -1 when it cannot be read or is longer than FILE_MAX. */
static long load_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    size_t n;

    if (f == NULL) {
        return -1;
    }
    n = fread(file_bytes, 1u, sizeof(file_bytes), f);
    fclose(f);
    return (n > FILE_MAX) ? -1 : (long)n;
}

static int check(int argc, char **argv)
{
    file_image image;
    urdos_osu_source source;
    urdos_osu_trust trust;
    urdos_osu_info info;
    urdos_osu_verdict verdict;
    long len;
    const char *roots;

    memset(&trust, 0, sizeof(trust));
    if (argc < 6 || !parse_target(argv[3], &trust.target) || !parse_keys(argc - 5, &argv[5]) || (len = load_file(argv[2])) < 0) {
        return 2;
    }
    image.bytes = file_bytes;
    image.len = (size_t)len;
    source.read = file_read;
    source.ctx = &image;
    source.header_at = 0u;
    source.payload_at = URDOS_OSU_HEADER_LEN;
    source.room = (len >= (long)URDOS_OSU_HEADER_LEN) ? (uint32_t)(len - (long)URDOS_OSU_HEADER_LEN) : 0u;
    source.capacity = SLOT - PAYLOAD_AT;
    trust.keys = keys;
    trust.key_count = URDOS_OSU_KEYS_MAX;
    roots = strchr(argv[3], ':');
    trust.roots = (roots != NULL) ? (uint8_t)strtoul(roots + 1, NULL, 10) : 0u;
    if (hybrid) {
        trust.pq = pq_keys;
        trust.verify = urdos_mldsa_verify;
    }
    verdict = urdos_osu_check(&source, &trust, (uint32_t)strtoul(argv[4], NULL, 10), &info);
    printf("%s %s\n", NAMES[verdict], urdos_osu_verdict_words(verdict));
    if (verdict == URDOS_OSU_OK) {
        printf("version %u.%u.%u rollback %lu payload %lu\n", info.version[0], info.version[1], info.version[2],
               (unsigned long)info.rollback, (unsigned long)info.payload_len);
    }
    return (verdict == URDOS_OSU_OK) ? 0 : 1;
}

/* The headers put into the two slots, for the record that names one of them. */
static uint8_t slot_headers[2][URDOS_OSU_HEADER_LEN];

/* An image file into a slot as the factory or the loader writes it: the header's unit, then the payload from PAYLOAD_AT. */
static bool put_slot(const char *path, uint32_t slot)
{
    uint8_t unit[PROGRAM];
    long len;
    uint32_t at;

    if (strcmp(path, "-") == 0) {
        return true;
    }
    len = load_file(path);
    if (len < (long)URDOS_OSU_HEADER_LEN || len - (long)URDOS_OSU_HEADER_LEN > (long)(SLOT - PAYLOAD_AT)) {
        return false;
    }
    memcpy(slot_headers[(slot == SLOT0) ? 0 : 1], file_bytes, URDOS_OSU_HEADER_LEN);
    memset(unit, 0xFF, sizeof(unit));
    memcpy(unit, file_bytes, URDOS_OSU_HEADER_LEN);
    if (!model.api.program(model.api.ctx, slot, unit, PROGRAM)) {
        return false;
    }
    for (at = 0u; at < (uint32_t)len - URDOS_OSU_HEADER_LEN; at += PROGRAM) {
        uint32_t n = (uint32_t)len - URDOS_OSU_HEADER_LEN - at;

        memset(unit, 0xFF, sizeof(unit));
        memcpy(unit, &file_bytes[URDOS_OSU_HEADER_LEN + at], (n < PROGRAM) ? n : PROGRAM);
        if (!model.api.program(model.api.ctx, slot + PAYLOAD_AT + at, unit, PROGRAM)) {
            return false;
        }
    }
    return true;
}

static int boot(int argc, char **argv)
{
    static uint8_t unit[PROGRAM];
    urdos_osu_medium medium;
    urdos_osu_record record;
    urdos_osu_boot_result result;
    uint32_t at;
    int named;

    if (argc < 8 || !parse_keys(argc - 7, &argv[7])) {
        return 2;
    }
    flash_model_init(&model, REGION, PROGRAM, ERASE);
    for (at = 0u; at < REGION; at += ERASE) {
        if (!model.api.erase(model.api.ctx, at)) {
            return 2;
        }
    }
    memset(&medium, 0, sizeof(medium));
    medium.flash = &model.api;
    medium.slot_at[0] = SLOT0;
    medium.slot_at[1] = SLOT1;
    medium.slot_size = SLOT;
    medium.payload_at = PAYLOAD_AT;
    medium.record_at[0] = 0u;
    medium.record_at[1] = ERASE;
    medium.carry_at = 2u * ERASE;
    medium.carry_size = CARRY;
    medium.trust.keys = keys;
    medium.trust.key_count = URDOS_OSU_KEYS_MAX;
    medium.trust.target = URDOS_OSU_TARGET_WORKSTATION;
    if (!put_slot(argv[2], SLOT0) || !put_slot(argv[3], SLOT1)) {
        return 2;
    }
    named = (strcmp(argv[6], "0") == 0) ? 0 : (strcmp(argv[6], "1") == 0) ? 1 : -1;
    if (strcmp(argv[4], "absent") != 0) {
        uint8_t key = 0u;

        memset(&record, 0, sizeof(record));
        record.present = 1u;
        record.installs = 1u;
        record.state = (strcmp(argv[4], "1") == 0) ? (uint8_t)URDOS_OSU_STATE_PENDING : (uint8_t)URDOS_OSU_STATE_IDLE;
        record.floor = (uint32_t)strtoul(argv[5], NULL, 10);
        if (named >= 0) {
            const uint8_t *h = slot_headers[named];

            record.active = (uint8_t)named;
            memcpy(record.version, &h[17], URDOS_OSU_VERSION_LEN);
            record.rollback = ((uint32_t)h[24] << 24) | ((uint32_t)h[25] << 16) | ((uint32_t)h[26] << 8) | (uint32_t)h[27];
            key = h[10];
            if (!urdos_sha256(h, URDOS_OSU_SIGNED_LEN, record.hash)) {
                return 2;
            }
        }
        if (key >= URDOS_OSU_KEYS_MAX || !urdos_sha256(keys[key].point, URDOS_RSP_PUBLIC_LEN, record.bound) ||
            !urdos_osu_record_write(&medium, &record)) {
            return 2;
        }
    }
    result = urdos_osu_boot(&medium, unit, sizeof(unit));
    if (result.answer == URDOS_OSU_BOOT_RUN) {
        printf("RUN %u.%u.%u slot %u%s", result.info.version[0], result.info.version[1], result.info.version[2], result.slot,
               result.trial ? " trial" : "");
    } else {
        printf("NONE %s", NAMES[result.exec]);
    }
    printf(" %s %s floor %lu\n", OUTCOMES[result.record.outcome], NAMES[result.record.verdict], (unsigned long)result.record.floor);
    return (result.answer == URDOS_OSU_BOOT_RUN) ? 0 : 1;
}

int main(int argc, char **argv)
{
    urdos_crypto_arena_init();
    if (argc >= 2 && strcmp(argv[1], "check") == 0) {
        return check(argc, argv);
    }
    if (argc >= 2 && strcmp(argv[1], "boot") == 0) {
        return boot(argc, argv);
    }
    fprintf(stderr, "usage: urdos-osu-tool check <image> <target> <floor> <key>... | boot <slot0|-> <slot1|-> <absent|0|1> <floor> <named -|0|1> <key>...\n");
    return 2;
}
