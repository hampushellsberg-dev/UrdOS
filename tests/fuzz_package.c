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
 * UrdOS tests: the package interpreter under input nobody wrote. Two sources of packages, a
 * round each in turn:
 *
 *   - A generator of its own makes packages that are nearly right: trees of values under the
 *     tags the format uses, with element headers where they belong, then octets changed, cut
 *     out, put in, the end cut off. These reach the frame and the members' checks.
 *   - The small profile of the tests (pkg_text.h: an MF, PUK and PIN codes, generic file
 *     management with a BER-TLV EF of two objects besides, a USIM and its authentication), with
 *     a security domain of two keys and an RFM instance for the USIM besides, changed: elements
 *     dropped, doubled or
 *     swapped, values inside given other octets, tags renumbered, then sometimes octets as
 *     above. These reach the files, the PINs and the objects. One round in sixteen leaves it
 *     unchanged, and then it has to install, with every file, PIN and object it has.
 *
 * Each package goes through an installation twice, whole and in pieces of sizes drawn at random,
 * on a storage whose transaction is real: a refused installation is undone.
 *
 * What has to hold whatever the input: the two installations end the same, say the same and
 * leave the same storage; an installation ends installed or given up, never both and never
 * neither; its answer fits where it is written; a package that was given up left its
 * transaction given up and the storage as it found it; one that was installed left a file
 * system that mounts, with the files it made. Run under the sanitizers, it also has to touch
 * no memory that is not its own. The last line counts how far the changed profiles got.
 *
 * Usage: urdos-fuzz-package <rounds> [seed]
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A BER-TLV EF '6F03' of 32 octets with two objects, its content in two pieces, among the files of generic file management. */
#define SMALL_BER_TLV_EF "62{ 82 02 79 21 83 02 6F 03 8B 03 2F 06 01 80 01 20 } 81 03 81 02 01 81 05 02 9F 1F 01 AA "
/* The MNO-SD with an AES KIc and KID of key version 2, and an RFM instance with the USIM as its ADF (TCA v3.4.1 clauses 8.6 and 8.8). */
#define SMALL_SD                                                                                                                  \
    "A6{ A0{ 81 01 09 } A1{ 4F 07 A0 00 00 01 51 53 50 4F 08 A0 00 00 01 51 53 50 41 4F 08 A0 00 00 01 51 00 00 00 82 03 82 DC 00 " \
    "C9 03 81 01 00 } A2{ 30{ 95 01 18 82 01 01 83 01 02 30{ 30{ 80 01 88 86 10 00 11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF } } } " \
    "30{ 95 01 14 82 01 02 83 01 02 30{ 30{ 80 01 88 86 10 FF EE DD CC BB AA 99 88 77 66 55 44 33 22 11 00 87 01 08 } } } } } "
#define SMALL_RFM                                                                                                                 \
    "A7{ A0{ 81 01 0A } 4F 09 A0 00 00 05 59 10 10 00 01 A0{ 04 03 B0 01 40 } 81 01 02 04 01 00 04 01 00 30{ 80 10 " PKG_USIM_AID \
    " 81 01 00 82 01 00 } } "
/* The domain, its key set, the RFM instance, and the domain's OTA counters, made with it. */
#define SMALL_SD_OBJECTS 4u
#define SMALL_WITH_BER_TLV                                                                                                        \
    PKG_SMALL_HEADER PKG_SMALL_MF PKG_SMALL_PUK PKG_SMALL_PIN_MF PKG_GFM_OPEN PKG_GFM_DF PKG_GFM_EF1 SMALL_BER_TLV_EF PKG_GFM_EF2 \
        PKG_GFM_CLOSE PKG_SMALL_USIM PKG_SMALL_PIN_USIM PKG_SMALL_AKA SMALL_SD SMALL_RFM PKG_SMALL_END

#include "pkg_text.h"
#include "urdos/bertlv.h"
#include "urdos/package.h"
#include "urdos/sd.h"

static uint64_t state = 0x9E3779B97F4A7C15ull;

static uint32_t draw(void)
{
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return (uint32_t)(state >> 16);
}

static uint32_t below(uint32_t n)
{
    return (n == 0u) ? 0u : draw() % n;
}

/* ---- a storage whose transaction is real, and counted ---- */

static uint8_t memory[65536];
static uint8_t shadow[sizeof(memory)];      /* the storage as the transaction found it */
static uint8_t empty_image[sizeof(memory)]; /* an empty file system */
static uint8_t final_whole[sizeof(memory)];
static urdos_fs fs;
static unsigned begins, commits, aborts;
/* The files, PINs and objects the installation had made when its transaction ended. */
static unsigned files_at_end, pins_at_end, objects_at_end;
/* Installed packages whose BER-TLV files hold objects: that the changed profiles still reach the objects' check. */
static unsigned long with_ber_objects;
/* Installed changed profiles with an RFM instance: that they still reach the security domains and RFM. */
static unsigned long with_rfm;

static bool memory_read(void *ctx, uint32_t at, uint8_t *into, size_t len)
{
    (void)ctx;
    if (at > sizeof(memory) || len > sizeof(memory) - at) {
        return false;
    }
    memcpy(into, &memory[at], len);
    return true;
}

static bool memory_write(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    (void)ctx;
    if (at > sizeof(memory) || len > sizeof(memory) - at) {
        return false;
    }
    memcpy(&memory[at], data, len);
    return true;
}

static bool memory_begin(void *ctx)
{
    (void)ctx;
    begins++;
    memcpy(shadow, memory, sizeof(memory));
    return true;
}

static void note_end(void)
{
    files_at_end = fs.node_count;
    pins_at_end = fs.pin_count;
    objects_at_end = fs.object_count;
}

static bool memory_commit(void *ctx)
{
    (void)ctx;
    commits++;
    note_end();
    return true;
}

static void memory_abort(void *ctx)
{
    (void)ctx;
    aborts++;
    note_end();
    memcpy(memory, shadow, sizeof(memory));
}

/* ---- packages that are nearly right ---- */

static uint8_t package[16384];
static size_t package_len;

static size_t put_header(uint8_t *into, uint32_t form, uint32_t number, size_t length)
{
    size_t at = 0;

    if (number < 31u) {
        into[at++] = (uint8_t)(form | number);
    } else {
        into[at++] = (uint8_t)(form | 0x1Fu);
        if (number >= 128u) {
            into[at++] = (uint8_t)(0x80u | (number >> 7));
        }
        into[at++] = (uint8_t)(number & 0x7Fu);
    }
    if (length < 0x80u) {
        into[at++] = (uint8_t)length;
    } else if (length < 0x100u) {
        into[at++] = 0x81u;
        into[at++] = (uint8_t)length;
    } else {
        into[at++] = 0x82u;
        into[at++] = (uint8_t)(length >> 8);
        into[at++] = (uint8_t)length;
    }
    return at;
}

/* A value, and what is in it, to a depth. Returns its size at into, which has room for cap octets. */
static size_t tree(uint8_t *into, size_t cap, unsigned depth)
{
    static uint8_t scratch[10][2048];
    uint8_t *content = scratch[depth];
    size_t size = 0;
    uint32_t form = (below(8u) == 0u) ? ((below(2u) != 0u) ? 0x00u : 0xC0u) : 0x80u;
    uint32_t number = (below(6u) == 0u) ? below(200u) : below(12u);
    size_t header;

    if (depth < 9u && below(3u) != 0u) {
        unsigned parts = below(5u);

        for (unsigned i = 0; i < parts && size < 600u; i++) {
            size += tree(&content[size], sizeof(scratch[0]) - size, depth + 1u);
        }
        form |= 0x20u;
    } else {
        size = (below(20u) == 0u) ? 200u + below(400u) : below(12u);
        for (size_t i = 0; i < size; i++) {
            content[i] = (uint8_t)draw();
        }
    }
    if (size + 6u > cap) {
        size = 0;
    }
    header = put_header(into, form, number, size);
    memcpy(&into[header], content, size);
    return header + size;
}

/* An element: its tag, its header, and a tree or two behind it. */
static size_t element(uint8_t *into, uint32_t number, bool with_header)
{
    static uint8_t content[6000];
    size_t size = 0;
    size_t header;

    if (with_header) {
        uint8_t inner[8];
        size_t inner_size = 0;

        if (below(2u) != 0u) {
            inner[inner_size++] = 0x80u;
            inner[inner_size++] = 0x00u;
        }
        inner[inner_size++] = 0x81u;
        inner[inner_size++] = 0x01u;
        inner[inner_size++] = (uint8_t)below(128u);
        size += put_header(&content[size], 0xA0u, 0u, inner_size);
        memcpy(&content[size], inner, inner_size);
        size += inner_size;
    }
    for (unsigned parts = below(3u); parts > 0u && size < 1500u; parts--) {
        size += tree(&content[size], sizeof(content) - size, 2u);
    }
    header = put_header(into, 0xA0u, number, size);
    memcpy(&into[header], content, size);
    return header + size;
}

static void make_package(void)
{
    /* A profile header the card takes: version 3.4, an ICCID, no service, no template. */
    static const uint8_t header[] = { 0xA0, 0x16, 0x80, 0x01, 0x03, 0x81, 0x01, 0x04, 0x83, 0x0A, 0x89, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89,
                                      0x01, 0x23, 0x41, 0xA5, 0x00, 0xA6, 0x00 };
    static const uint8_t end[] = { 0xAA, 0x07, 0xA0, 0x05, 0x80, 0x00, 0x81, 0x01, 0x1F };
    unsigned elements = below(5u);

    package_len = 0;
    if (below(10u) != 0u) {
        memcpy(package, header, sizeof(header));
        package_len = sizeof(header);
        /* Sometimes with a service or a template in its lists. */
        if (below(4u) == 0u) {
            package[1] = 0x18u;
            package[21] = 0x02u;
            memmove(&package[24], &package[22], 2);
            package[22] = (uint8_t)(0x80u | below(31u));
            package[23] = 0x00u;
            package_len += 2u;
        }
    } else {
        package_len += element(&package[package_len], 0u, false);
    }
    for (unsigned i = 0; i < elements && package_len < 2000u; i++) {
        package_len += element(&package[package_len], (below(4u) == 0u) ? below(300u) : below(36u), below(8u) != 0u);
    }
    if (below(10u) != 0u) {
        memcpy(&package[package_len], end, sizeof(end));
        package_len += sizeof(end);
    }
    /* Then what a line, or an attacker, does to it. */
    for (unsigned changes = (below(3u) == 0u) ? 1u + below(3u) : 0u; changes > 0u && package_len > 0u; changes--) {
        size_t at = below((uint32_t)package_len);

        switch (below(5u)) {
        case 0:
            package[at] = (uint8_t)draw();
            break;
        case 1:
            package[at] = (uint8_t)(package[at] ^ (1u << below(8u)));
            break;
        case 2:
            memmove(&package[at], &package[at + 1u], package_len - at - 1u);
            package_len--;
            break;
        case 3:
            memmove(&package[at + 1u], &package[at], package_len - at);
            package[at] = (uint8_t)draw();
            package_len++;
            break;
        default:
            package_len = at;
            break;
        }
    }
}

/* ---- the small profile, changed ---- */

static uint8_t small[4096];
static size_t small_len;

typedef struct {
    size_t at;      /* where its tag begins */
    size_t content; /* where its contents begin */
    size_t length;
    unsigned depth; /* 0: an element */
    bool constructed;
} value_place;

/* Every value of octets that read as DER, depth first; false when they do not read. */
static bool walk(const uint8_t *data, size_t from, size_t to, unsigned depth, value_place *places, size_t *count, size_t cap)
{
    size_t at = from;

    while (at < to) {
        size_t start = at;
        bool constructed = (data[at] & 0x20u) != 0u;
        size_t length = 0;

        if ((data[at] & 0x1Fu) == 0x1Fu) {
            at++;
            while (at < to && (data[at] & 0x80u) != 0u) {
                at++;
            }
        }
        at++;
        if (at >= to) {
            return false;
        }
        if (data[at] < 0x80u) {
            length = data[at++];
        } else {
            size_t n = data[at++] & 0x7Fu;

            if (n == 0u || n > 2u || n > to - at) {
                return false;
            }
            while (n-- > 0u) {
                length = (length << 8) | data[at++];
            }
        }
        if (length > to - at) {
            return false;
        }
        if (*count < cap) {
            places[*count] = (value_place){ start, at, length, depth, constructed };
            (*count)++;
        }
        if (constructed && !walk(data, at, at + length, depth + 1u, places, count, cap)) {
            return false;
        }
        at += length;
    }
    return true;
}

/* One value of the package, at random, that satisfies a condition; NULL when there is none. */
static const value_place *pick(const value_place *places, size_t count, bool elements, bool primitive)
{
    size_t found = 0;
    size_t chosen;

    for (size_t i = 0; i < count; i++) {
        found += (elements ? places[i].depth == 0u : (primitive ? !places[i].constructed && places[i].length > 0u : places[i].depth > 0u)) ? 1u : 0u;
    }
    if (found == 0u) {
        return NULL;
    }
    chosen = below((uint32_t)found);
    for (size_t i = 0; i < count; i++) {
        if (elements ? places[i].depth == 0u : (primitive ? !places[i].constructed && places[i].length > 0u : places[i].depth > 0u)) {
            if (chosen-- == 0u) {
                return &places[i];
            }
        }
    }
    return NULL;
}

/* Returns whether the package is the small profile unchanged. */
static bool change_small(void)
{
    static value_place places[1024];
    unsigned changes = (below(16u) == 0u) ? 0u : 1u + below(3u);
    bool unchanged = changes == 0u;

    memcpy(package, small, small_len);
    package_len = small_len;
    for (; changes > 0u; changes--) {
        size_t count = 0;
        const value_place *v;
        unsigned kind = below(8u);

        if (kind < 6u && !walk(package, 0, package_len, 0u, places, &count, sizeof(places) / sizeof(places[0]))) {
            kind = 6u;
        }
        switch (kind) {
        case 0: /* an element dropped */
            v = pick(places, count, true, false);
            if (v != NULL) {
                size_t size = v->content + v->length - v->at;

                memmove(&package[v->at], &package[v->at + size], package_len - v->at - size);
                package_len -= size;
            }
            break;
        case 1: /* an element doubled */
            v = pick(places, count, true, false);
            if (v != NULL) {
                size_t size = v->content + v->length - v->at;

                if (package_len + size <= sizeof(package)) {
                    memmove(&package[v->at + size], &package[v->at], package_len - v->at);
                    package_len += size;
                }
            }
            break;
        case 2: /* an element and the one behind it swapped */
            v = pick(places, count, true, false);
            if (v != NULL) {
                static uint8_t first[sizeof(package)];
                size_t size = v->content + v->length - v->at;
                size_t next = v->at + size;
                const value_place *w = NULL;

                for (size_t i = 0; i < count; i++) {
                    if (places[i].depth == 0u && places[i].at == next) {
                        w = &places[i];
                    }
                }
                if (w != NULL) {
                    size_t other = w->content + w->length - w->at;

                    memcpy(first, &package[v->at], size);
                    memmove(&package[v->at], &package[next], other);
                    memcpy(&package[v->at + other], first, size);
                }
            }
            break;
        case 3: /* the octets of a value inside an element, other ones of the same number */
            v = pick(places, count, false, true);
            if (v != NULL) {
                for (size_t i = 0; i < v->length; i++) {
                    package[v->content + i] = (uint8_t)draw();
                }
            }
            break;
        case 4: /* the same, with the values at the edges: all zeros, all ones, one octet different */
            v = pick(places, count, false, true);
            if (v != NULL) {
                switch (below(3u)) {
                case 0:
                    memset(&package[v->content], 0x00, v->length);
                    break;
                case 1:
                    memset(&package[v->content], 0xFF, v->length);
                    break;
                default:
                    package[v->content + below((uint32_t)v->length)] ^= (uint8_t)(1u + below(255u));
                    break;
                }
            }
            break;
        case 5: /* the tag of a value inside an element: another number, the same class and form */
            v = pick(places, count, false, false);
            if (v != NULL && (package[v->at] & 0x1Fu) != 0x1Fu) {
                package[v->at] = (uint8_t)((package[v->at] & 0xE0u) | below(31u));
            }
            break;
        default: { /* octets, as for the generator's packages */
            size_t at = below((uint32_t)package_len);

            switch (below(5u)) {
            case 0:
                package[at] = (uint8_t)draw();
                break;
            case 1:
                package[at] = (uint8_t)(package[at] ^ (1u << below(8u)));
                break;
            case 2:
                memmove(&package[at], &package[at + 1u], package_len - at - 1u);
                package_len--;
                break;
            case 3:
                if (package_len < sizeof(package)) {
                    memmove(&package[at + 1u], &package[at], package_len - at);
                    package[at] = (uint8_t)draw();
                    package_len++;
                }
                break;
            default:
                package_len = at;
                break;
            }
            break;
        }
        }
        if (package_len == 0u) {
            break;
        }
    }
    return unchanged;
}

/* ---- the installation, whole and in pieces ---- */

static const urdos_storage storage = { NULL, sizeof(memory), memory_read, memory_write, memory_begin, memory_commit, memory_abort, NULL, NULL };
static unsigned long failures;

static void fail(const char *what, unsigned long round)
{
    failures++;
    if (failures <= 10u) {
        printf("FAILED round %lu: %s; package of %zu:", round, what, package_len);
        for (size_t i = 0; i < package_len && i < 64u; i++) {
            printf(" %02X", package[i]);
        }
        printf("\n");
    }
}

static size_t install_in(bool pieces, urdos_install_report *report, uint8_t *response, unsigned long round)
{
    static urdos_install install;
    urdos_storage plain = storage;
    urdos_fs again;
    size_t at = 0;
    bool goes_on = true;
    bool installed;
    size_t size;

    plain.begin = NULL;
    plain.commit = NULL;
    plain.abort = NULL;
    memcpy(memory, empty_image, sizeof(memory));
    if (urdos_fs_mount(&fs, &storage) != URDOS_FS_OK) {
        fail("no file system", round);
        return 0;
    }
    begins = commits = aborts = 0;
    files_at_end = pins_at_end = objects_at_end = 0;
    urdos_install_begin(&install, &fs);
    while (at < package_len && goes_on) {
        size_t take = pieces ? 1u + below(40u) : package_len;

        if (take > package_len - at) {
            take = package_len - at;
        }
        goes_on = urdos_install_feed(&install, &package[at], take);
        at += take;
    }
    installed = urdos_install_finish(&install);
    *report = *urdos_install_result(&install);
    if (installed != report->installed || installed == report->aborted || report->count == 0u ||
        report->count > URDOS_INSTALL_WARNINGS + 1u) {
        fail("an installation that is neither installed nor given up, or both", round);
    }
    if (begins != 1u || commits != (installed ? 1u : 0u) || aborts != (installed ? 0u : 1u)) {
        fail("a transaction that was not ended once", round);
    }
    if (!installed && memcmp(memory, empty_image, sizeof(memory)) != 0) {
        fail("a package given up left the storage changed", round);
    }
    if (installed && (urdos_fs_mount(&again, &plain) != URDOS_FS_OK || again.node_count != files_at_end || again.pin_count != pins_at_end ||
                      again.object_count != objects_at_end)) {
        fail("an installed package left a file system that does not mount with what it made", round);
    }
    /* The installer holds every BER-TLV body to the rules at its end; an installed one has to read as objects. */
    if (installed && again.mounted) {
        bool objects = false;

        if (urdos_bertlv_files_check(&again) != URDOS_BERTLV_OK) {
            fail("an installed package left a BER-TLV file whose body is no set of objects", round);
        }
        for (urdos_node node = 0; node < again.node_count; node++) {
            urdos_file_info info;
            size_t got = 0u;
            size_t total = 0u;

            if (urdos_fs_info(&again, node, &info) && info.kind == URDOS_FILE_EF_BER_TLV && (info.flags & URDOS_FILE_LINK) == 0u &&
                urdos_bertlv_tags(&again, node, 0u, NULL, 0u, &got, &total) == URDOS_BERTLV_OK && total != 0u) {
                objects = true;
            }
        }
        with_ber_objects += (objects && !pieces) ? 1u : 0u;
    }
    /* What the security domains and RFM left: every key set and RFM instance has its domain, every RFM's ADF is there, a TAR is one instance's. */
    if (installed && again.mounted) {
        bool rfm_found = false;

        for (urdos_object object = 0; object < again.object_count; object++) {
            urdos_object_info info;
            urdos_sd domain;

            if (urdos_fs_object_info(&again, object, &info) && info.kind == URDOS_OBJECT_KEYSET && !urdos_sd_read(&again, (uint8_t)(info.variant >> 4), &domain)) {
                fail("an installed package left a key set without its security domain", round);
            }
        }
        for (uint8_t index = 0u; index < URDOS_RFM_MAX; index++) {
            urdos_rfm rfm;
            urdos_rfm other;
            urdos_sd domain;
            uint8_t found = 0u;
            bool adf;

            if (!urdos_rfm_read(&again, index, &rfm)) {
                continue;
            }
            rfm_found = true;
            adf = rfm.adf_aid_len == 0u;
            for (urdos_node node = urdos_fs_next_adf(&again, URDOS_NODE_NONE); node != URDOS_NODE_NONE && !adf; node = urdos_fs_next_adf(&again, node)) {
                uint8_t name[URDOS_DF_NAME_MAX];

                adf = urdos_fs_df_name(&again, node, name) == rfm.adf_aid_len && memcmp(name, rfm.adf_aid, rfm.adf_aid_len) == 0;
            }
            if (!urdos_sd_read(&again, rfm.sd, &domain) || !adf) {
                fail("an installed package left an RFM instance without its security domain or its ADF", round);
            }
            for (uint8_t t = 0u; t < rfm.tar_count; t++) {
                if (!urdos_rfm_by_tar(&again, rfm.tars[t], &found, &other) || found != index) {
                    fail("an installed package left a TAR that names two RFM instances", round);
                }
            }
        }
        with_rfm += (rfm_found && !pieces) ? 1u : 0u;
    }
    if (installed != (report->status[report->count - 1u].status == URDOS_PE_OK)) {
        fail("the last status and the outcome do not agree", round);
    }
    for (unsigned i = 0; i < report->count; i++) {
        /* A place is inside the package. */
        if (report->status[i].with_offset && report->status[i].offset > package_len) {
            fail("a place beyond the package", round);
        }
    }
    size = urdos_install_response(&install, response, URDOS_INSTALL_RESPONSE_MAX);
    if (size == 0u || size > URDOS_INSTALL_RESPONSE_MAX) {
        fail("no answer", round);
    }
    return size;
}

int main(int argc, char **argv)
{
    unsigned long rounds = (argc > 1) ? strtoul(argv[1], NULL, 10) : 20000ul;
    unsigned long installed = 0, warned = 0;
    unsigned long by_status[32] = { 0 };
    /* The rounds of the small profile: unchanged, installed changed, given up after it made a file, given up before. */
    unsigned long small_rounds = 0, small_unchanged = 0, small_installed = 0, small_made = 0, small_nothing = 0;
    urdos_storage plain = storage;
    urdos_fs empty;

    if (argc > 2) {
        state ^= strtoull(argv[2], NULL, 0);
    }
    plain.begin = NULL;
    plain.commit = NULL;
    plain.abort = NULL;
    small_len = pkg_text(SMALL_WITH_BER_TLV, small, sizeof(small));
    if (small_len == 0u || urdos_fs_format(&empty, &plain, 64u, 16u, 12u) != URDOS_FS_OK) {
        printf("FAILED: the small profile or the empty file system cannot be made\n");
        return 1;
    }
    memcpy(empty_image, memory, sizeof(memory));
    for (unsigned long round = 0; round < rounds; round++) {
        urdos_install_report whole, cut;
        uint8_t whole_response[URDOS_INSTALL_RESPONSE_MAX], cut_response[URDOS_INSTALL_RESPONSE_MAX];
        size_t whole_size, cut_size;
        bool from_small = (round & 1u) != 0u;
        bool unchanged = false;
        unsigned whole_files;

        if (from_small) {
            unchanged = change_small();
        } else {
            make_package();
        }
        memset(&whole, 0, sizeof(whole));
        memset(&cut, 0, sizeof(cut));
        whole_size = install_in(false, &whole, whole_response, round);
        whole_files = files_at_end;
        memcpy(final_whole, memory, sizeof(memory));
        cut_size = install_in(true, &cut, cut_response, round);
        if (memcmp(&whole, &cut, sizeof(whole)) != 0 || whole_size != cut_size || memcmp(whole_response, cut_response, whole_size) != 0 ||
            memcmp(memory, final_whole, sizeof(memory)) != 0 || files_at_end != whole_files) {
            fail("whole and in pieces do not end the same", round);
        }
        if (from_small) {
            small_rounds++;
            if (unchanged) {
                small_unchanged++;
                if (!whole.installed || whole_files != PKG_SMALL_FILES + 1u || pins_at_end != PKG_SMALL_PINS ||
                    objects_at_end != PKG_SMALL_OBJECTS + SMALL_SD_OBJECTS) {
                    fail("the small profile, unchanged, did not install with everything it has", round);
                }
            } else if (whole.installed) {
                small_installed++;
            } else if (whole_files != 0u) {
                small_made++;
            } else {
                small_nothing++;
            }
        }
        if (whole.installed) {
            installed++;
        }
        if (whole.count > 1u) {
            warned++;
        }
        if (whole.count > 0u) {
            unsigned status = whole.status[whole.count - 1u].status;

            by_status[(status < 32u) ? status : 0u]++;
        }
    }
    printf("fuzz, packages: %lu rounds, %lu installed, %lu with a warning; ended with", rounds, installed, warned);
    for (unsigned status = 0; status < 32u; status++) {
        if (by_status[status] != 0u) {
            printf(" %u: %lu", status, by_status[status]);
        }
    }
    printf("; %lu failed\n", failures);
    printf("fuzz, the small profile: %lu rounds; unchanged %lu, installed each time with its %u files; changed and still installed %lu; "
           "given up after it made a file %lu; given up before any file %lu; installed with objects in a BER-TLV file %lu, "
           "with an RFM instance %lu\n",
           small_rounds, small_unchanged, PKG_SMALL_FILES + 1u, small_installed, small_made, small_nothing, with_ber_objects, with_rfm);
    if (rounds >= 2000u && with_rfm <= small_unchanged) {
        printf("FAILED the changed profiles no longer reach the security domains and RFM\n");
        failures++;
    }
    if (rounds >= 2000u && with_ber_objects <= small_unchanged) {
        printf("FAILED the changed profiles no longer reach the objects of a BER-TLV file\n");
        failures++;
    }
    return (failures == 0u) ? 0 : 1;
}
