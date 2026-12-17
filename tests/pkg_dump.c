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
 * UrdOS tests: what the card's reader and its installation make of a profile package file.
 *
 * Usage: urdos-pkgdump <package> [octets per piece]
 *
 * First the elements as the DER reader finds them, one line each: tag, length, and from the
 * element's header its number and whether it is mandated. Then the package is installed into
 * an empty file system in memory, and the status list and the answer in DER are printed.
 * tests/test_packages.py holds both to a reading of its own.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "urdos/package.h"

static uint8_t memory[1u << 20];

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

typedef struct {
    unsigned elements;
    bool in_header;
    bool mandated;
    bool identified;
    unsigned long identification;
    unsigned long length;
    urdos_der_tag tag;
} listing;

static urdos_der_verdict list_event(void *context, const urdos_der_event *event)
{
    listing *list = context;

    if (event->depth == 1u && event->kind == URDOS_DER_ENTER) {
        list->tag = event->tag;
        list->length = event->length;
        list->mandated = false;
        list->identified = false;
        list->in_header = false;
        return URDOS_DER_GO;
    }
    if (event->depth == 1u) {
        if (event->kind == URDOS_DER_LEAVE) {
            printf("element %u: form %02X number %lu length %lu", list->elements, (unsigned)URDOS_DER_FORM(list->tag),
                   (unsigned long)URDOS_DER_NUMBER(list->tag), list->length);
            if (list->identified) {
                printf(" identification %lu%s", list->identification, list->mandated ? " mandated" : "");
            }
            printf("\n");
            list->elements++;
        } else {
            printf("element %u: not constructed\n", list->elements++);
        }
        return URDOS_DER_GO;
    }
    /* The header of an element: the first member, under 'A0', when the element is not the profile header. */
    if (event->depth == 2u) {
        if (event->kind == URDOS_DER_ENTER && event->offset < 6u && event->tag == URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u) &&
            list->tag != URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u)) {
            list->in_header = true;
            return URDOS_DER_GO;
        }
        list->in_header = false;
        return (event->kind == URDOS_DER_ENTER) ? URDOS_DER_SKIP : URDOS_DER_GO;
    }
    if (list->in_header && event->depth == 3u && event->kind == URDOS_DER_VALUE) {
        uint32_t value = 0;

        if (event->tag == URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u)) {
            list->mandated = true;
        } else if (event->tag == URDOS_DER_TAG(URDOS_DER_CONTEXT, 1u) && urdos_der_unsigned(event->data, event->size, 32767u, &value)) {
            list->identified = true;
            list->identification = value;
        }
    }
    return (event->kind == URDOS_DER_ENTER) ? URDOS_DER_SKIP : URDOS_DER_GO;
}

int main(int argc, char **argv)
{
    static uint8_t package[1u << 20];
    static urdos_der reader;
    static urdos_install install;
    static const urdos_storage storage = { NULL, sizeof(memory), memory_read, memory_write, NULL, NULL, NULL, NULL, NULL };
    urdos_fs fs;
    listing list;
    const urdos_install_report *report;
    uint8_t response[URDOS_INSTALL_RESPONSE_MAX];
    size_t size, piece, at, response_len;
    FILE *file;

    if (argc < 2 || argc > 3) {
        fprintf(stderr, "usage: urdos-pkgdump <package> [octets per piece]\n");
        return 2;
    }
    file = fopen(argv[1], "rb");
    if (file == NULL) {
        fprintf(stderr, "urdos-pkgdump: cannot open %s\n", argv[1]);
        return 2;
    }
    size = fread(package, 1, sizeof(package), file);
    (void)fclose(file);
    piece = (argc == 3) ? (size_t)strtoul(argv[2], NULL, 10) : size;
    if (piece == 0u) {
        piece = size;
    }

    memset(&list, 0, sizeof(list));
    urdos_der_begin(&reader);
    for (at = 0; at < size; at += piece) {
        if (!urdos_der_feed(&reader, &package[at], (size - at < piece) ? size - at : piece, list_event, &list)) {
            break;
        }
    }
    printf("reader: %s, error %u\n", urdos_der_between(&reader) ? "between two elements" : "inside an element", (unsigned)reader.error);

    if (urdos_fs_format(&fs, &storage, 512u, 64u, 64u) != URDOS_FS_OK) {
        fprintf(stderr, "urdos-pkgdump: no file system\n");
        return 2;
    }
    urdos_install_begin(&install, &fs);
    for (at = 0; at < size; at += piece) {
        if (!urdos_install_feed(&install, &package[at], (size - at < piece) ? size - at : piece)) {
            break;
        }
    }
    printf("installed: %s\n", urdos_install_finish(&install) ? "yes" : "no");
    report = urdos_install_result(&install);
    for (unsigned i = 0; i < report->count; i++) {
        const urdos_pe_status *entry = &report->status[i];

        printf("status %u", (unsigned)entry->status);
        if (entry->identified) {
            printf(" identification %u", (unsigned)entry->identification);
        }
        if (entry->with_offset) {
            printf(" offset %lu", (unsigned long)entry->offset);
        }
        printf("\n");
    }
    printf("aborted: %s; warnings not kept: %u\n", report->aborted ? "yes" : "no", (unsigned)report->warnings_dropped);
    response_len = urdos_install_response(&install, response, sizeof(response));
    printf("response:");
    for (at = 0; at < response_len; at++) {
        printf(" %02X", response[at]);
    }
    printf("\n");
    return 0;
}
