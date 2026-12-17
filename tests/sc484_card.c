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
 * UrdOS tests: the card of the reference image for a terminal endpoint of TS 102 484 v11.2 that is not ours
 * (tests/sc484_terminal.py, with Python's cryptography). It reads one line at a time from the standard input and answers
 * each with one line: a command APDU in hex is answered with the response APDU in hex, as urdos_card_apdu gives it. The
 * other lines set the card up:
 *
 *   key <index> <endpoint> <flags> <psk> <terminal_id> <terminal_appli> <uicc_appli> <limits>
 *                      a key of urdos/sc484.h made into the image (hex fields; flags b1 weak, b2 required); "ok" or "error N"
 *   rn                 a USIM-RN 'A0000000871009FF49FF0589' beside the USIM, with EF IMSI '6F07' readable always
 *   reset              a new card session (urdos_card_reset)
 *   atr                the ATR of a build whose features claim the secure channel, as card.c makes it for this card
 *   ecat               urdos_ecat_application becomes the build's toolkit application (urdos/ecat.h)
 *   ecatcmd <id> <type> <qualifier> <destination> <objects>
 *                      an encapsulated command for eCAT client <id> (hex fields; urdos_ecat_command); "ok" or "error"
 *   ecatanswer <id>    the objects of its encapsulated terminal response in hex, or "none"
 *   ecatstate <id>     the state of the client's secure channel (urdos_ecat_secure), decimal; "none" without a session
 *
 * The image is tests/support.c's reference image with room for the keys (TEST_IMAGE_SC484); its ICCID is
 * 98880221436587092 1F3 in EF ICCID. Keys and identifiers are test values that protect nothing.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/atr.h"
#include "urdos/ecat.h"
#include "urdos/sc484.h"

int urdos_test_failures;
int urdos_test_checks;

#define LINE_MAX_OCTETS 1200u

/* The next word of a line, NUL-terminated in place; NULL at the end (C11 has no tokenizer that keeps its place). */
static char *next_word(char **cursor)
{
    char *at = *cursor;
    char *word;

    while (*at == ' ' || *at == '\t' || *at == '\r' || *at == '\n') {
        at++;
    }
    if (*at == '\0') {
        *cursor = at;
        return NULL;
    }
    word = at;
    while (*at != '\0' && *at != ' ' && *at != '\t' && *at != '\r' && *at != '\n') {
        at++;
    }
    if (*at != '\0') {
        *at++ = '\0';
    }
    *cursor = at;
    return word;
}

static size_t field_hex(char **cursor, uint8_t *bytes, size_t cap)
{
    char *word = next_word(cursor);

    if (word == NULL || strcmp(word, "-") == 0) {
        return 0u;
    }
    return hex_bytes(word, bytes, cap);
}

static void make_key(char *rest)
{
    char *cursor = rest;
    char *word;
    urdos_sc484_key key;
    unsigned index;
    unsigned endpoint;
    unsigned flags;
    urdos_fs_error error;

    memset(&key, 0, sizeof(key));
    word = next_word(&cursor);
    index = (word != NULL) ? (unsigned)strtoul(word, NULL, 10) : 255u;
    word = next_word(&cursor);
    endpoint = (word != NULL) ? (unsigned)strtoul(word, NULL, 10) : 0u;
    word = next_word(&cursor);
    flags = (word != NULL) ? (unsigned)strtoul(word, NULL, 16) : 0u;
    key.endpoint = (uint8_t)endpoint;
    key.weak = (flags & 1u) != 0u;
    key.required = (flags & 2u) != 0u;
    key.key_len = (uint8_t)field_hex(&cursor, key.key, sizeof(key.key));
    key.terminal_id_len = (uint8_t)field_hex(&cursor, key.terminal_id, sizeof(key.terminal_id));
    key.terminal_appli_len = (uint8_t)field_hex(&cursor, key.terminal_appli, sizeof(key.terminal_appli));
    key.uicc_appli_len = (uint8_t)field_hex(&cursor, key.uicc_appli, sizeof(key.uicc_appli));
    (void)field_hex(&cursor, key.limits, sizeof(key.limits));
    test_work_begins();
    error = urdos_sc484_key_create(&ref_fs, (uint8_t)index, &key);
    test_work_ends();
    if (error == URDOS_FS_OK) {
        printf("ok\n");
    } else {
        printf("error %d\n", (int)error);
    }
}

static void make_rn(void)
{
    static const uint8_t name[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x09, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
    static const uint8_t rule[16] = { 0x80, 0x01, 0x01, 0x90, 0x00, 0x80, 0x01, 0x02, 0xA4, 0x06, 0x83, 0x01, 0x0A, 0x95, 0x01, 0x08 };
    static const uint8_t imsi[9] = { 0x08, 0x09, 0x10, 0x10, 0x10, 0x32, 0x54, 0x76, 0x98 };
    urdos_file_spec spec;
    urdos_node adf = URDOS_NODE_NONE;
    urdos_node node = URDOS_NODE_NONE;
    bool ok;

    test_work_begins();
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_ADF;
    spec.shareable = true;
    spec.parent = tree.mf;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x2F06u;
    spec.arr_record = 1u;
    spec.df_name = name;
    spec.df_name_len = sizeof(name);
    spec.link = URDOS_NODE_NONE;
    ok = urdos_fs_create(&ref_fs, &spec, &adf) == URDOS_FS_OK;
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_EF_LINEAR_FIXED;
    spec.shareable = true;
    spec.fid = 0x6F06u;
    spec.parent = adf;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x6F06u;
    spec.arr_record = 1u;
    spec.record_length = sizeof(rule);
    spec.record_count = 1u;
    spec.link = URDOS_NODE_NONE;
    ok = ok && urdos_fs_create(&ref_fs, &spec, &node) == URDOS_FS_OK && urdos_fs_write_record(&ref_fs, node, 1u, rule);
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_EF_TRANSPARENT;
    spec.shareable = true;
    spec.fid = 0x6F07u;
    spec.parent = adf;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x6F06u;
    spec.arr_record = 1u;
    spec.size = sizeof(imsi);
    spec.link = URDOS_NODE_NONE;
    ok = ok && urdos_fs_create(&ref_fs, &spec, &node) == URDOS_FS_OK && urdos_fs_write(&ref_fs, node, 0u, imsi, sizeof(imsi));
    test_work_ends();
    printf(ok ? "ok\n" : "error\n");
}

static void print_hex(const uint8_t *bytes, size_t len);
static const urdos_toolkit_application *const with_ecat[] = { &urdos_ecat_application, NULL };

static unsigned word_hex(char **cursor)
{
    char *word = next_word(cursor);

    return (word != NULL) ? (unsigned)strtoul(word, NULL, 16) : 0u;
}

static void ecat_line(char *line)
{
    char *cursor = line;
    char *verb = next_word(&cursor);
    uint8_t id = (uint8_t)word_hex(&cursor);
    unsigned i;

    if (strcmp(verb, "ecatcmd") == 0) {
        uint8_t type = (uint8_t)word_hex(&cursor);
        uint8_t qualifier = (uint8_t)word_hex(&cursor);
        uint8_t destination = (uint8_t)word_hex(&cursor);
        uint8_t objects[URDOS_ECAT_COMMAND_MAX];
        size_t n = field_hex(&cursor, objects, sizeof(objects));

        printf(urdos_ecat_command(&card, id, type, qualifier, destination, objects, (uint8_t)n) ? "ok\n" : "error\n");
    } else if (strcmp(verb, "ecatanswer") == 0) {
        const uint8_t *objects = NULL;
        uint8_t n = 0u;

        if (urdos_ecat_answer(&card, id, &objects, &n)) {
            print_hex(objects, n);
        } else {
            printf("none\n");
        }
    } else {
        /* A build without the eCAT client gives it no RAM, and has no client to name. */
        for (i = 0u; card.ecat != NULL && i < URDOS_ECAT_CLIENTS && card.ecat->client[i].id != id; i++) {
        }
        if (card.ecat == NULL || i == URDOS_ECAT_CLIENTS || id == 0u) {
            printf("none\n");
        } else {
            printf("%u\n", (unsigned)card.ecat->client[i].secure);
        }
    }
}

static void print_hex(const uint8_t *bytes, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        printf("%02X", bytes[i]);
    }
    printf("\n");
}

int main(void)
{
    static char line[2u * LINE_MAX_OCTETS + 64u];

    fresh_with(TEST_IMAGE_SC484);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        if (strncmp(line, "key ", 4u) == 0) {
            make_key(&line[4]);
        } else if (strncmp(line, "rn", 2u) == 0) {
            make_rn();
        } else if (strncmp(line, "reset", 5u) == 0) {
            urdos_card_reset(&card);
            printf("ok\n");
        } else if (strncmp(line, "ecat", 4u) == 0 && (line[4] == '\n' || line[4] == '\r' || line[4] == '\0')) {
            urdos_toolkit_applications = with_ecat;
            printf("ok\n");
        } else if (strncmp(line, "ecat", 4u) == 0) {
            ecat_line(line);
        } else if (strncmp(line, "atr", 3u) == 0) {
            urdos_features with = urdos_build_features;
            uint8_t atr[40];
            size_t n;

            with.secure_channel = true;
            with.secure_channel_required = urdos_sc484_platform_required(&card);
            n = urdos_atr_build(&with, atr, sizeof(atr));
            print_hex(atr, n);
        } else {
            uint8_t command[LINE_MAX_OCTETS];
            uint8_t response[URDOS_RESPONSE_MAX + 2u];
            size_t len = hex_bytes(line, command, sizeof(command));
            size_t n = urdos_card_apdu(&card, command, len, response, sizeof(response));

            print_hex(response, n);
        }
        fflush(stdout);
    }
    return urdos_test_failures == 0 ? 0 : 1;
}
