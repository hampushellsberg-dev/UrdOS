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
 * UrdOS tests: what held a secret is overwritten (core/include/urdos/wipe.h): the answer that waits for GET
 * RESPONSE once it is taken, the end of a longer answer behind a shorter one, and what a transaction wrote
 * when the store drops it. The wipes of a buffer on the stack (the secured packets, the profile installer)
 * are not seen from here. Then the store's pages under a cipher: what is written is in the flash without
 * one, and nowhere with one, old copies included, and a store read with another key gives nothing.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "store_cipher.h"
#include "support.h"

static bool zero(const uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        if (data[i] != 0u) {
            return false;
        }
    }
    return true;
}

static bool holds(const uint8_t *data, size_t len, const uint8_t *pattern, size_t n)
{
    size_t i;

    for (i = 0u; i + n <= len; i++) {
        if (memcmp(&data[i], pattern, n) == 0) {
            return true;
        }
    }
    return false;
}

static uint8_t wrong_key[16];

static bool wrong(void *ctx, uint32_t seq, uint16_t ppn, uint16_t lpn, uint8_t *content, uint16_t len)
{
    (void)ctx;
    return urdos_store_aes_ctr(wrong_key, sizeof(wrong_key), 0u, seq, ppn, lpn, content, len);
}

static bool refuse(void *ctx, uint32_t seq, uint16_t ppn, uint16_t lpn, uint8_t *content, uint16_t len)
{
    (void)ctx;
    (void)seq;
    (void)ppn;
    (void)lpn;
    (void)content;
    (void)len;
    return false;
}

static const urdos_store_cipher wrong_cipher = { NULL, wrong, NULL };
static const urdos_store_cipher refusing_cipher = { NULL, refuse, NULL };

/* The record of EF 6F0C of the USIM written with the pattern, and whether the flash holds the pattern anywhere. */
static bool written_and_seen(const uint8_t *pattern, size_t n, const char *update)
{
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C A0000000871002FF49FF0589"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0C"), 0x9000);
    CHECK_EQ_U(run_hex(update), 0x9000);
    return holds(card_flash.bytes, card_flash.api.size, pattern, n);
}

static void test_cipher(void)
{
    static const uint8_t pattern[4] = { 0x96u, 0x69u, 0xA5u, 0x5Au };
    static const uint8_t second[4] = { 0x3Cu, 0xC3u, 0x0Fu, 0xF0u };
    static const uint8_t key[16] = { 0x01u };
    uint8_t a[240];
    uint8_t b[240];

    /*
     * A program that fails or is cut leaves a page whose running number the next page takes again, maybe for the same
     * logical page: the two get other streams because their places differ (core/include/urdos/store.h). The same
     * plaintext under one running number, one logical page and two places is ciphered two ways; at one place, one way.
     */
    memset(a, 0x00, sizeof(a));
    memset(b, 0x00, sizeof(b));
    CHECK(urdos_store_aes_ctr(key, sizeof(key), 0u, 7u, 40u, 3u, a, sizeof(a)));
    CHECK(urdos_store_aes_ctr(key, sizeof(key), 0u, 7u, 41u, 3u, b, sizeof(b)));
    CHECK(memcmp(a, b, sizeof(a)) != 0);
    memset(b, 0x00, sizeof(b));
    CHECK(urdos_store_aes_ctr(key, sizeof(key), 0u, 7u, 40u, 3u, b, sizeof(b)));
    CHECK(memcmp(a, b, sizeof(a)) == 0);
    /* And a value of the format, a running number or a logical page of its own each give another stream. */
    memset(b, 0x00, sizeof(b));
    CHECK(urdos_store_aes_ctr(key, sizeof(key), 1u, 7u, 40u, 3u, b, sizeof(b)));
    CHECK(memcmp(a, b, sizeof(a)) != 0);
    memset(b, 0x00, sizeof(b));
    CHECK(urdos_store_aes_ctr(key, sizeof(key), 0u, 8u, 40u, 3u, b, sizeof(b)));
    CHECK(memcmp(a, b, sizeof(a)) != 0);
    memset(b, 0x00, sizeof(b));
    CHECK(urdos_store_aes_ctr(key, sizeof(key), 0u, 7u, 40u, 4u, b, sizeof(b)));
    CHECK(memcmp(a, b, sizeof(a)) != 0);
    /* A page is 240 octets of content at most: 15 blocks, counted in the last octet of the counter block. */
    CHECK(!urdos_store_aes_ctr(key, sizeof(key), 0u, 7u, 40u, 3u, a, 241u));

    /* In clear, the record is in the flash as it was written. */
    test_store_cipher = NULL;
    fresh_on(TEST_ON_STORE_PAGE, 0u);
    CHECK(written_and_seen(pattern, sizeof(pattern), "00 DC 00 03 04 9669A55A"));
    /* Under the workstation's cipher it is nowhere, and reads back the same, after a power cut as well. */
    test_store_cipher = &urdos_host_store_cipher;
    fresh_on(TEST_ON_STORE_PAGE, 0u);
    CHECK(!written_and_seen(pattern, sizeof(pattern), "00 DC 00 03 04 9669A55A"));
    CHECK_EQ_U(run_hex("00 B2 00 04 04"), 0x9000);
    CHECK(data_is("9669A55A"));
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C A0000000871002FF49FF0589"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0C"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 04"), 0x9000);
    CHECK(data_is("9669A55A"));
    /* A second value, the newest record of the cyclic file now: neither it nor the first, nor any copy of the page the
     * store still holds until its unit is erased, is readable. */
    CHECK(!written_and_seen(second, sizeof(second), "00 DC 00 03 04 3CC30FF0"));
    CHECK(!holds(card_flash.bytes, card_flash.api.size, pattern, sizeof(pattern)));
    /* The same flash under another key: the file system does not come up from it. */
    memset(wrong_key, 0x5Au, sizeof(wrong_key));
    card_flash.api.cipher = &wrong_cipher;
    CHECK(!power_cycle());
    /* And under a cipher that fails, none of its pages reads at all. */
    card_flash.api.cipher = &refusing_cipher;
    CHECK(!power_cycle());
    /* Its own key again: all of it is there. */
    card_flash.api.cipher = &urdos_host_store_cipher;
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C A0000000871002FF49FF0589"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0C"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 04"), 0x9000);
    CHECK(data_is("3CC30FF0"));
    test_store_cipher = NULL;
}

void test_wipe(void)
{
    static const uint8_t pattern[4] = { 0x5Au, 0xA5u, 0xC3u, 0x3Cu };
    char text[32];
    unsigned sw;
    uint16_t first;
    unsigned i;

    /* The MF with its FCP: case 4, the FCP waits; GET RESPONSE takes all of it, and none of it stays. */
    fresh();
    sw = run_hex("00 A4 00 04 02 3F00");
    CHECK_EQ_U(sw & 0xFF00u, 0x6100);
    first = card.pending_len;
    CHECK(first > 0u);
    snprintf(text, sizeof(text), "00 C0 00 00 %02X", sw & 0xFFu);
    CHECK_EQ_U(run_hex(text), 0x9000);
    CHECK(zero(card.pending, sizeof(card.pending)));

    /* The same, and in its place an answer of another length, never fetched: nothing of the first behind the second. */
    CHECK_EQ_U(run_hex("00 A4 00 04 02 3F00") & 0xFF00u, 0x6100);
    CHECK_EQ_U(run_hex("00 A4 00 04 02 2FE2") & 0xFF00u, 0x6100);
    CHECK(card.pending_len != first);
    CHECK(zero(&card.pending[card.pending_len], sizeof(card.pending) - card.pending_len));

    /* An update whose commit the flash refuses: the store drops the transaction, and its page is nowhere in the RAM. */
    fresh_on(TEST_ON_STORE_PAGE, 0u);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C A0000000871002FF49FF0589"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0C"), 0x9000);
    card_flash.refuse_from = card_flash.ops + 1u;
    CHECK_EQ_U(run_hex("00 DC 00 03 04 5AA5C33C"), 0x6400);
    card_flash.refuse_from = 0u;
    for (i = 0u; i < URDOS_STORE_CACHE_SLOTS; i++) {
        if (holds(card_store.cache[i].data, card_store.content, pattern, sizeof(pattern))) {
            CHECK(false);
            printf("  store cache slot %u still holds what the dropped transaction wrote\n", i);
        }
    }
    /* The update that holds is written whole. */
    CHECK_EQ_U(run_hex("00 DC 00 03 04 5AA5C33C"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 00 04 04"), 0x9000);
    CHECK(data_is("5AA5C33C"));
    test_cipher();
}
