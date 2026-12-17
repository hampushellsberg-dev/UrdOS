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

/* UrdOS tests: the card on the store. The same answers as on a plain buffer, and commands that survive a power cut. */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/platform.h"

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"
#define PIN2 "39393939FFFFFFFF"
#define WRONG "31323334FFFFFFFF"

static const char *const SCRIPT[] = {
    "00 A4 00 04 02 2FE2", "00 C0 00 00 28", "00 A4 08 0C 02 2FE2", "00 B0 00 00 0A", "00 B2 01 F4 18",
    "00 A4 04 0C 0C " USIM, "00 C0 00 00 30", "00 B0 87 00 09", "00 A4 00 0C 02 6F0B", "00 B2 01 04 14", "00 B2 00 02 14",
    "00 A2 01 04 03 A0A1A2", "00 20 00 81", "00 20 00 81 08 " WRONG, "00 20 00 81", "00 DC 01 DC 05 AAAAAAAAAA",
    "00 20 00 81 08 " PIN2, "00 20 00 81", "00 DC 01 DC 05 AAAAAAAAAA", "00 B2 01 DC 05",
    "00 A4 00 0C 02 6F0C", "00 B2 01 04 04", "00 DC 00 03 04 0A0B0C0D", "00 B2 01 04 04", "00 B2 02 04 04", "00 B2 03 04 04",
    "00 DC 00 03 04 1A1B1C1D", "00 B2 01 04 04", "00 B2 03 04 04",
    "00 A4 00 0C 02 6F20", "00 D6 00 00 20 000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "00 D6 01 0C 04 CAFEF00D",
    "00 B0 00 00 24", "00 B0 01 0A 08",
    "power",
    "00 A4 04 0C 0C " USIM, "00 20 00 81", "00 B2 01 DC 05", "00 A4 00 0C 02 6F0C", "00 B2 01 04 04", "00 B2 02 04 04",
    "00 A4 00 0C 02 6F20", "00 B0 00 00 24", "00 B0 01 0A 08",
    "00 28 00 01 08 30303030FFFFFFFF", "00 24 00 01 10 30303030FFFFFFFF 36363636FFFFFFFF", "00 20 00 81 08 " WRONG, "00 20 00 81 08 " WRONG,
    "00 88 00 81 22 10 23553CBE9637A89D218AE64DAE47BF35 10 5219966E3C3EB9B9CCDF9A7D34250733", "00 C0 00 00 3D",
    "80 AA 00 00 07 A9 05 80 03 01 3C FF", "80 10 00 00 04 FFFFFF7F", "80 F2 00 00 00",
    "power",
    "00 20 00 01", "00 20 00 01 08 30303030FFFFFFFF", "00 20 00 01 08 36363636FFFFFFFF", "00 A4 04 0C 0C " USIM, "00 20 00 81",
    "00 20 00 81 08 " WRONG, "00 20 00 81 08 " PIN2, "00 2C 00 81 10 3232323232323232 " PIN2, "00 20 00 81",
    "00 A4 04 0C 0C " ISIM, "00 88 00 81 22 10 0123456789ABCDEFFEDCBA9876543210 10 C42D0E6B42578000A182E7C4270FEB48", "00 C0 00 00 2C",
};
#define SCRIPT_STEPS (sizeof(SCRIPT) / sizeof(SCRIPT[0]))

typedef struct {
    uint8_t bytes[SCRIPT_STEPS][64];
    size_t len[SCRIPT_STEPS];
    /* What the commands cost the flash: pages programmed by all of them, and by the one that programmed most. */
    unsigned long programs;
    unsigned long most;
    size_t most_at;
    unsigned long writing;
} transcript;

static void play(test_backing backing, transcript *t)
{
    size_t i;

    fresh_on(backing, 0u);
    memset(t, 0, sizeof(*t));
    for (i = 0; i < SCRIPT_STEPS; i++) {
        if (strcmp(SCRIPT[i], "power") == 0) {
            CHECK(power_cycle());
            continue;
        }
        {
            unsigned long before = card_flash.programs;
            unsigned long cost;

            (void)run_hex(SCRIPT[i]);
            cost = (backing == TEST_ON_BUFFER) ? 0u : card_flash.programs - before;
            t->programs += cost;
            t->writing += cost != 0u;
            if (cost > t->most) {
                t->most = cost;
                t->most_at = i;
            }
        }
        t->len[i] = (out_len > sizeof(t->bytes[i])) ? sizeof(t->bytes[i]) : out_len;
        memcpy(t->bytes[i], out, t->len[i]);
    }
}

/* ---- the same card whatever it stands on ---- */
static void test_same_answers(void)
{
    static transcript buffer;
    static transcript on_store;
    static const test_backing stores[] = TEST_BACKINGS_STORED;
    size_t s;
    size_t i;

    play(TEST_ON_BUFFER, &buffer);
    /* The script does something: a PIN gets blocked and unblocked, files change and stay changed. */
    CHECK_EQ_U(buffer.len[13], 2);
    CHECK_EQ_U(buffer.bytes[13][0], 0x63);
    CHECK_EQ_U(buffer.bytes[13][1], 0xC2);
    for (s = 0; s < TEST_BACKINGS_STORED_COUNT; s++) {
        play(stores[s], &on_store);
        for (i = 0; i < SCRIPT_STEPS; i++) {
            if (buffer.len[i] != on_store.len[i] || memcmp(buffer.bytes[i], on_store.bytes[i], buffer.len[i]) != 0) {
                CHECK(false);
                printf("  on store %u, step %u (%s): the answer is not the one on the buffer\n", (unsigned)s, (unsigned)i, SCRIPT[i]);
            }
        }
        CHECK(!card_flash.violation);
        /* The image was one transaction and every command one more: the flash was written in between, not all at once. */
        if (card_flash.programs <= 40u) {
            CHECK(false);
            printf("  only %lu pages were programmed\n", card_flash.programs);
        }
        /*
         * Page writes per command. A command that changes one page of content costs two
         * programs, the page and its commit; a PIN command that verifies costs four, because
         * the attempt is committed before the comparison. Nothing in this script costs more.
         */
        printf("card on the store, erase unit of %s: %lu of %u commands programmed pages, %lu in all, at most %lu in one (%s)\n",
               s == 0u ? "one page" : "sixteen pages", on_store.writing, (unsigned)SCRIPT_STEPS, on_store.programs, on_store.most,
               SCRIPT[on_store.most_at]);
        CHECK(on_store.most >= 2u && on_store.most <= 4u);
        CHECK(on_store.writing > 0u && on_store.writing < SCRIPT_STEPS);
    }
}

static unsigned select_usim_counter(void)
{
    if (run_hex("00 A4 04 0C 0C " USIM) != 0x9000) {
        return 0;
    }
    return RUN(0x00, 0x20, 0x00, 0x81);
}

/* ---- a PIN attempt is on the flash before the value is compared ---- */
static void test_pin_and_power(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const char *const values[] = { WRONG, PIN2 };
    unsigned which;

    fresh_on(backing, 0u);
    CHECK_EQ_U(select_usim_counter(), 0x63C3);
    memcpy(image, card_flash.bytes, card_flash.api.size);

    for (which = 0; which < 2u; which++) {
        char command[64];
        unsigned long programs;
        unsigned long total;
        unsigned long cut;
        unsigned long kept_two = 0;
        unsigned style;

        (void)snprintf(command, sizeof(command), "00 20 00 81 08 %s", values[which]);
        memcpy(card_flash.bytes, image, card_flash.api.size);
        CHECK(power_cycle());
        CHECK_EQ_U(select_usim_counter(), 0x63C3);
        programs = card_flash.programs;
        card_flash.ops = 0;
        CHECK_EQ_U(run_hex(command), which == 0u ? 0x63C2u : 0x9000u);
        total = card_flash.ops;
        /*
         * A wrong value: the page with the count and its commit page. A right one: the same, and
         * then the page with the count restored and its commit page. The first two are on the
         * flash before the comparison in both cases.
         */
        CHECK_EQ_U(card_flash.programs - programs, which == 0u ? 2u : 4u);

        for (cut = 1; cut <= total; cut++) {
            for (style = 0; style < 3u; style++) {
                unsigned answer;
                unsigned after;

                memcpy(card_flash.bytes, image, card_flash.api.size);
                if (!power_cycle() || select_usim_counter() != 0x63C3) {
                    CHECK(false);
                    return;
                }
                card_flash.ops = 0;
                card_flash.cut_at = cut;
                card_flash.style = (cut_style)style;
                card_flash.rng = (uint32_t)(cut * 40503u + style) | 1u;
                answer = run_hex(command);
                if (!power_cycle()) {
                    CHECK(false);
                    printf("  no start after a cut at operation %lu of VERIFY PIN\n", cut);
                    return;
                }
                after = select_usim_counter();
                /* Never more attempts than before, never fewer than one less; an answer that got out was counted. */
                if ((after != 0x63C3 && after != 0x63C2) || (answer == 0x63C2 && after != 0x63C2) || (answer == 0x9000 && after != 0x63C3)) {
                    CHECK(false);
                    printf("  VERIFY PIN (%s value) cut at operation %lu, style %u: answered %04X, the counter then says %04X\n",
                           which == 0u ? "wrong" : "right", cut, style, answer, after);
                }
                kept_two += after == 0x63C2;
                CHECK(!card_flash.violation);
            }
        }
        /* Also with the right value there are cuts after which the attempt is gone: it was counted first. */
        CHECK(kept_two > 0u);
    }
}

/* ---- a command is whole or not there ---- */
static void test_command_and_power(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const char before[] = "01010101" "02020202" "03030303";
    static const char after[] = "DDCCBBAA" "01010101" "02020202";
    unsigned long total;
    unsigned long cut;
    unsigned long whole = 0;
    unsigned long none = 0;

    fresh_on(backing, 0u);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0C"), 0x9000);
    card_flash.ops = 0;
    /* A cyclic file: the new record and the turn of the numbering are two writes of the file system. */
    CHECK_EQ_U(run_hex("00 DC 00 03 04 DDCCBBAA"), 0x9000);
    total = card_flash.ops;
    CHECK(total >= 2u);
    for (cut = 1; cut <= total; cut++) {
        uint8_t records[12];
        uint8_t expect[12];
        unsigned r;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || run_hex("00 A4 04 0C 0C " USIM) != 0x9000 || run_hex("00 A4 00 0C 02 6F0C") != 0x9000) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        (void)run_hex("00 DC 00 03 04 DDCCBBAA");
        if (!power_cycle() || run_hex("00 A4 04 0C 0C " USIM) != 0x9000 || run_hex("00 A4 00 0C 02 6F0C") != 0x9000) {
            CHECK(false);
            return;
        }
        for (r = 0; r < 3u; r++) {
            CHECK_EQ_U(RUN(0x00, 0xB2, (uint8_t)(r + 1u), 0x04, 0x04), 0x9000);
            memcpy(&records[4u * r], out, 4u);
        }
        (void)hex_bytes(before, expect, sizeof(expect));
        if (memcmp(records, expect, sizeof(expect)) == 0) {
            none++;
            continue;
        }
        (void)hex_bytes(after, expect, sizeof(expect));
        if (memcmp(records, expect, sizeof(expect)) == 0) {
            whole++;
            continue;
        }
        CHECK(false);
        printf("  UPDATE RECORD of a cyclic file cut at operation %lu: the file is neither as before nor as after\n", cut);
    }
    CHECK(none > 0u);
    CHECK_EQ_U(whole + none, total);

    /* A flash that refuses: the command says so, nothing of it is there, and the card goes on. */
    memcpy(card_flash.bytes, image, card_flash.api.size);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0C"), 0x9000);
    card_flash.refuse_from = card_flash.ops + 1u;
    CHECK_EQ_U(run_hex("00 DC 00 03 04 DDCCBBAA"), 0x6400); /* "state of non-volatile memory unchanged" */
    card_flash.refuse_from = 0u;
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0C"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 04"), 0x9000);
    CHECK(data_is("01010101"));
    CHECK_EQ_U(run_hex("00 DC 00 03 04 DDCCBBAA"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 04"), 0x9000);
    CHECK(data_is("DDCCBBAA"));
    CHECK(!card_flash.violation);

    /*
     * What such a command did in RAM goes with it. DEACTIVATE FILE makes its file the current
     * EF "in case of successful execution": refused by the flash, the IMSI is still current.
     */
    memcpy(card_flash.bytes, image, card_flash.api.size);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 3535353535353535"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    card_flash.refuse_from = card_flash.ops + 1u;
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F39"), 0x6400);
    /* A command that writes nothing is not held up by a flash that takes nothing. */
    CHECK_EQ_U(run_hex("00 B0 00 00 09"), 0x9000);
    CHECK(data_is("080910101032547698"));
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    CHECK_EQ_U(run_hex("80 10 00 00 04 FFFFFFFF"), 0x9000);
    CHECK_EQ_U(run_hex("80 AA 00 00 05 A903830101"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 14"), 0x9000);
    card_flash.refuse_from = 0u;
    CHECK_EQ_U(run_hex("00 04 00 00 02 6F39"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 03"), 0x6984);
    CHECK(!card_flash.violation);
}

/*
 * ---- a PIN command on a flash that fails part of the way ----
 * The flash refuses from its k-th operation of the command on. Three outcomes, in this order as
 * k grows: nothing of the attempt is stored ('64 00', the PIN not verified, three attempts left);
 * the attempt is stored and the rest is not ('65 81': the memory changed; not verified, two
 * left); all of it is stored ('90 00', verified, three left).
 */
static void test_pin_and_refusing_flash(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long k;
    unsigned unchanged = 0;
    unsigned changed = 0;
    unsigned done = 0;
    unsigned stage = 0;

    fresh_on(backing, 0u);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    for (k = 1; k <= 12u && done < 2u; k++) {
        unsigned answer;
        unsigned left;
        unsigned use;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || select_usim_counter() != 0x63C3) {
            CHECK(false);
            return;
        }
        card_flash.refuse_from = card_flash.ops + k;
        answer = run_hex("00 20 00 81 08 39393939FFFFFFFF");
        card_flash.refuse_from = 0u;
        /* What the card holds in RAM, asked before anything is read back from the flash. */
        use = run_hex("80 32 89 00 03 000000");
        left = run_hex("00 20 00 81");
        if (answer == 0x6400) {
            CHECK_EQ_U(stage, 0);
            CHECK_EQ_U(use, 0x6982);
            CHECK_EQ_U(left, 0x63C3);
            unchanged++;
        } else if (answer == 0x6581) {
            CHECK(stage <= 1u);
            stage = 1u;
            CHECK_EQ_U(use, 0x6982);
            CHECK_EQ_U(left, 0x63C2);
            changed++;
        } else {
            CHECK_EQ_U(answer, 0x9000);
            stage = 2u;
            CHECK_EQ_U(use, 0x6106);
            CHECK_EQ_U(left, 0x63C3);
            done++;
        }
        /* And the flash says the same after the power was off. */
        if (!power_cycle() || select_usim_counter() != left) {
            CHECK(false);
            printf("  VERIFY PIN on a flash refusing from operation %lu: answered %04X, %04X before and another count after the power cycle\n",
                   k, answer, left);
        }
        CHECK(!card_flash.violation);
    }
    CHECK(unchanged > 0u);
    CHECK(changed > 0u);
    CHECK_EQ_U(done, 2);
}

/*
 * ---- the application that was active last is found in a later card session ----
 * TS 102 221 v18.4 clause 8.5.1.2: selection by a partial DF name with "last" finds it "even if
 * it was during a previous card session". A board has lost its RAM by then.
 */
static void test_last_application(test_backing backing)
{
    static const char LAST[] = "00 A4 04 0D 05 A000000087";
    unsigned long writes;

    fresh_on(backing, 0u);
    /* A card that never had an application active has no last one. */
    CHECK_EQ_U(run_hex(LAST), 0x6A82);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C A0000000871004FF49FF0589"), 0x9000);
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex(LAST), 0x9000);
    CHECK_EQ_U(urdos_fs_last_application(&ref_fs), tree.isim);
    CHECK_EQ_U(card.sel.adf, tree.isim);
    /* The other application, and the power lost twice. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK(power_cycle());
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex(LAST), 0x9000);
    CHECK_EQ_U(card.sel.adf, tree.usim);
    /* Selecting the application that was the last one already writes nothing. */
    writes = (backing == TEST_ON_BUFFER) ? test_store.writes : card_flash.programs;
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex(LAST), 0x9000);
    CHECK_EQ_U((backing == TEST_ON_BUFFER) ? test_store.writes : card_flash.programs, writes);
    /* A storage that does not take the write: nothing is selected, and the last one is who it was. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 2FE2"), 0x9000);
    if (backing == TEST_ON_BUFFER) {
        test_store.refuse_writes = true;
    } else {
        card_flash.refuse_from = card_flash.ops + 1u;
    }
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C A0000000871004FF49FF0589"), 0x6400);
    test_store.refuse_writes = false;
    card_flash.refuse_from = 0u;
    CHECK_EQ_U(run_hex("00 B0 00 00 0A"), 0x9000);       /* EF.ICCID is still the current EF */
    CHECK_EQ_U(card.sel.adf, tree.usim);
    CHECK_EQ_U(urdos_fs_last_application(&ref_fs), tree.usim);
    CHECK_EQ_U(run_hex(LAST), 0x9000);
    CHECK_EQ_U(card.sel.adf, tree.usim);
    /* What the storage holds in that place counts only when it names an ADF. */
    {
        urdos_node kept = urdos_fs_last_application(&ref_fs);
        urdos_tx own;
        urdos_tx *txn;

        /* Written to the file system directly, in a transaction as every writer has one: a slice takes none outside it. */
        memset(&own, 0, sizeof(own));
        txn = urdos_tx_of(&own, &ref_fs);
        CHECK(urdos_tx_begin(txn));
        CHECK(!urdos_fs_set_last_application(&ref_fs, URDOS_NODE_NONE));
        CHECK(urdos_fs_set_last_application(&ref_fs, tree.imsi));   /* written as asked: the reader is the judge */
        CHECK(urdos_tx_commit(txn));
        /* The entry that names no ADF is passed over and the one before it, the USIM, stays the last USIM. */
        CHECK_EQ_U(urdos_fs_last_application(&ref_fs), kept);
        CHECK_EQ_U(run_hex(LAST), 0x9000);
        CHECK(urdos_tx_begin(txn));
        CHECK(urdos_fs_set_last_application(&ref_fs, kept));
        CHECK(urdos_tx_commit(txn));
        CHECK_EQ_U(run_hex(LAST), 0x9000);
    }
}

/*
 * ---- the bench's slice (MAIN-L2) ----
 * A card made on a slice of TEST_SLICE_LOGICAL_PAGES_BENCH logical pages, on the page store and on the sector store: its
 * flash and store are the size asked, its platform has the more pages to promise, it gives the buffer's answers through
 * its power cycles, and the cuts at every operation and the refusing flash leave it as on the slice of 106; after it a
 * card made with the knob at 0 is the slice of 106 again.
 */
static void test_bench_slice(void)
{
    static transcript buffer;
    static transcript on_bench;
    static const test_backing slices[] = { TEST_ON_SLICE_PAGE, TEST_ON_SLICE_SECTOR };
    static const uint32_t sizes[] = { (2u * TEST_SLICE_LOGICAL_PAGES_BENCH + 40u) * 256u,
                                      ((2u * TEST_SLICE_LOGICAL_PAGES_BENCH + 95u + 15u) / 16u) * 4096u };
    static const uint32_t sizes_106[] = { 240u * 256u, 18u * 4096u };
    size_t s;
    size_t i;

    CHECK_EQ_U(sizes[0], 141312u);
    CHECK_EQ_U(sizes[1], 155648u);
    play(TEST_ON_BUFFER, &buffer);
    for (s = 0u; s < sizeof(slices) / sizeof(slices[0]); s++) {
        uint16_t room_106;
        uint16_t room;

        CHECK_EQ_U(test_slice_logical_pages, 0u);
        fresh_on(slices[s], 0u);
        CHECK_EQ_U(card_flash.api.size, sizes_106[s]);
        CHECK_EQ_U(card_store.logical_pages, 106u);
        CHECK(test_card_platform() != NULL);
        if (test_card_platform() == NULL) {
            return;
        }
        room_106 = urdos_platform_room_pages(test_card_platform());

        test_slice_logical_pages = TEST_SLICE_LOGICAL_PAGES_BENCH;
        fresh_on(slices[s], 0u);
        CHECK_EQ_U(card_flash.api.size, sizes[s]);
        CHECK_EQ_U(card_store.logical_pages, TEST_SLICE_LOGICAL_PAGES_BENCH);
        room = urdos_platform_room_pages(test_card_platform());
        printf("card on the bench's slice of the %s store: %u logical pages on %lu octets of flash, %u pages of room (%u on 106)\n",
               s == 0u ? "page" : "sector", (unsigned)card_store.logical_pages, (unsigned long)card_flash.api.size, (unsigned)room,
               (unsigned)room_106);
        CHECK_EQ_U(room, room_106 + (TEST_SLICE_LOGICAL_PAGES_BENCH - 106u));
        play(slices[s], &on_bench);
        for (i = 0u; i < SCRIPT_STEPS; i++) {
            if (buffer.len[i] != on_bench.len[i] || memcmp(buffer.bytes[i], on_bench.bytes[i], buffer.len[i]) != 0) {
                CHECK(false);
                printf("  on the bench's slice %u, step %u (%s): the answer is not the one on the buffer\n", (unsigned)s, (unsigned)i,
                       SCRIPT[i]);
            }
        }
        /* The pages it was made with, through the script's power cycles. */
        CHECK_EQ_U(card_store.logical_pages, TEST_SLICE_LOGICAL_PAGES_BENCH);
        CHECK(!card_flash.violation);
        test_pin_and_power(slices[s]);
        test_command_and_power(slices[s]);
        test_pin_and_refusing_flash(slices[s]);
        CHECK_EQ_U(card_flash.api.size, sizes[s]);
        CHECK_EQ_U(card_store.logical_pages, TEST_SLICE_LOGICAL_PAGES_BENCH);

        test_slice_logical_pages = 0u;
        fresh_on(slices[s], 0u);
        CHECK_EQ_U(card_flash.api.size, sizes_106[s]);
        CHECK_EQ_U(card_store.logical_pages, 106u);
        CHECK_EQ_U(urdos_platform_room_pages(test_card_platform()), room_106);
    }
    test_slice_logical_pages = 0u;
}

void test_card_store(void)
{
    static const test_backing stored[] = TEST_BACKINGS_STORED;
    size_t b;

    test_same_answers();
    /* On the store, and on a slice of it with the transaction its owner's. */
    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        test_pin_and_power(stored[b]);
    }
    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        test_command_and_power(stored[b]);
    }
    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        test_pin_and_refusing_flash(stored[b]);
    }
    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        test_last_application(stored[b]);
    }
    test_last_application(TEST_ON_BUFFER);
    test_bench_slice();
}
