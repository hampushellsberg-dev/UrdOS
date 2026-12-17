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
 * UrdOS tests: BER-TLV structure files, the procedures of TS 102 230-2 v17.5 clause 6.9.2 step by
 * step, held against TS 102 221 v18.4 clause 11.3.
 *
 * EF_BER-TLV is the generic EF_BER-TLV_1 of the test image (TEST_IMAGE_BERTLV, in the USIM, READ
 * and UPDATE under PIN 01, shareable), EF_BER-TLV_INFO its EF_BER-TLV_2. PIN 01 is enabled before
 * each procedure, which then starts with "Reset the UICC". Over T = 0 a first block of RETRIEVE
 * DATA ends with its status ('62 F1') or '61 xx', and its part comes with GET RESPONSE (TS 102 221
 * v18.4 clause 11.3.1.1, NOTE 3); "the response data returned" of a step is what that delivers.
 *
 * Five steps of the document are misprinted; each is read as the rest of its procedure has it and
 * says so where it is: 6.9.2.1.5 step 11, 6.9.2.2.3 step 26, 6.9.2.3.6 step 8, 6.9.2.4.4 step 44,
 * 6.9.2.4.6 step 12.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "urdos/bertlv.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"
#define PIN1 "30303030FFFFFFFF"

/* ---- helpers ---- */

static uint8_t got[2048];
static size_t got_len;
/* '62 F1' answers in a row: the longest object of the procedures gives 28 in blocks of 50; a card that never stops fails here. */
#define BLOCKS_MAX 64u
static unsigned blocks_in_a_row;

static void prepare(void)
{
    fresh_on(TEST_ON_BUFFER, TEST_IMAGE_BERTLV);
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
}

static void reset_uicc(void)
{
    urdos_card_reset(&card);
}

/* A command on a channel: its class takes the channel number (Tables 10.3 and 10.4a). */
static unsigned cmd(uint8_t channel, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, int le)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t n = 0u;

    if (channel < 4u) {
        apdu[n++] = (uint8_t)(cla | channel);
    } else {
        apdu[n++] = (uint8_t)(((cla & 0x80u) != 0u ? 0xC0u : 0x40u) | (uint8_t)(channel - 4u));
    }
    apdu[n++] = ins;
    apdu[n++] = p1;
    apdu[n++] = p2;
    if (data != NULL) {
        apdu[n++] = (uint8_t)len;
        memcpy(&apdu[n], data, len);
        n += len;
    } else if (le >= 0) {
        apdu[n++] = (uint8_t)le;
    }
    return run(apdu, n);
}

static unsigned hex_cmd(uint8_t channel, const char *hex)
{
    return run_on(channel, hex);
}

static unsigned select_ber(uint8_t channel)
{
    unsigned sw = hex_cmd(channel, "00 A4 04 0C 0C " USIM);

    return (sw == 0x9000u) ? hex_cmd(channel, "00 A4 00 0C 02 6FF1") : sw;
}

static unsigned select_info(uint8_t channel)
{
    return hex_cmd(channel, "00 A4 00 0C 02 6FF2");
}

static unsigned verify(uint8_t channel)
{
    return hex_cmd(channel, "00 20 00 01 08 " PIN1);
}

static bool is_error(unsigned sw)
{
    uint8_t sw1 = (uint8_t)(sw >> 8);

    return sw1 == 0x64u || sw1 == 0x65u || sw1 == 0x67u || sw1 == 0x68u || sw1 == 0x69u || sw1 == 0x6Au || sw1 == 0x6Bu || sw1 == 0x6Du ||
           sw1 == 0x6Eu || sw1 == 0x6Fu;
}

/*
 * RETRIEVE DATA, "First block", and GET RESPONSE with Le `le` (0: the length the card gives with
 * '6C xx'): its status ('61 xx' as '90 00'); what was delivered replaces got.
 */
static unsigned retrieve_first(uint8_t channel, const char *tag_hex, uint8_t le)
{
    uint8_t tag[4];
    size_t n = hex_bytes(tag_hex, tag, sizeof(tag));
    unsigned sw = cmd(channel, 0x80u, 0xCBu, 0x00u, 0x80u, tag, n, -1);
    unsigned fetched;

    got_len = 0u;
    blocks_in_a_row = 0u;
    if (sw != 0x62F1u && (sw & 0xFF00u) != 0x6100u) {
        return sw;
    }
    fetched = cmd(channel, 0x00u, 0xC0u, 0x00u, 0x00u, NULL, 0u, le);
    if ((fetched & 0xFF00u) == 0x6C00u) {
        fetched = cmd(channel, 0x00u, 0xC0u, 0x00u, 0x00u, NULL, 0u, (int)(fetched & 0xFFu));
    }
    if ((fetched != 0x9000u && (fetched & 0xFF00u) != 0x6100u) || out_len < 2u || out_len - 2u > sizeof(got)) {
        CHECK(false);
        return 0u;
    }
    got_len = out_len - 2u;
    memcpy(got, out, got_len);
    return ((sw & 0xFF00u) == 0x6100u) ? 0x9000u : sw;
}

/* RETRIEVE DATA, "Next block" or "Retransmit previous block", Le as given, '6C xx' answered; the data appended to got. */
static unsigned retrieve_more(uint8_t channel, uint8_t p2, uint8_t le)
{
    unsigned sw = cmd(channel, 0x80u, 0xCBu, 0x00u, p2, NULL, 0u, le);

    if ((sw & 0xFF00u) == 0x6C00u) {
        sw = cmd(channel, 0x80u, 0xCBu, 0x00u, p2, NULL, 0u, (int)(sw & 0xFFu));
    }
    if (sw == 0x9000u || sw == 0x62F1u) {
        blocks_in_a_row = (sw == 0x62F1u) ? blocks_in_a_row + 1u : 0u;
        if (out_len < 2u || got_len + (out_len - 2u) > sizeof(got) || blocks_in_a_row > BLOCKS_MAX) {
            CHECK(false);
            return 0u;
        }
        memcpy(&got[got_len], out, out_len - 2u);
        got_len += out_len - 2u;
    }
    return sw;
}

/* "Send appropriate RETRIEVE DATA command(s) in order to read the data object": true when the whole TLV is `tlv` (hex). */
static bool read_object(uint8_t channel, const char *tag_hex, const uint8_t *tlv, size_t len)
{
    unsigned sw = retrieve_first(channel, tag_hex, 0u);

    while (sw == 0x62F1u) {
        sw = retrieve_more(channel, 0x00u, 0u);
    }
    return sw == 0x9000u && got_len == len && memcmp(got, tlv, len) == 0;
}

static bool read_hex(uint8_t channel, const char *tag_hex, const char *tlv_hex)
{
    uint8_t tlv[64];
    size_t n = hex_bytes(tlv_hex, tlv, sizeof(tlv));

    return read_object(channel, tag_hex, tlv, n);
}

static unsigned set_first(uint8_t channel, const uint8_t *data, size_t len)
{
    return cmd(channel, 0x80u, 0xDBu, 0x00u, 0x80u, data, len, -1);
}

static unsigned set_next(uint8_t channel, const uint8_t *data, size_t len)
{
    return cmd(channel, 0x80u, 0xDBu, 0x00u, 0x00u, data, len, -1);
}

static unsigned set_hex(uint8_t channel, uint8_t p2, const char *hex)
{
    uint8_t data[URDOS_COMMAND_MAX];
    size_t n = hex_bytes(hex, data, sizeof(data));

    return cmd(channel, 0x80u, 0xDBu, 0x00u, p2, data, n, -1);
}

/* '01 02 .. FA FB', '01 02 .. FE FF', '01 02 .. 13 14' after a head (or none), as the SET DATA procedures write them. */
static size_t run_of(const uint8_t *head, size_t head_len, unsigned last, uint8_t *data)
{
    size_t n = head_len;
    unsigned i;

    if (head_len != 0u) {
        memcpy(data, head, head_len); /* a null head with no octets is no pointer memcpy may take */
    }
    for (i = 1u; i <= last; i++) {
        data[n++] = (uint8_t)i;
    }
    return n;
}

/* The object of 526 octets the SET DATA procedures write under `tag` ('A2 82 02 0E ...'): its TLV into tlv. */
static size_t long_object(uint8_t tag, uint8_t *tlv)
{
    const uint8_t head[4] = { tag, 0x82, 0x02, 0x0E };
    size_t n = run_of(head, 4u, 0xFBu, tlv);

    n += run_of(NULL, 0u, 0xFFu, &tlv[n]);
    n += run_of(NULL, 0u, 0x14u, &tlv[n]);
    return n;
}

/* The tag list '5C' read whole: its tags, in any order, are these one-octet tags. */
static bool list_is(uint8_t channel, const char *tags_hex)
{
    uint8_t want[16];
    size_t n = hex_bytes(tags_hex, want, sizeof(want));
    size_t i;
    size_t j;
    unsigned sw = retrieve_first(channel, "5C", 0u);

    while (sw == 0x62F1u) {
        sw = retrieve_more(channel, 0x00u, 0u);
    }
    if (sw != 0x9000u || got_len != 2u + n || got[0] != 0x5Cu || got[1] != n) {
        return false;
    }
    for (i = 0u; i < n; i++) {
        bool found = false;

        for (j = 0u; j < n; j++) {
            found = found || got[2u + j] == want[i];
        }
        if (!found) {
            return false;
        }
    }
    return true;
}

/* ---- 6.9.2.1 RETRIEVE DATA ---- */

static void test_retrieve_basic(void)
{
    uint8_t initial[TEST_BERTLV_INITIAL];
    unsigned sw;

    test_bertlv_initial(initial);
    prepare();
    /* 6.9.2.1.3, steps 1 to 4: no PIN, no READ. */
    reset_uicc();
    CHECK_EQ_U(select_ber(0u), 0x9000);
    CHECK_EQ_U(retrieve_first(0u, "81", 0u), 0x6982); /* RQ11_0309 */
    /* Steps 5 to 9. */
    CHECK_EQ_U(verify(0u), 0x9000);
    CHECK_EQ_U(retrieve_first(0u, "81", 0u), 0x9000);
    CHECK(got_len == 4u && memcmp(got, initial, 4u) == 0); /* RQ11_0316 */
    CHECK_EQ_U(retrieve_more(0u, 0x00u, 0u), 0x6A86); /* RQ11_0314 */
    /* Steps 10 to 12: after a selection the tag pointer is undefined. */
    CHECK_EQ_U(select_ber(0u), 0x9000);
    CHECK(is_error(retrieve_more(0u, 0x00u, 0u)));
    /* Steps 13 to 18. */
    CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x62F1); /* RQ11_0313 */
    CHECK(got_len > 0u && got_len < 1444u && memcmp(got, &initial[4], got_len) == 0);
    sw = 0x62F1u;
    while (sw == 0x62F1u) {
        sw = retrieve_more(0u, 0x00u, 0u);
    }
    CHECK_EQ_U(sw, 0x9000);
    CHECK(got_len == 1444u && memcmp(got, &initial[4], 1444u) == 0); /* RQ11_0316 */
    CHECK_EQ_U(retrieve_more(0u, 0x00u, 0u), 0x6A86);                /* RQ11_0314 */
    /* Steps 19 to 22. */
    CHECK_EQ_U(retrieve_first(0u, "86", 0u), 0x6A88); /* RQ11_0310 */
    CHECK_EQ_U(retrieve_first(0u, "83", 0u), 0x9000);
    CHECK(got_len == 2u && got[0] == 0x83u && got[1] == 0x00u);
    /* Steps 23 to 26: the terminal's Le, 50, for every part. */
    CHECK_EQ_U(retrieve_first(0u, "A2", 50u), 0x62F1);
    CHECK(got_len <= 50u);
    sw = 0x62F1u;
    while (sw == 0x62F1u) {
        size_t before = got_len;
        uint8_t le = (uint8_t)((1444u - got_len < 50u) ? 1444u - got_len : 50u);

        sw = retrieve_more(0u, 0x00u, le);
        CHECK(got_len - before <= 50u);
    }
    CHECK_EQ_U(sw, 0x9000); /* RQ11_0313 */
    CHECK(got_len == 1444u && memcmp(got, &initial[4], 1444u) == 0);
}

/* The commands of the table of clause 6.9.2.1.1, with the status each is to end with ('0' for "an error code"). */
static const struct {
    const char *apdu;
    unsigned sw;
} RETRIEVE_INTERLEAVED[] = {
    { "80 F2 00 0C", 0x9000u },               /* STATUS */
    { "00 20 00 01 08 " PIN1, 0x9000u },      /* VERIFY PIN with PIN */
    { "00 A4 00 0C 02 2F34", 0u },            /* SELECT with file ID '2F 34' */
    { "00 B0 00 00 01", 0u },                 /* READ BINARY */
    { "80 CB 00 80 01 86", 0u },              /* RETRIEVE DATA "First block" with tag '86' */
    { "80 DB 00 00 03 850101", 0u },          /* SET DATA "Next block" with '85 01 01' */
};

static void interleaved(const char *apdu, unsigned want)
{
    unsigned sw = run_hex(apdu);

    if (want != 0u) {
        CHECK_EQ_U(sw, want);
    } else {
        CHECK(is_error(sw));
    }
}

static void test_retrieve_interleaving(void)
{
    uint8_t initial[TEST_BERTLV_INITIAL];
    size_t c;

    test_bertlv_initial(initial);
    /* 6.9.2.1.4 for each command of the table. */
    for (c = 0u; c < sizeof(RETRIEVE_INTERLEAVED) / sizeof(RETRIEVE_INTERLEAVED[0]); c++) {
        unsigned sw;

        prepare();
        reset_uicc();
        CHECK_EQ_U(select_ber(0u), 0x9000);
        CHECK_EQ_U(verify(0u), 0x9000);
        /* Steps 4 to 15. RQ11_0304, RQ11_0307: what does not touch the current EF or tag pointer leaves the transfer. */
        CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x62F1);
        interleaved(RETRIEVE_INTERLEAVED[c].apdu, RETRIEVE_INTERLEAVED[c].sw);
        CHECK_EQ_U(retrieve_more(0u, 0x00u, 0u), 0x62F1);
        interleaved(RETRIEVE_INTERLEAVED[c].apdu, RETRIEVE_INTERLEAVED[c].sw);
        CHECK_EQ_U(retrieve_more(0u, 0x00u, 0u), 0x62F1);
        sw = 0x62F1u;
        while (sw == 0x62F1u) {
            sw = retrieve_more(0u, 0x00u, 0u);
        }
        CHECK_EQ_U(sw, 0x9000);
        CHECK(got_len == 1444u && memcmp(got, &initial[4], 1444u) == 0);
        /* Steps 16 to 20: another EF selected ends the transfer (RQ11_0305). */
        CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x62F1);
        CHECK_EQ_U(select_info(0u), 0x9000);
        CHECK(is_error(retrieve_more(0u, 0x00u, 0u)));
        /* Steps 21 to 29: a first block starts again; one of another tag moves the pointer (RQ11_0306). */
        CHECK_EQ_U(select_ber(0u), 0x9000);
        CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x62F1);
        CHECK(memcmp(got, &initial[4], 4u) == 0);
        CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x62F1);
        CHECK(memcmp(got, &initial[4], 4u) == 0);
        CHECK_EQ_U(retrieve_first(0u, "81", 0u), 0x9000);
        CHECK(got_len == 4u && memcmp(got, initial, 4u) == 0);
        CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x62F1);
        CHECK(memcmp(got, &initial[4], 4u) == 0);
        /* Steps 30 to 39: a first block of SET DATA too. */
        CHECK_EQ_U(set_hex(0u, 0x80, "81 02 0304"), 0x9000);
        CHECK(is_error(retrieve_more(0u, 0x00u, 0u)));
        CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x62F1);
        CHECK_EQ_U(set_hex(0u, 0x80, "A2 03 010100"), 0x9000);
        CHECK(is_error(retrieve_more(0u, 0x00u, 0u)));
    }
}

static void test_retrieve_retransmitting(void)
{
    uint8_t initial[TEST_BERTLV_INITIAL];
    uint8_t previous[256];
    size_t before;
    size_t previous_len;
    unsigned sw;

    test_bertlv_initial(initial);
    prepare();
    /* 6.9.2.1.5, steps 1 to 9. */
    reset_uicc();
    CHECK_EQ_U(select_ber(0u), 0x9000);
    CHECK_EQ_U(verify(0u), 0x9000);
    CHECK_EQ_U(retrieve_first(0u, "81", 0u), 0x9000);
    CHECK(got_len == 4u && memcmp(got, initial, 4u) == 0);
    CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x62F1);
    before = got_len;
    CHECK_EQ_U(retrieve_more(0u, 0x00u, 0u), 0x62F1);
    previous_len = got_len - before;
    memcpy(previous, &got[before], previous_len);
    /*
     * Steps 10 and 11. The step says "the same as in step 7)", the answer to the first block; the
     * previous block is that of step 8, answered in step 9 (TS 102 221 v18.4 clause 11.3.1.2: "same
     * data as in the previous command"). Read as step 9.
     */
    CHECK_EQ_U(cmd(0u, 0x80u, 0xCBu, 0x00u, 0x40u, NULL, 0u, (int)previous_len), 0x62F1); /* RQ11_0308 */
    CHECK(out_len == previous_len + 2u && memcmp(out, previous, previous_len) == 0);      /* RQ11_0316 */
    /* Steps 12 to 14. */
    sw = 0x62F1u;
    while (sw == 0x62F1u) {
        before = got_len;
        sw = retrieve_more(0u, 0x00u, 0u);
    }
    CHECK_EQ_U(sw, 0x9000);
    previous_len = got_len - before;
    memcpy(previous, &got[before], previous_len);
    CHECK_EQ_U(cmd(0u, 0x80u, 0xCBu, 0x00u, 0x40u, NULL, 0u, (int)previous_len), 0x9000);
    CHECK(out_len == previous_len + 2u && memcmp(out, previous, previous_len) == 0);
}

/* ---- 6.9.2.2 SET DATA ---- */

static void test_set_basic(void)
{
    uint8_t tlv[600];
    uint8_t data[URDOS_COMMAND_MAX];
    size_t n;
    static const uint8_t head_a2[4] = { 0xA2, 0x82, 0x02, 0x0E };
    static const uint8_t head_88[4] = { 0x88, 0x82, 0x02, 0x0E };

    prepare();
    /* 6.9.2.2.3, steps 1 to 4. */
    reset_uicc();
    CHECK_EQ_U(select_ber(0u), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "81 02 0304"), 0x6982); /* RQ11_01317 */
    /* Steps 5 to 15. */
    CHECK_EQ_U(verify(0u), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "81 02 0304"), 0x9000); /* RQ11_0322, RQ11_0324 */
    CHECK_EQ_U(set_hex(0u, 0x00, "81 02 0506"), 0x6A86);
    CHECK(read_hex(0u, "81", "8102 0304"));
    CHECK_EQ_U(set_hex(0u, 0x80, "87 02 0506"), 0x9000);
    CHECK(read_hex(0u, "87", "8702 0506"));
    /* Steps 16 to 25. */
    n = run_of(head_a2, 4u, 0xFBu, data);
    CHECK_EQ_U(set_first(0u, data, n), 0x63F1); /* RQ11_0317, RQ11_0323 */
    n = run_of(NULL, 0u, 0xFFu, data);
    CHECK_EQ_U(set_next(0u, data, n), 0x63F1);
    n = run_of(NULL, 0u, 0x14u, data);
    CHECK_EQ_U(set_next(0u, data, n), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x00, "1112131415161718191A1B1C1D1E1F2021222324"), 0x6A86);
    n = long_object(0xA2u, tlv);
    CHECK(read_object(0u, "A2", tlv, n));
    /*
     * Steps 26 to 35. Step 26 prints the data as '88 82 02 0E 01 02 FA FB', four octets where its
     * steps 28 and 30 bring 255 and 20 more to the length of 526: read as '01 02 .. FA FB', as step
     * 16 has it.
     */
    n = run_of(head_88, 4u, 0xFBu, data);
    CHECK_EQ_U(set_first(0u, data, n), 0x63F1);
    n = run_of(NULL, 0u, 0xFFu, data);
    CHECK_EQ_U(set_next(0u, data, n), 0x63F1);
    n = run_of(NULL, 0u, 0x14u, data);
    CHECK_EQ_U(set_next(0u, data, n), 0x9000);
    CHECK_EQ_U(set_next(0u, data, n), 0x6A86);
    n = long_object(0x88u, tlv);
    CHECK(read_object(0u, "88", tlv, n));
    /* Steps 36 to 47: an object of no value; delete, also of what is not there. */
    CHECK_EQ_U(set_hex(0u, 0x80, "81 00"), 0x9000); /* RQ07_0211 */
    CHECK(read_hex(0u, "81", "8100"));            /* RQ11_0329 */
    CHECK_EQ_U(set_hex(0u, 0x80, "87"), 0x9000);
    CHECK_EQ_U(retrieve_first(0u, "87", 0u), 0x6A88); /* RQ11_0328 */
    CHECK_EQ_U(set_hex(0u, 0x80, "87"), 0x9000);      /* RQ11_0329 */
    CHECK_EQ_U(retrieve_first(0u, "87", 0u), 0x6A88);
}

static const struct {
    const char *apdu;
    unsigned sw;
} SET_INTERLEAVED[] = {
    { "80 F2 00 0C", 0x9000u },               /* STATUS */
    { "00 20 00 01 08 " PIN1, 0x9000u },      /* VERIFY PIN with PIN */
    { "00 A4 00 0C 02 2F34", 0u },            /* SELECT with file ID '2F 34' */
    { "00 B0 00 00 01", 0u },                 /* READ BINARY */
    { "80 CB 00 80 01 86", 0u },              /* RETRIEVE DATA "First block" with tag '86' */
    { "80 DB 00 80 04 85010102", 0u },        /* SET DATA "First block" with '85 01 01 02' */
};

/* SET DATA, "First block", of the object of 526 octets: its first 251. */
static unsigned long_first(uint8_t channel, uint8_t tag)
{
    const uint8_t head[4] = { tag, 0x82, 0x02, 0x0E };
    uint8_t data[URDOS_COMMAND_MAX];
    size_t n = run_of(head, 4u, 0xFBu, data);

    return set_first(channel, data, n);
}

static void test_set_interleaving(void)
{
    uint8_t tlv[600];
    uint8_t data[URDOS_COMMAND_MAX];
    size_t n;
    size_t c;

    for (c = 0u; c < sizeof(SET_INTERLEAVED) / sizeof(SET_INTERLEAVED[0]); c++) {
        unsigned sw;

        prepare();
        /* 6.9.2.2.4, steps 1 to 15: RQ11_01100. */
        reset_uicc();
        CHECK_EQ_U(select_ber(0u), 0x9000);
        CHECK_EQ_U(verify(0u), 0x9000);
        CHECK_EQ_U(long_first(0u, 0xA2u), 0x63F1);
        interleaved(SET_INTERLEAVED[c].apdu, SET_INTERLEAVED[c].sw);
        n = run_of(NULL, 0u, 0xFFu, data);
        CHECK_EQ_U(set_next(0u, data, n), 0x63F1);
        interleaved(SET_INTERLEAVED[c].apdu, SET_INTERLEAVED[c].sw);
        n = run_of(NULL, 0u, 0x14u, data);
        CHECK_EQ_U(set_next(0u, data, n), 0x9000);
        n = long_object(0xA2u, tlv);
        CHECK(read_object(0u, "A2", tlv, n));
        /* Steps 16 to 27: another EF selected; the object is gone with the transfer (RQ11_0305, RQ11_0325). */
        CHECK_EQ_U(set_hex(0u, 0x80, "A2 02 0304"), 0x9000);
        CHECK_EQ_U(long_first(0u, 0xA2u), 0x63F1);
        CHECK_EQ_U(select_info(0u), 0x9000);
        n = run_of(NULL, 0u, 0xFFu, data);
        CHECK(is_error(set_next(0u, data, n)));
        CHECK_EQ_U(select_ber(0u), 0x9000);
        CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x6A88);
        /* Steps 28 to 39: the same EF selected again. */
        CHECK_EQ_U(set_hex(0u, 0x80, "A2 02 0304"), 0x9000);
        CHECK_EQ_U(long_first(0u, 0xA2u), 0x63F1);
        CHECK_EQ_U(hex_cmd(0u, "00 A4 00 0C 02 6FF1"), 0x9000);
        CHECK(is_error(set_next(0u, data, n)));
        CHECK_EQ_U(hex_cmd(0u, "00 A4 00 0C 02 6FF1"), 0x9000);
        CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x6A88);
        /* Steps 40 to 45: the object being written is not there to read (RQ11_0306). */
        CHECK_EQ_U(set_hex(0u, 0x80, "A2 02 0304"), 0x9000);
        CHECK_EQ_U(long_first(0u, 0xA2u), 0x63F1);
        CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x6A88);
        /* Steps 46 to 53: a RETRIEVE DATA of another object is a first block. */
        CHECK_EQ_U(set_hex(0u, 0x80, "A2 02 0304"), 0x9000);
        CHECK_EQ_U(long_first(0u, 0xA2u), 0x63F1);
        sw = retrieve_first(0u, "81", 0u);
        CHECK(sw == 0x9000u || sw == 0x62F1u);
        CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x6A88);
        /* Steps 54 to 61: a SET DATA of the same object. */
        CHECK_EQ_U(set_hex(0u, 0x80, "A2 02 0304"), 0x9000);
        CHECK_EQ_U(long_first(0u, 0xA2u), 0x63F1);
        CHECK_EQ_U(set_hex(0u, 0x80, "A2 02 0304"), 0x9000);
        CHECK(read_hex(0u, "A2", "A202 0304"));
        /* Steps 62 to 69: a SET DATA of another one. */
        CHECK_EQ_U(set_hex(0u, 0x80, "A2 02 0304"), 0x9000);
        CHECK_EQ_U(long_first(0u, 0xA2u), 0x63F1);
        CHECK_EQ_U(set_hex(0u, 0x80, "81 02 0304"), 0x9000);
        CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x6A88);
    }
}

static void test_set_retransmitting(void)
{
    uint8_t tlv[600];
    uint8_t data[URDOS_COMMAND_MAX];
    size_t n;

    prepare();
    /* 6.9.2.2.5. */
    reset_uicc();
    CHECK_EQ_U(select_ber(0u), 0x9000);
    CHECK_EQ_U(verify(0u), 0x9000);
    CHECK_EQ_U(long_first(0u, 0xA2u), 0x63F1);
    n = run_of(NULL, 0u, 0xFFu, data);
    CHECK_EQ_U(set_next(0u, data, n), 0x63F1);
    CHECK_EQ_U(cmd(0u, 0x80u, 0xDBu, 0x00u, 0x40u, data, n, -1), 0x63F1); /* RQ11_0308 */
    n = run_of(NULL, 0u, 0x14u, data);
    CHECK_EQ_U(set_next(0u, data, n), 0x9000);
    CHECK_EQ_U(cmd(0u, 0x80u, 0xDBu, 0x00u, 0x40u, data, n, -1), 0x9000); /* RQ11_0308 */
    n = long_object(0xA2u, tlv);
    CHECK(read_object(0u, "A2", tlv, n)); /* RQ11_01101 */
}

static void test_set_segmentation(void)
{
    prepare();
    /* 6.9.2.2.6. */
    reset_uicc();
    CHECK_EQ_U(select_ber(0u), 0x9000);
    CHECK_EQ_U(verify(0u), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "A2 02"), 0x63F1); /* RQ11_0326 */
    CHECK_EQ_U(set_hex(0u, 0x00, "03"), 0x63F1);
    CHECK_EQ_U(set_hex(0u, 0x00, "04"), 0x9000);
    CHECK(read_hex(0u, "A2", "A202 0304")); /* RQ11_0305 */
    CHECK_EQ_U(set_hex(0u, 0x80, "9F1F"), 0x9000); /* RQ11_0329 */
    CHECK_EQ_U(set_hex(0u, 0x80, "A2 02 0506 01020304"), 0x6700); /* RQ11_0326 */
    CHECK(read_hex(0u, "A2", "A202 0304"));
    CHECK_EQ_U(set_hex(0u, 0x80, "A2 02"), 0x63F1);
    CHECK_EQ_U(set_hex(0u, 0x00, "05060708"), 0x6700);
    CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x6A88); /* RQ11_0325 */
}

/* ---- 6.9.2.3 BER-TLV structure files ---- */

static void test_tag_list(void)
{
    static const uint8_t head_89[4] = { 0x89, 0x82, 0x01, 0x00 };
    uint8_t data[URDOS_COMMAND_MAX];
    size_t n;

    prepare();
    /* 6.9.2.3.4, steps 1 to 5. */
    reset_uicc();
    CHECK_EQ_U(select_ber(0u), 0x9000);
    CHECK_EQ_U(verify(0u), 0x9000);
    CHECK(list_is(0u, "81 A2 83")); /* RQ11_0199, RQ11_0302 */
    /* Step 6: replace '81', delete 'A2', create '85'. */
    CHECK_EQ_U(set_hex(0u, 0x80, "81 02 0304"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "A2"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "85 02 0102"), 0x9000);
    /* Steps 7 to 11: a transfer ended by the selection leaves no tag. */
    n = run_of(head_89, 4u, 0xFBu, data);
    CHECK_EQ_U(set_first(0u, data, n), 0x63F1);
    CHECK_EQ_U(hex_cmd(0u, "00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK(list_is(0u, "81 83 85")); /* RQ11_0199, RQ11_0302, RQ11_0324 */
    /* Steps 12 and 13. */
    CHECK(is_error(set_hex(0u, 0x80, "5C 02 0102"))); /* RQ11_0302 */
}

static const char *const TAKEN[] = {
    "80", "8F", "9E", "9F1F", "9F8100", "9F4F", "9FC340", "9F7F", "9FFF7F", "A0", "AF", "BE", "BF1F", "BF4F", "BF7F", "BF8100", "BFC340", "BFFF7F",
};
static const char *const REFUSED[] = {
    "01", "40", "C0", "9F00", "9F8000", "9F01", "9F1E", "9F818000", "BF00", "BF8000", "BF01", "BF1E", "BF818000",
};

static void test_tag_values(void)
{
    char hex[32];
    uint8_t tlv[8];
    size_t i;

    prepare();
    /* 6.9.2.3.5, steps 1 to 5. RQ11_0301. */
    reset_uicc();
    CHECK_EQ_U(select_ber(0u), 0x9000);
    CHECK_EQ_U(verify(0u), 0x9000);
    for (i = 0u; i < sizeof(TAKEN) / sizeof(TAKEN[0]); i++) {
        CHECK_EQ_U(retrieve_first(0u, TAKEN[i], 0u), 0x6A88);
    }
    /* Steps 6 to 10. */
    for (i = 0u; i < sizeof(TAKEN) / sizeof(TAKEN[0]); i++) {
        size_t n;

        snprintf(hex, sizeof(hex), "%s 020104", TAKEN[i]);
        CHECK_EQ_U(set_hex(0u, 0x80, hex), 0x9000);
        n = hex_bytes(hex, tlv, sizeof(tlv));
        CHECK(read_object(0u, TAKEN[i], tlv, n));
    }
    /* Steps 11 to 14. RQ11_0301, RQ11_0312. */
    for (i = 0u; i < sizeof(REFUSED) / sizeof(REFUSED[0]); i++) {
        CHECK_EQ_U(retrieve_first(0u, REFUSED[i], 0u), 0x6A80);
        snprintf(hex, sizeof(hex), "%s 020304", REFUSED[i]);
        CHECK_EQ_U(set_hex(0u, 0x80, hex), 0x6A80);
    }
}

/* SELECT of EF_BER-TLV with its FCP; the value of tag '80' and of '83' in 'A5'. */
static void select_fcp(uint32_t *file_size, uint32_t *available)
{
    size_t i;

    *file_size = *available = 0xFFFFFFFFu;
    CHECK_EQ_U(hex_cmd(0u, "00 A4 00 04 02 6FF1") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(cmd(0u, 0x00u, 0xC0u, 0x00u, 0x00u, NULL, 0u, out[1]), 0x9000);
    for (i = 2u; out_len >= 2u && i + 2u <= out_len - 2u; i += 2u + out[i + 1u]) {
        if (out[i] == 0x80u && out[i + 1u] == 2u) {
            *file_size = ((uint32_t)out[i + 2u] << 8) | out[i + 3u];
        } else if (out[i] == 0xA5u && out[i + 2u] == 0x83u && out[i + 3u] == 2u) {
            *available = ((uint32_t)out[i + 4u] << 8) | out[i + 5u];
        }
    }
}

static void test_ber_tlv_fcp(void)
{
    uint8_t data[URDOS_COMMAND_MAX];
    uint32_t file_size;
    uint32_t available;
    uint32_t value;
    uint32_t sent;

    prepare();
    /* 6.9.2.3.6, steps 1 to 3. RQ11_0317. */
    reset_uicc();
    CHECK_EQ_U(hex_cmd(0u, "00 A4 04 0C 0C " USIM), 0x9000);
    select_fcp(&file_size, &available);
    CHECK_EQ_U(file_size, 1450u);
    /* Steps 4 to 7. */
    CHECK_EQ_U(verify(0u), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "81 04 03040506"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "A2"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "85 02 0102"), 0x9000);
    select_fcp(&file_size, &available);
    CHECK_EQ_U(file_size, 12u);
    /*
     * Steps 8 to 10. Their condition names "the FCP returned in step 5)", a step of SET DATA
     * commands; the FCP is that of step 6, read in step 7. The largest TLV within the available
     * memory: tag '91', a length of three octets ('82'), the rest value. RQ11_0113. The value is
     * computed from the card's answer; one outside the body would send blocks without end.
     */
    if (available < 4u || available > TEST_BERTLV_RESERVED) {
        CHECK(false);
        return;
    }
    value = available - 4u;
    data[0] = 0x91;
    data[1] = 0x82;
    data[2] = (uint8_t)(value >> 8);
    data[3] = (uint8_t)(value & 0xFFu);
    memset(&data[4], 0x5A, 251u);
    CHECK_EQ_U(set_first(0u, data, 255u), 0x63F1);
    for (sent = 251u; sent < value;) {
        uint32_t n = (value - sent < 255u) ? value - sent : 255u;

        CHECK_EQ_U(set_next(0u, &data[4], n), (sent + n == value) ? 0x9000u : 0x63F1u);
        sent += n;
    }
    CHECK_EQ_U(set_hex(0u, 0x80, "91"), 0x9000);
    /* Steps 11 to 13: one octet more than there is. RQ11_0320. */
    select_fcp(&file_size, &available);
    if (available < 4u || available > TEST_BERTLV_RESERVED) {
        CHECK(false);
        return;
    }
    value = available + 1u - 4u;
    data[2] = (uint8_t)(value >> 8);
    data[3] = (uint8_t)(value & 0xFFu);
    CHECK_EQ_U(set_first(0u, data, 4u), 0x6A84);
}

/* ---- 6.9.2.4 Logical channel interactions ---- */

/* Steps 1 to 6 of each: reset, select, verify, MANAGE CHANNEL (OPEN), the EF on channel 'a'. */
static uint8_t open_a(void)
{
    uint8_t a;

    prepare();
    reset_uicc();
    CHECK_EQ_U(select_ber(0u), 0x9000);
    CHECK_EQ_U(verify(0u), 0x9000);
    CHECK_EQ_U(hex_cmd(0u, "00 70 00 00 01"), 0x9000);
    a = out[0];
    CHECK(a >= 1u && a <= 3u);
    CHECK_EQ_U(select_ber(a), 0x9000);
    return a;
}

static void test_tag_pointers(void)
{
    uint8_t initial[TEST_BERTLV_INITIAL];
    uint8_t basic[1500];
    uint8_t other[1500];
    size_t basic_len;
    size_t other_len;
    uint8_t a = open_a();

    test_bertlv_initial(initial);
    /* 6.9.2.4.4, steps 7 to 10: each channel has its own pointer on 'A2'. RQ11_0313. */
    CHECK_EQ_U(retrieve_first(0u, "A2", 0u), 0x62F1);
    memcpy(basic, got, got_len);
    basic_len = got_len;
    CHECK_EQ_U(retrieve_first(a, "A2", 0u), 0x62F1);
    memcpy(other, got, got_len);
    other_len = got_len;
    /* Steps 11 to 16: each goes on from where it was. RQ11_0305. */
    got_len = basic_len;
    memcpy(got, basic, basic_len);
    CHECK_EQ_U(retrieve_more(0u, 0x00u, 0u), 0x62F1);
    CHECK_EQ_U(retrieve_more(0u, 0x00u, 0u), 0x62F1);
    CHECK(memcmp(got, &initial[4], got_len) == 0);
    memcpy(basic, got, got_len);
    basic_len = got_len;
    got_len = other_len;
    memcpy(got, other, other_len);
    CHECK_EQ_U(retrieve_more(a, 0x00u, 0u), 0x62F1);
    CHECK(memcmp(got, &initial[4], got_len) == 0);
    /* Steps 17 to 20: channel 'a' starts again; the basic channel does not notice. */
    CHECK_EQ_U(retrieve_first(a, "A2", 0u), 0x62F1);
    CHECK(memcmp(got, &initial[4], got_len) == 0);
    got_len = basic_len;
    memcpy(got, basic, basic_len);
    CHECK_EQ_U(retrieve_more(0u, 0x00u, 0u), 0x62F1);
    CHECK(memcmp(got, &initial[4], got_len) == 0);
    /* Steps 21 to 23: a selection on channel 'a' neither. */
    CHECK_EQ_U(hex_cmd(a, "00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(retrieve_more(0u, 0x00u, 0u), 0x62F1);
    CHECK(memcmp(got, &initial[4], got_len) == 0);
    /* Steps 24 to 27: two objects written at once. RQ11_0323. */
    CHECK_EQ_U(set_hex(0u, 0x80, "84 1E 0102030405"), 0x63F1);
    CHECK_EQ_U(set_hex(a, 0x80, "85 1E 8182838485"), 0x63F1);
    /* Steps 28 to 41. */
    CHECK_EQ_U(set_hex(0u, 0x00, "060708090A"), 0x63F1);
    CHECK_EQ_U(set_hex(0u, 0x00, "1112131415"), 0x63F1);
    CHECK_EQ_U(set_hex(a, 0x00, "868788898A"), 0x63F1);
    CHECK_EQ_U(set_hex(0u, 0x00, "161718191A"), 0x63F1);
    /* A first block again on channel 'a': its first transfer of '85' is over and a new one begins. */
    CHECK_EQ_U(set_hex(a, 0x80, "85 1E 8182838485"), 0x63F1);
    CHECK_EQ_U(set_hex(0u, 0x00, "2122232425"), 0x63F1);
    CHECK_EQ_U(hex_cmd(a, "00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x00, "262728292A"), 0x9000); /* RQ11_0322, RQ11_0305 */
    /*
     * Steps 43 and 44. The step prints '81 2A 01 02 ...' for the object written as '84 1E' with
     * thirty octets of value in steps 24 to 41: read as '84 1E' and those thirty.
     */
    CHECK(read_hex(0u, "84", "841E 0102030405 060708090A 1112131415 161718191A 2122232425 262728292A"));
    /* Steps 45 and 46: channel 'a''s transfer ended with its selection, and with it the object. RQ11_0310. */
    CHECK_EQ_U(retrieve_first(0u, "85", 0u), 0x6A88);
}

static void test_concurrent_access(void)
{
    uint8_t initial[TEST_BERTLV_INITIAL];
    unsigned sw;
    uint8_t a = open_a();

    test_bertlv_initial(initial);
    /* 6.9.2.4.5, steps 7 to 10: an object another channel writes is not to be read. RQ11_0321. */
    CHECK_EQ_U(set_hex(a, 0x80, "84 0A 0102030405"), 0x63F1);
    CHECK_EQ_U(retrieve_first(0u, "84", 0u), 0x6985);
    /* Steps 11 to 14: nor once written, while the pointer of that channel is on it. RQ11_0322, RQ11_0305. */
    CHECK_EQ_U(set_hex(a, 0x00, "060708090A"), 0x9000);
    CHECK_EQ_U(retrieve_first(0u, "84", 0u), 0x6985);
    /* Steps 15 to 17. */
    CHECK_EQ_U(hex_cmd(a, "00 A4 00 0C 02 6FF1"), 0x9000);
    sw = retrieve_first(0u, "84", 0u);
    CHECK(sw == 0x9000u || sw == 0x62F1u);
    /* Steps 18 to 29: nor replaced by another channel. */
    CHECK_EQ_U(hex_cmd(0u, "00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(set_hex(a, 0x80, "84 0A 0102030405"), 0x63F1);
    CHECK_EQ_U(set_hex(0u, 0x80, "84 05 8182838485"), 0x6985);
    CHECK_EQ_U(set_hex(a, 0x00, "060708090A"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "84 05 8182838485"), 0x6985);
    CHECK_EQ_U(hex_cmd(a, "00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "84 05 8182838485"), 0x9000);
    /* Steps 30 to 41: nor by a channel whose RETRIEVE DATA is on it. RQ11_0311. */
    CHECK_EQ_U(hex_cmd(0u, "00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(retrieve_first(a, "A2", 0u), 0x62F1);
    CHECK_EQ_U(set_hex(0u, 0x80, "A2 05 8182838485"), 0x6985);
    CHECK_EQ_U(retrieve_more(a, 0x00u, 0u), 0x62F1);
    CHECK_EQ_U(set_hex(0u, 0x80, "A2 05 8182838485"), 0x6985);
    CHECK_EQ_U(hex_cmd(a, "00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "A2 05 8182838485"), 0x9000);
}

static void test_channel_tag_list(void)
{
    uint8_t a = open_a();

    /* 6.9.2.4.6, steps 7 and 8. RQ11_0324. */
    CHECK(list_is(0u, "81 A2 83"));
    /* Steps 9 to 12: another channel's object not yet written is in the list. RQ11_0315. The step prints
     * '5C 03' before four tags: read as '5C 04', the length of those four. */
    CHECK_EQ_U(set_hex(a, 0x80, "84 0A 0102030405"), 0x63F1);
    CHECK(list_is(0u, "81 A2 83 84"));
    /* Steps 13 to 15: and out of it once that channel's transfer ended. RQ11_0325. */
    CHECK_EQ_U(hex_cmd(a, "00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK(list_is(0u, "81 A2 83"));
}

void test_conf_bertlv(void)
{
    test_retrieve_basic();
    test_retrieve_interleaving();
    test_retrieve_retransmitting();
    test_set_basic();
    test_set_interleaving();
    test_set_retransmitting();
    test_set_segmentation();
    test_tag_list();
    test_tag_values();
    test_ber_tlv_fcp();
    test_tag_pointers();
    test_concurrent_access();
    test_channel_tag_list();
}
