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
 * UrdOS tests: rows of remote management and OTA.
 *
 * - A127: TS 102 221 v18.4 clause 7.3.1.1.5.1 rule 2 and clause 7.3.2.0 (page 54): a response its owner makes again a
 *   piece at a time (urdos_pending_again), whose next piece cannot be made, answers '6F 00' alone, two octets, with nothing
 *   left pending; the same owner whose piece is made answers the piece and '61 xx'.
 * - A158: TS 102 226 v19 clauses 5.1.1, 5.2.1.1 and 7.1 (pages 12, 13, 20, 21): RETRIEVE DATA with
 *   P3/Le '00' in a command session gives the object to its end past 256 octets, in the compact format
 *   through GET RESPONSE with P3 '00' (and a GET RESPONSE of part of it leaves the rest for the next),
 *   in the expanded format in its R-APDU; the session's long buffer or the answer's room cuts with '62
 *   F1', which ends an expanded script; a next block goes on from where the session's read ended.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "sd_metadata.h"
#include "support.h"
#include "urdos/bip.h"
#include "urdos/cat.h"
#include "urdos/cattp.h"
#include "urdos/ipae.h"
#include "urdos/ota.h"
#include "urdos/rfm.h"
#include "urdos/scp81.h"
#include "urdos/sd.h"
#include "urdos/sd_isdr.h"
#include "urdos/toolkit.h"
#include "urdos/wipe.h"

#include "data/ota_vectors.inc"

void test_ota_gaps(void);

/* ---- A127 ---- */

static unsigned again_calls;

/* An owner that makes octet i of the response as (i & 0xFF). */
static bool again_ok(urdos_card *c, uint32_t from, uint8_t *piece, uint16_t len)
{
    uint16_t i;

    (void)c;
    again_calls++;
    for (i = 0u; i < len; i++) {
        piece[i] = (uint8_t)(from + i);
    }
    return true;
}

/* An owner whose next piece cannot be made (its source went away, say). */
static bool again_fails(urdos_card *c, uint32_t from, uint8_t *piece, uint16_t len)
{
    (void)c;
    (void)from;
    (void)piece;
    (void)len;
    again_calls++;
    return false;
}

/* The first 256 octets of a response of `total` pending as a case 2 command leaves them, the rest made by `again`. */
static void prime(bool (*again)(urdos_card *, uint32_t, uint8_t *, uint16_t), uint32_t total)
{
    uint8_t first[URDOS_RESPONSE_MAX];
    unsigned i;

    for (i = 0u; i < sizeof(first); i++) {
        first[i] = (uint8_t)i;
    }
    urdos_pending_set(&card, first, URDOS_RESPONSE_MAX, URDOS_SW_OK);
    urdos_pending_again(&card, again, total, URDOS_RESPONSE_MAX);
    again_calls = 0u;
}

static void test_a127_again(void)
{
    unsigned i;
    bool ordered = true;

    /* The owner makes its piece: 256 octets and '61 58' (600 - 512 = 88 left after the next), then 256, then 88 and '90 00'. */
    fresh();
    prime(again_ok, 600u);
    CHECK_EQ_U(run_hex("00C0000000"), 0x6100u);
    CHECK_EQ_U(out_len, 258u);
    CHECK_EQ_U(again_calls, 1u);
    CHECK_EQ_U(run_hex("00C0000000"), 0x6158u);
    CHECK_EQ_U(out_len, 258u);
    for (i = 0u; i < 256u; i++) {
        ordered = ordered && out[i] == (uint8_t)(256u + i);
    }
    CHECK(ordered);
    CHECK_EQ_U(run_hex("00C0000058"), 0x9000u);
    CHECK_EQ_U(out_len, 90u);
    CHECK(out[0] == (uint8_t)512u && out[87] == (uint8_t)599u);
    CHECK_EQ_U(card.pending_len, 0u);

    /*
     * The owner cannot make the next piece: rule 2 c) and clause 7.3.2.0, "No data shall be returned with any other
     * status": '6F 00' alone, the 256 octets of this piece not sent, nothing pending after it.
     */
    fresh();
    prime(again_fails, 600u);
    CHECK_EQ_U(run_hex("00C0000000"), 0x6F00u);
    CHECK_EQ_U(out_len, 2u);
    CHECK_EQ_U(again_calls, 1u);
    CHECK_EQ_U(card.pending_len, 0u);
    CHECK(card.pending_again == NULL);
    /* Clause 12.1.1.1: a GET RESPONSE after it has nothing to follow. */
    CHECK_EQ_U(run_hex("00C0000000"), 0x6F00u);
    CHECK_EQ_U(out_len, 2u);
    CHECK_EQ_U(again_calls, 1u);

    /* A shorter Le than the piece is rule 3: Le octets and '61 xx', the owner not asked yet. */
    fresh();
    prime(again_fails, 600u);
    CHECK_EQ_U(run_hex("00C0000010"), 0x61F0u);
    CHECK_EQ_U(out_len, 18u);
    CHECK_EQ_U(again_calls, 0u);
    CHECK_EQ_U(run_hex("00C00000F0"), 0x6F00u);
    CHECK_EQ_U(out_len, 2u);
    CHECK_EQ_U(again_calls, 1u);
}

/* ---- a command session handed to a receiver as core/src/ota.c hands it a checked packet's message ---- */

static const uint8_t TAR_USIM[3] = { 0xB0u, 0x01u, 0x40u };

static urdos_rfm_receiver receiver;
static uint8_t answer[URDOS_OTA_ANSWER_MAX];
static uint16_t answer_len;
/* The script being built: Command TLVs (or compact commands) at script[8], the template's head put before them. */
static uint8_t script[900];
static size_t script_len;

static bool take(const uint8_t tar[3])
{
    memset(&receiver, 0, sizeof(receiver));
    return urdos_rfm_receiver_find(card.fs, tar, &receiver) || urdos_rfm_domain_receiver_find(card.fs, tar, &receiver);
}

static void script_begin(void)
{
    script_len = 8u;
}

static void script_bytes(const uint8_t *bytes, size_t n)
{
    CHECK(script_len + n <= sizeof(script));
    if (script_len + n <= sizeof(script)) {
        memcpy(&script[script_len], bytes, n);
        script_len += n;
    }
}

static void script_hex(const char *hex)
{
    uint8_t bytes[300];
    size_t n = hex_bytes(hex, bytes, sizeof(bytes));

    script_bytes(bytes, n);
}

/* A C-APDU TLV (tag '22', TS 101 220 v19 BER length) of an APDU in hex followed by `extra` octets of the pattern from `seed`. */
static void c_apdu(const char *hex, size_t extra, unsigned seed)
{
    uint8_t apdu[300];
    size_t n = hex_bytes(hex, apdu, sizeof(apdu));
    size_t i;
    uint8_t head[3];
    size_t head_len = 0u;

    for (i = 0u; i < extra && n < sizeof(apdu); i++) {
        apdu[n++] = (uint8_t)(seed + i);
    }
    head[head_len++] = 0x22u;
    if (n >= 0x80u) {
        head[head_len++] = 0x81u;
    }
    head[head_len++] = (uint8_t)n;
    script_bytes(head, head_len);
    script_bytes(apdu, n);
}

/* The script handed over: compact as it is, or inside 'AA' with its length (definite coding), at most `room` of answer. */
static void script_send(bool expanded, uint16_t room)
{
    const uint8_t *start = &script[8];
    size_t n = script_len - 8u;

    if (expanded) {
        size_t at = 8u;

        if (n < 0x80u) {
            script[--at] = (uint8_t)n;
        } else if (n <= 0xFFu) {
            script[--at] = (uint8_t)n;
            script[--at] = 0x81u;
        } else {
            script[--at] = (uint8_t)n;
            script[--at] = (uint8_t)(n >> 8);
            script[--at] = 0x82u;
        }
        script[--at] = 0xAAu;
        start = &script[at];
        n = script_len - at;
    }
    answer_len = 0xFFFFu;
    test_work_begins();
    receiver.base.process(&receiver.base, &card, start, (uint16_t)n, answer, room, &answer_len);
    test_work_ends();
}

/* The answer on stderr when a check about it is going to fail (the first 48 octets). */
static void show(void)
{
    uint16_t i;

    fprintf(stderr, "  the session answered %u octets:", (unsigned)answer_len);
    for (i = 0u; i < answer_len && i < 48u; i++) {
        fprintf(stderr, " %02X", answer[i]);
    }
    fprintf(stderr, "\n");
}

/* Whether answer[at..] is `n` octets of the pattern from `seed`. */
static bool pattern_at(size_t at, size_t n, unsigned seed)
{
    size_t i;

    if (at + n > answer_len) {
        return false;
    }
    for (i = 0u; i < n; i++) {
        if (answer[at + i] != (uint8_t)(seed + i)) {
            return false;
        }
    }
    return true;
}

/* ---- A158 ---- */

#define SELECT_BERTLV "2207 00A4000C026FF1 "
/*
 * An object '84' (a context-specific tag, as the card's BER-TLV files take) of 300 octets (value octet i is i & 0xFF)
 * made by SET DATA in the session: 204 octets, then 100.
 */
#define OBJECT_84_HEAD "8482012C"

static void make_84(void)
{
    c_apdu("80DB0080CC" OBJECT_84_HEAD, 200u, 0u);
    c_apdu("80DB000064", 100u, 200u);
}

static void test_a158_retrieve(void)
{
    uint8_t objects[TEST_BERTLV_INITIAL];

    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_BERTLV);
    test_bertlv_initial(objects);
    CHECK(take(TAR_USIM));

    /* Expanded, Le '00': the 304 octets of '84' in one R-APDU '23 82 01 32', then '90 00'; 4 commands executed. */
    script_begin();
    script_hex(SELECT_BERTLV);
    make_84();
    script_hex("2207 80CB0080018400");
    script_send(true, URDOS_OTA_ANSWER_MAX);
    if (answer_len != 4u + 3u + 4u + 306u) {
        show();
    }
    CHECK_EQ_U(answer_len, 4u + 3u + 4u + 306u);
    CHECK(answer[0] == 0xABu && answer[4] == 0x80u && answer[5] == 0x01u && answer[6] == 4u);
    CHECK(answer[7] == 0x23u && answer[8] == 0x82u && answer[9] == 0x01u && answer[10] == 0x32u);
    CHECK(answer[11] == 0x84u && answer[12] == 0x82u && answer[13] == 0x01u && answer[14] == 0x2Cu && pattern_at(15u, 300u, 0u));
    CHECK(answer[answer_len - 2u] == 0x90u && answer[answer_len - 1u] == 0x00u);

    /* The object stays (the session wrote it): compact, RETRIEVE DATA then GET RESPONSE with P3 '00': all 304 octets. */
    {
        static const uint8_t compact[] = { 0x00, 0xA4, 0x00, 0x0C, 0x02, 0x6F, 0xF1, 0x80, 0xCB, 0x00, 0x80, 0x01, 0x84,
                                           0x00, 0xC0, 0x00, 0x00, 0x00 };

        script_begin();
        script_bytes(compact, sizeof(compact));
        script_send(false, 400u);
        if (answer_len != 3u + 304u) {
            show();
        }
        CHECK_EQ_U(answer_len, 3u + 304u);
        CHECK(answer[0] == 3u && answer[1] == 0x90u && answer[2] == 0x00u && answer[3] == 0x84u && pattern_at(7u, 300u, 0u));
        /* RETRIEVE DATA the last command: its data waits behind '61 00' (more than 255 octets), none in the answer. */
        script_begin();
        script_bytes(compact, sizeof(compact) - 5u);
        script_send(false, 400u);
        CHECK_EQ_U(answer_len, 3u);
        CHECK(answer[0] == 2u && answer[1] == 0x61u && answer[2] == 0x00u);
        /* GET RESPONSE of 128: those and '61 B0' for the 176 that wait; a second GET RESPONSE '00' takes those 176. */
        script_begin();
        script_bytes(compact, sizeof(compact) - 1u);
        script_hex("80");
        script_send(false, 400u);
        CHECK_EQ_U(answer_len, 3u + 128u);
        CHECK(answer[0] == 3u && answer[1] == 0x61u && answer[2] == 0xB0u && answer[3] == 0x84u && pattern_at(7u, 124u, 0u));
        script_begin();
        script_bytes(compact, sizeof(compact) - 1u);
        script_hex("80 00C0000000");
        script_send(false, 400u);
        CHECK_EQ_U(answer_len, 3u + 176u);
        CHECK(answer[0] == 4u && answer[1] == 0x90u && answer[2] == 0x00u && pattern_at(3u, 176u, 124u));
        /* A GET RESPONSE asking for more than waits: '6C xx' (clause 7.3.1.1.5.1 rule 1), the data kept for the next. */
        script_begin();
        script_bytes(compact, sizeof(compact) - 1u);
        script_hex("80 00C00000B1 00C00000B0");
        script_send(false, 400u);
        CHECK_EQ_U(answer_len, 3u + 176u);
        CHECK(answer[0] == 5u && answer[1] == 0x90u && answer[2] == 0x00u && pattern_at(3u, 176u, 124u));
        /* The room cuts: '62 F1', the rest lost (clause 5.1.1). */
        script_begin();
        script_bytes(compact, sizeof(compact));
        script_send(false, 100u);
        CHECK_EQ_U(answer_len, 100u);
        CHECK(answer[0] == 3u && answer[1] == 0x62u && answer[2] == 0xF1u && answer[3] == 0x84u);
    }

    /* Expanded, Le '10' then a next block with Le '00': 16 octets and '62 F1', then the 288 after them and '90 00'. */
    script_begin();
    script_hex(SELECT_BERTLV "2207 80CB0080018410 2205 80CB000000");
    script_send(true, URDOS_OTA_ANSWER_MAX);
    CHECK_EQ_U(answer_len, 4u + 3u + (2u + 18u) + (4u + 290u));
    CHECK(answer[7] == 0x23u && answer[8] == 18u && answer[9] == 0x84u && pattern_at(13u, 12u, 0u) && answer[25] == 0x62u && answer[26] == 0xF1u);
    CHECK(answer[27] == 0x23u && answer[28] == 0x82u && answer[29] == 0x01u && answer[30] == 0x22u && pattern_at(31u, 288u, 12u));
    CHECK(answer[answer_len - 2u] == 0x90u && answer[answer_len - 1u] == 0x00u);
    /* A next block with Le '10' after the first: 16 octets each, '62 F1' each, the second from octet 16. */
    script_begin();
    script_hex(SELECT_BERTLV "2207 80CB00800184 10 2205 80CB000010");
    script_send(true, URDOS_OTA_ANSWER_MAX);
    CHECK_EQ_U(answer_len, 2u + 3u + 2u * (2u + 18u));
    CHECK(answer[answer_len - 2u] == 0x62u && answer[answer_len - 1u] == 0xF1u && answer[27] == 12u && answer[28] == 13u);
    /* After the whole object a next block is '6A 86' (TS 102 221 v18.4 clause 11.3.1); a long block is not sent again ('69 85'). */
    script_begin();
    script_hex(SELECT_BERTLV "2207 80CB0080018400 2205 80CB000000");
    script_send(true, URDOS_OTA_ANSWER_MAX);
    CHECK(answer_len > 4u && answer[answer_len - 2u] == 0x6Au && answer[answer_len - 1u] == 0x86u);
    script_begin();
    script_hex(SELECT_BERTLV "2207 80CB0080018400 2205 80CB004000");
    script_send(true, URDOS_OTA_ANSWER_MAX);
    CHECK(answer_len > 4u && answer[answer_len - 2u] == 0x69u && answer[answer_len - 1u] == 0x85u);
    /* A block of one response is sent again: Le '10' then the retransmission, 16 octets twice. */
    script_begin();
    script_hex(SELECT_BERTLV "2207 80CB0080018410 2205 80CB004000");
    script_send(true, URDOS_OTA_ANSWER_MAX);
    CHECK_EQ_U(answer_len, 2u + 3u + 2u * (2u + 18u));
    CHECK(answer[answer_len - 2u] == 0x62u && answer[answer_len - 1u] == 0xF1u && answer[25] == 0x23u && answer[27] == 0x84u);

    /*
     * The object of 1440 octets ('A2 82 05 A0', TEST_IMAGE_BERTLV) in an answer of the full room: as much as the room
     * takes, '62 F1', and the SELECT after it is not run (3 commands, not 4).
     */
    script_begin();
    script_hex(SELECT_BERTLV "2207 80CB008001A200" SELECT_BERTLV);
    script_send(true, URDOS_OTA_ANSWER_MAX);
    CHECK(answer_len > URDOS_OTA_ANSWER_MAX - 12u && answer_len <= URDOS_OTA_ANSWER_MAX);
    CHECK(answer[4] == 0x80u && answer[6] == 2u && answer[7] == 0x23u && answer[8] == 0x82u);
    CHECK(memcmp(&answer[11], &objects[4], answer_len - 13u) == 0);
    CHECK(answer[answer_len - 2u] == 0x62u && answer[answer_len - 1u] == 0xF1u);
    /* A room larger than the session's long buffer: the buffer cuts (686 octets), '62 F1', and the script ends there too. */
    {
        static uint8_t wide[1000];

        script_begin();
        script_hex(SELECT_BERTLV "2207 80CB008001A200" SELECT_BERTLV);
        script[7] = (uint8_t)(script_len - 8u);
        script[6] = 0xAAu;
        answer_len = 0xFFFFu;
        test_work_begins();
        receiver.base.process(&receiver.base, &card, &script[6], (uint16_t)(script_len - 6u), wide, sizeof(wide), &answer_len);
        test_work_ends();
        CHECK_EQ_U(answer_len, 4u + 3u + 4u + sizeof(card.ota_octets.input) + 2u);
        CHECK(wide[6] == 2u && memcmp(&wide[11], &objects[4], sizeof(card.ota_octets.input)) == 0);
        CHECK(wide[answer_len - 2u] == 0x62u && wide[answer_len - 1u] == 0xF1u);
    }
    /* The tag list '5C' with Le '00' too: its TLV whole. */
    script_begin();
    script_hex(SELECT_BERTLV "2207 80CB0080015C00");
    script_send(true, URDOS_OTA_ANSWER_MAX);
    CHECK(answer_len > 9u && answer[5] == 0x23u && answer[7] == 0x5Cu && answer[answer_len - 2u] == 0x90u);
}

/*
 * urdos_retrieve_data_all at the terminal's EF (the function rfm.c calls in a session): a retransmission is the handler's
 * and refused here ('6A 86'); a next block cut by `cap` is '62 F1' and moves the pointer by what it read.
 */
static void test_a158_direct(void)
{
    urdos_command cmd;
    uint8_t buf[400];
    uint8_t tag = 0xA2u;
    size_t n = 0u;

    fresh_with(TEST_IMAGE_BERTLV);
    CHECK_EQ_U(run_hex("00A4040C0CA0000000871002FF49FF0589"), 0x9000u);
    /* PIN 01 enabled and verified, as tests/test_bertlv.c does: READ is under it (TEST_IMAGE_BERTLV). */
    CHECK_EQ_U(run_hex("0028000108" "30303030FFFFFFFF"), 0x9000u);
    CHECK_EQ_U(run_hex("0020000108" "30303030FFFFFFFF"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C026FF1"), 0x9000u);
    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = 0xCBu;
    cmd.p2 = 0x80u;
    cmd.has_p3 = true;
    cmd.p3 = 1u;
    cmd.data = &tag;
    cmd.data_len = 1u;
    CHECK_EQ_U(urdos_retrieve_data_all(&card, &cmd, buf, 300u, &n), 0x62F1u);
    CHECK_EQ_U(n, 300u);
    CHECK(buf[0] == 0xA2u && buf[1] == 0x82u && buf[2] == 0x05u && buf[3] == 0xA0u);
    CHECK_EQ_U(card.sel.tag.done, 300u);
    CHECK_EQ_U(card.sel.tag.total, 1444u);
    /* What the terminal's GET RESPONSE delivers after it (another command's ten octets) does not move the pointer again. */
    {
        static const uint8_t ten[10] = { 0 };

        urdos_pending_set(&card, ten, sizeof(ten), URDOS_SW_OK);
        CHECK_EQ_U(run_hex("00C000000A"), 0x9000u);
        CHECK_EQ_U(card.sel.tag.done, 300u);
    }
    /* A block longer than one response is not sent again, by the handler either ('69 85'). */
    CHECK_EQ_U(run_hex("80CB004000"), 0x6985u);
    cmd.p2 = 0x40u;
    cmd.data = NULL;
    cmd.data_len = 0u;
    cmd.p3 = 0u;
    n = 7u;
    CHECK_EQ_U(urdos_retrieve_data_all(&card, &cmd, buf, sizeof(buf), &n), 0x6A86u);
    CHECK_EQ_U(n, 0u);
    CHECK_EQ_U(card.sel.tag.done, 300u);
    cmd.p2 = 0x00u;
    CHECK_EQ_U(urdos_retrieve_data_all(&card, &cmd, buf, 100u, &n), 0x62F1u);
    CHECK_EQ_U(n, 100u);
    CHECK_EQ_U(card.sel.tag.done, 400u);
    /* A block of one response may be sent again: the handler gives those 100 octets. */
    CHECK_EQ_U(run_hex("80CB004064"), 0x62F1u);
    CHECK_EQ_U(out_len, 102u);
    CHECK(memcmp(out, buf, 100u) == 0);
    /* The rest, 1044 octets, in a buffer of 400: '62 F1' twice, then the 244 left and '90 00', then '6A 86'. */
    CHECK_EQ_U(urdos_retrieve_data_all(&card, &cmd, buf, sizeof(buf), &n), 0x62F1u);
    CHECK_EQ_U(urdos_retrieve_data_all(&card, &cmd, buf, sizeof(buf), &n), 0x62F1u);
    CHECK_EQ_U(urdos_retrieve_data_all(&card, &cmd, buf, sizeof(buf), &n), 0x9000u);
    CHECK_EQ_U(n, 244u);
    CHECK(buf[243] == 0x0Du);
    CHECK_EQ_U(urdos_retrieve_data_all(&card, &cmd, buf, sizeof(buf), &n), 0x6A86u);
    /* The handler's checks first: a P1 other than '00' is '6A 86' before anything is read. */
    cmd.p1 = 0x01u;
    cmd.p2 = 0x80u;
    cmd.data = &tag;
    cmd.data_len = 1u;
    CHECK_EQ_U(urdos_retrieve_data_all(&card, &cmd, buf, sizeof(buf), &n), 0x6A86u);
    CHECK_EQ_U(card.sel.tag.done, 1444u);
}

/* ---- A232 ---- */

static const uint8_t TAR_ISD_COMPACT[3] = { 0x00u, 0x00u, 0x00u };
static const uint8_t TAR_ISD_EXPANDED[3] = { 0xB2u, 0x01u, 0x00u };

/* The MNO-SD's command session of a packet with a CC, ciphered, key version '02' (as core/src/ota.c leaves them). */
static void to_domain(bool expanded)
{
    CHECK(take(expanded ? TAR_ISD_EXPANDED : TAR_ISD_COMPACT));
    card.ota.packet_spi1 = 0x16u;
    card.ota.packet_kic = 0x22u;
    card.ota.packet_kid = 0x22u;
}

/*
 * TS 102 226 v19 clause 8.2.1.0 Table 8.1 (page 23), the rows tests/test_sd_install.c's sessions do not send (its
 * test_in_sessions sends DELETE, SET STATUS, INSTALL in every role, LOAD, GET STATUS and GET DATA as a case 4 command
 * through both formats): PUT KEY of a new key set '03' (tests/vectors/sd_cmd.inc PK_ETSI16_DATA of tests/ota_reference.py,
 * ciphered under the Key-DEK of version '02', TS 102 226 v19 clause 8.2.1.5.1 page 33), GET DATA as a case 2 command
 * ('00 E0', in the class '80' and '00', clause 8.2.1.7.0) and STORE DATA (ES6 UpdateMetadata, SGP.22 v2.7 clause 5.4.1),
 * each in the compact and the expanded format. And GET DATA '2F 00', which carries its tag list '5C 00' (GPCS v2.4
 * clause 11.3.2.2, page 176), a case 4 command of the table.
 */
#define PK_DATA "038811105BD9A2FB28CF9AD609F5763C20A37BAA038C5ACD8812103CF9A8BFF5A77734B8265425BFEE486B080332F82D881110B907DE22D076F6AA337DB90AAD7AC79D0341E17A"
#define PK_RESPONSE "038C5ACD32F82D41E17A"
#define PK_KEY_1 "1114171A1D202326292C2F3235383B3E"

static bool key_one_is(const char *hex)
{
    urdos_sd_keyset set;
    uint8_t want[16];
    bool same;

    CHECK_EQ_U(hex_bytes(hex, want, sizeof(want)), 16u);
    same = urdos_sd_keyset_read(card.fs, 0u, 0x03u, &set) && set.keys[0].len == 16u && memcmp(set.keys[0].data, want, 16u) == 0;
    urdos_wipe(&set, sizeof(set));
    return same;
}

static bool answer_ends_hex(size_t at, const char *hex)
{
    uint8_t want[64];
    size_t n = hex_bytes(hex, want, sizeof(want));

    return answer_len == at + n && memcmp(&answer[at], want, n) == 0;
}

static void test_a232_rows(void)
{
    unsigned f;

    CHECK_EQ_U(urdos_ram_command_of(0xCAu, 0x2Fu, 0x00u), URDOS_RAM_GET_DATA_CASE_4);
    CHECK_EQ_U(urdos_ram_command_of(0xCAu, 0x2Fu, 0x01u), URDOS_RAM_GET_DATA_CASE_2);
    CHECK_EQ_U(urdos_ram_command_of(0xCAu, 0x00u, 0x2Fu), URDOS_RAM_GET_DATA_CASE_2);

    /* PUT KEY: compact (the command, GET RESPONSE: '02 90 00' and the key check values), then expanded. */
    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD);
    to_domain(false);
    script_begin();
    script_hex("80D8008147" PK_DATA "00C0000000");
    script_send(false, URDOS_OTA_ANSWER_MAX);
    if (!answer_ends_hex(3u, PK_RESPONSE)) {
        show();
    }
    CHECK(answer_len == 3u + 10u && answer[0] == 2u && answer[1] == 0x90u && answer[2] == 0x00u && answer_ends_hex(3u, PK_RESPONSE));
    CHECK(key_one_is(PK_KEY_1));
    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_CMD);
    to_domain(true);
    script_begin();
    c_apdu("80D8008147" PK_DATA "00", 0u, 0u);
    script_send(true, URDOS_OTA_ANSWER_MAX);
    if (!answer_ends_hex(5u, "230C" PK_RESPONSE "9000")) {
        show();
    }
    CHECK(answer[0] == 0xABu && answer[2] == 0x80u && answer[4] == 1u && answer_ends_hex(5u, "230C" PK_RESPONSE "9000"));
    CHECK(key_one_is(PK_KEY_1));

    /* GET DATA '00 E0' (the Key Information Template): '80' and '00' classes, compact and expanded. */
    for (f = 0u; f < 4u; f++) {
        bool expanded = (f & 1u) != 0u;
        const char *cla = (f < 2u) ? "80" : "00";
        char hex[40];

        fresh_with(TEST_IMAGE_RFM);
        to_domain(expanded);
        script_begin();
        if (expanded) {
            (void)snprintf(hex, sizeof(hex), "%sCA00E000", cla);
            c_apdu(hex, 0u, 0u);
        } else {
            (void)snprintf(hex, sizeof(hex), "%sCA00E000", cla);
            script_hex(hex);
        }
        script_send(expanded, URDOS_OTA_ANSWER_MAX);
        if (expanded) {
            CHECK(answer_len > 9u && answer[2] == 0x80u && answer[5] == 0x23u && answer[answer_len - 2u] == 0x90u);
            CHECK(answer[7] == ((f < 2u) ? 0xE0u : 0xC0u));
        } else {
            CHECK(answer_len > 5u && answer[0] == 1u && answer[1] == 0x90u && answer[2] == 0x00u);
            CHECK(answer[3] == ((f < 2u) ? 0xE0u : 0xC0u));
        }
    }

    /* STORE DATA: ES6 UpdateMetadata of the service provider name, '90 00', and GetProfilesInfo names it. */
    for (f = 0u; f < 2u; f++) {
        bool expanded = f == 1u;

        fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
        CHECK(card.platform != NULL);
        to_domain(expanded);
        script_begin();
        /* As SGP.23 v1.16 sends it (tests/ota_reference.py OTA_DOMAIN_ES6): INSTALL [for personalization] of the ISD-P AID first. */
        if (expanded) {
            c_apdu("80E6200016000010A0000005591010FFFFFFFF8900000F00000000", 0u, 0u);
            c_apdu("80E290000EBF2A0B91095350204E616D652032", 0u, 0u);
        } else {
            script_hex("80E6200016000010A0000005591010FFFFFFFF8900000F00000000");
            script_hex("80E290000EBF2A0B91095350204E616D652032");
        }
        script_send(expanded, URDOS_OTA_ANSWER_MAX);
        if (expanded) {
            CHECK(answer_len == 9u && answer[4] == 2u && answer[5] == 0x23u && answer[7] == 0x90u && answer[8] == 0x00u);
        } else {
            CHECK(answer_len == 3u && answer[0] == 2u && answer[1] == 0x90u && answer[2] == 0x00u);
        }
        CHECK_EQ_U(run_hex("80AA000005A903830107"), 0x9000u);
        CHECK_EQ_U(run_hex("00A4040010A0000005591010FFFFFFFF8900000100"), 0x6127u);
        CHECK_EQ_U(run_hex("80E2910006BF2D035C0191"), 0x6112u);
        CHECK_EQ_U(run_hex("00C0000012"), 0x9000u);
        CHECK(data_is("BF2D0FA00DE30B" "91095350204E616D652032"));
    }

    /*
     * TS 102 226 v19 clause 8.2.1.3.0 (page 24): in the compact format "the context established by INSTALL [for
     * personalization] ... shall be saved across command sessions until the STORE DATA command containing the last block",
     * and clause 8.2.1.0 (page 23): "this session context shall be deleted upon card reset". INSTALL and the first block
     * (P1 '10') in one packet, the last block (P1 '90', block '01') in the next; then the same with a reset between them.
     */
    for (f = 0u; f < 2u; f++) {
        fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
        to_domain(false);
        script_begin();
        script_hex("80E6200016000010A0000005591010FFFFFFFF8900000F00000000");
        script_hex("80E2100005BF2A0B9109");
        script_send(false, URDOS_OTA_ANSWER_MAX);
        CHECK(answer_len == 3u && answer[0] == 2u && answer[1] == 0x90u && answer[2] == 0x00u);
        CHECK(urdos_sd_personalising(&card));
        if (f == 1u) {
            CHECK(power_cycle());
            CHECK(!urdos_sd_personalising(&card));
        }
        to_domain(false);
        script_begin();
        script_hex("80E29001095350204E616D652032");
        script_send(false, URDOS_OTA_ANSWER_MAX);
        if (f == 0u) {
            CHECK(answer_len == 3u && answer[0] == 1u && answer[1] == 0x90u && answer[2] == 0x00u);
            CHECK(!urdos_sd_personalising(&card));
            CHECK_EQ_U(run_hex("80AA000005A903830107"), 0x9000u);
            CHECK_EQ_U(run_hex("00A4040010A0000005591010FFFFFFFF8900000100"), 0x6127u);
            CHECK_EQ_U(run_hex("80E2910006BF2D035C0191"), 0x6112u);
            CHECK_EQ_U(run_hex("00C0000012"), 0x9000u);
            CHECK(data_is("BF2D0FA00DE30B" "91095350204E616D652032"));
        } else {
            /* No context: a block '01' with none before it in a STORE DATA sequence is refused, '6A 86'. */
            CHECK(answer_len == 3u && answer[0] == 1u && answer[1] == 0x6Au && answer[2] == 0x86u);
        }
    }
}

/* ---- A233: PUSH in secured packets, its PoR after the agent's answer ---- */

static const urdos_toolkit_application *const push_apps[] = { &urdos_bip_agent_application, NULL };

/* TS 102 226 v19 Table 9.1 transcribed a second time: CLA '80', INS 'EC', and no other INS. */
static void test_a233_table(void)
{
    unsigned ins;
    unsigned rows = 0u;
    uint8_t cla = 0u;

    for (ins = 0u; ins < 256u; ins++) {
        uint8_t c = 0u;

        if (urdos_push_command_of((uint8_t)ins, &c)) {
            rows++;
            cla = c;
            CHECK_EQ_U(ins, 0xECu);
        }
    }
    CHECK_EQ_U(rows, 1u);
    CHECK_EQ_U(cla, 0x80u);
    CHECK_EQ_U(URDOS_RFM_MULTIPLEXING_TAR, 0xB20200u);
}

/* The octets of a hex text, spaces aside. */
static size_t push_octets(const char *hex)
{
    size_t digits = 0u;

    for (; *hex != '\0'; hex++) {
        digits += (*hex != ' ') ? 1u : 0u;
    }
    return digits / 2u;
}

static unsigned push_fetch(unsigned sw)
{
    char text[32];

    if ((sw & 0xFF00u) != 0x9100u) {
        return 0u;
    }
    (void)snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
    return run_hex(text);
}

static unsigned push_respond(const char *objects)
{
    char text[900];
    size_t len = push_octets(objects) + 5u + 4u;

    (void)snprintf(text, sizeof(text), "80 14 00 00 %02X 8103%02X%02X%02X 02028281 %s", (unsigned)len, card.proactive.number,
                   card.proactive.type, card.proactive.qualifier, objects);
    return run_hex(text);
}

static unsigned push_envelope(const char *value)
{
    char text[300];
    size_t n = push_octets(value);

    (void)snprintf(text, sizeof(text), "80 C2 00 00 %02X D6 %02X %s", (unsigned)(n + 2u), (unsigned)n, value);
    return run_hex(text);
}

/* The proactive command in the slot is `hex`, its command number aside ('D0' L, '81 03' nn). */
static bool slot_is(const char *hex)
{
    uint8_t want[URDOS_PROACTIVE_MAX];
    size_t n = hex_bytes(hex, want, sizeof(want));
    size_t at = (n > 2u && want[1] == 0x81u) ? 3u : 2u;
    size_t i;

    if (n == card.proactive.len && n > at + 2u) {
        want[at + 2u] = card.proactive.command[at + 2u];
        if (memcmp(want, card.proactive.command, n) == 0) {
            return true;
        }
    }
    printf("  the slot has");
    for (i = 0u; i < card.proactive.len; i++) {
        printf("%02X", card.proactive.command[i]);
    }
    printf(", where the reference has %s\n", hex);
    return false;
}

/* The agent's application through the profile and its event list; the image of the MNO-SD's packets. */
static void push_start(const char *profile)
{
    fresh_with(TEST_IMAGE_RFM);
    urdos_toolkit_applications = push_apps;
    CHECK(push_fetch(run_hex(profile)) == 0x9000u && card.proactive.type == URDOS_CAT_SET_UP_EVENT_LIST);
    CHECK_EQ_U(push_respond("830100"), 0x9000u);
}

/* The RP-ACK of an envelope that answered '61 xx': the vector's; the GET RESPONSE's status. */
static unsigned push_ack(unsigned sw, const char *ack)
{
    char get[16];
    unsigned got;

    CHECK_EQ_U(sw, 0x6100u | (unsigned)(strlen(ack) / 2u));
    (void)snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
    got = run_hex(get);
    CHECK(data_is(ack));
    return got;
}

/* The SYN/ACK of the remote entity for the card's SYN: Figure 40, a null identification (TS 102 226 v19 9.2.2). */
static uint16_t push_syn_ack(uint8_t *pdu, const urdos_cattp_pdu *syn, uint16_t seq)
{
    static const uint8_t area[] = { 0x01, 0x00, 0x04, 0x00, 0x00 };
    uint16_t sum;

    memset(pdu, 0, 23u);
    pdu[0] = (uint8_t)(URDOS_CATTP_SYN | URDOS_CATTP_ACK);
    pdu[3] = 23u;
    pdu[4] = (uint8_t)(syn->destination >> 8);
    pdu[5] = (uint8_t)syn->destination;
    pdu[6] = (uint8_t)(syn->source >> 8);
    pdu[7] = (uint8_t)syn->source;
    pdu[10] = (uint8_t)(seq >> 8);
    pdu[11] = (uint8_t)seq;
    pdu[12] = (uint8_t)(syn->seq >> 8);
    pdu[13] = (uint8_t)syn->seq;
    pdu[15] = 4u;
    memcpy(&pdu[18], area, sizeof(area));
    sum = urdos_cattp_checksum(pdu, 23u);
    pdu[16] = (uint8_t)(sum >> 8);
    pdu[17] = (uint8_t)sum;
    return 23u;
}

/* The PDU of the SEND DATA in the slot. */
static bool push_sent(urdos_cattp_pdu *pdu, uint8_t *copy)
{
    const uint8_t *v;
    uint16_t n;
    uint16_t at = (card.proactive.command[1] == 0x81u) ? 3u : 2u;

    if (card.proactive.type != URDOS_CAT_SEND_DATA
        || !urdos_cat_object(&card.proactive.command[at], (uint16_t)(card.proactive.len - at), URDOS_CAT_TAG_CHANNEL_DATA, &v, &n)) {
        return false;
    }
    memcpy(copy, v, n);
    return urdos_cattp_parse(copy, n, 0u, pdu) == URDOS_CATTP_VALID;
}

/*
 * TS 103 481 v16.6 6.6.2.3 steps 2 to 12 after the packet's '91 xx': OPEN CHANNEL, the SYN, Data available, the SYN/ACK,
 * the ACK; the link OPEN, and with the ACK's TERMINAL RESPONSE the PUSH's answer is there: the status of that response.
 */
static unsigned push_link(unsigned sw)
{
    urdos_cattp_pdu syn;
    urdos_cattp_pdu ack;
    uint8_t pdu[300];
    uint8_t reply[32];
    char objects[200];
    uint16_t n;
    size_t at;
    uint16_t i;

    CHECK(push_fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    sw = push_respond("830100 38028100 3507020000030000 02 39020578");
    CHECK(push_fetch(sw) == 0x9000u && push_sent(&syn, pdu));
    CHECK_EQ_U(push_respond("830100 B701FF"), 0x9000u);
    sw = push_envelope("190109 02028281 38028100 370117");
    CHECK(push_fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_RECEIVE_DATA);
    n = push_syn_ack(reply, &syn, 0x4000u);
    at = (size_t)snprintf(objects, sizeof(objects), "830100 B6%02X", n);
    for (i = 0u; i < n && at + 3u < sizeof(objects); i++) {
        at += (size_t)snprintf(&objects[at], sizeof(objects) - at, "%02X", reply[i]);
    }
    (void)snprintf(&objects[at], sizeof(objects) - at, " B70100");
    sw = push_respond(objects);
    CHECK(push_fetch(sw) == 0x9000u && push_sent(&ack, pdu) && ack.flags == URDOS_CATTP_ACK);
    return push_respond("830100 B701FF");
}

/* The SEND SHORT MESSAGE the status announced is `sms`; answered, the session ends '90 00'. */
static void push_sms(unsigned sw, const char *sms)
{
    CHECK(push_fetch(sw) == 0x9000u && card.proactive.type == 0x13u && slot_is(sms));
    CHECK_EQ_U(push_respond("830100"), 0x9000u);
    CHECK(!card.ota.push_ours && !card.ota.push_por && !card.bip.push.pending && !card.bip.push.answered);
}

static void test_a233_push(void)
{
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    char profile[sizeof(TEST_MAXIMAL_PROFILE)];
    unsigned sw;

    test_a233_table();
    /* 6.6.2.3, the PoR by SMS-SUBMIT: nothing in the RP-ACK, the SEND SHORT MESSAGE once the link is OPEN. */
    push_start(TEST_MAXIMAL_PROFILE);
    sw = run_hex(OTA_PUSH_6623_SUBMIT_ENVELOPE);
    CHECK(card.ota.push_ours && card.ota.push_por && out_len == 2u);
    push_sms(push_link(sw), OTA_PUSH_6623_SUBMIT_SMS);
    /*
     * Row A189: the SPI step 1 prints, '02 21', is a cryptographic checksum with no counter. The test
     * specification names no algorithm; this ISD's key set (KIc and KID '22', version 2) is AES, and TS 102 225 v19
     * clause 5.1.3.1: "AES shall be used together with counter settings (b5 and b4 of the first octet of SPI) 10 or 11".
     * The packet is discarded unanswered and no PUSH is taken. Under a triple DES key set the clause allows '02 21' and
     * the card refuses it all the same (UD-11). The case runs at '16 39' (above) and '16 19' (below), the SPI2's PoR by
     * SMS-SUBMIT as step 11 has it.
     */
    push_start(TEST_MAXIMAL_PROFILE);
    CHECK_EQ_U(run_hex(OTA_PUSH_6623_SPEC_ENVELOPE), 0x9000u);
    CHECK(out_len == 2u && !card.ota.push_ours && !card.ota.push_por && !card.bip.push.pending);
    /* The PoR asked for in the RP-ACK: '0B' there, the same answer by SMS-SUBMIT after. */
    push_start(TEST_MAXIMAL_PROFILE);
    push_sms(push_link(push_ack(run_hex(OTA_PUSH_6623_REPORT_ENVELOPE), OTA_PUSH_6623_REPORT_ACK)), OTA_PUSH_6623_REPORT_SMS);
    /* The expanded format at 'B2 01 00': the last R-APDU is the PUSH's. */
    push_start(TEST_MAXIMAL_PROFILE);
    push_sms(push_link(run_hex(OTA_PUSH_EXPANDED_ENVELOPE)), OTA_PUSH_EXPANDED_SMS);
    /* OPEN CHANNEL refused ('3A 01'): '6F 00' and the Result TLV (clause 9.2.1), compact and expanded. */
    push_start(TEST_MAXIMAL_PROFILE);
    CHECK(push_fetch(run_hex(OTA_PUSH_FAILED_ENVELOPE)) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    push_sms(push_respond("83023A01 3507020000030000 02 39020578"), OTA_PUSH_FAILED_SMS);
    push_start(TEST_MAXIMAL_PROFILE);
    CHECK(push_fetch(run_hex(OTA_PUSH_EXPANDED_FAILED_ENVELOPE)) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    push_sms(push_respond("83023A01 3507020000030000 02 39020578"), OTA_PUSH_EXPANDED_FAILED_SMS);
    /* No PoR asked: the answer is taken all the same, no SMS; the next PUSH (counter 2) finds the agent free. */
    push_start(TEST_MAXIMAL_PROFILE);
    CHECK(push_fetch(run_hex(OTA_PUSH_NO_POR_ENVELOPE)) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    CHECK(card.ota.push_ours && !card.ota.push_por);
    CHECK_EQ_U(push_respond("83023A01 3507020000030000 02 39020578"), 0x9000u);
    CHECK(!card.ota.push_ours && !card.bip.push.answered);
    CHECK(push_fetch(run_hex(OTA_PUSH_AFTER_ENVELOPE)) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    push_sms(push_respond("83023A01 3507020000030000 02 39020578"), OTA_PUSH_AFTER_SMS);
    /* The Multiplexing Application at 'B2 02 00': a terminal with no OPEN CHANNEL, the answer final at once; '6D 00' else. */
    test_profile_with(profile, sizeof(profile), 12u, 0x01u, 0u);
    push_start(profile);
    CHECK_EQ_U(push_ack(run_hex(OTA_PUSH_MUX_NO_BIP_ENVELOPE), OTA_PUSH_MUX_NO_BIP_ACK), 0x9000u);
    CHECK(!card.ota.push_ours && !card.bip.push.answered);
    push_start(TEST_MAXIMAL_PROFILE);
    CHECK_EQ_U(push_ack(run_hex(OTA_PUSH_MUX_OTHER_ENVELOPE), OTA_PUSH_MUX_OTHER_ACK), 0x9000u);
    /* Clause 9.2.3 at 'B2 02 00': a TCP connection, the PoR made under the Multiplexing Application's keys once it is open. */
    push_start(TEST_MAXIMAL_PROFILE);
    sw = run_hex(OTA_PUSH_MUX_TCP_ENVELOPE);
    CHECK(card.ota.push_por && out_len == 2u);
    CHECK(push_fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    push_sms(push_respond("830100 38028100 3507020000030000 02 39020578"), OTA_PUSH_MUX_TCP_SMS);
    /* More additional response data than a waiting PoR keeps: the PoR goes as it stands, the PUSH's answer taken later. */
    push_start(TEST_MAXIMAL_PROFILE);
    sw = run_hex(OTA_PUSH_LONG_ENVELOPE);
    CHECK((sw & 0xFF00u) == 0x9100u && card.proactive.type == 0x13u);
    CHECK(card.ota.push_ours && !card.ota.push_por && card.ota.submit_owed && card.ota.submit_len > 3u + 128u);
    /* A reset forgets a PoR that waits (urdos_ota_clear). */
    push_start(TEST_MAXIMAL_PROFILE);
    CHECK(push_fetch(run_hex(OTA_PUSH_FAILED_ENVELOPE)) == 0x9000u && card.ota.push_por);
    CHECK(power_cycle());
    CHECK(!card.ota.push_por && !card.ota.push_ours);
    CHECK(!card.bip.push.pending && !card.bip.push.answered);
    /* The ISD-R's session (its record and SCP80 key set '01', as tests/test_isdr_keys.c makes them) takes no PUSH: '6D 00'. */
    {
        static const uint8_t isdr_tar[3] = { 0x00u, 0x00u, 0x01u };
        uint8_t index = 0u;
        uint8_t id;

        fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SECOND_PROFILE);
        CHECK(card.platform != NULL);
        if (card.platform != NULL) {
            urdos_sd_key key;
            urdos_rfm_receiver r;

            test_work_begins();
            if (&card.platform->tx != urdos_card_tx(&card)) {
                CHECK(urdos_tx_begin(&card.platform->tx));
            }
            CHECK_EQ_U(urdos_sd_isdr_make(&card.platform->fs, &index), URDOS_FS_OK);
            memset(&key, 0, sizeof(key));
            key.type = URDOS_SD_AES_TYPE;
            key.len = 16u;
            key.mac_len = 8u;
            for (id = 1u; id <= 2u; id++) {
                memset(key.data, (int)(0x40u + id), 16u);
                CHECK_EQ_U(urdos_sd_key_put(&card.platform->fs, index, 0x01u, id, &key, NULL), URDOS_FS_OK);
            }
            if (&card.platform->tx != urdos_card_tx(&card)) {
                CHECK(urdos_tx_commit(&card.platform->tx));
            }
            test_work_ends();
            memset(&r, 0, sizeof(r));
            CHECK(urdos_sd_isdr_receiver_find(&card, isdr_tar, &r));
            card.ota.packet_spi1 = 0x16u;
            card.ota.packet_kic = 0x12u;
            card.ota.packet_kid = 0x12u;
            script_begin();
            script_hex("80EC0101053C03010202");
            answer_len = 0u;
            test_work_begins();
            r.base.process(&r.base, &card, &script[8], (uint16_t)(script_len - 8u), answer, sizeof(answer), &answer_len);
            test_work_ends();
            CHECK(answer_len == 3u && answer[0] == 1u && answer[1] == 0x6Du && answer[2] == 0x00u);
        }
    }
    /* Table 9.1's class: PUSH in the class '00' is refused, '6E 00', and the agent is not asked. */
    push_start(TEST_MAXIMAL_PROFILE);
    to_domain(false);
    script_begin();
    script_hex("00EC010100");
    script_send(false, URDOS_OTA_ANSWER_MAX);
    CHECK(answer_len == 3u && answer[0] == 1u && answer[1] == 0x6Eu && answer[2] == 0x00u && !card.bip.push.pending);
    urdos_toolkit_applications = saved;
}

/*
 * A233: a build whose toolkit applications do not list the BIP agent takes no PUSH
 * (core/src/rfm.c push_taken): '6D 00' in the MNO-SD's session, compact and expanded, and at the
 * Multiplexing Application's 'B2 02 00'; the agent is not asked, and the script ends there, the
 * command after it not run. The same script with the agent listed: PUSH taken, the agent asked.
 */
static void test_a233_unlisted(void)
{
    static const uint8_t TAR_MUX[3] = { 0xB2u, 0x02u, 0x00u };
    static const urdos_toolkit_application *const none[] = { NULL };
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    unsigned listed;

    for (listed = 0u; listed < 2u; listed++) {
        /* The MNO-SD's session, compact: PUSH, then GET STATUS, which runs only when PUSH did not end the script. */
        fresh_with(TEST_IMAGE_RFM);
        urdos_toolkit_applications = (listed != 0u) ? push_apps : none;
        to_domain(false);
        script_begin();
        script_hex("80EC0101053C03010202 80F28000024F00");
        script_send(false, URDOS_OTA_ANSWER_MAX);
        if (listed == 0u) {
            CHECK(answer_len == 3u && answer[0] == 1u && answer[1] == 0x6Du && answer[2] == 0x00u);
            CHECK(!card.bip.push.pending && !card.bip.push.answered);
        } else {
            /* The agent asked: no TERMINAL PROFILE offers OPEN CHANNEL in this card session, its final answer at once. */
            CHECK(answer_len == 6u && answer[0] == 1u && answer[1] == 0x6Fu && answer[2] == 0x00u && answer[3] == 0x03u && answer[4] == 0x01u &&
                  answer[5] == 0x30u);
        }
    }
    urdos_toolkit_applications = none;
    /* Expanded ('AA', C-APDU TLVs): one R-APDU, '6D 00', the count 1. */
    fresh_with(TEST_IMAGE_RFM);
    to_domain(true);
    script_begin();
    script_hex("220A 80EC0101053C03010202 2207 80F28000024F00");
    script_send(true, URDOS_OTA_ANSWER_MAX);
    CHECK(answer_len >= 9u && answer[2] == 0x80u && answer[4] == 1u && answer[answer_len - 2u] == 0x6Du && answer[answer_len - 1u] == 0x00u);
    CHECK(!card.bip.push.pending && !card.bip.push.answered);
    /* The Multiplexing Application, whose command PUSH alone is: '6D 00' too, a P3 past the script's end not taken as Lc. */
    fresh_with(TEST_IMAGE_RFM);
    CHECK(take(TAR_MUX));
    card.ota.packet_spi1 = 0x16u;
    card.ota.packet_kic = 0x22u;
    card.ota.packet_kid = 0x22u;
    script_begin();
    script_hex("80EC0101053C03010202 80EC010120");
    script_send(false, URDOS_OTA_ANSWER_MAX);
    CHECK(answer_len == 3u && answer[0] == 1u && answer[1] == 0x6Du && answer[2] == 0x00u);
    script_begin();
    script_hex("80EC010120 3C03");
    script_send(false, URDOS_OTA_ANSWER_MAX);
    CHECK(answer_len == 3u && answer[0] == 1u && answer[1] == 0x6Du && answer[2] == 0x00u);
    CHECK(!card.bip.push.pending && !card.bip.push.answered);
    /* The same with the agent listed: P3 '20' is Lc, past the script's end, '67 00' (the contrast the gate of P3 makes). */
    urdos_toolkit_applications = push_apps;
    script_begin();
    script_hex("80EC010120 3C03");
    script_send(false, URDOS_OTA_ANSWER_MAX);
    CHECK(answer_len == 3u && answer[0] == 1u && answer[1] == 0x67u && answer[2] == 0x00u);
    urdos_toolkit_applications = saved;
    printf("A233: no PUSH in a build without the BIP agent: '6D 00' in the MNO-SD's session (both formats) and at 'B2 02 00'\n");
}

/*
 * The default build's list (ports/host/main.c host_applications: the IPAe, SCP81 and the BIP agent). A terminal
 * that declares an IPAd (SGP.32 v1.3 clause 3.8.2 Table 6) leaves the IPAe inactive, as a modem with its own IPA
 * does; the PUSH is carried out (OPEN CHANNEL, the link, the PoR), and an OPEN CHANNEL the terminal refuses with no
 * channel free ('3A 01', TS 102 223 v18.3 clause 8.12.11: the others hold them) ends it with its PoR all the same.
 */
static const urdos_toolkit_application *const default_push_apps[] = { &urdos_ipae_application, &urdos_scp81_application,
                                                                       &urdos_bip_agent_application, NULL };

static void push_start_default(void)
{
    fresh_with(TEST_IMAGE_RFM);
    urdos_toolkit_applications = default_push_apps;
    CHECK_EQ_U(run_hex("80AA000005A903840101"), 0x9000u);
    CHECK(push_fetch(run_hex(TEST_MAXIMAL_PROFILE)) == 0x9000u && card.proactive.type == URDOS_CAT_SET_UP_EVENT_LIST);
    CHECK_EQ_U(push_respond("830100"), 0x9000u);
}

static void test_a233_default_build(void)
{
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    unsigned sw;

    push_start_default();
    sw = run_hex(OTA_PUSH_6623_SUBMIT_ENVELOPE);
    CHECK(card.ota.push_ours && card.ota.push_por && out_len == 2u);
    push_sms(push_link(sw), OTA_PUSH_6623_SUBMIT_SMS);
    push_start_default();
    CHECK(push_fetch(run_hex(OTA_PUSH_FAILED_ENVELOPE)) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    push_sms(push_respond("83023A01 3507020000030000 02 39020578"), OTA_PUSH_FAILED_SMS);
    urdos_toolkit_applications = saved;
    printf("A233: the PUSH carried out in the default build's list, its OPEN CHANNEL refused for want of a channel\n");
}

void test_ota_gaps(void)
{
    test_a127_again();
    test_a158_retrieve();
    test_a158_direct();
    test_a232_rows();
    test_a233_push();
    test_a233_unlisted();
    test_a233_default_build();
}
