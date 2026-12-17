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
 * UrdOS tests: AUTHENTICATE with Milenage and the sequence numbers of the profile. 3GPP TS 33.102
 * v19.1 clause 6.3.3 and Annex C.2, TS 31.102 v19.5 clause 7.1, TCA v3.4.1 clause 8.4.2. The image
 * holds K and OPc of test set 1 of TS 35.208 v19 clause 4.3; tokens are made here with the
 * functions that tests/test_milenage.c holds to the documents' test sets.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/aka.h"
#include "urdos/milenage.h"
#include "urdos/sqn.h"

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"
/* RAND of test set 1, and what the set gives for it: f2, f3, f4, f5*. */
#define RAND_1 "23553cbe9637a89d218ae64dae47bf35"
#define RES_1 "a54211d5e3ba50bf"
#define CK_1 "b40ba9a3c58b2a05bbf0d987b21bf8cb"
#define IK_1 "f769bcd751044604127672711c6d3441"
#define AK_RESYNC_1 "451e8beca43b"

static uint8_t key[16];
static uint8_t opc[16];

/* AUTN for a number SEQ || IND and an AMF: (SQN xor AK) || AMF || MAC-A; with `plain` the anonymity key is left out. */
static void token(const uint8_t rand[16], uint64_t seq, unsigned ind, unsigned amf, bool plain, uint8_t autn[16])
{
    uint8_t sqn[6];
    uint8_t ak[6];
    uint8_t amf_bytes[2] = { (uint8_t)(amf >> 8), (uint8_t)amf };
    unsigned i;

    urdos_seq_write(sqn, (seq << URDOS_SQN_IND_BITS) | ind);
    CHECK(urdos_milenage_f2345(key, opc, &urdos_milenage_default, rand, NULL, NULL, NULL, ak, NULL));
    for (i = 0; i < 6u; i++) {
        autn[i] = plain ? sqn[i] : (uint8_t)(sqn[i] ^ ak[i]);
    }
    memcpy(&autn[6], amf_bytes, 2);
    CHECK(urdos_milenage_f1(key, opc, &urdos_milenage_default, rand, sqn, amf_bytes, &autn[8], NULL));
}

/* AUTHENTICATE in the 3G context with RAND of set 1; the status word, the answer left in `out`. */
static unsigned authenticate(const uint8_t autn[16])
{
    uint8_t apdu[5 + 34] = { 0x00, 0x88, 0x00, 0x81, 0x22, 0x10 };
    unsigned sw;

    CHECK_EQ_U(hex_bytes(RAND_1, &apdu[6], 16), 16);
    apdu[22] = 0x10;
    memcpy(&apdu[23], autn, 16);
    sw = run(apdu, sizeof(apdu));
    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

static unsigned offer(uint64_t seq, unsigned ind)
{
    uint8_t rand[16];
    uint8_t autn[16];

    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    token(rand, seq, ind, 0x8000u, false, autn);
    return authenticate(autn);
}

/* The answer in `out` is the re-synchronisation with this highest number: 'DC' 0E, SQN_MS xor f5*, MAC-S over an AMF of zeros. */
static bool resync_names(uint64_t seq, unsigned ind, bool plain)
{
    static const uint8_t amf_zero[2] = { 0u, 0u };
    uint8_t rand[16];
    uint8_t sqn[6];
    uint8_t ak[6];
    uint8_t expected[14];
    unsigned i;

    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    CHECK_EQ_U(hex_bytes(AK_RESYNC_1, ak, 6), 6);
    urdos_seq_write(sqn, (seq << URDOS_SQN_IND_BITS) | ind);
    for (i = 0; i < 6u; i++) {
        expected[i] = plain ? sqn[i] : (uint8_t)(sqn[i] ^ ak[i]);
    }
    CHECK(urdos_milenage_f1(key, opc, &urdos_milenage_default, rand, sqn, amf_zero, NULL, &expected[6]));
    return out_len == 18u && out[0] == 0xDC && out[1] == 0x0E && memcmp(&out[2], expected, 14) == 0;
}

static void start(test_backing backing)
{
    fresh_on(backing, TEST_IMAGE_MILENAGE);
    CHECK_EQ_U(hex_bytes(TEST_MILENAGE_K, key, 16), 16);
    CHECK_EQ_U(hex_bytes(TEST_MILENAGE_OPC, opc, 16), 16);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
}

/* ---- a challenge is accepted once, and the card says what it accepted last ---- */
static void test_accept_and_resync(test_backing backing)
{
    uint8_t rand[16];
    uint8_t autn[16];

    start(backing);
    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    /* Fresh: 'DB', RES of 8 bytes, CK, IK, and Kc because service 27 is there. The values are those of the test set. */
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    CHECK_EQ_U(out_len, 1u + 9u + 17u + 17u + 9u + 2u);
    CHECK(memcmp(out, "\xDB\x08", 2) == 0);
    {
        uint8_t expected[40];

        CHECK_EQ_U(hex_bytes(RES_1, expected, 8), 8);
        CHECK(memcmp(&out[2], expected, 8) == 0);
        CHECK_EQ_U(out[10], 0x10);
        CHECK_EQ_U(hex_bytes(CK_1, expected, 16), 16);
        CHECK(memcmp(&out[11], expected, 16) == 0);
        CHECK_EQ_U(out[27], 0x10);
        CHECK_EQ_U(hex_bytes(IK_1, expected, 16), 16);
        CHECK(memcmp(&out[28], expected, 16) == 0);
        CHECK_EQ_U(out[44], 0x08);
    }
    /* The same token again: not fresh. AUTS names SEQ 1 under index 0, concealed with f5*. */
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    CHECK(resync_names(1u, 0u, false));
    /* Another index has its own entry; a lower SEQ under the first index is refused with the highest of all. */
    CHECK_EQ_U(offer(9u, 5u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    CHECK(resync_names(9u, 5u, false));
    CHECK_EQ_U(offer(2u, 0u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    /* A jump beyond delta (2^28 in this image) is refused, whatever the index; delta itself is taken. */
    CHECK_EQ_U(offer(9u + URDOS_SQN_DELTA_DEFAULT + 1u, 7u), 0x9000);
    CHECK(resync_names(9u, 5u, false));
    CHECK_EQ_U(offer(9u + URDOS_SQN_DELTA_DEFAULT, 7u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    /* What was accepted is on the storage: after the power was off the same tokens are old. */
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(offer(2u, 0u), 0x9000);
    CHECK(resync_names(9u + URDOS_SQN_DELTA_DEFAULT, 7u, false));
    CHECK_EQ_U(offer(9u + URDOS_SQN_DELTA_DEFAULT, 7u), 0x9000);
    CHECK_EQ_U(out[0], 0xDC);
    CHECK_EQ_U(offer(9u + URDOS_SQN_DELTA_DEFAULT + 1u, 7u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);

    /* A token whose MAC is not the one of its number: '98 62', and nothing is accepted by it. */
    token(rand, 500u, 3u, 0x8000u, false, autn);
    autn[15] ^= 0x01u;
    CHECK_EQ_U(authenticate(autn), 0x9862);
    autn[15] ^= 0x01u;
    autn[6] ^= 0x80u;                              /* another AMF than the MAC was made over */
    CHECK_EQ_U(authenticate(autn), 0x9862);
    autn[6] ^= 0x80u;
    autn[0] ^= 0x01u;                              /* another number */
    CHECK_EQ_U(authenticate(autn), 0x9862);
    autn[0] ^= 0x01u;
    CHECK_EQ_U(authenticate(autn), 0x9000);        /* untouched, it is fresh still */
    CHECK_EQ_U(out[0], 0xDB);

    /* The GSM context has no token and no sequence number: SRES and Kc from RES, CK and IK (clause 7.1.1.2 of TS 31.102). */
    {
        uint8_t res[8], ck[16], ik[16], sres[4], kc[8];

        CHECK(urdos_milenage_f2345(key, opc, &urdos_milenage_default, rand, res, ck, ik, NULL, NULL));
        urdos_aka_c2(res, 8u, sres);
        urdos_aka_c3(ck, ik, kc);
        CHECK_EQ_U(run_hex("00 88 00 80 11 10 " RAND_1), 0x610E);
        CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0E), 0x9000);
        CHECK(out_len == 16u && out[0] == 0x04 && memcmp(&out[1], sres, 4) == 0 && out[5] == 0x08 && memcmp(&out[6], kc, 8) == 0);
    }
    /* The other application still runs its own algorithm with its own key. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
    CHECK_EQ_U(run_hex("00 88 00 81 22 10 0123456789ABCDEFFEDCBA9876543210 10 C42D0E6B42578000A182E7C4270FEB48") & 0xFF00u, 0x6100);
}

/* ---- the options of the profile reach the command ---- */
static void test_options(void)
{
    urdos_object parameters;
    urdos_object numbers;
    uint8_t rand[16];
    uint8_t autn[16];
    uint8_t byte;
    uint8_t entry[6];

    start(TEST_ON_BUFFER);
    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    parameters = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.usim);
    numbers = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_SQN, tree.usim);
    CHECK(parameters != URDOS_OBJECT_NONE && numbers != URDOS_OBJECT_NONE);
    /*
     * sqnOptions is byte 117 of the parameters. With the anonymity key not used the number of AUTN travels in clear
     * (f5 = 0, TS 33.102 v19.1 clause 6.3.2); AUTS is still SQN_MS xor f5*K(RAND), as the AuC opens it (clause 6.3.5).
     */
    byte = URDOS_SQN_OPTIONS_DEFAULT | URDOS_SQN_AK_NOT_USED;
    CHECK(urdos_fs_object_write(&ref_fs, parameters, 117u, &byte, 1u));
    token(rand, 3u, 1u, 0x8000u, true, autn);
    CHECK_EQ_U(authenticate(autn), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    CHECK_EQ_U(authenticate(autn), 0x9000);
    CHECK(resync_names(3u, 1u, false));
    CHECK(!resync_names(3u, 1u, true));
    token(rand, 4u, 1u, 0x8000u, false, autn);     /* concealed, it is another number with a wrong MAC */
    CHECK_EQ_U(authenticate(autn), 0x9862);
    /* Delta switched off: any jump. The age limit switched off: any age that is above its own entry. */
    byte = URDOS_SQN_OPTIONS_DEFAULT | URDOS_SQN_DELTA_NOT_USED | URDOS_SQN_AGE_LIMIT_NOT_USED;
    CHECK(urdos_fs_object_write(&ref_fs, parameters, 117u, &byte, 1u));
    CHECK_EQ_U(offer(URDOS_SEQ_MAX - 1u, 2u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    CHECK_EQ_U(offer(5u, 9u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    /* With the age limit on (the default, 2^28) the same kind of number is too old. */
    byte = URDOS_SQN_OPTIONS_DEFAULT;
    CHECK(urdos_fs_object_write(&ref_fs, parameters, 117u, &byte, 1u));
    CHECK_EQ_U(offer(6u, 10u), 0x9000);
    CHECK(resync_names(URDOS_SEQ_MAX - 1u, 2u, false));
    /* An entry at the maximum takes nothing (wrap around not allowed), and takes anything once the profile allows it. */
    CHECK_EQ_U(offer(URDOS_SEQ_MAX, 2u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    CHECK_EQ_U(offer(URDOS_SEQ_MAX, 2u), 0x9000);
    CHECK_EQ_U(out[0], 0xDC);
    byte = 0x00u;
    CHECK(urdos_fs_object_write(&ref_fs, parameters, 117u, &byte, 1u));
    CHECK_EQ_U(offer(1u, 2u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    CHECK(urdos_fs_object_read(&ref_fs, numbers, entry, 6u) && urdos_seq_read(entry) == 0u);   /* entry 0 was never used */
    /* An object is written within its size and not beyond: the last entry ends at byte 192. */
    CHECK(urdos_fs_object_write(&ref_fs, numbers, 186u, entry, 6u));
    CHECK(!urdos_fs_object_write(&ref_fs, numbers, 187u, entry, 6u));
    CHECK(!urdos_fs_object_write(&ref_fs, numbers, 193u, entry, 0u));
    CHECK(!urdos_fs_object_write(&ref_fs, URDOS_OBJECT_NONE, 0u, entry, 1u));

    /* Parameters the card cannot run, or no array beside them: '6F 00', nothing a terminal can put right. */
    byte = 0x80u;
    CHECK(urdos_fs_object_write(&ref_fs, parameters, 117u, &byte, 1u));    /* an RFU bit of sqnOptions */
    CHECK_EQ_U(offer(2u, 2u), 0x6F00);
    CHECK_EQ_U(run_hex("00 88 00 80 11 10 " RAND_1), 0x6F00);              /* the GSM context too, though it uses no number */
    byte = URDOS_SQN_OPTIONS_DEFAULT;
    CHECK(urdos_fs_object_write(&ref_fs, parameters, 117u, &byte, 1u));
    byte = 200u;
    CHECK(urdos_fs_object_write(&ref_fs, parameters, 32u, &byte, 1u));     /* r1 of 200 bits */
    CHECK_EQ_U(offer(2u, 2u), 0x6F00);
    CHECK_EQ_U(run_hex("00 88 00 80 11 10 " RAND_1), 0x6F00);

    /* A storage that refuses the entry: no RES, and the token is fresh still when the storage works again. */
    start(TEST_ON_BUFFER);
    test_store.refuse_writes = true;
    CHECK_EQ_U(offer(1u, 0u), 0x6581);
    CHECK_EQ_U(out_len, 2);
    test_store.refuse_writes = false;
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
}

/* ---- authCounterMax: a profile can limit the number of AUTHENTICATE commands of all its applications ---- */
static void test_counter(void)
{
    static const uint8_t limit_of_four[6] = { 0x00, 0x00, 0x04, 0x00, 0x00, 0x00 };
    urdos_object_info info = { URDOS_OBJECT_AUTH_COUNT, 0u, 0u, 0u, sizeof(limit_of_four) };
    uint8_t rand[16];
    uint8_t autn[16];
    uint8_t raw[6];

    start(TEST_ON_BUFFER);
    CHECK_EQ_U(hex_bytes(RAND_1, rand, 16), 16);
    info.owner = tree.mf;
    CHECK_EQ_U(urdos_fs_object_create(&ref_fs, &info, limit_of_four), URDOS_FS_OK);
    /* Counted whatever the outcome: accepted, old, a wrong MAC, and the other application's. */
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    token(rand, 2u, 0u, 0x8000u, false, autn);
    autn[15] ^= 0x01u;
    CHECK_EQ_U(authenticate(autn), 0x9862);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
    CHECK_EQ_U(run_hex("00 88 00 81 22 10 0123456789ABCDEFFEDCBA9876543210 10 C42D0E6B42578000A182E7C4270FEB48") & 0xFF00u, 0x6100);
    CHECK(urdos_fs_object_read(&ref_fs, urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AUTH_COUNT, tree.mf), raw, 6u));
    CHECK(memcmp(raw, "\x00\x00\x04\x00\x00\x04", 6) == 0);
    /* The limit reached: '6F 00' from every application, also after a reset, and the count stays. */
    CHECK_EQ_U(run_hex("00 88 00 81 22 10 0123456789ABCDEFFEDCBA9876543210 10 C42D0E6B42578000A182E7C4270FEB48"), 0x6F00);
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(offer(3u, 0u), 0x6F00);
    CHECK_EQ_U(run_hex("00 88 00 80 11 10 " RAND_1), 0x6F00);
    CHECK(urdos_fs_object_read(&ref_fs, urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AUTH_COUNT, tree.mf), raw, 6u));
    CHECK(memcmp(raw, "\x00\x00\x04\x00\x00\x04", 6) == 0);
    /* A command that never reaches the algorithm is not counted: wrong parameters, a wrong length. */
    start(TEST_ON_BUFFER);
    info.owner = tree.mf;
    CHECK_EQ_U(urdos_fs_object_create(&ref_fs, &info, limit_of_four), URDOS_FS_OK);
    CHECK_EQ_U(run_hex("00 88 01 81 22 10 " RAND_1 " 10 " RAND_1), 0x6A86);
    CHECK_EQ_U(run_hex("00 88 00 81 21 10 " RAND_1 " 0F 000000000000000000000000000000"), 0x6700);
    CHECK(urdos_fs_object_read(&ref_fs, urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AUTH_COUNT, tree.mf), raw, 6u));
    CHECK(memcmp(raw, "\x00\x00\x04\x00\x00\x00", 6) == 0);
    /* A counter belongs to the profile, not to an application: only the MF can own one, and only one. */
    info.owner = tree.usim;
    CHECK_EQ_U(urdos_fs_object_create(&ref_fs, &info, limit_of_four), URDOS_FS_ERR_PARENT);
    info.owner = tree.mf;
    CHECK_EQ_U(urdos_fs_object_create(&ref_fs, &info, limit_of_four), URDOS_FS_ERR_DUPLICATE_FID);
}

/*
 * ---- no RES leaves the card before its sequence number is on the flash ----
 * An accepted challenge with the power cut at every flash operation of its transaction. A
 * challenge that was cut is never answered with RES; afterwards its token is fresh still or used
 * up, and the card runs. (That an answered challenge is on the storage is the replay after a
 * power cycle in test_accept_and_resync.)
 */
static void test_power_cut(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long total;
    unsigned long cut;
    unsigned kept = 0;
    unsigned lost = 0;

    start(backing);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    card_flash.ops = 0;
    CHECK_EQ_U(offer(1u, 0u), 0x9000);
    CHECK_EQ_U(out[0], 0xDB);
    total = card_flash.ops;
    CHECK(total >= 2u);
    for (cut = 1; cut <= total; cut++) {
        unsigned first;
        unsigned again;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle() || run_hex("00 A4 04 0C 0C " USIM) != 0x9000) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        first = offer(1u, 0u);
        if (first == 0x9000 && out_len > 2u && out[0] == 0xDB) {
            CHECK(false);
            printf("  AUTHENTICATE cut at operation %lu: RES left the card although its transaction was cut\n", cut);
        }
        card_flash.cut_at = 0u;
        if (!power_cycle() || run_hex("00 A4 04 0C 0C " USIM) != 0x9000) {
            CHECK(false);
            return;
        }
        again = offer(1u, 0u);
        CHECK_EQ_U(again, 0x9000);
        CHECK(out[0] == 0xDC || out[0] == 0xDB);
        kept += out[0] == 0xDC;
        lost += out[0] == 0xDB;
        CHECK(!card_flash.violation);
    }
    /* Both happen: a cut before the commit leaves the number unused, one after it does not. */
    CHECK(lost > 0u);
    CHECK_EQ_U(kept + lost, total);
}

void test_aka_milenage(void)
{
    test_accept_and_resync(TEST_ON_BUFFER);
    test_accept_and_resync(TEST_ON_STORE_PAGE);
    test_accept_and_resync(TEST_ON_STORE_SECTOR);
    /* And on a slice of each store, the transaction its owner's. */
    test_accept_and_resync(TEST_ON_SLICE_PAGE);
    test_accept_and_resync(TEST_ON_SLICE_SECTOR);
    test_options();
    test_counter();
    test_power_cut(TEST_ON_STORE_PAGE);
    test_power_cut(TEST_ON_STORE_SECTOR);
    /* And on a slice of each store, the transaction its owner's. */
    test_power_cut(TEST_ON_SLICE_PAGE);
    test_power_cut(TEST_ON_SLICE_SECTOR);
}
