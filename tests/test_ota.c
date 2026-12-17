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
 * UrdOS tests: the secured packets of SMS-PP data download (core/src/ota.c).
 *
 * The cases are those of the second implementation, tests/ota_reference.py, which writes what the card has to answer
 * to each (tests/data/ota_vectors.inc); its first case is the packet YggdraSIM's OTA shell made. What only a run of
 * commands shows follows: a Proof of Receipt that waits for the slot, a counter that cannot be written, a command whose
 * storage does not hold, a card session that ends.
 */
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "urdos/cat.h"
#include "urdos/mask.h"
#include "urdos/ota.h"
#include "urdos/ota_counter.h"
#include "urdos/sd.h"
#include "urdos/toolkit.h"
#include "support.h"

#include "data/ota_vectors.inc"
#include "ota_rows.inc"

/* The terminal's TERMINAL RESPONSE to SEND SHORT MESSAGE number n: performed. */
#define SMS_DONE "80 14 00 00 0C 81 03 %02X 13 00 82 02 82 81 83 01 00"

/* The test receiver, as tests/ota_reference.py has it: its TAR, three key sets, a counter for each key version. */
static uint8_t counters[16][URDOS_OTA_COUNTER];
static bool counter_unwritten;
static uint8_t processed[URDOS_OTA_SM_MAX];
static uint16_t processed_len;
static unsigned processed_count;

static bool receiver_keys(const urdos_ota_receiver *self, urdos_card *c, uint8_t version, urdos_ota_keys *set)
{
    (void)self;
    static const struct {
        uint8_t first_kic;
        uint8_t first_kid;
        uint8_t len;
        uint8_t cc;
        bool tdea;
    } sets[6] = { { 0u, 0u, 0u, 0u, false },       { 0x60u, 0x78u, 24u, 8u, false }, { 0x00u, 0x10u, 16u, 8u, false },
                  { 0x20u, 0x40u, 32u, 4u, false }, { 0x81u, 0x91u, 16u, 8u, true },  { 0xA1u, 0xB9u, 24u, 8u, true } };
    uint8_t i;

    /* Key versions 4 and 5 are triple DES of two and of three keys, as tests/ota_reference.py has them. */
    (void)c;
    if (version == 0u || version > 5u) {
        return false;
    }
    memset(set, 0, sizeof(*set));
    set->kic_tdea = sets[version].tdea;
    set->kid_tdea = sets[version].tdea;
    set->kic_len = sets[version].len;
    set->kid_len = sets[version].len;
    set->cc_len = sets[version].cc;
    for (i = 0u; i < sets[version].len; i++) {
        set->kic[i] = (uint8_t)(sets[version].first_kic + i);
        set->kid[i] = (uint8_t)(sets[version].first_kid + i);
    }
    return true;
}

static bool receiver_counter(const urdos_ota_receiver *self, urdos_card *c, uint8_t version, uint8_t value[URDOS_OTA_COUNTER])
{
    (void)self;
    (void)c;
    memcpy(value, counters[version & 0x0Fu], URDOS_OTA_COUNTER);
    return true;
}

static bool receiver_set_counter(const urdos_ota_receiver *self, urdos_card *c, uint8_t version, const uint8_t value[URDOS_OTA_COUNTER])
{
    (void)self;
    (void)c;
    if (counter_unwritten) {
        return false;
    }
    memcpy(counters[version & 0x0Fu], value, URDOS_OTA_COUNTER);
    return true;
}

/* 'AA' n: n octets of 01, 02, ... as far as the room goes, 'AD' and two octets for more; 'BB': more reported than the
 * room; 'CC': a write that does not hold, 'CD' and two octets with that many of an answer; anything else is echoed. */
static void receiver_process(const urdos_ota_receiver *self, urdos_card *c, const uint8_t *message, uint16_t len, uint8_t *answer, uint16_t cap,
                             uint16_t *answer_len)
{
    (void)self;
    static const uint8_t one = 0x01u;
    uint16_t i;
    uint16_t n;

    processed_count++;
    processed_len = (len <= sizeof(processed)) ? len : (uint16_t)sizeof(processed);
    memcpy(processed, message, processed_len);
    *answer_len = 0u;
    if (len >= 2u && message[0] == 0xAAu) {
        n = (message[1] < cap) ? message[1] : cap;
        for (i = 0u; i < n; i++) {
            answer[i] = (uint8_t)(i + 1u);
        }
        *answer_len = n;
    } else if (len >= 3u && (message[0] == 0xADu || message[0] == 0xCDu)) {
        n = (uint16_t)((message[1] << 8) | message[2]);
        n = (n < cap) ? n : cap;
        for (i = 0u; i < n; i++) {
            answer[i] = (uint8_t)(i + 1u);
        }
        *answer_len = n;
        if (message[0] == 0xCDu) {
            card_flash.refuse_from = card_flash.ops + 1u;
            (void)urdos_fs_write(c->fs, tree.ef_trans_1, 0u, &one, 1u);
        }
    } else if (len >= 1u && message[0] == 0xBBu) {
        memset(answer, 0x5A, cap);
        *answer_len = (uint16_t)(cap + 1u);
    } else if (len >= 1u && message[0] == 0xCCu) {
        /* The flash refuses from its next operation: what the command wrote is not on it at the commit. */
        card_flash.refuse_from = card_flash.ops + 1u;
        (void)urdos_fs_write(c->fs, tree.ef_trans_1, 0u, &one, 1u);
    } else {
        n = (len < cap) ? len : cap;
        memcpy(answer, message, n);
        *answer_len = n;
    }
}

static urdos_ota_receiver receiver = { { 0xB0u, 0x01u, 0x20u }, 0u, { 0u, 0u }, receiver_keys, receiver_counter,
                                       receiver_set_counter, receiver_process };
static const urdos_ota_receiver *const receivers[] = { &receiver, NULL };
static const urdos_toolkit_application *const no_apps[] = { NULL };

typedef struct {
    const char *name;
    const char *msl;
    unsigned version;
    const char *stored;
    bool offers_sms;
    const char *envelope;
    unsigned sw;
    const char *ack;
    unsigned after;
    const char *submit;
    unsigned status;
    const char *processed;
    const char *counter;
} ota_case;

static const ota_case CASES[] = {
#define CASE(name, msl, version, stored, sms, envelope, sw, ack, after, submit, status, processed, counter) \
    { #name, msl, version, stored, sms, envelope, sw, ack, after, submit, status, processed, counter },
    OTA_VECTORS(CASE)
#undef CASE
};

/* A card on the reference image with the test receiver, no toolkit application, and a TERMINAL PROFILE. */
static void ready_on(test_backing backing, const char *msl, const char *stored, bool offers_sms)
{
    char profile[200];
    unsigned v;

    fresh_on(backing, 0u);
    urdos_toolkit_applications = no_apps;
    urdos_ota_receivers = receivers;
    receiver.msl_len = (uint8_t)hex_bytes(msl, receiver.msl, sizeof(receiver.msl));
    for (v = 0u; v < 16u; v++) {
        (void)hex_bytes(strcmp(stored, "-") == 0 ? "0000000000" : stored, counters[v], URDOS_OTA_COUNTER);
    }
    counter_unwritten = false;
    processed_count = 0u;
    processed_len = 0u;
    test_profile_with(profile, sizeof(profile), 4u, 0x02u, offers_sms ? 0x02u : 0x00u);
    CHECK_EQ_U(run_hex(profile), 0x9000);
}

static void ready(const char *msl, const char *stored, bool offers_sms)
{
    ready_on(TEST_ON_BUFFER, msl, stored, offers_sms);
}

static void done(const urdos_ota_receiver *const *default_receivers, const urdos_toolkit_application *const *default_apps)
{
    urdos_ota_receivers = default_receivers;
    urdos_toolkit_applications = default_apps;
}

static bool bytes_are(const uint8_t *got, size_t len, const char *hex)
{
    uint8_t want[URDOS_RESPONSE_MAX];
    size_t n = hex_bytes(hex, want, sizeof(want));

    return n == len && memcmp(got, want, n) == 0;
}

/* The k-th (from 1) of the SEND SHORT MESSAGEs a vector lists, separated by '|', into one; false past the last. */
static bool nth_command(const char *all, unsigned k, char *one, size_t cap)
{
    const char *at = all;
    size_t n;

    while (k > 1u && at != NULL) {
        at = strchr(at, '|');
        at = (at != NULL) ? at + 1 : NULL;
        k--;
    }
    if (at == NULL || *at == '\0') {
        return false;
    }
    n = strcspn(at, "|");
    if (n + 1u > cap) {
        return false;
    }
    memcpy(one, at, n);
    one[n] = '\0';
    return true;
}

/* FETCH what '91 xx' announces: true when it is this command, its number replaced when number is not 0. */
static bool fetched(unsigned sw, const char *command, unsigned number)
{
    char text[24];
    uint8_t want[URDOS_RESPONSE_MAX];
    size_t n = hex_bytes(command, want, sizeof(want));

    if ((sw & 0xFF00u) != 0x9100u) {
        return false;
    }
    snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
    if (run_hex(text) != 0x9000u) {
        return false;
    }
    if (number != 0u && n > 4u) {
        /* 'D0' and a length of one byte, then '81 03' and the number. */
        want[(want[1] == 0x81u) ? 5u : 4u] = (uint8_t)number;
    }
    return out_len == n + 2u && memcmp(out, want, n) == 0;
}

static void run_case(const ota_case *c)
{
    char text[64];
    uint8_t want[URDOS_OTA_COUNTER];
    unsigned sw;
    unsigned announced;
    unsigned v;
    bool ok = true;

    ready(c->msl, c->stored, c->offers_sms);
    sw = run_hex(c->envelope);
    ok = ok && sw == c->sw;
    announced = sw;
    if (c->ack[0] != '\0') {
        snprintf(text, sizeof(text), "00 C0 00 00 %02X", sw & 0xFFu);
        announced = run_hex(text);
        ok = ok && announced == c->after && data_is(c->ack);
    }
    if (c->submit[0] != '\0') {
        char one[600];
        unsigned k;

        /* Each SM of the PoR, in order (TS 31.115 v19 clause 4.5): announced, fetched, answered; after the last, nothing. */
        for (k = 1u; nth_command(c->submit, k, one, sizeof(one)); k++) {
            ok = ok && fetched(announced, one, 0u);
            snprintf(text, sizeof(text), SMS_DONE, k);
            announced = run_hex(text);
        }
        ok = ok && announced == 0x9000u;
    }
    ok = ok && card.ota.last_status == c->status && !card.ota.submit_owed;
    /* Nothing of the answer or the Response Packet stays once the PoR has gone, or when none went. */
    for (v = 0u; v < sizeof(card.ota_octets.answer); v++) {
        ok = ok && card.ota_octets.answer[v] == 0u;
    }
    for (v = 0u; v < sizeof(card.ota_octets.response); v++) {
        ok = ok && card.ota_octets.response[v] == 0u;
    }
    if (strcmp(c->processed, "-") == 0) {
        ok = ok && processed_count == 0u;
    } else {
        ok = ok && processed_count == 1u && bytes_are(processed, processed_len, c->processed);
    }
    /* The counter of the case's key version, and every other one left as it was. */
    for (v = 0u; v < 16u; v++) {
        const char *expected = (v == c->version && strcmp(c->counter, "-") != 0) ? c->counter : c->stored;

        (void)hex_bytes(strcmp(expected, "-") == 0 ? "0000000000" : expected, want, sizeof(want));
        ok = ok && memcmp(counters[v], want, URDOS_OTA_COUNTER) == 0;
    }
    if (!ok) {
        CHECK(ok);
        printf("  at case %s: sw %04X, status %02X, processed %u\n", c->name, sw, card.ota.last_status, processed_count);
    }
}

/* One Proof of Receipt by SMS-SUBMIT waits while another command holds the slot: SMS-PP is busy until it has gone. */
static void test_waits_for_the_slot(const ota_case *fixture)
{
    uint8_t first[URDOS_RESPONSE_MAX];
    unsigned sw;
    unsigned count;
    char text[64];

    ready("", "0000000000", true);
    /* A command of the runtime holds the slot: PROVIDE LOCAL INFORMATION, number 01. */
    CHECK(urdos_proactive_issue(&card, 0x00u, 0x26u, 0x00u, URDOS_CAT_DEVICE_TERMINAL, NULL, 0u));
    sw = run_hex(fixture->envelope);
    CHECK_EQ_U(sw & 0xFF00u, 0x9100u);
    CHECK(card.ota.submit_owed);
    CHECK_EQ_U(processed_count, 1u);
    CHECK_EQ_U(card.ota.last_status, 0x00u);
    /* Another SMS-PP download is not taken: the network tries again or reports the toolkit busy (TS 31.111 v19.4 clause 7.1.1.1). */
    count = processed_count;
    CHECK_EQ_U(run_hex(fixture->envelope), 0x9300);
    CHECK_EQ_U(processed_count, count);
    CHECK_EQ_U(card.ota.last_status, 0xFFu);
    CHECK(memcmp(counters[2], "\x00\x00\x00\x00\x01", URDOS_OTA_COUNTER) == 0);
    /* The command in the slot goes out and is answered; the Proof of Receipt takes the slot after it. */
    snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
    CHECK_EQ_U(run_hex(text), 0x9000);
    memcpy(first, out, out_len);
    sw = run_hex("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 00");
    CHECK(!card.ota.submit_owed);
    CHECK(fetched(sw, fixture->submit, 2u));
    snprintf(text, sizeof(text), SMS_DONE, 2u);
    CHECK_EQ_U(run_hex(text), 0x9000);
    /* The same packet again: taken now, and refused for its counter. */
    sw = run_hex(fixture->envelope);
    CHECK_EQ_U(card.ota.last_status, URDOS_OTA_CNTR_LOW);
    CHECK_EQ_U(sw & 0xFF00u, 0x9100u);
    CHECK_EQ_U(processed_count, 1u);
}

/* A Proof of Receipt that waits is gone with the card session, and with a terminal that no longer offers SEND SHORT MESSAGE. */
static void test_owed_receipt_ends(const ota_case *fixture)
{
    char profile[200];
    unsigned sw;

    ready("", "0000000000", true);
    CHECK(urdos_proactive_issue(&card, 0x00u, 0x26u, 0x00u, URDOS_CAT_DEVICE_TERMINAL, NULL, 0u));
    (void)run_hex(fixture->envelope);
    CHECK(card.ota.submit_owed);
    CHECK(power_cycle());
    CHECK(!card.ota.submit_owed);
    CHECK_EQ_U(card.ota.last_status, 0xFFu);
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9000);
    CHECK_EQ_U(run_hex("80 F2 00 0C"), 0x9000);

    /* A reset ends the card session as well: it ends "with a subsequent reset or a deactivation of the card" (TS 102 221 v18.4 clause 3.1). */
    ready("", "0000000000", true);
    CHECK(urdos_proactive_issue(&card, 0x00u, 0x26u, 0x00u, URDOS_CAT_DEVICE_TERMINAL, NULL, 0u));
    (void)run_hex(fixture->envelope);
    CHECK(card.ota.submit_owed);
    urdos_card_reset(&card);
    CHECK(!card.ota.submit_owed);
    CHECK_EQ_U(card.ota.last_status, 0xFFu);
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9000);
    CHECK_EQ_U(run_hex("80 F2 00 0C"), 0x9000);

    ready("", "0000000000", true);
    CHECK(urdos_proactive_issue(&card, 0x00u, 0x26u, 0x00u, URDOS_CAT_DEVICE_TERMINAL, NULL, 0u));
    sw = run_hex(fixture->envelope);
    CHECK(card.ota.submit_owed);
    test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x00u);
    (void)run_hex(profile);
    if (card.proactive.state == URDOS_PROACTIVE_PENDING) {
        char text[64];

        snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
        (void)run_hex(text);
        sw = run_hex("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 00");
        CHECK_EQ_U(sw, 0x9000);
    }
    CHECK(!card.ota.submit_owed);
    CHECK(card.proactive.state == URDOS_PROACTIVE_IDLE);
}

/* A counter that cannot be written: the packet is not processed, and "Insufficient memory" goes back. */
static void test_counter_unwritten(const ota_case *report)
{
    ready("", "0000000000", true);
    counter_unwritten = true;
    CHECK_EQ_U(run_hex(report->envelope) & 0xFF00u, 0x6100);
    CHECK_EQ_U(card.ota.last_status, URDOS_OTA_INSUFFICIENT_MEMORY);
    CHECK_EQ_U(processed_count, 0u);
    CHECK(memcmp(counters[2], "\x00\x00\x00\x00\x00", URDOS_OTA_COUNTER) == 0);
}

/*
 * A command whose storage does not hold did not happen (core/src/card.c): the Proof of Receipt it left waiting goes
 * with it, and no SEND SHORT MESSAGE follows.
 */
static void test_storage_does_not_hold(void)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t n;
    unsigned sw;
    size_t i;

    ready_on(TEST_ON_STORE_PAGE, "", "0000000000", true);
    CHECK(urdos_proactive_issue(&card, 0x00u, 0x26u, 0x00u, URDOS_CAT_DEVICE_TERMINAL, NULL, 0u));
    n = 0u;
    for (i = 0u; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        if (strcmp(CASES[i].name, "write_not_held") == 0) {
            n = hex_bytes(CASES[i].envelope, apdu, sizeof(apdu));
        }
    }
    CHECK(n > 0u);
    sw = run(apdu, n);
    card_flash.refuse_from = 0u;
    CHECK(sw == 0x6400u || sw == 0x6581u);
    CHECK(!card.ota.submit_owed);
    CHECK_EQ_U(processed_count, 1u);
    /* The slot's own command goes out and is answered; no SEND SHORT MESSAGE follows it. */
    CHECK_EQ_U(run_hex("80 12 00 00 0B"), 0x9000);
    CHECK_EQ_U(run_hex("80 14 00 00 0C 81 03 01 26 00 82 02 82 81 83 01 00"), 0x9000);
    CHECK(card.proactive.state == URDOS_PROACTIVE_IDLE);
}

static const ota_case *case_named(const char *name)
{
    size_t i;

    for (i = 0u; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        if (strcmp(CASES[i].name, name) == 0) {
            return &CASES[i];
        }
    }
    return NULL;
}

/*
 * A424: with masking on, the KIc and the KID run under the command's masks (urdos/mask.h). When the card's
 * generator fails at the session's first draw, a mask's, the ENVELOPE answers '6F 00' and nothing of the
 * packet happened: not processed, its counter where it was, no Proof of Receipt owed; never a packet
 * discarded as if its CC were wrong. With the generator back the same packet goes through, its masks drawn.
 */
static bool failing_noise(void *context, uint8_t *into, size_t cap, size_t *got)
{
    (void)context;
    (void)into;
    (void)cap;
    *got = 0u;
    return false;
}

static void test_masks_fail(void)
{
    const ota_case *c = case_named("report_cc");
    bool initial = urdos_mask_enabled();
    uint32_t drawn;
    unsigned sw;

    CHECK(c != NULL);
    if (c == NULL) {
        return;
    }
    urdos_mask_set_enabled(true);
    ready("", "0000000000", true);
    urdos_card_set_noise_source(&card, failing_noise, NULL);
    CHECK_EQ_U(run_hex(c->envelope), 0x6F00);
    CHECK_EQ_U(processed_count, 0u);
    CHECK(!card.ota.submit_owed);
    CHECK(memcmp(counters[2], "\x00\x00\x00\x00\x00", URDOS_OTA_COUNTER) == 0);
    urdos_card_set_noise_source(&card, NULL, NULL);
    drawn = urdos_mask_drawn();
    sw = run_hex(c->envelope);
    CHECK(sw == 0x9000u || (sw & 0xFF00u) == 0x9100u || (sw & 0xFF00u) == 0x6100u);
    CHECK_EQ_U(processed_count, 1u);
    /* The KIc deciphered and the KID's CC: two masked keys, each a schedule and a chain at the least. */
    CHECK(urdos_mask_drawn() - drawn >= 2u * (6u + 16u + 16u));
    urdos_mask_set_enabled(initial);
}

/*
 * A424, register page UX-35: a secured packet draws the masks of its key runs and no other, so a key that runs
 * plain is seen in the count. AES with a key of n octets draws 6 + n for its schedule and 16 for its chaining
 * value, CMAC 16 more for its L (urdos/mask.h). The KIc deciphers the Command Packet and ciphers a Response Packet
 * that asks for it; the KID's CC is checked on the one and computed on the other (TS 102 225 v19 clause 5.1.1).
 */
static void test_masks_counted(void)
{
    static const struct {
        const char *name;
        uint32_t key_len;
        uint32_t cbc;  /* runs of the KIc */
        uint32_t cmac; /* runs of the KID */
    } runs[] = {
        { "no_por", 16u, 1u, 1u },             /* the Command Packet deciphered, its CC checked; no PoR */
        { "report_cc", 16u, 1u, 2u },          /* and the PoR's CC */
        { "report_cc_ciphered", 16u, 2u, 2u }, /* and the PoR ciphered */
        { "aes256_cc4", 32u, 2u, 2u },         /* the same under key version 3, AES-256 */
    };
    bool initial = urdos_mask_enabled();
    size_t i;

    urdos_mask_set_enabled(true);
    for (i = 0u; i < sizeof(runs) / sizeof(runs[0]); i++) {
        const ota_case *c = case_named(runs[i].name);
        uint32_t want = runs[i].cbc * (6u + runs[i].key_len + 16u) + runs[i].cmac * (6u + runs[i].key_len + 32u);
        uint32_t drawn;
        unsigned sw;

        CHECK(c != NULL);
        if (c == NULL) {
            continue;
        }
        ready(c->msl, c->stored, c->offers_sms);
        drawn = urdos_mask_drawn();
        sw = run_hex(c->envelope);
        CHECK_EQ_U(sw, c->sw);
        if (c->ack[0] != '\0') {
            char text[24];

            snprintf(text, sizeof(text), "00 C0 00 00 %02X", sw & 0xFFu);
            CHECK_EQ_U(run_hex(text), c->after);
            CHECK(data_is(c->ack));
        }
        CHECK_EQ_U(processed_count, 1u);
        if (urdos_mask_drawn() - drawn != want) {
            CHECK_EQ_U(urdos_mask_drawn() - drawn, want);
            printf("  at case %s\n", runs[i].name);
        }
    }
    urdos_mask_set_enabled(initial);
}

static bool all_zero(const uint8_t *b, size_t n)
{
    size_t i;

    for (i = 0u; i < n; i++) {
        if (b[i] != 0u) {
            return false;
        }
    }
    return true;
}

/* SM k of a case's PoR fetched from what '91 xx' announced, and answered with `result` (a TERMINAL RESPONSE's tail). */
static unsigned sm_answered(const ota_case *c, unsigned announced, unsigned k, const char *result)
{
    char one[600];
    char text[96];

    CHECK(nth_command(c->submit, k, one, sizeof(one)));
    CHECK(fetched(announced, one, 0u));
    snprintf(text, sizeof(text), "80 14 00 00 %s 81 03 %02X 13 00 82 02 82 81 %s", (strlen(result) > 8u) ? "0D" : "0C", k, result);
    return run_hex(text);
}

/*
 * A PoR over concatenated SMs (TS 31.115 v19 clause 4.5, choices 221 and 225): the SMs go one by one; an SMS-PP
 * download between them is '93 00' and leaves the rest as it was; a failure reported for one does not stop the next;
 * a terminal that stops offering SEND SHORT MESSAGE drops the rest; a command whose storage does not hold leaves none;
 * no octet of it stays once it is done.
 */
static void test_concatenated_por(void)
{
    const ota_case *three = case_named("submit_three");
    const ota_case *fixture = case_named("shell_fixture");
    const ota_case *long_held = case_named("write_not_held_long");
    char profile[200];
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t n;
    unsigned sw;
    unsigned count;

    CHECK(three != NULL && fixture != NULL && long_held != NULL);
    if (three == NULL || fixture == NULL || long_held == NULL) {
        return;
    }
    CHECK(strchr(three->submit, '|') != NULL && strchr(strchr(three->submit, '|') + 1, '|') != NULL);
    /* A packet that asks for a PoR between the first SM and the second: '93 00', nothing processed, the rest unchanged. */
    ready("", "0000000000", true);
    sw = run_hex(three->envelope);
    CHECK(card.ota.submit_owed && card.ota.submit_segments == 3u && card.ota.submit_ref == 0x01u);
    sw = sm_answered(three, sw, 1u, "83 01 00");
    /* The answer octets went with the command; the Response Packet's stay while an SM of it waits for the slot. */
    CHECK(all_zero(card.ota_octets.answer, sizeof(card.ota_octets.answer)));
    CHECK(card.ota.submit_owed && !all_zero(card.ota_octets.response, sizeof(card.ota_octets.response)));
    count = processed_count;
    CHECK_EQ_U(run_hex(fixture->envelope), 0x9300u);
    CHECK_EQ_U(processed_count, count);
    sw = sm_answered(three, sw, 2u, "83 01 00");
    /* The last SM is in the slot, which holds its own copy: nothing of the PoR is owed, and its octets are gone. */
    CHECK(!card.ota.submit_owed && all_zero(card.ota_octets.response, sizeof(card.ota_octets.response)));
    CHECK_EQ_U(sm_answered(three, sw, 3u, "83 01 00"), 0x9000u);

    /* The network did not take the first SM ('21', TS 102 223 v18.3 clause 8.12): the second and the third still go. */
    ready("", "0000000000", true);
    sw = run_hex(three->envelope);
    sw = sm_answered(three, sw, 1u, "83 02 21 00");
    sw = sm_answered(three, sw, 2u, "83 01 00");
    CHECK_EQ_U(sm_answered(three, sw, 3u, "83 01 00"), 0x9000u);
    CHECK(!card.ota.submit_owed && all_zero(card.ota_octets.response, sizeof(card.ota_octets.response)));

    /* A TERMINAL PROFILE without SEND SHORT MESSAGE while the first SM is out: the rest is dropped with its octets. */
    ready("", "0000000000", true);
    sw = run_hex(three->envelope);
    {
        char one[600];
        char text[64];

        CHECK(nth_command(three->submit, 1u, one, sizeof(one)));
        CHECK(fetched(sw, one, 0u));
        test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x00u);
        (void)run_hex(profile);
        snprintf(text, sizeof(text), SMS_DONE, 1u);
        CHECK_EQ_U(run_hex(text), 0x9000u);
    }
    CHECK(!card.ota.submit_owed && all_zero(card.ota_octets.response, sizeof(card.ota_octets.response)));
    CHECK(card.proactive.state == URDOS_PROACTIVE_IDLE);

    /* A command whose storage does not hold leaves no PoR, and none of its octets (core/src/card.c, urdos_ota_restore). */
    ready_on(TEST_ON_STORE_PAGE, "", "0000000000", true);
    n = hex_bytes(long_held->envelope, apdu, sizeof(apdu));
    sw = run(apdu, n);
    card_flash.refuse_from = 0u;
    CHECK(sw == 0x6400u || sw == 0x6500u);
    CHECK_EQ_U(processed_count, 1u);
    CHECK(!card.ota.submit_owed && card.proactive.state == URDOS_PROACTIVE_IDLE);
    /* The octets up to the USAT Interpreter's, which are the port's and stay the card's. */
    CHECK(all_zero((const uint8_t *)&card.ota_octets, offsetof(urdos_ota_octets, ui)));
}

static bool ota_in_row(unsigned status, unsigned first, unsigned last)
{
    return status >= first && status <= last;
}

/*
 * TS 102 225 v19 Table 5 whole: a row marked sent is the status of some case here, and no other row is ever sent. The
 * statuses come from the cases ('0B' is the acknowledgement of a case that also has a SEND SHORT MESSAGE), and '07' and
 * '02' from the runs of commands below.
 */
static void test_status_rows(const bool sent[256])
{
    unsigned rows = 0u;
    unsigned code;
    bool any;

#define ROW(first, last, name, use)                                                                                    \
    rows++;                                                                                                            \
    any = false;                                                                                                       \
    for (code = 0u; code < 256u; code++) {                                                                             \
        any = any || (sent[code] && ota_in_row(code, first, last));                                                    \
    }                                                                                                                  \
    if (any != ((use) == URDOS_OTA_STATUS_SENT)) {                                                                     \
        CHECK(any == ((use) == URDOS_OTA_STATUS_SENT));                                                                \
        printf("  status row '%02X' to '%02X' (%s): %s\n", (unsigned)(first), (unsigned)(last), #name,                  \
               any ? "sent, marked otherwise" : "marked sent, sent by no case");                                       \
    }
    URDOS_OTA_STATUS_TABLE(ROW)
#undef ROW
    CHECK_EQ_U(rows, 16);
}

/* The card's tables against the rows tools/ota_tables.py read from the library: the same rows in the same order. */
static void test_ota_tables(void)
{
    static const struct {
        unsigned first;
        unsigned last;
        const char *text;
    } library_statuses[] = {
#define ROW(first, last, text, document) { first, last, text },
        OTA_STATUS_ROWS(ROW)
#undef ROW
    };
    static const struct {
        unsigned first;
        unsigned last;
    } statuses[] = {
#define ROW(first, last, name, use) { first, last },
        URDOS_OTA_STATUS_TABLE(ROW)
#undef ROW
    };
    static const struct {
        unsigned first;
        unsigned last;
        const char *name;
    } library_msl[] = {
#define ROW(first, last, name, support, length) { first, last, name },
        OTA_MSL_PARAMETER_ROWS(ROW)
#undef ROW
    };
    static const struct {
        unsigned first;
        unsigned last;
        bool read;
    } msl[] = {
#define ROW(first, last, name, read) { first, last, read },
        URDOS_OTA_MSL_PARAMETER_TABLE(ROW)
#undef ROW
    };
    size_t i;

    CHECK_EQ_U(sizeof(statuses) / sizeof(statuses[0]), sizeof(library_statuses) / sizeof(library_statuses[0]));
    for (i = 0u; i < sizeof(statuses) / sizeof(statuses[0]) && i < sizeof(library_statuses) / sizeof(library_statuses[0]); i++) {
        if (statuses[i].first != library_statuses[i].first || statuses[i].last != library_statuses[i].last) {
            CHECK(false);
            printf("  status row %zu: '%02X' to '%02X' where the library has '%02X' to '%02X' (%s)\n", i, statuses[i].first,
                   statuses[i].last, library_statuses[i].first, library_statuses[i].last, library_statuses[i].text);
        }
    }
    CHECK_EQ_U(sizeof(msl) / sizeof(msl[0]), sizeof(library_msl) / sizeof(library_msl[0]));
    for (i = 0u; i < sizeof(msl) / sizeof(msl[0]) && i < sizeof(library_msl) / sizeof(library_msl[0]); i++) {
        CHECK(msl[i].first == library_msl[i].first && msl[i].last == library_msl[i].last);
        /* The one parameter the card reads is the one the clause defines data for. */
        CHECK(msl[i].read == (strcmp(library_msl[i].name, "Minimum SPI1") == 0));
    }
}

/*
 * ---- a toolkit applet as the receiving application ---- The shell's packet (shell_fixture: KIc and
 * KID of version 2, CC, ciphered, counter 1, PoR by SMS-SUBMIT) to TAR 'B0 01 20' with no receiver in
 * the build's list: a stand-in applet registered there for EVENT_FORMATTED_SMS_PP_ENV, its associated
 * domain a supplementary one with the test receiver's key set 2. The packet is opened with that
 * domain's keys and per-TAR counter, the applet gets the ENVELOPE with the data deciphered, and what it
 * posts is the PoR's additional data: the same SEND SHORT MESSAGE as the test receiver's echo makes.
 */
extern bool urdos_toolkit_standin_test_state;
static uint8_t tk_records[URDOS_TK_ENTRIES_MAX][sizeof(urdos_tk_record)];
static const uint8_t AP_AID[] = { 0xF0u, 0x55u, 0x72u, 0x64u, 0x4Fu, 0x53u, 0x54u, 0x41u, 0x52u };
static struct {
    unsigned triggered;
    int16_t event;
    uint8_t tag;
    uint8_t list[300];
    uint16_t len;
    bool known;
} ap;

static bool tk_read(void *ctx, uint8_t entry, uint16_t at, uint8_t *dst, uint16_t len)
{
    (void)ctx;
    memcpy(dst, &tk_records[entry][at], len);
    return true;
}

static bool tk_write(void *ctx, uint8_t entry, uint16_t at, const uint8_t *data, uint16_t len)
{
    (void)ctx;
    memcpy(&tk_records[entry][at], data, len);
    return true;
}

static const urdos_tk_store TK_STORE = { tk_read, tk_write, NULL, NULL, NULL };

static bool ap_selectable(urdos_card *c, uint8_t entry)
{
    (void)c;
    (void)entry;
    return true;
}

static void ap_begin(urdos_card *c, const urdos_tk_cause *cause, bool envelope_response)
{
    (void)c;
    (void)envelope_response;
    ap.tag = cause->tag;
    ap.len = (cause->len <= sizeof(ap.list)) ? cause->len : 0u;
    if (ap.len != 0u) {
        memcpy(ap.list, cause->value, ap.len);
    }
}

/* The Secured Data of the SMS TPDU in the list (TS 102 241 v18.1 clause 6.4): after the user data header, CPL, CHL and the header. */
static bool ap_secured(uint16_t *at, uint16_t *len)
{
    uint16_t i = 4u;
    uint16_t end;

    if (ap.len < 6u || ap.list[0] != 0x82u) {
        return false;
    }
    if (ap.list[i] == 0x86u) {
        i = (uint16_t)(i + 2u + ap.list[i + 1u]);
    }
    if (i + 3u > ap.len || ap.list[i] != 0x8Bu) {
        return false;
    }
    i = (uint16_t)(i + ((ap.list[i + 1u] == 0x81u) ? 3u : 2u));
    end = ap.len;
    /* SMS-DELIVER: first octet, TP-OA, TP-PID, TP-DCS, TP-SCTS, TP-UDL; then UDHL and the header, CPL, CHL. */
    i = (uint16_t)(i + 1u + 2u + (ap.list[i + 1u] + 1u) / 2u + 2u + 7u + 1u);
    if (i >= end) {
        return false;
    }
    i = (uint16_t)(i + 1u + ap.list[i] + 2u);
    if (i >= end) {
        return false;
    }
    i = (uint16_t)(i + 1u + ap.list[i]);
    if (i > end) {
        return false;
    }
    *at = i;
    *len = (uint16_t)(end - i);
    return true;
}

static uint16_t ap_posted(urdos_card *c, uint8_t *dst, uint16_t cap, uint16_t *sw)
{
    uint16_t at = 0u;
    uint16_t len = 0u;

    (void)c;
    *sw = URDOS_SW_OK;
    if (!ap_secured(&at, &len) || len > cap) {
        return 0u;
    }
    memcpy(dst, &ap.list[at], len);
    return len;
}

static urdos_tk_trigger ap_trigger(urdos_card *c, uint8_t entry, int16_t event)
{
    (void)c;
    (void)entry;
    ap.triggered++;
    ap.event = event;
    return URDOS_TK_RETURNED;
}

static urdos_tk_trigger ap_resume(urdos_card *c, uint8_t entry, const uint8_t *response, uint16_t len)
{
    (void)c;
    (void)entry;
    (void)response;
    (void)len;
    return URDOS_TK_RETURNED;
}

static bool ap_associated(urdos_card *c, uint8_t entry, uint8_t *aid, uint8_t *aid_len)
{
    (void)c;
    (void)entry;
    if (!ap.known) {
        return false;
    }
    memcpy(aid, AP_AID, sizeof(AP_AID));
    *aid_len = (uint8_t)sizeof(AP_AID);
    return true;
}

static const urdos_tk_applets AP_APPLETS = { ap_selectable, ap_begin, ap_posted, ap_trigger, ap_resume, NULL, ap_associated, NULL };

/* The card of the case with no receiver in the list, the applet at 'B0 01 20' and its domain with key set 2; the domain's index. */
static uint8_t applet_ready(const ota_case *c)
{
    static const uint8_t COUNTER[URDOS_SD_COUNTER] = { 0u, 0u, 0u, 0u, 0u };
    static const urdos_ota_receiver *const none[] = { NULL };
    urdos_tk_params params;
    urdos_sd sd;
    uint8_t index;
    uint8_t entry = 0xFFu;
    uint8_t id;

    ready(c->msl, c->stored, c->offers_sms);
    urdos_ota_receivers = none;
    memset(tk_records, 0, sizeof(tk_records));
    memset(&ap, 0, sizeof(ap));
    ap.known = true;
    urdos_toolkit_set_applets(&card, &AP_APPLETS, &TK_STORE);
    urdos_toolkit_standin_test_state = false;
    for (index = 1u; index < URDOS_SD_MAX && urdos_sd_read(card.fs, index, &sd); index++) {
    }
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = (uint8_t)sizeof(AP_AID);
    memcpy(sd.aid, AP_AID, sizeof(AP_AID));
    sd.privileges[0] = 0x80u;
    sd.life_cycle = URDOS_SD_PERSONALIZED;
    test_work_begins();
    CHECK(index < URDOS_SD_MAX && urdos_sd_create(card.fs, index, &sd) == URDOS_FS_OK);
    /* The test receiver's key set 2 (tests/ota_reference.py): KIc '00' to '0F', KID '10' to '1F' with a CC of 8. */
    for (id = 1u; id <= 2u; id++) {
        urdos_sd_key key;
        uint8_t i;

        memset(&key, 0, sizeof(key));
        key.type = URDOS_SD_AES_TYPE;
        key.len = 16u;
        key.mac_len = (id == 2u) ? 8u : 0u;
        for (i = 0u; i < 16u; i++) {
            key.data[i] = (uint8_t)((id == 1u ? 0x00u : 0x10u) + i);
        }
        CHECK_EQ_U(urdos_sd_key_put(card.fs, index, 0x02u, id, &key, COUNTER), URDOS_FS_OK);
    }
    memset(&params, 0, sizeof(params));
    params.priority = 1u;
    params.max_text = 16u;
    params.tar_count = 1u;
    memcpy(params.tars, receiver.tar, 3u);
    CHECK_EQ_U(urdos_toolkit_install(&card, 0x0201u, &params, &entry), URDOS_TK_PARAMS_OK);
    CHECK_EQ_U(urdos_tk_set_events(&card, entry, (const int16_t[]){ URDOS_USAT_EVENT_FORMATTED_SMS_PP_ENV }, 1u), URDOS_TK_OK);
    test_work_ends();
    return index;
}

static void test_applet_receiver(const ota_case *fixture)
{
    static const char *const HEADER = "16212222B00120000000000100";
    char one[600];
    char text[64];
    uint8_t header[13];
    uint8_t value[URDOS_OTA_COUNTER];
    urdos_ota_counter_ref ref;
    uint16_t at = 0u;
    uint16_t len = 0u;
    unsigned sw;
    uint8_t index = applet_ready(fixture);

    sw = run_hex(fixture->envelope);
    CHECK_EQ_U(sw, fixture->sw);
    CHECK(nth_command(fixture->submit, 1u, one, sizeof(one)) && fetched(sw, one, 0u));
    snprintf(text, sizeof(text), SMS_DONE, 1u);
    CHECK_EQ_U(run_hex(text), 0x9000u);
    CHECK_EQ_U(ap.triggered, 1u);
    CHECK_EQ_U((unsigned)ap.event, (unsigned)URDOS_USAT_EVENT_FORMATTED_SMS_PP_ENV);
    CHECK_EQ_U(ap.tag, 0xD1u);
    CHECK_EQ_U(processed_count, 0u);
    /* The list: the Service Centre address as the envelope had it, the header as sent with the counter deciphered, PCNTR 0. */
    (void)hex_bytes(HEADER, header, sizeof(header));
    CHECK(ap.len > 8u && memcmp(&ap.list[4], "\x86\x02\x80\x01", 4u) == 0);
    CHECK(ap_secured(&at, &len) && len == 7u && at >= 8u + 13u && memcmp(&ap.list[at - 8u - 13u], header, sizeof(header)) == 0);
    /* The counter is the domain's, per TAR (urdos/ota_counter.h), not the test receiver's. */
    memset(&ref, 0, sizeof(ref));
    ref.holder = (uint8_t)URDOS_OTA_HOLDER_PROFILE;
    ref.domain = index;
    memcpy(ref.tar, receiver.tar, 3u);
    ref.version = 0x02u;
    CHECK(urdos_ota_counter_read(&card, &ref, value) && value[4] == 1u);
    CHECK(card.ota.last_status == fixture->status);
    /* The same packet again: its counter is no longer higher, and the applet is not triggered. */
    sw = run_hex(fixture->envelope);
    CHECK_EQ_U(ap.triggered, 1u);
    (void)sw;
    /* An applet whose associated domain is not known receives nothing: the packet has no receiver and is discarded. */
    (void)applet_ready(fixture);
    ap.known = false;
    CHECK_EQ_U(run_hex(fixture->envelope), 0x9000u);
    CHECK_EQ_U(ap.triggered, 0u);
    printf("ota: a toolkit applet at its TAR, opened with its associated domain's keys and counter, its post the PoR's data\n");
}

void test_ota(void)
{
    const urdos_ota_receiver *const *default_receivers = urdos_ota_receivers;
    const urdos_toolkit_application *const *default_apps = urdos_toolkit_applications;
    size_t i;
    const ota_case *fixture = NULL;
    const ota_case *report = NULL;
    bool sent[256];

    /* The default image has no receiving application: every packet is discarded. */
    CHECK(urdos_ota_receivers[0] == NULL);
    memset(sent, 0, sizeof(sent));
    for (i = 0u; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        if (strncmp(CASES[i].name, "write_not_held", 14u) != 0) {
            run_case(&CASES[i]);
        }
        /* A status that went out: in the acknowledgement or by SEND SHORT MESSAGE. */
        if (CASES[i].status != 0xFFu && (CASES[i].ack[0] != '\0' || CASES[i].submit[0] != '\0')) {
            sent[CASES[i].status] = true;
        }
        if (CASES[i].ack[0] != '\0' && CASES[i].submit[0] != '\0') {
            sent[URDOS_OTA_RESPONSE_BY_SMS_SUBMIT] = true;
        }
        if (strcmp(CASES[i].name, "shell_fixture") == 0) {
            fixture = &CASES[i];
        }
        if (strcmp(CASES[i].name, "report_plain") == 0) {
            report = &CASES[i];
        }
    }
    CHECK(fixture != NULL && report != NULL);
    if (fixture != NULL && report != NULL) {
        test_waits_for_the_slot(fixture);
        sent[URDOS_OTA_CNTR_LOW] = true;
        test_owed_receipt_ends(fixture);
        test_counter_unwritten(report);
        sent[URDOS_OTA_INSUFFICIENT_MEMORY] = true;
        test_storage_does_not_hold();
        test_masks_fail();
        test_masks_counted();
        test_concatenated_por();
        test_applet_receiver(fixture);
    }
    test_status_rows(sent);
    test_ota_tables();
    done(default_receivers, default_apps);
    /* Back to the default image: the shell's packet finds no receiver. */
    fresh();
    urdos_toolkit_applications = no_apps;
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9000);
    if (fixture != NULL) {
        CHECK_EQ_U(run_hex(fixture->envelope), 0x9000);
        CHECK_EQ_U(card.ota.last_status, 0xFFu);
    }
    urdos_toolkit_applications = default_apps;
}
