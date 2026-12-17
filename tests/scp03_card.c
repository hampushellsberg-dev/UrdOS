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
 * UrdOS tests: a card for the secure channel alone, for a host that is not ours (tools/vectors/scp03_pysim.py, pySim).
 *
 * It reads one line at a time from the standard input and answers each with one line: a command APDU in hex is
 * answered with the response APDU in hex, the data and the status word. Every command goes through
 * urdos_scp03_command, as it will reach the owner of a channel: INITIALIZE UPDATE (INS '50') is checked here and goes
 * to the library, EXTERNAL AUTHENTICATE (INS '82') is the library's, GET RESPONSE is answered '69 85' (no T=0 here,
 * nothing waits) and leaves the session as it was, and every other command is unwrapped, given to the test commands
 * below, and its response wrapped. The other lines set the card up:
 *
 *   i <hex>            the "i" of the next INITIALIZE UPDATE (Table 5-1 of Amendment D); 70 at the start
 *   aid <hex>          the AID in the pseudo-random card challenge; a test AID at the start
 *   seq <kvn> <hex>    the stored sequence counter of a key set
 *   select             a new selection of the application: the session is terminated
 *   level              the Current Security Level and the state, in hex
 *   next [<hex>]       the next command is answered with this data and '90 00', whatever command it is
 *   plain              the last command as it was after unwrapping
 *   secured <0|1>      the card in SECURED (1): EXTERNAL AUTHENTICATE needs C-MAC at least (CIC v2.1 clause 5.4.2.1)
 *
 * The key sets are the three of pySim's own unit tests (Key Version Numbers '30', '31' and '32': 16, 24 and 32
 * octets); they are test values and protect nothing. A random card challenge is a hash of a count here: enough for
 * a test, and no generator for a card.
 *
 * The test commands, after unwrapping (any class):
 *   E0        answers the command data
 *   E2        answers the SHA-256 of the command data
 *   E4 P1 P2  answers P1 P2 octets of a pattern, '67 00' when the level leaves no room for them
 *   EC P1 P2  the same without asking for the room: what cannot be protected is answered '64 00'
 *   EA P1 P2  answers P1 P2 octets of the pattern, up to 1024, as one response (urdos_scp03_wrap_long); the transport
 *             of a card would chain it with '61 XX' (GPCS v2.4 clause 11.1.5.2), the line holds it whole
 *   E6 P1 P2  answers the command data with the status word P1 P2
 *   E8        answers the command data deciphered as sensitive data under Key-DEK of the session's key set
 *   7A, 78    BEGIN and END R-MAC SESSION
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "urdos/crypto.h"
#include "urdos/scp03.h"

#define KEY_SETS 3u
#define LINE_MAX_OCTETS 600u
#define LONG_MAX 1024u

/* A test value of eight octets, no registered application. */
static const uint8_t test_aid[] = { 0xF0u, 0x00u, 0x00u, 0x00u, 0x01u, 0x02u, 0x03u, 0x04u };

typedef struct {
    urdos_scp03 channel;
    urdos_scp03_keys keys[KEY_SETS];
    uint8_t versions[KEY_SETS];
    uint32_t sequences[KEY_SETS];
    uint8_t current;
    uint8_t i;
    uint8_t aid[URDOS_SCP03_AID_MAX];
    size_t aid_len;
    uint32_t challenges;
    uint8_t plain[URDOS_SCP03_COMMAND_MAX];
    size_t plain_len;
    uint8_t next[URDOS_SCP03_RESPONSE_MAX];
    size_t next_len;
    bool next_set;
    bool secured;
} test_card;

static int nibble(int c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* Hex with or without spaces. False for anything else, an odd count of digits, or more than `cap` octets. */
static bool from_hex(const char *text, uint8_t *out, size_t cap, size_t *len)
{
    int high = -1;

    *len = 0u;
    for (; *text != '\0'; text++) {
        int value = nibble((unsigned char)*text);

        if (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n') {
            continue;
        }
        if (value < 0) {
            return false;
        }
        if (high < 0) {
            high = value;
        } else {
            if (*len == cap) {
                return false;
            }
            out[(*len)++] = (uint8_t)((high << 4) | value);
            high = -1;
        }
    }
    return high < 0;
}

static void answer(const uint8_t *data, size_t len, urdos_sw sw)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        printf("%02X", data[i]);
    }
    printf("%04X\n", (unsigned)sw);
}

static void set_up(test_card *card)
{
    size_t k;
    size_t j;
    static const uint8_t lengths[KEY_SETS] = { 16u, 24u, 32u };

    memset(card, 0, sizeof(*card));
    for (k = 0u; k < KEY_SETS; k++) {
        card->versions[k] = (uint8_t)(0x30u + k);
        card->keys[k].len = lengths[k];
        for (j = 0u; j < lengths[k]; j++) {
            card->keys[k].enc[j] = (uint8_t)(0x00u + j % 16u);
            card->keys[k].mac[j] = (uint8_t)(0x10u + j % 16u);
            card->keys[k].dek[j] = (uint8_t)(0x20u + j % 16u);
        }
    }
    card->i = 0x70u;
    memcpy(card->aid, test_aid, sizeof(test_aid));
    card->aid_len = sizeof(test_aid);
}

/* INITIALIZE UPDATE as the owner of a channel has it: the key set by P1, the sequence counter, the challenge. */
static urdos_sw initialize_update(test_card *card, const uint8_t *apdu, size_t len, uint8_t *out, size_t *out_len)
{
    static const uint8_t diversification[URDOS_SCP03_DIVERSIFICATION] = { 0u };
    uint8_t challenge[URDOS_SHA256_LEN];
    uint8_t sequence[URDOS_SCP03_SEQUENCE] = { 0u, 0u, 0u };
    uint8_t count[4];
    size_t k = 0u;
    urdos_sw sw;

    *out_len = 0u;
    urdos_scp03_terminate(&card->channel);
    /* Table 7-2: Lc '08' ('10' in S16 mode, Amendment D v1.2); checked before the sequence counter is counted, so that a
     * malformed command spends no value. */
    if (len < 5u || (len != 5u + (size_t)apdu[4] && len != 6u + (size_t)apdu[4]) || apdu[4] != urdos_scp03_s_len(card->i)) {
        return URDOS_SW_WRONG_LENGTH;
    }
    /* Clause 7.1.1.4 and CIC v2.1 clause 5.7.2.2: P2 is always '00'. CIC clause 5.7.2.1: no Key Version Number above
     * '6F'. */
    if (apdu[3] != 0x00u || apdu[2] > 0x6Fu) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* Clause 7.1.1.3: zero is the first available key set; a version the card has not is referenced data not found. */
    if (apdu[2] != 0x00u) {
        while (k < KEY_SETS && card->versions[k] != apdu[2]) {
            k++;
        }
        if (k == KEY_SETS) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
    }
    if ((card->i & URDOS_SCP03_I_PSEUDO_RANDOM) != 0u) {
        sw = urdos_scp03_sequence_next(&card->sequences[k], sequence);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        if (!urdos_scp03_pseudo_challenge_s(&card->keys[k], urdos_scp03_s_len(card->i), card->sequences[k], card->aid,
                                            card->aid_len, challenge)) {
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
    } else {
        card->challenges++;
        count[0] = (uint8_t)(card->challenges >> 24);
        count[1] = (uint8_t)(card->challenges >> 16);
        count[2] = (uint8_t)(card->challenges >> 8);
        count[3] = (uint8_t)card->challenges;
        if (!urdos_sha256(count, sizeof(count), challenge)) {
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
    }
    card->current = (uint8_t)k;
    return urdos_scp03_initialize_update(&card->channel, &card->keys[k], card->i, card->versions[k], diversification, &apdu[5],
                                         apdu[4], challenge, sequence, out, URDOS_SCP03_RESPONSE_MAX, out_len);
}

/* One of the test commands, on the plain command. */
static urdos_sw test_command(test_card *card, const uint8_t *apdu, size_t len, uint8_t *out, size_t *out_len)
{
    /* Without a data field the pointer still points at something, for the calls that take a length of zero. */
    const uint8_t *data = (len > 5u) ? &apdu[5] : apdu;
    size_t lc = (len > 5u) ? apdu[4] : 0u;
    size_t wanted = ((size_t)apdu[2] << 8) | apdu[3];
    size_t i;

    *out_len = 0u;
    switch (apdu[1]) {
    case 0xE0u:
        memcpy(out, data, lc);
        *out_len = lc;
        return URDOS_SW_OK;
    case 0xE2u:
        if (!urdos_sha256(data, lc, out)) {
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
        *out_len = URDOS_SHA256_LEN;
        return URDOS_SW_OK;
    case 0xE4u:
    case 0xECu:
        if (wanted > URDOS_SCP03_RESPONSE_MAX
            || (apdu[1] == 0xE4u && wanted > urdos_scp03_response_room(&card->channel, URDOS_SCP03_RESPONSE_MAX))) {
            return URDOS_SW_WRONG_LENGTH;
        }
        for (i = 0u; i < wanted; i++) {
            out[i] = (uint8_t)(i * 7u + 1u);
        }
        *out_len = wanted;
        return URDOS_SW_OK;
    case 0xE6u:
        memcpy(out, data, lc);
        *out_len = lc;
        return (urdos_sw)wanted;
    case 0xE8u:
        memcpy(out, data, lc);
        if (!urdos_scp03_decrypt_sensitive(&card->keys[card->current], out, lc)) {
            return URDOS_SW_WRONG_LENGTH;
        }
        *out_len = lc;
        return URDOS_SW_OK;
    case URDOS_SCP03_INS_BEGIN_RMAC_SESSION:
        return urdos_scp03_begin_rmac(&card->channel, apdu[2], apdu[3], data, lc);
    case URDOS_SCP03_INS_END_RMAC_SESSION:
        return urdos_scp03_end_rmac(&card->channel, apdu[2], apdu[3], lc);
    default:
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
}

/* EA: a response longer than one APDU, in the buffer urdos_scp03_wrap_long needs, its head in front. */
static void long_response(test_card *card, const uint8_t *apdu)
{
    static uint8_t buffer[URDOS_SCP03_HEAD + LONG_MAX + URDOS_SCP03_BLOCK + URDOS_SCP03_MAC];
    size_t wanted = ((size_t)apdu[2] << 8) | apdu[3];
    size_t cap = sizeof(buffer) - URDOS_SCP03_HEAD;
    size_t i;
    urdos_sw sw = URDOS_SW_OK;

    if (wanted > LONG_MAX || wanted > urdos_scp03_response_room_long(&card->channel, cap)) {
        wanted = 0u;
        sw = URDOS_SW_WRONG_LENGTH;
    }
    for (i = 0u; i < wanted; i++) {
        buffer[URDOS_SCP03_HEAD + i] = (uint8_t)(i * 7u + 1u);
    }
    if (!urdos_scp03_wrap_long(&card->channel, buffer, &wanted, cap, sw)) {
        wanted = 0u;
        sw = URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    answer(&buffer[URDOS_SCP03_HEAD], wanted, sw);
}

static void command(test_card *card, uint8_t *apdu, size_t len)
{
    uint8_t out[URDOS_SCP03_RESPONSE_MAX];
    size_t out_len = 0u;
    urdos_sw sw;

    if (len < 4u) {
        answer(out, 0u, URDOS_SW_WRONG_LENGTH);
        return;
    }
    switch (urdos_scp03_command(&card->channel, card->secured, apdu, &len, &sw)) {
    case URDOS_SCP03_STEP_TRANSPORT:
        answer(out, 0u, URDOS_SW_CONDITIONS_NOT_SATISFIED);
        return;
    case URDOS_SCP03_STEP_INITIALIZE_UPDATE:
        /* The step is also SCP11's INTERNAL and MUTUAL AUTHENTICATE
         * ('88', '82' with P2), which this SCP03 card does not have. */
        if (apdu[1] != 0x50u) {
            answer(out, 0u, URDOS_SW_INS_NOT_SUPPORTED);
            return;
        }
        sw = initialize_update(card, apdu, len, out, &out_len);
        answer(out, out_len, sw);
        return;
    case URDOS_SCP03_STEP_ANSWERED:
        card->plain_len = 0u;
        card->next_set = false;
        answer(out, 0u, sw);
        return;
    case URDOS_SCP03_STEP_COMMAND:
    default:
        break;
    }
    memcpy(card->plain, apdu, len);
    card->plain_len = len;
    if (!card->next_set && len >= 4u && apdu[1] == 0xEAu) {
        long_response(card, apdu);
        return;
    }
    if (card->next_set) {
        memcpy(out, card->next, card->next_len);
        out_len = card->next_len;
    } else {
        sw = (len < 4u) ? URDOS_SW_WRONG_LENGTH : test_command(card, apdu, len, out, &out_len);
    }
    card->next_set = false;
    if (!urdos_scp03_wrap(&card->channel, out, &out_len, sizeof(out), sw)) {
        out_len = 0u;
        sw = URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    answer(out, out_len, sw);
}

int main(void)
{
    static char line[2u * LINE_MAX_OCTETS + 64u];
    static uint8_t octets[LINE_MAX_OCTETS];
    static test_card card;
    size_t len;

    set_up(&card);
    while (fgets(line, (int)sizeof(line), stdin) != NULL) {
        if (strncmp(line, "i ", 2u) == 0 && from_hex(&line[2], octets, 1u, &len) && len == 1u) {
            card.i = octets[0];
            printf("ok\n");
        } else if (strncmp(line, "aid ", 4u) == 0 && from_hex(&line[4], octets, URDOS_SCP03_AID_MAX, &len)) {
            memcpy(card.aid, octets, len);
            card.aid_len = len;
            printf("ok\n");
        } else if (strncmp(line, "seq ", 4u) == 0 && from_hex(&line[4], octets, 4u, &len) && len == 4u
                   && octets[0] >= 0x30u && octets[0] < 0x30u + KEY_SETS) {
            card.sequences[octets[0] - 0x30u] = ((uint32_t)octets[1] << 16) | ((uint32_t)octets[2] << 8) | octets[3];
            printf("ok\n");
        } else if (strncmp(line, "select", 6u) == 0) {
            urdos_scp03_terminate(&card.channel);
            printf("ok\n");
        } else if (strncmp(line, "level", 5u) == 0) {
            printf("%02X %02X\n", (unsigned)urdos_scp03_level(&card.channel), (unsigned)card.channel.state);
        } else if (strncmp(line, "next", 4u) == 0 && from_hex(&line[4], card.next, sizeof(card.next), &card.next_len)) {
            card.next_set = true;
            printf("ok\n");
        } else if (strncmp(line, "secured ", 8u) == 0 && (line[8] == '0' || line[8] == '1')) {
            card.secured = line[8] == '1';
            printf("ok\n");
        } else if (strncmp(line, "plain", 5u) == 0) {
            for (len = 0u; len < card.plain_len; len++) {
                printf("%02X", card.plain[len]);
            }
            printf("\n");
        } else if (from_hex(line, octets, URDOS_SCP03_COMMAND_MAX, &len) && len != 0u) {
            command(&card, octets, len);
        } else {
            printf("error\n");
        }
        fflush(stdout);
    }
    return EXIT_SUCCESS;
}
