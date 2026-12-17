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
 * UrdOS tests: SCP03 and SCP11 secure messaging in S16 mode (GP Amendment D v1.2 Table 5-1 b1, page 15; GP Amendment F
 * v1.4 Table 4-1 b7, page 23).
 *
 *  - tests/vectors/scp03_s16.inc: sessions pySim computes alone in S16 mode (tools/vectors/scp03_s16.py --write,
 *    pySim.global_platform.scp.SCP03 with s_mode=16): INITIALIZE UPDATE's response octet for octet (challenges and
 *    cryptograms of 16, "L" '0080' for the cryptograms and the pseudo-random challenge, clauses 6.2.2.1 to 6.2.2.3), the
 *    session keys, the host cryptogram, EXTERNAL AUTHENTICATE with Lc '20', and commands and responses with the C-MAC
 *    and the R-MAC of 16 (clauses 6.2.4 and 6.2.5). The same script opens S16 sessions on tests/scp03_card.c with pySim
 *    (meson test 'scp03 s16 pysim').
 *  - The refusals S16 adds: a host challenge of 8 ('6700', clause 7.1.1.5), EXTERNAL AUTHENTICATE with Lc '10', a C-MAC
 *    of 8, and the reverse in S8.
 *  - The card: a domain installed with '81' '03' '71' answers INITIALIZE UPDATE in S16 mode, its recognition data
 *    names "i" '71' for SCP03 and b7 for SCP11 (urdos_scp11_i_of), and S8 stays as it was for the MNO-SD.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/scp03.h"
#include "urdos/sd.h"
#include "urdos/sd_install.h"
#include "urdos/wipe.h"
#include "../core/src/sd_load.h"
#include "../core/src/sd_scp11.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

struct s16_step {
    const char *wrapped;
    const char *plain;
    const char *answer;
    unsigned sw;
    const char *sent;
};

struct s16_session {
    uint8_t kvn;
    uint8_t i;
    uint8_t level;
    const char *host_challenge;
    const char *card_challenge;
    const char *sequence;
    const char *initialize_update;
    const char *response;
    const char *s_enc;
    const char *s_mac;
    const char *s_rmac;
    const char *host_cryptogram;
    const char *external_authenticate;
    unsigned first;
    unsigned steps;
};

#include "vectors/scp03_s16.inc"

static const uint8_t TEST_AID[8] = { 0xF0u, 0x00u, 0x00u, 0x00u, 0x01u, 0x02u, 0x03u, 0x04u };
static const uint8_t NO_DIVERSIFICATION[URDOS_SCP03_DIVERSIFICATION] = { 0u };

static size_t hex(const char *text, uint8_t *bytes, size_t cap)
{
    size_t n = 0u;

    while (text[0] != '\0' && text[1] != '\0' && n < cap) {
        unsigned value = 0u;

        (void)sscanf(text, "%2x", &value);
        bytes[n++] = (uint8_t)value;
        text += 2;
    }
    return n;
}

static bool is_hex(const uint8_t *data, size_t len, const char *text)
{
    uint8_t expected[URDOS_SCP03_RESPONSE_MAX + 32u];
    size_t n = hex(text, expected, sizeof(expected));

    return n == len && strlen(text) == 2u * len && memcmp(data, expected, len) == 0;
}

/* The key sets of tools/vectors/scp03_pysim.py (pySim's unit tests): '30' AES-128, '31' AES-192, '32' AES-256. */
static void key_set(uint8_t kvn, urdos_scp03_keys *keys)
{
    uint8_t j;

    memset(keys, 0, sizeof(*keys));
    keys->len = (uint8_t)(16u + 8u * (kvn - 0x30u));
    for (j = 0u; j < keys->len; j++) {
        keys->enc[j] = (uint8_t)(0x00u + j % 16u);
        keys->mac[j] = (uint8_t)(0x10u + j % 16u);
        keys->dek[j] = (uint8_t)(0x20u + j % 16u);
    }
}

/* INITIALIZE UPDATE and EXTERNAL AUTHENTICATE of S16_SESSIONS[k] on `channel`, each held to pySim. */
static bool open_vector(size_t k, urdos_scp03 *channel)
{
    const struct s16_session *session = &S16_SESSIONS[k];
    urdos_scp03_keys keys;
    uint8_t host_challenge[URDOS_SCP03_CHALLENGE_MAX];
    uint8_t card_challenge[URDOS_SCP03_CHALLENGE_MAX];
    uint8_t challenge[URDOS_SCP03_CHALLENGE_MAX];
    uint8_t sequence[URDOS_SCP03_SEQUENCE];
    uint8_t derived[URDOS_SCP03_KEY_MAX];
    uint8_t command[URDOS_SCP03_COMMAND_MAX];
    uint8_t init[URDOS_SCP03_INIT_RESPONSE_MAX];
    size_t init_len = 0u;
    size_t len;
    bool ok = true;

    memset(channel, 0, sizeof(*channel));
    key_set(session->kvn, &keys);
    CHECK_EQ_U(hex(session->host_challenge, host_challenge, sizeof(host_challenge)), 16u);
    CHECK_EQ_U(hex(session->card_challenge, card_challenge, sizeof(card_challenge)), 16u);
    (void)hex(session->sequence, sequence, sizeof(sequence));
    /* Table 7-2: Lc '10' and the host challenge pySim sent. */
    len = hex(session->initialize_update, command, sizeof(command));
    CHECK(len == 22u && command[4] == 0x10u && memcmp(&command[5], host_challenge, 16u) == 0);
    if ((session->i & URDOS_SCP03_I_PSEUDO_RANDOM) != 0u) {
        /* Clause 6.2.2.1 in S16 mode: "L" '0080', 16 octets. */
        CHECK(urdos_scp03_pseudo_challenge_s(&keys, 16u, ((uint32_t)sequence[0] << 16) | ((uint32_t)sequence[1] << 8) | sequence[2],
                                             TEST_AID, sizeof(TEST_AID), challenge));
        CHECK(memcmp(challenge, card_challenge, 16u) == 0);
    }
    ok = urdos_scp03_initialize_update(channel, &keys, session->i, session->kvn, NO_DIVERSIFICATION, host_challenge, 16u, card_challenge,
                                       sequence, init, sizeof(init), &init_len) == URDOS_SW_OK;
    CHECK(ok);
    CHECK_EQ_U(init_len, (session->i & URDOS_SCP03_I_PSEUDO_RANDOM) != 0u ? 48u : 45u);
    CHECK(is_hex(init, init_len, session->response));
    CHECK(hex(session->s_enc, derived, sizeof(derived)) == keys.len && memcmp(channel->s_enc, derived, keys.len) == 0);
    CHECK(hex(session->s_mac, derived, sizeof(derived)) == keys.len && memcmp(channel->s_mac, derived, keys.len) == 0);
    CHECK((session->i & URDOS_SCP03_I_RMAC) == 0u ||
          (hex(session->s_rmac, derived, sizeof(derived)) == keys.len && memcmp(channel->s_rmac, derived, keys.len) == 0));
    CHECK(is_hex(channel->host_cryptogram, 16u, session->host_cryptogram));
    len = hex(session->external_authenticate, command, sizeof(command));
    CHECK(len == 37u && command[4] == 0x20u);
    ok = ok && urdos_scp03_external_authenticate(channel, command, len) == URDOS_SW_OK;
    CHECK(ok);
    CHECK_EQ_U(urdos_scp03_level(channel), URDOS_SCP03_AUTHENTICATED | session->level);
    urdos_wipe(&keys, sizeof(keys));
    return ok;
}

static void pysim_sessions(void)
{
    size_t k;
    unsigned played = 0u;

    /* Three key lengths at '01', '13', '33' with a pseudo-random challenge; '03', '00' and '11' with a random one. */
    CHECK_EQ_U(COUNT(S16_SESSIONS), 12u);
    for (k = 0u; k < COUNT(S16_SESSIONS); k++) {
        const struct s16_session *session = &S16_SESSIONS[k];
        urdos_scp03 channel;
        unsigned s;

        CHECK(urdos_scp03_i_valid(session->i) && urdos_scp03_s_len(session->i) == 16u);
        if (!open_vector(k, &channel)) {
            continue;
        }
        for (s = 0u; s < session->steps && session->first + s < COUNT(S16_STEPS); s++) {
            const struct s16_step *step = &S16_STEPS[session->first + s];
            uint8_t command[URDOS_SCP03_COMMAND_MAX];
            uint8_t data[URDOS_SCP03_RESPONSE_MAX];
            size_t len = hex(step->wrapped, command, sizeof(command));
            size_t data_len;

            CHECK_EQ_U(urdos_scp03_unwrap(&channel, command, &len), URDOS_SW_OK);
            CHECK(is_hex(command, len, step->plain));
            data_len = hex(step->answer, data, sizeof(data));
            CHECK(urdos_scp03_wrap(&channel, data, &data_len, sizeof(data), (urdos_sw)step->sw));
            CHECK(is_hex(data, data_len, step->sent));
            played++;
        }
        CHECK_EQ_U(urdos_scp03_level(&channel), URDOS_SCP03_AUTHENTICATED | session->level);
        urdos_scp03_terminate(&channel);
    }
    CHECK_EQ_U(played, (unsigned)COUNT(S16_STEPS));
    printf("scp03 s16: %u sessions of pySim (s_mode=16) replayed, %u commands and responses with a C-MAC and an R-MAC of 16\n",
           (unsigned)COUNT(S16_SESSIONS), played);
}

/* The lengths S16 changes, refused where a session of the other mode would take them. */
static void refusals(void)
{
    urdos_scp03 channel;
    urdos_scp03_keys keys;
    uint8_t challenge[32];
    uint8_t init[URDOS_SCP03_INIT_RESPONSE_MAX];
    uint8_t command[URDOS_SCP03_COMMAND_MAX];
    size_t init_len;
    size_t len;
    size_t n;
    unsigned i;

    memset(challenge, 0x5Au, sizeof(challenge));
    /* Table 5-1 b1 for every "i" the table allows: 8 in S8, 16 in S16. */
    for (i = 0u; i < 256u; i++) {
        CHECK_EQ_U(urdos_scp03_s_len((uint8_t)i), (i & 1u) != 0u ? 16u : 8u);
    }
    /* Clause 7.1.1.5: a host challenge of any length but the mode's is "Wrong length", in both modes, no session left. */
    for (n = 0u; n <= 20u; n++) {
        key_set(0x30u, &keys);
        memset(&channel, 0, sizeof(channel));
        CHECK_EQ_U(urdos_scp03_initialize_update(&channel, &keys, 0x71u, 0x30u, NO_DIVERSIFICATION, challenge, n, challenge, challenge, init,
                                                 sizeof(init), &init_len),
                   n == 16u ? URDOS_SW_OK : URDOS_SW_WRONG_LENGTH);
        CHECK_EQ_U(channel.state, n == 16u ? URDOS_SCP03_INITIATED : URDOS_SCP03_NONE);
        memset(&channel, 0, sizeof(channel));
        CHECK_EQ_U(urdos_scp03_initialize_update(&channel, &keys, 0x70u, 0x30u, NO_DIVERSIFICATION, challenge, n, challenge, challenge, init,
                                                 sizeof(init), &init_len),
                   n == 8u ? URDOS_SW_OK : URDOS_SW_WRONG_LENGTH);
    }
    /* No room for the 48 octets of S16 with the counter: refused, by one octet. */
    memset(&channel, 0, sizeof(channel));
    CHECK_EQ_U(urdos_scp03_initialize_update(&channel, &keys, 0x71u, 0x30u, NO_DIVERSIFICATION, challenge, 16u, challenge, challenge, init,
                                             47u, &init_len),
               URDOS_SW_EXEC_MEMORY_UNCHANGED);
    CHECK_EQ_U(urdos_scp03_initialize_update(&channel, &keys, 0x61u, 0x30u, NO_DIVERSIFICATION, challenge, 16u, challenge, challenge, init,
                                             45u, &init_len),
               URDOS_SW_OK);
    CHECK_EQ_U(init_len, 45u);
    /* The pseudo-random challenge of another length than 8 or 16. */
    for (n = 0u; n <= 32u; n++) {
        CHECK_EQ_U(urdos_scp03_pseudo_challenge_s(&keys, n, 1u, TEST_AID, sizeof(TEST_AID), challenge), n == 8u || n == 16u);
    }
    /* Table 7-5 in S16 mode: EXTERNAL AUTHENTICATE with Lc '10' (S8's, the cryptogram and C-MAC cut to 8) is '6700'. */
    CHECK(open_vector(0u, &channel));
    urdos_scp03_terminate(&channel);
    {
        const struct s16_session *session = &S16_SESSIONS[0];
        uint8_t host_challenge[16];
        uint8_t card_challenge[16];
        uint8_t sequence[3];
        uint8_t ea[37];

        key_set(session->kvn, &keys);
        (void)hex(session->host_challenge, host_challenge, sizeof(host_challenge));
        (void)hex(session->card_challenge, card_challenge, sizeof(card_challenge));
        (void)hex(session->sequence, sequence, sizeof(sequence));
        (void)hex(session->external_authenticate, ea, sizeof(ea));
        memset(&channel, 0, sizeof(channel));
        CHECK_EQ_U(urdos_scp03_initialize_update(&channel, &keys, session->i, session->kvn, NO_DIVERSIFICATION, host_challenge, 16u,
                                                 card_challenge, sequence, init, sizeof(init), &init_len),
                   URDOS_SW_OK);
        memcpy(command, ea, 5u);
        command[4] = 0x10u;
        memcpy(&command[5], &ea[5], 8u);
        memcpy(&command[13], &ea[21], 8u);
        CHECK_EQ_U(urdos_scp03_external_authenticate(&channel, command, 21u), URDOS_SW_WRONG_LENGTH);
        CHECK_EQ_U(channel.state, URDOS_SCP03_NONE);
        /* The host cryptogram's second half spoilt: '6300' (Table 7-7), all 16 octets are compared. */
        memset(&channel, 0, sizeof(channel));
        CHECK_EQ_U(urdos_scp03_initialize_update(&channel, &keys, session->i, session->kvn, NO_DIVERSIFICATION, host_challenge, 16u,
                                                 card_challenge, sequence, init, sizeof(init), &init_len),
                   URDOS_SW_OK);
        memcpy(command, ea, sizeof(ea));
        command[36] ^= 0x01u;
        CHECK_EQ_U(urdos_scp03_external_authenticate(&channel, command, sizeof(ea)), URDOS_SW_SECURITY_NOT_SATISFIED);
        urdos_wipe(&keys, sizeof(keys));
    }
    /* Clause 6.2.4 in S16 mode: a command with the C-MAC cut to 8 does not verify, a security error that aborts. */
    CHECK(open_vector(0u, &channel));
    len = hex(S16_STEPS[S16_SESSIONS[0].first + 4u].wrapped, command, sizeof(command));
    CHECK(len > 21u);
    command[4] = (uint8_t)(command[4] - 8u);
    len -= 8u;
    CHECK_EQ_U(urdos_scp03_unwrap(&channel, command, &len), URDOS_SW_SECURITY_NOT_SATISFIED);
    CHECK_EQ_U(channel.state, URDOS_SCP03_ABORTED);
    urdos_scp03_terminate(&channel);
    /* The last octet of a C-MAC of 16 spoilt: aborted (the whole MAC is compared, not its first 8). */
    CHECK(open_vector(0u, &channel));
    len = hex(S16_STEPS[S16_SESSIONS[0].first + 4u].wrapped, command, sizeof(command));
    command[len - 1u] ^= 0x01u;
    CHECK_EQ_U(urdos_scp03_unwrap(&channel, command, &len), URDOS_SW_SECURITY_NOT_SATISFIED);
    urdos_scp03_terminate(&channel);
    /* GPCS clause 11.1.5: 256 octets with an R-MAC of 16 leave 240, and 239 with R-ENCRYPTION (whole blocks and padding). */
    CHECK(open_vector(2u, &channel));
    CHECK_EQ_U(urdos_scp03_response_room(&channel, URDOS_SCP03_RESPONSE_MAX), 239u);
    CHECK_EQ_U(urdos_scp03_response_room_long(&channel, 1000u), 975u);
    urdos_scp03_terminate(&channel);
    CHECK(open_vector(11u, &channel));
    CHECK_EQ_U(urdos_scp03_response_room(&channel, URDOS_SCP03_RESPONSE_MAX), 240u);
    CHECK_EQ_U(urdos_scp03_response_room(&channel, 15u), 0u);
    urdos_scp03_terminate(&channel);
    printf("scp03 s16: '6700' for a host challenge of another length in each mode and for EXTERNAL AUTHENTICATE with Lc '10'; "
           "a C-MAC of 8, or 16 with its last octet spoilt, aborts; the response room with an R-MAC of 16\n");
}

/*
 * The card: a supplementary domain installed with '81' { '03' '71' } (CIC v2.1 Table 3-4; Amendment D v1.2 Table 5-1:
 * S16, pseudo-random, R-MAC and R-ENCRYPTION) takes the MNO-SD's key set '30'; INITIALIZE UPDATE with 8 octets is
 * '6700', with 16 it answers 48 octets with "i" '71' and the counter last; the recognition data names it; the MNO-SD
 * ('60') stays S8. INSTALL refuses an "i" with b2 set.
 */
/* The session's commands before step `until` replayed as pySim sent them, with their answers wrapped (pysim_sessions). */
static bool replay_until(size_t k, size_t until, urdos_scp03 *channel)
{
    size_t s;
    bool ok = true;

    for (s = S16_SESSIONS[k].first; s < until && ok; s++) {
        uint8_t command[URDOS_SCP03_COMMAND_MAX];
        uint8_t data[URDOS_SCP03_RESPONSE_MAX];
        size_t len = hex(S16_STEPS[s].wrapped, command, sizeof(command));
        size_t data_len;

        ok = urdos_scp03_unwrap(channel, command, &len) == URDOS_SW_OK;
        data_len = hex(S16_STEPS[s].answer, data, sizeof(data));
        ok = ok && urdos_scp03_wrap(channel, data, &data_len, sizeof(data), (urdos_sw)S16_STEPS[s].sw);
    }
    CHECK(ok);
    return ok;
}

/*
 * The whole-command and long-response paths in S16 mode, held to the single-command paths that the pySim sessions hold:
 * the first command of every session with a C-MAC through urdos_scp03_unwrap_whole (GPCS v2.4 clause 11.1.5.1: the
 * C-MAC of 16 at the end of the data field) gives the plain data field and the MAC chaining value urdos_scp03_unwrap
 * gives; its last octet spoilt aborts; then urdos_scp03_wrap_long against urdos_scp03_wrap at every length both take,
 * the same octets with an R-MAC of 16.
 */
static void whole_and_long(void)
{
    static uint8_t buf[URDOS_SCP03_WHOLE_HEAD + URDOS_SCP03_COMMAND_MAX];
    static uint8_t arena[URDOS_SCP03_HEAD + URDOS_SCP03_RESPONSE_MAX + URDOS_SCP03_BLOCK];
    size_t k;
    unsigned sessions = 0u;
    unsigned with_data = 0u;

    for (k = 0u; k < COUNT(S16_SESSIONS); k++) {
        urdos_scp03 single;
        urdos_scp03 whole;
        uint8_t command[URDOS_SCP03_COMMAND_MAX];
        uint8_t header[4];
        uint8_t data[URDOS_SCP03_RESPONSE_MAX + URDOS_SCP03_BLOCK];
        uint8_t plain[URDOS_SCP03_COMMAND_MAX];
        size_t plain_len;
        size_t expected;
        size_t step;
        size_t j;
        size_t len;
        size_t lc;
        size_t n;

        if ((S16_SESSIONS[k].level & URDOS_SCP03_C_MAC) == 0u) {
            continue;
        }
        if (!open_vector(k, &single) || !open_vector(k, &whole)) {
            continue;
        }
        /* The session's first command with a data field (the plain command longer than its header and Lc). */
        step = S16_SESSIONS[k].first;
        for (j = 0u; j < S16_SESSIONS[k].steps; j++) {
            if (hex(S16_STEPS[S16_SESSIONS[k].first + j].plain, plain, sizeof(plain)) > 5u) {
                step = S16_SESSIONS[k].first + j;
                break;
            }
        }
        plain_len = hex(S16_STEPS[step].plain, plain, sizeof(plain));
        expected = (plain_len > 5u) ? plain[4] : 0u;
        if (!replay_until(k, step, &single) || !replay_until(k, step, &whole)) {
            continue;
        }
        len = hex(S16_STEPS[step].wrapped, command, sizeof(command));
        CHECK(len > 5u);
        lc = (len > 5u) ? command[4] : 0u;
        CHECK(lc >= 16u && 5u + lc <= len);
        if (lc < 16u || 5u + lc > len) {
            continue;
        }
        memcpy(header, command, 4u);
        memcpy(&buf[URDOS_SCP03_WHOLE_HEAD], &command[5], lc);
        n = lc;
        CHECK_EQ_U(urdos_scp03_unwrap(&single, command, &len), URDOS_SW_OK);
        CHECK_EQ_U(urdos_scp03_unwrap_whole(&whole, header, buf, &n), URDOS_SW_OK);
        CHECK(n == expected && memcmp(&buf[URDOS_SCP03_WHOLE_HEAD], &plain[5], n) == 0);
        CHECK(expected == 0u || (len >= 5u + expected && memcmp(&command[5], &plain[5], expected) == 0));
        CHECK(header[0] == plain[0]);
        with_data += (expected != 0u) ? 1u : 0u;
        CHECK(memcmp(single.chaining, whole.chaining, URDOS_SCP03_BLOCK) == 0 && single.counter == whole.counter);
        /* The same command with the last octet of its C-MAC spoilt: the whole path compares all 16 and aborts. */
        {
            urdos_scp03 spoilt;

            if (open_vector(k, &spoilt) && replay_until(k, step, &spoilt)) {
                len = hex(S16_STEPS[step].wrapped, command, sizeof(command));
                memcpy(header, command, 4u);
                memcpy(&buf[URDOS_SCP03_WHOLE_HEAD], &command[5], lc);
                buf[URDOS_SCP03_WHOLE_HEAD + lc - 1u] ^= 0x01u;
                n = lc;
                CHECK_EQ_U(urdos_scp03_unwrap_whole(&spoilt, header, buf, &n), URDOS_SW_SECURITY_NOT_SATISFIED);
                CHECK_EQ_U(spoilt.state, URDOS_SCP03_ABORTED);
                urdos_scp03_terminate(&spoilt);
            }
        }
        for (n = 0u; n <= URDOS_SCP03_RESPONSE_MAX; n++) {
            urdos_scp03 short_form = single;
            urdos_scp03 long_form = single;
            uint8_t *buffer = &arena[sizeof(arena) - URDOS_SCP03_HEAD - sizeof(data)];
            size_t short_len = n;
            size_t long_len = n;
            bool short_ok;

            for (j = 0u; j < n; j++) {
                data[j] = (uint8_t)(n + j);
            }
            memcpy(&buffer[URDOS_SCP03_HEAD], data, n);
            short_ok = urdos_scp03_wrap(&short_form, data, &short_len, sizeof(data), URDOS_SW_OK);
            CHECK_EQ_U(urdos_scp03_wrap_long(&long_form, buffer, &long_len, sizeof(data), URDOS_SW_OK),
                       n <= urdos_scp03_response_room_long(&single, sizeof(data)));
            CHECK_EQ_U(short_ok, n <= urdos_scp03_response_room(&single, sizeof(data)));
            if (short_ok) {
                CHECK(long_len == short_len && memcmp(&buffer[URDOS_SCP03_HEAD], data, short_len) == 0);
                CHECK(memcmp(short_form.chaining, long_form.chaining, URDOS_SCP03_BLOCK) == 0);
                if ((single.level & URDOS_SCP03_R_MAC) != 0u) {
                    /* Clause 6.2.5: the R-MAC is 16 octets after the data (ciphered or not). */
                    CHECK(short_len >= 16u);
                }
            }
            urdos_scp03_terminate(&short_form);
            urdos_scp03_terminate(&long_form);
        }
        urdos_scp03_terminate(&single);
        urdos_scp03_terminate(&whole);
        sessions++;
    }
    CHECK(sessions >= 10u && with_data >= 10u);
    printf("scp03 s16: %u sessions (%u commands with data): the whole-command path gives what the single command gives, a spoilt last C-MAC octet aborts it; "
           "the long response equals the short one at every length both take\n", sessions, with_data);
}

static urdos_sw install(const char *hex_data)
{
    uint8_t data[64];
    uint8_t answer_buf[URDOS_RESPONSE_MAX];
    urdos_command cmd;
    urdos_response resp;
    urdos_sd_call call;
    size_t len = hex_bytes(hex_data, data, sizeof(data));
    urdos_sw sw;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = 0xE6u;
    cmd.p1 = 0x0Cu;
    cmd.has_p3 = true;
    cmd.p3 = (uint8_t)len;
    cmd.data = data;
    cmd.data_len = (uint16_t)len;
    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP80;
    call.key_version = 0x02u;
    call.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    call.response_room = URDOS_RESPONSE_MAX;
    resp.buf = answer_buf;
    resp.len = 0u;
    test_work_begins();
    sw = urdos_sd_install(&card, &call, &cmd, &resp);
    test_work_ends();
    return sw;
}

static void card_domain(void)
{
    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS);
    CHECK_EQ_U(install("07A0000001515350" "08A000000151535041" "08" "A00000015100000E" "0180" "06C904810203" "73" "00"), 0x6A80u);
    CHECK_EQ_U(install("07A0000001515350" "08A000000151535041" "08" "A00000015100000D" "0180" "06C904810203" "71" "00"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040008" "A00000015100000D") & 0xFF00u, 0x6100u);
    /* Table 7-2: Lc '08' in S16 mode is "Wrong length", nothing counted. */
    CHECK_EQ_U(run_hex("8050000008" "0102030405060708"), 0x6700u);
    CHECK_EQ_U(run_hex("8050000010" "0102030405060708090A0B0C0D0E0F10"), 0x6130u);
    CHECK_EQ_U(run_hex("00C0000030"), 0x9000u);
    CHECK(out_len == 50u && out[10] == 0x30u && out[11] == 0x03u && out[12] == 0x71u);
    CHECK(out[45] == 0x00u && out[46] == 0x00u && out[47] == 0x01u);
    /* Clause 6.2.2.1 in S16 mode: the card challenge is the 16 octets of "L" '0080' under the borrowed set's Key-ENC, over
     * the counter '000001' and the domain's AID. */
    {
        static const uint8_t aid[8] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x00u, 0x00u, 0x0Du };
        urdos_sd_keyset set;
        urdos_scp03_keys keys;
        uint8_t challenge[16];

        memset(&keys, 0, sizeof(keys));
        CHECK(urdos_sd_keyset_read(card.fs, 0u, 0x30u, &set));
        keys.len = set.keys[0].len;
        memcpy(keys.enc, set.keys[0].data, keys.len);
        memcpy(keys.mac, set.keys[1].data, keys.len);
        memcpy(keys.dek, set.keys[2].data, keys.len);
        CHECK(urdos_scp03_pseudo_challenge_s(&keys, 16u, 1u, aid, sizeof(aid), challenge));
        CHECK(memcmp(&out[13], challenge, 16u) == 0);
        urdos_wipe(&set, sizeof(set));
        urdos_wipe(&keys, sizeof(keys));
    }
    /* EXTERNAL AUTHENTICATE at '01' with S8's Lc '10' right after INITIALIZE UPDATE: '6700' (Table 7-5), the session gone. */
    CHECK_EQ_U(run_hex("8050000010" "0102030405060708090A0B0C0D0E0F10"), 0x6130u);
    CHECK_EQ_U(run_hex("8482010010" "00000000000000000000000000000000"), 0x6700u);
    CHECK(urdos_domain_session_of(&card, 0u) == NULL || urdos_scp03_level(urdos_domain_session_of(&card, 0u)) == 0u);
    /*
     * The session opened in S16 mode: EXTERNAL AUTHENTICATE with Lc '20', the host cryptogram of 16 and all 16 octets of
     * the C-MAC over the zero chaining value (clause 6.2.3; the keys and cryptogram as the card holds them, the derivations
     * held to pySim above); then GET DATA 'E0' with a C-MAC of 16 over the full MAC chaining value (clause 6.2.4).
     */
    CHECK_EQ_U(run_hex("8050000010" "0102030405060708090A0B0C0D0E0F10"), 0x6130u);
    {
        urdos_scp03 *session = urdos_domain_session_of(&card, 0u);
        uint8_t ea[37] = { 0x84u, 0x82u, 0x01u, 0x00u, 0x20u };
        uint8_t get[22] = { 0x84u, 0xCAu, 0x00u, 0xE0u, 0x10u };
        uint8_t input[URDOS_SCP03_BLOCK + 21u];
        uint8_t mac[URDOS_SCP03_BLOCK];
        unsigned sw;

        CHECK(session != NULL);
        if (session != NULL) {
            memcpy(&ea[5], session->host_cryptogram, 16u);
            memset(input, 0, URDOS_SCP03_BLOCK);
            memcpy(&input[URDOS_SCP03_BLOCK], ea, 21u);
            CHECK(urdos_aes_cmac(session->s_mac, session->key_len, input, sizeof(input), mac, sizeof(mac)));
            memcpy(&ea[21], mac, 16u);
            CHECK_EQ_U(run(ea, sizeof(ea)), 0x9000u);
            CHECK_EQ_U(urdos_scp03_level(session), URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
            memcpy(input, mac, URDOS_SCP03_BLOCK);
            memcpy(&input[URDOS_SCP03_BLOCK], get, 5u);
            CHECK(urdos_aes_cmac(session->s_mac, session->key_len, input, URDOS_SCP03_BLOCK + 5u, mac, sizeof(mac)));
            memcpy(&get[5], mac, 16u);
            get[21] = 0x00u;
            sw = run(get, sizeof(get));
            CHECK_EQ_U(sw & 0xFF00u, 0x6100u);
            /* The same command again (its C-MAC now over a stale chaining value): a security error. */
            CHECK_EQ_U(run(get, sizeof(get)), 0x6982u);
        }
    }
    /* GET DATA '66' after a new selection: SCP03's OID { 1 2 840 114283 4 3 } with "i" '71' (GPCS v2.4 Table H-1); the
     * domain has no SCP11 key, so no SCP11 entry and no b7. */
    CHECK_EQ_U(run_hex("00A4040008" "A00000015100000D") & 0xFF00u, 0x6100u);
    {
        static const uint8_t scp03_71[9] = { 0x2Au, 0x86u, 0x48u, 0x86u, 0xFCu, 0x6Bu, 0x04u, 0x03u, 0x71u };
        char get[16];
        unsigned sw = run_hex("80CA006600");
        size_t at;
        bool found = false;

        CHECK_EQ_U(sw & 0xFF00u, 0x6C00u);
        (void)snprintf(get, sizeof(get), "80CA0066%02X", sw & 0xFFu);
        CHECK_EQ_U(run_hex(get), 0x9000u);
        for (at = 0u; at + sizeof(scp03_71) <= out_len; at++) {
            found = found || memcmp(&out[at], scp03_71, sizeof(scp03_71)) == 0;
        }
        CHECK(found);
    }
    CHECK_EQ_U(urdos_scp11_i_of(card.fs, false, 0u), urdos_scp11_i(card.fs, 0u));
    /* The MNO-SD, '60': S8, Lc '08' and 29 octets. */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(run_hex("8050300010" "0102030405060708090A0B0C0D0E0F10"), 0x6700u);
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    printf("scp03 s16: a domain of \"i\" '71' answers INITIALIZE UPDATE in S16 mode (48 octets, '6700' for a host challenge of "
           "8), EXTERNAL AUTHENTICATE with Lc '10' '6700'; '73' refused at INSTALL; the MNO-SD stays S8\n");
}

void test_scp03_s16(void)
{
    pysim_sessions();
    refusals();
    whole_and_long();
    card_domain();
}
