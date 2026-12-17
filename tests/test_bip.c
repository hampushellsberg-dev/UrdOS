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
 * UrdOS tests: the commands of the Bearer Independent Protocol (core/src/bip.c, TS 102 223 v18.3 clauses
 * 6.4.27 to 6.4.31) and the BIP echo, the test application of the host port (ports/host/echo.c).
 *
 * The terminal here answers as the recorded polling terminal does: its answers are those of the recorded echo
 * (tests/replay/echo_poll.trace), and every other way an echo can end is the same exchange with one answer
 * changed, in the forms that terminal and TS 102 223 give them.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "echo.h"
#include "internal.h"
#include "urdos/cat.h"
#include "support.h"

#define BIP_APP 0x21u
/* The rig's Device identities in a TERMINAL RESPONSE: terminal to UICC, the flag clear. */
#define TERMINAL_TO_UICC "02028281"
/* The rig's Bearer description (the flag cleared) and Buffer size, as the command carried them. */
#define BEARER_BUFFER "350702030403041F02390203E8"

static const urdos_toolkit_application bip_app = { BIP_APP, NULL, 0u, 0u, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
static const urdos_toolkit_application *const bip_apps[] = { &bip_app, NULL };
static const urdos_toolkit_application *const *default_apps;

static void use(const urdos_toolkit_application *const *apps)
{
    if (default_apps == NULL) {
        default_apps = urdos_toolkit_applications;
    }
    fresh();
    urdos_echo_reset();
    urdos_toolkit_applications = apps;
}

static void done(void)
{
    urdos_toolkit_applications = default_apps;
}

/* The bytes of the echo from at for count, as hex; one of them changed when wrong is that offset. */
static void payload_hex(char *text, size_t cap, uint16_t at, uint16_t count, int wrong)
{
    uint16_t i;
    size_t n = 0u;

    text[0] = '\0';
    for (i = 0u; i < count && n + 3u < cap; i++) {
        unsigned byte = (at + i == 0u) ? 0x45u : (unsigned)(at + i);

        if ((int)(at + i) == wrong) {
            byte ^= 0x01u;
        }
        n += (size_t)snprintf(text + n, cap - n, "%02X", byte);
    }
}

/* A TERMINAL RESPONSE as the rig sends it: the card's Command details, the rig's Device identities, a result and objects (hex). */
static unsigned respond(const char *details, const char *result, const char *objects)
{
    char text[700];
    size_t len = (strlen(details) + strlen(TERMINAL_TO_UICC) + strlen(result) + strlen(objects)) / 2u;

    snprintf(text, sizeof(text), "80 14 00 00 %02X %s %s %s %s", (unsigned)len, details, TERMINAL_TO_UICC, result, objects);
    return run_hex(text);
}

/* An Event download as the rig sends it: the value of the 'D6' object (hex). */
static unsigned envelope(const char *value)
{
    char text[300];
    size_t n = strlen(value) / 2u;

    snprintf(text, sizeof(text), "80 C2 00 00 %02X D6 %02X %s", (unsigned)(n + 2u), (unsigned)n, value);
    return run_hex(text);
}

/* Location status with the rig's tag '9B' and, at normal service, its default location (clause 7.5.4). */
static unsigned location(uint8_t status)
{
    char value[64];

    snprintf(value, sizeof(value), "190103%s9B01%02X%s", TERMINAL_TO_UICC, (unsigned)status,
             (status == 0x00u) ? "130700F11000010001" : "");
    return envelope(value);
}

/* FETCH what the status word announces: true when it is this command (hex). */
static bool fetched(unsigned sw, const char *command)
{
    char text[32];

    if ((sw & 0xFF00u) != 0x9100u) {
        return false;
    }
    snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
    return run_hex(text) == 0x9000u && data_is(command);
}

/* The command a channel's step issues: number, type, qualifier, objects (hex). */
static void channel_command(char *text, size_t cap, unsigned number, unsigned type, unsigned qualifier, const char *objects)
{
    /* Command details (5 bytes), Device identities UICC to channel 1 (4), the objects. */
    size_t len = 9u + strlen(objects) / 2u;

    snprintf(text, cap, "D0%s%02X8103%02X%02X%02X82028121%s", (len >= 0x80u) ? "81" : "", (unsigned)len, number, type,
             qualifier, objects);
}

static void details(char *text, size_t cap, unsigned number, unsigned type, unsigned qualifier)
{
    snprintf(text, cap, "8103%02X%02X%02X", number, type, qualifier);
}

static const urdos_echo_state *echo(void)
{
    return urdos_echo_now();
}

/* ---- the steps of the recorded echo, each ending where the next answer is the terminal's ---- */

#define OPEN "D022810302400182028182350702030403041F02390203E83C03021E613E05217F00000A"
#define STATUS "D009810303440082028182"

/* Profile, its list, normal service: the echo's OPEN CHANNEL fetched. */
static void open_fetched(void)
{
    use(urdos_echo_applications);
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9110);
    CHECK(fetched(0x9110, "D00E810301050082028182990303090A"));
    CHECK_EQ_U(respond("8103010500", "030100", ""), 0x9000);
    CHECK(fetched(location(0x00), OPEN));
}

static void status_fetched(void)
{
    open_fetched();
    CHECK(fetched(respond("8103024001", "030100", "38028100" BEARER_BUFFER), STATUS));
}

static void send_fetched(void)
{
    char data[200];
    char command[300];

    status_fetched();
    payload_hex(data, sizeof(data), 0u, 64u, -1);
    snprintf(command, sizeof(command), "D04B810304430182028121B640%s", data);
    CHECK(fetched(respond("8103034400", "030100", "38028100"), command));
}

/* The SEND DATA answered as the rig answers it: the echo waits for Data available. */
static void awaiting(void)
{
    send_fetched();
    CHECK_EQ_U(respond("8103044301", "030100", "3701FF"), 0x9000);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_AWAITING);
}

/* Data available for the echo's channel, announcing n: the RECEIVE DATA of the number it asks for, fetched. */
static void receive_fetched(unsigned n, unsigned asked)
{
    char value[64];
    char command[64];
    char length[8];

    awaiting();
    snprintf(value, sizeof(value), "190109%s38028100" "3701%02X", TERMINAL_TO_UICC, n);
    snprintf(length, sizeof(length), "B701%02X", asked);
    channel_command(command, sizeof(command), 5u, 0x42u, 0x00u, length);
    CHECK(fetched(envelope(value), command));
}

/* The CLOSE CHANNEL with this number fetched and answered; the echo is done. */
static void closed(unsigned sw, unsigned number)
{
    char command[64];
    char d[16];

    channel_command(command, sizeof(command), number, 0x41u, 0x00u, "");
    CHECK(fetched(sw, command));
    details(d, sizeof(d), number, 0x41u, 0x00u);
    CHECK_EQ_U(respond(d, "030100", ""), 0x9000);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_DONE);
    CHECK_EQ_U(echo()->channel, 0);
}

/* ---- the whole echo, as the rig drove it ---- */
static void test_whole_echo(void)
{
    char data[200];
    char objects[300];

    receive_fetched(0x40u, 0x40u);
    payload_hex(data, sizeof(data), 0u, 64u, -1);
    snprintf(objects, sizeof(objects), "3640%s370100", data);
    closed(respond("8103054200", "030100", objects), 6u);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_EQUAL);
    CHECK_EQ_U(echo()->received, 64);
    CHECK_EQ_U(echo()->reads, 1);
    {
        char line[160];

        urdos_echo_describe(line, sizeof(line));
        CHECK(strcmp(line, "64 of 64 bytes back and equal") == 0);
    }
    done();
}

/* ---- OPEN CHANNEL ---- */
static void test_echo_open(void)
{
    static const struct {
        const char *result;
        uint8_t general;
        uint8_t additional;
    } refused[] = {
        /* The rig's refusals: a connect that failed, a network that refused (its ESM cause), the bearer. */
        { "03022000", 0x20, 0x00 }, { "030221A6", 0x21, 0xA6 }, { "03023A01", 0x3A, 0x01 }, { "03023A07", 0x3A, 0x07 },
        /* '0A' is no row of clause 8.12.11: the UICC reads it as '00'. */
        { "03023A0A", 0x3A, 0x00 },
    };
    size_t i;

    for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        open_fetched();
        /* Refused, the response still carries the Bearer description and the Buffer size, and no channel. */
        CHECK_EQ_U(respond("8103024001", refused[i].result, BEARER_BUFFER), 0x9000);
        CHECK_EQ_U(echo()->verdict, URDOS_ECHO_ENDED);
        CHECK_EQ_U(echo()->failed_at, URDOS_ECHO_OPENING);
        CHECK_EQ_U(echo()->general, refused[i].general);
        CHECK_EQ_U(echo()->additional, refused[i].additional);
        CHECK_EQ_U(echo()->step, URDOS_ECHO_DONE);
        done();
    }
    /* A channel whose link is not up (clause 8.56, bit 8): no echo, and the channel is closed. */
    open_fetched();
    closed(respond("8103024001", "030100", "38020100" BEARER_BUFFER), 3u);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_NO_LINK);
    CHECK_EQ_U(echo()->failed_at, URDOS_ECHO_OPENING);
    done();
    /* No Channel status, or channel 0 ("no channel available"): nothing to close. */
    open_fetched();
    CHECK_EQ_U(respond("8103024001", "030100", BEARER_BUFFER), 0x9000);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_NO_LINK);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_DONE);
    done();
    open_fetched();
    CHECK_EQ_U(respond("8103024001", "030100", "38028000" BEARER_BUFFER), 0x9000);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_NO_LINK);
    done();
    /* '07', performed with modification: a buffer of 63 is too small for the echo, one of 64 is not. */
    open_fetched();
    closed(respond("8103024001", "030107", "38028100" "350702030403041F02" "3902003F"), 3u);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_NO_LINK);
    done();
    open_fetched();
    CHECK(fetched(respond("8103024001", "030107", "38028100" "350702030403041F02" "39020040"), STATUS));
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_NONE);
    done();
    /* A Buffer size that is not two bytes says nothing the echo can trust. */
    open_fetched();
    closed(respond("8103024001", "030100", "38028100" "350702030403041F02" "390140"), 3u);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_NO_LINK);
    done();
}

/* ---- the Channel status event (clause 7.5.11) ---- */
static void test_echo_channel_status(void)
{
    char data[200];
    char objects[300];

    /* Link established, from a terminal that sends it with the next command waiting: nothing changes. */
    open_fetched();
    CHECK_EQ_U(respond("8103024001", "030100", "38028100" BEARER_BUFFER), 0x910B);
    CHECK_EQ_U(envelope("19010A" TERMINAL_TO_UICC "38028100"), 0x910B);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_STATUS);
    CHECK(fetched(0x910B, STATUS));
    payload_hex(data, sizeof(data), 0u, 64u, -1);
    snprintf(objects, sizeof(objects), "D04B810304430182028121B640%s", data);
    CHECK(fetched(respond("8103034400", "030100", "38028100"), objects));
    CHECK_EQ_U(respond("8103044301", "030100", "3701FF"), 0x9000);
    done();
    /* Link dropped (byte 2 '05') while the echo waits for its bytes: the channel is gone, nothing to close. */
    awaiting();
    CHECK_EQ_U(envelope("19010A" TERMINAL_TO_UICC "38020105"), 0x9000);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_DROPPED);
    CHECK_EQ_U(echo()->failed_at, URDOS_ECHO_AWAITING);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_DONE);
    CHECK_EQ_U(echo()->channel, 0);
    CHECK_EQ_U(card.proactive.state, URDOS_PROACTIVE_IDLE);
    done();
    /* A drop while the CLOSE CHANNEL after the verdict waits: the channel is gone, the first verdict stands. */
    {
        receive_fetched(0x40u, 0x40u);
        payload_hex(data, sizeof(data), 0u, 64u, -1);
        snprintf(objects, sizeof(objects), "3640%s370100", data);
        CHECK_EQ_U(respond("8103054200", "030100", objects), 0x910B);
        CHECK_EQ_U(envelope("19010A" TERMINAL_TO_UICC "38020105"), 0x910B);
        CHECK_EQ_U(echo()->verdict, URDOS_ECHO_EQUAL);
        CHECK_EQ_U(echo()->step, URDOS_ECHO_DONE);
        done();
    }
    /* Another channel's drop is not the echo's. */
    awaiting();
    CHECK_EQ_U(envelope("19010A" TERMINAL_TO_UICC "38020205"), 0x9000);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_AWAITING);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_NONE);
    done();
}

/* ---- GET CHANNEL STATUS and SEND DATA ---- */
static void test_echo_status_and_send(void)
{
    /* GET CHANNEL STATUS that names no channel of the echo with its link up. */
    status_fetched();
    closed(respond("8103034400", "030100", "38020100"), 4u);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_NO_LINK);
    CHECK_EQ_U(echo()->failed_at, URDOS_ECHO_STATUS);
    done();
    status_fetched();
    closed(respond("8103034400", "030100", "38028200"), 4u);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_NO_LINK);
    done();
    /* Two channels in the answer: the echo's is the second. */
    status_fetched();
    CHECK_EQ_U(respond("8103034400", "030100", "38028200" "38028100"), 0x914D);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_SENDING);
    done();
    /* SEND DATA refused as the rig refuses a transfer that never left it: '3A 07', no Channel data length. */
    send_fetched();
    closed(respond("8103044301", "03023A07", ""), 5u);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_ENDED);
    CHECK_EQ_U(echo()->failed_at, URDOS_ECHO_SENDING);
    CHECK_EQ_U(echo()->general, 0x3A);
    CHECK_EQ_U(echo()->additional, 0x07);
    done();
}

/* ---- RECEIVE DATA ---- */
static void test_echo_receive(void)
{
    char data[200];
    char objects[300];
    char command[64];
    unsigned i;

    /* '02', performed with missing information: half of it, 32 bytes left; the echo reads them. */
    receive_fetched(0x40u, 0x40u);
    payload_hex(data, sizeof(data), 0u, 32u, -1);
    snprintf(objects, sizeof(objects), "3620%s370120", data);
    channel_command(command, sizeof(command), 6u, 0x42u, 0x00u, "B70120");
    CHECK(fetched(respond("8103054200", "030102", objects), command));
    payload_hex(data, sizeof(data), 32u, 32u, -1);
    snprintf(objects, sizeof(objects), "3620%s370100", data);
    closed(respond("8103064200", "030100", objects), 7u);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_EQUAL);
    CHECK_EQ_U(echo()->reads, 2);
    done();
    /* The rig's answer with nothing there yet: '00', no Channel data, '37 01 00'. The echo waits for the next event. */
    receive_fetched(0x40u, 0x40u);
    CHECK_EQ_U(respond("8103054200", "030100", "370100"), 0x9000);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_AWAITING);
    channel_command(command, sizeof(command), 6u, 0x42u, 0x00u, "B70140");
    CHECK(fetched(envelope("190109" TERMINAL_TO_UICC "38028100" "370140"), command));
    payload_hex(data, sizeof(data), 0u, 64u, -1);
    snprintf(objects, sizeof(objects), "3640%s370100", data);
    closed(respond("8103064200", "030100", objects), 7u);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_EQUAL);
    done();
    /* 'FF', more than 255 waiting: the echo asks for what it still lacks. Fewer than it lacks: what waits. */
    receive_fetched(0xFFu, 0x40u);
    done();
    receive_fetched(0x10u, 0x10u);
    done();
    /* Data available while the echo does not wait for it (its GET CHANNEL STATUS fetched, not yet answered): nothing changes. */
    status_fetched();
    CHECK_EQ_U(envelope("190109" TERMINAL_TO_UICC "38028100" "370140"), 0x9000);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_STATUS);
    CHECK(echo()->issued);
    done();
    /* Another Location status of normal service during an echo is no new echo. */
    awaiting();
    CHECK_EQ_U(location(0x00), 0x9000);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_AWAITING);
    CHECK_EQ_U(echo()->channel, 1);
    done();
    /* Data available for another channel, or of no bytes: not the echo's. */
    awaiting();
    CHECK_EQ_U(envelope("190109" TERMINAL_TO_UICC "38028200" "370140"), 0x9000);
    CHECK_EQ_U(envelope("190109" TERMINAL_TO_UICC "38028100" "370100"), 0x9000);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_AWAITING);
    done();
    /* A byte that differs. */
    receive_fetched(0x40u, 0x40u);
    payload_hex(data, sizeof(data), 0u, 64u, 10);
    snprintf(objects, sizeof(objects), "3640%s370100", data);
    closed(respond("8103054200", "030100", objects), 6u);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_DIFFERENT);
    CHECK_EQ_U(echo()->received, 10);
    done();
    /* More than was sent: 65 bytes, or all 64 and more said to wait. */
    receive_fetched(0x40u, 0x40u);
    payload_hex(data, sizeof(data), 0u, 64u, -1);
    snprintf(objects, sizeof(objects), "3641%s00370100", data);
    closed(respond("8103054200", "030100", objects), 6u);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_LONG);
    done();
    receive_fetched(0x40u, 0x40u);
    snprintf(objects, sizeof(objects), "3640%s370105", data);
    closed(respond("8103054200", "030100", objects), 6u);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_LONG);
    done();
    /* A byte at a time: after URDOS_ECHO_READS reads the echo gives up. */
    receive_fetched(0x40u, 0x40u);
    for (i = 0u; i < URDOS_ECHO_READS; i++) {
        char d[16];
        char want[16];
        unsigned sw;

        payload_hex(data, sizeof(data), (uint16_t)i, 1u, -1);
        snprintf(objects, sizeof(objects), "3601%s3701%02X", data, 63u - i);
        details(d, sizeof(d), 5u + i, 0x42u, 0x00u);
        sw = respond(d, "030100", objects);
        if (i + 1u < URDOS_ECHO_READS) {
            snprintf(want, sizeof(want), "B701%02X", 63u - i);
            channel_command(command, sizeof(command), 6u + i, 0x42u, 0x00u, want);
            CHECK(fetched(sw, command));
        } else {
            closed(sw, 6u + i);
        }
    }
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_SHORT);
    CHECK_EQ_U(echo()->received, URDOS_ECHO_READS);
    done();
}

/* ---- when the echo does not start, and outcomes that are no answer ---- */
static void test_echo_start_and_ends(void)
{
    char profile[128];

    /* Limited service ('01'): no echo yet; normal service: the echo opens. */
    use(urdos_echo_applications);
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9110);
    CHECK(fetched(0x9110, "D00E810301050082028182990303090A"));
    CHECK_EQ_U(respond("8103010500", "030100", ""), 0x9000);
    CHECK_EQ_U(location(0x01), 0x9000);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_WAITING);
    CHECK(fetched(location(0x00), OPEN));
    done();
    /* A profile without Data available (byte 6 bit 3): the list leaves it out, and the echo cannot wait for its bytes. */
    use(urdos_echo_applications);
    test_profile_with(profile, sizeof(profile), 6u, 0x04u, 0x00u);
    CHECK_EQ_U(run_hex(profile), 0x910F);
    CHECK(fetched(0x910F, "D00D8103010500820281829902030A"));
    CHECK_EQ_U(respond("8103010500", "030100", ""), 0x9000);
    CHECK_EQ_U(location(0x00), 0x9000);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_CANNOT);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_DONE);
    done();
    /* A profile without OPEN CHANNEL (byte 12 bit 1): the echo's command is not issued. */
    use(urdos_echo_applications);
    test_profile_with(profile, sizeof(profile), 12u, 0x01u, 0x00u);
    CHECK_EQ_U(run_hex(profile), 0x9110);
    CHECK(fetched(0x9110, "D00E810301050082028182990303090A"));
    CHECK_EQ_U(respond("8103010500", "030100", ""), 0x9000);
    CHECK_EQ_U(location(0x00), 0x9000);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_CANNOT);
    CHECK_EQ_U(echo()->failed_at, URDOS_ECHO_OPENING);
    done();
    /* A TERMINAL RESPONSE not understood ('6F 00', another command number): the echo ends there. */
    open_fetched();
    CHECK_EQ_U(respond("8103094001", "030100", "38028100" BEARER_BUFFER), 0x6F00);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_ENDED);
    CHECK_EQ_U(echo()->kind, URDOS_OUTCOME_NOT_UNDERSTOOD);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_DONE);
    done();
    /* None at all: the card stops waiting after URDOS_PROACTIVE_PATIENCE commands. */
    {
        unsigned i;

        open_fetched();
        for (i = 0u; i < URDOS_PROACTIVE_PATIENCE; i++) {
            (void)run_hex("80 F2 00 0C 00");
        }
        CHECK_EQ_U(echo()->verdict, URDOS_ECHO_ENDED);
        CHECK_EQ_U(echo()->kind, URDOS_OUTCOME_UNANSWERED);
        CHECK_EQ_U(echo()->step, URDOS_ECHO_DONE);
        done();
    }
    /*
     * A TERMINAL PROFILE between the FETCH of the echo's OPEN CHANNEL and its TERMINAL RESPONSE: the echo starts over,
     * and the answer to the command of the session before is not taken for one of the new session's (review, 11:30).
     */
    open_fetched();
    CHECK_EQ_U(run_profile(TEST_MAXIMAL_PROFILE), 0x9000);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_WAITING);
    CHECK_EQ_U(respond("8103024001", "030100", "38028100" BEARER_BUFFER), 0x9110);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_WAITING);
    CHECK_EQ_U(echo()->verdict, URDOS_ECHO_NONE);
    CHECK_EQ_U(echo()->channel, 0);
    done();
    /* A new TERMINAL PROFILE: a new CAT session of the terminal, and the echo starts over. */
    awaiting();
    CHECK_EQ_U(run_hex(TEST_MAXIMAL_PROFILE), 0x9110);
    CHECK_EQ_U(echo()->step, URDOS_ECHO_WAITING);
    CHECK_EQ_U(echo()->channel, 0);
    done();
}

/* ---- the five commands, each with its bits of the profile (clause 5.2) ---- */
static unsigned issue_and_fetch(int which, uint8_t channel, uint16_t len, const char *profile)
{
    static const uint8_t address[4] = { 192u, 0u, 2u, 4u };
    uint8_t data[260];
    bool issued = false;

    use(bip_apps);
    memset(data, 0xA5, sizeof(data));
    if (run_profile(profile) != 0x9000) {
        return 0u;
    }
    switch (which) {
    case 0:
        issued = urdos_cat_open_channel(&card, BIP_APP, URDOS_CAT_TRANSPORT_TCP_CLIENT_REMOTE, address, 443u, len);
        break;
    case 1:
        issued = urdos_cat_open_channel(&card, BIP_APP, URDOS_CAT_TRANSPORT_UDP_CLIENT_REMOTE, address, 53u, len);
        break;
    case 2:
        issued = urdos_cat_send_data(&card, BIP_APP, channel, data, len);
        break;
    case 3:
        issued = urdos_cat_receive_data(&card, BIP_APP, channel, (uint8_t)len);
        break;
    case 4:
        issued = urdos_cat_close_channel(&card, BIP_APP, channel);
        break;
    default:
        issued = urdos_cat_get_channel_status(&card, BIP_APP);
        break;
    }
    return issued ? (unsigned)card.proactive.len : 0u;
}

static void test_bip_builders(void)
{
    static const struct {
        int which;
        unsigned byte, bit;
    } needs[] = {
        { 0, 12, 1 }, { 0, 13, 2 }, { 0, 17, 1 }, { 1, 12, 1 }, { 1, 13, 2 }, { 1, 17, 2 },
        { 2, 12, 4 }, { 3, 12, 3 }, { 4, 12, 2 }, { 5, 12, 5 },
    };
    char profile[128];
    size_t i;

    /* The applications of the default build: none (core/src/toolkit.c), the echo only in its variant of the host port. */
    CHECK(default_apps == NULL ? urdos_toolkit_applications[0] == NULL : default_apps[0] == NULL);

    /* The bytes of each, after the maximal profile and the OS's own event list: the command number 2. */
    CHECK_EQ_U(issue_and_fetch(0, 0u, 1000u, TEST_MAXIMAL_PROFILE), 0x24);
    CHECK(fetched(0x9124, "D022810302400182028182350702030403041F02390203E83C030201BB3E0521C0000204"));
    done();
    CHECK_EQ_U(issue_and_fetch(1, 0u, 1500u, TEST_MAXIMAL_PROFILE), 0x24);
    CHECK(fetched(0x9124, "D022810302400182028182350702030403041F02390205DC3C030100353E0521C0000204"));
    done();
    CHECK_EQ_U(issue_and_fetch(2, 7u, 3u, TEST_MAXIMAL_PROFILE), 0x10);
    CHECK(fetched(0x9110, "D00E810302430182028127B603A5A5A5"));
    done();
    CHECK_EQ_U(issue_and_fetch(3, 1u, 237u, TEST_MAXIMAL_PROFILE), 0x0E);
    CHECK(fetched(0x910E, "D00C810302420082028121B701ED"));
    done();
    CHECK_EQ_U(issue_and_fetch(4, 2u, 0u, TEST_MAXIMAL_PROFILE), 0x0B);
    CHECK(fetched(0x910B, "D009810302410082028122"));
    done();
    CHECK_EQ_U(issue_and_fetch(5, 0u, 0u, TEST_MAXIMAL_PROFILE), 0x0B);
    CHECK(fetched(0x910B, "D009810302440082028182"));
    done();

    /* Each bit a command needs: without it, no command. */
    for (i = 0; i < sizeof(needs) / sizeof(needs[0]); i++) {
        test_profile_with(profile, sizeof(profile), needs[i].byte, 1u << (needs[i].bit - 1u), 0u);
        CHECK_EQ_U(issue_and_fetch(needs[i].which, 1u, 16u, profile), 0);
        done();
    }
    /* OPEN CHANNEL to a terminal of no channel (byte 13 bits 6 to 8 at 0), and of one. */
    test_profile_with(profile, sizeof(profile), 13u, 0xE0u, 0x00u);
    CHECK_EQ_U(issue_and_fetch(0, 0u, 1000u, profile), 0);
    done();
    test_profile_with(profile, sizeof(profile), 13u, 0xE0u, 0x20u);
    CHECK(issue_and_fetch(0, 0u, 1000u, profile) != 0u);
    done();
    /* The field is three bits: two channels, four. */
    test_profile_with(profile, sizeof(profile), 13u, 0xE0u, 0x40u);
    CHECK(issue_and_fetch(0, 0u, 1000u, profile) != 0u);
    done();
    test_profile_with(profile, sizeof(profile), 13u, 0xE0u, 0x80u);
    CHECK(issue_and_fetch(0, 0u, 1000u, profile) != 0u);
    done();
    /* No buffer, a transport clause 6.6.27.2 does not allow ('03', TCP in server mode). */
    CHECK_EQ_U(issue_and_fetch(0, 0u, 0u, TEST_MAXIMAL_PROFILE), 0);
    done();
    {
        static const uint8_t address[4] = { 192u, 0u, 2u, 4u };

        use(bip_apps);
        CHECK_EQ_U(run_profile(TEST_MAXIMAL_PROFILE), 0x9000);
        CHECK(!urdos_cat_open_channel(&card, BIP_APP, 0x03u, address, 443u, 1000u));
        /* An owner that is no application of the build, and a command while the slot is taken. */
        CHECK(!urdos_cat_open_channel(&card, 0x99u, URDOS_CAT_TRANSPORT_TCP_CLIENT_REMOTE, address, 443u, 1000u));
        CHECK(!urdos_cat_get_channel_status(&card, 0x99u));
        CHECK(urdos_cat_get_channel_status(&card, BIP_APP));
        CHECK(!urdos_cat_get_channel_status(&card, BIP_APP));
        done();
    }
    /* A channel is 1 to 7 (clause 8.7). */
    CHECK_EQ_U(issue_and_fetch(2, 0u, 3u, TEST_MAXIMAL_PROFILE), 0);
    done();
    CHECK_EQ_U(issue_and_fetch(2, 8u, 3u, TEST_MAXIMAL_PROFILE), 0);
    done();
    CHECK_EQ_U(issue_and_fetch(3, 0u, 3u, TEST_MAXIMAL_PROFILE), 0);
    done();
    CHECK_EQ_U(issue_and_fetch(4, 8u, 0u, TEST_MAXIMAL_PROFILE), 0);
    done();
    /* Nothing to send, nothing to ask for. */
    CHECK_EQ_U(issue_and_fetch(2, 1u, 0u, TEST_MAXIMAL_PROFILE), 0);
    done();
    CHECK_EQ_U(issue_and_fetch(3, 1u, 0u, TEST_MAXIMAL_PROFILE), 0);
    done();
    /* The most SEND DATA carries in one command of 255 bytes: 240. */
    CHECK_EQ_U(issue_and_fetch(2, 1u, 240u, TEST_MAXIMAL_PROFILE), 255);
    done();
    CHECK_EQ_U(issue_and_fetch(2, 1u, 241u, TEST_MAXIMAL_PROFILE), 0);
    done();
    /* The object finder: the first of a tag, its flag not compared; none, or data that does not read. */
    {
        static const uint8_t objects[] = { 0x83, 0x01, 0x00, 0x7F, 0x00, 0x37, 0x01, 0x11, 0xB7, 0x01, 0x40, 0x37, 0x01, 0x20 };
        const uint8_t *value = NULL;
        uint16_t len = 0;

        /*
         * A three-byte tag of the same value ('7F 00 37') is the same object (TS 101 220 v19 clause 7.1.1.0: "The
         * same value in the different formats represents the same data object", row A123): the first instance.
         */
        CHECK(urdos_cat_object(objects, sizeof(objects), URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &value, &len) && len == 1 && value[0] == 0x11);
        CHECK(urdos_cat_object(&objects[3], sizeof(objects) - 3u, URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &value, &len) && len == 1 && value[0] == 0x11);
        CHECK(urdos_cat_object(&objects[8], sizeof(objects) - 8u, URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &value, &len) && len == 1 && value[0] == 0x40);
        CHECK(!urdos_cat_object(objects, sizeof(objects), URDOS_CAT_TAG_CHANNEL_STATUS, &value, &len));
        CHECK(!urdos_cat_object(NULL, 0u, URDOS_CAT_TAG_CHANNEL_STATUS, &value, &len));
        CHECK(!urdos_cat_object(objects, 2u, URDOS_CAT_TAG_RESULT, &value, &len));
    }
}

void test_bip(void)
{
    test_bip_builders();
    test_whole_echo();
    test_echo_open();
    test_echo_channel_status();
    test_echo_status_and_send();
    test_echo_receive();
    test_echo_start_and_ends();
}
