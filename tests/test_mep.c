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
 * UrdOS tests: the decisions of Multiple Enabled Profiles (core/src/mep.c; GSMA SGP.22 v3.1 clauses 2.12, 3.4.1.1, 5.7.16,
 * 5.7.17). The negotiation is held to the four examples the document gives under Table 6e (page 142), octet for octet: the
 * document's own octets, not ours; the Target Port to the clause's rules for each mode and each answer.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "internal.h"
#include "urdos/es10_profile.h"
#include "urdos/isdr.h"
#include "urdos/lsi.h"
#include "urdos/mep.h"
#include "urdos/platform.h"

#include "vectors/mep.inc"

/* Called by tests/test_main.c. */
void test_mep(void);

/*
 * Each example of page 142: the Device's command data and the eUICC's response, both after TS 102 221's '80' TLV
 * (the highest LSI), which is taken off here; the eUICC's modes in the order its response lists them, its maximum.
 */
static void test_examples(void)
{
    static const struct {
        const char *device;
        const char *modes;
        uint8_t card_max;
        const char *response;
        uint8_t joint;
        uint8_t joint_max;
    } examples[] = {
        /* Example 1: Device B then A1, 2; eUICC A1 and A2 (listed A2, A1 in the document's response), 2 or more. */
        { "9002030191 0102", "0201", 2u, "900301020191 0102", URDOS_MEP_A1, 2u },
        /* Example 2: the same Device; eUICC A1, A2 and B, 2. */
        { "9002030191 0102", "010203", 2u, "90040301020391 0102", URDOS_MEP_B, 2u },
        /* Example 3: the same Device; eUICC A2 only: no jointly supported mode. */
        { "9002030191 0102", "02", 2u, "9002000291 0102", URDOS_MEP_SEP, 2u },
        /* Example 4: Device A1 then A2, 4; eUICC A2 and B, 3. */
        { "9002010291 0104", "0203", 3u, "900302020391 0103", URDOS_MEP_A2, 3u },
    };
    unsigned i;

    for (i = 0u; i < sizeof(examples) / sizeof(examples[0]); i++) {
        uint8_t device[16];
        uint8_t modes[4];
        uint8_t response[16];
        uint8_t resp[16];
        size_t n = hex_bytes(examples[i].device, device, sizeof(device));
        size_t m = hex_bytes(examples[i].modes, modes, sizeof(modes));
        size_t r = hex_bytes(examples[i].response, response, sizeof(response));
        size_t resp_len = 0u;
        uint8_t joint = 0xEEu;
        uint8_t joint_max = 0xEEu;

        CHECK_EQ_U(urdos_mep_configure(device, n, modes, m, examples[i].card_max, &joint, &joint_max, resp, sizeof(resp), &resp_len), URDOS_MEP_FINE);
        CHECK_EQ_U(joint, examples[i].joint);
        CHECK_EQ_U(joint_max, examples[i].joint_max);
        if (resp_len != r || memcmp(resp, response, r) != 0) {
            CHECK(false);
            printf("  Table 6e, example %u: not the document's response\n", i + 1u);
        }
    }
    printf("MANAGE LSI (configure LSIs), Tables 6d and 6e: the four examples of SGP.22 v3.1 page 142, octet for octet\n");
}

/* Command data that is not Table 6d's: nothing, one octet, cut, over-claiming, a mode of no row, twice the same, no '91'. */
static void test_refused(void)
{
    static const char *const bad[] = { "", "90", "9001", "90020301", "900203019101", "9004030191010102", "90010491 0101", "9002030391 0102",
                                       "900203", "91010290020301", "9000910102", "90040301020391 0102", "9002030191 0100", "9002030191 020102",
                                       "9002030191 010200" };
    static const uint8_t card_modes[] = URDOS_MEP_SUPPORTED;
    uint8_t data[24];
    uint8_t resp[16];
    unsigned i;

    for (i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++) {
        size_t n = hex_bytes(bad[i], data, sizeof(data));
        size_t resp_len = 1u;
        uint8_t joint = 0xEEu;
        uint8_t joint_max = 0xEEu;

        if (urdos_mep_configure(data, n, card_modes, sizeof(card_modes), URDOS_MEP_ENABLED_MAX, &joint, &joint_max, resp, sizeof(resp), &resp_len) != URDOS_MEP_BAD ||
            resp_len != 0u || joint != URDOS_MEP_SEP) {
            CHECK(false);
            printf("  configure LSIs %s: taken\n", bad[i]);
        }
    }
    {
        size_t n = hex_bytes("9002030191 0102", data, sizeof(data));
        size_t resp_len = 0u;
        uint8_t joint = 0u;
        uint8_t joint_max = 0u;

        /* The card's own side: no mode, no room, a maximum of nothing. */
        CHECK_EQ_U(urdos_mep_configure(data, n, card_modes, 0u, 1u, &joint, &joint_max, resp, sizeof(resp), &resp_len), URDOS_MEP_BAD);
        CHECK_EQ_U(urdos_mep_configure(data, n, card_modes, sizeof(card_modes), 1u, &joint, &joint_max, resp, 5u + sizeof(card_modes), &resp_len),
                   URDOS_MEP_BAD);
        CHECK_EQ_U(urdos_mep_configure(data, n, card_modes, sizeof(card_modes), 0u, &joint, &joint_max, resp, sizeof(resp), &resp_len), URDOS_MEP_BAD);
        CHECK_EQ_U(urdos_mep_configure(NULL, 0u, card_modes, sizeof(card_modes), 1u, &joint, &joint_max, resp, sizeof(resp), &resp_len), URDOS_MEP_BAD);
        /* This card: MEP-B alone, URDOS_MEP_ENABLED_MAX LSIs for Enabled Profiles: MEP-B for the Device of example 1, and the smaller of its 2 and the build's. */
        CHECK_EQ_U(urdos_mep_configure(data, n, card_modes, sizeof(card_modes), URDOS_MEP_ENABLED_MAX, &joint, &joint_max, resp, sizeof(resp), &resp_len),
                   URDOS_MEP_FINE);
        CHECK(joint == URDOS_MEP_B && joint_max == URDOS_MEP_ENABLED_MAX && resp_len == 7u);
    }
}

/* The Target Port of EnableProfile, each mode, each answer (clause 5.7.16). */
static void test_ports(void)
{
    static const struct {
        uint8_t mode;
        uint8_t ports;
        uint32_t in_use;
        uint8_t command;
        uint8_t requested;
        urdos_mep_port_answer answer;
        uint8_t target;
    } cases[] = {
        { URDOS_MEP_SEP, 1u, 0x1u, 0u, URDOS_MEP_PORT_NONE, URDOS_MEP_PORT_OK, 0u },
        { URDOS_MEP_SEP, 1u, 0x0u, 0u, 0u, URDOS_MEP_PORT_COMMAND_ERROR, URDOS_MEP_PORT_NONE },
        { URDOS_MEP_A1, 2u, 0x2u, 0u, 1u, URDOS_MEP_PORT_OK, 1u },
        { URDOS_MEP_A1, 2u, 0x6u, 0u, 2u, URDOS_MEP_PORT_OK, 2u },
        { URDOS_MEP_A1, 2u, 0x0u, 0u, 0u, URDOS_MEP_PORT_COMMAND_ERROR, URDOS_MEP_PORT_NONE },
        { URDOS_MEP_A1, 2u, 0x0u, 0u, 3u, URDOS_MEP_PORT_COMMAND_ERROR, URDOS_MEP_PORT_NONE },
        { URDOS_MEP_A1, 2u, 0x0u, 0u, URDOS_MEP_PORT_NONE, URDOS_MEP_PORT_COMMAND_ERROR, URDOS_MEP_PORT_NONE },
        { URDOS_MEP_A2, 2u, 0x0u, 0u, URDOS_MEP_PORT_NONE, URDOS_MEP_PORT_OK, 1u },
        { URDOS_MEP_A2, 2u, 0x2u, 0u, URDOS_MEP_PORT_NONE, URDOS_MEP_PORT_OK, 2u },
        { URDOS_MEP_A2, 2u, 0x6u, 0u, URDOS_MEP_PORT_NONE, URDOS_MEP_PORT_NO_ESIM_PORT_AVAILABLE, URDOS_MEP_PORT_NONE },
        { URDOS_MEP_A2, 2u, 0x0u, 0u, 1u, URDOS_MEP_PORT_COMMAND_ERROR, URDOS_MEP_PORT_NONE },
        { URDOS_MEP_B, 2u, 0x3u, 1u, URDOS_MEP_PORT_NONE, URDOS_MEP_PORT_OK, 1u },
        { URDOS_MEP_B, 2u, 0x0u, 0u, URDOS_MEP_PORT_NONE, URDOS_MEP_PORT_OK, 0u },
        { URDOS_MEP_B, 2u, 0x0u, 2u, URDOS_MEP_PORT_NONE, URDOS_MEP_PORT_COMMAND_ERROR, URDOS_MEP_PORT_NONE },
        { URDOS_MEP_B, 2u, 0x0u, 0u, 0u, URDOS_MEP_PORT_COMMAND_ERROR, URDOS_MEP_PORT_NONE },
        { 0x04u, 2u, 0x0u, 0u, URDOS_MEP_PORT_NONE, URDOS_MEP_PORT_COMMAND_ERROR, URDOS_MEP_PORT_NONE },
        { URDOS_MEP_A2, 0u, 0x0u, 0u, URDOS_MEP_PORT_NONE, URDOS_MEP_PORT_COMMAND_ERROR, URDOS_MEP_PORT_NONE },
        { URDOS_MEP_A2, URDOS_MEP_PORTS_MAX + 1u, 0x0u, 0u, URDOS_MEP_PORT_NONE, URDOS_MEP_PORT_COMMAND_ERROR, URDOS_MEP_PORT_NONE },
    };
    unsigned i;
    unsigned answers[3] = { 0u, 0u, 0u };

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t target = 0u;
        urdos_mep_port_answer a = urdos_mep_enable_port(cases[i].mode, cases[i].ports, cases[i].in_use, cases[i].command, cases[i].requested, &target);

        if (a != cases[i].answer || target != cases[i].target) {
            CHECK(false);
            printf("  the Target Port, case %u: answer %u port %u\n", i, (unsigned)a, target);
        }
        answers[a]++;
    }
    CHECK(answers[0] > 0u && answers[1] > 0u && answers[2] > 0u);
    CHECK(urdos_mep_answer_carries_port(URDOS_MEP_A2) && !urdos_mep_answer_carries_port(URDOS_MEP_A1) && !urdos_mep_answer_carries_port(URDOS_MEP_B) &&
          !urdos_mep_answer_carries_port(URDOS_MEP_SEP));
    printf("the Target Port of EnableProfile: SEP, MEP-A1, MEP-A2, MEP-B, each answer (ok, noEsimPortAvailable, commandError)\n");
}

/* The change with refreshFlag set, each combination of the peer's version, the function and CAT (clauses 5.7.16, 5.7.17). */
static void test_refresh_rule(void)
{
    CHECK_EQ_U(urdos_mep_refresh_rule(false, false, true), URDOS_MEP_REFRESH_ISSUE);
    CHECK_EQ_U(urdos_mep_refresh_rule(false, true, true), URDOS_MEP_REFRESH_ISSUE);
    CHECK_EQ_U(urdos_mep_refresh_rule(true, false, true), URDOS_MEP_REFRESH_ISSUE);
    CHECK_EQ_U(urdos_mep_refresh_rule(true, true, true), URDOS_MEP_REFRESH_ISSUE);
    CHECK_EQ_U(urdos_mep_refresh_rule(false, false, false), URDOS_MEP_REFRESH_WAIT);
    CHECK_EQ_U(urdos_mep_refresh_rule(false, true, false), URDOS_MEP_REFRESH_WAIT);
    CHECK_EQ_U(urdos_mep_refresh_rule(true, false, false), URDOS_MEP_REFRESH_COMMAND_ERROR);
    CHECK_EQ_U(urdos_mep_refresh_rule(true, true, false), URDOS_MEP_REFRESH_AT_ONCE);
}

/* EnableProfileRequest's targetEsimPort (SGP.22 v3.1 clause 5.7.16): read from pySim's v3 octets; 255 and beyond refused. */
static void test_target_port(void)
{
    uint8_t request[32];
    unsigned i;

    for (i = 0u; i < VEC_ENABLE_REQUESTS_COUNT; i++) {
        size_t n = hex_bytes(VEC_ENABLE_REQUESTS[i].hex, request, sizeof(request));
        urdos_es10_state_request r;

        CHECK_EQ_U(urdos_es10_enable_decode(request, n, &r), URDOS_ES10_FINE);
        CHECK_EQ_U(r.target_port, VEC_ENABLE_REQUESTS[i].port);
        CHECK(r.id_len == 10u && !r.refresh);
    }
    {
        static const char *const refused[] = { "BF3115A00C5A0A988802214365870931F1810100820200FF", "BF3114A00C5A0A988802214365870931F18101008201FF",
                                               "BF3113A00C5A0A988802214365870931F18101008200", "BF3114A00C5A0A988802214365870931F1810100820001" };
        urdos_es10_state_request r;

        for (i = 0u; i < sizeof(refused) / sizeof(refused[0]); i++) {
            size_t n = hex_bytes(refused[i], request, sizeof(request));

            CHECK(urdos_es10_enable_decode(request, n, &r) != URDOS_ES10_FINE);
        }
        /* DisableProfileRequest has no targetEsimPort: a [2] there is a later member, passed over, and no port kept. */
        {
            size_t n = hex_bytes("BF3214A00C5A0A988802214365870931F1810100820101", request, sizeof(request));

            CHECK_EQ_U(urdos_es10_disable_decode(request, n, &r), URDOS_ES10_FINE);
            CHECK_EQ_U(r.target_port, 0xFFu);
        }
    }
}

/* ---- the wiring of MANAGE LSI and the ISD-R ---- */

#define MEP_ISD_R "A0000005591010FFFFFFFF8900000100"
#define MEP_ICCID_HEX_1 "988802214365870921F3"
#define MEP_ICCID_HEX_2 "988802214365870931F1"

static const uint8_t MEP_ICCID_1[URDOS_PROFILE_ICCID_LEN] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0xF3 };
static const uint8_t MEP_ICCID_2[URDOS_PROFILE_ICCID_LEN] = { 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x31, 0xF1 };

/* STORE DATA of a request in one block on channel 1, its response fetched: the last status word, the data in out. */
static unsigned mep_es10(const char *request_hex)
{
    static uint8_t request[255];
    static char text[2 * 255 + 32];
    size_t n = hex_bytes(request_hex, request, sizeof(request));
    int w = snprintf(text, sizeof(text), "81E29100%02X", (unsigned)n);
    unsigned sw;
    size_t i;

    for (i = 0u; i < n && w > 0; i++) {
        w += snprintf(text + w, sizeof(text) - (size_t)w, "%02X", request[i]);
    }
    sw = run_hex(text);
    if ((sw & 0xFF00u) == 0x6100u) {
        (void)snprintf(text, sizeof(text), "01C00000%02X", sw & 0xFFu);
        sw = run_hex(text);
    }
    return sw;
}

static uint8_t mep_state(uint16_t slot)
{
    urdos_profile_about about;

    return urdos_platform_profile_about(test_card_platform(), slot, &about) ? about.state : 0u;
}

static void mep_describe(uint16_t slot, const uint8_t *iccid, uint8_t profile_class)
{
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_describe(test_card_platform(), slot, iccid, profile_class, 0u), URDOS_PLATFORM_OK);
    test_work_ends();
}

/* The card of tests/test_psmo.c, an LPAd, the ISD-R on channel 1; `cat`: a TERMINAL PROFILE that offers REFRESH. */
static void mep_card(bool cat)
{
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(card.platform != NULL);
    CHECK_EQ_U(run_hex("80AA000005A903830107"), 0x9000u);
    if (cat) {
        CHECK_EQ_U(run_hex("8010000022" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" "20"), 0x9000u);
    }
    mep_describe(0u, MEP_ICCID_1, URDOS_ES10_CLASS_OPERATIONAL);
    mep_describe(TEST_SLOT_SECOND, MEP_ICCID_2, URDOS_ES10_CLASS_OPERATIONAL);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("01A4040010" MEP_ISD_R) | 1u, 0x6127u);
}

/* The peer of the RSP session: a version 3 server once authenticated (urdos_isdr_v3_peer), else none (a v2 peer). */
static void mep_peer(bool v3)
{
    card.isdr.session.state = (uint8_t)(v3 ? URDOS_RSP_AUTHENTICATED : URDOS_RSP_IDLE);
    card.isdr.session.v3.on = v3;
    CHECK(urdos_isdr_v3_peer(&card) == v3);
}

static const char *mep_request(const char *name)
{
    unsigned i;

    for (i = 0u; i < VEC_ENABLE_REQUESTS_COUNT; i++) {
        if (strcmp(VEC_ENABLE_REQUESTS[i].name, name) == 0) {
            return VEC_ENABLE_REQUESTS[i].hex;
        }
    }
    CHECK(false);
    return "";
}

/* One C-APDU to an LSE base, the status word (0 for no answer); the answer in `reply`, its length in `len`. */
static unsigned mep_base(urdos_lsi *base, const char *hex, uint8_t *reply, size_t reply_cap, size_t *len)
{
    uint8_t apdu[64];
    size_t n = hex_bytes(hex, apdu, sizeof(apdu));

    *len = urdos_lsi_apdu(base, URDOS_LSI_SELECTED, apdu, n, reply, reply_cap);
    return (*len < 2u) ? 0u : (((unsigned)reply[*len - 2u] << 8) | reply[*len - 1u]);
}

static void test_wired(void)
{
    urdos_lsi base;
    urdos_card *lses[1];
    uint8_t apdu[64];
    uint8_t reply[URDOS_RESPONSE_MAX + 2u];
    size_t n;
    size_t len;
    uint16_t off = 0u;
    uint16_t on = 0u;

    /* MANAGE LSI (configure LSIs) with Table 6d: MEP-B agreed, one eSIM Port; Table 6e behind '80'. */
    mep_card(true);
    lses[0] = &card;
    CHECK(urdos_lsi_init(&base, lses, 1u));
    urdos_lsi_power(&base, false, true);
    n = hex_bytes("807C04000A" "800100" "90020301" "910102", apdu, sizeof(apdu));
    len = urdos_lsi_apdu(&base, URDOS_LSI_SELECTED, apdu, n, reply, sizeof(reply));
    CHECK(len == 2u && reply[0] == 0x61u && reply[1] == 0x0Au);
    n = hex_bytes("00C000000A", apdu, sizeof(apdu));
    len = urdos_lsi_apdu(&base, URDOS_LSI_SELECTED, apdu, n, reply, sizeof(reply));
    {
        uint8_t want[16];
        size_t w = hex_bytes("800100" "90020303" "910101" "9000", want, sizeof(want));

        CHECK(len == w && memcmp(reply, want, w) == 0);
    }
    CHECK(card.mep_mode == URDOS_MEP_B && card.mep_ports == 1u && card.mep_port == 0u);
    /*
     * A base of one LSE agrees MEP-B with one eSIM Port, in a build with the option mep and without it; that
     * card is the card of one port (urdos_card_beside false), and GetProfilesInfo of a v3 peer whose tag list names
     * enabledOnEsimPort '9F24' is answered without it, as before the option (core/src/isdr.c, register page UX-95). The
     * LPAd, the channel and the ISD-R again in this card session.
     */
    CHECK(!urdos_card_beside(&card));
    CHECK_EQ_U(mep_base(&base, "80AA000005A903830107", reply, sizeof(reply), &len), 0x9000u);
    CHECK_EQ_U(mep_base(&base, "0070000001", reply, sizeof(reply), &len), 0x9000u);
    CHECK_EQ_U(mep_base(&base, "01A4040010" MEP_ISD_R, reply, sizeof(reply), &len) | 1u, 0x6127u);
    mep_peer(true);
    CHECK(card.mep_mode == URDOS_MEP_B && card.mep_ports == 1u);
    {
        unsigned sw = mep_base(&base, "81E2910008BF2D055C035A9F24", reply, sizeof(reply), &len);
        char get[16];
        uint8_t want[64];
        size_t w = hex_bytes("BF2D1EA01CE30C5A0A" MEP_ICCID_HEX_1 "E30C5A0A" MEP_ICCID_HEX_2 "9000", want, sizeof(want));

        CHECK_EQ_U(sw >> 8, 0x61u);
        (void)snprintf(get, sizeof(get), "01C00000%02X", sw & 0xFFu);
        CHECK_EQ_U(mep_base(&base, get, reply, sizeof(reply), &len), 0x9000u);
        if (!(len == w && memcmp(reply, want, w) == 0)) {
            CHECK(false);
            printf("  GetProfilesInfo naming '9F24' on a base of one LSE under MEP-B: an answer other than the one-port card's\n");
        }
    }
    /* A new card session forgets it; a mode of no row of Table 6d is '6A 80' and agrees nothing. */
    urdos_lsi_power(&base, false, true);
    CHECK(card.mep_mode == URDOS_MEP_SEP && card.mep_ports == 0u);
    n = hex_bytes("807C040009" "800100" "900104" "910101", apdu, sizeof(apdu));
    len = urdos_lsi_apdu(&base, URDOS_LSI_SELECTED, apdu, n, reply, sizeof(reply));
    CHECK(len == 2u && reply[0] == 0x6Au && reply[1] == 0x80u);
    CHECK(card.mep_mode == URDOS_MEP_SEP);
    urdos_lsi_power_off(&base);

    /* EnableProfile's Target Port (E3-M3): a targetEsimPort without MEP-A1 is commandError for a v3 peer, undefinedError for a v2 peer. */
    mep_card(true);
    mep_peer(true);
    CHECK_EQ_U(mep_es10(mep_request("V3_PORT_1")), 0x9000u);
    CHECK(data_is("BF3103800107"));
    mep_peer(false);
    CHECK_EQ_U(mep_es10(mep_request("V3_PORT_1")), 0x9000u);
    CHECK(data_is("BF310380017F"));
    /* MEP-B with one eSIM Port, the command on LSI 1: no port for it, commandError. */
    mep_peer(true);
    card.mep_mode = (uint8_t)URDOS_MEP_B;
    card.mep_ports = 1u;
    card.mep_port = 1u;
    CHECK_EQ_U(mep_es10(mep_request("V3_NO_PORT")), 0x9000u);
    CHECK(data_is("BF3103800107"));
    /* On LSI 0 it is the port: enabled. */
    card.mep_port = 0u;
    CHECK_EQ_U(mep_es10(mep_request("V3_NO_PORT")), 0x9000u);
    CHECK(data_is("BF3103800100"));

    /* E3-15: refreshFlag with CAT not initialised: EnableProfile commandError for a v3 peer, marked for a v2 peer. */
    mep_card(false);
    mep_peer(true);
    CHECK_EQ_U(mep_es10("BF3111" "A00C5A0A" MEP_ICCID_HEX_2 "8101FF"), 0x9000u);
    CHECK(data_is("BF3103800107"));
    CHECK(!urdos_platform_marked(test_card_platform(), &off, &on));
    mep_peer(false);
    CHECK_EQ_U(mep_es10("BF3111" "A00C5A0A" MEP_ICCID_HEX_2 "8101FF"), 0x9000u);
    CHECK(data_is("BF3103800100"));
    CHECK(urdos_platform_marked(test_card_platform(), &off, &on) && off == 0u && on == TEST_SLOT_SECOND);
    /* DisableProfile with refreshFlag and CAT not initialised, a v3 peer: disabled at once, nothing marked. */
    mep_card(false);
    mep_peer(true);
    CHECK_EQ_U(mep_es10("BF3211" "A00C5A0A" MEP_ICCID_HEX_1 "8101FF"), 0x9000u);
    CHECK(data_is("BF3203800100"));
    CHECK(!urdos_platform_marked(test_card_platform(), &off, &on));
    CHECK_EQ_U(mep_state(0u), URDOS_PROFILE_DISABLED);

    /* E3-14: DeleteProfile of an Operational Profile while a Test Profile is enabled: disallowedInTestMode(4) for a v3 peer only. */
    mep_card(true);
    mep_describe(0u, MEP_ICCID_1, URDOS_ES10_CLASS_TEST);
    mep_peer(true);
    CHECK_EQ_U(mep_es10("BF330C5A0A" MEP_ICCID_HEX_2), 0x9000u);
    CHECK(data_is("BF3303800104"));
    CHECK_EQ_U(mep_state(TEST_SLOT_SECOND), URDOS_PROFILE_DISABLED);
    mep_peer(false);
    CHECK_EQ_U(mep_es10("BF330C5A0A" MEP_ICCID_HEX_2), 0x9000u);
    CHECK(data_is("BF3303800100"));
    CHECK_EQ_U(mep_state(TEST_SLOT_SECOND), 0u);
    printf("wired: MANAGE LSI agrees MEP-B and 1 (no enabledOnEsimPort on that card of one port), EnableProfile's Target Port, E3-15's refresh rule and E3-14's test mode through the ISD-R\n");
}

void test_mep(void)
{
    test_target_port();
    test_examples();
    test_refused();
    test_ports();
    test_refresh_rule();
    test_wired();
}
