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
 * UrdOS tests: Secure Channel Protocol '03', the card's side (core/src/scp03.c).
 * GlobalPlatform Card Specification v2.3 Amendment D v1.1.2 ("Amendment D"; a clause or table without a document is
 * one of its own) and the Card Specification v2.4 ("GPCS").
 *
 * The outside reference is pySim's off-card side (pySim.global_platform.scp.SCP03), twice:
 *  - RECORDED[] holds the vectors of pySim's own unit tests (tests/unittests/test_globalplatform.py), each with the
 *    class it came from: a recorded card's INITIALIZE UPDATE response, and commands and responses at three security
 *    levels for the three key lengths. The card has to answer what that card answered, octet for octet;
 *  - tests/vectors/scp03_pysim.inc holds sessions pySim computes alone (tools/vectors/scp03_pysim.py --write): the other levels,
 *    commands and responses of every length class, warnings and errors, BEGIN and END R-MAC SESSION.
 * What follows them is held to the document: its tables row by row, the protocol rules of clause 5.6 one by one, and
 * every function with nothing, one octet, a cut header and a length that claims too much. The off-card entity of
 * those tests is the one written here (test_host), on the card's own session keys, which the vectors above pin.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "urdos/crypto.h"
#include "urdos/scp03.h"

struct pysim_recorded {
    const char *name;
    const char *s_enc;
    const char *s_mac;
    const char *s_rmac;
    const char *card_cryptogram;
    const char *host_cryptogram;
};

struct pysim_step {
    const char *wrapped; /* the command as pySim sends it */
    const char *plain;   /* the command pySim wrapped */
    const char *answer;  /* the response data the card's application gives */
    unsigned sw;
    const char *sent;    /* the response data as the card has to send it */
};

struct pysim_session {
    uint8_t kvn;
    uint8_t i;
    uint8_t level;
    const char *host_challenge;
    const char *card_challenge;
    const char *sequence;
    const char *response;
    const char *s_enc;
    const char *s_mac;
    const char *s_rmac;
    const char *host_cryptogram;
    const char *external_authenticate;
    unsigned first;
    unsigned steps;
};

struct pysim_rmac_session {
    uint8_t kvn;
    uint8_t level;
    uint8_t p1;
    const char *host_challenge;
    const char *card_challenge;
    const char *external_authenticate;
    unsigned first;
    unsigned steps;
};

/* A response past one APDU, after the steps of PYSIM_SESSIONS[session]. */
struct pysim_long {
    unsigned session;
    const char *wrapped;
    const char *plain;
    unsigned n;
    unsigned sw;
    const char *sent;
};

struct pysim_sensitive {
    uint8_t kvn;
    const char *plain;
    const char *ciphered;
};

#include "vectors/scp03_pysim.inc"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
/* The longest response of the tests of urdos_scp03_wrap_long. */
#define LONG_RESPONSE_MAX 1024u
#define SW_SECURITY 0x6982u

/*
 * pySim's unit tests, tests/unittests/test_globalplatform.py: the nine classes SCP03_Test_AES<length>_<level>. The
 * plain commands and the plain response are those of their base class SCP03_Test.
 */
static const char GET_EID_PLAIN[] = "80E2910006BF3E035C015A00";
static const char GET_EID_RESPONSE_PLAIN[] = "BF3E125A1089882119900000000000000000000005";
static const char *const CASE_PLAIN[4] = { "80F22002", "80CA006600", "80F220020A4F0212345C054F9F70C5", "80F28002024F0000" };

static const struct {
    const char *name;
    const char *init_upd_cmd;
    const char *init_upd_rsp;
    const char *ext_auth_cmd;
    const char *get_eid_cmd;
    const char *get_eid_rsp;
    const char *cases[4];
} RECORDED[] = {
    { "SCP03_Test_AES128_03", "80503000088E1552D0513C60F300", "0000000000000000000030037030760CD2C47C1DD395065FE5EAD8A9D7000001",
      "8482030010FD4721A14D9B07003C451D2F8AE6BB21", "84E2910018CA9C00F6713D79BC8BAA642BDFF51C3F6A4082D3BD9AD26C00",
      "BF3E125A1089882119900000000000000000000005",
      { "84F2200208C9811B11F1264CF1", "84CA006608E10AB60B3054798800", "84F22002184E2908BDB48B2315A55482E9E936CA122D6ECFAE7D17416E",
        "84F28002180DD10A6B6193E5340B9E77D32D5A179CD710AC2773AEFB2800" } },
    { "SCP03_Test_AES128_11", "8050300008B13E5F938FC108C400", "000000000000000000003003703EB51047495B249F66C484C1D2EF1948000002",
      "84821100107D5F5826A993EBC89EEA24957FA0B3CE", "84E291000EBF3E035C015A558D036518A2829700",
      "BF3E125A1089882119900000000000000000000005971BE68992DBBDFA",
      { "84F220020863A63F8959827FB2", "84CA006608A0C6A4A74166F7CE00", "84F22002124F0212345C054F9F70C52249B50272656536",
        "84F280020A4F00E91443F6DCE6B8ED00" } },
    { "SCP03_Test_AES128_33", "8050300008FDF38259A1E0DE4400", "000000000000000000003003703B1ACA81E821F219081CDC01C26B372D000003",
      "84823300108C36F96BCC00724A4E13AD591D7DA3F0", "84E2910018267A85DFE4A98FCA6FB0527E0DFECCE4914E40401433C87F00",
      "F3BA2B1013AA6224F5E1C138D71805C569E5439B47576260B75FC021B25097CB2E68F8A0144975B9",
      { "84F2200208AC6A59024BED84CC", "84CA006608409912AD8FB7AED000", "84F22002185F3DAFC3AC14C381536A488BF44E06D056DF9D74DBD21E5A",
        "84F280021865165105BE3373347D0424D4400AF2AC393F569EC779389E00" } },
    { "SCP03_Test_AES192_03", "805031000869C65DA8202BF19F00", "00000000000000000000310370B570A67BE38446717729D6DD3D2EC5B1000001",
      "848203001065DF4F1A356A887905466516D9E5B7C1", "84E2910018D2C6FB477C5D4AFE4FD4D21F17EFF10D3578EC1774A12A2D00",
      "BF3E125A1089882119900000000000000000000005",
      { "84F2200208964E188F0B1BB697", "84CA006608F0820035A41D3E1800", "84F220021806B076ED452CD1FA84F77F5C08A146AA77A9286757DEA791",
        "84F2800218D06527E39222DCE091FABDB8E9B898417A67A6852D3577DB00" } },
    { "SCP03_Test_AES192_11", "80503100087396430B768B085B00", "000000000000000000003103708CFC23522FFDBF1E5DF5542CAC8FD866000003",
      "84821100102145ED30B146F5DB252FB7E624CEC244", "84E291000EBF3E035C015AFF42CF801D14394400",
      "BF3E125A1089882119900000000000000000000005162FBD33E04940A9",
      { "84F22002084584E4F6784811EE", "84CA006608937776EBE190FA3000", "84F22002124F0212345C054F9F70C59A52BDDF3040368C",
        "84F280020A4F009804B11411F7393D00" } },
    { "SCP03_Test_AES192_33", "80503100089B3F2EEF0E8C937400", "00000000000000000000310370F6BB305A15BAE1A68F79FB08212FBED7000002",
      "84823300109100BC22D58B45B86A26365CE39FF3CF", "84E29100188F7F946C84F70D17994BC6E8791251BB1BB1BF02CF8DE58900",
      "C05176C1B6F72AAE50C32CBEE63B0E95998928FD4DFB2BE9F27FFDE8C8476F5909B4805CC4039599",
      { "84F2200208D5D97754B6B3D2BA", "84CA006608516C82B8E30ADBEB00", "84F2200218CC247F4761E6944277A4E0D6E32E44025B1E31537E2FC668",
        "84F2800218BA22B63D509BEF5D093B43E5EAED03ED23144AB2D9CB51DE00" } },
    { "SCP03_Test_AES256_03", "8050320008C6066990FC426E1D00", "000000000000000000003203708682CD81BBD8919F2DE3F2664581F118000001",
      "848203001077C493B632EDADAF865A1E64ACC07CE9", "84E29100183DDAA60594963BEFAADA3525B492EDE23C2AB2C1CE3AFE4400",
      "BF3E125A1089882119900000000000000000000005",
      { "84F2200208480DDC8E419DA38D", "84CA0066083E9D6A6C0B2D732000", "84F22002183EBFEF2DA8B04AF2A85F491F299B76973DF76FF08A4031BE",
        "84F2800218783FFF80990F5585B1055010EA95094A26E4A8F1EF4B18E100" } },
    { "SCP03_Test_AES256_11", "805032000811666D57866C6F5400", "0000000000000000000032037053EA8847EFA7674E41498A4D66CF0DEE000003",
      "84821100102F2AD190EFF2FAFC4908996D1CEBD310", "84E291000EBF3E035C015AF4B680372542B59D00",
      "BF3E125A10898821199000000000000000000000058012DD7F01F1C4C1",
      { "84F2200208D618B7DA68D5FE52", "84CA0066088F3E055DB23AD5E500", "84F22002124F0212345C054F9F70C5B6E15CC42404915E",
        "84F280020A4F00AA124AA74AFE7F7500" } },
    { "SCP03_Test_AES256_33", "805032000897B2055FE58599FD00", "00000000000000000000320370A8439A22CEDF045FA9F1903B2834F26E000002",
      "8482330010508A0FD959D2E547C6B33154A6BE2057", "84E29100187A5EF717EAF1E135AE92FE54429D0E465DECDA65F5FE5AEA00",
      "EA90DBFA648A67C5EB6ABC57F8530B97D0CD5647C5E8732016B55203B078DD2ACE7F8BC5D1C1CD99",
      { "84F2200208BCC5C17275545D93", "84CA00660804806ABA9D543BB600", "84F2200218717222491556EC81A45F49CE48BE33320024801A1C4CB0E0",
        "84F2800218561F105BCCD3A1642904B251CCC1228BEB80A82370A8637000" } },
};

/* The AID that reproduces the card challenges of that recorded card: found by trying, and all nine fit. */
static const uint8_t RECORDED_AID[16] = { 0xA0u, 0x00u, 0x00u, 0x05u, 0x59u, 0x10u, 0x10u, 0xFFu,
                                          0xFFu, 0xFFu, 0xFFu, 0x89u, 0x00u, 0x00u, 0x01u, 0x00u };
/* The AID of tools/vectors/scp03_pysim.py for the sessions pySim computes: a test value. */
static const uint8_t TEST_AID[8] = { 0xF0u, 0x00u, 0x00u, 0x00u, 0x01u, 0x02u, 0x03u, 0x04u };
static const uint8_t NO_DIVERSIFICATION[URDOS_SCP03_DIVERSIFICATION] = { 0u };

static size_t hex(const char *text, uint8_t *out, size_t cap)
{
    size_t n = 0u;

    while (text[0] != '\0' && text[1] != '\0' && n < cap) {
        unsigned value = 0u;

        (void)sscanf(text, "%2x", &value);
        out[n++] = (uint8_t)value;
        text += 2;
    }
    return n;
}

static bool is_hex(const uint8_t *data, size_t len, const char *text)
{
    uint8_t expected[LONG_RESPONSE_MAX + 64u];
    size_t n = hex(text, expected, sizeof(expected));

    return n == len && strlen(text) == 2u * len && memcmp(data, expected, len) == 0;
}

static bool all_zero(const void *memory, size_t len)
{
    const uint8_t *octets = memory;
    size_t i;

    for (i = 0u; i < len; i++) {
        if (octets[i] != 0u) {
            return false;
        }
    }
    return true;
}

/* The key sets of pySim's unit tests: Key Version Numbers '30', '31' and '32' of 16, 24 and 32 octets. */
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

/* ------------------------------------------------------------------------------------------------------------- */
/* pySim's recorded card. */

static void recorded_sessions(void)
{
    size_t k;
    size_t c;

    CHECK_EQ_U(COUNT(RECORDED), 9u);
    CHECK_EQ_U(COUNT(PYSIM_RECORDED), COUNT(RECORDED));
    for (k = 0u; k < COUNT(RECORDED); k++) {
        urdos_scp03 channel;
        urdos_scp03_keys keys;
        uint8_t command[URDOS_SCP03_COMMAND_MAX];
        uint8_t response[URDOS_SCP03_INIT_RESPONSE_MAX];
        uint8_t data[URDOS_SCP03_RESPONSE_MAX];
        uint8_t out[URDOS_SCP03_RESPONSE_MAX];
        uint8_t challenge[URDOS_SCP03_CHALLENGE];
        uint8_t octets[URDOS_SCP03_SEQUENCE];
        uint8_t derived[URDOS_SCP03_KEY_MAX];
        uint32_t sequence;
        size_t len;
        size_t out_len = 0u;
        uint8_t level;

        CHECK(strcmp(RECORDED[k].name, PYSIM_RECORDED[k].name) == 0);
        memset(&channel, 0, sizeof(channel));
        len = hex(RECORDED[k].init_upd_cmd, command, sizeof(command));
        CHECK_EQ_U(len, 14u);
        CHECK_EQ_U(hex(RECORDED[k].init_upd_rsp, response, sizeof(response)), 32u);
        key_set(command[2], &keys);
        /* The sequence counter of the response is the new value (clause 6.2.2.1): the card held one less. */
        sequence = (((uint32_t)response[29] << 16) | ((uint32_t)response[30] << 8) | response[31]) - 1u;
        CHECK_EQ_U(urdos_scp03_sequence_next(&sequence, octets), URDOS_SW_OK);
        CHECK(memcmp(octets, &response[29], 3u) == 0);
        /* Table 4-1 row '02', card challenge generation. */
        CHECK(urdos_scp03_pseudo_challenge(&keys, sequence, RECORDED_AID, sizeof(RECORDED_AID), challenge));
        CHECK(memcmp(challenge, &response[13], sizeof(challenge)) == 0);
        CHECK_EQ_U(urdos_scp03_initialize_update(&channel, &keys, response[12], response[10], response, &command[5], command[4],
                                                 challenge, octets, out, sizeof(out), &out_len),
                   URDOS_SW_OK);
        CHECK(is_hex(out, out_len, RECORDED[k].init_upd_rsp));
        CHECK_EQ_U(channel.state, URDOS_SCP03_INITIATED);
        CHECK_EQ_U(urdos_scp03_level(&channel), 0u);
        /* Table 4-1 rows '04', '06' and '07', the session keys; '00' and '01', the cryptograms: pySim's values. */
        CHECK(hex(PYSIM_RECORDED[k].s_enc, derived, sizeof(derived)) == keys.len && memcmp(channel.s_enc, derived, keys.len) == 0);
        CHECK(hex(PYSIM_RECORDED[k].s_mac, derived, sizeof(derived)) == keys.len && memcmp(channel.s_mac, derived, keys.len) == 0);
        CHECK(hex(PYSIM_RECORDED[k].s_rmac, derived, sizeof(derived)) == keys.len && memcmp(channel.s_rmac, derived, keys.len) == 0);
        CHECK(is_hex(&out[21], 8u, PYSIM_RECORDED[k].card_cryptogram));
        CHECK(is_hex(channel.host_cryptogram, 8u, PYSIM_RECORDED[k].host_cryptogram));

        len = hex(RECORDED[k].ext_auth_cmd, command, sizeof(command));
        level = command[2];
        CHECK_EQ_U(urdos_scp03_external_authenticate(&channel, command, len), URDOS_SW_OK);
        CHECK_EQ_U(channel.state, URDOS_SCP03_OPEN);
        CHECK_EQ_U(urdos_scp03_level(&channel), URDOS_SCP03_AUTHENTICATED | level);
        /* Its response is not protected, whatever the level (clause 6.2.5). */
        out_len = 0u;
        CHECK(urdos_scp03_wrap(&channel, out, &out_len, sizeof(out), URDOS_SW_OK) && out_len == 0u);

        len = hex(RECORDED[k].get_eid_cmd, command, sizeof(command));
        CHECK_EQ_U(urdos_scp03_unwrap(&channel, command, &len), URDOS_SW_OK);
        CHECK(is_hex(command, len, GET_EID_PLAIN));
        out_len = hex(GET_EID_RESPONSE_PLAIN, data, sizeof(data));
        CHECK(urdos_scp03_wrap(&channel, data, &out_len, sizeof(data), URDOS_SW_OK));
        CHECK(is_hex(data, out_len, RECORDED[k].get_eid_rsp));
        for (c = 0u; c < 4u; c++) {
            len = hex(RECORDED[k].cases[c], command, sizeof(command));
            CHECK_EQ_U(urdos_scp03_unwrap(&channel, command, &len), URDOS_SW_OK);
            CHECK(is_hex(command, len, CASE_PLAIN[c]));
            out_len = 0u;
            CHECK(urdos_scp03_wrap(&channel, data, &out_len, sizeof(data), URDOS_SW_OK));
            CHECK_EQ_U(out_len, (level & URDOS_SCP03_R_MAC) != 0u ? URDOS_SCP03_MAC : 0u);
        }
        CHECK_EQ_U(urdos_scp03_level(&channel), URDOS_SCP03_AUTHENTICATED | level);
        /* Clause 6.2.6: the counter counted the five commands, with and without a data field. */
        CHECK_EQ_U(channel.counter, 5u);
        urdos_scp03_terminate(&channel);
        CHECK(all_zero(&channel, sizeof(channel)));
    }
}

/* ------------------------------------------------------------------------------------------------------------- */
/* The sessions pySim computes. */

static void play_steps(urdos_scp03 *channel, unsigned first, unsigned steps, uint8_t begin_p1)
{
    unsigned s;

    for (s = 0u; s < steps; s++) {
        const struct pysim_step *step = &PYSIM_STEPS[first + s];
        uint8_t command[URDOS_SCP03_COMMAND_MAX];
        uint8_t data[URDOS_SCP03_RESPONSE_MAX];
        size_t len = hex(step->wrapped, command, sizeof(command));
        size_t data_len;

        CHECK_EQ_U(urdos_scp03_unwrap(channel, command, &len), URDOS_SW_OK);
        CHECK(is_hex(command, len, step->plain));
        if (begin_p1 != 0u && command[1] == URDOS_SCP03_INS_BEGIN_RMAC_SESSION) {
            CHECK_EQ_U(urdos_scp03_begin_rmac(channel, command[2], command[3], &command[5], command[4]), URDOS_SW_OK);
        }
        if (begin_p1 != 0u && command[1] == URDOS_SCP03_INS_END_RMAC_SESSION) {
            CHECK_EQ_U(urdos_scp03_end_rmac(channel, command[2], command[3], 0u), URDOS_SW_OK);
        }
        data_len = hex(step->answer, data, sizeof(data));
        CHECK(urdos_scp03_wrap(channel, data, &data_len, sizeof(data), (urdos_sw)step->sw));
        CHECK(is_hex(data, data_len, step->sent));
    }
}

static void pysim_long_steps(urdos_scp03 *channel, size_t session, unsigned *used);

static void pysim_sessions(void)
{
    unsigned used = 0u;

    size_t k;

    /* Three key lengths; the six levels of Table 7-6, level '13' with a pseudo-random and a random challenge. */
    CHECK_EQ_U(COUNT(PYSIM_SESSIONS), 21u);
    for (k = 0u; k < COUNT(PYSIM_SESSIONS); k++) {
        const struct pysim_session *session = &PYSIM_SESSIONS[k];
        urdos_scp03 channel;
        urdos_scp03_keys keys;
        uint8_t host_challenge[URDOS_SCP03_CHALLENGE];
        uint8_t card_challenge[URDOS_SCP03_CHALLENGE];
        uint8_t challenge[URDOS_SCP03_CHALLENGE];
        uint8_t sequence[URDOS_SCP03_SEQUENCE];
        uint8_t derived[URDOS_SCP03_KEY_MAX];
        uint8_t command[URDOS_SCP03_COMMAND_MAX];
        uint8_t out[URDOS_SCP03_INIT_RESPONSE_MAX];
        size_t out_len = 0u;
        size_t len;

        memset(&channel, 0, sizeof(channel));
        key_set(session->kvn, &keys);
        (void)hex(session->host_challenge, host_challenge, sizeof(host_challenge));
        (void)hex(session->card_challenge, card_challenge, sizeof(card_challenge));
        (void)hex(session->sequence, sequence, sizeof(sequence));
        if ((session->i & URDOS_SCP03_I_PSEUDO_RANDOM) != 0u) {
            CHECK(urdos_scp03_pseudo_challenge(&keys, ((uint32_t)sequence[0] << 16) | ((uint32_t)sequence[1] << 8) | sequence[2],
                                               TEST_AID, sizeof(TEST_AID), challenge));
            CHECK(memcmp(challenge, card_challenge, sizeof(challenge)) == 0);
        }
        CHECK_EQ_U(urdos_scp03_initialize_update(&channel, &keys, session->i, session->kvn, NO_DIVERSIFICATION, host_challenge,
                                                 sizeof(host_challenge), card_challenge, sequence, out, sizeof(out), &out_len),
                   URDOS_SW_OK);
        CHECK(is_hex(out, out_len, session->response));
        CHECK(hex(session->s_enc, derived, sizeof(derived)) == keys.len && memcmp(channel.s_enc, derived, keys.len) == 0);
        CHECK(hex(session->s_mac, derived, sizeof(derived)) == keys.len && memcmp(channel.s_mac, derived, keys.len) == 0);
        CHECK(hex(session->s_rmac, derived, sizeof(derived)) == keys.len && memcmp(channel.s_rmac, derived, keys.len) == 0);
        CHECK(is_hex(channel.host_cryptogram, 8u, session->host_cryptogram));
        len = hex(session->external_authenticate, command, sizeof(command));
        CHECK_EQ_U(urdos_scp03_external_authenticate(&channel, command, len), URDOS_SW_OK);
        CHECK_EQ_U(urdos_scp03_level(&channel), URDOS_SCP03_AUTHENTICATED | session->level);
        play_steps(&channel, session->first, session->steps, 0u);
        CHECK_EQ_U(urdos_scp03_level(&channel), URDOS_SCP03_AUTHENTICATED | session->level);
        pysim_long_steps(&channel, k, &used);
    }
    /* Four long responses in each of the twelve sessions with R-MAC. */
    CHECK_EQ_U(COUNT(PYSIM_LONG), 48u);
    CHECK_EQ_U(used, 48u);
    CHECK_EQ_U(COUNT(PYSIM_RMAC_SESSIONS), 4u);
    for (k = 0u; k < COUNT(PYSIM_RMAC_SESSIONS); k++) {
        const struct pysim_rmac_session *session = &PYSIM_RMAC_SESSIONS[k];
        urdos_scp03 channel;
        urdos_scp03_keys keys;
        uint8_t host_challenge[URDOS_SCP03_CHALLENGE];
        uint8_t card_challenge[URDOS_SCP03_CHALLENGE];
        uint8_t command[URDOS_SCP03_COMMAND_MAX];
        uint8_t out[URDOS_SCP03_INIT_RESPONSE_MAX];
        size_t out_len = 0u;
        size_t len;

        memset(&channel, 0, sizeof(channel));
        key_set(session->kvn, &keys);
        (void)hex(session->host_challenge, host_challenge, sizeof(host_challenge));
        (void)hex(session->card_challenge, card_challenge, sizeof(card_challenge));
        CHECK_EQ_U(urdos_scp03_initialize_update(&channel, &keys, URDOS_SCP03_I_RMAC_RENC, session->kvn, NO_DIVERSIFICATION,
                                                 host_challenge, sizeof(host_challenge), card_challenge, NULL, out, sizeof(out),
                                                 &out_len),
                   URDOS_SW_OK);
        len = hex(session->external_authenticate, command, sizeof(command));
        CHECK_EQ_U(urdos_scp03_external_authenticate(&channel, command, len), URDOS_SW_OK);
        CHECK_EQ_U(session->steps, 7u);
        /* One command at the level of EXTERNAL AUTHENTICATE, then BEGIN: in force after its own response. */
        play_steps(&channel, session->first, 1u, session->p1);
        CHECK_EQ_U(urdos_scp03_level(&channel), URDOS_SCP03_AUTHENTICATED | session->level);
        play_steps(&channel, session->first + 1u, 1u, session->p1);
        CHECK_EQ_U(urdos_scp03_level(&channel), URDOS_SCP03_AUTHENTICATED | session->level | session->p1);
        play_steps(&channel, session->first + 2u, 3u, session->p1);
        CHECK_EQ_U(urdos_scp03_level(&channel), URDOS_SCP03_AUTHENTICATED | session->level | session->p1);
        /* END: back to the level of EXTERNAL AUTHENTICATE after its own response (clause 7.1.4.1). */
        play_steps(&channel, session->first + 5u, 1u, session->p1);
        CHECK_EQ_U(urdos_scp03_level(&channel), URDOS_SCP03_AUTHENTICATED | session->level);
        play_steps(&channel, session->first + 6u, 1u, session->p1);
    }
    CHECK_EQ_U(COUNT(PYSIM_SENSITIVE), 9u);
    for (k = 0u; k < COUNT(PYSIM_SENSITIVE); k++) {
        urdos_scp03_keys keys;
        uint8_t data[48];
        size_t len = hex(PYSIM_SENSITIVE[k].ciphered, data, sizeof(data));

        key_set(PYSIM_SENSITIVE[k].kvn, &keys);
        CHECK(urdos_scp03_decrypt_sensitive(&keys, data, len));
        CHECK(is_hex(data, len, PYSIM_SENSITIVE[k].plain));
    }
}

/* ------------------------------------------------------------------------------------------------------------- */
/* The off-card entity of the tests below: on the card's session keys, by the figures of the document. */

typedef struct {
    uint8_t key_len;
    uint8_t s_enc[URDOS_SCP03_KEY_MAX];
    uint8_t s_mac[URDOS_SCP03_KEY_MAX];
    uint8_t s_rmac[URDOS_SCP03_KEY_MAX];
    uint8_t host_cryptogram[URDOS_SCP03_CHALLENGE];
    uint8_t chaining[URDOS_SCP03_BLOCK];
    uint32_t counter;
    uint8_t level;
} test_host;

static void host_mac(test_host *host, const uint8_t *key, const uint8_t *message, size_t len, uint8_t mac[URDOS_SCP03_BLOCK])
{
    uint8_t input[URDOS_SCP03_BLOCK + 300u];

    memcpy(input, host->chaining, URDOS_SCP03_BLOCK);
    memcpy(&input[URDOS_SCP03_BLOCK], message, len);
    CHECK(urdos_aes_cmac(key, host->key_len, input, URDOS_SCP03_BLOCK + len, mac, URDOS_SCP03_BLOCK));
}

/* Figures 6-4 and 6-5: CBC from the ICV, which is the counter block (with '80' in front for a response) ciphered. */
static void host_cbc(const test_host *host, bool response, bool decrypt, uint8_t *data, size_t len)
{
    uint8_t work[URDOS_SCP03_BLOCK + 256u];

    memset(work, 0, URDOS_SCP03_BLOCK);
    work[0] = response ? 0x80u : 0x00u;
    work[12] = (uint8_t)(host->counter >> 24);
    work[13] = (uint8_t)(host->counter >> 16);
    work[14] = (uint8_t)(host->counter >> 8);
    work[15] = (uint8_t)host->counter;
    if (decrypt) {
        CHECK(urdos_aes_cbc(host->s_enc, host->key_len, false, work, URDOS_SCP03_BLOCK, work));
    }
    memcpy(&work[URDOS_SCP03_BLOCK], data, len);
    CHECK(urdos_aes_cbc(host->s_enc, host->key_len, decrypt, work, URDOS_SCP03_BLOCK + len, work));
    memcpy(data, &work[URDOS_SCP03_BLOCK], len);
}

/* EXTERNAL AUTHENTICATE of Table 7-5 in class `cla`, MAC'd as class '84' (clauses 6.2.3 and 6.2.4). */
static void host_external_authenticate(test_host *host, const urdos_scp03 *card, uint8_t cla, uint8_t p1, uint8_t apdu[21])
{
    uint8_t message[13];
    uint8_t mac[URDOS_SCP03_BLOCK];

    memset(host, 0, sizeof(*host));
    host->key_len = card->key_len;
    memcpy(host->s_enc, card->s_enc, sizeof(host->s_enc));
    memcpy(host->s_mac, card->s_mac, sizeof(host->s_mac));
    memcpy(host->s_rmac, card->s_rmac, sizeof(host->s_rmac));
    memcpy(host->host_cryptogram, card->host_cryptogram, sizeof(host->host_cryptogram));
    host->level = p1;
    message[0] = 0x84u;
    message[1] = 0x82u;
    message[2] = p1;
    message[3] = 0x00u;
    message[4] = 0x10u;
    memcpy(&message[5], host->host_cryptogram, 8u);
    host_mac(host, host->s_mac, message, sizeof(message), mac);
    memcpy(apdu, message, sizeof(message));
    apdu[0] = cla;
    memcpy(&apdu[13], mac, 8u);
    memcpy(host->chaining, mac, sizeof(mac));
}

/* A plain command of one of the four cases wrapped for the host's level; `cla` is the class it is sent in. */
static size_t host_wrap(test_host *host, uint8_t cla, const uint8_t *plain, size_t plain_len, uint8_t *out)
{
    uint8_t mac[URDOS_SCP03_BLOCK];
    size_t lc = (plain_len > 5u) ? plain[4] : 0u;
    bool with_le = plain_len == 5u || plain_len == 6u + lc;
    size_t n = lc;

    if ((host->level & URDOS_SCP03_C_MAC) == 0u) {
        memcpy(out, plain, plain_len);
        return plain_len;
    }
    host->counter++;
    memcpy(out, plain, 4u);
    out[0] = 0x84u;
    if (lc != 0u) {
        memcpy(&out[5], &plain[5], lc);
    }
    if ((host->level & URDOS_SCP03_C_DECRYPTION) != 0u && lc != 0u) {
        out[5u + n++] = 0x80u;
        while (n % URDOS_SCP03_BLOCK != 0u) {
            out[5u + n++] = 0x00u;
        }
        host_cbc(host, false, false, &out[5], n);
    }
    out[4] = (uint8_t)(n + 8u);
    host_mac(host, host->s_mac, out, 5u + n, mac);
    memcpy(host->chaining, mac, sizeof(mac));
    memcpy(&out[5u + n], mac, 8u);
    out[0] = cla;
    n += 5u + 8u;
    if (with_le) {
        out[n++] = (plain_len == 5u) ? plain[4] : plain[plain_len - 1u];
    }
    return n;
}

/* The response as the host takes it apart; false when its R-MAC or its padding is not right. */
static bool host_unwrap(test_host *host, uint8_t level, const uint8_t *data, size_t len, urdos_sw sw, uint8_t *out, size_t *out_len)
{
    uint8_t message[URDOS_SCP03_RESPONSE_MAX + 2u];
    uint8_t mac[URDOS_SCP03_BLOCK];
    size_t n;

    if ((level & URDOS_SCP03_R_MAC) == 0u || (sw != 0x9000u && (sw >> 8) != 0x62u && (sw >> 8) != 0x63u)) {
        memcpy(out, data, len);
        *out_len = len;
        return true;
    }
    if (len < 8u) {
        return false;
    }
    n = len - 8u;
    memcpy(message, data, n);
    message[n] = (uint8_t)(sw >> 8);
    message[n + 1u] = (uint8_t)sw;
    host_mac(host, host->s_rmac, message, n + 2u, mac);
    if (memcmp(mac, &data[n], 8u) != 0) {
        return false;
    }
    memcpy(out, data, n);
    if ((level & URDOS_SCP03_R_ENCRYPTION) != 0u && n != 0u) {
        if (n % URDOS_SCP03_BLOCK != 0u) {
            return false;
        }
        host_cbc(host, true, true, out, n);
        while (n != 0u && out[n - 1u] == 0x00u) {
            n--;
        }
        if (n == 0u || out[n - 1u] != 0x80u) {
            return false;
        }
        n--;
    }
    *out_len = n;
    return true;
}

/* A session opened: the status word of EXTERNAL AUTHENTICATE. The challenges vary with the arguments. */
static urdos_sw open_session(urdos_scp03 *card, test_host *host, uint8_t kvn, uint8_t i, uint8_t p1)
{
    urdos_scp03_keys keys;
    uint8_t host_challenge[URDOS_SCP03_CHALLENGE] = { 0x48u, 0x4Fu, 0x53u, 0x54u, kvn, i, p1, 0x01u };
    uint8_t card_challenge[URDOS_SCP03_CHALLENGE] = { 0x43u, 0x41u, 0x52u, 0x44u, kvn, i, p1, 0x02u };
    static const uint8_t sequence[URDOS_SCP03_SEQUENCE] = { 0x00u, 0x00u, 0x01u };
    uint8_t out[URDOS_SCP03_INIT_RESPONSE_MAX];
    uint8_t apdu[21];
    size_t out_len = 0u;

    key_set(kvn, &keys);
    CHECK_EQ_U(urdos_scp03_initialize_update(card, &keys, i, kvn, NO_DIVERSIFICATION, host_challenge, sizeof(host_challenge),
                                             card_challenge, sequence, out, sizeof(out), &out_len),
               URDOS_SW_OK);
    host_external_authenticate(host, card, 0x84u, p1, apdu);
    return urdos_scp03_external_authenticate(card, apdu, sizeof(apdu));
}

static void fill(uint8_t *data, size_t len, uint8_t seed)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        data[i] = (uint8_t)(seed + 13u * i);
    }
}

/* One command of `data_len` octets through the session, and a response of `answer_len`: both come out as they went in. */
static void exchange(urdos_scp03 *card, test_host *host, uint8_t cla, size_t data_len, bool with_le, size_t answer_len, urdos_sw sw)
{
    uint8_t plain[URDOS_SCP03_COMMAND_MAX];
    uint8_t apdu[URDOS_SCP03_COMMAND_MAX + URDOS_SCP03_BLOCK];
    uint8_t answer[URDOS_SCP03_RESPONSE_MAX];
    uint8_t data[URDOS_SCP03_RESPONSE_MAX];
    uint8_t back[URDOS_SCP03_RESPONSE_MAX];
    uint8_t level = host->level;
    size_t plain_len = 4u;
    size_t len;
    size_t back_len = 0u;

    plain[0] = 0x80u;
    plain[1] = 0xE0u;
    plain[2] = (uint8_t)data_len;
    plain[3] = (uint8_t)answer_len;
    if (data_len != 0u) {
        plain[plain_len++] = (uint8_t)data_len;
        fill(&plain[plain_len], data_len, (uint8_t)(data_len + answer_len));
        plain_len += data_len;
    }
    if (with_le) {
        plain[plain_len++] = 0x00u;
    }
    len = host_wrap(host, cla, plain, plain_len, apdu);
    CHECK_EQ_U(urdos_scp03_unwrap(card, apdu, &len), URDOS_SW_OK);
    CHECK_EQ_U(len, plain_len);
    CHECK(memcmp(apdu, plain, plain_len) == 0);
    fill(answer, answer_len, (uint8_t)(0x55u + answer_len));
    memcpy(data, answer, answer_len);
    len = answer_len;
    CHECK(urdos_scp03_wrap(card, data, &len, sizeof(data), sw));
    CHECK(host_unwrap(host, level, data, len, sw, back, &back_len));
    if ((level & URDOS_SCP03_R_MAC) != 0u && sw != 0x9000u && (sw >> 8) != 0x62u && (sw >> 8) != 0x63u) {
        CHECK_EQ_U(len, 0u);
    } else {
        CHECK_EQ_U(back_len, answer_len);
        CHECK(memcmp(back, answer, answer_len) == 0);
    }
}

/*
 * BEGIN or END R-MAC SESSION as a command of the session: unwrapped, given to the library, its response wrapped.
 * The host takes the response at the level it had before, which is how the command's own response travels.
 */
static urdos_sw rmac_command(urdos_scp03 *card, test_host *host, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *field,
                             size_t field_len)
{
    uint8_t plain[5u + 16u];
    uint8_t apdu[64];
    uint8_t data[URDOS_SCP03_RESPONSE_MAX];
    uint8_t back[URDOS_SCP03_RESPONSE_MAX];
    size_t plain_len = 4u;
    size_t len;
    size_t data_len = 0u;
    size_t back_len = 99u;
    urdos_sw sw;

    plain[0] = 0x80u;
    plain[1] = ins;
    plain[2] = p1;
    plain[3] = p2;
    if (field_len != 0u) {
        plain[plain_len++] = (uint8_t)field_len;
        memcpy(&plain[plain_len], field, field_len);
        plain_len += field_len;
    }
    len = host_wrap(host, 0x84u, plain, plain_len, apdu);
    CHECK_EQ_U(urdos_scp03_unwrap(card, apdu, &len), URDOS_SW_OK);
    CHECK_EQ_U(len, plain_len);
    if (ins == URDOS_SCP03_INS_BEGIN_RMAC_SESSION) {
        sw = urdos_scp03_begin_rmac(card, apdu[2], apdu[3], &apdu[4u + (field_len != 0u ? 1u : 0u)], field_len);
    } else {
        sw = urdos_scp03_end_rmac(card, apdu[2], apdu[3], field_len);
    }
    CHECK(urdos_scp03_wrap(card, data, &data_len, sizeof(data), sw));
    CHECK(host_unwrap(host, host->level, data, data_len, sw, back, &back_len));
    CHECK_EQ_U(back_len, 0u);
    return sw;
}

static const uint8_t I_ROWS[6] = { 0x00u, 0x10u, 0x20u, 0x30u, 0x60u, 0x70u };
static const uint8_t P1_ROWS[6] = { 0x33u, 0x13u, 0x11u, 0x03u, 0x01u, 0x00u };

static bool in_rows(const uint8_t rows[6], unsigned value)
{
    size_t r;

    for (r = 0u; r < 6u; r++) {
        if (rows[r] == value) {
            return true;
        }
    }
    return false;
}

/* The most command data a level takes: Lc of one octet, the C-MAC, and whole blocks with a padding octet at least. */
static size_t command_room(uint8_t level)
{
    if ((level & URDOS_SCP03_C_MAC) == 0u) {
        return 255u;
    }
    return (level & URDOS_SCP03_C_DECRYPTION) != 0u ? 239u : 247u;
}

static size_t response_room(uint8_t level)
{
    if ((level & URDOS_SCP03_R_MAC) == 0u) {
        return 256u;
    }
    return (level & URDOS_SCP03_R_ENCRYPTION) != 0u ? 239u : 248u;
}

/* Every key length, every level, every length of command data and of response data, with and without an Le. */
static void every_length(void)
{
    uint8_t kvn;
    size_t r;
    size_t n;

    for (kvn = 0x30u; kvn <= 0x32u; kvn++) {
        for (r = 0u; r < 6u; r++) {
            urdos_scp03 card;
            test_host host;
            uint8_t level = P1_ROWS[r];

            memset(&card, 0, sizeof(card));
            CHECK_EQ_U(open_session(&card, &host, kvn, URDOS_SCP03_I_RMAC_RENC, level), URDOS_SW_OK);
            for (n = 0u; n <= command_room(level); n++) {
                exchange(&card, &host, 0x84u, n, (n & 1u) != 0u, n % 40u, URDOS_SW_OK);
            }
            for (n = 0u; n <= response_room(level); n++) {
                exchange(&card, &host, 0x84u, n % 23u, (n & 1u) == 0u, n, (n % 5u == 0u) ? 0x6310u : URDOS_SW_OK);
            }
            CHECK_EQ_U(urdos_scp03_response_room(&card, URDOS_SCP03_RESPONSE_MAX), response_room(level));
            CHECK_EQ_U(urdos_scp03_level(&card), URDOS_SCP03_AUTHENTICATED | level);
            CHECK_EQ_U(card.counter, (level & URDOS_SCP03_C_MAC) != 0u ? command_room(level) + response_room(level) + 2u : 0u);
            urdos_scp03_terminate(&card);
        }
    }
}

/* ------------------------------------------------------------------------------------------------------------- */
/* The tables. */

/* Table 5-1: every value of "i". */
static void table_5_1(void)
{
    unsigned i;
    unsigned valid = 0u;

    for (i = 0u; i < 256u; i++) {
        urdos_scp03 channel;
        urdos_scp03_keys keys;
        uint8_t out[URDOS_SCP03_INIT_RESPONSE_MAX];
        static const uint8_t challenge[URDOS_SCP03_CHALLENGE_MAX] = { 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u,
                                                                      9u, 10u, 11u, 12u, 13u, 14u, 15u, 16u };
        static const uint8_t sequence[URDOS_SCP03_SEQUENCE] = { 0x12u, 0x34u, 0x56u };
        size_t out_len = 99u;
        /* The table as this test reads it: b8 reserved and b4 to b2 RFU, zero; b7 b6 '00', '01' or '11'; b5 free; b1 S8
         * or S16 (Amendment D v1.2 Table 5-1, page 15), with challenges and cryptograms of 8 or 16 octets. */
        bool expected = (i & 0x80u) == 0u && (i & 0x0Eu) == 0u && ((i >> 5) & 0x03u) != 0x02u;
        size_t s = (i & 0x01u) != 0u ? 16u : 8u;
        urdos_sw sw;

        CHECK_EQ_U(expected, in_rows(I_ROWS, i & 0xFEu) && (i & 0x80u) == 0u);
        CHECK_EQ_U(urdos_scp03_i_valid((uint8_t)i), expected);
        CHECK_EQ_U(urdos_scp03_s_len((uint8_t)i), s);
        memset(&channel, 0, sizeof(channel));
        key_set(0x30u, &keys);
        sw = urdos_scp03_initialize_update(&channel, &keys, (uint8_t)i, 0x30u, NO_DIVERSIFICATION, challenge, s,
                                           challenge, sequence, out, sizeof(out), &out_len);
        if (!expected) {
            CHECK_EQ_U(sw, URDOS_SW_EXEC_MEMORY_UNCHANGED);
            CHECK_EQ_U(out_len, 0u);
            CHECK(all_zero(&channel, sizeof(channel)));
            continue;
        }
        valid++;
        CHECK_EQ_U(sw, URDOS_SW_OK);
        /* b5: the sequence counter is there with a pseudo-random challenge and only then (Table 7-3). */
        CHECK_EQ_U(out_len, 13u + 2u * s + ((i & 0x10u) != 0u ? 3u : 0u));
        if ((i & 0x10u) != 0u) {
            CHECK(memcmp(&out[13u + 2u * s], sequence, sizeof(sequence)) == 0);
        }
        /* The key information: the Key Version Number, '03' and "i" (clause 7.1.1.6). */
        CHECK(out[10] == 0x30u && out[11] == 0x03u && out[12] == i);
        CHECK(memcmp(&out[13], challenge, s) == 0);
        /* b6: S-RMAC is derived when "i" offers R-MAC, and not otherwise (clause 6.2.1). */
        CHECK_EQ_U(all_zero(channel.s_rmac, sizeof(channel.s_rmac)), (i & 0x20u) == 0u);
        CHECK(!all_zero(channel.s_enc, 16u) && !all_zero(channel.s_mac, 16u));
        CHECK_EQ_U(channel.i, i);
    }
    CHECK_EQ_U(valid, 12u);
}

/* Table 7-6 and clause 5.5: every P1 of EXTERNAL AUTHENTICATE under every "i". */
static void table_7_6(void)
{
    size_t r;
    unsigned p1;
    unsigned opened = 0u;

    for (r = 0u; r < 6u; r++) {
        for (p1 = 0u; p1 < 256u; p1++) {
            urdos_scp03 card;
            test_host host;
            uint8_t i = I_ROWS[r];
            /* A row of the table, and a response protection "i" offers: R-MAC with b6, R-ENCRYPTION with b7 b6. */
            bool expected = in_rows(P1_ROWS, p1) && ((p1 & 0x10u) == 0u || (i & 0x20u) != 0u)
                            && ((p1 & 0x20u) == 0u || (i & 0x60u) == 0x60u);
            urdos_sw sw;

            CHECK_EQ_U(urdos_scp03_level_valid((uint8_t)p1), in_rows(P1_ROWS, p1));
            memset(&card, 0, sizeof(card));
            sw = open_session(&card, &host, 0x31u, i, (uint8_t)p1);
            if (expected) {
                opened++;
                CHECK_EQ_U(sw, URDOS_SW_OK);
                CHECK_EQ_U(card.state, URDOS_SCP03_OPEN);
                /* Clause 5.5: AUTHENTICATED and the bits of P1, C_MAC with 'x1' and 'x3', C_DECRYPTION with 'x3',
                 * R_MAC with '1x' and '3x', R_ENCRYPTION with '3x'. */
                CHECK_EQ_U(urdos_scp03_level(&card), 0x80u | p1);
                exchange(&card, &host, 0x84u, 20u, true, 20u, URDOS_SW_OK);
            } else {
                /* CIC v2.1 clause 5.4.2: rejected, so terminated, and nothing of the session is left. */
                CHECK_EQ_U(sw, URDOS_SW_INCORRECT_P1P2);
                CHECK_EQ_U(card.state, URDOS_SCP03_NONE);
                CHECK_EQ_U(urdos_scp03_level(&card), 0u);
                CHECK(all_zero(&card, sizeof(card)));
            }
        }
    }
    /* "i" '00' and '10' open three levels each, '20' and '30' five, '60' and '70' all six. */
    CHECK_EQ_U(opened, 2u * 3u + 2u * 5u + 2u * 6u);
}

/* Clause 5.5, its last two entries, and clause 7.1.3.7: BEGIN R-MAC SESSION at every level with both values of P1. */
static void begin_end_rmac(void)
{
    size_t r;
    size_t b;
    unsigned p1;
    unsigned p2;
    static const uint8_t begin[2] = { 0x10u, 0x30u };
    static const uint8_t lv[3] = { 0x02u, 0xAAu, 0xBBu };

    for (r = 0u; r < 6u; r++) {
        for (b = 0u; b < 2u; b++) {
            urdos_scp03 card;
            test_host host;
            uint8_t level = P1_ROWS[r];
            /* Clause 7.1.3.7: '6985' when R-ENCRYPTION was in EXTERNAL AUTHENTICATE; when P1 is '10' and R-MAC was;
             * when C-MAC was not; when P1 is '30' and C-DECRYPTION was not. */
            bool refused = (level & 0x20u) != 0u || (begin[b] == 0x10u && (level & 0x10u) != 0u) || (level & 0x01u) == 0u
                           || (begin[b] == 0x30u && (level & 0x02u) == 0u);
            uint8_t after = refused ? level : (uint8_t)(level | begin[b]);

            memset(&card, 0, sizeof(card));
            CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, level), URDOS_SW_OK);
            exchange(&card, &host, 0x84u, 3u, false, 3u, URDOS_SW_OK);
            /* Its own response is still as the level before has it (clauses 7.1.3.3 and 7.1.3.6): rmac_command
             * holds it to that. Not aborted either way. */
            CHECK_EQ_U(rmac_command(&card, &host, URDOS_SCP03_INS_BEGIN_RMAC_SESSION, begin[b], 0x01u, lv, sizeof(lv)),
                       refused ? URDOS_SW_CONDITIONS_NOT_SATISFIED : URDOS_SW_OK);
            CHECK_EQ_U(card.state, URDOS_SCP03_OPEN);
            CHECK_EQ_U(card.rmac_session, !refused);
            CHECK_EQ_U(urdos_scp03_level(&card), 0x80u | after);
            host.level = after;
            exchange(&card, &host, 0x84u, 17u, true, 33u, URDOS_SW_OK);
            exchange(&card, &host, 0x84u, 0u, true, 0u, 0x6200u);
            if (refused) {
                CHECK_EQ_U(urdos_scp03_end_rmac(&card, 0x00u, 0x03u, 0u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
                continue;
            }
            /* A second BEGIN (clause 7.1.3.1 leaves it open): refused, and nothing changes. */
            CHECK_EQ_U(rmac_command(&card, &host, URDOS_SCP03_INS_BEGIN_RMAC_SESSION, begin[b], 0x01u, lv, sizeof(lv)),
                       URDOS_SW_CONDITIONS_NOT_SATISFIED);
            CHECK_EQ_U(urdos_scp03_level(&card), 0x80u | after);
            CHECK(card.rmac_session);
            exchange(&card, &host, 0x84u, 5u, true, 5u, URDOS_SW_OK);
            /* Table 7-12 and clause 7.1.4.3: P1 '00', P2 '03', and nothing else. An error ends nothing (clause 7.1.4.1). */
            for (p1 = 0u; p1 < 256u; p1 += 51u) {
                for (p2 = 0u; p2 < 256u; p2++) {
                    if (p1 != 0x00u || p2 != 0x03u) {
                        CHECK_EQ_U(urdos_scp03_end_rmac(&card, (uint8_t)p1, (uint8_t)p2, 0u), URDOS_SW_INCORRECT_P1P2);
                    }
                }
            }
            CHECK_EQ_U(urdos_scp03_end_rmac(&card, 0x00u, 0x03u, 1u), URDOS_SW_WRONG_LENGTH);
            CHECK(card.rmac_session && card.state == URDOS_SCP03_OPEN);
            CHECK_EQ_U(urdos_scp03_level(&card), 0x80u | after);
            exchange(&card, &host, 0x84u, 5u, true, 5u, URDOS_SW_OK);
            /* Clause 7.1.4.6: the response of END still carries the R-MAC, which rmac_command holds it to. */
            CHECK_EQ_U(rmac_command(&card, &host, URDOS_SCP03_INS_END_RMAC_SESSION, 0x00u, 0x03u, NULL, 0u), URDOS_SW_OK);
            CHECK_EQ_U(urdos_scp03_level(&card), 0x80u | level);
            CHECK(!card.rmac_session);
            host.level = level;
            exchange(&card, &host, 0x84u, 9u, true, 9u, URDOS_SW_OK);
            CHECK_EQ_U(rmac_command(&card, &host, URDOS_SCP03_INS_END_RMAC_SESSION, 0x00u, 0x03u, NULL, 0u),
                       URDOS_SW_CONDITIONS_NOT_SATISFIED);
            /* And a new R-MAC session after the first, this one with no data field at all (Table 7-8). */
            CHECK_EQ_U(rmac_command(&card, &host, URDOS_SCP03_INS_BEGIN_RMAC_SESSION, begin[b], 0x01u, NULL, 0u), URDOS_SW_OK);
            CHECK_EQ_U(urdos_scp03_level(&card), 0x80u | after);
            host.level = after;
            exchange(&card, &host, 0x84u, 2u, false, 31u, URDOS_SW_OK);
            /* The R-MAC session ends with the secure channel (clause 7.1.4.1). */
            urdos_scp03_terminate(&card);
            CHECK(all_zero(&card, sizeof(card)));
        }
    }
    /* Tables 7-9 and 7-10: every P1 and P2. And the levels "i" does not offer. */
    {
        urdos_scp03 card;
        test_host host;

        memset(&card, 0, sizeof(card));
        CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, 0x03u), URDOS_SW_OK);
        for (p1 = 0u; p1 < 256u; p1++) {
            for (p2 = 0u; p2 < 256u; p2++) {
                if ((p1 != 0x10u && p1 != 0x30u) || p2 != 0x01u) {
                    CHECK_EQ_U(urdos_scp03_begin_rmac(&card, (uint8_t)p1, (uint8_t)p2, lv, sizeof(lv)), URDOS_SW_INCORRECT_P1P2);
                }
            }
        }
        CHECK(!card.rmac_session && card.next_level == 0x03u && card.state == URDOS_SCP03_OPEN);
        CHECK_EQ_U(open_session(&card, &host, 0x30u, 0x00u, 0x03u), URDOS_SW_OK);
        CHECK_EQ_U(urdos_scp03_begin_rmac(&card, 0x10u, 0x01u, lv, sizeof(lv)), URDOS_SW_INCORRECT_P1P2);
        CHECK_EQ_U(urdos_scp03_begin_rmac(&card, 0x30u, 0x01u, lv, sizeof(lv)), URDOS_SW_INCORRECT_P1P2);
        CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC, 0x03u), URDOS_SW_OK);
        CHECK_EQ_U(urdos_scp03_begin_rmac(&card, 0x30u, 0x01u, lv, sizeof(lv)), URDOS_SW_INCORRECT_P1P2);
        CHECK_EQ_U(urdos_scp03_begin_rmac(&card, 0x10u, 0x01u, lv, sizeof(lv)), URDOS_SW_OK);
        /* Outside a session neither command does anything (clause 7.1.3.1). */
        urdos_scp03_terminate(&card);
        CHECK_EQ_U(urdos_scp03_begin_rmac(&card, 0x10u, 0x01u, lv, sizeof(lv)), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        CHECK_EQ_U(urdos_scp03_end_rmac(&card, 0x00u, 0x03u, 0u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        CHECK(all_zero(&card, sizeof(card)));
    }
}

/* ------------------------------------------------------------------------------------------------------------- */
/* Clause 5.6, rule by rule. */

static void protocol_rules(void)
{
    urdos_scp03 card;
    test_host host;
    test_host saved;
    uint8_t plain[9] = { 0x80u, 0xE0u, 0x00u, 0x00u, 0x04u, 0x11u, 0x22u, 0x33u, 0x44u };
    uint8_t apdu[URDOS_SCP03_COMMAND_MAX + URDOS_SCP03_BLOCK];
    uint8_t copy[URDOS_SCP03_COMMAND_MAX + URDOS_SCP03_BLOCK];
    uint8_t data[URDOS_SCP03_RESPONSE_MAX];
    uint8_t ea[21];
    size_t len;
    size_t data_len;
    size_t r;

    memset(&card, 0, sizeof(card));
    /* Rule 1: the initiation sets the level of EXTERNAL AUTHENTICATE, at least AUTHENTICATED. */
    for (r = 0u; r < 6u; r++) {
        CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, P1_ROWS[r]), URDOS_SW_OK);
        CHECK_EQ_U(urdos_scp03_level(&card), URDOS_SCP03_AUTHENTICATED | P1_ROWS[r]);
        CHECK((urdos_scp03_level(&card) & URDOS_SCP03_AUTHENTICATED) != 0u);
        /* Rule 2: it applies to the whole session. */
        exchange(&card, &host, 0x84u, 1u, false, 1u, URDOS_SW_OK);
        exchange(&card, &host, 0x84u, 2u, true, 0u, 0x6A80u);
        exchange(&card, &host, 0x84u, 0u, false, 2u, 0x6283u);
        CHECK_EQ_U(urdos_scp03_level(&card), URDOS_SCP03_AUTHENTICATED | P1_ROWS[r]);
    }
    /* Rule 2, the other half: modified at the request of the application (BEGIN R-MAC SESSION). */
    CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, 0x01u), URDOS_SW_OK);
    exchange(&card, &host, 0x84u, 1u, false, 1u, URDOS_SW_OK);
    CHECK_EQ_U(rmac_command(&card, &host, URDOS_SCP03_INS_BEGIN_RMAC_SESSION, 0x10u, 0x01u, NULL, 0u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_scp03_level(&card), URDOS_SCP03_AUTHENTICATED | 0x11u);

    /* Rule 3, second case: NO_SECURITY_LEVEL and no session aborted: no verification, the command as it is, and
     * the response as it is; a class that claims secure messaging changes nothing. */
    urdos_scp03_terminate(&card);
    memcpy(apdu, plain, sizeof(plain));
    apdu[0] = 0x84u;
    len = sizeof(plain);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
    CHECK(len == sizeof(plain) && apdu[0] == 0x84u && memcmp(&apdu[1], &plain[1], sizeof(plain) - 1u) == 0);
    data_len = 4u;
    memcpy(data, &plain[5], 4u);
    CHECK(urdos_scp03_wrap(&card, data, &data_len, sizeof(data), 0x6A80u));
    CHECK(data_len == 4u && memcmp(data, &plain[5], 4u) == 0);
    CHECK(all_zero(&card, sizeof(card)));
    CHECK_EQ_U(urdos_scp03_level(&card), 0u);

    /* Rule 4: in an active session the command is checked by the level whatever its class says. A command with
     * the C-MAC and a class without the indication is taken ... */
    for (r = 0u; r < 5u; r++) {
        CHECK_EQ_U(open_session(&card, &host, 0x32u, URDOS_SCP03_I_RMAC_RENC, P1_ROWS[r]), URDOS_SW_OK);
        exchange(&card, &host, 0x80u, 4u, true, 4u, URDOS_SW_OK);
        /* ... one with an ISO secure messaging indication too ... */
        exchange(&card, &host, 0x8Cu, 4u, true, 4u, URDOS_SW_OK);
        /* Rule 4, third case: the session stays active and the level unmodified. */
        CHECK_EQ_U(card.state, URDOS_SCP03_OPEN);
        CHECK_EQ_U(urdos_scp03_level(&card), URDOS_SCP03_AUTHENTICATED | P1_ROWS[r]);
        /* ... and, rule 4 first case, one without the C-MAC is rejected with a security error, the session
         * aborted and the level NO_SECURITY_LEVEL, with the indication in its class or without. */
        memcpy(apdu, plain, sizeof(plain));
        apdu[0] = (r % 2u == 0u) ? 0x84u : 0x80u;
        len = sizeof(plain);
        CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), SW_SECURITY);
        CHECK_EQ_U(len, 0u);
        CHECK_EQ_U(card.state, URDOS_SCP03_ABORTED);
        CHECK_EQ_U(urdos_scp03_level(&card), 0u);
        /* The session keys are gone with it. */
        CHECK(all_zero(card.s_enc, sizeof(card.s_enc)) && all_zero(card.s_mac, sizeof(card.s_mac))
              && all_zero(card.s_rmac, sizeof(card.s_rmac)) && all_zero(card.chaining, sizeof(card.chaining)));
    }
    /* A level that deciphers, and a command with a C-MAC whose data field is plain: it does not match the level. */
    CHECK_EQ_U(open_session(&card, &host, 0x32u, URDOS_SCP03_I_RMAC_RENC, 0x03u), URDOS_SW_OK);
    host.level = 0x01u;
    len = host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), SW_SECURITY);
    CHECK_EQ_U(card.state, URDOS_SCP03_ABORTED);
    /* Sixteen octets of plain data under a right C-MAC: deciphered, they have no padding. */
    CHECK_EQ_U(open_session(&card, &host, 0x32u, URDOS_SCP03_I_RMAC_RENC, 0x03u), URDOS_SW_OK);
    host.level = 0x01u;
    apdu[0] = 0x80u;
    apdu[1] = 0xE0u;
    apdu[2] = 0x00u;
    apdu[3] = 0x00u;
    apdu[4] = 0x10u;
    memset(&apdu[5], 0x5Au, 16u);
    memcpy(copy, apdu, 21u);
    len = host_wrap(&host, 0x84u, copy, 21u, apdu);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), SW_SECURITY);
    CHECK_EQ_U(card.state, URDOS_SCP03_ABORTED);

    /* Rule 4, second case: a security error (a C-MAC that is wrong in one bit, wherever). */
    for (r = 0u; r < 5u; r++) {
        size_t bit;
        size_t wrapped_len;

        CHECK_EQ_U(open_session(&card, &host, 0x31u, URDOS_SCP03_I_RMAC_RENC, P1_ROWS[r]), URDOS_SW_OK);
        saved = host;
        wrapped_len = host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
        for (bit = 0u; bit < 8u * wrapped_len; bit++) {
            urdos_scp03 trial = card;
            /* The class: the channel number (b2 b1) and the indication (b4 b3) are not under the C-MAC (clause
             * 6.2.4), and b7 makes it a class of the further coding, whose channel number is not either. */
            bool free_bit = bit == 0u || bit == 1u || bit == 2u || bit == 3u || bit == 6u;

            memcpy(copy, apdu, wrapped_len);
            copy[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
            len = wrapped_len;
            if (bit / 8u == 4u) {
                /* Lc changed: the length no longer fits, or the C-MAC is looked for elsewhere. */
                CHECK_EQ_U(urdos_scp03_unwrap(&trial, copy, &len), SW_SECURITY);
            } else if (free_bit) {
                CHECK_EQ_U(urdos_scp03_unwrap(&trial, copy, &len), URDOS_SW_OK);
                CHECK(len == sizeof(plain) && memcmp(&copy[1], &plain[1], sizeof(plain) - 1u) == 0);
            } else {
                CHECK_EQ_U(urdos_scp03_unwrap(&trial, copy, &len), SW_SECURITY);
                CHECK(len == 0u && trial.state == URDOS_SCP03_ABORTED && urdos_scp03_level(&trial) == 0u);
            }
        }
        /* The sequence (clause 5.3): the same command again, and a command with the one before it left out. */
        len = wrapped_len;
        memcpy(copy, apdu, wrapped_len);
        CHECK_EQ_U(urdos_scp03_unwrap(&card, copy, &len), URDOS_SW_OK);
        data_len = 0u;
        CHECK(urdos_scp03_wrap(&card, data, &data_len, sizeof(data), URDOS_SW_OK));
        {
            urdos_scp03 trial = card;

            len = wrapped_len;
            memcpy(copy, apdu, wrapped_len);
            CHECK_EQ_U(urdos_scp03_unwrap(&trial, copy, &len), SW_SECURITY);
            (void)host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
            len = host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
            trial = card;
            CHECK_EQ_U(urdos_scp03_unwrap(&trial, apdu, &len), SW_SECURITY);
        }
        (void)saved;
    }

    /* Rule 3, first case, and rule 5: aborted is not terminated. Every command is rejected with a security error,
     * a plain one, one of the session; nothing is protected; and it stays so. */
    CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, 0x33u), URDOS_SW_OK);
    saved = host;
    len = host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
    apdu[len - 1u] ^= 0x01u;
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), SW_SECURITY);
    for (r = 0u; r < 3u; r++) {
        CHECK_EQ_U(card.state, URDOS_SCP03_ABORTED);
        memcpy(apdu, plain, sizeof(plain));
        len = sizeof(plain);
        CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), SW_SECURITY);
        CHECK_EQ_U(len, 0u);
        host = saved;
        len = host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
        CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), SW_SECURITY);
        CHECK_EQ_U(urdos_scp03_begin_rmac(&card, 0x10u, 0x01u, NULL, 0u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        data_len = 3u;
        CHECK(urdos_scp03_wrap(&card, data, &data_len, sizeof(data), URDOS_SW_OK) && data_len == 3u);
        CHECK_EQ_U(urdos_scp03_level(&card), 0u);
    }
    /* CIC v2.1 clause 5.4.2: EXTERNAL AUTHENTICATE in an aborted session, well formed or not, is not after an
     * INITIALIZE UPDATE: '6985', and rejected, so the session is terminated and the next command is not checked. */
    for (r = 0u; r < 2u; r++) {
        memset(ea, 0, sizeof(ea));
        ea[0] = 0x84u;
        ea[1] = 0x82u;
        ea[2] = 0x01u;
        ea[4] = 0x10u;
        CHECK_EQ_U(card.state, URDOS_SCP03_ABORTED);
        CHECK_EQ_U(urdos_scp03_external_authenticate(&card, ea, (r == 0u) ? sizeof(ea) : 4u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        CHECK_EQ_U(card.state, URDOS_SCP03_NONE);
        CHECK(all_zero(&card, sizeof(card)));
        memcpy(apdu, plain, sizeof(plain));
        len = sizeof(plain);
        CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
        CHECK(len == sizeof(plain) && memcmp(apdu, plain, sizeof(plain)) == 0);
        CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, 0x33u), URDOS_SW_OK);
        len = host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
        apdu[len - 1u] ^= 0x01u;
        CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), SW_SECURITY);
    }
    urdos_scp03_terminate(&card);
    /* Rule 6: terminated, aborted or open, by a new INITIALIZE UPDATE ... */
    CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, 0x13u), URDOS_SW_OK);
    exchange(&card, &host, 0x84u, 4u, true, 4u, URDOS_SW_OK);
    {
        urdos_scp03_keys keys;
        size_t out_len = 0u;

        key_set(0x30u, &keys);
        /* ... also by one that is refused (a host challenge of 7 octets), from an open session ... */
        CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x70u, 0x30u, NO_DIVERSIFICATION, plain, 7u, plain, plain, data,
                                                 sizeof(data), &out_len),
                   URDOS_SW_WRONG_LENGTH);
        CHECK(all_zero(&card, sizeof(card)) && out_len == 0u);
        /* ... and by one that is answered: only EXTERNAL AUTHENTICATE goes on from there. */
        CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, 0x13u), URDOS_SW_OK);
        CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x70u, 0x30u, NO_DIVERSIFICATION, plain, 8u, plain, plain, data,
                                                 sizeof(data), &out_len),
                   URDOS_SW_OK);
        CHECK_EQ_U(card.state, URDOS_SCP03_INITIATED);
        CHECK_EQ_U(urdos_scp03_level(&card), 0u);
        CHECK_EQ_U(card.counter, 0u);
        CHECK(all_zero(card.chaining, sizeof(card.chaining)));
    }
    /* ... and by the end of the application session, of the logical channel, of the card session, or by the
     * application itself: all of them the owner's call of urdos_scp03_terminate. Nothing is left (GPCS 10.2.3). */
    CHECK_EQ_U(open_session(&card, &host, 0x32u, URDOS_SCP03_I_RMAC_RENC, 0x33u), URDOS_SW_OK);
    exchange(&card, &host, 0x84u, 4u, true, 4u, URDOS_SW_OK);
    urdos_scp03_terminate(&card);
    CHECK(all_zero(&card, sizeof(card)));
    CHECK_EQ_U(card.state, URDOS_SCP03_NONE);
    len = host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
    memcpy(copy, apdu, len);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
    CHECK(memcmp(copy, apdu, len) == 0);
    /* An aborted session terminated: commands pass again. */
    CHECK_EQ_U(open_session(&card, &host, 0x32u, URDOS_SCP03_I_RMAC_RENC, 0x01u), URDOS_SW_OK);
    memcpy(apdu, plain, sizeof(plain));
    len = sizeof(plain);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), SW_SECURITY);
    urdos_scp03_terminate(&card);
    memcpy(apdu, plain, sizeof(plain));
    len = sizeof(plain);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
    CHECK(len == sizeof(plain) && memcmp(apdu, plain, sizeof(plain)) == 0);

    /* Clause 6.2.6: a counter at its end stops the session before an ICV repeats. */
    CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, 0x03u), URDOS_SW_OK);
    card.counter = UINT32_MAX - 1u;
    host.counter = UINT32_MAX - 1u;
    exchange(&card, &host, 0x84u, 4u, true, 4u, URDOS_SW_OK);
    CHECK_EQ_U(card.counter, UINT32_MAX);
    len = host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), SW_SECURITY);
    CHECK_EQ_U(card.state, URDOS_SCP03_ABORTED);
    urdos_scp03_terminate(&card);
}

/* Clause 6.2.4 and GPCS clause 11.1.4: every class byte a command of the session can come in. */
static void class_bytes(void)
{
    urdos_scp03 card;
    test_host host;
    unsigned cla;
    uint8_t plain[7] = { 0x80u, 0xE0u, 0x01u, 0x02u, 0x01u, 0x99u, 0x00u };
    uint8_t apdu[URDOS_SCP03_COMMAND_MAX];
    uint8_t ea[21];
    unsigned accepted = 0u;

    memset(&card, 0, sizeof(card));
    for (cla = 0u; cla < 256u; cla++) {
        size_t len;
        /* The class the off-card entity computed the C-MAC with, as this test reads the clause: the first coding
         * with channel zero, b4 clear and b3 set; from the further coding (b7 set) b8 and b5 are what is left. */
        uint8_t mac_class = (cla & 0x40u) != 0u ? (uint8_t)((cla & 0x90u) | 0x04u) : (uint8_t)((cla & 0xF0u) | 0x04u);
        uint8_t plain_class = (cla & 0x40u) != 0u ? (uint8_t)(cla & 0xDFu) : (uint8_t)(cla & 0xF3u);

        CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, 0x33u), URDOS_SW_OK);
        plain[0] = mac_class;
        len = host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
        /* host_wrap computes over '84'; the classes that are MAC'd as another get it wrong, as they must. */
        apdu[0] = (uint8_t)cla;
        if (mac_class == 0x84u) {
            accepted++;
            CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
            CHECK_EQ_U(apdu[0], plain_class);
            CHECK(len == sizeof(plain) && memcmp(&apdu[1], &plain[1], sizeof(plain) - 1u) == 0);
        } else {
            CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), SW_SECURITY);
        }
        /* EXTERNAL AUTHENTICATE: Table 7-5, '84' to '87', and 'E0' to 'EF' on the channels 4 to 19. */
        {
            urdos_scp03_keys keys;
            uint8_t out[URDOS_SCP03_INIT_RESPONSE_MAX];
            size_t out_len = 0u;
            bool expected = (cla >= 0x84u && cla <= 0x87u) || (cla >= 0xE0u && cla <= 0xEFu);

            key_set(0x31u, &keys);
            CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x00u, 0x31u, NO_DIVERSIFICATION, RECORDED_AID, 8u,
                                                     &RECORDED_AID[8], NULL, out, sizeof(out), &out_len),
                       URDOS_SW_OK);
            host_external_authenticate(&host, &card, (uint8_t)cla, 0x01u, ea);
            CHECK_EQ_U(urdos_scp03_external_authenticate(&card, ea, sizeof(ea)), expected ? URDOS_SW_OK : URDOS_SW_CLA_NOT_SUPPORTED);
            CHECK_EQ_U(card.state, expected ? URDOS_SCP03_OPEN : URDOS_SCP03_NONE);
        }
    }
    /* '80' to '8F' but for b5 clear only, and 'C0' to 'EF' but for b5 clear only: 16 and 32. */
    CHECK_EQ_U(accepted, 48u);
    urdos_scp03_terminate(&card);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* The status words of each command, and each function with what it must not trust. */

static void initialize_update_refusals(void)
{
    urdos_scp03 card;
    test_host host;
    urdos_scp03_keys keys;
    uint8_t challenge[16] = { 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u, 16u };
    uint8_t sequence[3] = { 0u, 0u, 9u };
    uint8_t out[URDOS_SCP03_INIT_RESPONSE_MAX + 1u];
    size_t out_len;
    size_t n;
    unsigned len;

    memset(&card, 0, sizeof(card));
    /* Table 7-2: Lc '08'. Every other length of the host challenge is '6700' (GPCS Table 11-10), and so is none. */
    for (n = 0u; n <= 16u; n++) {
        key_set(0x30u, &keys);
        CHECK_EQ_U(open_session(&card, &host, 0x30u, 0x70u, 0x33u), URDOS_SW_OK);
        out_len = 99u;
        memset(out, 0xEEu, sizeof(out));
        CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x70u, 0x30u, NO_DIVERSIFICATION, challenge, n, challenge, sequence,
                                                 out, URDOS_SCP03_INIT_RESPONSE_MAX, &out_len),
                   n == 8u ? URDOS_SW_OK : URDOS_SW_WRONG_LENGTH);
        CHECK_EQ_U(out_len, n == 8u ? 32u : 0u);
        CHECK_EQ_U(out[URDOS_SCP03_INIT_RESPONSE_MAX], 0xEEu);
        if (n != 8u) {
            /* Whatever the reason, no session is left (clause 5.6), and nothing was written. */
            CHECK(all_zero(&card, sizeof(card)));
            CHECK_EQ_U(out[0], 0xEEu);
        }
    }
    CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x70u, 0x30u, NO_DIVERSIFICATION, NULL, 8u, challenge, sequence, out,
                                             URDOS_SCP03_INIT_RESPONSE_MAX, &out_len),
               URDOS_SW_WRONG_LENGTH);
    /* Table 7-4 and clause 7.1.1.3: a key set that is not three keys of 16, 24 or 32 octets, or none. */
    for (len = 0u; len < 256u; len++) {
        key_set(0x30u, &keys);
        keys.len = (uint8_t)len;
        CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x70u, 0x30u, NO_DIVERSIFICATION, challenge, 8u, challenge, sequence,
                                                 out, URDOS_SCP03_INIT_RESPONSE_MAX, &out_len),
                   (len == 16u || len == 24u || len == 32u) ? URDOS_SW_OK : URDOS_SW_REFERENCED_DATA_NOT_FOUND);
        CHECK_EQ_U(card.state, (len == 16u || len == 24u || len == 32u) ? URDOS_SCP03_INITIATED : URDOS_SCP03_NONE);
    }
    CHECK_EQ_U(urdos_scp03_initialize_update(&card, NULL, 0x70u, 0x30u, NO_DIVERSIFICATION, challenge, 8u, challenge, sequence, out,
                                             URDOS_SCP03_INIT_RESPONSE_MAX, &out_len),
               URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    /* What only the caller can get wrong: no room for the response, by one octet and by all; no sequence counter. */
    key_set(0x30u, &keys);
    for (n = 0u; n <= URDOS_SCP03_INIT_RESPONSE_MAX; n++) {
        memset(out, 0xEEu, sizeof(out));
        CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x70u, 0x30u, NO_DIVERSIFICATION, challenge, 8u, challenge, sequence,
                                                 out, n, &out_len),
                   n >= 32u ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_UNCHANGED);
        CHECK(n >= 32u || (out[0] == 0xEEu && out_len == 0u && all_zero(&card, sizeof(card))));
        memset(out, 0xEEu, sizeof(out));
        CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x60u, 0x30u, NO_DIVERSIFICATION, challenge, 8u, challenge, NULL,
                                                 out, n, &out_len),
                   n >= 29u ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_UNCHANGED);
        CHECK(n >= 29u || (out[0] == 0xEEu && out_len == 0u));
        CHECK(out[n] == 0xEEu);
    }
    CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x70u, 0x30u, NO_DIVERSIFICATION, challenge, 8u, challenge, NULL, out,
                                             URDOS_SCP03_INIT_RESPONSE_MAX, &out_len),
               URDOS_SW_EXEC_MEMORY_UNCHANGED);
    CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x70u, 0x30u, NULL, challenge, 8u, challenge, sequence, out,
                                             URDOS_SCP03_INIT_RESPONSE_MAX, &out_len),
               URDOS_SW_EXEC_MEMORY_UNCHANGED);
    CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x70u, 0x30u, NO_DIVERSIFICATION, challenge, 8u, NULL, sequence, out,
                                             URDOS_SCP03_INIT_RESPONSE_MAX, &out_len),
               URDOS_SW_EXEC_MEMORY_UNCHANGED);
    CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x70u, 0x30u, NO_DIVERSIFICATION, challenge, 8u, challenge, sequence,
                                             NULL, URDOS_SCP03_INIT_RESPONSE_MAX, &out_len),
               URDOS_SW_EXEC_MEMORY_UNCHANGED);
    /* The response may be written where the host challenge came in: the challenge is read first. */
    {
        urdos_scp03 other;
        uint8_t buffer[URDOS_SCP03_INIT_RESPONSE_MAX];

        memset(&other, 0, sizeof(other));
        memcpy(buffer, challenge, 8u);
        CHECK_EQ_U(urdos_scp03_initialize_update(&other, &keys, 0x70u, 0x30u, NO_DIVERSIFICATION, buffer, 8u, &challenge[8], sequence,
                                                 buffer, sizeof(buffer), &out_len),
                   URDOS_SW_OK);
        CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x70u, 0x30u, NO_DIVERSIFICATION, challenge, 8u, &challenge[8],
                                                 sequence, out, URDOS_SCP03_INIT_RESPONSE_MAX, &out_len),
                   URDOS_SW_OK);
        CHECK(memcmp(buffer, out, 32u) == 0 && memcmp(&other, &card, sizeof(card)) == 0);
    }

    /* Clause 6.2.2.1: the sequence counter. */
    {
        uint32_t stored = 0u;
        uint8_t octets[3] = { 0xEEu, 0xEEu, 0xEEu };

        CHECK_EQ_U(urdos_scp03_sequence_next(&stored, octets), URDOS_SW_OK);
        CHECK(stored == 1u && octets[0] == 0x00u && octets[1] == 0x00u && octets[2] == 0x01u);
        stored = 0x0102FFu;
        CHECK_EQ_U(urdos_scp03_sequence_next(&stored, octets), URDOS_SW_OK);
        CHECK(stored == 0x010300u && octets[0] == 0x01u && octets[1] == 0x03u && octets[2] == 0x00u);
        stored = 0xFFFFFEu;
        CHECK_EQ_U(urdos_scp03_sequence_next(&stored, octets), URDOS_SW_OK);
        CHECK(stored == 0xFFFFFFu && octets[0] == 0xFFu && octets[1] == 0xFFu && octets[2] == 0xFFu);
        /* At the maximum: "conditions of use not satisfied", and nothing moves. */
        memset(octets, 0xEEu, sizeof(octets));
        CHECK_EQ_U(urdos_scp03_sequence_next(&stored, octets), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        CHECK(stored == 0xFFFFFFu && octets[0] == 0xEEu && octets[2] == 0xEEu);
        stored = 0x1000000u;
        CHECK_EQ_U(urdos_scp03_sequence_next(&stored, octets), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        CHECK(stored == 0x1000000u);
    }
    /* The pseudo-random challenge: an AID of 5 to 16 octets, a counter of three, a key set that is one. */
    {
        uint8_t first[8];
        uint8_t second[8];
        uint8_t aid[17];

        fill(aid, sizeof(aid), 0xA0u);
        key_set(0x31u, &keys);
        for (n = 0u; n <= 17u; n++) {
            memset(first, 0xEEu, sizeof(first));
            CHECK_EQ_U(urdos_scp03_pseudo_challenge(&keys, 1u, aid, n, first), n >= 5u && n <= 16u);
            CHECK(n >= 5u && n <= 16u ? !all_zero(first, 8u) : first[0] == 0xEEu);
        }
        CHECK(!urdos_scp03_pseudo_challenge(&keys, 1u, NULL, 8u, first));
        CHECK(!urdos_scp03_pseudo_challenge(NULL, 1u, aid, 8u, first));
        CHECK(urdos_scp03_pseudo_challenge(&keys, 0xFFFFFFu, aid, 8u, first));
        CHECK(!urdos_scp03_pseudo_challenge(&keys, 0x1000000u, aid, 8u, first));
        keys.len = 17u;
        CHECK(!urdos_scp03_pseudo_challenge(&keys, 1u, aid, 8u, first));
        /* It depends on each of its inputs: the counter, the AID, its length, the key. */
        key_set(0x31u, &keys);
        CHECK(urdos_scp03_pseudo_challenge(&keys, 1u, aid, 8u, first));
        CHECK(urdos_scp03_pseudo_challenge(&keys, 1u, aid, 8u, second) && memcmp(first, second, 8u) == 0);
        CHECK(urdos_scp03_pseudo_challenge(&keys, 2u, aid, 8u, second) && memcmp(first, second, 8u) != 0);
        CHECK(urdos_scp03_pseudo_challenge(&keys, 0x010001u, aid, 8u, second) && memcmp(first, second, 8u) != 0);
        CHECK(urdos_scp03_pseudo_challenge(&keys, 1u, aid, 9u, second) && memcmp(first, second, 8u) != 0);
        aid[7] ^= 0x01u;
        CHECK(urdos_scp03_pseudo_challenge(&keys, 1u, aid, 8u, second) && memcmp(first, second, 8u) != 0);
        aid[7] ^= 0x01u;
        keys.enc[23] ^= 0x01u;
        CHECK(urdos_scp03_pseudo_challenge(&keys, 1u, aid, 8u, second) && memcmp(first, second, 8u) != 0);
        keys.enc[23] ^= 0x01u;
        /* Key-ENC alone: the other two keys do not enter it. */
        keys.mac[0] ^= 0x01u;
        keys.dek[0] ^= 0x01u;
        CHECK(urdos_scp03_pseudo_challenge(&keys, 1u, aid, 8u, second) && memcmp(first, second, 8u) == 0);
    }
}

static void external_authenticate_refusals(void)
{
    urdos_scp03 card;
    urdos_scp03 before;
    test_host host;
    urdos_scp03_keys keys;
    uint8_t challenge[8] = { 8u, 7u, 6u, 5u, 4u, 3u, 2u, 1u };
    uint8_t out[URDOS_SCP03_INIT_RESPONSE_MAX];
    uint8_t ea[24];
    uint8_t copy[24];
    size_t out_len = 0u;
    size_t n;
    size_t bit;
    unsigned value;

    memset(&card, 0, sizeof(card));
    key_set(0x32u, &keys);
    /* Clause 7.1.2.1: nothing before it. '6985', and still no session. */
    memset(ea, 0, sizeof(ea));
    ea[0] = 0x84u;
    ea[1] = 0x82u;
    ea[4] = 0x10u;
    CHECK_EQ_U(urdos_scp03_external_authenticate(&card, ea, 21u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK(all_zero(&card, sizeof(card)));
    CHECK_EQ_U(urdos_scp03_external_authenticate(&card, NULL, 0u), URDOS_SW_CONDITIONS_NOT_SATISFIED);

    CHECK_EQ_U(urdos_scp03_initialize_update(&card, &keys, 0x70u, 0x32u, NO_DIVERSIFICATION, challenge, 8u, challenge, challenge,
                                             out, sizeof(out), &out_len),
               URDOS_SW_OK);
    before = card;
    host_external_authenticate(&host, &card, 0x84u, 0x33u, ea);
    /* Every length but the 21 octets of Table 7-5: nothing, one octet, a cut header, a cut data field, one more. */
    for (n = 0u; n <= 24u; n++) {
        card = before;
        memcpy(copy, ea, 21u);
        CHECK_EQ_U(urdos_scp03_external_authenticate(&card, copy, n), n == 21u ? URDOS_SW_OK : URDOS_SW_WRONG_LENGTH);
        CHECK_EQ_U(card.state, n == 21u ? URDOS_SCP03_OPEN : URDOS_SCP03_NONE);
        if (n != 21u) {
            /* CIC v2.1 clause 5.4.2: whatever it refuses, the session is terminated and nothing of it is left; the
             * right command after it finds no INITIALIZE UPDATE before it. */
            CHECK(all_zero(&card, sizeof(card)));
            memcpy(copy, ea, 21u);
            CHECK_EQ_U(urdos_scp03_external_authenticate(&card, copy, 21u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
        }
    }
    card = before;
    CHECK_EQ_U(urdos_scp03_external_authenticate(&card, NULL, 21u), URDOS_SW_WRONG_LENGTH);
    /* An Lc that claims more or less than is there, with the 21 octets and with as many as it claims. */
    for (value = 0u; value < 256u; value++) {
        if (value == 0x10u) {
            continue;
        }
        card = before;
        memcpy(copy, ea, 21u);
        copy[4] = (uint8_t)value;
        CHECK_EQ_U(urdos_scp03_external_authenticate(&card, copy, 21u), URDOS_SW_WRONG_LENGTH);
        CHECK(all_zero(&card, sizeof(card)));
    }
    /* Another instruction; P2 not '00' (clause 7.1.2.4). */
    for (value = 0u; value < 256u; value++) {
        card = before;
        memcpy(copy, ea, 21u);
        copy[1] = (uint8_t)value;
        CHECK_EQ_U(urdos_scp03_external_authenticate(&card, copy, 21u), value == 0x82u ? URDOS_SW_OK : URDOS_SW_INS_NOT_SUPPORTED);
        card = before;
        memcpy(copy, ea, 21u);
        copy[3] = (uint8_t)value;
        CHECK_EQ_U(urdos_scp03_external_authenticate(&card, copy, 21u), value == 0x00u ? URDOS_SW_OK : URDOS_SW_INCORRECT_P1P2);
        CHECK_EQ_U(card.state, value == 0x00u ? URDOS_SCP03_OPEN : URDOS_SCP03_NONE);
    }
    /* Table 7-7 and clause 6.2.3: any bit of the host cryptogram wrong under a right C-MAC is '6300'; any bit of
     * the C-MAC wrong is '6982', and a level changed under the C-MAC too. */
    for (bit = 0u; bit < 64u; bit++) {
        test_host other;
        uint8_t forged[21];

        card = before;
        card.host_cryptogram[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        host_external_authenticate(&other, &card, 0x84u, 0x33u, forged);
        card = before;
        CHECK_EQ_U(urdos_scp03_external_authenticate(&card, forged, sizeof(forged)), URDOS_SCP03_SW_HOST_CRYPTOGRAM);
        CHECK(all_zero(&card, sizeof(card)));
        CHECK_EQ_U(urdos_scp03_level(&card), 0u);
        card = before;
        memcpy(copy, ea, 21u);
        copy[13u + bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        CHECK_EQ_U(urdos_scp03_external_authenticate(&card, copy, 21u), SW_SECURITY);
        CHECK(all_zero(&card, sizeof(card)));
        /* The cryptogram changed without the C-MAC following: the C-MAC is looked at first. */
        card = before;
        memcpy(copy, ea, 21u);
        copy[5u + bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        CHECK_EQ_U(urdos_scp03_external_authenticate(&card, copy, 21u), SW_SECURITY);
    }
    card = before;
    memcpy(copy, ea, 21u);
    copy[2] = 0x13u;
    CHECK_EQ_U(urdos_scp03_external_authenticate(&card, copy, 21u), SW_SECURITY);
    /* The right command twice: the second does not follow an INITIALIZE UPDATE (CIC v2.1 clause 5.4.2), '6985', and
     * the session the first opened is terminated with it. */
    card = before;
    CHECK_EQ_U(urdos_scp03_external_authenticate(&card, ea, 21u), URDOS_SW_OK);
    CHECK(all_zero(card.host_cryptogram, sizeof(card.host_cryptogram)));
    CHECK_EQ_U(urdos_scp03_external_authenticate(&card, ea, 21u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK(all_zero(&card, sizeof(card)));
    /* Another command between INITIALIZE UPDATE and it: the initiation is over, and it finds none (clause 5.2). */
    card = before;
    memcpy(copy, ea, 21u);
    n = 21u;
    CHECK_EQ_U(urdos_scp03_unwrap(&card, copy, &n), URDOS_SW_OK);
    CHECK(n == 21u && memcmp(copy, ea, 21u) == 0 && all_zero(&card, sizeof(card)));
    CHECK_EQ_U(urdos_scp03_external_authenticate(&card, ea, 21u), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    /* A response between the two is not protected and changes nothing. */
    card = before;
    n = 3u;
    CHECK(urdos_scp03_wrap(&card, copy, &n, sizeof(copy), URDOS_SW_OK) && n == 3u);
    CHECK(memcmp(&card, &before, sizeof(card)) == 0);
    CHECK_EQ_U(urdos_scp03_external_authenticate(&card, ea, 21u), URDOS_SW_OK);
}

/* A command of the session cut at every length, and with every Lc. */
static void unwrap_refusals(void)
{
    size_t r;

    for (r = 0u; r < 5u; r++) {
        urdos_scp03 card;
        urdos_scp03 trial;
        test_host host;
        uint8_t plain[40];
        uint8_t apdu[80];
        uint8_t copy[80];
        size_t wrapped_len;
        size_t n;
        size_t len;
        unsigned lc;

        memset(&card, 0, sizeof(card));
        CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, P1_ROWS[r]), URDOS_SW_OK);
        plain[0] = 0x80u;
        plain[1] = 0xE0u;
        plain[2] = 0x00u;
        plain[3] = 0x00u;
        plain[4] = 0x21u;
        fill(&plain[5], 33u, 0x40u);
        plain[38] = 0x00u;
        wrapped_len = host_wrap(&host, 0x84u, plain, 39u, apdu);
        /* Nothing, one octet, a cut header, a cut data field, a cut C-MAC, the command without its Le, the command,
         * and octets after it. Only the last two but one are the command. */
        for (n = 0u; n <= wrapped_len + 3u; n++) {
            trial = card;
            memset(copy, 0, sizeof(copy));
            memcpy(copy, apdu, wrapped_len);
            len = n;
            if (n == wrapped_len || n == wrapped_len - 1u) {
                CHECK_EQ_U(urdos_scp03_unwrap(&trial, copy, &len), URDOS_SW_OK);
                CHECK_EQ_U(len, n == wrapped_len ? 39u : 38u);
                CHECK(memcmp(copy, plain, len) == 0);
            } else {
                CHECK_EQ_U(urdos_scp03_unwrap(&trial, copy, &len), SW_SECURITY);
                CHECK(len == 0u && trial.state == URDOS_SCP03_ABORTED);
            }
        }
        /* Every Lc but the right one: it claims more than is there, or less, or leaves no room for a C-MAC. */
        for (lc = 0u; lc < 256u; lc++) {
            if (lc == apdu[4]) {
                continue;
            }
            trial = card;
            memcpy(copy, apdu, wrapped_len);
            copy[4] = (uint8_t)lc;
            len = wrapped_len;
            CHECK_EQ_U(urdos_scp03_unwrap(&trial, copy, &len), SW_SECURITY);
            /* And with as many octets as it claims, which the C-MAC then does not cover. */
            trial = card;
            memset(copy, 0, sizeof(copy));
            memcpy(copy, apdu, wrapped_len);
            copy[4] = (uint8_t)lc;
            len = (5u + lc <= sizeof(copy)) ? 5u + lc : sizeof(copy);
            CHECK_EQ_U(urdos_scp03_unwrap(&trial, copy, &len), SW_SECURITY);
        }
        trial = card;
        len = wrapped_len;
        CHECK_EQ_U(urdos_scp03_unwrap(&trial, NULL, &len), SW_SECURITY);
        CHECK(len == 0u && trial.state == URDOS_SCP03_ABORTED);
        /* A header alone and a header with Le: no C-MAC, at any level that asks for one. */
        for (n = 4u; n <= 5u; n++) {
            trial = card;
            memcpy(copy, plain, 5u);
            len = n;
            CHECK_EQ_U(urdos_scp03_unwrap(&trial, copy, &len), SW_SECURITY);
        }
    }
    /* Where the level deciphers (clause 6.2.6): a data field that is no whole number of blocks, and paddings
     * that are none: no '80', only zeroes, an octet after the '80' that is not zero, and '80' with a block of
     * zeroes and more behind it, which GPCS Annex B.2.3 never makes. */
    {
        static const struct {
            uint8_t len;
            uint8_t last[4];
            bool good;
        } paddings[] = {
            { 16u, { 0x01u, 0x02u, 0x03u, 0x80u }, true },  { 16u, { 0x01u, 0x02u, 0x80u, 0x00u }, true },
            { 16u, { 0x01u, 0x02u, 0x03u, 0x04u }, false }, { 16u, { 0x00u, 0x00u, 0x00u, 0x00u }, false },
            { 16u, { 0x01u, 0x80u, 0x00u, 0x01u }, false }, { 16u, { 0x80u, 0x00u, 0x80u, 0x01u }, false },
            { 32u, { 0x00u, 0x00u, 0x00u, 0x00u }, false }, { 32u, { 0x01u, 0x02u, 0x03u, 0x81u }, false },
        };
        size_t p;

        for (p = 0u; p < COUNT(paddings); p++) {
            urdos_scp03 card;
            test_host host;
            uint8_t apdu[80];
            uint8_t mac[URDOS_SCP03_BLOCK];
            size_t len;
            size_t n = paddings[p].len;

            memset(&card, 0, sizeof(card));
            CHECK_EQ_U(open_session(&card, &host, 0x31u, URDOS_SCP03_I_RMAC_RENC, 0x13u), URDOS_SW_OK);
            host.counter++;
            apdu[0] = 0x84u;
            apdu[1] = 0xE0u;
            apdu[2] = 0x00u;
            apdu[3] = 0x00u;
            apdu[4] = (uint8_t)(n + 8u);
            /* '80' in the first block and zeroes to the end, unless the last four octets say otherwise. */
            memset(&apdu[5], 0, n);
            apdu[5u + 7u] = 0x80u;
            if (!all_zero(paddings[p].last, 4u) || n == 16u) {
                memcpy(&apdu[5u + n - 4u], paddings[p].last, 4u);
            }
            if (n == 16u && all_zero(paddings[p].last, 4u)) {
                apdu[5u + 7u] = 0x00u;
            }
            host_cbc(&host, false, false, &apdu[5], n);
            host_mac(&host, host.s_mac, apdu, 5u + n, mac);
            memcpy(&apdu[5u + n], mac, 8u);
            len = 5u + n + 8u;
            CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), paddings[p].good ? URDOS_SW_OK : SW_SECURITY);
            CHECK_EQ_U(card.state, paddings[p].good ? URDOS_SCP03_OPEN : URDOS_SCP03_ABORTED);
            if (!paddings[p].good) {
                /* What was deciphered is not left behind. */
                CHECK(len == 0u && all_zero(apdu, 5u + n + 8u));
            }
        }
        /* The longest padding there is, '80' and fifteen zeroes after a whole block of data, is taken. */
        {
            urdos_scp03 card;
            test_host host;
            uint8_t plain[5u + 16u];
            uint8_t apdu[80];
            size_t len;

            memset(&card, 0, sizeof(card));
            CHECK_EQ_U(open_session(&card, &host, 0x31u, URDOS_SCP03_I_RMAC_RENC, 0x03u), URDOS_SW_OK);
            plain[0] = 0x80u;
            plain[1] = 0xE0u;
            plain[2] = 0x00u;
            plain[3] = 0x00u;
            plain[4] = 0x10u;
            memset(&plain[5], 0x00u, 16u);
            len = host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
            CHECK_EQ_U(len, 5u + 32u + 8u);
            CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
            /* Data of zeroes keeps its zeroes: only the padding goes. */
            CHECK(len == sizeof(plain) && memcmp(apdu, plain, sizeof(plain)) == 0);
        }
    }
}

/* The response: every room it is given, against what the function for the room says. */
static void wrap_room(void)
{
    size_t r;
    size_t cap;
    size_t n;

    for (r = 0u; r < 6u; r++) {
        urdos_scp03 card;
        urdos_scp03 trial;
        test_host host;
        uint8_t level = P1_ROWS[r];
        uint8_t plain[5] = { 0x80u, 0xE0u, 0x00u, 0x00u, 0x00u };
        uint8_t apdu[32];
        uint8_t data[400];
        uint8_t back[400];
        size_t len;
        size_t back_len;

        memset(&card, 0, sizeof(card));
        CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, level), URDOS_SW_OK);
        len = host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
        CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
        for (cap = 0u; cap <= 300u; cap += (cap < 50u || cap > 230u) ? 1u : 7u) {
            size_t room = urdos_scp03_response_room(&card, cap);
            /* The room as this test computes it: 256 octets at most; the R-MAC off; whole blocks less one octet. */
            size_t limit = (cap > 256u) ? 256u : cap;
            size_t expected = limit;

            if ((level & URDOS_SCP03_R_MAC) != 0u) {
                expected = (limit < 8u) ? 0u : limit - 8u;
                if ((level & URDOS_SCP03_R_ENCRYPTION) != 0u) {
                    expected = (expected < 16u) ? 0u : expected / 16u * 16u - 1u;
                }
                CHECK_EQ_U(room, expected);
            } else {
                /* Nothing is added without R-MAC, and the function says what it was given. */
                CHECK_EQ_U(room, cap);
            }
            for (n = (room > 2u) ? room - 2u : 0u; n <= room + 18u && n <= sizeof(data) - 1u; n++) {
                bool fits = (level & URDOS_SCP03_R_MAC) == 0u || (n <= room && limit >= 8u);

                trial = card;
                memset(data, 0xEEu, sizeof(data));
                fill(data, n, (uint8_t)n);
                memcpy(back, data, sizeof(back));
                len = n;
                CHECK_EQ_U(urdos_scp03_wrap(&trial, data, &len, cap, URDOS_SW_OK), fits);
                if (fits) {
                    test_host other = host;

                    CHECK(len <= cap || (level & URDOS_SCP03_R_MAC) == 0u);
                    CHECK(host_unwrap(&other, level, data, len, URDOS_SW_OK, back, &back_len) && back_len == n);
                    CHECK_EQ_U(trial.state, URDOS_SCP03_OPEN);
                } else {
                    /* Not sent and not left in the buffer; the session goes on (GPCS v2.4 clause 10.2.3 aborts for
                     * a command), with this command's response given. Nothing past the room is touched, the wipe
                     * neither. */
                    CHECK(len == 0u && trial.state == URDOS_SCP03_OPEN && !trial.response_due);
                    CHECK(all_zero(data, (n < cap) ? n : cap));
                    CHECK(cap >= sizeof(data) || memcmp(&data[cap], &back[cap], sizeof(data) - cap) == 0);
                }
                /* Not one octet past the room it was given. */
                if ((level & URDOS_SCP03_R_MAC) != 0u && cap < sizeof(data) && n <= cap) {
                    CHECK_EQ_U(data[cap], 0xEEu);
                }
            }
        }
        if ((level & URDOS_SCP03_R_MAC) != 0u) {
            trial = card;
            len = 0u;
            CHECK(!urdos_scp03_wrap(&trial, NULL, &len, 16u, URDOS_SW_OK));
            CHECK_EQ_U(trial.state, URDOS_SCP03_OPEN);
        }
        /* Clause 6.2.5: an error status travels alone at a level with R-MAC; '9000', '62xx' and '63xx' do not. */
        {
            unsigned sw;

            for (sw = 0u; sw < 0x10000u; sw += 0x0055u) {
                bool error = sw != 0x9000u && (sw >> 8) != 0x62u && (sw >> 8) != 0x63u;

                trial = card;
                fill(data, 10u, 3u);
                len = 10u;
                CHECK(urdos_scp03_wrap(&trial, data, &len, 64u, (urdos_sw)sw));
                if ((level & URDOS_SCP03_R_MAC) == 0u) {
                    CHECK_EQ_U(len, 10u);
                } else if (error) {
                    /* And the data that was to leave protected or not at all is not left in the buffer. */
                    CHECK_EQ_U(len, 0u);
                    CHECK(all_zero(data, 10u));
                } else {
                    CHECK_EQ_U(len, (level & URDOS_SCP03_R_ENCRYPTION) != 0u ? 24u : 18u);
                }
                CHECK_EQ_U(trial.state, URDOS_SCP03_OPEN);
            }
            trial = card;
            len = 10u;
            CHECK(urdos_scp03_wrap(&trial, data, &len, 64u, URDOS_SW_OK));
            /* One response to one command: a second is left as it is. */
            len = 10u;
            fill(data, 10u, 3u);
            CHECK(urdos_scp03_wrap(&trial, data, &len, 64u, URDOS_SW_OK) && len == 10u);
        }
        /* Outside a session the room is the room. */
        urdos_scp03_terminate(&card);
        CHECK_EQ_U(urdos_scp03_response_room(&card, 300u), 300u);
        CHECK_EQ_U(urdos_scp03_response_room(&card, 0u), 0u);
    }
}

static void sensitive_data(void)
{
    urdos_scp03_keys keys;
    uint8_t data[64];
    uint8_t copy[64];
    size_t n;

    key_set(0x30u, &keys);
    /* Clause 6.2.8 and Figure 6-6: n blocks of 16 octets; nothing else is taken, and nothing else is touched. */
    for (n = 0u; n <= 49u; n++) {
        fill(data, sizeof(data), 0x77u);
        memcpy(copy, data, sizeof(data));
        CHECK_EQ_U(urdos_scp03_decrypt_sensitive(&keys, data, n), n != 0u && n % 16u == 0u);
        if (n == 0u || n % 16u != 0u) {
            CHECK(memcmp(data, copy, sizeof(data)) == 0);
        } else {
            CHECK(memcmp(data, copy, n) != 0 && memcmp(&data[n], &copy[n], sizeof(data) - n) == 0);
            /* The opposite of the encryption: CBC with an ICV of zeroes. */
            CHECK(urdos_aes_cbc(keys.dek, keys.len, false, data, n, data) && memcmp(data, copy, n) == 0);
        }
    }
    CHECK(!urdos_scp03_decrypt_sensitive(&keys, NULL, 16u));
    CHECK(!urdos_scp03_decrypt_sensitive(NULL, data, 16u));
    keys.len = 20u;
    CHECK(!urdos_scp03_decrypt_sensitive(&keys, data, 16u));
    /* Key-DEK and no other key. */
    key_set(0x30u, &keys);
    fill(data, 16u, 1u);
    memcpy(copy, data, 16u);
    CHECK(urdos_scp03_decrypt_sensitive(&keys, data, 16u));
    keys.enc[0] ^= 1u;
    keys.mac[0] ^= 1u;
    CHECK(urdos_scp03_decrypt_sensitive(&keys, copy, 16u) && memcmp(data, copy, 16u) == 0);
}

/* BEGIN R-MAC SESSION: its LV (clause 7.1.3.5) with a length that claims more, or less, than is there. */
static void begin_rmac_data(void)
{
    urdos_scp03 card;
    test_host host;
    uint8_t lv[8] = { 0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u };
    unsigned claimed;
    size_t len;

    memset(&card, 0, sizeof(card));
    for (claimed = 0u; claimed < 256u; claimed++) {
        for (len = 0u; len <= sizeof(lv); len++) {
            bool expected = len == 0u || len == 1u + claimed;

            CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, 0x01u), URDOS_SW_OK);
            lv[0] = (uint8_t)claimed;
            CHECK_EQ_U(urdos_scp03_begin_rmac(&card, 0x10u, 0x01u, lv, len), expected ? URDOS_SW_OK : URDOS_SW_WRONG_LENGTH);
            CHECK_EQ_U(card.rmac_session, expected);
            CHECK_EQ_U(card.state, URDOS_SCP03_OPEN);
        }
    }
    CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, 0x01u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_scp03_begin_rmac(&card, 0x10u, 0x01u, NULL, 1u), URDOS_SW_WRONG_LENGTH);
    urdos_scp03_terminate(&card);
}

/*
 * The status words: Table 7-4, Table 7-7, clauses 7.1.3.7 and 7.1.4.7, and the general error conditions of GPCS
 * Table 11-10, each row with the function that answers it here, or with whose it is.
 */
static void status_words(void)
{
    static const struct {
        unsigned sw;
        const char *who;
    } general[] = {
        { 0x6400u, "INITIALIZE UPDATE (what only the caller gets wrong)" },
        { 0x6700u, "INITIALIZE UPDATE, EXTERNAL AUTHENTICATE, BEGIN and END R-MAC SESSION" },
        { 0x6881u, NULL /* the logical channel is the caller's: the library knows none */ },
        { 0x6982u, "EXTERNAL AUTHENTICATE and every command of a session: the security error of clause 5.6" },
        { 0x6985u, "EXTERNAL AUTHENTICATE, the sequence counter, BEGIN and END R-MAC SESSION" },
        { 0x6A86u, "EXTERNAL AUTHENTICATE, BEGIN and END R-MAC SESSION" },
        { 0x6D00u, "EXTERNAL AUTHENTICATE given another instruction" },
        { 0x6E00u, "EXTERNAL AUTHENTICATE in a class without secure messaging" },
    };
    size_t g;
    unsigned answered = 0u;

    /* The names the tree has for them are these values. */
    CHECK_EQ_U(URDOS_SW_EXEC_MEMORY_UNCHANGED, 0x6400u);
    CHECK_EQ_U(URDOS_SW_WRONG_LENGTH, 0x6700u);
    CHECK_EQ_U(URDOS_SW_SECURITY_NOT_SATISFIED, 0x6982u);
    CHECK_EQ_U(URDOS_SW_CONDITIONS_NOT_SATISFIED, 0x6985u);
    CHECK_EQ_U(URDOS_SW_INCORRECT_P1P2, 0x6A86u);
    CHECK_EQ_U(URDOS_SW_INS_NOT_SUPPORTED, 0x6D00u);
    CHECK_EQ_U(URDOS_SW_CLA_NOT_SUPPORTED, 0x6E00u);
    CHECK_EQ_U(URDOS_SW_REFERENCED_DATA_NOT_FOUND, 0x6A88u); /* Table 7-4 */
    CHECK_EQ_U(URDOS_SCP03_SW_HOST_CRYPTOGRAM, 0x6300u);     /* Table 7-7 */
    CHECK_EQ_U(COUNT(general), 8u);
    for (g = 0u; g < COUNT(general); g++) {
        answered += general[g].who != NULL ? 1u : 0u;
    }
    /* Seven of the eight rows are answered by the functions above (the tests of each say where); '6881' is not. */
    CHECK_EQ_U(answered, 7u);
    CHECK_EQ_U(URDOS_SCP03_INS_INITIALIZE_UPDATE, 0x50u);
    CHECK_EQ_U(URDOS_SCP03_INS_EXTERNAL_AUTHENTICATE, 0x82u);
    CHECK_EQ_U(URDOS_SCP03_INS_BEGIN_RMAC_SESSION, 0x7Au);
    CHECK_EQ_U(URDOS_SCP03_INS_END_RMAC_SESSION, 0x78u);
    CHECK_EQ_U(URDOS_SCP03_PROTOCOL, 0x03u);
}

/* ------------------------------------------------------------------------------------------------------------- */


/* Responses past one APDU (GPCS v2.4 clause 11.1.5.2): the pySim vectors of PYSIM_LONG, after the session's steps. */
static void pysim_long_steps(urdos_scp03 *channel, size_t session, unsigned *used)
{
    static uint8_t buffer[URDOS_SCP03_HEAD + LONG_RESPONSE_MAX + URDOS_SCP03_BLOCK + URDOS_SCP03_MAC];
    size_t e;

    for (e = 0u; e < COUNT(PYSIM_LONG); e++) {
        const struct pysim_long *step = &PYSIM_LONG[e];
        urdos_scp03 copy;
        uint8_t command[URDOS_SCP03_COMMAND_MAX];
        uint8_t data[URDOS_SCP03_RESPONSE_MAX];
        size_t len;
        size_t j;

        if (step->session != session) {
            continue;
        }
        (*used)++;
        len = hex(step->wrapped, command, sizeof(command));
        CHECK_EQ_U(urdos_scp03_unwrap(channel, command, &len), URDOS_SW_OK);
        CHECK(is_hex(command, len, step->plain));
        copy = *channel;
        for (j = 0u; j < step->n; j++) {
            buffer[URDOS_SCP03_HEAD + j] = (uint8_t)(j * 7u + 1u);
        }
        memset(buffer, 0xA5, URDOS_SCP03_HEAD);
        len = step->n;
        CHECK(urdos_scp03_wrap_long(channel, buffer, &len, sizeof(buffer) - URDOS_SCP03_HEAD, (urdos_sw)step->sw));
        CHECK(is_hex(&buffer[URDOS_SCP03_HEAD], len, step->sent));
        CHECK(all_zero(buffer, URDOS_SCP03_HEAD));
        /* Within one APDU both forms give the same octets. */
        if (step->n <= urdos_scp03_response_room(&copy, URDOS_SCP03_RESPONSE_MAX)) {
            for (j = 0u; j < step->n; j++) {
                data[j] = (uint8_t)(j * 7u + 1u);
            }
            len = step->n;
            CHECK(urdos_scp03_wrap(&copy, data, &len, sizeof(data), (urdos_sw)step->sw));
            CHECK(is_hex(data, len, step->sent));
        }
    }
}

/*
 * urdos_scp03_wrap_long against urdos_scp03_wrap: the same octets and the same session after it at every length both
 * take, at every level; past that, the room the function names, every cap, nothing past it written, the head
 * zeroes. The buffer ends where the cap ends, at the end of a static array, so that the sanitizer build sees a
 * write past it.
 */
static void long_responses(void)
{
    static uint8_t arena[URDOS_SCP03_HEAD + LONG_RESPONSE_MAX + 64u];
    size_t r;

    for (r = 0u; r < 6u; r++) {
        urdos_scp03 card;
        test_host host;
        uint8_t level = P1_ROWS[r];
        uint8_t plain[5] = { 0x80u, 0xEAu, 0x00u, 0x00u, 0x00u };
        uint8_t apdu[32];
        uint8_t data[URDOS_SCP03_RESPONSE_MAX + URDOS_SCP03_BLOCK];
        size_t len;
        size_t n;
        size_t cap;

        memset(&card, 0, sizeof(card));
        CHECK_EQ_U(open_session(&card, &host, (uint8_t)(0x30u + r % 3u), URDOS_SCP03_I_RMAC_RENC, level), URDOS_SW_OK);
        len = host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
        CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
        for (n = 0u; n <= URDOS_SCP03_RESPONSE_MAX; n++) {
            urdos_scp03 short_form = card;
            urdos_scp03 long_form = card;
            uint8_t *buffer = &arena[sizeof(arena) - URDOS_SCP03_HEAD - sizeof(data)];
            size_t short_len = n;
            size_t long_len = n;
            bool short_ok;

            fill(data, n, (uint8_t)n);
            memcpy(&buffer[URDOS_SCP03_HEAD], data, n);
            short_ok = urdos_scp03_wrap(&short_form, data, &short_len, sizeof(data), URDOS_SW_OK);
            memset(buffer, 0xA5, URDOS_SCP03_HEAD);
            CHECK_EQ_U(urdos_scp03_wrap_long(&long_form, buffer, &long_len, sizeof(data), URDOS_SW_OK),
                       n <= urdos_scp03_response_room_long(&card, sizeof(data)));
            CHECK_EQ_U(short_ok, n <= urdos_scp03_response_room(&card, sizeof(data)));
            if (short_ok) {
                CHECK(long_len == short_len && memcmp(&buffer[URDOS_SCP03_HEAD], data, short_len) == 0);
                CHECK(memcmp(&short_form, &long_form, sizeof(short_form)) == 0);
            }
            /* What protected a response leaves nothing in the head. */
            CHECK((level & URDOS_SCP03_R_MAC) == 0u || n > urdos_scp03_response_room_long(&card, sizeof(data))
                  || all_zero(buffer, URDOS_SCP03_HEAD));
        }
        /* The room of the long form at every cap: the room fits, one more does not and changes nothing past the cap. */
        for (cap = 0u; cap <= LONG_RESPONSE_MAX + 40u; cap += (cap < 300u) ? 1u : 13u) {
            size_t room = urdos_scp03_response_room_long(&card, cap);
            size_t expected = cap;

            if ((level & URDOS_SCP03_R_MAC) != 0u) {
                expected = (cap < 8u) ? 0u : cap - 8u;
                if ((level & URDOS_SCP03_R_ENCRYPTION) != 0u) {
                    expected = (expected < 16u) ? 0u : expected / 16u * 16u - 1u;
                }
            }
            CHECK_EQ_U(room, expected);
            for (n = (room > 1u) ? room - 1u : 0u; n <= room + 17u && n <= LONG_RESPONSE_MAX; n++) {
                urdos_scp03 trial = card;
                uint8_t *buffer = &arena[sizeof(arena) - URDOS_SCP03_HEAD - cap];
                size_t given = (n < cap) ? n : cap;
                bool fits = (level & URDOS_SCP03_R_MAC) == 0u || (n <= room && cap >= 8u);

                len = n;
                fill(&buffer[URDOS_SCP03_HEAD], given, (uint8_t)(n + 1u));
                CHECK_EQ_U(urdos_scp03_wrap_long(&trial, buffer, &len, cap, URDOS_SW_OK), fits);
                CHECK_EQ_U(trial.state, URDOS_SCP03_OPEN);
                CHECK(!trial.response_due);
                if (!fits) {
                    CHECK(len == 0u && all_zero(&buffer[URDOS_SCP03_HEAD], given));
                } else if ((level & URDOS_SCP03_R_MAC) != 0u) {
                    CHECK(len <= cap && all_zero(buffer, URDOS_SCP03_HEAD));
                }
            }
        }
        /* Clause 6.2.5: an error status alone, the data wiped (F6); a warning protected like '9000'. */
        {
            static const urdos_sw statuses[6] = { 0x6A80u, 0x6985u, 0x6400u, 0x9110u, 0x6283u, 0x6310u };
            size_t s;

            for (s = 0u; s < 6u; s++) {
                urdos_scp03 trial = card;
                uint8_t *buffer = arena;
                bool warning = (statuses[s] >> 8) == 0x62u || (statuses[s] >> 8) == 0x63u;

                memset(buffer, 0x77, URDOS_SCP03_HEAD + 300u);
                len = 300u;
                CHECK(urdos_scp03_wrap_long(&trial, buffer, &len, 400u, statuses[s]));
                if ((level & URDOS_SCP03_R_MAC) == 0u) {
                    CHECK_EQ_U(len, 300u);
                } else if (warning) {
                    CHECK_EQ_U(len, ((level & URDOS_SCP03_R_ENCRYPTION) != 0u ? 304u : 300u) + URDOS_SCP03_MAC);
                } else {
                    CHECK(len == 0u && all_zero(&buffer[URDOS_SCP03_HEAD], 300u));
                }
            }
        }
        if ((level & URDOS_SCP03_R_MAC) != 0u) {
            urdos_scp03 trial = card;

            /* No buffer: false, and the session goes on. */
            len = 0u;
            CHECK(!urdos_scp03_wrap_long(&trial, NULL, &len, 16u, URDOS_SW_OK));
            CHECK_EQ_U(trial.state, URDOS_SCP03_OPEN);
            /* The cipher or the CMAC failing (a key length the tree's AES has not): not sent, and the session aborted,
             * in both forms. */
            trial = card;
            trial.key_len = 0u;
            fill(&arena[URDOS_SCP03_HEAD], 40u, 9u);
            len = 40u;
            CHECK(!urdos_scp03_wrap_long(&trial, arena, &len, 400u, URDOS_SW_OK));
            CHECK(len == 0u && trial.state == URDOS_SCP03_ABORTED && all_zero(arena, URDOS_SCP03_HEAD + 40u));
            trial = card;
            trial.key_len = 0u;
            fill(data, 40u, 9u);
            len = 40u;
            CHECK(!urdos_scp03_wrap(&trial, data, &len, sizeof(data), URDOS_SW_OK));
            CHECK(len == 0u && trial.state == URDOS_SCP03_ABORTED && all_zero(data, 40u));
        }
        /* Outside a session, or a second time: left as it is. */
        {
            urdos_scp03 trial = card;

            len = 300u;
            CHECK(urdos_scp03_wrap_long(&trial, arena, &len, 400u, URDOS_SW_OK));
            len = 300u;
            memset(arena, 0x55, URDOS_SCP03_HEAD + 300u);
            CHECK(urdos_scp03_wrap_long(&trial, arena, &len, 400u, URDOS_SW_OK) && len == 300u && arena[0] == 0x55u);
        }
        urdos_scp03_terminate(&card);
        CHECK_EQ_U(urdos_scp03_response_room_long(&card, 1000u), 1000u);
        /* Clauses 7.1.3.3 and 7.1.4.1: the level BEGIN and END R-MAC SESSION set is in force once their response has
         * gone through the long form, as through the short one. */
        if (level == 0x03u || level == 0x13u) {
            uint8_t begin[6] = { 0x80u, URDOS_SCP03_INS_BEGIN_RMAC_SESSION, 0x30u, 0x01u, 0x00u, 0x00u };
            uint8_t end[4] = { 0x80u, URDOS_SCP03_INS_END_RMAC_SESSION, 0x00u, 0x03u };

            CHECK_EQ_U(open_session(&card, &host, 0x30u, URDOS_SCP03_I_RMAC_RENC, level), URDOS_SW_OK);
            len = host_wrap(&host, 0x84u, begin, 4u, apdu);
            CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
            CHECK_EQ_U(urdos_scp03_begin_rmac(&card, 0x30u, 0x01u, NULL, 0u), URDOS_SW_OK);
            len = 0u;
            CHECK(urdos_scp03_wrap_long(&card, arena, &len, 64u, URDOS_SW_OK));
            CHECK_EQ_U(urdos_scp03_level(&card), URDOS_SCP03_AUTHENTICATED | level | 0x30u);
            len = host_wrap(&host, 0x84u, end, sizeof(end), apdu);
            CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
            CHECK_EQ_U(urdos_scp03_end_rmac(&card, 0x00u, 0x03u, 0u), URDOS_SW_OK);
            len = 0u;
            CHECK(urdos_scp03_wrap_long(&card, arena, &len, 64u, URDOS_SW_OK) && len == URDOS_SCP03_MAC);
            CHECK_EQ_U(urdos_scp03_level(&card), URDOS_SCP03_AUTHENTICATED | level);
            urdos_scp03_terminate(&card);
        }
        len = 300u;
        memset(arena, 0x55, URDOS_SCP03_HEAD + 300u);
        CHECK(urdos_scp03_wrap_long(&card, arena, &len, 400u, URDOS_SW_OK) && len == 300u && arena[0] == 0x55u);
    }
}

/* TS 102 221 v18.4 Table 10.5, as this test reads it: GET RESPONSE in '0X', '4X' or '6X'. */
static bool get_response_class(unsigned cla)
{
    return cla <= 0x0Fu || (cla >= 0x40u && cla <= 0x4Fu) || (cla >= 0x60u && cla <= 0x6Fu);
}

/* A GlobalPlatform command: '80' to '8F', 'C0' to 'CF', 'E0' to 'EF' (GPCS v2.4 Tables 11-11 and 11-12, b5 clear). */
static bool gp_class(unsigned cla)
{
    return (cla >= 0x80u && cla <= 0x8Fu) || (cla >= 0xC0u && cla <= 0xEFu && (cla & 0x10u) == 0u);
}

/* The states a channel can be in when a command comes: none, initiated, open at two levels, aborted. */
static void command_state(urdos_scp03 *card, test_host *host, unsigned which)
{
    uint8_t apdu[16];
    size_t len = 5u;

    memset(card, 0, sizeof(*card));
    if (which == 0u) {
        return;
    }
    if (which == 1u) {
        urdos_scp03_keys keys;
        uint8_t out[URDOS_SCP03_INIT_RESPONSE_MAX];
        size_t out_len = 0u;

        key_set(0x30u, &keys);
        CHECK_EQ_U(urdos_scp03_initialize_update(card, &keys, 0x70u, 0x30u, NO_DIVERSIFICATION, RECORDED_AID, 8u, &RECORDED_AID[8],
                                                 &RECORDED_AID[5], out, sizeof(out), &out_len),
                   URDOS_SW_OK);
        return;
    }
    CHECK_EQ_U(open_session(card, host, 0x31u, URDOS_SCP03_I_RMAC_RENC, (which == 2u) ? 0x01u : 0x33u), URDOS_SW_OK);
    if (which == 4u) {
        memcpy(apdu, "\x80\xCA\x00\x66\x00", 5u);
        CHECK_EQ_U(urdos_scp03_unwrap(card, apdu, &len), URDOS_SW_SECURITY_NOT_SATISFIED);
    }
}

/* urdos_scp03_command: which command goes where, in every state, in every class. */
static void command_dispatch(void)
{
    unsigned which;
    unsigned cla;

    for (which = 0u; which < 5u; which++) {
        for (cla = 0u; cla < 256u; cla++) {
            urdos_scp03 card;
            urdos_scp03 before;
            test_host host;
            uint8_t apdu[URDOS_SCP03_COMMAND_MAX];
            size_t len;
            urdos_sw sw = 0x1234u;
            urdos_scp03_step step;

            /* GET RESPONSE: the transport's in its classes, the session as it was. */
            command_state(&card, &host, which);
            before = card;
            memcpy(apdu, "\x00\xC0\x00\x00\x1D", 5u);
            apdu[0] = (uint8_t)cla;
            len = 5u;
            step = urdos_scp03_command(&card, false, apdu, &len, &sw);
            if (get_response_class(cla)) {
                CHECK_EQ_U(step, URDOS_SCP03_STEP_TRANSPORT);
                CHECK(sw == URDOS_SW_OK && len == 5u && memcmp(&card, &before, sizeof(card)) == 0);
            } else {
                CHECK(step == URDOS_SCP03_STEP_COMMAND || step == URDOS_SCP03_STEP_ANSWERED);
            }
            /* INITIALIZE UPDATE: in its classes the session there was is gone, before the owner looks at it. */
            command_state(&card, &host, which);
            memcpy(apdu, "\x80\x50\x30\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08\x00", 14u);
            apdu[0] = (uint8_t)cla;
            len = 14u;
            step = urdos_scp03_command(&card, false, apdu, &len, &sw);
            if (gp_class(cla)) {
                CHECK_EQ_U(step, URDOS_SCP03_STEP_INITIALIZE_UPDATE);
                CHECK(sw == URDOS_SW_OK && len == 14u && all_zero(&card, sizeof(card)));
            } else {
                CHECK(step != URDOS_SCP03_STEP_INITIALIZE_UPDATE && step != URDOS_SCP03_STEP_TRANSPORT);
            }
            /* EXTERNAL AUTHENTICATE: answered here. Outside an initiation '6985' and terminated (CIC v2.1 5.4.2). */
            command_state(&card, &host, which);
            memset(apdu, 0, 21u);
            if (which == 1u) {
                host_external_authenticate(&host, &card, 0x84u, 0x01u, apdu);
            } else {
                memcpy(apdu, "\x84\x82\x01\x00\x10", 5u);
            }
            apdu[0] = (uint8_t)cla;
            len = 21u;
            step = urdos_scp03_command(&card, false, apdu, &len, &sw);
            if (gp_class(cla)) {
                bool secured = (cla >= 0x84u && cla <= 0x87u) || (cla >= 0xE0u && cla <= 0xEFu);

                CHECK_EQ_U(step, URDOS_SCP03_STEP_ANSWERED);
                CHECK_EQ_U(len, 0u);
                if (which != 1u) {
                    CHECK(sw == URDOS_SW_CONDITIONS_NOT_SATISFIED && all_zero(&card, sizeof(card)));
                } else {
                    CHECK_EQ_U(sw, secured ? URDOS_SW_OK : URDOS_SW_CLA_NOT_SUPPORTED);
                    CHECK_EQ_U(card.state, secured ? URDOS_SCP03_OPEN : URDOS_SCP03_NONE);
                }
            } else if (which == 0u) {
                /* In another class it is no command of Table 7-1: unwrap's, which with no session passes it. */
                CHECK(step == URDOS_SCP03_STEP_COMMAND && sw == URDOS_SW_OK && len == 21u);
            }
        }
    }
    /* CIC v2.1 clause 5.4.2.1, a card in SECURED: P1 '00' is '6985' and terminated; '01' and above as before. */
    {
        unsigned p1;

        for (p1 = 0u; p1 < 256u; p1++) {
            urdos_scp03 card;
            test_host host;
            uint8_t apdu[21];
            size_t len = sizeof(apdu);
            urdos_sw sw;
            bool level = urdos_scp03_level_valid((uint8_t)p1);

            command_state(&card, &host, 1u);
            host_external_authenticate(&host, &card, 0x84u, (uint8_t)p1, apdu);
            CHECK_EQ_U(urdos_scp03_command(&card, true, apdu, &len, &sw), URDOS_SCP03_STEP_ANSWERED);
            if (p1 == 0x00u) {
                CHECK(sw == URDOS_SW_CONDITIONS_NOT_SATISFIED && all_zero(&card, sizeof(card)));
            } else {
                CHECK_EQ_U(sw, level ? URDOS_SW_OK : URDOS_SW_INCORRECT_P1P2);
            }
            command_state(&card, &host, 1u);
            host_external_authenticate(&host, &card, 0x84u, (uint8_t)p1, apdu);
            len = sizeof(apdu);
            CHECK_EQ_U(urdos_scp03_command(&card, false, apdu, &len, &sw), URDOS_SCP03_STEP_ANSWERED);
            CHECK_EQ_U(sw, level ? URDOS_SW_OK : URDOS_SW_INCORRECT_P1P2);
        }
    }
    /* Every other command through unwrap; T=0 between INITIALIZE UPDATE and EXTERNAL AUTHENTICATE (review T1). */
    {
        urdos_scp03 card;
        test_host host;
        uint8_t apdu[URDOS_SCP03_COMMAND_MAX];
        uint8_t plain[9] = { 0x80u, 0xE2u, 0x91u, 0x00u, 0x03u, 0x01u, 0x02u, 0x03u, 0x00u };
        size_t len;
        urdos_sw sw;

        command_state(&card, &host, 1u);
        memcpy(apdu, "\x00\xC0\x00\x00\x20", 5u);
        len = 5u;
        CHECK_EQ_U(urdos_scp03_command(&card, false, apdu, &len, &sw), URDOS_SCP03_STEP_TRANSPORT);
        host_external_authenticate(&host, &card, 0x84u, 0x33u, apdu);
        len = 21u;
        CHECK_EQ_U(urdos_scp03_command(&card, false, apdu, &len, &sw), URDOS_SCP03_STEP_ANSWERED);
        CHECK_EQ_U(sw, URDOS_SW_OK);
        len = host_wrap(&host, 0x84u, plain, sizeof(plain), apdu);
        CHECK_EQ_U(urdos_scp03_command(&card, false, apdu, &len, &sw), URDOS_SCP03_STEP_COMMAND);
        CHECK(sw == URDOS_SW_OK && len == sizeof(plain) && memcmp(apdu, plain, sizeof(plain)) == 0);
        /* A plain one in the session: answered '6982', aborted. */
        memcpy(apdu, plain, sizeof(plain));
        len = sizeof(plain);
        CHECK_EQ_U(urdos_scp03_command(&card, false, apdu, &len, &sw), URDOS_SCP03_STEP_ANSWERED);
        CHECK(sw == URDOS_SW_SECURITY_NOT_SATISFIED && len == 0u && card.state == URDOS_SCP03_ABORTED);
        /* Nothing, one octet: no command the dispatch can read goes to unwrap, which judges it. */
        len = 0u;
        CHECK_EQ_U(urdos_scp03_command(&card, false, NULL, &len, &sw), URDOS_SCP03_STEP_ANSWERED);
        len = 1u;
        CHECK_EQ_U(urdos_scp03_command(&card, false, apdu, &len, &sw), URDOS_SCP03_STEP_ANSWERED);
        urdos_scp03_terminate(&card);
        len = 1u;
        CHECK_EQ_U(urdos_scp03_command(&card, false, apdu, &len, &sw), URDOS_SCP03_STEP_COMMAND);
        CHECK(sw == URDOS_SW_OK && len == 1u);
        /* Under the four octets of a header nothing is routed: GET RESPONSE, INITIALIZE UPDATE and EXTERNAL
         * AUTHENTICATE cut short reach unwrap, which with no session passes them as they are. */
        for (len = 2u; len < 4u; len++) {
            size_t cut = len;

            memcpy(apdu, "\x00\xC0\x00\x00", 4u);
            CHECK_EQ_U(urdos_scp03_command(&card, false, apdu, &cut, &sw), URDOS_SCP03_STEP_COMMAND);
            memcpy(apdu, "\x80\x50\x30\x00", 4u);
            cut = len;
            CHECK_EQ_U(urdos_scp03_command(&card, false, apdu, &cut, &sw), URDOS_SCP03_STEP_COMMAND);
            memcpy(apdu, "\x84\x82\x00\x00", 4u);
            cut = len;
            CHECK_EQ_U(urdos_scp03_command(&card, true, apdu, &cut, &sw), URDOS_SCP03_STEP_COMMAND);
            CHECK(sw == URDOS_SW_OK && cut == len);
        }
        /* From four octets on it is routed: EXTERNAL AUTHENTICATE of a header alone after INITIALIZE UPDATE is refused
         * '6700' (Table 7-5) and terminates (CIC v2.1 clause 5.4.2). */
        command_state(&card, &host, 1u);
        memcpy(apdu, "\x84\x82\x01\x00", 4u);
        len = 4u;
        CHECK_EQ_U(urdos_scp03_command(&card, false, apdu, &len, &sw), URDOS_SCP03_STEP_ANSWERED);
        CHECK(sw == URDOS_SW_WRONG_LENGTH && len == 0u && all_zero(&card, sizeof(card)));
    }
}

/* ------------------------------------------------------------------------------------------------------------- */
/*
 * The tests of a review of this library. A
 * response that does not fit does not abort the session (GPCS v2.4 clause 10.2.3 aborts for a command). Each case
 * names the planted fault it catches. Its off-card side is written from the figures of Amendment D (6-1, 6-2, 6-4).
 */
typedef struct {
    uint8_t key_len;
    uint8_t s_enc[URDOS_SCP03_KEY_MAX];
    uint8_t s_mac[URDOS_SCP03_KEY_MAX];
    uint8_t chaining[URDOS_SCP03_BLOCK];
    uint8_t host_cryptogram[URDOS_SCP03_CHALLENGE];
    uint32_t counter;
} review_host;

static void review_keys(urdos_scp03_keys *keys)
{
    uint8_t j;

    memset(keys, 0, sizeof(*keys));
    keys->len = 16u;
    for (j = 0u; j < 16u; j++) {
        keys->enc[j] = (uint8_t)(0x40u + j);
        keys->mac[j] = (uint8_t)(0x50u + j);
        keys->dek[j] = (uint8_t)(0x60u + j);
    }
}

/* Figure 6-1: the CMAC over the MAC chaining value and the command, which becomes the chaining value. */
static void review_mac(review_host *host, const uint8_t *message, size_t len, uint8_t mac8[8])
{
    uint8_t input[URDOS_SCP03_BLOCK + 300u];
    uint8_t mac[URDOS_SCP03_BLOCK];

    memcpy(input, host->chaining, URDOS_SCP03_BLOCK);
    memcpy(&input[URDOS_SCP03_BLOCK], message, len);
    CHECK(urdos_aes_cmac(host->s_mac, host->key_len, input, URDOS_SCP03_BLOCK + len, mac, sizeof(mac)));
    memcpy(host->chaining, mac, sizeof(mac));
    memcpy(mac8, mac, 8u);
}

/* INITIALIZE UPDATE answered; the host has the card's session keys and its host cryptogram. */
static void review_initiate(urdos_scp03 *card, review_host *host, uint8_t i)
{
    urdos_scp03_keys keys;
    static const uint8_t host_challenge[8] = { 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u };
    static const uint8_t card_challenge[8] = { 0x99u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xFFu, 0x00u };
    static const uint8_t diversification[URDOS_SCP03_DIVERSIFICATION] = { 0u };
    static const uint8_t sequence[URDOS_SCP03_SEQUENCE] = { 0x00u, 0x00u, 0x07u };
    uint8_t out[URDOS_SCP03_INIT_RESPONSE_MAX];
    size_t out_len = 0u;

    review_keys(&keys);
    CHECK_EQ_U(urdos_scp03_initialize_update(card, &keys, i, 0x30u, diversification, host_challenge, sizeof(host_challenge),
                                             card_challenge, sequence, out, sizeof(out), &out_len),
               URDOS_SW_OK);
    memset(host, 0, sizeof(*host));
    host->key_len = card->key_len;
    memcpy(host->s_enc, card->s_enc, sizeof(host->s_enc));
    memcpy(host->s_mac, card->s_mac, sizeof(host->s_mac));
    memcpy(host->host_cryptogram, card->host_cryptogram, sizeof(host->host_cryptogram));
}

/* EXTERNAL AUTHENTICATE of Table 7-5 with the C-MAC of clause 6.2.3; `spoil` is XORed into the host cryptogram. */
static void review_external_authenticate(review_host *host, uint8_t p1, uint8_t spoil, uint8_t apdu[21])
{
    memset(host->chaining, 0, sizeof(host->chaining));
    apdu[0] = 0x84u;
    apdu[1] = 0x82u;
    apdu[2] = p1;
    apdu[3] = 0x00u;
    apdu[4] = 0x10u;
    memcpy(&apdu[5], host->host_cryptogram, 8u);
    apdu[5] ^= spoil;
    review_mac(host, apdu, 13u, &apdu[13]);
}

static urdos_sw review_open(urdos_scp03 *card, review_host *host, uint8_t i, uint8_t p1)
{
    uint8_t apdu[21];

    review_initiate(card, host, i);
    review_external_authenticate(host, p1, 0x00u, apdu);
    return urdos_scp03_external_authenticate(card, apdu, sizeof(apdu));
}

/* Figure 6-4, the ciphered data field: CBC from the ICV, the counter block ciphered. `n` is whole blocks. */
static void review_cipher(const review_host *host, uint8_t *data, size_t n)
{
    uint8_t work[URDOS_SCP03_BLOCK + 256u];

    memset(work, 0, URDOS_SCP03_BLOCK);
    work[12] = (uint8_t)(host->counter >> 24);
    work[13] = (uint8_t)(host->counter >> 16);
    work[14] = (uint8_t)(host->counter >> 8);
    work[15] = (uint8_t)host->counter;
    memcpy(&work[URDOS_SCP03_BLOCK], data, n);
    CHECK(urdos_aes_cbc(host->s_enc, host->key_len, false, work, URDOS_SCP03_BLOCK + n, work));
    memcpy(data, &work[URDOS_SCP03_BLOCK], n);
}

/*
 * A command of the session with a C-MAC: the header, `n` octets of data field exactly as given (ciphered and padded by
 * the caller where the level deciphers), and an Le when `le` is not negative. Returns its length.
 */
static size_t review_command(review_host *host, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *field, size_t n, int le,
                             uint8_t *out)
{
    size_t len;

    host->counter++;
    out[0] = 0x84u;
    out[1] = ins;
    out[2] = p1;
    out[3] = p2;
    out[4] = (uint8_t)(n + 8u);
    if (n != 0u) {
        memcpy(&out[5], field, n);
    }
    review_mac(host, out, 5u + n, &out[5u + n]);
    len = 5u + n + 8u;
    if (le >= 0) {
        out[len++] = (uint8_t)le;
    }
    return len;
}

/* ------------------------------------------------------------------------------------------------------------- */

static void review_closing(void)
{
    urdos_scp03 card;
    review_host host;
    uint8_t apdu[URDOS_SCP03_COMMAND_MAX];
    uint8_t field[64];
    uint8_t data[400];
    size_t len;
    size_t n;
    size_t k;
    static const uint8_t les[4] = { 0x01u, 0x10u, 0x7Fu, 0xFFu };

    memset(&card, 0, sizeof(card));
    /*
     * Faults G01 and G02. Le is not under the C-MAC (clause 6.2.4) and reaches the application as it came: every
     * command of tests/test_scp03.c and of the pySim vectors has Le '00', so an unwrap that writes '00' passes them.
     */
    for (k = 0u; k < sizeof(les); k++) {
        CHECK_EQ_U(review_open(&card, &host, URDOS_SCP03_I_RMAC_RENC, 0x01u), URDOS_SW_OK);
        /* Case 2: no data field, Le. */
        len = review_command(&host, 0xCAu, 0x00u, 0x66u, NULL, 0u, les[k], apdu);
        CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
        CHECK(len == 5u && apdu[0] == 0x80u && apdu[1] == 0xCAu && apdu[4] == les[k]);
        /* Case 4: a data field and Le. */
        memset(field, 0xA5, 4u);
        len = review_command(&host, 0xE2u, 0x91u, 0x00u, field, 4u, les[k], apdu);
        CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
        CHECK(len == 10u && apdu[4] == 0x04u && memcmp(&apdu[5], field, 4u) == 0 && apdu[9] == les[k]);
        /* The same where the level deciphers: the Le moves down behind the plain data. */
        CHECK_EQ_U(review_open(&card, &host, URDOS_SCP03_I_RMAC_RENC, 0x03u), URDOS_SW_OK);
        memset(field, 0xA5, 4u);
        field[4] = 0x80u;
        memset(&field[5], 0, 11u);
        host.counter++;
        review_cipher(&host, field, 16u);
        host.counter--;
        len = review_command(&host, 0xE2u, 0x91u, 0x00u, field, 16u, les[k], apdu);
        CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
        CHECK(len == 10u && apdu[4] == 0x04u && apdu[5] == 0xA5u && apdu[8] == 0xA5u && apdu[9] == les[k]);
    }

    /*
     * Fault G03. The level BEGIN R-MAC SESSION sets is in force for the next command also when the owner did not
     * wrap the response of BEGIN (it has no data and, at a level without R-MAC, nothing to protect): clause 7.1.3.3.
     */
    CHECK_EQ_U(review_open(&card, &host, URDOS_SCP03_I_RMAC_RENC, 0x01u), URDOS_SW_OK);
    len = review_command(&host, URDOS_SCP03_INS_BEGIN_RMAC_SESSION, 0x10u, 0x01u, NULL, 0u, -1, apdu);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
    CHECK_EQ_U(urdos_scp03_begin_rmac(&card, 0x10u, 0x01u, NULL, 0u), URDOS_SW_OK);
    /* No wrap. The next command: */
    len = review_command(&host, 0xCAu, 0x00u, 0x66u, NULL, 0u, 0x00, apdu);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
    CHECK_EQ_U(urdos_scp03_level(&card), URDOS_SCP03_AUTHENTICATED | 0x11u);
    n = 3u;
    memset(data, 0x33, n);
    CHECK(urdos_scp03_wrap(&card, data, &n, sizeof(data), URDOS_SW_OK));
    CHECK_EQ_U(n, 3u + URDOS_SCP03_MAC);
    /* And END the same way: the level of EXTERNAL AUTHENTICATE again from the next command on (clause 7.1.4.1). */
    len = review_command(&host, URDOS_SCP03_INS_END_RMAC_SESSION, 0x00u, 0x03u, NULL, 0u, 0x00, apdu);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
    CHECK_EQ_U(urdos_scp03_end_rmac(&card, 0x00u, 0x03u, 0u), URDOS_SW_OK);
    len = review_command(&host, 0xCAu, 0x00u, 0x66u, NULL, 0u, 0x00, apdu);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
    CHECK_EQ_U(urdos_scp03_level(&card), URDOS_SCP03_AUTHENTICATED | 0x01u);
    n = 3u;
    CHECK(urdos_scp03_wrap(&card, data, &n, sizeof(data), URDOS_SW_OK));
    CHECK_EQ_U(n, 3u);

    /*
     * Fault G04. GPCS Annex B.2.3 makes a padding of 1 to 16 octets. '80' and sixteen zeroes, 17 octets, is none:
     * the last block would be zeroes alone, which the off-card entity never produces. (tests/test_scp03.c tries '80'
     * with 24 zeroes and '80' with 15.)
     */
    for (k = 15u; k <= 17u; k++) {
        CHECK_EQ_U(review_open(&card, &host, URDOS_SCP03_I_RMAC_RENC, 0x03u), URDOS_SW_OK);
        /* 32 octets: 31 - k of data, '80', k zeroes. */
        memset(field, 0x5A, 32u);
        field[31u - k] = 0x80u;
        memset(&field[32u - k], 0, k);
        host.counter++;
        review_cipher(&host, field, 32u);
        host.counter--;
        len = review_command(&host, 0xE2u, 0x00u, 0x00u, field, 32u, -1, apdu);
        CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), k <= 15u ? URDOS_SW_OK : URDOS_SW_SECURITY_NOT_SATISFIED);
        CHECK_EQ_U(card.state, k <= 15u ? URDOS_SCP03_OPEN : URDOS_SCP03_ABORTED);
        if (k <= 15u) {
            CHECK_EQ_U(len, 5u + 31u - k);
        }
    }

    /*
     * Fault G05. A response that claims more octets than the room it was given: refused, and nothing is written
     * past `cap`, not even the wipe (tests/test_scp03.c looks past the room only where the length is within it).
     */
    for (k = 0u; k < 2u; k++) {
        CHECK_EQ_U(review_open(&card, &host, URDOS_SCP03_I_RMAC_RENC, k == 0u ? 0x11u : 0x33u), URDOS_SW_OK);
        len = review_command(&host, 0xCAu, 0x00u, 0x66u, NULL, 0u, 0x00, apdu);
        CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
        memset(data, 0xEE, sizeof(data));
        n = 300u;
        CHECK(!urdos_scp03_wrap(&card, data, &n, 100u, URDOS_SW_OK));
        CHECK_EQ_U(n, 0u);
        CHECK_EQ_U(card.state, URDOS_SCP03_OPEN);
        for (n = 100u; n < sizeof(data); n++) {
            if (data[n] != 0xEEu) {
                break;
            }
        }
        CHECK_EQ_U(n, sizeof(data));
    }

    /*
     * Fault G31. Clause 5.6: with the session aborted "the incoming command shall be rejected with a security error",
     * whatever the command: every instruction in a GlobalPlatform class, an ISO class and a class with the secure
     * messaging indication (tests/test_scp03.c sends INS 'E0' alone into an aborted session).
     */
    {
        static const uint8_t classes[4] = { 0x80u, 0x84u, 0x00u, 0xE0u };
        unsigned ins;

        CHECK_EQ_U(review_open(&card, &host, URDOS_SCP03_I_RMAC_RENC, 0x01u), URDOS_SW_OK);
        apdu[0] = 0x80u;
        apdu[1] = 0xCAu;
        apdu[2] = 0x00u;
        apdu[3] = 0x66u;
        apdu[4] = 0x00u;
        len = 5u;
        CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_SECURITY_NOT_SATISFIED);
        CHECK_EQ_U(card.state, URDOS_SCP03_ABORTED);
        for (ins = 0u; ins < 256u; ins++) {
            for (k = 0u; k < sizeof(classes); k++) {
                apdu[0] = classes[k];
                apdu[1] = (uint8_t)ins;
                apdu[2] = 0x00u;
                apdu[3] = 0x66u;
                apdu[4] = 0x00u;
                len = 5u;
                CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_SECURITY_NOT_SATISFIED);
                CHECK(len == 0u && card.state == URDOS_SCP03_ABORTED);
            }
        }
    }

    /*
     * Fault G27. Clause 6.2.8: sensitive data is n blocks under Key-DEK, whatever n: tests/test_scp03.c goes to three
     * blocks with the long keys and to 48 octets with the short one.
     */
    {
        urdos_scp03_keys keys;
        uint8_t copy[240];
        static const uint8_t lengths[3] = { 16u, 24u, 32u };
        size_t j;

        for (k = 0u; k < 3u; k++) {
            memset(&keys, 0, sizeof(keys));
            keys.len = lengths[k];
            for (j = 0u; j < keys.len; j++) {
                keys.dek[j] = (uint8_t)(0xC0u + 3u * j);
            }
            for (n = 64u; n <= 240u; n += 16u) {
                for (j = 0u; j < n; j++) {
                    data[j] = (uint8_t)(n + 7u * j);
                }
                CHECK(urdos_aes_cbc(keys.dek, keys.len, true, data, n, copy));
                CHECK(urdos_scp03_decrypt_sensitive(&keys, data, n));
                CHECK(memcmp(data, copy, n) == 0);
            }
        }
    }

    /*
     * Fault G37. Table 7-10: P2 of BEGIN R-MAC SESSION is '01', at every level that can begin one (tests/test_scp03.c
     * sweeps P1 and P2 at level '03' alone): '01' with P1 '10', '13' with P1 '30'.
     */
    {
        static const uint8_t pairs[3][2] = { { 0x01u, 0x10u }, { 0x13u, 0x30u }, { 0x03u, 0x30u } };
        unsigned p2;

        for (k = 0u; k < 3u; k++) {
            CHECK_EQ_U(review_open(&card, &host, URDOS_SCP03_I_RMAC_RENC, pairs[k][0]), URDOS_SW_OK);
            for (p2 = 0u; p2 < 256u; p2++) {
                if (p2 != 0x01u) {
                    CHECK_EQ_U(urdos_scp03_begin_rmac(&card, pairs[k][1], (uint8_t)p2, NULL, 0u), URDOS_SW_INCORRECT_P1P2);
                    CHECK(!card.rmac_session && card.next_level == pairs[k][0]);
                }
            }
            CHECK_EQ_U(urdos_scp03_begin_rmac(&card, pairs[k][1], 0x01u, NULL, 0u), URDOS_SW_OK);
        }
    }

    /*
     * Fault G38. A data field that is no whole number of blocks where the level deciphers: refused like every other
     * security error, with nothing of the command left to the caller (the header of scp03.h: "`*len` becomes 0").
     */
    CHECK_EQ_U(review_open(&card, &host, URDOS_SCP03_I_RMAC_RENC, 0x03u), URDOS_SW_OK);
    memset(field, 0x11, 12u);
    len = review_command(&host, 0xE2u, 0x00u, 0x00u, field, 12u, -1, apdu);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_SECURITY_NOT_SATISFIED);
    CHECK(len == 0u && card.state == URDOS_SCP03_ABORTED);
    urdos_scp03_terminate(&card);
}


/*
 * What the review asked for, each as the document
 * has it.
 */
static void review_findings(void)
{
    static uint8_t buffer[URDOS_SCP03_HEAD + 600u];
    urdos_scp03 card;
    review_host host;
    uint8_t apdu[URDOS_SCP03_COMMAND_MAX];
    uint8_t ea[21];
    uint8_t data[600];
    uint8_t plain[5] = { 0x80u, 0xCAu, 0x00u, 0x66u, 0x00u };
    size_t len;
    size_t n;
    urdos_sw sw;

    memset(&card, 0, sizeof(card));
    /* F1. CIC v2.1 clause 5.4.2: rejected, whatever the reason, so terminated; the next command is not checked. */
    review_initiate(&card, &host, URDOS_SCP03_I_RMAC_RENC);
    review_external_authenticate(&host, 0x01u, 0x01u, ea);
    CHECK_EQ_U(urdos_scp03_external_authenticate(&card, ea, sizeof(ea)), URDOS_SCP03_SW_HOST_CRYPTOGRAM);
    CHECK_EQ_U(card.state, URDOS_SCP03_NONE);
    memcpy(apdu, plain, sizeof(plain));
    len = sizeof(plain);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
    CHECK_EQ_U(len, sizeof(plain));
    /* F1, second half: not after an INITIALIZE UPDATE, '6985', and terminated. */
    CHECK_EQ_U(review_open(&card, &host, URDOS_SCP03_I_RMAC_RENC, 0x01u), URDOS_SW_OK);
    review_external_authenticate(&host, 0x01u, 0x00u, ea);
    CHECK_EQ_U(urdos_scp03_external_authenticate(&card, ea, sizeof(ea)), URDOS_SW_CONDITIONS_NOT_SATISFIED);
    CHECK_EQ_U(card.state, URDOS_SCP03_NONE);
    /* F2. GPCS v2.4 clause 11.1.5.2: 249 octets with the R-MAC are 257. The short form refuses them and the session
     * goes on; the long form sends them whole. */
    CHECK_EQ_U(review_open(&card, &host, URDOS_SCP03_I_RMAC_RENC, 0x11u), URDOS_SW_OK);
    len = review_command(&host, 0xCAu, 0x00u, 0x66u, NULL, 0u, 0x00, apdu);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
    n = 249u;
    memset(data, 0x21, n);
    CHECK(!urdos_scp03_wrap(&card, data, &n, sizeof(data), URDOS_SW_OK));
    CHECK_EQ_U(card.state, URDOS_SCP03_OPEN);
    len = review_command(&host, 0xCAu, 0x00u, 0x66u, NULL, 0u, 0x00, apdu);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
    n = 249u;
    memset(&buffer[URDOS_SCP03_HEAD], 0x21, n);
    CHECK(urdos_scp03_wrap_long(&card, buffer, &n, sizeof(buffer) - URDOS_SCP03_HEAD, URDOS_SW_OK));
    CHECK_EQ_U(n, 249u + URDOS_SCP03_MAC);
    CHECK_EQ_U(card.state, URDOS_SCP03_OPEN);
    /* T1. GET RESPONSE between INITIALIZE UPDATE and EXTERNAL AUTHENTICATE is the transport's: the initiation stays. */
    review_initiate(&card, &host, URDOS_SCP03_I_RMAC_RENC);
    memcpy(apdu, "\x00\xC0\x00\x00\x1D", 5u);
    len = 5u;
    CHECK_EQ_U(urdos_scp03_command(&card, false, apdu, &len, &sw), URDOS_SCP03_STEP_TRANSPORT);
    review_external_authenticate(&host, 0x01u, 0x00u, ea);
    len = sizeof(ea);
    CHECK_EQ_U(urdos_scp03_command(&card, false, ea, &len, &sw), URDOS_SCP03_STEP_ANSWERED);
    CHECK_EQ_U(sw, URDOS_SW_OK);
    /* F6. Clause 6.2.5: an error status alone, and the plain data not left in the buffer. */
    CHECK_EQ_U(review_open(&card, &host, URDOS_SCP03_I_RMAC_RENC, 0x33u), URDOS_SW_OK);
    len = review_command(&host, 0xCAu, 0x00u, 0x66u, NULL, 0u, 0x00, apdu);
    CHECK_EQ_U(urdos_scp03_unwrap(&card, apdu, &len), URDOS_SW_OK);
    n = 16u;
    memset(data, 0x77, n);
    CHECK(urdos_scp03_wrap(&card, data, &n, sizeof(data), (urdos_sw)0x6A80u));
    CHECK_EQ_U(n, 0u);
    CHECK(all_zero(data, 16u));
    urdos_scp03_terminate(&card);
}

void test_scp03(void)
{
    recorded_sessions();
    pysim_sessions();
    every_length();
    table_5_1();
    table_7_6();
    begin_end_rmac();
    protocol_rules();
    class_bytes();
    initialize_update_refusals();
    external_authenticate_refusals();
    unwrap_refusals();
    wrap_room();
    sensitive_data();
    begin_rmac_data();
    status_words();

    long_responses();
    command_dispatch();
    review_closing();
    review_findings();
}
