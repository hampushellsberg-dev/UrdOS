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
 * UrdOS tests: every bearer of OPEN CHANNEL and the BIP options (core/src/bip.c, urdos/bip.h; TS 102 223 v18.3 clauses
 * 6.4.27 to 6.4.34, 6.6.27 to 6.6.34, 7.5.10, 7.5.11, 7.5.14, 8.52 to 8.59, 8.63, 8.68; TS 31.111 v19.4 clauses 6.6.27,
 * 8.52), the BIP agent's PUSH (TS 102 226 v19 clause 9) and CAT_TP over a channel (TS 102 127 V15.0.0 clause 6), the
 * framing of TS 102 225 v19 clause 6 and Table 6, and EF NCP-IP (TS 31.102 v19.5 clause 4.2.90).
 *
 * The tables of urdos/bip.h and urdos/cattp.h are transcribed here a second time, from the pages, and compared row by
 * row. The PUSH runs the sequence of TS 103 481 v16.6 clause 6.6.2.3 with the terminal answering as a polling terminal does.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/bip.h"
#include "urdos/cat.h"
#include "urdos/cattp.h"
#include "data/ota_vectors.inc"

void test_bip_channels(void);

#define APP 0x31u

static const urdos_toolkit_application test_app = { APP, NULL, 0u, 0u, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
static const urdos_toolkit_application *const builder_apps[] = { &test_app, NULL };
static const urdos_toolkit_application *const agent_apps[] = { &urdos_bip_agent_application, &test_app, NULL };
static const urdos_toolkit_application *const *saved_apps;

static void use_apps(const urdos_toolkit_application *const *apps, const char *profile)
{
    if (saved_apps == NULL) {
        saved_apps = urdos_toolkit_applications;
    }
    fresh();
    urdos_toolkit_applications = apps;
    if (profile != NULL) {
        CHECK_EQ_U(run_profile(profile), 0x9000);
    }
}

static void restore_apps(void)
{
    urdos_toolkit_applications = saved_apps;
}

/* The proactive command in the slot, as hex, compared with `hex` from its Command details' type on (the number varies). */
static bool command_is(const char *hex)
{
    char text[2u * URDOS_PROACTIVE_MAX + 1u];
    char want[2u * URDOS_PROACTIVE_MAX + 1u];
    uint8_t i;
    size_t n = 0u;

    for (i = 0u; i < card.proactive.len && n + 3u < sizeof(text); i++) {
        n += (size_t)snprintf(&text[n], sizeof(text) - n, "%02X", card.proactive.command[i]);
    }
    snprintf(want, sizeof(want), "%s", hex);
    /* The number is the fifth octet after the 'D0' length: the third of "81 03 nn". */
    if (strlen(want) != strlen(text)) {
        printf("    command %s\n    wanted  %s\n", text, want);
        return false;
    }
    {
        char *nn = strstr(text, "8103");

        if (nn != NULL && nn - text < 8) {
            nn[4] = 'X';
            nn[5] = 'X';
        }
        nn = strstr(want, "8103");
        if (nn != NULL && nn - want < 8) {
            nn[4] = 'X';
            nn[5] = 'X';
        }
    }
    if (strcmp(text, want) != 0) {
        printf("    command %s\n    wanted  %s\n", text, want);
        return false;
    }
    return true;
}

static void slot_free(void)
{
    card.proactive.state = URDOS_PROACTIVE_IDLE;
    card.proactive.len = 0u;
}

/* ---- the tables, a second transcription ---- */

typedef struct {
    uint8_t value, kind, use, byte, bit, min, max;
} bearer_row;

/* TS 102 223 v18.3 clause 8.52 (page 178) with TS 31.111 v19.4 clauses 8.52.0 to 8.52.6 (pages 112 to 116). */
static const bearer_row bearer_rows[] = {
    { 0x01u, URDOS_BIP_CS, URDOS_BIP_ISSUED, 13u, 1u, 3u, 3u },
    { 0x02u, URDOS_BIP_PACKET, URDOS_BIP_ISSUED, 13u, 2u, 6u, 6u },
    { 0x03u, URDOS_BIP_DEFAULT, URDOS_BIP_ISSUED, 12u, 1u, 0u, 0u },
    { 0x04u, URDOS_BIP_LOCAL, URDOS_BIP_ISSUED, 0u, 0u, 2u, 240u },
    { 0x05u, URDOS_BIP_LOCAL, URDOS_BIP_ISSUED, 13u, 3u, 2u, 240u },
    { 0x06u, URDOS_BIP_LOCAL, URDOS_BIP_ISSUED, 13u, 4u, 2u, 240u },
    { 0x07u, URDOS_BIP_LOCAL, URDOS_BIP_ISSUED, 13u, 5u, 2u, 240u },
    { 0x08u, URDOS_BIP_PACKET, URDOS_BIP_EXCLUDED, 0u, 0u, 0u, 0u },
    { 0x09u, URDOS_BIP_PACKET, URDOS_BIP_ISSUED, 22u, 1u, 17u, 17u },
    { 0x0Au, URDOS_BIP_WLAN, URDOS_BIP_ISSUED, 30u, 1u, 0u, 0u },
    { 0x0Bu, URDOS_BIP_PACKET, URDOS_BIP_ISSUED, 17u, 7u, 2u, 14u },
    { 0x0Cu, URDOS_BIP_PACKET, URDOS_BIP_ISSUED, 13u, 2u, 1u, 16u },
    { 0x0Du, URDOS_BIP_PACKET, URDOS_BIP_RESERVED, 0u, 0u, 0u, 0u },
    { 0x0Eu, URDOS_BIP_PACKET, URDOS_BIP_RESERVED, 0u, 0u, 0u, 0u },
    { 0x10u, URDOS_BIP_LOCAL, URDOS_BIP_ISSUED, 18u, 3u, 2u, 240u },
};

/* TS 102 223 v18.3 clause 5.2 (pages 27 to 34) and TS 31.111 v19.4 clause 5.2 (pages 26 to 29). */
static const uint8_t profile_rows[][2] = {
    { 6, 3 }, { 6, 4 }, { 6, 7 }, { 12, 1 }, { 12, 2 }, { 12, 3 }, { 12, 4 }, { 12, 5 }, { 12, 6 }, { 12, 7 }, { 12, 8 },
    { 13, 1 }, { 13, 2 }, { 13, 3 }, { 13, 4 }, { 13, 5 }, { 17, 1 }, { 17, 2 }, { 17, 3 }, { 17, 4 }, { 17, 5 }, { 17, 6 },
    { 17, 7 }, { 17, 8 }, { 18, 3 }, { 22, 1 }, { 30, 1 }, { 31, 3 }, { 32, 1 }, { 32, 4 }, { 32, 5 }, { 33, 1 }, { 33, 2 },
    { 33, 7 }, { 36, 3 },
};

static void bip_tables(void)
{
    static const bearer_row header[] = {
#define URDOS_ROW(value, name, kind, use, byte, bit, min, max) { value, kind, use, byte, bit, min, max },
        URDOS_BIP_BEARER_TABLE(URDOS_ROW)
#undef URDOS_ROW
    };
    static const uint8_t profile[][2] = {
#define URDOS_ROW(byte, bit, name) { byte, bit },
        URDOS_BIP_PROFILE_BITS(URDOS_ROW)
#undef URDOS_ROW
    };
    /* Clause 8.59 (pages 181 and 182) with the bits of byte 17. */
    static const uint8_t transports[][4] = {
        { 0x01u, 17u, 2u, 0u }, { 0x02u, 17u, 1u, 0u }, { 0x03u, 17u, 3u, URDOS_BIP_UICC_SERVER },
        { 0x04u, 17u, 5u, URDOS_BIP_TERMINAL_SERVER }, { 0x05u, 17u, 4u, URDOS_BIP_TERMINAL_SERVER },
        { 0x06u, 17u, 6u, URDOS_BIP_TERMINAL_SERVER },
    };
    static const uint8_t transports_header[][4] = {
#define URDOS_ROW(value, name, byte, bit, kind) { value, byte, bit, kind },
        URDOS_BIP_TRANSPORT_TABLE(URDOS_ROW)
#undef URDOS_ROW
    };
    static const uint8_t tcp_states[] = { 0x00u, 0x01u, 0x02u, 0x03u };
    static const uint8_t tcp_header[] = {
#define URDOS_ROW(value, name) value,
        URDOS_BIP_TCP_STATE_TABLE(URDOS_ROW)
#undef URDOS_ROW
    };
    /* Clause 8.63 (page 184) and clause 8.68 (page 188). */
    static const uint8_t technologies[] = { 0x00u, 0x01u, 0x02u, 0x03u, 0x04u };
    static const uint8_t technologies_header[] = {
#define URDOS_ROW(value, name) value,
        URDOS_BIP_LOCAL_TECHNOLOGY_TABLE(URDOS_ROW)
#undef URDOS_ROW
    };
    static const uint8_t codings[] = { 0x00u, 0x01u };
    static const uint8_t codings_header[] = {
#define URDOS_ROW(value, name) value,
        URDOS_BIP_REMOTE_CODING_TABLE(URDOS_ROW)
#undef URDOS_ROW
    };
    /* TS 102 127 V15.0.0 clause 5.10.1.4 (page 56) and Figure 45 (page 59). */
    static const uint8_t reasons[] = { 0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u };
    static const uint8_t reasons_header[] = {
#define URDOS_ROW(value, name) value,
        URDOS_CATTP_REASON_TABLE(URDOS_ROW)
#undef URDOS_ROW
    };
    static const uint8_t combinations[] = { 0x80u, 0xC0u, 0x40u, 0x60u, 0x10u, 0x50u, 0x48u, 0x68u };
    static const uint8_t combinations_header[] = {
#define URDOS_ROW(flags) (uint8_t)(flags),
        URDOS_CATTP_COMBINATION_TABLE(URDOS_ROW)
#undef URDOS_ROW
    };
    /* Every value of urdos/cat.h's clause 8.52 table has its row here. */
    static const uint8_t cat_bearers[] = {
#define URDOS_ROW(value, name, use) value,
        URDOS_CAT_BEARER_TABLE(URDOS_ROW)
#undef URDOS_ROW
    };
    unsigned i, j;
    unsigned flags;

    CHECK_EQ_U(sizeof(header) / sizeof(header[0]), sizeof(bearer_rows) / sizeof(bearer_rows[0]));
    for (i = 0u; i < sizeof(header) / sizeof(header[0]) && i < sizeof(bearer_rows) / sizeof(bearer_rows[0]); i++) {
        CHECK(memcmp(&header[i], &bearer_rows[i], sizeof(bearer_row)) == 0);
    }
    for (i = 0u; i < sizeof(cat_bearers); i++) {
        bool found = false;

        for (j = 0u; j < sizeof(bearer_rows) / sizeof(bearer_rows[0]); j++) {
            found = found || bearer_rows[j].value == cat_bearers[i];
        }
        CHECK(found);
    }
    CHECK_EQ_U(sizeof(profile), sizeof(profile_rows));
    CHECK(memcmp(profile, profile_rows, sizeof(profile)) == 0);
    CHECK(sizeof(transports) == sizeof(transports_header) && memcmp(transports, transports_header, sizeof(transports)) == 0);
    CHECK(sizeof(tcp_states) == sizeof(tcp_header) && memcmp(tcp_states, tcp_header, sizeof(tcp_states)) == 0);
    CHECK(sizeof(technologies) == sizeof(technologies_header) && memcmp(technologies, technologies_header, sizeof(technologies)) == 0);
    CHECK(sizeof(codings) == sizeof(codings_header) && memcmp(codings, codings_header, sizeof(codings)) == 0);
    CHECK(sizeof(reasons) == sizeof(reasons_header) && memcmp(reasons, reasons_header, sizeof(reasons)) == 0);
    CHECK_EQ_U(URDOS_CATTP_REASON_RFU, 0x07u);
    CHECK(sizeof(combinations) == sizeof(combinations_header) && memcmp(combinations, combinations_header, sizeof(combinations)) == 0);
    /* Every flag combination: valid exactly when it is a row of Figure 45. */
    for (flags = 0u; flags < 0x100u; flags += 0x08u) {
        bool row = false;

        for (i = 0u; i < sizeof(combinations); i++) {
            row = row || combinations[i] == flags;
        }
        CHECK(urdos_cattp_combination_valid((uint8_t)flags) == row);
    }
    /* Clause 8.56 byte 3 per kind. */
    CHECK_EQ_U(urdos_bip_status_tcp_state(0x41u), URDOS_BIP_TCP_LISTEN);
    CHECK_EQ_U(urdos_bip_status_tcp_state(0x81u), URDOS_BIP_TCP_ESTABLISHED);
    CHECK_EQ_U(urdos_bip_status_tcp_state(0x01u), URDOS_BIP_TCP_CLOSED);
    CHECK(urdos_bip_status_established(URDOS_BIP_UICC_SERVER, 3u, 0x81u) && !urdos_bip_status_established(URDOS_BIP_UICC_SERVER, 3u, 0x41u));
    CHECK(!urdos_bip_status_established(URDOS_BIP_UICC_SERVER, 3u, 0xC1u));
    CHECK(urdos_bip_status_established(URDOS_BIP_TERMINAL_SERVER, 0x04u, 0x01u));
    CHECK(urdos_bip_status_established(URDOS_BIP_TERMINAL_SERVER, 0x05u, 0x81u) && !urdos_bip_status_established(URDOS_BIP_TERMINAL_SERVER, 0x05u, 0x01u));
    CHECK(urdos_bip_status_established(URDOS_BIP_PACKET, 0u, 0x81u) && !urdos_bip_status_established(URDOS_BIP_PACKET, 0u, 0x01u));
}

/* ---- OPEN CHANNEL of every kind ---- */

#define B(text) ((urdos_bip_bytes){ true, (uint8_t)(sizeof(text) - 1u), (const uint8_t *)(text) })
#define NULL_OBJECT ((urdos_bip_bytes){ true, 0u, NULL })
#define HEAD(len, qualifier) "D0" len "8103014" qualifier "82028182"

static bool open_ok(const urdos_bip_open *r)
{
    slot_free();
    return urdos_bip_open_channel(&card, APP, r);
}

static bool open_refused(const urdos_bip_open *r)
{
    uint8_t objects[255];
    uint16_t len = 1u;

    slot_free();
    return !urdos_bip_open_objects(&card, r, objects, sizeof(objects), &len) && len == 0u && !urdos_bip_open_channel(&card, APP, r);
}

static urdos_bip_open packet(void)
{
    urdos_bip_open r;

    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_PACKET;
    r.qualifier = URDOS_BIP_OPEN_IMMEDIATE;
    r.bearer_type = 0x02u;
    r.bearer_parameters = B("\x03\x04\x03\x04\x1F\x02");
    r.buffer = 0x0578u;
    return r;
}

static void test_open_kinds(void)
{
    urdos_bip_open r;
    char profile[sizeof(TEST_MAXIMAL_PROFILE)];

    use_apps(builder_apps, TEST_MAXIMAL_PROFILE);
    /* Packet data service with every object of clause 6.6.27.2, in the table's order. */
    r = packet();
    r.alpha = NULL_OBJECT;
    r.icon = B("\x00\x01");
    r.network_access_name = B("\x04test");
    r.local_address = NULL_OBJECT;
    r.login = B("\x04us");
    r.password = B("\x04pw");
    r.has_transport = true;
    r.transport = URDOS_BIP_TRANSPORT_TCP_REMOTE;
    r.port = 0x1F40u;
    r.destination = B("\x21\xC0\x00\x02\x01");
    r.text_attribute = B("\x00\x00\x00\x00");
    r.frame = B("\x01");
    CHECK(open_ok(&r));
    CHECK(command_is(HEAD("44", "001") "0500" "1E020001" "35070203040304" "1F02" "39020578" "470504" "74657374" "3E00"
                     "0D03047573" "0D03047077" "3C03021F40" "3E0521C0000201" "500400000000" "680101"));
    /* CS bearer (clause 6.6.27.1): address, subaddress, the two durations, bearer '01' with three parameters, UDP. */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_CS;
    r.address = B("\x91\x10\x32");
    r.subaddress = B("\x80\x50");
    r.duration1 = B("\x01\x05");
    r.duration2 = B("\x01\x0A");
    r.bearer_type = 0x01u;
    r.bearer_parameters = B("\x07\x00\x01");
    r.buffer = 0x0100u;
    r.has_transport = true;
    r.transport = URDOS_BIP_TRANSPORT_UDP_REMOTE;
    r.port = 0x0035u;
    r.destination = B("\x21\xC6\x33\x64\x07");
    CHECK(open_ok(&r));
    CHECK(command_is(HEAD("30", "000") "0603911032" "08028050" "04020105" "0402010A" "3504" "01070001" "39020100" "3C03010035"
                     "3E0521C6336407"));
    /* Local bearer, Bluetooth (clause 6.6.27.3): service identifier and record, password, remote entity address. */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_LOCAL;
    r.bearer_type = 0x05u;
    r.bearer_parameters = B("\x00\x00");
    r.buffer = 0x0100u;
    r.password = B("\x04" "1234");
    r.remote_entity = B("\x00\x01\x02\x03\x04\x05\x06");
    CHECK(open_ok(&r));
    CHECK(command_is(HEAD("22", "000") "3503050000" "39020100" "0D050431323334" "490700010203040506"));
    /* Default bearer (clause 6.6.27.4): bearer '03' with no parameters, TCP and its destination. */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_DEFAULT;
    r.qualifier = URDOS_BIP_OPEN_IMMEDIATE | URDOS_BIP_OPEN_RECONNECT;
    r.bearer_type = 0x03u;
    r.buffer = 0x05DCu;
    r.has_transport = true;
    r.transport = URDOS_BIP_TRANSPORT_TCP_REMOTE;
    r.port = 443u;
    r.destination = B("\x21\xCB\x00\x71\x05");
    CHECK(open_ok(&r));
    CHECK(command_is(HEAD("1C", "003") "350103" "390205DC" "3C030201BB" "3E0521CB007105"));
    /* UICC Server Mode (clause 6.6.27.5): alpha, buffer, "TCP, UICC in server mode"; the qualifier is RFU. */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_UICC_SERVER;
    r.alpha = B("srv");
    r.buffer = 0x0400u;
    r.has_transport = true;
    r.transport = URDOS_BIP_TRANSPORT_TCP_SERVER;
    r.port = 3516u;
    CHECK(open_ok(&r));
    CHECK(command_is(HEAD("17", "000") "0503737276" "39020400" "3C03030DBC"));
    /* Terminal Server Mode (clause 6.6.27.6): Buffer size and the transport level first; launch parameters (byte 32 bit 4). */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_TERMINAL_SERVER;
    r.qualifier = URDOS_BIP_OPEN_LAUNCH_PARAMETERS;
    r.buffer = 0x0100u;
    r.has_transport = true;
    r.transport = 0x05u;
    r.port = 8080u;
    r.alpha = B("ap");
    CHECK(open_ok(&r));
    CHECK(command_is(HEAD("16", "001") "39020100" "3C03051F90" "05026170"));
    r.transport = URDOS_BIP_TRANSPORT_DIRECT;
    CHECK(open_ok(&r));
    /* (I-)WLAN (TS 31.111 v19.4 clause 6.6.27.1): bearer '0A', the I-WLAN Identifier, UDP and its destination; background. */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_WLAN;
    r.qualifier = URDOS_BIP_OPEN_BACKGROUND;
    r.bearer_type = 0x0Au;
    r.buffer = 0x0100u;
    r.wlan_identifier = B("ws");
    r.has_transport = true;
    r.transport = URDOS_BIP_TRANSPORT_UDP_REMOTE;
    r.port = 53u;
    r.destination = B("\x21\xC0\x00\x02\x35");
    CHECK(open_ok(&r));
    CHECK(command_is(HEAD("20", "004") "35010A" "39020100" "4A027773" "3C03010035" "3E0521C0000235"));
    /* IMS (TS 31.111 v19.4 clause 6.6.27.2): Buffer size and IARI. */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_IMS;
    r.buffer = 0x0100u;
    r.iari = B("iari");
    CHECK(open_ok(&r));
    CHECK(command_is(HEAD("13", "000") "39020100" "760469617269"));
    /* The 3GPP bearers of TS 31.111 v19.4 clauses 8.52.3, 8.52.5, 8.52.6. */
    r = packet();
    r.bearer_type = 0x09u;
    r.bearer_parameters = B("\x01\x00\x40\x00\x40\x00\x00\x00\x00\x01\x80\x04\x04\x01\x00\x01\x02");
    CHECK(open_ok(&r));
    r.bearer_type = 0x0Bu;
    r.bearer_parameters = B("\x09\x02");
    CHECK(open_ok(&r));
    CHECK(command_is(HEAD("12", "001") "35030B0902" "39020578"));
    r.bearer_type = 0x0Cu;
    r.bearer_parameters = B("\x01");
    CHECK(open_ok(&r));
    /* DNS servers (clause 6.6.27.2): immediate, no background, no transport. */
    r = packet();
    r.qualifier = URDOS_BIP_OPEN_IMMEDIATE | URDOS_BIP_OPEN_DNS;
    CHECK(open_ok(&r));
    CHECK(command_is(HEAD("16", "009") "35070203040304" "1F02" "39020578"));
    /* Non-IP (PDP type '07', class "ai"): with the NAN and byte 36 bit 3. */
    r = packet();
    r.bearer_parameters = B("\x03\x04\x03\x04\x1F\x07");
    r.network_access_name = B("\x02ni");
    CHECK(open_ok(&r));
    /* The local links '04' and USB '10', and the WLAN bearer of byte 33 bit 7 alone. */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_LOCAL;
    r.bearer_type = 0x04u;
    r.bearer_parameters = B("\x01\x00");
    r.buffer = 0x0100u;
    CHECK(open_ok(&r));
    r.bearer_type = 0x10u;
    CHECK(open_ok(&r));
    test_profile_with(profile, sizeof(profile), 30u, 0x01u, 0x00u);
    use_apps(builder_apps, profile);
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_WLAN;
    r.bearer_type = 0x0Au;
    r.buffer = 0x0100u;
    CHECK(open_ok(&r));
    restore_apps();
}

/* One refusal per rule of the tables and the profile. */
static void test_open_refusals(void)
{
    urdos_bip_open r;
    char profile[sizeof(TEST_MAXIMAL_PROFILE)];
    static const struct {
        unsigned byte, mask;
    } bits[] = { { 12u, 0x01u }, { 13u, 0xE0u }, { 13u, 0x02u }, { 17u, 0x01u } };
    unsigned i;

    use_apps(builder_apps, TEST_MAXIMAL_PROFILE);
    r = packet();
    r.address = B("\x91\x10");
    CHECK(open_refused(&r)); /* an Address is no object of the packet data table */
    r = packet();
    r.bearer_type = 0u;
    CHECK(open_refused(&r)); /* the Bearer description is mandatory */
    r = packet();
    r.bearer_type = 0x05u;
    CHECK(open_refused(&r)); /* a local bearer on the packet data kind */
    r = packet();
    r.bearer_parameters = B("\x03\x04\x03\x04\x1F");
    CHECK(open_refused(&r)); /* X = 6 for '02' */
    r = packet();
    r.bearer_type = 0x0Bu;
    r.bearer_parameters = B("\x09\x02\x00");
    CHECK(open_refused(&r)); /* X = 2, 6, 10 or 14 for '0B' */
    r = packet();
    r.bearer_type = 0x08u;
    r.bearer_parameters = (urdos_bip_bytes){ false, 0u, NULL };
    CHECK(open_refused(&r)); /* cdma2000 */
    r.bearer_type = 0x0Du;
    CHECK(open_refused(&r)); /* reserved for 3GPP */
    r.bearer_type = 0x11u;
    CHECK(open_refused(&r)); /* no row */
    r = packet();
    r.has_transport = true;
    r.transport = URDOS_BIP_TRANSPORT_UDP_REMOTE;
    r.port = 1u;
    CHECK(open_refused(&r)); /* a transport level without its Data destination address */
    r = packet();
    r.destination = B("\x21\xC0\x00\x02\x01");
    CHECK(open_refused(&r)); /* a destination without a transport level */
    r = packet();
    r.has_transport = true;
    r.transport = URDOS_BIP_TRANSPORT_TCP_SERVER;
    r.destination = B("\x21\xC0\x00\x02\x01");
    CHECK(open_refused(&r)); /* server mode is no transport of the packet data bearer */
    r = packet();
    r.text_attribute = B("\x00\x00\x00\x00");
    CHECK(open_refused(&r)); /* a Text attribute without the Alpha identifier */
    r = packet();
    r.password = B("\x04pw");
    CHECK(open_refused(&r)); /* a password alone */
    r = packet();
    r.local_address = B("\x21\x01\x02\x03");
    CHECK(open_refused(&r)); /* an IPv4 address of three octets */
    r = packet();
    r.local_address = B("\x22\x01\x02\x03\x04");
    CHECK(open_refused(&r)); /* a type of address of no row */
    r = packet();
    r.buffer = 0u;
    CHECK(open_refused(&r));
    r = packet();
    r.qualifier = 0x10u;
    CHECK(open_refused(&r)); /* RFU bits */
    r = packet();
    r.qualifier = URDOS_BIP_OPEN_DNS;
    CHECK(open_refused(&r)); /* DNS without "immediate" */
    r = packet();
    r.qualifier = URDOS_BIP_OPEN_IMMEDIATE | URDOS_BIP_OPEN_DNS | URDOS_BIP_OPEN_BACKGROUND;
    CHECK(open_refused(&r)); /* DNS in background mode */
    r = packet();
    r.bearer_parameters = B("\x03\x04\x03\x04\x1F\x07");
    CHECK(open_refused(&r)); /* Non-IP without the Network Access Name */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_CS;
    r.bearer_type = 0x01u;
    r.bearer_parameters = B("\x07\x00\x01");
    r.buffer = 0x0100u;
    CHECK(open_refused(&r)); /* CS without its Address */
    r.address = B("\x91\x10");
    r.duration2 = B("\x01\x05");
    CHECK(open_refused(&r)); /* Duration 2 without Duration 1 */
    r.duration2.present = false;
    r.qualifier = URDOS_BIP_OPEN_BACKGROUND;
    CHECK(open_refused(&r)); /* background mode is the packet data service's */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_UICC_SERVER;
    r.buffer = 0x0100u;
    r.has_transport = true;
    r.transport = URDOS_BIP_TRANSPORT_TCP_REMOTE;
    CHECK(open_refused(&r)); /* UICC Server Mode takes "TCP, UICC in server mode" only */
    r.transport = URDOS_BIP_TRANSPORT_TCP_SERVER;
    r.qualifier = 0x01u;
    CHECK(open_refused(&r)); /* its qualifier is RFU */
    r.qualifier = 0u;
    r.bearer_type = 0x02u;
    CHECK(open_refused(&r)); /* no Bearer description in its table */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_TERMINAL_SERVER;
    r.buffer = 0x0100u;
    r.has_transport = true;
    r.transport = URDOS_BIP_TRANSPORT_UDP_REMOTE;
    CHECK(open_refused(&r)); /* a remote transport in Terminal Server Mode */
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_IMS;
    r.buffer = 0x0100u;
    CHECK(open_refused(&r)); /* IMS without its IARI */
    r.kind = 0u;
    CHECK(open_refused(&r));
    /* The profile: each bit that has to offer a part of the request, cleared alone. */
    for (i = 0u; i < sizeof(bits) / sizeof(bits[0]); i++) {
        test_profile_with(profile, sizeof(profile), bits[i].byte, bits[i].mask, 0u);
        use_apps(builder_apps, profile);
        r = packet();
        r.has_transport = true;
        r.transport = URDOS_BIP_TRANSPORT_TCP_REMOTE;
        r.destination = B("\x21\xC0\x00\x02\x01");
        CHECK(open_refused(&r));
    }
    test_profile_with(profile, sizeof(profile), 33u, 0x01u, 0u);
    use_apps(builder_apps, profile);
    r = packet();
    r.qualifier = URDOS_BIP_OPEN_IMMEDIATE | URDOS_BIP_OPEN_DNS;
    CHECK(open_refused(&r)); /* DNS without byte 33 bit 1 */
    test_profile_with(profile, sizeof(profile), 36u, 0x04u, 0u);
    use_apps(builder_apps, profile);
    r = packet();
    r.bearer_parameters = B("\x03\x04\x03\x04\x1F\x07");
    r.network_access_name = B("\x02ni");
    CHECK(open_refused(&r)); /* Non-IP without byte 36 bit 3 */
    test_profile_with(profile, sizeof(profile), 17u, 0x04u, 0u);
    use_apps(builder_apps, profile);
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_UICC_SERVER;
    r.buffer = 0x0100u;
    r.has_transport = true;
    r.transport = URDOS_BIP_TRANSPORT_TCP_SERVER;
    CHECK(open_refused(&r)); /* byte 17 bit 3 */
    test_profile_with(profile, sizeof(profile), 31u, 0x04u, 0u);
    use_apps(builder_apps, profile);
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_TERMINAL_SERVER;
    r.buffer = 0x0100u;
    r.has_transport = true;
    r.transport = 0x05u;
    r.alpha = B("a");
    CHECK(open_refused(&r)); /* confirmation parameters without byte 31 bit 3 */
    test_profile_with(profile, sizeof(profile), 32u, 0x18u, 0u);
    use_apps(builder_apps, profile);
    r.alpha.present = false;
    r.transport = URDOS_BIP_TRANSPORT_DIRECT;
    CHECK(open_refused(&r)); /* the direct channel without byte 32 bit 5 */
    r.transport = 0x05u;
    r.qualifier = URDOS_BIP_OPEN_LAUNCH_PARAMETERS;
    CHECK(open_refused(&r)); /* launch parameters without byte 32 bit 4 */
    test_profile_with(profile, sizeof(profile), 32u, 0x01u, 0u);
    use_apps(builder_apps, profile);
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_IMS;
    r.buffer = 0x0100u;
    r.iari = B("i");
    CHECK(open_refused(&r)); /* IMS without byte 32 bit 1 */
    test_profile_with(profile, sizeof(profile), 13u, 0x1Cu, 0u);
    use_apps(builder_apps, profile);
    memset(&r, 0, sizeof(r));
    r.kind = URDOS_BIP_LOCAL;
    r.bearer_type = 0x05u;
    r.bearer_parameters = B("\x00\x00");
    r.buffer = 0x0100u;
    CHECK(open_refused(&r)); /* Bluetooth without byte 13 bit 3 */
    r.bearer_type = 0x04u;
    CHECK(open_ok(&r)); /* '04' with USB still offered */
    /* An owner that is no application of the build. */
    use_apps(builder_apps, TEST_MAXIMAL_PROFILE);
    r = packet();
    slot_free();
    CHECK(!urdos_bip_open_channel(&card, 0x77u, &r));
    restore_apps();
}

/* ---- CLOSE CHANNEL, SEND DATA, DECLARE SERVICE ---- */

static void test_other_commands(void)
{
    char profile[sizeof(TEST_MAXIMAL_PROFILE)];
    urdos_bip_channel *c;
    static const uint8_t record[] = { 0x00u };
    static const uint8_t level[] = { 0x02u, 0x00u, 0x50u };
    urdos_bip_bytes alpha = B("bye");

    use_apps(builder_apps, TEST_MAXIMAL_PROFILE);
    c = urdos_bip_channel_of(&card, 1u);
    CHECK(c != NULL && urdos_bip_channel_of(&card, 0u) == NULL && urdos_bip_channel_of(&card, 8u) == NULL);
    c->open = true;
    c->kind = URDOS_BIP_PACKET;
    slot_free();
    CHECK(urdos_bip_close_channel(&card, APP, 1u, URDOS_BIP_CLOSE_NAN_REUSE, &alpha));
    CHECK(command_is("D00E" "8103014101" "82028121" "0503627965"));
    slot_free();
    CHECK(!urdos_bip_close_channel(&card, APP, 1u, 0x02u, NULL));
    c->kind = URDOS_BIP_UICC_SERVER;
    slot_free();
    CHECK(urdos_bip_close_channel(&card, APP, 1u, URDOS_BIP_CLOSE_TO_LISTEN, NULL));
    CHECK(command_is("D009" "8103014101" "82028121"));
    c->kind = URDOS_BIP_CS;
    slot_free();
    CHECK(!urdos_bip_close_channel(&card, APP, 1u, 0x01u, NULL));
    CHECK(urdos_bip_close_channel(&card, APP, 1u, 0x00u, NULL));
    slot_free();
    CHECK(!urdos_bip_close_channel(&card, APP, 8u, 0x00u, NULL));
    /* The NAN reuse needs byte 33 bit 2 (class "z"). */
    test_profile_with(profile, sizeof(profile), 33u, 0x02u, 0u);
    use_apps(builder_apps, profile);
    c = urdos_bip_channel_of(&card, 2u);
    c->open = true;
    c->kind = URDOS_BIP_PACKET;
    CHECK(!urdos_bip_close_channel(&card, APP, 2u, URDOS_BIP_CLOSE_NAN_REUSE, NULL));
    /* SEND DATA: stored ('00'), immediate ('01'), an empty "send immediately" that flushes the Tx buffer. */
    use_apps(builder_apps, TEST_MAXIMAL_PROFILE);
    CHECK(urdos_bip_send_data(&card, APP, 3u, false, (const uint8_t *)"ab", 2u, NULL));
    CHECK(command_is("D00D" "8103014300" "82028123" "B6026162"));
    slot_free();
    CHECK(urdos_bip_send_data(&card, APP, 3u, true, NULL, 0u, NULL));
    CHECK(command_is("D00B" "8103014301" "82028123" "B600"));
    slot_free();
    CHECK(!urdos_bip_send_data(&card, APP, 3u, false, NULL, 0u, NULL));
    CHECK(!urdos_bip_send_data(&card, APP, 3u, true, NULL, 2u, NULL));
    CHECK(urdos_bip_send_data(&card, APP, 3u, true, (const uint8_t *)"x", 1u, &alpha));
    CHECK(command_is("D011" "8103014301" "82028123" "0503627965" "B60178"));
    /* DECLARE SERVICE (clause 6.6.34): add and delete, with the transport level or without. */
    slot_free();
    CHECK(urdos_bip_declare_service(&card, APP, false, 0x01u, 0x02u, record, 1u, level));
    CHECK(command_is("D013" "8103014700" "82028182" "410301" "0200" "3C03020050"));
    slot_free();
    CHECK(urdos_bip_declare_service(&card, APP, true, 0x04u, 0x07u, record, 1u, NULL));
    CHECK(command_is("D00E" "8103014701" "82028182" "4103040700"));
    slot_free();
    CHECK(!urdos_bip_declare_service(&card, APP, false, 0x05u, 0x00u, record, 1u, NULL)); /* technology RFU */
    CHECK(!urdos_bip_declare_service(&card, APP, false, 0x01u, 0x08u, record, 1u, NULL)); /* service '00' to '07' */
    CHECK(!urdos_bip_declare_service(&card, APP, false, 0x01u, 0x00u, record, 0u, NULL));
    test_profile_with(profile, sizeof(profile), 12u, 0x80u, 0u);
    use_apps(builder_apps, profile);
    CHECK(!urdos_bip_declare_service(&card, APP, false, 0x01u, 0x00u, record, 1u, NULL)); /* byte 12 bit 8 */
    /* SERVICE SEARCH (clause 6.6.32): Alpha identifier, Service Search, Device Filter of one Bluetooth pair. */
    use_apps(builder_apps, TEST_MAXIMAL_PROFILE);
    {
        static const uint8_t search[] = { 0xAA, 0xBB };
        static const uint8_t filter[] = { 0x00, 0x01, 0x02, 0xFF, 0xFF, 0xFF };
        static const uint8_t hints[] = { 0x84, 0x01 };
        static const uint8_t attributes[] = { 0x01, 0x02, 0x03, 0x04 };
        urdos_bip_bytes ab = B("ab");

        slot_free();
        CHECK(urdos_bip_service_search(&card, APP, 0x01u, search, 2u, filter, 6u, &ab));
        CHECK(command_is("D01B" "8103014500" "82028182" "05026162" "430301AABB" "420701000102FFFFFF"));
        slot_free();
        CHECK(urdos_bip_service_search(&card, APP, 0x02u, search, 2u, hints, 2u, NULL)); /* IrDA hints */
        slot_free();
        CHECK(urdos_bip_service_search(&card, APP, 0x03u, search, 2u, NULL, 0u, NULL)); /* no filter */
        slot_free();
        /* Each refusal on a free slot, so that it is the rule's. */
        CHECK(!urdos_bip_service_search(&card, APP, 0x01u, search, 2u, filter, 5u, NULL)); /* half a pair */
        CHECK(!urdos_bip_service_search(&card, APP, 0x03u, search, 2u, hints, 2u, NULL)); /* RS232's filter is RFU */
        CHECK(!urdos_bip_service_search(&card, APP, 0x05u, search, 2u, NULL, 0u, NULL)); /* technology RFU */
        /* GET SERVICE INFORMATION (clause 6.6.33): the Attribute Information. */
        CHECK(card.proactive.state == URDOS_PROACTIVE_IDLE);
        CHECK(urdos_bip_get_service_information(&card, APP, 0x02u, attributes, 4u, NULL));
        CHECK(command_is("D010" "8103014600" "82028182" "44050201020304"));
        slot_free();
        CHECK(!urdos_bip_get_service_information(&card, APP, 0x09u, attributes, 4u, NULL));
        CHECK(card.proactive.state == URDOS_PROACTIVE_IDLE);
        test_profile_with(profile, sizeof(profile), 12u, 0x60u, 0u);
        use_apps(builder_apps, profile);
        CHECK(!urdos_bip_service_search(&card, APP, 0x01u, search, 2u, NULL, 0u, NULL)); /* byte 12 bit 6 */
        CHECK(!urdos_bip_get_service_information(&card, APP, 0x02u, attributes, 4u, NULL)); /* byte 12 bit 7 */
    }
    restore_apps();
}

/* The TERMINAL RESPONSE objects of SERVICE SEARCH and GET SERVICE INFORMATION (clauses 8.67, 8.63), at every cut. */
static void test_service_readers(void)
{
    uint8_t tr[3u + 3u + 8u * URDOS_BIP_SERVICE_IRDA];
    uint8_t count = 0u, each = 0u, technology = 0u, service = 0u, record_len = 0u;
    const uint8_t *services = NULL;
    const uint8_t *record = NULL;
    static const uint8_t sr[] = { 0x83, 0x01, 0x00, 0x41, 0x03, 0x01, 0xFF, 0x00 };

    memset(tr, 0x11, sizeof(tr));
    tr[0] = 0x83;
    tr[1] = 0x01;
    tr[2] = 0x00;
    tr[3] = 0x45;
    tr[4] = 2u * URDOS_BIP_SERVICE_BLUETOOTH;
    CHECK(urdos_bip_read_service_availability(tr, (uint16_t)(5u + tr[4]), 0x01u, &count, &each, &services) && count == 2u
          && each == URDOS_BIP_SERVICE_BLUETOOTH && services == &tr[5]);
    CHECK(!urdos_bip_read_service_availability(tr, (uint16_t)(5u + tr[4]), 0x02u, &count, &each, &services)); /* 66 % 27 */
    CHECK(!urdos_bip_read_service_availability(tr, (uint16_t)(5u + tr[4]), 0x03u, &count, &each, &services)); /* RFU */
    CHECK(!urdos_bip_read_service_availability(tr, (uint16_t)(4u + tr[4]), 0x01u, &count, &each, &services)); /* cut */
    CHECK(!urdos_bip_read_service_availability(NULL, 0u, 0x01u, &count, &each, &services));
    CHECK(!urdos_bip_read_service_availability(tr, 1u, 0x01u, &count, &each, &services));
    tr[4] = 0x81u;
    tr[5] = 8u * URDOS_BIP_SERVICE_IRDA;
    CHECK(!urdos_bip_read_service_availability(tr, sizeof(tr), 0x02u, &count, &each, &services)); /* "n maxi = 7" */
    tr[5] = 7u * URDOS_BIP_SERVICE_IRDA;
    CHECK(urdos_bip_read_service_availability(tr, (uint16_t)(6u + tr[5]), 0x02u, &count, &each, &services) && count == 7u);
    CHECK(urdos_bip_read_service_record(sr, sizeof(sr), &technology, &service, &record, &record_len) && technology == 0x01u
          && service == 0xFFu && record_len == 1u && record[0] == 0x00u);
    CHECK(!urdos_bip_read_service_record(sr, 6u, &technology, &service, &record, &record_len));
    CHECK(!urdos_bip_read_service_record(NULL, 0u, &technology, &service, &record, &record_len));
    {
        uint8_t bad[sizeof(sr)];

        memcpy(bad, sr, sizeof(sr));
        bad[5] = 0x07u; /* technology RFU */
        CHECK(!urdos_bip_read_service_record(bad, sizeof(bad), &technology, &service, &record, &record_len));
        bad[5] = 0x01u;
        bad[4] = 0x01u; /* one octet: no Service Identifier */
        CHECK(!urdos_bip_read_service_record(bad, 6u, &technology, &service, &record, &record_len));
    }
}

/* ---- the readers, with nothing, one octet, a cut header and an over-claiming length ---- */

static void test_readers(void)
{
    static const uint8_t tr[] = { 0x81, 0x03, 0x01, 0x40, 0x01, 0x82, 0x02, 0x82, 0x81, 0x83, 0x01, 0x00, 0x38, 0x02, 0x41, 0x00,
                                  0x35, 0x01, 0x03, 0x39, 0x02, 0x04, 0x00, 0x3E, 0x05, 0x21, 0xC0, 0x00, 0x02, 0x09, 0x40, 0x05,
                                  0x21, 0xC0, 0x00, 0x02, 0x35 };
    static const uint8_t lc[] = { 0x82, 0x02, 0x83, 0x81, 0x41, 0x03, 0x01, 0x02, 0x00, 0x49, 0x07, 0x00, 1, 2, 3, 4, 5, 6,
                                  0x3C, 0x03, 0x02, 0x00, 0x50, 0x3E, 0x05, 0x21, 0xC0, 0x00, 0x02, 0x07 };
    static const uint8_t da[] = { 0x82, 0x02, 0x82, 0x81, 0x38, 0x02, 0x81, 0x00, 0x37, 0x01, 0x20 };
    urdos_bip_opened o;
    urdos_bip_local_connection l;
    uint8_t ch = 0u, n = 0u, st = 0u, fu = 0u;
    uint16_t len;

    CHECK(urdos_bip_read_opened(tr, sizeof(tr), &o) && o.has_status && o.channel == 1u && urdos_bip_status_tcp_state(o.status) == URDOS_BIP_TCP_LISTEN);
    CHECK(o.has_bearer && o.bearer_type == 0x03u && o.has_buffer && o.buffer == 0x0400u && o.has_local_address && o.local_address_len == 5u);
    CHECK_EQ_U(o.dns_count, 1u);
    CHECK(urdos_bip_read_opened(NULL, 0u, &o) && !o.has_status);
    CHECK(urdos_bip_read_opened(tr, 1u, &o) && !o.has_status);
    CHECK(urdos_bip_read_opened(tr, 15u, &o) && !o.has_status); /* the Channel status cut */
    {
        uint8_t bad[sizeof(tr)];

        memcpy(bad, tr, sizeof(tr));
        bad[13] = 0x01u; /* a Channel status of one octet */
        CHECK(!urdos_bip_read_opened(bad, sizeof(bad), &o));
        bad[13] = 0x30u; /* a length past the end: the object is not read */
        CHECK(urdos_bip_read_opened(bad, sizeof(bad), &o) && !o.has_status);
    }
    CHECK(urdos_bip_read_data_available(da, sizeof(da), &ch, &n) && ch == 1u && n == 0x20u);
    CHECK(!urdos_bip_read_data_available(NULL, 0u, &ch, &n));
    CHECK(!urdos_bip_read_data_available(da, 1u, &ch, &n));
    CHECK(!urdos_bip_read_data_available(da, 9u, &ch, &n));
    CHECK(urdos_bip_read_channel_status(da, sizeof(da), &ch, &st, &fu) && ch == 1u && st == 0x81u && fu == 0u);
    CHECK(!urdos_bip_read_channel_status(da, 5u, &ch, &st, &fu));
    CHECK(urdos_bip_read_local_connection(lc, sizeof(lc), &l) && l.technology == 0x01u && l.service == 0x02u && l.record_len == 1u);
    CHECK(l.has_remote && l.remote_len == 7u && l.has_transport && l.port == 0x0050u && l.has_remote_transport_address);
    CHECK(!urdos_bip_read_local_connection(NULL, 0u, &l));
    CHECK(!urdos_bip_read_local_connection(lc, 1u, &l));
    CHECK(!urdos_bip_read_local_connection(lc, 7u, &l));     /* the Service Record cut */
    CHECK(!urdos_bip_read_local_connection(lc, 23u, &l));    /* a transport level without its address */
    /*
     * A151: TS 102 223 v18.3 clause 6.10.8, an object longer than defined ("more information has been added")
     * read at its defined length, the rest passed over: a Channel status of 3, a Buffer size of 3, a Channel
     * data length of 2, a UICC/terminal interface transport level of 4; one octet short is still refused.
     */
    {
        static const uint8_t longer_tr[] = { 0x81, 0x03, 0x01, 0x40, 0x01, 0x82, 0x02, 0x82, 0x81, 0x83, 0x01, 0x00,
                                             0x38, 0x03, 0x41, 0x00, 0xEE, 0x35, 0x01, 0x03, 0x39, 0x03, 0x04, 0x00, 0xEE };
        static const uint8_t longer_da[] = { 0x82, 0x02, 0x82, 0x81, 0x38, 0x03, 0x82, 0x05, 0xEE, 0x37, 0x02, 0x21, 0xEE };
        static const uint8_t longer_lc[] = { 0x82, 0x02, 0x83, 0x81, 0x41, 0x03, 0x01, 0x02, 0x00, 0x3C, 0x04, 0x02, 0x00, 0x51, 0xEE,
                                             0x3E, 0x05, 0x21, 0xC0, 0x00, 0x02, 0x01 };
        static const uint8_t short_buffer[] = { 0x39, 0x01, 0x04 };
        static const uint8_t short_length[] = { 0x38, 0x02, 0x81, 0x00, 0x37, 0x00 };
        static const uint8_t short_transport[] = { 0x41, 0x02, 0x01, 0x02, 0x3C, 0x02, 0x02, 0x00 };

        CHECK(urdos_bip_read_opened(longer_tr, sizeof(longer_tr), &o) && o.has_status && o.channel == 1u && o.status == 0x41u &&
              o.further == 0x00u);
        CHECK(o.has_buffer && o.buffer == 0x0400u);
        CHECK(!urdos_bip_read_opened(short_buffer, sizeof(short_buffer), &o));
        CHECK(urdos_bip_read_data_available(longer_da, sizeof(longer_da), &ch, &n) && ch == 2u && n == 0x21u);
        CHECK(!urdos_bip_read_data_available(short_length, sizeof(short_length), &ch, &n));
        CHECK(urdos_bip_read_channel_status(longer_da, sizeof(longer_da), &ch, &st, &fu) && ch == 2u && st == 0x82u && fu == 0x05u);
        CHECK(urdos_bip_read_local_connection(longer_lc, sizeof(longer_lc), &l) && l.has_transport && l.transport == 0x02u &&
              l.port == 0x0051u);
        CHECK(!urdos_bip_read_local_connection(short_transport, sizeof(short_transport), &l));
    }
    /* TS 102 225 v19 clause 6: a whole Command Packet; Table 6: the identification packet. */
    {
        static const uint8_t cp[] = { 0x01, 0x03, 0xAA, 0xBB, 0xCC };
        static const uint8_t cp81[] = { 0x01, 0x81, 0x80 };
        uint8_t ident[200];

        CHECK(urdos_bip_command_packet(cp, sizeof(cp)));
        CHECK(!urdos_bip_command_packet(cp, 4u) && !urdos_bip_command_packet(NULL, 0u) && !urdos_bip_command_packet(cp, 1u));
        CHECK(!urdos_bip_command_packet(cp81, sizeof(cp81)));
        len = urdos_bip_identification_packet((const uint8_t *)"\x98\x10", 2u, ident, sizeof(ident));
        CHECK(len == 6u && memcmp(ident, "\x03\x04\x36\x02\x98\x10", 6u) == 0);
        CHECK_EQ_U(urdos_bip_identification_packet(NULL, 0u, ident, sizeof(ident)), 4u);
        {
            static const uint8_t source[0x80] = { 0 };

            CHECK_EQ_U(urdos_bip_identification_packet(source, 0x7Eu, ident, sizeof(ident)), 0x83u);
            CHECK(ident[1] == 0x81u && ident[2] == 0x80u && ident[4] == 0x7Eu);
            CHECK_EQ_U(urdos_bip_identification_packet(source, 0x80u, ident, sizeof(ident)), 0u);
            CHECK_EQ_U(urdos_bip_identification_packet(source, 4u, ident, 7u), 0u);
        }
    }
}

/* ---- EF NCP-IP ---- */

static void test_ncp_ip(void)
{
    /* 192.0.2.0/24, APN "\x04test", Login, Password, Bearer description; the rest 'FF'. */
    static const uint8_t r24[] = { 0x83, 0x05, 0x21, 0x18, 0xC0, 0x00, 0x02, 0x80, 0x05, 0x04, 't', 'e', 's', 't', 0x81, 0x02, 'u',
                                   's', 0x82, 0x02, 'p', 'w', 0x84, 0x02, 0x03, 0x00, 0xFF, 0xFF };
    /* Every IPv4 address (prefix length 0), an APN with no value part. */
    static const uint8_t r0[] = { 0x83, 0x02, 0x21, 0x00, 0x80, 0x00, 0xFF };
    /* 2001:db8::/33 (a prefix not on an octet boundary: five octets, the last right-padded). */
    static const uint8_t r6[] = { 0x83, 0x07, 0x57, 0x21, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x80, 0x01, 'a' };
    static const uint8_t v4[] = { 0xC0, 0x00, 0x02, 0x07 };
    static const uint8_t other[] = { 0xC6, 0x33, 0x64, 0x01 };
    static const uint8_t v6[] = { 0x20, 0x01, 0x0D, 0xB8, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    static const uint8_t v6far[] = { 0x20, 0x01, 0x0D, 0xB8, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    urdos_bip_ncp n;

    CHECK(urdos_bip_ncp_record(r24, sizeof(r24), 0x21u, v4, 4u, &n) && n.apn_len == 5u && n.has_login && n.login_len == 2u);
    CHECK(n.has_password && n.password_len == 2u && n.has_bearer && n.bearer_len == 2u);
    CHECK(!urdos_bip_ncp_record(r24, sizeof(r24), 0x21u, other, 4u, &n));
    CHECK(!urdos_bip_ncp_record(r24, sizeof(r24), 0x57u, v6, 16u, &n));
    CHECK(urdos_bip_ncp_record(r0, sizeof(r0), 0x21u, other, 4u, &n) && n.apn_len == 0u && !n.has_login);
    CHECK(urdos_bip_ncp_record(r6, sizeof(r6), 0x57u, v6, 16u, &n));
    CHECK(!urdos_bip_ncp_record(r6, sizeof(r6), 0x57u, v6far, 16u, &n));
    CHECK(!urdos_bip_ncp_record(NULL, 0u, 0x21u, v4, 4u, &n));
    CHECK(!urdos_bip_ncp_record(r24, 1u, 0x21u, v4, 4u, &n));
    CHECK(!urdos_bip_ncp_record(r24, 5u, 0x21u, v4, 4u, &n));  /* the range TLV cut */
    CHECK(!urdos_bip_ncp_record(r24, 10u, 0x21u, v4, 4u, &n)); /* the APN TLV cut */
    {
        uint8_t bad[sizeof(r24)];

        memcpy(bad, r24, sizeof(r24));
        bad[3] = 0x21u; /* 33 bits for IPv4 */
        CHECK(!urdos_bip_ncp_record(bad, sizeof(bad), 0x21u, v4, 4u, &n));
        {
            /* A Password and no Login: "The Password TLV can only be provided in a record if a Login TLV is provided". */
            static const uint8_t password_only[] = { 0x83, 0x02, 0x21, 0x00, 0x80, 0x00, 0x82, 0x02, 'p', 'w', 0xFF };

            CHECK(!urdos_bip_ncp_record(password_only, sizeof(password_only), 0x21u, v4, 4u, &n));
        }
        memcpy(bad, r24, sizeof(r24));
        bad[8] = 0x40u; /* the APN over-claims */
        CHECK(!urdos_bip_ncp_record(bad, sizeof(bad), 0x21u, v4, 4u, &n));
        memcpy(bad, r24, sizeof(r24));
        bad[0] = 0x80u; /* the range is not first */
        CHECK(!urdos_bip_ncp_record(bad, sizeof(bad), 0x21u, v4, 4u, &n));
    }
}

/* ---- the agent: PUSH and CAT_TP, the terminal answering as a polling terminal does ---- */

/* The octets of hex text that may carry spaces. */
static size_t hex_octets(const char *hex)
{
    size_t n = 0u;

    for (; *hex != '\0'; hex++) {
        n += (*hex != ' ') ? 1u : 0u;
    }
    return n / 2u;
}

static unsigned envelope(const char *value)
{
    char text[300];
    size_t n = hex_octets(value);

    snprintf(text, sizeof(text), "80 C2 00 00 %02X D6 %02X %s", (unsigned)(n + 2u), (unsigned)n, value);
    return run_hex(text);
}

static unsigned respond(const char *objects)
{
    char text[900];
    size_t len = hex_octets(objects) + 5u + 4u;

    snprintf(text, sizeof(text), "80 14 00 00 %02X 8103%02X%02X%02X 02028281 %s", (unsigned)len, card.proactive.number,
             card.proactive.type, card.proactive.qualifier, objects);
    return run_hex(text);
}

static unsigned fetch(unsigned sw)
{
    char text[32];

    if ((sw & 0xFF00u) != 0x9100u) {
        return 0u;
    }
    snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
    return run_hex(text);
}

/* The agent's application through the profile and its event list (Data available and Channel status). */
static void agent_start(const char *profile)
{
    unsigned sw;

    use_apps(agent_apps, NULL);
    sw = run_hex(profile);
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_SET_UP_EVENT_LIST);
    CHECK_EQ_U(respond("830100"), 0x9000);
}

/* The PDU of the SEND DATA in the slot (its Channel data, after the two objects every command has). */
static bool sent_pdu(urdos_cattp_pdu *pdu, uint8_t *copy, uint16_t *len)
{
    const uint8_t *v;
    uint16_t n;
    uint16_t at = (card.proactive.command[1] == 0x81u) ? 3u : 2u;

    if (card.proactive.type != URDOS_CAT_SEND_DATA
        || !urdos_cat_object(&card.proactive.command[at], (uint16_t)(card.proactive.len - at), URDOS_CAT_TAG_CHANNEL_DATA, &v, &n)) {
        return false;
    }
    memcpy(copy, v, n);
    *len = n;
    return urdos_cattp_parse(copy, n, 0u, pdu) == URDOS_CATTP_VALID;
}

static void hex_of(char *text, size_t cap, const uint8_t *octets, uint16_t len)
{
    uint16_t i;
    size_t n = 0u;

    text[0] = '\0';
    for (i = 0u; i < len && n + 3u < cap; i++) {
        n += (size_t)snprintf(&text[n], cap - n, "%02X", octets[i]);
    }
}

/* A SYN/ACK from the remote entity: Figure 40, the ACK of the card's SYN, a null identification (TS 102 226 v19 9.2.2). */
static uint16_t syn_ack(uint8_t *pdu, const urdos_cattp_pdu *syn, uint16_t seq, uint8_t version)
{
    static const uint8_t area[] = { 0x01, 0x00, 0x04, 0x00, 0x00 };

    memset(pdu, 0, 23u);
    pdu[0] = (uint8_t)(URDOS_CATTP_SYN | URDOS_CATTP_ACK | version);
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
    {
        uint16_t sum = urdos_cattp_checksum(pdu, 23u);

        pdu[16] = (uint8_t)(sum >> 8);
        pdu[17] = (uint8_t)sum;
    }
    return 23u;
}

/* TS 103 481 v16.6 clause 6.6.2.3: PUSH for a BIP channel and for a CAT_TP link in one script, PoR required. */
static void test_push_cattp(void)
{
    /* Step 1's data with the Network Access Name's tag '47' the printed data lacks (NEW row). */
    static const char *push1 = "350702000003000002" "3C03011F40" "39020578" "470A0947534D4165554943 43" "3E05217F000001";
    static const uint8_t push2[] = { 0x3C, 0x03, 0x01, 0x02, 0x02 };
    uint8_t data[64];
    size_t n = 0u;
    const char *p;
    unsigned sw;
    urdos_cattp_pdu syn, ack;
    uint8_t pdu[300], pdu2[300], reply[64];
    uint16_t len = 0u, len2 = 0u, rlen;
    char text[700];
    urdos_sw result = 0u;
    uint8_t answer_data[16];
    uint8_t answer_len = 0u;
    uint8_t iccid[10];

    for (p = push1; *p != '\0' && n < sizeof(data); p++) {
        unsigned v;

        if (*p == ' ') {
            continue;
        }
        (void)sscanf(p, "%2x", &v);
        data[n++] = (uint8_t)v;
        p++;
    }
    CHECK_EQ_U(n, 0x25u);
    agent_start(TEST_MAXIMAL_PROFILE);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x01u, data, (uint16_t)n), URDOS_SW_OK);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x02u, push2, sizeof(push2)), URDOS_SW_OK);
    CHECK(!urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len));
    /* Step 2: the OPEN CHANNEL, the objects of clause 6.6.27.2 in its order (port '1F 40' as step 1 gives it). */
    sw = run_hex("80 F2 00 0C 00");
    CHECK(fetch(sw) == 0x9000u);
    CHECK(command_is("D02E" "8103014001" "82028182" "350702000003000002" "39020578" "470A0947534D416555494343" "3C03011F40"
                     "3E05217F000001"));
    /* Steps 3 and 4: the channel, then the SYN in SEND DATA, its identification the ICCID (TS 102 226 v19 clause 9.2.2). */
    sw = respond("830100 38028100 3507020000030000 02 39020578");
    CHECK(fetch(sw) == 0x9000u && sent_pdu(&syn, pdu, &len));
    CHECK(syn.flags == URDOS_CATTP_SYN && syn.destination == 0x0202u && syn.source >= URDOS_CATTP_ALLOCABLE_FIRST);
    CHECK(syn.ident_len == 10u && syn.max_pdu == 256u && syn.max_sdu == 1024u);
    {
        urdos_node ef = urdos_fs_child(card.fs, urdos_fs_mf(card.fs), 0x2FE2u);

        CHECK(urdos_fs_read(card.fs, ef, 0u, iccid, 10u) && memcmp(iccid, syn.ident, 10u) == 0);
    }
    CHECK_EQ_U(card.proactive.qualifier, URDOS_BIP_SEND_IMMEDIATELY);
    /* Steps 5 to 8: the Tx buffer's room; Data available; RECEIVE DATA brings the SYN/ACK. The PUSH waits for OPEN. */
    CHECK_EQ_U(respond("830100 B701FF"), 0x9000);
    CHECK(!urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len));
    sw = envelope("190109 02028281 38028100 370117");
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_RECEIVE_DATA);
    rlen = syn_ack(reply, &syn, 0x4000u, 0u);
    hex_of(text, sizeof(text), reply, rlen);
    {
        char objects[800];

        snprintf(objects, sizeof(objects), "830100 B6%02X%s B70100", rlen, text);
        sw = respond(objects);
    }
    /* Steps 9 and 10: the ACK; the link OPEN, the PUSH answered '90 00'. */
    CHECK(fetch(sw) == 0x9000u && sent_pdu(&ack, pdu2, &len2));
    CHECK(ack.flags == URDOS_CATTP_ACK && ack.ack == 0x4000u && ack.seq == (uint16_t)(syn.seq + 1u));
    CHECK_EQ_U(card.bip.cattp.state, URDOS_CATTP_OPEN);
    /* Clause 9.2.2: '03' "ACK sent failed" stays possible until the first ACK's SEND DATA is answered. */
    CHECK(!urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len));
    CHECK_EQ_U(respond("830100 B701FF"), 0x9000);
    CHECK(urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len) && result == URDOS_SW_OK && answer_len == 0u);
    CHECK(!urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len));
    /* A Command Packet over the link reaches the OTA side (TS 102 225 v19 clause 6), acknowledged on the link. */
    {
        uint8_t data_pdu[64];
        static const uint8_t packet[] = { 0x01, 0x03, 0x11, 0x22, 0x33 };
        uint16_t sum;

        memset(data_pdu, 0, 18u);
        data_pdu[0] = URDOS_CATTP_ACK;
        data_pdu[3] = 18u;
        data_pdu[4] = 0x02u;
        data_pdu[5] = 0x02u;
        data_pdu[6] = (uint8_t)(syn.source >> 8);
        data_pdu[7] = (uint8_t)syn.source;
        data_pdu[9] = sizeof(packet);
        data_pdu[10] = 0x40u;
        data_pdu[11] = 0x01u;
        data_pdu[12] = (uint8_t)((uint16_t)(ack.seq - 1u) >> 8);
        data_pdu[13] = (uint8_t)(ack.seq - 1u);
        data_pdu[15] = 4u;
        memcpy(&data_pdu[18], packet, sizeof(packet));
        sum = urdos_cattp_checksum(data_pdu, (uint16_t)(18u + sizeof(packet)));
        data_pdu[16] = (uint8_t)(sum >> 8);
        data_pdu[17] = (uint8_t)sum;
        hex_of(text, sizeof(text), data_pdu, (uint16_t)(18u + sizeof(packet)));
        sw = envelope("190109 02028281 38028100 370117");
        CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_RECEIVE_DATA);
        {
            char objects[800];

            /*
             * The packet SDU in two RECEIVE DATA (TS 102 127 V15.0.0 clause 6.1; TS 102 223 v18.3 clause
             * 6.4.29): 10 octets with 13 left in the buffer, then the rest with none left. A151: the first
             * Channel data length one octet longer than clause 8.54 defines, read as '0D' (clause 6.10.8).
             */
            snprintf(objects, sizeof(objects), "830100 B60A%.20s B7020D00", text);
            sw = respond(objects);
            CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_RECEIVE_DATA);
            CHECK_EQ_U(card.bip.ota_packets, 0u);
            snprintf(objects, sizeof(objects), "830100 B60D%s B70100", &text[20]);
            sw = respond(objects);
        }
        CHECK_EQ_U(card.bip.ota_packets, 1u);
        CHECK_EQ_U(card.bip.ota_last_len, sizeof(packet));
        CHECK(fetch(sw) == 0x9000u && sent_pdu(&ack, pdu2, &len2) && ack.flags == URDOS_CATTP_ACK && ack.ack == 0x4001u);
        /* Reading the SDU gives the window back: Figure 17 announces it with an ACK of its own. */
        sw = respond("830100 B701FF");
        CHECK(fetch(sw) == 0x9000u && sent_pdu(&ack, pdu2, &len2) && ack.flags == URDOS_CATTP_ACK && ack.ack == 0x4001u);
        CHECK_EQ_U(ack.window, 4u);
        CHECK_EQ_U(respond("830100 B701FF"), 0x9000);
    }
    /* A PDU of 248 octets goes in two SEND DATA: 224 stored, then the rest "send immediately" (clause 6.1, 6.4.30). */
    {
        uint8_t sdu[230];
        unsigned part1, part2;

        memset(sdu, 0x5A, sizeof(sdu));
        CHECK_EQ_U(urdos_cattp_send(&card.bip.cattp, sdu, sizeof(sdu)), URDOS_CATTP_DONE);
        sw = run_hex("80 F2 00 0C 00");
        CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_SEND_DATA);
        CHECK_EQ_U(card.proactive.qualifier, 0x00u);
        /* 'D0 81 LL', the two objects, 'B6 81 E0': the length of Channel data at offset 14. */
        part1 = card.proactive.command[14];
        CHECK_EQ_U(card.proactive.command[13], 0x81u);
        sw = respond("830100 B701FF");
        CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_SEND_DATA);
        CHECK_EQ_U(card.proactive.qualifier, URDOS_BIP_SEND_IMMEDIATELY);
        part2 = card.proactive.command[12];
        CHECK_EQ_U(part1, URDOS_BIP_CHUNK);
        CHECK_EQ_U(part1 + part2, 18u + sizeof(sdu));
        CHECK_EQ_U(respond("830100 B701FF"), 0x9000);
    }
    restore_apps();
}

/* The PUSH's refusals and failure answers (TS 102 226 v19 clauses 9.2.0 to 9.2.4). */
static void test_push_rules(void)
{
    static const uint8_t login_only[] = { 0x0D, 0x02, 0x04, 0x75 };
    static const uint8_t local[] = { 0x3E, 0x05, 0x21, 0xC0, 0x00, 0x02, 0x01 };
    static const uint8_t truncated[] = { 0x35, 0x07, 0x02 };
    static const uint8_t no_port[] = { 0x39, 0x02, 0x00, 0x10 };
    static const uint8_t tcp_udp[] = { 0x35, 0x01, 0x03, 0x3C, 0x03, 0x01, 0x00, 0x50, 0x3E, 0x05, 0x21, 0xC0, 0x00, 0x02, 0x01 };
    static const uint8_t tcp_ok[] = { 0x35, 0x07, 0x02, 0x00, 0x00, 0x03, 0x00, 0x00, 0x02, 0x3C, 0x03, 0x02, 0x00, 0x50,
                                      0x3E, 0x05, 0x21, 0xC0, 0x00, 0x02, 0x01 };
    static const uint8_t unknown_cr[] = { 0xFF, 0x00 };
    urdos_sw result = 0u;
    uint8_t answer_data[16];
    uint8_t answer_len = 0u;
    unsigned sw;

    agent_start(TEST_MAXIMAL_PROFILE);
    CHECK_EQ_U(urdos_bip_push(&card, 0x80u, 0x01u, NULL, 0u), URDOS_SW_INCORRECT_P1P2);
    CHECK_EQ_U(urdos_bip_push(&card, 0x00u, 0x01u, NULL, 0u), URDOS_SW_INCORRECT_P1P2);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x00u, NULL, 0u), URDOS_SW_INCORRECT_P1P2);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x05u, NULL, 0u), URDOS_SW_INCORRECT_P1P2);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x01u, login_only, sizeof(login_only)), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x01u, local, sizeof(local)), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x01u, truncated, sizeof(truncated)), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x01u, unknown_cr, 1u), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x02u, no_port, sizeof(no_port)), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x03u, tcp_udp, sizeof(tcp_udp)), URDOS_SW_INCORRECT_DATA);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x03u, login_only, sizeof(login_only)), URDOS_SW_INCORRECT_DATA);
    /* '02' with no channel: "SYN sent failed". */
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x02u, (const uint8_t *)"\x3C\x03\x00\x04\x00", 5u), URDOS_SW_OK);
    CHECK(urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len));
    CHECK(result == URDOS_SW_TECHNICAL_PROBLEM && answer_len == 1u && answer_data[0] == URDOS_BIP_PUSH_SYN_SENT_FAILED);
    /* '04' with no TCP connection. */
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x04u, NULL, 0u), URDOS_SW_OK);
    CHECK(urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len) && result == URDOS_SW_TECHNICAL_PROBLEM);
    /* '01' answered with a general result >= '10': '6F 00' and the Result TLV as the additional data. */
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x01u, NULL, 0u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x01u, NULL, 0u), URDOS_SW_TECHNICAL_PROBLEM); /* one at a time */
    sw = run_hex("80 F2 00 0C 00");
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    CHECK_EQ_U(respond("83023A01 3507020000030000 02 39020578"), 0x9000);
    CHECK(urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len));
    CHECK(result == URDOS_SW_TECHNICAL_PROBLEM && answer_len == 4u && memcmp(answer_data, "\x03\x02\x3A\x01", 4u) == 0);
    /* '03' then '04' in one script: the identification packet (Table 6) on the TCP connection, the ICCID as its data. */
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x03u, tcp_ok, sizeof(tcp_ok)), URDOS_SW_OK);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x04u, NULL, 0u), URDOS_SW_OK);
    sw = run_hex("80 F2 00 0C 00");
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    CHECK(command_is("D022" "8103014001" "82028182" "350702000003000002" "39020578" "3C03020050" "3E0521C0000201"));
    sw = respond("830100 38028200 3507020000030000 02 39020578");
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_SEND_DATA);
    CHECK_EQ_U(card.proactive.command[2 + 9 + 2], 0x03u);
    CHECK_EQ_U(respond("830100 B701FF"), 0x9000);
    CHECK(urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len) && result == URDOS_SW_OK);
    restore_apps();
    /* No BIP in the profile: "beyond terminal's capabilities". */
    {
        char profile[sizeof(TEST_MAXIMAL_PROFILE)];

        test_profile_with(profile, sizeof(profile), 12u, 0x01u, 0u);
        agent_start(profile);
        CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x01u, NULL, 0u), URDOS_SW_OK);
        CHECK(urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len));
        CHECK(answer_len == 3u && answer_data[2] == 0x30u);
        restore_apps();
    }
}

/* A link whose SYN/ACK never comes: the retries spent, the PUSH answers '6F 00' '02', the channel closed (9.3). */
static void test_push_no_answer(void)
{
    static const uint8_t push2[] = { 0x3C, 0x03, 0x00, 0x04, 0x00, 0x36, 0x00 };
    urdos_sw result = 0u;
    uint8_t answer_data[16];
    uint8_t answer_len = 0u;
    unsigned sw;
    unsigned turns;
    bool closed = false;

    agent_start(TEST_MAXIMAL_PROFILE);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x01u, NULL, 0u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x02u, push2, sizeof(push2)), URDOS_SW_OK);
    sw = run_hex("80 F2 00 0C 00");
    CHECK(fetch(sw) == 0x9000u);
    /* The terminal's buffer of 128 octets bounds the link's PDU size (TS 102 127 V15.0.0 clause 5.2.2). */
    sw = respond("830100 38028100 3507020000030000 02 39020080");
    CHECK_EQ_U(card.bip.cattp.config.pdu_max, 0x80u);
    /* Every proactive command answered as performed; every other turn a STATUS of the terminal. */
    for (turns = 0u; turns < 200u && !closed; turns++) {
        if ((sw & 0xFF00u) == 0x9100u) {
            CHECK(fetch(sw) == 0x9000u);
            if (card.proactive.type == URDOS_CAT_SEND_DATA) {
                urdos_cattp_pdu p;
                uint8_t copy[300];
                uint16_t len;

                CHECK(sent_pdu(&p, copy, &len) && (p.flags == URDOS_CATTP_SYN || p.flags == URDOS_CATTP_RST));
                CHECK(p.flags != URDOS_CATTP_SYN || p.max_pdu == 0x80u);
                /* The SYN's identification "of zero length" when the PUSH's is (clause 9.2.2). */
                CHECK(p.flags != URDOS_CATTP_SYN || p.ident_len == 0u);
                sw = respond("830100 B701FF");
            } else {
                closed = card.proactive.type == URDOS_CAT_CLOSE_CHANNEL;
                sw = respond("830100");
            }
        } else {
            sw = run_hex("80 F2 00 0C 00");
        }
    }
    CHECK(closed);
    CHECK(urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len));
    CHECK(result == URDOS_SW_TECHNICAL_PROBLEM && answer_len == 1u && answer_data[0] == URDOS_BIP_PUSH_SYN_ACK_NOT_RECEIVED);
    CHECK_EQ_U(card.bip.state, URDOS_BIP_AGENT_IDLE);
    restore_apps();
}

/*
 * A PUSH's CAT_TP link with no answer from the remote entity: the SYNs and the RST the agent sends, counted until the
 * channel is closed. `ident` holds what each SYN carried, all equal.
 */
static unsigned silent_link(const uint8_t *push2, uint16_t push2_len, uint8_t *ident, uint8_t *ident_len, uint8_t *reason)
{
    unsigned sw;
    unsigned turns;
    unsigned syns = 0u;
    bool closed = false;
    uint8_t part[300];
    uint16_t part_len = 0u;

    *ident_len = 0u;
    *reason = 0xFFu;
    agent_start(TEST_MAXIMAL_PROFILE);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x01u, NULL, 0u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x02u, push2, push2_len), URDOS_SW_OK);
    sw = run_hex("80 F2 00 0C 00");
    CHECK(fetch(sw) == 0x9000u);
    sw = respond("830100 38028100 3507020000030000 02 39020578");
    /* The link takes the agent's setting (urdos/bip.h URDOS_BIP_CATTP_RETRIES). */
    CHECK_EQ_U(card.bip.cattp.config.retries, URDOS_BIP_CATTP_RETRIES);
    for (turns = 0u; turns < 400u && !closed; turns++) {
        if ((sw & 0xFF00u) == 0x9100u) {
            CHECK(fetch(sw) == 0x9000u);
            if (card.proactive.type == URDOS_CAT_SEND_DATA) {
                const uint8_t *v = NULL;
                uint16_t n = 0u;
                uint16_t at = (card.proactive.command[1] == 0x81u) ? 3u : 2u;

                /* A PDU longer than one command carries comes in parts, store mode before the last (clause 6.1). */
                CHECK(urdos_cat_object(&card.proactive.command[at], (uint16_t)(card.proactive.len - at),
                                       URDOS_CAT_TAG_CHANNEL_DATA, &v, &n));
                if (v != NULL && (size_t)part_len + n <= sizeof(part)) {
                    memcpy(&part[part_len], v, n);
                    part_len = (uint16_t)(part_len + n);
                }
                if (card.proactive.qualifier == URDOS_BIP_SEND_IMMEDIATELY) {
                    urdos_cattp_pdu p;

                    CHECK(urdos_cattp_parse(part, part_len, 0u, &p) == URDOS_CATTP_VALID);
                    if (p.flags == URDOS_CATTP_SYN) {
                        CHECK(syns == 0u || (p.ident_len == *ident_len && memcmp(p.ident, ident, p.ident_len) == 0));
                        memcpy(ident, p.ident, p.ident_len);
                        *ident_len = p.ident_len;
                        syns++;
                    } else if (p.flags == URDOS_CATTP_RST) {
                        *reason = p.reason;
                    }
                    part_len = 0u;
                }
                sw = respond("830100 B701FF");
            } else {
                closed = card.proactive.type == URDOS_CAT_CLOSE_CHANNEL;
                sw = respond("830100");
            }
        } else {
            sw = run_hex("80 F2 00 0C 00");
        }
    }
    CHECK(closed);
    return syns;
}

/*
 * Row A175: the maximum of retries is a setting of the BIP agent (TS 102 127
 * V15.0.0 clause 5.3.2.4: "configurable and it shall require at least one retry"; the build's meson
 * option cattp_retries, default 3): the SYN goes once and then that many times again, then <RST>
 * reason '05' (Figure 36). The PUSH's identification data go into the SYN whole (TS 102 226 v19
 * clause 9.2.2; TS 102 127 V15.0.0 clause 5.5): 200 octets, and the 232 a SYN can carry; 233 make
 * no SYN ('01', SYN sent failed), and a Channel data object over 255 octets is bad data, never cut.
 */
static void test_push_retries_and_identification(void)
{
    uint8_t push2[5 + 4 + 300];
    uint8_t ident[URDOS_BIP_IDENT_MAX];
    uint8_t ident_len = 0u;
    uint8_t reason = 0u;
    urdos_sw result = 0u;
    uint8_t answer_data[16];
    uint8_t answer_len = 0u;
    unsigned i;
    unsigned sw;

    CHECK(URDOS_BIP_CATTP_RETRIES >= 1u);
    memcpy(push2, "\x3C\x03\x01\x02\x02\x36\x81", 7u);
    for (i = 0u; i < 300u; i++) {
        push2[8u + i] = (uint8_t)(0x30u + i % 61u);
    }
    /* 200 octets: every SYN carries them whole. */
    push2[7] = 200u;
    CHECK_EQ_U(silent_link(push2, (uint16_t)(8u + 200u), ident, &ident_len, &reason), 1u + URDOS_BIP_CATTP_RETRIES);
    CHECK(ident_len == 200u && memcmp(ident, &push2[8], 200u) == 0);
    CHECK_EQ_U(reason, URDOS_CATTP_REASON_MAXIMUM_RETRIES_EXCEEDED);
    CHECK(urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len));
    CHECK(result == URDOS_SW_TECHNICAL_PROBLEM && answer_len == 1u && answer_data[0] == URDOS_BIP_PUSH_SYN_ACK_NOT_RECEIVED);
    restore_apps();
    /* 232 octets, a SYN of header length 'FF'. */
    push2[7] = (uint8_t)URDOS_CATTP_IDENT_MAX;
    CHECK_EQ_U(silent_link(push2, (uint16_t)(8u + URDOS_CATTP_IDENT_MAX), ident, &ident_len, &reason), 1u + URDOS_BIP_CATTP_RETRIES);
    CHECK(ident_len == URDOS_CATTP_IDENT_MAX && memcmp(ident, &push2[8], URDOS_CATTP_IDENT_MAX) == 0);
    restore_apps();
    /* 233 octets: no SYN carries them, so none is sent; the PUSH answers '6F 00' with '01'. */
    push2[7] = (uint8_t)(URDOS_CATTP_IDENT_MAX + 1u);
    agent_start(TEST_MAXIMAL_PROFILE);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x01u, NULL, 0u), URDOS_SW_OK);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x02u, push2, (uint16_t)(8u + URDOS_CATTP_IDENT_MAX + 1u)), URDOS_SW_OK);
    sw = run_hex("80 F2 00 0C 00");
    CHECK(fetch(sw) == 0x9000u);
    (void)respond("830100 38028100 3507020000030000 02 39020578");
    CHECK(urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len));
    CHECK(result == URDOS_SW_TECHNICAL_PROBLEM && answer_len == 1u && answer_data[0] == URDOS_BIP_PUSH_SYN_SENT_FAILED);
    CHECK_EQ_U(card.bip.cattp.state, URDOS_CATTP_CLOSED);
    restore_apps();
    /* A Channel data object of 256 octets ('82 01 00'): refused, not cut to an octet's length. */
    memcpy(push2, "\x3C\x03\x01\x02\x02\x36\x82\x01\x00", 9u);
    agent_start(TEST_MAXIMAL_PROFILE);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x02u, push2, (uint16_t)(9u + 256u)), URDOS_SW_INCORRECT_DATA);
    /* 255 octets ('81 FF') are taken whole: with no channel open, no SYN goes and the PUSH answers '01'. */
    memcpy(push2, "\x3C\x03\x01\x02\x02\x36\x81\xFF", 8u);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x02u, push2, (uint16_t)(8u + 255u)), URDOS_SW_OK);
    CHECK_EQ_U(card.bip.ident_len, 255u);
    CHECK(memcmp(card.bip.ident, &push2[8], 255u) == 0);
    restore_apps();
}

/* A Local Connection event (clause 7.5.14.1): the OPEN CHANNEL of the local bearer with the event's parameters. */
static void test_local_connection(void)
{
    agent_start(TEST_MAXIMAL_PROFILE);
    /* The runtime does not ask for the event yet: the agent's handler is called as the runtime will. */
    {
        static const uint8_t objects[] = { 0x82, 0x02, 0x83, 0x81, 0x41, 0x03, 0x01, 0x02, 0x00, 0x49, 0x07, 0x00, 1, 2, 3, 4, 5, 6 };

        CHECK_EQ_U(urdos_bip_agent_application.on_event(&card, URDOS_BIP_EVENT_LOCAL_CONNECTION, objects, sizeof(objects)), URDOS_SW_OK);
    }
    CHECK(fetch(run_hex("80 F2 00 0C 00")) == 0x9000u);
    CHECK(command_is("D01B" "8103014001" "82028182" "3503050200" "39020578" "490700010203040506"));
    restore_apps();
}

/* The status word of the last TERMINAL RESPONSE deliver() and collect() sent. */
static unsigned last_sw;

/* The Channel data of the SEND DATA in the slot, appended to `got` (cap octets). */
static bool sent_data(uint8_t *got, uint16_t cap, uint16_t *got_len)
{
    const uint8_t *v;
    uint16_t n;
    uint16_t at = (card.proactive.command[1] == 0x81u) ? 3u : 2u;

    if (card.proactive.type != URDOS_CAT_SEND_DATA
        || !urdos_cat_object(&card.proactive.command[at], (uint16_t)(card.proactive.len - at), URDOS_CAT_TAG_CHANNEL_DATA, &v, &n)
        || *got_len + n > cap) {
        return false;
    }
    memcpy(&got[*got_len], v, n);
    *got_len = (uint16_t)(*got_len + n);
    return true;
}

/*
 * Secured packets on a PUSH's TCP connection (TS 102 226 v19 clause 9.2.3, TS 102 225 v19 clause 7) reach
 * urdos_ota_tcp by their TAR, and each Response Packet goes back on the connection in SEND DATA (store, then
 * "send immediately"). tests/ota_reference.py's rows of test_tcp: the Command Packet in RECEIVE DATA of at
 * most 224 octets, the Response Packet read back from the SEND DATA commands octet for octet; a packet whose
 * CC fails gets nothing back; then two packets in one RECEIVE DATA, answered one after the other; and a
 * Command Packet over a PUSH's CAT_TP link (clause 6) answered on the link is test_push_cattp's.
 */
static void deliver(const uint8_t *octets, size_t n)
{
    char text[600];
    char objects[700];
    size_t at = 0u;
    unsigned sw;

    sw = envelope("190109 02028281 38028100 3701FF");
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_RECEIVE_DATA);
    while (at < n) {
        size_t part = (n - at > URDOS_BIP_CHUNK) ? URDOS_BIP_CHUNK : n - at;
        size_t left = n - at - part;

        hex_of(text, sizeof(text), &octets[at], (uint16_t)part);
        snprintf(objects, sizeof(objects), "830100 B6%s%02X%s B701%02X", (part >= 0x80u) ? "81" : "", (unsigned)part, text,
                 (unsigned)((left > 0xFFu) ? 0xFFu : left));
        at += part;
        if (at < n) {
            sw = respond(objects);
            CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_RECEIVE_DATA);
        } else {
            last_sw = respond(objects);
        }
    }
}

static uint16_t collect(uint8_t *got, uint16_t cap)
{
    uint16_t got_len = 0u;
    unsigned sw = last_sw;
    unsigned parts = 0u;

    while ((sw & 0xFF00u) == 0x9100u && parts < 8u) {
        CHECK(fetch(sw) == 0x9000u && sent_data(got, cap, &got_len));
        parts++;
        if (card.proactive.qualifier == URDOS_BIP_SEND_IMMEDIATELY) {
            last_sw = respond("830100 B701FF");
            return got_len;
        }
        sw = respond("830100 B701FF");
    }
    last_sw = sw;
    return got_len;
}

static void test_push_tcp_ota(void)
{
    static const uint8_t tcp_ok[] = { 0x35, 0x07, 0x02, 0x00, 0x00, 0x03, 0x00, 0x00, 0x02, 0x3C, 0x03, 0x02, 0x00, 0x50,
                                      0x3E, 0x05, 0x21, 0xC0, 0x00, 0x02, 0x01 };
    static uint8_t packet[1100];
    static uint8_t want[600];
    static uint8_t got[600];
    size_t n;
    size_t n2;
    size_t w;
    uint16_t got_len;
    unsigned sw;
    unsigned rows = 0u;
    urdos_sw result = 0u;
    uint8_t answer_data[16];
    uint8_t answer_len = 0u;

    /* agent_start's, on the image with the RFM instances whose TAR 'B0 01 20' the packets name (use_apps makes the plain one). */
    if (saved_apps == NULL) {
        saved_apps = urdos_toolkit_applications;
    }
    fresh_with(TEST_IMAGE_RFM);
    urdos_toolkit_applications = agent_apps;
    sw = run_hex(TEST_MAXIMAL_PROFILE);
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_SET_UP_EVENT_LIST);
    CHECK_EQ_U(respond("830100"), 0x9000);
    CHECK_EQ_U(urdos_bip_push(&card, 0x01u, 0x03u, tcp_ok, sizeof(tcp_ok)), URDOS_SW_OK);
    sw = run_hex("80 F2 00 0C 00");
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    CHECK_EQ_U(respond("830100 38028100 3507020000030000 02 39020578"), 0x9000);
    CHECK(urdos_bip_push_result(&card, &result, answer_data, sizeof(answer_data), &answer_len) && result == URDOS_SW_OK);
#define ROW(name, command_hex, response_hex)                                                         \
    n = hex_bytes(command_hex, packet, sizeof(packet));                                              \
    w = hex_bytes(response_hex, want, sizeof(want));                                                 \
    deliver(packet, n);                                                                              \
    got_len = collect(got, (uint16_t)sizeof(got));                                                   \
    rows++;                                                                                          \
    if (!(got_len == w && memcmp(got, want, w) == 0)) {                                              \
        printf("  %s: %u octets back, %u expected, first %02X; OTA status %02X, tx %u, rx %u, sw %04X\n", #name, (unsigned)got_len, \
               (unsigned)w, got[0], card.ota.last_status, (unsigned)card.bip.tx_len, (unsigned)card.bip.rx_len, last_sw);              \
    }                                                                                                \
    CHECK(got_len == w && memcmp(got, want, w) == 0);                                                \
    CHECK_EQ_U(card.bip.ota_last_len, n);
    OTA_TCP_ROWS(ROW)
#undef ROW
    CHECK_EQ_U(rows, 3u);
    CHECK_EQ_U(card.bip.ota_packets, 3u);
    /* A packet whose CC fails: taken, nothing sent back. */
    n = hex_bytes(OTA_TCP_BAD_CC, packet, sizeof(packet));
    deliver(packet, n);
    CHECK_EQ_U(last_sw, 0x9000u);
    CHECK_EQ_U(card.bip.ota_packets, 4u);
    /* Two packets in one stream: the second waits until the first one's Response Packet has gone. */
    rows = 0u;
#define ROW(name, command_hex, response_hex)                                                         \
    if (rows == 0u) {                                                                                \
        n = hex_bytes(command_hex, packet, sizeof(packet));                                          \
        w = hex_bytes(response_hex, want, sizeof(want));                                             \
    }                                                                                                \
    rows++;
    OTA_TCP_ROWS(ROW)
#undef ROW
    memcpy(&packet[n], packet, n);
    deliver(packet, 2u * n);
    /* The first taken, the second held while the first's Response Packet goes; both counters are no longer higher than
     * the row's above, so each answer is a Response Packet (RPI '02') that says so, shorter than the row's. */
    CHECK_EQ_U(card.bip.ota_packets, 5u);
    got_len = collect(got, (uint16_t)sizeof(got));
    CHECK(got_len > 0u && got_len < w && got[0] == 0x02u);
    CHECK_EQ_U(card.bip.ota_packets, 6u);
    got_len = collect(got, (uint16_t)sizeof(got));
    CHECK(got_len > 0u && got_len < w && got[0] == 0x02u);
    CHECK_EQ_U(card.bip.rx_len, 0u);
    /* A stream that starts with no Command Packet identifier is dropped, nothing reaches the OTA side. */
    n2 = 0u;
    packet[n2++] = 0x05u;
    packet[n2++] = 0x01u;
    packet[n2++] = 0x00u;
    deliver(packet, n2);
    CHECK_EQ_U(last_sw, 0x9000u);
    CHECK_EQ_U(card.bip.ota_packets, 6u);
    CHECK_EQ_U(card.bip.rx_len, 0u);
    restore_apps();
}

void test_bip_channels(void)
{
    bip_tables();
    test_open_kinds();
    test_open_refusals();
    test_other_commands();
    test_readers();
    test_service_readers();
    test_ncp_ip();
    test_push_cattp();
    test_push_rules();
    test_push_no_answer();
    test_push_retries_and_identification();
    test_local_connection();
    test_push_tcp_ota();
}
