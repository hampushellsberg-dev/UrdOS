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
 * UrdOS tests: Multiple Enabled Profiles with two eSIM Ports (register page UX-95). Two LSEs of the LSE base
 * (TS 102 221 v18.4 clauses 8.10 and 9.6) on one platform, MEP-B agreed by MANAGE LSI (SGP.22 v3.1 clauses 2.12 and
 * 3.4.1.1): a profile enabled on each port, each port with its own file system, channels, PINs and CAT session; a port
 * without an Enabled Profile shows the default file system (clauses 3.4.1 and 3.4.3); EnableProfile and DisableProfile on
 * the Target Port (clauses 5.7.16 and 5.7.17), DisableProfile from another port while CAT is not initialised on the Target
 * Port (clause 2.12, page 77); enabledOnEsimPort (clause 5.7.15); eUICCMemoryReset with two enabled; the Enterprise rules
 * that count the other ports; the power cut at every flash operation and the flash that refuses while the cards are on.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/enterprise.h"
#include "urdos/ipae.h"
#include "urdos/toolkit.h"
#include "urdos/es10_profile.h"
#include "urdos/isdr.h"
#include "urdos/lsi.h"
#include "urdos/mep.h"
#include "urdos/platform.h"
#include "urdos/rpm.h"
#include "urdos/rsp_pki.h"
#include "urdos/eim.h"
#include "urdos/eim_codec.h"
#include "internal.h"
#include "esipa_internal.h"
#include "psmo.h"

/* Called by tests/test_main.c. */
void test_mep_ports(void);

#if URDOS_MEP_ENABLED_MAX > 1u

#define ISD_R "A0000005591010FFFFFFFF8900000100"
#define USIM "A0000000871002FF49FF0589"
#define DECLARE_LPAD "80AA000005A903830107"
/* A TERMINAL PROFILE that offers REFRESH (byte 3 bit 8) and its "eUICC Profile State Change" mode (byte 34 bit 6). */
#define CAT_PROFILE "8010000022" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" "20"
#define ICCID_1 "988802214365870921F3"
#define ICCID_2 "988802214365870931F1"
#define ENABLE(iccid, refresh) "BF3111" "A00C" "5A0A" iccid "8101" refresh
#define DISABLE(iccid, refresh) "BF3211" "A00C" "5A0A" iccid "8101" refresh
/* EnableProfile of the second profile with targetEsimPort [2] 1 (tests/vectors/mep.inc V3_PORT_1). */
#define ENABLE_2_ON_PORT_1 "BF3114A00C5A0A" ICCID_2 "810100820101"
#define SLOT_2 TEST_SLOT_SECOND
#define SLOT_DEFAULT 1u
#define PORT_TABLE 64u

static urdos_card card1;
static urdos_fs fs1;
static urdos_profile profile1;
static uint16_t table1[PORT_TABLE];
static urdos_lsi ports;
static uint8_t reply[URDOS_RESPONSE_MAX + 2u];
static size_t reply_len;

static urdos_card *port_card(uint8_t port)
{
    return (port == 0u) ? &card : &card1;
}

/* One C-APDU to the LSE base as it stands, the status word; 0 for no answer. */
static unsigned base_apdu(const char *hex)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t n = hex_bytes(hex, apdu, sizeof(apdu));

    reply_len = urdos_lsi_apdu(&ports, URDOS_LSI_SELECTED, apdu, n, reply, sizeof(reply));
    return (reply_len < 2u) ? 0u : (((unsigned)reply[reply_len - 2u] << 8) | reply[reply_len - 1u]);
}

/*
 * A command on an eSIM Port: MANAGE LSI (select LSI) first when another LSI is the selected one, then the command through
 * the base. An answer of TS 102 221's commands is held against Table 10.16 as run() holds it; the ISD-R's STORE DATA and
 * MANAGE LSI are not in that table.
 */
static unsigned on(uint8_t port, const char *hex)
{
    unsigned sw;
    uint8_t ins;
    uint8_t cla;
    const char *name;
    uint8_t apdu[2];

    if (ports.selected != port) {
        char select[16];

        (void)snprintf(select, sizeof(select), "807C00%02X", (unsigned)port);
        if (base_apdu(select) != 0x9000u) {
            CHECK(false);
            printf("  MANAGE LSI (select LSI %u) refused\n", (unsigned)port);
            return 0u;
        }
    }
    (void)hex_bytes(hex, apdu, sizeof(apdu));
    cla = apdu[0];
    ins = apdu[1];
    sw = base_apdu(hex);
    name = command_name(cla, ins);
    urdos_test_checks++;
    if (sw != 0u && ins != 0xE2u && ins != 0x7Cu && name != NULL && (sw & 0xFF00u) != 0x6100u && (sw & 0xFF00u) != 0x6C00u && sw != 0x6D00u &&
        (sw & 0xFF00u) != 0x9100u && !table_10_16_allows(name, sw) && strcmp(name, "AUTHENTICATE") != 0) {
        URDOS_TEST_FAIL("FAILED Table 10.16: %s on eSIM Port %u answered %04X, which its column does not have\n", name, (unsigned)port, sw);
    }
    return sw;
}

/* A command to one LSE directly, as the base passes it on (for a card session that configured no LSIs). */
static unsigned direct(uint8_t port, const char *hex)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t n = hex_bytes(hex, apdu, sizeof(apdu));

    reply_len = urdos_card_apdu(port_card(port), apdu, n, reply, sizeof(reply));
    return (reply_len < 2u) ? 0u : (((unsigned)reply[reply_len - 2u] << 8) | reply[reply_len - 1u]);
}

/* True when the last answer's data, without its status word, is this hex text. */
/*
 * The EF selected on a port's base channel holds `hex`: read through the port's own file system. The second profile of
 * the test image (tests/support.c) gives its EF.ICCID no security attributes, so READ BINARY is refused there ('6982');
 * its content is read past the access check to tell the two apart.
 */
static bool selected_holds(uint8_t port, const char *hex)
{
    const urdos_card *c = port_card(port);
    uint8_t want[16];
    uint8_t got[16];
    size_t n = hex_bytes(hex, want, sizeof(want));

    return n > 0u && c->sel.ef != URDOS_NODE_NONE && urdos_fs_read(c->fs, c->sel.ef, 0u, got, n) && memcmp(got, want, n) == 0;
}

static bool reply_is(const char *hex)
{
    uint8_t want[URDOS_RESPONSE_MAX];
    size_t n = hex_bytes(hex, want, sizeof(want));

    return reply_len == n + 2u && memcmp(reply, want, n) == 0;
}

/* STORE DATA of a request in one block to the ISD-R on channel 1 of a port, its response fetched. */
static unsigned es10_on(uint8_t port, const char *request_hex)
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
    sw = on(port, text);
    if ((sw & 0xFF00u) == 0x6100u) {
        (void)snprintf(text, sizeof(text), "01C00000%02X", sw & 0xFFu);
        sw = on(port, text);
    }
    return sw;
}

static uint8_t state_of(uint16_t slot)
{
    urdos_profile_about about;

    return urdos_platform_profile_about(test_card_platform(), slot, &about) ? about.state : 0u;
}

static uint8_t port_of(uint16_t slot)
{
    uint8_t port = 0xEEu;

    return urdos_platform_profile_port(test_card_platform(), slot, &port) ? port : 0xEEu;
}

/* The peer of a port's RSP session: a version 3 server once authenticated, or none (a v2 peer). */
static void peer(uint8_t port, bool v3)
{
    urdos_card *c = port_card(port);

    c->isdr.session.state = (uint8_t)(v3 ? URDOS_RSP_AUTHENTICATED : URDOS_RSP_IDLE);
    c->isdr.session.v3.on = v3;
    CHECK(urdos_isdr_v3_peer(c) == v3);
}

/*
 * The second LSE and the base over the two, powered as one card session with LSIs (clause 7.5), and MANAGE LSI (configure
 * LSIs) with Table 6d: MEP-B then MEP-A1 asked, two eSIM Ports; the card has MEP-B with two (Table 6e).
 */
static bool ports_start(void)
{
    urdos_card *lses[2];
    unsigned sw;

    memset(&profile1, 0, sizeof(profile1));
    urdos_card_init_lse(&card1, &urdos_build_features, &fs1);
    lses[0] = &card;
    lses[1] = &card1;
    /* Each LSE is the eSIM Port of its LSI from urdos_lsi_init on, before its first start (core/src/cmd_lsi.c). */
    if (!urdos_lsi_init(&ports, lses, 2u) || card.mep_port != 0u || card1.mep_port != 1u) {
        return false;
    }
    (void)urdos_card_set_platform(&card1, test_card_platform(), &profile1, table1, PORT_TABLE);
    urdos_lsi_power(&ports, true, true);
    sw = base_apdu("807C04000A" "800101" "90020301" "910102");
    if ((sw & 0xFF00u) != 0x6100u) {
        return false;
    }
    {
        char get[16];

        (void)snprintf(get, sizeof(get), "00C00000%02X", sw & 0xFFu);
        if (base_apdu(get) != 0x9000u || !reply_is("800101" "90020303" "910102")) {
            return false;
        }
    }
    return card.mep_mode == (uint8_t)URDOS_MEP_B && card.mep_ports == 2u && card1.mep_mode == (uint8_t)URDOS_MEP_B && card1.mep_ports == 2u &&
           card.mep_port == 0u && card1.mep_port == 1u && urdos_card_beside(&card) && urdos_card_beside(&card1);
}

/* Each port: an LPAd declared, `cat` a TERMINAL PROFILE that offers REFRESH, the ISD-R on channel 1. */
static bool ports_ready(bool cat0, bool cat1)
{
    uint8_t port;

    for (port = 0u; port < 2u; port++) {
        if (on(port, DECLARE_LPAD) != 0x9000u || ((port == 0u ? cat0 : cat1) && on(port, CAT_PROFILE) != 0x9000u) ||
            on(port, "0070000001") != 0x9000u || !reply_is("01") || (on(port, "01A4040010" ISD_R) | 1u) != 0x6127u) {
            return false;
        }
    }
    return true;
}

/* The card of TEST_IMAGE_SECOND_PROFILE on the slice of the given geometry, its two ports ready. */
static void ports_card_on(test_backing backing, bool cat0, bool cat1)
{
    /* The crypto library's arena starts again with the card of port 0: a generator port 1 left alive goes first. */
    urdos_lsi_power_off(&ports);
    fresh_on(backing, TEST_IMAGE_SECOND_PROFILE);
    CHECK(card.platform != NULL);
    CHECK(ports_start());
    CHECK(ports_ready(cat0, cat1));
}

static void ports_card(bool cat0, bool cat1)
{
    ports_card_on(TEST_ON_SLICE_PAGE, cat0, cat1);
}

/* Power lost and back for the whole card: both LSEs, the store and the platform start again. */
static bool ports_cycle(void)
{
    urdos_lsi_power_off(&ports);
    return power_cycle() && ports_start();
}

/* Both ports with a profile: the second enabled on port 1 by its own ISD-R. */
static void both_enabled(bool cat0, bool cat1)
{
    ports_card(cat0, cat1);
    CHECK_EQ_U(es10_on(1u, ENABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3103800100"));
    /* The switch without refresh ends port 1's toolkit until the terminal declares itself again (urdos_card_after_switch). */
    CHECK(!card1.terminal.profile_received);
    if (cat1) {
        CHECK_EQ_U(on(1u, CAT_PROFILE), 0x9000u);
    }
}

/*
 * What a port shows: its slot open and its files mounted on it. The default file system is open on the first port that
 * showed it and a view on the other (urdos_platform_default_view); a profile is never a view.
 */
static bool shows(uint8_t port, uint16_t slot)
{
    const urdos_card *c = port_card(port);

    return c->profile != NULL && c->profile->open && c->profile->slot == slot && c->profile->fs == c->fs && (slot == SLOT_DEFAULT || !c->profile->view);
}

/* ---- two Enabled Profiles, one per eSIM Port ---- */

static void test_two_enabled(void)
{
    ports_card(false, false);
    /* Port 1 has no Enabled Profile: the default file system, its MF and nothing of the profile's (SGP.22 v3.1 clause 3.4.1). */
    CHECK(shows(0u, 0u) && shows(1u, SLOT_DEFAULT));
    CHECK_EQ_U(on(1u, "00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(on(1u, "00A4040C0C" USIM), 0x6A82u);
    /* The ISD-R of port 1 enables the second profile there: the Target Port of a v2 peer's request is the port it came on. */
    CHECK_EQ_U(es10_on(1u, ENABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3103800100"));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(port_of(0u), 0u);
    CHECK_EQ_U(port_of(SLOT_2), 1u);
    CHECK_EQ_U(urdos_platform_enabled_count(test_card_platform()), 2u);
    CHECK(shows(0u, 0u) && shows(1u, SLOT_2));
    /* Each port reads its own profile's EF.ICCID; the USIM is port 0's alone. */
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x9000u);
    CHECK_EQ_U(on(1u, "00B000000A"), 0x6982u);
    CHECK(selected_holds(1u, ICCID_2));
    CHECK_EQ_U(on(0u, "00A4000C022FE2"), 0x9000u);
    CHECK_EQ_U(on(0u, "00B000000A"), 0x9000u);
    CHECK(reply_is(ICCID_1));
    CHECK(selected_holds(0u, ICCID_1) && !selected_holds(1u, ICCID_1));
    CHECK_EQ_U(on(0u, "00A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U(on(1u, "00A4040C0C" USIM), 0x6A82u);
    /* GetProfilesInfo on either port: both Enabled. */
    CHECK_EQ_U(es10_on(0u, "BF2D00"), 0x9000u);
    CHECK(reply_is("BF2D50A04E" "E3255A0A" ICCID_1 "4F10A0000005591010FFFFFFFF8900001000" "9F700101" "950102"
                   "E3255A0A" ICCID_2 "4F10A0000005591010FFFFFFFF8900001200" "9F700101" "950102"));
    CHECK_EQ_U(es10_on(1u, "BF2D00"), 0x9000u);
    CHECK(reply_is("BF2D50A04E" "E3255A0A" ICCID_1 "4F10A0000005591010FFFFFFFF8900001000" "9F700101" "950102"
                   "E3255A0A" ICCID_2 "4F10A0000005591010FFFFFFFF8900001200" "9F700101" "950102"));
    /* A profile is on one port at most (clause 2.12): the one of port 0 is not enabled on port 1 too, nor again on port 0. */
    CHECK_EQ_U(es10_on(1u, ENABLE(ICCID_1, "00")), 0x9000u);
    CHECK(reply_is("BF3103800102"));
    CHECK_EQ_U(es10_on(0u, ENABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3103800102"));
    CHECK(shows(0u, 0u) && shows(1u, SLOT_2));
    /* A power cycle: each port starts on what it had. */
    CHECK(ports_cycle());
    CHECK(shows(0u, 0u) && shows(1u, SLOT_2));
    CHECK(ports_ready(false, false));
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x9000u);
    CHECK_EQ_U(on(1u, "00B000000A"), 0x6982u);
    CHECK(selected_holds(1u, ICCID_2));
    printf("MEP: two Enabled Profiles, one per eSIM Port, each port its own file system; a profile on one port at most\n");
}

/* ---- what each port has of its own: channels, PINs, exclusive files (TS 102 221 v18.4 clauses 8.8, 8.10 and 9.6) ---- */

static void test_each_its_own(void)
{
    both_enabled(false, false);
    /* Channel numbers are each LSE's: channel 1 is the ISD-R's on both, the next is 2 on both. */
    CHECK_EQ_U(on(0u, "0070000001"), 0x9000u);
    CHECK(reply_is("02"));
    CHECK_EQ_U(on(1u, "0070000001"), 0x9000u);
    CHECK(reply_is("02"));
    /* A PIN verified on port 0 is port 0's: port 1 shows a profile without it, and its security status is empty. */
    CHECK_EQ_U(on(0u, "0020000B08" "3636363636363636"), 0x9000u);
    {
        static const uint8_t zero[sizeof(card1.pin_verified)];

        CHECK(memcmp(card.pin_verified, zero, sizeof(zero)) != 0);
        CHECK(memcmp(card1.pin_verified, zero, sizeof(zero)) == 0);
    }
    CHECK(on(1u, "0020000B08" "3636363636363636") != 0x9000u);
    /* A file one channel holds alone (clause 8.8) on port 0: refused on port 0's other channel, nothing to port 1. */
    CHECK_EQ_U(on(0u, "00A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U(on(0u, "00A4000C025F3D"), 0x9000u);
    CHECK_EQ_U(on(0u, "02A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U(on(0u, "02A4000C025F3D"), 0x6985u);
    CHECK_EQ_U(on(1u, "02A4000C023F00"), 0x9000u);
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x9000u);
    /* The image's profile moves to port 1: disabled on port 0, enabled on port 1, where the file is held per its channels. */
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3203800100"));
    CHECK_EQ_U(es10_on(0u, DISABLE(ICCID_1, "00")), 0x9000u);
    CHECK(reply_is("BF3203800100"));
    CHECK(shows(0u, SLOT_DEFAULT) && shows(1u, SLOT_DEFAULT));
    /* One of the two has the default file system open, the other a view of it. */
    CHECK(card.profile->view != card1.profile->view);
    CHECK_EQ_U(es10_on(1u, ENABLE(ICCID_1, "00")), 0x9000u);
    CHECK(reply_is("BF3103800100"));
    CHECK_EQ_U(port_of(0u), 1u);
    CHECK(shows(1u, 0u));
    CHECK_EQ_U(on(1u, "00A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U(on(1u, "00A4000C025F3D"), 0x9000u);
    /* Port 1's channel 2 is still open from before; the next it opens is 3, closed again. */
    CHECK_EQ_U(on(1u, "0070000001"), 0x9000u);
    CHECK(reply_is("03"));
    CHECK_EQ_U(on(1u, "0070800300"), 0x9000u);
    CHECK_EQ_U(on(1u, "02A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U(on(1u, "02A4000C025F3D"), 0x6985u);
    CHECK_EQ_U(on(0u, "00A4040C0C" USIM), 0x6A82u);
    /* The profile's PIN is port 1's now. */
    CHECK_EQ_U(on(1u, "0020000B08" "3636363636363636"), 0x9000u);
    CHECK(on(0u, "0020000B08" "3636363636363636") != 0x9000u);
    /* The IPAe is eSIM Port 0's alone (SGP.32 v1.3 has one IPA for the IoT Device), in a build that has it. */
    {
        static const urdos_toolkit_application *const with_ipae[] = { &urdos_ipae_application, NULL };
        const urdos_toolkit_application *const *before = urdos_toolkit_applications;

        urdos_toolkit_applications = with_ipae;
        CHECK(urdos_ipae_supported(&card));
        CHECK(!urdos_ipae_supported(&card1));
        urdos_toolkit_applications = before;
    }
    printf("MEP: channels, PINs and the files a channel holds alone are each port's; a profile moved to port 1 takes them along\n");
}

/* ---- one disabled while the other stays; DisableProfile from another port (clause 2.12, page 77) ---- */

static void test_disable_one(void)
{
    static const uint8_t zero[sizeof(card.pin_verified)];

    both_enabled(false, false);
    CHECK_EQ_U(on(0u, "0020000B08" "3636363636363636"), 0x9000u);
    CHECK_EQ_U(on(0u, "0070000001"), 0x9000u);
    CHECK_EQ_U(on(0u, "02A4040C0C" USIM), 0x9000u);
    /* Port 1 disables its own: port 0 keeps its PIN status, its channels and its profile. */
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3203800100"));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK(shows(1u, SLOT_DEFAULT) && shows(0u, 0u));
    CHECK_EQ_U(on(0u, "02A4000C026F07") >> 8, 0x90u);
    CHECK(memcmp(card.pin_verified, zero, sizeof(zero)) != 0);
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x6A82u);

    /* Port 0 disables the profile of port 1, where CAT is not initialised: at once (clause 5.7.17, page 351). */
    both_enabled(false, false);
    CHECK_EQ_U(on(0u, "0020000B08" "3636363636363636"), 0x9000u);
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x9000u);
    CHECK_EQ_U(es10_on(0u, DISABLE(ICCID_2, "FF")), 0x9000u);
    CHECK(reply_is("BF3203800100"));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK(!urdos_platform_marked(test_card_platform(), &(uint16_t){ 0u }, &(uint16_t){ 0u }));
    CHECK(shows(0u, 0u) && memcmp(card.pin_verified, zero, sizeof(zero)) != 0);
    /* Port 1 finds it at its next command: its MF, the default file system's, no EF.ICCID. */
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x6A82u);
    CHECK(shows(1u, SLOT_DEFAULT));
    CHECK_EQ_U(on(1u, "00A4000C023F00"), 0x9000u);

    /* With CAT initialised on port 1, the request belongs there: commandError for a v3 peer, undefinedError for a v2 peer. */
    both_enabled(false, true);
    peer(0u, true);
    CHECK_EQ_U(es10_on(0u, DISABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3203800107"));
    peer(0u, false);
    CHECK_EQ_U(es10_on(0u, DISABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF320380017F"));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK(shows(1u, SLOT_2));
    /* On its own port it is done, with REFRESH there (the profile offers it). */
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_2, "FF")), 0x910Bu);
    CHECK(reply_is("BF3203800100"));

    /*
     * Port 1 disables port 0's profile (CAT not initialised there) and enables it on its own port before port 0's next
     * command: port 0's card, which still has it open, gives it up (core/src/card.c open_slot; found by the fuzz target,
     * MEP script 577 of a run of 20000), and port 1 shows it; port 0 shows the default file system at its next command.
     */
    ports_card(false, false);
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_1, "00")), 0x9000u);
    CHECK(reply_is("BF3203800100"));
    CHECK_EQ_U(es10_on(1u, ENABLE(ICCID_1, "00")), 0x9000u);
    CHECK(reply_is("BF3103800100"));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(port_of(0u), 1u);
    CHECK(shows(1u, 0u));
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x9000u);
    CHECK(selected_holds(1u, ICCID_1));
    CHECK_EQ_U(on(0u, "00A4000C022FE2"), 0x6A82u);
    CHECK(shows(0u, SLOT_DEFAULT) && shows(1u, 0u));
    printf("MEP: a profile disabled while the other stays; DisableProfile from another port only while CAT is not initialised there\n");
}

/*
 * ---- a REFRESH "UICC Reset" performed on one port: the port keeps what it has open until the terminal resets it ----
 * (port_held, core/src/isdr.c and core/src/card.c card_look). Port 1's terminal offers REFRESH without the "eUICC Profile
 * State Change" mode (its TERMINAL PROFILE stops at byte 33), so DisableProfile with refreshFlag there asks for mode '04'.
 */
static bool hold_steps(void)
{
    char text[64];
    uint8_t number;

    CHECK_EQ_U(on(1u, "8010000021" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), 0x9000u);
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x9000u);
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_2, "FF")), 0x910Bu);
    CHECK(reply_is("BF3203800100"));
    CHECK_EQ_U(on(1u, "801200000B"), 0x9000u);
    CHECK(reply_len == 13u && reply[0] == 0xD0u && reply[6] == 0x04u);
    number = (reply_len == 13u) ? reply[4] : 0u;
    (void)snprintf(text, sizeof(text), "801400000C" "8103%02X0104" "82028281" "830100", (unsigned)number);
    CHECK_EQ_U(on(1u, text), 0x9000u);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK(card1.port_held && !card.port_held);
    return card1.port_held && !card.port_held;
}

static void hold_port1(void)
{
    both_enabled(false, false);
    (void)hold_steps();
}

static void test_held_for_reset(void)
{
    hold_port1();
    /* Until the reset port 1 reads the files it has open, its profile's EF.ICCID among them; port 0 keeps its own. */
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x9000u);
    CHECK(selected_holds(1u, ICCID_2));
    CHECK_EQ_U(on(0u, "00A4000C022FE2"), 0x9000u);
    CHECK(shows(0u, 0u));
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x9000u);
    CHECK(selected_holds(1u, ICCID_2) && card1.port_held);
    /* The card's reset: port 1 shows the default file system, port 0 its profile. */
    CHECK(ports_cycle());
    CHECK(!card1.port_held);
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x6A82u);
    CHECK(shows(1u, SLOT_DEFAULT));
    CHECK_EQ_U(on(0u, "00A4000C022FE2"), 0x9000u);
    CHECK(shows(0u, 0u));
    /*
     * Held again, and port 0 enables the profile port 1 still has open: port 1's card gives it up and its hold ends
     * (core/src/card.c open_slot); port 1 shows the default file system at its next command.
     */
    hold_port1();
    CHECK_EQ_U(es10_on(0u, ENABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3103800100"));
    CHECK(!card1.port_held && shows(0u, SLOT_2));
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x6A82u);
    CHECK(shows(1u, SLOT_DEFAULT) && shows(0u, SLOT_2));
    printf("MEP: a port whose REFRESH \"UICC Reset\" was performed keeps what it has open until its reset, or until another port takes it\n");
}

/*
 * ---- DeleteProfile right after a DisableProfile from the other port ----
 * Port 0 disables port 1's profile while CAT is not initialised on port 1 (SGP.22 v3.1 clause 2.12). Port 1's card still has
 * it open until its next command, and the platform drops no open profile: DeleteProfile is undefinedError until then. Port
 * 1's next command closes it there (core/src/card.c card_look), and DeleteProfile deletes it.
 */
static void test_delete_after_other_port(void)
{
    both_enabled(false, false);
    CHECK_EQ_U(es10_on(0u, DISABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3203800100"));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(es10_on(0u, "BF330C5A0A" ICCID_2), 0x9000u);
    CHECK(reply_is("BF330380017F"));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(on(1u, "00A4000C023F00"), 0x9000u);
    CHECK(shows(1u, SLOT_DEFAULT));
    CHECK_EQ_U(es10_on(0u, "BF330C5A0A" ICCID_2), 0x9000u);
    CHECK(reply_is("BF3303800100"));
    CHECK_EQ_U(state_of(SLOT_2), 0u);
    CHECK(shows(0u, 0u) && shows(1u, SLOT_DEFAULT));
    printf("MEP: DeleteProfile right after a disable from the other port is undefinedError until that port's next command\n");
}

/*
 * ---- a port held for its "UICC Reset" whose profile an eUICCMemoryReset deletes ----
 * The profile port 1 holds (disabled by port 1 with refreshFlag, its REFRESH "UICC Reset" performed) is a field-loaded Test
 * Profile, and eUICCMemoryReset with deleteFieldLoadedTestProfiles deletes it (SGP.22 v3.1 clause 5.7.19). The hold ends
 * with the profile: sent from port 0, port 1's card closes it and ends the hold at once (core/src/isdr.c reset_other_port),
 * and shows its port's default file system with its REFRESH at its next command; sent from port 1 itself, the closed
 * profile ends the hold at port 1's next command (core/src/card.c card_look), and port 1 shows the default file system.
 */
static void describe_second_as_test(void)
{
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_describe(test_card_platform(), SLOT_2, (const uint8_t[]){ 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x31, 0xF1 },
                                               URDOS_ES10_CLASS_TEST, 0u),
               URDOS_PLATFORM_OK);
    test_work_ends();
}

static void test_held_and_reset(void)
{
    /* From port 0. */
    hold_port1();
    describe_second_as_test();
    CHECK_EQ_U(es10_on(0u, "BF34048202 0640"), 0x9000u);
    CHECK(reply_is("BF3403800100"));
    CHECK_EQ_U(state_of(SLOT_2), 0u);
    CHECK(!card1.port_held);
    CHECK(shows(0u, 0u));
    CHECK_EQ_U(on(1u, "00A4000C023F00"), 0x910Bu);
    CHECK(shows(1u, SLOT_DEFAULT) && !card1.port_held);
    CHECK_EQ_U(on(1u, "801200000B"), 0x9000u);
    CHECK(reply_len == 13u && reply[0] == 0xD0u && reply[6] == 0x04u);
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x6A82u);
    CHECK(shows(1u, SLOT_DEFAULT));
    CHECK_EQ_U(on(0u, "00A4000C022FE2"), 0x9000u);
    CHECK(shows(0u, 0u) && selected_holds(0u, ICCID_1));
    /* From port 1 itself: the closed profile ends its hold at its next command. */
    hold_port1();
    describe_second_as_test();
    CHECK_EQ_U(es10_on(1u, "BF34048202 0640"), 0x9000u);
    CHECK(reply_is("BF3403800100"));
    CHECK_EQ_U(state_of(SLOT_2), 0u);
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x6A82u);
    CHECK(!card1.port_held && shows(1u, SLOT_DEFAULT));
    CHECK_EQ_U(on(0u, "00A4000C022FE2"), 0x9000u);
    CHECK(shows(0u, 0u) && selected_holds(0u, ICCID_1));
    printf("MEP: a port held for its \"UICC Reset\" whose profile eUICCMemoryReset deletes, from either port, shows its default file system\n");
}

/*
 * The same from port 0 with the flash refusing from each of the reset's operations, the cards on. Refused before the reset
 * reached port 1's card, port 1 is still held and reads the profile it holds; past that, done or undone, the hold is over,
 * and port 1 shows its port's default file system (the registry's, the profile being disabled either way) and sends its
 * REFRESH "UICC Reset" at its next command. Port 0 keeps its profile throughout.
 */
static void test_held_and_reset_refused(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long total;
    unsigned long cut;
    unsigned before = 0u;
    unsigned undone = 0u;
    unsigned done = 0u;

    both_enabled(false, false);
    describe_second_as_test();
    CHECK(ports_cycle());
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(ports_ready(false, false));
    CHECK(hold_steps());
    card_flash.ops = 0u;
    CHECK_EQ_U(es10_on(0u, "BF34048202 0640"), 0x9000u);
    CHECK(reply_is("BF3403800100"));
    total = card_flash.ops;
    CHECK(total >= 1u);
    for (cut = 1u; cut <= total; cut++) {
        bool held;
        bool gone;
        unsigned sw;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!ports_cycle() || !ports_ready(false, false) || !hold_steps()) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0u;
        card_flash.refuse_from = cut;
        (void)es10_on(0u, "BF34048202 0640");
        card_flash.refuse_from = 0u;
        held = card1.port_held;
        gone = state_of(SLOT_2) == 0u;
        sw = on(1u, held ? "00A4000C022FE2" : "00A4000C023F00");
        if (held ? (gone || sw != 0x9000u || !selected_holds(1u, ICCID_2)) : (sw != 0x910Bu || card1.port_held || !shows(1u, SLOT_DEFAULT))) {
            CHECK(false);
            printf("  eUICCMemoryReset over a held port, the flash refusing from operation %lu of %lu: port 1 %s, profile %s, answered %04X\n", cut,
                   total, held ? "held" : "not held", gone ? "gone" : "kept", sw);
            return;
        }
        CHECK(state_of(0u) == URDOS_PROFILE_ENABLED && shows(0u, 0u));
        if (held) {
            before++;
        } else if (gone) {
            done++;
        } else {
            undone++;
        }
    }
    CHECK(undone > 0u);
    printf("MEP: eUICCMemoryReset over a held port with the flash refusing from each of %lu operations: %u before port 1, %u undone after it, %u done\n",
           total, before, undone, done);
}

/*
 * ---- a change marked for one port is that port's: carried out by its TERMINAL RESPONSE or its reset, not the other's ----
 * (SGP.22 v3.1 clause 5.7.16, "upon reset of either the eUICC or the Target Port"; core/src/isdr.c marked_here, card.c).
 * Port 1 disables its own profile with refreshFlag, which marks the change for port 1. A REFRESH ended on port 0's card
 * (what its TERMINAL RESPONSE "performed" calls), and then a reset of LSE 0 alone (MANAGE LSI, reset LSE), leave the mark
 * as it is; port 1's own TERMINAL RESPONSE carries it out.
 */
static void test_marked_for_the_other_port(void)
{
    char text[64];
    uint16_t m_off = 0u;
    uint16_t m_on = 0u;
    uint8_t number;

    both_enabled(true, true);
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_2, "FF")), 0x910Bu);
    CHECK(reply_is("BF3203800100"));
    CHECK(urdos_platform_marked(test_card_platform(), &m_off, &m_on) && m_off == SLOT_2);
    urdos_isdr_refresh_ended(&card, true, URDOS_REFRESH_PROFILE_STATE_CHANGE);
    urdos_isdr_refresh_ended(&card, true, URDOS_REFRESH_UICC_RESET);
    CHECK(urdos_platform_marked(test_card_platform(), &m_off, &m_on) && m_off == SLOT_2);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(port_of(SLOT_2), 1u);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    /* LSE 0 reset alone: its start is not port 1's. */
    (void)base_apdu("807C010000");
    CHECK(urdos_platform_marked(test_card_platform(), &m_off, &m_on) && m_off == SLOT_2);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK(shows(1u, SLOT_2));
    /* Port 1's own TERMINAL RESPONSE ("eUICC Profile State Change", which its terminal offers) carries it out. */
    CHECK_EQ_U(on(1u, "801200000B"), 0x9000u);
    CHECK(reply_len == 13u && reply[0] == 0xD0u && reply[6] == 0x09u);
    number = (reply_len == 13u) ? reply[4] : 0u;
    (void)snprintf(text, sizeof(text), "801400000C" "8103%02X0109" "82028281" "830100", (unsigned)number);
    CHECK_EQ_U(on(1u, text), 0x9000u);
    CHECK(!urdos_platform_marked(test_card_platform(), &m_off, &m_on));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK(shows(1u, SLOT_DEFAULT));
    printf("MEP: a change marked for port 1 waits for port 1: a REFRESH ended on port 0 and port 0's reset leave it\n");
}

/*
 * ---- an EnableProfile with refreshFlag on port 1 of a profile never enabled there ----
 * The target's record names the port the marks are for (core/src/platform.c mark_switch_on); its port was 'FF' (port 0)
 * before. Port 1's TERMINAL RESPONSE carries the change out, on port 1.
 */
static void test_marked_enable_on_port1(void)
{
    char text[64];
    uint16_t m_off = 0u;
    uint16_t m_on = 0u;
    uint8_t port = 0xEEu;
    uint8_t number;

    ports_card(true, true);
    CHECK_EQ_U(port_of(SLOT_2), 0u);
    CHECK_EQ_U(es10_on(1u, ENABLE(ICCID_2, "FF")), 0x910Bu);
    CHECK(reply_is("BF3103800100"));
    CHECK(urdos_platform_marked(test_card_platform(), &m_off, &m_on) && m_on == SLOT_2);
    CHECK(urdos_platform_marked_port(test_card_platform(), &port) && port == 1u);
    CHECK_EQ_U(on(1u, "801200000B"), 0x9000u);
    CHECK(reply_len == 13u && reply[0] == 0xD0u && reply[6] == 0x09u);
    number = (reply_len == 13u) ? reply[4] : 0u;
    (void)snprintf(text, sizeof(text), "801400000C" "8103%02X0109" "82028281" "830100", (unsigned)number);
    CHECK_EQ_U(on(1u, text), 0x9000u);
    CHECK(!urdos_platform_marked(test_card_platform(), &m_off, &m_on));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(port_of(SLOT_2), 1u);
    CHECK(shows(1u, SLOT_2) && shows(0u, 0u));
    printf("MEP: EnableProfile with refreshFlag on port 1 marks the change for port 1, and port 1's TERMINAL RESPONSE enables it there\n");
}

/* ---- EnableProfile with a Target Port (clause 5.7.16) and enabledOnEsimPort (clause 5.7.15) ---- */

static void test_target_and_port_tag(void)
{
    char want[160];

    /*
     * MEP-B: "ES10c.EnableProfile ... always sent on the Target Port (i.e., Command Port and Target Port are identical)"
     * (clause 2.12, page 77): a v3 peer's targetEsimPort is commandError, the profile stays disabled.
     */
    ports_card(false, false);
    peer(0u, true);
    CHECK_EQ_U(es10_on(0u, ENABLE_2_ON_PORT_1), 0x9000u);
    CHECK(reply_is("BF3103800107"));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK(shows(0u, 0u) && shows(1u, SLOT_DEFAULT));
    /*
     * A card session that agreed no MEP mode is SEP: the Target Port is port 0 whatever LSI the command came on (core/src/
     * mep.c). From LSE 1 with refreshFlag: refused, the REFRESH would be port 0's CAT's (undefinedError for a v2 peer);
     * without it the change is made, and port 0 finds it at its next command.
     */
    urdos_lsi_power(&ports, false, true);
    CHECK(card1.mep_mode == (uint8_t)URDOS_MEP_SEP);
    CHECK_EQ_U(direct(1u, DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(direct(1u, "0070000001"), 0x9000u);
    CHECK_EQ_U(direct(1u, "01A4040010" ISD_R) | 1u, 0x6127u);
    CHECK_EQ_U(direct(1u, "81E2910014" ENABLE(ICCID_2, "FF")) >> 8, 0x61u);
    CHECK_EQ_U(direct(1u, "01C0000006"), 0x9000u);
    CHECK(reply_is("BF310380017F"));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(direct(1u, "81E2910014" ENABLE(ICCID_2, "00")) >> 8, 0x61u);
    CHECK_EQ_U(direct(1u, "01C0000006"), 0x9000u);
    CHECK(reply_is("BF3103800100"));
    CHECK_EQ_U(port_of(SLOT_2), 0u);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_DISABLED);
    CHECK(shows(1u, SLOT_DEFAULT));
    CHECK_EQ_U(direct(0u, "00A4000C022FE2"), 0x9000u);
    CHECK(shows(0u, SLOT_2));
    CHECK_EQ_U(direct(0u, "00B000000A"), 0x6982u);
    CHECK(selected_holds(0u, ICCID_2));

    /* GetProfilesInfo of a v3 peer naming '9F24': the port of each Enabled Profile, in a session that agreed MEP-B. */
    both_enabled(false, false);
    peer(0u, true);
    CHECK_EQ_U(es10_on(0u, "BF2D055C035A9F24"), 0x9000u);
    (void)snprintf(want, sizeof(want), "BF2D26A024E3105A0A%s9F240100E3105A0A%s9F240101", ICCID_1, ICCID_2);
    CHECK(reply_is(want));
    /* A disabled profile has none. */
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_2, "00")), 0x9000u);
    CHECK_EQ_U(es10_on(0u, "BF2D055C035A9F24"), 0x9000u);
    (void)snprintf(want, sizeof(want), "BF2D22A020E3105A0A%s9F240100E30C5A0A%s", ICCID_1, ICCID_2);
    CHECK(reply_is(want));
    /* A card session without an MEP mode agreed: none, as for a card of one port (answered by omission). */
    CHECK(ports_cycle());
    urdos_lsi_power(&ports, false, true);
    CHECK(card.mep_mode == (uint8_t)URDOS_MEP_SEP);
    CHECK_EQ_U(base_apdu(DECLARE_LPAD), 0x9000u);
    CHECK_EQ_U(base_apdu("0070000001"), 0x9000u);
    CHECK_EQ_U(base_apdu("01A4040010" ISD_R) | 1u, 0x6127u);
    peer(0u, true);
    {
        unsigned sw = base_apdu("81E2910008BF2D055C035A9F24");
        char get[16];

        CHECK_EQ_U(sw >> 8, 0x61u);
        (void)snprintf(get, sizeof(get), "01C00000%02X", sw & 0xFFu);
        CHECK_EQ_U(base_apdu(get), 0x9000u);
    }
    (void)snprintf(want, sizeof(want), "BF2D1EA01CE30C5A0A%sE30C5A0A%s", ICCID_1, ICCID_2);
    CHECK(reply_is(want));
    printf("MEP: targetEsimPort refused under MEP-B; SEP targets port 0 from any LSI; enabledOnEsimPort for each Enabled Profile under MEP\n");
}

/* ---- eUICCMemoryReset with two enabled (SGP.22 v3.1 clause 5.7.19; the "UICC Platform Reset" is not sent, UX-95) ---- */

static void test_memory_reset(void)
{
    both_enabled(true, true);
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x9000u);
    /* deleteOperationalProfiles from port 0: both go, each port sends its REFRESH "UICC Reset" ('04'). */
    CHECK_EQ_U(es10_on(0u, "BF34048202 0780"), 0x910Bu);
    CHECK(reply_is("BF3403800100"));
    CHECK_EQ_U(state_of(0u), 0u);
    CHECK_EQ_U(state_of(SLOT_2), 0u);
    CHECK(shows(0u, SLOT_DEFAULT));
    CHECK_EQ_U(on(0u, "801200000B"), 0x9000u);
    CHECK(reply_len == 13u && reply[0] == 0xD0u && reply[6] == 0x04u);
    /* Port 1 at its next command: the default file system, and its REFRESH waiting. */
    CHECK_EQ_U(on(1u, "00A4000C023F00"), 0x910Bu);
    CHECK(shows(1u, SLOT_DEFAULT));
    CHECK_EQ_U(on(1u, "801200000B"), 0x9000u);
    CHECK(reply_len == 13u && reply[0] == 0xD0u && reply[6] == 0x04u);
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x6A82u);
    /* A reset that deletes port 1's profile alone (a field-loaded Test Profile): port 0 keeps its own and sends nothing. */
    both_enabled(true, true);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_describe(test_card_platform(), SLOT_2, (const uint8_t[]){ 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x31, 0xF1 },
                                               URDOS_ES10_CLASS_TEST, 0u),
               URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK_EQ_U(es10_on(0u, "BF34048202 0640"), 0x9000u);
    CHECK(reply_is("BF3403800100"));
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(SLOT_2), 0u);
    CHECK(shows(0u, 0u));
    CHECK_EQ_U(on(1u, "00A4000C023F00"), 0x910Bu);
    CHECK(shows(1u, SLOT_DEFAULT));
    printf("MEP: eUICCMemoryReset with two enabled: each port that lost its profile shows the default file system and sends REFRESH\n");
}

/* ---- the Enterprise rules with more than one enabled (SGP.22 v3.1 clauses 5.7.16 and 5.7.17) ---- */

static void keep(uint16_t slot, const char *der_hex)
{
    uint8_t der[URDOS_ENTERPRISE_DER_MAX];
    urdos_enterprise e;
    size_t n = hex_bytes(der_hex, der, sizeof(der));

    CHECK(urdos_enterprise_decode(der, n, &e));
    test_work_begins();
    CHECK_EQ_U(urdos_enterprise_keep(test_card_platform(), slot, &e), URDOS_PLATFORM_OK);
    test_work_ends();
}

/* tests/vectors/enterprise.inc: RULES_A_REFERENCE_PRIORITY (reference, priority, 5) and RULES_A_REFERENCE_ONE (reference, 1). */
#define RULES_PRIORITY "BD2880092B0601040181FD590181124578616D706C6520456E7465727072697365A207800206C0810105"
#define RULES_ONE "BD2880092B0601040181FD590181124578616D706C6520456E7465727072697365A20780020780810101"

static void test_enterprise(void)
{
    /* The priorityEnterpriseProfile holder is not disabled while another profile is enabled (clause 5.7.17, page 350). */
    both_enabled(false, false);
    keep(SLOT_2, RULES_PRIORITY);
    peer(1u, true);
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3203800106"));
    peer(1u, false);
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3203800103"));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    /* The other one is; then the holder is the one enabled, and may go. */
    CHECK_EQ_U(es10_on(0u, DISABLE(ICCID_1, "00")), 0x9000u);
    CHECK(reply_is("BF3203800100"));
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3203800100"));

    /*
     * numberOfNonEnterpriseProfiles counts the non-Enterprise Profiles enabled on the other ports (clause 5.7.16): with a
     * maximum of 1 and port 0's non-Enterprise Profile enabled, a second non-Enterprise Profile is refused on port 1.
     */
    ports_card(false, false);
    keep(SLOT_2, RULES_ONE);
    CHECK(!urdos_enterprise_enable_refused_on(test_card_platform(), 0u, 0u));
    CHECK(urdos_enterprise_enable_refused_on(test_card_platform(), 1u, 0u));
    /* The Enterprise Profile itself is not counted against it. */
    CHECK(!urdos_enterprise_enable_refused_on(test_card_platform(), 1u, SLOT_2));
    CHECK_EQ_U(es10_on(1u, ENABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3103800100"));
    /* An enabled Enterprise Profile on port 1 is not a non-Enterprise Profile elsewhere for port 0. */
    CHECK(!urdos_enterprise_enable_refused_on(test_card_platform(), 0u, 0u));
    printf("MEP: the priorityEnterpriseProfile holder stays while another is enabled; numberOfNonEnterpriseProfiles counts every port\n");
}

/* ---- the power cut at every flash operation, and the flash that refuses while the cards are on ---- */

typedef enum { CUT_ENABLE_1, CUT_DISABLE_1, CUT_DISABLE_FROM_0 } cut_case;

static const char *const CUT_NAMES[] = { "EnableProfile on port 1 beside port 0's", "DisableProfile on port 1 beside port 0's",
                                         "DisableProfile of port 1's from port 0" };

/* The command of a case, on its port. */
static unsigned cut_command(cut_case c)
{
    return (c == CUT_ENABLE_1) ? es10_on(1u, ENABLE(ICCID_2, "00")) : es10_on((uint8_t)((c == CUT_DISABLE_FROM_0) ? 0u : 1u), DISABLE(ICCID_2, "00"));
}

/*
 * After the cut, or after the refusal and a power cycle: port 0 has the image's profile, whatever happened; the second
 * profile is enabled on port 1 and port 1 shows it, or it is disabled and port 1 shows the default file system. Never
 * enabled on port 0, never both on one port.
 */
static int cut_outcome(void)
{
    bool on1 = state_of(SLOT_2) == URDOS_PROFILE_ENABLED && port_of(SLOT_2) == 1u && shows(1u, SLOT_2);
    bool off = state_of(SLOT_2) == URDOS_PROFILE_DISABLED && shows(1u, SLOT_DEFAULT);

    if (state_of(0u) != URDOS_PROFILE_ENABLED || port_of(0u) != 0u || !shows(0u, 0u) || on1 == off) {
        return -1;
    }
    return on1 ? 1 : 0;
}

static void cut_case_run(test_backing backing, cut_case c)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    static const cut_style styles[3] = { CUT_NOTHING, CUT_ALL, CUT_PART };
    unsigned long total;
    unsigned long cut;
    unsigned outcomes[2] = { 0u, 0u };

    ports_card_on(backing, false, false);
    if (c != CUT_ENABLE_1) {
        CHECK_EQ_U(es10_on(1u, ENABLE(ICCID_2, "00")), 0x9000u);
    }
    CHECK(ports_cycle());
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(ports_ready(false, false));
    card_flash.ops = 0u;
    CHECK_EQ_U(cut_command(c), 0x9000u);
    CHECK(reply_is((c == CUT_ENABLE_1) ? "BF3103800100" : "BF3203800100"));
    total = card_flash.ops;
    CHECK(total >= 1u);
    for (cut = 1u; cut <= total * 3u; cut++) {
        int outcome;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!ports_cycle() || !ports_ready(false, false)) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0u;
        card_flash.cut_at = (cut - 1u) % total + 1u;
        card_flash.style = styles[(cut - 1u) / total];
        card_flash.rng = (uint32_t)(cut * 104729u) | 1u;
        (void)cut_command(c);
        card_flash.cut_at = 0u;
        if (!ports_cycle()) {
            CHECK(false);
            return;
        }
        outcome = cut_outcome();
        if (outcome < 0 || card_flash.violation) {
            CHECK(false);
            printf("  %s on the %s, cut at operation %lu of %lu: the ports are not one of the two states\n", CUT_NAMES[c], test_backing_name(backing),
                   (cut - 1u) % total + 1u, total);
            return;
        }
        outcomes[outcome]++;
    }
    CHECK(outcomes[0] > 0u && outcomes[1] > 0u);
    printf("MEP power cut, %s on the %s: %lu flash operations in 3 styles, %u times disabled, %u times enabled on port 1\n", CUT_NAMES[c],
           test_backing_name(backing), total, outcomes[0], outcomes[1]);

    /*
     * The flash refuses from each operation on while the cards stay on (tests/test_card_store.c's way): what the ports
     * show after the command is what the store has after a power cycle.
     */
    for (cut = 1u; cut <= total; cut++) {
        int before;
        int after;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!ports_cycle() || !ports_ready(false, false)) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0u;
        card_flash.refuse_from = cut;
        (void)cut_command(c);
        /* Each port's next command reads what the platform has now (card_look). */
        (void)on(0u, "00A4000C023F00");
        (void)on(1u, "00A4000C023F00");
        before = cut_outcome();
        card_flash.refuse_from = 0u;
        if (!ports_cycle()) {
            CHECK(false);
            return;
        }
        after = cut_outcome();
        if (before < 0 || before != after) {
            CHECK(false);
            printf("  %s on the %s, the flash refusing from operation %lu of %lu: the ports showed %d, the store has %d\n", CUT_NAMES[c],
                   test_backing_name(backing), cut, total, before, after);
            return;
        }
    }
}

/*
 * An eUICCMemoryReset from port 0 that deletes port 1's Test Profile alone, the flash refusing from each operation on while
 * the cards stay on: where the reset's transaction did not hold, the profile is still enabled on port 1, port 1 has it
 * mounted again at its next command and owes no REFRESH (core/src/card.c card_look); where it held, port 1 shows the
 * default file system and sends its REFRESH "UICC Reset". Port 0 keeps its profile either way.
 */
static void test_memory_reset_refused(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long total;
    unsigned long cut;
    unsigned kept = 0u;
    unsigned gone = 0u;

    both_enabled(true, true);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_describe(test_card_platform(), SLOT_2, (const uint8_t[]){ 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x31, 0xF1 },
                                               URDOS_ES10_CLASS_TEST, 0u),
               URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(ports_cycle());
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(ports_ready(true, true));
    card_flash.ops = 0u;
    CHECK_EQ_U(es10_on(0u, "BF34048202 0640"), 0x9000u);
    CHECK(reply_is("BF3403800100"));
    total = card_flash.ops;
    CHECK(total >= 1u);
    for (cut = 1u; cut <= total; cut++) {
        unsigned sw;
        bool still;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!ports_cycle() || !ports_ready(true, true)) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0u;
        card_flash.refuse_from = cut;
        sw = es10_on(0u, "BF34048202 0640");
        card_flash.refuse_from = 0u;
        still = state_of(SLOT_2) == URDOS_PROFILE_ENABLED;
        /* '64 00' only where the storage keeps no intent: the next start of either port carries a kept one on. */
        if (still) {
            uint8_t intent[5];
            size_t len = 0u;
            bool kept_intent = urdos_platform_get(test_card_platform(), URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent), &len) && len != 0u;

            CHECK_EQ_U(sw, kept_intent ? 0x6581u : 0x6400u);
        }
        sw = on(1u, "00A4000C023F00");
        if (still ? (sw != 0x9000u || !shows(1u, SLOT_2)) : (sw != 0x910Bu || !shows(1u, SLOT_DEFAULT))) {
            CHECK(false);
            printf("  eUICCMemoryReset, the flash refusing from operation %lu of %lu: profile %s, port 1 answered %04X\n", cut, total,
                   still ? "kept" : "gone", sw);
            return;
        }
        CHECK(state_of(0u) == URDOS_PROFILE_ENABLED && shows(0u, 0u));
        if (still) {
            kept++;
        } else {
            gone++;
        }
    }
    CHECK(kept > 0u);
    printf("MEP: eUICCMemoryReset with the flash refusing from each of %lu operations: %u times undone (port 1 mounted again, no REFRESH), %u times done\n",
           total, kept, gone);
}

/*
 * ---- an undone memory reset (mutation row 11) ----
 * The memory reset from port 0 asks port 1 for a REFRESH in "UICC Reset" mode (reset_other_port in core/src/isdr.c:
 * refresh_due and isdr.refresh_reset) and closes its profile. Here its transaction does not hold: the flash refuses from
 * the first operation that leaves the profile Enabled with that REFRESH asked, which is the premise, checked and not taken
 * on trust. Port 1's next command finds its slot back and mounts it again (card_look in core/src/card.c), and the REFRESH
 * goes with it. The search returns the operation it refused from, 0 when there was none.
 */
static unsigned long undone_reset(unsigned long *total)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned long cut;

    *total = 0u;
    both_enabled(true, true);
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_describe(test_card_platform(), SLOT_2, (const uint8_t[]){ 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x31, 0xF1 },
                                               URDOS_ES10_CLASS_TEST, 0u),
               URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(ports_cycle());
    memcpy(image, card_flash.bytes, card_flash.api.size);
    CHECK(ports_ready(true, true));
    card_flash.ops = 0u;
    CHECK_EQ_U(es10_on(0u, "BF34048202 0640"), 0x9000u);
    *total = card_flash.ops;
    for (cut = 1u; cut <= *total; cut++) {
        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!ports_cycle() || !ports_ready(true, true)) {
            CHECK(false);
            return 0u;
        }
        card_flash.ops = 0u;
        card_flash.refuse_from = cut;
        (void)es10_on(0u, "BF34048202 0640");
        card_flash.refuse_from = 0u;
        if (state_of(SLOT_2) == URDOS_PROFILE_ENABLED && card1.refresh_due && card1.isdr.refresh_reset) {
            return cut;
        }
    }
    CHECK(false);
    return 0u;
}

/*
 * Port 1's next command is GetProfilesInfo with the default tag list, which asks for the state: no Profile state change is
 * ongoing on port 1 (SGP.22 v2.7 clause 5.7.15), so it is answered, not '69 85'.
 */
static void test_undone_reset_then_profiles_info(void)
{
    unsigned long total;
    unsigned long cut = undone_reset(&total);

    if (cut == 0u) {
        return;
    }
    CHECK_EQ_U(es10_on(1u, "BF2D00"), 0x9000u);
    CHECK(reply_len >= 4u && reply[0] == 0xBFu && reply[1] == 0x2Du);
    CHECK(shows(1u, SLOT_2) && state_of(SLOT_2) == URDOS_PROFILE_ENABLED);
    printf("MEP: an undone eUICCMemoryReset leaves port 1 no REFRESH: its GetProfilesInfo is answered (flash refusing from operation %lu of %lu)\n",
           cut, total);
}

/*
 * A refused memory reset is the next start's, and with two ports the first start may be the other port's reset (MEP3-L6,
 * register page UD-48). A DisableProfile on port 1 before it gives the reset up: port 1's reset then deletes nothing.
 */
static void test_change_after_a_refused_reset(void)
{
    uint8_t intent[5];
    size_t len = 0u;
    unsigned long total;

    if (undone_reset(&total) == 0u) {
        return;
    }
    CHECK(urdos_platform_get(test_card_platform(), URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent), &len));
    CHECK_EQ_U(on(1u, "00A4000C023F00"), 0x9000u);
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3203800100"));
    CHECK(!urdos_platform_get(test_card_platform(), URDOS_PLATFORM_MEMORY_RESET_INTENT, intent, sizeof(intent), &len));
    urdos_card_reset(&card1);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    printf("MEP: a DisableProfile on port 1 after a refused eUICCMemoryReset gives the reset up: port 1's reset deletes nothing\n");
}

static void test_power_cut(void)
{
    static const test_backing backings[2] = { TEST_ON_SLICE_PAGE, TEST_ON_SLICE_SECTOR };
    unsigned b;
    unsigned c;

    for (b = 0u; b < 2u; b++) {
        for (c = 0u; c < 3u; c++) {
            cut_case_run(backings[b], (cut_case)c);
        }
    }
}

/* ---- a base of more LSEs than the build has eSIM Ports ---- */

static urdos_card card2;
static urdos_fs fs2;

/* MANAGE LSI (configure LSIs) on a base of three LSEs, the Device offering three: the build's two are agreed (Table 6d). */
static void test_more_lses(void)
{
    urdos_card *lses[3];
    urdos_lsi three;
    uint8_t apdu[32];
    char get[16];
    size_t n;

    ports_card(false, false);
    urdos_lsi_power_off(&ports);
    urdos_card_init_lse(&card1, &urdos_build_features, &fs1);
    urdos_card_init_lse(&card2, &urdos_build_features, &fs2);
    lses[0] = &card;
    lses[1] = &card1;
    lses[2] = &card2;
    CHECK(urdos_lsi_init(&three, lses, 3u));
    CHECK(card.mep_port == 0u && card1.mep_port == 1u && card2.mep_port == 2u);
    urdos_lsi_power(&three, true, true);
    n = hex_bytes("807C04000A" "800101" "90020301" "910103", apdu, sizeof(apdu));
    reply_len = urdos_lsi_apdu(&three, URDOS_LSI_SELECTED, apdu, n, reply, sizeof(reply));
    CHECK(reply_len == 2u && reply[0] == 0x61u);
    (void)snprintf(get, sizeof(get), "00C00000%02X", reply_len == 2u ? reply[1] : 0u);
    n = hex_bytes(get, apdu, sizeof(apdu));
    reply_len = urdos_lsi_apdu(&three, URDOS_LSI_SELECTED, apdu, n, reply, sizeof(reply));
    CHECK(reply_len >= 2u && reply[reply_len - 2u] == 0x90u && reply[reply_len - 1u] == 0x00u);
    CHECK(reply_is("800101" "90020303" "910102"));
    CHECK_EQ_U(card.mep_ports, 2u);
    urdos_lsi_power_off(&three);
    printf("MEP: a base of three LSEs agrees the build's two eSIM Ports\n");
}

/*
 * ---- a port held for its "UICC Reset" over its view of the default file system ----
 * Port 0 disables its own profile while port 1 has the default file system open, so port 0 sees it through a view
 * (urdos_platform_default_view); it enables its profile again with refreshFlag, its terminal offering REFRESH without the
 * "eUICC Profile State Change" mode, and performs the REFRESH "UICC Reset": it is held over its view until its reset. Port
 * 1 then enables and disables a profile of its own, and opens the default file system again (core/src/card.c open_slot):
 * a view of another port is not a profile that port has open, so port 0 stays held and shows the default file system.
 */
#define TP_WITHOUT_PSC "8010000021" "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"

static void test_held_over_view(void)
{
    char text[64];
    uint8_t number;

    ports_card(false, false);
    CHECK(shows(0u, 0u) && shows(1u, SLOT_DEFAULT) && !card1.profile->view);
    CHECK_EQ_U(es10_on(0u, DISABLE(ICCID_1, "00")), 0x9000u);
    CHECK(reply_is("BF3203800100"));
    CHECK_EQ_U(on(0u, "00A4000C023F00"), 0x9000u);
    CHECK(shows(0u, SLOT_DEFAULT) && card.profile->view);
    CHECK_EQ_U(on(0u, TP_WITHOUT_PSC), 0x9000u);
    CHECK_EQ_U(es10_on(0u, ENABLE(ICCID_1, "FF")), 0x910Bu);
    CHECK(reply_is("BF3103800100"));
    CHECK_EQ_U(on(0u, "801200000B"), 0x9000u);
    CHECK(reply_len == 13u && reply[0] == 0xD0u && reply[6] == 0x04u);
    number = (reply_len == 13u) ? reply[4] : 0u;
    (void)snprintf(text, sizeof(text), "801400000C" "8103%02X0104" "82028281" "830100", (unsigned)number);
    CHECK_EQ_U(on(0u, text), 0x9000u);
    CHECK(card.port_held && card.profile->view && card.profile->open);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(port_of(0u), 0u);
    /* Port 1 opens the default file system again; port 0's view stays, and so does its hold. */
    CHECK_EQ_U(es10_on(1u, ENABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3103800100"));
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3203800100"));
    CHECK_EQ_U(on(1u, "00A4000C023F00"), 0x9000u);
    CHECK(shows(1u, SLOT_DEFAULT) && !card1.profile->view);
    CHECK(card.port_held && card.profile->view && card.profile->open);
    CHECK_EQ_U(on(0u, "00A4000C022FE2"), 0x6A82u);
    CHECK(card.port_held && shows(0u, SLOT_DEFAULT));
    /* The card's reset: port 0 shows its profile. */
    CHECK(ports_cycle());
    CHECK(!card.port_held);
    CHECK_EQ_U(on(0u, "00A4000C022FE2"), 0x9000u);
    CHECK(shows(0u, 0u) && selected_holds(0u, ICCID_1));
    printf("MEP: a port held for its \"UICC Reset\" over its view of the default file system stays held when the other port opens it again\n");
}

/*
 * ---- DeleteProfile of a profile the other port holds for its "UICC Reset" ----
 * Port 1 disabled its profile with refreshFlag and performed the REFRESH "UICC Reset": its card keeps the profile open until
 * its reset (port_held), and the platform drops no open profile (core/src/platform.c urdos_platform_profile_drop):
 * DeleteProfile from port 0 is undefinedError before port 1's next command and after it. After port 1's reset (MANAGE LSI,
 * reset LSE 1) it deletes it.
 */
static void test_delete_held(void)
{
    hold_port1();
    CHECK_EQ_U(es10_on(0u, "BF330C5A0A" ICCID_2), 0x9000u);
    CHECK(reply_is("BF330380017F"));
    CHECK_EQ_U(on(1u, "00A4000C022FE2"), 0x9000u);
    CHECK(card1.port_held && selected_holds(1u, ICCID_2));
    CHECK_EQ_U(es10_on(0u, "BF330C5A0A" ICCID_2), 0x9000u);
    CHECK(reply_is("BF330380017F"));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK_EQ_U(base_apdu("807C010111"), 0x9000u);
    CHECK(!card1.port_held && shows(1u, SLOT_DEFAULT));
    CHECK_EQ_U(es10_on(0u, "BF330C5A0A" ICCID_2), 0x9000u);
    CHECK(reply_is("BF3303800100"));
    CHECK_EQ_U(state_of(SLOT_2), 0u);
    CHECK(shows(0u, 0u));
    printf("MEP: DeleteProfile of a profile the other port holds for its \"UICC Reset\" is undefinedError until that port's reset\n");
}

/*
 * ---- an owed REFRESH on port 1 and a memory reset from port 0 ----
 * EnableProfile with refreshFlag on port 1 before port 1's TERMINAL PROFILE: the change is marked for port 1 and its REFRESH
 * owed (core/src/isdr.c switch_to; core/src/toolkit.c issues it at port 1's first free turn). While the mark stands the
 * memory reset is '69 85' on either port (SGP.22 v3.1 clause 5.7.2, core/src/isdr.c): the marks are the platform's, so a
 * reset never comes between a REFRESH owed for a change and that change. Port 1's TERMINAL PROFILE then gets the owed
 * REFRESH, in "eUICC Profile State Change" mode, which the terminal offers, and its TERMINAL RESPONSE enables the profile.
 */
static void test_owed_refresh_and_reset(void)
{
    char text[64];
    uint16_t m_off = 0u;
    uint16_t m_on = 0u;
    uint8_t port = 0xEEu;
    uint8_t number;

    ports_card(true, false);
    CHECK(!card1.terminal.profile_received);
    CHECK_EQ_U(es10_on(1u, ENABLE(ICCID_2, "FF")), 0x9000u);
    CHECK(reply_is("BF3103800100"));
    CHECK(card1.toolkit.refresh_owed && !card1.isdr.refresh_reset);
    CHECK(urdos_platform_marked(test_card_platform(), &m_off, &m_on) && m_on == SLOT_2);
    CHECK(urdos_platform_marked_port(test_card_platform(), &port) && port == 1u);
    CHECK_EQ_U(es10_on(0u, "BF34048202 0780"), 0x6985u);
    CHECK_EQ_U(es10_on(1u, "BF34048202 0780"), 0x6985u);
    CHECK_EQ_U(state_of(0u), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_DISABLED);
    CHECK(card1.toolkit.refresh_owed && !card1.isdr.refresh_reset);
    CHECK_EQ_U(on(1u, CAT_PROFILE), 0x910Bu);
    CHECK(!card1.toolkit.refresh_owed);
    CHECK_EQ_U(on(1u, "801200000B"), 0x9000u);
    CHECK(reply_len == 13u && reply[0] == 0xD0u && reply[6] == 0x09u);
    number = (reply_len == 13u) ? reply[4] : 0u;
    (void)snprintf(text, sizeof(text), "801400000C" "8103%02X0109" "82028281" "830100", (unsigned)number);
    CHECK_EQ_U(on(1u, text), 0x9000u);
    CHECK(!urdos_platform_marked(test_card_platform(), &m_off, &m_on));
    CHECK_EQ_U(state_of(SLOT_2), URDOS_PROFILE_ENABLED);
    CHECK_EQ_U(port_of(SLOT_2), 1u);
    CHECK(shows(1u, SLOT_2) && shows(0u, 0u));
    printf("MEP: a REFRESH owed on port 1 keeps its mark, which refuses a memory reset on either port; it goes out in \"eUICC Profile State Change\" mode\n");
}

/*
 * ---- the eIM's package and RPM on a card beside others (register page UX-95) ----
 * SGP.32 v1.3 defines no eSIM Port, and an RPM package names none the card uses: on a card beside others, a PSMO or an RPM
 * command whose target is Enabled on another port than the command's, or an enable sent on a port above 0, is
 * undefinedError, and nothing is marked or written (core/src/psmo.c urdos_psmo_other_port). On its own port the change is
 * made as on a card alone.
 */
static uint8_t psmo_scratch[1536];

static urdos_eim_step psmo_on(uint8_t port, uint16_t kind, const char *iccid_hex, urdos_eim_run *run, urdos_eim_result *result)
{
    urdos_card *c = port_card(port);
    uint8_t iccid[URDOS_PROFILE_ICCID_LEN];
    urdos_eim_operation op;
    urdos_eim_step step;

    CHECK_EQ_U(hex_bytes(iccid_hex, iccid, sizeof(iccid)), sizeof(iccid));
    memset(&op, 0, sizeof(op));
    op.kind = kind;
    op.iccid = iccid;
    memset(result, 0, sizeof(*result));
    CHECK(urdos_tx_begin(urdos_card_tx(c)));
    step = urdos_psmo_execute(c, run, &op, result);
    if (step == URDOS_EIM_STEP_FAILED) {
        urdos_tx_abort(urdos_card_tx(c));
    } else {
        CHECK(urdos_tx_commit(urdos_card_tx(c)));
    }
    return step;
}

static void psmo_run(urdos_eim_run *run)
{
    memset(run, 0, sizeof(*run));
    run->scratch = psmo_scratch;
    run->scratch_len = sizeof(psmo_scratch);
}

static unsigned deletes_marked(void)
{
    uint8_t state[URDOS_PSMO_STATE_OCTETS];

    return urdos_psmo_state(test_card_platform(), state) ? state[URDOS_PSMO_S_DELETES] : 0xFFu;
}

static void test_psmo_ports(void)
{
    urdos_eim_run run;
    urdos_eim_result result;
    uint16_t m_off = 0u;
    uint16_t m_on = 0u;
    uint8_t port = 0xEEu;

    /* Port 0 disables, deletes or enables port 1's Enabled Profile: undefinedError, nothing marked. */
    both_enabled(false, false);
    psmo_run(&run);
    CHECK_EQ_U(psmo_on(0u, URDOS_EIM_PSMO_DISABLE, ICCID_2, &run, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_DISABLE_UNDEFINED_ERROR);
    psmo_run(&run);
    CHECK_EQ_U(psmo_on(0u, URDOS_EIM_PSMO_DELETE, ICCID_2, &run, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_DELETE_UNDEFINED_ERROR);
    CHECK_EQ_U(deletes_marked(), 0u);
    psmo_run(&run);
    CHECK_EQ_U(psmo_on(0u, URDOS_EIM_PSMO_ENABLE, ICCID_2, &run, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    CHECK(!urdos_platform_marked(test_card_platform(), &m_off, &m_on));
    CHECK(state_of(SLOT_2) == URDOS_PROFILE_ENABLED && port_of(SLOT_2) == 1u && state_of(0u) == URDOS_PROFILE_ENABLED);
    /* Port 1 disables its own, and deletes it in the same package ("to be disabled and deleted"): its change, for port 1. */
    psmo_run(&run);
    CHECK_EQ_U(psmo_on(1u, URDOS_EIM_PSMO_DISABLE, ICCID_2, &run, &result), URDOS_EIM_STEP_DONE);
    CHECK_EQ_U(result.code, URDOS_EIM_DISABLE_OK);
    CHECK(urdos_platform_marked(test_card_platform(), &m_off, &m_on) && m_off == SLOT_2 && m_on == URDOS_SLOT_NONE);
    CHECK(urdos_platform_marked_port(test_card_platform(), &port) && port == 1u);
    CHECK_EQ_U(psmo_on(1u, URDOS_EIM_PSMO_DELETE, ICCID_2, &run, &result), URDOS_EIM_STEP_DONE);
    CHECK_EQ_U(result.code, URDOS_EIM_DELETE_OK);
    CHECK_EQ_U(deletes_marked(), 1u);
    /* A port 1's change marked "to be disabled" is still port 1's: port 0's package does not delete it. */
    psmo_run(&run);
    CHECK_EQ_U(psmo_on(0u, URDOS_EIM_PSMO_DELETE, ICCID_2, &run, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_DELETE_UNDEFINED_ERROR);

    /* An enable sent on port 1 would take off port 0's profile and be port 0's change: undefinedError; sent on port 0 it is made. */
    ports_card(false, false);
    psmo_run(&run);
    CHECK_EQ_U(psmo_on(1u, URDOS_EIM_PSMO_ENABLE, ICCID_2, &run, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    CHECK(!urdos_platform_marked(test_card_platform(), &m_off, &m_on));
    psmo_run(&run);
    CHECK_EQ_U(psmo_on(0u, URDOS_EIM_PSMO_ENABLE, ICCID_2, &run, &result), URDOS_EIM_STEP_DONE);
    CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_OK);
    CHECK(urdos_platform_marked(test_card_platform(), &m_off, &m_on) && m_off == 0u && m_on == SLOT_2);
    CHECK(urdos_platform_marked_port(test_card_platform(), &port) && port == 0u);
    /* An enable on port 0 with nothing enabled there, and port 1's profile left alone. */
    ports_card(false, false);
    CHECK_EQ_U(es10_on(0u, DISABLE(ICCID_1, "00")), 0x9000u);
    CHECK(reply_is("BF3203800100"));
    CHECK_EQ_U(es10_on(1u, ENABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3103800100"));
    psmo_run(&run);
    CHECK_EQ_U(psmo_on(1u, URDOS_EIM_PSMO_ENABLE, ICCID_1, &run, &result), URDOS_EIM_STEP_STOP);
    CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_UNDEFINED_ERROR);
    psmo_run(&run);
    CHECK_EQ_U(psmo_on(0u, URDOS_EIM_PSMO_ENABLE, ICCID_1, &run, &result), URDOS_EIM_STEP_DONE);
    CHECK_EQ_U(result.code, URDOS_EIM_ENABLE_OK);
    CHECK(urdos_platform_marked(test_card_platform(), &m_off, &m_on) && m_off == URDOS_SLOT_NONE && m_on == 0u);
    CHECK(urdos_platform_marked_port(test_card_platform(), &port) && port == 0u);
    CHECK(state_of(SLOT_2) == URDOS_PROFILE_ENABLED && port_of(SLOT_2) == 1u);
    /* A Disabled Profile is no port's, though its record keeps the port it was enabled on: port 0's package deletes it. */
    ports_card(false, false);
    CHECK_EQ_U(es10_on(1u, ENABLE(ICCID_2, "00")), 0x9000u);
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_2, "00")), 0x9000u);
    CHECK(reply_is("BF3203800100"));
    CHECK(state_of(SLOT_2) == URDOS_PROFILE_DISABLED && port_of(SLOT_2) == 1u);
    psmo_run(&run);
    CHECK_EQ_U(psmo_on(0u, URDOS_EIM_PSMO_DELETE, ICCID_2, &run, &result), URDOS_EIM_STEP_DONE);
    CHECK_EQ_U(result.code, URDOS_EIM_DELETE_OK);
    CHECK_EQ_U(deletes_marked(), 1u);
    /* "To be deleted" carried out after the package (clause 3.3.1 step 8b): the profile is gone. */
    CHECK(urdos_psmo_carry_out(&card));
    CHECK_EQ_U(state_of(SLOT_2), 0u);
    CHECK_EQ_U(deletes_marked(), 0u);
    CHECK(shows(0u, 0u) && shows(1u, SLOT_DEFAULT));
    printf("MEP: the eIM's package changes no other port's profile (undefinedError), and an enable only from port 0\n");
}

/* RPM (SGP.22 v3.1 clause 3.7): a session forged on a port's card, as AuthenticateServer leaves it (tests/test_rpm.c). */
#define RPM_CONFIG_ALL "3027A00F300D800388370A810203F85C029192810F64702E6578616D706C652E74657374830388370B"
#define RPM_S3(commands_len, commands) "30" commands_len "8008A1A2A3A4A5A6A7A8" commands
#define RPM_DISABLE_2 RPM_S3("1C", "A110300EA20C5A0A" ICCID_2)
#define RPM_DELETE_2 RPM_S3("1C", "A110300EA30C5A0A" ICCID_2)
#define RPM_ENABLE_2 RPM_S3("1C", "A110300EA10C5A0A" ICCID_2)
#define RPM_DISABLE_1_ENABLE_2 RPM_S3("2C", "A120300EA20C5A0A" ICCID_1 "300EA10C5A0A" ICCID_2)

static const uint8_t RPM_DP_OID[3] = { 0x88u, 0x37u, 0x0Au };
static const uint8_t RPM_DP_KEY[32] = { 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u, 0x99u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xF1u, 0x02u,
                                        0x13u, 0x24u, 0x35u, 0x46u, 0x57u, 0x68u, 0x79u, 0x8Au, 0x9Bu, 0xACu, 0xBDu, 0xCEu, 0xDFu, 0xE0u, 0xF1u, 0x03u };

static bool rpm_blind(void *context, uint8_t *into, size_t len)
{
    size_t i;

    (void)context;
    for (i = 0u; i < len; i++) {
        into[i] = (uint8_t)(0x5Bu + 7u * i);
    }
    return true;
}

static void rpm_session(uint8_t port)
{
    urdos_rsp_session *s = &port_card(port)->isdr.session;
    uint8_t shared[URDOS_RSP_PRIVATE_LEN];
    uint8_t txid[8];

    memset(s, 0, sizeof(*s));
    CHECK_EQ_U(hex_bytes("A1A2A3A4A5A6A7A8", txid, sizeof(txid)), 8u);
    s->state = URDOS_RSP_AUTHENTICATED;
    s->curve = (uint8_t)URDOS_RSP_CURVE_P256;
    memcpy(s->transaction_id, txid, sizeof(txid));
    s->transaction_id_len = 8u;
    memcpy(s->address, "dp.example.test", 15u);
    s->address_len = 15u;
    memset(s->signature1, 0x5A, sizeof(s->signature1));
    s->slot = 0xFFFFu;
    s->dp_auth.key.curve = (uint8_t)URDOS_RSP_CURVE_P256;
    CHECK(urdos_rsp_ecka(URDOS_RSP_CURVE_P256, RPM_DP_KEY, NULL, 0u, rpm_blind, NULL, s->dp_auth.key.point, shared));
    memcpy(s->dp_auth.oid, RPM_DP_OID, sizeof(RPM_DP_OID));
    s->dp_auth.oid_len = (uint8_t)sizeof(RPM_DP_OID);
    s->dp_auth.ci = 0u;
}

static void rpm_configured(void)
{
    uint8_t der[URDOS_RPM_CONFIGURATION_MAX];
    size_t n = hex_bytes(RPM_CONFIG_ALL, der, sizeof(der));

    test_work_begins();
    CHECK_EQ_U(urdos_rpm_configuration_store(test_card_platform(), 0u, der, n), URDOS_PLATFORM_OK);
    CHECK_EQ_U(urdos_rpm_configuration_store(test_card_platform(), SLOT_2, der, n), URDOS_PLATFORM_OK);
    test_work_ends();
}

/* LoadRpmPackage on a port's ISD-R, smdpSigned3 signed with euiccSignature1's object; the response in `reply`. */
static unsigned rpm_on(uint8_t port, const char *signed3_hex)
{
    static char request[2 * 255 + 1];
    uint8_t s3[128];
    uint8_t object[3u + URDOS_RSP_SIGNATURE_LEN];
    uint8_t signature[URDOS_RSP_SIGNATURE_LEN];
    size_t n = hex_bytes(signed3_hex, s3, sizeof(s3));
    size_t body = n + 3u + URDOS_RSP_SIGNATURE_LEN;
    int w;
    size_t i;

    rpm_session(port);
    object[0] = 0x5Fu;
    object[1] = 0x37u;
    object[2] = 0x40u;
    memcpy(&object[3], port_card(port)->isdr.session.signature1, URDOS_RSP_SIGNATURE_LEN);
    CHECK(urdos_rsp_sign(URDOS_RSP_CURVE_P256, RPM_DP_KEY, s3, n, object, sizeof(object), rpm_blind, NULL, signature) == URDOS_RSP_OK);
    w = snprintf(request, sizeof(request), (body < 0x80u) ? "BF44%02X" : "BF4481%02X", (unsigned)body);
    for (i = 0u; i < n && w > 0; i++) {
        w += snprintf(request + w, sizeof(request) - (size_t)w, "%02X", s3[i]);
    }
    w += snprintf(request + w, sizeof(request) - (size_t)w, "5F3740");
    for (i = 0u; i < sizeof(signature) && w > 0; i++) {
        w += snprintf(request + w, sizeof(request) - (size_t)w, "%02X", signature[i]);
    }
    return es10_on(port, request);
}

/* The last answer holds `hex` somewhere in its data. */
static bool reply_holds(const char *hex)
{
    uint8_t want[64];
    size_t n = hex_bytes(hex, want, sizeof(want));
    size_t i;

    for (i = 0u; n > 0u && reply_len >= 2u && i + n <= reply_len - 2u; i++) {
        if (memcmp(&reply[i], want, n) == 0) {
            return true;
        }
    }
    return false;
}

static void test_rpm_ports(void)
{
    uint16_t m_off = 0u;
    uint16_t m_on = 0u;
    uint8_t port = 0xEEu;

    /* Port 0 disables or deletes port 1's Enabled Profile: undefinedError, nothing marked. */
    both_enabled(false, false);
    rpm_configured();
    CHECK_EQ_U(rpm_on(0u, RPM_DISABLE_2), 0x9000u);
    CHECK(reply_holds("30125A0A" ICCID_2 "BF320380017F"));
    CHECK_EQ_U(rpm_on(0u, RPM_DELETE_2), 0x9000u);
    CHECK(reply_holds("30125A0A" ICCID_2 "BF330380017F"));
    CHECK(!urdos_platform_marked(test_card_platform(), &m_off, &m_on));
    CHECK(state_of(SLOT_2) == URDOS_PROFILE_ENABLED && port_of(SLOT_2) == 1u);
    /* Port 1 disables its own: marked for port 1. */
    CHECK_EQ_U(rpm_on(1u, RPM_DISABLE_2) & 0xFF00u, 0x9000u);
    CHECK(reply_holds("30125A0A" ICCID_2 "BF3203800100"));
    CHECK(urdos_platform_marked(test_card_platform(), &m_off, &m_on) && m_off == SLOT_2 && m_on == URDOS_SLOT_NONE);
    CHECK(urdos_platform_marked_port(test_card_platform(), &port) && port == 1u);

    /* An Enable sent on port 1, with nothing enabled on port 0, would be port 0's change: undefinedError. */
    ports_card(false, false);
    rpm_configured();
    CHECK_EQ_U(es10_on(0u, DISABLE(ICCID_1, "00")), 0x9000u);
    CHECK(reply_is("BF3203800100"));
    CHECK_EQ_U(rpm_on(1u, RPM_ENABLE_2), 0x9000u);
    CHECK(reply_holds("30125A0A" ICCID_2 "BF310380017F"));
    CHECK(!urdos_platform_marked(test_card_platform(), &m_off, &m_on));
    /* On port 0 the same package is made, for port 0. */
    CHECK_EQ_U(rpm_on(0u, RPM_ENABLE_2) & 0xFF00u, 0x9000u);
    CHECK(reply_holds("30125A0A" ICCID_2 "BF3103800100"));
    CHECK(urdos_platform_marked(test_card_platform(), &m_off, &m_on) && m_off == URDOS_SLOT_NONE && m_on == SLOT_2);
    CHECK(urdos_platform_marked_port(test_card_platform(), &port) && port == 0u);
    /* Disable and Enable together on port 0, port 0's profile to port 0's next. */
    ports_card(false, false);
    rpm_configured();
    CHECK_EQ_U(rpm_on(0u, RPM_DISABLE_1_ENABLE_2) & 0xFF00u, 0x9000u);
    CHECK(reply_holds("30125A0A" ICCID_1 "BF3203800100") && reply_holds("30125A0A" ICCID_2 "BF3103800100"));
    CHECK(urdos_platform_marked(test_card_platform(), &m_off, &m_on) && m_off == 0u && m_on == SLOT_2);
    CHECK(urdos_platform_marked_port(test_card_platform(), &port) && port == 0u);
    printf("MEP: RPM changes no other port's profile (undefinedError), and an Enable only from port 0\n");
}

/*
 * ---- the IPA's functions of SGP.32 v1.3 that switch, on a card beside others (register page UX-95) ----
 * ImmediateEnable, ProfileRollback, ExecuteFallbackMechanism, ReturnFromFallback and the Emergency Profile's enabling and
 * disabling read port 0's Enabled Profile and make their change for port 0: sent on port 1 each is undefinedError before
 * anything else is asked or written (core/src/psmo.c, core/src/emergency.c). Sent on port 0 they answer as on a card alone,
 * here with nothing to switch to.
 */
static void test_ipa_functions_ports(void)
{
    static const struct {
        const char *request;
        const char *port0;
        const char *port1;
    } FUNCTIONS[] = {
        { "BF5A03800100", "BF5A03800104", "BF5A0380017F" }, /* ImmediateEnable: noSessionContext */
        { "BF5803800100", "BF5803020101", "BF580302017F" }, /* ProfileRollback: rollbackNotAllowed */
        { "BF5D03800100", "BF5D03800106", "BF5D0380017F" }, /* ExecuteFallbackMechanism: fallbackNotAvailable */
        { "BF5E03800100", "BF5E03800106", "BF5E0380017F" }, /* ReturnFromFallback: fallbackNotAvailable */
        { "BF5B03800100", "BF5B03800108", "BF5B0380017F" }, /* EnableEmergencyProfile: ecallNotAvailable */
        { "BF5C03800100", "BF5C03800108", "BF5C0380017F" }, /* DisableEmergencyProfile: ecallNotAvailable */
    };
    uint16_t m_off = 0u;
    uint16_t m_on = 0u;
    size_t i;

    ports_card(false, false);
    /* The IPA's functions are the IPAd's (an LPAd is answered '69 85'). */
    CHECK_EQ_U(on(0u, "80AA000005A903840101"), 0x9000u);
    CHECK_EQ_U(on(1u, "80AA000005A903840101"), 0x9000u);
    for (i = 0u; i < sizeof(FUNCTIONS) / sizeof(FUNCTIONS[0]); i++) {
        CHECK_EQ_U(es10_on(1u, FUNCTIONS[i].request), 0x9000u);
        if (!reply_is(FUNCTIONS[i].port1)) {
            CHECK(false);
            printf("  %s on port 1: not %s\n", FUNCTIONS[i].request, FUNCTIONS[i].port1);
        }
        CHECK_EQ_U(es10_on(0u, FUNCTIONS[i].request), 0x9000u);
        if (!reply_is(FUNCTIONS[i].port0)) {
            CHECK(false);
            printf("  %s on port 0: not %s\n", FUNCTIONS[i].request, FUNCTIONS[i].port0);
        }
    }
    CHECK(!urdos_platform_marked(test_card_platform(), &m_off, &m_on));
    CHECK(state_of(0u) == URDOS_PROFILE_ENABLED && port_of(0u) == 0u && state_of(SLOT_2) == URDOS_PROFILE_DISABLED);
    printf("MEP: the IPA's switching functions sent on port 1 are undefinedError: their change would be port 0's\n");
}

/*
 * ---- the IPAe's REFRESH after its session is for its own port's change (core/src/esipa.c urdos_esipa_refresh_follows) ----
 * A change marked for port 1 is port 1's REFRESH: the IPAe on port 0 owes none for it.
 */
static void test_refresh_follows_own_port(void)
{
    uint8_t port = 0xEEu;

    both_enabled(true, true);
    CHECK_EQ_U(es10_on(1u, DISABLE(ICCID_2, "FF")), 0x910Bu);
    CHECK(reply_is("BF3203800100"));
    CHECK(urdos_platform_marked_port(test_card_platform(), &port) && port == 1u);
    CHECK(!card.toolkit.refresh_owed);
    urdos_esipa_refresh_follows(&card);
    CHECK(!card.toolkit.refresh_owed);
    printf("MEP: the IPAe owes no REFRESH for a change marked for the other port\n");
}

/*
 * ---- an undone memory reset, then port 1's own eIM package through its IPAe (mutation row 11) ----
 * Port 1's next command is a SELECT, which leaves the ISD-R alone. Then port 1's IPAe runs its eIM's package, which
 * disables port 1's own profile: the IPAe calls the package's function in process (core/src/esipa.c
 * urdos_esipa_in_process), without the ISD-R's dispatch, and here the package's PSMO and the package's end
 * (core/src/eim_package.c) are called the same way on port 1's card. Its REFRESH is for that disable, in "eUICC Profile State Change" mode, which port 1's terminal offers: the "UICC
 * Reset" the undone memory reset had asked is gone with it.
 */
static void test_undone_reset_then_ipae_disable(void)
{
    urdos_eim_run run;
    urdos_eim_result result;
    uint8_t port = 0xEEu;
    unsigned long total;
    unsigned long cut = undone_reset(&total);

    if (cut == 0u) {
        return;
    }
    CHECK_EQ_U(on(1u, "00A4000C023F00"), 0x9000u);
    CHECK(shows(1u, SLOT_2));
    psmo_run(&run);
    CHECK_EQ_U(psmo_on(1u, URDOS_EIM_PSMO_DISABLE, ICCID_2, &run, &result), URDOS_EIM_STEP_DONE);
    CHECK_EQ_U(result.code, URDOS_EIM_DISABLE_OK);
    CHECK(urdos_platform_marked_port(test_card_platform(), &port) && port == 1u);
    /* The package's end, as core/src/eim_package.c makes it after its PSMOs changed a state and the terminal offers REFRESH. */
    card1.toolkit.refresh_owed = !urdos_isdr_issue_refresh(&card1);
    CHECK(!card1.toolkit.refresh_owed);
    /* The REFRESH waits for port 1's next answer, as after a function the IPAe ran in a TERMINAL RESPONSE or an ENVELOPE. */
    CHECK_EQ_U(on(1u, "00A4000C023F00"), 0x910Bu);
    CHECK_EQ_U(on(1u, "801200000B"), 0x9000u);
    CHECK(reply_len == 13u && reply[0] == 0xD0u && reply[5] == 0x01u && reply[6] == 0x09u);
    printf("MEP: after an undone eUICCMemoryReset, port 1's own package's disable sends REFRESH in \"eUICC Profile State Change\" mode (flash refusing from operation %lu of %lu)\n",
           cut, total);
}

void test_mep_ports(void)
{
    test_two_enabled();
    test_more_lses();
    test_each_its_own();
    test_disable_one();
    test_held_for_reset();
    test_held_and_reset();
    test_held_and_reset_refused();
    test_delete_after_other_port();
    test_held_over_view();
    test_delete_held();
    test_owed_refresh_and_reset();
    test_psmo_ports();
    test_rpm_ports();
    test_ipa_functions_ports();
    test_refresh_follows_own_port();
    test_undone_reset_then_ipae_disable();
    test_marked_for_the_other_port();
    test_marked_enable_on_port1();
    test_target_and_port_tag();
    test_memory_reset();
    test_memory_reset_refused();
    test_undone_reset_then_profiles_info();
    test_change_after_a_refused_reset();
    test_enterprise();
    test_power_cut();
    /* The suites after this one take the card of one port again. */
    urdos_lsi_power_off(&ports);
    fresh();
}

#else

void test_mep_ports(void)
{
    printf("MEP with two eSIM Ports: skipped, a build without the option mep (URDOS_MEP_ENABLED_MAX 1)\n");
}

#endif
