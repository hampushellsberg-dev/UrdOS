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
 * UrdOS tests: the SCWS local server, the USAT Interpreter and the eCAT client are build options; the port gives
 * each its RAM (urdos_scws_local_attach, urdos_ui_attach, urdos_ecat_attach) after urdos_card_init, and an
 * application whose RAM was not given refuses to start, with the reason. Each refusal below is reached with every
 * other condition of the start met (the application listed, the terminal's profile, the store); then the RAM
 * given back, the application starts again. A card reset wipes the interpreter's RAM and keeps it the card's.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/cat.h"
#include "urdos/ecat.h"
#include "urdos/scws.h"
#include "urdos/toolkit.h"
#include "urdos/usat_admin.h"
#include "urdos/usat_machine.h"

void test_app_ram(void);

static bool all_zero(const void *place, size_t n)
{
    const uint8_t *p = place;
    size_t i;

    for (i = 0u; i < n; i++) {
        if (p[i] != 0u) {
            return false;
        }
    }
    return true;
}

/* The SCWS local server: listed, a TERMINAL PROFILE that offers everything, a profile with an SCWS; no RAM, no start. */
static void scws_refused(void)
{
    static const urdos_toolkit_application *const apps[] = { &urdos_scws_application, NULL };
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    urdos_scws_local *given;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    given = card.scws_local;
    /* A build without the option gives none (tests/support.c as the ports). */
    CHECK((given != NULL) == (URDOS_HAS_SCWS_LOCAL != 0));
    urdos_toolkit_applications = apps;
    if (given != NULL) {
        /*
         * Given: after the OS's SET UP EVENT LIST (its session events, which are the server's too;
         * test_os_events_handled), the server's OPEN CHANNEL in UICC server mode waits.
         */
        CHECK(urdos_scws_local_refused(&card) == NULL);
        CHECK_EQ_U(run_profile(TEST_MAXIMAL_PROFILE) & 0xFF00u, 0x9100u);
        CHECK(card.proactive.state != URDOS_PROACTIVE_IDLE && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
        /* Taken back: the reason, and a new CAT session of the terminal finds nothing to ask for and nothing to open. */
        fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
        urdos_scws_local_attach(&card, NULL);
    }
    CHECK(card.scws_local == NULL);
    CHECK(urdos_scws_local_refused(&card) != NULL && strcmp(urdos_scws_local_refused(&card), URDOS_SCWS_LOCAL_NO_MEMORY) == 0);
    CHECK_EQ_U(run_profile(TEST_MAXIMAL_PROFILE), 0x9000u);
    CHECK(card.proactive.state == URDOS_PROACTIVE_IDLE);
    /* Its turns come at every command and issue nothing (local_run). */
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000u);
    CHECK(card.proactive.state == URDOS_PROACTIVE_IDLE);
    /*
     * Not active (local_active): the events of its list (Data available, Channel status; TS 102 223 v18.3 clause 7.5.10,
     * 7.5.11) reach the OS alone, never the server's RAM that is not there; and a card reset finds nothing to clear.
     */
    CHECK_EQ_U(run_hex("80 C2 00 00 10 D6 0E 990109 82028281 38028100 370120"), 0x9000u);
    CHECK_EQ_U(run_hex("80 C2 00 00 0D D6 0B 99010A 82028281 38028100"), 0x9000u);
    CHECK(card.proactive.state == URDOS_PROACTIVE_IDLE && card.scws_local == NULL);
    urdos_card_reset(&card);
    CHECK(card.scws_local == NULL);
    if (given != NULL) {
        /* Given again (wiped), it starts. */
        given->requests = 7u;
        urdos_scws_local_attach(&card, given);
        CHECK(card.scws_local == given && given->requests == 0u && urdos_scws_local_refused(&card) == NULL);
        CHECK_EQ_U(run_profile(TEST_MAXIMAL_PROFILE) & 0xFF00u, 0x9100u);
        CHECK(card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    }
    urdos_toolkit_applications = saved;
    printf("app ram: the SCWS local server without its RAM: \"%s\"\n", URDOS_SCWS_LOCAL_NO_MEMORY);
}

/* The USAT Interpreter: listed, on a platform; no RAM: no initialisation at the TERMINAL PROFILE, no item of its store. */
static void ui_refused(void)
{
    static const urdos_toolkit_application *const apps[] = { &urdos_ui_application, NULL };
    static const uint8_t key[16] = { 0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u,
                                     0x18u, 0x19u, 0x1Au, 0x1Bu, 0x1Cu, 0x1Du, 0x1Eu, 0x1Fu };
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    urdos_ui_octets *given;
    uint8_t got[32];
    uint8_t got_len = 0u;

    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    given = card.ota_octets.ui;
    CHECK((given != NULL) == (URDOS_HAS_USAT_INTERPRETER != 0) && card.platform != NULL);
    if (given != NULL) {
        CHECK(urdos_ui_refused(&card) == NULL);
        /* A card reset wipes the interpreter's RAM (its keys' item among it) and leaves it the card's. */
        given->ui_keys[0] = 0xA5u;
        given->ui_plugin_entry[0] = 0x31u;
        urdos_card_reset(&card);
        CHECK(card.ota_octets.ui == given && all_zero(given, sizeof(*given)));
        test_work_begins();
        CHECK_EQ_U(urdos_ui_key_put(&card, 0x10u, false, 1u, key, sizeof(key)), URDOS_UI_STORE_OK);
        test_work_ends();
        /* Taken back: the reason; its store's items are not read or written, and the TERMINAL PROFILE does not start it. */
        urdos_ui_attach(&card, NULL);
    }
    CHECK(card.ota_octets.ui == NULL);
    CHECK(urdos_ui_refused(&card) != NULL && strcmp(urdos_ui_refused(&card), URDOS_UI_NO_MEMORY) == 0);
    /* A card reset without it wipes the rest of the OTA octets and leaves it absent. */
    urdos_card_reset(&card);
    CHECK(card.ota_octets.ui == NULL);
    test_work_begins();
    CHECK_EQ_U(urdos_ui_key_put(&card, 0x10u, false, 2u, key, sizeof(key)), URDOS_UI_STORE_FAILED);
    CHECK(!urdos_ui_key_get(&card, 0x10u, false, 1u, got, &got_len) && got_len == 0u);
    test_work_ends();
    urdos_toolkit_applications = apps;
    (void)run_profile(TEST_MAXIMAL_PROFILE);
    CHECK(!card.ota.ui.initialised);
    if (given != NULL) {
        /* Given again (wiped), it starts, and the key put before is there. */
        given->ui_plugin_entry[0] = 0x31u;
        urdos_ui_attach(&card, given);
        CHECK(card.ota_octets.ui == given && all_zero(given, sizeof(*given)));
        (void)run_profile(TEST_MAXIMAL_PROFILE);
        CHECK(card.ota.ui.initialised);
        test_work_begins();
        CHECK(urdos_ui_key_get(&card, 0x10u, false, 1u, got, &got_len) && got_len == 16u && memcmp(got, key, 16u) == 0);
        test_work_ends();
    }
    urdos_toolkit_applications = saved;
    printf("app ram: the USAT Interpreter without its RAM: \"%s\"\n", URDOS_UI_NO_MEMORY);
}

/* TERMINAL PROFILE: byte 5 b1 SET UP EVENT LIST; byte 31 b8 class "u" (as tests/test_ecat.c). */
static unsigned profile_u(void)
{
    uint8_t tp[5u + 32u];

    memset(tp, 0, sizeof(tp));
    tp[0] = 0x80u;
    tp[1] = 0x10u;
    tp[4] = 32u;
    tp[5u + 4u] = 0x01u;
    tp[5u + 30u] = 0x80u;
    return run(tp, sizeof(tp));
}

/* An ENVELOPE (ENVELOPE CONTAINER) from eCAT client '31' (TS 102 223 v18.3 clause 7.9.2). */
static unsigned envelope_container(void)
{
    static const uint8_t apdu[] = { 0x80u, 0xC2u, 0x00u, 0x00u, 0x08u, 0xDEu, 0x06u, 0x82u, 0x02u, 0x31u, 0x81u, 0x90u, 0x00u };

    return run(apdu, sizeof(apdu));
}

/* The eCAT client: listed, a terminal of class "u"; no RAM: not active, no ENVELOPE taken, no client. */
static void ecat_refused(void)
{
    static const urdos_toolkit_application *const apps[] = { &urdos_ecat_application, NULL };
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    urdos_ecat *given;
    const uint8_t *objects = NULL;
    uint8_t len = 0u;

    fresh_with(TEST_IMAGE_SC484);
    given = card.ecat;
    CHECK((given != NULL) == (URDOS_HAS_ECAT != 0));
    urdos_toolkit_applications = apps;
    if (given != NULL) {
        /* Given: the SET UP EVENT LIST of the Profile Container events, and the Envelope Container is eCAT's. */
        CHECK(urdos_ecat_refused(&card) == NULL);
        CHECK_EQ_U(profile_u() & 0xFF00u, 0x9100u);
        CHECK(envelope_container() != 0x6A81u);
        /* Taken back: the reason; the card reset after it (urdos_ecat_clear) finds nothing to clear. */
        urdos_ecat_attach(&card, NULL);
    }
    CHECK(card.ecat == NULL);
    CHECK(urdos_ecat_refused(&card) != NULL && strcmp(urdos_ecat_refused(&card), URDOS_ECAT_NO_MEMORY) == 0);
    urdos_card_reset(&card);
    CHECK_EQ_U(profile_u(), 0x9000u);
    CHECK(card.proactive.state == URDOS_PROACTIVE_IDLE);
    /* An Envelope Container is "not supported", as in a build without the client (tests/test_ecat.c). */
    CHECK_EQ_U(envelope_container(), 0x6A81u);
    /* The client's calls find no client. */
    CHECK(!urdos_ecat_command(&card, 0x31u, 0x21u, 0x00u, 0x02u, NULL, 0u));
    CHECK(!urdos_ecat_answer(&card, 0x31u, &objects, &len) && objects == NULL);
    CHECK(!urdos_ecat_end(&card, 0x31u));
    if (given != NULL) {
        /* Given again (cleared), it starts. */
        given->asked = 0u;
        urdos_ecat_attach(&card, given);
        CHECK(card.ecat == given && given->asked == URDOS_ECAT_CLIENTS);
        CHECK_EQ_U(profile_u() & 0xFF00u, 0x9100u);
    }
    urdos_toolkit_applications = saved;
    printf("app ram: the eCAT client without its RAM: \"%s\"\n", URDOS_ECAT_NO_MEMORY);
}

void test_app_ram(void)
{
    /* In a build without an option the card has no RAM for it from the start, and the same refusals hold. */
    scws_refused();
    ui_refused();
    ecat_refused();
    fresh();
}
