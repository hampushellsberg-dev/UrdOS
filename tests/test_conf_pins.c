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
 * UrdOS tests: the procedures of TS 102 230-2 v17.5 clauses 6.9.1.9 to 6.9.1.13 (VERIFY, CHANGE,
 * DISABLE, ENABLE and UNBLOCK PIN), 6.10.1.1 (GET RESPONSE) and 6.11 (application independent
 * files), step by step on the reference image.
 */
#include <string.h>

#include "check.h"
#include "urdos/access.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"

/*
 * Clause 4.5.3: "PIN is used as the synonym for all level 1 key references available on the card".
 * On the image that is key reference '01' (TS 102 221 v18.4 Table 9.3), PIN 1 under the MF, with
 * three attempts and an UNBLOCK PIN of ten; EF IMSI, the example of clause 6.9.1.9.1 for a USIM, is
 * READ with it (rule 2 of the USIM's EF.ARR). PIN 2 ('81') is enabled on the image, but it is a
 * level 2 key reference and its state may not be changed, which DISABLE and ENABLE PIN need.
 * The value '00000000' of clauses 6.9.1.10 and 6.9.1.13 is the image's own PIN 1; the new values
 * '33333333', '55555555' and '77777777' are written in the same form, four digits padded with 'FF'.
 */
#define PIN "30303030FFFFFFFF"
#define PIN_3 "33333333FFFFFFFF"
#define PIN_5 "35353535FFFFFFFF"
#define PIN_7 "37373737FFFFFFFF"
#define WRONG "31323334FFFFFFFF"
#define UNBLOCK "3131313131313131"
#define WRONG_UNBLOCK "3939393939393939"

/* An empty data field is a case 1 command, P3 = '00' over T=0 (TS 102 221 v18.4 clause 7.3.1.1.1). */
#define VERIFY(value) "00 20 00 01 08 " value
#define VERIFY_EMPTY "00 20 00 01 00"
#define CHANGE(old, new) "00 24 00 01 10 " old new
#define DISABLE(value) "00 26 00 01 08 " value
#define ENABLE(value) "00 28 00 01 08 " value
#define UNBLOCK_PIN(unblock, new) "00 2C 00 01 10 " unblock new
#define UNBLOCK_EMPTY "00 2C 00 01 00"
#define READ_2 "00 B0 00 00 02"

/* A command that answers '61 XX' and the GET RESPONSE it asks for (clause 4.5.4); the status of the last. */
static unsigned with_response(const char *hex)
{
    unsigned sw = run_hex(hex);

    if ((sw & 0xFF00u) == 0x6100u) {
        uint8_t get[5] = { 0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu) };

        sw = run(get, sizeof(get));
    }
    return sw;
}

/* A case 2 command sent again with the length its '6C XX' gives (clause 4.5.4). */
static unsigned with_length(const char *hex)
{
    uint8_t apdu[5];
    unsigned sw = run_hex(hex);

    if ((sw & 0xFF00u) == 0x6C00u && hex_bytes(hex, apdu, sizeof(apdu)) == sizeof(apdu)) {
        apdu[4] = (uint8_t)(sw & 0xFFu);
        sw = run(apdu, sizeof(apdu));
    }
    return sw;
}

/* Clause 4.5.4: an application is selected by its AID and activated, and SELECT asks for the FCP. */
static void select_application(void)
{
    CHECK_EQ_U(with_response("00 A4 04 04 0C " USIM), 0x9000);
}

static void select_imsi(void)
{
    CHECK_EQ_U(with_response("00 A4 00 04 02 6F07"), 0x9000);
}

/* MANAGE CHANNEL (OPEN) on the basic channel: the number the card assigned, 0 when it gave none. */
static uint8_t open_channel(void)
{
    unsigned sw = run_hex("00 70 00 00 01");

    CHECK_EQ_U(sw, 0x9000);
    if (sw != 0x9000u || out_len != 3u) {
        return 0u;
    }
    return out[0];
}

/* The value of a data object at the top level of the FCP in `out`; its length, -1 when it is not there. */
static int fcp_value(uint8_t tag, const uint8_t **value)
{
    size_t end;
    size_t i;

    if (out_len < 4u || out[0] != 0x62u || (size_t)out[1] + 2u > out_len - 2u) {
        return -1;
    }
    end = 2u + (size_t)out[1];
    for (i = 2u; i + 2u <= end && i + 2u + out[i + 1u] <= end; i += 2u + out[i + 1u]) {
        if (out[i] == tag) {
            *value = &out[i + 2u];
            return out[i + 1u];
        }
    }
    return -1;
}

/*
 * The state of a key reference in the PIN status template of the FCP in `out`: 1 enabled, 0
 * disabled, -1 when the template does not list it. TS 102 221 v18.4 clause 9.5.2: the PS_DO is a
 * bitmap in which b8 of its first byte belongs to the first key reference DO '83' after it, the
 * next bits to the next ones; a usage qualifier '95' may stand in front of a key reference.
 */
static int key_ref_state(uint8_t key_ref)
{
    const uint8_t *template_do = NULL;
    int len = fcp_value(0xC6u, &template_do);
    size_t index = 0u;
    size_t ps_len;
    size_t i;

    if (len < 2 || template_do[0] != 0x90u || 2u + (size_t)template_do[1] > (size_t)len) {
        return -1;
    }
    ps_len = template_do[1];
    for (i = 2u + ps_len; i + 2u <= (size_t)len && i + 2u + template_do[i + 1u] <= (size_t)len; i += 2u + template_do[i + 1u]) {
        if (template_do[i] != 0x83u) {
            continue;
        }
        if (template_do[i + 1u] == 1u && template_do[i + 2u] == key_ref) {
            if (index / 8u >= ps_len) {
                return -1;
            }
            return (template_do[2u + index / 8u] & (0x80u >> (index % 8u))) != 0u ? 1 : 0;
        }
        index++;
    }
    return -1;
}

/*
 * STATUS with the FCP of the current directory, and the state of PIN in its PIN status template.
 * The procedures write "TLV DO with tag '90' ... shall indicate that PIN is enabled"; that is the
 * bit of key reference '01', not the value of the whole byte (see clause 6.9.1.11.3 below).
 */
static int pin_state_by_status(void)
{
    CHECK_EQ_U(with_length("80 F2 00 00 00"), 0x9000);
    return key_ref_state(0x01u);
}

/*
 * The state every procedure of clauses 6.9.1.9 to 6.9.1.13 starts from: PIN enabled, both counters
 * full, the card just reset. The image has PIN 1 disabled, as the GSMA test profile has; it is
 * enabled here before the procedure, and that is no step of it.
 */
static void start(void)
{
    fresh();
    CHECK_EQ_U(run_hex(ENABLE(PIN)), 0x9000);
    urdos_card_reset(&card);
}

/* ---- TS 102 230-2 v17.5 clause 6.9.1.9.3: VERIFY PIN, test procedure 1 ---- */
static void verify_pin_procedure_1(void)
{
    start();
    /* Steps 2 to 5: EF_TRANSPARENT is EF IMSI. */
    select_application();
    select_imsi();
    CHECK_EQ_U(run_hex(READ_2), 0x6982);
    /* Steps 6 to 9. */
    CHECK_EQ_U(run_hex(VERIFY(PIN)), 0x9000);
    CHECK_EQ_U(run_hex(READ_2), 0x9000);
    /* Steps 10 and 11. */
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C2);
    /* Steps 12 to 14: the right PIN gives the counter back. */
    CHECK_EQ_U(run_hex(VERIFY(PIN)), 0x9000);
    CHECK_EQ_U(run_hex(VERIFY_EMPTY), 0x63C3);
    /* Steps 15 to 18. */
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C2);
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C1);
    /* Steps 19 to 21: the count goes on across the reset. */
    urdos_card_reset(&card);
    select_application();
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C0);
    /* Steps 22 to 25: blocked, for a false and for the right PIN. */
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x6983);
    CHECK_EQ_U(run_hex(VERIFY(PIN)), 0x6983);
    /* Steps 26 to 31. */
    urdos_card_reset(&card);
    select_application();
    CHECK_EQ_U(run_hex(VERIFY(PIN)), 0x6983);
    select_imsi();
    CHECK_EQ_U(run_hex(READ_2), 0x6982);
    /* Steps 32 to 35: UNBLOCK PIN with the UNBLOCK PIN, the new PIN being the same value. */
    CHECK_EQ_U(run_hex(UNBLOCK_PIN(UNBLOCK, PIN)), 0x9000);
    CHECK_EQ_U(run_hex(VERIFY_EMPTY), 0x63C3);
    /* Steps 36 to 41: with PIN disabled the file reads without a verification. */
    CHECK_EQ_U(run_hex(DISABLE(PIN)), 0x9000);
    urdos_card_reset(&card);
    select_application();
    select_imsi();
    CHECK_EQ_U(run_hex(READ_2), 0x9000);
    /*
     * Steps 42 and 43: a disabled PIN is not verified (TS 102 221 v18.4 clause 11.1.9.1.1).
     * '69 84' is "referenced data invalidated" (Table 10.13).
     */
    CHECK_EQ_U(run_hex(VERIFY(PIN)), 0x6984);
    /* Step 44. */
    CHECK_EQ_U(run_hex(ENABLE(PIN)), 0x9000);
}

/* ---- clause 6.9.1.9.4: VERIFY PIN, test procedure 2 ---- */
static void verify_pin_procedure_2(void)
{
    uint8_t a;

    start();
    /* Steps 2 and 3. */
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C2);
    /* Steps 4 to 7: the counter is the same on another channel. */
    a = open_channel();
    CHECK(a != 0u);
    CHECK_EQ_U(run_on(a, VERIFY_EMPTY), 0x63C2);
}

/* ---- clause 6.9.1.9.5: VERIFY PIN, test procedure 3 ---- */
static void verify_pin_procedure_3(void)
{
    unsigned sw;

    start();
    /* Steps 2 to 7. */
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C2);
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C1);
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C0);
    /* Steps 8 and 9: either of the two answers TS 102 221 v18.4 clause 11.1.9.1.2 allows. */
    sw = run_hex(VERIFY_EMPTY);
    CHECK(sw == 0x63C0u || sw == 0x6983u);
}

/* ---- clause 6.9.1.10.3: CHANGE PIN, test procedure 1 ---- */
static void change_pin_procedure_1(void)
{
    start();
    select_application();
    /* Steps 3 and 4. */
    CHECK_EQ_U(run_hex(CHANGE(WRONG, PIN_3)), 0x63C2);
    /* Steps 5 to 10: the new value is the PIN, and the counter is full. */
    CHECK_EQ_U(run_hex(CHANGE(PIN, PIN_3)), 0x9000);
    CHECK_EQ_U(run_hex(VERIFY_EMPTY), 0x63C3);
    CHECK_EQ_U(run_hex(VERIFY(PIN_3)), 0x9000);
    /* Steps 11 to 14. */
    CHECK_EQ_U(run_hex(CHANGE(WRONG, PIN_5)), 0x63C2);
    CHECK_EQ_U(run_hex(CHANGE(WRONG, PIN_5)), 0x63C1);
    /* Steps 15 to 17. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex(CHANGE(WRONG, PIN_5)), 0x63C0);
    /* Steps 18 and 19. */
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x6983);
    /* Steps 20 to 22: blocked, also with the right old PIN. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex(CHANGE(PIN_3, PIN_5)), 0x6983);
    /* Steps 23 to 27. */
    CHECK_EQ_U(run_hex(UNBLOCK_PIN(UNBLOCK, PIN_5)), 0x9000);
    CHECK_EQ_U(run_hex(VERIFY_EMPTY), 0x63C3);
    CHECK_EQ_U(run_hex(VERIFY(PIN_5)), 0x9000);
    /* Step 28. */
    CHECK_EQ_U(run_hex(DISABLE(PIN_5)), 0x9000);
    /*
     * Steps 29 to 32: a disabled PIN is not changed (TS 102 221 v18.4 clause 11.1.10.1);
     * '69 84' is "referenced data invalidated" (Table 10.13).
     */
    urdos_card_reset(&card);
    select_application();
    CHECK_EQ_U(run_hex(CHANGE(PIN_5, PIN_7)), 0x6984);
    /* Steps 33 and 34. */
    CHECK_EQ_U(run_hex(ENABLE(PIN_5)), 0x9000);
    /* Step 35: back to '00000000'. */
    CHECK_EQ_U(run_hex(CHANGE(PIN_5, PIN)), 0x9000);
}

/* ---- clause 6.9.1.10.4: CHANGE PIN, test procedure 2 ---- */
static void change_pin_procedure_2(void)
{
    uint8_t a;

    start();
    /* Step 2. */
    CHECK_EQ_U(run_hex(CHANGE(PIN, PIN_5)), 0x9000);
    /* Steps 3 to 6: the new value holds on another channel at once. */
    a = open_channel();
    CHECK(a != 0u);
    CHECK_EQ_U(run_on(a, VERIFY(PIN_5)), 0x9000);
    /* Step 7. */
    CHECK_EQ_U(run_hex(CHANGE(PIN_5, PIN)), 0x9000);
}

/*
 * ---- clause 6.9.1.11.3: DISABLE PIN, test procedure 1 ----
 * Step 11 expects tag '90' to "be '80'". The PS_DO is a bitmap over the key references the
 * template lists (TS 102 221 v18.4 clause 9.5.2); in the USIM of the image they are '81', '01',
 * '0A' and '0B', so with all four enabled the byte is 'F0'. The step is held to what it says the
 * value means, that PIN is still enabled.
 */
static void disable_pin_procedure_1(void)
{
    start();
    /* Steps 2 to 5. */
    select_application();
    select_imsi();
    CHECK_EQ_U(run_hex(READ_2), 0x6982);
    /* Steps 6 to 9: a false PIN changes nothing but the counter. */
    CHECK_EQ_U(run_hex(DISABLE(WRONG)), 0x63C2);
    CHECK_EQ_U(run_hex(READ_2), 0x6982);
    /* Steps 10 and 11. */
    CHECK_EQ_U(pin_state_by_status(), 1);
    /* Steps 12 and 13. */
    CHECK_EQ_U(run_hex(VERIFY_EMPTY), 0x63C2);
    /* Steps 14 to 19. */
    CHECK_EQ_U(run_hex(DISABLE(PIN)), 0x9000);
    CHECK_EQ_U(pin_state_by_status(), 0);
    CHECK_EQ_U(run_hex(VERIFY_EMPTY), 0x63C3);
    /* Steps 20 to 24. */
    urdos_card_reset(&card);
    select_application();
    select_imsi();
    CHECK_EQ_U(run_hex(READ_2), 0x9000);
    /* Steps 25 to 30. */
    CHECK_EQ_U(run_hex(ENABLE(PIN)), 0x9000);
    CHECK_EQ_U(run_hex(DISABLE(WRONG)), 0x63C2);
    CHECK_EQ_U(run_hex(DISABLE(WRONG)), 0x63C1);
    /* Steps 31 to 35: the third false PIN blocks it. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex(DISABLE(WRONG)), 0x63C0);
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x6983);
    /* Steps 36 to 38. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex(DISABLE(PIN)), 0x6983);
    /* Steps 39 to 44. */
    CHECK_EQ_U(run_hex(UNBLOCK_PIN(UNBLOCK, PIN)), 0x9000);
    CHECK_EQ_U(run_hex(VERIFY_EMPTY), 0x63C3);
    CHECK_EQ_U(run_hex(DISABLE(PIN)), 0x9000);
    /*
     * Steps 45 and 46: DISABLE PIN "shall not be executed ... when PIN is already disabled"
     * (TS 102 221 v18.4 clause 11.1.11.1); '69 84' is "referenced data invalidated" (Table 10.13).
     */
    CHECK_EQ_U(run_hex(DISABLE(PIN)), 0x6984);
    /* Step 47. */
    CHECK_EQ_U(run_hex(ENABLE(PIN)), 0x9000);
}

/* ---- clause 6.9.1.12.3: ENABLE PIN, test procedure 1 ---- */
static void enable_pin_procedure_1(void)
{
    int state;

    start();
    /* Step 2. */
    CHECK_EQ_U(run_hex(DISABLE(PIN)), 0x9000);
    /* Steps 3 to 7. */
    urdos_card_reset(&card);
    select_application();
    select_imsi();
    CHECK_EQ_U(run_hex(READ_2), 0x9000);
    /* Steps 8 to 13: a false PIN leaves it disabled. */
    CHECK_EQ_U(run_hex(ENABLE(WRONG)), 0x63C2);
    CHECK_EQ_U(run_hex(READ_2), 0x9000);
    CHECK_EQ_U(pin_state_by_status(), 0);
    /* Steps 14 and 15. */
    CHECK_EQ_U(run_hex(ENABLE(WRONG)), 0x63C1);
    /* Steps 16 to 21. */
    CHECK_EQ_U(run_hex(ENABLE(PIN)), 0x9000);
    CHECK_EQ_U(pin_state_by_status(), 1);
    CHECK_EQ_U(run_hex(VERIFY_EMPTY), 0x63C3);
    /* Steps 22 to 26. */
    urdos_card_reset(&card);
    select_application();
    select_imsi();
    CHECK_EQ_U(run_hex(READ_2), 0x6982);
    /* Steps 27 to 32. */
    CHECK_EQ_U(run_hex(DISABLE(PIN)), 0x9000);
    CHECK_EQ_U(run_hex(ENABLE(WRONG)), 0x63C2);
    CHECK_EQ_U(run_hex(ENABLE(WRONG)), 0x63C1);
    /* Steps 33 to 37. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex(ENABLE(WRONG)), 0x63C0);
    CHECK_EQ_U(run_hex(ENABLE(WRONG)), 0x6983);
    /*
     * Steps 38 to 40: a PIN blocked by ENABLE "may optionally be set to 'enabled'" (TS 102 221
     * v18.4 clause 11.1.12.1), and the procedure goes on by what STATUS shows. This card leaves it
     * disabled, so steps 47 to 52 are the ones that run.
     */
    select_application();
    select_imsi();
    state = pin_state_by_status();
    CHECK(state == 0 || state == 1);
    if (state == 1) {
        /* Steps 41 to 46. */
        CHECK_EQ_U(run_hex(READ_2), 0x6982);
        CHECK_EQ_U(run_hex(VERIFY(PIN)), 0x6983);
        CHECK_EQ_U(run_hex(UNBLOCK_PIN(UNBLOCK, PIN)), 0x9000);
    } else {
        /* Steps 47 to 52: blocked and disabled, the access condition stays granted. */
        CHECK_EQ_U(run_hex(READ_2), 0x9000);
        CHECK_EQ_U(run_hex(ENABLE(PIN)), 0x6983);
        CHECK_EQ_U(run_hex(UNBLOCK_PIN(UNBLOCK, PIN)), 0x9000);
    }
    /* Steps 53 to 55: after UNBLOCK the PIN is enabled; after the reset STATUS gives the MF's template. */
    urdos_card_reset(&card);
    CHECK_EQ_U(pin_state_by_status(), 1);
    /*
     * Steps 56 and 57: ENABLE PIN "shall not be executed ... when PIN is already enabled"
     * (TS 102 221 v18.4 clause 11.1.12.1); '69 00' is "no information given" (Table 10.13).
     */
    CHECK_EQ_U(run_hex(ENABLE(PIN)), 0x6900);
}

/*
 * ---- clause 6.9.1.13.3: UNBLOCK PIN, test procedure 1 ---- Clause
 * 6.9.1.13.1 asks for the universal PIN where there is one; this
 * build has none, so the procedures of clause 6.9.1.13 run with PIN.
 */
static void unblock_pin_procedure_1(void)
{
    start();
    select_application();
    /* Steps 3 to 8: a false UNBLOCK PIN leaves PIN as it was. */
    CHECK_EQ_U(run_hex(UNBLOCK_PIN(WRONG_UNBLOCK, PIN)), 0x63C9);
    CHECK_EQ_U(pin_state_by_status(), 1);
    CHECK_EQ_U(run_hex(VERIFY_EMPTY), 0x63C3);
    /* Steps 9 and 10. */
    CHECK_EQ_U(run_hex(UNBLOCK_EMPTY), 0x63C9);
    /* Steps 11 to 16: also when PIN is disabled. */
    CHECK_EQ_U(run_hex(DISABLE(PIN)), 0x9000);
    CHECK_EQ_U(run_hex(UNBLOCK_PIN(WRONG_UNBLOCK, PIN)), 0x63C8);
    CHECK_EQ_U(pin_state_by_status(), 0);
    /* Steps 17 to 20. */
    CHECK_EQ_U(run_hex(ENABLE(PIN)), 0x9000);
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C2);
    /* Steps 21 to 28: the new value, enabled, both counters full. */
    CHECK_EQ_U(run_hex(UNBLOCK_PIN(UNBLOCK, PIN_3)), 0x9000);
    CHECK_EQ_U(pin_state_by_status(), 1);
    CHECK_EQ_U(run_hex(VERIFY_EMPTY), 0x63C3);
    CHECK_EQ_U(run_hex(VERIFY(PIN_3)), 0x9000);
    /* Steps 29 and 30. */
    CHECK_EQ_U(run_hex(UNBLOCK_EMPTY), 0x63CA);
    /* Steps 31 to 38. */
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C2);
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C1);
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C0);
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x6983);
    /* Steps 39 to 42: unblocked, with '00000000' again. */
    CHECK_EQ_U(run_hex(UNBLOCK_PIN(UNBLOCK, PIN)), 0x9000);
    CHECK_EQ_U(run_hex(VERIFY_EMPTY), 0x63C3);
}

/* ---- clause 6.9.1.13.4: UNBLOCK PIN, test procedure 2 (destructive) ---- */
static void unblock_pin_procedure_2(void)
{
    unsigned left;

    start();
    /* Steps 2 and 3: '63 C9' down to '63 C1'. */
    for (left = 9u; left >= 1u; left--) {
        CHECK_EQ_U(run_hex(UNBLOCK_PIN(WRONG_UNBLOCK, PIN)), 0x63C0u | left);
    }
    /* Steps 4 to 6: the tenth, after a reset. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex(UNBLOCK_PIN(WRONG_UNBLOCK, PIN)), 0x63C0);
    /* Steps 7 and 8: blocked, also for the right UNBLOCK PIN. */
    CHECK_EQ_U(run_hex(UNBLOCK_PIN(UNBLOCK, PIN)), 0x6983);
}

/* ---- clause 6.9.1.13.5: UNBLOCK PIN, test procedure 3 ---- */
static void unblock_pin_procedure_3(void)
{
    start();
    select_application();
    /* Steps 3 to 8. */
    CHECK_EQ_U(run_hex(UNBLOCK_PIN(WRONG_UNBLOCK, PIN)), 0x63C9);
    CHECK_EQ_U(run_hex(UNBLOCK_PIN(WRONG_UNBLOCK, PIN)), 0x63C8);
    CHECK_EQ_U(run_hex(UNBLOCK_EMPTY), 0x63C8);
    /* Steps 9 to 14. */
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C2);
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C1);
    CHECK_EQ_U(run_hex(VERIFY(WRONG)), 0x63C0);
    /* Steps 15 and 16: a blocked PIN leaves the UNBLOCK PIN's counter as it is. */
    CHECK_EQ_U(run_hex(UNBLOCK_EMPTY), 0x63C8);
}

/*
 * ---- clause 6.9.1.13.6: UNBLOCK PIN, test procedure 4 ----
 * The procedure has no reset step and clause 6.9.1.13.2 no initial conditions, yet its steps
 * presume PIN to be '00000000' and the UNBLOCK PIN's counter full. It runs from the
 * state the other procedures start from, which has both.
 */
static void unblock_pin_procedure_4(void)
{
    uint8_t a;

    start();
    /* Steps 1 and 2. */
    a = open_channel();
    CHECK(a != 0u);
    /* Steps 3 and 4. */
    CHECK_EQ_U(run_on(a, VERIFY(PIN)), 0x9000);
    /* Steps 5 to 8: one counter, whatever the channel. */
    CHECK_EQ_U(run_hex(UNBLOCK_PIN(WRONG_UNBLOCK, PIN)), 0x63C9);
    CHECK_EQ_U(run_on(a, UNBLOCK_PIN(WRONG_UNBLOCK, PIN)), 0x63C8);
}

/* ---- clause 6.10.1.1.3: GET RESPONSE ---- */
static void get_response_procedure(void)
{
    const uint8_t *value = NULL;
    unsigned sw;

    fresh();
    /* Steps 2 to 4. */
    sw = run_hex("00 A4 00 04 02 3F00");
    CHECK_EQ_U(sw & 0xFF00u, 0x6100);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu)), 0x9000);
    CHECK(fcp_value(0x83u, &value) == 2 && value[0] == 0x3Fu && value[1] == 0x00u);
    /* Step 5: STATUS with no data returned. */
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    /*
     * Steps 6 and 7: GET RESPONSE that follows no command it belongs to, answered "technical
     * problem, no precise diagnosis" (TS 102 221 v18.4 clause 12.1.1.1, Table 10.11).
     */
    CHECK_EQ_U(run_hex("00 C0 00 00 00"), 0x6F00);
}

/* ---- clause 6.11.4: application independent files ---- */

/* The levels of TS 102 221 v18.4 Table 9.2 that the tables of clause 13 give. */
typedef enum {
    LEVEL_ALW,
    LEVEL_PIN,
    LEVEL_ADM,
    LEVEL_NEV
} access_level;

/* Key references of Table 9.3: the PINs (levels 1 and 2, the universal PIN) and the ADMs (levels 5 and 6). */
#define PIN_KEYS "01 02 03 04 05 06 07 08 11 81 82 83 84 85 86 87 88"
#define ADM_KEYS "0A 0B 0C 0D 0E 8A 8B 8C 8D 8E"

static uint8_t verified_keys[32];
static size_t verified_count;

static bool key_verified(void *ctx, uint8_t key_ref)
{
    size_t i;

    (void)ctx;
    for (i = 0u; i < verified_count; i++) {
        if (verified_keys[i] == key_ref) {
            return true;
        }
    }
    return false;
}

static bool rule_allows_with(const uint8_t *rule, size_t len, uint8_t mode, const char *keys_hex)
{
    verified_count = hex_bytes(keys_hex, verified_keys, sizeof(verified_keys));
    return urdos_access_rule_allows(rule, len, mode, 0u, key_verified, NULL);
}

/* Does the rule give the operation the access condition of this level? */
static bool rule_is(const uint8_t *rule, size_t len, uint8_t mode, access_level level)
{
    if (level == LEVEL_ALW) {
        return rule_allows_with(rule, len, mode, "");
    }
    if (level == LEVEL_PIN) {
        return !rule_allows_with(rule, len, mode, "") && rule_allows_with(rule, len, mode, "01");
    }
    if (level == LEVEL_ADM) {
        return !rule_allows_with(rule, len, mode, "") && !rule_allows_with(rule, len, mode, PIN_KEYS) &&
               rule_allows_with(rule, len, mode, ADM_KEYS);
    }
    return !rule_allows_with(rule, len, mode, PIN_KEYS " " ADM_KEYS);
}

/*
 * The files clause 6.11.2 names, with what TS 102 221 v18.4 gives them: Tables 13.1 (EF.DIR), 13.3
 * (EF.ICCID), 13.4 (EF.PL) and 13.5 (EF.ARR) for structure, size and access conditions, Annex H.1
 * for the SFI. Clause 6.11.2 has no table of its own. The files of DF.CD are
 * optional (Tables 13.6 and 13.7) and the image has no DF.CD, so they are not selected.
 */
static const struct {
    uint16_t fid;
    uint8_t structure; /* Table 11.5: 1 transparent, 2 linear fixed */
    uint16_t min_size; /* a transparent EF: the size its table gives */
    uint8_t sfi;
    access_level read, update, deactivate, activate;
} INDEPENDENT_FILES[] = {
    { 0x2F00u, 2u, 0u, 0x1Eu, LEVEL_ALW, LEVEL_ADM, LEVEL_ADM, LEVEL_ADM },
    { 0x2FE2u, 1u, 10u, 0x02u, LEVEL_ALW, LEVEL_NEV, LEVEL_ADM, LEVEL_ADM },
    { 0x2F05u, 1u, 2u, 0x05u, LEVEL_ALW, LEVEL_PIN, LEVEL_ADM, LEVEL_ADM },
    { 0x2F06u, 2u, 0u, 0x06u, LEVEL_ALW, LEVEL_ADM, LEVEL_ADM, LEVEL_ADM },
};

/* The record of EF.ARR under the MF an FCP's '8B' names (TS 102 221 v18.4 clause 11.1.1.4.7.3); its length, 0 when not read. */
static size_t referenced_rule(uint16_t arr_fid, uint8_t record, uint8_t *rule, size_t cap)
{
    char command[16];

    if (arr_fid != 0x2F06u || run_hex("00 A4 08 0C 02 2F06") != 0x9000u) {
        return 0u;
    }
    snprintf(command, sizeof(command), "00B2%02X0400", record);
    if (with_length(command) != 0x9000u || out_len - 2u > cap) {
        return 0u;
    }
    memcpy(rule, out, out_len - 2u);
    return out_len - 2u;
}

static void application_independent_files_procedure(void)
{
    const uint8_t *value = NULL;
    size_t i;

    fresh();
    /* Steps 2 and 3. */
    CHECK_EQ_U(with_length("80 F2 00 00 00"), 0x9000);
    CHECK(fcp_value(0x83u, &value) == 2 && value[0] == 0x3Fu && value[1] == 0x00u);
    /* Steps 4 and 5, for each file. */
    for (i = 0u; i < sizeof(INDEPENDENT_FILES) / sizeof(INDEPENDENT_FILES[0]); i++) {
        uint8_t rule[64];
        char select_file[24];
        const uint8_t *descriptor = NULL;
        const uint8_t *size_do = NULL;
        const uint8_t *sfi_do = NULL;
        const uint8_t *security = NULL;
        int descriptor_len;
        int size_len;
        int sfi_len;
        unsigned size = 0u;
        unsigned record_length = 0u;
        unsigned sfi;
        size_t rule_len;
        int j;

        snprintf(select_file, sizeof(select_file), "00A40804 02%04X", INDEPENDENT_FILES[i].fid);
        CHECK_EQ_U(with_response(select_file), 0x9000);
        /* '83': the identifier selected. */
        CHECK(fcp_value(0x83u, &value) == 2 && (((unsigned)value[0] << 8) | value[1]) == INDEPENDENT_FILES[i].fid);
        /* '82': no DF, and the structure of the table (clause 11.1.1.4.3). */
        descriptor_len = fcp_value(0x82u, &descriptor);
        CHECK(descriptor_len >= 2);
        if (descriptor_len < 2) {
            continue;
        }
        CHECK(descriptor[0] != 0x38u && descriptor[0] != 0x78u);
        CHECK_EQ_U(descriptor[0] & 0x07u, INDEPENDENT_FILES[i].structure);
        /* '80': the file size (clause 11.1.1.4.1). */
        size_len = fcp_value(0x80u, &size_do);
        CHECK(size_len >= 1 && size_len <= 4);
        for (j = 0; j < size_len && j < 4; j++) {
            size = (size << 8) | size_do[j];
        }
        if (INDEPENDENT_FILES[i].structure == 1u) {
            CHECK(size >= INDEPENDENT_FILES[i].min_size);
        } else {
            /* Bytes 5 and 6 of the '82' DO: the record length, '0001' to '00FF' (Table 11.5). */
            CHECK(descriptor_len >= 5);
            if (descriptor_len >= 5) {
                record_length = ((unsigned)descriptor[2] << 8) | descriptor[3];
            }
            CHECK(record_length >= 1u && record_length <= 0xFFu);
            CHECK(record_length != 0u && size % record_length == 0u);
        }
        /* EF.PL holds 2n bytes (Table 13.4). */
        if (INDEPENDENT_FILES[i].fid == 0x2F05u) {
            CHECK_EQ_U(size % 2u, 0);
        }
        /* '88': the SFI; without the DO it is the five low bits of the identifier (clause 11.1.1.4.8). */
        sfi_len = fcp_value(0x88u, &sfi_do);
        if (sfi_len < 0) {
            sfi = INDEPENDENT_FILES[i].fid & 0x1Fu;
        } else if (sfi_len == 1) {
            sfi = (unsigned)sfi_do[0] >> 3;
        } else {
            sfi = 0u;
        }
        CHECK_EQ_U(sfi, INDEPENDENT_FILES[i].sfi);
        /* '8B': the access conditions, read from the record of EF.ARR it references (the note to step 5). */
        CHECK_EQ_U(fcp_value(0x8Bu, &security), 3);
        if (fcp_value(0x8Bu, &security) != 3) {
            continue;
        }
        rule_len = referenced_rule((uint16_t)(((unsigned)security[0] << 8) | security[1]), security[2], rule, sizeof(rule));
        CHECK(rule_len > 0u);
        CHECK(rule_is(rule, rule_len, URDOS_ACCESS_READ, INDEPENDENT_FILES[i].read));
        CHECK(rule_is(rule, rule_len, URDOS_ACCESS_UPDATE, INDEPENDENT_FILES[i].update));
        CHECK(rule_is(rule, rule_len, URDOS_ACCESS_DEACTIVATE, INDEPENDENT_FILES[i].deactivate));
        CHECK(rule_is(rule, rule_len, URDOS_ACCESS_ACTIVATE, INDEPENDENT_FILES[i].activate));
    }
}

void test_conf_pins(void)
{
    verify_pin_procedure_1();
    verify_pin_procedure_2();
    verify_pin_procedure_3();
    change_pin_procedure_1();
    change_pin_procedure_2();
    disable_pin_procedure_1();
    enable_pin_procedure_1();
    unblock_pin_procedure_1();
    unblock_pin_procedure_2();
    unblock_pin_procedure_3();
    unblock_pin_procedure_4();
    get_response_procedure();
    application_independent_files_procedure();
}
