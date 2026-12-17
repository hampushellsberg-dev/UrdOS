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

/* UrdOS tests: access rules, the PIN commands, UPDATE BINARY and UPDATE RECORD. */
#include <string.h>

#include "check.h"
#include "urdos/access.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"
#define PIN1 "30303030FFFFFFFF"
#define PUK1 "3131313131313131"
#define PIN2 "39393939FFFFFFFF"
#define PUK2 "3232323232323232"
#define ADM1 "3535353535353535"
#define ADM2 "3636363636363636"
#define WRONG "31323334FFFFFFFF"

/* ---- the rule evaluation on its own, clause 9.2 and Annex E ---- */
static uint8_t satisfied_keys[4];
static size_t satisfied_count;

static bool in_set(void *ctx, uint8_t key_ref)
{
    size_t i;

    (void)ctx;
    for (i = 0; i < satisfied_count; i++) {
        if (satisfied_keys[i] == key_ref) {
            return true;
        }
    }
    return false;
}

static bool allows(const char *rule_hex, uint8_t mode, uint8_t ins, const char *keys_hex)
{
    uint8_t rule[64];
    size_t len = hex_bytes(rule_hex, rule, sizeof(rule));

    satisfied_count = hex_bytes(keys_hex, satisfied_keys, sizeof(satisfied_keys));
    return urdos_access_rule_allows(rule, len, mode, ins, in_set, NULL);
}

static void test_rules(void)
{
    static const char pin_or_adm[] = "800101 A010 A406830101950108 A40683010A950108";
    static const char pin_and_pin2[] = "800102 A406830101950108 A406830181950108";
    uint8_t one[2];
    size_t len;

    /* ALWays and NEVer; an operation no AM byte names is never allowed. */
    CHECK(allows("8001019000", URDOS_ACCESS_READ, 0, ""));
    CHECK(!allows("8001019000", URDOS_ACCESS_UPDATE, 0, "010A81"));
    CHECK(!allows("8001019700", URDOS_ACCESS_READ, 0, "010A81"));
    CHECK(!allows("", URDOS_ACCESS_READ, 0, "01"));
    CHECK(!allows("FFFFFFFF", URDOS_ACCESS_READ, 0, "01"));
    /* One AM byte for several operations (Table F.1: '1A' is UPDATE, DEACTIVATE and ACTIVATE). */
    CHECK(allows("80011AA40683010A950108", URDOS_ACCESS_UPDATE, 0, "0A"));
    CHECK(allows("80011AA40683010A950108", URDOS_ACCESS_DEACTIVATE, 0, "0A"));
    CHECK(allows("80011AA40683010A950108", URDOS_ACCESS_ACTIVATE, 0, "0A"));
    CHECK(!allows("80011AA40683010A950108", URDOS_ACCESS_READ, 0, "0A"));
    CHECK(!allows("80011AA40683010A950108", URDOS_ACCESS_UPDATE, 0, "01"));
    /* A key reference; the usage qualifier may come first or be absent. */
    CHECK(allows("800101A406830101950108", URDOS_ACCESS_READ, 0, "01"));
    CHECK(!allows("800101A406830101950108", URDOS_ACCESS_READ, 0, "81"));
    CHECK(allows("800101A406950108830101", URDOS_ACCESS_READ, 0, "01"));
    CHECK(allows("800101A403830101", URDOS_ACCESS_READ, 0, "01"));
    /* Rules are read up to the padding, and a second set for the same operation is an alternative. */
    CHECK(allows("8001019000 800102A406830101950108 FFFFFF", URDOS_ACCESS_UPDATE, 0, "01"));
    CHECK(!allows("8001019000 800102A406830101950108 FFFFFF", URDOS_ACCESS_UPDATE, 0, ""));
    CHECK(allows("800102A406830101950108 800102A40683010A950108", URDOS_ACCESS_UPDATE, 0, "0A"));
    CHECK(allows("800102A406830101950108 800102A40683010A950108", URDOS_ACCESS_UPDATE, 0, "01"));
    /* An OR template: one of them. Conditions side by side: all of them. */
    CHECK(allows(pin_or_adm, URDOS_ACCESS_READ, 0, "01"));
    CHECK(allows(pin_or_adm, URDOS_ACCESS_READ, 0, "0A"));
    CHECK(!allows(pin_or_adm, URDOS_ACCESS_READ, 0, "81"));
    CHECK(!allows(pin_and_pin2, URDOS_ACCESS_UPDATE, 0, "01"));
    CHECK(!allows(pin_and_pin2, URDOS_ACCESS_UPDATE, 0, "81"));
    CHECK(allows(pin_and_pin2, URDOS_ACCESS_UPDATE, 0, "0181"));
    CHECK(allows("800101 A004 9000 9700", URDOS_ACCESS_READ, 0, ""));
    CHECK(!allows("800101 9000 9700", URDOS_ACCESS_READ, 0, ""));
    /* An instruction named by its code (clause 11.1.8: tag '84' with '32' for INCREASE). */
    CHECK(allows("840132A406830101950108", 0, 0x32, "01"));
    CHECK(!allows("840132A406830101950108", 0, 0x32, ""));
    CHECK(!allows("840132A406830101950108", 0, 0x33, "01"));
    CHECK(!allows("840132A406830101950108", URDOS_ACCESS_READ, 0x32, "01"));
    CHECK(allows("84023233 9000", 0, 0x33, ""));
    /*
     * With b8 set b7 to b4 of the AM byte are proprietary and b3 to b1 keep their meaning (TS 102 221 v18.4
     * clauses 9.2.5 and E.2.1). A command description that names more than the instruction names nothing here.
     */
    CHECK(allows("8001819000", URDOS_ACCESS_READ, 0, ""));
    CHECK(!allows("8001F09000", URDOS_ACCESS_READ, 0, ""));
    CHECK(!allows("8101019000", URDOS_ACCESS_READ, 0, ""));
    CHECK(allows("8101019000 8001019000", URDOS_ACCESS_READ, 0, ""));

    /* What cannot be read grants nothing (clause 9.2.0), also where an earlier set would have. */
    CHECK(!allows("8001019000 80", URDOS_ACCESS_READ, 0, ""));        /* a cut tag */
    CHECK(!allows("8001019000 8001", URDOS_ACCESS_READ, 0, ""));      /* a cut value */
    CHECK(!allows("8001019000 800102A4068301", URDOS_ACCESS_READ, 0, "")); /* a length past the end */
    CHECK(!allows("80020101 9000", URDOS_ACCESS_READ, 0, ""));         /* an AM byte of two bytes */
    CHECK(!allows("800101", URDOS_ACCESS_READ, 0, ""));                /* an access mode with no condition */
    CHECK(!allows("800101 800102 9000", URDOS_ACCESS_READ, 0, ""));
    CHECK(!allows("9000 800101", URDOS_ACCESS_READ, 0, ""));           /* a condition before any access mode */
    CHECK(!allows("9000 9000 800101 9000", URDOS_ACCESS_READ, 0, ""));  /* also when a whole set follows it */
    CHECK(!allows("800101 900100", URDOS_ACCESS_READ, 0, ""));         /* ALWays with a value */
    CHECK(!allows("800101 A4028301", URDOS_ACCESS_READ, 0, "01"));     /* a cut key reference */
    CHECK(!allows("800101 A40483020101", URDOS_ACCESS_READ, 0, "01")); /* a key reference of two bytes */
    CHECK(!allows("800101 A406830101830101", URDOS_ACCESS_READ, 0, "01")); /* two key references */
    CHECK(!allows("800101 A403950108", URDOS_ACCESS_READ, 0, "01"));   /* no key reference */
    CHECK(!allows("800101 A003 A40283", URDOS_ACCESS_READ, 0, "01"));  /* a cut condition in a template */
    /* Conditions this build does not know are not met; they do not make the rest unreadable. */
    CHECK(allows("800101 9E0100", URDOS_ACCESS_READ, 0, ""));   /* a condition byte '00': none (Annex E.2.2, E.2.3) */
    CHECK(!allows("800101 9E0110", URDOS_ACCESS_READ, 0, "01")); /* user authentication by an implicit key */
    CHECK(allows("800101 AF10 A406830101950108 A40683010A950108", URDOS_ACCESS_READ, 0, "010A")); /* AND, TS 101 220 Table 7.10 */
    CHECK(!allows("800101 AF10 A406830101950108 A40683010A950108", URDOS_ACCESS_READ, 0, "01"));
    CHECK(!allows("800101 A406830101960108", URDOS_ACCESS_READ, 0, "01"));
    CHECK(allows("800101 9E0100 800101 9000", URDOS_ACCESS_READ, 0, ""));
    /* A tag TS 102 221 Table 7.10 does not name ('B4') is no condition met, alone
     * or in an OR template (mutation runner, "an unknown condition is met"). */
    CHECK(!allows("800101 B400", URDOS_ACCESS_READ, 0, "01"));
    CHECK(!allows("800101 A004 B400 9700", URDOS_ACCESS_READ, 0, "01"));
    CHECK(allows("800101 A004 B400 9000", URDOS_ACCESS_READ, 0, ""));
    /* A length is held against the rule's own end, whatever lies behind it in the record. */
    {
        static const uint8_t whole[] = { 0x80, 0x01, 0x01, 0xA4, 0x06, 0x83, 0x01, 0x01, 0x95, 0x01, 0x08 };

        satisfied_keys[0] = 0x01;
        satisfied_count = 1;
        CHECK(urdos_access_rule_allows(whole, sizeof(whole), URDOS_ACCESS_READ, 0, in_set, NULL));
        CHECK(!urdos_access_rule_allows(whole, sizeof(whole) - 1u, URDOS_ACCESS_READ, 0, in_set, NULL));
    }
    /* Every length of nothing. */
    for (len = 0; len <= 2; len++) {
        one[0] = 0x80;
        one[1] = 0x01;
        CHECK(!urdos_access_rule_allows(one, len, URDOS_ACCESS_READ, 0, in_set, NULL));
    }
}

static void select_usim(void)
{
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
}

/* The PS_DO byte in the FCP of the MF: which of its key references 01, 0A, 0B are enabled (clause 9.5.2). */
static unsigned with_fcp_ps_byte(void)
{
    unsigned sw = run_hex("00 A4 00 04 02 3F00");

    CHECK_EQ_U(sw & 0xFF00u, 0x6100u);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu)), 0x9000);
    /* After the proprietary information's '80', '83', '87' and '8A' (TS 102 221 v18.4 clause 11.1.1.4.6). */
    CHECK_EQ_U(out[33], 0xC6);
    CHECK_EQ_U(out[35], 0x90);
    return out[37];
}

/* ---- the rules on files, with the PINs as they stand ---- */
static void test_access_on_files(void)
{
    fresh();
    /* PIN 1 is disabled in this image: what it protects reads as if marked ALWAYS (clause 11.1.11.1). */
    select_usim();
    CHECK_EQ_U(run_hex("00 B0 87 00 09"), 0x9000);
    /* READ never. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F2F"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 02"), 0x6982);
    /* A file whose EF.ARR is not where clause 9.2.7 looks: the condition cannot be determined. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F02"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 04"), 0x6982);
    CHECK_EQ_U(run_hex("00 D6 00 00 01 00"), 0x6982);
    /* SELECT and STATUS need no condition (clause 9.2.0). */
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);

    /* With PIN 1 enabled the same file needs the PIN. Enabling presents it, so a reset comes first. */
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
    urdos_card_reset(&card);
    select_usim();
    CHECK_EQ_U(run_hex("00 B0 87 00 09"), 0x6982);
    CHECK_EQ_U(card.sel.ef, tree.imsi); /* the file is selected all the same */
    CHECK_EQ_U(run_hex("00 B2 01 5C 14"), 0x6982);
    CHECK_EQ_U(run_hex("00 A2 01 5C 01 A0"), 0x6982);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F06"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 04 28"), 0x9000); /* the rule file itself is READ always */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 87 00 09"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 01 5C 14"), 0x9000);
    /* The OR template: PIN 1 or ADM1 reads; UPDATE needs PIN 1 and PIN 2 together. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 06 7FFF 5F3C 4F21"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 00 00 01 78"), 0x6982);
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 00 00 01 78"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x9000);
    CHECK(data_is("78"));
    urdos_card_reset(&card);
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 08 0C 06 7FFF 5F3C 4F21"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x6982);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x9000); /* by ADM1 alone */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 00 00 01 79"), 0x6982); /* PIN 2 without PIN 1 */
}

/* ---- VERIFY PIN and UNBLOCK PIN, clauses 11.1.9 and 11.1.13 ---- */
static void test_verify_and_unblock(void)
{
    fresh();
    /* The counters, whether or not the PIN is enabled. */
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x01), 0x63C3);
    CHECK_EQ_U(RUN(0x00, 0x2C, 0x00, 0x01), 0x63CA);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x0A), 0x63CA);
    CHECK_EQ_U(RUN(0x00, 0x2C, 0x00, 0x0A), 0x6A88); /* ADM1 has no UNBLOCK PIN */
    /* Nor has ADM2: an UNBLOCK PIN belongs to the PIN that names it, not to the one with its number. */
    CHECK_EQ_U(RUN(0x00, 0x2C, 0x00, 0x0B), 0x6A88);
    CHECK_EQ_U(run_hex("00 2C 00 0B 10 3737373737373737" ADM2), 0x6A88);
    /* A local key reference is the PIN of where the terminal is: at the MF there is none. */
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x81), 0x6A88);
    select_usim();
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x81), 0x63C3);
    CHECK_EQ_U(RUN(0x00, 0x2C, 0x00, 0x81), 0x63CA);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5F3B"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x81), 0x63C3); /* a DF below takes the application's */
    /* Table 11.15 and the command's own parameters. */
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x00), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x21), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x41), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x01, 0x01), 0x6A86);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x02), 0x6A88);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x11), 0x6A88); /* the universal PIN is not on this card */
    CHECK_EQ_U(run_hex("00 20 00 81 07 39393939FFFFFF"), 0x6700);
    CHECK_EQ_U(run_hex("00 20 00 81 09 39393939FFFFFFFFFF"), 0x6700);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x81), 0x63C3); /* none of these cost an attempt */
    /* A disabled PIN is not verified. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x6984);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x01), 0x63C3);

    /* Three false presentations: '63 C2', '63 C1', '63 C0', then blocked. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " WRONG), 0x63C2);
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000); /* a right one restores the counter */
    CHECK_EQ_U(run_hex("00 20 00 81 08 39393939FFFFFF39"), 0x63C2); /* all eight bytes count */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x81), 0x63C3);
    CHECK_EQ_U(run_hex("00 20 00 81 08 " WRONG), 0x63C2);
    urdos_card_power_off(&card); /* "not necessarily in the same card session" */
    urdos_card_power_on(&card);
    select_usim();
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x81), 0x63C2);
    CHECK_EQ_U(run_hex("00 20 00 81 08 " WRONG), 0x63C1);
    CHECK_EQ_U(run_hex("00 20 00 81 08 " WRONG), 0x63C0);
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x6983);
    CHECK_EQ_U(run_hex("00 20 00 81 08 " WRONG), 0x6983);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x81), 0x63C0);
    /* What the blocked PIN protects is out of reach. */
    CHECK_EQ_U(run_hex("00 DC 01 DC 05 AAAAAAAAAA"), 0x6982); /* the FDN by SFI 27, UPDATE with PIN 2 */
    /* The other application's PIN with the same key reference is another PIN. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x81), 0x63C3);
    select_usim();

    /* UNBLOCK: a false one costs an attempt and leaves the PIN as it was. */
    CHECK_EQ_U(run_hex("00 2C 00 81 10 " WRONG "37373737FFFFFFFF"), 0x63C9);
    CHECK_EQ_U(RUN(0x00, 0x2C, 0x00, 0x81), 0x63C9);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x81), 0x63C0);
    CHECK_EQ_U(run_hex("00 2C 00 81 0F " PUK2 "37373737FFFFFF"), 0x6700);
    /* The right one: the new value, both counters full, the PIN verified. */
    CHECK_EQ_U(run_hex("00 2C 00 81 10 " PUK2 "37373737FFFFFFFF"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0x2C, 0x00, 0x81), 0x63CA);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x81), 0x63C3);
    CHECK_EQ_U(run_hex("00 DC 01 DC 05 AAAAAAAAAA"), 0x9000);
    urdos_card_reset(&card);
    select_usim();
    CHECK_EQ_U(run_hex("00 DC 01 DC 05 BBBBBBBBBB"), 0x6982); /* a reset ends the verification */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x63C2);       /* the old value is gone */
    CHECK_EQ_U(run_hex("00 20 00 81 08 37373737FFFFFFFF"), 0x9000);
    CHECK_EQ_U(run_hex("00 DC 01 DC 05 BBBBBBBBBB"), 0x9000);
    /* UNBLOCK works on a PIN that is not blocked, and enables one that was disabled. */
    CHECK_EQ_U(run_hex("00 2C 00 01 10 " PUK1 PIN1), 0x9000);
    CHECK_EQ_U(with_fcp_ps_byte(), 0xE0);

    /* Ten false UNBLOCK PINs block it; then nothing unblocks this PIN any more. */
    select_usim();
    {
        unsigned left;

        for (left = 9; left > 0; left--) {
            CHECK_EQ_U(run_hex("00 2C 00 81 10 " WRONG PIN2), 0x63C0u | left);
        }
        CHECK_EQ_U(run_hex("00 2C 00 81 10 " WRONG PIN2), 0x63C0);
        CHECK_EQ_U(run_hex("00 2C 00 81 10 " PUK2 PIN2), 0x6983);
        CHECK_EQ_U(RUN(0x00, 0x2C, 0x00, 0x81), 0x63C0);
    }
    /* The UNBLOCK PIN is shared by key reference: the ISIM's PIN 2 has none of its own in this image. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0x2C, 0x00, 0x81), 0x6A88);
}

/* ---- CHANGE, DISABLE and ENABLE PIN, clauses 11.1.10 to 11.1.12 ---- */
static void test_change_disable_enable(void)
{
    fresh();
    /* ENABLE: the value is presented; a false one is counted and the PIN stays disabled. */
    CHECK_EQ_U(run_hex("00 28 00 01 08 " WRONG), 0x63C2);
    CHECK_EQ_U(with_fcp_ps_byte(), 0x60);
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(with_fcp_ps_byte(), 0xE0); /* the FCP of the MF shows key reference 01 enabled */
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x6900); /* already enabled */
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x01), 0x63C3);
    /* The state is kept across a power cycle. */
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    CHECK_EQ_U(with_fcp_ps_byte(), 0xE0);

    /* CHANGE: old and new value; a false old one is counted and changes nothing. */
    CHECK_EQ_U(run_hex("00 24 00 01 10 " WRONG "36363636FFFFFFFF"), 0x63C2);
    CHECK_EQ_U(run_hex("00 24 00 01 10 " PIN1 "36363636FFFFFFFF"), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x63C2);
    CHECK_EQ_U(run_hex("00 20 00 01 08 36363636FFFFFFFF"), 0x9000);
    CHECK_EQ_U(run_hex("00 24 00 01 08 " PIN1), 0x6700);
    CHECK_EQ_U(run_hex("00 24 01 01 10 " PIN1 PIN1), 0x6A86);
    CHECK_EQ_U(run_hex("00 24 00 02 10 " PIN1 PIN1), 0x6A88);

    /* DISABLE: back to disabled; then neither VERIFY nor CHANGE nor DISABLE applies. */
    CHECK_EQ_U(run_hex("00 26 00 01 08 " WRONG), 0x63C2);
    CHECK_EQ_U(run_hex("00 26 00 01 08 36363636FFFFFFFF"), 0x9000);
    CHECK_EQ_U(with_fcp_ps_byte(), 0x60);
    CHECK_EQ_U(run_hex("00 26 00 01 08 36363636FFFFFFFF"), 0x6984);
    CHECK_EQ_U(run_hex("00 24 00 01 10 36363636FFFFFFFF" PIN1), 0x6984);
    CHECK_EQ_U(run_hex("00 20 00 01 08 36363636FFFFFFFF"), 0x6984);
    /* Table 11.16: a replacement key reference means the universal PIN; other values are no coding. */
    CHECK_EQ_U(run_hex("00 28 00 01 08 36363636FFFFFFFF"), 0x9000);
    CHECK_EQ_U(run_hex("00 26 91 01 08 36363636FFFFFFFF"), 0x6A81);
    CHECK_EQ_U(run_hex("00 26 01 01 08 36363636FFFFFFFF"), 0x6A86);
    CHECK_EQ_U(run_hex("00 26 A1 01 08 36363636FFFFFFFF"), 0x6A86);
    CHECK_EQ_U(run_hex("00 28 80 01 08 36363636FFFFFFFF"), 0x6A86);
    CHECK_EQ_U(run_hex("00 26 00 01 07 36363636FFFFFF"), 0x6700);

    /* What the profile said of a PIN holds: ADM1 may be changed but not disabled, ADM2 neither. */
    CHECK_EQ_U(run_hex("00 26 00 0A 08 " ADM1), 0x6A81);
    CHECK_EQ_U(run_hex("00 28 00 0A 08 " ADM1), 0x6A81);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x0A), 0x63CA); /* and that cost no attempt */
    CHECK_EQ_U(run_hex("00 24 00 0A 10 " ADM1 "4141414141414141"), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 4141414141414141"), 0x9000);
    CHECK_EQ_U(run_hex("00 24 00 0B 10 " ADM2 "4242424242424242"), 0x6A81);
    CHECK_EQ_U(run_hex("00 26 00 0B 08 " ADM2), 0x6A81);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x0B), 0x63CA);
    CHECK_EQ_U(run_hex("00 20 00 0B 08 " ADM2), 0x9000); /* the value is the one it was given */
    CHECK_EQ_U(run_hex("00 20 00 0B 08 4242424242424242"), 0x63C9);

    /* A blocked PIN is neither changed nor disabled; three false ENABLEs block a disabled one. */
    CHECK_EQ_U(run_hex("00 24 00 01 10 " WRONG PIN1), 0x63C2);
    CHECK_EQ_U(run_hex("00 26 00 01 08 " WRONG), 0x63C1);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " WRONG), 0x63C0);
    CHECK_EQ_U(run_hex("00 24 00 01 10 36363636FFFFFFFF" PIN1), 0x6983);
    CHECK_EQ_U(run_hex("00 26 00 01 08 36363636FFFFFFFF"), 0x6983);
    CHECK_EQ_U(run_hex("00 2C 00 01 10 " PUK1 PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 26 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 28 00 01 08 " WRONG), 0x63C2);
    CHECK_EQ_U(run_hex("00 28 00 01 08 " WRONG), 0x63C1);
    CHECK_EQ_U(run_hex("00 28 00 01 08 " WRONG), 0x63C0);
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x6983);
    /* "If the PIN is blocked and disabled, the access condition shall remain granted." */
    select_usim();
    CHECK_EQ_U(run_hex("00 B0 87 00 09"), 0x9000);

    /* A storage that stops writing: the attempt cannot be counted, so the value is not even compared. */
    fresh();
    select_usim();
    test_store.refuse_writes = true;
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x6581);
    CHECK_EQ_U(run_hex("00 DC 01 DC 05 AAAAAAAAAA"), 0x6982);
    test_store.refuse_writes = false;
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x81), 0x63C3);
}

/* ---- UPDATE BINARY, clause 11.1.4 ---- */
static void test_update_binary(void)
{
    fresh();
    /* EF.PL: UPDATE with PIN 1, which is disabled. */
    CHECK_EQ_U(run_hex("00 D6 00 00 02 6465"), 0x6986); /* nothing selected */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2F05"), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 00 00 02 6465"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 06"), 0x9000);
    CHECK(data_is("64 65 FF FF FF FF"));
    CHECK_EQ_U(run_hex("00 D6 00 04 02 7376"), 0x9000); /* up to the last byte */
    CHECK_EQ_U(run_hex("00 B0 00 00 06"), 0x9000);
    CHECK(data_is("64 65 FF FF 73 76"));
    /* Past the end: an offset that is not in the file, or a string that does not fit. */
    CHECK_EQ_U(run_hex("00 D6 00 06 01 00"), 0x6B00);
    CHECK_EQ_U(run_hex("00 D6 00 05 02 0000"), 0x6700);
    CHECK_EQ_U(run_hex("00 D6 00 00 07 00000000000000"), 0x6700);
    CHECK_EQ_U(RUN(0x00, 0xD6, 0x00, 0x00), 0x6700); /* no string at all */
    CHECK_EQ_U(run_hex("00 B0 00 00 06"), 0x9000);
    CHECK(data_is("64 65 FF FF 73 76")); /* none of these wrote anything */
    /* By SFI; the file becomes current. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 85 01 01 6E"), 0x9000);
    CHECK_EQ_U(card.sel.ef, tree.pl);
    CHECK_EQ_U(run_hex("00 D6 C5 00 01 6E"), 0x6A86);
    CHECK_EQ_U(run_hex("00 D6 87 00 01 6E"), 0x6A82);
    /* The ICCID: no UPDATE in its rule, so never, whatever is verified. */
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 82 00 01 00"), 0x6982);
    /* EF.DIR is a record file. */
    CHECK_EQ_U(run_hex("00 D6 9E 00 01 00"), 0x6981);
    /* A file of 300 bytes at a 15-bit offset. */
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F20"), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 01 2A 02 CAFE"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 01 29 03"), 0x9000);
    CHECK(data_is("29 CA FE"));
    CHECK_EQ_U(run_hex("00 D6 01 2B 02 CAFE"), 0x6700);
    /* A deactivated file is not updated, unless it is marked so. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F1E"), 0x6283);
    CHECK_EQ_U(run_hex("00 D6 00 00 01 00"), 0x6984);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F1D"), 0x6283);
    CHECK_EQ_U(run_hex("00 D6 00 00 01 00"), 0x9000);
    /* A storage that refuses the write. */
    test_store.refuse_writes = true;
    CHECK_EQ_U(run_hex("00 D6 00 00 01 01"), 0x6581);
    test_store.refuse_writes = false;
    CHECK_EQ_U(run_hex("00 B0 00 00 02"), 0x9000);
    CHECK(data_is("00 E1"));
}

/* ---- UPDATE RECORD, clause 11.1.6 ---- */
static void test_update_record(void)
{
    fresh();
    select_usim();
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F3B"), 0x9000);
    /* Absolute; one complete record. */
    CHECK_EQ_U(run_hex("00 DC 02 04 05 A1A2A3A4A5"), 0x9000);
    CHECK_EQ_U(card.sel.record, 0);
    CHECK_EQ_U(run_hex("00 DC 02 04 04 A1A2A3A4"), 0x6700);
    CHECK_EQ_U(run_hex("00 DC 02 04 06 A1A2A3A4A5A6"), 0x6700);
    CHECK_EQ_U(run_hex("00 DC 03 04 05 A1A2A3A4A5"), 0x6A83);
    CHECK_EQ_U(run_hex("00 DC 00 04 05 A1A2A3A4A5"), 0x6A83); /* current, and there is none */
    /* Next and previous on a file of two records. */
    CHECK_EQ_U(run_hex("00 DC 00 02 05 B1B1B1B1B1"), 0x9000);
    CHECK_EQ_U(card.sel.record, 1);
    CHECK_EQ_U(run_hex("00 DC 00 04 05 B2B2B2B2B2"), 0x9000); /* current */
    CHECK_EQ_U(run_hex("00 DC 00 03 05 00000000 00"), 0x6A83); /* previous at the first */
    CHECK_EQ_U(run_hex("00 DC 00 02 05 C1C1C1C1C1"), 0x9000);
    CHECK_EQ_U(card.sel.record, 2);
    CHECK_EQ_U(run_hex("00 DC 00 02 05 00000000 00"), 0x6A83); /* next at the last */
    CHECK_EQ_U(card.sel.record, 2);
    CHECK_EQ_U(run_hex("00 B2 01 04 05"), 0x9000);
    CHECK(data_is("B2 B2 B2 B2 B2"));
    CHECK_EQ_U(run_hex("00 B2 02 04 05"), 0x9000);
    CHECK(data_is("C1 C1 C1 C1 C1"));
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F3B"), 0x9000);
    CHECK_EQ_U(run_hex("00 DC 00 03 05 D2D2D2D2D2"), 0x9000); /* previous with no pointer: the last */
    CHECK_EQ_U(card.sel.record, 2);
    /* Parameters. */
    CHECK_EQ_U(run_hex("00 DC 01 02 05 0000000000"), 0x6A86);
    CHECK_EQ_U(run_hex("00 DC 01 00 05 0000000000"), 0x6A86);
    CHECK_EQ_U(run_hex("00 DC 01 FC 05 0000000000"), 0x6A86);
    /* The same content under its other name: DF.TELECOM has no PIN 2, so its rule cannot be met there. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7F10 6F3B"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 02 04 05"), 0x9000);
    CHECK(data_is("D2 D2 D2 D2 D2"));
    CHECK_EQ_U(run_hex("00 DC 01 04 05 0000000000"), 0x6982);
    /* A transparent file has no records. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 2F05"), 0x9000);
    CHECK_EQ_U(run_hex("00 DC 01 04 05 0000000000"), 0x6981);

    /* A cyclic file: only PREVIOUS, which takes the oldest record and makes it number 1. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7FFF 6F0C"), 0x9000);
    CHECK_EQ_U(run_hex("00 DC 01 04 04 0A0A0A0A"), 0x6981);
    CHECK_EQ_U(run_hex("00 DC 00 02 04 0A0A0A0A"), 0x6981);
    CHECK_EQ_U(run_hex("00 DC 00 03 03 0A0A0A"), 0x6700);
    CHECK_EQ_U(run_hex("00 DC 00 03 04 0A0A0A0A"), 0x9000);
    CHECK_EQ_U(card.sel.record, 1);
    CHECK_EQ_U(run_hex("00 B2 00 04 04"), 0x9000);
    CHECK(data_is("0A 0A 0A 0A"));
    CHECK_EQ_U(run_hex("00 B2 02 04 04"), 0x9000);
    CHECK(data_is("01 01 01 01")); /* what was the newest is the second now */
    CHECK_EQ_U(run_hex("00 B2 03 04 04"), 0x9000);
    CHECK(data_is("02 02 02 02")); /* and '03', the oldest, is gone */
    CHECK_EQ_U(run_hex("00 DC 00 03 04 0B0B0B0B"), 0x9000);
    CHECK_EQ_U(run_hex("00 DC 00 03 04 0C0C0C0C"), 0x9000);
    CHECK_EQ_U(run_hex("00 DC 00 03 04 0D0D0D0D"), 0x9000); /* once round the ring */
    CHECK_EQ_U(run_hex("00 B2 01 04 04"), 0x9000);
    CHECK(data_is("0D 0D 0D 0D"));
    CHECK_EQ_U(run_hex("00 B2 03 04 04"), 0x9000);
    CHECK(data_is("0B 0B 0B 0B"));
    /* The numbering is in the storage: it is the same after a power cycle. */
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0C"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 02 04 04"), 0x9000);
    CHECK(data_is("0C 0C 0C 0C"));
}

void test_security(void)
{
    test_rules();
    test_access_on_files();
    test_verify_and_unblock();
    test_change_disable_enable();
    test_update_binary();
    test_update_record();
}
