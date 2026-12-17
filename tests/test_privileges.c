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
 * UrdOS tests: the privileges of a security domain (core/include/urdos/privilege.h, core/src/sd_privilege.c).
 *
 * The tables are transcribed a second time here from the pages, as they print them: GPCS v2.4 Tables 11-7 to 11-9
 * (page 160) bit by bit, b8 first; the UICC Configuration v2.0 Table 3-1 (page 10) row by row in its order; and held to
 * the header's table row by row. The rules of urdos_privileges_check are written a second time from their texts (the
 * model below: SGP.02 v4.2 Annex C, UICC Configuration v2.0 clause 3.1.1 and Table 3-2, GPCS v2.4 clauses 6.6.1 and
 * 6.6.2, CIC v2.1 clause 5.8.4.4) and the two are compared on every value of the three octets for every kind.
 */
#include <string.h>

#include "check.h"
#include "urdos/privilege.h"

/* Tables 11-7 to 11-9 as printed: the byte, b8 to b1 ('1' set, '0' clear, '-' any), the meaning, the number. */
static const struct {
    unsigned byte;
    const char *bits;
    const char *meaning;
    unsigned number;
} PRINTED[] = {
    { 1u, "1-------", "Security Domain", 0u },
    { 1u, "11-----0", "DAP Verification", 1u },
    { 1u, "1-1-----", "Delegated Management", 2u },
    { 1u, "---1----", "Card Lock", 3u },
    { 1u, "----1---", "Card Terminate", 4u },
    { 1u, "-----1--", "Card Reset", 5u },
    { 1u, "------1-", "CVM Management", 6u },
    { 1u, "11-----1", "Mandated DAP Verification", 7u },
    { 2u, "1-------", "Trusted Path", 8u },
    { 2u, "-1------", "Authorized Management", 9u },
    { 2u, "--1-----", "Token Management", 10u },
    { 2u, "---1----", "Global Delete", 11u },
    { 2u, "----1---", "Global Lock", 12u },
    { 2u, "-----1--", "Global Registry", 13u },
    { 2u, "------1-", "Final Application", 14u },
    { 2u, "-------1", "Global Service", 15u },
    { 3u, "1-------", "Receipt Generation", 16u },
    { 3u, "-1------", "Ciphered Load File Data Block", 17u },
    { 3u, "--1-----", "Contactless Activation", 18u },
    { 3u, "---1----", "Contactless Self-Activation", 19u },
    { 3u, "----1---", "Privacy Trusted", 20u },
    { 3u, "-----1--", "Self-Removal", 21u },
};
/* Table 11-9's last row: "- - - - - - X X  RFU". */
#define PRINTED_RFU_BYTE 3u
#define PRINTED_RFU_BITS 0x03u

/* UICC Configuration v2.0 Table 3-1, its 20 rows in order (privileges 0 to 19), the MOC column. */
static const struct {
    const char *privilege;
    urdos_privilege_moc moc;
} TABLE_3_1[] = {
    { "Security Domain", URDOS_PRIV_MOC_M },
    { "DAP Verification", URDOS_PRIV_MOC_M },
    { "Delegated Management", URDOS_PRIV_MOC_C1 },
    { "Card Lock", URDOS_PRIV_MOC_M },
    { "Card Terminate", URDOS_PRIV_MOC_M },
    { "Card Reset", URDOS_PRIV_MOC_M },
    { "CVM Management", URDOS_PRIV_MOC_M },
    { "Mandated DAP Verification", URDOS_PRIV_MOC_M },
    { "Trusted Path", URDOS_PRIV_MOC_M },
    { "Authorized Management", URDOS_PRIV_MOC_M },
    { "Token Verification", URDOS_PRIV_MOC_C1 },
    { "Global Delete", URDOS_PRIV_MOC_M },
    { "Global Lock", URDOS_PRIV_MOC_M },
    { "Global Registry", URDOS_PRIV_MOC_M },
    { "Final Application", URDOS_PRIV_MOC_M },
    { "Global Service", URDOS_PRIV_MOC_O },
    { "Receipt Generation", URDOS_PRIV_MOC_C1 },
    { "Ciphered Load File Data Block", URDOS_PRIV_MOC_M },
    { "Contactless Activation", URDOS_PRIV_MOC_C2 },
    { "Contactless Self Activation", URDOS_PRIV_MOC_C2 },
};

/* The card's state of each privilege, by number: E, N or G (enforced, not supported). */
static const char STATES[] = "EEEEEEEEEEEEEEEGEENNNE";
/* Of the enforced: L its own function consulted now, S only a condition beside it; '-' the others. */
static const char NOW[] = "LLLLLSSLLLLLLLL-LL---L";
/* What a later gate owes it: 5 G5, 9 G9, '-' nothing. */
static const char OWED[] = "-----59-5---55-9------";

static uint32_t bit_of(unsigned byte, const char *bits, char which)
{
    uint32_t mask = 0u;
    unsigned b;

    for (b = 0u; b < 8u; b++) {
        if (bits[b] == which) {
            mask |= URDOS_PRIV_BIT(byte - 1u, 0x80u >> b);
        }
    }
    return mask;
}

/* The privileges a printed row names besides its own: Table 11-7 codes DAP, Delegated and Mandated DAP with b8 (and b7). */
static void test_privileges_table(void)
{
    uint32_t seen = 0u;
    size_t i;

    CHECK_EQ_U(sizeof(PRINTED) / sizeof(PRINTED[0]), URDOS_PRIVILEGE_COUNT);
    for (i = 0u; i < sizeof(PRINTED) / sizeof(PRINTED[0]); i++) {
        urdos_privilege_info info;
        uint32_t mask;
        uint32_t ones = bit_of(PRINTED[i].byte, PRINTED[i].bits, '1');
        uint32_t zeros = bit_of(PRINTED[i].byte, PRINTED[i].bits, '0');
        unsigned n = PRINTED[i].number;

        memset(&info, 0, sizeof(info));
        CHECK(urdos_privilege_row(n, &info));
        mask = info.mask;
        /* The row's own bit is one of the printed '1's, and the others are privileges it needs. */
        CHECK((ones & mask) == mask);
        CHECK(((ones & ~mask) & ~urdos_privilege_needs(mask)) == 0u);
        CHECK(((uint32_t)mask & (uint32_t)(mask - 1u)) == 0u);
        CHECK((seen & mask) == 0u);
        seen |= mask;
        /* The one '0' printed: DAP Verification's b1, which is Mandated DAP Verification's own bit. */
        CHECK_EQ_U(zeros, (PRINTED[i].number == 1u) ? (uint32_t)URDOS_PRIV_MANDATED_DAP_VERIFICATION : 0u);
        CHECK_EQ_U(info.moc, (n < 20u) ? TABLE_3_1[n].moc : URDOS_PRIV_MOC_NONE);
        CHECK_EQ_U(info.state, STATES[n] == 'E' ? URDOS_PRIV_ENFORCED : STATES[n] == 'N' ? URDOS_PRIV_NOT_SUPPORTED : URDOS_PRIV_WAITS_G5);
        CHECK_EQ_U(info.now, NOW[n] == 'L' ? URDOS_PRIV_NOW_LIVE : NOW[n] == 'S' ? URDOS_PRIV_NOW_SIDE : URDOS_PRIV_NOW_NONE);
        CHECK_EQ_U(info.owed, OWED[n] == '5' ? URDOS_PRIV_OWES_G5 : OWED[n] == '9' ? URDOS_PRIV_OWES_G9 : URDOS_PRIV_OWES_NOTHING);
        /* What is consulted now is said of the enforced alone; a waiting one is owed to a gate, a lacking one to none. */
        CHECK((info.state == URDOS_PRIV_ENFORCED) == (info.now != URDOS_PRIV_NOW_NONE));
        CHECK(info.state != URDOS_PRIV_WAITS_G5 || info.owed != URDOS_PRIV_OWES_NOTHING);
        CHECK(info.state != URDOS_PRIV_NOT_SUPPORTED || info.owed == URDOS_PRIV_OWES_NOTHING);
    }
    CHECK_EQ_U((uint32_t)URDOS_PRIV_RFU, URDOS_PRIV_BIT(PRINTED_RFU_BYTE - 1u, PRINTED_RFU_BITS));
    /* Every bit of the three octets is a privilege or RFU, once. */
    CHECK_EQ_U(seen | (uint32_t)URDOS_PRIV_RFU, 0xFFFFFFu);
    CHECK_EQ_U(seen & (uint32_t)URDOS_PRIV_RFU, 0u);
    CHECK_EQ_U(sizeof(TABLE_3_1) / sizeof(TABLE_3_1[0]), 20u);
    CHECK_EQ_U(strlen(STATES), URDOS_PRIVILEGE_COUNT);
    CHECK_EQ_U(strlen(NOW), URDOS_PRIVILEGE_COUNT);
    CHECK_EQ_U(strlen(OWED), URDOS_PRIVILEGE_COUNT);
    {
        urdos_privilege_info info;
        unsigned live = 0u, side = 0u;

        CHECK(!urdos_privilege_row(22u, &info));
        CHECK(!urdos_privilege_row(0xFFFFFFFFu, &info));
        for (unsigned n = 0u; n < URDOS_PRIVILEGE_COUNT; n++) {
            CHECK(urdos_privilege_row(n, &info));
            live += info.now == URDOS_PRIV_NOW_LIVE;
            side += info.now == URDOS_PRIV_NOW_SIDE;
        }
        /*
         * Of 18 privileges enforced (Global Delete, Self-Removal by DELETE, Delegated Management and
         * Ciphered Load File Data Block among them), 16 live (DAP, Mandated DAP, Token Verification,
         * Receipt Generation among them), 2 by a condition beside it (Card Reset, CVM Management).
         */
        CHECK(live == 16u && side == 2u);
    }
    /* Table 3-1 counts 14 mandatory, 3 C1, 2 C2, 1 optional. */
    {
        unsigned m = 0u, c1 = 0u, c2 = 0u, o = 0u;

        for (i = 0u; i < 20u; i++) {
            m += TABLE_3_1[i].moc == URDOS_PRIV_MOC_M;
            c1 += TABLE_3_1[i].moc == URDOS_PRIV_MOC_C1;
            c2 += TABLE_3_1[i].moc == URDOS_PRIV_MOC_C2;
            o += TABLE_3_1[i].moc == URDOS_PRIV_MOC_O;
        }
        CHECK(m == 14u && c1 == 3u && c2 == 2u && o == 1u);
    }
    CHECK_EQ_U(URDOS_PRIV_UNIQUE_IN_PROFILE, (uint32_t)URDOS_PRIV_CARD_RESET | (uint32_t)URDOS_PRIV_CVM_MANAGEMENT |
                                                 (uint32_t)URDOS_PRIV_MANDATED_DAP_VERIFICATION | (uint32_t)URDOS_PRIV_CONTACTLESS_ACTIVATION);
}

/* ---- the second implementation of the rules, from their texts ---- */

#define P(name) ((uint32_t)URDOS_PRIV_##name)

static urdos_privilege_verdict model(urdos_privilege_kind kind, uint32_t v, uint32_t *unsupported)
{
    /* Table 6-1's "shall also be set", Table 11-7's b8 (and b7), CIC v2.1 5.8.4.4's "reserved for Security Domains". */
    static const uint32_t needs_sd = P(DAP_VERIFICATION) | P(DELEGATED_MANAGEMENT) | P(MANDATED_DAP_VERIFICATION) | P(AUTHORIZED_MANAGEMENT) |
                                     P(SELF_REMOVAL) | P(TOKEN_VERIFICATION) | P(RECEIPT_GENERATION) | P(GLOBAL_DELETE) | P(GLOBAL_LOCK) |
                                     P(CIPHERED_LOAD_FILE_DATA_BLOCK);
    /* Delegated Management supported. */
    uint32_t lacking = P(CONTACTLESS_ACTIVATION) | P(CONTACTLESS_SELF_ACTIVATION) | P(PRIVACY_TRUSTED);

    *unsupported = 0u;
    if ((v & 0x000003u) != 0u) {
        return URDOS_PRIV_RFU_SET;
    }
    /* An applet instance holds no Security Domain privilege (CIC v2.1 clause 5.8.4.4: it would make it a domain). */
    if (kind == URDOS_PRIV_KIND_APPLICATION) {
        if ((v & P(SECURITY_DOMAIN)) != 0u) {
            return URDOS_PRIV_FORBIDDEN;
        }
    /* UICC Configuration v2.0 Table 3-2: Security Domain and Trusted Path "M" in the ISD and the SSD column. */
    } else if ((v & P(SECURITY_DOMAIN)) == 0u || (v & P(TRUSTED_PATH)) == 0u) {
        return URDOS_PRIV_MISSING;
    }
    /* SGP.02 v4.3 Table 233, the MNO-SD's ticks: Authorized Management, and the "**" ones (CVM Management, Global
     * Delete, Global Lock, Global Registry) of a card that claims the UICC Configuration. */
    if (kind == URDOS_PRIV_KIND_MNO_SD && ((v & P(AUTHORIZED_MANAGEMENT)) == 0u || (v & P(CVM_MANAGEMENT)) == 0u ||
                                           (v & P(GLOBAL_DELETE)) == 0u || (v & P(GLOBAL_LOCK)) == 0u || (v & P(GLOBAL_REGISTRY)) == 0u)) {
        return URDOS_PRIV_MISSING;
    }
    if (((v & needs_sd) != 0u && (v & P(SECURITY_DOMAIN)) == 0u) ||
        ((v & P(MANDATED_DAP_VERIFICATION)) != 0u && (v & P(DAP_VERIFICATION)) == 0u) ||
        ((v & (P(TOKEN_VERIFICATION) | P(RECEIPT_GENERATION))) != 0u && (v & P(AUTHORIZED_MANAGEMENT)) == 0u)) {
        return URDOS_PRIV_INCOMPLETE;
    }
    if ((v & P(DELEGATED_MANAGEMENT)) != 0u && (v & (P(AUTHORIZED_MANAGEMENT) | P(TOKEN_VERIFICATION) | P(RECEIPT_GENERATION))) != 0u) {
        return URDOS_PRIV_EXCLUSIVE;
    }
    if ((v & (P(CARD_LOCK) | P(CARD_TERMINATE) | P(FINAL_APPLICATION))) != 0u ||
        (kind == URDOS_PRIV_KIND_MNO_SD && (v & (P(DELEGATED_MANAGEMENT) | P(CONTACTLESS_ACTIVATION) | P(CONTACTLESS_SELF_ACTIVATION))) != 0u)) {
        return URDOS_PRIV_FORBIDDEN;
    }
    if ((v & lacking) != 0u) {
        *unsupported = v & lacking;
        return URDOS_PRIV_UNSUPPORTED;
    }
    return URDOS_PRIV_OK;
}

static void test_privileges_every_value(void)
{
    static const urdos_privilege_kind kinds[4] = { URDOS_PRIV_KIND_MNO_SD, URDOS_PRIV_KIND_SSD, URDOS_PRIV_KIND_ISD_A, URDOS_PRIV_KIND_APPLICATION };
    unsigned k;

    for (k = 0u; k < 4u; k++) {
        unsigned long differ = 0u;
        unsigned long verdicts[URDOS_PRIV_UNSUPPORTED + 1] = { 0u };
        uint32_t v;

        for (v = 0u; v <= 0xFFFFFFu; v++) {
            uint8_t octets[3] = { (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
            uint32_t want_unsupported = 0u;
            uint32_t got_unsupported = 0xFFFFFFFFu;
            urdos_privilege_verdict want = model(kinds[k], v, &want_unsupported);
            urdos_privilege_verdict got = urdos_privileges_check(kinds[k], octets, &got_unsupported);

            if (got != want || got_unsupported != want_unsupported || urdos_privileges_check(kinds[k], octets, NULL) != want) {
                differ++;
            }
            if ((unsigned)want <= (unsigned)URDOS_PRIV_UNSUPPORTED) {
                verdicts[want]++;
            }
        }
        CHECK_EQ_U(differ, 0u);
        /* Every verdict is reached for every kind (FORBIDDEN by Card Lock if by nothing else). */
        for (unsigned w = 0u; w <= (unsigned)URDOS_PRIV_UNSUPPORTED; w++) {
            /*
             * An applet has no privilege it must hold (MISSING is the domains' alone), and Delegated Management needs the
             * Security Domain privilege it may not have, so it is INCOMPLETE before it could be EXCLUSIVE.
             */
            CHECK(verdicts[w] > 0u || (kinds[k] == URDOS_PRIV_KIND_APPLICATION && (w == (unsigned)URDOS_PRIV_MISSING || w == (unsigned)URDOS_PRIV_EXCLUSIVE)));
        }
    }
}

static urdos_privilege_verdict check_hex(urdos_privilege_kind kind, uint8_t b1, uint8_t b2, uint8_t b3, uint32_t *unsupported)
{
    uint8_t octets[3] = { b1, b2, b3 };

    return urdos_privileges_check(kind, octets, unsupported);
}

/* The values the corpora carry, and one of each verdict by name. */
static void test_privileges_named(void)
{
    uint32_t u = 0u;
    uint8_t isd_a[3] = URDOS_PRIV_ISD_A;

    /* TCA v3.4.1 pages 132, 133, 137 and the test specification's SSD-7 (page 290): taken. */
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_MNO_SD, 0x82u, 0xDCu, 0x00u, &u), URDOS_PRIV_OK);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_MNO_SD, 0x82u, 0xFCu, 0x80u, &u), URDOS_PRIV_OK);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x80u, 0x80u, 0x00u, &u), URDOS_PRIV_OK);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x80u, 0xC0u, 0x00u, &u), URDOS_PRIV_OK);
    /* The ISD-A's: taken for its kind. */
    CHECK_EQ_U(urdos_privileges_check(URDOS_PRIV_KIND_ISD_A, isd_a, &u), URDOS_PRIV_OK);
    CHECK(isd_a[0] == 0x80u && isd_a[1] == 0xC0u && isd_a[2] == 0x00u);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x80u, 0x80u, 0x01u, &u), URDOS_PRIV_RFU_SET);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x80u, 0x00u, 0x00u, &u), URDOS_PRIV_MISSING);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x00u, 0x80u, 0x00u, &u), URDOS_PRIV_MISSING);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x81u, 0x80u, 0x00u, &u), URDOS_PRIV_INCOMPLETE);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0xC1u, 0x80u, 0x00u, &u), URDOS_PRIV_OK);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x80u, 0xA0u, 0x00u, &u), URDOS_PRIV_INCOMPLETE);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x80u, 0x80u, 0x80u, &u), URDOS_PRIV_INCOMPLETE);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0xA0u, 0xC0u, 0x00u, &u), URDOS_PRIV_EXCLUSIVE);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x90u, 0x80u, 0x00u, &u), URDOS_PRIV_FORBIDDEN);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x88u, 0x80u, 0x00u, &u), URDOS_PRIV_FORBIDDEN);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_ISD_A, 0x80u, 0x82u, 0x00u, &u), URDOS_PRIV_FORBIDDEN);
    /* Table 233: an MNO-SD without the ticks is missing them; with them, a black cell is forbidden. */
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_MNO_SD, 0xA0u, 0x80u, 0x00u, &u), URDOS_PRIV_MISSING);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_MNO_SD, 0x82u, 0xDCu, 0x00u, &u), URDOS_PRIV_OK);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_MNO_SD, 0x82u, 0xFCu, 0x80u, &u), URDOS_PRIV_OK);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_MNO_SD, 0x82u, 0xCCu, 0x00u, &u), URDOS_PRIV_MISSING);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_MNO_SD, 0x80u, 0xDCu, 0x00u, &u), URDOS_PRIV_MISSING);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_MNO_SD, 0x82u, 0xDCu, 0x20u, &u), URDOS_PRIV_FORBIDDEN);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_MNO_SD, 0x82u, 0xDCu, 0x10u, &u), URDOS_PRIV_FORBIDDEN);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x80u, 0x80u, 0x20u, &u), URDOS_PRIV_UNSUPPORTED);
    /* Delegated Management is supported; with Authorized Management beside it, exclusive. */
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0xA0u, 0x80u, 0x00u, &u), URDOS_PRIV_OK);
    CHECK_EQ_U(u, 0u);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0xA0u, 0xC0u, 0x00u, &u), URDOS_PRIV_EXCLUSIVE);
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x80u, 0x80u, 0x3Cu, &u), URDOS_PRIV_UNSUPPORTED);
    CHECK_EQ_U(u, 0x38u); /* Self-Removal (0x04) is built */
    /* An unsupported privilege that is also forbidden or malformed is answered for the latter. */
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x90u, 0x80u, 0x20u, &u), URDOS_PRIV_FORBIDDEN);
    CHECK_EQ_U(u, 0u);
    /* What the WAITS_G5 rows need: Global Delete, Global Service, Ciphered Load File Data Block taken. */
    CHECK_EQ_U(check_hex(URDOS_PRIV_KIND_SSD, 0x80u, 0x91u, 0x40u, &u), URDOS_PRIV_OK);
    CHECK(urdos_privilege_held((const uint8_t[3]){ 0x82u, 0xDCu, 0x00u }, (uint32_t)URDOS_PRIV_GLOBAL_REGISTRY | (uint32_t)URDOS_PRIV_TRUSTED_PATH));
    CHECK(!urdos_privilege_held((const uint8_t[3]){ 0x82u, 0xDCu, 0x00u }, (uint32_t)URDOS_PRIV_RECEIPT_GENERATION));
    /* A mask held in part is not held. */
    CHECK(!urdos_privilege_held((const uint8_t[3]){ 0x80u, 0x00u, 0x00u }, (uint32_t)URDOS_PRIV_SECURITY_DOMAIN | (uint32_t)URDOS_PRIV_TRUSTED_PATH));
    CHECK_EQ_U(urdos_privileges_value((const uint8_t[3]){ 0x12u, 0x34u, 0x56u }), 0x123456u);
}

/* GPCS v2.4 Table 6-2 (page 80), privileges 8 to 21, the ISD and SSD columns as printed; then the one-octet extension. */
static void test_privileges_extend(void)
{
    static const struct {
        unsigned number;
        bool isd;
        bool ssd;
    } TABLE_6_2[] = {
        { 8u, true, true }, { 9u, true, false }, { 10u, true, false }, { 11u, true, false }, { 12u, true, false },
        { 13u, true, false }, { 14u, true, false }, { 15u, false, false }, { 16u, true, false }, { 17u, false, false },
        { 18u, false, false }, { 19u, false, false }, { 20u, false, false }, { 21u, false, false },
    };
    uint32_t isd = 0u;
    uint32_t ssd = 0u;
    size_t i;
    unsigned first;

    for (i = 0u; i < sizeof(TABLE_6_2) / sizeof(TABLE_6_2[0]); i++) {
        urdos_privilege_info info;

        memset(&info, 0, sizeof(info));
        CHECK(urdos_privilege_row(TABLE_6_2[i].number, &info));
        isd |= TABLE_6_2[i].isd ? info.mask : 0u;
        ssd |= TABLE_6_2[i].ssd ? info.mask : 0u;
    }
    /* Final Application left out of the MNO-SD's (SGP.02 v4.2 Annex C). */
    isd &= ~(uint32_t)URDOS_PRIV_FINAL_APPLICATION;
    for (first = 0u; first <= 0xFFu; first++) {
        uint8_t out[3] = { 0xEEu, 0xEEu, 0xEEu };

        urdos_privileges_extend(URDOS_PRIV_KIND_MNO_SD, (uint8_t)first, out);
        CHECK(urdos_privileges_value(out) == (((uint32_t)first << 16) | isd));
        urdos_privileges_extend(URDOS_PRIV_KIND_SSD, (uint8_t)first, out);
        CHECK(urdos_privileges_value(out) == (((uint32_t)first << 16) | ssd));
        urdos_privileges_extend(URDOS_PRIV_KIND_ISD_A, (uint8_t)first, out);
        CHECK(urdos_privileges_value(out) == (((uint32_t)first << 16) | ssd));
    }
    /* '82' for the MNO-SD is the TCA v3.4.1 "compliant UICC Configuration" example (page 133), '80' for an SSD its SSD (page 137). */
    {
        uint8_t out[3];

        urdos_privileges_extend(URDOS_PRIV_KIND_MNO_SD, 0x82u, out);
        CHECK(out[0] == 0x82u && out[1] == 0xFCu && out[2] == 0x80u);
        urdos_privileges_extend(URDOS_PRIV_KIND_SSD, 0x80u, out);
        CHECK(out[0] == 0x80u && out[1] == 0x80u && out[2] == 0x00u);
    }
}

void test_privileges(void)
{
    test_privileges_table();
    test_privileges_named();
    test_privileges_extend();
    test_privileges_every_value();
}
