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
 * UrdOS tests: GET STATUS and SET STATUS of a profile's security domain (core/src/sd_status.c).
 *
 * The outside reference is pySim's GlobalPlatform code (tools/vectors/sd_status.py): its get_status() loop built the
 * GET STATUS commands, the next occurrences after '63 10' included, and its set_status() the SET STATUS commands; the
 * expected 'E3' entries were encoded from a model of the test image with pySim's data objects and read back by its
 * GpRegistryRelatedData (tests/vectors/sd_status.inc). What pySim cannot build is built here from the pages: every P1
 * and P2 of GPCS v2.4 Tables 11-33, 11-34 and 11-86 as CIC v2.1 clauses 5.6.2 and 5.13.2 narrow them, Table 11-35b
 * whole against this file's own transcription, the data fields that are not well formed, the receivers, the levels,
 * the storage.
 */
#include <string.h>

#include "check.h"
#include "internal.h"
#include "sd_status_check.h"
#include "support.h"
#include "urdos/sd.h"
#include "urdos/scp03.h"

#include "vectors/sd_status.inc"

#define IMAGE (TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS)
#define AUTHENTICATED (URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC)
#define SSD_1 "A000000151000001"
#define SSD_2 "A000000151000002"
#define SSD_3 "A000000151000003"
/* The entry of a supplementary domain with no tag list: '4F', '9F70', 'C5' and the SCP Registry Data 'EA' with no menu entry. */
#define ENTRY(aid, lcs) "E317" "4F08" aid "9F7001" lcs "C503800000" "EA028000"

static uint8_t answer[URDOS_RESPONSE_MAX];
static uint16_t answer_len;

static urdos_sd_call call_of(uint8_t domain, uint8_t level, uint16_t room)
{
    urdos_sd_call call;

    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP03;
    call.domain = domain;
    call.key_domain = 0u;
    call.key_version = 0x30u;
    call.level = level;
    call.response_room = room;
    return call;
}

/* A command APDU as hex: CLA INS P1 P2, then Lc and the data when there are more octets; a last octet beyond Lc is Le. */
static urdos_sw send(bool get, uint8_t domain, uint8_t level, uint16_t room, const char *hex)
{
    static uint8_t apdu[300];
    size_t len = hex_bytes(hex, apdu, sizeof(apdu));
    urdos_sd_call call = call_of(domain, level, room);
    urdos_command cmd;
    urdos_response resp;
    urdos_sw sw;

    memset(&cmd, 0, sizeof(cmd));
    CHECK(len >= 4u);
    cmd.cla = apdu[0];
    cmd.ins = apdu[1];
    cmd.p1 = apdu[2];
    cmd.p2 = apdu[3];
    if (len > 4u) {
        cmd.has_p3 = true;
        cmd.p3 = apdu[4];
        cmd.data_len = (len > 5u) ? apdu[4] : 0u;
        cmd.data = (cmd.data_len > 0u) ? &apdu[5] : NULL;
        CHECK(5u + cmd.data_len <= len);
    }
    memset(answer, 0xA5, sizeof(answer));
    resp.buf = answer;
    resp.len = 0xFFFFu;
    sw = get ? urdos_sd_get_status(&card, &call, &cmd, &resp) : urdos_sd_set_status(&card, &call, &cmd, &resp);
    answer_len = resp.len;
    CHECK(resp.len <= room || resp.len == 0u);
    return sw;
}

static urdos_sw get(uint8_t domain, uint16_t room, const char *hex)
{
    return send(true, domain, AUTHENTICATED, room, hex);
}

static urdos_sw set(uint8_t domain, const char *hex)
{
    urdos_sw sw;

    test_work_begins();
    sw = send(false, domain, AUTHENTICATED, URDOS_RESPONSE_MAX, hex);
    test_work_ends();
    CHECK_EQ_U(answer_len, 0u);
    return sw;
}

static bool answer_is(const char *hex)
{
    uint8_t want[URDOS_RESPONSE_MAX];
    size_t n = hex_bytes(hex, want, sizeof(want));

    return n == answer_len && memcmp(want, answer, n) == 0;
}

static uint8_t state_of(uint8_t index)
{
    urdos_sd sd;

    CHECK(urdos_sd_read(card.fs, index, &sd));
    return sd.life_cycle;
}

static void state_is_set(uint8_t index, uint8_t life_cycle)
{
    test_work_begins();
    CHECK(urdos_sd_life_cycle_write(card.fs, index, life_cycle));
    test_work_ends();
}

/* The privileges of a domain changed on the storage, for a test only: octets 17 to 19 of its object (core/src/sd.c). */
static void privileges_set(uint8_t index, const uint8_t privileges[3])
{
    urdos_object object = urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_SD, urdos_fs_mf(card.fs), index);

    test_work_begins();
    CHECK(object != URDOS_OBJECT_NONE && urdos_fs_object_write(card.fs, object, 17u, privileges, 3u));
    test_work_ends();
}

/* A domain more in the image: AID 'A0 00 00 01 51 00 00 0n' with these privileges, SELECTABLE. */
static void domain_added(uint8_t index, uint8_t priv1, uint8_t priv2, uint8_t priv3)
{
    urdos_sd sd;

    memset(&sd, 0, sizeof(sd));
    sd.aid_len = 8u;
    CHECK_EQ_U(hex_bytes("A000000151000000", sd.aid, sizeof(sd.aid)), 8u);
    sd.aid[7] = index;
    sd.privileges[0] = priv1;
    sd.privileges[1] = priv2;
    sd.privileges[2] = priv3;
    sd.life_cycle = 0x07u;
    test_work_begins();
    CHECK_EQ_U(urdos_sd_create(card.fs, index, &sd), URDOS_FS_OK);
    test_work_ends();
}

/* Keys '01' to `last` of an AES key set of version '31' for a domain. */
static void keys_added(uint8_t index, uint8_t last)
{
    urdos_sd_key key;
    uint8_t id;

    memset(&key, 0, sizeof(key));
    key.type = URDOS_SD_AES_TYPE;
    key.len = 16u;
    test_work_begins();
    for (id = 1u; id <= last; id++) {
        memset(key.data, id, key.len);
        CHECK_EQ_U(urdos_sd_key_put(card.fs, index, 0x31u, id, &key, NULL), URDOS_FS_OK);
    }
    test_work_ends();
}

/* ---- pySim's commands and the responses its data objects make ---- */

static void test_sd_status_pysim_get(void)
{
    unsigned rows = 0u;

#define ROW(first, name, receiver, room, command, response, sw)                \
    do {                                                                       \
        urdos_sw got;                                                          \
        if (first) {                                                           \
            fresh_with(IMAGE);                                                 \
        }                                                                      \
        got = get((uint8_t)(receiver), (uint16_t)(room), command);             \
        CHECK_EQ_U(got, sw);                                                   \
        if (got != (sw) || !answer_is(response)) {                             \
            URDOS_TEST_FAIL("FAILED %s:%d: GET STATUS vector \"%s\"\n", __FILE__, __LINE__, name); \
        }                                                                      \
        rows++;                                                                \
    } while (0);
    SD_STATUS_GET_VECTORS(ROW)
#undef ROW
    CHECK_EQ_U(rows, 23u);
}

static void test_sd_status_pysim_set(void)
{
    unsigned rows = 0u;

    fresh_with(IMAGE);
#define ROW(name, receiver, command, sw, index, after)                         \
    do {                                                                       \
        urdos_sw got = set((uint8_t)(receiver), command);                      \
        CHECK_EQ_U(got, sw);                                                   \
        CHECK_EQ_U(state_of((uint8_t)(index)), after);                         \
        if (got != (sw)) {                                                     \
            URDOS_TEST_FAIL("FAILED %s:%d: SET STATUS vector \"%s\"\n", __FILE__, __LINE__, name); \
        }                                                                      \
        rows++;                                                                \
    } while (0);
    SD_STATUS_SET_VECTORS(ROW)
#undef ROW
    CHECK_EQ_U(rows, 13u);
    /* What a GET STATUS sees after them: the states written. */
    CHECK_EQ_U(get(0u, 256u, "80F24002024F0000"), 0x9000u);
    CHECK(answer_is(ENTRY(SSD_1, "87") ENTRY(SSD_2, "0F") ENTRY(SSD_3, "83")));
}

/* ---- GET STATUS from the pages ---- */

/* Table 11-33 with clause 11.1 (b2 and b1 RFU, ignored) and CIC v2.1 clause 5.6.2.1: every value of P1. */
static void test_sd_status_get_p1(void)
{
    unsigned p1;
    char hex[32];

    fresh_with(IMAGE);
    for (p1 = 0u; p1 <= 0xFFu; p1++) {
        unsigned subset = p1 & 0xFCu;
        unsigned bits = subset & 0xF0u;
        /*
         * A53: several of b8 to b5 are one GET STATUS of several subsets (the domains' answer when b8 or b7 is among
         * them, none of this image's load files otherwise); b4 or b3 with any other, and b3 alone, '6A86'. b4 alone (P1
         * '08', the load files Logically Deleted with References) is an empty list: '6A88' (CIC v2.1 clause 5.6.2.1).
         */
        unsigned want = (subset == 0x08u)                         ? 0x6A88u
                        : ((subset & 0x0Cu) != 0u || bits == 0u) ? 0x6A86u
                        : ((bits & 0xC0u) != 0u)                 ? 0x9000u
                                                                 : 0x6A88u;

        (void)snprintf(hex, sizeof(hex), "80F2%02X02024F0000", p1);
        CHECK_EQ_U(get(0u, 256u, hex), want);
        if (want != 0x9000u) {
            CHECK_EQ_U(answer_len, 0u);
        }
    }
    CHECK_EQ_U(get(0u, 256u, "80F28102024F0000"), 0x9000u);
    CHECK(answer_is("E3174F08" TEST_MNO_SD "9F70010FC50382DC00EA028000"));
}

/*
 * A53: a GET STATUS of several subsets (GPCS v2.4 clause 11.4.2.1, "implementation dependent";
 * TS 103 481 v16.6 option O_P1_ADD_COM): the ISD's entry first, then the domains'; the next
 * occurrence across them; the ISD's subset for the ISD or Global Registry alone; a tag of the
 * tag list that no subset of P1 has '6A80', each entry with the tags its own subset has.
 */
static void test_sd_status_get_several(void)
{
    size_t first;

    fresh_with(IMAGE);
    CHECK_EQ_U(get(0u, 256u, "80F2C002024F0000"), 0x9000u);
    CHECK(answer_len > 25u && memcmp(answer, "\xE3\x17\x4F\x08", 4u) == 0 && answer[15] == 0x0Fu);
    /* What '40' answers follows the ISD's entry, as it is. */
    first = 25u;
    {
        uint8_t several[URDOS_RESPONSE_MAX];
        uint16_t several_len = answer_len;

        memcpy(several, answer, answer_len);
        CHECK_EQ_U(get(0u, 256u, "80F24002024F0000"), 0x9000u);
        CHECK(several_len == first + answer_len && memcmp(&several[first], answer, answer_len) == 0);
    }
    /* The ISD's entry alone in 25 octets, then the domains by the next occurrence. */
    CHECK_EQ_U(get(0u, 25u, "80F2C002024F0000"), 0x6310u);
    CHECK_EQ_U(answer_len, 25u);
    CHECK_EQ_U(get(0u, 256u, "80F2C003024F0000"), 0x9000u);
    CHECK(answer_len > 0u && answer[0] == 0xE3u);
    CHECK_EQ_U(get(0u, 256u, "80F2C003024F0000"), 0x6A86u);
    /* With load files ('D0', '10' and '20' as one): no registry on this card, the domains' answer. */
    CHECK_EQ_U(get(0u, 256u, "80F2F002024F0000"), 0x9000u);
    CHECK_EQ_U(get(0u, 256u, "80F23002024F0000"), 0x6A88u);
    /* A tag list: '4F' alone in every entry; '84' (load files and modules alone) refused without '10'. */
    CHECK_EQ_U(get(0u, 256u, "80F24002054F005C014F"), 0x9000u);
    {
        uint8_t domains[URDOS_RESPONSE_MAX];
        uint16_t domains_len = answer_len;
        uint8_t isd[12];

        memcpy(domains, answer, answer_len);
        CHECK_EQ_U(hex_bytes("E30A4F08" TEST_MNO_SD, isd, sizeof(isd)), 12u);
        CHECK_EQ_U(get(0u, 256u, "80F2C002054F005C014F"), 0x9000u);
        CHECK(answer_len == 12u + domains_len && memcmp(answer, isd, 12u) == 0 && memcmp(&answer[12], domains, domains_len) == 0);
    }
    CHECK_EQ_U(get(0u, 256u, "80F2C002054F005C0184"), 0x6A80u);
    CHECK_EQ_U(get(0u, 256u, "80F2D002054F005C0184"), 0x9000u);
    /* A supplementary domain without Global Registry: no ISD subset ('6A86'), its own '40' and load files. */
    CHECK_EQ_U(get(1u, 256u, "80F2C002024F0000"), 0x6A86u);
    CHECK_EQ_U(get(1u, 256u, "80F26002024F0000"), get(1u, 256u, "80F24002024F0000"));
}

/*
 * Table 8.3 of TS 102 226 v19 clause 8.2.1.6.1 whole, every state enumerated: position, identifier
 * and state per entry, '00' and '01' kept, the RFU states left out; no room, nothing; a domain's Menu
 * Parameters stay empty (it registers none: the registration is the toolkit's, a stand-in here).
 */
static void test_sd_status_menu_parameters(void)
{
    urdos_sd_menu_entry e[2];
    uint8_t octets[8];
    unsigned state;

    e[0].position = 0x01u;
    e[0].identifier = 0x81u;
    e[0].state = URDOS_SD_MENU_ENABLED;
    e[1].position = 0x02u;
    e[1].identifier = 0x05u;
    for (state = 0u; state <= 0xFFu; state++) {
        e[1].state = (uint8_t)state;
        memset(octets, 0xEE, sizeof(octets));
        if (state <= 1u) {
            CHECK_EQ_U(urdos_sd_menu_parameters(e, 2u, octets, sizeof(octets)), 6u);
            CHECK(octets[0] == 0x01u && octets[1] == 0x81u && octets[2] == 0x01u && octets[3] == 0x02u && octets[4] == 0x05u && octets[5] == state);
        } else {
            CHECK_EQ_U(urdos_sd_menu_parameters(e, 2u, octets, sizeof(octets)), 3u);
        }
    }
    e[1].state = URDOS_SD_MENU_DISABLED;
    CHECK_EQ_U(urdos_sd_menu_parameters(e, 2u, octets, 5u), 0u);
    CHECK_EQ_U(urdos_sd_menu_parameters(e, 0u, octets, sizeof(octets)), 0u);
    fresh_with(IMAGE);
    CHECK_EQ_U(urdos_sd_menu_entries(&card, (const uint8_t *)"\xA0\x00\x00\x01\x51\x00\x00\x00", 8u, e, 2u), 0u);
}

/*
 * Table 11-34 as CIC v2.1 clause 5.6.2.2 has it: '02' and '00' (A284: the
 * deprecated format), '03' and '01' only after '63 10'; every other value '6A86'.
 */
static void test_sd_status_get_p2(void)
{
    unsigned p2;
    char hex[32];

    fresh_with(IMAGE);
    for (p2 = 0u; p2 <= 0xFFu; p2++) {
        (void)snprintf(hex, sizeof(hex), "80F240%02X024F0000", p2);
        CHECK_EQ_U(get(0u, 256u, hex), (p2 == 0x02u || p2 == 0x00u) ? 0x9000u : 0x6A86u);
    }
    /* A listing cut, the next occurrences, and what ends it. */
    CHECK_EQ_U(get(0u, 25u, "80F24002024F0000"), 0x6310u);
    CHECK(answer_is(ENTRY(SSD_1, "07")));
    CHECK_EQ_U(get(0u, 25u, "80F28003024F0000"), 0x6A86u); /* another subset has no listing going on */
    CHECK_EQ_U(get(0u, 25u, "80F24003024F0000"), 0x6A86u); /* and the refusal ended this one */
    CHECK_EQ_U(get(0u, 50u, "80F24002024F0000"), 0x6310u);
    CHECK(answer_is(ENTRY(SSD_1, "07") ENTRY(SSD_2, "8F")));
    /* A first occurrence again starts from the beginning. */
    CHECK_EQ_U(get(0u, 25u, "80F24002024F0000"), 0x6310u);
    CHECK(answer_is(ENTRY(SSD_1, "07")));
    CHECK_EQ_U(get(0u, 256u, "80F24003024F0000"), 0x9000u);
    CHECK(answer_is(ENTRY(SSD_2, "8F") ENTRY(SSD_3, "03")));
    CHECK_EQ_U(get(0u, 256u, "80F24003024F0000"), 0x6A86u);
    /* The next occurrences with their own search criteria: from where the listing stopped, what matches. */
    CHECK_EQ_U(get(0u, 25u, "80F24002024F0000"), 0x6310u);
    CHECK_EQ_U(get(0u, 256u, "80F24003" "0A4F08" SSD_1 "00"), 0x6A88u);
    /* Forgotten, by domain or all. */
    CHECK_EQ_U(get(0u, 25u, "80F24002024F0000"), 0x6310u);
    urdos_sd_status_forget(&card, 0u, false);
    CHECK_EQ_U(get(0u, 256u, "80F24003024F0000"), 0x6A86u);
    CHECK_EQ_U(get(0u, 25u, "80F24002024F0000"), 0x6310u);
    urdos_sd_status_forget(&card, URDOS_SD_STATUS_DOMAINS, false); /* no such domain: nothing */
    urdos_sd_status_forget_all(&card);
    CHECK_EQ_U(get(0u, 256u, "80F24003024F0000"), 0x6A86u);
}

/*
 * A284: the deprecated format of GPCS v2.2.1 clause 11.4.3.1 (P2 b2 clear, Table 11-33, page 156), which CIC v2.1
 * clause 5.6.2.2 (page 46) names: Table 11-35 (page 157), the AID's length, the AID, the life cycle state and the
 * first octet of the privileges, for the ISD ('80') and the domains ('40'); '01' the next occurrence after a '00' that
 * answered '63 10', and only then; the two formats' listings apart; a tag list refused ('6A80', clause 11.4.2.3: "may
 * only be present when ... P2 indicates a TLV-coded response"); the subsets of several bits each in its own table.
 */
#define FLAT(aid, lcs, priv) "08" aid lcs priv
static void test_sd_status_deprecated(void)
{
    fresh_with(IMAGE);
    /* The ISD: the card's life cycle '0F' and its first privilege octet '82' (the 'C5' of TLV is 82 DC 00). */
    CHECK_EQ_U(get(0u, 256u, "80F28000024F0000"), 0x9000u);
    CHECK(answer_is(FLAT(TEST_MNO_SD, "0F", "82")));
    /* "the get next occurrence indicator shall be rejected" for the ISD only (clause 11.4.2.2). */
    CHECK_EQ_U(get(0u, 256u, "80F28001024F0000"), 0x6A86u);
    /* The domains. */
    CHECK_EQ_U(get(0u, 256u, "80F24000024F0000"), 0x9000u);
    CHECK(answer_is(FLAT(SSD_1, "07", "80") FLAT(SSD_2, "8F", "80") FLAT(SSD_3, "03", "80")));
    /* A partial AID; none that matches '6A88'. */
    CHECK_EQ_U(get(0u, 256u, "80F240000A4F08" SSD_2 "00"), 0x9000u);
    CHECK(answer_is(FLAT(SSD_2, "8F", "80")));
    CHECK_EQ_U(get(0u, 256u, "80F240000A4F08A00000015100000900"), 0x6A88u);
    /* Several subsets: the ISD, then the domains, each in Table 11-35. */
    CHECK_EQ_U(get(0u, 256u, "80F2C000024F0000"), 0x9000u);
    CHECK(answer_is(FLAT(TEST_MNO_SD, "0F", "82") FLAT(SSD_1, "07", "80") FLAT(SSD_2, "8F", "80") FLAT(SSD_3, "03", "80")));
    /* A tag list with '00': '6A80', with '02' taken. */
    CHECK_EQ_U(get(0u, 256u, "80F24000054F005C014F"), 0x6A80u);
    CHECK_EQ_U(get(0u, 256u, "80F24002054F005C014F"), 0x9000u);
    /* Paging: 11 octets an entry; a room of 25 takes two, '63 10'; '01' the third. */
    CHECK_EQ_U(get(0u, 25u, "80F24000024F0000"), 0x6310u);
    CHECK(answer_is(FLAT(SSD_1, "07", "80") FLAT(SSD_2, "8F", "80")));
    CHECK_EQ_U(get(0u, 25u, "80F24001024F0000"), 0x9000u);
    CHECK(answer_is(FLAT(SSD_3, "03", "80")));
    CHECK_EQ_U(get(0u, 25u, "80F24001024F0000"), 0x6A86u);
    /* The formats apart: '03' does not go on after '00', nor '01' after '02'; the refusal ends the listing. */
    CHECK_EQ_U(get(0u, 25u, "80F24000024F0000"), 0x6310u);
    CHECK_EQ_U(get(0u, 256u, "80F24003024F0000"), 0x6A86u);
    CHECK_EQ_U(get(0u, 256u, "80F24001024F0000"), 0x6A86u);
    CHECK_EQ_U(get(0u, 50u, "80F24002024F0000"), 0x6310u);
    CHECK_EQ_U(get(0u, 256u, "80F24001024F0000"), 0x6A86u);
    CHECK_EQ_U(get(0u, 256u, "80F24003024F0000"), 0x6A86u);
    /* An RFU bit of P2 ends a listing too. */
    CHECK_EQ_U(get(0u, 25u, "80F24000024F0000"), 0x6310u);
    CHECK_EQ_U(get(0u, 256u, "80F24004024F0000"), 0x6A86u);
    CHECK_EQ_U(get(0u, 256u, "80F24001024F0000"), 0x6A86u);
    /* Several subsets across the page: the ISD and SSD1 in 22 octets, then the rest by '01'. */
    CHECK_EQ_U(get(0u, 22u, "80F2C000024F0000"), 0x6310u);
    CHECK(answer_is(FLAT(TEST_MNO_SD, "0F", "82") FLAT(SSD_1, "07", "80")));
    CHECK_EQ_U(get(0u, 256u, "80F2C003024F0000"), 0x6A86u);
    CHECK_EQ_U(get(0u, 22u, "80F2C000024F0000"), 0x6310u);
    CHECK_EQ_U(get(0u, 256u, "80F2C001024F0000"), 0x9000u);
    CHECK(answer_is(FLAT(SSD_2, "8F", "80") FLAT(SSD_3, "03", "80")));
    /* Room for none: '64 00' in both formats as in TLV. */
    CHECK_EQ_U(get(0u, 10u, "80F24000024F0000"), 0x6400u);
    /* No load file on this card: '20' and '10' '6A88' in this format too. */
    CHECK_EQ_U(get(0u, 256u, "80F22000024F0000"), 0x6A88u);
    CHECK_EQ_U(get(0u, 256u, "80F21000024F0000"), 0x6A88u);
    /* A supplementary domain without Global Registry sees its own subset, and no ISD ('6A86'). */
    CHECK_EQ_U(get(1u, 256u, "80F28000024F0000"), 0x6A86u);
}
#undef FLAT

/* The test's own transcription of GPCS v2.4 Table 11-35b (page 185): ISD, SSD/App, ELF, ELF/EM; and 'EA' (TS 102 226 v19). */
static const struct {
    const char *tag;
    bool isd, app, elf, elf_em;
    const char *held; /* what the MNO-SD's entry holds of it, NULL for nothing */
} TAG_LIST_ROWS[] = {
    { "4F", true, true, true, true, "4F08" TEST_MNO_SD },
    { "9F70", true, true, true, true, "9F70010F" },
    { "C5", true, true, false, false, "C50382DC00" },
    { "CF", true, true, false, false, NULL },
    { "C4", true, true, false, false, NULL },
    { "CE", false, false, true, true, NULL },
    { "84", false, false, false, true, NULL },
    { "CC", true, true, true, true, "CC08" TEST_MNO_SD },
    { "8F", true, true, false, false, NULL },
    { "90", true, true, false, false, NULL },
    { "91", true, true, false, false, NULL },
    { "92", true, true, false, false, NULL },
    { "EA", true, true, false, false, "EA028000" },
};

static void test_sd_status_tag_list(void)
{
    static const uint8_t subsets[4] = { 0x80u, 0x40u, 0x20u, 0x10u };
    size_t r;
    unsigned s;
    char hex[96];
    char want[96];

    fresh_with(IMAGE);
    CHECK_EQ_U(sizeof(TAG_LIST_ROWS) / sizeof(TAG_LIST_ROWS[0]), 13u);
    for (r = 0u; r < sizeof(TAG_LIST_ROWS) / sizeof(TAG_LIST_ROWS[0]); r++) {
        size_t tag_len = strlen(TAG_LIST_ROWS[r].tag) / 2u;

        for (s = 0u; s < 4u; s++) {
            bool applicable = (s == 0u) ? TAG_LIST_ROWS[r].isd : (s == 1u) ? TAG_LIST_ROWS[r].app : (s == 2u) ? TAG_LIST_ROWS[r].elf : TAG_LIST_ROWS[r].elf_em;
            urdos_sw sw;

            (void)snprintf(hex, sizeof(hex), "80F2%02X02%02X4F005C%02X%s00", subsets[s], (unsigned)(4u + tag_len), (unsigned)tag_len, TAG_LIST_ROWS[r].tag);
            sw = get(0u, 256u, hex);
            if (!applicable) {
                CHECK_EQ_U(sw, 0x6A80u);
            } else if (s >= 2u) {
                CHECK_EQ_U(sw, 0x6A88u);
            } else {
                CHECK_EQ_U(sw, 0x9000u);
                if (s == 0u) {
                    const char *held = (TAG_LIST_ROWS[r].held != NULL) ? TAG_LIST_ROWS[r].held : "";

                    (void)snprintf(want, sizeof(want), "E3%02X%s", (unsigned)(strlen(held) / 2u), held);
                    CHECK(answer_is(want));
                }
            }
        }
    }
    /* Several tags, repeated, in another order: each once, in the order of Table 11-36. */
    CHECK_EQ_U(get(0u, 256u, "80F2800209" "4F00" "5C05" "CC" "4F" "4F" "C5" "CF" "00"), 0x9000u);
    CHECK(answer_is("E3194F08" TEST_MNO_SD "C50382DC00CC08" TEST_MNO_SD));
    /* A tag the table does not have names a data object no entry holds: omitted. */
    CHECK_EQ_U(get(0u, 256u, "80F2400208" "4F00" "5C04" "9F7F" "5F50" "00"), 0x9000u);
    CHECK(answer_is("E300E300E300"));
    CHECK_EQ_U(get(0u, 256u, "80F2400206" "4F00" "5C02" "9F70" "00"), 0x9000u);
    CHECK(answer_is("E3049F700107" "E3049F70018F" "E3049F700103"));
}

/* Clause 11.4.2.3 and CIC v2.1 clause 5.6.2.3: data fields that are not well formed, and criteria that are ignored. */
static void test_sd_status_get_data(void)
{
    static const char *const refused[] = {
        "80F24002",                                     /* no data field */
        "80F2400200",                                   /* no data: Lc '00' */
        "80F24002014F00",                               /* a cut header */
        "80F24002044F05A00000",                         /* a length that claims more */
        "80F24002055C014F4F0000",                       /* '4F' not first */
        "80F2400213" "4F11" SSD_1 "000000000000000000" "00",      /* an AID of 17 */
        "80F24002044F005C0000",                         /* an empty tag list */
        "80F24002084F005C01C55C01C500",                 /* two tag lists */
        "80F24002054F005C019F00",                       /* a tag cut in the list */
        "80F24002034F00FF00",                           /* octets that are no TLV behind it */
        "80F24002034F810000",                           /* a long form where the short one is DER */
        "80F24002054F005C01CE00",                       /* a tag not applicable to the subset */
    };
    size_t i;

    fresh_with(IMAGE);
    for (i = 0u; i < sizeof(refused) / sizeof(refused[0]); i++) {
        CHECK_EQ_U(get(0u, 256u, refused[i]), 0x6A80u);
        CHECK_EQ_U(answer_len, 0u);
    }
    /* "When not supported by the card, additional search criteria shall be ignored". */
    CHECK_EQ_U(get(0u, 256u, "80F24002064F009F70010700"), 0x9000u);
    CHECK(answer_is(ENTRY(SSD_1, "07") ENTRY(SSD_2, "8F") ENTRY(SSD_3, "03")));
    CHECK_EQ_U(get(0u, 256u, "80F2400205" "4F00" "53010100"), 0x9000u);
    CHECK_EQ_U(answer_len, 75u);
    /* Partial AIDs of one to sixteen octets, and a full one that is longer than every entry's. */
    CHECK_EQ_U(get(0u, 256u, "80F24002034F01A000"), 0x9000u);
    CHECK_EQ_U(answer_len, 75u);
    CHECK_EQ_U(get(0u, 256u, "80F24002034F01A100"), 0x6A88u);
    CHECK_EQ_U(get(0u, 256u, "80F240020A4F08" SSD_3 "00"), 0x9000u);
    CHECK(answer_is(ENTRY(SSD_3, "03")));
    CHECK_EQ_U(get(0u, 256u, "80F24002124F10" SSD_3 "0000000000000000" "00"), 0x6A88u);
    CHECK_EQ_U(get(0u, 256u, "80F24002094F07A000000151000000"), 0x9000u);
    CHECK_EQ_U(answer_len, 75u);
    /* P1 '80' ignores the criteria, not the form of the data field. */
    CHECK_EQ_U(get(0u, 256u, "80F280020A4F08" SSD_3 "00"), 0x9000u);
    CHECK(answer_is("E3174F08" TEST_MNO_SD "9F70010FC50382DC00EA028000"));
    CHECK_EQ_U(get(0u, 256u, "80F28002"), 0x6A80u);
    /* Load files: the data field is read before the empty registry answers. */
    CHECK_EQ_U(get(0u, 256u, "80F2200201FF"), 0x6A80u);
    CHECK_EQ_U(get(0u, 256u, "80F21002024F0000"), 0x6A88u);
}

/* Who receives the command: its state, its privileges, the level the transport gives (Tables 10-1 and 11-2). */
/*
 * P1 '08' (GPCS v2.4 clauses 9.5.4.1 and 11.4.2.1, CIC v2.1 clause 5.6.2.1: "If the implementation supports Cumulative
 * Delete, it shall support the value '08' for P1"). Only a domain with Global Registry or Global Delete retrieves the list
 * (clause 11.4.2.3, page 184), any other '6A86' as for P1 '80'; the card marks no load file so (its Cumulative Delete
 * refuses instead, register UD-41), so the list is empty: '6A88' in both formats; the data field read as for P1 '20';
 * no listing goes on, so its next occurrence is '6A86'.
 */
static void test_sd_status_deleted_with_references(void)
{
    static const uint8_t none[3] = { 0x80u, 0x00u, 0x00u };
    static const uint8_t global_delete[3] = { 0x80u, 0x10u, 0x00u };
    static const uint8_t global_registry[3] = { 0x80u, 0x04u, 0x00u };

    fresh_with(IMAGE);
    /* The MNO-SD ('82 DC 00') holds both privileges. */
    CHECK_EQ_U(get(0u, 256u, "80F20802024F0000"), 0x6A88u);
    CHECK_EQ_U(answer_len, 0u);
    CHECK_EQ_U(get(0u, 256u, "80F20800024F0000"), 0x6A88u);
    CHECK_EQ_U(get(0u, 256u, "80F208020A4F08" SSD_1 "00"), 0x6A88u);
    CHECK_EQ_U(get(0u, 256u, "80F20803024F0000"), 0x6A86u);
    CHECK_EQ_U(get(0u, 256u, "80F20801024F0000"), 0x6A86u);
    CHECK_EQ_U(get(0u, 256u, "80F20802024E0000"), 0x6A80u);
    CHECK_EQ_U(get(0u, 256u, "80F2080200"), 0x6A80u);
    /* A tag list in the deprecated format is no list ('6A80'); in the TLV format it is read. */
    CHECK_EQ_U(get(0u, 256u, "80F20800054F005C014F"), 0x6A80u);
    CHECK_EQ_U(get(0u, 256u, "80F20802054F005C014F"), 0x6A88u);
    /* b4 with any other bit: '6A86' (clause 11.4.2.1: "cannot be combined with any other request type"). */
    CHECK_EQ_U(get(0u, 256u, "80F22802024F0000"), 0x6A86u);
    CHECK_EQ_U(get(0u, 256u, "80F20C02024F0000"), 0x6A86u);
    /* The supplementary domain: refused without either privilege, the list with either. */
    privileges_set(1u, none);
    CHECK_EQ_U(get(1u, 256u, "80F20802024F0000"), 0x6A86u);
    CHECK_EQ_U(answer_len, 0u);
    privileges_set(1u, global_delete);
    CHECK_EQ_U(get(1u, 256u, "80F20802024F0000"), 0x6A88u);
    privileges_set(1u, global_registry);
    CHECK_EQ_U(get(1u, 256u, "80F20802024F0000"), 0x6A88u);
    CHECK_EQ_U(get(1u, 256u, "80F20802024E0000"), 0x6A80u);
}

static void test_sd_status_receivers(void)
{
    unsigned level;

    fresh_with(IMAGE);
    /* LOCKED "shall reject all received commands"; INSTALLED receives none (clauses 5.3.2.1 to 5.3.2.4). */
    CHECK_EQ_U(get(2u, 256u, "80F24002024F0000"), 0x6985u);
    CHECK_EQ_U(get(3u, 256u, "80F24002024F0000"), 0x6985u);
    CHECK_EQ_U(set(2u, "80F0408308" SSD_1), 0x6985u);
    CHECK_EQ_U(set(3u, "80F0408308" SSD_1), 0x6985u);
    /* No domain at the index. */
    CHECK_EQ_U(get(9u, 256u, "80F24002024F0000"), 0x6F00u);
    CHECK_EQ_U(get(URDOS_SD_MAX, 256u, "80F24002024F0000"), 0x6F00u);
    CHECK_EQ_U(get(0xFFu, 256u, "80F24002024F0000"), 0x6F00u);
    CHECK_EQ_U(send(false, 9u, AUTHENTICATED, 256u, "80F0408308" SSD_1), 0x6F00u);
    /* Every level without AUTHENTICATED is refused, whatever else it has. */
    for (level = 0u; level <= 0xFFu; level++) {
        unsigned want = ((level & 0x80u) != 0u) ? 0x9000u : 0x6982u;

        CHECK_EQ_U(send(true, 0u, (uint8_t)level, 256u, "80F24002024F0000"), want);
        CHECK_EQ_U(send(false, 0u, (uint8_t)level, 256u, "80F0800F"), ((level & 0x80u) != 0u) ? 0x6985u : 0x6982u);
    }
    /* A supplementary domain without Global Registry: P1 '80' is not its value, P1 '40' finds nothing associated with it. */
    CHECK_EQ_U(get(1u, 256u, "80F28002024F0000"), 0x6A86u);
    CHECK_EQ_U(get(1u, 256u, "80F24002024F0000"), 0x6A88u);
    CHECK_EQ_U(get(1u, 256u, "80F22002024F0000"), 0x6A88u);
    /* With Global Registry: the ISD's entry, and every supplementary domain, itself included. */
    domain_added(4u, 0x80u, 0x04u, 0x00u);
    CHECK_EQ_U(get(4u, 256u, "80F28002024F0000"), 0x9000u);
    CHECK(answer_is("E3174F08" TEST_MNO_SD "9F70010FC50382DC00EA028000"));
    CHECK_EQ_U(get(4u, 256u, "80F24002024F0000"), 0x9000u);
    CHECK(answer_is(ENTRY(SSD_1, "07") ENTRY(SSD_2, "8F") ENTRY(SSD_3, "03") "E3174F08A0000001510000049F700107C503800400EA028000"));
    /* The MNO-SD without Global Registry or Global Lock: the ISD's value of P1, and every domain associated with it. */
    privileges_set(0u, (const uint8_t[3]){ 0x82u, 0xD0u, 0x00u });
    CHECK_EQ_U(get(0u, 256u, "80F28002024F0000"), 0x9000u);
    CHECK(answer_is("E3174F08" TEST_MNO_SD "9F70010FC50382D000EA028000"));
    CHECK_EQ_U(get(0u, 256u, "80F24002024F0000"), 0x9000u);
    CHECK_EQ_U(answer_len, 100u);
    CHECK_EQ_U(set(0u, "80F0408308" SSD_1), 0x9000u);
    CHECK_EQ_U(set(0u, "80F0400708" SSD_1), 0x9000u);
    privileges_set(0u, (const uint8_t[3]){ 0x82u, 0xDCu, 0x00u });
    /* Each domain's listing is its own. */
    CHECK_EQ_U(get(0u, 25u, "80F24002024F0000"), 0x6310u);
    CHECK_EQ_U(get(4u, 25u, "80F24002024F0000"), 0x6310u);
    CHECK_EQ_U(get(4u, 256u, "80F24003024F0000"), 0x9000u);
    CHECK_EQ_U(answer_len, 75u);
    CHECK_EQ_U(get(0u, 256u, "80F24003024F0000"), 0x9000u);
    CHECK(answer_is(ENTRY(SSD_2, "8F") ENTRY(SSD_3, "03") "E3174F08A0000001510000049F700107C503800400EA028000"));
}

/* The domain a domain is associated with changed on the storage, for a test only: octet 21 of its object (core/src/sd.c). */
static void associated_set(uint8_t index, uint8_t associated)
{
    urdos_object object = urdos_fs_object_find_variant(card.fs, URDOS_OBJECT_SD, urdos_fs_mf(card.fs), index);

    test_work_begins();
    CHECK(object != URDOS_OBJECT_NONE && urdos_fs_object_write(card.fs, object, 21u, &associated, 1u));
    test_work_ends();
}

/*
 * By association (urdos/sd.h; GPCS v2.4 clause 11.4.2.3 "directly or indirectly", CIC v2.1 clause 5.13.2.3): a
 * supplementary domain sees one associated with it, under 'CC' its own AID; the MNO-SD without Global Registry sees
 * one through another, not one extradited to itself; SET STATUS follows the same, and P1 '60' takes those below too.
 */
static void test_sd_status_associations(void)
{
    fresh_with(IMAGE);
    associated_set(2u, 1u);
    associated_set(3u, 3u);
    CHECK_EQ_U(get(1u, 256u, "80F24002024F0000"), 0x9000u);
    CHECK(answer_is(ENTRY(SSD_2, "8F")));
    CHECK_EQ_U(get(1u, 256u, "80F24002064F005C024FCC"), 0x9000u);
    CHECK(answer_is("E3144F08" SSD_2 "CC08" SSD_1));
    /* SSD_3 is INSTALLED, which receives no command (clauses 5.3.2.1 to 5.3.2.4). */
    CHECK_EQ_U(get(3u, 256u, "80F24002024F0000"), 0x6985u);
    privileges_set(0u, (const uint8_t[3]){ 0x82u, 0xD0u, 0x00u });
    CHECK_EQ_U(get(0u, 256u, "80F24002024F0000"), 0x9000u);
    CHECK(answer_is(ENTRY(SSD_1, "07") ENTRY(SSD_2, "8F")));
    /* SET STATUS: not on one extradited to itself; on one below the receiver; P1 '60' locks and unlocks those below. */
    CHECK_EQ_U(set(0u, "80F0408308" SSD_3), 0x6985u);
    /* SSD_2 is a locked PERSONALIZED domain ('8F'): unlocked, '0F'. */
    CHECK_EQ_U(set(1u, "80F0400708" SSD_2), 0x9000u);
    CHECK_EQ_U(state_of(2u), 0x0Fu);
    CHECK_EQ_U(set(0u, "80F0608308" SSD_1), 0x9000u);
    CHECK_EQ_U(state_of(1u), 0x87u);
    CHECK_EQ_U(state_of(2u), 0x8Fu);
    CHECK_EQ_U(set(0u, "80F0600708" SSD_1), 0x9000u);
    CHECK_EQ_U(state_of(1u), 0x07u);
    CHECK_EQ_U(state_of(2u), 0x0Fu);
    CHECK_EQ_U(state_of(3u), 0x03u);
}

/* The room the transport has: what fits whole, '63 10' after it, and never '63 10' with nothing (clause 5.6.2.4). */
static void test_sd_status_room(void)
{
    unsigned room;

    fresh_with(IMAGE);
    for (room = 0u; room <= 300u; room++) {
        urdos_sw sw = get(0u, (uint16_t)room, "80F24002024F0000");
        unsigned entries = (room >= 256u) ? 3u : (unsigned)(room / 25u);

        if (entries == 0u) {
            CHECK_EQ_U(sw, 0x6400u);
            CHECK_EQ_U(answer_len, 0u);
        } else {
            CHECK_EQ_U(sw, (entries >= 3u) ? 0x9000u : 0x6310u);
            CHECK_EQ_U(answer_len, ((entries > 3u) ? 3u : entries) * 25u);
        }
        /* Nothing is written beyond the room: the octets behind it keep what send() filled them with. */
        {
            size_t at;
            bool kept = true;

            for (at = (room < sizeof(answer)) ? room : sizeof(answer); at < sizeof(answer); at++) {
                kept = kept && answer[at] == 0xA5u;
            }
            CHECK(kept);
        }
        CHECK_EQ_U(get(0u, (uint16_t)room, "80F28002024F0000"), (room >= 25u) ? 0x9000u : 0x6400u);
    }
}

/* TS 102 221 v18.4 Table 11.8 against GPCS v2.4 Table 11-33: STATUS has P1 '00' to '02', GET STATUS everything else. */
static void test_sd_status_split(void)
{
    unsigned p1;

    for (p1 = 0u; p1 <= 0xFFu; p1++) {
        CHECK(urdos_sd_status_is_get_status((uint8_t)p1) == (p1 != 0x00u && p1 != 0x01u && p1 != 0x02u));
    }
}

/* ---- SET STATUS from the pages ---- */

/* CIC v2.1 clause 5.13.2.1: P1 '80', '40' or '60', every other '6A86'. */
static void test_sd_status_set_p1(void)
{
    unsigned p1;
    char hex[40];

    fresh_with(IMAGE);
    for (p1 = 0u; p1 <= 0xFFu; p1++) {
        urdos_sw sw;

        (void)snprintf(hex, sizeof(hex), "80F0%02X8308" SSD_1, p1);
        sw = set(0u, hex);
        if (p1 == 0x40u || p1 == 0x60u) {
            CHECK_EQ_U(sw, 0x9000u);
            CHECK_EQ_U(state_of(1u), 0x87u);
            state_is_set(1u, 0x07u);
        } else {
            /* P1 '80' takes P2 by Table 11-6, which '83' is not. */
            CHECK_EQ_U(sw, 0x6A86u);
            CHECK_EQ_U(state_of(1u), 0x07u);
        }
    }
    /* '60' back from LOCKED, b8 alone: P2 '7F' is "back to the previous state". */
    CHECK_EQ_U(set(0u, "80F0608F08" SSD_3), 0x9000u);
    CHECK_EQ_U(state_of(3u), 0x83u);
    CHECK_EQ_U(set(0u, "80F0607F08" SSD_3), 0x9000u);
    CHECK_EQ_U(state_of(3u), 0x03u);
    CHECK_EQ_U(set(0u, "80F0600008" SSD_3), 0x6985u);
    CHECK_EQ_U(set(0u, "80F060FF08" SSD_2), 0x6985u);
}

/* P1 '80': the card's own life cycle, every P2 (Table 11-6; CIC v2.1 clause 5.13.2.3), the data field ignored. */
static void test_sd_status_set_card(void)
{
    unsigned p2;
    char hex[40];

    fresh_with(IMAGE);
    for (p2 = 0u; p2 <= 0xFFu; p2++) {
        bool table = p2 == 0x01u || p2 == 0x07u || p2 == 0x0Fu || p2 == 0x7Fu || p2 == 0xFFu;

        (void)snprintf(hex, sizeof(hex), "80F080%02X", p2);
        CHECK_EQ_U(set(0u, hex), table ? 0x6985u : 0x6A86u);
        (void)snprintf(hex, sizeof(hex), "80F080%02X03FFFFFF", p2);
        CHECK_EQ_U(set(1u, hex), table ? 0x6985u : 0x6A86u);
    }
    CHECK_EQ_U(state_of(0u), 0x0Fu);
}

/* The data field of clause 11.10.2.3: an AID of 5 to 16 octets that fully matches (CIC v2.1 clause 5.13.2.3). */
static void test_sd_status_set_data(void)
{
    fresh_with(IMAGE);
    CHECK_EQ_U(set(0u, "80F04083"), 0x6A80u);
    CHECK_EQ_U(set(0u, "80F0408300"), 0x6A80u);
    CHECK_EQ_U(set(0u, "80F0408304A0000001"), 0x6A80u);
    CHECK_EQ_U(set(0u, "80F0408311A000000151000001000000000000000000"), 0x6A80u);
    CHECK_EQ_U(set(0u, "80F0408305A000000151"), 0x6A88u);
    CHECK_EQ_U(set(0u, "80F0408309" SSD_1 "00"), 0x6A88u);
    CHECK_EQ_U(set(0u, "80F0408310" SSD_1 "0000000000000000"), 0x6A88u);
    CHECK_EQ_U(set(0u, "80F0408308A000000151000009"), 0x6A88u);
    CHECK_EQ_U(set(0u, "80F0608308" TEST_MNO_SD), 0x6A88u);
    CHECK_EQ_U(state_of(1u), 0x07u);
}

/* A domain's own state (clause 11.10.2.2): PERSONALIZED or LOCKED by Table 11-5, every P2. */
static void test_sd_status_set_own(void)
{
    unsigned p2;
    char hex[40];

    fresh_with(IMAGE);
    for (p2 = 0u; p2 <= 0xFFu; p2++) {
        bool locked = (p2 & 0xF3u) == 0x83u;
        urdos_sw sw;

        (void)snprintf(hex, sizeof(hex), "80F040%02X08" SSD_1, p2);
        sw = set(1u, hex);
        if (locked) {
            CHECK_EQ_U(sw, 0x9000u);
            CHECK_EQ_U(state_of(1u), 0x87u);
            state_is_set(1u, 0x07u);
        } else {
            /* INSTALLED and SELECTABLE are no way forward, PERSONALIZED needs keys: '69 85'; anything else is no state. */
            CHECK_EQ_U(sw, (p2 == 0x03u || p2 == 0x07u || p2 == 0x0Fu) ? 0x6985u : 0x6A86u);
            CHECK_EQ_U(state_of(1u), 0x07u);
        }
    }
    /* Under '60' a domain locks itself with its hierarchy and never unlocks itself. */
    CHECK_EQ_U(set(1u, "80F0600708" SSD_1), 0x6985u);
    CHECK_EQ_U(set(1u, "80F0608308" SSD_1), 0x9000u);
    CHECK_EQ_U(state_of(1u), 0x87u);
    CHECK_EQ_U(set(1u, "80F0600708" SSD_1), 0x6985u); /* and, LOCKED, it receives nothing at all */
    CHECK_EQ_U(get(1u, 256u, "80F24002024F0000"), 0x6985u);
    state_is_set(1u, 0x07u);

    /* CIC v2.1 clause 3.3.2: one complete key set first, then PERSONALIZED, once. */
    keys_added(1u, 2u);
    CHECK_EQ_U(set(1u, "80F0400F08" SSD_1), 0x6985u);
    test_work_begins();
    {
        urdos_sd_key key;

        memset(&key, 0, sizeof(key));
        key.type = URDOS_SD_AES_TYPE;
        key.len = 16u;
        CHECK_EQ_U(urdos_sd_key_put(card.fs, 1u, 0x31u, 3u, &key, NULL), URDOS_FS_OK);
    }
    test_work_ends();
    /* Every key now: refused for each privilege that needs a key the card does not keep, or an extradition. */
    {
        static const uint8_t needs[5][3] = {
            { 0xC0u, 0x00u, 0x00u }, /* DAP Verification */
            { 0xC1u, 0x00u, 0x00u }, /* Mandated DAP Verification */
            { 0x80u, 0x40u, 0x00u }, /* Authorized Management */
            { 0x80u, 0x20u, 0x00u }, /* Token Verification */
            { 0x80u, 0x00u, 0x80u }, /* Receipt Generation */
        };
        uint8_t n;

        for (n = 0u; n < 5u; n++) {
            privileges_set(1u, needs[n]);
            CHECK_EQ_U(set(1u, "80F0400F08" SSD_1), 0x6985u);
            CHECK_EQ_U(state_of(1u), 0x07u);
        }
        privileges_set(1u, (const uint8_t[3]){ 0xBEu, 0x9Fu, 0x7Fu }); /* every privilege that needs none */
    }
    /* Under '60' PERSONALIZED is no state: b8 clear asks the domain to unlock itself. */
    CHECK_EQ_U(set(1u, "80F0600F08" SSD_1), 0x6985u);
    CHECK_EQ_U(state_of(1u), 0x07u);
    CHECK_EQ_U(set(1u, "80F0400F08" SSD_1), 0x9000u);
    CHECK_EQ_U(state_of(1u), 0x0Fu);
    CHECK_EQ_U(set(1u, "80F0400F08" SSD_1), 0x6985u);
    CHECK_EQ_U(set(1u, "80F0400708" SSD_1), 0x6985u);
    CHECK_EQ_U(set(1u, "80F0408F08" SSD_1), 0x9000u);
    CHECK_EQ_U(state_of(1u), 0x8Fu);
}

/* Another domain's state (clause 11.10.2.2, CIC v2.1 clause 5.13.2.3): who may, and b8 alone. */
static void test_sd_status_set_other(void)
{
    unsigned p2;
    char hex[40];

    fresh_with(IMAGE);
    for (p2 = 0u; p2 <= 0xFFu; p2++) {
        bool lock = (p2 & 0x80u) != 0u;

        (void)snprintf(hex, sizeof(hex), "80F040%02X08" SSD_1, p2);
        CHECK_EQ_U(set(0u, hex), lock ? 0x9000u : 0x6985u);
        CHECK_EQ_U(state_of(1u), lock ? 0x87u : 0x07u);
        state_is_set(1u, 0x07u);
    }
    /* Without Global Lock and not associated: refused both ways. */
    CHECK_EQ_U(set(1u, "80F0408308" SSD_3), 0x6985u);
    CHECK_EQ_U(set(1u, "80F0400308" SSD_2), 0x6985u);
    CHECK_EQ_U(set(1u, "80F0608308" SSD_3), 0x6985u);
    /* With Global Lock: both ways, under '40' and '60'. */
    domain_added(4u, 0x80u, 0x08u, 0x00u);
    CHECK_EQ_U(set(4u, "80F0408308" SSD_3), 0x9000u);
    CHECK_EQ_U(state_of(3u), 0x83u);
    CHECK_EQ_U(set(4u, "80F0600308" SSD_3), 0x9000u);
    CHECK_EQ_U(state_of(3u), 0x03u);
    CHECK_EQ_U(set(4u, "80F0400008" SSD_2), 0x9000u);
    CHECK_EQ_U(state_of(2u), 0x0Fu);
}

/* A domain at `index` associated with `associated`, SELECTABLE, with these privileges and a complete key set. */
static void domain_under(uint8_t index, uint8_t associated, uint8_t priv1, uint8_t priv2)
{
    urdos_sd sd;

    memset(&sd, 0, sizeof(sd));
    sd.aid_len = 8u;
    CHECK_EQ_U(hex_bytes("A000000151000000", sd.aid, sizeof(sd.aid)), 8u);
    sd.aid[7] = index;
    sd.privileges[0] = priv1;
    sd.privileges[1] = priv2;
    sd.life_cycle = 0x07u;
    sd.associated = associated;
    test_work_begins();
    CHECK_EQ_U(urdos_sd_create(card.fs, index, &sd), URDOS_FS_OK);
    test_work_ends();
    keys_added(index, 3u);
}

/*
 * Authorized Management before PERSONALIZED, CIC v2.1 clauses 3.3.2 and 3.3.3 (page 30): extradited to
 * itself, taken; left in the MNO-SD's hierarchy by default, below a domain with the privilege, or below
 * one whose root (the MNO-SD, '82 DC 00') has it: '69 85'. Below an extradited root without it: taken.
 */
static void test_sd_status_authorized_management(void)
{
    fresh_with(IMAGE | TEST_IMAGE_SD_CMD);
    /* Domain 4 extradited to itself, with AM: PERSONALIZED. */
    domain_under(4u, 4u, 0x80u, 0xC0u);
    CHECK_EQ_U(set(4u, "80F0400F08A000000151000004"), 0x9000u);
    CHECK_EQ_U(state_of(4u), 0x0Fu);
    /* Domain 5 below 4, with AM: 4 is an ancestor with AM. */
    domain_under(5u, 4u, 0x80u, 0xC0u);
    CHECK_EQ_U(set(5u, "80F0400F08A000000151000005"), 0x6985u);
    CHECK_EQ_U(state_of(5u), 0x07u);
    /* 4 without AM: 5 is below a root that has none, and is taken. */
    privileges_set(4u, (const uint8_t[3]){ 0x80u, 0x80u, 0x00u });
    CHECK_EQ_U(set(5u, "80F0400F08A000000151000005"), 0x9000u);
    CHECK_EQ_U(state_of(5u), 0x0Fu);
    /* Domain 6 below domain 1, which is below the MNO-SD: the MNO-SD has AM ('82 DC 00'). Without it there: taken. */
    domain_under(6u, 1u, 0x80u, 0xC0u);
    CHECK_EQ_U(set(6u, "80F0400F08A000000151000006"), 0x6985u);
    CHECK_EQ_U(state_of(6u), 0x07u);
    privileges_set(0u, (const uint8_t[3]){ 0x82u, 0x9Cu, 0x00u });
    CHECK_EQ_U(set(6u, "80F0400F08A000000151000006"), 0x9000u);
    /* Left in the MNO-SD's hierarchy by default (associated with it directly): not extradited, whatever the MNO-SD holds. */
    privileges_set(1u, (const uint8_t[3]){ 0x80u, 0xC0u, 0x00u });
    keys_added(1u, 3u);
    CHECK_EQ_U(set(1u, "80F0400F08A000000151000001"), 0x6985u);
}

/* The new state on the storage, in the caller's transaction: kept by a commit, gone with an abort, refused by the storage. */
static void test_sd_status_storage(void)
{
    urdos_sd_call call = call_of(0u, AUTHENTICATED, 256u);
    urdos_command cmd;
    urdos_response resp;
    uint8_t aid[8];

    CHECK(!urdos_sd_life_cycle_write(&ref_fs, URDOS_SD_MAX, 0x07u));
    fresh_on(TEST_ON_STORE_PAGE, IMAGE);
    CHECK(!urdos_sd_life_cycle_write(card.fs, 9u, 0x07u));
    CHECK_EQ_U(set(0u, "80F0408308" SSD_1), 0x9000u);
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(1u), 0x87u);

    CHECK_EQ_U(hex_bytes(SSD_3, aid, sizeof(aid)), 8u);
    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = 0xF0u;
    cmd.p1 = 0x40u;
    cmd.p2 = 0x83u;
    cmd.has_p3 = true;
    cmd.p3 = 8u;
    cmd.data = aid;
    cmd.data_len = 8u;
    resp.buf = answer;
    test_work_begins();
    CHECK_EQ_U(urdos_sd_set_status(&card, &call, &cmd, &resp), 0x9000u);
    urdos_tx_abort(urdos_card_tx(&card));
    CHECK(power_cycle());
    CHECK_EQ_U(state_of(3u), 0x03u);

    fresh_with(IMAGE);
    test_store.refuse_writes = true;
    test_work_begins();
    CHECK_EQ_U(urdos_sd_set_status(&card, &call, &cmd, &resp), 0x6581u);
    CHECK_EQ_U(resp.len, 0u);
    /* The transaction can no longer be kept (urdos/tx.h): its commit would undo everything and say no. */
    CHECK(urdos_card_tx(&card)->lost);
    test_store.refuse_writes = false;
    urdos_tx_abort(urdos_card_tx(&card));
    CHECK_EQ_U(state_of(3u), 0x03u);
}

void test_sd_status(void)
{
    test_sd_status_get_several();
    test_sd_status_menu_parameters();
    test_sd_status_pysim_get();
    test_sd_status_pysim_set();
    test_sd_status_get_p1();
    test_sd_status_get_p2();
    test_sd_status_deprecated();
    test_sd_status_tag_list();
    test_sd_status_get_data();
    test_sd_status_receivers();
    test_sd_status_deleted_with_references();
    test_sd_status_associations();
    test_sd_status_room();
    test_sd_status_split();
    test_sd_status_set_p1();
    test_sd_status_authorized_management();
    test_sd_status_set_card();
    test_sd_status_set_data();
    test_sd_status_set_own();
    test_sd_status_set_other();
    test_sd_status_storage();
}
