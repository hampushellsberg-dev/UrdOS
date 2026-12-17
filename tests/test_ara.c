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
 * UrdOS tests: Secure Element Access Control on the card (GPD_SPE_013 v1.1.0.10, "SEAC"; urdos/ara.h). The data objects
 * of chapter 6 against an encoder of this file that shares no code with the card's; the rules of an ARA on the file
 * system (clause 5.1.1.1: Tables 5-3 and 5-5, '6A 89', '63 82', '6A 84'); the ARA-M on the device's channel (chapter 4:
 * SELECT, GET DATA [All], [Specific], [Refresh tag], [Next], [Config], the concurrency of clause 4.1.2.2 and the
 * versions of clause 4.4); STORE DATA through the domain after INSTALL [for personalization] (chapter 5, Block-DO of
 * Table 6-13); the ARF of Annex C's four examples (tests/data/seac_arf.inc, read from the library by tools/seac_arf.py)
 * read by the ARA-M (chapter 7, Table 7-4); a power cut at every flash operation of a rule's storage.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/ara.h"
#include "urdos/iso_t1.h"
#include "urdos/platform.h"
#include "urdos/rfm.h"
#include "urdos/sd.h"
#include "../core/src/ara_card.h"
#include "../core/src/ara_internal.h"
#include "../core/src/internal.h"
#include "../core/src/sd_load.h"
#include "../core/src/sd_metadata.h"
#include "data/seac_arf.inc"

#define IMAGE (TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_ARA)
#define LEVEL (URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC)
#define MNO 0u

static uint8_t scratch[URDOS_ARA_SCRATCH];
static urdos_sd_call call;
static uint8_t answer[URDOS_RESPONSE_MAX];
static urdos_response resp;

static const uint8_t ARA_M_AID[] = URDOS_ARA_M_AID;
static const uint8_t ARA_C_AID[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x41u, 0x43u, 0x4Cu, 0x01u };
static const uint8_t ARA_C2_AID[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x41u, 0x43u, 0x4Cu, 0x02u };
static const uint8_t AID_X[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x01u };
static const uint8_t AID_Y[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x02u };

/* ---- the second encoder: SEAC Tables 6-3 to 6-9, written here again ---- */

static size_t t_len(uint8_t *o, size_t n)
{
    if (n < 0x80u) {
        o[0] = (uint8_t)n;
        return 1u;
    }
    if (n < 0x100u) {
        o[0] = 0x81u;
        o[1] = (uint8_t)n;
        return 2u;
    }
    o[0] = 0x82u;
    o[1] = (uint8_t)(n >> 8);
    o[2] = (uint8_t)n;
    return 3u;
}

static size_t t_tlv(uint8_t *o, uint8_t tag, const uint8_t *v, size_t n)
{
    size_t h;

    o[0] = tag;
    h = 1u + t_len(&o[1], n);
    if (n != 0u) {
        memmove(&o[h], v, n);
    }
    return h + n;
}

#define NONE (-1)
#define IMPLICIT (-2)

/*
 * A REF-AR-DO: aid_len NONE for '4F 00' (all), IMPLICIT for 'C0 00'; apdu NONE, 0 NEVER, 1 ALWAYS, 2 the filters; nfc
 * NONE, 0 or 1. Each object is built inside out, so no length is guessed.
 */
static size_t rule_of(uint8_t *o, const uint8_t *aid, int aid_len, const uint8_t *dev, size_t dev_len, int apdu, const uint8_t *filters,
                      size_t filters_len, int nfc)
{
    uint8_t ref[64];
    uint8_t ar[600];
    uint8_t body[700];
    size_t r = 0u;
    size_t a = 0u;
    size_t b = 0u;
    uint8_t one;

    if (aid_len == IMPLICIT) {
        r += t_tlv(&ref[r], 0xC0u, NULL, 0u);
    } else {
        r += t_tlv(&ref[r], 0x4Fu, aid, (aid_len == NONE) ? 0u : (size_t)aid_len);
    }
    r += t_tlv(&ref[r], 0xC1u, dev, dev_len);
    if (apdu == 2) {
        a += t_tlv(&ar[a], 0xD0u, filters, filters_len);
    } else if (apdu != NONE) {
        one = (uint8_t)apdu;
        a += t_tlv(&ar[a], 0xD0u, &one, 1u);
    }
    if (nfc != NONE) {
        one = (uint8_t)nfc;
        a += t_tlv(&ar[a], 0xD1u, &one, 1u);
    }
    b += t_tlv(&body[b], 0xE1u, ref, r);
    b += t_tlv(&body[b], 0xE3u, ar, a);
    return t_tlv(o, 0xE2u, body, b);
}

static bool bytes_are(const uint8_t *got, size_t len, const uint8_t *want, size_t want_len)
{
    size_t i;

    if (len == want_len && memcmp(got, want, len) == 0) {
        return true;
    }
    printf("  got:     ");
    for (i = 0u; i < len; i++) {
        printf("%02X", got[i]);
    }
    printf("\n  expected:");
    for (i = 0u; i < want_len; i++) {
        printf("%02X", want[i]);
    }
    printf("\n");
    return false;
}

static bool contains(const uint8_t *hay, size_t len, const uint8_t *needle, size_t n)
{
    size_t i;

    for (i = 0u; i + n <= len; i++) {
        if (memcmp(&hay[i], needle, n) == 0) {
            return true;
        }
    }
    return false;
}

static bool hex_is(const uint8_t *got, size_t len, const char *hex)
{
    uint8_t want[700];
    size_t n = hex_bytes(hex, want, sizeof(want));

    return bytes_are(got, len, want, n);
}

/*
 * A command as a terminal sends it under T = 0 (TS 102 221 v18.4 clause 7.3.1.1.5): '6C XX' sends the header again with
 * that Le, '61 XX' fetches the data with GET RESPONSE. The status word at the end; the data in out / out_len.
 */
static unsigned send(const char *hex)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t n = hex_bytes(hex, apdu, sizeof(apdu));
    unsigned sw = run(apdu, n);

    if ((sw & 0xFF00u) == 0x6C00u) {
        apdu[n - 1u] = (uint8_t)sw;
        sw = run(apdu, n);
    }
    if ((sw & 0xFF00u) == 0x6100u) {
        uint8_t get[5] = { 0x00u, 0xC0u, 0x00u, 0x00u, (uint8_t)sw };

        sw = run(get, sizeof(get));
    }
    return sw;
}

/* ---- the codec ---- */

static void test_codec(void)
{
    static const struct {
        const char *in;
        unsigned sw;
        const char *norm;
    } ROWS[] = {
        /* Table 6-6: a REF-DO then an AR-DO, as is. */
        { "E20EE104C000C100E306D00101D10100", 0x9000u, "E20EE104C000C100E306D00101D10100" },
        /* Long-form lengths, shortest again (X.690 clause 8.1.3.2: the short form below 128). */
        { "E2810DE18104C000C100E38103D00101", 0x9000u, "E20BE104C000C100E303D00101" },
        /* Page 63: unknown BER-TLVs in the REF-DO and the AR-DO discarded, '63 82'. */
        { "E214E108C000C100DF7F0100E308D00101DF7F0255AA", 0x6382u, "E20BE104C000C100E303D00101" },
        { "E20EE104C000C100E306D001019F0100", 0x6382u, "E20BE104C000C100E303D00101" },
        /* Page 55: "If required data objects are missing ... '6A 80'": no AR-DO, no REF-DO, no DeviceAppID-REF-DO, empty AR-DO. */
        { "E206E104C000C100", 0x6A80u, "" },
        { "E205E303D00101", 0x6A80u, "" },
        { "E209E102C000E303D00101", 0x6A80u, "" },
        { "E208E104C000C100E300", 0x6A80u, "" },
        /* Page 65: "the order as defined in the DO description shall be enforced". */
        { "E20BE303D00101E104C000C100", 0x6A80u, "" },
        { "E20BE104C100C000E303D00101", 0x6A80u, "" },
        { "E20EE104C000C100E306D10101D00101", 0x6A80u, "" },
        /* Table 6-3: an AID of 5 to 16 octets; 'C0' empty. Table 6-4: 0, 20 or 32 octets. */
        { "E20FE1084F04A0000001C100E303D00101", 0x6A80u, "" },
        { "E20CE105C00100C100E303D00101", 0x6A80u, "" },
        { "E20CE105C000C10111E303D00101", 0x6A80u, "" },
        /* Table 6-8: one octet '00' or '01', or filters of eight octets. Table 6-9: '00' or '01'. */
        { "E20BE104C000C100E303D00102", 0x6A80u, "" },
        { "E20CE104C000C100E304D0020000", 0x6A80u, "" },
        { "E20BE104C000C100E303D10102", 0x6A80u, "" },
        { "E20EE104C000C100E306D00101D00101", 0x6A80u, "" },
        /* One REF-AR-DO, whole: no second, nothing after it, no other tag, no length past its end. */
        { "E20BE104C000C100E303D0010100", 0x6A80u, "" },
        { "E30BE104C000C100E303D00101", 0x6A80u, "" },
        { "E20CE104C000C100E303D00101", 0x6A80u, "" },
        { "E2", 0x6A80u, "" },
        { "", 0x6A80u, "" },
    };
    uint8_t in[700];
    uint8_t norm[URDOS_ARA_RULE_MAX];
    uint8_t want[700];
    uint8_t filters[URDOS_ARA_RULE_MAX];
    urdos_ara_parts parts;
    size_t i;
    size_t n;
    size_t got;
    size_t ref_len;
    uint8_t ref[URDOS_ARA_REF_MAX];
    bool apdu;
    bool nfc;
    const uint8_t *aid;
    size_t aid_len;
    bool valid;

    for (i = 0u; i < sizeof(ROWS) / sizeof(ROWS[0]); i++) {
        n = hex_bytes(ROWS[i].in, in, sizeof(in));
        got = 0u;
        CHECK_EQ_U(urdos_ara_rule_normalise(in, n, norm, sizeof(norm), &got), ROWS[i].sw);
        if (ROWS[i].sw != 0x6A80u) {
            CHECK(hex_is(norm, got, ROWS[i].norm));
        }
    }
    /* The card's build and normalise against this file's encoder, over every length of AID and DeviceAppID and filters to 63. */
    for (i = 0u; i < sizeof(filters); i++) {
        filters[i] = (uint8_t)(i * 7u + 1u);
    }
    /* AIDs of 5 to 16 octets: the ARA-C's 9 and 7 more, so no length reads past an array (ASan). */
    uint8_t aid16[16];
    memcpy(aid16, ARA_C_AID, sizeof(ARA_C_AID));
    memset(&aid16[sizeof(ARA_C_AID)], 0x33, sizeof(aid16) - sizeof(ARA_C_AID));
    for (int a = -2; a <= 16; a++) {
        static const size_t DEVS[3] = { 0u, 20u, 32u };

        if (a >= 0 && a < 5) {
            continue;
        }
        for (size_t d = 0u; d < 3u; d++) {
            for (int ap = -1; ap <= 2; ap++) {
                for (int nf = -1; nf <= 1; nf++) {
                    for (size_t f = 1u; f <= ((ap == 2) ? 56u : 1u); f += 11u) {
                        uint8_t dev[32];
                        size_t fl = (ap == 2) ? f * 8u : 0u;

                        if (ap == NONE && nf == NONE) {
                            continue;
                        }
                        memset(dev, 0x5A, sizeof(dev));
                        n = rule_of(want, aid16, (a == -2) ? IMPLICIT : (a == -1) ? NONE : a, dev, DEVS[d], ap, filters, fl, nf);
                        if (n > URDOS_ARA_RULE_MAX) {
                            CHECK_EQ_U(urdos_ara_rule_normalise(want, n, norm, sizeof(norm), &got), URDOS_SW_NOT_ENOUGH_MEMORY);
                            continue;
                        }
                        CHECK_EQ_U(urdos_ara_rule_normalise(want, n, norm, sizeof(norm), &got), URDOS_SW_OK);
                        CHECK(bytes_are(norm, got, want, n));
                        CHECK(urdos_ara_rule_parts(norm, got, &parts));
                        CHECK_EQ_U(urdos_ara_rule_build(parts.aid_ref, parts.aid_ref_len, parts.dev_ref, parts.dev_ref_len, parts.apdu,
                                                        parts.apdu_len, parts.nfc, parts.nfc_len, in, sizeof(in)),
                                   n);
                        CHECK(bytes_are(in, n, want, n));
                        CHECK(urdos_ara_ref_do_valid(parts.ref, parts.ref_len));
                    }
                }
            }
        }
    }
    /* Table 5-4: the four values of a Command-Delete and what is none. */
    CHECK_EQ_U((unsigned)urdos_ara_delete_parse(NULL, 0u, ref, &ref_len, &apdu, &nfc), (unsigned)URDOS_ARA_DELETE_ALL);
    n = hex_bytes("4F06A00000015101", in, sizeof(in));
    CHECK_EQ_U((unsigned)urdos_ara_delete_parse(in, n, ref, &ref_len, &apdu, &nfc), (unsigned)URDOS_ARA_DELETE_AID);
    CHECK(hex_is(ref, ref_len, "4F06A00000015101"));
    n = hex_bytes("E1824F06A00000015101C100", in, sizeof(in));
    CHECK_EQ_U((unsigned)urdos_ara_delete_parse(in, n, ref, &ref_len, &apdu, &nfc), 0xFFFFFFFFu);
    n = hex_bytes("E10A4F06A00000015101C100", in, sizeof(in));
    CHECK_EQ_U((unsigned)urdos_ara_delete_parse(in, n, ref, &ref_len, &apdu, &nfc), (unsigned)URDOS_ARA_DELETE_REF);
    CHECK(hex_is(ref, ref_len, "4F06A00000015101C100"));
    n = hex_bytes("E210E10A4F06A00000015101C100E302D100", in, sizeof(in));
    CHECK_EQ_U((unsigned)urdos_ara_delete_parse(in, n, ref, &ref_len, &apdu, &nfc), (unsigned)URDOS_ARA_DELETE_PARTS);
    CHECK(!apdu && nfc);
    /* Table 5-4: "must be empty (tag present, length field set to 0)". */
    n = hex_bytes("E211E10A4F06A00000015101C100E303D10100", in, sizeof(in));
    CHECK_EQ_U((unsigned)urdos_ara_delete_parse(in, n, ref, &ref_len, &apdu, &nfc), 0xFFFFFFFFu);
    n = hex_bytes("C100", in, sizeof(in));
    CHECK_EQ_U((unsigned)urdos_ara_delete_parse(in, n, ref, &ref_len, &apdu, &nfc), 0xFFFFFFFFu);
    n = hex_bytes("4F04A0000001", in, sizeof(in));
    CHECK_EQ_U((unsigned)urdos_ara_delete_parse(in, n, ref, &ref_len, &apdu, &nfc), 0xFFFFFFFFu);
    /* Table 5-7: AID-REF-DOs, each with an AID. */
    n = hex_bytes("4F06A000000151014F09A00000015141434C01", in, sizeof(in));
    CHECK(urdos_ara_register_aid(in, n, 1u, &aid, &aid_len, &valid) && aid_len == 9u && valid);
    CHECK(!urdos_ara_register_aid(in, n, 2u, &aid, &aid_len, &valid) && valid);
    n = hex_bytes("4F00", in, sizeof(in));
    CHECK(!urdos_ara_register_aid(in, n, 0u, &aid, &aid_len, &valid) && !valid);
    CHECK(!urdos_ara_register_aid(in, 0u, 0u, &aid, &aid_len, &valid) && !valid);
    /* A tag of two octets and lengths '81' and '82' (X.690 clauses 8.1.2.4 and 8.1.3.5); '83' and a cut tag are none. */
    {
        uint32_t tag = 0u;
        const uint8_t *v;
        size_t vl;
        size_t at = 0u;

        n = hex_bytes("DF2003010203", in, sizeof(in));
        CHECK(urdos_ara_tlv(in, n, &at, &tag, &v, &vl) && tag == 0xDF20u && vl == 3u && at == n);
        at = 0u;
        n = hex_bytes("E0830000", in, sizeof(in));
        CHECK(!urdos_ara_tlv(in, n, &at, &tag, &v, &vl));
        n = hex_bytes("DF", in, sizeof(in));
        CHECK(!urdos_ara_tlv(in, n, &at, &tag, &v, &vl));
        n = hex_bytes("E08200", in, sizeof(in));
        CHECK(!urdos_ara_tlv(in, n, &at, &tag, &v, &vl));
    }
}

/* ---- the rules on the file system ---- */

static urdos_ara_env env_of(void)
{
    urdos_ara_env env;
    struct urdos_platform *p = test_card_platform();

    env.fs = card.fs;
    env.platform = (p != NULL) ? &p->fs : NULL;
    env.random = NULL;
    env.ctx = NULL;
    env.scratch = scratch;
    env.tag = NULL;
    return env;
}

static uint8_t create(uint8_t kind, const uint8_t *aid, size_t aid_len, uint8_t pages, unsigned expected)
{
    urdos_ara_env env = env_of();
    urdos_ara_spec spec;
    uint8_t index = 0xFFu;

    memset(&spec, 0, sizeof(spec));
    spec.kind = kind;
    spec.aid_len = (uint8_t)aid_len;
    memcpy(spec.aid, aid, aid_len);
    spec.sd = MNO;
    spec.life_cycle = URDOS_ARA_SELECTABLE;
    spec.pages = pages;
    CHECK_EQ_U(urdos_ara_create(&env, &spec, &index), expected);
    return index;
}

static void fresh_ara(uint8_t pages)
{
    fresh_with(IMAGE);
    test_work_begins();
    CHECK_EQ_U(create(URDOS_ARA_KIND_M, ARA_M_AID, sizeof(ARA_M_AID), pages, URDOS_SW_OK), URDOS_ARA_M);
    test_work_ends();
}

static unsigned store_rule(uint8_t index, const char *hex)
{
    urdos_ara_env env = env_of();
    uint8_t rule[700];
    size_t n = hex_bytes(hex, rule, sizeof(rule));
    unsigned sw;

    test_work_begins();
    sw = urdos_ara_store_rule(&env, index, rule, n);
    test_work_ends();
    return sw;
}

/* The rules of one application, as Command-Get answers them ('FF 40' and its length stripped). */
static size_t own_rules(uint8_t index, uint8_t *dst, size_t cap)
{
    urdos_ara_env env = env_of();
    urdos_ara_query q;
    uint8_t buf[1100];
    uint16_t got = 0u;
    uint32_t total = 0u;
    size_t h;

    memset(&q, 0, sizeof(q));
    q.what = URDOS_ARA_OWN;
    q.app = index;
    q.sha256 = true;
    q.dodf2 = true;
    CHECK_EQ_U(urdos_ara_response(&env, &q, 0u, buf, (uint16_t)sizeof(buf), &got, &total), URDOS_SW_OK);
    CHECK_EQ_U(got, total);
    if (got < 3u || buf[0] != 0xFFu || buf[1] != 0x40u) {
        CHECK(false);
        return 0u;
    }
    h = (buf[2] < 0x80u) ? 3u : (buf[2] == 0x81u ? 4u : 5u);
    CHECK(got - h <= cap);
    memcpy(dst, &buf[h], got - h);
    return got - h;
}

static bool own_is(uint8_t index, const char *hex)
{
    uint8_t rules[1100];
    size_t n = own_rules(index, rules, sizeof(rules));

    return hex_is(rules, n, hex);
}

#define REF_X "E10A4F06A00000015101C100"
#define APDU_ALWAYS "D00101"
#define APDU_NEVER "D00100"
#define NFC_ALWAYS "D10101"
#define NFC_NEVER "D10100"

static void test_overwrites(void)
{
    /* Table 5-3, its nine rows: the rule in the ARA, the rule in STORE DATA, the result. */
    static const struct {
        const char *stored;
        const char *stored_len;
        const char *sent;
        const char *sent_len;
        const char *result;
    } ROWS[] = {
        { NFC_ALWAYS, "03", APDU_NEVER, "03", "E214" REF_X "E306" APDU_NEVER NFC_ALWAYS },
        { APDU_ALWAYS, "03", NFC_NEVER, "03", "E214" REF_X "E306" APDU_ALWAYS NFC_NEVER },
        { APDU_ALWAYS, "03", APDU_NEVER, "03", "E211" REF_X "E303" APDU_NEVER },
        { NFC_ALWAYS, "03", NFC_NEVER, "03", "E211" REF_X "E303" NFC_NEVER },
        { APDU_ALWAYS NFC_ALWAYS, "06", APDU_NEVER, "03", "E214" REF_X "E306" APDU_NEVER NFC_ALWAYS },
        { APDU_ALWAYS NFC_ALWAYS, "06", NFC_NEVER, "03", "E214" REF_X "E306" APDU_ALWAYS NFC_NEVER },
        { NFC_ALWAYS, "03", APDU_NEVER NFC_NEVER, "06", "E214" REF_X "E306" APDU_NEVER NFC_NEVER },
        { APDU_ALWAYS, "03", APDU_NEVER NFC_NEVER, "06", "E214" REF_X "E306" APDU_NEVER NFC_NEVER },
        { APDU_ALWAYS NFC_ALWAYS, "06", APDU_NEVER NFC_NEVER, "06", "E214" REF_X "E306" APDU_NEVER NFC_NEVER },
    };
    char text[200];
    size_t i;

    for (i = 0u; i < sizeof(ROWS) / sizeof(ROWS[0]); i++) {
        fresh_ara(2u);
        snprintf(text, sizeof(text), "E2%02X" REF_X "E3%s%s", 12u + 2u + (unsigned)(strlen(ROWS[i].stored) / 2u), ROWS[i].stored_len, ROWS[i].stored);
        CHECK_EQ_U(store_rule(URDOS_ARA_M, text), URDOS_SW_OK);
        snprintf(text, sizeof(text), "E2%02X" REF_X "E3%s%s", 12u + 2u + (unsigned)(strlen(ROWS[i].sent) / 2u), ROWS[i].sent_len, ROWS[i].sent);
        CHECK_EQ_U(store_rule(URDOS_ARA_M, text), URDOS_SW_OK);
        CHECK(own_is(URDOS_ARA_M, ROWS[i].result));
    }
}

static void test_deletes(void)
{
    urdos_ara_env env = env_of();
    uint8_t value[64];
    size_t n;

    /* Table 5-5: the REF-AR-DO names the parts; a rule left with neither goes. */
    fresh_ara(2u);
    env = env_of();
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E214" REF_X "E306" APDU_ALWAYS NFC_ALWAYS), URDOS_SW_OK);
    n = hex_bytes("E210" REF_X "E302D000", value, sizeof(value));
    test_work_begins();
    CHECK_EQ_U(urdos_ara_delete_rules(&env, URDOS_ARA_M, value, n), URDOS_SW_OK);
    test_work_ends();
    CHECK(own_is(URDOS_ARA_M, "E211" REF_X "E303" NFC_ALWAYS));
    /* The APDU-AR-DO already gone: "If the Command-Delete refers to a rule already deleted, then the response shall be SW '6A 88'". */
    test_work_begins();
    CHECK_EQ_U(urdos_ara_delete_rules(&env, URDOS_ARA_M, value, n), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    n = hex_bytes("E212" REF_X "E304D000D100", value, sizeof(value));
    CHECK_EQ_U(urdos_ara_delete_rules(&env, URDOS_ARA_M, value, n), URDOS_SW_OK);
    test_work_ends();
    CHECK(own_is(URDOS_ARA_M, ""));
    /* NFC-AR-DO only: the APDU-AR-DO remains. */
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E214" REF_X "E306" APDU_NEVER NFC_ALWAYS), URDOS_SW_OK);
    n = hex_bytes("E210" REF_X "E302D100", value, sizeof(value));
    test_work_begins();
    CHECK_EQ_U(urdos_ara_delete_rules(&env, URDOS_ARA_M, value, n), URDOS_SW_OK);
    test_work_ends();
    CHECK(own_is(URDOS_ARA_M, "E211" REF_X "E303" APDU_NEVER));
    /* An AID-REF-DO takes every rule of the AID, a REF-DO one rule, empty all of them. */
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E225E11E4F06A00000015101C11411111111111111111111111111111111111111" "11" "E303" APDU_ALWAYS), URDOS_SW_OK);
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E225E11E4F06A00000015101C114111111111111111111111111111111111111" "11" "E303" APDU_ALWAYS), 0x6A80u);
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E211E10A4F06A00000015102C100E303" APDU_ALWAYS), URDOS_SW_OK);
    n = hex_bytes("4F06A00000015101", value, sizeof(value));
    test_work_begins();
    CHECK_EQ_U(urdos_ara_delete_rules(&env, URDOS_ARA_M, value, n), URDOS_SW_OK);
    test_work_ends();
    CHECK(own_is(URDOS_ARA_M, "E211E10A4F06A00000015102C100E303" APDU_ALWAYS));
    n = hex_bytes("E10A4F06A00000015102C100", value, sizeof(value));
    test_work_begins();
    CHECK_EQ_U(urdos_ara_delete_rules(&env, URDOS_ARA_M, value, n), URDOS_SW_OK);
    CHECK_EQ_U(urdos_ara_delete_rules(&env, URDOS_ARA_M, value, n), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    CHECK_EQ_U(urdos_ara_delete_rules(&env, URDOS_ARA_M, NULL, 0u), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    n = hex_bytes("C100", value, sizeof(value));
    CHECK_EQ_U(urdos_ara_delete_rules(&env, URDOS_ARA_M, value, n), URDOS_SW_INCORRECT_DATA);
    test_work_ends();
}

static void test_store_rules(void)
{
    urdos_ara_env env;
    uint8_t rule[600];
    uint8_t want[2200];
    uint8_t all[2200];
    size_t want_len = 0u;
    size_t n;
    unsigned i;
    urdos_ara a;
    uint8_t c;

    fresh_ara(2u);
    env = env_of();
    /* Clause 2.1: one ARA-M, its AID; clause 2.2: an ARA-C has its own AID; the domain made first. */
    test_work_begins();
    (void)create(URDOS_ARA_KIND_M, ARA_M_AID, sizeof(ARA_M_AID), 1u, URDOS_SW_FILE_ID_EXISTS);
    (void)create(URDOS_ARA_KIND_C, ARA_M_AID, sizeof(ARA_M_AID), 1u, URDOS_SW_INCORRECT_DATA);
    (void)create(URDOS_ARA_KIND_M, ARA_C_AID, sizeof(ARA_C_AID), 1u, URDOS_SW_INCORRECT_DATA);
    (void)create(URDOS_ARA_KIND_C, ARA_C_AID, 4u, 1u, URDOS_SW_INCORRECT_DATA);
    (void)create(URDOS_ARA_KIND_C, ARA_C_AID, sizeof(ARA_C_AID), URDOS_ARA_PAGES_MAX + 1u, URDOS_SW_INCORRECT_DATA);
    c = create(URDOS_ARA_KIND_C, ARA_C_AID, sizeof(ARA_C_AID), 1u, URDOS_SW_OK);
    (void)create(URDOS_ARA_KIND_C, ARA_C_AID, sizeof(ARA_C_AID), 1u, URDOS_SW_FILE_ID_EXISTS);
    test_work_ends();
    CHECK_EQ_U(c, 1u);
    CHECK(urdos_ara_read(card.fs, c, &a) && a.registered && a.kind == URDOS_ARA_KIND_C);
    /* Page 55: "a REF-DO which exactly corresponds to the REF-DO of an access rule already defined in another ARA ... '6A 89'". */
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E211" REF_X "E303" APDU_ALWAYS), URDOS_SW_OK);
    CHECK_EQ_U(store_rule(c, "E211" REF_X "E303" APDU_NEVER), URDOS_SW_FILE_ID_EXISTS);
    /* "If a specific rule is to be stored and a generic rule with the same AID ... exists ... the specific rule will be stored". */
    CHECK_EQ_U(store_rule(c, "E225E11E4F06A00000015101C11422222222222222222222222222222222222222" "22" "E303" APDU_NEVER), URDOS_SW_OK);
    /*
     * Page 55, "ARA-M not available", never holds: the OS ARA-M is there, enabled, and finds every
     * ARA-C. An ARA-C takes a rule with the profile's ARA-M instance LOCKED, and with none at all.
     */
    test_work_begins();
    CHECK_EQ_U(urdos_ara_set_life_cycle(&env, URDOS_ARA_M, URDOS_ARA_SELECTABLE | URDOS_ARA_LOCKED_BIT), URDOS_SW_OK);
    test_work_ends();
    CHECK_EQ_U(store_rule(c, "E211E10A4F06A00000015102C100E303" APDU_NEVER), URDOS_SW_OK);
    test_work_begins();
    CHECK_EQ_U(urdos_ara_set_life_cycle(&env, URDOS_ARA_M, URDOS_ARA_SELECTABLE), URDOS_SW_OK);
    CHECK_EQ_U(urdos_ara_set_life_cycle(&env, URDOS_ARA_M, 0x05u), URDOS_SW_INCORRECT_DATA);
    test_work_ends();
    /* The instance gone leaves the ARA-C registered; a Register is taken, an unknown AID ignored (Table 5-7). */
    test_work_begins();
    CHECK_EQ_U(urdos_ara_delete(&env, URDOS_ARA_M), URDOS_SW_OK);
    test_work_ends();
    CHECK(urdos_ara_read(card.fs, c, &a) && a.registered);
    CHECK_EQ_U(store_rule(c, "E211E10A4F06A00000015103C100E303" APDU_NEVER), URDOS_SW_OK);
    test_work_begins();
    CHECK_EQ_U(create(URDOS_ARA_KIND_M, ARA_M_AID, sizeof(ARA_M_AID), 2u, URDOS_SW_OK), URDOS_ARA_M);
    n = hex_bytes("4F06A000000151774F09A00000015141434C01", rule, sizeof(rule));
    CHECK_EQ_U(urdos_ara_register(&env, rule, n), URDOS_SW_OK);
    n = hex_bytes("4F02A000", rule, sizeof(rule));
    CHECK_EQ_U(urdos_ara_register(&env, rule, n), URDOS_SW_INCORRECT_DATA);
    test_work_ends();
    CHECK(urdos_ara_read(card.fs, c, &a) && a.registered);
    /* Clause 2.2.1: an ARA-C deleted, "all the rules stored to that ARA-C will be deleted". */
    test_work_begins();
    CHECK_EQ_U(urdos_ara_delete(&env, c), URDOS_SW_OK);
    CHECK_EQ_U(urdos_ara_delete(&env, c), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    test_work_ends();
    CHECK(!urdos_ara_read(card.fs, c, &a));

    /* Rules past a page and past the next, then the first and a middle one taken out: what follows moves down whole. */
    fresh_ara(3u);
    for (i = 0u; i < 9u; i++) {
        uint8_t aid[6] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, (uint8_t)(0x10u + i) };
        uint8_t dev[20];
        uint8_t filters[48];

        memset(dev, (int)(0x30u + i), sizeof(dev));
        memset(filters, (int)i, sizeof(filters));
        n = rule_of(rule, aid, 6, dev, sizeof(dev), 2, filters, 8u * (1u + i % 6u), (int)(i & 1u));
        test_work_begins();
        env = env_of();
        CHECK_EQ_U(urdos_ara_store_rule(&env, URDOS_ARA_M, rule, n), URDOS_SW_OK);
        test_work_ends();
        if (i != 0u && i != 4u) {
            memcpy(&want[want_len], rule, n);
            want_len += n;
        }
    }
    test_work_begins();
    n = hex_bytes("4F06A00000015110", rule, sizeof(rule));
    CHECK_EQ_U(urdos_ara_delete_rules(&env, URDOS_ARA_M, rule, n), URDOS_SW_OK);
    n = hex_bytes("4F06A00000015114", rule, sizeof(rule));
    CHECK_EQ_U(urdos_ara_delete_rules(&env, URDOS_ARA_M, rule, n), URDOS_SW_OK);
    test_work_ends();
    n = own_rules(URDOS_ARA_M, all, sizeof(all));
    CHECK(bytes_are(all, n, want, want_len));
    /* Table 5-15 "Not enough memory space": a rule past the pages, nothing written. */
    fresh_ara(1u);
    for (i = 0u;; i++) {
        uint8_t aid[6] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, (uint8_t)i };
        uint8_t filters[64];
        unsigned sw;

        memset(filters, 0x11, sizeof(filters));
        n = rule_of(rule, aid, 6, NULL, 0u, 2, filters, sizeof(filters), NONE);
        test_work_begins();
        env = env_of();
        sw = urdos_ara_store_rule(&env, URDOS_ARA_M, rule, n);
        test_work_ends();
        if (sw != URDOS_SW_OK || i > 10u) {
            CHECK_EQ_U(sw, URDOS_SW_NOT_ENOUGH_MEMORY);
            CHECK_EQ_U(i, URDOS_ARA_PAGE / n);
            break;
        }
    }
    CHECK(urdos_ara_read(card.fs, URDOS_ARA_M, &a) && a.used == (URDOS_ARA_PAGE / n) * n);
    /* A rule longer than the card takes. */
    memset(rule, 0, sizeof(rule));
    n = rule_of(rule, AID_X, 6, NULL, 0u, 2, want, 560u, NONE);
    test_work_begins();
    CHECK_EQ_U(urdos_ara_store_rule(&env, URDOS_ARA_M, rule, n), URDOS_SW_NOT_ENOUGH_MEMORY);
    test_work_ends();
}

/* ---- the Device Interface ---- */

#define SELECT_ARA_M "00A4040009A00000015141434C00"

static size_t response_rules(uint8_t *got, size_t cap)
{
    /* GET DATA [All] and its [Next]s, Le '00', the value of 'FF 40' whole. */
    uint8_t whole[2200];
    size_t len = 0u;
    size_t total;
    size_t h;
    unsigned sw = send("80CAFF4000");
    unsigned rounds = 0u;

    if (sw != 0x9000u || out_len < 5u) {
        CHECK_EQ_U(sw, 0x9000u);
        return 0u;
    }
    memcpy(whole, out, out_len - 2u);
    len = out_len - 2u;
    h = (whole[2] < 0x80u) ? 3u : (whole[2] == 0x81u ? 4u : 5u);
    total = (whole[2] < 0x80u) ? whole[2] : (whole[2] == 0x81u ? whole[3] : ((size_t)whole[3] << 8 | whole[4]));
    while (len < h + total && rounds++ < 20u) {
        CHECK_EQ_U(send("80CAFF6000"), 0x9000u);
        if (out_len < 2u || len + out_len - 2u > sizeof(whole)) {
            CHECK(false);
            return 0u;
        }
        memcpy(&whole[len], out, out_len - 2u);
        len += out_len - 2u;
    }
    CHECK_EQ_U(len, h + total);
    CHECK(len - h <= cap);
    memcpy(got, &whole[h], len - h);
    return len - h;
}

/* A command as the T = 1 reader of core/src/iso_t1.c gives it: the whole R-APDU, the status word at its end. */
static unsigned t1(const char *hex, uint8_t *data, size_t *len)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    uint8_t got[URDOS_RESPONSE_MAX + 2u];
    size_t n = hex_bytes(hex, apdu, sizeof(apdu));
    size_t g = urdos_t1_apdu(&card, NULL, 0u, apdu, n, got, sizeof(got));

    *len = 0u;
    if (g < 2u) {
        return 0u;
    }
    memcpy(data, got, g - 2u);
    *len = g - 2u;
    return ((unsigned)got[g - 2u] << 8) | got[g - 1u];
}

static void test_device(void)
{
    uint8_t rules[2200];
    uint8_t want[2200];
    uint8_t tag[8];
    uint8_t dev32[32];
    size_t n;
    size_t w;
    urdos_ara_env env;
    uint8_t c;

    fresh_ara(4u);
    /* SELECT: '6F' with the AID in '84' (GPCS v2.4 Table 11-82). */
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK(data_is("6F0B8409A00000015141434C00"));
    CHECK_EQ_U(card.sel.application, URDOS_APPLICATION_ARA);
    /* Clause 4.4: [Config] right after the SELECT, answered with 'DF 21' and the version 1.2.0 of Table 6-12. */
    CHECK_EQ_U(send("80CADF2108E405E60301020000"), 0x6A80u);
    CHECK_EQ_U(send("80CADF2107E405E603010200"), 0x6985u);
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CADF2107E405E603010200"), 0x9000u);
    CHECK(data_is("DF2107E505E603010200"));
    /* Table 4-2: no rule, 'FF 40 00' (clause 4.1.2.2). */
    CHECK_EQ_U(send("80CAFF4000"), 0x9000u);
    CHECK(data_is("FF4000"));
    /* Table 4-6: data where none goes, a P1 P2 of none of the five, [Next] without [All]. */
    CHECK_EQ_U(send("80CAFF400100"), 0x6700u);
    CHECK_EQ_U(send("80CAFF4100"), 0x6A86u);
    CHECK_EQ_U(send("80CAFF6000"), 0x6985u);
    /* Clause 5 (page 50): STORE DATA sent directly is refused; another instruction is none. */
    CHECK_EQ_U(send("80E29000060F040201AABB"), 0x6982u);
    CHECK_EQ_U(send("80F00000"), 0x6D00u);
    /* Table 4-4: the refresh tag, the same until a rule changes, then another. */
    CHECK_EQ_U(send("80CADF2000"), 0x9000u);
    CHECK(out_len == 13u && out[0] == 0xDFu && out[1] == 0x20u && out[2] == 0x08u);
    memcpy(tag, &out[3], 8u);
    CHECK_EQ_U(send("80CADF2000"), 0x9000u);
    CHECK(memcmp(tag, &out[3], 8u) == 0);
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E211" REF_X "E303" APDU_ALWAYS), URDOS_SW_OK);
    CHECK_EQ_U(send("80CADF2000"), 0x9000u);
    CHECK(memcmp(tag, &out[3], 8u) != 0);
    /* Rules of every DeviceAppID length, one ARA-C's beside the ARA-M's, past one response. */
    test_work_begins();
    c = create(URDOS_ARA_KIND_C, ARA_C_AID, sizeof(ARA_C_AID), 2u, URDOS_SW_OK);
    test_work_ends();
    memset(dev32, 0x77, sizeof(dev32));
    w = 0u;
    w += rule_of(&want[w], AID_X, 6, NULL, 0u, 1, NULL, 0u, NONE);
    for (unsigned i = 0u; i < 6u; i++) {
        uint8_t aid[6] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, (uint8_t)(0x20u + i) };
        uint8_t filters[64];
        uint8_t rule[200];
        size_t r;

        memset(filters, (int)i, sizeof(filters));
        r = rule_of(rule, aid, 6, dev32, 20u, 2, filters, sizeof(filters), 1);
        env = env_of();
        test_work_begins();
        CHECK_EQ_U(urdos_ara_store_rule(&env, (i < 3u) ? URDOS_ARA_M : c, rule, r), URDOS_SW_OK);
        test_work_ends();
        memcpy(&want[w], rule, r);
        w += r;
    }
    {
        uint8_t rule[200];
        size_t r = rule_of(rule, AID_Y, 6, dev32, 32u, 0, NULL, 0u, 0);

        env = env_of();
        test_work_begins();
        CHECK_EQ_U(urdos_ara_store_rule(&env, c, rule, r), URDOS_SW_OK);
        test_work_ends();
        /* The ARA-M's three, then the ARA-C's: the consolidated set in the order of the applications. */
        memmove(&want[w], rule, r);
    }
    /* An ACE of v1.2.0: every rule, the SHA-256 one last. */
    n = response_rules(rules, sizeof(rules));
    {
        uint8_t ordered[2200];
        size_t r = rule_of(ordered, AID_Y, 6, dev32, 32u, 0, NULL, 0u, 0);

        memcpy(&want[w], ordered, r);
        CHECK(bytes_are(rules, n, want, w + r));
    }
    /* Clause 4.1.2.2, "Concurrency": a rule stored between [All] and [Next], '69 84'; to an ACE of v1.0, '69 85'. */
    CHECK_EQ_U(send("80CAFF4000"), 0x9000u);
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E211" REF_X "E303" APDU_NEVER), URDOS_SW_OK);
    CHECK_EQ_U(send("80CAFF6000"), 0x6984u);
    CHECK_EQ_U(send("80CAFF6000"), 0x6985u);
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    /* No [Config]: an ACE of v1.0 (clause 4.4.1.2), given no rule with a SHA-256 DeviceAppID (clause 4.4.1.4). */
    n = response_rules(rules, sizeof(rules));
    w = rule_of(want, AID_X, 6, NULL, 0u, 0, NULL, 0u, NONE);
    CHECK(n > w && contains(rules, n, want, w));
    CHECK(n == 0u || !contains(rules, n, dev32, 32u));
    CHECK_EQ_U(send("80CAFF4000"), 0x9000u);
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E211" REF_X "E303" APDU_ALWAYS), URDOS_SW_OK);
    CHECK_EQ_U(send("80CAFF6000"), 0x6985u);
    /* An ACE of v1.1.0 is given none either. */
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CADF2107E405E603010100"), 0x9000u);
    n = response_rules(rules, sizeof(rules));
    CHECK(n != 0u && !contains(rules, n, dev32, 32u));
    /* Under T = 1 the last part, shorter than Le '00', comes by GET RESPONSE inside iso_t1.c: [Next] after it is refused. */
    {
        uint8_t whole[2200];
        uint8_t part[URDOS_RESPONSE_MAX];
        size_t at = 0u;
        size_t len = 0u;
        unsigned rounds = 0u;

        CHECK_EQ_U(t1("80CAFF4000", part, &len), 0x9000u);
        memcpy(whole, part, len);
        at = len;
        while (len == URDOS_RESPONSE_MAX && rounds++ < 20u && at + URDOS_RESPONSE_MAX <= sizeof(whole)) {
            CHECK_EQ_U(t1("80CAFF6000", part, &len), 0x9000u);
            memcpy(&whole[at], part, len);
            at += len;
        }
        CHECK(at > 5u && whole[2] == 0x82u && at == 5u + (((size_t)whole[3] << 8) | whole[4]));
        CHECK(at >= 4u && bytes_are(&whole[5], at - 5u, rules, n));
        CHECK_EQ_U(t1("80CAFF6000", part, &len), 0x6985u);
        /* And under T = 0, the header sent again after '6C XX' gives the same last part (core/src/ara.c window). */
        {
            unsigned sw = 0u;
            char text[16];

            CHECK_EQ_U(run_hex("80CAFF4000"), 0x9000u);
            for (rounds = 0u; rounds < 20u && (sw = run_hex("80CAFF6000")) == 0x9000u; rounds++) {
            }
            CHECK_EQ_U(sw & 0xFF00u, 0x6C00u);
            snprintf(text, sizeof(text), "80CAFF60%02X", sw & 0xFFu);
            CHECK_EQ_U(run_hex(text), 0x9000u);
            CHECK(out_len == (sw & 0xFFu) + 2u && bytes_are(out, out_len - 2u, &rules[n - (sw & 0xFFu)], sw & 0xFFu));
            CHECK_EQ_U(run_hex(text), 0x6985u);
        }
    }
    /* Le smaller than the response: that many octets, the rest by [Next]. */
    CHECK_EQ_U(send("80CAFF4010"), 0x9000u);
    CHECK_EQ_U(out_len, 0x12u);
    CHECK_EQ_U(send("80CAFF6010"), 0x9000u);
    CHECK_EQ_U(out_len, 0x12u);
    /* An ARA-C answers no GET DATA (clause 4.1); a LOCKED ARA-C is not selectable (clause 4, page 31). */
    CHECK_EQ_U(send("00A4040009A00000015141434C01"), 0x9000u);
    CHECK_EQ_U(send("80CAFF4000"), 0x6D00u);
    env = env_of();
    test_work_begins();
    CHECK_EQ_U(urdos_ara_set_life_cycle(&env, c, URDOS_ARA_SELECTABLE | URDOS_ARA_LOCKED_BIT), URDOS_SW_OK);
    test_work_ends();
    /* GPCS v2.4 Table 11-84 "Selected Application / file not found", as a domain of the name that is not selectable. */
    CHECK_EQ_U(send("00A4040009A00000015141434C01"), 0x6A82u);
    /* A SELECT that fails leaves the selection as it was: the ARA-C. */
    CHECK(card.sel.application == URDOS_APPLICATION_ARA && card.sel.domain == c);
    /*
     * The OS ARA-M answers at its AID whatever state the profile's instance of it is in; a LOCKED
     * instance's rules are left out like a LOCKED ARA-C's, and the ARA-C's here are LOCKED too: no rule.
     */
    test_work_begins();
    CHECK_EQ_U(urdos_ara_set_life_cycle(&env, URDOS_ARA_M, URDOS_ARA_SELECTABLE | URDOS_ARA_LOCKED_BIT), URDOS_SW_OK);
    test_work_ends();
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK(card.sel.application == URDOS_APPLICATION_ARA && card.sel.domain == URDOS_ARA_M);
    CHECK_EQ_U(send("80CAFF4000"), 0x9000u);
    CHECK(data_is("FF4000"));
}

static void test_specific(void)
{
    uint8_t dev20[20];

    memset(dev20, 0x11, sizeof(dev20));
    fresh_ara(4u);
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CADF2107E405E603010200"), 0x9000u);
    /* Clause 4.1.2.2: no rule for the REF-DO, '6A 88'. */
    CHECK_EQ_U(send("80CAFF500CE10A4F06A00000015101C100"), 0x6A88u);
    /* Table 4-3: the AR-DO of the rule. */
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E214" REF_X "E306" APDU_ALWAYS NFC_NEVER), URDOS_SW_OK);
    CHECK_EQ_U(send("80CAFF500CE10A4F06A00000015101C100"), 0x9000u);
    CHECK(data_is("FF5008E306D00101D10100"));
    /* Clause 4.2.3 B-1: the generic query for an AID that has a rule for a specific device application elsewhere, NEVER. */
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E225E11E4F06A00000015102C1141111111111111111111111111111111111111111E303D00101"), URDOS_SW_OK);
    CHECK_EQ_U(send("80CAFF500CE10A4F06A00000015102C100"), 0x9000u);
    CHECK(data_is("FF5005E303D00100"));
    /* The specific one itself. */
    CHECK_EQ_U(send("80CAFF5020E11E4F06A00000015102C1141111111111111111111111111111111111111111"), 0x9000u);
    CHECK(data_is("FF5005E303D00101"));
    /* Clause 4.1 (page 32): [Specific] answers from the consolidated set, an ARA-C's rules with the ARA-M's; filters as stored. */
    {
        urdos_ara_env env = env_of();
        urdos_ara_spec spec;
        uint8_t c = 0u;
        uint8_t rule[64];
        size_t n;

        memset(&spec, 0, sizeof(spec));
        spec.kind = URDOS_ARA_KIND_C;
        spec.aid_len = sizeof(ARA_C_AID);
        memcpy(spec.aid, ARA_C_AID, sizeof(ARA_C_AID));
        spec.life_cycle = URDOS_ARA_SELECTABLE;
        spec.pages = 1u;
        test_work_begins();
        CHECK_EQ_U(urdos_ara_create(&env, &spec, &c), URDOS_SW_OK);
        test_work_ends();
        CHECK_EQ_U(store_rule(URDOS_ARA_M, "E218E10A4F06A00000015103C100E30AD0088000000080000000"), URDOS_SW_OK);
        n = hex_bytes("E218E10A4F06A00000015104C100E30AD0080000000000000000", rule, sizeof(rule));
        test_work_begins();
        CHECK_EQ_U(urdos_ara_store_rule(&env, c, rule, n), URDOS_SW_OK);
        test_work_ends();
        CHECK_EQ_U(send("80CAFF500CE10A4F06A00000015103C100"), 0x9000u);
        CHECK(data_is("FF500CE30AD0088000000080000000"));
        CHECK_EQ_U(send("80CAFF500CE10A4F06A00000015104C100"), 0x9000u);
        CHECK(data_is("FF500CE30AD0080000000000000000"));
        /* Clause 2.2.1: a LOCKED ARA-C's rules are ignored. */
        test_work_begins();
        CHECK_EQ_U(urdos_ara_set_life_cycle(&env, c, URDOS_ARA_SELECTABLE | URDOS_ARA_LOCKED_BIT), URDOS_SW_OK);
        test_work_ends();
        CHECK_EQ_U(send("80CAFF500CE10A4F06A00000015104C100"), 0x6A88u);
    }
    /* Table 4-6: a REF-DO that is none, '6A 80'; none at all, '67 00'. */
    CHECK_EQ_U(send("80CAFF5004E102C000"), 0x6A80u);
    CHECK_EQ_U(send("80CAFF5004E302C000"), 0x6A80u);
    CHECK_EQ_U(send("80CAFF5000"), 0x6700u);
}

/* ---- the Remote Management Interface ---- */

static void use(uint8_t transport, uint16_t room)
{
    memset(&call, 0, sizeof(call));
    call.transport = (urdos_sd_transport)transport;
    call.domain = MNO;
    call.key_domain = MNO;
    call.key_version = 0x30u;
    call.level = LEVEL;
    call.response_room = room;
}

static unsigned sd_command(urdos_sd_handler *handler, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    urdos_command cmd;
    unsigned sw;

    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = cla;
    cmd.ins = ins;
    cmd.p1 = p1;
    cmd.p2 = p2;
    cmd.has_p3 = true;
    cmd.data = (len > 0u) ? data : NULL;
    cmd.data_len = (uint16_t)len;
    memset(answer, 0xEEu, sizeof(answer));
    resp.buf = answer;
    resp.len = 0u;
    test_work_begins();
    sw = handler(&card, &call, &cmd, &resp);
    test_work_ends();
    return sw;
}

static unsigned perso(const uint8_t *aid, size_t aid_len)
{
    uint8_t data[40];
    size_t n = 0u;

    data[n++] = 0x00u;
    data[n++] = 0x00u;
    data[n++] = (uint8_t)aid_len;
    memcpy(&data[n], aid, aid_len);
    n += aid_len;
    data[n++] = 0x00u;
    data[n++] = 0x00u;
    data[n++] = 0x00u;
    return sd_command(urdos_sd_install, 0x80u, 0xE6u, 0x20u, 0x00u, data, n);
}

static unsigned rstore(uint8_t cla, uint8_t p1, uint8_t p2, const char *hex)
{
    uint8_t data[300];
    size_t n = hex_bytes(hex, data, sizeof(data));

    return sd_command(urdos_sd_store_data, cla, 0xE2u, p1, p2, data, n);
}

static bool answer_is(const char *hex)
{
    return hex_is(answer, resp.len, hex);
}

static void test_remote(void)
{
    uint8_t tag[8];
    uint8_t c;
    urdos_ara_env env;

    fresh_ara(4u);
    use(URDOS_SD_BY_SCP03, URDOS_RESPONSE_MAX);
    /* CIC v2.1 clause 5.8.8.1: an Application of another domain, '69 85'. */
    test_work_begins();
    env = env_of();
    {
        urdos_ara_spec spec;

        memset(&spec, 0, sizeof(spec));
        spec.kind = URDOS_ARA_KIND_C;
        spec.aid_len = sizeof(ARA_C_AID);
        memcpy(spec.aid, ARA_C_AID, sizeof(ARA_C_AID));
        spec.sd = 1u;
        spec.life_cycle = URDOS_ARA_SELECTABLE;
        spec.pages = 1u;
        CHECK_EQ_U(urdos_ara_create(&env, &spec, &c), URDOS_SW_OK);
    }
    test_work_ends();
    CHECK_EQ_U(perso(ARA_C_AID, sizeof(ARA_C_AID)), 0x6985u);
    /* INSTALL [for personalization], then STORE DATA (Command-Store-REF-AR-DO) whole, P1 '90' (last block, BER-TLV, case 3). */
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK(card.load.perso.active && card.load.perso.ara);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "F013E211" REF_X "E303" APDU_ALWAYS), 0x9000u);
    CHECK(!card.load.perso.active);
    CHECK(own_is(URDOS_ARA_M, "E211" REF_X "E303" APDU_ALWAYS));
    /* Command-Get (P1 '91': case 4): 'FF 40' with the ARA's own. */
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "F300"), 0x9000u);
    CHECK(answer_is("FF4013E211" REF_X "E303" APDU_ALWAYS));
    /* Table 5-1: b1 against the Command_Type, '6A 86'; b5 b4 not '10', '6A 86'. */
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "F300"), 0x6A86u);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x81u, 0x00u, "F300"), 0x6A86u);
    /* Command-Update-Refresh-Tag-DO moves the ARA-M's tag (Table 5-6). */
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CADF2000"), 0x9000u);
    memcpy(tag, &out[3], 8u);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "F200"), 0x9000u);
    CHECK_EQ_U(send("80CADF2000"), 0x9000u);
    CHECK(memcmp(tag, &out[3], 8u) != 0);
    /* Command-Get-Device-Config-DO: the ACEs since power-up, each configuration once (Table 5-14). */
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "F800"), 0x9000u);
    CHECK(answer_is("FF7F07E405E603010000"));
    /* Command-Register-Client-AIDs-DO and Command-Get-Client-AIDs-DO (Tables 5-7 and 5-13). */
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "F600"), 0x9000u);
    CHECK(answer_is("FF700B4F09A00000015141434C01"));
    /* The ARA-C of the other domain, through that domain: it lacks Trusted Path (CIC v2.1 clause 5.8.8, '69 85'). */
    use(URDOS_SD_BY_SCP03, URDOS_RESPONSE_MAX);
    call.domain = 1u;
    call.key_domain = 1u;
    CHECK_EQ_U(perso(ARA_C_AID, sizeof(ARA_C_AID)), 0x6985u);
    CHECK(!card.load.perso.active);
    /* A second ARA-C, of the MNO-SD (A416: the associated security domain administers it), its privileges as given. */
    {
        static const uint8_t AID2[] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x41u, 0x43u, 0x4Cu, 0x02u };
        urdos_ara_spec spec;
        urdos_ara got;

        memset(&spec, 0, sizeof(spec));
        spec.kind = URDOS_ARA_KIND_C;
        spec.aid_len = sizeof(AID2);
        memcpy(spec.aid, AID2, sizeof(AID2));
        spec.sd = MNO;
        spec.life_cycle = URDOS_ARA_SELECTABLE;
        spec.privileges[0] = 0x00u;
        spec.privileges[2] = 0x20u;
        spec.pages = 1u;
        env = env_of();
        test_work_begins();
        CHECK_EQ_U(urdos_ara_create(&env, &spec, &c), URDOS_SW_OK);
        test_work_ends();
        CHECK(urdos_ara_read(card.fs, c, &got) && got.sd == MNO && got.privileges[2] == 0x20u && got.registered);
    }
    use(URDOS_SD_BY_SCP03, URDOS_RESPONSE_MAX);
    CHECK_EQ_U(perso(ARA_C2_AID, sizeof(ARA_C2_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "F013E211E10A4F06A00000015105C100E303" APDU_ALWAYS), 0x9000u);
    CHECK(own_is(c, "E211E10A4F06A00000015105C100E303" APDU_ALWAYS));
    /* An ARA-C supports none of the four the ARA-M alone processes (pages 57 to 60; Table 5-15 '69 81'). */
    CHECK_EQ_U(perso(ARA_C2_AID, sizeof(ARA_C2_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "F400"), 0x6981u);
    CHECK_EQ_U(perso(ARA_C2_AID, sizeof(ARA_C2_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "F600"), 0x6981u);
    CHECK_EQ_U(perso(ARA_C2_AID, sizeof(ARA_C2_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "F800"), 0x6981u);
    CHECK_EQ_U(perso(ARA_C2_AID, sizeof(ARA_C2_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "F70B4F09A00000015141434C01"), 0x6981u);
    /* Table 5-8: an AID-REF-DO in Command-Get is the ARA-M's alone, '6A 80' to an ARA-C. */
    CHECK_EQ_U(perso(ARA_C2_AID, sizeof(ARA_C2_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "F30B4F09A00000015141434C01"), 0x6A80u);
    /* Page 55, "ARA-M not available", no longer holds: with the profile's ARA-M instance LOCKED the ARA-C takes it. */
    env = env_of();
    test_work_begins();
    CHECK_EQ_U(urdos_ara_set_life_cycle(&env, URDOS_ARA_M, URDOS_ARA_SELECTABLE | URDOS_ARA_LOCKED_BIT), URDOS_SW_OK);
    test_work_ends();
    CHECK_EQ_U(perso(ARA_C2_AID, sizeof(ARA_C2_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "F013E211E10A4F06A00000015106C100E303" APDU_ALWAYS), 0x9000u);
    CHECK(own_is(c, "E211E10A4F06A00000015105C100E303" APDU_ALWAYS "E211E10A4F06A00000015106C100E303" APDU_ALWAYS));
    test_work_begins();
    CHECK_EQ_U(urdos_ara_delete_rules(&env, c, (const uint8_t *)"\xE1\x0A\x4F\x06\xA0\x00\x00\x01\x51\x06\xC1\x00", 12u), URDOS_SW_OK);
    test_work_ends();
    test_work_begins();
    CHECK_EQ_U(urdos_ara_set_life_cycle(&env, URDOS_ARA_M, URDOS_ARA_SELECTABLE), URDOS_SW_OK);
    test_work_ends();
    /* Through the ARA-M: Command-Get with the ARA-C's AID gives that ARA-C's rules (Table 5-8); an AID of none, '6A 88'. */
    use(URDOS_SD_BY_SCP03, URDOS_RESPONSE_MAX);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "F30B4F09A00000015141434C02"), 0x9000u);
    CHECK(answer_is("FF4013E211E10A4F06A00000015105C100E303" APDU_ALWAYS));
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "F30B4F09A00000015141434C09"), 0x6A88u);
    /* Command-Register-Client-AIDs-DO over two commands (Table 5-7: its value "can follow in subsequent STORE DATA commands"). */
    test_work_begins();
    CHECK_EQ_U(urdos_ara_delete(&env, URDOS_ARA_M), URDOS_SW_OK);
    CHECK_EQ_U(create(URDOS_ARA_KIND_M, ARA_M_AID, sizeof(ARA_M_AID), 4u, URDOS_SW_OK), URDOS_ARA_M);
    test_work_ends();
    {
        urdos_ara got;

        /* The ARA-C stayed registered through the instance's deletion; a Register leaves it so. */
        CHECK(urdos_ara_read(card.fs, c, &got) && got.registered);
        CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
        CHECK_EQ_U(rstore(0x80u, 0x10u, 0x00u, "F7164F09A00000015141"), 0x9000u);
        CHECK_EQ_U(rstore(0x80u, 0x90u, 0x01u, "434C024F09A00000015141434C77"), 0x9000u);
        CHECK(urdos_ara_read(card.fs, c, &got) && got.registered);
    }
    /* Command-Delete of every rule, again: '6A 88'. */
    use(URDOS_SD_BY_SCP03, URDOS_RESPONSE_MAX);
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E211" REF_X "E303" APDU_ALWAYS), URDOS_SW_OK);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "F100"), 0x9000u);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "F100"), 0x6A88u);
    /* A Block-DO with Command-Delete, '69 85' (page 63); an undefined Command_Type, '6A 80'. */
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "E703000000F100"), 0x6985u);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "F900"), 0x6A80u);
    /* Without C-MAC and AUTHENTICATED, '69 82'; over SCP80 a class other than '80', '6E 00' (Table 5-1). */
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    call.level = URDOS_SCP03_AUTHENTICATED;
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "F200"), 0x6982u);
    use(URDOS_SD_BY_SCP80, 200u);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x84u, 0x90u, 0x00u, "F200"), 0x6E00u);
}

static void test_chains(void)
{
    char text[600];
    char half[300];
    uint8_t rule[300];
    uint8_t filters[160];
    size_t n;
    size_t i;

    /* A rule of 186 octets over two commands of one session (page 54), its parts only once whole. */
    memset(filters, 0x42, sizeof(filters));
    n = rule_of(rule, AID_X, 6, NULL, 0u, 2, filters, sizeof(filters), 1);
    fresh_ara(4u);
    use(URDOS_SD_BY_SCP03, URDOS_RESPONSE_MAX);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    snprintf(text, sizeof(text), "F081%02X", (unsigned)n);
    for (i = 0u; i < 100u; i++) {
        snprintf(&text[strlen(text)], 3u, "%02X", rule[i]);
    }
    CHECK_EQ_U(rstore(0x80u, 0x10u, 0x00u, text), 0x9000u);
    CHECK(own_is(URDOS_ARA_M, ""));
    half[0] = '\0';
    for (i = 100u; i < n; i++) {
        snprintf(&half[strlen(half)], 3u, "%02X", rule[i]);
    }
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x01u, half), 0x9000u);
    {
        uint8_t all[300];
        size_t got = own_rules(URDOS_ARA_M, all, sizeof(all));

        CHECK(bytes_are(all, got, rule, n));
    }
    /* "P1 is set to 'last block' ... before all the value bytes ... have been received": dropped, '6A 80'. */
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x10u, 0x00u, "F013E211" REF_X), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x01u, "E303"), 0x6A80u);
    /* "No subsequent STORE DATA command is received": the next session begins without the parts. */
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x10u, 0x00u, "F013E211" REF_X), 0x9000u);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "E303" APDU_NEVER), 0x6A80u);
    /* Clause 5.1.1: a STORE DATA on another interface ends the session of the first. */
    use(URDOS_SD_BY_SCP03, URDOS_RESPONSE_MAX);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x10u, 0x00u, "E7030000" "0E" "F013E211" REF_X), 0x9000u);
    use(URDOS_SD_BY_SCP80, 200u);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "E703000E05E303" APDU_NEVER), 0x6985u);

    /* Block-DO (Table 6-13, Figure E-13): a rule over three sessions, each its last block. */
    use(URDOS_SD_BY_SCP80, 200u);
    fresh_ara(4u);
    use(URDOS_SD_BY_SCP80, 200u);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "E7030000" "04" "F013E211E10A"), 0x9000u);
    CHECK(own_is(URDOS_ARA_M, ""));
    /* A repetition of the previous command is taken (page 74). */
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "E7030000" "04" "F013E211E10A"), 0x9000u);
    /* Without a Block-DO, '69 85'. */
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "4F06A00000015101"), 0x6985u);
    /* That ended it: the next part finds no rule begun, and an offset not following the last, '6A 80'. */
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "E7030000" "04" "F013E211E10A"), 0x9000u);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "E7030007" "08" "4F06A00000015101"), 0x6A80u);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "E7030004" "09" "4F06A00000015101"), 0x6A80u);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "E7030004" "08" "4F06A00000015101"), 0x9000u);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "E703000C" "07" "C100E303" APDU_NEVER), 0x9000u);
    CHECK(own_is(URDOS_ARA_M, "E211" REF_X "E303" APDU_NEVER));
    /* The initial Block-DO's offset 0, its length the part's (page 74). */
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "E7030001" "04" "F013E211E10A"), 0x6A80u);
    CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
    CHECK_EQ_U(rstore(0x80u, 0x90u, 0x00u, "E7030000" "05" "F013E211E10A"), 0x6A80u);

    /* Retrieval in blocks: Command-Get-All with a Block-DO, then Command-Get-Next with the next offset, a repetition taken. */
    for (i = 0u; i < 5u; i++) {
        uint8_t aid[6] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, (uint8_t)(0x40u + i) };
        uint8_t r[80];
        size_t rl = rule_of(r, aid, 6, NULL, 0u, 2, filters, 40u, NONE);
        urdos_ara_env env = env_of();

        test_work_begins();
        CHECK_EQ_U(urdos_ara_store_rule(&env, URDOS_ARA_M, r, rl), URDOS_SW_OK);
        test_work_ends();
    }
    {
        uint8_t whole[600];
        uint8_t joined[600];
        size_t total = 0u;
        size_t at = 0u;
        urdos_ara_env env = env_of();
        urdos_ara_query q;
        uint16_t got = 0u;
        uint32_t t = 0u;

        memset(&q, 0, sizeof(q));
        q.what = URDOS_ARA_ALL;
        q.sha256 = true;
        q.dodf2 = true;
        CHECK_EQ_U(urdos_ara_response(&env, &q, 0u, whole, (uint16_t)sizeof(whole), &got, &t), URDOS_SW_OK);
        total = got;
        CHECK(total > 200u);
        CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
        CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "E7030000" "64" "F400"), 0x9000u);
        CHECK_EQ_U(resp.len, 100u);
        memcpy(joined, answer, resp.len);
        at = resp.len;
        CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
        CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "F500"), 0x6985u);
        CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
        CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "E7030065" "64" "F500"), 0x6A80u);
        CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
        CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "E7030064" "64" "F500"), 0x9000u);
        memcpy(&joined[at], answer, resp.len);
        at += resp.len;
        CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
        CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "E7030064" "64" "F500"), 0x9000u);
        CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
        CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "E70300C8" "FF" "F500"), 0x9000u);
        CHECK_EQ_U(resp.len, total - 200u);
        memcpy(&joined[at], answer, resp.len);
        at += resp.len;
        CHECK(bytes_are(joined, at, whole, total));
        /* The rules changed under it: '69 84' (page 59). */
        CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
        CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "F400"), 0x9000u);
        CHECK_EQ_U(resp.len, URDOS_RESPONSE_MAX < 200u ? URDOS_RESPONSE_MAX : 200u);
        CHECK_EQ_U(store_rule(URDOS_ARA_M, "E211E10A4F06A00000015177C100E303" APDU_NEVER), URDOS_SW_OK);
        CHECK_EQ_U(perso(ARA_M_AID, sizeof(ARA_M_AID)), 0x9000u);
        CHECK_EQ_U(rstore(0x80u, 0x91u, 0x00u, "F500"), 0x6984u);
    }
}

/* ---- the ARF (chapter 7) ---- */

typedef struct {
    uint16_t fid;
    uint16_t len;
    const uint8_t *data;
} arf_file;

static urdos_node file_of(uint16_t fid)
{
    urdos_node df = urdos_fs_child(card.fs, urdos_fs_mf(card.fs), 0x7F50u);

    return urdos_fs_child(card.fs, df, fid);
}

/* The files of an Annex C example below DF '7F50', and EF DIR made again with `dir` in its second record (records of 56
 * octets, 'FF' after it); each file `pad` octets longer than its content, padded with 'FF' (clause 7.1.1). */
static void arf_files_dir(const arf_file *files, size_t count, size_t pad, const uint8_t *dir, size_t dir_len)
{
    urdos_file_spec spec;
    urdos_node df = URDOS_NODE_NONE;
    urdos_node node = URDOS_NODE_NONE;
    uint8_t record[56];
    size_t i;

    test_work_begins();
    CHECK_EQ_U(urdos_fs_delete(card.fs, urdos_fs_child(card.fs, urdos_fs_mf(card.fs), 0x2F00u)), URDOS_FS_OK);
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_EF_LINEAR_FIXED;
    spec.fid = 0x2F00u;
    spec.parent = urdos_fs_mf(card.fs);
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x2F06u;
    spec.arr_record = 1u;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.link = URDOS_NODE_NONE;
    spec.record_length = sizeof(record);
    spec.record_count = 2u;
    spec.shareable = true;
    CHECK_EQ_U(urdos_fs_create(card.fs, &spec, &node), URDOS_FS_OK);
    memset(record, 0xFF, sizeof(record));
    CHECK(urdos_fs_write_record(card.fs, node, 1u, record));
    CHECK(dir_len <= sizeof(record));
    memcpy(record, dir, (dir_len <= sizeof(record)) ? dir_len : sizeof(record));
    CHECK(urdos_fs_write_record(card.fs, node, 2u, record));
    spec.kind = URDOS_FILE_DF;
    spec.fid = 0x7F50u;
    spec.pin_refs = (const uint8_t[]){ 0x01u };
    spec.pin_ref_count = 1u;
    CHECK_EQ_U(urdos_fs_create(card.fs, &spec, &df), URDOS_FS_OK);
    for (i = 0u; i < count; i++) {
        memset(&spec, 0, sizeof(spec));
        spec.kind = URDOS_FILE_EF_TRANSPARENT;
        spec.fid = files[i].fid;
        spec.parent = df;
        spec.lcs = URDOS_LCS_ACTIVATED;
        spec.arr_fid = 0x2F06u;
        spec.arr_record = 2u;
        spec.sfi_mode = URDOS_SFI_NONE;
        spec.link = URDOS_NODE_NONE;
        spec.shareable = true;
        /* Clause 7.1.1: an empty file is padded with 'FF'. */
        spec.size = (uint32_t)(((files[i].len == 0u) ? 2u : files[i].len) + pad);
        CHECK_EQ_U(urdos_fs_create(card.fs, &spec, &node), URDOS_FS_OK);
        if (files[i].len != 0u) {
            CHECK(urdos_fs_write(card.fs, node, 0u, files[i].data, files[i].len));
        } else {
            CHECK(urdos_fs_write(card.fs, node, 0u, (const uint8_t[]){ 0xFFu, 0xFFu }, 2u));
        }
        {
            size_t k;

            for (k = 0u; k < pad; k++) {
                CHECK(urdos_fs_write(card.fs, node, (uint32_t)(((files[i].len == 0u) ? 2u : files[i].len) + k), (const uint8_t[]){ 0xFFu }, 1u));
            }
        }
    }
    test_work_ends();
}

/* The files of an Annex C example with Annex C.1's EF DIR record. */
static void arf_files(const arf_file *files, size_t count, size_t pad)
{
    arf_files_dir(files, count, pad, SEAC_DIR_RECORD, sizeof(SEAC_DIR_RECORD));
}

#define DENY 0
#define GRANT 1

/* What an ARF rule becomes (Table 7-4, Annex G Table G-2): every attribute written out. */
static size_t arf_rule(uint8_t *o, const uint8_t *aid, int aid_len, const uint8_t *dev, size_t dev_len, int grant)
{
    return rule_of(o, aid, aid_len, dev, dev_len, grant, NULL, 0u, grant);
}

static void test_arf(void)
{
    uint8_t h[4][32];
    uint8_t want[1200];
    uint8_t rules[2200];
    uint8_t filters[16];
    size_t w;
    size_t n;
    unsigned v;

    for (v = 0u; v < 4u; v++) {
        memset(h[v], (int)(v * 0x11u), 32u);
    }
    memcpy(filters, (const uint8_t[]){ 0x80, 0xF2, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x80, 0xCA, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00 }, 16u);
    /* C.1 (page 90): AID1 denied to all, AID2 and AID3 to hash1 alone, any other AID to all. */
    fresh_ara(2u);
    arf_files((const arf_file *)SEAC_C1, SEAC_C1_COUNT, 0u);
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CADF2107E405E603010200"), 0x9000u);
    w = 0u;
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x01 }, 6, NULL, 0u, DENY);
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x02 }, 6, h[1], 20u, GRANT);
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x03 }, 6, h[1], 20u, GRANT);
    w += arf_rule(&want[w], NULL, NONE, NULL, 0u, GRANT);
    n = response_rules(rules, sizeof(rules));
    CHECK(bytes_are(rules, n, want, w));
    /* The ARA-M's own rules first, then the ARF's (clause 2.3: "whether they are stored on the ARA-M, an ARA-C, or the ARF"). */
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E211E10A4F06A00000015109C100E303" APDU_NEVER), URDOS_SW_OK);
    n = response_rules(rules, sizeof(rules));
    CHECK(n == w + 19u && memcmp(&rules[19], want, w) == 0);
    /* Clause 7.1.1: every file longer than its content, padded with 'FF': the same rules. */
    fresh_ara(2u);
    arf_files((const arf_file *)SEAC_C1, SEAC_C1_COUNT, 8u);
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CADF2107E405E603010200"), 0x9000u);
    n = response_rules(rules, sizeof(rules));
    CHECK(bytes_are(rules, n, want, w));
    /* "padded using 'FF', and only 'FF', bytes": an ACRF whose last octet of padding is '30' does not parse (clause 7.4, '69 85'). */
    for (v = 0u; v < SEAC_C1_COUNT; v++) {
        if (SEAC_C1[v].fid == 0x4300u) {
            test_work_begins();
            CHECK(urdos_fs_write(card.fs, file_of(0x4300u), (uint32_t)(SEAC_C1[v].len + 7u), (const uint8_t[]){ 0x30u }, 1u));
            test_work_ends();
        }
    }
    CHECK_EQ_U(send("80CAFF4000"), 0x6985u);

    /* C.2: three conditions in one file, three rules; others denied. */
    fresh_ara(2u);
    arf_files((const arf_file *)SEAC_C2, SEAC_C2_COUNT, 0u);
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CADF2107E405E603010200"), 0x9000u);
    w = 0u;
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x01 }, 6, NULL, 0u, GRANT);
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x02 }, 6, h[1], 20u, GRANT);
    for (v = 1u; v <= 3u; v++) {
        w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x03 }, 6, h[v], 20u, GRANT);
    }
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x04 }, 6, NULL, 0u, DENY);
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x05 }, 6, NULL, 0u, DENY);
    w += arf_rule(&want[w], NULL, NONE, NULL, 0u, DENY);
    n = response_rules(rules, sizeof(rules));
    CHECK(bytes_are(rules, n, want, w));

    /* C.3: the default Applet ('C0'), and APDU filters with NFC NEVER (Table 7-4 row 1 does not apply: both given). */
    fresh_ara(2u);
    arf_files((const arf_file *)SEAC_C3, SEAC_C3_COUNT, 0u);
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CADF2107E405E603010200"), 0x9000u);
    w = 0u;
    w += arf_rule(&want[w], NULL, IMPLICIT, h[0], 20u, GRANT);
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x01 }, 6, h[1], 20u, GRANT);
    w += rule_of(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x02 }, 6, h[2], 20u, 2, filters, 16u, 0);
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x03 }, 6, NULL, 0u, GRANT);
    n = response_rules(rules, sizeof(rules));
    CHECK(bytes_are(rules, n, want, w));
    /* GET DATA [Specific] merges the ARF's too: the default Applet for hash0. */
    CHECK_EQ_U(send("80CAFF501AE118C000C1140000000000000000000000000000000000000000"), 0x9000u);
    CHECK(data_is("FF5008E306D00101D10101"));

    /* C.4: DODF(1) and DODF(2); an ACE of v1.2.0 is given both, one of v1.0 the SHA-1 ones alone. */
    fresh_ara(2u);
    arf_files((const arf_file *)SEAC_C4, SEAC_C4_COUNT, 0u);
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CADF2107E405E603010200"), 0x9000u);
    {
        size_t first = w;

        w += arf_rule(&want[w], NULL, IMPLICIT, h[0], 32u, GRANT);
        w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x01 }, 6, h[1], 32u, GRANT);
        w += rule_of(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x02 }, 6, h[2], 32u, 2, filters, 16u, 0);
        w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x03 }, 6, NULL, 0u, GRANT);
        n = response_rules(rules, sizeof(rules));
        CHECK(bytes_are(rules, n, want, w));
        /* GET DATA [Specific] for AID1 and the SHA-256 hash1, a rule of DODF(2) alone. */
        CHECK_EQ_U(send("80CAFF502CE12A4F06A00000015101C1201111111111111111111111111111111111111111111111111111111111111111"), 0x9000u);
        CHECK(data_is("FF5008E306D00101D10101"));
        /* Page 76: an ACE before v1.2 reads DODF(1) alone, so the ARA-M gives it none of DODF(2)'s rules. Clause
         * 3.4.1: the rule for AID3 in both DODFs goes to a v1.2 ACE twice, and the ACE aggregates the two. */
        CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
        n = response_rules(rules, sizeof(rules));
        CHECK(bytes_are(rules, n, want, first));
        /* Nor in a [Specific]: DODF(1) has no rule for that target. */
        CHECK_EQ_U(send("80CAFF502CE12A4F06A00000015101C1201111111111111111111111111111111111111111111111111111111111111111"), 0x6A88u);
    }

    /* Clause 4.1.2.1: the refresh tag moves when the ARF changes (an RFM update writes the files as urdos_fs_write does). */
    fresh_ara(2u);
    arf_files((const arf_file *)SEAC_C1, SEAC_C1_COUNT, 0u);
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CADF2000"), 0x9000u);
    {
        uint8_t tag[8];

        memcpy(tag, &out[3], 8u);
        CHECK_EQ_U(send("80CADF2000"), 0x9000u);
        CHECK(memcmp(tag, &out[3], 8u) == 0);
        /* EF ACConditions3 '4312' of C.1, "30 00", made empty by an RFM instance of the MF (TS 102 226 v19 clause 6, the
         * compact format of clause 5.1.1): SELECT DF PKCS-15, SELECT the EF, UPDATE BINARY 'FF FF'. */
        {
            static const uint8_t TAR[3] = { 0xB0u, 0x00u, 0x00u };
            uint8_t script[40];
            uint8_t reply[16];
            uint16_t reply_len = 0u;
            size_t sl = hex_bytes("00A4000C027F50 00A4000C024312 00D6000002FFFF", script, sizeof(script));
            urdos_rfm instance;

            memset(&instance, 0, sizeof(instance));
            instance.aid_len = 9u;
            instance.msl = 0x02u;
            instance.uicc_access.len = 1u;
            instance.uicc_admin.len = 1u;
            test_work_begins();
            urdos_rfm_run(&card, &instance, TAR, script, (uint16_t)sl, reply, sizeof(reply), &reply_len);
            test_work_ends();
            CHECK(hex_is(reply, reply_len, "039000"));
        }
        CHECK_EQ_U(send("80CADF2000"), 0x9000u);
        CHECK(memcmp(tag, &out[3], 8u) != 0);
    }
    /* Clause 7.1.6: that ACCF, now empty ('FF' padding), denies the others to all. */
    n = response_rules(rules, sizeof(rules));
    w = arf_rule(want, NULL, NONE, NULL, 0u, DENY);
    CHECK(n >= w && memcmp(&rules[n - w], want, w) == 0);
    /* Clause 7.4: an ACCF that does not parse denies its AID rules and discards its rules for all others. */
    test_work_begins();
    CHECK(urdos_fs_write(card.fs, file_of(0x4311u), 0u, (const uint8_t[]){ 0x30u, 0x17u }, 2u));
    CHECK(urdos_fs_write(card.fs, file_of(0x4312u), 0u, (const uint8_t[]){ 0x31u, 0x00u }, 2u));
    test_work_ends();
    n = response_rules(rules, sizeof(rules));
    w = 0u;
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x01 }, 6, NULL, 0u, DENY);
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x02 }, 6, NULL, 0u, DENY);
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x03 }, 6, NULL, 0u, DENY);
    CHECK(bytes_are(rules, n, want, w));
    /* Padding that is not only 'FF' (clause 7.1.1), an ACRF that does not parse (clause 7.4): access to the whole SE denied, '69 85'. */
    test_work_begins();
    CHECK(urdos_fs_write(card.fs, file_of(0x4300u), 0u, (const uint8_t[]){ 0x00u }, 1u));
    test_work_ends();
    CHECK_EQ_U(send("80CAFF4000"), 0x6985u);
    CHECK_EQ_U(send("80CAFF500CE10A4F06A00000015101C100"), 0x6985u);
    /* An ACMF that cannot be found, its Path in the DODF from the MF ('3F 00'; page 75: "shall be relative paths from a
     * PKCS#15 directory"): the same. */
    fresh_ara(2u);
    arf_files((const arf_file *)SEAC_C1, SEAC_C1_COUNT, 0u);
    test_work_begins();
    CHECK(urdos_fs_write(card.fs, file_of(0x5207u), 41u, (const uint8_t[]){ 0x3Fu, 0x00u }, 2u));
    test_work_ends();
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CAFF4000"), 0x6985u);
    /* Clause 7.3: a DODF without the OID ("none of the OIDs ... referenced in a valid DODF file"): no rules of the ARF. */
    test_work_begins();
    CHECK(urdos_fs_write(card.fs, file_of(0x5207u), 36u, (const uint8_t[]){ 0x09u }, 1u));
    test_work_ends();
    CHECK_EQ_U(send("80CAFF4000"), 0x9000u);
    CHECK(data_is("FF4000"));
    /* Table 7-4 (page 83), each way a Condition's AccessRules can be partly given (tools/seac_arf.py's set). */
    fresh_ara(2u);
    arf_files((const arf_file *)SEAC_T74, SEAC_T74_COUNT, 0u);
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CADF2107E405E603010200"), 0x9000u);
    w = 0u;
    {
        /* Empty: ALWAYS, ALWAYS. NFC alone: APDU NEVER. APDU ALWAYS alone: NFC ALWAYS. APDU NEVER alone: NFC NEVER.
         * Filters alone: NFC ALWAYS. Both: as given. */
        static const int APDU[6] = { 1, 0, 1, 0, 2, 0 };
        static const int NFC[6] = { 1, 1, 1, 0, 1, 1 };

        for (v = 0u; v < 6u; v++) {
            uint8_t aid[6] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, (uint8_t)(0x70u + v) };

            w += rule_of(&want[w], aid, 6, h[1], 20u, APDU[v], filters, 16u, NFC[v]);
        }
    }
    n = response_rules(rules, sizeof(rules));
    CHECK(bytes_are(rules, n, want, w));
    /* Clause 3.4.1 between the ARA-M's rules and the ARF's of the same target: NEVER > filter > ALWAYS, NFC as the ARF gives it. */
    fresh_ara(2u);
    arf_files((const arf_file *)SEAC_C1, SEAC_C1_COUNT, 0u);
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CADF2107E405E603010200"), 0x9000u);
    CHECK_EQ_U(send("80CAFF5020E11E4F06A00000015102C1141111111111111111111111111111111111111111"), 0x9000u);
    CHECK(data_is("FF5008E306D00101D10101"));
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E22CE11E4F06A00000015102C1141111111111111111111111111111111111111111E30AD00880CA0000FFFF0000"),
               URDOS_SW_OK);
    CHECK_EQ_U(send("80CAFF5020E11E4F06A00000015102C1141111111111111111111111111111111111111111"), 0x9000u);
    CHECK(data_is("FF500FE30DD00880CA0000FFFF0000D10101"));
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E225E11E4F06A00000015102C1141111111111111111111111111111111111111111E303D00100"), URDOS_SW_OK);
    CHECK_EQ_U(send("80CAFF5020E11E4F06A00000015102C1141111111111111111111111111111111111111111"), 0x9000u);
    CHECK(data_is("FF5008E306D00100D10101"));
    /*
     * The OS ARA-M reads the profile's ARF always, and answers it on a profile with no ARA-M instance as on
     * one with an empty instance (clause 2.3 leaves the capability to the issuer; the profile is the source).
     */
    {
        static uint8_t with_instance[URDOS_RESPONSE_MAX + 2u];
        size_t with_len;

        fresh_ara(2u);
        arf_files((const arf_file *)SEAC_C1, SEAC_C1_COUNT, 0u);
        CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
        CHECK_EQ_U(send("80CAFF4000"), 0x9000u);
        CHECK(out_len > 5u && out[0] == 0xFFu && out[1] == 0x40u && out[2] != 0x00u);
        memcpy(with_instance, out, out_len);
        with_len = out_len;
        fresh_with(IMAGE);
        arf_files((const arf_file *)SEAC_C1, SEAC_C1_COUNT, 0u);
        CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
        CHECK_EQ_U(send("80CAFF4000"), 0x9000u);
        CHECK(bytes_are(out, out_len, with_instance, with_len));
    }
}

/* ---- the PKCS#15 directory around the ARF (PKCS #15 v1.1 clauses 5.4.1, 5.8.2, 6.1.5) ---- */

#define K43_FILES_MAX 12u

/* C.1's files with `fid`'s content replaced by `data` (or the file given a new identifier `to` when data is NULL), and
 * any file added whose fid C.1 lacks. */
static size_t c1_with(arf_file *dst, uint16_t fid, uint16_t to, const uint8_t *data, uint16_t len)
{
    size_t n = 0u;
    size_t i;
    bool seen = false;

    for (i = 0u; i < SEAC_C1_COUNT && n < K43_FILES_MAX; i++) {
        dst[n].fid = SEAC_C1[i].fid;
        dst[n].len = SEAC_C1[i].len;
        dst[n].data = SEAC_C1[i].data;
        if (SEAC_C1[i].fid == fid) {
            seen = true;
            if (data == NULL) {
                dst[n].fid = to;
            } else {
                dst[n].data = data;
                dst[n].len = len;
            }
        }
        n++;
    }
    if (!seen && data != NULL && n < K43_FILES_MAX) {
        dst[n].fid = fid;
        dst[n].len = len;
        dst[n].data = data;
        n++;
    }
    return n;
}

/* The ARF's rules as an ACE of v1.2 is given them, after the files are made. */
static size_t arf_answer(const arf_file *files, size_t count, const uint8_t *dir, size_t dir_len, uint8_t *rules, size_t cap)
{
    fresh_ara(2u);
    arf_files_dir(files, count, 0u, dir, dir_len);
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    CHECK_EQ_U(send("80CADF2107E405E603010200"), 0x9000u);
    return response_rules(rules, cap);
}

/* The status GET DATA [All] answers on the ARF as it stands, after the files are made. */
static unsigned arf_status(const arf_file *files, size_t count, const uint8_t *dir, size_t dir_len)
{
    fresh_ara(2u);
    arf_files_dir(files, count, 0u, dir, dir_len);
    CHECK_EQ_U(send(SELECT_ARA_M), 0x9000u);
    return send("80CAFF4000");
}

static void test_arf_pkcs15(void)
{
    /* EF DIR records (PKCS #15 v1.1 clause 5.4.1, page 11): aid, label "P15", path 3F00/7F50, and a DDO '73' { oid
     * 1.3.6.1.4.1.32473.1 (RFC 5612's enterprise number for documentation), odfPath }. tests/test_pkcs15_asn1.py decodes
     * DIR_DDO under Annex A's DIRRecord. */
    static const uint8_t DIR_DDO[] = { 0x61, 0x2C, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35, 0x50, 0x03,
                                       0x50, 0x31, 0x35, 0x51, 0x04, 0x3F, 0x00, 0x7F, 0x50, 0x73, 0x11, 0x06, 0x09, 0x2B, 0x06, 0x01, 0x04,
                                       0x01, 0x81, 0xFD, 0x59, 0x01, 0x30, 0x04, 0x04, 0x02, 0x51, 0x55 };
    /* The same with the odfPath from the MF: '3F00 7F50 5155' (clause 6.1.5: "an absolute or relative path"). */
    static const uint8_t DIR_DDO_MF[] = { 0x61, 0x30, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35, 0x50,
                                          0x03, 0x50, 0x31, 0x35, 0x51, 0x04, 0x3F, 0x00, 0x7F, 0x50, 0x73, 0x15, 0x06, 0x09, 0x2B, 0x06, 0x01,
                                          0x04, 0x01, 0x81, 0xFD, 0x59, 0x01, 0x30, 0x08, 0x04, 0x06, 0x3F, 0x00, 0x7F, 0x50, 0x51, 0x55 };
    /* A DDO of the oid alone, and one with tokenInfoPath [0] alone: the ODF stays '5031' (Table 1, "by default"). */
    static const uint8_t DIR_OID[] = { 0x61, 0x26, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35, 0x50, 0x03,
                                       0x50, 0x31, 0x35, 0x51, 0x04, 0x3F, 0x00, 0x7F, 0x50, 0x73, 0x0B, 0x06, 0x09, 0x2B, 0x06, 0x01, 0x04,
                                       0x01, 0x81, 0xFD, 0x59, 0x01 };
    static const uint8_t DIR_TOKEN[] = { 0x61, 0x2C, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35, 0x50,
                                         0x03, 0x50, 0x31, 0x35, 0x51, 0x04, 0x3F, 0x00, 0x7F, 0x50, 0x73, 0x11, 0x06, 0x09, 0x2B, 0x06, 0x01,
                                         0x04, 0x01, 0x81, 0xFD, 0x59, 0x01, 0xA0, 0x04, 0x04, 0x02, 0x51, 0x55 };
    /* A DDO whose first object is no OBJECT IDENTIFIER: it does not parse. */
    static const uint8_t DIR_BAD[] = { 0x61, 0x22, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35, 0x50, 0x03,
                                       0x50, 0x31, 0x35, 0x51, 0x04, 0x3F, 0x00, 0x7F, 0x50, 0x73, 0x07, 0x30, 0x05, 0x04, 0x02, 0x51, 0x55,
                                       0x00 };
    /* PKCS #15 clause 5.8.2 (page 19): an ODF entry erased with '00', its length kept, before C.1's entry. */
    static const uint8_t ODF_ERASED[] = { 0x00, 0x06, 0x30, 0x04, 0x04, 0x02, 0x52, 0x99, 0xA7, 0x06, 0x30, 0x04, 0x04, 0x02, 0x52, 0x07 };
    /* C.1's entry and a single '00' after it: not an entry, not 'FF' padding (SEAC clause 7.1.1). */
    static const uint8_t ODF_LONE[] = { 0xA7, 0x06, 0x30, 0x04, 0x04, 0x02, 0x52, 0x07, 0x00 };
    uint8_t want[600];
    uint8_t rules[1200];
    uint8_t dodf[96];
    uint8_t accf[32];
    arf_file files[K43_FILES_MAX];
    size_t count;
    size_t w;
    size_t n;
    uint8_t h1[20];
    uint16_t c1_dodf_len = 0u;
    const uint8_t *c1_dodf = NULL;
    size_t i;

    memset(h1, 0x11, sizeof(h1));
    for (i = 0u; i < SEAC_C1_COUNT; i++) {
        if (SEAC_C1[i].fid == 0x5207u) {
            c1_dodf = SEAC_C1[i].data;
            c1_dodf_len = SEAC_C1[i].len;
        }
    }
    CHECK(c1_dodf != NULL && c1_dodf_len + 6u <= sizeof(dodf));
    if (c1_dodf == NULL || c1_dodf_len + 6u > sizeof(dodf)) {
        return;
    }
    /* C.1's rules (page 90): AID1 denied, AID2 and AID3 for hash1, others to all. */
    w = 0u;
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x01 }, 6, NULL, 0u, DENY);
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x02 }, 6, h1, 20u, GRANT);
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x03 }, 6, h1, 20u, GRANT);
    w += arf_rule(&want[w], NULL, NONE, NULL, 0u, GRANT);

    /* The ODF at '5155', named by the DDO's odfPath; no '5031'. The same rules, relative and from the MF. */
    count = c1_with(files, 0x5031u, 0x5155u, NULL, 0u);
    n = arf_answer(files, count, DIR_DDO, sizeof(DIR_DDO), rules, sizeof(rules));
    CHECK(bytes_are(rules, n, want, w));
    n = arf_answer(files, count, DIR_DDO_MF, sizeof(DIR_DDO_MF), rules, sizeof(rules));
    CHECK(bytes_are(rules, n, want, w));
    /* Without the DDO the ODF is looked for at '5031' alone: none there, so no rules of the ARF (the ARA-M's own: none). */
    CHECK_EQ_U(arf_status(files, count, SEAC_DIR_RECORD, sizeof(SEAC_DIR_RECORD)), 0x9000u);
    CHECK(data_is("FF4000"));
    /* A DDO that names an ODF which is not there ('5155' with C.1's files as they are): clause 7.3's "other cases". */
    CHECK_EQ_U(arf_status((const arf_file *)SEAC_C1, SEAC_C1_COUNT, DIR_DDO, sizeof(DIR_DDO)), 0x6985u);
    /* A DDO of the oid alone, or with tokenInfoPath alone: the ODF at '5031', C.1's rules. */
    n = arf_answer((const arf_file *)SEAC_C1, SEAC_C1_COUNT, DIR_OID, sizeof(DIR_OID), rules, sizeof(rules));
    CHECK(bytes_are(rules, n, want, w));
    n = arf_answer((const arf_file *)SEAC_C1, SEAC_C1_COUNT, DIR_TOKEN, sizeof(DIR_TOKEN), rules, sizeof(rules));
    CHECK(bytes_are(rules, n, want, w));
    /* A DDO that does not parse: EF DIR references the PKCS#15 structure, and how to read it cannot be known. */
    CHECK_EQ_U(arf_status((const arf_file *)SEAC_C1, SEAC_C1_COUNT, DIR_BAD, sizeof(DIR_BAD)), 0x6985u);

    /* An erased ODF entry is read over (PKCS #15 clause 5.8.2); a single '00' after the entries is an ODF that does
     * not parse (SEAC clause 7.1.1: 'FF', and only 'FF'). */
    count = c1_with(files, 0x5031u, 0u, ODF_ERASED, (uint16_t)sizeof(ODF_ERASED));
    n = arf_answer(files, count, SEAC_DIR_RECORD, sizeof(SEAC_DIR_RECORD), rules, sizeof(rules));
    CHECK(bytes_are(rules, n, want, w));
    count = c1_with(files, 0x5031u, 0u, ODF_LONE, (uint16_t)sizeof(ODF_LONE));
    CHECK_EQ_U(arf_status(files, count, SEAC_DIR_RECORD, sizeof(SEAC_DIR_RECORD)), 0x6985u);
    /* In the DODF: an erased entry before the oidDO is read over; a single '00' after it is an error past the OID (the
     * whole SE denied, clause 7.3); a single '00' before it leaves no valid DODF with the OID ("no access rules"). */
    memcpy(dodf, (const uint8_t[]){ 0x00, 0x04, 0x30, 0x00, 0x30, 0x00 }, 6u);
    memcpy(&dodf[6], c1_dodf, c1_dodf_len);
    count = c1_with(files, 0x5207u, 0u, dodf, (uint16_t)(c1_dodf_len + 6u));
    n = arf_answer(files, count, SEAC_DIR_RECORD, sizeof(SEAC_DIR_RECORD), rules, sizeof(rules));
    CHECK(bytes_are(rules, n, want, w));
    memcpy(dodf, c1_dodf, c1_dodf_len);
    dodf[c1_dodf_len] = 0x00u;
    count = c1_with(files, 0x5207u, 0u, dodf, (uint16_t)(c1_dodf_len + 1u));
    CHECK_EQ_U(arf_status(files, count, SEAC_DIR_RECORD, sizeof(SEAC_DIR_RECORD)), 0x6985u);
    dodf[0] = 0x00u;
    memcpy(&dodf[1], c1_dodf, c1_dodf_len);
    count = c1_with(files, 0x5207u, 0u, dodf, (uint16_t)(c1_dodf_len + 1u));
    CHECK_EQ_U(arf_status(files, count, SEAC_DIR_RECORD, sizeof(SEAC_DIR_RECORD)), 0x9000u);
    CHECK(data_is("FF4000"));
    /* Page 77: "There shall be only one ACMF file per DODF. If a DODF contains several ACMF files, then the security shall
     * be considered compromised": C.1's oidDO twice in its DODF, the whole SE denied. */
    CHECK(2u * c1_dodf_len <= sizeof(dodf));
    if (2u * c1_dodf_len <= sizeof(dodf)) {
        memcpy(dodf, c1_dodf, c1_dodf_len);
        memcpy(&dodf[c1_dodf_len], c1_dodf, c1_dodf_len);
        count = c1_with(files, 0x5207u, 0u, dodf, (uint16_t)(2u * c1_dodf_len));
        CHECK_EQ_U(arf_status(files, count, SEAC_DIR_RECORD, sizeof(SEAC_DIR_RECORD)), 0x6985u);
    }
    /* In an ACCF a '00' tag is invalid content (clause 7.4): C.1's '4311' erased, so AID2 and AID3 are denied. */
    memcpy(accf, (const uint8_t[]){ 0x00, 0x16, 0x04, 0x14 }, 4u);
    memset(&accf[4], 0x11, 20u);
    count = c1_with(files, 0x4311u, 0u, accf, 24u);
    n = arf_answer(files, count, SEAC_DIR_RECORD, sizeof(SEAC_DIR_RECORD), rules, sizeof(rules));
    w = 0u;
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x01 }, 6, NULL, 0u, DENY);
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x02 }, 6, NULL, 0u, DENY);
    w += arf_rule(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x03 }, 6, NULL, 0u, DENY);
    w += arf_rule(&want[w], NULL, NONE, NULL, 0u, GRANT);
    CHECK(bytes_are(rules, n, want, w));

    /* ACCFs that are segments of one transparent file (PKCS #15 clause 6.1.5: index the offset, length the segment).
     * '4310': ten octets that are no Condition, then [10, 24) a Condition for every device application with APDU NEVER
     * and NFC ALWAYS, then [24, 26) '30 00'. AID1's Rule names [10, 24) (tests/test_pkcs15_asn1.py's PATH_SEGMENT), the
     * others' [24, 26). */
    {
        static const uint8_t SEGMENTS[26] = { 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0x30, 0x0C, 0xA0,
                                              0x0A, 0xA0, 0x03, 0x80, 0x01, 0x00, 0xA1, 0x03, 0x80, 0x01, 0xFF, 0x30, 0x00 };
        uint8_t acrf[40];
        static const uint8_t RULE1[24] = { 0x30, 0x16, 0xA0, 0x08, 0x04, 0x06, 0xA0, 0x00, 0x00, 0x01, 0x51, 0x01,
                                           0x30, 0x0A, 0x04, 0x02, 0x43, 0x10, 0x02, 0x01, 0x0A, 0x80, 0x01, 0x0E };
        /* The others' Rule: '82 00' and Path('4310', index acrf[34], length acrf[37]). */
        static const uint8_t RULE2[16] = { 0x30, 0x0E, 0x82, 0x00, 0x30, 0x0A, 0x04, 0x02, 0x43, 0x10, 0x02, 0x01, 0x18, 0x80, 0x01, 0x02 };
        arf_file seg[K43_FILES_MAX];
        size_t k;

        memcpy(acrf, RULE1, sizeof(RULE1));
        memcpy(&acrf[24], RULE2, sizeof(RULE2));
        count = c1_with(seg, 0x4300u, 0u, acrf, 40u);
        for (k = 0u; k < count; k++) {
            if (seg[k].fid == 0x4310u) {
                seg[k].data = SEGMENTS;
                seg[k].len = (uint16_t)sizeof(SEGMENTS);
            }
        }
        w = 0u;
        w += rule_of(&want[w], (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x01 }, 6, NULL, 0u, 0, NULL, 0u, 1);
        w += arf_rule(&want[w], NULL, NONE, NULL, 0u, GRANT);
        n = arf_answer(seg, count, SEAC_DIR_RECORD, sizeof(SEAC_DIR_RECORD), rules, sizeof(rules));
        CHECK(bytes_are(rules, n, want, w));
        /* The others' segment one octet on, [25, 27): past the file's 26 octets, so that ACCF cannot be read and the Rule
         * for all others is discarded (clause 7.4); AID1's stays. */
        acrf[24 + 12] = 0x19u;
        w = rule_of(want, (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x01, 0x51, 0x01 }, 6, NULL, 0u, 0, NULL, 0u, 1);
        n = arf_answer(seg, count, SEAC_DIR_RECORD, sizeof(SEAC_DIR_RECORD), rules, sizeof(rules));
        CHECK(bytes_are(rules, n, want, w));
        /* [23, 25): the Condition's last octet and '30': does not parse, discarded too. */
        acrf[24 + 12] = 0x17u;
        n = arf_answer(seg, count, SEAC_DIR_RECORD, sizeof(SEAC_DIR_RECORD), rules, sizeof(rules));
        CHECK(bytes_are(rules, n, want, w));
        /* AID1's Rule with an index and no length ('30 07 04 02 43 10 02 01 0A' in a Rule of '30 13'): the ACRF does not
         * parse (clause 6.1.5's "index PRESENT, length PRESENT | index ABSENT, length ABSENT"), the whole SE denied. */
        acrf[24 + 12] = 0x18u;
        memcpy(acrf, (const uint8_t[]){ 0x30, 0x13, 0xA0, 0x08, 0x04, 0x06, 0xA0, 0x00, 0x00, 0x01, 0x51, 0x01, 0x30, 0x07, 0x04, 0x02, 0x43,
                                        0x10, 0x02, 0x01, 0x0A }, 21u);
        memmove(&acrf[21], RULE2, sizeof(RULE2));
        for (k = 0u; k < count; k++) {
            if (seg[k].fid == 0x4300u) {
                seg[k].len = 37u;
            }
        }
        CHECK_EQ_U(arf_status(seg, count, SEAC_DIR_RECORD, sizeof(SEAC_DIR_RECORD)), 0x6985u);
    }
}

/* ---- a power cut at every flash operation of a rule's storage ---- */

static void cut_every(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    uint8_t rule[200];
    uint8_t filters[120];
    size_t n;
    unsigned long total = 0u;
    unsigned long cut;
    unsigned whole = 0u;
    unsigned none = 0u;

    memset(filters, 0x5C, sizeof(filters));
    n = rule_of(rule, AID_Y, 6, NULL, 0u, 2, filters, sizeof(filters), 1);
    fresh_on(backing, IMAGE);
    test_work_begins();
    CHECK_EQ_U(create(URDOS_ARA_KIND_M, ARA_M_AID, sizeof(ARA_M_AID), 2u, URDOS_SW_OK), URDOS_ARA_M);
    test_work_ends();
    /* A first rule, so the second moves the first page's octets and the record. */
    CHECK_EQ_U(store_rule(URDOS_ARA_M, "E214" REF_X "E306" APDU_ALWAYS NFC_ALWAYS), URDOS_SW_OK);
    memcpy(image, card_flash.bytes, card_flash.api.size);
    for (cut = 0u;; cut++) {
        urdos_ara_env env;
        urdos_ara a;
        unsigned sw;
        bool there;

        memcpy(card_flash.bytes, image, card_flash.api.size);
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        card_flash.ops = 0u;
        card_flash.cut_at = cut;
        card_flash.style = CUT_PART;
        card_flash.rng = (uint32_t)(cut * 7919u) | 1u;
        env = env_of();
        CHECK(urdos_tx_begin(urdos_card_tx(&card)));
        sw = urdos_ara_store_rule(&env, URDOS_ARA_M, rule, n);
        if (sw == URDOS_SW_OK) {
            /* And the first rule's NFC-AR-DO taken out in the same transaction: the store keeps both or neither. */
            uint8_t value[32];
            size_t vl = hex_bytes("E210" REF_X "E302D100", value, sizeof(value));

            sw = urdos_ara_delete_rules(&env, URDOS_ARA_M, value, vl);
        }
        (void)urdos_tx_commit(urdos_card_tx(&card));
        total = card_flash.ops;
        if (!power_cycle()) {
            CHECK(false);
            return;
        }
        CHECK(urdos_ara_read(card.fs, URDOS_ARA_M, &a));
        {
            uint8_t all[400];
            uint8_t want[400];
            size_t got = own_rules(URDOS_ARA_M, all, sizeof(all));
            size_t w;

            /* A rule a Command-Delete changed is written again after the others. */
            memcpy(want, rule, n);
            w = n + hex_bytes("E211" REF_X "E303" APDU_ALWAYS, &want[n], sizeof(want) - n);
            there = got == w && memcmp(all, want, got) == 0;
            CHECK(there || own_is(URDOS_ARA_M, "E214" REF_X "E306" APDU_ALWAYS NFC_ALWAYS));
        }
        if (there) {
            whole++;
        } else {
            none++;
        }
        if (cut == 0u) {
            CHECK_EQ_U(sw, URDOS_SW_OK);
            CHECK(there);
            continue;
        }
        if (cut > total) {
            break;
        }
    }
    card_flash.cut_at = 0u;
    CHECK(none > 0u);
    CHECK(whole > 0u);
    CHECK(!card_flash.violation);
}

static void test_power_cuts(void)
{
    unsigned b;

    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        cut_every(test_stored_backing(b));
    }
}

void test_ara(void);
void test_ara(void)
{
    test_codec();
    test_overwrites();
    test_deletes();
    test_store_rules();
    test_device();
    test_specific();
    test_remote();
    test_chains();
    test_arf();
    test_arf_pkcs15();
    test_power_cuts();
}
