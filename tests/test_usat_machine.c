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
 * UrdOS tests: the USAT Interpreter's machine (3GPP TS 31.113 v8.0.0 clauses 4, 6, 7, 8 and 12; core/src/usat_page.c,
 * usat_vars.c). Each table of the document the machine reads is transcribed a second time here and held to the code
 * row by row; Annex C's worked examples of the terminal response handler modifier are run as vectors.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/crypto.h"
#include "urdos/ota.h"
#include "urdos/usat_admin.h"
#include "urdos/usat_machine.h"
#include "urdos/usat_plugin.h"

/* The plug-ins' keys and their values from Python (tools/vectors/usat_plugins.py). */
#include "vectors/usat_plugins.inc"
#include "rsa_crt_fault.h"

/* ---- a TLV builder ------------------------------------------------------------------------------------------------- */

/* A TLV of clause 5 appended at `*n`: the tag as given (b8 included), a BER length, the value. */
static void tlv(uint8_t *dst, size_t *n, uint8_t tag, const uint8_t *v, size_t len)
{
    dst[(*n)++] = tag;
    if (len >= 0x100u) {
        dst[(*n)++] = 0x82u;
        dst[(*n)++] = (uint8_t)(len >> 8);
        dst[(*n)++] = (uint8_t)len;
    } else if (len >= 0x80u) {
        dst[(*n)++] = 0x81u;
        dst[(*n)++] = (uint8_t)len;
    } else {
        dst[(*n)++] = (uint8_t)len;
    }
    if (len > 0u) {
        memcpy(&dst[*n], v, len);
        *n += len;
    }
}

/* An Inline Value TLV of one Length - Value pair of `text` (no attribute: the page's DCS), or of none. */
static void inline_text(uint8_t *dst, size_t *n, const char *text)
{
    uint8_t v[80];
    size_t l = strlen(text);

    v[0] = (uint8_t)l;
    memcpy(&v[1], text, l);
    tlv(dst, n, URDOS_UI_TAG_INLINE_VALUE, v, l == 0u ? 0u : l + 1u);
}

/*
 * An Action TLV: a system action (`target` 0) by its ID alone; a service action with an Anchor Reference to `target` as its
 * action to be performed and a description.
 */
static void action(uint8_t *dst, size_t *n, uint8_t id, char target)
{
    uint8_t v[40];
    size_t k = 0u;

    v[k++] = id;
    if (target != 0) {
        uint8_t name = (uint8_t)target;

        tlv(v, &k, URDOS_UI_TAG_ANCHOR_REFERENCE, &name, 1u);
        inline_text(v, &k, "item");
    }
    tlv(dst, n, URDOS_UI_TAG_ACTION, v, k);
}

/* A modifier TLV (clause 7.1.8): type, range, text (NULL: none), the actions already built. */
static void modifier(uint8_t *dst, size_t *n, uint8_t type, uint8_t first, uint8_t last, const char *text, const uint8_t *actions,
                     size_t actions_len)
{
    uint8_t v[200];
    size_t k = 0u;

    v[k++] = type;
    v[k++] = first;
    v[k++] = last;
    if (text != NULL) {
        inline_text(v, &k, text);
    }
    if (actions_len > 0u) {
        memcpy(&v[k], actions, actions_len);
        k += actions_len;
    }
    tlv(dst, n, URDOS_UI_TAG_TRH_MODIFIER | URDOS_UI_ATTRIBUTES, v, k);
}

/* A page: its identification, the TLVs `middle` (unlock, OTP, ..., modifiers) and the navigation units `units`. */
static size_t page_of(uint8_t *dst, uint8_t attributes, const char *id, const uint8_t *middle, size_t middle_len, const uint8_t *units,
                      size_t units_len)
{
    uint8_t v[URDOS_UI_PAGE_MAX];
    size_t k = 0u;
    size_t n = 0u;

    v[k++] = attributes;
    tlv(v, &k, URDOS_UI_TAG_PAGE_IDENTIFICATION, (const uint8_t *)id, strlen(id));
    if (middle_len > 0u) {
        memcpy(&v[k], middle, middle_len);
        k += middle_len;
    }
    if (units_len > 0u) {
        memcpy(&v[k], units, units_len);
        k += units_len;
    }
    tlv(dst, &n, URDOS_UI_TAG_PAGE | URDOS_UI_ATTRIBUTES, v, k);
    return n;
}

/* A navigation unit: attributes, an anchor (NULL: none), modifiers already built, then the byte code Exit ('45 00'). */
static void unit_of(uint8_t *dst, size_t *n, uint8_t attributes, const char *anchor, const uint8_t *mods, size_t mods_len)
{
    uint8_t v[300];
    size_t k = 0u;
    static const uint8_t exit_code[] = { 0x45u, 0x00u };

    v[k++] = attributes;
    if (anchor != NULL) {
        tlv(v, &k, URDOS_UI_TAG_ANCHOR, (const uint8_t *)anchor, strlen(anchor));
    }
    if (mods_len > 0u) {
        memcpy(&v[k], mods, mods_len);
        k += mods_len;
    }
    memcpy(&v[k], exit_code, sizeof(exit_code));
    k += sizeof(exit_code);
    tlv(dst, n, URDOS_UI_TAG_NAVIGATION_UNIT | URDOS_UI_ATTRIBUTES, v, k);
}

/* ---- clause 7.5 and TS 23.038 -------------------------------------------------------------------------------------- */

/* Clause 7.5's table (page 45), transcribed by block: the type converted to, then from SMS default, packed, binary, UCS2, unknown. */
static const struct {
    uint8_t to;
    uint8_t rules[5];
} conversion_text[] = {
    { URDOS_UI_TYPE_SMS_DEFAULT, { URDOS_UI_CONV_SAME, URDOS_UI_CONV_REFUSED, URDOS_UI_CONV_CAST, URDOS_UI_CONV_REFUSED, URDOS_UI_CONV_CAST } },
    { URDOS_UI_TYPE_SMS_PACKED, { URDOS_UI_CONV_REFUSED, URDOS_UI_CONV_SAME, URDOS_UI_CONV_CAST, URDOS_UI_CONV_REFUSED, URDOS_UI_CONV_CAST } },
    { URDOS_UI_TYPE_BINARY, { URDOS_UI_CONV_CAST, URDOS_UI_CONV_CAST, URDOS_UI_CONV_SAME, URDOS_UI_CONV_CAST, URDOS_UI_CONV_CAST } },
    { URDOS_UI_TYPE_UCS2, { URDOS_UI_CONV_CONVERT, URDOS_UI_CONV_REFUSED, URDOS_UI_CONV_CAST, URDOS_UI_CONV_SAME, URDOS_UI_CONV_CAST } },
    { URDOS_UI_TYPE_UNKNOWN, { URDOS_UI_CONV_CAST, URDOS_UI_CONV_CAST, URDOS_UI_CONV_CAST, URDOS_UI_CONV_CAST, URDOS_UI_CONV_SAME } },
};
static const uint8_t conversion_from[5] = { URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_TYPE_SMS_PACKED, URDOS_UI_TYPE_BINARY, URDOS_UI_TYPE_UCS2,
                                            URDOS_UI_TYPE_UNKNOWN };

/*
 * TS 23.038 v19 clause 6.2.1 (page 21), transcribed by column (b7 b6 b5 = 0 to 7), each column's sixteen rows from b4..b1 =
 * 0; '1B' the escape, shown as a space.
 */
static const uint16_t gsm7_columns[8][16] = {
    { 0x0040, 0x00A3, 0x0024, 0x00A5, 0x00E8, 0x00E9, 0x00F9, 0x00EC, 0x00F2, 0x00C7, 0x000A, 0x00D8, 0x00F8, 0x000D, 0x00C5, 0x00E5 },
    { 0x0394, 0x005F, 0x03A6, 0x0393, 0x039B, 0x03A9, 0x03A0, 0x03A8, 0x03A3, 0x0398, 0x039E, 0x0020, 0x00C6, 0x00E6, 0x00DF, 0x00C9 },
    { 0x0020, 0x0021, 0x0022, 0x0023, 0x00A4, 0x0025, 0x0026, 0x0027, 0x0028, 0x0029, 0x002A, 0x002B, 0x002C, 0x002D, 0x002E, 0x002F },
    { 0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037, 0x0038, 0x0039, 0x003A, 0x003B, 0x003C, 0x003D, 0x003E, 0x003F },
    { 0x00A1, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047, 0x0048, 0x0049, 0x004A, 0x004B, 0x004C, 0x004D, 0x004E, 0x004F },
    { 0x0050, 0x0051, 0x0052, 0x0053, 0x0054, 0x0055, 0x0056, 0x0057, 0x0058, 0x0059, 0x005A, 0x00C4, 0x00D6, 0x00D1, 0x00DC, 0x00A7 },
    { 0x00BF, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067, 0x0068, 0x0069, 0x006A, 0x006B, 0x006C, 0x006D, 0x006E, 0x006F },
    { 0x0070, 0x0071, 0x0072, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077, 0x0078, 0x0079, 0x007A, 0x00E4, 0x00F6, 0x00F1, 0x00FC, 0x00E0 },
};

/* Clause 6.2.1.1 (page 23), transcribed: page break, ^, the reserved escape, { } \ [ ~ ] | and the euro sign. */
static const struct {
    uint8_t code;
    uint16_t ucs2;
} gsm7_extension_text[] = {
    { 0x0A, 0x000C }, { 0x14, 0x005E }, { 0x1B, 0x0020 }, { 0x28, 0x007B }, { 0x29, 0x007D }, { 0x2F, 0x005C },
    { 0x3C, 0x005B }, { 0x3D, 0x007E }, { 0x3E, 0x005D }, { 0x40, 0x007C }, { 0x65, 0x20AC },
};

static void test_conversion_and_alphabet(void)
{
    unsigned from;
    unsigned to;
    unsigned i;
    unsigned c;
    unsigned rows = 0u;
    uint8_t dst[16];
    uint16_t n = 0u;
    uint16_t u;
    static const uint8_t text[] = { 0x41u, 0x1Bu, 0x65u, 0x1Bu, 0x41u, 0x1Bu };

    for (i = 0u; i < 5u; i++) {
        for (c = 0u; c < 5u; c++) {
            CHECK_EQ_U(urdos_ui_conversion_of(conversion_from[c], conversion_text[i].to), conversion_text[i].rules[c]);
            rows++;
        }
    }
    CHECK_EQ_U(rows, 25u);
    /* An RFU type ('101' to '111') converts to nothing. */
    for (from = 0u; from < 8u; from++) {
        for (to = 0u; to < 8u; to++) {
            if (from >= URDOS_UI_TYPES || to >= URDOS_UI_TYPES) {
                CHECK_EQ_U(urdos_ui_conversion_of((uint8_t)from, (uint8_t)to), URDOS_UI_CONV_REFUSED);
            }
        }
    }
    for (c = 0u; c < 8u; c++) {
        for (i = 0u; i < 16u; i++) {
            CHECK_EQ_U(urdos_ui_gsm7_ucs2((uint8_t)(c * 16u + i)), gsm7_columns[c][i]);
        }
    }
    rows = 0u;
    for (c = 0u; c < 128u; c++) {
        bool listed = false;

        for (i = 0u; i < sizeof(gsm7_extension_text) / sizeof(gsm7_extension_text[0]); i++) {
            if (gsm7_extension_text[i].code == c) {
                listed = true;
                CHECK(urdos_ui_gsm7_extension_ucs2((uint8_t)c, &u) && u == gsm7_extension_text[i].ucs2);
                rows++;
            }
        }
        if (!listed) {
            CHECK(!urdos_ui_gsm7_extension_ucs2((uint8_t)c, &u));
        }
    }
    CHECK_EQ_U(rows, 11u);
    /* "A", the euro sign by the escape, an escaped code the extension table lacks ("A"), a lone escape at the end (space). */
    CHECK(urdos_ui_sms_to_ucs2(text, sizeof(text), dst, sizeof(dst), &n) && n == 8u);
    CHECK(memcmp(dst, "\x00\x41\x20\xAC\x00\x41\x00\x20", 8u) == 0);
    CHECK(!urdos_ui_sms_to_ucs2(text, sizeof(text), dst, 7u, &n));
    CHECK(urdos_ui_sms_to_ucs2(text, 0u, dst, 0u, &n) && n == 0u);
}

/* ---- clauses 7.1 to 7.3 -------------------------------------------------------------------------------------------- */

static void test_page_parse(void)
{
    uint8_t buf[URDOS_UI_PAGE_MAX];
    uint8_t mid[200];
    uint8_t units[300];
    size_t m = 0u;
    size_t u = 0u;
    size_t len;
    urdos_ui_page pg;
    urdos_ui_unit unit;
    urdos_ui_unit next;
    static const uint8_t unlock[] = { 0xEEu, 0x01u, 0x02u };
    static const uint8_t otp[] = { 0x01u, 0x02u };
    static const uint8_t keep[] = { 0x81u };
    static const uint8_t service[] = { 0x11u, 0x11u };
    static const uint8_t pool[] = { 0x02u, 'h', 'i', 0x01u, '!' };
    static const uint8_t unknown[] = { 0x00u };
    uint8_t acts[40];
    size_t a = 0u;

    tlv(mid, &m, URDOS_UI_TAG_PAGE_UNLOCK_CODE, unlock, sizeof(unlock));
    tlv(mid, &m, URDOS_UI_TAG_ONE_TIME_PASSWORD, otp, sizeof(otp));
    tlv(mid, &m, URDOS_UI_TAG_KEEP_ALIVE_LIST, keep, sizeof(keep));
    /* A TLV no row names is ignored (clause 5). */
    tlv(mid, &m, 0x3Eu, unknown, sizeof(unknown));
    tlv(mid, &m, URDOS_UI_TAG_SERVICE_ID, service, sizeof(service));
    tlv(mid, &m, URDOS_UI_TAG_STRING_POOL, pool, sizeof(pool));
    action(acts, &a, URDOS_UI_ACTION_QUIT, 0);
    modifier(mid, &m, URDOS_UI_MODIFY_REPLACE, 0x10u, 0x10u, NULL, acts, a);
    unit_of(units, &u, 0x00u, NULL, NULL, 0u);
    unit_of(units, &u, URDOS_UI_NU_CHAIN_NEXT, "two", NULL, 0u);
    unit_of(units, &u, 0x00u, "two", NULL, 0u);
    len = page_of(buf, URDOS_UI_PAGE_KEEP_ALL | URDOS_UI_PAGE_DCS_UCS2, "P1", mid, m, units, u);
    CHECK(urdos_ui_page_parse(buf, (uint16_t)len, &pg));
    CHECK(pg.octets == len && pg.id_len == 2u && memcmp(&buf[pg.id_at], "P1", 2u) == 0);
    CHECK(pg.attributes == (URDOS_UI_PAGE_KEEP_ALL | URDOS_UI_PAGE_DCS_UCS2));
    CHECK(pg.has_unlock && pg.unlock_len == 2u && buf[pg.unlock_at] == 0x01u);
    CHECK(pg.has_otp && pg.otp_len == 2u && pg.has_keep && pg.keep_len == 1u && pg.has_service && pg.service_len == 2u);
    CHECK(pg.has_pool && pg.pool_len == sizeof(pool) && pg.modifiers_at != 0u && pg.modifiers_end > pg.modifiers_at);
    CHECK(urdos_ui_unit_parse(buf, &pg, pg.units_at, &unit) && !unit.has_anchor && buf[unit.codes_at] == 0x45u);
    CHECK(urdos_ui_unit_next(buf, &pg, &unit, &next) && next.has_anchor && next.attributes == URDOS_UI_NU_CHAIN_NEXT);
    /* Of two units with one anchor, the first. */
    CHECK(urdos_ui_unit_find(buf, &pg, (const uint8_t *)"two", 3u, &unit) && unit.at == next.at);
    CHECK(urdos_ui_unit_find(buf, &pg, NULL, 0u, &unit) && unit.at == pg.units_at);
    CHECK(!urdos_ui_unit_find(buf, &pg, (const uint8_t *)"none", 4u, &unit));
    CHECK(urdos_ui_unit_next(buf, &pg, &next, &unit) && !urdos_ui_unit_next(buf, &pg, &unit, &next));
    /* Out of order (the OTP before the unlock code), twice, no identification, no unit, b8 on a tag without attributes. */
    m = 0u;
    tlv(mid, &m, URDOS_UI_TAG_ONE_TIME_PASSWORD, otp, sizeof(otp));
    tlv(mid, &m, URDOS_UI_TAG_PAGE_UNLOCK_CODE, unlock, sizeof(unlock));
    len = page_of(buf, 0u, "P", mid, m, units, u);
    CHECK(!urdos_ui_page_parse(buf, (uint16_t)len, &pg));
    m = 0u;
    tlv(mid, &m, URDOS_UI_TAG_ONE_TIME_PASSWORD, otp, sizeof(otp));
    tlv(mid, &m, URDOS_UI_TAG_ONE_TIME_PASSWORD, otp, sizeof(otp));
    len = page_of(buf, 0u, "P", mid, m, units, u);
    CHECK(!urdos_ui_page_parse(buf, (uint16_t)len, &pg));
    len = page_of(buf, 0u, "P", NULL, 0u, NULL, 0u);
    CHECK(!urdos_ui_page_parse(buf, (uint16_t)len, &pg));
    m = 0u;
    tlv(mid, &m, URDOS_UI_TAG_SERVICE_ID | URDOS_UI_ATTRIBUTES, service, sizeof(service));
    len = page_of(buf, 0u, "P", mid, m, units, u);
    CHECK(!urdos_ui_page_parse(buf, (uint16_t)len, &pg));
    /* The bounds of clauses 7.1.3 to 7.1.6: an unlock code of 9 after its octet passes, 10 does not; OTP 9; service 9. */
    {
        uint8_t big[70];

        memset(big, 0x31, sizeof(big));
        m = 0u;
        tlv(mid, &m, URDOS_UI_TAG_PAGE_UNLOCK_CODE, big, 9u);
        len = page_of(buf, 0u, "P", mid, m, units, u);
        CHECK(urdos_ui_page_parse(buf, (uint16_t)len, &pg) && pg.unlock_len == 8u);
        m = 0u;
        tlv(mid, &m, URDOS_UI_TAG_PAGE_UNLOCK_CODE, big, 10u);
        len = page_of(buf, 0u, "P", mid, m, units, u);
        CHECK(!urdos_ui_page_parse(buf, (uint16_t)len, &pg));
        m = 0u;
        tlv(mid, &m, URDOS_UI_TAG_ONE_TIME_PASSWORD, big, 9u);
        len = page_of(buf, 0u, "P", mid, m, units, u);
        CHECK(!urdos_ui_page_parse(buf, (uint16_t)len, &pg));
        m = 0u;
        tlv(mid, &m, URDOS_UI_TAG_KEEP_ALIVE_LIST, big, 65u);
        len = page_of(buf, 0u, "P", mid, m, units, u);
        CHECK(!urdos_ui_page_parse(buf, (uint16_t)len, &pg));
        m = 0u;
        tlv(mid, &m, URDOS_UI_TAG_SERVICE_ID, big, 9u);
        len = page_of(buf, 0u, "P", mid, m, units, u);
        CHECK(!urdos_ui_page_parse(buf, (uint16_t)len, &pg));
    }
    /* Decode boundaries: nothing, one octet, a cut header, a length past the octets, another TLV than a page. */
    CHECK(!urdos_ui_page_parse(buf, 0u, &pg));
    buf[0] = 0x81u;
    CHECK(!urdos_ui_page_parse(buf, 1u, &pg));
    buf[1] = 0x82u;
    buf[2] = 0x01u;
    CHECK(!urdos_ui_page_parse(buf, 3u, &pg));
    buf[1] = 0x7Fu;
    CHECK(!urdos_ui_page_parse(buf, 10u, &pg));
    buf[0] = 0x02u;
    buf[1] = 0x00u;
    CHECK(!urdos_ui_page_parse(buf, 2u, &pg));
}

static void test_anchor_refs_and_history(void)
{
    urdos_ui_anchor_ref r;
    urdos_ui_history h;
    urdos_ui_history_octets o;
    const urdos_ui_history_entry *e = NULL;
    uint8_t name[60];
    unsigned i;

    CHECK(urdos_ui_anchor_ref_parse((const uint8_t *)"P#A", 3u, &r) && r.page_len == 1u && r.anchor_len == 1u && r.anchor[0] == 'A');
    CHECK(urdos_ui_anchor_ref_parse((const uint8_t *)"P", 1u, &r) && r.page_len == 1u && r.anchor_len == 0u);
    CHECK(urdos_ui_anchor_ref_parse((const uint8_t *)"#A", 2u, &r) && r.page_len == 0u && r.anchor_len == 1u);
    CHECK(!urdos_ui_anchor_ref_parse((const uint8_t *)"#", 1u, &r));
    CHECK(!urdos_ui_anchor_ref_parse((const uint8_t *)"", 0u, &r));
    CHECK(!urdos_ui_anchor_ref_parse((const uint8_t *)"P#A#B", 5u, &r));
    memset(&o, 0, sizeof(o));
    urdos_ui_history_reset(&h);
    CHECK(!urdos_ui_history_back(&h, &o, &e));
    /* N + 1 pushes: the bottom-most goes (clause 4.6). */
    for (i = 0u; i <= URDOS_UI_HISTORY_N; i++) {
        name[0] = (uint8_t)('0' + i);
        CHECK(urdos_ui_history_push(&h, &o, name, 1u, NULL, 0u));
    }
    CHECK_EQ_U(h.count, URDOS_UI_HISTORY_N);
    CHECK_EQ_U(o.entries[0].ref[0], '1');
    CHECK(urdos_ui_history_back(&h, &o, &e) && e->ref[0] == (uint8_t)('0' + URDOS_UI_HISTORY_N));
    CHECK(urdos_ui_history_back(&h, &o, &e) && e->ref[0] == (uint8_t)('0' + URDOS_UI_HISTORY_N - 1u));
    /* "The moving of this anchor reference pointer ... does not modify the history list itself." */
    CHECK_EQ_U(h.count, URDOS_UI_HISTORY_N);
    /* Another navigation: the entries above the pointer go, the new one on top. */
    name[0] = 'x';
    CHECK(urdos_ui_history_push(&h, &o, name, 1u, (const uint8_t *)"\x16\x02\x14\x00", 4u));
    CHECK_EQ_U(h.count, URDOS_UI_HISTORY_N - 1u);
    CHECK(o.entries[h.count - 1u].ref[0] == 'x' && o.entries[h.count - 1u].submit_len == 4u);
    for (i = 0u; i < URDOS_UI_HISTORY_N - 1u; i++) {
        CHECK(urdos_ui_history_back(&h, &o, &e));
    }
    /* The bottom reached: the exception 'FF 03'. */
    CHECK(!urdos_ui_history_back(&h, &o, &e));
    memset(name, 'a', sizeof(name));
    CHECK(urdos_ui_history_push(&h, &o, name, URDOS_UI_HISTORY_REF, NULL, 0u));
    CHECK(!urdos_ui_history_push(&h, &o, name, URDOS_UI_HISTORY_REF + 1u, NULL, 0u));
    CHECK(!urdos_ui_history_push(&h, &o, name, 0u, NULL, 0u));
}

/* Clause 6.1.3.1's table (page 30), transcribed: KeepAll, OTP, list; what is kept, protected. */
static const struct {
    bool keep_all;
    bool otp;
    bool list;
    urdos_ui_keep keep;
    bool protect;
} keep_text[8] = {
    { true, true, true, URDOS_UI_KEEP_LIST, true },     { true, true, false, URDOS_UI_KEEP_ALL, true },
    { true, false, true, URDOS_UI_KEEP_LIST, false },   { true, false, false, URDOS_UI_KEEP_ALL, false },
    { false, true, true, URDOS_UI_KEEP_LIST, true },    { false, true, false, URDOS_UI_KEEP_NONE, false },
    { false, false, true, URDOS_UI_KEEP_LIST, false },  { false, false, false, URDOS_UI_KEEP_NONE, false },
};

/* Clauses 7.1.8.4.3 and 7.1.8.4.4 (pages 41, 42), transcribed. */
static const struct {
    uint8_t first;
    uint8_t last;
    uint8_t kind;
} after_text[6] = {
    { 0x00, 0x0F, URDOS_UI_AFTER_OK }, { 0x11, 0x11, URDOS_UI_AFTER_AGAIN }, { 0x10, 0x10, URDOS_UI_AFTER_QUIT },
    { 0x12, 0x1F, URDOS_UI_AFTER_QUIT }, { 0x20, 0x2F, URDOS_UI_AFTER_QUIT }, { 0x30, 0x3F, URDOS_UI_AFTER_QUIT },
};

/* Clause 9's table (page 63), transcribed, and clause 8.8's proprietary range. */
static const struct {
    uint16_t first;
    uint16_t last;
    urdos_ui_nci_status status;
} nci_text[12] = {
    { 0x0000, 0x0000, URDOS_UI_NCI_RFU },       { 0x0001, 0x0001, URDOS_UI_NCI_BUILT },     { 0x0002, 0x0002, URDOS_UI_NCI_BUILT },
    { 0x0003, 0x0003, URDOS_UI_NCI_BUILT },     { 0x0004, 0x0004, URDOS_UI_NCI_X7 },        { 0x0005, 0x0005, URDOS_UI_NCI_X7 },
    { 0x0006, 0x0006, URDOS_UI_NCI_X7 },        { 0x0007, 0x0007, URDOS_UI_NCI_X7 },        { 0x0008, 0x0008, URDOS_UI_NCI_BUILT },
    { 0x0009, 0x0009, URDOS_UI_NCI_X7 },        { 0x000A, 0x7FFF, URDOS_UI_NCI_RFU },       { 0x8000, 0xFFFF, URDOS_UI_NCI_PROPRIETARY },
};

/* Clauses 8.1 to 8.12's "Possible errors" (pages 50-62), transcribed: byte code, error, action (C continue, S stop, E exception, X exit). */
static const struct {
    uint8_t tag;
    uint16_t code;
    char action;
} errors_text[] = {
    { 0x40, 0x0000, 'C' }, { 0x40, 0x6F01, 'S' }, { 0x40, 0x6F05, 'S' }, { 0x40, 0x6F03, 'S' }, { 0x40, 0x6F0C, 'S' },
    { 0x41, 0x0000, 'C' }, { 0x41, 0x6F05, 'S' }, { 0x41, 0x6F03, 'S' }, { 0x41, 0x6F01, 'S' }, { 0x41, 0x6F09, 'S' }, { 0x41, 0x6F0C, 'S' },
    { 0x42, 0x0000, 'C' }, { 0x42, 0x6F01, 'S' }, { 0x42, 0x6F03, 'S' }, { 0x42, 0x6F05, 'S' }, { 0x42, 0x6F06, 'S' },
    { 0x43, 0x0000, 'C' }, { 0x43, 0x6F02, 'S' },
    { 0x44, 0x0000, 'C' }, { 0x44, 0x6F05, 'S' }, { 0x44, 0x6F02, 'S' }, { 0x44, 0x6F0C, 'S' },
    { 0x45, 0x0000, 'X' }, { 0x45, 0x6F05, 'S' },
    { 0x46, 0x0000, 'C' }, { 0x46, 0x6F05, 'S' }, { 0x46, 0x6F03, 'S' }, { 0x46, 0x6F01, 'S' }, { 0x46, 0x6F09, 'S' }, { 0x46, 0x6F0A, 'S' },
    { 0x46, 0x6F0C, 'S' },
    { 0x47, 0x0000, 'C' }, { 0x47, 0x6F05, 'S' }, { 0x47, 0x6F02, 'S' }, { 0x47, 0x6F03, 'S' }, { 0x47, 0x6F07, 'E' }, { 0x47, 0x6F01, 'E' },
    { 0x47, 0x6F08, 'E' }, { 0x47, 0x6F0C, 'S' },
    { 0x48, 0x0000, 'C' }, { 0x48, 0x6F03, 'S' }, { 0x48, 0x6F05, 'S' },
    { 0x49, 0x0000, 'C' }, { 0x49, 0x6F03, 'S' }, { 0x49, 0x6F05, 'S' },
    { 0x4A, 0x0000, 'C' }, { 0x4A, 0x6F05, 'S' }, { 0x4A, 0x6F0C, 'S' },
    { 0x4B, 0x0000, 'C' }, { 0x4B, 0x6F03, 'S' }, { 0x4B, 0x6F05, 'S' }, { 0x4B, 0x6F0C, 'S' },
};

/* Clause 8.7.1's Behaviour (page 57), transcribed: GR variable present, stop on temporary, stop on fatal, handler otherwise. */
static const bool behaviour_text[4][4] = {
    { false, true, true, true }, { true, false, false, false }, { true, false, true, true }, { true, false, false, true },
};

/* Clause 8.2.3's table (page 52), transcribed by its rows. */
static const urdos_ui_ab_case assign_text[8] = {
    URDOS_UI_AB_DISPLAY_ASSIGN_BRANCH, URDOS_UI_AB_SET_VARIABLE_SELECTED, URDOS_UI_AB_GO_SELECTED, URDOS_UI_AB_DISPLAY_NEXT,
    URDOS_UI_AB_ASSIGN_BRANCH,         URDOS_UI_AB_SET_VARIABLE,          URDOS_UI_AB_DIRECT_GO,   URDOS_UI_AB_NOT_VALID,
};

static void test_byte_code_tables(void)
{
    unsigned i;
    unsigned tag;
    unsigned listed = 0u;

    CHECK_EQ_U(sizeof(errors_text) / sizeof(errors_text[0]), 52u);
    for (i = 0u; i < sizeof(errors_text) / sizeof(errors_text[0]); i++) {
        urdos_ui_on_error want = errors_text[i].action == 'C' ? URDOS_UI_ON_CONTINUE
                                 : errors_text[i].action == 'E' ? URDOS_UI_ON_EXCEPTION
                                 : errors_text[i].action == 'X' ? URDOS_UI_ON_EXIT
                                                                : URDOS_UI_ON_STOP;

        CHECK_EQ_U(urdos_ui_on_error_of(errors_text[i].tag, errors_text[i].code), want);
        /* With b8 set the tag is the same byte code. */
        CHECK_EQ_U(urdos_ui_on_error_of((uint8_t)(errors_text[i].tag | 0x80u), errors_text[i].code), want);
    }
    /* An error a byte code's table does not name is "stop"; "no error" continues. */
    for (tag = 0x40u; tag <= 0x4Bu; tag++) {
        unsigned code;

        for (code = 0x6F00u; code <= 0x6F0Du; code++) {
            bool named = false;

            for (i = 0u; i < sizeof(errors_text) / sizeof(errors_text[0]); i++) {
                named = named || (errors_text[i].tag == tag && errors_text[i].code == code);
            }
            if (!named) {
                CHECK_EQ_U(urdos_ui_on_error_of((uint8_t)tag, (uint16_t)code), URDOS_UI_ON_STOP);
                listed++;
            }
        }
    }
    CHECK(listed > 0u);
    for (i = 0u; i < 4u; i++) {
        urdos_ui_behaviour b = urdos_ui_behaviour_of((uint8_t)i);

        CHECK(b.gr_variable == behaviour_text[i][0] && b.stop_temporary == behaviour_text[i][1] && b.stop_fatal == behaviour_text[i][2]
              && b.handler == behaviour_text[i][3]);
    }
    for (i = 0u; i < 8u; i++) {
        CHECK_EQ_U(urdos_ui_ab_case_of((i & 4u) == 0u, (i & 2u) == 0u, (i & 1u) == 0u), assign_text[i]);
    }
}

static void test_small_tables(void)
{
    unsigned i;
    unsigned v;
    bool protect = true;
    uint8_t list[8];

    for (i = 0u; i < 8u; i++) {
        CHECK_EQ_U(urdos_ui_keep_of(keep_text[i].keep_all, keep_text[i].otp, keep_text[i].list, &protect), keep_text[i].keep);
        CHECK(protect == keep_text[i].protect);
    }
    for (v = 0u; v < 256u; v++) {
        uint8_t want = 0u;

        for (i = 0u; i < 6u; i++) {
            if (v >= after_text[i].first && v <= after_text[i].last) {
                want = after_text[i].kind;
            }
        }
        CHECK_EQ_U(urdos_ui_after_of((uint8_t)v), want);
    }
    for (v = 0u; v < 0x10000u; v += 0x101u) {
        for (i = 0u; i < 12u; i++) {
            if (v >= nci_text[i].first && v <= nci_text[i].last) {
                CHECK_EQ_U(urdos_ui_nci_status_of((uint16_t)v), nci_text[i].status);
            }
        }
    }
    for (i = 0u; i < 12u; i++) {
        CHECK_EQ_U(urdos_ui_nci_status_of(nci_text[i].first), nci_text[i].status);
        CHECK_EQ_U(urdos_ui_nci_status_of(nci_text[i].last), nci_text[i].status);
    }
    /* Variable '03' lists the plug-ins of the build (P7, FP, AD, CP), two octets each; a list too short takes whole NCIs. */
    CHECK_EQ_U(urdos_ui_native_list(list, sizeof(list)), 8u);
    CHECK(memcmp(list, "\x00\x01\x00\x02\x00\x03\x00\x08", 8u) == 0);
    CHECK_EQ_U(urdos_ui_native_list(list, 5u), 4u);
}

/* ---- clauses 4.3, 7.1.8: Annex C's examples ------------------------------------------------------------------------ */

/* The AGR holds exactly the actions `want` ("01 20a 21": IDs in hex, a letter for the service action's target) in order. */
static bool agr_is(const urdos_ui_agr *agr, const uint8_t *page, const char *want)
{
    unsigned k = 0u;
    const char *p = want;

    while (*p != '\0') {
        unsigned id = 0u;
        char target = 0;
        int used = 0;

        if (sscanf(p, "%2x%n", &id, &used) != 1) {
            return false;
        }
        p += used;
        if (*p >= 'a' && *p <= 'z') {
            target = *p++;
        }
        while (*p == ' ') {
            p++;
        }
        if (k >= agr->count || agr->actions[k].id != id) {
            return false;
        }
        if (target != 0) {
            urdos_ui_action_tlv a;
            urdos_ui_tlv t;
            uint16_t at;

            if (agr->actions[k].from != URDOS_UI_FROM_PAGE || !urdos_ui_action_parse(page, agr->actions[k].at, URDOS_UI_PAGE_MAX, &a)
                || !a.has_perform) {
                return false;
            }
            at = a.perform_at;
            if (urdos_ui_tlv_next(page, URDOS_UI_PAGE_MAX, &at, &t) != URDOS_UI_TLV_OK || t.data_len != 1u || t.data[0] != (uint8_t)target) {
                return false;
            }
        }
        k++;
    }
    return k == agr->count;
}

/* The AGR's text is `text` (NULL: none). */
static bool text_is(const urdos_ui_agr *agr, const uint8_t *page, const char *text)
{
    urdos_ui_tlv t;
    uint16_t at = agr->text_at;

    if (text == NULL) {
        return agr->text_from == URDOS_UI_FROM_NONE;
    }
    return agr->text_from == URDOS_UI_FROM_PAGE && urdos_ui_tlv_next(page, URDOS_UI_PAGE_MAX, &at, &t) == URDOS_UI_TLV_OK
           && t.data_len == strlen(text) + 1u && memcmp(&t.data[1], text, strlen(text)) == 0;
}

/* A page with the modifiers `mods` at page level and one unit; parsed. */
static void trh_page(uint8_t *buf, const uint8_t *mods, size_t mods_len, urdos_ui_page *pg)
{
    uint8_t units[40];
    size_t u = 0u;
    size_t len;

    unit_of(units, &u, 0x00u, NULL, NULL, 0u);
    memset(buf, 0, URDOS_UI_PAGE_MAX);
    len = page_of(buf, 0u, "C", mods, mods_len, units, u);
    CHECK(urdos_ui_page_parse(buf, (uint16_t)len, pg));
}

static void evaluate(const uint8_t *buf, const urdos_ui_page *pg, bool exception, uint8_t gr, urdos_ui_agr *agr)
{
    urdos_ui_trh_evaluate(NULL, 0u, buf, pg, NULL, exception, gr, agr);
}

static void test_annex_c(void)
{
    uint8_t buf[URDOS_UI_PAGE_MAX];
    uint8_t mods[400];
    uint8_t acts[120];
    size_t m = 0u;
    size_t a;
    urdos_ui_page pg;
    urdos_ui_agr agr;
    unsigned gr;

    /* Table C.1: the default configuration (Table 4.1). */
    trh_page(buf, NULL, 0u, &pg);
    for (gr = 0u; gr < 0x10u; gr++) {
        evaluate(buf, &pg, false, (uint8_t)gr, &agr);
        CHECK(agr_is(&agr, buf, "00") && text_is(&agr, buf, NULL));
    }
    evaluate(buf, &pg, false, 0x10u, &agr);
    CHECK(agr_is(&agr, buf, "01"));
    evaluate(buf, &pg, false, 0x11u, &agr);
    CHECK(agr_is(&agr, buf, "02"));
    evaluate(buf, &pg, false, 0x13u, &agr);
    CHECK(agr_is(&agr, buf, "03"));
    evaluate(buf, &pg, false, 0x15u, &agr);
    CHECK(agr_is(&agr, buf, ""));
    evaluate(buf, &pg, false, 0x20u, &agr);
    CHECK(agr_is(&agr, buf, "01 03"));
    evaluate(buf, &pg, true, 0x01u, &agr);
    CHECK(agr_is(&agr, buf, "01"));
    /* C.2: Replace on '10 11', "Proceed?", a'01' a'20a' a'21'. */
    a = 0u;
    action(acts, &a, 0x01u, 0);
    action(acts, &a, 0x20u, 'a');
    action(acts, &a, 0x21u, 'c');
    modifier(mods, &m, URDOS_UI_MODIFY_REPLACE, 0x10u, 0x11u, "Proceed?", acts, a);
    trh_page(buf, mods, m, &pg);
    evaluate(buf, &pg, false, 0x11u, &agr);
    CHECK(agr_is(&agr, buf, "01 20a 21c") && text_is(&agr, buf, "Proceed?"));
    evaluate(buf, &pg, false, 0x12u, &agr);
    CHECK(agr_is(&agr, buf, "01") && text_is(&agr, buf, NULL));
    /* C.4: Add on '11 15', "Cont.?", a'20b' a'22' a'23' a'24' (C.5). */
    a = 0u;
    action(acts, &a, 0x20u, 'b');
    action(acts, &a, 0x22u, 'd');
    action(acts, &a, 0x23u, 'e');
    action(acts, &a, 0x24u, 'f');
    modifier(mods, &m, URDOS_UI_MODIFY_ADD, 0x11u, 0x15u, "Cont.?", acts, a);
    trh_page(buf, mods, m, &pg);
    evaluate(buf, &pg, false, 0x10u, &agr);
    CHECK(agr_is(&agr, buf, "01 20a 21c") && text_is(&agr, buf, "Proceed?"));
    evaluate(buf, &pg, false, 0x11u, &agr);
    CHECK(agr_is(&agr, buf, "01 20b 21c 22d 23e 24f") && text_is(&agr, buf, "Cont.?"));
    evaluate(buf, &pg, false, 0x13u, &agr);
    CHECK(agr_is(&agr, buf, "03 20b 22d 23e 24f"));
    evaluate(buf, &pg, false, 0x15u, &agr);
    CHECK(agr_is(&agr, buf, "20b 22d 23e 24f"));
    /* C.6: Remove on '10 11', "GoOn?", a'20' a'22' (C.7, by its table). */
    a = 0u;
    action(acts, &a, 0x20u, 0);
    action(acts, &a, 0x22u, 0);
    modifier(mods, &m, URDOS_UI_MODIFY_REMOVE, 0x10u, 0x11u, "GoOn?", acts, a);
    trh_page(buf, mods, m, &pg);
    evaluate(buf, &pg, false, 0x10u, &agr);
    CHECK(agr_is(&agr, buf, "01 21c") && text_is(&agr, buf, "GoOn?"));
    evaluate(buf, &pg, false, 0x11u, &agr);
    CHECK(agr_is(&agr, buf, "01 21c 23e 24f") && text_is(&agr, buf, "GoOn?"));
    /* C.8: Restore on '11 15' (C.9): the system configuration's actions and no text; a text given is ignored. */
    modifier(mods, &m, URDOS_UI_MODIFY_RESTORE, 0x11u, 0x15u, "ignored", NULL, 0u);
    trh_page(buf, mods, m, &pg);
    evaluate(buf, &pg, false, 0x10u, &agr);
    CHECK(agr_is(&agr, buf, "01 21c") && text_is(&agr, buf, "GoOn?"));
    evaluate(buf, &pg, false, 0x11u, &agr);
    CHECK(agr_is(&agr, buf, "02") && text_is(&agr, buf, NULL));
    evaluate(buf, &pg, false, 0x15u, &agr);
    CHECK(agr_is(&agr, buf, ""));
    /* C.10: Add on '10 11' with an empty text: the text removed (C.11). */
    a = 0u;
    action(acts, &a, 0x20u, 'g');
    action(acts, &a, 0x22u, 'h');
    modifier(mods, &m, URDOS_UI_MODIFY_ADD, 0x10u, 0x11u, "", acts, a);
    trh_page(buf, mods, m, &pg);
    evaluate(buf, &pg, false, 0x10u, &agr);
    CHECK(agr_is(&agr, buf, "01 21c 20g 22h") && text_is(&agr, buf, NULL));
    evaluate(buf, &pg, false, 0x11u, &agr);
    CHECK(agr_is(&agr, buf, "02 20g 22h"));
    /* C.12: Add on 'FF FF' with no text: every exception (C.13), no general result. */
    a = 0u;
    action(acts, &a, 0x34u, 'i');
    action(acts, &a, 0x35u, 'j');
    modifier(mods, &m, URDOS_UI_MODIFY_ADD, 0xFFu, 0xFFu, NULL, acts, a);
    trh_page(buf, mods, m, &pg);
    for (gr = 0u; gr < 0xFFu; gr++) {
        evaluate(buf, &pg, true, (uint8_t)gr, &agr);
        CHECK(agr_is(&agr, buf, "01 34i 35j"));
    }
    evaluate(buf, &pg, false, 0x20u, &agr);
    CHECK(agr_is(&agr, buf, "01 03"));
    /* C.14: Add on 'FF 01', "End of page", a'40' (C.15): that exception only. */
    a = 0u;
    action(acts, &a, 0x40u, 'k');
    modifier(mods, &m, URDOS_UI_MODIFY_ADD, 0xFFu, 0x01u, "End of page", acts, a);
    trh_page(buf, mods, m, &pg);
    evaluate(buf, &pg, true, 0x01u, &agr);
    CHECK(agr_is(&agr, buf, "01 34i 35j 40k") && text_is(&agr, buf, "End of page"));
    evaluate(buf, &pg, true, 0x02u, &agr);
    CHECK(agr_is(&agr, buf, "01 34i 35j") && text_is(&agr, buf, NULL));
}

static void test_trh_readings(void)
{
    uint8_t buf[URDOS_UI_PAGE_MAX];
    uint8_t mods[300];
    uint8_t acts[200];
    uint8_t units[200];
    uint8_t sys[100];
    size_t m = 0u;
    size_t a = 0u;
    size_t u = 0u;
    size_t s = 0u;
    size_t len;
    urdos_ui_page pg;
    urdos_ui_unit unit;
    urdos_ui_agr agr;

    /* A range whose first octet is above its second is not applied. */
    action(acts, &a, 0x01u, 0);
    modifier(mods, &m, URDOS_UI_MODIFY_REPLACE, 0x05u, 0x04u, NULL, acts, a);
    /* '00 FF' reaches the general results, 'FF' among them, and no exception. */
    a = 0u;
    action(acts, &a, 0x21u, 'x');
    modifier(mods, &m, URDOS_UI_MODIFY_REPLACE, 0x00u, 0xFFu, NULL, acts, a);
    trh_page(buf, mods, m, &pg);
    urdos_ui_trh_evaluate(NULL, 0u, buf, &pg, NULL, false, 0x04u, &agr);
    CHECK(agr_is(&agr, buf, "21x"));
    urdos_ui_trh_evaluate(NULL, 0u, buf, &pg, NULL, false, 0xFFu, &agr);
    CHECK(agr_is(&agr, buf, "21x"));
    urdos_ui_trh_evaluate(NULL, 0u, buf, &pg, NULL, true, 0x00u, &agr);
    CHECK(agr_is(&agr, buf, "01"));
    /* An RFU system ID and a service action under '20' are left dst: an AGR of none ('FF 00'). */
    m = 0u;
    a = 0u;
    action(acts, &a, 0x04u, 0);
    action(acts, &a, 0x1Fu, 0);
    modifier(mods, &m, URDOS_UI_MODIFY_REPLACE, 0x30u, 0x30u, NULL, acts, a);
    /* Replace and Add without an Action TLV are errors: nothing changes; a service action without its description too. */
    modifier(mods, &m, URDOS_UI_MODIFY_REPLACE, 0x31u, 0x31u, NULL, NULL, 0u);
    modifier(mods, &m, URDOS_UI_MODIFY_ADD, 0x31u, 0x31u, NULL, NULL, 0u);
    {
        uint8_t bad[20];
        size_t b = 0u;
        uint8_t v[8] = { 0x22u, URDOS_UI_TAG_ANCHOR_REFERENCE, 0x01u, 'q' };

        tlv(bad, &b, URDOS_UI_TAG_ACTION, v, 4u);
        modifier(mods, &m, URDOS_UI_MODIFY_REPLACE, 0x32u, 0x32u, NULL, bad, b);
    }
    /* Remove of an action the GR does not hold changes nothing for it; Remove with no Action TLV empties it. */
    a = 0u;
    action(acts, &a, 0x02u, 0);
    modifier(mods, &m, URDOS_UI_MODIFY_REMOVE, 0x33u, 0x34u, NULL, acts, a);
    modifier(mods, &m, URDOS_UI_MODIFY_REMOVE, 0x35u, 0x35u, NULL, NULL, 0u);
    trh_page(buf, mods, m, &pg);
    urdos_ui_trh_evaluate(NULL, 0u, buf, &pg, NULL, false, 0x30u, &agr);
    CHECK(agr_is(&agr, buf, ""));
    urdos_ui_trh_evaluate(NULL, 0u, buf, &pg, NULL, false, 0x31u, &agr);
    CHECK(agr_is(&agr, buf, "01"));
    urdos_ui_trh_evaluate(NULL, 0u, buf, &pg, NULL, false, 0x32u, &agr);
    CHECK(agr_is(&agr, buf, "01"));
    urdos_ui_trh_evaluate(NULL, 0u, buf, &pg, NULL, false, 0x33u, &agr);
    CHECK(agr_is(&agr, buf, "01"));
    urdos_ui_trh_evaluate(NULL, 0u, buf, &pg, NULL, false, 0x35u, &agr);
    CHECK(agr_is(&agr, buf, ""));
    /*
     * The three contexts (clause 7.1.8.1): the system configuration as personalised (a'03' added to '10'), the page's (a'21'
     * on '10'), the unit's (Remove a'01' on '10'); a unit with TerminalResponseHandlerConfigurationInheritance set sees the
     * system configuration and its own modifiers only, and Restore in it goes back to the personalised system configuration.
     */
    a = 0u;
    action(acts, &a, 0x03u, 0);
    modifier(sys, &s, URDOS_UI_MODIFY_ADD, 0x10u, 0x10u, NULL, acts, a);
    m = 0u;
    a = 0u;
    action(acts, &a, 0x21u, 'p');
    modifier(mods, &m, URDOS_UI_MODIFY_ADD, 0x10u, 0x10u, NULL, acts, a);
    {
        uint8_t umods[100];
        size_t um = 0u;
        size_t ua = 0u;
        uint8_t uacts[20];

        action(uacts, &ua, 0x01u, 0);
        modifier(umods, &um, URDOS_UI_MODIFY_REMOVE, 0x10u, 0x10u, NULL, uacts, ua);
        unit_of(units, &u, 0x00u, "plain", umods, um);
        um = 0u;
        modifier(umods, &um, URDOS_UI_MODIFY_RESTORE, 0x11u, 0x11u, NULL, NULL, 0u);
        unit_of(units, &u, URDOS_UI_NU_SYSTEM_TRH_ONLY, "alone", umods, um);
    }
    len = page_of(buf, 0u, "C", mods, m, units, u);
    CHECK(urdos_ui_page_parse(buf, (uint16_t)len, &pg));
    urdos_ui_trh_evaluate(sys, (uint16_t)s, buf, &pg, NULL, false, 0x10u, &agr);
    CHECK(agr_is(&agr, buf, "01 03 21p"));
    CHECK(urdos_ui_unit_find(buf, &pg, (const uint8_t *)"plain", 5u, &unit));
    urdos_ui_trh_evaluate(sys, (uint16_t)s, buf, &pg, &unit, false, 0x10u, &agr);
    CHECK(agr_is(&agr, buf, "03 21p"));
    CHECK(urdos_ui_unit_find(buf, &pg, (const uint8_t *)"alone", 5u, &unit));
    urdos_ui_trh_evaluate(sys, (uint16_t)s, buf, &pg, &unit, false, 0x10u, &agr);
    CHECK(agr_is(&agr, buf, "01 03"));
    /* No more than URDOS_UI_ACTIONS_MAX actions: the rest of an Add is left dst. */
    m = 0u;
    a = 0u;
    {
        uint8_t id;

        for (id = 0x20u; id < 0x20u + URDOS_UI_ACTIONS_MAX + 2u; id++) {
            action(acts, &a, id, 'z');
        }
    }
    modifier(mods, &m, URDOS_UI_MODIFY_REPLACE, 0x36u, 0x36u, NULL, acts, a);
    trh_page(buf, mods, m, &pg);
    urdos_ui_trh_evaluate(NULL, 0u, buf, &pg, NULL, false, 0x36u, &agr);
    CHECK_EQ_U(agr.count, URDOS_UI_ACTIONS_MAX);
    CHECK(agr.actions[URDOS_UI_ACTIONS_MAX - 1u].id == 0x20u + URDOS_UI_ACTIONS_MAX - 1u);
}

/* ---- clause 6: the variable areas ---------------------------------------------------------------------------------- */

static void set_page(const uint8_t *buf, size_t len)
{
    memcpy(card.ota_octets.ui->ui_page, buf, len);
    card.ota.ui.page_len = (uint16_t)len;
}

static bool value_is(uint8_t id, uint16_t code, uint8_t type, const char *hex)
{
    uint8_t scratch[300];
    uint8_t want[300];
    urdos_ui_value v;
    size_t n = hex_bytes(hex, want, sizeof(want));
    uint16_t got = urdos_ui_var_get(&card, id, scratch, sizeof(scratch), &v);

    if (got != code) {
        printf("variable %02X: code %04X, want %04X\n", id, got, code);
        return false;
    }
    return code != URDOS_UI_ERR_NO_ERROR || (v.type == type && v.len == n && (n == 0u || memcmp(v.value, want, n) == 0));
}

static void test_variables(void)
{
    uint8_t buf[URDOS_UI_PAGE_MAX];
    uint8_t mid[100];
    uint8_t units[40];
    size_t m = 0u;
    size_t u = 0u;
    size_t len;
    char profile[200];
    uint8_t big[URDOS_UI_TEMP_MOST];
    static const uint8_t pool[] = { 0x02u, 'h', 'i', 0x01u, '!' };
    static const uint8_t service[] = { 0x11u, 0x11u };
    static const uint8_t other[] = { 0x22u, 0x22u, 0x22u };
    uint8_t url[3] = { 'a', 'b', 'c' };
    urdos_ui_config c;
    unsigned i;

    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x02u);
    CHECK_EQ_U(run_profile(profile), 0x9000);
    tlv(mid, &m, URDOS_UI_TAG_SERVICE_ID, service, sizeof(service));
    tlv(mid, &m, URDOS_UI_TAG_STRING_POOL, pool, sizeof(pool));
    unit_of(units, &u, 0x00u, NULL, NULL, 0u);
    len = page_of(buf, 0u, "V", mid, m, units, u);
    set_page(buf, len);
    /* The system partition (clause 6.1.1.1). */
    CHECK(value_is(0x00u, 0u, URDOS_UI_TYPE_BINARY, "988802214365870921F3"));
    CHECK(value_is(0x01u, 0u, URDOS_UI_TYPE_BINARY, "0108000800"));
    CHECK(value_is(0x02u, 0u, URDOS_UI_TYPE_BINARY, ""));
    CHECK(value_is(0x03u, 0u, URDOS_UI_TYPE_BINARY, "0001000200030008"));
    CHECK(value_is(0x05u, 0u, URDOS_UI_TYPE_BINARY, "0000"));
    card.ota.ui.error = URDOS_UI_ERR_TYPE_MISMATCH;
    CHECK(value_is(0x05u, 0u, URDOS_UI_TYPE_BINARY, "6F0C"));
    card.ota.ui.error = 0u;
    CHECK(value_is(0x06u, 0u, URDOS_UI_TYPE_BINARY, "0200"));
    CHECK(value_is(0x07u, URDOS_UI_ERR_REFERENCE_TO_UNDEFINED, 0u, ""));
    CHECK(value_is(0x08u, URDOS_UI_ERR_REFERENCE_TO_UNDEFINED, 0u, ""));
    /* URDOS_OTA_PACKET_MAX: five segments of 134. */
    CHECK(value_is(0x09u, 0u, URDOS_UI_TYPE_BINARY, "029E"));
    CHECK(value_is(0x0Au, 0u, URDOS_UI_TYPE_BINARY, ""));
    {
        char hex[8];

        snprintf(hex, sizeof(hex), "%04X", (unsigned)URDOS_OTA_RESPONSE_MAX);
        CHECK(value_is(0x0Bu, 0u, URDOS_UI_TYPE_BINARY, hex));
    }
    {
        urdos_ui_value v;
        uint8_t scratch[80];

        CHECK(urdos_ui_var_get(&card, 0x04u, scratch, sizeof(scratch), &v) == 0u && v.len == card.terminal.profile_len
              && memcmp(v.value, card.terminal.profile, v.len) == 0);
        /* A value that does not fit the room given: "Problem in memory management". */
        CHECK_EQ_U(urdos_ui_var_get(&card, 0x00u, scratch, 9u, &v), URDOS_UI_ERR_MEMORY_MANAGEMENT);
    }
    /* '07' personalised and '08' the first four octets of SHA-1 over it (FIPS 180's example "abc": a9993e36...). */
    test_work_begins();
    CHECK_EQ_U(urdos_ui_data_put(&card, URDOS_UI_REC_ISSUER_URL, NULL, 0u, url, sizeof(url)), URDOS_UI_STORE_OK);
    test_work_ends();
    CHECK(value_is(0x07u, 0u, URDOS_UI_TYPE_SMS_DEFAULT, "616263"));
    CHECK(value_is(0x08u, 0u, URDOS_UI_TYPE_BINARY, "A9993E36"));
    /* '02' and '0A' follow the current configuration (TS 31.114 v8.0.0 clauses 5.3.1.1.8, 5.3.1.1.9). */
    test_work_begins();
    urdos_ui_config_new(&c, 0x00u);
    c.usat_commands[0] = 0x01u;
    c.byte_codes[0] = 0xFFu;
    c.byte_codes[1] = 0x0Fu;
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    test_work_ends();
    card.ota.ui.current = true;
    card.ota.ui.current_tar = 0x00u;
    CHECK(value_is(0x02u, 0u, URDOS_UI_TYPE_BINARY, "01"));
    CHECK(value_is(0x0Au, 0u, URDOS_UI_TYPE_BINARY, "FF0F"));
    /* RFU of the system and end user partitions; the issuer's and the end user's when not there; then personalised. */
    for (i = 0x0Cu; i <= 0x13u; i++) {
        CHECK(value_is((uint8_t)i, URDOS_UI_ERR_REFERENCE_TO_UNDEFINED, 0u, ""));
    }
    for (i = 0x14u; i <= 0x3Fu; i++) {
        CHECK(value_is((uint8_t)i, URDOS_UI_ERR_REFERENCE_TO_UNDEFINED, 0u, ""));
    }
    {
        static const uint8_t name[] = { 0x8Eu, 0x05u, 0x01u, 0x03u, 'B', 'o', 'b' };
        static const uint8_t broken[] = { 0x8Eu, 0x04u, 0x01u, 0xC1u, 0x80u, 0x00u };
        uint8_t key = 0x29u;
        uint8_t *item;
        uint16_t n;

        test_work_begins();
        CHECK_EQ_U(urdos_ui_data_put(&card, URDOS_UI_REC_USER, &key, 1u, name, sizeof(name)), URDOS_UI_STORE_OK);
        key = 0x2Au;
        CHECK_EQ_U(urdos_ui_data_put(&card, URDOS_UI_REC_USER, &key, 1u, broken, sizeof(broken)), URDOS_UI_STORE_OK);
        CHECK(urdos_ui_item_load(&card, URDOS_UI_ITEM_DATA, &item, &n));
        key = 0x14u;
        CHECK(urdos_ui_record_put(item, &n, URDOS_UI_DATA_MOST, URDOS_UI_REC_VARIABLE, &key, 1u, name, sizeof(name)));
        CHECK_EQ_U(urdos_ui_item_save(&card, URDOS_UI_ITEM_DATA, item, n), URDOS_UI_STORE_OK);
        test_work_ends();
        CHECK(value_is(0x29u, 0u, URDOS_UI_TYPE_SMS_DEFAULT, "426F62"));
        CHECK(value_is(0x14u, 0u, URDOS_UI_TYPE_SMS_DEFAULT, "426F62"));
        /* "A variable value shall not contain a variable substitution": an indicator in a stored value is "Syntax error". */
        CHECK(value_is(0x2Au, URDOS_UI_ERR_SYNTAX_ERROR, 0u, ""));
        /* The other kinds are not written by urdos_ui_data_put. */
        CHECK_EQ_U(urdos_ui_data_put(&card, URDOS_UI_REC_VARIABLE, &key, 1u, name, sizeof(name)), URDOS_UI_STORE_FULL);
    }
    /* A page writes no environment variable and no string element. */
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x14u, URDOS_UI_TYPE_BINARY, url, 1u), URDOS_UI_ERR_SECURITY_PROBLEM);
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x29u, URDOS_UI_TYPE_BINARY, url, 1u), URDOS_UI_ERR_SECURITY_PROBLEM);
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x05u, URDOS_UI_TYPE_BINARY, url, 1u), URDOS_UI_ERR_SECURITY_PROBLEM);
    CHECK_EQ_U(urdos_ui_var_set(&card, 0xC0u, URDOS_UI_TYPE_BINARY, url, 1u), URDOS_UI_ERR_SECURITY_PROBLEM);
    /* The String Pool (clause 6.1.4): 'C0', 'C1' in the page's DCS; 'C2' none. */
    CHECK(value_is(0xC0u, 0u, URDOS_UI_TYPE_SMS_DEFAULT, "6869"));
    CHECK(value_is(0xC1u, 0u, URDOS_UI_TYPE_SMS_DEFAULT, "21"));
    CHECK(value_is(0xC2u, URDOS_UI_ERR_REFERENCE_TO_UNDEFINED, 0u, ""));
    /* The temporary area (clause 6.1.3): set, read, replace; full: "Problem in memory management". */
    CHECK(value_is(0x81u, URDOS_UI_ERR_REFERENCE_TO_UNDEFINED, 0u, ""));
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x81u, URDOS_UI_TYPE_BINARY, url, 2u), 0u);
    CHECK(value_is(0x81u, 0u, URDOS_UI_TYPE_BINARY, "6162"));
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x81u, URDOS_UI_TYPE_UCS2, url, 3u), 0u);
    CHECK(value_is(0x81u, 0u, URDOS_UI_TYPE_UCS2, "616263"));
    memset(big, 0x55, sizeof(big));
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x82u, URDOS_UI_TYPE_BINARY, big, URDOS_UI_TEMP_MOST - 7u - 4u + 1u), URDOS_UI_ERR_MEMORY_MANAGEMENT);
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x82u, URDOS_UI_TYPE_BINARY, big, URDOS_UI_TEMP_MOST - 7u - 4u), 0u);
    CHECK_EQ_U(card.ota.ui.temp_len, URDOS_UI_TEMP_MOST);
    /* A value set from itself (Set Variable copies one variable to another, or onto itself). */
    {
        urdos_ui_value v;
        uint8_t scratch[8];

        CHECK(urdos_ui_var_get(&card, 0x81u, scratch, sizeof(scratch), &v) == 0u);
        CHECK_EQ_U(urdos_ui_var_set(&card, 0x81u, v.type, &card.ota_octets.ui->ui_temp[4], 3u), 0u);
        CHECK(value_is(0x81u, 0u, URDOS_UI_TYPE_UCS2, "616263"));
    }
    urdos_ui_temp_clear(&card);
    CHECK(value_is(0x81u, URDOS_UI_ERR_REFERENCE_TO_UNDEFINED, 0u, ""));
    /* The permanent area (clause 6.1.2, its Figure 6.1): a variable of the couple {ID, service ID}. */
    test_work_begins();
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x41u, URDOS_UI_TYPE_SMS_DEFAULT, (const uint8_t *)"Toto", 4u), 0u);
    test_work_ends();
    CHECK(value_is(0x41u, 0u, URDOS_UI_TYPE_SMS_DEFAULT, "546F746F"));
    m = 0u;
    tlv(mid, &m, URDOS_UI_TAG_SERVICE_ID, other, sizeof(other));
    len = page_of(buf, 0u, "W", mid, m, units, u);
    set_page(buf, len);
    CHECK(value_is(0x41u, URDOS_UI_ERR_REFERENCE_TO_UNDEFINED, 0u, ""));
    test_work_begins();
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x41u, URDOS_UI_TYPE_SMS_DEFAULT, (const uint8_t *)"Fellow", 6u), 0u);
    test_work_ends();
    m = 0u;
    tlv(mid, &m, URDOS_UI_TAG_SERVICE_ID, service, sizeof(service));
    len = page_of(buf, 0u, "V", mid, m, units, u);
    set_page(buf, len);
    CHECK(value_is(0x41u, 0u, URDOS_UI_TYPE_SMS_DEFAULT, "546F746F"));
    /* A page without a Service ID: "security error" (clause 6.1.2.2). */
    len = page_of(buf, 0u, "N", NULL, 0u, units, u);
    set_page(buf, len);
    CHECK(value_is(0x41u, URDOS_UI_ERR_SECURITY_PROBLEM, 0u, ""));
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x41u, URDOS_UI_TYPE_BINARY, url, 1u), URDOS_UI_ERR_SECURITY_PROBLEM);
    /* "If the buffer is full, a new entry shall delete the oldest entries": 'Toto' goes first, then 'Fellow'. */
    m = 0u;
    tlv(mid, &m, URDOS_UI_TAG_SERVICE_ID, service, sizeof(service));
    len = page_of(buf, 0u, "V", mid, m, units, u);
    set_page(buf, len);
    test_work_begins();
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x42u, URDOS_UI_TYPE_BINARY, big, URDOS_UI_PERMANENT_MOST - 4u - 3u - 1u - 20u), 0u);
    test_work_ends();
    CHECK(value_is(0x41u, URDOS_UI_ERR_REFERENCE_TO_UNDEFINED, 0u, ""));
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x43u, URDOS_UI_TYPE_BINARY, big, URDOS_UI_PERMANENT_MOST), URDOS_UI_ERR_MEMORY_MANAGEMENT);
    m = 0u;
    tlv(mid, &m, URDOS_UI_TAG_SERVICE_ID, other, sizeof(other));
    len = page_of(buf, 0u, "W", mid, m, units, u);
    set_page(buf, len);
    CHECK(value_is(0x41u, 0u, URDOS_UI_TYPE_SMS_DEFAULT, "46656C6C6F77"));
    card.ota.ui.page_len = 0u;
    card.ota.ui.current = false;
}

/* The temporary variables across pages: clause 6.1.3.1's table through urdos_ui_temp_leave and urdos_ui_temp_enter. */
static void test_temporary_across_pages(void)
{
    uint8_t buf[URDOS_UI_PAGE_MAX];
    uint8_t mid[60];
    uint8_t units[40];
    size_t u = 0u;
    size_t len;
    unsigned row;
    static const uint8_t otp[] = { 0x0Au, 0x0Bu };
    static const uint8_t unlock_ok[] = { 0x00u, 0x0Au, 0x0Bu };
    static const uint8_t unlock_bad[] = { 0x00u, 0x0Au, 0x0Cu };
    static const uint8_t keep[] = { 0x81u, 0x05u };

    unit_of(units, &u, 0x00u, NULL, NULL, 0u);
    for (row = 0u; row < 8u * 2u; row++) {
        const bool unlocking = row >= 8u;
        unsigned r = row % 8u;
        size_t m = 0u;
        bool kept_81;
        bool kept_82;
        bool protect = keep_text[r].protect;

        fresh_on(TEST_ON_BUFFER, 0u);
        if (keep_text[r].otp) {
            tlv(mid, &m, URDOS_UI_TAG_ONE_TIME_PASSWORD, otp, sizeof(otp));
        }
        if (keep_text[r].list) {
            /* '05' is no temporary ID: ignored. */
            tlv(mid, &m, URDOS_UI_TAG_KEEP_ALIVE_LIST, keep, sizeof(keep));
        }
        len = page_of(buf, keep_text[r].keep_all ? URDOS_UI_PAGE_KEEP_ALL : 0u, "A", mid, m, units, u);
        set_page(buf, len);
        CHECK_EQ_U(urdos_ui_var_set(&card, 0x81u, URDOS_UI_TYPE_BINARY, otp, 1u), 0u);
        CHECK_EQ_U(urdos_ui_var_set(&card, 0x82u, URDOS_UI_TYPE_BINARY, otp, 2u), 0u);
        urdos_ui_temp_leave(&card);
        /* Between the pages nothing is readable. */
        CHECK(value_is(0x81u, URDOS_UI_ERR_REFERENCE_TO_UNDEFINED, 0u, ""));
        m = 0u;
        tlv(mid, &m, URDOS_UI_TAG_PAGE_UNLOCK_CODE, unlocking ? unlock_ok : unlock_bad, 3u);
        len = page_of(buf, 0u, "B", mid, m, units, u);
        set_page(buf, len);
        urdos_ui_temp_enter(&card);
        kept_81 = keep_text[r].keep != URDOS_UI_KEEP_NONE && (!protect || unlocking);
        kept_82 = keep_text[r].keep == URDOS_UI_KEEP_ALL && (!protect || unlocking);
        CHECK(value_is(0x81u, kept_81 ? 0u : URDOS_UI_ERR_REFERENCE_TO_UNDEFINED, URDOS_UI_TYPE_BINARY, "0A"));
        CHECK(value_is(0x82u, kept_82 ? 0u : URDOS_UI_ERR_REFERENCE_TO_UNDEFINED, URDOS_UI_TYPE_BINARY, "0A0B"));
    }
    card.ota.ui.page_len = 0u;
}

/* ---- clause 6.3: substitution -------------------------------------------------------------------------------------- */

static bool substituted(const char *in_hex, bool method2, uint8_t type, uint16_t code, const char *out_hex)
{
    uint8_t in[120];
    uint8_t dst[120];
    uint8_t want[120];
    uint16_t n = 0u;
    size_t in_len = hex_bytes(in_hex, in, sizeof(in));
    size_t want_len = hex_bytes(out_hex, want, sizeof(want));
    uint16_t got = urdos_ui_substitute(&card, in, (uint16_t)in_len, method2, type, dst, sizeof(dst), &n);

    if (got != code) {
        printf("substitute %s: code %04X, want %04X\n", in_hex, got, code);
        return false;
    }
    return code != 0u || (n == want_len && memcmp(dst, want, n) == 0);
}

static void test_substitution(void)
{
    uint8_t dst[8];
    uint16_t n = 0u;
    uint8_t buf[URDOS_UI_PAGE_MAX];
    uint8_t units[40];
    size_t u = 0u;
    size_t len;
    urdos_ui_tlv t;
    uint16_t at;
    uint8_t type = 0u;
    uint8_t text[40];

    fresh_on(TEST_ON_BUFFER, 0u);
    unit_of(units, &u, 0x00u, NULL, NULL, 0u);
    len = page_of(buf, 0u, "S", NULL, 0u, units, u);
    set_page(buf, len);
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x81u, URDOS_UI_TYPE_SMS_DEFAULT, (const uint8_t *)"\x41\x1B\x65", 3u), 0u);
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x82u, URDOS_UI_TYPE_BINARY, (const uint8_t *)"\x01\x02", 2u), 0u);
    CHECK_EQ_U(urdos_ui_var_set(&card, 0x83u, URDOS_UI_TYPE_SMS_PACKED, (const uint8_t *)"\x31", 1u), 0u);
    /* Method 1: the lengths and indicators removed, values inserted, the 7.5 conversion to the target type. */
    CHECK(substituted("02 4849 C1 81 00 C0 82", false, URDOS_UI_TYPE_SMS_DEFAULT, 0u, "4849 411B65 0102"));
    CHECK(substituted("C1 81", false, URDOS_UI_TYPE_UCS2, 0u, "0041 20AC"));
    CHECK(substituted("C2 83", false, URDOS_UI_TYPE_UCS2, URDOS_UI_ERR_TYPE_MISMATCH, ""));
    CHECK(substituted("C3 81", false, URDOS_UI_TYPE_BINARY, URDOS_UI_ERR_TYPE_MISMATCH, ""));
    CHECK(substituted("C0 83", false, URDOS_UI_TYPE_BINARY, 0u, "31"));
    /* Method 2: the pairs kept, 'C0' given the value's type, the ID replaced by the length and the value. */
    CHECK(substituted("02 4849 C0 82 C1 81", true, 0u, 0u, "02 4849 C3 02 0102 C1 03 411B65"));
    /* The lengths of clause 5 ('81 xx', '82 xx xx') and their refusals; 'C5' to 'C7'; undefined; no room. */
    CHECK(substituted("81 01 41 82 00 01 42", false, URDOS_UI_TYPE_SMS_DEFAULT, 0u, "41 42"));
    CHECK(substituted("81", false, URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_ERR_SYNTAX_ERROR, ""));
    CHECK(substituted("83 00 00 01 41", false, URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_ERR_SYNTAX_ERROR, ""));
    CHECK(substituted("80", false, URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_ERR_SYNTAX_ERROR, ""));
    CHECK(substituted("05 41", false, URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_ERR_SYNTAX_ERROR, ""));
    CHECK(substituted("C5 81", false, URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_ERR_SYNTAX_ERROR, ""));
    CHECK(substituted("C7 81", false, URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_ERR_SYNTAX_ERROR, ""));
    CHECK(substituted("C1", false, URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_ERR_SYNTAX_ERROR, ""));
    CHECK(substituted("C1 84", false, URDOS_UI_TYPE_SMS_DEFAULT, URDOS_UI_ERR_REFERENCE_TO_UNDEFINED, ""));
    CHECK(substituted("", false, URDOS_UI_TYPE_SMS_DEFAULT, 0u, ""));
    CHECK_EQ_U(urdos_ui_substitute(&card, (const uint8_t *)"\x09" "ABCDEFGHI", 10u, false, URDOS_UI_TYPE_SMS_DEFAULT, dst, sizeof(dst), &n),
               URDOS_UI_ERR_MEMORY_MANAGEMENT);
    /* An Inline Value: its type from b3..b1, "unknown" the page's DCS (clause 7.5); an RFU type is "Syntax error". */
    {
        size_t k = 0u;
        uint8_t v[8] = { 0x00u, 0xC1u, 0x81u };

        tlv(text, &k, URDOS_UI_TAG_INLINE_VALUE | URDOS_UI_ATTRIBUTES, v, 3u);
        at = 0u;
        CHECK(urdos_ui_tlv_next(text, (uint16_t)k, &at, &t) == URDOS_UI_TLV_OK);
        CHECK(urdos_ui_inline_value(&card, &t, dst, sizeof(dst), &n, &type) == 0u && type == URDOS_UI_TYPE_SMS_DEFAULT && n == 3u);
        len = page_of(buf, URDOS_UI_PAGE_DCS_UCS2, "S", NULL, 0u, units, u);
        set_page(buf, len);
        CHECK(urdos_ui_inline_value(&card, &t, dst, sizeof(dst), &n, &type) == 0u && type == URDOS_UI_TYPE_UCS2 && n == 4u);
        CHECK(memcmp(dst, "\x00\x41\x20\xAC", 4u) == 0);
        /* SMS default into an SMS packed text: "not supported, error generated". */
        v[0] = URDOS_UI_TYPE_SMS_PACKED;
        k = 0u;
        tlv(text, &k, URDOS_UI_TAG_INLINE_VALUE | URDOS_UI_ATTRIBUTES, v, 3u);
        at = 0u;
        CHECK(urdos_ui_tlv_next(text, (uint16_t)k, &at, &t) == URDOS_UI_TLV_OK);
        CHECK(urdos_ui_inline_value(&card, &t, dst, sizeof(dst), &n, &type) == URDOS_UI_ERR_TYPE_MISMATCH);
        v[0] = 0x05u;
        k = 0u;
        tlv(text, &k, URDOS_UI_TAG_INLINE_VALUE | URDOS_UI_ATTRIBUTES, v, 3u);
        at = 0u;
        CHECK(urdos_ui_tlv_next(text, (uint16_t)k, &at, &t) == URDOS_UI_TLV_OK);
        CHECK(urdos_ui_inline_value(&card, &t, dst, sizeof(dst), &n, &type) == URDOS_UI_ERR_SYNTAX_ERROR);
    }
    card.ota.ui.page_len = 0u;
    urdos_ui_temp_clear(&card);
}

/* ---- the machine through the card: FETCH, TERMINAL RESPONSE, ENVELOPE ------------------------------------------- */

static const urdos_toolkit_application *const m_apps[] = { &urdos_ui_application, NULL };
static const urdos_ota_receiver *const m_singles[] = { NULL };
static const urdos_ota_range_receiver *const m_ranges[] = { &urdos_ui_receiver, NULL };

#define M_PULL 0x00u
#define M_PULL_NARROW 0x01u
#define M_PUSH 0x30u
#define M_PUSH_BARE 0x31u
#define M_SPI1 0x12u
#define M_KID 0x12u

static void m_key(uint8_t tar, uint8_t key[16])
{
    memset(key, 0x30 + tar, 16u);
}

/* A Pull configuration with every byte code and command (and a narrow one), a Push configuration linked to it, a bearer. */
static void m_personalise(void)
{
    static const uint8_t access[24] = { 0x05u, 0x91u, 0x21u, 0x43u, 0xF5u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
                                        0x04u, 0x91u, 0x21u, 0x43u, 0x65u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
    urdos_ui_config c;
    urdos_ui_bearer b;
    uint8_t key[16];

    test_work_begins();
    urdos_ui_config_new(&c, M_PULL);
    c.terminated_count = 1u;
    c.terminated[0][0] = M_SPI1;
    c.terminated[0][1] = 0x00u;
    c.terminated[0][2] = M_KID;
    c.originated = true;
    c.originated_security[0] = M_SPI1;
    c.originated_security[3] = M_KID;
    c.bearer = true;
    c.bearer_index = 0u;
    c.usat_commands[0] = 0x01u;
    memset(c.byte_codes, 0xFF, sizeof(c.byte_codes));
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    /* The narrow one: PLAY TONE ('20') only, and every byte code but Get Input ('4B'). */
    c.tar = M_PULL_NARROW;
    memset(c.usat_commands, 0, sizeof(c.usat_commands));
    c.usat_commands[4] = 0x01u;
    c.byte_codes[1] = 0xF7u;
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    urdos_ui_config_new(&c, M_PUSH);
    c.terminated_count = 1u;
    c.terminated[0][0] = M_SPI1;
    c.terminated[0][1] = 0x00u;
    c.terminated[0][2] = M_KID;
    c.linked = true;
    c.linked_pull_tar = M_PULL;
    c.usat_commands[0] = 0x01u;
    memset(c.byte_codes, 0xFF, sizeof(c.byte_codes));
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    /* A push configuration with no lists and no linked Pull TAR. */
    urdos_ui_config_new(&c, M_PUSH_BARE);
    c.terminated_count = 1u;
    c.terminated[0][0] = M_SPI1;
    c.terminated[0][1] = 0x00u;
    c.terminated[0][2] = M_KID;
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    m_key(M_PUSH_BARE, key);
    CHECK_EQ_U(urdos_ui_key_put(&card, M_PUSH_BARE, true, 1u, key, 16u), URDOS_UI_STORE_OK);
    m_key(M_PULL, key);
    CHECK_EQ_U(urdos_ui_key_put(&card, M_PULL, true, 1u, key, 16u), URDOS_UI_STORE_OK);
    m_key(M_PUSH, key);
    CHECK_EQ_U(urdos_ui_key_put(&card, M_PUSH, true, 1u, key, 16u), URDOS_UI_STORE_OK);
    memset(&b, 0, sizeof(b));
    b.type = URDOS_UI_BEARER_SMS_PP;
    b.sms = true;
    memcpy(b.sms_access, access, sizeof(access));
    b.sms_access[25] = 0xF6u;
    b.sms_access[27] = 0x41u;
    CHECK_EQ_U(urdos_ui_bearer_put(&card, 0u, &b), URDOS_UI_STORE_OK);
    test_work_ends();
}

static void m_ready_on(unsigned options)
{
    char profile[200];

    fresh_on(TEST_ON_SLICE_PAGE, options);
    urdos_toolkit_applications = m_apps;
    urdos_ota_receivers = m_singles;
    urdos_ota_range_receivers = m_ranges;
    test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x02u);
    CHECK_EQ_U(run_profile(profile), 0x9000);
    m_personalise();
}

static void m_ready(void)
{
    m_ready_on(0u);
}

/* A page into the pool as Install Page keeps it (core/src/usat_admin.c): access, link flag and TAR, the Page TLV. */
static void store_page(const uint8_t *page, size_t len, uint8_t access, bool linked, uint8_t tar)
{
    urdos_ui_page pg;
    uint8_t head[3];
    uint8_t *item;
    uint16_t n;

    CHECK(urdos_ui_page_parse(page, (uint16_t)len, &pg));
    head[0] = access;
    head[1] = linked ? 1u : 0u;
    head[2] = tar;
    test_work_begins();
    CHECK(urdos_ui_item_load(&card, URDOS_UI_ITEM_PAGES, &item, &n));
    CHECK(urdos_ui_record_put_parts(item, &n, URDOS_UI_PAGES_MOST, URDOS_UI_REC_PAGE, &page[pg.id_at], (uint8_t)pg.id_len, head, 3u, page,
                                    (uint16_t)len));
    CHECK_EQ_U(urdos_ui_item_save(&card, URDOS_UI_ITEM_PAGES, item, n), URDOS_UI_STORE_OK);
    test_work_ends();
}

/* A unit of the byte codes given (built already), its attributes and anchor. */
static void unit_codes(uint8_t *dst, size_t *n, uint8_t attributes, const char *anchor, const uint8_t *mods, size_t mods_len,
                       const uint8_t *codes, size_t codes_len)
{
    uint8_t v[400];
    size_t k = 0u;

    v[k++] = attributes;
    if (anchor != NULL) {
        tlv(v, &k, URDOS_UI_TAG_ANCHOR, (const uint8_t *)anchor, strlen(anchor));
    }
    if (mods_len > 0u) {
        memcpy(&v[k], mods, mods_len);
        k += mods_len;
    }
    if (codes_len > 0u) {
        memcpy(&v[k], codes, codes_len);
        k += codes_len;
    }
    tlv(dst, n, URDOS_UI_TAG_NAVIGATION_UNIT | URDOS_UI_ATTRIBUTES, v, k);
}

/* Display Text of one Length - Value pair (with attributes: b1 "clear message after delay"). */
static void bc_display(uint8_t *dst, size_t *n, uint8_t attributes, const char *text)
{
    uint8_t v[80];
    size_t k = 0u;

    v[k++] = attributes;
    inline_text(v, &k, text);
    tlv(dst, n, URDOS_UI_TAG_DISPLAY_TEXT | URDOS_UI_ATTRIBUTES, v, k);
}

/* Exit with TerminateSession. */
static void bc_exit(uint8_t *dst, size_t *n)
{
    uint8_t a = 0x01u;

    tlv(dst, n, URDOS_UI_TAG_EXIT | URDOS_UI_ATTRIBUTES, &a, 1u);
}

/* A STATUS, so that the card has a command after which the applications take their turn. */
static unsigned kick(void)
{
    return run_hex("80 F2 00 0C 00");
}

/* The command '91 xx' announces fetched: its type, qualifier, number; its objects after the Device identities in `obj`. */
static uint8_t f_type;
static uint8_t f_qualifier;
static uint8_t f_number;
static uint8_t f_obj[256];
static size_t f_obj_len;

static bool fetch_cmd(unsigned sw)
{
    char text[24];
    size_t at;
    size_t end;

    if ((sw & 0xFF00u) != 0x9100u) {
        printf("machine: no command, sw %04X\n", sw);
        return false;
    }
    snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
    if (run_hex(text) != 0x9000u || out_len < 11u || out[0] != 0xD0u) {
        return false;
    }
    at = (out[1] == 0x81u) ? 3u : 2u;
    end = at + ((out[1] == 0x81u) ? out[2] : out[1]);
    /* Command details '81 03 nn tt qq', Device identities '82 02 81 dd'. */
    f_number = out[at + 2u];
    f_type = out[at + 3u];
    f_qualifier = out[at + 4u];
    at += 9u;
    f_obj_len = end - at;
    memcpy(f_obj, &out[at], f_obj_len);
    return true;
}

/* The fetched command's object `tag` (b8 ignored) is `hex`. */
static bool obj_is(uint8_t tag, const char *hex)
{
    uint8_t want[200];
    size_t n = hex_bytes(hex, want, sizeof(want));
    const uint8_t *v;
    uint16_t len;

    return urdos_cat_object(f_obj, (uint16_t)f_obj_len, tag, &v, &len) && len == n && memcmp(v, want, n) == 0;
}

/* A TERMINAL RESPONSE to the fetched command: general result `gr`, then objects `extra` (hex, may be ""). */
static unsigned respond(uint8_t gr, const char *extra)
{
    uint8_t apdu[260];
    uint8_t more[200];
    size_t m = hex_bytes(extra, more, sizeof(more));
    size_t n = 0u;

    memcpy(apdu, "\x80\x14\x00\x00", 4u);
    n = 5u;
    apdu[n++] = 0x81u;
    apdu[n++] = 0x03u;
    apdu[n++] = f_number;
    apdu[n++] = f_type;
    apdu[n++] = f_qualifier;
    memcpy(&apdu[n], "\x82\x02\x82\x81\x83\x01", 6u);
    n += 6u;
    apdu[n++] = gr;
    memcpy(&apdu[n], more, m);
    n += m;
    apdu[4] = (uint8_t)(n - 5u);
    return run(apdu, n);
}

static bool idle_now(void)
{
    return card.ota.ui.state == URDOS_UI_STATE_IDLE && card.ota.ui.page_len == 0u;
}

/* A page of one unit of the given byte codes, stored as "P" linked to M_PULL and run from the menu: the first command fetched. */
static bool run_codes(const uint8_t *codes, size_t codes_len)
{
    uint8_t page[URDOS_UI_PAGE_MAX];
    uint8_t units[400];
    size_t u = 0u;
    size_t len;

    unit_codes(units, &u, 0x00u, "A", NULL, 0u, codes, codes_len);
    len = page_of(page, 0u, "P", NULL, 0u, units, u);
    store_page(page, len, 1u, true, M_PULL);
    CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"P", 1u));
    return fetch_cmd(kick());
}

/* Clauses 8.11, 8.6: Display Text, its TERMINAL RESPONSE through the handler ('00 0F': next byte code), Exit. */
static void test_m_display_and_exit(void)
{
    uint8_t codes[100];
    size_t c = 0u;

    m_ready();
    bc_display(codes, &c, 0x00u, "Hi");
    bc_display(codes, &c, 0x01u, "Yo");
    bc_exit(codes, &c);
    CHECK(run_codes(codes, c));
    /* '81': high priority, wait for user to clear; the text unpacked ('04'). */
    CHECK(f_type == 0x21u && f_qualifier == 0x81u && obj_is(0x0Du, "04 4869"));
    CHECK_EQ_U(card.ota.ui.state, URDOS_UI_STATE_RESIDENT_PAGES);
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK(f_type == 0x21u && f_qualifier == 0x01u && obj_is(0x0Du, "04 596F"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    CHECK_EQ_U(card.ota.ui.error, 0u);
    /* "backward move" ('11'): Table 4.1 goes back; the history is empty: 'FF 03', whose default action quits. */
    c = 0u;
    bc_display(codes, &c, 0x00u, "Hi");
    bc_display(codes, &c, 0x00u, "never");
    CHECK(run_codes(codes, c));
    CHECK_EQ_U(respond(0x11u, ""), 0x9000u);
    CHECK(idle_now());
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_JUMP_TO_UNDEFINED);
    /* "Proactive SIM session terminated by the user" ('10'): quit. Exit without TerminateSession: the same. */
    CHECK(run_codes(codes, c));
    CHECK_EQ_U(respond(0x10u, ""), 0x9000u);
    CHECK(idle_now());
    c = 0u;
    tlv(codes, &c, URDOS_UI_TAG_EXIT | URDOS_UI_ATTRIBUTES, (const uint8_t *)"\x00", 1u);
    bc_display(codes, &c, 0x00u, "never");
    CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"Q", 1u));
    /* A page the pool lacks: "Jump to undefined", its error message, then quit (clauses 4.4, 12.2). */
    CHECK(fetch_cmd(kick()));
    CHECK(f_type == 0x21u && f_qualifier == 0x80u && obj_is(0x0Du, "04 4572726F722036463032"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    {
        uint8_t page[URDOS_UI_PAGE_MAX];
        uint8_t units[100];
        size_t u = 0u;
        size_t len;

        unit_codes(units, &u, 0x00u, NULL, NULL, 0u, codes, c);
        len = page_of(page, 0u, "X", NULL, 0u, units, u);
        store_page(page, len, 1u, false, 0u);
        CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"X", 1u));
        CHECK_EQ_U(kick(), 0x9000u);
        CHECK(idle_now());
    }
}

/* Clauses 8.1, 6.3, 8.12: Set Variable, a substitution in Display Text, Get Input into a variable; an error message. */
static void test_m_variables_and_input(void)
{
    uint8_t codes[200];
    size_t c = 0u;
    uint8_t v[40];
    size_t k = 0u;
    uint8_t scratch[40];
    urdos_ui_value val;

    m_ready();
    /* Set Variable '81' := "Bob". */
    v[k++] = 0x81u;
    inline_text(v, &k, "Bob");
    tlv(codes, &c, URDOS_UI_TAG_SET_VARIABLE, v, k);
    /* Display Text "Hi " C1 81. */
    {
        uint8_t d[20] = { 0x00u, URDOS_UI_TAG_INLINE_VALUE, 0x06u, 0x03u, 'H', 'i', ' ', 0xC1u, 0x81u };

        d[2] = 0x06u;
        tlv(codes, &c, URDOS_UI_TAG_DISPLAY_TEXT | URDOS_UI_ATTRIBUTES, d, 9u);
    }
    /* Get Input into '82': alphabet (b2), minimum 2 (b3-b6), the prompt, a default text. */
    k = 0u;
    v[k++] = (uint8_t)(0x02u | (2u << 2));
    v[k++] = 0x82u;
    inline_text(v, &k, "Name?");
    {
        uint8_t d[8] = { 0x02u, 'J', 'o' };

        tlv(v, &k, URDOS_UI_TAG_INLINE_VALUE_2, d, 3u);
    }
    tlv(codes, &c, URDOS_UI_TAG_GET_INPUT | URDOS_UI_ATTRIBUTES, v, k);
    /* Set Variable '05' (the system partition): "Security problem", stop. */
    k = 0u;
    v[k++] = 0x05u;
    inline_text(v, &k, "x");
    tlv(codes, &c, URDOS_UI_TAG_SET_VARIABLE, v, k);
    CHECK(run_codes(codes, c));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 486920426F62"));
    CHECK(fetch_cmd(respond(0x00u, "")));
    /* GET INPUT: qualifier '01' (alphabet, SMS default, echo, unpacked); the response length '02 FF'; the default text. */
    CHECK(f_type == 0x23u && f_qualifier == 0x01u && obj_is(0x0Du, "04 4E616D653F") && obj_is(0x11u, "02 FF") && obj_is(0x17u, "04 4A6F"));
    CHECK(fetch_cmd(respond(0x00u, "8D 05 08 0041 0042")));
    CHECK(urdos_ui_var_get(&card, 0x82u, scratch, sizeof(scratch), &val) == URDOS_UI_ERR_NO_ERROR && val.type == URDOS_UI_TYPE_UCS2
          && val.len == 4u && memcmp(val.value, "\x00\x41\x00\x42", 4u) == 0);
    /* The error message of '6F04', "wait for user to clear message" ('80'), then quit whatever comes. */
    CHECK(f_type == 0x21u && f_qualifier == 0x80u && obj_is(0x0Du, "04 4572726F722036463034"));
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_SECURITY_PROBLEM);
    CHECK_EQ_U(respond(0x32u, ""), 0x9000u);
    CHECK(idle_now());
    /* A personalised error message (clause 12.2) is shown instead. */
    {
        static const uint8_t text[] = { 0x0Eu, 0x04u, 0x03u, 'N', 'o', '!' };
        static const uint8_t key[2] = { 0x6Fu, 0x04u };

        test_work_begins();
        CHECK_EQ_U(urdos_ui_data_put(&card, URDOS_UI_REC_ERROR_TEXT, key, 2u, text, sizeof(text)), URDOS_UI_STORE_OK);
        test_work_ends();
    }
    c = 0u;
    tlv(codes, &c, URDOS_UI_TAG_SET_VARIABLE, v, k);
    CHECK(run_codes(codes, c));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 4E6F21"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
}

/* Clauses 8.2, 8.5, 8.3, 8.9, 8.10, 8.4, 4.6: Assign and Branch, Branch on Variable Value, Extract, Get Length, Get TLV Value, Go Back. */
static void test_m_branches(void)
{
    uint8_t codes[300];
    uint8_t page[URDOS_UI_PAGE_MAX];
    uint8_t units[400];
    size_t c = 0u;
    size_t u = 0u;
    size_t len;
    uint8_t list[80];
    size_t l;
    uint8_t ref[20];
    size_t r;
    uint8_t v[100];
    size_t k;
    uint8_t scratch[40];
    urdos_ui_value val;

    m_ready();
    /* Unit A: Assign and Branch into '81' with a title and two items: "one" (value "1", to "#B"), "two" (value "2", to "#B"). */
    k = 0u;
    v[k++] = 0x81u;
    inline_text(v, &k, "Pick");
    l = 0u;
    {
        uint8_t iv2[8] = { 0x03u, 'o', 'n', 'e' };

        tlv(list, &l, URDOS_UI_TAG_INLINE_VALUE_2, iv2, 4u);
    }
    inline_text(list, &l, "1");
    r = 0u;
    tlv(ref, &r, URDOS_UI_TAG_ANCHOR_REFERENCE, (const uint8_t *)"#B", 2u);
    tlv(list, &l, URDOS_UI_TAG_PAGE_REFERENCE, ref, r);
    tlv(v, &k, URDOS_UI_TAG_ORDERED_TLV_LIST, list, l);
    l = 0u;
    {
        uint8_t iv2[8] = { 0x03u, 't', 'w', 'o' };

        tlv(list, &l, URDOS_UI_TAG_INLINE_VALUE_2, iv2, 4u);
    }
    inline_text(list, &l, "2");
    tlv(list, &l, URDOS_UI_TAG_PAGE_REFERENCE, ref, r);
    tlv(v, &k, URDOS_UI_TAG_ORDERED_TLV_LIST, list, l);
    /* A list without an Inline Value 2 beside them is ignored (clause 8.2.3). */
    l = 0u;
    inline_text(list, &l, "9");
    tlv(v, &k, URDOS_UI_TAG_ORDERED_TLV_LIST, list, l);
    tlv(codes, &c, URDOS_UI_TAG_ASSIGN_AND_BRANCH, v, k);
    unit_codes(units, &u, 0x00u, "A", NULL, 0u, codes, c);
    /* Unit B: Branch on Variable Value of '81': "1" to "#C", else to "#D". */
    c = 0u;
    k = 0u;
    v[k++] = 0x81u;
    l = 0u;
    inline_text(list, &l, "1");
    r = 0u;
    tlv(ref, &r, URDOS_UI_TAG_ANCHOR_REFERENCE, (const uint8_t *)"#C", 2u);
    tlv(list, &l, URDOS_UI_TAG_PAGE_REFERENCE, ref, r);
    tlv(v, &k, URDOS_UI_TAG_ORDERED_TLV_LIST, list, l);
    r = 0u;
    tlv(ref, &r, URDOS_UI_TAG_ANCHOR_REFERENCE, (const uint8_t *)"#D", 2u);
    tlv(v, &k, URDOS_UI_TAG_PAGE_REFERENCE, ref, r);
    tlv(codes, &c, URDOS_UI_TAG_BRANCH_ON_VARIABLE_VALUE, v, k);
    unit_codes(units, &u, 0x00u, "B", NULL, 0u, codes, c);
    /* Unit C: Display "C" then Go Back. Unit D: Extract, Get Length, Get TLV Value, Display "D", Exit. */
    c = 0u;
    bc_display(codes, &c, 0x00u, "C");
    tlv(codes, &c, URDOS_UI_TAG_GO_BACK, NULL, 0u);
    unit_codes(units, &u, 0x00u, "C", NULL, 0u, codes, c);
    c = 0u;
    k = 0u;
    v[k++] = 0x83u;
    inline_text(v, &k, "Hello");
    v[k++] = 0x84u;
    {
        uint8_t t[16] = { 0x00u, 0x09u, 0x81u, 0x03u, 0x01u, 0x21u, 0x81u, 0x8Du, 0x02u, 0x04u, 0x41u };

        tlv(v, &k, URDOS_UI_TAG_INLINE_VALUE | URDOS_UI_ATTRIBUTES, t, 11u);
        v[k - 11u] = URDOS_UI_TYPE_BINARY;
    }
    tlv(codes, &c, URDOS_UI_TAG_SET_VARIABLE, v, k);
    tlv(codes, &c, URDOS_UI_TAG_EXTRACT, (const uint8_t *)"\x85\x83\x01\x03", 4u);
    {
        uint8_t g[8] = { 0x86u, URDOS_UI_TAG_VARIABLE_IDENTIFIER_LIST, 0x02u, 0x83u, 0x85u };

        tlv(codes, &c, URDOS_UI_TAG_GET_LENGTH, g, 5u);
    }
    {
        uint8_t g[8] = { 0x87u, 0x8Du, URDOS_UI_TAG_VARIABLE_IDENTIFIER_LIST, 0x01u, 0x84u };

        tlv(codes, &c, URDOS_UI_TAG_GET_TLV_VALUE, g, 5u);
    }
    bc_display(codes, &c, 0x00u, "D");
    bc_exit(codes, &c);
    unit_codes(units, &u, 0x00u, "D", NULL, 0u, codes, c);
    len = page_of(page, 0u, "P", NULL, 0u, units, u);
    store_page(page, len, 1u, true, M_PULL);
    CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"P", 1u));
    CHECK(fetch_cmd(kick()));
    /* SELECT ITEM '03', the title, two items: the third list is not one. */
    CHECK(f_type == 0x24u && f_qualifier == 0x03u && obj_is(0x05u, "5069636B") && obj_is(0x0Fu, "01 6F6E65"));
    /* Two items, the second "two"; the list without an Inline Value 2 makes none. */
    CHECK(f_obj_len == 6u + 6u + 6u && memcmp(&f_obj[12], "\x8F\x04\x02two", 6u) == 0);
    CHECK(fetch_cmd(respond(0x00u, "90 01 02")));
    CHECK(urdos_ui_var_get(&card, 0x81u, scratch, sizeof(scratch), &val) == 0u && val.len == 1u && val.value[0] == '2');
    /* "2" is no match: unit D. */
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 44"));
    CHECK(urdos_ui_var_get(&card, 0x85u, scratch, sizeof(scratch), &val) == 0u && val.len == 3u && memcmp(val.value, "ell", 3u) == 0);
    CHECK(urdos_ui_var_get(&card, 0x86u, scratch, sizeof(scratch), &val) == 0u && val.len == 1u && val.value[0] == 8u);
    CHECK(urdos_ui_var_get(&card, 0x87u, scratch, sizeof(scratch), &val) == 0u && val.len == 2u && memcmp(val.value, "\x04\x41", 2u) == 0);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* Item 1: "1" matches: unit C, then Go Back renders the unit before it in the history, B (clause 4.6). */
    CHECK_EQ_U(card.ota.ui.history.count, 2u);
    CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"P", 1u));
    CHECK(fetch_cmd(kick()));
    CHECK(fetch_cmd(respond(0x00u, "90 01 01")));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 43"));
    /* The history list lives as long as the interpreter (clause 4.6: emptied when it is initialised): A, B, A, B. */
    CHECK_EQ_U(card.ota.ui.history.count, 4u);
    /* Go Back: B again ("1" still matches): C; history pointer below B now. */
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 43"));
    CHECK_EQ_U(respond(0x10u, ""), 0x9000u);
    CHECK(idle_now());
    /* Index out of range in Extract: '6F06', stop. */
    c = 0u;
    k = 0u;
    v[k++] = 0x83u;
    inline_text(v, &k, "ab");
    tlv(codes, &c, URDOS_UI_TAG_SET_VARIABLE, v, k);
    tlv(codes, &c, URDOS_UI_TAG_EXTRACT, (const uint8_t *)"\x85\x83\x02\x00", 4u);
    CHECK(run_codes(codes, c));
    CHECK(obj_is(0x0Du, "04 4572726F722036463036"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
}

/* Clause 8.7: Execute USAT Command, the filter of the configuration, the Behaviour, the output variable. */
static void test_m_execute_usat(void)
{
    uint8_t codes[200];
    size_t c = 0u;
    uint8_t scratch[60];
    urdos_ui_value val;
    /* Behaviour 01 (b3 b2 = '01': GR variable), output variable (b4), optimisation not required (b1): PLAY TONE '20' to the
     * earpiece '03', a Tone object '0E 01 01' as it is and an Alpha identifier made from the indicator ('05', "C1 81"). */
    static const uint8_t usat[] = { 0x88u, 0x89u, 0x20u, 0x00u, 0x03u, 0x0Eu, 0x01u, 0x01u, 0x00u, 0x03u, 0x05u, 0xC1u, 0x81u };
    uint8_t v[20];
    size_t k = 0u;

    m_ready();
    v[k++] = 0x81u;
    inline_text(v, &k, "OK");
    tlv(codes, &c, URDOS_UI_TAG_SET_VARIABLE, v, k);
    {
        uint8_t a[20];

        a[0] = (uint8_t)(0x01u | 0x02u | 0x08u);
        memcpy(&a[1], usat, sizeof(usat));
        tlv(codes, &c, URDOS_UI_TAG_EXECUTE_USAT_COMMAND | URDOS_UI_ATTRIBUTES, a, sizeof(usat) + 1u);
    }
    bc_display(codes, &c, 0x00u, "x");
    CHECK(run_codes(codes, c));
    CHECK(f_type == 0x20u && f_qualifier == 0x00u && obj_is(0x0Eu, "01") && obj_is(0x05u, "4F4B"));
    /* A temporary problem with behaviour 01: the next byte code regardless, the GR and the whole response kept (8.7.5.1). */
    CHECK(fetch_cmd(respond(0x20u, "8D 02 04 41")));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 78"));
    CHECK(urdos_ui_var_get(&card, 0x88u, scratch, sizeof(scratch), &val) == 0u && val.len == 1u && val.value[0] == 0x20u);
    CHECK(urdos_ui_var_get(&card, 0x89u, scratch, sizeof(scratch), &val) == 0u && val.len == 16u && val.value[0] == 0x81u
          && val.value[3] == 0x20u && val.value[11] == 0x20u && val.value[12] == 0x8Du && val.type == URDOS_UI_TYPE_UNKNOWN);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* Behaviour 00 (stop on a temporary or fatal result: "USAT command failed"), no variables. */
    c = 0u;
    {
        static const uint8_t plain[] = { 0x00u, 0x20u, 0x00u, 0x03u, 0x0Eu, 0x01u, 0x01u };

        tlv(codes, &c, URDOS_UI_TAG_EXECUTE_USAT_COMMAND | URDOS_UI_ATTRIBUTES, plain, sizeof(plain));
    }
    CHECK(run_codes(codes, c));
    CHECK(fetch_cmd(respond(0x30u, "")));
    CHECK(obj_is(0x0Du, "04 4572726F722036463039"));
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_USAT_COMMAND_FAILED);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    /* SET UP MENU is the runtime's: "USAT command not allowed" ('6F0A'). */
    c = 0u;
    {
        static const uint8_t menu[] = { 0x00u, 0x25u, 0x00u, 0x82u };

        tlv(codes, &c, URDOS_UI_TAG_EXECUTE_USAT_COMMAND | URDOS_UI_ATTRIBUTES, menu, sizeof(menu));
    }
    CHECK(run_codes(codes, c));
    CHECK(obj_is(0x0Du, "04 4572726F722036463041"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
}

/* The handler: a user notification text, several actions as SELECT ITEM, a single byte code action (clause 7.1.8). */
static void test_m_handler(void)
{
    uint8_t codes[200];
    uint8_t mods[200];
    uint8_t acts[120];
    uint8_t page[URDOS_UI_PAGE_MAX];
    uint8_t units[300];
    size_t c = 0u;
    size_t m = 0u;
    size_t a = 0u;
    size_t u = 0u;
    size_t len;

    m_ready();
    /* Page level: '13 13' (help) replaced by a Display Text action "Help", attribute 0 (next byte code), text "?". */
    {
        uint8_t v[40];
        size_t k = 0u;
        uint8_t perform[20];
        size_t p = 0u;

        bc_display(perform, &p, 0x00u, "Help");
        v[k++] = 0x21u;
        memcpy(&v[k], perform, p);
        k += p;
        inline_text(v, &k, "help");
        tlv(acts, &a, URDOS_UI_TAG_ACTION, v, k);
    }
    modifier(mods, &m, URDOS_UI_MODIFY_REPLACE, 0x13u, 0x13u, "?", acts, a);
    bc_display(codes, &c, 0x00u, "Q");
    bc_display(codes, &c, 0x00u, "Next");
    unit_codes(units, &u, 0x00u, "A", NULL, 0u, codes, c);
    len = page_of(page, 0u, "H", mods, m, units, u);
    store_page(page, len, 1u, true, M_PULL);
    CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"H", 1u));
    CHECK(fetch_cmd(kick()));
    CHECK(obj_is(0x0Du, "04 51"));
    /* "help request": the text first ('81'), then the action (Display "Help"), then the next byte code ("Next"). */
    CHECK(fetch_cmd(respond(0x13u, "")));
    CHECK(f_type == 0x21u && f_qualifier == 0x81u && obj_is(0x0Du, "04 3F"));
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK(obj_is(0x0Du, "04 48656C70"));
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK(obj_is(0x0Du, "04 4E657874"));
    /* "worth to re-try" ('21'): quit and retry (Table 4.1) as SELECT ITEM '03' of their texts; personalised ones. */
    {
        static const uint8_t quit_text[] = { 0x0Eu, 0x05u, 0x04u, 'Q', 'u', 'i', 't' };
        static const uint8_t retry_text[] = { 0x0Eu, 0x06u, 0x05u, 'A', 'g', 'a', 'i', 'n' };
        uint8_t id = 0x01u;

        test_work_begins();
        CHECK_EQ_U(urdos_ui_data_put(&card, URDOS_UI_REC_ACTION_TEXT, &id, 1u, quit_text, sizeof(quit_text)), URDOS_UI_STORE_OK);
        id = 0x03u;
        CHECK_EQ_U(urdos_ui_data_put(&card, URDOS_UI_REC_ACTION_TEXT, &id, 1u, retry_text, sizeof(retry_text)), URDOS_UI_STORE_OK);
        test_work_ends();
    }
    CHECK(fetch_cmd(respond(0x21u, "")));
    CHECK(f_type == 0x24u && f_qualifier == 0x03u && obj_is(0x0Fu, "01 51756974"));
    /* The second item: "retry last proactive command": "Next" again. */
    CHECK(fetch_cmd(respond(0x00u, "90 01 02")));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 4E657874"));
    /* After the last byte code: "No more byte code" ('FF 01'), quit. */
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
}

/* Clause 4.4: events (queued while busy, '93 00' past four), and the byte code bound. */
static void test_m_events_and_bound(void)
{
    uint8_t codes[100];
    size_t c = 0u;
    uint8_t page[URDOS_UI_PAGE_MAX];
    uint8_t units[200];
    size_t u = 0u;
    size_t len;
    unsigned i;
    uint8_t event = 0x05u;

    m_ready();
    bc_display(codes, &c, 0x00u, "E");
    unit_codes(units, &u, 0x00u, NULL, NULL, 0u, codes, c);
    len = page_of(page, 0u, "E", NULL, 0u, units, u);
    store_page(page, len, 0u, true, M_PULL);
    test_work_begins();
    {
        uint8_t *item;
        uint16_t n;

        CHECK(urdos_ui_item_load(&card, URDOS_UI_ITEM_DATA, &item, &n));
        CHECK(urdos_ui_record_put(item, &n, URDOS_UI_DATA_MOST, URDOS_UI_REC_EVENT, &event, 1u, (const uint8_t *)"E", 1u));
        CHECK_EQ_U(urdos_ui_item_save(&card, URDOS_UI_ITEM_DATA, item, n), URDOS_UI_STORE_OK);
    }
    test_work_ends();
    /* An event no page is linked to: ignored. */
    CHECK_EQ_U(urdos_ui_activate_event(&card, 0x06u), 0x9000u);
    CHECK(idle_now());
    CHECK_EQ_U(urdos_ui_activate_event(&card, event), 0x9000u);
    CHECK(fetch_cmd(kick()));
    CHECK(obj_is(0x0Du, "04 45"));
    /* Busy: four queued, the fifth '93 00'. */
    for (i = 0u; i < URDOS_UI_EVENTS_MAX; i++) {
        CHECK_EQ_U(urdos_ui_activate_event(&card, event), 0x9000u);
    }
    CHECK_EQ_U(urdos_ui_activate_event(&card, event), 0x9300u);
    for (i = 0u; i < URDOS_UI_EVENTS_MAX; i++) {
        CHECK(fetch_cmd(respond(0x00u, "")));
        CHECK(obj_is(0x0Du, "04 45"));
    }
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    CHECK_EQ_U(card.ota.ui.event_count, 0u);
    /* A unit that restarts itself issues nothing: stopped after URDOS_UI_STEPS_MAX byte codes with '6FFF'. */
    c = 0u;
    tlv(codes, &c, URDOS_UI_TAG_GO_BACK | URDOS_UI_ATTRIBUTES, (const uint8_t *)"\x01", 1u);
    CHECK(run_codes(codes, c));
    CHECK(obj_is(0x0Du, "04 4572726F722036464646"));
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_GENERAL_UNSPECIFIC);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* A byte code the configuration does not allow: '6F0A' (TS 31.114 v8.0.0 clause 5.3.1.1.9). */
    c = 0u;
    {
        uint8_t v[20];
        size_t k = 0u;

        v[k++] = 0x00u;
        v[k++] = 0x82u;
        inline_text(v, &k, "?");
        tlv(codes, &c, URDOS_UI_TAG_GET_INPUT | URDOS_UI_ATTRIBUTES, v, k);
    }
    u = 0u;
    unit_codes(units, &u, 0x00u, NULL, NULL, 0u, codes, c);
    len = page_of(page, 0u, "N", NULL, 0u, units, u);
    store_page(page, len, 1u, true, M_PULL_NARROW);
    CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"N", 1u));
    CHECK(fetch_cmd(kick()));
    CHECK(obj_is(0x0Du, "04 4572726F722036463041"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    urdos_toolkit_applications = m_apps;
}

/* ---- the transport: Submit, the wait state, GO messages, the reverse Proof of Receipt ----------------- */

/* An ENVELOPE (SMS-PP DOWNLOAD) of one SMS-DELIVER (TP-PID '7F', TP-DCS 'F6', TP-UDHI) whose user data is `ud`. */
static unsigned sms_pp(const uint8_t *ud, size_t n)
{
    uint8_t tpdu[200];
    uint8_t objects[220];
    uint8_t apdu[260];
    size_t t = 0u;
    size_t o = 0u;
    size_t i;

    memcpy(&tpdu[t], "\x40\x05\x81\x12\x50\xF3\x7F\xF6", 8u);
    t += 8u;
    memset(&tpdu[t], 0x22, 7u);
    t += 7u;
    tpdu[t++] = (uint8_t)n;
    memcpy(&tpdu[t], ud, n);
    t += n;
    memcpy(&objects[o], "\x02\x02\x83\x81\x8B", 5u);
    o += 5u;
    if (t >= 0x80u) {
        objects[o++] = 0x81u;
    }
    objects[o++] = (uint8_t)t;
    memcpy(&objects[o], tpdu, t);
    o += t;
    memcpy(apdu, "\x80\xC2\x00\x00", 4u);
    i = 5u;
    apdu[i++] = 0xD1u;
    if (o >= 0x80u) {
        apdu[i++] = 0x81u;
    }
    apdu[i++] = (uint8_t)o;
    memcpy(&apdu[i], objects, o);
    i += o;
    apdu[4] = (uint8_t)(i - 5u);
    return run(apdu, i);
}

/* A Command Packet to 'B2 00 tar' (SPI1 '12': CC, counter higher; KID '12'), the configuration's key, its UDH '02 70 00'. */
static unsigned go_message(uint8_t tar, uint8_t counter, const uint8_t *data, size_t n)
{
    uint8_t ud[180];
    uint8_t input[180];
    uint8_t key[16];
    size_t at = 0u;
    uint16_t cpl = (uint16_t)(1u + 21u + n);

    CHECK(n <= 120u);
    ud[at++] = 0x02u;
    ud[at++] = 0x70u;
    ud[at++] = 0x00u;
    ud[at++] = (uint8_t)(cpl >> 8);
    ud[at++] = (uint8_t)cpl;
    ud[at++] = 21u;
    ud[at++] = M_SPI1;
    ud[at++] = 0x00u;
    ud[at++] = 0x00u;
    ud[at++] = M_KID;
    ud[at++] = 0xB2u;
    ud[at++] = 0x00u;
    ud[at++] = tar;
    memset(&ud[at], 0, 4u);
    at += 4u;
    ud[at++] = counter;
    ud[at++] = 0x00u;
    /* TS 31.115 v19 clause 4.2: the CC over CPL, CHL, the header to PCNTR and the data. */
    memcpy(input, &ud[3], 16u);
    memcpy(&input[16], data, n);
    m_key(tar, key);
    CHECK(urdos_aes_cmac(key, 16u, input, 16u + n, &ud[at], 8u));
    at += 8u;
    memcpy(&ud[at], data, n);
    at += n;
    return sms_pp(ud, at);
}

/* The fetched SEND SHORT MESSAGE's Command Packet (after the UDH of its SMS-SUBMIT): its counter's last octet and data. */
static bool sent_packet(uint8_t *last, uint8_t *data, size_t *data_len)
{
    const uint8_t *tpdu;
    uint16_t n;
    size_t at;

    if (f_type != 0x13u || !urdos_cat_object(f_obj, (uint16_t)f_obj_len, 0x0Bu, &tpdu, &n) || n < 14u) {
        return false;
    }
    /* SMS-SUBMIT: first octet, TP-MR, TP-DA (its length in semi-octets), PID, DCS, [VP], UDL, UDH '02 70 00'. */
    at = 2u + 2u + (tpdu[2] + 1u) / 2u + 2u + (((tpdu[0] & 0x18u) == 0x10u) ? 1u : 0u) + 1u;
    if (at + 3u > n || tpdu[at] != 0x02u || tpdu[at + 1u] != 0x70u) {
        return false;
    }
    at += 3u;
    /* CPL CHL SPI1 SPI2 KIc KID TAR(3) CNTR(5) PCNTR, then the CC of 8, then the data (not ciphered here). */
    *last = tpdu[at + 14u];
    *data_len = n - (at + 24u);
    memcpy(data, &tpdu[at + 24u], *data_len);
    return true;
}

/* A page of one unit: a Page Reference whose Submit Configuration has `attributes` and Submit Data "HI", then Display "after". */
static size_t submit_page(uint8_t *page, uint8_t attributes, bool wait_text)
{
    uint8_t conf[40];
    uint8_t ref[60];
    uint8_t codes[120];
    uint8_t units[160];
    size_t k = 0u;
    size_t r = 0u;
    size_t c = 0u;
    size_t u = 0u;
    static const uint8_t data[] = { 0x02u, 'H', 'I' };

    conf[k++] = attributes;
    tlv(conf, &k, URDOS_UI_TAG_SUBMIT_DATA, data, sizeof(data));
    if (wait_text) {
        inline_text(conf, &k, "Wait");
    }
    tlv(ref, &r, URDOS_UI_TAG_SUBMIT_CONFIGURATION | URDOS_UI_ATTRIBUTES, conf, k);
    /* Assign and Branch's "Direct Go" (clause 8.2.3): one Ordered TLV List of the Page Reference alone. */
    {
        uint8_t list[80];
        uint8_t ab[90];
        size_t l = 0u;
        size_t a = 0u;

        tlv(list, &l, URDOS_UI_TAG_PAGE_REFERENCE, ref, r);
        ab[a++] = 0x81u;
        tlv(ab, &a, URDOS_UI_TAG_ORDERED_TLV_LIST, list, l);
        tlv(codes, &c, URDOS_UI_TAG_ASSIGN_AND_BRANCH, ab, a);
    }
    bc_display(codes, &c, 0x00u, "after");
    unit_codes(units, &u, 0x00u, "A", NULL, 0u, codes, c);
    return page_of(page, 0u, "S", NULL, 0u, units, u);
}

static void test_m_submit_and_wait(void)
{
    uint8_t page[URDOS_UI_PAGE_MAX];
    uint8_t data[200];
    size_t data_len = 0u;
    uint8_t last = 0u;
    size_t len;
    uint8_t status = 0xFFu;
    /* The UIO Pull Request of a post (clause 4.2.3, TS 31.114 v8.0.0 clause 5.4.1): the Submit TLV alone, no RequestID. */
    static const uint8_t c0_post[] = { 0xC0u, 0x07u, 0x16u, 0x05u, 0x14u, 0x03u, 0x02u, 'H', 'I' };

    m_ready();
    len = submit_page(page, 0x02u, false);
    store_page(page, len, 1u, true, M_PULL);
    CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"S", 1u));
    /* The Submit waits for the bearer: nothing in this turn, the SEND SHORT MESSAGE at the next. */
    CHECK_EQ_U(kick(), 0x9000u);
    CHECK(fetch_cmd(kick()));
    CHECK(sent_packet(&last, data, &data_len) && last == 0x32u && data_len == sizeof(c0_post) && memcmp(data, c0_post, sizeof(c0_post)) == 0);
    /* Sent: the next byte code (post mode). */
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 6166746572"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* Wait state: the RequestID '01', the SMS, then DISPLAY TEXT "clear message after delay" of the page's text. */
    len = submit_page(page, 0x00u, true);
    store_page(page, len, 1u, true, M_PULL);
    CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"S", 1u));
    CHECK_EQ_U(kick(), 0x9000u);
    CHECK(fetch_cmd(kick()));
    CHECK(sent_packet(&last, data, &data_len) && last == 0x33u && data_len == 12u && data[0] == 0xC0u && data[9] == 0x40u
          && data[10] == 0x01u && data[11] == 0x01u);
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK(f_type == 0x21u && f_qualifier == 0x00u && obj_is(0x0Du, "04 57616974"));
    CHECK_EQ_U(card.ota.ui.state, URDOS_UI_STATE_WAIT_STATE);
    /* "ok": still waiting; the text again at the next turn (Figure 4.1). */
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 57616974"));
    /* The GO Pull Response of another RequestID is discarded; of '01', its page is rendered once the slot is free. */
    {
        uint8_t go[160];
        uint8_t pg[120];
        uint8_t units[80];
        uint8_t codes[40];
        size_t c = 0u;
        size_t u = 0u;
        size_t g = 0u;
        size_t pl;
        uint8_t v[140];
        size_t k = 0u;
        static const uint8_t id1[] = { 0x01u };
        static const uint8_t id2[] = { 0x02u };

        bc_display(codes, &c, 0x00u, "new");
        unit_codes(units, &u, 0x00u, NULL, NULL, 0u, codes, c);
        pl = page_of(pg, 0u, "R", NULL, 0u, units, u);
        memcpy(v, pg, pl);
        k = pl;
        tlv(v, &k, URDOS_UI_TLV_REQUEST_ID, id2, 1u);
        tlv(go, &g, URDOS_UI_MSG_GO_PULL_RESPONSE, v, k);
        CHECK_EQ_U(go_message(M_PULL, 0x32u, go, g), 0x9000u);
        CHECK_EQ_U(card.ota.ui.last_outcome, URDOS_UI_GO_NOT_WAITING);
        k = pl;
        tlv(v, &k, URDOS_UI_TLV_REQUEST_ID, id1, 1u);
        g = 0u;
        tlv(go, &g, URDOS_UI_MSG_GO_PULL_RESPONSE, v, k);
        CHECK_EQ_U(go_message(M_PULL, 0x33u, go, g), 0x9000u);
        CHECK_EQ_U(card.ota.ui.last_outcome, URDOS_UI_GO_PULL_RESPONSE);
    }
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 6E6577"));
    CHECK(!card.ota.ui.waiting);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* A GO Push while idle (TS 31.114 v8.0.0 Table 5.5): rendered at once, the push configuration's linked Pull TAR current. */
    {
        uint8_t go[160];
        uint8_t pg[120];
        uint8_t units[80];
        uint8_t codes[40];
        size_t c = 0u;
        size_t u = 0u;
        size_t g = 0u;
        size_t pl;
        uint8_t v[140];
        size_t k;

        bc_display(codes, &c, 0x00u, "push");
        unit_codes(units, &u, 0x00u, NULL, NULL, 0u, codes, c);
        pl = page_of(pg, 0u, "U", NULL, 0u, units, u);
        memcpy(v, pg, pl);
        k = pl;
        inline_text(v, &k, "Open?");
        tlv(go, &g, URDOS_UI_MSG_GO_PUSH, v, k);
        card.ota.ui.current = false;
        CHECK(fetch_cmd(go_message(M_PUSH, 0x32u, go, g)));
        CHECK(f_type == 0x21u && obj_is(0x0Du, "04 70757368"));
        CHECK(card.ota.ui.current && card.ota.ui.current_tar == M_PULL);
        /* Another push while this one is shown: asked about with '81' (Figure 5.4); declined, the current page goes on. */
        CHECK_EQ_U(go_message(M_PUSH, 0x33u, go, g), 0x9000u);
        CHECK(fetch_cmd(respond(0x00u, "")));
        CHECK(f_type == 0x21u && f_qualifier == 0x81u && obj_is(0x0Du, "04 4F70656E3F"));
        CHECK_EQ_U(respond(0x10u, ""), 0x9000u);
        CHECK(idle_now());
        CHECK_EQ_U(card.ota.ui.incoming_len, 0u);
        /*
         * A push under a configuration whose lists allow nothing (TS 31.114 v8.0.0 Table 5.2: the lists are the Push set's
         * too): its Display Text is "USAT command not allowed" ('6F0A'), shown, then quit.
         */
        g = 0u;
        tlv(go, &g, URDOS_UI_MSG_GO_PUSH, v, k);
        CHECK(fetch_cmd(go_message(M_PUSH_BARE, 0x32u, go, g)));
        CHECK(f_type == 0x21u && obj_is(0x0Du, "04 4572726F722036463041"));
        CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
        CHECK(idle_now());
    }
    /* A permanent variable written by Set Variable after the command's commit holds over a power cycle (clause 6.1.2). */
    {
        uint8_t mid[20];
        uint8_t codes[60];
        uint8_t units[100];
        uint8_t v[20];
        size_t m = 0u;
        size_t c = 0u;
        size_t u = 0u;
        size_t k = 0u;
        char profile[200];
        static const uint8_t service[] = { 0x11u, 0x11u };

        tlv(mid, &m, URDOS_UI_TAG_SERVICE_ID, service, sizeof(service));
        v[k++] = 0x41u;
        inline_text(v, &k, "Pm");
        tlv(codes, &c, URDOS_UI_TAG_SET_VARIABLE, v, k);
        bc_display(codes, &c, 0x00u, "x");
        unit_codes(units, &u, 0x00u, NULL, NULL, 0u, codes, c);
        len = page_of(page, 0u, "V", mid, m, units, u);
        store_page(page, len, 1u, true, M_PULL);
        CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"V", 1u));
        CHECK(fetch_cmd(kick()));
        CHECK_EQ_U(card.ota.ui.error, 0u);
        CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
        CHECK(power_cycle());
        test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x02u);
        CHECK_EQ_U(run_profile(profile), 0x9000);
        set_page(page, len);
        CHECK(value_is(0x41u, 0u, URDOS_UI_TYPE_SMS_DEFAULT, "506D"));
        card.ota.ui.page_len = 0u;
    }
    (void)status;
}

/*
 * The reverse Proof of Receipt (TS 31.114 v8.0.0 clause 5.2; TS 31.115 v19 clause 4.4; TS 102 225 v19 clause 5.2): a
 * UIO message whose SPI2 asks for a PoR with a CC ('09'), the Security Node's Response Packet in an SMS-PP with UDH '02 71 00'.
 */
static bool response_packet(uint8_t counter_last, uint8_t status, bool good_cc, uint8_t *ud, size_t *n)
{
    uint8_t key[16];

    /* UDH, RPL '00 13' (RHL to the end), RHL '12' (TAR to the CC), TAR, CNTR, PCNTR, status, the CC. */
    memcpy(ud, "\x02\x71\x00\x00\x13\x12\xB2\x00\x00\x00\x00\x00\x00", 13u);
    ud[13] = counter_last;
    ud[14] = 0x00u;
    ud[15] = status;
    m_key(M_PULL, key);
    if (!urdos_aes_cmac(key, 16u, ud, 16u, &ud[16], 8u)) {
        return false;
    }
    if (!good_cc) {
        ud[23] ^= 0x01u;
    }
    *n = 24u;
    return true;
}

static void test_m_reverse_por(void)
{
    uint8_t page[URDOS_UI_PAGE_MAX];
    uint8_t data[200];
    uint8_t ud[40];
    size_t ud_len = 0u;
    size_t data_len = 0u;
    uint8_t last = 0u;
    uint8_t status = 0xFFu;
    urdos_ui_config c;
    size_t len;

    m_ready();
    test_work_begins();
    CHECK(urdos_ui_config_get(&card, M_PULL, &c));
    /* SPI2 '09': PoR required (b2 b1 '01'), with a CC (b4 b3 '10'), not ciphered. */
    c.originated_security[1] = 0x09u;
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    test_work_ends();
    len = submit_page(page, 0x02u, false);
    store_page(page, len, 1u, true, M_PULL);
    CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"S", 1u));
    CHECK_EQ_U(kick(), 0x9000u);
    CHECK(fetch_cmd(kick()));
    CHECK(sent_packet(&last, data, &data_len) && last == 0x32u);
    CHECK(card.ota.ui.por_waiting && !urdos_ui_last_por(&card, &status));
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    /* A wrong CC, then another counter: ignored (TS 31.114 v8.0.0 clause 5.8); then the right one: its status kept. */
    CHECK(response_packet(0x32u, 0x00u, false, ud, &ud_len));
    CHECK_EQ_U(sms_pp(ud, ud_len), 0x9000u);
    CHECK(!urdos_ui_last_por(&card, &status));
    CHECK(response_packet(0x31u, 0x00u, true, ud, &ud_len));
    CHECK_EQ_U(sms_pp(ud, ud_len), 0x9000u);
    CHECK(!urdos_ui_last_por(&card, &status));
    CHECK(response_packet(0x32u, 0x0Au, true, ud, &ud_len));
    CHECK_EQ_U(sms_pp(ud, ud_len), 0x9000u);
    CHECK(urdos_ui_last_por(&card, &status) && status == 0x0Au && !card.ota.ui.por_waiting);
    /* A second one for the same message: none waits any more. */
    CHECK(response_packet(0x32u, 0x00u, true, ud, &ud_len));
    CHECK_EQ_U(sms_pp(ud, ud_len), 0x9000u);
    CHECK(urdos_ui_last_por(&card, &status) && status == 0x0Au);
    /* Cut packets: RPL that does not match, too short. */
    CHECK(response_packet(0x32u, 0x00u, true, ud, &ud_len));
    card.ota.ui.por_waiting = true;
    card.ota.ui.por_received = false;
    CHECK_EQ_U(sms_pp(ud, ud_len - 1u), 0x9000u);
    CHECK_EQ_U(sms_pp(ud, 12u), 0x9000u);
    CHECK(!urdos_ui_last_por(&card, &status));
    CHECK_EQ_U(sms_pp(ud, ud_len), 0x9000u);
    CHECK(urdos_ui_last_por(&card, &status) && status == 0x00u);
}

/* ---- the plug-ins P7, FP, AD and CP (TS 31.113 v8.0.0 clause 9.1.2, 9.1.4.1, Annexes D and E) -------- */

/*
 * A second RSA public operation that shares no code with the card's library: s^e mod n by shift and subtract on 32-bit
 * limbs (e = 65537 = 2^16 + 1: sixteen squarings and one product), for the signatures whose nonce the card draws.
 */
#define BN_LIMBS 65u
typedef struct {
    uint32_t l[BN_LIMBS];
} bn;

static void bn_from(bn *x, const uint8_t *b, size_t len)
{
    size_t i;

    memset(x, 0, sizeof(*x));
    for (i = 0u; i < len; i++) {
        size_t bit = (len - 1u - i) * 8u;

        x->l[bit / 32u] |= (uint32_t)b[i] << (bit % 32u);
    }
}

static int bn_cmp(const bn *a, const bn *b)
{
    size_t i = BN_LIMBS;

    while (i-- > 0u) {
        if (a->l[i] != b->l[i]) {
            return a->l[i] > b->l[i] ? 1 : -1;
        }
    }
    return 0;
}

static void bn_sub(bn *a, const bn *b)
{
    uint64_t borrow = 0u;
    size_t i;

    for (i = 0u; i < BN_LIMBS; i++) {
        uint64_t d = (uint64_t)a->l[i] - b->l[i] - borrow;

        a->l[i] = (uint32_t)d;
        borrow = (d >> 63) & 1u;
    }
}

static void bn_add(bn *a, const bn *b)
{
    uint64_t carry = 0u;
    size_t i;

    for (i = 0u; i < BN_LIMBS; i++) {
        uint64_t s2 = (uint64_t)a->l[i] + b->l[i] + carry;

        a->l[i] = (uint32_t)s2;
        carry = s2 >> 32;
    }
}

/* r = a b mod n (a, b < n; the spare top limb takes the carries). */
static void bn_mulmod(bn *r, const bn *a, const bn *b, const bn *n)
{
    bn acc;
    int i;

    memset(&acc, 0, sizeof(acc));
    for (i = (int)(BN_LIMBS * 32u) - 1; i >= 0; i--) {
        bn_add(&acc, &acc);
        if (bn_cmp(&acc, n) >= 0) {
            bn_sub(&acc, n);
        }
        if ((b->l[(unsigned)i / 32u] >> ((unsigned)i % 32u)) & 1u) {
            bn_add(&acc, a);
            if (bn_cmp(&acc, n) >= 0) {
                bn_sub(&acc, n);
            }
        }
    }
    *r = acc;
}

/* EM = s^65537 mod n, as `k` octets. */
static void rsa_public(const uint8_t *nb, const uint8_t *sb, size_t k, uint8_t *em)
{
    bn n;
    bn s;
    bn r;
    unsigned i;
    size_t j;

    bn_from(&n, nb, k);
    bn_from(&s, sb, k);
    r = s;
    for (i = 0u; i < 16u; i++) {
        bn_mulmod(&r, &r, &r, &n);
    }
    bn_mulmod(&r, &r, &s, &n);
    for (j = 0u; j < k; j++) {
        size_t bit = (k - 1u - j) * 8u;

        em[j] = (uint8_t)(r.l[bit / 32u] >> (bit % 32u));
    }
}

/* RFC 8017 clause 9.2: EM = 0x00 || 0x01 || PS || 0x00 || T, PS 'FF' octets; note 1's SHA-1 DigestInfo prefix for P7. */
static bool em_is(const uint8_t *em, size_t k, const uint8_t *t, size_t t_len, bool sha1_prefix)
{
    static const uint8_t prefix[15] = { 0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14 };
    size_t whole = t_len + (sha1_prefix ? sizeof(prefix) : 0u);
    size_t i;

    if (k < whole + 11u || em[0] != 0x00u || em[1] != 0x01u || em[k - whole - 1u] != 0x00u) {
        return false;
    }
    for (i = 2u; i < k - whole - 1u; i++) {
        if (em[i] != 0xFFu) {
            return false;
        }
    }
    if (sha1_prefix && memcmp(&em[k - whole], prefix, sizeof(prefix)) != 0) {
        return false;
    }
    return memcmp(&em[k - t_len], t, t_len) == 0;
}

/* The tables of the annexes transcribed: status codes, termination states, key identifier types, options, prompts. */
static void test_plugin_tables(void)
{
    static const struct {
        uint16_t nci;
        urdos_ui_plugin_end end;
        uint8_t status;
        const char *output;
    } ends[12] = {
        { 0x0001, URDOS_UI_END_FINISHED, 0x00, NULL }, { 0x0001, URDOS_UI_END_CANCEL, 0x21, "error:userCancel" },
        { 0x0001, URDOS_UI_END_NO_KEY, 0x22, "error:noCert" }, { 0x0002, URDOS_UI_END_FINISHED, 0x00, NULL },
        { 0x0002, URDOS_UI_END_CANCEL, 0x21, "error:userCancel" }, { 0x0002, URDOS_UI_END_NO_KEY, 0x22, "error:noCert" },
        { 0x0003, URDOS_UI_END_FINISHED, 0x00, NULL }, { 0x0003, URDOS_UI_END_CANCEL, 0x21, "error:userCancel" },
        { 0x0003, URDOS_UI_END_NO_KEY, 0x22, "error:noCert" }, { 0x0008, URDOS_UI_END_FINISHED, 0x00, NULL },
        { 0x0008, URDOS_UI_END_CANCEL, 0x21, "error:userCancel" }, { 0x0008, URDOS_UI_END_NO_KEY, 0x22, "error:noKey" },
    };
    /* Key identifier types by plug-in, P7 FP AD CP: '00' "00"/"01"/"02"/"03" ... */
    static const bool takes[5][4] = {
        { true, true, true, false }, { true, true, true, true }, { true, false, false, false }, { true, true, true, true }, { false, false, false, true },
    };
    static const uint16_t ncis[4] = { 0x0001, 0x0002, 0x0003, 0x0008 };
    static const char *const prompts[9] = { "Enter PIN:", "Wrong PIN. Attempts left: ", "PIN blocked", "Enter PUK:", "Wrong PUK. Attempts left: ",
                                            "PIN terminated", "Enter new PIN:", "Confirm new PIN:", "No match. Try again." };
    /* D.1.2.1, transcribed again: the 91-byte buffer with R and MD at B47 to B54 and B72 to B91. */
    static const char *const buffer = "3159" "3018" "06092A864886F70D010903" "310B" "06092A864886F70D010701"
                                      "3018" "060A2A864886F70D01091903" "310A" "0408" "0102030405060708"
                                      "3023" "06092A864886F70D010904" "3116" "0414" "A0A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3";
    uint8_t want[URDOS_UI_P7_ATTRIBUTES];
    uint8_t got[URDOS_UI_P7_ATTRIBUTES];
    uint8_t md[20];
    uint8_t status;
    const char *output;
    const char *text;
    urdos_ui_prompt_kind kind;
    unsigned i;
    unsigned j;

    for (i = 0u; i < 12u; i++) {
        CHECK(urdos_ui_plugin_end_of(ends[i].nci, ends[i].end, &status, &output));
        CHECK_EQ_U(status, ends[i].status);
        CHECK((output == NULL && ends[i].output == NULL) || (output != NULL && ends[i].output != NULL && strcmp(output, ends[i].output) == 0));
    }
    CHECK(!urdos_ui_plugin_end_of(0x0009, URDOS_UI_END_FINISHED, &status, &output));
    CHECK_EQ_U(URDOS_UI_PS_OK, 0x00u);
    CHECK_EQ_U(URDOS_UI_PS_USER_CANCEL, 0x21u);
    CHECK_EQ_U(URDOS_UI_PS_NO_SUCH_KEY, 0x22u);
    for (i = 0u; i < 5u; i++) {
        for (j = 0u; j < 4u; j++) {
            CHECK(urdos_ui_key_id_takes(ncis[j], (uint8_t)i) == takes[i][j]);
        }
    }
    for (i = 5u; i < 256u; i++) {
        CHECK(!urdos_ui_key_id_takes(0x0001, (uint8_t)i));
    }
    /* Options (pages 64, 66): P7 b1 content, b2 key hash, b3 certificate, b4 ICCID, b5 message digest, b6 key index; FP b2, b3, b4, b6. */
    CHECK_EQ_U(urdos_ui_options_of(0x0001), 0x3Fu);
    CHECK_EQ_U(urdos_ui_options_of(0x0002), 0x2Eu);
    CHECK_EQ_U(urdos_ui_options_of(0x0003), 0x00u);
    /* D.2.3's SignerInfoType. */
    CHECK_EQ_U(URDOS_UI_SIGNER_INFO_SHA_KEY_HASH, 1u);
    CHECK_EQ_U(URDOS_UI_SIGNER_INFO_CERTIFICATE_URL, 5u);
    CHECK_EQ_U(URDOS_UI_SIGNER_INFO_ICCID, 128u);
    CHECK_EQ_U(URDOS_UI_SIGNER_INFO_AKI, 129u);
    for (i = 1u; i <= 9u; i++) {
        CHECK(urdos_ui_prompt_of((uint8_t)i, &text, &kind) && strcmp(text, prompts[i - 1u]) == 0);
        CHECK(kind == ((i == 1u || i == 4u || i == 7u || i == 8u) ? URDOS_UI_PROMPT_INPUT : URDOS_UI_PROMPT_SHOW));
    }
    CHECK(!urdos_ui_prompt_of(0u, &text, &kind) && !urdos_ui_prompt_of(10u, &text, &kind));
    CHECK_EQ_U(hex_bytes(buffer, want, sizeof(want)), URDOS_UI_P7_ATTRIBUTES);
    for (i = 0u; i < 20u; i++) {
        md[i] = (uint8_t)(0xA0u + i);
    }
    urdos_ui_p7_attributes(vec_nonce, md, got);
    CHECK(memcmp(got, want, sizeof(want)) == 0);
    /* The attributes' OIDs (RFC 2985 clauses 5.3: pkcs-9 = 1 2 840 113549 1 9; contentType 3, messageDigest 4, randomNonce 25 3). */
    CHECK(memcmp(&got[6], "\x2A\x86\x48\x86\xF7\x0D\x01\x09\x03", 9u) == 0);
    CHECK(memcmp(&got[32], "\x2A\x86\x48\x86\xF7\x0D\x01\x09\x19\x03", 10u) == 0);
    CHECK(memcmp(&got[58], "\x2A\x86\x48\x86\xF7\x0D\x01\x09\x04", 9u) == 0);
}

static bool random_test(void *context, uint8_t *bytes, size_t len)
{
    (void)context;
    memset(bytes, 0x5A, len);
    return true;
}

/* The RSA operations of the plug-ins against Python's (D.1.2.2, D.2.2.1, D.3.2), both keys; their refusals. */
static void test_plugin_rsa(void)
{
    static const struct {
        const uint8_t *n;
        const uint8_t *crt;
        const uint8_t *p7_m;
        const uint8_t *p7_s;
        const uint8_t *fp_s;
        const uint8_t *ad_m;
        const uint8_t *ad_c;
        size_t half;
    } keys[2] = {
        { vec_a_n, vec_a_crt, vec_a_p7_m, vec_a_p7_s, vec_a_fp_s, vec_a_ad_m, vec_a_ad_c, 128u },
        { vec_b_n, vec_b_crt, vec_b_p7_m, vec_b_p7_s, vec_b_fp_s, vec_b_ad_m, vec_b_ad_c, 64u },
    };
    uint8_t got[256];
    uint8_t h[20];
    uint8_t big[256];
    uint8_t m[URDOS_UI_P7_ATTRIBUTES];
    unsigned i;

    for (i = 0u; i < 2u; i++) {
        urdos_rsa_crt_key key = { keys[i].crt, &keys[i].crt[keys[i].half], &keys[i].crt[2u * keys[i].half], &keys[i].crt[3u * keys[i].half],
                                  &keys[i].crt[4u * keys[i].half], keys[i].half };
        size_t k = 2u * keys[i].half;

        CHECK(urdos_sha1(vec_ttbs, sizeof(vec_ttbs), h));
        urdos_ui_p7_attributes(vec_nonce, h, m);
        CHECK(memcmp(m, keys[i].p7_m, sizeof(m)) == 0);
        CHECK(urdos_sha1(m, sizeof(m), h));
        CHECK(urdos_rsa_sign_v15(&key, random_test, NULL, true, h, sizeof(h), got, k) && memcmp(got, keys[i].p7_s, k) == 0);
        CHECK(urdos_rsa_sign_v15(&key, random_test, NULL, false, vec_dtbs, sizeof(vec_dtbs), got, k) && memcmp(got, keys[i].fp_s, k) == 0);
        CHECK(urdos_rsa_private_raw(&key, random_test, NULL, keys[i].ad_c, k, got) && memcmp(got, keys[i].ad_m, k) == 0);
        /* RFC 8017 clause 9.2 step 3: emLen < tLen + 11 refused; at tLen + 11 taken. */
        memset(big, 0x33, sizeof(big));
        CHECK(!urdos_rsa_sign_v15(&key, random_test, NULL, false, big, k - 10u, got, k));
        CHECK(urdos_rsa_sign_v15(&key, random_test, NULL, false, big, k - 11u, got, k));
        CHECK(!urdos_rsa_sign_v15(&key, random_test, NULL, true, h, 19u, got, k));
        CHECK(!urdos_rsa_sign_v15(&key, random_test, NULL, false, vec_dtbs, sizeof(vec_dtbs), got, k - 1u));
        /* Clause 5.1.2 step 1: c = n is "got of range"; a ciphertext of another length is none. */
        CHECK(!urdos_rsa_private_raw(&key, random_test, NULL, keys[i].n, k, got));
        CHECK(!urdos_rsa_private_raw(&key, random_test, NULL, keys[i].ad_c, k - 1u, got));
        /* The second implementation agrees with Python's FP signature (it is the one that checks the card's P7 below). */
        rsa_public(keys[i].n, keys[i].fp_s, k, got);
        CHECK(em_is(got, k, vec_dtbs, sizeof(vec_dtbs), false));
        /*
         * The check is urdos_rsa_crt_check's: d mod (q - 1) with one bit flipped is inside its range
         * and the components still make a whole key, of an exponent about as long as the modulus: refused for its exponent,
         * at the put and at use. Key B has no such one-bit flip (gcd(p - 1, q - 1) is large): its changed component is that
         * of e + k (p - 1) (tools/vectors/rsa_crt_fault.py, RSA_FAULT_UI_B_DQ_FLIP 0). Both components, and a change that
         * makes no key; the arena full "not looked at".
         */
        {
            static const rsa_crt_flip changes[2][3] = {
                { { RSA_CRT_DQ, RSA_FAULT_UI_A_DQ, RSA_FAULT_UI_A_DQ_EBITS }, { RSA_CRT_DP, RSA_FAULT_UI_A_DP, RSA_FAULT_UI_A_DP_EBITS },
                  { RSA_CRT_DQ, RSA_FAULT_UI_A_NOKEY, 0u } },
                { { RSA_CRT_DQ, RSA_FAULT_UI_B_DQ, RSA_FAULT_UI_B_DQ_EBITS }, { RSA_CRT_DP, RSA_FAULT_UI_B_DP, RSA_FAULT_UI_B_DP_EBITS },
                  { RSA_CRT_DQ, RSA_FAULT_UI_B_NOKEY, 0u } },
            };
            unsigned j;

            CHECK_EQ_U(urdos_rsa_crt_check(key.p, key.q, key.pq, key.dp, key.dq, key.half), URDOS_KEY_USABLE);
            for (j = 0u; j < 3u; j++) {
                CHECK(j == 2u || changes[i][j].ebits > 256u);
                rsa_crt_fault_holds(keys[i].crt, keys[i].half, &changes[i][j], random_test);
            }
            rsa_crt_arena_holds(keys[i].crt, keys[i].half, &changes[i][0]);
        }
    }
}

/* ---- the plug-ins run in the machine ----------------------------------------------------------------------------- */

#define PK_PIN "1234"
#define PK_PUK "87654321"
#define PK_SIGN_INDEX 0x05u
#define PK_AD_INDEX 0x07u

/* Key 0: key a for P7 and FP behind PIN 0; key 1: key b for AD, no PIN; one URL "http://x.t". */
static void pk_personalise(bool authorisation)
{
    urdos_ui_plugin_settings s;
    urdos_ui_plugin_pin pin;
    urdos_ui_plugin_key k;

    memset(&pin, 0, sizeof(pin));
    pin.len = 4u;
    memcpy(pin.value, PK_PIN, 4u);
    pin.tries = 3u;
    pin.tries_left = 3u;
    pin.has_puk = true;
    pin.puk_len = 8u;
    memcpy(pin.puk, PK_PUK, 8u);
    pin.puk_tries = 2u;
    pin.puk_tries_left = 2u;
    memset(&k, 0, sizeof(k));
    k.index = PK_SIGN_INDEX;
    k.usage = URDOS_UI_KEY_USE_P7 | URDOS_UI_KEY_USE_FP;
    k.pin = 0u;
    k.half = 128u;
    memset(k.key_hash, 0x11, sizeof(k.key_hash));
    k.ca_count = 1u;
    memset(k.ca_hashes[0], 0x22, URDOS_UI_KEY_HASH);
    k.urls_len = 11u;
    memcpy(k.urls, "\x0Ahttp://x.t", 11u);
    s.pin_min = 4u;
    s.pin_max = 8u;
    s.authorisation = authorisation;
    s.authorisation_octets = 16u;
    test_work_begins();
    CHECK_EQ_U(urdos_ui_plugin_settings_put(&card, &s), URDOS_UI_PLUGIN_STORE_OK);
    CHECK_EQ_U(urdos_ui_plugin_pin_put(&card, 0u, &pin), URDOS_UI_PLUGIN_STORE_OK);
    CHECK_EQ_U(urdos_ui_plugin_key_put(&card, 0u, &k, vec_a_crt), URDOS_UI_PLUGIN_STORE_OK);
    memset(&k, 0, sizeof(k));
    k.index = PK_AD_INDEX;
    k.usage = URDOS_UI_KEY_USE_AD;
    k.pin = URDOS_UI_PLUGIN_NO_PIN;
    k.half = 64u;
    memset(k.key_hash, 0x33, sizeof(k.key_hash));
    CHECK_EQ_U(urdos_ui_plugin_key_put(&card, 1u, &k, vec_b_crt), URDOS_UI_PLUGIN_STORE_OK);
    test_work_ends();
}

/* Execute Native Command ('C7', ExitFlag in `attributes`) of `nci`: the arguments as one binary Inline Value, outputs '81' '82'. */
static void bc_native(uint8_t *dst, size_t *n, uint8_t attributes, uint16_t nci, const uint8_t *args, size_t len)
{
    uint8_t iv[400];
    uint8_t list[420];
    uint8_t v[440];
    size_t k = 0u;
    size_t l = 0u;
    size_t at = 0u;

    /* The Inline Value: its type binary ('03'), Length - Value pairs of up to 100 octets (clause 6.3). */
    iv[k++] = URDOS_UI_TYPE_BINARY;
    while (at < len) {
        size_t piece = (len - at > 100u) ? 100u : len - at;

        iv[k++] = (uint8_t)piece;
        memcpy(&iv[k], &args[at], piece);
        k += piece;
        at += piece;
    }
    tlv(list, &l, URDOS_UI_TAG_INLINE_VALUE | URDOS_UI_ATTRIBUTES, iv, k);
    k = 0u;
    v[k++] = attributes;
    v[k++] = (uint8_t)(nci >> 8);
    v[k++] = (uint8_t)nci;
    tlv(v, &k, URDOS_UI_TAG_INPUT_LIST, list, l);
    tlv(v, &k, URDOS_UI_TAG_VARIABLE_IDENTIFIER_LIST, (const uint8_t *)"\x81\x82", 2u);
    tlv(dst, n, URDOS_UI_TAG_EXECUTE_NATIVE_COMMAND | URDOS_UI_ATTRIBUTES, v, k);
}

/* A page "P" of the plug-in and a Display Text "ok" after it, stored and started from the menu. */
/* With pk_keep the page keeps '81' and '82' alive (its Keep Alive List): what a plug-in wrote outlives the page (clause 6.1.3.3). */
static bool pk_keep;

static void pk_page(uint8_t attributes, uint16_t nci, const uint8_t *args, size_t len)
{
    static const uint8_t keep[] = { 0x81u, 0x82u };
    uint8_t codes[480];
    uint8_t page[URDOS_UI_PAGE_MAX];
    uint8_t units[500];
    uint8_t mid[8];
    size_t c = 0u;
    size_t u = 0u;
    size_t m = 0u;
    size_t n;

    bc_native(codes, &c, attributes, nci, args, len);
    bc_display(codes, &c, 0x01u, "ok");
    unit_codes(units, &u, 0x00u, "A", NULL, 0u, codes, c);
    if (pk_keep) {
        tlv(mid, &m, URDOS_UI_TAG_KEEP_ALIVE_LIST, keep, sizeof(keep));
    }
    n = page_of(page, 0u, "P", mid, m, units, u);
    store_page(page, n, 1u, true, M_PULL);
    CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"P", 1u));
}

/* A next page "Q" run to its DISPLAY TEXT "ok": what the last page kept alive is readable while it waits. */
static bool pk_next(void)
{
    uint8_t codes[40];
    uint8_t units[80];
    uint8_t page[120];
    size_t c = 0u;
    size_t u = 0u;
    size_t n;

    bc_display(codes, &c, 0x01u, "ok");
    unit_codes(units, &u, 0x00u, "A", NULL, 0u, codes, c);
    n = page_of(page, 0u, "Q", NULL, 0u, units, u);
    store_page(page, n, 1u, true, M_PULL);
    return urdos_ui_activate_page(&card, (const uint8_t *)"Q", 1u) && fetch_cmd(kick()) && f_type == 0x21u && obj_is(0x0Du, "04 6F6B");
}

/*
 * The card for the plug-ins: the plug-ins' file (URDOS_UI_PLUGIN_FILE_OCTETS, 3,604 octets) takes about 15 units of the
 * platform's room, more than CARD_SHAPE's 16 leave beside the registry and the items; CARD_SHAPE_THREE has 38 (the host's
 * card has a quarter of its store, ports/host/slot.c shape_for). The second profile it brings plays no part here.
 */
static void pk_ready(void)
{
    m_ready_on(TEST_IMAGE_SECOND_PROFILE);
}

/* The page run: its first command fetched. */
static bool pk_run(uint8_t attributes, uint16_t nci, const uint8_t *args, size_t len)
{
    pk_page(attributes, nci, args, len);
    return fetch_cmd(kick());
}

/* The page run and ended at once with `error` (an error before any command: the 'FF 04' exception quits, or a stop). */
static bool pk_refused(uint8_t attributes, uint16_t nci, const uint8_t *args, size_t len, uint16_t error)
{
    pk_page(attributes, nci, args, len);
    return kick() == 0x9000u && idle_now() && card.ota.ui.error == error;
}

/* A new card session of the terminal (after a power cycle). */
static void pk_profile(void)
{
    char profile[200];

    test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x02u);
    (void)run_profile(profile);
}

/* Variable `id`'s value is `want` (`len` octets). */
static bool var_is(uint8_t id, uint8_t type, const uint8_t *want, size_t len)
{
    uint8_t scratch[600];
    urdos_ui_value v;

    return urdos_ui_var_get(&card, id, scratch, sizeof(scratch), &v) == URDOS_UI_ERR_NO_ERROR && v.type == type && v.len == len
           && (len == 0u || memcmp(v.value, want, len) == 0);
}

/* The plug-in ended with status `status` and the text `text` in '82', the page's "ok" next. */
static bool pk_ended(unsigned sw, uint8_t status, const char *text)
{
    bool ok = fetch_cmd(sw) && f_type == 0x21u && obj_is(0x0Du, "04 6F6B") && var_is(0x81u, URDOS_UI_TYPE_BINARY, &status, 1u)
              && (text == NULL || var_is(0x82u, URDOS_UI_TYPE_SMS_DEFAULT, (const uint8_t *)text, strlen(text)));

    return respond(0x00u, "") == 0x9000u && idle_now() && ok;
}

/* GET INPUT of prompt `hex` (an unpacked text) with the PIN lengths '04 08', hidden digits ('04'). */
static bool asked(const char *hex)
{
    return f_type == 0x23u && f_qualifier == 0x04u && obj_is(0x0Du, hex) && obj_is(0x11u, "04 08");
}

static void test_m_plugins_ad(void)
{
    uint8_t args[300];
    size_t n = 0u;
    urdos_ui_plugin_settings s;

    pk_ready();
    pk_personalise(true);
    /* AD by AKI '07': "Request authorization" with the last 16 octets of C in hexadecimal, grouped 4-and-4; confirmed. */
    args[n++] = URDOS_UI_KEY_ID_RSA_KEY_INDEX;
    args[n++] = PK_AD_INDEX;
    memcpy(&args[n], vec_b_ad_c, sizeof(vec_b_ad_c));
    n += sizeof(vec_b_ad_c);
    CHECK(pk_run(0x00u, URDOS_UI_NCI_AD, args, n));
    {
        char want[120];
        char *w = want;
        size_t i;

        w += snprintf(w, 8u, "04 ");
        for (i = sizeof(vec_b_ad_c) - 16u; i < sizeof(vec_b_ad_c); i++) {
            static const char hex[] = "0123456789ABCDEF";
            size_t d = i - (sizeof(vec_b_ad_c) - 16u);

            if (d > 0u && d % 2u == 0u) {
                w += snprintf(w, 4u, "20");
            }
            w += snprintf(w, 6u, "%02X%02X", (unsigned)hex[vec_b_ad_c[i] >> 4], (unsigned)hex[vec_b_ad_c[i] & 0x0Fu]);
        }
        CHECK(f_type == 0x21u && f_qualifier == 0x81u && obj_is(0x0Du, want));
    }
    /* No PIN on this key (E.3.2 item 1): decrypted at once, the plaintext of Python's ciphertext in '82'. */
    CHECK(fetch_cmd(respond(0x00u, "")) && f_type == 0x21u && obj_is(0x0Du, "04 6F6B"));
    CHECK(var_is(0x81u, URDOS_UI_TYPE_BINARY, (const uint8_t *)"\x00", 1u));
    CHECK(var_is(0x82u, URDOS_UI_TYPE_BINARY, vec_b_ad_m, sizeof(vec_b_ad_m)));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* "any other general result value" cancels: '21', 'error:userCancel'. */
    CHECK(pk_run(0x00u, URDOS_UI_NCI_AD, args, n));
    CHECK(pk_ended(respond(0x11u, ""), URDOS_UI_PS_USER_CANCEL, "error:userCancel"));
    /* Key diversification (clause 9.1.1.3): the signing key's AKI is no key for AD; nor is the AD key one for FP. */
    args[1] = PK_SIGN_INDEX;
    CHECK(pk_run(0x00u, URDOS_UI_NCI_AD, args, n));
    CHECK(pk_ended(respond(0x00u, ""), URDOS_UI_PS_NO_SUCH_KEY, "error:noCert"));
    args[1] = PK_AD_INDEX;
    {
        uint8_t fp[40];
        size_t f = 0u;

        fp[f++] = URDOS_UI_KEY_ID_RSA_KEY_INDEX;
        fp[f++] = PK_AD_INDEX;
        fp[f++] = 0x00u;
        memcpy(&fp[f], vec_dtbs, sizeof(vec_dtbs));
        f += sizeof(vec_dtbs);
        CHECK(pk_run(0x00u, URDOS_UI_NCI_FP, fp, f));
        CHECK(pk_ended(respond(0x00u, ""), URDOS_UI_PS_NO_SUCH_KEY, "error:noCert"));
    }
    /* "A byte string of the same (byte) length as the modulus": one octet short is "Syntax Error" once the key is known, 'FF 04'. */
    CHECK(pk_run(0x00u, URDOS_UI_NCI_AD, args, n - 1u));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_SYNTAX_ERROR);
    /* "A shall be equal to or greater than 16": 15 is refused before anything is shown. */
    CHECK(pk_refused(0x00u, URDOS_UI_NCI_AD, args, 17u, URDOS_UI_ERR_SYNTAX_ERROR));
    /* D.4.1 item 2: the authorisation request personalised off, AD decrypts without asking; ExitFlag: the page's "ok" never comes. */
    s.pin_min = 4u;
    s.pin_max = 8u;
    s.authorisation = false;
    s.authorisation_octets = 4u;
    test_work_begins();
    CHECK_EQ_U(urdos_ui_plugin_settings_put(&card, &s), URDOS_UI_PLUGIN_STORE_OK);
    test_work_ends();
    CHECK(pk_run(0x00u, URDOS_UI_NCI_AD, args, n) && f_type == 0x21u && obj_is(0x0Du, "04 6F6B"));
    CHECK(var_is(0x82u, URDOS_UI_TYPE_BINARY, vec_b_ad_m, sizeof(vec_b_ad_m)));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    /*
     * The page ends with the plug-in, so its temporary '82' would go with it (clause 6.1.3.3): the page keeps it alive, it is
     * unreadable between the pages, and the next page reads what the plug-in wrote (the last page's '82' went with it).
     */
    pk_keep = true;
    CHECK(pk_refused(0x01u, URDOS_UI_NCI_AD, args, n, URDOS_UI_ERR_NO_ERROR));
    pk_keep = false;
    CHECK(!var_is(0x82u, URDOS_UI_TYPE_BINARY, vec_b_ad_m, sizeof(vec_b_ad_m)));
    CHECK(pk_next());
    CHECK(var_is(0x82u, URDOS_UI_TYPE_BINARY, vec_b_ad_m, sizeof(vec_b_ad_m)));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* 4 octets shown when the request is on and personalised so ("0123 4567" form: two groups). */
    s.authorisation = true;
    test_work_begins();
    CHECK_EQ_U(urdos_ui_plugin_settings_put(&card, &s), URDOS_UI_PLUGIN_STORE_OK);
    test_work_ends();
    CHECK(pk_run(0x00u, URDOS_UI_NCI_AD, args, n) && f_qualifier == 0x81u);
    {
        char want[40];
        const uint8_t *c4 = &vec_b_ad_c[sizeof(vec_b_ad_c) - 4u];
        static const char hex[] = "0123456789ABCDEF";

        snprintf(want, sizeof(want), "04 %02X%02X%02X%02X20%02X%02X%02X%02X", (unsigned)hex[c4[0] >> 4], (unsigned)hex[c4[0] & 15u],
                 (unsigned)hex[c4[1] >> 4], (unsigned)hex[c4[1] & 15u], (unsigned)hex[c4[2] >> 4], (unsigned)hex[c4[2] & 15u],
                 (unsigned)hex[c4[3] >> 4], (unsigned)hex[c4[3] & 15u]);
        CHECK(obj_is(0x0Du, want));
    }
    CHECK(pk_ended(respond(0x12u, ""), URDOS_UI_PS_USER_CANCEL, "error:userCancel"));
}

/* FP by the user key hash: the PIN asked, a wrong one, then the right one; the WrappedContent of D.2.2.2. */
static void test_m_plugins_fp(void)
{
    uint8_t args[80];
    size_t n = 0u;
    uint8_t scratch[600];
    urdos_ui_value v;
    urdos_ui_plugin_pin pin;
    size_t at;

    pk_ready();
    pk_personalise(true);
    args[n++] = URDOS_UI_KEY_ID_USER_KEY_HASH;
    memset(&args[n], 0x11, 20u);
    n += 20u;
    /* Options: key hash, ICCID, key index (b2, b4, b6), and b1, b5, b7 set as RFU to FP (ignored); b3 (certificate) not. */
    args[n++] = 0x7Bu;
    memcpy(&args[n], vec_dtbs, sizeof(vec_dtbs));
    n += sizeof(vec_dtbs);
    CHECK(pk_run(0x00u, URDOS_UI_NCI_FP, args, n) && f_type == 0x21u);
    CHECK(fetch_cmd(respond(0x00u, "")) && asked("04 456E7465722050494E3A"));
    CHECK(fetch_cmd(respond(0x00u, "8D 05 04 31323335")));
    /* Figure D.3: "Wrong PIN. Attempts left: 2", counted on the storage. */
    CHECK(f_type == 0x21u && f_qualifier == 0x81u && obj_is(0x0Du, "04 57726F6E672050494E2E20417474656D707473206C6566743A2032"));
    CHECK(urdos_ui_plugin_pin_get(&card, 0u, &pin) && pin.tries_left == 2u);
    CHECK(fetch_cmd(respond(0x00u, "")) && asked("04 456E7465722050494E3A"));
    CHECK(fetch_cmd(respond(0x00u, "8D 05 04 31323334")) && f_type == 0x21u && obj_is(0x0Du, "04 6F6B"));
    CHECK(urdos_ui_plugin_pin_get(&card, 0u, &pin) && pin.tries_left == 3u);
    CHECK(var_is(0x81u, URDOS_UI_TYPE_BINARY, (const uint8_t *)"\x00", 1u));
    CHECK(urdos_ui_var_get(&card, 0x82u, scratch, sizeof(scratch), &v) == URDOS_UI_ERR_NO_ERROR && v.type == URDOS_UI_TYPE_BINARY);
    /* "02" k S siLen (11 + 2 + 21) "80" ICCID "81" AKI "01" KH. */
    CHECK_EQ_U(v.len, 1u + 2u + 256u + 2u + 34u);
    CHECK(v.len >= 3u && v.value[0] == 0x02u && v.value[1] == 0x01u && v.value[2] == 0x00u);
    CHECK(v.len == 295u && memcmp(&v.value[3], vec_a_fp_s, 256u) == 0);
    at = 259u;
    CHECK(v.len == 295u && v.value[at] == 0x00u && v.value[at + 1u] == 34u && v.value[at + 2u] == 0x80u);
    CHECK(v.len == 295u && memcmp(&v.value[at + 3u], "\x98\x88\x02\x21\x43\x65\x87\x09\x21\xF3", 10u) == 0);
    CHECK(v.len == 295u && v.value[at + 13u] == 0x81u && v.value[at + 14u] == PK_SIGN_INDEX && v.value[at + 15u] == 0x01u);
    CHECK(v.len == 295u && v.value[at + 16u] == 0x11u && v.value[at + 35u] == 0x11u);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    /* "B shall be equal to or greater than 16": 15 is "Syntax Error"; an unknown key identifier type the same. */
    CHECK(pk_refused(0x00u, URDOS_UI_NCI_FP, args, 22u + 15u, URDOS_UI_ERR_SYNTAX_ERROR));
    CHECK(pk_refused(0x00u, URDOS_UI_NCI_FP, args, 21u, URDOS_UI_ERR_SYNTAX_ERROR));
    args[0] = URDOS_UI_KEY_ID_TRUSTED_KEY_HASHES;
    CHECK(pk_refused(0x00u, URDOS_UI_NCI_FP, args, n, URDOS_UI_ERR_SYNTAX_ERROR));
    args[0] = URDOS_UI_KEY_ID_USER_KEY_HASH;
    /* A key hash no key has: '22'. A cancel at the PIN prompt: '21' (D.1.1.1: "Exit plug-in: "PS: User cancel""). */
    args[1] = 0x12u;
    CHECK(pk_run(0x00u, URDOS_UI_NCI_FP, args, n));
    CHECK(pk_ended(respond(0x00u, ""), URDOS_UI_PS_NO_SUCH_KEY, "error:noCert"));
    args[1] = 0x11u;
    CHECK(pk_run(0x00u, URDOS_UI_NCI_FP, args, n));
    CHECK(fetch_cmd(respond(0x00u, "")) && asked("04 456E7465722050494E3A"));
    CHECK(pk_ended(respond(0x10u, ""), URDOS_UI_PS_USER_CANCEL, "error:userCancel"));
    CHECK(urdos_ui_plugin_pin_get(&card, 0u, &pin) && pin.tries_left == 3u);
}

/* P7 by default key and by a trusted CA hash: the TTBS shown, the PIN, the SignedContent of D.1.2.3 verified. */
static void test_m_plugins_p7(void)
{
    uint8_t args[80];
    size_t n = 0u;
    uint8_t scratch[600];
    urdos_ui_value v;
    uint8_t em[256];
    uint8_t h[20];
    uint8_t m[URDOS_UI_P7_ATTRIBUTES];
    size_t at;

    pk_ready();
    pk_personalise(true);
    args[n++] = URDOS_UI_KEY_ID_NONE;
    args[n++] = URDOS_UI_P7_GSM;
    args[n++] = 0x3Fu;
    memcpy(&args[n], vec_ttbs, sizeof(vec_ttbs));
    n += sizeof(vec_ttbs);
    CHECK(pk_run(0x00u, URDOS_UI_NCI_P7, args, n));
    /* "The plug-in starts by showing the text-to-be-signed to the user". */
    CHECK(f_type == 0x21u && f_qualifier == 0x81u && obj_is(0x0Du, "04 5061792031303020746F204578616D706C65"));
    CHECK(fetch_cmd(respond(0x00u, "")) && asked("04 456E7465722050494E3A"));
    CHECK(fetch_cmd(respond(0x00u, "8D 05 04 31323334")) && obj_is(0x0Du, "04 6F6B"));
    CHECK(urdos_ui_var_get(&card, 0x82u, scratch, sizeof(scratch), &v) == URDOS_UI_ERR_NO_ERROR);
    /* "01" "01" k S siLen, then "80" ICCID "81" AKI "01" KH "05" urlLen URL, "01" "07D0", "01" ttbsLen TTBS, "1E" "80" MD, "02" R. */
    CHECK_EQ_U(v.len, 4u + 256u + 2u + 46u + 3u + 3u + sizeof(vec_ttbs) + 22u + 9u);
    if (v.len == 4u + 256u + 2u + 46u + 3u + 3u + sizeof(vec_ttbs) + 22u + 9u) {
        CHECK(memcmp(v.value, "\x01\x01\x01\x00", 4u) == 0);
        at = 260u;
        CHECK(v.value[at] == 0x00u && v.value[at + 1u] == 46u);
        at += 2u;
        CHECK(v.value[at] == 0x80u && v.value[at + 11u] == 0x81u && v.value[at + 12u] == PK_SIGN_INDEX && v.value[at + 13u] == 0x01u);
        at += 34u;
        CHECK(memcmp(&v.value[at], "\x05\x0Ahttp://x.t", 12u) == 0);
        at += 12u;
        CHECK(memcmp(&v.value[at], "\x01\x07\xD0\x01\x00\x12", 6u) == 0 && memcmp(&v.value[at + 6u], vec_ttbs, sizeof(vec_ttbs)) == 0);
        at += 6u + sizeof(vec_ttbs);
        CHECK(urdos_sha1(vec_ttbs, sizeof(vec_ttbs), h));
        CHECK(v.value[at] == 0x1Eu && v.value[at + 1u] == 0x80u && memcmp(&v.value[at + 2u], h, 20u) == 0);
        at += 22u;
        CHECK(v.value[at] == 0x02u);
        /* The signature over the buffer with this R (the card's draw), by the second implementation. */
        urdos_ui_p7_attributes(&v.value[at + 1u], h, m);
        CHECK(urdos_sha1(m, sizeof(m), h));
        rsa_public(vec_a_n, &v.value[4], 256u, em);
        CHECK(em_is(em, 256u, h, 20u, true));
    }
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    /* '02': a list of trusted key hashes (LV, the length '81 28'): the second hash is the key's CA. Options none: "00", "09". */
    n = 0u;
    args[n++] = URDOS_UI_KEY_ID_TRUSTED_KEY_HASHES;
    args[n++] = 0x81u;
    args[n++] = 40u;
    memset(&args[n], 0x44, 20u);
    memset(&args[n + 20u], 0x22, 20u);
    n += 40u;
    args[n++] = URDOS_UI_P7_UCS2;
    args[n++] = 0x00u;
    memcpy(&args[n], "\x00\x41\x00\x42", 4u);
    n += 4u;
    CHECK(pk_run(0x00u, URDOS_UI_NCI_P7, args, n) && obj_is(0x0Du, "08 00410042"));
    CHECK(fetch_cmd(respond(0x00u, "")) && fetch_cmd(respond(0x00u, "8D 05 04 31323334")) && obj_is(0x0Du, "04 6F6B"));
    CHECK(urdos_ui_var_get(&card, 0x82u, scratch, sizeof(scratch), &v) == URDOS_UI_ERR_NO_ERROR && v.len == 4u + 256u + 2u + 3u + 1u + 1u + 9u
          && memcmp(&v.value[260], "\x00\x00\x01\x03\xE8\x00\x09\x02", 8u) == 0);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    /* No CA hash matches: '22'; a UCS2 TTBS of an odd length and a charset '05' are "Syntax Error". */
    args[3 + 20] = 0x45u;
    CHECK(pk_run(0x00u, URDOS_UI_NCI_P7, args, n));
    CHECK(pk_ended(respond(0x00u, ""), URDOS_UI_PS_NO_SUCH_KEY, "error:noCert"));
    memset(&args[3 + 20], 0x22, 20u);
    CHECK(pk_refused(0x00u, URDOS_UI_NCI_P7, args, n - 1u, URDOS_UI_ERR_SYNTAX_ERROR));
    /* A follow bit in the last Options octet runs past the arguments; a list whose length is no multiple of 20. */
    CHECK(pk_refused(0x00u, URDOS_UI_NCI_P7, args, 45u, URDOS_UI_ERR_SYNTAX_ERROR));
    args[44] = 0x80u;
    CHECK(pk_refused(0x00u, URDOS_UI_NCI_P7, args, 45u, URDOS_UI_ERR_SYNTAX_ERROR));
    args[44] = 0x00u;
    args[2] = 39u;
    CHECK(pk_refused(0x00u, URDOS_UI_NCI_P7, args, n, URDOS_UI_ERR_SYNTAX_ERROR));
    args[2] = 40u;
    args[43] = 0x05u;
    CHECK(pk_refused(0x00u, URDOS_UI_NCI_P7, args, n, URDOS_UI_ERR_SYNTAX_ERROR));
}

/* CP (Annex E.1): the PIN blocked by three wrong ones, the PUK, the new PIN twice (a mismatch first); the PIN terminated. */
static void test_m_plugins_cp(void)
{
    uint8_t args[4] = { URDOS_UI_KEY_ID_RSA_KEY_INDEX, PK_SIGN_INDEX };
    urdos_ui_plugin_pin pin;
    unsigned i;

    pk_ready();
    pk_personalise(true);
    CHECK(pk_run(0x00u, URDOS_UI_NCI_CP, args, 2u) && asked("04 456E7465722050494E3A"));
    CHECK(fetch_cmd(respond(0x00u, "8D 05 04 30303030")) && obj_is(0x0Du, "04 57726F6E672050494E2E20417474656D707473206C6566743A2032"));
    CHECK(fetch_cmd(respond(0x00u, "")) && fetch_cmd(respond(0x00u, "8D 05 04 30303030")));
    CHECK(obj_is(0x0Du, "04 57726F6E672050494E2E20417474656D707473206C6566743A2031"));
    CHECK(fetch_cmd(respond(0x00u, "")) && fetch_cmd(respond(0x00u, "8D 05 04 30303030")));
    /* "PIN blocked" (PT 3), then "Execution Error": 'FF 04', quit. */
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 50494E20626C6F636B6564"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_EXECUTION_ERROR);
    /* Blocked: "Verify PUK" (PT 4); a wrong PUK, the right one, "Enter new PIN" with a mismatch, then twice "5555". */
    CHECK(pk_run(0x00u, URDOS_UI_NCI_CP, args, 2u) && asked("04 456E7465722050554B3A"));
    CHECK(fetch_cmd(respond(0x00u, "8D 09 04 3131313131313131")) && obj_is(0x0Du, "04 57726F6E672050554B2E20417474656D707473206C6566743A2031"));
    CHECK(fetch_cmd(respond(0x00u, "")) && asked("04 456E7465722050554B3A"));
    CHECK(fetch_cmd(respond(0x00u, "8D 09 04 3837363534333231")) && asked("04 456E746572206E65772050494E3A"));
    CHECK(fetch_cmd(respond(0x00u, "8D 05 04 35353535")) && asked("04 436F6E6669726D206E65772050494E3A"));
    CHECK(fetch_cmd(respond(0x00u, "8D 05 04 35353536")) && obj_is(0x0Du, "04 4E6F206D617463682E2054727920616761696E2E"));
    CHECK(fetch_cmd(respond(0x00u, "")) && asked("04 456E746572206E65772050494E3A"));
    CHECK(fetch_cmd(respond(0x00u, "8D 05 04 35353535")) && asked("04 436F6E6669726D206E65772050494E3A"));
    /* Entered once after the PUK only (E.1.1); FINISHED: '00', no Functional Output. */
    CHECK(pk_ended(respond(0x00u, "8D 05 04 35353535"), URDOS_UI_PS_OK, NULL));
    CHECK(urdos_ui_plugin_pin_get(&card, 0u, &pin) && pin.len == 4u && memcmp(pin.value, "5555", 4u) == 0 && pin.tries_left == 3u
          && pin.puk_tries_left == 2u && !pin.terminated);
    /* Unblocked: the new PIN, then a new PIN of 3 digits: "Execution Error" (E.1.1), the PIN as it was. */
    CHECK(pk_run(0x00u, URDOS_UI_NCI_CP, args, 2u) && asked("04 456E7465722050494E3A"));
    CHECK(fetch_cmd(respond(0x00u, "8D 05 04 35353535")) && asked("04 456E746572206E65772050494E3A"));
    CHECK(fetch_cmd(respond(0x00u, "8D 04 04 363636")) && asked("04 436F6E6669726D206E65772050494E3A"));
    CHECK_EQ_U(respond(0x00u, "8D 04 04 363636"), 0x9000u);
    CHECK(idle_now());
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_EXECUTION_ERROR);
    CHECK(urdos_ui_plugin_pin_get(&card, 0u, &pin) && memcmp(pin.value, "5555", 4u) == 0);
    /* A key of no PIN, '04' (no secret keys): NO KEY, 'error:noKey'. A trailing octet: "Syntax Error". */
    args[1] = PK_AD_INDEX;
    CHECK(pk_run(0x00u, URDOS_UI_NCI_CP, args, 2u));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 6F6B") && var_is(0x81u, URDOS_UI_TYPE_BINARY, (const uint8_t *)"\x22", 1u)
          && var_is(0x82u, URDOS_UI_TYPE_SMS_DEFAULT, (const uint8_t *)"error:noKey", 11u));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    args[0] = URDOS_UI_KEY_ID_SECRET_KEY_INDEX;
    CHECK(pk_run(0x00u, URDOS_UI_NCI_CP, args, 2u) && var_is(0x81u, URDOS_UI_TYPE_BINARY, (const uint8_t *)"\x22", 1u));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    args[0] = URDOS_UI_KEY_ID_RSA_KEY_INDEX;
    args[1] = PK_SIGN_INDEX;
    CHECK(pk_refused(0x00u, URDOS_UI_NCI_CP, args, 3u, URDOS_UI_ERR_SYNTAX_ERROR));
    /* Three wrong PINs and two wrong PUKs: "PIN terminated" (PT 6); from then on "Execution Error" before any prompt. */
    CHECK(pk_run(0x00u, URDOS_UI_NCI_CP, args, 2u));
    for (i = 0u; i < 3u; i++) {
        CHECK(fetch_cmd(respond(0x00u, "8D 05 04 30303030")));
        if (i < 2u) {
            CHECK(fetch_cmd(respond(0x00u, "")));
        }
    }
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(pk_run(0x00u, URDOS_UI_NCI_CP, args, 2u) && asked("04 456E7465722050554B3A"));
    CHECK(fetch_cmd(respond(0x00u, "8D 05 04 30303030")) && fetch_cmd(respond(0x00u, "")));
    CHECK(fetch_cmd(respond(0x00u, "8D 05 04 30303030")) && obj_is(0x0Du, "04 50494E207465726D696E61746564"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    CHECK(urdos_ui_plugin_pin_get(&card, 0u, &pin) && pin.terminated && pin.puk_tries_left == 0u);
    CHECK(power_cycle());
    pk_profile();
    CHECK(urdos_ui_plugin_pin_get(&card, 0u, &pin) && pin.terminated);
    CHECK(pk_refused(0x00u, URDOS_UI_NCI_CP, args, 2u, URDOS_UI_ERR_EXECUTION_ERROR));
}

/* Personalisation's refusals (urdos/usat_plugin.h), a personalised prompt, the plug-in's state gone with the page. */
static void test_m_plugins_store(void)
{
    urdos_ui_plugin_settings s;
    urdos_ui_plugin_pin pin;
    urdos_ui_plugin_key k;
    uint8_t bad[640];
    static const uint8_t prompt[] = { 0x0Eu, 0x05u, 0x04u, 'P', 'I', 'N', '?' };
    static const uint8_t own_key[2] = { 0x01u, 0x00u };
    uint8_t args[4] = { URDOS_UI_KEY_ID_RSA_KEY_INDEX, PK_SIGN_INDEX };

    /* A platform with no room for the file (CARD_SHAPE): refused, nothing kept, and the transaction still commits. */
    m_ready();
    s.pin_min = 4u;
    s.pin_max = 8u;
    s.authorisation = true;
    s.authorisation_octets = 16u;
    test_work_begins();
    CHECK_EQ_U(urdos_ui_plugin_settings_put(&card, &s), URDOS_UI_PLUGIN_STORE_FAILED);
    CHECK(!urdos_ui_plugin_settings_get(&card, &s) && s.authorisation_octets == 16u);
    test_work_ends();
    pk_ready();
    pk_personalise(true);
    test_work_begins();
    CHECK(urdos_ui_plugin_settings_get(&card, &s) && s.pin_min == 4u && s.pin_max == 8u && s.authorisation && s.authorisation_octets == 16u);
    s.authorisation_octets = 5u;
    CHECK_EQ_U(urdos_ui_plugin_settings_put(&card, &s), URDOS_UI_PLUGIN_STORE_BAD);
    s.authorisation_octets = 8u;
    s.pin_min = 3u;
    CHECK_EQ_U(urdos_ui_plugin_settings_put(&card, &s), URDOS_UI_PLUGIN_STORE_BAD);
    s.pin_min = 6u;
    s.pin_max = 5u;
    CHECK_EQ_U(urdos_ui_plugin_settings_put(&card, &s), URDOS_UI_PLUGIN_STORE_BAD);
    s.pin_max = 9u;
    CHECK_EQ_U(urdos_ui_plugin_settings_put(&card, &s), URDOS_UI_PLUGIN_STORE_BAD);
    CHECK(urdos_ui_plugin_pin_get(&card, 0u, &pin));
    pin.value[1] = '*';
    CHECK_EQ_U(urdos_ui_plugin_pin_put(&card, 1u, &pin), URDOS_UI_PLUGIN_STORE_BAD);
    pin.value[1] = '2';
    pin.len = 3u;
    CHECK_EQ_U(urdos_ui_plugin_pin_put(&card, 1u, &pin), URDOS_UI_PLUGIN_STORE_BAD);
    pin.len = 4u;
    pin.tries = 0u;
    CHECK_EQ_U(urdos_ui_plugin_pin_put(&card, 1u, &pin), URDOS_UI_PLUGIN_STORE_BAD);
    pin.tries = 3u;
    CHECK_EQ_U(urdos_ui_plugin_pin_put(&card, URDOS_UI_PLUGIN_PINS, &pin), URDOS_UI_PLUGIN_STORE_BAD);
    CHECK(urdos_ui_plugin_key_get(&card, 0u, &k));
    /* Clause 9.1.1.3: no key both for AD and for a signature. */
    k.usage = URDOS_UI_KEY_USE_AD | URDOS_UI_KEY_USE_FP;
    CHECK_EQ_U(urdos_ui_plugin_key_put(&card, 2u, &k, vec_a_crt), URDOS_UI_PLUGIN_STORE_BAD);
    k.usage = URDOS_UI_KEY_USE_AD | URDOS_UI_KEY_USE_P7;
    CHECK_EQ_U(urdos_ui_plugin_key_put(&card, 2u, &k, vec_a_crt), URDOS_UI_PLUGIN_STORE_BAD);
    k.usage = 0x08u;
    CHECK_EQ_U(urdos_ui_plugin_key_put(&card, 2u, &k, vec_a_crt), URDOS_UI_PLUGIN_STORE_BAD);
    k.usage = URDOS_UI_KEY_USE_FP;
    k.urls_len = 3u;
    k.urls[0] = 5u;
    CHECK_EQ_U(urdos_ui_plugin_key_put(&card, 2u, &k, vec_a_crt), URDOS_UI_PLUGIN_STORE_BAD);
    k.urls_len = 0u;
    k.pin = URDOS_UI_PLUGIN_PINS;
    CHECK_EQ_U(urdos_ui_plugin_key_put(&card, 2u, &k, vec_a_crt), URDOS_UI_PLUGIN_STORE_BAD);
    k.pin = URDOS_UI_PLUGIN_NO_PIN;
    memcpy(bad, vec_a_crt, sizeof(bad));
    /* q^-1 mod p (the third component) no longer the inverse: urdos_rsa_crt_check refuses it. */
    bad[2u * 128u + 5u] ^= 0x01u;
    CHECK_EQ_U(urdos_ui_plugin_key_put(&card, 2u, &k, bad), URDOS_UI_PLUGIN_STORE_BAD);
    k.half = 63u;
    CHECK_EQ_U(urdos_ui_plugin_key_put(&card, 2u, &k, vec_b_crt), URDOS_UI_PLUGIN_STORE_BAD);
    CHECK(!urdos_ui_plugin_key_get(&card, 2u, &k));
    /* PIN 0's own "Enter PIN" prompt (E.3.2 item 2). */
    CHECK_EQ_U(urdos_ui_data_put(&card, URDOS_UI_REC_PLUG_IN_TEXT, own_key, 2u, prompt, sizeof(prompt)), URDOS_UI_STORE_OK);
    test_work_ends();
    CHECK(pk_run(0x00u, URDOS_UI_NCI_CP, args, 2u) && asked("04 50494E3F"));
    /* E.3.2 item 5: the plug-in and what it holds go with the page (a new card session of the terminal). */
    CHECK(card.ota.ui.plug_step != 0u);
    pk_profile();
    CHECK_EQ_U(card.ota.ui.plug_step, 0u);
    CHECK_EQ_U(card.ota.ui.plug_entry_len, 0u);
}

/*
 * A key whose d mod (q - 1) is wrong but inside its range is refused at personalisation (urdos_rsa_crt_check:
 * its components make a key of a long exponent, whose signatures would give p away); the slot stays empty, FP finds no
 * key by that index; the same key whole with the crypto arena full is STORE_FAILED ("not looked at"), the slot still
 * empty; with room again it is taken and signs.
 */
static void test_m_plugins_bad_key(void)
{
    urdos_ui_plugin_key k;
    uint8_t bad[640];
    uint8_t args[80];
    size_t n = 0u;

    pk_ready();
    pk_personalise(true);
    memcpy(bad, vec_a_crt, sizeof(bad));
    bad[4u * 128u + 5u] ^= 0x01u;
    memset(&k, 0, sizeof(k));
    k.index = 0x07u;
    k.usage = URDOS_UI_KEY_USE_FP;
    k.pin = URDOS_UI_PLUGIN_NO_PIN;
    k.half = 128u;
    memset(k.key_hash, 0x44, sizeof(k.key_hash));
    test_work_begins();
    CHECK_EQ_U(urdos_ui_plugin_key_put(&card, 2u, &k, bad), URDOS_UI_PLUGIN_STORE_BAD);
    test_work_ends();
    CHECK(!urdos_ui_plugin_key_get(&card, 2u, &k));
    args[n++] = URDOS_UI_KEY_ID_RSA_KEY_INDEX;
    args[n++] = 0x07u;
    args[n++] = 0x00u;
    memcpy(&args[n], vec_dtbs, sizeof(vec_dtbs));
    n += sizeof(vec_dtbs);
    /* The authorisation request, confirmed: no key of that index. */
    CHECK(pk_run(0x00u, URDOS_UI_NCI_FP, args, n));
    CHECK(pk_ended(respond(0x00u, ""), URDOS_UI_PS_NO_SUCH_KEY, "error:noCert"));
    /* The same key whole is taken and signs (the control: the refusal above is the broken component's). */
    memset(&k, 0, sizeof(k));
    k.index = 0x07u;
    k.usage = URDOS_UI_KEY_USE_FP;
    k.pin = URDOS_UI_PLUGIN_NO_PIN;
    k.half = 128u;
    memset(k.key_hash, 0x44, sizeof(k.key_hash));
    if (urdos_crypto_arena_bounded()) {
        static urdos_random hogs[RSA_CRT_HOGS];
        unsigned held = 0u;

        test_work_begins();
        CHECK(rsa_crt_arena_fill(hogs, &held));
        CHECK_EQ_U(urdos_ui_plugin_key_put(&card, 2u, &k, vec_a_crt), URDOS_UI_PLUGIN_STORE_FAILED);
        rsa_crt_arena_release(hogs, &held);
        test_work_ends();
        CHECK(!urdos_ui_plugin_key_get(&card, 2u, &k));
        k.index = 0x07u;
        k.usage = URDOS_UI_KEY_USE_FP;
        k.pin = URDOS_UI_PLUGIN_NO_PIN;
        k.half = 128u;
        memset(k.key_hash, 0x44, sizeof(k.key_hash));
    }
    test_work_begins();
    CHECK_EQ_U(urdos_ui_plugin_key_put(&card, 2u, &k, vec_a_crt), URDOS_UI_PLUGIN_STORE_OK);
    test_work_ends();
    CHECK(pk_run(0x00u, URDOS_UI_NCI_FP, args, n));
    CHECK(pk_ended(respond(0x00u, ""), URDOS_UI_PS_OK, NULL));
}

/* ---- the interpreter in the toolkit runtime (sheet rows A223, A225, A226, A227; register page UX-56) -------- */

/* A record of the item '7036' put (or taken away when `value` is NULL), as the administration's commands leave it. */
static void o6_record(uint8_t kind, const uint8_t *key, uint8_t key_len, const uint8_t *value, size_t len)
{
    uint8_t *item;
    uint16_t n;

    test_work_begins();
    CHECK(urdos_ui_item_load(&card, URDOS_UI_ITEM_DATA, &item, &n));
    if (value == NULL) {
        (void)urdos_ui_record_remove(item, &n, kind, key, key_len);
    } else {
        CHECK(urdos_ui_record_put(item, &n, URDOS_UI_DATA_MOST, kind, key, key_len, value, (uint16_t)len));
    }
    CHECK_EQ_U(urdos_ui_item_save(&card, URDOS_UI_ITEM_DATA, item, n), URDOS_UI_STORE_OK);
    test_work_ends();
}

/* Configure Menu Text for Page's record: the Inline Value of `text` for page `id`. */
static void o6_menu_text(const char *id, const char *text)
{
    uint8_t v[60];
    size_t k = 0u;

    if (text == NULL) {
        o6_record(URDOS_UI_REC_MENU_TEXT, (const uint8_t *)id, (uint8_t)strlen(id), NULL, 0u);
        return;
    }
    inline_text(v, &k, text);
    o6_record(URDOS_UI_REC_MENU_TEXT, (const uint8_t *)id, (uint8_t)strlen(id), v, k);
}

/* A page `id` of one Display Text of `text`, linked to Pull TAR `tar`. */
static void o6_display_page(const char *id, const char *text, uint8_t tar)
{
    uint8_t page[URDOS_UI_PAGE_MAX];
    uint8_t codes[60];
    uint8_t units[100];
    size_t c = 0u;
    size_t u = 0u;
    size_t len;

    bc_display(codes, &c, 0x00u, text);
    unit_codes(units, &u, 0x00u, NULL, NULL, 0u, codes, c);
    len = page_of(page, 0u, id, NULL, 0u, units, u);
    store_page(page, len, 1u, true, tar);
}

/* The maximal profile with SEND SHORT MESSAGE (as m_ready's), and the bits `mask` of octet `byte` cleared. */
static void o6_profile(char *text, size_t cap, unsigned byte, unsigned mask)
{
    static const char digits[] = "0123456789ABCDEF";
    size_t at = 15u + 2u * (byte - 1u);
    char two[3];
    unsigned now;

    test_profile_with(text, cap, 4u, 0x02u, 0x02u);
    two[0] = text[at];
    two[1] = text[at + 1u];
    two[2] = '\0';
    now = (unsigned)strtoul(two, NULL, 16) & ~mask;
    text[at] = digits[(now >> 4) & 0x0Fu];
    text[at + 1u] = digits[now & 0x0Fu];
}

/* The fetched SET UP EVENT LIST names `event`. */
static bool o6_list_has(uint8_t event)
{
    const uint8_t *v;
    uint16_t n;

    return f_type == 0x05u && urdos_cat_object(f_obj, (uint16_t)f_obj_len, 0x19u, &v, &n) && n > 0u && memchr(v, event, n) != NULL;
}

/* The fetched SEND SHORT MESSAGE's Command Packet: its TAR (TS 31.115 v19 clause 4.2: CPL, CHL, SPI, KIc, KID, then TAR). */
static bool o6_sent_tar(uint8_t tar[3])
{
    const uint8_t *tpdu;
    uint16_t n;
    size_t at;

    if (f_type != 0x13u || !urdos_cat_object(f_obj, (uint16_t)f_obj_len, 0x0Bu, &tpdu, &n) || n < 14u) {
        return false;
    }
    at = 2u + 2u + (tpdu[2] + 1u) / 2u + 2u + (((tpdu[0] & 0x18u) == 0x10u) ? 1u : 0u) + 1u + 3u;
    if (at + 10u > n) {
        return false;
    }
    memcpy(tar, &tpdu[at + 7u], 3u);
    return true;
}

#define O6_MENU_FF "80 C2 00 00 09 D3 07 82 02 01 81 90 01 FF"

/*
 * A223, A227: the menu entries and events published at the card session's first TERMINAL PROFILE ('A0' run then, once),
 * sent again at a later one, changed by an ADM Request's refresh only (TS 31.114 v8.0.0 clauses 6.1.1, 6.1.2.4, 6.1.2.6);
 * MENU SELECTION of an entry renders its page (TS 31.113 v8.0.0 clause 4.4), '93 00' while the interpreter is busy.
 */
static void test_o6_menu_and_events(void)
{
    char profile[200];
    static const uint8_t init_event = URDOS_UI_EVENT_INITIALISATION;
    static const uint8_t idle_event = 0x05u;

    m_ready();
    test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x02u);
    o6_display_page("M", "Menu", M_PULL);
    o6_display_page("I", "Init", M_PULL);
    o6_menu_text("M", "Go");
    o6_record(URDOS_UI_REC_EVENT, &init_event, 1u, (const uint8_t *)"I", 1u);
    o6_record(URDOS_UI_REC_EVENT, &idle_event, 1u, (const uint8_t *)"M", 1u);
    /* Personalised after the session's initialisation: nothing of it published, at a later TERMINAL PROFILE neither. */
    CHECK_EQ_U(kick(), 0x9000u);
    CHECK_EQ_U(card.ota.ui.menu_count, 0u);
    CHECK_EQ_U(card.toolkit.app_item_count, 0u);
    CHECK_EQ_U(run_profile(profile), 0x9000u);
    CHECK(idle_now());
    CHECK_EQ_U(card.ota.ui.menu_count, 0u);
    CHECK(((card.toolkit.asked >> idle_event) & 1u) == 0u);
    /* A reset: the event list with '05', the menu with the entry 'FF', then the page of 'A0'. */
    CHECK(power_cycle());
    CHECK(fetch_cmd(run_hex(profile)));
    CHECK(o6_list_has(idle_event));
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK(f_type == 0x25u && obj_is(0x0Fu, "FF 476F"));
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 496E6974"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* A second TERMINAL PROFILE of the session: the same list and menu, no 'A0'. */
    CHECK(fetch_cmd(run_hex(profile)));
    CHECK(o6_list_has(idle_event));
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK(f_type == 0x25u && obj_is(0x0Fu, "FF 476F"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* MENU SELECTION of 'FF': the page "M". */
    CHECK(fetch_cmd(run_hex(O6_MENU_FF)));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 4D656E75"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* Busy (an event waits, the slot free): '93 00', and the queue goes on. */
    card.ota.ui.events[0] = 0x3Fu;
    card.ota.ui.event_count = 1u;
    CHECK_EQ_U(run_hex(O6_MENU_FF), 0x9300u);
    CHECK_EQ_U(card.ota.ui.event_count, 0u);
    CHECK(idle_now());
    /* The Help request: no help offered, nothing rendered; an item that is none of the interpreter's: nothing either. */
    CHECK_EQ_U(run_hex("80 C2 00 00 0B D3 09 82 02 01 81 90 01 FF 15 00"), 0x9000u);
    CHECK(idle_now());
    CHECK_EQ_U(run_hex("80 C2 00 00 09 D3 07 82 02 01 81 90 01 FE"), 0x9000u);
    CHECK(idle_now());
    /* The event '05' it asked for: its page. */
    CHECK(fetch_cmd(run_hex("80 C2 00 00 09 D6 07 99 01 05 82 02 02 81")));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 4D656E75"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    /* A changed text: not shown until the refresh (b1 of an ADM Request's attributes), then at once. */
    o6_menu_text("M", "Hi");
    CHECK_EQ_U(kick(), 0x9000u);
    /* Taken at the interpreter's turn after the command that set it, sent at the next command (the runtime's first). */
    card.ota.ui.menu_refresh_due = true;
    CHECK_EQ_U(kick(), 0x9000u);
    CHECK(fetch_cmd(kick()));
    CHECK(f_type == 0x25u && obj_is(0x0Fu, "FF 4869"));
    CHECK(!card.ota.ui.menu_refresh_due);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    /* The entry removed: the null Item that removes the menu. */
    o6_menu_text("M", NULL);
    card.ota.ui.menu_refresh_due = true;
    CHECK_EQ_U(kick(), 0x9000u);
    CHECK(fetch_cmd(kick()));
    CHECK(f_type == 0x25u && obj_is(0x0Fu, ""));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK_EQ_U(run_hex(O6_MENU_FF), 0x9000u);
    CHECK(idle_now());
    /* The event removed, refresh b2: a list without it. */
    o6_record(URDOS_UI_REC_EVENT, &idle_event, 1u, NULL, 0u);
    CHECK_EQ_U(kick(), 0x9000u);
    card.ota.ui.events_refresh_due = true;
    CHECK_EQ_U(kick(), 0x9000u);
    CHECK(fetch_cmd(kick()));
    CHECK(f_type == 0x05u && !o6_list_has(idle_event));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK_EQ_U(run_hex("80 C2 00 00 09 D6 07 99 01 05 82 02 02 81"), 0x9000u);
    CHECK(idle_now());
    /* A profile switch without REFRESH (core/src/card.c urdos_card_after_switch): a new initialisation, 'A0' again. */
    urdos_card_after_switch(&card);
    CHECK(!card.ota.ui.initialised);
    {
        unsigned sw = run_hex(profile);
        unsigned guard;
        bool init = false;

        for (guard = 0u; guard < 6u && fetch_cmd(sw); guard++) {
            init = init || (f_type == 0x21u && obj_is(0x0Du, "04 496E6974"));
            sw = respond(0x00u, "");
        }
        CHECK(init);
        CHECK(card.ota.ui.initialised);
    }
    CHECK(idle_now());
}

/* An Administration configuration 'B2 00 70' that may run every ADM command and sends its UIO messages (bearer '00'). */
#define O6_ADMIN 0x70u

static void o6_admin_config(void)
{
    urdos_ui_config c;
    uint8_t key[16];

    test_work_begins();
    urdos_ui_config_new(&c, O6_ADMIN);
    c.terminated_count = 1u;
    c.terminated[0][0] = M_SPI1;
    c.terminated[0][2] = M_KID;
    c.originated = true;
    c.originated_security[0] = M_SPI1;
    c.originated_security[3] = M_KID;
    c.bearer = true;
    c.bearer_index = 0u;
    c.adm_commands[0] = 0xFFu;
    c.adm_commands[1] = 0x1Fu;
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    m_key(O6_ADMIN, key);
    CHECK_EQ_U(urdos_ui_key_put(&card, O6_ADMIN, true, 1u, key, 16u), URDOS_UI_STORE_OK);
    test_work_ends();
}

/* A GO Administration message of an ADM Request of the commands `hex`, its attributes `attributes` (clause 6.1.1). */
static unsigned o6_adm_refresh(uint8_t counter, uint8_t attributes, const char *hex)
{
    uint8_t body[40];
    uint8_t req[50];
    uint8_t msg[56];
    uint16_t n = 0u;
    size_t b = hex_bytes(hex, body, sizeof(body));

    CHECK(urdos_ui_tlv_put(req, sizeof(req), &n, URDOS_UI_TLV_ADM_REQUEST, &attributes, 1u, body, (uint16_t)b));
    CHECK(n < 0x80u);
    msg[0] = 0xC4u;
    msg[1] = (uint8_t)n;
    memcpy(&msg[2], req, n);
    return go_message(O6_ADMIN, counter, msg, (size_t)n + 2u);
}

/* The commands the terminal is sent after `sw`, each answered performed: whether the UIO message went under 'B2 00 70'
 * (and before any SET UP MENU), a SET UP MENU whose first item is `item` (hex), a SET UP EVENT LIST naming `event`. */
static void o6_after_admin(unsigned sw, const char *item, uint8_t event, bool *sent, bool *menu, bool *list)
{
    uint8_t tar[3];
    unsigned guard;

    *sent = *menu = *list = false;
    for (guard = 0u; guard < 8u; guard++) {
        if (!fetch_cmd(sw)) {
            sw = kick();
            if (!fetch_cmd(sw)) {
                break;
            }
        }
        *sent = *sent || (o6_sent_tar(tar) && tar[2] == O6_ADMIN);
        CHECK(f_type != 0x25u || *sent);
        *menu = *menu || (f_type == 0x25u && (item == NULL || obj_is(0x0Fu, item)));
        *list = *list || (f_type == 0x05u && o6_list_has(event));
        sw = respond(0x00u, "");
    }
}

/*
 * A227 end to end: an ADM Request's attribute b1 (b2) refreshes the menu (the event list) once its UIO Administration
 * message has gone, the interpreter out of its administration state (TS 31.114 v8.0.0 clauses 6.1.1, 5.4.2).
 */
static void test_o6_refresh_adm(void)
{
    char profile[200];
    static const uint8_t idle_event = 0x05u;
    unsigned sw;
    bool sent;
    bool menu;
    bool list;

    m_ready();
    test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x02u);
    o6_admin_config();
    o6_display_page("M", "Menu", M_PULL);
    o6_menu_text("M", "Go");
    CHECK(power_cycle());
    CHECK(fetch_cmd(run_profile(profile)) && f_type == 0x25u && obj_is(0x0Fu, "FF 476F"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* Configure Menu Text for Page ('65', "Hi" for "M") without the refresh bit: the UIO message alone, the menu unchanged. */
    sw = o6_adm_refresh(0x40u, 0x00u, "6508 0E03024869 02014D");
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_ADM_EXECUTED);
    o6_after_admin(sw, NULL, idle_event, &sent, &menu, &list);
    CHECK(sent && !menu && !list);
    CHECK(card.ota.ui.state != URDOS_UI_STATE_ADMINISTRATION);
    /* It shows from the next card session (clause 6.1.1: "or after reset of the USAT Interpreter"). */
    CHECK(power_cycle());
    CHECK(fetch_cmd(run_profile(profile)) && f_type == 0x25u && obj_is(0x0Fu, "FF 4869"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    /* Install Event ('67', '05' to "M") with b1 and b2: the UIO message, then the menu and the list with '05'. */
    sw = o6_adm_refresh(0x41u, 0x03u, "6704 05 02014D");
    CHECK_EQ_U(urdos_ui_last_outcome(&card, NULL), URDOS_UI_GO_ADM_EXECUTED);
    o6_after_admin(sw, "FF 4869", idle_event, &sent, &menu, &list);
    CHECK(sent && menu && list);
    CHECK(!card.ota.ui.menu_refresh_due && !card.ota.ui.events_refresh_due);
    CHECK(idle_now());
}

/* A223: more entries than one SET UP MENU takes: those that do not fit left out from the last (register page UX-56). */
static void test_o6_menu_bounds(void)
{
    char profile[200];
    char id[4];
    char text[40];
    unsigned i;
    const uint8_t *v;
    uint16_t n;

    m_ready();
    test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x02u);
    for (i = 0u; i < URDOS_UI_MENU_MAX + 1u; i++) {
        snprintf(id, sizeof(id), "M%u", i);
        o6_display_page(id, id, M_PULL);
        memset(text, 'a' + (int)i, 30u);
        text[30] = '\0';
        o6_menu_text(id, text);
    }
    CHECK(power_cycle());
    CHECK(fetch_cmd(run_profile(profile)));
    CHECK(f_type == 0x25u);
    /*
     * Eight published (URDOS_UI_MENU_MAX); the command details, device identities and null alpha identifier (11 octets)
     * and eight items of 33 pass the 252 octets a 'D0' of 255 holds: seven sent.
     */
    CHECK_EQ_U(card.ota.ui.menu_count, URDOS_UI_MENU_MAX);
    CHECK_EQ_U(card.toolkit.app_item_count, 7u);
    CHECK(urdos_cat_object(f_obj, (uint16_t)f_obj_len, 0x0Fu, &v, &n) && n == 31u && v[0] == 0xFFu && v[1] == 'a');
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    /* The last sent is 'F9' (seven from 'FF' down), and it renders its own page; 'F8' was left out. */
    CHECK_EQ_U(card.toolkit.app_items[6][0], 0xF9u);
    CHECK_EQ_U(card.toolkit.app_items[6][2], 6u);
    CHECK(fetch_cmd(run_hex("80 C2 00 00 09 D3 07 82 02 01 81 90 01 F9")));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 4D36"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK_EQ_U(run_hex("80 C2 00 00 09 D3 07 82 02 01 81 90 01 F8"), 0x9000u);
    CHECK(idle_now());
    /* A text over URDOS_UI_MENU_TEXT_MAX is not published; the entry after it is, as 'FF'. */
    m_ready();
    o6_display_page("L", "L", M_PULL);
    o6_display_page("K", "K", M_PULL);
    o6_menu_text("L", "0123456789012345678901234567890123");
    o6_menu_text("K", "ok");
    CHECK(power_cycle());
    CHECK(fetch_cmd(run_profile(profile)));
    CHECK(f_type == 0x25u);
    CHECK_EQ_U(card.ota.ui.menu_count, 1u);
    CHECK(urdos_cat_object(f_obj, (uint16_t)f_obj_len, 0x0Fu, &v, &n) && n == 3u && v[0] == 0xFFu && v[1] == 'o');
    CHECK(f_obj_len < 30u);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(fetch_cmd(run_hex(O6_MENU_FF)));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 4B"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
}

/* A223: a command the TERMINAL PROFILE does not offer is not issued; '6F09', "could not be delivered to UE". */
static void test_o6_profile_gate(void)
{
    unsigned sw_seen;
    char profile[200];
    uint8_t codes[100];
    uint8_t page[URDOS_UI_PAGE_MAX];
    size_t c = 0u;
    size_t len;

    /* No DISPLAY TEXT (clause 5.2 byte 3 bit 1): the page's text is not shown, nor its error. */
    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    urdos_toolkit_applications = m_apps;
    urdos_ota_receivers = m_singles;
    urdos_ota_range_receivers = m_ranges;
    o6_profile(profile, sizeof(profile), 3u, 0x01u);
    CHECK_EQ_U(run_profile(profile), 0x9000u);
    m_personalise();
    bc_display(codes, &c, 0x00u, "Hi");
    bc_exit(codes, &c);
    {
        uint8_t units[100];
        size_t u = 0u;

        unit_codes(units, &u, 0x00u, "A", NULL, 0u, codes, c);
        len = page_of(page, 0u, "P", NULL, 0u, units, u);
        store_page(page, len, 1u, true, M_PULL);
    }
    CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"P", 1u));
    CHECK_EQ_U(kick(), 0x9000u);
    CHECK(idle_now());
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_USAT_COMMAND_FAILED);
    /* The wait state cannot hold the session without DISPLAY TEXT: the transport error once the request is sent. */
    len = submit_page(page, 0x00u, false);
    store_page(page, len, 1u, true, M_PULL);
    CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"S", 1u));
    CHECK_EQ_U(kick(), 0x9000u);
    CHECK(fetch_cmd(kick()));
    CHECK_EQ_U(f_type, 0x13u);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    CHECK(!card.ota.ui.waiting);
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_TRANSMISSION_ERROR);
    /* No GET INPUT (byte 3 bit 3) and no PLAY TONE (bit 5), DISPLAY TEXT offered: each '6F09', its error shown. */
    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    urdos_toolkit_applications = m_apps;
    urdos_ota_receivers = m_singles;
    urdos_ota_range_receivers = m_ranges;
    o6_profile(profile, sizeof(profile), 3u, 0x14u);
    CHECK_EQ_U(run_profile(profile), 0x9000u);
    m_personalise();
    c = 0u;
    {
        uint8_t v[20];
        size_t k = 0u;

        v[k++] = 0x00u;
        v[k++] = 0x82u;
        inline_text(v, &k, "?");
        tlv(codes, &c, URDOS_UI_TAG_GET_INPUT | URDOS_UI_ATTRIBUTES, v, k);
    }
    CHECK(run_codes(codes, c));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 4572726F722036463039"));
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_USAT_COMMAND_FAILED);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    c = 0u;
    {
        static const uint8_t plain[] = { 0x00u, 0x20u, 0x00u, 0x03u, 0x0Eu, 0x01u, 0x01u };

        tlv(codes, &c, URDOS_UI_TAG_EXECUTE_USAT_COMMAND | URDOS_UI_ATTRIBUTES, plain, sizeof(plain));
    }
    CHECK(run_codes(codes, c));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 4572726F722036463039"));
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_USAT_COMMAND_FAILED);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* No SET UP MENU (byte 4 bit 6): the entry is published, no command carries it, its item is nobody's. */
    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    urdos_toolkit_applications = m_apps;
    urdos_ota_receivers = m_singles;
    urdos_ota_range_receivers = m_ranges;
    o6_profile(profile, sizeof(profile), 4u, 0x20u);
    CHECK_EQ_U(run_profile(profile), 0x9000u);
    m_personalise();
    o6_display_page("M", "Menu", M_PULL);
    o6_menu_text("M", "Go");
    CHECK(power_cycle());
    CHECK_EQ_U(run_profile(profile), 0x9000u);
    CHECK_EQ_U(card.ota.ui.menu_count, 1u);
    CHECK(!card.toolkit.menu_sent);
    CHECK_EQ_U(card.toolkit.app_item_count, 0u);
    CHECK_EQ_U(run_hex(O6_MENU_FF), 0x9000u);
    CHECK(idle_now());
    /* No SELECT ITEM (byte 4 bit 1): an Execute USAT Command of one is not sent, '6F09' and its error shown. */
    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    urdos_toolkit_applications = m_apps;
    urdos_ota_receivers = m_singles;
    urdos_ota_range_receivers = m_ranges;
    o6_profile(profile, sizeof(profile), 4u, 0x01u);
    CHECK_EQ_U(run_profile(profile), 0x9000u);
    m_personalise();
    c = 0u;
    {
        static const uint8_t select[] = { 0x00u, 0x24u, 0x00u, 0x07u, 0x85u, 0x01u, 0x41u, 0x8Fu, 0x02u, 0x01u, 0x41u };

        tlv(codes, &c, URDOS_UI_TAG_EXECUTE_USAT_COMMAND | URDOS_UI_ATTRIBUTES, select, sizeof(select));
    }
    CHECK(run_codes(codes, c));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 4572726F722036463039"));
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_USAT_COMMAND_FAILED);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* The same command with SELECT ITEM offered: sent. */
    o6_profile(profile, sizeof(profile), 4u, 0x00u);
    CHECK_EQ_U(run_profile(profile), 0x9000u);
    CHECK(run_codes(codes, c));
    CHECK(f_type == 0x24u);
    CHECK_EQ_U(respond(0x00u, "90 01 01"), 0x9000u);
    /* No SEND SHORT MESSAGE (byte 4 bit 2): the Submit is not sent, the transport error. */
    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    urdos_toolkit_applications = m_apps;
    urdos_ota_receivers = m_singles;
    urdos_ota_range_receivers = m_ranges;
    o6_profile(profile, sizeof(profile), 4u, 0x02u);
    CHECK_EQ_U(run_profile(profile), 0x9000u);
    m_personalise();
    len = submit_page(page, 0x00u, false);
    store_page(page, len, 1u, true, M_PULL);
    CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"S", 1u));
    {
        unsigned guard;
        bool sms = false;

        for (guard = 0u; guard < 8u; guard++) {
            sw_seen = kick();
            if (fetch_cmd(sw_seen)) {
                sms = sms || f_type == 0x13u;
                (void)respond(0x00u, "");
            }
        }
        CHECK(!sms);
    }
    CHECK(!card.ota.ui.waiting);
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_TRANSMISSION_ERROR);
    /* No SET UP EVENT LIST (byte 5 bit 1): the interpreter's event published, no list sent at the reset; the menu is. */
    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    urdos_toolkit_applications = m_apps;
    urdos_ota_receivers = m_singles;
    urdos_ota_range_receivers = m_ranges;
    o6_profile(profile, sizeof(profile), 5u, 0x01u);
    CHECK_EQ_U(run_profile(profile), 0x9000u);
    m_personalise();
    o6_display_page("M", "Menu", M_PULL);
    o6_menu_text("M", "Go");
    {
        static const uint8_t idle_event = 0x05u;

        o6_record(URDOS_UI_REC_EVENT, &idle_event, 1u, (const uint8_t *)"M", 1u);
        CHECK(power_cycle());
        CHECK(fetch_cmd(run_hex(profile)));
        CHECK_EQ_U(f_type, 0x25u);
        CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
        CHECK(idle_now());
        CHECK(((card.ota.ui.published_events >> idle_event) & 1u) != 0u);
    }
}

/* A Pull configuration `tar` that sends, and a Push one `push` linked to it (or not, `link` false) with the lists of M_PULL. */
static void o6_configs(uint8_t tar, uint8_t push, bool link, bool sends)
{
    urdos_ui_config c;
    uint8_t key[16];

    test_work_begins();
    if (tar != 0xFFu) {
        urdos_ui_config_new(&c, tar);
        c.terminated_count = 1u;
        c.terminated[0][0] = M_SPI1;
        c.terminated[0][2] = M_KID;
        c.originated = true;
        c.originated_security[0] = M_SPI1;
        c.originated_security[3] = M_KID;
        c.bearer = true;
        c.usat_commands[0] = 0x01u;
        memset(c.byte_codes, 0xFF, sizeof(c.byte_codes));
        CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
        m_key(tar, key);
        CHECK_EQ_U(urdos_ui_key_put(&card, tar, true, 1u, key, 16u), URDOS_UI_STORE_OK);
    }
    urdos_ui_config_new(&c, push);
    c.terminated_count = 1u;
    c.terminated[0][0] = M_SPI1;
    c.terminated[0][2] = M_KID;
    c.linked = link;
    c.linked_pull_tar = link ? tar : 0u;
    /* What the lists of a pushed page are: '01 02', against the pulled configuration's '01' (variable '02'). */
    c.usat_commands[0] = 0x01u;
    c.usat_commands[1] = 0x02u;
    memset(c.byte_codes, 0xFF, sizeof(c.byte_codes));
    c.originated = sends;
    c.originated_security[0] = M_SPI1;
    c.originated_security[3] = M_KID;
    c.bearer = sends;
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    m_key(push, key);
    CHECK_EQ_U(urdos_ui_key_put(&card, push, true, 1u, key, 16u), URDOS_UI_STORE_OK);
    test_work_ends();
}

/* A GO Push of `page` (`len` octets) with a Push Information Text, under `tar`; the first command it brings, or 0. */
static unsigned o6_push(uint8_t tar, uint8_t counter, const uint8_t *page, size_t len)
{
    uint8_t v[URDOS_UI_PAGE_MAX + 20u];
    uint8_t go[URDOS_UI_PAGE_MAX + 30u];
    size_t k = len;
    size_t g = 0u;
    unsigned sw;
    unsigned i;

    memcpy(v, page, len);
    inline_text(v, &k, "Open?");
    tlv(go, &g, URDOS_UI_MSG_GO_PUSH, v, k);
    sw = go_message(tar, counter, go, g);
    for (i = 0u; i < 3u && sw == 0x9000u; i++) {
        sw = kick();
    }
    return sw;
}

/*
 * A226 (TS 31.114 v8.0.0 clauses 5.3.1.3, 5.3.2.4; TS 31.112 v8.0.0 clause 6.2): a pushed page that submits sends its UIO
 * Pull Request under the push configuration's Linked Pull TAR, never the Push TAR; one that does not submit sends nothing;
 * without a Linked Pull TAR the submit is '6F0B'. A225: variable '02' is the list the page obeys.
 */
static void test_o6_push(void)
{
    uint8_t page[URDOS_UI_PAGE_MAX];
    size_t len;
    uint8_t tar[3] = { 0u, 0u, 0u };
    uint8_t data[200];
    size_t data_len = 0u;
    uint8_t last = 0u;

    m_ready();
    o6_configs(0x05u, 0x32u, true, true);
    o6_configs(0xFFu, 0x33u, false, false);
    /* A page that submits (post), pushed under 'B2 00 32': its request goes to 'B2 00 05', which nothing else made current. */
    len = submit_page(page, 0x02u, false);
    CHECK(fetch_cmd(o6_push(0x32u, 0x40u, page, len)));
    CHECK(o6_sent_tar(tar) && tar[0] == 0xB2u && tar[1] == 0x00u && tar[2] == 0x05u);
    CHECK(sent_packet(&last, data, &data_len) && data[0] == 0xC0u);
    CHECK(card.ota.ui.current && card.ota.ui.current_tar == 0x05u);
    /* A225: '02' is the current configuration's list, here the Linked Pull TAR's '01'. */
    CHECK(value_is(0x02u, 0u, URDOS_UI_TYPE_BINARY, "01"));
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 6166746572"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* A pushed page that does not submit: nothing goes back. */
    {
        uint8_t codes[40];
        uint8_t units[80];
        size_t c = 0u;
        size_t u = 0u;

        bc_display(codes, &c, 0x00u, "push");
        unit_codes(units, &u, 0x00u, NULL, NULL, 0u, codes, c);
        len = page_of(page, 0u, "U", NULL, 0u, units, u);
    }
    CHECK(fetch_cmd(o6_push(0x32u, 0x41u, page, len)));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 70757368"));
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK_EQ_U(card.ota.ui.outbox_len, 0u);
    CHECK_EQ_U(kick(), 0x9000u);
    CHECK(idle_now());
    /* Pushed under a configuration with no Linked Pull TAR: no current configuration, the submit is '6F0B'. */
    len = submit_page(page, 0x02u, false);
    CHECK(fetch_cmd(o6_push(0x33u, 0x40u, page, len)));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 4572726F722036463042"));
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_TRANSMISSION_ERROR);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* A UIO message under a Push TAR, though its configuration sends: never sent, and the request counts as failed. */
    card.ota_octets.ui->ui_outbox[0] = URDOS_UI_MSG_UIO_PULL_REQUEST;
    card.ota_octets.ui->ui_outbox[1] = 0x00u;
    card.ota.ui.outbox_tag = URDOS_UI_MSG_UIO_PULL_REQUEST;
    card.ota.ui.outbox_tar = 0x32u;
    card.ota.ui.outbox_len = 2u;
    CHECK_EQ_U(kick(), 0x9000u);
    CHECK_EQ_U(card.ota.ui.outbox_len, 0u);
    CHECK_EQ_U(card.ota.ui.sent, URDOS_UI_SENT_FAILED);
    /* The same under its Pull TAR is sent. */
    card.ota_octets.ui->ui_outbox[0] = URDOS_UI_MSG_UIO_PULL_REQUEST;
    card.ota.ui.outbox_tag = URDOS_UI_MSG_UIO_PULL_REQUEST;
    card.ota.ui.outbox_tar = 0x05u;
    card.ota.ui.outbox_len = 2u;
    CHECK(fetch_cmd(kick()));
    CHECK(o6_sent_tar(tar) && tar[2] == 0x05u);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
}

/*
 * A225, A227 (TS 31.114 v8.0.0 clauses 5.4.1.3, 5.4.1.4): the Default Gateway Address (an empty Gateway Address UI-TLV)
 * goes with the first UIO Pull Request after a reset (the Current Gateway Address is "none"), with the Additional Information
 * '01', '02', '08', '09', '0B' in this order; not again while it stays the current one; again after the next reset.
 */
static bool o6_gateway_sent(bool expect)
{
    uint8_t data[200];
    size_t data_len = 0u;
    uint8_t last = 0u;
    static const uint8_t order[5] = { 0x01u, 0x02u, 0x08u, 0x09u, 0x0Bu };
    size_t at;
    size_t end;
    unsigned i;
    uint8_t scratch[64];
    urdos_ui_value val;

    if (!sent_packet(&last, data, &data_len) || data_len < 9u || data[0] != 0xC0u || data[2] != 0x16u) {
        return false;
    }

    at = 2u + 2u + data[3];
    if (!expect) {
        return at == data_len;
    }
    if (at + 4u > data_len || data[at] != 0x15u || data[at + 1u] != 0x00u || data[at + 2u] != 0x41u) {
        return false;
    }
    end = at + 4u + data[at + 3u];
    at += 4u;
    for (i = 0u; i < 5u; i++) {
        if (at + 2u > end || data[at] != order[i]) {
            return false;
        }
        if (order[i] == 0x02u
            && (urdos_ui_var_get(&card, 0x02u, scratch, sizeof(scratch), &val) != 0u || val.len != data[at + 1u]
                || memcmp(val.value, &data[at + 2u], val.len) != 0)) {
            return false;
        }
        if (order[i] == 0x08u && (data[at + 1u] != 4u || memcmp(&data[at + 2u], "\xA9\x99\x3E\x36", 4u) != 0)) {
            return false;
        }
        at += 2u + data[at + 1u];
    }
    return at == end && end == data_len;
}

static void test_o6_gateway(void)
{
    uint8_t page[URDOS_UI_PAGE_MAX];
    uint8_t conf[40];
    uint8_t ref[60];
    uint8_t codes[120];
    uint8_t units[160];
    size_t k = 0u;
    size_t r = 0u;
    size_t c = 0u;
    size_t u = 0u;
    size_t len;
    char profile[200];
    unsigned round;
    static const uint8_t data[] = { 0x02u, 'H', 'I' };
    static const uint8_t send_additional = 0x01u;

    m_ready();
    test_profile_with(profile, sizeof(profile), 4u, 0x02u, 0x02u);
    /* '07' "abc": '08' is A9993E36 (FIPS 180's example). */
    test_work_begins();
    CHECK_EQ_U(urdos_ui_data_put(&card, URDOS_UI_REC_ISSUER_URL, NULL, 0u, (const uint8_t *)"abc", 3u), URDOS_UI_STORE_OK);
    test_work_ends();
    conf[k++] = 0x02u;
    tlv(conf, &k, URDOS_UI_TAG_SUBMIT_DATA, data, sizeof(data));
    tlv(conf, &k, URDOS_UI_TAG_GATEWAY_ADDRESS | URDOS_UI_ATTRIBUTES, &send_additional, 1u);
    tlv(ref, &r, URDOS_UI_TAG_SUBMIT_CONFIGURATION | URDOS_UI_ATTRIBUTES, conf, k);
    {
        uint8_t list[80];
        uint8_t ab[90];
        size_t l = 0u;
        size_t a = 0u;

        tlv(list, &l, URDOS_UI_TAG_PAGE_REFERENCE, ref, r);
        ab[a++] = 0x81u;
        tlv(ab, &a, URDOS_UI_TAG_ORDERED_TLV_LIST, list, l);
        tlv(codes, &c, URDOS_UI_TAG_ASSIGN_AND_BRANCH, ab, a);
    }
    bc_display(codes, &c, 0x00u, "after");
    unit_codes(units, &u, 0x00u, "A", NULL, 0u, codes, c);
    len = page_of(page, 0u, "G", NULL, 0u, units, u);
    store_page(page, len, 1u, true, M_PULL);
    for (round = 0u; round < 3u; round++) {
        if (round == 2u) {
            CHECK(power_cycle());
            CHECK_EQ_U(run_profile(profile), 0x9000u);
        }
        CHECK(urdos_ui_activate_page(&card, (const uint8_t *)"G", 1u));
        CHECK_EQ_U(kick(), 0x9000u);
        CHECK(fetch_cmd(kick()));
        CHECK(o6_gateway_sent(round != 1u));
        CHECK(fetch_cmd(respond(0x00u, "")));
        CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
        CHECK(idle_now());
    }
}

/*
 * A223: TS 31.114 v8.0.0 Table 5.1 through the receiver (TS 101 220 v19 TAR allocation): every 'B2 00 xx' claimed, nothing
 * outside it; a message under an RFU value not admitted (clause 5.3.1: "shall be discarded"), though a configuration is set
 * for it; one under a configured value of each range admitted (a Pull one only for the current configuration).
 */
static void test_o6_tars(void)
{
    uint8_t tar[3] = { 0xB2u, 0x00u, 0x00u };
    urdos_ui_config c;
    unsigned v;

    m_ready();
    for (v = 0u; v < 0x100u; v++) {
        tar[2] = (uint8_t)v;
        CHECK(urdos_ui_receiver.claims(&urdos_ui_receiver, &card, tar));
    }
    tar[1] = 0x01u;
    CHECK(!urdos_ui_receiver.claims(&urdos_ui_receiver, &card, tar));
    tar[0] = 0xB0u;
    tar[1] = 0x00u;
    CHECK(!urdos_ui_receiver.claims(&urdos_ui_receiver, &card, tar));
    test_work_begins();
    urdos_ui_config_new(&c, 0x20u);
    c.terminated_count = 1u;
    c.terminated[0][0] = M_SPI1;
    c.terminated[0][2] = M_KID;
    CHECK_EQ_U(urdos_ui_config_put(&card, &c), URDOS_UI_STORE_OK);
    test_work_ends();
    card.ota.packet_tar[0] = 0xB2u;
    card.ota.packet_tar[1] = 0x00u;
    card.ota.packet_tar[2] = 0x20u;
    CHECK(!urdos_ui_receiver.admit(&urdos_ui_receiver, &card, M_SPI1, 0x00u, M_KID));
    card.ota.packet_tar[2] = M_PUSH;
    CHECK(urdos_ui_receiver.admit(&urdos_ui_receiver, &card, M_SPI1, 0x00u, M_KID));
    card.ota.packet_tar[2] = M_PULL;
    card.ota.ui.current = false;
    CHECK(!urdos_ui_receiver.admit(&urdos_ui_receiver, &card, M_SPI1, 0x00u, M_KID));
    card.ota.ui.current = true;
    card.ota.ui.current_tar = M_PULL;
    CHECK(urdos_ui_receiver.admit(&urdos_ui_receiver, &card, M_SPI1, 0x00u, M_KID));
    card.ota.ui.current = false;
}

/* A223: a plug-in without GET INPUT in the TERMINAL PROFILE (clause 5.2 byte 3 bit 3) does not start: '6F09', shown. */
static void test_o6_plugin_gate(void)
{
    char profile[200];
    uint8_t args[80];
    size_t n = 0u;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    urdos_toolkit_applications = m_apps;
    urdos_ota_receivers = m_singles;
    urdos_ota_range_receivers = m_ranges;
    o6_profile(profile, sizeof(profile), 3u, 0x04u);
    CHECK_EQ_U(run_profile(profile), 0x9000u);
    m_personalise();
    pk_personalise(true);
    args[n++] = URDOS_UI_KEY_ID_NONE;
    args[n++] = URDOS_UI_P7_GSM;
    args[n++] = 0x3Fu;
    memcpy(&args[n], vec_ttbs, sizeof(vec_ttbs));
    n += sizeof(vec_ttbs);
    /* No GET INPUT (byte 3 bit 3): the text to be signed is shown, the PIN not asked: '6F09', its error shown. */
    pk_page(0x00u, URDOS_UI_NCI_P7, args, n);
    CHECK(fetch_cmd(kick()));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 5061792031303020746F204578616D706C65"));
    CHECK(fetch_cmd(respond(0x00u, "")));
    CHECK(f_type == 0x21u && obj_is(0x0Du, "04 4572726F722036463039"));
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_USAT_COMMAND_FAILED);
    CHECK_EQ_U(card.ota.ui.plug_step, 0u);
    CHECK_EQ_U(respond(0x00u, ""), 0x9000u);
    CHECK(idle_now());
    /* No DISPLAY TEXT (bit 1): nothing is shown, the plug-in ends with '6F09' at its first step. */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    urdos_toolkit_applications = m_apps;
    urdos_ota_receivers = m_singles;
    urdos_ota_range_receivers = m_ranges;
    o6_profile(profile, sizeof(profile), 3u, 0x01u);
    CHECK_EQ_U(run_profile(profile), 0x9000u);
    m_personalise();
    pk_personalise(true);
    pk_page(0x00u, URDOS_UI_NCI_P7, args, n);
    CHECK_EQ_U(kick(), 0x9000u);
    CHECK(idle_now());
    CHECK_EQ_U(card.ota.ui.error, URDOS_UI_ERR_USAT_COMMAND_FAILED);
    CHECK_EQ_U(card.ota.ui.plug_step, 0u);
}

static void test_usat_o6(void)
{
    test_o6_tars();
    test_o6_menu_and_events();
    test_o6_refresh_adm();
    test_o6_menu_bounds();
    test_o6_profile_gate();
    test_o6_plugin_gate();
    test_o6_push();
    test_o6_gateway();
}

void test_usat_machine(void);

void test_usat_machine(void)
{
    test_conversion_and_alphabet();
    test_page_parse();
    test_anchor_refs_and_history();
    test_small_tables();
    test_byte_code_tables();
    test_annex_c();
    test_trh_readings();
    test_variables();
    test_temporary_across_pages();
    test_substitution();
    test_plugin_tables();
    test_plugin_rsa();
    {
        const urdos_toolkit_application *const *apps = urdos_toolkit_applications;
        const urdos_ota_receiver *const *singles = urdos_ota_receivers;
        const urdos_ota_range_receiver *const *ranges = urdos_ota_range_receivers;

        test_m_display_and_exit();
        test_m_variables_and_input();
        test_m_branches();
        test_m_execute_usat();
        test_m_handler();
        test_m_events_and_bound();
        test_m_submit_and_wait();
        test_m_reverse_por();
        test_m_plugins_ad();
        test_m_plugins_fp();
        test_m_plugins_p7();
        test_m_plugins_cp();
        test_m_plugins_store();
        test_m_plugins_bad_key();
        test_usat_o6();
        urdos_toolkit_applications = apps;
        urdos_ota_receivers = singles;
        urdos_ota_range_receivers = ranges;
    }
}
